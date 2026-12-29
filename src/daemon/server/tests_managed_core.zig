// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Managed leased core, upgrade parity, and session replica integration tests
//! extracted from `server.zig`.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const linux = std.os.linux;

const server_mod = @import("../server.zig");
const createTestServer = server_mod.createTestServer;
const access_checkpoint = @import("../helix/access_checkpoint.zig");
const akick_checkpoint = @import("../helix/akick_checkpoint.zig");
const certfp = @import("../../proto/certfp.zig");
const chanmode = @import("../chanmode.zig");
const channel_prop_event = @import("../../proto/channel_prop_event.zig");
const chathistory_cmd = @import("../../proto/chathistory_cmd.zig");
const chghost = @import("../../proto/chghost.zig");
const client_model = @import("../client.zig");
const cloak = @import("../../proto/cloak.zig");
const crypto_sign = @import("../../crypto/sign.zig");
const dispatch = @import("../dispatch.zig");
const dnsbl_resolver = @import("../dnsbl_resolver.zig");
const e2ee_policy = @import("../../proto/e2ee_policy.zig");
const entity_prop_event = @import("../../proto/entity_prop_event.zig");
const event_spine = @import("../event_spine.zig");
const handoff_manifest = @import("../helix/handoff_manifest.zig");
const helix_capsule = @import("../helix/capsule.zig");
const helix_live = @import("../helix/live.zig");
const host_presentation_snapshot = @import("../helix/host_presentation_snapshot.zig");
const ircx_access_store = @import("../../proto/ircx_access_store.zig");
const ircx_prop_store = @import("../../proto/ircx_prop_store.zig");
const key_transparency = @import("../key_transparency.zig");
const labeled_response = @import("../../proto/labeled_response.zig");
const lotus = @import("../../proto/lotus.zig");
const memo_durable = @import("../memo_durable.zig");
const memo_mod = @import("../memo.zig");
const mesh_clock_mod = @import("../../substrate/undertow/mesh_clock.zig");
const mesh_presence_v2 = @import("../../proto/mesh_presence_v2.zig");
const mesh_uid_alloc = @import("../../substrate/undertow/uid_alloc.zig");
const message_relay = @import("../../substrate/undertow/message_relay.zig");
const message_relay_v2 = @import("../../substrate/undertow/message_relay_v2.zig");
const migration_relay = @import("../helix/migration_relay.zig");
const monitor = @import("../../proto/monitor.zig");
const monitor_capsule = @import("../helix/monitor_capsule.zig");
const msgid_mod = @import("../../proto/msgid.zig");
const native_windows_memo_inbox = @import("../helix/native_windows_memo_inbox.zig");
const oper_cred_share = @import("../../proto/oper_cred_share.zig");
const oper_event = @import("../../proto/oper_event.zig");
const oper_grant_snapshot = @import("../helix/oper_grant_snapshot.zig");
const protocol_inventory = @import("../../proto/protocol_inventory.zig");
const proxy_protocol = @import("../../proto/proxy_protocol.zig");
const rdns = @import("../rdns.zig");
const relay_v2_event_log = @import("../relay_v2_event_log.zig");
const relay_v2_outbox = @import("../relay_v2_outbox.zig");
const relay_v2_replay_guard = @import("../relay_v2_replay_guard.zig");
const s2s_frame = @import("../../proto/s2s_frame.zig");
const s2s_link = @import("../s2s_link.zig");
const s2s_peer_mod = @import("../../substrate/undertow/s2s_peer.zig");
const s2s_snapshot = @import("../helix/s2s_snapshot.zig");
const saccess_checkpoint = @import("../helix/saccess_checkpoint.zig");
const sasl = @import("../../proto/sasl.zig");
const session_migrate = @import("../helix/session_migrate.zig");
const session_replica_v2 = @import("../helix/session_replica.zig");
const session_snapshot = @import("../helix/session_snapshot.zig");
const silence = @import("../../proto/silence.zig");
const silence_capsule = @import("../helix/silence_capsule.zig");
const ticket_key_capsule = @import("../helix/ticket_key_capsule.zig");
const tls_resumption = @import("../../crypto/tls_resumption.zig");
const topic_tag = @import("../../proto/topic_tag.zig");
const usermode = @import("../../proto/usermode.zig");
const ward_checkpoint = @import("../helix/ward_checkpoint.zig");
const warden = @import("../warden.zig");
const websocket = @import("../../proto/websocket.zig");
const whisper = @import("../../proto/whisper.zig");
const workload_quota_mod = @import("../workload_quota.zig");
const world_model = @import("../world.zig");

const AccountCloakPolicyForTest = server_mod.AccountCloakPolicyForTest;
const BoundTcp = server_mod.BoundTcp;
const ClientPrefixBuffer = server_mod.ClientPrefixBuffer;
const CompletionHandler = server_mod.CompletionHandler;
const Config = server_mod.Config;
const ConnState = server_mod.ConnState;
const DeterministicSweepBacking = server_mod.DeterministicSweepBacking;
const LinuxServer = server_mod.LinuxServer;
const LiveClient = server_mod.LiveClient;
const ManagedCore = server_mod.ManagedCore;
const ManagedCoreFixture = server_mod.ManagedCoreFixture;
const ManagedCoreInputs = server_mod.ManagedCoreInputs;
const ManagedInlineCustody = server_mod.ManagedInlineCustody;
const ManagedInlineExecution = server_mod.ManagedInlineExecution;
const ManagedInlineInvocation = server_mod.ManagedInlineInvocation;
const ManagedLeasedProvisionFaults = server_mod.ManagedLeasedProvisionFaults;
const ManagedLeasedWorldScope = server_mod.ManagedLeasedWorldScope;
const ManagedTestClient = server_mod.ManagedTestClient;
const OperPrefixDedup = server_mod.OperPrefixDedup;
const QueueSink = server_mod.QueueSink;
const Reactor = server_mod.Reactor;
const RelayV2DeferredReason = server_mod.RelayV2DeferredReason;
const ReplyCapture = server_mod.ReplyCapture;
const RingFdToken = server_mod.RingFdToken;
const RuntimeCreatedBindings = server_mod.RuntimeCreatedBindings;
const Server = server_mod.Server;
const ServerPeerTestBuffer = server_mod.ServerPeerTestBuffer;
const SessionReplayTestPair = server_mod.SessionReplayTestPair;
const SessionReplicaNickKey = server_mod.SessionReplicaNickKey;
const TestEntityPropFact = server_mod.TestEntityPropFact;
const TestSink = server_mod.TestSink;
const UpgradePhysicalOwnersForTest = server_mod.UpgradePhysicalOwnersForTest;
const activity = server_mod.activity;
const addTestLocalClient = server_mod.addTestLocalClient;
const addTestRelayHomes = server_mod.addTestRelayHomes;
const admitAndQuiesceSecuredFixtureForTest = server_mod.admitAndQuiesceSecuredFixtureForTest;
const adoptUpgradePiecesForTest = server_mod.adoptUpgradePiecesForTest;
const allowsSessionSyncSibling = server_mod.allowsSessionSyncSibling;
const appendCurrentMandatoryUpgradeStateForTest = server_mod.appendCurrentMandatoryUpgradeStateForTest;
const appendToConn = server_mod.appendToConn;
const applyTestRemoteSessionReplica = server_mod.applyTestRemoteSessionReplica;
const bindLoopback = server_mod.bindLoopback;
const buildOperBindingsFromConfig = server_mod.buildOperBindingsFromConfig;
const buildSignedEntityProp = server_mod.buildSignedEntityProp;
const certfp_bind_mod = server_mod.certfp_bind_mod;
const checkedMonotonicDeadlineMillis = server_mod.checkedMonotonicDeadlineMillis;
const clientIdFromMonitor = server_mod.clientIdFromMonitor;
const clientPrefix = server_mod.clientPrefix;
const closeFd = server_mod.closeFd;
const closeListenerFd = server_mod.closeListenerFd;
const config_format = server_mod.config_format;
const connectLoopback = server_mod.connectLoopback;
const copyTestSendQ = server_mod.copyTestSendQ;
const countOccurrences = server_mod.countOccurrences;
const countSliceForTest = server_mod.countSliceForTest;
const default_reply_bytes = server_mod.default_reply_bytes;
const default_sendq_cap = server_mod.default_sendq_cap;
const delivery_authority = server_mod.delivery_authority;
const disabledFeaturePresent = server_mod.disabledFeaturePresent;
const emitLabeledIssuer = server_mod.emitLabeledIssuer;
const encodeUpgradeStreamWithWidenedHeaderForTest = server_mod.encodeUpgradeStreamWithWidenedHeaderForTest;
const expectCodesInOrder = server_mod.expectCodesInOrder;
const expectContains = server_mod.expectContains;
const extractMsgid = server_mod.extractMsgid;
const extractTimeTag = server_mod.extractTimeTag;
const initServerTestPeer = server_mod.initServerTestPeer;
const initializing_quiesce_shard = server_mod.initializing_quiesce_shard;
const irc_line = server_mod.irc_line;
const ircx_auth = server_mod.ircx_auth;
const labelTagValue = server_mod.labelTagValue;
const list = server_mod.list;
const listx = server_mod.listx;
const lockSpin = server_mod.lockSpin;
const managedBacking = server_mod.managedBacking;
const managedLeasedProvisionAllocationCampaign = server_mod.managedLeasedProvisionAllocationCampaign;
const managedLeasedTestDirectory = server_mod.managedLeasedTestDirectory;
const managedLeasedTestInputs = server_mod.managedLeasedTestInputs;
const managedStopTestDeadline = server_mod.managedStopTestDeadline;
const managed_leased_scope_budget = server_mod.managed_leased_scope_budget;
const max_carried_monitor_targets = server_mod.max_carried_monitor_targets;
const max_carried_silence_masks = server_mod.max_carried_silence_masks;
const mergeMeshNickClaim = server_mod.mergeMeshNickClaim;
const monitorIdFromClient = server_mod.monitorIdFromClient;
const nextJoinPartLine = server_mod.nextJoinPartLine;
const no_quiesce_shard = server_mod.no_quiesce_shard;
const node_identity = server_mod.node_identity;
const oper_mod = server_mod.oper_mod;
const oper_prefix_dedup_ms = server_mod.oper_prefix_dedup_ms;
const os_runtime = server_mod.os_runtime;
const output_class_budget = server_mod.output_class_budget;
const pendingInbound = server_mod.pendingInbound;
const platform = server_mod.platform;
const processLine = server_mod.processLine;
const pumpLinkPair = server_mod.pumpLinkPair;
const pumpServerTestPeers = server_mod.pumpServerTestPeers;
const reactor_fabric = server_mod.reactor_fabric;
const reactor_mod = server_mod.reactor_mod;
const reactor_pool_mod = server_mod.reactor_pool_mod;
const readFd = server_mod.readFd;
const reconcileTestOper = server_mod.reconcileTestOper;
const recvUntil = server_mod.recvUntil;
const registerUpgradeSocketClientForTest = server_mod.registerUpgradeSocketClientForTest;
const rejectUpgradePiecesForTest = server_mod.rejectUpgradePiecesForTest;
const rejectUpgradeStreamForTest = server_mod.rejectUpgradeStreamForTest;
const relay_v2_unknown_home_retry_ttl_ms = server_mod.relay_v2_unknown_home_retry_ttl_ms;
const remote_quit_dedup_ms = server_mod.remote_quit_dedup_ms;
const resetTestSendQ = server_mod.resetTestSendQ;
const resuming_quiesce_shard = server_mod.resuming_quiesce_shard;
const reuseport = server_mod.reuseport;
const ringlane = server_mod.ringlane;
const secured_s2s_link = server_mod.secured_s2s_link;
const sendq = server_mod.sendq;
const serverPeerTestNow = server_mod.serverPeerTestNow;
const server_name = server_mod.server_name;
const server_version = server_mod.server_version;
const services_mod = server_mod.services_mod;
const session_replica_account_max = server_mod.session_replica_account_max;
const sessions_mod = server_mod.sessions_mod;
const setCloexec = server_mod.setCloexec;
const sign_mod = server_mod.sign_mod;
const sockaddrForHost = server_mod.sockaddrForHost;
const socketPort = server_mod.socketPort;
const socketTcp = server_mod.socketTcp;
const socketTcp6 = server_mod.socketTcp6;
const stopThreadedServer = server_mod.stopThreadedServer;
const testMessageTagValue = server_mod.testMessageTagValue;
const timer_token = server_mod.timer_token;
const tokenFromId = server_mod.tokenFromId;
const totpAtomicClientForTest = server_mod.totpAtomicClientForTest;
const totpAtomicLineForTest = server_mod.totpAtomicLineForTest;
const totpAtomicServerForTest = server_mod.totpAtomicServerForTest;
const trace = server_mod.trace;
const upgradeOperGrantBytesForTest = server_mod.upgradeOperGrantBytesForTest;
const upgradePieceBytesForTest = server_mod.upgradePieceBytesForTest;
const webauthn = server_mod.webauthn;
const webhook_mod = server_mod.webhook_mod;
const workloadPeerKey = server_mod.workloadPeerKey;
const workloadQuotaConfig = server_mod.workloadQuotaConfig;
const worldIdFromClient = server_mod.worldIdFromClient;
const writeAllFd = server_mod.writeAllFd;

test "managed leased core: every provision allocation failure preserves explicit storage mode and actual namespace outcome" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var identity = try node_identity.fromSeed(@splat(0x55), "leased-provision-allocation");
    defer identity.deinit();
    var resolver = try rdns.Resolver.initConfigured(std.testing.allocator, std.testing.io, .{});
    defer resolver.deinit();
    const binding: RuntimeCreatedBindings = .{ .rdns = &resolver, .dnsbl = null, .mail = null, .webpush = null };
    var faults: ManagedLeasedProvisionFaults = .{};
    var backing: DeterministicSweepBacking = .{ .parent = std.testing.allocator };
    try std.testing.checkAllAllocationFailures(backing.allocator(), managedLeasedProvisionAllocationCampaign, .{ &identity, binding, &faults });
    try std.testing.expect(faults.before_commit != 0);
    try std.testing.expect(faults.retained_journal != 0);
}

test "managed leased core: real failed preparations refund active World custody and exhaust a finite scope budget before WAL mutation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try managedLeasedTestDirectory(temporary.dir);
    var identity = try node_identity.fromSeed(@splat(0x56), "leased-world-budget");
    defer identity.deinit();
    var resolver = try rdns.Resolver.initConfigured(std.testing.allocator, std.testing.io, .{});
    defer resolver.deinit();
    const binding: RuntimeCreatedBindings = .{ .rdns = &resolver, .dnsbl = null, .mail = null, .webpush = null };
    const storage: delivery_authority.ProtectedStorage = .{ .dir = temporary.dir, .name = "world-budget.wal" };
    const inputs = managedLeasedTestInputs(&identity, storage.name);
    const core = try ManagedCore.createLeasedCold(std.testing.allocator, std.testing.io, inputs, .{ .mode = .provision, .storage = storage }, binding);
    var closed = false;
    defer if (!closed) core.discardLeasedCold() catch @panic("World budget Core cleanup");
    const before = try temporary.dir.readFileAlloc(std.testing.io, storage.name, std.testing.allocator, .unlimited);
    defer std.testing.allocator.free(before);
    var public_key: crypto_sign.PublicKey = undefined;
    var signature: crypto_sign.Signature = undefined;
    var event: oper_event.SignedOperEventV2 = .{ .category = @backingInt(event_spine.EventCategory.service), .severity = @backingInt(event_spine.EventSeverity.warn), .origin_node = identity.shortId(), .hlc = 1000 << 16, .origin_server = "leased.core.test", .subject = "scope budget", .message = "uncommitted scope attempts" };
    try oper_event.stampOrigin(&event, &identity.sign_kp, &public_key, &signature);
    var invalid = event;
    invalid.origin_server = "foreign.core.test";
    for (0..managed_leased_scope_budget) |_| {
        try std.testing.expectError(error.OriginMismatch, ManagedCoreFixture.prepareLeasedEvent(core, invalid, &.{}, 1000));
        try std.testing.expect(managedBacking(core).leased_active_scope == null);
    }
    try std.testing.expectError(error.WorldScopeCapacity, ManagedCoreFixture.prepareLeasedEvent(core, event, &.{}, 1000));
    const after = try temporary.dir.readFileAlloc(std.testing.io, storage.name, std.testing.allocator, .unlimited);
    defer std.testing.allocator.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
    try ManagedCoreFixture.requireLeasedDirectCloseRefusal(core);
    try core.discardLeasedCold();
    closed = true;
    // Genuine cold reconstruction gives a new bounded creator lifetime. It
    // does not reuse any consumed scope or alter an old plan's acquisition.
    const cold = try ManagedCore.createLeasedCold(std.testing.allocator, std.testing.io, inputs, .{ .mode = .recover, .storage = storage }, binding);
    defer cold.discardLeasedCold() catch @panic("World budget cold cleanup");
    const plan = try ManagedCoreFixture.prepareLeasedEvent(cold, event, &.{}, 1000);
    var consumed = false;
    defer if (!consumed) ManagedCoreFixture.abortLeasedEvent(cold, plan) catch @panic("World budget cold plan cleanup");
    const accepted = try ManagedCoreFixture.commitLeasedEvent(cold, plan);
    consumed = true;
    try std.testing.expect(accepted != null);
}

test "managed leased core: bound prepare allocation failures retain original WAL and refund the actual World and Services custody" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try managedLeasedTestDirectory(temporary.dir);
    var identity = try node_identity.fromSeed(@splat(0x57), "leased-world-oom");
    defer identity.deinit();
    var resolver = try rdns.Resolver.initConfigured(std.testing.allocator, std.testing.io, .{});
    defer resolver.deinit();
    const binding: RuntimeCreatedBindings = .{ .rdns = &resolver, .dnsbl = null, .mail = null, .webpush = null };
    const storage: delivery_authority.ProtectedStorage = .{ .dir = temporary.dir, .name = "world-oom.wal" };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = std.math.maxInt(usize) });
    const core = try ManagedCore.createLeasedCold(failing.allocator(), std.testing.io, managedLeasedTestInputs(&identity, storage.name), .{ .mode = .provision, .storage = storage }, binding);
    defer core.discardLeasedCold() catch @panic("World prepare OOM cleanup");
    // This branch is genuinely unpublished: no other caller can mutate the
    // source allocator while the creator induces and disarms each failure.
    defer {
        failing.fail_index = std.math.maxInt(usize);
    }
    const before = try temporary.dir.readFileAlloc(std.testing.io, storage.name, std.testing.allocator, .unlimited);
    defer std.testing.allocator.free(before);
    var public_key: crypto_sign.PublicKey = undefined;
    var signature: crypto_sign.Signature = undefined;
    var event: oper_event.SignedOperEventV2 = .{ .category = @backingInt(event_spine.EventCategory.service), .severity = @backingInt(event_spine.EventSeverity.warn), .origin_node = identity.shortId(), .hlc = 1000 << 16, .origin_server = "leased.core.test", .subject = "scope allocation", .message = "all fallible source preparation" };
    try oper_event.stampOrigin(&event, &identity.sign_kp, &public_key, &signature);
    var induced: usize = 0;
    var succeeded = false;
    for (0..512) |index| {
        failing.fail_index = failing.alloc_index + index;
        failing.has_induced_failure = false;
        const result = ManagedCoreFixture.prepareLeasedEvent(core, event, &.{.{ .url = "https://delivery.example.test/world", .secret = "retained source output" }}, 1000);
        failing.fail_index = std.math.maxInt(usize);
        if (result) |plan| {
            var consumed = false;
            defer if (!consumed) ManagedCoreFixture.abortLeasedEvent(core, plan) catch @panic("World OOM normal plan cleanup");
            try std.testing.expect(!failing.has_induced_failure);
            try ManagedCoreFixture.abortLeasedEvent(core, plan);
            consumed = true;
            succeeded = true;
            break;
        } else |err| {
            if (err != error.OutOfMemory) return err;
            try std.testing.expect(failing.has_induced_failure);
            induced += 1;
            try std.testing.expect(managedBacking(core).leased_active_scope == null);
            // Genuine original source validation takes its actual Services
            // mutex; leaked transaction custody would refuse this operation.
            try ManagedCoreFixture.requireLeasedDirectCloseRefusal(core);
            const unchanged = try temporary.dir.readFileAlloc(std.testing.io, storage.name, std.testing.allocator, .unlimited);
            defer std.testing.allocator.free(unchanged);
            try std.testing.expectEqualSlices(u8, before, unchanged);
        }
    }
    try std.testing.expect(induced != 0 and succeeded);
    const after = try temporary.dir.readFileAlloc(std.testing.io, storage.name, std.testing.allocator, .unlimited);
    defer std.testing.allocator.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
}

test "managed leased core: real other caller holding fresh World refuses before retained Services mutex and joins before cold cancellation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try managedLeasedTestDirectory(temporary.dir);
    var identity = try node_identity.fromSeed(@splat(0x58), "leased-world-caller");
    defer identity.deinit();
    var resolver = try rdns.Resolver.initConfigured(std.testing.allocator, std.testing.io, .{});
    defer resolver.deinit();
    const binding: RuntimeCreatedBindings = .{ .rdns = &resolver, .dnsbl = null, .mail = null, .webpush = null };
    const storage: delivery_authority.ProtectedStorage = .{ .dir = temporary.dir, .name = "world-caller.wal" };
    const core = try ManagedCore.createLeasedCold(std.testing.allocator, std.testing.io, managedLeasedTestInputs(&identity, storage.name), .{ .mode = .provision, .storage = storage }, binding);
    defer core.discardLeasedCold() catch @panic("World caller Core cleanup");
    const before = try temporary.dir.readFileAlloc(std.testing.io, storage.name, std.testing.allocator, .unlimited);
    defer std.testing.allocator.free(before);
    var public_key: crypto_sign.PublicKey = undefined;
    var signature: crypto_sign.Signature = undefined;
    var event: oper_event.SignedOperEventV2 = .{ .category = @backingInt(event_spine.EventCategory.service), .severity = @backingInt(event_spine.EventSeverity.warn), .origin_node = identity.shortId(), .hlc = 1000 << 16, .origin_server = "leased.core.test", .subject = "World caller", .message = "original candidate stays retained" };
    try oper_event.stampOrigin(&event, &identity.sign_kp, &public_key, &signature);
    const plan = try ManagedCoreFixture.prepareLeasedEvent(core, event, &.{}, 1000);
    var interrupted = false;
    var consumed = false;
    defer if (!consumed) {
        if (interrupted) core.cancelLeasedColdPreparation() catch @panic("interrupted caller candidate cleanup") else ManagedCoreFixture.abortLeasedEvent(core, plan) catch @panic("caller candidate cleanup");
    };
    try ManagedCoreFixture.releaseLeasedEventWorld(core, plan);
    interrupted = true;
    const Caller = struct {
        core: *ManagedCore,
        plan: *delivery_authority.Prepared,
        returned: std.Io.Event = .unset,
        failure: ?anyerror = null,
        fn run(self: *@This()) void {
            std.testing.expectError(error.WorldScopeWrongCaller, self.core.cancelLeasedColdPreparation()) catch |err| {
                self.failure = err;
                self.returned.set(std.testing.io);
                return;
            };
            ManagedCoreFixture.requireLeasedFreshWorldLoanRefusal(self.core, self.plan) catch |err| {
                self.failure = err;
            };
            self.returned.set(std.testing.io);
        }
    };
    var caller: Caller = .{ .core = core, .plan = plan };
    const thread = try std.Thread.spawn(.{}, Caller.run, .{&caller});
    // Failure must never unwind and free a live caller or blindly join a
    // World→Services deadlock. A regression fails this process at the bound.
    caller.returned.waitTimeout(std.testing.io, .{ .deadline = managedStopTestDeadline() }) catch
        @panic("fresh World caller did not return before the actual join bound");
    thread.join();
    if (caller.failure) |err| return err;
    try std.testing.expectError(error.SourceBorrowed, core.discardLeasedCold());
    const retained = try temporary.dir.readFileAlloc(std.testing.io, storage.name, std.testing.allocator, .unlimited);
    defer std.testing.allocator.free(retained);
    try std.testing.expectEqualSlices(u8, before, retained);
    try core.cancelLeasedColdPreparation();
    consumed = true;
    const after = try temporary.dir.readFileAlloc(std.testing.io, storage.name, std.testing.allocator, .unlimited);
    defer std.testing.allocator.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
    try ManagedCoreFixture.requireLeasedDirectCloseRefusal(core);
}

const ManagedLeasedDiskTestCut = if (builtin.is_test) struct {
    const row_keys = [_][]const u8{ "oda\x00esg2", "oda\x00oeh1", "oda\x00deliveries", "oda\x00head" };
    rows: [4][]u8,
    wal: []u8,

    fn capture(storage: delivery_authority.ProtectedStorage) !@This() {
        const allocator = std.testing.allocator;
        const wal = try storage.dir.readFileAlloc(std.testing.io, storage.name, allocator, .unlimited);
        errdefer allocator.free(wal);
        var inspection = try services_mod.OroStore.openReadOnlyWithConfig(allocator, std.testing.io, storage.dir, storage.name, .{ .changefeed_capacity = 0 });
        defer inspection.deinit();
        var rows: [4][]u8 = undefined;
        var count: usize = 0;
        errdefer for (rows[0..count]) |row| allocator.free(row);
        for (row_keys, 0..) |key, index| {
            rows[index] = try allocator.dupe(u8, inspection.get(.props, key) orelse return error.MissingLeasedState);
            count += 1;
        }
        return .{ .rows = rows, .wal = wal };
    }
    fn deinit(self: *@This()) void {
        for (self.rows) |row| {
            std.crypto.secureZero(u8, row);
            std.testing.allocator.free(row);
        }
        std.crypto.secureZero(u8, self.wal);
        std.testing.allocator.free(self.wal);
    }
    fn expectUnchanged(self: *const @This(), storage: delivery_authority.ProtectedStorage) !void {
        var actual = try capture(storage);
        defer actual.deinit();
        try std.testing.expectEqualSlices(u8, self.wal, actual.wal);
        for (self.rows, actual.rows) |expected, row| try std.testing.expectEqualSlices(u8, expected, row);
    }
} else struct {};

test "managed leased core: actual final valid World acquisition permits cold-only cancellation after real exhaustion and preserves strict cold state" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try managedLeasedTestDirectory(temporary.dir);
    var identity = try node_identity.fromSeed(@splat(0x59), "leased-world-final");
    defer identity.deinit();
    var resolver = try rdns.Resolver.initConfigured(std.testing.allocator, std.testing.io, .{});
    defer resolver.deinit();
    const binding: RuntimeCreatedBindings = .{ .rdns = &resolver, .dnsbl = null, .mail = null, .webpush = null };
    const storage: delivery_authority.ProtectedStorage = .{ .dir = temporary.dir, .name = "world-final.wal" };
    const inputs = managedLeasedTestInputs(&identity, storage.name);
    const core = try ManagedCore.createLeasedCold(std.testing.allocator, std.testing.io, inputs, .{ .mode = .provision, .storage = storage }, binding);
    var closed = false;
    defer if (!closed) core.discardLeasedCold() catch @panic("final World Core cleanup");
    const b = managedBacking(core);
    const original = try b.leased_authority.?.observe();
    var before = try ManagedLeasedDiskTestCut.capture(storage);
    defer before.deinit();
    try ManagedCoreFixture.seedFinalLeasedWorldAcquisition(core);
    var public_key: crypto_sign.PublicKey = undefined;
    var signature: crypto_sign.Signature = undefined;
    var event: oper_event.SignedOperEventV2 = .{ .category = @backingInt(event_spine.EventCategory.service), .severity = @backingInt(event_spine.EventSeverity.warn), .origin_node = identity.shortId(), .hlc = 1000 << 16, .origin_server = "leased.core.test", .subject = "final source scope", .message = "retained candidate at final acquisition" };
    try oper_event.stampOrigin(&event, &identity.sign_kp, &public_key, &signature);
    const plan = try ManagedCoreFixture.prepareLeasedEvent(core, event, &.{.{ .url = "https://delivery.example.test/final", .secret = "uncommitted final output" }}, 1000);
    var interrupted = false;
    var consumed = false;
    defer if (!consumed) {
        if (interrupted) core.cancelLeasedColdPreparation() catch @panic("final interrupted candidate cleanup") else ManagedCoreFixture.abortLeasedEvent(core, plan) catch @panic("final candidate cleanup");
    };
    const world = &b.server.?.world;
    const original_scope = b.leased_active_scope.?;
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), original_scope.acquisition);
    try std.testing.expect(!world.lock.exclusive_generation_exhausted.load(.acquire));
    try std.testing.expectError(error.WorldAcquisitionNotInterrupted, core.cancelLeasedColdPreparation());
    try before.expectUnchanged(storage);
    try ManagedCoreFixture.releaseLeasedEventWorld(core, plan);
    interrupted = true;

    // This actual CAS acquisition is later than the final valid captured
    // scope, even though the generation can no longer advance beyond MAX.
    world.lockWrite();
    var exhausted_world_held = true;
    defer if (exhausted_world_held) world.unlockWrite();
    try std.testing.expect(world.lock.exclusive_generation_exhausted.load(.acquire));
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), world.lock.exclusive_generation.load(.acquire));
    try std.testing.expectError(error.ExclusiveAcquisitionExhausted, plan.commit());
    try std.testing.expectError(error.ExclusiveAcquisitionExhausted, plan.abort());
    try std.testing.expect(b.leased_active_scope == original_scope and !original_scope.consumed);
    try std.testing.expectError(error.SourceBorrowed, core.discardLeasedCold());
    try before.expectUnchanged(storage);
    try core.cancelLeasedColdPreparation();
    consumed = true;
    try std.testing.expect(b.leased_active_scope == null and original_scope.consumed);
    world.unlockWrite();
    exhausted_world_held = false;
    try before.expectUnchanged(storage);
    // Source validation tries the original private Services mutex and checks
    // all leaf custody; successful validation proves terminal refund occurred.
    try ManagedCoreFixture.requireLeasedDirectCloseRefusal(core);
    try std.testing.expectError(error.ConsumedPlan, plan.commit());
    try std.testing.expectError(error.ConsumedPlan, plan.abort());
    try std.testing.expectError(error.ExclusiveAcquisitionExhausted, ManagedCoreFixture.prepareLeasedEvent(core, event, &.{}, 1000));
    try std.testing.expect(world.lock.exclusive_generation_exhausted.load(.acquire));
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), world.lock.exclusive_generation.load(.acquire));
    try before.expectUnchanged(storage);
    const retained = try b.leased_authority.?.observe();
    try std.testing.expectEqual(original.generation, retained.generation);
    try std.testing.expectEqual(original.poisoned, retained.poisoned);
    try std.testing.expectEqual(@as(u64, 0), retained.max_accepted_hlc);
    try std.testing.expectEqual(@as(usize, 0), retained.pending_deliveries);
    try core.discardLeasedCold();
    closed = true;
    try before.expectUnchanged(storage);

    // A different, genuine strict cold owner authenticates the original head.
    // The canceled signed identity was never consumed by the old source.
    const cold = try ManagedCore.createLeasedCold(std.testing.allocator, std.testing.io, inputs, .{ .mode = .recover, .storage = storage }, binding);
    defer cold.discardLeasedCold() catch @panic("final World strict cold cleanup");
    const recovered = try managedBacking(cold).leased_authority.?.observe();
    try std.testing.expectEqualSlices(u8, &original.logical_store_id, &recovered.logical_store_id);
    try std.testing.expectEqualSlices(u8, &original.logical_store_epoch, &recovered.logical_store_epoch);
    try std.testing.expectEqual(original.generation + 1, recovered.generation);
    try std.testing.expectEqual(original.poisoned, recovered.poisoned);
    try std.testing.expectEqual(@as(u64, 0), recovered.max_accepted_hlc);
    try std.testing.expectEqual(@as(usize, 0), recovered.pending_deliveries);
    const retry = try ManagedCoreFixture.prepareLeasedEvent(cold, event, &.{}, 1000);
    var retried = false;
    defer if (!retried) ManagedCoreFixture.abortLeasedEvent(cold, retry) catch @panic("final World cold retry cleanup");
    const id = try ManagedCoreFixture.commitLeasedEvent(cold, retry);
    retried = true;
    try std.testing.expect(id != null);
}

fn managedLeasedRegisteredChannelSameLaneTest(core: *ManagedCore, event: oper_event.SignedOperEventV2, storage: delivery_authority.ProtectedStorage, before: *const ManagedLeasedDiskTestCut) !void {
    const b = managedBacking(core);
    const world = &b.server.?.world;
    const candidate = try ManagedCoreFixture.prepareLeasedEvent(core, event, &.{}, 1000);
    var candidate_consumed = false;
    defer {
        if (!candidate_consumed) candidate.abort() catch |err| {
            std.debug.print("successor stage candidate cleanup: {s}\n", .{@errorName(err)});
        };
        world.unlockWrite();
    }
    const source = b.leased_active_scope.?;
    const scope: *ManagedLeasedWorldScope = @ptrCast(source);
    const channel = try world.prepareRegisteredChannel("#original", true);
    defer channel.abort();
    // No binding has occurred: actual active World custody alone must fence
    // the original event before either commit or ordinary abort touches WAL.
    try std.testing.expect(source.registered_channel_stage == null);
    try std.testing.expectError(error.ChannelStageScopeMismatch, channel.requireColdCancellation(scope));
    try std.testing.expectError(error.ChannelStageActive, candidate.commit());
    try std.testing.expectError(error.ChannelStageActive, candidate.abort());
    try before.expectUnchanged(storage);
    try channel.bindOriginalCoreScope(scope);
    channel.abort();
    const successor = try world.prepareRegisteredChannel("#successor", true);
    defer successor.abort();
    try std.testing.expect(successor != channel and source.registered_channel_stage == channel);
    try std.testing.expectError(error.ChannelStageScopeMismatch, successor.requireColdCancellation(scope));
    // The source-recorded identity is retired, but a genuine same-lane
    // successor still cannot be left behind by consuming this event Scope.
    try std.testing.expectError(error.ChannelStageActive, candidate.commit());
    try std.testing.expectError(error.ChannelStageActive, candidate.abort());
    try std.testing.expectError(error.ChannelStageActive, scope.requireNoActiveRegisteredChannelStage());
    try std.testing.expectError(error.ChannelStageAlreadyBound, successor.bindOriginalCoreScope(scope));
    try std.testing.expectError(error.ChannelStageScopeMismatch, successor.requireColdCancellation(scope));
    try std.testing.expect(b.leased_active_scope == source and !source.consumed);
    try before.expectUnchanged(storage);
    successor.abort();
    try candidate.abort();
    candidate_consumed = true;
    try std.testing.expect(source.consumed and b.leased_active_scope == null);
    try world.requireNoActiveRegisteredChannelStage();
    try std.testing.expectEqual(@as(usize, 0), world.channelCount());
    try before.expectUnchanged(storage);
}

fn managedLeasedRegisteredChannelColdTest(exhaustion: bool) !void {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try managedLeasedTestDirectory(temporary.dir);
    var identity = try node_identity.fromSeed(@splat(0x5a), "leased-channel-source");
    defer identity.deinit();
    var resolver = try rdns.Resolver.initConfigured(std.testing.allocator, std.testing.io, .{});
    defer resolver.deinit();
    const binding: RuntimeCreatedBindings = .{ .rdns = &resolver, .dnsbl = null, .mail = null, .webpush = null };
    const storage: delivery_authority.ProtectedStorage = .{ .dir = temporary.dir, .name = "channel-source.wal" };
    const inputs = managedLeasedTestInputs(&identity, storage.name);
    const core = try ManagedCore.createLeasedCold(std.testing.allocator, std.testing.io, inputs, .{ .mode = .provision, .storage = storage }, binding);
    var closed = false;
    defer if (!closed) core.discardLeasedCold() catch |err| {
        std.debug.print("channel source Core cleanup: {s}\n", .{@errorName(err)});
    };
    const b = managedBacking(core);
    const world = &b.server.?.world;
    const original = try b.leased_authority.?.observe();
    var before = try ManagedLeasedDiskTestCut.capture(storage);
    defer before.deinit();
    if (exhaustion) try ManagedCoreFixture.seedFinalLeasedWorldAcquisition(core);
    var public_key: crypto_sign.PublicKey = undefined;
    var signature: crypto_sign.Signature = undefined;
    var event: oper_event.SignedOperEventV2 = .{ .category = @backingInt(event_spine.EventCategory.service), .severity = @backingInt(event_spine.EventSeverity.warn), .origin_node = identity.shortId(), .hlc = 1000 << 16, .origin_server = "leased.core.test", .subject = "channel source custody", .message = "uncommitted source scope" };
    try oper_event.stampOrigin(&event, &identity.sign_kp, &public_key, &signature);
    if (!exhaustion) try managedLeasedRegisteredChannelSameLaneTest(core, event, storage, &before);
    // An actual leaf candidate retains the genuine issued Scope and original
    // Services mutex. This control is not a channel WAL transaction receipt.
    const candidate = try ManagedCoreFixture.prepareLeasedEvent(core, event, &.{}, 1000);
    var world_held = true;
    var interrupted = false;
    var candidate_consumed = false;
    defer {
        if (!candidate_consumed) {
            if (interrupted) {
                if (!world_held) {
                    world.lockWrite();
                    world_held = true;
                }
                core.cancelLeasedColdPreparation() catch |err| {
                    std.debug.print("channel source cold candidate cleanup: {s}\n", .{@errorName(err)});
                };
            } else candidate.abort() catch |err| {
                std.debug.print("channel source candidate cleanup: {s}\n", .{@errorName(err)});
            };
        }
        if (world_held) world.unlockWrite();
    }
    const source = b.leased_active_scope.?;
    const scope: *ManagedLeasedWorldScope = @ptrCast(source);
    const next_oid = world.next_oid;
    const channel = try world.prepareRegisteredChannel("#source", true);
    var channel_retired = false;
    defer if (!channel_retired) {
        if (interrupted) {
            if (!world_held) {
                world.lockWrite();
                world_held = true;
            }
            channel.abortForColdCore(scope) catch |err| {
                std.debug.print("channel source cold World cleanup: {s}\n", .{@errorName(err)});
            };
        } else channel.abort();
    };
    try channel.bindOriginalCoreScope(scope);
    try std.testing.expect(source.registered_channel_stage == channel);
    try channel.requireReady();
    try std.testing.expect(!world.channelExists("#source") and world.rcu_channels == null);
    try std.testing.expectEqual(next_oid, world.next_oid);
    try std.testing.expectError(error.ChannelStageActive, candidate.commit());
    try std.testing.expectError(error.ChannelStageActive, candidate.abort());
    try std.testing.expectError(error.WorldAcquisitionNotInterrupted, channel.requireColdCancellation(scope));
    try before.expectUnchanged(storage);

    // A real independently issued World stage cannot claim this Core scope,
    // even while both actual write locks belong to the same creator.
    {
        var foreign = world_model.World.init(std.testing.allocator);
        defer foreign.deinit();
        foreign.lockWrite();
        defer foreign.unlockWrite();
        const foreign_channel = try foreign.prepareRegisteredChannel("#foreign", true);
        defer foreign_channel.abort();
        try std.testing.expectError(error.ChannelStageSourceMismatch, foreign_channel.bindOriginalCoreScope(scope));
        try std.testing.expectError(error.ChannelStageScopeMismatch, foreign_channel.requireColdCancellation(scope));
        try foreign_channel.requireReady();
        try std.testing.expect(source.registered_channel_stage == channel);
    }

    try ManagedCoreFixture.releaseLeasedEventWorld(core, candidate);
    world_held = false;
    interrupted = true;
    try std.testing.expectError(error.ExclusiveLockNotHeldByCaller, channel.requireReady());
    world.lockWrite();
    world_held = true;
    const ordinary_refusal: anyerror = if (exhaustion) error.ExclusiveAcquisitionExhausted else error.ExclusiveAcquisitionChanged;
    try std.testing.expectError(ordinary_refusal, channel.requireReady());
    try std.testing.expectError(ordinary_refusal, candidate.commit());
    try std.testing.expectError(ordinary_refusal, candidate.abort());
    // The cold leaf selector cannot consume its Scope while the exact bound
    // World stage is still active. Refusal precedes batch abort or retirement.
    try std.testing.expectError(error.ChannelStageActive, core.cancelLeasedColdPreparation());
    try std.testing.expectError(error.SourceBorrowed, core.discardLeasedCold());
    try channel.requireOriginalWorld(world, source.creator, source.acquisition);
    try std.testing.expect(b.leased_active_scope == source and !source.consumed);
    try before.expectUnchanged(storage);
    try channel.abortForColdCore(scope);
    channel_retired = true;
    try world.requireNoActiveRegisteredChannelStage();
    try std.testing.expect(!world.channelExists("#source") and world.rcu_channels == null);
    try std.testing.expectEqual(next_oid, world.next_oid);
    try std.testing.expectError(error.ConsumedChannelStage, channel.requireReady());
    try core.cancelLeasedColdPreparation();
    candidate_consumed = true;
    try std.testing.expect(source.consumed and b.leased_active_scope == null);
    world.unlockWrite();
    world_held = false;
    try before.expectUnchanged(storage);
    try ManagedCoreFixture.requireLeasedDirectCloseRefusal(core);
    try std.testing.expectError(error.ConsumedPlan, candidate.commit());
    try std.testing.expectError(error.ConsumedPlan, candidate.abort());
    if (exhaustion) {
        try std.testing.expect(world.lock.exclusive_generation_exhausted.load(.acquire));
        try std.testing.expectError(error.ExclusiveAcquisitionExhausted, ManagedCoreFixture.prepareLeasedEvent(core, event, &.{}, 1000));
    }
    try before.expectUnchanged(storage);
    try core.discardLeasedCold();
    closed = true;
    try before.expectUnchanged(storage);

    const cold = try ManagedCore.createLeasedCold(std.testing.allocator, std.testing.io, inputs, .{ .mode = .recover, .storage = storage }, binding);
    defer cold.discardLeasedCold() catch @panic("channel source strict cold cleanup");
    const cold_b = managedBacking(cold);
    const recovered = try cold_b.leased_authority.?.observe();
    try std.testing.expectEqualSlices(u8, &original.logical_store_id, &recovered.logical_store_id);
    try std.testing.expectEqualSlices(u8, &original.logical_store_epoch, &recovered.logical_store_epoch);
    try std.testing.expectEqual(original.generation + 1, recovered.generation);
    try std.testing.expectEqual(original.poisoned, recovered.poisoned);
    try std.testing.expectEqual(@as(u64, 0), recovered.max_accepted_hlc);
    try std.testing.expectEqual(@as(usize, 0), recovered.pending_deliveries);
    try std.testing.expectEqual(@as(usize, 0), cold_b.server.?.world.channelCount());
}

test "managed leased core: exact bound World channel stage fences event WAL and cold selector through real interruption and MAX exhaustion" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    try managedLeasedRegisteredChannelColdTest(false);
    try managedLeasedRegisteredChannelColdTest(true);
    try managedLeasedRegisteredChannelFirstTest();
}

fn managedLeasedRegisteredChannelFirstTest() !void {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try managedLeasedTestDirectory(temporary.dir);
    var identity = try node_identity.fromSeed(@splat(0x5b), "leased-channel-first");
    defer identity.deinit();
    var resolver = try rdns.Resolver.initConfigured(std.testing.allocator, std.testing.io, .{});
    defer resolver.deinit();
    const binding: RuntimeCreatedBindings = .{ .rdns = &resolver, .dnsbl = null, .mail = null, .webpush = null };
    const storage: delivery_authority.ProtectedStorage = .{ .dir = temporary.dir, .name = "channel-first.wal" };
    const inputs = managedLeasedTestInputs(&identity, storage.name);
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = std.math.maxInt(usize) });
    const core = try ManagedCore.createLeasedCold(failing.allocator(), std.testing.io, inputs, .{ .mode = .provision, .storage = storage }, binding);
    defer {
        failing.fail_index = std.math.maxInt(usize);
        core.discardLeasedCold() catch |err| {
            std.debug.print("stage-first Core cleanup: {s}\n", .{@errorName(err)});
        };
    }
    const b = managedBacking(core);
    const world = &b.server.?.world;
    var before = try ManagedLeasedDiskTestCut.capture(storage);
    defer before.deinit();
    var public_key: crypto_sign.PublicKey = undefined;
    var signature: crypto_sign.Signature = undefined;
    var event: oper_event.SignedOperEventV2 = .{ .category = @backingInt(event_spine.EventCategory.service), .severity = @backingInt(event_spine.EventSeverity.warn), .origin_node = identity.shortId(), .hlc = 1000 << 16, .origin_server = "leased.core.test", .subject = "stage-first admission", .message = "no funded event candidate" };
    try oper_event.stampOrigin(&event, &identity.sign_kp, &public_key, &signature);
    var invalid = event;
    invalid.origin_server = "foreign.core.test";
    world.lockWrite();
    var world_held = true;
    defer if (world_held) world.unlockWrite();
    const channel = try world.prepareRegisteredChannel("#first", true);
    defer channel.abort();
    const allocations = failing.alloc_index;
    // Every armed point remains untouched: source refusal precedes Scope
    // allocation, event validation/candidate construction and Loan entry.
    for (0..8) |offset| {
        failing.fail_index = allocations + offset;
        try std.testing.expectError(error.ChannelStageActive, b.leased_authority.?.prepareEvent(invalid, &.{}, 1000, &b.owned_identity.?.sign_kp));
        try std.testing.expectError(error.ChannelStageActive, b.leased_authority.?.prepareEvent(event, &.{}, 1000, &b.owned_identity.?.sign_kp));
        var scratch: [1024]u8 = undefined;
        try std.testing.expectError(error.ChannelStageActive, b.leased_loan.?.registerAccount("blocked", "source-password", &scratch));
        try std.testing.expectEqual(allocations, failing.alloc_index);
        try std.testing.expect(!failing.has_induced_failure);
        try std.testing.expect(b.leased_active_scope == null and b.leased_scope_tokens == null and b.leased_scope_count == 0);
        try channel.requireReady();
        try before.expectUnchanged(storage);
    }
    failing.fail_index = std.math.maxInt(usize);
    channel.abort();
    try world.requireNoActiveRegisteredChannelStage();
    try std.testing.expectEqual(@as(usize, 0), world.channelCount());
    world.unlockWrite();
    world_held = false;
    // This genuine original validation takes the private Services mutex and
    // confirms no refused Loan/event call left transaction or entry custody.
    try ManagedCoreFixture.requireLeasedDirectCloseRefusal(core);
    try before.expectUnchanged(storage);
}

const ManagedStopTest = if (builtin.is_test) struct {
    resolver: ?*rdns.Resolver = null,
    core: ?*ManagedCore = null,
    graph: ?reactor_pool_mod.runtime_start_gate.Created = null,
    run: reactor_pool_mod.RunFlag = .init(true),
    inline_thread: ?std.Thread = null,
    inline_invocation: ?*ManagedInlineInvocation = null,
    inline_custody: ?*ManagedInlineCustody = null,
    inline_error: ?anyerror = null,

    fn init(self: *@This(), shards: u16, fail_spawn: ?usize) !void {
        return self.initWithMedia(shards, fail_spawn, false);
    }
    fn initWithMedia(self: *@This(), shards: u16, fail_spawn: ?usize, media: bool) !void {
        return self.initWithInputs(.{
            .config = .{ .host = "127.0.0.1", .port = 0, .num_shards = shards, .max_clients = 16, .webhook_enabled = true, .crypto_io = std.testing.io, .media_enabled = media, .media_port = 0, .native_media_port = 0, .media_dtls_srtp = false, .media_dtls13 = false },
            .parsed = .{},
        }, fail_spawn);
    }
    fn initWithInputs(self: *@This(), inputs: ManagedCoreInputs, fail_spawn: ?usize) !void {
        const a = std.testing.allocator;
        self.* = .{};
        errdefer self.deinit() catch |cleanup_error| {
            std.debug.print("managed core fixture cleanup after init failure: {s}\n", .{@errorName(cleanup_error)});
        };
        const resolver = try a.create(rdns.Resolver);
        errdefer if (self.resolver == null) a.destroy(resolver);
        resolver.* = try rdns.Resolver.initConfigured(a, std.testing.io, .{});
        self.resolver = resolver;
        self.core = try ManagedCore.createCold(a, std.testing.io, inputs, .{ .rdns = resolver, .dnsbl = null, .mail = null, .webpush = null });
        try self.core.?.prepareColdResources(&self.run);
        self.graph = try self.core.?.createGraphControl(a, null);
        if (fail_spawn) |index| reactor_pool_mod.runtime_start_gate.Fixture.failSpawn(self.graph.?.control, index);
        try self.core.?.prepareWorkers(self.graph.?.control, self.graph.?.view);
        try self.graph.?.control.awaitAllParked(std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromMilliseconds(5000) }));
        try self.core.?.requirePrepared();
    }
    fn publish(self: *@This()) void {
        self.core.?.publishPrepared(self.graph.?.control, self.graph.?.view);
        self.graph.?.control.releaseAll();
    }
    fn inlineMain(self: *@This()) void {
        self.inline_invocation.?.run() catch |err| {
            self.inline_error = err;
        };
    }
    fn awaitActivated(self: *@This()) !void {
        const deadline = platform.monotonicMillis() + 5000;
        while (true) {
            self.core.?.requireActivated() catch {
                if (platform.monotonicMillis() >= deadline) return error.TestActivationTimeout;
                try std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake);
                continue;
            };
            return;
        }
    }
    fn deinit(self: *@This()) !void {
        const deadline = managedStopTestDeadline();
        if (self.graph) |graph| {
            if (graph.view.inspect().phase != .released) graph.control.cancelAllAndJoin() else if (managedBacking(self.core.?).phase != .detached) {
                try self.core.?.requestProducerStopAndWake(graph.control);
                try self.core.?.joinProducers(graph.control, deadline);
                const deadline_ms = try checkedMonotonicDeadlineMillis(5000);
                try self.core.?.requestReactorStopAndWake(graph.control, deadline_ms);
                try graph.control.joinAllUntil(deadline);
            }
            if (self.inline_thread) |thread| {
                while (!managedBacking(self.core.?).inline_invocation.returned.load(.acquire)) {
                    if (std.Io.Clock.Timestamp.compare(std.Io.Clock.Timestamp.now(std.testing.io, .awake), .gte, deadline)) return error.Timeout;
                    try std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake);
                }
                thread.join();
                self.inline_thread = null;
            }
            if (self.inline_custody) |custody| {
                if (managedBacking(self.core.?).inline_invocation.returned.load(.acquire)) try custody.releaseAfterReturn() else try custody.cancelUncalled();
                self.inline_custody = null;
                self.inline_invocation = null;
            }
            try self.core.?.detachAfterJoined();
            if (graph.view.inspect().phase == .released) try self.core.?.finishStoppedRetirement(deadline);
        }
        if (self.core) |core| core.destroyDetached();
        if (self.resolver) |resolver| {
            resolver.deinit();
            std.testing.allocator.destroy(resolver);
        }
        if (self.graph) |graph| graph.control.destroyJoined();
        self.core = null;
        self.resolver = null;
        self.graph = null;
    }
} else struct {};

test "managed core: original policy and install seals normalize before actual Services and live IRC" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd and builtin.os.tag != .windows) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, temporary.dir, "core-policy.wal");
    defer store.deinit();
    var identity = try node_identity.fromSeed(@splat(0x32), "core-policy");
    defer identity.deinit();
    var fixture: ManagedStopTest = .{};
    try fixture.initWithInputs(.{
        .config = .{ .host = "127.0.0.1", .port = 0, .num_shards = 2, .max_clients = 16, .server_name = "", .node_id = 999, .node_identity = &identity, .sasl_enabled = true, .crypto_io = std.testing.io },
        .parsed = .{ .sasl = .{ .enabled = true, .account_db = "core-policy.wal" } },
        .accounts = .{ .store = &store },
    }, null);
    defer fixture.deinit() catch |err| std.debug.panic("core policy fixture cleanup: {s}", .{@errorName(err)});
    const b = managedBacking(fixture.core.?);
    try std.testing.expectEqual(identity.shortId(), b.server.?.config.node_id);
    try std.testing.expectEqualStrings(server_name, b.server.?.serverName());
    try std.testing.expect(!disabledFeaturePresent(b.server.?.config.disabled_features, "accounts"));
    try std.testing.expect(disabledFeaturePresent(b.server.?.config.disabled_features, "webhook"));

    const original_graph = fixture.graph.?.view.inspect();
    const original_rounds = b.parsed.accounts.pbkdf2_rounds;
    b.parsed.accounts.pbkdf2_rounds += 1;
    var restored = false;
    defer if (!restored) {
        b.parsed.accounts.pbkdf2_rounds = original_rounds;
    };
    try std.testing.expectError(error.ConfiguredOwnerMismatch, fixture.core.?.requirePrepared());
    try std.testing.expect(std.meta.eql(original_graph, fixture.graph.?.view.inspect()));
    b.parsed.accounts.pbkdf2_rounds = original_rounds;
    restored = true;
    try fixture.core.?.requirePrepared();

    // A distinct genuine Core's install record must not authorize this graph,
    // even when the original runtime policy and source bindings are unchanged.
    var other: ManagedStopTest = .{};
    try other.init(2, null);
    defer other.deinit() catch |err| std.debug.panic("foreign core fixture cleanup: {s}", .{@errorName(err)});
    const original_install = b.install_seal;
    b.install_seal = managedBacking(other.core.?).install_seal;
    var install_restored = false;
    defer if (!install_restored) {
        b.install_seal = original_install;
    };
    try std.testing.expectError(error.ConfiguredOwnerMismatch, fixture.core.?.requirePrepared());
    try std.testing.expect(std.meta.eql(original_graph, fixture.graph.?.view.inspect()));
    b.install_seal = original_install;
    install_restored = true;
    try fixture.core.?.requirePrepared();

    fixture.publish();
    try fixture.awaitActivated();
    var client = try ManagedTestClient.init((try fixture.core.?.observe()).bound_port);
    defer client.deinit();
    try client.write("NICK PolicyProof\r\nUSER policy 0 * :Policy proof\r\n");
    try client.wait(" 001 PolicyProof ");
    try expectContains(client.written(), ":onyx.local 001 PolicyProof ");
    client.reset();
    try client.write("PING :original-policy-live\r\n");
    try client.wait("original-policy-live");
    try expectContains(client.written(), "PONG");
}

test "managed core: inconsistent actual full key refuses before occupied listener acquisition" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd and builtin.os.tag != .windows) return error.SkipZigTest;
    const listener = if (comptime builtin.os.tag == .windows) blk: {
        const fd = try reuseport.createWindowsListener("127.0.0.1", 0, 16);
        errdefer closeFd(fd);
        break :blk BoundTcp{ .fd = fd, .port = try socketPort(fd) };
    } else try bindLoopback(true);
    defer closeListenerFd(listener.fd);
    var resolver = try rdns.Resolver.initConfigured(std.testing.allocator, std.testing.io, .{});
    defer resolver.deinit();
    var identity = try node_identity.fromSeed(@splat(0x41), "core-key-proof");
    defer identity.deinit();
    const original_node = identity.node_id;
    identity.node_id[0] ^= 1;
    const input: ManagedCoreInputs = .{
        .config = .{ .host = "127.0.0.1", .port = listener.port, .max_clients = 16, .node_identity = &identity, .crypto_io = std.testing.io },
        .parsed = .{},
    };
    const binding: RuntimeCreatedBindings = .{ .rdns = &resolver, .dnsbl = null, .mail = null, .webpush = null };
    try std.testing.expectError(error.InvalidManagedIdentity, ManagedCore.createCold(std.testing.allocator, std.testing.io, input, binding));
    identity.node_id = original_node;
    var unrelated = try node_identity.fromSeed(@splat(0x42), "core-key-proof");
    defer unrelated.deinit();
    // The cached ID agrees with the substituted public key; only proof using
    // the actual retained secret detects this inconsistent key pair.
    identity.sign_kp.public_key = unrelated.sign_kp.public_key;
    identity.node_id = unrelated.node_id;
    try std.testing.expectError(error.InvalidManagedIdentity, ManagedCore.createCold(std.testing.allocator, std.testing.io, input, binding));
    try std.testing.expect(os_runtime.fdValid(listener.fd));
    try std.testing.expectEqual(listener.port, try socketPort(listener.fd));
}

test "managed core: Windows cold boot proof owns its parsed policy and refuses leased custody before allocation" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    var resolver = try rdns.Resolver.initConfigured(std.testing.allocator, std.testing.io, .{});
    defer resolver.deinit();
    const binding: RuntimeCreatedBindings = .{ .rdns = &resolver, .dnsbl = null, .mail = null, .webpush = null };
    var boot: config_format.Config = .{};
    const inputs: ManagedCoreInputs = .{
        .config = .{ .host = "127.0.0.1", .port = 0, .max_clients = 16, .windows_helix_boot_parsed = &boot, .crypto_io = std.testing.io },
        .parsed = boot,
    };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.ClosedAuthorityNotIntegrated, ManagedCore.createLeasedCold(
        failing.allocator(),
        std.testing.io,
        inputs,
        .{ .mode = .provision, .storage = .{ .dir = std.Io.Dir.cwd(), .name = "must-not-open.wal" } },
        binding,
    ));
    try std.testing.expectEqual(@as(usize, 0), failing.alloc_index);

    const core = try ManagedCore.createCold(std.testing.allocator, std.testing.io, inputs, binding);
    defer core.destroyDetached();
    const b = managedBacking(core);
    const owned = b.server.?.config.windows_helix_boot_parsed.?;
    try std.testing.expect(owned != &boot);
    try b.install_seal.?.requireOriginal(b);
    boot.accounts.pbkdf2_rounds += 1;
    try b.install_seal.?.requireOriginal(b);
    const original = owned.accounts.pbkdf2_rounds;
    @constCast(owned).accounts.pbkdf2_rounds += 1;
    defer @constCast(owned).accounts.pbkdf2_rounds = original;
    try std.testing.expectError(error.ConfiguredOwnerMismatch, b.install_seal.?.requireOriginal(b));
}

fn managedPolicyAllocationCampaign(allocator: std.mem.Allocator, resolver: *rdns.Resolver, store: *services_mod.OroStore, identity: *const node_identity.NodeIdentity) !void {
    const core = try ManagedCore.createCold(allocator, std.testing.io, .{
        .config = .{ .host = "127.0.0.1", .port = 0, .max_clients = 16, .server_name = "", .node_identity = identity, .sasl_enabled = true, .crypto_io = std.testing.io },
        .parsed = .{ .sasl = .{ .enabled = true, .account_db = "core-policy-oom.wal" } },
        .accounts = .{ .store = store },
    }, .{ .rdns = resolver, .dnsbl = null, .mail = null, .webpush = null });
    defer core.destroyDetached();
    const b = managedBacking(core);
    try b.install_seal.?.requireOriginal(b);
    try std.testing.expect(!disabledFeaturePresent(b.server.?.config.disabled_features, "accounts"));
}

test "managed core: actual policy normalization and install construction unwind every allocation failure" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd and builtin.os.tag != .windows) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, temporary.dir, "core-policy-oom.wal");
    defer store.deinit();
    var resolver = try rdns.Resolver.initConfigured(std.testing.allocator, std.testing.io, .{});
    defer resolver.deinit();
    var identity = try node_identity.fromSeed(@splat(0x43), "core-policy-oom");
    defer identity.deinit();
    const public_key = identity.sign_kp.public_key;
    try std.testing.checkAllAllocationFailures(std.testing.allocator, managedPolicyAllocationCampaign, .{ &resolver, &store, &identity });
    try std.testing.expectEqualSlices(u8, &public_key, &identity.sign_kp.public_key);
    const retry = try ManagedCore.createCold(std.testing.allocator, std.testing.io, .{
        .config = .{ .host = "127.0.0.1", .port = 0, .max_clients = 16, .node_identity = &identity, .sasl_enabled = true, .crypto_io = std.testing.io },
        .parsed = .{ .sasl = .{ .enabled = true, .account_db = "core-policy-oom.wal" } },
        .accounts = .{ .store = &store },
    }, .{ .rdns = &resolver, .dnsbl = null, .mail = null, .webpush = null });
    retry.destroyDetached();
}

test "managed core: ordered stop joins actual producers while real IRC reactors still serve" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd and builtin.os.tag != .windows) return error.SkipZigTest;
    var fixture: ManagedStopTest = .{};
    try fixture.init(2, null);
    errdefer fixture.deinit() catch |cleanup_error| {
        // Preserve the original assertion/error; cleanup must not replace it
        // with a panic. Failed custody remains intact and leak-visible.
        std.debug.print("managed core fixture cleanup after test failure: {s}\n", .{@errorName(cleanup_error)});
    };
    const graph = fixture.graph.?;
    const gate = reactor_pool_mod.runtime_start_gate;
    const foreign = try gate.create(std.testing.allocator, std.testing.io, &.{});
    defer foreign.control.destroyJoined();
    foreign.control.releaseAll();
    fixture.publish();
    try fixture.awaitActivated();
    const before = graph.view.inspect();
    try std.testing.expectError(error.InvalidGate, fixture.core.?.requestProducerStopAndWake(foreign.control));
    try fixture.core.?.requireActivated();
    try std.testing.expect(std.meta.eql(before, graph.view.inspect()));
    try std.testing.expectError(error.ProducersNotJoined, fixture.core.?.requestReactorStopAndWake(graph.control, try checkedMonotonicDeadlineMillis(0)));
    try std.testing.expect(fixture.run.load(.acquire));
    var client = try ManagedTestClient.init((try fixture.core.?.observe()).bound_port);
    defer client.deinit();
    try client.write("NICK StopProof\r\nUSER stop 0 * :Stop proof\r\n");
    try client.wait(" 001 StopProof ");
    try fixture.core.?.requestProducerStopAndWake(graph.control);
    try fixture.core.?.joinProducers(graph.control, managedStopTestDeadline());
    const joined = graph.view.inspect();
    try std.testing.expectEqual(@as(usize, 1), joined.joined);
    try std.testing.expect(fixture.run.load(.acquire));
    try std.testing.expectError(error.NotPublished, fixture.core.?.requireActivated());
    try fixture.core.?.requestProducerStopAndWake(graph.control);
    try fixture.core.?.joinProducers(graph.control, managedStopTestDeadline());
    try std.testing.expectEqual(joined.joined, graph.view.inspect().joined);
    client.reset();
    try client.write("PING :after-real-producer-join\r\n");
    try client.wait("after-real-producer-join");
    try expectContains(client.written(), "PONG");
    try fixture.deinit();
}

test "managed core: ordered stop owns actual inline invocation until exit and rejects late entry" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd and builtin.os.tag != .windows) return error.SkipZigTest;
    var fixture: ManagedStopTest = .{};
    try fixture.init(1, null);
    errdefer fixture.deinit() catch |cleanup_error| {
        // Preserve the original assertion/error; cleanup must not replace it
        // with a panic. Failed custody remains intact and leak-visible.
        std.debug.print("managed core fixture cleanup after test failure: {s}\n", .{@errorName(cleanup_error)});
    };
    const reservation = try fixture.core.?.reserveInlineInvocation();
    fixture.inline_invocation = reservation.invocation;
    fixture.inline_custody = reservation.custody;
    try std.testing.expectError(error.InlineAlreadyReserved, fixture.core.?.reserveInlineInvocation());
    fixture.publish();
    fixture.inline_thread = try std.Thread.spawn(.{}, ManagedStopTest.inlineMain, .{&fixture});
    try fixture.awaitActivated();
    try std.testing.expectError(error.InlineAlreadyEntered, fixture.inline_invocation.?.run());
    const graph = fixture.graph.?;
    try fixture.core.?.requestProducerStopAndWake(graph.control);
    try fixture.core.?.joinProducers(graph.control, managedStopTestDeadline());
    try std.testing.expect(fixture.run.load(.acquire));
    try std.testing.expectEqual(ManagedInlineExecution.running, managedBacking(fixture.core.?).inline_execution.load(.acquire));
    try std.testing.expectError(error.InlineInvocationBorrowed, fixture.core.?.detachAfterJoined());
    try fixture.core.?.requestReactorStopAndWake(graph.control, try checkedMonotonicDeadlineMillis(5000));
    graph.control.joinAll();
    fixture.inline_thread.?.join();
    fixture.inline_thread = null;
    try std.testing.expect(fixture.inline_error == null);
    try std.testing.expectEqual(ManagedInlineExecution.exited, managedBacking(fixture.core.?).inline_execution.load(.acquire));
    try std.testing.expectError(error.InlineInvocationBorrowed, fixture.core.?.detachAfterJoined());
    try fixture.inline_custody.?.releaseAfterReturn();
    fixture.inline_custody = null;
    fixture.inline_invocation = null;
    try std.testing.expectError(error.NotPrepared, fixture.core.?.reserveInlineInvocation());
    try fixture.deinit();
}

test "managed core: rejected late inline invocation retains custody through its actual caller join" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd and builtin.os.tag != .windows) return error.SkipZigTest;
    var fixture: ManagedStopTest = .{};
    try fixture.init(1, null);
    errdefer fixture.deinit() catch |cleanup_error| {
        // Preserve the original assertion/error; cleanup must not replace it
        // with a panic. Failed custody remains intact and leak-visible.
        std.debug.print("managed core fixture cleanup after test failure: {s}\n", .{@errorName(cleanup_error)});
    };
    const reservation = try fixture.core.?.reserveInlineInvocation();
    fixture.inline_invocation = reservation.invocation;
    fixture.inline_custody = reservation.custody;
    fixture.publish();
    const graph = fixture.graph.?;
    try fixture.core.?.requestProducerStopAndWake(graph.control);
    try fixture.core.?.joinProducers(graph.control, managedStopTestDeadline());
    try fixture.core.?.requestReactorStopAndWake(graph.control, try checkedMonotonicDeadlineMillis(5000));
    graph.control.joinAll();
    try std.testing.expectError(error.InlineInvocationBorrowed, fixture.core.?.detachAfterJoined());
    fixture.inline_thread = try std.Thread.spawn(.{}, ManagedStopTest.inlineMain, .{&fixture});
    fixture.inline_thread.?.join();
    fixture.inline_thread = null;
    try std.testing.expectEqual(error.InlineClosedBeforeEntry, fixture.inline_error.?);
    try std.testing.expectError(error.InlineInvocationBorrowed, fixture.core.?.detachAfterJoined());
    try fixture.inline_custody.?.releaseAfterReturn();
    fixture.inline_custody = null;
    fixture.inline_invocation = null;
    try fixture.deinit();
}

test "managed core: actual second-spawn cancellation unwinds every fixture source and handle" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd and builtin.os.tag != .windows) return error.SkipZigTest;
    var fixture: ManagedStopTest = .{};
    try std.testing.expectError(error.SystemResources, fixture.init(2, 1));
    try std.testing.expect(fixture.core == null and fixture.graph == null and fixture.resolver == null);
}

test "managed core: prepared media retains original callbacks Domain registrations and funded FIFO" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd and builtin.os.tag != .windows) return error.SkipZigTest;
    var fixture: ManagedStopTest = .{};
    try fixture.initWithMedia(2, null, true);
    errdefer fixture.deinit() catch |cleanup_error| {
        std.debug.print("managed core media fixture cleanup after test failure: {s}\n", .{@errorName(cleanup_error)});
    };
    try fixture.core.?.requirePrepared();
    const before = fixture.graph.?.view.inspect();
    for ([_]ManagedCoreFixture.Tamper{
        .native_cross,         .media_cross,           .native_routing_domain, .native_routing_binding,
        .media_routing_domain, .media_routing_binding, .media_routing_fifo,
    }) |kind| {
        try ManagedCoreFixture.tamper(fixture.core.?, kind, true);
        var restored = false;
        defer if (!restored) ManagedCoreFixture.tamper(fixture.core.?, kind, false) catch {};
        try std.testing.expectError(error.ConfiguredOwnerMismatch, fixture.core.?.requirePrepared());
        try ManagedCoreFixture.tamper(fixture.core.?, kind, false);
        restored = true;
        try fixture.core.?.requirePrepared();
        try std.testing.expect(std.meta.eql(before, fixture.graph.?.view.inspect()));
    }
    try fixture.deinit();
}

test "UPGRADE exact cancels target operation kind and generation" {
    const token = RingFdToken{ .slot = 0x1234, .gen = 0x5678 };
    inline for (.{ ringlane.OpKind.accept, .recv, .send, .connect }) |kind| {
        const ud = try ringlane.Ring.exactCancelUserData(kind, token);
        try std.testing.expectEqual(try ringlane.encodeUserData(kind, token), ud.target);
        try std.testing.expectEqual(try ringlane.encodeUserData(.other, token), ud.completion);
        const decoded = try ringlane.decodeUserData(ud.target);
        try std.testing.expectEqual(kind, decoded.kind);
        try std.testing.expectEqual(token.slot, decoded.token.slot);
        try std.testing.expectEqual(token.gen, decoded.token.gen);
    }
    try std.testing.expectError(
        error.InvalidCancelKind,
        ringlane.Ring.exactCancelUserData(.timeout, token),
    );
}

test "UPGRADE TLS ticket-key capsule allocation failure is fatal to the seal" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(std.testing.allocator);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| std.testing.allocator.free(blob);
        blobs.deinit(std.testing.allocator);
    }
    try std.testing.expect(!Server.sealTlsTicketKeyUpgradeCapsule(
        failing.allocator(),
        @splat(0xA1),
        @as(tls_resumption.TicketKey, @splat(0xB2)),
        &pieces,
        &blobs,
    ));
    try std.testing.expectEqual(@as(usize, 0), pieces.items.len);
    try std.testing.expectEqual(@as(usize, 0), blobs.items.len);
}

test "Windows HXRG seal and stage retain TLS ticket and binder replay across no-fail install" {
    const allocator = std.testing.allocator;
    var source = tls_resumption.ReplayGuard{};
    const ticket_tag: [16]u8 = @splat(0x16);
    const binder32: [32]u8 = @splat(0x32);
    const binder48: [48]u8 = @splat(0x48);
    try std.testing.expect(source.checkAndRecord(&ticket_tag));
    try std.testing.expect(source.checkAndRecord(&binder32));
    try std.testing.expect(source.checkAndRecord(&binder48));

    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(allocator);
    const wire = try Server.sealTlsReplayUpgradeCheckpoint(allocator, &source, &pieces);
    defer {
        std.crypto.secureZero(u8, wire);
        allocator.free(wire);
    }
    try std.testing.expectEqual(@as(usize, 1), pieces.items.len);
    try std.testing.expectEqual(helix_capsule.CapsuleKind.mesh_checkpoint, pieces.items[0].kind);
    try std.testing.expectEqual(@as(?u16, 2), pieces.items[0].min_supported);
    var field = [_]helix_capsule.Field{.{ .ordinal = 1, .bytes = wire }};
    var cap = helix_capsule.make(.mesh_checkpoint, &field);
    cap.header.min_supported = 2;

    var candidate = tls_resumption.ReplayGuard{};
    const candidate_address = @intFromPtr(&candidate);
    var replacement = (try Server.stageTlsReplayUpgradeCheckpoint(allocator, true, &.{cap})) orelse
        return error.TestUnexpectedResult;
    defer replacement.deinit();
    try std.testing.expect(candidate.checkAndRecord(&(@as([16]u8, @splat(0x71)))));
    replacement.install(&candidate);
    try std.testing.expectEqual(candidate_address, @intFromPtr(&candidate));
    try std.testing.expect(!candidate.checkAndRecord(&ticket_tag));
    try std.testing.expect(!candidate.checkAndRecord(&binder32));
    try std.testing.expect(!candidate.checkAndRecord(&binder48));
    try std.testing.expect(try Server.stageTlsReplayUpgradeCheckpoint(allocator, false, &.{}) == null);
    try std.testing.expectError(error.InvalidInheritedHandoff, Server.stageTlsReplayUpgradeCheckpoint(allocator, true, &.{}));
    try std.testing.expectError(error.InvalidInheritedHandoff, Server.stageTlsReplayUpgradeCheckpoint(allocator, false, &.{cap}));
    try std.testing.expectError(error.InvalidInheritedHandoff, Server.stageTlsReplayUpgradeCheckpoint(allocator, true, &.{ cap, cap }));

    const corrupt = try allocator.dupe(u8, wire);
    defer allocator.free(corrupt);
    corrupt[corrupt.len - 1] ^= 1;
    var corrupt_field = [_]helix_capsule.Field{.{ .ordinal = 1, .bytes = corrupt }};
    var corrupt_cap = helix_capsule.make(.mesh_checkpoint, &corrupt_field);
    corrupt_cap.header.min_supported = 2;
    try std.testing.expectError(error.InvalidSnapshot, Server.stageTlsReplayUpgradeCheckpoint(allocator, true, &.{corrupt_cap}));
    var downgraded = cap;
    downgraded.header.min_supported = 1;
    try std.testing.expectError(error.InvalidInheritedHandoff, Server.stageTlsReplayUpgradeCheckpoint(allocator, true, &.{downgraded}));
    var future = cap;
    future.header.version += 1;
    future.header.max_supported += 1;
    try std.testing.expectError(error.InvalidInheritedHandoff, Server.stageTlsReplayUpgradeCheckpoint(allocator, true, &.{future}));

    // The source ring is read-only during sealing. Every injected allocation
    // failure leaves the plan empty and the consumed identities unchanged.
    var saw_success = false;
    for (0..16) |fail_index| {
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index });
        var fail_pieces: std.ArrayList(helix_live.StatePiece) = .empty;
        defer fail_pieces.deinit(failing.allocator());
        if (Server.sealTlsReplayUpgradeCheckpoint(failing.allocator(), &source, &fail_pieces)) |encoded| {
            try std.testing.expectEqual(@as(usize, 1), fail_pieces.items.len);
            std.crypto.secureZero(u8, encoded);
            failing.allocator().free(encoded);
            saw_success = true;
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expectEqual(@as(usize, 0), fail_pieces.items.len);
            try std.testing.expect(!source.checkAndRecord(&ticket_tag));
            try std.testing.expect(!source.checkAndRecord(&binder32));
            try std.testing.expect(!source.checkAndRecord(&binder48));
        }
    }
    try std.testing.expect(saw_success);
    var failing_decode = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, Server.stageTlsReplayUpgradeCheckpoint(failing_decode.allocator(), true, &.{cap}));
    try std.testing.expect(!source.checkAndRecord(&ticket_tag));
}

test "Windows HXMB seal and staged adopt retain RAM inbox and dirty reconciliation" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const source = createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer allocator.destroy(source);
    defer source.deinit();
    const candidate = createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer allocator.destroy(candidate);
    defer candidate.deinit();
    try std.testing.expect(source.account_services == null);
    try std.testing.expect(candidate.account_services == null);
    _ = try source.storeOfflineMemo("alice", "bob", "first", 101);
    _ = try source.storeOfflineMemo("alice", "carol", "second", 102);
    source.memo_durable_dirty = true;
    _ = try candidate.storeOfflineMemo("stale", "mallory", "old", 1);
    try std.testing.expect(source.upgradeContinuityBlockerLocked() == null);
    try std.testing.expect(!candidate.memo_durable_dirty);

    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(allocator);
    const wire = try Server.sealMemoInboxUpgradeCheckpoint(allocator, &source.memo, source.memo_durable_dirty, &pieces);
    defer {
        std.crypto.secureZero(u8, wire);
        allocator.free(wire);
    }
    try std.testing.expectEqual(@as(usize, 1), pieces.items.len);
    try std.testing.expectEqual(helix_capsule.CapsuleKind.mesh_checkpoint, pieces.items[0].kind);
    try std.testing.expectEqual(@as(?u16, 2), pieces.items[0].min_supported);
    var field = [_]helix_capsule.Field{.{ .ordinal = 1, .bytes = wire }};
    var cap = helix_capsule.make(.mesh_checkpoint, &field);
    cap.header.min_supported = 2;

    try std.testing.expectError(error.InvalidInheritedHandoff, Server.stageMemoInboxUpgradeCheckpoint(allocator, candidate.memo.cfg, &.{}));
    try std.testing.expectError(error.InvalidInheritedHandoff, Server.stageMemoInboxUpgradeCheckpoint(allocator, candidate.memo.cfg, &.{ cap, cap }));
    var downgraded = cap;
    downgraded.header.min_supported = 1;
    try std.testing.expectError(error.InvalidInheritedHandoff, Server.stageMemoInboxUpgradeCheckpoint(allocator, candidate.memo.cfg, &.{downgraded}));
    var future = cap;
    future.header.version += 1;
    future.header.max_supported += 1;
    try std.testing.expectError(error.InvalidInheritedHandoff, Server.stageMemoInboxUpgradeCheckpoint(allocator, candidate.memo.cfg, &.{future}));
    var wrong_config = candidate.memo.cfg;
    wrong_config.max_text_bytes += 1;
    try std.testing.expectError(error.ConfigMismatch, Server.stageMemoInboxUpgradeCheckpoint(allocator, wrong_config, &.{cap}));
    const corrupt = try allocator.dupe(u8, wire);
    defer allocator.free(corrupt);
    corrupt[corrupt.len - 1] ^= 1;
    var corrupt_field = [_]helix_capsule.Field{.{ .ordinal = 1, .bytes = corrupt }};
    var corrupt_cap = helix_capsule.make(.mesh_checkpoint, &corrupt_field);
    corrupt_cap.header.min_supported = 2;
    try std.testing.expectError(error.ChecksumMismatch, Server.stageMemoInboxUpgradeCheckpoint(allocator, candidate.memo.cfg, &.{corrupt_cap}));
    var failing_decode = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, Server.stageMemoInboxUpgradeCheckpoint(failing_decode.allocator(), candidate.memo.cfg, &.{cap}));
    try std.testing.expectEqualStrings("old", candidate.memo.pending("stale")[0].text);
    try std.testing.expectEqual(@as(usize, 0), candidate.memo.count("alice"));

    var failing_encode = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    var failed_pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer failed_pieces.deinit(failing_encode.allocator());
    try std.testing.expectError(error.OutOfMemory, Server.sealMemoInboxUpgradeCheckpoint(failing_encode.allocator(), &source.memo, true, &failed_pieces));
    try std.testing.expectEqual(@as(usize, 0), failed_pieces.items.len);
    try std.testing.expectEqual(@as(usize, 2), source.memo.count("alice"));
    try std.testing.expect(source.memo_durable_dirty);

    var replacement = try Server.stageMemoInboxUpgradeCheckpoint(allocator, candidate.memo.cfg, &.{cap});
    defer replacement.deinit();
    try std.testing.expect(replacement.dirty);
    try std.testing.expectEqualStrings("old", candidate.memo.pending("stale")[0].text);
    std.mem.swap(memo_mod.MemoBox, &candidate.memo, &replacement.box);
    candidate.memo_durable_dirty = replacement.dirty;
    try std.testing.expect(candidate.memo_durable_dirty);
    try std.testing.expectEqual(@as(usize, 0), candidate.memo.count("stale"));
    const messages = candidate.memo.pending("alice");
    try std.testing.expectEqual(@as(usize, 2), messages.len);
    try std.testing.expectEqualStrings("bob", messages[0].from);
    try std.testing.expectEqualStrings("first", messages[0].text);
    try std.testing.expectEqual(@as(i64, 101), messages[0].sent_ms);
    try std.testing.expectEqualStrings("carol", messages[1].from);
    try std.testing.expectEqualStrings("second", messages[1].text);
    try std.testing.expectEqual(@as(i64, 102), messages[1].sent_ms);
    try std.testing.expectEqual(@as(usize, 2), source.memo.count("alice"));
}

test "Windows malformed HXMB actual adopt preserves boot inbox" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const candidate = createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer allocator.destroy(candidate);
    defer candidate.deinit();
    _ = try candidate.storeOfflineMemo("boot", "sender", "retained", 7);
    const rows = try candidate.collectListenerManifest(allocator);
    defer allocator.free(rows);
    try std.testing.expect(rows.len != 0);
    const Barrier = struct {
        calls: usize = 0,
        fn ready(ctx: *anyopaque) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls += 1;
            return error.TestUnexpectedResult;
        }
    };
    var barrier = Barrier{};
    candidate.config.native_listener_manifest = rows;
    candidate.config.native_adopt_barrier = .{ .ctx = &barrier, .readyAndAwaitCommit = Barrier.ready };
    candidate.config.inherited_state_fd_manifest_present = true;
    candidate.config.inherited_state_fd_manifest_valid = true;

    var source_box = memo_mod.MemoBox.init(allocator);
    defer source_box.deinit();
    _ = try source_box.send("carried", "sender", "source", 8);
    const valid = try native_windows_memo_inbox.encode(allocator, &source_box, true);
    defer {
        std.crypto.secureZero(u8, valid);
        allocator.free(valid);
    }
    const corrupt = try allocator.dupe(u8, valid);
    defer {
        std.crypto.secureZero(u8, corrupt);
        allocator.free(corrupt);
    }
    corrupt[corrupt.len - 1] ^= 1;
    const malformed = [_]helix_live.StatePiece{.{ .kind = .mesh_checkpoint, .bytes = corrupt, .min_supported = 2 }};
    const stream = try encodeUpgradeStreamWithWidenedHeaderForTest(allocator, &malformed, .handoff_manifest);
    defer allocator.free(stream);
    candidate.config.native_arena_bytes = stream;
    try std.testing.expectError(error.InvalidInheritedHandoff, candidate.adoptInheritedSessions());
    try std.testing.expectEqual(@as(usize, 0), barrier.calls);
    try std.testing.expectEqualStrings("retained", candidate.memo.pending("boot")[0].text);
    try std.testing.expectEqual(@as(usize, 0), candidate.memo.count("carried"));
    try std.testing.expect(os_runtime.fdValid(rows[0].fd));
    try std.testing.expectEqual(@as(usize, 1), source_box.count("carried"));
}

test "dirty memo repair snapshots accepted RAM image on send and timer" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.openWithConfig(allocator, std.testing.io, tmp.dir, "dirty-memos.wal", .{ .max_record_bytes = 128 });
    var store_open = true;
    defer if (store_open) store.deinit();
    var services = services_mod.Services.init(&store, null);
    const server = createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .memo_config = .{ .max_text_bytes = 65_536 },
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    var server_open = true;
    defer if (server_open) {
        server.deinit();
        allocator.destroy(server);
    };
    const unencodable = try allocator.alloc(u8, 65_536);
    defer allocator.free(unencodable);
    @memset(unencodable, 'x');
    try std.testing.expectError(error.MessageInvalid, server.storeOfflineMemo("oversize", "bob", unencodable, 0));
    try std.testing.expectEqual(@as(usize, 0), server.memo.count("oversize"));
    const too_wide_record = try allocator.alloc(u8, 128);
    defer allocator.free(too_wide_record);
    @memset(too_wide_record, 'y');
    try std.testing.expectError(error.MessageInvalid, server.storeOfflineMemo("too-wide-record", "bob", too_wide_record, 0));
    try std.testing.expectEqual(@as(usize, 0), server.memo.count("too-wide-record"));
    _ = try server.memo.send("alice", "bob", "missed append", 1);
    server.memo_durable_dirty = true;
    _ = try server.storeOfflineMemo("alice", "carol", "next append", 2);
    try std.testing.expect(!server.memo_durable_dirty);
    _ = try server.memo.send("alice", "dave", "timer repair", 3);
    server.memo_durable_dirty = true;
    server.memo_durable_retry_after_ms = server.nowMs() +| 60_000;
    server.retryDirtyDurableMemos();
    try std.testing.expect(server.memo_durable_dirty);
    server.memo_durable_retry_after_ms = 0;
    server.retryDirtyDurableMemos();
    try std.testing.expect(!server.memo_durable_dirty);
    server.deinit();
    allocator.destroy(server);
    server_open = false;
    store.deinit();
    store_open = false;

    var restored_store = try services_mod.OroStore.openWithConfig(allocator, std.testing.io, tmp.dir, "dirty-memos.wal", .{ .max_record_bytes = 128 });
    defer restored_store.deinit();
    var restored = memo_mod.MemoBox.init(allocator);
    defer restored.deinit();
    try memo_durable.restoreInto(&restored_store, &restored);
    const messages = restored.pending("alice");
    try std.testing.expectEqual(@as(usize, 3), messages.len);
    try std.testing.expectEqualStrings("missed append", messages[0].text);
    try std.testing.expectEqualStrings("next append", messages[1].text);
    try std.testing.expectEqualStrings("timer repair", messages[2].text);
}

test "UPGRADE successor adopts one canonical TLS ticket-key authority atomically" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const carried_current: tls_resumption.TicketKey = @splat(0xA4);
    const carried_previous: tls_resumption.TicketKey = @splat(0xB5);
    const blob = try ticket_key_capsule.encode(allocator, .{
        .current = carried_current,
        .previous = carried_previous,
    });
    defer allocator.free(blob);

    var successor = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_enable_resumption = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer successor.deinit();
    successor.tls_ticket_key = @splat(0x11);
    successor.tls_previous_ticket_key = @as(tls_resumption.TicketKey, @splat(0x22));
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |owned| allocator.free(owned);
        blobs.deinit(allocator);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(allocator);
    try appendCurrentMandatoryUpgradeStateForTest(&successor, &pieces, &blobs);
    var ticket_replaced = false;
    for (pieces.items) |*piece| {
        if (piece.kind != .tls_ticket_keys) continue;
        piece.bytes = blob;
        ticket_replaced = true;
        break;
    }
    try std.testing.expect(ticket_replaced);
    const listener_fd = successor.reactors[0].listener_fd;
    const arena_fd = try adoptUpgradePiecesForTest(&successor, pieces.items, "onyx-test-ticket-key-success");
    server_mod.current_reactor = null;

    try std.testing.expectEqualSlices(u8, &carried_current, &successor.tls_ticket_key);
    try std.testing.expect(successor.tls_previous_ticket_key != null);
    try std.testing.expectEqualSlices(u8, &carried_previous, &successor.tls_previous_ticket_key.?);
    try std.testing.expect(successor.config.resume_arena_fd == null);
    try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(arena_fd, posix.F.GETFD, 0)));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(listener_fd, posix.F.GETFD, 0)));
}

test "UPGRADE successor rejects missing duplicate corrupt and late-failing TLS ticket authority without publication" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const carried_current: tls_resumption.TicketKey = @splat(0xC6);
    const carried_previous: tls_resumption.TicketKey = @splat(0xD7);
    const valid = try ticket_key_capsule.encode(allocator, .{
        .current = carried_current,
        .previous = carried_previous,
    });
    defer allocator.free(valid);
    const Scenario = enum { missing, duplicate, corrupt, late_failure };
    for ([_]Scenario{ .missing, .duplicate, .corrupt, .late_failure }) |scenario| {
        var successor = Server.init(allocator, .{
            .host = "127.0.0.1",
            .port = 0,
            .tls_enable_resumption = true,
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer successor.deinit();
        const boot_current: tls_resumption.TicketKey = @splat(0x31);
        const boot_previous: tls_resumption.TicketKey = @splat(0x42);
        successor.tls_ticket_key = boot_current;
        successor.tls_previous_ticket_key = boot_previous;
        var blobs: std.ArrayList([]u8) = .empty;
        defer {
            for (blobs.items) |owned| allocator.free(owned);
            blobs.deinit(allocator);
        }
        var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
        defer pieces.deinit(allocator);
        try appendCurrentMandatoryUpgradeStateForTest(&successor, &pieces, &blobs);
        var ticket_index: ?usize = null;
        var pmst_index: ?usize = null;
        for (pieces.items, 0..) |piece, index| {
            if (piece.kind == .tls_ticket_keys) ticket_index = index;
            if (piece.kind == .pending_migration and piece.min_supported == 2) pmst_index = index;
        }
        try std.testing.expect(ticket_index != null);
        try std.testing.expect(pmst_index != null);
        switch (scenario) {
            .missing => _ = pieces.orderedRemove(ticket_index.?),
            .duplicate => try pieces.append(allocator, .{ .kind = .tls_ticket_keys, .bytes = valid }),
            .corrupt => pieces.items[ticket_index.?].bytes = "bad-ticket-key",
            .late_failure => {
                pieces.items[ticket_index.?].bytes = valid;
                // The ticket singleton decodes successfully, then this exact
                // PMST checkpoint fails before the common publication boundary.
                pieces.items[pmst_index.?].bytes = "bad-pmst";
            },
        }
        const listener_fd = successor.reactors[0].listener_fd;
        const arena_fd = try rejectUpgradePiecesForTest(&successor, pieces.items, "onyx-test-ticket-key-refuse");
        server_mod.current_reactor = null;

        try std.testing.expectEqualSlices(u8, &boot_current, &successor.tls_ticket_key);
        try std.testing.expect(successor.tls_previous_ticket_key != null);
        try std.testing.expectEqualSlices(u8, &boot_previous, &successor.tls_previous_ticket_key.?);
        try std.testing.expect(successor.config.resume_arena_fd == null);
        try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(arena_fd, posix.F.GETFD, 0)));
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(listener_fd, posix.F.GETFD, 0)));
    }
}

test "UPGRADE successor rejects noncanonical TLS ticket wrapper and disabled authority" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const carried: tls_resumption.TicketKey = @splat(0xE8);
    const blob = try ticket_key_capsule.encode(allocator, .{ .current = carried });
    defer allocator.free(blob);

    inline for (.{ true, false }) |resumption_enabled| {
        var successor = Server.init(allocator, .{
            .host = "127.0.0.1",
            .port = 0,
            .tls_enable_resumption = resumption_enabled,
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer successor.deinit();
        const boot_current: tls_resumption.TicketKey = @splat(if (resumption_enabled) 0x51 else 0x61);
        successor.tls_ticket_key = boot_current;
        successor.tls_previous_ticket_key = null;
        var blobs: std.ArrayList([]u8) = .empty;
        defer {
            for (blobs.items) |owned| allocator.free(owned);
            blobs.deinit(allocator);
        }
        var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
        defer pieces.deinit(allocator);
        try appendCurrentMandatoryUpgradeStateForTest(&successor, &pieces, &blobs);
        const listener_fd = successor.reactors[0].listener_fd;
        const arena_fd = if (resumption_enabled) blk: {
            var ticket_replaced = false;
            for (pieces.items) |*piece| {
                if (piece.kind != .tls_ticket_keys) continue;
                piece.bytes = blob;
                ticket_replaced = true;
                break;
            }
            try std.testing.expect(ticket_replaced);
            const stream = try encodeUpgradeStreamWithWidenedHeaderForTest(
                allocator,
                pieces.items,
                .tls_ticket_keys,
            );
            defer allocator.free(stream);
            break :blk try rejectUpgradeStreamForTest(&successor, stream, "onyx-test-ticket-key-outer");
        } else blk: {
            try pieces.append(allocator, .{ .kind = .tls_ticket_keys, .bytes = blob });
            break :blk try rejectUpgradePiecesForTest(&successor, pieces.items, "onyx-test-ticket-key-disabled");
        };
        server_mod.current_reactor = null;

        try std.testing.expectEqualSlices(u8, &boot_current, &successor.tls_ticket_key);
        try std.testing.expect(successor.tls_previous_ticket_key == null);
        try std.testing.expect(successor.config.resume_arena_fd == null);
        try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(arena_fd, posix.F.GETFD, 0)));
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(listener_fd, posix.F.GETFD, 0)));
    }
}

test "UPGRADE Linux adopts TLS replay guard across restart and aborts atomically on corrupt checkpoint" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const native_windows_tls_replay = @import("../helix/native_windows_tls_replay.zig");

    var source = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_enable_resumption = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer source.deinit();

    const tag16: [16]u8 = @splat(0x21);
    const timed_binder32: [32]u8 = @splat(0x43);
    try std.testing.expect(source.tls_replay_guard.checkAndRecord(&tag16));
    try std.testing.expect(source.tls_replay_guard.checkAndRecordAt(&timed_binder32, 4900, 100));

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |owned| allocator.free(owned);
        blobs.deinit(allocator);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(allocator);
    try appendCurrentMandatoryUpgradeStateForTest(&source, &pieces, &blobs);

    var successor = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_enable_resumption = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer successor.deinit();
    const boot_ticket: tls_resumption.TicketKey = @splat(0x7A);
    successor.tls_ticket_key = boot_ticket;
    const pre_existing: [16]u8 = @splat(0x88);
    try std.testing.expect(successor.tls_replay_guard.checkAndRecord(&pre_existing));

    // Verify missing, duplicate, and corrupt tls_replay checkpoints abort atomically.
    var replay_index: ?usize = null;
    for (pieces.items, 0..) |piece, idx| {
        if (piece.kind == .mesh_checkpoint and native_windows_tls_replay.isCheckpoint(piece.bytes)) {
            replay_index = idx;
            break;
        }
    }
    try std.testing.expect(replay_index != null);
    const valid_replay = pieces.items[replay_index.?];

    // Corrupt
    const corrupt_copy = try allocator.dupe(u8, valid_replay.bytes);
    defer allocator.free(corrupt_copy);
    corrupt_copy[corrupt_copy.len - 1] ^= 0xff;
    pieces.items[replay_index.?].bytes = corrupt_copy;
    const corrupt_fd = try rejectUpgradePiecesForTest(&successor, pieces.items, "onyx-test-linux-replay-corrupt");
    server_mod.current_reactor = null;
    try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(corrupt_fd, posix.F.GETFD, 0)));
    try std.testing.expectEqualSlices(u8, &boot_ticket, &successor.tls_ticket_key);
    try std.testing.expect(!successor.tls_replay_guard.checkAndRecord(&pre_existing));

    // Missing
    pieces.items[replay_index.?] = valid_replay;
    const removed = pieces.orderedRemove(replay_index.?);
    const missing_fd = try rejectUpgradePiecesForTest(&successor, pieces.items, "onyx-test-linux-replay-missing");
    server_mod.current_reactor = null;
    try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(missing_fd, posix.F.GETFD, 0)));
    try pieces.insert(allocator, replay_index.?, removed);

    // Duplicate
    try pieces.append(allocator, valid_replay);
    const dup_fd = try rejectUpgradePiecesForTest(&successor, pieces.items, "onyx-test-linux-replay-dup");
    server_mod.current_reactor = null;
    try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(dup_fd, posix.F.GETFD, 0)));
    _ = pieces.pop();

    // Clean adopt transfers consumed entries and replaces boot guard.
    const adopt_fd = try adoptUpgradePiecesForTest(&successor, pieces.items, "onyx-test-linux-replay-ok");
    server_mod.current_reactor = null;
    try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(adopt_fd, posix.F.GETFD, 0)));
    try std.testing.expect(!successor.tls_replay_guard.checkAndRecord(&tag16));
    try std.testing.expect(!successor.tls_replay_guard.checkAndRecordAt(&timed_binder32, 5000, 100));
    // Prior unrelated boot guard entry was replaced cleanly; fresh binder works after expiry.
    try std.testing.expect(successor.tls_replay_guard.checkAndRecord(&pre_existing));
    try std.testing.expect(successor.tls_replay_guard.checkAndRecordAt(&timed_binder32, 5001, 100));
}

test "UPGRADE unmanaged mesh re-dial hint allocation failure is fatal to continuity" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(std.testing.allocator);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| std.testing.allocator.free(blob);
        blobs.deinit(std.testing.allocator);
    }
    try std.testing.expect(!Server.sealMeshRedialUpgradeHint(
        failing.allocator(),
        .{ .addr = @splat(0x44), .port = 6697 },
        &pieces,
        &blobs,
    ));
    try std.testing.expectEqual(@as(usize, 0), pieces.items.len);
    try std.testing.expectEqual(@as(usize, 0), blobs.items.len);
}

test "UPGRADE logged-in client without exact session token is incomplete" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    const id = try server.reactors[0].clients.alloc(ConnState.init(-1));
    const conn = server.reactors[0].clients.get(id).?;
    conn.overflow_allocator = alloc;
    conn.token = try tokenFromId(id);
    try conn.session.setNick("tokenless");
    conn.session.registration.registered = true;
    conn.session.loginAs("account");

    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var fds: [1]linux.fd_t = undefined;
    var fd_count: usize = 0;
    var counts = Server.SealCounts{};
    server.sealShardClients(&server.reactors[0], &pieces, &blobs, &fds, &fd_count, &counts);
    try std.testing.expectEqual(@as(usize, 1), counts.clients_expected);
    try std.testing.expectEqual(@as(usize, 0), counts.clients);
    try std.testing.expectEqual(@as(usize, 0), fd_count);
}

test "UPGRADE unfinished oversized IRC line refuses capture and resumes after LF" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    var sockets: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
        return error.SkipZigTest;
    defer closeFd(sockets[1]);
    const id = server.rx().clients.alloc(ConnState.init(sockets[0])) catch |err| {
        closeFd(sockets[0]);
        return err;
    };
    const conn = server.connFor(id).?;
    conn.overflow_allocator = alloc;
    conn.token = try tokenFromId(id);
    try conn.session.setNick("oversized");
    conn.session.registration.registered = true;
    conn.recvq_cap = 32;

    // Drive the production parser with an overlong line without its LF. The
    // socket remains live, but its remainder must never become another command.
    try server.feedBytes(id, conn, &(@as([33]u8, @splat('x'))));
    try expectContains(conn.send_buf[0..conn.send_len], " 417 oversized ");
    try std.testing.expect(conn.recvq_discarding);
    try std.testing.expectEqual(@as(usize, 0), pendingInbound(conn));
    const queued_before = conn.send_len;
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var fds: [1]linux.fd_t = undefined;
    var fd_count: usize = 0;
    var counts = Server.SealCounts{};
    server.sealShardClients(server.rx(), &pieces, &blobs, &fds, &fd_count, &counts);
    try std.testing.expectEqual(@as(usize, 1), counts.clients_expected);
    try std.testing.expectEqual(@as(usize, 0), counts.clients);
    try std.testing.expectEqual(@as(usize, 0), fd_count);
    try std.testing.expectEqual(@as(usize, 0), pieces.items.len);
    try std.testing.expectEqual(queued_before, conn.send_len);
    try std.testing.expect(conn.recvq_discarding and !conn.closing);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(conn.fd, posix.F.GETFD, 0)));

    // Refusal preserves the predecessor's discard state. Only the command
    // AFTER the LF executes; the same physical transport then seals normally.
    try server.feedBytes(id, conn, "PING :discarded\r\nPING :after-discard\r\n");
    const output = conn.send_buf[0..conn.send_len];
    try std.testing.expect(std.mem.indexOf(u8, output, ":discarded") == null);
    try expectContains(output, "PONG onyx.local :after-discard");
    try std.testing.expect(!conn.recvq_discarding and !conn.closing);
    // A predecessor may contain an old, loosely validated client nickname.
    // Neither capture nor successor adoption may import the reserved namespace.
    try conn.session.setNick("=oversized");
    counts = .{};
    server.sealShardClients(server.rx(), &pieces, &blobs, &fds, &fd_count, &counts);
    try std.testing.expectEqual(@as(usize, 1), counts.clients_expected);
    try std.testing.expectEqual(@as(usize, 0), counts.clients);
    try std.testing.expectEqual(@as(usize, 0), fd_count);
    try std.testing.expect(!server.adoptInheritedClient(.{ .fd = sockets[0], .nick = "=oversized", .realname = "old name" }, null, null, false));
    try std.testing.expectEqual(@as(usize, 1), server.rx().clients.len());
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(conn.fd, posix.F.GETFD, 0)));
    try conn.session.setNick("oversized");
    counts = .{};
    server.sealShardClients(server.rx(), &pieces, &blobs, &fds, &fd_count, &counts);
    try std.testing.expectEqual(@as(usize, 1), counts.clients_expected);
    try std.testing.expectEqual(@as(usize, 1), counts.clients);
    try std.testing.expectEqual(@as(usize, 1), fd_count);
    try std.testing.expectEqual(sockets[0], fds[0]);
}

test "UPGRADE oversized MONITOR sidecar makes registered client incomplete" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    const id = try server.reactors[0].clients.alloc(ConnState.init(-1));
    const conn = server.reactors[0].clients.get(id).?;
    conn.overflow_allocator = alloc;
    conn.token = try tokenFromId(id);
    try conn.session.setNick("watcher");
    conn.session.registration.registered = true;
    for (0..max_carried_monitor_targets + 1) |i| {
        var nick_buf: [24]u8 = undefined;
        try server.monitor.restoreTarget(monitorIdFromClient(id), try std.fmt.bufPrint(&nick_buf, "watched{d}", .{i}));
    }

    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var fds: [1]linux.fd_t = undefined;
    var fd_count: usize = 0;
    var counts = Server.SealCounts{};
    server.sealShardClients(&server.reactors[0], &pieces, &blobs, &fds, &fd_count, &counts);
    try std.testing.expectEqual(@as(usize, 1), counts.clients_expected);
    try std.testing.expectEqual(@as(usize, 0), counts.clients);
    try std.testing.expectEqual(@as(usize, 0), fd_count);
}

test "UPGRADE registered client seals one exact empty MONITOR and SILENCE sidecar" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    var sockets: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
        return error.SkipZigTest;
    defer for (sockets) |fd| closeFd(fd);
    const id = try server.reactors[0].clients.alloc(ConnState.init(sockets[0]));
    const conn = server.reactors[0].clients.get(id).?;
    conn.overflow_allocator = alloc;
    conn.token = try tokenFromId(id);
    try conn.session.setNick("empty-sidecars");
    conn.session.registration.registered = true;

    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var fds: [1]linux.fd_t = undefined;
    var fd_count: usize = 0;
    var counts = Server.SealCounts{};
    server.sealShardClients(&server.reactors[0], &pieces, &blobs, &fds, &fd_count, &counts);
    try std.testing.expectEqual(@as(usize, 1), counts.clients_expected);
    try std.testing.expectEqual(@as(usize, 1), counts.clients);
    try std.testing.expectEqual(@as(usize, 1), fd_count);

    var clients: usize = 0;
    var monitors: usize = 0;
    var silences: usize = 0;
    for (pieces.items) |piece| switch (piece.kind) {
        .clients => clients += 1,
        .monitor_list => {
            monitors += 1;
            var targets: [max_carried_monitor_targets][]const u8 = undefined;
            var subs: [monitor_capsule.max_subs][]const u8 = undefined;
            const decoded = try monitor_capsule.MonitorCapsule.decodeVersioned(piece.bytes, monitor_capsule.version, &targets, &subs);
            try std.testing.expectEqual(@as(usize, 0), decoded.subs.len);
            try std.testing.expectEqual(@as(u64, @intCast(sockets[0])), decoded.client_id);
            try std.testing.expectEqual(@as(usize, 0), decoded.targets.len);
        },
        .silence_list => {
            silences += 1;
            var masks: [max_carried_silence_masks][]const u8 = undefined;
            const decoded = try silence_capsule.SilenceCapsule.decode(piece.bytes, &masks);
            try std.testing.expectEqual(@as(u64, @intCast(sockets[0])), decoded.client_id);
            try std.testing.expectEqual(@as(usize, 0), decoded.masks.len);
        },
        else => {},
    };
    try std.testing.expectEqual(@as(usize, 1), clients);
    try std.testing.expectEqual(@as(usize, 1), monitors);
    try std.testing.expectEqual(@as(usize, 1), silences);
}

test "UPGRADE carries a client's METADATA subscriptions in its MONITOR sidecar" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    var sockets: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
        return error.SkipZigTest;
    defer for (sockets) |fd| closeFd(fd);
    const id = try server.reactors[0].clients.alloc(ConnState.init(sockets[0]));
    const conn = server.reactors[0].clients.get(id).?;
    conn.overflow_allocator = alloc;
    conn.token = try tokenFromId(id);
    try conn.session.setNick("subscriber");
    conn.session.registration.registered = true;
    try std.testing.expect(conn.metadata_subs.add("comicchat/character") == .added);
    try std.testing.expect(conn.metadata_subs.add("avatar") == .added);

    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var fds: [1]linux.fd_t = undefined;
    var fd_count: usize = 0;
    var counts = Server.SealCounts{};
    server.sealShardClients(&server.reactors[0], &pieces, &blobs, &fds, &fd_count, &counts);
    try std.testing.expectEqual(@as(usize, 1), counts.clients);

    var monitors: usize = 0;
    for (pieces.items) |piece| if (piece.kind == .monitor_list) {
        monitors += 1;
        var targets: [max_carried_monitor_targets][]const u8 = undefined;
        var subs: [monitor_capsule.max_subs][]const u8 = undefined;
        const decoded = try monitor_capsule.MonitorCapsule.decodeVersioned(piece.bytes, monitor_capsule.version, &targets, &subs);
        try std.testing.expectEqual(@as(usize, 2), decoded.subs.len);
        try std.testing.expectEqualStrings("comicchat/character", decoded.subs[0]);
        try std.testing.expectEqualStrings("avatar", decoded.subs[1]);
    };
    try std.testing.expectEqual(@as(usize, 1), monitors);
}

test "UPGRADE established secured mesh snapshot failure marks complete seal fatal" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    var pair = try SessionReplayTestPair.init(alloc);
    defer pair.deinit();

    const id = try server.reactors[0].clients.alloc(ConnState.init(-1));
    const conn = server.reactors[0].clients.get(id).?;
    conn.overflow_allocator = alloc;
    conn.token = try tokenFromId(id);
    conn.s2s_secured = &pair.a;
    // Deterministic snapshot refusal seam: an unreaped exact RECV means the
    // established link cannot export a stable stream image.
    conn.recv_armed = true;

    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var fds: [1]linux.fd_t = undefined;
    var fd_count: usize = 0;
    var counts = Server.SealCounts{};
    server.sealShardClients(&server.reactors[0], &pieces, &blobs, &fds, &fd_count, &counts);
    try std.testing.expect(counts.s2s_preserve_failed);
    try std.testing.expectEqual(@as(usize, 0), counts.s2s_preserved);
    try std.testing.expectEqual(@as(usize, 0), counts.s2s_hints);

    conn.recv_armed = false;
    conn.s2s_secured = null;
}

test "UPGRADE services cannot start before inherited state is consumed" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    try std.testing.expect(server.inheritedStateConsumedBeforeServices());
    server.config.resume_arena_fd = 123;
    try std.testing.expect(!server.inheritedStateConsumedBeforeServices());
    server.config.resume_arena_fd = null;
    server.config.inherited_state_fd_manifest_present = true;
    try std.testing.expect(!server.inheritedStateConsumedBeforeServices());
    server.config.inherited_state_fd_manifest_present = false;
    try std.testing.expect(server.inheritedStateConsumedBeforeServices());
}

test "UPGRADE completed secured mesh recv seals and resumes one continuous record stream" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var predecessor = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .server_name = "upgrade-stream-a.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
        .mesh_pass = "session-replay-secret",
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer predecessor.deinit();
    server_mod.current_reactor = &predecessor.reactors[0];

    var sockets: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
        return error.SkipZigTest;
    defer closeFd(sockets[1]);

    const id = try predecessor.reactors[0].clients.alloc(ConnState.init(sockets[0]));
    const conn = predecessor.reactors[0].clients.get(id).?;
    conn.overflow_allocator = allocator;
    conn.token = try tokenFromId(id);
    conn.s2s_secured = &pair.a;

    // Put one complete encrypted record in the kernel, then reap it only into
    // io_uring's CQ. Helix quiescence, not the ordinary reactor loop, must
    // dispatch this completion before it snapshots the record counters.
    const before_recv_counter = pair.a.exportOuter().recv_counter;
    try pair.b.sendMembership(
        "#before-upgrade",
        "BeforeUpgrade",
        0,
        700,
        true,
        .{ .username = "before", .realname = "Before Upgrade", .host = "mesh.test" },
        "",
    );
    const completed_wire = try allocator.dupe(u8, pair.b.outbound());
    defer allocator.free(completed_wire);
    pair.b.clearOutbound();
    try predecessor.armRecv(conn);
    _ = try predecessor.reactors[0].ring.submit();
    try writeAllFd(sockets[1], completed_wire);
    _ = try predecessor.reactors[0].ring.submitAndWait(1);

    try predecessor.quiesceOwnedSocketIo();
    try std.testing.expect(!conn.recv_armed);
    try std.testing.expect(!conn.recv_cancel_pending);
    try std.testing.expectEqual(before_recv_counter + 1, pair.a.exportOuter().recv_counter);

    // The exact post-dispatch counters and any response bytes are the only
    // stream image the successor may inherit.
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(allocator);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| allocator.free(blob);
        blobs.deinit(allocator);
    }
    if (conn.s2s_semantic_admission == null) {
        try std.testing.expect(!predecessor.resolveS2sCollision(conn, (&pair.a).remoteName()));
        predecessor.driveS2sSecured(conn, &pair.a, "");
    }
    try std.testing.expect(predecessor.sealSecuredLink(conn, &pair.a, &pieces, &blobs));
    try std.testing.expectEqual(@as(usize, 1), pieces.items.len);
    try std.testing.expectEqual(.s2s_link, pieces.items[0].kind);
    const snap = try s2s_snapshot.decode(pieces.items[0].bytes, s2s_snapshot.schema_version);
    try std.testing.expectEqual(before_recv_counter + 1, snap.recv_counter);
    try std.testing.expectEqual(sockets[0], snap.fd);
    try std.testing.expect((snap.caps & s2s_snapshot.cap_secure_relay_v2) != 0);
    try std.testing.expect((snap.caps & s2s_snapshot.cap_event_spine_v2) != 0);

    // Transfer descriptor ownership away from the predecessor fixture exactly
    // as execve would. The stack-owned pair.a remains alive only as an oracle;
    // the successor constructs an independent resumed SecuredLink from `snap`.
    conn.s2s_secured = null;
    conn.fd = -1;

    var successor = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .server_name = "upgrade-stream-a.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
        .mesh_pass = "session-replay-secret",
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer successor.deinit();
    server_mod.current_reactor = &successor.reactors[0];
    try std.testing.expect(successor.adoptInheritedS2sLink(snap, true) != null);

    var adopted: ?*ConnState = null;
    var clients = successor.reactors[0].clients.iterator();
    while (clients.next()) |entry| {
        if (entry.value.fd == sockets[0] and entry.value.s2s_secured != null) {
            try std.testing.expect(adopted == null);
            adopted = entry.value;
        }
    }
    const adopted_conn = adopted orelse return error.TestUnexpectedResult;
    const resumed = adopted_conn.s2s_secured orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(snap.recv_counter, resumed.exportOuter().recv_counter);
    try std.testing.expect(resumed.supportsSecureRelayV2());
    try std.testing.expect(resumed.supportsEventSpineV2());

    // Successor -> live peer: the carried response plus mandatory RESYNC remain
    // valid at the next send counter. RESYNC is observed exactly once.
    const peer_recv_before = pair.b.exportOuter().recv_counter;
    const successor_wire = try copyTestSendQ(allocator, adopted_conn);
    defer allocator.free(successor_wire);
    try std.testing.expect(successor_wire.len != 0);
    resetTestSendQ(adopted_conn);
    try pair.b.feed(successor_wire, 701);
    try std.testing.expect(pair.b.exportOuter().recv_counter > peer_recv_before);
    try std.testing.expect(pair.b.takeResyncRequest());
    try std.testing.expect(!pair.b.takeResyncRequest());

    // RESYNC can make the peer answer with its current roster. Drain that
    // ordinary post-adoption exchange in both directions before minting the
    // single record whose exactly-once delivery is asserted below; discarding
    // either side would deliberately create a record-counter hole.
    var pump_rounds: usize = 0;
    while (pair.b.outbound().len != 0 or resumed.outbound().len != 0) : (pump_rounds += 1) {
        if (pump_rounds == 32) return error.TestUnexpectedResult;
        const peer_out = try allocator.dupe(u8, pair.b.outbound());
        defer allocator.free(peer_out);
        const resumed_out = try allocator.dupe(u8, resumed.outbound());
        defer allocator.free(resumed_out);
        pair.b.clearOutbound();
        resumed.clearOutbound();
        if (peer_out.len != 0) try resumed.feed(peer_out, 702 + pump_rounds);
        if (resumed_out.len != 0) try pair.b.feed(resumed_out, 702 + pump_rounds);
    }
    resumed.processDeferredResidenceFrames(734);
    const baseline_changes = try resumed.takeMembershipChanges();
    defer {
        for (baseline_changes) |*change| change.deinit(allocator);
        allocator.free(baseline_changes);
    }

    // Live peer -> successor: the next signed membership is one complete AEAD
    // record and decrypts under the resumed receive counter exactly once.
    try pair.b.sendMembership(
        "#after-upgrade",
        "AfterUpgrade",
        0,
        701,
        true,
        .{ .username = "after", .realname = "After Upgrade", .host = "mesh.test" },
        "",
    );
    const post_wire = try allocator.dupe(u8, pair.b.outbound());
    defer allocator.free(post_wire);
    pair.b.clearOutbound();
    try std.testing.expect(post_wire.len > 4);
    try std.testing.expectEqual(post_wire.len, 4 + @as(usize, std.mem.readInt(u32, post_wire[0..4], .little)));
    const successor_recv_before = resumed.exportOuter().recv_counter;
    try resumed.feed(post_wire, 702);
    try std.testing.expectEqual(successor_recv_before + 1, resumed.exportOuter().recv_counter);
    resumed.processDeferredResidenceFrames(702);
    const changes = try resumed.takeMembershipChanges();
    defer {
        for (changes) |*change| change.deinit(allocator);
        allocator.free(changes);
    }
    try std.testing.expectEqual(@as(usize, 1), changes.len);
    try std.testing.expectEqualStrings("#after-upgrade", changes[0].channel);
    try std.testing.expectEqualStrings("AfterUpgrade", changes[0].nick);
}

test "UPGRADE preserves a split signed mesh frame and partial encrypted record through live recv" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var pair = try SessionReplayTestPair.init(allocator);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    const config = Config{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .server_name = "split-upgrade-a.test",
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
        .mesh_pass = "session-replay-secret",
    };
    const predecessor = createTestServer(allocator, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        predecessor.deinit();
        allocator.destroy(predecessor);
    }
    server_mod.current_reactor = &predecessor.reactors[0];

    var sockets: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
        return error.SkipZigTest;
    defer closeFd(sockets[1]);
    const id = try predecessor.rx().clients.alloc(ConnState.init(sockets[0]));
    const conn = predecessor.rx().clients.get(id).?;
    conn.overflow_allocator = allocator;
    conn.token = try tokenFromId(id);
    conn.s2s_secured = &pair.a;
    defer conn.s2s_secured = null; // The pair owns this borrowed link on every exit.

    // Use the actual signed peer encoder, then seal two valid Mooring records
    // around its midpoint. Large production batches create the same boundary;
    // this small fixture pins the exact in-flight cut without megabytes of filler.
    const member_identity = s2s_peer_mod.MemberIdentity{
        .username = "split",
        .realname = "Split Upgrade",
        .host = "mesh.test",
    };
    const channel = "#split-upgrade";
    const nick = "SplitUpgrade";
    try pair.b.inner.?.sendMembership(channel, nick, 0, 700, true, member_identity, "");
    const plaintext = try allocator.dupe(u8, pair.b.inner.?.outbound());
    defer allocator.free(plaintext);
    try std.testing.expect(plaintext.len > 2 * s2s_frame.header_len);
    const split_at = plaintext.len / 2;
    const sender = pair.b.exportOuter();
    const initial_counter = pair.a.recv_counter;
    try std.testing.expectEqual(initial_counter, sender.send_counter);
    const wire = try allocator.alloc(u8, plaintext.len + 2 * (4 + 16));
    defer allocator.free(wire);
    var offset: usize = 0;
    for ([_][]const u8{ plaintext[0..split_at], plaintext[split_at..] }, 0..) |chunk, index| {
        const body_len = chunk.len + 16;
        std.mem.writeInt(u32, wire[offset..][0..4], @intCast(body_len), .little);
        var aad: [8]u8 = undefined;
        const counter = sender.send_counter + @as(u64, @intCast(index));
        std.mem.writeInt(u64, &aad, counter, .little);
        sender.established.sealRecord(counter, &aad, chunk, wire[offset + 4 ..][0..body_len]);
        offset += 4 + body_len;
    }
    pair.b.inner.?.clearOutbound();
    pair.b.send_counter += 2;
    const first_record_len = 4 + split_at + 16;
    const cut = first_record_len + 9; // Complete first record + next header and ciphertext.

    try predecessor.armRecv(conn);
    _ = try predecessor.rx().ring.submit();
    try writeAllFd(sockets[1], wire[0..cut]);
    _ = try predecessor.rx().ring.submitAndWait(1);
    try predecessor.quiesceOwnedSocketIo();
    try std.testing.expect(!conn.closing);
    try std.testing.expect(!conn.recv_armed and !conn.send_armed);
    try std.testing.expectEqual(initial_counter + 1, pair.a.recv_counter);
    try std.testing.expect(pair.a.findRemoteMember(nick) == null);

    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(allocator);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| allocator.free(blob);
        blobs.deinit(allocator);
    }
    if (conn.s2s_semantic_admission == null) {
        try std.testing.expect(!predecessor.resolveS2sCollision(conn, (&pair.a).remoteName()));
        predecessor.driveS2sSecured(conn, &pair.a, "");
    }
    try std.testing.expect(predecessor.sealSecuredLink(conn, &pair.a, &pieces, &blobs));
    try std.testing.expectEqual(@as(usize, 1), pieces.items.len);
    const snap = try s2s_snapshot.decode(pieces.items[0].bytes, s2s_snapshot.schema_version);
    try std.testing.expectEqualSlices(u8, plaintext[0..split_at], snap.inner_inbuf);
    try std.testing.expectEqualSlices(u8, wire[first_record_len..cut], snap.rec_inbuf);
    try std.testing.expectEqual(initial_counter + 1, snap.recv_counter);

    const successor = try createTestServer(allocator, config);
    defer {
        successor.deinit();
        allocator.destroy(successor);
    }
    server_mod.current_reactor = &successor.reactors[0];
    const watcher_id = try addTestLocalClient(successor, "Watcher", null);
    const watcher = successor.connFor(watcher_id).?;
    watcher.test_sendq_capture = true;
    _ = try successor.world.join(channel, worldIdFromClient(watcher_id));

    // Transfer the preserved descriptor only when the successor is ready to
    // stage it. A failed adoption owns and closes it; the predecessor cannot.
    conn.s2s_secured = null;
    conn.fd = -1;
    const adopted_id = successor.adoptInheritedS2sLink(snap, true) orelse return error.TestUnexpectedResult;
    const adopted = successor.connFor(adopted_id).?;
    const resumed = adopted.s2s_secured.?;
    try std.testing.expectEqualSlices(u8, snap.inner_inbuf, resumed.exportOuter().inner_inbuf);
    try std.testing.expectEqualSlices(u8, snap.rec_inbuf, resumed.exportOuter().rec_inbuf);
    try std.testing.expect(!adopted.recv_armed and !adopted.send_armed);

    // The remaining ciphertext crosses the real socket completion and daemon
    // admission path. Both buffers must empty, and one authenticated JOIN must
    // reach the local client without a reconnect or a missing prefix.
    try successor.armRecv(adopted);
    _ = try successor.rx().ring.submit();
    try writeAllFd(sockets[1], wire[cut..]);
    _ = try successor.rx().ring.submitAndWait(1);
    try successor.quiesceOwnedSocketIo();
    try std.testing.expect(!adopted.closing);
    try std.testing.expectEqual(initial_counter + 2, resumed.recv_counter);
    try std.testing.expectEqual(@as(usize, 0), resumed.exportOuter().inner_inbuf.len);
    try std.testing.expectEqual(@as(usize, 0), resumed.exportOuter().rec_inbuf.len);
    try std.testing.expect(resumed.findRemoteMember(nick) != null);
    try std.testing.expectEqual(@as(usize, 1), resumed.channelMembers(channel).len);
    const expected_join = ":SplitUpgrade!split@mesh.test JOIN :#split-upgrade\r\n";
    const first_output = try copyTestSendQ(allocator, watcher);
    defer allocator.free(first_output);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(first_output, expected_join));

    // A current-peer repair repeating the same signed membership remains
    // idempotent after the split-frame resume and consumes the next counter.
    try pair.b.sendMembership(channel, nick, 0, 700, true, member_identity, "");
    successor.rx().socket_io_quiescing = false;
    try successor.armRecv(adopted);
    _ = try successor.rx().ring.submit();
    try writeAllFd(sockets[1], pair.b.outbound());
    _ = try successor.rx().ring.submitAndWait(1);
    try successor.quiesceOwnedSocketIo();
    try std.testing.expect(!adopted.closing);
    try std.testing.expectEqual(initial_counter + 3, resumed.recv_counter);
    try std.testing.expectEqual(@as(usize, 1), resumed.channelMembers(channel).len);
    const final_output = try copyTestSendQ(allocator, watcher);
    defer allocator.free(final_output);
    try std.testing.expectEqualSlices(u8, first_output, final_output);
}

/// Shared skeleton for the two RESYNC-re-burst tests below: converge a
/// predecessor holding a remote OPER member (+o) in #root over a live secured
/// pair, seal the link (v4 roster) + the mandatory state (OGNT grants), and
/// adopt the link on a successor that has a local member `alice` in #root whose
/// SendQ the tests then assert. Returns everything the caller needs; the caller
/// decides whether to prime the grant registry (the fix vs the negative
/// control).
const ResyncQuietFixture = struct {
    predecessor: *Server,
    successor: *Server,
    pair: *SessionReplayTestPair,
    pieces: std.ArrayList(helix_live.StatePiece),
    blobs: std.ArrayList([]u8),
    sockets: [2]linux.fd_t,
    alice: *ConnState,
    resumed: *secured_s2s_link.SecuredLink,
    grant_kp: std.crypto.sign.Ed25519.KeyPair,
    op_status: u4,
    now: u64,

    const trev_ident = s2s_peer_mod.MemberIdentity{
        .username = "trev",
        .realname = "Trevor",
        .host = "cloak.ircx.us",
        .account = "trev",
    };

    fn verifyTrevResidence(
        _: *anyopaque,
        account: []const u8,
        nick: []const u8,
        _: u64,
        _: bool,
    ) s2s_link.S2sLink.ResidenceDecision {
        if (std.ascii.eqlIgnoreCase(account, "trev") and std.ascii.eqlIgnoreCase(nick, "trev"))
            return .trusted;
        return .untrusted;
    }

    fn trevResidenceVerifier(ctx: *anyopaque) s2s_link.S2sLink.ResidenceVerifier {
        return .{ .ctx = ctx, .verify_fn = verifyTrevResidence };
    }

    fn init(alloc: std.mem.Allocator, pair: *SessionReplayTestPair) !ResyncQuietFixture {
        const op_status: u4 = @truncate(chanmode.MemberModes.fromModes(&.{.op}).bits);

        var predecessor = createTestServer(alloc, .{
            .host = "127.0.0.1",
            .port = 0,
            .node_id = pair.ida.shortId(),
            .server_name = "resync-quiet-a.test",
            .node_identity = &pair.ida,
            .crypto_io = std.testing.io,
            .mesh_pass = "session-replay-secret",
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => {
                if (comptime builtin.os.tag == .openbsd) return err;
                return error.SkipZigTest;
            },
            else => return err,
        };
        errdefer {
            predecessor.deinit();
            alloc.destroy(predecessor);
        }
        server_mod.current_reactor = &predecessor.reactors[0];
        pair.a.setResidenceVerifier(trevResidenceVerifier(predecessor));

        var sockets: [2]linux.fd_t = undefined;
        if (comptime builtin.os.tag == .openbsd) {
            if (posix.system.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets) != 0)
                return error.SocketUnavailable;
            errdefer {
                closeFd(sockets[0]);
                closeFd(sockets[1]);
            }
            try os_runtime.setCloexec(sockets[0], true);
            try os_runtime.setCloexec(sockets[1], true);
        } else {
            if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
                return error.SkipZigTest;
        }
        var socket0_owned_by_fixture = true;
        errdefer if (socket0_owned_by_fixture) closeFd(sockets[0]);
        errdefer closeFd(sockets[1]);

        const peer_id = try predecessor.reactors[0].clients.alloc(ConnState.init(sockets[0]));
        socket0_owned_by_fixture = false;
        const peer_conn = predecessor.reactors[0].clients.get(peer_id).?;
        peer_conn.overflow_allocator = alloc;
        peer_conn.token = try tokenFromId(peer_id);
        peer_conn.s2s_secured = &pair.a;
        // The pair owns this borrowed link even if fixture preparation fails.
        errdefer peer_conn.s2s_secured = null;

        // Pre-upgrade convergence: the peer projects remote oper `trev` as an
        // OP (+o) member of #root; the predecessor's route table converges and
        // its (already-announced) transitions are consumed.
        // The account is residence-verified mesh identity. Prefix routing must
        // resolve grants through that account-to-display mapping; an empty
        // account is intentionally ineligible and would correctly stay quiet.
        try pair.b.sendMembership("#root", "trev", op_status, 700, true, trev_ident, "");
        const pre_wire = try alloc.dupe(u8, pair.b.outbound());
        defer alloc.free(pre_wire);
        pair.b.clearOutbound();
        predecessor.world.lockWrite();
        {
            defer predecessor.world.unlockWrite();
            try std.testing.expect(!predecessor.resolveS2sCollision(peer_conn, pair.a.remoteName()));
            predecessor.driveS2sSecured(peer_conn, &pair.a, pre_wire);
        }
        try std.testing.expect(predecessor.canonicalMeshCaptureOwner(peer_conn));

        // The converged pre-upgrade grant registry: trev's oper_override grant,
        // exactly as `applyMeshGrant` stored it when the grant first arrived.
        const now = predecessor.grantNowU64();
        _ = predecessor.oper_grants.upsert(.{
            .account = "trev",
            .privilege_bits = oper_mod.OperPrivileges.initMany(&.{.oper_override}).toBits(),
            .class = "netadmin",
            .title = "",
            .issuer_node = "resync-quiet-b.test",
            .incarnation = 100,
            .issued_ms = now,
            .expiry_ms = now + Server.oper_grant_ttl_ms,
        });

        // Seal: the mandatory state (carries the OGNT grants piece) and the
        // secured link (carries the v4 roster incl. trev's +o and hlc 700).
        var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
        errdefer pieces.deinit(alloc);
        var blobs: std.ArrayList([]u8) = .empty;
        errdefer {
            for (blobs.items) |blob| alloc.free(blob);
            blobs.deinit(alloc);
        }
        try admitAndQuiesceSecuredFixtureForTest(predecessor, peer_id, &pair.a, &pair.b, sockets[1]);
        try appendCurrentMandatoryUpgradeStateForTest(predecessor, &pieces, &blobs);
        try std.testing.expect(predecessor.sealSecuredLink(peer_conn, &pair.a, &pieces, &blobs));

        // Transfer descriptor ownership exactly as execve would.
        peer_conn.s2s_secured = null;
        peer_conn.fd = -1;
        socket0_owned_by_fixture = true;

        var successor = createTestServer(alloc, .{
            .host = "127.0.0.1",
            .port = 0,
            .node_id = pair.ida.shortId(),
            .server_name = "resync-quiet-a.test",
            .node_identity = &pair.ida,
            .crypto_io = std.testing.io,
            .mesh_pass = "session-replay-secret",
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => {
                if (comptime builtin.os.tag == .openbsd) return err;
                return error.SkipZigTest;
            },
            else => return err,
        };
        errdefer {
            successor.deinit();
            alloc.destroy(successor);
        }
        server_mod.current_reactor = &successor.reactors[0];

        // The successor's carried World image: alice (a local client whose view
        // was preserved across the swap) in #root, with the topic the World
        // capsule carries.
        const alice_id = try addTestLocalClient(successor, "alice", null);
        const alice = successor.connFor(alice_id).?;
        alice.overflow_allocator = alloc;
        alice.session.registration.registered = true;
        if (comptime builtin.os.tag == .openbsd) {
            // Only the declared fixture sink bypasses I/O. An ordinary invalid
            // descriptor must still fail native admission without poisoning a
            // real reactor registration or consuming its token.
            var invalid = ConnState.init(-1);
            invalid.token = alice.token;
            invalid.send_buf[0] = 'x';
            invalid.send_len = 1;
            try std.testing.expectError(error.MissingOp, successor.armSendIfNeeded(&invalid));
            try std.testing.expect(!invalid.send_armed and !alice.send_armed);
            try std.testing.expect(!alice.closing);
        }
        _ = try successor.world.join("#root", worldIdFromClient(alice_id));
        // Topic setter is trev (+o via the carried link roster): the receiver's
        // +t defense resolves the setter across the combined projection, so a
        // non-op setter would be rejected there and mask what these tests
        // actually prove (the unchanged-re-affirmation dedup).
        try successor.world.setTopic("#root", "stormy weather", "trev", 1234);

        // Adopt the preserved link: primes the carried v4 roster (trev, +o,
        // hlc 700) BEFORE any RESYNC processing.
        const link_bytes = upgradePieceBytesForTest(pieces.items, .s2s_link) orelse
            return error.TestUnexpectedResult;
        const snap = try s2s_snapshot.decode(link_bytes, s2s_snapshot.schema_version);
        try std.testing.expect(snap.roster_count != 0);
        // The adopter consumes the descriptor on either success or refusal.
        socket0_owned_by_fixture = false;
        try std.testing.expect(successor.adoptInheritedS2sLink(snap, true) != null);
        var resumed: ?*secured_s2s_link.SecuredLink = null;
        var clients_it = successor.reactors[0].clients.iterator();
        while (clients_it.next()) |entry| {
            if (entry.value.fd == sockets[0]) resumed = entry.value.s2s_secured;
        }

        const grant_kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x42)));
        const resumed_link = resumed orelse return error.TestUnexpectedResult;
        resumed_link.setResidenceVerifier(trevResidenceVerifier(successor));
        const resumed_id = successor.adoptedClientIdByFd(sockets[0]) orelse return error.TestUnexpectedResult;
        const resumed_conn = successor.connFor(clientIdFromMonitor(resumed_id)).?;
        successor.world.lockWrite();
        {
            defer successor.world.unlockWrite();
            try std.testing.expect(!successor.resolveS2sCollision(resumed_conn, resumed_link.remoteName()));
            successor.driveS2sSecured(resumed_conn, resumed_link, "");
        }
        try std.testing.expect(successor.canonicalMeshCaptureOwner(resumed_conn));
        return .{
            .predecessor = predecessor,
            .successor = successor,
            .pair = pair,
            .pieces = pieces,
            .blobs = blobs,
            .sockets = sockets,
            .alice = alice,
            .resumed = resumed_link,
            .grant_kp = grant_kp,
            .op_status = op_status,
            .now = now,
        };
    }

    /// Prime the successor's grant registry from the sealed OGNT piece — the
    /// same decode + infallible upserts the adoption commit edge performs
    /// (proven end-to-end by the arena-path adopt test above).
    fn primeGrants(self: *ResyncQuietFixture) !void {
        const bytes = upgradeOperGrantBytesForTest(self.pieces.items) orelse
            return error.TestUnexpectedResult;
        const gsnap = try oper_grant_snapshot.decodeCurrent(bytes);
        self.successor.grant_incarnation = @max(self.successor.grant_incarnation, gsnap.mint_incarnation);
        var it = gsnap.iterator();
        while (it.next()) |g| _ = self.successor.oper_grants.upsert(g);
    }

    /// One signed grant re-mint for trev, as the peer's post-RESYNC opers burst
    /// re-sends it: fresh (higher) incarnation, UNCHANGED privileges.
    fn applyRemintedGrant(self: *ResyncQuietFixture, incarnation: u64, privilege_bits: u64) !bool {
        var buf: [oper_cred_share.max_grant_len]u8 = undefined;
        const n = try oper_cred_share.sign(self.grant_kp, .{
            .account = "trev",
            .privilege_bits = privilege_bits,
            .class = "netadmin",
            .title = "",
            .issuer_node = "resync-quiet-b.test",
            .incarnation = incarnation,
            .issued_ms = self.now,
            .expiry_ms = self.now + Server.oper_grant_ttl_ms,
        }, &buf);
        return self.successor.applyMeshGrant(buf[0..n], self.grant_kp.public_key.toBytes());
    }

    /// Feed one peer->successor burst and run the daemon drains, mirroring the
    /// established-link drive order.
    fn feedAndDrain(self: *ResyncQuietFixture, alloc: std.mem.Allocator, now_ms: u64) !void {
        const wire = try alloc.dupe(u8, self.pair.b.outbound());
        defer alloc.free(wire);
        self.pair.b.clearOutbound();
        if (wire.len != 0) try self.resumed.feed(wire, now_ms);
        self.resumed.processDeferredResidenceFrames(now_ms);
        var clients = self.successor.reactors[0].clients.iterator();
        var owner: ?*ConnState = null;
        while (clients.next()) |entry| {
            if (entry.value.s2s_secured == self.resumed) owner = entry.value;
        }
        self.successor.drainIdentityTransitions(owner orelse return error.TestUnexpectedResult, self.resumed);
        self.successor.drainChannelModeFlagChanges(owner orelse return error.TestUnexpectedResult, self.resumed);
        self.successor.drainTopicChanges(owner orelse return error.TestUnexpectedResult, self.resumed);
    }

    fn deinit(self: *ResyncQuietFixture, alloc: std.mem.Allocator) void {
        for (self.blobs.items) |blob| alloc.free(blob);
        self.blobs.deinit(alloc);
        self.pieces.deinit(alloc);
        closeFd(self.sockets[1]);
        self.successor.deinit();
        alloc.destroy(self.successor);
        self.predecessor.deinit();
        alloc.destroy(self.predecessor);
    }
};

test "UPGRADE resume: peer RESYNC re-burst of unchanged remote state emits zero client-visible lines" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var pair = try SessionReplayTestPair.init(alloc);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var fx = try ResyncQuietFixture.init(alloc, &pair);
    defer fx.deinit(alloc);

    // THE FIX under test: the carried grant registry is primed before any
    // re-mint can be processed (arena-path adoption does this at its commit
    // edge; the negative-control test below omits exactly this step).
    try fx.primeGrants();

    resetTestSendQ(fx.alice);

    // The peer's post-RESYNC re-burst of UNCHANGED converged state: the same
    // member (+o, fresh hlc), the same topic (fresh hlc — `sendTopicBurstTo`
    // always stamps a fresh one), the same aggregate mode flags, and the
    // re-minted oper grant (fresh incarnation, unchanged privileges).
    fx.successor.world.lockWrite();
    try pair.b.sendMembership("#root", "trev", fx.op_status, 900, true, ResyncQuietFixture.trev_ident, "");
    try pair.b.sendTopic("#root", "stormy weather", "trev", 1234, 901, true);
    try pair.b.sendChannelModeFlags("#root", fx.successor.channelModeFlagBits("#root"), 902);
    try fx.feedAndDrain(alloc, 903);
    try std.testing.expect(try fx.applyRemintedGrant(
        101,
        oper_mod.OperPrivileges.initMany(&.{.oper_override}).toBits(),
    ));
    fx.successor.world.unlockWrite();

    // ZERO spurious client-visible lines for the unchanged member: no JOIN, no
    // +Y/oper MODE, no member-mode MODE, no channel-mode MODE, no TOPIC, no
    // NICK — alice's view was preserved across the swap and must stay silent.
    const quiet = try copyTestSendQ(alloc, fx.alice);
    defer alloc.free(quiet);
    try std.testing.expectEqualStrings("", quiet);

    // Genuine member/topic changes after adoption still surface exactly once.
    // Revoking override must emit a single derived -Y for the remote oper.
    fx.successor.world.lockWrite();
    const op_voice: u4 = @truncate(chanmode.MemberModes.fromModes(&.{ .op, .voice }).bits);
    try pair.b.sendMembership("#root", "trev", op_voice, 950, true, ResyncQuietFixture.trev_ident, "kain");
    try pair.b.sendTopic("#root", "calm seas", "trev", 2000, 951, true);
    try fx.feedAndDrain(alloc, 952);
    try std.testing.expect(try fx.applyRemintedGrant(102, 0));
    fx.successor.world.unlockWrite();

    const changed = try copyTestSendQ(alloc, fx.alice);
    defer alloc.free(changed);
    try std.testing.expect(std.mem.indexOf(u8, changed, "MODE #root +v trev") != null);
    try std.testing.expect(std.mem.indexOf(u8, changed, "TOPIC #root :calm seas") != null);
    // Exactly once each.
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, changed, "TOPIC #root"));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, changed, "MODE #root -Y trev"));
    // And still no spurious re-JOIN anywhere in the whole exchange.
    try std.testing.expect(std.mem.indexOf(u8, changed, "JOIN") == null);
    try std.testing.expect(std.mem.indexOf(u8, changed, "NICK") == null);
    try std.testing.expect(std.mem.indexOf(u8, changed, "+Y") == null);
}

test "UPGRADE resume: first override grant after missing registry projects +Y once" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var pair = try SessionReplayTestPair.init(alloc);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var fx = try ResyncQuietFixture.init(alloc, &pair);
    defer fx.deinit(alloc);

    // Deliberately DO NOT prime the grant registry — the first live override
    // grant must project remote `*` / +Y (display edge), not stay silent.
    try fx.successor.world.setTopic("#root", "", "", 0);
    resetTestSendQ(fx.alice);

    fx.successor.world.lockWrite();
    try pair.b.sendTopic("#root", "stormy weather", "trev", 1234, 901, true);
    try fx.feedAndDrain(alloc, 903);
    try std.testing.expect(try fx.applyRemintedGrant(
        101,
        oper_mod.OperPrivileges.initMany(&.{.oper_override}).toBits(),
    ));
    fx.successor.world.unlockWrite();

    const first = try copyTestSendQ(alloc, fx.alice);
    defer alloc.free(first);
    try std.testing.expect(std.mem.indexOf(u8, first, "TOPIC #root :stormy weather") != null);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, first, "MODE #root +Y trev"));

    // Same-privilege remint (30s anti-entropy) must stay silent.
    resetTestSendQ(fx.alice);
    fx.successor.world.lockWrite();
    try std.testing.expect(try fx.applyRemintedGrant(
        102,
        oper_mod.OperPrivileges.initMany(&.{.oper_override}).toBits(),
    ));
    fx.successor.world.unlockWrite();

    const quiet_refresh = try copyTestSendQ(alloc, fx.alice);
    defer alloc.free(quiet_refresh);
    try std.testing.expectEqualStrings("", quiet_refresh);
}

test "UPGRADE timer deferral still dispatches later recv CQE in copied batch" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    defer server_mod.upgrade_signal_requested.store(false, .seq_cst);

    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    var sockets: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
        return error.SkipZigTest;
    defer closeFd(sockets[1]);
    const id = try server.reactors[0].clients.alloc(ConnState.init(sockets[0]));
    const conn = server.reactors[0].clients.get(id).?;
    conn.overflow_allocator = std.testing.allocator;
    conn.token = try tokenFromId(id);
    conn.recv_armed = true;
    conn.recv_cancel_pending = true;
    server.reactors[0].socket_io_quiescing = true;

    server_mod.upgrade_signal_requested.store(true, .seq_cst);
    var handler = CompletionHandler{ .server = &server };
    handler.onCompletion(.{ .timeout = {} });
    handler.onCompletion(.{ .recv = .{
        .token = conn.token,
        .res = -@as(i32, @backingInt(linux.E.CANCELED)),
        .more = false,
    } });

    try std.testing.expect(server.reactors[0].deferred_upgrade != null);
    try std.testing.expect(!conn.recv_armed);
    try std.testing.expect(!conn.recv_cancel_pending);
    server.reactors[0].deferred_upgrade = null;
    server.reactors[0].socket_io_quiescing = false;
}

test "UPGRADE quiesce applies completed unreaped recv before safe point" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;

    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    var sockets: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
        return error.SkipZigTest;
    defer closeFd(sockets[1]);
    const id = try server.reactors[0].clients.alloc(ConnState.init(sockets[0]));
    const conn = server.reactors[0].clients.get(id).?;
    conn.overflow_allocator = std.testing.allocator;
    conn.token = try tokenFromId(id);
    try server.armRecv(conn);
    _ = try server.reactors[0].ring.submit();
    try writeAllFd(sockets[1], "NICK retained\r\n");
    _ = try server.reactors[0].ring.submitAndWait(1);

    try server.quiesceOwnedSocketIo();
    try std.testing.expect(!conn.recv_armed);
    try std.testing.expect(!conn.recv_cancel_pending);
    try std.testing.expectEqualStrings("retained", conn.session.displayName());
    server.resumeOwnedSocketIo();
    try std.testing.expect(!server.reactors[0].socket_io_quiescing);
}

test "UPGRADE send completion and exact cancel retain the unsent suffix" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;

    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    var sockets: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
        return error.SkipZigTest;
    defer closeFd(sockets[1]);
    const id = try server.reactors[0].clients.alloc(ConnState.init(sockets[0]));
    const conn = server.reactors[0].clients.get(id).?;
    conn.overflow_allocator = std.testing.allocator;
    conn.token = try tokenFromId(id);
    @memcpy(conn.send_buf[0..6], "abcdef");
    conn.send_len = 6;
    conn.send_armed = true;
    conn.send_cancel_pending = true;
    conn.send_submitted_len = 6;
    conn.send_submitted_offset = 0;
    server.reactors[0].socket_io_quiescing = true;

    try server.handleSend(.{ .token = conn.token, .res = 2, .more = false, .notif = false });
    try std.testing.expectEqual(@as(usize, 2), conn.send_offset);
    try std.testing.expectEqualStrings("cdef", conn.send_buf[conn.send_offset..conn.send_len]);
    conn.send_armed = true;
    conn.send_cancel_pending = true;
    conn.send_submitted_len = 4;
    conn.send_submitted_offset = 2;
    try server.handleSend(.{
        .token = conn.token,
        .res = -@as(i32, @backingInt(linux.E.CANCELED)),
        .more = false,
        .notif = false,
    });
    try std.testing.expectEqual(@as(usize, 2), conn.send_offset);
    try std.testing.expectEqualStrings("cdef", conn.send_buf[conn.send_offset..conn.send_len]);
    try std.testing.expect(!conn.send_armed);
    try std.testing.expect(!conn.send_cancel_pending);
    server.reactors[0].socket_io_quiescing = false;
}

test "UPGRADE SEND_ZC MORE retains cancel ownership through notification" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;

    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    var sockets: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
        return error.SkipZigTest;
    defer closeFd(sockets[1]);
    const id = try server.reactors[0].clients.alloc(ConnState.init(sockets[0]));
    const conn = server.reactors[0].clients.get(id).?;
    conn.overflow_allocator = std.testing.allocator;
    conn.token = try tokenFromId(id);
    server.noteClientAccepted(conn);
    server.reactors[0].socket_io_quiescing = true;
    conn.closing = true;
    conn.close_reason = "test quiesce close";
    @memcpy(conn.send_buf[0..4], "wire");
    conn.send_len = 4;
    conn.send_offset = 0;
    conn.send_submitted_len = 4;
    conn.send_submitted_offset = 0;
    conn.send_armed = true;
    conn.send_zc_armed = true;
    conn.send_cancel_pending = true;

    try server.handleSend(.{ .token = conn.token, .res = 4, .more = true, .notif = false });
    try std.testing.expect(conn.send_armed);
    try std.testing.expect(conn.send_zc_armed);
    try std.testing.expect(conn.send_cancel_pending);
    try std.testing.expectEqual(@as(usize, 4), conn.send_offset);
    try std.testing.expect(!(try server.submitSendCancelIfNeeded(conn)));

    // MORE leaves the slot and buffer owned. The notification releases both,
    // clears the pending cancel once, and completes the already-latched close.
    try server.handleSend(.{ .token = conn.token, .res = 0, .more = false, .notif = true });
    try std.testing.expect(server.reactors[0].clients.get(id) == null);
    try std.testing.expectEqual(@as(i64, 0), server.stats.connections_active.load(.acquire));
    try std.testing.expectEqual(@as(u64, 1), server.stats.connections_total.load(.acquire));
}

test "UPGRADE quiet recv exact cancel rearms on failure resume" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;

    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    var sockets: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
        return error.SkipZigTest;
    defer closeFd(sockets[1]);
    const id = try server.reactors[0].clients.alloc(ConnState.init(sockets[0]));
    const conn = server.reactors[0].clients.get(id).?;
    conn.overflow_allocator = std.testing.allocator;
    conn.token = try tokenFromId(id);
    try server.armRecv(conn);
    _ = try server.reactors[0].ring.submit();

    try server.quiesceOwnedSocketIo();
    try std.testing.expect(!conn.recv_armed);
    try std.testing.expect(!conn.recv_cancel_pending);
    server.resumeOwnedSocketIo();
    try std.testing.expect(!server.reactors[0].socket_io_quiescing);
    try std.testing.expect(conn.recv_armed);
}

test "UPGRADE canceled CONNECT survives SQ-full and retries through fair activation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .ring_entries = 8,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const fd = if (comptime builtin.os.tag == .openbsd) try socketTcp() else try socketTcp6();
    const id = try server.reactors[0].clients.alloc(ConnState.init(fd));
    const conn = server.reactors[0].clients.get(id).?;
    conn.overflow_allocator = std.testing.allocator;
    conn.token = try tokenFromId(id);
    conn.s2s_connect_addr = try sockaddrForHost("127.0.0.1", 9, 2_000);
    conn.s2s_dial_target_known = true;
    conn.s2s_initiator = true;
    conn.connect_rearm_pending = true;

    var long_timeout = linux.kernel_timespec{ .sec = 60, .nsec = 0 };
    var filled = false;
    for (0..64) |index| {
        // Native timers are keyed by token. Fill with distinct registrations
        // so this exercises queue pressure rather than duplicate ownership.
        const fill_token = if (comptime builtin.os.tag == .openbsd)
            RingFdToken{ .slot = @intCast(1_000 + index), .gen = 1 }
        else
            timer_token;
        server.reactors[0].ring.submitTimeout(fill_token, &long_timeout) catch |err| switch (err) {
            error.SubmissionQueueFull => {
                filled = true;
                break;
            },
            else => return err,
        };
    }
    try std.testing.expect(filled);

    try std.testing.expect(try server.activatePendingSocketIo());
    try std.testing.expect(conn.connect_rearm_pending);
    try std.testing.expect(!conn.connect_armed);

    _ = try server.reactors[0].ring.submit();
    _ = try server.activatePendingSocketIo();
    try std.testing.expect(!conn.connect_rearm_pending);
    try std.testing.expect(conn.connect_armed);
}

test "UPGRADE final fixed point carries post-barrier marker on all four shards" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0, .num_shards = 4 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    if (server.reactors.len != 4) return error.SkipZigTest;
    server.fabric = reactor_fabric.ReactorFabric.init(alloc, 4) catch |err| switch (err) {
        error.ReactorWakeUnsupported => return error.SkipZigTest,
        else => return err,
    };

    var peers: [4]linux.fd_t = @splat(-1);
    defer for (peers) |fd| if (fd >= 0) closeFd(fd);
    var ids: [4]client_model.ClientId = undefined;
    const markers = [_][]const u8{ "seq7-shard0", "seq7-shard1", "seq7-shard2", "seq7-shard3" };
    for (server.reactors, 0..) |*r, i| {
        server_mod.current_reactor = r;
        var sockets: [2]linux.fd_t = undefined;
        if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
            return error.SkipZigTest;
        peers[i] = sockets[1];
        ids[i] = try r.clients.alloc(ConnState.init(sockets[0]));
        const conn = r.clients.get(ids[i]).?;
        conn.overflow_allocator = alloc;
        conn.token = try tokenFromId(ids[i]);
        var nick_buf: [16]u8 = undefined;
        try conn.session.setNick(try std.fmt.bufPrint(&nick_buf, "fixed{d}", .{i}));
        conn.session.registration.registered = true;
        r.socket_io_quiescing = true;

        const buf = server.fabric.?.acquire(@intCast(i), markers[i]) orelse return error.TestUnexpectedResult;
        if (!server.fabric.?.sendTo(@intCast(i), .{ .to = ids[i], .buf = buf })) {
            server.fabric.?.release(@intCast(i), buf);
            return error.TestUnexpectedResult;
        }
    }

    server_mod.current_reactor = &server.reactors[0];
    server.world.lockWrite();
    const progress = server.drainAllUpgradeFabricFixedPointLocked() catch |err| {
        server.world.unlockWrite();
        return err;
    };
    server.world.unlockWrite();
    try std.testing.expectEqual(@as(usize, 4), progress);
    server.world.lockWrite();
    const second_progress = server.drainAllUpgradeFabricFixedPointLocked() catch |err| {
        server.world.unlockWrite();
        return err;
    };
    server.world.unlockWrite();
    try std.testing.expectEqual(@as(usize, 0), second_progress);
    try std.testing.expectEqual(@as(u64, 0), server.crossShardDrops());
    for (server.reactors, 0..) |*r, i| {
        const conn = r.clients.get(ids[i]).?;
        try std.testing.expectEqualStrings(markers[i], conn.send_buf[conn.send_offset..conn.send_len]);
    }

    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |b| alloc.free(b);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    var carried_fds: [4]linux.fd_t = undefined;
    var fd_count: usize = 0;
    var counts = Server.SealCounts{};
    for (server.reactors) |*r|
        server.sealShardClients(r, &pieces, &blobs, &carried_fds, &fd_count, &counts);
    try std.testing.expectEqual(@as(usize, 4), counts.clients);
    try std.testing.expectEqual(@as(usize, 4), counts.clients_expected);

    var seen: [4]u8 = @splat(0);
    for (pieces.items) |piece| {
        if (piece.kind != .clients) continue;
        const snap = try session_snapshot.decode(piece.bytes);
        for (markers, 0..) |marker, i| {
            if (std.mem.eql(u8, snap.pending_out, marker)) seen[i] += 1;
        }
    }
    for (seen) |count| try std.testing.expectEqual(@as(u8, 1), count);
}

test "UPGRADE quiesce generation CAS and RESUMING completion are exact" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0, .num_shards = 2 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    try std.testing.expectEqual(@as(usize, 2), server.reactors.len);
    server_mod.current_reactor = &server.reactors[0];

    // Only one contender can own initialization and reset the monotonic
    // counters. This pure seam avoids issuing SINGLE_ISSUER ring operations
    // from a non-owner thread (the old threaded test did exactly that).
    try std.testing.expect(server.upgrade_quiesce_shard.cmpxchgStrong(
        no_quiesce_shard,
        initializing_quiesce_shard,
        .acq_rel,
        .acquire,
    ) == null);
    try std.testing.expect(server.upgrade_quiesce_shard.cmpxchgStrong(
        no_quiesce_shard,
        initializing_quiesce_shard,
        .acq_rel,
        .acquire,
    ) != null);

    server.upgrade_expected_siblings.store(1, .release);
    server.upgrade_resume_done.store(0, .release);
    server.upgrade_coordinator_resumed.store(true, .release);
    server.upgrade_quiesce_shard.store(resuming_quiesce_shard, .release);
    server.finishUpgradeResumeIfComplete();
    try std.testing.expectEqual(resuming_quiesce_shard, server.upgrade_quiesce_shard.load(.acquire));
    server.upgrade_resume_done.store(1, .release);
    server.finishUpgradeResumeIfComplete();
    try std.testing.expectEqual(no_quiesce_shard, server.upgrade_quiesce_shard.load(.acquire));
}

test "multi-shard UPGRADE adopt re-pins carried clients across shards and serves both" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;

    // Two carried client sockets whose fd parities are the SAME. The old
    // fd-parity re-pin (fd % num_shards) put both on one shard; the
    // adoption-order round-robin must still land one client on each of the
    // two shards. A socketpair's two ends are two distinct fds; pick the even
    // end of each pair (the unpicked end stays with the test as that client's
    // remote peer).
    var sp_a: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sp_a)) != .SUCCESS) return error.SkipZigTest;
    var sp_b: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sp_b)) != .SUCCESS) return error.SkipZigTest;
    const even_a: ?usize = if (@mod(sp_a[0], 2) == 0) 0 else if (@mod(sp_a[1], 2) == 0) 1 else null;
    const even_b: ?usize = if (@mod(sp_b[0], 2) == 0) 0 else if (@mod(sp_b[1], 2) == 0) 1 else null;
    if (even_a == null or even_b == null) {
        // Pathological fd numbering (both ends of a pair share odd parity) —
        // the same-parity property is untestable with these fds; skip.
        for (sp_a) |fd| closeFd(fd);
        for (sp_b) |fd| closeFd(fd);
        return error.SkipZigTest;
    }
    const carried_a = sp_a[even_a.?]; // first in capsule order: shard 0
    const peer_a = sp_a[1 - even_a.?];
    const carried_b = sp_b[even_b.?]; // second in capsule order: shard 1
    const peer_b = sp_b[1 - even_b.?];
    defer closeFd(peer_a); // carried ends transfer to the server on adopt
    defer closeFd(peer_b);

    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0, .num_shards = 2 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    try std.testing.expectEqual(@as(usize, 2), server.reactors.len);

    var physical_owners = try UpgradePhysicalOwnersForTest.init(alloc, &.{ carried_a, carried_b });
    defer physical_owners.deinit();
    try registerUpgradeSocketClientForTest(physical_owners.source, physical_owners.ids[0], peer_a, "evenling", "auser", "A");
    try registerUpgradeSocketClientForTest(physical_owners.source, physical_owners.ids[1], peer_b, "oddling", "buser", "B");
    try physical_owners.source.quiesceOwnedSocketIo();
    try std.testing.expect(physical_owners.source.ownedSocketIoQuiesced());
    const source_a = physical_owners.source.connFor(physical_owners.ids[0]).?;
    const source_b = physical_owners.source.connFor(physical_owners.ids[1]).?;
    const blob_a = try session_snapshot.encode(alloc, .{ .nick = "evenling", .realname = "A", .fd = carried_a, .username = source_a.session.username(), .host = source_a.session.host(), .real_host = source_a.session.realHost() });
    defer alloc.free(blob_a);
    const blob_b = try session_snapshot.encode(alloc, .{ .nick = "oddling", .realname = "B", .fd = carried_b, .username = source_b.session.username(), .host = source_b.session.host(), .real_host = source_b.session.realHost() });
    defer alloc.free(blob_b);
    var monitor_a_buf: [32]u8 = undefined;
    const monitor_a = try (monitor_capsule.MonitorCapsule{ .client_id = @intCast(carried_a), .targets = &.{} }).encode(&monitor_a_buf);
    var silence_a_buf: [32]u8 = undefined;
    const silence_a = try (silence_capsule.SilenceCapsule{ .client_id = @intCast(carried_a), .masks = &.{} }).encode(&silence_a_buf);
    var monitor_b_buf: [32]u8 = undefined;
    const monitor_b = try (monitor_capsule.MonitorCapsule{ .client_id = @intCast(carried_b), .targets = &.{} }).encode(&monitor_b_buf);
    var silence_b_buf: [32]u8 = undefined;
    const silence_b = try (silence_capsule.SilenceCapsule{ .client_id = @intCast(carried_b), .masks = &.{} }).encode(&silence_b_buf);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |owned| alloc.free(owned);
        blobs.deinit(alloc);
    }
    var arena_pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer arena_pieces.deinit(alloc);
    try appendCurrentMandatoryUpgradeStateForTest(physical_owners.source, &arena_pieces, &blobs);
    try arena_pieces.appendSlice(alloc, &.{
        .{ .kind = .clients, .bytes = blob_a },
        .{ .kind = .monitor_list, .bytes = monitor_a },
        .{ .kind = .silence_list, .bytes = silence_a },
        .{ .kind = .clients, .bytes = blob_b },
        .{ .kind = .monitor_list, .bytes = monitor_b },
        .{ .kind = .silence_list, .bytes = silence_b },
    });

    try physical_owners.seal(&arena_pieces, &blobs);
    var prepared = try helix_live.prepare(alloc, .{
        .epoch = 1,
        .now_ms = 1,
        .timeout_ms = 1000,
        .arena_name = "onyx-test-multishard-adopt",
        .pieces = arena_pieces.items,
        .fds = &.{},
    });
    defer prepared.deinit();
    const dup_rc = linux.dup(prepared.runtime.arena.?.fd);
    if (linux.errno(dup_rc) != .SUCCESS) return error.SkipZigTest;
    const arena_dup: linux.fd_t = @intCast(dup_rc);

    server.config.resume_arena_fd = arena_dup;
    var state_fds = [_]linux.fd_t{ carried_a, carried_b };
    server.config.inherited_state_fds = &state_fds;
    server.config.inherited_state_fd_manifest_present = true;
    server.config.inherited_state_fd_manifest_valid = true;
    physical_owners.release();
    try server.adoptInheritedSessions();
    server_mod.current_reactor = null;
    try std.testing.expect(server.monitor.isOnline("evenling"));
    try std.testing.expect(server.monitor.isOnline("oddling"));

    // Successful adoption transfers both descriptors to their reactors and
    // clears the authoritative manifest without closing the live sockets.
    try std.testing.expectEqual(@as(usize, 0), server.config.inherited_state_fds.len);
    try std.testing.expect(!server.config.inherited_state_fd_manifest_present);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(carried_a, posix.F.GETFD, 0)));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(carried_b, posix.F.GETFD, 0)));

    // Each client re-pinned to its adoption-order shard — including the
    // NON-ZERO shard the pre-fix upgrade dropped entirely — even though both
    // carried fds share one parity.
    try std.testing.expectEqual(@as(usize, 1), server.reactors[0].clients.len());
    try std.testing.expectEqual(@as(usize, 1), server.reactors[1].clients.len());
    var it1 = server.reactors[1].clients.iterator();
    const shard1_conn = it1.next().?.value;
    try std.testing.expectEqual(carried_b, shard1_conn.fd);
    try std.testing.expect(it1.next() == null);

    // Both adopted connections are SERVED: recv was armed on each owning
    // shard's own ring, so a PING through either socket gets a PONG from the
    // successor — the zero-drop proof for a shard>0 client.
    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        server.requestStop(&run);
        thr.join();
    }
    for ([_]struct { fd: i32, ping: []const u8, pong: []const u8 }{
        .{ .fd = peer_a, .ping = "PING :even\r\n", .pong = "PONG onyx.local :even" },
        .{ .fd = peer_b, .ping = "PING :odd\r\n", .pong = "PONG onyx.local :odd" },
    }) |case| {
        try writeAllFd(case.fd, case.ping);
        var acc: std.ArrayList(u8) = .empty;
        defer acc.deinit(alloc);
        var rbuf: [1024]u8 = undefined;
        var guard: usize = 0;
        while (std.mem.indexOf(u8, acc.items, case.pong) == null) : (guard += 1) {
            if (guard > 64) return error.TestUnexpectedResult;
            const n = try readFd(case.fd, &rbuf);
            if (n == 0) return error.TestUnexpectedResult;
            try acc.appendSlice(alloc, rbuf[0..n]);
        }
    }
}

test "periodic timer tick re-mints live oper grants inside the TTL" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        defer server_mod.current_reactor = null;
        server_mod.current_reactor = &server.reactors[0];

        const id = try addTestLocalClient(&server, "kain", "kain");
        const conn = server.connFor(id).?;
        conn.is_tls = true;
        conn.session.registration.registered = true;
        try reconcileTestOper(&conn.session, oper_mod.OperPrivileges.initMany(&.{.oper_override}), "netadmin", "");

        // Seed a nearly-lapsed grant, as if minted almost a full TTL ago. With
        // no periodic re-mint, lookup starts returning null the moment it
        // lapses on a long-lived link — every remote viewer's `*` decays even
        // though the oper never logged out.
        const now = server.grantNowU64();
        _ = server.oper_grants.upsert(.{
            .account = "kain",
            .privilege_bits = oper_mod.OperPrivileges.initMany(&.{.oper_override}).toBits(),
            .class = "netadmin",
            .title = "",
            .issuer_node = "test.node",
            .incarnation = 1,
            .issued_ms = now,
            .expiry_ms = now + 1_000,
        });

        // Drive the periodic tick as reactor 0. `isMaintenanceReactor` does
        // not treat an unset threadlocal as reactor 0 (P0-TG-4).
        server.onTimerTick();

        // The re-mint superseded the seeded grant with a fresh full-TTL
        // expiry: lookup still resolves well past the seeded grant's lapse.
        const g = server.oper_grants.lookup("kain", now + 2_000) orelse return error.TestExpectedGrant;
        try std.testing.expect(g.expiry_ms > now + 1_000);
        try std.testing.expect(oper_mod.OperPrivileges.fromBits(g.privilege_bits).has(.oper_override));
    } else return error.SkipZigTest;
}

test "zero oper grant refresh marker is due below the normal interval" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    try std.testing.expect(Server.operGrantRefreshDue(0, 1));
    try std.testing.expect(!Server.operGrantRefreshDue(1, 2));
    try std.testing.expect(Server.operGrantRefreshDue(1, 1 + Server.oper_grant_refresh_interval_ms));
    try std.testing.expect(!Server.operGrantRefreshDue(2, 1));
}

test "REHASH oper binding builder preserves configured group privileges" {
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[[oper_groups]]
        \\name = "observer"
        \\privileges = ["audit_read"]
        \\[[oper_groups]]
        \\name = "admin"
        \\inherits = "observer"
        \\privileges = ["server_rehash"]
        \\[[opers]]
        \\account = "alice"
        \\class = "admin"
        \\title = "Network Guardian"
        \\
    ;
    var parsed = try config_format.parseToml(std.testing.allocator, text, .{});
    defer parsed.deinit(std.testing.allocator);
    const bindings = try buildOperBindingsFromConfig(std.testing.allocator, parsed);
    defer std.testing.allocator.free(bindings);

    const registry = try oper_mod.OperRegistry.init(bindings);
    const grant = try registry.elevateAuthenticated(.{ .name = "alice" });
    try std.testing.expect(grant.privileges.has(.server_rehash));
    try std.testing.expect(grant.privileges.has(.audit_read));
    try std.testing.expect(!grant.privileges.has(.server_admin));
    try std.testing.expectEqualStrings("Network Guardian", grant.title);
}

test "REHASH oper binding builder skips unknown or empty classes" {
    const text =
        \\[node]
        \\id = 1
        \\[listen]
        \\irc = 6680
        \\[[oper_groups]]
        \\name = "empty"
        \\privileges = []
        \\[[opers]]
        \\account = "alice"
        \\class = "missing"
        \\[[opers]]
        \\account = "bob"
        \\class = "empty"
        \\[[opers]]
        \\account = "carol"
        \\
    ;
    var parsed = try config_format.parseToml(std.testing.allocator, text, .{});
    defer parsed.deinit(std.testing.allocator);
    const bindings = try buildOperBindingsFromConfig(std.testing.allocator, parsed);
    defer std.testing.allocator.free(bindings);

    try std.testing.expectEqual(@as(usize, 0), bindings.len);
}

test "processLine answers PING with an RFC-compliant server-sourced PONG" {
    const allocator = std.testing.allocator;
    _ = allocator;

    var conn = ConnState.init(-1);
    var storage: [128]u8 = undefined;
    var sink = TestSink{ .storage = &storage };

    try processLine(&conn, "PING :abc", &sink);
    try std.testing.expectEqualStrings(":onyx.local PONG onyx.local :abc\r\n", sink.written());
}

test "processLine registration sequence emits welcome numerics" {
    const allocator = std.testing.allocator;
    _ = allocator;

    protocol_inventory.setBootUnix(1735689600);
    defer protocol_inventory.setBootUnix(null);
    protocol_inventory.setNodeId(99);
    defer protocol_inventory.setNodeId(null);
    protocol_inventory.setMeshPeerCount(2);
    defer protocol_inventory.setMeshPeerCount(0);

    var conn = ConnState.init(-1);
    conn.session.setVisibleHost("cloak-test.onyx");
    conn.session.tls_cipher = "TLS_AES_256_GCM_SHA384";
    var storage: [4096]u8 = undefined;
    var sink = TestSink{ .storage = &storage };

    try processLine(&conn, "NICK kain", &sink);
    try std.testing.expectEqual(@as(usize, 0), sink.written().len);
    try processLine(&conn, "USER kain 0 * :Kain Onyx", &sink);

    try std.testing.expect(conn.session.registered());
    try expectCodesInOrder(sink.written(), &.{ " 001 ", " 002 ", " 003 ", " 004 ", " 005 " });
    try expectContains(sink.written(), " 001 kain :Welcome to the Onyx network, kain");
    try expectContains(sink.written(), "you are kain!kain@cloak-test.onyx");
    try expectContains(sink.written(), " 002 kain :Your host is onyx.local (node 99), running " ++ server_version);
    try expectContains(sink.written(), " 003 kain :This node has been weaving the mesh since 01 Jan 2025 00:00 UTC");

    var myinfo_buf: [256]u8 = undefined;
    const myinfo = try std.fmt.bufPrint(&myinfo_buf, " 004 kain onyx.local {s} {s} {s} {s}\r\n", .{
        server_version,
        usermode.default_mode_letters,
        chanmode.default_mode_letters,
        chanmode.default_param_mode_letters,
    });
    try expectContains(sink.written(), myinfo);
    try expectContains(sink.written(), " 005 kain ");
    try expectContains(sink.written(), ":are supported by this server\r\n");
    try expectContains(sink.written(), " NOTICE kain :secured (TLS1.3 AES-256-GCM) | you are cloak-test.onyx | not logged in\r\n");
    try expectContains(sink.written(), " NOTICE kain :mesh: 3 nodes linked | /HELP to get started\r\n");
}

test "processLine registration welcome warns plaintext sessions" {
    protocol_inventory.setBootUnix(1735689600);
    defer protocol_inventory.setBootUnix(null);

    var conn = ConnState.init(-1);
    var storage: [4096]u8 = undefined;
    var sink = TestSink{ .storage = &storage };

    try processLine(&conn, "NICK plain", &sink);
    try processLine(&conn, "USER plain 0 * :Plain User", &sink);

    try std.testing.expect(conn.session.registered());
    try expectContains(sink.written(), "you are plain!plain@localhost");
    try expectContains(sink.written(), " NOTICE plain :plaintext - consider connecting over TLS | you are localhost | not logged in\r\n");
    try expectContains(sink.written(), " NOTICE plain :mesh: 1 node active | /HELP to get started\r\n");
}

test "processLine rejects malformed input without writing" {
    var conn = ConnState.init(-1);
    var storage: [128]u8 = undefined;
    var sink = TestSink{ .storage = &storage };

    try std.testing.expectError(error.EmbeddedLineBreak, processLine(&conn, "PING :abc\nWHOIS kain", &sink));
    try std.testing.expectEqual(@as(usize, 0), sink.written().len);
}

test "labelTagValue extracts and unescapes the @label tag" {
    var buf: [labeled_response.MAX_LABEL_LEN]u8 = undefined;
    var with = irc_line.LineView{ .raw = "", .command = "WHOIS", .tags_raw = "time=x;label=ab\\sc\\:d" };
    try std.testing.expectEqualStrings("ab c;d", labelTagValue(&with, &buf).?);
    var none = irc_line.LineView{ .raw = "", .command = "WHOIS", .tags_raw = "time=x" };
    try std.testing.expect(labelTagValue(&none, &buf) == null);
    var empty = irc_line.LineView{ .raw = "", .command = "WHOIS", .tags_raw = "label=" };
    try std.testing.expect(labelTagValue(&empty, &buf) == null);
    var absent = irc_line.LineView{ .raw = "", .command = "WHOIS" };
    try std.testing.expect(labelTagValue(&absent, &buf) == null);
}

test "ReplyCapture tracks overflow without faulting" {
    var small: [8]u8 = undefined;
    var cap = ReplyCapture{ .buf = &small };
    cap.append("hello");
    try std.testing.expect(!cap.overflowed);
    cap.append("world!!"); // 5 + 7 = 12 > 8 → truncates, flags overflow
    try std.testing.expect(cap.overflowed);
    try std.testing.expectEqual(@as(usize, 8), cap.captured().len);
}

test "emitLabeledIssuer: single captured line is tagged with the label" {
    var conn = ConnState.init(-1);
    var cb: [256]u8 = undefined;
    var cap = ReplyCapture{ .buf = &cb };
    cap.append(":onyx 351 me v :info\r\n");
    try emitLabeledIssuer(&conn, "lbl1", &cap, std.testing.allocator);
    try std.testing.expectEqualStrings("@label=lbl1 :onyx 351 me v :info\r\n", conn.send_buf[0..conn.send_len]);
}

test "emitLabeledIssuer: multi-line response is a labeled BATCH" {
    var conn = ConnState.init(-1);
    var cb: [256]u8 = undefined;
    var cap = ReplyCapture{ .buf = &cb };
    cap.append(":onyx 311 me nick u h * :n\r\n");
    cap.append(":onyx 318 me nick :End\r\n");
    try emitLabeledIssuer(&conn, "w1", &cap, std.testing.allocator);
    try std.testing.expectEqualStrings(
        "@label=w1 BATCH +suzu-label labeled-response\r\n" ++
            "@batch=suzu-label :onyx 311 me nick u h * :n\r\n" ++
            "@batch=suzu-label :onyx 318 me nick :End\r\n" ++
            "BATCH -suzu-label\r\n",
        conn.send_buf[0..conn.send_len],
    );
}

test "emitLabeledIssuer: labels an existing CHATHISTORY batch without nesting" {
    var conn = ConnState.init(-1);
    var cb: [512]u8 = undefined;
    var cap = ReplyCapture{ .buf = &cb };
    const captured =
        "BATCH +history chathistory #secure\r\n" ++
        "@batch=history;time=2026-08-14T10:11:12.013Z;msgid=m1;+onyx/e2ee=mls :alice PRIVMSG #secure :ONYXROOM1.payload\r\n" ++
        "BATCH -history\r\n";
    cap.append(captured);
    try emitLabeledIssuer(&conn, "hist-1", &cap, std.testing.allocator);
    try std.testing.expectEqualStrings(
        "@label=hist-1 BATCH +history chathistory #secure\r\n" ++
            "@batch=history;time=2026-08-14T10:11:12.013Z;msgid=m1;+onyx/e2ee=mls :alice PRIVMSG #secure :ONYXROOM1.payload\r\n" ++
            "BATCH -history\r\n",
        conn.send_buf[0..conn.send_len],
    );
}

test "emitLabeledIssuer: labels an existing CHATHISTORY TARGETS batch without nesting" {
    var conn = ConnState.init(-1);
    var cb: [384]u8 = undefined;
    var cap = ReplyCapture{ .buf = &cb };
    cap.append(
        "BATCH +targets draft/chathistory-targets\r\n" ++
            "@batch=targets :onyx CHATHISTORY TARGETS #secure timestamp=2026-08-14T10:11:12.013Z\r\n" ++
            "BATCH -targets\r\n",
    );
    try emitLabeledIssuer(&conn, "targets-1", &cap, std.testing.allocator);
    try std.testing.expectEqualStrings(
        "@label=targets-1 BATCH +targets draft/chathistory-targets\r\n" ++
            "@batch=targets :onyx CHATHISTORY TARGETS #secure timestamp=2026-08-14T10:11:12.013Z\r\n" ++
            "BATCH -targets\r\n",
        conn.send_buf[0..conn.send_len],
    );
}

test "emitLabeledIssuer: rejects malformed CHATHISTORY batch atomically" {
    var conn = ConnState.init(-1);
    var cb: [512]u8 = undefined;
    var cap = ReplyCapture{ .buf = &cb };
    cap.append(
        "BATCH +history chathistory #secure\r\n" ++
            "@batch=wrong;time=2026-08-14T10:11:12.013Z;msgid=m1 :alice PRIVMSG #secure :hello\r\n" ++
            "BATCH -history\r\n",
    );
    try std.testing.expectError(error.OutputTooSmall, emitLabeledIssuer(&conn, "hist-1", &cap, std.testing.allocator));
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);
    try std.testing.expectEqual(@as(usize, 0), conn.send_overflow.items.len);
}

test "emitLabeledIssuer: rejects unsafe CHATHISTORY batch references atomically" {
    var conn = ConnState.init(-1);
    var cb: [512]u8 = undefined;
    var cap = ReplyCapture{ .buf = &cb };
    cap.append(
        "BATCH +bad;ref chathistory #secure\r\n" ++
            "@batch=bad;ref;time=2026-08-14T10:11:12.013Z;msgid=m1 :alice PRIVMSG #secure :hello\r\n" ++
            "BATCH -bad;ref\r\n",
    );
    try std.testing.expectError(error.OutputTooSmall, emitLabeledIssuer(&conn, "hist-1", &cap, std.testing.allocator));
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);
    try std.testing.expectEqual(@as(usize, 0), conn.send_overflow.items.len);
}

test "emitLabeledIssuer: rejects an applicable batch when SendQ cannot fit it" {
    var conn = ConnState.init(-1);
    conn.sendq_cap = 8;
    var cb: [256]u8 = undefined;
    var cap = ReplyCapture{ .buf = &cb };
    cap.append(
        "BATCH +history chathistory #secure\r\n" ++
            "@batch=history;time=2026-08-14T10:11:12.013Z;msgid=m1 :alice PRIVMSG #secure :hello\r\n" ++
            "BATCH -history\r\n",
    );
    try std.testing.expectError(error.OutputTooSmall, emitLabeledIssuer(&conn, "hist-1", &cap, std.testing.allocator));
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);
    try std.testing.expectEqual(@as(usize, 0), conn.send_overflow.items.len);
}

test "emitLabeledIssuer: a command that replies nothing yields a bare ACK" {
    var conn = ConnState.init(-1);
    var cb: [64]u8 = undefined;
    var cap = ReplyCapture{ .buf = &cb };
    try emitLabeledIssuer(&conn, "pong7", &cap, std.testing.allocator);
    try std.testing.expectEqualStrings("@label=pong7 ACK\r\n", conn.send_buf[0..conn.send_len]);
}

test "emitLabeledIssuer: capture overflow fails closed without a partial line" {
    var conn = ConnState.init(-1);
    var cb: [16]u8 = undefined;
    var cap = ReplyCapture{ .buf = &cb };
    cap.append(":onyx 351 me v :a really long info line that overflows\r\n");
    try std.testing.expect(cap.overflowed);
    try std.testing.expectError(error.OutputTooSmall, emitLabeledIssuer(&conn, "x", &cap, std.testing.allocator));
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);
}

test "threaded server: a labeled WHOIS is reframed under the @label via SerpentRegistry" {
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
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
    var c = LiveClient{ .fd = fd };

    // Negotiate labeled-response, then register.
    try writeAllFd(fd, "CAP REQ :labeled-response\r\n");
    try recvUntil(&c, "ACK", 200);
    try writeAllFd(fd, "NICK L\r\nUSER l 0 * :L\r\nCAP END\r\n");
    try recvUntil(&c, " 001 L ", 200);

    // A labeled WHOIS (multi-line numeric set) comes back as a labeled-response
    // BATCH bracketed by the label — proving the SerpentRegistry command path
    // (not just the registration-handshake path) is framed.
    c.reset();
    try writeAllFd(fd, "@label=zed WHOIS L\r\n");
    try recvUntil(&c, "@label=zed BATCH +", 200);
    try recvUntil(&c, "@batch=", 200);
    try recvUntil(&c, "BATCH -", 200);
}

test "webhook Helix unwind stays paused until every owner reaches IDLE" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .webhook_enabled = true,
        .webhook_port = 0,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.start();
    server_mod.current_reactor = &server.reactors[0];
    const ws = if (server.webhook_server) |*value| value else return error.SkipZigTest;
    ws.pause();
    try std.testing.expect(ws.thread == null);

    server.upgrade_quiesce_shard.store(resuming_quiesce_shard, .release);
    server.tryResumeWebhookAfterUpgrade(false);
    try std.testing.expect(ws.thread == null);
    try std.testing.expect(server.webhook_resume_pending.load(.acquire));

    server.upgrade_quiesce_shard.store(no_quiesce_shard, .release);
    const Retry = struct {
        fn run(s: *Server, started: *std.atomic.Value(bool)) void {
            started.store(true, .release);
            s.tryResumeWebhookAfterUpgrade(false);
        }
    };
    var retry_started = std.atomic.Value(bool).init(false);
    lockSpin(&server.webhook_lifecycle_gate);
    server.webhook_upgrade_pause_active.store(true, .release);
    var retry_thread = try std.Thread.spawn(.{}, Retry.run, .{ &server, &retry_started });
    while (!retry_started.load(.acquire)) std.Thread.yield() catch {};
    server.webhook_lifecycle_gate.unlock();
    retry_thread.join();
    try std.testing.expect(ws.thread == null);
    try std.testing.expect(server.webhook_resume_pending.load(.acquire));

    lockSpin(&server.webhook_lifecycle_gate);
    server.webhook_upgrade_pause_active.store(false, .release);
    server.webhook_lifecycle_gate.unlock();
    server.tryResumeWebhookAfterUpgrade(false);
    try std.testing.expect(ws.thread != null);
    try std.testing.expect(!server.webhook_resume_pending.load(.acquire));
}

test "webhook Helix resume failure remains on bounded timer retry lane" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .webhook_enabled = true,
        .webhook_port = 0,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.start();
    server_mod.current_reactor = &server.reactors[0];
    const ws = if (server.webhook_server) |*value| value else return error.SkipZigTest;
    ws.pause();
    ws.shutdown(); // deterministically makes resumeServing return ListenerClosed

    server.tryResumeWebhookAfterUpgrade(false);
    try std.testing.expect(server.webhook_resume_pending.load(.acquire));
    try std.testing.expectEqual(@as(u32, 1), server.webhook_resume_attempts.load(.acquire));

    server.world.lockWrite();
    server.retryWebhookResumeIfPending();
    server.world.unlockWrite();
    try std.testing.expect(server.webhook_resume_pending.load(.acquire));
    try std.testing.expectEqual(@as(u32, 2), server.webhook_resume_attempts.load(.acquire));
}

test "webhook queued before refused UPGRADE drains once and retained listener accepts once after resume" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .webhook_enabled = true,
        .webhook_port = 0,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.start();
    server_mod.current_reactor = &server.reactors[0];

    const observer_id = try addTestLocalClient(&server, "UpgradeObserver", null);
    const observer = server.reactors[0].clients.get(observer_id) orelse return error.TestUnexpectedResult;
    observer.session.registration.registered = true;
    _ = try server.world.join("#upgrade-hooks", worldIdFromClient(observer_id));
    observer.send_len = 0;
    observer.send_offset = 0;

    const idm: [webhook_mod.id_bytes]u8 = @splat(0x71);
    const tkm: [webhook_mod.token_bytes]u8 = @splat(0x72);
    const creds = try server.webhook_store.create(
        "#upgrade-hooks",
        "upgrade-hook",
        "operator",
        0,
        0,
        server.webhookRate(),
        idm,
        tkm,
    );
    const ws = if (server.webhook_server) |*value| value else return error.SkipZigTest;
    const original_listener_fd = ws.listen_fd;
    const original_port = ws.port;

    const Post = struct {
        fn send(port: u16, credentials: webhook_mod.Credentials, content: []const u8) !void {
            var body_buf: [256]u8 = undefined;
            const body = try std.fmt.bufPrint(&body_buf, "{{\"content\":\"{s}\",\"username\":\"Upgrade Hook\"}}", .{content});
            var request_buf: [768]u8 = undefined;
            const request = try std.fmt.bufPrint(
                &request_buf,
                "POST /api/webhooks/{s}/{s} HTTP/1.1\r\nHost: x\r\nContent-Length: {d}\r\n\r\n{s}",
                .{ credentials.id, credentials.token, body.len, body },
            );
            const fd = try connectLoopback(port);
            defer closeFd(fd);
            try writeAllFd(fd, request);
            var client = LiveClient{ .fd = fd };
            try recvUntil(&client, "204 No Content", 400);
        }
    };

    // A 204 proves the listener completed validation and enqueued the first
    // post. With no reactor loop running it must remain queued and invisible
    // until the upgrade's producer-barrier drain.
    try Post.send(original_port, creds, "before refused upgrade");
    try std.testing.expectEqual(
        @as(usize, 0),
        countOccurrences(observer.send_buf[0..observer.send_len], "PRIVMSG #upgrade-hooks :before refused upgrade"),
    );

    // Enter immediately after the real executable capability probe. The
    // registered observer intentionally owns fd=-1, so the natural complete-
    // client seal rejects the upgrade only AFTER webhook pause + queue drain.
    const target_rc = linux.open("/proc/self/exe", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(target_rc) != .SUCCESS) return error.SkipZigTest;
    const target_fd: linux.fd_t = @intCast(target_rc);
    defer closeFd(target_fd);
    try std.testing.expectError(
        error.SessionReplicaConverging,
        server.performUpgradeAfterCompatibleTarget(.signal, target_fd, "/proc/self/exe"),
    );

    try std.testing.expectEqual(
        @as(usize, 1),
        countOccurrences(observer.send_buf[0..observer.send_len], "PRIVMSG #upgrade-hooks :before refused upgrade"),
    );
    try std.testing.expectEqual(original_listener_fd, ws.listen_fd);
    try std.testing.expectEqual(original_port, ws.port);
    try std.testing.expect(ws.thread != null);
    try std.testing.expectEqual(no_quiesce_shard, server.upgrade_quiesce_shard.load(.acquire));
    try std.testing.expect(!server.webhook_resume_pending.load(.acquire));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(original_listener_fd, posix.F.GETFD, 0)));

    // The retained descriptor serves a fresh request on the same port. Drain
    // twice to prove neither the pre-boundary nor post-unwind post duplicates.
    try Post.send(original_port, creds, "after refused upgrade");
    try std.testing.expectEqual(
        @as(usize, 0),
        countOccurrences(observer.send_buf[0..observer.send_len], "PRIVMSG #upgrade-hooks :after refused upgrade"),
    );
    server.drainWebhookPosts();
    server.drainWebhookPosts();
    try std.testing.expectEqual(
        @as(usize, 1),
        countOccurrences(observer.send_buf[0..observer.send_len], "PRIVMSG #upgrade-hooks :before refused upgrade"),
    );
    try std.testing.expectEqual(
        @as(usize, 1),
        countOccurrences(observer.send_buf[0..observer.send_len], "PRIVMSG #upgrade-hooks :after refused upgrade"),
    );
}

test "webhook: a Discord POST is delivered to the bound channel as a bot integration" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .webhook_enabled = true,
        .webhook_port = 0, // OS-ephemeral
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    // start() binds the ephemeral webhook listener + spawns its thread (mirrors
    // main.zig: start() then runThreaded).
    server.start();
    const wh = server.webhook_server orelse return error.SkipZigTest;
    const webhook_port = wh.port;
    const irc_port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        server.wakeAllReactors();
        if (connectLoopback(irc_port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    // Register a client and join the target channel.
    const fd = connectLoopback(irc_port) catch return error.SkipZigTest;
    defer closeFd(fd);
    var c = LiveClient{ .fd = fd };
    try writeAllFd(fd, "NICK ann\r\nUSER a 0 * :A\r\n");
    try recvUntil(&c, " 001 ann ", 200);
    try writeAllFd(fd, "JOIN #hooks\r\n");
    try recvUntil(&c, "JOIN #hooks", 200);

    // Seed a binding directly (deterministic credentials; the WEBHOOK command
    // path is exercised by the op-gating test).
    const idm: [webhook_mod.id_bytes]u8 = @splat(0x1a);
    const tkm: [webhook_mod.token_bytes]u8 = @splat(0x2b);
    const creds = try server.webhook_store.create("#hooks", "ci", "ann", 0, 0, server.webhookRate(), idm, tkm);

    // POST a Discord webhook body to the webhook listener over loopback.
    const body = "{\"content\":\"deploy ok\",\"username\":\"CI Bot\"}";
    var reqbuf: [512]u8 = undefined;
    const req = std.fmt.bufPrint(&reqbuf, "POST /api/webhooks/{s}/{s} HTTP/1.1\r\nHost: x\r\nContent-Length: {d}\r\n\r\n{s}", .{ creds.id, creds.token, body.len, body }) catch unreachable;
    const hfd = connectLoopback(webhook_port) catch return error.SkipZigTest;
    defer closeFd(hfd);
    c.reset();
    try writeAllFd(hfd, req);
    var hc = LiveClient{ .fd = hfd };
    try recvUntil(&hc, "204 No Content", 200);

    // The bot message reaches the channel member, tagged as coming from a
    // sanitised bot nick.
    try recvUntil(&c, "PRIVMSG #hooks :deploy ok", 400);
    try std.testing.expect(std.mem.indexOf(u8, c.written(), "CI-Bot!webhook@") != null);
}

test "webhook: Block-Kit-lite actions are delivered as IRCv3 client tags" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .webhook_enabled = true,
        .webhook_port = 0,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    server.start();
    const wh = server.webhook_server orelse return error.SkipZigTest;
    const webhook_port = wh.port;
    const irc_port = try server.boundPort();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        server.wakeAllReactors();
        if (connectLoopback(irc_port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd = connectLoopback(irc_port) catch return error.SkipZigTest;
    defer closeFd(fd);
    var c = LiveClient{ .fd = fd };
    try writeAllFd(fd, "CAP REQ :message-tags\r\nNICK ann\r\nUSER a 0 * :A\r\nCAP END\r\n");
    try recvUntil(&c, " 001 ann ", 200);
    try writeAllFd(fd, "JOIN #hooks\r\n");
    try recvUntil(&c, "JOIN #hooks", 200);

    const idm: [webhook_mod.id_bytes]u8 = @splat(0x3a);
    const tkm: [webhook_mod.token_bytes]u8 = @splat(0x4b);
    const creds = try server.webhook_store.create("#hooks", "ci", "ann", 0, 0, server.webhookRate(), idm, tkm);

    const body =
        "{\"content\":\"deploy ok\",\"username\":\"CI Bot\",\"blocks\":[{\"type\":\"actions\",\"elements\":[" ++
        "{\"type\":\"button\",\"text\":{\"type\":\"plain_text\",\"text\":\"Open run\"},\"url\":\"https://ci.example/run/3\"}" ++
        "]}]}";
    var reqbuf: [1024]u8 = undefined;
    const req = std.fmt.bufPrint(&reqbuf, "POST /api/webhooks/{s}/{s} HTTP/1.1\r\nHost: x\r\nContent-Length: {d}\r\n\r\n{s}", .{ creds.id, creds.token, body.len, body }) catch unreachable;
    const hfd = connectLoopback(webhook_port) catch return error.SkipZigTest;
    defer closeFd(hfd);
    c.reset();
    try writeAllFd(hfd, req);
    var hc = LiveClient{ .fd = hfd };
    try recvUntil(&hc, "204 No Content", 200);

    try recvUntil(&c, "PRIVMSG #hooks :deploy ok", 400);
    try std.testing.expect(std.mem.indexOf(u8, c.written(), "+onyx/block-kit=v1|b:Open%20run,u:https%3A%2F%2Fci.example%2Frun%2F3") != null);
}

test "webhook: CREATE/LIST/DELETE gate on channel operator status" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .webhook_enabled = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const op_id = try addTestLocalClient(&server, "boss", null);
    const op_conn = server.connFor(op_id).?;
    const peon_id = try addTestLocalClient(&server, "peon", null);
    const peon_conn = server.connFor(peon_id).?;

    _ = try server.world.join("#room", worldIdFromClient(op_id));
    _ = try server.world.setMemberMode("#room", worldIdFromClient(op_id), .op, true);
    _ = try server.world.join("#room", worldIdFromClient(peon_id));

    // A non-op member cannot CREATE (482 queued, no binding minted).
    var create_line = try irc_line.parseLine("WEBHOOK CREATE #room ci");
    try server.handleWebhook(peon_id, peon_conn, &create_line);
    try expectContains(peon_conn.send_buf[0..peon_conn.send_len], " 482 ");
    try std.testing.expectEqual(@as(usize, 0), server.webhook_store.len());

    // The channel op can CREATE — the URL is returned in a NOTICE.
    try server.handleWebhook(op_id, op_conn, &create_line);
    try expectContains(op_conn.send_buf[0..op_conn.send_len], "/api/webhooks/");
    try std.testing.expectEqual(@as(usize, 1), server.webhook_store.len());

    // LIST shows the binding to the op.
    op_conn.send_len = 0;
    var list_line = try irc_line.parseLine("WEBHOOK LIST #room");
    try server.handleWebhook(op_id, op_conn, &list_line);
    try expectContains(op_conn.send_buf[0..op_conn.send_len], "id=");

    // Recover the minted id to DELETE it.
    var entries: [webhook_mod.max_per_channel]webhook_mod.ListEntry = undefined;
    try std.testing.expectEqual(@as(usize, 1), server.webhook_store.list("#room", &entries));
    var del_buf: [64]u8 = undefined;
    const del_line_txt = std.fmt.bufPrint(&del_buf, "WEBHOOK DELETE {s}", .{entries[0].id}) catch unreachable;

    // A non-op cannot DELETE (generic missing-id error prevents webhook id / channel enumeration; binding survives).
    var del_line = try irc_line.parseLine(del_line_txt);
    peon_conn.send_len = 0;
    try server.handleWebhook(peon_id, peon_conn, &del_line);
    try expectContains(peon_conn.send_buf[0..peon_conn.send_len], "WEBHOOK: no such webhook id");
    try std.testing.expectEqual(@as(usize, 1), server.webhook_store.len());

    // The op deletes it.
    try server.handleWebhook(op_id, op_conn, &del_line);
    try std.testing.expectEqual(@as(usize, 0), server.webhook_store.len());
}

test "webhook disabled: WEBHOOK returns 421 and no listener binds (byte-identical off)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        // webhook_enabled defaults false.
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.start();
    // No webhook listener was stood up.
    try std.testing.expect(server.webhook_server == null);

    const irc_port = try server.boundPort();
    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        server.wakeAllReactors();
        if (connectLoopback(irc_port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd = connectLoopback(irc_port) catch return error.SkipZigTest;
    defer closeFd(fd);
    var c = LiveClient{ .fd = fd };
    try writeAllFd(fd, "NICK zed\r\nUSER z 0 * :Z\r\n");
    try recvUntil(&c, " 001 zed ", 200);
    // The feature-gated command is invisible: 421 ERR_UNKNOWNCOMMAND.
    c.reset();
    try writeAllFd(fd, "WEBHOOK CREATE #x\r\n");
    try recvUntil(&c, " 421 ", 200);
}

test "enforceDnsbl fails open: no resolver, an unresolved IP, and opers all pass" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const id = try addTestLocalClient(&server, "user", null);
        const conn = server.connFor(id).?;
        conn.peer_addr = .{ .ipv4 = .{ 203, 0, 113, 7 } };

        // No resolver configured → never refuses.
        try std.testing.expect(!server.enforceDnsbl(conn));

        // Resolver configured, but the IP has no stored verdict yet (pending/absent):
        // a blocklist must FAIL OPEN — never refuse a client we have not confirmed
        // as listed.
        var res = try dnsbl_resolver.Resolver.init(std.testing.allocator, &.{"zen.example.org"});
        defer res.deinit();
        server.config.dnsbl = &res;
        try std.testing.expect(!server.enforceDnsbl(conn));

        // Operators are exempt even if a verdict existed.
        try reconcileTestOper(&conn.session, oper_mod.OperPrivileges.fromBits(~@as(u64, 0)), "netadmin", "Admin");
        try std.testing.expect(!server.enforceDnsbl(conn));
    } else return error.SkipZigTest;
}

test "Windows DNSBL listed verdict refuses a remote client and leaves unresolved clients open" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    const server = try alloc.create(Server);
    defer alloc.destroy(server);
    server.initInPlace(alloc, .{ .host = "127.0.0.1", .port = 0, .max_clients = 2 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    var resolver = try dnsbl_resolver.Resolver.init(alloc, &.{"dnsbl.example.test"});
    defer resolver.deinit();
    server.config.dnsbl = &resolver;

    var conn = ConnState.init(-1);
    conn.test_sendq_capture = true;
    conn.peer_addr = .{ .ipv4 = .{ 203, 0, 113, 7 } };
    try conn.session.setNick("listed");
    try std.testing.expect(!server.enforceDnsbl(&conn));
    try std.testing.expect(!conn.closing);

    resolver.remember(conn.peer_addr.?, .{ .listed = true, .code = 4 });
    try std.testing.expect(server.enforceDnsbl(&conn));
    try std.testing.expect(conn.closing);
    try std.testing.expectEqualStrings("DNSBL listed", conn.close_reason);
    try expectContains(conn.send_buf[0..conn.send_len], "address is listed on a DNS blocklist [4]");
}

test "threaded server: multi-reactor (num_shards=4) survives concurrent clients" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .num_shards = 4 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        // The clamp must actually honor num_shards now (coarse-lock Phase B).
        try std.testing.expectEqual(@as(usize, 4), server.reactors.len);
        const port = try server.boundPort();

        var run = std.atomic.Value(bool).init(true);
        const thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
        // Deterministic wake-all + bounded join: nudging via SO_REUSEPORT connects
        // could leave one of the 4 reactors blocked in submitAndWait and hang join().
        defer stopThreadedServer(&server, &run, thr);

        const Worker = struct {
            fn client(p: u16, idx: usize, ok: *std.atomic.Value(u32)) void {
                const fd = connectLoopback(p) catch return;
                defer closeFd(fd);
                var c = LiveClient{ .fd = fd };
                var nbuf: [24]u8 = undefined;
                const nick = std.fmt.bufPrint(&nbuf, "stress{d}", .{idx}) catch return;
                var reg: [96]u8 = undefined;
                const regl = std.fmt.bufPrint(&reg, "NICK {s}\r\nUSER {s} 0 * :S\r\n", .{ nick, nick }) catch return;
                writeAllFd(fd, regl) catch return;
                recvUntil(&c, " 001 ", 3000) catch return;
                // Concurrent world mutation: every client joins the SAME channel, so the
                // 4 reactors race membership inserts + cross-shard JOIN fan-out, all
                // serialized under the single world.lockWrite. A race corrupts the
                // roster (NAMES never ends) or crashes; a deadlock starves the reply.
                writeAllFd(fd, "JOIN #stress\r\n") catch return;
                recvUntil(&c, " 366 ", 3000) catch return; // RPL_ENDOFNAMES
                var pm: [96]u8 = undefined;
                const pml = std.fmt.bufPrint(&pm, "PRIVMSG #stress :hi from {s}\r\n", .{nick}) catch return;
                writeAllFd(fd, pml) catch return;
                _ = ok.fetchAdd(1, .monotonic);
            }
        };

        var ok = std.atomic.Value(u32).init(0);
        var threads: [16]std.Thread = undefined;
        var spawned: usize = 0;
        for (&threads, 0..) |*t, i| {
            t.* = std.Thread.spawn(.{}, Worker.client, .{ port, i, &ok }) catch break;
            spawned += 1;
        }
        for (threads[0..spawned]) |t| t.join();

        // Every client completed register + join-same-channel + send across 4
        // concurrent reactors without the server deadlocking or corrupting state.
        try std.testing.expectEqual(@as(u32, @intCast(spawned)), ok.load(.monotonic));
        try std.testing.expectEqual(@as(usize, 16), spawned);
    } else return error.SkipZigTest;
}

fn totpAtomicCodeForTest(server: *Server, buf: *[6]u8) !void {
    const ct = @import("../../crypto/totp.zig");
    const raw = try ct.decodeBase32(std.testing.allocator, server.totp.secretB32("kain").?);
    defer std.testing.allocator.free(raw);
    const val = try ct.totp(raw, Server.totpUnixSeconds(), 30, 0, 6, .sha1);
    _ = try std.fmt.bufPrint(buf, "{d:0>6}", .{val});
}

fn totpAtomicRejectForTest(conn: *const ConnState) !void {
    const reply = conn.send_buf[0..conn.send_len];
    try expectContains(reply, "TEMPORARILY_UNAVAILABLE");
    try std.testing.expect(std.mem.indexOf(u8, reply, "now ACTIVE") == null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "authentication disabled") == null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "confirmed, but") == null);
}

test "TOTP atomic live handlers sweep persistence allocations and same-code retry" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    for ([_]bool{ false, true }) |disable| {
        var reached_success = false;
        var injected: usize = 0;
        for (0..128) |fail_index| {
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
            var store = try services_mod.OroStore.open(failing.allocator(), std.testing.io, tmp.dir, "totp-alloc.wal");
            defer store.deinit();
            var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
            var scratch: [1024]u8 = undefined;
            _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);
            const server = try totpAtomicServerForTest(&services);
            defer std.testing.allocator.destroy(server);
            defer server.deinit();
            const id = try totpAtomicClientForTest(server);
            const conn = server.connFor(id).?;
            try totpAtomicLineForTest(server, id, "TOTP ENROLL :correct horse battery staple");
            try std.testing.expect(server.totp.isPending("kain"));
            var code: [6]u8 = undefined;
            try totpAtomicCodeForTest(server, &code);
            var line_buf: [32]u8 = undefined;
            const confirm = try std.fmt.bufPrint(&line_buf, "TOTP CONFIRM {s}", .{code});
            if (disable) try totpAtomicLineForTest(server, id, confirm);
            const old_token = try services.issueSessionToken("kain", 1000);
            var account_buf: [64]u8 = undefined;
            try std.testing.expect(services.validateSessionToken("kain", old_token.tokenSlice(), 1001, &account_buf) != null);
            const before_entry = server.totp.entries.get("kain").?;
            const before_wal = try tmp.dir.readFileAlloc(std.testing.io, "totp-alloc.wal", std.testing.allocator, .limited(1 << 20));
            defer std.testing.allocator.free(before_wal);
            const before_seq = store.next_seq;
            const before_changes = store.changeCount();
            failing.fail_index = failing.alloc_index + fail_index;
            try totpAtomicLineForTest(server, id, if (disable) "TOTP DISABLE" else confirm);
            const failed = failing.has_induced_failure;
            failing.fail_index = std.math.maxInt(usize);
            if (failed) {
                injected += 1;
                try totpAtomicRejectForTest(conn);
                try std.testing.expect(services.authenticationAvailable());
                try std.testing.expectEqual(disable, server.totp.isEnrolled("kain"));
                try std.testing.expectEqual(!disable, server.totp.isPending("kain"));
                const after_entry = server.totp.entries.get("kain").?;
                try std.testing.expectEqual(before_entry.phase, after_entry.phase);
                try std.testing.expectEqual(before_entry.last_step, after_entry.last_step);
                try std.testing.expectEqual(before_entry.secret.ptr, after_entry.secret.ptr);
                try std.testing.expectEqualStrings(before_entry.secret_b32, after_entry.secret_b32);
                try std.testing.expectEqual(disable, services.totpEnrolled("kain"));
                try std.testing.expect(services.validateSessionToken("kain", old_token.tokenSlice(), 1001, &account_buf) != null);
                try std.testing.expectEqual(before_seq, store.next_seq);
                try std.testing.expectEqual(before_changes, store.changeCount());
                const after_wal = try tmp.dir.readFileAlloc(std.testing.io, "totp-alloc.wal", std.testing.allocator, .limited(1 << 20));
                defer std.testing.allocator.free(after_wal);
                try std.testing.expectEqualSlices(u8, before_wal, after_wal);
                // The same pending secret and exact code must still confirm.
                try totpAtomicLineForTest(server, id, if (disable) "TOTP DISABLE" else confirm);
            } else {
                reached_success = true;
            }
            try expectContains(conn.send_buf[0..conn.send_len], if (disable) "authentication disabled" else "now ACTIVE");
            try std.testing.expectEqual(!disable, server.totp.isEnrolled("kain"));
            try std.testing.expectEqual(!disable, services.totpEnrolled("kain"));
            try std.testing.expect(services.validateSessionToken("kain", old_token.tokenSlice(), 1001, &account_buf) == null);
            if (reached_success) break;
        }
        try std.testing.expect(reached_success);
        try std.testing.expect(injected > 0);
        std.debug.print("TOTP atomic allocation sweep disable={} failures={d} then success\n", .{ disable, injected });
    }
}

test "TOTP atomic live handlers reject record and WAL admission with retry" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    for ([_]bool{ false, true }) |disable| {
        for ([_]bool{ false, true }) |wal_limit| {
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "totp-limit.wal");
            defer store.deinit();
            var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
            var scratch: [1024]u8 = undefined;
            _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);
            const server = try totpAtomicServerForTest(&services);
            defer std.testing.allocator.destroy(server);
            defer server.deinit();
            const id = try totpAtomicClientForTest(server);
            const conn = server.connFor(id).?;
            try totpAtomicLineForTest(server, id, "TOTP ENROLL :correct horse battery staple");
            var code: [6]u8 = undefined;
            try totpAtomicCodeForTest(server, &code);
            var line_buf: [32]u8 = undefined;
            const confirm = try std.fmt.bufPrint(&line_buf, "TOTP CONFIRM {s}", .{code});
            if (disable) try totpAtomicLineForTest(server, id, confirm);
            const old_token = try services.issueSessionToken("kain", 1000);
            const before_seq = store.next_seq;
            const before_changes = store.changeCount();
            const before_wal = try tmp.dir.readFileAlloc(std.testing.io, "totp-limit.wal", std.testing.allocator, .limited(1 << 20));
            defer std.testing.allocator.free(before_wal);
            const saved_cfg = store.cfg;
            if (wal_limit) store.cfg.max_wal_bytes = 1 else store.cfg.max_record_bytes = 16;
            try totpAtomicLineForTest(server, id, if (disable) "TOTP DISABLE" else confirm);
            try totpAtomicRejectForTest(conn);
            try std.testing.expect(services.authenticationAvailable());
            try std.testing.expectEqual(disable, server.totp.isEnrolled("kain"));
            try std.testing.expectEqual(!disable, server.totp.isPending("kain"));
            try std.testing.expectEqual(disable, services.totpEnrolled("kain"));
            var account_buf: [64]u8 = undefined;
            try std.testing.expect(services.validateSessionToken("kain", old_token.tokenSlice(), 1001, &account_buf) != null);
            try std.testing.expectEqual(before_seq, store.next_seq);
            try std.testing.expectEqual(before_changes, store.changeCount());
            const after_wal = try tmp.dir.readFileAlloc(std.testing.io, "totp-limit.wal", std.testing.allocator, .limited(1 << 20));
            defer std.testing.allocator.free(after_wal);
            try std.testing.expectEqualSlices(u8, before_wal, after_wal);
            store.cfg = saved_cfg;
            try totpAtomicLineForTest(server, id, if (disable) "TOTP DISABLE" else confirm);
            try expectContains(conn.send_buf[0..conn.send_len], if (disable) "authentication disabled" else "now ACTIVE");
            try std.testing.expect(services.validateSessionToken("kain", old_token.tokenSlice(), 1001, &account_buf) == null);
        }
    }
}

test "TOTP atomic live handlers ambiguous prepared IO denies authentication and cold replay is coherent" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const faults = [_]@import("../store.zig").PreparedIoFault{
        .{ .write = .failed }, .{ .write = .short }, .{ .sync = true },
    };
    for ([_]bool{ false, true }) |disable| {
        for (faults) |fault| {
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            var old_token: [services_mod.session_token_len]u8 = undefined;
            var secret_copy: [32]u8 = undefined;
            {
                var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "totp-io.wal");
                defer store.deinit();
                var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
                var scratch: [1024]u8 = undefined;
                _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);
                const server = try totpAtomicServerForTest(&services);
                defer std.testing.allocator.destroy(server);
                defer server.deinit();
                const id = try totpAtomicClientForTest(server);
                const conn = server.connFor(id).?;
                try totpAtomicLineForTest(server, id, "TOTP ENROLL :correct horse battery staple");
                @memcpy(&secret_copy, server.totp.secretB32("kain").?);
                var code: [6]u8 = undefined;
                try totpAtomicCodeForTest(server, &code);
                var line_buf: [32]u8 = undefined;
                const confirm = try std.fmt.bufPrint(&line_buf, "TOTP CONFIRM {s}", .{code});
                if (disable) try totpAtomicLineForTest(server, id, confirm);
                const issued = try services.issueSessionToken("kain", 1000);
                old_token = issued.token;
                const before_entry = server.totp.entries.get("kain").?;
                store.setPreparedIoFault(fault);
                try totpAtomicLineForTest(server, id, if (disable) "TOTP DISABLE" else confirm);
                try totpAtomicRejectForTest(conn);
                try std.testing.expect(!services.authenticationAvailable());
                try std.testing.expectEqual(disable, server.totp.isEnrolled("kain"));
                try std.testing.expectEqual(!disable, server.totp.isPending("kain"));
                const after_entry = server.totp.entries.get("kain").?;
                try std.testing.expectEqual(before_entry.phase, after_entry.phase);
                try std.testing.expectEqual(before_entry.last_step, after_entry.last_step);
                try std.testing.expectEqual(before_entry.secret.ptr, after_entry.secret.ptr);
                try std.testing.expectEqualStrings(&secret_copy, after_entry.secret_b32);
                try std.testing.expectEqual(disable, services.totpEnrolled("kain"));
                var account_buf: [64]u8 = undefined;
                try std.testing.expect(services.validateSessionToken("kain", &old_token, 1001, &account_buf) == null);
                try std.testing.expectError(error.StorePoisoned, services.issueSessionToken("kain", 1001));
                // Resetting the injector does not recover an ambiguous live cut.
                store.setPreparedIoFault(.{});
                for ([_][]const u8{ "TOTP STATUS", "TOTP ENROLL", "TOTP DISABLE", confirm }) |line| {
                    try totpAtomicLineForTest(server, id, line);
                    try totpAtomicRejectForTest(conn);
                }
                const auth_id = try addTestLocalClient(server, "auth", null);
                const auth = server.connFor(auth_id).?;
                auth.session.registration.registered = true;
                var identify_buf: [128]u8 = undefined;
                const identify = try std.fmt.bufPrint(&identify_buf, "IDENTIFY kain :correct horse battery staple", .{});
                // Also exercise the direct TOTP-bearing IDENTIFY handler: its
                // Services bypass/replay path must never consume this code.
                var parsed = irc_line.LineView{ .raw = "", .command = "IDENTIFY" };
                parsed.params[0] = "kain";
                parsed.params[1] = "correct horse battery staple";
                parsed.params[2] = &code;
                parsed.param_count = 3;
                try server.handleIdentify(auth, &parsed);
                try std.testing.expect(auth.session.account() == null);
                try expectContains(auth.send_buf[0..auth.send_len], "TEMPORARILY_UNAVAILABLE");
                try std.testing.expectEqual(before_entry.last_step, server.totp.entries.get("kain").?.last_step);
                try totpAtomicLineForTest(server, auth_id, identify);
                try std.testing.expect(auth.session.account() == null);
                for ([_][]const u8{
                    "RECOVERYCODES LOGIN kain 01234567890123456789", "WEBAUTHN AUTH-FINISH x x x",
                    "RESETPASS kain x new-password",                 "REGISTER new * new-password",
                }) |line| {
                    try totpAtomicLineForTest(server, auth_id, line);
                    try expectContains(auth.send_buf[0..auth.send_len], "TEMPORARILY_UNAVAILABLE");
                    try std.testing.expect(auth.session.account() == null);
                }
                // Already attached clients stay logged in despite poison.
                try std.testing.expectEqualStrings("kain", conn.session.account().?);
            }
            // Cold reopen resolves the durable cut. Failed/short writes restore
            // the predecessor; a full record before sync error restores both
            // candidate policy and authority deletion, never a half transition.
            server_mod.current_reactor = null;
            var reopened = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "totp-io.wal");
            defer reopened.deinit();
            var cold_services = services_mod.Services.initWithConfig(&reopened, null, .{ .pbkdf2_rounds = 1 });
            try std.testing.expect(cold_services.authenticationAvailable());
            const candidate = fault.sync;
            const active = if (candidate) !disable else disable;
            try std.testing.expectEqual(active, cold_services.totpEnrolled("kain"));
            var b32: [64]u8 = undefined;
            if (active) try std.testing.expectEqualStrings(&secret_copy, cold_services.totpSecretGet("kain", &b32).?) else try std.testing.expect(cold_services.totpSecretGet("kain", &b32) == null);
            var account_buf: [64]u8 = undefined;
            try std.testing.expectEqual(!candidate, cold_services.validateSessionToken("kain", &old_token, 1001, &account_buf) != null);
            const cold = try totpAtomicServerForTest(&cold_services);
            defer std.testing.allocator.destroy(cold);
            defer cold.deinit();
            try std.testing.expectEqual(active, cold.totpActiveForAccount("kain"));
            try std.testing.expectEqual(active, cold.totp.isEnrolled("kain"));
            std.debug.print("TOTP atomic cold replay disable={} write={s} sync={} active={} token_valid={}\n", .{ disable, @tagName(fault.write), fault.sync, active, !candidate });
        }
    }
}

test "TOTP atomic live handlers successful enable and disable survive cold WAL reopen" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var secret: [32]u8 = undefined;
    var old_token: [services_mod.session_token_len]u8 = undefined;
    for (0..3) |phase| {
        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "totp-cold.wal");
        defer store.deinit();
        var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        const server = try totpAtomicServerForTest(&services);
        defer std.testing.allocator.destroy(server);
        defer server.deinit();
        const id = try totpAtomicClientForTest(server);
        const conn = server.connFor(id).?;
        if (phase == 0) {
            var scratch: [1024]u8 = undefined;
            _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);
            old_token = (try services.issueSessionToken("kain", 1000)).token;
            try totpAtomicLineForTest(server, id, "TOTP ENROLL :correct horse battery staple");
            @memcpy(&secret, server.totp.secretB32("kain").?);
            var code: [6]u8 = undefined;
            try totpAtomicCodeForTest(server, &code);
            var buf: [32]u8 = undefined;
            try totpAtomicLineForTest(server, id, try std.fmt.bufPrint(&buf, "TOTP CONFIRM {s}", .{code}));
            try expectContains(conn.send_buf[0..conn.send_len], "now ACTIVE");
        } else {
            try std.testing.expectEqual(phase == 1, services.totpEnrolled("kain"));
            try std.testing.expect(!server.totp.isEnrolled("kain")); // real fresh runtime
            try std.testing.expectEqual(phase == 1, server.totpActiveForAccount("kain"));
            var account_buf: [64]u8 = undefined;
            try std.testing.expect(services.validateSessionToken("kain", &old_token, 1001, &account_buf) == null);
            if (phase == 1) {
                try std.testing.expectEqualStrings(&secret, server.totp.secretB32("kain").?);
                old_token = (try services.issueSessionToken("kain", 1000)).token;
                try totpAtomicLineForTest(server, id, "TOTP DISABLE");
                try expectContains(conn.send_buf[0..conn.send_len], "authentication disabled");
            } else {
                try totpAtomicLineForTest(server, id, "TOTP STATUS");
                try expectContains(conn.send_buf[0..conn.send_len], "is disabled");
            }
        }
    }
}

fn totpAtomicSaslClientForTest(server: *Server) !client_model.ClientId {
    const id = try server.rx().clients.alloc(ConnState.init(-1));
    const conn = server.connFor(id).?;
    conn.token = try tokenFromId(id);
    conn.overflow_allocator = server.allocator;
    conn.is_tls = true;
    server.injectSessionState(conn);
    try server.processLiveLine(id, conn, "CAP REQ :sasl");
    return id;
}

fn totpAtomicSaslPayloadForTest(server: *Server, id: client_model.ClientId, payload: []const u8) !void {
    var encoded_buf: [1024]u8 = undefined;
    const encoded = std.base64.standard.Encoder.encode(&encoded_buf, payload);
    var line_buf: [1100]u8 = undefined;
    const line = try std.fmt.bufPrint(&line_buf, "AUTHENTICATE {s}", .{encoded});
    try totpAtomicLineForTest(server, id, line);
}

fn totpAtomicTokenAuthForTest(server: *Server, token: []const u8, accepted: bool) !void {
    const id = try totpAtomicSaslClientForTest(server);
    const conn = server.connFor(id).?;
    try totpAtomicLineForTest(server, id, "AUTHENTICATE SESSION-TOKEN");
    var payload_buf: [128]u8 = undefined;
    const payload = try std.fmt.bufPrint(&payload_buf, "kain\x00{s}", .{token});
    try totpAtomicSaslPayloadForTest(server, id, payload);
    try expectContains(conn.send_buf[0..conn.send_len], if (accepted) " 903 " else " 904 ");
    try std.testing.expectEqual(accepted, conn.session.account() != null);
    if (accepted) try std.testing.expectEqualStrings("kain", conn.session.account().?);
}

test "TOTP atomic live SASL token authority survives rejected policy and is revoked on enable and disable" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const bridge = @import("../sasl_bridge.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "totp-sasl-token.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);
    var token_lookup = bridge.ServicesSessionTokenLookup{ .services = &services };
    const server = try totpAtomicServerForTest(&services);
    defer std.testing.allocator.destroy(server);
    defer server.deinit();
    server.config.sasl_session_token = token_lookup.lookup();
    const id = try totpAtomicClientForTest(server);
    try totpAtomicLineForTest(server, id, "TOTP ENROLL :correct horse battery staple");
    var code: [6]u8 = undefined;
    try totpAtomicCodeForTest(server, &code);
    var line_buf: [32]u8 = undefined;
    const confirm = try std.fmt.bufPrint(&line_buf, "TOTP CONFIRM {s}", .{code});
    const old = try services.issueSessionToken("kain", Server.totpUnixSeconds());
    try totpAtomicTokenAuthForTest(server, old.tokenSlice(), true);
    const cfg = store.cfg;
    store.cfg.max_record_bytes = 16;
    try totpAtomicLineForTest(server, id, confirm);
    try totpAtomicRejectForTest(server.connFor(id).?);
    try totpAtomicTokenAuthForTest(server, old.tokenSlice(), true);
    store.cfg = cfg;
    try totpAtomicLineForTest(server, id, confirm);
    try expectContains(server.connFor(id).?.send_buf[0..server.connFor(id).?.send_len], "now ACTIVE");
    try std.testing.expect(store.family(.props).get("sessiontokacct\x00kain") == null);
    try totpAtomicTokenAuthForTest(server, old.tokenSlice(), false);
    const under_totp = try services.issueSessionToken("kain", Server.totpUnixSeconds());
    try totpAtomicTokenAuthForTest(server, under_totp.tokenSlice(), true);
    store.cfg.max_record_bytes = 16;
    try totpAtomicLineForTest(server, id, "TOTP DISABLE");
    try totpAtomicRejectForTest(server.connFor(id).?);
    try totpAtomicTokenAuthForTest(server, under_totp.tokenSlice(), true);
    store.cfg = cfg;
    try totpAtomicLineForTest(server, id, "TOTP DISABLE");
    try expectContains(server.connFor(id).?.send_buf[0..server.connFor(id).?.send_len], "authentication disabled");
    try std.testing.expect(store.family(.props).get("sessiontokacct\x00kain") == null);
    try totpAtomicTokenAuthForTest(server, under_totp.tokenSlice(), false);
}

fn totpAtomicScramFinalForTest(server: *Server, id: client_model.ClientId) !@import("../../crypto/sasl_scram_client.zig").Final {
    const client = @import("../../crypto/sasl_scram_client.zig");
    const alloc = std.testing.allocator;
    try totpAtomicLineForTest(server, id, "AUTHENTICATE SCRAM-SHA-256");
    var first = try client.clientFirst(alloc, "kain", "totp-atomic-client-nonce");
    defer first.deinit();
    try totpAtomicSaslPayloadForTest(server, id, first.message);
    const conn = server.connFor(id).?;
    const reply = conn.send_buf[0..conn.send_len];
    const start = (std.mem.indexOf(u8, reply, "AUTHENTICATE ") orelse return error.TestUnexpectedResult) + "AUTHENTICATE ".len;
    const end = start + (std.mem.indexOf(u8, reply[start..], "\r\n") orelse return error.TestUnexpectedResult);
    const encoded = reply[start..end];
    var decoded: [1024]u8 = undefined;
    const len = try std.base64.standard.Decoder.calcSizeForSlice(encoded);
    try std.base64.standard.Decoder.decode(decoded[0..len], encoded);
    return client.clientFinal(alloc, &first.state, decoded[0..len], "correct horse battery staple");
}

test "TOTP atomic live poisoned services refuse in-flight cached SCRAM through entry and completion gates" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const scram_mod = @import("../scram_store.zig");
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "totp-scram-poison.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);
    var scram = scram_mod.ScramStore.init(alloc);
    defer scram.deinit();
    try scram.storeWithSalt("kain", "correct horse battery staple", "0123456789abcdef", 4096);
    services.attachScramStore(&scram);
    const server = try totpAtomicServerForTest(&services);
    defer std.testing.allocator.destroy(server);
    defer server.deinit();
    server.config.sasl_scram256 = scram.scram256Lookup();
    // First prove that this actual cached credential/proof works before poison.
    const baseline_id = try totpAtomicSaslClientForTest(server);
    var baseline_final = try totpAtomicScramFinalForTest(server, baseline_id);
    defer baseline_final.deinit(alloc);
    try totpAtomicSaslPayloadForTest(server, baseline_id, baseline_final.message);
    const baseline = server.connFor(baseline_id).?;
    try expectContains(baseline.send_buf[0..baseline.send_len], " 903 ");
    try std.testing.expectEqualStrings("kain", baseline.session.account().?);
    // Both exchanges resolve the credential BEFORE the ambiguous policy write.
    const live_id = try totpAtomicSaslClientForTest(server);
    var live_final = try totpAtomicScramFinalForTest(server, live_id);
    defer live_final.deinit(alloc);
    const completion_id = try totpAtomicSaslClientForTest(server);
    var completion_final = try totpAtomicScramFinalForTest(server, completion_id);
    defer completion_final.deinit(alloc);
    const management_id = try totpAtomicClientForTest(server);
    try totpAtomicLineForTest(server, management_id, "TOTP ENROLL :correct horse battery staple");
    var code: [6]u8 = undefined;
    try totpAtomicCodeForTest(server, &code);
    var confirm_buf: [32]u8 = undefined;
    const confirm = try std.fmt.bufPrint(&confirm_buf, "TOTP CONFIRM {s}", .{code});
    store.setPreparedIoFault(.{ .sync = true });
    try totpAtomicLineForTest(server, management_id, confirm);
    try totpAtomicRejectForTest(server.connFor(management_id).?);
    try std.testing.expect(!services.authenticationAvailable());
    try std.testing.expect(!services.totpEnrolled("kain")); // predecessor has no 2FA
    try std.testing.expect(scram.lookup("kain") != null); // cache remains usable
    try totpAtomicSaslPayloadForTest(server, live_id, live_final.message);
    const live = server.connFor(live_id).?;
    try expectContains(live.send_buf[0..live.send_len], " 904 ");
    try std.testing.expect(live.session.account() == null);
    try std.testing.expect(live.session.sasl_router == null);
    // Drive the full dispatch mechanism with a correct cached proof, bypassing
    // only the outer server entry check to falsify the installed completion gate.
    const completion = server.connFor(completion_id).?;
    var b64: [1024]u8 = undefined;
    const encoded = std.base64.standard.Encoder.encode(&b64, completion_final.message);
    var line_buf: [1100]u8 = undefined;
    const line = try std.fmt.bufPrint(&line_buf, "AUTHENTICATE {s}", .{encoded});
    completion.send_len = 0;
    var sink = QueueSink{ .conn = completion };
    try processLine(completion, line, &sink);
    try expectContains(completion.send_buf[0..completion.send_len], " 904 ");
    try std.testing.expect(completion.session.account() == null);
    try std.testing.expectEqualStrings("kain", baseline.session.account().?);
    // IRCX AUTH must reject the same cache at its live handler boundary too.
    const ircx_id = try addTestLocalClient(server, "ircx", null);
    const ircx = server.connFor(ircx_id).?;
    ircx.session.registration.registered = true;
    server.injectSessionState(ircx);
    try totpAtomicLineForTest(server, ircx_id, "IRCX");
    try totpAtomicLineForTest(server, ircx_id, "AUTH SCRAM-SHA-256 I");
    try std.testing.expect(ircx.session.account() == null);
    try std.testing.expect(ircx.session.sasl_router == null);
    try expectContains(ircx.send_buf[0..ircx.send_len], " 910 ");
    // Passkey/recovery completion must also refuse a credential verified before
    // poison, before account or session authority can be replaced.
    try std.testing.expectError(error.StorePoisoned, server.finishLogin(ircx, "kain"));
    try std.testing.expect(ircx.session.account() == null);
    try std.testing.expectEqualStrings("kain", baseline.session.account().?);
}

fn resetAdmissionLineForTest(server: *Server, id: client_model.ClientId, line: []const u8) !void {
    server.world.lockWrite();
    defer server.world.unlockWrite();
    try totpAtomicLineForTest(server, id, line);
}

test "TOTP atomic RESETPASS live handler rejects password admission without success" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var reached_success = false;
    var admission_failures: usize = 0;
    for (0..128) |fail_index| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        var store = try services_mod.OroStore.open(failing.allocator(), std.testing.io, tmp.dir, "totp-reset.wal");
        defer store.deinit();
        var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        var scratch: [1024]u8 = undefined;
        _ = try services.registerAccount("kain", "old-password-123", &scratch);
        const old_token = try services.issueSessionToken("kain", 1000);
        const server = try totpAtomicServerForTest(&services);
        defer std.testing.allocator.destroy(server);
        defer server.deinit();
        const id = try addTestLocalClient(server, "reset", null);
        const conn = server.connFor(id).?;
        conn.is_tls = true;
        conn.session.registration.registered = true;
        const code = "0123456789abcdef0123456789abcdef";
        try server.reset_store.issue("kain", code, @intCast(@max(0, server.nowMs())));
        const before_pending = server.reset_store.pending("kain").?;
        const before_sequence = store.next_seq;
        const before_changes = store.changeCount();
        const before_wal = try tmp.dir.readFileAlloc(std.testing.io, "totp-reset.wal", std.testing.allocator, .limited(1 << 20));
        defer std.testing.allocator.free(before_wal);
        failing.fail_index = failing.alloc_index + fail_index;
        try resetAdmissionLineForTest(server, id, "RESETPASS kain 0123456789abcdef0123456789abcdef new-password-456");
        const failed = failing.has_induced_failure;
        failing.fail_index = std.math.maxInt(usize);
        const reply = conn.send_buf[0..conn.send_len];
        var account_buf: [64]u8 = undefined;
        if (failed) {
            try expectContains(reply, "TEMPORARILY_UNAVAILABLE");
            try std.testing.expect(std.mem.indexOf(u8, reply, "RESETPASS SUCCESS") == null);
            admission_failures += 1;
            try std.testing.expectError(error.AuthFailed, services.identifyAccount("kain", "new-password-456"));
            _ = try services.identifyAccount("kain", "old-password-123");
            try std.testing.expect(services.validateSessionToken("kain", old_token.tokenSlice(), 1001, &account_buf) != null);
            const after_pending = server.reset_store.pending("kain").?;
            try std.testing.expectEqual(before_pending.issued_ms, after_pending.issued_ms);
            try std.testing.expectEqual(before_pending.attempts, after_pending.attempts);
            try std.testing.expectEqual(before_pending.token.ptr, after_pending.token.ptr);
            try std.testing.expectEqual(before_sequence, store.next_seq);
            try std.testing.expectEqual(before_changes, store.changeCount());
            const after_wal = try tmp.dir.readFileAlloc(std.testing.io, "totp-reset.wal", std.testing.allocator, .limited(1 << 20));
            defer std.testing.allocator.free(after_wal);
            try std.testing.expectEqualSlices(u8, before_wal, after_wal);
            // The same accepted code, without reissue, now commits exactly once.
            try resetAdmissionLineForTest(server, id, "RESETPASS kain 0123456789abcdef0123456789abcdef new-password-456");
            try expectContains(conn.send_buf[0..conn.send_len], "RESETPASS SUCCESS");
            _ = try services.identifyAccount("kain", "new-password-456");
            try std.testing.expectError(error.AuthFailed, services.identifyAccount("kain", "old-password-123"));
            try std.testing.expect(services.validateSessionToken("kain", old_token.tokenSlice(), 1001, &account_buf) == null);
            try std.testing.expect(!server.reset_store.isPending("kain"));
            const committed_sequence = store.next_seq;
            try resetAdmissionLineForTest(server, id, "RESETPASS kain 0123456789abcdef0123456789abcdef replay-password-789");
            try expectContains(conn.send_buf[0..conn.send_len], "NO_REQUEST");
            try std.testing.expectEqual(committed_sequence, store.next_seq);
        } else {
            reached_success = true;
            try expectContains(reply, "RESETPASS SUCCESS");
            _ = try services.identifyAccount("kain", "new-password-456");
            try std.testing.expect(services.validateSessionToken("kain", old_token.tokenSlice(), 1001, &account_buf) == null);
            break;
        }
    }
    try std.testing.expect(reached_success);
    try std.testing.expect(admission_failures > 0);
    std.debug.print("TOTP atomic RESETPASS allocation failures before password={d} then success\n", .{admission_failures});
}

test "reset admission invalid password retains exact code attempts credentials and WAL until successful single-use retry" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "reset-invalid.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("kain", "old-password-123", &scratch);
    const old_token = try services.issueSessionToken("kain", 1000);
    const server = try totpAtomicServerForTest(&services);
    defer a.destroy(server);
    defer server.deinit();
    const id = try addTestLocalClient(server, "reset", null);
    const conn = server.connFor(id).?;
    conn.is_tls = true;
    conn.session.registration.registered = true;
    conn.test_sendq_capture = true;
    conn.session.addCap(.standard_replies);
    const code = "0123456789abcdef0123456789abcdef";
    try server.reset_store.issue("kain", code, @intCast(@max(0, server.nowMs())));
    try resetAdmissionLineForTest(server, id, "RESETPASS kain ffffffffffffffffffffffffffffffff new-password-456");
    try std.testing.expectEqualStrings("FAIL RESETPASS BAD_CODE :Incorrect reset code\r\n", conn.send_buf[0..conn.send_len]);
    const original = server.reset_store.pending("kain").?;
    try std.testing.expectEqual(@as(u8, 1), original.attempts);
    const sequence = store.next_seq;
    const changes = store.changeCount();
    const before = try tmp.dir.readFileAlloc(std.testing.io, "reset-invalid.wal", a, .limited(1 << 20));
    defer a.free(before);
    try resetAdmissionLineForTest(server, id, "RESETPASS kain 0123456789abcdef0123456789abcdef x");
    try std.testing.expectEqualStrings("FAIL RESETPASS INVALID_PASSWORD :New password rejected (8-512 chars)\r\n", conn.send_buf[0..conn.send_len]);
    const retained = server.reset_store.pending("kain").?;
    try std.testing.expectEqual(original.token.ptr, retained.token.ptr);
    try std.testing.expectEqual(original.issued_ms, retained.issued_ms);
    try std.testing.expectEqual(original.attempts, retained.attempts);
    _ = try services.identifyAccount("kain", "old-password-123");
    try std.testing.expectError(error.AuthFailed, services.identifyAccount("kain", "new-password-456"));
    var account_buf: [64]u8 = undefined;
    try std.testing.expect(services.validateSessionToken("kain", old_token.tokenSlice(), 1001, &account_buf) != null);
    try std.testing.expectEqual(sequence, store.next_seq);
    try std.testing.expectEqual(changes, store.changeCount());
    const after = try tmp.dir.readFileAlloc(std.testing.io, "reset-invalid.wal", a, .limited(1 << 20));
    defer a.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
    try resetAdmissionLineForTest(server, id, "RESETPASS kain 0123456789abcdef0123456789abcdef new-password-456");
    try expectContains(conn.send_buf[0..conn.send_len], "RESETPASS SUCCESS");
    try std.testing.expect(!server.reset_store.isPending("kain"));
    _ = try services.identifyAccount("kain", "new-password-456");
    try std.testing.expectError(error.AuthFailed, services.identifyAccount("kain", "old-password-123"));
    try std.testing.expect(services.validateSessionToken("kain", old_token.tokenSlice(), 1001, &account_buf) == null);
    const committed_sequence = store.next_seq;
    try resetAdmissionLineForTest(server, id, "RESETPASS kain 0123456789abcdef0123456789abcdef replay-password-789");
    try std.testing.expectEqualStrings("FAIL RESETPASS NO_REQUEST :No password reset is pending for that account\r\n", conn.send_buf[0..conn.send_len]);
    try std.testing.expectEqual(committed_sequence, store.next_seq);
    _ = try services.identifyAccount("kain", "new-password-456");
}

test "reset admission ambiguous password IO retains code but poisoned authority prevents same-process replay" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const faults = [_]@import("../store.zig").PreparedIoFault{ .{ .write = .failed }, .{ .write = .short }, .{ .sync = true } };
    for (faults) |fault| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        {
            var store = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "reset-io.wal");
            defer store.deinit();
            var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
            var scratch: [1024]u8 = undefined;
            _ = try services.registerAccount("kain", "old-password-123", &scratch);
            const old_token = try services.issueSessionToken("kain", 1000);
            const server = try totpAtomicServerForTest(&services);
            defer a.destroy(server);
            defer server.deinit();
            const id = try addTestLocalClient(server, "reset", null);
            const conn = server.connFor(id).?;
            conn.is_tls = true;
            conn.session.registration.registered = true;
            conn.test_sendq_capture = true;
            conn.session.addCap(.standard_replies);
            const code = "0123456789abcdef0123456789abcdef";
            try server.reset_store.issue("kain", code, @intCast(@max(0, server.nowMs())));
            const original = server.reset_store.pending("kain").?;
            const sequence = store.next_seq;
            const changes = store.changeCount();
            store.setPreparedIoFault(fault);
            const command = "RESETPASS kain 0123456789abcdef0123456789abcdef new-password-456";
            try resetAdmissionLineForTest(server, id, command);
            try std.testing.expectEqualStrings("FAIL RESETPASS TEMPORARILY_UNAVAILABLE :Could not complete password reset; account storage may require recovery\r\n", conn.send_buf[0..conn.send_len]);
            const retained = server.reset_store.pending("kain").?;
            try std.testing.expectEqual(original.token.ptr, retained.token.ptr);
            try std.testing.expectEqual(original.issued_ms, retained.issued_ms);
            try std.testing.expectEqual(original.attempts, retained.attempts);
            try std.testing.expectEqual(sequence, store.next_seq);
            try std.testing.expectEqual(changes, store.changeCount());
            try std.testing.expect(!services.authenticationAvailable());
            try std.testing.expectError(error.StorePoisoned, services.identifyAccount("kain", "old-password-123"));
            try std.testing.expectError(error.StorePoisoned, services.identifyAccount("kain", "new-password-456"));
            var account_buf: [64]u8 = undefined;
            try std.testing.expect(services.validateSessionToken("kain", old_token.tokenSlice(), 1001, &account_buf) == null);
            store.setPreparedIoFault(.{});
            try resetAdmissionLineForTest(server, id, command);
            try std.testing.expectEqualStrings("FAIL RESETPASS TEMPORARILY_UNAVAILABLE :Account storage requires recovery\r\n", conn.send_buf[0..conn.send_len]);
            try std.testing.expectEqual(original.token.ptr, server.reset_store.pending("kain").?.token.ptr);
            try std.testing.expectEqual(sequence, store.next_seq);
        }
        // Cold replay is the existing poison recovery boundary. The ephemeral
        // reset record is never invented in the successor to bypass that cut.
        var store = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "reset-io.wal");
        defer store.deinit();
        var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        _ = try services.identifyAccount("kain", if (fault.sync) "new-password-456" else "old-password-123");
        try std.testing.expectError(error.AuthFailed, services.identifyAccount("kain", if (fault.sync) "old-password-123" else "new-password-456"));
    }
}

test "TOTP enrollment lifecycle: ENROLL -> CONFIRM persists, lazy-reload, DISABLE" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        const ct = @import("../../crypto/totp.zig");
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-totp-life.wal");
        defer store.deinit();
        var services = services_mod.Services.init(&store, null);
        var scratch: [1024]u8 = undefined;
        _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);

        const server = totpAtomicServerForTest(&services) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer std.testing.allocator.destroy(server);
        defer server.deinit();

        const id = try addTestLocalClient(server, "kain", "kain"); // logged in to account "kain"
        const conn = server.connFor(id).?;
        conn.is_tls = true; // ENROLL/DISABLE require a secure link
        conn.session.auth_factor = .password;

        const totp = struct {
            fn call(s: *Server, c: *ConnState, sub: []const u8, arg: ?[]const u8) !void {
                c.send_len = 0;
                var lv = irc_line.LineView{ .raw = "", .command = "TOTP" };
                lv.params[0] = sub;
                lv.param_count = 1;
                if (arg) |a| {
                    lv.params[1] = a;
                    lv.param_count = 2;
                }
                try s.handleTotp(c, &lv);
            }
        };

        // STATUS: disabled initially.
        try totp.call(server, conn, "STATUS", null);
        try expectContains(conn.send_buf[0..conn.send_len], "is disabled");

        // ENROLL mints a secret + otpauth URI; the enrollment is now pending.
        try totp.call(server, conn, "ENROLL", "correct horse battery staple");
        try expectContains(conn.send_buf[0..conn.send_len], "TOTP: secret ");
        try expectContains(conn.send_buf[0..conn.send_len], "otpauth://totp/");
        try totp.call(server, conn, "STATUS", null);
        try expectContains(conn.send_buf[0..conn.send_len], "pending");
        try std.testing.expect(!services.totpEnrolled("kain")); // pending is NOT persisted

        // Compute the live code for the minted secret and CONFIRM.
        const b32 = server.totp.secretB32("kain").?;
        const raw = try ct.decodeBase32(std.testing.allocator, b32);
        defer std.testing.allocator.free(raw);
        const now_s = @divFloor(platform.realtimeMillis(), 1000);
        const val = try ct.totp(raw, now_s, 30, 0, 6, .sha1);
        var codebuf: [6]u8 = undefined;
        _ = std.fmt.bufPrint(&codebuf, "{d:0>6}", .{val}) catch unreachable;
        try totp.call(server, conn, "CONFIRM", &codebuf);
        try expectContains(conn.send_buf[0..conn.send_len], "now ACTIVE");
        try std.testing.expect(services.totpEnrolled("kain")); // confirmed secret IS persisted

        // Lazy reload: clear the in-memory store (simulating a restart) — the
        // persisted secret is restored on the next active check.
        _ = server.totp.disable("kain");
        try std.testing.expect(!server.totp.isEnrolled("kain")); // gone from memory
        try std.testing.expect(server.totpActiveForAccount("kain")); // reloaded from .props
        try std.testing.expect(server.totp.isEnrolled("kain"));

        // DISABLE clears both memory and persistence.
        try totp.call(server, conn, "DISABLE", null);
        try expectContains(conn.send_buf[0..conn.send_len], "disabled");
        try std.testing.expect(!services.totpEnrolled("kain"));
        try std.testing.expect(!server.totpActiveForAccount("kain"));
    } else return error.SkipZigTest;
}

test "TOTP enforcement: IDENTIFY + SASL gated for a 2FA account; tokens revoked on enable" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        const ct = @import("../../crypto/totp.zig");
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-totp-enf.wal");
        defer store.deinit();
        var services = services_mod.Services.init(&store, null);

        const server = totpAtomicServerForTest(&services) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer std.testing.allocator.destroy(server);
        defer server.deinit();

        var scratch: [1024]u8 = undefined;
        _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);
        const secret_b32 = "MZXW6YTBOI======";
        try services.totpSecretPut("kain", secret_b32); // 2FA active
        const raw = try ct.decodeBase32(std.testing.allocator, secret_b32);
        defer std.testing.allocator.free(raw);

        const id = try addTestLocalClient(server, "guest", null);
        const conn = server.connFor(id).?;

        // IDENTIFY without a code → refused uniformly without revealing 2FA password oracle; conn stays logged out.
        conn.send_len = 0;
        var lv = irc_line.LineView{ .raw = "", .command = "IDENTIFY" };
        lv.params[0] = "kain";
        lv.params[1] = "correct horse battery staple";
        lv.param_count = 2;
        try server.handleIdentify(conn, &lv);
        try std.testing.expect(conn.session.account() == null);
        try expectContains(conn.send_buf[0..conn.send_len], "Invalid account, password, or authentication code");

        // IDENTIFY with the correct code → logged in.
        const now_s = @divFloor(platform.realtimeMillis(), 1000);
        const val = try ct.totp(raw, now_s, 30, 0, 6, .sha1);
        var codebuf: [6]u8 = undefined;
        _ = std.fmt.bufPrint(&codebuf, "{d:0>6}", .{val}) catch unreachable;
        lv.params[2] = &codebuf;
        lv.param_count = 3;
        try server.handleIdentify(conn, &lv);
        try std.testing.expectEqualStrings("kain", conn.session.account().?);

        // SASL via IRCX AUTH: every knowledge-factor package is refused (PLAIN AND
        // SCRAM — the SCRAM case is the bypass a prior review caught). A fresh,
        // logged-out connection stays logged out.
        for ([_]ircx_auth.Package{ .plain, .scram_sha_256, .scram_sha_256_plus, .scram_sha_512_plus }, 0..) |pkg, i| {
            var nick_buf: [8]u8 = undefined;
            const nick = std.fmt.bufPrint(&nick_buf, "g{d}", .{i}) catch unreachable;
            const cid = try addTestLocalClient(server, nick, null);
            const c = server.connFor(cid).?;
            try server.completeIrcxAuth(cid, c, pkg, .{ .account = "kain" });
            try std.testing.expect(c.session.account() == null);
        }

        // EXTERNAL/SESSION-TOKEN are not knowledge factors — not gated.
        try std.testing.expect(!Server.ircxAuthIsKnowledgeFactor(.external));
        try std.testing.expect(!Server.ircxAuthIsKnowledgeFactor(.session_token));
        try std.testing.expect(!Server.ircxAuthIsKnowledgeFactor(.oauthbearer));
        try std.testing.expect(Server.ircxAuthIsKnowledgeFactor(.plain));
        try std.testing.expect(Server.ircxAuthIsKnowledgeFactor(.scram_sha_256));
        try std.testing.expect(Server.ircxAuthIsKnowledgeFactor(.scram_sha_256_plus));
    } else return error.SkipZigTest;
}

test "GAP-P0b IRCX OAUTHBEARER refuses an unregistered account unless oauth_auto_provision" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-ircx-oauth-known.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const unknown_id = try addTestLocalClient(&server, "oa", null);
    const unknown = server.connFor(unknown_id).?;
    unknown.send_len = 0;
    try server.completeIrcxAuth(unknown_id, unknown, .oauthbearer, .{
        .account = "alice",
        .issue_session_token = false,
    });
    try std.testing.expect(unknown.session.account() == null);
    const unknown_reply = unknown.send_buf[0..unknown.send_len];
    try std.testing.expect(std.mem.indexOf(u8, unknown_reply, "unknown") == null);
    try std.testing.expect(std.mem.indexOf(u8, unknown_reply, "Authentication failed") != null);

    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("alice", "correcthorse", &scratch);
    const known_id = try addTestLocalClient(&server, "ob", null);
    const known = server.connFor(known_id).?;
    try server.completeIrcxAuth(known_id, known, .oauthbearer, .{
        .account = "Alice",
        .issue_session_token = false,
    });
    try std.testing.expectEqualStrings("alice", known.session.account().?);

    const provision_id = try addTestLocalClient(&server, "oc", null);
    const provision = server.connFor(provision_id).?;
    provision.session.sasl_oauth_auto_provision = true;
    try server.completeIrcxAuth(provision_id, provision, .oauthbearer, .{
        .account = "bob",
        .issue_session_token = false,
    });
    try std.testing.expectEqualStrings("bob", provision.session.account().?);
    try std.testing.expect(!services.accountIsRegistered("bob"));

    var bare = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer bare.deinit();
    const bare_id = try addTestLocalClient(&bare, "od", null);
    const bare_conn = bare.connFor(bare_id).?;
    bare_conn.send_len = 0;
    try bare.completeIrcxAuth(bare_id, bare_conn, .oauthbearer, .{
        .account = "alice",
        .issue_session_token = false,
    });
    try std.testing.expect(bare_conn.session.account() == null);

    std.debug.print("GAP-P0b branch=oauth refuses unknown account unless oauth_auto_provision\n", .{});
}

test "TOTP CONFIRM revokes an existing session token (no 2FA-free re-entry)" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-totp-tok.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);

    // Issue a session token, confirm it validates, then revoke and confirm it no
    // longer validates — the exact behaviour TOTP enable invokes.
    const issued = try services.issueSessionToken("kain", 1000);
    var acct_out: [64]u8 = undefined;
    try std.testing.expect(services.validateSessionToken("kain", &issued.token, 1001, &acct_out) != null);
    try services.revokeSessionTokens("kain");
    try std.testing.expect(services.validateSessionToken("kain", &issued.token, 1001, &acct_out) == null);
}

test "SETPASS cert recovery: 1-arg reset only on a cert-verified connection" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-setpass-cert.wal");
        defer store.deinit();
        var services = services_mod.Services.init(&store, null);
        var binds = certfp_bind_mod.CertfpBindStore.init(std.testing.allocator);
        defer binds.deinit();
        services.attachCertfpBinds(&binds);

        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        var scratch: [1024]u8 = undefined;
        _ = try services.registerAccount("kain", "old-password-123", &scratch);
        const fp = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"; // 64 hex
        try services.bindCertfp("kain", fp);

        const id = try addTestLocalClient(&server, "kain", "kain"); // logged in
        const conn = server.connFor(id).?;
        var lv = irc_line.LineView{ .raw = "", .command = "SETPASS" };
        lv.params[0] = "new-password-456";
        lv.param_count = 1;

        // No client cert on the connection → the 1-arg reset is refused, and the old
        // password still works.
        conn.send_len = 0;
        try server.handleSetpass(conn, &lv);
        try expectContains(conn.send_buf[0..conn.send_len], "RESET_NOT_AUTHORIZED");
        _ = services.identifyAccount("kain", "old-password-123") catch return error.TestUnexpectedResult;

        // Bound cert presented on a non-EXTERNAL session is still refused;
        // once authenticated via SASL EXTERNAL (.external) the reset succeeds.
        conn.session.tls_certfp = fp;
        conn.send_len = 0;
        try server.handleSetpass(conn, &lv);
        try expectContains(conn.send_buf[0..conn.send_len], "RESET_NOT_AUTHORIZED");
        conn.session.auth_factor = .external;
        conn.send_len = 0;
        try server.handleSetpass(conn, &lv);
        try expectContains(conn.send_buf[0..conn.send_len], "verified by client certificate");
        _ = services.identifyAccount("kain", "new-password-456") catch return error.TestUnexpectedResult;
        if (services.identifyAccount("kain", "old-password-123")) |_| return error.TestUnexpectedResult else |_| {}
    } else return error.SkipZigTest;
}

test "RESETPASS confirm: valid emailed code sets a new password; wrong code is rejected" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-resetpass.wal");
        defer store.deinit();
        var services = services_mod.Services.init(&store, null);

        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        var scratch: [1024]u8 = undefined;
        _ = try services.registerAccount("kain", "old-password-123", &scratch);

        // The token is normally emailed; the request path is exercised separately. Here
        // we seed a known 32-hex code straight into the store and drive the confirm path.
        const code = "0123456789abcdef0123456789abcdef";
        const now_u: u64 = @intCast(@max(0, server.nowMs()));
        try server.reset_store.issue("kain", code, now_u);

        const id = try addTestLocalClient(&server, "guest", null); // logged OUT — forgot password
        const conn = server.connFor(id).?;
        conn.is_tls = true;

        // Direct fixture dispatch obeys the same World cut as live RECV.
        server.world.lockWrite();
        defer server.world.unlockWrite();
        // Wrong code: rejected, password unchanged, the pending request survives.
        var lv = irc_line.LineView{ .raw = "", .command = "RESETPASS" };
        lv.params[0] = "kain";
        lv.params[1] = "ffffffffffffffffffffffffffffffff";
        lv.params[2] = "new-password-456";
        lv.param_count = 3;
        conn.send_len = 0;
        try server.handleResetpass(conn, &lv);
        try expectContains(conn.send_buf[0..conn.send_len], "BAD_CODE");
        _ = services.identifyAccount("kain", "old-password-123") catch return error.TestUnexpectedResult;
        try std.testing.expect(server.reset_store.isPending("kain"));

        // Correct code: succeeds, new password works, old one does not, code consumed.
        lv.params[1] = code;
        conn.send_len = 0;
        try server.handleResetpass(conn, &lv);
        try expectContains(conn.send_buf[0..conn.send_len], "RESETPASS SUCCESS");
        _ = services.identifyAccount("kain", "new-password-456") catch return error.TestUnexpectedResult;
        if (services.identifyAccount("kain", "old-password-123")) |_| return error.TestUnexpectedResult else |_| {}
        try std.testing.expect(!server.reset_store.isPending("kain"));

        // Code is single-use: replaying it now reports no pending request.
        conn.send_len = 0;
        try server.handleResetpass(conn, &lv);
        try expectContains(conn.send_buf[0..conn.send_len], "NO_REQUEST");
    } else return error.SkipZigTest;
}

test "session-sync unit: two sessions same account both session-sync get the DM" {
    const target_id = client_model.ClientId{ .shard = 0, .slot = 1, .gen = 1 };
    const sender_id = client_model.ClientId{ .shard = 0, .slot = 9, .gen = 1 };
    const sibling_id = client_model.ClientId{ .shard = 0, .slot = 2, .gen = 1 };
    var sibling = ConnState.init(-1);
    sibling.session.addCap(.onyx_session_sync);
    const session = sessions_mod.Session{
        .client = monitorIdFromClient(sibling_id),
        .token = @as([16]u8, @splat(0)),
        .signon_ms = 0,
    };

    try std.testing.expect(allowsSessionSyncSibling(
        session,
        &sibling,
        monitorIdFromClient(target_id),
        monitorIdFromClient(sender_id),
    ));
}

test "session-sync unit: a session without the cap does not get the DM" {
    const target_id = client_model.ClientId{ .shard = 0, .slot = 1, .gen = 1 };
    const sibling_id = client_model.ClientId{ .shard = 0, .slot = 2, .gen = 1 };
    var sibling = ConnState.init(-1);
    const session = sessions_mod.Session{
        .client = monitorIdFromClient(sibling_id),
        .token = @as([16]u8, @splat(0)),
        .signon_ms = 0,
    };

    try std.testing.expect(!allowsSessionSyncSibling(
        session,
        &sibling,
        monitorIdFromClient(target_id),
        null,
    ));
}

test "session-sync unit: optional account mirror requires the explicit cap" {
    // Exact-token delivery is tested at the daemon path. This lower-level
    // selector covers only optional differently-named account mirroring.
    const target_id = client_model.ClientId{ .shard = 0, .slot = 1, .gen = 1 };
    const sibling_id = client_model.ClientId{ .shard = 0, .slot = 2, .gen = 1 };
    var sibling = ConnState.init(-1); // NO onyx_session_sync cap
    const session = sessions_mod.Session{
        .client = monitorIdFromClient(sibling_id),
        .token = @as([16]u8, @splat(0)),
        .signon_ms = 0,
    };
    try std.testing.expect(!allowsSessionSyncSibling(
        session,
        &sibling,
        monitorIdFromClient(target_id),
        null,
    ));
}

test "session-sync unit: sender other session gets outgoing DM echo" {
    const sender_id = client_model.ClientId{ .shard = 0, .slot = 1, .gen = 1 };
    const recipient_id = client_model.ClientId{ .shard = 0, .slot = 8, .gen = 1 };
    const sibling_id = client_model.ClientId{ .shard = 0, .slot = 2, .gen = 1 };
    var sibling = ConnState.init(-1);
    sibling.session.addCap(.onyx_session_sync);
    const session = sessions_mod.Session{
        .client = monitorIdFromClient(sibling_id),
        .token = @as([16]u8, @splat(0)),
        .signon_ms = 0,
    };

    try std.testing.expect(allowsSessionSyncSibling(
        session,
        &sibling,
        monitorIdFromClient(sender_id),
        monitorIdFromClient(recipient_id),
    ));
}

test "session-sync unit: single-session account has no sibling copies" {
    const target_id = client_model.ClientId{ .shard = 0, .slot = 1, .gen = 1 };
    var store = sessions_mod.SessionStore.init(std.testing.allocator);
    defer store.deinit();
    _ = try store.attach("alice", monitorIdFromClient(target_id), @as([16]u8, @splat(1)), 0);

    var target_conn = ConnState.init(-1);
    target_conn.session.addCap(.onyx_session_sync);
    var copies: usize = 0;
    var session_buf: [sessions_mod.snapshot_capacity]sessions_mod.Session = undefined;
    const account_sessions = store.sessionsInto("alice", &session_buf);
    for (account_sessions) |session| {
        if (allowsSessionSyncSibling(
            session,
            &target_conn,
            monitorIdFromClient(target_id),
            null,
        )) copies += 1;
    }

    try std.testing.expectEqual(@as(usize, 0), copies);
}

fn publishTestSessionReplicaAuthority(
    server: *LinuxServer,
    token: session_migrate.Token,
    account: []const u8,
    nick: []const u8,
) !void {
    const snapshot = try (migration_relay.Snapshot{
        .nick = nick,
        .umodes = "+i",
        .channels = &.{},
        .account = account,
    }).encode(std.testing.allocator);
    defer std.testing.allocator.free(snapshot);
    _ = server.publishSessionReplicaUpsert(token, account, nick, snapshot, false, .resume_eligible);
    try std.testing.expect(server.session_replica_store.getOrigin(token, server.config.node_id) != null);
}

test "portable local NICK publishes exact Store authority before v2 authorization" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x6E)), "portable-nick-authority");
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

    const id = try addTestLocalClient(&server, "Nova", "nova");
    const conn = server.connFor(id).?;
    const handle = server.sessions.resumeHandleForClient("nova", monitorIdFromClient(id)).?;
    try std.testing.expect(server.sessions.markPortableResumeIssued("nova", monitorIdFromClient(id)));
    try std.testing.expect(server.commitPortableSessionMutation(id, conn));

    var parsed = try irc_line.parseLine("NICK Nova2");
    try server.handleNickChange(id, conn, &parsed);
    try std.testing.expectEqualStrings("Nova2", conn.session.displayName());
    try std.testing.expect(!server.sessions.tokenReplicaDirty(handle.token));
    const current = server.session_replica_store.getOrigin(handle.token, ident.shortId()) orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("Nova2", current.nick);
    var snapshot = try migration_relay.Snapshot.decode(std.testing.allocator, current.snapshot);
    defer snapshot.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("Nova2", snapshot.nick);
    switch (LinuxServer.authorizeSessionTokenNick(&server, ident.shortId(), "Nova", null, "Nova2")) {
        .bind => |token| try std.testing.expect(std.crypto.timing_safe.eql(session_migrate.Token, token, handle.token)),
        .reject, .legacy => return error.TestUnexpectedResult,
    }
}

test "exact-token NICK enforces no-nick across sibling membership union" {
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

    const primary_id = try addTestLocalClient(&server, "Primary", "shared-acct");
    const sibling_id = try addTestLocalClient(&server, "Sibling", "shared-acct");
    const primary = server.connFor(primary_id).?;
    const sibling = server.connFor(sibling_id).?;
    const token = server.sessions.resumeHandleForClient("shared-acct", monitorIdFromClient(primary_id)).?.token;
    try std.testing.expect(server.sessions.joinTokenGroup("shared-acct", monitorIdFromClient(sibling_id), token));

    // Only the sibling is in +N. The initiating transport must not bypass the
    // logical session's restriction merely because its own World id is absent.
    try server.world.restoreMember("#locked", worldIdFromClient(sibling_id), world_model.MemberModes.empty());
    _ = try server.world.setChannelFlag("#locked", .no_nick, true);
    var parsed = try irc_line.parseLine("NICK Renamed");
    try server.handleNickChange(primary_id, primary, &parsed);
    try std.testing.expectEqualStrings("Primary", primary.session.displayName());
    try std.testing.expectEqualStrings("Sibling", sibling.session.displayName());
    try std.testing.expect(server.world.findNick("Renamed") == null);
    try expectContains(primary.send_buf[0..primary.send_len], "Cannot change nick while on #locked (+N)");

    // Once the sibling is an operator, the same identity-wide action succeeds
    // and every exact attachment adopts the new rendered nick.
    _ = try server.world.setMemberMode("#locked", worldIdFromClient(sibling_id), .op, true);
    primary.send_len = 0;
    try server.handleNickChange(primary_id, primary, &parsed);
    try std.testing.expectEqualStrings("Renamed", primary.session.displayName());
    try std.testing.expectEqualStrings("Renamed", sibling.session.displayName());
    try std.testing.expect(server.world.findNick("Renamed") != null);
}

test "MONITOR rename prepares unbounded watcher output before identity commit" {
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

    const id = try addTestLocalClient(&server, "Alice", "alice");
    const conn = server.connFor(id).?;
    try server.monitor.restoreOnline("Alice");

    // One watcher beyond the inline reply plan forces the live rename to own a
    // heap buffer. The watcher ids need not be connected: MONITOR's reverse
    // index is the authority being exercised, while delivery remains best-effort.
    for (0..65) |index| {
        var replies: [2]monitor.MonitorReply = undefined;
        var storage: [128]u8 = undefined;
        var sink = monitor.MonitorReplySink{ .replies = &replies, .storage = &storage };
        try server.monitor.addTargets(10_000 + index, "Alice", &sink);
    }
    try std.testing.expectEqual(@as(usize, 65), server.monitor.watcherCount("Alice"));

    // Deny the dynamic reply plan itself. No MONITOR occupancy or World/session
    // identity has moved, so an enclosing NICK/RESUME transaction can still
    // return without exposing a split-brain rename.
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    const stable_allocator = server.allocator;
    {
        server.allocator = failing.allocator();
        defer server.allocator = stable_allocator;
        try std.testing.expectError(
            error.OutOfMemory,
            server.prepareMonitorOccupancyTransition("Alice", "Bob", false),
        );
    }
    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expectEqualStrings("Alice", conn.session.displayName());
    try std.testing.expect(server.world.findNick("Alice") != null);
    try std.testing.expect(server.world.findNick("Bob") == null);
    try std.testing.expect(server.monitor.isOnline("Alice"));
    try std.testing.expect(!server.monitor.isOnline("Bob"));

    // With capacity available, the ordinary live path commits World, session,
    // and the derived MONITOR index together even though watcher delivery is
    // larger than the historical fixed sink.
    var parsed = try irc_line.parseLine("NICK Bob");
    try server.handleNickChange(id, conn, &parsed);
    try std.testing.expectEqualStrings("Bob", conn.session.displayName());
    try std.testing.expect(server.world.findNick("Alice") == null);
    try std.testing.expect(server.world.findNick("Bob") != null);
    try std.testing.expect(!server.monitor.isOnline("Alice"));
    try std.testing.expect(server.monitor.isOnline("Bob"));
}

test "repeated JOIN repairs exact siblings without emitting a duplicate logical event" {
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

    const id = try addTestLocalClient(&server, "Nova", "nova");
    const conn = server.connFor(id).?;
    var parsed = try irc_line.parseLine("JOIN #once");
    try server.handleJoin(id, conn, &parsed);
    try std.testing.expect(server.world.isMember("#once", worldIdFromClient(id)));
    try expectContains(conn.send_buf[0..conn.send_len], " JOIN #once\r\n");

    // A second JOIN is still allowed through syncTokenGroupChannel so it can
    // repair an absent exact sibling, but it is not a new logical transition.
    conn.send_len = 0;
    try server.handleJoin(id, conn, &parsed);
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);
    try std.testing.expectEqual(@as(usize, 1), server.world.channelCountOf(worldIdFromClient(id)));
}

test "clone CREATE bootstraps every exact attachment with one JOIN view" {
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

    const account = "create-shared";
    const creator_id = try addTestLocalClient(&server, "Shared", account);
    const second_id = try addTestLocalClient(&server, "Second", account);
    const third_id = try addTestLocalClient(&server, "Third", account);
    const creator = server.connFor(creator_id).?;
    const second = server.connFor(second_id).?;
    const third = server.connFor(third_id).?;

    // Model three live transports of one logical session. Only the primary owns
    // the World nick lookup; the other exact-token attachments render the same
    // nick and participate through their independent World membership rows.
    server.world.unregisterNick(worldIdFromClient(second_id));
    server.world.unregisterNick(worldIdFromClient(third_id));
    try second.session.setNick("Shared");
    try third.session.setNick("Shared");
    const token = server.sessions.resumeHandleForClient(
        account,
        monitorIdFromClient(creator_id),
    ).?.token;
    try std.testing.expect(server.sessions.joinTokenGroup(
        account,
        monitorIdFromClient(second_id),
        token,
    ));
    try std.testing.expect(server.sessions.joinTokenGroup(
        account,
        monitorIdFromClient(third_id),
        token,
    ));

    // A clone source only needs to exist; cloneChannel copies its channel image,
    // then CREATE pre-seats the creator before the ordinary logical JOIN path.
    try server.world.restoreMember(
        "#create-template",
        worldIdFromClient(creator_id),
        world_model.MemberModes.fromModes(&.{.founder}),
    );
    _ = try server.world.setChannelFlag("#create-template", .no_external, true);
    var parsed = try irc_line.parseLine("CREATE #create-clone +s #create-template");
    try server.handleCreate(creator_id, creator, &parsed);

    const attachment_ids = [_]client_model.ClientId{ creator_id, second_id, third_id };
    for (attachment_ids) |attachment_id| {
        try std.testing.expect(server.world.isMember(
            "#create-clone",
            worldIdFromClient(attachment_id),
        ));
        const modes = server.world.memberModes(
            "#create-clone",
            worldIdFromClient(attachment_id),
        ).?;
        try std.testing.expect(modes.contains(.founder));
    }

    // One logical JOIN is broadcast while only the pre-seated creator exists;
    // syncTokenGroupChannel then gives each newly seated socket exactly one local
    // bootstrap JOIN. No attachment sees duplicate logical membership traffic.
    try std.testing.expectEqual(
        @as(usize, 1),
        countOccurrences(creator.send_buf[0..creator.send_len], " JOIN #create-clone\r\n"),
    );
    try std.testing.expectEqual(
        @as(usize, 1),
        countOccurrences(second.send_buf[0..second.send_len], " JOIN #create-clone\r\n"),
    );
    try std.testing.expectEqual(
        @as(usize, 1),
        countOccurrences(third.send_buf[0..third.send_len], " JOIN #create-clone\r\n"),
    );
}

test "UPGRADE preflight flushes deferred resume sidecars only after exact authority is publishable" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x6D)), "upgrade-session-boundary");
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

    const id = try addTestLocalClient(&server, "Nova", "nova");
    const conn = server.connFor(id).?;
    const handle = server.sessions.resumeHandleForClient("nova", monitorIdFromClient(id)).?;
    try std.testing.expect(server.sessions.markPortableResumeIssued("nova", monitorIdFromClient(id)));
    try std.testing.expect(server.sessions.markTokenReplicaDirty(handle.token));
    conn.session_mesh_announce_pending = true;
    conn.session_mesh_announce_token_bound = true;
    conn.session_mesh_announce_requires_authority = true;
    conn.session_mesh_announce_token = handle.token;
    conn.session_mesh_announce_nick_change = true;
    conn.session_mesh_announce_old_nick_len = "DeviceB".len;
    @memcpy(conn.session_mesh_announce_old_nick[0.."DeviceB".len], "DeviceB");

    try std.testing.expect(server.prepareSessionReplicaUpgradeBoundary());
    try std.testing.expect(!conn.session_mesh_announce_pending);
    try std.testing.expect(!server.sessions.tokenReplicaDirty(handle.token));
    const retained = server.session_replica_store.getOrigin(handle.token, server.config.node_id) orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("nova", retained.account);
    try std.testing.expectEqualStrings("Nova", retained.nick);
}

test "UPGRADE preflight converges a live local channel projection journal" {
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

    const id = try addTestLocalClient(&server, "Nova", "nova");
    const handle = server.sessions.resumeHandleForClient("nova", monitorIdFromClient(id)).?;
    const pending = try server.sessions.armTokenLocalChannelProjection(
        handle.token,
        "#upgrade-pending",
        true,
        world_model.MemberModes.fromModes(&.{.op}).bits,
    );
    try std.testing.expectEqual(@as(usize, 1), server.sessions.dirtyLocalProjectionRowCount());

    // A live owner-local attachment can be bootstrapped before handoff, so the
    // boundary drains the journal and preserves its exact status image.
    _ = pending;
    try std.testing.expect(server.prepareSessionReplicaUpgradeBoundary());
    try std.testing.expectEqual(@as(usize, 0), server.sessions.dirtyLocalProjectionRowCount());
    const modes = server.world.memberModes("#UPGRADE-PENDING", worldIdFromClient(id)) orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqual(world_model.MemberModes.fromModes(&.{.op}).bits, modes.bits);
}

test "UPGRADE preflight retains and refuses a detached local channel projection journal" {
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

    const id = try addTestLocalClient(&server, "Nova", "nova");
    const handle = server.sessions.resumeHandleForClient("nova", monitorIdFromClient(id)).?;
    const pending = try server.sessions.armTokenLocalChannelProjection(
        handle.token,
        "#upgrade-detached",
        true,
        world_model.MemberModes.fromModes(&.{.op}).bits,
    );
    try std.testing.expect(server.sessions.markDetached("nova", monitorIdFromClient(id)));

    // A detached snapshot still needs this overlay on its next RESUME. There is
    // no live output/World owner to finish now, so UPGRADE must retain and refuse.
    try std.testing.expect(!server.prepareSessionReplicaUpgradeBoundary());
    try std.testing.expectEqual(@as(usize, 1), server.sessions.dirtyLocalProjectionRowCount());
    const retained = server.sessions.tokenLocalChannelProjection(handle.token, "#UPGRADE-DETACHED") orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqual(pending.generation, retained.generation);
    try std.testing.expect(retained.present);
}

test "deferred resume sidecar flush preserves old nick across peer queue allocation failure" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = 1,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const link = try server.allocator.create(s2s_link.S2sLink);
    link.* = undefined;
    try link.init(.{
        .allocator = failing.allocator(),
        .local_node_id = 1,
        .remote_node_id = 2,
        .local_epoch_ms = 1000,
        .server_name = "local.test",
    });
    var remote: s2s_link.S2sLink = undefined;
    try remote.init(.{
        .allocator = std.testing.allocator,
        .local_node_id = 2,
        .remote_node_id = 1,
        .local_epoch_ms = 1001,
        .server_name = "remote.test",
    });
    defer remote.deinit();

    try link.start(10);
    var now: u64 = 11;
    for (0..32) |_| {
        if (link.outbound().len == 0 and remote.outbound().len == 0) break;
        const local_wire = try std.testing.allocator.dupe(u8, link.outbound());
        defer std.testing.allocator.free(local_wire);
        const remote_wire = try std.testing.allocator.dupe(u8, remote.outbound());
        defer std.testing.allocator.free(remote_wire);
        link.clearOutbound();
        remote.clearOutbound();
        if (local_wire.len != 0) try remote.feed(local_wire, now, 0x71);
        if (remote_wire.len != 0) try link.feed(remote_wire, now, 0x72);
        now += 1;
    }
    try std.testing.expect(link.established());

    const peer_id = try server.rx().clients.alloc(ConnState.init(-1));
    const peer = server.rx().clients.get(peer_id).?;
    peer.overflow_allocator = server.allocator;
    peer.token = try tokenFromId(peer_id);
    peer.s2s = link;

    const id = try addTestLocalClient(&server, "Nova", "nova");
    const conn = server.connFor(id).?;
    const handle = server.sessions.resumeHandleForClient("nova", monitorIdFromClient(id)).?;
    try server.world.restoreMember("#resume-tx", worldIdFromClient(id), world_model.MemberModes.empty());
    conn.session_mesh_announce_pending = true;
    conn.session_mesh_announce_token_bound = true;
    conn.session_mesh_announce_token = handle.token;
    conn.session_mesh_announce_nick_change = true;
    conn.session_mesh_announce_old_nick_len = "DeviceB".len;
    @memcpy(conn.session_mesh_announce_old_nick[0.."DeviceB".len], "DeviceB");

    // Force the first frame append to allocate, then fail it. The flush must not
    // erase the only copy of DeviceB -> Nova or claim completion for the peer.
    link.out.clearAndFree(failing.allocator());
    failing.fail_index = failing.alloc_index;
    server.flushDeferredSessionMeshAnnouncements(id, conn);
    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expect(conn.session_mesh_announce_pending);
    try std.testing.expect(conn.session_mesh_announce_nick_change);
    try std.testing.expectEqualStrings(
        "DeviceB",
        conn.session_mesh_announce_old_nick[0..conn.session_mesh_announce_old_nick_len],
    );

    // Once allocation recovers, the complete retry enters the peer SendQ and
    // only then may the predecessor-only fields be cleared.
    failing.fail_index = std.math.maxInt(usize);
    server.flushDeferredSessionMeshAnnouncements(id, conn);
    try std.testing.expect(!conn.session_mesh_announce_pending);
    try std.testing.expect(!conn.session_mesh_announce_nick_change);
    try std.testing.expect(peer.send_len > peer.send_offset);
}

test "UPGRADE preflight refuses an unbound deferred resume without erasing its old nick" {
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

    const id = try addTestLocalClient(&server, "Nova", "nova");
    const conn = server.connFor(id).?;
    conn.session_mesh_announce_pending = true;
    conn.session_mesh_announce_token_bound = false;
    conn.session_mesh_announce_nick_change = true;
    conn.session_mesh_announce_old_nick_len = "DeviceB".len;
    @memcpy(conn.session_mesh_announce_old_nick[0.."DeviceB".len], "DeviceB");

    try std.testing.expect(!server.prepareSessionReplicaUpgradeBoundary());
    try std.testing.expect(conn.session_mesh_announce_pending);
    try std.testing.expect(!conn.session_mesh_announce_token_bound);
    try std.testing.expect(conn.session_mesh_announce_nick_change);
    try std.testing.expectEqualStrings(
        "DeviceB",
        conn.session_mesh_announce_old_nick[0..conn.session_mesh_announce_old_nick_len],
    );
}

test "UPGRADE preflight refuses an unpublished portable mutation without clearing it" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    // No node identity: the retry cannot sign a Store object. The dirty bit is
    // therefore the only durable record of the mutation and must survive a
    // refused upgrade intact.
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .session_migrate_on_detach = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try addTestLocalClient(&server, "Nova", "nova");
    const handle = server.sessions.resumeHandleForClient("nova", monitorIdFromClient(id)).?;
    try std.testing.expect(server.sessions.markPortableResumeIssued("nova", monitorIdFromClient(id)));
    try std.testing.expect(server.sessions.markTokenReplicaDirty(handle.token));

    try std.testing.expect(!server.prepareSessionReplicaUpgradeBoundary());
    try std.testing.expect(server.sessions.tokenReplicaDirty(handle.token));
    try std.testing.expectEqual(@as(usize, 1), server.sessions.dirtyReplicaRowCount());
}

test "UPGRADE seal restores signed replica authority and revoke replay protection" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x5A)), "upgrade-replica-store");
    defer ident.deinit();
    var predecessor = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = ident.shortId(),
        .node_identity = &ident,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer predecessor.deinit();

    const live_token: session_migrate.Token = @splat(0x31);
    const revoked_token: session_migrate.Token = @splat(0x42);
    const live_snapshot = try (migration_relay.Snapshot{
        .nick = "Live",
        .umodes = "+i",
        .channels = &.{"#mesh"},
        .channel_modes = &.{@as(u8, 0)},
        .account = "live-account",
    }).encode(allocator);
    defer allocator.free(live_snapshot);
    const revoked_snapshot = try (migration_relay.Snapshot{
        .nick = "Revoked",
        .umodes = "+i",
        .channels = &.{},
        .account = "revoked-account",
    }).encode(allocator);
    defer allocator.free(revoked_snapshot);
    try std.testing.expect(predecessor.publishSessionReplicaUpsert(live_token, "live-account", "Live", live_snapshot, false, .resume_eligible));
    try std.testing.expect(predecessor.publishSessionReplicaUpsert(revoked_token, "revoked-account", "Revoked", revoked_snapshot, false, .resume_eligible));
    predecessor.publishSessionReplicaRevoke(revoked_token);

    const now_wall: i64 = @intCast(@min(predecessor.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    const checkpoint = try predecessor.session_replica_store.encodeUpgradeCheckpoint(allocator, now_wall);
    defer allocator.free(checkpoint);
    try std.testing.expect(session_replica_v2.Store.isUpgradeCheckpoint(checkpoint));

    var successor = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer successor.deinit();
    try successor.session_replica_store.replaceFromUpgradeCheckpoint(checkpoint, now_wall);
    try std.testing.expectEqual(@as(usize, 1), successor.session_replica_store.entryCount());
    try std.testing.expectEqual(@as(usize, 1), successor.session_replica_store.tombstoneCount());
    try std.testing.expect(successor.session_replica_store.bestLiveIdentity(live_token, now_wall) != null);
    try std.testing.expect(successor.session_replica_store.getOriginTombstone(revoked_token, ident.shortId()) != null);
    try std.testing.expect(successor.session_replica_store.bestLiveIdentity(revoked_token, now_wall) == null);
}

fn expectTestSessionReplicaRevoked(server: *LinuxServer, token: session_migrate.Token) !void {
    try std.testing.expect(server.session_replica_store.getOrigin(token, server.config.node_id) == null);
    const now_wall: i64 = @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    var retained: [8]session_replica_v2.Store.RetainedObject = undefined;
    const n = server.session_replica_store.retainedObjectsInto(now_wall, &retained);
    for (retained[0..n]) |object| {
        if (object.origin_node == server.config.node_id and
            std.crypto.timing_safe.eql(session_migrate.Token, object.token, token))
        {
            try std.testing.expectEqual(session_replica_v2.Store.RetainedKind.revoke, object.kind);
            return;
        }
    }
    return error.TestUnexpectedResult;
}

test "session replica lifecycle LOGOUT revokes the final local portable token" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x91)), "local");
    defer ident.deinit();
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = ident.shortId(),
        .node_identity = &ident,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try addTestLocalClient(server, "LogoutUser", "logout-acct");
    const conn = server.connFor(id).?;
    const handle = server.sessions.resumeHandleForClient("logout-acct", monitorIdFromClient(id)) orelse return error.TestUnexpectedResult;
    try std.testing.expect(server.sessions.markPortableResumeIssued("logout-acct", monitorIdFromClient(id)));
    try publishTestSessionReplicaAuthority(server, handle.token, "logout-acct", "LogoutUser");

    try server.handleLogout(id, conn);
    var account_buf: [session_replica_account_max]u8 = undefined;
    try std.testing.expect(server.sessions.findByTokenInto(handle.token, &account_buf) == null);
    try expectTestSessionReplicaRevoked(server, handle.token);
}

test "session replica lifecycle account switch revokes the abandoned portable token" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x92)), "local");
    defer ident.deinit();
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = ident.shortId(),
        .node_identity = &ident,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try addTestLocalClient(server, "SwitchUser", "old-acct");
    const conn = server.connFor(id).?;
    const old = server.sessions.resumeHandleForClient("old-acct", monitorIdFromClient(id)) orelse return error.TestUnexpectedResult;
    try std.testing.expect(server.sessions.markPortableResumeIssued("old-acct", monitorIdFromClient(id)));
    try publishTestSessionReplicaAuthority(server, old.token, "old-acct", "SwitchUser");

    try server.finishLogin(conn, "new-acct");
    try std.testing.expect(server.sessions.resumeHandleForClient("old-acct", monitorIdFromClient(id)) == null);
    try std.testing.expect(server.sessions.resumeHandleForClient("new-acct", monitorIdFromClient(id)) != null);
    try expectTestSessionReplicaRevoked(server, old.token);
}

test "session replica lifecycle IRCX AUTH guest rebind revokes the abandoned portable token" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x96)), "local");
    defer ident.deinit();
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = ident.shortId(),
        .node_identity = &ident,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try addTestLocalClient(server, "GuestSwitch", "old-guest-acct");
    const conn = server.connFor(id).?;
    conn.session.registration.registered = true;
    const old = server.sessions.resumeHandleForClient("old-guest-acct", monitorIdFromClient(id)) orelse return error.TestUnexpectedResult;
    try std.testing.expect(server.sessions.markPortableResumeIssued("old-guest-acct", monitorIdFromClient(id)));
    try publishTestSessionReplicaAuthority(server, old.token, "old-guest-acct", "GuestSwitch");

    try server.completeIrcxAuth(id, conn, .anonymous, .{ .account = "guest-trace", .guest = true });
    try std.testing.expect(conn.session.account() == null);
    try std.testing.expect(server.sessions.resumeHandleForClient("old-guest-acct", monitorIdFromClient(id)) == null);
    try expectTestSessionReplicaRevoked(server, old.token);
    const guest_incarnation = conn.guest_id;
    try std.testing.expect(!std.mem.allEqual(u8, &guest_incarnation, 0));
    const live_guest = server.guest_presence.?.retainedByGuest(ident.sign_kp.public_key, guest_incarnation) orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqual(mesh_presence_v2.Operation.present, live_guest.operation);

    // An already-anonymous AUTH result is a no-op for presence identity. It
    // must not terminally quit the usable incarnation or mint another one.
    try server.completeIrcxAuth(id, conn, .anonymous, .{ .account = "guest-trace", .guest = true });
    try std.testing.expectEqual(guest_incarnation, conn.guest_id);
    const unchanged_guest = server.guest_presence.?.retainedByGuest(ident.sign_kp.public_key, guest_incarnation) orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqual(mesh_presence_v2.Operation.present, unchanged_guest.operation);
}

test "session replica lifecycle REGISTER rebind revokes the abandoned portable token" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var account_store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "replica-register-rebind.wal");
    defer account_store.deinit();
    var services = services_mod.Services.init(&account_store, null);
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x97)), "local");
    defer ident.deinit();
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = ident.shortId(),
        .node_identity = &ident,
        .crypto_io = std.testing.io,
        .account_services = &services,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try addTestLocalClient(server, "RegisterSwitch", "old-register-acct");
    const conn = server.connFor(id).?;
    conn.is_tls = true;
    const old = server.sessions.resumeHandleForClient("old-register-acct", monitorIdFromClient(id)) orelse return error.TestUnexpectedResult;
    try std.testing.expect(server.sessions.markPortableResumeIssued("old-register-acct", monitorIdFromClient(id)));
    try publishTestSessionReplicaAuthority(server, old.token, "old-register-acct", "RegisterSwitch");

    var line = irc_line.LineView{ .raw = "", .command = "REGISTER" };
    line.params[0] = "new-register-acct";
    line.params[1] = "*";
    line.params[2] = "correct horse battery staple";
    line.param_count = 3;
    try server.handleRegister(conn, &line);
    try std.testing.expectEqualStrings("new-register-acct", conn.session.account() orelse return error.TestUnexpectedResult);
    try std.testing.expect(server.sessions.resumeHandleForClient("old-register-acct", monitorIdFromClient(id)) == null);
    try expectTestSessionReplicaRevoked(server, old.token);
}

test "session replica lifecycle DROP revokes every distinct local token" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var account_store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "replica-drop-revoke.wal");
    defer account_store.deinit();
    var services = services_mod.Services.init(&account_store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("drop-acct", "correct horse battery staple", &scratch);
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x98)), "local");
    defer ident.deinit();
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = ident.shortId(),
        .node_identity = &ident,
        .crypto_io = std.testing.io,
        .account_services = &services,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const a_id = try addTestLocalClient(server, "DropA", "drop-acct");
    const b_id = try addTestLocalClient(server, "DropB", "drop-acct");
    try reconcileTestOper(
        &server.connFor(b_id).?.session,
        oper_mod.OperPrivileges.full,
        "drop-test-oper",
        "Drop Test Operator",
    );
    try std.testing.expect(server.connFor(b_id).?.session.isOper());
    const a_token = (server.sessions.resumeHandleForClient("drop-acct", monitorIdFromClient(a_id)) orelse return error.TestUnexpectedResult).token;
    const b_token = (server.sessions.resumeHandleForClient("drop-acct", monitorIdFromClient(b_id)) orelse return error.TestUnexpectedResult).token;
    try std.testing.expect(!std.crypto.timing_safe.eql(session_migrate.Token, a_token, b_token));
    try std.testing.expect(server.sessions.markPortableResumeIssued("drop-acct", monitorIdFromClient(a_id)));
    try std.testing.expect(server.sessions.markPortableResumeIssued("drop-acct", monitorIdFromClient(b_id)));
    try publishTestSessionReplicaAuthority(server, a_token, "drop-acct", "DropA");
    try publishTestSessionReplicaAuthority(server, b_token, "drop-acct", "DropB");

    var line = irc_line.LineView{ .raw = "", .command = "DROP" };
    line.params[0] = "drop-acct";
    line.params[1] = "correct horse battery staple";
    line.param_count = 2;
    try server.handleDrop(server.connFor(a_id).?, &line);
    var rows: [sessions_mod.snapshot_capacity]sessions_mod.Session = undefined;
    try std.testing.expectEqual(@as(usize, 0), server.sessions.sessionsInto("drop-acct", &rows).len);
    try expectTestSessionReplicaRevoked(server, a_token);
    try expectTestSessionReplicaRevoked(server, b_token);
    // DROP revokes the live identity as well as SessionStore/mesh authority.
    // Depending on whether closeConn must retry a logical-session handoff, the
    // fixture slot is either gone or already terminally closing. In both cases
    // the command boundary refuses more input, including SESSION TOKEN; even the
    // explicitly elevated sibling cannot retain usable operator authority.
    const a_after = server.connFor(a_id);
    const b_after = server.connFor(b_id);
    try std.testing.expect(a_after == null or a_after.?.closing);
    try std.testing.expect(b_after == null or b_after.?.closing);
}

test "multi-reactor DROP poison wins a raced authenticated recv before owner close" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var account_store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "drop-cross-reactor-race.wal");
    defer account_store.deinit();
    var services = services_mod.Services.init(&account_store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("drop-race", "correct horse battery staple", &scratch);
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x99)), "local");
    defer ident.deinit();
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
        .node_id = ident.shortId(),
        .node_identity = &ident,
        .crypto_io = std.testing.io,
        .account_services = &services,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    if (server.reactors.len < 2) return error.SkipZigTest;

    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    server_mod.current_reactor = &server.reactors[0];
    const issuer_id = try addTestLocalClient(server, "DropIssuer", "drop-race");
    server.connFor(issuer_id).?.session.registration.registered = true;

    server_mod.current_reactor = &server.reactors[1];
    const target_id = try addTestLocalClient(server, "DropRemote", "drop-race");
    const target = server.connFor(target_id).?;
    target.session.registration.registered = true;
    try reconcileTestOper(
        &target.session,
        oper_mod.OperPrivileges.full,
        "drop-race-oper",
        "Drop Race Operator",
    );
    try std.testing.expect(target.session.isOper());
    const raced_command = "SESSION TOKEN\r\n";
    @memcpy(target.recv_buf[0..raced_command.len], raced_command);
    // Retain the slot after poison observation so the test can prove that the
    // positive RECV did not execute even though the close control remains queued.
    target.send_armed = true;

    server_mod.current_reactor = &server.reactors[0];
    var line = irc_line.LineView{ .raw = "", .command = "DROP" };
    line.params[0] = "drop-race";
    line.params[1] = "correct horse battery staple";
    line.param_count = 2;
    try server.handleDrop(server.connFor(issuer_id).?, &line);
    try std.testing.expect(target.delivery_gap.load(.acquire));
    try std.testing.expect(!target.closing);

    // The owner sees the raced positive CQE before drainFabric sees the queued
    // close. The source-published exact-generation poison must still win before
    // IRC parsing, so no replacement token or operator command can run.
    server_mod.current_reactor = &server.reactors[1];
    try server.handleRecv(.{
        .token = target.token,
        .res = @intCast(raced_command.len),
        .more = false,
    });
    try std.testing.expect(target.delivery_abort_started);
    try std.testing.expect(target.closing);
    try std.testing.expect(target.session.isOper()); // retained only on terminal storage
    try std.testing.expectEqual(@as(usize, 0), target.send_len);
    try std.testing.expect(std.mem.indexOf(u8, target.send_buf[0..target.send_len], "MTOKEN") == null);
    try std.testing.expect(server.sessions.resumeHandleForClient("drop-race", monitorIdFromClient(target_id)) == null);
    _ = server.drainFabric();
}

test "session replica lifecycle keeps one-of-N authority and last nonportable sibling revokes" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x93)), "local");
    defer ident.deinit();
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = ident.shortId(),
        .node_identity = &ident,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const a_id = try addTestLocalClient(server, "GroupA", "group-acct");
    const b_id = try addTestLocalClient(server, "GroupB", "group-acct");
    const token = (server.sessions.resumeHandleForClient("group-acct", monitorIdFromClient(a_id)) orelse return error.TestUnexpectedResult).token;
    // Join while neither row is portable, then issue only on A. Portability is
    // semantic token-group state, so B's resume handle becomes portable too.
    try std.testing.expect(server.sessions.joinTokenGroup("group-acct", monitorIdFromClient(b_id), token));
    try std.testing.expect(server.sessions.markPortableResumeIssued("group-acct", monitorIdFromClient(a_id)));
    try std.testing.expect((server.sessions.resumeHandleForClient("group-acct", monitorIdFromClient(b_id)) orelse return error.TestUnexpectedResult).portable);
    try publishTestSessionReplicaAuthority(server, token, "group-acct", "GroupA");

    try server.handleLogout(a_id, server.connFor(a_id).?);
    try std.testing.expect(server.session_replica_store.getOrigin(token, server.config.node_id) != null);
    try server.handleLogout(b_id, server.connFor(b_id).?);
    try expectTestSessionReplicaRevoked(server, token);
}

test "session tracking at cap preserves detached portable authority for exact resume" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x94)), "local");
    defer ident.deinit();
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = ident.shortId(),
        .node_identity = &ident,
        .crypto_io = std.testing.io,
        .session_max_per_account = 1,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const old_id = try addTestLocalClient(server, "Evicted", "cap-acct");
    const token = (server.sessions.resumeHandleForClient("cap-acct", monitorIdFromClient(old_id)) orelse return error.TestUnexpectedResult).token;
    try std.testing.expect(server.sessions.markPortableResumeIssued("cap-acct", monitorIdFromClient(old_id)));
    try std.testing.expect(server.sessions.markDetached("cap-acct", monitorIdFromClient(old_id)));
    try publishTestSessionReplicaAuthority(server, token, "cap-acct", "Evicted");

    const replacement_id = try addTestLocalClient(server, "Replacement", "cap-acct");
    try std.testing.expect(server.session_replica_store.getOrigin(token, server.config.node_id) != null);
    try std.testing.expect(server.sessions.resumeHandleForClient("cap-acct", monitorIdFromClient(old_id)) != null);
    try std.testing.expect(server.sessions.resumeHandleForClient("cap-acct", monitorIdFromClient(replacement_id)) == null);
}

test "session replica lifecycle revokes portable authority replaced on same-client attach" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x95)), "local");
    defer ident.deinit();
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = ident.shortId(),
        .node_identity = &ident,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try addTestLocalClient(server, "Replaced", "replace-acct");
    const cid = monitorIdFromClient(id);
    const old_token = (server.sessions.resumeHandleForClient("replace-acct", cid) orelse return error.TestUnexpectedResult).token;
    try std.testing.expect(server.sessions.markPortableResumeIssued("replace-acct", cid));
    try publishTestSessionReplicaAuthority(server, old_token, "replace-acct", "Replaced");

    const new_token: session_migrate.Token = @splat(0xa5);
    const outcome = try server.sessions.attachReportingEviction("replace-acct", cid, new_token, 2);
    server.finalizeAttachEviction(outcome);
    try expectTestSessionReplicaRevoked(server, old_token);
    try std.testing.expect(server.sessions.findTokenSessionInAccount("replace-acct", new_token) != null);
}

test "session replica nick index is case-folded bounded and ambiguity-safe" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const Fixture = struct {
        fn install(
            srv: *LinuxServer,
            client: sessions_mod.ClientId,
            token: session_migrate.Token,
            account: []const u8,
            nick: []const u8,
        ) !void {
            _ = try srv.sessions.attach(account, client, token, @intCast(client));
            const encoded = try (migration_relay.Snapshot{
                .nick = nick,
                .umodes = "+i",
                .channels = &.{},
                .account = account,
            }).encode(std.testing.allocator);
            defer std.testing.allocator.free(encoded);
            try std.testing.expect(srv.sessions.markDetachedWithSnapshot(account, client, encoded));
            srv.recordSessionReplicaRoute(token, 42);
            srv.recordSessionReplicaIdentity(token, account, nick);
        }

        fn updateNick(
            srv: *LinuxServer,
            client: sessions_mod.ClientId,
            token: session_migrate.Token,
            account: []const u8,
            nick: []const u8,
        ) !void {
            const encoded = try (migration_relay.Snapshot{
                .nick = nick,
                .umodes = "+i",
                .channels = &.{},
                .account = account,
            }).encode(std.testing.allocator);
            defer std.testing.allocator.free(encoded);
            try std.testing.expect(srv.sessions.markDetachedWithSnapshot(account, client, encoded));
            srv.recordSessionReplicaIdentity(token, account, nick);
        }
    };

    const t1: session_migrate.Token = @splat(1);
    const t2: session_migrate.Token = @splat(2);
    const t3: session_migrate.Token = @splat(3);
    // All three installs MUST share one English case-folded primary key ("nova").
    // Lookup uses mixed case "nOvA" — never the retired Japanese product nick.
    try Fixture.install(server, 1, t1, "acct-a", "Nova");
    const mixed = SessionReplicaNickKey.init("nOvA").?;
    var candidates = server.session_replica_nicks.get(mixed) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u8, 1), candidates.count);
    try std.testing.expect(!candidates.ambiguous);
    try std.testing.expect(std.crypto.timing_safe.eql(session_migrate.Token, t1, candidates.tokens[0]));

    try Fixture.install(server, 2, t2, "acct-b", "NOVA");
    candidates = server.session_replica_nicks.get(mixed) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u8, 2), candidates.count);
    try std.testing.expect(!candidates.ambiguous);

    try Fixture.install(server, 3, t3, "acct-c", "nova");
    candidates = server.session_replica_nicks.get(mixed) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u8, 2), candidates.count);
    try std.testing.expect(candidates.ambiguous);
    try std.testing.expect(server.detachedReplicaTokenForNick("NOVA") == null);
    try std.testing.expect(server.detachedReplicaTokenForNick("definitely-unknown") == null);

    // Historical same-nick identities do not poison a newly current detached
    // replica: rebuilding filters the stale rows before marking ambiguity.
    try std.testing.expect(server.sessions.remove("acct-a", 1));
    try std.testing.expect(server.sessions.remove("acct-b", 2));
    try std.testing.expect(server.sessions.remove("acct-c", 3));
    const t4: session_migrate.Token = @splat(4);
    try Fixture.install(server, 4, t4, "acct-d", "Nova");
    candidates = server.session_replica_nicks.get(mixed) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u8, 1), candidates.count);
    try std.testing.expect(!candidates.ambiguous);
    try std.testing.expect(std.crypto.timing_safe.eql(session_migrate.Token, t4, server.detachedReplicaTokenForNick("NOVA").?));

    // Updating a current token's nick rebuilds both primary keys outside the hot path.
    try Fixture.updateNick(server, 4, t4, "acct-d", "OldNick");
    try Fixture.updateNick(server, 4, t4, "acct-d", "NewNick");
    try std.testing.expect(server.session_replica_nicks.get(SessionReplicaNickKey.init("OldNick").?) == null);
    try std.testing.expect(server.session_replica_nicks.get(SessionReplicaNickKey.init("newnick").?) != null);
}

test "mesh nick-home claim fold is deterministic across every link order" {
    const claims = [_]s2s_link.NickClaim{
        .{ .node_id = 1, .hlc = 10 },
        .{ .node_id = 1, .hlc = 20 },
        .{ .node_id = 2, .hlc = 15 },
    };
    const permutations = [_][3]usize{
        .{ 0, 1, 2 }, .{ 0, 2, 1 }, .{ 1, 0, 2 },
        .{ 1, 2, 0 }, .{ 2, 0, 1 }, .{ 2, 1, 0 },
    };
    for (permutations) |permutation| {
        var best: ?s2s_link.NickClaim = null;
        for (permutation) |idx| mergeMeshNickClaim(&best, claims[idx]);
        try std.testing.expectEqual(@as(u64, 1), best.?.node_id);
        try std.testing.expectEqual(@as(u64, 20), best.?.hlc);
    }

    var tie: ?s2s_link.NickClaim = null;
    mergeMeshNickClaim(&tie, .{ .node_id = 3, .hlc = 7 });
    mergeMeshNickClaim(&tie, .{ .node_id = 9, .hlc = 7 });
    mergeMeshNickClaim(&tie, .{ .node_id = 9, .hlc = 7 });
    try std.testing.expectEqual(@as(u64, 9), tie.?.node_id);
}

test "relay direct messages honor local +R SILENCE and recipient session-sync" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        var relay_peer: s2s_link.S2sLink = undefined;
        try addTestRelayHomes(&server, &relay_peer, 99, &.{"Remote"});
        defer relay_peer.deinit();

        const target_id = try addTestLocalClient(&server, "Target", "targetacct");
        const sibling_id = try addTestLocalClient(&server, "Sibling", "targetacct");
        const target = server.connFor(target_id).?;
        const sibling = server.connFor(sibling_id).?;
        _ = target.session.setUmode(.regonly_pm, true);
        sibling.session.addCap(.onyx_session_sync);

        server.deliverRelay(.{
            .verb = .privmsg,
            .target = "Target",
            .source_nick = "Remote",
            .source_prefix = "Remote!r@host",
            // Mutable relay account text is not authentication and cannot
            // bypass the recipient's +R policy.
            .account = "forged-logged-in",
            .tags = "",
            .text = "blocked by +R",
            .origin_node = 99,
            .hlc = 1,
        });
        try std.testing.expectEqual(@as(usize, 0), target.send_len);
        try std.testing.expectEqual(@as(usize, 0), sibling.send_len);

        _ = target.session.setUmode(.regonly_pm, false);
        _ = target.session.setUmode(.callerid, true);
        server.deliverRelay(.{
            .verb = .privmsg,
            .target = "Target",
            .source_nick = "Remote",
            .source_prefix = "Remote!r@elsewhere",
            // Nor can an attacker claim the recipient account to obtain +g's
            // same-account bypass without signed residence/token authority.
            .account = "targetacct",
            .tags = "",
            .text = "blocked by +g",
            .origin_node = 99,
            .hlc = 2,
        });
        try std.testing.expectEqual(@as(usize, 0), target.send_len);
        try std.testing.expectEqual(@as(usize, 0), sibling.send_len);
        _ = target.session.setUmode(.callerid, false);
        _ = try server.silence.add("Target", "Remote!*@host");
        server.deliverRelay(.{
            .verb = .privmsg,
            .target = "Target",
            .source_nick = "Remote",
            .source_prefix = "Remote!r@host",
            .account = "remoteacct",
            .tags = "",
            .text = "blocked by silence",
            .origin_node = 99,
            .hlc = 3,
        });
        try std.testing.expectEqual(@as(usize, 0), target.send_len);
        try std.testing.expectEqual(@as(usize, 0), sibling.send_len);

        server.deliverRelay(.{
            .verb = .privmsg,
            .target = "Target",
            .source_nick = "Remote",
            .source_prefix = "Remote!r@elsewhere",
            .account = "remoteacct",
            .tags = "",
            .text = "delivered",
            .origin_node = 99,
            .hlc = 4,
        });
        try expectContains(target.send_buf[0..target.send_len], ":Remote!r@elsewhere PRIVMSG Target :delivered\r\n");
        try expectContains(sibling.send_buf[0..sibling.send_len], ":Remote!r@elsewhere PRIVMSG Target :delivered\r\n");
        try std.testing.expectEqual(@as(usize, 1), countOccurrences(sibling.send_buf[0..sibling.send_len], "PRIVMSG Target :delivered"));
    } else return error.SkipZigTest;
}

// Named with the "ACCESS" token so the focused `test-ircx` suite collects it:
// SILENCE is per-recipient access control, and a case-sensitive owner key let a
// silenced sender bypass the ignore simply by varying the target nick's case.
test "SILENCE ACCESS control is case-insensitive: nick-case cannot bypass the ignore" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    var relay_peer: s2s_link.S2sLink = undefined;
    try addTestRelayHomes(&server, &relay_peer, 99, &.{ "Remote", "Friend" });
    defer relay_peer.deinit();

    const target_id = try addTestLocalClient(&server, "Target", "targetacct");
    const target = server.connFor(target_id).?;

    // The live SILENCE list is keyed by the recipient's own (canonical) nick.
    _ = try server.silence.add(target.session.displayName(), "Remote!*@host");

    // A relayed PRIVMSG addressed with a DIFFERENT-CASE target ("target") still
    // resolves to this recipient — nick routing is case-insensitive — so the
    // SILENCE gate MUST also match case-insensitively. If it keys the owner
    // case-sensitively, the silenced sender is delivered anyway (bypass).
    server.deliverRelay(.{
        .verb = .privmsg,
        .target = "target",
        .source_nick = "Remote",
        .source_prefix = "Remote!r@host",
        .account = "remoteacct",
        .tags = "",
        .text = "should be silenced",
        .origin_node = 99,
        .hlc = 1,
    });
    try std.testing.expectEqual(@as(usize, 0), target.send_len);

    // A non-matching sender (different host) is still delivered — no over-match,
    // and the case-folded owner lookup does not swallow legitimate traffic.
    server.deliverRelay(.{
        .verb = .privmsg,
        .target = "target",
        .source_nick = "Friend",
        .source_prefix = "Friend!f@elsewhere",
        .account = "friendacct",
        .tags = "",
        .text = "delivered",
        .origin_node = 99,
        .hlc = 2,
    });
    try expectContains(target.send_buf[0..target.send_len], ":Friend!f@elsewhere PRIVMSG target :delivered\r\n");
}

test "session-sync: sender same-account same-nick sibling gets the DM sent-copy without the cap" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .crypto_io = std.testing.io }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const sender_id = try addTestLocalClient(&server, "Kazu", "kazuacct");
    const sibling_id = try addTestLocalClient(&server, "KazuTmp", "kazuacct");
    const recipient_id = try addTestLocalClient(&server, "Nova", "novaacct");
    const sender = server.connFor(sender_id).?;
    const sibling = server.connFor(sibling_id).?;
    const recipient = server.connFor(recipient_id).?;
    // Bind the second transport to the exact reusable credential. Account+nick
    // alone is deliberately insufficient; exact-token siblings receive the
    // sent copy without requiring the optional account session-sync cap.
    try sibling.session.setNick("Kazu");
    const sender_token = server.sessions.resumeHandleForClient("kazuacct", monitorIdFromClient(sender_id)).?.token;
    try std.testing.expect(server.sessions.joinTokenGroup("kazuacct", monitorIdFromClient(sibling_id), sender_token));

    try server.messageOne(sender_id, sender, "PRIVMSG", "Nova", "hello there", null);

    try expectContains(recipient.send_buf[0..recipient.send_len], "PRIVMSG Nova :hello there\r\n");
    try expectContains(sibling.send_buf[0..sibling.send_len], "PRIVMSG Nova :hello there\r\n");
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(sibling.send_buf[0..sibling.send_len], "PRIVMSG Nova :hello there"));
    // No echo-message cap: the sending session itself gets nothing back.
    try std.testing.expectEqual(@as(usize, 0), sender.send_len);
}

test "session-sync exact-once matrix: local same-account distinct tokens dedupe mandatory and optional copies" {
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

    const account = "matrix-acct";
    const token_a: sessions_mod.Token = @splat(0xA1);
    const token_b: sessions_mod.Token = @splat(0xB2);
    const token_c: sessions_mod.Token = @splat(0xC3);
    const token_decoy: sessions_mod.Token = @splat(0xD4);
    const sender_id = try addTestLocalClient(&server, "Sender", account);
    const sender_exact_id = try addTestLocalClient(&server, "SenderAttach", account);
    const recipient_id = try addTestLocalClient(&server, "Recipient", account);
    const account_sync_id = try addTestLocalClient(&server, "Archive", account);
    const same_nick_decoy_id = try addTestLocalClient(&server, "SenderDecoy", account);
    const sender = server.connFor(sender_id).?;
    const sender_exact = server.connFor(sender_exact_id).?;
    const recipient = server.connFor(recipient_id).?;
    const account_sync = server.connFor(account_sync_id).?;
    const same_nick_decoy = server.connFor(same_nick_decoy_id).?;

    // A and B are independent exact-token identities under one account. A's
    // second attachment is mandatory fan-out; C explicitly opts into the account
    // DM view. The cap-enabled same-nick decoy remains a separate authority and
    // must not consume Sender's event through account/nick affinity.
    try std.testing.expect(server.sessions.adoptTokenGroup(account, monitorIdFromClient(sender_id), token_a, false));
    try std.testing.expect(server.sessions.joinTokenGroup(account, monitorIdFromClient(sender_exact_id), token_a));
    try std.testing.expect(server.sessions.adoptTokenGroup(account, monitorIdFromClient(recipient_id), token_b, false));
    try std.testing.expect(server.sessions.adoptTokenGroup(account, monitorIdFromClient(account_sync_id), token_c, false));
    try std.testing.expect(server.sessions.adoptTokenGroup(account, monitorIdFromClient(same_nick_decoy_id), token_decoy, false));
    try sender_exact.session.setNick("Sender");
    try same_nick_decoy.session.setNick("Sender");
    account_sync.session.addCap(.onyx_session_sync);
    same_nick_decoy.session.addCap(.onyx_session_sync);

    try server.messageOne(sender_id, sender, "PRIVMSG", "Recipient", "matrix-local", null);

    try std.testing.expectEqual(@as(usize, 0), countOccurrences(sender.send_buf[0..sender.send_len], "PRIVMSG Recipient :matrix-local"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(sender_exact.send_buf[0..sender_exact.send_len], "PRIVMSG Recipient :matrix-local"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(recipient.send_buf[0..recipient.send_len], "PRIVMSG Recipient :matrix-local"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(account_sync.send_buf[0..account_sync.send_len], "PRIVMSG Recipient :matrix-local"));
    try std.testing.expectEqual(@as(usize, 0), countOccurrences(same_nick_decoy.send_buf[0..same_nick_decoy.send_len], "PRIVMSG Recipient :matrix-local"));
}

test "threaded server: auxiliary direct events fan out exact-token attachments once with stable identity" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xA9)), "auxiliary-matrix.test");
    defer identity.deinit();
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
        .server_name = "auxiliary-matrix.test",
        .node_identity = &identity,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const account = "auxiliary-matrix";
    const sender_token: sessions_mod.Token = @splat(0x11);
    const recipient_token: sessions_mod.Token = @splat(0x22);
    const decoy_token: sessions_mod.Token = @splat(0x33);
    const sender_id = try addTestLocalClient(&server, "Sender", account);
    const sender_exact_id = try addTestLocalClient(&server, "SenderAttach", account);
    const recipient_id = try addTestLocalClient(&server, "Recipient", account);
    const recipient_exact_id = try addTestLocalClient(&server, "RecipientAttach", account);
    const decoy_id = try addTestLocalClient(&server, "SenderDecoy", account);
    const sender = server.connFor(sender_id).?;
    const sender_exact = server.connFor(sender_exact_id).?;
    const recipient = server.connFor(recipient_id).?;
    const recipient_exact = server.connFor(recipient_exact_id).?;
    const decoy = server.connFor(decoy_id).?;

    try std.testing.expect(server.sessions.adoptTokenGroup(
        account,
        monitorIdFromClient(sender_id),
        sender_token,
        true,
    ));
    try std.testing.expect(server.sessions.joinTokenGroup(
        account,
        monitorIdFromClient(sender_exact_id),
        sender_token,
    ));
    try std.testing.expect(server.sessions.adoptTokenGroup(
        account,
        monitorIdFromClient(recipient_id),
        recipient_token,
        true,
    ));
    try std.testing.expect(server.sessions.joinTokenGroup(
        account,
        monitorIdFromClient(recipient_exact_id),
        recipient_token,
    ));
    try std.testing.expect(server.sessions.adoptTokenGroup(
        account,
        monitorIdFromClient(decoy_id),
        decoy_token,
        true,
    ));

    // Render both physical attachments with their shared session nick. The
    // independently-issued decoy deliberately renders Sender too: account and
    // nick affinity must never widen exact-token authority.
    server.world.unregisterNick(worldIdFromClient(sender_exact_id));
    try sender_exact.session.setNick("Sender");
    server.world.unregisterNick(worldIdFromClient(recipient_exact_id));
    try recipient_exact.session.setNick("Recipient");
    server.world.unregisterNick(worldIdFromClient(decoy_id));
    try decoy.session.setNick("Sender");

    // Every attachment participates in the WHISPER channel independently.
    // Exact-token fan-out, rather than a single World nick owner, must still
    // deliver one physical copy to each eligible sibling.
    inline for (.{ sender_id, sender_exact_id, recipient_id, recipient_exact_id, decoy_id }) |member_id|
        try server.world.restoreMember("#auxiliary", worldIdFromClient(member_id), world_model.MemberModes.empty());

    sender.session.addCap(.message_tags);
    sender.session.addCap(.server_time);
    sender.session.addCap(.echo_message);
    sender_exact.session.addCap(.message_tags);
    sender_exact.session.addCap(.server_time);
    recipient.session.addCap(.message_tags);
    recipient.session.addCap(.server_time);
    // Deliberately no message-tags/typing cap on this exact recipient: DATA and
    // WHISPER still arrive, while a semantically empty TAGMSG must be filtered.
    recipient_exact.session.addCap(.server_time);
    decoy.session.addCap(.message_tags);
    decoy.session.addCap(.server_time);

    const outputs = [_]*ConnState{ sender, sender_exact, recipient, recipient_exact, decoy };
    const Reset = struct {
        fn run(conns: []const *ConnState) void {
            for (conns) |conn| {
                conn.send_len = 0;
                conn.send_offset = 0;
            }
        }
    };

    const typed_cases = [_]struct { wire: []const u8, marker: []const u8 }{
        .{ .wire = "DATA Recipient TAG :matrix-data", .marker = "DATA Recipient TAG :matrix-data" },
        .{ .wire = "REQUEST Recipient RPC :matrix-request", .marker = "REQUEST Recipient RPC :matrix-request" },
        .{ .wire = "REPLY Recipient RPC :matrix-reply", .marker = "REPLY Recipient RPC :matrix-reply" },
    };
    for (typed_cases) |case| {
        Reset.run(&outputs);
        var parsed = try irc_line.parseLine(case.wire);
        try server.handleData(sender_id, sender, &parsed);
        try std.testing.expectEqual(@as(usize, 0), countOccurrences(sender.send_buf[0..sender.send_len], case.marker));
        try std.testing.expectEqual(@as(usize, 1), countOccurrences(sender_exact.send_buf[0..sender_exact.send_len], case.marker));
        try std.testing.expectEqual(@as(usize, 1), countOccurrences(recipient.send_buf[0..recipient.send_len], case.marker));
        try std.testing.expectEqual(@as(usize, 1), countOccurrences(recipient_exact.send_buf[0..recipient_exact.send_len], case.marker));
        try std.testing.expectEqual(@as(usize, 0), countOccurrences(decoy.send_buf[0..decoy.send_len], case.marker));
        try std.testing.expectEqualStrings(
            extractMsgid(sender_exact.send_buf[0..sender_exact.send_len]) orelse return error.TestUnexpectedResult,
            extractMsgid(recipient.send_buf[0..recipient.send_len]) orelse return error.TestUnexpectedResult,
        );
    }

    Reset.run(&outputs);
    var tagmsg = try irc_line.parseLine("@+draft/typing=active TAGMSG Recipient");
    try server.handleTagmsg(sender_id, sender, &tagmsg);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(sender.send_buf[0..sender.send_len], "TAGMSG Recipient"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(sender_exact.send_buf[0..sender_exact.send_len], "TAGMSG Recipient"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(recipient.send_buf[0..recipient.send_len], "TAGMSG Recipient"));
    try std.testing.expectEqual(@as(usize, 0), countOccurrences(recipient_exact.send_buf[0..recipient_exact.send_len], "TAGMSG Recipient"));
    try std.testing.expectEqual(@as(usize, 0), countOccurrences(decoy.send_buf[0..decoy.send_len], "TAGMSG Recipient"));
    const tagmsg_id = extractMsgid(sender.send_buf[0..sender.send_len]) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(tagmsg_id, extractMsgid(sender_exact.send_buf[0..sender_exact.send_len]) orelse return error.TestUnexpectedResult);
    try std.testing.expectEqualStrings(tagmsg_id, extractMsgid(recipient.send_buf[0..recipient.send_len]) orelse return error.TestUnexpectedResult);

    Reset.run(&outputs);
    var whisper_line = try irc_line.parseLine("WHISPER #auxiliary Recipient :matrix-whisper");
    try server.handleWhisper(sender_id, sender, &whisper_line);
    try std.testing.expectEqual(@as(usize, 0), countOccurrences(sender.send_buf[0..sender.send_len], "WHISPER #auxiliary Recipient :matrix-whisper"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(sender_exact.send_buf[0..sender_exact.send_len], "WHISPER #auxiliary Recipient :matrix-whisper"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(recipient.send_buf[0..recipient.send_len], "WHISPER #auxiliary Recipient :matrix-whisper"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(recipient_exact.send_buf[0..recipient_exact.send_len], "WHISPER #auxiliary Recipient :matrix-whisper"));
    try std.testing.expectEqual(@as(usize, 0), countOccurrences(decoy.send_buf[0..decoy.send_len], "WHISPER #auxiliary Recipient :matrix-whisper"));
    try std.testing.expectEqualStrings(
        extractMsgid(sender_exact.send_buf[0..sender_exact.send_len]) orelse return error.TestUnexpectedResult,
        extractMsgid(recipient.send_buf[0..recipient.send_len]) orelse return error.TestUnexpectedResult,
    );
}

test "threaded server: inactive OCG1 never authorizes remote DATA reserved tags" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const now = server.grantNowU64();
    _ = server.oper_grants.upsert(.{
        .account = "trusted-oper",
        .privilege_bits = oper_mod.OperPrivileges.initMany(&.{.oper_override}).toBits(),
        .class = "oper",
        .title = "",
        .issuer_node = "authority.test",
        .incarnation = 1,
        .issued_ms = now,
        .expiry_ms = now + 60_000,
    });
    const member = world_model.MemberModes.empty();
    const channel_op = world_model.MemberModes.fromModes(&.{.op});

    try std.testing.expect(server.remoteDataTagAuthorized("TAG", false, null, ""));
    try std.testing.expect(!server.remoteDataTagAuthorized("SYS.notice", false, null, ""));
    // A mutable relay account claim cannot become `policy_account`; passing an
    // ungranted forged value demonstrates that mere text has no authority.
    try std.testing.expect(!server.remoteDataTagAuthorized("ADM.alert", true, member, "forged-oper-text"));
    try std.testing.expect(!server.remoteDataTagAuthorized("SYS.notice", false, null, "trusted-oper"));
    try std.testing.expect(!server.remoteDataTagAuthorized("ADM.alert", true, member, "trusted-oper"));
    try std.testing.expect(server.remoteDataTagAuthorized("OWN.state", true, channel_op, ""));
    try std.testing.expect(!server.remoteDataTagAuthorized("HST.state", true, member, ""));
    try std.testing.expect(!server.remoteDataTagAuthorized("OWN.state", false, null, ""));
    // The stored OCG1 record also cannot bypass channel rank for a direct target.
    try std.testing.expect(!server.remoteDataTagAuthorized("HST.state", false, null, "trusted-oper"));
}

test "session-sync exact-once matrix: authenticated inbound relay dedupes exact tokens and account mirror" {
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

    const account = "relay-matrix-acct";
    const token_a: sessions_mod.Token = @splat(0xA5);
    const token_b: sessions_mod.Token = @splat(0xB6);
    const token_c: sessions_mod.Token = @splat(0xC7);
    const token_decoy: sessions_mod.Token = @splat(0xD8);
    const sender_owner_id = try addTestLocalClient(&server, "Remote", account);
    const sender_exact_id = try addTestLocalClient(&server, "RemoteAttach", account);
    const recipient_id = try addTestLocalClient(&server, "Target", account);
    const account_sync_id = try addTestLocalClient(&server, "RelayArchive", account);
    const same_nick_decoy_id = try addTestLocalClient(&server, "RemoteDecoy", account);
    const sender_owner = server.connFor(sender_owner_id).?;
    const sender_exact = server.connFor(sender_exact_id).?;
    const recipient = server.connFor(recipient_id).?;
    const account_sync = server.connFor(account_sync_id).?;
    const same_nick_decoy = server.connFor(same_nick_decoy_id).?;

    try std.testing.expect(server.sessions.adoptTokenGroup(account, monitorIdFromClient(sender_owner_id), token_a, true));
    try std.testing.expect(server.sessions.joinTokenGroup(account, monitorIdFromClient(sender_exact_id), token_a));
    try std.testing.expect(server.sessions.adoptTokenGroup(account, monitorIdFromClient(recipient_id), token_b, false));
    try std.testing.expect(server.sessions.adoptTokenGroup(account, monitorIdFromClient(account_sync_id), token_c, false));
    try std.testing.expect(server.sessions.adoptTokenGroup(account, monitorIdFromClient(same_nick_decoy_id), token_decoy, false));
    try sender_exact.session.setNick("Remote");
    try same_nick_decoy.session.setNick("Remote");
    account_sync.session.addCap(.onyx_session_sync);
    same_nick_decoy.session.addCap(.onyx_session_sync);

    // The signed Store offer binds the remote author to exact token A. Therefore
    // both local A attachments receive the sent-copy, B receives as the target,
    // and C receives one optional account mirror. The same-nick D decoy is outside
    // both exact sets and remains excluded even though it negotiated session-sync.
    var remote = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x5A)));
    defer remote.deinit();
    try applyTestRemoteSessionReplica(&server, &remote, token_a, account, "Remote", 1);
    var pk_buf: [message_relay.pubkey_len]u8 = undefined;
    var sig_buf: [message_relay.sig_len]u8 = undefined;
    var msg = try buildSignedRelay(&remote, "Target", "Remote!r@mesh.test", "matrix-relay", 7, &pk_buf, &sig_buf);
    msg.account = account;
    server.deliverRelay(msg);

    try std.testing.expectEqual(@as(usize, 1), countOccurrences(sender_owner.send_buf[0..sender_owner.send_len], "PRIVMSG Target :matrix-relay"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(sender_exact.send_buf[0..sender_exact.send_len], "PRIVMSG Target :matrix-relay"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(recipient.send_buf[0..recipient.send_len], "PRIVMSG Target :matrix-relay"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(account_sync.send_buf[0..account_sync.send_len], "PRIVMSG Target :matrix-relay"));
    try std.testing.expectEqual(@as(usize, 0), countOccurrences(same_nick_decoy.send_buf[0..same_nick_decoy.send_len], "PRIVMSG Target :matrix-relay"));
}

test "relay DM rejects an unproven same-account sender-copy claim" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const recipient_id = try addTestLocalClient(&server, "Nova", "novaacct");
    const sender_local_id = try addTestLocalClient(&server, "Kazu", "kazuacct");
    const bystander_id = try addTestLocalClient(&server, "Mira", "miraacct");
    const recipient = server.connFor(recipient_id).?;
    const sender_local = server.connFor(sender_local_id).?;
    const bystander = server.connFor(bystander_id).?;

    // Make the spoof maximally tempting: this node really did offer Kazu's
    // portable token to peer 42. The unsigned frame below can claim that origin
    // id, but it still cannot consume the route because it has no self-contained
    // origin signature binding the claim to peer 42's key.
    const handle = server.sessions.resumeHandleForClient("kazuacct", monitorIdFromClient(sender_local_id)) orelse return error.TestUnexpectedResult;
    _ = server.sessions.markPortableResumeIssued("kazuacct", monitorIdFromClient(sender_local_id));
    server.recordSessionReplicaRoute(handle.token, 42);

    // A keyed peer may assert the same account text, but without an authenticated
    // portable-session token route it has not proven that this is another Kazu
    // attachment. Fail closed: do not render the claim to either the recipient
    // or the alleged sender sibling. The secured integration test below proves
    // the reciprocal positive case after a real MTOKEN attach.
    server.deliverRelay(.{
        .verb = .privmsg,
        .target = "Nova",
        .source_nick = "Kazu",
        .source_prefix = "Kazu!k@peer",
        .account = "kazuacct",
        .tags = "",
        .text = "from my other device",
        .origin_node = 42,
        .hlc = 1,
    });
    try std.testing.expectEqual(@as(usize, 0), recipient.send_len);
    try std.testing.expectEqual(@as(usize, 0), sender_local.send_len);
    try std.testing.expectEqual(@as(usize, 0), bystander.send_len);

    // A later attempt remains rejected regardless of recipient policy.
    _ = try server.silence.add("Nova", "Kazu!*@peer");
    const recipient_len_before = recipient.send_len;
    const sender_len_before = sender_local.send_len;
    server.deliverRelay(.{
        .verb = .privmsg,
        .target = "Nova",
        .source_nick = "Kazu",
        .source_prefix = "Kazu!k@peer",
        .account = "kazuacct",
        .tags = "",
        .text = "silenced",
        .origin_node = 42,
        .hlc = 2,
    });
    try std.testing.expectEqual(recipient_len_before, recipient.send_len);
    try std.testing.expectEqual(sender_len_before, sender_local.send_len);
}

test "relay direct messages honor local +C and +g callerid policy" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        var relay_peer: s2s_link.S2sLink = undefined;
        try addTestRelayHomes(&server, &relay_peer, 99, &.{"Remote"});
        defer relay_peer.deinit();

        const target_id = try addTestLocalClient(&server, "Target", "targetacct");
        const target = server.connFor(target_id).?;

        _ = target.session.setUmode(.no_ctcp, true);
        server.deliverRelay(.{
            .verb = .privmsg,
            .target = "Target",
            .source_nick = "Remote",
            .source_prefix = "Remote!r@host",
            .account = "remoteacct",
            .tags = "",
            .text = "\x01VERSION\x01",
            .origin_node = 99,
            .hlc = 11,
        });
        try std.testing.expectEqual(@as(usize, 0), target.send_len);

        _ = target.session.setUmode(.no_ctcp, false);
        _ = target.session.setUmode(.callerid, true);
        server.deliverRelay(.{
            .verb = .privmsg,
            .target = "Target",
            .source_nick = "Remote",
            .source_prefix = "Remote!r@host",
            .account = "remoteacct",
            .tags = "",
            .text = "blocked by callerid",
            .origin_node = 99,
            .hlc = 12,
        });
        try std.testing.expectEqual(@as(usize, 0), target.send_len);

        try server.accepts.add("Target", "Remote");
        server.deliverRelay(.{
            .verb = .privmsg,
            .target = "Target",
            .source_nick = "Remote",
            .source_prefix = "Remote!r@host",
            .account = "remoteacct",
            .tags = "",
            .text = "accepted",
            .origin_node = 99,
            .hlc = 13,
        });
        try expectContains(target.send_buf[0..target.send_len], ":Remote!r@host PRIVMSG Target :accepted\r\n");
    } else return error.SkipZigTest;
}

test "relay +n accepts a verified multi-hop origin membership attestation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const founder_id = try addTestLocalClient(&server, "Founder", null);
    _ = try server.world.join("#relay", worldIdFromClient(founder_id));
    const attested = LinuxServer.relayOriginAttestsExternalMembership(.verified, false);
    try std.testing.expect(attested);
    try std.testing.expectEqual(.allow, server.relayChannelSpeechGate(
        "#relay",
        "Remote",
        "Remote!r@far-origin",
        "remoteacct",
        "signed multi-hop",
        false,
        0,
        null,
        attested,
        null,
    ));
}

test "relay +n denies a verified direct-origin nonmember" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const founder_id = try addTestLocalClient(&server, "Founder", null);
    _ = try server.world.join("#relay", worldIdFromClient(founder_id));
    const attested = LinuxServer.relayOriginAttestsExternalMembership(.verified, true);
    try std.testing.expect(!attested);
    try std.testing.expectEqual(.deny, server.relayChannelSpeechGate(
        "#relay",
        "Remote",
        "Remote!r@direct-peer",
        "remoteacct",
        "signed direct nonmember",
        false,
        0,
        null,
        attested,
        null,
    ));
}

test "relay +n denies an unsigned multi-hop nonmember" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const founder_id = try addTestLocalClient(&server, "Founder", null);
    _ = try server.world.join("#relay", worldIdFromClient(founder_id));
    const attested = LinuxServer.relayOriginAttestsExternalMembership(.unsigned, false);
    try std.testing.expect(!attested);
    try std.testing.expectEqual(.deny, server.relayChannelSpeechGate(
        "#relay",
        "Remote",
        "Remote!r@far-origin",
        "remoteacct",
        "unsigned multi-hop",
        false,
        0,
        null,
        attested,
        null,
    ));
}

test "relay channel speech gate mirrors local +C +T +U and status sender policy" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const founder_id = try addTestLocalClient(&server, "Founder", null);
        const remote_id = try addTestLocalClient(&server, "Remote", null);
        _ = try server.world.join("#relay", worldIdFromClient(founder_id));
        _ = try server.world.join("#relay", worldIdFromClient(remote_id));

        // +n rejects an unrostered external sender by default. The final flag is
        // reserved for an independently authenticated membership attestation
        // (a signed webhook or verified non-direct origin); it bypasses only +n
        // and leaves every policy check below active.
        try std.testing.expectEqual(.deny, server.relayChannelSpeechGate(
            "#relay",
            "CI-Bot",
            "CI-Bot!webhook@peer.test",
            "",
            "payload",
            false,
            0,
            null,
            false,
            null,
        ));
        try std.testing.expectEqual(.allow, server.relayChannelSpeechGate(
            "#relay",
            "CI-Bot",
            "CI-Bot!webhook@peer.test",
            "",
            "payload",
            false,
            0,
            null,
            true,
            null,
        ));

        _ = try server.world.setChannelFlag("#relay", .no_ctcp, true);
        try std.testing.expectEqual(.deny, server.relayChannelSpeechGate(
            "#relay",
            "Remote",
            "Remote!r@host",
            "",
            "\x01VERSION\x01",
            false,
            0,
            null,
            false,
            null,
        ));

        _ = try server.world.setChannelFlag("#relay", .no_ctcp, false);
        _ = try server.world.setChannelFlag("#relay", .no_notice, true);
        try std.testing.expectEqual(.deny, server.relayChannelSpeechGate(
            "#relay",
            "Remote",
            "Remote!r@host",
            "",
            "notice",
            true,
            0,
            null,
            false,
            null,
        ));

        _ = try server.world.setChannelFlag("#relay", .no_notice, false);
        _ = try server.world.setChannelFlag("#relay", .moderated, true);
        _ = try server.world.setChannelExtFlag("#relay", .opmoderate, true);
        try std.testing.expectEqual(.opmoderate, server.relayChannelSpeechGate(
            "#relay",
            "Remote",
            "Remote!r@host",
            "",
            "held",
            false,
            0,
            null,
            false,
            null,
        ));

        _ = try server.world.setChannelFlag("#relay", .moderated, false);
        try std.testing.expectEqual(.deny, server.relayChannelSpeechGate(
            "#relay",
            "Remote",
            "Remote!r@host",
            "",
            "ops only",
            false,
            2,
            null,
            false,
            null,
        ));
        _ = try server.world.setMemberMode("#relay", worldIdFromClient(remote_id), .voice, true);
        try std.testing.expectEqual(.allow, server.relayChannelSpeechGate(
            "#relay",
            "Remote",
            "Remote!r@host",
            "",
            "ops only",
            false,
            2,
            null,
            false,
            null,
        ));
    } else return error.SkipZigTest;
}

test "relayed channel message is recorded into CHATHISTORY for cross-node read-back" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        var relay_peer: s2s_link.S2sLink = undefined;
        try addTestRelayHomes(&server, &relay_peer, 4242, &.{"Remote"});
        defer relay_peer.deinit();

        const member_id = try addTestLocalClient(&server, "Local", null);
        _ = try server.world.join("#hist", worldIdFromClient(member_id));
        // A new channel defaults to +nt; clear +n so the relayed EXTERNAL sender (a
        // peer member not present in this unit's local/remote roster) is not dropped
        // by the no-external speech gate. The +n gate has its own dedicated test
        // ("relayed channel message is gated by +n …"); here we isolate the
        // CHATHISTORY-on-relay path.
        _ = try server.world.setChannelFlag("#hist", .no_external, false);

        // A message authored on a peer (origin_node != ours) is relayed in. It must
        // both deliver to the local member AND land in this node's history ring so a
        // later CHATHISTORY read returns it. This is deliberately the legacy
        // unsigned path: its opaque hlc cannot define trusted wall time, so the
        // stored timestamp remains receiver realtime.
        const before_realtime: u64 = @intCast(@max(@as(i64, 0), platform.realtimeMillis()));
        server.deliverRelay(.{
            .verb = .privmsg,
            .target = "#hist",
            .source_nick = "Remote",
            .source_prefix = "Remote!r@peer",
            .account = "",
            .tags = "",
            .text = "hello from a peer",
            .origin_node = 4242,
            .hlc = 7,
        });
        const after_realtime: u64 = @intCast(@max(@as(i64, 0), platform.realtimeMillis()));
        const member = server.connFor(member_id).?;
        try expectContains(member.send_buf[0..member.send_len], ":Remote!r@peer PRIVMSG #hist :hello from a peer\r\n");

        var hbuf: [8]lotus.Message = undefined;
        const recorded = server.history.latest("#hist", hbuf.len, &hbuf) catch &.{};
        try std.testing.expectEqual(@as(usize, 1), recorded.len);
        try std.testing.expectEqualStrings("Remote!r@peer", recorded[0].sender);
        try std.testing.expectEqualStrings("hello from a peer", recorded[0].text);
        try std.testing.expectEqualStrings("PRIVMSG", recorded[0].command);
        try std.testing.expect(recorded[0].timestamp >= before_realtime);
        try std.testing.expect(recorded[0].timestamp <= after_realtime);

        // A status-prefixed (min_rank > 0) relayed message is delivered but NOT
        // recorded — mirroring the locally-originated gate (`min_rank == 0`).
        server.deliverRelay(.{
            .verb = .privmsg,
            .target = "#hist",
            .min_rank = 2,
            .source_nick = "Remote",
            .source_prefix = "Remote!r@peer",
            .account = "",
            .tags = "",
            .text = "ops only",
            .origin_node = 4242,
            .hlc = 8,
        });
        const after = server.history.latest("#hist", hbuf.len, &hbuf) catch &.{};
        try std.testing.expectEqual(@as(usize, 1), after.len); // still just the first
    } else return error.SkipZigTest;
}

test "relayed TAGMSG reaches capable members only and preserves its live msgid in CHATHISTORY" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        var relay_peer: s2s_link.S2sLink = undefined;
        try addTestRelayHomes(&server, &relay_peer, 4242, &.{"Remote"});
        defer relay_peer.deinit();

        const tagged_id = try addTestLocalClient(&server, "Tagged", null);
        const plain_id = try addTestLocalClient(&server, "Plain", null);
        const tagged = server.connFor(tagged_id).?;
        const plain = server.connFor(plain_id).?;
        tagged.session.addCap(.message_tags);
        _ = try server.world.join("#taghist-relay", worldIdFromClient(tagged_id));
        _ = try server.world.join("#taghist-relay", worldIdFromClient(plain_id));
        // Isolate delivery/history from +n membership convergence: the authored
        // remote nick is intentionally absent from this unit's mesh roster.
        _ = try server.world.setChannelFlag("#taghist-relay", .no_external, false);

        server.deliverRelay(.{
            .verb = .tagmsg,
            .target = "#taghist-relay",
            .source_nick = "Remote",
            .source_prefix = "Remote!r@peer.test",
            .account = "",
            .tags = "+draft/react=ok",
            .text = "",
            .origin_node = 4242,
            .hlc = 77,
        });

        const tagged_wire = tagged.send_buf[0..tagged.send_len];
        try expectContains(tagged_wire, "+draft/react=ok");
        try expectContains(tagged_wire, ":Remote!r@peer.test TAGMSG #taghist-relay\r\n");
        // An incapable client must not receive a semantically-empty bare TAGMSG.
        try std.testing.expect(std.mem.indexOf(u8, plain.send_buf[0..plain.send_len], "TAGMSG") == null);

        const live_msgid = extractMsgid(tagged_wire) orelse return error.TestUnexpectedResult;
        var hbuf: [4]lotus.Message = undefined;
        const recorded = server.history.latest("#taghist-relay", hbuf.len, &hbuf) catch &.{};
        try std.testing.expectEqual(@as(usize, 1), recorded.len);
        try std.testing.expectEqualStrings("TAGMSG", recorded[0].command);
        try std.testing.expectEqualStrings("", recorded[0].text);
        try std.testing.expectEqualStrings(live_msgid, recorded[0].msgid);
        try std.testing.expectEqualStrings("+draft/react=ok", recorded[0].client_tags orelse return error.TestUnexpectedResult);
    } else return error.SkipZigTest;
}

test "local stable-HLC PRIVMSG NOTICE TAGMSG and webhook keep live identity in history" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .server_name = "history-origin.test" }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const sender_id = try addTestLocalClient(&server, "Sender", "senderacct");
        const member_id = try addTestLocalClient(&server, "Member", "memberacct");
        const sender = server.connFor(sender_id).?;
        const member = server.connFor(member_id).?;
        sender.session.addCap(.message_tags);
        member.session.addCap(.message_tags);
        member.session.addCap(.server_time);
        _ = try server.world.join("#stable-history", worldIdFromClient(sender_id));
        _ = try server.world.join("#stable-history", worldIdFromClient(member_id));

        var hbuf: [8]lotus.Message = undefined;

        try server.messageOne(sender_id, sender, "PRIVMSG", "#stable-history", "stable privmsg", null);
        var recorded = server.history.latest("#stable-history", hbuf.len, &hbuf) catch &.{};
        try std.testing.expectEqual(@as(usize, 1), recorded.len);
        try std.testing.expectEqualStrings("PRIVMSG", recorded[0].command);
        try std.testing.expectEqual(mesh_clock_mod.MeshClock.physicalOf(server.mesh_clock.last_stamp), recorded[0].timestamp);
        try std.testing.expectEqualStrings(extractMsgid(member.send_buf[0..member.send_len]) orelse return error.TestUnexpectedResult, recorded[0].msgid);
        var timestamp_buf: [24]u8 = undefined;
        try std.testing.expectEqualStrings(
            extractTimeTag(member.send_buf[0..member.send_len]) orelse return error.TestUnexpectedResult,
            try chathistory_cmd.formatTimestamp(recorded[0].timestamp, &timestamp_buf),
        );

        member.send_len = 0;
        member.send_offset = 0;
        try server.messageOne(sender_id, sender, "NOTICE", "#stable-history", "stable notice", null);
        recorded = server.history.latest("#stable-history", hbuf.len, &hbuf) catch &.{};
        try std.testing.expectEqual(@as(usize, 2), recorded.len);
        try std.testing.expectEqualStrings("NOTICE", recorded[0].command);
        try std.testing.expectEqual(mesh_clock_mod.MeshClock.physicalOf(server.mesh_clock.last_stamp), recorded[0].timestamp);
        try std.testing.expectEqualStrings(extractMsgid(member.send_buf[0..member.send_len]) orelse return error.TestUnexpectedResult, recorded[0].msgid);

        member.send_len = 0;
        member.send_offset = 0;
        // Typing notifications are delivered live but never occupy history.
        var tagmsg_line = try irc_line.parseLine("@+typing=active TAGMSG #stable-history");
        try server.handleTagmsg(sender_id, sender, &tagmsg_line);
        try std.testing.expect(std.mem.indexOf(u8, member.send_buf[0..member.send_len], "TAGMSG #stable-history") != null);
        recorded = server.history.latest("#stable-history", hbuf.len, &hbuf) catch &.{};
        try std.testing.expectEqual(@as(usize, 2), recorded.len);
        try std.testing.expectEqualStrings("NOTICE", recorded[0].command);

        member.send_len = 0;
        member.send_offset = 0;
        var post: webhook_mod.PendingPost = .{};
        post.setChannel("#stable-history");
        post.setNick("History-Bot");
        const webhook_text = "stable webhook";
        @memcpy(post.body_buf[0..webhook_text.len], webhook_text);
        post.body_len = @intCast(webhook_text.len);
        server.injectWebhookPost(&post);
        recorded = server.history.latest("#stable-history", hbuf.len, &hbuf) catch &.{};
        try std.testing.expectEqual(@as(usize, 3), recorded.len);
        try std.testing.expectEqualStrings("PRIVMSG", recorded[0].command);
        try std.testing.expectEqual(mesh_clock_mod.MeshClock.physicalOf(server.mesh_clock.last_stamp), recorded[0].timestamp);
        try std.testing.expectEqualStrings(extractMsgid(member.send_buf[0..member.send_len]) orelse return error.TestUnexpectedResult, recorded[0].msgid);
        try std.testing.expectEqualStrings("History-Bot!webhook@history-origin.test", recorded[0].sender);
    } else return error.SkipZigTest;
}

test "pinned messages: PINS prop value validation" {
    // Empty (no pins) is valid; a bounded comma-list of msgids is valid.
    try std.testing.expect(LinuxServer.validPinsValue(""));
    try std.testing.expect(LinuxServer.validPinsValue("abc123"));
    try std.testing.expect(LinuxServer.validPinsValue("a1,b2,c3"));
    // Whitespace, commas-in-token, empty token, or overlong token are invalid.
    try std.testing.expect(!LinuxServer.validPinsValue("has space"));
    try std.testing.expect(!LinuxServer.validPinsValue("a,,b")); // empty token
    try std.testing.expect(!LinuxServer.validPinsValue("a," ++ &@as([65]u8, @splat('x'))));
    // Over the count cap.
    var buf: [8 * 60]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    var i: usize = 0;
    while (i < 51) : (i += 1) {
        if (i != 0) w.writeAll(",") catch unreachable;
        w.print("m{d}", .{i}) catch unreachable;
    }
    try std.testing.expect(!LinuxServer.validPinsValue(w.buffered()));
    try std.testing.expect(LinuxServer.validPinsValueWithLimits("a,b", 2, 3));
    try std.testing.expect(!LinuxServer.validPinsValueWithLimits("a,b,c", 2, 3));
    try std.testing.expect(!LinuxServer.validPinsValueWithLimits("abcd", 2, 3));
}

test "pinned messages: command mutators preserve bounded comma-list state" {
    var out: [ircx_prop_store.default_max_value]u8 = undefined;

    const add_first = LinuxServer.pinsAddValue("", "m1", &out, 2, 8).?;
    try std.testing.expect(add_first.changed);
    try std.testing.expectEqualStrings("m1", add_first.value);

    const add_second = LinuxServer.pinsAddValue(add_first.value, "m2", &out, 2, 8).?;
    try std.testing.expect(add_second.changed);
    try std.testing.expectEqualStrings("m1,m2", add_second.value);

    const add_dup = LinuxServer.pinsAddValue(add_second.value, "m2", &out, 2, 8).?;
    try std.testing.expect(!add_dup.changed);
    try std.testing.expectEqualStrings("m1,m2", add_dup.value);

    try std.testing.expect(LinuxServer.pinsAddValue(add_second.value, "m3", &out, 2, 8) == null);
    try std.testing.expect(LinuxServer.pinsAddValue(add_second.value, "bad token", &out, 2, 16) == null);

    const del_first = LinuxServer.pinsDeleteValue(add_second.value, "m1", &out, 8).?;
    try std.testing.expect(del_first.changed);
    try std.testing.expectEqualStrings("m2", del_first.value);

    const del_missing = LinuxServer.pinsDeleteValue(del_first.value, "missing", &out, 8).?;
    try std.testing.expect(!del_missing.changed);
    try std.testing.expectEqualStrings("m2", del_missing.value);
}

test "pinned messages: channelBuiltinSet gates PINS but leaves storage to the generic prop" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{
            .host = "127.0.0.1",
            .port = 0,
            .media_pins_max_per_channel = 2,
            .media_pins_max_msgid_bytes = 4,
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const chan = ircx_prop_store.Entity{ .kind = .channel, .id = "#pins" };
        // Valid → not_handled (falls through to the persisted, mesh-propagated store).
        try std.testing.expectEqual(server.channelBuiltinSet(chan, "PINS", "msg1,msg2", false), .not_handled);
        // Malformed → bad_value.
        try std.testing.expectEqual(server.channelBuiltinSet(chan, "PINS", "bad token", false), .bad_value);
        try std.testing.expectEqual(server.channelBuiltinSet(chan, "PINS", "msg1,msg2,msg3", false), .bad_value);
        try std.testing.expectEqual(server.channelBuiltinSet(chan, "PINS", "too-long", false), .bad_value);
        // Round-trips through the generic store.
        _ = try server.props.setProp(chan, "PINS", "msg1,msg2", .{ .id = "op", .access = .owner });
        const ev = try server.props.getProp(chan, "PINS");
        try std.testing.expectEqualStrings("msg1,msg2", ev.value);
    } else return error.SkipZigTest;
}

test "threaded server: PINS command uses channel prop storage and op gate" {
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
    try writeAllFd(fd_b, "IRCX\r\n");
    try recvUntil(&b, " 800 B 1 0 ", 200);

    try writeAllFd(fd_a, "JOIN #pins\r\n");
    try recvUntil(&a, " 366 A #pins ", 200);
    try writeAllFd(fd_b, "JOIN #pins\r\n");
    try recvUntil(&b, " 366 B #pins ", 200);

    b.reset();
    try writeAllFd(fd_b, "PINS #pins\r\n");
    try recvUntil(&b, " PINS #pins :\r\n", 200);

    b.reset();
    try writeAllFd(fd_b, "PINS #pins ADD m1\r\n");
    try recvUntil(&b, " 482 B #pins ", 200);

    a.reset();
    b.reset();
    try writeAllFd(fd_a, "PINS #pins ADD m1\r\n");
    try recvUntil(&a, " PINS #pins :m1\r\n", 200);
    try recvUntil(&b, " PROP #pins PINS :m1\r\n", 200);

    a.reset();
    try writeAllFd(fd_a, "PINS #pins ADD m2\r\n");
    try recvUntil(&a, " PINS #pins :m1,m2\r\n", 200);

    a.reset();
    try writeAllFd(fd_a, "PINS #pins DEL m1\r\n");
    try recvUntil(&a, " PINS #pins :m2\r\n", 200);

    a.reset();
    try writeAllFd(fd_a, "PINS #pins CLEAR\r\n");
    try recvUntil(&a, " PINS #pins :\r\n", 200);
}

test "ephemeral room: EPHEMERAL prop bounds are validated on SET" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const chan = ircx_prop_store.Entity{ .kind = .channel, .id = "#eph" };
        // Out-of-range and non-numeric values are rejected; 0 (disable) and an
        // in-range TTL fall through to the generic store (`.not_handled`).
        try std.testing.expectEqual(server.channelBuiltinSet(chan, "EPHEMERAL", "5", false), .bad_value);
        try std.testing.expectEqual(server.channelBuiltinSet(chan, "EPHEMERAL", "nope", false), .bad_value);
        try std.testing.expectEqual(server.channelBuiltinSet(chan, "EPHEMERAL", "9999999999", false), .bad_value);
        try std.testing.expectEqual(server.channelBuiltinSet(chan, "EPHEMERAL", "3600", false), .not_handled);
        try std.testing.expectEqual(server.channelBuiltinSet(chan, "EPHEMERAL", "0", false), .not_handled);
    } else return error.SkipZigTest;
}

test "ephemeral room: TTL reader parses the prop; DMs never expire" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        // No prop → not ephemeral.
        try std.testing.expectEqual(@as(u64, 0), server.channelEphemeralTtlMs("#plain"));

        const chan = ircx_prop_store.Entity{ .kind = .channel, .id = "#eph" };
        _ = try server.props.setProp(chan, "EPHEMERAL", "3600", .{ .id = "op", .access = .owner });
        try std.testing.expectEqual(@as(u64, 3_600_000), server.channelEphemeralTtlMs("#eph"));

        // A DM target (non-#/&) is never treated as ephemeral even if a prop leaks.
        try std.testing.expectEqual(@as(u64, 0), server.channelEphemeralTtlMs("someuser"));
    } else return error.SkipZigTest;
}

test "AI policy: channel PROP flags validate, persist, and resolve precedence" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const chan = ircx_prop_store.Entity{ .kind = .channel, .id = "#ai" };
        for ([_][]const u8{ "no-ai", "local-only", "server-ai-ok" }) |key| {
            try std.testing.expectEqual(server.channelBuiltinSet(chan, key, "0", false), .not_handled);
            try std.testing.expectEqual(server.channelBuiltinSet(chan, key, "1", false), .not_handled);
            try std.testing.expectEqual(server.channelBuiltinSet(chan, key, "", true), .not_handled);
            try std.testing.expectEqual(server.channelBuiltinSet(chan, key, "true", false), .bad_value);
            try std.testing.expectEqual(server.channelBuiltinSet(chan, key, "2", false), .bad_value);
        }

        try std.testing.expectEqual(LinuxServer.AiPolicy.unspecified, server.channelAiPolicy("#ai"));
        try std.testing.expect(server.checkChannelAiPolicy("#ai", .local_inference).allowed);
        {
            const decision = server.checkChannelAiPolicy("#ai", .server_plaintext);
            try std.testing.expect(!decision.allowed);
            try std.testing.expectEqual(LinuxServer.AiPolicyDeny.server_ai_not_enabled, decision.deny.?);
        }
        _ = try server.props.setProp(chan, "server-ai-ok", "1", .{ .id = "op", .access = .owner });
        try std.testing.expectEqual(LinuxServer.AiPolicy.server_ai_ok, server.channelAiPolicy("#ai"));
        try std.testing.expect(server.checkChannelAiPolicy("#ai", .server_plaintext).allowed);
        _ = try server.props.setProp(chan, "local-only", "1", .{ .id = "op", .access = .owner });
        try std.testing.expectEqual(LinuxServer.AiPolicy.local_only, server.channelAiPolicy("#ai"));
        try std.testing.expect(server.checkChannelAiPolicy("#ai", .local_inference).allowed);
        {
            const decision = server.checkChannelAiPolicy("#ai", .server_plaintext);
            try std.testing.expect(!decision.allowed);
            try std.testing.expectEqual(LinuxServer.AiPolicyDeny.local_only, decision.deny.?);
        }
        _ = try server.props.setProp(chan, "no-ai", "1", .{ .id = "op", .access = .owner });
        try std.testing.expectEqual(LinuxServer.AiPolicy.no_ai, server.channelAiPolicy("#ai"));
        {
            const decision = server.checkChannelAiPolicy("#ai", .local_inference);
            try std.testing.expect(!decision.allowed);
            try std.testing.expectEqual(LinuxServer.AiPolicyDeny.no_ai, decision.deny.?);
        }
        {
            const decision = server.checkChannelAiPolicy("#ai", .server_plaintext);
            try std.testing.expect(!decision.allowed);
            try std.testing.expectEqual(LinuxServer.AiPolicyDeny.no_ai, decision.deny.?);
        }

        _ = try server.props.setProp(chan, "no-ai", "0", .{ .id = "op", .access = .owner });
        try std.testing.expectEqual(LinuxServer.AiPolicy.local_only, server.channelAiPolicy("#ai"));
        try std.testing.expectEqual(LinuxServer.AiPolicy.unspecified, server.channelAiPolicy("Nick"));
    } else return error.SkipZigTest;
}

test "history policy: channel PROP validates and tightens CHATHISTORY access" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const chan = ircx_prop_store.Entity{ .kind = .channel, .id = "#histpolicy" };
        try std.testing.expectEqual(server.channelBuiltinSet(chan, "history-policy", "public", false), .not_handled);
        try std.testing.expectEqual(server.channelBuiltinSet(chan, "history-policy", "members", false), .not_handled);
        try std.testing.expectEqual(server.channelBuiltinSet(chan, "history-policy", "opers", false), .not_handled);
        try std.testing.expectEqual(server.channelBuiltinSet(chan, "history-policy", "", true), .not_handled);
        try std.testing.expectEqual(server.channelBuiltinSet(chan, "history-policy", "friends", false), .bad_value);

        try std.testing.expectEqual(LinuxServer.HistoryPolicy.public, server.channelHistoryPolicy("#histpolicy"));
        _ = try server.props.setProp(chan, "history-policy", "members", .{ .id = "op", .access = .owner });
        try std.testing.expectEqual(LinuxServer.HistoryPolicy.members, server.channelHistoryPolicy("#histpolicy"));
        try std.testing.expect(!server.historyPolicyAllows("#histpolicy", false, false));
        try std.testing.expect(server.historyPolicyAllows("#histpolicy", true, false));
        try std.testing.expect(server.historyPolicyAllows("#histpolicy", false, true));

        _ = try server.props.setProp(chan, "history-policy", "opers", .{ .id = "op", .access = .owner });
        try std.testing.expectEqual(LinuxServer.HistoryPolicy.opers, server.channelHistoryPolicy("#histpolicy"));
        try std.testing.expect(!server.historyPolicyAllows("#histpolicy", true, false));
        try std.testing.expect(server.historyPolicyAllows("#histpolicy", false, true));
    } else return error.SkipZigTest;
}

test "module-dispatched multi-target PRIVMSG scopes FAIL to rejected target and NOTICE stays silent" {
    if (comptime builtin.os.tag == .linux) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        try server.ensureModuleRuntime();

        const sender_id = try addTestLocalClient(&server, "Alice", null);
        const recipient_id = try addTestLocalClient(&server, "Bob", null);
        const sender = server.connFor(sender_id).?;
        const recipient = server.connFor(recipient_id).?;
        sender.session.registration.registered = true;
        recipient.session.registration.registered = true;
        _ = try server.world.join("#secure", worldIdFromClient(sender_id));
        _ = try server.props.setProp(
            .{ .kind = .channel, .id = "#secure" },
            e2ee_policy.policy_prop,
            "required",
            .{ .id = "op", .access = .owner },
        );

        // The first target succeeds before the second target is rejected. A
        // legacy client gets a human-readable fallback that still names only
        // the failed target; it must not imply that Bob's delivery failed too.
        var legacy = try irc_line.parseLine("PRIVMSG Bob,#secure :partial legacy");
        try server.dispatchRegistered(sender_id, sender, &legacy, legacy.raw);
        try expectContains(recipient.send_buf[0..recipient.send_len], "PRIVMSG Bob :partial legacy\r\n");
        try expectContains(sender.send_buf[0..sender.send_len], "NOTICE Alice :FAIL PRIVMSG E2EE_REQUIRED #secure: Channel requires encrypted messages\r\n");

        sender.send_len = 0;
        sender.send_offset = 0;
        recipient.send_len = 0;
        recipient.send_offset = 0;
        sender.session.addCap(.standard_replies);

        // With standard-replies negotiated, the target is structured context
        // between the code and description, while the successful target still
        // receives its message.
        var standard = try irc_line.parseLine("PRIVMSG Bob,#secure :partial standard");
        try server.dispatchRegistered(sender_id, sender, &standard, standard.raw);
        try expectContains(recipient.send_buf[0..recipient.send_len], "PRIVMSG Bob :partial standard\r\n");
        try std.testing.expectEqualStrings(
            "FAIL PRIVMSG E2EE_REQUIRED #secure :Channel requires encrypted messages\r\n",
            sender.send_buf[0..sender.send_len],
        );

        sender.send_len = 0;
        sender.send_offset = 0;
        recipient.send_len = 0;
        recipient.send_offset = 0;

        // The same partial target set sent as NOTICE delivers the valid target
        // but never generates FAIL or fallback output to the sender.
        var notice = try irc_line.parseLine("NOTICE Bob,#secure :partial notice");
        try server.dispatchRegistered(sender_id, sender, &notice, notice.raw);
        try expectContains(recipient.send_buf[0..recipient.send_len], "NOTICE Bob :partial notice\r\n");
        try std.testing.expectEqual(@as(usize, 0), sender.send_len);
    } else return error.SkipZigTest;
}

test "E2EE policy: channel PROP validates and required rooms reject plaintext" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const chan = ircx_prop_store.Entity{ .kind = .channel, .id = "#secure" };
        try std.testing.expectEqual(server.channelBuiltinSet(chan, e2ee_policy.policy_prop, "off", false), .not_handled);
        try std.testing.expectEqual(server.channelBuiltinSet(chan, e2ee_policy.policy_prop, "optional", false), .not_handled);
        try std.testing.expectEqual(server.channelBuiltinSet(chan, e2ee_policy.policy_prop, "required", false), .not_handled);
        try std.testing.expectEqual(server.channelBuiltinSet(chan, e2ee_policy.policy_prop, "", true), .not_handled);
        try std.testing.expectEqual(server.channelBuiltinSet(chan, e2ee_policy.policy_prop, "mandatory", false), .bad_value);

        try std.testing.expectEqual(LinuxServer.ChannelEncryptionPolicy.off, server.channelEncryptionPolicy("#secure"));
        _ = try server.props.setProp(chan, e2ee_policy.policy_prop, "required", .{ .id = "op", .access = .owner });
        try std.testing.expectEqual(LinuxServer.ChannelEncryptionPolicy.required, server.channelEncryptionPolicy("#secure"));
        try std.testing.expect(!server.messageSatisfiesEncryptionPolicy("#secure", null, "plain", false));
        try std.testing.expect(!server.messageSatisfiesEncryptionPolicy("#secure", "+onyx/e2ee=1", "tagged plaintext", false));
        try std.testing.expect(!server.messageSatisfiesEncryptionPolicy("#secure", "+onyx/e2ee=mls", "tagged plaintext", false));
        try std.testing.expect(server.messageSatisfiesEncryptionPolicy("#secure", "+typing=active", "", true));
        try std.testing.expect(server.messageSatisfiesEncryptionPolicy("#secure", null, "", true));

        const id = try addTestLocalClient(&server, "alice", null);
        const conn = server.connFor(id).?;
        conn.session.addCap(.standard_replies);
        _ = try server.world.join("#secure", worldIdFromClient(id));

        conn.send_len = 0;
        try server.messageOne(id, conn, "PRIVMSG", "#secure", "plain", null);
        try expectContains(conn.send_buf[0..conn.send_len], "FAIL PRIVMSG E2EE_REQUIRED #secure :Channel requires encrypted messages\r\n");
    } else return error.SkipZigTest;
}

fn testMinRoomEnvelope(out: []u8) []const u8 {
    var body: [e2ee_policy.min_room_envelope_decoded_len]u8 = @splat(0);
    body[0] = e2ee_policy.room_envelope_version;
    const encoder = std.base64.url_safe_no_pad.Encoder;
    const need = e2ee_policy.room_envelope_prefix.len + encoder.calcSize(body.len);
    std.debug.assert(out.len >= need);
    @memcpy(out[0..e2ee_policy.room_envelope_prefix.len], e2ee_policy.room_envelope_prefix);
    _ = encoder.encode(out[e2ee_policy.room_envelope_prefix.len..need], &body);
    return out[0..need];
}

fn testMaxRoomEnvelope(out: []u8) []const u8 {
    var body: [e2ee_policy.max_room_envelope_decoded_len]u8 = @splat(0);
    body[0] = e2ee_policy.room_envelope_version;
    const encoder = std.base64.url_safe_no_pad.Encoder;
    const need = e2ee_policy.room_envelope_prefix.len + encoder.calcSize(body.len);
    std.debug.assert(need == e2ee_policy.max_room_envelope_wire_len);
    std.debug.assert(out.len >= need);
    @memcpy(out[0..e2ee_policy.room_envelope_prefix.len], e2ee_policy.room_envelope_prefix);
    _ = encoder.encode(out[e2ee_policy.room_envelope_prefix.len..need], &body);
    return out[0..need];
}

test "required E2EE room alone exempts its tagged envelope from the ordinary IRC line limit" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const alice_id = try addTestLocalClient(&server, "alice", null);
    const bob_id = try addTestLocalClient(&server, "bob", null);
    const alice = server.connFor(alice_id).?;
    const bob = server.connFor(bob_id).?;
    alice.session.addCap(.onyx_e2ee);
    bob.session.addCap(.onyx_e2ee);
    var envelope_buf: [e2ee_policy.max_room_envelope_wire_len]u8 = undefined;
    const envelope = testMaxRoomEnvelope(&envelope_buf);
    const tags = "+onyx/e2ee=mls";

    // A syntactically valid encrypted envelope does not extend a nick's line.
    // The onyx/e2ee client tag is outside that 512-byte message.
    const e2ee_tag = "@+onyx/e2ee=mls ";
    resetTestSendQ(bob);
    try server.messageOne(alice_id, alice, "PRIVMSG", "bob", envelope, tags);
    try std.testing.expectEqual(@as(usize, 512 + e2ee_tag.len), bob.send_len);
    try std.testing.expect(std.mem.startsWith(u8, bob.send_buf[0..bob.send_len], e2ee_tag));
    try std.testing.expect(std.mem.startsWith(u8, bob.send_buf[e2ee_tag.len..bob.send_len], ":alice!"));
    try std.testing.expect(std.mem.endsWith(u8, bob.send_buf[0..bob.send_len], "\r\n"));

    _ = try server.world.join("#optional", worldIdFromClient(alice_id));
    _ = try server.world.join("#optional", worldIdFromClient(bob_id));
    const optional = ircx_prop_store.Entity{ .kind = .channel, .id = "#optional" };
    _ = try server.props.setProp(optional, e2ee_policy.policy_prop, "optional", .{ .id = "op", .access = .owner });
    resetTestSendQ(bob);
    try server.messageOne(alice_id, alice, "PRIVMSG", "#optional", envelope, tags);
    try std.testing.expectEqual(@as(usize, 512 + e2ee_tag.len), bob.send_len);
    var prefix_buf: ClientPrefixBuffer = undefined;
    const prefix = clientPrefix(alice, &prefix_buf);
    const ordinary_text_len = 512 - (1 + prefix.len + 1 + "PRIVMSG".len + 1 + "#optional".len + 2 + 2);
    var history_buf: [1]lotus.Message = undefined;
    const recorded = try server.history.latest("#optional", history_buf.len, &history_buf);
    try std.testing.expectEqual(@as(usize, 1), recorded.len);
    try std.testing.expectEqualStrings(envelope[0..ordinary_text_len], recorded[0].text);

    _ = try server.world.join("#required", worldIdFromClient(alice_id));
    _ = try server.world.join("#required", worldIdFromClient(bob_id));
    const required = ircx_prop_store.Entity{ .kind = .channel, .id = "#required" };
    _ = try server.props.setProp(required, e2ee_policy.policy_prop, "required", .{ .id = "op", .access = .owner });
    resetTestSendQ(bob);
    try server.messageOne(alice_id, alice, "PRIVMSG", "#required", envelope, tags);
    try std.testing.expect(bob.send_len > 512);
    try expectContains(bob.send_buf[0..bob.send_len], envelope);
}

test "E2EEPOLICYBODY required rooms reject tagged plaintext locally and on mesh" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    var relay_peer: s2s_link.S2sLink = undefined;
    try addTestRelayHomes(&server, &relay_peer, 4242, &.{"Remote"});
    defer relay_peer.deinit();

    const chan = ircx_prop_store.Entity{ .kind = .channel, .id = "#e2eebody" };
    _ = try server.props.setProp(chan, e2ee_policy.policy_prop, "required", .{ .id = "op", .access = .owner });

    const alice_id = try addTestLocalClient(&server, "alice", null);
    const bob_id = try addTestLocalClient(&server, "bob", null);
    const alice = server.connFor(alice_id).?;
    const bob = server.connFor(bob_id).?;
    alice.session.addCap(.onyx_e2ee);
    bob.session.addCap(.onyx_e2ee);
    _ = try server.world.join("#e2eebody", worldIdFromClient(alice_id));
    _ = try server.world.join("#e2eebody", worldIdFromClient(bob_id));
    _ = try server.world.setChannelFlag("#e2eebody", .no_external, false);

    var envelope_buf: [96]u8 = undefined;
    const envelope = testMinRoomEnvelope(&envelope_buf);
    var max_envelope_buf: [e2ee_policy.max_room_envelope_wire_len]u8 = undefined;
    const max_envelope = testMaxRoomEnvelope(&max_envelope_buf);
    try std.testing.expect(e2ee_policy.isCanonicalRoomEnvelope(max_envelope));
    try std.testing.expect(server.messageSatisfiesEncryptionPolicy("#e2eebody", "+onyx/e2ee=mls", envelope, false));
    try std.testing.expect(!server.messageSatisfiesEncryptionPolicy("#e2eebody", "+onyx/e2ee=1", envelope, false));
    try std.testing.expect(!server.messageSatisfiesEncryptionPolicy("#e2eebody", "+onyx/e2ee=mls", "plain", false));
    try std.testing.expect(!server.messageSatisfiesEncryptionPolicy("#e2eebody", "+onyx/e2ee=sframe", envelope, false));
    try std.testing.expect(!server.messageSatisfiesEncryptionPolicy("#e2eebody", null, envelope, false));
    try std.testing.expect(server.messageSatisfiesEncryptionPolicy("#e2eebody", "+typing=active", "", true));

    const history_before = server.history.totalStoredCount();
    resetTestSendQ(alice);
    resetTestSendQ(bob);
    try server.messageOne(alice_id, alice, "PRIVMSG", "#e2eebody", "tagged plaintext", "+onyx/e2ee=mls");
    try expectContains(alice.send_buf[0..alice.send_len], "FAIL PRIVMSG E2EE_REQUIRED");
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "tagged plaintext") == null);
    try std.testing.expectEqual(history_before, server.history.totalStoredCount());

    resetTestSendQ(alice);
    resetTestSendQ(bob);
    try server.messageOne(alice_id, alice, "NOTICE", "#e2eebody", "notice plaintext", "+onyx/e2ee=mls");
    try std.testing.expectEqual(@as(usize, 0), alice.send_len);
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "FAIL") == null);
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "notice plaintext") == null);
    try std.testing.expectEqual(history_before, server.history.totalStoredCount());

    resetTestSendQ(alice);
    resetTestSendQ(bob);
    try server.messageOne(alice_id, alice, "PRIVMSG", "#e2eebody", envelope, "+onyx/e2ee=1");
    try expectContains(alice.send_buf[0..alice.send_len], "FAIL PRIVMSG E2EE_REQUIRED");
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], envelope) == null);
    try std.testing.expectEqual(history_before, server.history.totalStoredCount());

    resetTestSendQ(alice);
    resetTestSendQ(bob);
    try server.messageOne(alice_id, alice, "PRIVMSG", "#e2eebody", envelope, null);
    try expectContains(alice.send_buf[0..alice.send_len], "FAIL PRIVMSG E2EE_REQUIRED");
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], envelope) == null);
    try std.testing.expectEqual(history_before, server.history.totalStoredCount());

    const oversize = try std.testing.allocator.alloc(u8, e2ee_policy.max_room_envelope_wire_len + 1);
    defer std.testing.allocator.free(oversize);
    @memcpy(oversize[0..e2ee_policy.room_envelope_prefix.len], e2ee_policy.room_envelope_prefix);
    @memset(oversize[e2ee_policy.room_envelope_prefix.len..], 'A');
    resetTestSendQ(alice);
    resetTestSendQ(bob);
    try server.messageOne(alice_id, alice, "PRIVMSG", "#e2eebody", oversize, "+onyx/e2ee=mls");
    try expectContains(alice.send_buf[0..alice.send_len], "FAIL PRIVMSG E2EE_REQUIRED");
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "ONYXROOM1") == null);
    try std.testing.expectEqual(history_before, server.history.totalStoredCount());

    const format_oversize = try std.testing.allocator.alloc(u8, 40_001);
    defer std.testing.allocator.free(format_oversize);
    @memcpy(format_oversize[0..e2ee_policy.room_envelope_prefix.len], e2ee_policy.room_envelope_prefix);
    @memset(format_oversize[e2ee_policy.room_envelope_prefix.len..], 'A');
    resetTestSendQ(alice);
    resetTestSendQ(bob);
    try server.messageOne(alice_id, alice, "PRIVMSG", "#e2eebody", format_oversize, "+onyx/e2ee=mls");
    try expectContains(alice.send_buf[0..alice.send_len], "FAIL PRIVMSG E2EE_REQUIRED");
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "ONYXROOM1") == null);
    try std.testing.expectEqual(history_before, server.history.totalStoredCount());

    resetTestSendQ(alice);
    resetTestSendQ(bob);
    try server.messageOne(alice_id, alice, "NOTICE", "#e2eebody", format_oversize, "+onyx/e2ee=mls");
    try std.testing.expectEqual(@as(usize, 0), alice.send_len);
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "ONYXROOM1") == null);
    try std.testing.expectEqual(history_before, server.history.totalStoredCount());

    resetTestSendQ(alice);
    resetTestSendQ(bob);
    try server.messageOne(alice_id, alice, "PRIVMSG", "#e2eebody", max_envelope, "+onyx/e2ee=mls");
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "FAIL") == null);
    try expectContains(bob.send_buf[0..bob.send_len], max_envelope);
    var hbuf: [8]lotus.Message = undefined;
    const recorded = server.history.latest("#e2eebody", hbuf.len, &hbuf) catch &.{};
    try std.testing.expectEqual(@as(usize, 1), recorded.len);
    try std.testing.expectEqualStrings(max_envelope, recorded[0].text);
    alice.session.addCap(.batch);
    var replay_buf: [default_reply_bytes * 4]u8 = undefined;
    const replay = try server.renderHistoryReplay(alice, &replay_buf, "e2ee-max", "#e2eebody", recorded, null);
    try expectContains(replay, max_envelope);
    try expectContains(replay, "@batch=e2ee-max;time=");
    try expectContains(replay, ";+onyx/e2ee=mls :");

    // Aggregate replay must not retain the old 32 KiB all-or-nothing ceiling:
    // every selected row is individually legal, and CHATHISTORY, rewind, and
    // SEARCH all share this owned renderer.
    for (0..8) |index| {
        var replay_id_buf: [32]u8 = undefined;
        const replay_id = try std.fmt.bufPrint(&replay_id_buf, "max-{d}", .{index});
        _ = try server.history.append("#e2ee-replay-max", .{
            .msgid = replay_id,
            .sender = "alice!u@host",
            .text = max_envelope,
            .timestamp = 100 + index,
            .client_tags = "+onyx/e2ee=mls",
        });
    }
    var max_replay_rows: [8]lotus.Message = undefined;
    const max_rows = try server.history.latest("#e2ee-replay-max", max_replay_rows.len, &max_replay_rows);
    const large_replay = try server.renderHistoryReplayOwned(alice, "e2ee-many", "#e2ee-replay-max", max_rows, null);
    defer server.allocator.free(large_replay);
    try std.testing.expect(large_replay.len > default_reply_bytes * 4);
    try expectContains(large_replay, max_envelope);
    try std.testing.expectEqual(@as(usize, 8), std.mem.count(u8, large_replay, "@batch=e2ee-many;time="));
    try std.testing.expectEqual(@as(usize, 8), std.mem.count(u8, large_replay, ";+onyx/e2ee=mls :"));
    const replay_lines = std.mem.count(u8, large_replay, "\n");
    try std.testing.expectEqual(
        large_replay.len + replay_lines * 256,
        LinuxServer.linewiseReplayRawBound(large_replay, false, true).?,
    );
    try std.testing.expectEqual(
        large_replay.len - replay_lines * 2 + replay_lines * 10 + replay_lines * 256,
        LinuxServer.linewiseReplayRawBound(large_replay, true, true).?,
    );
    resetTestSendQ(alice);
    try LinuxServer.appendHistoryReplay(alice, large_replay);
    try std.testing.expectEqual(large_replay.len, alice.send_len + alice.send_overflow.items.len);
    try std.testing.expectEqualSlices(u8, large_replay[0..alice.send_len], alice.send_buf[0..alice.send_len]);
    try std.testing.expectEqualSlices(u8, large_replay[alice.send_len..], alice.send_overflow.items);

    resetTestSendQ(alice);
    const original_sendq_cap = alice.sendq_cap;
    alice.sendq_cap = large_replay.len - 1;
    try std.testing.expectError(error.OutputTooSmall, LinuxServer.appendHistoryReplay(alice, large_replay));
    try std.testing.expectEqual(@as(usize, 0), alice.send_len);
    try std.testing.expectEqual(@as(usize, 0), alice.send_overflow.items.len);
    alice.sendq_cap = original_sendq_cap;

    const label_storage = try std.testing.allocator.alloc(u8, large_replay.len);
    defer std.testing.allocator.free(label_storage);
    var label_capture = ReplyCapture{ .buf = label_storage };
    label_capture.append(large_replay);
    try emitLabeledIssuer(alice, "e2ee-label", &label_capture, std.testing.allocator);
    const labeled_wire = try copyTestSendQ(std.testing.allocator, alice);
    defer std.testing.allocator.free(labeled_wire);
    try expectContains(labeled_wire, "@label=e2ee-label BATCH +e2ee-many chathistory #e2ee-replay-max\r\n");
    try expectContains(labeled_wire, "BATCH -e2ee-many\r\n");
    try std.testing.expect(std.mem.indexOf(u8, labeled_wire, "labeled-response") == null);
    try std.testing.expect(std.mem.indexOf(u8, labeled_wire, "suzu-label") == null);
    try expectContains(labeled_wire, max_envelope);

    const mesh_before = (try server.history.latest("#e2eebody", hbuf.len, &hbuf)).len;
    resetTestSendQ(alice);
    resetTestSendQ(bob);
    server.deliverRelay(.{
        .verb = .privmsg,
        .target = "#e2eebody",
        .source_nick = "Remote",
        .source_prefix = "Remote!r@peer",
        .account = "",
        .tags = "+onyx/e2ee=mls",
        .text = "mesh tagged plaintext",
        .origin_node = 4242,
        .hlc = 11,
    });
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "mesh tagged plaintext") == null);
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "mesh tagged plaintext") == null);
    try std.testing.expectEqual(mesh_before, (try server.history.latest("#e2eebody", hbuf.len, &hbuf)).len);

    resetTestSendQ(alice);
    resetTestSendQ(bob);
    server.deliverRelay(.{
        .verb = .notice,
        .target = "#e2eebody",
        .source_nick = "Remote",
        .source_prefix = "Remote!r@peer",
        .account = "",
        .tags = "+onyx/e2ee=1",
        .text = envelope,
        .origin_node = 4242,
        .hlc = 12,
    });
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], envelope) == null);
    try std.testing.expectEqual(mesh_before, (try server.history.latest("#e2eebody", hbuf.len, &hbuf)).len);

    resetTestSendQ(alice);
    resetTestSendQ(bob);
    server.deliverRelay(.{
        .verb = .privmsg,
        .target = "#e2eebody",
        .source_nick = "Remote",
        .source_prefix = "Remote!r@peer",
        .account = "",
        .tags = "+onyx/e2ee=mls",
        .text = oversize,
        .origin_node = 4242,
        .hlc = 13,
    });
    try std.testing.expectEqual(@as(usize, 0), alice.send_len);
    try std.testing.expectEqual(@as(usize, 0), bob.send_len);
    try std.testing.expectEqual(mesh_before, (try server.history.latest("#e2eebody", hbuf.len, &hbuf)).len);

    server.deliverRelay(.{
        .verb = .privmsg,
        .target = "#e2eebody",
        .source_nick = "Remote",
        .source_prefix = "Remote!r@peer",
        .account = "",
        .tags = "+onyx/e2ee=mls",
        .text = format_oversize,
        .origin_node = 4242,
        .hlc = 14,
    });
    try std.testing.expectEqual(@as(usize, 0), alice.send_len);
    try std.testing.expectEqual(@as(usize, 0), bob.send_len);
    try std.testing.expectEqual(mesh_before, (try server.history.latest("#e2eebody", hbuf.len, &hbuf)).len);

    resetTestSendQ(alice);
    resetTestSendQ(bob);
    server.deliverRelay(.{
        .verb = .privmsg,
        .target = "#e2eebody",
        .source_nick = "Remote",
        .source_prefix = "Remote!r@peer",
        .account = "",
        .tags = "+onyx/e2ee=mls",
        .text = max_envelope,
        .origin_node = 4242,
        .hlc = 15,
    });
    try expectContains(alice.send_buf[0..alice.send_len], max_envelope);
    try expectContains(bob.send_buf[0..bob.send_len], max_envelope);
    const after_mesh = server.history.latest("#e2eebody", hbuf.len, &hbuf) catch &.{};
    try std.testing.expectEqual(mesh_before + 1, after_mesh.len);
    try std.testing.expectEqualStrings(max_envelope, after_mesh[0].text);

    _ = try server.world.setChannelExtFlag("#e2eebody", .noformat, true);
    resetTestSendQ(alice);
    resetTestSendQ(bob);
    try server.messageOne(alice_id, alice, "PRIVMSG", "#e2eebody", max_envelope, "+onyx/e2ee=mls");
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "FAIL") == null);
    try expectContains(bob.send_buf[0..bob.send_len], max_envelope);
    const after_noformat = server.history.latest("#e2eebody", hbuf.len, &hbuf) catch &.{};
    try std.testing.expectEqual(mesh_before + 2, after_noformat.len);
    try std.testing.expectEqualStrings(max_envelope, after_noformat[0].text);

    resetTestSendQ(alice);
    resetTestSendQ(bob);
    try server.messageOne(alice_id, alice, "PRIVMSG", "#e2eebody", "!weather nowhere", "+onyx/e2ee=mls");
    try expectContains(alice.send_buf[0..alice.send_len], "FAIL PRIVMSG E2EE_REQUIRED");
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "!weather") == null);
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "NOTICE") == null);
}

test "E2EEPOLICYBODY optional rooms still accept untagged plaintext" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const chan = ircx_prop_store.Entity{ .kind = .channel, .id = "#e2eeopt" };
    _ = try server.props.setProp(chan, e2ee_policy.policy_prop, "optional", .{ .id = "op", .access = .owner });
    const alice_id = try addTestLocalClient(&server, "alice", null);
    const bob_id = try addTestLocalClient(&server, "bob", null);
    const alice = server.connFor(alice_id).?;
    const bob = server.connFor(bob_id).?;
    _ = try server.world.join("#e2eeopt", worldIdFromClient(alice_id));
    _ = try server.world.join("#e2eeopt", worldIdFromClient(bob_id));

    try std.testing.expect(server.messageSatisfiesEncryptionPolicy("#e2eeopt", null, "plain", false));
    try std.testing.expect(server.messageSatisfiesEncryptionPolicy("#e2eeopt", "+onyx/e2ee=1", "plain", false));
    resetTestSendQ(alice);
    resetTestSendQ(bob);
    try server.messageOne(alice_id, alice, "PRIVMSG", "#e2eeopt", "plain optional", null);
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "FAIL") == null);
    try expectContains(bob.send_buf[0..bob.send_len], "plain optional");
}

test "E2EEPOLICYBODY off rooms still accept untagged plaintext" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const chan = ircx_prop_store.Entity{ .kind = .channel, .id = "#e2eeoff" };
    _ = try server.props.setProp(chan, e2ee_policy.policy_prop, "off", .{ .id = "op", .access = .owner });
    const alice_id = try addTestLocalClient(&server, "alice", null);
    const bob_id = try addTestLocalClient(&server, "bob", null);
    const alice = server.connFor(alice_id).?;
    const bob = server.connFor(bob_id).?;
    _ = try server.world.join("#e2eeoff", worldIdFromClient(alice_id));
    _ = try server.world.join("#e2eeoff", worldIdFromClient(bob_id));

    try std.testing.expect(server.messageSatisfiesEncryptionPolicy("#e2eeoff", null, "plain", false));
    resetTestSendQ(alice);
    resetTestSendQ(bob);
    try server.messageOne(alice_id, alice, "PRIVMSG", "#e2eeoff", "plain off", null);
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "FAIL") == null);
    try expectContains(bob.send_buf[0..bob.send_len], "plain off");
}

test "E2EEPOLICYBODY TAGMSG stays tag-only in required rooms" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    var relay_peer: s2s_link.S2sLink = undefined;
    try addTestRelayHomes(&server, &relay_peer, 4242, &.{"Remote"});
    defer relay_peer.deinit();

    const chan = ircx_prop_store.Entity{ .kind = .channel, .id = "#e2eetag" };
    _ = try server.props.setProp(chan, e2ee_policy.policy_prop, "required", .{ .id = "op", .access = .owner });
    const alice_id = try addTestLocalClient(&server, "alice", null);
    const bob_id = try addTestLocalClient(&server, "bob", null);
    const alice = server.connFor(alice_id).?;
    const bob = server.connFor(bob_id).?;
    alice.session.addCap(.message_tags);
    alice.session.addCap(.typing);
    bob.session.addCap(.message_tags);
    bob.session.addCap(.typing);
    _ = try server.world.join("#e2eetag", worldIdFromClient(alice_id));
    _ = try server.world.join("#e2eetag", worldIdFromClient(bob_id));
    _ = try server.world.setChannelFlag("#e2eetag", .no_external, false);

    // Existing required-room policy never demanded a text envelope for TAGMSG.
    // Typing/react remain tag-only; requiring ONYXROOM1 would drop them.
    const history_before = server.history.totalStoredCount();
    resetTestSendQ(alice);
    resetTestSendQ(bob);
    var tagmsg = try irc_line.parseLine("@+typing=active TAGMSG #e2eetag");
    try server.handleTagmsg(alice_id, alice, &tagmsg);
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "FAIL") == null);
    try expectContains(bob.send_buf[0..bob.send_len], "TAGMSG #e2eetag");
    try expectContains(bob.send_buf[0..bob.send_len], "+typing=active");
    try std.testing.expect(server.history.totalStoredCount() >= history_before);

    resetTestSendQ(alice);
    resetTestSendQ(bob);
    server.deliverRelay(.{
        .verb = .tagmsg,
        .target = "#e2eetag",
        .source_nick = "Remote",
        .source_prefix = "Remote!r@peer",
        .account = "",
        .tags = "+typing=active",
        .text = "",
        .origin_node = 4242,
        .hlc = 21,
    });
    try expectContains(alice.send_buf[0..alice.send_len], "TAGMSG #e2eetag");
    try expectContains(bob.send_buf[0..bob.send_len], "TAGMSG #e2eetag");
}

test "AI policy: public PROP visibility reaches non-op channel members" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const op_id = try addTestLocalClient(&server, "Op", null);
        const op_conn = server.connFor(op_id).?;
        op_conn.ircx = true;
        const member_id = try addTestLocalClient(&server, "Member", null);
        const member_conn = server.connFor(member_id).?;
        member_conn.ircx = true;

        _ = try server.world.join("#aivis", worldIdFromClient(op_id));
        _ = try server.world.setMemberMode("#aivis", worldIdFromClient(op_id), .op, true);
        _ = try server.world.join("#aivis", worldIdFromClient(member_id));

        var set_line = try irc_line.parseLine("PROP #aivis no-ai :1");
        try server.handleProp(op_id, op_conn, &set_line);
        try std.testing.expectEqual(LinuxServer.AiPolicy.no_ai, server.channelAiPolicy("#aivis"));

        member_conn.send_len = 0;
        var get_line = try irc_line.parseLine("PROP #aivis GET no-ai,local-only,server-ai-ok");
        try server.handleProp(member_id, member_conn, &get_line);
        const get_written = member_conn.send_buf[0..member_conn.send_len];
        try expectContains(get_written, " 818 Member #aivis no-ai :1");
        try expectContains(get_written, " 819 Member #aivis ");
        try std.testing.expect(std.mem.indexOf(u8, get_written, "local-only") == null);
        try std.testing.expect(std.mem.indexOf(u8, get_written, "server-ai-ok") == null);

        member_conn.send_len = 0;
        var list_line = try irc_line.parseLine("PROP #aivis");
        try server.handleProp(member_id, member_conn, &list_line);
        const list_written = member_conn.send_buf[0..member_conn.send_len];
        try expectContains(list_written, " 818 Member #aivis no-ai :1");
        try expectContains(list_written, " 819 Member #aivis ");
    } else return error.SkipZigTest;
}

test "ephemeral room: replay drops messages older than the TTL, keeps fresh ones" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const member_id = try addTestLocalClient(&server, "Reader", null);
        const member = server.connFor(member_id).?;

        const now: u64 = @intCast(platform.realtimeMillis());
        const two_hours: u64 = 2 * 60 * 60 * 1000;
        const one_min: u64 = 60 * 1000;
        _ = server.history.append("#eph", .{ .msgid = "old1", .sender = "a!u@h", .text = "ancient", .timestamp = now - two_hours }) catch {};
        _ = server.history.append("#eph", .{ .msgid = "new1", .sender = "b!u@h", .text = "recent", .timestamp = now - one_min }) catch {};

        // Without the prop, both replay.
        var out_buf: [4096]u8 = undefined;
        var hbuf: [8]lotus.Message = undefined;
        const all = server.history.latest("#eph", hbuf.len, &hbuf) catch &.{};
        const before_prop = try server.renderHistoryReplay(member, &out_buf, "t", "#eph", all, null);
        try expectContains(before_prop, "ancient");
        try expectContains(before_prop, "recent");

        // With a 1-hour TTL, the 2-hour-old message is filtered; the 1-min one stays.
        const chan = ircx_prop_store.Entity{ .kind = .channel, .id = "#eph" };
        _ = try server.props.setProp(chan, "EPHEMERAL", "3600", .{ .id = "op", .access = .owner });
        var out_buf2: [4096]u8 = undefined;
        const after_prop = try server.renderHistoryReplay(member, &out_buf2, "t", "#eph", all, null);
        try std.testing.expect(std.mem.indexOf(u8, after_prop, "ancient") == null);
        try expectContains(after_prop, "recent");
    } else return error.SkipZigTest;
}

test "topics: registry PROP gates, auto-adds, records a mesh clock, and is CRDT-portable" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const chan = ircx_prop_store.Entity{ .kind = .channel, .id = "#topics" };
        // channelBuiltinSet validates then defers to the generic (persisted,
        // mesh-propagated) store, exactly like PINS/EPHEMERAL.
        try std.testing.expectEqual(server.channelBuiltinSet(chan, topic_tag.registry_key, "general,random", false), .not_handled);
        try std.testing.expectEqual(server.channelBuiltinSet(chan, topic_tag.registry_key, "bad\rlabel", false), .bad_value);
        try std.testing.expectEqual(server.channelBuiltinSet(chan, topic_tag.registry_key, "a,,b", false), .bad_value);

        // Auto-add: the first sighting registers the label AND authors a channel
        // -prop CRDT clock (the fact that mesh-propagates + survives peer relink).
        server.registerChannelTopic("#topics", "general");
        try std.testing.expectEqualStrings("general", (try server.props.getProp(chan, topic_tag.registry_key)).value);
        try std.testing.expect(server.channelPropClock("#topics", topic_tag.registry_key) != null);

        // Idempotent re-add; a distinct label appends.
        server.registerChannelTopic("#topics", "general");
        server.registerChannelTopic("#topics", "random");
        try std.testing.expectEqualStrings("general,random", (try server.props.getProp(chan, topic_tag.registry_key)).value);

        // CRDT-portable: a remote node's `onyx_server.topics` fact (unsigned legacy
        // path) applies locally through the ordinary channel-prop receive path.
        try std.testing.expect(server.applyRemoteChannelProp(.{
            .channel = "#remote",
            .key = topic_tag.registry_key,
            .value = "release plan,general",
            .owner = "peer",
            .hlc = @as(u64, 100),
            .present = true,
            .origin_node = @as(u64, 0),
            .origin_pubkey = @as([]const u8, ""),
            .origin_sig = @as([]const u8, ""),
        }));
        const rentity = ircx_prop_store.Entity{ .kind = .channel, .id = "#remote" };
        try std.testing.expectEqualStrings("release plan,general", (try server.props.getProp(rentity, topic_tag.registry_key)).value);
    } else return error.SkipZigTest;
}

test "topics: CHATHISTORY topic filter replays only the matching conversation" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const member_id = try addTestLocalClient(&server, "Reader", null);
        const member = server.connFor(member_id).?;

        const now: u64 = @intCast(platform.realtimeMillis());
        _ = server.history.append("#tf", .{ .msgid = "g1", .sender = "a!u@h", .text = "in-general-one", .timestamp = now, .client_tags = "+onyx/topic=general" }) catch {};
        _ = server.history.append("#tf", .{ .msgid = "r1", .sender = "b!u@h", .text = "in-random-one", .timestamp = now, .client_tags = "+onyx/topic=random" }) catch {};
        _ = server.history.append("#tf", .{ .msgid = "n1", .sender = "c!u@h", .text = "no-topic-here", .timestamp = now }) catch {};
        _ = server.history.append("#tf", .{ .msgid = "g2", .sender = "d!u@h", .text = "in-general-two", .timestamp = now, .client_tags = "+onyx/topic=general" }) catch {};

        var hbuf: [16]lotus.Message = undefined;
        const all = server.history.latest("#tf", hbuf.len, &hbuf) catch &.{};

        // No filter → every message (backward-compatible funnel).
        var out_buf: [8192]u8 = undefined;
        const unfiltered = try server.renderHistoryReplay(member, &out_buf, "t", "#tf", all, null);
        try expectContains(unfiltered, "in-general-one");
        try expectContains(unfiltered, "in-random-one");
        try expectContains(unfiltered, "no-topic-here");
        try expectContains(unfiltered, "in-general-two");

        // Filter "general" → only the two general messages; nothing else.
        var out_buf2: [8192]u8 = undefined;
        const filtered = try server.renderHistoryReplay(member, &out_buf2, "t", "#tf", all, "general");
        try expectContains(filtered, "in-general-one");
        try expectContains(filtered, "in-general-two");
        try std.testing.expect(std.mem.indexOf(u8, filtered, "in-random-one") == null);
        try std.testing.expect(std.mem.indexOf(u8, filtered, "no-topic-here") == null);

        // A topic nobody used → empty replay (no message lines).
        var out_buf3: [8192]u8 = undefined;
        const none = try server.renderHistoryReplay(member, &out_buf3, "t", "#tf", all, "nonexistent");
        try std.testing.expect(std.mem.indexOf(u8, none, "PRIVMSG") == null);
    } else return error.SkipZigTest;
}

test "topics: CHATHISTORY topic filter is extracted from the command's message tag" {
    // Locks the extraction contract renderHistoryReplay depends on: the daemon's
    // inline parser exposes an @-stripped, +-preserving `tags_raw`, and
    // `handleChathistory` reads the filter from it via `topic_tag.labelFromTags`.
    const tagged = try irc_line.parseLine("@+onyx/topic=general CHATHISTORY LATEST #t * 50");
    try std.testing.expectEqualStrings(
        "CHATHISTORY LATEST #t * 50",
        LinuxServer.chathistoryCommandLine("@+onyx/topic=general CHATHISTORY LATEST #t * 50\r\n").?,
    );
    var tbuf: [topic_tag.max_label_len]u8 = undefined;
    const filter = if (tagged.tags_raw) |tr| topic_tag.labelFromTags(tr, &tbuf) else null;
    try std.testing.expectEqualStrings("general", filter.?);

    // Escaped value decodes (\s -> space) just as on the message path.
    const escaped = try irc_line.parseLine("@+onyx/topic=release\\splan CHATHISTORY LATEST #t * 50");
    const escaped_filter = if (escaped.tags_raw) |tr| topic_tag.labelFromTags(tr, &tbuf) else null;
    try std.testing.expectEqualStrings("release plan", escaped_filter.?);

    // No tag → null → the funnel replays everything (backward-compatible).
    const plain = try irc_line.parseLine("CHATHISTORY LATEST #t * 50");
    try std.testing.expect((if (plain.tags_raw) |tr| topic_tag.labelFromTags(tr, &tbuf) else null) == null);
    try std.testing.expectEqualStrings(
        "CHATHISTORY LATEST #t * 50",
        LinuxServer.chathistoryCommandLine("CHATHISTORY LATEST #t * 50\r\n").?,
    );
    try std.testing.expect(LinuxServer.chathistoryCommandLine("@label=only") == null);
}

test "threaded server: +onyx/topic tag rides fanout + echo; untagged is unchanged" {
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

    const fd_a = connectLoopback(port) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.ConnectionRefused => return error.SkipZigTest,
        else => return err,
    };
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);

    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    // Both negotiate message-tags; the sender also negotiates echo-message.
    try writeAllFd(fd_a, "CAP REQ :message-tags echo-message\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try writeAllFd(fd_b, "CAP REQ :message-tags\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&b, " 001 B ", 200);

    try writeAllFd(fd_a, "JOIN #t\r\n");
    try recvUntil(&a, " 366 A #t ", 200);
    try writeAllFd(fd_b, "JOIN #t\r\n");
    try recvUntil(&b, " 366 B #t ", 200);

    // A tagged channel message: B (a member with message-tags) sees the topic
    // tag, and A's echo carries it too.
    a.reset();
    b.reset();
    try writeAllFd(fd_a, "@+onyx/topic=general PRIVMSG #t :hi\r\n");
    try recvUntil(&b, "PRIVMSG #t :hi\r\n", 200);
    try expectContains(b.written(), "+onyx/topic=general");
    try recvUntil(&a, "PRIVMSG #t :hi\r\n", 200); // echo-message
    try expectContains(a.written(), "+onyx/topic=general");

    // An untagged message is unchanged: no topic tag appears anywhere.
    a.reset();
    b.reset();
    try writeAllFd(fd_a, "PRIVMSG #t :plain\r\n");
    try recvUntil(&b, "PRIVMSG #t :plain\r\n", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "+onyx/topic") == null);
    try recvUntil(&a, "PRIVMSG #t :plain\r\n", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "+onyx/topic") == null);
}

test "threaded server: onyx/topics receives topic tags without generic message-tags" {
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

    const fd_a = connectLoopback(port) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.ConnectionRefused => return error.SkipZigTest,
        else => return err,
    };
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    const fd_c = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_c);

    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };
    var c = LiveClient{ .fd = fd_c };

    try writeAllFd(fd_a, "CAP REQ :message-tags\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try writeAllFd(fd_b, "CAP REQ :onyx/topics\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try writeAllFd(fd_c, "NICK C\r\nUSER carol 0 * :Carol\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&b, " 001 B ", 200);
    try recvUntil(&c, " 001 C ", 200);

    try writeAllFd(fd_a, "JOIN #topiccap\r\n");
    try recvUntil(&a, " 366 A #topiccap ", 200);
    try writeAllFd(fd_b, "JOIN #topiccap\r\n");
    try recvUntil(&b, " 366 B #topiccap ", 200);
    try writeAllFd(fd_c, "JOIN #topiccap\r\n");
    try recvUntil(&c, " 366 C #topiccap ", 200);

    b.reset();
    c.reset();
    try writeAllFd(fd_a, "@+onyx/topic=general;+draft/react=ok PRIVMSG #topiccap :hi\r\n");
    try recvUntil(&b, "PRIVMSG #topiccap :hi\r\n", 200);
    try expectContains(b.written(), "+onyx/topic=general");
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "+draft/react") == null);

    try recvUntil(&c, "PRIVMSG #topiccap :hi\r\n", 200);
    try std.testing.expect(std.mem.indexOf(u8, c.written(), "+onyx/topic") == null);
    try std.testing.expect(std.mem.indexOf(u8, c.written(), "+draft/react") == null);
}

test "status.json: emits node health + mesh peers for the public status page" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-status-kt.wal");
        defer store.deinit();
        var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
        defer kt.deinit();
        var services = services_mod.Services.init(&store, null);
        services.attachKeyTransparencyLog(&kt);

        _ = try kt.append(.{
            .account = "alice",
            .kind = .certfp,
            .action = .bind,
            .key_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            .key_hash = key_transparency.materialHash("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            .timestamp_ms = 1_700_000_000_000,
        });

        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        // Seed a live peer and a downed one, then build the JSON in memory.
        server.config.server_description = "Alpha node";
        server.config.network_icon_url = "https://example.test/onyx_server.png";
        server.markPeerHealth("ircx.us", .established);
        server.markPeerHealth("stale.node", .down);
        // Public status page shows "up · N ms" only once peer_health has a sample.
        server.syncPeerRtt("ircx.us", 17);
        _ = try server.history.append("#hist", .{ .msgid = "h1", .sender = "a!u@h", .text = "one", .timestamp = 1 });
        _ = try server.history.append("#hist", .{ .msgid = "h2", .sender = "a!u@h", .text = "two", .timestamp = 2 });
        _ = try server.history.append("alice", .{ .msgid = "d1", .sender = "b!u@h", .text = "dm", .timestamp = 3 });
        try server.history.redact("#hist", "h1");
        server.chanstats.recordMessage("#root", "alice", "public activity", platform.realtimeMillis());

        var buf: [8192]u8 = undefined;
        const text = server.buildStatusJson(&buf);
        var parsed_status = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, text, .{});
        defer parsed_status.deinit();
        try std.testing.expect(parsed_status.value.object.get("directory") != null);

        // Node identity + health envelope.
        try std.testing.expect(std.mem.indexOf(u8, text, "\"description\":\"Alpha node\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"icon_url\":\"https://example.test/onyx_server.png\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"discoverable\":false") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"uptime_seconds\":") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"users_online\":") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"activity\":{\"channels\":1,\"messages\":1,\"active_channels_24h\":1,\"last_active\":") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"heatline\":[1]") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"directory\":{\"listed\":false,\"rank_score\":111,\"last_active\":") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"entry\":{\"network\":") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"description\":\"Alpha node\",\"users_online\":") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"channels\":1,\"messages\":1,\"active_channels_24h\":1}") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"features\":{\"s2s\":false,\"websocket\":false,\"webtransport\":false,\"proxy_protocol\":false,\"media\":false,\"webpush\":false,\"webauthn\":false,\"webhook\":false,\"metrics\":false,\"sts\":false,\"raw_public_key\":false,\"orowasm\":false,\"geo\":false,\"connection_throttle\":false,\"mesh_clone_limit\":false,\"reputation_gate\":false,\"dnsbl\":false}") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"mesh\":{\"quorum\":") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"relay_v2\":{\"bridge_implemented\":true,\"authoring\":\"compat\",\"authoring_eligible\":false,\"activation_epoch\":0,\"roster_count\":0,\"roster_digest\":null}") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"mesh_admission\":{\"mode\":\"open\",\"secured_s2s\":false,\"require_secured\":false,\"require_signed_frames\":true,\"roots\":0,\"token_present\":false,\"min_revocation_epoch\":0}") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"key_transparency\":{\"enabled\":true,\"available\":true,\"semantics\":\"observational\",\"scope\":\"node-local\",\"entries\":1,\"root\":\"") != null);
        const kt_root_hex = std.fmt.bytesToHex(kt.root(), .lower);
        try std.testing.expect(std.mem.indexOf(u8, text, &kt_root_hex) != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"history\":{\"targets\":2,\"entries\":3,\"tombstones\":1,\"root\":\"") != null);
        const history_root_hex = std.fmt.bytesToHex(server.history.root(), .lower);
        try std.testing.expect(std.mem.indexOf(u8, text, &history_root_hex) != null);
        // Both peers present, with correct up/state and a sampled RTT for the live peer.
        try std.testing.expect(std.mem.indexOf(u8, text, "\"name\":\"ircx.us\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"state\":\"up\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"rtt_ms\":17") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"name\":\"stale.node\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"state\":\"down\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "\"rtt_ms\":null") != null);

        server.config.network_discoverable = true;
        server.config.s2s_port = 6697;
        server.config.ws_enabled = true;
        server.config.webtransport_port = 4433;
        server.config.proxy_protocol_enabled = true;
        const trusted_proxies = [_][]const u8{"127.0.0.1"};
        server.config.trusted_proxies = &trusted_proxies;
        server.config.media_enabled = true;
        server.config.webpush_vapid_pub = "test-vapid";
        server.config.webauthn_rp_id = "chat.example";
        const origins = [_][]const u8{"https://chat.example"};
        server.config.webauthn_origins = &origins;
        server.config.webhook_enabled = true;
        server.config.metrics_port = 9090;
        server.config.sts_value = "duration=86400";
        server.config.tls_raw_public_key = true;
        server.config.wasm_plugin_dir = "plugins";
        server.config.geo_enabled = true;
        server.config.throttle_connects = 5;
        server.config.max_clones_per_ip_net = 7;
        server.config.reputation_refuse_threshold = 100;
        var dnsbl: dnsbl_resolver.Resolver = undefined;
        server.config.dnsbl = &dnsbl;
        const public_text = server.buildStatusJson(&buf);
        try std.testing.expect(std.mem.indexOf(u8, public_text, "\"discoverable\":true") != null);
        try std.testing.expect(std.mem.indexOf(u8, public_text, "\"directory\":{\"listed\":true,\"rank_score\":111") != null);
        try std.testing.expect(std.mem.indexOf(u8, public_text, "\"features\":{\"s2s\":true,\"websocket\":true,\"webtransport\":true,\"proxy_protocol\":true,\"media\":true,\"webpush\":true,\"webauthn\":true,\"webhook\":true,\"metrics\":true,\"sts\":true,\"raw_public_key\":true,\"orowasm\":true,\"geo\":true,\"connection_throttle\":true,\"mesh_clone_limit\":true,\"reputation_gate\":true,\"dnsbl\":true}") != null);
    } else return error.SkipZigTest;
}

test "stats node health summarizes peer and quorum state" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        server.markPeerHealth("up.example", .established);
        server.markPeerHealth("down.example", .down);
        server.partition_split = true;
        server.partition_quorum = false;
        server.partition_components = 2;

        const health = server.currentNodeHealth();
        try std.testing.expectEqualStrings("degraded", health.status);
        try std.testing.expect(!health.mesh_quorum);
        try std.testing.expect(health.mesh_partitioned);
        try std.testing.expectEqual(@as(u32, 2), health.mesh_components);
        try std.testing.expectEqual(@as(u32, 1), health.mesh_peers_up);
        try std.testing.expectEqual(@as(u32, 2), health.mesh_peers_total);
    } else return error.SkipZigTest;
}

test "prometheus export includes mesh health and E2EEGROUP drain gauges" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        server.markPeerHealth("up.example", .established);
        server.markPeerHealth("down.example", .down);
        server.partition_split = true;
        server.partition_quorum = false;
        server.partition_components = 2;

        server.refreshMetricsSnapshot();
        var buf: [65536]u8 = undefined;
        const text = try server.metrics_snapshot.copyInto(&buf);
        try std.testing.expect(std.mem.indexOf(u8, text, "# TYPE onyx_mesh_quorum gauge") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "onyx_mesh_quorum 0") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "onyx_mesh_partitioned 1") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "onyx_mesh_components 2") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "onyx_mesh_peers_up 1") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "onyx_mesh_peers_total 2") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "onyx_e2ee_group_local_authoring_enabled 1") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "onyx_e2ee_group_current_capable_peers 0") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "onyx_e2ee_group_required_peers 0") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "onyx_e2ee_group_activation_ready 1") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "# TYPE onyx_e2ee_group_hop_custody gauge") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "onyx_e2ee_group_hop_custody 0") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "onyx_e2ee_group_ingress_receipts 0") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "onyx_e2ee_group_pending 0") != null);
    } else return error.SkipZigTest;
}

test "threaded server: chat output stops at its class ceiling and the scrape reports it (M05)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try addTestLocalClient(&server, "ClassChat", null);
    const conn = server.connFor(id).?;
    conn.sendq_cap = 64 * 1024;
    const limits = output_class_budget.ceilings(server.output_class_policy, conn.sendq_cap);
    try std.testing.expect(limits.chat < limits.control);

    // A small chat line fits and is counted as admitted.
    try std.testing.expectEqual(Server.DeliveryOutcome.delivered, server.enqueueDeliveryMaybeClose(id, "PING :chat\r\n", false, ""));
    try std.testing.expectEqual(@as(u64, 1), server.rx().output_class_turn.counters.get(.chat, .admit));

    // Control output fills the queue to just under the chat ceiling. A chat
    // line that would cross it is refused while the SendQ still has room, so
    // the space above the chat ceiling stays reserved for control.
    const filler = try std.testing.allocator.alloc(u8, @intCast(limits.chat - sendq.backlog(conn) - 8));
    defer std.testing.allocator.free(filler);
    @memset(filler, 'x');
    try appendToConn(conn, filler);
    try std.testing.expect(sendq.backlog(conn) + 64 < conn.sendq_cap);
    const line = "PRIVMSG ClassChat :this chat line crosses the chat class ceiling\r\n";
    try std.testing.expectEqual(Server.DeliveryOutcome.poisoned, server.enqueueDeliveryMaybeClose(id, line, false, ""));
    try std.testing.expectEqual(@as(u64, 1), server.rx().output_class_turn.counters.get(.chat, .overflow));

    server.publishOutputClassCounters();
    server.refreshMetricsSnapshot();
    var buf: [65536]u8 = undefined;
    const text = try server.metrics_snapshot.copyInto(&buf);
    try expectContains(text, "# TYPE onyx_output_class_overflow_total counter");
    try expectContains(text, "onyx_output_class_overflow_total{class=\"chat\"} 1");
    try expectContains(text, "onyx_output_class_admitted_total{class=\"chat\"} 1");
    try expectContains(text, "onyx_output_class_shed_total{class=\"media\"} 0");
}

test "threaded server: workload quota keeps recovery reachable and bounds RESUME verification (M12)" {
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

    // Every table large enough for the reserves derives a valid governor;
    // invalid explicit overrides are an error, never a disabled governor.
    try std.testing.expect(try workloadQuotaConfig(4, .{}) == null);
    for (5..workload_quota_mod.max_pool_capacity + 2) |capacity|
        try std.testing.expect(try workloadQuotaConfig(@intCast(capacity), .{}) != null);
    try std.testing.expect(try workloadQuotaConfig(std.math.maxInt(u31), .{}) != null);
    try std.testing.expect(try workloadQuotaConfig(1024, .{ .enabled = false }) == null);
    try std.testing.expectError(error.InvalidMeshReserve, workloadQuotaConfig(1024, .{ .recovery_reserve_slots = 1 }));
    try std.testing.expectError(error.ReserveExceedsCapacity, workloadQuotaConfig(4, .{ .recovery_reserve_slots = 4 }));

    const quota = server.rx().quota orelse return error.TestUnexpectedResult;
    try std.testing.expect(quota.config.recovery_reserve_slots > 0);
    try std.testing.expectEqual(server.config.max_clients - quota.config.recovery_reserve_slots, server.clientAdmissionSlotCap());

    const id = try addTestLocalClient(&server, "QuotaUser", "quota-acct");
    const conn = server.connFor(id).?;
    var held: std.ArrayList(workload_quota_mod.Ticket) = .empty;
    defer held.deinit(allocator);
    defer for (held.items) |ticket| server.releaseWorkloadTicketValue(ticket);

    // An admission storm exhausts its own share and is refused...
    while (server.tryWorkloadTicket(.client_admission, .slot, 0)) |ticket| {
        try held.append(allocator, ticket.?);
        if (held.items.len > quota.config.capacity) return error.TestUnexpectedResult;
    } else |_| {}
    try std.testing.expect(held.items.len > 0);
    try std.testing.expect(server.workloadAdmissionRefuses(conn));
    try std.testing.expect(conn.workload_ticket == null);
    // ...while mesh recovery still gets a unit from its reserve.
    const mesh_ticket = try server.tryWorkloadTicket(.mesh_recovery, .slot, workloadPeerKey(7, "peer"));
    try std.testing.expect(mesh_ticket != null);
    server.releaseWorkloadTicketValue(mesh_ticket);

    // A released admission unit admits the connection; registration returns it once.
    server.releaseWorkloadTicketValue(held.pop().?);
    try std.testing.expect(!server.workloadAdmissionRefuses(conn));
    try std.testing.expect(conn.workload_ticket != null);
    server.releaseWorkloadTicket(conn);
    server.releaseWorkloadTicket(conn);
    try std.testing.expect(conn.workload_ticket == null);

    // Session recovery from one source is bounded: RESUME answers retryable
    // TEMPORARILY_UNAVAILABLE instead of verifying while the source is saturated.
    const source_key = Server.workloadConnPeerKey(conn);
    var session_held: std.ArrayList(workload_quota_mod.Ticket) = .empty;
    defer session_held.deinit(allocator);
    defer for (session_held.items) |ticket| server.releaseWorkloadTicketValue(ticket);
    while (server.tryWorkloadTicket(.session_recovery, .verify, source_key)) |ticket| {
        try session_held.append(allocator, ticket.?);
        if (session_held.items.len > quota.config.capacity) return error.TestUnexpectedResult;
    } else |_| {}
    try std.testing.expect(session_held.items.len > 0);
    var resume_line = try irc_line.parseLine("SESSION RESUME 0123456789abcdef0123456789abcdef");
    conn.send_len = 0;
    try server.handleSessionResume(id, conn, "quota-acct", &resume_line);
    try expectContains(conn.send_buf[0..conn.send_len], "TEMPORARILY_UNAVAILABLE");
    try std.testing.expect(conn.preserve_resume_credential_once);

    for (session_held.items) |ticket| server.releaseWorkloadTicketValue(ticket);
    session_held.clearRetainingCapacity();
    conn.send_len = 0;
    try server.handleSessionResume(id, conn, "quota-acct", &resume_line);
    try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], "session recovery is busy") == null);
}

test "threaded server: per-source throttle refuses before charging the shared admission quota (M12)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .throttle_connects = 1,
        .throttle_window_ms = 3_600_000,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const quota = server.rx().quota orelse return error.TestUnexpectedResult;

    const first_id = try addTestLocalClient(&server, "FloodA", null);
    const first = server.connFor(first_id).?;
    first.peer_addr = .{ .ipv4 = .{ 203, 0, 113, 9 } };
    const second_id = try addTestLocalClient(&server, "FloodB", null);
    const second = server.connFor(second_id).?;
    second.peer_addr = .{ .ipv4 = .{ 203, 0, 113, 9 } };

    // The first connect from the source is within its rate and takes one
    // admission unit.
    const before_first = quota.snapshot();
    try std.testing.expect(!server.sourceThenWorkloadAdmissionRefuses(first));
    try std.testing.expect(first.workload_ticket != null);
    try std.testing.expectEqual(before_first.grants_total + 1, quota.snapshot().grants_total);

    // The same source's excess connect is refused by its own throttle and
    // never reaches the governor: no grant, no refusal, no GCRA debit.
    const before = quota.snapshot();
    try std.testing.expect(server.sourceThenWorkloadAdmissionRefuses(second));
    try std.testing.expect(second.workload_ticket == null);
    const after = quota.snapshot();
    try std.testing.expectEqual(before.grants_total, after.grants_total);
    try std.testing.expectEqual(before.refusals_total, after.refusals_total);

    server.releaseThrottle(first);
    server.releaseWorkloadTicket(first);
}

test "GAP-O1 merges reactor latency samples once into the metrics snapshot" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const previous_reactor = server_mod.current_reactor;
    defer server_mod.current_reactor = previous_reactor;

    const server = createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
        .cloak_anon_epoch_secs = 86400,
        .cloak_account = false,
        .cloak_key = cloak.SecretKey.init(@splat('S')),
        .cloak_suffix = "private-cloak-metrics-canary",
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server_mod.current_reactor = null;
        server.deinit();
        allocator.destroy(server);
    }
    try std.testing.expectEqual(@as(usize, 2), server.reactors.len);

    server_mod.current_reactor = &server.reactors[0];
    server.latency_stats.record(.tls_handshake, server.latencyReactorIndex(), 100);
    server_mod.current_reactor = &server.reactors[1];
    server.latency_stats.record(.tls_handshake, server.latencyReactorIndex(), 500);

    for ([_]bool{ false, true }) |registered| {
        _ = server.diagnostics.record(1, 1, .tls_error, .{
            .id = .{ .shard = 0, .slot = 1, .generation = 1 },
            .fd = -1,
            .transport = .tls,
            .registered = registered,
            .queued = 0,
            .failure = error.BadRecord,
        });
    }

    const buf = try allocator.alloc(u8, 65_536);
    defer allocator.free(buf);
    server_mod.current_reactor = &server.reactors[0];
    server.refreshMetricsSnapshot();
    var metrics_text = try server.metrics_snapshot.copyInto(buf);
    try std.testing.expect(std.mem.indexOf(u8, metrics_text, "onyx_tls_handshake_us_count 2\n") != null);
    try expectContains(metrics_text, "# HELP onyx_cloak_anon_rotation_interval_seconds Effective anonymous-only cloak rotation interval in shared UTC epochs; 0 disables scheduled rotation\n");
    try expectContains(metrics_text, "onyx_cloak_anon_rotation_interval_seconds 86400\n");
    try expectContains(metrics_text, "onyx_cloak_account_enabled 0\n");
    try expectContains(metrics_text, "onyx_connection_diagnostics_total{event=\"tls_error\"} 2\n");
    try expectContains(metrics_text, "onyx_connection_diagnostics_by_registration_total{event=\"tls_error\",registered=\"false\"} 1\n");
    try expectContains(metrics_text, "onyx_connection_diagnostics_by_registration_total{event=\"tls_error\",registered=\"true\"} 1\n");
    try std.testing.expect(std.mem.indexOf(u8, metrics_text, "SSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSS") == null);
    try std.testing.expect(std.mem.indexOf(u8, metrics_text, server.config.cloak_suffix) == null);

    server_mod.current_reactor = &server.reactors[1];
    server.refreshMetricsSnapshot();
    metrics_text = try server.metrics_snapshot.copyInto(buf);
    try std.testing.expect(std.mem.indexOf(u8, metrics_text, "onyx_tls_handshake_us_count 2\n") != null);

    server_mod.current_reactor = &server.reactors[0];
    server.latency_stats.record(.tls_handshake, server.latencyReactorIndex(), 1000);
    server.config.cloak_anon_epoch_secs = 2_592_000;
    server.config.cloak_account = true;
    server.refreshMetricsSnapshot();
    metrics_text = try server.metrics_snapshot.copyInto(buf);
    try std.testing.expect(std.mem.indexOf(u8, metrics_text, "onyx_tls_handshake_us_count 3\n") != null);
    try expectContains(metrics_text, "onyx_cloak_anon_rotation_interval_seconds 2592000\n");
    try expectContains(metrics_text, "onyx_cloak_account_enabled 1\n");
    try std.testing.expect(std.mem.indexOf(u8, metrics_text, "onyx_cloak_anon_rotation_interval_seconds 86400\n") == null);

    server.config.cloak_anon_epoch_secs = 0;
    server.refreshMetricsSnapshot();
    metrics_text = try server.metrics_snapshot.copyInto(buf);
    try expectContains(metrics_text, "onyx_cloak_anon_rotation_interval_seconds 0\n");
    try expectContains(metrics_text, "onyx_cloak_account_enabled 1\n");
    try std.testing.expect(std.mem.indexOf(u8, metrics_text, "SSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSS") == null);
}

test "GAP-O2 MESH and metrics expose peer rtt backlog anti-entropy and partitioned versus down" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    const allocator = std.testing.allocator;
    const server = createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }

    server.markPeerHealth("slow.peer", .established);
    server.markPeerHealth("split.peer", .established);
    server.markPeerHealth("gone.peer", .established);
    const gone = server.peer_health.get("gone.peer").?;
    gone.partitioned = true;
    server.markPeerHealth("gone.peer", .down);
    try std.testing.expect(server.peer_health.get("gone.peer").?.isDown());
    try std.testing.expect(!server.peer_health.get("gone.peer").?.partitioned);

    server.syncPeerRtt("slow.peer", 800);
    server.notePeerSendBacklog("slow.peer", 4096);
    server.notePeerAntiEntropy("slow.peer");
    const slow = server.peer_health.get("slow.peer").?;
    slow.ripple = .suspect;
    slow.value_sync = .syncing;
    slow.partitioned = false;
    const split = server.peer_health.get("split.peer").?;
    split.partitioned = true;

    slow.last_activity_ms = 1;
    server.notePeerStillHere("slow.peer", 0);
    try std.testing.expectEqual(server.nowU64(), slow.last_activity_ms);
    slow.last_activity_ms = 1;
    server.notePeerStillHere("slow.peer", std.math.maxInt(u64));
    try std.testing.expectEqual(server.nowU64(), slow.last_activity_ms);
    try std.testing.expect(slow.idleMs(server.nowU64()) == 0);
    const anti_entropy_ms = slow.last_anti_entropy_ms orelse 0;
    try std.testing.expectEqual(server.nowU64(), anti_entropy_ms);

    var extra: usize = 0;
    while (extra < 80) : (extra += 1) {
        var name_buf: [8]u8 = undefined;
        const name = std.fmt.bufPrint(&name_buf, "p{d:0>3}", .{extra}) catch unreachable;
        server.markPeerHealth(name, .established);
    }

    server.refreshMetricsSnapshot();
    const metrics_buf = try allocator.alloc(u8, 512 * 1024);
    defer allocator.free(metrics_buf);
    const metrics = try server.metrics_snapshot.copyInto(metrics_buf);
    try std.testing.expect(std.mem.indexOf(u8, metrics, "onyx_peer_rtt_ms{peer=\"slow.peer\"} 800\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics, "onyx_peer_send_backlog_bytes{peer=\"slow.peer\"} 4096\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics, "onyx_peer_partitioned{peer=\"slow.peer\"} 0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics, "onyx_peer_down{peer=\"slow.peer\"} 0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics, "onyx_peer_partitioned{peer=\"split.peer\"} 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics, "onyx_peer_down{peer=\"split.peer\"} 0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics, "onyx_peer_partitioned{peer=\"gone.peer\"} 0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics, "onyx_peer_down{peer=\"gone.peer\"} 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics, "onyx_peer_ripple_suspicion{peer=\"slow.peer\"} 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, metrics, "onyx_peer_value_sync{peer=\"slow.peer\"} 1\n") != null);
    var anti_line_buf: [96]u8 = undefined;
    const anti_line = std.fmt.bufPrint(&anti_line_buf, "onyx_peer_last_anti_entropy_ms{{peer=\"slow.peer\"}} {d}\n", .{anti_entropy_ms}) catch unreachable;
    try std.testing.expect(std.mem.indexOf(u8, metrics, anti_line) != null);

    var peer_rows: usize = 0;
    var rest = metrics;
    const row_needle = "onyx_peer_rtt_ms{peer=\"p";
    while (std.mem.indexOf(u8, rest, row_needle)) |at| {
        peer_rows += 1;
        rest = rest[at + row_needle.len ..];
    }
    try std.testing.expectEqual(@as(usize, 80), peer_rows);

    var oper = ConnState.init(-1);
    oper.overflow_allocator = allocator;
    oper.sendq_cap = 1 << 20;
    defer if (oper.send_overflow.capacity > 0) oper.send_overflow.deinit(allocator);
    // No worker runs in this fixture. Enter the real reactor-0 maintenance
    // scope: detached callers deliberately cannot publish operational facts.
    server_mod.current_reactor = &server.reactors[0];
    server.publishMeshOperationalSnapshot();
    try std.testing.expect(server.mesh_operational_snapshot.valid);
    try std.testing.expect(std.mem.indexOf(u8, server.mesh_operational_snapshot.health_details.items, "peer=slow.peer rtt_ms=800 send_backlog=4096") != null);
    const parsed = try irc_line.parseLine("MESH");
    try server.handleMesh(&oper, &parsed);
    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(allocator);
    try got.appendSlice(allocator, oper.send_buf[oper.send_offset..oper.send_len]);
    try got.appendSlice(allocator, oper.send_overflow.items);
    const body = got.items;
    try std.testing.expect(std.mem.indexOf(u8, body, "peer=slow.peer rtt_ms=800 send_backlog=4096") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "partitioned=0 down=0 ripple=suspect value_sync=syncing") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "peer=split.peer") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "peer=gone.peer") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "peer=p000 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "peer=p079 ") != null);
    std.debug.print("GAP-O2 branch=peer rtt backlog anti-entropy partitioned-vs-down; hlc does not gate liveness\n", .{});
}

test "oper-prefix dedup: collapses repeat +Y within the window, allows real transitions" {
    var d = OperPrefixDedup{};
    // First announce is not a repeat.
    try std.testing.expect(!d.seenRecently("#root", "trev", true, 1000));
    // Same (channel, nick, add) within the window IS a repeat (the duplicate +Y).
    try std.testing.expect(d.seenRecently("#root", "trev", true, 1010));
    try std.testing.expect(d.seenRecently("#root", "TREV", true, 1500)); // case-insensitive
    // A different sign (-Y) is a real transition, not a repeat.
    try std.testing.expect(!d.seenRecently("#root", "trev", false, 1600));
    // Re-adding immediately after that removal is another real transition,
    // while a repeated re-add remains collapsible.
    try std.testing.expect(!d.seenRecently("#root", "trev", true, 1610));
    try std.testing.expect(d.seenRecently("#root", "trev", true, 1620));
    // A different channel or nick is not a repeat.
    try std.testing.expect(!d.seenRecently("#other", "trev", true, 1600));
    try std.testing.expect(!d.seenRecently("#root", "kain", true, 1600));
    // After the window elapses, the same announcement fires again (real re-add).
    try std.testing.expect(!d.seenRecently("#root", "trev", true, 1620 + oper_prefix_dedup_ms + 1));
}

test "remote QUIT dedup is recipient-local and case-insensitive" {
    var first = ConnState.init(-1);
    var second = ConnState.init(-1);

    try std.testing.expect(!LinuxServer.remoteQuitSeenRecently(&first, "Remote", 1_000));
    try std.testing.expect(LinuxServer.remoteQuitSeenRecently(&first, "REMOTE", 1_010));
    try std.testing.expect(!LinuxServer.remoteQuitSeenRecently(&second, "remote", 1_010));
    try std.testing.expect(!LinuxServer.remoteQuitSeenRecently(
        &first,
        "Remote",
        1_000 + remote_quit_dedup_ms + 1,
    ));
}

test "status.json: peerStatusString maps every link state" {
    try std.testing.expectEqualStrings("up", LinuxServer.peerStatusString(.established));
    try std.testing.expectEqualStrings("connecting", LinuxServer.peerStatusString(.connecting));
    try std.testing.expectEqualStrings("connecting", LinuxServer.peerStatusString(.handshaking));
    try std.testing.expectEqualStrings("draining", LinuxServer.peerStatusString(.draining));
    try std.testing.expectEqualStrings("down", LinuxServer.peerStatusString(.down));
}

test "ephemeral room: messages are not recorded into durable chanstats" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        // chanstats only records when a dir is configured; point it somewhere.
        server.config.chanstats_dir = "/tmp";

        const chan = ircx_prop_store.Entity{ .kind = .channel, .id = "#eph" };
        _ = try server.props.setProp(chan, "EPHEMERAL", "3600", .{ .id = "op", .access = .owner });

        // An ephemeral channel's message is skipped; a plain channel's is recorded.
        server.chanstatsMessage("#eph", "nick!u@h", "PRIVMSG", "secret");
        server.chanstatsMessage("#plain", "nick!u@h", "PRIVMSG", "public");
        try std.testing.expectEqual(@as(usize, 0), server.chanstats.channelMessageCount("#eph"));
        try std.testing.expect(server.chanstats.channelMessageCount("#plain") >= 1);
    } else return error.SkipZigTest;
}

test "chanstats TOPIC history payload keeps only topic text" {
    try std.testing.expectEqualStrings(
        "Onyx Server status",
        LinuxServer.topicTextFromHistoryEvent("#root", "#root :Onyx Server status"),
    );
    try std.testing.expectEqualStrings(
        "mesh topic",
        LinuxServer.topicTextFromHistoryEvent("#root", "mesh topic"),
    );
    try std.testing.expectEqualStrings(
        ":literal leading colon",
        LinuxServer.topicTextFromHistoryEvent("#root", ":literal leading colon"),
    );
}

test "mesh WARD applies and removes via applyRemoteWard" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        try std.testing.expectEqual(@as(usize, 0), server.warden.count());

        // A received mesh-WARD add is enforced locally as a mesh-scope ward.
        _ = server.applyRemoteWard(.{
            .op = .add,
            .match = .mask,
            .pattern = "*!*@*.evil.example",
            .action = .expel,
            .reason = "spam ring",
            .set_by = "oper!~o@peer",
            .created_ms = 1,
            .expires_ms = 0,
        });
        try std.testing.expectEqual(@as(usize, 1), server.warden.count());
        const hit = server.warden.check(.{ .mask = "bob!~b@host.evil.example" }, 100).?;
        try std.testing.expectEqual(warden.Scope.mesh, hit.scope);
        try std.testing.expectEqual(warden.Action.expel, hit.action);

        // A received mesh-WARD remove forgets it (only op/match/pattern load-bearing).
        _ = server.applyRemoteWard(.{
            .op = .remove,
            .match = .mask,
            .pattern = "*!*@*.evil.example",
            .action = .expel,
            .reason = "",
            .set_by = "",
            .created_ms = 0,
            .expires_ms = 0,
        });
        try std.testing.expectEqual(@as(usize, 0), server.warden.count());
        try std.testing.expect(server.warden.check(.{ .mask = "bob!~b@host.evil.example" }, 100) == null);
    } else return error.SkipZigTest;
}

test "rotatable cloak key: a ward on the old-key cloak misses the new-key cloak" {
    // The premise behind enforceWard's previous-key fallback: rotating the cloak
    // secret changes every client's IP cloak, so a WARD written against the OLD
    // cloak no longer matches the NEW one. enforceWard therefore re-checks the
    // host/mask facets recomputed under cloak_prev_key (mirroring prevKeyCloakHost).
    var old_bytes: [cloak.key_len]u8 = undefined;
    var new_bytes: [cloak.key_len]u8 = undefined;
    @memset(&old_bytes, 0xA1);
    @memset(&new_bytes, 0x5C);
    const old_key = cloak.SecretKey.init(old_bytes);
    const new_key = cloak.SecretKey.init(new_bytes);

    var ob: [cloak.max_cloak_len]u8 = undefined;
    var nb: [cloak.max_cloak_len]u8 = undefined;
    const old_host = try cloak.cloak(&ob, &old_key, "198.51.100.7", cloak.Geo.none, .{});
    const new_host = try cloak.cloak(&nb, &new_key, "198.51.100.7", cloak.Geo.none, .{});
    try std.testing.expect(!std.mem.eql(u8, old_host, new_host));

    var reg = warden.Registry.init(std.testing.allocator, .{});
    defer reg.deinit();
    try reg.add(.{ .match = .host, .pattern = old_host, .action = .expel, .reason = "rotate", .set_by = "oper" });

    // The old-key host still hits the ban; the post-rotation new-key host does
    // NOT — which is exactly why the server must also test the previous-key host.
    try std.testing.expect(reg.check(.{ .host = old_host }, 100) != null);
    try std.testing.expect(reg.check(.{ .host = new_host }, 100) == null);
}

test "cloak auth-split: anonymous gets epoch opaque, logged-in keeps the stable account cloak" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    server.config.cloak_key = cloak.SecretKey.init(@as([cloak.key_len]u8, @splat(0x3c)));
    server.config.cloak_suffix = "ircxnet";
    server.config.cloak_account = true;
    server.config.cloak_anon_epoch_secs = 86400;

    const id = try addTestLocalClient(&server, "anon", null);
    const conn = server.connFor(id).?;
    conn.peer_addr = .{ .ipv4 = .{ 203, 0, 113, 7 } };

    // Anonymous + epoch enabled => the OPAQUE epoch cloak (`.opq.<suffix>`), NOT
    // the hierarchical `.ip.<suffix>` form (so no subnet co-membership leaks).
    server.applyVisibleHost(conn);
    var host_buf: [cloak.max_cloak_len]u8 = undefined;
    const anon_host = blk: {
        const h = conn.session.host();
        @memcpy(host_buf[0..h.len], h);
        break :blk host_buf[0..h.len];
    };
    try std.testing.expect(std.mem.endsWith(u8, anon_host, ".opq4.ircxnet"));
    try std.testing.expect(!std.mem.containsAtLeast(u8, anon_host, 1, ".ip.ircxnet"));

    // Stable within the same epoch: recomputing back-to-back yields the same host
    // (the copy above survives the store rewrite the second call performs).
    server.applyVisibleHost(conn);
    try std.testing.expectEqualStrings(anon_host, conn.session.host());

    // Log the SAME client in: it now wears the stable, moderatable account cloak
    // `<acct>.users.<suffix>`, unaffected by anon epoch rotation.
    conn.session.loginAs("kain");
    server.applyVisibleHost(conn);
    try std.testing.expectEqualStrings("kain.users.ircxnet", conn.session.host());
}

test "cloak auth-split: anon_epoch_secs=0 keeps the stable hierarchical cloak (back-compat)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    server.config.cloak_key = cloak.SecretKey.init(@as([cloak.key_len]u8, @splat(0x77)));
    server.config.cloak_suffix = "ircxnet";
    server.config.cloak_anon_epoch_secs = 0; // rotation disabled

    const id = try addTestLocalClient(&server, "anon2", null);
    const conn = server.connFor(id).?;
    conn.peer_addr = .{ .ipv4 = .{ 203, 0, 113, 8 } };

    server.applyVisibleHost(conn);
    // Disabled => the anonymous client keeps the stable, subnet-bannable
    // hierarchical cloak, exactly as before this feature.
    try std.testing.expect(std.mem.endsWith(u8, conn.session.host(), ".ip.ircxnet"));
}

test "cloak continuity: anonymous host is 128-bit opaque and the ban host still wards" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var cloak_clock = server_mod.NativeCloakClock{ .wall_ms = .init(@as(i64, 20_808) * 86_400_000) };
    const server = createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .reactor = .{ .ptr = &cloak_clock, .vtable = &server_mod.NativeCloakClock.vtable },
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    server.config.cloak_key = cloak.SecretKey.init(@as([cloak.key_len]u8, @splat(0x3c)));
    server.config.cloak_suffix = "onyx";
    server.config.cloak_anon_epoch_secs = 86400;

    const id = try addTestLocalClient(server, "Anon", null);
    const conn = server.connFor(id) orelse return error.TestUnexpectedResult;
    conn.session.registration.registered = true;
    conn.peer_addr = .{ .ipv4 = .{ 203, 0, 113, 9 } };
    server.applyVisibleHost(conn);
    const visible = conn.session.host();
    try std.testing.expect(std.mem.endsWith(u8, visible, ".opq4.onyx"));
    try std.testing.expect(std.mem.indexOf(u8, visible, ".ip.") == null);
    try std.testing.expect(std.mem.indexOf(u8, visible, "203.0.113.9") == null);
    try std.testing.expect(std.mem.indexOf(u8, visible, "203.") == null);
    const dot = std.mem.indexOfScalar(u8, visible, '.') orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, cloak.wide_token_hex_len), dot);
    var expected_host_buf: [cloak.max_cloak_len]u8 = undefined;
    const expected_host = try cloak.cloakOpaqueEpochV4(
        &expected_host_buf,
        &server.config.cloak_key.?,
        "203.0.113.9",
        20_808,
        86400,
        .{ .suffix = "onyx" },
    );
    try std.testing.expectEqualStrings(
        "8aefefe0e975babc8a1d13f73a2039a8.e5148.c15180.opq4.onyx",
        expected_host,
    );
    try std.testing.expectEqualStrings(expected_host, visible);

    const other_id = try addTestLocalClient(server, "Neighbor", null);
    const other = server.connFor(other_id) orelse return error.TestUnexpectedResult;
    other.session.registration.registered = true;
    other.peer_addr = .{ .ipv4 = .{ 203, 0, 113, 10 } };
    server.applyVisibleHost(other);
    try std.testing.expect(!std.mem.eql(u8, visible, other.session.host()));

    var ban_buf: [cloak.max_cloak_len]u8 = undefined;
    const ban = server.banCloakHost("203.0.113.9", &ban_buf) orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.endsWith(u8, ban, ".ip.onyx"));
    try server.warden.add(.{
        .match = .host,
        .pattern = ban,
        .action = .expel,
        .reason = "net",
        .set_by = "oper",
    });
    try std.testing.expect(server.wardMatch(conn) != null);
    try std.testing.expect(server.wardMatch(other) == null);

    const oper_id = try addTestLocalClient(server, "Oper", null);
    const oper = server.connFor(oper_id) orelse return error.TestUnexpectedResult;
    oper.session.registration.registered = true;
    try reconcileTestOper(&oper.session, oper_mod.OperPrivileges.initMany(&.{.oper_override}), "ircop", "Oper");
    const plain_id = try addTestLocalClient(server, "Plain", null);
    const plain = server.connFor(plain_id) orelse return error.TestUnexpectedResult;
    plain.session.registration.registered = true;

    var oper_line = try irc_line.parseLine("WHOIS Anon");
    try server.handleWhois(oper, &oper_line);
    const oper_reply = oper.send_buf[0..oper.send_len];
    try expectContains(oper_reply, "ban cloak ");
    try expectContains(oper_reply, ".ip.onyx");
    try std.testing.expect(std.mem.indexOf(u8, oper_reply, "actual address") == null);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, oper_reply, "203.0.113.9"));
    try expectContains(oper_reply, visible);

    var plain_line = try irc_line.parseLine("WHOIS Anon");
    try server.handleWhois(plain, &plain_line);
    const plain_reply = plain.send_buf[0..plain.send_len];
    try expectContains(plain_reply, visible);
    try std.testing.expect(std.mem.indexOf(u8, plain_reply, "ban cloak") == null);
    try std.testing.expect(std.mem.indexOf(u8, plain_reply, "203.0.113.9") == null);
    try std.testing.expect(std.mem.indexOf(u8, plain_reply, ".ip.onyx") == null);
}

test "cloak continuity: epoch rotation replaces a generated cloak and leaves a persona" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    const server = createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    server.config.cloak_key = cloak.SecretKey.init(@as([cloak.key_len]u8, @splat(0x41)));
    server.config.cloak_suffix = "onyx";
    server.config.cloak_anon_epoch_secs = 86400;

    const id = try addTestLocalClient(server, "Stale", null);
    const conn = server.connFor(id) orelse return error.TestUnexpectedResult;
    conn.session.registration.registered = true;
    conn.peer_addr = .{ .ipv4 = .{ 198, 51, 100, 7 } };
    conn.session.setRealHost("198.51.100.7");
    conn.session.setVisibleHost("stale.opq.onyx");
    server.last_anon_cloak_epoch = 0;
    server.rotateDueAnonCloaks();
    try std.testing.expect(std.mem.endsWith(u8, conn.session.host(), ".opq4.onyx"));
    try std.testing.expect(!std.mem.eql(u8, conn.session.host(), "stale.opq.onyx"));
    try std.testing.expect(std.mem.indexOf(u8, conn.session.host(), "198.51.100.7") == null);
    const rotated = conn.session.host();
    server.rotateDueAnonCloaks();
    try std.testing.expectEqualStrings(rotated, conn.session.host());

    conn.session.setVisibleHost("persona.example");
    server.last_anon_cloak_epoch = 0;
    server.rotateDueAnonCloaks();
    try std.testing.expectEqualStrings("persona.example", conn.session.host());
}

test "cloak continuity: parsed channel rules survive many epochs and cadence changes without broadening" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    const server = createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    server.config.cloak_key = cloak.SecretKey.init(@as([cloak.key_len]u8, @splat(0x63)));
    server.config.cloak_anon_epoch_secs = 14 * 24 * 60 * 60;
    server.config.cloak_suffix = "onyx";
    const owner_id = try addTestLocalClient(server, "Owner", null);
    const owner = server.connFor(owner_id).?;
    owner.session.registration.registered = true;
    _ = try server.world.join("#continuity", worldIdFromClient(owner_id));
    // The rule was written on another node at a daily cadence, long before
    // either of these fresh connections existed. No remembered session alias.
    var old_host_buf: [cloak.max_cloak_len]u8 = undefined;
    const old_host = try cloak.cloakOpaqueEpochV4(&old_host_buf, &server.config.cloak_key.?, "203.0.113.9", 3, 86400, .{});
    var rule_buf: [256]u8 = undefined;
    const mask = try std.fmt.bufPrint(&rule_buf, "*!*@{s}", .{old_host});
    var mode_buf: [512]u8 = undefined;
    var parsed = try irc_line.parseLine(try std.fmt.bufPrint(&mode_buf, "MODE #continuity +b {s}", .{mask}));
    try server.handleMode(owner_id, owner, &parsed);
    try std.testing.expectEqual(@as(usize, 1), server.world.bansOf("#continuity").?.len);
    const target_id = try addTestLocalClient(server, "Reconnected", null);
    const target = server.connFor(target_id).?;
    target.session.registration.registered = true;
    server.applyAcceptedAddress(target, .{ .ipv4 = .{ 203, 0, 113, 9 } });
    const neighbor_id = try addTestLocalClient(server, "Neighbor", null);
    const neighbor = server.connFor(neighbor_id).?;
    neighbor.session.registration.registered = true;
    server.applyAcceptedAddress(neighbor, .{ .ipv4 = .{ 203, 0, 113, 10 } });
    try std.testing.expect(!std.mem.eql(u8, old_host, target.session.host()));
    try std.testing.expect(try server.joinDenied(target, target_id, "#continuity", null, true));
    try std.testing.expect(!try server.joinDenied(neighbor, neighbor_id, "#continuity", null, true));
    _ = try server.world.join("#continuity", worldIdFromClient(target_id));
    try std.testing.expectEqual(.deny, try server.channelSpeechGate(target_id, target, "#continuity", "#continuity", "blocked", false, 0, true));
    // The original rule bytes remain the durable policy identity.
    try std.testing.expectEqualStrings(mask, server.world.bansOf("#continuity").?[0].mask);
    parsed = try irc_line.parseLine(try std.fmt.bufPrint(&mode_buf, "MODE #continuity +e {s}", .{mask}));
    try server.handleMode(owner_id, owner, &parsed);
    try std.testing.expect(!try server.joinDenied(target, target_id, "#continuity", null, true));
    try std.testing.expectEqual(.allow, try server.channelSpeechGate(target_id, target, "#continuity", "#continuity", "excepted", false, 0, true));
    _ = try server.world.removeExempt("#continuity", mask);
    _ = try server.world.removeBan("#continuity", mask);
    parsed = try irc_line.parseLine(try std.fmt.bufPrint(&mode_buf, "MODE #continuity +Z {s}", .{mask}));
    try server.handleMode(owner_id, owner, &parsed);
    try std.testing.expectEqual(.deny, try server.channelSpeechGate(target_id, target, "#continuity", "#continuity", "quiet", false, 0, true));
    parsed = try irc_line.parseLine(try std.fmt.bufPrint(&mode_buf, "MODE #continuity +I {s}", .{mask}));
    try server.handleMode(owner_id, owner, &parsed);
    _ = try server.world.setChannelFlag("#continuity", .invite_only, true);
    try std.testing.expect(!try server.joinDenied(target, target_id, "#continuity", null, true));
    try std.testing.expect(try server.joinDenied(neighbor, neighbor_id, "#continuity", null, true));
    // An explicit persona and an account retain ordinary visible-host policy.
    target.session.setVisibleHost("persona.example");
    try std.testing.expect(server.cloakMatchContext(target) == null);
    server.applyVisibleHost(target);
    target.session.loginAs("registered");
    try std.testing.expect(server.cloakMatchContext(target) == null);
}

test "cloak continuity: ACCESS SACCESS AKICK and WARD preserve original same-address scope after checkpoint" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    const server = createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    server.config.cloak_key = cloak.SecretKey.init(@as([cloak.key_len]u8, @splat(0x64)));
    server.config.cloak_anon_epoch_secs = 14 * 24 * 60 * 60;
    var old_host_buf: [cloak.max_cloak_len]u8 = undefined;
    const old_host = try cloak.cloakOpaqueEpochV4(&old_host_buf, &server.config.cloak_key.?, "198.51.100.9", 1, 86400, .{});
    var mask_buf: [256]u8 = undefined;
    const mask = try std.fmt.bufPrint(&mask_buf, "Returner!*@{s}", .{old_host});
    try server.access.add("#persisted", .host, mask, "Owner", null);
    try server.saccess.add(.{ .entry_type = .deny, .mask = mask });
    try server.chan_akick.add("#persisted", mask, "original reason", "Owner", 1, null);
    try server.warden.add(.{ .match = .mask, .pattern = mask, .action = .expel, .reason = "original reason", .set_by = "Owner" });
    // Run the actual strict Helix decoders, then enforce the restored stores
    // against a new attachment with no pre-rotation runtime state.
    const access_wire = try access_checkpoint.encode(allocator, &server.access);
    defer allocator.free(access_wire);
    const restored_access = try access_checkpoint.decode(allocator, access_wire);
    server.access.deinit();
    server.access = restored_access;
    const saccess_wire = try saccess_checkpoint.encode(allocator, &server.saccess);
    defer allocator.free(saccess_wire);
    const restored_saccess = try saccess_checkpoint.decodeOwned(allocator, saccess_wire);
    server.saccess.deinit();
    server.saccess = restored_saccess;
    const akick_wire = try akick_checkpoint.encode(allocator, &server.chan_akick);
    defer allocator.free(akick_wire);
    const restored_akick = try akick_checkpoint.decode(allocator, akick_wire);
    server.chan_akick.deinit();
    server.chan_akick = restored_akick;
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(allocator);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| allocator.free(blob);
        blobs.deinit(allocator);
    }
    try appendCurrentMandatoryUpgradeStateForTest(server, &pieces, &blobs);
    const successor = try createTestServer(allocator, server.config);
    defer {
        successor.deinit();
        allocator.destroy(successor);
    }
    _ = try adoptUpgradePiecesForTest(successor, pieces.items, "onyx-test-cloak-continuity");
    server_mod.current_reactor = &successor.reactors[0];
    const id = try addTestLocalClient(successor, "Returner", null);
    const conn = successor.connFor(id).?;
    conn.session.registration.registered = true;
    successor.applyAcceptedAddress(conn, .{ .ipv4 = .{ 198, 51, 100, 9 } });
    try std.testing.expectEqual(ircx_access_store.Level.host, (try successor.ircxAccessJoinEntry("#persisted", conn)).?.level);
    try std.testing.expect(try successor.akickDenied(conn, "#persisted", null, true));
    try std.testing.expect(successor.wardMatch(conn) != null);
    try std.testing.expect(try successor.enforceServerAccess(conn));
    conn.closing = false;
    successor.applyAcceptedAddress(conn, .{ .ipv4 = .{ 198, 51, 100, 10 } });
    try std.testing.expect((try successor.ircxAccessJoinEntry("#persisted", conn)) == null);
    try std.testing.expect(!try successor.akickDenied(conn, "#persisted", null, true));
    try std.testing.expect(successor.wardMatch(conn) == null);
    try std.testing.expect(!try successor.enforceServerAccess(conn));
    // A matching IP cannot broaden the original nick restriction.
    try conn.session.setNick("Different");
    successor.applyAcceptedAddress(conn, .{ .ipv4 = .{ 198, 51, 100, 9 } });
    try std.testing.expect((try successor.ircxAccessJoinEntry("#persisted", conn)) == null);
    try std.testing.expect(!try successor.akickDenied(conn, "#persisted", null, true));
    try std.testing.expect(successor.wardMatch(conn) == null);
    try std.testing.expect(!try successor.enforceServerAccess(conn));
}

test "cloak continuity: every Helix policy allocation failure keeps all four live stores byte exact" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    const Image = struct {
        fn take(a: std.mem.Allocator, server: *Server) ![4][]u8 {
            const access = try access_checkpoint.encode(a, &server.access);
            errdefer a.free(access);
            const saccess = try saccess_checkpoint.encode(a, &server.saccess);
            errdefer a.free(saccess);
            const akick = try akick_checkpoint.encode(a, &server.chan_akick);
            errdefer a.free(akick);
            const ward = try ward_checkpoint.encode(a, &server.warden);
            return .{ access, saccess, akick, ward };
        }
        fn release(a: std.mem.Allocator, bytes: [4][]u8) void {
            for (bytes) |row| a.free(row);
        }
        fn seed(server: *Server, mask: []const u8) !void {
            try server.access.add("#policy", .host, mask, "Owner", null);
            try server.saccess.add(.{ .entry_type = .deny, .mask = mask });
            try server.chan_akick.add("#policy", mask, "reason", "Owner", 1, null);
            try server.warden.add(.{ .match = .mask, .pattern = mask, .action = .expel, .reason = "reason", .set_by = "Owner" });
        }
    };
    const source = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0 });
    defer {
        source.deinit();
        allocator.destroy(source);
    }
    try Image.seed(source, "new!*@accepted.example");
    const expected = try Image.take(allocator, source);
    defer Image.release(allocator, expected);
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(allocator);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| allocator.free(blob);
        blobs.deinit(allocator);
    }
    try appendCurrentMandatoryUpgradeStateForTest(source, &pieces, &blobs);
    var index: usize = 0;
    while (true) : (index += 1) {
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = index });
        const successor = try createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0 });
        defer {
            successor.deinit();
            allocator.destroy(successor);
        }
        try Image.seed(successor, "keep!*@original.example");
        const before = try Image.take(allocator, successor);
        defer Image.release(allocator, before);
        successor.allocator = failing.allocator();
        const attempt = adoptUpgradePiecesForTest(successor, pieces.items, "onyx-test-cloak-policy-oom");
        successor.allocator = allocator;
        const after = try Image.take(allocator, successor);
        defer Image.release(allocator, after);
        if (attempt) |_| {
            // Stop only after the first normal success beyond the last injected
            // failure, proving both exhaustive rollback and successful retry.
            try std.testing.expect(!failing.has_induced_failure);
            for (expected, after) |want, got| try std.testing.expectEqualSlices(u8, want, got);
            try std.testing.expect(index > 4);
            break;
        } else |err| {
            try std.testing.expect(err == error.InvalidInheritedHandoff or err == error.OutOfMemory);
            try std.testing.expect(failing.has_induced_failure);
            for (before, after) |want, got| try std.testing.expectEqualSlices(u8, want, got);
        }
    }
}

test "cloak continuity: remote historical matching binds private address to origin prefix and account" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server.config.cloak_key = cloak.SecretKey.init(@as([cloak.key_len]u8, @splat(0x66)));
    server.config.cloak_anon_epoch_secs = 1209600;
    const owner_id = try addTestLocalClient(server, "Owner", null);
    _ = try server.world.join("#remote", worldIdFromClient(owner_id));
    var old_buf: [cloak.max_cloak_len]u8 = undefined;
    const old = try cloak.cloakOpaqueEpochV4(&old_buf, &server.config.cloak_key.?, "203.0.113.9", 1, 86400, .{});
    var mask_buf: [256]u8 = undefined;
    const mask = try std.fmt.bufPrint(&mask_buf, "Remote!r@{s}", .{old});
    _ = try server.world.addBan("#remote", mask, "Owner", 1);
    var current_buf: [cloak.max_cloak_len]u8 = undefined;
    const current = try cloak.cloakOpaqueEpochV4(&current_buf, &server.config.cloak_key.?, "203.0.113.9", 40, 1209600, .{});
    var prefix_buf: [512]u8 = undefined;
    const prefix = try std.fmt.bufPrint(&prefix_buf, "Remote!r@{s}", .{current});
    var member = s2s_peer_mod.MemberInfo{
        .nick = @constCast("Remote"),
        .username = @constCast("r"),
        .host = @constCast(current),
        .realname = @constCast(""),
        .account = @constCast(""),
        .real_host = @constCast("203.0.113.9"),
        .certfp = @constCast(""),
        .node = 99,
        .status = 0,
        .hlc = 1,
    };
    const ctx = server.cloakRemoteMemberContext(member, 99, prefix, "") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(.deny, server.relayChannelSpeechGate("#remote", "Remote", prefix, "", "blocked", false, 0, null, true, ctx));
    // Unknown, plaintext, or unestablished rosters supply no private context.
    try std.testing.expect(server.cloakRemoteContext(99, "Remote", prefix, "") == null);
    try std.testing.expect(server.cloakRemoteMemberContext(member, 100, prefix, "") == null);
    try std.testing.expect(server.cloakRemoteMemberContext(member, 99, "Remote!different@host", "") == null);
    try std.testing.expect(server.cloakRemoteMemberContext(member, 99, prefix, "forged") == null);
    member.real_host = @constCast("");
    try std.testing.expect(server.cloakRemoteMemberContext(member, 99, prefix, "") == null);
    member.real_host = @constCast("203.0.113.10");
    const neighbor_ctx = server.cloakRemoteMemberContext(member, 99, prefix, "") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(.allow, server.relayChannelSpeechGate("#remote", "Remote", prefix, "", "different address", false, 0, null, true, neighbor_ctx));
    member.real_host = @constCast("203.0.113.9");
    member.account = @constCast("registered");
    try std.testing.expect(server.cloakRemoteMemberContext(member, 99, prefix, "registered") == null);
}

test "cloak continuity: secured two-node wire admits speech then enforces an old daily ban after reconnect" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.initWithSeeds(allocator, 0x67, 0x68);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();
    try std.testing.expect(pair.ida.shortId() != pair.idb.shortId());
    try std.testing.expect(pair.a.established() and pair.b.established());
    try std.testing.expect(pair.a.supportsMemberOperInfo() and pair.b.supportsMemberOperInfo());
    const key = cloak.SecretKey.init(@as([cloak.key_len]u8, @splat(0x69)));
    const source = try createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
        .cloak_key = key,
        .cloak_anon_epoch_secs = 1209600,
    });
    defer {
        source.deinit();
        allocator.destroy(source);
    }
    const receiver = try createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.idb.shortId(),
        .node_identity = &pair.idb,
        .crypto_io = std.testing.io,
        .cloak_key = key,
        .cloak_anon_epoch_secs = 1209600,
    });
    defer {
        receiver.deinit();
        allocator.destroy(receiver);
    }
    server_mod.current_reactor = &source.reactors[0];
    const sender_id = try addTestLocalClient(source, "Remote", null);
    const sender = source.connFor(sender_id).?;
    sender.session.registration.registered = true;
    source.applyAcceptedAddress(sender, .{ .ipv4 = .{ 203, 0, 113, 9 } });
    _ = try source.world.join("#wire-cloak", worldIdFromClient(sender_id));
    server_mod.current_reactor = &receiver.reactors[0];
    const observer_id = try addTestLocalClient(receiver, "Observer", null);
    const observer = receiver.connFor(observer_id).?;
    observer.session.registration.registered = true;
    _ = try receiver.world.join("#wire-cloak", worldIdFromClient(observer_id));
    const peer_id = try receiver.rx().clients.alloc(ConnState.init(-1));
    const peer = receiver.connFor(peer_id).?;
    peer.token = try tokenFromId(peer_id);
    peer.overflow_allocator = allocator;
    peer.test_sendq_capture = true;
    peer.s2s_secured = &pair.b;
    peer.s2s_burst_done = true;
    defer peer.s2s_secured = null;
    try pair.a.sendMembership("#wire-cloak", "Remote", 0, 100, true, LinuxServer.membershipIdentityOf(sender), "");
    {
        const wire = try allocator.dupe(u8, pair.a.outbound());
        defer allocator.free(wire);
        pair.a.clearOutbound();
        try std.testing.expect(wire.len != 0);
        try std.testing.expect(std.mem.indexOf(u8, wire, "203.0.113.9") == null);
        receiver.driveS2sSecured(peer, &pair.b, wire);
    }
    try std.testing.expect(!peer.closing);
    const roster = pair.b.findRemoteMember("Remote") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("203.0.113.9", roster.real_host);
    var prefix_buf: ClientPrefixBuffer = undefined;
    const prefix = clientPrefix(sender, &prefix_buf);
    try std.testing.expect(receiver.cloakRemoteContext(pair.ida.shortId(), "Remote", prefix, "") != null);
    var old_host_buf: [cloak.max_cloak_len]u8 = undefined;
    const old_host = try cloak.cloakOpaqueEpochV4(&old_host_buf, &key, "203.0.113.9", 1, 86400, .{});
    var mask_buf: [256]u8 = undefined;
    const mask = try std.fmt.bufPrint(&mask_buf, "*!*@{s}", .{old_host});
    // Deliver > 0 before the ban so a broken transport/home proof cannot make
    // the negative assertion vacuously pass. Then remove the identical rule.
    for (0..3) |phase| {
        if (phase != 0) {
            try pair.a.sendChannelList("#wire-cloak", .ban, mask, "Remote", 86400, 110 + phase, phase == 1);
            const policy_wire = try allocator.dupe(u8, pair.a.outbound());
            defer allocator.free(policy_wire);
            pair.a.clearOutbound();
            receiver.driveS2sSecured(peer, &pair.b, policy_wire);
            try std.testing.expect(!peer.closing);
            try std.testing.expectEqual(@as(usize, if (phase == 1) 1 else 0), receiver.world.bansOf("#wire-cloak").?.len);
        }
        observer.send_len = 0;
        observer.send_offset = 0;
        var pubkey_buf: [message_relay.pubkey_len]u8 = undefined;
        var signature_buf: [message_relay.sig_len]u8 = undefined;
        const message = try buildSignedRelay(&pair.ida.sign_kp, "#wire-cloak", prefix, "wire continuity probe", 200 + phase, &pubkey_buf, &signature_buf);
        try pair.a.sendMessage(message);
        const message_wire = try allocator.dupe(u8, pair.a.outbound());
        defer allocator.free(message_wire);
        pair.a.clearOutbound();
        receiver.driveS2sSecured(peer, &pair.b, message_wire);
        try std.testing.expect(!peer.closing);
        const delivered = countSliceForTest(observer.send_buf[0..observer.send_len], "PRIVMSG #wire-cloak :wire continuity probe");
        try std.testing.expectEqual(@as(usize, if (phase == 1) 0 else 1), delivered);
    }
    try std.testing.expectEqual(@as(u64, 0), receiver.rejected_relay_signatures);
}

test "auth host consistency: REGISTER IDENTIFY and SASL publish the same account host" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "auth-host-consistency.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    const server = try createTestServer(a, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .sasl_checker = .{ .ptr = &services, .verifyFn = AccountCloakPolicyForTest.verifyAccount },
        .allow_plaintext_password_sasl = true,
        .crypto_io = std.testing.io,
        .cloak_account = true,
        .cloak_key = cloak.SecretKey.init(@splat(0x58)),
        .cloak_suffix = "OnYx",
        .cloak_anon_epoch_secs = 2_592_000,
    });
    defer a.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    const observer_id = try AccountCloakPolicyForTest.registered(server, "HostObserver", null);
    const observer = server.connFor(observer_id).?;
    try AccountCloakPolicyForTest.command(server, observer_id, "JOIN #auth-host");
    const register_id = try AccountCloakPolicyForTest.registered(server, "HostRegister", null);
    const registered = server.connFor(register_id).?;
    registered.is_tls = true;
    try AccountCloakPolicyForTest.command(server, register_id, "JOIN #auth-host");
    try std.testing.expect(std.mem.endsWith(u8, registered.session.host(), ".opq4.onyx"));
    resetTestSendQ(observer);
    try AccountCloakPolicyForTest.command(server, register_id, "REGISTER Canonical * :correct horse battery staple");
    try expectContains(registered.send_buf[0..registered.send_len], "REGISTER SUCCESS Canonical");
    try std.testing.expectEqualStrings("canonical", registered.session.account().?);
    try std.testing.expectEqualStrings("canonical.users.onyx", registered.session.host());
    try std.testing.expectEqualStrings("canonical", registered.host_presentation.account());
    try std.testing.expectEqual(host_presentation_snapshot.Source.generated_account, registered.host_presentation.source);
    try expectContains(observer.send_buf[0..observer.send_len], ":HostRegister!account-user@canonical.users.onyx ACCOUNT canonical\r\n");
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, observer.send_buf[0..observer.send_len], " CHGHOST "));

    const identify_id = try AccountCloakPolicyForTest.registered(server, "HostIdentify", null);
    const identified = server.connFor(identify_id).?;
    try AccountCloakPolicyForTest.command(server, identify_id, "JOIN #auth-host");
    resetTestSendQ(observer);
    try AccountCloakPolicyForTest.identify(server, identify_id, "Canonical");
    try std.testing.expectEqualStrings(registered.session.host(), identified.session.host());
    try expectContains(observer.send_buf[0..observer.send_len], ":HostIdentify!account-user@canonical.users.onyx ACCOUNT canonical\r\n");

    const sasl_id = try AccountCloakPolicyForTest.registered(server, "HostSasl", "Canonical");
    const authenticated = server.connFor(sasl_id).?;
    try std.testing.expectEqualStrings(registered.session.host(), authenticated.session.host());
    try std.testing.expectEqualStrings("canonical", authenticated.session.account().?);
    resetTestSendQ(observer);
    try AccountCloakPolicyForTest.identify(server, register_id, "Canonical");
    try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, registered.send_buf[0..registered.send_len], " CHGHOST "));
    try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, observer.send_buf[0..observer.send_len], " CHGHOST "));

    // Rejected registration keeps the anonymous incarnation and publication
    // cursor untouched; no successful account/host event reaches the channel.
    const failed_id = try AccountCloakPolicyForTest.registered(server, "HostRejected", null);
    const failed = server.connFor(failed_id).?;
    failed.is_tls = true;
    try AccountCloakPolicyForTest.command(server, failed_id, "JOIN #auth-host");
    const before_intent = failed.host_presentation;
    const before_revision = failed.whois_profile_revision;
    const before_guest = failed.guest_id;
    var before_buffer: [cloak.max_cloak_len]u8 = undefined;
    const before_host = try std.fmt.bufPrint(&before_buffer, "{s}", .{failed.session.host()});
    resetTestSendQ(observer);
    try AccountCloakPolicyForTest.command(server, failed_id, "REGISTER Canonical * :correct horse battery staple");
    try expectContains(failed.send_buf[0..failed.send_len], "ACCOUNT_EXISTS");
    try std.testing.expect(failed.session.account() == null);
    try std.testing.expectEqualStrings(before_host, failed.session.host());
    try std.testing.expectEqualDeep(before_intent, failed.host_presentation);
    try std.testing.expectEqual(before_revision, failed.whois_profile_revision);
    try std.testing.expectEqualSlices(u8, &before_guest, &failed.guest_id);
    try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, observer.send_buf[0..observer.send_len], " CHGHOST "));
    try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, observer.send_buf[0..observer.send_len], " ACCOUNT "));
}

test "auth host consistency: explicit hosts retain positive account provenance only" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "auth-host-persona.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .account_services = &services, .crypto_io = std.testing.io, .cloak_account = true, .cloak_key = cloak.SecretKey.init(@splat(0x59)) });
    defer a.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    const id = try AccountCloakPolicyForTest.client(server, "PersonaRegister");
    const conn = server.connFor(id).?;
    conn.is_tls = true;
    try AccountCloakPolicyForTest.command(server, id, "REGISTER Canonical * :correct horse battery staple");
    try std.testing.expectEqualStrings("canonical.users.onyx", conn.session.host());
    try reconcileTestOper(&conn.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
    try AccountCloakPolicyForTest.command(server, id, "VHOST staff.control");
    try std.testing.expectEqualStrings("staff.control", conn.session.host());
    try std.testing.expectEqualStrings("canonical", conn.host_presentation.account());
    try std.testing.expectEqual(host_presentation_snapshot.Source.operator, conn.host_presentation.source);
    try AccountCloakPolicyForTest.identify(server, id, "Canonical");
    try std.testing.expectEqualStrings("staff.control", conn.session.host());
    try std.testing.expect(!conn.session.isOper());
    try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, conn.send_buf[0..conn.send_len], " CHGHOST "));

    try server.grantDurablePersona("canonical", "work", "work.control", .granted);
    try AccountCloakPolicyForTest.command(server, id, "VHOST USE work");
    try std.testing.expectEqual(host_presentation_snapshot.Source.persona_granted, conn.host_presentation.source);
    try AccountCloakPolicyForTest.identify(server, id, "Canonical");
    try std.testing.expectEqualStrings("work.control", conn.session.host());
    try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, conn.send_buf[0..conn.send_len], " CHGHOST "));

    try AccountCloakPolicyForTest.command(server, id, "REGISTER Different * :correct horse battery staple");
    try std.testing.expectEqualStrings("different.users.onyx", conn.session.host());
    try std.testing.expectEqualStrings("different", conn.host_presentation.account());
    try std.testing.expectEqual(host_presentation_snapshot.Source.generated_account, conn.host_presentation.source);
}

test "auth host consistency: disabled account cloaks revoke foreign explicit hosts without address disclosure" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "auth-host-disabled.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("Canonical", AccountCloakPolicyForTest.password, &scratch);
    _ = try services.registerAccount("Different", AccountCloakPolicyForTest.password, &scratch);
    const key = cloak.SecretKey.init(@splat(0x5a));
    const server = try createTestServer(a, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .sasl_checker = .{ .ptr = &services, .verifyFn = AccountCloakPolicyForTest.verifyAccount },
        .allow_plaintext_password_sasl = true,
        .crypto_io = std.testing.io,
        .cloak_account = false,
        .cloak_key = key,
        .cloak_anon_epoch_secs = 2_592_000,
    });
    defer a.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    const observer_id = try AccountCloakPolicyForTest.registered(server, "PolicyObserver", null);
    const observer = server.connFor(observer_id).?;
    try AccountCloakPolicyForTest.command(server, observer_id, "JOIN #auth-policy");
    const id = try AccountCloakPolicyForTest.registered(server, "PolicyTransition", "Canonical");
    const conn = server.connFor(id).?;
    try AccountCloakPolicyForTest.command(server, id, "JOIN #auth-policy");
    const reference_id = try AccountCloakPolicyForTest.registered(server, "PolicyReference", "Different");
    const reference = server.connFor(reference_id).?;
    try server.grantDurablePersona("canonical", "work", "work.control", .granted);
    for ([_]enum { keyed, keyless, missing_peer }{ .keyed, .keyless, .missing_peer }) |policy| {
        server.config.cloak_key = if (policy == .keyless) null else key;
        conn.peer_addr = if (policy == .missing_peer) null else .{ .ipv4 = .{ 203, 0, 113, 55 } };
        for ([_]host_presentation_snapshot.Source{ .operator, .persona_granted }) |source| {
            try AccountCloakPolicyForTest.identify(server, id, "Canonical");
            const selected_host = if (source == .operator) "staff.control" else "work.control";
            if (source == .operator) {
                try reconcileTestOper(&conn.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
                try AccountCloakPolicyForTest.command(server, id, "VHOST staff.control");
            } else try AccountCloakPolicyForTest.command(server, id, "VHOST USE work");
            try std.testing.expectEqualStrings(selected_host, conn.session.host());
            try std.testing.expectEqual(source, conn.host_presentation.source);
            try AccountCloakPolicyForTest.identify(server, id, "Canonical");
            try std.testing.expectEqualStrings(selected_host, conn.session.host());
            try std.testing.expectEqualStrings("canonical", conn.host_presentation.account());
            try std.testing.expectEqual(@as(usize, 0), std.mem.count(u8, conn.send_buf[0..conn.send_len], " CHGHOST "));

            resetTestSendQ(observer);
            try AccountCloakPolicyForTest.identify(server, id, "Different");
            const expected = if (policy == .keyed) reference.session.host() else "hidden.opq.onyx";
            try std.testing.expectEqualStrings(expected, conn.session.host());
            try std.testing.expectEqual(host_presentation_snapshot.Source.generated_address, conn.host_presentation.source);
            try std.testing.expectEqualStrings("", conn.host_presentation.account());
            try std.testing.expect(conn.host_presentation.bound);
            try std.testing.expect(std.mem.indexOf(u8, conn.session.host(), "203.0.113.55") == null);
            try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, observer.send_buf[0..observer.send_len], " CHGHOST "));
            var expected_buf: [512]u8 = undefined;
            const account_line = try std.fmt.bufPrint(&expected_buf, ":PolicyTransition!account-user@{s} ACCOUNT different\r\n", .{expected});
            try expectContains(observer.send_buf[0..observer.send_len], account_line);
            try AccountCloakPolicyForTest.command(server, observer_id, "WHOIS PolicyTransition");
            const whois_host = try std.fmt.bufPrint(&expected_buf, " PolicyTransition account-user {s} ", .{expected});
            try expectContains(observer.send_buf[0..observer.send_len], whois_host);
        }
    }
}

test "cloak account admission: Services punctuation and full-length names isolate actual SACCESS positive grants" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    defer server_mod.current_reactor = null;
    const prefix = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const pairs = [_]struct { first: []const u8, second: []const u8, same_account: bool = false }{
        .{ .first = "_", .second = "." },                       .{ .first = ".", .second = "-" },                                           .{ .first = "-", .second = "_" },
        .{ .first = prefix ++ "01", .second = prefix ++ "02" }, .{ .first = "CaseAccount", .second = "caseaccount", .same_account = true },
    };
    try std.testing.expectEqual(@as(usize, 32), pairs[3].first.len);
    try std.testing.expectEqualStrings(pairs[3].first[0..30], pairs[3].second[0..30]);
    for (pairs) |case| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var store = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "account-cloak-grant.wal");
        defer store.deinit();
        var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
        var scratch: [1024]u8 = undefined;
        _ = try services.registerAccount(case.first, AccountCloakPolicyForTest.password, &scratch);
        if (!case.same_account) _ = try services.registerAccount(case.second, AccountCloakPolicyForTest.password, &scratch);
        // Prove Services accepts both identities (case-only spelling is one
        // canonical account), without constructing an alternate login source.
        _ = try services.identifyAccount(case.first, AccountCloakPolicyForTest.password);
        _ = try services.identifyAccount(case.second, AccountCloakPolicyForTest.password);
        const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .account_services = &services, .crypto_io = std.testing.io, .cloak_key = cloak.SecretKey.init(@splat(0x55)), .cloak_suffix = "OnYx", .cloak_account = true, .cloak_anon_epoch_secs = 86400 });
        defer a.destroy(server);
        defer server.deinit();
        server_mod.current_reactor = &server.reactors[0];
        const owner_id = try AccountCloakPolicyForTest.client(server, "GrantOwner");
        const other_id = try AccountCloakPolicyForTest.client(server, "OtherAccount");
        const admin_id = try AccountCloakPolicyForTest.client(server, "PolicyAdmin");
        try reconcileTestOper(&server.connFor(admin_id).?.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
        try AccountCloakPolicyForTest.identify(server, owner_id, case.first);
        try AccountCloakPolicyForTest.identify(server, other_id, case.second);
        const owner = server.connFor(owner_id).?;
        const other = server.connFor(other_id).?;
        try std.testing.expectEqualStrings(owner.session.realHost(), other.session.realHost());
        try AccountCloakPolicyForTest.grant(server, admin_id, owner.session.host());
        server.world.lockWrite();
        defer server.world.unlockWrite();
        // Check actual privilege isolation BEFORE any host-string/encoder
        // assertion: old punctuation fallthrough incorrectly grants both.
        try std.testing.expect(!try server.enforceServerAccess(owner));
        try std.testing.expectEqual(!case.same_account, try server.enforceServerAccess(other));
        try std.testing.expect(!owner.closing);
        try std.testing.expectEqual(!case.same_account, other.closing);
        var expected_owner: [cloak.max_cloak_len]u8 = undefined;
        var expected_other: [cloak.max_cloak_len]u8 = undefined;
        try std.testing.expectEqualStrings(try cloak.cloakAccount(&expected_owner, case.first, "OnYx"), owner.session.host());
        try std.testing.expectEqualStrings(try cloak.cloakAccount(&expected_other, case.second, "OnYx"), other.session.host());
        try std.testing.expectEqual(case.same_account, std.mem.eql(u8, owner.session.host(), other.session.host()));
        // Registration/address refresh takes the other production cloak caller
        // and must preserve exactly the same accepted account-derived host.
        server.applyVisibleHost(owner);
        try std.testing.expectEqualStrings(try cloak.cloakAccount(&expected_owner, case.first, "OnYx"), owner.session.host());
    }
}

test "cloak account admission: IDENTIFY canonical to punctuation replaces host and retires old SACCESS privilege" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "account-cloak-replace.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("Canonical", AccountCloakPolicyForTest.password, &scratch);
    _ = try services.registerAccount("_", AccountCloakPolicyForTest.password, &scratch);
    const server = try createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .account_services = &services, .crypto_io = std.testing.io, .cloak_key = cloak.SecretKey.init(@splat(0x56)), .cloak_suffix = "OnYx", .cloak_account = true });
    defer a.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    const id = try AccountCloakPolicyForTest.client(server, "SwitchingAccount");
    const sibling_id = try AccountCloakPolicyForTest.client(server, "CanonicalSibling");
    const admin_id = try AccountCloakPolicyForTest.client(server, "PolicyAdmin");
    try reconcileTestOper(&server.connFor(admin_id).?.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
    try AccountCloakPolicyForTest.identify(server, id, "Canonical");
    try AccountCloakPolicyForTest.identify(server, sibling_id, "Canonical");
    const conn = server.connFor(id).?;
    const sibling = server.connFor(sibling_id).?;
    const prior_host = try a.dupe(u8, conn.session.host());
    defer a.free(prior_host);
    try AccountCloakPolicyForTest.grant(server, admin_id, prior_host);
    server.world.lockWrite();
    try std.testing.expect(!try server.enforceServerAccess(conn));
    try std.testing.expect(!try server.enforceServerAccess(sibling));
    server.world.unlockWrite();
    try AccountCloakPolicyForTest.identify(server, id, "_");
    server.world.lockWrite();
    defer server.world.unlockWrite();
    // The old account's exact GRANT must stop applying after real account
    // replacement, while its independently attached sibling remains allowed.
    try std.testing.expect(try server.enforceServerAccess(conn));
    try std.testing.expect(!try server.enforceServerAccess(sibling));
    try std.testing.expect(conn.closing and !sibling.closing);
    try std.testing.expectEqualStrings(prior_host, sibling.session.host());
    var expected_buffer: [cloak.max_cloak_len]u8 = undefined;
    const expected = try cloak.cloakAccount(&expected_buffer, "_", "OnYx");
    try std.testing.expectEqualStrings(expected, conn.session.host());
    try std.testing.expect(!std.mem.eql(u8, prior_host, conn.session.host()));
    try expectContains(conn.send_buf[0..conn.send_len], " CHGHOST account-user ");
    try std.testing.expectEqualStrings("_", conn.session.account().?);
}

test "cloak continuity: explicit personas cannot impersonate generated hosts and OFF keeps the address private" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    const server = try createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .cloak_key = cloak.SecretKey.init(@as([cloak.key_len]u8, @splat(0x6a))),
        .cloak_suffix = "OnYx",
        .cloak_anon_epoch_secs = 1209600,
        .cloak_account = true,
    });
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    const id = try addTestLocalClient(server, "Oper", null);
    const conn = server.connFor(id).?;
    conn.session.registration.registered = true;
    conn.session.addCap(.chghost);
    try reconcileTestOper(&conn.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
    server.applyAcceptedAddress(conn, .{ .ipv4 = .{ 203, 0, 113, 9 } });
    var parsed = try irc_line.parseLine("VHOST staff.example");
    try server.handleVhost(id, conn, &parsed);
    try std.testing.expectEqualStrings("staff.example", conn.session.host());
    server.last_anon_cloak_epoch = 0;
    server.rotateDueAnonCloaks();
    try std.testing.expectEqualStrings("staff.example", conn.session.host());
    for ([_][]const u8{ "staff.opq4.onyx", "staff.OPQ4.ONYX", "staff.opq.onyx", "staff.ip.onyx", "staff.ip6.onyx" }) |host| {
        var line_buf: [256]u8 = undefined;
        parsed = try irc_line.parseLine(try std.fmt.bufPrint(&line_buf, "VHOST {s}", .{host}));
        try server.handleVhost(id, conn, &parsed);
        try std.testing.expectEqualStrings("staff.example", conn.session.host());
        try std.testing.expectError(error.ReservedCloakHost, server.grantDurablePersona("kain", "forged", host, .granted));
    }
    conn.session.logout();
    try server.handleVhostOff(id, conn);
    try std.testing.expect(std.mem.endsWith(u8, conn.session.host(), ".opq4.onyx"));
    try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], "203.0.113.9") == null);
    try expectContains(conn.send_buf[0..conn.send_len], "staff.example CHGHOST");
    conn.session.loginAs("kain");
    conn.session.setVisibleHost("staff.example");
    try server.handleVhostOff(id, conn);
    try std.testing.expectEqualStrings("kain.users.onyx", conn.session.host());
}

test "cloak continuity: stale self-claimed personas cannot revive another account host through USE or fanout" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    const server = try createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .cloak_key = cloak.SecretKey.init(@as([cloak.key_len]u8, @splat(0x6b))),
        .cloak_anon_epoch_secs = 1209600,
        .cloak_account = true,
    });
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];
    const id = try addTestLocalClient(server, "Claimant", "alice_foo");
    const conn = server.connFor(id).?;
    conn.session.registration.registered = true;
    server.applyAcceptedAddress(conn, .{ .ipv4 = .{ 203, 0, 113, 9 } });
    var host_buf: [cloak.max_cloak_len]u8 = undefined;
    const own_host = try cloak.cloakAccount(&host_buf, "alice_foo", "onyx");
    try server.guises.grant("alice_foo", "legacy", own_host, .claimed, 1);
    // Model a stale pre-fix in-memory/durable persona without relaxing current
    // Registry.grant validation. Keep the fixture's owned allocation exact.
    const personas = @constCast(server.guises.personas("alice_foo"));
    const legacy = try allocator.dupe(u8, "alice-foo.users.onyx");
    allocator.free(personas[0].host);
    personas[0].host = legacy;
    var parsed = try irc_line.parseLine("VHOST USE legacy");
    try server.handleVhost(id, conn, &parsed);
    try std.testing.expectEqualStrings(own_host, conn.session.host());
    try expectContains(conn.send_buf[0..conn.send_len], "HOST_NOT_YOURS");
    try std.testing.expect(!server.claimedPersonaAllowsHost("alice_foo", legacy));
    try std.testing.expect(!server.applyVhostToAccount("alice_foo", legacy));
    try std.testing.expectError(error.NotYours, server.applyVhostLine(id, conn, legacy));
    // An independent explicit operator grant retains its intended authority.
    try server.grantDurablePersona("alice_foo", "operator", legacy, .granted);
    try std.testing.expect(server.claimedPersonaAllowsHost("alice_foo", legacy));
    try std.testing.expect(server.applyVhostToAccount("alice_foo", legacy));
    try std.testing.expectEqualStrings(legacy, conn.session.host());
    // Selecting the invalid self-claim itself still requires its own provenance.
    try server.handleVhost(id, conn, &parsed);
    try std.testing.expectEqualStrings(legacy, conn.session.host());
}

test "cloak continuity: mapped PROXY v1 and v2 share the direct IPv4 policy identity" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server.config.cloak_key = cloak.SecretKey.init(@as([cloak.key_len]u8, @splat(0x65)));
    server.config.cloak_anon_epoch_secs = 1209600;
    var direct = ConnState.init(-1);
    server.applyAcceptedAddress(&direct, .{ .ipv4 = .{ 203, 0, 113, 9 } });
    const mapped: [16]u8 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 203, 0, 113, 9 };
    const header = proxy_protocol.Header{ .family = .tcp6, .src_ip = mapped, .dst_ip = mapped, .src_port = 1000, .dst_port = 6680 };
    var wire_buf: [256]u8 = undefined;
    const v1 = try proxy_protocol.parse(try proxy_protocol.buildV1(&wire_buf, header));
    var via_v1 = ConnState.init(-1);
    server.applyAcceptedAddress(&via_v1, LinuxServer.proxyHeaderAddress(v1.header).?);
    const v2 = try proxy_protocol.parse(try proxy_protocol.buildV2(&wire_buf, header));
    var via_v2 = ConnState.init(-1);
    server.applyAcceptedAddress(&via_v2, LinuxServer.proxyHeaderAddress(v2.header).?);
    for ([_]*const ConnState{ &via_v1, &via_v2 }) |conn| {
        try std.testing.expect(conn.peer_addr.? == .ipv4);
        try std.testing.expectEqualStrings(direct.session.realHost(), conn.session.realHost());
        try std.testing.expectEqualStrings(direct.session.host(), conn.session.host());
    }
    server.config.cloak_suffix = "invalid\r\n203.0.113.9";
    server.applyAcceptedAddress(&direct, .{ .ipv4 = .{ 203, 0, 113, 9 } });
    try std.testing.expectEqualStrings("hidden.opq.onyx", direct.session.host());
}

// Build a relay PRIVMSG signed by `kp`, stamping the carried pubkey/sig into the
// caller-owned `pk_buf`/`sig_buf` (which must outlive any deliverRelay call). The
// `origin_node` is the self-certified short id of `kp`, so a receiver's
// `originShortId(pubkey) == origin_node` invariant holds.
fn buildSignedRelay(
    kp: *const sign_mod.KeyPair,
    target: []const u8,
    source_prefix: []const u8,
    text: []const u8,
    hlc: u64,
    pk_buf: *[message_relay.pubkey_len]u8,
    sig_buf: *[message_relay.sig_len]u8,
) !message_relay.RelayMessage {
    var msg = message_relay.RelayMessage{
        .verb = .privmsg,
        .target = target,
        .source_nick = "Remote",
        .source_prefix = source_prefix,
        .account = "",
        .tags = "",
        .text = text,
        .origin_node = message_relay.originShortId(kp.public_key),
        .hlc = hlc,
    };
    const transcript = try message_relay.originTranscript(std.testing.allocator, msg);
    defer std.testing.allocator.free(transcript);
    try message_relay.signInPlace(&msg, kp, transcript, pk_buf, sig_buf);
    return msg;
}

fn initServerTestUnsignedPeer(
    state: *s2s_peer_mod.ChannelCrdt,
    now_ms: *u64,
    local_node: u64,
    remote_node: u64,
    epoch_ms: u64,
    name: []const u8,
) !s2s_peer_mod.S2sPeer {
    return s2s_peer_mod.S2sPeer.init(.{
        .allocator = std.testing.allocator,
        .state = state,
        .clock = .{ .ptr = now_ms, .now_fn = serverPeerTestNow },
        .local_node_id = local_node,
        .remote_node_id = remote_node,
        .local_epoch_ms = epoch_ms,
        .server_name = name,
        .description = "unsigned server integration test",
        .config = .{ .require_signed_frames = false },
    });
}

test "deliverRelay accepts a correctly signed origin message" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const target_id = try addTestLocalClient(&server, "Target", "targetacct");
        const target = server.connFor(target_id).?;

        var kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x21)));
        defer kp.deinit();
        var relay_peer: s2s_link.S2sLink = undefined;
        try addTestRelayHomes(&server, &relay_peer, message_relay.originShortId(kp.public_key), &.{"Remote"});
        defer relay_peer.deinit();
        var pk_buf: [message_relay.pubkey_len]u8 = undefined;
        var sig_buf: [message_relay.sig_len]u8 = undefined;
        const msg = try buildSignedRelay(&kp, "Target", "Remote!r@elsewhere", "signed and delivered", 1, &pk_buf, &sig_buf);

        server.deliverRelay(msg);
        try expectContains(target.send_buf[0..target.send_len], ":Remote!r@elsewhere PRIVMSG Target :signed and delivered\r\n");
        try std.testing.expectEqual(@as(u64, 0), server.rejected_relay_signatures);
    } else return error.SkipZigTest;
}

test "E5E1 session replica residence rejects downgrade without widening exact token authority" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var local_ident = try node_identity.fromSeed(@as([32]u8, @splat(0x35)), "session-downgrade-local");
    defer local_ident.deinit();
    var remote_a = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x36)));
    defer remote_a.deinit();
    var remote_b = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x37)));
    defer remote_b.deinit();
    const remote_a_node = message_relay.originShortId(remote_a.public_key);

    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = local_ident.shortId(),
        .node_identity = &local_ident,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const LinkStub = struct {
        negotiated_v2: bool,
        pub fn supportsSessionReplicaV2(self: *const @This()) bool {
            return self.negotiated_v2;
        }
    };
    const DeltaStub = struct {
        const Kind = enum { joined, parted, status, ghost_reclaim, identity };
        channel: []const u8,
        nick: []const u8,
        username: []const u8 = "u",
        host: []const u8 = "remote.test",
        account: []const u8,
        kind: Kind = .joined,
        status: u4 = 0,
    };
    var downgraded = LinkStub{ .negotiated_v2 = false };
    var negotiated = LinkStub{ .negotiated_v2 = true };

    // T1 exists only in the signed Store. The live local same-identity row is a
    // distinct T2 decoy, so neither negotiated collision trust nor a downgrade
    // may turn T1 authority into mutation of T2.
    const decoy_id = try addTestLocalClient(&server, "Rowless", "rowless-acct");
    const decoy_token = server.sessions.resumeHandleForClient("rowless-acct", monitorIdFromClient(decoy_id)).?.token;
    const rowless_t1: session_migrate.Token = @splat(0xD1);
    try std.testing.expect(!std.crypto.timing_safe.eql(session_migrate.Token, decoy_token, rowless_t1));
    try applyTestRemoteSessionReplica(&server, &remote_a, rowless_t1, "rowless-acct", "Rowless", 1);
    try std.testing.expectEqual(
        s2s_link.S2sLink.ResidenceDecision.untrusted,
        LinuxServer.residenceTrusted(&server, "rowless-acct", "Rowless", remote_a_node, true),
    );
    try std.testing.expectEqual(
        s2s_link.S2sLink.ResidenceDecision.reject,
        LinuxServer.residenceTrusted(&server, "ROWLESS-ACCT", "rOwLeSs", remote_a_node, false),
    );
    try std.testing.expectEqual(
        s2s_link.S2sLink.ResidenceDecision.reject,
        LinuxServer.residenceTrusted(&server, "attacker-acct", "ROWLESS", remote_a_node, false),
    );
    const rowless_change = DeltaStub{ .channel = "#downgrade", .nick = "rOwLeSs", .account = "ROWLESS-ACCT" };
    try std.testing.expect(!server.foldLegacySessionMembership(&downgraded, &rowless_change, "remote.test"));
    try std.testing.expect(!server.world.isMember("#downgrade", worldIdFromClient(decoy_id)));
    try std.testing.expect(!server.shouldFoldLegacySessionMembership(&negotiated, &rowless_change));

    // A second live token from another end-to-end origin remains fail-closed;
    // the hop carrying the token-less sidecar need not be either Store origin.
    const rowless_t3: session_migrate.Token = @splat(0xD3);
    try applyTestRemoteSessionReplica(&server, &remote_b, rowless_t3, "rowless-acct", "Rowless", 2);
    try std.testing.expect(!server.shouldFoldLegacySessionMembership(&downgraded, &rowless_change));

    // With no retained v2 authority, the rolling legacy fold still applies.
    const legacy_id = try addTestLocalClient(&server, "Legacy", "legacy-acct");
    const legacy_change = DeltaStub{ .channel = "#legacy", .nick = "Legacy", .account = "legacy-acct" };
    try std.testing.expectEqual(
        s2s_link.S2sLink.ResidenceDecision.untrusted,
        LinuxServer.residenceTrusted(&server, "legacy-acct", "Legacy", remote_a_node, false),
    );
    try std.testing.expect(server.foldLegacySessionMembership(&downgraded, &legacy_change, "remote.test"));
    try std.testing.expect(server.world.isMember("#legacy", worldIdFromClient(legacy_id)));

    // Portability belongs to the exact token group. Issuing it through one row
    // makes every same-token semantic resume handle portable; a different-token
    // same-identity decoy remains untrusted.
    const owner_id = try addTestLocalClient(&server, "Owner", "owner-acct");
    const sibling_id = try addTestLocalClient(&server, "Sibling", "owner-acct");
    const owner_token = server.sessions.resumeHandleForClient("owner-acct", monitorIdFromClient(owner_id)).?.token;
    try std.testing.expect(server.sessions.adoptTokenGroup("owner-acct", monitorIdFromClient(sibling_id), owner_token, true));
    try std.testing.expect(server.sessions.resumeHandleForClient("owner-acct", monitorIdFromClient(owner_id)).?.portable);
    try std.testing.expect(server.sessions.resumeHandleForClient("owner-acct", monitorIdFromClient(sibling_id)).?.portable);
    try applyTestRemoteSessionReplica(&server, &remote_a, owner_token, "owner-acct", "Owner", 3);
    try std.testing.expect(server.sessionReplicaResidenceTrusted("owner-acct", "Owner", remote_a_node));
    try std.testing.expectEqual(
        s2s_link.S2sLink.ResidenceDecision.trusted,
        LinuxServer.residenceTrusted(&server, "owner-acct", "Owner", remote_a_node, true),
    );
    try std.testing.expectEqual(
        s2s_link.S2sLink.ResidenceDecision.reject,
        LinuxServer.residenceTrusted(&server, "", "Owner", remote_a_node, true),
    );
    try std.testing.expectEqual(
        s2s_link.S2sLink.ResidenceDecision.reject,
        LinuxServer.residenceTrusted(&server, "attacker-acct", "Owner", remote_a_node, true),
    );

    const owner_decoy_id = try addTestLocalClient(&server, "OwnerDecoy", "owner-acct");
    const owner_decoy = server.connFor(owner_decoy_id).?;
    server.world.unregisterNick(worldIdFromClient(owner_decoy_id));
    try owner_decoy.session.setNick("Owner");
    try std.testing.expect(server.sessions.markPortableResumeIssued("owner-acct", monitorIdFromClient(owner_decoy_id)));
    server.world.unregisterNick(worldIdFromClient(owner_id));
    try server.world.registerNick("Owner", worldIdFromClient(owner_decoy_id));
    try std.testing.expect(!server.sessionReplicaResidenceTrusted("owner-acct", "Owner", remote_a_node));
}

test "signed peer ingest uses Store residence decisions for downgrade and v2 rowless sidecars" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var local_ident = try node_identity.fromSeed(@as([32]u8, @splat(0x38)), "peer-residence-local");
    defer local_ident.deinit();
    var evidence_kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x39)));
    defer evidence_kp.deinit();
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = local_ident.shortId(),
        .node_identity = &local_ident,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const decoy_id = try addTestLocalClient(&server, "Rowless", "rowless-acct");
    const decoy_token = server.sessions.resumeHandleForClient("rowless-acct", monitorIdFromClient(decoy_id)).?.token;
    const rowless_token: session_migrate.Token = @splat(0xE1);
    try std.testing.expect(!std.crypto.timing_safe.eql(session_migrate.Token, decoy_token, rowless_token));
    try applyTestRemoteSessionReplica(&server, &evidence_kp, rowless_token, "rowless-acct", "Rowless", 1);

    var now_ms: u64 = 10;
    var old_sender_state = s2s_peer_mod.ChannelCrdt.init(allocator, 0xA1);
    defer old_sender_state.deinit();
    var old_receiver_state = s2s_peer_mod.ChannelCrdt.init(allocator, 0xA2);
    defer old_receiver_state.deinit();
    const old_sender_kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x3A)));
    const old_receiver_kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x3B)));
    const old_sender_node = message_relay.originShortId(old_sender_kp.public_key);
    const old_receiver_node = message_relay.originShortId(old_receiver_kp.public_key);
    var old_sender = try initServerTestPeer(&old_sender_state, &now_ms, old_sender_kp, old_receiver_node, 1000, "old-sender.test", false);
    defer old_sender.deinit();
    var old_receiver = try initServerTestPeer(&old_receiver_state, &now_ms, old_receiver_kp, old_sender_node, 2000, "old-receiver.test", false);
    defer old_receiver.deinit();
    old_receiver.setResidenceVerifier(server.residenceVerifier());
    var old_to_receiver = ServerPeerTestBuffer{};
    defer old_to_receiver.deinit();
    var old_to_sender = ServerPeerTestBuffer{};
    defer old_to_sender.deinit();
    try old_sender.startHandshake(old_to_receiver.sink());
    try old_receiver.startHandshake(old_to_sender.sink());
    try pumpServerTestPeers(&old_sender, &old_receiver, &old_to_receiver, &old_to_sender, now_ms, 0x3A0);
    try std.testing.expect(!old_receiver.supportsSessionReplicaV2());

    // The real server callback observes rowless T1 authority while the only local
    // same-identity row bears T2. A signed non-v2 JOIN is rejected before routing,
    // so it creates no UID phantom, delta, or NAMES roster entry.
    try old_sender.sendMembership(old_to_receiver.sink(), "#downgrade", "rOwLeSs", 0, 200, true, .{
        .username = "u",
        .realname = "r",
        .host = "old.test",
        .account = "attacker-acct",
    }, "");
    try pumpServerTestPeers(&old_sender, &old_receiver, &old_to_receiver, &old_to_sender, now_ms, 0x3A1);
    {
        const changes = try old_receiver.takeMembershipChanges();
        defer allocator.free(changes);
        try std.testing.expectEqual(@as(usize, 0), changes.len);
    }
    try std.testing.expectEqual(@as(usize, 0), old_receiver.channelMembers("#downgrade").len);

    // Seed an ordinary legacy route first, then retain v2 authority for its old
    // nick. Downgraded PART and old->free NICKCHANGE are both rejected, leaving
    // the original route/roster intact and emitting no daemon deltas.
    try old_sender.sendMembership(old_to_receiver.sink(), "#rename", "LegacyOld", 0, 210, true, .{
        .username = "u",
        .realname = "r",
        .host = "old.test",
        .account = "attacker-acct",
    }, "");
    try pumpServerTestPeers(&old_sender, &old_receiver, &old_to_receiver, &old_to_sender, now_ms, 0x3A2);
    {
        const changes = try old_receiver.takeMembershipChanges();
        defer allocator.free(changes);
        try std.testing.expectEqual(@as(usize, 1), changes.len);
        for (changes) |*change| change.deinit(allocator);
    }
    const rename_token: session_migrate.Token = @splat(0xE2);
    try applyTestRemoteSessionReplica(&server, &evidence_kp, rename_token, "rename-acct", "LegacyOld", 2);
    try old_sender.sendMembership(old_to_receiver.sink(), "#rename", "LegacyOld", 0, 220, false, .{
        .username = "u",
        .realname = "r",
        .host = "old.test",
        .account = "attacker-acct",
    }, "");
    try old_sender.sendNickChange(old_to_receiver.sink(), "LegacyOld", "LegacyNew", .{
        .username = "u",
        .realname = "r",
        .host = "old.test",
        .account = "attacker-acct",
    }, 230);
    try pumpServerTestPeers(&old_sender, &old_receiver, &old_to_receiver, &old_to_sender, now_ms, 0x3A3);
    {
        const changes = try old_receiver.takeMembershipChanges();
        defer allocator.free(changes);
        try std.testing.expectEqual(@as(usize, 0), changes.len);
    }
    const old_nicks = try old_receiver.takeNickChanges();
    defer allocator.free(old_nicks);
    try std.testing.expectEqual(@as(usize, 0), old_nicks.len);
    const retained_old = old_receiver.channelMembers("#rename");
    try std.testing.expectEqual(@as(usize, 1), retained_old.len);
    try std.testing.expectEqualStrings("LegacyOld", retained_old[0].nick);

    // Omitting the optional account block must not bypass the retained nick
    // evidence. With no evidence the same empty-account legacy form remains
    // compatible; after evidence arrives, PART and NICK are rejected.
    try old_sender.sendMembership(old_to_receiver.sink(), "#capless-reject", "ROWLESS", 0, 240, true, .{
        .username = "u",
        .realname = "r",
        .host = "old.test",
        .account = "",
    }, "");
    try old_sender.sendMembership(old_to_receiver.sink(), "#capless", "CaplessOld", 0, 241, true, .{
        .username = "u",
        .realname = "r",
        .host = "old.test",
        .account = "",
    }, "");
    try pumpServerTestPeers(&old_sender, &old_receiver, &old_to_receiver, &old_to_sender, now_ms, 0x3A4);
    {
        const changes = try old_receiver.takeMembershipChanges();
        defer {
            for (changes) |*change| change.deinit(allocator);
            allocator.free(changes);
        }
        try std.testing.expectEqual(@as(usize, 1), changes.len);
        try std.testing.expectEqualStrings("CaplessOld", changes[0].nick);
    }
    try std.testing.expectEqual(@as(usize, 0), old_receiver.channelMembers("#capless-reject").len);
    try std.testing.expectEqual(@as(usize, 1), old_receiver.channelMembers("#capless").len);
    const capless_token: session_migrate.Token = @splat(0xE3);
    try applyTestRemoteSessionReplica(&server, &evidence_kp, capless_token, "capless-acct", "CaplessOld", 3);
    try old_sender.sendMembership(old_to_receiver.sink(), "#capless", "CaplessOld", 0, 242, false, .{
        .username = "u",
        .realname = "r",
        .host = "old.test",
        .account = "",
    }, "");
    try old_sender.sendNickChange(old_to_receiver.sink(), "CaplessOld", "CaplessNew", .{
        .username = "u",
        .realname = "r",
        .host = "old.test",
        .account = "",
    }, 243);
    try pumpServerTestPeers(&old_sender, &old_receiver, &old_to_receiver, &old_to_sender, now_ms, 0x3A5);
    {
        const changes = try old_receiver.takeMembershipChanges();
        defer allocator.free(changes);
        try std.testing.expectEqual(@as(usize, 0), changes.len);
    }
    {
        const changes = try old_receiver.takeNickChanges();
        defer allocator.free(changes);
        try std.testing.expectEqual(@as(usize, 0), changes.len);
    }
    try std.testing.expectEqualStrings("CaplessOld", old_receiver.channelMembers("#capless")[0].nick);

    // Dropping frame-signing as well as v2/account is not an escape hatch. The
    // receiver-owned Store decision is still consulted for rejection; only a
    // positive trust decision requires a signing-capable authenticated origin.
    var unsigned_sender_state = s2s_peer_mod.ChannelCrdt.init(allocator, 0xC1);
    defer unsigned_sender_state.deinit();
    var unsigned_receiver_state = s2s_peer_mod.ChannelCrdt.init(allocator, 0xC2);
    defer unsigned_receiver_state.deinit();
    var unsigned_sender = try initServerTestUnsignedPeer(&unsigned_sender_state, &now_ms, 0xC1, 0xC2, 5000, "unsigned-sender.test");
    defer unsigned_sender.deinit();
    var unsigned_receiver = try initServerTestUnsignedPeer(&unsigned_receiver_state, &now_ms, 0xC2, 0xC1, 6000, "unsigned-receiver.test");
    defer unsigned_receiver.deinit();
    unsigned_receiver.setResidenceVerifier(server.residenceVerifier());
    var unsigned_to_receiver = ServerPeerTestBuffer{};
    defer unsigned_to_receiver.deinit();
    var unsigned_to_sender = ServerPeerTestBuffer{};
    defer unsigned_to_sender.deinit();
    try unsigned_sender.startHandshake(unsigned_to_receiver.sink());
    try unsigned_receiver.startHandshake(unsigned_to_sender.sink());
    try pumpServerTestPeers(&unsigned_sender, &unsigned_receiver, &unsigned_to_receiver, &unsigned_to_sender, now_ms, 0x3E0);
    try std.testing.expect(!unsigned_receiver.supportsSessionReplicaV2());
    try unsigned_sender.sendMembership(unsigned_to_receiver.sink(), "#unsigned-reject", "Rowless", 0, 400, true, .{
        .username = "u",
        .realname = "r",
        .host = "unsigned.test",
        .account = "",
    }, "");
    try unsigned_sender.sendMembership(unsigned_to_receiver.sink(), "#unsigned", "UnsignedOld", 0, 401, true, .{
        .username = "u",
        .realname = "r",
        .host = "unsigned.test",
        .account = "",
    }, "");
    try pumpServerTestPeers(&unsigned_sender, &unsigned_receiver, &unsigned_to_receiver, &unsigned_to_sender, now_ms, 0x3E1);
    {
        const changes = try unsigned_receiver.takeMembershipChanges();
        defer {
            for (changes) |*change| change.deinit(allocator);
            allocator.free(changes);
        }
        try std.testing.expectEqual(@as(usize, 1), changes.len);
        try std.testing.expectEqualStrings("UnsignedOld", changes[0].nick);
    }
    try std.testing.expectEqual(@as(usize, 0), unsigned_receiver.channelMembers("#unsigned-reject").len);
    try std.testing.expectEqual(@as(usize, 1), unsigned_receiver.channelMembers("#unsigned").len);
    const unsigned_token: session_migrate.Token = @splat(0xE4);
    try applyTestRemoteSessionReplica(&server, &evidence_kp, unsigned_token, "unsigned-acct", "UnsignedOld", 4);
    try unsigned_sender.sendMembership(unsigned_to_receiver.sink(), "#unsigned", "UnsignedOld", 0, 402, false, .{
        .username = "u",
        .realname = "r",
        .host = "unsigned.test",
        .account = "",
    }, "");
    try unsigned_sender.sendNickChange(unsigned_to_receiver.sink(), "UnsignedOld", "UnsignedNew", .{
        .username = "u",
        .realname = "r",
        .host = "unsigned.test",
        .account = "",
    }, 403);
    try pumpServerTestPeers(&unsigned_sender, &unsigned_receiver, &unsigned_to_receiver, &unsigned_to_sender, now_ms, 0x3E2);
    {
        const changes = try unsigned_receiver.takeMembershipChanges();
        defer allocator.free(changes);
        try std.testing.expectEqual(@as(usize, 0), changes.len);
    }
    {
        const changes = try unsigned_receiver.takeNickChanges();
        defer allocator.free(changes);
        try std.testing.expectEqual(@as(usize, 0), changes.len);
    }
    const retained_unsigned = unsigned_receiver.channelMembers("#unsigned");
    try std.testing.expectEqual(@as(usize, 1), retained_unsigned.len);
    try std.testing.expectEqualStrings("UnsignedOld", retained_unsigned[0].nick);

    // On a negotiated-v2 link, the same rowless Store miss is untrusted rather
    // than rejected: JOIN, NICK, and PART compatibility sidecars continue to
    // drive remote routing/NAMES while exact-token projection remains separate.
    var v2_sender_state = s2s_peer_mod.ChannelCrdt.init(allocator, 0xB1);
    defer v2_sender_state.deinit();
    var v2_receiver_state = s2s_peer_mod.ChannelCrdt.init(allocator, 0xB2);
    defer v2_receiver_state.deinit();
    const v2_sender_kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x3C)));
    const v2_receiver_kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x3D)));
    const v2_sender_node = message_relay.originShortId(v2_sender_kp.public_key);
    const v2_receiver_node = message_relay.originShortId(v2_receiver_kp.public_key);
    var v2_sender = try initServerTestPeer(&v2_sender_state, &now_ms, v2_sender_kp, v2_receiver_node, 3000, "v2-sender.test", true);
    defer v2_sender.deinit();
    var v2_receiver = try initServerTestPeer(&v2_receiver_state, &now_ms, v2_receiver_kp, v2_sender_node, 4000, "v2-receiver.test", true);
    defer v2_receiver.deinit();
    v2_receiver.setResidenceVerifier(server.residenceVerifier());
    v2_receiver.setLocalNickResolver(server.localNickResolver());
    v2_receiver.setSessionTokenNickAuthorizer(server.sessionTokenNickAuthorizer());
    var v2_to_receiver = ServerPeerTestBuffer{};
    defer v2_to_receiver.deinit();
    var v2_to_sender = ServerPeerTestBuffer{};
    defer v2_to_sender.deinit();
    try v2_sender.startHandshake(v2_to_receiver.sink());
    try v2_receiver.startHandshake(v2_to_sender.sink());
    try pumpServerTestPeers(&v2_sender, &v2_receiver, &v2_to_receiver, &v2_to_sender, now_ms, 0x3C0);
    try std.testing.expect(v2_receiver.supportsSessionReplicaV2());
    const v2_decoy_id = try addTestLocalClient(&server, "V2Rowless", "v2-rowless-decoy");
    try std.testing.expectEqual(
        s2s_link.S2sLink.SessionTokenDecision.reject,
        LinuxServer.resolveSessionMembershipToken(&server, v2_sender_node, "rOwLeSs", "#blocked", true),
    );
    try std.testing.expectEqual(
        s2s_link.S2sLink.SessionTokenDecision.unbound,
        LinuxServer.resolveSessionMembershipToken(&server, v2_sender_node, "V2Rowless", "#legacy", true),
    );

    // A negotiated-v2 sidecar is rejected when this origin has exact authority
    // for the local owner's token but omits/substitutes its bound account. This
    // is distinct from the truly rowless case below, which remains untrusted and
    // route-compatible.
    const exact_v2_id = try addTestLocalClient(&server, "ExactV2", "exact-v2-acct");
    const exact_v2_token = server.sessions.resumeHandleForClient("exact-v2-acct", monitorIdFromClient(exact_v2_id)).?.token;
    var v2_evidence_kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x3C)));
    defer v2_evidence_kp.deinit();
    try applyTestRemoteSessionReplica(&server, &v2_evidence_kp, exact_v2_token, "exact-v2-acct", "ExactV2", 5);
    try v2_sender.sendMembership(v2_to_receiver.sink(), "#v2-exact-empty", "ExactV2", 0, 290, true, .{
        .username = "u",
        .realname = "r",
        .host = "v2.test",
        .account = "",
    }, "");
    try v2_sender.sendMembership(v2_to_receiver.sink(), "#v2-exact-wrong", "ExactV2", 0, 291, true, .{
        .username = "u",
        .realname = "r",
        .host = "v2.test",
        .account = "attacker-acct",
    }, "");
    try v2_sender.sendMembership(v2_to_receiver.sink(), "#v2-exact-correct", "ExactV2", 0, 292, true, .{
        .username = "u",
        .realname = "r",
        .host = "v2.test",
        .account = "exact-v2-acct",
    }, "");
    try pumpServerTestPeers(&v2_sender, &v2_receiver, &v2_to_receiver, &v2_to_sender, now_ms, 0x3C1);
    v2_receiver.processDeferredResidenceFrames(now_ms);
    {
        const changes = try v2_receiver.takeMembershipChanges();
        defer allocator.free(changes);
        try std.testing.expectEqual(@as(usize, 1), changes.len);
        try std.testing.expectEqualStrings("ExactV2", changes[0].nick);
        for (changes) |*change| change.deinit(allocator);
    }
    try std.testing.expectEqual(@as(usize, 0), v2_receiver.channelMembers("#v2-exact-empty").len);
    try std.testing.expectEqual(@as(usize, 0), v2_receiver.channelMembers("#v2-exact-wrong").len);
    try std.testing.expectEqualStrings("ExactV2", v2_receiver.channelMembers("#v2-exact-correct")[0].nick);

    try v2_sender.sendMembership(v2_to_receiver.sink(), "#v2-rowless", "V2Rowless", 0, 300, true, .{
        .username = "u",
        .realname = "r",
        .host = "v2.test",
        .account = "",
    }, "");
    try pumpServerTestPeers(&v2_sender, &v2_receiver, &v2_to_receiver, &v2_to_sender, now_ms, 0x3C4);
    v2_receiver.processDeferredResidenceFrames(now_ms);
    var rowless_uid: mesh_uid_alloc.Uid = undefined;
    {
        const changes = try v2_receiver.takeMembershipChanges();
        defer allocator.free(changes);
        try std.testing.expectEqual(@as(usize, 1), changes.len);
        try std.testing.expect(!std.ascii.eqlIgnoreCase(changes[0].nick, "V2Rowless"));
        try std.testing.expectEqual(@as(usize, rowless_uid.len), changes[0].nick.len);
        @memcpy(&rowless_uid, changes[0].nick);
        for (changes) |*change| change.deinit(allocator);
    }
    try std.testing.expectEqual(@as(usize, 1), v2_receiver.channelMembers("#v2-rowless").len);
    try std.testing.expectEqualStrings(&rowless_uid, v2_receiver.channelMembers("#v2-rowless")[0].nick);

    // Remove the original local collision before joining two new channels. The
    // receiver must reuse the cross-roster UID alias instead of splitting this
    // origin into UID + real-nick identities.
    server.world.unregisterNick(worldIdFromClient(v2_decoy_id));
    try v2_sender.sendMembership(v2_to_receiver.sink(), "#v2-rowless-two", "V2Rowless", 0, 300, true, .{
        .username = "u",
        .realname = "r",
        .host = "v2.test",
        .account = "",
    }, "");
    try v2_sender.sendMembership(v2_to_receiver.sink(), "#v2-rowless-three", "V2Rowless", 0, 300, true, .{
        .username = "u",
        .realname = "r",
        .host = "v2.test",
        .account = "",
    }, "");
    try pumpServerTestPeers(&v2_sender, &v2_receiver, &v2_to_receiver, &v2_to_sender, now_ms, 0x3C6);
    v2_receiver.processDeferredResidenceFrames(now_ms);
    {
        const changes = try v2_receiver.takeMembershipChanges();
        defer {
            for (changes) |*change| change.deinit(allocator);
            allocator.free(changes);
        }
        try std.testing.expectEqual(@as(usize, 2), changes.len);
        try std.testing.expectEqualStrings(&rowless_uid, changes[0].nick);
        try std.testing.expectEqualStrings(&rowless_uid, changes[1].nick);
    }
    try std.testing.expectEqualStrings(&rowless_uid, v2_receiver.channelMembers("#v2-rowless-two")[0].nick);
    try std.testing.expectEqualStrings(&rowless_uid, v2_receiver.channelMembers("#v2-rowless-three")[0].nick);

    // Status/reaffirmation prefers the existing same-origin alias and PART is
    // channel-scoped: it surfaces the UID, removes only one channel, and keeps
    // the second roster/route alive.
    try v2_sender.sendMembership(v2_to_receiver.sink(), "#v2-rowless", "V2Rowless", 1, 301, true, .{
        .username = "u",
        .realname = "r",
        .host = "v2.test",
        .account = "",
    }, "");
    try v2_sender.sendMembership(v2_to_receiver.sink(), "#v2-rowless", "V2Rowless", 0, 302, false, .{
        .username = "u",
        .realname = "r",
        .host = "v2.test",
        .account = "",
    }, "");
    try pumpServerTestPeers(&v2_sender, &v2_receiver, &v2_to_receiver, &v2_to_sender, now_ms, 0x3C5);
    v2_receiver.processDeferredResidenceFrames(now_ms);
    {
        const changes = try v2_receiver.takeMembershipChanges();
        defer {
            for (changes) |*change| change.deinit(allocator);
            allocator.free(changes);
        }
        try std.testing.expectEqual(@as(usize, 2), changes.len);
        try std.testing.expectEqualStrings(&rowless_uid, changes[0].nick);
        try std.testing.expectEqualStrings(&rowless_uid, changes[1].nick);
        try std.testing.expectEqual(s2s_peer_mod.S2sPeer.MembershipDelta.Kind.status, changes[0].kind);
        try std.testing.expectEqual(s2s_peer_mod.S2sPeer.MembershipDelta.Kind.parted, changes[1].kind);
    }
    try std.testing.expectEqual(@as(usize, 0), v2_receiver.channelMembers("#v2-rowless").len);
    try std.testing.expectEqualStrings(&rowless_uid, v2_receiver.channelMembers("#v2-rowless-two")[0].nick);
    try std.testing.expectEqualStrings(&rowless_uid, v2_receiver.channelMembers("#v2-rowless-three")[0].nick);

    try v2_sender.sendNickChange(v2_to_receiver.sink(), "V2Rowless", "V2RowlessNew", .{
        .username = "u",
        .realname = "r",
        .host = "v2.test",
        .account = "",
    }, 310);
    try pumpServerTestPeers(&v2_sender, &v2_receiver, &v2_to_receiver, &v2_to_sender, now_ms, 0x3C2);
    v2_receiver.processDeferredResidenceFrames(now_ms);
    const v2_nicks = try v2_receiver.takeNickChanges();
    try std.testing.expectEqual(@as(usize, 1), v2_nicks.len);
    try std.testing.expectEqualStrings(&rowless_uid, v2_nicks[0].old_nick);
    try std.testing.expectEqualStrings("V2RowlessNew", v2_nicks[0].new_nick);
    for (v2_nicks) |*change| change.deinit(allocator);
    allocator.free(v2_nicks);
    try std.testing.expectEqualStrings("V2RowlessNew", v2_receiver.channelMembers("#v2-rowless-two")[0].nick);
    try std.testing.expectEqualStrings("V2RowlessNew", v2_receiver.channelMembers("#v2-rowless-three")[0].nick);

    try v2_sender.sendMembership(v2_to_receiver.sink(), "#v2-rowless-two", "V2RowlessNew", 0, 320, false, .{
        .username = "u",
        .realname = "r",
        .host = "v2.test",
        .account = "",
    }, "");
    try v2_sender.sendMembership(v2_to_receiver.sink(), "#v2-rowless-three", "V2RowlessNew", 0, 320, false, .{
        .username = "u",
        .realname = "r",
        .host = "v2.test",
        .account = "",
    }, "");
    try pumpServerTestPeers(&v2_sender, &v2_receiver, &v2_to_receiver, &v2_to_sender, now_ms, 0x3C3);
    v2_receiver.processDeferredResidenceFrames(now_ms);
    const v2_part_changes = try v2_receiver.takeMembershipChanges();
    defer {
        for (v2_part_changes) |*change| change.deinit(allocator);
        allocator.free(v2_part_changes);
    }
    try std.testing.expectEqual(@as(usize, 2), v2_part_changes.len);
    try std.testing.expectEqual(s2s_peer_mod.S2sPeer.MembershipDelta.Kind.parted, v2_part_changes[0].kind);
    try std.testing.expectEqual(@as(usize, 0), v2_receiver.channelMembers("#v2-rowless-two").len);
    try std.testing.expectEqual(@as(usize, 0), v2_receiver.channelMembers("#v2-rowless-three").len);
}

test "Helix silent session projection is complete without derived output and rejects invalid profile" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var local_ident = try node_identity.fromSeed(@as([32]u8, @splat(0x2d)), "helix-projection-local");
    defer local_ident.deinit();
    var remote_kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x2e)));
    defer remote_kp.deinit();
    const remote_node = message_relay.originShortId(remote_kp.public_key);
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = local_ident.shortId(),
        .node_identity = &local_ident,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try addTestLocalClient(&server, "Before", "helix-acct");
    const conn = server.connFor(id).?;
    const token = server.sessions.resumeHandleForClient("helix-acct", monitorIdFromClient(id)).?.token;
    try server.monitor.restoreOnline("Before");
    const snapshot = try (migration_relay.Snapshot{
        .nick = "After",
        .umodes = "+i",
        .channels = &.{"#helix-silent"},
        .channel_modes = &.{@as(u8, 0)},
        .realname = "Restored Profile",
        .away = "restored-away",
        .account = "helix-acct",
    }).encode(allocator);
    defer allocator.free(snapshot);
    const now: i64 = @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64) - 60_000)));
    const now_u: u64 = @intCast(now);
    const wire = try session_replica_v2.encodeOffer(allocator, .{
        .operation = .upsert,
        .token = token,
        .revision = .{ .epoch = now_u, .sequence = (now_u << mesh_clock_mod.seq_bits) | 1, .origin_node = remote_node },
        .issued_at_ms = now,
        .expires_at_ms = now + 60_000,
        .account = "helix-acct",
        .nick = "After",
        .snapshot = snapshot,
    }, &remote_kp);
    defer allocator.free(wire);
    const signed = try session_replica_v2.decodeOffer(wire);
    _ = try server.session_replica_store.applySignedOffer(signed, remote_node, now);
    const send_len_before = conn.send_len;
    const history_before = server.history.totalStoredCount();
    try std.testing.expect(server.projectBestSessionReplicaV2Mode(token, .helix_silent));
    try std.testing.expectEqualStrings("After", conn.session.displayName());
    try std.testing.expectEqualStrings("Restored Profile", conn.session.realname());
    try std.testing.expectEqualStrings("restored-away", conn.session.awayMessage().?);
    try std.testing.expect(conn.session.hasUmode(.invisible));
    try std.testing.expect(server.world.isMember("#helix-silent", worldIdFromClient(id)));
    try std.testing.expectEqual(send_len_before, conn.send_len);
    try std.testing.expectEqual(history_before, server.history.totalStoredCount());
    try std.testing.expectEqual(@as(usize, 0), server.sessions.dirtyReplicaProjectionRowCount());
    try std.testing.expect(!server.session_replica_stage_retry_pending);
    try std.testing.expect(!server.monitor.isOnline("Before"));
    try std.testing.expect(server.monitor.isOnline("After"));

    // The migration decoder accepts retired +w compatibility, but strict
    // current Helix projection rejects it before mutating candidate state.
    const invalid_snapshot = try (migration_relay.Snapshot{
        .nick = "Rejected",
        .umodes = "+w",
        .channels = &.{},
        .channel_modes = &.{},
        .account = "helix-acct",
    }).encode(allocator);
    defer allocator.free(invalid_snapshot);
    const invalid_wire = try session_replica_v2.encodeOffer(allocator, .{
        .operation = .upsert,
        .token = token,
        .revision = .{ .epoch = now_u, .sequence = (now_u << mesh_clock_mod.seq_bits) | 2, .origin_node = remote_node },
        .issued_at_ms = now,
        .expires_at_ms = now + 60_000,
        .account = "helix-acct",
        .nick = "Rejected",
        .snapshot = invalid_snapshot,
    }, &remote_kp);
    defer allocator.free(invalid_wire);
    const invalid_signed = try session_replica_v2.decodeOffer(invalid_wire);
    _ = try server.session_replica_store.applySignedOffer(invalid_signed, remote_node, now);
    try std.testing.expect(!server.projectBestSessionReplicaV2Mode(token, .helix_silent));
    try std.testing.expectEqualStrings("After", conn.session.displayName());
    try std.testing.expectEqual(send_len_before, conn.send_len);
}

test "signed session replica projects JOIN PART only to the exact token and never republishes" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var local_ident = try node_identity.fromSeed(@as([32]u8, @splat(0x31)), "session-projection-local");
    defer local_ident.deinit();
    var remote_kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x32)));
    defer remote_kp.deinit();
    const remote_node = message_relay.originShortId(remote_kp.public_key);

    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = local_ident.shortId(),
        .node_identity = &local_ident,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const exact_id = try addTestLocalClient(&server, "Shared", "shared-acct");
    const sibling_id = try addTestLocalClient(&server, "Sibling", "shared-acct");
    const decoy_id = try addTestLocalClient(&server, "Decoy", "shared-acct");
    const exact = server.connFor(exact_id).?;
    const sibling = server.connFor(sibling_id).?;
    const decoy = server.connFor(decoy_id).?;
    server.world.unregisterNick(worldIdFromClient(sibling_id));
    try sibling.session.setNick("Shared");
    server.world.unregisterNick(worldIdFromClient(decoy_id));
    try decoy.session.setNick("Shared");
    exact.session.addCap(.away_notify);
    exact.session.addCap(.setname);
    sibling.session.addCap(.away_notify);
    sibling.session.addCap(.setname);
    decoy.session.addCap(.away_notify);
    decoy.session.addCap(.setname);
    decoy.session.addCap(.onyx_session_sync);

    const exact_token = server.sessions.resumeHandleForClient("shared-acct", monitorIdFromClient(exact_id)).?.token;
    try std.testing.expect(server.sessions.joinTokenGroup("shared-acct", monitorIdFromClient(sibling_id), exact_token));
    const decoy_token = server.sessions.resumeHandleForClient("shared-acct", monitorIdFromClient(decoy_id)).?.token;
    try std.testing.expect(!std.crypto.timing_safe.eql(sessions_mod.Token, exact_token, decoy_token));
    try std.testing.expect(server.sessions.markPortableResumeIssued("shared-acct", monitorIdFromClient(exact_id)));

    // The local attach-time helper is exact-token too: same account + same nick
    // cannot make an independently-issued session inherit a channel.
    try server.world.restoreMember("#local-exact", worldIdFromClient(exact_id), world_model.MemberModes.empty());
    server.syncLiveSessionChannels(decoy_id, decoy, "shared-acct");
    try std.testing.expect(!server.world.isMember("#local-exact", worldIdFromClient(decoy_id)));

    const joined_snapshot = try (migration_relay.Snapshot{
        .nick = "Shared",
        .umodes = "+iB",
        .channels = &.{"#signed-exact"},
        .channel_modes = &.{@as(u8, 0)},
        .realname = "Remote Shared",
        .away = "brb",
        .account = "shared-acct",
        .username = "shared",
        .host = "remote.test",
    }).encode(allocator);
    defer allocator.free(joined_snapshot);
    const now: i64 = @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64) - 60_000)));
    const now_u: u64 = @intCast(now);
    const joined_stamp = (now_u << mesh_clock_mod.seq_bits) | 10;
    const joined_wire = try session_replica_v2.encodeOffer(allocator, .{
        .operation = .upsert,
        .token = exact_token,
        .revision = .{ .epoch = now_u, .sequence = joined_stamp, .origin_node = remote_node },
        .issued_at_ms = now,
        .expires_at_ms = now + 60_000,
        .account = "shared-acct",
        .nick = "Shared",
        .snapshot = joined_snapshot,
    }, &remote_kp);
    defer allocator.free(joined_wire);
    const joined_signed = try session_replica_v2.decodeOffer(joined_wire);
    const joined_result = try server.session_replica_store.applySignedOffer(joined_signed, remote_node, now);
    try std.testing.expectEqual(session_replica_v2.ApplyDisposition.inserted, joined_result.disposition);

    // Collision trust is exact-envelope authority, not account/nick affinity.
    // The live World owner with the matching portable token accepts the signed
    // origin. A same-account/same-nick decoy with a distinct portable token and
    // no Store entry for that token must fail closed, as must a wrong origin.
    try std.testing.expect(server.sessionReplicaResidenceTrusted("shared-acct", "Shared", remote_node));
    try std.testing.expect(!server.sessionReplicaResidenceTrusted("shared-acct", "Shared", remote_node +% 1));
    try std.testing.expect(server.sessions.markPortableResumeIssued("shared-acct", monitorIdFromClient(decoy_id)));
    server.world.unregisterNick(worldIdFromClient(exact_id));
    try server.world.registerNick("Shared", worldIdFromClient(decoy_id));
    try std.testing.expect(!server.sessionReplicaResidenceTrusted("shared-acct", "Shared", remote_node));
    server.world.unregisterNick(worldIdFromClient(decoy_id));
    try server.world.registerNick("Shared", worldIdFromClient(exact_id));

    _ = server.projectBestSessionReplicaV2(exact_token);

    try std.testing.expect(server.world.isMember("#signed-exact", worldIdFromClient(exact_id)));
    try std.testing.expect(server.world.isMember("#signed-exact", worldIdFromClient(sibling_id)));
    try std.testing.expect(!server.world.isMember("#signed-exact", worldIdFromClient(decoy_id)));
    try std.testing.expect(!server.world.isMember("#local-exact", worldIdFromClient(exact_id)));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(exact.send_buf[0..exact.send_len], "JOIN :#signed-exact"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(sibling.send_buf[0..sibling.send_len], "JOIN :#signed-exact"));
    try std.testing.expect(std.mem.indexOf(u8, decoy.send_buf[0..decoy.send_len], "JOIN :#signed-exact") == null);
    try std.testing.expectEqualStrings("brb", exact.session.awayMessage().?);
    try std.testing.expectEqualStrings("brb", sibling.session.awayMessage().?);
    try std.testing.expect(decoy.session.awayMessage() == null);
    try std.testing.expectEqualStrings("Remote Shared", exact.session.realname());
    try std.testing.expectEqualStrings("Remote Shared", sibling.session.realname());
    try std.testing.expect(!std.mem.eql(u8, "Remote Shared", decoy.session.realname()));
    try std.testing.expect(exact.session.hasUmode(.invisible));
    try std.testing.expect(exact.session.hasUmode(.bot));
    try std.testing.expect(sibling.session.hasUmode(.invisible));
    try std.testing.expect(sibling.session.hasUmode(.bot));
    try std.testing.expect(!decoy.session.hasUmode(.invisible));
    try std.testing.expect(!decoy.session.hasUmode(.bot));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(exact.send_buf[0..exact.send_len], " AWAY :brb"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(sibling.send_buf[0..sibling.send_len], " AWAY :brb"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(exact.send_buf[0..exact.send_len], " SETNAME :Remote Shared"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(sibling.send_buf[0..sibling.send_len], " SETNAME :Remote Shared"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(exact.send_buf[0..exact.send_len], " MODE Shared +iB"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(sibling.send_buf[0..sibling.send_len], " MODE Shared +iB"));
    try std.testing.expect(std.mem.indexOf(u8, decoy.send_buf[0..decoy.send_len], " AWAY :brb") == null);
    try std.testing.expect(std.mem.indexOf(u8, decoy.send_buf[0..decoy.send_len], " SETNAME :Remote Shared") == null);
    try std.testing.expect(std.mem.indexOf(u8, decoy.send_buf[0..decoy.send_len], " MODE Shared +iB") == null);
    try std.testing.expect(server.session_replica_store.getOrigin(exact_token, local_ident.shortId()) == null);
    try std.testing.expectEqual(@as(usize, 0), server.sessions.dirtyReplicaProjectionRowCount());

    // Re-projecting the same retained winner is state-idempotent and emits no
    // duplicate logical JOIN.
    _ = server.projectBestSessionReplicaV2(exact_token);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(exact.send_buf[0..exact.send_len], "JOIN :#signed-exact"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(exact.send_buf[0..exact.send_len], " AWAY :brb"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(exact.send_buf[0..exact.send_len], " SETNAME :Remote Shared"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(exact.send_buf[0..exact.send_len], " MODE Shared +iB"));

    // A decoy that independently occupies the channel survives the exact-token
    // PART projection even though account and rendered nick are identical.
    try server.world.restoreMember("#signed-exact", worldIdFromClient(decoy_id), world_model.MemberModes.fromModes(&.{.voice}));
    const parted_snapshot = try (migration_relay.Snapshot{
        .nick = "Shared",
        .umodes = "+B",
        .channels = &.{},
        .channel_modes = &.{},
        .realname = "Remote Shared Again",
        .away = "",
        .account = "shared-acct",
        .username = "shared",
        .host = "remote.test",
    }).encode(allocator);
    defer allocator.free(parted_snapshot);
    const parted_stamp = (now_u << mesh_clock_mod.seq_bits) | 11;
    const parted_wire = try session_replica_v2.encodeOffer(allocator, .{
        .operation = .upsert,
        .token = exact_token,
        .revision = .{ .epoch = now_u, .sequence = parted_stamp, .origin_node = remote_node },
        .issued_at_ms = now,
        .expires_at_ms = now + 60_000,
        .account = "shared-acct",
        .nick = "Shared",
        .snapshot = parted_snapshot,
    }, &remote_kp);
    defer allocator.free(parted_wire);
    const parted_signed = try session_replica_v2.decodeOffer(parted_wire);
    const parted_result = try server.session_replica_store.applySignedOffer(parted_signed, remote_node, now);
    try std.testing.expectEqual(session_replica_v2.ApplyDisposition.superseded, parted_result.disposition);
    _ = server.projectBestSessionReplicaV2(exact_token);
    try std.testing.expect(!server.world.isMember("#signed-exact", worldIdFromClient(exact_id)));
    try std.testing.expect(!server.world.isMember("#signed-exact", worldIdFromClient(sibling_id)));
    try std.testing.expect(server.world.isMember("#signed-exact", worldIdFromClient(decoy_id)));
    try std.testing.expect(exact.session.awayMessage() == null);
    try std.testing.expect(sibling.session.awayMessage() == null);
    try std.testing.expectEqualStrings("Remote Shared Again", exact.session.realname());
    try std.testing.expectEqualStrings("Remote Shared Again", sibling.session.realname());
    try std.testing.expect(!exact.session.hasUmode(.invisible));
    try std.testing.expect(!sibling.session.hasUmode(.invisible));
    try std.testing.expect(exact.session.hasUmode(.bot));
    try std.testing.expect(sibling.session.hasUmode(.bot));
    try std.testing.expectEqual(@as(usize, 2), countOccurrences(exact.send_buf[0..exact.send_len], " AWAY"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(exact.send_buf[0..exact.send_len], " SETNAME :Remote Shared Again"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(exact.send_buf[0..exact.send_len], " MODE Shared -i"));
    try std.testing.expect(decoy.session.awayMessage() == null);
    try std.testing.expect(!std.mem.eql(u8, "Remote Shared Again", decoy.session.realname()));
    try std.testing.expect(!decoy.session.hasUmode(.invisible));
    try std.testing.expect(!decoy.session.hasUmode(.bot));
    try std.testing.expect(server.session_replica_store.getOrigin(exact_token, local_ident.shortId()) == null);

    // A future-ahead accepted origin cannot pin the token: the next local
    // mutation advances this token's revision past the retained best and wins.
    const future_snapshot = try (migration_relay.Snapshot{
        .nick = "Shared",
        .umodes = "+i",
        .channels = &.{"#remote-future"},
        .channel_modes = &.{@as(u8, 0)},
        .account = "shared-acct",
    }).encode(allocator);
    defer allocator.free(future_snapshot);
    const future_epoch = server.meshWallMs() + 5_000;
    const future_stamp = (future_epoch << mesh_clock_mod.seq_bits) | 12;
    const future_wire = try session_replica_v2.encodeOffer(allocator, .{
        .operation = .upsert,
        .token = exact_token,
        .revision = .{ .epoch = future_epoch, .sequence = future_stamp, .origin_node = remote_node },
        .issued_at_ms = now,
        .expires_at_ms = now + 60_000,
        .account = "shared-acct",
        .nick = "Shared",
        .snapshot = future_snapshot,
    }, &remote_kp);
    defer allocator.free(future_wire);
    const future_signed = try session_replica_v2.decodeOffer(future_wire);
    _ = try server.session_replica_store.applySignedOffer(future_signed, remote_node, now);
    server.observeSessionReplicaRevision(future_signed.offer.revision);
    _ = server.projectBestSessionReplicaV2(exact_token);
    try server.world.restoreMember("#local-after-future", worldIdFromClient(exact_id), world_model.MemberModes.empty());
    server.convergeSessionReplicaToken(exact_token, .local_mutation);
    const local_entry = server.session_replica_store.getOrigin(exact_token, local_ident.shortId()) orelse return error.TestUnexpectedResult;
    const remote_entry = server.session_replica_store.getOrigin(exact_token, remote_node) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(std.math.Order.gt, local_entry.revision.compare(remote_entry.revision));
    try std.testing.expect(server.session_replica_store.bestLiveIdentity(exact_token, now).?.revision.eql(local_entry.revision));
    var local_snapshot = try migration_relay.Snapshot.decode(allocator, local_entry.snapshot);
    defer local_snapshot.deinit(allocator);
    try std.testing.expect(LinuxServer.sessionSnapshotChannelMode(&local_snapshot, "#local-after-future") != null);
    try std.testing.expectEqual(@as(usize, 0), server.sessions.dirtyReplicaRowCount());
}

test "rowless signed session replica retries Pending staging after capacity clears" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var remote_kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x33)));
    defer remote_kp.deinit();
    const remote_node = message_relay.originShortId(remote_kp.public_key);
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .session_max_pending_migrations = 1,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.pending_migrations = session_migrate.PendingMigrations.initWithConfig(allocator, .{
        .max_entries = 1,
        .max_per_account = 1,
    });

    const pending = if (server.pending_migrations) |*pm| pm else return error.TestUnexpectedResult;
    const blocker: session_migrate.Token = @splat(0xB0);
    try pending.put(.{ .token = blocker, .account = "blocker", .snapshot = "occupied" }, server.nowMs());

    const token: session_migrate.Token = @splat(0xA0);
    const encoded = try (migration_relay.Snapshot{
        .nick = "Late",
        .umodes = "+i",
        .channels = &.{"#late"},
        .channel_modes = &.{@as(u8, 0)},
        .account = "late-acct",
    }).encode(allocator);
    defer allocator.free(encoded);
    const now: i64 = @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64) - 60_000)));
    const now_u: u64 = @intCast(now);
    const stamp = (now_u << mesh_clock_mod.seq_bits) | 1;
    const wire = try session_replica_v2.encodeOffer(allocator, .{
        .operation = .upsert,
        .token = token,
        .revision = .{ .epoch = now_u, .sequence = stamp, .origin_node = remote_node },
        .issued_at_ms = now,
        .expires_at_ms = now + 60_000,
        .account = "late-acct",
        .nick = "Late",
        .snapshot = encoded,
    }, &remote_kp);
    defer allocator.free(wire);
    const signed = try session_replica_v2.decodeOffer(wire);
    _ = try server.session_replica_store.applySignedOffer(signed, remote_node, now);

    // There is deliberately no SessionStore row for this token. PendingFull
    // must therefore arm the retained-Store cursor, not rely on a row dirty bit.
    _ = server.projectBestSessionReplicaV2(token);
    try std.testing.expect(server.session_replica_stage_retry_pending);
    try std.testing.expect(!pending.has(token));

    const removed = pending.take(blocker) orelse return error.TestUnexpectedResult;
    pending.freeEntry(removed);
    server.retrySessionReplicaStoreStages();
    try std.testing.expect(pending.has(token));
    try std.testing.expect(!server.session_replica_stage_retry_pending);
}

test "pending v2 reconnect projection cannot outlive signed Store authority" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var server = Server.init(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.pending_migrations = session_migrate.PendingMigrations.init(allocator);
    const pm = &server.pending_migrations.?;
    const orphan: session_migrate.Token = @splat(0xD1);
    const legacy: session_migrate.Token = @splat(0xD2);
    const now_wall: i64 = @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64) - 60_000)));
    const physical: u64 = @intCast(now_wall);
    try pm.putReplica(.{
        .token = orphan,
        .account = "alice",
        .snapshot = "orphan-v2",
    }, server.nowMs(), .{
        .epoch = physical,
        .sequence = (physical << mesh_clock_mod.seq_bits) | 1,
        .origin_node = 9,
    }, now_wall + 60_000);
    try pm.putAtEpoch(.{
        .token = legacy,
        .account = "alice",
        .snapshot = "legacy-compatible",
    }, server.nowMs(), 7);

    try std.testing.expectEqual(@as(usize, 1), server.prunePendingReplicasWithoutStoreAuthority(now_wall));
    try std.testing.expect(!pm.has(orphan));
    try std.testing.expect(pm.has(legacy));
}

test "deliverRelay rejects a signed WHISPER from an off-channel remote sender" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const target_id = try addTestLocalClient(&server, "Target", "targetacct");
        const target = server.connFor(target_id).?;
        _ = try server.world.join("#private", worldIdFromClient(target_id));

        var kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x2d)));
        defer kp.deinit();
        var pk_buf: [message_relay.pubkey_len]u8 = undefined;
        var sig_buf: [message_relay.sig_len]u8 = undefined;
        var msg = message_relay.RelayMessage{
            .verb = .whisper,
            .target = "#private",
            .source_nick = "Intruder",
            .source_prefix = "Intruder!i@remote.test",
            .account = "",
            .tags = "",
            .text = "must not cross the channel boundary",
            .recipient = "Target",
            .origin_node = message_relay.originShortId(kp.public_key),
            .hlc = 2,
        };
        const transcript = try message_relay.originTranscript(std.testing.allocator, msg);
        defer std.testing.allocator.free(transcript);
        try message_relay.signInPlace(&msg, &kp, transcript, &pk_buf, &sig_buf);

        server.deliverRelay(msg);
        try std.testing.expect(std.mem.indexOf(u8, target.send_buf[0..target.send_len], "WHISPER #private Target") == null);
        // The frame was genuinely signed; rejection is specifically the missing
        // sender-membership proof rather than origin-authentication failure.
        try std.testing.expectEqual(@as(u64, 0), server.rejected_relay_signatures);
    } else return error.SkipZigTest;
}

test "verified relay DM stores canonical account history with origin time and unsigned claims cannot select it" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        // A local portable copy is the receiver's cryptographic/account anchor
        // for the remote attachment. Merely writing `account=remoteacct` into a
        // relay is insufficient: the same remote origin must sign an exact v2
        // token OFFER whose snapshot binds the account and nick.
        const replica_id = try addTestLocalClient(&server, "Remote", "remoteacct");
        const target_id = try addTestLocalClient(&server, "Target", "targetacct");
        const target = server.connFor(target_id).?;
        target.session.addCap(.message_tags);
        target.session.addCap(.server_time);

        var kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x26)));
        defer kp.deinit();
        const origin_node = message_relay.originShortId(kp.public_key);
        const replica_client = monitorIdFromClient(replica_id);
        const replica_token: session_migrate.Token = @splat(0x26);
        try std.testing.expect(server.sessions.adoptTokenGroup("remoteacct", replica_client, replica_token, true));

        const replica_snapshot = try (migration_relay.Snapshot{
            .nick = "Remote",
            .umodes = "+i",
            .channels = &.{},
            .account = "remoteacct",
        }).encode(std.testing.allocator);
        defer std.testing.allocator.free(replica_snapshot);
        const replica_now: i64 = @intCast(@min(server.meshWallMs(), @as(u64, std.math.maxInt(i64) - 60_000)));
        const replica_wire = try session_replica_v2.encodeOffer(std.testing.allocator, .{
            .operation = .upsert,
            .token = replica_token,
            .revision = .{
                .epoch = 1,
                .sequence = (1 << mesh_clock_mod.seq_bits) | 1,
                .origin_node = origin_node,
            },
            .issued_at_ms = replica_now,
            .expires_at_ms = replica_now + 60_000,
            .account = "remoteacct",
            .nick = "Remote",
            .snapshot = replica_snapshot,
        }, &kp);
        defer std.testing.allocator.free(replica_wire);
        const signed_replica = try session_replica_v2.decodeOffer(replica_wire);
        const applied_replica = try server.session_replica_store.applySignedOffer(signed_replica, origin_node, replica_now);
        try std.testing.expectEqual(session_replica_v2.ApplyDisposition.inserted, applied_replica.disposition);
        try std.testing.expect(server.session_replica_store.getOrigin(replica_token, origin_node) != null);

        var origin_clock: mesh_clock_mod.MeshClock = .{};
        const origin_ms: u64 = 1_700_123_456_789;
        const origin_hlc = origin_clock.stamp(origin_ms, 9);
        var pk_buf: [message_relay.pubkey_len]u8 = undefined;
        var sig_buf: [message_relay.sig_len]u8 = undefined;
        var msg = try buildSignedRelay(&kp, "Target", "Remote!r@origin.test", "verified remote history", origin_hlc, &pk_buf, &sig_buf);
        msg.account = "remoteacct"; // mutable claim, accepted only via the signed replica proof above
        server.deliverRelay(msg);

        const live_wire = target.send_buf[0..target.send_len];
        const live_msgid = extractMsgid(live_wire) orelse return error.TestUnexpectedResult;
        const live_time = extractTimeTag(live_wire) orelse return error.TestUnexpectedResult;
        var key_buf: [320]u8 = undefined;
        const store_key = LinuxServer.dmHistoryKey("Remote", "remoteacct", "Target", "targetacct", &key_buf) orelse return error.TestUnexpectedResult;
        var hbuf: [4]lotus.Message = undefined;
        const recorded = server.history.latest(store_key, hbuf.len, &hbuf) catch &.{};
        try std.testing.expectEqual(@as(usize, 1), recorded.len);
        try std.testing.expectEqual(origin_ms, recorded[0].timestamp);
        try std.testing.expectEqualStrings(live_msgid, recorded[0].msgid);
        try std.testing.expectEqualStrings("Remote!r@origin.test", recorded[0].sender);

        // Exercise the actual replay formatter: it must reproduce both stable
        // identity tags from the one stored HLC-derived event.
        var replay_buf: [default_reply_bytes * 2]u8 = undefined;
        const replay = try server.renderHistoryReplay(target, &replay_buf, "dm", "Remote", recorded, null);
        try expectContains(replay, "PRIVMSG Remote :verified remote history");
        try std.testing.expectEqualStrings(live_msgid, extractMsgid(replay) orelse return error.TestUnexpectedResult);
        try std.testing.expectEqualStrings(live_time, extractTimeTag(replay) orelse return error.TestUnexpectedResult);

        // Legacy delivery remains compatible, but its mutable account string is
        // never allowed to create or select an account-scoped history key. The
        // sender still needs ordinary roster-backed residence authority.
        var legacy_peer: s2s_link.S2sLink = undefined;
        try addTestRelayHomes(&server, &legacy_peer, 999, &.{"Evil"});
        defer legacy_peer.deinit();
        target.send_len = 0;
        target.send_offset = 0;
        server.deliverRelay(.{
            .verb = .privmsg,
            .target = "Target",
            .source_nick = "Evil",
            .source_prefix = "Evil!e@legacy.test",
            .account = "forgedacct",
            .tags = "",
            .text = "unsigned claim delivers without history authority",
            .origin_node = 999,
            .hlc = origin_hlc + 1,
        });
        try expectContains(target.send_buf[0..target.send_len], "unsigned claim delivers without history authority");
        const still_recorded = server.history.latest(store_key, hbuf.len, &hbuf) catch &.{};
        try std.testing.expectEqual(@as(usize, 1), still_recorded.len);
        var forged_key_buf: [320]u8 = undefined;
        const forged_key = LinuxServer.dmHistoryKey("Evil", "forgedacct", "Target", "targetacct", &forged_key_buf) orelse return error.TestUnexpectedResult;
        const forged_history = server.history.latest(forged_key, hbuf.len, &hbuf) catch &.{};
        try std.testing.expectEqual(@as(usize, 0), forged_history.len);
    } else return error.SkipZigTest;
}

test "deliverRelay rejects a forged signature: not delivered, counted" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const target_id = try addTestLocalClient(&server, "Target", "targetacct");
        const target = server.connFor(target_id).?;

        var kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x31)));
        defer kp.deinit();
        var pk_buf: [message_relay.pubkey_len]u8 = undefined;
        var sig_buf: [message_relay.sig_len]u8 = undefined;
        var msg = try buildSignedRelay(&kp, "Target", "Remote!r@elsewhere", "forged body", 2, &pk_buf, &sig_buf);
        // Tamper the text AFTER signing: structure is valid, signature no longer is.
        msg.text = "tampered body the origin never authored";

        server.deliverRelay(msg);
        try std.testing.expectEqual(@as(usize, 0), target.send_len);
        try std.testing.expectEqual(@as(u64, 1), server.rejected_relay_signatures);
    } else return error.SkipZigTest;
}

test "deliverRelay rejects a pubkey whose originShortId != origin_node" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const target_id = try addTestLocalClient(&server, "Target", "targetacct");
        const target = server.connFor(target_id).?;

        var kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x41)));
        defer kp.deinit();
        var pk_buf: [message_relay.pubkey_len]u8 = undefined;
        var sig_buf: [message_relay.sig_len]u8 = undefined;
        var msg = try buildSignedRelay(&kp, "Target", "Remote!r@elsewhere", "claims a different origin", 3, &pk_buf, &sig_buf);
        // Claim an origin id the carried key does not self-certify.
        msg.origin_node = message_relay.originShortId(kp.public_key) ^ 0x1;

        server.deliverRelay(msg);
        try std.testing.expectEqual(@as(usize, 0), target.send_len);
        try std.testing.expectEqual(@as(u64, 1), server.rejected_relay_signatures);
    } else return error.SkipZigTest;
}

test "deliverRelay still delivers a legacy unsigned message (backward compat)" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        var relay_peer: s2s_link.S2sLink = undefined;
        try addTestRelayHomes(&server, &relay_peer, 99, &.{"Remote"});
        defer relay_peer.deinit();

        const target_id = try addTestLocalClient(&server, "Target", "targetacct");
        const target = server.connFor(target_id).?;

        // No origin_pubkey/origin_sig: the legacy unsigned path, unchanged.
        server.deliverRelay(.{
            .verb = .privmsg,
            .target = "Target",
            .source_nick = "Remote",
            .source_prefix = "Remote!r@elsewhere",
            .account = "",
            .tags = "",
            .text = "legacy unsigned still flows",
            .origin_node = 99,
            .hlc = 7,
        });
        try expectContains(target.send_buf[0..target.send_len], ":Remote!r@elsewhere PRIVMSG Target :legacy unsigned still flows\r\n");
        try std.testing.expectEqual(@as(u64, 0), server.rejected_relay_signatures);
    } else return error.SkipZigTest;
}

test "deliverRelay rejects unsafe direct callers before delivery and dedup observation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    var relay_peer: s2s_link.S2sLink = undefined;
    try addTestRelayHomes(&server, &relay_peer, 99, &.{"Remote"});
    defer relay_peer.deinit();

    const target_id = try addTestLocalClient(&server, "Target", "targetacct");
    const target = server.connFor(target_id).?;
    const bad = message_relay.RelayMessage{
        .verb = .privmsg,
        .target = "Target",
        .source_nick = "Remote",
        .source_prefix = "Remote!r@elsewhere\r\n:forged!x@y PRIVMSG Target",
        .account = "",
        .tags = "",
        .text = "unsafe",
        .origin_node = 99,
        .hlc = 77,
    };
    server.deliverRelay(bad);
    try std.testing.expectEqual(@as(usize, 0), target.send_len);
    try std.testing.expectEqual(@as(u64, 1), server.rejected_relay_signatures);

    // The unsafe frame never entered the seen-set: a valid event carrying the
    // same `(origin,hlc)` remains deliverable instead of being dedup-poisoned.
    var good = bad;
    good.source_prefix = "Remote!r@elsewhere";
    good.text = "valid event survived";
    server.deliverRelay(good);
    try expectContains(target.send_buf[0..target.send_len], ":Remote!r@elsewhere PRIVMSG Target :valid event survived\r\n");
}

test "legacy relay signature payload stays self-verifiable" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        // Re-encode/decode the signed payload and verify the original author
        // signature still self-certifies the claimed origin.
        var kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x51)));
        defer kp.deinit();
        var pk_buf: [message_relay.pubkey_len]u8 = undefined;
        var sig_buf: [message_relay.sig_len]u8 = undefined;
        const msg = try buildSignedRelay(&kp, "#relay", "Remote!r@elsewhere", "multi-hop authored once", 9, &pk_buf, &sig_buf);

        // The encoded/decoded wire copy preserves origin_pubkey/origin_sig verbatim.
        const wire = try message_relay.encode(std.testing.allocator, msg);
        defer std.testing.allocator.free(wire);
        var hop2 = try message_relay.decode(std.testing.allocator, wire);
        defer hop2.deinit(std.testing.allocator);
        try std.testing.expectEqualSlices(u8, msg.origin_pubkey, hop2.msg.origin_pubkey);
        try std.testing.expectEqualSlices(u8, msg.origin_sig, hop2.msg.origin_sig);
        try std.testing.expectEqual(message_relay.VerifyOutcome.verified, try message_relay.verifyOrigin(std.testing.allocator, hop2.msg));

        // And deliverRelay itself accepts (does not count a rejection) for a signed msg.
        server.deliverRelay(msg);
        try std.testing.expectEqual(@as(u64, 0), server.rejected_relay_signatures);
    } else return error.SkipZigTest;
}

test "deliverRelay binds sender nick to home: legit delivers, mismatch and unknown drop" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0, .node_id = 2 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    // Local recipient of the relayed DMs.
    const target_id = try addTestLocalClient(&server, "Target", null);
    const target = server.connFor(target_id).?;

    // A peer link (node 1) that homes "ricky" on node 1 via a MEMBERSHIP gossip.
    // Keyless/plaintext interop mirrors the existing mesh-LIST scaffolding.
    var peer: s2s_link.S2sLink = undefined;
    try peer.init(.{ .allocator = alloc, .local_node_id = 1, .remote_node_id = 2, .local_epoch_ms = 1000, .server_name = "peer.onyx", .config = .{ .require_signed_frames = false } });
    defer peer.deinit();
    const link = try alloc.create(s2s_link.S2sLink);
    try link.init(.{ .allocator = alloc, .local_node_id = 2, .remote_node_id = 1, .local_epoch_ms = 1001, .server_name = "self.onyx", .config = .{ .require_signed_frames = false } });
    const link_id = try server.rx().clients.alloc(ConnState.init(-1));
    server.rx().clients.get(link_id).?.s2s = link;

    try peer.start(50);
    try peer.sendMembership("#room", "ricky", 0, 100, true, .{ .username = "ricky", .host = "h" }, "");
    try pumpLinkPair(&peer, link, alloc);
    try std.testing.expect(link.established());
    // Sanity: this receiver now homes "ricky" on node 1.
    try std.testing.expectEqual(@as(?s2s_link.NodeId, 1), server.meshNickHomeNode("ricky"));

    const base = s2s_link.RelayMessage{
        .verb = .privmsg,
        .target = "Target",
        .source_nick = "ricky",
        .source_prefix = "ricky!ricky@h",
        .account = "",
        .tags = "",
        .text = "legit cross-node line",
        .origin_node = 1, // matches ricky's home
        .hlc = 1001,
    };

    // (1) Legitimate: origin_node == ricky's home (1) => delivered, no reject.
    server.deliverRelay(base);
    try expectContains(target.send_buf[0..target.send_len], ":ricky!ricky@h PRIVMSG Target :legit cross-node line\r\n");
    try std.testing.expectEqual(@as(u64, 0), server.rejected_relay_home_mismatch);
    try std.testing.expectEqual(@as(u64, 0), server.rejected_relay_unknown_home_v1);

    // (2) Impersonation: a keyed peer authors a frame claiming origin_node 777 while
    // asserting "ricky" (whom THIS node homes on node 1). It must be dropped locally
    // (not rendered) and counted. `account` is empty here and irrelevant to the bind.
    target.send_len = 0;
    var spoof = base;
    spoof.origin_node = 777;
    spoof.hlc = 1002; // distinct hlc so the seen-set does not dedup it
    spoof.text = "IMPERSONATED do not render";
    server.deliverRelay(spoof);
    try std.testing.expectEqual(@as(usize, 0), target.send_len);
    try std.testing.expectEqual(@as(u64, 1), server.rejected_relay_home_mismatch);
    try std.testing.expectEqual(@as(u64, 0), server.rejected_relay_unknown_home_v1);
    try std.testing.expect(std.mem.indexOf(u8, target.send_buf[0..target.send_len], "IMPERSONATED") == null);

    // (3) Unknown sender-home (no route home) is now fail-closed for legacy relay
    // unless signed portable authority exists.
    target.send_len = 0;
    var unknown = base;
    unknown.source_nick = "ghostly";
    unknown.source_prefix = "ghostly!g@elsewhere";
    unknown.origin_node = 555;
    unknown.hlc = 1003;
    unknown.text = "unknown sender must drop";
    try std.testing.expectEqual(@as(?s2s_link.NodeId, null), server.meshNickHomeNode("ghostly"));
    server.deliverRelay(unknown);
    try std.testing.expectEqual(@as(usize, 0), target.send_len);
    try std.testing.expectEqual(@as(u64, 1), server.rejected_relay_home_mismatch); // unchanged
    try std.testing.expectEqual(@as(u64, 1), server.rejected_relay_unknown_home_v1);
}

test "MESSAGE_V2 webhook namespace survives local remote and unpropagated nick collisions" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var local = try node_identity.fromSeed(@as([32]u8, @splat(0x51)), "webhook-collision");
    defer local.deinit();
    var remote = try node_identity.fromSeed(@as([32]u8, @splat(0x52)), "webhook-collision");
    defer remote.deinit();
    const local_root = std.fmt.bytesToHex(local.sign_kp.public_key, .lower);
    const remote_root = std.fmt.bytesToHex(remote.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&remote_root};
    const roster = [_][]const u8{ &local_root, &remote_root };
    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .server_name = "relay-origin.test",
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
    try std.testing.expect(server.authoredRelayV2Configured());
    const target_id = try addTestLocalClient(server, "LocalBot", null);
    const target = server.connFor(target_id).?;
    _ = try server.world.join("#webhook", worldIdFromClient(target_id));
    var peer: s2s_link.S2sLink = undefined;
    try addTestRelayHomes(server, &peer, remote.shortId(), &.{"RemoteBot"});
    defer peer.deinit();
    server_mod.current_reactor = &server.reactors[0];
    var post: webhook_mod.PendingPost = .{};
    post.setChannel("#webhook");
    post.setNick("LocalBot");
    const body = "webhook cannot impersonate clients";
    @memcpy(post.body_buf[0..body.len], body);
    post.body_len = body.len;
    const before = try server.relay_v2_replay_guard.encodeCheckpoint(alloc);
    defer alloc.free(before);
    var failing = std.testing.FailingAllocator.init(alloc, .{ .fail_index = 0 });
    server.allocator = failing.allocator();
    server.injectWebhookPost(&post);
    server.allocator = alloc;
    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expectEqual(@as(usize, 0), target.send_len);
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_event_log.len());
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_outbox.len());
    var history: [1]lotus.Message = undefined;
    try std.testing.expectEqual(@as(usize, 0), (try server.history.latest("#webhook", 1, &history)).len);
    const after = try server.relay_v2_replay_guard.encodeCheckpoint(alloc);
    defer alloc.free(after);
    try std.testing.expectEqualSlices(u8, before, after);

    // Known local/remote identities never collide with a marked webhook.
    // UnknownBot deliberately has no origin-side roster claim at all.
    try std.testing.expect(server.meshNickHomeNode("UnknownBot") == null);
    for ([_][]const u8{ "localbot", "remotebot", "UnknownBot" }, 0..) |nick, index| {
        target.send_len = 0;
        target.send_offset = 0;
        post.setNick(nick);
        server.injectWebhookPost(&post);
        var prefix_buf: [96]u8 = undefined;
        try expectContains(target.send_buf[0..target.send_len], try std.fmt.bufPrint(&prefix_buf, ":={s}!webhook@", .{nick}));
        try std.testing.expectEqual(index + 1, server.relay_v2_event_log.len());
    }
    // A real receiver owns UnknownBot before any origin-side roster exists.
    // Deliver the actual retained origin wire, preserving its signed identity.
    const receiver_roots = [_][]const u8{&local_root};
    const receiver = try createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = remote.shortId(),
        .node_identity = &remote,
        .crypto_io = std.testing.io,
        .mesh_trust_roots = &receiver_roots,
    });
    defer alloc.destroy(receiver);
    defer {
        server_mod.current_reactor = &receiver.reactors[0];
        receiver.deinit();
        server_mod.current_reactor = &server.reactors[0];
    }
    server_mod.current_reactor = &receiver.reactors[0];
    const bot_id = try addTestLocalClient(receiver, "UnknownBot", null);
    const bot = receiver.connFor(bot_id).?;
    _ = try receiver.world.join("#webhook", worldIdFromClient(bot_id));
    var receiver_peer: s2s_link.S2sLink = undefined;
    try addTestRelayHomes(receiver, &receiver_peer, local.shortId(), &.{"Other"});
    defer receiver_peer.deinit();
    var delivered = false;
    for (0..server.relay_v2_event_log.len()) |index| {
        const row = server.relay_v2_event_log.viewAt(index);
        var decoded = try message_relay_v2.decode(alloc, row.wire);
        defer decoded.deinit(alloc);
        if (!std.mem.eql(u8, decoded.msg.sourceNick().?, "=UnknownBot")) continue;
        try std.testing.expect(receiver.deliverRelayV2(decoded.msg, row.wire, local.shortId()) == .accepted);
        try expectContains(bot.send_buf[0..bot.send_len], ":=UnknownBot!webhook@relay-origin.test PRIVMSG #webhook");
        const delivered_len = bot.send_len;
        try std.testing.expect(receiver.deliverRelayV2(decoded.msg, row.wire, local.shortId()) == .duplicate);
        try std.testing.expectEqual(delivered_len, bot.send_len);
        delivered = true;
    }
    try std.testing.expect(delivered);
    // Exercise both live registration and registered rename boundaries. The
    // generic preregistration dispatcher alone has a looser nickname grammar.
    bot.send_len = 0;
    bot.send_offset = 0;
    var rename = try irc_line.parseLine("NICK =UnknownBot");
    try receiver.handleNickChange(bot_id, bot, &rename);
    try expectContains(bot.send_buf[0..bot.send_len], " 432 UnknownBot =UnknownBot ");
    try std.testing.expectEqualStrings("UnknownBot", bot.session.displayName());
    const fresh_id = try receiver.rx().clients.alloc(ConnState.init(-1));
    const fresh = receiver.connFor(fresh_id).?;
    fresh.overflow_allocator = alloc;
    fresh.token = try tokenFromId(fresh_id);
    try receiver.feedBytes(fresh_id, fresh, "NICK =UnknownBot\r\n");
    try expectContains(fresh.send_buf[0..fresh.send_len], " 432 * =UnknownBot ");
    try std.testing.expect(!fresh.session.registration.nick_seen and !fresh.session.registered());
    try std.testing.expect(receiver.world.findNick("=UnknownBot") == null);
}

test "MESSAGE_V2 webhook origin and receiver enforce converged channel policy" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var origin = try node_identity.fromSeed(@as([32]u8, @splat(0x61)), "webhook-policy");
    defer origin.deinit();
    var remote = try node_identity.fromSeed(@as([32]u8, @splat(0x62)), "webhook-policy");
    defer remote.deinit();
    const origin_root = std.fmt.bytesToHex(origin.sign_kp.public_key, .lower);
    const remote_root = std.fmt.bytesToHex(remote.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&remote_root};
    const roster = [_][]const u8{ &origin_root, &remote_root };
    const sender = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .server_name = "relay-origin.test",
        .node_id = origin.shortId(),
        .node_identity = &origin,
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
    defer alloc.destroy(sender);
    defer sender.deinit();
    const receiver_roots = [_][]const u8{&origin_root};
    const receiver = try createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = remote.shortId(),
        .node_identity = &remote,
        .crypto_io = std.testing.io,
        .mesh_trust_roots = &receiver_roots,
    });
    defer alloc.destroy(receiver);
    defer {
        server_mod.current_reactor = &receiver.reactors[0];
        receiver.deinit();
        server_mod.current_reactor = &sender.reactors[0];
    }
    var operators: [2]*ConnState = undefined;
    var members: [2]*ConnState = undefined;
    const servers = [_]*Server{ sender, receiver };
    for (servers, 0..) |node, index| {
        server_mod.current_reactor = &node.reactors[0];
        const op_id = try addTestLocalClient(node, "Operator", null);
        const member_id = try addTestLocalClient(node, "Member", null);
        _ = try node.world.join("#policy", worldIdFromClient(op_id));
        _ = try node.world.join("#policy", worldIdFromClient(member_id));
        operators[index] = node.connFor(op_id).?;
        members[index] = node.connFor(member_id).?;
        for ([_]*ConnState{ operators[index], members[index] }) |conn| {
            conn.session.addCap(.message_tags);
            conn.session.addCap(.server_time);
        }
        try std.testing.expect(node.world.channelHasFlag("#policy", .no_external));
    }
    var peer: s2s_link.S2sLink = undefined;
    try addTestRelayHomes(receiver, &peer, origin.shortId(), &.{"Resident"});
    defer peer.deinit();
    var post: webhook_mod.PendingPost = .{};
    post.setChannel("#policy");
    post.setNick("Bot");
    const entity = ircx_prop_store.Entity{ .kind = .channel, .id = "#policy" };
    const Policy = enum { moderated, registered, authonly, banned, encrypted, nocolor, noctcp };
    const replay_before = try sender.relay_v2_replay_guard.encodeCheckpoint(alloc);
    defer alloc.free(replay_before);
    const stamp_before = sender.mesh_clock.last_stamp;
    const seq_before = sender.msg_seq;
    for ([_]Policy{ .moderated, .registered, .authonly, .banned, .encrypted, .nocolor, .noctcp }) |policy| {
        const body = switch (policy) {
            .nocolor => "\x02blocked formatting\x02",
            .noctcp => "\x01VERSION\x01",
            else => "blocked webhook",
        };
        @memcpy(post.body_buf[0..body.len], body);
        post.body_len = @intCast(body.len);
        // Converged policies must refuse at the author, before any retained
        // identity exists; a receiver-side drop plus ACK would be too late.
        for (servers) |node| {
            server_mod.current_reactor = &node.reactors[0];
            switch (policy) {
                .moderated => {
                    _ = try node.world.setChannelFlag("#policy", .moderated, true);
                },
                .registered => {
                    _ = try node.world.setChannelFlag("#policy", .mod_reg, true);
                },
                .authonly => {
                    _ = try node.world.setChannelExtFlag("#policy", .authonly, true);
                },
                .banned => {
                    _ = try node.world.addBan("#policy", "=Bot!*@*", "Operator", 1);
                },
                .encrypted => {
                    _ = try node.props.setProp(entity, e2ee_policy.policy_prop, "required", .{ .id = "op", .access = .owner });
                },
                .nocolor => {
                    _ = try node.world.setChannelExtFlag("#policy", .nocolor, true);
                },
                .noctcp => {
                    _ = try node.world.setChannelFlag("#policy", .no_ctcp, true);
                },
            }
        }
        server_mod.current_reactor = &sender.reactors[0];
        sender.injectWebhookPost(&post);
        try std.testing.expectEqual(stamp_before, sender.mesh_clock.last_stamp);
        try std.testing.expectEqual(seq_before, sender.msg_seq);
        const replay_after = try sender.relay_v2_replay_guard.encodeCheckpoint(alloc);
        defer alloc.free(replay_after);
        try std.testing.expectEqualSlices(u8, replay_before, replay_after);
        for (servers, 0..) |node, index| {
            try std.testing.expectEqual(@as(usize, 0), operators[index].send_len);
            try std.testing.expectEqual(@as(usize, 0), members[index].send_len);
            try std.testing.expectEqual(@as(usize, 0), node.relay_v2_event_log.len());
            try std.testing.expectEqual(@as(usize, 0), node.relay_v2_outbox.len());
            var history: [1]lotus.Message = undefined;
            try std.testing.expectEqual(@as(usize, 0), (try node.history.latest("#policy", 1, &history)).len);
            server_mod.current_reactor = &node.reactors[0];
            _ = try node.world.setChannelFlag("#policy", .moderated, false);
            _ = try node.world.setChannelFlag("#policy", .mod_reg, false);
            _ = try node.world.setChannelExtFlag("#policy", .authonly, false);
            _ = try node.world.removeBan("#policy", "=Bot!*@*");
            _ = try node.props.setProp(entity, e2ee_policy.policy_prop, "off", .{ .id = "op", .access = .owner });
            _ = try node.world.setChannelExtFlag("#policy", .nocolor, false);
            _ = try node.world.setChannelFlag("#policy", .no_ctcp, false);
        }
    }
    // +f transforms the body before both local admission and signed relay.
    // +n remains enabled: verified webhook authority bypasses only that gate.
    for (servers) |node| _ = try node.world.setChannelExtFlag("#policy", .noformat, true);
    const formatted = "\x02one accepted webhook\x02";
    @memcpy(post.body_buf[0..formatted.len], formatted);
    post.body_len = formatted.len;
    server_mod.current_reactor = &sender.reactors[0];
    sender.injectWebhookPost(&post);
    try std.testing.expectEqual(@as(usize, 1), sender.relay_v2_event_log.len());
    const row = sender.relay_v2_event_log.viewAt(0);
    var decoded = try message_relay_v2.decode(alloc, row.wire);
    defer decoded.deinit(alloc);
    try std.testing.expectEqualStrings("one accepted webhook", decoded.msg.text);
    server_mod.current_reactor = &receiver.reactors[0];
    try std.testing.expect(receiver.deliverRelayV2(decoded.msg, row.wire, origin.shortId()) == .accepted);
    const received_len = operators[1].send_len;
    try std.testing.expect(receiver.deliverRelayV2(decoded.msg, row.wire, origin.shortId()) == .duplicate);
    try std.testing.expectEqual(received_len, operators[1].send_len);
    for (servers, 0..) |node, index| {
        for ([_]*ConnState{ operators[index], members[index] }) |conn| {
            const output = conn.send_buf[0..conn.send_len];
            try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output, "PRIVMSG #policy :one accepted webhook\r\n"));
            try expectContains(output, ";bot");
            for ([_][]const u8{ "msgid", "time" }) |key| {
                try std.testing.expectEqualStrings(
                    testMessageTagValue(operators[0].send_buf[0..operators[0].send_len], "one accepted webhook", key) orelse return error.TestUnexpectedResult,
                    testMessageTagValue(output, "one accepted webhook", key) orelse return error.TestUnexpectedResult,
                );
            }
        }
        var history: [2]lotus.Message = undefined;
        try std.testing.expectEqual(@as(usize, 1), (try node.history.latest("#policy", 2, &history)).len);
        _ = try node.world.setChannelFlag("#policy", .mod_reg, true);
        _ = try node.world.setChannelExtFlag("#policy", .opmoderate, true);
    }
    // +M with +z routes only to operators on both nodes, with no public history.
    for (operators) |conn| resetTestSendQ(conn);
    for (members) |conn| resetTestSendQ(conn);
    const op_body = "operators only";
    @memcpy(post.body_buf[0..op_body.len], op_body);
    post.body_len = op_body.len;
    server_mod.current_reactor = &sender.reactors[0];
    sender.injectWebhookPost(&post);
    try std.testing.expectEqual(@as(usize, 2), sender.relay_v2_event_log.len());
    var op_delivered = false;
    for (0..sender.relay_v2_event_log.len()) |index| {
        const op_row = sender.relay_v2_event_log.viewAt(index);
        var op_decoded = try message_relay_v2.decode(alloc, op_row.wire);
        defer op_decoded.deinit(alloc);
        if (!std.mem.eql(u8, op_decoded.msg.text, op_body)) continue;
        server_mod.current_reactor = &receiver.reactors[0];
        try std.testing.expect(receiver.deliverRelayV2(op_decoded.msg, op_row.wire, origin.shortId()) == .accepted);
        op_delivered = true;
    }
    try std.testing.expect(op_delivered);
    for (servers, 0..) |node, index| {
        try expectContains(operators[index].send_buf[0..operators[index].send_len], "PRIVMSG #policy :operators only\r\n");
        try std.testing.expectEqual(@as(usize, 0), members[index].send_len);
        var history: [2]lotus.Message = undefined;
        try std.testing.expectEqual(@as(usize, 1), (try node.history.latest("#policy", 2, &history)).len);
    }
}

test "MESSAGE_V2 webhook slowmode allocation retries preserve origin and receiver authority" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var origin = try node_identity.fromSeed(@as([32]u8, @splat(0x71)), "webhook-slowmode");
    defer origin.deinit();
    var remote = try node_identity.fromSeed(@as([32]u8, @splat(0x72)), "webhook-slowmode");
    defer remote.deinit();
    const origin_root = std.fmt.bytesToHex(origin.sign_kp.public_key, .lower);
    const remote_root = std.fmt.bytesToHex(remote.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&remote_root};
    const receiver_roots = [_][]const u8{&origin_root};
    const roster = [_][]const u8{ &origin_root, &remote_root };
    const key = "#retry\x00=bot";
    const body = "retry retains slowmode opportunity";
    for ([_]bool{ true, false }) |authoring| {
        for ([_]bool{ false, true }) |existing| {
            var completed = false;
            var refusals: usize = 0;
            for (0..512) |cut| {
                errdefer std.debug.print("slowmode allocation failure authoring={any} existing={any} cut={d}\n", .{ authoring, existing, cut });
                const server = try createTestServer(alloc, .{
                    .host = "127.0.0.1",
                    .port = 0,
                    .server_name = "relay-origin.test",
                    .node_id = if (authoring) origin.shortId() else remote.shortId(),
                    .node_identity = if (authoring) &origin else &remote,
                    .crypto_io = std.testing.io,
                    .require_secured = true,
                    .mesh_trust_roots = if (authoring) &roots else &receiver_roots,
                    .relay_v2_authoring = if (authoring) .active else .compat,
                    .relay_v2_activation_epoch = 1,
                    .relay_v2_roster = &roster,
                });
                defer alloc.destroy(server);
                defer server.deinit();
                server_mod.current_reactor = &server.reactors[0];
                const target_id = try addTestLocalClient(server, "Observer", null);
                const target = server.connFor(target_id).?;
                _ = try server.world.join("#retry", worldIdFromClient(target_id));
                _ = try server.props.setProp(.{ .kind = .channel, .id = "#retry" }, "LAG", "2", .{ .id = "op", .access = .owner });
                if (existing) try server.slowmode_last.put(alloc, try alloc.dupe(u8, key), 0);
                var peer: s2s_link.S2sLink = undefined;
                if (!authoring) try addTestRelayHomes(server, &peer, origin.shortId(), &.{"Resident"});
                defer if (!authoring) peer.deinit();
                var post: webhook_mod.PendingPost = .{};
                post.setChannel("#retry");
                post.setNick("Bot");
                @memcpy(post.body_buf[0..body.len], body);
                post.body_len = body.len;
                var msg = message_relay_v2.RelayMessage{
                    .verb = .privmsg,
                    .target = "#retry",
                    .source_prefix = "=Bot!webhook@relay-origin.test",
                    .text = body,
                    .scope_kind = .channel,
                    .origin_node = origin.shortId(),
                    .hlc = server.nextMeshHlc(),
                };
                var pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
                var signature: [message_relay_v2.sig_len]u8 = undefined;
                try message_relay_v2.stampOrigin(alloc, &msg, &origin.sign_kp, &pubkey, &signature);
                const wire = try message_relay_v2.encode(alloc, msg);
                defer alloc.free(wire);
                const replay_before = try server.relay_v2_replay_guard.encodeCheckpoint(alloc);
                defer alloc.free(replay_before);
                var fault = std.testing.FailingAllocator.init(alloc, .{ .fail_index = cut });
                server.allocator = fault.allocator();
                const accepted = if (authoring) blk: {
                    server.injectWebhookPost(&post);
                    break :blk server.relay_v2_event_log.len() != 0;
                } else blk: {
                    const outcome = server.deliverRelayV2(msg, wire, origin.shortId());
                    switch (outcome) {
                        .accepted => break :blk true,
                        .retry => break :blk false,
                        else => {
                            server.allocator = alloc;
                            std.debug.print("unexpected relay outcome={s} injected={any}\n", .{ @tagName(outcome), fault.has_induced_failure });
                            return error.TestUnexpectedResult;
                        },
                    }
                };
                server.allocator = alloc;
                // Successfully swapped RVG2/Lotus candidates retain the fault
                // allocator. Disarm it too before the healthy retry/duplicate;
                // changing only Server.allocator leaves those stores faulted.
                fault.fail_index = std.math.maxInt(usize);
                if (!accepted) {
                    refusals += 1;
                    try std.testing.expect(fault.has_induced_failure);
                    try std.testing.expectEqual(@as(usize, @intFromBool(existing)), server.slowmode_last.count());
                    try std.testing.expectEqual(if (existing) @as(?u64, 0) else null, server.slowmode_last.get(key));
                    try std.testing.expectEqual(@as(usize, 0), target.send_len);
                    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_event_log.len());
                    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_outbox.len());
                    var empty_history: [1]lotus.Message = undefined;
                    try std.testing.expectEqual(@as(usize, 0), (try server.history.latest("#retry", 1, &empty_history)).len);
                    const replay_after = try server.relay_v2_replay_guard.encodeCheckpoint(alloc);
                    defer alloc.free(replay_after);
                    try std.testing.expectEqualSlices(u8, replay_before, replay_after);
                    if (authoring) server.injectWebhookPost(&post) else try std.testing.expect(server.deliverRelayV2(msg, wire, origin.shortId()) == .accepted);
                }
                try std.testing.expectEqual(@as(usize, 1), server.relay_v2_event_log.len());
                try std.testing.expect((server.slowmode_last.get(key) orelse return error.TestUnexpectedResult) != 0);
                try std.testing.expectEqual(@as(usize, 1), countOccurrences(target.send_buf[0..target.send_len], body));
                var history: [2]lotus.Message = undefined;
                try std.testing.expectEqual(@as(usize, 1), (try server.history.latest("#retry", 2, &history)).len);
                if (!authoring) {
                    const delivered_len = target.send_len;
                    try std.testing.expect(server.deliverRelayV2(msg, wire, origin.shortId()) == .duplicate);
                    try std.testing.expectEqual(delivered_len, target.send_len);
                }
                if (!fault.has_induced_failure) {
                    completed = true;
                    break;
                }
            }
            try std.testing.expect(completed and refusals > 0);
        }
    }
}

test "MESSAGE_V2 webhook admits exact signed server identity and rejects spoofed authority" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var local = try node_identity.fromSeed(@as([32]u8, @splat(0x41)), "webhook-authority");
    defer local.deinit();
    var origin = try node_identity.fromSeed(@as([32]u8, @splat(0x42)), "webhook-authority");
    defer origin.deinit();
    const root = std.fmt.bytesToHex(origin.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&root};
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
    const target_id = try addTestLocalClient(server, "Target", null);
    const target = server.connFor(target_id).?;
    _ = try server.world.join("#webhook", worldIdFromClient(target_id));
    try std.testing.expect(server.world.channelHasFlag("#webhook", .no_external));
    var peer: s2s_link.S2sLink = undefined;
    try addTestRelayHomes(server, &peer, origin.shortId(), &.{"Resident"});
    defer peer.deinit();
    try std.testing.expect(server.meshNickHomeNode("Bot") == null);

    const before = try server.relay_v2_replay_guard.encodeCheckpoint(alloc);
    defer alloc.free(before);
    const prefixes = [_][]const u8{
        "=Bot!webhook@other-origin.test",
        "=Bot!ordinary@relay-origin.test",
        "Target!webhook@relay-origin.test",
        "Bot!webhook@relay-origin.test",
        "=Bot!webhook@relay-origin.test",
        "Bot!webhook@relay-origin.test",
        "Bot!webhook@relay-origin.test",
    };
    for (prefixes, 0..) |prefix, index| {
        var pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
        var signature: [message_relay_v2.sig_len]u8 = undefined;
        var msg = message_relay_v2.RelayMessage{
            .verb = .privmsg,
            .target = "#webhook",
            .source_prefix = prefix,
            .account = if (index == 3) "forged-account" else "",
            .sender_route_id = if (index == 5) @as(message_relay_v2.RouteId, @splat(0x5a)) else null,
            .text = "forged webhook",
            .scope_kind = .channel,
            .origin_node = origin.shortId(),
            .hlc = server.nextMeshHlc(),
        };
        try message_relay_v2.stampOrigin(alloc, &msg, &origin.sign_kp, &pubkey, &signature);
        if (index == 4) msg.text = "tampered after signing";
        const wire = try message_relay_v2.encode(alloc, msg);
        defer alloc.free(wire);
        switch (server.deliverRelayV2(msg, wire, origin.shortId())) {
            .accepted, .duplicate => return error.TestUnexpectedResult,
            .retry, .permanent => {},
        }
        try std.testing.expectEqual(@as(usize, 0), target.send_len);
        try std.testing.expectEqual(@as(usize, 0), server.relay_v2_event_log.len());
        const after = try server.relay_v2_replay_guard.encodeCheckpoint(alloc);
        defer alloc.free(after);
        try std.testing.expectEqualSlices(u8, before, after);
    }

    var pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
    var signature: [message_relay_v2.sig_len]u8 = undefined;
    var valid = message_relay_v2.RelayMessage{
        .verb = .privmsg,
        .target = "#webhook",
        .source_prefix = "=Target!webhook@relay-origin.test",
        .text = "verified webhook",
        .scope_kind = .channel,
        .origin_node = origin.shortId(),
        .hlc = server.nextMeshHlc(),
    };
    try message_relay_v2.stampOrigin(alloc, &valid, &origin.sign_kp, &pubkey, &signature);
    const wire = try message_relay_v2.encode(alloc, valid);
    defer alloc.free(wire);
    try std.testing.expect(server.deliverRelayV2(valid, wire, origin.shortId()) == .accepted);
    try expectContains(target.send_buf[0..target.send_len], ":=Target!webhook@relay-origin.test PRIVMSG #webhook :verified webhook");
    const delivered_len = target.send_len;
    try std.testing.expect(server.deliverRelayV2(valid, wire, origin.shortId()) == .duplicate);
    try std.testing.expectEqual(delivered_len, target.send_len);
}

test "MESSAGE_V2 unknown home retries then converges and delivers once" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;

    var local = try node_identity.fromSeed(@as([32]u8, @splat(0x31)), "relay-v2-unknown-home");
    defer local.deinit();
    var origin = try node_identity.fromSeed(@as([32]u8, @splat(0x32)), "relay-v2-unknown-home");
    defer origin.deinit();
    const origin_root = std.fmt.bytesToHex(origin.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&origin_root};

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

    const target_id = try addTestLocalClient(server, "Target", null);
    const target = server.connFor(target_id).?;
    _ = try server.world.join("#room", worldIdFromClient(target_id));

    var pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
    var signature: [message_relay_v2.sig_len]u8 = undefined;
    var msg = message_relay_v2.RelayMessage{
        .verb = .privmsg,
        .target = "#room",
        .source_prefix = "ghost!u@origin.test",
        .text = "unknown home waits for authority",
        .scope_kind = .channel,
        .origin_node = origin.shortId(),
        .hlc = server.nextMeshHlc(),
    };
    try message_relay_v2.stampOrigin(alloc, &msg, &origin.sign_kp, &pubkey, &signature);
    const wire = try message_relay_v2.encode(alloc, msg);
    defer alloc.free(wire);

    const first = server.deliverRelayV2(msg, wire, origin.shortId());
    const first_reason = switch (first) {
        .retry => |reason| reason,
        else => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(RelayV2DeferredReason.unknown_home_authority, first_reason);
    try std.testing.expectEqual(@as(usize, 0), target.send_len);
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_event_log.len());
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_outbox.len());

    // Converge sender home at the signed origin, then admit once.
    var peer: s2s_link.S2sLink = undefined;
    try peer.init(.{
        .allocator = alloc,
        .local_node_id = origin.shortId(),
        .remote_node_id = local.shortId(),
        .local_epoch_ms = 1000,
        .server_name = "origin.onyx",
        .config = .{ .require_signed_frames = false },
    });
    defer peer.deinit();
    const link = try alloc.create(s2s_link.S2sLink);
    try link.init(.{
        .allocator = alloc,
        .local_node_id = local.shortId(),
        .remote_node_id = origin.shortId(),
        .local_epoch_ms = 1001,
        .server_name = "self.onyx",
        .config = .{ .require_signed_frames = false },
    });
    const link_id = try server.rx().clients.alloc(ConnState.init(-1));
    server.rx().clients.get(link_id).?.s2s = link;

    try peer.start(50);
    try peer.sendMembership("#room", "ghost", 0, 100, true, .{ .username = "ghost", .host = "h" }, "");
    try pumpLinkPair(&peer, link, alloc);
    try std.testing.expect(link.established());
    try std.testing.expectEqual(@as(?s2s_link.NodeId, origin.shortId()), server.meshNickHomeNode("ghost"));

    const second = server.deliverRelayV2(msg, wire, origin.shortId());
    switch (second) {
        .accepted => {},
        else => return error.TestUnexpectedResult,
    }
    try expectContains(target.send_buf[0..target.send_len], ":ghost!u@origin.test PRIVMSG #room :unknown home waits for authority\r\n");
    const delivered_len = target.send_len;

    const third = server.deliverRelayV2(msg, wire, origin.shortId());
    switch (third) {
        .duplicate => {},
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(delivered_len, target.send_len);
}

test "MESSAGE_V2 unknown home convergence to different node drops permanently" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;

    var local = try node_identity.fromSeed(@as([32]u8, @splat(0x33)), "relay-v2-unknown-mismatch");
    defer local.deinit();
    var origin = try node_identity.fromSeed(@as([32]u8, @splat(0x34)), "relay-v2-unknown-mismatch");
    defer origin.deinit();
    const origin_root = std.fmt.bytesToHex(origin.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&origin_root};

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

    const target_id = try addTestLocalClient(server, "Target", null);
    const target = server.connFor(target_id).?;
    _ = try server.world.join("#room", worldIdFromClient(target_id));

    var pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
    var signature: [message_relay_v2.sig_len]u8 = undefined;
    var msg = message_relay_v2.RelayMessage{
        .verb = .privmsg,
        .target = "#room",
        .source_prefix = "ghost!u@origin.test",
        .text = "different home must drop",
        .scope_kind = .channel,
        .origin_node = origin.shortId(),
        .hlc = server.nextMeshHlc(),
    };
    try message_relay_v2.stampOrigin(alloc, &msg, &origin.sign_kp, &pubkey, &signature);
    const wire = try message_relay_v2.encode(alloc, msg);
    defer alloc.free(wire);

    const first = server.deliverRelayV2(msg, wire, origin.shortId());
    switch (first) {
        .retry => |reason| try std.testing.expectEqual(RelayV2DeferredReason.unknown_home_authority, reason),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 0), target.send_len);

    var other_peer: s2s_link.S2sLink = undefined;
    try other_peer.init(.{
        .allocator = alloc,
        .local_node_id = 0xDEAD_BEEF,
        .remote_node_id = local.shortId(),
        .local_epoch_ms = 2000,
        .server_name = "other.onyx",
        .config = .{ .require_signed_frames = false },
    });
    defer other_peer.deinit();
    const other_link = try alloc.create(s2s_link.S2sLink);
    try other_link.init(.{
        .allocator = alloc,
        .local_node_id = local.shortId(),
        .remote_node_id = 0xDEAD_BEEF,
        .local_epoch_ms = 2001,
        .server_name = "self.onyx",
        .config = .{ .require_signed_frames = false },
    });
    const link_id = try server.rx().clients.alloc(ConnState.init(-1));
    server.rx().clients.get(link_id).?.s2s = other_link;

    try other_peer.start(50);
    try other_peer.sendMembership("#room", "ghost", 0, 100, true, .{ .username = "ghost", .host = "h" }, "");
    try pumpLinkPair(&other_peer, other_link, alloc);
    try std.testing.expect(other_link.established());
    try std.testing.expectEqual(@as(?s2s_link.NodeId, 0xDEAD_BEEF), server.meshNickHomeNode("ghost"));

    const second = server.deliverRelayV2(msg, wire, origin.shortId());
    try std.testing.expect(second == .permanent);
    try std.testing.expectEqual(@as(usize, 0), target.send_len);
    try std.testing.expectEqual(@as(u64, 1), server.rejected_relay_home_mismatch);
}

test "MESSAGE_V2 deferred unknown-home expires without delivery" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;

    var local = try node_identity.fromSeed(@as([32]u8, @splat(0x35)), "relay-v2-unknown-expiry");
    defer local.deinit();
    var origin = try node_identity.fromSeed(@as([32]u8, @splat(0x36)), "relay-v2-unknown-expiry");
    defer origin.deinit();
    const origin_root = std.fmt.bytesToHex(origin.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&origin_root};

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

    const target_id = try addTestLocalClient(server, "Target", null);
    const target = server.connFor(target_id).?;
    _ = try server.world.join("#room", worldIdFromClient(target_id));

    var pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
    var signature: [message_relay_v2.sig_len]u8 = undefined;
    var msg = message_relay_v2.RelayMessage{
        .verb = .privmsg,
        .target = "#room",
        .source_prefix = "ghost!u@origin.test",
        .text = "deferred unknown home should expire",
        .scope_kind = .channel,
        .origin_node = origin.shortId(),
        .hlc = server.nextMeshHlc(),
    };
    try message_relay_v2.stampOrigin(alloc, &msg, &origin.sign_kp, &pubkey, &signature);
    const wire = try message_relay_v2.encode(alloc, msg);
    defer alloc.free(wire);
    const owned = try message_relay_v2.decode(alloc, wire);
    var inbound = s2s_link.InboundMessageV2{
        .owned = owned,
        .wire = try alloc.dupe(u8, wire),
        .via_peer = origin.shortId(),
    };
    try std.testing.expect(server.deferRelayV2(&inbound, .unknown_home_authority));
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_deferred_len);
    server.relay_v2_deferred[0].first_deferred_ms = server.meshWallMs() - (relay_v2_unknown_home_retry_ttl_ms + 1);
    server.retryDeferredRelayV2();
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_deferred_len);
    try std.testing.expectEqual(@as(usize, 0), target.send_len);
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_event_log.len());
}

test "MESSAGE_V2 signed member modes bypass unknown-home retry" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;

    var local = try node_identity.fromSeed(@as([32]u8, @splat(0x37)), "relay-v2-membermode-bypass");
    defer local.deinit();
    var origin = try node_identity.fromSeed(@as([32]u8, @splat(0x38)), "relay-v2-membermode-bypass");
    defer origin.deinit();
    const origin_root = std.fmt.bytesToHex(origin.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&origin_root};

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

    const target_id = try addTestLocalClient(server, "Target", null);
    const target = server.connFor(target_id).?;
    _ = try server.world.join("#room", worldIdFromClient(target_id));

    var pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
    var signature: [message_relay_v2.sig_len]u8 = undefined;
    var msg = message_relay_v2.RelayMessage{
        .verb = .privmsg,
        .target = "#room",
        .source_prefix = "ghost!u@origin.test",
        .text = "signed member modes bypass unknown home",
        .scope_kind = .channel,
        .origin_node = origin.shortId(),
        .hlc = server.nextMeshHlc(),
        .sender_member_modes = 0,
    };
    try message_relay_v2.stampOrigin(alloc, &msg, &origin.sign_kp, &pubkey, &signature);
    const wire = try message_relay_v2.encode(alloc, msg);
    defer alloc.free(wire);

    const out = server.deliverRelayV2(msg, wire, origin.shortId());
    switch (out) {
        .accepted => {},
        else => return error.TestUnexpectedResult,
    }
    try expectContains(target.send_buf[0..target.send_len], ":ghost!u@origin.test PRIVMSG #room :signed member modes bypass unknown home\r\n");
}

test "MESSAGE_V2 known-home mismatch with signed member modes still drops permanently" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;

    var local = try node_identity.fromSeed(@as([32]u8, @splat(0x39)), "relay-v2-mismatch-membermode");
    defer local.deinit();
    var origin = try node_identity.fromSeed(@as([32]u8, @splat(0x3a)), "relay-v2-mismatch-membermode");
    defer origin.deinit();
    const origin_root = std.fmt.bytesToHex(origin.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&origin_root};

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

    const target_id = try addTestLocalClient(server, "Target", null);
    const target = server.connFor(target_id).?;
    _ = try server.world.join("#room", worldIdFromClient(target_id));

    var other_peer: s2s_link.S2sLink = undefined;
    try other_peer.init(.{
        .allocator = alloc,
        .local_node_id = 0xDEAD_BEEF,
        .remote_node_id = local.shortId(),
        .local_epoch_ms = 2000,
        .server_name = "other.onyx",
        .config = .{ .require_signed_frames = false },
    });
    defer other_peer.deinit();
    const other_link = try alloc.create(s2s_link.S2sLink);
    try other_link.init(.{
        .allocator = alloc,
        .local_node_id = local.shortId(),
        .remote_node_id = 0xDEAD_BEEF,
        .local_epoch_ms = 2001,
        .server_name = "self.onyx",
        .config = .{ .require_signed_frames = false },
    });
    const link_id = try server.rx().clients.alloc(ConnState.init(-1));
    server.rx().clients.get(link_id).?.s2s = other_link;

    try other_peer.start(50);
    try other_peer.sendMembership("#room", "ghost", 0, 100, true, .{ .username = "ghost", .host = "h" }, "");
    try pumpLinkPair(&other_peer, other_link, alloc);
    try std.testing.expect(other_link.established());
    try std.testing.expectEqual(@as(?s2s_link.NodeId, 0xDEAD_BEEF), server.meshNickHomeNode("ghost"));

    var pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
    var signature: [message_relay_v2.sig_len]u8 = undefined;
    var msg = message_relay_v2.RelayMessage{
        .verb = .privmsg,
        .target = "#room",
        .source_prefix = "ghost!u@origin.test",
        .text = "member modes must not launder a home mismatch",
        .scope_kind = .channel,
        .origin_node = origin.shortId(),
        .hlc = server.nextMeshHlc(),
        .sender_member_modes = 0,
    };
    try message_relay_v2.stampOrigin(alloc, &msg, &origin.sign_kp, &pubkey, &signature);
    const wire = try message_relay_v2.encode(alloc, msg);
    defer alloc.free(wire);

    const out = server.deliverRelayV2(msg, wire, origin.shortId());
    try std.testing.expect(out == .permanent);
    try std.testing.expectEqual(@as(usize, 0), target.send_len);
    try std.testing.expectEqual(@as(u64, 1), server.rejected_relay_home_mismatch);

    // A signed direct sender route may bridge only missing multi-hop roster
    // state. It must never override an explicit residence conflict.
    var direct = msg;
    direct.target = "Target";
    direct.text = "signed route must not launder a home mismatch";
    direct.scope_kind = .direct;
    direct.sender_member_modes = null;
    direct.sender_route_id = try message_relay_v2.routeId(@splat(0x71));
    direct.recipient_route_id = try message_relay_v2.routeId(@splat(0x72));
    direct.hlc = server.nextMeshHlc();
    try message_relay_v2.stampOrigin(alloc, &direct, &origin.sign_kp, &pubkey, &signature);
    const direct_wire = try message_relay_v2.encode(alloc, direct);
    defer alloc.free(direct_wire);
    const direct_out = server.deliverRelayV2(direct, direct_wire, origin.shortId());
    try std.testing.expect(direct_out == .permanent);
    try std.testing.expectEqual(@as(usize, 0), target.send_len);
    try std.testing.expectEqual(@as(u64, 2), server.rejected_relay_home_mismatch);
}

// ---------------------------------------------------------------------------
// CHANNEL_PROP CRDT multi-hop origin signing (daemon paths)
// ---------------------------------------------------------------------------

/// A borrowed-slice CHANNEL_PROP fact shaped like `S2sPeer.ChannelPropDelta`,
/// for feeding the daemon's `applyRemoteChannelProp` (which reads slices and
/// dupes into the clock). Tests own the backing buffers.
const TestPropFact = struct {
    channel: []const u8,
    key: []const u8,
    value: []const u8,
    owner: []const u8,
    hlc: u64,
    present: bool,
    origin_node: u64,
    origin_pubkey: []const u8 = "",
    origin_sig: []const u8 = "",
};

/// Build a CHANNEL_PROP fact signed by `kp` at its self-certified origin id.
fn buildSignedProp(
    kp: *const sign_mod.KeyPair,
    channel: []const u8,
    key: []const u8,
    value: []const u8,
    owner: []const u8,
    hlc: u64,
    present: bool,
    pk_buf: *[channel_prop_event.pubkey_len]u8,
    sig_buf: *[channel_prop_event.sig_len]u8,
) !TestPropFact {
    var ev = channel_prop_event.ChannelPropEvent{
        .present = present,
        .origin_node = channel_prop_event.originShortId(kp.public_key),
        .hlc = hlc,
        .channel = channel,
        .key = key,
        .value = value,
        .owner = owner,
    };
    const transcript = try channel_prop_event.originTranscript(std.testing.allocator, ev);
    defer std.testing.allocator.free(transcript);
    try channel_prop_event.signInPlace(&ev, kp, transcript, pk_buf, sig_buf);
    return .{
        .channel = channel,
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

test "channel prop: a locally-authored fact is signed and verifies against its origin" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x71)), "local");
        defer ident.deinit();
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .node_id = ident.shortId(), .node_identity = &ident }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        var pk_buf: [channel_prop_event.pubkey_len]u8 = undefined;
        var sig_buf: [channel_prop_event.sig_len]u8 = undefined;
        const ps = server.signLocalChannelProp(true, "#room", "TOPICLOCK", "1", "alice", 100, &pk_buf, &sig_buf);
        try std.testing.expectEqual(ident.shortId(), ps.node);
        try std.testing.expectEqual(@as(usize, channel_prop_event.pubkey_len), ps.pubkey.len);

        // Store + read back; the stored signature self-certifies the local origin.
        try std.testing.expect(server.recordChannelPropClock("#room", "TOPICLOCK", "alice", 100, true, ps.node, ps.pubkey, ps.sig));
        const clock = server.channelPropClock("#room", "TOPICLOCK").?;
        const ev = channel_prop_event.ChannelPropEvent{
            .present = true,
            .origin_node = clock.origin_node,
            .hlc = clock.hlc,
            .channel = "#room",
            .key = "TOPICLOCK",
            .value = "1",
            .owner = "alice",
            .origin_pubkey = clock.origin_pubkey,
            .origin_sig = clock.origin_sig,
        };
        try std.testing.expectEqual(channel_prop_event.VerifyOutcome.verified, try channel_prop_event.verifyOrigin(std.testing.allocator, ev));
    } else return error.SkipZigTest;
}

test "channel prop: an inbound signed fact verifies, applies, and is stored for re-broadcast" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        const founder_id = try addTestLocalClient(&server, "Founder", null);
        _ = try server.world.join("#mesh", worldIdFromClient(founder_id));

        var kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x82)));
        defer kp.deinit();
        var pk_buf: [channel_prop_event.pubkey_len]u8 = undefined;
        var sig_buf: [channel_prop_event.sig_len]u8 = undefined;
        const fact = try buildSignedProp(&kp, "#mesh", "SUBJECT", "hello", "remoteacct", 500, true, &pk_buf, &sig_buf);

        try std.testing.expect(server.applyRemoteChannelProp(fact));
        try std.testing.expectEqual(@as(u64, 0), server.rejected_relay_signatures);

        // The ORIGINAL author's origin + signature were stored verbatim (NOT this
        // node's), so a re-broadcast/burst re-emits the original author's signature.
        const clock = server.channelPropClock("#mesh", "SUBJECT").?;
        try std.testing.expectEqual(fact.origin_node, clock.origin_node);
        try std.testing.expectEqualSlices(u8, fact.origin_pubkey, clock.origin_pubkey);
        try std.testing.expectEqualSlices(u8, fact.origin_sig, clock.origin_sig);

        // burstPropOrigin re-derives the emit attribution and, because the live tuple
        // still matches the signed one, re-emits the ORIGINAL author's (pubkey, sig).
        const origin = server.burstPropOrigin(clock, true, "hello", "remoteacct");
        try std.testing.expectEqual(fact.origin_node, origin.node);
        try std.testing.expectEqualSlices(u8, fact.origin_pubkey, origin.pubkey);
        try std.testing.expectEqualSlices(u8, fact.origin_sig, origin.sig);
    } else return error.SkipZigTest;
}

test "channel prop: a forged inbound fact is rejected, counted, and not applied" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        const founder_id = try addTestLocalClient(&server, "Founder", null);
        _ = try server.world.join("#mesh", worldIdFromClient(founder_id));

        var kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x83)));
        defer kp.deinit();
        var pk_buf: [channel_prop_event.pubkey_len]u8 = undefined;
        var sig_buf: [channel_prop_event.sig_len]u8 = undefined;

        // (1) Tampered value after signing: structure valid, signature is not.
        var tampered = try buildSignedProp(&kp, "#mesh", "K", "original", "alice", 600, true, &pk_buf, &sig_buf);
        tampered.value = "tampered value the origin never authored";
        try std.testing.expect(!server.applyRemoteChannelProp(tampered));
        try std.testing.expectEqual(@as(u64, 1), server.rejected_relay_signatures);
        try std.testing.expect(server.channelPropClock("#mesh", "K") == null);

        // (2) A pubkey whose originShortId does not self-certify the claimed origin.
        var bad_origin = try buildSignedProp(&kp, "#mesh", "K2", "v", "alice", 601, true, &pk_buf, &sig_buf);
        bad_origin.origin_node = channel_prop_event.originShortId(kp.public_key) ^ 0x1;
        try std.testing.expect(!server.applyRemoteChannelProp(bad_origin));
        try std.testing.expectEqual(@as(u64, 2), server.rejected_relay_signatures);
        try std.testing.expect(server.channelPropClock("#mesh", "K2") == null);

        // (3) Tampered owner/channel/key each break verification too.
        inline for (.{ "owner", "channel", "key" }) |field| {
            var t = try buildSignedProp(&kp, "#mesh", "K3", "v", "alice", 602, true, &pk_buf, &sig_buf);
            @field(t, field) = "HIJACKED";
            try std.testing.expect(!server.applyRemoteChannelProp(t));
            try std.testing.expect(server.channelPropClock("#mesh", "K3") == null);
        }
        try std.testing.expectEqual(@as(u64, 5), server.rejected_relay_signatures);
    } else return error.SkipZigTest;
}

test "channel prop: a re-broadcast preserves the ORIGINAL author's signature (multi-hop)" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        const founder_id = try addTestLocalClient(&server, "Founder", null);
        _ = try server.world.join("#mesh", worldIdFromClient(founder_id));

        // A THIRD node authored the fact; THIS node is a relay with its own identity.
        var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x84)), "relay");
        defer ident.deinit();
        server.config.node_id = ident.shortId();
        server.config.node_identity = &ident;

        var author = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x90)));
        defer author.deinit();
        var pk_buf: [channel_prop_event.pubkey_len]u8 = undefined;
        var sig_buf: [channel_prop_event.sig_len]u8 = undefined;
        const fact = try buildSignedProp(&author, "#mesh", "OWNERKEY", "v", "carol", 700, true, &pk_buf, &sig_buf);
        // Sanity: the author is NOT this relay node.
        try std.testing.expect(fact.origin_node != ident.shortId());

        try std.testing.expect(server.applyRemoteChannelProp(fact));
        const clock = server.channelPropClock("#mesh", "OWNERKEY").?;

        // The re-broadcast attribution is the AUTHOR's, not the relay's: a receiver
        // self-certifies `originShortId(pubkey) == origin_node` (the author), which is
        // the whole point of multi-hop CRDT signing.
        const origin = server.burstPropOrigin(clock, true, "v", "carol");
        try std.testing.expectEqual(fact.origin_node, origin.node);
        try std.testing.expectEqualSlices(u8, fact.origin_pubkey, origin.pubkey);
        const reemit = channel_prop_event.ChannelPropEvent{
            .present = true,
            .origin_node = origin.node,
            .hlc = clock.hlc,
            .channel = "#mesh",
            .key = "OWNERKEY",
            .value = "v",
            .owner = "carol",
            .origin_pubkey = origin.pubkey,
            .origin_sig = origin.sig,
        };
        try std.testing.expectEqual(channel_prop_event.VerifyOutcome.verified, try channel_prop_event.verifyOrigin(std.testing.allocator, reemit));
    } else return error.SkipZigTest;
}

test "channel prop: a legacy unsigned inbound fact still applies (backward compat)" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        const founder_id = try addTestLocalClient(&server, "Founder", null);
        _ = try server.world.join("#mesh", worldIdFromClient(founder_id));

        // No origin_pubkey/origin_sig: the legacy unsigned path, applied unchanged.
        const fact = TestPropFact{
            .channel = "#mesh",
            .key = "LEGACY",
            .value = "unsigned still flows",
            .owner = "dave",
            .hlc = 800,
            .present = true,
            .origin_node = 99,
        };
        try std.testing.expect(server.applyRemoteChannelProp(fact));
        try std.testing.expectEqual(@as(u64, 0), server.rejected_relay_signatures);
        const clock = server.channelPropClock("#mesh", "LEGACY").?;
        try std.testing.expectEqual(@as(usize, 0), clock.origin_pubkey.len);
        try std.testing.expectEqual(@as(usize, 0), clock.origin_sig.len);
        // An unsigned clock re-emits an unsigned origin (legacy LWW at the receiver).
        const origin = server.burstPropOrigin(clock, true, "unsigned still flows", "dave");
        try std.testing.expectEqual(@as(u64, 99), origin.node);
        try std.testing.expectEqual(@as(usize, 0), origin.pubkey.len);
    } else return error.SkipZigTest;
}

// ---------------------------------------------------------------------------
// ENTITY_PROP CRDT multi-hop origin signing (user/member daemon paths)
// ---------------------------------------------------------------------------

// A borrowed-slice ENTITY_PROP fact shaped like `S2sPeer.EntityPropDelta`, for
// feeding the daemon's `applyRemoteEntityProp`. Tests own the backing buffers.
test "E5E1 remote identity namespace quarantine precedes signatures clocks stores and authority" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const baseline_hlc = server.nextMeshHlc();
    const baseline_clock = server.mesh_clock;
    const baseline_signatures = server.rejected_relay_signatures;
    const baseline_authority = server.rejected_relay_home_mismatch;
    const quarantined = [_]TestEntityPropFact{
        .{ .kind = .user, .entity = "alice", .key = "identity.key.primary", .value = "bad", .owner = "alice", .hlc = baseline_hlc + 1, .present = true, .origin_node = 7, .origin_pubkey = "forged", .origin_sig = "forged" },
        .{ .kind = .user, .entity = "alice", .key = "IDENTITY.KEY.", .value = "", .owner = "alice", .hlc = baseline_hlc + 2, .present = false, .origin_node = 7 },
        .{ .kind = .user, .entity = "alice", .key = "Identity.Residence.0000000000000007", .value = "bad", .owner = "alice", .hlc = baseline_hlc + 3, .present = true, .origin_node = 7 },
        .{ .kind = .user, .entity = "alice", .key = "identity.residence.abc", .value = "", .owner = "alice", .hlc = baseline_hlc + 4, .present = false, .origin_node = 7 },
    };
    for (quarantined) |fact| {
        try std.testing.expect(!server.applyRemoteEntityProp(fact));
        try std.testing.expect(server.entityPropClock(.user, fact.entity, fact.key) == null);
        try std.testing.expectError(
            error.PropMissing,
            server.props.getPropRaw(.{ .kind = .user, .id = fact.entity }, fact.key),
        );
        try std.testing.expectEqual(baseline_clock.last_physical, server.mesh_clock.last_physical);
        try std.testing.expectEqual(baseline_clock.last_stamp, server.mesh_clock.last_stamp);
        try std.testing.expectEqual(baseline_signatures, server.rejected_relay_signatures);
        try std.testing.expectEqual(baseline_authority, server.rejected_relay_home_mismatch);
    }
    try std.testing.expectEqual(@as(u64, quarantined.len), server.remote_identity_props_quarantined);

    const near = TestEntityPropFact{ .kind = .user, .entity = "alice", .key = "identity.keyX.keep", .value = "ordinary", .owner = "alice", .hlc = baseline_hlc + 10, .present = true, .origin_node = 7 };
    try std.testing.expect(server.applyRemoteEntityProp(near));
    try std.testing.expectEqualStrings("ordinary", (try server.props.getPropRaw(.{ .kind = .user, .id = "alice" }, near.key)).value);

    const member = TestEntityPropFact{ .kind = .member, .entity = "#room:alice", .key = "identity.key.primary", .value = "member", .owner = "alice", .hlc = baseline_hlc + 11, .present = true, .origin_node = 7 };
    try std.testing.expect(server.applyRemoteEntityProp(member));
    try std.testing.expectEqualStrings("member", (try server.props.getPropRaw(.{ .kind = .member, .id = member.entity }, member.key)).value);
}

test "E5E1 local identity add residence and delete never export to plaintext or secured links" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var plain_local: s2s_link.S2sLink = undefined;
    try plain_local.init(.{ .allocator = allocator, .local_node_id = 0xA1, .remote_node_id = 0xA2, .local_epoch_ms = 1000, .server_name = "e5e1-local.test", .config = .{ .require_signed_frames = false } });
    defer plain_local.deinit();
    var plain_remote: s2s_link.S2sLink = undefined;
    try plain_remote.init(.{ .allocator = allocator, .local_node_id = 0xA2, .remote_node_id = 0xA1, .local_epoch_ms = 2000, .server_name = "e5e1-remote.test", .config = .{ .require_signed_frames = false } });
    defer plain_remote.deinit();
    try plain_local.start(10);
    var round: usize = 0;
    while (round < 32) : (round += 1) {
        const local_wire = try allocator.dupe(u8, plain_local.outbound());
        defer allocator.free(local_wire);
        const remote_wire = try allocator.dupe(u8, plain_remote.outbound());
        defer allocator.free(remote_wire);
        plain_local.clearOutbound();
        plain_remote.clearOutbound();
        if (local_wire.len == 0 and remote_wire.len == 0) break;
        if (local_wire.len != 0) try plain_remote.feed(local_wire, round + 11, 0xE5E1 +% round);
        if (remote_wire.len != 0) try plain_local.feed(remote_wire, round + 11, 0x1E5E +% round);
    }
    try std.testing.expect(plain_local.established());

    var secured = try SessionReplayTestPair.initWithSeeds(allocator, 0xB1, 0xB2);
    defer secured.deinit();
    secured.a.clearOutbound();
    secured.b.clearOutbound();

    var server = Server.init(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const plain_id = try server.rx().clients.alloc(ConnState.init(-1));
    const plain_conn = server.rx().clients.get(plain_id).?;
    plain_conn.overflow_allocator = allocator;
    plain_conn.token = try tokenFromId(plain_id);
    plain_conn.send_armed = true;
    plain_conn.sendq_cap = default_sendq_cap;
    plain_conn.s2s = &plain_local;
    const secured_id = try server.rx().clients.alloc(ConnState.init(-1));
    const secured_conn = server.rx().clients.get(secured_id).?;
    secured_conn.overflow_allocator = allocator;
    secured_conn.token = try tokenFromId(secured_id);
    secured_conn.send_armed = true;
    secured_conn.sendq_cap = default_sendq_cap;
    secured_conn.s2s_secured = &secured.a;
    defer {
        plain_conn.s2s = null;
        secured_conn.s2s_secured = null;
        _ = server.rx().clients.free(plain_id);
        _ = server.rx().clients.free(secured_id);
    }

    const entity = ircx_prop_store.Entity{ .kind = .user, .id = "alice" };
    _ = try server.props.setProp(entity, "identity.key.primary", "local-key", .{ .id = "alice", .access = .user });
    server.propagateLocalEntityPropAt(true, .user, "alice", "identity.key.primary", "local-key", "alice", 100);
    _ = try server.props.setProp(entity, "identity.residence.0000000000000001", "local-proof", .{ .id = "alice", .access = .user });
    server.propagateLocalEntityPropAt(true, .user, "alice", "identity.residence.0000000000000001", "local-proof", "alice", 101);
    try server.props.deleteProp(entity, "identity.key.primary");
    server.propagateLocalEntityPropAt(false, .user, "alice", "identity.key.primary", "", "alice", 102);

    try std.testing.expect(server.entityPropClock(.user, "alice", "identity.key.primary") != null);
    try std.testing.expect(server.entityPropClock(.user, "alice", "identity.residence.0000000000000001") != null);
    try std.testing.expectEqual(@as(usize, 0), plain_conn.send_len);
    try std.testing.expectEqual(@as(usize, 0), plain_conn.send_overflow.items.len);
    try std.testing.expectEqual(@as(usize, 0), secured_conn.send_len);
    try std.testing.expectEqual(@as(usize, 0), secured_conn.send_overflow.items.len);
    try std.testing.expectEqual(@as(usize, 0), plain_local.outbound().len);
    try std.testing.expectEqual(@as(usize, 0), secured.a.outbound().len);
}

test "remote property admission advances HLC only for accepted channel and entity facts" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const baseline = server.nextMeshHlc();
    const baseline_clock = server.mesh_clock;
    const invalid_channel_facts = [_]TestPropFact{
        .{ .channel = "#mesh", .key = "BADVALUE", .value = "line\nbreak", .owner = "remote", .hlc = baseline + 10, .present = true, .origin_node = 9 },
        .{ .channel = "#mesh", .key = "BADOWNER", .value = "safe", .owner = "bad:owner", .hlc = baseline + 11, .present = true, .origin_node = 9 },
        .{ .channel = "#mesh", .key = "OID", .value = "read-only", .owner = "remote", .hlc = baseline + 12, .present = true, .origin_node = 9 },
    };
    for (invalid_channel_facts) |fact| {
        try std.testing.expect(!server.applyRemoteChannelProp(fact));
        try std.testing.expect(server.channelPropClock(fact.channel, fact.key) == null);
        try std.testing.expectError(
            error.PropMissing,
            server.props.getPropRaw(.{ .kind = .channel, .id = fact.channel }, fact.key),
        );
        try std.testing.expectEqual(baseline_clock.last_physical, server.mesh_clock.last_physical);
        try std.testing.expectEqual(baseline_clock.last_stamp, server.mesh_clock.last_stamp);
    }

    const invalid_entity_facts = [_]TestEntityPropFact{
        .{ .kind = .user, .entity = "alice", .key = "BADVALUE", .value = "line\nbreak", .owner = "alice", .hlc = baseline + 13, .present = true, .origin_node = 9 },
        .{ .kind = .member, .entity = "#mesh:alice", .key = "BADOWNER", .value = "safe", .owner = "bad owner", .hlc = baseline + 14, .present = true, .origin_node = 9 },
    };
    for (invalid_entity_facts) |fact| {
        try std.testing.expect(!server.applyRemoteEntityProp(fact));
        try std.testing.expect(server.entityPropClock(fact.kind, fact.entity, fact.key) == null);
        try std.testing.expectError(
            error.PropMissing,
            server.props.getPropRaw(.{ .kind = fact.kind.toStoreKind(), .id = fact.entity }, fact.key),
        );
        try std.testing.expectEqual(baseline_clock.last_physical, server.mesh_clock.last_physical);
        try std.testing.expectEqual(baseline_clock.last_stamp, server.mesh_clock.last_stamp);
    }

    const channel_hlc = baseline + 100;
    const accepted_channel = TestPropFact{
        .channel = "#mesh",
        .key = "CUSTOM",
        .value = "committed",
        .owner = "remote",
        .hlc = channel_hlc,
        .present = true,
        .origin_node = 9,
    };
    try std.testing.expect(server.applyRemoteChannelProp(accepted_channel));
    try std.testing.expectEqual(channel_hlc, server.mesh_clock.last_stamp);
    try std.testing.expectEqualStrings(
        "committed",
        (try server.props.getPropRaw(.{ .kind = .channel, .id = "#mesh" }, "CUSTOM")).value,
    );
    try std.testing.expect(server.nextMeshHlc() > channel_hlc);

    const after_channel = server.mesh_clock;
    var stale_channel = accepted_channel;
    stale_channel.hlc = channel_hlc - 1;
    stale_channel.value = "stale";
    try std.testing.expect(!server.applyRemoteChannelProp(stale_channel));
    try std.testing.expectEqual(after_channel.last_physical, server.mesh_clock.last_physical);
    try std.testing.expectEqual(after_channel.last_stamp, server.mesh_clock.last_stamp);

    var signer = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x4d)));
    defer signer.deinit();
    var pk_buf: [channel_prop_event.pubkey_len]u8 = undefined;
    var sig_buf: [channel_prop_event.sig_len]u8 = undefined;
    var forged = try buildSignedProp(
        &signer,
        "#mesh",
        "SIGNED",
        "authored",
        "remote",
        after_channel.last_stamp + 100,
        true,
        &pk_buf,
        &sig_buf,
    );
    forged.value = "tampered";
    try std.testing.expect(!server.applyRemoteChannelProp(forged));
    try std.testing.expectEqual(after_channel.last_physical, server.mesh_clock.last_physical);
    try std.testing.expectEqual(after_channel.last_stamp, server.mesh_clock.last_stamp);

    const future_physical = server.meshWallMs() + mesh_clock_mod.default_max_future_skew_ms + 60_000;
    const future_hlc = (future_physical << mesh_clock_mod.seq_bits) | 1;
    const rejected_clock = server.mesh_clock;
    var future = accepted_channel;
    future.key = "FUTURE";
    future.hlc = future_hlc;
    try std.testing.expect(!server.applyRemoteChannelProp(future));
    future.key = "EXHAUSTED";
    future.hlc = std.math.maxInt(u64);
    try std.testing.expect(!server.applyRemoteChannelProp(future));
    try std.testing.expectEqual(rejected_clock.last_physical, server.mesh_clock.last_physical);
    try std.testing.expectEqual(rejected_clock.last_stamp, server.mesh_clock.last_stamp);

    const entity_hlc = server.mesh_clock.last_stamp + 100;
    const accepted_entity = TestEntityPropFact{
        .kind = .user,
        .entity = "alice",
        .key = "STATUS",
        .value = "online",
        .owner = "alice",
        .hlc = entity_hlc,
        .present = true,
        .origin_node = 9,
    };
    try std.testing.expect(server.applyRemoteEntityProp(accepted_entity));
    try std.testing.expectEqual(entity_hlc, server.mesh_clock.last_stamp);
    try std.testing.expectEqualStrings(
        "online",
        (try server.props.getPropRaw(.{ .kind = .user, .id = "alice" }, "STATUS")).value,
    );
    try std.testing.expect(server.nextMeshHlc() > entity_hlc);
}

test "entity prop: a local user prop and member prop are signed and verify against their origin" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x61)), "local");
        defer ident.deinit();
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .node_id = ident.shortId(), .node_identity = &ident }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        inline for (.{
            .{ entity_prop_event.EntityKind.user, "alice", "alice" },
            .{ entity_prop_event.EntityKind.member, "#room:alice", "#room:alice" },
        }) |spec| {
            const kind = spec[0];
            const entity = spec[1];
            var pk_buf: [entity_prop_event.pubkey_len]u8 = undefined;
            var sig_buf: [entity_prop_event.sig_len]u8 = undefined;
            const ps = server.signLocalEntityProp(true, kind, entity, "MARK", "1", "alice", 100, &pk_buf, &sig_buf);
            try std.testing.expectEqual(ident.shortId(), ps.node);
            try std.testing.expectEqual(@as(usize, entity_prop_event.pubkey_len), ps.pubkey.len);

            try std.testing.expect(server.recordEntityPropClock(kind, entity, "MARK", "alice", 100, true, ps.node, ps.pubkey, ps.sig));
            const clock = server.entityPropClock(kind, entity, "MARK").?;
            const ev = entity_prop_event.EntityPropEvent{
                .present = true,
                .kind = kind,
                .origin_node = clock.origin_node,
                .hlc = clock.hlc,
                .entity = entity,
                .key = "MARK",
                .value = "1",
                .owner = "alice",
                .origin_pubkey = clock.origin_pubkey,
                .origin_sig = clock.origin_sig,
            };
            try std.testing.expectEqual(entity_prop_event.VerifyOutcome.verified, try entity_prop_event.verifyOrigin(std.testing.allocator, ev));
        }
    } else return error.SkipZigTest;
}

test "entity prop: an inbound signed user fact verifies, applies, and is stored for re-broadcast" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        var kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x62)));
        defer kp.deinit();
        var pk_buf: [entity_prop_event.pubkey_len]u8 = undefined;
        var sig_buf: [entity_prop_event.sig_len]u8 = undefined;
        const fact = try buildSignedEntityProp(&kp, .user, "carol", "STATUS", "busy", "carol", 500, true, &pk_buf, &sig_buf);

        try std.testing.expect(server.applyRemoteEntityProp(fact));
        try std.testing.expectEqual(@as(u64, 0), server.rejected_relay_signatures);

        // The value landed in the store and is answerable via PROP GET.
        const stored = try server.props.getProp(.{ .kind = .user, .id = "carol" }, "STATUS");
        try std.testing.expectEqualStrings("busy", stored.value);

        // The ORIGINAL author's origin + signature were stored verbatim.
        const clock = server.entityPropClock(.user, "carol", "STATUS").?;
        try std.testing.expectEqual(fact.origin_node, clock.origin_node);
        try std.testing.expectEqualSlices(u8, fact.origin_pubkey, clock.origin_pubkey);
        try std.testing.expectEqualSlices(u8, fact.origin_sig, clock.origin_sig);

        const origin = server.burstEntityPropOrigin(clock, true, "busy", "carol");
        try std.testing.expectEqual(fact.origin_node, origin.node);
        try std.testing.expectEqualSlices(u8, fact.origin_pubkey, origin.pubkey);
        try std.testing.expectEqualSlices(u8, fact.origin_sig, origin.sig);
    } else return error.SkipZigTest;
}

test "entity prop: an inbound signed member fact verifies and applies" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        var kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x63)));
        defer kp.deinit();
        var pk_buf: [entity_prop_event.pubkey_len]u8 = undefined;
        var sig_buf: [entity_prop_event.sig_len]u8 = undefined;
        const fact = try buildSignedEntityProp(&kp, .member, "#mesh:dave", "ROLE", "mod", "founder", 510, true, &pk_buf, &sig_buf);

        try std.testing.expect(server.applyRemoteEntityProp(fact));
        try std.testing.expectEqual(@as(u64, 0), server.rejected_relay_signatures);
        const stored = try server.props.getProp(.{ .kind = .member, .id = "#mesh:dave" }, "ROLE");
        try std.testing.expectEqualStrings("mod", stored.value);
    } else return error.SkipZigTest;
}

test "entity prop: a forged inbound fact is rejected, counted, and not applied" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        var kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x64)));
        defer kp.deinit();
        var pk_buf: [entity_prop_event.pubkey_len]u8 = undefined;
        var sig_buf: [entity_prop_event.sig_len]u8 = undefined;

        // (1) Tampered value after signing.
        var tampered = try buildSignedEntityProp(&kp, .user, "alice", "K", "original", "alice", 600, true, &pk_buf, &sig_buf);
        tampered.value = "tampered value the origin never authored";
        try std.testing.expect(!server.applyRemoteEntityProp(tampered));
        try std.testing.expectEqual(@as(u64, 1), server.rejected_relay_signatures);
        try std.testing.expect(server.entityPropClock(.user, "alice", "K") == null);

        // (2) A pubkey whose originShortId does not self-certify the claimed origin.
        var bad_origin = try buildSignedEntityProp(&kp, .user, "alice", "K2", "v", "alice", 601, true, &pk_buf, &sig_buf);
        bad_origin.origin_node = entity_prop_event.originShortId(kp.public_key) ^ 0x1;
        try std.testing.expect(!server.applyRemoteEntityProp(bad_origin));
        try std.testing.expectEqual(@as(u64, 2), server.rejected_relay_signatures);
        try std.testing.expect(server.entityPropClock(.user, "alice", "K2") == null);

        // (3) Reclassifying the kind (user -> member) breaks the signature.
        var reclassified = try buildSignedEntityProp(&kp, .user, "alice", "K3", "v", "alice", 602, true, &pk_buf, &sig_buf);
        reclassified.kind = .member;
        try std.testing.expect(!server.applyRemoteEntityProp(reclassified));
        try std.testing.expectEqual(@as(u64, 3), server.rejected_relay_signatures);

        // (4) Tampered owner/entity/key each break verification too.
        inline for (.{ "owner", "entity", "key" }) |field| {
            var t = try buildSignedEntityProp(&kp, .user, "alice", "K4", "v", "alice", 603, true, &pk_buf, &sig_buf);
            @field(t, field) = "HIJACKED";
            try std.testing.expect(!server.applyRemoteEntityProp(t));
            try std.testing.expect(server.entityPropClock(.user, "alice", "K4") == null);
        }
        try std.testing.expectEqual(@as(u64, 6), server.rejected_relay_signatures);
    } else return error.SkipZigTest;
}

test "entity prop: a re-broadcast preserves the ORIGINAL author's signature (multi-hop)" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        // A THIRD node authored the fact; THIS node is a relay with its own identity.
        var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x65)), "relay");
        defer ident.deinit();
        server.config.node_id = ident.shortId();
        server.config.node_identity = &ident;

        var author = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x91)));
        defer author.deinit();
        var pk_buf: [entity_prop_event.pubkey_len]u8 = undefined;
        var sig_buf: [entity_prop_event.sig_len]u8 = undefined;
        const fact = try buildSignedEntityProp(&author, .user, "erin", "STATUS", "away", "erin", 700, true, &pk_buf, &sig_buf);
        try std.testing.expect(fact.origin_node != ident.shortId());

        try std.testing.expect(server.applyRemoteEntityProp(fact));
        const clock = server.entityPropClock(.user, "erin", "STATUS").?;

        const origin = server.burstEntityPropOrigin(clock, true, "away", "erin");
        try std.testing.expectEqual(fact.origin_node, origin.node);
        try std.testing.expectEqualSlices(u8, fact.origin_pubkey, origin.pubkey);
        const reemit = entity_prop_event.EntityPropEvent{
            .present = true,
            .kind = .user,
            .origin_node = origin.node,
            .hlc = clock.hlc,
            .entity = "erin",
            .key = "STATUS",
            .value = "away",
            .owner = "erin",
            .origin_pubkey = origin.pubkey,
            .origin_sig = origin.sig,
        };
        try std.testing.expectEqual(entity_prop_event.VerifyOutcome.verified, try entity_prop_event.verifyOrigin(std.testing.allocator, reemit));
    } else return error.SkipZigTest;
}

test "entity prop: a legacy unsigned inbound fact still applies (backward compat)" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const fact = TestEntityPropFact{
            .kind = .user,
            .entity = "frank",
            .key = "LEGACY",
            .value = "unsigned still flows",
            .owner = "frank",
            .hlc = 800,
            .present = true,
            .origin_node = 99,
        };
        try std.testing.expect(server.applyRemoteEntityProp(fact));
        try std.testing.expectEqual(@as(u64, 0), server.rejected_relay_signatures);
        const clock = server.entityPropClock(.user, "frank", "LEGACY").?;
        try std.testing.expectEqual(@as(usize, 0), clock.origin_pubkey.len);
        try std.testing.expectEqual(@as(usize, 0), clock.origin_sig.len);
        const origin = server.burstEntityPropOrigin(clock, true, "unsigned still flows", "frank");
        try std.testing.expectEqual(@as(u64, 99), origin.node);
        try std.testing.expectEqual(@as(usize, 0), origin.pubkey.len);
    } else return error.SkipZigTest;
}

test "entity prop: newer hlc wins, older is ignored (LWW for user and member)" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        inline for (.{
            .{ entity_prop_event.EntityKind.user, "grace" },
            .{ entity_prop_event.EntityKind.member, "#g:grace" },
        }) |spec| {
            const kind = spec[0];
            const entity = spec[1];
            // hlc 200 applies.
            const newer = TestEntityPropFact{ .kind = kind, .entity = entity, .key = "K", .value = "new", .owner = "x", .hlc = 200, .present = true, .origin_node = 5 };
            try std.testing.expect(server.applyRemoteEntityProp(newer));
            try std.testing.expectEqual(@as(u64, 200), server.entityPropClock(kind, entity, "K").?.hlc);

            // An older hlc 100 is rejected by LWW and does not overwrite.
            const older = TestEntityPropFact{ .kind = kind, .entity = entity, .key = "K", .value = "old", .owner = "j", .hlc = 100, .present = true, .origin_node = 6 };
            try std.testing.expect(!server.applyRemoteEntityProp(older));
            const stored = try server.props.getProp(.{ .kind = kind.toStoreKind(), .id = entity }, "K");
            try std.testing.expectEqualStrings("new", stored.value);
            try std.testing.expectEqual(@as(u64, 200), server.entityPropClock(kind, entity, "K").?.hlc);
        }
    } else return error.SkipZigTest;
}

test "remote aggregate channel mode flags cannot clear local +nt policy" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const founder_id = try addTestLocalClient(&server, "Founder", null);
        _ = try server.world.join("#policy", worldIdFromClient(founder_id));
        try std.testing.expect(server.world.channelHasFlag("#policy", .no_external));
        try std.testing.expect(server.world.channelHasFlag("#policy", .topic_ops));

        server.setChannelModeFlagBits("#policy", 0);
        try std.testing.expect(server.world.channelHasFlag("#policy", .no_external));
        try std.testing.expect(server.world.channelHasFlag("#policy", .topic_ops));
        try std.testing.expect(!server.world.channelHasFlag("#policy", .moderated));

        server.setChannelModeFlagBits("#policy", 1 << 1);
        try std.testing.expect(server.world.channelHasFlag("#policy", .no_external));
        try std.testing.expect(server.world.channelHasFlag("#policy", .topic_ops));
        try std.testing.expect(server.world.channelHasFlag("#policy", .moderated));
    } else return error.SkipZigTest;
}

test "remote channel mode state applies params and respects local MLOCK" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const founder_id = try addTestLocalClient(&server, "Founder", null);
        _ = try server.world.join("#param", worldIdFromClient(founder_id));

        const delta = .{
            .channel = "#param",
            .private = true,
            .hidden = true,
            .ext_bits = @as(u32, 0),
            .key = @as(?[]const u8, "sekret"),
            .limit = @as(?u32, 42),
            .throttle_joins = @as(u16, 3),
            .throttle_secs = @as(u32, 20),
            .forward = @as(?[]const u8, "#next"),
        };
        var before: Server.ChannelModeStateSnapshot = undefined;
        var after: Server.ChannelModeStateSnapshot = undefined;
        try std.testing.expect(server.applyRemoteChannelModeState(delta, &before, &after));
        try std.testing.expect(server.world.isPrivate("#param"));
        try std.testing.expect(server.world.isHidden("#param"));
        try std.testing.expectEqualStrings("sekret", server.world.channelKey("#param").?);
        try std.testing.expectEqual(@as(?u32, 42), server.world.channelLimit("#param"));
        try std.testing.expectEqual(@as(u16, 3), server.world.throttleOf("#param").?.joins);
        try std.testing.expectEqual(@as(u32, 20), server.world.throttleOf("#param").?.secs);
        try std.testing.expectEqualStrings("#next", server.world.forwardOf("#param").?);

        const locked = .{
            .channel = "#param",
            .private = false,
            .hidden = false,
            .ext_bits = @as(u32, 0),
            .key = @as(?[]const u8, "blocked"),
            .limit = @as(?u32, 7),
            .throttle_joins = @as(u16, 0),
            .throttle_secs = @as(u32, 0),
            .forward = @as(?[]const u8, null),
        };
        try server.mlocks.put(
            server.allocator,
            try server.allocator.dupe(u8, "#param"),
            try server.allocator.dupe(u8, "+nt-k"),
        );
        try std.testing.expect(!server.applyRemoteChannelModeState(locked, &before, &after));
        try std.testing.expect(server.world.isPrivate("#param"));
        try std.testing.expectEqualStrings("sekret", server.world.channelKey("#param").?);
        try std.testing.expectEqual(@as(?u32, 42), server.world.channelLimit("#param"));
    } else return error.SkipZigTest;
}

// Pump a plaintext S2S link pair to convergence: shuttle each side's outbound
// bytes to the other's `feed` until both stop producing output (or the round cap
// is hit). Used by mesh tests to establish a link and propagate membership/mode
// frames without a live socket.
test "S2S identity transition renders PART before NICK before JOIN" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0, .node_id = 2 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const observer_id = try addTestLocalClient(&server, "Observer", null);
    const observer = server.connFor(observer_id).?;
    _ = try server.world.join("#obsolete", worldIdFromClient(observer_id));
    _ = try server.world.join("#common", worldIdFromClient(observer_id));
    _ = try server.world.join("#desired", worldIdFromClient(observer_id));

    var sender: s2s_link.S2sLink = undefined;
    try sender.init(.{
        .allocator = alloc,
        .local_node_id = 1,
        .remote_node_id = 2,
        .local_epoch_ms = 1000,
        .server_name = "peer.onyx",
        .config = .{ .require_signed_frames = false },
    });
    defer sender.deinit();
    const receiver = try alloc.create(s2s_link.S2sLink);
    try receiver.init(.{
        .allocator = alloc,
        .local_node_id = 2,
        .remote_node_id = 1,
        .local_epoch_ms = 1001,
        .server_name = "self.onyx",
        .config = .{ .require_signed_frames = false },
    });
    const link_id = try server.rx().clients.alloc(ConnState.init(-1));
    const link_conn = server.rx().clients.get(link_id).?;
    link_conn.s2s = receiver;

    try sender.start(50);
    try pumpLinkPair(&sender, receiver, alloc);
    try std.testing.expect(receiver.established());

    const old_ident = s2s_peer_mod.MemberIdentity{ .username = "device", .realname = "Device B", .host = "mesh.test" };
    try sender.sendMembership("#obsolete", "DeviceB", 0, 100, true, old_ident, "");
    try sender.sendMembership("#common", "DeviceB", 0, 101, true, old_ident, "");
    const seed_bytes = try alloc.dupe(u8, sender.outbound());
    defer alloc.free(seed_bytes);
    sender.clearOutbound();
    server.driveS2s(link_conn, receiver, seed_bytes);
    try std.testing.expect(!link_conn.closing);
    observer.send_len = 0;
    observer.send_offset = 0;

    try sender.sendMembership("#obsolete", "DeviceB", 0, 200, false, old_ident, "");
    try sender.sendNickChange("DeviceB", "Nova", old_ident, 201);
    try sender.sendMembership("#desired", "Nova", 0, 202, true, old_ident, "");
    const transition_bytes = try alloc.dupe(u8, sender.outbound());
    defer alloc.free(transition_bytes);
    sender.clearOutbound();
    server.driveS2s(link_conn, receiver, transition_bytes);
    try std.testing.expect(!link_conn.closing);

    const rendered = observer.send_buf[0..observer.send_len];
    const part_at = std.mem.indexOf(u8, rendered, ":DeviceB!device@mesh.test PART #obsolete\r\n") orelse return error.TestUnexpectedResult;
    const nick_at = std.mem.indexOf(u8, rendered, ":DeviceB!device@mesh.test NICK Nova\r\n") orelse return error.TestUnexpectedResult;
    const join_at = std.mem.indexOf(u8, rendered, ":Nova!device@mesh.test JOIN :#desired\r\n") orelse return error.TestUnexpectedResult;
    try std.testing.expect(part_at < nick_at);
    try std.testing.expect(nick_at < join_at);
}

test "secured S2S v2 identity transition renders PART before NICK before JOIN" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var pair = try SessionReplayTestPair.init(alloc);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();
    try std.testing.expect(pair.b.supportsSessionReplicaV2());

    var server = Server.init(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.idb.shortId(),
        .node_identity = &pair.idb,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    pair.b.setLocalNickResolver(server.localNickResolver());
    pair.b.setResidenceVerifier(server.residenceVerifier());
    pair.b.setSessionTokenResolver(server.sessionTokenResolver());
    pair.b.setSessionTokenNickAuthorizer(server.sessionTokenNickAuthorizer());

    const observer_id = try addTestLocalClient(&server, "SecureObserver", null);
    const observer = server.connFor(observer_id).?;
    _ = try server.world.join("#secure-old", worldIdFromClient(observer_id));
    _ = try server.world.join("#secure-common", worldIdFromClient(observer_id));
    _ = try server.world.join("#secure-new", worldIdFromClient(observer_id));

    var conn = ConnState.init(-1);
    conn.overflow_allocator = alloc;
    conn.send_armed = true;
    conn.sendq_cap = default_sendq_cap;
    conn.s2s_secured = &pair.b;
    defer {
        conn.s2s_secured = null;
        if (conn.send_overflow.capacity > 0) conn.send_overflow.deinit(conn.overflow_allocator);
    }

    const old_ident = s2s_peer_mod.MemberIdentity{ .username = "device", .realname = "Secure Device", .host = "secure.mesh" };
    try pair.a.sendMembership("#secure-old", "SecureB", 0, 300, true, old_ident, "");
    try pair.a.sendMembership("#secure-common", "SecureB", 0, 301, true, old_ident, "");
    const seed_bytes = try alloc.dupe(u8, pair.a.outbound());
    defer alloc.free(seed_bytes);
    pair.a.clearOutbound();
    server.driveS2sSecured(&conn, &pair.b, seed_bytes);
    try std.testing.expect(!conn.closing);
    observer.send_len = 0;
    observer.send_offset = 0;

    // All three signed sidecars share one encrypted record batch. The v2 driver
    // defers them until replica authority is drained, then must retain their
    // original PART -> NICK -> JOIN order through client rendering.
    try pair.a.sendMembership("#secure-old", "SecureB", 0, 400, false, old_ident, "");
    try pair.a.sendNickChange("SecureB", "SecureNova", old_ident, 401);
    try pair.a.sendMembership("#secure-new", "SecureNova", 0, 402, true, old_ident, "");
    const transition_bytes = try alloc.dupe(u8, pair.a.outbound());
    defer alloc.free(transition_bytes);
    pair.a.clearOutbound();
    server.driveS2sSecured(&conn, &pair.b, transition_bytes);
    try std.testing.expect(!conn.closing);

    const rendered = observer.send_buf[0..observer.send_len];
    const part_at = std.mem.indexOf(u8, rendered, ":SecureB!device@secure.mesh PART #secure-old\r\n") orelse return error.TestUnexpectedResult;
    const nick_at = std.mem.indexOf(u8, rendered, ":SecureB!device@secure.mesh NICK SecureNova\r\n") orelse return error.TestUnexpectedResult;
    const join_at = std.mem.indexOf(u8, rendered, ":SecureNova!device@secure.mesh JOIN :#secure-new\r\n") orelse return error.TestUnexpectedResult;
    try std.testing.expect(part_at < nick_at);
    try std.testing.expect(nick_at < join_at);
}

test "mesh LIST: remote-only channels join the union with the global count, secret hidden, deduped" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    // A locally-homed channel #local (present in the world).
    const local_id = try addTestLocalClient(&server, "Local", null);
    _ = try server.world.join("#local", worldIdFromClient(local_id));

    // Peer side of the mesh link (node 1) — announces the remote channels.
    var peer: s2s_link.S2sLink = undefined;
    // Keyless (plaintext) mesh links model an explicitly-permitted unsigned
    // deployment: a keyless node now fails CLOSED on unsigned in-scope frames when
    // require_signed_frames is set (the default), so this propagation test opts
    // into unsigned interop as a plaintext operator would.
    try peer.init(.{ .allocator = alloc, .local_node_id = 1, .remote_node_id = 2, .local_epoch_ms = 1000, .server_name = "peer.onyx", .config = .{ .require_signed_frames = false } });
    defer peer.deinit();

    // Server side of the link (node 2), attached to a conn slot; server.deinit
    // tears it down (deinit + destroy) as it would any real peer link.
    const link = try alloc.create(s2s_link.S2sLink);
    try link.init(.{ .allocator = alloc, .local_node_id = 2, .remote_node_id = 1, .local_epoch_ms = 1001, .server_name = "self.onyx", .config = .{ .require_signed_frames = false } });
    const link_id = try server.rx().clients.alloc(ConnState.init(-1));
    server.rx().clients.get(link_id).?.s2s = link;

    try peer.start(50);
    // #remote: 2 remote members, no local presence. #secret: 1 remote member +
    // an aggregate +s. #local: also announced remotely (must dedup, not double).
    try peer.sendMembership("#remote", "ricky", 0, 100, true, .{ .username = "ricky", .host = "h" }, "");
    try peer.sendMembership("#remote", "ralph", 0, 100, true, .{ .username = "ralph", .host = "h" }, "");
    try peer.sendMembership("#secret", "sam", 0, 100, true, .{ .username = "sam", .host = "h" }, "");
    try peer.sendMembership("#local", "leo", 0, 100, true, .{ .username = "leo", .host = "h" }, "");
    try peer.sendChannelModeFlags("#secret", Server.channel_secret_flag_bit, 100); // +s aggregate
    try pumpLinkPair(&peer, link, alloc);

    try std.testing.expect(link.established());
    try std.testing.expectEqual(@as(usize, 2), link.channelMembers("#remote").len);

    // The mesh-wide union: #remote and #secret are remote-only; #local is dropped
    // (dedup vs the local world record, emitted from the world pass instead).
    const names = try server.remoteOnlyChannelNames();
    defer alloc.free(names);
    var saw_remote: usize = 0;
    var saw_secret: usize = 0;
    var saw_local: usize = 0;
    for (names) |n| {
        if (std.ascii.eqlIgnoreCase(n, "#remote")) saw_remote += 1;
        if (std.ascii.eqlIgnoreCase(n, "#secret")) saw_secret += 1;
        if (std.ascii.eqlIgnoreCase(n, "#local")) saw_local += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), saw_remote); // exactly once (dedup)
    try std.testing.expectEqual(@as(usize, 1), saw_secret);
    try std.testing.expectEqual(@as(usize, 0), saw_local);

    // The global count for a remote-only channel aggregates its remote roster.
    try std.testing.expectEqual(@as(usize, 2), server.globalMemberCount("#remote", 0));
    // Secret gating: only the +s aggregate hides.
    try std.testing.expect(!server.remoteChannelSecret("#remote"));
    try std.testing.expect(server.remoteChannelSecret("#secret"));

    // End-to-end LIST wire output for a requesting local client.
    const asker_id = try addTestLocalClient(&server, "Asker", null);
    const asker = server.rx().clients.get(asker_id).?;

    const plain = try irc_line.parseLine("LIST");
    try server.handleList(asker, &plain);
    {
        const out = asker.send_buf[0..asker.send_len];
        // #remote surfaces with its mesh-wide count; #secret stays hidden.
        try expectContains(out, " 322 Asker #remote 2 :");
        try std.testing.expect(std.mem.indexOf(u8, out, "#secret") == null);
        // #remote appears exactly once across the whole reply (no duplicate line).
        var scan = out;
        var occurrences: usize = 0;
        while (std.mem.indexOf(u8, scan, "322 Asker #remote ")) |idx| {
            occurrences += 1;
            scan = scan[idx + "322 Asker #remote ".len ..];
        }
        try std.testing.expectEqual(@as(usize, 1), occurrences);
    }

    // ELIST >N filter runs against the GLOBAL count: >1 keeps #remote (2 users),
    // >5 drops it.
    asker.send_len = 0;
    asker.send_offset = 0;
    const keep = try irc_line.parseLine("LIST >1");
    try server.handleList(asker, &keep);
    try expectContains(asker.send_buf[0..asker.send_len], " 322 Asker #remote 2 :");

    asker.send_len = 0;
    asker.send_offset = 0;
    const drop = try irc_line.parseLine("LIST >5");
    try server.handleList(asker, &drop);
    try std.testing.expect(std.mem.indexOf(u8, asker.send_buf[0..asker.send_len], "#remote") == null);
}

test "GAP-P0c remote LISTX carries the peer topic" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    var peer: s2s_link.S2sLink = undefined;
    try peer.init(.{ .allocator = alloc, .local_node_id = 1, .remote_node_id = 2, .local_epoch_ms = 1000, .server_name = "peer.onyx", .config = .{ .require_signed_frames = false } });
    defer peer.deinit();

    const link = try alloc.create(s2s_link.S2sLink);
    try link.init(.{ .allocator = alloc, .local_node_id = 2, .remote_node_id = 1, .local_epoch_ms = 1001, .server_name = "self.onyx", .config = .{ .require_signed_frames = false } });
    const link_id = try server.rx().clients.alloc(ConnState.init(-1));
    server.rx().clients.get(link_id).?.s2s = link;

    try peer.start(50);
    try peer.sendMembership("#remote", "ricky", 0, 100, true, .{ .username = "ricky", .host = "h" }, "");
    try peer.sendMembership("#remote", "ralph", 0, 100, true, .{ .username = "ralph", .host = "h" }, "");
    try peer.sendMembership("#plain", "pat", 0, 100, true, .{ .username = "pat", .host = "h" }, "");
    try peer.sendMembership("#secret", "sam", 0, 100, true, .{ .username = "sam", .host = "h" }, "");
    try peer.sendChannelModeFlags("#secret", Server.channel_secret_flag_bit, 100);
    try peer.sendTopic("#remote", "mesh topic", "ricky", 1_700_000_000, 50, true);
    try peer.sendTopic("#remote", "stale topic", "ricky", 1_600_000_000, 40, true);
    try pumpLinkPair(&peer, link, alloc);
    try std.testing.expect(link.established());

    const asker_id = try addTestLocalClient(&server, "Asker", null);
    const asker = server.rx().clients.get(asker_id).?;
    const query = try irc_line.parseLine("LISTX");
    try server.handleListx(asker, &query);
    const out = asker.send_buf[0..asker.send_len];
    try expectContains(out, " 812 Asker #remote 2 0 1700000000000 :mesh topic");
    try expectContains(out, " 812 Asker #plain 1 0 0 :");
    try std.testing.expect(std.mem.indexOf(u8, out, "stale topic") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "#secret") == null);
    std.debug.print("GAP-P0c branch=listx remote topic\n", .{});
}

fn countNeedle(haystack: []const u8, needle: []const u8) usize {
    var count: usize = 0;
    var rest = haystack;
    while (std.mem.indexOf(u8, rest, needle)) |index| {
        count += 1;
        rest = rest[index + needle.len ..];
    }
    return count;
}

fn ircxLagSay(server: *Server, id: client_model.ClientId, conn: *ConnState, text: []const u8) !void {
    var buf: [128]u8 = undefined;
    const line = try std.fmt.bufPrint(&buf, "PRIVMSG #lag :{s}", .{text});
    var parsed = try irc_line.parseLine(line);
    try server.handleMessage(id, conn, &parsed, "PRIVMSG");
}

test "IRCX LISTX query limit truncates at the caller's cap" {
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

    const asker_id = try addTestLocalClient(server, "Asker", null);
    const asker = server.connFor(asker_id).?;
    _ = try server.world.join("#lx1", worldIdFromClient(asker_id));
    _ = try server.world.join("#lx2", worldIdFromClient(asker_id));
    _ = try server.world.join("#lx3", worldIdFromClient(asker_id));

    var bad = try irc_line.parseLine("LISTX >0 nope");
    try server.handleListx(asker, &bad);
    try expectContains(asker.send_buf[0..asker.send_len], "Invalid LISTX filter");
    resetTestSendQ(asker);

    var one = try irc_line.parseLine("LISTX >0 1");
    try server.handleListx(asker, &one);
    const capped = asker.send_buf[0..asker.send_len];
    try std.testing.expectEqual(@as(usize, 1), countNeedle(capped, " 812 Asker "));
    try expectContains(capped, " 816 Asker 1 ");
    try expectContains(capped, " 817 Asker ");
    resetTestSendQ(asker);

    var all = try irc_line.parseLine("LISTX >0 0");
    try server.handleListx(asker, &all);
    const open = asker.send_buf[0..asker.send_len];
    try std.testing.expectEqual(@as(usize, 3), countNeedle(open, " 812 Asker "));
    try std.testing.expect(std.mem.indexOf(u8, open, " 816 ") == null);
    try expectContains(open, " 817 Asker ");
}

test "LIST and LISTX hide a private (+p) channel from a non-member" {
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

    const owner_id = try addTestLocalClient(server, "Owner", null);
    const owner = server.connFor(owner_id).?;
    _ = try server.world.join("#privchan", worldIdFromClient(owner_id));
    _ = try server.world.join("#openchan", worldIdFromClient(owner_id));
    try server.world.setTopic("#privchan", "private topic text", "Owner", 1_700_000_000);
    _ = try server.world.setPrivate("#privchan", true);
    try std.testing.expect(server.world.isPrivate("#privchan"));

    const stranger_id = try addTestLocalClient(server, "Stranger", null);
    const stranger = server.connFor(stranger_id).?;

    // Non-member: neither the +p name nor its topic may appear in LISTX.
    var listx_query = try irc_line.parseLine("LISTX");
    try server.handleListx(stranger, &listx_query);
    {
        const out = stranger.send_buf[0..stranger.send_len];
        try expectContains(out, "#openchan");
        try std.testing.expect(std.mem.indexOf(u8, out, "#privchan") == null);
        try std.testing.expect(std.mem.indexOf(u8, out, "private topic text") == null);
    }
    resetTestSendQ(stranger);

    // Non-member: plain LIST gets the same gate.
    var list_query = try irc_line.parseLine("LIST");
    try server.handleList(stranger, &list_query);
    {
        const out = stranger.send_buf[0..stranger.send_len];
        try expectContains(out, "#openchan");
        try std.testing.expect(std.mem.indexOf(u8, out, "#privchan") == null);
        try std.testing.expect(std.mem.indexOf(u8, out, "private topic text") == null);
    }

    // Member: still sees its own +p channel in LISTX.
    var member_query = try irc_line.parseLine("LISTX");
    try server.handleListx(owner, &member_query);
    try expectContains(owner.send_buf[0..owner.send_len], "#privchan");
}

test "IRCX PROP LAG delays every member and yields to a longer SLOWMODE" {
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

    _ = try server.world.join("#lag", worldIdFromClient(founder_id));
    _ = try server.world.join("#lag", worldIdFromClient(member_id));
    _ = try server.world.join("#lag", worldIdFromClient(voiced_id));
    _ = try server.world.join("#lag", worldIdFromClient(oper_id));
    _ = try server.world.join("#lag", worldIdFromClient(ear_id));
    _ = try server.world.setMemberMode("#lag", worldIdFromClient(voiced_id), .voice, true);

    const channel = ircx_prop_store.Entity{ .kind = .channel, .id = "#lag" };
    var bad = try irc_line.parseLine("PROP #lag LAG :3");
    try server.handleProp(founder_id, founder, &bad);
    try expectContains(founder.send_buf[0..founder.send_len], "Invalid property value");
    resetTestSendQ(founder);
    try std.testing.expectError(error.PropMissing, server.props.getProp(channel, "LAG"));

    var set_lag = try irc_line.parseLine("PROP #lag LAG :2");
    try server.handleProp(founder_id, founder, &set_lag);
    try std.testing.expectEqualStrings("2", (try server.props.getProp(channel, "LAG")).value);

    resetTestSendQ(member);
    var steal = try irc_line.parseLine("PROP #lag LAG :1");
    try server.handleProp(member_id, member, &steal);
    try expectContains(member.send_buf[0..member.send_len], "Insufficient access");
    try std.testing.expectEqualStrings("2", (try server.props.getProp(channel, "LAG")).value);
    resetTestSendQ(member);

    resetTestSendQ(ear);
    try ircxLagSay(server, member_id, member, "m1");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #lag :m1");
    resetTestSendQ(member);
    resetTestSendQ(ear);
    try ircxLagSay(server, member_id, member, "m2");
    try expectContains(member.send_buf[0..member.send_len], "(lag)");
    try std.testing.expect(std.mem.indexOf(u8, ear.send_buf[0..ear.send_len], "PRIVMSG #lag :m2") == null);

    resetTestSendQ(voiced);
    resetTestSendQ(ear);
    try ircxLagSay(server, voiced_id, voiced, "v1");
    try ircxLagSay(server, voiced_id, voiced, "v2");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #lag :v1");
    try expectContains(voiced.send_buf[0..voiced.send_len], "(lag)");
    try std.testing.expect(std.mem.indexOf(u8, ear.send_buf[0..ear.send_len], "PRIVMSG #lag :v2") == null);

    resetTestSendQ(oper);
    resetTestSendQ(ear);
    try ircxLagSay(server, oper_id, oper, "o1");
    try ircxLagSay(server, oper_id, oper, "o2");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #lag :o1");
    try expectContains(oper.send_buf[0..oper.send_len], "(lag)");
    try std.testing.expect(std.mem.indexOf(u8, ear.send_buf[0..ear.send_len], "PRIVMSG #lag :o2") == null);

    sim.advance(2_000);
    resetTestSendQ(ear);
    try ircxLagSay(server, member_id, member, "m3");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #lag :m3");

    resetTestSendQ(founder);
    var set_slow = try irc_line.parseLine("PROP #lag SLOWMODE :5");
    try server.handleProp(founder_id, founder, &set_slow);
    sim.advance(5_000);

    resetTestSendQ(member);
    resetTestSendQ(ear);
    try ircxLagSay(server, member_id, member, "s1");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #lag :s1");
    sim.advance(2_000);
    resetTestSendQ(member);
    resetTestSendQ(ear);
    try ircxLagSay(server, member_id, member, "s2");
    try expectContains(member.send_buf[0..member.send_len], "slowmode");
    try std.testing.expect(std.mem.indexOf(u8, ear.send_buf[0..ear.send_len], "PRIVMSG #lag :s2") == null);
    sim.advance(3_000);
    resetTestSendQ(ear);
    try ircxLagSay(server, member_id, member, "s3");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #lag :s3");

    // Voice skips SLOWMODE and still waits out LAG.
    sim.advance(5_000);
    resetTestSendQ(voiced);
    resetTestSendQ(ear);
    try ircxLagSay(server, voiced_id, voiced, "v3");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #lag :v3");
    resetTestSendQ(voiced);
    resetTestSendQ(ear);
    try ircxLagSay(server, voiced_id, voiced, "v4");
    try expectContains(voiced.send_buf[0..voiced.send_len], "(lag)");
    sim.advance(2_000);
    resetTestSendQ(ear);
    try ircxLagSay(server, voiced_id, voiced, "v5");
    try expectContains(ear.send_buf[0..ear.send_len], "PRIVMSG #lag :v5");
}

test "IRCX ONJOIN is a channel PRIVMSG and ONPART is a channel NOTICE" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const only = nextJoinPartLine("hello\\nthere");
    try std.testing.expectEqualStrings("hello", only.line);
    try std.testing.expectEqualStrings("there", only.rest);
    const tail = nextJoinPartLine("hello\\n");
    try std.testing.expectEqualStrings("hello", tail.line);
    try std.testing.expectEqual(@as(usize, 0), tail.rest.len);
    const plain = nextJoinPartLine("hello\\there");
    try std.testing.expectEqualStrings("hello\\there", plain.line);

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

    var founder_join = try irc_line.parseLine("JOIN #oj");
    try server.handleJoin(founder_id, founder, &founder_join);
    const channel = ircx_prop_store.Entity{ .kind = .channel, .id = "#oj" };
    var set_join = try irc_line.parseLine("PROP #oj ONJOIN :hello\\nthere");
    try server.handleProp(founder_id, founder, &set_join);
    try std.testing.expectEqualStrings("hello\\nthere", (try server.props.getProp(channel, "ONJOIN")).value);
    var set_part = try irc_line.parseLine("PROP #oj ONPART :bye\\nnow");
    try server.handleProp(founder_id, founder, &set_part);
    resetTestSendQ(founder);

    var member_join = try irc_line.parseLine("JOIN #oj");
    try server.handleJoin(member_id, member, &member_join);
    const joined = member.send_buf[0..member.send_len];
    try expectContains(joined, ":#oj PRIVMSG Member :hello\r\n");
    try expectContains(joined, ":#oj PRIVMSG Member :there\r\n");
    try std.testing.expect(std.mem.indexOf(u8, joined, ":[#oj]") == null);
    try std.testing.expect(std.mem.indexOf(u8, founder.send_buf[0..founder.send_len], "PRIVMSG Member :") == null);

    resetTestSendQ(member);
    try server.handleJoin(member_id, member, &member_join);
    try std.testing.expect(std.mem.indexOf(u8, member.send_buf[0..member.send_len], "PRIVMSG Member :") == null);

    resetTestSendQ(founder);
    resetTestSendQ(member);
    var member_part = try irc_line.parseLine("PART #oj");
    try server.handlePart(member_id, member, &member_part);
    const parted = member.send_buf[0..member.send_len];
    try expectContains(parted, ":#oj NOTICE Member :bye\r\n");
    try expectContains(parted, ":#oj NOTICE Member :now\r\n");
    try std.testing.expect(std.mem.indexOf(u8, parted, ":[#oj]") == null);
    try std.testing.expect(std.mem.indexOf(u8, founder.send_buf[0..founder.send_len], "NOTICE Member :") == null);
    try std.testing.expect(std.mem.indexOf(u8, founder.send_buf[0..founder.send_len], "PRIVMSG Member :") == null);
}

test "IRCX CREATE reply carries the new channel oid" {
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
    const other_id = try addTestLocalClient(server, "Other", "other");
    const founder = server.connFor(founder_id).?;
    const member = server.connFor(member_id).?;
    const other = server.connFor(other_id).?;

    var create_line = try irc_line.parseLine("CREATE #oidroom");
    try server.handleCreate(founder_id, founder, &create_line);
    const created = founder.send_buf[0..founder.send_len];
    const oid = server.world.channelOid("#oidroom") orelse return error.TestUnexpectedResult;
    var oid_buf: [9]u8 = undefined;
    const oid_text = try std.fmt.bufPrint(&oid_buf, "0{x:0>8}", .{oid});
    try expectContains(created, " CREATE #oidroom ");
    try expectContains(created, oid_text);
    var wire_buf: [128]u8 = undefined;
    const wire = try std.fmt.bufPrint(&wire_buf, ":{s} CREATE #oidroom {s}\r\n", .{ server.serverName(), oid_text });
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(created, wire));

    resetTestSendQ(member);
    var member_join = try irc_line.parseLine("JOIN #oidroom");
    try server.handleJoin(member_id, member, &member_join);
    try expectContains(member.send_buf[0..member.send_len], " JOIN #oidroom\r\n");
    try std.testing.expect(std.mem.indexOf(u8, member.send_buf[0..member.send_len], "CREATE") == null);

    const create_lines_before = countOccurrences(founder.send_buf[0..founder.send_len], " CREATE #oidroom ");
    try std.testing.expectEqual(@as(usize, 1), create_lines_before);
    resetTestSendQ(founder);
    try server.handleCreate(founder_id, founder, &create_line);
    try expectContains(founder.send_buf[0..founder.send_len], " 926 ");
    try std.testing.expectEqual(@as(usize, 0), countOccurrences(founder.send_buf[0..founder.send_len], " CREATE #oidroom "));
    try std.testing.expect(std.mem.indexOf(u8, founder.send_buf[0..founder.send_len], "CREATE") == null);

    resetTestSendQ(other);
    var plain_join = try irc_line.parseLine("JOIN #plainnew");
    try server.handleJoin(other_id, other, &plain_join);
    try std.testing.expect(server.world.channelExists("#plainnew"));
    try expectContains(other.send_buf[0..other.send_len], " JOIN #plainnew\r\n");
    try std.testing.expect(std.mem.indexOf(u8, other.send_buf[0..other.send_len], " CREATE #plainnew ") == null);
}

test "IRCX visible channel oid joins and a hidden channel oid does not" {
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
    const outsider_id = try addTestLocalClient(server, "Outsider", "outsider");
    const oper_id = try addTestLocalClient(server, "Oper", "oper");
    const owner_id = try addTestLocalClient(server, "Owner", "owner");
    const founder = server.connFor(founder_id).?;
    const member = server.connFor(member_id).?;
    const outsider = server.connFor(outsider_id).?;
    const oper = server.connFor(oper_id).?;
    const owner = server.connFor(owner_id).?;
    // Network operator, not a channel operator. isOper is the visibility bypass.
    oper.session.is_oper = true;

    var create_public = try irc_line.parseLine("CREATE #public");
    try server.handleCreate(founder_id, founder, &create_public);
    const public_oid = server.world.channelOid("#public") orelse return error.TestUnexpectedResult;
    var public_oid_buf: [9]u8 = undefined;
    const public_oid_text = try std.fmt.bufPrint(&public_oid_buf, "0{x:0>8}", .{public_oid});

    resetTestSendQ(member);
    var cmd_public: [32]u8 = undefined;
    const member_join_line = try std.fmt.bufPrint(&cmd_public, "JOIN {s}", .{public_oid_text});
    var member_join = try irc_line.parseLine(member_join_line);
    try server.handleJoin(member_id, member, &member_join);
    const member_joined = member.send_buf[0..member.send_len];
    try expectContains(member_joined, " JOIN #public\r\n");
    try std.testing.expect(std.mem.indexOf(u8, member_joined, " CREATE ") == null);
    try std.testing.expect(std.mem.indexOf(u8, member_joined, public_oid_text) == null);
    try std.testing.expect(server.world.isMember("#public", worldIdFromClient(member_id)));
    try std.testing.expect(!server.world.channelExists(public_oid_text));

    var create_secret = try irc_line.parseLine("CREATE #secroom");
    try server.handleCreate(owner_id, owner, &create_secret);
    _ = try server.world.setChannelFlag("#secroom", .secret, true);
    try std.testing.expect(server.world.channelHasFlag("#secroom", .secret));
    const secret_oid = server.world.channelOid("#secroom") orelse return error.TestUnexpectedResult;
    var secret_oid_buf: [9]u8 = undefined;
    const secret_oid_text = try std.fmt.bufPrint(&secret_oid_buf, "0{x:0>8}", .{secret_oid});

    // Founder is a channel operator on #public, not a network operator, and not a member here.
    resetTestSendQ(founder);
    var cmd_secret_miss: [32]u8 = undefined;
    const founder_secret_line = try std.fmt.bufPrint(&cmd_secret_miss, "JOIN {s}", .{secret_oid_text});
    var founder_secret = try irc_line.parseLine(founder_secret_line);
    try server.handleJoin(founder_id, founder, &founder_secret);
    const founder_secret_reply = founder.send_buf[0..founder.send_len];
    var miss_buf: [96]u8 = undefined;
    const founder_miss = try std.fmt.bufPrint(&miss_buf, " 403 Founder {s} :No such channel\r\n", .{secret_oid_text});
    try expectContains(founder_secret_reply, founder_miss);
    try std.testing.expect(std.mem.indexOf(u8, founder_secret_reply, "#secroom") == null);
    try std.testing.expect(!server.world.isMember("#secroom", worldIdFromClient(founder_id)));

    var member_secret_name = try irc_line.parseLine("JOIN #secroom");
    try server.handleJoin(member_id, member, &member_secret_name);
    try std.testing.expect(server.world.isMember("#secroom", worldIdFromClient(member_id)));
    resetTestSendQ(member);
    var cmd_secret_member: [32]u8 = undefined;
    const member_secret_line = try std.fmt.bufPrint(&cmd_secret_member, "JOIN {s}", .{secret_oid_text});
    var member_secret = try irc_line.parseLine(member_secret_line);
    try server.handleJoin(member_id, member, &member_secret);
    // Already a member: re-JOIN stays on the canonical channel and must not 403.
    try std.testing.expect(std.mem.indexOf(u8, member.send_buf[0..member.send_len], " 403 ") == null);
    try std.testing.expect(server.world.isMember("#secroom", worldIdFromClient(member_id)));
    try std.testing.expect(!server.world.channelExists(secret_oid_text));

    resetTestSendQ(oper);
    var cmd_secret_oper: [32]u8 = undefined;
    const oper_secret_line = try std.fmt.bufPrint(&cmd_secret_oper, "JOIN {s}", .{secret_oid_text});
    var oper_secret = try irc_line.parseLine(oper_secret_line);
    try server.handleJoin(oper_id, oper, &oper_secret);
    try expectContains(oper.send_buf[0..oper.send_len], " JOIN #secroom\r\n");
    try std.testing.expect(server.world.isMember("#secroom", worldIdFromClient(oper_id)));

    var create_hidden = try irc_line.parseLine("CREATE #hidroom");
    try server.handleCreate(owner_id, owner, &create_hidden);
    _ = try server.world.setHidden("#hidroom", true);
    try std.testing.expect(server.world.isHidden("#hidroom"));
    const hidden_oid = server.world.channelOid("#hidroom") orelse return error.TestUnexpectedResult;
    var hidden_oid_buf: [9]u8 = undefined;
    const hidden_oid_text = try std.fmt.bufPrint(&hidden_oid_buf, "0{x:0>8}", .{hidden_oid});
    resetTestSendQ(outsider);
    var cmd_hidden: [32]u8 = undefined;
    const outsider_hidden_line = try std.fmt.bufPrint(&cmd_hidden, "JOIN {s}", .{hidden_oid_text});
    var outsider_hidden = try irc_line.parseLine(outsider_hidden_line);
    try server.handleJoin(outsider_id, outsider, &outsider_hidden);
    const hidden_reply = outsider.send_buf[0..outsider.send_len];
    const hidden_miss = try std.fmt.bufPrint(&miss_buf, " 403 Outsider {s} :No such channel\r\n", .{hidden_oid_text});
    try expectContains(hidden_reply, hidden_miss);
    try std.testing.expect(std.mem.indexOf(u8, hidden_reply, "#hidroom") == null);
    try std.testing.expect(!server.world.isMember("#hidroom", worldIdFromClient(outsider_id)));

    resetTestSendQ(outsider);
    var join_zero_oid = try irc_line.parseLine("JOIN 000000000");
    try server.handleJoin(outsider_id, outsider, &join_zero_oid);
    try expectContains(outsider.send_buf[0..outsider.send_len], " 403 Outsider 000000000 :No such channel\r\n");

    resetTestSendQ(outsider);
    var join_missing = try irc_line.parseLine("JOIN 0deadbeef");
    try server.handleJoin(outsider_id, outsider, &join_missing);
    try expectContains(outsider.send_buf[0..outsider.send_len], " 403 Outsider 0deadbeef :No such channel\r\n");
    try std.testing.expect(!server.world.channelExists("0deadbeef"));
    try std.testing.expect(!server.world.channelExists("000000000"));

    resetTestSendQ(outsider);
    var join_plain = try irc_line.parseLine("JOIN #plain");
    try server.handleJoin(outsider_id, outsider, &join_plain);
    try std.testing.expect(server.world.channelExists("#plain"));
    const plain_reply = outsider.send_buf[0..outsider.send_len];
    try expectContains(plain_reply, " JOIN #plain\r\n");
    try std.testing.expect(std.mem.indexOf(u8, plain_reply, " CREATE ") == null);

    resetTestSendQ(outsider);
    var join_short = try irc_line.parseLine("JOIN 0abc");
    try server.handleJoin(outsider_id, outsider, &join_short);
    try expectContains(outsider.send_buf[0..outsider.send_len], " 403 Outsider 0abc :No such channel\r\n");
    try std.testing.expect(!server.world.channelExists("0abc"));

    var join_part_all = try irc_line.parseLine("JOIN 0");
    try server.handleJoin(member_id, member, &join_part_all);
    try std.testing.expectEqual(@as(usize, 0), server.world.channelCountOf(worldIdFromClient(member_id)));
    try std.testing.expect(!server.world.isMember("#public", worldIdFromClient(member_id)));
    try std.testing.expect(!server.world.isMember("#secroom", worldIdFromClient(member_id)));

    resetTestSendQ(founder);
    try server.handleIrcx(founder, false);
    const ircx_reply = founder.send_buf[0..founder.send_len];
    try expectContains(ircx_reply, " 800 Founder 0 0 ");
    try expectContains(ircx_reply, " 512 :OID=visible\r\n");
}

// Blocking read with a bounded poll budget (so a misbehaving server fails the
// test instead of hanging). Accumulates into `client` and returns when `needle`
// is present, or errors after ~3s.
test "threaded server: malformed pre-auth lines never kill the reactor" {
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

    // Attacker connection: a blank line (ParseError.EmptyLine), a NUL inside a
    // line, and a tags-only line with no command. Before the firewall, the first
    // of these escaped processLiveLine and exited the reactor loop — one line of
    // garbage from an unauthenticated peer took down the whole daemon.
    const fd_evil = connectLoopback(port) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.ConnectionRefused => return error.SkipZigTest,
        else => return err,
    };
    defer closeFd(fd_evil);
    try writeAllFd(fd_evil, "\r\n");
    try writeAllFd(fd_evil, "PING a\x00b\r\n");
    try writeAllFd(fd_evil, "@tag-only-no-command \r\n");

    // The reactor must still be alive: a fresh client registers normally.
    const fd_ok = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_ok);
    var ok = LiveClient{ .fd = fd_ok };
    try writeAllFd(fd_ok, "NICK survivor\r\nUSER s 0 * :Survivor\r\n");
    try recvUntil(&ok, " 001 survivor ", 400);
}

test "threaded server: real end-to-end registration, JOIN, PRIVMSG (T1)" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();

    // Reactor on its own thread; the test thread is a real loopback client.
    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    // Shutdown that can't hang: clear the flag, then a throwaway connection wakes
    // the reactor (accept completion) so it observes the flag, then join.
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.ConnectionRefused => return error.SkipZigTest,
        else => return err,
    };
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);

    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "CAP REQ :draft/metadata-2\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&b, " 001 B ", 200);

    a.reset();
    try writeAllFd(fd_a, "JOIN #x\r\n");
    try recvUntil(&a, " 366 A #x ", 200);
    try writeAllFd(fd_b, "JOIN #x\r\n");

    b.reset();
    try writeAllFd(fd_a, "PRIVMSG #x :hi\r\n");
    // Real username (alice) now flows through (not the old "user" placeholder).
    try recvUntil(&b, ":A!alice@localhost PRIVMSG #x :hi\r\n", 200);
}

test "threaded server: ordinary PRIVMSG and NOTICE fit the recipient line with UTF-8 and stable history" {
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
    try writeAllFd(fd_a, "CAP REQ :echo-message message-tags\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try writeAllFd(fd_b, "CAP REQ :draft/chathistory batch message-tags\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&b, " 001 B ", 200);

    const direct_head = ":A!alice@localhost PRIVMSG B :";
    const direct_budget = 512 - direct_head.len - 2;
    const input_text_len = 510 - "PRIVMSG B :".len;
    try std.testing.expect(input_text_len > direct_budget + 2);
    var input_text: [input_text_len]u8 = @splat('x');
    var input_line: [512]u8 = undefined;
    const direct_input = try std.fmt.bufPrint(&input_line, "PRIVMSG B :{s}\r\n", .{&input_text});
    try std.testing.expectEqual(@as(usize, 512), direct_input.len);
    a.reset();
    b.reset();
    try writeAllFd(fd_a, direct_input);
    var expected: [512]u8 = undefined;
    const direct_out = try std.fmt.bufPrint(&expected, "{s}{s}\r\n", .{ direct_head, input_text[0..direct_budget] });
    try std.testing.expectEqual(@as(usize, 512), direct_out.len);
    try recvUntil(&b, direct_out, 200);
    try recvUntil(&a, direct_out, 200);

    // The cut lands on the first byte of a two-byte codepoint. Both recipients
    // see the same valid prefix and no partial UTF-8 sequence.
    @memset(input_text[0 .. direct_budget - 1], 'a');
    @memcpy(input_text[direct_budget - 1 .. direct_budget + 1], "é");
    @memset(input_text[direct_budget + 1 ..], 'b');
    const utf8_input = try std.fmt.bufPrint(&input_line, "PRIVMSG B :{s}\r\n", .{&input_text});
    a.reset();
    b.reset();
    try writeAllFd(fd_a, utf8_input);
    const utf8_out = try std.fmt.bufPrint(&expected, "{s}{s}\r\n", .{ direct_head, input_text[0 .. direct_budget - 1] });
    try recvUntil(&b, utf8_out, 200);
    try recvUntil(&a, utf8_out, 200);
    try std.testing.expect(std.unicode.utf8ValidateSlice(b.written()));

    // NOTICE shares the same authored-message path and remains silent on errors.
    @memset(&input_text, 'n');
    const notice_input = try std.fmt.bufPrint(&input_line, "NOTICE B :{s}\r\n", .{&input_text});
    const notice_head = ":A!alice@localhost NOTICE B :";
    const notice_budget = 512 - notice_head.len - 2;
    b.reset();
    try writeAllFd(fd_a, notice_input);
    const notice_out = try std.fmt.bufPrint(&expected, "{s}{s}\r\n", .{ notice_head, input_text[0..notice_budget] });
    try recvUntil(&b, notice_out, 200);
    try std.testing.expectEqual(@as(usize, 512), notice_out.len);

    try writeAllFd(fd_a, "JOIN #x\r\n");
    try recvUntil(&a, " 366 A #x ", 200);
    try writeAllFd(fd_b, "JOIN #x\r\n");
    try recvUntil(&b, " 366 B #x ", 200);
    const channel_head = ":A!alice@localhost PRIVMSG #x :";
    const channel_budget = 512 - channel_head.len - 2;
    @memset(&input_text, 'c');
    const channel_input = try std.fmt.bufPrint(&input_line, "PRIVMSG #x :{s}\r\n", .{input_text[0 .. 510 - "PRIVMSG #x :".len]});
    a.reset();
    b.reset();
    try writeAllFd(fd_a, channel_input);
    const channel_out = try std.fmt.bufPrint(&expected, "{s}{s}\r\n", .{ channel_head, input_text[0..channel_budget] });
    try recvUntil(&b, channel_out, 200);
    try std.testing.expectEqual(@as(usize, 512), channel_out.len);
    const live_id = extractMsgid(b.written()) orelse return error.TestExpectedEqual;
    var id_copy: [msgid_mod.id_len]u8 = undefined;
    @memcpy(id_copy[0..live_id.len], live_id);
    b.reset();
    try writeAllFd(fd_b, "CHATHISTORY LATEST #x * 1\r\n");
    try recvUntil(&b, channel_out, 200);
    try expectContains(b.written(), id_copy[0..live_id.len]);
}

test "USER_METADATA: a remote user's public keys reach a subscribed member over a secured link" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const user_metadata_event = @import("../../proto/user_metadata_event.zig");
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var pair = try SessionReplayTestPair.initWithSeeds(allocator, 0x71, 0x72);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();
    try std.testing.expect(pair.a.established() and pair.b.established());
    // The capability the publisher gates on is negotiated by the pair.
    try std.testing.expect(pair.a.supportsUserMetadata() and pair.b.supportsUserMetadata());

    const receiver = try createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.idb.shortId(),
        .node_identity = &pair.idb,
        .crypto_io = std.testing.io,
    });
    defer {
        receiver.deinit();
        allocator.destroy(receiver);
    }
    server_mod.current_reactor = &receiver.reactors[0];
    const observer_id = try addTestLocalClient(receiver, "Observer", null);
    const observer = receiver.connFor(observer_id).?;
    observer.session.registration.registered = true;
    observer.session.addCap(.metadata_2);
    try std.testing.expect(observer.metadata_subs.add("comicchat/character") == .added);
    receiver.noteMetadataSubscriptionChange(false, observer);
    _ = try receiver.world.join("#comic", worldIdFromClient(observer_id));

    const peer_id = try receiver.rx().clients.alloc(ConnState.init(-1));
    const peer = receiver.connFor(peer_id).?;
    peer.token = try tokenFromId(peer_id);
    peer.s2s_semantic_admission = peer.token;
    peer.overflow_allocator = allocator;
    peer.test_sendq_capture = true;
    peer.s2s_secured = &pair.b;
    peer.s2s_burst_done = true;
    defer peer.s2s_secured = null;

    const Send = struct {
        fn record(p: *SessionReplayTestPair, srv: *Server, conn: *ConnState, alloc: std.mem.Allocator, rec: user_metadata_event.Record) !void {
            var buf: [user_metadata_event.max_encoded_len]u8 = undefined;
            try p.a.sendUserMetadata(try user_metadata_event.encode(rec, &buf));
            const wire = try alloc.dupe(u8, p.a.outbound());
            defer alloc.free(wire);
            p.a.clearOutbound();
            srv.driveS2sSecured(conn, &p.b, wire);
        }
    };
    const origin = pair.ida.shortId();

    // Not yet in the roster: the record is ignored, not cached.
    try Send.record(&pair, receiver, peer, allocator, .{ .origin_node = origin, .revision = 5, .nick = "Remy", .key = "comicchat/character", .value = "EARLY.AVB" });
    try std.testing.expect(receiver.remoteUserMetadataValue("Remy", "comicchat/character") == null);

    try pair.a.sendMembership("#comic", "Remy", 0, 100, true, .{ .username = "remy", .realname = "Remy", .host = "remote.test" }, "");
    {
        const wire = try allocator.dupe(u8, pair.a.outbound());
        defer allocator.free(wire);
        pair.a.clearOutbound();
        receiver.driveS2sSecured(peer, &pair.b, wire);
    }
    try std.testing.expect(!peer.closing);

    observer.send_len = 0;
    observer.send_offset = 0;
    try Send.record(&pair, receiver, peer, allocator, .{ .origin_node = origin, .revision = 10, .nick = "Remy", .key = "comicchat/character", .value = "ANNA.AVB" });
    try std.testing.expect(!peer.closing);
    try std.testing.expectEqualStrings("ANNA.AVB", receiver.remoteUserMetadataValue("Remy", "comicchat/character").?);
    const out = observer.send_buf[0..observer.send_len];
    try std.testing.expect(std.mem.indexOf(u8, out, "METADATA Remy comicchat/character * :ANNA.AVB") != null);

    // An older revision loses; a clear removes the key and is shown once.
    try Send.record(&pair, receiver, peer, allocator, .{ .origin_node = origin, .revision = 9, .nick = "Remy", .key = "comicchat/character", .value = "OLD.AVB" });
    try std.testing.expectEqualStrings("ANNA.AVB", receiver.remoteUserMetadataValue("Remy", "comicchat/character").?);
    observer.send_len = 0;
    observer.send_offset = 0;
    try Send.record(&pair, receiver, peer, allocator, .{ .present = false, .origin_node = origin, .revision = 11, .nick = "Remy", .key = "comicchat/character" });
    try std.testing.expect(receiver.remoteUserMetadataValue("Remy", "comicchat/character") == null);
    try std.testing.expect(std.mem.indexOf(u8, observer.send_buf[0..observer.send_len], "METADATA Remy comicchat/character *\r\n") != null);

    // A rename on the origin node retires both nicks' rows: a later holder
    // of either nick never inherits Remy's keys.
    try Send.record(&pair, receiver, peer, allocator, .{ .origin_node = origin, .revision = 12, .nick = "Remy", .key = "avatar", .value = "R.PNG" });
    try std.testing.expectEqualStrings("R.PNG", receiver.remoteUserMetadataValue("Remy", "avatar").?);
    @import("remote_metadata_sync.zig").forgetRename(receiver, origin, "Remy", "Remy2");
    try std.testing.expect(receiver.remoteUserMetadataValue("Remy", "avatar") == null);
    try std.testing.expectEqual(@as(usize, 0), receiver.remote_user_metadata.userCount());
}

test "METADATA of a nick left by a shared-account rename is not inherited" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer server_mod.current_reactor = null;
    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    _ = try server.metadata.setWithVisibility("Guest1", "secretnote", "mine", .secret);
    _ = try server.metadata.setWithVisibility("Kain", "avatar", "k.png", .public);
    // Guest1 became Kain, which another attachment of the account already
    // holds: Kain keeps its own keys and Guest1's are gone.
    server.moveNickMetadata("Guest1", "Kain", true);
    try std.testing.expectError(error.KEY_NOT_SET, server.metadata.get("Guest1", "secretnote"));
    try std.testing.expectEqualStrings("k.png", (try server.metadata.get("Kain", "avatar")).value);
}

test "Auth security: DROP requires TOTP, SETPASS throttles wrong passwords, and multi-IP SASL locks account" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const ct = @import("../../crypto/totp.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "auth-security-step2.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("alice", "correcthorse", &scratch);
    const secret_b32 = "MZXW6YTBOI======";
    try services.totpSecretPut("alice", secret_b32);
    const raw = try ct.decodeBase32(std.testing.allocator, secret_b32);
    defer std.testing.allocator.free(raw);

    const server = totpAtomicServerForTest(&services) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer std.testing.allocator.destroy(server);
    defer server.deinit();
    server.config.sasl_enabled = true;

    const cid = try addTestLocalClient(server, "alice", "alice");
    const conn = server.connFor(cid).?;
    conn.is_tls = true;
    conn.session.auth_factor = .password;

    // DROP without TOTP fails and preserves account.
    var drop_lv = irc_line.LineView{ .raw = "", .command = "DROP" };
    drop_lv.params[0] = "alice";
    drop_lv.params[1] = "correcthorse";
    drop_lv.param_count = 2;
    try server.handleDrop(conn, &drop_lv);
    try std.testing.expect(services.accountIsRegistered("alice"));

    // DROP with valid TOTP succeeds.
    const val = try ct.totp(raw, Server.totpUnixSeconds(), 30, 0, 6, .sha1);
    var codebuf: [6]u8 = undefined;
    _ = std.fmt.bufPrint(&codebuf, "{d:0>6}", .{val}) catch unreachable;
    drop_lv.params[2] = &codebuf;
    drop_lv.param_count = 3;
    try server.handleDrop(conn, &drop_lv);
    try std.testing.expect(!services.accountIsRegistered("alice"));

    // Re-register bob for SETPASS throttling + distributed IRCX PLAIN lockout test.
    _ = try services.registerAccount("bob", "correcthorse", &scratch);
    const bob_id = try addTestLocalClient(server, "bob", "bob");
    const bob_conn = server.connFor(bob_id).?;
    bob_conn.is_tls = true;
    bob_conn.peer_addr = .{ .ipv4 = .{ 198, 51, 100, 1 } };
    bob_conn.session.auth_factor = .password;

    var sp_lv = irc_line.LineView{ .raw = "", .command = "SETPASS" };
    sp_lv.params[0] = "wrongpass";
    sp_lv.params[1] = "newpassword99";
    sp_lv.param_count = 2;
    var i: usize = 0;
    while (i < 12) : (i += 1) {
        bob_conn.send_len = 0;
        try server.handleSetpass(bob_conn, &sp_lv);
    }
    // Locked account refuses even the right current password.
    sp_lv.params[0] = "correcthorse";
    bob_conn.send_len = 0;
    try server.handleSetpass(bob_conn, &sp_lv);
    try expectContains(bob_conn.send_buf[0..bob_conn.send_len], "Too many failed login attempts");

    // Distributed IRCX AUTH PLAIN across distinct IPs must lock target account "carol".
    _ = try services.registerAccount("carol", "correcthorse", &scratch);
    const b64_plain = "\x00carol\x00wrong";
    var encoded_buf: [64]u8 = undefined;
    const encoded = std.base64.standard.Encoder.encode(&encoded_buf, b64_plain);
    var ip_octet: u8 = 10;
    while (ip_octet < 30) : (ip_octet += 1) {
        var nick_buf: [16]u8 = undefined;
        const nick = std.fmt.bufPrint(&nick_buf, "atk{d}", .{ip_octet}) catch unreachable;
        const atk_id = try addTestLocalClient(server, nick, null);
        const atk = server.connFor(atk_id).?;
        atk.is_tls = true;
        atk.session.password_sasl_allowed = true;
        atk.session.sasl_server_nonce = "nonce-1";
        atk.session.sasl_plain = .{ .ptr = &services, .verifyFn = struct {
            fn v(_: *anyopaque, _: sasl.PlainCredentials) bool {
                return false;
            }
        }.v };
        atk.peer_addr = .{ .ipv4 = .{ 198, 51, 100, ip_octet } };
        var auth_lv = irc_line.LineView{ .raw = "", .command = "AUTH" };
        auth_lv.params[0] = "PLAIN";
        auth_lv.params[1] = "I";
        auth_lv.params[2] = encoded;
        auth_lv.param_count = 3;
        try @import("ircx_cmd.zig").handleIrcxAuth(server, atk_id, atk, &auth_lv);
        if (server.loginLockedFor(atk, "carol") != null) break;
    }
    var probe = ConnState.init(-1);
    probe.peer_addr = .{ .ipv4 = .{ 203, 0, 113, 99 } };
    try std.testing.expect(server.loginLockedFor(&probe, "carol") != null);
}

test "security Wave 11: TLS transport, step-up enrollment, RESETPASS throttling, and WEBAUTHN ALLOW-CRED privacy" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(a, std.testing.io, tmp.dir, "wave11-sec.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccountWithEmail("alice", "correct-horse-battery", "alice@example.test", true, &scratch);
    try services.webauthnBind("alice", "credAliceWa1", &.{ 0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01 }, 1, "key1", 1_700_000_000);

    var mail_stub = @import("../mail_sender.zig").Sender.init(a, .{
        .relay_host = "127.0.0.1",
        .relay_port = 2525,
        .starttls = false,
        .ehlo_domain = "test.local",
        .from = "noreply@test.local",
    }) catch unreachable;
    defer mail_stub.deinit();

    const origins = [_][]const u8{"https://chat.example"};
    const server = try createTestServer(a, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .crypto_io = std.testing.io,
        .webauthn_rp_id = "chat.example",
        .webauthn_origins = &origins,
        .mail_sender = &mail_stub,
    });
    defer a.destroy(server);
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    // 1. Plaintext transport refused with INSECURE_TRANSPORT across all credential paths.
    const plain_id = try addTestLocalClient(server, "Plain", null);
    const plain = server.connFor(plain_id).?;
    plain.test_sendq_capture = true;
    plain.session.addCap(.standard_replies);
    plain.is_tls = false;
    plain.session.registration.registered = true;
    for ([_]struct { line: []const u8, cmd: []const u8 }{
        .{ .line = "REGISTER bob * secret-password-123", .cmd = "REGISTER" },
        .{ .line = "ACCOUNTSET alice correct-horse-battery secure on", .cmd = "ACCOUNTSET" },
        .{ .line = "RESETPASS alice 0123456789abcdef0123456789abcdef new-secret-password", .cmd = "RESETPASS" },
        .{ .line = "WEBAUTHN REGISTER phone correct-horse-battery", .cmd = "WEBAUTHN" },
        .{ .line = "WEBAUTHN AUTH alice", .cmd = "WEBAUTHN" },
        .{ .line = "WEBAUTHN REMOVE credAliceWa1 correct-horse-battery", .cmd = "WEBAUTHN" },
        .{ .line = "WEBAUTHN LOCK correct-horse-battery", .cmd = "WEBAUTHN" },
    }) |case| {
        resetTestSendQ(plain);
        const lv = try irc_line.parseLine(case.line);
        if (std.mem.eql(u8, case.cmd, "REGISTER")) {
            try server.handleRegister(plain, &lv);
        } else if (std.mem.eql(u8, case.cmd, "ACCOUNTSET")) {
            try server.handleAccountSet(plain, &lv);
        } else if (std.mem.eql(u8, case.cmd, "RESETPASS")) {
            server.world.lockWrite();
            defer server.world.unlockWrite();
            try server.handleResetpass(plain, &lv);
        } else {
            try server.handleWebauthn(plain, &lv);
        }
        try expectContains(plain.send_buf[0..plain.send_len], "INSECURE_TRANSPORT");
    }

    // 2. Step-up required on TOTP ENROLL, RECOVERYCODES GENERATE/CLEAR, WEBAUTHN REMOVE/LOCK.
    const auth_id = try addTestLocalClient(server, "Alice", "alice");
    const auth = server.connFor(auth_id).?;
    auth.is_tls = true;
    auth.session.auth_factor = .password;
    auth.test_sendq_capture = true;
    auth.session.addCap(.standard_replies);
    for ([_][]const u8{
        "TOTP ENROLL",
        "RECOVERYCODES GENERATE",
        "RECOVERYCODES CLEAR",
        "WEBAUTHN REMOVE credAliceWa1",
        "WEBAUTHN LOCK",
    }) |cmd_line| {
        resetTestSendQ(auth);
        const lv = try irc_line.parseLine(cmd_line);
        if (std.mem.startsWith(u8, cmd_line, "TOTP")) {
            try server.handleTotp(auth, &lv);
        } else if (std.mem.startsWith(u8, cmd_line, "RECOVERYCODES")) {
            try server.handleRecoveryCodes(auth, &lv);
        } else {
            try server.handleWebauthn(auth, &lv);
        }
        try expectContains(auth.send_buf[0..auth.send_len], "STEPUP_REQUIRED");
    }

    // With current password, TOTP ENROLL and RECOVERYCODES GENERATE/CLEAR succeed.
    resetTestSendQ(auth);
    const enroll_ok = try irc_line.parseLine("TOTP ENROLL correct-horse-battery");
    try server.handleTotp(auth, &enroll_ok);
    try std.testing.expect(server.totp.isPending("alice"));

    resetTestSendQ(auth);
    const gen_ok = try irc_line.parseLine("RECOVERYCODES GENERATE correct-horse-battery");
    try server.handleRecoveryCodes(auth, &gen_ok);
    try std.testing.expect(services.recoveryCodesRemaining("alice") > 0);

    resetTestSendQ(auth);
    const clear_ok = try irc_line.parseLine("RECOVERYCODES CLEAR correct-horse-battery");
    try server.handleRecoveryCodes(auth, &clear_ok);
    try std.testing.expectEqual(@as(usize, 0), services.recoveryCodesRemaining("alice"));

    // 3. Unauthenticated WEBAUTHN AUTH emits AUTH-CHALLENGE with zero ALLOW-CRED lines;
    //    authenticated owner still receives ALLOW-CRED.
    const unauth_id = try addTestLocalClient(server, "GuestWa", null);
    const unauth = server.connFor(unauth_id).?;
    unauth.is_tls = true;
    unauth.test_sendq_capture = true;
    const wa_auth_alice = try irc_line.parseLine("WEBAUTHN AUTH alice");
    try server.handleWebauthn(unauth, &wa_auth_alice);
    try expectContains(unauth.send_buf[0..unauth.send_len], "AUTH-CHALLENGE ");
    try std.testing.expect(std.mem.indexOf(u8, unauth.send_buf[0..unauth.send_len], "ALLOW-CRED") == null);

    resetTestSendQ(unauth);
    const wa_auth_missing = try irc_line.parseLine("WEBAUTHN AUTH nonexistent");
    try server.handleWebauthn(unauth, &wa_auth_missing);
    try expectContains(unauth.send_buf[0..unauth.send_len], "AUTH-CHALLENGE ");
    try std.testing.expect(std.mem.indexOf(u8, unauth.send_buf[0..unauth.send_len], "ALLOW-CRED") == null);

    resetTestSendQ(auth);
    try server.handleWebauthn(auth, &wa_auth_alice);
    try expectContains(auth.send_buf[0..auth.send_len], "ALLOW-CRED credAliceWa1");

    // 4. RESETPASS request per-IP throttle never locks out the target account's login;
    //    RESETPASS confirm bad codes trigger login lockout.
    const req_id = try addTestLocalClient(server, "ResetReq", null);
    const req = server.connFor(req_id).?;
    req.is_tls = true;
    req.test_sendq_capture = true;
    req.session.addCap(.standard_replies);
    req.session.setRealHost("198.51.100.42");
    req.peer_addr = .{ .ipv4 = .{ 198, 51, 100, 42 } };
    const req_lv = try irc_line.parseLine("RESETPASS alice");
    for (0..5) |_| {
        resetTestSendQ(req);
        try server.handleResetpass(req, &req_lv);
        try std.testing.expect(std.mem.indexOf(u8, req.send_buf[0..req.send_len], "RATE_LIMITED") == null);
    }
    resetTestSendQ(req);
    try server.handleResetpass(req, &req_lv);
    try expectContains(req.send_buf[0..req.send_len], "RATE_LIMITED");
    // Target account login from a different IP must NOT be locked out by request spam.
    var other_ip = ConnState.init(-1);
    other_ip.session.setRealHost("203.0.113.7");
    other_ip.peer_addr = .{ .ipv4 = .{ 203, 0, 113, 7 } };
    try std.testing.expect(server.loginLockedFor(&other_ip, "alice") == null);

    const conf_id = try addTestLocalClient(server, "ResetConf", null);
    const conf = server.connFor(conf_id).?;
    conf.is_tls = true;
    conf.test_sendq_capture = true;
    conf.session.addCap(.standard_replies);
    conf.session.setRealHost("203.0.113.88");
    conf.peer_addr = .{ .ipv4 = .{ 203, 0, 113, 88 } };
    const bad_conf = try irc_line.parseLine("RESETPASS alice ffffffffffffffffffffffffffffffff new-password-999");
    server.world.lockWrite();
    defer server.world.unlockWrite();
    var locked = false;
    for (0..20) |_| {
        resetTestSendQ(conf);
        try server.handleResetpass(conf, &bad_conf);
        if (server.loginLockedFor(conf, "alice") != null) {
            locked = true;
            break;
        }
    }
    try std.testing.expect(locked);
    resetTestSendQ(conf);
    try server.handleResetpass(conf, &bad_conf);
    try expectContains(conf.send_buf[0..conf.send_len], "Too many failed login attempts");
}
