// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! IRCX PROP, CHATHISTORY, TAGMSG, multiline, METADATA, and ACCOUNTINFO tests
//! extracted from `server.zig`.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const linux = std.os.linux;

const server_mod = @import("../server.zig");
const createTestServer = server_mod.createTestServer;
const account_identity = @import("../../proto/account_identity.zig");
const attachment_delivery_spool = @import("../attachment_delivery_spool.zig");
const auditorium = @import("../../proto/auditorium.zig");
const cadence_frame = @import("../../substrate/cadence_frame.zig");
const certfp = @import("../../proto/certfp.zig");
const chanmode = @import("../chanmode.zig");
const chanmode_ext = @import("../../proto/chanmode_ext.zig");
const client_model = @import("../client.zig");
const cloak = @import("../../proto/cloak.zig");
const diagnostics_mod = @import("../diagnostics.zig");
const dispatch = @import("../dispatch.zig");
const dtls_fingerprint_mod = @import("../../proto/dtls_fingerprint.zig");
const event_spine = @import("../event_spine.zig");
const geoip = @import("../../substrate/geoip.zig");
const guest_presence_route = @import("../guest_presence_route.zig");
const ircx_prop_providers = @import("../../proto/ircx_prop_providers.zig");
const ircx_prop_store = @import("../../proto/ircx_prop_store.zig");
const kick = @import("../../proto/kick.zig");
const lotus = @import("../../proto/lotus.zig");
const mesh_presence_v2 = @import("../../proto/mesh_presence_v2.zig");
const message_relay = @import("../../substrate/undertow/message_relay.zig");
const message_relay_v2 = @import("../../substrate/undertow/message_relay_v2.zig");
const migration_relay = @import("../helix/migration_relay.zig");
const monitor = @import("../../proto/monitor.zig");
const msgid_mod = @import("../../proto/msgid.zig");
const multiline = @import("../../proto/multiline.zig");
const names_reply = @import("../../proto/names_reply.zig");
const observe_mod = @import("../observe.zig");
const oper_cred_share = @import("../../proto/oper_cred_share.zig");
const oper_session_provenance = @import("../oper_session_provenance.zig");
const proofmark = @import("../proofmark.zig");
const protocol_inventory = @import("../../proto/protocol_inventory.zig");
const rdns = @import("../rdns.zig");
const relay_v2_event_log = @import("../relay_v2_event_log.zig");
const relay_v2_outbox = @import("../relay_v2_outbox.zig");
const relay_v2_replay_guard = @import("../relay_v2_replay_guard.zig");
const s2s_link = @import("../s2s_link.zig");
const s2s_peer_mod = @import("../../substrate/undertow/s2s_peer.zig");
const sasl = @import("../../proto/sasl.zig");
const sasl_mechrouter = @import("../../proto/sasl_mechrouter.zig");
const sasl_scram512_mod = @import("../../proto/sasl_scram512_server.zig");
const sasl_scram_server_mod = @import("../../proto/sasl_scram_server.zig");
const silence = @import("../../proto/silence.zig");
const usermode = @import("../../proto/usermode.zig");
const warden = @import("../warden.zig");
const wasm_bridge = @import("../../wasm/host/bridge.zig");
const websocket = @import("../../proto/websocket.zig");
const whisper = @import("../../proto/whisper.zig");
const whois = @import("../whois.zig");
const whois_profile = @import("../../proto/whois_profile.zig");
const world_model = @import("../world.zig");

const CompletionHandler = server_mod.CompletionHandler;
const Config = server_mod.Config;
const ConnState = server_mod.ConnState;
const DaemonOutputTestPair = server_mod.DaemonOutputTestPair;
const LinuxServer = server_mod.LinuxServer;
const LiveClient = server_mod.LiveClient;
const QueueSink = server_mod.QueueSink;
const ReplyCapture = server_mod.ReplyCapture;
const Server = server_mod.Server;
const TestSink = server_mod.TestSink;
const WakeBatch = server_mod.WakeBatch;
const WsState = server_mod.WsState;
const addExactWsMembershipTest = server_mod.addExactWsMembershipTest;
const addTestLocalClient = server_mod.addTestLocalClient;
const appendSecuredToConn = server_mod.appendSecuredToConn;
const appendToConn = server_mod.appendToConn;
const assertNoInjectedWireLine = server_mod.assertNoInjectedWireLine;
const base64url = server_mod.base64url;
const buildIsupportTokens = server_mod.buildIsupportTokens;
const buildTagPrefix = server_mod.buildTagPrefix;
const clientIdFromWorld = server_mod.clientIdFromWorld;
const closeFd = server_mod.closeFd;
const connectLoopback = server_mod.connectLoopback;
const copyTestSendQ = server_mod.copyTestSendQ;
const countOccurrences = server_mod.countOccurrences;
const daemonOutputQueued = server_mod.daemonOutputQueued;
const default_reply_bytes = server_mod.default_reply_bytes;
const default_sendq_cap = server_mod.default_sendq_cap;
const deliver_handle = server_mod.deliver_handle;
const emitReplyLine = server_mod.emitReplyLine;
const encodeTestMediaHandshake = server_mod.encodeTestMediaHandshake;
const enrollTestMediaIdentity = server_mod.enrollTestMediaIdentity;
const expectContains = server_mod.expectContains;
const expectNoEmptyIrcLine = server_mod.expectNoEmptyIrcLine;
const extractMsgid = server_mod.extractMsgid;
const flood_guard = server_mod.flood_guard;
const freeIsupportTokens = server_mod.freeIsupportTokens;
const irc_line = server_mod.irc_line;
const list = server_mod.list;
const lockSpin = server_mod.lockSpin;
const mediaRoutingBacking = server_mod.mediaRoutingBacking;
const monitorIdFromClient = server_mod.monitorIdFromClient;
const multiOperTestConfig = server_mod.multiOperTestConfig;
const node_identity = server_mod.node_identity;
const operTestConfig = server_mod.operTestConfig;
const oper_mod = server_mod.oper_mod;
const platform = server_mod.platform;
const prepareMigratedSessionProfileForTest = server_mod.prepareMigratedSessionProfileForTest;
const processLine = server_mod.processLine;
const pumpLinkPair = server_mod.pumpLinkPair;
const reactor_fabric = server_mod.reactor_fabric;
const readFd = server_mod.readFd;
const reconcileTestOper = server_mod.reconcileTestOper;
const recvUntil = server_mod.recvUntil;
const resetTestSendQ = server_mod.resetTestSendQ;
const runtimeGrantTestConfig = server_mod.runtimeGrantTestConfig;
const saslAdminPrelude = server_mod.saslAdminPrelude;
const saslPlainPrelude = server_mod.saslPlainPrelude;
const saslPlainPreludeWithCaps = server_mod.saslPlainPreludeWithCaps;
const sendTestMediaHandshake = server_mod.sendTestMediaHandshake;
const server_name = server_mod.server_name;
const services_mod = server_mod.services_mod;
const shard_mod = server_mod.shard_mod;
const test_account_switch_bindings = server_mod.test_account_switch_bindings;
const test_account_switch_checker = server_mod.test_account_switch_checker;
const test_account_switch_narrow_admin_bindings = server_mod.test_account_switch_narrow_admin_bindings;
const test_oper_bindings = server_mod.test_oper_bindings;
const test_oper_checker = server_mod.test_oper_checker;
const tls_conn = server_mod.tls_conn;
const tokenFromId = server_mod.tokenFromId;
const waitMillis = server_mod.waitMillis;
const who = server_mod.who;
const worldIdFromClient = server_mod.worldIdFromClient;
const writeAllFd = server_mod.writeAllFd;
const wsAdmitsBinaryApplication = server_mod.wsAdmitsBinaryApplication;
const wsDriveHandshake = server_mod.wsDriveHandshake;
const wsQueueControl = server_mod.wsQueueControl;

fn daemonTlsOutputFailure(version: tls_conn.Version, cap_failure: bool) !void {
    const a = std.testing.allocator;
    const pair = try DaemonOutputTestPair.create(version);
    defer pair.destroy();
    // Preserve a previously returned scratch while the physical wire is drained.
    const warm = try pair.tls.write("warm");
    const warm_plain = try pair.decode(warm);
    defer a.free(warm_plain);
    try std.testing.expectEqualStrings("warm", warm_plain);
    const scratch = try a.dupe(u8, pair.tls.write_buf.items);
    defer a.free(scratch);
    const before = pair.sequence();
    const payload: [16 * 1024 + 100]u8 = @splat(0x67);
    if (cap_failure) pair.conn.sendq_cap = 1;
    var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    if (!cap_failure) pair.conn.overflow_allocator = fault.allocator();
    try std.testing.expectError(error.OutputTooSmall, appendSecuredToConn(&pair.conn, &payload));
    try std.testing.expectEqual(before, pair.sequence());
    try std.testing.expectEqualSlices(u8, scratch, pair.tls.write_buf.items);
    try std.testing.expectEqual(@as(usize, 0), pair.conn.send_len);
    try std.testing.expectEqual(@as(usize, 0), pair.conn.send_offset);
    try std.testing.expectEqual(@as(usize, 0), pair.conn.send_overflow.items.len);
    pair.conn.sendq_cap = default_sendq_cap;
    pair.conn.overflow_allocator = a;
    try appendSecuredToConn(&pair.conn, &payload);
    const wire = try daemonOutputQueued(a, &pair.conn);
    defer a.free(wire);
    const decoded = try pair.decode(wire);
    defer a.free(decoded);
    try std.testing.expectEqualSlices(u8, &payload, decoded);
}

test "prepared daemon output TLS1.3 physical SendQ cap rejects whole batch before TX" {
    try daemonTlsOutputFailure(.tls13, true);
}
test "prepared daemon output TLS1.2 physical SendQ cap rejects whole batch before TX" {
    try daemonTlsOutputFailure(.tls12, true);
}
test "prepared daemon output TLS1.3 physical SendQ OOM rejects whole batch before TX" {
    try daemonTlsOutputFailure(.tls13, false);
}
test "prepared daemon output TLS1.2 physical SendQ OOM rejects whole batch before TX" {
    try daemonTlsOutputFailure(.tls12, false);
}

fn daemonWsOutputFailure(version: ?tls_conn.Version, cap_failure: bool, fail_index: usize, saw_custody_failure: ?*bool) !bool {
    const a = std.testing.allocator;
    const conn = try a.create(ConnState);
    defer a.destroy(conn);
    conn.* = .{ .overflow_allocator = a, .test_sendq_capture = true };
    const pair: ?*DaemonOutputTestPair = if (version) |v| try DaemonOutputTestPair.create(v) else null;
    defer if (pair) |p| p.destroy();
    if (pair) |p| conn.tls = &p.tls;
    defer conn.send_overflow.deinit(a);
    const ws = try a.create(WsState);
    defer a.destroy(ws);
    ws.* = .{ .phase = .open };
    conn.ws = ws;
    @memcpy(ws.tx_buf[0..6], "PREFIX");
    ws.tx_len = 6;
    const before = if (pair) |p| p.sequence() else 0;
    const body: [WsState.max_frame - 4]u8 = @splat(0x68);
    var input: std.ArrayList(u8) = .empty;
    defer input.deinit(a);
    try input.appendSlice(a, " tail\r\n");
    try input.appendSlice(a, &body);
    try input.appendSlice(a, "\r\nsuffix");
    // First frame fits; second needs overflow (including WSS record overhead).
    // In the cap case the first fits within a deliberately small total cap.
    if (cap_failure) {
        if (pair) |p| {
            var first_buf: [WsState.max_frame + 10]u8 = undefined;
            var second_buf: [WsState.max_frame + 10]u8 = undefined;
            const first = try websocket.encodeFrame(WsState.max_frame, .{ .opcode = .text }, "PREFIX tail", &first_buf);
            const second = try websocket.encodeFrame(WsState.max_frame, .{ .opcode = .text }, &body, &second_buf);
            var sizing = try p.tls.prepareWriteBatch(&.{ first, second });
            conn.sendq_cap = sizing.bytes().len - 1;
            try std.testing.expect(first.len + second.len <= conn.sendq_cap);
            sizing.abort();
        } else conn.sendq_cap = 100;
    }
    const generation_before = if (pair) |p| p.generation() else 0;
    var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = fail_index });
    if (!cap_failure) conn.overflow_allocator = fault.allocator();
    const rejected = blk: {
        appendToConn(conn, input.items) catch |err| {
            try std.testing.expectEqual(error.OutputTooSmall, err);
            break :blk true;
        };
        break :blk false;
    };
    if (rejected) {
        try std.testing.expectEqual(before, if (pair) |p| p.sequence() else 0);
        try std.testing.expectEqual(@as(usize, 6), ws.tx_len);
        try std.testing.expectEqualStrings("PREFIX", ws.tx_buf[0..ws.tx_len]);
        try std.testing.expectEqual(@as(usize, 0), conn.send_len);
        try std.testing.expectEqual(@as(usize, 0), conn.send_offset);
        try std.testing.expectEqual(@as(usize, 0), conn.send_overflow.items.len);
        if (pair) |p| {
            try std.testing.expect(!p.tls.hasPreparedWrite());
            if (p.generation() > generation_before) {
                if (saw_custody_failure) |flag| flag.* = true;
            }
        }
        conn.sendq_cap = default_sendq_cap;
        conn.overflow_allocator = a;
        try appendToConn(conn, input.items);
    } else try std.testing.expect(!cap_failure);
    try std.testing.expectEqualStrings("suffix", ws.tx_buf[0..ws.tx_len]);
    const queued = try daemonOutputQueued(a, conn);
    defer a.free(queued);
    const wire = if (pair) |p| try p.decode(queued) else try a.dupe(u8, queued);
    defer a.free(wire);
    const first = try websocket.decodeFrame(WsState.max_frame, .server_to_client, wire, &.{});
    try std.testing.expectEqual(websocket.Opcode.text, first.frame.opcode);
    try std.testing.expectEqualStrings("PREFIX tail", first.frame.payload);
    const second = try websocket.decodeFrame(WsState.max_frame, .server_to_client, wire[first.consumed..], &.{});
    try std.testing.expectEqual(websocket.Opcode.text, second.frame.opcode);
    try std.testing.expectEqualSlices(u8, &body, second.frame.payload);
    try std.testing.expectEqual(wire.len, first.consumed + second.consumed);
    return !rejected;
}

fn daemonWsOutputOomSweep(version: ?tls_conn.Version) !void {
    var saw_custody_failure = false;
    for (0..64) |index| {
        if (try daemonWsOutputFailure(version, false, index, &saw_custody_failure)) {
            try std.testing.expect(index >= 4);
            // A genuine WSS failure after TX preparation proves final SendQ
            // rejection aborts the candidate, not only early WS allocation.
            if (version != null) try std.testing.expect(saw_custody_failure);
            return;
        }
    }
    return error.TestUnexpectedResult;
}

test "prepared daemon output WS second frame cap failure preserves prefix queue and suffix retry" {
    try std.testing.expect(!try daemonWsOutputFailure(null, true, 0, null));
}
test "prepared daemon output WS second frame OOM preserves prefix queue and suffix retry" {
    try daemonWsOutputOomSweep(null);
}
test "prepared daemon output WSS TLS1.3 second frame cap failure preserves TX prefix and queue" {
    try std.testing.expect(!try daemonWsOutputFailure(.tls13, true, 0, null));
}
test "prepared daemon output WSS TLS1.2 second frame cap failure preserves TX prefix and queue" {
    try std.testing.expect(!try daemonWsOutputFailure(.tls12, true, 0, null));
}
test "prepared daemon output WSS TLS1.3 second frame OOM preserves TX prefix and queue" {
    try daemonWsOutputOomSweep(.tls13);
}
test "prepared daemon output WSS TLS1.2 second frame OOM preserves TX prefix and queue" {
    try daemonWsOutputOomSweep(.tls12);
}

test "prepared daemon output capture and WS control retain exact adapter boundaries" {
    const a = std.testing.allocator;
    const pair = try DaemonOutputTestPair.create(.tls13);
    defer pair.destroy();
    const ws = try a.create(WsState);
    defer a.destroy(ws);
    ws.* = .{ .phase = .open };
    pair.conn.ws = ws;
    @memcpy(ws.tx_buf[0..4], "held");
    ws.tx_len = 4;
    const before = pair.sequence();
    var captured: [128]u8 = undefined;
    var capture = ReplyCapture{ .buf = &captured };
    pair.conn.reply_capture = &capture;
    pair.conn.sendq_cap = 0;
    try appendToConn(&pair.conn, "PING :captured\r\n");
    try std.testing.expectEqualStrings("PING :captured\r\n", capture.captured());
    try std.testing.expectEqual(before, pair.sequence());
    try std.testing.expectEqualStrings("held", ws.tx_buf[0..ws.tx_len]);
    try std.testing.expectEqual(@as(usize, 0), pair.conn.send_len);
    pair.conn.reply_capture = null;

    // A failed control frame retains no prefix ciphertext/nonce and still
    // requests the established drain-close behavior.
    wsQueueControl(&pair.conn, .pong, "control");
    try std.testing.expect(pair.conn.closing);
    try std.testing.expectEqual(before, pair.sequence());
    try std.testing.expectEqual(@as(usize, 0), pair.conn.send_len);
    try std.testing.expectEqualStrings("held", ws.tx_buf[0..ws.tx_len]);
    pair.conn.sendq_cap = default_sendq_cap;
    wsQueueControl(&pair.conn, .pong, "control");
    const wire = try daemonOutputQueued(a, &pair.conn);
    defer a.free(wire);
    const decoded = try pair.decode(wire);
    defer a.free(decoded);
    const control = try websocket.decodeFrame(125, .server_to_client, decoded, &.{});
    try std.testing.expectEqual(websocket.Opcode.pong, control.frame.opcode);
    try std.testing.expectEqualStrings("control", control.frame.payload);
    try std.testing.expectEqual(decoded.len, control.consumed);
    try std.testing.expectEqualStrings("held", ws.tx_buf[0..ws.tx_len]);
}

test "prepared daemon output pre-handshake preserves raw custody" {
    const a = std.testing.allocator;
    const pair = try DaemonOutputTestPair.create(.tls13);
    defer pair.destroy();

    const fresh = try a.create(tls_conn.TlsConn);
    defer a.destroy(fresh);
    fresh.* = try tls_conn.TlsConn.init(a, pair.tls.cfg13);
    defer fresh.deinit();
    pair.conn.tls = fresh;
    pair.conn.send_len = 0;
    const alert = fresh.takeAlert(error.BadHandshake) orelse return error.TestUnexpectedResult;
    defer a.free(alert);
    try std.testing.expect(!fresh.handshakeDone());
    try appendSecuredToConn(&pair.conn, alert);
    try std.testing.expectEqualSlices(u8, alert, pair.conn.send_buf[0..pair.conn.send_len]);
}

test "threaded server: implicit-TLS raw public key negotiates and registers" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        const Ed25519 = std.crypto.sign.Ed25519;
        const tls_client = @import("../../crypto/tls_client.zig");
        const tls_extension = @import("../../proto/tls_extension.zig");
        const x509_selfsign = @import("../../proto/x509_selfsign.zig");
        const alloc = std.testing.allocator;

        const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x72)));
        var cert_buf: [1024]u8 = undefined;
        const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
            .common_name = "irc.test",
            .not_before = 1_704_067_200,
            .not_after = 4_102_444_800,
            .serial = &.{ 0x72, 0x50 },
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
            .tls_raw_public_key = true,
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

        var client = try tls_client.Client.init(alloc, .{
            .server_name = "irc.test",
            .trust_anchors = &.{},
            .offer_raw_public_key = true,
        });
        defer client.deinit();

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
        try std.testing.expectEqual(tls_extension.CertificateType.raw_public_key, client.server_cert_type);

        const reg = try client.encrypt("NICK RPK\r\nUSER rpk 0 * :Raw Key\r\n");
        defer alloc.free(reg);
        try writeAllFd(fd, reg);

        var plain: std.ArrayList(u8) = .empty;
        defer plain.deinit(alloc);
        var cipher: std.ArrayList(u8) = .empty;
        defer cipher.deinit(alloc);
        guard = 0;
        while (std.mem.indexOf(u8, plain.items, " 001 RPK ") == null) : (guard += 1) {
            if (guard > 64) return error.TestUnexpectedResult;
            const n = try readFd(fd, &rbuf);
            if (n == 0) return error.TestUnexpectedResult;
            try cipher.appendSlice(alloc, rbuf[0..n]);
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
        try expectContains(plain.items, " 001 RPK ");
    } else return error.SkipZigTest;
}

test "threaded server: mTLS client cert binds CertFP for SASL EXTERNAL (WHOIS 276)" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        const Ed25519 = std.crypto.sign.Ed25519;
        const tls_client = @import("../../crypto/tls_client.zig");
        const sign = @import("../../crypto/sign.zig");
        const x509_selfsign = @import("../../proto/x509_selfsign.zig");
        const proto_certfp = @import("../../proto/certfp.zig");
        const alloc = std.testing.allocator;

        const server_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x61)));
        const client_seed = @as([Ed25519.KeyPair.seed_length]u8, @splat(0x62));
        const client_kp = try Ed25519.KeyPair.generateDeterministic(client_seed);
        const client_sign = try sign.KeyPair.fromSeed(client_seed);

        var server_cert_buf: [1024]u8 = undefined;
        const server_der = try x509_selfsign.buildSelfSigned(&server_cert_buf, .{
            .common_name = "irc.test",
            .not_before = 1_704_067_200,
            .not_after = 4_102_444_800,
            .serial = &.{ 0x61, 0x01 },
            .key_pair = server_kp,
            .dns_names = &.{"irc.test"},
            .is_ca = true,
        });
        var client_cert_buf: [1024]u8 = undefined;
        const client_der = try x509_selfsign.buildSelfSigned(&client_cert_buf, .{
            .common_name = "client.test",
            .not_before = 1_704_067_200,
            .not_after = 4_102_444_800,
            .serial = &.{ 0x62, 0x01 },
            .key_pair = client_kp,
        });
        var expected_fp: proto_certfp.Fingerprint = undefined;
        proto_certfp.computeHex(client_der, &expected_fp);

        const chain = [_][]const u8{server_der};
        const server = try alloc.create(Server);
        defer alloc.destroy(server);
        server.initInPlace(alloc, .{
            .host = "127.0.0.1",
            .port = 0,
            .tls_port = 0,
            .tls_cert_chain = &chain,
            .tls_signing_key = server_kp,
            .tls_request_client_cert = true,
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
        client.setClientCertForTest(client_der, client_sign);

        // mTLS handshake over the live socket: the daemon's CertificateRequest must
        // be well-formed and the client's Certificate/CertificateVerify accepted.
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

        // Register, then WHOIS self: RPL_WHOISCERTFP (276) must surface the exact
        // fingerprint SASL EXTERNAL matches (session.tls_certfp).
        const reg = try client.encrypt("NICK T\r\nUSER t 0 * :Tester\r\nWHOIS T\r\n");
        defer alloc.free(reg);
        try writeAllFd(fd, reg);

        var expected_line_buf: [128]u8 = undefined;
        const expected_line = try std.fmt.bufPrint(
            &expected_line_buf,
            " 276 T T :has client certificate fingerprint {s}",
            .{expected_fp[0..]},
        );

        var plain: std.ArrayList(u8) = .empty;
        defer plain.deinit(alloc);
        var cipher: std.ArrayList(u8) = .empty;
        defer cipher.deinit(alloc);
        guard = 0;
        while (std.mem.indexOf(u8, plain.items, expected_line) == null) : (guard += 1) {
            if (guard > 64) return error.TestUnexpectedResult;
            const n = try readFd(fd, &rbuf);
            if (n == 0) return error.TestUnexpectedResult;
            try cipher.appendSlice(alloc, rbuf[0..n]);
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
        try expectContains(plain.items, expected_line);
    } else return error.SkipZigTest;
}

test "threaded server: ws upgrade + framed registration (plain testing mode)" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        const alloc = std.testing.allocator;
        const server = try alloc.create(Server);
        defer alloc.destroy(server);
        server.initInPlace(alloc, .{
            .host = "127.0.0.1",
            .port = 0,
            .ws_enabled = true,
            .ws_port = 0,
            .ws_allow_plain = true,
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        const ws_port = try server.wsBoundPort();
        const plain_port = try server.boundPort();

        var run = std.atomic.Value(bool).init(true);
        var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ server, &run });
        defer {
            run.store(false, .release);
            if (connectLoopback(plain_port)) |wfd| closeFd(wfd) else |_| {}
            thr.join();
        }

        const fd = connectLoopback(ws_port) catch return error.SkipZigTest;
        defer closeFd(fd);

        // HTTP/1.1 Upgrade with the canonical RFC 6455 sample key, so the expected
        // Sec-WebSocket-Accept value is the well-known constant.
        try writeAllFd(fd, "GET /irc HTTP/1.1\r\n" ++
            "Host: irc.test:8080\r\n" ++
            "Upgrade: websocket\r\n" ++
            "Connection: Upgrade\r\n" ++
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
            "Sec-WebSocket-Version: 13\r\n\r\n");

        var rbuf: [4096]u8 = undefined;
        var head: std.ArrayList(u8) = .empty;
        defer head.deinit(alloc);
        var guard: usize = 0;
        while (std.mem.indexOf(u8, head.items, "\r\n\r\n") == null) : (guard += 1) {
            if (guard > 64) return error.TestUnexpectedResult;
            const n = try readFd(fd, &rbuf);
            if (n == 0) return error.TestUnexpectedResult;
            try head.appendSlice(alloc, rbuf[0..n]);
        }
        try expectContains(head.items, "HTTP/1.1 101 Switching Protocols");
        try expectContains(head.items, "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");

        // Registration framed one-message-per-frame WITHOUT a trailing CRLF (the
        // IRCv3 WebSocket convention; the server synthesizes the terminator) and
        // masked, as clients MUST mask.
        var fbuf: [256]u8 = undefined;
        try writeAllFd(fd, try websocket.encodeFrame(256, .{ .opcode = .text, .mask_key = .{ 1, 2, 3, 4 } }, "NICK WS", &fbuf));
        try writeAllFd(fd, try websocket.encodeFrame(256, .{ .opcode = .text, .mask_key = .{ 5, 6, 7, 8 } }, "USER w 0 * :Web Tester", &fbuf));

        // The welcome burst must come back FRAMED: unmasked server text frames
        // whose concatenated payloads contain the 001.
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(alloc);
        try wire.appendSlice(alloc, head.items[std.mem.indexOf(u8, head.items, "\r\n\r\n").? + 4 ..]);
        var lines: std.ArrayList(u8) = .empty;
        defer lines.deinit(alloc);
        guard = 0;
        outer: while (true) : (guard += 1) {
            if (guard > 256) return error.TestUnexpectedResult;
            while (true) {
                const res = websocket.decodeFrame(8192, .server_to_client, wire.items, &.{}) catch |err| switch (err) {
                    error.Truncated => break,
                    else => return err,
                };
                try std.testing.expectEqual(websocket.Opcode.text, res.frame.opcode);
                try std.testing.expect(!res.frame.masked); // servers MUST NOT mask
                try lines.appendSlice(alloc, res.frame.payload);
                try lines.append(alloc, '\n');
                std.mem.copyForwards(u8, wire.items[0 .. wire.items.len - res.consumed], wire.items[res.consumed..]);
                wire.shrinkRetainingCapacity(wire.items.len - res.consumed);
                if (std.mem.indexOf(u8, lines.items, " 001 WS ") != null) break :outer;
            }
            const n = try readFd(fd, &rbuf);
            if (n == 0) return error.TestUnexpectedResult;
            try wire.appendSlice(alloc, rbuf[0..n]);
        }
        try expectContains(lines.items, " 001 WS ");

        // Control plane: a masked client ping is answered with an unmasked pong
        // echoing the payload (RFC 6455 §5.5.2/§5.5.3).
        try writeAllFd(fd, try websocket.encodeFrame(256, .{ .opcode = .ping, .mask_key = .{ 9, 9, 9, 9 } }, "hb", &fbuf));
        guard = 0;
        while (true) : (guard += 1) {
            if (guard > 64) return error.TestUnexpectedResult;
            const res = websocket.decodeFrame(8192, .server_to_client, wire.items, &.{}) catch |err| switch (err) {
                error.Truncated => {
                    const n = try readFd(fd, &rbuf);
                    if (n == 0) return error.TestUnexpectedResult;
                    try wire.appendSlice(alloc, rbuf[0..n]);
                    continue;
                },
                else => return err,
            };
            const got_pong = res.frame.opcode == .pong;
            if (got_pong) try std.testing.expectEqualStrings("hb", res.frame.payload);
            std.mem.copyForwards(u8, wire.items[0 .. wire.items.len - res.consumed], wire.items[res.consumed..]);
            wire.shrinkRetainingCapacity(wire.items.len - res.consumed);
            if (got_pong) break;
        }
    } else return error.SkipZigTest;
}

test "threaded server: wss listener — TLS handshake, upgrade, framed welcome" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        const Ed25519 = std.crypto.sign.Ed25519;
        const tls_client = @import("../../crypto/tls_client.zig");
        const x509_selfsign = @import("../../proto/x509_selfsign.zig");
        const alloc = std.testing.allocator;

        // Self-signed Ed25519 leaf, exactly like the implicit-TLS listener test:
        // the wss listener must serve the SAME certificate material.
        const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x52)));
        var cert_buf: [1024]u8 = undefined;
        const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
            .common_name = "irc.test",
            .not_before = 1_704_067_200,
            .not_after = 4_102_444_800,
            .serial = &.{ 0x52, 0x01 },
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
            .ws_enabled = true,
            .ws_port = 0,
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        const ws_port = try server.wsBoundPort();
        const plain_port = try server.boundPort();

        var run = std.atomic.Value(bool).init(true);
        var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ server, &run });
        defer {
            run.store(false, .release);
            if (connectLoopback(plain_port)) |wfd| closeFd(wfd) else |_| {}
            thr.join();
        }

        const fd = connectLoopback(ws_port) catch return error.SkipZigTest;
        defer closeFd(fd);

        var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &chain });
        defer client.deinit();

        // TLS 1.3 handshake on the ws port — the same engine as the TLS listener.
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

        // HTTP/1.1 WebSocket upgrade THROUGH the encrypted channel (genuine wss).
        const upgrade = try client.encrypt("GET /irc HTTP/1.1\r\n" ++
            "Host: irc.test:8080\r\n" ++
            "Upgrade: websocket\r\n" ++
            "Connection: Upgrade\r\n" ++
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
            "Sec-WebSocket-Version: 13\r\n\r\n");
        defer alloc.free(upgrade);
        try writeAllFd(fd, upgrade);

        // Read + decrypt records until the 101 head completes.
        var plain: std.ArrayList(u8) = .empty;
        defer plain.deinit(alloc);
        var cipher: std.ArrayList(u8) = .empty;
        defer cipher.deinit(alloc);
        guard = 0;
        while (std.mem.indexOf(u8, plain.items, "\r\n\r\n") == null) : (guard += 1) {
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
        try expectContains(plain.items, "HTTP/1.1 101 Switching Protocols");
        try expectContains(plain.items, "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");

        // Registration as a masked client text frame carrying CRLF-framed lines
        // (the other inbound style; the plain-ws test covers frame-per-message).
        var fbuf: [256]u8 = undefined;
        const reg_frame = try websocket.encodeFrame(
            256,
            .{ .opcode = .text, .mask_key = .{ 0xa, 0xb, 0xc, 0xd } },
            "NICK WSS\r\nUSER w 0 * :Web Tester\r\n",
            &fbuf,
        );
        const reg = try client.encrypt(reg_frame);
        defer alloc.free(reg);
        try writeAllFd(fd, reg);

        // Decrypt + deframe until the framed 001 arrives.
        const head_len = std.mem.indexOf(u8, plain.items, "\r\n\r\n").? + 4;
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(alloc);
        try wire.appendSlice(alloc, plain.items[head_len..]);
        var lines: std.ArrayList(u8) = .empty;
        defer lines.deinit(alloc);
        guard = 0;
        outer: while (true) : (guard += 1) {
            if (guard > 256) return error.TestUnexpectedResult;
            while (true) {
                const res = websocket.decodeFrame(8192, .server_to_client, wire.items, &.{}) catch |err| switch (err) {
                    error.Truncated => break,
                    else => return err,
                };
                try std.testing.expectEqual(websocket.Opcode.text, res.frame.opcode);
                try std.testing.expect(!res.frame.masked);
                try lines.appendSlice(alloc, res.frame.payload);
                try lines.append(alloc, '\n');
                std.mem.copyForwards(u8, wire.items[0 .. wire.items.len - res.consumed], wire.items[res.consumed..]);
                wire.shrinkRetainingCapacity(wire.items.len - res.consumed);
                if (std.mem.indexOf(u8, lines.items, " 001 WSS ") != null) break :outer;
            }
            const n = try readFd(fd, &rbuf);
            if (n == 0) return error.TestUnexpectedResult;
            try cipher.appendSlice(alloc, rbuf[0..n]);
            while (cipher.items.len >= 5) {
                const body_len = std.mem.readInt(u16, cipher.items[3..5], .big);
                const wire_len = 5 + @as(usize, body_len);
                if (cipher.items.len < wire_len) break;
                switch (try client.decryptApp(cipher.items[0..wire_len])) {
                    .application_data => |pt| {
                        defer alloc.free(pt);
                        try wire.appendSlice(alloc, pt);
                    },
                    .control => {},
                }
                std.mem.copyForwards(u8, cipher.items[0 .. cipher.items.len - wire_len], cipher.items[wire_len..]);
                cipher.shrinkRetainingCapacity(cipher.items.len - wire_len);
            }
        }
        try expectContains(lines.items, " 001 WSS ");
    } else return error.SkipZigTest;
}

test "WebSocket preframed media bytes bypass IRC text framing" {
    const ws = try std.testing.allocator.create(WsState);
    defer std.testing.allocator.destroy(ws);
    ws.* = .{ .phase = .open };
    var conn = ConnState{};
    conn.ws = ws;

    var frame_buf: [32]u8 = undefined;
    const frame = try websocket.encodeFrame(WsState.max_media_frame, .{ .opcode = .binary }, "abc", &frame_buf);
    try appendSecuredToConn(&conn, frame);
    try std.testing.expectEqualSlices(u8, frame, conn.send_buf[0..conn.send_len]);

    const text_ws = try std.testing.allocator.create(WsState);
    defer std.testing.allocator.destroy(text_ws);
    text_ws.* = .{ .phase = .open };
    var text_conn = ConnState{ .overflow_allocator = std.testing.allocator };
    text_conn.ws = text_ws;
    try appendToConn(&text_conn, "PING :1\r\n");
    const decoded = try websocket.decodeFrame(128, .server_to_client, text_conn.send_buf[0..text_conn.send_len], &.{});
    try std.testing.expectEqual(websocket.Opcode.text, decoded.frame.opcode);
    try std.testing.expectEqualStrings("PING :1", decoded.frame.payload);
}

test "WebSocket handshake retains negotiated application protocol in live state" {
    const ws = try std.testing.allocator.create(WsState);
    defer std.testing.allocator.destroy(ws);
    ws.* = .{};
    var conn = ConnState{};
    conn.ws = ws;
    const pipelined = "next-frame";
    const request =
        "GET /irc HTTP/1.1\r\n" ++
        "Host: irc.test\r\n" ++
        "Upgrade: websocket\r\n" ++
        "Connection: Upgrade\r\n" ++
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
        "Sec-WebSocket-Version: 13\r\n" ++
        "Sec-WebSocket-Protocol: text.ircv3.net\r\n\r\n" ++
        pipelined;

    const rest = wsDriveHandshake(&conn, ws, request) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(WsState.Phase.open, ws.phase);
    try std.testing.expectEqual(websocket.Subprotocol.ircv3_text, ws.subprotocol.?);
    try std.testing.expectEqualStrings(pipelined, rest);
    try expectContains(conn.send_buf[0..conn.send_len], "Sec-WebSocket-Protocol: text.ircv3.net\r\n");
}

test "text.ircv3.net binary application frame closes 1002 before media routing" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const ws = try std.testing.allocator.create(WsState);
    defer std.testing.allocator.destroy(ws);
    ws.* = .{ .phase = .open, .subprotocol = .ircv3_text };
    var conn = ConnState{};
    conn.ws = ws;
    var frame_buf: [64]u8 = undefined;
    const frame = try websocket.encodeFrame(
        WsState.max_media_frame,
        .{ .opcode = .binary, .mask_key = .{ 1, 2, 3, 4 } },
        "must-not-route",
        &frame_buf,
    );
    try server.driveWs(.none, &conn, frame);

    try std.testing.expect(conn.closing);
    const close = try websocket.decodeFrame(125, .server_to_client, conn.send_buf[0..conn.send_len], &.{});
    try std.testing.expectEqual(websocket.Opcode.close, close.frame.opcode);
    try std.testing.expectEqualSlices(u8, &.{ 0x03, 0xea }, close.frame.payload);
}

test "fragmented binary aggregate over 4 MiB closes 1009 without routing" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const ws = try std.testing.allocator.create(WsState);
    defer std.testing.allocator.destroy(ws);
    ws.* = .{ .phase = .open, .subprotocol = .onyx_irc_media };
    defer ws.deinit(std.testing.allocator);
    const media = try ws.ensureMedia(std.testing.allocator);
    media.deframer.fragmented = true;
    media.deframer.msg_binary = true;
    ws.binary_message_active = true;
    ws.binary_message_len = WsState.max_media_frame;
    var conn = ConnState{};
    conn.session.registration.registered = true;
    conn.ws = ws;
    var frame_buf: [64]u8 = undefined;
    const frame = try websocket.encodeFrame(
        WsState.max_media_frame,
        .{ .opcode = .continuation, .mask_key = .{ 1, 2, 3, 4 } },
        "x",
        &frame_buf,
    );
    try server.driveWs(.none, &conn, frame);

    try std.testing.expect(conn.closing);
    const close = try websocket.decodeFrame(125, .server_to_client, conn.send_buf[0..conn.send_len], &.{});
    try std.testing.expectEqual(websocket.Opcode.close, close.frame.opcode);
    try std.testing.expectEqualSlices(u8, &.{ 0x03, 0xf1 }, close.frame.payload);
}

test "single binary frame declaring over 4 MiB closes 1009 from its header" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const ws = try std.testing.allocator.create(WsState);
    defer std.testing.allocator.destroy(ws);
    ws.* = .{ .phase = .open, .subprotocol = .onyx_irc_media };
    defer ws.deinit(std.testing.allocator);
    var conn = ConnState{};
    conn.session.registration.registered = true;
    conn.ws = ws;

    // A complete payload is unnecessary: RFC 6455's extended-length header is
    // sufficient for Deframer.next() to prove this frame exceeds its ceiling.
    var header: [14]u8 = @splat(0);
    header[0] = 0x82; // FIN + binary
    header[1] = 0xff; // masked + 64-bit length
    std.mem.writeInt(u64, header[2..10], WsState.max_media_frame + 1, .big);
    header[10..14].* = .{ 1, 2, 3, 4 };
    try server.driveWs(.none, &conn, &header);

    try std.testing.expect(conn.closing);
    const close = try websocket.decodeFrame(125, .server_to_client, conn.send_buf[0..conn.send_len], &.{});
    try std.testing.expectEqual(websocket.Opcode.close, close.frame.opcode);
    try std.testing.expectEqualSlices(u8, &.{ 0x03, 0xf1 }, close.frame.payload);
}

test "coalesced Deframer buffer overflow closes 1009 instead of abnormally" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = try allocator.create(Server);
    defer allocator.destroy(server);
    server.initInPlace(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const ws = try allocator.create(WsState);
    defer allocator.destroy(ws);
    ws.* = .{ .phase = .open, .subprotocol = .onyx_irc_media };
    defer ws.deinit(allocator);
    const media = try ws.ensureMedia(allocator);
    var conn = ConnState{};
    conn.session.registration.registered = true;
    conn.ws = ws;

    var first_buf: [64]u8 = undefined;
    const first = try websocket.encodeFrame(WsState.max_media_frame, .{
        .opcode = .binary,
        .mask_key = .{ 1, 2, 3, 4 },
    }, "small", &first_buf);
    // feed() fills its wire buffer, drains `first` into PendingEvent, then sees
    // more bytes than the freed prefix can hold while that event is pending.
    // This exercises driveWs's feed-error path rather than next().
    const coalesced = try allocator.alloc(u8, media.deframer.buf.len + first.len + 1);
    defer allocator.free(coalesced);
    @memset(coalesced, 0);
    @memcpy(coalesced[0..first.len], first);
    try server.driveWs(.none, &conn, coalesced);

    try std.testing.expect(conn.closing);
    const close = try websocket.decodeFrame(125, .server_to_client, conn.send_buf[0..conn.send_len], &.{});
    try std.testing.expectEqual(websocket.Opcode.close, close.frame.opcode);
    try std.testing.expectEqualSlices(u8, &.{ 0x03, 0xf1 }, close.frame.payload);
}

test "malformed WebSocket frame closes 1002 instead of abnormally" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const ws = try std.testing.allocator.create(WsState);
    defer std.testing.allocator.destroy(ws);
    ws.* = .{ .phase = .open, .subprotocol = .onyx_irc_media };
    var conn = ConnState{};
    conn.ws = ws;
    const unmasked_binary = [_]u8{ 0x82, 0x00 };
    try server.driveWs(.none, &conn, &unmasked_binary);

    try std.testing.expect(conn.closing);
    const close = try websocket.decodeFrame(125, .server_to_client, conn.send_buf[0..conn.send_len], &.{});
    try std.testing.expectEqual(websocket.Opcode.close, close.frame.opcode);
    try std.testing.expectEqualSlices(u8, &.{ 0x03, 0xea }, close.frame.payload);
}

test "custom and legacy empty binary opening fragments begin reassembly" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const protocols = [_]?websocket.Subprotocol{ .onyx_irc_media, null };
    for (protocols) |protocol| {
        const ws = try std.testing.allocator.create(WsState);
        defer std.testing.allocator.destroy(ws);
        ws.* = .{ .phase = .open, .subprotocol = protocol };
        defer ws.deinit(std.testing.allocator);
        var conn = ConnState{};
        conn.session.registration.registered = true;
        conn.ws = ws;
        var frame_buf: [64]u8 = undefined;
        const frame = try websocket.encodeFrame(
            WsState.max_media_frame,
            .{ .fin = false, .opcode = .binary, .mask_key = .{ 1, 2, 3, 4 } },
            "",
            &frame_buf,
        );
        try server.driveWs(.none, &conn, frame);

        try std.testing.expect(!conn.closing);
        try std.testing.expect(ws.isFragmented());
        try std.testing.expect(ws.binary_message_active);
        try std.testing.expectEqual(@as(usize, 0), ws.binary_message_len);
        try std.testing.expectEqual(@as(usize, 0), conn.send_len);
    }
}

test "coalesced feed preserves pending binary opening-frame identity" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = try allocator.create(Server);
    defer allocator.destroy(server);
    server.initInPlace(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const ws = try allocator.create(WsState);
    defer allocator.destroy(ws);
    ws.* = .{ .phase = .open, .subprotocol = .onyx_irc_media };
    defer ws.deinit(allocator);
    var conn = ConnState{};
    conn.session.registration.registered = true;
    conn.ws = ws;

    const opening_payload = "open";
    var opening_buf: [64]u8 = undefined;
    const opening = try websocket.encodeFrame(WsState.max_media_frame, .{
        .fin = false,
        .opcode = .binary,
        .mask_key = .{ 1, 2, 3, 4 },
    }, opening_payload, &opening_buf);

    // Fill past Deframer's wire buffer so feed() must drain `opening` into its
    // PendingEvent before driveWs calls next(). The final payload keeps the
    // aggregate exactly at the 4 MiB application-message ceiling.
    const final_payload = try allocator.alloc(u8, WsState.max_media_frame - opening_payload.len);
    defer allocator.free(final_payload);
    @memset(final_payload, 0xa5);
    const final_buf = try allocator.alloc(u8, final_payload.len + 14);
    defer allocator.free(final_buf);
    const final = try websocket.encodeFrame(WsState.max_media_frame, .{
        .opcode = .continuation,
        .mask_key = .{ 5, 6, 7, 8 },
    }, final_payload, final_buf);
    const coalesced = try allocator.alloc(u8, opening.len + final.len);
    defer allocator.free(coalesced);
    @memcpy(coalesced[0..opening.len], opening);
    @memcpy(coalesced[opening.len..], final);
    try std.testing.expect(coalesced.len > WsState.max_media_frame + 14);

    try server.driveWs(.none, &conn, coalesced);
    try std.testing.expect(!conn.closing);
    try std.testing.expect(!ws.binary_message_active and !ws.isFragmented());
    try std.testing.expectEqual(@as(usize, 0), ws.binary_message_len);
    try std.testing.expect(ws.media != null);
    try std.testing.expectEqualStrings(opening_payload, ws.media.?.binary_message_buf[0..opening_payload.len]);
    try std.testing.expectEqual(@as(u8, 0xa5), ws.media.?.binary_message_buf[WsState.max_media_frame - 1]);
}

test "coalesced feed preserves pending final-continuation identity" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = try allocator.create(Server);
    defer allocator.destroy(server);
    server.initInPlace(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const ws = try allocator.create(WsState);
    defer allocator.destroy(ws);
    ws.* = .{ .phase = .open, .subprotocol = .onyx_irc_media };
    defer ws.deinit(allocator);
    const media = try ws.ensureMedia(allocator);
    media.deframer.fragmented = true;
    media.deframer.msg_binary = true;
    ws.binary_message_active = true;
    const opening_payload = "opening-";
    @memcpy(media.binary_message_buf[0..opening_payload.len], opening_payload);
    ws.binary_message_len = opening_payload.len;
    var conn = ConnState{};
    conn.session.registration.registered = true;
    conn.ws = ws;

    const tail = "tail";
    var final_buf: [64]u8 = undefined;
    const final = try websocket.encodeFrame(WsState.max_media_frame, .{
        .opcode = .continuation,
        .mask_key = .{ 9, 10, 11, 12 },
    }, tail, &final_buf);

    // A following maximum-size single-frame message forces feed() to queue the
    // final continuation as PendingEvent. queuePending has already cleared the
    // Deframer's fragmented bit, so mutable post-feed state cannot identify it.
    const next_payload = try allocator.alloc(u8, WsState.max_media_frame);
    defer allocator.free(next_payload);
    @memset(next_payload, 0x5a);
    const next_buf = try allocator.alloc(u8, next_payload.len + 14);
    defer allocator.free(next_buf);
    const next = try websocket.encodeFrame(WsState.max_media_frame, .{
        .opcode = .binary,
        .mask_key = .{ 13, 14, 15, 16 },
    }, next_payload, next_buf);
    const coalesced = try allocator.alloc(u8, final.len + next.len);
    defer allocator.free(coalesced);
    @memcpy(coalesced[0..final.len], final);
    @memcpy(coalesced[final.len..], next);
    try std.testing.expect(coalesced.len > media.deframer.buf.len);

    try server.driveWs(.none, &conn, coalesced);
    try std.testing.expect(!conn.closing);
    try std.testing.expect(!ws.binary_message_active and !ws.isFragmented());
    try std.testing.expectEqual(@as(usize, 0), ws.binary_message_len);
    try std.testing.expectEqualStrings(opening_payload ++ tail, media.binary_message_buf[0 .. opening_payload.len + tail.len]);
}

test "text.ircv3.net rejects CRLF batched text before routing a line" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const ws = try std.testing.allocator.create(WsState);
    defer std.testing.allocator.destroy(ws);
    ws.* = .{ .phase = .open, .subprotocol = .ircv3_text };
    var conn = ConnState{};
    conn.ws = ws;
    var first_buf: [64]u8 = undefined;
    const first = try websocket.encodeFrame(
        WsState.max_frame,
        .{ .fin = false, .opcode = .text, .mask_key = .{ 1, 2, 3, 4 } },
        "PING :one",
        &first_buf,
    );
    try server.driveWs(.none, &conn, first);
    try std.testing.expect(!conn.closing);
    try std.testing.expectEqualStrings("PING :one", conn.line_buf[0..conn.line_len]);

    var final_buf: [64]u8 = undefined;
    const final = try websocket.encodeFrame(
        WsState.max_frame,
        .{ .opcode = .continuation, .mask_key = .{ 5, 6, 7, 8 } },
        "\r\nPRIVMSG #root :smuggled",
        &final_buf,
    );
    try server.driveWs(.none, &conn, final);

    try std.testing.expect(conn.closing);
    // The earlier fragment remains only as unparsed RecvQ state; neither it nor
    // the smuggled second command reached processLiveLine.
    try std.testing.expectEqualStrings("PING :one", conn.line_buf[0..conn.line_len]);
    const close = try websocket.decodeFrame(125, .server_to_client, conn.send_buf[0..conn.send_len], &.{});
    try std.testing.expectEqual(websocket.Opcode.close, close.frame.opcode);
    try std.testing.expectEqualSlices(u8, &.{ 0x03, 0xea }, close.frame.payload);
}

test "binary application compatibility is explicit by selected subprotocol" {
    const strict = WsState{ .phase = .open, .subprotocol = .ircv3_text };
    const media = WsState{ .phase = .open, .subprotocol = .onyx_irc_media };
    const legacy = WsState{ .phase = .open, .subprotocol = null };
    try std.testing.expect(!wsAdmitsBinaryApplication(&strict));
    try std.testing.expect(wsAdmitsBinaryApplication(&media));
    try std.testing.expect(wsAdmitsBinaryApplication(&legacy));
}

test "threaded server: ws listener rejects a non-upgrade HTTP request" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        const alloc = std.testing.allocator;
        var server = Server.init(alloc, .{
            .host = "127.0.0.1",
            .port = 0,
            .ws_enabled = true,
            .ws_port = 0,
            .ws_allow_plain = true,
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        const ws_port = try server.wsBoundPort();
        const plain_port = try server.boundPort();

        var run = std.atomic.Value(bool).init(true);
        var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
        defer {
            run.store(false, .release);
            if (connectLoopback(plain_port)) |wfd| closeFd(wfd) else |_| {}
            thr.join();
        }

        // A plain GET without the WebSocket headers gets a clean 426 + close, and
        // the server keeps running (a fresh client can still register: the
        // per-connection error firewall held).
        const fd = connectLoopback(ws_port) catch return error.SkipZigTest;
        defer closeFd(fd);
        try writeAllFd(fd, "GET / HTTP/1.1\r\nHost: irc.test\r\n\r\n");
        var rbuf: [1024]u8 = undefined;
        var got: std.ArrayList(u8) = .empty;
        defer got.deinit(alloc);
        var guard: usize = 0;
        while (std.mem.indexOf(u8, got.items, "\r\n\r\n") == null) : (guard += 1) {
            if (guard > 64) return error.TestUnexpectedResult;
            const n = try readFd(fd, &rbuf);
            if (n == 0) break; // server may close right after the refusal
            try got.appendSlice(alloc, rbuf[0..n]);
        }
        try expectContains(got.items, "HTTP/1.1 426 Upgrade Required");
        try expectContains(got.items, "Upgrade: websocket");

        // The reactor survived: a second, well-formed upgrade still works.
        const fd2 = connectLoopback(ws_port) catch return error.SkipZigTest;
        defer closeFd(fd2);
        try writeAllFd(fd2, "GET /irc HTTP/1.1\r\n" ++
            "Host: irc.test\r\n" ++
            "Upgrade: websocket\r\n" ++
            "Connection: Upgrade\r\n" ++
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
            "Sec-WebSocket-Version: 13\r\n\r\n");
        var head2: std.ArrayList(u8) = .empty;
        defer head2.deinit(alloc);
        guard = 0;
        while (std.mem.indexOf(u8, head2.items, "\r\n\r\n") == null) : (guard += 1) {
            if (guard > 64) return error.TestUnexpectedResult;
            const n = try readFd(fd2, &rbuf);
            if (n == 0) return error.TestUnexpectedResult;
            try head2.appendSlice(alloc, rbuf[0..n]);
        }
        try expectContains(head2.items, "HTTP/1.1 101 Switching Protocols");
    } else return error.SkipZigTest;
}

test "threaded server: empty NOTICE never returns ERR_NEEDMOREPARAMS" {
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
    // A param-less NOTICE must be silently dropped; the trailing PING proves the
    // server kept processing and that no 461 was interleaved.
    try writeAllFd(fd_a, "NOTICE\r\nPING :tok\r\n");
    try recvUntil(&a, "PONG onyx.local :tok", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " 461 ") == null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " 411 ") == null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " 412 ") == null);

    a.reset();
    try writeAllFd(fd_a, "PRIVMSG\r\n");
    try recvUntil(&a, " 411 A :No recipient given (PRIVMSG)", 200);

    a.reset();
    try writeAllFd(fd_a, "PRIVMSG A\r\n");
    try recvUntil(&a, " 412 A :No text to send", 200);

    a.reset();
    try writeAllFd(fd_a, "NOTICE A\r\nPING :tok2\r\n");
    try recvUntil(&a, "PONG onyx.local :tok2", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " 411 ") == null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " 412 ") == null);
}

test "threaded server: control byte reflected into a reply closes only that client" {
    // Regression for the firewall hole where `error.ControlByte` — raised by the
    // outbound reply builders' requireNoControlBytes guard (CWE-93 CRLF/command
    // injection defense) when reflected client data would carry a control byte —
    // escaped the per-connection firewall to `runOnce`, surfacing as a bogus
    // "reactor loop error ControlByte". It must be handled per-connection.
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

    // Client A registers.
    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    var a = LiveClient{ .fd = fd_a };
    try writeAllFd(fd_a, "NICK ctlA\r\nUSER a 0 * :A\r\n");
    try recvUntil(&a, " 001 ctlA ", 200);

    // A sends an unknown command whose verb carries a control byte (0x01 SOH).
    // The inbound line parser tolerates it (only NUL/CR/LF are rejected), so it
    // reaches the ERR_UNKNOWNCOMMAND builder, which reflects the verb and trips
    // the outbound control-byte guard → DispatchError.ControlByte. The firewall
    // must close ONLY A, never fault the reactor.
    try writeAllFd(fd_a, "WA\x01T\r\n");

    // Post-fix the server closes A (per-client firewall → conn.closing → EOF).
    // Pre-fix the error escaped `handleRecv` before `closeConn` ran, leaving A
    // open indefinitely, so this timed out instead of seeing the reset.
    try std.testing.expectError(error.ConnectionReset, recvUntil(&a, "__never__", 200));

    // The reactor kept serving: a fresh client still registers and gets replies.
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var b = LiveClient{ .fd = fd_b };
    try writeAllFd(fd_b, "NICK ctlB\r\nUSER b 0 * :B\r\n");
    try recvUntil(&b, " 001 ctlB ", 200);
    b.reset();
    try writeAllFd(fd_b, "PING :tok\r\n");
    try recvUntil(&b, "PONG onyx.local :tok", 200);
}

test "threaded server: utf8only advertised and invalid PRIVMSG rejected" {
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
    try writeAllFd(fd_a, "CAP REQ :standard-replies\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    // ISUPPORT advertises the UTF8ONLY token.
    try recvUntil(&a, "UTF8ONLY", 200);
    a.reset();
    // Overlong-encoded slash (C0 AF) is invalid UTF-8 → FAIL ... INVALID_UTF8.
    try writeAllFd(fd_a, "PRIVMSG A :bad\xC0\xAF\r\n");
    try recvUntil(&a, "FAIL PRIVMSG INVALID_UTF8", 200);
}

test "OroWasm message_pre_deliver hook can stop delivery" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var cfg = Config{ .host = "127.0.0.1", .port = 0 };
    var guard_digest: [std.crypto.hash.Blake3.digest_length]u8 = undefined;
    std.crypto.hash.Blake3.hash(wasm_bridge.testing.stop_hook_wasm, &guard_digest, .{});
    const registry_pins = [_]wasm_bridge.RegistryPin{.{ .name = "guard", .blake3 = guard_digest, .tier = .verified }};
    cfg.wasm_registry = &registry_pins;
    var server = Server.init(std.testing.allocator, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    try server.wasm.loadBytes("guard", wasm_bridge.testing.stop_hook_wasm);
    try std.testing.expect(server.wasm.hasHook("message_pre_deliver"));

    const id = try addTestLocalClient(&server, "alice", null);
    const conn = server.connFor(id).?;
    try std.testing.expect(!try server.messageContentGates(id, conn, "PRIVMSG", "#room", "hello", false));
}

// --- Exploit corpus: CRLF/command injection into the FAIL/NOTICE reply sinks
// (CWE-93). `failReply`/`noticeTo` reflect caller-supplied fields onto the wire
// and historically bypassed the ReplyCtx control-byte guard, so a smuggled
// CR/LF forged a second IRC line the peer/relay would parse. These drive the
// real reply builders through a live ConnState (reply_capture) with hostile
// input and assert the daemon FAILS CLOSED — it emits no injected wire line.

// A captured reply must not carry a CR/LF that begins a SECOND wire line. The
// only newline allowed is a single trailing "\r\n" terminator at the very end;
// an empty capture (the reply was dropped fail-closed) trivially passes.
test "exploit: failReply rejects CRLF-smuggled command (notice branch, fail-closed)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try addTestLocalClient(server, "victim", null);
    const conn = server.connFor(id).?;

    // No standard-replies cap => failReply takes the NOTICE branch.
    var cap_buf: [default_reply_bytes]u8 = undefined;
    var capture = ReplyCapture{ .buf = &cap_buf };
    conn.reply_capture = &capture;
    defer conn.reply_capture = null;

    // A hostile "command" verb carrying a full CRLF + a forged OPER line.
    try server.failReply(conn, "BOGUS\r\nOPER attacker hunter2", "CODE", "nope");
    try assertNoInjectedWireLine(capture.captured());
    // Fail-closed drop: nothing at all reaches the wire.
    try std.testing.expectEqual(@as(usize, 0), capture.captured().len);
}

test "exploit: failReply rejects CRLF-smuggled fields (standard-replies branch)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try addTestLocalClient(server, "victim", null);
    const conn = server.connFor(id).?;
    conn.session.addCap(.standard_replies); // FAIL ... :reason\r\n branch (appendToConn)

    // Each reflected position (command / code / reason) with each newline
    // variant: full CRLF, lone LF, lone CR. All must be dropped fail-closed.
    const cases = [_][3][]const u8{
        .{ "X\r\nPRIVMSG #c :owned", "CODE", "reason" },
        .{ "X", "CO\nDE", "reason" },
        .{ "X", "CODE", "rea\rson" },
        .{ "X", "CODE", "done\r\n:evil!e@e PRIVMSG #c :forged" },
    };
    for (cases) |c| {
        var cap_buf: [default_reply_bytes]u8 = undefined;
        var capture = ReplyCapture{ .buf = &cap_buf };
        conn.reply_capture = &capture;
        try server.failReply(conn, c[0], c[1], c[2]);
        conn.reply_capture = null;
        try assertNoInjectedWireLine(capture.captured());
        try std.testing.expectEqual(@as(usize, 0), capture.captured().len);
    }
}

test "exploit: noticeTo rejects CRLF-smuggled text (fail-closed)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try addTestLocalClient(server, "victim", null);
    const conn = server.connFor(id).?;

    var cap_buf: [default_reply_bytes]u8 = undefined;
    var capture = ReplyCapture{ .buf = &cap_buf };
    conn.reply_capture = &capture;
    defer conn.reply_capture = null;

    // e.g. a reflected WEBHOOK URL / echoed param carrying a forged line.
    try server.noticeTo(conn, "WEBHOOK: created\r\n:onyx 001 victim :forged welcome");
    try assertNoInjectedWireLine(capture.captured());
    try std.testing.expectEqual(@as(usize, 0), capture.captured().len);
}

test "exploit: control-byte-free FAIL reply is still emitted byte-for-byte" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try addTestLocalClient(server, "victim", null);
    const conn = server.connFor(id).?;
    conn.session.addCap(.standard_replies);

    var cap_buf: [default_reply_bytes]u8 = undefined;
    var capture = ReplyCapture{ .buf = &cap_buf };
    conn.reply_capture = &capture;
    defer conn.reply_capture = null;

    // The legitimate path is untouched: a clean reply is emitted verbatim.
    try server.failReply(conn, "RENAME", "INVALID_PARAMS", "Invalid RENAME parameters");
    try std.testing.expectEqualStrings(
        "FAIL RENAME INVALID_PARAMS :Invalid RENAME parameters\r\n",
        capture.captured(),
    );
    try assertNoInjectedWireLine(capture.captured());
}

// --- Exploit corpus: CRLF/command injection into the INLINE NOTICE builders
// (CWE-93, systematic completion). ~55 handlers bufPrint a reflected
// user/oper-influenced field (a SHUN/WARD/RESV/JUPE reason or pattern, a
// CHANBADWORDS pattern, a Recognize mask, an account/nick/channel/vhost value,
// …) directly into a `... NOTICE ...\r\n` line, bypassing both `noticeTo` and
// the `ReplyCtx` guard. All are now routed through the single `emitReplyLine`
// choke point, which drops any line whose body carries a control byte. These
// drive that choke point with hostile field shapes AND one real oper handler
// end-to-end (SHUN, whose stored reason is NOT control-byte-validated), and
// assert the daemon FAILS CLOSED — no forged wire line is emitted.

test "exploit: emitReplyLine drops CRLF-smuggled reflected fields (all sinks, fail-closed)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try addTestLocalClient(server, "victim", null);
    const conn = server.connFor(id).?;

    // One hostile line per representative inline sink, each carrying a smuggled
    // newline in its reflected field: full CRLF + forged line, lone LF, lone CR,
    // an embedded CRLF mid-list-entry, and a NUL. Every one must be dropped.
    const hostile = [_][]const u8{
        // SHUN reason (oper/mesh-set, unvalidated storage).
        ":onyx NOTICE victim :SHUN *!*@evil by admin :spam\r\n:onyx 001 victim :forged\r\n",
        // WARD reason.
        ":onyx NOTICE victim :WARD glob *!*@bad kill/net by op :abuse\r\n:evil!e@e PRIVMSG #c :owned\r\n",
        // CHANBADWORDS pattern.
        ":onyx NOTICE victim :CHANBADWORDS #room :ba\nd\r\n",
        // RESV pattern (lone CR).
        ":onyx NOTICE victim :RESV #ev\ril :taken\r\n",
        // channel ONJOIN PROP value (client-reachable shape).
        ":onyx NOTICE victim :[#room] hi\r\n:onyx KILL victim :forged\r\n",
        // NUL in a reflected account name.
        ":onyx NOTICE victim :You are now identified as ev\x00il\r\n",
        // A line missing the canonical trailing CRLF is not a valid wire line.
        ":onyx NOTICE victim :no terminator",
    };
    for (hostile) |line| {
        var cap_buf: [default_reply_bytes]u8 = undefined;
        var capture = ReplyCapture{ .buf = &cap_buf };
        conn.reply_capture = &capture;
        try emitReplyLine(conn, line);
        conn.reply_capture = null;
        // Fail-closed: nothing at all reaches the wire.
        try std.testing.expectEqual(@as(usize, 0), capture.captured().len);
        try assertNoInjectedWireLine(capture.captured());
    }
}

test "exploit: emitReplyLine emits control-byte-free reply lines byte-for-byte" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try addTestLocalClient(server, "victim", null);
    const conn = server.connFor(id).?;

    // Legitimate single-line replies are unchanged (byte-identical passthrough).
    const clean = [_][]const u8{
        ":onyx NOTICE victim :SHUN *!*@evil by admin :spammer\r\n",
        ":onyx NOTICE victim :WARD glob *!*@bad kill/net by op :abuse\r\n",
        ":onyx NOTICE victim :[#room] welcome to the room\r\n",
    };
    for (clean) |line| {
        var cap_buf: [default_reply_bytes]u8 = undefined;
        var capture = ReplyCapture{ .buf = &cap_buf };
        conn.reply_capture = &capture;
        try emitReplyLine(conn, line);
        conn.reply_capture = null;
        try std.testing.expectEqualStrings(line, capture.captured());
    }
}

test "exploit: SHUN list drops a CRLF-smuggled stored reason (oper handler, end-to-end)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try addTestLocalClient(server, "operator", null);
    const conn = server.connFor(id).?;
    try reconcileTestOper(&conn.session, oper_mod.OperPrivileges.initMany(&.{.client_moderate}), "ircop", "oper");

    // A shun reason is stored WITHOUT control-byte validation (shun.add checks
    // only length), so a CRLF in the reason reaches the list-emit path. Seed a
    // hostile entry plus a clean one so we can prove the clean row still lists.
    try server.shuns.add(.{
        .mask = "*!*@evil",
        .reason = "spam\r\n:onyx 001 operator :forged welcome",
        .set_by = "admin",
        .created_ms = 0,
    });
    try server.shuns.add(.{
        .mask = "*!*@clean",
        .reason = "ordinary abuse",
        .set_by = "admin",
        .created_ms = 0,
    });

    var cap_buf: [default_reply_bytes]u8 = undefined;
    var capture = ReplyCapture{ .buf = &cap_buf };
    conn.reply_capture = &capture;
    defer conn.reply_capture = null;

    var parsed = try irc_line.parseLine("SHUN");
    try server.handleShun(conn, &parsed, true);

    const out = capture.captured();
    // Fail-closed: the hostile entry line is dropped whole, so the forged line
    // its reason smuggled never reaches the wire. (The list legitimately spans
    // multiple CRLF-terminated lines, so we assert on content, not a single-line
    // shape.)
    try std.testing.expect(std.mem.indexOf(u8, out, "*!*@evil") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "001 operator") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "forged welcome") == null);
    // The handler still ran: the clean entry + end-of-list are delivered.
    try expectContains(out, "*!*@clean");
    try expectContains(out, "SHUN: end of list");
}

// The change id at the end of the newest complete ` change=<id>` line.
test "threaded server: WARD PREVIEW samples live subjects only for oper_spy, audits it, and stores nothing" {
    var server = Server.init(std.testing.allocator, multiOperTestConfig(0)) catch |err| switch (err) {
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
    const clients = try std.testing.allocator.alloc(LiveClient, 3);
    defer std.testing.allocator.free(clients);
    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    const fd_v = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_v);
    clients[0] = .{ .fd = fd_a };
    clients[1] = .{ .fd = fd_b };
    clients[2] = .{ .fd = fd_v };
    const a = &clients[0];
    const b = &clients[1];
    const v = &clients[2];

    try saslPlainPrelude(fd_a, "admin", "onyx");
    try writeAllFd(fd_a, "NICK A\r\nUSER a 0 * :A\r\n");
    try recvUntil(a, " 381 A ", 300);
    try saslPlainPrelude(fd_b, "oper", "onyx");
    try writeAllFd(fd_b, "NICK B\r\nUSER b 0 * :B\r\n");
    try recvUntil(b, " 381 B ", 300);
    try writeAllFd(fd_v, "NICK V\r\nUSER v 0 * :previewme\r\n");
    try recvUntil(v, " 001 V ", 300);

    // client_moderate without oper_spy: synthetic-only, no live row or count.
    b.reset();
    try writeAllFd(fd_b, "WARD PREVIEW realname previewme node expel 600\r\n");
    try recvUntil(b, "nothing was stored", 300);
    try expectContains(b.written(), "live sampling requires the 'oper_spy' operator privilege");
    try expectContains(b.written(), "matched 0/0 subject(s)");
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "live V") == null);

    // oper_spy: every registered local client is sampled with real facets.
    a.reset();
    try writeAllFd(fd_a, "WARD PREVIEW realname previewme node quarantine 600 -- realname=previewme realname=someone\r\n");
    try recvUntil(a, "nothing was stored", 300);
    try expectContains(a.written(), "WARD PREVIEW realname previewme node/quarantine expires_ms=");
    try expectContains(a.written(), "WARD PREVIEW: synthetic realname=previewme match=yes effect=quarantine");
    try expectContains(a.written(), "WARD PREVIEW: synthetic realname=someone match=no effect=none");
    try expectContains(a.written(), "WARD PREVIEW: live V match=yes effect=quarantine");
    try expectContains(a.written(), "WARD PREVIEW: live A match=no effect=none");
    try expectContains(a.written(), "WARD PREVIEW: live B match=no effect=none");
    try expectContains(a.written(), "matched 2/5 subject(s); close=0 quarantine=2");

    // Nothing was stored or enforced: no ward, the subject is untouched.
    a.reset();
    try writeAllFd(fd_a, "WARD TEST realname previewme\r\n");
    try recvUntil(a, "WARD TEST: no match", 300);
    try writeAllFd(fd_v, "PING :alive\r\n");
    try recvUntil(v, "PONG", 300);
    try std.testing.expect(std.mem.indexOf(u8, v.written(), "Banned") == null);

    // Only the live read is audited, as the record of who looked.
    a.reset();
    try writeAllFd(fd_a, "AUDIT\r\n");
    try recvUntil(a, "End of audit", 300);
    try expectContains(a.written(), " A other previewme ");
    try expectContains(a.written(), ":WARD PREVIEW realname live");
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " B other ") == null);
}

// --- Exploit corpus (Part B / P2, §1A, CWE-20,190,770): the client wire parser
// + dispatch seam driven through the real `processLine`. Locks in the confirmed
// parser defenses as regressions AND exercises downstream dispatch on hostile
// input. Invariant: a returned value OR a typed error, NEVER a panic; a parse
// rejection writes ZERO bytes (no partial/forged reply).

test "exploit: processLine rejects hostile lines with zero writes (fail-closed)" {
    const reject = [_]struct { in: []const u8, want: anyerror }{
        .{ .in = "PING :abc\nWHOIS kain", .want = error.EmbeddedLineBreak },
        .{ .in = "PRIVMSG #c :a\x00b", .want = error.EmbeddedNul },
        .{ .in = "PRIVMSG #c :a\r\nOPER x y", .want = error.EmbeddedLineBreak },
        .{ .in = "CMD p0 p1 p2 p3 p4 p5 p6 p7 p8 p9 p10 p11 p12 p13 p14 p15", .want = error.TooManyParams },
        .{ .in = "@t; PING x", .want = error.MalformedTags },
        .{ .in = "", .want = error.EmptyLine },
    };
    for (reject) |c| {
        var conn = ConnState.init(-1);
        var storage: [8192]u8 = undefined;
        var sink = TestSink{ .storage = &storage };
        try std.testing.expectError(c.want, processLine(&conn, c.in, &sink));
        // Fail-closed: a rejected line emits nothing at all.
        try std.testing.expectEqual(@as(usize, 0), sink.written().len);
    }
}

test "exploit: processLine survives adversarial-but-wellformed lines without panic" {
    // Well-formed lines that stress the parser/dispatch bounds: a tag load at the
    // cap, an unknown command, missing-param commands, IRCX PROP/METADATA/ACCESS
    // parameter abuse, deep escapes. On a bare (unregistered) conn most reply with
    // a numeric reject; the point is that NONE panic, OOB, or hang. (Under
    // ReleaseSafe a real trap would fail this test.)
    var tag_line: [4096]u8 = undefined;
    {
        var w: usize = 0;
        tag_line[w] = '@';
        w += 1;
        for (0..64) |i| { // exactly MAXTAGS — the cap, not over it
            if (i != 0) {
                tag_line[w] = ';';
                w += 1;
            }
            const seg = std.fmt.bufPrint(tag_line[w..], "k{d}=v", .{i}) catch unreachable;
            w += seg.len;
        }
        const tail = " PING tok";
        @memcpy(tag_line[w..][0..tail.len], tail);
        w += tail.len;
        var conn = ConnState.init(-1);
        var storage: [8192]u8 = undefined;
        var sink = TestSink{ .storage = &storage };
        processLine(&conn, tag_line[0..w], &sink) catch {};
    }
    const survive = [_][]const u8{
        "FOOBAR alpha beta", // unknown command
        "NICK", // missing param
        "USER", // missing params
        "PROP", // IRCX PROP, no args
        "PROP #chan", // PROP with target only
        "PROP #chan OWNERKEY", // PROP get with no value
        "METADATA", // no args
        "METADATA * SET key", // metadata abuse: no value
        "ACCESS", // IRCX ACCESS, no args
        "ACCESS #chan ADD", // ACCESS with missing mask
        "WHO", // no mask
        "WHOIS", // no target
        "JOIN", // no channel
        "MODE #chan +ooooooooooo a b c d e f g h i j k", // param-heavy MODE
        "PRIVMSG #c :\\s\\:\\r\\n\\\\ escaped-looking-but-literal",
        ":spoofed!user@host PRIVMSG #c :prefix-spoof attempt",
    };
    for (survive) |line| {
        var conn = ConnState.init(-1);
        var storage: [8192]u8 = undefined;
        var sink = TestSink{ .storage = &storage };
        // A returned value or a typed error, never a panic/OOB (fail-closed).
        processLine(&conn, line, &sink) catch {};
    }
}

// --- Exploit corpus (Part B / P3, §1C, CWE-287,306): server-level auth bypass.
// OPER is disabled (operator status is SASL-only, granted from an account's
// [oper] binding), so the OPER command must NEVER elevate — no password, no
// class, nothing a client sends can grant it. Asserts fail-closed non-elevation.

test "exploit: OPER command grants no operator status (SASL-only elevation, fail-closed)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try addTestLocalClient(server, "attacker", null);
    const conn = server.connFor(id).?;
    try std.testing.expect(!conn.session.isOper());

    // Every hostile OPER form: guessed creds, empty creds, extra params. None
    // may flip is_oper — the handler refuses with ERR_NOOPERHOST.
    const attempts = [_][]const u8{
        "OPER admin hunter2",
        "OPER root toor",
        "OPER",
        "OPER a b c d e",
    };
    for (attempts) |line| {
        conn.send_len = 0;
        var parsed = try irc_line.parseLine(line);
        try server.handleOper(conn, &parsed);
        try std.testing.expect(!conn.session.isOper());
        try expectContains(conn.send_buf[0..conn.send_len], "OPER is disabled");
    }
    try std.testing.expect(!conn.session.isOper());
}

// --- Exploit / regression corpus: channel PRIVMSG under MESSAGE_V2 authoring.
// mIRC formatting is legal body content. Durable admit (RVG2/Lotus/RVL2/RVO2)
// is mandatory even when the mesh peer is unconnected — outbox retains until
// ACK. ADS1 attachment pressure is different: after the durable authorities
// have accepted, attachment reservation may soft-fail to ordinary SendQ without
// changing the accepted event. A failure in the durable admit itself is always
// fail-closed before any local delivery.

test "exploit: channel PRIVMSG with mIRC colour admits under active MESSAGE_V2 authoring" {
    // Root cause of "bot colors never show" / #root FAIL: message_relay rejected
    // \x03 as a control, so admitAuthoredRelayV2 threw InvalidSemantic and the
    // channel path FAILed PRIVMSG TEMPORARILY_UNAVAILABLE. Formatting codes are
    // body content; durable admit must succeed with the peer merely configured
    // (not live). CWE-755 / fail-closed-but-still-chat.
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xa1)), "privmsg-color-admit");
    defer identity.deinit();
    var peer_identity = try node_identity.fromSeed(@as([32]u8, @splat(0xa2)), "privmsg-color-admit");
    defer peer_identity.deinit();
    const local_root = std.fmt.bytesToHex(identity.sign_kp.public_key, .lower);
    const peer_root = std.fmt.bytesToHex(peer_identity.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&peer_root};
    const roster = [_][]const u8{ &local_root, &peer_root };

    const server = try allocator.create(Server);

    defer allocator.destroy(server);

    server.initInPlace(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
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
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(server.authoredRelayV2Configured());
    try std.testing.expect(!server.hasEstablishedPeer());

    const sender_id = try addTestLocalClient(server, "ColorSender", "color-sender");
    const member_id = try addTestLocalClient(server, "ColorMember", "color-member");
    const sender = server.connFor(sender_id) orelse return error.TestUnexpectedResult;
    const member = server.connFor(member_id) orelse return error.TestUnexpectedResult;
    sender.overflow_allocator = allocator;
    member.overflow_allocator = allocator;
    sender.session.registration.registered = true;
    member.session.registration.registered = true;
    member.session.addCap(.message_tags);
    _ = try server.world.join("#color-ok", worldIdFromClient(sender_id));
    _ = try server.world.join("#color-ok", worldIdFromClient(member_id));

    sender.send_len = 0;
    member.send_len = 0;
    // \x0304 = red, \x03 = reset — the exact control sequence the announce bot uses.
    var line = try irc_line.parseLine("PRIVMSG #color-ok :\x0304red\x03 bold-\x02chip\x0f");
    try server.handleMessage(sender_id, sender, &line, "PRIVMSG");

    try std.testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "TEMPORARILY_UNAVAILABLE") == null);
    try std.testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "FAIL PRIVMSG") == null);
    const member_out = member.send_buf[0..member.send_len];
    try expectContains(member_out, "PRIVMSG #color-ok :");
    try expectContains(member_out, "\x0304red\x03");
    try expectContains(member_out, "\x02chip\x0f");
    // Durable path must succeed even with no live peer: RVL2 row + RVO2 retain
    // for the configured neighbor. ADS1 soft-fail alone is not enough — colored
    // announce-bot lines must enter mesh authority, not only SendQ.
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_event_log.len());
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_outbox.len());
    const accepted = server.relay_v2_event_log.viewAt(0);
    try std.testing.expectEqual(@as(usize, 2), accepted.required_nodes.len);
    try std.testing.expectEqual(@as(usize, 1), accepted.confirmed_nodes.len);
    try std.testing.expectEqual(server.config.node_id, accepted.confirmed_nodes[0]);
    try std.testing.expectEqual(accepted.relay_id, server.relay_v2_outbox.items()[0].relay_id);
    var decoded = try message_relay_v2.decode(allocator, accepted.wire);
    defer decoded.deinit(allocator);
    try std.testing.expectEqualStrings("#color-ok", decoded.msg.target);
    try expectContains(decoded.msg.text, "\x0304red\x03");
}

test "exploit: channel PRIVMSG #root durably admits with mesh peer configured but unconnected" {
    // Prefer durable admit success: a configured trust root with no established
    // S2S link must still accept #root chat into RVG2/Lotus/RVL2/RVO2 so the
    // line is retained for the peer and local members still receive it. FAIL
    // TEMPORARILY_UNAVAILABLE is the #root brick class this pins against.
    // CWE-755: exceptional mesh conditions must not brick local chat.
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xb1)), "root-durable-admit");
    defer identity.deinit();
    var peer_identity = try node_identity.fromSeed(@as([32]u8, @splat(0xb2)), "root-durable-admit");
    defer peer_identity.deinit();
    const local_root = std.fmt.bytesToHex(identity.sign_kp.public_key, .lower);
    const peer_root = std.fmt.bytesToHex(peer_identity.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&peer_root};
    const roster = [_][]const u8{ &local_root, &peer_root };

    const server = try allocator.create(Server);

    defer allocator.destroy(server);

    server.initInPlace(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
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
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(server.authoredRelayV2Configured());
    try std.testing.expectEqual(@as(usize, 2), server.relay_v2_required_nodes.len);
    try std.testing.expect(!server.hasEstablishedPeer());

    const sender_id = try addTestLocalClient(server, "RootSender", "root-sender");
    const member_id = try addTestLocalClient(server, "RootMember", "root-member");
    const sender = server.connFor(sender_id) orelse return error.TestUnexpectedResult;
    const member = server.connFor(member_id) orelse return error.TestUnexpectedResult;
    sender.overflow_allocator = allocator;
    member.overflow_allocator = allocator;
    sender.session.registration.registered = true;
    member.session.registration.registered = true;
    member.session.addCap(.message_tags);
    _ = try server.world.join("#root", worldIdFromClient(sender_id));
    _ = try server.world.join("#root", worldIdFromClient(member_id));

    sender.send_len = 0;
    member.send_len = 0;
    var line = try irc_line.parseLine("PRIVMSG #root :durable local chat");
    try server.handleMessage(sender_id, sender, &line, "PRIVMSG");

    try std.testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "TEMPORARILY_UNAVAILABLE") == null);
    try std.testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "FAIL PRIVMSG") == null);
    try expectContains(member.send_buf[0..member.send_len], "PRIVMSG #root :durable local chat");

    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_event_log.len());
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_outbox.len());
    const accepted = server.relay_v2_event_log.viewAt(0);
    try std.testing.expectEqual(@as(usize, 2), accepted.required_nodes.len);
    try std.testing.expectEqual(@as(usize, 1), accepted.confirmed_nodes.len);
    try std.testing.expectEqual(server.config.node_id, accepted.confirmed_nodes[0]);
    try std.testing.expectEqual(accepted.relay_id, server.relay_v2_outbox.items()[0].relay_id);
    try std.testing.expectEqualSlices(u8, accepted.wire, server.relay_v2_outbox.items()[0].wire);
    var decoded = try message_relay_v2.decode(allocator, accepted.wire);
    defer decoded.deinit(allocator);
    try std.testing.expectEqualStrings("#root", decoded.msg.target);
    try std.testing.expectEqualStrings("durable local chat", decoded.msg.text);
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
    try std.testing.expectEqualStrings("durable local chat", recorded[0].text);
}

test "exploit: channel PRIVMSG ADS1 soft-fail after durable admit still delivers and recovers" {
    // Spool capacity soft-fails only ADS1 reservation after RVG2/Lotus/RVL2/RVO2
    // accept. It must not turn that accepted event into FAIL or silence the room.
    // Local members still receive the line; once capacity returns, durable
    // attachment batches resume. CWE-755 / #root brick.
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xa3)), "privmsg-admit-cap");
    defer identity.deinit();
    var peer_identity = try node_identity.fromSeed(@as([32]u8, @splat(0xa4)), "privmsg-admit-cap");
    defer peer_identity.deinit();
    const local_root = std.fmt.bytesToHex(identity.sign_kp.public_key, .lower);
    const peer_root = std.fmt.bytesToHex(peer_identity.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&peer_root};
    const roster = [_][]const u8{ &local_root, &peer_root };

    const server = try allocator.create(Server);

    defer allocator.destroy(server);

    server.initInPlace(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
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
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(server.authoredRelayV2Configured());

    // Third arg is account name → reusable session (ADS1 reserve on admit).
    const sender_id = try addTestLocalClient(server, "AdmitSender", "admit-sender");
    const member_id = try addTestLocalClient(server, "AdmitMember", "admit-member");
    const sender = server.connFor(sender_id) orelse return error.TestUnexpectedResult;
    const member = server.connFor(member_id) orelse return error.TestUnexpectedResult;
    sender.overflow_allocator = allocator;
    member.overflow_allocator = allocator;
    sender.session.registration.registered = true;
    member.session.registration.registered = true;
    member.session.addCap(.message_tags);
    member.send_armed = true;
    try std.testing.expect(server.attachmentHasReusableSession(member_id));
    _ = try server.world.join("#admit-cap", worldIdFromClient(sender_id));
    _ = try server.world.join("#admit-cap", worldIdFromClient(member_id));

    var limited_spool = try attachment_delivery_spool.Spool.init(allocator, .{
        .max_attachments = 1,
        .max_records = 1,
        .max_total_bytes = 512,
        .max_record_bytes = 256,
    });
    std.mem.swap(attachment_delivery_spool.Spool, &server.attachment_delivery_spool, &limited_spool);
    defer {
        std.mem.swap(attachment_delivery_spool.Spool, &server.attachment_delivery_spool, &limited_spool);
        limited_spool.deinit();
    }
    _ = try server.attachment_delivery_spool.reserveBatch(&.{.{
        .client = monitorIdFromClient(member_id),
        .event_id = @splat(0x42),
        .bytes = ":seed!u@h PRIVMSG AdmitMember :occupy\r\n",
    }});

    sender.send_len = 0;
    member.send_len = 0;
    var line = try irc_line.parseLine("PRIVMSG #admit-cap :still-delivers-under-spool-pressure");
    try server.handleMessage(sender_id, sender, &line, "PRIVMSG");
    // ADS1 soft-fail: no FAIL, member still sees the line (SendQ, not ADS1).
    try std.testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "TEMPORARILY_UNAVAILABLE") == null);
    try std.testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "FAIL PRIVMSG") == null);
    try expectContains(member.send_buf[0..member.send_len], "still-delivers-under-spool-pressure");
    // Durable authorities still published without the attachment batch.
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_event_log.len());

    // Restore capacity (swap the limited spool out; defer restores original).
    {
        var roomy = try attachment_delivery_spool.Spool.init(allocator, .{});
        defer roomy.deinit();
        std.mem.swap(attachment_delivery_spool.Spool, &server.attachment_delivery_spool, &roomy);

        sender.send_len = 0;
        member.send_len = 0;
        var line2 = try irc_line.parseLine("PRIVMSG #admit-cap :recovered-after-capacity");
        try server.handleMessage(sender_id, sender, &line2, "PRIVMSG");
        try std.testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "TEMPORARILY_UNAVAILABLE") == null);
        try expectContains(member.send_buf[0..member.send_len], "recovered-after-capacity");

        // Put limited back so outer defer's swap/deinit stays valid.
        std.mem.swap(attachment_delivery_spool.Spool, &server.attachment_delivery_spool, &roomy);
    }
}

test "exploit: channel PRIVMSG durable admit capacity fails closed with TEMPORARILY_UNAVAILABLE" {
    // Unlike ADS1 soft-fail, a full RVO2 outbox aborts durable admit. The
    // fail-closed contract: no local delivery, PRIVMSG gets TEMPORARILY_UNAVAILABLE.
    // NOTICE stays silent and also does not deliver.
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xc1)), "privmsg-admit-fail");
    defer identity.deinit();
    var peer_identity = try node_identity.fromSeed(@as([32]u8, @splat(0xc2)), "privmsg-admit-fail");
    defer peer_identity.deinit();
    const local_root = std.fmt.bytesToHex(identity.sign_kp.public_key, .lower);
    const peer_root = std.fmt.bytesToHex(peer_identity.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&peer_root};
    const roster = [_][]const u8{ &local_root, &peer_root };

    const server = try allocator.create(Server);

    defer allocator.destroy(server);

    server.initInPlace(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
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
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(server.authoredRelayV2Configured());

    const sender_id = try addTestLocalClient(server, "FailSender", "fail-sender");
    const member_id = try addTestLocalClient(server, "FailMember", "fail-member");
    const sender = server.connFor(sender_id) orelse return error.TestUnexpectedResult;
    const member = server.connFor(member_id) orelse return error.TestUnexpectedResult;
    sender.overflow_allocator = allocator;
    member.overflow_allocator = allocator;
    sender.session.registration.registered = true;
    member.session.registration.registered = true;
    sender.session.addCap(.standard_replies);
    member.session.addCap(.message_tags);
    _ = try server.world.join("#admit-fail", worldIdFromClient(sender_id));
    _ = try server.world.join("#admit-fail", worldIdFromClient(member_id));

    // Saturate RVO2 so the durable admit fails only after RVG2/RVL2/Lotus/ADS1
    // have staged. Capacity rejection must abort every staged authority.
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
        @as(message_relay_v2.RelayId, @splat(0x77)),
        "seed-wire",
        server.meshWallMs(),
        relay_v2_outbox.local_origin_exclusion,
    );

    sender.send_len = 0;
    member.send_len = 0;
    var line = try irc_line.parseLine("PRIVMSG #admit-fail :must-not-fallthrough");
    try server.handleMessage(sender_id, sender, &line, "PRIVMSG");
    try expectContains(sender.send_buf[0..sender.send_len], "TEMPORARILY_UNAVAILABLE");
    try expectContains(sender.send_buf[0..sender.send_len], "FAIL PRIVMSG");
    try std.testing.expect(std.mem.indexOf(u8, member.send_buf[0..member.send_len], "must-not-fallthrough") == null);

    // NOTICE: same admit gate, silent (no error reply) and no delivery.
    sender.send_len = 0;
    member.send_len = 0;
    var notice_line = try irc_line.parseLine("NOTICE #admit-fail :notice-must-not-deliver");
    try server.handleMessage(sender_id, sender, &notice_line, "NOTICE");
    try std.testing.expectEqual(@as(usize, 0), sender.send_len);
    try std.testing.expect(std.mem.indexOf(u8, member.send_buf[0..member.send_len], "notice-must-not-deliver") == null);
}

test "exploit: direct PRIVMSG NOTICE RVO2-full admission fails closed without authority drift" {
    // Direct path matches channel: true durable-admission failure emits
    // TEMPORARILY_UNAVAILABLE for PRIVMSG and stays silent for NOTICE. It never
    // falls through to local or cross-shard recipient/sender-session delivery;
    // the sole fabric record is the bounded operator busy-reject telemetry.
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xc3)), "dm-admit-fail");
    defer identity.deinit();
    var peer_identity = try node_identity.fromSeed(@as([32]u8, @splat(0xc4)), "dm-admit-fail");
    defer peer_identity.deinit();
    const local_root = std.fmt.bytesToHex(identity.sign_kp.public_key, .lower);
    const peer_root = std.fmt.bytesToHex(peer_identity.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&peer_root};
    const roster = [_][]const u8{ &local_root, &peer_root };

    const server = try allocator.create(Server);

    defer allocator.destroy(server);

    server.initInPlace(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
        .node_id = identity.shortId(),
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
    defer server.deinit();
    if (server.reactors.len < 2) return error.SkipZigTest;
    server.fabric = reactor_fabric.ReactorFabric.init(server.allocator, server.reactors.len) catch |err| switch (err) {
        error.ReactorWakeUnsupported => return error.SkipZigTest,
        else => return err,
    };
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(server.authoredRelayV2Configured());

    // Create one exact-token sender sibling and recipient sibling on shard 1.
    // A fallthrough bug would therefore enqueue real cross-reactor delivery.
    const sender_id = try addTestLocalClient(server, "DmFailSender", "dm-fail-sender");
    const target_id = try addTestLocalClient(server, "DmFailTarget", "dm-fail-target");
    const sender = server.connFor(sender_id) orelse return error.TestUnexpectedResult;
    const target = server.connFor(target_id) orelse return error.TestUnexpectedResult;
    server_mod.current_reactor = &server.reactors[1];
    const sender_sibling_id = try addTestLocalClient(server, "DmFailSenderAttach", "dm-fail-sender");
    const target_sibling_id = try addTestLocalClient(server, "DmFailTargetAttach", "dm-fail-target");
    const sender_sibling = server.connFor(sender_sibling_id) orelse return error.TestUnexpectedResult;
    const target_sibling = server.connFor(target_sibling_id) orelse return error.TestUnexpectedResult;
    server.world.unregisterNick(worldIdFromClient(sender_sibling_id));
    server.world.unregisterNick(worldIdFromClient(target_sibling_id));
    try sender_sibling.session.setNick("DmFailSender");
    try target_sibling.session.setNick("DmFailTarget");
    const sender_token = (server.sessions.resumeHandleForClient(
        "dm-fail-sender",
        monitorIdFromClient(sender_id),
    ) orelse return error.TestUnexpectedResult).token;
    const target_token = (server.sessions.resumeHandleForClient(
        "dm-fail-target",
        monitorIdFromClient(target_id),
    ) orelse return error.TestUnexpectedResult).token;
    try std.testing.expect(server.sessions.joinTokenGroup(
        "dm-fail-sender",
        monitorIdFromClient(sender_sibling_id),
        sender_token,
    ));
    try std.testing.expect(server.sessions.joinTokenGroup(
        "dm-fail-target",
        monitorIdFromClient(target_sibling_id),
        target_token,
    ));
    server_mod.current_reactor = &server.reactors[0];

    inline for (.{ sender, target, sender_sibling, target_sibling }) |conn| {
        conn.overflow_allocator = allocator;
        conn.session.registration.registered = true;
        conn.session.addCap(.message_tags);
    }
    sender.session.addCap(.standard_replies);
    try std.testing.expect(server.attachmentHasReusableSession(target_id));
    try std.testing.expect(server.attachmentHasReusableSession(target_sibling_id));

    // RVO2 is the final fallible member of the admission cut. Fill it so
    // RVG2/RVL2/Lotus and the complete ADS1 batch stage first, then all abort.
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
        @as(message_relay_v2.RelayId, @splat(0x78)),
        "seed-wire-dm",
        server.meshWallMs(),
        relay_v2_outbox.local_origin_exclusion,
    );

    const AuthoritySnapshot = struct {
        allocator: std.mem.Allocator,
        rvg2: []u8,
        rvl2: []u8,
        rvo2: []u8,
        ads1: []u8,
        lotus_bytes: []u8,
        rvl2_len: usize,
        rvo2_len: usize,
        ads1_len: usize,

        fn capture(srv: *Server, alloc: std.mem.Allocator) !@This() {
            const rvg2 = try srv.relay_v2_replay_guard.encodeCheckpoint(alloc);
            errdefer alloc.free(rvg2);
            const rvl2 = try srv.relay_v2_event_log.encodeCheckpoint(alloc);
            errdefer alloc.free(rvl2);
            const rvo2 = try srv.relay_v2_outbox.encodeCheckpoint(alloc);
            errdefer alloc.free(rvo2);
            const ads1 = try srv.attachment_delivery_spool.encodeCheckpoint(alloc);
            errdefer alloc.free(ads1);
            const lotus_bytes = try srv.history.encodeCheckpoint(alloc);
            errdefer alloc.free(lotus_bytes);
            return .{
                .allocator = alloc,
                .rvg2 = rvg2,
                .rvl2 = rvl2,
                .rvo2 = rvo2,
                .ads1 = ads1,
                .lotus_bytes = lotus_bytes,
                .rvl2_len = srv.relay_v2_event_log.len(),
                .rvo2_len = srv.relay_v2_outbox.len(),
                .ads1_len = srv.attachment_delivery_spool.len(),
            };
        }

        fn deinit(self: *@This()) void {
            self.allocator.free(self.rvg2);
            self.allocator.free(self.rvl2);
            self.allocator.free(self.rvo2);
            self.allocator.free(self.ads1);
            self.allocator.free(self.lotus_bytes);
            self.* = undefined;
        }

        fn expectEqual(self: *const @This(), other: *const @This()) !void {
            try std.testing.expectEqualSlices(u8, self.rvg2, other.rvg2);
            try std.testing.expectEqualSlices(u8, self.rvl2, other.rvl2);
            try std.testing.expectEqualSlices(u8, self.rvo2, other.rvo2);
            try std.testing.expectEqualSlices(u8, self.ads1, other.ads1);
            try std.testing.expectEqualSlices(u8, self.lotus_bytes, other.lotus_bytes);
            try std.testing.expectEqual(self.rvl2_len, other.rvl2_len);
            try std.testing.expectEqual(self.rvo2_len, other.rvo2_len);
            try std.testing.expectEqual(self.ads1_len, other.ads1_len);
        }
    };
    var before = try AuthoritySnapshot.capture(server, allocator);
    defer before.deinit();

    sender.send_len = 0;
    target.send_len = 0;
    sender_sibling.send_len = 0;
    target_sibling.send_len = 0;
    var line = try irc_line.parseLine("PRIVMSG DmFailTarget :dm-must-not-fall-through");
    try server.handleMessage(sender_id, sender, &line, "PRIVMSG");
    try expectContains(sender.send_buf[0..sender.send_len], "FAIL PRIVMSG TEMPORARILY_UNAVAILABLE");
    try std.testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "dm-must-not-fall-through") == null);
    try std.testing.expectEqual(@as(usize, 0), target.send_len);
    try std.testing.expectEqual(@as(usize, 0), sender_sibling.send_len);
    try std.testing.expectEqual(@as(usize, 0), target_sibling.send_len);
    var pending: [4]reactor_fabric.DeliverMsg = undefined;
    const busy_pending = server.fabric.?.drain(1, &pending);
    try std.testing.expectEqual(@as(usize, 1), busy_pending);
    try std.testing.expectEqual(
        @as(?u6, @backingInt(event_spine.EventCategory.@"error")),
        pending[0].broadcast_category,
    );
    try expectContains(pending[0].buf.data[0..pending[0].buf.len], "MESSAGE_BUSY_REJECT");
    try std.testing.expect(std.mem.indexOf(
        u8,
        pending[0].buf.data[0..pending[0].buf.len],
        "dm-must-not-fall-through",
    ) == null);
    server.fabric.?.release(1, pending[0].buf);
    var after_privmsg = try AuthoritySnapshot.capture(server, allocator);
    defer after_privmsg.deinit();
    try before.expectEqual(&after_privmsg);

    // NOTICE traverses the same token-addressed admit lane but never auto-replies.
    sender.send_len = 0;
    sender.send_offset = 0;
    target.send_len = 0;
    target.send_offset = 0;
    sender_sibling.send_len = 0;
    sender_sibling.send_offset = 0;
    target_sibling.send_len = 0;
    target_sibling.send_offset = 0;
    var notice = try irc_line.parseLine("NOTICE DmFailTarget :notice-must-not-fall-through");
    try server.handleMessage(sender_id, sender, &notice, "NOTICE");
    try std.testing.expectEqual(@as(usize, 0), sender.send_len);
    try std.testing.expectEqual(@as(usize, 0), target.send_len);
    try std.testing.expectEqual(@as(usize, 0), sender_sibling.send_len);
    try std.testing.expectEqual(@as(usize, 0), target_sibling.send_len);
    const notice_busy_pending = server.fabric.?.drain(1, &pending);
    try std.testing.expectEqual(@as(usize, 1), notice_busy_pending);
    try std.testing.expectEqual(
        @as(?u6, @backingInt(event_spine.EventCategory.@"error")),
        pending[0].broadcast_category,
    );
    try expectContains(pending[0].buf.data[0..pending[0].buf.len], "command=NOTICE");
    try std.testing.expect(std.mem.indexOf(
        u8,
        pending[0].buf.data[0..pending[0].buf.len],
        "notice-must-not-fall-through",
    ) == null);
    server.fabric.?.release(1, pending[0].buf);
    var after_notice = try AuthoritySnapshot.capture(server, allocator);
    defer after_notice.deinit();
    try before.expectEqual(&after_notice);

    var dm_key_buf: [320]u8 = undefined;
    const dm_key = LinuxServer.dmHistoryKey(
        sender.session.displayName(),
        sender.session.account(),
        target.session.displayName(),
        target.session.account(),
        &dm_key_buf,
    ) orelse return error.TestUnexpectedResult;
    var history_rows: [2]lotus.Message = undefined;
    try std.testing.expectEqual(@as(usize, 0), (try server.history.latest(dm_key, history_rows.len, &history_rows)).len);
    try std.testing.expectEqual(@as(usize, 0), server.relay_v2_event_log.len());
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_outbox.len());
    try std.testing.expectEqual(@as(usize, 0), server.attachment_delivery_spool.len());
}

test "exploit: oversized color-formatted PRIVMSG does not brick channel chat" {
    // Pathological mIRC colour bodies: densest colour codes, then a large
    // visible payload, on a +f NOFORMAT channel. Daemon must strip (or keep
    // delivering), never panic / never leave the room silent. CWE-400.
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;

    const server = try allocator.create(Server);

    defer allocator.destroy(server);

    server.initInPlace(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const sender_id = try addTestLocalClient(server, "ColorSender", null);
    const member_id = try addTestLocalClient(server, "ColorMember", null);
    const sender = server.connFor(sender_id) orelse return error.TestUnexpectedResult;
    const member = server.connFor(member_id) orelse return error.TestUnexpectedResult;
    sender.overflow_allocator = allocator;
    member.overflow_allocator = allocator;
    _ = try server.world.join("#color-room", worldIdFromClient(sender_id));
    _ = try server.world.join("#color-room", worldIdFromClient(member_id));
    _ = try server.world.setChannelExtFlag("#color-room", .noformat, true);
    try std.testing.expect(server.world.channelHasExtFlag("#color-room", .noformat));

    // Body: many colour controls interleaved with digits, then a long visible
    // run past the old 512-byte strip default (the hole this hardens).
    var body: [1200]u8 = undefined;
    var w: usize = 0;
    var i: usize = 0;
    while (i < 80 and w + 6 < body.len) : (i += 1) {
        body[w] = 0x03; // mIRC colour
        w += 1;
        body[w] = '0' + @as(u8, @intCast(i % 10));
        w += 1;
        body[w] = '1';
        w += 1;
        body[w] = ',';
        w += 1;
        body[w] = '0' + @as(u8, @intCast((i + 3) % 10));
        w += 1;
        body[w] = '2';
        w += 1;
    }
    const visible = "VISIBLE-PAYLOAD-AFTER-COLOR-STORM";
    @memcpy(body[w..][0..visible.len], visible);
    w += visible.len;

    var line_buf: [1400]u8 = undefined;
    const line_text = try std.fmt.bufPrint(&line_buf, "PRIVMSG #color-room :{s}", .{body[0..w]});
    var parsed = try irc_line.parseLine(line_text);

    member.send_len = 0;
    sender.send_len = 0;
    try server.handleMessage(sender_id, sender, &parsed, "PRIVMSG");

    // Channel still delivers. On +f the colour codes are stripped so the
    // visible payload is what members see (no colour control bytes).
    const member_out = member.send_buf[0..member.send_len];
    try expectContains(member_out, "PRIVMSG #color-room :");
    try expectContains(member_out, visible);
    try std.testing.expect(std.mem.indexOfScalar(u8, member_out, 0x03) == null);
    try std.testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "TEMPORARILY_UNAVAILABLE") == null);

    // A plain follow-up still lands — colour storm did not brick the room.
    member.send_len = 0;
    var plain = try irc_line.parseLine("PRIVMSG #color-room :plain-after-color-storm");
    try server.handleMessage(sender_id, sender, &plain, "PRIVMSG");
    try expectContains(member.send_buf[0..member.send_len], "PRIVMSG #color-room :plain-after-color-storm");
}

test "exploit: PRIVMSG flood does not permanently brick channel chat" {
    // A sustained PRIVMSG flood may throttle/disconnect the flooder (fail-
    // toward-refuse), but the channel itself must stay usable for other
    // members and for a recovered flooder after the window refills. CWE-400.
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;

    const server = try allocator.create(Server);

    defer allocator.destroy(server);

    server.initInPlace(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const flooder_id = try addTestLocalClient(server, "Flooder", null);
    const member_id = try addTestLocalClient(server, "QuietMember", null);
    const flooder = server.connFor(flooder_id) orelse return error.TestUnexpectedResult;
    const member = server.connFor(member_id) orelse return error.TestUnexpectedResult;
    flooder.overflow_allocator = allocator;
    member.overflow_allocator = allocator;
    flooder.session.registration.registered = true;
    member.session.registration.registered = true;
    _ = try server.world.join("#flood-room", worldIdFromClient(flooder_id));
    _ = try server.world.join("#flood-room", worldIdFromClient(member_id));

    // Tight per-connection flood policy: 2 PRIVMSG tokens, disconnect after a
    // few excess points. Mirrors a hostile class that still must not brick
    // the room for everyone else.
    const fg_cfg = flood_guard.GuardConfig{
        .enabled = true,
        .messages = .{ .capacity = 2, .refill_tokens = 2, .refill_period_ms = 1000 },
        .bytes = .{},
        .commands = .{ .capacity = 2, .refill_tokens = 2, .refill_period_ms = 1000 },
        .target_changes = .{},
        .excess = .{ .threshold = 3, .decay_points = 3, .decay_period_ms = 1000 },
        .throttle_penalty = 1,
        .target_change_penalty = 1,
        .privmsg_weight = 1,
        .join_weight = 1,
        .default_weight = 1,
    };
    try fg_cfg.validate();
    flooder.flood_guard = flood_guard.FloodGuard.init(fg_cfg, 0);

    // Drive the real processLiveLine path so the flood guard + PRIVMSG path
    // share one timeline (nowMs is wall clock; classifyRaw uses the stamp we
    // pass via the guard's last_ms state from init(0) — processLiveLine uses
    // server.nowMs(), so re-seed the guard each call via classify at fixed
    // times first, then exercise delivery).
    var spam_n: usize = 0;
    var disconnected = false;
    while (spam_n < 16) : (spam_n += 1) {
        // Fixed-clock classify so the test is deterministic regardless of
        // wall-clock nowMs() inside processLiveLine.
        const decision = flooder.flood_guard.?.classifyRaw(0, "PRIVMSG #flood-room :spam\r\n");
        if (decision == .disconnect) {
            disconnected = true;
            flooder.closing = true;
            flooder.close_reason = "Excess Flood";
            break;
        }
        if (flooder.closing) break;
        // Even under throttle the room still accepts the line (policy keeps
        // processing — only disconnect tears down). Deliver via messageOne so
        // the channel path is exercised without depending on wall clock.
        if (decision == .allow or decision == .throttle) {
            member.send_len = 0;
            try server.messageOne(flooder_id, flooder, "PRIVMSG", "#flood-room", "spam", null);
        }
    }
    try std.testing.expect(disconnected);
    try std.testing.expect(flooder.closing);

    // Quiet member can still speak — the channel is not bricked by the flood.
    member.send_len = 0;
    flooder.send_len = 0;
    var quiet = try irc_line.parseLine("PRIVMSG #flood-room :still-open-after-flood");
    try server.handleMessage(member_id, member, &quiet, "PRIVMSG");
    // Flooder is closing so may not receive; the room accepted the message
    // (no FAIL / TEMPORARILY_UNAVAILABLE on the quiet speaker).
    try std.testing.expect(std.mem.indexOf(u8, member.send_buf[0..member.send_len], "TEMPORARILY_UNAVAILABLE") == null);
    try std.testing.expect(std.mem.indexOf(u8, member.send_buf[0..member.send_len], "FAIL PRIVMSG") == null);
    // Echo is off by default; member won't see their own line. Deliver to a
    // third observer would be ideal — use flooder's buffer only if not closed
    // for delivery. Re-check via a fresh observer.
    const observer_id = try addTestLocalClient(server, "Observer", null);
    const observer = server.connFor(observer_id) orelse return error.TestUnexpectedResult;
    observer.overflow_allocator = allocator;
    _ = try server.world.join("#flood-room", worldIdFromClient(observer_id));
    observer.send_len = 0;
    var quiet2 = try irc_line.parseLine("PRIVMSG #flood-room :observer-sees-chat");
    try server.handleMessage(member_id, member, &quiet2, "PRIVMSG");
    try expectContains(observer.send_buf[0..observer.send_len], "PRIVMSG #flood-room :observer-sees-chat");

    // Flood guard recovers after the refill window: a new connection-class
    // timeline at t=1000 allows PRIVMSG again (no permanent brick of the
    // *subject* — only the disconnected flooder is gone).
    var recovered = flood_guard.FloodGuard.init(fg_cfg, 0);
    _ = recovered.classifyRaw(0, "PRIVMSG #flood-room :a\r\n");
    _ = recovered.classifyRaw(0, "PRIVMSG #flood-room :b\r\n");
    try std.testing.expectEqual(flood_guard.Decision.throttle, recovered.classifyRaw(0, "PRIVMSG #flood-room :c\r\n"));
    // After refill + excess decay, allow resumes.
    try std.testing.expectEqual(flood_guard.Decision.allow, recovered.classifyRaw(1000, "PRIVMSG #flood-room :after-window\r\n"));
}

test "threaded server: malformed CHATHISTORY yields a FAIL standard reply" {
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
    try writeAllFd(fd_a, "CAP REQ :draft/chathistory standard-replies\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    a.reset();
    // Too few params → FAIL CHATHISTORY NEED_MORE_PARAMS, never silence.
    try writeAllFd(fd_a, "CHATHISTORY LATEST\r\n");
    try recvUntil(&a, "FAIL CHATHISTORY NEED_MORE_PARAMS", 200);
}

test "threaded server: CHATHISTORY requires negotiated capability" {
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
    try writeAllFd(fd_a, "CAP REQ :standard-replies\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    a.reset();
    try writeAllFd(fd_a, "CHATHISTORY LATEST #h * 10\r\n");
    try recvUntil(&a, "FAIL CHATHISTORY NEED_REGISTRATION :You must negotiate the draft/chathistory capability", 200);
}

test "threaded server: PRIVMSG beyond MAXTARGETS yields ERR_TOOMANYTARGETS" {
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
    // 5 targets > default MAXTARGETS (4) -> ERR_TOOMANYTARGETS (407).
    try writeAllFd(fd_a, "PRIVMSG a,b,c,d,e :hi\r\n");
    try recvUntil(&a, " 407 ", 200);
}

test "VERSION emits complete bounded ISUPPORT lines using the actual numeric prefix" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const alloc = std.testing.allocator;
    const saved_server = protocol_inventory.currentServerName();
    const saved_tokens = protocol_inventory.currentIsupport();
    defer protocol_inventory.setServerName(saved_server);
    defer protocol_inventory.setIsupportOverride(saved_tokens);
    const server = try createTestServer(alloc, .{ .host = "127.0.0.1", .port = 0, .server_name = "short.example" });
    defer alloc.destroy(server);
    defer server.deinit();
    protocol_inventory.setServerName("maintenance.example.test");
    protocol_inventory.setIsupportOverride(&protocol_inventory.isupport_tokens);
    const id = try addTestLocalClient(server, "MaintenanceOwner", null);
    const conn = server.connFor(id).?;
    conn.session.registration.registered = true;
    try server.processLiveLine(id, conn, "VERSION");
    const output = try copyTestSendQ(alloc, conn);
    defer alloc.free(output);
    const tokens = protocol_inventory.currentIsupport();
    var token_index: usize = 0;
    var isupport_lines: usize = 0;
    var lines = std.mem.splitSequence(u8, output, "\r\n");
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        try std.testing.expect(line.len + 2 <= 512);
        if (std.mem.indexOf(u8, line, " 005 ") == null) continue;
        isupport_lines += 1;
        var words = std.mem.tokenizeScalar(u8, line, ' ');
        try std.testing.expectEqualStrings(":maintenance.example.test", words.next().?);
        try std.testing.expectEqualStrings("005", words.next().?);
        try std.testing.expectEqualStrings("MaintenanceOwner", words.next().?);
        var line_tokens: usize = 0;
        while (words.next()) |word| {
            if (word[0] == ':') break;
            try std.testing.expect(token_index < tokens.len);
            try std.testing.expectEqualStrings(tokens[token_index], word);
            token_index += 1;
            line_tokens += 1;
        }
        try std.testing.expect(line_tokens <= 13);
    }
    try std.testing.expect(isupport_lines >= 2);
    try std.testing.expectEqual(tokens.len, token_index);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(output, " 351 "));
    const oversized: [512]u8 = @splat('X');
    const invalid = [_][]const u8{ "IRCX", &oversized };
    protocol_inventory.setIsupportOverride(&invalid);
    resetTestSendQ(conn);
    try std.testing.expectError(error.LineTooLong, server.handleVersion(conn));
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);
}

test "buildIsupportTokens allocation failures preserve ownership and publication across optional tokens" {
    const Checks = struct {
        fn output(expected: []const []const u8, actual: []const []const u8) !void {
            try std.testing.expectEqual(expected.len, actual.len);
            for (expected, actual) |want, got| try std.testing.expectEqualStrings(want, got);
            var borrowed: usize = 0;
            for (protocol_inventory.isupport_tokens, 0..) |static, i| {
                if (expected[i].ptr == static.ptr) {
                    try std.testing.expect(actual[i].ptr == static.ptr);
                    borrowed += 1;
                }
            }
            try std.testing.expect(borrowed != 0);
        }

        fn publication(previous: []const []const u8) !void {
            const current = protocol_inventory.currentIsupport();
            try std.testing.expect(current.ptr == previous.ptr);
            try std.testing.expectEqual(previous.len, current.len);
            try std.testing.expectEqualStrings("IRCX", current[0]);
            try std.testing.expectEqualStrings("NETWORK=AlreadyPublished", current[1]);
        }
    };
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x63)), "isupport-oom");
    defer ident.deinit();
    const saved = protocol_inventory.currentIsupport();
    const previous = [_][]const u8{ "IRCX", "NETWORK=AlreadyPublished" };
    protocol_inventory.setIsupportOverride(&previous);
    defer protocol_inventory.setIsupportOverride(saved);
    var total_failures: usize = 0;
    for (0..8) |options| {
        const cfg = Config{
            .port = 0,
            .network_name = "OOM Sweep\\=Network",
            .network_icon_url = if (options & 1 != 0) "https://example.invalid/icon path?x=y\\z" else "",
            .webpush_vapid_pub = if (options & 2 != 0) "test vapid=key\\value" else "",
            .node_identity = if (options & 4 != 0) &ident else null,
        };
        // Force remap fallback so allocation indices are independent of the
        // backing allocator's in-place growth and shrink decisions.
        var reference = std.testing.FailingAllocator.init(std.testing.allocator, .{ .resize_fail_index = 0 });
        const expected = try buildIsupportTokens(reference.allocator(), cfg);
        defer freeIsupportTokens(reference.allocator(), expected);
        const allocation_count = reference.allocations;
        try std.testing.expect(allocation_count != 0);
        for (0..allocation_count + 1) |fail_index| {
            var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
            if (buildIsupportTokens(failing.allocator(), cfg)) |actual| {
                defer freeIsupportTokens(failing.allocator(), actual);
                try std.testing.expect(!failing.has_induced_failure);
                try std.testing.expectEqual(allocation_count, fail_index);
                try Checks.output(expected, actual);
            } else |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                try std.testing.expect(failing.has_induced_failure);
                try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
                try std.testing.expectEqual(failing.allocations, failing.deallocations);
                try Checks.publication(&previous);
                total_failures += 1;
                // Retry using the same allocator after removing the injected
                // pressure. Failed construction must leave no stranded owner.
                failing.fail_index = std.math.maxInt(usize);
                const retry = try buildIsupportTokens(failing.allocator(), cfg);
                defer freeIsupportTokens(failing.allocator(), retry);
                try Checks.output(expected, retry);
            }
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            try std.testing.expectEqual(failing.allocations, failing.deallocations);
            try Checks.publication(&previous);
        }
        std.debug.print("ISUPPORT OOM options={d}: {d} failures, {d} successful retries, final success index={d}\n", .{ options, allocation_count, allocation_count, allocation_count });
    }
    std.debug.print("ISUPPORT OOM sweep: 8 optional-token combinations, {d} failures and retries, 8 final successes\n", .{total_failures});
}

test "ISUPPORT rejects unrepresentable escaped config before inventory publication" {
    const previous = protocol_inventory.currentIsupport();
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const oversized: [130]u8 = @splat(' ');
    try std.testing.expectError(error.LineTooLong, buildIsupportTokens(failing.allocator(), .{
        .port = 0,
        .network_name = &oversized,
        .server_name = "network.example",
        .nicklen = 64,
    }));
    try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
    try std.testing.expectEqual(failing.allocations, failing.deallocations);
    const after = protocol_inventory.currentIsupport();
    try std.testing.expect(after.ptr == previous.ptr);
    try std.testing.expectEqual(previous.len, after.len);
}

test "buildIsupportTokens successful retry publishes complete live 005 advertisement" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x63)), "isupport-live");
    defer ident.deinit();
    const cfg = Config{
        .host = "127.0.0.1",
        .port = 0,
        .network_name = "RetryNetwork",
        .network_icon_url = "https://example.invalid/icon.png",
        .webpush_vapid_pub = "test-vapid-public-key",
        .node_identity = &ident,
    };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .resize_fail_index = 0 });
    const reference = try buildIsupportTokens(failing.allocator(), cfg);
    const allocation_count = failing.allocations;
    freeIsupportTokens(failing.allocator(), reference);
    // Fail the final optional entry after every earlier dynamic token exists.
    failing.fail_index = failing.alloc_index + allocation_count - 1;
    try std.testing.expectError(error.OutOfMemory, buildIsupportTokens(failing.allocator(), cfg));
    try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
    failing.fail_index = std.math.maxInt(usize);
    const tokens = try buildIsupportTokens(failing.allocator(), cfg);
    defer freeIsupportTokens(failing.allocator(), tokens);
    const saved = protocol_inventory.currentIsupport();
    protocol_inventory.setIsupportOverride(tokens);
    defer protocol_inventory.setIsupportOverride(saved);

    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    try server.initInPlace(std.testing.allocator, cfg);
    defer server.deinit();
    const port = try server.boundPort();
    var run = std.atomic.Value(bool).init(true);
    const thread = try std.Thread.spawn(.{}, Server.runThreaded, .{ server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thread.join();
    }
    const fd = try connectLoopback(port);
    defer closeFd(fd);
    var client = LiveClient{ .fd = fd };
    try writeAllFd(fd, "NICK Retry\r\nUSER retry 0 * :Retry\r\n");
    var residence_buf: [64]u8 = undefined;
    const residence = try std.fmt.bufPrint(&residence_buf, "ACCOUNTRESIDENCE={x:0>16}", .{ident.shortId()});
    try recvUntil(&client, residence, 200);
    try expectContains(client.written(), " 005 Retry ");
    try expectContains(client.written(), "NETWORK=RetryNetwork");
    try expectContains(client.written(), "NETWORKICON=https://example.invalid/icon.png");
    try expectContains(client.written(), "VAPID=test-vapid-public-key");
    try expectContains(client.written(), "PREFIX=" ++ chanmode.MemberModes.isupport_prefix);
    try expectContains(client.written(), "STATUSMSG=" ++ chanmode.MemberModes.statusmsg_symbols);
    try std.testing.expect(std.mem.indexOf(u8, client.written(), "NETWORK=AlreadyPublished") == null);
}

test "buildIsupportTokens replaces length tokens with configured values" {
    const tokens = try buildIsupportTokens(std.testing.allocator, .{ .port = 0, .topiclen = 512, .awaylen = 200, .kicklen = 100, .nicklen = 30, .channellen = 50, .maxlist = 25, .chanlimit = 12, .maxtargets = 3, .keylen = 40, .monitorlimit = 64, .silencelimit = 16 });
    defer freeIsupportTokens(std.testing.allocator, tokens);

    var hits: usize = 0;
    for (tokens) |tok| {
        if (std.mem.eql(u8, tok, "TOPICLEN=512")) hits += 1;
        if (std.mem.eql(u8, tok, "AWAYLEN=200")) hits += 1;
        if (std.mem.eql(u8, tok, "KICKLEN=100")) hits += 1;
        if (std.mem.eql(u8, tok, "NICKLEN=30")) hits += 1;
        if (std.mem.eql(u8, tok, "CHANNELLEN=50")) hits += 1;
        if (std.mem.eql(u8, tok, "MAXLIST=beIZ:25")) hits += 1;
        if (std.mem.eql(u8, tok, "CHANLIMIT=#&:12")) hits += 1;
        if (std.mem.eql(u8, tok, "MAXTARGETS=3")) hits += 1;
        if (std.mem.eql(u8, tok, "KEYLEN=40")) hits += 1;
        if (std.mem.eql(u8, tok, "MONITOR=64")) hits += 1;
        if (std.mem.eql(u8, tok, "SILENCE=16")) hits += 1;
        if (std.mem.eql(u8, tok, "MODES=4")) hits += 1; // default modes_per_line
        // static tokens carry through unchanged.
        if (std.mem.startsWith(u8, tok, "NETWORK=")) try std.testing.expect(tok.len > "NETWORK=".len);
    }
    try std.testing.expectEqual(@as(usize, 12), hits);
    // base tokens + the three derived ones (PREFIX, STATUSMSG, MODES) appended.
    try std.testing.expectEqual(protocol_inventory.isupport_tokens.len + 3, tokens.len);
    // PREFIX/STATUSMSG come from the single source of truth, not a hardcoded copy.
    var saw_prefix = false;
    var saw_statusmsg = false;
    for (tokens) |tok| {
        if (std.mem.eql(u8, tok, "PREFIX=" ++ chanmode.MemberModes.isupport_prefix)) saw_prefix = true;
        if (std.mem.eql(u8, tok, "STATUSMSG=" ++ chanmode.MemberModes.statusmsg_symbols)) saw_statusmsg = true;
    }
    try std.testing.expect(saw_prefix and saw_statusmsg);
}

test "buildIsupportTokens advertises NETWORKICON only when configured" {
    // No icon configured: NETWORKICON absent, count stays base + 3 (PREFIX,
    // STATUSMSG, MODES).
    const plain = try buildIsupportTokens(std.testing.allocator, .{ .port = 0 });
    defer freeIsupportTokens(std.testing.allocator, plain);
    for (plain) |tok| try std.testing.expect(!std.mem.startsWith(u8, tok, "NETWORKICON="));
    try std.testing.expectEqual(protocol_inventory.isupport_tokens.len + 3, plain.len);

    // Icon configured: NETWORKICON=<url> present, count is base + 4.
    const with_icon = try buildIsupportTokens(
        std.testing.allocator,
        .{ .port = 0, .network_icon_url = "https://eshmaki.me/icon.png" },
    );
    defer freeIsupportTokens(std.testing.allocator, with_icon);
    var saw = false;
    for (with_icon) |tok| {
        if (std.mem.eql(u8, tok, "NETWORKICON=https://eshmaki.me/icon.png")) saw = true;
    }
    try std.testing.expect(saw);
    try std.testing.expectEqual(protocol_inventory.isupport_tokens.len + 4, with_icon.len);
}

test "utf8TruncateBytes caps length without splitting a codepoint" {
    // ASCII: exact byte cut.
    try std.testing.expectEqualStrings("hello", LinuxServer.utf8TruncateBytes("hello world", 5));
    // Short input passes through unchanged.
    try std.testing.expectEqualStrings("hi", LinuxServer.utf8TruncateBytes("hi", 10));
    // "é" is 0xC3 0xA9; cutting mid-sequence backs off to the codepoint start.
    const s = "a\u{00e9}b"; // a, é (2 bytes), b -> 4 bytes total
    try std.testing.expectEqualStrings("a", LinuxServer.utf8TruncateBytes(s, 2));
    try std.testing.expectEqualStrings("a\u{00e9}", LinuxServer.utf8TruncateBytes(s, 3));
}

test "threaded server: USERHOST reflects live away state" {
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
    // Present and here → `A=+`.
    try writeAllFd(fd_a, "USERHOST A\r\n");
    try recvUntil(&a, "A=+", 200);
    a.reset();
    try writeAllFd(fd_a, "AWAY :brb\r\n");
    try recvUntil(&a, " 306 ", 200); // RPL_NOWAWAY
    a.reset();
    // Now away → `A=-`.
    try writeAllFd(fd_a, "USERHOST A\r\n");
    try recvUntil(&a, "A=-", 200);
}

test "threaded server: LUSERS counts one registered user" {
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
    try writeAllFd(fd_a, "LUSERS\r\n");
    // RPL_LUSERCLIENT (251): "There are 1 users and 0 invisible on 1 servers".
    try recvUntil(&a, "There are 1 users", 200);
}

test "threaded server: NAMES honors multi-prefix cap" {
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
    // Negotiate multi-prefix, register, become founder of #m, then self-voice so
    // the member holds two tiers (! founder + + voice). Voice is independent of
    // the authority chain, so it stacks; a chain tier like +o would instead
    // DEMOTE the founder under the cumulative hierarchy.
    try writeAllFd(fd_a, "CAP REQ :multi-prefix\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_a, "JOIN #m\r\n");
    try recvUntil(&a, " 366 A #m ", 200);
    try writeAllFd(fd_a, "MODE #m +v A\r\n");
    try recvUntil(&a, "MODE #m +v A", 200);
    a.reset();
    // With multi-prefix the NAMES entry carries every held prefix (!+), not just
    // the highest.
    try writeAllFd(fd_a, "NAMES #m\r\n");
    try recvUntil(&a, "!+A", 200);
}

test "session resume projection: large channel NAMES is complete and chunked past 512 members" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .max_clients = 1024,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const channel = "#large-names";
    const member_count: usize = 513;
    for (0..member_count) |i| {
        var nick_buf: [64]u8 = undefined;
        const nick = try std.fmt.bufPrint(&nick_buf, "RosterMember{d:0>4}LongNick", .{i});
        const id = try addTestLocalClient(&server, nick, null);
        try server.world.restoreMember(channel, worldIdFromClient(id), world_model.MemberModes.empty());
    }
    const viewer_id = try addTestLocalClient(&server, "NamesViewer", null);
    const viewer = server.connFor(viewer_id).?;

    const Inspection = struct {
        namreply_lines: usize = 0,
        end_lines: usize = 0,
        member_tokens: usize = 0,

        fn inspect(wire: []const u8) !@This() {
            var result = @This(){};
            var lines = std.mem.splitSequence(u8, wire, "\r\n");
            while (lines.next()) |line| {
                if (line.len == 0) continue;
                try std.testing.expect(line.len <= names_reply.DEFAULT_MAX_LINE_BYTES);
                const parsed = try irc_line.parseLine(line);
                if (std.mem.eql(u8, parsed.command, "353")) {
                    result.namreply_lines += 1;
                    const params = parsed.paramSlice();
                    try std.testing.expect(params.len != 0);
                    var tokens = std.mem.splitScalar(u8, params[params.len - 1], ' ');
                    while (tokens.next()) |token| {
                        if (token.len != 0) result.member_tokens += 1;
                    }
                } else if (std.mem.eql(u8, parsed.command, "366")) {
                    result.end_lines += 1;
                }
            }
            return result;
        }
    };

    // Ordinary NAMES must include the 513th member, span several legal 353
    // lines, and close the complete burst with exactly one 366.
    try server.sendNames(viewer, channel);
    const ordinary_len = viewer.send_len - viewer.send_offset + viewer.send_overflow.items.len;
    const ordinary = try allocator.alloc(u8, ordinary_len);
    defer allocator.free(ordinary);
    const ordinary_inline_len = viewer.send_len - viewer.send_offset;
    @memcpy(ordinary[0..ordinary_inline_len], viewer.send_buf[viewer.send_offset..viewer.send_len]);
    @memcpy(ordinary[ordinary_inline_len..], viewer.send_overflow.items);
    const ordinary_inspection = try Inspection.inspect(ordinary);
    try std.testing.expect(ordinary_inspection.namreply_lines > 1);
    try std.testing.expectEqual(member_count, ordinary_inspection.member_tokens);
    try std.testing.expectEqual(@as(usize, 1), ordinary_inspection.end_lines);
    try expectContains(ordinary, "RosterMember0512LongNick");

    viewer.send_len = 0;
    viewer.send_offset = 0;
    viewer.send_overflow.clearAndFree(viewer.overflow_allocator);

    // SESSION RESUME renders against a not-yet-committed claimant projection.
    // Even when the World roster already exceeds the old cap, the synthetic
    // restored identity must be present before the same single 366 boundary.
    const projected_nick = "ProjectedResume";
    try server.sendNamesWithProjection(viewer, channel, .{
        .exact_world_ids = &.{},
        .nick = projected_nick,
        .user = "resume-user",
        .modes = world_model.MemberModes.fromModes(&.{.op}),
        .is_override_oper = false,
    });
    const projected_len = viewer.send_len - viewer.send_offset + viewer.send_overflow.items.len;
    const projected = try allocator.alloc(u8, projected_len);
    defer allocator.free(projected);
    const projected_inline_len = viewer.send_len - viewer.send_offset;
    @memcpy(projected[0..projected_inline_len], viewer.send_buf[viewer.send_offset..viewer.send_len]);
    @memcpy(projected[projected_inline_len..], viewer.send_overflow.items);
    const projected_inspection = try Inspection.inspect(projected);
    try std.testing.expect(projected_inspection.namreply_lines > 1);
    try std.testing.expectEqual(member_count + 1, projected_inspection.member_tokens);
    try std.testing.expectEqual(@as(usize, 1), projected_inspection.end_lines);
    try expectContains(projected, "RosterMember0512LongNick");
    try expectContains(projected, "@ProjectedResume");

    // Capacity refusal is whole-burst atomic: an undersized SendQ gets neither
    // an early 353 nor a misleading 366 that would close a partial roster.
    viewer.send_len = 0;
    viewer.send_offset = 0;
    viewer.send_overflow.clearAndFree(viewer.overflow_allocator);
    viewer.sendq_cap = 256;
    try std.testing.expectError(error.OutputTooSmall, server.sendNames(viewer, channel));
    try std.testing.expectEqual(@as(usize, 0), viewer.send_len);
    try std.testing.expectEqual(@as(usize, 0), viewer.send_overflow.items.len);
}

test "NAMES rejects an admitted malformed remote member without partial 353 or 366" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = 2,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    var peer: s2s_link.S2sLink = undefined;
    try peer.init(.{
        .allocator = allocator,
        .local_node_id = 1,
        .remote_node_id = 2,
        .local_epoch_ms = 1000,
        .server_name = "peer.onyx",
        .config = .{ .require_signed_frames = false },
    });
    defer peer.deinit();
    const link = try allocator.create(s2s_link.S2sLink);
    try link.init(.{
        .allocator = allocator,
        .local_node_id = 2,
        .remote_node_id = 1,
        .local_epoch_ms = 1001,
        .server_name = "self.onyx",
        .config = .{ .require_signed_frames = false },
    });
    const link_id = try server.rx().clients.alloc(ConnState.init(-1));
    server.rx().clients.get(link_id).?.s2s = link;
    try peer.start(50);
    try pumpLinkPair(&peer, link, allocator);
    try std.testing.expect(link.established());

    // The resumed-roster seam models a previously admitted route row. The route
    // table intentionally accepts opaque non-empty identity strings, so this
    // malformed host reaches the NAMES boundary beside a valid remote member.
    try link.primeResumedMember("#malformed-names", "ValidRemote", 1, 0, 100, .{
        .username = "valid",
        .host = "valid.example",
    }, 100);
    try link.primeResumedMember("#malformed-names", "MalformedRemote", 1, 0, 101, .{
        .username = "bad",
        .host = "bad host",
    }, 101);
    try std.testing.expectEqual(@as(usize, 2), link.channelMembers("#malformed-names").len);

    const viewer_id = try addTestLocalClient(&server, "NamesViewer", null);
    const viewer = server.connFor(viewer_id).?;
    viewer.session.registration.registered = true;
    try server.world.restoreMember("#malformed-names", worldIdFromClient(viewer_id), world_model.MemberModes.empty());

    // Exercise the production CQE -> handleRecv -> processLiveLine firewall.
    // Keep a synthetic SEND ownership reference so the connection remains
    // inspectable after its per-connection roster fault is classified.
    const command = "NAMES #malformed-names\r\n";
    @memcpy(viewer.recv_buf[0..command.len], command);
    viewer.recv_armed = true;
    viewer.send_armed = true;
    var handler = CompletionHandler{ .server = &server };
    handler.onCompletion(.{ .recv = .{
        .token = viewer.token,
        .res = @intCast(command.len),
        .more = false,
    } });
    try std.testing.expect(handler.err == null);
    try std.testing.expect(viewer.closing);
    try std.testing.expectEqual(@as(usize, 0), viewer.send_len);
    try std.testing.expectEqual(@as(usize, 0), viewer.send_overflow.items.len);
    viewer.send_armed = false;
}

test "JOIN auto-NAMES rejects malformed remote roster without empty nicklist" {
    // Nicklist desync: JOIN used to `catch {}` sendNames failures, so a channel
    // with one InvalidHost mesh row joined successfully and emitted neither 353
    // nor 366. The client armed an implicit NAMES burst and suppressed re-poll
    // while believing the burst was in flight — empty nicklist until TTL expiry.
    // Fail-closed like explicit NAMES: close the connection, emit no partial roster.
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = 2,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    var peer: s2s_link.S2sLink = undefined;
    try peer.init(.{
        .allocator = allocator,
        .local_node_id = 1,
        .remote_node_id = 2,
        .local_epoch_ms = 1000,
        .server_name = "peer.onyx",
        .config = .{ .require_signed_frames = false },
    });
    defer peer.deinit();
    const link = try allocator.create(s2s_link.S2sLink);
    try link.init(.{
        .allocator = allocator,
        .local_node_id = 2,
        .remote_node_id = 1,
        .local_epoch_ms = 1001,
        .server_name = "self.onyx",
        .config = .{ .require_signed_frames = false },
    });
    const link_id = try server.rx().clients.alloc(ConnState.init(-1));
    server.rx().clients.get(link_id).?.s2s = link;
    try peer.start(50);
    try pumpLinkPair(&peer, link, allocator);
    try std.testing.expect(link.established());

    try link.primeResumedMember("#join-malformed-names", "ValidRemote", 1, 0, 100, .{
        .username = "valid",
        .host = "valid.example",
    }, 100);
    try link.primeResumedMember("#join-malformed-names", "MalformedRemote", 1, 0, 101, .{
        .username = "bad",
        .host = "bad host",
    }, 101);

    const joiner_id = try addTestLocalClient(&server, "JoinViewer", null);
    const joiner = server.connFor(joiner_id).?;
    joiner.session.registration.registered = true;

    const command = "JOIN #join-malformed-names\r\n";
    @memcpy(joiner.recv_buf[0..command.len], command);
    joiner.recv_armed = true;
    joiner.send_armed = true;
    var handler = CompletionHandler{ .server = &server };
    handler.onCompletion(.{ .recv = .{
        .token = joiner.token,
        .res = @intCast(command.len),
        .more = false,
    } });
    try std.testing.expect(handler.err == null);
    try std.testing.expect(joiner.closing);
    // No certified NAMES image: neither a 353 nor a lone 366 may escape.
    const out = joiner.send_buf[joiner.send_offset..joiner.send_len];
    try std.testing.expect(std.mem.indexOf(u8, out, " 353 ") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, " 366 ") == null);
    joiner.send_armed = false;
}

test "labeled NAMES capture follows remaining SendQ beyond legacy 65 arenas" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var conn = ConnState.init(-1);
    const legacy_cap = default_reply_bytes * 65;
    conn.sendq_cap = legacy_cap + 128 * 1024;
    conn.send_len = 1024;
    conn.send_offset = 256;
    const remaining = conn.sendq_cap - (conn.send_len - conn.send_offset);

    try std.testing.expect(remaining > legacy_cap);
    try std.testing.expectEqual(
        remaining,
        LinuxServer.labeledBulkCaptureCapacity(&conn, true).?,
    );
    try std.testing.expectEqual(
        legacy_cap,
        LinuxServer.labeledBulkCaptureCapacity(&conn, false).?,
    );
    conn.sendq_cap = conn.send_len - conn.send_offset;
    try std.testing.expect(LinuxServer.labeledBulkCaptureCapacity(&conn, true) == null);
}

test "threaded server: IRCX NAMESX includes derived oper prefix in NAMES" {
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

    const fd = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd);
    var client = LiveClient{ .fd = fd };
    try saslAdminPrelude(fd);
    try writeAllFd(fd, "NICK Kain\r\nUSER kain 0 * :Kain\r\n");
    try recvUntil(&client, " 001 Kain ", 200);
    try recvUntil(&client, " 381 Kain ", 200);

    try writeAllFd(fd, "JOIN #root\r\n");
    try recvUntil(&client, " 366 Kain #root ", 200);
    try writeAllFd(fd, "MODE #root +v Kain\r\n");
    try recvUntil(&client, "MODE #root +v Kain", 200);

    client.reset();
    try writeAllFd(fd, "NAMES #root\r\n");
    try recvUntil(&client, "*!+Kain", 200);
}

test "threaded server: SUMMON force-joins the target (oper-gated)" {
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
    // A is an operator (admin account via SASL); B is a normal user.
    try saslAdminPrelude(fd_a);
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&a, " 381 A ", 200); // auto-elevated on SASL login
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    a.reset();
    b.reset();
    // A summons B into #ops → B is force-joined, A gets RPL_SUMMONING (342).
    try writeAllFd(fd_a, "SUMMON B #ops\r\n");
    try recvUntil(&b, "JOIN #ops", 200);
    try recvUntil(&a, " 342 A B #ops ", 200);
}

test "threaded server: WHISPER delivers to channel co-member only" {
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
    const alloc = std.testing.allocator;
    const a = try alloc.create(LiveClient);
    defer alloc.destroy(a);
    const b = try alloc.create(LiveClient);
    defer alloc.destroy(b);
    a.* = .{ .fd = fd_a };
    b.* = .{ .fd = fd_b };
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(a, " 001 A ", 200);
    try recvUntil(b, " 001 B ", 200);
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(a, " 800 A 1 0 ", 200);
    try writeAllFd(fd_a, "JOIN #w\r\n");
    // Establish A as the founder before B's independently scheduled JOIN.
    // The later MODE assertions require A's authority, not socket write order.
    try recvUntil(a, " 366 A #w ", 200);
    try writeAllFd(fd_b, "JOIN #w\r\n");
    try recvUntil(b, " 366 B #w ", 200);
    b.reset();
    // A whispers B on #w; B receives it.
    try writeAllFd(fd_a, "WHISPER #w B :psst\r\n");
    try recvUntil(b, ":A!alice@localhost WHISPER #w B :psst", 200);
    // Whispering a nonexistent nick yields ERR_NOSUCHNICK (401).
    a.reset();
    try writeAllFd(fd_a, "WHISPER #w Nobody :hi\r\n");
    try recvUntil(a, " 401 ", 200);
    // Founder sets +w NOWHISPER (IRCX extended channel flag); whispers are blocked.
    try writeAllFd(fd_a, "MODE #w +w\r\n");
    try recvUntil(a, "MODE #w +w", 200);
    a.reset();
    try writeAllFd(fd_a, "WHISPER #w B :blocked\r\n");
    try recvUntil(a, " 923 ", 200);
    // MODEX named-mode front-end: set AUTHONLY (-> +a), then query lists it (806/807).
    a.reset();
    try writeAllFd(fd_a, "MODEX #w +AUTHONLY\r\n");
    try recvUntil(a, "MODE #w +a", 200);
    a.reset();
    try writeAllFd(fd_a, "MODEX #w\r\n");
    try recvUntil(a, " 826 ", 200);
    try recvUntil(a, "AUTHONLY", 200);
    try recvUntil(a, " 827 ", 200);
}

test "threaded server: +x auditorium hides regular members in NAMES" {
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
    try writeAllFd(fd_a, "JOIN #aud\r\n"); // A founder (op rank)
    try recvUntil(a, " 366 A #aud ", 200);
    try writeAllFd(fd_b, "JOIN #aud\r\n"); // B regular
    try recvUntil(b, " 366 B #aud ", 200);
    try writeAllFd(fd_c, "JOIN #aud\r\n"); // C regular
    try recvUntil(c, " 366 C #aud ", 200);
    try writeAllFd(fd_a, "MODE #aud +x\r\n");
    try recvUntil(a, "MODE #aud +x", 200);
    // C (regular) sees the founder A and itself, but NOT the other regular B.
    c.reset();
    try writeAllFd(fd_c, "NAMES #aud\r\n");
    try recvUntil(c, " 366 C #aud ", 200);
    try std.testing.expect(std.mem.indexOf(u8, c.written(), "C") != null);
    try std.testing.expect(std.mem.indexOf(u8, c.written(), "!A") != null);
    try std.testing.expect(std.mem.indexOf(u8, c.written(), "B") == null);
}

test "threaded server: whisper auditorium returns 441" {
    const server = createTestServer(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        std.testing.allocator.destroy(server);
    }
    const port = try server.boundPort();
    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ server, &run });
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
    const fd_d = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_d);
    const alloc = std.testing.allocator;
    const a = try alloc.create(LiveClient);
    defer alloc.destroy(a);
    const b = try alloc.create(LiveClient);
    defer alloc.destroy(b);
    const c = try alloc.create(LiveClient);
    defer alloc.destroy(c);
    const d = try alloc.create(LiveClient);
    defer alloc.destroy(d);
    a.* = .{ .fd = fd_a };
    b.* = .{ .fd = fd_b };
    c.* = .{ .fd = fd_c };
    d.* = .{ .fd = fd_d };
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try writeAllFd(fd_c, "NICK C\r\nUSER carol 0 * :Carol\r\n");
    try writeAllFd(fd_d, "NICK D\r\nUSER dana 0 * :Dana\r\n");
    try recvUntil(a, " 001 A ", 200);
    try recvUntil(b, " 001 B ", 200);
    try recvUntil(c, " 001 C ", 200);
    try recvUntil(d, " 001 D ", 200);
    // WHISPER is gated until the session opts into IRCX.
    try writeAllFd(fd_a, "IRCX\r\n");
    try writeAllFd(fd_c, "IRCX\r\n");
    try recvUntil(a, " 800 A 1 0 ", 200);
    try recvUntil(c, " 800 C 1 0 ", 200);
    try writeAllFd(fd_a, "JOIN #aud\r\n");
    try recvUntil(a, " 366 A #aud ", 200);
    try writeAllFd(fd_b, "JOIN #aud\r\n");
    try recvUntil(b, " 366 B #aud ", 200);
    try writeAllFd(fd_c, "JOIN #aud\r\n");
    try recvUntil(c, " 366 C #aud ", 200);
    try writeAllFd(fd_a, "MODE #aud +x\r\n");
    try recvUntil(a, "MODE #aud +x", 200);

    // D never joined. That 441 is the reply a hidden member must match.
    c.reset();
    try writeAllFd(fd_c, "WHISPER #aud D :off-channel\r\n");
    try recvUntil(c, " 441 C D #aud :They aren't on that channel", 200);

    // B is a regular member. C gets the same 441 and B does not receive the text.
    b.reset();
    c.reset();
    try writeAllFd(fd_c, "WHISPER #aud B :hidden-regular\r\n");
    try recvUntil(c, " 441 C B #aud :They aren't on that channel", 200);
    b.readAvailable() catch {};
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "hidden-regular") == null);

    // An operator is visible to a regular, so C can whisper A.
    a.reset();
    try writeAllFd(fd_c, "WHISPER #aud A :to-op\r\n");
    try recvUntil(a, ":C!carol@localhost WHISPER #aud A :to-op", 200);

    // An operator can whisper a regular.
    b.reset();
    try writeAllFd(fd_a, "WHISPER #aud B :from-op\r\n");
    try recvUntil(b, ":A!alice@localhost WHISPER #aud B :from-op", 200);

    // Voice can whisper a regular.
    try writeAllFd(fd_a, "MODE #aud +v C\r\n");
    try recvUntil(a, "MODE #aud +v C", 200);
    b.reset();
    try writeAllFd(fd_c, "WHISPER #aud B :from-voice\r\n");
    try recvUntil(b, ":C!carol@localhost WHISPER #aud B :from-voice", 200);

    // +w still denies everyone, including the operator.
    try writeAllFd(fd_a, "MODE #aud +w\r\n");
    try recvUntil(a, "MODE #aud +w", 200);
    a.reset();
    b.reset();
    try writeAllFd(fd_a, "WHISPER #aud B :nowhisper\r\n");
    try recvUntil(a, " 923 ", 200);
    b.readAvailable() catch {};
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "nowhisper") == null);
}

test "threaded server: plaintext password SASL is refused" {
    // TLS accept advertises and completes PLAIN. This client is not polled:
    // is_tls with no tls object still queues plaintext into send_buf.
    const tls_host = createTestServer(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .sasl_checker = test_oper_checker,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    {
        defer {
            tls_host.deinit();
            std.testing.allocator.destroy(tls_host);
        }
        const host_id = try tls_host.rx().clients.alloc(ConnState.init(-1));
        const host_conn = tls_host.connFor(host_id).?;
        host_conn.token = try tokenFromId(host_id);
        host_conn.overflow_allocator = tls_host.allocator;
        host_conn.is_tls = true;
        tls_host.injectSessionState(host_conn);
        try tls_host.processLiveLine(host_id, host_conn, "CAP LS 302");
        try std.testing.expect(std.mem.indexOf(u8, host_conn.send_buf[0..host_conn.send_len], "PLAIN") != null);
        host_conn.send_len = 0;
        try tls_host.processLiveLine(host_id, host_conn, "CAP REQ :sasl");
        try tls_host.processLiveLine(host_id, host_conn, "AUTHENTICATE PLAIN");
        var plain_raw: [32]u8 = undefined;
        const plain_b64 = std.base64.standard.Encoder.encode(&plain_raw, "\x00admin\x00onyx");
        var auth_line_buf: [64]u8 = undefined;
        const auth_line = try std.fmt.bufPrint(&auth_line_buf, "AUTHENTICATE {s}", .{plain_b64});
        try tls_host.processLiveLine(host_id, host_conn, auth_line);
        try std.testing.expectEqualStrings("admin", host_conn.session.account() orelse return error.TestUnexpectedResult);
    }

    // Plaintext listener: the default latch is false, so password mechanisms
    // are omitted and both AUTH and AUTHENTICATE fail closed. AUTHENTICATE is
    // pre-registration; IRCX AUTH is a registered command.
    const server = createTestServer(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .sasl_checker = test_oper_checker,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        std.testing.allocator.destroy(server);
    }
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
    const alloc = std.testing.allocator;
    const client = try alloc.create(LiveClient);
    defer alloc.destroy(client);
    client.* = .{ .fd = fd };

    // " LS :" is the final CAP LS chunk. Continuation lines are " LS * :".
    try writeAllFd(fd, "CAP LS 302\r\n");
    try recvUntil(client, " LS :", 200);
    client.readAvailable() catch {};
    try std.testing.expect(std.mem.indexOf(u8, client.written(), "PLAIN") == null);

    client.reset();
    try writeAllFd(fd, "IRCX\r\n");
    try recvUntil(client, " 800 ", 200);
    try std.testing.expect(std.mem.indexOf(u8, client.written(), "PLAIN") == null);
    try std.testing.expect(std.mem.indexOf(u8, client.written(), "OID=visible") != null);

    client.reset();
    try writeAllFd(fd, "CAP REQ :sasl\r\nAUTHENTICATE PLAIN\r\n");
    try recvUntil(client, " 904 ", 200);
    try std.testing.expect(std.mem.indexOf(u8, client.written(), " 903 ") == null);

    client.reset();
    try writeAllFd(fd, "CAP END\r\nNICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(client, " 376 A ", 200);
    client.readAvailable() catch {};
    client.reset();
    // IRCX AUTH is `AUTH <package> <I|C|*>`. A bare package is 461, before the
    // password-mechanism refusal. `I` is the initial exchange.
    try writeAllFd(fd, "AUTH PLAIN I\r\n");
    try recvUntil(client, " 910 ", 200);
    try std.testing.expect(std.mem.indexOf(u8, client.written(), "Authentication failed") != null);
}

test "threaded server: MODEX NOFORMAT does not collide with channel forward +f" {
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
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);
    try writeAllFd(fd_a, "JOIN #c\r\n");
    try recvUntil(&a, " 366 A #c ", 200);
    try writeAllFd(fd_b, "JOIN #c\r\n");
    try recvUntil(&b, " 366 B #c ", 200);

    a.reset();
    try writeAllFd(fd_a, "MODEX #c +NOFORMAT\r\n");
    try recvUntil(&a, "MODE #c +f", 200);
    a.reset();
    try writeAllFd(fd_a, "MODEX #c\r\n");
    try recvUntil(&a, "NOFORMAT", 200);

    a.reset();
    try writeAllFd(fd_b, "PRIVMSG #c :\x02bold\x02\r\n");
    try recvUntil(&a, ":B!bob@localhost PRIVMSG #c :bold\r\n", 200);

    a.reset();
    try writeAllFd(fd_b, "PRIVMSG #c :\x0304red\x0f\r\n");
    try recvUntil(&a, ":B!bob@localhost PRIVMSG #c :red\r\n", 200);

    // A formatting-only non-empty body must not become an empty trailing
    // parameter. Preserve the original bytes for both message verbs.
    a.reset();
    try writeAllFd(fd_b, "PRIVMSG #c :\x0304,12\x0f\r\n");
    try recvUntil(&a, ":B!bob@localhost PRIVMSG #c :\x0304,12\x0f\r\n", 200);
    a.reset();
    try writeAllFd(fd_b, "NOTICE #c :\x02\x0f\r\n");
    try recvUntil(&a, ":B!bob@localhost NOTICE #c :\x02\x0f\r\n", 200);

    try writeAllFd(fd_a, "JOIN #overflow\r\n");
    try recvUntil(&a, " 366 A #overflow ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #c +f #overflow\r\n");
    try recvUntil(&a, "MODE #c +f #overflow", 200);
    a.reset();
    try writeAllFd(fd_a, "MODEX #c\r\n");
    try recvUntil(&a, "NOFORMAT", 200);
}

test "threaded server: country extban uses session country metadata" {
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
    // B drives METADATA, which is gated on the draft/metadata-2 cap — negotiate it.
    try writeAllFd(fd_b, "CAP REQ :draft/metadata-2\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try writeAllFd(fd_c, "NICK C\r\nUSER carol 0 * :Carol\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&b, " 001 B ", 200);
    try recvUntil(&c, " 001 C ", 200);

    b.reset();
    try writeAllFd(fd_b, "METADATA * SET country DE\r\n");
    try recvUntil(&b, " 762 B ", 200);

    try writeAllFd(fd_a, "JOIN #geo\r\n");
    try recvUntil(&a, " 366 A #geo ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #geo +b $g:DE\r\n");
    try recvUntil(&a, "MODE #geo +b $g:DE", 200);

    b.reset();
    try writeAllFd(fd_b, "JOIN #geo\r\n");
    try recvUntil(&b, " 474 B #geo ", 200);

    c.reset();
    try writeAllFd(fd_c, "JOIN #geo\r\n");
    try recvUntil(&c, " 366 C #geo ", 200);
}

test "threaded server: oper-only and admin-only channel join gates" {
    var server = Server.init(std.testing.allocator, multiOperTestConfig(0)) catch |err| switch (err) {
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
    const fd_d = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_d);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };
    var c = LiveClient{ .fd = fd_c };
    var d = LiveClient{ .fd = fd_d };

    try saslPlainPrelude(fd_a, "admin", "onyx");
    try saslPlainPrelude(fd_b, "oper", "onyx");
    try saslPlainPrelude(fd_d, "admin", "onyx");
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try writeAllFd(fd_c, "NICK C\r\nUSER carol 0 * :Carol\r\n");
    try writeAllFd(fd_d, "NICK D\r\nUSER dana 0 * :Dana\r\n");
    try recvUntil(&a, " 381 A ", 200);
    try recvUntil(&b, " 381 B ", 200);
    try recvUntil(&c, " 001 C ", 200);
    try recvUntil(&d, " 381 D ", 200);

    try writeAllFd(fd_c, "JOIN #plain\r\n");
    try recvUntil(&c, " 366 C #plain ", 200);
    c.reset();
    try writeAllFd(fd_c, "MODE #plain +O\r\n");
    try recvUntil(&c, " 481 C ", 200);

    try writeAllFd(fd_a, "JOIN #oa\r\n");
    try recvUntil(&a, " 366 A #oa ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #oa +O\r\n");
    try recvUntil(&a, "MODE #oa +O", 200);
    c.reset();
    try writeAllFd(fd_c, "JOIN #oa\r\n");
    try recvUntil(&c, " 520 C #oa ", 200);
    b.reset();
    try writeAllFd(fd_b, "JOIN #oa\r\n");
    try recvUntil(&b, " 366 B #oa ", 200);

    try writeAllFd(fd_b, "PART #oa\r\n");
    try recvUntil(&b, "PART #oa", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #oa -O+A\r\n");
    try recvUntil(&a, "MODE #oa -O+A", 200);
    b.reset();
    try writeAllFd(fd_b, "JOIN #oa\r\n");
    try recvUntil(&b, " 520 B #oa ", 200);
    d.reset();
    try writeAllFd(fd_d, "JOIN #oa\r\n");
    try recvUntil(&d, " 366 D #oa ", 200);
}

test "threaded server: media user modes block transmit and hide automatic presence" {
    var cfg = multiOperTestConfig(0);
    cfg.media_reactions_max_token_bytes = 4;
    var server = Server.init(std.testing.allocator, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();
    // Logical MEDIA JOIN needs the membership owner. Production main calls
    // start() before runThreaded; UDP stays off in this config.
    server.start();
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

    try saslPlainPrelude(fd_a, "admin", "onyx");
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 381 A ", 200);
    try writeAllFd(fd_b, "CAP REQ :standard-replies\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_a, "JOIN #media\r\n");
    try recvUntil(&a, " 366 A #media ", 200);
    try writeAllFd(fd_b, "JOIN #media\r\n");
    try recvUntil(&b, " 366 B #media ", 200);

    b.reset();
    try writeAllFd(fd_a, "MODE B +M\r\n");
    try recvUntil(&b, "MODE B +M", 200);
    b.reset();
    try writeAllFd(fd_b, "MEDIA JOIN #media voice\r\n");
    try recvUntil(&b, "FAIL MEDIA TX_DENIED", 200);

    b.reset();
    try writeAllFd(fd_a, "MODE B -M\r\n");
    try recvUntil(&b, "MODE B -M", 200);
    try writeAllFd(fd_b, "MODE B +P\r\n");
    try recvUntil(&b, "MODE B +P", 200);
    a.reset();
    try writeAllFd(fd_b, "MEDIA JOIN #media voice\r\n");
    try writeAllFd(fd_a, "PING :media-private\r\n");
    try recvUntil(&a, "PONG onyx.local :media-private", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "MEDIA JOIN #media B voice") == null);

    a.reset();
    try writeAllFd(fd_a, "MEDIA ROSTER #media\r\n");
    try recvUntil(&a, "EVENT A MEDIA ROSTER #media B voice", 200);
    b.reset();
    try writeAllFd(fd_b, "MEDIA REACT #media abcde\r\n");
    try recvUntil(&b, "FAIL MEDIA INVALID_REACTION", 200);

    b.reset();
    try writeAllFd(fd_a, "MODE B +M\r\n");
    try recvUntil(&b, "MODE B +M", 200);
    b.reset();
    try writeAllFd(fd_b, "MEDIA SPEAKING #media voice on\r\n");
    try recvUntil(&b, "FAIL MEDIA TX_DENIED", 200);
    b.reset();
    try writeAllFd(fd_b, "MODE B\r\n");
    try recvUntil(&b, " 221 B :+", 200);
    try std.testing.expect(std.mem.indexOfScalar(u8, b.written(), 'M') != null);
    try std.testing.expect(std.mem.indexOfScalar(u8, b.written(), 'P') != null);
}

test "threaded server: re-handshake detaches superseded attachment and same-nick leave preserves sibling" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, multiOperTestConfig(0)) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const identity = try enrollTestMediaIdentity(&server, "admin", "detach-explicit", 0x73);
    const port = try server.boundPort();
    // Logical MEDIA JOIN needs the membership owner. Production main calls
    // start() before runThreaded; UDP stays off in this config.
    server.start();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_one = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_one);
    const fd_two = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_two);
    var one = LiveClient{ .fd = fd_one };
    var two = LiveClient{ .fd = fd_two };

    try saslPlainPrelude(fd_one, "admin", "onyx");
    try writeAllFd(fd_one, "NICK kain\r\nUSER one 0 * :Kain One\r\n");
    try recvUntil(&one, " 001 kain ", 200);
    try saslPlainPrelude(fd_two, "admin", "onyx");
    try writeAllFd(fd_two, "NICK kain\r\nUSER two 0 * :Kain Two\r\n");
    try recvUntil(&two, " 001 kain ", 200);
    try std.testing.expect(std.mem.indexOf(u8, two.written(), " 433 ") == null);

    try writeAllFd(fd_one, "JOIN #media\r\n");
    try recvUntil(&one, " 366 kain #media ", 200);
    try writeAllFd(fd_two, "JOIN #media\r\n");
    try recvUntil(&two, " 366 kain #media ", 200);

    try writeAllFd(fd_one, "MEDIA JOIN #media voice\r\n");
    try recvUntil(&one, "MEDIA JOIN #media kain voice", 200);
    one.reset();
    two.reset();
    try writeAllFd(fd_two, "MEDIA JOIN #media voice\r\n");
    try writeAllFd(fd_two, "PING :second-media-join\r\n");
    try recvUntil(&two, "PONG onyx.local :second-media-join", 200);
    try std.testing.expect(std.mem.indexOf(u8, two.written(), "FAIL MEDIA") == null);

    const attachment_one: [Server.media_e2ee_attachment_bytes]u8 = @splat(0x11);
    const attachment_two: [Server.media_e2ee_attachment_bytes]u8 = @splat(0x22);
    const attachment_replacement: [Server.media_e2ee_attachment_bytes]u8 = @splat(0x33);
    var attachment_one_token_buf: [base64url.encodedLen(Server.media_e2ee_attachment_bytes)]u8 = undefined;
    var attachment_replacement_token_buf: [base64url.encodedLen(Server.media_e2ee_attachment_bytes)]u8 = undefined;
    const attachment_one_token = try base64url.encode(&attachment_one_token_buf, &attachment_one);
    const attachment_replacement_token = try base64url.encode(&attachment_replacement_token_buf, &attachment_replacement);
    var handshake_one_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    var handshake_two_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    var handshake_replacement_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    const handshake_one = try encodeTestMediaHandshake(&handshake_one_buf, attachment_one, identity, "#media");
    const handshake_two = try encodeTestMediaHandshake(&handshake_two_buf, attachment_two, identity, "#media");
    const handshake_replacement = try encodeTestMediaHandshake(&handshake_replacement_buf, attachment_replacement, identity, "#media");
    var command_buf: [512]u8 = undefined;

    one.reset();
    try writeAllFd(fd_one, try std.fmt.bufPrint(&command_buf, "MEDIA E2EE-HANDSHAKE #media :{s}\r\n", .{handshake_one}));
    try writeAllFd(fd_one, "PING :handshake-one\r\n");
    try recvUntil(&one, "PONG onyx.local :handshake-one", 200);
    try std.testing.expect(std.mem.indexOf(u8, one.written(), "FAIL MEDIA") == null);
    two.reset();
    try writeAllFd(fd_two, try std.fmt.bufPrint(&command_buf, "MEDIA E2EE-HANDSHAKE #media :{s}\r\n", .{handshake_two}));
    try writeAllFd(fd_two, "PING :handshake-two\r\n");
    try recvUntil(&two, "PONG onyx.local :handshake-two", 200);
    try std.testing.expect(std.mem.indexOf(u8, two.written(), "FAIL MEDIA") == null);

    // An enrolled key is not enough: corrupting its transcript signature must
    // neither publish B nor detach the already-bound A. A zero attachment is
    // likewise rejected before any lifecycle mutation.
    var invalid_signature_raw: [Server.media_e2ee_handshake_v2_bytes]u8 = undefined;
    try std.base64.standard.Decoder.decode(&invalid_signature_raw, handshake_replacement);
    invalid_signature_raw[invalid_signature_raw.len - 1] ^= 0x01;
    var invalid_signature_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    const invalid_signature = std.base64.standard.Encoder.encode(&invalid_signature_buf, &invalid_signature_raw);
    one.reset();
    two.reset();
    try writeAllFd(fd_one, try std.fmt.bufPrint(&command_buf, "MEDIA E2EE-HANDSHAKE #media :{s}\r\n", .{invalid_signature}));
    try recvUntil(&one, "FAIL MEDIA BAD_E2EE_HANDSHAKE", 200);
    try writeAllFd(fd_two, "PING :invalid-signature-barrier\r\n");
    try recvUntil(&two, "PONG onyx.local :invalid-signature-barrier", 200);
    try std.testing.expect(std.mem.indexOf(u8, two.written(), "MEDIA E2EE-DETACH #media kain") == null);
    try std.testing.expect(std.mem.indexOf(u8, two.written(), invalid_signature) == null);

    var zero_attachment_raw = invalid_signature_raw;
    @memset(zero_attachment_raw[1..17], 0);
    var zero_attachment_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    const zero_attachment = std.base64.standard.Encoder.encode(&zero_attachment_buf, &zero_attachment_raw);
    one.reset();
    two.reset();
    try writeAllFd(fd_one, try std.fmt.bufPrint(&command_buf, "MEDIA E2EE-HANDSHAKE #media :{s}\r\n", .{zero_attachment}));
    try recvUntil(&one, "FAIL MEDIA BAD_E2EE_HANDSHAKE", 200);
    try writeAllFd(fd_two, "PING :zero-attachment-barrier\r\n");
    try recvUntil(&two, "PONG onyx.local :zero-attachment-barrier", 200);
    try std.testing.expect(std.mem.indexOf(u8, two.written(), "MEDIA E2EE-DETACH #media kain") == null);
    try std.testing.expect(std.mem.indexOf(u8, two.written(), zero_attachment) == null);

    // Refreshing the same physical attachment republishes its handshake without
    // retiring it. Replacing A with B must then retire exact A before B appears.
    two.reset();
    try writeAllFd(fd_one, try std.fmt.bufPrint(&command_buf, "MEDIA E2EE-HANDSHAKE #media :{s}\r\n", .{handshake_one}));
    var refresh_needle_buf: [512]u8 = undefined;
    const refresh_needle = try std.fmt.bufPrint(&refresh_needle_buf, "MEDIA E2EE-HANDSHAKE #media kain :{s}", .{handshake_one});
    try recvUntil(&two, refresh_needle, 200);
    var detach_one_needle_buf: [128]u8 = undefined;
    const detach_one_needle = try std.fmt.bufPrint(&detach_one_needle_buf, "MEDIA E2EE-DETACH #media kain {s}", .{attachment_one_token});
    try std.testing.expect(std.mem.indexOf(u8, two.written(), detach_one_needle) == null);

    two.reset();
    try writeAllFd(fd_one, try std.fmt.bufPrint(&command_buf, "MEDIA E2EE-HANDSHAKE #media :{s}\r\n", .{handshake_replacement}));
    var replacement_needle_buf: [512]u8 = undefined;
    const replacement_needle = try std.fmt.bufPrint(&replacement_needle_buf, "MEDIA E2EE-HANDSHAKE #media kain :{s}", .{handshake_replacement});
    try recvUntil(&two, replacement_needle, 200);
    const detach_index = std.mem.indexOf(u8, two.written(), detach_one_needle) orelse return error.TestUnexpectedResult;
    const replacement_index = std.mem.indexOf(u8, two.written(), replacement_needle) orelse return error.TestUnexpectedResult;
    try std.testing.expect(detach_index < replacement_index);

    // The detach event is server authority. A client cannot synthesize one.
    two.reset();
    try writeAllFd(fd_two, try std.fmt.bufPrint(&command_buf, "MEDIA E2EE-DETACH #media {s}\r\n", .{attachment_one_token}));
    try recvUntil(&two, "FAIL MEDIA INVALID_SUBCOMMAND", 200);

    // Leaving one transport must remove only that physical publisher. The
    // nick-level room participant stays live, its exact crypto attachment is
    // retired, and no identity-wide LEAVE leaks.
    one.reset();
    two.reset();
    try writeAllFd(fd_one, "MEDIA LEAVE #media\r\n");
    var detach_needle_buf: [128]u8 = undefined;
    const detach_needle = try std.fmt.bufPrint(&detach_needle_buf, "MEDIA E2EE-DETACH #media kain {s}", .{attachment_replacement_token});
    try recvUntil(&two, detach_needle, 200);
    try writeAllFd(fd_two, "MEDIA ROSTER #media\r\n");
    try recvUntil(&two, "MEDIA ROSTER #media kain voice", 200);
    try recvUntil(&two, "MEDIA ROSTER-END #media", 200);
    try std.testing.expect(std.mem.indexOf(u8, two.written(), "MEDIA LEAVE #media kain") == null);

    two.reset();
    try writeAllFd(fd_two, "MEDIA SPEAKING #media voice on\r\n");
    try recvUntil(&two, "MEDIA SPEAKING #media kain voice", 200);
    try std.testing.expect(std.mem.indexOf(u8, two.written(), "FAIL MEDIA") == null);

    // The final physical attachment is the identity-wide lifecycle edge.
    one.reset();
    try writeAllFd(fd_two, "MEDIA LEAVE #media\r\n");
    try recvUntil(&one, "MEDIA LEAVE #media kain", 200);
}

test "threaded server: same-nick disconnect detaches crypto attachment before final leave" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, multiOperTestConfig(0)) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const identity = try enrollTestMediaIdentity(&server, "admin", "detach-disconnect", 0x74);
    const port = try server.boundPort();
    // Logical MEDIA JOIN needs the membership owner. Production main calls
    // start() before runThreaded; UDP stays off in this config.
    server.start();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_one = connectLoopback(port) catch return error.SkipZigTest;
    var one_open = true;
    defer if (one_open) closeFd(fd_one);
    const fd_two = connectLoopback(port) catch return error.SkipZigTest;
    var two_open = true;
    defer if (two_open) closeFd(fd_two);
    const fd_watcher = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_watcher);
    var one = LiveClient{ .fd = fd_one };
    var two = LiveClient{ .fd = fd_two };
    var watcher = LiveClient{ .fd = fd_watcher };

    try saslPlainPrelude(fd_one, "admin", "onyx");
    try writeAllFd(fd_one, "NICK kain\r\nUSER one 0 * :Kain One\r\n");
    try recvUntil(&one, " 001 kain ", 200);
    try saslPlainPrelude(fd_two, "admin", "onyx");
    try writeAllFd(fd_two, "NICK kain\r\nUSER two 0 * :Kain Two\r\n");
    try recvUntil(&two, " 001 kain ", 200);
    try saslPlainPrelude(fd_watcher, "oper", "onyx");
    try writeAllFd(fd_watcher, "NICK Watcher\r\nUSER watcher 0 * :Watcher\r\n");
    try recvUntil(&watcher, " 001 Watcher ", 200);

    try writeAllFd(fd_one, "JOIN #media\r\n");
    try recvUntil(&one, " 366 kain #media ", 200);
    try writeAllFd(fd_two, "JOIN #media\r\n");
    try recvUntil(&two, " 366 kain #media ", 200);
    try writeAllFd(fd_watcher, "JOIN #media\r\n");
    try recvUntil(&watcher, " 366 Watcher #media ", 200);
    try writeAllFd(fd_one, "MEDIA JOIN #media voice\r\n");
    try recvUntil(&one, "MEDIA JOIN #media kain voice", 200);
    try writeAllFd(fd_two, "MEDIA JOIN #media voice\r\n");
    try writeAllFd(fd_two, "PING :disconnect-media-join\r\n");
    try recvUntil(&two, "PONG onyx.local :disconnect-media-join", 200);

    const attachment_one: [Server.media_e2ee_attachment_bytes]u8 = @splat(0x33);
    const attachment_two: [Server.media_e2ee_attachment_bytes]u8 = @splat(0x44);
    var attachment_one_token_buf: [base64url.encodedLen(Server.media_e2ee_attachment_bytes)]u8 = undefined;
    var attachment_two_token_buf: [base64url.encodedLen(Server.media_e2ee_attachment_bytes)]u8 = undefined;
    const attachment_one_token = try base64url.encode(&attachment_one_token_buf, &attachment_one);
    const attachment_two_token = try base64url.encode(&attachment_two_token_buf, &attachment_two);
    var handshake_one_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    var handshake_two_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    const handshake_one = try encodeTestMediaHandshake(&handshake_one_buf, attachment_one, identity, "#media");
    const handshake_two = try encodeTestMediaHandshake(&handshake_two_buf, attachment_two, identity, "#media");
    var command_buf: [512]u8 = undefined;
    one.reset();
    try writeAllFd(fd_one, try std.fmt.bufPrint(&command_buf, "MEDIA E2EE-HANDSHAKE #media :{s}\r\n", .{handshake_one}));
    try writeAllFd(fd_one, "PING :disconnect-handshake-one\r\n");
    try recvUntil(&one, "PONG onyx.local :disconnect-handshake-one", 200);
    two.reset();
    try writeAllFd(fd_two, try std.fmt.bufPrint(&command_buf, "MEDIA E2EE-HANDSHAKE #media :{s}\r\n", .{handshake_two}));
    try writeAllFd(fd_two, "PING :disconnect-handshake-two\r\n");
    try recvUntil(&two, "PONG onyx.local :disconnect-handshake-two", 200);

    // Abrupt retirement of the first socket identifies only its crypto
    // attachment; the sibling stays in the call and no nick-wide LEAVE fires.
    two.reset();
    closeFd(fd_one);
    one_open = false;
    var detach_one_buf: [128]u8 = undefined;
    const detach_one = try std.fmt.bufPrint(&detach_one_buf, "MEDIA E2EE-DETACH #media kain {s}", .{attachment_one_token});
    try recvUntil(&two, detach_one, 200);
    try std.testing.expect(std.mem.indexOf(u8, two.written(), "MEDIA LEAVE #media kain") == null);
    try writeAllFd(fd_two, "MEDIA ROSTER #media\r\n");
    try recvUntil(&two, "MEDIA ROSTER #media kain voice", 200);

    // Once the surviving socket disconnects, the observer sees the existing
    // nick-wide LEAVE. There is no attachment detach for the final publisher.
    watcher.reset();
    closeFd(fd_two);
    two_open = false;
    try recvUntil(&watcher, "MEDIA LEAVE #media kain", 200);
    var detach_two_buf: [128]u8 = undefined;
    const detach_two = try std.fmt.bufPrint(&detach_two_buf, "MEDIA E2EE-DETACH #media kain {s}", .{attachment_two_token});
    try std.testing.expect(std.mem.indexOf(u8, watcher.written(), detach_two) == null);
}

test "threaded server: PART and KICK retire physical media before channel membership" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = createTestServer(std.testing.allocator, multiOperTestConfig(0)) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        std.testing.allocator.destroy(server);
    }
    const identity = try enrollTestMediaIdentity(server, "admin", "membership-retire", 0x75);
    const port = try server.boundPort();
    // Logical MEDIA JOIN needs the membership owner. Production main calls
    // start() before runThreaded; UDP stays off in this config.
    server.start();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_one = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_one);
    const fd_two = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_two);
    const fd_watcher = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_watcher);
    var one = LiveClient{ .fd = fd_one };
    var two = LiveClient{ .fd = fd_two };
    var watcher = LiveClient{ .fd = fd_watcher };

    try saslPlainPrelude(fd_one, "admin", "onyx");
    try writeAllFd(fd_one, "NICK kain\r\nUSER one 0 * :Kain One\r\n");
    try recvUntil(&one, " 001 kain ", 200);
    try saslPlainPrelude(fd_two, "admin", "onyx");
    try writeAllFd(fd_two, "NICK kain\r\nUSER two 0 * :Kain Two\r\n");
    try recvUntil(&two, " 001 kain ", 200);
    try saslPlainPrelude(fd_watcher, "oper", "onyx");
    try writeAllFd(fd_watcher, "NICK Watcher\r\nUSER watcher 0 * :Watcher\r\n");
    try recvUntil(&watcher, " 001 Watcher ", 200);

    // Self-PART: the first physical attachment detaches while the same-nick
    // sibling remains; the sibling's final PART emits the nick-wide LEAVE.
    try writeAllFd(fd_one, "JOIN #part-media\r\n");
    try recvUntil(&one, " 366 kain #part-media ", 200);
    try writeAllFd(fd_two, "JOIN #part-media\r\n");
    try recvUntil(&two, " 366 kain #part-media ", 200);
    try writeAllFd(fd_watcher, "JOIN #part-media\r\n");
    try recvUntil(&watcher, " 366 Watcher #part-media ", 200);
    try writeAllFd(fd_one, "MEDIA JOIN #part-media voice\r\n");
    try recvUntil(&one, "MEDIA JOIN #part-media kain voice", 200);
    try writeAllFd(fd_two, "MEDIA JOIN #part-media voice\r\nPING :part-media-two\r\n");
    try recvUntil(&two, "PONG onyx.local :part-media-two", 200);

    const part_one_attachment: [Server.media_e2ee_attachment_bytes]u8 = @splat(0x51);
    const part_two_attachment: [Server.media_e2ee_attachment_bytes]u8 = @splat(0x52);
    var part_one_token_buf: [base64url.encodedLen(Server.media_e2ee_attachment_bytes)]u8 = undefined;
    const part_one_token = try base64url.encode(&part_one_token_buf, &part_one_attachment);
    var part_one_hs_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    var part_two_hs_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    const part_one_hs = try encodeTestMediaHandshake(&part_one_hs_buf, part_one_attachment, identity, "#part-media");
    const part_two_hs = try encodeTestMediaHandshake(&part_two_hs_buf, part_two_attachment, identity, "#part-media");
    try sendTestMediaHandshake(fd_one, &one, "#part-media", part_one_hs, "part-handshake-one");
    try sendTestMediaHandshake(fd_two, &two, "#part-media", part_two_hs, "part-handshake-two");

    two.reset();
    try writeAllFd(fd_one, "PART #part-media :device part\r\n");
    var part_detach_buf: [160]u8 = undefined;
    const part_detach = try std.fmt.bufPrint(&part_detach_buf, "MEDIA E2EE-DETACH #part-media kain {s}", .{part_one_token});
    try recvUntil(&two, part_detach, 200);
    try std.testing.expect(std.mem.indexOf(u8, two.written(), "MEDIA LEAVE #part-media kain") == null);
    watcher.reset();
    try writeAllFd(fd_two, "PART #part-media :last device\r\n");
    try recvUntil(&watcher, "MEDIA LEAVE #part-media kain", 200);

    // KICK with a same-nick survivor retires only the selected physical target.
    try writeAllFd(fd_one, "JOIN #kick-media\r\n");
    try recvUntil(&one, " 366 kain #kick-media ", 200);
    try writeAllFd(fd_two, "JOIN #kick-media\r\n");
    try recvUntil(&two, " 366 kain #kick-media ", 200);
    try writeAllFd(fd_watcher, "JOIN #kick-media\r\n");
    try recvUntil(&watcher, " 366 Watcher #kick-media ", 200);
    try writeAllFd(fd_one, "MODE #kick-media +o Watcher\r\n");
    try recvUntil(&watcher, "MODE #kick-media +o Watcher", 200);
    try writeAllFd(fd_one, "MEDIA JOIN #kick-media voice\r\n");
    try recvUntil(&one, "MEDIA JOIN #kick-media kain voice", 200);
    try writeAllFd(fd_two, "MEDIA JOIN #kick-media voice\r\nPING :kick-media-two\r\n");
    try recvUntil(&two, "PONG onyx.local :kick-media-two", 200);

    const kick_one_attachment: [Server.media_e2ee_attachment_bytes]u8 = @splat(0x61);
    const kick_two_attachment: [Server.media_e2ee_attachment_bytes]u8 = @splat(0x62);
    var kick_one_token_buf: [base64url.encodedLen(Server.media_e2ee_attachment_bytes)]u8 = undefined;
    const kick_one_token = try base64url.encode(&kick_one_token_buf, &kick_one_attachment);
    var kick_one_hs_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    var kick_two_hs_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    const kick_one_hs = try encodeTestMediaHandshake(&kick_one_hs_buf, kick_one_attachment, identity, "#kick-media");
    const kick_two_hs = try encodeTestMediaHandshake(&kick_two_hs_buf, kick_two_attachment, identity, "#kick-media");
    try sendTestMediaHandshake(fd_one, &one, "#kick-media", kick_one_hs, "kick-handshake-one");
    try sendTestMediaHandshake(fd_two, &two, "#kick-media", kick_two_hs, "kick-handshake-two");

    two.reset();
    try writeAllFd(fd_watcher, "KICK #kick-media kain :device kick\r\n");
    var kick_detach_buf: [160]u8 = undefined;
    const kick_detach = try std.fmt.bufPrint(&kick_detach_buf, "MEDIA E2EE-DETACH #kick-media kain {s}", .{kick_one_token});
    try recvUntil(&two, kick_detach, 200);
    try std.testing.expect(std.mem.indexOf(u8, two.written(), "MEDIA LEAVE #kick-media kain") == null);

    // A separate final-target KICK retains the existing nick-wide LEAVE edge.
    try writeAllFd(fd_one, "JOIN #kick-final\r\n");
    try recvUntil(&one, " 366 kain #kick-final ", 200);
    try writeAllFd(fd_watcher, "JOIN #kick-final\r\n");
    try recvUntil(&watcher, " 366 Watcher #kick-final ", 200);
    try writeAllFd(fd_one, "MODE #kick-final +o Watcher\r\n");
    try recvUntil(&watcher, "MODE #kick-final +o Watcher", 200);
    try writeAllFd(fd_one, "MEDIA JOIN #kick-final voice\r\n");
    try recvUntil(&one, "MEDIA JOIN #kick-final kain voice", 200);
    watcher.reset();
    try writeAllFd(fd_watcher, "KICK #kick-final kain :final kick\r\n");
    try recvUntil(&watcher, "MEDIA LEAVE #kick-final kain", 200);
}

test "threaded server: mid-call NICK retires old media authority before identity mutation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, multiOperTestConfig(0)) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const identity = try enrollTestMediaIdentity(&server, "admin", "nick-retire", 0x76);
    const port = try server.boundPort();
    // Logical MEDIA JOIN needs the membership owner. Production main calls
    // start() before runThreaded; UDP stays off in this config.
    server.start();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_one = connectLoopback(port) catch return error.SkipZigTest;
    var one_open = true;
    defer if (one_open) closeFd(fd_one);
    const fd_two = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_two);
    const fd_watcher = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_watcher);
    var one = LiveClient{ .fd = fd_one };
    var two = LiveClient{ .fd = fd_two };
    var watcher = LiveClient{ .fd = fd_watcher };

    try saslPlainPrelude(fd_one, "admin", "onyx");
    try writeAllFd(fd_one, "NICK kain\r\nUSER one 0 * :Kain One\r\n");
    try recvUntil(&one, " 001 kain ", 200);
    try saslPlainPrelude(fd_two, "admin", "onyx");
    try writeAllFd(fd_two, "NICK kain\r\nUSER two 0 * :Kain Two\r\n");
    try recvUntil(&two, " 001 kain ", 200);
    try saslPlainPrelude(fd_watcher, "oper", "onyx");
    try writeAllFd(fd_watcher, "NICK Watcher\r\nUSER watcher 0 * :Watcher\r\n");
    try recvUntil(&watcher, " 001 Watcher ", 200);
    try writeAllFd(fd_one, "JOIN #nick-media\r\n");
    try recvUntil(&one, " 366 kain #nick-media ", 200);
    try writeAllFd(fd_two, "JOIN #nick-media\r\n");
    try recvUntil(&two, " 366 kain #nick-media ", 200);
    try writeAllFd(fd_watcher, "JOIN #nick-media\r\n");
    try recvUntil(&watcher, " 366 Watcher #nick-media ", 200);
    try writeAllFd(fd_one, "MEDIA JOIN #nick-media voice\r\n");
    try recvUntil(&one, "MEDIA JOIN #nick-media kain voice", 200);
    try writeAllFd(fd_two, "MEDIA JOIN #nick-media voice\r\nPING :nick-media-two\r\n");
    try recvUntil(&two, "PONG onyx.local :nick-media-two", 200);

    const attachment_one: [Server.media_e2ee_attachment_bytes]u8 = @splat(0x71);
    const attachment_two: [Server.media_e2ee_attachment_bytes]u8 = @splat(0x72);
    var attachment_one_token_buf: [base64url.encodedLen(Server.media_e2ee_attachment_bytes)]u8 = undefined;
    const attachment_one_token = try base64url.encode(&attachment_one_token_buf, &attachment_one);
    var handshake_one_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    var handshake_two_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    const handshake_one = try encodeTestMediaHandshake(&handshake_one_buf, attachment_one, identity, "#nick-media");
    const handshake_two = try encodeTestMediaHandshake(&handshake_two_buf, attachment_two, identity, "#nick-media");
    try sendTestMediaHandshake(fd_one, &one, "#nick-media", handshake_one, "nick-handshake-one");
    try sendTestMediaHandshake(fd_two, &two, "#nick-media", handshake_two, "nick-handshake-two");

    // NICK first retires the physical old-nick publisher. The independent kain
    // sibling stays live, so peers receive exact attachment retirement, not a
    // nick-wide LEAVE.
    two.reset();
    try writeAllFd(fd_one, "NICK NewKain\r\n");
    var detach_buf: [160]u8 = undefined;
    const detach = try std.fmt.bufPrint(&detach_buf, "MEDIA E2EE-DETACH #nick-media kain {s}", .{attachment_one_token});
    try recvUntil(&two, detach, 200);
    try std.testing.expect(std.mem.indexOf(u8, two.written(), "MEDIA LEAVE #nick-media kain") == null);

    // Old publishing authority is gone under NewKain. Both media membership and
    // the E2EE attachment must be re-established; neither old state is inherited.
    one.reset();
    try writeAllFd(fd_one, "MEDIA SPEAKING #nick-media voice on\r\n");
    try recvUntil(&one, "FAIL MEDIA NOT_PUBLISHING", 200);
    one.reset();
    var command_buf: [768]u8 = undefined;
    try writeAllFd(fd_one, try std.fmt.bufPrint(&command_buf, "MEDIA E2EE-HANDSHAKE #nick-media :{s}\r\n", .{handshake_one}));
    try recvUntil(&one, "FAIL MEDIA NOT_IN_CALL", 200);
    try writeAllFd(fd_one, "MEDIA JOIN #nick-media voice\r\n");
    try recvUntil(&one, "MEDIA JOIN #nick-media NewKain voice", 200);
    // The old binding was cleared: only this newly submitted post-JOIN
    // handshake re-establishes attachment authority under NewKain.
    try sendTestMediaHandshake(fd_one, &one, "#nick-media", handshake_one, "new-nick-fresh-handshake");

    // Disconnect after the rename retires only the newly joined NewKain media
    // participant. It must not repeat old kain's attachment detach.
    watcher.reset();
    two.reset();
    closeFd(fd_one);
    one_open = false;
    try recvUntil(&watcher, "MEDIA LEAVE #nick-media NewKain", 200);
    try writeAllFd(fd_two, "PING :post-newnick-disconnect\r\n");
    try recvUntil(&two, "PONG onyx.local :post-newnick-disconnect", 1000);
    try std.testing.expect(std.mem.indexOf(u8, two.written(), detach) == null);
    watcher.reset();
    try writeAllFd(fd_two, "MEDIA LEAVE #nick-media\r\n");
    try recvUntil(&watcher, "MEDIA LEAVE #nick-media kain", 200);
}

test "threaded server: account logout and replacement retire old physical media authority" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-media-account-transition.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("bob", "correcthorse", &scratch);

    var cfg = multiOperTestConfig(0);
    cfg.account_services = &services;
    const server = createTestServer(std.testing.allocator, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        std.testing.allocator.destroy(server);
    }
    const admin_identity = try enrollTestMediaIdentity(server, "admin", "account-old", 0x77);
    const bob_identity = try enrollTestMediaIdentity(server, "bob", "account-new", 0x78);
    const port = try server.boundPort();
    // Logical MEDIA JOIN needs the membership owner. Production main calls
    // start() before runThreaded; UDP stays off in this config.
    server.start();

    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_logout = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_logout);
    const fd_logout_sibling = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_logout_sibling);
    const fd_switch = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_switch);
    const fd_switch_sibling = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_switch_sibling);
    const fd_watcher = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_watcher);
    var logout_client = LiveClient{ .fd = fd_logout };
    var logout_sibling = LiveClient{ .fd = fd_logout_sibling };
    var switch_client = LiveClient{ .fd = fd_switch };
    var switch_sibling = LiveClient{ .fd = fd_switch_sibling };
    var watcher = LiveClient{ .fd = fd_watcher };

    try saslPlainPrelude(fd_logout, "admin", "onyx");
    try writeAllFd(fd_logout, "NICK kain\r\nUSER logout 0 * :Logout Device\r\n");
    try recvUntil(&logout_client, " 001 kain ", 200);
    try saslPlainPrelude(fd_logout_sibling, "admin", "onyx");
    try writeAllFd(fd_logout_sibling, "NICK kain\r\nUSER sibling 0 * :Logout Sibling\r\n");
    try recvUntil(&logout_sibling, " 001 kain ", 200);
    try saslPlainPrelude(fd_switch, "admin", "onyx");
    try writeAllFd(fd_switch, "NICK Switch\r\nUSER switch 0 * :Switch Device\r\n");
    try recvUntil(&switch_client, " 001 Switch ", 200);
    try saslPlainPrelude(fd_switch_sibling, "admin", "onyx");
    try writeAllFd(fd_switch_sibling, "NICK Switch\r\nUSER sibling 0 * :Switch Sibling\r\n");
    try recvUntil(&switch_sibling, " 001 Switch ", 200);
    try saslPlainPrelude(fd_watcher, "oper", "onyx");
    try writeAllFd(fd_watcher, "NICK Watcher\r\nUSER watcher 0 * :Watcher\r\n");
    try recvUntil(&watcher, " 001 Watcher ", 200);

    // LOGOUT retires only this physical admin attachment while the independent
    // same-nick admin sibling remains live.
    inline for (.{ fd_logout, fd_logout_sibling, fd_watcher }) |fd| try writeAllFd(fd, "JOIN #logout-media\r\n");
    try recvUntil(&logout_client, " 366 kain #logout-media ", 200);
    try recvUntil(&logout_sibling, " 366 kain #logout-media ", 200);
    try recvUntil(&watcher, " 366 Watcher #logout-media ", 200);
    try writeAllFd(fd_logout, "MEDIA JOIN #logout-media voice\r\n");
    try recvUntil(&logout_client, "MEDIA JOIN #logout-media kain voice", 200);
    try writeAllFd(fd_logout_sibling, "MEDIA JOIN #logout-media voice\r\nPING :logout-sibling-join\r\n");
    try recvUntil(&logout_sibling, "PONG onyx.local :logout-sibling-join", 200);
    const logout_attachment: [Server.media_e2ee_attachment_bytes]u8 = @splat(0x81);
    const logout_sibling_attachment: [Server.media_e2ee_attachment_bytes]u8 = @splat(0x82);
    var logout_token_buf: [base64url.encodedLen(Server.media_e2ee_attachment_bytes)]u8 = undefined;
    const logout_token = try base64url.encode(&logout_token_buf, &logout_attachment);
    var logout_hs_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    var logout_sibling_hs_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    const logout_hs = try encodeTestMediaHandshake(&logout_hs_buf, logout_attachment, admin_identity, "#logout-media");
    const logout_sibling_hs = try encodeTestMediaHandshake(&logout_sibling_hs_buf, logout_sibling_attachment, admin_identity, "#logout-media");
    try sendTestMediaHandshake(fd_logout, &logout_client, "#logout-media", logout_hs, "logout-handshake");
    try sendTestMediaHandshake(fd_logout_sibling, &logout_sibling, "#logout-media", logout_sibling_hs, "logout-sibling-handshake");

    logout_sibling.reset();
    try writeAllFd(fd_logout, "LOGOUT\r\n");
    var logout_detach_buf: [160]u8 = undefined;
    const logout_detach = try std.fmt.bufPrint(&logout_detach_buf, "MEDIA E2EE-DETACH #logout-media kain {s}", .{logout_token});
    try recvUntil(&logout_sibling, logout_detach, 200);
    try std.testing.expect(std.mem.indexOf(u8, logout_sibling.written(), "MEDIA LEAVE #logout-media kain") == null);
    logout_client.reset();
    var command_buf: [768]u8 = undefined;
    try writeAllFd(fd_logout, try std.fmt.bufPrint(&command_buf, "MEDIA E2EE-HANDSHAKE #logout-media :{s}\r\n", .{logout_hs}));
    try recvUntil(&logout_client, "FAIL MEDIA AUTH_REQUIRED", 200);
    watcher.reset();
    try writeAllFd(fd_logout_sibling, "MEDIA LEAVE #logout-media\r\n");
    try recvUntil(&watcher, "MEDIA LEAVE #logout-media kain", 200);

    // Failed A->B authentication leaves media untouched; successful replacement
    // retires exact A and requires a fresh JOIN plus B handshake.
    inline for (.{ fd_switch, fd_switch_sibling, fd_watcher }) |fd| try writeAllFd(fd, "JOIN #switch-media\r\n");
    try recvUntil(&switch_client, " 366 Switch #switch-media ", 200);
    try recvUntil(&switch_sibling, " 366 Switch #switch-media ", 200);
    try recvUntil(&watcher, " 366 Watcher #switch-media ", 200);
    try writeAllFd(fd_switch, "MEDIA JOIN #switch-media voice\r\n");
    try recvUntil(&switch_client, "MEDIA JOIN #switch-media Switch voice", 1000);
    try writeAllFd(fd_switch_sibling, "MEDIA JOIN #switch-media voice\r\nPING :switch-sibling-join\r\n");
    try recvUntil(&switch_sibling, "PONG onyx.local :switch-sibling-join", 200);
    const switch_attachment: [Server.media_e2ee_attachment_bytes]u8 = @splat(0x91);
    const switch_sibling_attachment: [Server.media_e2ee_attachment_bytes]u8 = @splat(0x92);
    const bob_attachment: [Server.media_e2ee_attachment_bytes]u8 = @splat(0x93);
    var switch_token_buf: [base64url.encodedLen(Server.media_e2ee_attachment_bytes)]u8 = undefined;
    const switch_token = try base64url.encode(&switch_token_buf, &switch_attachment);
    var switch_hs_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    var switch_sibling_hs_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    var bob_hs_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    const switch_hs = try encodeTestMediaHandshake(&switch_hs_buf, switch_attachment, admin_identity, "#switch-media");
    const switch_sibling_hs = try encodeTestMediaHandshake(&switch_sibling_hs_buf, switch_sibling_attachment, admin_identity, "#switch-media");
    const bob_hs = try encodeTestMediaHandshake(&bob_hs_buf, bob_attachment, bob_identity, "#switch-media");
    try sendTestMediaHandshake(fd_switch, &switch_client, "#switch-media", switch_hs, "switch-handshake");
    try sendTestMediaHandshake(fd_switch_sibling, &switch_sibling, "#switch-media", switch_sibling_hs, "switch-sibling-handshake");

    switch_sibling.reset();
    try writeAllFd(fd_switch, "IDENTIFY bob wrong-password\r\n");
    try recvUntil(&switch_client, "Invalid account, password, or authentication code", 200);
    try writeAllFd(fd_switch, try std.fmt.bufPrint(&command_buf, "MEDIA E2EE-HANDSHAKE #switch-media :{s}\r\n", .{switch_hs}));
    try recvUntil(&switch_sibling, "MEDIA E2EE-HANDSHAKE #switch-media Switch", 200);
    try std.testing.expect(std.mem.indexOf(u8, switch_sibling.written(), "MEDIA E2EE-DETACH #switch-media Switch") == null);

    switch_sibling.reset();
    try writeAllFd(fd_switch, "IDENTIFY bob correcthorse\r\n");
    var switch_detach_buf: [160]u8 = undefined;
    const switch_detach = try std.fmt.bufPrint(&switch_detach_buf, "MEDIA E2EE-DETACH #switch-media Switch {s}", .{switch_token});
    try recvUntil(&switch_sibling, switch_detach, 200);
    try std.testing.expect(std.mem.indexOf(u8, switch_sibling.written(), "MEDIA LEAVE #switch-media Switch") == null);
    switch_client.reset();
    try writeAllFd(fd_switch, try std.fmt.bufPrint(&command_buf, "MEDIA E2EE-HANDSHAKE #switch-media :{s}\r\n", .{bob_hs}));
    try recvUntil(&switch_client, "FAIL MEDIA NOT_IN_CALL", 200);
    try writeAllFd(fd_switch, "MEDIA JOIN #switch-media voice\r\n");
    try writeAllFd(fd_switch, "PING :bob-fresh-join\r\n");
    try recvUntil(&switch_client, "PONG onyx.local :bob-fresh-join", 1000);
    try sendTestMediaHandshake(fd_switch, &switch_client, "#switch-media", bob_hs, "bob-fresh-handshake");

    // A same-account refresh is not an authority transition and must not detach B.
    switch_sibling.reset();
    try writeAllFd(fd_switch, "IDENTIFY bob correcthorse\r\n");
    try recvUntil(&switch_client, "You are now identified as bob", 200);
    try writeAllFd(fd_switch, "PING :same-account-refresh\r\n");
    try recvUntil(&switch_client, "PONG onyx.local :same-account-refresh", 200);
    try std.testing.expect(std.mem.indexOf(u8, switch_sibling.written(), "MEDIA E2EE-DETACH #switch-media Switch") == null);
}

test "threaded server: authenticated call participants relay bounded opaque E2EE signaling" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, multiOperTestConfig(0)) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const Ed25519 = std.crypto.sign.Ed25519;
    const enrolled_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x71)));
    const enrolled_public = enrolled_kp.public_key.toBytes();
    const enrolled_public_hex = std.fmt.bytesToHex(enrolled_public, .lower);
    var identity_transcript_buf: [account_identity.max_transcript_len]u8 = undefined;
    const identity_transcript = account_identity.transcript("admin", "media", enrolled_public, &identity_transcript_buf).?;
    const identity_signature = try enrolled_kp.sign(identity_transcript, null);
    const identity_signature_hex = std.fmt.bytesToHex(identity_signature.toBytes(), .lower);
    var identity_value_buf: [account_identity.max_value_len]u8 = undefined;
    const identity_value = account_identity.claimValue(&enrolled_public_hex, &identity_signature_hex, &identity_value_buf).?;
    const identity_entity = ircx_prop_store.Entity{ .kind = .user, .id = "admin" };
    _ = try server.props.setProp(identity_entity, "identity.key.media", identity_value, .{ .id = "admin", .access = .member });
    const port = try server.boundPort();
    // Logical MEDIA JOIN needs the membership owner. Production main calls
    // start() before runThreaded; UDP stays off in this config.
    server.start();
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
    const fd_guest = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_guest);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };
    var guest = LiveClient{ .fd = fd_guest };

    try saslPlainPreludeWithCaps(fd_a, "admin", "onyx", "standard-replies");
    try saslPlainPreludeWithCaps(fd_b, "oper", "onyx", "standard-replies");
    try writeAllFd(fd_guest, "CAP REQ :standard-replies\r\n");
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try writeAllFd(fd_guest, "NICK Guest\r\nUSER guest 0 * :Guest\r\nCAP END\r\n");
    try recvUntil(&a, " 381 A ", 200);
    try recvUntil(&b, " 381 B ", 200);
    try recvUntil(&guest, " 001 Guest ", 200);

    try writeAllFd(fd_a, "JOIN #media\r\nMEDIA JOIN #media voice\r\n");
    try recvUntil(&a, "MEDIA JOIN #media A voice", 200);
    try writeAllFd(fd_b, "JOIN #media\r\nMEDIA JOIN #media voice\r\n");
    try recvUntil(&b, "MEDIA JOIN #media B voice", 200);
    try writeAllFd(fd_guest, "JOIN #media\r\nMEDIA JOIN #media voice\r\n");
    try writeAllFd(fd_guest, "PING :guest-in-call\r\n");
    try recvUntil(&guest, "PONG onyx.local :guest-in-call", 200);

    const wrapped_key = "d3JhcHBlZC1tZWRpYS1ncm91cC1rZXk=";
    var handshake_raw: [Server.media_e2ee_handshake_v2_bytes]u8 = @splat(0x5a);
    handshake_raw[0] = 2;
    @memset(handshake_raw[1..17], 0xa1);
    handshake_raw[17] = 0x04;
    handshake_raw[82] = 0x04;
    @memcpy(handshake_raw[179..211], &enrolled_public);
    var media_transcript_buf: [Server.media_e2ee_handshake_domain.len + client_model.MAX_CHANNEL_NAME_BYTES + 1 + Server.media_e2ee_handshake_unsigned_bytes]u8 = undefined;
    const media_transcript = Server.mediaE2eeHandshakeTranscript("#media", handshake_raw[0..Server.media_e2ee_handshake_unsigned_bytes], &media_transcript_buf).?;
    const media_signature = try enrolled_kp.sign(media_transcript, null);
    const media_signature_bytes = media_signature.toBytes();
    @memcpy(handshake_raw[Server.media_e2ee_handshake_unsigned_bytes..], &media_signature_bytes);
    var handshake_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    const handshake_envelope = std.base64.standard.Encoder.encode(&handshake_buf, &handshake_raw);
    const sender_attachment_raw: [Server.media_e2ee_attachment_bytes]u8 = @splat(0xa1);
    const target_attachment_raw: [Server.media_e2ee_attachment_bytes]u8 = @splat(0xb2);
    const mismatched_sender_raw: [Server.media_e2ee_attachment_bytes]u8 = @splat(0xc3);
    var sender_attachment_buf: [base64url.encodedLen(Server.media_e2ee_attachment_bytes)]u8 = undefined;
    var target_attachment_buf: [base64url.encodedLen(Server.media_e2ee_attachment_bytes)]u8 = undefined;
    var mismatched_sender_buf: [base64url.encodedLen(Server.media_e2ee_attachment_bytes)]u8 = undefined;
    const sender_attachment = try base64url.encode(&sender_attachment_buf, &sender_attachment_raw);
    const target_attachment = try base64url.encode(&target_attachment_buf, &target_attachment_raw);
    const mismatched_sender = try base64url.encode(&mismatched_sender_buf, &mismatched_sender_raw);

    guest.reset();
    var line_buf: [2048]u8 = undefined;
    try writeAllFd(fd_guest, std.fmt.bufPrint(&line_buf, "MEDIA E2EE-HANDSHAKE #media :{s}\r\n", .{handshake_envelope}) catch return error.OutputTooSmall);
    try recvUntil(&guest, "FAIL MEDIA AUTH_REQUIRED", 200);

    a.reset();
    b.reset();
    try writeAllFd(fd_a, std.fmt.bufPrint(&line_buf, "MEDIA E2EE-HANDSHAKE #media :{s}\r\n", .{handshake_envelope}) catch return error.OutputTooSmall);
    try recvUntil(&a, "MEDIA E2EE-HANDSHAKE #media A :", 200);
    try recvUntil(&b, "MEDIA E2EE-HANDSHAKE #media A :", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), handshake_envelope) != null);

    a.reset();
    b.reset();
    try writeAllFd(fd_a, "MEDIA E2EE-HANDSHAKE #media :not-base64!\r\n");
    try recvUntil(&a, "FAIL MEDIA BAD_E2EE_HANDSHAKE", 200);
    try writeAllFd(fd_b, "PING :bad-handshake\r\n");
    try recvUntil(&b, "PONG onyx.local :bad-handshake", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "not-base64!") == null);

    a.reset();
    handshake_raw[0] = 1;
    const bad_version = std.base64.standard.Encoder.encode(&handshake_buf, &handshake_raw);
    try writeAllFd(fd_a, std.fmt.bufPrint(&line_buf, "MEDIA E2EE-HANDSHAKE #media :{s}\r\n", .{bad_version}) catch return error.OutputTooSmall);
    try recvUntil(&a, "FAIL MEDIA BAD_E2EE_HANDSHAKE", 200);

    a.reset();
    handshake_raw[0] = 2;
    handshake_raw[17] = 0x05;
    const bad_static_prefix = std.base64.standard.Encoder.encode(&handshake_buf, &handshake_raw);
    try writeAllFd(fd_a, std.fmt.bufPrint(&line_buf, "MEDIA E2EE-HANDSHAKE #media :{s}\r\n", .{bad_static_prefix}) catch return error.OutputTooSmall);
    try recvUntil(&a, "FAIL MEDIA BAD_E2EE_HANDSHAKE", 200);

    a.reset();
    handshake_raw[17] = 0x04;
    handshake_raw[82] = 0x05;
    const bad_ephemeral_prefix = std.base64.standard.Encoder.encode(&handshake_buf, &handshake_raw);
    try writeAllFd(fd_a, std.fmt.bufPrint(&line_buf, "MEDIA E2EE-HANDSHAKE #media :{s}\r\n", .{bad_ephemeral_prefix}) catch return error.OutputTooSmall);
    try recvUntil(&a, "FAIL MEDIA BAD_E2EE_HANDSHAKE", 200);

    a.reset();
    handshake_raw[82] = 0x04;
    var short_handshake_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes - 1)]u8 = undefined;
    const short_handshake = std.base64.standard.Encoder.encode(&short_handshake_buf, handshake_raw[0 .. handshake_raw.len - 1]);
    try writeAllFd(fd_a, std.fmt.bufPrint(&line_buf, "MEDIA E2EE-HANDSHAKE #media :{s}\r\n", .{short_handshake}) catch return error.OutputTooSmall);
    try recvUntil(&a, "FAIL MEDIA BAD_E2EE_HANDSHAKE", 200);

    a.reset();
    const unregistered_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x72)));
    const unregistered_public = unregistered_kp.public_key.toBytes();
    @memcpy(handshake_raw[179..211], &unregistered_public);
    const unregistered_handshake = std.base64.standard.Encoder.encode(&handshake_buf, &handshake_raw);
    try writeAllFd(fd_a, std.fmt.bufPrint(&line_buf, "MEDIA E2EE-HANDSHAKE #media :{s}\r\n", .{unregistered_handshake}) catch return error.OutputTooSmall);
    try recvUntil(&a, "FAIL MEDIA UNENROLLED_E2EE_IDENTITY", 200);

    a.reset();
    b.reset();
    try writeAllFd(fd_a, std.fmt.bufPrint(&line_buf, "MEDIA E2EE-GROUPKEY #media {s} B {s} 7 :{s}\r\n", .{
        sender_attachment,
        target_attachment,
        wrapped_key,
    }) catch return error.OutputTooSmall);
    var expected_groupkey_buf: [256]u8 = undefined;
    const expected_groupkey = std.fmt.bufPrint(&expected_groupkey_buf, "MEDIA E2EE-GROUPKEY #media A {s} B {s} 7 :", .{
        sender_attachment,
        target_attachment,
    }) catch return error.OutputTooSmall;
    try recvUntil(&b, expected_groupkey, 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), wrapped_key) != null);

    a.reset();
    try writeAllFd(fd_a, std.fmt.bufPrint(&line_buf, "MEDIA E2EE-GROUPKEY #media {s} B {s} 7 :{s}\r\n", .{
        mismatched_sender,
        target_attachment,
        wrapped_key,
    }) catch return error.OutputTooSmall);
    try recvUntil(&a, "FAIL MEDIA BAD_E2EE_SENDER", 200);

    a.reset();
    try writeAllFd(fd_a, std.fmt.bufPrint(&line_buf, "MEDIA E2EE-GROUPKEY #media {s} Missing {s} 7 :{s}\r\n", .{
        sender_attachment,
        target_attachment,
        wrapped_key,
    }) catch return error.OutputTooSmall);
    try recvUntil(&a, "FAIL MEDIA BAD_E2EE_TARGET", 200);

    a.reset();
    try writeAllFd(fd_a, std.fmt.bufPrint(&line_buf, "MEDIA E2EE-GROUPKEY #media {s} B {s} 007 :{s}\r\n", .{
        sender_attachment,
        target_attachment,
        wrapped_key,
    }) catch return error.OutputTooSmall);
    try recvUntil(&a, "FAIL MEDIA BAD_E2EE_GROUPKEY", 200);
}

test "WS media admission binds a valid participant MAC to its own stream and active kind" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;

    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .num_shards = 2,
        .ws_media_relay = true,
        .ws_media_require_mac = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.fabric = reactor_fabric.ReactorFabric.init(server.allocator, server.reactors.len) catch |err| switch (err) {
        error.ReactorWakeUnsupported => return error.SkipZigTest,
        else => return err,
    };
    server_mod.current_reactor = &server.reactors[0];

    const sender_id = try addTestLocalClient(server, "Alice", "alice");
    const receiver_id = try addTestLocalClient(server, "Bob", "bob");
    server_mod.current_reactor = &server.reactors[1];
    const custom_id = try addTestLocalClient(server, "Custom", "custom");
    const text_id = try addTestLocalClient(server, "TextOnly", "text-only");
    const handshake_id = try addTestLocalClient(server, "Handshaking", "handshaking");
    server_mod.current_reactor = &server.reactors[0];
    const sender = server.connFor(sender_id).?;
    const receiver = server.connFor(receiver_id).?;
    const custom = server.connFor(custom_id).?;
    const text_only = server.connFor(text_id).?;
    const handshaking = server.connFor(handshake_id).?;
    sender.session.registration.registered = true;
    receiver.session.registration.registered = true;
    custom.session.registration.registered = true;
    text_only.session.registration.registered = true;
    handshaking.session.registration.registered = true;
    // Synthetic recipients have no live fd. Keep their send arms set so the
    // delivery tests observe queued bytes without submitting invalid test I/O.
    receiver.send_armed = true;
    custom.send_armed = true;

    const sender_ws = try std.testing.allocator.create(WsState);
    sender_ws.* = .{ .phase = .open, .subprotocol = .onyx_irc_media };
    sender.ws = sender_ws;
    const receiver_ws = try std.testing.allocator.create(WsState);
    receiver_ws.* = .{ .phase = .open };
    receiver.ws = receiver_ws;
    const custom_ws = try std.testing.allocator.create(WsState);
    custom_ws.* = .{ .phase = .open, .subprotocol = .onyx_irc_media };
    custom.ws = custom_ws;
    const text_ws = try std.testing.allocator.create(WsState);
    text_ws.* = .{ .phase = .open, .subprotocol = .ircv3_text };
    text_only.ws = text_ws;
    const handshake_ws = try std.testing.allocator.create(WsState);
    handshake_ws.* = .{ .phase = .handshake };
    handshaking.ws = handshake_ws;

    try server.world.restoreMember("#ws-media", worldIdFromClient(sender_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#ws-media", worldIdFromClient(receiver_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#ws-media", worldIdFromClient(custom_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#ws-media", worldIdFromClient(text_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#ws-media", worldIdFromClient(handshake_id), world_model.MemberModes.empty());
    _ = try server.addMediaPhysicalAttachment(sender_id, "#ws-media", "Alice", .voice);
    _ = try server.addMediaPhysicalAttachment(receiver_id, "#ws-media", "Bob", .voice);
    _ = try server.addMediaPhysicalAttachment(custom_id, "#ws-media", "Custom", .voice);
    _ = try server.addMediaPhysicalAttachment(text_id, "#ws-media", "TextOnly", .voice);
    _ = try server.addMediaPhysicalAttachment(handshake_id, "#ws-media", "Handshaking", .voice);
    if (server.media_routing_owner == null) try server.prepareMediaRoutingOwner();
    try addExactWsMembershipTest(server, sender_id, "#ws-media", "Alice");
    try addExactWsMembershipTest(server, receiver_id, "#ws-media", "Bob");
    try addExactWsMembershipTest(server, custom_id, "#ws-media", "Custom");
    try addExactWsMembershipTest(server, text_id, "#ws-media", "TextOnly");
    try addExactWsMembershipTest(server, handshake_id, "#ws-media", "Handshaking");
    sender.setMediaCall("#ws-media", "Alice");
    receiver.setMediaCall("#ws-media", "Bob");
    custom.setMediaCall("#ws-media", "Custom");
    text_only.setMediaCall("#ws-media", "TextOnly");
    handshaking.setMediaCall("#ws-media", "Handshaking");
    try std.testing.expectEqual(@as(u12, 1), custom_id.shard);
    try std.testing.expect(server.world.isMember("#ws-media", worldIdFromClient(custom_id)));
    try std.testing.expect(server.media_rooms.isParticipant("#ws-media", "Custom"));
    try std.testing.expect(custom_ws.phase == .open and wsAdmitsBinaryApplication(custom_ws));
    const sender_attachment: [Server.media_e2ee_attachment_bytes]u8 = @splat(0xa1);
    try sender.bindMediaE2eeAttachment("#ws-media", "Alice", sender_attachment);

    const expected_stream: u32 = 1_646_215_215;
    try std.testing.expectEqual(expected_stream, Server.browserMediaStreamId("#ws-media", "Alice", "audio"));
    var signed_payload: [Server.media_e2ee_attachment_bytes + 1 + account_identity.signature_len]u8 = @splat(0x5a);
    @memcpy(signed_payload[0..Server.media_e2ee_attachment_bytes], &sender_attachment);
    var frame_buf: [128]u8 = undefined;
    const good_len = try cadence_frame.encode(.{
        .band_id = cadence_frame.MEDIA_BAND_FLOOR,
        .stream_id = expected_stream,
        .sequence = 1,
        .timestamp = 1,
        .keyframe = false,
        .codec = .cadencevox_audio,
        .payload = &signed_payload,
    }, &frame_buf);
    var tagged_buf: [128 + cadence_frame.MAC_TAG_BYTES]u8 = undefined;
    const good = try cadence_frame.appendNativeMediaMac(
        &server.native_stream_key,
        "#ws-media",
        "Alice",
        frame_buf[0..good_len],
        &tagged_buf,
    );
    // Later negative fixtures reuse `tagged_buf`; retain the accepted datagram
    // so fragmented-delivery assertions cannot accidentally exercise the last
    // overwritten negative frame instead.
    var accepted_good_buf: [tagged_buf.len]u8 = undefined;
    @memcpy(accepted_good_buf[0..good.len], good);
    const accepted_good = accepted_good_buf[0..good.len];
    var single_frame_buf: [256]u8 = undefined;
    const single_frame = try websocket.encodeFrame(WsState.max_media_frame, .{
        .opcode = .binary,
        .mask_key = .{ 1, 2, 3, 4 },
    }, accepted_good, &single_frame_buf);
    try server.driveWs(sender_id, sender, single_frame);
    try std.testing.expect(!sender.closing);
    try std.testing.expect(receiver.send_len != 0);
    // Custom is shard-1-owned, so the preframed payload crosses the reactor
    // fabric and becomes visible only when that owner drains it.
    try std.testing.expectEqual(@as(usize, 0), custom.send_len);
    server_mod.current_reactor = &server.reactors[1];
    try std.testing.expectEqual(@as(usize, 1), server.drainFabricCount());
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(custom.send_len != 0);
    try std.testing.expectEqual(@as(usize, 0), text_only.send_len);
    try std.testing.expectEqual(@as(usize, 0), handshaking.send_len);
    const delivered = try websocket.decodeFrame(WsState.max_media_frame, .server_to_client, receiver.send_buf[0..receiver.send_len], &.{});
    try std.testing.expectEqual(websocket.Opcode.binary, delivered.frame.opcode);
    try std.testing.expectEqualSlices(u8, accepted_good, delivered.frame.payload);
    const custom_delivered = try websocket.decodeFrame(WsState.max_media_frame, .server_to_client, custom.send_buf[0..custom.send_len], &.{});
    try std.testing.expectEqual(websocket.Opcode.binary, custom_delivered.frame.opcode);
    try std.testing.expectEqualSlices(u8, accepted_good, custom_delivered.frame.payload);

    // Alice can compute a valid Alice MAC over any bytes. A victim-derived
    // stream id must still fail the post-MAC identity binding and never relay.
    resetTestSendQ(receiver);
    const forged_len = try cadence_frame.encode(.{
        .band_id = cadence_frame.MEDIA_BAND_FLOOR,
        .stream_id = 87_157_561,
        .sequence = 2,
        .timestamp = 2,
        .keyframe = false,
        .codec = .cadencevox_audio,
        .payload = &signed_payload,
    }, &frame_buf);
    const forged = try cadence_frame.appendNativeMediaMac(
        &server.native_stream_key,
        "#ws-media",
        "Alice",
        frame_buf[0..forged_len],
        &tagged_buf,
    );
    server.handleWsMediaDatagram(sender_id, sender, forged);
    try std.testing.expectEqual(@as(usize, 0), receiver.send_len);

    // The public stream id and sender MAC are both correct, but the signed
    // payload claims another physical attachment. Reject before relay.
    var wrong_attachment_payload = signed_payload;
    @memset(wrong_attachment_payload[0..Server.media_e2ee_attachment_bytes], 0xb2);
    const wrong_attachment_len = try cadence_frame.encode(.{
        .band_id = cadence_frame.MEDIA_BAND_FLOOR,
        .stream_id = expected_stream,
        .sequence = 3,
        .timestamp = 3,
        .keyframe = false,
        .codec = .cadencevox_audio,
        .payload = &wrong_attachment_payload,
    }, &frame_buf);
    const wrong_attachment = try cadence_frame.appendNativeMediaMac(
        &server.native_stream_key,
        "#ws-media",
        "Alice",
        frame_buf[0..wrong_attachment_len],
        &tagged_buf,
    );
    server.handleWsMediaDatagram(sender_id, sender, wrong_attachment);
    try std.testing.expectEqual(@as(usize, 0), receiver.send_len);

    // The stream id is Alice's, but Alice joined only voice. A validly MACed
    // CadenceVis frame cannot smuggle an unjoined video/screen publishing kind.
    const wrong_kind_len = try cadence_frame.encode(.{
        .band_id = cadence_frame.MEDIA_BAND_FLOOR,
        .stream_id = 3_201_646_558,
        .sequence = 4,
        .timestamp = 4,
        .keyframe = true,
        .codec = .cadencevis_video,
        .payload = &signed_payload,
    }, &frame_buf);
    const wrong_kind = try cadence_frame.appendNativeMediaMac(
        &server.native_stream_key,
        "#ws-media",
        "Alice",
        frame_buf[0..wrong_kind_len],
        &tagged_buf,
    );
    server.handleWsMediaDatagram(sender_id, sender, wrong_kind);
    try std.testing.expectEqual(@as(usize, 0), receiver.send_len);

    // RFC 6455 fragmentation is an application-message boundary, not a media
    // datagram boundary. Custom and legacy clients both reassemble byte-exactly;
    // no prefix routes, an interleaved control frame is handled independently,
    // and the final continuation causes exactly one local and one cross-shard
    // delivery while text-only/handshake recipients remain excluded.
    const protocols = [_]?websocket.Subprotocol{ .onyx_irc_media, null };
    for (protocols, 0..) |protocol, protocol_index| {
        resetTestSendQ(sender);
        resetTestSendQ(receiver);
        resetTestSendQ(custom);
        sender_ws.subprotocol = protocol;
        const split = accepted_good.len / 2;
        var opening_buf: [256]u8 = undefined;
        const opening = try websocket.encodeFrame(WsState.max_media_frame, .{
            .fin = false,
            .opcode = .binary,
            .mask_key = .{ 5, 6, 7, 8 },
        }, accepted_good[0..split], &opening_buf);
        try server.driveWs(sender_id, sender, opening);
        try std.testing.expect(!sender.closing);
        try std.testing.expect(sender_ws.binary_message_active);
        try std.testing.expectEqual(split, sender_ws.binary_message_len);
        try std.testing.expectEqual(@as(usize, 0), receiver.send_len);
        server_mod.current_reactor = &server.reactors[1];
        try std.testing.expectEqual(@as(usize, 0), server.drainFabricCount());
        server_mod.current_reactor = &server.reactors[0];
        try std.testing.expectEqual(@as(usize, 0), custom.send_len);

        var ping_buf: [32]u8 = undefined;
        const ping = try websocket.encodeFrame(WsState.max_media_frame, .{
            .opcode = .ping,
            .mask_key = .{ 9, 10, 11, 12 },
        }, "p", &ping_buf);
        try server.driveWs(sender_id, sender, ping);
        const pong = try websocket.decodeFrame(125, .server_to_client, sender.send_buf[0..sender.send_len], &.{});
        try std.testing.expectEqual(websocket.Opcode.pong, pong.frame.opcode);
        try std.testing.expectEqualStrings("p", pong.frame.payload);
        resetTestSendQ(sender);

        var final_buf: [256]u8 = undefined;
        const final = try websocket.encodeFrame(WsState.max_media_frame, .{
            .opcode = .continuation,
            .mask_key = .{ 13, 14, 15, @intCast(16 + protocol_index) },
        }, accepted_good[split..], &final_buf);
        try server.driveWs(sender_id, sender, final);
        try std.testing.expect(!sender.closing);
        try std.testing.expect(!sender_ws.binary_message_active);
        try std.testing.expectEqual(@as(usize, 0), sender_ws.binary_message_len);
        try std.testing.expect(sender_ws.media != null);
        try std.testing.expectEqualSlices(u8, accepted_good, sender_ws.media.?.binary_message_buf[0..accepted_good.len]);
        try std.testing.expect(receiver.send_len != 0);
        const local_fragmented = try websocket.decodeFrame(WsState.max_media_frame, .server_to_client, receiver.send_buf[0..receiver.send_len], &.{});
        try std.testing.expectEqual(websocket.Opcode.binary, local_fragmented.frame.opcode);
        try std.testing.expectEqualSlices(u8, accepted_good, local_fragmented.frame.payload);
        server_mod.current_reactor = &server.reactors[1];
        try std.testing.expectEqual(@as(usize, 1), server.drainFabricCount());
        server_mod.current_reactor = &server.reactors[0];
        const cross_fragmented = try websocket.decodeFrame(WsState.max_media_frame, .server_to_client, custom.send_buf[0..custom.send_len], &.{});
        try std.testing.expectEqual(websocket.Opcode.binary, cross_fragmented.frame.opcode);
        try std.testing.expectEqualSlices(u8, accepted_good, cross_fragmented.frame.payload);
        try std.testing.expectEqual(@as(usize, 0), text_only.send_len);
        try std.testing.expectEqual(@as(usize, 0), handshaking.send_len);
    }

    // Any channel-removal path routed through physical retirement clears both
    // the WS call binding and its E2EE attachment. Old datagrams cannot publish.
    _ = try server.retireMediaPhysicalChannel(sender_id, sender, "#ws-media", "Alice");
    try std.testing.expect(sender.mediaCallChannel() == null);
    try std.testing.expect(!sender.media_e2ee_scope.bound);
    resetTestSendQ(receiver);
    server.handleWsMediaDatagram(sender_id, sender, accepted_good);
    try std.testing.expectEqual(@as(usize, 0), receiver.send_len);
    // Maintenance on reactor0 may retire World-owned media control for an
    // exact reactor1 generation. It must leave owner SendQ/TLS/closing alone.
    const before_foreign_send = custom.send_len;
    const before_foreign_ws = custom.ws.?.phase;
    const domain = mediaRoutingBacking(server.media_routing_owner.?).domain;
    server.world.lockWrite();
    defer server.world.unlockWrite();
    try std.testing.expect((try domain.fenceChannelRetirement("#ws-media", custom_id)) != null);
    server.retryPendingMediaChannelRetirements();
    try std.testing.expect(custom.mediaCallChannel() == null);
    try std.testing.expect(server.mediaPhysicalIndex(custom_id, "#ws-media", "Custom") == null);
    try std.testing.expectEqual(before_foreign_send, custom.send_len);
    try std.testing.expectEqual(before_foreign_ws, custom.ws.?.phase);
    try std.testing.expect(!custom.closing);
}

test "GAP-V2 a node identity still delivers the signed media handshake" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;

    const seed = @as([32]u8, @splat(0x5c));
    var ident = try node_identity.fromSeed(seed, "local");
    defer ident.deinit();
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .num_shards = 1,
        .node_identity = &ident,
        .ws_media_relay = true,
        .ws_media_require_mac = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const sender_id = try addTestLocalClient(&server, "speaker", "speaker");
    const peer_id = try addTestLocalClient(&server, "listener", "listener");
    const sender = server.connFor(sender_id).?;
    const peer = server.connFor(peer_id).?;
    sender.session.registration.registered = true;
    peer.session.registration.registered = true;
    sender.send_armed = true;
    peer.send_armed = true;
    Server.loginSession(sender, "speaker");
    Server.loginSession(peer, "listener");
    const speaker_key = try enrollTestMediaIdentity(&server, "speaker", "primary", 0x31);
    _ = try enrollTestMediaIdentity(&server, "listener", "primary", 0x32);

    try server.world.restoreMember("#media", worldIdFromClient(sender_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#media", worldIdFromClient(peer_id), world_model.MemberModes.empty());
    _ = try server.addMediaPhysicalAttachment(sender_id, "#media", "speaker", .voice);
    _ = try server.addMediaPhysicalAttachment(peer_id, "#media", "listener", .voice);
    try server.media_rooms.join("#media", "speaker", .voice);
    try server.media_rooms.join("#media", "listener", .voice);
    // Native crypto scope does not need a fabricated browser route.
    try std.testing.expect(sender.mediaCallChannel() == null);
    try std.testing.expect(peer.mediaCallChannel() == null);

    var subscribe = irc_line.LineView{ .raw = "", .command = "EVENT" };
    subscribe.params[0] = "ADD";
    subscribe.params[1] = "MEDIA";
    subscribe.params[2] = "*";
    subscribe.param_count = 3;
    try server.handleEvent(sender, &subscribe);
    try server.handleEvent(peer, &subscribe);

    const attachment: [Server.media_e2ee_attachment_bytes]u8 = @splat(0xa5);
    var handshake_buf: [std.base64.standard.Encoder.calcSize(Server.media_e2ee_handshake_v2_bytes)]u8 = undefined;
    const handshake = try encodeTestMediaHandshake(&handshake_buf, attachment, speaker_key, "#media");
    var media = irc_line.LineView{ .raw = "", .command = "MEDIA" };
    media.params[0] = "E2EE-HANDSHAKE";
    media.params[1] = "#media";
    media.params[2] = handshake;
    media.param_count = 3;
    resetTestSendQ(sender);
    resetTestSendQ(peer);
    try server.handleMedia(sender_id, sender, &media);
    try std.testing.expect(sender.media_e2ee_scope.bound);
    try std.testing.expect(sender.mediaE2eeScopeMatches("#media", "speaker", attachment));
    try std.testing.expect(sender.mediaCallChannel() == null);
    const delivered = peer.send_buf[0..peer.send_len];
    try std.testing.expect(std.mem.indexOf(u8, delivered, "E2EE-HANDSHAKE") != null);
    try std.testing.expect(std.mem.indexOf(u8, delivered, handshake) != null);
    try std.testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "FAIL MEDIA") == null);
    std.debug.print("GAP-V2 branch=node identity delivers the signed media handshake\n", .{});
}

test "GAP-V2 a rejected browser media frame returns numeric 404" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;

    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .num_shards = 1,
        .ws_media_relay = true,
        .ws_media_require_mac = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const sender_id = try addTestLocalClient(server, "browser", "browser");
    const peer_id = try addTestLocalClient(server, "listener", "listener");
    const sender = server.connFor(sender_id).?;
    const peer = server.connFor(peer_id).?;
    sender.session.registration.registered = true;
    peer.session.registration.registered = true;
    peer.send_armed = true;

    const sender_ws = try std.testing.allocator.create(WsState);
    sender_ws.* = .{ .phase = .open, .subprotocol = .onyx_irc_media };
    sender.ws = sender_ws;
    const peer_ws = try std.testing.allocator.create(WsState);
    peer_ws.* = .{ .phase = .open, .subprotocol = .onyx_irc_media };
    peer.ws = peer_ws;

    try server.world.restoreMember("#media", worldIdFromClient(sender_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#media", worldIdFromClient(peer_id), world_model.MemberModes.empty());
    _ = try server.addMediaPhysicalAttachment(sender_id, "#media", "browser", .voice);
    _ = try server.addMediaPhysicalAttachment(peer_id, "#media", "listener", .voice);
    if (server.media_routing_owner == null) try server.prepareMediaRoutingOwner();
    try addExactWsMembershipTest(server, sender_id, "#media", "browser");
    try addExactWsMembershipTest(server, peer_id, "#media", "listener");
    sender.setMediaCall("#media", "browser");
    peer.setMediaCall("#media", "listener");

    // The stock-browser failure: a 27-byte unsigned CadenceVox container.
    var bare_payload = [_]u8{ 1, 2, 3, 4 };
    var bare_buf: [64]u8 = undefined;
    const bare_len = try cadence_frame.encode(.{
        .band_id = cadence_frame.MEDIA_BAND_FLOOR,
        .stream_id = 1,
        .sequence = 1,
        .timestamp = 1,
        .keyframe = false,
        .codec = .cadencevox_audio,
        .payload = &bare_payload,
    }, &bare_buf);
    try std.testing.expectEqual(@as(usize, 27), bare_len);
    var ws_buf: [128]u8 = undefined;
    const bare_frame = try websocket.encodeFrame(WsState.max_media_frame, .{
        .opcode = .binary,
        .mask_key = .{ 1, 2, 3, 4 },
    }, bare_buf[0..bare_len], &ws_buf);
    try server.driveWs(sender_id, sender, bare_frame);
    try std.testing.expect(!sender.closing);
    try std.testing.expectEqual(@as(usize, 0), peer.send_len);
    const first = sender.send_buf[0..sender.send_len];
    try std.testing.expect(std.mem.indexOf(u8, first, " 404 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, first, "Media frame rejected") != null);
    const first_hits = std.mem.count(u8, first, " 404 ");

    // A second bad frame inside the quiet window must not stack another numeric.
    try server.driveWs(sender_id, sender, bare_frame);
    try std.testing.expectEqual(first_hits, std.mem.count(u8, sender.send_buf[0..sender.send_len], " 404 "));
    try std.testing.expectEqual(@as(usize, 0), peer.send_len);

    // A frame that satisfies the same admission path is relayed and adds no 404.
    const sender_attachment: [Server.media_e2ee_attachment_bytes]u8 = @splat(0xa1);
    try sender.bindMediaE2eeAttachment("#media", "browser", sender_attachment);
    const expected_stream = Server.browserMediaStreamId("#media", "browser", "audio");
    var signed_payload: [Server.media_e2ee_attachment_bytes + 1 + account_identity.signature_len]u8 = @splat(0x5a);
    @memcpy(signed_payload[0..Server.media_e2ee_attachment_bytes], &sender_attachment);
    var good_buf: [160]u8 = undefined;
    const good_len = try cadence_frame.encode(.{
        .band_id = cadence_frame.MEDIA_BAND_FLOOR,
        .stream_id = expected_stream,
        .sequence = 2,
        .timestamp = 2,
        .keyframe = false,
        .codec = .cadencevox_audio,
        .payload = &signed_payload,
    }, &good_buf);
    var tagged_buf: [192]u8 = undefined;
    const good = try cadence_frame.appendNativeMediaMac(
        &server.native_stream_key,
        "#media",
        "browser",
        good_buf[0..good_len],
        &tagged_buf,
    );
    var good_ws_buf: [256]u8 = undefined;
    const good_frame = try websocket.encodeFrame(WsState.max_media_frame, .{
        .opcode = .binary,
        .mask_key = .{ 5, 6, 7, 8 },
    }, good, &good_ws_buf);
    resetTestSendQ(peer);
    try server.driveWs(sender_id, sender, good_frame);
    try std.testing.expect(!sender.closing);
    try std.testing.expectEqual(first_hits, std.mem.count(u8, sender.send_buf[0..sender.send_len], " 404 "));
    try std.testing.expect(peer.send_len != 0);
    const delivered = try websocket.decodeFrame(WsState.max_media_frame, .server_to_client, peer.send_buf[0..peer.send_len], &.{});
    try std.testing.expectEqual(websocket.Opcode.binary, delivered.frame.opcode);
    try std.testing.expectEqualSlices(u8, good, delivered.frame.payload);
    std.debug.print("GAP-V2 branch=a rejected browser frame returns numeric 404 and is not relayed\n", .{});
}

test "GAP-V2 TURN is cut and allocates no relay" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try addTestLocalClient(&server, "alice", null);
    const conn = server.connFor(id).?;
    var line = irc_line.LineView{ .raw = "", .command = "MEDIA" };
    line.params[0] = "TURN";
    line.params[1] = "#media";
    line.params[2] = "secret-must-not-echo";
    line.param_count = 3;
    conn.send_len = 0;
    try server.handleMedia(id, conn, &line);
    try expectContains(conn.send_buf[0..conn.send_len], "FAIL MEDIA TURN_CUT");
    try expectContains(conn.send_buf[0..conn.send_len], "TURN relay is not offered");
    try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], "secret-must-not-echo") == null);
    try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], "allocated") == null);
    line.param_count = 1;
    conn.send_len = 0;
    try server.handleMedia(id, conn, &line);
    try expectContains(conn.send_buf[0..conn.send_len], "FAIL MEDIA TURN_CUT");
    std.debug.print("GAP-V2 branch=TURN is cut and MEDIA TURN allocates nothing\n", .{});
}

const LiveTlsClient = struct {
    const tls_client = @import("../../crypto/tls_client.zig");

    alloc: std.mem.Allocator,
    fd: linux.fd_t,
    client: tls_client.Client,
    cipher: std.ArrayList(u8) = .empty,
    plain: std.ArrayList(u8) = .empty,

    fn connect(alloc: std.mem.Allocator, port: u16, server_name_arg: []const u8, trust_anchors: []const []const u8) !LiveTlsClient {
        const fd = try connectLoopback(port);
        errdefer closeFd(fd);

        var client = try tls_client.Client.init(alloc, .{
            .server_name = server_name_arg,
            .trust_anchors = trust_anchors,
        });
        errdefer client.deinit();

        const ch = try client.start();
        defer alloc.free(ch);
        try writeAllFd(fd, ch);

        var rbuf: [4096]u8 = undefined;
        var guard: usize = 0;
        while (!client.handshakeDone()) : (guard += 1) {
            if (guard > 64) return error.TestUnexpectedResult;
            var fds = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.IN, .revents = 0 }};
            const ready = posix.poll(&fds, 250) catch return error.Unexpected;
            if (ready == 0 or (fds[0].revents & posix.POLL.IN) == 0) continue;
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
        return .{ .alloc = alloc, .fd = fd, .client = client };
    }

    fn deinit(self: *LiveTlsClient) void {
        self.plain.deinit(self.alloc);
        self.cipher.deinit(self.alloc);
        self.client.deinit();
        closeFd(self.fd);
    }

    fn reset(self: *LiveTlsClient) void {
        self.plain.clearRetainingCapacity();
    }

    fn written(self: *const LiveTlsClient) []const u8 {
        return self.plain.items;
    }

    fn send(self: *LiveTlsClient, data: []const u8) !void {
        const record = try self.client.encrypt(data);
        defer self.alloc.free(record);
        try writeAllFd(self.fd, record);
    }

    fn recvUntil(self: *LiveTlsClient, needle: []const u8, max_polls: usize) !void {
        if (std.mem.indexOf(u8, self.plain.items, needle) != null) return;
        var rbuf: [4096]u8 = undefined;
        var polls: usize = 0;
        while (polls < max_polls) : (polls += 1) {
            var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.IN, .revents = 0 }};
            const ready = posix.poll(&fds, 25) catch return error.Unexpected;
            if (ready == 0) continue;
            if ((fds[0].revents & posix.POLL.IN) == 0) continue;
            const n = try readFd(self.fd, &rbuf);
            if (n == 0) return error.ConnectionReset;
            try self.cipher.appendSlice(self.alloc, rbuf[0..n]);
            while (self.cipher.items.len >= 5) {
                const body_len = std.mem.readInt(u16, self.cipher.items[3..5], .big);
                const wire_len = 5 + @as(usize, body_len);
                if (self.cipher.items.len < wire_len) break;
                switch (try self.client.decryptApp(self.cipher.items[0..wire_len])) {
                    .application_data => |pt| {
                        defer self.alloc.free(pt);
                        try self.plain.appendSlice(self.alloc, pt);
                    },
                    .control => {},
                }
                std.mem.copyForwards(u8, self.cipher.items[0 .. self.cipher.items.len - wire_len], self.cipher.items[wire_len..]);
                self.cipher.shrinkRetainingCapacity(self.cipher.items.len - wire_len);
            }
            if (std.mem.indexOf(u8, self.plain.items, needle) != null) return;
        }
        return error.TestExpectedEqual;
    }
};

test "MEDIA WS OFFER suppresses unroutable NATIVE/TRANSPORT; non-WS still gets UDP candidates" {
    // Browser WS media is MACKEY + binary Cadence (E2EE ciphertext). OFFER must
    // not advertise loopback NATIVE/TRANSPORT candidates that the browser cannot
    // use, and must not seat the WS client on the native↔WebRTC bridge.
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const os_runtime = server_mod.os_runtime;
    const alloc = std.testing.allocator;

    const server = try alloc.create(Server);
    defer alloc.destroy(server);
    server.initInPlace(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .crypto_io = std.testing.io,
        .media_enabled = true,
        .media_host = "127.0.0.1",
        .ws_media_relay = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.start();
    try std.testing.expect(server.media_plane.port != 0 and server.native_media.port != 0);
    server_mod.current_reactor = &server.reactors[0];

    const ws_id = try addTestLocalClient(server, "Browser", "browser");
    const native_id = try addTestLocalClient(server, "Desktop", "desktop");
    const ws_conn = server.connFor(ws_id).?;
    const native_conn = server.connFor(native_id).?;
    ws_conn.session.registration.registered = true;
    native_conn.session.registration.registered = true;
    ws_conn.send_armed = true;
    native_conn.send_armed = true;
    ws_conn.test_sendq_capture = true;

    const native_pair = try DaemonOutputTestPair.createSuite(.tls13, 0x1301);
    defer native_pair.destroy();
    const sockets = try server_mod.sameIPTestSocketPair();
    var server_fd_owned = true;
    errdefer if (server_fd_owned) closeFd(sockets[0]);
    defer closeFd(sockets[1]);
    try os_runtime.setNonblocking(sockets[0]);
    var empty_adapter = try tls_conn.TlsConn.init(alloc, native_pair.tls.cfg13);
    var empty_owned = true;
    errdefer if (empty_owned) empty_adapter.deinit();
    const owned_adapter = try alloc.create(tls_conn.TlsConn);
    owned_adapter.* = native_pair.tls;
    native_pair.tls = empty_adapter;
    empty_owned = false;
    native_conn.fd = sockets[0];
    server_fd_owned = false;
    native_conn.tls = owned_adapter;
    native_conn.is_tls = true;
    native_conn.test_sendq_capture = true;

    const ws_state = try alloc.create(WsState);
    ws_state.* = .{ .phase = .open, .subprotocol = .onyx_irc_media };
    ws_conn.ws = ws_state;

    try server.world.restoreMember("#ws-offer", worldIdFromClient(ws_id), world_model.MemberModes.empty());
    try server.world.restoreMember("#ws-offer", worldIdFromClient(native_id), world_model.MemberModes.empty());
    try server.media_rooms.join("#ws-offer", "Browser", .voice);
    try server.media_rooms.join("#ws-offer", "Desktop", .voice);

    // WS browser OFFER without transport=webrtc: no TRANSPORT, no NATIVE, no bridge seat.
    resetTestSendQ(ws_conn);
    {
        server.world.lockWrite();
        defer server.world.unlockWrite();
        try server.processLiveLine(ws_id, ws_conn, "MEDIA OFFER #ws-offer cadencevox");
    }
    const ws_plain = ws_conn.send_buf[0..ws_conn.send_len];
    try std.testing.expect(std.mem.indexOf(u8, ws_plain, "OFFER-ACK") != null);
    try std.testing.expect(std.mem.indexOf(u8, ws_plain, " MEDIA TRANSPORT ") == null);
    try std.testing.expect(std.mem.indexOf(u8, ws_plain, " MEDIA NATIVE ") == null);
    try std.testing.expectEqual(@as(usize, 0), server.media_plane.physical_rows.count());
    try std.testing.expectEqual(@as(usize, 0), server.native_media.physical_endpoints.count());
    {
        lockSpin(&server.media_bridges_mu);
        defer server.media_bridges_mu.unlock();
        try std.testing.expect(server.media_bridges.getPtr("#ws-offer") == null);
    }

    // Explicit transport=webrtc with loopback media_host is still suppressed
    // (unroutable from a remote browser).
    resetTestSendQ(ws_conn);
    {
        server.world.lockWrite();
        defer server.world.unlockWrite();
        try server.processLiveLine(ws_id, ws_conn, "MEDIA OFFER #ws-offer cadencevox transport=webrtc");
    }
    const ws_webrtc = ws_conn.send_buf[0..ws_conn.send_len];
    try std.testing.expect(std.mem.indexOf(u8, ws_webrtc, " MEDIA TRANSPORT ") == null);
    try std.testing.expect(std.mem.indexOf(u8, ws_webrtc, " MEDIA NATIVE ") == null);
    try std.testing.expectEqual(@as(usize, 0), server.media_plane.physical_rows.count());
    try std.testing.expectEqual(@as(usize, 0), server.native_media.physical_endpoints.count());
    {
        lockSpin(&server.media_bridges_mu);
        defer server.media_bridges_mu.unlock();
        try std.testing.expect(server.media_bridges.getPtr("#ws-offer") == null);
    }

    // Non-WS native client over live TLS still receives TRANSPORT + NATIVE and is bridge-registered.
    resetTestSendQ(native_conn);
    {
        server.world.lockWrite();
        defer server.world.unlockWrite();
        try server.processLiveLine(native_id, native_conn, "MEDIA OFFER #ws-offer cadencevox");
    }
    const native_wire = try daemonOutputQueued(alloc, native_conn);
    defer alloc.free(native_wire);
    const native_out = try native_pair.decode(native_wire);
    defer alloc.free(native_out);
    try std.testing.expect(std.mem.indexOf(u8, native_out, " MEDIA TRANSPORT ") != null);
    try std.testing.expect(std.mem.indexOf(u8, native_out, " MEDIA NATIVE ") != null);
    try std.testing.expectEqual(@as(usize, 1), server.media_plane.physical_rows.count());
    try std.testing.expectEqual(@as(usize, 1), server.native_media.physical_endpoints.count());
    var native_it = server.native_media.physical_endpoints.iterator();
    const native_row = native_it.next().?;
    var webrtc_it = server.media_plane.physical_rows.iterator();
    const webrtc_row = webrtc_it.next().?;
    try std.testing.expect(native_row.key_ptr.client.eql(native_id));
    try std.testing.expect(webrtc_row.key_ptr.client.eql(native_id));
    try std.testing.expect(!native_row.key_ptr.client.eql(ws_id));
    try std.testing.expect(!webrtc_row.key_ptr.client.eql(ws_id));
    const domain = mediaRoutingBacking(server.media_routing_owner.?).domain;
    const agreed = server.media_rooms.transportProfileOf("#ws-offer").?;
    const CheckBridge = struct {
        domain: *server_mod.media_routing.Domain,
        native_ref: server_mod.media_routing.EndpointRef,
        webrtc_ref: server_mod.media_routing.EndpointRef,
        profile: server_mod.media_room.CallProfile,
        fn run(scope: *server_mod.media_routing.Locked, ctx: @This()) !void {
            try ctx.domain.requireBridgeNegotiationLocked(scope, ctx.native_ref, ctx.profile, 1);
            try ctx.domain.requireBridgeNegotiationLocked(scope, ctx.webrtc_ref, ctx.profile, 1);
        }
    };
    try domain.withLocked(CheckBridge{
        .domain = domain,
        .native_ref = native_row.value_ptr.identity.reference,
        .webrtc_ref = webrtc_row.value_ptr.identity.reference,
        .profile = agreed,
    }, CheckBridge.run);
}

test "threaded server: MEDIA OFFER RFC 8122 DTLS signaling (fingerprint/setup vs legacy srtp)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const Ed25519 = std.crypto.sign.Ed25519;
    const x509_selfsign = @import("../../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x74)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x74, 0x51 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    const chain = [_][]const u8{der};

    var cfg = multiOperTestConfig(0);
    cfg.crypto_io = std.testing.io;
    cfg.media_enabled = true;
    cfg.media_dtls_srtp = true; // opt-in DTLS-SRTP keying on
    cfg.tls_port = 0;
    cfg.tls_cert_chain = &chain;
    cfg.tls_signing_key = kp;
    const server = try alloc.create(Server);
    defer alloc.destroy(server);
    server.initInPlace(alloc, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.start(); // bring up the media plane + DTLS terminator
    try std.testing.expect(server.media_plane.port != 0);
    const port = try server.boundPort();
    const tls_port = try server.tlsBoundPort();
    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    var a = try LiveTlsClient.connect(alloc, tls_port, "irc.test", &chain);
    defer a.deinit();
    const cred_raw = "\x00admin\x00onyx";
    var cred_enc: [32]u8 = undefined;
    const cred_b64 = std.base64.standard.Encoder.encode(&cred_enc, cred_raw);
    var prelude_buf: [256]u8 = undefined;
    const prelude = try std.fmt.bufPrint(&prelude_buf, "CAP REQ :sasl\r\nAUTHENTICATE PLAIN\r\nAUTHENTICATE {s}\r\nCAP END\r\nNICK A\r\nUSER alice 0 * :Alice\r\n", .{cred_b64});
    try a.send(prelude);
    try a.recvUntil(" 381 A ", 200);
    try a.send("JOIN #media\r\n");
    try a.recvUntil(" 366 A #media ", 200);

    // Build a well-formed sha-256 fingerprint token (colon-joined single token).
    var fpbuf: [128]u8 = undefined;
    const fpline = try dtls_fingerprint_mod.format(.sha256, "peer client certificate", &fpbuf);
    const peer_hex = fpline["sha-256 ".len..];

    // (a) OFFER requesting DTLS keying → TRANSPORT carries fingerprint=sha-256 …
    //     + setup=passive and NO srtp= group key.
    a.reset();
    var offer_buf: [256]u8 = undefined;
    const offer = try std.fmt.bufPrint(&offer_buf, "MEDIA OFFER #media cadencevox transport=webrtc fingerprint=sha-256:{s} setup=active\r\n", .{peer_hex});
    try a.send(offer);
    try a.recvUntil("EVENT A MEDIA TRANSPORT #media", 200);
    try a.recvUntil("setup=passive", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "fingerprint=sha-256 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "setup=passive") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "srtp=") == null);

    // (b) OFFER WITHOUT a fingerprint (feature on, not requested) over TLS →
    //     legacy srtp= group-key reply, no fingerprint/setup.
    a.reset();
    try a.send("MEDIA OFFER #media cadencevox transport=webrtc\r\n");
    try a.recvUntil("EVENT A MEDIA TRANSPORT #media", 200);
    try a.recvUntil("srtp=", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "srtp=") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "fingerprint=") == null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "setup=") == null);

    // (e) Malformed fingerprint → FAIL MEDIA BAD_FINGERPRINT, never a trap.
    a.reset();
    try a.send("MEDIA OFFER #media cadencevox transport=webrtc fingerprint=sha-256:00:11:22 setup=active\r\n");
    try a.recvUntil("FAIL MEDIA BAD_FINGERPRINT", 200);

    // (f) Plaintext signaling stays refused even with media_dtls_srtp enabled.
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var b = LiveClient{ .fd = fd_b };
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_b, "JOIN #media\r\n");
    try recvUntil(&b, " 366 B #media ", 200);
    b.reset();
    try writeAllFd(fd_b, "MEDIA OFFER #media cadencevox transport=webrtc\r\n");
    try recvUntil(&b, "FAIL MEDIA SECURE_SIGNALING_REQUIRED", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "srtp=") == null);
}

test "threaded server: MEDIA OFFER with DTLS off refuses plaintext credentials and fails closed on a fingerprint request" {
    var cfg = multiOperTestConfig(0);
    cfg.media_enabled = true;
    cfg.media_dtls_srtp = false; // DTLS-SRTP disabled (default)
    cfg.crypto_io = std.testing.io;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.start();
    if (server.media_plane.port == 0) return error.SkipZigTest;
    const port = try server.boundPort();
    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    var a = LiveClient{ .fd = fd_a };
    try saslPlainPrelude(fd_a, "admin", "onyx");
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 381 A ", 200);
    try writeAllFd(fd_a, "JOIN #media\r\n");
    try recvUntil(&a, " 366 A #media ", 200);

    // Plaintext IRC cannot carry the SRTP group key. DTLS being off does not
    // put that secret on the socket.
    a.reset();
    try writeAllFd(fd_a, "MEDIA OFFER #media cadencevox transport=webrtc\r\n");
    try recvUntil(&a, "FAIL MEDIA SECURE_SIGNALING_REQUIRED", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "srtp=") == null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "ufrag=") == null);

    // A DTLS keying request when the server has it off fails closed (no media,
    // no leaked group key).
    var fpbuf: [128]u8 = undefined;
    const fpline = try dtls_fingerprint_mod.format(.sha256, "peer cert", &fpbuf);
    a.reset();
    var offer_buf: [256]u8 = undefined;
    const offer = try std.fmt.bufPrint(&offer_buf, "MEDIA OFFER #media cadencevox transport=webrtc fingerprint=sha-256:{s} setup=active\r\n", .{fpline["sha-256 ".len..]});
    try writeAllFd(fd_a, offer);
    try recvUntil(&a, "FAIL MEDIA DTLS_UNAVAILABLE", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "srtp=") == null);
}

test "threaded server: MEDIA ANSWER provisions transport and native leg" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const Ed25519 = std.crypto.sign.Ed25519;
    const x509_selfsign = @import("../../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x75)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x75, 0x52 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    const chain = [_][]const u8{der};

    var cfg = multiOperTestConfig(0);
    cfg.crypto_io = std.testing.io;
    cfg.media_enabled = true;
    cfg.tls_port = 0;
    cfg.tls_cert_chain = &chain;
    cfg.tls_signing_key = kp;
    var server = Server.init(alloc, cfg) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.start();
    try std.testing.expect(server.media_plane.port != 0 and server.native_media.port != 0);
    const port = try server.boundPort();
    const tls_port = try server.tlsBoundPort();
    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    var a = try LiveTlsClient.connect(alloc, tls_port, "irc.test", &chain);
    defer a.deinit();
    var b = try LiveTlsClient.connect(alloc, tls_port, "irc.test", &chain);
    defer b.deinit();

    try a.send("NICK A\r\nUSER alice 0 * :Alice\r\n");
    try b.send("NICK B\r\nUSER bob 0 * :Bob\r\n");
    try a.recvUntil(" 001 A ", 200);
    try b.recvUntil(" 001 B ", 200);
    try a.send("JOIN #media\r\n");
    try a.recvUntil(" 366 A #media ", 200);
    try b.send("JOIN #media\r\n");
    try b.recvUntil(" 366 B #media ", 200);
    try a.send("IRCX\r\n");
    try a.recvUntil(" 800 A 1 0 ", 200);
    try b.send("IRCX\r\n");
    try b.recvUntil(" 800 B 1 0 ", 200);
    a.reset();
    try a.send("EVENT ADD MEDIA #media\r\n");
    try a.recvUntil(" 806 A MEDIA #media :Event added", 200);
    b.reset();
    try b.send("EVENT ADD MEDIA #media\r\n");
    try b.recvUntil(" 806 B MEDIA #media :Event added", 200);

    a.reset();
    b.reset();
    try a.send("MEDIA JOIN #media voice\r\n");
    try a.recvUntil("MEDIA JOIN #media A voice", 200);
    try b.recvUntil("MEDIA JOIN #media A voice", 200);
    a.reset();
    b.reset();
    try b.send("MEDIA JOIN #media voice\r\n");
    try a.recvUntil("MEDIA JOIN #media B voice", 200);
    try b.recvUntil("MEDIA JOIN #media B voice", 200);

    a.reset();
    b.reset();
    try a.send("MEDIA OFFER #media cadencevox\r\n");
    try b.recvUntil("EVENT B MEDIA CAPS #media A codecs=cadencevox", 200);
    try a.recvUntil("EVENT A MEDIA OFFER-ACK #media", 200);
    try a.recvUntil("EVENT A MEDIA TRANSPORT #media", 200);
    try a.recvUntil("EVENT A MEDIA NATIVE #media", 200);

    b.reset();
    try b.send("MEDIA ANSWER #media cadencevox,cadencevis transport=webrtc\r\n");
    try a.recvUntil("EVENT A MEDIA CAPS #media B codecs=cadencevox", 200);
    try b.recvUntil("EVENT B MEDIA KIND-DENIED #media kind=video reason=no_common_codec", 200);
    try b.recvUntil("EVENT B MEDIA ANSWER-ACK #media", 200);
    try b.recvUntil("EVENT B MEDIA TRANSPORT #media", 200);
    try b.recvUntil("srtp=", 200);
    try b.recvUntil("EVENT B MEDIA NATIVE #media", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "ANSWER-ACK") != null);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "TRANSPORT #media ufrag=") != null);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "NATIVE #media candidate=") != null);

    b.reset();
    try b.send("MEDIA ABR #media 1200 400 10 60 25\r\n");
    try b.recvUntil("EVENT B MEDIA ABR #media action=decrease", 200);
    try b.recvUntil("spatial<=0 temporal<=0", 200);

    b.reset();
    try b.send("MEDIA ABR #media 0 400 10 60\r\n");
    try b.recvUntil("FAIL MEDIA BAD_ABR", 200);

    a.reset();
    try a.send("MEDIA ROSTER #media\r\n");
    try a.recvUntil("MEDIA ROSTER-END #media", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "EVENT A MEDIA ROSTER #media B voice main 0 0 - codecs=cadencevox,cadencevis fec=rs_block") != null);
}

test "threaded server: oper DEBUG dumps the flight recorder" {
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
    var a = LiveClient{ .fd = fd_a };
    try saslAdminPrelude(fd_a);
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&a, " 381 A ", 200); // auto-elevated on SASL login
    // DEBUG dumps the structured flight recorder; OPER just recorded an event.
    a.reset();
    try writeAllFd(fd_a, "DEBUG\r\n");
    try recvUntil(&a, "End of DEBUG flight recorder", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "operator elevated via SASL account") != null);
    a.reset();
    try writeAllFd(fd_a, "DEBUG DIAGNOSTICS\r\n");
    try recvUntil(&a, "End of DEBUG diagnostics", 200);
    try expectContains(a.written(), "event=registered");
    try expectContains(a.written(), "shard=");
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "peer=") == null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "nick=") == null);
    try std.testing.expectEqual(@as(u64, 1), server.diagnostics.count(.registered));
    var metrics: [diagnostics_mod.max_metrics_len]u8 = undefined;
    try expectContains(try server.diagnostics.renderMetrics(&metrics), "onyx_connection_diagnostics_total{event=\"registered\"} 1");
}

test "threaded server: oper DEBUG BUNDLE streams one redacted, verifiable diagnostic bundle" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const diagnostic_bundle = @import("../diagnostic_bundle.zig");
    const allocator = std.testing.allocator;
    var server = Server.init(allocator, operTestConfig(0)) catch |err| switch (err) {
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
    const fd_u = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_u);
    var u = LiveClient{ .fd = fd_u };
    try writeAllFd(fd_u, "NICK Bundle\r\nUSER bundle 0 * :Bundle\r\n");
    try recvUntil(&u, " 001 Bundle ", 200);
    u.reset();
    try writeAllFd(fd_u, "DEBUG BUNDLE\r\n");
    try recvUntil(&u, " 481 Bundle ", 200);
    try std.testing.expect(std.mem.indexOf(u8, u.written(), "DEBUG BUNDLE 1/") == null);

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    var a = LiveClient{ .fd = fd_a };
    try saslAdminPrelude(fd_a);
    try writeAllFd(fd_a, "NICK Zqbundlenick\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 381 Zqbundlenick ", 200);
    a.reset();
    try writeAllFd(fd_a, "DEBUG BUNDLE\r\n");

    // The stream can exceed one LiveClient buffer: consume whole lines as they arrive.
    var stream: std.ArrayList(u8) = .empty;
    defer stream.deinit(allocator);
    const deadline = platform.monotonicMillis() + 20_000;
    while (std.mem.indexOf(u8, stream.items, "End of DEBUG bundle parts=") == null or
        !std.mem.endsWith(u8, stream.items, "\r\n"))
    {
        if (platform.monotonicMillis() >= deadline) return error.TestTimeout;
        var fds = [_]posix.pollfd{.{ .fd = fd_a, .events = posix.POLL.IN, .revents = 0 }};
        if ((posix.poll(&fds, 50) catch return error.Unexpected) == 0) continue;
        var chunk: [4096]u8 = undefined;
        const n = try readFd(fd_a, &chunk);
        if (n == 0) return error.ConnectionReset;
        try stream.appendSlice(allocator, chunk[0..n]);
    }

    var joined: std.ArrayList(u8) = .empty;
    defer joined.deinit(allocator);
    var parts: usize = 0;
    var trailer: ?[]const u8 = null;
    var lines = std.mem.splitSequence(u8, stream.items, "\r\n");
    while (lines.next()) |line| {
        if (std.mem.indexOf(u8, line, "End of DEBUG bundle parts=")) |at| {
            trailer = line[at..];
            continue;
        }
        const at = std.mem.indexOf(u8, line, " :" ++ diagnostic_bundle.part_prefix) orelse continue;
        const body = line[at + 2 + diagnostic_bundle.part_prefix.len ..];
        const space = std.mem.indexOfScalar(u8, body, ' ') orelse return error.TestUnexpectedResult;
        parts += 1;
        var index_buf: [24]u8 = undefined;
        try std.testing.expect(std.mem.startsWith(u8, body, try std.fmt.bufPrint(&index_buf, "{d}/", .{parts})));
        try joined.appendSlice(allocator, body[space + 1 ..]);
    }
    try std.testing.expect(parts != 0);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(joined.items, &digest, .{});
    var expect_buf: [160]u8 = undefined;
    try std.testing.expectEqualStrings(
        try std.fmt.bufPrint(&expect_buf, "End of DEBUG bundle parts={d} bytes={d} sha256={x}", .{ parts, joined.items.len, &digest }),
        trailer.?,
    );
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, joined.items, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings(diagnostic_bundle.kind, parsed.value.object.get("kind").?.string);
    try std.testing.expect(parsed.value.object.get("counters").?.object.get("connection_events") != null);
    // Neither the client nick nor the peer address leaks.
    try std.testing.expect(std.ascii.findIgnoreCase(joined.items, "zqbundlenick") == null);
    try std.testing.expect(std.mem.indexOf(u8, joined.items, "127.0.0.1") == null);
}

test "threaded server: USERIP is oper-only and reports real peer IP" {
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

    try saslAdminPrelude(fd_a);
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&a, " 381 A ", 200);
    try recvUntil(&b, " 001 B ", 200);

    b.reset();
    try writeAllFd(fd_b, "USERIP B\r\n");
    try recvUntil(&b, " 481 B ", 200);

    a.reset();
    try writeAllFd(fd_a, "USERIP B\r\n");
    try recvUntil(&a, " 340 A :B=+bob@127.0.0.1", 200);
}

test "threaded server: sensitive oper commands require named privileges" {
    var server = Server.init(std.testing.allocator, multiOperTestConfig(0)) catch |err| switch (err) {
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

    try saslPlainPrelude(fd_a, "admin", "onyx");
    try saslPlainPrelude(fd_b, "oper", "onyx");
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&a, " 381 A ", 200);
    try recvUntil(&b, " 381 B ", 200);

    b.reset();
    try writeAllFd(fd_b, "DRAIN\r\n");
    try recvUntil(&b, "requires the 'server_admin' operator privilege", 200);

    b.reset();
    try writeAllFd(fd_b, "USERIP A\r\n");
    try recvUntil(&b, "requires the 'oper_spy' operator privilege", 200);

    b.reset();
    try writeAllFd(fd_b, "UPGRADE\r\n");
    try recvUntil(&b, "requires the 'server_restart' operator privilege", 200);

    a.reset();
    try writeAllFd(fd_a, "DRAIN\r\n");
    try recvUntil(&a, "DRAIN enabled", 200);
    a.reset();
    try writeAllFd(fd_a, "DRAIN OFF\r\n");
    try recvUntil(&a, "DRAIN disabled", 200);
}

test "threaded server: IRCX/ISIRCX discovery emits RPL_IRCX 800" {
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
    // ISIRCX queries (state 0, not yet opted in).
    a.reset();
    try writeAllFd(fd_a, "ISIRCX\r\n");
    try recvUntil(&a, " 800 A 0 0 ", 200);
    // IRCX enables (state flips to 1) and reports the SASL package list.
    a.reset();
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);
    // This server has no SASL store configured, so neither SCRAM digest is
    // provisioned and the IRCX 800 package list must offer neither. The
    // provisioned (PRESENT) case is covered by the unit test
    // "IRCX 800 package list offers SCRAM-SHA-512 when provisioned" below.
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "SCRAM-SHA-256") == null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "SCRAM-SHA-512") == null);
    // MODE ISIRCX is the discovery alias — now reports enabled.
    a.reset();
    try writeAllFd(fd_a, "MODE ISIRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);
}

test "IRCX 800 package list offers SCRAM-SHA-512 when provisioned" {
    const TokenDb = struct {
        fn verify(_: *anyopaque, _: sasl_mechrouter.SessionTokenCredentials, _: []u8) ?[]const u8 {
            return null;
        }
    };
    const OAuthDb = struct {
        fn verify(_: *anyopaque, _: []const u8, _: ?[]const u8, _: []u8) ?[]const u8 {
            return null;
        }
    };
    var anchor: u8 = 0;
    const lookup256 = sasl_mechrouter.Scram256Lookup{ .ptr = &anchor, .lookupFn = testScram256Null };
    const lookup512 = sasl_mechrouter.Scram512Lookup{ .ptr = &anchor, .lookupFn = testScram512Null };

    // Unprovisioned: no SCRAM lookups on the session -> neither digest offered.
    var bare = ConnState{};
    var bare_buf: [128]u8 = undefined;
    const bare_list = LinuxServer.ircxAuthPackageList(&bare, &bare_buf);
    try std.testing.expect(std.mem.indexOf(u8, bare_list, "SCRAM-SHA-512") == null);

    // Provisioned with BOTH digests -> both appear, SHA-512 after SHA-256.
    var conn = ConnState{};
    conn.session.sasl_plain = .{ .ptr = &anchor, .verifyFn = testPlainTrue };
    conn.session.sasl_scram256 = lookup256;
    conn.session.sasl_scram512 = lookup512;
    conn.session.sasl_server_nonce = "SERVERNONCE";
    conn.session.sasl_session_token = .{ .ptr = &anchor, .verifyFn = TokenDb.verify };
    conn.session.sasl_oauthbearer = .{ .ptr = &anchor, .verifyFn = OAuthDb.verify };
    conn.session.sasl_allow_anonymous = true;
    conn.session.tls_exporter = @as([sasl_scram512_mod.tls_exporter_len]u8, @splat(0x42));
    var buf: [128]u8 = undefined;
    const pkg_list = LinuxServer.ircxAuthPackageList(&conn, &buf);
    const idx256 = std.mem.indexOf(u8, pkg_list, "SCRAM-SHA-256") orelse return error.TestUnexpectedResult;
    const idx512 = std.mem.indexOf(u8, pkg_list, "SCRAM-SHA-512") orelse return error.TestUnexpectedResult;
    try std.testing.expect(idx512 > idx256); // SHA-512 ordered after SHA-256
    try std.testing.expect(std.mem.indexOf(u8, pkg_list, "SCRAM-SHA-512-PLUS") != null);
    try std.testing.expect(std.mem.indexOf(u8, pkg_list, "SESSION-TOKEN") != null);
    try std.testing.expect(std.mem.indexOf(u8, pkg_list, "OAUTHBEARER") != null);
    try std.testing.expect(std.mem.indexOf(u8, pkg_list, "ANONYMOUS") != null);
}

fn testScram256Null(_: *anyopaque, _: []const u8) ?sasl_scram_server_mod.Credential {
    return null;
}

fn testScram512Null(_: *anyopaque, _: []const u8) ?sasl_scram512_mod.Credential {
    return null;
}

fn testPlainTrue(_: *anyopaque, _: sasl.PlainCredentials) bool {
    return true;
}

test "threaded server: IRCX opt-in gates DATA then permits typed channel delivery" {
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
    try writeAllFd(fd_a, "JOIN #dx\r\n");
    try writeAllFd(fd_b, "JOIN #dx\r\n");
    try recvUntil(&a, " 366 A #dx ", 200);
    try recvUntil(&b, " 366 B #dx ", 200);

    a.reset();
    try writeAllFd(fd_a, "DATA #dx TAG :legacy\r\n");
    try recvUntil(&a, " 421 A DATA :IRCX command requires ISIRCX", 200);

    a.reset();
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);
    b.reset();
    try writeAllFd(fd_a, "DATA #dx TAG :typed\r\n");
    try recvUntil(&b, ":A!alice@localhost DATA #dx TAG :typed\r\n", 200);
}

test "threaded server: DATA respects moderated channel speech gate" {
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
    try writeAllFd(fd_a, "IRCX\r\n");
    try writeAllFd(fd_b, "IRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);
    try recvUntil(&b, " 800 B 1 0 ", 200);
    // Serialize the joins so A is deterministically the first member (and thus
    // channel-op) before B joins — with the sharded reactor pool, writing both
    // JOINs before reading either 366 races on who becomes op.
    try writeAllFd(fd_a, "JOIN #dm\r\n");
    try recvUntil(&a, " 366 A #dm ", 200);
    try writeAllFd(fd_b, "JOIN #dm\r\n");
    try recvUntil(&b, " 366 B #dm ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #dm +m\r\n");
    try recvUntil(&a, "MODE #dm +m", 200);

    b.reset();
    try writeAllFd(fd_b, "DATA #dm TAG :blocked\r\n");
    try recvUntil(&b, " 404 B #dm :Cannot send to channel (+m)", 200);
}

test "threaded server: +V NOCOMICDATA refuses non-op DATA with 531" {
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

    // A founds #v, opts into IRCX, and sets +V (NOCOMICDATA). Serialized so the
    // mode is committed before B joins/sends.
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);
    try writeAllFd(fd_a, "JOIN #v\r\n");
    try recvUntil(&a, " 366 A #v ", 200);
    try writeAllFd(fd_a, "MODE #v +V\r\n");
    try recvUntil(&a, "MODE #v +V", 200);

    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_b, "IRCX\r\n");
    try recvUntil(&b, " 800 B 1 0 ", 200);
    try writeAllFd(fd_b, "JOIN #v\r\n");
    try recvUntil(&b, " 366 B #v ", 200);

    // B (a plain member) is refused DATA with ERR_NOCOMICDATA (531).
    b.reset();
    try writeAllFd(fd_b, "DATA #v TAG :blocked\r\n");
    try recvUntil(&b, " 531 B #v :", 200);

    // A (founder/channel-op) bypasses +V: its DATA reaches B.
    b.reset();
    try writeAllFd(fd_a, "DATA #v TAG :fromop\r\n");
    try recvUntil(&b, "DATA #v TAG :fromop", 200);
}

test "threaded server: +U OPMODERATE routes a muted member's message to ops only" {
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

    // A founds #o (founder/op) and makes it +m (moderated) + +U (opmoderate);
    // B and C join as plain, non-voiced members. Serialized so the modes commit
    // before anyone speaks.
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_a, "JOIN #o\r\n");
    try recvUntil(&a, " 366 A #o ", 200);
    try writeAllFd(fd_a, "MODE #o +m\r\n");
    try recvUntil(&a, "MODE #o +m", 200);
    try writeAllFd(fd_a, "MODE #o +U\r\n");
    try recvUntil(&a, "MODE #o +U", 200);

    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_b, "JOIN #o\r\n");
    try recvUntil(&b, " 366 B #o ", 200);
    try writeAllFd(fd_c, "NICK C\r\nUSER carol 0 * :Carol\r\n");
    try recvUntil(&c, " 001 C ", 200);
    try writeAllFd(fd_c, "JOIN #o\r\n");
    try recvUntil(&c, " 366 C #o ", 200);

    // B (muted under +m) speaks: instead of a 404, the message is routed to ops
    // only — A (op) receives it, with no error back to B.
    a.reset();
    c.reset();
    try writeAllFd(fd_b, "PRIVMSG #o :muted-attempt\r\n");
    try recvUntil(&a, "PRIVMSG #o :muted-attempt", 200);

    // A (op, may speak) sends a normal message that reaches every member. C
    // receiving THIS but never the earlier routed-to-ops line proves the muted
    // attempt was withheld from non-ops (deterministic ordering, no flaky sleep).
    try writeAllFd(fd_a, "PRIVMSG #o :op-says-hi\r\n");
    try recvUntil(&c, "PRIVMSG #o :op-says-hi", 200);
    try std.testing.expect(std.mem.indexOf(u8, c.written(), "muted-attempt") == null);
}

test "threaded server: +U OPMODERATE held message surfaces a POLICY event to opers" {
    // The live loopback path covers the +U trigger; the two-shard fabric
    // regression below pins the Event Spine fan-out contract independently of
    // SO_REUSEPORT's host-specific accept distribution.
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

    // A is a network oper (auto-subscribed to POLICY on SASL elevation) and the
    // founder/op of #o, which it makes +m (moderated) + +U (opmoderate).
    try saslAdminPrelude(fd_a);
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&a, " 381 A ", 200);
    try writeAllFd(fd_a, "JOIN #o\r\n");
    try recvUntil(&a, " 366 A #o ", 200);
    try writeAllFd(fd_a, "MODE #o +m\r\n");
    try recvUntil(&a, "MODE #o +m", 200);
    try writeAllFd(fd_a, "MODE #o +U\r\n");
    try recvUntil(&a, "MODE #o +U", 200);

    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_b, "JOIN #o\r\n");
    try recvUntil(&b, " 366 B #o ", 200);

    // B (muted) speaks: besides the raw routed copy, A receives a structured
    // POLICY event naming the channel, sender, and held text.
    a.reset();
    try writeAllFd(fd_b, "PRIVMSG #o :held-here\r\n");
    try recvUntil(&a, "#o held message from B: held-here", 200);
}

test "event spine: +U OPMODERATE POLICY fan-out reaches oper on another shard" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var cfg = operTestConfig(0);
        cfg.num_shards = 2;
        var server = Server.init(std.testing.allocator, cfg) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        if (server.reactors.len < 2) return error.SkipZigTest;
        server.fabric = reactor_fabric.ReactorFabric.init(server.allocator, server.reactors.len) catch |err| switch (err) {
            error.ReactorWakeUnsupported => return error.SkipZigTest,
            else => return err,
        };

        const prev_reactor = server_mod.current_reactor;
        defer server_mod.current_reactor = prev_reactor;

        server_mod.current_reactor = &server.reactors[1];
        const oper_id = try server.rx().clients.alloc(ConnState.init(-1));
        const oper_conn = server.rx().clients.get(oper_id).?;
        oper_conn.token = try tokenFromId(oper_id);
        try oper_conn.session.setNick("RemoteOper");
        try reconcileTestOper(&oper_conn.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
        oper_conn.session.setEventMask(event_spine.CategoryMask.only(.policy));

        server_mod.current_reactor = &server.reactors[0];
        var muted = ConnState.init(-1);
        try muted.session.setNick("B");
        server.publishModerationHeld("#o", &muted, "held-cross-shard");

        server_mod.current_reactor = &server.reactors[1];
        server.drainFabric();
        const written = oper_conn.send_buf[0..oper_conn.send_len];
        try expectContains(written, " EVENT RemoteOper ");
        try expectContains(written, "#o held message from B: held-cross-shard");
    } else return error.SkipZigTest;
}

test "broadcast wake batch coalesces M member marks into K distinct shard wakes" {
    // FIX B: a broadcast to M cross-shard members must cost one wake per DISTINCT
    // touched shard (K), not one per member (M). The coalescer's distinct-shard
    // count IS that wake count, so proving it collapses duplicates proves the fix.
    var wb: WakeBatch = .{};
    // A 10-member fan-out landing on shards {0,1,2}: 10 marks, 3 distinct shards.
    const member_shards = [_]u12{ 1, 2, 0, 1, 2, 0, 1, 2, 0, 1 };
    for (member_shards) |s| wb.mark(s);
    try std.testing.expectEqual(@as(usize, 3), wb.distinctCount());

    // A single shard hammered by hundreds of members still costs exactly one wake.
    var single: WakeBatch = .{};
    for (0..300) |_| single.mark(2);
    try std.testing.expectEqual(@as(usize, 1), single.distinctCount());

    // A high shard index must land in a later bitmap word (word-index + bit math).
    var hi: WakeBatch = .{};
    hi.mark(0);
    hi.mark(shard_mod.max_shards - 1);
    try std.testing.expectEqual(@as(usize, 2), hi.distinctCount());
}

test "delivery fanout continues past stale and poisoned members to a later healthy member" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const ids = [_]client_model.ClientId{
        try addTestLocalClient(&server, "FanoutA", null),
        try addTestLocalClient(&server, "FanoutB", null),
        try addTestLocalClient(&server, "FanoutC", null),
    };
    for (ids) |id| _ = try server.world.join("#delivery-isolation", worldIdFromClient(id));

    // Select roles in the channel map's REAL iteration order. This makes both
    // failures precede the healthy recipient regardless of hash-table layout.
    var ordered: [ids.len]client_model.ClientId = undefined;
    var n: usize = 0;
    var members = server.world.memberIterator("#delivery-isolation") orelse return error.TestUnexpectedResult;
    while (members.next()) |member| : (n += 1) ordered[n] = clientIdFromWorld(member.*);
    try std.testing.expectEqual(ids.len, n);

    const stale_id = ordered[0];
    const poisoned_id = ordered[1];
    const healthy_id = ordered[2];
    try std.testing.expect(server.rx().clients.free(stale_id));

    const poisoned = server.connFor(poisoned_id) orelse return error.TestUnexpectedResult;
    poisoned.sendq_cap = 0;
    poisoned.send_armed = true;
    const healthy = server.connFor(healthy_id) orelse return error.TestUnexpectedResult;
    healthy.send_armed = true;

    const line = ":source!u@h PRIVMSG #delivery-isolation :survives\r\n";
    try server.broadcastChannelTagged("#delivery-isolation", .{
        .time_value = "",
        .account = null,
    }, line, null, .ordinary);

    try std.testing.expect(poisoned.delivery_gap.load(.acquire));
    try std.testing.expect(poisoned.delivery_abort_started);
    try std.testing.expectEqualStrings(line, healthy.send_buf[0..healthy.send_len]);
}

test "tagged near-max line fails atomically without retaining its prefix" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try addTestLocalClient(&server, "AtomicTag", null);
    const conn = server.connFor(id) orelse return error.TestUnexpectedResult;
    conn.session.addCap(.message_tags);
    conn.send_armed = true;

    // The body alone fits this SendQ, but `@msgid=... ` + body does not. The old
    // two-enqueue shape retained the prefix before rejecting the body; the one
    // logical-record path must reject without mutating either SendQ tier.
    var body: [default_reply_bytes - 32]u8 = @splat('x');
    body[0] = ':';
    body[body.len - 2] = '\r';
    body[body.len - 1] = '\n';
    conn.sendq_cap = body.len;

    try server.deliverTagged(id, .{
        .time_value = "",
        .account = null,
        .msgid = "0123456789abcdef0123456789abcdef",
    }, &body);
    try std.testing.expect(conn.delivery_gap.load(.acquire));
    try std.testing.expect(conn.delivery_abort_started);
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);
    try std.testing.expectEqual(@as(usize, 0), conn.send_overflow.items.len);
}

test "reusable attachment SendQ pressure retains tagged event without poisoning" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try addTestLocalClient(&server, "Durable", "durable-account");
    const conn = server.connFor(id) orelse return error.TestUnexpectedResult;
    conn.session.addCap(.message_tags);
    conn.send_armed = true; // keep the synthetic fd out of the io_uring arm path
    conn.sendq_cap = 0;

    const line = ":source!u@h PRIVMSG Durable :retained\r\n";
    try server.deliverTagged(id, .{
        .time_value = "",
        .account = null,
        .msgid = "0123456789ABCDEFGHJKMNPQRS",
    }, line);

    try std.testing.expectEqual(@as(usize, 1), server.attachment_delivery_spool.len());
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);
    try std.testing.expect(!conn.delivery_gap.load(.acquire));
    try std.testing.expect(!conn.closing);

    conn.sendq_cap = 4096;
    server.drainAttachmentSpoolForCurrentReactor();
    try std.testing.expectEqual(@as(usize, 0), server.attachment_delivery_spool.len());
    try expectContains(conn.send_buf[0..conn.send_len], "@msgid=0123456789ABCDEFGHJKMNPQRS ");
    try expectContains(conn.send_buf[0..conn.send_len], line);
    try std.testing.expect(!conn.delivery_gap.load(.acquire));
    try std.testing.expect(!conn.closing);
}

test "detached reusable attachment transfers retained event to resumed physical id" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = createTestServer(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        std.testing.allocator.destroy(server);
    }

    const old_id = try addTestLocalClient(server, "OldAttachment", null);
    const new_id = try addTestLocalClient(server, "NewAttachment", null);
    const event_id: attachment_delivery_spool.EventId = @splat(0x5a);
    _ = try server.attachment_delivery_spool.reserveBatch(&.{.{
        .client = monitorIdFromClient(old_id),
        .event_id = event_id,
        .bytes = ":source!u@h PRIVMSG NewAttachment :resume-me\r\n",
    }});

    try server.transferAttachmentDeliveries(
        monitorIdFromClient(old_id),
        monitorIdFromClient(new_id),
    );
    try std.testing.expect(!server.attachment_delivery_spool.contains(monitorIdFromClient(old_id), event_id));
    try std.testing.expect(server.attachment_delivery_spool.contains(monitorIdFromClient(new_id), event_id));

    const conn = server.connFor(new_id) orelse return error.TestUnexpectedResult;
    conn.send_armed = true;
    server.drainAttachmentSpoolForCurrentReactor();
    try std.testing.expectEqual(@as(usize, 0), server.attachment_delivery_spool.len());
    try expectContains(conn.send_buf[0..conn.send_len], "PRIVMSG NewAttachment :resume-me");
}

test "authored MESSAGE_V2 ADS1 capacity soft-fail preserves spool while mesh authorities publish" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0x6d)), "authored-spool-cut-test");
    defer identity.deinit();
    var peer_identity = try node_identity.fromSeed(@as([32]u8, @splat(0x6e)), "authored-spool-cut-test");
    defer peer_identity.deinit();
    const peer_root_hex = std.fmt.bytesToHex(peer_identity.sign_kp.public_key, .lower);
    const peer_roots = [_][]const u8{&peer_root_hex};
    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
        .node_identity = &identity,
        .crypto_io = std.testing.io,
        .mesh_trust_roots = &peer_roots,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try addTestLocalClient(&server, "DurableAuthor", "durable-author");
    const conn = server.connFor(id) orelse return error.TestUnexpectedResult;
    conn.session.addCap(.message_tags);

    var limited_spool = try attachment_delivery_spool.Spool.init(allocator, .{
        .max_attachments = 1,
        .max_records = 1,
        .max_total_bytes = 512,
        .max_record_bytes = 256,
    });
    std.mem.swap(attachment_delivery_spool.Spool, &server.attachment_delivery_spool, &limited_spool);
    defer {
        std.mem.swap(attachment_delivery_spool.Spool, &server.attachment_delivery_spool, &limited_spool);
        limited_spool.deinit();
    }
    _ = try server.attachment_delivery_spool.reserveBatch(&.{.{
        .client = monitorIdFromClient(id),
        .event_id = @splat(0x11),
        .bytes = ":seed!u@h PRIVMSG DurableAuthor :occupy\r\n",
    }});

    const spool_before = try server.attachment_delivery_spool.encodeCheckpoint(allocator);
    defer allocator.free(spool_before);

    // ADS1 spool pressure soft-fails the attachment batch only. Durable
    // membership is configured, so RVG2/RVL2/RVO2 must still publish; the spool
    // itself stays byte-identical so a full ADS1 never corrupts retained rows.
    const admitted = try server.admitAuthoredRelayV2(
        .privmsg,
        "#durable",
        0,
        "DurableAuthor!u@h",
        "durable-author",
        "",
        "",
        "soft-fail-spool",
        .channel,
        "",
        null,
        0,
        null,
        server.nextMeshHlc(),
        null,
        .{
            .recipients = &.{id},
            .line = ":DurableAuthor!u@h PRIVMSG #durable :soft-fail-spool\r\n",
        },
    );
    var accepted = admitted orelse return error.TestExpectedEqual;
    defer accepted.deinit(allocator);
    try std.testing.expect(!accepted.has_attachment_batch);
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_event_log.len());
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_outbox.len());

    const spool_after = try server.attachment_delivery_spool.encodeCheckpoint(allocator);
    defer allocator.free(spool_after);
    try std.testing.expectEqualSlices(u8, spool_before, spool_after);
    try std.testing.expectEqual(@as(usize, 1), server.attachment_delivery_spool.len());
}

// Once durable MESSAGE_V2 admission succeeds, ADS1 attachment pressure may
// soft-fail to ordinary SendQ. PRIVMSG/NOTICE must still fan out to local
// channel members without FAIL because RVG2/Lotus/RVL2/RVO2 already accepted
// the event. This is intentionally narrower than a durable-admission failure,
// which remains fail-closed before any delivery.
test "threaded server: PRIVMSG NOTICE ADS1 soft-fail after durable admission still delivers locally" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0x71)), "ads1-soft-fail");
    defer identity.deinit();
    var peer_identity = try node_identity.fromSeed(@as([32]u8, @splat(0x72)), "ads1-soft-fail");
    defer peer_identity.deinit();
    const local_root = std.fmt.bytesToHex(identity.sign_kp.public_key, .lower);
    const peer_root = std.fmt.bytesToHex(peer_identity.sign_kp.public_key, .lower);
    const peer_roots = [_][]const u8{&peer_root};
    const roster = [_][]const u8{ &local_root, &peer_root };

    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
        .node_identity = &identity,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &peer_roots,
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 1,
        .relay_v2_roster = &roster,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expect(server.authoredRelayV2Configured());

    const sender_id = try addTestLocalClient(&server, "LocalAuthor", "local-author");
    const member_id = try addTestLocalClient(&server, "LocalMember", "local-member");
    const sender = server.connFor(sender_id) orelse return error.TestUnexpectedResult;
    const member = server.connFor(member_id) orelse return error.TestUnexpectedResult;
    sender.session.addCap(.message_tags);
    sender.session.addCap(.standard_replies);
    member.session.addCap(.message_tags);
    member.send_armed = true;
    sender.send_armed = true;
    _ = try server.world.join("#ads1-soft", worldIdFromClient(sender_id));
    _ = try server.world.join("#ads1-soft", worldIdFromClient(member_id));

    // Saturate ADS1 so attachment-batch preparation returns CapacityExceeded.
    // The durable mesh authorities still have capacity and must accept.
    var limited_spool = try attachment_delivery_spool.Spool.init(allocator, .{
        .max_attachments = 1,
        .max_records = 1,
        .max_total_bytes = 512,
        .max_record_bytes = 256,
    });
    std.mem.swap(attachment_delivery_spool.Spool, &server.attachment_delivery_spool, &limited_spool);
    defer {
        std.mem.swap(attachment_delivery_spool.Spool, &server.attachment_delivery_spool, &limited_spool);
        limited_spool.deinit();
    }
    _ = try server.attachment_delivery_spool.reserveBatch(&.{.{
        .client = monitorIdFromClient(member_id),
        .event_id = @splat(0x22),
        .bytes = ":seed!u@h PRIVMSG LocalMember :occupy\r\n",
    }});

    member.send_len = 0;
    member.send_offset = 0;
    sender.send_len = 0;
    sender.send_offset = 0;
    try server.messageOne(sender_id, sender, "PRIVMSG", "#ads1-soft", "ads1-soft-privmsg", null);
    try expectContains(member.send_buf[0..member.send_len], "PRIVMSG #ads1-soft :ads1-soft-privmsg");
    try std.testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "TEMPORARILY_UNAVAILABLE") == null);
    try std.testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "FAIL PRIVMSG") == null);
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_event_log.len());
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_outbox.len());
    try std.testing.expectEqual(@as(usize, 1), server.attachment_delivery_spool.len());

    // Lotus published inside the same durable-admission cut.
    var hbuf: [4]lotus.Message = undefined;
    const recorded = server.history.latest("#ads1-soft", hbuf.len, &hbuf) catch &.{};
    try std.testing.expect(recorded.len >= 1);
    try std.testing.expectEqualStrings("ads1-soft-privmsg", recorded[0].text);

    // NOTICE: same post-admit ADS1 soft-fail delivery, and never an error reply.
    member.send_len = 0;
    member.send_offset = 0;
    sender.send_len = 0;
    sender.send_offset = 0;
    try server.messageOne(sender_id, sender, "NOTICE", "#ads1-soft", "ads1-soft-notice", null);
    try expectContains(member.send_buf[0..member.send_len], "NOTICE #ads1-soft :ads1-soft-notice");
    try std.testing.expectEqual(@as(usize, 0), sender.send_len); // NOTICE never errors
    try std.testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "TEMPORARILY_UNAVAILABLE") == null);
    try std.testing.expectEqual(@as(usize, 2), server.relay_v2_event_log.len());
    try std.testing.expectEqual(@as(usize, 2), server.relay_v2_outbox.len());
    try std.testing.expectEqual(@as(usize, 1), server.attachment_delivery_spool.len());
}

// Multi-shard post-admit soft-fail: ordinary delivery must still cross the
// fabric (stable DeliverBuf copy → wake-after-enqueue → owner drain) after ADS1
// is saturated. A reusable-session recipient on a foreign shard must not be
// left on the prepared_batch wake-only path (empty spool → silent drop).
test "threaded server: cross-shard PRIVMSG ADS1 soft-fail after durable admission reaches foreign member" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    defer server_mod.current_reactor = null;

    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0x73)), "cross-shard-ads1-soft");
    defer identity.deinit();
    var peer_identity = try node_identity.fromSeed(@as([32]u8, @splat(0x74)), "cross-shard-ads1-soft");
    defer peer_identity.deinit();
    const local_root = std.fmt.bytesToHex(identity.sign_kp.public_key, .lower);
    const peer_root = std.fmt.bytesToHex(peer_identity.sign_kp.public_key, .lower);
    const peer_roots = [_][]const u8{&peer_root};
    const roster = [_][]const u8{ &local_root, &peer_root };

    var server = Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
        .node_id = identity.shortId(),
        .node_identity = &identity,
        .crypto_io = std.testing.io,
        .require_secured = true,
        .mesh_trust_roots = &peer_roots,
        .relay_v2_authoring = .active,
        .relay_v2_activation_epoch = 1,
        .relay_v2_roster = &roster,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    if (server.reactors.len < 2) return error.SkipZigTest;
    server.fabric = reactor_fabric.ReactorFabric.init(server.allocator, server.reactors.len) catch |err| switch (err) {
        error.ReactorWakeUnsupported => return error.SkipZigTest,
        else => return err,
    };
    try std.testing.expect(server.authoredRelayV2Configured());

    // Pin sender on shard 0, member on shard 1 (foreign relative to author).
    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    server_mod.current_reactor = &server.reactors[0];
    const sender_id = try addTestLocalClient(&server, "ShardAuthor", "shard-author");
    const sender = server.connFor(sender_id) orelse return error.TestUnexpectedResult;
    sender.session.addCap(.message_tags);
    sender.session.addCap(.standard_replies);
    sender.send_armed = true;

    server_mod.current_reactor = &server.reactors[1];
    const member_id = try addTestLocalClient(&server, "ShardMember", "shard-member");
    const member = server.connFor(member_id) orelse return error.TestUnexpectedResult;
    member.session.addCap(.message_tags);
    member.send_armed = true;
    try std.testing.expectEqual(@as(u12, 1), member_id.shard);

    // World membership is shared; join both under the world write lock geometry
    // of a single-threaded test (no concurrent reactor owns the lock).
    server_mod.current_reactor = &server.reactors[0];
    _ = try server.world.join("#xshard-ads1", worldIdFromClient(sender_id));
    _ = try server.world.join("#xshard-ads1", worldIdFromClient(member_id));

    // Saturate ADS1 so durable attachment reservation soft-fails.
    var limited_spool = try attachment_delivery_spool.Spool.init(allocator, .{
        .max_attachments = 1,
        .max_records = 1,
        .max_total_bytes = 512,
        .max_record_bytes = 256,
    });
    std.mem.swap(attachment_delivery_spool.Spool, &server.attachment_delivery_spool, &limited_spool);
    defer {
        std.mem.swap(attachment_delivery_spool.Spool, &server.attachment_delivery_spool, &limited_spool);
        limited_spool.deinit();
    }
    _ = try server.attachment_delivery_spool.reserveBatch(&.{.{
        .client = monitorIdFromClient(member_id),
        .event_id = @splat(0x33),
        .bytes = ":seed!u@h PRIVMSG ShardMember :occupy\r\n",
    }});

    member.send_len = 0;
    member.send_offset = 0;
    sender.send_len = 0;
    sender.send_offset = 0;
    server_mod.current_reactor = &server.reactors[0];
    try server.messageOne(sender_id, sender, "PRIVMSG", "#xshard-ads1", "cross-shard-ads1-soft", null);
    try std.testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "TEMPORARILY_UNAVAILABLE") == null);
    try std.testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "FAIL PRIVMSG") == null);
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_event_log.len());
    try std.testing.expectEqual(@as(usize, 1), server.relay_v2_outbox.len());
    try std.testing.expectEqual(@as(usize, 1), server.attachment_delivery_spool.len());

    // Author's reactor enqueued a DeliverMsg; owning reactor drains fabric into
    // the foreign ConnState's inline send_buf (address-stable, single-writer).
    server_mod.current_reactor = &server.reactors[1];
    server.drainFabric();
    try expectContains(member.send_buf[0..member.send_len], "PRIVMSG #xshard-ads1 :cross-shard-ads1-soft");
    // Buffer returned to the target shard pool (release-exactly-once).
    const reclaimed = server.fabric.?.acquire(1, "reclaimed") orelse return error.TestExpectedEqual;
    server.fabric.?.release(1, reclaimed);
}

test "tracking at cap preserves detached spool and leaves newcomer untracked" {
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

    const old_id = try addTestLocalClient(&server, "OldToken", "shared-account");
    const old_conn = server.connFor(old_id) orelse return error.TestUnexpectedResult;
    old_conn.session.addCap(.message_tags);
    old_conn.send_armed = true;
    old_conn.sendq_cap = 0;
    try server.deliverTagged(old_id, .{
        .time_value = "",
        .account = null,
        .msgid = "0123456789ABCDEFGHJKMNPQRT",
    }, ":source!u@h PRIVMSG OldToken :old-token-secret\r\n");
    try std.testing.expectEqual(@as(usize, 1), server.attachment_delivery_spool.len());
    try std.testing.expect(server.sessions.markDetached("shared-account", monitorIdFromClient(old_id)));

    const new_id = try addTestLocalClient(&server, "NewToken", "shared-account");
    const new_conn = server.connFor(new_id) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 1), server.attachment_delivery_spool.len());
    try std.testing.expect(server.sessions.containsClient("shared-account", monitorIdFromClient(old_id)));
    try std.testing.expect(!server.sessions.containsClient("shared-account", monitorIdFromClient(new_id)));
    try std.testing.expect(std.mem.indexOf(u8, new_conn.send_buf[0..new_conn.send_len], "old-token-secret") == null);
}

test "logout retires pending attachment rows before socket close and later token reuse" {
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

    const old_id = try addTestLocalClient(&server, "LogoutOld", "logout-account");
    const old_conn = server.connFor(old_id) orelse return error.TestUnexpectedResult;
    old_conn.session.addCap(.message_tags);
    old_conn.send_armed = true;
    old_conn.sendq_cap = 0;
    try server.deliverTagged(old_id, .{
        .time_value = "",
        .account = null,
        .msgid = "0123456789ABCDEFGHJKMNPQRV",
    }, ":source!u@h PRIVMSG LogoutOld :logout-secret\r\n");
    try std.testing.expectEqual(@as(usize, 1), server.attachment_delivery_spool.len());

    old_conn.sendq_cap = 4096;
    const old_token = old_conn.token;
    try server.handleLogout(old_id, old_conn);
    try std.testing.expectEqual(@as(usize, 0), server.attachment_delivery_spool.len());
    try std.testing.expect(!server.sessions.containsClient("logout-account", monitorIdFromClient(old_id)));
    try server.closeConn(old_token, "logout retirement test");

    const newcomer_id = try addTestLocalClient(&server, "LogoutNew", "logout-account");
    const newcomer = server.connFor(newcomer_id) orelse return error.TestUnexpectedResult;
    newcomer.send_armed = true;
    server.drainAttachmentSpoolForCurrentReactor();
    try std.testing.expectEqual(@as(usize, 0), server.attachment_delivery_spool.len());
    try std.testing.expect(std.mem.indexOf(u8, newcomer.send_buf[0..newcomer.send_len], "logout-secret") == null);
}

test "account rebind retires pending attachment rows before socket close and old-account reuse" {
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

    const old_id = try addTestLocalClient(&server, "RebindOld", "first-account");
    const old_conn = server.connFor(old_id) orelse return error.TestUnexpectedResult;
    old_conn.session.addCap(.message_tags);
    old_conn.send_armed = true;
    old_conn.sendq_cap = 0;
    try server.deliverTagged(old_id, .{
        .time_value = "",
        .account = null,
        .msgid = "0123456789ABCDEFGHJKMNPQRW",
    }, ":source!u@h PRIVMSG RebindOld :rebind-secret\r\n");
    try std.testing.expectEqual(@as(usize, 1), server.attachment_delivery_spool.len());

    old_conn.sendq_cap = 4096;
    const old_token = old_conn.token;
    try server.finishLogin(old_conn, "second-account");
    try std.testing.expectEqual(@as(usize, 0), server.attachment_delivery_spool.len());
    try std.testing.expect(!server.sessions.containsClient("first-account", monitorIdFromClient(old_id)));
    try std.testing.expect(server.sessions.containsClient("second-account", monitorIdFromClient(old_id)));
    try server.closeConn(old_token, "account rebind retirement test");

    const newcomer_id = try addTestLocalClient(&server, "RebindNew", "first-account");
    const newcomer = server.connFor(newcomer_id) orelse return error.TestUnexpectedResult;
    newcomer.send_armed = true;
    server.drainAttachmentSpoolForCurrentReactor();
    try std.testing.expectEqual(@as(usize, 0), server.attachment_delivery_spool.len());
    try std.testing.expect(std.mem.indexOf(u8, newcomer.send_buf[0..newcomer.send_len], "rebind-secret") == null);
}

test "cross-shard deliver: pool-exhaustion drops are counted, never silent" {
    // FIX A: when a shard's pool/inbox is saturated the fan-out sheds load rather
    // than block the reactor — but the drop MUST be observable (counter/warn), not
    // a silent black-hole. Drive one delivery into a deliberately-exhausted shard
    // pool and assert the drop counter rises by exactly one.
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    if (server.reactors.len < 2) return error.SkipZigTest;

    server.fabric = reactor_fabric.ReactorFabric.init(server.allocator, server.reactors.len) catch |err| switch (err) {
        error.ReactorWakeUnsupported => return error.SkipZigTest,
        else => return err,
    };

    const prev_reactor = server_mod.current_reactor;
    defer server_mod.current_reactor = prev_reactor;
    server_mod.current_reactor = &server.reactors[1];
    const target = try server.rx().clients.alloc(ConnState.init(-1));
    const target_conn = server.rx().clients.get(target).?;
    target_conn.token = try tokenFromId(target);
    server_mod.current_reactor = &server.reactors[0]; // send FROM shard 0

    const fabric = &server.fabric.?;
    // Exhaust shard 1's per-shard pool so every cross-shard acquire for shard 1
    // fails; hold the buffers for the whole test.
    var held: [reactor_fabric.ReactorFabric.pool_slots]*reactor_fabric.DeliverBuf = undefined;
    for (0..held.len) |i| held[i] = fabric.acquire(1, "x") orelse return error.TestExpectedEqual;
    defer for (held) |b| fabric.release(1, b);

    // Independence: shard 0's pool is untouched while shard 1 is dry (per-shard
    // pools scale the budget rather than sharing one fixed pool).
    const probe = fabric.acquire(0, "y") orelse return error.TestExpectedEqual;
    fabric.release(0, probe);

    const before = server.crossShardDrops();
    // A live exact-generation client pinned to shard 1. The bounded retry must
    // give up, count exactly one drop, and poison that recipient so it cannot
    // remain connected after silently missing an ordered stream record.
    try server.enqueueDelivery(target, "PRIVMSG #x :hi\r\n");
    try std.testing.expectEqual(before + 1, server.crossShardDrops());
    try std.testing.expect(target_conn.delivery_gap.load(.acquire));
}

test "cross-shard delivery poison: saturated special broadcasts poison only matching subscribers" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    if (server.reactors.len < 2) return error.SkipZigTest;
    server.fabric = reactor_fabric.ReactorFabric.init(server.allocator, server.reactors.len) catch |err| switch (err) {
        error.ReactorWakeUnsupported => return error.SkipZigTest,
        else => return err,
    };

    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    server_mod.current_reactor = &server.reactors[1];

    const observe_match_id = try server.rx().clients.alloc(ConnState.init(-1));
    const observe_match = server.rx().clients.get(observe_match_id).?;
    observe_match.token = try tokenFromId(observe_match_id);
    try observe_match.session.setNick("ObserveMatch");
    try reconcileTestOper(&observe_match.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
    try server.observe.set(
        LinuxServer.observeKey(observe_match),
        "watch*!*@*",
        observe_mod.Action.connect.bit(),
        server.nowMs(),
    );

    const observe_decoy_id = try server.rx().clients.alloc(ConnState.init(-1));
    const observe_decoy = server.rx().clients.get(observe_decoy_id).?;
    observe_decoy.token = try tokenFromId(observe_decoy_id);
    try observe_decoy.session.setNick("ObserveDecoy");
    try reconcileTestOper(&observe_decoy.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
    try server.observe.set(
        LinuxServer.observeKey(observe_decoy),
        "watch*!*@*",
        observe_mod.Action.quit.bit(),
        server.nowMs(),
    );

    const event_match_id = try server.rx().clients.alloc(ConnState.init(-1));
    const event_match = server.rx().clients.get(event_match_id).?;
    event_match.token = try tokenFromId(event_match_id);
    try event_match.session.setNick("EventMatch");
    try reconcileTestOper(&event_match.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
    event_match.session.setEventMask(event_spine.CategoryMask.only(.policy));

    const event_decoy_id = try server.rx().clients.alloc(ConnState.init(-1));
    const event_decoy = server.rx().clients.get(event_decoy_id).?;
    event_decoy.token = try tokenFromId(event_decoy_id);
    try event_decoy.session.setNick("EventDecoy");
    try reconcileTestOper(&event_decoy.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
    event_decoy.session.setEventMask(event_spine.CategoryMask.only(.kill));

    // Saturate only the destination shard's pool. Both special broadcast kinds
    // must convert their failed shared record into exact-recipient poison instead
    // of merely incrementing the drop counter.
    const fabric = &server.fabric.?;
    var held: [reactor_fabric.ReactorFabric.pool_slots]*reactor_fabric.DeliverBuf = undefined;
    for (0..held.len) |i| held[i] = fabric.acquire(1, "held") orelse return error.TestExpectedEqual;
    defer for (held) |buf| fabric.release(1, buf);

    server_mod.current_reactor = &server.reactors[0];
    const before = server.crossShardDrops();
    server.deliverObserveLocal("origin.test", .connect, .{
        .nick = "watch-client",
        .user = "user",
        .host = "host.test",
        .account = null,
        .detail = "connected",
    });
    server.deliverOperEventLocal("origin.test", .policy, .notice, "#scope", "POLICY saturated-special");

    try std.testing.expectEqual(before + 2, server.crossShardDrops());
    try std.testing.expect(observe_match.delivery_gap.load(.acquire));
    try std.testing.expect(!observe_decoy.delivery_gap.load(.acquire));
    try std.testing.expect(event_match.delivery_gap.load(.acquire));
    try std.testing.expect(!event_decoy.delivery_gap.load(.acquire));
}

test "cross-shard delivery poison: stale generation never aborts reused slot" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    if (server.reactors.len < 2) return error.SkipZigTest;

    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    server_mod.current_reactor = &server.reactors[1];
    const stale_id = try server.rx().clients.alloc(ConnState.init(-1));
    server.rx().clients.get(stale_id).?.token = try tokenFromId(stale_id);
    try std.testing.expect(server.rx().clients.free(stale_id));
    const current_id = try server.rx().clients.alloc(ConnState.init(-1));
    const current_conn = server.rx().clients.get(current_id).?;
    current_conn.token = try tokenFromId(current_id);
    try std.testing.expectEqual(stale_id.slot, current_id.slot);
    try std.testing.expect(stale_id.gen != current_id.gen);

    server_mod.current_reactor = &server.reactors[0];
    // With no fabric, enqueue must publish poison directly. The stale handle is
    // rejected by generation before the atomic is touched; the current handle is
    // marked, proving slot reuse cannot redirect an old failure.
    try std.testing.expectEqual(
        LinuxServer.DeliveryOutcome.target_gone,
        server.enqueueDeliveryMaybeCloseEx(stale_id, "old", .{
            .close_after = false,
            .close_reason = "unused",
            .preframed_secure = false,
        }),
    );
    try std.testing.expect(!current_conn.delivery_gap.load(.acquire));
    try std.testing.expectEqual(
        LinuxServer.DeliveryOutcome.poisoned,
        server.enqueueDeliveryMaybeCloseEx(current_id, "current", .{
            .close_after = false,
            .close_reason = "unused",
            .preframed_secure = false,
        }),
    );
    try std.testing.expect(current_conn.delivery_gap.load(.acquire));
}

test "cross-shard delivery poison: partial chunk pool exhaustion aborts exact target" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    if (server.reactors.len < 2) return error.SkipZigTest;
    server.fabric = reactor_fabric.ReactorFabric.init(server.allocator, server.reactors.len) catch |err| switch (err) {
        error.ReactorWakeUnsupported => return error.SkipZigTest,
        else => return err,
    };

    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    server_mod.current_reactor = &server.reactors[1];
    const target_id = try server.rx().clients.alloc(ConnState.init(-1));
    const target = server.rx().clients.get(target_id).?;
    target.token = try tokenFromId(target_id);
    target.send_armed = true; // keep the poisoned slot inspectable after owner drain

    const fabric = &server.fabric.?;
    var held: [reactor_fabric.ReactorFabric.pool_slots - 1]*reactor_fabric.DeliverBuf = undefined;
    for (0..held.len) |i| held[i] = fabric.acquire(1, "held") orelse return error.TestExpectedEqual;
    defer for (held) |buf| fabric.release(1, buf);

    server_mod.current_reactor = &server.reactors[0];
    const payload: [deliver_handle.max_bytes + 1]u8 = @splat('x');
    const before = server.crossShardDrops();
    const outcome = server.enqueueDeliveryMaybeCloseEx(target_id, &payload, .{
        .close_after = false,
        .close_reason = "unused",
        .preframed_secure = false,
    });
    try std.testing.expectEqual(LinuxServer.DeliveryOutcome.poisoned, outcome);
    try std.testing.expectEqual(before + 1, server.crossShardDrops());
    try std.testing.expect(target.delivery_gap.load(.acquire));

    // The first 4096-byte chunk was already queued when the second allocation
    // failed. Owner-side poison observation must drop it rather than append a
    // valid-looking prefix of the logical record.
    server_mod.current_reactor = &server.reactors[1];
    server.drainFabric();
    try std.testing.expect(target.delivery_abort_started);
    try std.testing.expect(target.closing);
    try std.testing.expectEqual(@as(usize, 0), target.send_len);
    const reclaimed = fabric.acquire(1, "reclaimed") orelse return error.TestExpectedEqual;
    fabric.release(1, reclaimed);
    // Reclamation is a semantic terminal receipt, independent of the SEND
    // storage lifetime that deliberately keeps the poisoned slot inspectable.
    try std.testing.expect(target.send_armed);
    const healthy_id = try server.rx().clients.alloc(ConnState.init(-1));
    const healthy = server.rx().clients.get(healthy_id).?;
    healthy.token = try tokenFromId(healthy_id);
    healthy.overflow_allocator = server.allocator;
    healthy.test_sendq_capture = true;
    server_mod.current_reactor = &server.reactors[0];
    const after_gap = "healthy after partial-record refusal";
    try std.testing.expectEqual(LinuxServer.DeliveryOutcome.delivered, server.enqueueDeliveryMaybeCloseEx(healthy_id, after_gap, .{ .close_after = false, .close_reason = "unused", .preframed_secure = false }));
    server_mod.current_reactor = &server.reactors[1];
    server.drainFabric();
    try std.testing.expectEqualStrings(after_gap, healthy.send_buf[0..healthy.send_len]);
    const poisoned = server.rx().clients.get(target_id).?;
    try std.testing.expect(poisoned.send_armed and poisoned.closing and poisoned.delivery_abort_started);
    try std.testing.expectEqual(@as(usize, 0), poisoned.send_len);
}

test "cross-shard delivery poison: target SendQ overflow isolates later recipient" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    if (server.reactors.len < 2) return error.SkipZigTest;
    server.fabric = reactor_fabric.ReactorFabric.init(server.allocator, server.reactors.len) catch |err| switch (err) {
        error.ReactorWakeUnsupported => return error.SkipZigTest,
        else => return err,
    };

    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    server_mod.current_reactor = &server.reactors[1];
    const blocked_id = try server.rx().clients.alloc(ConnState.init(-1));
    const blocked = server.rx().clients.get(blocked_id).?;
    blocked.token = try tokenFromId(blocked_id);
    blocked.sendq_cap = 4;
    blocked.send_armed = true;
    const healthy_id = try server.rx().clients.alloc(ConnState.init(-1));
    const healthy = server.rx().clients.get(healthy_id).?;
    healthy.token = try tokenFromId(healthy_id);
    healthy.send_armed = true;

    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expectEqual(
        LinuxServer.DeliveryOutcome.delivered,
        server.enqueueDeliveryMaybeCloseEx(blocked_id, "overflow", .{
            .close_after = false,
            .close_reason = "unused",
            .preframed_secure = false,
        }),
    );
    try std.testing.expectEqual(
        LinuxServer.DeliveryOutcome.delivered,
        server.enqueueDeliveryMaybeCloseEx(healthy_id, "later-ok", .{
            .close_after = false,
            .close_reason = "unused",
            .preframed_secure = false,
        }),
    );

    server_mod.current_reactor = &server.reactors[1];
    server.drainFabric();
    try std.testing.expect(blocked.delivery_gap.load(.acquire));
    try std.testing.expect(blocked.delivery_abort_started);
    try std.testing.expect(blocked.closing);
    try std.testing.expectEqual(@as(usize, 0), blocked.send_len);
    try std.testing.expect(!healthy.delivery_gap.load(.acquire));
    try std.testing.expectEqualStrings("later-ok", healthy.send_buf[0..healthy.send_len]);
}

test "cross-shard delivery poison: recv executes no later command" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    if (server.reactors.len < 2) return error.SkipZigTest;

    const previous = server_mod.current_reactor;
    defer server_mod.current_reactor = previous;
    server_mod.current_reactor = &server.reactors[1];
    const target_id = try server.rx().clients.alloc(ConnState.init(-1));
    const target = server.rx().clients.get(target_id).?;
    target.token = try tokenFromId(target_id);
    try target.session.setNick("Before");
    try server.world.registerNick("Before", worldIdFromClient(target_id));
    const command = "NICK After\r\n";
    @memcpy(target.recv_buf[0..command.len], command);
    target.send_armed = true; // model a CQE still owning the send buffer

    server_mod.current_reactor = &server.reactors[0];
    try std.testing.expectEqual(
        LinuxServer.DeliveryOutcome.poisoned,
        server.poisonDeliveryGeneration(target_id),
    );
    server_mod.current_reactor = &server.reactors[1];
    try server.handleRecv(.{
        .token = target.token,
        .res = @intCast(command.len),
        .more = false,
    });
    try std.testing.expectEqualStrings("Before", target.session.displayName());
    try std.testing.expect(server.world.findNick("After") == null);
    try std.testing.expect(target.delivery_abort_started);
    try std.testing.expect(target.closing);
    try std.testing.expectEqualStrings(LinuxServer.delivery_gap_reason, target.close_reason);
}

test "cross-shard delivery poison: send CQE discards inline and overflow tails before retryable close" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var server = Server.init(failing.allocator(), .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable, error.AddressInUse => return error.SkipZigTest,
        else => return err,
    };
    defer {
        failing.fail_index = std.math.maxInt(usize);
        server.deinit();
    }

    const owner_id = try addTestLocalClient(&server, "GapOwner", "gap-acct");
    const sibling_id = try addTestLocalClient(&server, "GapSibling", "gap-acct");
    const owner = server.connFor(owner_id).?;
    const sibling = server.connFor(sibling_id).?;
    server.world.unregisterNick(worldIdFromClient(sibling_id));
    try sibling.session.setNick("GapOwner");
    const token = server.sessions.resumeHandleForClient("gap-acct", monitorIdFromClient(owner_id)).?.token;
    try std.testing.expect(server.sessions.joinTokenGroup("gap-acct", monitorIdFromClient(sibling_id), token));

    const inline_tail = "armed-inline-tail";
    @memcpy(owner.send_buf[0..inline_tail.len], inline_tail);
    owner.send_len = inline_tail.len;
    owner.send_offset = 3;
    owner.send_armed = true;
    owner.overflow_allocator = server.allocator;
    try owner.send_overflow.appendSlice(owner.overflow_allocator, "queued-overflow-tail");
    owner.delivery_gap.store(true, .release);

    // The send CQE releases the kernel's inline-buffer reference. Force the
    // subsequent exact-session handoff staging allocation to fail so closeConn
    // retains this slot, letting us inspect the state after handleSend: neither
    // the unsent inline suffix nor any later overflow bytes may survive.
    failing.fail_index = failing.alloc_index;
    try server.handleSend(.{
        .token = owner.token,
        .res = 3,
        .more = false,
        .notif = false,
    });
    failing.fail_index = std.math.maxInt(usize);

    const retained = server.connFor(owner_id) orelse return error.TestUnexpectedResult;
    try std.testing.expect(retained.delivery_abort_started);
    try std.testing.expect(retained.closing);
    try std.testing.expect(retained.session_handoff_retry);
    try std.testing.expect(!retained.send_armed);
    try std.testing.expectEqual(@as(usize, 0), retained.send_offset);
    try std.testing.expectEqual(@as(usize, 0), retained.send_len);
    try std.testing.expectEqual(@as(usize, 0), retained.send_overflow.items.len);
    try std.testing.expectEqual(@as(usize, 0), retained.send_overflow.capacity);
    try std.testing.expectEqualStrings(LinuxServer.delivery_gap_reason, retained.close_reason);
}

test "threaded server: DATA STATUSMSG target reaches ops only" {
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
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try writeAllFd(fd_c, "NICK C\r\nUSER carol 0 * :Carol\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&b, " 001 B ", 200);
    try recvUntil(&c, " 001 C ", 200);
    try writeAllFd(fd_a, "IRCX\r\n");
    try writeAllFd(fd_b, "IRCX\r\n");
    try writeAllFd(fd_c, "IRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);
    try recvUntil(&b, " 800 B 1 0 ", 200);
    try recvUntil(&c, " 800 C 1 0 ", 200);
    // Serialize the joins so A is deterministically first (channel-op) before
    // B/C join — the sharded reactor pool otherwise races on who becomes op.
    try writeAllFd(fd_a, "JOIN #ds\r\n");
    try recvUntil(&a, " 366 A #ds ", 200);
    try writeAllFd(fd_b, "JOIN #ds\r\n");
    try recvUntil(&b, " 366 B #ds ", 200);
    try writeAllFd(fd_c, "JOIN #ds\r\n");
    try recvUntil(&c, " 366 C #ds ", 200);
    try writeAllFd(fd_a, "MODE #ds +o B\r\n");
    try recvUntil(&b, "MODE #ds +o B", 200);

    b.reset();
    c.reset();
    try writeAllFd(fd_a, "DATA @#ds TAG :ops\r\n");
    try recvUntil(&b, ":A!alice@localhost DATA @#ds TAG :ops\r\n", 200);
    try c.readAvailable();
    try std.testing.expect(std.mem.indexOf(u8, c.written(), "DATA @#ds TAG :ops") == null);

    c.reset();
    try writeAllFd(fd_c, "DATA @#ds TAG :sneaky\r\n");
    try recvUntil(&c, " 482 C @#ds ", 200);
}

test "threaded server: LISTX filters on real channel SUBJECT from the PROP store" {
    // Proves the LISTX handler reads real channel data (not hardcoded blanks):
    // the S= subject filter must match a channel whose SUBJECT prop was set and
    // exclude one with no subject.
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
    const alloc = std.testing.allocator;
    const a = try alloc.create(LiveClient);
    defer alloc.destroy(a);
    a.* = .{ .fd = fd_a };
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(a, " 001 A ", 200);
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(a, " 800 A 1 0 ", 200);
    try writeAllFd(fd_a, "JOIN #alpha\r\n");
    try recvUntil(a, " 366 A #alpha ", 200);
    try writeAllFd(fd_a, "JOIN #beta\r\n");
    try recvUntil(a, " 366 A #beta ", 200);
    a.reset();
    try writeAllFd(fd_a, "PROP #alpha SUBJECT :ziglang\r\n");
    try recvUntil(a, " 818 A #alpha ", 200);

    // S=zig* matches #alpha's real subject and excludes #beta (no subject).
    a.reset();
    try writeAllFd(fd_a, "LISTX S=zig*\r\n");
    try recvUntil(a, " 817 ", 200); // RPL_LISTXEND
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "#alpha") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "#beta") == null);
}

test "threaded server: LISTX inclusive >=N member-count threshold includes the boundary" {
    // Proves the inclusive member-count filter over the real wire: a single
    // client in #alpha makes it a 1-member channel, so `>=1` must include it
    // where the strict `>1` (which the daemon already supported) excludes it.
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
    const alloc = std.testing.allocator;
    const a = try alloc.create(LiveClient);
    defer alloc.destroy(a);
    a.* = .{ .fd = fd_a };
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(a, " 001 A ", 200);
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(a, " 800 A 1 0 ", 200);
    try writeAllFd(fd_a, "JOIN #alpha\r\n");
    try recvUntil(a, " 366 A #alpha ", 200);

    // `>=1` includes the 1-member channel (inclusive boundary).
    a.reset();
    try writeAllFd(fd_a, "LISTX >=1\r\n");
    try recvUntil(a, " 817 ", 200); // RPL_LISTXEND
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " 812 A #alpha ") != null);

    // Strict `>1` excludes it: the 812 entry must be absent.
    a.reset();
    try writeAllFd(fd_a, "LISTX >1\r\n");
    try recvUntil(a, " 817 ", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " 812 A #alpha ") == null);
}

test "threaded server: LISTX emits PICS 813 after channel entries" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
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
        try writeAllFd(fd_a, "IRCX\r\n");
        try recvUntil(&a, " 800 A 1 0 ", 200);
        try writeAllFd(fd_a, "JOIN #alpha\r\n");
        try recvUntil(&a, " 366 A #alpha ", 200);
        // Seed PICS AFTER the creating JOIN: channel creation clearChannel-purges any
        // pre-seeded IRCX state, so seeding before would be wiped before LISTX.
        _ = try server.props.setProp(
            try ircx_prop_store.Entity.fromId("#alpha"),
            "PICS",
            "rated-safe",
            .{ .id = "server", .access = .server },
        );
        try writeAllFd(fd_a, "JOIN #beta\r\n");
        try recvUntil(&a, " 366 A #beta ", 200);

        a.reset();
        try writeAllFd(fd_a, "LISTX\r\n");
        try recvUntil(&a, " 817 ", 200);

        const written = a.written();
        const entry_index = std.mem.indexOf(u8, written, " 812 A #alpha ") orelse return error.TestExpectedEqual;
        const pics_index = std.mem.indexOf(u8, written, " 813 A #alpha :rated-safe\r\n") orelse return error.TestExpectedEqual;
        try std.testing.expect(pics_index > entry_index);
        try std.testing.expect(std.mem.indexOf(u8, written, " 813 A #beta ") == null);
    } else return error.SkipZigTest;
}

test "threaded server: PROP set/get gated by channel-op" {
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
    const alloc = std.testing.allocator;
    const a = try alloc.create(LiveClient);
    defer alloc.destroy(a);
    const b = try alloc.create(LiveClient);
    defer alloc.destroy(b);
    a.* = .{ .fd = fd_a };
    b.* = .{ .fd = fd_b };
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(a, " 001 A ", 200);
    try recvUntil(b, " 001 B ", 200);
    try writeAllFd(fd_a, "IRCX\r\n");
    try writeAllFd(fd_b, "IRCX\r\n");
    try recvUntil(a, " 800 A 1 0 ", 200);
    try recvUntil(b, " 800 B 1 0 ", 200);
    try writeAllFd(fd_a, "JOIN #p\r\n");
    try recvUntil(a, " 366 A #p ", 200);
    // Founder A sets a channel property and reads it back (818 + 819).
    a.reset();
    try writeAllFd(fd_a, "PROP #p SUBJECT :hello\r\n");
    try recvUntil(a, " 818 A #p ", 200);
    try recvUntil(a, " 819 A #p ", 200);
    a.reset();
    try writeAllFd(fd_a, "PROP #p SUBJECT\r\n");
    try recvUntil(a, " 818 A #p ", 200);
    // B, not on the channel, cannot set channel props (ERR_NOACCESS 913).
    b.reset();
    try writeAllFd(fd_b, "PROP #p SUBJECT :nope\r\n");
    try recvUntil(b, " 913 ", 200);
    // A sets a SECRET key; B (no write access) must not be able to read it back —
    // the GET returns only the 819 end with no 818/value leak.
    a.reset();
    try writeAllFd(fd_a, "PROP #p OWNERKEY :sekret\r\n");
    try recvUntil(a, " 818 A #p ", 200);
    b.reset();
    try writeAllFd(fd_b, "PROP #p OWNERKEY\r\n");
    try recvUntil(b, " 819 B #p ", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "sekret") == null);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), " 818 ") == null);

    // Verb forms: SET writes, GET can read computed built-ins, CLEAR removes
    // stored props while preserving client-safe replies.
    a.reset();
    try writeAllFd(fd_a, "PROP #p SET TOPIC :verb\r\n");
    try recvUntil(a, " 818 A #p TOPIC :verb", 200);
    try recvUntil(a, " 819 A #p ", 200);
    a.reset();
    try writeAllFd(fd_a, "PROP #p GET NAME\r\n");
    try recvUntil(a, " 818 A #p NAME :#p", 200);
    try recvUntil(a, " 819 A #p ", 200);
    a.reset();
    try writeAllFd(fd_a, "PROP #p CLEAR\r\n");
    try recvUntil(a, " 819 A #p ", 200);
    a.reset();
    try writeAllFd(fd_a, "PROP #p GET TOPIC\r\n");
    try recvUntil(a, " 819 A #p ", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "verb") == null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " 818 ") == null);
}

test "threaded server: PROP notify is IRCX-gated and per-tier secret" {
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
    // A founds #p (IRCX). B is an IRCX member; C is a member who never enables IRCX.
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(a, " 001 A ", 200);
    try writeAllFd(fd_a, "IRCX\r\nJOIN #p\r\n");
    try recvUntil(a, " 366 A #p ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(b, " 001 B ", 200);
    try writeAllFd(fd_b, "IRCX\r\nJOIN #p\r\n");
    try recvUntil(b, " 366 B #p ", 200);
    try writeAllFd(fd_c, "NICK C\r\nUSER carol 0 * :Carol\r\n");
    try recvUntil(c, " 001 C ", 200);
    try writeAllFd(fd_c, "JOIN #p\r\n"); // no IRCX
    try recvUntil(c, " 366 C #p ", 200);
    b.reset();

    // Non-secret prop change reaches the IRCX member B.
    try writeAllFd(fd_a, "PROP #p SUBJECT :hello\r\n");
    try recvUntil(b, "PROP #p SUBJECT :hello", 200);
    b.reset();

    // A secret OWNERKEY change must NOT reach plain member B; a trailing
    // non-secret marker proves B's stream advanced past the secret set.
    try writeAllFd(fd_a, "PROP #p OWNERKEY :sekret\r\nPROP #p SUBJECT :marker\r\n");
    try recvUntil(b, "PROP #p SUBJECT :marker", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "OWNERKEY") == null);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "sekret") == null);

    // Promote B to owner; now an OWNERKEY change reaches B (per-tier visibility).
    try writeAllFd(fd_a, "MODE #p +q B\r\n");
    try recvUntil(b, "+q B", 200);
    b.reset();
    try writeAllFd(fd_a, "PROP #p OWNERKEY :sekret2\r\n");
    try recvUntil(b, "PROP #p OWNERKEY :sekret2", 200);

    // C never enabled IRCX, so it received no PROP fanout at all.
    try std.testing.expect(std.mem.indexOf(u8, c.written(), "PROP #p") == null);
}

test "threaded server: PROP GET/LIST returns secret tier keys gated by rank (founder/owner/member), incl FOUNDERKEY + MEMBERKEY<->+k" {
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
    const alloc = std.testing.allocator;
    const a = try alloc.create(LiveClient);
    defer alloc.destroy(a);
    const b = try alloc.create(LiveClient);
    defer alloc.destroy(b);
    a.* = .{ .fd = fd_a };
    b.* = .{ .fd = fd_b };

    // A founds #k (founder, rank 4). B joins as a plain member (rank 0) BEFORE any
    // +k is set, so it stays a member once the join key exists.
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(a, " 001 A ", 200);
    try writeAllFd(fd_a, "IRCX\r\nJOIN #k\r\n");
    try recvUntil(a, " 366 A #k ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(b, " 001 B ", 200);
    try writeAllFd(fd_b, "IRCX\r\nJOIN #k\r\n");
    try recvUntil(b, " 366 B #k ", 200);

    // Founder stores two secret tier keys and sets the live +k (==MEMBERKEY).
    try writeAllFd(fd_a, "PROP #k OWNERKEY :ownsek\r\nPROP #k FOUNDERKEY :fndsek\r\nMODE #k +k joinpass\r\n");
    try recvUntil(a, "MODE #k +k joinpass", 300);
    a.reset();

    // Founder GET each key: stored secrets read back RAW after the per-tier gate,
    // and MEMBERKEY resolves to the live +k value. (Reply numeric 818.)
    try writeAllFd(fd_a, "PROP #k OWNERKEY\r\nPROP #k FOUNDERKEY\r\nPROP #k MEMBERKEY\r\n");
    try recvUntil(a, "818 A #k OWNERKEY :ownsek", 300);
    try recvUntil(a, "818 A #k FOUNDERKEY :fndsek", 300);
    try recvUntil(a, "818 A #k MEMBERKEY :joinpass", 300);

    // Founder LIST (PROP #k) enumerates the now-visible secret tier keys.
    a.reset();
    try writeAllFd(fd_a, "PROP #k\r\n");
    try recvUntil(a, "819 A #k :End of properties", 300);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "OWNERKEY :ownsek") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "FOUNDERKEY :fndsek") != null);

    // Plain member B: OWNERKEY/FOUNDERKEY are above its tier -> GET yields only the
    // 819 end with NO value line. MEMBERKEY is member-tier -> B reads the +k value
    // (matching MODE #k, which shows +k to members).
    b.reset();
    try writeAllFd(fd_b, "PROP #k OWNERKEY\r\n");
    try recvUntil(b, "819 B #k :End of properties", 300);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "OWNERKEY") == null);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "ownsek") == null);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "fndsek") == null);
    b.reset();
    try writeAllFd(fd_b, "PROP #k MEMBERKEY\r\n");
    try recvUntil(b, "818 B #k MEMBERKEY :joinpass", 300);
}

test "threaded server: JUPE command is oper-gated and manages the server-jupe list" {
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
    const fd_o = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_o);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var o = LiveClient{ .fd = fd_o };
    var b = LiveClient{ .fd = fd_b };

    try saslAdminPrelude(fd_o);
    try writeAllFd(fd_o, "NICK O\r\nUSER o 0 * :O\r\n");
    try recvUntil(&o, " 381 O ", 300); // elevated to oper
    try writeAllFd(fd_b, "NICK B\r\nUSER b 0 * :B\r\n");
    try recvUntil(&b, " 001 B ", 200);

    // A non-oper cannot JUPE (registry oper gate -> 481).
    try writeAllFd(fd_b, "JUPE evil.net 0 :nope\r\n");
    try recvUntil(&b, " 481 B ", 300);

    // Oper adds a jupe, lists it, then removes it.
    o.reset();
    try writeAllFd(fd_o, "JUPE evil.example.net 0 :rogue server\r\n");
    try recvUntil(&o, "JUPE added: evil.example.net", 300);
    o.reset();
    try writeAllFd(fd_o, "JUPE LIST\r\n");
    try recvUntil(&o, "JUPE evil.example.net", 300);
    try recvUntil(&o, "rogue server", 300);
    o.reset();
    try writeAllFd(fd_o, "UNJUPE evil.example.net\r\n");
    try recvUntil(&o, "JUPE removed", 300);

    // A malformed JUPE (missing duration + reason) is rejected with usage (461).
    o.reset();
    try writeAllFd(fd_o, "JUPE evil.example.net\r\n");
    try recvUntil(&o, " 461 O JUPE ", 300);
}

test "sanitizeKillReason strips control bytes and falls back to Killed" {
    var buf: [64]u8 = undefined;
    // Embedded control bytes (BEL, and a stray CR) are stripped; printable kept.
    try std.testing.expectEqualStrings("badreason", LinuxServer.sanitizeKillReason("bad\x07rea\rson", &buf));
    try std.testing.expectEqualStrings("flood abuse", LinuxServer.sanitizeKillReason("flood abuse", &buf));
    // An all-control (or empty) reason falls back to the default.
    try std.testing.expectEqualStrings("Killed", LinuxServer.sanitizeKillReason("\x01\x02\x03", &buf));
    try std.testing.expectEqualStrings("Killed", LinuxServer.sanitizeKillReason("", &buf));
}

test "threaded server: local KILL disconnects the victim; unknown nick is 401" {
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
    const fd_o = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_o);
    const fd_v = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_v);
    var o = LiveClient{ .fd = fd_o };
    var v = LiveClient{ .fd = fd_v };

    try saslAdminPrelude(fd_o);
    try writeAllFd(fd_o, "NICK O\r\nUSER o 0 * :O\r\n");
    try recvUntil(&o, " 381 O ", 300); // oper
    try writeAllFd(fd_v, "NICK V\r\nUSER v 0 * :V\r\n");
    try recvUntil(&v, " 001 V ", 200);

    // Oper KILLs the local victim: the victim sees its KILL line and an ERROR
    // close carrying the actor + reason.
    try writeAllFd(fd_o, "KILL V :bye now\r\n");
    try recvUntil(&v, "KILL V :bye now", 300);
    try recvUntil(&v, "ERROR :Closing Link: V (Killed (", 300);

    // KILL of a nonexistent nick (no local client, no peer owns it) -> 401.
    o.reset();
    try writeAllFd(fd_o, "KILL ghost :x\r\n");
    try recvUntil(&o, " 401 O ghost ", 300);
}

test "threaded server: warden ward reaps a matching connected client (expel)" {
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
    const fd_o = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_o);
    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    // Heap-allocate the live clients (bounded recvUntil reads into each).
    const o = try std.testing.allocator.create(LiveClient);
    defer std.testing.allocator.destroy(o);
    const a = try std.testing.allocator.create(LiveClient);
    defer std.testing.allocator.destroy(a);
    const b = try std.testing.allocator.create(LiveClient);
    defer std.testing.allocator.destroy(b);
    o.* = .{ .fd = fd_o };
    a.* = .{ .fd = fd_a };
    b.* = .{ .fd = fd_b };

    try saslAdminPrelude(fd_o);
    try writeAllFd(fd_o, "NICK O\r\nUSER o 0 * :O\r\n");
    try recvUntil(o, " 381 O ", 300); // elevated to oper
    // Two ALREADY-CONNECTED non-opers distinguished by realname (GECOS): A matches
    // the ward, B does not.
    try writeAllFd(fd_a, "NICK A\r\nUSER a 0 * :spammer\r\n");
    try recvUntil(a, " 001 A ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER b 0 * :clean\r\n");
    try recvUntil(b, " 001 B ", 200);

    // The ward is added AFTER both are connected: it must expel A now, not merely
    // refuse A's next reconnect. B (non-matching) is untouched.
    try writeAllFd(fd_o, "WARD ADD realname spammer node expel 0 :raid\r\n");
    try recvUntil(a, "ERROR :Closing Link: A (Banned: raid)", 300);

    // B stays live: it still answers a PING and never saw a ban close.
    try writeAllFd(fd_b, "PING :keep\r\n");
    try recvUntil(b, "PONG", 300);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "Banned") == null);
}

test "threaded server: warden ward quarantines a connected client (restrict, no close)" {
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
    const fd_o = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_o);
    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const o = try std.testing.allocator.create(LiveClient);
    defer std.testing.allocator.destroy(o);
    const a = try std.testing.allocator.create(LiveClient);
    defer std.testing.allocator.destroy(a);
    o.* = .{ .fd = fd_o };
    a.* = .{ .fd = fd_a };

    try saslAdminPrelude(fd_o);
    try writeAllFd(fd_o, "NICK O\r\nUSER o 0 * :O\r\n");
    try recvUntil(o, " 381 O ", 300);
    try writeAllFd(fd_a, "NICK A\r\nUSER a 0 * :quarry\r\n");
    try recvUntil(a, " 001 A ", 200);
    a.reset();

    // The quarantine gate only fires for an EXISTING channel (creating a fresh one
    // makes the client its founder), so the oper opens #x first.
    try writeAllFd(fd_o, "JOIN #x\r\n");
    try recvUntil(o, " 366 O #x ", 300);
    o.reset();

    // A quarantine ward restricts the live client in place (not closed). Sync on
    // the oper-action event so the JOIN below is ordered strictly AFTER the reap
    // (the reap runs inside the WARD ADD completion, before the event publishes).
    try writeAllFd(fd_o, "WARD ADD realname quarry node quarantine 0 :restrict\r\n");
    try recvUntil(o, "WARD ADD realname quarry node/quarantine", 300);

    // The restricted client is still connected but may not JOIN the existing #x (474).
    try writeAllFd(fd_a, "JOIN #x\r\n");
    try recvUntil(a, " 474 A #x ", 300);
    try recvUntil(a, "quarantined", 300);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "Banned") == null);
}

test "threaded server: warden ward does not reap a matching oper" {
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
    const fd_o = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_o);
    const o = try std.testing.allocator.create(LiveClient);
    defer std.testing.allocator.destroy(o);
    o.* = .{ .fd = fd_o };

    try saslAdminPrelude(fd_o);
    // The oper's own realname matches the ward it is about to add — the reap must
    // NOT expel it, because opers are exempt.
    try writeAllFd(fd_o, "NICK O\r\nUSER o 0 * :operraid\r\n");
    try recvUntil(o, " 381 O ", 300);

    try writeAllFd(fd_o, "WARD ADD realname operraid node expel 0 :self\r\n");
    // The oper-action event is only delivered if the oper survived the reap (a
    // closing connection drops queued delivery); its arrival proves O was exempt.
    try recvUntil(o, "WARD ADD realname operraid node/expel", 300);
    // And O is fully live: it still answers a PING and never saw a ban close.
    try writeAllFd(fd_o, "PING :alive\r\n");
    try recvUntil(o, "PONG", 300);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "Banned") == null);
}

test "threaded server: AUDIT logs privileged actions (KILL, JUPE)" {
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x9a)), "local");
    defer ident.deinit();
    var cfg = operTestConfig(0);
    cfg.node_id = ident.shortId();
    cfg.node_identity = &ident;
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
    const fd_o = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_o);
    const fd_v = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_v);
    var o = LiveClient{ .fd = fd_o };
    var v = LiveClient{ .fd = fd_v };

    try saslAdminPrelude(fd_o);
    try writeAllFd(fd_o, "NICK O\r\nUSER o 0 * :O\r\n");
    try recvUntil(&o, " 381 O ", 300);
    o.reset();
    try writeAllFd(fd_o, "EVENT ADD KILL OPER_ACTION\r\n");
    try recvUntil(&o, "Event categories:", 300);
    try writeAllFd(fd_v, "NICK V\r\nUSER v 0 * :V\r\n");
    try recvUntil(&v, " 001 V ", 200);

    // Two privileged actions: a KILL and a JUPE.
    o.reset();
    try writeAllFd(fd_o, "KILL V :spam\r\n");
    try recvUntil(&v, "Killed", 300);
    try recvUntil(&o, "killed V ", 300);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "proof=") != null);
    o.reset();
    try writeAllFd(fd_o, "JUPE evil.example.net 0 :rogue\r\n");
    try recvUntil(&o, "JUPE added: evil.example.net", 300);
    try recvUntil(&o, "JUPE ADD evil.example.net proof=", 300);

    o.reset();
    try writeAllFd(fd_o, "SHUN bad!*@host.example 0 :quiet\r\n");
    try recvUntil(&o, "SHUN bad!*@host.example proof=", 300);

    o.reset();
    try writeAllFd(fd_o, "UNSHUN bad!*@host.example\r\n");
    try recvUntil(&o, "UNSHUN bad!*@host.example: removed proof=", 300);

    o.reset();
    try writeAllFd(fd_o, "WARD ADD host bad.example mesh expel 0 :bad ward\r\n");
    try recvUntil(&o, "WARD ADD host bad.example mesh/expel proof=", 300);

    o.reset();
    try writeAllFd(fd_o, "WARD DEL host bad.example\r\n");
    try recvUntil(&o, "WARD DEL host bad.example: removed proof=", 300);

    // AUDIT (newest first) shows the signed actions with actor/target/reason.
    o.reset();
    try writeAllFd(fd_o, "AUDIT\r\n");
    try recvUntil(&o, "O ward_del bad.example proof=", 300);
    try recvUntil(&o, "End of audit", 300);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "O ward_add bad.example proof=") != null);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "O unshun bad!*@host.example proof=") != null);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "O shun bad!*@host.example proof=") != null);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "O jupe evil.example.net proof=") != null);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "O kill V proof=") != null);

    const marker = "proof=";
    const proof_start = (std.mem.indexOf(u8, o.written(), marker) orelse return error.TestExpectedEqual) + marker.len;
    const proof_end = proof_start + proofmark.proof_id_hex_len;
    try std.testing.expect(proof_end <= o.written().len);
    var proof_id_buf: [proofmark.proof_id_hex_len]u8 = undefined;
    @memcpy(&proof_id_buf, o.written()[proof_start..proof_end]);
    const proof_id = proof_id_buf[0..];
    var proof_cmd_buf: [96]u8 = undefined;
    const proof_cmd = try std.fmt.bufPrint(&proof_cmd_buf, "AUDIT PROOF {s}\r\n", .{proof_id});
    o.reset();
    try writeAllFd(fd_o, proof_cmd);
    try recvUntil(&o, "valid=true", 300);
    try recvUntil(&o, "public_key=", 300);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "signature=") != null);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "EVENT O AUDIT") != null);

    o.reset();
    try writeAllFd(fd_o, "AUDIT JSON O 8\r\n");
    try recvUntil(&o, "\"type\":\"audit\"", 300);
    try recvUntil(&o, "\"type\":\"audit-entry\"", 300);
    try recvUntil(&o, "\"type\":\"audit-end\"", 300);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "EVENT O AUDIT") != null);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "\"proof_id\":") != null);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "\"action\":\"ward_del\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "\"action\":\"ward_add\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "\"action\":\"unshun\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "\"action\":\"shun\"") != null);

    var proof_json_cmd_buf: [104]u8 = undefined;
    const proof_json_cmd = try std.fmt.bufPrint(&proof_json_cmd_buf, "AUDIT PROOF JSON {s}\r\n", .{proof_id});
    o.reset();
    try writeAllFd(fd_o, proof_json_cmd);
    try recvUntil(&o, "\"type\":\"audit-proof\"", 300);
    try recvUntil(&o, "\"valid\":true", 300);
    try recvUntil(&o, "\"public_key\":", 300);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "\"signature\":") != null);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "EVENT O AUDIT") != null);

    // Filtering by a different oper yields no entries.
    o.reset();
    try writeAllFd(fd_o, "AUDIT nobody\r\n");
    try recvUntil(&o, "End of audit (0)", 300);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "EVENT O AUDIT") != null);
}

test "threaded server: FORCE actions produce ProofMark audit events" {
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0xd4)), "local");
    defer ident.deinit();
    var cfg = operTestConfig(0);
    cfg.node_id = ident.shortId();
    cfg.node_identity = &ident;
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

    const fd_o = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_o);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var o = LiveClient{ .fd = fd_o };
    var b = LiveClient{ .fd = fd_b };

    try saslAdminPrelude(fd_o);
    try writeAllFd(fd_o, "NICK O\r\nUSER o 0 * :O\r\n");
    try recvUntil(&o, " 381 O ", 300);
    try writeAllFd(fd_b, "NICK B\r\nUSER b 0 * :B\r\n");
    try recvUntil(&b, " 001 B ", 200);

    o.reset();
    try writeAllFd(fd_o, "FORCEJOIN #force B\r\n");
    try recvUntil(&o, "FORCEJOIN #force B proof=", 300);
    try recvUntil(&b, " 366 B #force ", 300);

    o.reset();
    try writeAllFd(fd_o, "FORCEOP #force B\r\n");
    try recvUntil(&o, "FORCEOP #force B proof=", 300);
    try recvUntil(&b, "MODE #force +o B", 300);

    o.reset();
    try writeAllFd(fd_o, "FORCEDEOP #force B\r\n");
    try recvUntil(&o, "FORCEDEOP #force B proof=", 300);
    try recvUntil(&b, "MODE #force -o B", 300);

    o.reset();
    try writeAllFd(fd_o, "FORCETOPIC #force :roadmap topic\r\n");
    try recvUntil(&o, "FORCETOPIC #force roadmap topic proof=", 300);
    try recvUntil(&b, "TOPIC #force :roadmap topic", 300);

    o.reset();
    try writeAllFd(fd_o, "FORCEPART #force B :audit done\r\n");
    try recvUntil(&o, "FORCEPART #force B proof=", 300);
    try recvUntil(&b, "PART #force", 300);

    o.reset();
    try writeAllFd(fd_o, "AUDIT JSON O 10\r\n");
    try recvUntil(&o, "\"type\":\"audit-end\"", 300);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "\"action\":\"forcepart\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "\"action\":\"forcetopic\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "\"action\":\"forcedeop\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "\"action\":\"forceop\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "\"action\":\"forcejoin\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "\"proof_id\":") != null);
}

test "threaded server: clone-limit admission refusals publish security events" {
    var cfg = operTestConfig(0);
    cfg.max_clones_per_ip = 1;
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

    const fd_o = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_o);
    var o = LiveClient{ .fd = fd_o };
    try saslAdminPrelude(fd_o);
    try writeAllFd(fd_o, "NICK O\r\nUSER o 0 * :O\r\n");
    try recvUntil(&o, " 381 O ", 300);
    o.reset();
    try writeAllFd(fd_o, "EVENT ADD SECURITY\r\n");
    try recvUntil(&o, "Event categories:", 300);

    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var b = LiveClient{ .fd = fd_b };
    try recvUntil(&b, "ERROR :Too many connections from your host", 300);
    try recvUntil(&o, "CLONE_LIMIT refused", 300);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "EVENT O CLONE_LIMIT refused") != null);
}

test "threaded server: IDENTIFY brute-force throttle locks after repeated failures" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-login-throttle.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("bob", "correcthorse", &scratch);

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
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
    const fd = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd);
    var c = LiveClient{ .fd = fd };
    try writeAllFd(fd, "NICK U\r\nUSER u 0 * :U\r\n");
    try recvUntil(&c, " 001 U ", 200);

    // The first wrong-password attempt gets the generic mismatch (throttle not yet
    // engaged) — proving the guard does not reject before any failure. Loopback is
    // IP-exempt, so this exercises the ACCOUNT-scope throttle.
    try writeAllFd(fd, "IDENTIFY bob wrongpass\r\n");
    try recvUntil(&c, "Invalid account, password, or authentication code", 300);
    // Hammer past the lock threshold. Each attempt answers with a 464 (the generic
    // mismatch, or the lockout once armed); the exact crossover beat is fuzzy
    // because the failure score decays continuously, so just drive well past it.
    var i: usize = 0;
    while (i < 8) : (i += 1) {
        c.reset();
        try writeAllFd(fd, "IDENTIFY bob wrongpass\r\n");
        try recvUntil(&c, " 464 ", 300);
    }
    // Now definitively locked: even the CORRECT password is refused before auth,
    // with the retry-after lockout message.
    c.reset();
    try writeAllFd(fd, "IDENTIFY bob correcthorse\r\n");
    try recvUntil(&c, "Too many failed login attempts", 300);
}

test "threaded server: SETPASS changes an account password (verified by re-login)" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-setpass.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("bob", "correcthorse", &scratch);

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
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
    const fd = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd);
    var c = LiveClient{ .fd = fd };
    try writeAllFd(fd, "NICK B\r\nUSER b 0 * :B\r\n");
    try recvUntil(&c, " 001 B ", 200);
    try writeAllFd(fd, "IDENTIFY bob correcthorse\r\n");
    try recvUntil(&c, "You are now identified as bob", 300);

    // Wrong current password is refused.
    c.reset();
    try writeAllFd(fd, "SETPASS wrongcurrent newpassword99\r\n");
    try recvUntil(&c, "FAIL SETPASS WRONG_PASSWORD", 300);
    // A too-short new password is refused by policy.
    c.reset();
    try writeAllFd(fd, "SETPASS correcthorse short\r\n");
    try recvUntil(&c, "FAIL SETPASS INVALID_PASSWORD", 300);
    // Valid change succeeds.
    c.reset();
    try writeAllFd(fd, "SETPASS correcthorse newpassword99\r\n");
    try recvUntil(&c, "SETPASS: your password has been changed", 300);

    // The change persisted: a fresh connection logs in with the NEW password and
    // the old one no longer works.
    const fd2 = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd2);
    var c2 = LiveClient{ .fd = fd2 };
    try writeAllFd(fd2, "NICK B2\r\nUSER b 0 * :B2\r\n");
    try recvUntil(&c2, " 001 B2 ", 200);
    try writeAllFd(fd2, "IDENTIFY bob correcthorse\r\n");
    try recvUntil(&c2, "Invalid account, password, or authentication code", 300);
    try writeAllFd(fd2, "IDENTIFY bob newpassword99\r\n");
    try recvUntil(&c2, "You are now identified as bob", 300);
}

test "threaded server: SUCCESSOR hands a dropped founder's channel to its successor" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-successor.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("alice", "correcthorse", &scratch);
    _ = try services.registerAccount("bob", "correcthorse", &scratch);
    _ = try services.registerAccount("carol", "correcthorse", &scratch);
    // The hold starts at this clock. SHOW and DROP run after it elapses.
    services.clock_override_ms.store(1_000, .seq_cst);

    const server = createTestServer(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        std.testing.allocator.destroy(server);
    }
    const port = try server.boundPort();
    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ server, &run });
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

    try writeAllFd(fd_a, "NICK A\r\nUSER a 0 * :A\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_a, "IDENTIFY alice correcthorse\r\n");
    try recvUntil(&a, "You are now identified as alice", 300);
    // alice founds #ch and designates bob as successor.
    try writeAllFd(fd_a, "CHANNEL REGISTER #ch\r\n");
    try recvUntil(&a, "Channel #ch registered to alice", 300);
    try writeAllFd(fd_a, "SUCCESSOR #ch SET bob\r\n");
    try recvUntil(&a, "#ch successor set to bob", 300);
    services.clock_override_ms.store(1_000 + services_mod.successor_hold_ms, .seq_cst);
    a.reset();
    try writeAllFd(fd_a, "SUCCESSOR #ch SHOW\r\n");
    try recvUntil(&a, "#ch successor is bob", 300);

    // alice DROPs her account -> #ch is handed to bob.
    try writeAllFd(fd_a, "DROP alice correcthorse\r\n");
    try recvUntil(&a, "Account alice dropped", 300);

    // bob is now the founder: he can manage #ch's successor (founder-gated), which
    // a non-founder could not.
    try writeAllFd(fd_b, "NICK B\r\nUSER b 0 * :B\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_b, "IDENTIFY bob correcthorse\r\n");
    try recvUntil(&b, "You are now identified as bob", 300);
    try writeAllFd(fd_b, "SUCCESSOR #ch SET carol\r\n");
    try recvUntil(&b, "#ch successor set to carol", 300);
}

test "login prefix is new only for an unseen certificate or passkey" {
    var seen = services_mod.LoginAuditEntry{
        .mechanism = .external,
        .tls = .tls,
        .certfp_len = 4,
    };
    @memcpy(seen.certfp_prefix[0..4], "abcd");
    const rows = [_]services_mod.LoginAuditEntry{seen};
    try std.testing.expect(!LinuxServer.loginPrefixIsNew(&rows, seen));

    var other = seen;
    other.certfp_prefix[0] = 'z';
    try std.testing.expect(LinuxServer.loginPrefixIsNew(&rows, other));

    var pass = seen;
    pass.mechanism = .passkey;
    try std.testing.expect(LinuxServer.loginPrefixIsNew(&rows, pass));
    const pass_rows = [_]services_mod.LoginAuditEntry{pass};
    try std.testing.expect(!LinuxServer.loginPrefixIsNew(&pass_rows, pass));

    var bare = seen;
    bare.certfp_len = 0;
    try std.testing.expect(!LinuxServer.loginPrefixIsNew(&rows, bare));
}

test "new sign-in notice reaches the other session with a certificate prefix" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-new-signin.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("alice", "correcthorse", &scratch);

    const server = createTestServer(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        std.testing.allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];

    // 64-hex fingerprints. LOGINS may show only the first 8 characters.
    const fp_ann = "abcdef01deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    const fp_bob = "bbbbbbb2cafebabecafebabecafebabecafebabecafebabecafebabecafebabe";
    const fp_ned = "ccccccc3ffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    try std.testing.expectEqual(@as(usize, 64), fp_ann.len);
    try std.testing.expectEqual(@as(usize, 64), fp_bob.len);
    try std.testing.expectEqual(@as(usize, 64), fp_ned.len);

    const id_ann = try addTestLocalClient(server, "Ann", null);
    const id_bob = try addTestLocalClient(server, "Bob", null);
    const ann = server.connFor(id_ann).?;
    const bob = server.connFor(id_bob).?;
    ann.test_sendq_capture = true;
    bob.test_sendq_capture = true;
    ann.is_tls = true;
    bob.is_tls = true;
    ann.session.tls_certfp = fp_ann;
    bob.session.tls_certfp = fp_bob;

    var identify = irc_line.LineView{ .raw = "", .command = "IDENTIFY" };
    identify.params[0] = "alice";
    identify.params[1] = "correcthorse";
    identify.param_count = 2;
    try server.handleIdentify(ann, &identify);
    try std.testing.expectEqualStrings("alice", ann.session.account() orelse return error.TestUnexpectedResult);

    resetTestSendQ(ann);
    resetTestSendQ(bob);
    try server.handleIdentify(bob, &identify);
    try std.testing.expectEqualStrings("alice", bob.session.account() orelse return error.TestUnexpectedResult);
    try std.testing.expect(std.mem.indexOf(u8, ann.send_buf[0..ann.send_len], "New sign-in on your account (password).") != null);
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "New sign-in on your account (password).") == null);

    resetTestSendQ(ann);
    var logins = irc_line.LineView{ .raw = "", .command = "ACCOUNTINFO" };
    logins.params[0] = "LOGINS";
    logins.param_count = 1;
    try server.handleAccountInfo(ann, &logins);
    const login_lines = ann.send_buf[0..ann.send_len];
    try std.testing.expect(std.mem.indexOf(u8, login_lines, "tls=tls") != null);
    try std.testing.expect(std.mem.indexOf(u8, login_lines, "prefix=abcdef01") != null);
    try std.testing.expect(std.mem.indexOf(u8, login_lines, "prefix=bbbbbbb2") != null);
    try std.testing.expect(std.mem.indexOf(u8, login_lines, "deadbeef") == null);
    try std.testing.expect(std.mem.indexOf(u8, login_lines, "cafebabe") == null);

    const id_sam = try addTestLocalClient(server, "Sam", null);
    const sam = server.connFor(id_sam).?;
    sam.test_sendq_capture = true;
    sam.is_tls = true;
    sam.session.tls_certfp = fp_ann;
    resetTestSendQ(ann);
    try server.handleIdentify(sam, &identify);
    try std.testing.expectEqualStrings("alice", sam.session.account() orelse return error.TestUnexpectedResult);
    try std.testing.expect(std.mem.indexOf(u8, ann.send_buf[0..ann.send_len], "New sign-in") == null);

    ann.sendq_cap = 0;
    resetTestSendQ(ann);
    const id_ned = try addTestLocalClient(server, "Ned", null);
    const ned = server.connFor(id_ned).?;
    ned.test_sendq_capture = true;
    ned.is_tls = true;
    ned.session.tls_certfp = fp_ned;
    try server.handleIdentify(ned, &identify);
    try std.testing.expectEqualStrings("alice", ned.session.account() orelse return error.TestUnexpectedResult);
    try std.testing.expect(std.mem.indexOf(u8, ann.send_buf[0..ann.send_len], "New sign-in") == null);
}

test "MESH PROP shows origin and hlc without signing material" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const server = createTestServer(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        std.testing.allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];

    const planted_owner = "owner-material-alice";
    const planted_pub = "pubkey-material-7f3a";
    const planted_sig = "signature-material-91c0";
    try std.testing.expect(server.recordChannelPropClock("#zig", "TOPIC", planted_owner, 9001, true, 42, planted_pub, planted_sig));

    const id = try addTestLocalClient(server, "Witness", null);
    const conn = server.connFor(id).?;
    conn.test_sendq_capture = true;

    var line = irc_line.LineView{ .raw = "", .command = "MESH" };
    line.params[0] = "PROP";
    line.params[1] = "#zig";
    line.params[2] = "TOPIC";
    line.param_count = 3;
    try server.handleMesh(conn, &line);
    const body = conn.send_buf[0..conn.send_len];
    try std.testing.expect(std.mem.indexOf(u8, body, "PROP witness channel=#zig key=TOPIC origin=42 hlc=9001 present=true") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, planted_owner) == null);
    try std.testing.expect(std.mem.indexOf(u8, body, planted_pub) == null);
    try std.testing.expect(std.mem.indexOf(u8, body, planted_sig) == null);

    resetTestSendQ(conn);
    line.params[2] = "MISSING";
    try server.handleMesh(conn, &line);
    const missing = conn.send_buf[0..conn.send_len];
    try std.testing.expect(std.mem.indexOf(u8, missing, "PROP witness none") != null);
    try std.testing.expect(std.mem.indexOf(u8, missing, planted_owner) == null);
    try std.testing.expect(std.mem.indexOf(u8, missing, planted_pub) == null);
    try std.testing.expect(std.mem.indexOf(u8, missing, planted_sig) == null);
}

test "REGISTER elevates a configured operator account and leaves an unbound account ordinary" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-register-oper.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });

    const bindings = [_]oper_mod.OperBinding{
        .{ .account_name = "regop", .class_name = "netadmin", .privileges = oper_mod.OperPrivileges.full },
    };
    const server = createTestServer(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .oper_registry = oper_mod.OperRegistry.init(&bindings) catch unreachable,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        std.testing.allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];

    const id_op = try addTestLocalClient(server, "RegOp", null);
    const id_plain = try addTestLocalClient(server, "RegPlain", null);
    const op = server.connFor(id_op).?;
    const plain = server.connFor(id_plain).?;
    op.is_tls = true;
    plain.is_tls = true;
    op.test_sendq_capture = true;
    plain.test_sendq_capture = true;

    var reg = irc_line.LineView{ .raw = "", .command = "REGISTER" };
    reg.params[0] = "regop";
    reg.params[1] = "*";
    reg.params[2] = "correct horse battery staple";
    reg.param_count = 3;
    try server.handleRegister(op, &reg);
    try std.testing.expectEqualStrings("regop", op.session.account() orelse return error.TestUnexpectedResult);
    try std.testing.expect(op.session.auth_factor == .password);
    try std.testing.expect(op.session.isOper());
    try std.testing.expectEqualStrings("netadmin", op.session.operClass());
    try std.testing.expect(!services.operStepUpRequired("regop"));
    try std.testing.expect(std.mem.indexOf(u8, op.send_buf[0..op.send_len], "REGISTER SUCCESS regop") != null);

    reg.params[0] = "regplain";
    try server.handleRegister(plain, &reg);
    try std.testing.expectEqualStrings("regplain", plain.session.account() orelse return error.TestUnexpectedResult);
    try std.testing.expect(plain.session.auth_factor == .password);
    try std.testing.expect(!plain.session.isOper());
    try std.testing.expect(std.mem.indexOf(u8, plain.send_buf[0..plain.send_len], "REGISTER SUCCESS regplain") != null);

    // An existing name fails before login, so the ordinary session stays ordinary.
    resetTestSendQ(plain);
    reg.params[0] = "regop";
    try server.handleRegister(plain, &reg);
    try std.testing.expectEqualStrings("regplain", plain.session.account() orelse return error.TestUnexpectedResult);
    try std.testing.expect(!plain.session.isOper());
    try std.testing.expect(std.mem.indexOf(u8, plain.send_buf[0..plain.send_len], "ACCOUNT_EXISTS") != null);
    try std.testing.expect(op.session.isOper());
}

test "passkey recovery does not grant operator until a passkey signs in" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-oper-stepup.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("step", "correcthorse", &scratch);
    _ = try services.registerAccount("plain", "correcthorse", &scratch);

    const bindings = [_]oper_mod.OperBinding{
        .{ .account_name = "step", .class_name = "netadmin", .privileges = oper_mod.OperPrivileges.full },
        .{ .account_name = "plain", .class_name = "ircop", .privileges = oper_mod.OperPrivileges.initMany(&.{.client_moderate}) },
    };
    const server = createTestServer(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .oper_registry = oper_mod.OperRegistry.init(&bindings) catch unreachable,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        std.testing.allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];

    const id = try addTestLocalClient(server, "Step", null);
    const conn = server.connFor(id).?;
    conn.test_sendq_capture = true;

    var identify = irc_line.LineView{ .raw = "", .command = "IDENTIFY" };
    identify.params[0] = "step";
    identify.params[1] = "correcthorse";
    identify.param_count = 2;
    try server.handleIdentify(conn, &identify);
    try std.testing.expect(conn.session.isOper());

    try services.webauthnBind("step", "abc", "k", 0, "", 1);
    try services.enablePasskeyOnly("step", &scratch);
    try std.testing.expect(services.operStepUpRequired("step"));
    conn.session.logout();
    try std.testing.expect(!conn.session.isOper());

    try services.setAccountPasswordForced("step", "correcthorse", &scratch);
    const info = try services.accountInfo("step");
    try std.testing.expect((info.account_info.flags & services_mod.account_flag_passkey_only) == 0);
    try std.testing.expect((info.account_info.flags & services_mod.account_flag_oper_stepup) != 0);

    try server.handleIdentify(conn, &identify);
    try std.testing.expectEqualStrings("step", conn.session.account().?);
    try std.testing.expect(!conn.session.isOper());

    try server.finishLoginWithFactor(conn, "step", .recovery);
    try std.testing.expect(!conn.session.isOper());

    conn.session.auth_factor = .external;
    try server.elevateOperFromAccount(conn);
    try std.testing.expect(conn.session.isOper());
    const still = try services.accountInfo("step");
    try std.testing.expect((still.account_info.flags & services_mod.account_flag_oper_stepup) != 0);

    try server.finishLoginWithFactor(conn, "step", .password);
    try std.testing.expect(!conn.session.isOper());

    try services.notePasskeyAuthentication("step", &scratch);
    try server.finishLoginWithFactor(conn, "step", .passkey);
    try std.testing.expect(conn.session.isOper());
    const cleared = try services.accountInfo("step");
    try std.testing.expect((cleared.account_info.flags & services_mod.account_flag_oper_stepup) == 0);

    try server.finishLoginWithFactor(conn, "step", .password);
    try std.testing.expect(conn.session.isOper());
    try services.setAccountPasswordForced("plain", "correcthorse", &scratch);
    try std.testing.expect(!services.operStepUpRequired("plain"));
    try server.finishLoginWithFactor(conn, "plain", .password);
    try std.testing.expect(conn.session.isOper());
    try std.testing.expectEqualStrings("ircop", conn.session.operClass());
}

test "ACCOUNTINFO SESSIONS lists live attachments without secrets" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-account-sessions.wal");
    defer store.deinit();
    var services = services_mod.Services.initWithConfig(&store, null, .{ .pbkdf2_rounds = 1 });
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("alice", "correcthorse", &scratch);
    _ = try services.registerAccount("bob", "correcthorse", &scratch);

    const bindings = [_]oper_mod.OperBinding{
        .{ .account_name = "alice", .class_name = "netadmin", .privileges = oper_mod.OperPrivileges.full },
    };
    const server = createTestServer(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = 42,
        .account_services = &services,
        .oper_registry = oper_mod.OperRegistry.init(&bindings) catch unreachable,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        std.testing.allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];

    const planted_host = "203.0.113.50";
    const planted_cert = "aabbccddeeff00112233445566778899";
    const id_ann = try addTestLocalClient(server, "Ann", null);
    const id_bea = try addTestLocalClient(server, "Bea", null);
    const id_bob = try addTestLocalClient(server, "Bob", null);
    const id_cay = try addTestLocalClient(server, "Cay", null);
    const ann = server.connFor(id_ann).?;
    const bea = server.connFor(id_bea).?;
    const bob = server.connFor(id_bob).?;
    const cay = server.connFor(id_cay).?;
    ann.test_sendq_capture = true;
    bea.test_sendq_capture = true;
    bob.test_sendq_capture = true;
    cay.test_sendq_capture = true;
    bea.is_tls = true;
    ann.session.setRealHost(planted_host);
    ann.session.tls_certfp = planted_cert;

    var identify = irc_line.LineView{ .raw = "", .command = "IDENTIFY" };
    identify.params[0] = "alice";
    identify.params[1] = "correcthorse";
    identify.param_count = 2;
    try server.handleIdentify(ann, &identify);
    try server.handleIdentify(bea, &identify);
    try std.testing.expect(ann.session.isOper());
    identify.params[0] = "bob";
    try server.handleIdentify(bob, &identify);
    try std.testing.expect(!bob.session.isOper());

    resetTestSendQ(ann);
    var sessions = irc_line.LineView{ .raw = "", .command = "ACCOUNTINFO" };
    sessions.params[0] = "SESSIONS";
    sessions.param_count = 1;
    try server.handleAccountInfo(ann, &sessions);
    const own = ann.send_buf[0..ann.send_len];
    try std.testing.expect(std.mem.indexOf(u8, own, "SESSIONS: nick=Ann tls=clear node=42") != null);
    try std.testing.expect(std.mem.indexOf(u8, own, "SESSIONS: nick=Bea tls=tls node=42") != null);
    try std.testing.expect(std.mem.indexOf(u8, own, planted_host) == null);
    try std.testing.expect(std.mem.indexOf(u8, own, planted_cert) == null);
    try std.testing.expect(std.mem.indexOf(u8, own, "nick=Bob") == null);

    bea.closing = true;
    resetTestSendQ(ann);
    try server.handleAccountInfo(ann, &sessions);
    const after_close = ann.send_buf[0..ann.send_len];
    try std.testing.expect(std.mem.indexOf(u8, after_close, "nick=Ann") != null);
    try std.testing.expect(std.mem.indexOf(u8, after_close, "nick=Bea") == null);

    resetTestSendQ(bob);
    sessions.params[1] = "alice";
    sessions.param_count = 2;
    try server.handleAccountInfo(bob, &sessions);
    const denied = bob.send_buf[0..bob.send_len];
    try std.testing.expect(std.mem.indexOf(u8, denied, " 481 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, denied, "nick=") == null);
    try std.testing.expect(std.mem.indexOf(u8, denied, "SESSIONS:") == null);
    try std.testing.expect(std.mem.indexOf(u8, denied, planted_host) == null);
    try std.testing.expect(std.mem.indexOf(u8, denied, planted_cert) == null);

    resetTestSendQ(cay);
    sessions.param_count = 1;
    try server.handleAccountInfo(cay, &sessions);
    try std.testing.expect(std.mem.indexOf(u8, cay.send_buf[0..cay.send_len], " 461 ") != null);

    resetTestSendQ(ann);
    sessions.params[1] = "bob";
    sessions.param_count = 2;
    try server.handleAccountInfo(ann, &sessions);
    const oper_view = ann.send_buf[0..ann.send_len];
    try std.testing.expect(std.mem.indexOf(u8, oper_view, "SESSIONS: nick=Bob tls=clear node=42") != null);
    try std.testing.expect(std.mem.indexOf(u8, oper_view, "nick=Ann") == null);
    try std.testing.expect(std.mem.indexOf(u8, oper_view, planted_host) == null);
    try std.testing.expect(std.mem.indexOf(u8, oper_view, planted_cert) == null);
}

test "threaded server: ACCOUNTINFO LOGINS and WEBAUTHN LOCK" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-logins.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("alice", "correcthorse", &scratch);
    _ = try services.registerAccount("bob", "correcthorse", &scratch);
    const origins = [_][]const u8{"https://chat.example"};

    const server = createTestServer(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .webauthn_rp_id = "chat.example",
        .webauthn_origins = &origins,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        std.testing.allocator.destroy(server);
    }
    const port = try server.boundPort();
    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ server, &run });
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

    try writeAllFd(fd_a, "NICK A\r\nUSER a 0 * :A\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_a, "IDENTIFY alice correcthorse\r\n");
    try recvUntil(&a, "You are now identified as alice", 300);
    a.reset();
    try writeAllFd(fd_a, "ACCOUNTINFO LOGINS\r\n");
    try recvUntil(&a, "mechanism=password", 300);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "tls=clear") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "prefix=-") != null);

    a.reset();
    try writeAllFd(fd_a, "ACCOUNTINFO\r\n");
    try recvUntil(&a, "passkey_only=false", 300);
    server.world.lockWrite();
    if (server.world.findNick("A")) |wid| if (server.connFor(clientIdFromWorld(wid))) |c| {
        c.is_tls = true;
    };
    server.world.unlockWrite();
    a.reset();
    try writeAllFd(fd_a, "WEBAUTHN LOCK correcthorse\r\n");
    try recvUntil(&a, "PASSKEY_REQUIRED", 300);

    try services.webauthnBind("alice", "abc", "k", 0, "", 1);
    a.reset();
    try writeAllFd(fd_a, "WEBAUTHN LOCK correcthorse\r\n");
    try recvUntil(&a, "WEBAUTHN LOCKED", 300);
    a.reset();
    try writeAllFd(fd_a, "ACCOUNTINFO\r\n");
    try recvUntil(&a, "passkey_only=true", 300);

    try writeAllFd(fd_b, "NICK B\r\nUSER b 0 * :B\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_b, "IDENTIFY alice correcthorse\r\n");
    try recvUntil(&b, "Invalid account, password, or authentication code", 300);
    b.reset();
    try writeAllFd(fd_b, "IDENTIFY bob correcthorse\r\n");
    try recvUntil(&b, "You are now identified as bob", 300);
    b.reset();
    try writeAllFd(fd_b, "ACCOUNTINFO LOGINS alice\r\n");
    try recvUntil(&b, " 481 ", 300);

    a.reset();
    try writeAllFd(fd_a, "ACCOUNTINFO LOGINS\r\n");
    try recvUntil(&a, "mechanism=password", 300);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "mechanism=password") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "Invalid account, password, or authentication code") == null);
}

test "threaded server: SESSIONS lists connections and filters (oper)" {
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
    const fd_o = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_o);
    const fd_u = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_u);
    var o = LiveClient{ .fd = fd_o };
    var u = LiveClient{ .fd = fd_u };

    try saslAdminPrelude(fd_o);
    try writeAllFd(fd_o, "NICK O\r\nUSER o 0 * :O\r\n");
    try recvUntil(&o, " 381 O ", 300);
    try writeAllFd(fd_u, "NICK Plainuser\r\nUSER p 0 * :P\r\n");
    try recvUntil(&u, " 001 Plainuser ", 200);

    // Unfiltered: both the oper and the plain user appear.
    o.reset();
    try writeAllFd(fd_o, "SESSIONS\r\n");
    try recvUntil(&o, "End of SESSION view", 300);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "Plainuser") != null);

    // Filtered to opers: the plain user is excluded.
    o.reset();
    try writeAllFd(fd_o, "SESSIONS oper\r\n");
    try recvUntil(&o, "End of SESSION view", 300);
    try std.testing.expect(std.mem.indexOf(u8, o.written(), "Plainuser") == null);
}

test "threaded server: MEMO FORWARD redirects an account's memos and rejects a self-cycle" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-memo-forward.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("alice", "correcthorse", &scratch);
    _ = try services.registerAccount("bob", "correcthorse", &scratch);

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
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
    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "NICK A\r\nUSER a 0 * :A\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_a, "IDENTIFY alice correcthorse\r\n");
    try recvUntil(&a, "You are now identified as alice", 300);
    try writeAllFd(fd_b, "NICK B\r\nUSER b 0 * :B\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_b, "IDENTIFY bob correcthorse\r\n");
    try recvUntil(&b, "You are now identified as bob", 300);

    // alice forwards her memos to bob.
    a.reset();
    try writeAllFd(fd_a, "MEMO FORWARD bob\r\n");
    try recvUntil(&a, "Forwarding your offline memos to bob", 300);

    // A memo addressed to alice is delivered to bob (sender is told it forwarded).
    a.reset();
    try writeAllFd(fd_a, "MEMO SEND alice :hello there\r\n");
    try recvUntil(&a, "forwarded to bob", 300);

    // bob (already logged in) sees the forwarded memo; alice's own box is empty.
    b.reset();
    try writeAllFd(fd_b, "MEMO LIST\r\n");
    try recvUntil(&b, "from alice :hello there", 300);
    a.reset();
    try writeAllFd(fd_a, "MEMO LIST\r\n");
    try recvUntil(&a, "End of offline memos (0)", 300);

    // FORWARD with no arg reports the target; OFF clears it.
    a.reset();
    try writeAllFd(fd_a, "MEMO FORWARD\r\n");
    try recvUntil(&a, "Forwarding your offline memos to bob", 300);
    a.reset();
    try writeAllFd(fd_a, "MEMO FORWARD OFF\r\n");
    try recvUntil(&a, "forwarding disabled", 300);

    // Forwarding to yourself is a cycle and is refused.
    a.reset();
    try writeAllFd(fd_a, "MEMO FORWARD alice\r\n");
    try recvUntil(&a, "FAIL MEMO FORWARD_CYCLE", 300);
}

test "threaded server: MEMO IGNORE silently drops a blocked sender's memo" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-memo-ignore.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("alice", "correcthorse", &scratch);
    _ = try services.registerAccount("bob", "correcthorse", &scratch);

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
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
    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try writeAllFd(fd_a, "NICK A\r\nUSER a 0 * :A\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_a, "IDENTIFY alice correcthorse\r\n");
    try recvUntil(&a, "You are now identified as alice", 300);
    try writeAllFd(fd_b, "NICK B\r\nUSER b 0 * :B\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_b, "IDENTIFY bob correcthorse\r\n");
    try recvUntil(&b, "You are now identified as bob", 300);

    // alice blocks bob.
    a.reset();
    try writeAllFd(fd_a, "MEMO IGNORE ADD bob\r\n");
    try recvUntil(&a, "now ignoring memos from bob", 300);

    // bob's memo is silently dropped: bob still sees the normal success reply
    // (no leak), but alice's mailbox stays empty.
    b.reset();
    try writeAllFd(fd_b, "MEMO SEND alice :blocked text\r\n");
    try recvUntil(&b, "MEMO: message stored for delivery", 300);
    a.reset();
    try writeAllFd(fd_a, "MEMO LIST\r\n");
    try recvUntil(&a, "End of offline memos (0)", 300);

    // IGNORE LIST shows bob; DEL clears the block.
    a.reset();
    try writeAllFd(fd_a, "MEMO IGNORE LIST\r\n");
    try recvUntil(&a, "ignoring bob", 300);
    a.reset();
    try writeAllFd(fd_a, "MEMO IGNORE DEL bob\r\n");
    try recvUntil(&a, "no longer ignoring bob", 300);

    // Now bob's memo is delivered.
    b.reset();
    try writeAllFd(fd_b, "MEMO SEND alice :now allowed\r\n");
    try recvUntil(&b, "MEMO: message stored for delivery", 300);
    a.reset();
    try writeAllFd(fd_a, "MEMO LIST\r\n");
    try recvUntil(&a, "from bob :now allowed", 300);
}

fn testSaslPlainAccountLogin(conn: *ConnState, account: []const u8) !void {
    var sink = QueueSink{ .conn = conn };
    try processLine(conn, "CAP REQ :sasl", &sink);
    try processLine(conn, "AUTHENTICATE PLAIN", &sink);
    var raw: [96]u8 = undefined;
    var raw_len: usize = 0;
    raw[raw_len] = 0;
    raw_len += 1;
    @memcpy(raw[raw_len .. raw_len + account.len], account);
    raw_len += account.len;
    raw[raw_len] = 0;
    raw_len += 1;
    @memcpy(raw[raw_len .. raw_len + "onyx".len], "onyx");
    raw_len += "onyx".len;
    var encoded_buf: [std.base64.standard.Encoder.calcSize(raw.len)]u8 = undefined;
    const encoded = std.base64.standard.Encoder.encode(&encoded_buf, raw[0..raw_len]);
    var line_buf: [160]u8 = undefined;
    const line = try std.fmt.bufPrint(&line_buf, "AUTHENTICATE {s}", .{encoded});
    try processLine(conn, line, &sink);
    try std.testing.expectEqualStrings(account, conn.session.account() orelse return error.TestUnexpectedResult);
}

test "account-switch ratchet standard SASL then post-auth replacement never unions oper authority" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .sasl_checker = test_account_switch_checker,
        .allow_plaintext_password_sasl = true,
        .oper_registry = oper_mod.OperRegistry.init(&test_account_switch_bindings) catch unreachable,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try addTestLocalClient(&server, "Switch", null);
    const conn = server.connFor(id).?;
    server.injectSessionState(conn);

    // A full local operator authenticates first.
    try testSaslPlainAccountLogin(conn, "admin");
    try server.elevateOperFromAccount(conn);
    try std.testing.expect(conn.session.isOper());
    try std.testing.expect(conn.session.isAdmin());
    try std.testing.expect(conn.session.hasPriv(.mesh_admin));
    try std.testing.expectEqualStrings("netadmin", conn.session.operClass());
    try std.testing.expectEqual(
        oper_session_provenance.Source.configured_local,
        std.meta.activeTag(conn.session.operProvenance()),
    );

    // Reconciliation itself must replace an already-live projection.  This
    // directly guards the former `if (isOper()) return` ratchet independently
    // of ClientSession.loginAs()'s own revoke-before-mutate defense.
    server.oper_registry = oper_mod.OperRegistry.init(&test_account_switch_narrow_admin_bindings) catch unreachable;
    try server.elevateOperFromAccount(conn);
    try std.testing.expect(conn.session.isOper());
    try std.testing.expect(conn.session.hasPriv(.client_kill));
    try std.testing.expectEqual(@as(usize, 1), conn.session.oper_priv.count());
    try std.testing.expect(!conn.session.hasPriv(.server_admin));
    try std.testing.expectEqualStrings("refreshed", conn.session.operClass());
    server.oper_registry = oper_mod.OperRegistry.init(&test_account_switch_bindings) catch unreachable;
    try server.elevateOperFromAccount(conn);
    try std.testing.expect(conn.session.isAdmin());
    try std.testing.expect(conn.session.hasPriv(.mesh_admin));

    // A -> non-oper must leave no privilege, class, title, admin, or override
    // residue.  The server lookup itself clears again before returning absent.
    try server.finishLogin(conn, "plain");
    try std.testing.expect(!conn.session.isOper());
    try std.testing.expectEqual(@as(usize, 0), conn.session.oper_priv.count());
    try std.testing.expectEqualStrings("", conn.session.operClass());
    try std.testing.expectEqualStrings("", conn.session.operTitle());
    try std.testing.expect(!conn.session.hasUmode(.admin));
    try std.testing.expect(!conn.session.hasUmode(.override));

    // A -> B operator applies only B's one-bit grant; the former full grant is
    // not unioned into it.
    try server.finishLogin(conn, "admin");
    try server.finishLogin(conn, "oper");
    try std.testing.expect(conn.session.isOper());
    try std.testing.expect(conn.session.hasPriv(.client_moderate));
    try std.testing.expectEqual(@as(usize, 1), conn.session.oper_priv.count());
    try std.testing.expect(!conn.session.hasPriv(.server_admin));
    try std.testing.expect(!conn.session.hasPriv(.mesh_admin));
    try std.testing.expectEqualStrings("ircop", conn.session.operClass());

    // Same-account reauthentication is a new authority decision.  Change the
    // configured binding, authenticate admin again, and prove the old full
    // projection is replaced by the current one-bit policy.
    server.oper_registry = oper_mod.OperRegistry.init(&test_account_switch_bindings) catch unreachable;
    try server.finishLogin(conn, "admin");
    try std.testing.expect(conn.session.isAdmin());
    server.oper_registry = oper_mod.OperRegistry.init(&test_account_switch_narrow_admin_bindings) catch unreachable;
    try server.finishLogin(conn, "admin");
    try std.testing.expect(conn.session.isOper());
    try std.testing.expect(conn.session.hasPriv(.client_kill));
    try std.testing.expectEqual(@as(usize, 1), conn.session.oper_priv.count());
    try std.testing.expect(!conn.session.hasPriv(.server_admin));
    try std.testing.expect(!conn.session.hasPriv(.mesh_admin));
    try std.testing.expectEqualStrings("refreshed", conn.session.operClass());
}

test "account-switch ratchet IRCX AUTH guest and logout clear exact oper authority" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .oper_registry = oper_mod.OperRegistry.init(&test_account_switch_bindings) catch unreachable,
        .oper_auto_override = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server_mod.current_reactor = &server.reactors[0];

    const id = try addTestLocalClient(&server, "IrcxSwitch", null);
    const conn = server.connFor(id).?;
    const observer_id = try addTestLocalClient(&server, "Observer", null);
    const observer = server.connFor(observer_id).?;
    try observer.session.setIrcxEventSubscription(.user, "*");
    try server.world.restoreMember("#ratchet", worldIdFromClient(id), world_model.MemberModes.empty());
    try server.world.restoreMember("#ratchet", worldIdFromClient(observer_id), world_model.MemberModes.empty());

    try server.completeIrcxAuth(id, conn, .plain, .{ .account = "admin" });
    try std.testing.expect(conn.session.isAdmin());
    try std.testing.expect(conn.session.hasPriv(.mesh_admin));
    try std.testing.expect(conn.session.hasUmode(.override));

    resetTestSendQ(conn);
    resetTestSendQ(observer);
    try server.completeIrcxAuth(id, conn, .plain, .{ .account = "plain" });
    try std.testing.expectEqualStrings("plain", conn.session.account().?);
    try std.testing.expect(!conn.session.isOper());
    try std.testing.expectEqual(@as(usize, 0), conn.session.oper_priv.count());
    try expectContains(conn.send_buf[0..conn.send_len], " MODE IrcxSwitch -oaj\r\n");
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(conn.send_buf[0..conn.send_len], " MODE IrcxSwitch -oaj\r\n"));
    try expectContains(observer.send_buf[0..observer.send_len], " MODE #ratchet -Y IrcxSwitch\r\n");
    try expectContains(observer.send_buf[0..observer.send_len], "USER DEOPER IrcxSwitch!");
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(observer.send_buf[0..observer.send_len], "USER DEOPER IrcxSwitch!"));

    try server.completeIrcxAuth(id, conn, .plain, .{ .account = "admin" });
    resetTestSendQ(conn);
    resetTestSendQ(observer);
    try server.completeIrcxAuth(id, conn, .plain, .{ .account = "oper" });
    try std.testing.expect(conn.session.isOper());
    try std.testing.expect(conn.session.hasPriv(.client_moderate));
    try std.testing.expectEqual(@as(usize, 1), conn.session.oper_priv.count());
    try std.testing.expect(!conn.session.hasPriv(.server_admin));
    try std.testing.expectEqualStrings("ircop", conn.session.operClass());
    try expectContains(conn.send_buf[0..conn.send_len], " MODE IrcxSwitch -oaj\r\n");
    try expectContains(conn.send_buf[0..conn.send_len], " MODE IrcxSwitch +or\r\n");
    try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], " MODE IrcxSwitch +ora") == null);
    try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], " MODE IrcxSwitch +orj") == null);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(observer.send_buf[0..observer.send_len], " MODE #ratchet -Y IrcxSwitch\r\n"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(observer.send_buf[0..observer.send_len], "USER DEOPER IrcxSwitch!"));

    resetTestSendQ(conn);
    resetTestSendQ(observer);
    try server.completeIrcxAuth(id, conn, .anonymous, .{ .account = "guest", .guest = true });
    try std.testing.expect(conn.session.account() == null);
    try std.testing.expect(!conn.session.isOper());
    try std.testing.expectEqual(@as(usize, 0), conn.session.oper_priv.count());
    try expectContains(conn.send_buf[0..conn.send_len], " MODE IrcxSwitch -o\r\n");
    try std.testing.expect(std.mem.indexOf(u8, observer.send_buf[0..observer.send_len], " MODE #ratchet -Y IrcxSwitch\r\n") == null);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(observer.send_buf[0..observer.send_len], "USER DEOPER IrcxSwitch!"));

    try server.completeIrcxAuth(id, conn, .plain, .{ .account = "admin" });
    try std.testing.expect(conn.session.isOper());
    resetTestSendQ(conn);
    resetTestSendQ(observer);
    try server.handleLogout(id, conn);
    try std.testing.expect(conn.session.account() == null);
    try std.testing.expect(!conn.session.isOper());
    try std.testing.expectEqual(@as(usize, 0), conn.session.oper_priv.count());
    try expectContains(conn.send_buf[0..conn.send_len], " MODE IrcxSwitch -oaj\r\n");
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(conn.send_buf[0..conn.send_len], " MODE IrcxSwitch -oaj\r\n"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(observer.send_buf[0..observer.send_len], " MODE #ratchet -Y IrcxSwitch\r\n"));
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(observer.send_buf[0..observer.send_len], "USER DEOPER IrcxSwitch!"));
}

test "threaded server: oper SASL login auto-enables IRCX" {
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
    var a = LiveClient{ .fd = fd_a };
    try saslAdminPrelude(fd_a);
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 381 A ", 200); // elevated on SASL login
    a.reset();
    // ISIRCX only queries — yet the oper is already in IRCX mode (state 1)
    // without ever having sent IRCX.
    try writeAllFd(fd_a, "ISIRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);
}

test "threaded server: WHOIS shows the target's registered case + nick re-case allowed" {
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
    // A registers as "Kain" (capital K).
    try writeAllFd(fd_a, "NICK Kain\r\nUSER kain 0 * :Kain\r\n");
    try recvUntil(&a, " 001 Kain ", 200);
    try writeAllFd(fd_b, "NICK bob\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 bob ", 200);
    // B whois-es "kain" (lowercase) — the reply must show the registered case "Kain".
    b.reset();
    try writeAllFd(fd_b, "WHOIS kain\r\n");
    try recvUntil(&b, " 311 bob Kain ", 200); // canonical case, not the typed "kain"
    try recvUntil(&b, " 318 bob Kain ", 200);
    // A re-cases its own nick Kain -> kain: allowed (no 433), broadcast with old prefix.
    a.reset();
    try writeAllFd(fd_a, "NICK kain\r\n");
    try recvUntil(&a, ":Kain!", 200);
    try recvUntil(&a, "NICK :kain", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " 433 ") == null);
}

test "threaded server: PROP user profile extended keys round-trip and enforce access" {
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
    try writeAllFd(fd_a, "IRCX\r\n");
    try writeAllFd(fd_b, "IRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);
    try recvUntil(&b, " 800 B 1 0 ", 200);

    const cases = [_]struct {
        key: []const u8,
        value: []const u8,
        profile_fragment: []const u8,
    }{
        .{ .key = "URL", .value = "https://example.test/a", .profile_fragment = "url=https://example.test/a" },
        .{ .key = "GENDER", .value = "nonbinary", .profile_fragment = "gender=nonbinary" },
        .{ .key = "PICTURE", .value = "https://example.test/a.png", .profile_fragment = "picture=https://example.test/a.png" },
        .{ .key = "BIO", .value = "Onyx operator", .profile_fragment = "bio=Onyx operator" },
        .{ .key = "EMAIL", .value = "alice@example.test", .profile_fragment = "email=alice@example.test" },
    };

    for (cases) |case| {
        a.reset();
        try writeAllFd(fd_a, "PROP A SET ");
        try writeAllFd(fd_a, case.key);
        try writeAllFd(fd_a, " :");
        try writeAllFd(fd_a, case.value);
        try writeAllFd(fd_a, "\r\n");
        try recvUntil(&a, " 819 A A ", 200);
        try std.testing.expect(std.mem.indexOf(u8, a.written(), case.value) != null);

        a.reset();
        try writeAllFd(fd_a, "PROP A GET ");
        try writeAllFd(fd_a, case.key);
        try writeAllFd(fd_a, "\r\n");
        try recvUntil(&a, " 819 A A ", 200);
        try std.testing.expect(std.mem.indexOf(u8, a.written(), case.value) != null);
    }

    a.reset();
    try writeAllFd(fd_a, "PROP A GET user_profile\r\n");
    try recvUntil(&a, " 818 A A user_profile :", 200);
    try recvUntil(&a, " 819 A A ", 200);
    for (cases) |case| {
        try std.testing.expect(std.mem.indexOf(u8, a.written(), case.profile_fragment) != null);
    }

    var too_long = @as([(ircx_prop_store.user_profile_max_value + 1)]u8, @splat('x'));
    a.reset();
    try writeAllFd(fd_a, "PROP A SET URL :");
    try writeAllFd(fd_a, too_long[0..]);
    try writeAllFd(fd_a, "\r\n");
    try recvUntil(&a, " 913 ", 200);

    b.reset();
    try writeAllFd(fd_b, "PROP A SET URL :https://example.test/b\r\n");
    try recvUntil(&b, " 913 ", 200);

    b.reset();
    try writeAllFd(fd_b, "PROP A SET display :Mallory\r\n");
    try recvUntil(&b, " 913 ", 200);
}

test "threaded server: PROP user MEMBER_OF lists visible channels (WHOIS filter)" {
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

    // A joins a public channel and a secret one; both A and B opt into IRCX.
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);
    try writeAllFd(fd_a, "JOIN #mpub\r\n");
    try recvUntil(&a, " 366 A #mpub ", 200);
    try writeAllFd(fd_a, "JOIN #msec\r\n");
    try recvUntil(&a, " 366 A #msec ", 200);
    try writeAllFd(fd_a, "MODE #msec +s\r\n");
    try recvUntil(&a, "MODE #msec +s", 200);

    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_b, "IRCX\r\n");
    try recvUntil(&b, " 800 B 1 0 ", 200);

    // Outsider B sees A's public channel but NOT the secret one.
    b.reset();
    try writeAllFd(fd_b, "PROP A GET MEMBER_OF\r\n");
    try recvUntil(&b, " 818 B A MEMBER_OF :", 200);
    try recvUntil(&b, " 819 B A ", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "#mpub") != null);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "#msec") == null);

    // A querying itself sees both.
    a.reset();
    try writeAllFd(fd_a, "PROP A GET MEMBER_OF\r\n");
    try recvUntil(&a, " 818 A A MEMBER_OF :", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "#mpub") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "#msec") != null);
}

test "threaded server: PROP user ACCOUNT provider returns the target's login" {
    // Proves the computed USER ACCOUNT provider returns the target's real
    // services account (public, like WHOIS 330), ahead of the generic store.
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .sasl_checker = test_oper_checker,
        .allow_plaintext_password_sasl = true,
        .oper_registry = oper_mod.OperRegistry.init(&test_oper_bindings) catch unreachable,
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

    // A logs into the "admin" services account via SASL.
    try saslAdminPrelude(fd_a);
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 900 ", 200); // RPL_LOGGEDIN — A is now account "admin"
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);

    // B (unauthenticated) opts into IRCX and asks for A's account.
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_b, "IRCX\r\n");
    try recvUntil(&b, " 800 B 1 0 ", 200);

    b.reset();
    try writeAllFd(fd_b, "PROP A GET ACCOUNT\r\n");
    try recvUntil(&b, " 818 B A ACCOUNT :admin", 200);
    try recvUntil(&b, " 819 B A ", 200);

    // An unauthenticated target yields no ACCOUNT value (provider declines).
    b.reset();
    try writeAllFd(fd_b, "PROP B GET ACCOUNT\r\n");
    try recvUntil(&b, " 819 B B ", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "ACCOUNT :") == null);
}

const PropGeoTestBytes = std.array_list.Managed(u8);

fn propGeoAppendHeader(out: *PropGeoTestBytes, value_type: u8, size: usize) !void {
    const ctrl_type: u8 = if (value_type >= 8) 0 else value_type;
    const ext: ?u8 = if (value_type >= 8) value_type - 7 else null;
    if (size < 29) {
        try out.append((ctrl_type << 5) | @as(u8, @intCast(size)));
        if (ext) |e| try out.append(e);
    } else if (size < 285) {
        try out.append((ctrl_type << 5) | 29);
        if (ext) |e| try out.append(e);
        try out.append(@intCast(size - 29));
    } else if (size < 65821) {
        const n = size - 285;
        try out.append((ctrl_type << 5) | 30);
        if (ext) |e| try out.append(e);
        try out.append(@intCast(n >> 8));
        try out.append(@intCast(n & 0xff));
    } else {
        const n = size - 65821;
        try out.append((ctrl_type << 5) | 31);
        if (ext) |e| try out.append(e);
        try out.append(@intCast((n >> 16) & 0xff));
        try out.append(@intCast((n >> 8) & 0xff));
        try out.append(@intCast(n & 0xff));
    }
}

fn propGeoAppendString(out: *PropGeoTestBytes, bytes: []const u8) !void {
    try propGeoAppendHeader(out, 2, bytes.len);
    try out.appendSlice(bytes);
}

fn propGeoAppendUint(out: *PropGeoTestBytes, value_type: u8, value: u64) !void {
    const max_len: usize = switch (value_type) {
        5 => 2,
        6 => 4,
        9 => 8,
        else => return error.UnsupportedDatabase,
    };
    var tmp = @as([8]u8, @splat(0));
    var value_copy = value;
    var len: usize = 0;
    while (value_copy != 0) : (value_copy >>= 8) len += 1;
    if (len > max_len) return error.InvalidDatabase;

    var i: usize = 0;
    while (i < len) : (i += 1) {
        const shift: u6 = @intCast((len - 1 - i) * 8);
        tmp[i] = @intCast((value >> shift) & 0xff);
    }

    try propGeoAppendHeader(out, value_type, len);
    try out.appendSlice(tmp[0..len]);
}

fn propGeoAppendMapHeader(out: *PropGeoTestBytes, pairs: usize) !void {
    try propGeoAppendHeader(out, 7, pairs);
}

fn propGeoAppendArrayHeader(out: *PropGeoTestBytes, items: usize) !void {
    try propGeoAppendHeader(out, 11, items);
}

fn propGeoAppendNode24(out: *PropGeoTestBytes, left: u32, right: u32) !void {
    try out.append(@intCast((left >> 16) & 0xff));
    try out.append(@intCast((left >> 8) & 0xff));
    try out.append(@intCast(left & 0xff));
    try out.append(@intCast((right >> 16) & 0xff));
    try out.append(@intCast((right >> 8) & 0xff));
    try out.append(@intCast(right & 0xff));
}

fn propGeoAppendMetadata(out: *PropGeoTestBytes, node_count: u32, record_size: u16, ip_version: u16) !void {
    try out.appendSlice("\xab\xcd\xefMaxMind.com");
    try propGeoAppendMapHeader(out, 3);
    try propGeoAppendString(out, "node_count");
    try propGeoAppendUint(out, 6, node_count);
    try propGeoAppendString(out, "record_size");
    try propGeoAppendUint(out, 5, record_size);
    try propGeoAppendString(out, "ip_version");
    try propGeoAppendUint(out, 5, ip_version);
}

fn buildPropGeoTestMmdb(allocator: std.mem.Allocator) ![]u8 {
    var bytes = PropGeoTestBytes.init(allocator);
    defer bytes.deinit();

    const data_separator_len = 16;
    const record_pointer: u32 = 1 + data_separator_len;
    try propGeoAppendNode24(&bytes, record_pointer, record_pointer);
    try bytes.appendNTimes(0, data_separator_len);

    try propGeoAppendMapHeader(&bytes, 5);

    try propGeoAppendString(&bytes, "country");
    try propGeoAppendMapHeader(&bytes, 1);
    try propGeoAppendString(&bytes, "iso_code");
    try propGeoAppendString(&bytes, "ZZ");

    try propGeoAppendString(&bytes, "city");
    try propGeoAppendMapHeader(&bytes, 1);
    try propGeoAppendString(&bytes, "names");
    try propGeoAppendMapHeader(&bytes, 1);
    try propGeoAppendString(&bytes, "en");
    try propGeoAppendString(&bytes, "Testopolis");

    try propGeoAppendString(&bytes, "subdivisions");
    try propGeoAppendArrayHeader(&bytes, 1);
    try propGeoAppendMapHeader(&bytes, 1);
    try propGeoAppendString(&bytes, "names");
    try propGeoAppendMapHeader(&bytes, 1);
    try propGeoAppendString(&bytes, "en");
    try propGeoAppendString(&bytes, "Testregion");

    try propGeoAppendString(&bytes, "autonomous_system_number");
    try propGeoAppendUint(&bytes, 6, 64512);

    try propGeoAppendString(&bytes, "autonomous_system_organization");
    try propGeoAppendString(&bytes, "Example Net");

    try propGeoAppendMetadata(&bytes, 1, 24, 4);
    return allocator.dupe(u8, bytes.items);
}

fn installPropGeoTestDatabases(server: *LinuxServer) !void {
    const city_bytes = try buildPropGeoTestMmdb(server.allocator);
    errdefer server.allocator.free(city_bytes);
    const city_db = try geoip.Database.init(city_bytes);

    const asn_bytes = try buildPropGeoTestMmdb(server.allocator);
    errdefer server.allocator.free(asn_bytes);
    const asn_db = try geoip.Database.init(asn_bytes);

    server.geoip_bytes = city_bytes;
    server.geoip_db = city_db;
    server.geoip_tried = true;
    server.geoip_asn_bytes = asn_bytes;
    server.geoip_asn_db = asn_db;
    server.geoip_asn_tried = true;
}

test "threaded server: PROP user geo fields are self-or-oper only" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, operTestConfig(0)) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        try installPropGeoTestDatabases(&server);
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
        const fd_oper = connectLoopback(port) catch return error.SkipZigTest;
        defer closeFd(fd_oper);
        var a = LiveClient{ .fd = fd_a };
        var b = LiveClient{ .fd = fd_b };
        var oper = LiveClient{ .fd = fd_oper };

        try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
        try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
        try saslAdminPrelude(fd_oper);
        try writeAllFd(fd_oper, "NICK Oper\r\nUSER oper 0 * :Oper\r\n");
        try recvUntil(&a, " 001 A ", 200);
        try recvUntil(&b, " 001 B ", 200);
        try recvUntil(&oper, " 381 Oper ", 200);

        try writeAllFd(fd_a, "IRCX\r\n");
        try writeAllFd(fd_b, "IRCX\r\n");
        try writeAllFd(fd_oper, "IRCX\r\n");
        try recvUntil(&a, " 800 A 1 0 ", 200);
        try recvUntil(&b, " 800 B 1 0 ", 200);
        try recvUntil(&oper, " 800 Oper 1 0 ", 200);

        b.reset();
        try writeAllFd(fd_b, "PROP A GET CITY,ASN\r\n");
        try recvUntil(&b, " 819 B A ", 200);
        try std.testing.expect(std.mem.indexOf(u8, b.written(), " 818 ") == null);
        try std.testing.expect(std.mem.indexOf(u8, b.written(), "Testopolis") == null);
        try std.testing.expect(std.mem.indexOf(u8, b.written(), "64512") == null);

        // Self and oper PASS the gate: they receive the 818 CITY line (a non-oper,
        // non-self requester gets no 818 at all — asserted above). The value is empty
        // for a loopback test client whose 127.0.0.1 has no GeoIP record; in production
        // it carries the resolved city. The access *decision* is what this asserts;
        // value rendering is covered by the ircx_prop_providers unit tests.
        a.reset();
        try writeAllFd(fd_a, "PROP A GET CITY\r\n");
        try recvUntil(&a, " 818 A A CITY ", 200);
        try recvUntil(&a, " 819 A A ", 200);

        oper.reset();
        try writeAllFd(fd_oper, "PROP A GET CITY\r\n");
        try recvUntil(&oper, " 818 Oper A CITY ", 200);
        try recvUntil(&oper, " 819 Oper A ", 200);
    } else return error.SkipZigTest;
}

test "threaded server: HOSTKEY grants op on keyed join (not disclosed at join; op may read it per-tier)" {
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
    const alloc = std.testing.allocator;
    const a = try alloc.create(LiveClient);
    defer alloc.destroy(a);
    const b = try alloc.create(LiveClient);
    defer alloc.destroy(b);
    a.* = .{ .fd = fd_a };
    b.* = .{ .fd = fd_b };

    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(a, " 001 A ", 200);
    try recvUntil(b, " 001 B ", 200);
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(a, " 800 A 1 0 ", 200);
    try writeAllFd(fd_b, "IRCX\r\n");
    try recvUntil(b, " 800 B 1 0 ", 200);

    try writeAllFd(fd_a, "JOIN #hk\r\n");
    try recvUntil(a, " 366 A #hk ", 200);
    a.reset();
    try writeAllFd(fd_a, "PROP #hk HOSTKEY :s3cret\r\n");
    try recvUntil(a, " 818 A #hk HOSTKEY :s3cret", 200);
    try recvUntil(a, " 819 A #hk ", 200);

    b.reset();
    try writeAllFd(fd_b, "JOIN #hk s3cret\r\n");
    try recvUntil(b, " 366 B #hk ", 200);
    try expectContains(b.written(), "@B");
    // The JOIN flow itself never echoes the key back to the joiner — keyed join
    // grants the tier silently (the joiner supplied the key; it is not re-disclosed
    // in the join burst).
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "s3cret") == null);

    // B is now an op (rank 2), and HOSTKEY is the op-tier key, so a PROP GET DOES
    // return it under the per-tier read model (op may read HOSTKEY/VOICEKEY/MEMBERKEY).
    b.reset();
    try writeAllFd(fd_b, "PROP #hk HOSTKEY\r\n");
    try recvUntil(b, " 818 B #hk HOSTKEY :s3cret", 200);

    // ...but an OWNER-tier key stays above an op: B cannot read OWNERKEY.
    try writeAllFd(fd_a, "PROP #hk OWNERKEY :ownsek\r\n");
    try recvUntil(a, " 818 A #hk OWNERKEY :ownsek", 200);
    b.reset();
    try writeAllFd(fd_b, "PROP #hk OWNERKEY\r\n");
    try recvUntil(b, " 819 B #hk ", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "ownsek") == null);
}

test "threaded server: ACCESS add/list/delete gated by channel-op" {
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0xc3)), "local");
    defer ident.deinit();
    var cfg = operTestConfig(0);
    cfg.node_identity = &ident;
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
    defer closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    const alloc = std.testing.allocator;
    const a = try alloc.create(LiveClient);
    defer alloc.destroy(a);
    const b = try alloc.create(LiveClient);
    defer alloc.destroy(b);
    a.* = .{ .fd = fd_a };
    b.* = .{ .fd = fd_b };
    try saslAdminPrelude(fd_a);
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(a, " 001 A ", 200);
    try recvUntil(a, " 381 A ", 200);
    try recvUntil(b, " 001 B ", 200);
    try writeAllFd(fd_a, "IRCX\r\n");
    try writeAllFd(fd_b, "IRCX\r\n");
    try recvUntil(a, " 800 A 1 0 ", 200);
    try recvUntil(b, " 800 B 1 0 ", 200);
    try writeAllFd(fd_a, "JOIN #a\r\n");
    try recvUntil(a, " 366 A #a ", 200);
    // Founder A grants VOICE access, lists it, then deletes it (801/803-805/802).
    a.reset();
    try writeAllFd(fd_a, "ACCESS #a ADD VOICE *!*@trusted.example\r\n");
    try recvUntil(a, " 801 A #a VOICE *!*@trusted.example", 200);
    try recvUntil(a, "ACCESS #a ADD VOICE *!*@trusted.example proof=", 300);
    a.reset();
    try writeAllFd(fd_a, "ACCESS #a LIST\r\n");
    try recvUntil(a, " 803 A #a ", 200);
    try recvUntil(a, " 804 A ", 200);
    try recvUntil(a, " 805 A #a ", 200);
    a.reset();
    try writeAllFd(fd_a, "ACCESS #a DELETE VOICE *!*@trusted.example\r\n");
    try recvUntil(a, " 802 A #a VOICE *!*@trusted.example", 200);
    try recvUntil(a, "ACCESS #a DELETE VOICE *!*@trusted.example proof=", 300);
    a.reset();
    try writeAllFd(fd_a, "AUDIT JSON A 5\r\n");
    try recvUntil(a, "\"type\":\"audit-end\"", 300);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"action\":\"access_delete\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"action\":\"access_add\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"proof_id\":") != null);
    // B (not a channel operator) cannot manage the access list (482).
    b.reset();
    try writeAllFd(fd_b, "ACCESS #a ADD VOICE *!*@x\r\n");
    try recvUntil(b, " 482 ", 200);
    a.reset();
    try writeAllFd(fd_a, "ACCESS #a ADD DENY *!*@clear.example\r\n");
    try recvUntil(a, "ACCESS #a ADD DENY *!*@clear.example proof=", 300);
    a.reset();
    try writeAllFd(fd_a, "ACCESS #a CLEAR DENY\r\n");
    try recvUntil(a, " 805 A #a ", 200);
    try recvUntil(a, "ACCESS #a CLEAR DENY proof=", 300);
    a.reset();
    try writeAllFd(fd_a, "AUDIT JSON A 5\r\n");
    try recvUntil(a, "\"type\":\"audit-end\"", 300);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"action\":\"access_clear\"") != null);
    // Channel-recycle: A seeds a DENY entry, parts (channel destroyed as sole
    // member), then recreates #a — the stale DENY must NOT survive into the new
    // incarnation (only 803 start + 805 end, no 804 entry line).
    try writeAllFd(fd_a, "ACCESS #a ADD DENY *!*@evil.example\r\n");
    try recvUntil(a, " 801 A #a DENY ", 200);
    try writeAllFd(fd_a, "PART #a\r\n");
    try recvUntil(a, "PART #a", 200);
    try writeAllFd(fd_a, "JOIN #a\r\n");
    try recvUntil(a, " 366 A #a ", 200);
    a.reset();
    try writeAllFd(fd_a, "ACCESS #a LIST\r\n");
    try recvUntil(a, " 805 A #a ", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "evil.example") == null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " 804 ") == null);
}

test "threaded server: IRCX ACCESS DENY blocks the matching join" {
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

    // A founds #d (opts into IRCX for ACCESS); B has username "bob", C "carol".
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(&a, " 800 A ", 200);
    try writeAllFd(fd_a, "JOIN #d\r\n");
    try recvUntil(&a, " 366 A #d ", 200);

    // Founder denies anyone whose user is "bob" via an ACCESS DENY entry.
    a.reset();
    try writeAllFd(fd_a, "ACCESS #d ADD DENY *!bob@*\r\n");
    try recvUntil(&a, " 801 A #d DENY ", 200);

    // B (user bob) is blocked from JOIN with 474; B never reaches end-of-NAMES.
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    b.reset();
    try writeAllFd(fd_b, "JOIN #d\r\n");
    try recvUntil(&b, " 474 B #d :", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), " 366 B #d ") == null);

    // C (user carol) does not match the DENY mask and joins normally.
    try writeAllFd(fd_c, "NICK C\r\nUSER carol 0 * :Carol\r\n");
    try recvUntil(&c, " 001 C ", 200);
    c.reset();
    try writeAllFd(fd_c, "JOIN #d\r\n");
    try recvUntil(&c, " 366 C #d ", 200);
}

test "threaded server: IRCX ACCESS GRANT auto-applies member status on join" {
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

    // A founds #g (opts into IRCX for ACCESS); B has username "bob", C "carol".
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(&a, " 800 A ", 200);
    try writeAllFd(fd_a, "JOIN #g\r\n");
    try recvUntil(&a, " 366 A #g ", 200);

    // Founder grants VOICE to anyone whose user is "bob".
    a.reset();
    try writeAllFd(fd_a, "ACCESS #g ADD VOICE *!bob@*\r\n");
    try recvUntil(&a, " 801 A #g VOICE ", 200);

    // B (user bob) joins and is auto-voiced: its own end-of-NAMES burst lists it
    // with the '+' voice prefix.
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    b.reset();
    try writeAllFd(fd_b, "JOIN #g\r\n");
    try recvUntil(&b, " 366 B #g ", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "+B") != null);

    // C (user carol) matches no ACCESS entry and joins as a plain member (no '+C').
    try writeAllFd(fd_c, "NICK C\r\nUSER carol 0 * :Carol\r\n");
    try recvUntil(&c, " 001 C ", 200);
    c.reset();
    try writeAllFd(fd_c, "JOIN #g\r\n");
    try recvUntil(&c, " 366 C #g ", 200);
    try std.testing.expect(std.mem.indexOf(u8, c.written(), "+C") == null);
}

test "threaded server: override user mode gates and audits channel bypasses" {
    var server = Server.init(std.testing.allocator, multiOperTestConfig(0)) catch |err| switch (err) {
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
    const fd_o = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_o);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var o = LiveClient{ .fd = fd_o };
    var b = LiveClient{ .fd = fd_b };

    try saslPlainPrelude(fd_a, "admin", "onyx");
    try writeAllFd(fd_a, "NICK A\r\nUSER admin 0 * :Admin\r\n");
    try saslPlainPrelude(fd_o, "oper", "onyx");
    try writeAllFd(fd_o, "NICK O\r\nUSER oper 0 * :Oper\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&a, " 381 A ", 200);
    try recvUntil(&o, " 381 O ", 200);
    try recvUntil(&b, " 001 B ", 200);

    try writeAllFd(fd_a, "IRCX\r\n");
    try writeAllFd(fd_b, "IRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);
    try recvUntil(&b, " 800 B 1 0 ", 200);

    o.reset();
    try writeAllFd(fd_o, "MODE O +j\r\n");
    try recvUntil(&o, " 481 O ", 200);
    b.reset();
    try writeAllFd(fd_b, "MODE B +j\r\n");
    try recvUntil(&b, " 481 B ", 200);

    b.reset();
    try writeAllFd(fd_b, "JOIN #ov\r\n");
    try recvUntil(&b, " 366 B #ov ", 200);
    b.reset();
    try writeAllFd(fd_b, "MODE #ov +b A!*@*\r\n");
    try recvUntil(&b, "MODE #ov +b A!*@*", 200);
    b.reset();
    try writeAllFd(fd_b, "MODE #ov +k secret\r\n");
    try recvUntil(&b, "MODE #ov +k secret", 200);
    b.reset();
    try writeAllFd(fd_b, "MODE #ov +i\r\n");
    try recvUntil(&b, "MODE #ov +i", 200);
    b.reset();
    try writeAllFd(fd_b, "MODE #ov +l 1\r\n");
    try recvUntil(&b, "MODE #ov +l 1", 200);
    b.reset();
    try writeAllFd(fd_b, "MODE #ov +m\r\n");
    try recvUntil(&b, "MODE #ov +m", 200);

    a.reset();
    try writeAllFd(fd_a, "MODE #ov +s\r\n");
    try recvUntil(&a, " 442 A #ov ", 200);

    a.reset();
    try writeAllFd(fd_a, "MODE A +j\r\n");
    try recvUntil(&a, "MODE A +j", 200);
    // Override fires to the oper_action + security categories; both now render in
    // the chatsvc raw form `:<srv> EVENT A override UMODE …` (category off-wire).
    try expectContains(a.written(), "EVENT A override UMODE");
    try expectContains(a.written(), "enabled override");

    a.reset();
    try writeAllFd(fd_a, "MODE A -j\r\n");
    try recvUntil(&a, "MODE A -j", 200);
    try expectContains(a.written(), "EVENT A override UMODE");
    try expectContains(a.written(), "disabled override");

    a.reset();
    try writeAllFd(fd_a, "MODE A +j\r\n");
    try recvUntil(&a, "MODE A +j", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE A\r\n");
    try recvUntil(&a, " 221 A :+", 200);
    try expectContains(a.written(), "j");

    a.reset();
    try writeAllFd(fd_a, "JOIN #ov wrong\r\n");
    try recvUntil(&a, " 366 A #ov ", 200);
    try expectContains(a.written(), "EVENT A override JOIN");

    a.reset();
    try writeAllFd(fd_a, "MODE #ov +s\r\n");
    try recvUntil(&a, "MODE #ov +s", 200);
    try expectContains(a.written(), "override MODE");

    a.reset();
    try writeAllFd(fd_a, "ACCESS #ov ADD VOICE *!*@trusted.example\r\n");
    try recvUntil(&a, " 801 A #ov VOICE *!*@trusted.example", 200);
    try expectContains(a.written(), "override ACCESS");

    a.reset();
    try writeAllFd(fd_a, "PROP #ov LANGUAGE :en\r\n");
    try recvUntil(&a, " 819 A #ov ", 200);
    try expectContains(a.written(), " 818 A #ov LANGUAGE :en");
    try expectContains(a.written(), "override PROP");

    a.reset();
    b.reset();
    try writeAllFd(fd_a, "PART #ov\r\n");
    try recvUntil(&a, "PART #ov", 200);
    a.reset();
    try writeAllFd(fd_a, "PRIVMSG #ov :override hi\r\n");
    try recvUntil(&b, "PRIVMSG #ov :override hi", 200);
    try recvUntil(&a, "override SEND", 200);

    a.reset();
    b.reset();
    try writeAllFd(fd_a, "DATA #ov MSG :override data\r\n");
    try recvUntil(&b, "DATA #ov MSG :override data", 200);
    try recvUntil(&a, "override SEND", 200);

    a.reset();
    b.reset();
    try writeAllFd(fd_a, "KICK #ov B :override kick\r\n");
    try recvUntil(&b, "KICK #ov B :override kick", 200);
    try recvUntil(&a, "override KICK", 200);

    a.reset();
    b.reset();
    try writeAllFd(fd_a, "KILL B :override kill\r\n");
    try recvUntil(&b, "Killed (SYSTEM (override kill))", 200);
    try expectContains(b.written(), ":SYSTEM KILL B :override kill");
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "A!admin@") == null);
    try recvUntil(&a, "override KILL", 200);
    try recvUntil(&a, "A killed B as SYSTEM", 200);
}

test "override user mode letter does not collide with advertised mode catalogs" {
    const override_letter = usermode.letterOf(.override) orelse return error.ModeNotInCatalog;
    const folded = std.ascii.toLower(override_letter);
    try std.testing.expectEqual(@as(u8, 'j'), override_letter);

    for (usermode.default_specs) |spec| {
        if (spec.mode == .override) continue;
        try std.testing.expect(std.ascii.toLower(spec.letter) != folded);
    }
    for (chanmode.default_specs) |spec| {
        try std.testing.expect(std.ascii.toLower(spec.letter) != folded);
    }
    for (chanmode_ext.mode_specs) |spec| {
        try std.testing.expect(std.ascii.toLower(spec.letter) != folded);
    }
    const prefix_letters = [_]u8{
        chanmode.oper_mode_letter,
        chanmode.memberModeLetter(.founder),
        chanmode.memberModeLetter(.owner),
        chanmode.memberModeLetter(.op),
        chanmode.memberModeLetter(.voice),
    };
    for (prefix_letters) |letter| {
        try std.testing.expect(std.ascii.toLower(letter) != folded);
    }
}

test "migrated profile uses authenticated account and preserves local transport identity and caps" {
    var session = dispatch.ClientSession.init();
    session.loginAs("alice");
    session.setRealHost("203.0.113.41");
    session.setVisibleHost("old-cloak.example");
    session.addCap(.echo_message);
    session.addCap(.onyx_session_sync);

    const snap = migration_relay.Snapshot{
        .nick = "AlicePhone",
        .umodes = "+i",
        .channels = &.{},
        // Rolling-old migration snapshots may omit account. The already-
        // authenticated caller remains logged in under its canonical account.
        .account = "",
        .host = "migrated-cloak.example",
    };
    const result = LinuxServer.prepareMigratedSessionProfile(&session, "alice", &snap, false, null, 100);

    try std.testing.expect(!result.override_activated);
    try std.testing.expectEqualStrings("alice", session.account().?);
    try std.testing.expect(session.hasUmode(.registered));
    try std.testing.expectEqualStrings("203.0.113.41", session.realHost());
    try std.testing.expectEqualStrings("migrated-cloak.example", session.host());
    try std.testing.expect(session.hasCap(.echo_message));
    try std.testing.expect(session.hasCap(.onyx_session_sync));
}

test "migrated profile honors mode direction and rederives transport account and admin modes" {
    var tls_admin = dispatch.ClientSession.init();
    tls_admin.loginAs("admin");
    try reconcileTestOper(
        &tls_admin,
        oper_mod.OperPrivileges.initMany(&.{.server_admin}),
        "netadmin",
        "Network Admin",
    );
    const tls_snap = migration_relay.Snapshot{
        .nick = "AdminPhone",
        // +B is portable, +i is then removed. Attempts to remove derived +r/+a
        // and carried +z/+x cannot override current account/grant/transport.
        .umodes = "+iBzxa-irza",
        .channels = &.{},
    };
    _ = try prepareMigratedSessionProfileForTest(
        &tls_admin,
        "admin",
        &tls_snap,
        true,
        oper_mod.OperPrivileges.initMany(&.{.server_admin}),
        "netadmin",
        "Network Admin",
    );
    try std.testing.expect(!tls_admin.hasUmode(.invisible));
    try std.testing.expect(tls_admin.hasUmode(.bot));
    try std.testing.expect(tls_admin.hasUmode(.secure_tls));
    try std.testing.expect(!tls_admin.hasUmode(.cloaked));
    try std.testing.expect(tls_admin.hasUmode(.registered));
    try std.testing.expect(tls_admin.hasUmode(.admin));
    try std.testing.expect(tls_admin.isAdmin());

    var plaintext = dispatch.ClientSession.init();
    plaintext.loginAs("plain");
    const plain_snap = migration_relay.Snapshot{
        .nick = "PlainPhone",
        .umodes = "+zaxo",
        .channels = &.{},
        // Stale profile history cannot recreate an oper grant revoked locally.
        .is_oper = true,
    };
    _ = LinuxServer.prepareMigratedSessionProfile(&plaintext, "plain", &plain_snap, false, null, 100);
    try std.testing.expect(!plaintext.hasUmode(.secure_tls));
    try std.testing.expect(!plaintext.hasUmode(.cloaked));
    try std.testing.expect(!plaintext.hasUmode(.admin));
    try std.testing.expect(!plaintext.isOper());
    try std.testing.expect(plaintext.hasUmode(.registered));
}

test "migrated profile never relaxes a local media transmit deny" {
    var removed = dispatch.ClientSession.init();
    removed.loginAs("restricted");
    _ = removed.setUmode(.media_tx_deny, true);
    const remove_snap = migration_relay.Snapshot{
        .nick = "RestrictedPhone",
        .umodes = "-M",
        .channels = &.{},
    };
    _ = LinuxServer.prepareMigratedSessionProfile(&removed, "restricted", &remove_snap, false, null, 100);
    try std.testing.expect(removed.hasUmode(.media_tx_deny));

    var omitted = dispatch.ClientSession.init();
    omitted.loginAs("restricted");
    _ = omitted.setUmode(.media_tx_deny, true);
    const omitted_snap = migration_relay.Snapshot{
        .nick = "RestrictedTablet",
        .umodes = "+i",
        .channels = &.{},
    };
    _ = LinuxServer.prepareMigratedSessionProfile(&omitted, "restricted", &omitted_snap, false, null, 100);
    try std.testing.expect(omitted.hasUmode(.media_tx_deny));

    // A carried deny may still tighten an unrestricted claimant.
    var tightened = dispatch.ClientSession.init();
    tightened.loginAs("restricted");
    const add_snap = migration_relay.Snapshot{
        .nick = "RestrictedLaptop",
        .umodes = "+M",
        .channels = &.{},
    };
    _ = LinuxServer.prepareMigratedSessionProfile(&tightened, "restricted", &add_snap, false, null, 100);
    try std.testing.expect(tightened.hasUmode(.media_tx_deny));
}

test "migrated override mode is directional privilege gated and reports activation" {
    var plain = dispatch.ClientSession.init();
    plain.loginAs("plain");
    const plain_snap = migration_relay.Snapshot{
        .nick = "Plain",
        .umodes = "+ij",
        .channels = &.{},
    };
    const denied = LinuxServer.prepareMigratedSessionProfile(&plain, "plain", &plain_snap, false, null, 100);
    try std.testing.expect(plain.hasUmode(.invisible));
    try std.testing.expect(!plain.hasUmode(.override));
    try std.testing.expect(!denied.override_activated);

    var privileged = dispatch.ClientSession.init();
    privileged.loginAs("priv");
    try reconcileTestOper(&privileged, oper_mod.OperPrivileges.initMany(&.{.oper_override}), "netadmin", "");
    const add_snap = migration_relay.Snapshot{
        .nick = "Priv",
        .umodes = "+j",
        .channels = &.{},
    };
    const activated = try prepareMigratedSessionProfileForTest(
        &privileged,
        "priv",
        &add_snap,
        false,
        oper_mod.OperPrivileges.initMany(&.{.oper_override}),
        "netadmin",
        "",
    );
    try std.testing.expect(privileged.hasUmode(.override));
    try std.testing.expect(activated.override_activated);

    const remove_snap = migration_relay.Snapshot{
        .nick = "Priv",
        .umodes = "-j",
        .channels = &.{},
    };
    const removed = try prepareMigratedSessionProfileForTest(
        &privileged,
        "priv",
        &remove_snap,
        false,
        oper_mod.OperPrivileges.initMany(&.{.oper_override}),
        "netadmin",
        "",
    );
    try std.testing.expect(!privileged.hasUmode(.override));
    try std.testing.expect(!removed.override_activated);
}

test "threaded server: legacy GRANT remains inactive and cannot arm override" {
    var server = Server.init(std.testing.allocator, runtimeGrantTestConfig(0)) catch |err| switch (err) {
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
    const fd_t = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_t);
    var a = LiveClient{ .fd = fd_a };
    var t = LiveClient{ .fd = fd_t };

    try saslPlainPrelude(fd_a, "admin", "onyx");
    try writeAllFd(fd_a, "NICK A\r\nUSER admin 0 * :Admin\r\n");
    try saslPlainPrelude(fd_t, "target", "onyx");
    try writeAllFd(fd_t, "NICK T\r\nUSER target 0 * :Target\r\n");
    try recvUntil(&a, " 381 A ", 200);
    try recvUntil(&t, " 001 T ", 200);
    try std.testing.expect(std.mem.indexOf(u8, t.written(), " 381 T ") == null);

    a.reset();
    t.reset();
    try writeAllFd(fd_a, "GRANT target netadmin\r\n");
    try recvUntil(&a, "mesh display grant stored for target", 300);
    try writeAllFd(fd_t, "PING :grant-inactive\r\n");
    try recvUntil(&t, "PONG", 200);
    try std.testing.expect(std.mem.indexOf(u8, t.written(), " 381 T ") == null);

    t.reset();
    try writeAllFd(fd_t, "MODE T +j\r\n");
    try recvUntil(&t, " 481 T ", 200);

    a.reset();
    t.reset();
    try writeAllFd(fd_a, "GRANT target ircop client_kill\r\n");
    try recvUntil(&a, "mesh display grant stored for target", 300);
    try writeAllFd(fd_t, "PING :narrow-inactive\r\n");
    try recvUntil(&t, "PONG", 200);
    try std.testing.expect(std.mem.indexOf(u8, t.written(), "MODE T -j") == null);
}

test "threaded server: legacy GRANT and REVOKE never announce oper prefix transitions" {
    var server = Server.init(std.testing.allocator, runtimeGrantTestConfig(0)) catch |err| switch (err) {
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
    const fd_target = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_target);
    const fd_bystander = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_bystander);
    var admin = LiveClient{ .fd = fd_admin };
    var target = LiveClient{ .fd = fd_target };
    var bystander = LiveClient{ .fd = fd_bystander };

    try saslPlainPrelude(fd_admin, "admin", "onyx");
    try writeAllFd(fd_admin, "NICK Grantor\r\nUSER admin 0 * :Grantor\r\n");
    try saslPlainPrelude(fd_target, "target", "onyx");
    try writeAllFd(fd_target, "NICK DisplayTarget\r\nUSER target 0 * :Target\r\n");
    try writeAllFd(fd_bystander, "NICK Watcher\r\nUSER watcher 0 * :Watcher\r\n");
    try recvUntil(&admin, " 381 Grantor ", 200);
    try recvUntil(&target, " 001 DisplayTarget ", 200);
    try recvUntil(&bystander, " 001 Watcher ", 200);

    // Inactive compatibility records are not operator lifecycle transitions.
    // Subscribe the grantor to that exact OBSERVE action and prove neither
    // GRANT nor REVOKE manufactures an `oper` event.
    try writeAllFd(fd_admin, "EVENT OBSERVE * oper\r\n");
    try recvUntil(&admin, "OBSERVE: end of snapshot", 300);

    try writeAllFd(fd_target, "JOIN #grants\r\n");
    try recvUntil(&target, " 366 DisplayTarget #grants ", 200);
    try writeAllFd(fd_bystander, "JOIN #grants\r\n");
    try recvUntil(&bystander, " 366 Watcher #grants ", 200);

    // Local GRANT/REVOKE store mesh display grants. They must not elevate a
    // local session (OPER/DEOPER remains authority) and must not project +Y/-Y
    // for locally-homed attachments — those stay configured-local.
    admin.reset();
    bystander.reset();
    try writeAllFd(fd_admin, "GRANT target ircop client_kill\r\n");
    try recvUntil(&admin, "mesh display grant stored for target", 300);
    try writeAllFd(fd_admin, "PING :grant-observe-inactive\r\n");
    try recvUntil(&admin, "PONG", 200);
    try std.testing.expect(std.mem.indexOf(u8, admin.written(), " OBSERVE oper ") == null);
    try writeAllFd(fd_bystander, "PING :first-grant\r\n");
    try recvUntil(&bystander, "PONG", 200);
    try std.testing.expect(std.mem.indexOf(u8, bystander.written(), "MODE #grants +Y") == null);

    admin.reset();
    bystander.reset();
    try writeAllFd(fd_admin, "GRANT target ircop client_kill,oper_override\r\n");
    try recvUntil(&admin, "mesh display grant stored for target", 300);
    try writeAllFd(fd_admin, "PING :override-observe-inactive\r\n");
    try recvUntil(&admin, "PONG", 200);
    try std.testing.expect(std.mem.indexOf(u8, admin.written(), " OBSERVE oper ") == null);
    try writeAllFd(fd_bystander, "PING :override-added\r\n");
    try recvUntil(&bystander, "PONG", 200);
    try std.testing.expect(std.mem.indexOf(u8, bystander.written(), "MODE #grants +Y") == null);

    admin.reset();
    bystander.reset();
    try writeAllFd(fd_admin, "REVOKE target\r\n");
    try recvUntil(&admin, "mesh display grant tombstoned for target", 300);
    try writeAllFd(fd_admin, "PING :revoke-observe-inactive\r\n");
    try recvUntil(&admin, "PONG", 200);
    try std.testing.expect(std.mem.indexOf(u8, admin.written(), " OBSERVE oper ") == null);
    try writeAllFd(fd_bystander, "PING :override-revoked\r\n");
    try recvUntil(&bystander, "PONG", 200);
    try std.testing.expect(std.mem.indexOf(u8, bystander.written(), "MODE #grants -Y") == null);
}

test "mesh OCG1 GRANT converges records but never authorizes sessions or prefixes" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.fabric = reactor_fabric.ReactorFabric.init(std.testing.allocator, server.reactors.len) catch
        return error.SkipZigTest;

    server_mod.current_reactor = &server.reactors[0];
    const primary_id = try addTestLocalClient(&server, "DisplayTarget", "target");
    const primary = server.connFor(primary_id).?;
    primary.session.registration.registered = true;
    const watcher_id = try addTestLocalClient(&server, "Watcher", null);
    const watcher = server.connFor(watcher_id).?;
    const alternate_id = try addTestLocalClient(&server, "DisplayTablet", "target");
    const alternate = server.connFor(alternate_id).?;
    alternate.session.registration.registered = true;
    try server.world.restoreMember("#mesh-grant", worldIdFromClient(primary_id), world_model.MemberModes.empty());
    try server.world.restoreMember(
        "#mesh-grant",
        worldIdFromClient(watcher_id),
        world_model.MemberModes.fromModes(&.{.founder}),
    );
    try server.world.restoreMember("#mesh-grant", worldIdFromClient(alternate_id), world_model.MemberModes.empty());

    // A second physical attachment for the same account/session lives on the
    // sibling reactor. It intentionally does not claim a second World nick row;
    // reusable attachments share the logical display identity.
    server_mod.current_reactor = &server.reactors[1];
    const sibling_id = try server.rx().clients.alloc(ConnState.init(-1));
    const sibling = server.connFor(sibling_id).?;
    sibling.token = try tokenFromId(sibling_id);
    try sibling.session.setNick("DisplayTarget");
    sibling.session.loginAs("target");
    sibling.session.registration.registered = true;

    server_mod.current_reactor = &server.reactors[0];
    const signer = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x7a)) catch unreachable;
    const now = server.grantNowU64();
    var wire_buf: [oper_cred_share.max_grant_len]u8 = undefined;
    const override_bits = oper_mod.OperPrivileges.initMany(&.{.oper_override}).toBits();
    const add_len = try oper_cred_share.sign(signer, .{
        .account = "DisplayTarget",
        .privilege_bits = override_bits,
        .class = "netadmin",
        .title = "",
        .issuer_node = "grant-origin.test",
        .incarnation = 1,
        .issued_ms = now,
        .expiry_ms = now + Server.oper_grant_ttl_ms,
    }, &wire_buf);
    try std.testing.expect(server.applyMeshGrant(wire_buf[0..add_len], signer.public_key.toBytes()));
    try std.testing.expect(!primary.session.isOper());
    try std.testing.expect(!sibling.session.isOper());
    try std.testing.expect(!alternate.session.isOper());
    try std.testing.expect(std.mem.indexOf(u8, watcher.send_buf[0..watcher.send_len], "MODE #mesh-grant +Y") == null);
    try std.testing.expect(!server.isOverrideOper("DisplayTarget"));
    const stored_add = server.oper_grants.lookup("DisplayTarget", now) orelse return error.TestExpectedGrant;
    try std.testing.expectEqual(override_bits, stored_add.privilege_bits);

    // A grant that arrives BEFORE a remote JOIN must still project +Y once
    // the JOIN is emitted, so the nicklist does not wait for a later NAMES.
    const remote_add_len = try oper_cred_share.sign(signer, .{
        .account = "RemoteLegacy",
        .privilege_bits = override_bits,
        .class = "netadmin",
        .title = "",
        .issuer_node = "grant-origin.test",
        .incarnation = 1,
        .issued_ms = now,
        .expiry_ms = now + Server.oper_grant_ttl_ms,
    }, &wire_buf);
    try std.testing.expect(server.applyMeshGrant(wire_buf[0..remote_add_len], signer.public_key.toBytes()));
    resetTestSendQ(watcher);
    const remote_join = .{
        .channel = "#mesh-grant",
        .nick = "RemoteLegacy",
        .username = "remote",
        .realname = "Remote Legacy",
        .host = "remote.example",
        .setter = "",
        .account = "RemoteLegacy",
        .kind = s2s_peer_mod.S2sPeer.MembershipDelta.Kind.joined,
        .status = @as(u4, 0),
        .prev_status = @as(u4, 0),
    };
    server.emitRemoteMembership(&remote_join, "origin.example");
    try expectContains(watcher.send_buf[0..watcher.send_len], "RemoteLegacy!remote@remote.example JOIN :#mesh-grant");
    try expectContains(watcher.send_buf[0..watcher.send_len], "MODE #mesh-grant +Y RemoteLegacy");

    // A higher-incarnation refresh with unchanged privileges is silent.
    resetTestSendQ(watcher);
    const refresh_len = try oper_cred_share.sign(signer, .{
        .account = "DisplayTarget",
        .privilege_bits = override_bits,
        .class = "netadmin",
        .title = "",
        .issuer_node = "grant-origin.test",
        .incarnation = 2,
        .issued_ms = now,
        .expiry_ms = now + Server.oper_grant_ttl_ms,
    }, &wire_buf);
    try std.testing.expect(server.applyMeshGrant(wire_buf[0..refresh_len], signer.public_key.toBytes()));
    try std.testing.expect(std.mem.indexOf(u8, watcher.send_buf[0..watcher.send_len], "+Y") == null);

    // RemoteLegacy was already projected; a same-privilege remint stays silent
    // (the 30s anti-entropy spam class).
    resetTestSendQ(watcher);
    const remote_refresh_len = try oper_cred_share.sign(signer, .{
        .account = "RemoteLegacy",
        .privilege_bits = override_bits,
        .class = "netadmin",
        .title = "",
        .issuer_node = "grant-origin.test",
        .incarnation = 2,
        .issued_ms = now,
        .expiry_ms = now + Server.oper_grant_ttl_ms,
    }, &wire_buf);
    try std.testing.expect(server.applyMeshGrant(wire_buf[0..remote_refresh_len], signer.public_key.toBytes()));
    try std.testing.expect(std.mem.indexOf(u8, watcher.send_buf[0..watcher.send_len], "+Y") == null);
    try std.testing.expect(std.mem.indexOf(u8, watcher.send_buf[0..watcher.send_len], "-Y") == null);

    // A higher-incarnation legacy record still converges without changing any
    // live session projection.
    const kill_bits = oper_mod.OperPrivileges.initMany(&.{.client_kill}).toBits();
    const narrow_len = try oper_cred_share.sign(signer, .{
        .account = "DisplayTarget",
        .privilege_bits = kill_bits,
        .class = "ircop",
        .title = "",
        .issuer_node = "grant-origin.test",
        .incarnation = 3,
        .issued_ms = now,
        .expiry_ms = now + Server.oper_grant_ttl_ms,
    }, &wire_buf);
    try std.testing.expect(server.applyMeshGrant(wire_buf[0..narrow_len], signer.public_key.toBytes()));
    try std.testing.expect(!primary.session.isOper());
    try std.testing.expect(!sibling.session.isOper());
    try std.testing.expect(!alternate.session.isOper());
    try std.testing.expect(std.mem.indexOf(u8, watcher.send_buf[0..watcher.send_len], "MODE #mesh-grant -Y") == null);
    const stored_narrow = server.oper_grants.lookup("DisplayTarget", now) orelse return error.TestExpectedGrant;
    try std.testing.expectEqual(kill_bits, stored_narrow.privilege_bits);

    // Begin a new dedup horizon before the independent re-add/revoke scenario;
    // the test is about grant transition ownership, not waiting two wall seconds.
    server.oper_prefix_dedup = .{};
    resetTestSendQ(watcher);
    const restored_bits = oper_mod.OperPrivileges.initMany(&.{ .client_kill, .oper_override }).toBits();
    const restore_len = try oper_cred_share.sign(signer, .{
        .account = "DisplayTarget",
        .privilege_bits = restored_bits,
        .class = "netadmin",
        .title = "",
        .issuer_node = "grant-origin.test",
        .incarnation = 4,
        .issued_ms = now,
        .expiry_ms = now + Server.oper_grant_ttl_ms,
    }, &wire_buf);
    try std.testing.expect(server.applyMeshGrant(wire_buf[0..restore_len], signer.public_key.toBytes()));
    try std.testing.expect(!primary.session.isOper());
    try std.testing.expect(!sibling.session.isOper());
    try std.testing.expect(!alternate.session.isOper());
    try std.testing.expect(std.mem.indexOf(u8, watcher.send_buf[0..watcher.send_len], "MODE #mesh-grant +Y") == null);

    // A preloaded grant cannot elevate a local session, authorize DATA, or
    // grant KICK immunity. Display `*` / 313 stay configured-local for this nick.
    resetTestSendQ(watcher);
    try server.sendNames(watcher, "#mesh-grant");
    try expectContains(watcher.send_buf[0..watcher.send_len], "DisplayTarget");
    try std.testing.expect(std.mem.indexOf(u8, watcher.send_buf[0..watcher.send_len], "*DisplayTarget") == null);
    resetTestSendQ(watcher);
    var whois_line = try irc_line.parseLine("WHOIS DisplayTarget");
    try server.handleWhois(watcher, &whois_line);
    try std.testing.expect(std.mem.indexOf(u8, watcher.send_buf[0..watcher.send_len], " 313 ") == null);
    try std.testing.expect(std.mem.indexOf(u8, watcher.send_buf[0..watcher.send_len], "*#mesh-grant") == null);
    try std.testing.expect(!server.remoteDataTagAuthorized("SYS.notice", false, null, "DisplayTarget"));
    try std.testing.expect(!server.remoteDataTagAuthorized("HST.state", false, null, "DisplayTarget"));
    resetTestSendQ(watcher);
    var kick_line = try irc_line.parseLine("KICK #mesh-grant DisplayTarget :legacy telemetry is not immunity");
    try server.handleKick(watcher_id, watcher, &kick_line);
    try std.testing.expect(!server.world.isMember("#mesh-grant", worldIdFromClient(primary_id)));
    try std.testing.expect(std.mem.indexOf(u8, watcher.send_buf[0..watcher.send_len], "Cannot kick a network operator") == null);

    // The tombstone supersedes the stored record but likewise has no live
    // session or prefix side effect.
    resetTestSendQ(watcher);
    const revoke_len = try oper_cred_share.sign(signer, .{
        .account = "DisplayTarget",
        .privilege_bits = 0,
        .class = "revoked",
        .title = "",
        .issuer_node = "grant-origin.test",
        .incarnation = 5,
        .issued_ms = now,
        .expiry_ms = now + Server.oper_grant_ttl_ms,
    }, &wire_buf);
    try std.testing.expect(server.applyMeshGrant(wire_buf[0..revoke_len], signer.public_key.toBytes()));
    try std.testing.expect(!primary.session.isOper());
    try std.testing.expect(!sibling.session.isOper());
    try std.testing.expect(!alternate.session.isOper());
    try std.testing.expect(std.mem.indexOf(u8, watcher.send_buf[0..watcher.send_len], "MODE #mesh-grant -Y") == null);
    const stored_tombstone = server.oper_grants.lookup("DisplayTarget", now) orelse return error.TestExpectedGrant;
    try std.testing.expectEqual(@as(u64, 0), stored_tombstone.privilege_bits);
}

test "remote WHOIS projects a live mesh grant as display-only oper status" {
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

    const now = server.grantNowU64();
    _ = server.oper_grants.upsert(.{
        .account = "RemoteLegacy",
        .privilege_bits = oper_mod.OperPrivileges.full.toBits(),
        .class = "netadmin",
        .title = "Legacy Network Administrator",
        .issuer_node = "legacy-origin.test",
        .incarnation = 1,
        .issued_ms = now,
        .expiry_ms = now + Server.oper_grant_ttl_ms,
    });

    const watcher_id = try addTestLocalClient(&server, "Watcher", null);
    const watcher = server.connFor(watcher_id) orelse return error.TestUnexpectedResult;
    watcher.session.registration.registered = true;
    var storage: [default_reply_bytes * 2]u8 = undefined;
    var lines_buf: [40]whois.WhoisLine = undefined;
    var sink = whois.WhoisLineSink{ .lines = &lines_buf, .storage = &storage };
    try server.sendRemoteWhois(watcher, &sink, .{
        .nick = "RemoteLegacy",
        .username = "remote",
        .realname = "Remote Legacy",
        .host = "remote.users.test",
        .server = "remote.test",
        .server_info = "Remote test server",
        .account = "RemoteLegacy",
        .real_host = "",
        .certfp = "",
    });

    const reply = watcher.send_buf[0..watcher.send_len];
    try expectContains(reply, " 311 Watcher RemoteLegacy remote remote.users.test ");
    try expectContains(reply, " 318 Watcher RemoteLegacy ");
    try expectContains(reply, " 313 Watcher RemoteLegacy :is Legacy Network Administrator");
}

test "GAP-P0c remote WHOIS copies roster identity and leaves idle away and secure unreplicated" {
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

    const watcher_id = try addTestLocalClient(&server, "Watcher", null);
    const watcher = server.connFor(watcher_id) orelse return error.TestUnexpectedResult;
    watcher.session.registration.registered = true;
    try reconcileTestOper(&watcher.session, oper_mod.OperPrivileges.initMany(&.{.oper_override}), "ircop", "Watcher");
    try std.testing.expect(watcher.session.isOper());

    var storage: [default_reply_bytes * 2]u8 = undefined;
    var lines_buf: [40]whois.WhoisLine = undefined;
    var sink = whois.WhoisLineSink{ .lines = &lines_buf, .storage = &storage };
    try server.sendRemoteWhois(watcher, &sink, .{
        .nick = "FarUser",
        .username = "far",
        .realname = "Far Person",
        .host = "far.example",
        .server = "peer.example",
        .server_info = "Peer",
        .account = "faracct",
        .real_host = "198.51.100.8",
        .certfp = "abcdef",
    });

    const reply = watcher.send_buf[0..watcher.send_len];
    try expectContains(reply, " 311 Watcher FarUser far far.example ");
    try expectContains(reply, " :Far Person");
    try expectContains(reply, " 330 Watcher FarUser faracct ");
    try expectContains(reply, " 312 Watcher FarUser peer.example ");
    try expectContains(reply, " 338 ");
    try std.testing.expect(std.mem.indexOf(u8, reply, "actual address") == null);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, reply, "198.51.100.8"));
    try expectContains(reply, " 276 ");
    try std.testing.expect(std.mem.indexOf(u8, reply, " 317 ") == null);
    try std.testing.expect(std.mem.indexOf(u8, reply, " 301 ") == null);
    try std.testing.expect(std.mem.indexOf(u8, reply, " 671 ") == null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "draft/multiline") == null);
    std.debug.print("GAP-P0c branch=remote WHOIS copies roster identity and leaves idle away and TLS-secure unreplicated\n", .{});
}

test "whois profile remote facts follow the stored origin" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const server = createTestServer(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        std.testing.allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];

    const watcher_id = try addTestLocalClient(server, "Watcher", null);
    const watcher = server.connFor(watcher_id) orelse return error.TestUnexpectedResult;
    watcher.session.registration.registered = true;

    var modes_out: [96]u8 = undefined;
    var class_out: [128]u8 = undefined;
    try std.testing.expect(server.whoisModesLine(watcher, false, &modes_out) == null);
    try std.testing.expect(server.whoisClassLine(watcher, true, &class_out) == null);
    _ = watcher.session.setUmode(.invisible, true);
    const local_modes = server.whoisModesLine(watcher, false, &modes_out) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("is using modes +i", local_modes);

    var wire_buf: [whois_profile.max_encoded_len]u8 = undefined;
    const wire = try whois_profile.encode(.{
        .present = true,
        .tls = true,
        .away = true,
        .has_rdns = true,
        .websocket = true,
        .signon_unix = 1_700_000_000,
        .last_active_unix = 1_700_000_100,
        .revision_ms = 5,
        .origin_node = 9,
        .nick = "FarUser",
        .cipher = "TLS_AES_128_GCM_SHA256",
        .away_text = "brb",
        .rdns = "ircx.example",
        .modes = "+iR",
        .class_name = "users",
    }, &wire_buf);
    try std.testing.expect(server.storeWhoisProfile(wire));
    const kept = server.remoteWhoisProfile("faruser", 9) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("TLS_AES_128_GCM_SHA256", kept.cipher);
    try std.testing.expect(server.remoteWhoisProfile("FarUser", 4) == null);
    try std.testing.expect(server.remoteWhoisProfile("FarUser", 0) != null);

    const remote = Server.RemoteWhois{
        .nick = "FarUser",
        .username = "far",
        .realname = "Far Person",
        .host = "far.example",
        .server = "peer.example",
        .server_info = "Peer",
        .account = "",
        .real_host = "198.51.100.8",
        .certfp = "abcdef",
        .origin_node = 9,
    };
    var storage: [default_reply_bytes * 2]u8 = undefined;
    var lines_buf: [40]whois.WhoisLine = undefined;
    var sink = whois.WhoisLineSink{ .lines = &lines_buf, .storage = &storage };
    try server.sendRemoteWhois(watcher, &sink, remote);
    const reply = watcher.send_buf[0..watcher.send_len];
    try expectContains(reply, " 317 ");
    try expectContains(reply, " 1700000000 ");
    try expectContains(reply, " 671 ");
    try expectContains(reply, "TLS_AES_128_GCM_SHA256)");
    try std.testing.expect(std.mem.indexOf(u8, reply, "kTLS") == null);
    try expectContains(reply, " 301 ");
    try expectContains(reply, "brb");
    try expectContains(reply, "is using modes +iR");
    try expectContains(reply, "is connected via WebSocket");
    try std.testing.expect(std.mem.indexOf(u8, reply, "rDNS") == null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "actual address") == null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "198.51.100.8") == null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "connection class") == null);
    try std.testing.expect(std.mem.indexOf(u8, reply, " 338 ") == null);
    try std.testing.expect(std.mem.indexOf(u8, reply, " 276 ") == null);

    watcher.send_len = 0;
    sink.reset();
    var mismatched = remote;
    mismatched.origin_node = 4;
    try server.sendRemoteWhois(watcher, &sink, mismatched);
    const missed = watcher.send_buf[0..watcher.send_len];
    try std.testing.expect(std.mem.indexOf(u8, missed, " 671 ") == null);
    try std.testing.expect(std.mem.indexOf(u8, missed, " 317 ") == null);
    try std.testing.expect(std.mem.indexOf(u8, missed, " 301 ") == null);

    try reconcileTestOper(&watcher.session, oper_mod.OperPrivileges.initMany(&.{.oper_override}), "ircop", "Watcher");
    const shown = server.whoisModesLine(watcher, false, &modes_out) orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.startsWith(u8, shown, "is using modes +o"));
    var hidden_out: [96]u8 = undefined;
    const hidden_modes = server.whoisModesLine(watcher, true, &hidden_out) orelse return error.TestUnexpectedResult;
    const hidden_tail = hidden_modes["is using modes ".len..];
    try std.testing.expect(std.mem.indexOfScalar(u8, hidden_tail, 'o') == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, hidden_tail, 'a') == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, hidden_tail, 'i') != null);

    watcher.send_len = 0;
    sink.reset();
    try server.sendRemoteWhois(watcher, &sink, remote);
    const oper_reply = watcher.send_buf[0..watcher.send_len];
    try expectContains(oper_reply, "rDNS ircx.example");
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, oper_reply, "198.51.100.8"));
    try expectContains(oper_reply, "ircx.example 198.51.100.8 :Is actually using host");
    try expectContains(oper_reply, "is in connection class users");
    try expectContains(oper_reply, " 338 ");
    try expectContains(oper_reply, "198.51.100.8");
    try expectContains(oper_reply, " 276 ");
    try expectContains(oper_reply, "abcdef");

    var raw_buf: [whois_profile.max_encoded_len]u8 = undefined;
    const raw_ptr = try whois_profile.encode(.{
        .present = true,
        .has_rdns = true,
        .rdns_unconfirmed = true,
        .tls = true,
        .signon_unix = 1_700_000_000,
        .last_active_unix = 1_700_000_100,
        .revision_ms = 6,
        .origin_node = 9,
        .nick = "FarUser",
        .cipher = "TLS_AES_128_GCM_SHA256",
        .rdns = "ptr.example.net",
        .class_name = "users",
    }, &raw_buf);
    try std.testing.expect(server.storeWhoisProfile(raw_ptr));
    watcher.send_len = 0;
    sink.reset();
    try server.sendRemoteWhois(watcher, &sink, remote);
    const raw_reply = watcher.send_buf[0..watcher.send_len];
    try expectContains(raw_reply, "rDNS ptr.example.net (not forward-confirmed)");
    try expectContains(raw_reply, "TLS_AES_128_GCM_SHA256)");
    try std.testing.expect(std.mem.indexOf(u8, raw_reply, "kTLS") == null);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, raw_reply, "198.51.100.8"));
    try expectContains(raw_reply, "ptr.example.net 198.51.100.8 :Is actually using host");

    const guest_id = try addTestLocalClient(server, "Guest", null);
    const guest = server.connFor(guest_id) orelse return error.TestUnexpectedResult;
    guest.session.registration.registered = true;
    var hide_buf: [whois_profile.max_encoded_len]u8 = undefined;
    const hidden = try whois_profile.encode(.{
        .present = true,
        .hide_idle = true,
        .tls = true,
        .signon_unix = 1_700_000_000,
        .last_active_unix = 1_700_000_100,
        .revision_ms = 7,
        .origin_node = 9,
        .nick = "FarUser",
        .cipher = "TLS_AES_128_GCM_SHA256",
    }, &hide_buf);
    try std.testing.expect(server.storeWhoisProfile(hidden));
    sink.reset();
    try server.sendRemoteWhois(guest, &sink, remote);
    const guest_reply = guest.send_buf[0..guest.send_len];
    try std.testing.expect(std.mem.indexOf(u8, guest_reply, " 317 ") == null);
    try std.testing.expect(std.mem.indexOf(u8, guest_reply, "ptr.example.net") == null);
    try std.testing.expect(std.mem.indexOf(u8, guest_reply, "198.51.100.8") == null);
    try expectContains(guest_reply, " 671 ");
    try expectContains(guest_reply, "TLS_AES_128_GCM_SHA256");

    var old_buf: [whois_profile.max_encoded_len]u8 = undefined;
    const old = try whois_profile.encode(.{
        .present = true,
        .signon_unix = 1,
        .last_active_unix = 1,
        .revision_ms = 5,
        .origin_node = 9,
        .nick = "FarUser",
    }, &old_buf);
    try std.testing.expect(!server.storeWhoisProfile(old));

    var gone_buf: [whois_profile.max_encoded_len]u8 = undefined;
    const gone = try whois_profile.encode(.{
        .present = false,
        .nick = "FarUser",
        .revision_ms = 8,
        .origin_node = 9,
    }, &gone_buf);
    try std.testing.expect(server.storeWhoisProfile(gone));
    try std.testing.expect(server.remoteWhoisProfile("FarUser", 9) == null);
    var gone_again_buf: [whois_profile.max_encoded_len]u8 = undefined;
    const gone_again = try whois_profile.encode(.{
        .present = false,
        .nick = "FarUser",
        .revision_ms = 9,
        .origin_node = 9,
    }, &gone_again_buf);
    try std.testing.expect(!server.storeWhoisProfile(gone_again));
}

test "oper WHOIS of a remote guest keeps the roster address" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer server_mod.current_reactor = null;
    const allocator = std.testing.allocator;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x5a)), "whois-guest-addr");
    defer ident.deinit();
    const root_hex = std.fmt.bytesToHex(ident.sign_kp.public_key, .lower);
    const roots = [_][]const u8{&root_hex};
    const server = createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = ident.shortId(),
        .node_identity = &ident,
        .crypto_io = std.testing.io,
        .server_name = "here.example",
        .mesh_trust_roots = &roots,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];

    var peer: s2s_link.S2sLink = undefined;
    try peer.init(.{
        .allocator = allocator,
        .local_node_id = 1,
        .remote_node_id = ident.shortId(),
        .local_epoch_ms = 1000,
        .server_name = "home.example",
        .config = .{ .require_signed_frames = false },
    });
    defer peer.deinit();
    const link = try allocator.create(s2s_link.S2sLink);
    try link.init(.{
        .allocator = allocator,
        .local_node_id = ident.shortId(),
        .remote_node_id = 1,
        .local_epoch_ms = 1001,
        .server_name = "here.example",
        .config = .{ .require_signed_frames = false },
    });
    const link_id = try server.rx().clients.alloc(ConnState.init(-1));
    server.rx().clients.get(link_id).?.s2s = link;
    try peer.start(50);
    try pumpLinkPair(&peer, link, allocator);
    try std.testing.expect(link.established());
    try link.primeResumedMember("#root", "FarGuest", 1, 0, 100, .{
        .username = "far",
        .realname = "Far Guest",
        .host = "6785ec3b46600e68.opq.onyx",
        .real_host = "203.0.113.77",
        .certfp = "abcdef",
    }, 100);

    const now = server.guestNowMs();
    const guest = try mesh_presence_v2.guestId(.{ .epoch = 1, .counter = 1 });
    var wire_buf: [mesh_presence_v2.max_wire_len]u8 = undefined;
    const encoded = try mesh_presence_v2.encode(.{
        .operation = .present,
        .origin = ident.sign_kp.public_key,
        .guest = guest,
        .revision = 1,
        .routing_class = .true_guest,
        .class_revision = 1,
        .claim_hlc = 1,
        .claim_revision = 1,
        .issued_ms = now,
        .expires_ms = now + 60_000,
        .nick = "FarGuest",
        .username = "far",
        .host = "6785ec3b46600e68.opq.onyx",
        .realname = "Far Guest",
        .server = "home.example",
        .description = "winter",
    }, &ident.sign_kp, &wire_buf);
    const auth = try server.ensureGuestAuthority();
    const approval = try server.presenceApprovalRoots(null);
    defer allocator.free(approval);
    try std.testing.expectEqual(guest_presence_route.Disposition.inserted, try auth.admit(encoded, approval, now, 9, false));
    const resolved = server.remoteWhoisFromGuest("FarGuest") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("203.0.113.77", resolved.real_host);
    try std.testing.expectEqualStrings("abcdef", resolved.certfp);
    try std.testing.expectEqual(@as(u64, 0), resolved.origin_node);

    var profile_buf: [whois_profile.max_encoded_len]u8 = undefined;
    const profile = try whois_profile.encode(.{
        .present = true,
        .tls = true,
        .signon_unix = 1_700_000_000,
        .last_active_unix = 1_700_000_100,
        .revision_ms = 3,
        .origin_node = 11,
        .nick = "FarGuest",
        .cipher = "TLS_AES_128_GCM_SHA256",
        .class_name = "user",
    }, &profile_buf);
    try std.testing.expect(server.storeWhoisProfile(profile));

    const oper_id = try addTestLocalClient(server, "Oper", null);
    const oper = server.connFor(oper_id) orelse return error.TestUnexpectedResult;
    oper.session.registration.registered = true;
    try reconcileTestOper(&oper.session, oper_mod.OperPrivileges.initMany(&.{.oper_override}), "ircop", "Oper");
    const plain_id = try addTestLocalClient(server, "Plain", null);
    const plain = server.connFor(plain_id) orelse return error.TestUnexpectedResult;
    plain.session.registration.registered = true;

    var oper_line = try irc_line.parseLine("WHOIS FarGuest");
    try server.handleWhois(oper, &oper_line);
    const oper_reply = oper.send_buf[0..oper.send_len];
    try expectContains(oper_reply, "6785ec3b46600e68.opq.onyx");
    try std.testing.expect(std.mem.indexOf(u8, oper_reply, "actual address") == null);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, oper_reply, "203.0.113.77"));
    try expectContains(oper_reply, "is in connection class user");
    try expectContains(oper_reply, "TLS_AES_128_GCM_SHA256");
    try expectContains(oper_reply, " 338 ");
    try expectContains(oper_reply, " 276 ");
    try expectContains(oper_reply, "abcdef");

    var plain_line = try irc_line.parseLine("WHOIS FarGuest");
    try server.handleWhois(plain, &plain_line);
    const plain_reply = plain.send_buf[0..plain.send_len];
    try expectContains(plain_reply, "6785ec3b46600e68.opq.onyx");
    try std.testing.expect(std.mem.indexOf(u8, plain_reply, "203.0.113.77") == null);
    try std.testing.expect(std.mem.indexOf(u8, plain_reply, "actual address") == null);
    try std.testing.expect(std.mem.indexOf(u8, plain_reply, "connection class") == null);
    try std.testing.expect(std.mem.indexOf(u8, plain_reply, "abcdef") == null);
}

test "oper or self WHOIS falls back to the socket address" {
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

    const target_id = try addTestLocalClient(server, "SocketUser", null);
    const target = server.connFor(target_id) orelse return error.TestUnexpectedResult;
    target.session.registration.registered = true;
    target.session.setVisibleHost("cloak.opq.onyx");
    target.session.setRealHost("");
    target.peer_addr = .{ .ipv4 = .{ 203, 0, 113, 77 } };
    target.is_tls = true;
    target.session.tls_cipher = "TLS_CHACHA20_POLY1305_SHA256";
    var profile_buf: [whois_profile.max_encoded_len]u8 = undefined;
    const wire = server.encodeUserWhois(target, false, 101, &profile_buf) orelse return error.TestUnexpectedResult;
    // The profile is always the version 1 encoding now that no kernel TLS
    // offload state is published.
    try std.testing.expectEqual(@as(u8, 1), wire[0]);
    const view = whois_profile.decode(wire) orelse return error.TestUnexpectedResult;
    try std.testing.expect((view.flags & whois_profile.flag_tls) != 0);

    const v6_id = try addTestLocalClient(server, "V6User", null);
    const v6 = server.connFor(v6_id) orelse return error.TestUnexpectedResult;
    v6.session.registration.registered = true;
    v6.session.setVisibleHost("v6.opq.onyx");
    v6.session.setRealHost("");
    v6.peer_addr = .{ .ipv6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } };

    const oper_id = try addTestLocalClient(server, "Oper", null);
    const oper = server.connFor(oper_id) orelse return error.TestUnexpectedResult;
    oper.session.registration.registered = true;
    try reconcileTestOper(&oper.session, oper_mod.OperPrivileges.initMany(&.{.oper_override}), "ircop", "Oper");
    const plain_id = try addTestLocalClient(server, "Plain", null);
    const plain = server.connFor(plain_id) orelse return error.TestUnexpectedResult;
    plain.session.registration.registered = true;

    var self_line = try irc_line.parseLine("WHOIS SocketUser");
    try server.handleWhois(target, &self_line);
    const self_reply = target.send_buf[0..target.send_len];
    try expectContains(self_reply, "cloak.opq.onyx");
    try std.testing.expect(std.mem.indexOf(u8, self_reply, "actual address") == null);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, self_reply, "203.0.113.77"));
    try expectContains(self_reply, "is using a secure connection (TLS_CHACHA20_POLY1305_SHA256)");

    oper.send_len = 0;
    var oper_line = try irc_line.parseLine("WHOIS SocketUser");
    try server.handleWhois(oper, &oper_line);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, oper.send_buf[0..oper.send_len], "203.0.113.77"));

    var plain_line = try irc_line.parseLine("WHOIS SocketUser");
    try server.handleWhois(plain, &plain_line);
    try std.testing.expect(std.mem.indexOf(u8, plain.send_buf[0..plain.send_len], "203.0.113.77") == null);
    try std.testing.expect(std.mem.indexOf(u8, plain.send_buf[0..plain.send_len], "actual address") == null);

    target.session.setRealHost("198.51.100.9");
    oper.send_len = 0;
    var stored_line = try irc_line.parseLine("WHOIS SocketUser");
    try server.handleWhois(oper, &stored_line);
    const stored = oper.send_buf[0..oper.send_len];
    try std.testing.expect(std.mem.indexOf(u8, stored, "actual address") == null);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, stored, "198.51.100.9"));
    try std.testing.expect(std.mem.indexOf(u8, stored, "203.0.113.77") == null);

    var v6_line = try irc_line.parseLine("WHOIS V6User");
    try server.handleWhois(v6, &v6_line);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, v6.send_buf[0..v6.send_len], "2001:db8:0:0:0:0:0:1"));
    plain.send_len = 0;
    var plain_v6 = try irc_line.parseLine("WHOIS V6User");
    try server.handleWhois(plain, &plain_v6);
    try std.testing.expect(std.mem.indexOf(u8, plain.send_buf[0..plain.send_len], "2001:db8") == null);
}

test "GAP-P0c remote SYS and ADM DATA tags stay closed for an operator account" {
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

    try std.testing.expect(!server.remoteDataTagAuthorized("SYS.notice", false, null, "trusted-oper"));
    try std.testing.expect(!server.remoteDataTagAuthorized("ADM.alert", true, channel_op, "trusted-oper"));
    try std.testing.expect(!server.remoteDataTagAuthorized("sys.notice", true, channel_op, "trusted-oper"));
    try std.testing.expect(server.remoteDataTagAuthorized("OWN.state", true, channel_op, "trusted-oper"));
    try std.testing.expect(!server.remoteDataTagAuthorized("OWN.state", true, member, "trusted-oper"));
    try std.testing.expect(server.remoteDataTagAuthorized("app.status", true, member, "trusted-oper"));
    std.debug.print("GAP-P0c branch=remote SYS and ADM DATA tags stay closed even for an operator account\n", .{});
}

test "GAP-P0c an operator session still gets no oper message-tag" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var session = dispatch.ClientSession.init();
    try reconcileTestOper(&session, oper_mod.OperPrivileges.initMany(&.{.oper_override}), "ircop", "Watcher");
    try std.testing.expect(session.isOper());
    session.addCap(.message_tags);
    session.addCap(.server_time);
    session.addCap(.account_tag);
    const tags = Server.MsgTags{
        .time_value = "2026-09-29T00:00:00.000Z",
        .account = "watcher",
        .msgid = "m1",
        .is_bot = false,
    };
    var out: [256]u8 = undefined;
    const prefix = buildTagPrefix(&session, tags, &out);
    try std.testing.expect(std.mem.indexOf(u8, prefix, "@time=") != null);
    try std.testing.expect(std.mem.indexOf(u8, prefix, "account=watcher") != null);
    try std.testing.expect(std.mem.indexOf(u8, prefix, "msgid=m1") != null);
    try std.testing.expect(std.mem.indexOf(u8, prefix, "@oper") == null);
    try std.testing.expect(std.mem.indexOf(u8, prefix, ";oper") == null);
    std.debug.print("GAP-P0c branch=the live tag prefix leaves the oper message-tag off\n", .{});
}

test "threaded server: IRCX EVENT subscription numerics" {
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
    var a = LiveClient{ .fd = fd_a };
    try saslAdminPrelude(fd_a);
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&a, " 381 A ", 200); // A auto-elevated on SASL login
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);

    // A non-oper (no SASL oper binding) cannot use EVENT (ERR_NOPRIVILEGES 481).
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var b = LiveClient{ .fd = fd_b };
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_b, "IRCX\r\n");
    try recvUntil(&b, " 800 B 1 0 ", 200);
    // A non-oper may subscribe to channel-scoped CHANNEL, MEMBER, and MEDIA.
    // USER, BROADCAST, and OBSERVE stay operator-only.
    try writeAllFd(fd_b, "EVENT ADD CHANNEL #x*\r\n");
    try recvUntil(&b, " 806 B CHANNEL #x* :Event added", 200);
    b.reset();
    try writeAllFd(fd_b, "EVENT ADD USER *\r\n");
    try recvUntil(&b, " 481 ", 200);
    b.reset();
    try writeAllFd(fd_b, "EVENT BROADCAST :nope\r\n");
    try recvUntil(&b, " 481 ", 200);
    // … but MAY subscribe to MEDIA — the channel call-presence feed.
    b.reset();
    try writeAllFd(fd_b, "EVENT ADD MEDIA #root\r\n");
    try recvUntil(&b, " 806 B MEDIA #root :Event added", 200);

    // OPER status reflects +o in the user mode query (RPL_UMODEIS 221).
    a.reset();
    try writeAllFd(fd_a, "MODE A\r\n");
    try recvUntil(&a, " 221 A :+o", 200);

    a.reset();
    try writeAllFd(fd_a, "EVENT ADD CHANNEL #foo*\r\n");
    try recvUntil(&a, " 806 A CHANNEL #foo* :Event added", 200);

    a.reset();
    try writeAllFd(fd_a, "EVENT ADD CHANNEL #bar*\r\n");
    try recvUntil(&a, " 821 A CHANNEL :Event already subscribed", 200);

    a.reset();
    try writeAllFd(fd_a, "EVENT ADD NO_SUCH_EVENT\r\n");
    try recvUntil(&a, " 823 A NO_SUCH_EVENT :No such event", 200);

    a.reset();
    try writeAllFd(fd_a, "EVENT CHANGE CHANNEL #bar*\r\n");
    try recvUntil(&a, " 825 A CHANNEL #bar* :Event updated", 200);

    a.reset();
    try writeAllFd(fd_a, "EVENT CHANGE MEMBER #members*\r\n");
    try recvUntil(&a, " 822 A MEMBER :Not subscribed to event", 200);

    a.reset();
    try writeAllFd(fd_a, "EVENT ADD USER *!*@example\r\n");
    try recvUntil(&a, " 806 A USER *!*@example :Event added", 200);

    a.reset();
    try writeAllFd(fd_a, "EVENT LIST\r\n");
    try recvUntil(&a, " 810 A :End of event list", 200);
    // draft-pfenning-04: the list opens with RPL_EVENTSTART (808), one
    // RPL_EVENTLIST (809) per subscription, RPL_EVENTEND (810) closes.
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " 808 A :Start of event list") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " 809 A CHANNEL #bar* :Event subscription") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " 809 A USER *!*@example :Event subscription") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " 809 A MEMBER ") == null);

    a.reset();
    try writeAllFd(fd_a, "EVENT DELETE CHANNEL\r\n");
    try recvUntil(&a, " 807 A CHANNEL :Event removed", 200);

    a.reset();
    try writeAllFd(fd_a, "EVENT DELETE CHANNEL\r\n");
    try recvUntil(&a, " 822 A CHANNEL :Not subscribed to event", 200);
}

test "threaded server: EVENT LIST shows IRCX per-type subject mask" {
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
    const fd = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd);
    var c = LiveClient{ .fd = fd };
    try saslAdminPrelude(fd);
    try writeAllFd(fd, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&c, " 001 A ", 200);
    try recvUntil(&c, " 381 A ", 200);
    try writeAllFd(fd, "IRCX\r\n");
    try recvUntil(&c, " 800 A 1 0 ", 200);

    c.reset();
    try writeAllFd(fd, "EVENT ADD CHANNEL #foo*\r\n");
    try recvUntil(&c, " 806 A CHANNEL #foo* :Event added", 200);

    c.reset();
    try writeAllFd(fd, "EVENT LIST CHANNEL\r\n");
    try recvUntil(&c, " 810 A :End of event list", 200);
    try std.testing.expect(std.mem.indexOf(u8, c.written(), " 809 A CHANNEL #foo* :Event subscription") != null);
    try std.testing.expect(std.mem.indexOf(u8, c.written(), " 809 A USER ") == null);

    c.reset();
    try writeAllFd(fd, "EVENT CHANGE CHANNEL\r\n");
    try recvUntil(&c, " 825 A CHANNEL * :Event updated", 200);

    c.reset();
    try writeAllFd(fd, "EVENT LIST CHANNEL\r\n");
    try recvUntil(&c, " 809 A CHANNEL * :Event subscription", 200);
}

test "threaded server: IRCX EVENT CHANNEL mask is additive over oper announce feed" {
    // Opers are subscribed to all Event Spine categories on elevation. Adding an
    // IRCX CHANNEL mask must only add matching IRCX delivery; it must never take
    // over and subtract the existing ANNOUNCE feed when the IRCX mask misses.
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
    const fd_s = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_s);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };
    var s = LiveClient{ .fd = fd_s };

    try saslAdminPrelude(fd_a);
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try saslAdminPrelude(fd_b);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try saslAdminPrelude(fd_s);
    try writeAllFd(fd_s, "NICK S\r\nUSER sam 0 * :Sam\r\n");
    try recvUntil(&a, " 381 A ", 300);
    try recvUntil(&b, " 381 B ", 300);
    try recvUntil(&s, " 381 S ", 300);
    try writeAllFd(fd_a, "IRCX\r\n");
    try writeAllFd(fd_b, "IRCX\r\n");
    try writeAllFd(fd_s, "IRCX\r\n");
    try recvUntil(&a, " 800 A ", 300);
    try recvUntil(&b, " 800 B ", 300);
    try recvUntil(&s, " 800 S ", 300);

    // A scopes IRCX CHANNEL to `#foo*`.
    try writeAllFd(fd_a, "EVENT ADD CHANNEL #foo*\r\n");
    try recvUntil(&a, " 806 A CHANNEL #foo* :Event added", 300);

    // A still receives a non-#foo announce because the native oper ANNOUNCE
    // subscription remains in force.
    a.reset();
    b.reset();
    try writeAllFd(fd_s, "EVENT BROADCAST :join #bar only\r\n");
    try recvUntil(&a, " EVENT ", 500);
    try recvUntil(&a, "#bar only", 500);
    try recvUntil(&b, "#bar only", 500);
}

test "threaded server: IRCX EVENT hostmask mask is additive over oper announce feed" {
    // Hostmask-shaped IRCX masks use the same additive overlay: a matching subject
    // grants delivery, and a non-matching subject does not suppress the native
    // oper ANNOUNCE subscription.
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
    const fd_s = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_s);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };
    var s = LiveClient{ .fd = fd_s };

    try saslAdminPrelude(fd_a);
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try saslAdminPrelude(fd_b);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try saslAdminPrelude(fd_s);
    try writeAllFd(fd_s, "NICK S\r\nUSER sam 0 * :Sam\r\n");
    try recvUntil(&a, " 381 A ", 300);
    try recvUntil(&b, " 381 B ", 300);
    try recvUntil(&s, " 381 S ", 300);
    try writeAllFd(fd_a, "IRCX\r\n");
    try writeAllFd(fd_b, "IRCX\r\n");
    try writeAllFd(fd_s, "IRCX\r\n");
    try recvUntil(&a, " 800 A ", 300);
    try recvUntil(&b, " 800 B ", 300);
    try recvUntil(&s, " 800 S ", 300);

    // A scopes IRCX CHANNEL to a hostmask glob; B leaves it default `*`.
    try writeAllFd(fd_a, "EVENT ADD CHANNEL *!*@x.example*\r\n");
    try recvUntil(&a, " 806 A CHANNEL *!*@x.example* :Event added", 300);

    // S broadcasts a subject bearing a matching hostmask: A and B both receive it.
    a.reset();
    b.reset();
    try writeAllFd(fd_s, "EVENT BROADCAST :bob!~b@x.example logged in\r\n");
    try recvUntil(&a, "x.example logged in", 500);
    try recvUntil(&b, "x.example logged in", 500);

    // S broadcasts a non-matching hostmask: A still receives it through the
    // native oper ANNOUNCE subscription.
    a.reset();
    b.reset();
    try writeAllFd(fd_s, "EVENT BROADCAST :eve!~e@evil.test logged in\r\n");
    try recvUntil(&a, "evil.test logged in", 500);
    try recvUntil(&b, "evil.test logged in", 500);
}

test "threaded server: IRCX EVENT CHANNEL receives real channel event" {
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

    try saslAdminPrelude(fd_a);
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 381 A ", 300);
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(&a, " 800 A ", 300);
    try writeAllFd(fd_a, "EVENT ADD CHANNEL #evchan*\r\n");
    try recvUntil(&a, " 806 A CHANNEL #evchan* :Event added", 300);

    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 300);

    a.reset();
    try writeAllFd(fd_b, "JOIN #evchan\r\n");
    try recvUntil(&b, " 366 B #evchan ", 300);
    try recvUntil(&a, "EVENT A CHANNEL CREATE #evchan", 500);
}

test "threaded server: IRCX EVENT MEMBER receives real membership event" {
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

    try saslAdminPrelude(fd_a);
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 381 A ", 300);
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(&a, " 800 A ", 300);
    try writeAllFd(fd_a, "EVENT ADD MEMBER #evmember*\r\n");
    try recvUntil(&a, " 806 A MEMBER #evmember* :Event added", 300);

    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 300);

    a.reset();
    try writeAllFd(fd_b, "JOIN #evmember\r\n");
    try recvUntil(&b, " 366 B #evmember ", 300);
    try recvUntil(&a, "EVENT A MEMBER JOIN #evmember B", 500);
}

test "threaded server: IRCX EVENT USER receives real user lifecycle event" {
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

    try saslAdminPrelude(fd_a);
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 381 A ", 300);
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(&a, " 800 A ", 300);
    try writeAllFd(fd_a, "EVENT ADD USER B!*@localhost\r\n");
    try recvUntil(&a, " 806 A USER B!*@localhost :Event added", 300);

    a.reset();
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 300);
    try recvUntil(&a, "EVENT A USER CONNECT B!bob@localhost", 500);
}

test "threaded server: oper EVENT notes are tag-free chatsvc EVENT lines even with message-tags cap" {
    // Mirrors the proven AWAY/SETNAME EVENT-broadcast setup (operTestConfig, an
    // admin oper plus a filler user, both IRCX-opted-in), but A negotiates
    // `message-tags` so its own announce copy must carry the @event-* tag prefix.
    // The plain (no-tags) branch is asserted in that sibling test (oper has
    // `setname`, not message-tags).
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

    try saslPlainPreludeWithCaps(fd_a, "admin", "onyx", "message-tags");
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&a, " 381 A ", 200);
    try recvUntil(&b, " 001 B ", 200);
    // EVENT is an IRCX command, gated behind the IRCX opt-in (421 otherwise).
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);

    // A broadcasts an oper announce. The chatsvc EVENT line is tag-free for
    // everyone — even though A negotiated message-tags, its copy must arrive as a
    // raw `:<srv> EVENT A …` line with NO `@event-*` prefix.
    a.reset();
    try writeAllFd(fd_a, "EVENT BROADCAST :tagtest\r\n");
    try recvUntil(&a, " EVENT A ", 300);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "tagtest") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "@event-") == null);
}

test "threaded server: EVENT requires event_subscribe privilege" {
    var server = Server.init(std.testing.allocator, multiOperTestConfig(0)) catch |err| switch (err) {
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
    try saslPlainPrelude(fd, "oper", "onyx");
    try writeAllFd(fd, "NICK O\r\nUSER oper 0 * :Limited Oper\r\n");
    try recvUntil(&client, " 001 O ", 200);
    try recvUntil(&client, " 381 O ", 200);

    // EVENT is an IRCX command — opt in (ISIRCX) first, else the opt-in gate
    // returns 421 before the event_subscribe privilege check can fire.
    try writeAllFd(fd, "IRCX\r\n");
    try recvUntil(&client, " 800 O ", 200);

    client.reset();
    try writeAllFd(fd, "EVENT LIST\r\n");
    try recvUntil(&client, " 481 O :Permission denied: requires the 'event_subscribe' operator privilege", 200);

    client.reset();
    try writeAllFd(fd, "EVENT OBSERVE *\r\n");
    try recvUntil(&client, " 481 O :Permission denied: requires the 'event_subscribe' operator privilege", 200);
}

test "threaded server: REDACT broadcast + WARD alias oper events" {
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0xb7)), "local");
    defer ident.deinit();
    var cfg = operTestConfig(0);
    cfg.node_identity = &ident;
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
    defer closeFd(fd_a);
    var a = LiveClient{ .fd = fd_a };
    try saslPlainPreludeWithCaps(fd_a, "admin", "onyx", "draft/message-redaction standard-replies message-tags echo-message");
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&a, " 381 A ", 200); // auto-elevated on SASL login
    try writeAllFd(fd_a, "JOIN #r\r\n");
    try recvUntil(&a, " 366 A #r ", 200);

    // REDACT broadcasts only for a real message id in the history ring.
    a.reset();
    try writeAllFd(fd_a, "PRIVMSG #r :before-redact\r\n");
    try recvUntil(&a, "PRIVMSG #r :before-redact", 200);
    const msgid = extractMsgid(a.written()) orelse return error.TestUnexpectedResult;
    var msgid_buf: [msgid_mod.id_len]u8 = undefined;
    try std.testing.expect(msgid.len <= msgid_buf.len);
    @memcpy(msgid_buf[0..msgid.len], msgid);
    const saved_msgid = msgid_buf[0..msgid.len];

    var redact_line: [256]u8 = undefined;
    const real_redact = std.fmt.bufPrint(&redact_line, "REDACT #r {s} :gone\r\n", .{saved_msgid}) catch unreachable;
    a.reset();
    try writeAllFd(fd_a, real_redact);
    try recvUntil(&a, "REDACT #r ", 200);
    try recvUntil(&a, " :gone", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "proof=") != null);

    a.reset();
    try writeAllFd(fd_a, "AUDIT JSON A 5\r\n");
    try recvUntil(&a, "\"type\":\"audit-end\"", 300);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"action\":\"redact\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "\"proof_id\":") != null);

    a.reset();
    try writeAllFd(fd_a, "REDACT #r bogus-msgid :gone\r\n");
    try recvUntil(&a, "FAIL REDACT UNKNOWN_MSGID", 200);

    // KLINE/DLINE/XLINE are WARD aliases and emit oper-action Event Spine notices.
    a.reset();
    try writeAllFd(fd_a, "KLINE bad!*@* :spam\r\n");
    try recvUntil(&a, " EVENT ", 200);
    a.reset();
    try writeAllFd(fd_a, "DLINE 203.0.113.0/24 :blocked\r\n");
    try recvUntil(&a, " EVENT ", 200);
    a.reset();
    try writeAllFd(fd_a, "XLINE BadReal* :bad realname\r\n");
    try recvUntil(&a, " EVENT ", 200);
    // TRACE -> 205 user line + 262 end.
    a.reset();
    try writeAllFd(fd_a, "TRACE\r\n");
    try recvUntil(&a, " 205 ", 200);
    try recvUntil(&a, " 262 ", 200);
    // TESTLINE: a host matching the KLINE bad!*@* reports RPL_TESTLINE 725;
    // a non-matching host reports RPL_NOTESTLINE 726.
    a.reset();
    try writeAllFd(fd_a, "TESTLINE bad!user@host\r\n");
    try recvUntil(&a, " 725 ", 200);
    a.reset();
    try writeAllFd(fd_a, "TESTLINE 203.0.113.12\r\n");
    try recvUntil(&a, " 725 ", 200);
    a.reset();
    try writeAllFd(fd_a, "WARD TEST realname BadRealName\r\n");
    try recvUntil(&a, "WARD TEST: matched realname BadReal* (expel) :bad realname", 200);
    a.reset();
    try writeAllFd(fd_a, "TESTLINE good!user@host\r\n");
    try recvUntil(&a, " 726 ", 200);
    // TESTMASK counts connected clients matching the mask (A itself matches).
    a.reset();
    try writeAllFd(fd_a, "TESTMASK *!*@localhost\r\n");
    try recvUntil(&a, " 727 ", 200);
}

test "threaded server: EDIT updates own message history and rejects others" {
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

    try writeAllFd(fd_a, "CAP LS 302\r\n");
    try recvUntil(&a, "draft/message-editing", 200);
    a.reset();
    try writeAllFd(fd_a, "CAP REQ :message-tags echo-message draft/chathistory draft/message-editing\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "CAP REQ :draft/message-editing standard-replies\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_a, "JOIN #edit\r\n");
    try recvUntil(&a, " 366 A #edit ", 200);
    try writeAllFd(fd_b, "JOIN #edit\r\n");
    try recvUntil(&b, " 366 B #edit ", 200);

    a.reset();
    try writeAllFd(fd_a, "PRIVMSG #edit :before\r\n");
    try recvUntil(&a, "PRIVMSG #edit :before", 200);
    const msgid = extractMsgid(a.written()) orelse return error.TestUnexpectedResult;
    var msgid_buf: [msgid_mod.id_len]u8 = undefined;
    try std.testing.expect(msgid.len <= msgid_buf.len);
    @memcpy(msgid_buf[0..msgid.len], msgid);
    const saved_msgid = msgid_buf[0..msgid.len];

    var edit_line: [256]u8 = undefined;
    const own_edit = std.fmt.bufPrint(&edit_line, "EDIT #edit {s} :after\r\n", .{saved_msgid}) catch unreachable;
    a.reset();
    try writeAllFd(fd_a, own_edit);
    try recvUntil(&a, "+draft/edit=", 200);
    try recvUntil(&a, "PRIVMSG #edit :after", 200);

    b.reset();
    const bad_edit = std.fmt.bufPrint(&edit_line, "EDIT #edit {s} :hijack\r\n", .{saved_msgid}) catch unreachable;
    try writeAllFd(fd_b, bad_edit);
    try recvUntil(&b, "FAIL EDIT PERMISSION_DENIED", 200);

    a.reset();
    try writeAllFd(fd_a, "CHATHISTORY LATEST #edit * 10\r\n");
    try recvUntil(&a, "PRIVMSG #edit :after", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "PRIVMSG #edit :before") == null);
}

test "threaded server: REDACT allows channel self-redaction and DM self-redaction while blocking others" {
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
    try writeAllFd(fd_a, "CAP REQ :draft/message-redaction message-tags echo-message standard-replies\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "CAP REQ :draft/message-redaction message-tags echo-message standard-replies\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_a, "JOIN #selfr\r\n");
    try recvUntil(&a, " 366 A #selfr ", 200);
    try writeAllFd(fd_b, "JOIN #selfr\r\n");
    try recvUntil(&b, " 366 B #selfr ", 200);

    // Channel self-redaction by non-op B succeeds; non-op A cannot redact B's message.
    b.reset();
    try writeAllFd(fd_b, "PRIVMSG #selfr :b-own\r\n");
    try recvUntil(&b, "PRIVMSG #selfr :b-own", 200);
    const b_msgid = extractMsgid(b.written()) orelse return error.TestUnexpectedResult;
    var b_id_buf: [msgid_mod.id_len]u8 = undefined;
    @memcpy(b_id_buf[0..b_msgid.len], b_msgid);
    const saved_b_id = b_id_buf[0..b_msgid.len];

    try recvUntil(&a, "PRIVMSG #selfr :b-own", 200);
    a.reset();
    var line_buf: [256]u8 = undefined;
    try writeAllFd(fd_a, "PRIVMSG #selfr :a-own\r\n");
    try recvUntil(&a, "PRIVMSG #selfr :a-own", 200);
    const a_msgid = extractMsgid(a.written()) orelse return error.TestUnexpectedResult;
    var a_id_buf: [msgid_mod.id_len]u8 = undefined;
    @memcpy(a_id_buf[0..a_msgid.len], a_msgid);
    const saved_a_id = a_id_buf[0..a_msgid.len];

    // Non-op B cannot redact A's message.
    b.reset();
    try writeAllFd(fd_b, std.fmt.bufPrint(&line_buf, "REDACT #selfr {s} :nope\r\n", .{saved_a_id}) catch unreachable);
    try recvUntil(&b, " 482 B #selfr ", 200);

    // Non-op B CAN redact their own message.
    a.reset();
    b.reset();
    try writeAllFd(fd_b, std.fmt.bufPrint(&line_buf, "REDACT #selfr {s} :self\r\n", .{saved_b_id}) catch unreachable);
    try recvUntil(&b, "REDACT #selfr ", 200);
    try recvUntil(&a, "REDACT #selfr ", 200);

    // DM self-redaction: A sends DM to B; B cannot redact it, A can.
    a.reset();
    b.reset();
    try writeAllFd(fd_a, "PRIVMSG B :secret-dm\r\n");
    try recvUntil(&a, "PRIVMSG B :secret-dm", 200);
    try recvUntil(&b, "PRIVMSG B :secret-dm", 200);
    const dm_msgid = extractMsgid(a.written()) orelse return error.TestUnexpectedResult;
    var dm_id_buf: [msgid_mod.id_len]u8 = undefined;
    @memcpy(dm_id_buf[0..dm_msgid.len], dm_msgid);
    const saved_dm_id = dm_id_buf[0..dm_msgid.len];

    b.reset();
    try writeAllFd(fd_b, std.fmt.bufPrint(&line_buf, "REDACT A {s} :unauthorized\r\n", .{saved_dm_id}) catch unreachable);
    try recvUntil(&b, "FAIL REDACT PERMISSION_DENIED", 200);

    a.reset();
    b.reset();
    try writeAllFd(fd_a, std.fmt.bufPrint(&line_buf, "REDACT B {s} :oops\r\n", .{saved_dm_id}) catch unreachable);
    try recvUntil(&a, "REDACT B ", 200);
    try recvUntil(&b, "REDACT B ", 200);
}

test "threaded server: EDIT survives NICK change for authenticated account" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "edit-acct.wal");
    defer store.deinit();
    var svc = services_mod.Services.init(&store, null);
    svc.cfg.pbkdf2_rounds = 1;
    var scratch: [1024]u8 = undefined;
    _ = try svc.registerAccount("alice", "correct-horse-battery", &scratch);

    const server = createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &svc,
        .sasl_enabled = true,
        .allow_plaintext_password_sasl = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    const port = try server.boundPort();
    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wfd| closeFd(wfd) else |_| {}
        thr.join();
    }

    const fd_a = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_a);
    var a = LiveClient{ .fd = fd_a };
    try writeAllFd(fd_a, "CAP REQ :draft/message-editing message-tags echo-message standard-replies\r\nNICK A1\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A1 ", 200);
    try writeAllFd(fd_a, "IDENTIFY alice correct-horse-battery\r\n");
    try recvUntil(&a, "You are now identified as alice", 200);
    try writeAllFd(fd_a, "JOIN #editnick\r\n");
    try recvUntil(&a, " 366 A1 #editnick ", 200);

    a.reset();
    try writeAllFd(fd_a, "PRIVMSG #editnick :before-nick\r\n");
    try recvUntil(&a, "PRIVMSG #editnick :before-nick", 200);
    const msgid = extractMsgid(a.written()) orelse return error.TestUnexpectedResult;
    var id_buf: [msgid_mod.id_len]u8 = undefined;
    @memcpy(id_buf[0..msgid.len], msgid);
    const saved_msgid = id_buf[0..msgid.len];

    try writeAllFd(fd_a, "NICK A2\r\n");
    try recvUntil(&a, " NICK :A2\r\n", 200);
    a.reset();
    var line_buf: [256]u8 = undefined;
    try writeAllFd(fd_a, std.fmt.bufPrint(&line_buf, "EDIT #editnick {s} :after-nick\r\n", .{saved_msgid}) catch unreachable);
    try recvUntil(&a, "+draft/edit=", 200);
    try recvUntil(&a, "PRIVMSG #editnick :after-nick", 200);
}

test "threaded server: EDIT and REDACT notify only matching draft-cap recipients" {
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

    try writeAllFd(fd_a, "CAP REQ :message-tags echo-message draft/message-editing draft/message-redaction standard-replies\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_c, "CAP REQ :server-time draft/message-editing draft/message-redaction\r\nNICK C\r\nUSER carol 0 * :Carol\r\nCAP END\r\n");
    try recvUntil(&c, " 001 C ", 200);

    try writeAllFd(fd_a, "JOIN #draftcap\r\n");
    try recvUntil(&a, " 366 A #draftcap ", 200);
    try writeAllFd(fd_b, "JOIN #draftcap\r\n");
    try recvUntil(&b, " 366 B #draftcap ", 200);
    try writeAllFd(fd_c, "JOIN #draftcap\r\n");
    try recvUntil(&c, " 366 C #draftcap ", 200);

    a.reset();
    b.reset();
    c.reset();
    try writeAllFd(fd_a, "PRIVMSG #draftcap :before-edit\r\n");
    try recvUntil(&a, "PRIVMSG #draftcap :before-edit", 200);
    const edit_msgid = extractMsgid(a.written()) orelse return error.TestUnexpectedResult;
    var edit_msgid_buf: [msgid_mod.id_len]u8 = undefined;
    @memcpy(edit_msgid_buf[0..edit_msgid.len], edit_msgid);
    const saved_edit_msgid = edit_msgid_buf[0..edit_msgid.len];

    var edit_line: [256]u8 = undefined;
    const own_edit = std.fmt.bufPrint(&edit_line, "EDIT #draftcap {s} :after-edit\r\n", .{saved_edit_msgid}) catch unreachable;
    b.reset();
    c.reset();
    try writeAllFd(fd_a, own_edit);
    try recvUntil(&c, "PRIVMSG #draftcap :after-edit", 200);
    try std.testing.expect(std.mem.indexOf(u8, c.written(), " @msgid=") == null);
    try std.testing.expect(std.mem.indexOf(u8, c.written(), "+draft/edit=") != null);
    waitMillis(50);
    try b.readAvailable();
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "after-edit") == null);

    a.reset();
    b.reset();
    c.reset();
    try writeAllFd(fd_a, "PRIVMSG #draftcap :before-redact\r\n");
    try recvUntil(&a, "PRIVMSG #draftcap :before-redact", 200);
    const redact_msgid = extractMsgid(a.written()) orelse return error.TestUnexpectedResult;
    var redact_msgid_buf: [msgid_mod.id_len]u8 = undefined;
    @memcpy(redact_msgid_buf[0..redact_msgid.len], redact_msgid);
    const saved_redact_msgid = redact_msgid_buf[0..redact_msgid.len];

    var redact_line: [256]u8 = undefined;
    const redact = std.fmt.bufPrint(&redact_line, "REDACT #draftcap {s} :gone\r\n", .{saved_redact_msgid}) catch unreachable;
    b.reset();
    c.reset();
    try writeAllFd(fd_a, redact);
    try recvUntil(&c, "REDACT #draftcap ", 200);
    waitMillis(50);
    try b.readAvailable();
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "REDACT #draftcap") == null);
}

test "threaded server: ACCEPT add + list" {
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
    try writeAllFd(fd_a, "ACCEPT +bob\r\n");
    a.reset();
    try writeAllFd(fd_a, "ACCEPT\r\n");
    try recvUntil(&a, " 281 A bob", 200);
    try recvUntil(&a, " 282 A ", 200);
}

test "threaded server: +g callerid gates DM until sender is accepted" {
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

    // Two distinct clients: A (sender), B (recipient). Neither is an oper or
    // shares an account, so the +g gate is the only thing that can block A.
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

    // B enables caller-id (+g): only accepted senders may DM it.
    try writeAllFd(fd_b, "MODE B +g\r\n");
    try recvUntil(&b, "MODE B +g", 200);

    // A (not on B's accept list) DMs B → A gets 716, B gets 718, and the DM
    // body never reaches B.
    a.reset();
    b.reset();
    try writeAllFd(fd_a, "PRIVMSG B :blocked-by-callerid\r\n");
    try recvUntil(&a, " 716 A B :is in +g mode", 200);
    // 718 carries the sender's nick + user@host as distinct tokens (host
    // rendering of loopback varies, so assert the user@ prefix, not the host).
    try recvUntil(&b, " 718 B A alice@", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "blocked-by-callerid") == null);

    // B accepts A; confirm the add landed (ACCEPT list shows A) before resending
    // so the PRIVMSG cannot race ahead of the accept-list mutation.
    b.reset();
    try writeAllFd(fd_b, "ACCEPT +A\r\nACCEPT\r\n");
    try recvUntil(&b, " 281 B A", 200);
    try recvUntil(&b, " 282 B ", 200);

    b.reset();
    try writeAllFd(fd_a, "PRIVMSG B :now-delivered\r\n");
    try recvUntil(&b, "PRIVMSG B :now-delivered", 200);
}

test "threaded server: METADATA set then get" {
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
    try writeAllFd(fd_a, "CAP REQ :draft/metadata-2\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    a.reset();
    try writeAllFd(fd_a, "METADATA * SET url members :http://x\r\n");
    try recvUntil(&a, " 761 A * url members :http://x", 200);
    try recvUntil(&a, " 762 A ", 200);
    a.reset();
    try writeAllFd(fd_a, "METADATA * GET url\r\n");
    try recvUntil(&a, " 761 A * url members :http://x", 200);
    // Writing another user's metadata is denied (ERR_KEYNOPERMISSION 769).
    a.reset();
    try writeAllFd(fd_a, "METADATA Bob SET url :http://j\r\n");
    try recvUntil(&a, " 769 A Bob url ", 200);
    // A second client's `*` namespace is isolated from A's: B's GET misses (766),
    // proving `*` resolves per-client rather than into one shared bucket.
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var b = LiveClient{ .fd = fd_b };
    try writeAllFd(fd_b, "CAP REQ :draft/metadata-2\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&b, " 001 B ", 200);
    b.reset();
    try writeAllFd(fd_b, "METADATA * GET url\r\n");
    try recvUntil(&b, " 766 B * url ", 200);
}

test "threaded server: METADATA read visibility filters get and list" {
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

    try writeAllFd(fd_a, "CAP REQ :draft/metadata-2\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "CAP REQ :draft/metadata-2\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&b, " 001 B ", 200);

    try writeAllFd(fd_a, "METADATA * SET public * :hello\r\n");
    try recvUntil(&a, " 761 A * public * :hello", 200);
    try writeAllFd(fd_a, "METADATA * SET hidden secret :shh\r\n");
    try recvUntil(&a, " 761 A * hidden secret :shh", 200);

    b.reset();
    try writeAllFd(fd_b, "METADATA A GET hidden\r\n");
    try recvUntil(&b, " 769 B A hidden :permission denied", 200);

    b.reset();
    try writeAllFd(fd_b, "METADATA A LIST\r\n");
    try recvUntil(&b, " 761 B A public * :hello", 200);
    try recvUntil(&b, " 762 B ", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), " hidden secret :shh") == null);
}

test "threaded server: METADATA requires draft metadata cap" {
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
    try writeAllFd(fd_a, "METADATA * GET url\r\n");
    try recvUntil(&a, " 421 A METADATA :Unknown command", 200);
}

test "threaded server: METADATA clear removes writable keys" {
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
    try writeAllFd(fd_a, "CAP REQ :draft/metadata-2\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);

    a.reset();
    try writeAllFd(fd_a, "METADATA * SET url :http://x\r\n");
    try recvUntil(&a, " 762 A ", 200);
    a.reset();
    try writeAllFd(fd_a, "METADATA * CLEAR\r\n");
    try recvUntil(&a, " 761 A * url * :", 200);
    try recvUntil(&a, " 762 A ", 200);
    a.reset();
    try writeAllFd(fd_a, "METADATA * GET url\r\n");
    try recvUntil(&a, " 766 A * url ", 200);
}

test "threaded server: METADATA changes notify extended-monitor watchers" {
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

    try writeAllFd(fd_a, "CAP REQ :extended-monitor draft/metadata-2\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "CAP REQ :draft/metadata-2\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_c, "CAP REQ :extended-monitor\r\nNICK C\r\nUSER carol 0 * :Carol\r\nCAP END\r\n");
    try recvUntil(&c, " 001 C ", 200);

    try writeAllFd(fd_a, "MONITOR + B\r\n");
    try recvUntil(&a, " 730 A :B!bob@localhost", 200);
    try writeAllFd(fd_c, "MONITOR + B\r\n");
    try recvUntil(&c, " 730 C :B!bob@localhost", 200);

    a.reset();
    c.reset();
    try writeAllFd(fd_b, "METADATA * SET display-name * :Bee\r\n");
    try recvUntil(&a, ":B!bob@localhost METADATA B SET display-name * :Bee\r\n", 200);
    waitMillis(50);
    try c.readAvailable();
    try std.testing.expect(std.mem.indexOf(u8, c.written(), " METADATA ") == null);

    a.reset();
    try writeAllFd(fd_b, "METADATA * SET display-name\r\n");
    try recvUntil(&a, ":B!bob@localhost METADATA B CLEAR display-name\r\n", 200);
}

test "threaded server: WHOX field-selected reply" {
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
    try writeAllFd(fd_a, "JOIN #w\r\n");
    try recvUntil(&a, " 366 A #w ", 200);
    a.reset();
    try writeAllFd(fd_a, "WHO #w %cnuhs\r\n");
    try recvUntil(&a, " 354 A ", 200);
    try recvUntil(&a, " 315 A #w ", 200);

    a.reset();
    try writeAllFd(fd_a, "WHOX #w %cnuhs\r\n");
    try recvUntil(&a, " 354 A ", 200);
    try recvUntil(&a, " 315 A #w ", 200);
}

test "threaded server: WHO and WHOX emit no blank lines" {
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
    try writeAllFd(fd_a, "JOIN #who\r\n");
    try recvUntil(&a, " 366 A #who ", 200);

    a.reset();
    try writeAllFd(fd_a, "WHO #who\r\n");
    try recvUntil(&a, " 352 A #who ", 200);
    try recvUntil(&a, " 315 A #who ", 200);
    try expectNoEmptyIrcLine(a.written());

    a.reset();
    try writeAllFd(fd_a, "WHO #who %cn\r\n");
    try recvUntil(&a, " 354 A #who A", 200);
    try recvUntil(&a, " 315 A #who ", 200);
    try expectNoEmptyIrcLine(a.written());
}

test "threaded server: invisible users are hidden from WHO and ISON without common channel" {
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
    try writeAllFd(fd_a, "MODE A +i\r\n");
    try recvUntil(&a, "MODE A +i", 200);

    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var b = LiveClient{ .fd = fd_b };
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);

    b.reset();
    try writeAllFd(fd_b, "WHO A\r\n");
    try recvUntil(&b, " 315 B A ", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), " 352 B ") == null);

    b.reset();
    try writeAllFd(fd_b, "ISON A\r\n");
    try recvUntil(&b, " 303 B :", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), " 303 B :A") == null);
}

test "threaded server: WHOIS hides secret and private channels from non-members" {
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
    try writeAllFd(fd_a, "JOIN #secret\r\n");
    try recvUntil(&a, " 366 A #secret ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #secret +s\r\n");
    try recvUntil(&a, "MODE #secret +s", 200);
    try writeAllFd(fd_a, "JOIN #private\r\n");
    try recvUntil(&a, " 366 A #private ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #private +p\r\n");
    try recvUntil(&a, "MODE #private +p", 200);

    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var b = LiveClient{ .fd = fd_b };
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);

    b.reset();
    try writeAllFd(fd_b, "WHOIS A\r\n");
    try recvUntil(&b, " 318 B A ", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "#secret") == null);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "#private") == null);
}

test "threaded server: WHOWAS count parameter bounds returned history" {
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

    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var b = LiveClient{ .fd = fd_b };
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    b.reset();
    try writeAllFd(fd_b, "NICK C\r\n");
    try recvUntil(&b, "NICK :C", 200);
    b.reset();
    try writeAllFd(fd_b, "NICK B\r\n");
    try recvUntil(&b, "NICK :B", 200);
    b.reset();
    try writeAllFd(fd_b, "NICK D\r\n");
    try recvUntil(&b, "NICK :D", 200);
    b.reset();
    try writeAllFd(fd_b, "NICK B\r\n");
    try recvUntil(&b, "NICK :B", 200);

    a.reset();
    try writeAllFd(fd_a, "WHOWAS B 1\r\n");
    try recvUntil(&a, " 369 A B ", 200);
    try std.testing.expectEqual(@as(usize, 1), countOccurrences(a.written(), " 314 A B "));
}

test "threaded server: MODE multi-flag batching in one command" {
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
    try writeAllFd(fd_a, "JOIN #m\r\n");
    try recvUntil(&a, " 366 A #m ", 200);
    // Several non-default flag modes set in one MODE command echo together.
    a.reset();
    try writeAllFd(fd_a, "MODE #m +ims\r\n");
    try recvUntil(&a, "MODE #m +ims", 200);

    // An unsupported mode letter yields 472 ERR_UNKNOWNMODE.
    a.reset();
    try writeAllFd(fd_a, "MODE #m +G\r\n");
    try recvUntil(&a, " 472 A G :is unknown mode char to me", 200);
}

test "threaded server: +p private + +h hidden channel flags" {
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
    try writeAllFd(fd_a, "JOIN #ph\r\n");
    try recvUntil(&a, " 366 A #ph ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #ph +ph\r\n");
    try recvUntil(&a, "MODE #ph +ph", 200);
    // query reflects defaults plus both flags.
    a.reset();
    try writeAllFd(fd_a, "MODE #ph\r\n");
    try recvUntil(&a, " 324 A #ph +ntph", 200);
    // hidden channel is omitted from LIST.
    a.reset();
    try writeAllFd(fd_a, "LIST\r\n");
    try recvUntil(&a, " 323 ", 200); // RPL_LISTEND arrives; #ph hidden
}

test "LIST C and T filters use channel creation and topic ages" {
    if (comptime builtin.os.tag == .linux or builtin.os.tag == .openbsd) {
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        const id = try addTestLocalClient(&server, "Lister", null);
        const conn = server.connFor(id).?;
        const now_seconds = @divFloor(platform.realtimeMillis(), 1000);

        server.world.clock_unix = now_seconds - 7200;
        _ = try server.world.join("#old", worldIdFromClient(id));
        try server.world.setTopic("#old", "old topic", "setter", now_seconds - 5400);

        server.world.clock_unix = now_seconds - 60;
        _ = try server.world.join("#new", worldIdFromClient(id));
        try server.world.setTopic("#new", "new topic", "setter", now_seconds - 30);

        var parsed = try irc_line.parseLine("LIST C>3600");
        try server.handleList(conn, &parsed);
        try expectContains(conn.send_buf[0..conn.send_len], " 322 Lister #old ");
        try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], " 322 Lister #new ") == null);

        conn.send_len = 0;
        conn.send_offset = 0;
        parsed = try irc_line.parseLine("LIST C<120");
        try server.handleList(conn, &parsed);
        try expectContains(conn.send_buf[0..conn.send_len], " 322 Lister #new ");
        try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], " 322 Lister #old ") == null);

        conn.send_len = 0;
        conn.send_offset = 0;
        parsed = try irc_line.parseLine("LIST T>3600");
        try server.handleList(conn, &parsed);
        try expectContains(conn.send_buf[0..conn.send_len], " 322 Lister #old ");
        try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], " 322 Lister #new ") == null);

        conn.send_len = 0;
        conn.send_offset = 0;
        parsed = try irc_line.parseLine("LIST T<120");
        try server.handleList(conn, &parsed);
        try expectContains(conn.send_buf[0..conn.send_len], " 322 Lister #new ");
        try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], " 322 Lister #old ") == null);
    } else return error.SkipZigTest;
}

test "threaded server: CREATE makes founder channel" {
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
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);
    a.reset();
    try writeAllFd(fd_a, "CREATE #cr\r\n");
    try recvUntil(&a, " 366 A #cr ", 200);
    try recvUntil(&a, "!A", 200);
}

test "threaded server: CREATE clones template modes and rejects bad sources" {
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
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);

    // Build a template channel carrying +nt (no_external + topic_ops).
    a.reset();
    try writeAllFd(fd_a, "CREATE #tmpl +nt\r\n");
    try recvUntil(&a, " 366 A #tmpl ", 200);
    a.reset();
    try writeAllFd(fd_a, "TOPIC #tmpl :portable topic\r\n");
    try recvUntil(&a, "TOPIC #tmpl :portable topic", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #tmpl +b Bad!*@*\r\n");
    try recvUntil(&a, "MODE #tmpl +b Bad!*@*", 200);
    a.reset();
    try writeAllFd(fd_a, "PROP #tmpl SUBJECT :zig room\r\n");
    try recvUntil(&a, " 818 A #tmpl SUBJECT :zig room", 200);
    a.reset();
    try writeAllFd(fd_a, "PROP #tmpl OWNERKEY :do-not-clone\r\n");
    try recvUntil(&a, " 818 A #tmpl OWNERKEY :do-not-clone", 200);

    // Clone the template into #cl, overriding with +s on top of the inherited
    // modes. The new channel must carry the template's +nt, portable public
    // channel metadata, plus the +s override.
    a.reset();
    try writeAllFd(fd_a, "CREATE #cl +s #tmpl\r\n");
    try recvUntil(&a, " 366 A #cl ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #cl\r\n");
    // Inherited +nt from the template, +s override on top, and +E (the IRCX
    // clone marker cloneChannel stamps on every clone target).
    try recvUntil(&a, " 324 A #cl +ntsE ", 200);
    a.reset();
    try writeAllFd(fd_a, "TOPIC #cl\r\n");
    try recvUntil(&a, " 332 A #cl :portable topic", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #cl +b\r\n");
    try recvUntil(&a, " 367 A #cl Bad!*@*", 200);
    a.reset();
    try writeAllFd(fd_a, "PROP #cl SUBJECT\r\n");
    try recvUntil(&a, " 818 A #cl SUBJECT :zig room", 200);
    a.reset();
    try writeAllFd(fd_a, "PROP #cl OWNERKEY\r\n");
    try recvUntil(&a, " 819 A #cl ", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "do-not-clone") == null);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " 818 ") == null);

    // Cloning into an existing target is rejected with ERR_CHANNELEXIST (926).
    a.reset();
    try writeAllFd(fd_a, "CREATE #cl +s #tmpl\r\n");
    try recvUntil(&a, " 926 A #cl ", 200);

    // Cloning from a nonexistent source is ERR_NOSUCHCHANNEL (403) naming the
    // source, and the target must NOT be created.
    a.reset();
    try writeAllFd(fd_a, "CREATE #nope +nt #ghost\r\n");
    try recvUntil(&a, " 403 A #ghost ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #nope\r\n");
    try recvUntil(&a, " 403 A #nope ", 200);
}

test "threaded server: cloneable full channel auto-clones portable public room state" {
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
    try writeAllFd(fd_a, "IRCX\r\n");
    try writeAllFd(fd_b, "IRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);
    try recvUntil(&b, " 800 B 1 0 ", 200);

    try writeAllFd(fd_a, "JOIN #pool\r\n");
    try recvUntil(&a, " 366 A #pool ", 200);
    a.reset();
    try writeAllFd(fd_a, "TOPIC #pool :portable pool\r\n");
    try recvUntil(&a, "TOPIC #pool :portable pool", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #pool +b Bad!*@*\r\n");
    try recvUntil(&a, "MODE #pool +b Bad!*@*", 200);
    a.reset();
    try writeAllFd(fd_a, "PROP #pool SUBJECT :overflow room\r\n");
    try recvUntil(&a, " 818 A #pool SUBJECT :overflow room", 200);
    a.reset();
    try writeAllFd(fd_a, "PROP #pool OWNERKEY :template-secret\r\n");
    try recvUntil(&a, " 818 A #pool OWNERKEY :template-secret", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #pool +d\r\n");
    try recvUntil(&a, "MODE #pool +d", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #pool +l 1\r\n");
    try recvUntil(&a, "MODE #pool +l 1", 200);

    b.reset();
    try writeAllFd(fd_b, "JOIN #pool\r\n");
    try recvUntil(&b, " 366 B #pool1 ", 200);
    b.reset();
    try writeAllFd(fd_b, "TOPIC #pool1\r\n");
    try recvUntil(&b, " 332 B #pool1 :portable pool", 200);
    b.reset();
    try writeAllFd(fd_b, "MODE #pool1 +b\r\n");
    try recvUntil(&b, " 367 B #pool1 Bad!*@*", 200);
    b.reset();
    try writeAllFd(fd_b, "PROP #pool1 SUBJECT\r\n");
    try recvUntil(&b, " 818 B #pool1 SUBJECT :overflow room", 200);
    b.reset();
    try writeAllFd(fd_b, "PROP #pool1 OWNERKEY\r\n");
    try recvUntil(&b, " 819 B #pool1 ", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "template-secret") == null);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), " 818 ") == null);
}

test "threaded server: HELP topic + unknown" {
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
    try writeAllFd(fd_a, "HELP JOIN\r\n");
    try recvUntil(&a, " 704 A JOIN ", 200);
    try recvUntil(&a, " 706 A JOIN ", 200);
    a.reset();
    try writeAllFd(fd_a, "HELP NOPE\r\n");
    try recvUntil(&a, " 524 A NOPE ", 200);
}

test "threaded server: SILENCE add/list/remove" {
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
    try writeAllFd(fd_a, "SILENCE +B!*@*\r\n");
    try recvUntil(&a, "SILENCE +B!*@*\r\n", 200);
    a.reset();
    try writeAllFd(fd_a, "SILENCE\r\n");
    try recvUntil(&a, " 271 A B!*@*", 200);
    try recvUntil(&a, " 272 A ", 200);
    a.reset();
    try writeAllFd(fd_a, "SILENCE -B!*@*\r\n");
    try recvUntil(&a, "SILENCE -B!*@*\r\n", 200);
}

test "threaded server: CHATHISTORY records + replays channel messages" {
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
    try writeAllFd(fd_a, "CAP REQ :draft/chathistory batch\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_a, "JOIN #h\r\n");
    try recvUntil(&a, " 366 A #h ", 200);
    try writeAllFd(fd_b, "JOIN #h\r\n");
    try recvUntil(&b, " 366 B #h ", 200);

    // B sends two channel messages (recorded into the CHATHISTORY ring).
    a.reset();
    try writeAllFd(fd_b, "PRIVMSG #h :msg-one\r\n");
    try recvUntil(&a, "PRIVMSG #h :msg-one", 200);
    try writeAllFd(fd_b, "PRIVMSG #h :msg-two\r\n");
    try recvUntil(&a, "PRIVMSG #h :msg-two", 200);

    // A replays: BATCH-wrapped history with both messages.
    a.reset();
    try writeAllFd(fd_a, "CHATHISTORY LATEST #h * 10\r\n");
    try recvUntil(&a, "BATCH +1 chathistory #h", 200);
    try recvUntil(&a, ":B!bob@localhost PRIVMSG #h :msg-one", 200);
    try recvUntil(&a, ":B!bob@localhost PRIVMSG #h :msg-two", 200);
    try recvUntil(&a, "BATCH -1", 200);
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, a.written(), "@batch=1;time="));
}

test "threaded server: CHATHISTORY message ID cursors preserve equal-time rows" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const timestamp = 1700000000000;
    _ = try server.history.append("#ties", .{ .msgid = "first", .sender = "peer!u@h", .text = "first row", .timestamp = timestamp });
    _ = try server.history.append("#ties", .{ .msgid = "middle", .sender = "peer!u@h", .text = "middle row", .timestamp = timestamp });
    _ = try server.history.append("#ties", .{ .msgid = "last", .sender = "peer!u@h", .text = "last row", .timestamp = timestamp });

    const port = try server.boundPort();
    var run = std.atomic.Value(bool).init(true);
    var thread = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wake| closeFd(wake) else |_| {}
        thread.join();
    }
    const fd = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd);
    var client = LiveClient{ .fd = fd };
    try writeAllFd(fd, "CAP REQ :draft/chathistory batch\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\nJOIN #ties\r\n");
    try recvUntil(&client, " 366 A #ties ", 200);

    const queries = [_]struct { command: []const u8, body: []const u8 }{
        .{ .command = "CHATHISTORY BEFORE #ties msgid=middle 1\r\n", .body = "first row" },
        .{ .command = "CHATHISTORY LATEST #ties msgid=middle 1\r\n", .body = "last row" },
        .{ .command = "CHATHISTORY AFTER #ties msgid=middle 1\r\n", .body = "last row" },
        .{ .command = "CHATHISTORY BETWEEN #ties msgid=last msgid=first 4\r\n", .body = "middle row" },
        .{ .command = "CHATHISTORY AROUND #ties msgid=middle 1\r\n", .body = "middle row" },
    };
    for (queries) |query| {
        client.reset();
        try writeAllFd(fd, query.command);
        try recvUntil(&client, "BATCH -1", 200);
        try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, client.written(), "PRIVMSG #ties :"));
        try std.testing.expect(std.mem.indexOf(u8, client.written(), query.body) != null);
    }
}

test "threaded server: SEARCH returns matching channel messages in a chathistory BATCH" {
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
    try writeAllFd(fd_a, "CAP REQ :draft/search batch\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_a, "JOIN #s\r\n");
    try recvUntil(&a, " 366 A #s ", 200);
    try writeAllFd(fd_b, "JOIN #s\r\n");
    try recvUntil(&b, " 366 B #s ", 200);

    // Three messages; only two contain the word "apple".
    a.reset();
    try writeAllFd(fd_b, "PRIVMSG #s :apple pie\r\n");
    try recvUntil(&a, "PRIVMSG #s :apple pie", 200);
    try writeAllFd(fd_b, "PRIVMSG #s :banana split\r\n");
    try recvUntil(&a, "PRIVMSG #s :banana split", 200);
    try writeAllFd(fd_b, "PRIVMSG #s :green apple\r\n");
    try recvUntil(&a, "PRIVMSG #s :green apple", 200);

    // SEARCH (with batch cap): a chathistory BATCH containing only the matches,
    // oldest-first, excluding the non-matching "banana split".
    a.reset();
    try writeAllFd(fd_a, "SEARCH #s :apple\r\n");
    try recvUntil(&a, "BATCH +search chathistory #s", 200);
    try recvUntil(&a, ":B!bob@localhost PRIVMSG #s :apple pie", 200);
    try recvUntil(&a, ":B!bob@localhost PRIVMSG #s :green apple", 200);
    try recvUntil(&a, "BATCH -search", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "banana split") == null);
}

test "threaded server: SEARCH delivers plain lines without the batch cap" {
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
    // A negotiates draft/search but NOT batch -> results come as plain lines.
    try writeAllFd(fd_a, "CAP REQ :draft/search\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_a, "JOIN #p\r\n");
    try recvUntil(&a, " 366 A #p ", 200);
    try writeAllFd(fd_b, "JOIN #p\r\n");
    try recvUntil(&b, " 366 B #p ", 200);

    a.reset();
    try writeAllFd(fd_b, "PRIVMSG #p :findme now\r\n");
    try recvUntil(&a, "PRIVMSG #p :findme now", 200);

    a.reset();
    try writeAllFd(fd_a, "SEARCH #p :findme\r\n");
    try recvUntil(&a, ":B!bob@localhost PRIVMSG #p :findme now", 200);
    // No BATCH framing when the client lacks the batch cap.
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "BATCH") == null);
}

test "threaded server: SEARCH multi-word AND narrows results" {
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
    try writeAllFd(fd_a, "CAP REQ :draft/search batch\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_a, "JOIN #m\r\n");
    try recvUntil(&a, " 366 A #m ", 200);
    try writeAllFd(fd_b, "JOIN #m\r\n");
    try recvUntil(&b, " 366 B #m ", 200);

    // "quick" matches two; "quick brown" matches only the one with both words.
    a.reset();
    try writeAllFd(fd_b, "PRIVMSG #m :quick brown fox\r\n");
    try recvUntil(&a, "PRIVMSG #m :quick brown fox", 200);
    try writeAllFd(fd_b, "PRIVMSG #m :quick red hen\r\n");
    try recvUntil(&a, "PRIVMSG #m :quick red hen", 200);

    a.reset();
    try writeAllFd(fd_a, "SEARCH #m :quick brown\r\n");
    try recvUntil(&a, "BATCH +search chathistory #m", 200);
    try recvUntil(&a, ":B!bob@localhost PRIVMSG #m :quick brown fox", 200);
    try recvUntil(&a, "BATCH -search", 200);
    // The AND of "quick" and "brown" excludes the "quick red hen" message.
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "quick red hen") == null);
}

test "GAP-X2 threaded server: SEARCH rejects a non-member channel search" {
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
    // A negotiates standard-replies so the rejection is a typed FAIL.
    try writeAllFd(fd_a, "CAP REQ :draft/search standard-replies\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    // B founds #secret and posts; A is NOT a member.
    try writeAllFd(fd_b, "JOIN #secret\r\n");
    try recvUntil(&b, " 366 B #secret ", 200);
    try writeAllFd(fd_b, "PRIVMSG #secret :hidden token\r\n");
    waitMillis(50);

    a.reset();
    try writeAllFd(fd_a, "SEARCH #secret :hidden\r\n");
    try recvUntil(&a, "FAIL SEARCH INVALID_TARGET", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "hidden token") == null);
}

test "threaded server: SEARCH returns the requester's own DM history" {
    var server = Server.init(std.testing.allocator, multiOperTestConfig(0)) catch |err| switch (err) {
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
    try saslPlainPreludeWithCaps(fd_a, "admin", "onyx", "draft/search batch");
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 381 A ", 200);
    try saslPlainPreludeWithCaps(fd_b, "oper", "onyx", "draft/search batch");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 381 B ", 200);

    // A DMs B; the message is recorded into A<->B DM history.
    b.reset();
    try writeAllFd(fd_a, "PRIVMSG B :secret rendezvous\r\n");
    try recvUntil(&b, "PRIVMSG B :secret rendezvous", 200);

    // B searches its DM history with A and finds the message.
    b.reset();
    try writeAllFd(fd_b, "SEARCH A :rendezvous\r\n");
    try recvUntil(&b, "BATCH +search chathistory A", 200);
    try recvUntil(&b, ":A!alice@localhost PRIVMSG A :secret rendezvous", 200);
    try recvUntil(&b, "BATCH -search", 200);
}

test "GAP-X2 threaded server: SEARCH rate limit blocks a too-fast second search" {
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
    try writeAllFd(fd_a, "CAP REQ :draft/search batch standard-replies\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_a, "JOIN #r\r\n");
    try recvUntil(&a, " 366 A #r ", 200);
    try writeAllFd(fd_b, "JOIN #r\r\n");
    try recvUntil(&b, " 366 B #r ", 200);

    a.reset();
    try writeAllFd(fd_b, "PRIVMSG #r :limit word\r\n");
    try recvUntil(&a, "PRIVMSG #r :limit word", 200);

    // First SEARCH succeeds; the immediate second is rejected (5s/client floor).
    a.reset();
    try writeAllFd(fd_a, "SEARCH #r :limit\r\n");
    try recvUntil(&a, "BATCH -search", 200);
    a.reset();
    try writeAllFd(fd_a, "SEARCH #r :limit\r\n");
    try recvUntil(&a, "FAIL SEARCH RATE_LIMITED", 200);
}

test "threaded server: SEARCH omits a redacted message from results" {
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
    // A founds #x (channel operator), so it can REDACT its own message.
    try writeAllFd(fd_a, "CAP REQ :draft/search batch draft/message-redaction echo-message message-tags\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_a, "JOIN #x\r\n");
    try recvUntil(&a, " 366 A #x ", 200);

    a.reset();
    try writeAllFd(fd_a, "PRIVMSG #x :erase target\r\n");
    try recvUntil(&a, "PRIVMSG #x :erase target", 200);
    const msgid = extractMsgid(a.written()) orelse return error.TestUnexpectedResult;
    var redact_buf: [128]u8 = undefined;
    const redact_line = try std.fmt.bufPrint(&redact_buf, "REDACT #x {s} :cleanup\r\n", .{msgid});
    try writeAllFd(fd_a, redact_line);
    try recvUntil(&a, "REDACT #x ", 200);

    // The redacted message is gone from the search index.
    a.reset();
    try writeAllFd(fd_a, "SEARCH #x :erase\r\n");
    try recvUntil(&a, "BATCH -search", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), "erase target") == null);
}

test "GAP-X2 threaded server: SEARCH caps results at the maximum" {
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
    try writeAllFd(fd_a, "CAP REQ :draft/search batch\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_a, "JOIN #cap\r\n");
    try recvUntil(&a, " 366 A #cap ", 200);
    try writeAllFd(fd_b, "JOIN #cap\r\n");
    try recvUntil(&b, " 366 B #cap ", 200);

    // Post more matching messages than the result cap (search_max_results = 50).
    const total: usize = LinuxServer.search_max_results + 5;
    a.reset();
    var i: usize = 0;
    while (i < total) : (i += 1) {
        var msg_buf: [64]u8 = undefined;
        const msg = try std.fmt.bufPrint(&msg_buf, "PRIVMSG #cap :widget number {d}\r\n", .{i});
        try writeAllFd(fd_b, msg);
    }
    // Wait for the last one to round-trip so all are indexed.
    try recvUntil(&a, "widget number 54", 400);

    a.reset();
    try writeAllFd(fd_a, "SEARCH #cap :widget\r\n");
    try recvUntil(&a, "BATCH -search", 400);
    // Count the delivered PRIVMSG result lines: exactly the cap, no more.
    var count: usize = 0;
    var cursor: usize = 0;
    const out = a.written();
    while (std.mem.indexOfPos(u8, out, cursor, "PRIVMSG #cap :widget")) |pos| {
        count += 1;
        cursor = pos + 1;
    }
    try std.testing.expectEqual(LinuxServer.search_max_results, count);
    std.debug.print("GAP-X2 step3 branch=SEARCH command family moved behind the messaging thunk and the membership rate-limit and result cap still hold\n", .{});
}

test "threaded server: CAP LS advertises draft/search" {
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
    try writeAllFd(fd_a, "CAP LS 302\r\n");
    try recvUntil(&a, "draft/search", 200);
}

test "threaded server: history-policy prop gates CHATHISTORY for non-members" {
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

    try writeAllFd(fd_a, "CAP REQ :draft/chathistory batch\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "CAP REQ :draft/chathistory batch\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&b, " 001 B ", 200);

    try writeAllFd(fd_a, "JOIN #histpolicy\r\n");
    try recvUntil(&a, " 366 A #histpolicy ", 200);
    a.reset();
    try writeAllFd(fd_a, "PRIVMSG #histpolicy :visible-before-policy\r\nCHATHISTORY LATEST #histpolicy * 10\r\n");
    try recvUntil(&a, "BATCH +1 chathistory #histpolicy", 200);
    try recvUntil(&a, "PRIVMSG #histpolicy :visible-before-policy", 200);
    try recvUntil(&a, "BATCH -1", 200);

    b.reset();
    try writeAllFd(fd_b, "CHATHISTORY LATEST #histpolicy * 10\r\n");
    try recvUntil(&b, "BATCH +1 chathistory #histpolicy", 200);
    try recvUntil(&b, "PRIVMSG #histpolicy :visible-before-policy", 200);
    try recvUntil(&b, "BATCH -1", 200);

    a.reset();
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);
    a.reset();
    try writeAllFd(fd_a, "PROP #histpolicy history-policy :members\r\n");
    try recvUntil(&a, " 819 A #histpolicy ", 200);

    b.reset();
    try writeAllFd(fd_b, "CHATHISTORY LATEST #histpolicy * 10\r\n");
    try recvUntil(&b, "FAIL CHATHISTORY ACCESS_DENIED", 200);

    b.reset();
    try writeAllFd(fd_b, "JOIN #histpolicy\r\n");
    try recvUntil(&b, " 366 B #histpolicy ", 200);
    b.reset();
    try writeAllFd(fd_b, "CHATHISTORY LATEST #histpolicy * 10\r\n");
    try recvUntil(&b, "BATCH +1 chathistory #histpolicy", 200);
    try recvUntil(&b, "PRIVMSG #histpolicy :visible-before-policy", 200);
    try recvUntil(&b, "BATCH -1", 200);
}

test "threaded server: history-policy denial emits POLICY event" {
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

    try saslAdminPrelude(fd_a);
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try recvUntil(&a, " 381 A ", 200);
    try writeAllFd(fd_a, "JOIN #histpolicy-event\r\n");
    try recvUntil(&a, " 366 A #histpolicy-event ", 200);
    try writeAllFd(fd_a, "IRCX\r\n");
    try recvUntil(&a, " 800 A 1 0 ", 200);
    a.reset();
    try writeAllFd(fd_a, "PROP #histpolicy-event history-policy :members\r\n");
    try recvUntil(&a, " 819 A #histpolicy-event ", 200);

    try writeAllFd(fd_b, "CAP REQ :draft/chathistory batch\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&b, " 001 B ", 200);

    a.reset();
    b.reset();
    try writeAllFd(fd_b, "CHATHISTORY LATEST #histpolicy-event * 10\r\n");
    try recvUntil(&b, "FAIL CHATHISTORY ACCESS_DENIED", 200);
    try recvUntil(&a, "#histpolicy-event CHATHISTORY denied by history-policy=members for B", 200);
}

test "threaded server: draft/event-playback replays TOPIC events only to capable clients" {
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

    // A negotiates chathistory + event-playback; B only chathistory.
    try writeAllFd(fd_a, "CAP REQ :draft/chathistory draft/event-playback batch\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "CAP REQ :draft/chathistory batch\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&b, " 001 B ", 200);
    // A founds #ep (so it may set the topic); B joins.
    try writeAllFd(fd_a, "JOIN #ep\r\n");
    try recvUntil(&a, " 366 A #ep ", 200);
    try writeAllFd(fd_b, "JOIN #ep\r\n");
    try recvUntil(&b, " 366 B #ep ", 200);

    // A message (recorded as PRIVMSG) and a topic change (recorded as a TOPIC event).
    a.reset();
    try writeAllFd(fd_b, "PRIVMSG #ep :hello-there\r\n");
    try recvUntil(&a, "PRIVMSG #ep :hello-there", 200);
    try writeAllFd(fd_a, "TOPIC #ep :the-topic\r\n");
    try recvUntil(&a, "TOPIC #ep :the-topic", 200);

    // A (event-playback) replays BOTH the message and the TOPIC event.
    a.reset();
    try writeAllFd(fd_a, "CHATHISTORY LATEST #ep * 10\r\n");
    try recvUntil(&a, "BATCH +1 chathistory #ep", 200);
    try recvUntil(&a, "PRIVMSG #ep :hello-there", 200);
    try recvUntil(&a, "TOPIC #ep :the-topic", 200);
    try recvUntil(&a, "BATCH -1", 200);

    // Drain B's LIVE copy of the topic (B is a member; it has no echo-message so
    // it never saw its own PRIVMSG) before the negative assertion, so it inspects
    // only the replayed batch and not the pending live broadcast in B's socket.
    try recvUntil(&b, "TOPIC #ep :the-topic", 200);

    // B (no event-playback) replays the message only — the TOPIC event is filtered.
    b.reset();
    try writeAllFd(fd_b, "CHATHISTORY LATEST #ep * 10\r\n");
    try recvUntil(&b, "BATCH +1 chathistory #ep", 200);
    try recvUntil(&b, "PRIVMSG #ep :hello-there", 200);
    try recvUntil(&b, "BATCH -1", 200);
    try std.testing.expect(std.mem.indexOf(u8, b.written(), "TOPIC #ep :the-topic") == null);

    // A second event type: B parts with a reason (a PART event). A (event-playback)
    // replays it verbatim via the generalized event renderer (`:sender CMD body`).
    a.reset();
    try writeAllFd(fd_b, "PART #ep :goodbye-all\r\n");
    try recvUntil(&a, "PART #ep :goodbye-all", 200);
    a.reset();
    try writeAllFd(fd_a, "CHATHISTORY LATEST #ep * 10\r\n");
    try recvUntil(&a, ":B!bob@localhost PART #ep :goodbye-all", 200);
    try recvUntil(&a, "BATCH -1", 200);
}

test "threaded server: event-playback replays JOIN, MODE, and KICK events" {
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

    // A (event-playback) founds #jk; B joins (a JOIN event); A kicks B (a KICK event).
    try writeAllFd(fd_a, "CAP REQ :draft/chathistory draft/event-playback batch\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_a, "JOIN #jk\r\n");
    try recvUntil(&a, " 366 A #jk ", 200);
    try writeAllFd(fd_b, "JOIN #jk\r\n");
    try recvUntil(&b, " 366 B #jk ", 200);
    a.reset();
    try writeAllFd(fd_a, "MODE #jk +m\r\n");
    try recvUntil(&a, "MODE #jk +m", 200);
    try writeAllFd(fd_a, "KICK #jk B :rude\r\n");
    try recvUntil(&a, "KICK #jk B :rude", 200);

    // A replays: JOIN (no-trailing body), MODE (modestring body), and KICK
    // (multi-param body) events all render verbatim through the generalized
    // event renderer, oldest-first.
    a.reset();
    try writeAllFd(fd_a, "CHATHISTORY LATEST #jk * 10\r\n");
    try recvUntil(&a, "BATCH +1 chathistory #jk", 200);
    try recvUntil(&a, ":B!bob@localhost JOIN #jk", 200);
    try recvUntil(&a, ":A!alice@localhost MODE #jk +m", 200);
    try recvUntil(&a, ":A!alice@localhost KICK #jk B :rude", 200);
    try recvUntil(&a, "BATCH -1", 200);
}

test "threaded server: event-playback replays NICK and QUIT events" {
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

    // A (event-playback) founds #nq; B joins, renames, then quits — both are
    // cross-channel events recorded into #nq's history.
    try writeAllFd(fd_a, "CAP REQ :draft/chathistory draft/event-playback batch\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 001 B ", 200);
    try writeAllFd(fd_a, "JOIN #nq\r\n");
    try recvUntil(&a, " 366 A #nq ", 200);
    try writeAllFd(fd_b, "JOIN #nq\r\n");
    try recvUntil(&b, " 366 B #nq ", 200);

    a.reset();
    try writeAllFd(fd_b, "NICK Bob2\r\n");
    try recvUntil(&a, ":B!bob@localhost NICK :Bob2", 200);
    try writeAllFd(fd_b, "QUIT :bye-now\r\n");
    try recvUntil(&a, ":Bob2!bob@localhost QUIT :bye-now", 200);

    // A replays both the NICK (old prefix) and QUIT (renamed prefix) events,
    // matching the live broadcast format.
    a.reset();
    try writeAllFd(fd_a, "CHATHISTORY LATEST #nq * 10\r\n");
    try recvUntil(&a, "BATCH +1 chathistory #nq", 200);
    try recvUntil(&a, ":B!bob@localhost NICK :Bob2", 200);
    try recvUntil(&a, ":Bob2!bob@localhost QUIT :bye-now", 200);
    try recvUntil(&a, "BATCH -1", 200);
}

test "threaded server: CHATHISTORY DM history follows accounts over reused nicks" {
    var server = Server.init(std.testing.allocator, multiOperTestConfig(0)) catch |err| switch (err) {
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
    var close_a = true;
    defer if (close_a) closeFd(fd_a);
    const fd_b = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_b);
    var a = LiveClient{ .fd = fd_a };
    var b = LiveClient{ .fd = fd_b };

    try saslPlainPreludeWithCaps(fd_a, "admin", "onyx", "draft/chathistory batch");
    try writeAllFd(fd_a, "NICK A\r\nUSER alice 0 * :Alice\r\n");
    try recvUntil(&a, " 381 A ", 200);
    try saslPlainPreludeWithCaps(fd_b, "oper", "onyx", "draft/chathistory batch");
    try writeAllFd(fd_b, "NICK B\r\nUSER bob 0 * :Bob\r\n");
    try recvUntil(&b, " 381 B ", 200);

    b.reset();
    try writeAllFd(fd_a, "PRIVMSG B :admin-oper-secret\r\n");
    try recvUntil(&b, "PRIVMSG B :admin-oper-secret", 200);

    b.reset();
    try writeAllFd(fd_b, "CHATHISTORY LATEST A * 10\r\n");
    try recvUntil(&b, "BATCH +1 chathistory A", 200);
    try recvUntil(&b, ":A!alice@localhost PRIVMSG A :admin-oper-secret", 200);
    try recvUntil(&b, "BATCH -1", 200);

    try writeAllFd(fd_a, "QUIT :gone\r\n");
    waitMillis(100);
    closeFd(fd_a);
    close_a = false;

    const fd_c = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd_c);
    var c = LiveClient{ .fd = fd_c };
    try saslPlainPreludeWithCaps(fd_c, "oper", "onyx", "draft/chathistory batch");
    try writeAllFd(fd_c, "NICK A\r\nUSER carol 0 * :Carol\r\n");
    try recvUntil(&c, " 381 A ", 200);

    c.reset();
    try writeAllFd(fd_c, "CHATHISTORY LATEST B * 10\r\n");
    try recvUntil(&c, "BATCH +1 chathistory B", 200);
    try recvUntil(&c, "BATCH -1", 200);
    try std.testing.expect(std.mem.indexOf(u8, c.written(), "admin-oper-secret") == null);
}

test "community reporting command accepts TLS-only private reports and separates reviewer authority" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const testing = std.testing;
    const io = testing.io;
    defer server_mod.current_reactor = null;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "reports", .fromMode(0o700));
    const path = try tmp.dir.realPathFileAlloc(io, "reports", testing.allocator);
    defer testing.allocator.free(path);
    var store = try services_mod.OroStore.open(testing.allocator, io, tmp.dir, "accounts.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("sender", "report-fixture-sender", &scratch);
    _ = try services.registerAccount("reviewer", "report-fixture-reviewer", &scratch);
    const server = createTestServer(testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .crypto_io = io,
        .community_reporting = .{
            .directory = path,
            .recipient = "Community care",
            .reviewer_account = "reviewer",
        },
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        testing.allocator.destroy(server);
    }
    server_mod.current_reactor = &server.reactors[0];

    const sender_id = try addTestLocalClient(server, "Sender", null);
    const sender = server.connFor(sender_id).?;
    sender.test_sendq_capture = true;
    sender.session.registration.registered = true;
    const reviewer_id = try addTestLocalClient(server, "Reviewer", "reviewer");
    const reviewer = server.connFor(reviewer_id).?;
    reviewer.test_sendq_capture = true;
    reviewer.session.registration.registered = true;
    const id = "034092da21ab287c034092da21ab287c";
    const note = "Only the authorized queue reviewer can read this";
    const submit = "REPORT SUBMIT " ++ id ++ " Person harassment :" ++ note;
    try server.processLiveLine(sender_id, sender, "REPORT INFO");
    try expectContains(sender.send_buf[0..sender.send_len], "FAIL REPORT UNAVAILABLE");

    sender.is_tls = true;
    reviewer.is_tls = true;
    server.injectSessionState(sender);
    server.injectSessionState(reviewer);
    resetTestSendQ(sender);
    try server.processLiveLine(sender_id, sender, "CAP LS 302");
    try expectContains(sender.send_buf[0..sender.send_len], "onyx/report");
    resetTestSendQ(sender);
    try server.processLiveLine(sender_id, sender, "CAP REQ :onyx/report standard-replies");
    try server.processLiveLine(reviewer_id, reviewer, "CAP REQ :onyx/report standard-replies");
    try testing.expect(sender.session.hasCap(.onyx_report));
    try testing.expect(reviewer.session.hasCap(.onyx_report));
    resetTestSendQ(sender);
    resetTestSendQ(reviewer);
    try server.processLiveLine(sender_id, sender, "REPORT INFO");
    try expectContains(sender.send_buf[0..sender.send_len], "REPORT INFO Community care");
    resetTestSendQ(sender);
    try server.processLiveLine(sender_id, sender, submit);
    try expectContains(sender.send_buf[0..sender.send_len], "FAIL REPORT ACCOUNT_REQUIRED");

    sender.session.loginAs("sender");
    const original_recipient = server.config.community_reporting.recipient;
    server.config.community_reporting.recipient = "Successor care team";
    resetTestSendQ(sender);
    try server.processLiveLine(sender_id, sender, submit);
    try expectContains(sender.send_buf[0..sender.send_len], "FAIL REPORT INVALID_REQUEST");
    try testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "REPORT STORED") == null);
    server.config.community_reporting.recipient = original_recipient;
    resetTestSendQ(sender);
    try server.processLiveLine(sender_id, sender, submit);
    const stored = sender.send_buf[0..sender.send_len];
    try expectContains(stored, "REPORT STORED " ++ id);
    try testing.expect(std.mem.indexOf(u8, stored, note) == null);
    try testing.expectEqual(@as(usize, 0), reviewer.send_len);
    const offset = std.mem.indexOf(u8, stored, "REPORT STORED " ++ id ++ " ").? + ("REPORT STORED " ++ id ++ " ").len;
    const receipt = stored[offset..][0..32].*;
    resetTestSendQ(sender);
    try server.processLiveLine(sender_id, sender, "REPORT LIST");
    try expectContains(sender.send_buf[0..sender.send_len], "FAIL REPORT REVIEW_DENIED");

    try server.processLiveLine(reviewer_id, reviewer, "REPORT LIST");
    try expectContains(reviewer.send_buf[0..reviewer.send_len], "REPORT CASE ");
    try expectContains(reviewer.send_buf[0..reviewer.send_len], &receipt);
    try expectContains(reviewer.send_buf[0..reviewer.send_len], "REPORT END");
    try testing.expect(std.mem.indexOf(u8, reviewer.send_buf[0..reviewer.send_len], note) == null);
    resetTestSendQ(reviewer);
    try server.processLiveLine(reviewer_id, reviewer, "REPORT READ " ++ receipt);
    try expectContains(reviewer.send_buf[0..reviewer.send_len], " open sender Person harassment :" ++ note);
    resetTestSendQ(reviewer);
    try server.processLiveLine(reviewer_id, reviewer, "REPORT RESOLVE " ++ receipt);
    try expectContains(reviewer.send_buf[0..reviewer.send_len], "REPORT RESOLVED ");
    resetTestSendQ(reviewer);
    try server.processLiveLine(reviewer_id, reviewer, "REPORT LIST");
    try testing.expect(std.mem.indexOf(u8, reviewer.send_buf[0..reviewer.send_len], "REPORT CASE ") == null);

    resetTestSendQ(sender);
    try server.processLiveLine(sender_id, sender, submit);
    try expectContains(sender.send_buf[0..sender.send_len], &receipt);
    resetTestSendQ(sender);
    try server.processLiveLine(sender_id, sender, "REPORT SUBMIT " ++ id ++ " Person harassment :different");
    try expectContains(sender.send_buf[0..sender.send_len], "FAIL REPORT REQUEST_CONFLICT");
}

test "threaded server: one CHATHISTORY request returns more than 64 messages, up to the ring" {
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const stored: usize = 200;
    for (0..stored) |i| {
        var id_buf: [16]u8 = undefined;
        var text_buf: [32]u8 = undefined;
        _ = try server.history.append("#deep", .{
            .msgid = try std.fmt.bufPrint(&id_buf, "deep-{d}", .{i}),
            .sender = "peer!u@h",
            .text = try std.fmt.bufPrint(&text_buf, "row {d}", .{i}),
            .timestamp = 1700000000000 + i,
        });
    }

    const port = try server.boundPort();
    var run = std.atomic.Value(bool).init(true);
    var thread = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (connectLoopback(port)) |wake| closeFd(wake) else |_| {}
        thread.join();
    }
    const fd = connectLoopback(port) catch return error.SkipZigTest;
    defer closeFd(fd);
    var client = LiveClient{ .fd = fd };
    try writeAllFd(fd, "CAP REQ :draft/chathistory batch\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\nJOIN #deep\r\n");
    try recvUntil(&client, " 366 A #deep ", 200);

    // The ISUPPORT ceiling is the whole ring, and a request above it is capped
    // there rather than at the old 64-row buffer.
    try writeAllFd(fd, "CHATHISTORY LATEST #deep * 1000\r\n");
    const big = try std.testing.allocator.alloc(u8, 256 * 1024);
    defer std.testing.allocator.free(big);
    var len: usize = 0;
    var waited: usize = 0;
    while (std.mem.indexOf(u8, big[0..len], "BATCH -1") == null) {
        var fds = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.IN, .revents = 0 }};
        const ready = try posix.poll(&fds, 20);
        if (ready == 0) {
            waited += 1;
            if (waited > 200) return error.TestUnexpectedResult;
            continue;
        }
        if (len == big.len) return error.TestUnexpectedResult;
        const n = try readFd(fd, big[len..]);
        if (n == 0) return error.TestUnexpectedResult;
        len += n;
    }
    const wire = big[0..len];
    try std.testing.expectEqual(stored, std.mem.count(u8, wire, " PRIVMSG #deep :row "));
    try std.testing.expect(std.mem.indexOf(u8, wire, ":row 0\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, ":row 199\r\n") != null);
}

test "IRCX PROP: an op-set custom channel property (Comic Chat bk) is listed by PROP * and readable by members" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const op_id = try addTestLocalClient(&server, "Host", null);
    const op = server.connFor(op_id).?;
    const member_id = try addTestLocalClient(&server, "Guest", null);
    const member = server.connFor(member_id).?;
    op.ircx = true;
    member.ircx = true;
    _ = try server.world.join("#comic", worldIdFromClient(op_id));
    _ = try server.world.setMemberMode("#comic", worldIdFromClient(op_id), .op, true);
    _ = try server.world.join("#comic", worldIdFromClient(member_id));

    var set = try irc_line.parseLine("PROP #comic bk :FIELD.BGB");
    try server.handleProp(op_id, op, &set);
    try std.testing.expectEqualStrings("FIELD.BGB", (try server.props.getPropRaw(.{ .kind = .channel, .id = "#comic" }, "bk")).value);

    // A member without op status cannot replace the room backdrop.
    member.send_len = 0;
    var deny = try irc_line.parseLine("PROP #comic bk :OTHER.BGB");
    try server.handleProp(member_id, member, &deny);
    try std.testing.expect(std.mem.indexOf(u8, member.send_buf[0..member.send_len], " 913 ") != null);
    try std.testing.expectEqualStrings("FIELD.BGB", (try server.props.getPropRaw(.{ .kind = .channel, .id = "#comic" }, "bk")).value);

    // `PROP #chan *` lists every property, as Comic Chat requests on join.
    member.send_len = 0;
    var list_all = try irc_line.parseLine("PROP #comic *");
    try server.handleProp(member_id, member, &list_all);
    const listed = member.send_buf[0..member.send_len];
    try std.testing.expect(std.mem.indexOf(u8, listed, " 818 Guest #comic bk :FIELD.BGB") != null);
    try std.testing.expect(std.mem.indexOf(u8, listed, " 819 Guest #comic ") != null);
    try std.testing.expect(std.mem.indexOf(u8, listed, " 461 ") == null);

    member.send_len = 0;
    var get = try irc_line.parseLine("PROP #comic bk");
    try server.handleProp(member_id, member, &get);
    try std.testing.expect(std.mem.indexOf(u8, member.send_buf[0..member.send_len], " 818 Guest #comic bk :FIELD.BGB") != null);
}

test "threaded server: METADATA SUB syncs members' subscribed keys on join and on change" {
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

    // A is already in the room with a character; it subscribes too.
    try writeAllFd(fd_a, "CAP REQ :draft/metadata-2\r\nNICK A\r\nUSER alice 0 * :Alice\r\nCAP END\r\n");
    try recvUntil(&a, " 001 A ", 200);
    try writeAllFd(fd_a, "METADATA * SET comicchat/character :ANNA.AVB\r\nMETADATA * SUB comicchat/character\r\nJOIN #comic\r\n");
    try recvUntil(&a, " 770 A :comicchat/character", 200);
    try recvUntil(&a, " 366 A #comic ", 200);

    // B subscribes before joining: SUB answers 770, rejects bad keys, SUBS lists.
    try writeAllFd(fd_b, "CAP REQ :draft/metadata-2\r\nNICK B\r\nUSER bob 0 * :Bob\r\nCAP END\r\n");
    try recvUntil(&b, " 001 B ", 200);
    b.reset();
    try writeAllFd(fd_b, "METADATA * SUB comicchat/character Bad:Key\r\n");
    try recvUntil(&b, " 770 B :comicchat/character", 200);
    try recvUntil(&b, "KEY_INVALID", 200);
    b.reset();
    try writeAllFd(fd_b, "METADATA * SUBS\r\n");
    try recvUntil(&b, " 772 B :comicchat/character", 200);
    try recvUntil(&b, " 762 B ", 200);

    // Joining delivers the existing member's character without A sending it.
    b.reset();
    a.reset();
    try writeAllFd(fd_b, "METADATA * SET comicchat/character :BOB.AVB\r\nJOIN #comic\r\n");
    try recvUntil(&b, " 366 B #comic ", 200);
    try recvUntil(&b, " METADATA A comicchat/character * :ANNA.AVB\r\n", 200);
    // ...and the subscribed member learns the joiner's character.
    try recvUntil(&a, " METADATA B comicchat/character * :BOB.AVB\r\n", 200);

    // A change reaches subscribed co-members; removal omits the value.
    a.reset();
    try writeAllFd(fd_b, "METADATA * SET comicchat/character :ROBOT.AVB\r\n");
    try recvUntil(&a, " METADATA B comicchat/character * :ROBOT.AVB\r\n", 200);
    a.reset();
    try writeAllFd(fd_b, "METADATA * SET comicchat/character\r\n");
    try recvUntil(&a, " METADATA B comicchat/character *\r\n", 200);

    // Only connections holding subscriptions are counted (A and B).
    try std.testing.expectEqual(@as(u32, 2), server.metadata_subscriber_conns.load(.monotonic));

    // An unsubscribed client sees no METADATA push on join.
    try writeAllFd(fd_c, "CAP REQ :draft/metadata-2\r\nNICK C\r\nUSER carol 0 * :Carol\r\nCAP END\r\nJOIN #comic\r\n");
    try recvUntil(&c, " 366 C #comic ", 200);
    try writeAllFd(fd_c, "PING :c-done\r\n");
    try recvUntil(&c, ":c-done", 200);
    try std.testing.expect(std.mem.indexOf(u8, c.written(), " METADATA A ") == null);

    // A self-target typed in another casing lands on the canonical nick, so
    // fan-out and GET by the canonical nick see it.
    a.reset();
    try writeAllFd(fd_b, "METADATA b SET comicchat/character :CASE.AVB\r\n");
    try recvUntil(&a, " METADATA B comicchat/character * :CASE.AVB\r\n", 200);
    c.reset();
    try writeAllFd(fd_c, "METADATA B GET comicchat/character\r\n");
    try recvUntil(&c, " 761 C B comicchat/character * :CASE.AVB", 200);

    // UNSUB stops change delivery.
    try writeAllFd(fd_a, "METADATA * UNSUB comicchat/character\r\n");
    try recvUntil(&a, " 771 A :comicchat/character", 200);
    try std.testing.expectEqual(@as(u32, 1), server.metadata_subscriber_conns.load(.monotonic));
    a.reset();
    try writeAllFd(fd_b, "METADATA * SET comicchat/character :LAST.AVB\r\n");
    try writeAllFd(fd_a, "PING :a-done\r\n");
    try recvUntil(&a, ":a-done", 200);
    try std.testing.expect(std.mem.indexOf(u8, a.written(), " METADATA B ") == null);
}

test "threaded server: METADATA follows a nick change and is not inherited by the nick's next holder" {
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
    var a = LiveClient{ .fd = fd_a };
    try writeAllFd(fd_a, "CAP REQ :draft/metadata-2\r\nNICK Inky\r\nUSER inky 0 * :Inky\r\nCAP END\r\n");
    try recvUntil(&a, " 001 Inky ", 200);
    try writeAllFd(fd_a, "METADATA * SET comicchat/character :INKY.AVB\r\nNICK Inkwell\r\n");
    try recvUntil(&a, " NICK :Inkwell", 200);
    a.reset();
    try writeAllFd(fd_a, "METADATA Inkwell GET comicchat/character\r\nMETADATA Inky GET comicchat/character\r\n");
    try recvUntil(&a, " 761 Inkwell Inkwell comicchat/character * :INKY.AVB", 200);
    try recvUntil(&a, " 766 Inkwell Inky comicchat/character ", 200);
    try writeAllFd(fd_a, "QUIT :bye\r\n");
    closeFd(fd_a);

    // The next holder of the nick starts clean.
    var attempts: usize = 0;
    while (attempts < 50) : (attempts += 1) {
        const fd_b = connectLoopback(port) catch return error.SkipZigTest;
        defer closeFd(fd_b);
        var b = LiveClient{ .fd = fd_b };
        try writeAllFd(fd_b, "CAP REQ :draft/metadata-2\r\nNICK Inkwell\r\nUSER other 0 * :Other\r\nCAP END\r\n");
        recvUntil(&b, " 001 Inkwell ", 100) catch continue; // the old session may not have left yet
        b.reset();
        try writeAllFd(fd_b, "METADATA * GET comicchat/character\r\n");
        try recvUntil(&b, " 766 Inkwell * comicchat/character ", 200);
        return;
    }
    return error.TestUnexpectedResult;
}
