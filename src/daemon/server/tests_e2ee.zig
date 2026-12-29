// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! KEYTRANS, E2EEKEY, E2EEGROUP, IDENTITY, and WEBAUTHN server integration tests
//! extracted from `server.zig`.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;

const server_mod = @import("../server.zig");
const ts = server_mod.TestSupport;
const Server = server_mod.Server;
const LinuxServer = server_mod.LinuxServer;
const Config = server_mod.Config;
const ConnState = server_mod.ConnState;
const irc_line = server_mod.irc_line;
const worldIdFromClient = server_mod.worldIdFromClient;
const lockSpin = server_mod.lockSpin;
const e2ee_group_max_line_bytes = server_mod.e2ee_group_max_line_bytes;
const idFromToken = server_mod.idFromToken;
const buildIsupportTokens = server_mod.buildIsupportTokens;
const freeIsupportTokens = server_mod.freeIsupportTokens;

const services_mod = @import("../services.zig");
const key_transparency = @import("../key_transparency.zig");
const account_identity = @import("../../proto/account_identity.zig");
const e2ee_policy = @import("../../proto/e2ee_policy.zig");
const e2ee_group_control = @import("../../proto/e2ee_group_control.zig");
const e2ee_group_mesh_authority = @import("../e2ee_group_mesh_authority.zig");
const e2ee_group_relay = @import("../../substrate/undertow/e2ee_group_relay.zig");
const attachment_delivery_spool = @import("../attachment_delivery_spool.zig");
const durable_credential_props = @import("../durable_credential_props.zig");
const entity_prop_event = @import("../../proto/entity_prop_event.zig");
const prop_checkpoint = @import("../helix/prop_checkpoint.zig");
const helix_live = @import("../helix/live.zig");
const ircx_prop_store = @import("../../proto/ircx_prop_store.zig");
const s2s_link = @import("../s2s_link.zig");
const s2s_peer_mod = @import("../../substrate/undertow/s2s_peer.zig");
const secured_s2s_link = @import("../secured_s2s_link.zig");
const message_relay = @import("../../substrate/undertow/message_relay.zig");
const mesh_clock_mod = @import("../../substrate/undertow/mesh_clock.zig");
const node_identity = @import("../node_identity.zig");
const node_short_id = @import("../../crypto/node_short_id.zig");
const crypto_sign = @import("../../crypto/sign.zig");
const sign_mod = @import("../../crypto/sign.zig");
const webauthn = @import("../../crypto/webauthn.zig");
const base64url = @import("../../proto/base64url.zig");
const proofmark = @import("../proofmark.zig");
const oper_mod = @import("../oper.zig");
const svc_operaudit = @import("../svc_operaudit.zig");
const certfp = @import("../../proto/certfp.zig");
const kick = @import("../../proto/kick.zig");
const platform = @import("../../substrate/platform.zig");
const reactor_mod = @import("../../substrate/reactor.zig");
const reactor_fabric = @import("../reactor_fabric.zig");

// ── WEBAUTHN test helpers ────────────────────────────────────────────────────
// These construct structurally-authentic WebAuthn ceremony artifacts (real
// clientDataJSON, real authenticatorData bit layout, real ES256 DER signatures)
// with a test-generated P-256 key. The ECDSA math itself is covered by the
// Wycheproof KAT suite; these exercise the WEBAUTHN command assembly + login.
const WaEc = std.crypto.sign.ecdsa.EcdsaP256Sha256;

fn waBuildCoseEs256(x: [32]u8, y: [32]u8, out: *[77]u8) void {
    out[0] = 0xa5; // map(5)
    out[1] = 0x01;
    out[2] = 0x02; // 1: 2 (EC2)
    out[3] = 0x03;
    out[4] = 0x26; // 3: -7 (ES256)
    out[5] = 0x20;
    out[6] = 0x01; // -1: 1 (P-256)
    out[7] = 0x21;
    out[8] = 0x58;
    out[9] = 0x20; // -2: bstr(32)
    @memcpy(out[10..42], &x);
    out[42] = 0x22;
    out[43] = 0x58;
    out[44] = 0x20; // -3: bstr(32)
    @memcpy(out[45..77], &y);
}

/// Registration authData: rpIdHash | flags(UP|AT) | signCount | aaguid | credIdLen | credId | COSE(77)
fn waBuildRegAuthData(rp_id: []const u8, sign_count: u32, cred_id: []const u8, cose: [77]u8, out: []u8) usize {
    var i: usize = 0;
    std.crypto.hash.sha2.Sha256.hash(rp_id, out[0..32], .{});
    i = 32;
    out[i] = 0x01 | 0x40; // UP | AT
    i += 1;
    std.mem.writeInt(u32, out[i..][0..4], sign_count, .big);
    i += 4;
    @memset(out[i..][0..16], 0); // aaguid
    i += 16;
    std.mem.writeInt(u16, out[i..][0..2], @intCast(cred_id.len), .big);
    i += 2;
    @memcpy(out[i..][0..cred_id.len], cred_id);
    i += cred_id.len;
    @memcpy(out[i..][0..77], &cose);
    i += 77;
    return i;
}

/// Assertion authData: rpIdHash | flags(UP) | signCount (no attested cred).
fn waBuildAuthData(rp_id: []const u8, sign_count: u32, out: *[37]u8) void {
    std.crypto.hash.sha2.Sha256.hash(rp_id, out[0..32], .{});
    out[32] = 0x01; // UP
    std.mem.writeInt(u32, out[33..37], sign_count, .big);
}

fn waSignDer(kp: WaEc.KeyPair, auth_data: []const u8, client_data_json: []const u8, der_out: *[WaEc.Signature.der_encoded_length_max]u8) []const u8 {
    var cdj_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(client_data_json, &cdj_hash, .{});
    var signer = kp.signer(null) catch unreachable;
    signer.update(auth_data);
    signer.update(&cdj_hash);
    const sig = signer.finalize() catch unreachable;
    return sig.toDer(der_out);
}

fn waTokenAfter(buf: []const u8, marker: []const u8) ?[]const u8 {
    const idx = std.mem.indexOf(u8, buf, marker) orelse return null;
    const start = idx + marker.len;
    var end = start;
    while (end < buf.len and buf[end] != ' ' and buf[end] != '\r' and buf[end] != '\n') end += 1;
    return buf[start..end];
}

test "WEBAUTHN inert until [webauthn] configured" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-wa-inert.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);

    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services, .crypto_io = std.testing.io }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try ts.addTestLocalClient(&server, "kain", "kain");
    const conn = server.connFor(id).?;
    conn.send_len = 0;
    var lv = irc_line.LineView{ .raw = "", .command = "WEBAUTHN" };
    lv.params[0] = "REGISTER";
    lv.param_count = 1;
    try server.handleWebauthn(conn, &lv);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "NOT_CONFIGURED");
}

test "KEYTRANS exposes credential transparency root and inclusion proof" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-keytrans.wal");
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
    _ = try kt.append(.{
        .account = "alice",
        .kind = .webauthn,
        .action = .bind,
        .key_id = "credAAA",
        .key_hash = key_transparency.materialHash("cose-key"),
        .timestamp_ms = 1_700_000_001_000,
    });

    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try ts.addTestLocalClient(&server, "kain", null);
    const conn = server.connFor(id).?;

    var status = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    status.params[0] = "STATUS";
    status.param_count = 1;
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &status);
    const root_hex = std.fmt.bytesToHex(kt.root(), .lower);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "KEYTRANS STATUS enabled semantics=observational scope=node-local entries=2 root=");
    try ts.expectContains(conn.send_buf[0..conn.send_len], &root_hex);

    var proof = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    proof.params[0] = "PROOF";
    proof.params[1] = "1";
    proof.param_count = 2;
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &proof);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "KEYTRANS PROOF position=1 size=2 root=");
    try ts.expectContains(conn.send_buf[0..conn.send_len], "KEYTRANS PATH 0 left ");
    try ts.expectContains(conn.send_buf[0..conn.send_len], "KEYTRANS PROOF-END position=1");

    proof.params[1] = "9";
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &proof);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL KEYTRANS NO_SUCH_LEAF");

    var event_lv = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    event_lv.params[0] = "EVENT";
    event_lv.params[1] = "1";
    event_lv.param_count = 2;
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &event_lv);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "KEYTRANS EVENT position=1 size=2 account=alice kind=webauthn action=bind key_id=credAAA");
    try ts.expectContains(conn.send_buf[0..conn.send_len], "leaf=");

    var consist = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    consist.params[0] = "CONSISTENCY";
    consist.params[1] = "1";
    consist.param_count = 2;
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &consist);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL KEYTRANS UNKNOWN_CHECKPOINT");

    consist.params[1] = "0";
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &consist);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "KEYTRANS CONSISTENCY old_size=0");
    try ts.expectContains(conn.send_buf[0..conn.send_len], "prefix=match scheme=mmr-consistency-v1");

    consist.params[1] = "9";
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &consist);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL KEYTRANS BAD_SIZE");

    event_lv.params[1] = "9";
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &event_lv);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL KEYTRANS NO_SUCH_LEAF");

    var need = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    need.params[0] = "EVENT";
    need.param_count = 1;
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &need);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL KEYTRANS NEED_MORE_PARAMS");

    need.params[0] = "DEVICE";
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &need);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL KEYTRANS NEED_MORE_PARAMS");
}

test "GAP-K2 a stored signed head shows a revocation and a missing log fails closed only when required" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-keytrans-peer.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);

    var source = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer source.deinit();
    var kp = try crypto_sign.KeyPair.fromSeed(@as(crypto_sign.Seed, @splat(0x42)));
    defer kp.deinit();

    const bind_pos = try source.append(.{
        .account = "alice",
        .kind = .e2ee_device,
        .action = .bind,
        .key_id = "phone",
        .key_hash = key_transparency.materialHash("mls-phone"),
        .timestamp_ms = 10,
    });
    const peer_node = node_short_id.shortId(node_identity.nodeIdFromPublicKey(kp.public_key));
    var peer_node_buf: [32]u8 = undefined;
    const peer_node_s = std.fmt.bufPrint(&peer_node_buf, "{d}", .{peer_node}) catch return error.TestUnexpectedResult;
    var bind_head = try key_transparency.headFromParts(peer_node, 1, bind_pos.root, .bind, "phone");
    try key_transparency.signHead(&kp, &bind_head);

    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try ts.addTestLocalClient(&server, "kain", null);
    const conn = server.connFor(id).?;

    const denied_store = try gapK2Store(&server, conn, bind_head);
    try ts.expectContains(denied_store, "FAIL KEYTRANS NOPRIVILEGES");

    conn.session.is_oper = true;
    const store_ok = try gapK2Store(&server, conn, bind_head);
    const expected_store = std.fmt.bufPrint(&peer_node_buf, "{d}", .{peer_node}) catch unreachable;
    _ = expected_store;
    try ts.expectContains(store_ok, "KEYTRANS STORE node=");
    try ts.expectContains(store_ok, "entries=1 action=bind");

    const absent = try gapK2Peer(&server, conn, "99");
    try ts.expectContains(absent, "KEYTRANS PEER node=99 present=no");
    try std.testing.expect(std.mem.indexOf(u8, absent, "FAIL") == null);

    conn.send_len = 0;
    var require = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    require.params[0] = "REQUIRE";
    require.params[1] = "on";
    require.param_count = 2;
    try server.handleKeyTrans(conn, &require);
    const missing = try gapK2Peer(&server, conn, "99");
    try ts.expectContains(missing, "FAIL KEYTRANS MISSING_LOG");

    require.params[1] = "off";
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &require);

    const bound = try gapK2Peer(&server, conn, peer_node_s);
    const bind_root = std.fmt.bytesToHex(bind_head.root, .lower);
    try ts.expectContains(bound, "action=bind key_id=phone");
    try ts.expectContains(bound, "pubkey=");
    try ts.expectContains(bound, "sig=");
    try ts.expectContains(bound, "scheme=signed-head");
    try ts.expectContains(bound, &bind_root);

    const delete_pos = try source.append(.{
        .account = "alice",
        .kind = .e2ee_device,
        .action = .delete,
        .key_id = "phone",
        .key_hash = key_transparency.materialHash("mls-phone"),
        .timestamp_ms = 11,
    });
    var delete_head = try key_transparency.headFromParts(peer_node, 2, delete_pos.root, .delete, "phone");
    try key_transparency.signHead(&kp, &delete_head);
    _ = try gapK2Store(&server, conn, delete_head);
    const revoked = try gapK2Peer(&server, conn, peer_node_s);
    const delete_root = std.fmt.bytesToHex(delete_head.root, .lower);
    try ts.expectContains(revoked, "entries=2");
    try ts.expectContains(revoked, "action=delete key_id=phone");
    try ts.expectContains(revoked, &delete_root);
    try std.testing.expect(std.mem.indexOf(u8, revoked, &bind_root) == null);

    var forged = delete_head;
    forged.signature[0] ^= 0x01;
    const forged_reply = try gapK2Store(&server, conn, forged);
    try ts.expectContains(forged_reply, "FAIL KEYTRANS BAD_SIGNATURE");
    const still = try gapK2Peer(&server, conn, peer_node_s);
    try ts.expectContains(still, &delete_root);

    var other = try crypto_sign.KeyPair.fromSeed(@as(crypto_sign.Seed, @splat(0x99)));
    defer other.deinit();
    var swapped = delete_head;
    try key_transparency.signHead(&other, &swapped);
    const mismatch = try gapK2Store(&server, conn, swapped);
    try ts.expectContains(mismatch, "FAIL KEYTRANS KEY_MISMATCH");
    const pinned = try gapK2Peer(&server, conn, peer_node_s);
    try ts.expectContains(pinned, &delete_root);

    conn.send_len = 0;
    var cproof_req = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    cproof_req.params[0] = "CONSISTENCY-PROOF";
    cproof_req.params[1] = "0";
    cproof_req.param_count = 2;
    try server.handleKeyTrans(conn, &cproof_req);
    const cproof_reply = conn.send_buf[0..conn.send_len];
    try ts.expectContains(cproof_reply, "KEYTRANS CONSISTENCY-PROOF old_size=0");
    try ts.expectContains(cproof_reply, "scheme=mmr-consistency-v1");
    try ts.expectContains(cproof_reply, "KEYTRANS CONSISTENCY-PROOF-END old_size=0");

    var bare_store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-keytrans-missing.wal");
    defer bare_store.deinit();
    var bare_services = services_mod.Services.init(&bare_store, null);
    var bare = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &bare_services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer bare.deinit();
    const bare_id = try ts.addTestLocalClient(&bare, "rita", null);
    const bare_conn = bare.connFor(bare_id).?;
    var status = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    status.params[0] = "STATUS";
    status.param_count = 1;
    bare_conn.send_len = 0;
    try bare.handleKeyTrans(bare_conn, &status);
    try ts.expectContains(bare_conn.send_buf[0..bare_conn.send_len], "STATUS disabled");
    try std.testing.expect(std.mem.indexOf(u8, bare_conn.send_buf[0..bare_conn.send_len], "MISSING_LOG") == null);
    var req = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    req.params[0] = "REQUIRE";
    req.params[1] = "on";
    req.param_count = 2;
    bare_conn.send_len = 0;
    try bare.handleKeyTrans(bare_conn, &req);
    bare_conn.send_len = 0;
    try bare.handleKeyTrans(bare_conn, &status);
    try ts.expectContains(bare_conn.send_buf[0..bare_conn.send_len], "FAIL KEYTRANS MISSING_LOG");

    std.debug.print("GAP-K2 branch=each node stores the other signed head and a missing log fails closed only when required\n", .{});
}

fn gapK2Store(server: *Server, conn: *ConnState, head: key_transparency.SignedHead) ![]const u8 {
    const root_hex = std.fmt.bytesToHex(head.root, .lower);
    const sig_hex = std.fmt.bytesToHex(head.signature, .lower);
    const pub_hex = std.fmt.bytesToHex(head.public_key, .lower);
    var node_buf: [32]u8 = undefined;
    var entries_buf: [32]u8 = undefined;
    const node_s = std.fmt.bufPrint(&node_buf, "{d}", .{head.node_id}) catch return error.SkipZigTest;
    const entries_s = std.fmt.bufPrint(&entries_buf, "{d}", .{head.entries}) catch return error.SkipZigTest;
    var lv = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    lv.params[0] = "STORE";
    lv.params[1] = node_s;
    lv.params[2] = entries_s;
    lv.params[3] = &root_hex;
    lv.params[4] = &sig_hex;
    lv.params[5] = &pub_hex;
    lv.params[6] = head.action.wireName();
    lv.params[7] = head.keyId();
    lv.param_count = 8;
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &lv);
    return conn.send_buf[0..conn.send_len];
}

fn gapK2Peer(server: *Server, conn: *ConnState, node: []const u8) ![]const u8 {
    var lv = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    lv.params[0] = "PEER";
    lv.params[1] = node;
    lv.param_count = 2;
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &lv);
    return conn.send_buf[0..conn.send_len];
}

test "GAP-K2 a revocation is visible on the other node after anti-entropy" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store_a = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "kt-anti-a.wal");
    defer store_a.deinit();
    var store_b = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "kt-anti-b.wal");
    defer store_b.deinit();
    var kt_a = key_transparency.KeyTransparencyLog.init(alloc);
    defer kt_a.deinit();
    var kt_b = key_transparency.KeyTransparencyLog.init(alloc);
    defer kt_b.deinit();
    var services_a = services_mod.Services.init(&store_a, null);
    var services_b = services_mod.Services.init(&store_b, null);
    services_a.attachKeyTransparencyLog(&kt_a);
    services_b.attachKeyTransparencyLog(&kt_b);

    const bind = try kt_a.append(.{
        .account = "alice",
        .kind = .e2ee_device,
        .action = .bind,
        .key_id = "phone",
        .key_hash = key_transparency.materialHash("mls-phone"),
        .timestamp_ms = 10,
    });
    _ = try kt_a.append(.{
        .account = "alice",
        .kind = .e2ee_device,
        .action = .delete,
        .key_id = "phone",
        .key_hash = key_transparency.materialHash("mls-phone"),
        .timestamp_ms = 11,
    });

    var ident_a = try node_identity.fromSeed(@as([32]u8, @splat(0x42)), "kt-a");
    defer ident_a.deinit();
    var ident_b = try node_identity.fromSeed(@as([32]u8, @splat(0x43)), "kt-b");
    defer ident_b.deinit();

    const origin = ts.createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .server_name = "kt-a.test",
        .account_services = &services_a,
        .node_identity = &ident_a,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(origin);
    defer origin.deinit();
    const other = ts.createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .server_name = "kt-b.test",
        .account_services = &services_b,
        .node_identity = &ident_b,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(other);
    defer other.deinit();

    const reader_id = try ts.addTestLocalClient(other, "rita", null);
    const reader = other.connFor(reader_id).?;

    var now_ms: u64 = 30;
    var origin_state = s2s_peer_mod.ChannelCrdt.init(alloc, 0x71);
    defer origin_state.deinit();
    var other_state = s2s_peer_mod.ChannelCrdt.init(alloc, 0x72);
    defer other_state.deinit();
    var to_other = ts.ServerPeerTestBuffer{};
    defer to_other.deinit();
    var to_origin = ts.ServerPeerTestBuffer{};
    defer to_origin.deinit();

    const origin_kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x42)));
    const other_kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x43)));
    var origin_peer = try ts.initServerTestPeer(&origin_state, &now_ms, origin_kp, message_relay.originShortId(other_kp.public_key), 1000, "kt-a.test", false);
    defer origin_peer.deinit();
    var other_peer = try ts.initServerTestPeer(&other_state, &now_ms, other_kp, message_relay.originShortId(origin_kp.public_key), 2000, "kt-b.test", false);
    defer other_peer.deinit();

    const KeyTransSend = struct {
        peer: *s2s_peer_mod.S2sPeer,
        sink: s2s_peer_mod.ByteSink,
        pub fn sendKeyTransHead(bridge: *@This(), wire: []const u8) !void {
            try bridge.peer.sendKeyTransHead(bridge.sink, wire);
        }
    };
    var send = KeyTransSend{ .peer = &origin_peer, .sink = to_other.sink() };
    try std.testing.expect(origin.sendKeyTransHeadOn(&send));
    try std.testing.expectEqual(@as(usize, 0), to_other.bytes.items.len);

    try origin_peer.startHandshake(to_other.sink());
    try other_peer.startHandshake(to_origin.sink());
    try ts.pumpServerTestPeers(&origin_peer, &other_peer, &to_other, &to_origin, now_ms, 0x71A0);
    try std.testing.expect(origin_peer.supportsKeyTransHead());
    try std.testing.expect(other_peer.supportsKeyTransHead());

    try std.testing.expect(origin.sendKeyTransHeadOn(&send));
    try ts.pumpServerTestPeers(&origin_peer, &other_peer, &to_other, &to_origin, now_ms, 0x71A1);
    other.drainKeyTransPeer(&other_peer);

    var node_buf: [32]u8 = undefined;
    const node_s = std.fmt.bufPrint(&node_buf, "{d}", .{ident_a.shortId()}) catch return error.TestUnexpectedResult;
    const seen = try gapK2Peer(other, reader, node_s);
    try ts.expectContains(seen, "action=delete key_id=phone");
    try ts.expectContains(seen, "entries=2");

    var stale = try key_transparency.headFromParts(ident_a.shortId(), 1, bind.root, .bind, "phone");
    try key_transparency.signHead(&ident_a.sign_kp, &stale);
    var stale_buf: [key_transparency.head_wire_len]u8 = undefined;
    const stale_wire = try key_transparency.encodeHeadWire(stale, &stale_buf);
    try origin_peer.sendKeyTransHead(to_other.sink(), stale_wire);
    try ts.pumpServerTestPeers(&origin_peer, &other_peer, &to_other, &to_origin, now_ms, 0x71A2);
    other.drainKeyTransPeer(&other_peer);
    const still = try gapK2Peer(other, reader, node_s);
    try ts.expectContains(still, "action=delete key_id=phone");
    try ts.expectContains(still, "entries=2");
    try std.testing.expect(std.mem.indexOf(u8, still, "action=bind") == null);

    var bad_buf: [key_transparency.head_wire_len]u8 = undefined;
    const current = origin.localKeyTransHeadWire(&bad_buf) orelse return error.TestUnexpectedResult;
    bad_buf[current.len - 1] ^= 0x01;
    try origin_peer.sendKeyTransHead(to_other.sink(), bad_buf[0..current.len]);
    try ts.pumpServerTestPeers(&origin_peer, &other_peer, &to_other, &to_origin, now_ms, 0x71A3);
    other.drainKeyTransPeer(&other_peer);
    const after_bad = try gapK2Peer(other, reader, node_s);
    try ts.expectContains(after_bad, "action=delete key_id=phone");
    try ts.expectContains(after_bad, "entries=2");

    // Untrusted peer key is rejected once mesh_trusted_node_keys is populated.
    const rogue_kp = try sign_mod.KeyPair.fromSeed(@as([sign_mod.seed_len]u8, @splat(0x7e)));
    const rogue_id = message_relay.originShortId(rogue_kp.public_key);
    var rogue_head = try key_transparency.headFromParts(rogue_id, 1, bind.root, .bind, "rogue");
    try key_transparency.signHead(&rogue_kp, &rogue_head);
    var rogue_buf: [key_transparency.head_wire_len]u8 = undefined;
    const rogue_wire = try key_transparency.encodeHeadWire(rogue_head, &rogue_buf);
    const trusted_slice = try alloc.dupe([32]u8, &.{ident_a.sign_kp.public_key});
    other.mesh_trusted_node_keys = trusted_slice;
    try origin_peer.sendKeyTransHead(to_other.sink(), rogue_wire);
    try ts.pumpServerTestPeers(&origin_peer, &other_peer, &to_other, &to_origin, now_ms, 0x71A4);
    other.drainKeyTransPeer(&other_peer);
    try std.testing.expectEqual(@as(?key_transparency.SignedHead, null), try services_b.keyTransparencyPeerHead(rogue_id));

    std.debug.print("GAP-K2 branch=a revocation is visible on the other node after anti-entropy and a stale head does not replace it\n", .{});
}

fn expectNodeProof(ident: *const node_identity.NodeIdentity, entry: *const svc_operaudit.Entry) !void {
    try std.testing.expect(entry.proof_signature.len == @sizeOf(proofmark.Signature) * 2);
    try std.testing.expect(entry.proof_public_key.len == @sizeOf(proofmark.PublicKey) * 2);
    var sig: proofmark.Signature = undefined;
    var stored_pk: proofmark.PublicKey = undefined;
    _ = std.fmt.hexToBytes(&sig, entry.proof_signature) catch return error.TestExpectedEqual;
    _ = std.fmt.hexToBytes(&stored_pk, entry.proof_public_key) catch return error.TestExpectedEqual;
    try std.testing.expectEqualSlices(u8, &ident.sign_kp.public_key, &stored_pk);
    const proof = proofmark.Proof{
        .actor = entry.oper,
        .target = entry.target,
        .action = entry.proof_action,
        .reason_hash = entry.proof_reason_hash,
        .policy_version = entry.proof_policy_version,
        .issued_ms = entry.proof_issued_ms,
        .expiry_ms = entry.proof_expiry_ms,
    };
    try std.testing.expect(proofmark.verify(proof, sig, ident.sign_kp.public_key));
    var id_buf: [proofmark.proof_id_hex_len]u8 = undefined;
    const id = try proofmark.proofIdHex(proof, sig, &id_buf);
    try std.testing.expectEqualStrings(id, entry.proof_id);
}

test "GAP-K3 a node public key verifies a ban or kick after restart and a removed entry breaks the chain" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const wal_name = "server-proof-chain.wal";
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x3a)), "proof-chain");
    defer ident.deinit();
    var kline_id: [proofmark.proof_id_hex_len]u8 = undefined;
    var kick_id: [proofmark.proof_id_hex_len]u8 = undefined;
    {
        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, wal_name);
        defer store.deinit();
        var services = services_mod.Services.init(&store, null);
        const server = ts.createTestServer(std.testing.allocator, .{
            .host = "127.0.0.1",
            .port = 0,
            .account_services = &services,
            .node_identity = &ident,
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer std.testing.allocator.destroy(server);
        defer server.deinit();
        const ban = server.recordOperAudit("op", .kline, "*@spam", "flood") orelse return error.TestExpectedEqual;
        const kick_proof = server.recordOperAudit("op", .kick, "#room nick", "flood") orelse return error.TestExpectedEqual;
        _ = server.recordOperAudit("op", .shun, "bad!*@*", "flood") orelse return error.TestExpectedEqual;
        kline_id = ban;
        kick_id = kick_proof;
        try std.testing.expect(server.oper_audit.chainStatus(ident.sign_kp.public_key) == .intact);
        try expectNodeProof(&ident, server.oper_audit.findByProofId(&kline_id).?);
        try expectNodeProof(&ident, server.oper_audit.findByProofId(&kick_id).?);
        try std.testing.expectEqual(svc_operaudit.Action.kline, server.oper_audit.findByProofId(&kline_id).?.action);
        try std.testing.expectEqual(svc_operaudit.Action.kick, server.oper_audit.findByProofId(&kick_id).?.action);
    }

    var tampered_holder: []u8 = &.{};
    defer if (tampered_holder.len != 0) std.testing.allocator.free(tampered_holder);
    {
        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, wal_name);
        defer store.deinit();
        var services = services_mod.Services.init(&store, null);
        const server = ts.createTestServer(std.testing.allocator, .{
            .host = "127.0.0.1",
            .port = 0,
            .account_services = &services,
            .node_identity = &ident,
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer std.testing.allocator.destroy(server);
        defer server.deinit();
        try std.testing.expectEqual(@as(usize, 3), server.oper_audit.len());
        try std.testing.expect(server.oper_audit.chainStatus(ident.sign_kp.public_key) == .intact);
        const ban = server.oper_audit.findByProofId(&kline_id).?;
        const kick_proof = server.oper_audit.findByProofId(&kick_id).?;
        try expectNodeProof(&ident, ban);
        try expectNodeProof(&ident, kick_proof);
        try std.testing.expect(LinuxServer.auditProofVerified(ban));
        try std.testing.expect(LinuxServer.auditProofVerified(kick_proof));
        const blob = store.get(.props, svc_operaudit.chain_store_key) orelse return error.TestExpectedEqual;
        tampered_holder = try svc_operaudit.omitEncodedEntry(std.testing.allocator, blob, 1);
        try store.put(.props, svc_operaudit.chain_store_key, tampered_holder);
    }

    {
        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, wal_name);
        defer store.deinit();
        var services = services_mod.Services.init(&store, null);
        const server = ts.createTestServer(std.testing.allocator, .{
            .host = "127.0.0.1",
            .port = 0,
            .account_services = &services,
            .node_identity = &ident,
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer std.testing.allocator.destroy(server);
        defer server.deinit();
        try std.testing.expectEqual(@as(usize, 2), server.oper_audit.len());
        try std.testing.expect(server.oper_audit.chainStatus(ident.sign_kp.public_key) == .broken);
        try std.testing.expect(server.oper_audit.findByProofId(&kick_id) == null);
        try expectNodeProof(&ident, server.oper_audit.findByProofId(&kline_id).?);
    }
    std.debug.print("GAP-K3 branch=a node public key verifies a ban or kick after restart and a removed entry breaks the chain\n", .{});
}

test "KEYTRANS DEVICE and EVENT survive store restart" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const wal_name = "server-keytrans-restart.wal";
    var first_root: [64]u8 = undefined;
    {
        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, wal_name);
        defer store.deinit();
        var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
        defer kt.deinit();
        var services = services_mod.Services.init(&store, null);
        services.attachKeyTransparencyLog(&kt);
        try services.recordExternalKeyTransparencyEvent("Alice", .e2ee_device, .bind, "phone", "mls-x25519:abcd+/=", 11);
        try services.recordExternalKeyTransparencyEvent("Alice", .e2ee_device, .delete, "phone", "mls-x25519:abcd+/=", 12);
        first_root = std.fmt.bytesToHex(kt.root(), .lower);
    }

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, wal_name);
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    try std.testing.expectEqual(@as(usize, 2), kt.len());
    try std.testing.expectEqualStrings(&first_root, &std.fmt.bytesToHex(kt.root(), .lower));

    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try ts.addTestLocalClient(&server, "kain", null);
    const conn = server.connFor(id).?;

    var device = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    device.params[0] = "DEVICE";
    device.params[1] = "ALICE";
    device.params[2] = "phone";
    device.param_count = 3;
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &device);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "KEYTRANS DEVICE account=alice id=phone observation=delete scope=node-local position=1 size=2");

    device.params[2] = "missing";
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &device);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL KEYTRANS NO_SUCH_DEVICE");

    var event_lv = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    event_lv.params[0] = "EVENT";
    event_lv.params[1] = "0";
    event_lv.param_count = 2;
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &event_lv);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "KEYTRANS EVENT position=0 size=2 account=alice kind=e2ee_device action=bind key_id=phone");

    var consist = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    consist.params[0] = "CONSISTENCY";
    consist.params[1] = "1";
    consist.param_count = 2;
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &consist);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "prefix=match scheme=mmr-consistency-v1");

    services.attachKeyTransparencyLog(&kt);
    try std.testing.expectEqual(@as(usize, 2), kt.len());
}

test "KEYTRANS DEVICE reports bound then deleted and rejects a bad account" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-keytrans-device.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    try services.recordExternalKeyTransparencyEvent("alice", .e2ee_device, .bind, "phone", "pub", 1);

    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try ts.addTestLocalClient(&server, "kain", null);
    const conn = server.connFor(id).?;

    var device = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    device.params[0] = "DEVICE";
    device.params[1] = "Alice";
    device.params[2] = "phone";
    device.param_count = 3;
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &device);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "KEYTRANS DEVICE account=alice id=phone observation=bind scope=node-local position=0 size=1");

    try services.recordExternalKeyTransparencyEvent("alice", .e2ee_device, .delete, "phone", "pub", 2);
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &device);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "observation=delete scope=node-local position=1 size=2");

    device.params[1] = "!!!";
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &device);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL KEYTRANS BAD_ACCOUNT");
}

test "KEYTRANS corrupt store is fail-closed and restore is idempotent" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const kt_store = @import("../key_transparency_store.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-keytrans-corrupt.wal");
    defer store.deinit();
    {
        var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
        defer kt.deinit();
        var services = services_mod.Services.init(&store, null);
        services.attachKeyTransparencyLog(&kt);
        try services.recordExternalKeyTransparencyEvent("alice", .e2ee_device, .bind, "phone", "pub", 1);
        services.attachKeyTransparencyLog(&kt);
        try std.testing.expectEqual(@as(usize, 1), kt.len());
        var ev_key: [kt_store.event_key_len]u8 = undefined;
        try store.family(.props).put(kt_store.eventKey(0, &ev_key), "junk");
    }

    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    try std.testing.expect(kt.unusable);

    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try ts.addTestLocalClient(&server, "kain", null);
    const conn = server.connFor(id).?;

    var status = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    status.params[0] = "STATUS";
    status.param_count = 1;
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &status);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "KEYTRANS STATUS unavailable");

    var event_lv = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    event_lv.params[0] = "EVENT";
    event_lv.params[1] = "0";
    event_lv.param_count = 2;
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &event_lv);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL KEYTRANS TEMPORARILY_UNAVAILABLE");

    var device = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    device.params[0] = "DEVICE";
    device.params[1] = "alice";
    device.params[2] = "phone";
    device.param_count = 3;
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &device);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL KEYTRANS TEMPORARILY_UNAVAILABLE");

    var consist = irc_line.LineView{ .raw = "", .command = "KEYTRANS" };
    consist.params[0] = "CONSISTENCY";
    consist.params[1] = "0";
    consist.param_count = 2;
    conn.send_len = 0;
    try server.handleKeyTrans(conn, &consist);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL KEYTRANS TEMPORARILY_UNAVAILABLE");
}

test "DPROP1 startup authority union rejects partial and mismatched configurations" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-dprop-boot-invariants.wal");
    defer store.deinit();
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xc1)), "dprop-boot-invariants.test");
    defer identity.deinit();
    var state = try durable_credential_props.State.init(std.testing.allocator, .{ .local_origin_node = identity.shortId() });
    defer state.deinit();
    var services = services_mod.Services.init(&store, null);

    try std.testing.expect((try ts.validateDurableDeviceBoot(.{ .port = 0 })) == .inactive);
    try std.testing.expect((try ts.validateDurableDeviceBoot(.{ .port = 0, .durable_device_boot = .purge_only })) == .purge_only);
    try std.testing.expectError(error.DurableDeviceActivationFailed, ts.validateDurableDeviceBoot(.{
        .port = 0,
        .node_identity = &identity,
        .durable_device_boot = .{ .authoritative = .{ .state = &state, .local_origin_node = identity.shortId() } },
    }));
    services.attachDurableCredentialProps(&state);
    try std.testing.expectError(error.DurableDeviceActivationFailed, ts.validateDurableDeviceBoot(.{
        .port = 0,
        .node_id = identity.shortId() +% 1,
        .node_identity = &identity,
        .account_services = &services,
        .durable_device_boot = .{ .authoritative = .{ .state = &state, .local_origin_node = identity.shortId() } },
    }));
    const valid = try ts.validateDurableDeviceBoot(.{
        .port = 0,
        .node_id = identity.shortId(),
        .node_identity = &identity,
        .account_services = &services,
        .durable_device_boot = .{ .authoritative = .{ .state = &state, .local_origin_node = identity.shortId() } },
    });
    try std.testing.expect(valid == .authoritative);
    try std.testing.expect(valid.authoritative.state == &state);
}

test "DPROP1 shared cold-hot candidate is purge-first idempotent allocation-failure atomic" {
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xc2)), "dprop-candidate.test");
    defer identity.deinit();
    var state = try durable_credential_props.State.init(std.testing.allocator, .{ .local_origin_node = identity.shortId() });
    defer state.deinit();
    var pubkey: [entity_prop_event.pubkey_len]u8 = undefined;
    var signature: [entity_prop_event.sig_len]u8 = undefined;
    const fact = try ts.buildSignedEntityProp(
        &identity.sign_kp,
        .user,
        "alice",
        "e2ee.device.phone",
        "mls-x25519:abcd+/=",
        "alice",
        17,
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
    prepared.commitInto(&state);

    var base = ircx_prop_store.DefaultStore.init(std.testing.allocator);
    defer base.deinit();
    const entity = ircx_prop_store.Entity{ .kind = .user, .id = "alice" };
    _ = try base.setProp(entity, "ordinary", "keep", .{ .id = "alice", .access = .user });
    _ = try base.setProp(entity, "e2ee.device.stale", "mls-x25519:stale+/=", .{ .id = "alice", .access = .user });
    var channels: prop_checkpoint.ChannelClockMap = .empty;
    defer channels.deinit(std.testing.allocator);
    var entities: prop_checkpoint.EntityClockMap = .empty;
    defer entities.deinit(std.testing.allocator);
    var purged = try ts.buildConfiguredDurableDeviceCandidate(std.testing.allocator, &base, &channels, &entities, .purge_only);
    defer purged.deinit();
    try std.testing.expectEqualStrings("keep", (try purged.props.getProp(entity, "ordinary")).value);
    try std.testing.expectError(error.PropMissing, purged.props.getProp(entity, "e2ee.device.stale"));
    try std.testing.expect(purged.entity_clocks.count() == 0);
    const plan = ts.DurableDevicePlan{ .authoritative = .{
        .state = &state,
        .local_origin_node = identity.shortId(),
        .local_origin_pubkey = identity.sign_kp.public_key,
    } };
    var first = try ts.buildConfiguredDurableDeviceCandidate(std.testing.allocator, &base, &channels, &entities, plan);
    defer first.deinit();
    try std.testing.expectEqualStrings("keep", (try first.props.getProp(entity, "ordinary")).value);
    try std.testing.expectError(error.PropMissing, first.props.getProp(entity, "e2ee.device.stale"));
    try std.testing.expectEqualStrings("mls-x25519:abcd+/=", (try first.props.getProp(entity, "e2ee.device.phone")).value);
    var second = try ts.buildConfiguredDurableDeviceCandidate(
        std.testing.allocator,
        &first.props,
        &first.channel_clocks,
        &first.entity_clocks,
        plan,
    );
    defer second.deinit();
    const first_wire = try prop_checkpoint.encode(std.testing.allocator, &first.props, &first.channel_clocks, &first.entity_clocks);
    defer std.testing.allocator.free(first_wire);
    const second_wire = try prop_checkpoint.encode(std.testing.allocator, &second.props, &second.channel_clocks, &second.entity_clocks);
    defer std.testing.allocator.free(second_wire);
    try std.testing.expectEqualSlices(u8, first_wire, second_wire);

    const Sweep = struct {
        fn run(
            allocator: std.mem.Allocator,
            props: *const ircx_prop_store.DefaultStore,
            channel_clocks: *const prop_checkpoint.ChannelClockMap,
            entity_clocks: *const prop_checkpoint.EntityClockMap,
            durable: *const durable_credential_props.State,
            origin: u64,
            public_key: [entity_prop_event.pubkey_len]u8,
        ) !void {
            const local_entity = ircx_prop_store.Entity{ .kind = .user, .id = "alice" };
            var candidate = ts.buildConfiguredDurableDeviceCandidate(allocator, props, channel_clocks, entity_clocks, .{ .authoritative = .{
                .state = @constCast(durable),
                .local_origin_node = origin,
                .local_origin_pubkey = public_key,
            } }) catch |err| switch (err) {
                // PROP's public API intentionally normalizes allocation failure
                // to its capacity error. Translate only inside this deterministic
                // allocator sweep so the harness advances to the next failpoint.
                error.CapacityExceeded => return error.OutOfMemory,
                else => return err,
            };
            defer candidate.deinit();
            _ = try candidate.props.getProp(local_entity, "e2ee.device.phone");
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Sweep.run, .{
        &base,
        &channels,
        &entities,
        &state,
        identity.shortId(),
        identity.sign_kp.public_key,
    });
}

test "DPROP1 cold activation publishes exact authority and stays observationally silent" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-dprop-cold-activate.wal");
    defer store.deinit();
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xc3)), "dprop-cold-activate.test");
    defer identity.deinit();
    var state = try durable_credential_props.State.init(std.testing.allocator, .{ .local_origin_node = identity.shortId() });
    defer state.deinit();
    var pubkey: [entity_prop_event.pubkey_len]u8 = undefined;
    var signature: [entity_prop_event.sig_len]u8 = undefined;
    const fact = try ts.buildSignedEntityProp(&identity.sign_kp, .user, "alice", "e2ee.device.phone", "mls-x25519:abcd+/=", "alice", 19, true, &pubkey, &signature);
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
    prepared.commitInto(&state);
    var transparency = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer transparency.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachDurableCredentialProps(&state);
    services.attachKeyTransparencyLog(&transparency);
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = identity.shortId(),
        .node_identity = &identity,
        .account_services = &services,
        .durable_device_boot = .{ .authoritative = .{ .state = &state, .local_origin_node = identity.shortId() } },
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const entity = ircx_prop_store.Entity{ .kind = .user, .id = "alice" };
    try std.testing.expectEqualStrings("mls-x25519:abcd+/=", (try server.props.getProp(entity, "e2ee.device.phone")).value);
    try std.testing.expectEqual(@as(u64, 19), server.entityPropClock(.user, "alice", "e2ee.device.phone").?.hlc);
    try std.testing.expect(server.mesh_clock.last_stamp >= 19);
    try std.testing.expectEqual(@as(usize, 0), transparency.len());
}

test "DPROP1 hot activation without PRPC restores authority and is observationally silent" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer ts.setCurrentReactor(null);

    const predecessor = ts.createTestServer(alloc, .{ .host = "127.0.0.1", .port = 0, .tls_port = 0 }) catch |err| switch (err) {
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
    var complete: std.ArrayList(helix_live.StatePiece) = .empty;
    defer complete.deinit(alloc);
    try ts.appendCurrentMandatoryUpgradeStateForTest(predecessor, &complete, &blobs);
    var without_prpc: std.ArrayList(helix_live.StatePiece) = .empty;
    defer without_prpc.deinit(alloc);
    for (complete.items) |piece| {
        if (piece.kind == .mesh_checkpoint and prop_checkpoint.isUpgradeCheckpoint(piece.bytes)) continue;
        try without_prpc.append(alloc, piece);
    }

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "server-dprop-hot-no-prpc.wal");
    defer store.deinit();
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xc4)), "dprop-hot-no-prpc.test");
    defer identity.deinit();
    var state = try durable_credential_props.State.init(alloc, .{ .local_origin_node = identity.shortId() });
    defer state.deinit();
    var transparency = key_transparency.KeyTransparencyLog.init(alloc);
    defer transparency.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachDurableCredentialProps(&state);
    services.attachKeyTransparencyLog(&transparency);
    const successor = ts.createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .node_id = identity.shortId(),
        .node_identity = &identity,
        .account_services = &services,
        .durable_device_boot = .{ .authoritative = .{ .state = &state, .local_origin_node = identity.shortId() } },
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    const sentinel = ircx_prop_store.Entity{ .kind = .user, .id = "sentinel" };
    _ = try successor.props.setProp(sentinel, "ordinary", "keep", .{ .id = "sentinel", .access = .user });
    try ts.commitDurableDeviceFactForBootTest(&state, &identity, 29);
    const changes_before = store.changeCount();
    const transparency_before = transparency.len();

    _ = try ts.adoptUpgradePiecesForTest(successor, without_prpc.items, "onyx-test-dprop-hot-no-prpc");
    ts.setCurrentReactor(null);
    const entity = ircx_prop_store.Entity{ .kind = .user, .id = "alice" };
    try std.testing.expectEqualStrings("keep", (try successor.props.getProp(sentinel, "ordinary")).value);
    try std.testing.expectEqualStrings("mls-x25519:abcd+/=", (try successor.props.getProp(entity, "e2ee.device.phone")).value);
    try std.testing.expectEqual(@as(u64, 29), successor.entityPropClock(.user, "alice", "e2ee.device.phone").?.hlc);
    try std.testing.expectEqual(changes_before, store.changeCount());
    try std.testing.expectEqual(transparency_before, transparency.len());
}

test "DPROP1 hot carried conflict is purge-first authority-wins and final edge allocates nothing" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer ts.setCurrentReactor(null);

    const predecessor = ts.createTestServer(alloc, .{ .host = "127.0.0.1", .port = 0, .tls_port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(predecessor);
    defer predecessor.deinit();
    const entity = ircx_prop_store.Entity{ .kind = .user, .id = "alice" };
    _ = try predecessor.props.setProp(entity, "ordinary", "carried", .{ .id = "alice", .access = .user });
    _ = try predecessor.props.setProp(entity, "e2ee.device.phone", "mls-x25519:carried-conflict+/=", .{ .id = "alice", .access = .user });
    try std.testing.expect(predecessor.recordEntityPropClock(
        .user,
        "alice",
        "e2ee.device.phone",
        "alice",
        31,
        true,
        7,
        "",
        "",
    ));
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try ts.appendCurrentMandatoryUpgradeStateForTest(predecessor, &pieces, &blobs);
    const future_device_hlc = ((predecessor.meshWallMs() + mesh_clock_mod.default_max_future_skew_ms + 60_000) << mesh_clock_mod.seq_bits) | 1;
    predecessor.entityPropClock(.user, "alice", "e2ee.device.phone").?.hlc = future_device_hlc;
    const conflicting_prpc = try prop_checkpoint.encode(
        alloc,
        &predecessor.props,
        &predecessor.channel_prop_clocks,
        &predecessor.entity_prop_clocks,
    );
    defer alloc.free(conflicting_prpc);
    try std.testing.expect(ts.replaceUpgradeFixtureAuthority(&pieces, .property, .{
        .kind = .mesh_checkpoint,
        .bytes = conflicting_prpc,
        .min_supported = 2,
    }));

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "server-dprop-hot-conflict.wal");
    defer store.deinit();
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xc6)), "dprop-hot-conflict.test");
    defer identity.deinit();
    var state = try durable_credential_props.State.init(alloc, .{ .local_origin_node = identity.shortId() });
    defer state.deinit();
    try ts.commitDurableDeviceFactForBootTest(&state, &identity, 41);
    var services = services_mod.Services.init(&store, null);
    services.attachDurableCredentialProps(&state);

    var failing = std.testing.FailingAllocator.init(alloc, .{});
    const successor = ts.createTestServer(failing.allocator(), .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .node_id = identity.shortId(),
        .node_identity = &identity,
        .account_services = &services,
        .durable_device_boot = .{ .authoritative = .{ .state = &state, .local_origin_node = identity.shortId() } },
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        ts.setTestDpropCommitHooks(null, null);
        failing.fail_index = std.math.maxInt(usize);
        successor.deinit();
        failing.allocator().destroy(successor);
    }
    ts.setTestDpropCommitHooks(&failing.fail_index, &failing.alloc_index);
    _ = try ts.adoptUpgradePiecesForTest(successor, pieces.items, "onyx-test-dprop-hot-conflict");
    ts.setCurrentReactor(null);

    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectError(error.OutOfMemory, failing.allocator().alloc(u8, 1));
    try std.testing.expect(failing.has_induced_failure);
    failing.fail_index = std.math.maxInt(usize);
    try std.testing.expectEqualStrings("carried", (try successor.props.getProp(entity, "ordinary")).value);
    try std.testing.expectEqualStrings("mls-x25519:abcd+/=", (try successor.props.getProp(entity, "e2ee.device.phone")).value);
    try std.testing.expectEqual(@as(u64, 41), successor.entityPropClock(.user, "alice", "e2ee.device.phone").?.hlc);
    try std.testing.expect(successor.mesh_clock.last_stamp < future_device_hlc);
}

test "DPROP1 hot unrelated future PRPC clock is fatal and leaves causal triplet exact" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer ts.setCurrentReactor(null);

    const predecessor = ts.createTestServer(alloc, .{ .host = "127.0.0.1", .port = 0, .tls_port = 0 }) catch |err| switch (err) {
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
    try ts.appendCurrentMandatoryUpgradeStateForTest(predecessor, &pieces, &blobs);
    const unrelated = ircx_prop_store.Entity{ .kind = .user, .id = "bob" };
    _ = try predecessor.props.setProp(unrelated, "BIO", "future ordinary", .{ .id = "bob", .access = .user });
    try std.testing.expect(predecessor.recordEntityPropClock(.user, "bob", "BIO", "bob", 37, true, 9, "", ""));
    const future_hlc = ((predecessor.meshWallMs() + mesh_clock_mod.default_max_future_skew_ms + 60_000) << mesh_clock_mod.seq_bits) | 1;
    predecessor.entityPropClock(.user, "bob", "BIO").?.hlc = future_hlc;
    const future_prpc = try prop_checkpoint.encode(
        alloc,
        &predecessor.props,
        &predecessor.channel_prop_clocks,
        &predecessor.entity_prop_clocks,
    );
    defer alloc.free(future_prpc);
    try std.testing.expect(ts.replaceUpgradeFixtureAuthority(&pieces, .property, .{
        .kind = .mesh_checkpoint,
        .bytes = future_prpc,
        .min_supported = 2,
    }));

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "server-dprop-hot-future.wal");
    defer store.deinit();
    var identity = try node_identity.fromSeed(@as([32]u8, @splat(0xc5)), "dprop-hot-future.test");
    defer identity.deinit();
    var state = try durable_credential_props.State.init(alloc, .{ .local_origin_node = identity.shortId() });
    defer state.deinit();
    try ts.commitDurableDeviceFactForBootTest(&state, &identity, 29);
    var transparency = key_transparency.KeyTransparencyLog.init(alloc);
    defer transparency.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachDurableCredentialProps(&state);
    services.attachKeyTransparencyLog(&transparency);
    const successor = ts.createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .node_id = identity.shortId(),
        .node_identity = &identity,
        .account_services = &services,
        .durable_device_boot = .{ .authoritative = .{ .state = &state, .local_origin_node = identity.shortId() } },
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    const sentinel = ircx_prop_store.Entity{ .kind = .user, .id = "sentinel" };
    _ = try successor.props.setProp(sentinel, "ordinary", "keep", .{ .id = "sentinel", .access = .user });
    const triplet_before = try prop_checkpoint.encode(
        alloc,
        &successor.props,
        &successor.channel_prop_clocks,
        &successor.entity_prop_clocks,
    );
    defer alloc.free(triplet_before);
    const clock_before = successor.mesh_clock;
    const epoch_before = successor.migration_offer_epoch;
    const changes_before = store.changeCount();
    const transparency_before = transparency.len();

    _ = try ts.rejectDurableUpgradePiecesForTest(successor, pieces.items, "onyx-test-dprop-hot-future");
    ts.setCurrentReactor(null);
    const entity = ircx_prop_store.Entity{ .kind = .user, .id = "alice" };
    try std.testing.expectEqualStrings("keep", (try successor.props.getProp(sentinel, "ordinary")).value);
    try std.testing.expectEqualStrings("mls-x25519:abcd+/=", (try successor.props.getProp(entity, "e2ee.device.phone")).value);
    try std.testing.expectError(error.PropMissing, successor.props.getProp(unrelated, "BIO"));
    const triplet_after = try prop_checkpoint.encode(
        alloc,
        &successor.props,
        &successor.channel_prop_clocks,
        &successor.entity_prop_clocks,
    );
    defer alloc.free(triplet_after);
    try std.testing.expectEqualSlices(u8, triplet_before, triplet_after);
    try std.testing.expectEqual(clock_before, successor.mesh_clock);
    try std.testing.expectEqual(epoch_before, successor.migration_offer_epoch);
    try std.testing.expectEqual(changes_before, store.changeCount());
    try std.testing.expectEqual(transparency_before, transparency.len());
}

test "DPROP1 cold startup without mandatory signer rejects local device writes" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const wal_name = "server-kt-cold-obs.wal";
    {
        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, wal_name);
        defer store.deinit();
        var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
        defer kt.deinit();
        var services = services_mod.Services.init(&store, null);
        services.attachKeyTransparencyLog(&kt);
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        const id = try ts.addTestLocalClient(&server, "Alice", "alice");
        const conn = server.connFor(id).?;
        var add = irc_line.LineView{ .raw = "", .command = "E2EEKEY" };
        add.params[0] = "ADD";
        add.params[1] = "phone";
        add.params[2] = "mls-x25519";
        add.params[3] = "abcd+/=";
        add.param_count = 4;
        try server.handleE2eeKey(conn, &add);
        try std.testing.expectEqual(@as(usize, 0), kt.len());
        try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL E2EEKEY SIGNER_UNAVAILABLE");
        try std.testing.expectError(error.PropMissing, server.props.getProp(.{ .kind = .user, .id = "Alice" }, "e2ee.device.phone"));
    }

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, wal_name);
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    try std.testing.expectEqual(@as(usize, 0), kt.len());

    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    try std.testing.expectError(error.PropMissing, server.props.getProp(.{ .kind = .user, .id = "Alice" }, "e2ee.device.phone"));
    try std.testing.expectEqual(@as(usize, 0), kt.len());
}

test "KEYTRANS local mutation does not rollback or false-fail when observation is unavailable" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-kt-no-rollback.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    try services.recordExternalKeyTransparencyEvent("alice", .e2ee_device, .bind, "seed", "pub", 1);
    const kt_store = @import("../key_transparency_store.zig");
    var ev_key: [kt_store.event_key_len]u8 = undefined;
    try store.family(.props).put(kt_store.eventKey(0, &ev_key), "junk");

    var kt2 = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt2.deinit();
    var services2 = services_mod.Services.init(&store, null);
    services2.attachKeyTransparencyLog(&kt2);
    try std.testing.expect(kt2.unusable);
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0xd5)), "dprop-server-kt-unavailable.test");
    defer ident.deinit();
    var dprop = try durable_credential_props.State.init(std.testing.allocator, .{ .local_origin_node = ident.shortId() });
    defer dprop.deinit();
    services2.attachDurableCredentialProps(&dprop);

    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services2, .node_identity = &ident }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try ts.addTestLocalClient(&server, "Alice", "Alice");
    const conn = server.connFor(id).?;
    var add = irc_line.LineView{ .raw = "", .command = "E2EEKEY" };
    add.params[0] = "ADD";
    add.params[1] = "phone";
    add.params[2] = "mls-x25519";
    add.params[3] = "abcd+/=";
    add.param_count = 4;
    conn.send_len = 0;
    try server.handleE2eeKey(conn, &add);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "E2EEKEY ADDED id=phone");
    try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], "TEMPORARILY_UNAVAILABLE") == null);
    try std.testing.expectEqualStrings(
        "mls-x25519:abcd+/=",
        (try server.props.getProp(.{ .kind = .user, .id = "Alice" }, "e2ee.device.phone")).value,
    );
    try std.testing.expectEqual(@as(usize, 0), kt2.len());
}

test "DPROP1 remote user device ENTITY_PROP is quarantined before all admission side effects" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-kt-remote-once.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const before_stamp = server.mesh_clock.last_stamp;
    var first = makeEntityPropChange(.user, "bob", "e2ee.device.phone", "mls-x25519:abcd+/=", 100, 0xA);
    try std.testing.expect(!server.applyRemoteEntityProp(&first));
    try std.testing.expectEqual(@as(usize, 0), kt.len());
    try std.testing.expectEqual(@as(u64, 1), server.remote_device_props_quarantined);
    try std.testing.expectEqual(before_stamp, server.mesh_clock.last_stamp);
    try std.testing.expectEqual(@as(usize, 0), server.entity_prop_clocks.count());
    try std.testing.expectError(error.PropMissing, server.props.getProp(.{ .kind = .user, .id = "bob" }, "e2ee.device.phone"));

    var malformed = makeEntityPropChange(.user, "bob", "E2EE.DEVICE.", "garbage", 101, 0xB);
    try std.testing.expect(!server.applyRemoteEntityProp(&malformed));
    try std.testing.expectEqual(@as(u64, 2), server.remote_device_props_quarantined);
    try std.testing.expectEqual(before_stamp, server.mesh_clock.last_stamp);

    // Non-device user facts retain their existing remote path.
    var other = makeEntityPropChange(.user, "bob", "display.pronouns", "they", 200, 0xB);
    try std.testing.expect(server.applyRemoteEntityProp(&other));
    try std.testing.expectEqualStrings("they", (try server.props.getProp(.{ .kind = .user, .id = "bob" }, "display.pronouns")).value);

    var ident = makeEntityPropChange(.user, "bob", "identity.key.primary", "home-A-key-value", 250, 0xA);
    try std.testing.expect(!server.applyRemoteEntityProp(&ident));
    try std.testing.expectEqual(@as(usize, 0), kt.len());
    try std.testing.expect(!server.applyRemoteEntityProp(&ident));
    try std.testing.expectEqual(@as(usize, 0), kt.len());
    try std.testing.expectEqual(@as(u64, 2), server.remote_identity_props_quarantined);
}

test "DPROP1 remote device quarantine persists as policy across restart" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const wal_name = "server-kt-remote-replay.wal";
    {
        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, wal_name);
        defer store.deinit();
        var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
        defer kt.deinit();
        var services = services_mod.Services.init(&store, null);
        services.attachKeyTransparencyLog(&kt);
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        var first = makeEntityPropChange(.user, "bob", "e2ee.device.phone", "mls-x25519:abcd+/=", 100, 0xA);
        try std.testing.expect(!server.applyRemoteEntityProp(&first));
        try std.testing.expectEqual(@as(usize, 0), kt.len());
    }

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, wal_name);
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    try std.testing.expectEqual(@as(usize, 0), kt.len());
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    try std.testing.expectError(error.PropMissing, server.props.getProp(.{ .kind = .user, .id = "bob" }, "e2ee.device.phone"));
    var replay = makeEntityPropChange(.user, "bob", "e2ee.device.phone", "mls-x25519:abcd+/=", 100, 0xA);
    try std.testing.expect(!server.applyRemoteEntityProp(&replay));
    try std.testing.expectEqual(@as(usize, 0), kt.len());
    try std.testing.expectEqual(@as(u64, 1), server.remote_device_props_quarantined);
}

test "KEYTRANS generic local PROP observes exact user credential keys" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-kt-prop-observe.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0xd6)), "dprop-server-prop.test");
    defer ident.deinit();
    var dprop = try durable_credential_props.State.init(std.testing.allocator, .{ .local_origin_node = ident.shortId() });
    defer dprop.deinit();
    services.attachDurableCredentialProps(&dprop);
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services, .node_identity = &ident }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try ts.addTestLocalClient(&server, "Alice", "Alice");
    const conn = server.connFor(id).?;
    conn.ircx = true;

    var set_line = try irc_line.parseLine("PROP Alice e2ee.device.phone :mls-x25519:abcd+/=");
    try server.handleProp(id, conn, &set_line);
    try std.testing.expectEqual(@as(usize, 1), kt.len());
    try std.testing.expectEqual(key_transparency.Action.bind, (try kt.eventAt(0)).action);
    const clock = server.entityPropClock(.user, "Alice", "e2ee.device.phone").?;
    try std.testing.expectEqual(@as(i64, @intCast(clock.hlc)), (try kt.eventAt(0)).timestamp_ms);

    conn.send_len = 0;
    var del_line = try irc_line.parseLine("PROP Alice e2ee.device.phone :");
    try server.handleProp(id, conn, &del_line);
    try std.testing.expectEqual(@as(usize, 2), kt.len());
    try std.testing.expectEqual(key_transparency.Action.delete, (try kt.eventAt(1)).action);
    try ts.expectContains(conn.send_buf[0..conn.send_len], " 819 ");
}

test "KEYTRANS generic local PROP identity.key is observed and residence is not" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-kt-prop-ident.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try ts.addTestLocalClient(&server, "Alice", "Alice");
    const conn = server.connFor(id).?;
    conn.ircx = true;

    var ident = try irc_line.parseLine("PROP Alice identity.key.primary :home-A-key-value");
    try server.handleProp(id, conn, &ident);
    try std.testing.expectEqual(@as(usize, 1), kt.len());
    try std.testing.expectEqual(key_transparency.CredentialKind.identity, (try kt.eventAt(0)).kind);

    var residence = try irc_line.parseLine("PROP Alice identity.residence.0000000000000001 :proof");
    try server.handleProp(id, conn, &residence);
    try std.testing.expectEqual(@as(usize, 1), kt.len());

    var unrelated = try irc_line.parseLine("PROP Alice STATUS :hello");
    try server.handleProp(id, conn, &unrelated);
    try std.testing.expectEqual(@as(usize, 1), kt.len());
}

test "KEYTRANS generic local PROP rejects and member entities do not observe" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-kt-prop-reject.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const alice_id = try ts.addTestLocalClient(&server, "Alice", "Alice");
    const alice = server.connFor(alice_id).?;
    alice.ircx = true;
    const bob_id = try ts.addTestLocalClient(&server, "Bob", "Bob");
    const bob = server.connFor(bob_id).?;
    bob.ircx = true;

    var steal = try irc_line.parseLine("PROP Alice e2ee.device.phone :mls-x25519:abcd+/=");
    try server.handleProp(bob_id, bob, &steal);
    try std.testing.expectEqual(@as(usize, 0), kt.len());

    _ = try server.world.join("#room", worldIdFromClient(alice_id));
    _ = try server.world.setMemberMode("#room", worldIdFromClient(alice_id), .op, true);
    var member = try irc_line.parseLine("PROP #room:Alice e2ee.device.phone :mls-x25519:abcd+/=");
    try server.handleProp(alice_id, alice, &member);
    try std.testing.expectEqual(@as(usize, 0), kt.len());
}

test "KEYTRANS generic local PROP missing delete does not observe" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-kt-prop-missing-del.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try ts.addTestLocalClient(&server, "Alice", "Alice");
    const conn = server.connFor(id).?;
    conn.ircx = true;
    var del_line = try irc_line.parseLine("PROP Alice e2ee.device.missing :");
    try server.handleProp(id, conn, &del_line);
    try std.testing.expectEqual(@as(usize, 0), kt.len());
}

test "DPROP1 remote device origin cannot bypass quarantine after cold restart" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const wal_name = "server-kt-origin-restart.wal";
    {
        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, wal_name);
        defer store.deinit();
        var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
        defer kt.deinit();
        var services = services_mod.Services.init(&store, null);
        services.attachKeyTransparencyLog(&kt);
        var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        var first = makeEntityPropChange(.user, "bob", "e2ee.device.phone", "mls-x25519:abcd+/=", 100, 0xA);
        try std.testing.expect(!server.applyRemoteEntityProp(&first));
        try std.testing.expectEqual(@as(usize, 0), kt.len());
    }

    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, wal_name);
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    try std.testing.expectEqual(@as(usize, 0), kt.len());
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    try std.testing.expectError(error.PropMissing, server.props.getProp(.{ .kind = .user, .id = "bob" }, "e2ee.device.phone"));
    var other_origin = makeEntityPropChange(.user, "bob", "e2ee.device.phone", "mls-x25519:abcd+/=", 100, 0xB);
    try std.testing.expect(!server.applyRemoteEntityProp(&other_origin));
    try std.testing.expectEqual(@as(usize, 0), kt.len());
}

test "DPROP1 local device write converges exact signed durable live clock and transparency fact" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "server-dprop-converge.wal");
    defer store.deinit();
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0xd7)), "dprop-server-converge.test");
    defer ident.deinit();
    var dprop = try durable_credential_props.State.init(alloc, .{ .local_origin_node = ident.shortId() });
    defer dprop.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(alloc);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachDurableCredentialProps(&dprop);
    services.attachKeyTransparencyLog(&kt);
    var server = Server.init(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .node_identity = &ident,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try ts.addTestLocalClient(&server, "Alice", "Alice");
    const conn = server.connFor(id).?;

    try std.testing.expectEqual(
        LinuxServer.DurableDeviceMutationOutcome.committed,
        server.commitLocalDurableDeviceProp(conn, null, "E2EE.DEVICE.Phone", "mls-x25519:abcd+/=", true),
    );
    const fact = dprop.get("alice", "e2ee.device.phone") orelse return error.TestUnexpectedResult;
    const clock = server.entityPropClock(.user, "alice", "e2ee.device.phone") orelse return error.TestUnexpectedResult;
    const live = try server.props.getPropRaw(.{ .kind = .user, .id = "alice" }, "e2ee.device.phone");
    try std.testing.expectEqualStrings("alice", live.owner);
    try std.testing.expectEqualStrings("mls-x25519:abcd+/=", live.value);
    try std.testing.expectEqual(fact.hlc, clock.hlc);
    try std.testing.expectEqual(fact.origin_node, clock.origin_node);
    try std.testing.expectEqualSlices(u8, fact.origin_pubkey, clock.origin_pubkey);
    try std.testing.expectEqualSlices(u8, fact.origin_sig, clock.origin_sig);
    try std.testing.expectEqual(entity_prop_event.VerifyOutcome.verified, try entity_prop_event.verifyOrigin(alloc, fact.event()));
    try std.testing.expectEqual(@as(usize, 1), kt.len());
}

test "DPROP1 missing-row delete commits exact signed tombstone without creating live PROP" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "server-dprop-missing-delete.wal");
    defer store.deinit();
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0xd9)), "dprop-server-missing-delete.test");
    defer ident.deinit();
    var dprop = try durable_credential_props.State.init(alloc, .{ .local_origin_node = ident.shortId() });
    defer dprop.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(alloc);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachDurableCredentialProps(&dprop);
    services.attachKeyTransparencyLog(&kt);
    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0, .account_services = &services, .node_identity = &ident }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try ts.addTestLocalClient(&server, "Alice", "Alice");
    const conn = server.connFor(id).?;
    conn.ircx = true;

    var del = try irc_line.parseLine("PROP Alice SET E2EE.DEVICE.Missing");
    try server.handleProp(id, conn, &del);
    try ts.expectContains(conn.send_buf[0..conn.send_len], " 819 ");
    const fact = dprop.get("alice", "e2ee.device.missing") orelse return error.TestUnexpectedResult;
    const clock = server.entityPropClock(.user, "alice", "e2ee.device.missing") orelse return error.TestUnexpectedResult;
    try std.testing.expect(!fact.present);
    try std.testing.expect(!clock.present);
    try std.testing.expectEqual(fact.hlc, clock.hlc);
    try std.testing.expectEqualSlices(u8, fact.origin_sig, clock.origin_sig);
    try std.testing.expectEqual(entity_prop_event.VerifyOutcome.verified, try entity_prop_event.verifyOrigin(alloc, fact.event()));
    try std.testing.expectError(error.PropMissing, server.props.getPropRaw(.{ .kind = .user, .id = "alice" }, "e2ee.device.missing"));
    try std.testing.expectEqual(@as(usize, 1), kt.len());
    try std.testing.expectEqual(key_transparency.Action.delete, (try kt.eventAt(0)).action);
}

test "DPROP1 channel and member device-looking properties retain generic PROP behavior" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "server-dprop-generic-nonuser.wal");
    defer store.deinit();
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0xda)), "dprop-server-generic-nonuser.test");
    defer ident.deinit();
    var dprop = try durable_credential_props.State.init(alloc, .{ .local_origin_node = ident.shortId() });
    defer dprop.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachDurableCredentialProps(&dprop);
    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0, .account_services = &services, .node_identity = &ident }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try ts.addTestLocalClient(&server, "Alice", "Alice");
    const conn = server.connFor(id).?;
    conn.ircx = true;
    _ = try server.world.join("#room", worldIdFromClient(id));
    _ = try server.world.setMemberMode("#room", worldIdFromClient(id), .op, true);

    var channel_set = try irc_line.parseLine("PROP #room SET E2EE.DEVICE.Phone :channel-generic");
    try server.handleProp(id, conn, &channel_set);
    try std.testing.expectEqualStrings("channel-generic", (try server.props.getPropRaw(.{ .kind = .channel, .id = "#room" }, "e2ee.device.phone")).value);
    conn.send_len = 0;
    var member_set = try irc_line.parseLine("PROP #room:Alice SET E2EE.DEVICE.Phone :member-generic");
    try server.handleProp(id, conn, &member_set);
    try std.testing.expectEqualStrings("member-generic", (try server.props.getPropRaw(.{ .kind = .member, .id = "#room:Alice" }, "e2ee.device.phone")).value);
    try std.testing.expectEqual(@as(usize, 0), dprop.count());
}

test "DPROP1 ambiguous durable cut is sticky requests stop and publishes no live state" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "server-dprop-ambiguous.wal");
    defer store.deinit();
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0xd8)), "dprop-server-ambiguous.test");
    defer ident.deinit();
    var dprop = try durable_credential_props.State.init(alloc, .{ .local_origin_node = ident.shortId() });
    defer dprop.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(alloc);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachDurableCredentialProps(&dprop);
    services.attachKeyTransparencyLog(&kt);
    var server = Server.init(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .node_identity = &ident,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try ts.addTestLocalClient(&server, "Alice", "Alice");
    const conn = server.connFor(id).?;
    var run = std.atomic.Value(bool).init(true);
    server.shutdown = &run;
    store.setPreparedIoFault(.{ .sync = true });

    try std.testing.expectEqual(
        LinuxServer.DurableDeviceMutationOutcome.restart_required,
        server.commitLocalDurableDeviceProp(conn, null, "e2ee.device.phone", "mls-x25519:abcd+/=", true),
    );
    try std.testing.expect(server.durable_device_restart_required);
    try std.testing.expect(!run.load(.acquire));
    try std.testing.expect(store.preparedWritesPoisoned());
    try std.testing.expectEqual(@as(usize, 0), dprop.count());
    try std.testing.expectEqual(@as(usize, 0), kt.len());
    try std.testing.expect(server.entityPropClock(.user, "alice", "e2ee.device.phone") == null);
    try std.testing.expectError(error.PropMissing, server.props.getPropRaw(.{ .kind = .user, .id = "alice" }, "e2ee.device.phone"));
    try std.testing.expectEqual(
        LinuxServer.DurableDeviceMutationOutcome.restart_required,
        server.commitLocalDurableDeviceProp(conn, null, "e2ee.device.phone", "mls-x25519:retry+/=", true),
    );
    try std.testing.expectEqual(@as(usize, 0), dprop.count());
}

test "DPROP1 transaction preparation signing clock and Services failures publish nothing" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "server-dprop-failure-lanes.wal");
    defer store.deinit();
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0xdb)), "dprop-server-failure-lanes.test");
    defer ident.deinit();
    var dprop = try durable_credential_props.State.init(alloc, .{ .local_origin_node = ident.shortId() });
    defer dprop.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(alloc);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachDurableCredentialProps(&dprop);
    services.attachKeyTransparencyLog(&kt);
    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0, .account_services = &services, .node_identity = &ident }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try ts.addTestLocalClient(&server, "Alice", "Alice");
    const conn = server.connFor(id).?;
    const entity = ircx_prop_store.Entity{ .kind = .user, .id = "alice" };

    // PROP-store reservation collision: helper must stop before clock, durable,
    // transparency, notification, or mesh publication.
    {
        var occupied = try server.props.prepareSetProp(entity, "ordinary", "held", .{ .id = "alice", .access = .user });
        defer occupied.deinit();
        try std.testing.expectEqual(
            LinuxServer.DurableDeviceMutationOutcome.preadmission_failed,
            server.commitLocalDurableDeviceProp(conn, null, "e2ee.device.phone", "mls-x25519:abcd+/=", true),
        );
    }

    // Transcript/signing allocation failure is classified as signer unavailable.
    const saved_allocator = server.allocator;
    var signing_fail = std.testing.FailingAllocator.init(alloc, .{ .fail_index = 0 });
    server.allocator = signing_fail.allocator();
    try std.testing.expectEqual(
        LinuxServer.DurableDeviceMutationOutcome.signer_unavailable,
        server.commitLocalDurableDeviceProp(conn, null, "e2ee.device.phone", "mls-x25519:abcd+/=", true),
    );
    server.allocator = saved_allocator;

    // The next allocator boundary is entity-clock staging, after transcript
    // signing and PROP preparation have succeeded.
    var clock_fail = std.testing.FailingAllocator.init(alloc, .{ .fail_index = 1 });
    server.allocator = clock_fail.allocator();
    try std.testing.expectEqual(
        LinuxServer.DurableDeviceMutationOutcome.preadmission_failed,
        server.commitLocalDurableDeviceProp(conn, null, "e2ee.device.phone", "mls-x25519:abcd+/=", true),
    );
    server.allocator = saved_allocator;

    // Definite Services preadmission failure from an undersized record limit.
    var small_store = try services_mod.OroStore.openWithConfig(
        alloc,
        std.testing.io,
        tmp.dir,
        "server-dprop-failure-small.wal",
        .{ .max_record_bytes = 16 },
    );
    defer small_store.deinit();
    var small_dprop = try durable_credential_props.State.init(alloc, .{ .local_origin_node = ident.shortId() });
    defer small_dprop.deinit();
    var small_services = services_mod.Services.init(&small_store, null);
    small_services.attachDurableCredentialProps(&small_dprop);
    server.account_services = &small_services;
    try std.testing.expectEqual(
        LinuxServer.DurableDeviceMutationOutcome.preadmission_failed,
        server.commitLocalDurableDeviceProp(conn, null, "e2ee.device.phone", "mls-x25519:abcd+/=", true),
    );

    try std.testing.expectEqual(@as(usize, 0), dprop.count());
    try std.testing.expectEqual(@as(usize, 0), small_dprop.count());
    try std.testing.expectEqual(@as(usize, 0), kt.len());
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);
    try std.testing.expect(server.entityPropClock(.user, "alice", "e2ee.device.phone") == null);
    try std.testing.expectError(error.PropMissing, server.props.getPropRaw(entity, "e2ee.device.phone"));
}

test "DPROP1 PROP CLEAR scans beyond sixty four rows and preserves reserved device facts" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try ts.addTestLocalClient(&server, "Alice", "Alice");
    const conn = server.connFor(id).?;
    conn.ircx = true;
    const entity = ircx_prop_store.Entity{ .kind = .user, .id = "Alice" };
    var key_buf: [32]u8 = undefined;
    for (0..127) |index| {
        const key = try std.fmt.bufPrint(&key_buf, "a{d:0>3}", .{index});
        _ = try server.props.setProp(entity, key, "ordinary", .{ .id = "Alice", .access = .user });
    }
    _ = try server.props.setProp(entity, "e2ee.device.phone", "mls-x25519:abcd+/=", .{ .id = "Alice", .access = .user });

    var clear = try irc_line.parseLine("PROP Alice CLEAR");
    try server.handleProp(id, conn, &clear);
    try ts.expectContains(conn.send_buf[0..conn.send_len], " 908 ");
    try std.testing.expectEqualStrings("ordinary", (try server.props.getProp(entity, "a000")).value);
    try std.testing.expectEqualStrings("mls-x25519:abcd+/=", (try server.props.getProp(entity, "e2ee.device.phone")).value);
}

test "DPROP1 user PROP and E2EEKEY enumerate all one hundred twenty eight capacity rows" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try ts.addTestLocalClient(&server, "Alice", "Alice");
    const conn = server.connFor(id).?;
    conn.ircx = true;
    const entity = ircx_prop_store.Entity{ .kind = .user, .id = "Alice" };
    var key_buf: [32]u8 = undefined;
    for (0..127) |index| {
        const key = try std.fmt.bufPrint(&key_buf, "a{d:0>3}", .{index});
        _ = try server.props.setProp(entity, key, "ordinary", .{ .id = "Alice", .access = .user });
    }
    _ = try server.props.setProp(entity, "e2ee.device.phone", "mls-x25519:abcd+/=", .{ .id = "Alice", .access = .user });

    var prop_list = try irc_line.parseLine("PROP Alice");
    try server.handleProp(id, conn, &prop_list);
    try std.testing.expectEqual(@as(usize, 128), std.mem.count(u8, conn.send_buf[0..conn.send_len], " 818 "));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, conn.send_buf[0..conn.send_len], " 819 "));
    try ts.expectContains(conn.send_buf[0..conn.send_len], " a126 ");
    try ts.expectContains(conn.send_buf[0..conn.send_len], " e2ee.device.phone ");

    var status = irc_line.LineView{ .raw = "", .command = "E2EEKEY" };
    status.params[0] = "STATUS";
    status.param_count = 1;
    conn.send_len = 0;
    try server.handleE2eeKey(conn, &status);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "STATUS account=Alice devices=1");

    var device_list = irc_line.LineView{ .raw = "", .command = "E2EEKEY" };
    device_list.params[0] = "LIST";
    device_list.param_count = 1;
    conn.send_len = 0;
    try server.handleE2eeKey(conn, &device_list);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "DEVICE account=Alice id=phone alg=mls-x25519 key=abcd+/=");
    try ts.expectContains(conn.send_buf[0..conn.send_len], "END account=Alice devices=1");

    conn.send_len = 0;
    var clear = try irc_line.parseLine("PROP Alice CLEAR");
    try server.handleProp(id, conn, &clear);
    try ts.expectContains(conn.send_buf[0..conn.send_len], " 908 ");
    try std.testing.expectEqualStrings("ordinary", (try server.props.getProp(entity, "a000")).value);
    try std.testing.expectEqualStrings("ordinary", (try server.props.getProp(entity, "a126")).value);
    try std.testing.expectEqualStrings("mls-x25519:abcd+/=", (try server.props.getProp(entity, "e2ee.device.phone")).value);
}

test "DPROP1 reserved local PROP numerics and oper override remain fail closed" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const alice_id = try ts.addTestLocalClient(&server, "Alice", "Alice");
    const alice = server.connFor(alice_id).?;
    alice.ircx = true;

    var malformed = try irc_line.parseLine("PROP Alice SET E2EE.DEVICE. :garbage");
    try server.handleProp(alice_id, alice, &malformed);
    try ts.expectContains(alice.send_buf[0..alice.send_len], " 905 ");
    alice.send_len = 0;
    var bad_value = try irc_line.parseLine("PROP Alice SET e2ee.device.phone :not-a-device-value");
    try server.handleProp(alice_id, alice, &bad_value);
    try ts.expectContains(alice.send_buf[0..alice.send_len], " 906 ");
    alice.send_len = 0;
    var unavailable = try irc_line.parseLine("PROP Alice SET e2ee.device.phone :mls-x25519:abcd+/=");
    try server.handleProp(alice_id, alice, &unavailable);
    try ts.expectContains(alice.send_buf[0..alice.send_len], " 907 ");

    const bob_id = try ts.addTestLocalClient(&server, "Bob", "Bob");
    const bob = server.connFor(bob_id).?;
    bob.ircx = true;
    try ts.reconcileTestOper(&bob.session, oper_mod.OperPrivileges.initMany(&.{.oper_override}), "netadmin", "");
    _ = bob.session.setUmode(.override, true);
    var steal = try irc_line.parseLine("PROP Alice SET e2ee.device.phone :mls-x25519:abcd+/=");
    try server.handleProp(bob_id, bob, &steal);
    try ts.expectContains(bob.send_buf[0..bob.send_len], " 913 ");
    bob.send_len = 0;
    var erase = try irc_line.parseLine("PROP Alice SET e2ee.device.phone");
    try server.handleProp(bob_id, bob, &erase);
    try ts.expectContains(bob.send_buf[0..bob.send_len], " 913 ");
}

test "DPROP1 stale durable admission maps generic PROP to ERR_SECURITY 908" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "server-dprop-stale-numeric.wal");
    defer store.deinit();
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0xdc)), "dprop-server-stale-numeric.test");
    defer ident.deinit();
    var dprop = try durable_credential_props.State.init(alloc, .{ .local_origin_node = ident.shortId() });
    defer dprop.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachDurableCredentialProps(&dprop);

    var pk_buf: [entity_prop_event.pubkey_len]u8 = undefined;
    var sig_buf: [entity_prop_event.sig_len]u8 = undefined;
    const high = try ts.buildSignedEntityProp(
        &ident.sign_kp,
        .user,
        "alice",
        "e2ee.device.phone",
        "mls-x25519:existing+/=",
        "alice",
        std.math.maxInt(u64) - 1,
        true,
        &pk_buf,
        &sig_buf,
    );
    try std.testing.expect(services.commitLocalDurableDeviceFact(.{
        .present = high.present,
        .kind = high.kind,
        .origin_node = high.origin_node,
        .hlc = high.hlc,
        .entity = high.entity,
        .key = high.key,
        .value = high.value,
        .owner = high.owner,
        .origin_pubkey = high.origin_pubkey,
        .origin_sig = high.origin_sig,
    }) == .committed);

    var server = Server.init(alloc, .{ .host = "127.0.0.1", .port = 0, .account_services = &services, .node_identity = &ident }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try ts.addTestLocalClient(&server, "Alice", "Alice");
    const conn = server.connFor(id).?;
    conn.ircx = true;
    var set = try irc_line.parseLine("PROP Alice SET e2ee.device.phone :mls-x25519:new+/=");
    try server.handleProp(id, conn, &set);
    try ts.expectContains(conn.send_buf[0..conn.send_len], " 908 ");
    try std.testing.expect(server.entityPropClock(.user, "alice", "e2ee.device.phone") == null);
    try std.testing.expectError(error.PropMissing, server.props.getPropRaw(.{ .kind = .user, .id = "alice" }, "e2ee.device.phone"));
    try std.testing.expectEqualStrings("mls-x25519:existing+/=", dprop.get("alice", "e2ee.device.phone").?.value);
}

const RemotePropFailureVariant = enum {
    absent_entity,
    absent_key,
    replacement,
    delete,
};

/// Exercise the real server-owned allocator at every operation allocation
/// boundary.  A fresh Server, PROP store, and durable KT store are created for
/// every fail point; the failure is armed only after deterministic setup so a
/// failed boot cannot masquerade as a rejected remote fact.
fn runRemotePropFailureSweep(tmp: *std.testing.TmpDir, variant: RemotePropFailureVariant) !void {
    var applied = false;
    var saw_rejection = false;
    var fail_index: usize = 0;
    while (fail_index < 96) : (fail_index += 1) {
        var name_buf: [72]u8 = undefined;
        const wal_name = try std.fmt.bufPrint(&name_buf, "server-kt-atomic-{d}-{d}.wal", .{ @backingInt(variant), fail_index });
        var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, wal_name);
        defer store.deinit();
        var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
        defer kt.deinit();
        var services = services_mod.Services.init(&store, null);
        services.attachKeyTransparencyLog(&kt);
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        var server = Server.init(failing.allocator(), .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();

        if (variant != .absent_entity) {
            var seed = makeEntityPropChange(.user, "bob", "profile.atomic.phone", "seed-key", 100, 0xA);
            try std.testing.expect(server.applyRemoteEntityProp(&seed));
        }
        const before_len = kt.len();
        const before_root = kt.root();
        const before_clocks = server.entity_prop_clocks.count();
        const before_entities = server.props.entity_count;
        const before_clock = if (variant == .absent_entity)
            null
        else
            server.entityPropClock(.user, "bob", "profile.atomic.phone").?.*;
        const before_stamp = server.mesh_clock.last_stamp;
        const before_physical = server.mesh_clock.last_physical;

        // Arm the same allocator that constructed Server and its PROP store;
        // this gives a deterministic real failure in the remote operation.
        failing.fail_index = failing.alloc_index + fail_index;
        var fact = switch (variant) {
            .absent_entity => makeEntityPropChange(.user, "carol", "profile.atomic.phone", "new-entity-key", 200, 0xC),
            .absent_key => makeEntityPropChange(.user, "bob", "profile.atomic.tablet", "new-tablet-key", 200, 0xA),
            .replacement => makeEntityPropChange(.user, "bob", "profile.atomic.phone", "replaced-key", 200, 0xA),
            .delete => makeEntityPropChange(.user, "bob", "profile.atomic.phone", "", 200, 0xA),
        };
        if (variant == .delete) fact.present = false;
        applied = server.applyRemoteEntityProp(&fact);
        if (applied) break;
        saw_rejection = true;
        try std.testing.expect(!applied);
        try std.testing.expectEqual(before_len, kt.len());
        const after_root = kt.root();
        try std.testing.expectEqualSlices(u8, &before_root, &after_root);
        try std.testing.expectEqual(before_clocks, server.entity_prop_clocks.count());
        try std.testing.expectEqual(before_entities, server.props.entity_count);
        if (before_clock) |clock| {
            const after_clock = server.entityPropClock(.user, "bob", "profile.atomic.phone").?;
            try std.testing.expectEqual(clock.hlc, after_clock.hlc);
            try std.testing.expectEqual(clock.present, after_clock.present);
            try std.testing.expectEqual(clock.origin_node, after_clock.origin_node);
            try std.testing.expectEqualSlices(u8, clock.owner, after_clock.owner);
            try std.testing.expectEqualSlices(u8, clock.origin_pubkey, after_clock.origin_pubkey);
            try std.testing.expectEqualSlices(u8, clock.origin_sig, after_clock.origin_sig);
        } else {
            try std.testing.expect(server.entityPropClock(.user, "carol", "profile.atomic.phone") == null);
        }
        try std.testing.expectEqual(before_stamp, server.mesh_clock.last_stamp);
        try std.testing.expectEqual(before_physical, server.mesh_clock.last_physical);

        switch (variant) {
            .absent_entity => try std.testing.expectError(
                error.PropMissing,
                server.props.getProp(.{ .kind = .user, .id = "carol" }, "profile.atomic.phone"),
            ),
            .absent_key => {
                try std.testing.expectEqualStrings(
                    "seed-key",
                    (try server.props.getProp(.{ .kind = .user, .id = "bob" }, "profile.atomic.phone")).value,
                );
                try std.testing.expectError(
                    error.PropMissing,
                    server.props.getProp(.{ .kind = .user, .id = "bob" }, "profile.atomic.tablet"),
                );
            },
            .replacement, .delete => try std.testing.expectEqualStrings(
                "seed-key",
                (try server.props.getProp(.{ .kind = .user, .id = "bob" }, "profile.atomic.phone")).value,
            ),
        }
    }
    try std.testing.expect(saw_rejection);
    try std.testing.expect(applied);
}

test "KEYTRANS remote apply allocation failure leaves props clocks and log unchanged" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // A fresh allocator and server are used for every fail point.  The server
    // is constructed with that allocator (rather than swapping only one field
    // after construction), so both the PROP store and entity-clock staging see
    // the same deterministic failure boundary.
    try runRemotePropFailureSweep(&tmp, .absent_key);
}

test "KEYTRANS remote apply fresh server allocator is atomic for every prop mutation shape" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const variants = [_]RemotePropFailureVariant{ .absent_entity, .absent_key, .replacement, .delete };
    for (variants) |variant| try runRemotePropFailureSweep(&tmp, variant);
}

test "KEYTRANS remote ENTITY_PROP apply: prop-store allocation failure creating a brand-new entity leaves no stranded entity, props, clock, HLC, or log growth" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-kt-entity-oom.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    // "carol" has never appeared before: applying her first fact must either
    // create the entity AND its prop together, or create neither — never an
    // empty entity stranded by a later allocation failure (the defect this
    // repair closes: `setProp` could previously insert the outer entity row
    // and then fail inserting its first prop).
    const before_len = kt.len();
    const before_clocks = server.entity_prop_clocks.count();
    const before_entities = server.props.entity_count;
    const before_stamp = server.mesh_clock.last_stamp;
    const saved_props_allocator = server.props.allocator;
    var applied = false;
    var fail_index: usize = 0;
    while (fail_index < 64) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index });
        server.props.allocator = failing.allocator();
        var fact = makeEntityPropChange(.user, "carol", "profile.phone", "new-entity-value", 100, 0xC);
        applied = server.applyRemoteEntityProp(&fact);
        server.props.allocator = saved_props_allocator;
        if (!applied) {
            try std.testing.expectEqual(before_entities, server.props.entity_count);
            try std.testing.expectEqual(before_clocks, server.entity_prop_clocks.count());
            try std.testing.expectEqual(before_len, kt.len());
            try std.testing.expectEqual(before_stamp, server.mesh_clock.last_stamp);
            try std.testing.expectError(
                error.PropMissing,
                server.props.getProp(.{ .kind = .user, .id = "carol" }, "profile.phone"),
            );
            continue;
        }
        break;
    }
    try std.testing.expect(applied);
    try std.testing.expectEqual(before_entities + 1, server.props.entity_count);
    try std.testing.expectEqual(before_len, kt.len());
    try std.testing.expectEqualStrings(
        "new-entity-value",
        (try server.props.getProp(.{ .kind = .user, .id = "carol" }, "profile.phone")).value,
    );
}

test "KEYTRANS remote ENTITY_PROP apply: prop-store allocation failure inserting a new key into an existing entity leaves its existing prop, clock, HLC, and log unchanged" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-kt-key-oom.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    var seed = makeEntityPropChange(.user, "bob", "profile.phone", "seed-value", 100, 0xA);
    try std.testing.expect(server.applyRemoteEntityProp(&seed));
    const before_len = kt.len();
    const before_clocks = server.entity_prop_clocks.count();
    const before_entities = server.props.entity_count;
    const before_stamp = server.mesh_clock.last_stamp;
    const saved_props_allocator = server.props.allocator;
    var applied = false;
    var fail_index: usize = 0;
    while (fail_index < 64) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index });
        server.props.allocator = failing.allocator();
        var next = makeEntityPropChange(.user, "bob", "profile.tablet", "new-value", 200, 0xA);
        applied = server.applyRemoteEntityProp(&next);
        server.props.allocator = saved_props_allocator;
        if (!applied) {
            try std.testing.expectEqual(before_entities, server.props.entity_count);
            try std.testing.expectEqual(before_clocks, server.entity_prop_clocks.count());
            try std.testing.expectEqual(before_len, kt.len());
            try std.testing.expectEqual(before_stamp, server.mesh_clock.last_stamp);
            try std.testing.expectEqualStrings(
                "seed-value",
                (try server.props.getProp(.{ .kind = .user, .id = "bob" }, "profile.phone")).value,
            );
            try std.testing.expectError(
                error.PropMissing,
                server.props.getProp(.{ .kind = .user, .id = "bob" }, "profile.tablet"),
            );
            continue;
        }
        break;
    }
    try std.testing.expect(applied);
    try std.testing.expectEqual(before_len, kt.len());
    try std.testing.expectEqualStrings(
        "seed-value",
        (try server.props.getProp(.{ .kind = .user, .id = "bob" }, "profile.phone")).value,
    );
    try std.testing.expectEqualStrings(
        "new-value",
        (try server.props.getProp(.{ .kind = .user, .id = "bob" }, "profile.tablet")).value,
    );
}

test "KEYTRANS remote ENTITY_PROP apply: prop-store allocation failure replacing an existing value leaves the old value, clock, HLC, and log unchanged" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-kt-replace-oom.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    var seed = makeEntityPropChange(.user, "bob", "profile.phone", "seed-value", 100, 0xA);
    try std.testing.expect(server.applyRemoteEntityProp(&seed));
    const before_len = kt.len();
    const before_clocks = server.entity_prop_clocks.count();
    const before_entities = server.props.entity_count;
    const before_stamp = server.mesh_clock.last_stamp;
    const saved_props_allocator = server.props.allocator;
    var applied = false;
    var fail_index: usize = 0;
    while (fail_index < 16) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index });
        server.props.allocator = failing.allocator();
        var replace = makeEntityPropChange(.user, "bob", "profile.phone", "replaced-value", 200, 0xA);
        applied = server.applyRemoteEntityProp(&replace);
        server.props.allocator = saved_props_allocator;
        if (!applied) {
            try std.testing.expectEqual(before_entities, server.props.entity_count);
            try std.testing.expectEqual(before_clocks, server.entity_prop_clocks.count());
            try std.testing.expectEqual(before_len, kt.len());
            try std.testing.expectEqual(before_stamp, server.mesh_clock.last_stamp);
            try std.testing.expectEqualStrings(
                "seed-value",
                (try server.props.getProp(.{ .kind = .user, .id = "bob" }, "profile.phone")).value,
            );
            continue;
        }
        break;
    }
    try std.testing.expect(applied);
    try std.testing.expectEqualStrings(
        "replaced-value",
        (try server.props.getProp(.{ .kind = .user, .id = "bob" }, "profile.phone")).value,
    );
}

test "KEYTRANS remote ENTITY_PROP apply: clock-stage allocation failure on a delete fact leaves the prop, clock, HLC, and log unchanged" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-kt-delete-oom.wal");
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(std.testing.allocator);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .account_services = &services }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    // A tombstone never touches the prop-store allocator (`deleteProp` only
    // frees), so this exercises the OTHER fallible step: clock staging via
    // `server.allocator`. Before this repair, `observeRemotePropertyHlc` ran
    // BEFORE clock staging, so a staging failure here still left the HLC
    // watermark advanced; asserting it unchanged is the regression proof.
    var seed = makeEntityPropChange(.user, "bob", "profile.phone", "seed-value", 100, 0xA);
    try std.testing.expect(server.applyRemoteEntityProp(&seed));
    const before_len = kt.len();
    const before_clocks = server.entity_prop_clocks.count();
    const before_entities = server.props.entity_count;
    const before_stamp = server.mesh_clock.last_stamp;
    const saved_allocator = server.allocator;
    var applied = false;
    var fail_index: usize = 0;
    while (fail_index < 16) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index });
        server.allocator = failing.allocator();
        var tomb = makeEntityPropChange(.user, "bob", "profile.phone", "", 300, 0xA);
        tomb.present = false;
        applied = server.applyRemoteEntityProp(&tomb);
        server.allocator = saved_allocator;
        if (!applied) {
            try std.testing.expectEqual(before_entities, server.props.entity_count);
            try std.testing.expectEqual(before_clocks, server.entity_prop_clocks.count());
            try std.testing.expectEqual(before_len, kt.len());
            try std.testing.expectEqual(before_stamp, server.mesh_clock.last_stamp);
            try std.testing.expectEqualStrings(
                "seed-value",
                (try server.props.getProp(.{ .kind = .user, .id = "bob" }, "profile.phone")).value,
            );
            continue;
        }
        break;
    }
    try std.testing.expect(applied);
    try std.testing.expectError(
        error.PropMissing,
        server.props.getProp(.{ .kind = .user, .id = "bob" }, "profile.phone"),
    );
}

test "E2EEKEY advertises account device keys through user props" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try ts.addTestLocalClient(&server, "kain", "kain");
    const conn = server.connFor(id).?;

    var add = irc_line.LineView{ .raw = "", .command = "E2EEKEY" };
    add.params[0] = "ADD";
    add.params[1] = "phone";
    add.params[2] = "mls-x25519";
    add.params[3] = "abcd+/=";
    add.param_count = 4;
    conn.send_len = 0;
    try server.handleE2eeKey(conn, &add);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL E2EEKEY DURABLE_UNAVAILABLE");

    const entity = ircx_prop_store.Entity{ .kind = .user, .id = "kain" };
    try std.testing.expectError(error.PropMissing, server.props.getProp(entity, "e2ee.device.phone"));

    var list_lv = irc_line.LineView{ .raw = "", .command = "E2EEKEY" };
    list_lv.params[0] = "LIST";
    list_lv.param_count = 1;
    conn.send_len = 0;
    try server.handleE2eeKey(conn, &list_lv);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "E2EEKEY END account=kain devices=0");

    var del = irc_line.LineView{ .raw = "", .command = "E2EEKEY" };
    del.params[0] = "DEL";
    del.params[1] = "phone";
    del.param_count = 2;
    conn.send_len = 0;
    try server.handleE2eeKey(conn, &del);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL E2EEKEY DURABLE_UNAVAILABLE");
    try std.testing.expectError(error.PropMissing, server.props.getProp(entity, "e2ee.device.phone"));
}

fn testOgc1Advertisement() !struct {
    encoded: [136]u8,
    device_id: [27]u8,
} {
    const directory = @import("../../proto/e2ee_device_directory.zig");
    comptime {
        if (directory.encoded_len != 136 or directory.device_id_len != 27)
            @compileError("OGC1 advertisement test vector sizes drifted");
    }
    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(
        @as([Ed25519.KeyPair.seed_length]u8, @splat(0x5a)),
    );
    const odd1 = directory.fromParts(
        kp.public_key.toBytes(),
        std.crypto.ecc.P256.basePoint.toUncompressedSec1(),
    ) orelse return error.TestUnexpectedResult;
    var encoded: [directory.encoded_len]u8 = undefined;
    _ = directory.encodeCanonical(odd1, &encoded);
    var device_id: [directory.device_id_len]u8 = undefined;
    _ = directory.deviceId(odd1, &device_id);
    return .{ .encoded = encoded, .device_id = device_id };
}

test "E2EEKEY ADD accepts onyx-ogc1-v1 only with the derived device id" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const directory = @import("../../proto/e2ee_device_directory.zig");
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try ts.addTestLocalClient(&server, "kain", "kain");
    const conn = server.connFor(id).?;
    const advertisement = try testOgc1Advertisement();

    var mismatched = irc_line.LineView{ .raw = "", .command = "E2EEKEY" };
    mismatched.params[0] = "ADD";
    mismatched.params[1] = "phone";
    mismatched.params[2] = directory.stored_algorithm;
    mismatched.params[3] = &advertisement.encoded;
    mismatched.param_count = 4;
    conn.send_len = 0;
    try server.handleE2eeKey(conn, &mismatched);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL E2EEKEY BAD_DEVICE");

    var malformed = mismatched;
    malformed.params[1] = &advertisement.device_id;
    malformed.params[3] = "abcd+/=";
    conn.send_len = 0;
    try server.handleE2eeKey(conn, &malformed);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL E2EEKEY BAD_KEY");

    var add = mismatched;
    add.params[1] = &advertisement.device_id;
    add.params[3] = &advertisement.encoded;
    conn.send_len = 0;
    try server.handleE2eeKey(conn, &add);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL E2EEKEY DURABLE_UNAVAILABLE");

    var key_buf: [e2ee_policy.device_prop_prefix.len + e2ee_policy.max_device_id_len]u8 = undefined;
    const key = e2ee_policy.devicePropKey(&advertisement.device_id, &key_buf).?;
    const entity = ircx_prop_store.Entity{ .kind = .user, .id = "kain" };
    try std.testing.expectError(error.PropMissing, server.props.getProp(entity, key));
}

test "DPROP1 E2EEKEY mixed-case ODD1 commits folded PROP lists and restores" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    const dprop_boot = @import("../durable_credential_props_boot.zig");
    const directory = @import("../../proto/e2ee_device_directory.zig");
    const wal_name = "server-dprop-odd1-folded-restart.wal";
    const folded_id = "ogc1-mpeycfzdqv8bz2wubf_ukd";
    const folded_key = "e2ee.device." ++ folded_id;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0xe1)), "dprop-odd1-folded.test");
    defer ident.deinit();
    const origin = ident.shortId();
    const advertisement = try testOgc1Advertisement();

    {
        var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, wal_name);
        defer store.deinit();
        var dprop = try dprop_boot.load(alloc, &store, origin);
        defer dprop.deinit();
        var services = services_mod.Services.init(&store, null);
        services.attachDurableCredentialProps(&dprop);
        var server = Server.init(alloc, .{
            .host = "127.0.0.1",
            .port = 0,
            .account_services = &services,
            .node_identity = &ident,
            .durable_device_boot = .{ .authoritative = .{
                .state = &dprop,
                .local_origin_node = origin,
            } },
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        const id = try ts.addTestLocalClient(&server, "Alice", "alice");
        const conn = server.connFor(id).?;
        var add = irc_line.LineView{ .raw = "", .command = "E2EEKEY" };
        add.params[0] = "ADD";
        add.params[1] = &advertisement.device_id;
        add.params[2] = directory.stored_algorithm;
        add.params[3] = &advertisement.encoded;
        add.param_count = 4;
        var unrelated = add;
        unrelated.params[1] = "ogc1-aaaaaaaaaaaaaaaaaaaaaa";
        try server.handleE2eeKey(conn, &unrelated);
        try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL E2EEKEY BAD_DEVICE");
        try std.testing.expectEqual(@as(usize, 0), dprop.count());
        conn.send_len = 0;
        try server.handleE2eeKey(conn, &add);
        try ts.expectContains(conn.send_buf[0..conn.send_len], "E2EEKEY ADDED id=ogc1-MPEyCFzdqv8BZ2wUbf_uKD alg=onyx-ogc1-v1");
        try std.testing.expectEqual(@as(usize, 1), dprop.count());
        try std.testing.expect(dprop.get("alice", folded_key) != null);
        const live = try server.props.getPropRaw(.{ .kind = .user, .id = "alice" }, folded_key);
        try std.testing.expectEqualStrings(directory.stored_algorithm ++ ":" ++ directory.kat_wire.*, live.value);

        var list_cmd = irc_line.LineView{ .raw = "", .command = "E2EEKEY" };
        list_cmd.params[0] = "LIST";
        list_cmd.param_count = 1;
        conn.send_len = 0;
        try server.handleE2eeKey(conn, &list_cmd);
        try ts.expectContains(conn.send_buf[0..conn.send_len], "E2EEKEY DEVICE account=alice id=" ++ folded_id ++ " alg=onyx-ogc1-v1");
        try ts.expectContains(conn.send_buf[0..conn.send_len], "E2EEKEY END account=alice devices=1");
    }

    {
        var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, wal_name);
        defer store.deinit();
        var dprop = try dprop_boot.load(alloc, &store, origin);
        defer dprop.deinit();
        try std.testing.expectEqual(@as(usize, 1), dprop.count());
        var services = services_mod.Services.init(&store, null);
        services.attachDurableCredentialProps(&dprop);
        var server = Server.init(alloc, .{
            .host = "127.0.0.1",
            .port = 0,
            .account_services = &services,
            .node_identity = &ident,
            .durable_device_boot = .{ .authoritative = .{
                .state = &dprop,
                .local_origin_node = origin,
            } },
        }) catch |err| switch (err) {
            error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
            else => return err,
        };
        defer server.deinit();
        const live = try server.props.getPropRaw(.{ .kind = .user, .id = "alice" }, folded_key);
        try std.testing.expectEqualStrings(directory.stored_algorithm ++ ":" ++ directory.kat_wire.*, live.value);
        const id = try ts.addTestLocalClient(&server, "Alice", "alice");
        const conn = server.connFor(id).?;
        var list_cmd = irc_line.LineView{ .raw = "", .command = "E2EEKEY" };
        list_cmd.params[0] = "LIST";
        list_cmd.param_count = 1;
        try server.handleE2eeKey(conn, &list_cmd);
        try ts.expectContains(conn.send_buf[0..conn.send_len], "E2EEKEY DEVICE account=alice id=" ++ folded_id ++ " alg=onyx-ogc1-v1");
        try ts.expectContains(conn.send_buf[0..conn.send_len], "E2EEKEY END account=alice devices=1");
    }
}

test "E2EEKEY and IDENTITY live mutations append verifiable key transparency events" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(
        alloc,
        std.testing.io,
        tmp.dir,
        "server-external-keytrans.wal",
    );
    defer store.deinit();
    var kt = key_transparency.KeyTransparencyLog.init(alloc);
    defer kt.deinit();
    var services = services_mod.Services.init(&store, null);
    services.attachKeyTransparencyLog(&kt);
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0xd4)), "dprop-server-keytrans.test");
    defer ident.deinit();
    var dprop = try durable_credential_props.State.init(alloc, .{ .local_origin_node = ident.shortId() });
    defer dprop.deinit();
    services.attachDurableCredentialProps(&dprop);
    const event_time_ms: i64 = 1_700_000_123_000;
    var sim_time = reactor_mod.SimReactor.init(event_time_ms);

    var server = Server.init(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .reactor = sim_time.reactor(),
        .node_identity = &ident,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    try std.testing.expectEqual(event_time_ms, server.keyTransparencyTimestampMs());

    const id = try ts.addTestLocalClient(&server, "Alice", "Alice");
    const conn = server.connFor(id).?;
    var e2ee_add = irc_line.LineView{ .raw = "", .command = "E2EEKEY" };
    e2ee_add.params[0] = "ADD";
    e2ee_add.params[1] = "phone";
    e2ee_add.params[2] = "mls-x25519";
    e2ee_add.params[3] = "abcd+/=";
    e2ee_add.param_count = 4;
    try server.handleE2eeKey(conn, &e2ee_add);
    try std.testing.expectEqual(@as(usize, 1), kt.len());

    // A rejected property mutation never fabricates a transparency append.
    var bad_e2ee = e2ee_add;
    bad_e2ee.params[1] = "bad device";
    try server.handleE2eeKey(conn, &bad_e2ee);
    try std.testing.expectEqual(@as(usize, 1), kt.len());

    var e2ee_del = irc_line.LineView{ .raw = "", .command = "E2EEKEY" };
    e2ee_del.params[0] = "DEL";
    e2ee_del.params[1] = "phone";
    e2ee_del.param_count = 2;
    try server.handleE2eeKey(conn, &e2ee_del);
    try std.testing.expectEqual(@as(usize, 2), kt.len());
    // A missing-row delete is still a durable tombstone with a fresh HLC.
    try server.handleE2eeKey(conn, &e2ee_del);
    try std.testing.expectEqual(@as(usize, 3), kt.len());

    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(
        @as([Ed25519.KeyPair.seed_length]u8, @splat(0x79)),
    );
    const identity_public = kp.public_key.toBytes();
    const public_hex = std.fmt.bytesToHex(identity_public, .lower);
    var transcript_buf: [account_identity.max_transcript_len]u8 = undefined;
    const transcript = account_identity.transcript(
        "Alice",
        "primary",
        identity_public,
        &transcript_buf,
    ).?;
    const signature = try kp.sign(transcript, null);
    const sig_hex = std.fmt.bytesToHex(signature.toBytes(), .lower);

    var identity_add = irc_line.LineView{ .raw = "", .command = "IDENTITY" };
    identity_add.params[0] = "ADD";
    identity_add.params[1] = "primary";
    identity_add.params[2] = &public_hex;
    identity_add.params[3] = &sig_hex;
    identity_add.param_count = 4;
    try server.handleIdentity(conn, &identity_add);
    try std.testing.expectEqual(@as(usize, 4), kt.len());

    var identity_del = irc_line.LineView{ .raw = "", .command = "IDENTITY" };
    identity_del.params[0] = "DEL";
    identity_del.params[1] = "primary";
    identity_del.param_count = 2;
    try server.handleIdentity(conn, &identity_del);
    try std.testing.expectEqual(@as(usize, 5), kt.len());

    const bind_e2ee = try kt.eventAt(0);
    try std.testing.expectEqual(key_transparency.Action.bind, bind_e2ee.action);
    try std.testing.expectEqual(key_transparency.CredentialKind.e2ee_device, bind_e2ee.kind);
    const del_e2ee = try kt.eventAt(1);
    try std.testing.expectEqual(key_transparency.Action.delete, del_e2ee.action);
    const bind_id = try kt.eventAt(3);
    try std.testing.expectEqual(key_transparency.CredentialKind.identity, bind_id.kind);
    try std.testing.expectEqualSlices(u8, &key_transparency.factObservationHash(.{
        .account = "alice",
        .kind = .identity,
        .action = .bind,
        .key_id = "primary",
        .hlc = @intCast(bind_id.timestamp_ms),
        .origin_node = server.localPropOriginNode(),
        .origin_pubkey = "",
    }, &identity_public), &bind_id.key_hash);
    const del_id = try kt.eventAt(4);
    try std.testing.expectEqual(key_transparency.Action.delete, del_id.action);

    const root = kt.root();
    for (0..kt.len()) |position| {
        const owned = try kt.eventAt(position);
        var proof = try kt.proof(position);
        defer proof.deinit(alloc);
        try std.testing.expect(key_transparency.verifyInclusion(
            root,
            owned.asEvent(),
            proof,
            position,
            kt.len(),
        ));
    }
}

test "E2EEGROUP cap-exhausted login and late negotiation fail explicitly before membership" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .session_max_per_account = 1,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const owner_id = try ts.addTestLocalClient(&server, "Owner", "shared");
    _ = try server.world.join("#secure", worldIdFromClient(owner_id));
    try std.testing.expect(server.sessions.containsClient("shared", ts.monitorIdFromClient(owner_id)));

    // Model normal pre-registration capability negotiation followed by account
    // login. The sole account slot remains attached to Owner, so the login must
    // fail the E2EE eligibility boundary before autojoin can run.
    const login_id = try ts.addTestLocalClient(&server, "LoginExtra", null);
    const login_extra = server.connFor(login_id).?;
    login_extra.session.addCap(.standard_replies);
    login_extra.session.addCap(.onyx_e2ee);
    try server.finishLogin(login_extra, "shared");
    try std.testing.expect(login_extra.closing);
    try std.testing.expectEqualStrings("E2EE reusable session unavailable", login_extra.close_reason);
    try ts.expectContains(
        login_extra.send_buf[0..login_extra.send_len],
        "FAIL E2EEGROUP SESSION_UNAVAILABLE :onyx/e2ee requires an available reusable session",
    );
    try std.testing.expect(!server.sessions.containsClient("shared", ts.monitorIdFromClient(login_id)));
    try std.testing.expect(!server.world.isMember("#secure", worldIdFromClient(login_id)));

    // CAP is also legal after registration. A legacy/untracked logged-in socket
    // may request onyx/e2ee there, but it is closed explicitly instead of being
    // silently omitted from encrypted fan-out.
    const cap_id = try ts.addTestLocalClient(&server, "CapExtra", "shared");
    const cap_extra = server.connFor(cap_id).?;
    cap_extra.session.registration.registered = true;
    cap_extra.session.addCap(.standard_replies);
    try std.testing.expect(!cap_extra.session.hasCap(.onyx_e2ee));
    try std.testing.expect(!server.sessions.containsClient("shared", ts.monitorIdFromClient(cap_id)));
    try server.processLiveLine(cap_id, cap_extra, "CAP REQ :onyx/e2ee");
    try std.testing.expect(cap_extra.session.hasCap(.onyx_e2ee));
    try std.testing.expect(cap_extra.closing);
    try ts.expectContains(
        cap_extra.send_buf[0..cap_extra.send_len],
        "FAIL E2EEGROUP SESSION_UNAVAILABLE :onyx/e2ee requires an available reusable session",
    );
    try std.testing.expect(!server.world.isMember("#secure", worldIdFromClient(cap_id)));
}

test "E2EEGROUP guest CAP REQ onyx/e2ee after registration stays open" {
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

    // True unauthenticated guest: registered, no account, no reusable SessionStore
    // row. Best-effort delivery permits onyx/e2ee without SESSION_UNAVAILABLE.
    const guest_id = try ts.addTestLocalClient(&server, "GuestE2ee", null);
    const guest = server.connFor(guest_id).?;
    guest.session.registration.registered = true;
    guest.session.addCap(.standard_replies);
    try std.testing.expect(guest.session.account() == null);
    try std.testing.expect(!guest.session.hasCap(.onyx_e2ee));
    try std.testing.expect(!server.attachmentHasReusableSession(guest_id));
    try server.processLiveLine(guest_id, guest, "CAP REQ :onyx/e2ee");
    try std.testing.expect(guest.session.hasCap(.onyx_e2ee));
    try std.testing.expect(!guest.closing);
    try std.testing.expect(std.mem.indexOf(u8, guest.send_buf[0..guest.send_len], "SESSION_UNAVAILABLE") == null);
    try std.testing.expect(std.mem.indexOf(u8, guest.send_buf[0..guest.send_len], "E2EEGROUP") == null);
}

test "E2EEGROUP local handler renders exact capable-member and targeted Welcome lines" {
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

    const sender_id = try ts.addTestLocalClient(&server, "Alice", "alice");
    const bob_id = try ts.addTestLocalClient(&server, "Bob", "bob");
    const bob_phone_id = try ts.addTestLocalClient(&server, "BobPhone", "bob");
    const old_id = try ts.addTestLocalClient(&server, "Old", "old");
    const outsider_id = try ts.addTestLocalClient(&server, "Outside", "outside");
    const sender = server.connFor(sender_id).?;
    const bob = server.connFor(bob_id).?;
    const bob_phone = server.connFor(bob_phone_id).?;
    const old = server.connFor(old_id).?;
    const outsider = server.connFor(outsider_id).?;

    for ([_]*ConnState{ sender, bob, bob_phone, old, outsider }) |conn| conn.ircx = true;
    for ([_]*ConnState{ sender, bob, bob_phone, outsider }) |conn| conn.session.addCap(.onyx_e2ee);
    _ = try server.world.join("#secure", worldIdFromClient(sender_id));
    _ = try server.world.join("#secure", worldIdFromClient(bob_id));
    _ = try server.world.join("#secure", worldIdFromClient(bob_phone_id));
    _ = try server.world.join("#secure", worldIdFromClient(old_id));
    try ts.enrollTestE2eeDevice(&server, "alice", "phone");
    try ts.enrollTestE2eeDevice(&server, "bob", "tablet");

    var key_package = try irc_line.parseLine("E2EEGROUP #secure key-package phone :AQIDBA");
    try server.handleE2eeGroup(sender, &key_package);
    const expected_key = ":Alice!alice@localhost E2EE.KEYPACKAGE #secure alice phone :AQIDBA\r\n";
    try ts.expectContains(sender.send_buf[0..sender.send_len], expected_key);
    try ts.expectContains(bob.send_buf[0..bob.send_len], expected_key);
    try ts.expectContains(bob_phone.send_buf[0..bob_phone.send_len], expected_key);
    try std.testing.expectEqual(@as(usize, 0), old.send_len);
    try std.testing.expectEqual(@as(usize, 0), outsider.send_len);

    sender.send_len = 0;
    sender.send_offset = 0;
    bob.send_len = 0;
    bob.send_offset = 0;
    bob_phone.send_len = 0;
    bob_phone.send_offset = 0;
    var commit = try irc_line.parseLine("E2EEGROUP #secure commit phone :b3BhcXVl");
    try server.handleE2eeGroup(sender, &commit);
    const expected_commit = ":Alice!alice@localhost E2EE.COMMIT #secure alice phone :b3BhcXVl\r\n";
    try ts.expectContains(sender.send_buf[0..sender.send_len], expected_commit);
    try ts.expectContains(bob.send_buf[0..bob.send_len], expected_commit);
    try ts.expectContains(bob_phone.send_buf[0..bob_phone.send_len], expected_commit);

    sender.send_len = 0;
    sender.send_offset = 0;
    bob.send_len = 0;
    bob.send_offset = 0;
    bob_phone.send_len = 0;
    bob_phone.send_offset = 0;
    // Wire account spelling is preserved for clients, while the route-first
    // SessionStore lookup must use the canonical lowercase key stored at login.
    var welcome = try irc_line.parseLine("E2EEGROUP #secure welcome phone Bob tablet :d2VsY29tZQ");
    try server.handleE2eeGroup(sender, &welcome);
    const expected_welcome = ":Alice!alice@localhost E2EE.WELCOME #secure alice phone Bob tablet :d2VsY29tZQ\r\n";
    try std.testing.expectEqual(@as(usize, 0), sender.send_len);
    try ts.expectContains(bob.send_buf[0..bob.send_len], expected_welcome);
    try ts.expectContains(bob_phone.send_buf[0..bob_phone.send_len], expected_welcome);
    try std.testing.expectEqual(@as(usize, 0), old.send_len);
    try std.testing.expectEqual(@as(usize, 0), outsider.send_len);
}

test "E2EEGROUP local handler fails closed and accepts the full payload bound" {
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

    const sender_id = try ts.addTestLocalClient(&server, "Alice", "alice");
    const target_id = try ts.addTestLocalClient(&server, "Bob", "bob");
    const off_channel_id = try ts.addTestLocalClient(&server, "Carol", "carol");
    const guest_id = try ts.addTestLocalClient(&server, "Guest", null);
    const no_cap_id = try ts.addTestLocalClient(&server, "NoCap", "nocap");
    const no_ircx_id = try ts.addTestLocalClient(&server, "NoIrcx", "noircx");
    const outsider_id = try ts.addTestLocalClient(&server, "Outside", "outside");
    const sender = server.connFor(sender_id).?;
    const target = server.connFor(target_id).?;
    const off_channel = server.connFor(off_channel_id).?;
    const guest = server.connFor(guest_id).?;
    const no_cap = server.connFor(no_cap_id).?;
    const no_ircx = server.connFor(no_ircx_id).?;
    const outsider = server.connFor(outsider_id).?;
    for ([_]*ConnState{ sender, target, off_channel, guest, outsider }) |conn| {
        conn.ircx = true;
        conn.session.addCap(.onyx_e2ee);
    }
    no_cap.ircx = true;
    no_ircx.session.addCap(.onyx_e2ee);
    _ = try server.world.join("#secure", worldIdFromClient(sender_id));
    _ = try server.world.join("#secure", worldIdFromClient(target_id));
    _ = try server.world.join("#secure", worldIdFromClient(guest_id));
    _ = try server.world.join("#secure", worldIdFromClient(no_cap_id));
    _ = try server.world.join("#secure", worldIdFromClient(no_ircx_id));
    try ts.enrollTestE2eeDevice(&server, "alice", "phone");
    try ts.enrollTestE2eeDevice(&server, "bob", "tablet");
    try ts.enrollTestE2eeDevice(&server, "carol", "laptop");

    var malformed = try irc_line.parseLine("E2EEGROUP #secure commit phone :not+base64url");
    try server.handleE2eeGroup(sender, &malformed);
    try ts.expectContains(sender.send_buf[0..sender.send_len], "FAIL E2EEGROUP BAD_PAYLOAD");
    try std.testing.expectEqual(@as(usize, 0), target.send_len);

    sender.send_len = 0;
    sender.send_offset = 0;
    var unowned = try irc_line.parseLine("E2EEGROUP #secure commit missing :AQIDBA");
    try server.handleE2eeGroup(sender, &unowned);
    try ts.expectContains(sender.send_buf[0..sender.send_len], "FAIL E2EEGROUP DEVICE_NOT_OWNED");
    try std.testing.expectEqual(@as(usize, 0), target.send_len);

    sender.send_len = 0;
    sender.send_offset = 0;
    var no_target_device = try irc_line.parseLine("E2EEGROUP #secure welcome phone bob missing :AQIDBA");
    try server.handleE2eeGroup(sender, &no_target_device);
    try ts.expectContains(sender.send_buf[0..sender.send_len], "FAIL E2EEGROUP TARGET_UNAVAILABLE");
    try std.testing.expectEqual(@as(usize, 0), target.send_len);

    sender.send_len = 0;
    sender.send_offset = 0;
    var off_channel_target = try irc_line.parseLine("E2EEGROUP #secure welcome phone carol laptop :AQIDBA");
    try server.handleE2eeGroup(sender, &off_channel_target);
    try ts.expectContains(sender.send_buf[0..sender.send_len], "FAIL E2EEGROUP TARGET_UNAVAILABLE");
    try std.testing.expectEqual(@as(usize, 0), off_channel.send_len);

    var guest_line = try irc_line.parseLine("E2EEGROUP #secure commit phone :AQIDBA");
    try server.handleE2eeGroup(guest, &guest_line);
    try ts.expectContains(guest.send_buf[0..guest.send_len], "FAIL E2EEGROUP NOT_LOGGED_IN");

    var no_cap_line = try irc_line.parseLine("E2EEGROUP #secure commit phone :AQIDBA");
    try server.handleE2eeGroup(no_cap, &no_cap_line);
    try ts.expectContains(no_cap.send_buf[0..no_cap.send_len], "FAIL E2EEGROUP CAP_REQUIRED");

    var no_ircx_line = try irc_line.parseLine("E2EEGROUP #secure commit phone :AQIDBA");
    try server.handleE2eeGroup(no_ircx, &no_ircx_line);
    try ts.expectContains(no_ircx.send_buf[0..no_ircx.send_len], "FAIL E2EEGROUP IRCX_REQUIRED");

    var outsider_line = try irc_line.parseLine("E2EEGROUP #secure commit phone :AQIDBA");
    try server.handleE2eeGroup(outsider, &outsider_line);
    try ts.expectContains(outsider.send_buf[0..outsider.send_len], "FAIL E2EEGROUP NOT_ON_CHANNEL");

    var max_payload: [e2ee_group_control.max_payload_len]u8 = @splat('A');
    var max_line = irc_line.LineView{ .raw = "", .command = "E2EEGROUP" };
    max_line.params[0] = "#secure";
    max_line.params[1] = "commit";
    max_line.params[2] = "phone";
    max_line.params[3] = &max_payload;
    max_line.param_count = 4;
    sender.send_len = 0;
    sender.send_offset = 0;
    target.send_len = 0;
    target.send_offset = 0;
    try server.handleE2eeGroup(sender, &max_line);
    var expected_buf: [e2ee_group_max_line_bytes]u8 = undefined;
    const expected = try std.fmt.bufPrint(
        &expected_buf,
        ":Alice!alice@localhost E2EE.COMMIT #secure alice phone :{s}\r\n",
        .{&max_payload},
    );
    try std.testing.expectEqualSlices(u8, expected, target.send_buf[0..target.send_len]);
}

test "E2EEGROUP live operator quiesce is privileged observable non-mutating and reversible" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer ts.setCurrentReactor(null);

    // Exercise the registered command path with the accounts feature actually
    // available. A nil services pointer intentionally disables that registry
    // feature, which would test its generic 421 gate instead of the E2EEGROUP
    // authoring barrier below.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(alloc, std.testing.io, tmp.dir, "e2ee-group-quiesce.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);

    var pair = try ts.SessionReplayTestPair.initWithSeeds(alloc, 0xa1, 0xa2);
    defer pair.deinit();
    pair.a.clearOutbound();
    pair.b.clearOutbound();

    var server = Server.init(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_id = pair.ida.shortId(),
        .node_identity = &pair.ida,
        .crypto_io = std.testing.io,
        .mesh_connect = &.{"peer.test:7777"},
        .e2ee_group_authoring_enabled = false,
        .account_services = &services,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    ts.setCurrentReactor(&server.reactors[0]);

    const peer_id = try server.rx().clients.alloc(ConnState.init(-1));
    const peer_conn = server.rx().clients.get(peer_id).?;
    peer_conn.overflow_allocator = alloc;
    peer_conn.token = try ts.tokenFromId(peer_id);
    peer_conn.send_armed = true;
    peer_conn.sendq_cap = ts.default_sendq_cap;
    peer_conn.s2s_secured = &pair.a;
    defer {
        peer_conn.s2s_secured = null;
        _ = server.rx().clients.free(peer_id);
    }

    const oper_id = try ts.addTestLocalClient(&server, "Oper", "oper");
    const sender_id = try ts.addTestLocalClient(&server, "Alice", "alice");
    const target_id = try ts.addTestLocalClient(&server, "Bob", "bob");
    const oper = server.connFor(oper_id).?;
    const sender = server.connFor(sender_id).?;
    const target = server.connFor(target_id).?;
    for ([_]*ConnState{ oper, sender, target }) |conn|
        conn.session.registration.registered = true;
    try ts.reconcileTestOper(&oper.session, oper_mod.OperPrivileges.full, "netadmin", "Network Admin");
    oper.session.addCap(.standard_replies);
    sender.ircx = true;
    sender.session.addCap(.standard_replies);
    sender.session.addCap(.onyx_e2ee);
    target.session.addCap(.onyx_e2ee);
    _ = try server.world.join("#secure", worldIdFromClient(sender_id));
    _ = try server.world.join("#secure", worldIdFromClient(target_id));
    try ts.enrollTestE2eeDevice(&server, "alice", "phone");

    // The same live command path used by clients enforces privilege before
    // touching the process-local activation barrier.
    try server.processLiveLine(sender_id, sender, "E2EEGROUP ON");
    try ts.expectContains(sender.send_buf[0..sender.send_len], " 481 Alice E2EEGROUP ");
    try std.testing.expect(!server.e2ee_group_local_authoring_enabled.load(.acquire));
    ts.resetTestSendQ(sender);

    try server.processLiveLine(oper_id, oper, "E2EEGROUP STATUS");
    try ts.expectContains(
        oper.send_buf[0..oper.send_len],
        "E2EEGROUP STATUS local_authoring=OFF quiesced=1 current_peers=1 required_peers=1 activation_ready=1 custody=0 receipts=0 pending=0",
    );
    ts.resetTestSendQ(oper);

    // The startup config keeps a cold successor quiesced. Even an operator
    // cannot release that barrier while its configured peer is missing.
    peer_conn.s2s_secured = null;
    try server.processLiveLine(oper_id, oper, "E2EEGROUP ON");
    try ts.expectContains(oper.send_buf[0..oper.send_len], "FAIL E2EEGROUP PEERS_NOT_CURRENT");
    try ts.expectContains(oper.send_buf[0..oper.send_len], "current-capable peers=0 required peers=1");
    try std.testing.expect(!server.e2ee_group_local_authoring_enabled.load(.acquire));
    ts.resetTestSendQ(oper);

    // Inbound-only mesh (S2S listen / trust without dial targets and without a
    // live peer) must also fail closed: 0/0 readiness would let ON succeed
    // while the dual-node peer is still pre-v2 or absent.
    const prior_mesh_connect = server.config.mesh_connect;
    server.config.mesh_connect = &.{};
    server.config.s2s_port = 6697;
    try server.processLiveLine(oper_id, oper, "E2EEGROUP ON");
    try ts.expectContains(oper.send_buf[0..oper.send_len], "FAIL E2EEGROUP PEERS_NOT_CURRENT");
    try ts.expectContains(oper.send_buf[0..oper.send_len], "current-capable peers=0 required peers=1");
    try std.testing.expect(!server.e2ee_group_local_authoring_enabled.load(.acquire));
    const inbound_only = server.e2eeGroupOperationalState();
    try std.testing.expectEqual(@as(usize, 0), inbound_only.current_peers);
    try std.testing.expectEqual(@as(usize, 1), inbound_only.required_peers);
    try std.testing.expect(!inbound_only.activationReady());
    ts.resetTestSendQ(oper);
    server.config.mesh_connect = prior_mesh_connect;
    server.config.s2s_port = 0;
    peer_conn.s2s_secured = &pair.a;

    // An established secured transport is still ineligible until the exact
    // E2EEGROUP current-capability bit is present.
    if (pair.a.inner) |inner| {
        inner.peer.peer_supports_e2ee_group_current = false;
    } else return error.TestUnexpectedResult;
    try server.processLiveLine(oper_id, oper, "E2EEGROUP ON");
    try ts.expectContains(oper.send_buf[0..oper.send_len], "FAIL E2EEGROUP PEERS_NOT_CURRENT");
    try ts.expectContains(oper.send_buf[0..oper.send_len], "current-capable peers=0 required peers=1");
    try std.testing.expect(!server.e2ee_group_local_authoring_enabled.load(.acquire));
    ts.resetTestSendQ(oper);
    pair.a.inner.?.peer.peer_supports_e2ee_group_current = true;

    // Non-operator STATUS never discloses count gauges (privilege before read).
    ts.resetTestSendQ(sender);
    try server.processLiveLine(sender_id, sender, "E2EEGROUP STATUS");
    try ts.expectContains(sender.send_buf[0..sender.send_len], " 481 Alice E2EEGROUP ");
    try std.testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "custody=") == null);
    try std.testing.expect(std.mem.indexOf(u8, sender.send_buf[0..sender.send_len], "local_authoring=") == null);
    ts.resetTestSendQ(sender);

    // OFF never depends on peer readiness and is idempotent.
    try server.processLiveLine(oper_id, oper, "E2EEGROUP OFF");
    try ts.expectContains(oper.send_buf[0..oper.send_len], "local_authoring=OFF quiesced=1");
    try std.testing.expect(!server.e2ee_group_local_authoring_enabled.load(.acquire));
    ts.resetTestSendQ(oper);

    const Seed = struct {
        fn admit(
            srv: *Server,
            identity: *const node_identity.NodeIdentity,
            hlc: u64,
            peers: []const u64,
            ingress_peer: ?u64,
        ) !e2ee_group_relay.RelayId {
            var origin_pubkey: [e2ee_group_relay.pubkey_len]u8 = undefined;
            var origin_sig: [e2ee_group_relay.sig_len]u8 = undefined;
            var record = e2ee_group_relay.RelayRecord{
                .kind = .commit,
                .channel = "#seed",
                .source_prefix = "Seed!seed@local",
                .account = "seed",
                .from_device = "device",
                .payload = "AQIDBA",
                .origin_node = identity.shortId(),
                .hlc = hlc,
            };
            try e2ee_group_relay.stampOrigin(
                srv.allocator,
                &record,
                &identity.sign_kp,
                &origin_pubkey,
                &origin_sig,
            );
            const wire = try e2ee_group_relay.encode(srv.allocator, record);
            defer srv.allocator.free(wire);
            const verified = switch (try srv.e2ee_group_mesh_authority.verifyRecord(
                record,
                srv.meshWallMs(),
                mesh_clock_mod.default_max_future_skew_ms,
            )) {
                .verified => |value| value,
                else => return error.TestUnexpectedResult,
            };
            const admitted = try srv.e2ee_group_mesh_authority.admitAuthorizedWithCustodyAndIngress(
                verified,
                peers,
                wire,
                ingress_peer,
                srv.meshWallMs() + ts.e2ee_group_initial_retry_ms,
            );
            try std.testing.expectEqual(
                std.meta.Tag(e2ee_group_mesh_authority.Admission).accepted,
                std.meta.activeTag(admitted.admission),
            );
            return verified.relay_id;
        }
    };

    // Seed independent outgoing custody and ingress-receipt obligations. The
    // public surface exposes only their depths, never either RelayId or wire.
    const custody_id = try Seed.admit(
        &server,
        &pair.ida,
        server.nextMeshHlc(),
        &.{pair.idb.shortId()},
        null,
    );
    const receipt_id = try Seed.admit(
        &server,
        &pair.ida,
        server.nextMeshHlc(),
        &.{},
        pair.idb.shortId(),
    );
    try server.processLiveLine(oper_id, oper, "E2EEGROUP STATUS");
    try ts.expectContains(
        oper.send_buf[0..oper.send_len],
        "local_authoring=OFF quiesced=1 current_peers=1 required_peers=1 activation_ready=1 custody=1 receipts=1 pending=2",
    );
    ts.resetTestSendQ(oper);

    var metrics: std.ArrayList(u8) = .empty;
    defer metrics.deinit(alloc);
    try server.writeE2eeGroupPrometheus(alloc, &metrics);
    try ts.expectContains(metrics.items, "onyx_e2ee_group_local_authoring_enabled 0");
    try ts.expectContains(metrics.items, "onyx_e2ee_group_current_capable_peers 1");
    try ts.expectContains(metrics.items, "onyx_e2ee_group_required_peers 1");
    try ts.expectContains(metrics.items, "onyx_e2ee_group_activation_ready 1");
    try ts.expectContains(metrics.items, "onyx_e2ee_group_hop_custody 1");
    try ts.expectContains(metrics.items, "onyx_e2ee_group_ingress_receipts 1");
    try ts.expectContains(metrics.items, "onyx_e2ee_group_pending 2");

    // Quiesce never gates the authenticated receipt spine. A peer ACK retires
    // outgoing custody and ACK_CONFIRM retires ingress receipt while authoring
    // remains OFF.
    try pair.b.sendE2eeGroupAck(custody_id);
    const ack_wire = try alloc.dupe(u8, pair.b.outbound());
    defer alloc.free(ack_wire);
    pair.b.clearOutbound();
    server.driveS2sSecured(peer_conn, &pair.a, ack_wire);
    try pair.b.sendE2eeGroupAckConfirm(receipt_id);
    const confirm_wire = try alloc.dupe(u8, pair.b.outbound());
    defer alloc.free(confirm_wire);
    pair.b.clearOutbound();
    server.driveS2sSecured(peer_conn, &pair.a, confirm_wire);
    const drained = server.e2eeGroupOperationalState();
    try std.testing.expect(!drained.authoring_enabled);
    try std.testing.expectEqual(@as(usize, 0), drained.custody);
    try std.testing.expectEqual(@as(usize, 0), drained.receipts);
    try std.testing.expectEqual(@as(usize, 0), drained.pending);

    // A locally authored control is refused before nextMeshHlc, signing, replay
    // admission, custody, or attachment delivery can mutate.
    const authority_before = try server.e2ee_group_mesh_authority.encodeCheckpoint(alloc);
    defer alloc.free(authority_before);
    ts.resetTestSendQ(sender);
    ts.resetTestSendQ(target);
    try server.processLiveLine(
        sender_id,
        sender,
        "E2EEGROUP #secure commit phone :AQIDBA",
    );
    try ts.expectContains(sender.send_buf[0..sender.send_len], "WARN E2EEGROUP AUTHORING_QUIESCED");
    try std.testing.expectEqual(@as(usize, 0), target.send_len);
    const authority_after = try server.e2ee_group_mesh_authority.encodeCheckpoint(alloc);
    defer alloc.free(authority_after);
    try std.testing.expectEqualSlices(u8, authority_before, authority_after);

    // Re-enabling restores the pre-quiesce live authoring path unchanged.
    ts.resetTestSendQ(oper);
    try server.processLiveLine(oper_id, oper, "E2EEGROUP ON");
    try ts.expectContains(oper.send_buf[0..oper.send_len], "local_authoring=ON quiesced=0");
    ts.resetTestSendQ(sender);
    try server.processLiveLine(
        sender_id,
        sender,
        "E2EEGROUP #secure commit phone :AQIDBA",
    );
    try ts.expectContains(
        target.send_buf[0..target.send_len],
        ":Alice!alice@localhost E2EE.COMMIT #secure alice phone :AQIDBA\r\n",
    );
}

test "remote introduction exact recipient rejects foreign shard and stale generation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const a = std.testing.allocator;
    const previous = ts.getCurrentReactor();
    defer ts.setCurrentReactor(previous);
    const server = ts.createTestServer(a, .{ .host = "127.0.0.1", .port = 0, .num_shards = 2 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer a.destroy(server);
    defer server.deinit();
    if (server.reactors.len != 2) return error.SkipZigTest;
    ts.setCurrentReactor(&server.reactors[0]);
    const local_id = try ts.addTestLocalClient(server, "IntroductionLocal", null);
    ts.setCurrentReactor(&server.reactors[1]);
    const foreign_id = try ts.addTestLocalClient(server, "IntroductionForeign", null);
    const foreign = server.connFor(foreign_id).?;
    try std.testing.expectEqual(local_id.slot, foreign_id.slot);
    try std.testing.expectEqual(local_id.gen, foreign_id.gen);
    // Both ring tokens are identical. Neither slot/generation coincidence nor
    // the calling reactor grants authority over the foreign physical recipient.
    try std.testing.expect(ts.ringTokenEql(server.connFor(local_id).?.token, foreign.token));
    ts.setCurrentReactor(&server.reactors[0]);
    server.world.lockWrite();
    defer server.world.unlockWrite();
    const remote: Server.RemoteWhois = .{ .nick = "IntroductionRemote", .username = "remote", .host = "remote.public", .realname = "Remote", .server = "remote.test", .server_info = null, .account = "", .real_host = "", .certfp = "", .provenance = .roster, .origin_node = 99 };
    try std.testing.expectError(error.StaleConnection, server.prepareRemoteHostIntroductionImpl(local_id, foreign, remote, .public_host, false, null));
    var stale = foreign_id;
    stale.gen += 1;
    try std.testing.expectError(error.StaleConnection, server.prepareRemoteHostIntroductionImpl(stale, foreign, remote, .public_host, false, null));
    const original_token = foreign.token;
    foreign.token.gen += 1;
    const mismatch = server.prepareRemoteHostIntroductionImpl(foreign_id, foreign, remote, .public_host, false, null);
    foreign.token = original_token;
    try std.testing.expectError(error.StaleConnection, mismatch);
    try std.testing.expectEqual(@as(usize, 0), server.remote_visible_identities.count());
    var ticket = try server.prepareRemoteHostIntroductionImpl(foreign_id, foreign, remote, .public_host, false, null);
    defer ticket.deinit();
    try std.testing.expectEqual(ts.monitorIdFromClient(foreign_id), ticket.physical);
    ticket.commit();
    const projection = server.remote_visible_identities.get(.{ .node = remote.origin_node, .nick = remote.nick }).?;
    try std.testing.expect(projection.frontiers.contains(ts.monitorIdFromClient(foreign_id)));
    try std.testing.expect(!projection.frontiers.contains(ts.monitorIdFromClient(local_id)));
}

/// Model the same owner-reactor/World completion bracket as live secured
/// input. This helper changes neither admission predicates nor retained work.
fn driveSecuredCoreFixtureForTest(server: *Server, conn: *ConnState, link: *secured_s2s_link.SecuredLink, bytes: []const u8) void {
    const previous = ts.getCurrentReactor();
    ts.setCurrentReactor(&server.reactors[idFromToken(conn.token).shard]);
    defer ts.setCurrentReactor(previous);
    server.world.lockWrite();
    defer server.world.unlockWrite();
    server.driveS2sSecured(conn, link, bytes);
}

test "E2EEGROUP mesh live path accepts once refloods exact wire retries and retires exact peer ACK" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer ts.setCurrentReactor(null);

    var ingress = try ts.SessionReplayTestPair.initWithSeeds(alloc, 0x41, 0x42);
    defer ingress.deinit();
    var egress = try ts.SessionReplayTestPair.initWithSeeds(alloc, 0x41, 0x43);
    defer egress.deinit();
    var sim_time = reactor_mod.SimReactor.init(1_000_000);
    ingress.a.clearOutbound();
    ingress.b.clearOutbound();
    egress.a.clearOutbound();
    egress.b.clearOutbound();
    try std.testing.expect(ingress.a.supportsE2eeGroup());
    try std.testing.expect(ingress.b.supportsE2eeGroup());
    try std.testing.expect(egress.a.supportsE2eeGroup());
    try std.testing.expect(egress.b.supportsE2eeGroup());

    const server = ts.createTestServer(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .num_shards = 2,
        .node_id = ingress.ida.shortId(),
        .node_identity = &ingress.ida,
        .crypto_io = std.testing.io,
        .reactor = sim_time.reactor(),
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(server);
    defer server.deinit();
    if (server.reactors.len < 2) return error.SkipZigTest;
    server.fabric = reactor_fabric.ReactorFabric.init(alloc, server.reactors.len) catch |err| switch (err) {
        error.ReactorWakeUnsupported => return error.SkipZigTest,
        else => return err,
    };
    ts.setCurrentReactor(&server.reactors[0]);
    // Keep the live authority deliberately small so this one encrypted harness
    // also proves settled traffic does not consume finite pending capacity.
    server.e2ee_group_mesh_authority.deinit();
    server.e2ee_group_mesh_authority = try e2ee_group_mesh_authority.Authority.init(
        alloc,
        .{
            .replay = .{
                .window_size = 4,
                .max_origins = 16,
                .exact_history_size = 4,
            },
            .max_outbox_entries = 16,
            .max_receipts = 4,
        },
    );

    const Residence = struct {
        fn verify(
            _: *anyopaque,
            account: []const u8,
            nick: []const u8,
            origin_node: u64,
            _: bool,
        ) s2s_link.S2sLink.ResidenceDecision {
            if (origin_node != 0 and std.ascii.eqlIgnoreCase(account, "bob") and
                std.ascii.eqlIgnoreCase(nick, "Bob")) return .trusted;
            return .untrusted;
        }
    };
    ingress.a.setResidenceVerifier(.{ .ctx = server, .verify_fn = Residence.verify });

    const ingress_id = try server.rx().clients.alloc(ConnState.init(-1));
    const ingress_conn = server.rx().clients.get(ingress_id).?;
    ingress_conn.overflow_allocator = alloc;
    ingress_conn.token = try ts.tokenFromId(ingress_id);
    ingress_conn.send_armed = true;
    ingress_conn.sendq_cap = ts.default_sendq_cap;
    ingress_conn.s2s_secured = &ingress.a;
    const egress_id = try server.rx().clients.alloc(ConnState.init(-1));
    const egress_conn = server.rx().clients.get(egress_id).?;
    egress_conn.overflow_allocator = alloc;
    egress_conn.token = try ts.tokenFromId(egress_id);
    egress_conn.send_armed = true;
    egress_conn.sendq_cap = ts.default_sendq_cap;
    egress_conn.s2s_secured = &egress.a;
    defer {
        ingress_conn.s2s_secured = null;
        egress_conn.s2s_secured = null;
        // Leave occupied slots to normal Server teardown: it owns any
        // retained identity/JOIN publication and its strings on early failure.
        // Only the caller-owned stack links are detached here.
    }
    // The secured-link cleanup above owns reactor-0 ids. Restore its owner
    // before that defer even if a later cross-shard assertion exits early.
    defer ts.setCurrentReactor(&server.reactors[0]);

    const local_id = try ts.addTestLocalClient(server, "Local", "local");
    const local = server.connFor(local_id).?;
    local.session.addCap(.onyx_e2ee);
    local.send_armed = true;
    _ = try server.world.join("#secure", worldIdFromClient(local_id));

    // A same-token physical sibling on another shard must receive its own
    // retained row. It deliberately keeps a distinct display nick: attachment
    // authority comes from the exact reusable token, not nick affinity.
    const local_token = server.sessions.resumeHandleForClient(
        "local",
        ts.monitorIdFromClient(local_id),
    ).?.token;
    ts.setCurrentReactor(&server.reactors[1]);
    const sibling_id = try ts.addTestLocalClient(server, "LocalSibling", "local");
    const sibling = server.connFor(sibling_id).?;
    sibling.session.addCap(.onyx_e2ee);
    sibling.send_armed = true;
    try std.testing.expect(server.sessions.joinTokenGroup(
        "local",
        ts.monitorIdFromClient(sibling_id),
        local_token,
    ));
    _ = try server.world.join("#secure", worldIdFromClient(sibling_id));

    // CAP alone is not E2EE participation authority. This anonymous capable
    // member remains in the room but is ineligible for durable delivery and
    // cannot pin custody or veto the tracked attachments' ACK.
    ts.setCurrentReactor(&server.reactors[0]);
    const anonymous_id = try ts.addTestLocalClient(server, "Anonymous", null);
    const anonymous = server.connFor(anonymous_id).?;
    anonymous.session.addCap(.onyx_e2ee);
    anonymous.send_armed = true;
    _ = try server.world.join("#secure", worldIdFromClient(anonymous_id));
    try ts.enrollTestE2eeDevice(server, "bob", "phone");

    // Apply origin-bound membership/account authority before the E2EEGROUP
    // frame. This is the same same-read ordering enforced by driveS2sSecured.
    try ingress.b.sendMembership(
        "#secure",
        "Bob",
        0,
        server.nextMeshHlc(),
        true,
        .{
            .username = "bob",
            .realname = "Bob",
            .host = "peer-b.test",
            .account = "bob",
        },
        "",
    );
    const membership_wire = try alloc.dupe(u8, ingress.b.outbound());
    defer alloc.free(membership_wire);
    ingress.b.clearOutbound();
    driveSecuredCoreFixtureForTest(server, ingress_conn, &ingress.a, membership_wire);
    try std.testing.expect(!ingress_conn.closing);
    try std.testing.expect(server.remoteMemberOfChannelAtNode(
        "#secure",
        "Bob",
        ingress.idb.shortId(),
    ));
    try std.testing.expectEqualStrings(
        "bob",
        server.trustedRemoteAccountAtNode("Bob", ingress.idb.shortId()).?,
    );
    // Do not discard any encrypted authority response emitted by `ingress.a`:
    // that would advance its send counter without advancing `ingress.b`'s
    // receive counter, making the later authenticated E2EEGROUP receipt look
    // corrupt. Page and consume the response before beginning the assertion
    // window.
    const authority_response = try ts.copyTestSendQ(alloc, ingress_conn);
    defer alloc.free(authority_response);
    ts.resetTestSendQ(ingress_conn);
    if (authority_response.len != 0)
        try ingress.b.feed(authority_response, server.meshWallMs());
    try std.testing.expectEqual(@as(usize, 0), ingress.a.outbound().len);
    ts.setCurrentReactor(&server.reactors[1]);
    server.world.lockWrite();
    {
        defer server.world.unlockWrite();
        server.drainFabric();
        server.drainAttachmentSpoolForCurrentReactorDeep();
        ts.setCurrentReactor(&server.reactors[0]);
        server.retryPendingRemoteMemberships();
        server.drainAttachmentSpoolForCurrentReactorDeep();
    }
    // The pressure window starts only after genuine JOIN publication and all
    // owner-local output transfers have completed. Never erase a retry latch.
    try std.testing.expect(ingress_conn.pending_join_publication == null);
    try std.testing.expect(ingress_conn.pending_identity_publication == null);
    try std.testing.expect(!ingress_conn.identity_publication_retry);
    try std.testing.expectEqual(@as(usize, 0), server.attachment_delivery_spool.len());
    // Deliver every prelude ciphertext exactly once before resetting the
    // observation window; otherwise the retained crypto counters would diverge.
    const later_ingress_response = try ts.copyTestSendQ(alloc, ingress_conn);
    defer alloc.free(later_ingress_response);
    ts.resetTestSendQ(ingress_conn);
    if (later_ingress_response.len != 0)
        try ingress.b.feed(later_ingress_response, server.meshWallMs());
    const egress_prelude_response = try ts.copyTestSendQ(alloc, egress_conn);
    defer alloc.free(egress_prelude_response);
    if (egress_prelude_response.len != 0)
        try egress.b.feed(egress_prelude_response, server.meshWallMs());
    ts.resetTestSendQ(egress_conn);
    local.send_len = 0;
    local.send_offset = 0;
    sibling.send_len = 0;
    sibling.send_offset = 0;
    anonymous.send_len = 0;
    anonymous.send_offset = 0;
    egress.a.clearOutbound();

    var origin_pubkey: [e2ee_group_relay.pubkey_len]u8 = undefined;
    var origin_sig: [e2ee_group_relay.sig_len]u8 = undefined;
    var record = e2ee_group_relay.RelayRecord{
        .kind = .commit,
        .channel = "#secure",
        .source_prefix = "Bob!bob@peer-b.test",
        .account = "bob",
        .from_device = "phone",
        .payload = "AQIDBA",
        .origin_node = ingress.idb.shortId(),
        .hlc = server.nextMeshHlc(),
    };
    try e2ee_group_relay.stampOrigin(
        alloc,
        &record,
        &ingress.idb.sign_kp,
        &origin_pubkey,
        &origin_sig,
    );
    const exact_wire = try e2ee_group_relay.encode(alloc, record);
    defer alloc.free(exact_wire);
    const relay_id = switch (try e2ee_group_relay.verifyAndRelayId(alloc, record)) {
        .verified => |id| id,
        else => return error.TestUnexpectedResult,
    };

    // First attempt cannot reserve the complete two-attachment batch. The
    // exact ingress must remain unseen and receive no ACK; otherwise the sender
    // could retire its only copy before any local handoff existed.
    var limited_spool = try attachment_delivery_spool.Spool.init(alloc, .{
        .max_attachments = 1,
        .max_records = 1,
        .max_total_bytes = 512,
        .max_record_bytes = 256,
    });
    var limited_installed = false;
    defer {
        if (limited_installed) std.mem.swap(
            attachment_delivery_spool.Spool,
            &server.attachment_delivery_spool,
            &limited_spool,
        );
        limited_spool.deinit();
    }
    std.mem.swap(
        attachment_delivery_spool.Spool,
        &server.attachment_delivery_spool,
        &limited_spool,
    );
    limited_installed = true;
    _ = try server.attachment_delivery_spool.reserveBatch(&.{.{
        .client = ts.monitorIdFromClient(local_id),
        .event_id = @splat(0x95),
        .bytes = ":seed!u@h E2EE.COMMIT #secure phone :occupy\r\n",
    }});
    const spool_before_refusal = try server.attachment_delivery_spool.encodeCheckpoint(alloc);
    defer alloc.free(spool_before_refusal);
    const authority_before_refusal = try server.e2ee_group_mesh_authority.encodeCheckpoint(alloc);
    defer alloc.free(authority_before_refusal);
    try ingress.b.sendE2eeGroup(record);
    const refused_ciphertext = try alloc.dupe(u8, ingress.b.outbound());
    ingress.b.clearOutbound();
    driveSecuredCoreFixtureForTest(server, ingress_conn, &ingress.a, refused_ciphertext);
    alloc.free(refused_ciphertext);
    const refused_reply = try ts.copyTestSendQ(alloc, ingress_conn);
    defer alloc.free(refused_reply);
    try std.testing.expectEqual(@as(usize, 0), refused_reply.len);
    try std.testing.expectEqual(@as(usize, 0), ingress.a.outbound().len);
    const refused_verified = switch (try server.e2ee_group_mesh_authority.authenticateRecord(record)) {
        .verified => |identity| identity,
        else => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(
        e2ee_group_mesh_authority.IdentityLookup.unseen,
        server.e2ee_group_mesh_authority.probeIdentity(refused_verified),
    );
    try std.testing.expectEqual(@as(usize, 0), server.e2ee_group_mesh_authority.custodyLen());
    try std.testing.expectEqual(@as(usize, 0), server.e2ee_group_mesh_authority.receiptLen());
    try std.testing.expectEqual(@as(usize, 1), server.attachment_delivery_spool.len());
    const spool_after_refusal = try server.attachment_delivery_spool.encodeCheckpoint(alloc);
    defer alloc.free(spool_after_refusal);
    const authority_after_refusal = try server.e2ee_group_mesh_authority.encodeCheckpoint(alloc);
    defer alloc.free(authority_after_refusal);
    try std.testing.expectEqualSlices(u8, spool_before_refusal, spool_after_refusal);
    try std.testing.expectEqualSlices(u8, authority_before_refusal, authority_after_refusal);

    // Restore the roomy live spool. Retrying the byte-identical signed origin
    // now reaches the joint ADS1 + replay/custody/receipt cut.
    std.mem.swap(
        attachment_delivery_spool.Spool,
        &server.attachment_delivery_spool,
        &limited_spool,
    );
    limited_installed = false;
    ts.resetTestSendQ(ingress_conn);
    local.sendq_cap = 0;
    sibling.sendq_cap = 0;
    try ingress.b.replayRetainedE2eeGroupWire(exact_wire);
    const ingress_ciphertext = try alloc.dupe(u8, ingress.b.outbound());
    defer alloc.free(ingress_ciphertext);
    ingress.b.clearOutbound();
    driveSecuredCoreFixtureForTest(server, ingress_conn, &ingress.a, ingress_ciphertext);
    try std.testing.expectEqual(@as(usize, 2), server.attachment_delivery_spool.len());
    try std.testing.expectEqual(@as(usize, 0), local.send_len);
    try std.testing.expectEqual(@as(usize, 0), sibling.send_len);
    try std.testing.expectEqual(@as(usize, 0), anonymous.send_len);
    try std.testing.expect(!local.closing);
    try std.testing.expect(!sibling.closing);
    try std.testing.expect(!local.delivery_gap.load(.acquire));
    try std.testing.expect(!sibling.delivery_gap.load(.acquire));
    var retained: [2]attachment_delivery_spool.PendingRecord = undefined;
    const retained_rows = server.attachment_delivery_spool.collectPending(&retained);
    try std.testing.expectEqual(@as(usize, 2), retained_rows.len);
    try ts.expectContains(retained_rows[0].bytes, "E2EE.COMMIT #secure bob phone :AQIDBA");
    try ts.expectContains(retained_rows[1].bytes, "E2EE.COMMIT #secure bob phone :AQIDBA");
    try std.testing.expectEqual(@as(usize, 1), server.e2ee_group_mesh_authority.custodyLen());
    try std.testing.expect(server.e2ee_group_mesh_authority.containsCustody(
        egress.idb.shortId(),
        relay_id,
    ));

    // The accepted inbound hop receives a receipt only after global admission.
    const ingress_ack_ciphertext = try ts.copyTestSendQ(alloc, ingress_conn);
    defer alloc.free(ingress_ack_ciphertext);
    ts.resetTestSendQ(ingress_conn);
    try ingress.b.feed(ingress_ack_ciphertext, server.meshWallMs());
    const ingress_acks = try ingress.b.takeInboundE2eeGroupAcks();
    defer alloc.free(ingress_acks);
    try std.testing.expectEqual(@as(usize, 1), ingress_acks.len);
    try std.testing.expectEqualSlices(u8, &relay_id, &ingress_acks[0]);

    // Free each physical SendQ independently. The shard-local drains retire
    // exactly their own ADS1 head, and each attachment observes one copy.
    local.sendq_cap = ts.default_sendq_cap;
    server.drainAttachmentSpoolForCurrentReactor();
    try std.testing.expectEqual(@as(usize, 1), server.attachment_delivery_spool.len());
    ts.setCurrentReactor(&server.reactors[1]);
    sibling.sendq_cap = ts.default_sendq_cap;
    server.drainAttachmentSpoolForCurrentReactor();
    ts.setCurrentReactor(&server.reactors[0]);
    try std.testing.expectEqual(@as(usize, 0), server.attachment_delivery_spool.len());
    const delivered_line = ":Bob!bob@peer-b.test E2EE.COMMIT #secure bob phone :AQIDBA\r\n";
    try std.testing.expectEqual(
        @as(usize, 1),
        ts.countOccurrences(local.send_buf[0..local.send_len], delivered_line),
    );
    try std.testing.expectEqual(
        @as(usize, 1),
        ts.countOccurrences(sibling.send_buf[0..sibling.send_len], delivered_line),
    );
    try std.testing.expectEqual(@as(usize, 0), anonymous.send_len);
    // Drop this first ACK at the application boundary: the durable ingress
    // receipt must remain until a later retry is explicitly confirmed.
    try std.testing.expect(server.e2ee_group_mesh_authority.containsReceipt(
        ingress.idb.shortId(),
        relay_id,
    ));
    // An ACK from the ingress hop cannot retire C's distinct custody row.
    try std.testing.expect(server.e2ee_group_mesh_authority.containsCustody(
        egress.idb.shortId(),
        relay_id,
    ));

    // The eligible second direct peer receives byte-identical signed origin.
    const first_reflood = try ts.copyTestSendQ(alloc, egress_conn);
    defer alloc.free(first_reflood);
    ts.resetTestSendQ(egress_conn);
    try egress.b.feed(first_reflood, server.meshWallMs());
    const first_inbound = try egress.b.takeInboundE2eeGroup();
    defer {
        for (first_inbound) |*item| item.deinit(alloc);
        alloc.free(first_inbound);
    }
    try std.testing.expectEqual(@as(usize, 1), first_inbound.len);
    try std.testing.expectEqualSlices(u8, exact_wire, first_inbound[0].wire);

    // ts.Reactor-0 receipt retry recovers the deliberately lost first ACK without
    // replaying or redelivering the control. ACK_CONFIRM retires only B's exact
    // ingress receipt; C's outgoing custody remains independently retained.
    sim_time.advance(3 * ts.e2ee_group_initial_retry_ms);
    server.retryE2eeGroupReceipts();
    const ingress_ack_retry_ciphertext = try ts.copyTestSendQ(alloc, ingress_conn);
    defer alloc.free(ingress_ack_retry_ciphertext);
    ts.resetTestSendQ(ingress_conn);
    try ingress.b.feed(ingress_ack_retry_ciphertext, server.meshWallMs());
    const ingress_ack_retries = try ingress.b.takeInboundE2eeGroupAcks();
    defer alloc.free(ingress_ack_retries);
    try std.testing.expectEqual(@as(usize, 1), ingress_ack_retries.len);
    try std.testing.expectEqualSlices(u8, &relay_id, &ingress_ack_retries[0]);
    try ingress.b.sendE2eeGroupAckConfirm(relay_id);
    const ingress_confirm_ciphertext = try alloc.dupe(u8, ingress.b.outbound());
    defer alloc.free(ingress_confirm_ciphertext);
    ingress.b.clearOutbound();
    driveSecuredCoreFixtureForTest(
        server,
        ingress_conn,
        &ingress.a,
        ingress_confirm_ciphertext,
    );
    try std.testing.expect(!server.e2ee_group_mesh_authority.containsReceipt(
        ingress.idb.shortId(),
        relay_id,
    ));
    try std.testing.expect(server.e2ee_group_mesh_authority.containsCustody(
        egress.idb.shortId(),
        relay_id,
    ));

    // A lost C receipt remains recoverable through the public exact-wire replay
    // API. Saturate the healthy peer's SendQ: the first due attempt may retain
    // one complete encrypted record in the link, but every later timer pass
    // must preflight that record and leave both link growth and custody bounded.
    const egress_sendq_cap = egress_conn.sendq_cap;
    ts.resetTestSendQ(egress_conn);
    egress_conn.sendq_cap = 1;
    egress_conn.send_buf[0] = 'x';
    egress_conn.send_len = 1;
    server.retryE2eeGroupCustody();
    const congested_retry_len = egress.a.outbound().len;
    try std.testing.expect(congested_retry_len != 0);
    var congested_round: usize = 0;
    while (congested_round < 8) : (congested_round += 1) {
        server.retryE2eeGroupCustody();
        try std.testing.expectEqual(congested_retry_len, egress.a.outbound().len);
        try std.testing.expect(!egress_conn.closing);
        try std.testing.expectEqual(
            @as(usize, 1),
            server.e2ee_group_mesh_authority.custodyLen(),
        );
    }
    ts.resetTestSendQ(egress_conn);
    egress_conn.sendq_cap = egress_sendq_cap;
    try std.testing.expect(server.flushMeshBurstStage(egress_conn));
    try std.testing.expectEqual(@as(usize, 0), egress.a.outbound().len);
    const retry_ciphertext = try ts.copyTestSendQ(alloc, egress_conn);
    defer alloc.free(retry_ciphertext);
    ts.resetTestSendQ(egress_conn);
    try egress.b.feed(retry_ciphertext, server.meshWallMs());
    const retry_inbound = try egress.b.takeInboundE2eeGroup();
    defer {
        for (retry_inbound) |*item| item.deinit(alloc);
        alloc.free(retry_inbound);
    }
    try std.testing.expectEqual(@as(usize, 1), retry_inbound.len);
    try std.testing.expectEqualSlices(u8, exact_wire, retry_inbound[0].wire);

    // Replayed ingress is a global duplicate: no second local delivery, but it
    // is re-ACKed and re-drives the still-live C custody obligation. Remove the
    // mutable device authority first: a lost receipt must be resolved from the
    // retained exact identity, not stranded because account state changed after
    // the first globally authorized acceptance.
    try server.props.deleteProp(
        .{ .kind = .user, .id = "bob" },
        "e2ee.device.phone",
    );
    try std.testing.expect(!server.e2eeDeviceOwnedByAccount("bob", "phone"));
    // The accepted HLC is now more than the allowed future window ahead of the
    // receiver's apparent wall. Immutable duplicate proof must still win over
    // current skew policy and mutable authority drift.
    sim_time.advance(-600_000);
    try std.testing.expect(
        mesh_clock_mod.MeshClock.physicalOf(record.hlc) >
            server.meshWallMs() + mesh_clock_mod.default_max_future_skew_ms,
    );
    local.send_len = 0;
    local.send_offset = 0;
    ts.resetTestSendQ(ingress_conn);
    ts.resetTestSendQ(egress_conn);
    const ingress_sendq_cap = ingress_conn.sendq_cap;
    ingress_conn.sendq_cap = 1;
    ingress_conn.send_buf[0] = 'x';
    ingress_conn.send_len = 1;
    try ingress.b.replayRetainedE2eeGroupWire(exact_wire);
    const duplicate_ciphertext = try alloc.dupe(u8, ingress.b.outbound());
    defer alloc.free(duplicate_ciphertext);
    ingress.b.clearOutbound();
    driveSecuredCoreFixtureForTest(server, ingress_conn, &ingress.a, duplicate_ciphertext);
    try std.testing.expect(std.mem.indexOf(
        u8,
        local.send_buf[0..local.send_len],
        "E2EE.COMMIT",
    ) == null);
    const congested_ack_len = ingress.a.outbound().len;
    try std.testing.expect(congested_ack_len != 0);
    var duplicate_round: usize = 0;
    while (duplicate_round < 8) : (duplicate_round += 1) {
        try ingress.b.replayRetainedE2eeGroupWire(exact_wire);
        const repeated_ciphertext = try alloc.dupe(u8, ingress.b.outbound());
        ingress.b.clearOutbound();
        driveSecuredCoreFixtureForTest(server, ingress_conn, &ingress.a, repeated_ciphertext);
        alloc.free(repeated_ciphertext);
        try std.testing.expectEqual(congested_ack_len, ingress.a.outbound().len);
        try std.testing.expect(!ingress_conn.closing);
        try std.testing.expectEqual(
            @as(usize, 1),
            server.e2ee_group_mesh_authority.custodyLen(),
        );
        try std.testing.expect(std.mem.indexOf(
            u8,
            local.send_buf[0..local.send_len],
            "E2EE.COMMIT",
        ) == null);
    }
    ts.resetTestSendQ(ingress_conn);
    ingress_conn.sendq_cap = ingress_sendq_cap;
    try std.testing.expect(server.flushMeshBurstStage(ingress_conn));
    try std.testing.expectEqual(@as(usize, 0), ingress.a.outbound().len);
    const duplicate_ack = try ts.copyTestSendQ(alloc, ingress_conn);
    defer alloc.free(duplicate_ack);
    ts.resetTestSendQ(ingress_conn);
    try ingress.b.feed(duplicate_ack, server.meshWallMs());
    const duplicate_acks = try ingress.b.takeInboundE2eeGroupAcks();
    defer alloc.free(duplicate_acks);
    try std.testing.expectEqual(@as(usize, 1), duplicate_acks.len);
    try std.testing.expectEqualSlices(u8, &relay_id, &duplicate_acks[0]);
    try std.testing.expect(server.e2ee_group_mesh_authority.containsReceipt(
        ingress.idb.shortId(),
        relay_id,
    ));
    try ingress.b.sendE2eeGroupAckConfirm(relay_id);
    const duplicate_confirm_ciphertext = try alloc.dupe(u8, ingress.b.outbound());
    defer alloc.free(duplicate_confirm_ciphertext);
    ingress.b.clearOutbound();
    driveSecuredCoreFixtureForTest(
        server,
        ingress_conn,
        &ingress.a,
        duplicate_confirm_ciphertext,
    );
    try std.testing.expect(!server.e2ee_group_mesh_authority.containsReceipt(
        ingress.idb.shortId(),
        relay_id,
    ));

    // The same stepped-back wall must still reject a genuinely unseen future
    // identity without consuming replay authority or emitting a receipt.
    var future_pubkey: [e2ee_group_relay.pubkey_len]u8 = undefined;
    var future_sig: [e2ee_group_relay.sig_len]u8 = undefined;
    var future_record = record;
    future_record.hlc += 1;
    try e2ee_group_relay.stampOrigin(
        alloc,
        &future_record,
        &ingress.idb.sign_kp,
        &future_pubkey,
        &future_sig,
    );
    const future_verified = switch (try server.e2ee_group_mesh_authority.authenticateRecord(
        future_record,
    )) {
        .verified => |identity| identity,
        else => return error.TestUnexpectedResult,
    };
    try std.testing.expect(e2ee_group_mesh_authority.isFutureSkewed(
        future_verified,
        server.meshWallMs(),
        mesh_clock_mod.default_max_future_skew_ms,
    ));
    try ingress.b.sendE2eeGroup(future_record);
    const future_ciphertext = try alloc.dupe(u8, ingress.b.outbound());
    defer alloc.free(future_ciphertext);
    ingress.b.clearOutbound();
    ts.resetTestSendQ(ingress_conn);
    driveSecuredCoreFixtureForTest(server, ingress_conn, &ingress.a, future_ciphertext);
    const future_reply = try ts.copyTestSendQ(alloc, ingress_conn);
    defer alloc.free(future_reply);
    try std.testing.expectEqual(@as(usize, 0), future_reply.len);
    lockSpin(&server.e2ee_group_mesh_mu);
    const future_lookup = server.e2ee_group_mesh_authority.probeIdentity(future_verified);
    const custody_len_after_future = server.e2ee_group_mesh_authority.custodyLen();
    server.e2ee_group_mesh_mu.unlock();
    try std.testing.expectEqual(
        e2ee_group_mesh_authority.IdentityLookup.unseen,
        future_lookup,
    );
    try std.testing.expectEqual(@as(usize, 1), custody_len_after_future);

    // Only C's authenticated ACK retires `(C, RelayId)`. Drop the first
    // ACK_CONFIRM after decoding it, then send a duplicate ACK: even though
    // custody is already gone, A must emit the exact confirm again.
    try egress.b.sendE2eeGroupAck(relay_id);
    const egress_ack_ciphertext = try alloc.dupe(u8, egress.b.outbound());
    defer alloc.free(egress_ack_ciphertext);
    egress.b.clearOutbound();
    driveSecuredCoreFixtureForTest(server, egress_conn, &egress.a, egress_ack_ciphertext);
    try std.testing.expectEqual(@as(usize, 0), server.e2ee_group_mesh_authority.custodyLen());
    const first_ack_confirm_ciphertext = try ts.copyTestSendQ(alloc, egress_conn);
    defer alloc.free(first_ack_confirm_ciphertext);
    ts.resetTestSendQ(egress_conn);
    try egress.b.feed(first_ack_confirm_ciphertext, server.meshWallMs());
    const dropped_ack_confirms = try egress.b.takeInboundE2eeGroupAckConfirms();
    defer alloc.free(dropped_ack_confirms);
    try std.testing.expectEqual(@as(usize, 1), dropped_ack_confirms.len);
    try std.testing.expectEqualSlices(u8, &relay_id, &dropped_ack_confirms[0]);

    try egress.b.sendE2eeGroupAck(relay_id);
    const duplicate_egress_ack_ciphertext = try alloc.dupe(u8, egress.b.outbound());
    defer alloc.free(duplicate_egress_ack_ciphertext);
    egress.b.clearOutbound();
    driveSecuredCoreFixtureForTest(
        server,
        egress_conn,
        &egress.a,
        duplicate_egress_ack_ciphertext,
    );
    const retried_ack_confirm_ciphertext = try ts.copyTestSendQ(alloc, egress_conn);
    defer alloc.free(retried_ack_confirm_ciphertext);
    ts.resetTestSendQ(egress_conn);
    try egress.b.feed(retried_ack_confirm_ciphertext, server.meshWallMs());
    const retried_ack_confirms = try egress.b.takeInboundE2eeGroupAckConfirms();
    defer alloc.free(retried_ack_confirms);
    try std.testing.expectEqual(@as(usize, 1), retried_ack_confirms.len);
    try std.testing.expectEqualSlices(u8, &relay_id, &retried_ack_confirms[0]);
    try std.testing.expectEqual(@as(usize, 0), server.e2ee_group_mesh_authority.custodyLen());

    // Consume C's queued exact-wire retries so both encrypted receive counters
    // are aligned before exercising a full B -> A -> C -> A -> B reflection
    // cycle. Once C's obligation is ACKed, duplicates from either side may earn
    // a receipt, but must never recreate the opposite edge.
    const queued_c_retries = try ts.copyTestSendQ(alloc, egress_conn);
    defer alloc.free(queued_c_retries);
    ts.resetTestSendQ(egress_conn);
    if (queued_c_retries.len != 0)
        try egress.b.feed(queued_c_retries, server.meshWallMs());
    const queued_c_inbound = try egress.b.takeInboundE2eeGroup();
    defer {
        for (queued_c_inbound) |*item| item.deinit(alloc);
        alloc.free(queued_c_inbound);
    }

    var cycle_round: usize = 0;
    while (cycle_round < 3) : (cycle_round += 1) {
        ts.resetTestSendQ(ingress_conn);
        ts.resetTestSendQ(egress_conn);
        local.send_len = 0;
        local.send_offset = 0;

        try ingress.b.replayRetainedE2eeGroupWire(exact_wire);
        const from_b = try alloc.dupe(u8, ingress.b.outbound());
        ingress.b.clearOutbound();
        driveSecuredCoreFixtureForTest(server, ingress_conn, &ingress.a, from_b);
        alloc.free(from_b);
        try std.testing.expectEqual(@as(usize, 0), server.e2ee_group_mesh_authority.custodyLen());
        try std.testing.expectEqual(@as(usize, 0), egress_conn.send_len);
        try std.testing.expectEqual(@as(usize, 0), egress.a.outbound().len);
        try std.testing.expectEqual(@as(usize, 0), local.send_len);
        const ack_b = try ts.copyTestSendQ(alloc, ingress_conn);
        ts.resetTestSendQ(ingress_conn);
        try ingress.b.feed(ack_b, server.meshWallMs());
        alloc.free(ack_b);
        const acks_b = try ingress.b.takeInboundE2eeGroupAcks();
        try std.testing.expectEqual(@as(usize, 1), acks_b.len);
        try std.testing.expectEqualSlices(u8, &relay_id, &acks_b[0]);
        alloc.free(acks_b);
        try ingress.b.sendE2eeGroupAckConfirm(relay_id);
        const confirm_b = try alloc.dupe(u8, ingress.b.outbound());
        ingress.b.clearOutbound();
        driveSecuredCoreFixtureForTest(server, ingress_conn, &ingress.a, confirm_b);
        alloc.free(confirm_b);
        try std.testing.expect(!server.e2ee_group_mesh_authority.containsReceipt(
            ingress.idb.shortId(),
            relay_id,
        ));

        try egress.b.replayRetainedE2eeGroupWire(exact_wire);
        const from_c = try alloc.dupe(u8, egress.b.outbound());
        egress.b.clearOutbound();
        driveSecuredCoreFixtureForTest(server, egress_conn, &egress.a, from_c);
        alloc.free(from_c);
        try std.testing.expectEqual(@as(usize, 0), server.e2ee_group_mesh_authority.custodyLen());
        try std.testing.expectEqual(@as(usize, 0), ingress_conn.send_len);
        try std.testing.expectEqual(@as(usize, 0), ingress.a.outbound().len);
        try std.testing.expectEqual(@as(usize, 0), local.send_len);
        const ack_c = try ts.copyTestSendQ(alloc, egress_conn);
        ts.resetTestSendQ(egress_conn);
        try egress.b.feed(ack_c, server.meshWallMs());
        alloc.free(ack_c);
        const acks_c = try egress.b.takeInboundE2eeGroupAcks();
        try std.testing.expectEqual(@as(usize, 1), acks_c.len);
        try std.testing.expectEqualSlices(u8, &relay_id, &acks_c[0]);
        alloc.free(acks_c);
        try egress.b.sendE2eeGroupAckConfirm(relay_id);
        const confirm_c = try alloc.dupe(u8, egress.b.outbound());
        egress.b.clearOutbound();
        driveSecuredCoreFixtureForTest(server, egress_conn, &egress.a, confirm_c);
        alloc.free(confirm_c);
        try std.testing.expect(!server.e2ee_group_mesh_authority.containsReceipt(
            egress.idb.shortId(),
            relay_id,
        ));
    }

    // More than 10x the deliberately small pending cap of settled local
    // controls must continue to admit: no custody and no ingress receipt means
    // no pending-exact slot is consumed. Since the original receipt/custody is
    // fully settled above, aging it beyond the ordinary window must retire it.
    sim_time.advance(600_000);
    const later_count =
        server.e2ee_group_mesh_authority.config.replay.exact_history_size * 10 + 1;
    var later_index: usize = 0;
    while (later_index < later_count) : (later_index += 1) {
        var later_pubkey: [e2ee_group_relay.pubkey_len]u8 = undefined;
        var later_sig: [e2ee_group_relay.sig_len]u8 = undefined;
        var later_record = record;
        later_record.hlc = record.hlc + @as(u64, @intCast(later_index + 1));
        try e2ee_group_relay.stampOrigin(
            alloc,
            &later_record,
            &ingress.idb.sign_kp,
            &later_pubkey,
            &later_sig,
        );
        const later_wire = try e2ee_group_relay.encode(alloc, later_record);
        const later_verified = switch (try server.e2ee_group_mesh_authority.authenticateRecord(
            later_record,
        )) {
            .verified => |identity| identity,
            else => return error.TestUnexpectedResult,
        };
        lockSpin(&server.e2ee_group_mesh_mu);
        const later_admitted = server.e2ee_group_mesh_authority.admitAuthorizedWithCustody(
            later_verified,
            &.{},
            later_wire,
        ) catch |err| {
            server.e2ee_group_mesh_mu.unlock();
            alloc.free(later_wire);
            return err;
        };
        server.e2ee_group_mesh_mu.unlock();
        alloc.free(later_wire);
        try std.testing.expectEqual(
            std.meta.Tag(e2ee_group_mesh_authority.Admission).accepted,
            std.meta.activeTag(later_admitted.admission),
        );
    }
    const old_verified = switch (try server.e2ee_group_mesh_authority.authenticateRecord(
        record,
    )) {
        .verified => |identity| identity,
        else => return error.TestUnexpectedResult,
    };
    lockSpin(&server.e2ee_group_mesh_mu);
    const old_after_window = server.e2ee_group_mesh_authority.probeIdentity(old_verified);
    server.e2ee_group_mesh_mu.unlock();
    try std.testing.expectEqual(
        e2ee_group_mesh_authority.IdentityLookup.retired,
        old_after_window,
    );

    ts.resetTestSendQ(ingress_conn);
    ts.resetTestSendQ(egress_conn);
    local.send_len = 0;
    local.send_offset = 0;
    try ingress.b.replayRetainedE2eeGroupWire(exact_wire);
    const aged_retry = try alloc.dupe(u8, ingress.b.outbound());
    defer alloc.free(aged_retry);
    ingress.b.clearOutbound();
    driveSecuredCoreFixtureForTest(server, ingress_conn, &ingress.a, aged_retry);
    try std.testing.expectEqual(@as(usize, 0), local.send_len);
    try std.testing.expectEqual(@as(usize, 0), server.e2ee_group_mesh_authority.custodyLen());
    try std.testing.expectEqual(@as(usize, 0), egress_conn.send_len);
    const aged_ack = try ts.copyTestSendQ(alloc, ingress_conn);
    defer alloc.free(aged_ack);
    try std.testing.expectEqual(@as(usize, 0), aged_ack.len);

    // Partition pressure consumes the four pending/receipt slots and fails the
    // fifth admission closed without guard-only acceptance. One exact confirm
    // frees capacity, and retrying the same fifth identity then succeeds.
    const pending_cap: usize = 4;
    var partition_ids: [pending_cap]e2ee_group_relay.RelayId = undefined;
    var partition_index: usize = 0;
    while (partition_index < pending_cap) : (partition_index += 1) {
        var partition_pubkey: [e2ee_group_relay.pubkey_len]u8 = undefined;
        var partition_sig: [e2ee_group_relay.sig_len]u8 = undefined;
        var partition_record = record;
        partition_record.hlc =
            record.hlc + @as(u64, @intCast(later_count + partition_index + 100));
        try e2ee_group_relay.stampOrigin(
            alloc,
            &partition_record,
            &ingress.idb.sign_kp,
            &partition_pubkey,
            &partition_sig,
        );
        const partition_wire = try e2ee_group_relay.encode(alloc, partition_record);
        const partition_verified = switch (try server.e2ee_group_mesh_authority.authenticateRecord(
            partition_record,
        )) {
            .verified => |identity| identity,
            else => return error.TestUnexpectedResult,
        };
        partition_ids[partition_index] = partition_verified.relay_id;
        lockSpin(&server.e2ee_group_mesh_mu);
        const partition_admitted = server.e2ee_group_mesh_authority.admitAuthorizedWithCustodyAndIngress(
            partition_verified,
            &.{},
            partition_wire,
            ingress.idb.shortId(),
            server.meshWallMs() +| ts.e2ee_group_initial_retry_ms,
        ) catch |err| {
            server.e2ee_group_mesh_mu.unlock();
            alloc.free(partition_wire);
            return err;
        };
        server.e2ee_group_mesh_mu.unlock();
        alloc.free(partition_wire);
        try std.testing.expectEqual(
            std.meta.Tag(e2ee_group_mesh_authority.Admission).accepted,
            std.meta.activeTag(partition_admitted.admission),
        );
    }
    try std.testing.expectEqual(
        pending_cap,
        server.e2ee_group_mesh_authority.receiptLen(),
    );

    var overflow_pubkey: [e2ee_group_relay.pubkey_len]u8 = undefined;
    var overflow_sig: [e2ee_group_relay.sig_len]u8 = undefined;
    var overflow_record = record;
    overflow_record.hlc =
        record.hlc + @as(u64, @intCast(later_count + pending_cap + 100));
    try e2ee_group_relay.stampOrigin(
        alloc,
        &overflow_record,
        &ingress.idb.sign_kp,
        &overflow_pubkey,
        &overflow_sig,
    );
    const overflow_wire = try e2ee_group_relay.encode(alloc, overflow_record);
    defer alloc.free(overflow_wire);
    const overflow_verified = switch (try server.e2ee_group_mesh_authority.authenticateRecord(
        overflow_record,
    )) {
        .verified => |identity| identity,
        else => return error.TestUnexpectedResult,
    };
    lockSpin(&server.e2ee_group_mesh_mu);
    const overflow_refused = server.e2ee_group_mesh_authority.admitAuthorizedWithCustodyAndIngress(
        overflow_verified,
        &.{},
        overflow_wire,
        ingress.idb.shortId(),
        server.meshWallMs() +| ts.e2ee_group_initial_retry_ms,
    );
    const overflow_probe = server.e2ee_group_mesh_authority.probeIdentity(overflow_verified);
    server.e2ee_group_mesh_mu.unlock();
    try std.testing.expectError(
        error.CapacityExceeded,
        overflow_refused,
    );
    try std.testing.expectEqual(
        e2ee_group_mesh_authority.IdentityLookup.unseen,
        overflow_probe,
    );
    try std.testing.expectEqual(
        pending_cap,
        server.e2ee_group_mesh_authority.receiptLen(),
    );

    lockSpin(&server.e2ee_group_mesh_mu);
    try std.testing.expect(try server.e2ee_group_mesh_authority.confirmIngress(
        ingress.idb.shortId(),
        partition_ids[0],
    ));
    const overflow_recovered = try server.e2ee_group_mesh_authority.admitAuthorizedWithCustodyAndIngress(
        overflow_verified,
        &.{},
        overflow_wire,
        ingress.idb.shortId(),
        server.meshWallMs() +| ts.e2ee_group_initial_retry_ms,
    );
    server.e2ee_group_mesh_mu.unlock();
    try std.testing.expectEqual(
        std.meta.Tag(e2ee_group_mesh_authority.Admission).accepted,
        std.meta.activeTag(overflow_recovered.admission),
    );
    for (partition_ids[1..]) |partition_id| {
        lockSpin(&server.e2ee_group_mesh_mu);
        try std.testing.expect(try server.e2ee_group_mesh_authority.confirmIngress(
            ingress.idb.shortId(),
            partition_id,
        ));
        server.e2ee_group_mesh_mu.unlock();
    }
    lockSpin(&server.e2ee_group_mesh_mu);
    try std.testing.expect(try server.e2ee_group_mesh_authority.confirmIngress(
        ingress.idb.shortId(),
        overflow_verified.relay_id,
    ));
    server.e2ee_group_mesh_mu.unlock();
    try std.testing.expectEqual(
        @as(usize, 0),
        server.e2ee_group_mesh_authority.receiptLen(),
    );
}

test "E2EEGROUP configured disconnected peer remains in event-time custody" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var local = try node_identity.fromSeed(@as([32]u8, @splat(0x51)), "e2ee-disconnected");
    defer local.deinit();
    var ingress = try node_identity.fromSeed(@as([32]u8, @splat(0x52)), "e2ee-disconnected");
    defer ingress.deinit();
    var disconnected = try node_identity.fromSeed(@as([32]u8, @splat(0x53)), "e2ee-disconnected");
    defer disconnected.deinit();
    const ingress_root = std.fmt.bytesToHex(ingress.sign_kp.public_key, .lower);
    const disconnected_root = std.fmt.bytesToHex(disconnected.sign_kp.public_key, .lower);
    const roots = [_][]const u8{ &ingress_root, &disconnected_root };

    const server = ts.createTestServer(alloc, .{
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

    const peers = try server.collectE2eeGroupOutboxPeers(ingress.shortId());
    defer alloc.free(peers);
    try std.testing.expectEqual(@as(usize, 1), peers.len);
    try std.testing.expectEqual(disconnected.shortId(), peers[0]);

    var origin_pubkey: [e2ee_group_relay.pubkey_len]u8 = undefined;
    var origin_sig: [e2ee_group_relay.sig_len]u8 = undefined;
    var record = e2ee_group_relay.RelayRecord{
        .kind = .key_package,
        .channel = "#offline-peer",
        .source_prefix = "Local!local@node.test",
        .account = "local",
        .from_device = "phone",
        .payload = "AQIDBA",
        .origin_node = local.shortId(),
        .hlc = server.nextMeshHlc(),
    };
    try e2ee_group_relay.stampOrigin(
        alloc,
        &record,
        &local.sign_kp,
        &origin_pubkey,
        &origin_sig,
    );
    const wire = try e2ee_group_relay.encode(alloc, record);
    defer alloc.free(wire);
    const verification = try server.e2ee_group_mesh_authority.verifyRecord(
        record,
        server.meshWallMs(),
        mesh_clock_mod.default_max_future_skew_ms,
    );
    const verified = switch (verification) {
        .verified => |identity| identity,
        else => return error.TestUnexpectedResult,
    };
    const admitted = try server.e2ee_group_mesh_authority.admitAuthorizedWithCustody(
        verified,
        peers,
        wire,
    );
    try std.testing.expect(admitted.admission == .accepted);
    try std.testing.expect(server.e2ee_group_mesh_authority.containsCustody(
        disconnected.shortId(),
        verified.relay_id,
    ));

    // A retry while C is down emits nothing and cannot retire its exact row.
    server.retryE2eeGroupCustody();
    try std.testing.expect(server.e2ee_group_mesh_authority.containsCustody(
        disconnected.shortId(),
        verified.relay_id,
    ));
    // Another authenticated direct peer cannot steal C's obligation.
    try std.testing.expect(!try server.e2ee_group_mesh_authority.acknowledge(
        ingress.shortId(),
        verified.relay_id,
    ));
    try std.testing.expect(try server.e2ee_group_mesh_authority.acknowledge(
        disconnected.shortId(),
        verified.relay_id,
    ));
    try std.testing.expectEqual(@as(usize, 0), server.e2ee_group_mesh_authority.custodyLen());
}

test "E2EEGROUP Helix seal refuses outstanding opaque custody without mutation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x54)), "e2ee-seal");
    defer ident.deinit();
    var server = Server.init(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .node_identity = &ident,
        .crypto_io = std.testing.io,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    var origin_pubkey: [e2ee_group_relay.pubkey_len]u8 = undefined;
    var origin_sig: [e2ee_group_relay.sig_len]u8 = undefined;
    var record = e2ee_group_relay.RelayRecord{
        .kind = .commit,
        .channel = "#seal",
        .source_prefix = "Local!local@node.test",
        .account = "local",
        .from_device = "phone",
        .payload = "AQIDBA",
        .origin_node = ident.shortId(),
        .hlc = server.nextMeshHlc(),
    };
    try e2ee_group_relay.stampOrigin(
        alloc,
        &record,
        &ident.sign_kp,
        &origin_pubkey,
        &origin_sig,
    );
    const wire = try e2ee_group_relay.encode(alloc, record);
    defer alloc.free(wire);
    const verification = try server.e2ee_group_mesh_authority.verifyRecord(
        record,
        server.meshWallMs(),
        mesh_clock_mod.default_max_future_skew_ms,
    );
    const verified = switch (verification) {
        .verified => |identity| identity,
        else => return error.TestUnexpectedResult,
    };
    _ = try server.e2ee_group_mesh_authority.admitAuthorizedWithCustody(
        verified,
        &.{99},
        wire,
    );

    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    server.world.lockWrite();
    const sealed = server.sealMandatoryStateUpgradeCheckpoints(&pieces, &blobs);
    server.world.unlockWrite();
    try std.testing.expect(sealed == null);
    try std.testing.expect(server.e2ee_group_mesh_authority.containsCustody(
        99,
        verified.relay_id,
    ));
    for (pieces.items) |piece| {
        try std.testing.expect(
            piece.kind != .mesh_checkpoint or
                !e2ee_group_mesh_authority.isCheckpoint(piece.bytes),
        );
    }
}

test "E2EEGROUP Helix carries receipt metadata and ACK_CONFIRM retires pending exact after adopt" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer ts.setCurrentReactor(null);

    var origin = try node_identity.fromSeed(
        @as([32]u8, @splat(0x56)),
        "e2ee-receipt-carry",
    );
    defer origin.deinit();
    const config = Config{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
        .node_id = origin.shortId(),
        .node_identity = &origin,
        .crypto_io = std.testing.io,
    };
    const predecessor = ts.createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(predecessor);
    defer predecessor.deinit();

    var origin_pubkey: [e2ee_group_relay.pubkey_len]u8 = undefined;
    var origin_sig: [e2ee_group_relay.sig_len]u8 = undefined;
    var record = e2ee_group_relay.RelayRecord{
        .kind = .commit,
        .channel = "#receipt-carry",
        .source_prefix = "Origin!origin@node.test",
        .account = "origin",
        .from_device = "phone",
        .payload = "AQIDBA",
        .origin_node = origin.shortId(),
        .hlc = predecessor.nextMeshHlc(),
    };
    try e2ee_group_relay.stampOrigin(
        alloc,
        &record,
        &origin.sign_kp,
        &origin_pubkey,
        &origin_sig,
    );
    const wire = try e2ee_group_relay.encode(alloc, record);
    defer alloc.free(wire);
    const verification = try predecessor.e2ee_group_mesh_authority.verifyRecord(
        record,
        predecessor.meshWallMs(),
        mesh_clock_mod.default_max_future_skew_ms,
    );
    const verified = switch (verification) {
        .verified => |identity| identity,
        else => return error.TestUnexpectedResult,
    };
    const ingress_peer: u64 = 0x4242;
    const first_retry_ms: u64 = 7_777_000;
    const admitted =
        try predecessor.e2ee_group_mesh_authority.admitAuthorizedWithCustodyAndIngress(
            verified,
            &.{},
            wire,
            ingress_peer,
            first_retry_ms,
        );
    try std.testing.expect(admitted.admission == .accepted);
    try std.testing.expectEqual(
        @as(usize, 0),
        predecessor.e2ee_group_mesh_authority.custodyLen(),
    );
    try std.testing.expect(predecessor.e2ee_group_mesh_authority.containsReceipt(
        ingress_peer,
        verified.relay_id,
    ));
    try std.testing.expect(predecessor.e2ee_group_mesh_authority.guard.hasPendingExact(
        verified.origin_pubkey,
        verified.hlc,
        verified.relay_id,
    ));
    try std.testing.expect(
        try predecessor.e2ee_group_mesh_authority.markReceiptAttempt(
            ingress_peer,
            verified.relay_id,
            first_retry_ms + 500,
        ),
    );
    const before = try predecessor.e2ee_group_mesh_authority.encodeCheckpoint(alloc);
    defer alloc.free(before);

    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    try ts.appendCurrentMandatoryUpgradeStateForTest(predecessor, &pieces, &blobs);

    const successor = ts.createTestServer(alloc, config) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.destroy(successor);
    defer successor.deinit();
    _ = try ts.adoptUpgradePiecesForTest(
        successor,
        pieces.items,
        "onyx-test-e2ee-receipt-carry",
    );
    ts.setCurrentReactor(null);

    const carried = try successor.e2ee_group_mesh_authority.encodeCheckpoint(alloc);
    defer alloc.free(carried);
    try std.testing.expectEqualSlices(u8, before, carried);
    try std.testing.expectEqual(
        @as(usize, 0),
        successor.e2ee_group_mesh_authority.custodyLen(),
    );
    try std.testing.expect(successor.e2ee_group_mesh_authority.containsReceipt(
        ingress_peer,
        verified.relay_id,
    ));
    const receipts = successor.e2ee_group_mesh_authority.receiptItems();
    try std.testing.expectEqual(@as(usize, 1), receipts.len);
    try std.testing.expectEqual(first_retry_ms + 500, receipts[0].retry_after_ms);
    try std.testing.expectEqual(@as(u32, 1), receipts[0].attempts);
    try std.testing.expect(successor.e2ee_group_mesh_authority.guard.hasPendingExact(
        verified.origin_pubkey,
        verified.hlc,
        verified.relay_id,
    ));

    try std.testing.expect(try successor.e2ee_group_mesh_authority.confirmIngress(
        ingress_peer,
        verified.relay_id,
    ));
    try std.testing.expect(!successor.e2ee_group_mesh_authority.containsReceipt(
        ingress_peer,
        verified.relay_id,
    ));
    try std.testing.expect(!successor.e2ee_group_mesh_authority.guard.hasPendingExact(
        verified.origin_pubkey,
        verified.hlc,
        verified.relay_id,
    ));
    try std.testing.expectEqual(
        e2ee_group_mesh_authority.IdentityLookup.duplicate,
        successor.e2ee_group_mesh_authority.probeIdentity(verified),
    );
}

test "E2EEGROUP Helix corrupt mandatory checkpoint leaves live authority byte exact" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    defer ts.setCurrentReactor(null);

    var fixture = Server.init(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer fixture.deinit();
    var blobs: std.ArrayList([]u8) = .empty;
    defer {
        for (blobs.items) |blob| alloc.free(blob);
        blobs.deinit(alloc);
    }
    var pieces: std.ArrayList(helix_live.StatePiece) = .empty;
    defer pieces.deinit(alloc);
    try ts.appendCurrentMandatoryUpgradeStateForTest(&fixture, &pieces, &blobs);
    var e2ee_checkpoint: ?[]const u8 = null;
    for (pieces.items) |piece| {
        if (piece.kind == .mesh_checkpoint and
            e2ee_group_mesh_authority.isCheckpoint(piece.bytes))
        {
            e2ee_checkpoint = piece.bytes;
            break;
        }
    }
    const corrupt = try alloc.dupe(u8, e2ee_checkpoint orelse
        return error.TestUnexpectedResult);
    defer alloc.free(corrupt);
    corrupt[corrupt.len - 1] ^= 1;
    try std.testing.expect(ts.replaceUpgradeFixtureAuthority(
        &pieces,
        .e2ee_group,
        .{
            .kind = .mesh_checkpoint,
            .bytes = corrupt,
            .min_supported = 2,
        },
    ));

    var successor = Server.init(alloc, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls_port = 0,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer successor.deinit();
    var kp = try node_identity.fromSeed(@as([32]u8, @splat(0x55)), "e2ee-adopt");
    defer kp.deinit();
    var origin_pubkey: [e2ee_group_relay.pubkey_len]u8 = undefined;
    var origin_sig: [e2ee_group_relay.sig_len]u8 = undefined;
    var sentinel = e2ee_group_relay.RelayRecord{
        .kind = .commit,
        .channel = "#sentinel",
        .source_prefix = "Sentinel!s@node.test",
        .account = "sentinel",
        .from_device = "phone",
        .payload = "AQIDBA",
        .origin_node = kp.shortId(),
        .hlc = successor.nextMeshHlc(),
    };
    try e2ee_group_relay.stampOrigin(
        alloc,
        &sentinel,
        &kp.sign_kp,
        &origin_pubkey,
        &origin_sig,
    );
    const sentinel_wire = try e2ee_group_relay.encode(alloc, sentinel);
    defer alloc.free(sentinel_wire);
    const sentinel_verification = try successor.e2ee_group_mesh_authority.verifyRecord(
        sentinel,
        successor.meshWallMs(),
        mesh_clock_mod.default_max_future_skew_ms,
    );
    const sentinel_verified = switch (sentinel_verification) {
        .verified => |identity| identity,
        else => return error.TestUnexpectedResult,
    };
    _ = try successor.e2ee_group_mesh_authority.admitAuthorizedWithCustody(
        sentinel_verified,
        &.{},
        sentinel_wire,
    );
    const before = try successor.e2ee_group_mesh_authority.encodeCheckpoint(alloc);
    defer alloc.free(before);

    _ = try ts.rejectUpgradePiecesForTest(
        &successor,
        pieces.items,
        "onyx-test-e2ee-group-corrupt-adopt",
    );
    ts.setCurrentReactor(null);
    const after = try successor.e2ee_group_mesh_authority.encodeCheckpoint(alloc);
    defer alloc.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
    try std.testing.expectEqual(@as(usize, 0), successor.e2ee_group_mesh_authority.custodyLen());
}

test "IDENTITY advertises self-signed portable account keys through user props" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try ts.addTestLocalClient(&server, "kain", "kain");
    const conn = server.connFor(id).?;

    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x51)));
    const public_hex = std.fmt.bytesToHex(kp.public_key.toBytes(), .lower);
    var transcript_buf: [account_identity.max_transcript_len]u8 = undefined;
    const msg = account_identity.transcript("kain", "primary", kp.public_key.toBytes(), &transcript_buf).?;
    const sig = try kp.sign(msg, null);
    const sig_hex = std.fmt.bytesToHex(sig.toBytes(), .lower);

    var add = irc_line.LineView{ .raw = "", .command = "IDENTITY" };
    add.params[0] = "ADD";
    add.params[1] = "primary";
    add.params[2] = &public_hex;
    add.params[3] = &sig_hex;
    add.param_count = 4;
    conn.send_len = 0;
    try server.handleIdentity(conn, &add);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "IDENTITY ADDED label=primary");

    const entity = ircx_prop_store.Entity{ .kind = .user, .id = "kain" };
    const ev = try server.props.getProp(entity, "identity.key.primary");
    try std.testing.expect(account_identity.parseClaimValue(ev.value) != null);

    var list_lv = irc_line.LineView{ .raw = "", .command = "IDENTITY" };
    list_lv.params[0] = "LIST";
    list_lv.param_count = 1;
    conn.send_len = 0;
    try server.handleIdentity(conn, &list_lv);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "IDENTITY KEY account=kain label=primary pub=");
    try ts.expectContains(conn.send_buf[0..conn.send_len], "IDENTITY END account=kain keys=1");

    var verify = irc_line.LineView{ .raw = "", .command = "IDENTITY" };
    verify.params[0] = "VERIFY";
    verify.params[1] = "kain";
    verify.params[2] = "primary";
    verify.params[3] = &public_hex;
    verify.params[4] = &sig_hex;
    verify.param_count = 5;
    conn.send_len = 0;
    try server.handleIdentity(conn, &verify);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "IDENTITY VERIFY account=kain label=primary result=valid");

    var status = irc_line.LineView{ .raw = "", .command = "IDENTITY" };
    status.params[0] = "STATUS";
    status.param_count = 1;
    conn.send_len = 0;
    try server.handleIdentity(conn, &status);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "IDENTITY STATUS account=kain keys=1");

    var del = irc_line.LineView{ .raw = "", .command = "IDENTITY" };
    del.params[0] = "DEL";
    del.params[1] = "primary";
    del.param_count = 2;
    conn.send_len = 0;
    try server.handleIdentity(conn, &del);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "IDENTITY DELETED label=primary");
    try std.testing.expectError(error.PropMissing, server.props.getProp(entity, "identity.key.primary"));
}

test "IDENTITY RESIDENCE publishes an account residence proof as a replicated user prop (fail-closed)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x61)), "local");
    defer ident.deinit();
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .node_id = ident.shortId(), .node_identity = &ident }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const id = try ts.addTestLocalClient(&server, "kain", "kain");
    const conn = server.connFor(id).?;

    const local_node = ident.shortId();
    var node_hex_buf: [16]u8 = undefined;
    const node_hex = try std.fmt.bufPrint(&node_hex_buf, "{x:0>16}", .{local_node});
    const now_ms = @as(u64, @intCast(@max(@as(i64, 0), platform.realtimeMillis())));
    const expiry_ms = now_ms + 10 * 60 * 1000;
    var expiry_buf: [24]u8 = undefined;
    const expiry_str = try std.fmt.bufPrint(&expiry_buf, "{d}", .{expiry_ms});

    // Sign a genuine residence binding with the account identity key.
    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x62)));
    var wire_buf: [account_identity.max_residence_len]u8 = undefined;
    const wire = account_identity.signResidence(
        .{ .account = "kain", .node = local_node, .epoch = 1, .expiry_ms = expiry_ms },
        kp,
        &wire_buf,
    ).?;
    var res_sig: [account_identity.signature_len]u8 = undefined;
    @memcpy(&res_sig, wire[wire.len - account_identity.signature_len ..]);
    const res_sig_hex = std.fmt.bytesToHex(res_sig, .lower);

    var lv = irc_line.LineView{ .raw = "", .command = "IDENTITY" };
    lv.params[0] = "RESIDENCE";
    lv.params[1] = node_hex;
    lv.params[2] = "1";
    lv.params[3] = expiry_str;
    lv.params[4] = &res_sig_hex;
    lv.param_count = 5;

    // Before ANY identity key is enrolled the proof cannot verify — fail-closed,
    // nothing stored, the account stays on the conservative UID path.
    conn.send_len = 0;
    try server.handleIdentity(conn, &lv);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL IDENTITY BAD_ASSERTION");

    // Enroll the identity key (the standard IDENTITY ADD path).
    const public_hex = std.fmt.bytesToHex(kp.public_key.toBytes(), .lower);
    var transcript_buf: [account_identity.max_transcript_len]u8 = undefined;
    const msg = account_identity.transcript("kain", "primary", kp.public_key.toBytes(), &transcript_buf).?;
    const add_sig = try kp.sign(msg, null);
    const add_sig_hex = std.fmt.bytesToHex(add_sig.toBytes(), .lower);
    var add = irc_line.LineView{ .raw = "", .command = "IDENTITY" };
    add.params[0] = "ADD";
    add.params[1] = "primary";
    add.params[2] = &public_hex;
    add.params[3] = &add_sig_hex;
    add.param_count = 4;
    conn.send_len = 0;
    try server.handleIdentity(conn, &add);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "IDENTITY ADDED label=primary");

    // Now the proof verifies and is stored under identity.residence.<node-hex>.
    conn.send_len = 0;
    try server.handleIdentity(conn, &lv);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "IDENTITY RESIDENCE PUBLISHED node=");
    const entity = ircx_prop_store.Entity{ .kind = .user, .id = "kain" };
    var rkey_buf: [account_identity.residence_prop_prefix.len + account_identity.residence_node_hex_len]u8 = undefined;
    const rkey = account_identity.residencePropKey(local_node, &rkey_buf).?;
    const stored = try server.props.getProp(entity, rkey);
    var stored_wire_buf: [account_identity.max_residence_len]u8 = undefined;
    const stored_wire = Server.decodeResidenceHex(stored.value, &stored_wire_buf).?;
    const parsed = account_identity.parseResidence(stored_wire).?;
    try std.testing.expectEqualStrings("kain", parsed.res.account);
    try std.testing.expectEqual(local_node, parsed.res.node);
    try std.testing.expectEqual(@as(u64, 1), parsed.res.epoch);

    // Epoch supersede floor: re-publishing the SAME epoch is a stale replay.
    conn.send_len = 0;
    try server.handleIdentity(conn, &lv);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL IDENTITY STALE_EPOCH");

    // Node binding: a proof naming a DIFFERENT node is refused outright.
    var wrong = lv;
    wrong.params[1] = "00000000deadbeef";
    conn.send_len = 0;
    try server.handleIdentity(conn, &wrong);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL IDENTITY WRONG_NODE");

    // A tampered signature at a fresh epoch never verifies.
    var bad_sig_hex = res_sig_hex;
    bad_sig_hex[0] = if (bad_sig_hex[0] == '0') '1' else '0';
    var tampered = lv;
    tampered.params[2] = "2";
    tampered.params[4] = &bad_sig_hex;
    conn.send_len = 0;
    try server.handleIdentity(conn, &tampered);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL IDENTITY BAD_ASSERTION");
}

test "secured Server canonicalizes configured node id to the identity short id" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x6a)), "boot-realistic");
    defer ident.deinit();
    try std.testing.expect(ident.shortId() != 1);

    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        // Mirrors the reference config plus the normally auto-loaded key.
        .node_id = 1,
        .node_identity = &ident,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    try std.testing.expectEqual(ident.shortId(), server.config.node_id);
}

// P1 (F1 account-key authority): the ENTITY_PROP ingest gate that makes the
// replicated `identity.key.*`/`identity.residence.*` pubkey source authoritative
// enough for residence trust. A Byzantine admitted peer must not be able to
// inject `identity.key.<victim>` = its own key; without this gate Design C's
// premise (the replicated pubkey is authoritative) is unmet.
fn makeEntityPropChange(
    kind: entity_prop_event.EntityKind,
    entity: []const u8,
    key: []const u8,
    value: []const u8,
    hlc: u64,
    origin_node: u64,
) struct {
    present: bool,
    kind: entity_prop_event.EntityKind,
    origin_node: u64,
    hlc: u64,
    entity: []const u8,
    key: []const u8,
    value: []const u8,
    owner: []const u8,
    origin_pubkey: []const u8,
    origin_sig: []const u8,
} {
    return .{
        .present = true,
        .kind = kind,
        .origin_node = origin_node,
        .hlc = hlc,
        .entity = entity,
        .key = key,
        .value = value,
        .owner = entity,
        .origin_pubkey = "", // unsigned path: entityPropOriginVerified ⇒ .unsigned ⇒ true
        .origin_sig = "",
    };
}

test "P1: identity.key ENTITY_PROP ingest rejects a REMOTE write for a LOCALLY-homed account (local SASL anchor)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x71)), "local");
    defer ident.deinit();
    const self_node = ident.shortId();
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .node_id = self_node, .node_identity = &ident }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    // kain is SASL-authenticated on THIS node ⇒ this node is kain's authoritative
    // home. Even with NO enrolled key yet (clock absent), a remote-origin write
    // for kain's identity key is a forgery and must be rejected fail-closed.
    _ = try ts.addTestLocalClient(&server, "kain", "kain");

    const byz_node: u64 = self_node ^ 0xABCD; // some other admitted peer
    var forged = makeEntityPropChange(.user, "kain", "identity.key.primary", "forged-key-value", 100, byz_node);
    try std.testing.expect(!server.applyRemoteEntityProp(&forged));
    // Nothing was stored: the victim's key is untouched.
    const entity = ircx_prop_store.Entity{ .kind = .user, .id = "kain" };
    try std.testing.expectError(error.PropMissing, server.props.getProp(entity, "identity.key.primary"));

    // A residence prop for the locally-homed account is likewise rejected from a
    // remote origin.
    var rkey_buf: [account_identity.residence_prop_prefix.len + account_identity.residence_node_hex_len]u8 = undefined;
    const rkey = account_identity.residencePropKey(byz_node, &rkey_buf).?;
    var forged_res = makeEntityPropChange(.user, "kain", rkey, "deadbeef", 100, byz_node);
    try std.testing.expect(!server.applyRemoteEntityProp(&forged_res));
}

test "E5E1 identity ENTITY_PROP ingest rejects every remote origin before LWW" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x72)), "local");
    defer ident.deinit();
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .node_id = ident.shortId(), .node_identity = &ident }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    // Neither an asserted home nor a later competing origin may establish the
    // retired replicated identity namespace.
    const home_a: u64 = 0xA;
    const byz_b: u64 = 0xB;
    const key_a = "home-A-key-value";
    var genuine = makeEntityPropChange(.user, "kain", "identity.key.primary", key_a, 100, home_a);
    try std.testing.expect(!server.applyRemoteEntityProp(&genuine));
    const entity = ircx_prop_store.Entity{ .kind = .user, .id = "kain" };
    try std.testing.expectError(error.PropMissing, server.props.getProp(entity, "identity.key.primary"));

    // A Byzantine peer B tries to OVERWRITE kain's key with its own, at a HIGHER
    // hlc so plain LWW would accept it — the origin binding rejects it.
    const key_b = "byzantine-B-value";
    var forged = makeEntityPropChange(.user, "kain", "identity.key.primary", key_b, 999, byz_b);
    try std.testing.expect(!server.applyRemoteEntityProp(&forged));
    try std.testing.expectError(error.PropMissing, server.props.getProp(entity, "identity.key.primary"));

    // Even the same asserted origin cannot rotate through ENTITY_PROP.
    const key_a2 = "home-A-rotated-v2";
    var rotate = makeEntityPropChange(.user, "kain", "identity.key.primary", key_a2, 200, home_a);
    try std.testing.expect(!server.applyRemoteEntityProp(&rotate));
    try std.testing.expectError(error.PropMissing, server.props.getProp(entity, "identity.key.primary"));
    try std.testing.expectEqual(@as(u64, 3), server.remote_identity_props_quarantined);
}

test "P1: a NON-identity user prop is NOT origin-bound (regression: ordinary ENTITY_PROP LWW is unchanged)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x73)), "local");
    defer ident.deinit();
    var server = Server.init(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0, .node_id = ident.shortId(), .node_identity = &ident }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    // An ordinary user prop is NOT an identity anchor: a later, higher-hlc write
    // from a different node applies via plain LWW (the gate must not over-reach).
    var first = makeEntityPropChange(.user, "bob", "display.pronouns", "they", 100, 0xA);
    try std.testing.expect(server.applyRemoteEntityProp(&first));
    var second = makeEntityPropChange(.user, "bob", "display.pronouns", "she", 200, 0xB);
    try std.testing.expect(server.applyRemoteEntityProp(&second));
    const entity = ircx_prop_store.Entity{ .kind = .user, .id = "bob" };
    try std.testing.expectEqualStrings("she", (try server.props.getProp(entity, "display.pronouns")).value);
}

test "ISUPPORT advertises ACCOUNTRESIDENCE only when the node has a mesh identity (account residence discovery)" {
    // Without a node identity the 005 burst is byte-identical (no token).
    const plain = try buildIsupportTokens(std.testing.allocator, .{ .port = 0 });
    defer freeIsupportTokens(std.testing.allocator, plain);
    for (plain) |tok| try std.testing.expect(!std.mem.startsWith(u8, tok, "ACCOUNTRESIDENCE="));

    var ident = try node_identity.fromSeed(@as([32]u8, @splat(0x63)), "local");
    defer ident.deinit();
    const with_ident = try buildIsupportTokens(std.testing.allocator, .{ .port = 0, .node_identity = &ident });
    defer freeIsupportTokens(std.testing.allocator, with_ident);
    var expected_buf: [64]u8 = undefined;
    const expected = try std.fmt.bufPrint(&expected_buf, "ACCOUNTRESIDENCE={x:0>16}", .{ident.shortId()});
    var found = false;
    for (with_ident) |tok| {
        if (std.mem.eql(u8, tok, expected)) found = true;
    }
    try std.testing.expect(found);
}

test "WEBAUTHN register + passwordless auth (ES256), with tamper/challenge/regression rejects" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-wa-e2e.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);

    const rp_id = "chat.example";
    const origin = "https://chat.example";
    const origins = [_][]const u8{origin};
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .crypto_io = std.testing.io,
        .webauthn_rp_id = rp_id,
        .webauthn_origins = &origins,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    // The passkey key pair (would live in the authenticator).
    const kp = WaEc.KeyPair.generate(std.testing.io);
    const sec1 = kp.public_key.toUncompressedSec1();
    var cose: [77]u8 = undefined;
    waBuildCoseEs256(sec1[1..33].*, sec1[33..65].*, &cose);
    const cred_id_raw = "kain-passkey-01"; // 15 bytes
    var cred_id_b64_buf: [base64url.encodedLen(cred_id_raw.len)]u8 = undefined;
    const cred_id_b64 = try base64url.encode(&cred_id_b64_buf, cred_id_raw);

    // ── REGISTER (logged-in client) ─────────────────────────────────────────
    const reg_id = try ts.addTestLocalClient(&server, "kain", "kain");
    const reg_conn = server.connFor(reg_id).?;
    reg_conn.is_tls = true;
    reg_conn.send_len = 0;
    var reg_lv = irc_line.LineView{ .raw = "", .command = "WEBAUTHN" };
    reg_lv.params[0] = "REGISTER";
    reg_lv.params[1] = "phone";
    reg_lv.params[2] = "correct horse battery staple";
    reg_lv.param_count = 3;
    try server.handleWebauthn(reg_conn, &reg_lv);
    const reg_chal = waTokenAfter(reg_conn.send_buf[0..reg_conn.send_len], "REGISTER-CHALLENGE ") orelse return error.TestUnexpectedResult;

    // Build the create clientDataJSON + registration authData (signCount 0).
    var cdj_buf: [512]u8 = undefined;
    const create_cdj = try std.fmt.bufPrint(&cdj_buf, "{{\"type\":\"webauthn.create\",\"challenge\":\"{s}\",\"origin\":\"{s}\"}}", .{ reg_chal, origin });
    var reg_ad_buf: [256]u8 = undefined;
    const reg_ad_len = waBuildRegAuthData(rp_id, 0, cred_id_raw, cose, &reg_ad_buf);
    var cdj_b64_buf: [1024]u8 = undefined;
    const cdj_b64 = try base64url.encode(&cdj_b64_buf, create_cdj);
    var ad_b64_buf: [512]u8 = undefined;
    const ad_b64 = try base64url.encode(&ad_b64_buf, reg_ad_buf[0..reg_ad_len]);

    reg_conn.send_len = 0;
    var rf_lv = irc_line.LineView{ .raw = "", .command = "WEBAUTHN" };
    rf_lv.params[0] = "REGISTER-FINISH";
    rf_lv.params[1] = cred_id_b64;
    rf_lv.params[2] = cdj_b64;
    rf_lv.params[3] = ad_b64;
    rf_lv.param_count = 4;
    try server.handleWebauthn(reg_conn, &rf_lv);
    // The result rides the Event Spine (`:server EVENT kain WEBAUTHN …`), NOT a
    // NOTICE — the onyx client consumes the WEBAUTHN EVENT plane.
    try ts.expectContains(reg_conn.send_buf[0..reg_conn.send_len], " EVENT kain WEBAUTHN REGISTERED");
    try std.testing.expect(std.mem.indexOf(u8, reg_conn.send_buf[0..reg_conn.send_len], " NOTICE ") == null);
    // The credential is now durably bound to "kain".
    var cred: services_mod.Services.WebauthnCredential = .{};
    try services.webauthnLookup(cred_id_b64, &cred);
    try std.testing.expectEqualStrings("kain", cred.account());

    // helper closure to run one AUTH → AUTH-FINISH on a fresh logged-out client.
    const Ceremony = struct {
        fn run(
            srv: *Server,
            nick: []const u8,
            keypair: WaEc.KeyPair,
            cid_b64: []const u8,
            rpid: []const u8,
            org: []const u8,
            sign_count: u32,
            tamper_sig: bool,
            wrong_challenge: bool,
        ) !*ConnState {
            const cid = try ts.addTestLocalClient(srv, nick, null);
            const c = srv.connFor(cid).?;
            c.is_tls = true;
            c.send_len = 0;
            var a_lv = irc_line.LineView{ .raw = "", .command = "WEBAUTHN" };
            a_lv.params[0] = "AUTH";
            a_lv.params[1] = "kain";
            a_lv.param_count = 2;
            try srv.handleWebauthn(c, &a_lv);
            const chal = waTokenAfter(c.send_buf[0..c.send_len], "AUTH-CHALLENGE ") orelse return error.TestUnexpectedResult;

            var used_chal_buf: [64]u8 = undefined;
            const used_chal = if (wrong_challenge) blk: {
                // A syntactically-valid but different 32-byte challenge.
                var raw: [32]u8 = @splat(0x5a);
                break :blk try base64url.encode(&used_chal_buf, &raw);
            } else chal;

            var jbuf: [512]u8 = undefined;
            const get_cdj = try std.fmt.bufPrint(&jbuf, "{{\"type\":\"webauthn.get\",\"challenge\":\"{s}\",\"origin\":\"{s}\"}}", .{ used_chal, org });
            var adbuf: [37]u8 = undefined;
            waBuildAuthData(rpid, sign_count, &adbuf);
            var der_buf: [WaEc.Signature.der_encoded_length_max]u8 = undefined;
            const der = waSignDer(keypair, &adbuf, get_cdj, &der_buf);

            var cdjb: [1024]u8 = undefined;
            const cdj_enc = try base64url.encode(&cdjb, get_cdj);
            var adb: [128]u8 = undefined;
            const ad_enc = try base64url.encode(&adb, &adbuf);
            var sigb: [256]u8 = undefined;
            const sig_enc = try base64url.encode(&sigb, der);
            // Tamper directly in the mutable backing buffer (base64url.encode
            // returned a const view into `sigb`).
            if (tamper_sig) sigb[sig_enc.len - 2] = if (sig_enc[sig_enc.len - 2] == 'A') 'B' else 'A';

            c.send_len = 0;
            var f_lv = irc_line.LineView{ .raw = "", .command = "WEBAUTHN" };
            f_lv.params[0] = "AUTH-FINISH";
            f_lv.params[1] = cid_b64;
            f_lv.params[2] = cdj_enc;
            f_lv.params[3] = ad_enc;
            f_lv.params[4] = sig_enc;
            f_lv.param_count = 5;
            try srv.handleWebauthn(c, &f_lv);
            return c;
        }
    };

    // ── Successful passwordless login (signCount 10 > stored 0) ──────────────
    const ok_conn = try Ceremony.run(&server, "logan", kp, cred_id_b64, rp_id, origin, 10, false, false);
    try std.testing.expectEqualStrings("kain", ok_conn.session.account().?);
    try ts.expectContains(ok_conn.send_buf[0..ok_conn.send_len], "You are now identified as kain");

    // ── Sign-count regression (5 <= stored 10) → rejected, not logged in ─────
    const regr_conn = try Ceremony.run(&server, "riley", kp, cred_id_b64, rp_id, origin, 5, false, false);
    try std.testing.expect(regr_conn.session.account() == null);
    try ts.expectContains(regr_conn.send_buf[0..regr_conn.send_len], "SIGN_COUNT_REGRESSION");

    // ── Tampered signature → rejected, not logged in ─────────────────────────
    const tamper_conn = try Ceremony.run(&server, "quinn", kp, cred_id_b64, rp_id, origin, 20, true, false);
    try std.testing.expect(tamper_conn.session.account() == null);
    try ts.expectContains(tamper_conn.send_buf[0..tamper_conn.send_len], "ASSERTION_FAILED");

    // ── Wrong challenge → rejected before signature check ────────────────────
    const wc_conn = try Ceremony.run(&server, "sasha", kp, cred_id_b64, rp_id, origin, 30, false, true);
    try std.testing.expect(wc_conn.session.account() == null);
    try ts.expectContains(wc_conn.send_buf[0..wc_conn.send_len], "CHALLENGE_MISMATCH");
}

test "WEBAUTHN LIST/RENAME ride the EVENT plane; CRED carries created_unix; RENAME round-trips" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-wa-event.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);

    // Bind a credential directly (the full ceremony is exercised elsewhere).
    const kp = WaEc.KeyPair.generate(std.testing.io);
    const sec1 = kp.public_key.toUncompressedSec1();
    var cose: [77]u8 = undefined;
    waBuildCoseEs256(sec1[1..33].*, sec1[33..65].*, &cose);
    const cred_id_raw = "kain-passkey-01";
    var cred_id_b64_buf: [base64url.encodedLen(cred_id_raw.len)]u8 = undefined;
    const cred_id_b64 = try base64url.encode(&cred_id_b64_buf, cred_id_raw);
    try services.webauthnBind("kain", cred_id_b64, &cose, 7, "phone", 1_700_000_000);

    const rp_id = "chat.example";
    const origins = [_][]const u8{"https://chat.example"};
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .crypto_io = std.testing.io,
        .webauthn_rp_id = rp_id,
        .webauthn_origins = &origins,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const cid = try ts.addTestLocalClient(&server, "kain", "kain");
    const conn = server.connFor(cid).?;
    conn.is_tls = true;

    // ── LIST: reply is an EVENT line (NOT a NOTICE) and carries created_unix ──
    conn.send_len = 0;
    var list_lv = irc_line.LineView{ .raw = "", .command = "WEBAUTHN" };
    list_lv.params[0] = "LIST";
    list_lv.param_count = 1;
    try server.handleWebauthn(conn, &list_lv);
    const list_out = conn.send_buf[0..conn.send_len];
    var exp_buf: [256]u8 = undefined;
    const exp_cred = try std.fmt.bufPrint(&exp_buf, " EVENT kain WEBAUTHN CRED {s} 7 1700000000 :phone", .{cred_id_b64});
    try ts.expectContains(list_out, exp_cred);
    try ts.expectContains(list_out, " EVENT kain WEBAUTHN LIST :end (1)");
    try std.testing.expect(std.mem.indexOf(u8, list_out, " NOTICE ") == null);

    // ── RENAME: relabels the passkey, replies via the EVENT plane, round-trips ──
    conn.send_len = 0;
    var ren_lv = irc_line.LineView{ .raw = "", .command = "WEBAUTHN" };
    ren_lv.params[0] = "RENAME";
    ren_lv.params[1] = cred_id_b64;
    ren_lv.params[2] = "laptop";
    ren_lv.param_count = 3;
    try server.handleWebauthn(conn, &ren_lv);
    const ren_out = conn.send_buf[0..conn.send_len];
    var exp2_buf: [256]u8 = undefined;
    const exp_ren = try std.fmt.bufPrint(&exp2_buf, " EVENT kain WEBAUTHN RENAMED {s} :laptop", .{cred_id_b64});
    try ts.expectContains(ren_out, exp_ren);
    try std.testing.expect(std.mem.indexOf(u8, ren_out, " NOTICE ") == null);

    // The new label is durable; sign_count + created_unix are preserved.
    var cred: services_mod.Services.WebauthnCredential = .{};
    try services.webauthnLookup(cred_id_b64, &cred);
    try std.testing.expectEqualStrings("laptop", cred.label());
    try std.testing.expectEqual(@as(u32, 7), cred.sign_count);
    try std.testing.expectEqual(@as(i64, 1_700_000_000), cred.created_unix);

    // ── RENAME of an unbound id → NOT_FOUND FAIL (still not a NOTICE) ──
    conn.send_len = 0;
    var missing_id_buf: [base64url.encodedLen("nope-nope-nope-01".len)]u8 = undefined;
    const missing_id = try base64url.encode(&missing_id_buf, "nope-nope-nope-01");
    var bad_lv = irc_line.LineView{ .raw = "", .command = "WEBAUTHN" };
    bad_lv.params[0] = "RENAME";
    bad_lv.params[1] = missing_id;
    bad_lv.params[2] = "ghost";
    bad_lv.param_count = 3;
    try server.handleWebauthn(conn, &bad_lv);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "NOT_FOUND");
}

test "WEBAUTHN malformed base64 rejected without panic" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "server-wa-bad.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);

    const origins = [_][]const u8{"https://chat.example"};
    var server = Server.init(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .crypto_io = std.testing.io,
        .webauthn_rp_id = "chat.example",
        .webauthn_origins = &origins,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();

    const reg_id = try ts.addTestLocalClient(&server, "kain", "kain");
    const conn = server.connFor(reg_id).?;
    conn.is_tls = true;

    // Arm a register challenge, then hand REGISTER-FINISH garbage base64. Must be
    // a graceful FAIL, never a panic, and it consumes the single-use challenge.
    conn.send_len = 0;
    var reg_lv = irc_line.LineView{ .raw = "", .command = "WEBAUTHN" };
    reg_lv.params[0] = "REGISTER";
    reg_lv.params[1] = "";
    reg_lv.params[2] = "correct horse battery staple";
    reg_lv.param_count = 3;
    try server.handleWebauthn(conn, &reg_lv);

    conn.send_len = 0;
    var rf = irc_line.LineView{ .raw = "", .command = "WEBAUTHN" };
    rf.params[0] = "REGISTER-FINISH";
    rf.params[1] = "validcredid";
    rf.params[2] = "!!!not-base64!!!";
    rf.params[3] = "@@@also-bad@@@";
    rf.param_count = 4;
    try server.handleWebauthn(conn, &rf);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "FAIL WEBAUTHN");

    // Challenge was single-use: a second FINISH now reports NO_PENDING.
    conn.send_len = 0;
    try server.handleWebauthn(conn, &rf);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "NO_PENDING");
}

// ── WEBAUTHN passkey-label exploit corpus ──────────────────────────────────
//
// The passkey label is user-controlled text that is stored durably (base64url,
// so control bytes survive) and later reflected back to the caller on the
// Event Spine (`WEBAUTHN CRED …`, `WEBAUTHN RENAMED …`). The attack class is
// CWE-93 CRLF/command injection through a smuggled label, plus the robustness
// gap of a control-laden label poisoning the durable record so LIST silently
// drops that credential's line. These assert fail-closed: rejected at the
// input boundary (BAD_LABEL), no poison stored, no forged wire line — and the
// Event-Spine render firewall still holds as the last line of defence.

/// Bind a throwaway ES256 passkey to `account` under `services`, returning the
/// base64url credential id (borrowing `id_buf`). Keeps the exploit tests below
/// focused on the label/ownership surface, not the full ceremony.
fn waBindTestCred(
    services: *services_mod.Services,
    account: []const u8,
    cred_id_raw: []const u8,
    label: []const u8,
    id_buf: []u8,
) ![]const u8 {
    const kp = WaEc.KeyPair.generate(std.testing.io);
    const sec1 = kp.public_key.toUncompressedSec1();
    var cose: [77]u8 = undefined;
    waBuildCoseEs256(sec1[1..33].*, sec1[33..65].*, &cose);
    const cred_id_b64 = try base64url.encode(id_buf, cred_id_raw);
    try services.webauthnBind(account, cred_id_b64, &cose, 1, label, 1_700_000_000);
    return cred_id_b64;
}

test "exploit: WEBAUTHN RENAME rejects a CRLF-smuggled label (no poison stored, no wire injection)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "exploit-wa-rename.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);
    var id_buf: [base64url.encodedLen("kain-key-01".len)]u8 = undefined;
    const cred_id_b64 = try waBindTestCred(&services, "kain", "kain-key-01", "phone", &id_buf);

    const origins = [_][]const u8{"https://chat.example"};
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .crypto_io = std.testing.io,
        .webauthn_rp_id = "chat.example",
        .webauthn_origins = &origins,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const cid = try ts.addTestLocalClient(server, "kain", "kain");
    const conn = server.connFor(cid).?;
    conn.is_tls = true;

    // A label carrying CR/LF and a forged trailing IRC command. The handler
    // must reject it at the boundary — never store it, never render it.
    conn.send_len = 0;
    var lv = irc_line.LineView{ .raw = "", .command = "WEBAUTHN" };
    lv.params[0] = "RENAME";
    lv.params[1] = cred_id_b64;
    lv.params[2] = "pwn\r\nPRIVMSG #ops :hijacked-via-label";
    lv.param_count = 3;
    try server.handleWebauthn(conn, &lv);
    const out = conn.send_buf[0..conn.send_len];

    // Fail-closed: a clean BAD_LABEL reply, and NO forged command on the wire.
    try ts.expectContains(out, "BAD_LABEL");
    try std.testing.expect(std.mem.indexOf(u8, out, "PRIVMSG") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "hijacked") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "RENAMED") == null);

    // The durable label is UNCHANGED — no poison reached the store.
    var cred: services_mod.Services.WebauthnCredential = .{};
    try services.webauthnLookup(cred_id_b64, &cred);
    try std.testing.expectEqualStrings("phone", cred.label());
}

test "exploit: WEBAUTHN REGISTER rejects a control-byte label before arming a challenge" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "exploit-wa-register.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);

    const origins = [_][]const u8{"https://chat.example"};
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .crypto_io = std.testing.io,
        .webauthn_rp_id = "chat.example",
        .webauthn_origins = &origins,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const cid = try ts.addTestLocalClient(server, "kain", "kain");
    const conn = server.connFor(cid).?;
    conn.is_tls = true;
    try std.testing.expect(conn.webauthn_pending.kind == .none);

    conn.send_len = 0;
    var lv = irc_line.LineView{ .raw = "", .command = "WEBAUTHN" };
    lv.params[0] = "REGISTER";
    lv.params[1] = "nul\x00and\x0anewline";
    lv.param_count = 2;
    try server.handleWebauthn(conn, &lv);

    try ts.expectContains(conn.send_buf[0..conn.send_len], "BAD_LABEL");
    // Fail-closed: no challenge was minted, so a follow-up FINISH has nothing.
    try std.testing.expect(conn.webauthn_pending.kind == .none);
}

test "exploit: WEBAUTHN RENAME cannot relabel another account's passkey (ownership gate)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "exploit-wa-owner.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("mallory", "correct horse battery staple", &scratch);
    _ = try services.registerAccount("kain", "hunter2 hunter2 hunter2 xy", &scratch);
    var id_buf: [base64url.encodedLen("mallory-key-01".len)]u8 = undefined;
    const victim_cred = try waBindTestCred(&services, "mallory", "mallory-key-01", "mallory-key", &id_buf);

    const origins = [_][]const u8{"https://chat.example"};
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .crypto_io = std.testing.io,
        .webauthn_rp_id = "chat.example",
        .webauthn_origins = &origins,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    // The attacker is logged in as kain and targets mallory's credential id.
    const cid = try ts.addTestLocalClient(server, "kain", "kain");
    const conn = server.connFor(cid).?;
    conn.is_tls = true;

    conn.send_len = 0;
    var lv = irc_line.LineView{ .raw = "", .command = "WEBAUTHN" };
    lv.params[0] = "RENAME";
    lv.params[1] = victim_cred;
    lv.params[2] = "stolen";
    lv.param_count = 3;
    try server.handleWebauthn(conn, &lv);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "NOT_OWNED");

    // Mallory's label is untouched — no cross-account write.
    var cred: services_mod.Services.WebauthnCredential = .{};
    try services.webauthnLookup(victim_cred, &cred);
    try std.testing.expectEqualStrings("mallory-key", cred.label());
}

test "exploit: webauthnReply drops a CRLF-bearing body (Event-Spine render firewall, last line of defence)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try services_mod.OroStore.open(std.testing.allocator, std.testing.io, tmp.dir, "exploit-wa-firewall.wal");
    defer store.deinit();
    var services = services_mod.Services.init(&store, null);
    var scratch: [1024]u8 = undefined;
    _ = try services.registerAccount("kain", "correct horse battery staple", &scratch);

    const origins = [_][]const u8{"https://chat.example"};
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .account_services = &services,
        .crypto_io = std.testing.io,
        .webauthn_rp_id = "chat.example",
        .webauthn_origins = &origins,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const cid = try ts.addTestLocalClient(server, "kain", "kain");
    const conn = server.connFor(cid).?;
    conn.is_tls = true;

    // Even if a future caller forgot the input-boundary guard and handed a body
    // with embedded CR/LF straight to webauthnReply, the Event-Spine renderer
    // must refuse it — nothing is appended to the connection.
    conn.send_len = 0;
    try server.webauthnReply(conn, "RENAMED x :evil\r\nPRIVMSG #ops :forged");
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);

    // A control-free body still renders as a normal EVENT line (guard is not
    // over-broad — it drops only the hostile input).
    conn.send_len = 0;
    try server.webauthnReply(conn, "STATUS :0 passkey(s) registered");
    try ts.expectContains(conn.send_buf[0..conn.send_len], " EVENT kain WEBAUTHN STATUS :0 passkey(s) registered");
}
