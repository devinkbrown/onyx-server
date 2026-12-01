// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Feature, privacy, channel preset, media ABR, and hot-path locking tests
//! extracted from `server.zig`.

const std = @import("std");
const builtin = @import("builtin");

const srv = @import("../server.zig");
const ts = srv.TestSupport;
const irc_line = srv.irc_line;
const cloak = @import("../../proto/cloak.zig");

test "CompletionHandler.onCompletion short-circuits .other without acquiring world.lockWrite" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const server = ts.createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    // Hold world.lockWrite on the same thread: if .other attempted to acquire
    // the non-recursive world lock, this call would deadlock immediately.
    server.world.lockWrite();
    defer server.world.unlockWrite();
    var handler = ts.CompletionHandler{ .server = server };
    handler.onCompletion(.other);
    try std.testing.expect(handler.err == null);
}

test "PRIVACY and VHOST PREVIEW report visibility and linkability without mutating state or leaking real IP" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer ts.clearCurrentReactor();
    const allocator = std.testing.allocator;
    const server = ts.createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .cloak_key = cloak.SecretKey.init(@as([cloak.key_len]u8, @splat(0x73))),
        .cloak_anon_epoch_secs = 14 * 86_400,
        .cloak_account = true,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    ts.setCurrentReactor(&server.reactors[0]);
    const id = try ts.addTestLocalClient(server, "Alice", null);
    const conn = server.connFor(id).?;
    conn.session.registration.registered = true;
    conn.send_armed = true;
    server.applyAcceptedAddress(conn, .{ .ipv4 = .{ 203, 0, 113, 55 } });
    const initial_host = try allocator.dupe(u8, conn.session.host());
    defer allocator.free(initial_host);
    try std.testing.expect(std.mem.endsWith(u8, initial_host, ".opq4.onyx"));

    const priv_cur = try irc_line.parseLine("PRIVACY");
    try server.handlePrivacy(conn, &priv_cur);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "PRIVACY PREVIEW kind=current");
    try ts.expectContains(conn.send_buf[0..conn.send_len], "rotation_days=14");
    try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], "203.0.113.55") == null);
    try std.testing.expectEqualStrings(initial_host, conn.session.host());

    conn.send_len = 0;
    const login_prev = try irc_line.parseLine("VHOST PREVIEW LOGIN Alice");
    try server.handleVhost(id, conn, &login_prev);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "kind=login host=alice.users.onyx source=account_cloak linkability=account_linked");
    try std.testing.expectEqualStrings(initial_host, conn.session.host());
}

test "PRESET CREATE and APPLY enforce exact modes, history-policy, and Q01 concealment" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer ts.clearCurrentReactor();
    const allocator = std.testing.allocator;
    const server = ts.createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    ts.setCurrentReactor(&server.reactors[0]);
    const alice_id = try ts.addTestLocalClient(server, "Alice", "alice");
    const bob_id = try ts.addTestLocalClient(server, "Bob", "bob");
    const alice = server.connFor(alice_id).?;
    const bob = server.connFor(bob_id).?;
    alice.session.registration.registered = true;
    bob.session.registration.registered = true;
    alice.send_armed = true;
    bob.send_armed = true;

    const create_p = try irc_line.parseLine("PRESET CREATE #secret_room private");
    try server.handlePreset(alice_id, alice, &create_p);
    try std.testing.expect(server.world.channelExists("#secret_room"));
    try std.testing.expect(server.world.channelHasFlag("#secret_room", .secret));
    try std.testing.expect(server.world.channelHasFlag("#secret_room", .invite_only));
    try std.testing.expect(server.world.channelHasFlag("#secret_room", .no_external));
    try std.testing.expect(server.world.channelHasFlag("#secret_room", .topic_ops));
    const pol = try server.props.getProp(.{ .kind = .channel, .id = "#secret_room" }, "history-policy");
    try std.testing.expectEqualStrings("members", pol.value);

    // Q01 concealment: non-member Bob gets 403 ERR_NOSUCHCHANNEL on secret #secret_room
    // identical to an absent #missing_room.
    const apply_secret = try irc_line.parseLine("PRESET APPLY #secret_room public");
    try server.handlePreset(bob_id, bob, &apply_secret);
    const bob_secret = try allocator.dupe(u8, bob.send_buf[0..bob.send_len]);
    defer allocator.free(bob_secret);
    bob.send_len = 0;

    const apply_missing = try irc_line.parseLine("PRESET APPLY #missing_room public");
    try server.handlePreset(bob_id, bob, &apply_missing);
    try ts.expectContains(bob_secret, " 403 Bob #secret_room :No such channel");
    try ts.expectContains(bob.send_buf[0..bob.send_len], " 403 Bob #missing_room :No such channel");
}

test "MEDIA ABR enforces stateful hysteresis and keyframe cooldown across reports" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer ts.clearCurrentReactor();
    const allocator = std.testing.allocator;
    const server = ts.createTestServer(allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    ts.setCurrentReactor(&server.reactors[0]);
    server.start();

    const id = try ts.addTestLocalClient(server, "Viewer", null);
    _ = try server.world.join("#abr", srv.worldIdFromClient(id));
    const conn = server.connFor(id).?;
    conn.send_armed = true;
    try ts.joinTestMedia(server, id, conn, "MEDIA JOIN #abr voice");
    try server.native_media.register("#abr", "Viewer", .voice, 21, .{});
    defer server.native_media.unregister("#abr", "Viewer");

    // First congested report admits a keyframe and selects layer 0.
    conn.send_len = 0;
    const first = try irc_line.parseLine("MEDIA ABR #abr 300 200 10 20");
    try server.handleMedia(id, conn, &first);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "keyframe=true");
    try ts.expectContains(conn.send_buf[0..conn.send_len], "spatial<=0");

    // Immediate repeated congested report within cooldown suppresses keyframe spam.
    conn.send_len = 0;
    const spam = try irc_line.parseLine("MEDIA ABR #abr 300 200 10 20");
    try server.handleMedia(id, conn, &spam);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "keyframe=false");
    try std.testing.expect(server.media_abr.total_keyframes_suppressed >= 1);
}
