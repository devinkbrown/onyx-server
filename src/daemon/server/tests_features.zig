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
    const before_skipped = server.stats.completion_other_skipped_total.load(.acquire);
    var handler = ts.CompletionHandler{ .server = server };
    handler.onCompletion(.other);
    try std.testing.expect(handler.err == null);
    try std.testing.expectEqual(before_skipped + 1, server.stats.completion_other_skipped_total.load(.acquire));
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

test "MEDIA SOUNDCHECK, HEALTH, LAYOUT, and CONTENT return advisor verdicts under membership gate" {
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

    const id = try ts.addTestLocalClient(server, "Caller", null);
    _ = try server.world.join("#adv", srv.worldIdFromClient(id));
    const conn = server.connFor(id).?;
    conn.send_armed = true;
    try ts.joinTestMedia(server, id, conn, "MEDIA JOIN #adv voice");

    conn.send_len = 0;
    const sc = try irc_line.parseLine("MEDIA SOUNDCHECK #adv peak=-10 noise=-58 rtt=25 jitter=4 loss=0");
    try server.handleMedia(id, conn, &sc);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "SOUNDCHECK #adv grade=excellent");

    conn.send_len = 0;
    const hl = try irc_line.parseLine("MEDIA HEALTH #adv");
    try server.handleMedia(id, conn, &hl);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "HEALTH #adv Caller grade=");
    try ts.expectContains(conn.send_buf[0..conn.send_len], "HEALTH-END #adv count=1");

    conn.send_len = 0;
    const ly = try irc_line.parseLine("MEDIA LAYOUT #adv grid tiles=4 kbps=1600");
    try server.handleMedia(id, conn, &ly);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "LAYOUT #adv mode=grid");

    conn.send_len = 0;
    const ct = try irc_line.parseLine("MEDIA CONTENT #adv text");
    try server.handleMedia(id, conn, &ct);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "CONTENT #adv kind=text fps=5");

    // Pre-join SOUNDCHECK `*` and bare `key=val` work without joining a channel;
    // channel-targeted SOUNDCHECK by a non-member still returns 442.
    const outsider = try ts.addTestLocalClient(server, "Outsider", null);
    const out_conn = server.connFor(outsider).?;
    out_conn.send_armed = true;

    out_conn.send_len = 0;
    const sc_star = try irc_line.parseLine("MEDIA SOUNDCHECK * peak=-10 noise=-58 rtt=25 jitter=4 loss=0");
    try server.handleMedia(outsider, out_conn, &sc_star);
    try ts.expectContains(out_conn.send_buf[0..out_conn.send_len], "SOUNDCHECK * grade=excellent");

    out_conn.send_len = 0;
    const sc_bare = try irc_line.parseLine("MEDIA SOUNDCHECK peak=-1");
    try server.handleMedia(outsider, out_conn, &sc_bare);
    try ts.expectContains(out_conn.send_buf[0..out_conn.send_len], "SOUNDCHECK * grade=poor");
    try ts.expectContains(out_conn.send_buf[0..out_conn.send_len], "advice=clipping");

    out_conn.send_len = 0;
    const sc_chan = try irc_line.parseLine("MEDIA SOUNDCHECK #adv peak=-10 noise=-58");
    try server.handleMedia(outsider, out_conn, &sc_chan);
    try ts.expectContains(out_conn.send_buf[0..out_conn.send_len], " 442 ");

    // MEDIA LAYER stays harmless when no physical routed leg exists for the caller.
    conn.send_len = 0;
    const layer = try irc_line.parseLine("MEDIA LAYER #adv 1 2");
    try server.handleMedia(id, conn, &layer);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "LAYER #adv spatial<=1 temporal<=2");
}

test "MESH REHEARSE, DIAG BUNDLE, CONFIG PREVIEW, SESSION HEALTH/INSPECT, HELP SEARCH, and validation cache" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer ts.clearCurrentReactor();
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    const proposed_toml = "server_name = \"boot.test\"\n[limits]\nnick_delay = 5000\n";
    try tmp.dir.writeFile(io, .{ .sub_path = "preview.toml", .data = proposed_toml });
    const cfg_path = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/preview.toml", .{tmp.sub_path});
    defer allocator.free(cfg_path);

    const server = ts.createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = io,
        .config_path = cfg_path,
        .boot_config_text = "server_name = \"boot.test\"\n[limits]\nnick_delay = 1000\n",
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    ts.setCurrentReactor(&server.reactors[0]);

    const id = try ts.addTestLocalClient(server, "OpUser", "opacct");
    const conn = server.connFor(id).?;
    conn.session.registration.registered = true;
    conn.send_armed = true;

    // Hot validation cache tracks misses then hits without leaking into Prometheus until queried.
    try std.testing.expect(server.isChannelNameCached("#hotroom"));
    try std.testing.expect(server.isChannelNameCached("#hotroom"));
    try std.testing.expectEqual(@as(u64, 1), server.validation_cache.hits());
    try std.testing.expectEqual(@as(u64, 1), server.validation_cache.misses());
    try std.testing.expectEqual(@as(u64, 1), server.stats.validation_cache_hits_total.load(.acquire));

    // MESH REHEARSE subcommands
    for ([_][]const u8{
        "MESH REHEARSE TOPOLOGY",
        "MESH REHEARSE LOSS drop=25",
        "MESH REHEARSE DRAIN rate=100",
        "MESH REHEARSE BUDGETS",
    }) |cmd| {
        conn.send_len = 0;
        const p = try irc_line.parseLine(cmd);
        try server.handleMesh(conn, &p);
        try ts.expectContains(conn.send_buf[0..conn.send_len], "MESH REHEARSE ");
    }

    // CONFIG PREVIEW (read-only diff)
    conn.send_len = 0;
    const cfg_p = try irc_line.parseLine("CONFIG PREVIEW");
    try server.handleConfig(conn, &cfg_p);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "CONFIG PREVIEW field limits.nick_delay: reloadable");

    // DIAG BUNDLE includes validation cache and .other skip telemetry.
    conn.send_len = 0;
    const diag_p = try irc_line.parseLine("DIAG BUNDLE");
    try server.handleDiag(conn, &diag_p);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "DIAG BUNDLE perf");
    try ts.expectContains(conn.send_buf[0..conn.send_len], "valcache_hits=1");
    try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], "sst_") == null);

    // SESSION HEALTH & SESSION INSPECT expose summary without raw bearer tokens.
    server.trackSession(id, conn);
    conn.send_len = 0;
    const sh = try irc_line.parseLine("SESSION HEALTH");
    try server.handleSession(id, conn, &sh);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "SESSION HEALTH account=opacct status=healthy attachments=1 attached=1");
    try std.testing.expect(std.mem.indexOf(u8, conn.send_buf[0..conn.send_len], "sst_") == null);

    conn.send_len = 0;
    const si = try irc_line.parseLine("SESSION INSPECT");
    try server.handleSession(id, conn, &si);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "SESSION INSPECT account=opacct status=healthy current_attached=true");

    // HELP SEARCH delegates safely through help_catalog.
    conn.send_len = 0;
    const hs = try irc_line.parseLine("HELP SEARCH mesh");
    try server.handleHelp(conn, &hs);
    try ts.expectContains(conn.send_buf[0..conn.send_len], "MESH");
}

test "threaded server: CONFIG and DIAG enforce operator privileges on module dispatch" {
    const Server = srv.Server;
    var server = Server.init(std.testing.allocator, ts.multiOperTestConfig(0)) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const port = try server.boundPort();
    var run = std.atomic.Value(bool).init(true);
    var thr = try std.Thread.spawn(.{}, Server.runThreaded, .{ &server, &run });
    defer {
        run.store(false, .release);
        if (ts.connectLoopback(port)) |wfd| ts.closeFd(wfd) else |_| {}
        thr.join();
    }

    const clients = try std.testing.allocator.alloc(ts.LiveClient, 2);
    defer std.testing.allocator.free(clients);
    const fd_op = ts.connectLoopback(port) catch return error.SkipZigTest;
    defer ts.closeFd(fd_op);
    const fd_user = ts.connectLoopback(port) catch return error.SkipZigTest;
    defer ts.closeFd(fd_user);
    clients[0] = .{ .fd = fd_op };
    clients[1] = .{ .fd = fd_user };
    const op = &clients[0];
    const usr = &clients[1];

    try ts.saslPlainPrelude(fd_op, "admin", "onyx");
    try ts.writeAllFd(fd_op, "NICK OpDoc\r\nUSER op 0 * :Op\r\n");
    try ts.recvUntil(op, " 381 OpDoc ", 300);

    try ts.writeAllFd(fd_user, "NICK Plain\r\nUSER p 0 * :Plain\r\n");
    try ts.recvUntil(usr, " 001 Plain ", 300);

    usr.reset();
    try ts.writeAllFd(fd_user, "DIAG BUNDLE\r\n");
    try ts.recvUntil(usr, " 481 Plain ", 300);
    usr.reset();
    try ts.writeAllFd(fd_user, "CONFIG PREVIEW\r\n");
    try ts.recvUntil(usr, " 481 Plain ", 300);

    op.reset();
    try ts.writeAllFd(fd_op, "DIAG BUNDLE\r\n");
    try ts.recvUntil(op, "DIAG BUNDLE perf", 300);
    op.reset();
    try ts.writeAllFd(fd_op, "MESH REHEARSE TOPOLOGY\r\n");
    try ts.recvUntil(op, "MESH REHEARSE TOPOLOGY", 300);
}

test "mediaRecordTap records real VP8 keyframe dimensions instead of 16x16" {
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

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const rec_dir = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/vp8rec", .{tmp.sub_path});
    defer allocator.free(rec_dir);
    server.config.crypto_io = std.testing.io;
    server.config.media_recording_enabled = true;
    server.config.media_recording_dir = rec_dir;
    server.config.media_recording_max_total_bytes = 64 * 1024;
    try std.testing.expect(server.startMediaRecorder("#vp8"));
    const active = server.media_recorders.get("#vp8").?;

    // RFC 7741 descriptor (X=1, S=1, PID=0, I=1(M=0)) + RFC 6386 1280x720 VP8 keyframe.
    const rtp_vp8_kf = [_]u8{ 0x90, 0x80, 0x11, 0x10, 0x00, 0x00, 0x9d, 0x01, 0x2a, 0x00, 0x05, 0xd0, 0x02 };
    const tap = (@import("../native_media_link.zig")).TapEvent{
        .transport = .webrtc_rtp,
        .channel = "#vp8",
        .participant = "alice",
        .kind = .video,
        .codec = .vp8,
        .timestamp = 90000,
        .payload = &rtp_vp8_kf,
    };
    srv.LinuxServer.mediaRecordTap(server, tap);
    server.drainMediaRecorders();
    try std.testing.expectEqual(@as(usize, 1), active.track_count);
    try std.testing.expectEqual(@as(u32, 1280), active.tracks[0].width);
    try std.testing.expectEqual(@as(u32, 720), active.tracks[0].height);
    try std.testing.expect(server.stopMediaRecorder("#vp8"));
    server.drainMediaRecorders();
}

test "WS media datagram BLAKE3 ring deduplicates loops and wraps cleanly past 256 entries" {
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

    try std.testing.expect(server.markMediaWsDatagramSeen("#room", "frame-1"));
    // Repeated delivery (e.g. A->B->C->A triangle loop) is suppressed.
    try std.testing.expect(!server.markMediaWsDatagramSeen("#room", "frame-1"));
    // Distinct channel or payload is admitted.
    try std.testing.expect(server.markMediaWsDatagramSeen("#other", "frame-1"));
    try std.testing.expect(server.markMediaWsDatagramSeen("#room", "frame-2"));
    // Insert 254 more unique items (total 257 > ring cap 256) to evict frame-1.
    var pbuf: [24]u8 = undefined;
    for (0..254) |i| {
        const p = try std.fmt.bufPrint(&pbuf, "evict-{d}", .{i});
        try std.testing.expect(server.markMediaWsDatagramSeen("#room", p));
    }
    try std.testing.expect(server.markMediaWsDatagramSeen("#room", "frame-1"));
}

test "MEDIA STAGE opt-in moderation enforces chanop, promotion, demotion, and off toggle" {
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

    const mod_id = try ts.addTestLocalClient(server, "Mod", null);
    const spk_id = try ts.addTestLocalClient(server, "Speaker", null);
    _ = try server.world.join("#stage", srv.worldIdFromClient(mod_id));
    _ = try server.world.join("#stage", srv.worldIdFromClient(spk_id));
    // First joiner is chanop; verify non-op cannot toggle stage moderation.
    const mod_conn = server.connFor(mod_id).?;
    const spk_conn = server.connFor(spk_id).?;
    mod_conn.send_armed = true;
    spk_conn.send_armed = true;
    try ts.joinTestMedia(server, mod_id, mod_conn, "MEDIA JOIN #stage voice");
    try ts.joinTestMedia(server, spk_id, spk_conn, "MEDIA JOIN #stage voice");

    spk_conn.send_len = 0;
    const denied = try irc_line.parseLine("MEDIA STAGE #stage on");
    try server.handleMedia(spk_id, spk_conn, &denied);
    try ts.expectContains(spk_conn.send_buf[0..spk_conn.send_len], "CHANOP_REQUIRED");

    mod_conn.send_len = 0;
    const on = try irc_line.parseLine("MEDIA STAGE #stage on");
    try server.handleMedia(mod_id, mod_conn, &on);
    try ts.expectContains(mod_conn.send_buf[0..mod_conn.send_len], "action=on moderated=true");

    // Unpromoted participant is blocked on SPEAKING on.
    spk_conn.send_len = 0;
    const speak_on = try irc_line.parseLine("MEDIA SPEAKING #stage voice on");
    try server.handleMedia(spk_id, spk_conn, &speak_on);
    try ts.expectContains(spk_conn.send_buf[0..spk_conn.send_len], "STAGE_NOT_PROMOTED");

    // Raise + promote unlocks SPEAKING on.
    spk_conn.send_len = 0;
    const raise = try irc_line.parseLine("MEDIA STAGE #stage raise");
    try server.handleMedia(spk_id, spk_conn, &raise);
    try ts.expectContains(spk_conn.send_buf[0..spk_conn.send_len], "action=raise");

    mod_conn.send_len = 0;
    const promote = try irc_line.parseLine("MEDIA STAGE #stage promote");
    try server.handleMedia(mod_id, mod_conn, &promote);
    try ts.expectContains(mod_conn.send_buf[0..mod_conn.send_len], "action=promote target=Speaker");

    spk_conn.send_len = 0;
    try server.handleMedia(spk_id, spk_conn, &speak_on);
    try std.testing.expect(std.mem.indexOf(u8, spk_conn.send_buf[0..spk_conn.send_len], "FAIL") == null);

    // Demote clears speaking and blocks subsequent SPEAKING on.
    mod_conn.send_len = 0;
    const demote = try irc_line.parseLine("MEDIA STAGE #stage demote Speaker");
    try server.handleMedia(mod_id, mod_conn, &demote);
    try ts.expectContains(mod_conn.send_buf[0..mod_conn.send_len], "action=demote target=Speaker");
    for (server.media_rooms.roster("#stage")) |p| {
        if (std.mem.eql(u8, p.id.slice(), "Speaker")) try std.testing.expect(!p.speaking.any());
    }
    spk_conn.send_len = 0;
    try server.handleMedia(spk_id, spk_conn, &speak_on);
    try ts.expectContains(spk_conn.send_buf[0..spk_conn.send_len], "STAGE_NOT_PROMOTED");

    // Off restores open speaking.
    mod_conn.send_len = 0;
    const off = try irc_line.parseLine("MEDIA STAGE #stage off");
    try server.handleMedia(mod_id, mod_conn, &off);
    try ts.expectContains(mod_conn.send_buf[0..mod_conn.send_len], "action=off moderated=false");
    spk_conn.send_len = 0;
    try server.handleMedia(spk_id, spk_conn, &speak_on);
    try std.testing.expect(std.mem.indexOf(u8, spk_conn.send_buf[0..spk_conn.send_len], "FAIL") == null);
}

test "FILEHOST end-to-end: TLS/account gates, ticket upload, replay 401, download headers, STATUS, and ISUPPORT" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const allocator = std.testing.allocator;

    // ISUPPORT advertises FILEHOST iff enabled with non-empty public URL base.
    const off_tokens = try srv.buildIsupportTokens(allocator, .{ .port = 0 });
    defer srv.freeIsupportTokens(allocator, off_tokens);
    var saw_off = false;
    for (off_tokens) |tok| {
        if (std.mem.eql(u8, tok, "FILEHOST")) saw_off = true;
    }
    try std.testing.expect(!saw_off);

    const on_tokens = try srv.buildIsupportTokens(allocator, .{
        .port = 0,
        .filehost_enabled = true,
        .filehost_public_url_base = "https://art.example.net",
    });
    defer srv.freeIsupportTokens(allocator, on_tokens);
    var saw_on = false;
    for (on_tokens) |tok| {
        if (std.mem.eql(u8, tok, "FILEHOST")) saw_on = true;
    }
    try std.testing.expect(saw_on);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const fh_dir = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/filehost", .{tmp.sub_path});
    defer allocator.free(fh_dir);

    const server = ts.createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .filehost_enabled = true,
        .filehost_port = 0,
        .filehost_dir = fh_dir,
        .filehost_public_url_base = "https://art.example.net",
        .filehost_max_body = 4096,
        .filehost_account_quota_bytes = 8192,
        .filehost_total_quota_bytes = 16384,
        .filehost_ticket_ttl_secs = 120,
    }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer {
        server.deinit();
        allocator.destroy(server);
    }
    try server.startFilehost(std.testing.io);
    defer server.shutdownFilehost();
    const fh_port = server.filehost_listener.?.port;

    const anon_id = try ts.addTestLocalClient(server, "Anon", null);
    const anon_conn = server.connFor(anon_id).?;
    anon_conn.send_armed = true;
    anon_conn.session.addCap(.standard_replies);

    const ticket_cmd = try irc_line.parseLine("FILEHOST TICKET avb");
    anon_conn.send_len = 0;
    try server.handleFilehost(anon_conn, &ticket_cmd);
    try ts.expectContains(anon_conn.send_buf[0..anon_conn.send_len], "FAIL FILEHOST TLS_REQUIRED");

    anon_conn.is_tls = true;
    anon_conn.send_len = 0;
    try server.handleFilehost(anon_conn, &ticket_cmd);
    try ts.expectContains(anon_conn.send_buf[0..anon_conn.send_len], "FAIL FILEHOST ACCOUNT_REQUIRED");

    const alice_id = try ts.addTestLocalClient(server, "Alice", "alice");
    const alice_conn = server.connFor(alice_id).?;
    alice_conn.send_armed = true;
    alice_conn.is_tls = true;
    alice_conn.session.addCap(.standard_replies);

    alice_conn.send_len = 0;
    try server.handleFilehost(alice_conn, &ticket_cmd);
    const reply = alice_conn.send_buf[0..alice_conn.send_len];
    try ts.expectContains(reply, "NOTE FILEHOST TICKET avb https://art.example.net/upload?kind=avb 120 4096 :");
    const colon = std.mem.lastIndexOfScalar(u8, reply, ':') orelse return error.TestUnexpectedResult;
    const ticket = std.mem.trimEnd(u8, reply[colon + 1 ..], "\r\n");
    try std.testing.expectEqual(@as(usize, 64), ticket.len);

    const httpRoundTrip = struct {
        fn call(port: u16, parts: []const []const u8, out: []u8) ![]const u8 {
            const sys = std.posix.system;
            const posix = std.posix;
            const rc_sock = sys.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, posix.IPPROTO.TCP);
            if (posix.errno(rc_sock) != .SUCCESS) return error.SocketUnavailable;
            const fd: posix.fd_t = @intCast(rc_sock);
            defer _ = sys.close(fd);
            const tv: sys.timeval = .{ .sec = 3, .usec = 0 };
            _ = sys.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv), @sizeOf(sys.timeval));
            _ = sys.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDTIMEO, std.mem.asBytes(&tv), @sizeOf(sys.timeval));
            var addr = sys.sockaddr.in{
                .port = std.mem.nativeToBig(u16, port),
                .addr = std.mem.nativeToBig(u32, 0x7f00_0001),
            };
            if (posix.errno(sys.connect(fd, @ptrCast(&addr), @sizeOf(sys.sockaddr.in))) != .SUCCESS) return error.ConnectFailed;
            for (parts) |part| {
                var off: usize = 0;
                while (off < part.len) {
                    const rc_w = sys.write(fd, part[off..].ptr, part.len - off);
                    if (posix.errno(rc_w) != .SUCCESS) break;
                    off += @intCast(rc_w);
                }
                if (off < part.len) break;
            }
            var total: usize = 0;
            while (total < out.len) {
                const rc_r = sys.read(fd, out[total..].ptr, out.len - total);
                if (posix.errno(rc_r) != .SUCCESS or rc_r == 0) break;
                total += @intCast(rc_r);
            }
            return out[0..total];
        }
    }.call;

    var payload: [64]u8 = @splat(0x5a);
    payload[0] = 0x00;
    var req_buf: [512]u8 = undefined;
    const upload_req = try std.fmt.bufPrint(
        &req_buf,
        "POST /upload?kind=avb HTTP/1.1\r\nHost: art.example.net\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n",
        .{ ticket, payload.len },
    );

    var resp_buf: [4096]u8 = undefined;
    const r201 = try httpRoundTrip(fh_port, &.{ upload_req, &payload }, &resp_buf);
    try std.testing.expect(std.mem.startsWith(u8, r201, "HTTP/1.1 201 Created\r\n"));
    const body_start = (std.mem.indexOf(u8, r201, "\r\n\r\n") orelse return error.TestUnexpectedResult) + 4;
    const url = std.mem.trimEnd(u8, r201[body_start..], "\n");
    try std.testing.expect(std.mem.startsWith(u8, url, "https://art.example.net/f/"));
    try std.testing.expect(std.mem.endsWith(u8, url, ".avb"));
    const fname = url["https://art.example.net/f/".len..];

    var replay_buf: [4096]u8 = undefined;
    const r401 = try httpRoundTrip(fh_port, &.{ upload_req, &payload }, &replay_buf);
    try std.testing.expect(std.mem.startsWith(u8, r401, "HTTP/1.1 401 Unauthorized\r\n"));

    var get_buf: [256]u8 = undefined;
    const get_req = try std.fmt.bufPrint(&get_buf, "GET /f/{s} HTTP/1.1\r\nHost: art.example.net\r\n\r\n", .{fname});
    var dl_buf: [4096]u8 = undefined;
    const r200 = try httpRoundTrip(fh_port, &.{get_req}, &dl_buf);
    try std.testing.expect(std.mem.startsWith(u8, r200, "HTTP/1.1 200 OK\r\n"));
    const hdr_end = std.mem.indexOf(u8, r200, "\r\n\r\n") orelse return error.TestUnexpectedResult;
    try ts.expectContains(r200[0..hdr_end], "X-Content-Type-Options: nosniff\r\n");
    try ts.expectContains(r200[0..hdr_end], "Content-Security-Policy: default-src 'none'; sandbox\r\n");
    try std.testing.expectEqualSlices(u8, &payload, r200[hdr_end + 4 ..]);

    alice_conn.send_len = 0;
    const status_cmd = try irc_line.parseLine("FILEHOST STATUS");
    try server.handleFilehost(alice_conn, &status_cmd);
    const status_reply = alice_conn.send_buf[0..alice_conn.send_len];
    try ts.expectContains(status_reply, "NOTE FILEHOST STATUS ");
    try ts.expectContains(status_reply, "used=64 ");
    try ts.expectContains(status_reply, "total_used=64 ");
}
