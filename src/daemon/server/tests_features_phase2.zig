// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Live integration tests for Phase 2 modules:
//! - `ircx_directory`, `ircx_data_router`, `ircx_clone_manager`
//! - `ircx_access_advisor`, `ircx_prop_inspector`, `ircx_event_advisor`
//! - `moderation_simulator`, `rate_budget_governor`, `cloak_audit_cmd`
//! - `media_sfu_planner`, `mesh_autopilot`, `oper_doctor_suite`
//! - `isValidNickCached` (server + user_presence_cmd) and 4 new Prometheus metrics

const std = @import("std");
const builtin = @import("builtin");

const srv = @import("../server.zig");
const ts = srv.TestSupport;
const irc_line = srv.irc_line;
const cloak = @import("../../proto/cloak.zig");
const rate_budget_governor = srv.rate_budget_governor;
const credential_redaction = @import("../credential_redaction.zig");

test "IRCX phase2 directory, data-router, clone-manager, and bare IRCX/ISIRCX compatibility" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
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
    try ts.writeAllFd(fd_op, "NICK OpIrcx\r\nUSER op 0 * :Op\r\n");
    try ts.recvUntil(op, " 381 OpIrcx ", 300);

    try ts.writeAllFd(fd_user, "NICK Plain\r\nUSER p 0 * :Plain\r\n");
    try ts.recvUntil(usr, " 001 Plain ", 300);

    // Bare ISIRCX and IRCX retain unchanged 800 RPL_IRCX output.
    usr.reset();
    try ts.writeAllFd(fd_user, "ISIRCX\r\n");
    try ts.recvUntil(usr, " 800 Plain 0 0 ", 300);
    usr.reset();
    try ts.writeAllFd(fd_user, "IRCX\r\n");
    try ts.recvUntil(usr, " 800 Plain 1 0 ", 300);

    // Oper creates a public room and a secret (+s) room.
    op.reset();
    try ts.writeAllFd(fd_op, "JOIN #phase2pub\r\nMODE #phase2pub +d\r\nJOIN #phase2sec\r\nMODE #phase2sec +s\r\n");
    try ts.recvUntil(op, "JOIN #phase2sec", 300);

    // Extended IRCX subcommands: CAPS, LIMITS, TAGS, BLUEPRINT.
    usr.reset();
    try ts.writeAllFd(fd_user, "IRCX CAPS\r\n");
    try ts.recvUntil(usr, "IRCX CAPS extended=", 300);

    usr.reset();
    try ts.writeAllFd(fd_user, "IRCX LIMITS\r\n");
    try ts.recvUntil(usr, "IRCX LIMITS ", 300);

    usr.reset();
    try ts.writeAllFd(fd_user, "IRCX TAGS SYS.AUDIT\r\n");
    try ts.recvUntil(usr, "IRCX TAGS tag=SYS.AUDIT", 300);

    usr.reset();
    try ts.writeAllFd(fd_user, "IRCX BLUEPRINT LIST\r\n");
    try ts.recvUntil(usr, "IRCX BLUEPRINT ", 300);

    // IRCX STATS is strictly oper-only (481 for Plain).
    usr.reset();
    try ts.writeAllFd(fd_user, "IRCX STATS\r\n");
    try ts.recvUntil(usr, " 481 Plain ", 300);

    op.reset();
    try ts.writeAllFd(fd_op, "IRCX STATS\r\n");
    try ts.recvUntil(op, "IRCX STATS ircx_conns=", 300);

    // Concealed +s room is hidden in IRCX DIRECTORY and fails closed (403) on direct inspection.
    usr.reset();
    try ts.writeAllFd(fd_user, "IRCX DIRECTORY\r\n");
    try ts.recvUntil(usr, "IRCX DIRECTORY end shown=1 matched=1", 300);
    try ts.expectContains(usr.written(), "#phase2pub");
    try std.testing.expect(std.mem.indexOf(u8, usr.written(), "#phase2sec") == null);

    for ([_][]const u8{
        "IRCX ROOM #phase2sec\r\n",
        "IRCX DATA-POLICY #phase2sec\r\n",
        "IRCX AUDITORIUM #phase2sec\r\n",
        "IRCX INSPECT #phase2sec\r\n",
    }) |cmd| {
        usr.reset();
        try ts.writeAllFd(fd_user, cmd);
        try ts.recvUntil(usr, " 403 Plain #phase2sec ", 300);
    }

    // Oper inspects public room and clone families.
    op.reset();
    try ts.writeAllFd(fd_op, "IRCX ROOM #phase2pub\r\n");
    try ts.recvUntil(op, "IRCX ROOM channel=#phase2pub ", 300);
    op.reset();
    try ts.writeAllFd(fd_op, "IRCX CLONES\r\n");
    try ts.recvUntil(op, "IRCX CLONES #phase2pub ", 300);
    op.reset();
    try ts.writeAllFd(fd_op, "IRCX INSPECT #phase2pub\r\n");
    try ts.recvUntil(op, "IRCX INSPECT channel=#phase2pub ", 300);

    try std.testing.expect(server.stats.ircx_extended_ops_total.load(.acquire) >= 10);
}

test "IRCX phase2 ACCESS advisor, PROP inspector, 6 built-in props, MODEX extended, and SACCESS AUDIT" {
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
    const op_id = try ts.addTestLocalClient(server, "OpSec", "opsec");
    const alice = server.connFor(alice_id).?;
    const bob = server.connFor(bob_id).?;
    const op = server.connFor(op_id).?;
    alice.session.registration.registered = true;
    bob.session.registration.registered = true;
    op.session.registration.registered = true;
    alice.send_armed = true;
    bob.send_armed = true;
    op.send_armed = true;
    try ts.reconcileTestOper(&op.session, srv.oper_mod.OperPrivileges.full, "admin", "Admin");

    const alice_wid = srv.worldIdFromClient(alice_id);
    _ = try server.world.join("#pub", alice_wid);
    _ = try server.world.setMemberMode("#pub", alice_wid, .owner, true);
    _ = try server.world.setChannelExtFlag("#pub", .auditorium, true);

    _ = try server.world.join("#other", alice_wid);
    _ = try server.world.setMemberMode("#other", alice_wid, .owner, true);

    _ = try server.world.join("#hidden", alice_wid);
    _ = try server.world.setMemberMode("#hidden", alice_wid, .owner, true);
    _ = try server.world.setHidden("#hidden", true);

    // ACCESS CHECK / AUDIT / TEMPLATE / EXPORT
    for ([_][]const u8{
        "ACCESS #pub ADD HOST Bob!*@*",
        "ACCESS #pub ADD DENY evil!*@*",
        "ACCESS #pub CHECK Bob!u@host",
        "ACCESS #pub AUDIT",
        "ACCESS #pub TEMPLATE LIST",
        "ACCESS #pub TEMPLATE PREVIEW staff-moderated",
        "ACCESS #pub TEMPLATE APPLY open-community",
        "ACCESS #pub EXPORT",
    }) |cmd| {
        alice.send_len = 0;
        const p = try irc_line.parseLine(cmd);
        try server.handleAccess(alice_id, alice, &p);
        try std.testing.expect(alice.send_len > 0);
    }

    // Secret channel props must NEVER leak in PROP SCHEMA / AUDIT / DIFF / INSPECT.
    const set_owner_key = try irc_line.parseLine("PROP #pub OWNERKEY :TopSecretOwnerKey_999");
    try server.handleProp(alice_id, alice, &set_owner_key);
    const set_host_key = try irc_line.parseLine("PROP #other HOSTKEY :TopSecretHostKey_888");
    try server.handleProp(alice_id, alice, &set_host_key);

    alice.send_len = 0;
    const p_schema = try irc_line.parseLine("PROP #pub SCHEMA OWNERKEY");
    try server.handleProp(alice_id, alice, &p_schema);
    try ts.expectContains(alice.send_buf[0..alice.send_len], "OWNERKEY");
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "TopSecretOwnerKey_999") == null);

    alice.send_len = 0;
    const p_audit = try irc_line.parseLine("PROP #pub AUDIT");
    try server.handleProp(alice_id, alice, &p_audit);
    try ts.expectContains(alice.send_buf[0..alice.send_len], "PROP AUDIT ");
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "TopSecretOwnerKey_999") == null);

    alice.send_len = 0;
    const p_diff = try irc_line.parseLine("PROP #pub DIFF #other");
    try server.handleProp(alice_id, alice, &p_diff);
    try ts.expectContains(alice.send_buf[0..alice.send_len], "PROP DIFF #pub vs #other");
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "TopSecretOwnerKey_999") == null);
    try std.testing.expect(std.mem.indexOf(u8, alice.send_buf[0..alice.send_len], "TopSecretHostKey_888") == null);

    // 6 new read-only built-in channel properties + write rejection.
    alice.send_len = 0;
    const p_get6 = try irc_line.parseLine("PROP #pub ACCESSCOUNT,ACCESSLEVEL,SECURITY,MODES,CLONEFAMILY,WHISPERPOLICY");
    try server.handleProp(alice_id, alice, &p_get6);
    const got6 = alice.send_buf[0..alice.send_len];
    try ts.expectContains(got6, "ACCESSCOUNT");
    try ts.expectContains(got6, "ACCESSLEVEL");
    try ts.expectContains(got6, "SECURITY");
    try ts.expectContains(got6, "MODES");
    try ts.expectContains(got6, "CLONEFAMILY");
    try ts.expectContains(got6, "WHISPERPOLICY");

    alice.send_len = 0;
    const p_ro_set = try irc_line.parseLine("PROP #pub ACCESSCOUNT :99");
    try server.handleProp(alice_id, alice, &p_ro_set);
    try ts.expectContains(alice.send_buf[0..alice.send_len], "Cannot set that property");

    alice.send_len = 0;
    const p_ro_del = try irc_line.parseLine("PROP #pub MODES :");
    try server.handleProp(alice_id, alice, &p_ro_del);
    try ts.expectContains(alice.send_buf[0..alice.send_len], "Cannot delete that property");

    alice.send_len = 0;
    const p_tpl = try irc_line.parseLine("PROP #pub TEMPLATE APPLY support-desk");
    try server.handleProp(alice_id, alice, &p_tpl);
    try ts.expectContains(alice.send_buf[0..alice.send_len], "TEMPLATE_APPLIED");

    // MODEX CATALOG / EXPLAIN / PRESET
    for ([_][]const u8{
        "MODEX CATALOG",
        "MODEX #pub EXPLAIN",
        "MODEX #pub PRESET LIST",
        "MODEX #pub PRESET PREVIEW auditorium-stage",
        "MODEX #pub PRESET APPLY moderated-desk",
    }) |cmd| {
        alice.send_len = 0;
        const m = try irc_line.parseLine(cmd);
        try server.handleModex(alice_id, alice, &m);
        try std.testing.expect(alice.send_len > 0);
    }

    // Concealed +h channel refuses non-member Bob identically to missing.
    for ([_][]const u8{
        "ACCESS #hidden CHECK Bob",
        "PROP #hidden AUDIT",
        "PROP #hidden DIFF #pub",
        "MODEX #hidden EXPLAIN",
    }) |cmd| {
        bob.send_len = 0;
        const p = try irc_line.parseLine(cmd);
        if (std.mem.startsWith(u8, cmd, "ACCESS ")) {
            try server.handleAccess(bob_id, bob, &p);
        } else if (std.mem.startsWith(u8, cmd, "PROP ")) {
            try server.handleProp(bob_id, bob, &p);
        } else {
            try server.handleModex(bob_id, bob, &p);
        }
        try ts.expectContains(bob.send_buf[0..bob.send_len], " 403 Bob #hidden ");
    }

    // SACCESS AUDIT stays oper-gated.
    bob.send_len = 0;
    const sa_user = try irc_line.parseLine("SACCESS AUDIT");
    try server.handleSaccess(bob, &sa_user);
    try ts.expectContains(bob.send_buf[0..bob.send_len], " 481 Bob ");

    op.send_len = 0;
    const sa_op = try irc_line.parseLine("SACCESS AUDIT");
    try server.handleSaccess(op, &sa_op);
    try ts.expectContains(op.send_buf[0..op.send_len], "SACCESS AUDIT");
}

test "IRCX phase2 EVENT advisor enforces GAP-P11 USER and oper-preset gating" {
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

    const usr_id = try ts.addTestLocalClient(server, "EvUser", "evuser");
    const op_id = try ts.addTestLocalClient(server, "EvOper", "evoper");
    const usr = server.connFor(usr_id).?;
    const op = server.connFor(op_id).?;
    usr.session.registration.registered = true;
    op.session.registration.registered = true;
    usr.send_armed = true;
    op.send_armed = true;
    try ts.reconcileTestOper(&op.session, srv.oper_mod.OperPrivileges.full, "admin", "Admin");

    usr.send_len = 0;
    const cat = try irc_line.parseLine("EVENT CATALOG");
    try server.handleEvent(usr, &cat);
    try ts.expectContains(usr.send_buf[0..usr.send_len], "IRCX CHANNEL");
    try ts.expectContains(usr.send_buf[0..usr.send_len], "oper-only");

    // Non-oper cannot apply oper preset or subscribe USER via existing EVENT ADD.
    usr.send_len = 0;
    const denied_preset = try irc_line.parseLine("EVENT PRESET APPLY oper-security");
    try server.handleEvent(usr, &denied_preset);
    try ts.expectContains(usr.send_buf[0..usr.send_len], " 481 EvUser ");

    usr.send_len = 0;
    const denied_user = try irc_line.parseLine("EVENT ADD USER");
    try server.handleEvent(usr, &denied_user);
    try ts.expectContains(usr.send_buf[0..usr.send_len], " 481 EvUser ");

    // Non-oper can apply channel-watch and inspect summary.
    usr.send_len = 0;
    const ok_preset = try irc_line.parseLine("EVENT PRESET APPLY channel-watch");
    try server.handleEvent(usr, &ok_preset);
    try ts.expectContains(usr.send_buf[0..usr.send_len], "EVENT PRESET APPLIED channel-watch");

    usr.send_len = 0;
    const sum = try irc_line.parseLine("EVENT SUMMARY");
    try server.handleEvent(usr, &sum);
    try ts.expectContains(usr.send_buf[0..usr.send_len], "EVENT SUMMARY ");

    // Oper can apply oper-full.
    op.send_len = 0;
    const op_preset = try irc_line.parseLine("EVENT PRESET APPLY oper-full");
    try server.handleEvent(op, &op_preset);
    try ts.expectContains(op.send_buf[0..op.send_len], "EVENT PRESET APPLIED oper-full");
}

test "phase2 moderation_simulator, cloak_audit_cmd, media_sfu_planner, mesh_autopilot, oper_doctor_suite, rate_governor, isValidNickCached, and 4 Prometheus metrics" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer ts.clearCurrentReactor();
    const allocator = std.testing.allocator;
    const server = ts.createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .cloak_key = cloak.SecretKey.init(@as([cloak.key_len]u8, @splat(0x5A))),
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
    server.start();

    const usr_id = try ts.addTestLocalClient(server, "Alice", "alice");
    const bob_id = try ts.addTestLocalClient(server, "Bob", "bob");
    const op_id = try ts.addTestLocalClient(server, "Oper", "operacct");
    const usr = server.connFor(usr_id).?;
    const bob = server.connFor(bob_id).?;
    const op = server.connFor(op_id).?;
    usr.session.registration.registered = true;
    bob.session.registration.registered = true;
    op.session.registration.registered = true;
    usr.send_armed = true;
    bob.send_armed = true;
    op.send_armed = true;
    try ts.reconcileTestOper(&op.session, srv.oper_mod.OperPrivileges.full, "admin", "Admin");

    server.applyAcceptedAddress(usr, .{ .ipv4 = .{ 203, 0, 113, 77 } });
    _ = try server.world.join("#sim", srv.worldIdFromClient(usr_id));
    _ = try server.world.setChannelFlag("#sim", .moderated, true);
    _ = try server.world.join("#seccloak", srv.worldIdFromClient(usr_id));
    _ = try server.world.setChannelFlag("#seccloak", .secret, true);
    _ = try server.world.join("#sfu", srv.worldIdFromClient(usr_id));
    try ts.joinTestMedia(server, usr_id, usr, "MEDIA JOIN #sfu voice");

    // 1. POLICY SIMULATE: oper-gated, redacts secret tokens, non-mutating.
    usr.send_len = 0;
    const pol_deny = try irc_line.parseLine("POLICY SIMULATE #sim Alice speak hi");
    try server.handlePolicy(usr, &pol_deny);
    try ts.expectContains(usr.send_buf[0..usr.send_len], " 481 Alice ");

    op.send_len = 0;
    const pol_sim = try irc_line.parseLine("POLICY SIMULATE #sim Alice speak sst_0123456789abcdef0123456789abcdef");
    try server.handlePolicy(op, &pol_sim);
    try ts.expectContains(op.send_buf[0..op.send_len], "POLICY SIMULATE");
    try std.testing.expect(std.mem.indexOf(u8, op.send_buf[0..op.send_len], "sst_0123456789abcdef") == null);
    try std.testing.expect(std.mem.indexOf(u8, op.send_buf[0..op.send_len], credential_redaction.redacted_marker) != null);

    // 2. PRIVACY AUDIT: self + member channel + concealed channel fail-closed, never leaks real IP.
    usr.send_len = 0;
    const pa_self = try irc_line.parseLine("PRIVACY AUDIT self");
    try server.handlePrivacy(usr, &pa_self);
    try ts.expectContains(usr.send_buf[0..usr.send_len], "PRIVACY AUDIT scope=self");
    try std.testing.expect(std.mem.indexOf(u8, usr.send_buf[0..usr.send_len], "203.0.113.77") == null);

    usr.send_len = 0;
    const pa_chan = try irc_line.parseLine("PRIVACY AUDIT #sim");
    try server.handlePrivacy(usr, &pa_chan);
    try ts.expectContains(usr.send_buf[0..usr.send_len], "PRIVACY AUDIT scope=#sim");
    try ts.expectContains(usr.send_buf[0..usr.send_len], "PRIVACY AUDIT channel=#sim");
    try std.testing.expect(std.mem.indexOf(u8, usr.send_buf[0..usr.send_len], "203.0.113.77") == null);

    bob.send_len = 0;
    const pa_sec = try irc_line.parseLine("PRIVACY AUDIT #seccloak");
    try server.handlePrivacy(bob, &pa_sec);
    try ts.expectContains(bob.send_buf[0..bob.send_len], " 403 Bob #seccloak ");

    // 3. MEDIA SFU planner subcommands increment media_sfu_plans_total.
    for ([_][]const u8{
        "MEDIA CODECS #sfu opus,vp8",
        "MEDIA PRIORITY #sfu 2",
        "MEDIA RECOVERY #sfu 5 40",
        "MEDIA STAGE #sfu",
        "MEDIA METRICS #sfu",
    }) |cmd| {
        usr.send_len = 0;
        const mp = try irc_line.parseLine(cmd);
        try server.handleMedia(usr_id, usr, &mp);
        try std.testing.expect(usr.send_len > 0);
    }
    try std.testing.expectEqual(@as(u64, 5), server.stats.media_sfu_plans_total.load(.acquire));

    // 4. MESH autopilot subcommands increment mesh_rehearsals_total.
    for ([_][]const u8{ "MESH AUTOPILOT", "MESH MATRIX", "MESH REPAIR-PLAN" }) |cmd| {
        op.send_len = 0;
        const msh = try irc_line.parseLine(cmd);
        try server.handleMesh(op, &msh);
        try ts.expectContains(op.send_buf[0..op.send_len], "MESH ");
    }
    try std.testing.expectEqual(@as(u64, 3), server.stats.mesh_rehearsals_total.load(.acquire));

    // 5. DIAG LATENCY|MEMORY|SECURITY|HELIX and CONFIG AUDIT.
    for ([_][]const u8{ "DIAG LATENCY", "DIAG MEMORY", "DIAG SECURITY", "DIAG HELIX" }) |cmd| {
        op.send_len = 0;
        const dp = try irc_line.parseLine(cmd);
        try server.handleDiag(op, &dp);
        try ts.expectContains(op.send_buf[0..op.send_len], "DIAG ");
        try std.testing.expect(std.mem.indexOf(u8, op.send_buf[0..op.send_len], "sst_") == null);
    }
    op.send_len = 0;
    const ca = try irc_line.parseLine("CONFIG AUDIT");
    try server.handleConfig(op, &ca);
    try ts.expectContains(op.send_buf[0..op.send_len], "CONFIG AUDIT grade=");

    // 6. isValidNickCached via direct & user_presence_cmd NICK change path.
    const misses_before = server.validation_cache.misses();
    const hits_before = server.validation_cache.hits();
    try std.testing.expect(server.isValidNickCached("Phase2Nick"));
    try std.testing.expect(server.isValidNickCached("Phase2Nick"));
    try std.testing.expectEqual(misses_before + 1, server.validation_cache.misses());
    try std.testing.expectEqual(hits_before + 1, server.validation_cache.hits());

    const nick_chg = try irc_line.parseLine("NICK Phase2Nick");
    try server.handleNickChange(bob_id, bob, &nick_chg);
    try std.testing.expectEqualStrings("Phase2Nick", bob.session.displayName());
    try std.testing.expectEqual(hits_before + 2, server.validation_cache.hits());

    // 7. rate_budget_governor on LinuxServer + SendQ shed levels + rate_budget_throttled_total.
    var admitted: usize = 0;
    var throttled: usize = 0;
    for (0..12) |_| {
        if (server.admitRateBudget(9991, .unregistered, 1)) {
            admitted += 1;
        } else {
            throttled += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 8), admitted);
    try std.testing.expectEqual(@as(usize, 4), throttled);
    try std.testing.expectEqual(@as(u64, 4), server.stats.rate_budget_throttled_total.load(.acquire));
    try std.testing.expectEqual(rate_budget_governor.ShedLevel.critical, rate_budget_governor.classifyConnectionShed(96, 100));

    // 8. Prometheus exposition includes all 4 new Phase 2 metrics.
    server.stats.onIrcxExtendedOp();
    var prom: std.ArrayList(u8) = .empty;
    defer prom.deinit(allocator);
    try server.stats.writePrometheus(allocator, &prom);
    try ts.expectContains(prom.items, "onyx_rate_budget_throttled_total 4\n");
    try ts.expectContains(prom.items, "onyx_media_sfu_plans_total 5\n");
    try ts.expectContains(prom.items, "onyx_mesh_rehearsals_total 3\n");
    try ts.expectContains(prom.items, "onyx_ircx_extended_ops_total 1\n");
}
