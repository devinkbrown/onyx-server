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

test "audit-fix regressions: mesh trust roots fail closed, SHUN/WARD overflow safe, privacy & protocol gates" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer ts.clearCurrentReactor();
    const allocator = std.testing.allocator;

    // 1. Invalid mesh.trust_roots fails closed in LinuxServer.init even when relay_v2_activation_epoch == 0.
    const bad_roots = [_][]const u8{"not-a-valid-key"};
    try std.testing.expectError(error.InvalidMeshTrustRoot, srv.Server.init(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .mesh_trust_roots = &bad_roots,
    }));

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try srv.services_mod.OroStore.open(allocator, std.testing.io, tmp.dir, "audit-reg.wal");
    defer store.deinit();
    var services = srv.services_mod.Services.init(&store, null);

    const server = ts.createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .account_services = &services,
        .webhook_enabled = true,
        .chanstats_dir = ".zig-cache/tmp",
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

    const oper_id = try ts.addTestLocalClient(server, "OperOne", "operacct");
    const alice_id = try ts.addTestLocalClient(server, "Alice", "aliceacct");
    const bob_id = try ts.addTestLocalClient(server, "Bob", "bobacct");
    const oper = server.connFor(oper_id).?;
    const alice = server.connFor(alice_id).?;
    const bob = server.connFor(bob_id).?;
    oper.session.registration.registered = true;
    alice.session.registration.registered = true;
    bob.session.registration.registered = true;
    oper.send_armed = true;
    alice.send_armed = true;
    bob.send_armed = true;
    try ts.reconcileTestOper(&oper.session, srv.oper_mod.OperPrivileges.full, "admin", "Admin");
    alice.ircx = true;
    bob.ircx = true;
    alice.session.addCap(.metadata_2);
    bob.session.addCap(.metadata_2);
    alice.session.addCap(.message_editing);
    bob.session.addCap(.message_editing);
    alice.session.addCap(.message_tags);
    bob.session.addCap(.message_tags);

    // 2. Overflowing SHUN and WARD durations are rejected cleanly without panic.
    oper.send_len = 0;
    const shun_ovf = try irc_line.parseLine("SHUN bad!*@example.org 999999999999999999 :overflow");
    try server.handleShun(oper, &shun_ovf, true);
    try ts.expectContains(oper.send_buf[0..oper.send_len], "SHUN: duration out of range");

    oper.send_len = 0;
    const ward_ovf = try irc_line.parseLine("WARD ADD mask bad!*@example.org node expel 999999999999999999 :overflow");
    try server.handleWard(oper, &ward_ovf);
    try ts.expectContains(oper.send_buf[0..oper.send_len], "WARD: duration out of range");

    // 3. STATS p honors +H and USERS honors +i for non-opers.
    _ = oper.session.setUmode(.hide_oper, true);
    _ = alice.session.setUmode(.invisible, true);
    bob.send_len = 0;
    const statsp = try irc_line.parseLine("STATS p");
    try server.handleStats(bob, &statsp);
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "OperOne") == null);

    bob.send_len = 0;
    try server.handleUsers(bob);
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "Alice") == null);

    // 4. Concealed (+s) channel hides PROP/METADATA/MEDIA/CHANSTATS/WEBHOOK DELETE/sealed NAMES+WHO.
    _ = try server.world.join("#hiddenroom", srv.worldIdFromClient(alice_id));
    _ = try server.world.setChannelFlag("#hiddenroom", .secret, true);
    _ = try server.world.setChannelKey("#hiddenroom", "roomkey");
    const seal_line = try irc_line.parseLine("PROP #hiddenroom membership-visibility :sealed");
    try server.handleProp(alice_id, alice, &seal_line);

    // Non-member probing sealed+secret room gets bare 366/315 (never MEMBERSHIP_SEALED).
    bob.send_len = 0;
    const names_probe = try irc_line.parseLine("NAMES #hiddenroom");
    try server.handleNames(bob, &names_probe);
    try ts.expectContains(bob.send_buf[0..bob.send_len], " 366 ");
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "MEMBERSHIP_SEALED") == null);

    bob.send_len = 0;
    const who_probe = try irc_line.parseLine("WHO #hiddenroom");
    try server.handleWho(bob, &who_probe);
    try ts.expectContains(bob.send_buf[0..bob.send_len], " 315 ");
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "MEMBERSHIP_SEALED") == null);

    // Non-member probing PROP (channel & member) / METADATA / MEDIA / badword PRIVMSG on secret channel gets 403.
    bob.send_len = 0;
    const prop_probe = try irc_line.parseLine("PROP #hiddenroom *");
    try server.handleProp(bob_id, bob, &prop_probe);
    try ts.expectContains(bob.send_buf[0..bob.send_len], " 403 ");

    bob.send_len = 0;
    const member_prop_probe = try irc_line.parseLine("PROP #hiddenroom:Alice *");
    try server.handleProp(bob_id, bob, &member_prop_probe);
    try ts.expectContains(bob.send_buf[0..bob.send_len], " 403 ");

    _ = try services.chanBadwordAdd("#hiddenroom", "secretword");
    bob.send_len = 0;
    const badword_probe = try irc_line.parseLine("PRIVMSG #hiddenroom :contains secretword");
    try server.handleMessage(bob_id, bob, &badword_probe, "PRIVMSG");
    try ts.expectContains(bob.send_buf[0..bob.send_len], " 403 ");
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "ONYX_FILTERED") == null);

    bob.send_len = 0;
    const meta_probe = try irc_line.parseLine("METADATA #hiddenroom LIST");
    try server.handleMetadata(bob_id, bob, &meta_probe);
    try ts.expectContains(bob.send_buf[0..bob.send_len], " 403 ");

    bob.send_len = 0;
    const media_probe = try irc_line.parseLine("MEDIA ROSTER #hiddenroom");
    try server.handleMedia(bob_id, bob, &media_probe);
    try ts.expectContains(bob.send_buf[0..bob.send_len], " 403 ");

    // WEBHOOK DELETE on unauthorized concealed channel emits identical "no such webhook id".
    const wh = try server.webhook_store.create("#hiddenroom", "ci", "Alice", 1, server.nowMs(), .{}, @splat(0x11), @splat(0x22));
    bob.send_len = 0;
    var wh_del_buf: [128]u8 = undefined;
    const wh_del_cmd = try std.fmt.bufPrint(&wh_del_buf, "WEBHOOK DELETE {s}", .{wh.id});
    const wh_del_line = try irc_line.parseLine(wh_del_cmd);
    try server.handleWebhook(bob_id, bob, &wh_del_line);
    try ts.expectContains(bob.send_buf[0..bob.send_len], "WEBHOOK: no such webhook id");
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "#hiddenroom") == null);

    // 5. PROP #hiddenroom MEMBERKEY : clears +k and PROP MEMBER_OF honors +p.
    alice.send_len = 0;
    const clear_key = try irc_line.parseLine("PROP #hiddenroom MEMBERKEY :");
    try server.handleProp(alice_id, alice, &clear_key);
    try std.testing.expect(server.world.channelKey("#hiddenroom") == null);

    _ = alice.session.setUmode(.hide_chans, true);
    _ = try server.world.join("#pubroom", srv.worldIdFromClient(alice_id));
    bob.send_len = 0;
    const mem_of = try irc_line.parseLine("PROP Alice MEMBER_OF");
    try server.handleProp(bob_id, bob, &mem_of);
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "#pubroom") == null);

    // 6. MODE +k redacts secret in CHATHISTORY.
    alice.send_len = 0;
    const set_key = try irc_line.parseLine("MODE #pubroom +k supersecretkey");
    try server.handleMode(alice_id, alice, &set_key);
    var hist: [8]srv.lotus.Message = undefined;
    const hrows = try server.history.latest("#pubroom", 8, &hist);
    for (hrows) |row| {
        try std.testing.expect(std.mem.indexOf(u8, row.text, "supersecretkey") == null);
    }

    // 7. Non-op CREATE clone of non-+d channel refused; +d clone strips key/oper modes.
    bob.send_len = 0;
    const clone_denied = try irc_line.parseLine("CREATE #bobclone +n #pubroom");
    try server.handleCreate(bob_id, bob, &clone_denied);
    try ts.expectContains(bob.send_buf[0..bob.send_len], " 482 ");
    try std.testing.expect(!server.world.channelExists("#bobclone"));

    _ = try server.world.setChannelExtFlag("#pubroom", .cloneable, true);
    _ = try server.world.setChannelFlag("#pubroom", .oper_only, true);
    bob.send_len = 0;
    const clone_ok = try irc_line.parseLine("CREATE #bobclone +n #pubroom");
    try server.handleCreate(bob_id, bob, &clone_ok);
    try std.testing.expect(server.world.channelExists("#bobclone"));
    try std.testing.expect(server.world.channelKey("#bobclone") == null);
    try std.testing.expect(!server.world.channelHasFlag("#bobclone", .oper_only));

    // 8. +x auditorium hides regular members in WHO/WHOX and skips chanstats.
    _ = try server.world.join("#audroom", srv.worldIdFromClient(alice_id));
    _ = try server.world.setChannelExtFlag("#audroom", .auditorium, true);
    _ = try server.world.join("#audroom", srv.worldIdFromClient(bob_id));
    const carol_id = try ts.addTestLocalClient(server, "Carol", "carolacct");
    _ = try server.world.join("#audroom", srv.worldIdFromClient(carol_id));
    bob.send_len = 0;
    const who_aud = try irc_line.parseLine("WHO #audroom");
    try server.handleWho(bob, &who_aud);
    try std.testing.expect(std.mem.indexOf(u8, bob.send_buf[0..bob.send_len], "Carol") == null);
    try ts.expectContains(bob.send_buf[0..bob.send_len], "Alice");
    try std.testing.expect(server.chanstatsHiddenChannel("#audroom"));
    try std.testing.expect(server.chanstatsHiddenChannel("#hiddenroom"));

    // 9. PINS enforces propAccess even on no-op CLEAR; EVENT CHANGE allows CHANNEL/MEMBER/MEDIA only.
    bob.send_len = 0;
    const pins_clear = try irc_line.parseLine("PINS #audroom CLEAR");
    try server.handlePins(bob_id, bob, &pins_clear);
    try ts.expectContains(bob.send_buf[0..bob.send_len], " 482 ");

    const ev_add = try irc_line.parseLine("EVENT ADD CHANNEL #*");
    try server.handleEvent(bob, &ev_add);
    bob.send_len = 0;
    const ev_chg = try irc_line.parseLine("EVENT CHANGE CHANNEL #aud*");
    try server.handleEvent(bob, &ev_chg);
    try ts.expectContains(bob.send_buf[0..bob.send_len], " 825 ");

    // 10. MEDIA ANSWER honors +m (media_tx_deny); AUDIT PROOF rejects oversized id cleanly.
    _ = bob.session.setUmode(.media_tx_deny, true);
    bob.send_len = 0;
    const media_ans = try irc_line.parseLine("MEDIA ANSWER #audroom cadencevox");
    try server.handleMedia(bob_id, bob, &media_ans);
    try ts.expectContains(bob.send_buf[0..bob.send_len], "TX_DENIED");

    oper.send_len = 0;
    const big_id: [200]u8 = @splat('a');
    var big_proof_buf: [256]u8 = undefined;
    const big_proof = try std.fmt.bufPrint(&big_proof_buf, "AUDIT PROOF {s}", .{&big_id});
    const big_proof_line = try irc_line.parseLine(big_proof);
    try server.handleAudit(oper, &big_proof_line);
    try ts.expectContains(oper.send_buf[0..oper.send_len], "AUDIT: invalid proof id");

    // 11. Step-up auth on CERTADD & WEBAUTHN REGISTER and 1-arg SETPASS requires .external.
    var reg_scratch: [512]u8 = undefined;
    _ = try services.registerAccount("stepupacct", "correct-horse-battery-staple", &reg_scratch);
    const step_id = try ts.addTestLocalClient(server, "StepUser", "stepupacct");
    const step_conn = server.connFor(step_id).?;
    step_conn.is_tls = true;
    step_conn.session.auth_factor = .token;
    const fp: [64]u8 = @splat('a');
    step_conn.session.tls_certfp = &fp;
    step_conn.send_len = 0;
    const certadd_no_pw = try irc_line.parseLine("CERTADD");
    try server.handleCertAdd(step_conn, &certadd_no_pw);
    try ts.expectContains(step_conn.send_buf[0..step_conn.send_len], "STEPUP_REQUIRED");

    // 12. sasl_account_known is only wired when account_services is configured
    // (preserving static SASL while keeping OAUTHBEARER fail-closed in dispatch).
    server.config.sasl_enabled = true;
    step_conn.session.sasl_account_known = null;
    server.injectSessionState(step_conn);
    try std.testing.expect(step_conn.session.sasl_account_known != null);
    const saved_services = server.account_services;
    server.account_services = null;
    defer server.account_services = saved_services;
    step_conn.session.sasl_account_known = null;
    server.injectSessionState(step_conn);
    try std.testing.expect(step_conn.session.sasl_account_known == null);

    // 13. Async OutboundWebhookWorker queue bounds and clean deinit.
    server.outbound_webhook_force_async = true;
    server.outbound_webhook_worker.stop_flag.store(true, .release);
    var wh_url = "http://127.0.0.1:9/hook".*;
    var wh_sec = "sec".*;
    try std.testing.expect(!server.outbound_webhook_worker.enqueue(server, .{
        .url = &wh_url,
        .secret = &wh_sec,
        .mask = .{},
    }, "{}"));
}

test "Wave 28: isValidHostnameCached, connectionTier, connectionShedLevel, TAGMSG shedding, UNFURL host cache, and SEARCH governor" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer ts.clearCurrentReactor();
    const allocator = std.testing.allocator;

    const server = ts.createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
        .unfurl_enabled = true,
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

    // 1. isValidHostnameCached caches hits/misses and rejects invalid DNS hosts.
    const hits0 = server.validation_cache.hits();
    const misses0 = server.validation_cache.misses();
    try std.testing.expect(server.isValidHostnameCached("irc.onyx.example"));
    try std.testing.expect(server.isValidHostnameCached("irc.onyx.example"));
    try std.testing.expect(!server.isValidHostnameCached("bad_host.example"));
    try std.testing.expect(server.isValidHostnameCached("xn--nxasmq6b.example"));
    try std.testing.expectEqual(hits0 + 1, server.validation_cache.hits());
    try std.testing.expectEqual(misses0 + 3, server.validation_cache.misses());

    const alice_id = try ts.addTestLocalClient(server, "W28Alice", "w28alice");
    const bob_id = try ts.addTestLocalClient(server, "W28Bob", "w28bob");
    const alice = server.connFor(alice_id).?;
    const bob = server.connFor(bob_id).?;
    alice.session.registration.registered = true;
    bob.session.registration.registered = true;
    alice.send_armed = true;
    bob.send_armed = true;
    alice.session.addCap(.message_tags);
    bob.session.addCap(.message_tags);
    alice.session.addCap(.search);
    alice.unfurl_opt_in = true;

    // 2. UNFURL uses isValidHostnameCached before DNS resolution.
    alice.send_len = 0;
    const bad_unfurl = try irc_line.parseLine("UNFURL https://bad_host.example/a");
    try server.handleUnfurl(alice, &bad_unfurl);
    try ts.expectContains(alice.send_buf[0..alice.send_len], "UNFURL: invalid host");

    // 3. connectionTier resolves unregistered -> registered -> verified -> channel_op -> oper.
    var raw_conn = srv.ConnState{};
    try std.testing.expectEqual(rate_budget_governor.Tier.unregistered, server.connectionTier(&raw_conn, false));
    raw_conn.session.registration.registered = true;
    try std.testing.expectEqual(rate_budget_governor.Tier.registered, server.connectionTier(&raw_conn, false));
    try std.testing.expectEqual(rate_budget_governor.Tier.verified, server.connectionTier(alice, false));
    try std.testing.expectEqual(rate_budget_governor.Tier.channel_op, server.connectionTier(alice, true));
    try ts.reconcileTestOper(&alice.session, srv.oper_mod.OperPrivileges.full, "admin", "Admin");
    try std.testing.expectEqual(rate_budget_governor.Tier.oper, server.connectionTier(alice, true));

    // 4. Optional ephemeral TAGMSG is shed at SendQ >= drop_optional; durable TAGMSG and PRIVMSG are kept.
    _ = try server.world.join("#w28", srv.worldIdFromClient(alice_id));
    _ = try server.world.join("#w28", srv.worldIdFromClient(bob_id));
    const fill = (bob.send_buf.len * 86) / 100;
    bob.send_offset = 0;
    bob.send_len = fill;
    bob.sendq_cap = bob.send_buf.len;
    @memset(bob.send_buf[0..fill], ' ');
    try std.testing.expectEqual(rate_budget_governor.ShedLevel.drop_optional, server.connectionShedLevel(bob));

    const typing_line = try irc_line.parseLine("@+typing=active TAGMSG #w28");
    try server.handleTagmsg(alice_id, alice, &typing_line);
    try std.testing.expectEqual(fill, bob.send_len);

    const react_line = try irc_line.parseLine("@+draft/react=:+1: TAGMSG #w28");
    try server.handleTagmsg(alice_id, alice, &react_line);
    try std.testing.expect(bob.send_len > fill);
    try ts.expectContains(bob.send_buf[fill..bob.send_len], "TAGMSG #w28");

    const len_after_react = bob.send_len;
    const privmsg_line = try irc_line.parseLine("PRIVMSG #w28 :must-deliver");
    try server.handleMessage(alice_id, alice, &privmsg_line, "PRIVMSG");
    try std.testing.expect(bob.send_len > len_after_react);
    try ts.expectContains(bob.send_buf[len_after_react..bob.send_len], "PRIVMSG #w28 :must-deliver");

    // 5. SEARCH enforces the tiered rate governor even when last_search_ms is reset.
    const tier = server.connectionTier(alice, false);
    const budget = server.rate_governor.config.budgetFor(tier);
    var i: u32 = 0;
    while (i < budget.burst_tokens) : (i += 1) {
        try std.testing.expect(server.admitRateBudget(@intFromPtr(alice), tier, 1));
    }
    alice.last_search_ms = 0;
    alice.send_len = 0;
    try server.handleSearch(alice_id, alice, "SEARCH #w28 :hello");
    try ts.expectContains(alice.send_buf[0..alice.send_len], "FAIL SEARCH RATE_LIMITED");
    try ts.expectContains(alice.send_buf[0..alice.send_len], "Rate limit exceeded");
}

test "Wave 31: Q10 quiet cloak rotation, P08 ACCESS PREVIEW cloak/precedence, and Q05 ACCESS UNDO" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    defer ts.clearCurrentReactor();
    const allocator = std.testing.allocator;

    const server = ts.createTestServer(allocator, .{
        .host = "127.0.0.1",
        .port = 0,
        .crypto_io = std.testing.io,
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

    const op_id = try ts.addTestLocalClient(server, "W31Op", "w31op");
    const op = server.connFor(op_id).?;
    op.session.registration.registered = true;
    op.send_armed = true;
    op.session.addCap(.chghost);
    try ts.reconcileTestOper(&op.session, srv.oper_mod.OperPrivileges.full, "admin", "Admin");

    // 1. Q10: quiet rotation suppresses alarming NOTICE while delivering CHGHOST.
    op.send_len = 0;
    try server.applyVhostLineWithSourceQuiet(op_id, op, "rotated.opq4.onyx", .generated_address);
    const quiet_out = op.send_buf[0..op.send_len];
    try ts.expectContains(quiet_out, "CHGHOST ");
    try ts.expectContains(quiet_out, "rotated.opq4.onyx");
    try std.testing.expect(std.mem.indexOf(u8, quiet_out, "NOTICE ") == null);

    // Explicit host change still emits NOTICE.
    op.send_len = 0;
    try server.applyVhostLineWithSource(op_id, op, "manual.example", .operator);
    const loud_out = op.send_buf[0..op.send_len];
    try ts.expectContains(loud_out, "NOTICE ");
    try ts.expectContains(loud_out, "Your host is now manual.example");

    // 2. P08: ACCESS PREVIEW reports cloak=unconfigured|evaluated and live precedence hint.
    try server.joinOne(op_id, op, "#w31", null, 0);
    op.send_len = 0;
    const prev_line = try irc_line.parseLine("ACCESS #w31 PREVIEW VOICE *!*@example.com alice!u@example.com");
    try server.handleAccess(op_id, op, &prev_line);
    try ts.expectContains(op.send_buf[0..op.send_len], "cloak=unconfigured precedence=effective");

    // 3. Q05: ACCESS ADD records undo entry; ACCESS UNDO reverses it and rejects double-undo.
    op.send_len = 0;
    const add_line = try irc_line.parseLine("ACCESS #w31 ADD VOICE *!*@example.com");
    try server.handleAccess(op_id, op, &add_line);
    try std.testing.expect(server.access.snapshotEntry("#w31", .voice, "*!*@example.com") != null);

    op.send_len = 0;
    const prev_dup = try irc_line.parseLine("ACCESS #w31 PREVIEW VOICE *!*@example.com alice!u@example.com");
    try server.handleAccess(op_id, op, &prev_dup);
    try ts.expectContains(op.send_buf[0..op.send_len], "precedence=duplicate_exact");

    op.send_len = 0;
    const undo_line = try irc_line.parseLine("ACCESS #w31 UNDO 1");
    try server.handleAccess(op_id, op, &undo_line);
    try ts.expectContains(op.send_buf[0..op.send_len], "ACCESS UNDO #w31 reverted=1");
    try std.testing.expect(server.access.snapshotEntry("#w31", .voice, "*!*@example.com") == null);

    op.send_len = 0;
    try server.handleAccess(op_id, op, &undo_line);
    try ts.expectContains(op.send_buf[0..op.send_len], "UNDO_ALREADY_APPLIED");
}

test "Wave 37: honest opus/vp8 media planner, no unwired FEC, and KICK evicts media participant" {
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

    const op_id = try ts.addTestLocalClient(server, "W37Op", "w37op");
    const bob_id = try ts.addTestLocalClient(server, "W37Bob", "w37bob");
    const op = server.connFor(op_id).?;
    const bob = server.connFor(bob_id).?;
    op.session.registration.registered = true;
    bob.session.registration.registered = true;
    op.send_armed = true;
    bob.send_armed = true;

    try server.joinOne(op_id, op, "#sfu", null, 0);
    try server.joinOne(bob_id, bob, "#sfu", null, 0);
    try ts.joinTestMedia(server, bob_id, bob, "MEDIA JOIN #sfu voice");
    try bob.bindMediaE2eeAttachment("#sfu", "W37Bob", @splat(0x42));
    try std.testing.expect(server.media_rooms.isParticipant("#sfu", "W37Bob"));
    try std.testing.expect(bob.media_e2ee_scope.bound);

    // 1. Unwired-only codec offer fails closed with NO_COMMON_CODEC.
    op.send_len = 0;
    const bad_codecs = try irc_line.parseLine("MEDIA CODECS #sfu vp9,h264,av1");
    try server.handleMedia(op_id, op, &bad_codecs);
    try ts.expectContains(op.send_buf[0..op.send_len], "NO_COMMON_CODEC");

    // 2. Mixed offer negotiates only opus,vp8 and honestly reports fec=none fec_pct=0.
    op.send_len = 0;
    const mix_codecs = try irc_line.parseLine("MEDIA CODECS #sfu opus,vp8,vp9");
    try server.handleMedia(op_id, op, &mix_codecs);
    try ts.expectContains(op.send_buf[0..op.send_len], "order=opus,vp8");
    try ts.expectContains(op.send_buf[0..op.send_len], "fec=none fec_pct=0");

    // 3. Heavy-loss recovery reports nack_rtx_throttled with fec_pct=0.
    op.send_len = 0;
    const rec_line = try irc_line.parseLine("MEDIA RECOVERY #sfu 30 400");
    try server.handleMedia(op_id, op, &rec_line);
    try ts.expectContains(op.send_buf[0..op.send_len], "mode=nack_rtx_throttled");
    try ts.expectContains(op.send_buf[0..op.send_len], "fec_pct=0");

    // 4. KICK evicts Bob from media_rooms and clears media_e2ee_scope.
    op.send_len = 0;
    const kick_line = try irc_line.parseLine("KICK #sfu W37Bob :removed");
    try server.handleKick(op_id, op, &kick_line);
    try std.testing.expect(!server.media_rooms.isParticipant("#sfu", "W37Bob"));
    try std.testing.expect(!bob.media_e2ee_scope.bound);
}
