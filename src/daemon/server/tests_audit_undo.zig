// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! AUDIT UNDO and fantasy bot command tests extracted from `server.zig`.

const std = @import("std");
const builtin = @import("builtin");

const srv = @import("../server.zig");
const ts = srv.TestSupport;
const Server = srv.Server;
const irc_line = srv.irc_line;
const oper_mod = @import("../oper.zig");
const warden = @import("../warden.zig");
const moderation_undo = @import("../moderation_undo.zig");
const svc_operaudit = @import("../svc_operaudit.zig");
const channel_list_event = @import("../../proto/channel_list_event.zig");

test "threaded server: AUDIT UNDO restores the exact ward, refuses superseded and repeated undo, and keeps history" {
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
    const clients = try std.testing.allocator.alloc(ts.LiveClient, 3);
    defer std.testing.allocator.free(clients);
    const fd_a = ts.connectLoopback(port) catch return error.SkipZigTest;
    defer ts.closeFd(fd_a);
    const fd_b = ts.connectLoopback(port) catch return error.SkipZigTest;
    defer ts.closeFd(fd_b);
    const fd_v = ts.connectLoopback(port) catch return error.SkipZigTest;
    defer ts.closeFd(fd_v);
    clients[0] = .{ .fd = fd_a };
    clients[1] = .{ .fd = fd_b };
    clients[2] = .{ .fd = fd_v };
    const a = &clients[0];
    const b = &clients[1];
    const v = &clients[2];

    try ts.saslPlainPrelude(fd_a, "admin", "onyx");
    try ts.writeAllFd(fd_a, "NICK A\r\nUSER a 0 * :A\r\n");
    try ts.recvUntil(a, " 381 A ", 300);
    try ts.saslPlainPrelude(fd_b, "oper", "onyx");
    try ts.writeAllFd(fd_b, "NICK B\r\nUSER b 0 * :B\r\n");
    try ts.recvUntil(b, " 381 B ", 300);
    try ts.writeAllFd(fd_v, "NICK V\r\nUSER v 0 * :V\r\n");
    try ts.recvUntil(v, " 001 V ", 300);

    a.reset();
    try ts.writeAllFd(fd_a, "WARD ADD realname undome node quarantine 600 :first\r\n");
    try ts.recvUntil(a, "WARD ADD realname undome node/quarantine", 300);
    const added = try ts.awaitChangeId(a);
    a.reset();
    try ts.writeAllFd(fd_a, "WARD DEL realname undome\r\n");
    try ts.recvUntil(a, "WARD DEL realname undome: removed", 300);
    const deleted = try ts.awaitChangeId(a);
    try std.testing.expect(deleted > added);

    var line: [96]u8 = undefined;
    // The add is superseded by the still-effective delete.
    b.reset();
    try ts.writeAllFd(fd_b, try std.fmt.bufPrint(&line, "AUDIT UNDO {d}\r\n", .{added}));
    try ts.recvUntil(b, "refused (conflict_superseded", 300);

    // A different oper with only client_moderate reverses the delete.
    b.reset();
    try ts.writeAllFd(fd_b, try std.fmt.bufPrint(&line, "AUDIT UNDO {d}\r\n", .{deleted}));
    try ts.recvUntil(b, "realname undome: restored", 300);
    const restored = try ts.awaitChangeId(b);
    try std.testing.expect(restored > deleted);
    a.reset();
    try ts.writeAllFd(fd_a, "WARD LIST realname\r\n");
    try ts.recvUntil(a, "WARD: end of list", 300);
    try ts.expectContains(a.written(), "WARD realname undome node/quarantine by A :first");
    a.reset();
    try ts.writeAllFd(fd_a, "WARD TEST realname undome\r\n");
    try ts.recvUntil(a, "WARD TEST: matched realname undome (quarantine) :first", 300);

    // An undo is applied once.
    b.reset();
    try ts.writeAllFd(fd_b, try std.fmt.bufPrint(&line, "AUDIT UNDO {d}\r\n", .{deleted}));
    try ts.recvUntil(b, "refused (already_undone", 300);

    // Redo is one more undo record.
    a.reset();
    try ts.writeAllFd(fd_a, try std.fmt.bufPrint(&line, "AUDIT UNDO {d}\r\n", .{restored}));
    try ts.recvUntil(a, "realname undome: removed", 300);
    const redone = try ts.awaitChangeId(a);
    a.reset();
    try ts.writeAllFd(fd_a, "WARD TEST realname undome\r\n");
    try ts.recvUntil(a, "WARD TEST: no match", 300);

    // A non-oper cannot reach the command.
    v.reset();
    try ts.writeAllFd(fd_v, try std.fmt.bufPrint(&line, "AUDIT UNDO {d}\r\n", .{redone}));
    try ts.recvUntil(v, " 481 V ", 300);

    // History is appended, never deleted.
    a.reset();
    try ts.writeAllFd(fd_a, "AUDIT 50\r\n");
    try ts.recvUntil(a, "End of audit", 300);
    try ts.expectContains(a.written(), " A ward_add undome ");
    try ts.expectContains(a.written(), " A ward_del undome ");
    try ts.expectContains(a.written(), " B undo undome ");
    try ts.expectContains(a.written(), " A undo undome ");
    var reason: [64]u8 = undefined;
    try ts.expectContains(a.written(), try std.fmt.bufPrint(&reason, ":undo change={d} audit_seq=", .{deleted}));
    a.reset();
    try ts.writeAllFd(fd_a, "AUDIT CHANGES\r\n");
    try ts.recvUntil(a, "CHANGE end of list (4)", 300);
    var row: [128]u8 = undefined;
    try ts.expectContains(a.written(), try std.fmt.bufPrint(&row, "CHANGE {d} ward_del realname undome present->absent by A", .{deleted}));
    try ts.expectContains(a.written(), try std.fmt.bufPrint(&row, "undoes=- undone_by={d}", .{restored}));
    try ts.expectContains(a.written(), try std.fmt.bufPrint(&row, "CHANGE {d} undo realname undome present->absent by A", .{redone}));
}

test "AUDIT UNDO refuses a ward a peer rewrote and restores a replaced shun with its reason and expiry" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try ts.addTestLocalClient(server, "operator", null);
    const conn = server.connFor(id).?;
    try ts.reconcileTestOper(&conn.session, oper_mod.OperPrivileges.initMany(&.{.client_moderate}), "ircop", "oper");
    var cap_buf: [srv.default_reply_bytes]u8 = undefined;
    var capture = ts.ReplyCapture{ .buf = &cap_buf };
    conn.reply_capture = &capture;
    defer conn.reply_capture = null;
    var line: [64]u8 = undefined;

    var undo_none = try irc_line.parseLine("AUDIT UNDO 1");
    try server.handleAudit(conn, &undo_none);
    try ts.expectContains(capture.captured(), "AUDIT UNDO 1: refused (unknown_or_evicted");

    var ward_add = try irc_line.parseLine("WARD ADD host peer.example node expel 0 :local");
    try server.handleWard(conn, &ward_add);
    const ledger = server.moderation_ledger orelse return error.TestUnexpectedResult;
    const ward_change = ledger.at(ledger.len() - 1).?.change_id;
    // A peer's mesh write on the same fact makes the local change unsafe to undo.
    try std.testing.expect(server.applyRemoteWard(.{ .op = .add, .match = .host, .pattern = "peer.example", .action = .refuse, .reason = "peer", .set_by = "PeerOp", .created_ms = 1, .expires_ms = 0 }));
    capture.len = 0;
    var undo_ward = try irc_line.parseLine(try std.fmt.bufPrint(&line, "AUDIT UNDO {d}", .{ward_change}));
    try server.handleAudit(conn, &undo_ward);
    try ts.expectContains(capture.captured(), "refused (conflict_state_drift");
    const kept = server.warden.find(.host, "peer.example") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("peer", kept.reason);
    try std.testing.expectEqual(warden.Action.refuse, kept.action);

    var shun_first = try irc_line.parseLine("SHUN quiet!*@x.example 600 :first");
    try server.handleShun(conn, &shun_first, true);
    const first_change = ledger.at(ledger.len() - 1).?.change_id;
    var shun_second = try irc_line.parseLine("SHUN quiet!*@x.example :second");
    try server.handleShun(conn, &shun_second, true);
    const second_change = ledger.at(ledger.len() - 1).?.change_id;
    try std.testing.expect(second_change > first_change);

    var undo_second = try irc_line.parseLine(try std.fmt.bufPrint(&line, "AUDIT UNDO {d}", .{second_change}));
    try server.handleAudit(conn, &undo_second);
    try std.testing.expectEqual(@as(usize, 1), server.shuns.count());
    const restored = server.shuns.shuns.items[0];
    try std.testing.expectEqualStrings("first", restored.reason);
    try std.testing.expect(restored.expires_ms != 0);
    // The undo is now the fact's newest effective change, so the first shun
    // cannot be reversed past it.
    capture.len = 0;
    var undo_first = try irc_line.parseLine(try std.fmt.bufPrint(&line, "AUDIT UNDO {d}", .{first_change}));
    try server.handleAudit(conn, &undo_first);
    try ts.expectContains(capture.captured(), "refused (conflict_superseded");
    try std.testing.expectEqual(@as(usize, 1), server.shuns.count());

    var undo_records: usize = 0;
    var undo_audits: usize = 0;
    var i: usize = 0;
    while (i < ledger.len()) : (i += 1) {
        if (ledger.at(i).?.undoes != null) undo_records += 1;
    }
    i = 0;
    while (i < server.oper_audit.len()) : (i += 1) {
        if (server.oper_audit.at(i).?.action == .undo) undo_audits += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), undo_records);
    try std.testing.expectEqual(@as(usize, 1), undo_audits);
    try std.testing.expectEqual(@as(usize, 4), ledger.len());
}

test "AUDIT UNDO of a mesh ward waits for a second operator under the two-person rule" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const privs = oper_mod.OperPrivileges.initMany(&.{.client_moderate});
    const op1 = server.connFor(try ts.addTestLocalClient(server, "op1", "alpha")).?;
    try ts.reconcileTestOper(&op1.session, privs, "ircop", "oper");
    const op2 = server.connFor(try ts.addTestLocalClient(server, "op2", "beta")).?;
    try ts.reconcileTestOper(&op2.session, privs, "ircop", "oper");

    try server.addWardLive(op1, .host, "mesh.example", .mesh, .expel, 0, "raid", .ward_add);
    try server.deleteWardLive(op1, .host, "mesh.example");
    const ledger = server.moderation_ledger orelse return error.TestUnexpectedResult;
    const deleted = ledger.at(ledger.len() - 1).?.change_id;
    server.config.two_person_rule = true;

    var line: [64]u8 = undefined;
    var undo = try irc_line.parseLine(try std.fmt.bufPrint(&line, "AUDIT UNDO {d}", .{deleted}));
    try server.handleAudit(op1, &undo);
    try std.testing.expect(server.warden.find(.host, "mesh.example") == null);
    try std.testing.expect(server.two_person_pending != null);
    try std.testing.expectEqual(@as(?u64, null), ledger.find(deleted).?.undone_by);

    try server.handleAudit(op2, &undo);
    const restored = server.warden.find(.host, "mesh.example") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(warden.Scope.mesh, restored.scope);
    try std.testing.expectEqualStrings("raid", restored.reason);
    try std.testing.expect(ledger.find(deleted).?.undone_by != null);
    try std.testing.expect(server.two_person_pending == null);
}

test "AUDIT UNDO reverses channel +b/+e/+I/+Z changes with their prior setter and refuses superseded, drifted, peer-changed and re-created lists" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const chanop_id = try ts.addTestLocalClient(server, "chanop", null);
    const chanop = server.connFor(chanop_id).?;
    const oper_id = try ts.addTestLocalClient(server, "operator", null);
    const oper = server.connFor(oper_id).?;
    try ts.reconcileTestOper(&oper.session, oper_mod.OperPrivileges.initMany(&.{ .client_moderate, .audit_read }), "ircop", "oper");
    var cap_buf: [4096]u8 = undefined;
    var capture = ts.ReplyCapture{ .buf = &cap_buf };
    oper.reply_capture = &capture;
    defer oper.reply_capture = null;
    var line: [96]u8 = undefined;

    _ = try server.world.join("#undo", srv.worldIdFromClient(chanop_id));
    const mask = "*!*@bad.example";

    // +b then -b by the chanop: two channel-list records, ids in the list space.
    var ban_add = try irc_line.parseLine("MODE #undo +b *!*@bad.example");
    try server.handleMode(chanop_id, chanop, &ban_add);
    const set_entry = (server.world.bansOf("#undo") orelse return error.TestUnexpectedResult)[0];
    const orig_setter = try std.testing.allocator.dupe(u8, set_entry.setter);
    defer std.testing.allocator.free(orig_setter);
    const orig_set_at = set_entry.set_at;
    const list_ledger = server.moderation_list_ledger orelse return error.TestUnexpectedResult;
    try std.testing.expect(server.moderation_ledger == null);
    const added = list_ledger.at(list_ledger.len() - 1).?;
    const add_id = added.change_id;
    try std.testing.expect(moderation_undo.isChannelListId(add_id));
    try std.testing.expectEqual(svc_operaudit.Action.mode, added.action);
    try std.testing.expect(!added.before.present and added.after.present);
    // The +b is paired with the "ban change" audit entry it already writes.
    try std.testing.expect(added.audit_seq != 0);
    var ban_del = try irc_line.parseLine("MODE #undo -b *!*@bad.example");
    try server.handleMode(chanop_id, chanop, &ban_del);
    const del_id = list_ledger.at(list_ledger.len() - 1).?.change_id;
    try std.testing.expect(del_id > add_id);
    try std.testing.expectEqual(@as(usize, 0), server.world.bansOf("#undo").?.len);

    var undo_add = try irc_line.parseLine(try std.fmt.bufPrint(&line, "AUDIT UNDO {d}", .{add_id}));
    try server.handleAudit(oper, &undo_add);
    try ts.expectContains(capture.captured(), "refused (conflict_superseded");

    // Undoing the removal restores the exact entry: original setter and time.
    chanop.send_len = 0;
    var undo_del = try irc_line.parseLine(try std.fmt.bufPrint(&line, "AUDIT UNDO {d}", .{del_id}));
    try server.handleAudit(oper, &undo_del);
    const restored = server.world.bansOf("#undo") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 1), restored.len);
    try std.testing.expectEqualStrings(mask, restored[0].mask);
    try std.testing.expectEqualStrings(orig_setter, restored[0].setter);
    try std.testing.expectEqual(orig_set_at, restored[0].set_at);
    // Local members see the change as a MODE line from the undoing operator.
    try ts.expectContains(chanop.send_buf[0..chanop.send_len], " MODE #undo +b *!*@bad.example");
    try std.testing.expect(list_ledger.find(del_id).?.undone_by != null);

    capture.len = 0;
    try server.handleAudit(oper, &undo_del);
    try ts.expectContains(capture.captured(), "refused (already_undone");
    try std.testing.expectEqual(@as(usize, 1), server.world.bansOf("#undo").?.len);

    // +e changed afterwards by a path the ledger does not record: drift.
    var ex_add = try irc_line.parseLine("MODE #undo +e *!*@friend.example");
    try server.handleMode(chanop_id, chanop, &ex_add);
    const ex_id = list_ledger.at(list_ledger.len() - 1).?.change_id;
    try std.testing.expect(try server.world.removeExempt("#undo", "*!*@friend.example"));
    capture.len = 0;
    var undo_ex = try irc_line.parseLine(try std.fmt.bufPrint(&line, "AUDIT UNDO {d}", .{ex_id}));
    try server.handleAudit(oper, &undo_ex);
    try ts.expectContains(capture.captured(), "refused (conflict_state_drift");

    // +I that a peer rewrote over the mesh: refused even though the peer put
    // back identical-looking content.
    var inv_add = try irc_line.parseLine("MODE #undo +I *!*@guest.example");
    try server.handleMode(chanop_id, chanop, &inv_add);
    const inv_id = list_ledger.at(list_ledger.len() - 1).?.change_id;
    const inv_entry = server.world.invexOf("#undo").?[0];
    const inv_setter = try std.testing.allocator.dupe(u8, inv_entry.setter);
    defer std.testing.allocator.free(inv_setter);
    const Delta = struct { present: bool, kind: channel_list_event.ListKind, channel: []const u8, mask: []const u8, setter: []const u8, set_at: i64 };
    try std.testing.expect(server.applyRemoteChannelList(Delta{ .present = false, .kind = .invex, .channel = "#undo", .mask = "*!*@guest.example", .setter = "PeerOp", .set_at = 1 }));
    try std.testing.expect(server.applyRemoteChannelList(Delta{ .present = true, .kind = .invex, .channel = "#undo", .mask = "*!*@guest.example", .setter = inv_setter, .set_at = inv_entry.set_at }));
    // An unchanged re-burst marks nothing new and changes nothing.
    try std.testing.expect(!server.applyRemoteChannelList(Delta{ .present = true, .kind = .invex, .channel = "#undo", .mask = "*!*@guest.example", .setter = inv_setter, .set_at = 1 }));
    try std.testing.expect(list_ledger.find(inv_id).?.externally_changed);
    capture.len = 0;
    var undo_inv = try irc_line.parseLine(try std.fmt.bufPrint(&line, "AUDIT UNDO {d}", .{inv_id}));
    try server.handleAudit(oper, &undo_inv);
    try ts.expectContains(capture.captured(), "refused (conflict_state_drift");
    try std.testing.expectEqual(@as(usize, 1), server.world.invexOf("#undo").?.len);

    // +Z, then the channel is destroyed and re-created under the same name:
    // the old change cannot be replayed into the new channel.
    var quiet_add = try irc_line.parseLine("MODE #undo +Z *!*@loud.example");
    try server.handleMode(chanop_id, chanop, &quiet_add);
    const quiet_id = list_ledger.at(list_ledger.len() - 1).?.change_id;
    try std.testing.expectEqual(@as(usize, 1), server.world.mutesOf("#undo").?.len);
    try server.world.part("#undo", srv.worldIdFromClient(chanop_id));
    try std.testing.expect(!server.world.channelExists("#undo"));
    _ = try server.world.join("#undo", srv.worldIdFromClient(chanop_id));
    capture.len = 0;
    var undo_quiet = try irc_line.parseLine(try std.fmt.bufPrint(&line, "AUDIT UNDO {d}", .{quiet_id}));
    try server.handleAudit(oper, &undo_quiet);
    try ts.expectContains(capture.captured(), "refused (conflict_state_drift");
    try std.testing.expectEqual(@as(usize, 0), server.world.bansOf("#undo").?.len);
    try std.testing.expectEqual(@as(usize, 0), server.world.mutesOf("#undo").?.len);

    // History: every change is listed, the undo links its original, and the
    // .undo audit entry names it. Nothing was deleted.
    capture.len = 0;
    var changes = try irc_line.parseLine("AUDIT CHANGES 50");
    try server.handleAudit(oper, &changes);
    var row: [160]u8 = undefined;
    try ts.expectContains(capture.captured(), try std.fmt.bufPrint(&row, "CHANGE {d} mode +b #undo *!*@bad.example present->absent by chanop", .{del_id}));
    try ts.expectContains(capture.captured(), "+I #undo *!*@guest.example absent->present by chanop");
    try ts.expectContains(capture.captured(), "(peer-changed)");
    try ts.expectContains(capture.captured(), "CHANGE end of list (6)");
    var undo_audits: usize = 0;
    var i: usize = 0;
    while (i < server.oper_audit.len()) : (i += 1) {
        const entry = server.oper_audit.at(i).?;
        if (entry.action != .undo) continue;
        undo_audits += 1;
        var reason: [64]u8 = undefined;
        try std.testing.expect(std.mem.startsWith(u8, entry.reason, try std.fmt.bufPrint(&reason, "undo change={d} ", .{del_id})));
    }
    try std.testing.expectEqual(@as(usize, 1), undo_audits);
    try std.testing.expectEqual(@as(usize, 6), list_ledger.len());
}

test "AUDIT UNDO answers AKILL and GLINE as explicitly non-reversible and keeps channel-list undo operator-only" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const oper = server.connFor(try ts.addTestLocalClient(server, "operator", null)).?;
    try ts.reconcileTestOper(&oper.session, oper_mod.OperPrivileges.initMany(&.{.client_moderate}), "ircop", "oper");
    var cap_buf: [srv.default_reply_bytes]u8 = undefined;
    var capture = ts.ReplyCapture{ .buf = &cap_buf };
    oper.reply_capture = &capture;
    defer oper.reply_capture = null;

    var akill = try irc_line.parseLine("AUDIT UNDO akill");
    try server.handleAudit(oper, &akill);
    try ts.expectContains(capture.captured(), "AUDIT UNDO: akill is not reversible: no AKILL/GLINE store exists");
    try ts.expectContains(capture.captured(), "mesh-scope WARDs");
    capture.len = 0;
    var gline = try irc_line.parseLine("AUDIT UNDO GLINE");
    try server.handleAudit(oper, &gline);
    try ts.expectContains(capture.captured(), "AUDIT UNDO: gline is not reversible");
    capture.len = 0;
    var kill = try irc_line.parseLine("AUDIT UNDO kill");
    try server.handleAudit(oper, &kill);
    try ts.expectContains(capture.captured(), "AUDIT UNDO: kill is not reversible");
    // A reversible label is not an id.
    capture.len = 0;
    var label = try irc_line.parseLine("AUDIT UNDO ward_del");
    try server.handleAudit(oper, &label);
    try ts.expectContains(capture.captured(), "Usage: AUDIT UNDO <change-id>");
    // A channel-list id before any list change resolves to unknown, not to
    // the ward ledger.
    capture.len = 0;
    var line: [96]u8 = undefined;
    var list_id = try irc_line.parseLine(try std.fmt.bufPrint(&line, "AUDIT UNDO {d}", .{moderation_undo.channel_list_id_base + 1}));
    try server.handleAudit(oper, &list_id);
    try ts.expectContains(capture.captured(), "refused (unknown_or_evicted");
    try std.testing.expect(server.moderation_ledger == null and server.moderation_list_ledger == null);

    // A chanop without client_moderate cannot undo its own channel's changes.
    const chanop_id = try ts.addTestLocalClient(server, "chanop", null);
    const chanop = server.connFor(chanop_id).?;
    _ = try server.world.join("#own", srv.worldIdFromClient(chanop_id));
    var ban = try irc_line.parseLine("MODE #own +b *!*@x.example");
    try server.handleMode(chanop_id, chanop, &ban);
    const ledger = server.moderation_list_ledger orelse return error.TestUnexpectedResult;
    const id = ledger.at(ledger.len() - 1).?.change_id;
    chanop.send_len = 0;
    var undo = try irc_line.parseLine(try std.fmt.bufPrint(&line, "AUDIT UNDO {d}", .{id}));
    try server.handleAudit(chanop, &undo);
    try ts.expectContains(chanop.send_buf[0..chanop.send_len], " 481 ");
    try std.testing.expectEqual(@as(usize, 1), server.world.bansOf("#own").?.len);
    try std.testing.expectEqual(@as(?u64, null), ledger.find(id).?.undone_by);
}

// --- Exploit corpus (Part A / §1B, CWE-93): the fantasy-bot reply sink. Unlike
// the per-conn reply builders (guarded by emitReplyLine), fantasyReply delivers
// via `broadcastChannel` + mesh relay and reflects EXTERNAL-FEED content
// (!weather/!news bodies). Client args are IRC-line-parsed so cannot carry raw
// CR/LF, but a compromised/hostile feed value is NOT line-parsed — a control
// byte there could inject a second wire line into the channel broadcast AND the
// S2S relay. The guard drops such a reply whole; clean feed content is
// byte-identical. This drives the real sink end-to-end and asserts fail-closed.

test "exploit: fantasyReply drops CRLF-smuggled external-feed content (broadcast + relay sink)" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    const id = try ts.addTestLocalClient(server, "victim", null);
    const conn = server.connFor(id).?;
    _ = try server.world.join("#room", srv.worldIdFromClient(id));

    // Hostile feed values: a full CRLF forging an OPER/KILL line, a lone CR, a
    // lone LF, and an embedded NUL. Every one must be dropped — nothing delivered.
    const hostile = [_][]const u8{
        "sunny 25C\r\n:onyx 001 victim :forged welcome",
        "cloudy\rKILL victim :forged",
        "rain\nPRIVMSG #room :forged spoof",
        "wind \x00 gust",
    };
    for (hostile) |feed| {
        conn.send_len = 0;
        server.fantasyReply("#room", feed);
        // Fail-closed: the whole reply is dropped, so no bytes (and thus no forged
        // wire line the feed smuggled) reach the channel member.
        try std.testing.expectEqual(@as(usize, 0), conn.send_len);
        try ts.assertNoInjectedWireLine(conn.send_buf[0..conn.send_len]);
    }

    // A clean feed body is delivered byte-for-byte (guard is transparent).
    conn.send_len = 0;
    server.fantasyReply("#room", "sunny 25C, light breeze");
    const out = conn.send_buf[0..conn.send_len];
    try ts.expectContains(out, " PRIVMSG #room :sunny 25C, light breeze\r\n");
    try ts.assertNoInjectedWireLine(out);
}

test "fantasy weather arrives as one channel PRIVMSG" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .openbsd) return error.SkipZigTest;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.initInPlace(std.testing.allocator, .{ .host = "127.0.0.1", .port = 0 }) catch |err| switch (err) {
        error.Unsupported, error.PermissionDenied, error.SocketUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer server.deinit();
    server.config.geo_enabled = true;
    server.config.weather_units = "imperial";
    server.geo.opts.weather_enabled = true;
    // Keep the test off the network. start() returns while a pause epoch is set.
    server.geo.lazy_pause_epoch = 1;

    const id = try ts.addTestLocalClient(server, "victim", null);
    const conn = server.connFor(id).?;
    _ = try server.world.join("#room", srv.worldIdFromClient(id));

    server.geo.testingReadyWeather("Austin", 22, 20, "Partly cloudy", "Austin");
    server.handleFantasyWeather(conn, "#room", "Austin");
    const cached = conn.send_buf[0..conn.send_len];
    try ts.expectContains(cached, " PRIVMSG #room :Weather - Austin: 72°F, Partly cloudy, wind 12 mph\r\n");
    try std.testing.expect(std.mem.indexOf(u8, cached, " NOTICE ") == null);
    try std.testing.expectEqual(@as(u32, 0), server.fantasy_wait_live.load(.acquire));

    conn.send_len = 0;
    server.handleFantasyWeather(conn, "#room", "paris");
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);
    try std.testing.expect(server.geo.thread == null);
    try std.testing.expectEqual(@as(u32, 1), server.fantasy_wait_live.load(.acquire));
    server.drainFantasyWaitsLocked();
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);

    server.geo.testingReadyWeather("paris", 22, 20, "Partly cloudy", "Paris");
    server.drainFantasyWaitsLocked();
    const fetched = conn.send_buf[0..conn.send_len];
    try ts.expectContains(fetched, " PRIVMSG #room :Weather - Paris: 72°F, Partly cloudy, wind 12 mph\r\n");
    try std.testing.expect(std.mem.indexOf(u8, fetched, "Fetching") == null);
    try std.testing.expectEqual(@as(u32, 0), server.fantasy_wait_live.load(.acquire));

    conn.send_len = 0;
    server.handleFantasyWeather(conn, "#room", "rome");
    try std.testing.expectEqual(@as(usize, 0), conn.send_len);
    server.geo.testingFailFetch(.weather, "rome");
    server.drainFantasyWaitsLocked();
    const failed = conn.send_buf[0..conn.send_len];
    try ts.expectContains(failed, " PRIVMSG #room :Weather for rome is unavailable right now.\r\n");
    try std.testing.expect(std.mem.indexOf(u8, failed, " NOTICE ") == null);
    const failed_len = conn.send_len;
    server.drainFantasyWaitsLocked();
    try std.testing.expectEqual(failed_len, conn.send_len);
    try std.testing.expectEqual(@as(u32, 0), server.fantasy_wait_live.load(.acquire));
}
