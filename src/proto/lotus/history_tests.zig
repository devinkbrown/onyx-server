// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! history tests.

const std = @import("std");
const types = @import("types.zig");
const retained = @import("retained_message.zig");
const history = @import("store.zig");
const support = @import("test_support.zig");

test "append evicts oldest and latest returns newest first" {
    const Store = history.Lotus(.{ .max_targets = 2, .max_per_target = 3, .max_text = 32 });
    var store = Store.init(std.testing.allocator);
    defer store.deinit();

    try support.appendForTest(&store, "#lotus", "m1", 1, "one");
    try support.appendForTest(&store, "#lotus", "m2", 2, "two");
    try support.appendForTest(&store, "#lotus", "m3", 3, "three");
    const result = try store.append("#lotus", .{
        .msgid = "m4",
        .sender = "alice",
        .text = "four",
        .timestamp = 4,
    });

    try std.testing.expect(result.evicted);
    try std.testing.expectEqual(@as(usize, 3), result.target_len);

    var out: [3]types.Message = undefined;
    const got = try store.latest("#lotus", 3, &out);
    try std.testing.expectEqual(@as(usize, 3), got.len);
    try support.expectMsg(got[0], "m4", 4, "four");
    try support.expectMsg(got[1], "m3", 3, "three");
    try support.expectMsg(got[2], "m2", 2, "two");
}

test "latest before and after page visible messages correctly" {
    const Store = history.Lotus(.{ .max_targets = 1, .max_per_target = 5, .max_text = 32 });
    var store = Store.init(std.testing.allocator);
    defer store.deinit();

    try support.appendForTest(&store, "#lotus", "m1", 1, "one");
    try support.appendForTest(&store, "#lotus", "m2", 2, "two");
    try support.appendForTest(&store, "#lotus", "m3", 3, "three");
    try support.appendForTest(&store, "#lotus", "m4", 4, "four");
    try support.appendForTest(&store, "#lotus", "m5", 5, "five");

    var latest_out: [3]types.Message = undefined;
    const latest_page = try store.latest("#lotus", 3, &latest_out);
    try support.expectIds(latest_page, &.{ "m5", "m4", "m3" });

    var before_out: [2]types.Message = undefined;
    const before_page = try store.before("#lotus", 4, 2, &before_out);
    try support.expectIds(before_page, &.{ "m3", "m2" });

    var after_out: [3]types.Message = undefined;
    const after_page = try store.after("#lotus", 2, 3, &after_out);
    try support.expectIds(after_page, &.{ "m3", "m4", "m5" });
}

test "between window composes after() with an upper-bound filter" {
    // Mirrors the CHATHISTORY BETWEEN wiring in the daemon: collect oldest-first
    // after the low bound, then keep only those strictly before the high bound.
    const Store = history.Lotus(.{ .max_targets = 1, .max_per_target = 8, .max_text = 32 });
    var store = Store.init(std.testing.allocator);
    defer store.deinit();
    try support.appendForTest(&store, "#lotus", "m1", 1, "one");
    try support.appendForTest(&store, "#lotus", "m2", 2, "two");
    try support.appendForTest(&store, "#lotus", "m3", 3, "three");
    try support.appendForTest(&store, "#lotus", "m4", 4, "four");
    try support.appendForTest(&store, "#lotus", "m5", 5, "five");

    // BETWEEN (1, 5): strictly between -> m2, m3, m4.
    var buf: [8]types.Message = undefined;
    const raw = try store.after("#lotus", 1, buf.len, &buf);
    var k: usize = 0;
    for (raw) |m| {
        if (m.timestamp < 5) {
            buf[k] = m;
            k += 1;
        }
    }
    try support.expectIds(buf[0..k], &.{ "m2", "m3", "m4" });
}

test "timestampOf resolves a msgid to its timestamp" {
    const Store = history.Lotus(.{ .max_targets = 1, .max_per_target = 4, .max_text = 32 });
    var store = Store.init(std.testing.allocator);
    defer store.deinit();
    try support.appendForTest(&store, "#lotus", "m1", 11, "one");
    try support.appendForTest(&store, "#lotus", "m2", 22, "two");

    try std.testing.expectEqual(@as(?u64, 22), store.timestampOf("#lotus", "m2"));
    try std.testing.expectEqual(@as(?u64, 11), store.timestampOf("#lotus", "m1"));
    try std.testing.expectEqual(@as(?u64, null), store.timestampOf("#lotus", "nope"));
    try std.testing.expectEqual(@as(?u64, null), store.timestampOf("#absent", "m1"));
}

test "message ID paging keeps equal-time neighbors across ring wrap" {
    const Store = history.Lotus(.{ .max_targets = 1, .max_per_target = 5, .max_text = 32 });
    var store = Store.init(std.testing.allocator);
    defer store.deinit();
    try support.appendForTest(&store, "#lotus", "evicted", 1, "old");
    try support.appendForTest(&store, "#lotus", "older", 2, "older");
    try support.appendForTest(&store, "#lotus", "z-first", 3, "first");
    try support.appendForTest(&store, "#lotus", "m-pivot", 3, "pivot");
    try support.appendForTest(&store, "#lotus", "a-last", 3, "last");
    try support.appendForTest(&store, "#lotus", "later", 4, "later");

    var out: [5]types.Message = undefined;
    const pivot = store.positionOf("#lotus", "m-pivot").?;
    const first = store.positionOf("#lotus", "z-first").?;
    const last = store.positionOf("#lotus", "a-last").?;
    try support.expectIds(try store.beforePosition("#lotus", pivot, out.len, &out), &.{ "z-first", "older" });
    try support.expectIds(try store.afterPosition("#lotus", pivot, false, out.len, &out), &.{ "a-last", "later" });
    try support.expectIds(try store.afterPosition("#lotus", pivot, true, out.len, &out), &.{ "m-pivot", "a-last", "later" });
    try support.expectIds(try store.betweenPositions("#lotus", first, last, out.len, &out), &.{"m-pivot"});
    try support.expectIds(try store.betweenPositions("#lotus", last, first, out.len, &out), &.{"m-pivot"});
    try support.expectIds(try store.before("#lotus", 3, out.len, &out), &.{"older"});
    try support.expectIds(try store.after("#lotus", 3, out.len, &out), &.{"later"});

    try store.redact("#lotus", "m-pivot");
    const redacted = store.positionOf("#lotus", "m-pivot").?;
    try support.expectIds(try store.afterPosition("#lotus", redacted, true, out.len, &out), &.{ "a-last", "later" });
    try std.testing.expectEqual(null, store.positionOf("#lotus", "evicted"));
}

test "around window composes before() reversed + after() at the pivot" {
    // Mirrors the CHATHISTORY AROUND wiring: ~half strictly before the pivot
    // (reversed to chronological), then the pivot and later, oldest-first.
    const Store = history.Lotus(.{ .max_targets = 1, .max_per_target = 8, .max_text = 32 });
    var store = Store.init(std.testing.allocator);
    defer store.deinit();
    try support.appendForTest(&store, "#lotus", "m1", 1, "one");
    try support.appendForTest(&store, "#lotus", "m2", 2, "two");
    try support.appendForTest(&store, "#lotus", "m3", 3, "three");
    try support.appendForTest(&store, "#lotus", "m4", 4, "four");
    try support.appendForTest(&store, "#lotus", "m5", 5, "five");

    // AROUND pivot=3, limit=4 -> half=2 before (m1,m2) + pivot/after (m3,m4).
    const center: u64 = 3;
    const total: usize = 4;
    const half = total / 2;
    var before_buf: [8]types.Message = undefined;
    var after_buf: [8]types.Message = undefined;
    const before_part = try store.before("#lotus", center, half, before_buf[0..half]);
    const remaining = total - before_part.len;
    const after_part = try store.after("#lotus", center - 1, remaining, after_buf[0..remaining]);
    var out: [8]types.Message = undefined;
    var k: usize = 0;
    var i: usize = before_part.len;
    while (i > 0) {
        i -= 1;
        out[k] = before_part[i];
        k += 1;
    }
    for (after_part) |m| {
        out[k] = m;
        k += 1;
    }
    try support.expectIds(out[0..k], &.{ "m1", "m2", "m3", "m4" });
}

test "redact hides reads but keeps slot" {
    const Store = history.Lotus(.{ .max_targets = 1, .max_per_target = 3, .max_text = 32 });
    var store = Store.init(std.testing.allocator);
    defer store.deinit();

    try support.appendForTest(&store, "#lotus", "m1", 1, "one");
    try support.appendForTest(&store, "#lotus", "m2", 2, "two");
    try support.appendForTest(&store, "#lotus", "m3", 3, "three");
    try store.redact("#lotus", "m2");

    try std.testing.expectEqual(@as(usize, 3), try store.storedCount("#lotus"));

    var out: [3]types.Message = undefined;
    const got = try store.latest("#lotus", 3, &out);
    try support.expectIds(got, &.{ "m3", "m1" });
}

test "aggregate counts expose targets entries and tombstones" {
    const Store = history.Lotus(.{ .max_targets = 2, .max_per_target = 3, .max_text = 32 });
    var store = Store.init(std.testing.allocator);
    defer store.deinit();

    try support.appendForTest(&store, "#a", "a1", 1, "one");
    try support.appendForTest(&store, "#a", "a2", 2, "two");
    try support.appendForTest(&store, "#b", "b1", 3, "three");
    try store.redact("#a", "a1");

    try std.testing.expectEqual(@as(usize, 2), store.targetCount());
    try std.testing.expectEqual(@as(usize, 3), store.totalStoredCount());
    try std.testing.expectEqual(@as(usize, 1), store.tombstoneCount());
}

test "root is deterministic and changes on edits and tombstones" {
    const Store = history.Lotus(.{ .max_targets = 2, .max_per_target = 3, .max_text = 32 });
    var first = Store.init(std.testing.allocator);
    defer first.deinit();
    var second = Store.init(std.testing.allocator);
    defer second.deinit();

    try support.appendForTest(&first, "#b", "b1", 3, "three");
    try support.appendForTest(&first, "#a", "a1", 1, "one");
    try support.appendForTest(&first, "#a", "a2", 2, "two");

    try support.appendForTest(&second, "#a", "a1", 1, "one");
    try support.appendForTest(&second, "#a", "a2", 2, "two");
    try support.appendForTest(&second, "#b", "b1", 3, "three");

    const before = first.root();
    try std.testing.expectEqualSlices(u8, &before, &second.root());

    try first.edit("#a", "a2", "two-edited");
    const edited = first.root();
    try std.testing.expect(!std.mem.eql(u8, &before, &edited));

    try first.redact("#a", "a1");
    const redacted = first.root();
    try std.testing.expect(!std.mem.eql(u8, &edited, &redacted));
}

test "edit replaces message text" {
    const Store = history.Lotus(.{ .max_targets = 1, .max_per_target = 2, .max_text = 32 });
    var store = Store.init(std.testing.allocator);
    defer store.deinit();

    try support.appendForTest(&store, "kain", "m1", 1, "before");
    try store.edit("kain", "m1", "after");

    var out: [1]types.Message = undefined;
    const got = try store.latest("kain", 1, &out);
    try std.testing.expectEqual(@as(usize, 1), got.len);
    try support.expectMsg(got[0], "m1", 1, "after");
    const after_hash = retained.hashText("after");
    const before_hash = retained.hashText("before");
    try std.testing.expectEqualSlices(u8, &after_hash, &got[0].hash);
    try std.testing.expect(!std.mem.eql(u8, &before_hash, &got[0].hash));
}

test "client tags are retained for TAGMSG entries" {
    const Store = history.Lotus(.{ .max_targets = 1, .max_per_target = 2, .max_text = 32 });
    var store = Store.init(std.testing.allocator);
    defer store.deinit();

    _ = try store.append("#lotus", .{
        .msgid = "m1",
        .sender = "alice",
        .text = "",
        .timestamp = 1,
        .command = "TAGMSG",
        .client_tags = "+typing=active;+draft/reply=m0;+draft/react=ok",
    });

    var out: [1]types.Message = undefined;
    const got = try store.latest("#lotus", 1, &out);
    try std.testing.expectEqual(@as(usize, 1), got.len);
    try std.testing.expectEqualStrings("TAGMSG", got[0].command);
    try std.testing.expectEqualStrings("+typing=active;+draft/reply=m0;+draft/react=ok", got[0].client_tags.?);
}

test "ownership remains leak free across fills evictions edits and deinit" {
    const Store = history.Lotus(.{ .max_targets = 2, .max_per_target = 4, .max_text = 64 });
    var store = Store.init(std.testing.allocator);
    defer store.deinit();

    var i: usize = 0;
    while (i < 24) : (i += 1) {
        var msgid_buf: [16]u8 = undefined;
        var text_buf: [32]u8 = undefined;
        const msgid = try std.fmt.bufPrint(&msgid_buf, "m{d}", .{i});
        const text = try std.fmt.bufPrint(&text_buf, "body-{d}", .{i});
        const target: []const u8 = if (i % 2 == 0) "#a" else "#b";
        _ = try store.append(target, .{
            .msgid = msgid,
            .sender = "alice",
            .text = text,
            .timestamp = @intCast(i),
        });
    }

    try store.edit("#a", "m22", "edited-body");
    try store.redact("#b", "m23");

    var out: [4]types.Message = undefined;
    const got = try store.latest("#a", 4, &out);
    try std.testing.expect(got.len > 0);
    try support.expectMsg(got[0], "m22", 22, "edited-body");
}

test "latestAfterPosition returns newest visible entries strictly after anchor" {
    const Store = history.Lotus(.{ .max_targets = 1, .max_per_target = 6, .max_text = 32 });
    var store = Store.init(std.testing.allocator);
    defer store.deinit();

    try support.appendForTest(&store, "#lotus", "m1", 1, "one");
    try support.appendForTest(&store, "#lotus", "m2", 2, "two");
    try support.appendForTest(&store, "#lotus", "m3", 3, "three");
    try support.appendForTest(&store, "#lotus", "m4", 4, "four");
    try support.appendForTest(&store, "#lotus", "m5", 5, "five");
    try store.redact("#lotus", "m4");

    var out: [5]types.Message = undefined;
    const anchor = store.positionOf("#lotus", "m2").?;
    try support.expectIds(try store.latestAfterPosition("#lotus", anchor, 5, &out), &.{ "m5", "m3" });
    try support.expectIds(try store.latestAfterPosition("#lotus", anchor, 1, &out), &.{"m5"});
    try support.expectIds(try store.latestAfterPosition("#lotus", .{ .timestamp = 5 }, 5, &out), &.{});
}

test "findMessage searches past 256 entries and skips tombstones" {
    const Store = history.Lotus(.{ .max_targets = 1, .max_per_target = 300, .max_text = 32 });
    var store = Store.init(std.testing.allocator);
    defer store.deinit();

    var id_buf: [16]u8 = undefined;
    for (0..300) |i| {
        const id = try std.fmt.bufPrint(&id_buf, "m{d}", .{i});
        try support.appendForTest(&store, "#lotus", id, i, "body");
    }

    const deep = store.findMessage("#lotus", "m10").?;
    try support.expectMsg(deep, "m10", 10, "body");
    try std.testing.expectEqual(@as(?types.Message, null), store.findMessage("#lotus", "missing"));
    try store.redact("#lotus", "m10");
    try std.testing.expectEqual(@as(?types.Message, null), store.findMessage("#lotus", "m10"));
}

test "rings grow on demand past their first allocation and keep order through wrap" {
    const Store = history.Lotus(.{ .max_targets = 2, .max_per_target = 40, .max_text = 32 });
    var store = Store.init(std.testing.allocator);
    defer store.deinit();
    var id_buf: [16]u8 = undefined;
    // 100 appends: grows 16 → 32 → 40, then evicts oldest as a full ring.
    for (0..100) |i| {
        const id = try std.fmt.bufPrint(&id_buf, "m{d}", .{i});
        const result = try store.append("#grow", .{ .msgid = id, .sender = "alice", .text = "x", .timestamp = i });
        try std.testing.expectEqual(@min(i + 1, 40), result.target_len);
        try std.testing.expectEqual(i >= 40, result.evicted);
    }
    var out: [40]types.Message = undefined;
    const got = try store.latest("#grow", 40, &out);
    try std.testing.expectEqual(@as(usize, 40), got.len);
    for (got, 0..) |msg, k| try std.testing.expectEqual(@as(u64, 99 - k), msg.timestamp);
}

test "ring growth is atomic across allocation failures" {
    const Store = history.Lotus(.{ .max_targets = 1, .max_per_target = 64, .max_text = 32 });
    const Sweep = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var store = Store.init(allocator);
            defer store.deinit();
            var id_buf: [16]u8 = undefined;
            // Fill exactly the first allocation so the next append must grow.
            for (0..16) |i| {
                _ = try store.append("#g", .{ .msgid = try std.fmt.bufPrint(&id_buf, "m{d}", .{i}), .sender = "a", .text = "x", .timestamp = i });
            }
            const before = store.root();
            _ = store.append("#g", .{ .msgid = "grow", .sender = "a", .text = "y", .timestamp = 16 }) catch |err| {
                try std.testing.expectEqualSlices(u8, &before, &store.root());
                try std.testing.expectEqual(@as(usize, 16), store.totalStoredCount());
                return err;
            };
            try std.testing.expectEqual(@as(usize, 17), store.totalStoredCount());
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Sweep.run, .{});
}

test "Wave 21: O(1) msgid index stays exact across wrap, forget, duplicate append, and eviction" {
    const Store = history.Lotus(.{ .max_targets = 3, .max_per_target = 20, .max_text = 32 });
    var store = Store.init(std.testing.allocator);
    defer store.deinit();

    // Grow past 16 and wrap past 20 via O(1) popFront.
    var id_buf: [16]u8 = undefined;
    for (0..35) |i| {
        const id = try std.fmt.bufPrint(&id_buf, "u{d}", .{i});
        _ = try store.append("#r", .{ .msgid = id, .sender = "a", .text = "t", .timestamp = i });
    }
    try std.testing.expect(store.findMessage("#r", "u14") == null);
    try std.testing.expectEqual(@as(u64, 15), store.findMessage("#r", "u15").?.timestamp);
    try std.testing.expectEqual(@as(u64, 34), store.findMessage("#r", "u34").?.timestamp);
    try std.testing.expectEqual(@as(?usize, 0), store.positionOf("#r", "u15").?.index);
    try std.testing.expectEqual(@as(?usize, 19), store.positionOf("#r", "u34").?.index);

    // Forget middle and front entries; verify subsequent indices remain exact.
    try store.forget("#r", "u20");
    try std.testing.expect(store.findMessage("#r", "u20") == null);
    try std.testing.expectEqual(@as(u64, 34), store.findMessage("#r", "u34").?.timestamp);
    try std.testing.expectEqual(@as(?usize, 18), store.positionOf("#r", "u34").?.index);

    // Legacy duplicate msgids across targets: removing the first keeps the index valid.
    _ = try store.append("#dup1", .{ .msgid = "shared", .sender = "a", .text = "one", .timestamp = 100 });
    _ = try store.append("#dup2", .{ .msgid = "shared", .sender = "b", .text = "two", .timestamp = 101 });
    try store.forget("#dup1", "shared");
    const survivor = store.findMessage("#dup2", "shared").?;
    try std.testing.expectEqualStrings("two", survivor.text);
    try std.testing.expect(store.findMessage("#dup1", "shared") == null);

    // Default evict_lru_target=false preserves TargetLimitExceeded (#r, #dup2, #t2 = 3 targets).
    _ = try store.append("#t2", .{ .msgid = "t2m", .sender = "a", .text = "x", .timestamp = 1 });
    try std.testing.expectError(error.TargetLimitExceeded, store.append("#t3", .{ .msgid = "t3m", .sender = "a", .text = "x", .timestamp = 2 }));
}

test "Wave 21: opt-in evict_lru_target evicts least-recently-written target without losing capacity" {
    const Store = history.Lotus(.{ .max_targets = 2, .max_per_target = 4, .max_text = 32, .evict_lru_target = true });
    var store = Store.init(std.testing.allocator);
    defer store.deinit();

    _ = try store.append("#a", .{ .msgid = "a1", .sender = "u", .text = "1", .timestamp = 1 });
    _ = try store.append("#b", .{ .msgid = "b1", .sender = "u", .text = "2", .timestamp = 2 });
    // Touch #a so #b becomes least-recently-written.
    _ = try store.append("#a", .{ .msgid = "a2", .sender = "u", .text = "3", .timestamp = 3 });
    const res = try store.append("#c", .{ .msgid = "c1", .sender = "u", .text = "4", .timestamp = 4 });
    try std.testing.expect(res.evicted);
    try std.testing.expectEqual(@as(usize, 2), store.targetCount());
    try std.testing.expect(store.findMessage("#b", "b1") == null);
    try std.testing.expect(store.findMessage("#a", "a2") != null);
    try std.testing.expect(store.findMessage("#c", "c1") != null);
}
