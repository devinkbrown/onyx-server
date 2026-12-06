// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Daemon-side cache of remote users' public IRCv3 draft/metadata-2 keys,
//! fed by verified `USER_METADATA` mesh frames.
//!
//! Rows are keyed by (origin node, lowercase nick, key) and converge by
//! last-writer-wins on the origin revision. A clear is kept as a tombstone so
//! a reordered older SET arriving over another path cannot resurrect it.
//! Equal revisions resolve deterministically (a tombstone beats a value; among
//! values the lexicographically greater bytes win), so every node converges on
//! the same row regardless of arrival order, and an exact duplicate reports
//! `.unchanged` so relay loops terminate.
//!
//! Fixed caps refuse new users/rows when full instead of evicting live data.
//! The only eviction is of the same user's oldest tombstone when that user
//! needs room for a new key. Every mutation is allocation-failure atomic.
//!
//! Pure: no server import. The caller owns the roster-presence checks and the
//! decision to relay or fan out (see `Outcome`).

const std = @import("std");
const user_metadata_event = @import("../proto/user_metadata_event.zig");

pub const max_nick_len: usize = user_metadata_event.max_nick_len;
pub const max_key_len: usize = user_metadata_event.max_key_len;
pub const max_value_len: usize = user_metadata_event.max_value_len;

pub const default_max_users: usize = 4096;
pub const default_max_keys_per_user: usize = 64;
pub const default_max_rows: usize = 16384;

pub const Limits = struct {
    max_users: usize = default_max_users,
    max_keys_per_user: usize = default_max_keys_per_user,
    max_rows: usize = default_max_rows,
};

pub const Outcome = enum {
    /// A live value was inserted or replaced: relay, and fan out SET.
    set,
    /// A live value was replaced by a tombstone: relay, and fan out a clear.
    cleared,
    /// A tombstone was recorded/advanced with no live value before it:
    /// relay only (no subscriber line).
    tombstoned,
    /// Exact duplicate of the stored row: do not relay.
    unchanged,
    /// Older than (or losing the tie-break against) the stored row.
    stale,
    /// Refused by a cap. Not stored; do not relay.
    full,
    /// Malformed nick/key/value. Not stored.
    invalid,

    /// Whether the row changed and the event should be relayed onward.
    pub fn changed(self: Outcome) bool {
        return switch (self) {
            .set, .cleared, .tombstoned => true,
            else => false,
        };
    }
};

pub const View = struct {
    origin_node: u64,
    nick: []const u8,
    key: []const u8,
    value: []const u8,
    revision: u64,
};

const Entry = struct {
    key: []u8,
    value: []u8,
    revision: u64,
    present: bool,

    fn deinit(self: *Entry, allocator: std.mem.Allocator) void {
        allocator.free(self.key);
        allocator.free(self.value);
    }
};

const NodeUser = struct {
    origin_node: u64,
    /// Display nick as last received (case preserved).
    nick: []u8,
    entries: std.ArrayListUnmanaged(Entry) = .empty,

    fn deinit(self: *NodeUser, allocator: std.mem.Allocator) void {
        for (self.entries.items) |*e| e.deinit(allocator);
        self.entries.deinit(allocator);
        allocator.free(self.nick);
    }

    fn indexOf(self: *const NodeUser, key: []const u8) ?usize {
        for (self.entries.items, 0..) |e, i| {
            if (std.mem.eql(u8, e.key, key)) return i;
        }
        return null;
    }

    fn oldestTombstone(self: *const NodeUser) ?usize {
        var best: ?usize = null;
        for (self.entries.items, 0..) |e, i| {
            if (e.present) continue;
            if (best == null or e.revision < self.entries.items[best.?].revision) best = i;
        }
        return best;
    }
};

/// Users sharing one lowercase nick (normally exactly one node).
const NickSlot = std.ArrayListUnmanaged(NodeUser);

/// Iterator over one user's live (non-tombstone) keys.
pub const UserIterator = struct {
    user: ?*const NodeUser,
    index: usize = 0,

    pub fn next(self: *UserIterator) ?View {
        const user = self.user orelse return null;
        while (self.index < user.entries.items.len) {
            const e = user.entries.items[self.index];
            self.index += 1;
            if (!e.present) continue;
            return .{
                .origin_node = user.origin_node,
                .nick = user.nick,
                .key = e.key,
                .value = e.value,
                .revision = e.revision,
            };
        }
        return null;
    }
};

pub const Cache = struct {
    allocator: std.mem.Allocator,
    limits: Limits = .{},
    /// Owned lowercase nick -> users from each origin node.
    by_nick: std.StringHashMapUnmanaged(NickSlot) = .empty,
    user_count: usize = 0,
    /// Every stored entry, tombstones included.
    row_count: usize = 0,

    pub fn init(allocator: std.mem.Allocator) Cache {
        return .{ .allocator = allocator };
    }

    pub fn initLimits(allocator: std.mem.Allocator, limits: Limits) Cache {
        return .{ .allocator = allocator, .limits = limits };
    }

    pub fn deinit(self: *Cache) void {
        var it = self.by_nick.iterator();
        while (it.next()) |kv| {
            for (kv.value_ptr.items) |*u| u.deinit(self.allocator);
            kv.value_ptr.deinit(self.allocator);
            self.allocator.free(kv.key_ptr.*);
        }
        self.by_nick.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn userCount(self: *const Cache) usize {
        return self.user_count;
    }

    pub fn rowCount(self: *const Cache) usize {
        return self.row_count;
    }

    /// Apply a decoded USER_METADATA record (present or clear).
    pub fn applyRecord(self: *Cache, rec: user_metadata_event.Record) error{OutOfMemory}!Outcome {
        if (rec.present) return self.put(rec.origin_node, rec.nick, rec.key, rec.revision, rec.value);
        return self.remove(rec.origin_node, rec.nick, rec.key, rec.revision);
    }

    pub fn put(self: *Cache, origin_node: u64, nick: []const u8, key: []const u8, revision: u64, value: []const u8) error{OutOfMemory}!Outcome {
        if (!user_metadata_event.valid(.{ .nick = nick, .key = key, .value = value })) return .invalid;
        return self.apply(origin_node, nick, key, revision, true, value);
    }

    /// Record a clear (tombstone) for one key.
    pub fn remove(self: *Cache, origin_node: u64, nick: []const u8, key: []const u8, revision: u64) error{OutOfMemory}!Outcome {
        if (!user_metadata_event.valid(.{ .present = false, .nick = nick, .key = key })) return .invalid;
        return self.apply(origin_node, nick, key, revision, false, "");
    }

    /// Drop every row (tombstones included) of one remote user, e.g. on QUIT
    /// or NICK away. Returns whether the user was known.
    pub fn removeUser(self: *Cache, origin_node: u64, nick: []const u8) bool {
        var lower_buf: [max_nick_len]u8 = undefined;
        const lower = lowerNick(&lower_buf, nick) orelse return false;
        const kv = self.by_nick.getEntry(lower) orelse return false;
        const idx = indexOfNode(kv.value_ptr, origin_node) orelse return false;
        self.dropUserAt(kv.key_ptr, kv.value_ptr, idx);
        return true;
    }

    /// Drop every user homed on `origin_node` (netsplit). Returns users dropped.
    pub fn removeNode(self: *Cache, origin_node: u64) usize {
        var dropped: usize = 0;
        var it = self.by_nick.iterator();
        while (it.next()) |kv| {
            const idx = indexOfNode(kv.value_ptr, origin_node) orelse continue;
            // `removeByPtr` only marks the slot; it never rehashes, so the
            // iterator stays valid.
            self.dropUserAt(kv.key_ptr, kv.value_ptr, idx);
            dropped += 1;
        }
        return dropped;
    }

    /// Drop every user for which `keep(ctx, origin_node, nick)` is false, e.g.
    /// users no longer in the authenticated mesh roster. Returns users dropped.
    pub fn pruneUsers(self: *Cache, ctx: anytype, comptime keep: fn (@TypeOf(ctx), u64, []const u8) bool) usize {
        var dropped: usize = 0;
        var it = self.by_nick.iterator();
        while (it.next()) |kv| {
            var i: usize = kv.value_ptr.items.len;
            while (i > 0) {
                i -= 1;
                const u = &kv.value_ptr.items[i];
                if (keep(ctx, u.origin_node, u.nick)) continue;
                const last = kv.value_ptr.items.len == 1;
                // `removeByPtr` only marks the slot, so the iterator stays valid.
                self.dropUserAt(kv.key_ptr, kv.value_ptr, i);
                dropped += 1;
                if (last) break;
            }
        }
        return dropped;
    }

    /// `pruneUsers` restricted to one nick's users.
    pub fn pruneNick(self: *Cache, nick: []const u8, ctx: anytype, comptime keep: fn (@TypeOf(ctx), u64, []const u8) bool) usize {
        var lower_buf: [max_nick_len]u8 = undefined;
        const lower = lowerNick(&lower_buf, nick) orelse return 0;
        const kv = self.by_nick.getEntry(lower) orelse return 0;
        var dropped: usize = 0;
        var i: usize = kv.value_ptr.items.len;
        while (i > 0) {
            i -= 1;
            const u = &kv.value_ptr.items[i];
            if (keep(ctx, u.origin_node, u.nick)) continue;
            const last = kv.value_ptr.items.len == 1;
            self.dropUserAt(kv.key_ptr, kv.value_ptr, i);
            dropped += 1;
            if (last) break;
        }
        return dropped;
    }

    /// Live value of `key` for a nick on any node. When several nodes carry
    /// the same nick, the highest revision wins (ties: lowest node id).
    pub fn get(self: *const Cache, nick: []const u8, key: []const u8) ?View {
        var lower_buf: [max_nick_len]u8 = undefined;
        const lower = lowerNick(&lower_buf, nick) orelse return null;
        const slot = self.by_nick.getPtr(lower) orelse return null;
        var best: ?View = null;
        for (slot.items) |*u| {
            const i = u.indexOf(key) orelse continue;
            const e = u.entries.items[i];
            if (!e.present) continue;
            const view = View{ .origin_node = u.origin_node, .nick = u.nick, .key = e.key, .value = e.value, .revision = e.revision };
            if (best) |b| {
                if (view.revision < b.revision) continue;
                if (view.revision == b.revision and view.origin_node > b.origin_node) continue;
            }
            best = view;
        }
        return best;
    }

    /// Live value of `key` for one (node, nick).
    pub fn getFrom(self: *const Cache, origin_node: u64, nick: []const u8, key: []const u8) ?View {
        const u = self.findUser(origin_node, nick) orelse return null;
        const i = u.indexOf(key) orelse return null;
        const e = u.entries.items[i];
        if (!e.present) return null;
        return .{ .origin_node = u.origin_node, .nick = u.nick, .key = e.key, .value = e.value, .revision = e.revision };
    }

    /// Iterate one remote user's live keys. Invalidated by any mutation.
    pub fn iterUser(self: *const Cache, origin_node: u64, nick: []const u8) UserIterator {
        return .{ .user = self.findUser(origin_node, nick) };
    }

    /// Iterate the live keys of a nick when the caller lacks the home node.
    /// With the same nick on several nodes, the lowest origin node id is
    /// chosen; pass the roster's home node to `iterUser` when known.
    pub fn iterNick(self: *const Cache, nick: []const u8) UserIterator {
        var lower_buf: [max_nick_len]u8 = undefined;
        const lower = lowerNick(&lower_buf, nick) orelse return .{ .user = null };
        const slot = self.by_nick.getPtr(lower) orelse return .{ .user = null };
        if (slot.items.len == 0) return .{ .user = null };
        var best: *const NodeUser = &slot.items[0];
        for (slot.items[1..]) |*u| {
            if (u.origin_node < best.origin_node) best = u;
        }
        return .{ .user = best };
    }

    fn findUser(self: *const Cache, origin_node: u64, nick: []const u8) ?*const NodeUser {
        var lower_buf: [max_nick_len]u8 = undefined;
        const lower = lowerNick(&lower_buf, nick) orelse return null;
        const slot = self.by_nick.getPtr(lower) orelse return null;
        const idx = indexOfNode(slot, origin_node) orelse return null;
        return &slot.items[idx];
    }

    fn dropUserAt(self: *Cache, key_ptr: *[]const u8, slot: *NickSlot, idx: usize) void {
        var user = slot.swapRemove(idx);
        self.row_count -= user.entries.items.len;
        self.user_count -= 1;
        user.deinit(self.allocator);
        if (slot.items.len == 0) {
            slot.deinit(self.allocator);
            const owned = key_ptr.*;
            self.by_nick.removeByPtr(key_ptr);
            self.allocator.free(owned);
        }
    }

    fn apply(
        self: *Cache,
        origin_node: u64,
        nick: []const u8,
        key: []const u8,
        revision: u64,
        present: bool,
        value: []const u8,
    ) error{OutOfMemory}!Outcome {
        var lower_buf: [max_nick_len]u8 = undefined;
        const lower = lowerNick(&lower_buf, nick) orelse return .invalid;

        // Existing user and existing entry: compare, then swap one buffer.
        if (self.by_nick.getPtr(lower)) |slot| {
            if (indexOfNode(slot, origin_node)) |ui| {
                const user = &slot.items[ui];
                if (user.indexOf(key)) |ei| {
                    const e = &user.entries.items[ei];
                    switch (compare(revision, present, value, e.revision, e.present, e.value)) {
                        .lt => return .stale,
                        .eq => return .unchanged,
                        .gt => {},
                    }
                    const new_value = try self.allocator.dupe(u8, value);
                    const was_present = e.present;
                    self.allocator.free(e.value);
                    e.value = new_value;
                    e.revision = revision;
                    e.present = present;
                    // Keep the display nick current (case may change).
                    if (!std.mem.eql(u8, user.nick, nick) and user.nick.len == nick.len)
                        @memcpy(user.nick, nick);
                    if (present) return .set;
                    return if (was_present) .cleared else .tombstoned;
                }
                return self.insertEntry(user, key, revision, present, value);
            }
        }
        return self.insertUser(lower, origin_node, nick, key, revision, present, value);
    }

    fn insertEntry(self: *Cache, user: *NodeUser, key: []const u8, revision: u64, present: bool, value: []const u8) error{OutOfMemory}!Outcome {
        const evict = self.needsEviction(user.entries.items.len);
        var evict_index: ?usize = null;
        if (evict) {
            evict_index = user.oldestTombstone() orelse return .full;
        }
        const owned_key = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(owned_key);
        const owned_value = try self.allocator.dupe(u8, value);
        errdefer self.allocator.free(owned_value);
        if (evict_index == null) try user.entries.ensureUnusedCapacity(self.allocator, 1);
        // Commit: nothing below can fail.
        if (evict_index) |i| {
            var old = user.entries.swapRemove(i);
            old.deinit(self.allocator);
            self.row_count -= 1;
        }
        user.entries.appendAssumeCapacity(.{ .key = owned_key, .value = owned_value, .revision = revision, .present = present });
        self.row_count += 1;
        return if (present) .set else .tombstoned;
    }

    fn needsEviction(self: *const Cache, user_rows: usize) bool {
        return user_rows >= self.limits.max_keys_per_user or self.row_count >= self.limits.max_rows;
    }

    fn insertUser(
        self: *Cache,
        lower: []const u8,
        origin_node: u64,
        nick: []const u8,
        key: []const u8,
        revision: u64,
        present: bool,
        value: []const u8,
    ) error{OutOfMemory}!Outcome {
        if (self.user_count >= self.limits.max_users) return .full;
        if (self.row_count >= self.limits.max_rows or self.limits.max_keys_per_user == 0) return .full;

        const owned_nick = try self.allocator.dupe(u8, nick);
        errdefer self.allocator.free(owned_nick);
        const owned_key = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(owned_key);
        const owned_value = try self.allocator.dupe(u8, value);
        errdefer self.allocator.free(owned_value);
        var entries: std.ArrayListUnmanaged(Entry) = .empty;
        try entries.ensureTotalCapacity(self.allocator, 1);
        errdefer entries.deinit(self.allocator);

        const existing_slot = self.by_nick.getPtr(lower);
        var owned_lower: ?[]u8 = null;
        errdefer if (owned_lower) |l| self.allocator.free(l);
        if (existing_slot) |slot| {
            try slot.ensureUnusedCapacity(self.allocator, 1);
        } else {
            owned_lower = try self.allocator.dupe(u8, lower);
            try self.by_nick.ensureUnusedCapacity(self.allocator, 1);
        }
        var new_slot: NickSlot = .empty;
        if (existing_slot == null) try new_slot.ensureTotalCapacity(self.allocator, 1);
        errdefer new_slot.deinit(self.allocator);

        // Commit: nothing below can fail.
        entries.appendAssumeCapacity(.{ .key = owned_key, .value = owned_value, .revision = revision, .present = present });
        const user = NodeUser{ .origin_node = origin_node, .nick = owned_nick, .entries = entries };
        if (existing_slot) |slot| {
            slot.appendAssumeCapacity(user);
        } else {
            new_slot.appendAssumeCapacity(user);
            self.by_nick.putAssumeCapacityNoClobber(owned_lower.?, new_slot);
            owned_lower = null;
        }
        self.user_count += 1;
        self.row_count += 1;
        return if (present) .set else .tombstoned;
    }
};

const Order = enum { lt, eq, gt };

/// LWW order of an incoming (revision, present, value) against a stored row.
/// Higher revision wins; on a tie a tombstone beats a value, and among values
/// the lexicographically greater bytes win. Identical rows compare equal.
fn compare(rev: u64, present: bool, value: []const u8, cur_rev: u64, cur_present: bool, cur_value: []const u8) Order {
    if (rev != cur_rev) return if (rev > cur_rev) .gt else .lt;
    if (present != cur_present) return if (!present) .gt else .lt;
    return switch (std.mem.order(u8, value, cur_value)) {
        .gt => .gt,
        .lt => .lt,
        .eq => .eq,
    };
}

fn indexOfNode(slot: *const NickSlot, origin_node: u64) ?usize {
    for (slot.items, 0..) |u, i| {
        if (u.origin_node == origin_node) return i;
    }
    return null;
}

fn lowerNick(buf: *[max_nick_len]u8, nick: []const u8) ?[]const u8 {
    if (nick.len == 0 or nick.len > max_nick_len) return null;
    return std.ascii.lowerString(buf[0..nick.len], nick);
}

const testing = std.testing;

test "remote user metadata put, get, LWW, and duplicate suppression" {
    var cache = Cache.init(testing.allocator);
    defer cache.deinit();

    try testing.expectEqual(Outcome.set, try cache.put(1, "Klys", "avatar", 10, "a.png"));
    const got = cache.get("klys", "avatar") orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("a.png", got.value);
    try testing.expectEqualStrings("Klys", got.nick);
    try testing.expectEqual(@as(u64, 1), got.origin_node);
    try testing.expectEqualStrings("a.png", cache.getFrom(1, "KLYS", "avatar").?.value);
    try testing.expect(cache.getFrom(2, "klys", "avatar") == null);

    // Exact duplicate and older revisions are not relayed.
    try testing.expectEqual(Outcome.unchanged, try cache.put(1, "klys", "avatar", 10, "a.png"));
    try testing.expectEqual(Outcome.stale, try cache.put(1, "klys", "avatar", 9, "old.png"));
    try testing.expectEqual(Outcome.set, try cache.put(1, "klys", "avatar", 11, "b.png"));
    try testing.expectEqualStrings("b.png", cache.get("KLYS", "avatar").?.value);

    // Equal revision tie-break is order independent.
    var other = Cache.init(testing.allocator);
    defer other.deinit();
    try testing.expectEqual(Outcome.set, try cache.put(1, "klys", "color", 5, "blue"));
    try testing.expectEqual(Outcome.set, try cache.put(1, "klys", "color", 5, "red"));
    try testing.expectEqual(Outcome.set, try other.put(1, "klys", "color", 5, "red"));
    try testing.expectEqual(Outcome.stale, try other.put(1, "klys", "color", 5, "blue"));
    try testing.expectEqualStrings(cache.get("klys", "color").?.value, other.get("klys", "color").?.value);

    try testing.expect(Outcome.set.changed());
    try testing.expect(!Outcome.unchanged.changed());
    try testing.expectEqual(@as(usize, 1), cache.userCount());
    try testing.expectEqual(@as(usize, 2), cache.rowCount());
}

test "remote user metadata clears are tombstones that block stale resurrection" {
    var cache = Cache.init(testing.allocator);
    defer cache.deinit();
    try testing.expectEqual(Outcome.set, try cache.put(3, "n", "k", 10, "v"));
    try testing.expectEqual(Outcome.cleared, try cache.remove(3, "n", "k", 11));
    try testing.expect(cache.get("n", "k") == null);
    try testing.expectEqual(Outcome.unchanged, try cache.remove(3, "n", "k", 11));
    try testing.expectEqual(Outcome.stale, try cache.put(3, "n", "k", 10, "v"));
    // Equal revision: a tombstone beats a value.
    try testing.expectEqual(Outcome.stale, try cache.put(3, "n", "k", 11, "v"));
    try testing.expectEqual(Outcome.set, try cache.put(3, "n", "k", 12, "w"));
    // A clear with no live row is recorded and relayed but not fanned out.
    try testing.expectEqual(Outcome.tombstoned, try cache.remove(3, "n", "other", 1));
    var it = cache.iterUser(3, "N");
    const only = it.next() orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("k", only.key);
    try testing.expect(it.next() == null);
    // Record entry point.
    try testing.expectEqual(Outcome.cleared, try cache.applyRecord(.{ .present = false, .origin_node = 3, .revision = 13, .nick = "n", .key = "k" }));
    try testing.expectEqual(Outcome.invalid, try cache.put(3, "n", "Bad Key", 1, "v"));
    try testing.expectEqual(Outcome.invalid, try cache.put(3, "", "k", 1, "v"));
    try testing.expectEqual(Outcome.invalid, try cache.put(3, "n", "k", 1, "\xff"));
}

test "remote user metadata removeUser and removeNode drop rows across nodes" {
    var cache = Cache.init(testing.allocator);
    defer cache.deinit();
    _ = try cache.put(1, "dup", "a", 1, "from-one");
    _ = try cache.put(2, "Dup", "a", 5, "from-two");
    _ = try cache.put(2, "solo", "a", 1, "x");
    _ = try cache.put(2, "solo", "b", 1, "y");
    try testing.expectEqual(@as(usize, 3), cache.userCount());
    try testing.expectEqual(@as(usize, 4), cache.rowCount());
    // Highest revision wins across nodes.
    try testing.expectEqualStrings("from-two", cache.get("DUP", "a").?.value);

    try testing.expect(cache.removeUser(2, "DUP"));
    try testing.expect(!cache.removeUser(2, "dup"));
    try testing.expectEqualStrings("from-one", cache.get("dup", "a").?.value);
    var nick_it = cache.iterNick("dup");
    try testing.expectEqualStrings("from-one", nick_it.next().?.value);

    try testing.expectEqual(@as(usize, 1), cache.removeNode(2));
    try testing.expect(cache.get("solo", "a") == null);
    try testing.expectEqual(@as(usize, 1), cache.userCount());
    try testing.expectEqual(@as(usize, 1), cache.rowCount());
    try testing.expectEqual(@as(usize, 1), cache.removeNode(1));
    try testing.expectEqual(@as(usize, 0), cache.userCount());
    try testing.expectEqual(@as(usize, 0), cache.rowCount());
    try testing.expectEqual(@as(u32, 0), cache.by_nick.count());
}

test "remote user metadata caps refuse new rows and evict only own tombstones" {
    var cache = Cache.initLimits(testing.allocator, .{ .max_users = 2, .max_keys_per_user = 2, .max_rows = 3 });
    defer cache.deinit();
    try testing.expectEqual(Outcome.set, try cache.put(1, "a", "k1", 1, "v"));
    try testing.expectEqual(Outcome.set, try cache.put(1, "a", "k2", 1, "v"));
    // Per-user cap with no tombstone: refused.
    try testing.expectEqual(Outcome.full, try cache.put(1, "a", "k3", 1, "v"));
    // Updating an existing key still works at the cap.
    try testing.expectEqual(Outcome.set, try cache.put(1, "a", "k2", 2, "w"));
    // A tombstone makes room for a new key of the same user.
    try testing.expectEqual(Outcome.cleared, try cache.remove(1, "a", "k1", 2));
    try testing.expectEqual(Outcome.set, try cache.put(1, "a", "k3", 1, "v"));
    try testing.expect(cache.get("a", "k3") != null);
    try testing.expectEqual(@as(usize, 2), cache.rowCount());

    try testing.expectEqual(Outcome.set, try cache.put(1, "b", "k", 1, "v"));
    // Global row cap reached; user cap also reached.
    try testing.expectEqual(Outcome.full, try cache.put(1, "c", "k", 1, "v"));
    try testing.expectEqual(Outcome.full, try cache.put(1, "b", "k2", 1, "v"));
    try testing.expectEqual(@as(usize, 3), cache.rowCount());
    try testing.expectEqual(@as(usize, 2), cache.userCount());
}

fn allocationSweep(allocator: std.mem.Allocator) !void {
    var cache = Cache.init(allocator);
    defer cache.deinit();
    _ = try cache.put(1, "Alpha", "a", 1, "one");
    _ = try cache.put(2, "alpha", "a", 2, "two");
    _ = try cache.put(1, "Alpha", "b", 1, "bee");
    _ = try cache.put(1, "Alpha", "a", 3, "three");
    _ = try cache.remove(1, "Alpha", "b", 2);
    _ = try cache.remove(3, "gamma", "x", 1);
    try testing.expectEqualStrings("three", cache.get("ALPHA", "a").?.value);
    _ = cache.removeUser(2, "alpha");
    _ = cache.removeNode(3);
}

test "remote user metadata survives every allocation failure without leaks" {
    try testing.checkAllAllocationFailures(testing.allocator, allocationSweep, .{});
}

test "remote user metadata failed put leaves the cache unchanged" {
    var failing = testing.FailingAllocator.init(testing.allocator, .{});
    var cache = Cache.init(failing.allocator());
    defer cache.deinit();
    _ = try cache.put(1, "n", "k", 1, "v");
    const rows = cache.rowCount();
    const users = cache.userCount();
    failing.fail_index = failing.alloc_index;
    try testing.expectError(error.OutOfMemory, cache.put(1, "n", "k", 2, "w"));
    try testing.expectError(error.OutOfMemory, cache.put(1, "n", "k2", 1, "w"));
    try testing.expectError(error.OutOfMemory, cache.put(2, "m", "k", 1, "w"));
    try testing.expectEqual(rows, cache.rowCount());
    try testing.expectEqual(users, cache.userCount());
    try testing.expectEqualStrings("v", cache.get("n", "k").?.value);
    try testing.expect(cache.get("m", "k") == null);
}

test "remote user metadata prune drops users the predicate rejects" {
    var cache = Cache.init(testing.allocator);
    defer cache.deinit();
    _ = try cache.put(1, "Gone", "avatar", 1, "a");
    _ = try cache.put(1, "Kept", "avatar", 1, "b");
    _ = try cache.put(2, "Kept", "avatar", 2, "c");
    const Keep = struct {
        fn f(_: void, node: u64, nick: []const u8) bool {
            return node == 2 or !std.ascii.eqlIgnoreCase(nick, "gone");
        }
    };
    try testing.expectEqual(@as(usize, 1), cache.pruneUsers({}, Keep.f));
    try testing.expect(cache.get("gone", "avatar") == null);
    try testing.expectEqual(@as(usize, 2), cache.userCount());
    const NodeTwo = struct {
        fn f(_: void, node: u64, _: []const u8) bool {
            return node == 2;
        }
    };
    try testing.expectEqual(@as(usize, 1), cache.pruneUsers({}, NodeTwo.f));
    try testing.expectEqualStrings("c", cache.get("kept", "avatar").?.value);
    try testing.expectEqual(@as(usize, 1), cache.rowCount());
    _ = try cache.put(3, "Other", "avatar", 1, "d");
    const None = struct {
        fn f(_: void, _: u64, _: []const u8) bool {
            return false;
        }
    };
    // pruneNick touches only the named nick.
    try testing.expectEqual(@as(usize, 1), cache.pruneNick("KEPT", {}, None.f));
    try testing.expectEqualStrings("d", cache.get("other", "avatar").?.value);
}
