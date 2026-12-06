//! Per-connection IRCv3 draft/metadata-2 key subscriptions (METADATA SUB /
//! UNSUB / SUBS). A subscribed client is sent the matching metadata of the
//! members of a channel it joins, of a user who joins one of its channels, and
//! of changes made by users it shares a channel with.
//!
//! Fixed-capacity and allocation-free: the set lives inline in ConnState.
//! Carried through a Helix upgrade in the per-client `.monitor_list` capsule
//! (v2 tail, src/daemon/helix/monitor_capsule.zig).

const std = @import("std");
const metadata_store = @import("../proto/metadata_store.zig");

/// Most keys one connection may subscribe to (advertised as `max-subs`).
pub const max_subs: usize = 16;
/// Longest subscribable key; matches the metadata store's key ceiling.
pub const max_key: usize = metadata_store.default_max_key;

pub const AddResult = enum { added, already, full, invalid };

pub const Subs = struct {
    keys: [max_subs][max_key]u8 = undefined,
    lens: [max_subs]u8 = @splat(0),
    count: u8 = 0,

    pub fn add(self: *Subs, key: []const u8) AddResult {
        if (!validKey(key)) return .invalid;
        if (self.indexOf(key) != null) return .already;
        if (self.count == max_subs) return .full;
        const i = self.count;
        @memcpy(self.keys[i][0..key.len], key);
        self.lens[i] = @intCast(key.len);
        self.count += 1;
        return .added;
    }

    /// Remove `key`; returns whether it was subscribed.
    pub fn remove(self: *Subs, key: []const u8) bool {
        const i = self.indexOf(key) orelse return false;
        const last = self.count - 1;
        if (i != last) {
            self.keys[i] = self.keys[last];
            self.lens[i] = self.lens[last];
        }
        self.count = last;
        return true;
    }

    pub fn contains(self: *const Subs, key: []const u8) bool {
        return self.indexOf(key) != null;
    }

    pub fn get(self: *const Subs, i: usize) []const u8 {
        return self.keys[i][0..self.lens[i]];
    }

    pub fn len(self: *const Subs) usize {
        return self.count;
    }

    fn indexOf(self: *const Subs, key: []const u8) ?usize {
        for (0..self.count) |i| {
            if (std.mem.eql(u8, self.get(i), key)) return i;
        }
        return null;
    }
};

/// Subscribable key grammar: exactly the metadata store's key grammar
/// (`[a-z0-9_./-]`, 1..max_key bytes), so every subscription can match a key.
pub fn validKey(key: []const u8) bool {
    if (key.len == 0 or key.len > max_key) return false;
    for (key) |c| {
        const ok = (c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '_' or c == '.' or c == '/' or c == '-';
        if (!ok) return false;
    }
    return true;
}

test "subscriptions add, dedupe, remove, and cap" {
    var subs: Subs = .{};
    try std.testing.expectEqual(AddResult.added, subs.add("avatar"));
    try std.testing.expectEqual(AddResult.already, subs.add("avatar"));
    try std.testing.expectEqual(AddResult.invalid, subs.add("Avatar"));
    try std.testing.expect(subs.contains("avatar"));
    try std.testing.expectEqualStrings("avatar", subs.get(0));
    try std.testing.expectEqual(AddResult.invalid, subs.add(""));
    try std.testing.expectEqual(AddResult.invalid, subs.add("bad key"));
    const too_long: [max_key + 1]u8 = @splat('x');
    try std.testing.expectEqual(AddResult.invalid, subs.add(&too_long));
    try std.testing.expect(subs.remove("avatar"));
    try std.testing.expect(!subs.remove("avatar"));
    try std.testing.expectEqual(@as(usize, 0), subs.len());

    var buf: [8]u8 = undefined;
    for (0..max_subs) |i| {
        try std.testing.expectEqual(AddResult.added, subs.add(try std.fmt.bufPrint(&buf, "k{d}", .{i})));
    }
    try std.testing.expectEqual(AddResult.full, subs.add("one-more"));
    try std.testing.expect(subs.remove("k0"));
    try std.testing.expect(subs.contains(try std.fmt.bufPrint(&buf, "k{d}", .{max_subs - 1})));
    try std.testing.expectEqual(AddResult.added, subs.add("one-more"));
}

test "subscribable keys follow the metadata store key grammar" {
    try std.testing.expect(validKey("comicchat/character"));
    try std.testing.expect(validKey("display-name.v2_x"));
    try std.testing.expect(!validKey("key:colon"));
    try std.testing.expect(!validKey("*"));
}
