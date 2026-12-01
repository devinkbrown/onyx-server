// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded inline memoization cache for hot protocol identifier validation
//! (channel names, nicks, hostnames) (T05).
//!
//! Fixed-capacity, direct-mapped, zero heap allocations. Keys longer than
//! `max_key_bytes` bypass the table so a single long string never evicts warm
//! entries, and every slot hit verifies exact byte equality + `Kind` before
//! returning a memoized verdict so a FNV-1a collision can never misclassify.

const std = @import("std");
const world_model = @import("../world.zig");
const idna = @import("../../proto/idna.zig");
const ident_utf8 = @import("../../substrate/utf8.zig");

pub const slot_count: usize = 256;
pub const max_key_bytes: usize = 64;

pub const Kind = enum(u8) {
    empty = 0,
    channel_name = 1,
    nick_name = 2,
    hostname = 3,
};

const Entry = struct {
    kind: Kind = .empty,
    valid: bool = false,
    key_len: u8 = 0,
    key_buf: [max_key_bytes]u8 = undefined,
};

/// RFC-ish nick validation matching `LinuxServer.isValidNick` so standalone
/// unit tests and live server callers share the exact same rule.
pub fn isValidNickPure(nick: []const u8) bool {
    if (nick.len == 0 or nick.len > 64 or nick[0] == '=') return false;
    if (ident_utf8.containsIdentifierSpoof(nick)) return false;
    if (nick[0] == '-' or (nick[0] >= '0' and nick[0] <= '9')) return false;
    for (nick) |ch| {
        switch (ch) {
            ' ', ',', '*', '?', '!', '@', '.', '#', '&', '+', '~' => return false,
            else => if (ch <= 32) return false,
        }
    }
    return true;
}

pub const Cache = struct {
    slots: [slot_count]Entry = @splat(.{}),
    hits_count: u64 = 0,
    misses_count: u64 = 0,

    pub fn hits(self: *const Cache) u64 {
        return self.hits_count;
    }

    pub fn misses(self: *const Cache) u64 {
        return self.misses_count;
    }

    pub fn reset(self: *Cache) void {
        self.slots = @splat(.{});
        self.hits_count = 0;
        self.misses_count = 0;
    }

    fn slotIndex(kind: Kind, key: []const u8) usize {
        var h: u64 = 14695981039346656037 ^ @as(u64, @backingInt(kind));
        for (key) |b| {
            h ^= b;
            h *%= 1099511628211;
        }
        return @intCast(h & (slot_count - 1));
    }

    /// Look up `(kind, key)` in the bounded slot table, computing and memoizing
    /// via `computeFn` on a miss. `stats_opt` may be `*server_stats.Stats` (any
    /// pointer with `onValidationCacheHit()`/`onValidationCacheMiss()`) or `null`.
    pub fn lookupOrCompute(
        self: *Cache,
        kind: Kind,
        key: []const u8,
        comptime computeFn: fn ([]const u8) bool,
        stats_opt: anytype,
    ) bool {
        if (key.len > max_key_bytes) {
            self.misses_count += 1;
            if (@typeInfo(@TypeOf(stats_opt)) != .null) stats_opt.onValidationCacheMiss();
            return computeFn(key);
        }
        const idx = slotIndex(kind, key);
        const slot = &self.slots[idx];
        if (slot.kind == kind and slot.key_len == key.len and std.mem.eql(u8, slot.key_buf[0..slot.key_len], key)) {
            self.hits_count += 1;
            if (@typeInfo(@TypeOf(stats_opt)) != .null) stats_opt.onValidationCacheHit();
            return slot.valid;
        }
        const valid = computeFn(key);
        self.misses_count += 1;
        if (@typeInfo(@TypeOf(stats_opt)) != .null) stats_opt.onValidationCacheMiss();
        slot.kind = kind;
        slot.valid = valid;
        slot.key_len = @intCast(key.len);
        @memcpy(slot.key_buf[0..key.len], key);
        return valid;
    }

    pub fn isValidChannelName(self: *Cache, name: []const u8, stats_opt: anytype) bool {
        return self.lookupOrCompute(.channel_name, name, world_model.isChannelName, stats_opt);
    }

    pub fn isValidNick(self: *Cache, nick: []const u8, stats_opt: anytype) bool {
        return self.lookupOrCompute(.nick_name, nick, isValidNickPure, stats_opt);
    }

    pub fn isValidHostname(self: *Cache, host: []const u8, stats_opt: anytype) bool {
        return self.lookupOrCompute(.hostname, host, idna.isValidHost, stats_opt);
    }
};

test "validation_cache hits, misses, category isolation, and invalid verdicts" {
    const testing = std.testing;
    var cache: Cache = .{};

    try testing.expect(cache.isValidChannelName("#onyx", null));
    try testing.expectEqual(@as(u64, 0), cache.hits());
    try testing.expectEqual(@as(u64, 1), cache.misses());

    try testing.expect(cache.isValidChannelName("#onyx", null));
    try testing.expectEqual(@as(u64, 1), cache.hits());
    try testing.expectEqual(@as(u64, 1), cache.misses());

    // Invalid value is also memoized accurately.
    try testing.expect(!cache.isValidChannelName("notachannel", null));
    try testing.expect(!cache.isValidChannelName("notachannel", null));
    try testing.expectEqual(@as(u64, 2), cache.hits());
    try testing.expectEqual(@as(u64, 2), cache.misses());

    // Same bytes in a different Kind never alias across categories.
    try testing.expect(!cache.isValidNick("#onyx", null));
    try testing.expect(cache.isValidNick("Alice", null));
    try testing.expect(cache.isValidNick("Alice", null));
    try testing.expect(cache.isValidHostname("irc.onyx.example", null));
    try testing.expect(!cache.isValidHostname("bad host", null));
}

test "validation_cache bypasses oversized keys and reports to stats adapter" {
    const testing = std.testing;
    const MockStats = struct {
        h: u64 = 0,
        m: u64 = 0,
        pub fn onValidationCacheHit(s: *@This()) void {
            s.h += 1;
        }
        pub fn onValidationCacheMiss(s: *@This()) void {
            s.m += 1;
        }
    };
    var stats: MockStats = .{};
    var cache: Cache = .{};

    var long_chan: [max_key_bytes + 2]u8 = @splat('a');
    long_chan[0] = '#';
    try testing.expect(long_chan.len > max_key_bytes);
    try testing.expect(cache.isValidChannelName(&long_chan, &stats));
    try testing.expect(cache.isValidChannelName(&long_chan, &stats));
    try testing.expectEqual(@as(u64, 0), stats.h);
    try testing.expectEqual(@as(u64, 2), stats.m);

    try testing.expect(cache.isValidNick("Bob", &stats));
    try testing.expect(cache.isValidNick("Bob", &stats));
    try testing.expectEqual(@as(u64, 1), stats.h);
    try testing.expectEqual(@as(u64, 3), stats.m);

    cache.reset();
    try testing.expectEqual(@as(u64, 0), cache.hits());
    try testing.expectEqual(@as(u64, 0), cache.misses());
}
