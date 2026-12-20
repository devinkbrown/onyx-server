// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded reassembly of a single TLS handshake message across TLS records.

const std = @import("std");

pub const max_message_len: usize = 1024 * 1024;
pub const max_client_hello_len: usize = 64 * 1024;
pub const max_client_hello_wire_bytes: usize = 96 * 1024;
pub const client_hello_record_header_len: usize = 5;
pub const max_client_hello_records: usize = max_client_hello_wire_bytes / (client_hello_record_header_len + 1);
pub const max_client_hello_control_records: usize = 64;

/// Shared accounting for one ClientHello flight. Handshake fragments count
/// toward the exact 64 KiB message cap and cumulative 96 KiB wire cap; each
/// record header counts toward the wire cap. Control-only records have a
/// separate 64-record ceiling so they cannot keep a partial ClientHello alive.
pub const ClientHelloBudget = struct {
    wire_bytes: usize = 0,
    records: usize = 0,
    control_records: usize = 0,

    pub fn reset(self: *ClientHelloBudget) void {
        self.* = .{};
    }

    /// Count one non-progress/control record, including its five-byte header.
    pub fn accountControl(self: *ClientHelloBudget, wire_len: usize) error{BadHandshake}!void {
        if (wire_len <= client_hello_record_header_len) return error.BadHandshake;
        const updated = try self.next(wire_len, true);
        self.* = updated;
    }

    /// Append one nonempty handshake fragment and account for its full record
    /// length. Both the byte and budget updates are committed only on success.
    pub fn appendFragment(
        self: *ClientHelloBudget,
        allocator: std.mem.Allocator,
        reassembly: *Reassembly,
        fragment: []const u8,
    ) (std.mem.Allocator.Error || error{BadHandshake})!void {
        if (fragment.len == 0) return error.BadHandshake;
        const wire_len = std.math.add(usize, client_hello_record_header_len, fragment.len) catch return error.BadHandshake;
        const updated = try self.next(wire_len, false);
        try reassembly.appendCapped(allocator, fragment, max_client_hello_len);
        self.* = updated;
    }

    fn next(self: ClientHelloBudget, wire_len: usize, is_control: bool) error{BadHandshake}!ClientHelloBudget {
        const records = std.math.add(usize, self.records, 1) catch return error.BadHandshake;
        if (records > max_client_hello_records) return error.BadHandshake;
        const wire_bytes = std.math.add(usize, self.wire_bytes, wire_len) catch return error.BadHandshake;
        if (wire_bytes > max_client_hello_wire_bytes) return error.BadHandshake;
        var next_budget = self;
        next_budget.records = records;
        next_budget.wire_bytes = wire_bytes;
        if (is_control) {
            const controls = std.math.add(usize, self.control_records, 1) catch return error.BadHandshake;
            if (controls > max_client_hello_control_records) return error.BadHandshake;
            next_budget.control_records = controls;
        }
        return next_budget;
    }
};

pub const Reassembly = struct {
    bytes: std.ArrayList(u8) = .empty,

    pub fn deinit(self: *Reassembly, allocator: std.mem.Allocator) void {
        self.bytes.deinit(allocator);
    }

    /// Append one record fragment. Declared lengths are rejected as soon as the
    /// four-byte handshake header is available, before buffering the full body.
    pub fn append(self: *Reassembly, allocator: std.mem.Allocator, fragment: []const u8) (std.mem.Allocator.Error || error{BadHandshake})!void {
        return self.appendCapped(allocator, fragment, max_message_len);
    }

    pub fn appendCapped(self: *Reassembly, allocator: std.mem.Allocator, fragment: []const u8, cap: usize) (std.mem.Allocator.Error || error{BadHandshake})!void {
        if (fragment.len == 0) return error.BadHandshake;
        const effective_cap = @min(cap, max_message_len);
        const total = std.math.add(usize, self.bytes.items.len, fragment.len) catch return error.BadHandshake;
        if (total > effective_cap) return error.BadHandshake;
        if (total >= 4) {
            var header: [4]u8 = undefined;
            const old_take = @min(self.bytes.items.len, header.len);
            @memcpy(header[0..old_take], self.bytes.items[0..old_take]);
            if (old_take < header.len) @memcpy(header[old_take..], fragment[0 .. header.len - old_take]);
            if (declaredMessageLen(&header) > effective_cap) return error.BadHandshake;
        }
        try self.bytes.appendSlice(allocator, fragment);
    }

    /// Return the complete message length when all declared bytes are present.
    /// Extra buffered bytes belong to another message and remain visible to the
    /// caller, which can reject or process them according to its state.
    pub fn completeLen(self: *const Reassembly) ?usize {
        const bytes = self.bytes.items;
        if (bytes.len < 4) return null;
        const len = declaredMessageLen(bytes);
        if (len > max_message_len or bytes.len < len) return null;
        return len;
    }

    pub fn consume(self: *Reassembly, len: usize) void {
        std.debug.assert(len <= self.bytes.items.len);
        const remaining = self.bytes.items.len - len;
        std.mem.copyForwards(u8, self.bytes.items[0..remaining], self.bytes.items[len..]);
        self.bytes.items.len = remaining;
    }
};

fn declaredMessageLen(bytes: []const u8) usize {
    const body_len = (@as(usize, bytes[1]) << 16) | (@as(usize, bytes[2]) << 8) | bytes[3];
    return 4 + body_len;
}

test "handshake reassembly accepts header and body fragments and bounds declared length" {
    var reassembly: Reassembly = .{};
    defer reassembly.deinit(std.testing.allocator);

    try reassembly.append(std.testing.allocator, &.{ 2, 0 });
    try std.testing.expect(reassembly.completeLen() == null);
    try reassembly.append(std.testing.allocator, &.{ 0, 3, 1 });
    try std.testing.expect(reassembly.completeLen() == null);
    try reassembly.append(std.testing.allocator, &.{ 2, 3 });
    try std.testing.expectEqual(@as(?usize, 7), reassembly.completeLen());
    reassembly.consume(7);
    try std.testing.expectEqual(@as(usize, 0), reassembly.bytes.items.len);

    try std.testing.expectError(error.BadHandshake, reassembly.append(std.testing.allocator, &.{ 2, 0x10, 0, 0 }));
}

test "ClientHello budget accepts the exact wire ceiling and rejects one byte over atomically" {
    const allocator = std.testing.allocator;
    var budget: ClientHelloBudget = .{};
    var reassembly: Reassembly = .{};
    defer reassembly.deinit(allocator);

    const fragment_count = 6554;
    var remaining: usize = 65534;
    for (0..fragment_count) |index| {
        const fragment_len: usize = if (index < 6548) 10 else 9;
        var fragment: [10]u8 = @splat(0);
        if (index == 0) fragment[0..4].* = .{ 1, 0x00, 0xff, 0xfa };
        try budget.appendFragment(allocator, &reassembly, fragment[0..fragment_len]);
        remaining -= fragment_len;
    }
    try std.testing.expectEqual(@as(usize, 0), remaining);
    try std.testing.expectEqual(max_client_hello_wire_bytes, budget.wire_bytes);
    try std.testing.expectEqual(fragment_count, budget.records);
    try std.testing.expectEqual(@as(usize, 65534), reassembly.bytes.items.len);

    try std.testing.expectError(error.BadHandshake, budget.appendFragment(allocator, &reassembly, &.{0}));
    try std.testing.expectEqual(max_client_hello_wire_bytes, budget.wire_bytes);
    try std.testing.expectEqual(@as(usize, 65534), reassembly.bytes.items.len);
}

test "ClientHello budget bounds one-byte records and control-only records" {
    const allocator = std.testing.allocator;
    var budget: ClientHelloBudget = .{};
    var reassembly: Reassembly = .{};
    defer reassembly.deinit(allocator);

    for (0..max_client_hello_records) |index| {
        const fragment: u8 = switch (index) {
            0 => 1,
            1 => 0x00,
            2 => 0xff,
            3 => 0xfc,
            else => 0,
        };
        try budget.appendFragment(allocator, &reassembly, &.{fragment});
    }
    try std.testing.expectEqual(max_client_hello_records, budget.records);
    try std.testing.expectEqual(max_client_hello_wire_bytes, budget.wire_bytes);
    try std.testing.expectError(error.BadHandshake, budget.appendFragment(allocator, &reassembly, &.{0}));

    var controls: ClientHelloBudget = .{};
    for (0..max_client_hello_control_records) |_| try controls.accountControl(client_hello_record_header_len + 2);
    try std.testing.expectEqual(max_client_hello_control_records, controls.control_records);
    try std.testing.expectError(error.BadHandshake, controls.accountControl(client_hello_record_header_len + 2));
    try std.testing.expectEqual(max_client_hello_control_records, controls.control_records);
    controls.reset();
    try std.testing.expectEqual(@as(usize, 0), controls.control_records);
}
