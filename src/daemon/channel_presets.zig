// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Understandable channel creation and permission presets (`PRESET`).
//!
//! Roadmap item Q03: every preset is a transparent, inspectable bundle of
//! existing live channel modes and an optional `history-policy` property.
//! Presets introduce no hidden privileges and delegate creation, mode checks,
//! MLOCK enforcement, concealment (Q01), and mesh propagation directly to
//! `LinuxServer.handleCreate`, `handleMode`, and `handleProp`.

const std = @import("std");
const ircx_create_cmd = @import("../proto/ircx_create_cmd.zig");
const world_model = @import("world.zig");

pub const Preset = struct {
    name: []const u8,
    modes: []const u8,
    history_policy: ?[]const u8 = null,
    summary: []const u8,
    access_summary: []const u8,
};

/// Canonical preset catalog. Every mode letter here must be accepted by
/// `LinuxServer.handleMode` and `ircx_create_cmd.ModeIterator`, and every
/// `history_policy` must be accepted by `channelBuiltinSet` ("public",
/// "members", "opers").
pub const catalog = [_]Preset{
    .{
        .name = "public",
        .modes = "+nt",
        .history_policy = "public",
        .summary = "Open community channel",
        .access_summary = "Anyone may join and speak; channel operators control topic and external messages are blocked.",
    },
    .{
        .name = "private",
        .modes = "+ntsi",
        .history_policy = "members",
        .summary = "Invite-only secret group",
        .access_summary = "Hidden from LIST/WHOIS (+s), invite required (+i), history restricted to current members.",
    },
    .{
        .name = "announce",
        .modes = "+ntm",
        .history_policy = "public",
        .summary = "Broadcast and announcement channel",
        .access_summary = "Anyone may join and read history; only operators and voiced (+v) members may speak (+m).",
    },
    .{
        .name = "stage",
        .modes = "+ntmC",
        .history_policy = "members",
        .summary = "Moderated discussion stage",
        .access_summary = "Operators grant +v to speakers (+m), block non-op CTCP (+C), and restrict history to members.",
    },
    .{
        .name = "members",
        .modes = "+ntaM",
        .history_policy = "members",
        .summary = "Registered accounts only",
        .access_summary = "Only authenticated accounts may join (+a) or speak without voice (+M); history restricted to members.",
    },
};

pub fn find(name: []const u8) ?Preset {
    for (catalog) |preset| {
        if (std.ascii.eqlIgnoreCase(preset.name, name)) return preset;
    }
    return null;
}

fn emitUsage(self: anytype, conn: anytype) !void {
    try self.noticeTo(conn, "Usage: PRESET LIST | INSPECT <name> | CREATE <#channel> <name> | APPLY <#channel> <name>");
}

fn emitInspect(self: anytype, conn: anytype, preset: Preset) !void {
    const Server = @TypeOf(self.*);
    var buf: [Server.reply_scratch_bytes]u8 = undefined;
    const pol = preset.history_policy orelse "unchanged";
    const header = std.fmt.bufPrint(
        &buf,
        "PRESET {s} modes={s} history-policy={s} hidden_privileges=none :{s}",
        .{ preset.name, preset.modes, pol, preset.summary },
    ) catch return;
    try self.noticeTo(conn, header);
    try self.noticeTo(conn, preset.access_summary);
}

fn applyPresetEffects(self: anytype, id: anytype, conn: anytype, channel: []const u8, preset: Preset) !void {
    const Server = @TypeOf(self.*);
    var mode_line = Server.synthCommand("MODE", &.{ channel, preset.modes });
    try self.handleMode(id, conn, &mode_line);
    if (preset.history_policy) |pol| {
        var prop_line = Server.synthCommand("PROP", &.{ channel, "history-policy", pol });
        try self.handleProp(id, conn, &prop_line);
    }
}

/// `PRESET <LIST|INSPECT|CREATE|APPLY> ...`
pub fn handle(self: anytype, id: anytype, conn: anytype, parsed: anytype) !void {
    const Server = @TypeOf(self.*);
    const p = parsed.paramSlice();
    if (p.len == 0 or std.ascii.eqlIgnoreCase(p[0], "LIST")) {
        for (catalog) |preset| {
            var buf: [Server.reply_scratch_bytes]u8 = undefined;
            const pol = preset.history_policy orelse "unchanged";
            const line = std.fmt.bufPrint(
                &buf,
                "PRESET {s} modes={s} history-policy={s} :{s}",
                .{ preset.name, preset.modes, pol, preset.summary },
            ) catch continue;
            try self.noticeTo(conn, line);
        }
        try self.noticeTo(conn, "PRESET: use INSPECT <name>, CREATE <#channel> <name>, or APPLY <#channel> <name>");
        return;
    }

    if (std.ascii.eqlIgnoreCase(p[0], "INSPECT")) {
        if (p.len < 2 or p[1].len == 0) {
            try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"PRESET"}, "Usage: PRESET INSPECT <name>");
            return;
        }
        const preset = find(p[1]) orelse {
            try self.failReply(conn, "PRESET", "UNKNOWN_PRESET", "Unknown channel preset (try PRESET LIST)");
            return;
        };
        try emitInspect(self, conn, preset);
        return;
    }

    if (std.ascii.eqlIgnoreCase(p[0], "CREATE")) {
        if (p.len < 3 or p[1].len == 0 or p[2].len == 0) {
            try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"PRESET"}, "Usage: PRESET CREATE <#channel> <name>");
            return;
        }
        const channel = p[1];
        const preset = find(p[2]) orelse {
            try self.failReply(conn, "PRESET", "UNKNOWN_PRESET", "Unknown channel preset (try PRESET LIST)");
            return;
        };
        if (!world_model.isChannelName(channel)) {
            try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
            return;
        }
        if (self.world.channelExists(channel)) {
            try self.replyNumeric(conn, .ERR_CHANNELEXIST, &.{channel}, "Channel already exists");
            return;
        }
        var create_line = Server.synthCommand("CREATE", &.{ channel, preset.modes });
        try self.handleCreate(id, conn, &create_line);
        // Only apply companion properties if creation & join actually succeeded.
        if (!self.world.isMember(channel, self.worldIdOf(id))) return;
        if (preset.history_policy) |pol| {
            var prop_line = Server.synthCommand("PROP", &.{ channel, "history-policy", pol });
            try self.handleProp(id, conn, &prop_line);
        }
        try emitInspect(self, conn, preset);
        return;
    }

    if (std.ascii.eqlIgnoreCase(p[0], "APPLY")) {
        if (p.len < 3 or p[1].len == 0 or p[2].len == 0) {
            try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"PRESET"}, "Usage: PRESET APPLY <#channel> <name>");
            return;
        }
        const channel = p[1];
        const preset = find(p[2]) orelse {
            try self.failReply(conn, "PRESET", "UNKNOWN_PRESET", "Unknown channel preset (try PRESET LIST)");
            return;
        };
        // Q01 concealment parity: missing or concealed non-member channels
        // answer identically with ERR_NOSUCHCHANNEL.
        if (!world_model.isChannelName(channel) or
            !self.world.channelExists(channel) or
            self.channelHiddenForQuery(id, channel))
        {
            try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
            return;
        }
        const active_override = Server.overrideActive(conn);
        const setter_opt = self.world.memberModes(channel, self.worldIdOf(id));
        if (setter_opt == null and !active_override) {
            try self.replyNumeric(conn, .ERR_NOTONCHANNEL, &.{channel}, "You're not on that channel");
            return;
        }
        const setter = setter_opt orelse world_model.MemberModes.empty();
        if (!setter.isOperator() and !active_override) {
            try self.replyNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "You're not channel operator");
            return;
        }
        try applyPresetEffects(self, id, conn, channel, preset);
        try emitInspect(self, conn, preset);
        return;
    }

    try emitUsage(self, conn);
}

// ============================================================================
// Unit tests (sandbox-safe)
// ============================================================================

test "channel_presets: catalog has unique names, non-empty summaries, and valid mode strings" {
    for (catalog, 0..) |preset, i| {
        try std.testing.expect(preset.name.len != 0);
        try std.testing.expect(preset.summary.len != 0);
        try std.testing.expect(preset.access_summary.len != 0);
        try std.testing.expect(preset.modes.len >= 2 and preset.modes[0] == '+');
        var it = (ircx_create_cmd.InitialModes{ .raw = preset.modes }).iterator();
        var count: usize = 0;
        while (it.next()) |chg| {
            try std.testing.expectEqual(ircx_create_cmd.ModeOp.add, chg.op);
            // Verify only known channel mode letters from chanmode/chanmode_ext.
            try std.testing.expect(std.mem.indexOfScalar(u8, "ntsimMCa", chg.mode) != null);
            count += 1;
        }
        try std.testing.expect(count >= 2);
        if (preset.history_policy) |pol| {
            try std.testing.expect(std.mem.eql(u8, pol, "public") or std.mem.eql(u8, pol, "members") or std.mem.eql(u8, pol, "opers"));
        }
        for (catalog[i + 1 ..]) |other| {
            try std.testing.expect(!std.ascii.eqlIgnoreCase(preset.name, other.name));
        }
    }
    try std.testing.expect(find("PRIVATE") != null);
    try std.testing.expectEqualStrings("+ntsi", find("private").?.modes);
    try std.testing.expect(find("nonexistent") == null);
}

test "channel_presets: INSPECT and LIST output reflect exact preset modes with zero hidden privileges" {
    const a = std.testing.allocator;
    const MockConn = struct {
        notices: std.ArrayListUnmanaged(u8) = .empty,
    };
    const MockWorld = struct {
        pub fn channelExists(_: *const @This(), _: []const u8) bool {
            return false;
        }
        pub fn isMember(_: *const @This(), _: []const u8, _: u64) bool {
            return false;
        }
        pub fn memberModes(_: *const @This(), _: []const u8, _: u64) ?world_model.MemberModes {
            return null;
        }
    };
    const MockServer = struct {
        allocator: std.mem.Allocator,
        world: MockWorld = .{},
        pub const reply_scratch_bytes: usize = 512;
        pub fn noticeTo(self: *@This(), conn: *MockConn, text: []const u8) !void {
            try conn.notices.appendSlice(self.allocator, text);
            try conn.notices.appendSlice(self.allocator, "\n");
        }
        pub fn failReply(self: *@This(), conn: *MockConn, cmd: []const u8, code: []const u8, msg: []const u8) !void {
            try conn.notices.appendSlice(self.allocator, cmd);
            try conn.notices.appendSlice(self.allocator, " ");
            try conn.notices.appendSlice(self.allocator, code);
            try conn.notices.appendSlice(self.allocator, " ");
            try conn.notices.appendSlice(self.allocator, msg);
            try conn.notices.appendSlice(self.allocator, "\n");
        }
        pub fn replyNumeric(_: *@This(), _: *MockConn, _: anytype, _: anytype, _: []const u8) !void {}
        pub fn synthCommand(_: []const u8, _: []const []const u8) struct {} {
            return .{};
        }
        pub fn handleMode(_: *@This(), _: u64, _: *MockConn, _: anytype) !void {}
        pub fn handleProp(_: *@This(), _: u64, _: *MockConn, _: anytype) !void {}
        pub fn handleCreate(_: *@This(), _: u64, _: *MockConn, _: anytype) !void {}
        pub fn overrideActive(_: *const MockConn) bool {
            return false;
        }
        pub fn worldIdOf(_: *@This(), _: u64) u64 {
            return 0;
        }
        pub fn channelHiddenForQuery(_: *@This(), _: u64, _: []const u8) bool {
            return false;
        }
    };
    const MockParsed = struct {
        params: []const []const u8,
        pub fn paramSlice(self: *const @This()) []const []const u8 {
            return self.params;
        }
    };

    var srv = MockServer{ .allocator = a };
    var conn = MockConn{};
    defer conn.notices.deinit(a);

    const list_p = MockParsed{ .params = &.{"LIST"} };
    try handle(&srv, @as(u64, 0), &conn, &list_p);
    for (catalog) |preset| {
        try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, preset.name) != null);
        try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, preset.modes) != null);
    }

    conn.notices.clearRetainingCapacity();
    const inspect_p = MockParsed{ .params = &.{ "INSPECT", "members" } };
    try handle(&srv, @as(u64, 0), &conn, &inspect_p);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "PRESET members modes=+ntaM history-policy=members hidden_privileges=none") != null);

    conn.notices.clearRetainingCapacity();
    const unknown_p = MockParsed{ .params = &.{ "INSPECT", "bogus" } };
    try handle(&srv, @as(u64, 0), &conn, &unknown_p);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "UNKNOWN_PRESET") != null);
}
