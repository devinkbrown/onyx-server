// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! IRCX `EVENT` taxonomy, subscription preset advisor, and live `CATALOG` /
//! `PRESET` / `SUMMARY` handler helper callable from `server/event_cmd.zig`.
//!
//! Preserves `GAP-P11`: IRCX `USER` events and Event Spine category feeds stay
//! strictly operator-only; non-operators requesting oper presets or `USER`
//! receive `ERR_NOPRIVILEGES` (481) with zero session state mutation.

const std = @import("std");
const event_spine = @import("event_spine.zig");

pub const IrcxTypeSpec = struct {
    typ: event_spine.IrcxEventType,
    oper_only: bool,
    scope: []const u8,
    description: []const u8,
};

pub const ircx_type_specs = [_]IrcxTypeSpec{
    .{
        .typ = .channel,
        .oper_only = false,
        .scope = "channel-member",
        .description = "Channel lifecycle (CREATE, DESTROY, MODE, TOPIC)",
    },
    .{
        .typ = .member,
        .oper_only = false,
        .scope = "channel-member",
        .description = "Channel membership transitions (JOIN, PART, KICK, MODE)",
    },
    .{
        .typ = .media,
        .oper_only = false,
        .scope = "channel-member",
        .description = "In-channel voice/video call presence and E2EE media lifecycle",
    },
    .{
        .typ = .user,
        .oper_only = true,
        .scope = "oper-only",
        .description = "Global client lifecycle (CONNECT, DISCONNECT, NICK, OPER)",
    },
};

comptime {
    if (ircx_type_specs.len != event_spine.IRCX_EVENT_TYPE_COUNT) {
        @compileError("ircx_type_specs must cover every IrcxEventType");
    }
}

pub fn specForIrcxType(typ: event_spine.IrcxEventType) IrcxTypeSpec {
    for (ircx_type_specs) |spec| {
        if (spec.typ == typ) return spec;
    }
    unreachable;
}

/// True when `typ` may be subscribed to by a caller with `is_oper`.
/// GAP-P11: `USER` is strictly operator-only.
pub fn ircxTypeAllowed(is_oper: bool, typ: event_spine.IrcxEventType) bool {
    if (is_oper) return true;
    return typ != .user;
}

pub const EventPreset = struct {
    name: []const u8,
    oper_only: bool,
    ircx_types: []const event_spine.IrcxEventType,
    categories: []const event_spine.EventCategory,
    all_categories: bool = false,
    min_severity: ?event_spine.EventSeverity = null,
    summary: []const u8,

    pub fn categoryMask(self: EventPreset) event_spine.CategoryMask {
        if (self.all_categories) return event_spine.CategoryMask.all();
        return event_spine.CategoryMask.fromCategories(self.categories);
    }

    pub fn requiresOper(self: EventPreset) bool {
        if (self.oper_only or self.all_categories or self.categories.len != 0 or self.min_severity != null) {
            return true;
        }
        for (self.ircx_types) |typ| {
            if (typ == .user) return true;
        }
        return false;
    }
};

pub const presets = [_]EventPreset{
    .{
        .name = "channel-watch",
        .oper_only = false,
        .ircx_types = &.{ .channel, .member },
        .categories = &.{},
        .summary = "Channel lifecycle and member join/part/kick events",
    },
    .{
        .name = "media-watch",
        .oper_only = false,
        .ircx_types = &.{ .media, .channel },
        .categories = &.{},
        .summary = "Real-time call media presence and channel lifecycle events",
    },
    .{
        .name = "oper-security",
        .oper_only = true,
        .ircx_types = &.{.user},
        .categories = &.{ .security, .kill, .flood, .spam, .policy, .oper_action },
        .min_severity = .notice,
        .summary = "Operator security, kill, flood, spam, policy, and USER feed",
    },
    .{
        .name = "oper-mesh",
        .oper_only = true,
        .ircx_types = &.{.channel},
        .categories = &.{ .server_link, .service, .@"error", .announce },
        .min_severity = .info,
        .summary = "Mesh link, service, error, announce, and channel events",
    },
    .{
        .name = "oper-full",
        .oper_only = true,
        .ircx_types = &.{ .channel, .member, .user, .media },
        .categories = &.{},
        .all_categories = true,
        .min_severity = .debug,
        .summary = "Complete IRCX (CHANNEL/MEMBER/USER/MEDIA) and all Event Spine categories",
    },
};

pub fn findPreset(name: []const u8) ?EventPreset {
    for (presets) |preset| {
        if (std.ascii.eqlIgnoreCase(preset.name, name)) return preset;
    }
    return null;
}

pub fn presetAllowed(is_oper: bool, preset: EventPreset) bool {
    if (is_oper) return true;
    return !preset.requiresOper();
}

fn formatIrcxTypeList(types: []const event_spine.IrcxEventType, buf: []u8) []const u8 {
    var w = std.Io.Writer.fixed(buf);
    for (types, 0..) |typ, i| {
        if (i != 0) w.writeByte(',') catch break;
        w.writeAll(typ.wireName()) catch break;
    }
    if (types.len == 0) w.writeAll("none") catch {};
    return w.buffered();
}

fn formatCategoryList(mask: event_spine.CategoryMask, buf: []u8) []const u8 {
    if (mask.isEmpty()) return "none";
    var w = std.Io.Writer.fixed(buf);
    var first = true;
    inline for (@typeInfo(event_spine.EventCategory).@"enum".field_names) |field_name| {
        const cat: event_spine.EventCategory = @field(event_spine.EventCategory, field_name);
        if (mask.contains(cat)) {
            if (!first) w.writeByte(',') catch break;
            first = false;
            w.writeAll(cat.code()) catch break;
        }
    }
    return w.buffered();
}

/// Handle `EVENT CATALOG`, `EVENT PRESET`, and `EVENT SUMMARY`.
/// Returns `true` if handled (consuming the subcommand), or `false` so
/// `event_cmd.zig` handles `LIST`/`ADD`/`CHANGE`/`DELETE`/`CLEAR`/`OBSERVE`/
/// `BROADCAST`/`SEVERITY`/`REPLAY`/`STATS` unchanged.
pub fn handleEventAdvisor(self: anytype, conn: anytype, is_oper: bool, params: []const []const u8) !bool {
    if (params.len == 0) return false;
    const sub = params[0];

    if (std.ascii.eqlIgnoreCase(sub, "CATALOG")) {
        try handleCatalog(self, conn, is_oper);
        return true;
    }
    if (std.ascii.eqlIgnoreCase(sub, "PRESET")) {
        try handlePreset(self, conn, is_oper, params[1..]);
        return true;
    }
    if (std.ascii.eqlIgnoreCase(sub, "SUMMARY")) {
        try handleSummary(self, conn, is_oper);
        return true;
    }
    return false;
}

fn handleCatalog(self: anytype, conn: anytype, is_oper: bool) !void {
    try self.noticeTo(conn, "EVENT CATALOG (IRCX subscription types):");
    var buf: [512]u8 = undefined;
    for (ircx_type_specs) |spec| {
        const line = std.fmt.bufPrint(
            &buf,
            "  IRCX {s} scope={s} :{s}",
            .{ spec.typ.wireName(), spec.scope, spec.description },
        ) catch continue;
        try self.noticeTo(conn, line);
    }

    if (is_oper) {
        var cat_buf: [256]u8 = undefined;
        const cats = formatCategoryList(event_spine.CategoryMask.all(), &cat_buf);
        const cat_line = std.fmt.bufPrint(&buf, "  Event Spine categories (oper): {s}", .{cats}) catch return;
        try self.noticeTo(conn, cat_line);
        try self.noticeTo(conn, "  Event Spine severities (oper): debug, info, notice, warn, error, critical");
    } else {
        try self.noticeTo(conn, "  Event Spine categories: oper-only (requires operator privileges)");
    }
}

fn handlePreset(self: anytype, conn: anytype, is_oper: bool, args: []const []const u8) !void {
    if (args.len == 0 or std.ascii.eqlIgnoreCase(args[0], "LIST")) {
        var buf: [512]u8 = undefined;
        var types_buf: [64]u8 = undefined;
        var cats_buf: [160]u8 = undefined;
        for (presets) |preset| {
            if (preset.requiresOper() and !is_oper) continue;
            const types_str = formatIrcxTypeList(preset.ircx_types, &types_buf);
            const cats_str = formatCategoryList(preset.categoryMask(), &cats_buf);
            const sev_str = if (preset.min_severity) |s| s.token() else "unchanged";
            const line = if (preset.requiresOper())
                std.fmt.bufPrint(
                    &buf,
                    "EVENT PRESET {s} scope=oper ircx={s} categories={s} min_severity={s} :{s}",
                    .{ preset.name, types_str, cats_str, sev_str, preset.summary },
                )
            else
                std.fmt.bufPrint(
                    &buf,
                    "EVENT PRESET {s} scope=client ircx={s} :{s}",
                    .{ preset.name, types_str, preset.summary },
                );
            try self.noticeTo(conn, line catch continue);
        }
        if (!is_oper) {
            try self.noticeTo(conn, "Additional operator presets require operator privileges.");
        }
        try self.noticeTo(conn, "EVENT PRESET: use PREVIEW <name> or APPLY <name> [mask]");
        return;
    }

    const op = args[0];
    const is_preview = std.ascii.eqlIgnoreCase(op, "PREVIEW");
    const is_apply = std.ascii.eqlIgnoreCase(op, "APPLY");
    if (!is_preview and !is_apply) {
        try self.noticeTo(conn, "Usage: EVENT PRESET <LIST|PREVIEW|APPLY> [name] [mask]");
        return;
    }

    if (args.len < 2 or args[1].len == 0) {
        try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"EVENT PRESET"}, "Usage: EVENT PRESET <PREVIEW|APPLY> <name> [mask]");
        return;
    }

    const target_name = args[1];
    // Strict GAP-P11 guard: if a non-oper explicitly passes USER or an oper
    // preset name, fail with 481 ERR_NOPRIVILEGES before anything else.
    if (!is_oper and std.ascii.eqlIgnoreCase(target_name, "USER")) {
        try self.replyNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission denied; USER events are for operators");
        return;
    }

    const preset = findPreset(target_name) orelse {
        try self.failReply(conn, "EVENT", "UNKNOWN_PRESET", "Unknown event preset (try EVENT PRESET LIST)");
        return;
    };

    if (!presetAllowed(is_oper, preset)) {
        try self.replyNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission denied; preset requires operator privileges");
        return;
    }

    var buf: [512]u8 = undefined;
    var types_buf: [64]u8 = undefined;
    var cats_buf: [160]u8 = undefined;
    const types_str = formatIrcxTypeList(preset.ircx_types, &types_buf);
    const cats_str = formatCategoryList(preset.categoryMask(), &cats_buf);
    const sev_str = if (preset.min_severity) |s| s.token() else "unchanged";

    if (is_preview) {
        try self.noticeTo(conn, std.fmt.bufPrint(&buf, "EVENT PRESET {s} ({s}): {s}", .{
            preset.name,
            if (preset.requiresOper()) "oper" else "client",
            preset.summary,
        }) catch return);
        try self.noticeTo(conn, std.fmt.bufPrint(&buf, "  IRCX types: {s}", .{types_str}) catch return);
        if (is_oper) {
            try self.noticeTo(conn, std.fmt.bufPrint(&buf, "  Event Spine categories: {s} (min severity: {s})", .{ cats_str, sev_str }) catch return);
        }
        return;
    }

    // APPLY
    const mask = if (args.len >= 3 and args[2].len != 0) args[2] else "*";
    for (preset.ircx_types) |typ| {
        if (!ircxTypeAllowed(is_oper, typ)) {
            try self.replyNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission denied; USER events are for operators");
            return;
        }
    }
    if (!is_oper and !preset.categoryMask().isEmpty()) {
        try self.replyNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission denied; category events are for operators");
        return;
    }

    // All IRCX types share the same mask buffer ceiling, so if the first
    // subscription rejects the mask, nothing is mutated.
    for (preset.ircx_types) |typ| {
        const had = conn.session.subscribesToIrcxEvent(typ);
        conn.session.setIrcxEventSubscription(typ, mask) catch {
            try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"EVENT PRESET APPLY"}, "EVENT subject mask too long");
            return;
        };
        if (had) {
            try self.replyNumeric(conn, .RPL_EVENTCHANGE, &.{ typ.wireName(), conn.session.ircxEventSubjectMask(typ) }, "Event updated");
        } else {
            try self.replyNumeric(conn, .RPL_EVENTADD, &.{ typ.wireName(), conn.session.ircxEventSubjectMask(typ) }, "Event added");
        }
    }

    if (is_oper) {
        const cat_mask = preset.categoryMask();
        if (!cat_mask.isEmpty()) {
            conn.session.setEventMask(conn.session.event_mask.include(cat_mask));
        }
        if (preset.min_severity) |sev| {
            conn.session.setEventMinSeverity(sev);
        }
    }

    const applied = if (is_oper)
        std.fmt.bufPrint(&buf, "EVENT PRESET APPLIED {s} mask={s} ircx={s} categories={s} min_severity={s}", .{
            preset.name, mask, types_str, cats_str, sev_str,
        })
    else
        std.fmt.bufPrint(&buf, "EVENT PRESET APPLIED {s} mask={s} ircx={s}", .{
            preset.name, mask, types_str,
        });
    try self.noticeTo(conn, applied catch return);
}

fn handleSummary(self: anytype, conn: anytype, is_oper: bool) !void {
    var buf: [512]u8 = undefined;
    var ircx_w = std.Io.Writer.fixed(buf[0..256]);
    var ircx_count: usize = 0;
    for (event_spine.ircx_event_types) |typ| {
        if (!conn.session.subscribesToIrcxEvent(typ)) continue;
        if (ircx_count != 0) ircx_w.writeAll(", ") catch break;
        ircx_w.print("{s}={s}", .{ typ.wireName(), conn.session.ircxEventSubjectMask(typ) }) catch break;
        ircx_count += 1;
    }
    const ircx_list = if (ircx_count == 0) "(none)" else ircx_w.buffered();

    var line_buf: [512]u8 = undefined;
    const role_note: []const u8 = if (is_oper) "oper" else "client (channel-scoped; USER/categories oper-only)";
    const line1 = std.fmt.bufPrint(
        &line_buf,
        "EVENT SUMMARY role={s} ircx_active={d}: {s}",
        .{ role_note, ircx_count, ircx_list },
    ) catch return;
    try self.noticeTo(conn, line1);

    if (is_oper) {
        var cat_buf: [256]u8 = undefined;
        const cats = formatCategoryList(conn.session.event_mask, &cat_buf);
        const sev = conn.session.eventMinSeverity().token();
        const line2 = std.fmt.bufPrint(
            &line_buf,
            "EVENT SUMMARY spine_categories={s} min_severity={s}",
            .{ cats, sev },
        ) catch return;
        try self.noticeTo(conn, line2);

        var scoped_buf: [256]u8 = undefined;
        var sw = std.Io.Writer.fixed(&scoped_buf);
        var scoped_count: usize = 0;
        inline for (@typeInfo(event_spine.EventCategory).@"enum".field_names) |field_name| {
            const cat: event_spine.EventCategory = @field(event_spine.EventCategory, field_name);
            if (conn.session.event_mask.contains(cat)) {
                const smask = conn.session.eventSubjectMask(cat);
                if (!std.mem.eql(u8, smask, "*")) {
                    if (scoped_count != 0) sw.writeAll(", ") catch break;
                    sw.print("{s}={s}", .{ cat.code(), smask }) catch break;
                    scoped_count += 1;
                }
            }
        }
        if (scoped_count != 0) {
            const line3 = std.fmt.bufPrint(&line_buf, "EVENT SUMMARY spine_masks: {s}", .{sw.buffered()}) catch return;
            try self.noticeTo(conn, line3);
        }
    }
}

// ============================================================================
// Allocation-free unit tests
// ============================================================================

test "taxonomy and preset permissions enforce GAP-P11 USER oper-only" {
    try std.testing.expect(ircxTypeAllowed(false, .channel));
    try std.testing.expect(ircxTypeAllowed(false, .member));
    try std.testing.expect(ircxTypeAllowed(false, .media));
    try std.testing.expect(!ircxTypeAllowed(false, .user));
    try std.testing.expect(ircxTypeAllowed(true, .user));

    try std.testing.expectEqual(@as(usize, 5), presets.len);
    try std.testing.expect(presetAllowed(false, findPreset("channel-watch").?));
    try std.testing.expect(presetAllowed(false, findPreset("media-watch").?));
    try std.testing.expect(!presetAllowed(false, findPreset("oper-security").?));
    try std.testing.expect(!presetAllowed(false, findPreset("oper-mesh").?));
    try std.testing.expect(!presetAllowed(false, findPreset("oper-full").?));

    for (presets) |preset| {
        try std.testing.expect(presetAllowed(true, preset));
    }
}

test "handleEventAdvisor leaves standard EVENT subcommands untouched and handles CATALOG/PRESET/SUMMARY" {
    const MockSession = struct {
        ircx_mask: event_spine.IrcxEventMask = .{},
        ircx_masks: [event_spine.IRCX_EVENT_TYPE_COUNT][64]u8 = @splat(@splat(0)),
        ircx_mask_lens: [event_spine.IRCX_EVENT_TYPE_COUNT]usize = @splat(0),
        event_mask: event_spine.CategoryMask = .{},
        min_sev: event_spine.EventSeverity = .debug,

        pub fn subscribesToIrcxEvent(self: *const @This(), typ: event_spine.IrcxEventType) bool {
            return self.ircx_mask.contains(typ);
        }
        pub fn ircxEventSubjectMask(self: *const @This(), typ: event_spine.IrcxEventType) []const u8 {
            const idx = @backingInt(typ);
            const len = self.ircx_mask_lens[idx];
            return if (len == 0) "*" else self.ircx_masks[idx][0..len];
        }
        pub fn setIrcxEventSubscription(self: *@This(), typ: event_spine.IrcxEventType, mask: []const u8) !void {
            const idx = @backingInt(typ);
            if (mask.len > self.ircx_masks[idx].len) return error.TooLong;
            if (mask.len == 0 or (mask.len == 1 and mask[0] == '*')) {
                self.ircx_mask_lens[idx] = 0;
            } else {
                @memcpy(self.ircx_masks[idx][0..mask.len], mask);
                self.ircx_mask_lens[idx] = mask.len;
            }
            self.ircx_mask.add(typ);
        }
        pub fn setEventMask(self: *@This(), mask: event_spine.CategoryMask) void {
            self.event_mask = mask;
        }
        pub fn eventMinSeverity(self: *const @This()) event_spine.EventSeverity {
            return self.min_sev;
        }
        pub fn setEventMinSeverity(self: *@This(), sev: event_spine.EventSeverity) void {
            self.min_sev = sev;
        }
        pub fn eventSubjectMask(_: *const @This(), _: event_spine.EventCategory) []const u8 {
            return "*";
        }
    };

    const MockConn = struct {
        session: MockSession = .{},
        notice_buf: [4096]u8 = undefined,
        notice_len: usize = 0,
        numerics: [16]u16 = @splat(0),
        numeric_count: usize = 0,

        fn appendNotice(self: *@This(), text: []const u8) void {
            if (self.notice_len + text.len + 1 <= self.notice_buf.len) {
                @memcpy(self.notice_buf[self.notice_len..][0..text.len], text);
                self.notice_len += text.len;
                self.notice_buf[self.notice_len] = '\n';
                self.notice_len += 1;
            }
        }
        fn notices(self: *const @This()) []const u8 {
            return self.notice_buf[0..self.notice_len];
        }
        fn resetOutput(self: *@This()) void {
            self.notice_len = 0;
            self.numeric_count = 0;
        }
    };

    const MockServer = struct {
        last_fail: ?[]const u8 = null,

        pub fn noticeTo(_: *@This(), conn: *MockConn, text: []const u8) !void {
            conn.appendNotice(text);
        }
        pub fn failReply(self: *@This(), _: *MockConn, _: []const u8, code: []const u8, _: []const u8) !void {
            self.last_fail = code;
        }
        pub fn replyNumeric(
            _: *@This(),
            conn: *MockConn,
            code: enum { ERR_NOPRIVILEGES, ERR_NEEDMOREPARAMS, RPL_EVENTADD, RPL_EVENTCHANGE },
            _: anytype,
            _: []const u8,
        ) !void {
            if (conn.numeric_count < conn.numerics.len) {
                conn.numerics[conn.numeric_count] = switch (code) {
                    .ERR_NOPRIVILEGES => 481,
                    .ERR_NEEDMOREPARAMS => 461,
                    .RPL_EVENTADD => 806,
                    .RPL_EVENTCHANGE => 825,
                };
                conn.numeric_count += 1;
            }
        }
    };

    var srv = MockServer{};
    var user_conn = MockConn{};

    // Standard EVENT subcommands must pass through untouched (return false).
    for ([_][]const u8{ "LIST", "ADD", "CHANGE", "DELETE", "DEL", "CLEAR", "OBSERVE", "BROADCAST", "SEVERITY", "REPLAY", "STATS" }) |verb| {
        try std.testing.expect(!try handleEventAdvisor(&srv, &user_conn, false, &.{verb}));
    }
    try std.testing.expect(!try handleEventAdvisor(&srv, &user_conn, false, &.{}));

    // CATALOG for non-oper marks USER and categories as oper-only.
    try std.testing.expect(try handleEventAdvisor(&srv, &user_conn, false, &.{"CATALOG"}));
    try std.testing.expect(std.mem.indexOf(u8, user_conn.notices(), "IRCX USER scope=oper-only") != null);
    try std.testing.expect(std.mem.indexOf(u8, user_conn.notices(), "Event Spine categories: oper-only") != null);

    // Non-oper PRESET LIST omits oper packs; APPLY/PREVIEW on oper pack or USER returns 481.
    user_conn.resetOutput();
    try std.testing.expect(try handleEventAdvisor(&srv, &user_conn, false, &.{ "PRESET", "LIST" }));
    try std.testing.expect(std.mem.indexOf(u8, user_conn.notices(), "channel-watch") != null);
    try std.testing.expect(std.mem.indexOf(u8, user_conn.notices(), "oper-security") == null);

    user_conn.resetOutput();
    try std.testing.expect(try handleEventAdvisor(&srv, &user_conn, false, &.{ "PRESET", "APPLY", "oper-security" }));
    try std.testing.expectEqual(@as(usize, 1), user_conn.numeric_count);
    try std.testing.expectEqual(@as(u16, 481), user_conn.numerics[0]);
    try std.testing.expect(!user_conn.session.subscribesToIrcxEvent(.user));
    try std.testing.expect(user_conn.session.event_mask.isEmpty());

    user_conn.resetOutput();
    try std.testing.expect(try handleEventAdvisor(&srv, &user_conn, false, &.{ "PRESET", "PREVIEW", "USER" }));
    try std.testing.expectEqual(@as(u16, 481), user_conn.numerics[0]);

    // Non-oper APPLY channel-watch with channel mask succeeds with 806 and updates SUMMARY.
    user_conn.resetOutput();
    try std.testing.expect(try handleEventAdvisor(&srv, &user_conn, false, &.{ "PRESET", "APPLY", "channel-watch", "#ops*" }));
    try std.testing.expectEqual(@as(usize, 2), user_conn.numeric_count);
    try std.testing.expectEqual(@as(u16, 806), user_conn.numerics[0]);
    try std.testing.expectEqual(@as(u16, 806), user_conn.numerics[1]);
    try std.testing.expect(user_conn.session.subscribesToIrcxEvent(.channel));
    try std.testing.expect(user_conn.session.subscribesToIrcxEvent(.member));
    try std.testing.expectEqualStrings("#ops*", user_conn.session.ircxEventSubjectMask(.channel));
    try std.testing.expect(!user_conn.session.subscribesToIrcxEvent(.user));

    // Re-applying emits 825 (RPL_EVENTCHANGE).
    user_conn.resetOutput();
    try std.testing.expect(try handleEventAdvisor(&srv, &user_conn, false, &.{ "PRESET", "APPLY", "channel-watch", "#dev*" }));
    try std.testing.expectEqual(@as(u16, 825), user_conn.numerics[0]);
    try std.testing.expectEqualStrings("#dev*", user_conn.session.ircxEventSubjectMask(.channel));

    user_conn.resetOutput();
    try std.testing.expect(try handleEventAdvisor(&srv, &user_conn, false, &.{"SUMMARY"}));
    try std.testing.expect(std.mem.indexOf(u8, user_conn.notices(), "CHANNEL=#dev*") != null);
    try std.testing.expect(std.mem.indexOf(u8, user_conn.notices(), "spine_categories=") == null);

    // Oper APPLY oper-security subscribes USER + Event Spine categories + min_severity=notice.
    var oper_conn = MockConn{};
    try std.testing.expect(try handleEventAdvisor(&srv, &oper_conn, true, &.{ "PRESET", "APPLY", "oper-security" }));
    try std.testing.expect(oper_conn.session.subscribesToIrcxEvent(.user));
    try std.testing.expect(oper_conn.session.event_mask.contains(.security));
    try std.testing.expect(oper_conn.session.event_mask.contains(.kill));
    try std.testing.expectEqual(event_spine.EventSeverity.notice, oper_conn.session.eventMinSeverity());

    oper_conn.resetOutput();
    try std.testing.expect(try handleEventAdvisor(&srv, &oper_conn, true, &.{"SUMMARY"}));
    try std.testing.expect(std.mem.indexOf(u8, oper_conn.notices(), "USER=*") != null);
    try std.testing.expect(std.mem.indexOf(u8, oper_conn.notices(), "SECURITY") != null);
    try std.testing.expect(std.mem.indexOf(u8, oper_conn.notices(), "min_severity=notice") != null);

    // Oper CATALOG lists all Event Spine categories; oper-full subscribes all IRCX types & categories.
    oper_conn.resetOutput();
    try std.testing.expect(try handleEventAdvisor(&srv, &oper_conn, true, &.{"CATALOG"}));
    try std.testing.expect(std.mem.indexOf(u8, oper_conn.notices(), "Event Spine categories (oper):") != null);
    try std.testing.expect(std.mem.indexOf(u8, oper_conn.notices(), "SECURITY") != null);

    oper_conn.resetOutput();
    try std.testing.expect(try handleEventAdvisor(&srv, &oper_conn, true, &.{ "PRESET", "APPLY", "oper-full" }));
    for (event_spine.ircx_event_types) |typ| {
        try std.testing.expect(oper_conn.session.subscribesToIrcxEvent(typ));
    }
    try std.testing.expect(oper_conn.session.event_mask.contains(.server_link));
    try std.testing.expectEqual(event_spine.EventSeverity.debug, oper_conn.session.eventMinSeverity());

    // Over-long mask on media-watch leaves a fresh session unmutated and reports 461.
    var fresh_conn = MockConn{};
    var long_buf: [81]u8 = @splat('a');
    long_buf[0] = '#';
    const long_mask = long_buf[0..];
    try std.testing.expect(try handleEventAdvisor(&srv, &fresh_conn, false, &.{ "PRESET", "APPLY", "media-watch", long_mask }));
    try std.testing.expectEqual(@as(u16, 461), fresh_conn.numerics[0]);
    try std.testing.expect(!fresh_conn.session.subscribesToIrcxEvent(.media));
    try std.testing.expect(!fresh_conn.session.subscribesToIrcxEvent(.channel));
}
