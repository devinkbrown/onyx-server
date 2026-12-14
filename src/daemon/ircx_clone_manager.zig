// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! IRCX clone-family (`+d CLONEABLE` / `+E CLONE`), auditorium (`+x AUDITORIUM`)
//! visibility evaluator, and curated room blueprints (`IRCX CLONES`,
//! `IRCX AUDITORIUM`, `IRCX BLUEPRINT`).
//!
//! Pure domain evaluation and bounded stack-only command handlers callable from
//! `ircx_directory.zig` without dynamic heap allocation.

const std = @import("std");

/// Role of a channel in an IRCX `+d` / `+E` clone family.
pub const CloneRole = enum {
    standalone,
    cloneable_parent,
    clone_child,

    pub fn label(self: CloneRole) []const u8 {
        return switch (self) {
            .standalone => "standalone",
            .cloneable_parent => "cloneable_parent",
            .clone_child => "clone_child",
        };
    }
};

/// Classify a channel's clone-family role from its `+d` (CLONEABLE) and `+E`
/// (CLONE) extended flags. A channel with `+d` is a cloneable template parent;
/// a child created by auto-clone or `CREATE ... <src>` carries `+E`.
pub fn detectCloneRole(cloneable: bool, is_clone: bool) CloneRole {
    if (cloneable) return .cloneable_parent;
    if (is_clone) return .clone_child;
    return .standalone;
}

/// If `candidate` is an auto-numbered clone of `parent` (`<parent><1..999>`),
/// return its positive slot number; otherwise return null. Case-insensitive on
/// the `parent` prefix to match World channel folding.
pub fn isCloneNameOf(parent: []const u8, candidate: []const u8) ?u32 {
    if (parent.len == 0 or candidate.len <= parent.len) return null;
    if (!std.ascii.eqlIgnoreCase(parent, candidate[0..parent.len])) return null;
    const suffix = candidate[parent.len..];
    if (suffix.len == 0 or suffix.len > 3) return null;
    if (suffix[0] == '0') return null;
    for (suffix) |ch| {
        if (!std.ascii.isDigit(ch)) return null;
    }
    const slot = std.fmt.parseInt(u32, suffix, 10) catch return null;
    if (slot == 0 or slot >= 1000) return null;
    return slot;
}

/// Calculate channel occupancy saturation percentage (`0..100`) against an
/// optional `+l` member limit. Unbounded channels (`limit == null`) report `0`.
/// Saturated arithmetic avoids integer overflow on arbitrarily large counts.
pub fn saturationPct(members: usize, limit: ?u32) u8 {
    const lim = limit orelse return 0;
    if (lim == 0) return if (members > 0) 100 else 0;
    const pct = (members *| 100) / @as(usize, lim);
    return @intCast(@min(@as(usize, 100), pct));
}

pub const CloneSlotStatus = struct {
    name: []const u8,
    members: usize,
    limit: ?u32 = null,
    is_clone: bool = true,
};

pub const CloneSlotPlan = struct {
    slot_number: u32,
    name: []const u8,
    reuse_existing: bool,
    parent_saturated: bool,
};

/// Deterministically plan the next `+d` clone slot (`<parent><1..999>`) from a
/// caller-supplied slice of existing channels, writing the target channel name
/// into `out`. Mirrors `selectCloneTarget`: picks the lowest `n` in `1..999`
/// that either does not exist yet (`reuse_existing = false`) or exists as a
/// `+E` clone below its `+l` limit (`reuse_existing = true`).
pub fn planNextCloneSlot(
    parent_name: []const u8,
    parent_members: usize,
    parent_limit: ?u32,
    existing_children: []const CloneSlotStatus,
    out: []u8,
) ?CloneSlotPlan {
    if (parent_name.len == 0) return null;
    const parent_saturated = if (parent_limit) |lim| parent_members >= lim else false;
    var n: u32 = 1;
    while (n < 1000) : (n += 1) {
        const candidate = std.fmt.bufPrint(out, "{s}{d}", .{ parent_name, n }) catch return null;
        var matched: ?CloneSlotStatus = null;
        for (existing_children) |child| {
            if (std.ascii.eqlIgnoreCase(child.name, candidate)) {
                matched = child;
                break;
            }
        }
        if (matched) |child| {
            const has_room = if (child.limit) |lim| child.members < lim else true;
            if (child.is_clone and has_room) {
                return .{
                    .slot_number = n,
                    .name = candidate,
                    .reuse_existing = true,
                    .parent_saturated = parent_saturated,
                };
            }
            continue;
        }
        return .{
            .slot_number = n,
            .name = candidate,
            .reuse_existing = false,
            .parent_saturated = parent_saturated,
        };
    }
    return null;
}

/// Caller's visibility tier inside a channel for `+x AUDITORIUM` evaluation.
pub const CallerRank = enum {
    owner,
    host,
    voice,
    member,
    outsider,

    pub fn label(self: CallerRank) []const u8 {
        return @tagName(self);
    }

    pub fn canSeeRegularMembers(self: CallerRank) bool {
        return switch (self) {
            .owner, .host, .voice => true,
            .member, .outsider => false,
        };
    }
};

pub const AuditoriumInput = struct {
    auditorium_enabled: bool,
    nowhisper_enabled: bool = false,
    caller_rank: CallerRank,
    oper_override: bool = false,
    owner_count: usize = 0,
    host_count: usize = 0,
    voice_count: usize = 0,
    regular_count: usize = 0,
};

pub const AuditoriumReport = struct {
    auditorium_enabled: bool,
    nowhisper_enabled: bool,
    caller_rank: CallerRank,
    regular_members_hidden_in_names: bool,
    regular_members_hidden_in_who: bool,
    regular_members_hidden_in_whisper: bool,
    caller_receives_join_part: bool,
    caller_visible_to_audience: bool,
    operators_count: usize,
    speakers_count: usize,
    audience_count: usize,
    total_members: usize,
    visible_to_caller_count: usize,
};

/// Evaluate `+x AUDITORIUM` and `+w NOWHISPER` visibility and speaker/audience
/// breakdown for a caller. Matches `auditorium.zig`:
/// - Operators (`owner`/`host`) are visible to all members.
/// - Speakers (`owner`/`host`/`voice`) can see regular audience members in
///   `NAMES`/`WHO`/`WHISPER` and receive `JOIN`/`PART` relays.
/// - Regular `member`s and `outsider`s cannot see other regular members when
///   `+x` is active (unless `oper_override` is active); a `member` still sees
///   themselves plus all operators.
pub fn evaluateAuditorium(input: AuditoriumInput) AuditoriumReport {
    const operators_count = input.owner_count + input.host_count;
    const speakers_count = operators_count + input.voice_count;
    const audience_count = input.regular_count;
    const total_members = speakers_count + audience_count;

    if (!input.auditorium_enabled) {
        return .{
            .auditorium_enabled = false,
            .nowhisper_enabled = input.nowhisper_enabled,
            .caller_rank = input.caller_rank,
            .regular_members_hidden_in_names = false,
            .regular_members_hidden_in_who = false,
            .regular_members_hidden_in_whisper = input.nowhisper_enabled,
            .caller_receives_join_part = input.caller_rank != .outsider,
            .caller_visible_to_audience = input.caller_rank != .outsider,
            .operators_count = operators_count,
            .speakers_count = speakers_count,
            .audience_count = audience_count,
            .total_members = total_members,
            .visible_to_caller_count = total_members,
        };
    }

    const privileged_viewer = input.oper_override or input.caller_rank.canSeeRegularMembers();
    const visible_to_caller_count: usize = if (privileged_viewer)
        total_members
    else switch (input.caller_rank) {
        .member => operators_count + @min(@as(usize, 1), audience_count),
        .outsider => operators_count,
        .owner, .host, .voice => total_members,
    };

    const caller_receives_join_part = switch (input.caller_rank) {
        .owner, .host, .voice => true,
        .member, .outsider => false,
    };
    const caller_visible_to_audience = switch (input.caller_rank) {
        .owner, .host => true,
        .voice, .member, .outsider => false,
    };

    return .{
        .auditorium_enabled = true,
        .nowhisper_enabled = input.nowhisper_enabled,
        .caller_rank = input.caller_rank,
        .regular_members_hidden_in_names = !privileged_viewer,
        .regular_members_hidden_in_who = !privileged_viewer,
        .regular_members_hidden_in_whisper = input.nowhisper_enabled or !privileged_viewer,
        .caller_receives_join_part = caller_receives_join_part,
        .caller_visible_to_audience = caller_visible_to_audience,
        .operators_count = operators_count,
        .speakers_count = speakers_count,
        .audience_count = audience_count,
        .total_members = total_members,
        .visible_to_caller_count = visible_to_caller_count,
    };
}

/// Curated IRCX room blueprint combining `CREATE` mode letters, `MODEX` named
/// modes, `PROP` settings, and `ACCESS` recommendations.
pub const Blueprint = struct {
    name: []const u8,
    summary: []const u8,
    create_modes: []const u8,
    modex_modes: []const u8,
    prop_hints: []const u8,
    access_hints: []const u8,
    event_hint: []const u8,
};

pub const blueprints = [_]Blueprint{
    .{
        .name = "lounge",
        .summary = "Open social community channel",
        .create_modes = "+nt",
        .modex_modes = "+NOEXTERN +TOPICOP",
        .prop_hints = "LANGUAGE=en SUBJECT=Community history-policy=public",
        .access_hints = "ACCESS ADD HOST <staff-mask>; optional VOICE for regulars",
        .event_hint = "EVENT PRESET APPLY channel-watch",
    },
    .{
        .name = "auditorium",
        .summary = "Stage/town-hall channel with +x hidden audience",
        .create_modes = "+ntmx",
        .modex_modes = "+NOEXTERN +TOPICOP +MODERATED +AUDITORIUM",
        .prop_hints = "history-policy=members SLOWMODE=5 LAG=1",
        .access_hints = "ACCESS ADD OWNER <organizer>; ACCESS ADD HOST <mods>; ACCESS ADD VOICE <speakers>",
        .event_hint = "EVENT PRESET APPLY channel-watch",
    },
    .{
        .name = "support",
        .summary = "Moderated helpdesk using +U OPMODERATE and +w NOWHISPER",
        .create_modes = "+ntmUw",
        .modex_modes = "+NOEXTERN +TOPICOP +MODERATED +OPMODERATE +NOWHISPER",
        .prop_hints = "history-policy=members LAG=1 ONJOIN=Welcome",
        .access_hints = "ACCESS ADD HOST <support-staff>; ACCESS ADD VOICE <triage>",
        .event_hint = "EVENT PRESET APPLY channel-watch",
    },
    .{
        .name = "e2ee-vault",
        .summary = "Secret authenticated TLS-only encrypted channel",
        .create_modes = "+ntsaSi",
        .modex_modes = "+SECRET +AUTHONLY +INVITEONLY +NOEXTERN +TOPICOP",
        .prop_hints = "encryption-policy=required history-policy=members no-ai=1",
        .access_hints = "ACCESS ADD OWNER <founder>; ACCESS ADD GRANT <member-account>",
        .event_hint = "EVENT PRESET APPLY media-watch",
    },
    .{
        .name = "clone-pool",
        .summary = "Auto-scaling +d CLONEABLE parent room template",
        .create_modes = "+ntd",
        .modex_modes = "+NOEXTERN +TOPICOP +CLONEABLE",
        .prop_hints = "MEMBERLIMIT=50 history-policy=public LANGUAGE=en",
        .access_hints = "ACCESS ADD HOST <pool-mods>; auto-clones inherit public props & modes (+E)",
        .event_hint = "EVENT PRESET APPLY channel-watch",
    },
};

pub fn findBlueprint(name: []const u8) ?Blueprint {
    for (blueprints) |bp| {
        if (std.ascii.eqlIgnoreCase(bp.name, name)) return bp;
    }
    return null;
}

fn callerRankFromMemberModes(mm: anytype) CallerRank {
    if (mm.contains(.founder) or mm.contains(.owner)) return .owner;
    if (mm.contains(.op)) return .host;
    if (mm.contains(.voice)) return .voice;
    return .member;
}

fn planNextCloneSlotFromWorld(self: anytype, id: anytype, parent: []const u8, active_override: bool, out: []u8) ?CloneSlotPlan {
    const parent_members = self.world.memberCount(parent);
    const parent_limit = self.world.channelLimit(parent);
    const parent_saturated = if (parent_limit) |lim| parent_members >= lim else false;
    var n: u32 = 1;
    while (n < 1000) : (n += 1) {
        const candidate = std.fmt.bufPrint(out, "{s}{d}", .{ parent, n }) catch return null;
        // Treat concealed (+s/+p/+h) channels identically to missing channels
        // so probing `IRCX CLONES #parent` never reveals a concealed `#parentN`
        // by advancing `next_slot` past it.
        if (self.channelConcealedOrMissing(id, candidate, active_override)) {
            return .{
                .slot_number = n,
                .name = candidate,
                .reuse_existing = false,
                .parent_saturated = parent_saturated,
            };
        }
        if (self.world.channelHasExtFlag(candidate, .clone)) {
            const lim = self.world.channelLimit(candidate);
            const has_room = if (lim) |l| self.world.memberCount(candidate) < l else true;
            if (has_room) {
                return .{
                    .slot_number = n,
                    .name = candidate,
                    .reuse_existing = true,
                    .parent_saturated = parent_saturated,
                };
            }
        }
    }
    return null;
}

fn formatLimit(limit: ?u32, buf: []u8) []const u8 {
    const lim = limit orelse return "none";
    return std.fmt.bufPrint(buf, "{d}", .{lim}) catch "?";
}

/// `IRCX CLONES [#channel]` — lists visible `+d` cloneable parents & `+E`
/// clone children with occupancy & saturation %, skipping concealed `+h`/`+s`
/// channels via `self.channelConcealedOrMissing`.
pub fn handleClones(self: anytype, id: anytype, conn: anytype, params: []const []const u8) !void {
    const Server = @TypeOf(self.*);
    const active_override = Server.overrideActive(conn);

    if (params.len >= 1 and params[0].len != 0) {
        const target = params[0];
        if (self.channelConcealedOrMissing(id, target, active_override)) {
            try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{target}, "No such channel");
            return;
        }
        const cloneable = self.world.channelHasExtFlag(target, .cloneable);
        const is_clone = self.world.channelHasExtFlag(target, .clone);
        const role = detectCloneRole(cloneable, is_clone);
        const members = self.world.memberCount(target);
        const limit = self.world.channelLimit(target);
        const sat = saturationPct(members, limit);
        var lim_buf: [16]u8 = undefined;
        var line_buf: [512]u8 = undefined;

        const header = std.fmt.bufPrint(
            &line_buf,
            "IRCX CLONES {s} role={s} members={d} limit={s} saturation={d}%",
            .{ target, role.label(), members, formatLimit(limit, &lim_buf), sat },
        ) catch return;
        try self.noticeTo(conn, header);

        if (role == .cloneable_parent) {
            var child_count: usize = 0;
            var it = self.world.channelIterator();
            while (it.next()) |view| {
                if (!self.world.channelHasExtFlag(view.name, .clone)) continue;
                const slot = isCloneNameOf(target, view.name) orelse continue;
                if (self.channelConcealedOrMissing(id, view.name, active_override)) continue;
                const clim = self.world.channelLimit(view.name);
                const csat = saturationPct(view.members, clim);
                var clim_buf: [16]u8 = undefined;
                const cline = std.fmt.bufPrint(
                    &line_buf,
                    "  clone slot={d} channel={s} members={d} limit={s} saturation={d}%",
                    .{ slot, view.name, view.members, formatLimit(clim, &clim_buf), csat },
                ) catch continue;
                try self.noticeTo(conn, cline);
                child_count += 1;
            }
            var slot_buf: [160]u8 = undefined;
            if (planNextCloneSlotFromWorld(self, id, target, active_override, &slot_buf)) |plan| {
                const action: []const u8 = if (plan.reuse_existing) "reuse" else "create";
                const pline = std.fmt.bufPrint(
                    &line_buf,
                    "IRCX CLONES {s} visible_children={d} parent_full={s} next_slot={s} action={s}",
                    .{ target, child_count, if (plan.parent_saturated) "yes" else "no", plan.name, action },
                ) catch return;
                try self.noticeTo(conn, pline);
            } else {
                const pline = std.fmt.bufPrint(
                    &line_buf,
                    "IRCX CLONES {s} visible_children={d} next_slot=exhausted",
                    .{ target, child_count },
                ) catch return;
                try self.noticeTo(conn, pline);
            }
        }
        return;
    }

    var parents: usize = 0;
    var children: usize = 0;
    var listed: usize = 0;
    const max_rows: usize = 64;
    var it = self.world.channelIterator();
    while (it.next()) |view| {
        if (self.channelConcealedOrMissing(id, view.name, active_override)) continue;
        const cloneable = self.world.channelHasExtFlag(view.name, .cloneable);
        const is_clone = self.world.channelHasExtFlag(view.name, .clone);
        if (!cloneable and !is_clone) continue;
        const role = detectCloneRole(cloneable, is_clone);
        if (role == .cloneable_parent) parents += 1 else children += 1;
        if (listed >= max_rows) continue;

        const limit = self.world.channelLimit(view.name);
        const sat = saturationPct(view.members, limit);
        var lim_buf: [16]u8 = undefined;
        var line_buf: [512]u8 = undefined;
        if (role == .cloneable_parent) {
            var slot_buf: [160]u8 = undefined;
            if (planNextCloneSlotFromWorld(self, id, view.name, active_override, &slot_buf)) |plan| {
                const line = std.fmt.bufPrint(
                    &line_buf,
                    "IRCX CLONES {s} role={s} members={d} limit={s} saturation={d}% next_slot={s}({s})",
                    .{
                        view.name,
                        role.label(),
                        view.members,
                        formatLimit(limit, &lim_buf),
                        sat,
                        plan.name,
                        if (plan.reuse_existing) "reuse" else "create",
                    },
                ) catch continue;
                try self.noticeTo(conn, line);
            } else {
                const line = std.fmt.bufPrint(
                    &line_buf,
                    "IRCX CLONES {s} role={s} members={d} limit={s} saturation={d}% next_slot=exhausted",
                    .{ view.name, role.label(), view.members, formatLimit(limit, &lim_buf), sat },
                ) catch continue;
                try self.noticeTo(conn, line);
            }
        } else {
            const line = std.fmt.bufPrint(
                &line_buf,
                "IRCX CLONES {s} role={s} members={d} limit={s} saturation={d}%",
                .{ view.name, role.label(), view.members, formatLimit(limit, &lim_buf), sat },
            ) catch continue;
            try self.noticeTo(conn, line);
        }
        listed += 1;
    }

    var end_buf: [256]u8 = undefined;
    const end_line = std.fmt.bufPrint(
        &end_buf,
        "IRCX CLONES END listed={d} parents={d} children={d}",
        .{ listed, parents, children },
    ) catch return;
    try self.noticeTo(conn, end_line);
}

/// `IRCX AUDITORIUM <#channel>` — concealed-safe rank/visibility/whisper breakdown.
pub fn handleAuditorium(self: anytype, id: anytype, conn: anytype, params: []const []const u8) !void {
    if (params.len == 0 or params[0].len == 0) {
        try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"IRCX AUDITORIUM"}, "Usage: IRCX AUDITORIUM <#channel>");
        return;
    }
    const channel = params[0];
    const Server = @TypeOf(self.*);
    const active_override = Server.overrideActive(conn);
    if (self.channelConcealedOrMissing(id, channel, active_override)) {
        try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }

    const wid = self.worldIdOf(id);
    const caller_mm = self.world.memberModes(channel, wid);
    const caller_rank: CallerRank = if (caller_mm) |mm| callerRankFromMemberModes(mm) else .outsider;

    if (@hasDecl(Server, "rosterRefused")) {
        if (self.rosterRefused(channel) and !active_override and caller_rank == .outsider) {
            try self.failReply(conn, "IRCX", "MEMBERSHIP_SEALED", "Channel roster is sealed");
            return;
        }
    }

    var owner_count: usize = 0;
    var host_count: usize = 0;
    var voice_count: usize = 0;
    var regular_count: usize = 0;
    if (self.world.memberIterator(channel)) |it_init| {
        var it = it_init;
        while (it.next()) |member_wid| {
            const mm = self.world.memberModes(channel, member_wid.*) orelse continue;
            switch (callerRankFromMemberModes(mm)) {
                .owner => owner_count += 1,
                .host => host_count += 1,
                .voice => voice_count += 1,
                .member, .outsider => regular_count += 1,
            }
        }
    }

    const report = evaluateAuditorium(.{
        .auditorium_enabled = self.world.channelHasExtFlag(channel, .auditorium),
        .nowhisper_enabled = self.world.channelHasExtFlag(channel, .nowhisper),
        .caller_rank = caller_rank,
        .oper_override = active_override,
        .owner_count = owner_count,
        .host_count = host_count,
        .voice_count = voice_count,
        .regular_count = regular_count,
    });

    var buf: [512]u8 = undefined;
    const summary = std.fmt.bufPrint(
        &buf,
        "IRCX AUDITORIUM {s} active={s} nowhisper={s} caller_rank={s} override={s}",
        .{
            channel,
            if (report.auditorium_enabled) "yes" else "no",
            if (report.nowhisper_enabled) "yes" else "no",
            report.caller_rank.label(),
            if (active_override) "yes" else "no",
        },
    ) catch return;
    try self.noticeTo(conn, summary);

    const vis = std.fmt.bufPrint(
        &buf,
        "IRCX AUDITORIUM {s} hide_names={s} hide_who={s} hide_whisper={s} join_part_relay={s} visible_to_audience={s}",
        .{
            channel,
            if (report.regular_members_hidden_in_names) "yes" else "no",
            if (report.regular_members_hidden_in_who) "yes" else "no",
            if (report.regular_members_hidden_in_whisper) "yes" else "no",
            if (report.caller_receives_join_part) "yes" else "no",
            if (report.caller_visible_to_audience) "yes" else "no",
        },
    ) catch return;
    try self.noticeTo(conn, vis);

    const breakdown = std.fmt.bufPrint(
        &buf,
        "IRCX AUDITORIUM {s} total={d} speakers={d} (owners={d} hosts={d} voices={d}) audience={d} visible_to_you={d}",
        .{
            channel,
            report.total_members,
            report.speakers_count,
            owner_count,
            host_count,
            voice_count,
            report.audience_count,
            report.visible_to_caller_count,
        },
    ) catch return;
    try self.noticeTo(conn, breakdown);
}

/// `IRCX BLUEPRINT <LIST|PREVIEW> [name]` — lists or previews the 5 curated
/// IRCX room blueprints (`lounge`, `auditorium`, `support`, `e2ee-vault`, `clone-pool`).
pub fn handleBlueprint(self: anytype, conn: anytype, params: []const []const u8) !void {
    if (params.len == 0 or std.ascii.eqlIgnoreCase(params[0], "LIST")) {
        var buf: [512]u8 = undefined;
        for (blueprints) |bp| {
            const line = std.fmt.bufPrint(
                &buf,
                "IRCX BLUEPRINT {s} modes={s} modex=\"{s}\" :{s}",
                .{ bp.name, bp.create_modes, bp.modex_modes, bp.summary },
            ) catch continue;
            try self.noticeTo(conn, line);
        }
        try self.noticeTo(conn, "IRCX BLUEPRINT: use PREVIEW <name> to inspect CREATE, MODEX, PROP, and ACCESS recommendations");
        return;
    }

    if (std.ascii.eqlIgnoreCase(params[0], "PREVIEW")) {
        if (params.len < 2 or params[1].len == 0) {
            try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"IRCX BLUEPRINT"}, "Usage: IRCX BLUEPRINT PREVIEW <name>");
            return;
        }
        const bp = findBlueprint(params[1]) orelse {
            try self.failReply(conn, "IRCX", "UNKNOWN_BLUEPRINT", "Unknown IRCX blueprint (try IRCX BLUEPRINT LIST)");
            return;
        };
        var buf: [512]u8 = undefined;
        try self.noticeTo(conn, std.fmt.bufPrint(&buf, "IRCX BLUEPRINT {s} :{s}", .{ bp.name, bp.summary }) catch return);
        try self.noticeTo(conn, std.fmt.bufPrint(&buf, "  CREATE <#channel> {s}", .{bp.create_modes}) catch return);
        try self.noticeTo(conn, std.fmt.bufPrint(&buf, "  MODEX <#channel> {s}", .{bp.modex_modes}) catch return);
        try self.noticeTo(conn, std.fmt.bufPrint(&buf, "  PROP <#channel> {s}", .{bp.prop_hints}) catch return);
        try self.noticeTo(conn, std.fmt.bufPrint(&buf, "  ACCESS <#channel> {s}", .{bp.access_hints}) catch return);
        try self.noticeTo(conn, std.fmt.bufPrint(&buf, "  EVENT {s}", .{bp.event_hint}) catch return);
        return;
    }

    try self.noticeTo(conn, "Usage: IRCX BLUEPRINT <LIST|PREVIEW> [name]");
}

// ============================================================================
// Allocation-free unit tests
// ============================================================================

test "clone family detection, name matching, saturation, and slot planner" {
    try std.testing.expectEqual(CloneRole.standalone, detectCloneRole(false, false));
    try std.testing.expectEqual(CloneRole.cloneable_parent, detectCloneRole(true, false));
    try std.testing.expectEqual(CloneRole.clone_child, detectCloneRole(false, true));
    try std.testing.expectEqual(CloneRole.cloneable_parent, detectCloneRole(true, true));

    try std.testing.expectEqual(@as(?u32, 1), isCloneNameOf("#lobby", "#Lobby1"));
    try std.testing.expectEqual(@as(?u32, 42), isCloneNameOf("#lobby", "#lobby42"));
    try std.testing.expectEqual(@as(?u32, null), isCloneNameOf("#lobby", "#lobby"));
    try std.testing.expectEqual(@as(?u32, null), isCloneNameOf("#lobby", "#lobby0"));
    try std.testing.expectEqual(@as(?u32, null), isCloneNameOf("#lobby", "#lobby01"));
    try std.testing.expectEqual(@as(?u32, null), isCloneNameOf("#lobby", "#lobby1a"));
    try std.testing.expectEqual(@as(?u32, null), isCloneNameOf("#lobby", "#lobby1000"));

    try std.testing.expectEqual(@as(u8, 0), saturationPct(15, null));
    try std.testing.expectEqual(@as(u8, 0), saturationPct(0, 0));
    try std.testing.expectEqual(@as(u8, 100), saturationPct(3, 0));
    try std.testing.expectEqual(@as(u8, 50), saturationPct(5, 10));
    try std.testing.expectEqual(@as(u8, 100), saturationPct(12, 10));
    try std.testing.expectEqual(@as(u8, 100), saturationPct(std.math.maxInt(usize), 50));

    var buf: [128]u8 = undefined;
    const plan_fresh = planNextCloneSlot("#pool", 10, 10, &.{}, &buf).?;
    try std.testing.expectEqual(@as(u32, 1), plan_fresh.slot_number);
    try std.testing.expectEqualStrings("#pool1", plan_fresh.name);
    try std.testing.expect(!plan_fresh.reuse_existing);
    try std.testing.expect(plan_fresh.parent_saturated);

    // Slot 1 is full, slot 2 has room -> reuse slot 2.
    const children_reuse = [_]CloneSlotStatus{
        .{ .name = "#pool1", .members = 10, .limit = 10, .is_clone = true },
        .{ .name = "#POOL2", .members = 4, .limit = 10, .is_clone = true },
    };
    const plan_reuse = planNextCloneSlot("#pool", 10, 10, &children_reuse, &buf).?;
    try std.testing.expectEqual(@as(u32, 2), plan_reuse.slot_number);
    try std.testing.expectEqualStrings("#pool2", plan_reuse.name);
    try std.testing.expect(plan_reuse.reuse_existing);

    // Slot 1 is full, slot 2 is a non-clone collision -> create slot 3.
    const children_skip = [_]CloneSlotStatus{
        .{ .name = "#pool1", .members = 10, .limit = 10, .is_clone = true },
        .{ .name = "#pool2", .members = 1, .limit = null, .is_clone = false },
    };
    const plan_skip = planNextCloneSlot("#pool", 9, 10, &children_skip, &buf).?;
    try std.testing.expectEqual(@as(u32, 3), plan_skip.slot_number);
    try std.testing.expectEqualStrings("#pool3", plan_skip.name);
    try std.testing.expect(!plan_skip.reuse_existing);
    try std.testing.expect(!plan_skip.parent_saturated);
}

test "auditorium evaluator computes rank visibility and speaker/audience breakdown" {
    const member_report = evaluateAuditorium(.{
        .auditorium_enabled = true,
        .nowhisper_enabled = false,
        .caller_rank = .member,
        .owner_count = 1,
        .host_count = 2,
        .voice_count = 3,
        .regular_count = 20,
    });
    try std.testing.expect(member_report.regular_members_hidden_in_names);
    try std.testing.expect(member_report.regular_members_hidden_in_who);
    try std.testing.expect(member_report.regular_members_hidden_in_whisper);
    try std.testing.expect(!member_report.caller_receives_join_part);
    try std.testing.expect(!member_report.caller_visible_to_audience);
    try std.testing.expectEqual(@as(usize, 3), member_report.operators_count);
    try std.testing.expectEqual(@as(usize, 6), member_report.speakers_count);
    try std.testing.expectEqual(@as(usize, 20), member_report.audience_count);
    try std.testing.expectEqual(@as(usize, 26), member_report.total_members);
    // Regular member sees 3 operators + self = 4.
    try std.testing.expectEqual(@as(usize, 4), member_report.visible_to_caller_count);

    const voice_report = evaluateAuditorium(.{
        .auditorium_enabled = true,
        .nowhisper_enabled = true,
        .caller_rank = .voice,
        .owner_count = 1,
        .host_count = 1,
        .voice_count = 2,
        .regular_count = 10,
    });
    try std.testing.expect(!voice_report.regular_members_hidden_in_names);
    try std.testing.expect(!voice_report.regular_members_hidden_in_who);
    try std.testing.expect(voice_report.regular_members_hidden_in_whisper);
    try std.testing.expect(voice_report.caller_receives_join_part);
    try std.testing.expect(!voice_report.caller_visible_to_audience);
    try std.testing.expectEqual(@as(usize, 14), voice_report.visible_to_caller_count);

    const host_report = evaluateAuditorium(.{
        .auditorium_enabled = true,
        .caller_rank = .host,
        .owner_count = 1,
        .host_count = 1,
        .voice_count = 1,
        .regular_count = 5,
    });
    try std.testing.expect(!host_report.regular_members_hidden_in_names);
    try std.testing.expect(host_report.caller_visible_to_audience);
    try std.testing.expectEqual(@as(usize, 8), host_report.visible_to_caller_count);

    const outsider_report = evaluateAuditorium(.{
        .auditorium_enabled = true,
        .caller_rank = .outsider,
        .owner_count = 1,
        .host_count = 2,
        .voice_count = 1,
        .regular_count = 5,
    });
    try std.testing.expect(outsider_report.regular_members_hidden_in_names);
    try std.testing.expectEqual(@as(usize, 3), outsider_report.visible_to_caller_count);

    const override_report = evaluateAuditorium(.{
        .auditorium_enabled = true,
        .nowhisper_enabled = false,
        .caller_rank = .outsider,
        .oper_override = true,
        .owner_count = 1,
        .host_count = 1,
        .voice_count = 1,
        .regular_count = 5,
    });
    try std.testing.expect(!override_report.regular_members_hidden_in_names);
    try std.testing.expect(!override_report.regular_members_hidden_in_whisper);
    try std.testing.expectEqual(@as(usize, 8), override_report.visible_to_caller_count);
}

test "curated blueprints catalog contains all 5 unique entries" {
    const expected = [_][]const u8{ "lounge", "auditorium", "support", "e2ee-vault", "clone-pool" };
    try std.testing.expectEqual(expected.len, blueprints.len);
    for (expected) |name| {
        const bp = findBlueprint(name) orelse return error.TestUnexpectedResult;
        try std.testing.expect(bp.create_modes.len >= 2 and bp.create_modes[0] == '+');
        try std.testing.expect(bp.modex_modes.len != 0);
        try std.testing.expect(bp.prop_hints.len != 0);
        try std.testing.expect(bp.access_hints.len != 0);
    }
    try std.testing.expect(findBlueprint("E2EE-VAULT") != null);
    try std.testing.expect(findBlueprint("nonexistent") == null);
}

test "live handlers enforce concealment and emit bounded clone/auditorium/blueprint output" {
    const MockMemberModes = struct {
        founder: bool = false,
        owner: bool = false,
        op: bool = false,
        voice: bool = false,

        pub fn contains(self: @This(), mode: enum { founder, owner, op, voice }) bool {
            return switch (mode) {
                .founder => self.founder,
                .owner => self.owner,
                .op => self.op,
                .voice => self.voice,
            };
        }
    };

    const MockChannel = struct {
        name: []const u8,
        members: usize = 0,
        limit: ?u32 = null,
        cloneable: bool = false,
        is_clone: bool = false,
        auditorium: bool = false,
        nowhisper: bool = false,
        concealed: bool = false,
        caller_modes: ?MockMemberModes = null,
        member_ids: []const u64 = &.{},
        member_modes: []const MockMemberModes = &.{},
    };

    const MockWorld = struct {
        channels: []const MockChannel,

        const View = struct {
            name: []const u8,
            members: usize,
        };

        const ChanIter = struct {
            items: []const MockChannel,
            idx: usize = 0,
            pub fn next(self: *@This()) ?View {
                if (self.idx >= self.items.len) return null;
                const ch = self.items[self.idx];
                self.idx += 1;
                return .{ .name = ch.name, .members = ch.members };
            }
        };

        const MemIter = struct {
            ids: []const u64,
            idx: usize = 0,
            pub fn next(self: *@This()) ?*const u64 {
                if (self.idx >= self.ids.len) return null;
                const ptr = &self.ids[self.idx];
                self.idx += 1;
                return ptr;
            }
        };

        fn find(self: *const @This(), name: []const u8) ?MockChannel {
            for (self.channels) |ch| {
                if (std.ascii.eqlIgnoreCase(ch.name, name)) return ch;
            }
            return null;
        }

        pub fn channelExists(self: *const @This(), name: []const u8) bool {
            return self.find(name) != null;
        }
        pub fn channelHasExtFlag(self: *const @This(), name: []const u8, flag: enum { cloneable, clone, auditorium, nowhisper }) bool {
            const ch = self.find(name) orelse return false;
            return switch (flag) {
                .cloneable => ch.cloneable,
                .clone => ch.is_clone,
                .auditorium => ch.auditorium,
                .nowhisper => ch.nowhisper,
            };
        }
        pub fn channelLimit(self: *const @This(), name: []const u8) ?u32 {
            return (self.find(name) orelse return null).limit;
        }
        pub fn memberCount(self: *const @This(), name: []const u8) usize {
            return (self.find(name) orelse return 0).members;
        }
        pub fn memberModes(self: *const @This(), name: []const u8, wid: u64) ?MockMemberModes {
            const ch = self.find(name) orelse return null;
            for (ch.member_ids, 0..) |id, i| {
                if (id == wid) return ch.member_modes[i];
            }
            return ch.caller_modes;
        }
        pub fn memberIterator(self: *const @This(), name: []const u8) ?MemIter {
            const ch = self.find(name) orelse return null;
            return .{ .ids = ch.member_ids };
        }
        pub fn channelIterator(self: *const @This()) ChanIter {
            return .{ .items = self.channels };
        }
    };

    const MockConn = struct {
        override: bool = false,
        notice_buf: [4096]u8 = undefined,
        notice_len: usize = 0,
        last_numeric: ?u16 = null,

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
        fn reset(self: *@This()) void {
            self.notice_len = 0;
            self.last_numeric = null;
        }
    };

    const MockServer = struct {
        world: MockWorld,
        last_fail: ?[]const u8 = null,

        pub fn overrideActive(conn: *const MockConn) bool {
            return conn.override;
        }
        pub fn worldIdOf(_: *@This(), id: u64) u64 {
            return id;
        }
        pub fn channelConcealedOrMissing(self: *@This(), _: u64, name: []const u8, override_active: bool) bool {
            const ch = self.world.find(name) orelse return true;
            return ch.concealed and !override_active;
        }
        pub fn noticeTo(_: *@This(), conn: *MockConn, text: []const u8) !void {
            conn.appendNotice(text);
        }
        pub fn failReply(self: *@This(), _: *MockConn, _: []const u8, code: []const u8, _: []const u8) !void {
            self.last_fail = code;
        }
        pub fn replyNumeric(_: *@This(), conn: *MockConn, code: enum { ERR_NOSUCHCHANNEL, ERR_NEEDMOREPARAMS }, _: anytype, _: []const u8) !void {
            conn.last_numeric = switch (code) {
                .ERR_NOSUCHCHANNEL => 403,
                .ERR_NEEDMOREPARAMS => 461,
            };
        }
    };

    const aud_ids = [_]u64{ 1, 2, 3, 4 };
    const aud_modes = [_]MockMemberModes{
        .{ .owner = true },
        .{ .op = true },
        .{ .voice = true },
        .{},
    };
    const channels = [_]MockChannel{
        .{ .name = "#pool", .members = 10, .limit = 10, .cloneable = true },
        .{ .name = "#pool1", .members = 6, .limit = 10, .is_clone = true },
        .{ .name = "#pubpool", .members = 5, .limit = 5, .cloneable = true },
        .{ .name = "#pubpool1", .members = 2, .limit = 5, .is_clone = true, .concealed = true },
        .{ .name = "#secretpool", .members = 5, .limit = 5, .cloneable = true, .concealed = true },
        .{ .name = "#secretpool1", .members = 2, .limit = 5, .is_clone = true, .concealed = true },
        .{ .name = "#stage", .members = 4, .auditorium = true, .nowhisper = true, .member_ids = &aud_ids, .member_modes = &aud_modes },
        .{ .name = "#hidden-stage", .members = 2, .auditorium = true, .concealed = true },
    };
    var srv = MockServer{ .world = .{ .channels = &channels } };
    var conn = MockConn{};

    // CLONES list skips concealed #secretpool / #secretpool1.
    try handleClones(&srv, @as(u64, 99), &conn, &.{});
    try std.testing.expect(std.mem.indexOf(u8, conn.notices(), "#pool") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices(), "#pool1") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices(), "#secretpool") == null);

    // CLONES on concealed channel fails closed with 403.
    conn.reset();
    try handleClones(&srv, @as(u64, 99), &conn, &.{"#secretpool"});
    try std.testing.expectEqual(@as(?u16, 403), conn.last_numeric);
    try std.testing.expectEqual(@as(usize, 0), conn.notice_len);

    // CLONES on #pool lists #pool1 and plans reuse of #pool1.
    conn.reset();
    try handleClones(&srv, @as(u64, 99), &conn, &.{"#pool"});
    try std.testing.expect(std.mem.indexOf(u8, conn.notices(), "saturation=100%") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices(), "next_slot=#pool1 action=reuse") != null);

    // CLONES on #pool1 reports clone_child role.
    conn.reset();
    try handleClones(&srv, @as(u64, 99), &conn, &.{"#pool1"});
    try std.testing.expect(std.mem.indexOf(u8, conn.notices(), "role=clone_child members=6 limit=10 saturation=60%") != null);

    // Concealed #pubpool1 must not advance next_slot past #pubpool1 for outsiders.
    conn.reset();
    try handleClones(&srv, @as(u64, 99), &conn, &.{"#pubpool"});
    try std.testing.expect(std.mem.indexOf(u8, conn.notices(), "visible_children=0 parent_full=yes next_slot=#pubpool1 action=create") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices(), "#pubpool2") == null);

    // AUDITORIUM with missing channel returns 461; concealed returns 403.
    conn.reset();
    try handleAuditorium(&srv, @as(u64, 99), &conn, &.{});
    try std.testing.expectEqual(@as(?u16, 461), conn.last_numeric);
    conn.reset();
    try handleAuditorium(&srv, @as(u64, 99), &conn, &.{"#hidden-stage"});
    try std.testing.expectEqual(@as(?u16, 403), conn.last_numeric);

    // AUDITORIUM for regular member id=4 and voice speaker id=3 on #stage.
    conn.reset();
    try handleAuditorium(&srv, @as(u64, 4), &conn, &.{"#stage"});
    try std.testing.expect(std.mem.indexOf(u8, conn.notices(), "caller_rank=member") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices(), "hide_names=yes") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices(), "speakers=3 (owners=1 hosts=1 voices=1) audience=1 visible_to_you=3") != null);

    conn.reset();
    try handleAuditorium(&srv, @as(u64, 3), &conn, &.{"#stage"});
    try std.testing.expect(std.mem.indexOf(u8, conn.notices(), "caller_rank=voice") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices(), "hide_names=no") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices(), "visible_to_you=4") != null);

    // BLUEPRINT LIST + PREVIEW + missing/unknown.
    conn.reset();
    try handleBlueprint(&srv, &conn, &.{"LIST"});
    try std.testing.expect(std.mem.indexOf(u8, conn.notices(), "e2ee-vault") != null);
    conn.reset();
    try handleBlueprint(&srv, &conn, &.{ "PREVIEW", "auditorium" });
    try std.testing.expect(std.mem.indexOf(u8, conn.notices(), "CREATE <#channel> +ntmx") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices(), "+AUDITORIUM") != null);
    conn.reset();
    try handleBlueprint(&srv, &conn, &.{"PREVIEW"});
    try std.testing.expectEqual(@as(?u16, 461), conn.last_numeric);
    conn.reset();
    try handleBlueprint(&srv, &conn, &.{ "PREVIEW", "unknown" });
    try std.testing.expectEqualStrings("UNKNOWN_BLUEPRINT", srv.last_fail.?);
}
