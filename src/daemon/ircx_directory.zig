// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Extended IRCX v2 directory, capability/limit discovery, runtime stats,
//! room cards, and `MODEX` catalog/explain/preset helpers (`IRCX CAPS|LIMITS|
//! STATS|DIRECTORY|ROOM`, `MODEX CATALOG|EXPLAIN|PRESET`).
//!
//! Pure filter/preset/formatting logic is testable without live sockets.
//! Bare `IRCX` and `ISIRCX` `800 RPL_IRCX` behavior remains untouched; extended
//! subcommands emit redacted notices and fail closed (`ERR_NOSUCHCHANNEL` 403)
//! on concealed (`+s`/`+p`/`+h`) channels for non-members without override.

const std = @import("std");
const chanmode = @import("chanmode.zig");
const chanmode_ext = @import("../proto/chanmode_ext.zig");
const client_model = @import("client.zig");
const credential_redaction = @import("credential_redaction.zig");
const ircx = @import("../proto/ircx.zig");
const ircx_access_store = @import("../proto/ircx_access_store.zig");
const ircx_clone_manager = @import("ircx_clone_manager.zig");
const ircx_data_router = @import("ircx_data_router.zig");
const ircx_modex = @import("../proto/ircx_modex.zig");
const ircx_prop_store = @import("../proto/ircx_prop_store.zig");
const irc_line = @import("server/irc_line.zig");
const whisper = @import("../proto/whisper.zig");

pub const max_directory_results: usize = 64;
pub const max_listx_results: usize = 1024;
pub const max_data_payload_bytes: usize = 512;
pub const max_lag_seconds: u8 = 2;
const line_buf_bytes: usize = 512;

/// One named-mode preset bundle for `MODEX <#channel> PRESET <LIST|PREVIEW|APPLY> [name]`.
pub const ModexPreset = struct {
    name: []const u8,
    tokens: []const []const u8,
    summary: []const u8,
};

pub const modex_presets = [_]ModexPreset{
    .{
        .name = "open-community",
        .tokens = &.{ "+NOEXTERN", "+TOPICOP", "-MODERATED", "-INVITEONLY", "-SECRET", "-HIDDEN", "-PRIVATE", "-AUDITORIUM" },
        .summary = "Open public room; anyone may join and speak, ops control topic.",
    },
    .{
        .name = "auditorium-stage",
        .tokens = &.{ "+AUDITORIUM", "+MODERATED", "+TOPICOP", "+NOEXTERN", "+OPMODERATE" },
        .summary = "Stage auditorium; regular audience hidden, voiced/ops speak, muted speech goes to ops.",
    },
    .{
        .name = "moderated-desk",
        .tokens = &.{ "+MODERATED", "+NOEXTERN", "+TOPICOP", "+AUTHONLY", "+NOCOLOR" },
        .summary = "Authenticated moderated desk; accounts only, plain text, voiced/ops speak.",
    },
    .{
        .name = "private-vault",
        .tokens = &.{ "+SECRET", "+INVITEONLY", "+NOEXTERN", "+TOPICOP", "+AUTHONLY", "+NOWHISPER" },
        .summary = "Invite-only secret vault; concealed from LIST/DIRECTORY, accounts only, no whispers.",
    },
    .{
        .name = "lockdown",
        .tokens = &.{ "+SECRET", "+INVITEONLY", "+MODERATED", "+NOEXTERN", "+TOPICOP", "+NOWHISPER", "+NOCOMICDATA", "+NOBOT", "+DISFORWARD" },
        .summary = "Emergency lockdown; secret, invite-only, moderated, no bots/whispers/DATA/forwards.",
    },
};

pub fn findModexPreset(name: []const u8) ?ModexPreset {
    for (modex_presets) |preset| {
        if (std.ascii.eqlIgnoreCase(preset.name, name)) return preset;
    }
    return null;
}

/// Parsed filter specification for `IRCX DIRECTORY [filter...]`.
pub const DirectoryFilter = struct {
    lang: ?[]const u8 = null,
    min_members: ?usize = null,
    require_cloneable: bool = false,
    require_auditorium: bool = false,
    require_e2ee: bool = false,
    substring: ?[]const u8 = null,

    pub fn parse(args: []const []const u8) error{InvalidFilter}!DirectoryFilter {
        var filter = DirectoryFilter{};
        for (args) |tok| {
            if (tok.len == 0) continue;
            if (startsWithIgnoreCase(tok, "lang=")) {
                const v = tok[5..];
                if (v.len == 0) return error.InvalidFilter;
                filter.lang = v;
            } else if (startsWithIgnoreCase(tok, "min=")) {
                const v = tok[4..];
                filter.min_members = std.fmt.parseUnsigned(usize, v, 10) catch return error.InvalidFilter;
            } else if (std.ascii.eqlIgnoreCase(tok, "cloneable")) {
                filter.require_cloneable = true;
            } else if (std.ascii.eqlIgnoreCase(tok, "auditorium")) {
                filter.require_auditorium = true;
            } else if (std.ascii.eqlIgnoreCase(tok, "e2ee")) {
                filter.require_e2ee = true;
            } else {
                filter.substring = tok;
            }
        }
        return filter;
    }

    pub fn matches(self: DirectoryFilter, card: DirectoryCandidate) bool {
        if (self.lang) |want_lang| {
            if (!std.ascii.eqlIgnoreCase(card.language, want_lang)) return false;
        }
        if (self.min_members) |min_n| {
            if (card.members < min_n) return false;
        }
        if (self.require_cloneable and !card.cloneable) return false;
        if (self.require_auditorium and !card.auditorium) return false;
        if (self.require_e2ee and !card.e2ee_enabled) return false;
        if (self.substring) |needle| {
            if (!containsIgnoreCase(card.name, needle) and
                !containsIgnoreCase(card.subject, needle) and
                !containsIgnoreCase(card.topic, needle) and
                !containsIgnoreCase(card.language, needle))
            {
                return false;
            }
        }
        return true;
    }
};

pub const DirectoryCandidate = struct {
    name: []const u8,
    members: usize,
    language: []const u8,
    subject: []const u8,
    topic: []const u8,
    cloneable: bool,
    auditorium: bool,
    e2ee_enabled: bool,
};

fn startsWithIgnoreCase(haystack: []const u8, prefix: []const u8) bool {
    return haystack.len >= prefix.len and std.ascii.eqlIgnoreCase(haystack[0..prefix.len], prefix);
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (needle.len > haystack.len) return false;
    var i: usize = 0;
    while (i <= haystack.len - needle.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

fn isOverrideActive(conn: anytype) bool {
    return conn.session.hasUmode(.override) and conn.session.hasPriv(.oper_override);
}

fn emitRedactedNotice(self: anytype, conn: anytype, raw: []const u8) !void {
    var red_buf: [line_buf_bytes]u8 = undefined;
    const clean = credential_redaction.redactInto(raw, &red_buf);
    try self.noticeTo(conn, clean);
}

fn recordExtendedOp(self: anytype) void {
    const StatsType = switch (@typeInfo(@TypeOf(self.stats))) {
        .pointer => |p| p.child,
        else => @TypeOf(self.stats),
    };
    if (comptime @hasDecl(StatsType, "onIrcxExtendedOp")) {
        self.stats.onIrcxExtendedOp();
    }
}

fn extendedOpsCount(self: anytype) u64 {
    const StatsType = switch (@typeInfo(@TypeOf(self.stats))) {
        .pointer => |p| p.child,
        else => @TypeOf(self.stats),
    };
    if (comptime @hasField(StatsType, "ircx_extended_ops_total")) {
        return self.stats.ircx_extended_ops_total.load(.acquire);
    }
    return 0;
}

fn configFieldOrDefault(self: anytype, comptime field_name: []const u8, fallback: anytype) @TypeOf(fallback) {
    const CfgType = switch (@typeInfo(@TypeOf(self.config))) {
        .pointer => |p| p.child,
        else => @TypeOf(self.config),
    };
    if (comptime @hasField(CfgType, field_name)) {
        return @field(self.config, field_name);
    }
    return fallback;
}

fn collectModexNames(self: anytype, channel: []const u8, out: []u8) []const u8 {
    var flags_buf: [24]u8 = undefined;
    const base = self.world.channelModeString(channel, &flags_buf);
    var ext_buf: [32]u8 = undefined;
    const ext = chanmode_ext.renderModes(self.world.channelExtModes(channel), &ext_buf) catch ext_buf[0..0];

    const concealed_flag = self.world.channelHasFlag(channel, .secret) or
        self.world.isPrivate(channel) or
        self.world.isHidden(channel);

    var len: usize = 0;
    if (!concealed_flag) {
        const pub_tok = "PUBLIC";
        if (pub_tok.len <= out.len) {
            @memcpy(out[0..pub_tok.len], pub_tok);
            len = pub_tok.len;
        }
    }

    for ([_][]const u8{ base, ext }) |letters| {
        for (letters) |c| {
            if (c == '+' or c == '-') continue;
            const name: []const u8 = if (ircx_modex.letterToName(c)) |modex_name|
                modex_name
            else |_| if (chanmode.specFromLetter(c)) |spec|
                spec.name
            else
                continue;
            const need = name.len + @as(usize, if (len == 0) 0 else 1);
            if (len + need > out.len) break;
            if (len != 0) {
                out[len] = ' ';
                len += 1;
            }
            @memcpy(out[len .. len + name.len], name);
            len += name.len;
        }
    }
    if (len == 0) return "none";
    return out[0..len];
}

fn explainModeLetter(c: u8) []const u8 {
    return switch (c) {
        'p' => "PRIVATE: hidden from non-member WHOIS",
        'h' => "HIDDEN: concealed from LIST/LISTX/DIRECTORY for non-members",
        's' => "SECRET: concealed from LIST/LISTX/DIRECTORY/WHOIS/NAMES for non-members",
        'm' => "MODERATED: only operators and voiced (+v) members may speak",
        't' => "TOPICOP: only channel operators may change topic",
        'i' => "INVITEONLY: invite or +I exception required to join",
        'n' => "NOEXTERN: external non-members cannot message channel",
        'u' => "KNOCK: members-only room accepts KNOCK requests",
        'a' => "AUTHONLY: authenticated services account required to join",
        'f' => "NOFORMAT: strips mIRC color/formatting codes (MODE +f forwards)",
        'd' => "CLONEABLE: parent template room supporting CREATE ... <source> clones",
        'E' => "CLONE: oper-marked clone room instance",
        'r' => "REGISTERED: oper-marked registered channel",
        'z' => "SERVICE: oper-marked service channel",
        'x' => "AUDITORIUM: regular members hidden from non-op/non-voice NAMES/WHO/WHISPER",
        'w' => "NOWHISPER: channel WHISPER disabled (923 ERR_NOWHISPER)",
        'U' => "OPMODERATE: blocked +m speech redirected to channel operators",
        'V' => "NOCOMICDATA: non-op DATA/REQUEST/REPLY refused (531 ERR_NOCOMICDATA)",
        'F' => "FREETARGET: anyone may set this channel as a +f forward target",
        'D' => "DISFORWARD: refuses incoming +f channel forwards",
        'c' => "NOCOLOR: strips/blocks IRC color control codes",
        'B' => "NOBOT: blocks bot-tagged clients from joining/speaking",
        'K' => "FOUNDERKICK: blocks kicks against channel founder",
        'C' => "no-ctcp: blocks non-op CTCP except ACTION",
        'T' => "no-notice: blocks non-op channel NOTICE",
        'N' => "no-nick: blocks non-op nick changes while joined",
        'g' => "free-invite: any member may INVITE while +i",
        'S' => "tls-only: requires TLS connection to join",
        'M' => "moderate-unregistered: requires account or +v to speak",
        'W' => "news-wire: enables in-channel news fantasy bot",
        'O' => "oper-only: only IRC operators may join",
        'A' => "admin-only: only server admins may join",
        else => "extended channel flag",
    };
}

/// Extended IRCX dispatcher for `IRCX <subcommand> [args...]`.
/// Bare `IRCX` and `ISIRCX` (`800 RPL_IRCX`) stay untouched in `ircx_cmd.zig`.
pub fn handleIrcxExtended(
    self: anytype,
    id: client_model.ClientId,
    conn: anytype,
    parsed: *const irc_line.LineView,
) !void {
    const params = parsed.paramSlice();
    if (params.len == 0) return;

    recordExtendedOp(self);
    const sub = params[0];
    const args = params[1..];

    if (std.ascii.eqlIgnoreCase(sub, "CAPS")) {
        try handleCaps(self, conn);
    } else if (std.ascii.eqlIgnoreCase(sub, "LIMITS")) {
        try handleLimits(self, conn);
    } else if (std.ascii.eqlIgnoreCase(sub, "STATS")) {
        try handleStats(self, conn);
    } else if (std.ascii.eqlIgnoreCase(sub, "DIRECTORY")) {
        try handleDirectory(self, id, conn, args);
    } else if (std.ascii.eqlIgnoreCase(sub, "ROOM")) {
        try handleRoom(self, id, conn, args);
    } else if (std.ascii.eqlIgnoreCase(sub, "DATA-POLICY")) {
        try ircx_data_router.handleDataPolicy(self, id, conn, args);
    } else if (std.ascii.eqlIgnoreCase(sub, "TAGS")) {
        try ircx_data_router.handleTags(self, conn, args);
    } else if (std.ascii.eqlIgnoreCase(sub, "INSPECT")) {
        try ircx_data_router.handleInspect(self, id, conn, args);
    } else if (std.ascii.eqlIgnoreCase(sub, "CLONES")) {
        try ircx_clone_manager.handleClones(self, id, conn, args);
    } else if (std.ascii.eqlIgnoreCase(sub, "AUDITORIUM")) {
        try ircx_clone_manager.handleAuditorium(self, id, conn, args);
    } else if (std.ascii.eqlIgnoreCase(sub, "BLUEPRINT")) {
        try ircx_clone_manager.handleBlueprint(self, conn, args);
    } else {
        try self.replyNumeric(conn, .ERR_BADCOMMAND, &.{sub}, "Unknown IRCX subcommand (try IRCX CAPS)");
    }
}

/// `IRCX CAPS` — report full Onyx IRCX v2 capability matrix.
pub fn handleCaps(self: anytype, conn: anytype) !void {
    try self.noticeTo(conn, "IRCX CAPS version=onyx-ircx-v2 core=ACCESS,PROP,MODEX,LISTX,DATA,REQUEST,REPLY,WHISPER,EVENT,CREATE,CLONE,AUDITORIUM,HIDDEN,SACCESS,AUTH,OID");
    try self.noticeTo(conn, "IRCX CAPS extended=CAPS,LIMITS,STATS,DIRECTORY,ROOM,DATA-POLICY,TAGS,INSPECT,CLONES,AUDITORIUM,BLUEPRINT");
    try self.noticeTo(conn, "IRCX CAPS verbs=MODEX(CATALOG|EXPLAIN|PRESET),ACCESS(CHECK|AUDIT|TEMPLATE|EXPORT),SACCESS(AUDIT),PROP(SCHEMA|AUDIT|TEMPLATE|DIFF),EVENT(CATALOG|PRESET|SUMMARY)");
}

/// `IRCX LIMITS` — report live configured IRCX limits.
pub fn handleLimits(self: anytype, conn: anytype) !void {
    const modes_per_line: u32 = configFieldOrDefault(self, "modes_per_line", @as(u32, 4));
    const maxlist: u32 = configFieldOrDefault(self, "maxlist", @as(u32, 100));
    const chanlimit: u32 = configFieldOrDefault(self, "chanlimit", @as(u32, 50));
    const keylen: u32 = configFieldOrDefault(self, "keylen", @as(u32, 64));
    const topiclen: u32 = configFieldOrDefault(self, "topiclen", @as(u32, 390));

    var buf: [line_buf_bytes]u8 = undefined;
    const line1 = std.fmt.bufPrint(
        &buf,
        "IRCX LIMITS MAXPROP={d} MAXACCESS={d} MAXMODEX={d} MAXLISTX={d} MAXDATA={d} MAXWHISPER={d} MAXLAG={d}",
        .{
            ircx.MAX_PROP_VALUE,
            ircx.MAX_ACCESS_MASK,
            ircx_modex.DEFAULT_MAX_CHANGES,
            max_listx_results,
            max_data_payload_bytes,
            whisper.DEFAULT_MAX_RECIPIENTS,
            max_lag_seconds,
        },
    ) catch return;
    try self.noticeTo(conn, line1);

    const line2 = std.fmt.bufPrint(
        &buf,
        "IRCX LIMITS props_per_entity={d} access_entries={d} modes_per_line={d} maxlist={d} chanlimit={d} keylen={d} topiclen={d}",
        .{
            ircx_prop_store.default_max_props_per_entity,
            256,
            modes_per_line,
            maxlist,
            chanlimit,
            keylen,
            topiclen,
        },
    ) catch return;
    try self.noticeTo(conn, line2);
}

/// `IRCX STATS` — oper-only live IRCX runtime counters.
pub fn handleStats(self: anytype, conn: anytype) !void {
    if (!conn.session.isOper()) {
        try self.replyNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission Denied- You're not an IRC operator");
        return;
    }

    var ircx_conns: usize = 0;
    var total_conns: usize = 0;
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied) continue;
            total_conns += 1;
            if (slot.value.ircx) ircx_conns += 1;
        }
    }

    var total_channels: usize = 0;
    var auditorium_count: usize = 0;
    var hidden_count: usize = 0;
    var secret_count: usize = 0;
    var private_count: usize = 0;
    var cloneable_count: usize = 0;
    var clone_count: usize = 0;
    var nowhisper_count: usize = 0;
    var nocomicdata_count: usize = 0;

    var it = self.world.channelIterator();
    while (it.next()) |v| {
        total_channels += 1;
        if (v.hidden) hidden_count += 1;
        if (v.secret) secret_count += 1;
        if (self.world.isPrivate(v.name)) private_count += 1;
        if (self.world.channelHasExtFlag(v.name, .auditorium)) auditorium_count += 1;
        if (self.world.channelHasExtFlag(v.name, .cloneable)) cloneable_count += 1;
        if (self.world.channelHasExtFlag(v.name, .clone)) clone_count += 1;
        if (self.world.channelHasExtFlag(v.name, .nowhisper)) nowhisper_count += 1;
        if (self.world.channelHasExtFlag(v.name, .nocomicdata)) nocomicdata_count += 1;
    }

    const ext_ops = extendedOpsCount(self);
    var buf: [line_buf_bytes]u8 = undefined;
    const line1 = std.fmt.bufPrint(
        &buf,
        "IRCX STATS ircx_conns={d} total_conns={d} channels={d} extended_ops={d}",
        .{ ircx_conns, total_conns, total_channels, ext_ops },
    ) catch return;
    try self.noticeTo(conn, line1);

    const line2 = std.fmt.bufPrint(
        &buf,
        "IRCX STATS auditorium={d} hidden={d} secret={d} private={d} cloneable={d} clone={d} nowhisper={d} nocomicdata={d}",
        .{
            auditorium_count,
            hidden_count,
            secret_count,
            private_count,
            cloneable_count,
            clone_count,
            nowhisper_count,
            nocomicdata_count,
        },
    ) catch return;
    try self.noticeTo(conn, line2);
}

/// `IRCX DIRECTORY [filter...]` — bounded visibility-safe public room card index.
/// Strictly skips concealed (`.secret`/`.private`/`.hidden`) channels unless the
/// requester is a member or holds active oper override.
pub fn handleDirectory(
    self: anytype,
    id: client_model.ClientId,
    conn: anytype,
    args: []const []const u8,
) !void {
    const filter = DirectoryFilter.parse(args) catch {
        try self.replyNumeric(conn, .ERR_BADVALUE, &.{"IRCX"}, "Invalid DIRECTORY filter (use lang=<tag>, min=<n>, cloneable, auditorium, e2ee, or substring)");
        return;
    };

    const override_active = isOverrideActive(conn);
    var it = self.world.channelIterator();
    var matched_total: usize = 0;
    var shown: usize = 0;
    var truncated = false;

    while (it.next()) |v| {
        if (self.channelConcealedOrMissing(id, v.name, override_active)) continue;
        // Defense-in-depth: never list .secret or .hidden unless member or active override.
        if ((v.secret or v.hidden) and !override_active and !self.world.isMember(v.name, self.worldIdOf(id))) continue;

        const entity = ircx_prop_store.Entity{ .kind = .channel, .id = v.name };
        const language: []const u8 = if (self.props.getProp(entity, "LANGUAGE")) |ev| ev.value else |_| "";
        const subject: []const u8 = if (self.props.getProp(entity, "SUBJECT")) |ev| ev.value else |_| "";
        const cloneable = self.world.channelHasExtFlag(v.name, .cloneable);
        const auditorium_on = self.world.channelHasExtFlag(v.name, .auditorium);
        const e2ee = self.channelEncryptionPolicy(v.name);

        const card = DirectoryCandidate{
            .name = v.name,
            .members = v.members,
            .language = language,
            .subject = subject,
            .topic = v.topic,
            .cloneable = cloneable,
            .auditorium = auditorium_on,
            .e2ee_enabled = e2ee != .off,
        };
        if (!filter.matches(card)) continue;

        matched_total += 1;
        if (shown >= max_directory_results) {
            truncated = true;
            continue;
        }
        shown += 1;

        const vis: []const u8 = if (v.secret)
            "secret"
        else if (v.hidden)
            "hidden"
        else if (self.world.isPrivate(v.name))
            "private"
        else
            "public";

        const label_text: []const u8 = if (subject.len != 0) subject else if (v.topic.len != 0) v.topic else "-";
        var buf: [line_buf_bytes]u8 = undefined;
        const line = std.fmt.bufPrint(
            &buf,
            "IRCX DIRECTORY room={s} members={d} vis={s} lang={s} cloneable={} auditorium={} e2ee={s} :{s}",
            .{
                v.name,
                v.members,
                vis,
                if (language.len != 0) language else "-",
                cloneable,
                auditorium_on,
                @tagName(e2ee),
                label_text,
            },
        ) catch continue;
        try emitRedactedNotice(self, conn, line);
    }

    var footer_buf: [line_buf_bytes]u8 = undefined;
    const footer = std.fmt.bufPrint(
        &footer_buf,
        "IRCX DIRECTORY end shown={d} matched={d} truncated={}",
        .{ shown, matched_total, truncated },
    ) catch return;
    try emitRedactedNotice(self, conn, footer);
}

/// `IRCX ROOM <#channel>` — structured IRCX room card for one visible channel.
/// Concealed channels fail closed with `ERR_NOSUCHCHANNEL` (403), and secret keys
/// (`*KEY` / `+k`) are never disclosed.
pub fn handleRoom(
    self: anytype,
    id: client_model.ClientId,
    conn: anytype,
    args: []const []const u8,
) !void {
    if (args.len == 0 or args[0].len == 0) {
        try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"IRCX"}, "Usage: IRCX ROOM <#channel>");
        return;
    }
    const channel = args[0];
    if (self.channelConcealedOrMissing(id, channel, isOverrideActive(conn))) {
        try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }

    var oid_buf: [16]u8 = undefined;
    const oid_text: []const u8 = if (self.world.channelOid(channel)) |oid|
        (if (oid != 0) (std.fmt.bufPrint(&oid_buf, "0{x:0>8}", .{oid}) catch "none") else "none")
    else
        "none";

    const vis: []const u8 = if (self.world.channelHasFlag(channel, .secret))
        "secret"
    else if (self.world.isHidden(channel))
        "hidden"
    else if (self.world.isPrivate(channel))
        "private"
    else
        "public";

    const members = self.world.memberCount(channel);
    const limit = self.world.channelLimit(channel);
    const cloneable = self.world.channelHasExtFlag(channel, .cloneable);
    const is_clone = self.world.channelHasExtFlag(channel, .clone);
    const clone_status: []const u8 = if (cloneable and is_clone)
        "cloneable+clone"
    else if (cloneable)
        "cloneable"
    else if (is_clone)
        "clone"
    else
        "standalone";

    const entity = ircx_prop_store.Entity{ .kind = .channel, .id = channel };
    const language: []const u8 = if (self.props.getProp(entity, "LANGUAGE")) |ev| (if (ev.value.len != 0) ev.value else "-") else |_| "-";
    const subject: []const u8 = if (self.props.getProp(entity, "SUBJECT")) |ev| (if (ev.value.len != 0) ev.value else "-") else |_| "-";

    var modex_buf: [256]u8 = undefined;
    const modex_names = collectModexNames(self, channel, &modex_buf);

    const e2ee = self.channelEncryptionPolicy(channel);
    const hist = self.channelHistoryPolicy(channel);
    const ai = self.channelAiPolicy(channel);
    const sealed = self.channelMembershipVisibility(channel);
    const has_key = self.world.channelKey(channel) != null;

    var buf: [line_buf_bytes]u8 = undefined;
    const line1 = std.fmt.bufPrint(
        &buf,
        "IRCX ROOM channel={s} oid={s} visibility={s} members={d} limit={d} clone={s} lang={s} subject={s}",
        .{ channel, oid_text, vis, members, limit orelse 0, clone_status, language, subject },
    ) catch return;
    try emitRedactedNotice(self, conn, line1);

    const line2 = std.fmt.bufPrint(
        &buf,
        "IRCX ROOM channel={s} modex={s}",
        .{ channel, modex_names },
    ) catch return;
    try emitRedactedNotice(self, conn, line2);

    const line3 = std.fmt.bufPrint(
        &buf,
        "IRCX ROOM channel={s} security e2ee={s} hist={s} ai={s} roster={s} tls_only={} authonly={} key_set={} nowhisper={} nocomicdata={} auditorium={}",
        .{
            channel,
            @tagName(e2ee),
            @tagName(hist),
            @tagName(ai),
            @tagName(sealed),
            self.world.channelHasFlag(channel, .tls_only),
            self.world.channelHasExtFlag(channel, .authonly),
            has_key,
            self.world.channelHasExtFlag(channel, .nowhisper),
            self.world.channelHasExtFlag(channel, .nocomicdata),
            self.world.channelHasExtFlag(channel, .auditorium),
        },
    ) catch return;
    try emitRedactedNotice(self, conn, line3);
}

/// Extended `MODEX` handler callable from `ircx_cmd.zig`:
/// - `MODEX CATALOG`
/// - `MODEX <#channel> EXPLAIN`
/// - `MODEX <#channel> PRESET <LIST|PREVIEW|APPLY> [name]`
/// - `MODEX PRESET <LIST|PREVIEW> [name]`
/// Returns `true` if handled, `false` to fall through to normal `MODEX`.
pub fn handleModexExtended(
    self: anytype,
    id: client_model.ClientId,
    conn: anytype,
    params: []const []const u8,
) !bool {
    if (params.len == 0) return false;

    if (std.ascii.eqlIgnoreCase(params[0], "CATALOG")) {
        for (ircx_modex.mode_table) |spec| {
            var letter_buf: [2]u8 = .{ '-', 0 };
            const letter_str: []const u8 = if (spec.letter) |l| blk: {
                letter_buf[0] = l;
                break :blk letter_buf[0..1];
            } else "-";
            var prefix_buf: [2]u8 = .{ '-', 0 };
            const prefix_str: []const u8 = if (spec.status_prefix) |p| blk: {
                prefix_buf[0] = p;
                break :blk prefix_buf[0..1];
            } else "-";
            var buf: [line_buf_bytes]u8 = undefined;
            const line = std.fmt.bufPrint(
                &buf,
                "MODEX CATALOG name={s} letter={s} kind={s} oper_only={} prefix={s}",
                .{ spec.name, letter_str, @tagName(spec.kind), spec.requires_oper, prefix_str },
            ) catch continue;
            try self.noticeTo(conn, line);
        }
        return true;
    }

    if (std.ascii.eqlIgnoreCase(params[0], "PRESET")) {
        try handleModexPreset(self, id, conn, null, params[1..]);
        return true;
    }

    if (params.len >= 2 and std.ascii.eqlIgnoreCase(params[1], "EXPLAIN")) {
        const channel = params[0];
        if (self.channelConcealedOrMissing(id, channel, isOverrideActive(conn))) {
            try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
            return true;
        }
        var flags_buf: [24]u8 = undefined;
        const base = self.world.channelModeString(channel, &flags_buf);
        var ext_buf: [32]u8 = undefined;
        const ext = chanmode_ext.renderModes(self.world.channelExtModes(channel), &ext_buf) catch ext_buf[0..0];

        var modex_buf: [256]u8 = undefined;
        const modex_names = collectModexNames(self, channel, &modex_buf);
        const has_key = self.world.channelKey(channel) != null;
        const limit = self.world.channelLimit(channel);

        var buf: [line_buf_bytes]u8 = undefined;
        const summary = std.fmt.bufPrint(
            &buf,
            "MODEX EXPLAIN channel={s} active={s} key_set={} limit={d}",
            .{ channel, modex_names, has_key, limit orelse 0 },
        ) catch return true;
        try emitRedactedNotice(self, conn, summary);

        if (!self.world.channelHasFlag(channel, .secret) and
            !self.world.isPrivate(channel) and
            !self.world.isHidden(channel))
        {
            try emitRedactedNotice(self, conn, "MODEX EXPLAIN mode=PUBLIC :channel is publicly visible in LIST/LISTX/DIRECTORY");
        }
        for ([_][]const u8{ base, ext }) |letters| {
            for (letters) |c| {
                if (c == '+' or c == '-') continue;
                const desc = explainModeLetter(c);
                const line = std.fmt.bufPrint(&buf, "MODEX EXPLAIN +{c} :{s}", .{ c, desc }) catch continue;
                try emitRedactedNotice(self, conn, line);
            }
        }
        return true;
    }

    if (params.len >= 2 and std.ascii.eqlIgnoreCase(params[1], "PRESET")) {
        try handleModexPreset(self, id, conn, params[0], params[2..]);
        return true;
    }

    return false;
}

fn presetModesApplied(self: anytype, channel: []const u8, synth_params: []const []const u8) bool {
    var changes_buf: [ircx_modex.DEFAULT_MAX_CHANGES]ircx_modex.ModeChange = undefined;
    const req = ircx_modex.parseParams(synth_params, &changes_buf) catch return false;
    var flags_buf: [24]u8 = undefined;
    const base = self.world.channelModeString(channel, &flags_buf);
    var ext_buf: [32]u8 = undefined;
    const ext = chanmode_ext.renderModes(self.world.channelExtModes(channel), &ext_buf) catch ext_buf[0..0];
    for (req.changes) |chg| {
        const letter = chg.letter orelse continue;
        const present = (std.mem.indexOfScalar(u8, base, letter) != null) or
            (std.mem.indexOfScalar(u8, ext, letter) != null);
        const want = chg.op == .add;
        if (present != want) return false;
    }
    return true;
}

fn handleModexPreset(
    self: anytype,
    id: client_model.ClientId,
    conn: anytype,
    channel_opt: ?[]const u8,
    args: []const []const u8,
) !void {
    const action = if (args.len >= 1 and args[0].len != 0) args[0] else "LIST";
    if (std.ascii.eqlIgnoreCase(action, "LIST")) {
        for (modex_presets) |preset| {
            var tok_buf: [256]u8 = undefined;
            const tok_list = joinTokens(preset.tokens, &tok_buf);
            var buf: [line_buf_bytes]u8 = undefined;
            const line = std.fmt.bufPrint(
                &buf,
                "MODEX PRESET name={s} modes={s} :{s}",
                .{ preset.name, tok_list, preset.summary },
            ) catch continue;
            try self.noticeTo(conn, line);
        }
        return;
    }

    if (std.ascii.eqlIgnoreCase(action, "PREVIEW")) {
        if (args.len < 2 or args[1].len == 0) {
            try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"MODEX"}, "Usage: MODEX <#channel> PRESET PREVIEW <name>");
            return;
        }
        const preset = findModexPreset(args[1]) orelse {
            try self.failReply(conn, "MODEX", "UNKNOWN_PRESET", "Unknown MODEX preset (try MODEX PRESET LIST)");
            return;
        };
        var tok_buf: [256]u8 = undefined;
        const tok_list = joinTokens(preset.tokens, &tok_buf);
        var buf: [line_buf_bytes]u8 = undefined;
        const line = std.fmt.bufPrint(
            &buf,
            "MODEX PRESET PREVIEW name={s} modes={s} :{s}",
            .{ preset.name, tok_list, preset.summary },
        ) catch return;
        try self.noticeTo(conn, line);
        return;
    }

    if (std.ascii.eqlIgnoreCase(action, "APPLY")) {
        const channel = channel_opt orelse {
            try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"MODEX"}, "Usage: MODEX <#channel> PRESET APPLY <name>");
            return;
        };
        if (args.len < 2 or args[1].len == 0) {
            try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"MODEX"}, "Usage: MODEX <#channel> PRESET APPLY <name>");
            return;
        }
        const preset = findModexPreset(args[1]) orelse {
            try self.failReply(conn, "MODEX", "UNKNOWN_PRESET", "Unknown MODEX preset (try MODEX PRESET LIST)");
            return;
        };
        const active_override = isOverrideActive(conn);
        if (self.channelConcealedOrMissing(id, channel, active_override)) {
            try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
            return;
        }
        const setter_opt = self.world.memberModes(channel, self.worldIdOf(id));
        if (setter_opt == null and !active_override) {
            try self.replyNumeric(conn, .ERR_NOTONCHANNEL, &.{channel}, "You're not on that channel");
            return;
        }
        const setter = setter_opt orelse chanmode.MemberModes.empty();
        if (!setter.isOperator() and !active_override) {
            try self.replyNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "You're not channel operator");
            return;
        }

        var synth = irc_line.LineView{ .raw = "", .command = "MODEX" };
        synth.params[0] = channel;
        synth.param_count = 1;
        for (preset.tokens) |tok| {
            if (synth.param_count >= synth.params.len) break;
            synth.params[synth.param_count] = tok;
            synth.param_count += 1;
        }
        try self.handleModex(id, conn, &synth);
        if (!presetModesApplied(self, channel, synth.paramSlice())) return;

        var buf: [line_buf_bytes]u8 = undefined;
        const line = std.fmt.bufPrint(
            &buf,
            "MODEX PRESET APPLIED channel={s} preset={s}",
            .{ channel, preset.name },
        ) catch return;
        try self.noticeTo(conn, line);
        return;
    }

    try self.replyNumeric(conn, .ERR_BADCOMMAND, &.{"MODEX"}, "Usage: MODEX <#channel> PRESET <LIST|PREVIEW|APPLY> [name]");
}

fn joinTokens(tokens: []const []const u8, out: []u8) []const u8 {
    var len: usize = 0;
    for (tokens) |tok| {
        const need = tok.len + @as(usize, if (len == 0) 0 else 1);
        if (len + need > out.len) break;
        if (len != 0) {
            out[len] = ' ';
            len += 1;
        }
        @memcpy(out[len .. len + tok.len], tok);
        len += tok.len;
    }
    return out[0..len];
}

// ============================================================================
// Unit tests (Debug & ReleaseSafe standalone)
// ============================================================================

test "ircx_directory: DirectoryFilter parses and matches lang, min, cloneable, auditorium, e2ee, and substring" {
    const f_lang = try DirectoryFilter.parse(&.{"lang=en"});
    const f_min = try DirectoryFilter.parse(&.{"min=5"});
    const f_combo = try DirectoryFilter.parse(&.{ "cloneable", "auditorium", "e2ee", "lobby" });

    const c1 = DirectoryCandidate{
        .name = "#lobby-en",
        .members = 8,
        .language = "EN",
        .subject = "General Lounge",
        .topic = "Welcome",
        .cloneable = true,
        .auditorium = true,
        .e2ee_enabled = true,
    };
    const c2 = DirectoryCandidate{
        .name = "#quiet-fr",
        .members = 2,
        .language = "fr",
        .subject = "Cafe",
        .topic = "Bonjour",
        .cloneable = false,
        .auditorium = false,
        .e2ee_enabled = false,
    };

    try std.testing.expect(f_lang.matches(c1));
    try std.testing.expect(!f_lang.matches(c2));
    try std.testing.expect(f_min.matches(c1));
    try std.testing.expect(!f_min.matches(c2));
    try std.testing.expect(f_combo.matches(c1));
    try std.testing.expect(!f_combo.matches(c2));
    try std.testing.expectError(error.InvalidFilter, DirectoryFilter.parse(&.{"min=abc"}));
    try std.testing.expectError(error.InvalidFilter, DirectoryFilter.parse(&.{"lang="}));
}

test "ircx_directory: all 5 MODEX presets have unique names and valid ircx_modex tokens" {
    try std.testing.expectEqual(@as(usize, 5), modex_presets.len);
    for (modex_presets, 0..) |preset, i| {
        try std.testing.expect(preset.name.len != 0);
        try std.testing.expect(preset.tokens.len >= 2);
        try std.testing.expect(preset.tokens.len + 1 <= irc_line.MAXPARA);
        var params_buf: [irc_line.MAXPARA][]const u8 = undefined;
        params_buf[0] = "#test";
        for (preset.tokens, 0..) |tok, ti| {
            params_buf[ti + 1] = tok;
        }
        var changes_buf: [ircx_modex.DEFAULT_MAX_CHANGES]ircx_modex.ModeChange = undefined;
        const req = try ircx_modex.parseParams(params_buf[0 .. preset.tokens.len + 1], &changes_buf);
        try std.testing.expectEqual(preset.tokens.len, req.changes.len);
        for (modex_presets[i + 1 ..]) |other| {
            try std.testing.expect(!std.ascii.eqlIgnoreCase(preset.name, other.name));
        }
    }
    try std.testing.expect(findModexPreset("AUDITORIUM-STAGE") != null);
    try std.testing.expect(findModexPreset("unknown") == null);
}

test "ircx_directory: handleIrcxExtended routes all subcommands and enforces oper and concealment gates" {
    const alloc = std.testing.allocator;
    const MockSession = struct {
        nick: []const u8 = "alice",
        oper: bool = false,
        override_umode: bool = false,
        override_priv: bool = false,

        pub fn isOper(self: *const @This()) bool {
            return self.oper;
        }
        pub fn displayName(self: *const @This()) []const u8 {
            return self.nick;
        }
        pub fn hasUmode(self: *const @This(), mode: anytype) bool {
            return self.override_umode and mode == .override;
        }
        pub fn hasPriv(self: *const @This(), priv: anytype) bool {
            return self.override_priv and priv == .oper_override;
        }
    };
    const MockConn = struct {
        session: MockSession = .{},
        ircx: bool = true,
        notices: std.ArrayListUnmanaged(u8) = .empty,
        numerics: std.ArrayListUnmanaged(u16) = .empty,

        pub fn deinit(self: *@This(), a: std.mem.Allocator) void {
            self.notices.deinit(a);
            self.numerics.deinit(a);
        }
    };
    const MockStats = struct {
        ircx_extended_ops_total: std.atomic.Value(u64) = .init(0),
        pub fn onIrcxExtendedOp(self: *@This()) void {
            _ = self.ircx_extended_ops_total.fetchAdd(1, .monotonic);
        }
    };
    const MockWorld = struct {
        pub const View = struct {
            name: []const u8,
            members: usize,
            topic: []const u8,
            secret: bool,
            hidden: bool,
        };
        const Iter = struct {
            idx: usize = 0,
            pub fn next(it: *@This()) ?View {
                const items = [_]View{
                    .{ .name = "#public", .members = 10, .topic = "Open room", .secret = false, .hidden = false },
                    .{ .name = "#secret", .members = 4, .topic = "Secret ops", .secret = true, .hidden = false },
                    .{ .name = "#hidden", .members = 2, .topic = "Hidden room", .secret = false, .hidden = true },
                };
                if (it.idx >= items.len) return null;
                defer it.idx += 1;
                return items[it.idx];
            }
        };
        pub fn channelIterator(_: *const @This()) Iter {
            return .{};
        }
        pub fn channelExists(_: *const @This(), name: []const u8) bool {
            return std.ascii.eqlIgnoreCase(name, "#public") or std.ascii.eqlIgnoreCase(name, "#secret") or std.ascii.eqlIgnoreCase(name, "#hidden");
        }
        pub fn memberIterator(_: *const @This(), _: []const u8) ?struct {
            idx: usize = 0,
            items: [1]u64 = .{1},
            pub fn next(it: *@This()) ?*const u64 {
                if (it.idx >= it.items.len) return null;
                defer it.idx += 1;
                return &it.items[it.idx];
            }
        } {
            return .{};
        }
        pub fn isMember(_: *const @This(), _: []const u8, _: u64) bool {
            return false;
        }
        pub fn isPrivate(_: *const @This(), _: []const u8) bool {
            return false;
        }
        pub fn isHidden(_: *const @This(), name: []const u8) bool {
            return std.ascii.eqlIgnoreCase(name, "#hidden");
        }
        pub fn channelHasFlag(_: *const @This(), name: []const u8, flag: chanmode.ChannelMode) bool {
            return std.ascii.eqlIgnoreCase(name, "#secret") and flag == .secret;
        }
        pub fn channelHasExtFlag(_: *const @This(), name: []const u8, flag: chanmode_ext.ExtChannelFlag) bool {
            if (std.ascii.eqlIgnoreCase(name, "#public")) return flag == .cloneable or flag == .auditorium;
            return false;
        }
        pub_base_modes: []const u8 = "+nt",
        pub_ext_modes: chanmode_ext.ExtChannelFlags = chanmode_ext.ExtChannelFlags.fromFlags(&.{ .cloneable, .auditorium }),
        pub fn channelExtModes(self: *const @This(), name: []const u8) chanmode_ext.ExtChannelFlags {
            if (std.ascii.eqlIgnoreCase(name, "#public")) return self.pub_ext_modes;
            return chanmode_ext.ExtChannelFlags.empty();
        }
        pub fn channelModeString(self: *const @This(), _: []const u8, out: []u8) []const u8 {
            const s = self.pub_base_modes;
            @memcpy(out[0..s.len], s);
            return out[0..s.len];
        }
        pub fn memberModes(_: *const @This(), _: []const u8, _: u64) ?chanmode.MemberModes {
            return chanmode.MemberModes.fromModes(&.{.op});
        }
        pub fn memberCount(_: *const @This(), name: []const u8) usize {
            return if (std.ascii.eqlIgnoreCase(name, "#public")) 10 else 0;
        }
        pub fn channelOid(_: *const @This(), _: []const u8) ?u32 {
            return 0x42;
        }
        pub fn channelLimit(_: *const @This(), _: []const u8) ?u32 {
            return 25;
        }
        pub fn channelKey(_: *const @This(), _: []const u8) ?[]const u8 {
            return "never_expose_me";
        }
    };
    const MockServer = struct {
        alloc: std.mem.Allocator,
        stats: MockStats = .{},
        config: struct {
            modes_per_line: u32 = 4,
            maxlist: u32 = 100,
            chanlimit: u32 = 50,
            keylen: u32 = 64,
            topiclen: u32 = 390,
        } = .{},
        world: MockWorld = .{},
        props: ircx_prop_store.DefaultStore,
        access: ircx_access_store.AccessStore,
        reactors: []struct {
            clients: struct {
                slots: struct { items: []struct { occupied: bool, value: MockConn } },
            },
        } = &.{},
        modex_calls: usize = 0,
        modex_accept: bool = true,

        pub fn init(a: std.mem.Allocator) !@This() {
            var props = ircx_prop_store.DefaultStore.init(a);
            errdefer props.deinit();
            const chan = ircx_prop_store.Entity{ .kind = .channel, .id = "#public" };
            _ = try props.setProp(chan, "LANGUAGE", "en", .{ .id = "alice", .access = .host });
            _ = try props.setProp(chan, "SUBJECT", "Community", .{ .id = "alice", .access = .host });
            var access = ircx_access_store.AccessStore.init(a);
            errdefer access.deinit();
            try access.add("#public", .owner, "*!*@founder", "alice", null);
            return .{ .alloc = a, .props = props, .access = access };
        }
        pub fn deinit(self: *@This()) void {
            self.props.deinit();
            self.access.deinit();
        }
        pub fn overrideActive(conn: *const MockConn) bool {
            return conn.session.override_umode and conn.session.override_priv;
        }
        pub fn accessNowSeconds(_: *const @This()) u64 {
            return 1000;
        }
        pub fn channelConcealedOrMissing(_: *const @This(), _: client_model.ClientId, channel: []const u8, override_active: bool) bool {
            if (override_active) return false;
            return !std.ascii.eqlIgnoreCase(channel, "#public");
        }
        pub fn noticeTo(self: *@This(), conn: *MockConn, text: []const u8) !void {
            try conn.notices.appendSlice(self.alloc, text);
            try conn.notices.append(self.alloc, '\n');
        }
        pub fn replyNumeric(self: *@This(), conn: *MockConn, code: anytype, _: []const []const u8, _: []const u8) !void {
            const num: u16 = switch (code) {
                .ERR_NOSUCHCHANNEL => 403,
                .ERR_NOTONCHANNEL => 442,
                .ERR_NEEDMOREPARAMS => 461,
                .ERR_NOPRIVILEGES => 481,
                .ERR_CHANOPRIVSNEEDED => 482,
                .ERR_BADVALUE => 906,
                else => 900,
            };
            try conn.numerics.append(self.alloc, num);
        }
        pub fn failReply(self: *@This(), conn: *MockConn, _: []const u8, code: []const u8, _: []const u8) !void {
            try conn.notices.appendSlice(self.alloc, code);
            try conn.notices.append(self.alloc, '\n');
        }
        pub fn worldIdOf(_: *const @This(), _: client_model.ClientId) u64 {
            return 1;
        }
        pub fn channelEncryptionPolicy(_: *const @This(), _: []const u8) enum { off, optional, required } {
            return .optional;
        }
        pub fn channelHistoryPolicy(_: *const @This(), _: []const u8) enum { public, members, opers } {
            return .public;
        }
        pub fn channelAiPolicy(_: *const @This(), _: []const u8) enum { unspecified, no_ai, local_only, server_ai_ok } {
            return .local_only;
        }
        pub fn channelMembershipVisibility(_: *const @This(), _: []const u8) enum { ordinary, sealed } {
            return .ordinary;
        }
        pub fn handleModex(self: *@This(), _: client_model.ClientId, _: *MockConn, parsed: *const irc_line.LineView) !void {
            try std.testing.expectEqualStrings("MODEX", parsed.command);
            self.modex_calls += 1;
            if (self.modex_accept) {
                self.world.pub_base_modes = "+mnt";
                self.world.pub_ext_modes = chanmode_ext.ExtChannelFlags.fromFlags(&.{ .cloneable, .auditorium, .opmoderate });
            }
        }
    };

    var srv = try MockServer.init(alloc);
    defer srv.deinit();
    var conn = MockConn{};
    defer conn.deinit(alloc);
    const id = client_model.ClientId{ .shard = 0, .slot = 1, .gen = 1 };

    // CAPS & LIMITS.
    try handleCaps(&srv, &conn);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "DATA-POLICY") != null);
    conn.notices.clearRetainingCapacity();

    try handleLimits(&srv, &conn);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "MAXLISTX=1024") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "MAXLAG=2") != null);

    // STATS requires oper (481 for non-oper).
    try handleStats(&srv, &conn);
    try std.testing.expectEqualSlices(u16, &.{481}, conn.numerics.items);

    conn.session.oper = true;
    conn.notices.clearRetainingCapacity();
    try handleStats(&srv, &conn);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "channels=3") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "hidden=1") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "secret=1") != null);

    // DIRECTORY skips #secret and #hidden even for non-overriding opers.
    conn.notices.clearRetainingCapacity();
    try handleDirectory(&srv, id, &conn, &.{"lang=en"});
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "#public") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "#secret") == null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "#hidden") == null);

    // ROOM fails closed on concealed room and hides +k value on visible room.
    conn.numerics.clearRetainingCapacity();
    try handleRoom(&srv, id, &conn, &.{"#secret"});
    try std.testing.expectEqualSlices(u16, &.{403}, conn.numerics.items);

    conn.notices.clearRetainingCapacity();
    try handleRoom(&srv, id, &conn, &.{"#public"});
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "oid=000000042") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "never_expose_me") == null);

    // MODEX CATALOG, EXPLAIN, PRESET.
    conn.notices.clearRetainingCapacity();
    try std.testing.expect(try handleModexExtended(&srv, id, &conn, &.{"CATALOG"}));
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "name=AUDITORIUM") != null);

    conn.notices.clearRetainingCapacity();
    try std.testing.expect(try handleModexExtended(&srv, id, &conn, &.{ "#public", "EXPLAIN" }));
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "CLONEABLE") != null);

    // Rejected MODEX must not emit MODEX PRESET APPLIED.
    srv.modex_accept = false;
    conn.notices.clearRetainingCapacity();
    try std.testing.expect(try handleModexExtended(&srv, id, &conn, &.{ "#public", "PRESET", "APPLY", "auditorium-stage" }));
    try std.testing.expectEqual(@as(usize, 1), srv.modex_calls);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "MODEX PRESET APPLIED") == null);

    // Accepted MODEX applying all preset modes emits MODEX PRESET APPLIED.
    srv.modex_accept = true;
    conn.notices.clearRetainingCapacity();
    try std.testing.expect(try handleModexExtended(&srv, id, &conn, &.{ "#public", "PRESET", "APPLY", "auditorium-stage" }));
    try std.testing.expectEqual(@as(usize, 2), srv.modex_calls);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "MODEX PRESET APPLIED channel=#public preset=auditorium-stage") != null);

    // Unrelated MODEX falls through (returns false).
    try std.testing.expect(!try handleModexExtended(&srv, id, &conn, &.{ "#public", "+MODERATED" }));

    // Full handleIrcxExtended dispatch across sibling modules + stats counter.
    const cmds = [_][]const u8{
        "IRCX CAPS",
        "IRCX LIMITS",
        "IRCX STATS",
        "IRCX DIRECTORY",
        "IRCX ROOM #public",
        "IRCX DATA-POLICY #public",
        "IRCX TAGS SYS.ALERT",
        "IRCX INSPECT #public",
        "IRCX CLONES #public",
        "IRCX AUDITORIUM #public",
        "IRCX BLUEPRINT LIST",
    };
    for (cmds) |line| {
        conn.notices.clearRetainingCapacity();
        const parsed = try irc_line.parseLine(line);
        try handleIrcxExtended(&srv, id, &conn, &parsed);
        try std.testing.expect(conn.notices.items.len != 0);
    }
    try std.testing.expectEqual(@as(u64, cmds.len), srv.stats.ircx_extended_ops_total.load(.acquire));
}
