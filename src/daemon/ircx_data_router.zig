// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! IRCX typed-message (`DATA`/`REQUEST`/`REPLY`/`WHISPER`) tag classifier,
//! policy evaluator, and unified channel inspector (`IRCX DATA-POLICY`,
//! `IRCX TAGS`, `IRCX INSPECT`).
//!
//! Pure tag syntax/class/privilege helpers are allocation-free and testable
//! standalone. All emitted diagnostic and inspection notices pass through
//! `credential_redaction.redactInto`, secret `*KEY` / `+k` values are never
//! exposed, and concealed channels (`+s`/`+p`/`+h`) fail closed with
//! `ERR_NOSUCHCHANNEL`.

const std = @import("std");
const chanmode = @import("chanmode.zig");
const chanmode_ext = @import("../proto/chanmode_ext.zig");
const client_model = @import("client.zig");
const credential_redaction = @import("credential_redaction.zig");
const ircx_access_store = @import("../proto/ircx_access_store.zig");
const ircx_modex = @import("../proto/ircx_modex.zig");
const ircx_prop_store = @import("../proto/ircx_prop_store.zig");

pub const max_tag_len: usize = 15;
const line_buf_bytes: usize = 512;

/// Classification of an IRCX typed-message `DATA`/`REQUEST`/`REPLY` tag.
pub const TagClass = enum {
    invalid,
    oper_only_local,
    channel_op_or_owner,
    application_member,
    standard,

    pub fn label(self: TagClass) []const u8 {
        return @tagName(self);
    }
};

/// Privilege matrix entry describing local and remote requirements for a `TagClass`.
pub const PrivilegeSpec = struct {
    local_required: []const u8,
    remote_allowed: bool,
    remote_required: []const u8,
    description: []const u8,
};

/// Context for evaluating whether a specific sender may originate a typed-message tag.
pub const TagAccessContext = struct {
    is_remote: bool = false,
    is_oper: bool = false,
    is_channel: bool = true,
    is_channel_op_or_owner: bool = false,
    is_member: bool = false,
};

pub const TagDecision = struct {
    allowed: bool,
    class: TagClass,
    reason: []const u8,
};

/// Validate IRCX DATA/REQUEST/REPLY tag syntax: `[A-Za-z][A-Za-z0-9.]{0,14}`.
pub fn isValidTag(tag: []const u8) bool {
    if (tag.len == 0 or tag.len > max_tag_len) return false;
    if (!std.ascii.isAlphabetic(tag[0])) return false;
    for (tag) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '.') return false;
    }
    return true;
}

fn hasReservedPrefix(tag: []const u8, comptime prefix: []const u8) bool {
    comptime std.debug.assert(prefix.len == 3);
    if (tag.len < 3) return false;
    return std.ascii.eqlIgnoreCase(tag[0..3], prefix);
}

/// Classify an IRCX typed-message tag into its privilege class.
pub fn classifyTag(tag: []const u8) TagClass {
    if (!isValidTag(tag)) return .invalid;
    if (hasReservedPrefix(tag, "SYS") or hasReservedPrefix(tag, "ADM")) return .oper_only_local;
    if (hasReservedPrefix(tag, "OWN") or hasReservedPrefix(tag, "HST")) return .channel_op_or_owner;
    if (hasReservedPrefix(tag, "APP") or hasReservedPrefix(tag, "EXT")) return .application_member;
    return .standard;
}

/// Return the local and remote privilege policy for a `TagClass`.
/// Remote `SYS.*` / `ADM.*` tags are strictly denied even if the peer claims oper.
pub fn tagPrivilegeRequired(class: TagClass) PrivilegeSpec {
    return switch (class) {
        .invalid => .{
            .local_required = "denied",
            .remote_allowed = false,
            .remote_required = "denied",
            .description = "invalid tag syntax; must match [A-Za-z][A-Za-z0-9.]{0,14}",
        },
        .oper_only_local => .{
            .local_required = "local_oper",
            .remote_allowed = false,
            .remote_required = "denied",
            .description = "reserved SYS/ADM prefix: local operator only; remote peers strictly denied",
        },
        .channel_op_or_owner => .{
            .local_required = "channel_op_or_owner",
            .remote_allowed = true,
            .remote_required = "authenticated_channel_op",
            .description = "reserved OWN/HST prefix: requires channel operator/owner on channel targets",
        },
        .application_member => .{
            .local_required = "channel_member",
            .remote_allowed = true,
            .remote_required = "channel_member",
            .description = "APP/EXT namespace: requires channel membership (or registered user on direct targets)",
        },
        .standard => .{
            .local_required = "standard_sender",
            .remote_allowed = true,
            .remote_required = "standard_sender",
            .description = "standard tag: subject to channel speech, +V NOCOMICDATA, and +x AUDITORIUM gates",
        },
    };
}

/// Evaluate whether a sender in `ctx` is authorized to send `tag`.
pub fn evaluateTagAccess(tag: []const u8, ctx: TagAccessContext) TagDecision {
    const class = classifyTag(tag);
    switch (class) {
        .invalid => return .{ .allowed = false, .class = class, .reason = "invalid_tag_syntax" },
        .oper_only_local => {
            if (ctx.is_remote) {
                return .{ .allowed = false, .class = class, .reason = "remote_sys_adm_strictly_denied" };
            }
            if (!ctx.is_oper) {
                return .{ .allowed = false, .class = class, .reason = "local_oper_required" };
            }
            return .{ .allowed = true, .class = class, .reason = "local_oper_authorized" };
        },
        .channel_op_or_owner => {
            if (ctx.is_remote) {
                if (ctx.is_channel and ctx.is_channel_op_or_owner) {
                    return .{ .allowed = true, .class = class, .reason = "remote_channel_op_authorized" };
                }
                return .{ .allowed = false, .class = class, .reason = "remote_channel_op_required" };
            }
            if (ctx.is_oper or (ctx.is_channel and ctx.is_channel_op_or_owner)) {
                return .{ .allowed = true, .class = class, .reason = "channel_op_or_oper_authorized" };
            }
            return .{ .allowed = false, .class = class, .reason = "channel_op_or_owner_required" };
        },
        .application_member => {
            if (ctx.is_channel and !ctx.is_member and !(!ctx.is_remote and ctx.is_oper)) {
                return .{ .allowed = false, .class = class, .reason = "channel_membership_required" };
            }
            return .{ .allowed = true, .class = class, .reason = "application_member_authorized" };
        },
        .standard => {
            if (ctx.is_channel and !ctx.is_member and !(!ctx.is_remote and ctx.is_oper)) {
                return .{ .allowed = false, .class = class, .reason = "channel_membership_required" };
            }
            return .{ .allowed = true, .class = class, .reason = "standard_authorized" };
        },
    }
}

fn isOverrideActive(conn: anytype) bool {
    return conn.session.hasUmode(.override) and conn.session.hasPriv(.oper_override);
}

fn emitRedactedNotice(self: anytype, conn: anytype, raw: []const u8) !void {
    var red_buf: [line_buf_bytes]u8 = undefined;
    const clean = credential_redaction.redactInto(raw, &red_buf);
    try self.noticeTo(conn, clean);
}

fn isSecretChannelProp(entity: ircx_prop_store.Entity, key: []const u8) bool {
    if (entity.kind != .channel) return false;
    const info = ircx_prop_store.channelPropInfo(key) orelse return false;
    return info.secret;
}

fn isReadMarkerKey(key: []const u8) bool {
    return std.ascii.startsWithIgnoreCase(key, "read.marker/") or
        std.ascii.eqlIgnoreCase(key, "read.marker") or
        std.ascii.eqlIgnoreCase(key, "draft/read") or
        std.ascii.eqlIgnoreCase(key, "read-marker") or
        std.ascii.startsWithIgnoreCase(key, "draft/read/");
}

fn appendNamedModes(
    self: anytype,
    channel: []const u8,
    out: []u8,
) []const u8 {
    var flags_buf: [24]u8 = undefined;
    const base = self.world.channelModeString(channel, &flags_buf);
    var ext_buf: [32]u8 = undefined;
    const ext = chanmode_ext.renderModes(self.world.channelExtModes(channel), &ext_buf) catch ext_buf[0..0];

    const has_visibility_flag = self.world.channelHasFlag(channel, .secret) or
        self.world.isPrivate(channel) or
        self.world.isHidden(channel);

    var len: usize = 0;
    if (!has_visibility_flag) {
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

/// `IRCX DATA-POLICY <#channel>` — report effective `DATA`/`REQUEST`/`REPLY`/`WHISPER`
/// policy posture for one visible channel. Concealed channels fail closed with
/// `ERR_NOSUCHCHANNEL`.
pub fn handleDataPolicy(
    self: anytype,
    id: client_model.ClientId,
    conn: anytype,
    params: []const []const u8,
) !void {
    if (params.len == 0 or params[0].len == 0) {
        try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"IRCX"}, "Usage: IRCX DATA-POLICY <#channel>");
        return;
    }
    const channel = params[0];
    if (self.channelConcealedOrMissing(id, channel, isOverrideActive(conn))) {
        try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }

    const nowhisper = self.world.channelHasExtFlag(channel, .nowhisper);
    const nocomicdata = self.world.channelHasExtFlag(channel, .nocomicdata);
    const auditorium_on = self.world.channelHasExtFlag(channel, .auditorium);
    const moderated = self.world.channelHasFlag(channel, .moderated);
    const opmoderate = self.world.channelHasExtFlag(channel, .opmoderate);
    const no_external = self.world.channelHasFlag(channel, .no_external);
    const e2ee = self.channelEncryptionPolicy(channel);

    const data_posture: []const u8 = if (nocomicdata)
        "ops_only_nocomicdata"
    else if (moderated and opmoderate)
        "opmoderate_redirect"
    else if (moderated)
        "voiced_or_ops_moderated"
    else
        "open";

    const whisper_posture: []const u8 = if (nowhisper)
        "blocked_nowhisper"
    else if (auditorium_on)
        "auditorium_rank_filtered"
    else
        "allowed";

    var buf: [line_buf_bytes]u8 = undefined;
    const summary = std.fmt.bufPrint(
        &buf,
        "IRCX DATA-POLICY channel={s} data_request_reply={s} whisper={s} nowhisper={s} nocomicdata={s} auditorium={s} noextern={s} e2ee={s}",
        .{
            channel,
            data_posture,
            whisper_posture,
            if (nowhisper) "on" else "off",
            if (nocomicdata) "on" else "off",
            if (auditorium_on) "on" else "off",
            if (no_external) "on" else "off",
            @tagName(e2ee),
        },
    ) catch return;
    try emitRedactedNotice(self, conn, summary);

    try emitRedactedNotice(
        self,
        conn,
        "IRCX DATA-POLICY tags SYS.*/ADM.*=oper_only_local(remote_denied) OWN.*/HST.*=channel_op_or_owner APP.*/EXT.*=application_member other=standard",
    );

    if (nocomicdata or nowhisper or auditorium_on) {
        const detail = std.fmt.bufPrint(
            &buf,
            "IRCX DATA-POLICY notes:+V={s} +w={s} +x={s}",
            .{
                if (nocomicdata) "531_ERR_NOCOMICDATA_for_non_ops" else "inactive",
                if (nowhisper) "923_ERR_NOWHISPER" else "inactive",
                if (auditorium_on) "regular_members_hidden_from_non_op_whisper" else "inactive",
            },
        ) catch return;
        try emitRedactedNotice(self, conn, detail);
    }
}

/// `IRCX TAGS [tag]` — explain IRCX typed-message tag classes or evaluate one
/// candidate tag's syntax, class, and local/remote privilege requirements.
pub fn handleTags(
    self: anytype,
    conn: anytype,
    params: []const []const u8,
) !void {
    if (params.len == 0 or params[0].len == 0) {
        try emitRedactedNotice(
            self,
            conn,
            "IRCX TAGS syntax=[A-Za-z][A-Za-z0-9.]{0,14} (1..15 chars) for DATA/REQUEST/REPLY",
        );
        const tag_rows = [_]struct { cls: TagClass, pfx: []const u8 }{
            .{ .cls = .oper_only_local, .pfx = "SYS.*,ADM.*" },
            .{ .cls = .channel_op_or_owner, .pfx = "OWN.*,HST.*" },
            .{ .cls = .application_member, .pfx = "APP.*,EXT.*" },
            .{ .cls = .standard, .pfx = "*" },
        };
        for (tag_rows) |row| {
            const spec = tagPrivilegeRequired(row.cls);
            var buf: [line_buf_bytes]u8 = undefined;
            const line = std.fmt.bufPrint(
                &buf,
                "IRCX TAGS class={s} prefixes={s} local={s} remote_allowed={} remote={s} :{s}",
                .{
                    row.cls.label(),
                    row.pfx,
                    spec.local_required,
                    spec.remote_allowed,
                    spec.remote_required,
                    spec.description,
                },
            ) catch continue;
            try emitRedactedNotice(self, conn, line);
        }
        return;
    }

    const tag = params[0];
    const valid = isValidTag(tag);
    const class = classifyTag(tag);
    const spec = tagPrivilegeRequired(class);
    var buf: [line_buf_bytes]u8 = undefined;
    const line = std.fmt.bufPrint(
        &buf,
        "IRCX TAGS tag={s} valid={} class={s} local={s} remote_allowed={} remote={s} :{s}",
        .{
            tag,
            valid,
            class.label(),
            spec.local_required,
            spec.remote_allowed,
            spec.remote_required,
            spec.description,
        },
    ) catch return;
    try emitRedactedNotice(self, conn, line);
}

/// `IRCX INSPECT <#channel>` — owner/host/oper unified diagnostic combining
/// MODEX named modes, ACCESS rule summary, PROP audit summary, clone status, and
/// DATA/WHISPER/AUDITORIUM posture. Never exposes secret keys and scrubs all
/// lines with `credential_redaction.redactInto`.
pub fn handleInspect(
    self: anytype,
    id: client_model.ClientId,
    conn: anytype,
    params: []const []const u8,
) !void {
    if (params.len == 0 or params[0].len == 0) {
        try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"IRCX"}, "Usage: IRCX INSPECT <#channel>");
        return;
    }
    const channel = params[0];
    if (self.channelConcealedOrMissing(id, channel, isOverrideActive(conn))) {
        try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }

    const is_oper = conn.session.isOper();
    const caller_mm = self.world.memberModes(channel, self.worldIdOf(id));
    const is_chan_op = if (caller_mm) |m| m.isOperator() else false;
    if (!is_chan_op and !is_oper) {
        try self.replyNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "You're not channel operator");
        return;
    }

    var buf: [line_buf_bytes]u8 = undefined;

    // 1. Identity, visibility, clone status, and MODEX named modes (never +k value).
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

    const member_count = self.world.memberCount(channel);
    const member_limit = self.world.channelLimit(channel);
    const has_key = self.world.channelKey(channel) != null;

    var modex_buf: [256]u8 = undefined;
    const modex_names = appendNamedModes(self, channel, &modex_buf);

    const header_line = std.fmt.bufPrint(
        &buf,
        "IRCX INSPECT channel={s} oid={s} visibility={s} members={d} limit={d} key_set={} clone={s} modex={s}",
        .{ channel, oid_text, vis, member_count, member_limit orelse 0, has_key, clone_status, modex_names },
    ) catch return;
    try emitRedactedNotice(self, conn, header_line);

    // 2. ACCESS rule summary.
    var access_views: [ircx_access_store.DEFAULT_MAX_ENTRIES]ircx_access_store.EntryView = undefined;
    const access_rows = self.access.list(channel, &access_views) catch access_views[0..0];
    const now_secs = self.accessNowSeconds();
    var c_founder: usize = 0;
    var c_owner: usize = 0;
    var c_host: usize = 0;
    var c_voice: usize = 0;
    var c_grant: usize = 0;
    var c_deny: usize = 0;
    var expiring_1h: usize = 0;
    var active_access: usize = 0;
    for (access_rows) |ev| {
        if (ev.expires_at) |exp| {
            if (exp <= now_secs) continue;
            if (exp <= now_secs + 3600) expiring_1h += 1;
        }
        active_access += 1;
        switch (ev.level) {
            .founder => c_founder += 1,
            .owner => c_owner += 1,
            .host => c_host += 1,
            .voice => c_voice += 1,
            .grant => c_grant += 1,
            .deny => c_deny += 1,
        }
    }
    const access_line = std.fmt.bufPrint(
        &buf,
        "IRCX INSPECT access total={d} founder={d} owner={d} host={d} voice={d} grant={d} deny={d} expiring_1h={d}",
        .{ active_access, c_founder, c_owner, c_host, c_voice, c_grant, c_deny, expiring_1h },
    ) catch return;
    try emitRedactedNotice(self, conn, access_line);

    // 3. PROP audit summary (strictly public props; never read or print *KEY values).
    const entity = ircx_prop_store.Entity{ .kind = .channel, .id = channel };
    var prop_views: [ircx_prop_store.default_max_props_per_entity]ircx_prop_store.EntryView = undefined;
    const prop_rows = self.props.listProps(entity, &prop_views) catch prop_views[0..0];
    var public_props: usize = 0;
    var has_subject = false;
    var has_language = false;
    var has_onjoin = false;
    var has_onpart = false;
    var has_pins = false;
    var has_lag = false;
    var has_slowmode = false;
    for (prop_rows) |ev| {
        if (isReadMarkerKey(ev.key)) continue;
        if (isSecretChannelProp(entity, ev.key)) continue;
        public_props += 1;
        if (std.ascii.eqlIgnoreCase(ev.key, "SUBJECT")) has_subject = ev.value.len != 0;
        if (std.ascii.eqlIgnoreCase(ev.key, "LANGUAGE")) has_language = ev.value.len != 0;
        if (std.ascii.eqlIgnoreCase(ev.key, "ONJOIN")) has_onjoin = ev.value.len != 0;
        if (std.ascii.eqlIgnoreCase(ev.key, "ONPART")) has_onpart = ev.value.len != 0;
        if (std.ascii.eqlIgnoreCase(ev.key, "PINS")) has_pins = ev.value.len != 0;
        if (std.ascii.eqlIgnoreCase(ev.key, "LAG")) has_lag = ev.value.len != 0;
        if (std.ascii.eqlIgnoreCase(ev.key, "SLOWMODE")) has_slowmode = ev.value.len != 0;
    }
    const e2ee = self.channelEncryptionPolicy(channel);
    const hist = self.channelHistoryPolicy(channel);
    const ai = self.channelAiPolicy(channel);
    const sealed = self.channelMembershipVisibility(channel);
    const prop_line = std.fmt.bufPrint(
        &buf,
        "IRCX INSPECT props public={d} subject={} lang={} onjoin={} onpart={} pins={} lag={} slowmode={} e2ee={s} hist={s} ai={s} roster={s}",
        .{
            public_props,
            has_subject,
            has_language,
            has_onjoin,
            has_onpart,
            has_pins,
            has_lag,
            has_slowmode,
            @tagName(e2ee),
            @tagName(hist),
            @tagName(ai),
            @tagName(sealed),
        },
    ) catch return;
    try emitRedactedNotice(self, conn, prop_line);

    // 4. DATA / WHISPER / AUDITORIUM posture.
    const auditorium_on = self.world.channelHasExtFlag(channel, .auditorium);
    const nowhisper = self.world.channelHasExtFlag(channel, .nowhisper);
    const nocomicdata = self.world.channelHasExtFlag(channel, .nocomicdata);
    var speakers: usize = 0;
    var audience: usize = 0;
    if (self.world.memberIterator(channel)) |it_init| {
        var it = it_init;
        while (it.next()) |wid| {
            if (self.world.memberModes(channel, wid.*)) |m| {
                if (m.isOperator() or m.contains(.voice)) speakers += 1 else audience += 1;
            }
        }
    }
    const posture_line = std.fmt.bufPrint(
        &buf,
        "IRCX INSPECT policy data={s} whisper={s} auditorium={} speakers={d} audience={d}",
        .{
            if (nocomicdata) "ops_only_nocomicdata" else "open",
            if (nowhisper) "blocked_nowhisper" else if (auditorium_on) "auditorium_filtered" else "allowed",
            auditorium_on,
            speakers,
            audience,
        },
    ) catch return;
    try emitRedactedNotice(self, conn, posture_line);
}

// ============================================================================
// Unit tests (Debug & ReleaseSafe standalone)
// ============================================================================

test "ircx_data_router: isValidTag enforces [A-Za-z][A-Za-z0-9.]{0,14}" {
    try std.testing.expect(isValidTag("A"));
    try std.testing.expect(isValidTag("SYS.PING"));
    try std.testing.expect(isValidTag("APP.v1.state"));
    try std.testing.expect(isValidTag("A23456789012345")); // 15 chars
    try std.testing.expect(!isValidTag(""));
    try std.testing.expect(!isValidTag("1ABC"));
    try std.testing.expect(!isValidTag(".SYS"));
    try std.testing.expect(!isValidTag("SYS_PING"));
    try std.testing.expect(!isValidTag("SYS-PING"));
    try std.testing.expect(!isValidTag("A234567890123456")); // 16 chars
}

test "ircx_data_router: classifyTag and tagPrivilegeRequired enforce reserved namespaces and remote SYS/ADM denial" {
    try std.testing.expectEqual(TagClass.invalid, classifyTag("9bad"));
    try std.testing.expectEqual(TagClass.oper_only_local, classifyTag("SYS.ALERT"));
    try std.testing.expectEqual(TagClass.oper_only_local, classifyTag("adm.audit"));
    try std.testing.expectEqual(TagClass.oper_only_local, classifyTag("SYS"));
    try std.testing.expectEqual(TagClass.channel_op_or_owner, classifyTag("OWN.LOCK"));
    try std.testing.expectEqual(TagClass.channel_op_or_owner, classifyTag("hst.topic"));
    try std.testing.expectEqual(TagClass.application_member, classifyTag("APP.GAME"));
    try std.testing.expectEqual(TagClass.application_member, classifyTag("ext.sync"));
    try std.testing.expectEqual(TagClass.standard, classifyTag("CHAT.TXT"));
    try std.testing.expectEqual(TagClass.standard, classifyTag("X"));

    const sys_spec = tagPrivilegeRequired(.oper_only_local);
    try std.testing.expect(!sys_spec.remote_allowed);
    try std.testing.expectEqualStrings("denied", sys_spec.remote_required);

    // Remote SYS/ADM strictly denied even when caller claims oper.
    const remote_oper = TagAccessContext{
        .is_remote = true,
        .is_oper = true,
        .is_channel = true,
        .is_channel_op_or_owner = true,
        .is_member = true,
    };
    try std.testing.expect(!evaluateTagAccess("SYS.CMD", remote_oper).allowed);
    try std.testing.expect(!evaluateTagAccess("ADM.SYNC", remote_oper).allowed);
    try std.testing.expect(evaluateTagAccess("OWN.SYNC", remote_oper).allowed);
    try std.testing.expect(evaluateTagAccess("APP.MOVE", remote_oper).allowed);
    try std.testing.expect(evaluateTagAccess("CHAT", remote_oper).allowed);

    // Local non-oper cannot send SYS/ADM, and non-op cannot send OWN/HST.
    const local_member = TagAccessContext{
        .is_remote = false,
        .is_oper = false,
        .is_channel = true,
        .is_channel_op_or_owner = false,
        .is_member = true,
    };
    try std.testing.expect(!evaluateTagAccess("SYS.CMD", local_member).allowed);
    try std.testing.expect(!evaluateTagAccess("OWN.CMD", local_member).allowed);
    try std.testing.expect(!evaluateTagAccess("HST.CMD", local_member).allowed);
    try std.testing.expect(evaluateTagAccess("APP.CMD", local_member).allowed);
    try std.testing.expect(evaluateTagAccess("NOTE", local_member).allowed);

    // Local oper can send SYS/ADM.
    const local_oper = TagAccessContext{
        .is_remote = false,
        .is_oper = true,
        .is_channel = true,
        .is_channel_op_or_owner = false,
        .is_member = false,
    };
    try std.testing.expect(evaluateTagAccess("SYS.CMD", local_oper).allowed);
    try std.testing.expect(evaluateTagAccess("ADM.CMD", local_oper).allowed);
}

test "ircx_data_router: handleTags, handleDataPolicy, and handleInspect conceal secret channels, scrub credentials, and hide secret keys" {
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
        notices: std.ArrayListUnmanaged(u8) = .empty,
        numerics: std.ArrayListUnmanaged(u16) = .empty,

        pub fn deinit(self: *@This(), a: std.mem.Allocator) void {
            self.notices.deinit(a);
            self.numerics.deinit(a);
        }
    };
    const MockWorld = struct {
        concealed: bool = true,
        is_member: bool = false,
        is_op: bool = false,
        has_key: bool = true,

        pub fn channelHasExtFlag(_: *const @This(), _: []const u8, flag: chanmode_ext.ExtChannelFlag) bool {
            return flag == .nowhisper or flag == .auditorium or flag == .cloneable;
        }
        pub fn channelHasFlag(_: *const @This(), _: []const u8, flag: chanmode.ChannelMode) bool {
            return flag == .no_external or flag == .secret;
        }
        pub fn isPrivate(_: *const @This(), _: []const u8) bool {
            return false;
        }
        pub fn isHidden(_: *const @This(), _: []const u8) bool {
            return false;
        }
        pub fn channelModeString(_: *const @This(), _: []const u8, out: []u8) []const u8 {
            const s = "+ns";
            @memcpy(out[0..s.len], s);
            return out[0..s.len];
        }
        pub fn channelExtModes(_: *const @This(), _: []const u8) chanmode_ext.ExtChannelFlags {
            return chanmode_ext.ExtChannelFlags.fromFlags(&.{ .nowhisper, .auditorium, .cloneable });
        }
        pub fn memberModes(self: *const @This(), _: []const u8, _: u64) ?@import("chanmode.zig").MemberModes {
            if (!self.is_member) return null;
            return if (self.is_op) chanmode.MemberModes.fromModes(&.{.op}) else chanmode.MemberModes.empty();
        }
        pub fn channelOid(_: *const @This(), _: []const u8) ?u32 {
            return 0x12ab;
        }
        pub fn channelLimit(_: *const @This(), _: []const u8) ?u32 {
            return 50;
        }
        pub fn channelKey(self: *const @This(), _: []const u8) ?[]const u8 {
            return if (self.has_key) "super_secret_chan_key" else null;
        }
        pub fn memberCount(_: *const @This(), _: []const u8) usize {
            return 3;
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
    };
    const MockProps = struct {
        inner: ircx_prop_store.DefaultStore,
        extra: []const ircx_prop_store.EntryView = &.{},

        pub fn listProps(
            self: *const @This(),
            entity: ircx_prop_store.Entity,
            out: []ircx_prop_store.EntryView,
        ) ![]const ircx_prop_store.EntryView {
            const base = try self.inner.listProps(entity, out);
            var n = base.len;
            for (self.extra) |ev| {
                if (n < out.len and ev.entity.kind == entity.kind and std.ascii.eqlIgnoreCase(ev.entity.id, entity.id)) {
                    out[n] = ev;
                    n += 1;
                }
            }
            return out[0..n];
        }
    };
    const MockServer = struct {
        alloc: std.mem.Allocator,
        world: MockWorld = .{},
        props: MockProps,
        access: ircx_access_store.AccessStore,

        pub fn init(a: std.mem.Allocator) !@This() {
            var props = ircx_prop_store.DefaultStore.init(a);
            errdefer props.deinit();
            const chan = ircx_prop_store.Entity{ .kind = .channel, .id = "#vault" };
            _ = try props.setProp(chan, "OWNERKEY", "top_secret_owner_key", .{ .id = "alice", .access = .owner });
            _ = try props.setProp(chan, "SUBJECT", "Vault room", .{ .id = "alice", .access = .host });
            _ = try props.setProp(chan, "ONJOIN", "token=sst_0123456789abcdef0123456789abcdef", .{ .id = "alice", .access = .host });
            var access = ircx_access_store.AccessStore.init(a);
            errdefer access.deinit();
            try access.add("#vault", .host, "*!*@staff", "alice", null);
            return .{ .alloc = a, .props = .{ .inner = props }, .access = access };
        }
        pub fn deinit(self: *@This()) void {
            self.props.inner.deinit();
            self.access.deinit();
        }
        pub fn channelConcealedOrMissing(self: *const @This(), _: client_model.ClientId, _: []const u8, override_active: bool) bool {
            return self.world.concealed and !self.world.is_member and !override_active;
        }
        pub fn noticeTo(self: *@This(), conn: *MockConn, text: []const u8) !void {
            try conn.notices.appendSlice(self.alloc, text);
            try conn.notices.append(self.alloc, '\n');
        }
        pub fn replyNumeric(self: *@This(), conn: *MockConn, code: anytype, _: []const []const u8, _: []const u8) !void {
            const num: u16 = switch (code) {
                .ERR_NOSUCHCHANNEL => 403,
                .ERR_NEEDMOREPARAMS => 461,
                .ERR_CHANOPRIVSNEEDED => 482,
                else => 900,
            };
            try conn.numerics.append(self.alloc, num);
        }
        pub fn worldIdOf(_: *const @This(), _: client_model.ClientId) u64 {
            return 1;
        }
        pub fn accessNowSeconds(_: *const @This()) u64 {
            return 1000;
        }
        pub fn channelEncryptionPolicy(_: *const @This(), _: []const u8) enum { off, optional, required } {
            return .required;
        }
        pub fn channelHistoryPolicy(_: *const @This(), _: []const u8) enum { public, members, opers } {
            return .members;
        }
        pub fn channelAiPolicy(_: *const @This(), _: []const u8) enum { unspecified, no_ai, local_only, server_ai_ok } {
            return .no_ai;
        }
        pub fn channelMembershipVisibility(_: *const @This(), _: []const u8) enum { ordinary, sealed } {
            return .sealed;
        }
    };

    var srv = try MockServer.init(alloc);
    defer srv.deinit();
    var conn = MockConn{};
    defer conn.deinit(alloc);
    const id = client_model.ClientId{ .shard = 0, .slot = 1, .gen = 1 };

    // Concealed room fails closed with 403 for non-member.
    try handleDataPolicy(&srv, id, &conn, &.{"#vault"});
    try std.testing.expectEqualSlices(u16, &.{403}, conn.numerics.items);

    conn.numerics.clearRetainingCapacity();
    try handleInspect(&srv, id, &conn, &.{"#vault"});
    try std.testing.expectEqualSlices(u16, &.{403}, conn.numerics.items);

    // Regular member is refused INSPECT with 482.
    srv.world.is_member = true;
    conn.numerics.clearRetainingCapacity();
    try handleInspect(&srv, id, &conn, &.{"#vault"});
    try std.testing.expectEqualSlices(u16, &.{482}, conn.numerics.items);

    // Channel operator gets full INSPECT, scrubbed and without any secret key values.
    srv.world.is_op = true;
    try handleInspect(&srv, id, &conn, &.{"#vault"});
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "super_secret_chan_key") == null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "top_secret_owner_key") == null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "NOWHISPER") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "e2ee=required") != null);

    // DATA-POLICY for visible room reports +w and +x.
    conn.notices.clearRetainingCapacity();
    try handleDataPolicy(&srv, id, &conn, &.{"#vault"});
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "whisper=blocked_nowhisper") != null);

    // TAGS evaluates tag syntax and redacts bearer tokens if passed.
    conn.notices.clearRetainingCapacity();
    try handleTags(&srv, &conn, &.{"SYS.ALERT"});
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "class=oper_only_local") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "remote_allowed=false") != null);

    conn.notices.clearRetainingCapacity();
    try handleTags(&srv, &conn, &.{"sst_0123456789abcdef0123456789abcdef"});
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "0123456789abcdef") == null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, credential_redaction.redacted_marker) != null);

    // Internal read.marker/* properties are excluded from public property counts.
    try std.testing.expect(isReadMarkerKey("read.marker/alice"));
    try std.testing.expect(isReadMarkerKey("READ.MARKER/bob"));
    try std.testing.expect(!isReadMarkerKey("SUBJECT"));
    const vault = ircx_prop_store.Entity{ .kind = .channel, .id = "#vault" };
    _ = try srv.props.inner.setProp(vault, "read.marker", "timestamp=2026-01-01T00:00:00.000Z", .{ .id = "alice", .access = .owner });
    const synthetic_markers = [_]ircx_prop_store.EntryView{
        .{ .entity = vault, .key = "read.marker/alice", .value = "timestamp=2026-01-01T00:00:00.000Z", .owner = "alice", .access = .owner },
    };
    srv.props.extra = &synthetic_markers;
    conn.notices.clearRetainingCapacity();
    try handleInspect(&srv, id, &conn, &.{"#vault"});
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "props public=2 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.notices.items, "read.marker") == null);
}
