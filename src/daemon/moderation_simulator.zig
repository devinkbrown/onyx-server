// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Oper-gated dry-run moderation policy simulator (`POLICY SIMULATE`, W03/W04/W07/W08).
//!
//! Evaluates what live channel flags (`+m`, `+n`, `+M`, `+U`, `+V`, `+x`, `+a`,
//! `+K`, `+i`, `+N`, `+c`, `+C`, `+f`, `+S`, `+O`, `+A`, `+B`, `+h`, `+s`),
//! channel `+b`/`+Z`/`+e`/`+I` masks, global `SACCESS`, `ContentFilter`,
//! `SLOWMODE`/`LAG`, and channel E2EE policy would do for a candidate
//! `(channel, nick|mask, action, [text_or_reason])` WITHOUT mutating any
//! server, world, or channel state and WITHOUT emitting any real moderation
//! event or rate-limit charge.
//!
//! All user-supplied text, masks, and matched pattern/reason strings are
//! scrubbed via `credential_redaction.redactInto` before output.

const std = @import("std");
const client_model = @import("client.zig");
const credential_redaction = @import("credential_redaction.zig");

pub const Action = enum {
    speak,
    join,
    nick,
    tagmsg,
    media,

    pub fn parse(raw: []const u8) ?Action {
        if (std.ascii.eqlIgnoreCase(raw, "speak")) return .speak;
        if (std.ascii.eqlIgnoreCase(raw, "join")) return .join;
        if (std.ascii.eqlIgnoreCase(raw, "nick")) return .nick;
        if (std.ascii.eqlIgnoreCase(raw, "tagmsg")) return .tagmsg;
        if (std.ascii.eqlIgnoreCase(raw, "media")) return .media;
        return null;
    }

    pub fn token(self: Action) []const u8 {
        return switch (self) {
            .speak => "speak",
            .join => "join",
            .nick => "nick",
            .tagmsg => "tagmsg",
            .media => "media",
        };
    }
};

pub const Verdict = enum {
    allow,
    opmoderate,
    deny,

    pub fn token(self: Verdict) []const u8 {
        return switch (self) {
            .allow => "allow",
            .opmoderate => "opmoderate",
            .deny => "deny",
        };
    }
};

pub const EncryptionPolicy = enum {
    off,
    optional,
    required,

    pub fn token(self: EncryptionPolicy) []const u8 {
        return switch (self) {
            .off => "off",
            .optional => "optional",
            .required => "required",
        };
    }
};

pub const ChannelPolicyFlags = struct {
    moderated: bool = false, // +m
    no_external: bool = false, // +n
    mod_reg: bool = false, // +M
    opmoderate: bool = false, // +U
    nocomicdata: bool = false, // +V
    auditorium: bool = false, // +x
    authonly: bool = false, // +a
    founderkick: bool = false, // +K
    invite_only: bool = false, // +i
    no_nick: bool = false, // +N
    nocolor: bool = false, // +c
    no_ctcp: bool = false, // +C
    noformat: bool = false, // +f
    tls_only: bool = false, // +S
    oper_only: bool = false, // +O
    admin_only: bool = false, // +A
    nobot: bool = false, // +B
    secret: bool = false, // +s
    private: bool = false, // +p
    hidden: bool = false, // +h
};

pub const SimulationInput = struct {
    channel: []const u8,
    channel_exists: bool = true,
    target_input: []const u8,
    resolved_hostmask: []const u8 = "",
    target_nick: []const u8 = "",
    target_account: ?[]const u8 = null,
    target_is_online: bool = false,
    target_is_oper: bool = false,
    target_is_admin: bool = false,
    target_is_tls: bool = true,
    target_is_bot: bool = false,
    target_is_restricted: bool = false,
    is_member: bool = false,
    has_voice: bool = false,
    is_chan_op: bool = false,
    is_chan_founder: bool = false,
    has_invite: bool = false,
    channel_full: bool = false,
    channel_has_key: bool = false,
    flags: ChannelPolicyFlags = .{},
    banned: bool = false,
    quieted: bool = false,
    invexed: bool = false,
    ban_count: usize = 0,
    quiet_count: usize = 0,
    saccess_deny: bool = false,
    saccess_gag: bool = false,
    saccess_grant: bool = false,
    saccess_nochannel: bool = false,
    saccess_nonick: bool = false,
    saccess_holdnick: bool = false,
    content_filter_hit: bool = false,
    slowmode_gap_ms: u64 = 0,
    slowmode_voice_exempt: bool = true,
    slowmode_active_too_soon: bool = false,
    lag_gap_ms: u64 = 0,
    encryption_policy: EncryptionPolicy = .off,
    action: Action,
    text_or_reason: []const u8 = "",
};

pub const SimulationReport = struct {
    action: Action,
    verdict: Verdict,
    reason_code: []const u8,
    summary: []const u8,
    effective_gap_ms: u64 = 0,
    slowmode_gap_ms: u64 = 0,
    lag_gap_ms: u64 = 0,
    encryption_policy: EncryptionPolicy = .off,
    auditorium_restricted: bool = false,
    nocomicdata_blocked: bool = false,
    founderkick_protected: bool = false,
    strips_formatting: bool = false,
    saccess_grant_override: bool = false,
    ban_count: usize = 0,
    quiet_count: usize = 0,
};

/// Scrub any user-supplied string or mask through `credential_redaction.redactInto`.
pub fn scrubText(raw: []const u8, out: []u8) []const u8 {
    return credential_redaction.redactInto(raw, out);
}

fn containsIrcFormatting(text: []const u8) bool {
    for (text) |ch| {
        switch (ch) {
            0x02, 0x03, 0x04, 0x0f, 0x11, 0x16, 0x1d, 0x1e, 0x1f => return true,
            else => {},
        }
    }
    return false;
}

fn isBlockableCtcp(text: []const u8) bool {
    if (text.len < 2 or text[0] != 0x01 or text[text.len - 1] != 0x01) return false;
    const inner = text[1 .. text.len - 1];
    if (std.ascii.startsWithIgnoreCase(inner, "ACTION")) {
        return !(inner.len == 6 or inner[6] == ' ');
    }
    return true;
}

fn looksLikeRoomEnvelope(text: []const u8) bool {
    return std.mem.startsWith(u8, text, "ONYXROOM1 ");
}

fn baseReport(input: SimulationInput, verdict: Verdict, reason_code: []const u8, summary: []const u8) SimulationReport {
    const slow_exempt = input.target_is_oper or (input.slowmode_voice_exempt and input.has_voice);
    const effective_gap = @max(if (slow_exempt) 0 else input.slowmode_gap_ms, input.lag_gap_ms);
    return .{
        .action = input.action,
        .verdict = verdict,
        .reason_code = reason_code,
        .summary = summary,
        .effective_gap_ms = effective_gap,
        .slowmode_gap_ms = input.slowmode_gap_ms,
        .lag_gap_ms = input.lag_gap_ms,
        .encryption_policy = input.encryption_policy,
        .auditorium_restricted = input.flags.auditorium and !input.has_voice and !input.target_is_oper,
        .nocomicdata_blocked = input.flags.nocomicdata and !input.is_chan_op and !input.target_is_oper,
        .founderkick_protected = input.flags.founderkick,
        .strips_formatting = input.flags.noformat and input.encryption_policy != .required,
        .saccess_grant_override = input.saccess_grant,
        .ban_count = input.ban_count,
        .quiet_count = input.quiet_count,
    };
}

fn evaluateSpeechLike(input: SimulationInput, allow_opmoderate: bool) SimulationReport {
    if (!input.channel_exists) {
        return baseReport(input, .deny, "NO_SUCH_CHANNEL", "Channel does not exist");
    }
    if (input.saccess_deny and !input.target_is_oper) {
        return baseReport(input, .deny, "SACCESS_DENY", "Blocked by server-wide SACCESS DENY");
    }
    if (input.saccess_gag and !input.target_is_oper) {
        return baseReport(input, .deny, "SACCESS_GAG", "Silenced by server-wide SACCESS GAG");
    }
    if (!input.is_member and input.flags.no_external and !input.target_is_oper) {
        return baseReport(input, .deny, "NO_EXTERNAL_+n", "Channel mode +n blocks external messages");
    }
    if (input.banned and !input.target_is_oper) {
        return baseReport(input, .deny, "CHANNEL_BAN_+b", "Target matches channel +b ban (not exempted by +e)");
    }

    var opmod_route = false;
    if (input.flags.moderated and !input.has_voice and !input.target_is_oper) {
        if (allow_opmoderate and input.flags.opmoderate) {
            opmod_route = true;
        } else {
            return baseReport(input, .deny, "MODERATED_+m", "Channel mode +m requires +v or channel operator status");
        }
    }
    if (input.flags.mod_reg and input.target_account == null and !input.has_voice and !input.target_is_oper) {
        if (allow_opmoderate and input.flags.opmoderate) {
            opmod_route = true;
        } else {
            return baseReport(input, .deny, "MOD_REG_+M", "Channel mode +M requires an authenticated account or +v");
        }
    }
    if (input.quieted and !input.has_voice and !input.target_is_oper) {
        if (allow_opmoderate and input.flags.opmoderate) {
            opmod_route = true;
        } else {
            return baseReport(input, .deny, "QUIETED_+Z", "Target matches channel +Z quiet mask");
        }
    }

    if (input.action == .speak) {
        if (!input.is_chan_op and !input.target_is_oper and input.flags.nocolor and containsIrcFormatting(input.text_or_reason)) {
            return baseReport(input, .deny, "NOCOLOR_+c", "Channel mode +c blocks formatted or colored text");
        }
        if (!input.is_chan_op and !input.target_is_oper and input.flags.no_ctcp and isBlockableCtcp(input.text_or_reason)) {
            return baseReport(input, .deny, "NO_CTCP_+C", "Channel mode +C blocks non-ACTION CTCP");
        }
        if (input.encryption_policy != .required and !input.target_is_oper and input.content_filter_hit) {
            return baseReport(input, .deny, "CONTENT_FILTER", "Message text matches global ContentFilter");
        }
        if (input.encryption_policy == .required and input.text_or_reason.len > 0 and !looksLikeRoomEnvelope(input.text_or_reason)) {
            return baseReport(input, .deny, "E2EE_REQUIRED", "Room encryption-policy=required rejects plaintext body without ONYXROOM1 envelope");
        }
    }

    const slow_exempt = input.target_is_oper or (input.slowmode_voice_exempt and input.has_voice);
    const effective_gap = @max(if (slow_exempt) 0 else input.slowmode_gap_ms, input.lag_gap_ms);
    if (effective_gap > 0 and input.slowmode_active_too_soon) {
        return baseReport(input, .deny, "SLOWMODE_OR_LAG", "Sender is within active SLOWMODE/LAG cooldown");
    }

    if (opmod_route) {
        return baseReport(input, .opmoderate, "OPMODERATE_+U", "Held for channel operators (+U) rather than broadcast");
    }
    return baseReport(input, .allow, "ALLOWED", "Permitted under current channel and global policy");
}

fn evaluateJoin(input: SimulationInput) SimulationReport {
    if (input.saccess_deny and !input.target_is_oper) {
        return baseReport(input, .deny, "SACCESS_DENY", "Blocked by server-wide SACCESS DENY");
    }
    if (input.saccess_nochannel and !input.saccess_grant and !input.target_is_oper) {
        return baseReport(input, .deny, "SACCESS_NOCHANNEL", "Channel blocked by server-wide SACCESS NOCHANNEL");
    }
    if (input.target_is_restricted and !input.target_is_oper) {
        return baseReport(input, .deny, "RESTRICTED", "Quarantined/restricted target cannot join channels");
    }
    if (!input.channel_exists) {
        return baseReport(input, .allow, "CREATE_CHANNEL", "Channel does not exist yet; join would create it");
    }
    if (input.flags.tls_only and !input.target_is_tls and !input.target_is_oper) {
        return baseReport(input, .deny, "TLS_ONLY_+S", "Channel mode +S requires a TLS session");
    }
    if (input.flags.nobot and input.target_is_bot and !input.target_is_oper) {
        return baseReport(input, .deny, "NOBOT_+B", "Channel mode +B blocks bot connections (+B)");
    }
    if (input.flags.oper_only and !input.target_is_oper) {
        return baseReport(input, .deny, "OPER_ONLY_+O", "Channel mode +O requires IRC operator status");
    }
    if (input.flags.admin_only and !input.target_is_admin) {
        return baseReport(input, .deny, "ADMIN_ONLY_+A", "Channel mode +A requires server administrator status");
    }
    if (input.flags.authonly and input.target_account == null and !input.target_is_oper) {
        return baseReport(input, .deny, "AUTHONLY_+a", "Channel mode +a requires an authenticated account");
    }
    if (input.banned and !input.target_is_oper) {
        return baseReport(input, .deny, "CHANNEL_BAN_+b", "Target matches channel +b ban (not exempted by +e)");
    }
    if (input.flags.invite_only and !input.has_invite and !input.invexed and !input.target_is_oper) {
        return baseReport(input, .deny, "INVITE_ONLY_+i", "Channel mode +i requires an INVITE or +I exception");
    }
    if (input.channel_has_key and !input.target_is_oper and input.text_or_reason.len == 0) {
        return baseReport(input, .deny, "KEY_REQUIRED_+k", "Channel mode +k requires a channel key");
    }
    if (input.channel_full and !input.target_is_oper) {
        return baseReport(input, .deny, "CHANNEL_FULL_+l", "Channel has reached its +l member limit");
    }
    return baseReport(input, .allow, "ALLOWED", "Join permitted under current channel and global policy");
}

fn evaluateNick(input: SimulationInput) SimulationReport {
    if (input.saccess_deny and !input.target_is_oper) {
        return baseReport(input, .deny, "SACCESS_DENY", "Blocked by server-wide SACCESS DENY");
    }
    if (input.saccess_nonick and !input.target_is_oper) {
        return baseReport(input, .deny, "SACCESS_NONICK", "Nickname blocked by server-wide SACCESS NONICK");
    }
    if (input.saccess_holdnick and !input.saccess_grant and !input.target_is_oper) {
        return baseReport(input, .deny, "SACCESS_HOLDNICK", "Nickname reserved by SACCESS HOLDNICK without GRANT");
    }
    if (input.channel_exists and input.is_member and input.flags.no_nick and !input.is_chan_op and !input.target_is_oper) {
        return baseReport(input, .deny, "NO_NICK_+N", "Channel mode +N blocks nick changes for non-ops");
    }
    if (input.channel_exists and input.banned and !input.target_is_oper) {
        return baseReport(input, .deny, "CHANNEL_BAN_+b", "Target is banned (+b) in channel");
    }
    return baseReport(input, .allow, "ALLOWED", "Nick change permitted under current policy");
}

fn evaluateMedia(input: SimulationInput) SimulationReport {
    if (!input.channel_exists) {
        return baseReport(input, .deny, "NO_SUCH_CHANNEL", "Channel does not exist");
    }
    if (input.saccess_deny and !input.target_is_oper) {
        return baseReport(input, .deny, "SACCESS_DENY", "Blocked by server-wide SACCESS DENY");
    }
    if (input.saccess_gag and !input.target_is_oper) {
        return baseReport(input, .deny, "SACCESS_GAG", "Silenced by server-wide SACCESS GAG");
    }
    if (!input.is_member and !input.target_is_oper) {
        return baseReport(input, .deny, "NOT_ON_CHANNEL", "Media publish requires active channel membership");
    }
    if (input.banned and !input.target_is_oper) {
        return baseReport(input, .deny, "CHANNEL_BAN_+b", "Target matches channel +b ban");
    }
    if (input.flags.moderated and !input.has_voice and !input.target_is_oper) {
        return baseReport(input, .deny, "MODERATED_+m", "Channel mode +m restricts unvoiced media publishing");
    }
    if (input.quieted and !input.has_voice and !input.target_is_oper) {
        return baseReport(input, .deny, "QUIETED_+Z", "Channel +Z quiet mask blocks media publishing");
    }
    return baseReport(input, .allow, "ALLOWED", "Media publish permitted under current channel policy");
}

/// Pure, deterministic, allocation-free policy evaluator.
pub fn evaluateSimulation(input: SimulationInput) SimulationReport {
    return switch (input.action) {
        .speak => evaluateSpeechLike(input, true),
        .tagmsg => evaluateSpeechLike(input, false),
        .join => evaluateJoin(input),
        .nick => evaluateNick(input),
        .media => evaluateMedia(input),
    };
}

fn extractNickFromTarget(target: []const u8) []const u8 {
    const end = std.mem.indexOfAny(u8, target, "!@") orelse target.len;
    return target[0..end];
}

fn synthesizeMask(target: []const u8, buf: []u8) []const u8 {
    if (std.mem.indexOfScalar(u8, target, '!') != null and std.mem.indexOfScalar(u8, target, '@') != null) {
        const n = @min(target.len, buf.len);
        @memcpy(buf[0..n], target[0..n]);
        return buf[0..n];
    }
    if (std.mem.indexOfScalar(u8, target, '@') != null) {
        return std.fmt.bufPrint(buf, "*!{s}", .{target}) catch target;
    }
    return std.fmt.bufPrint(buf, "{s}!*@*", .{target}) catch target;
}

fn mapEncryptionPolicy(policy: anytype) EncryptionPolicy {
    return switch (policy) {
        .off => .off,
        .optional => .optional,
        .required => .required,
    };
}

fn readChannelFlags(world: anytype, channel: []const u8) ChannelPolicyFlags {
    return .{
        .moderated = world.channelHasFlag(channel, .moderated),
        .no_external = world.channelHasFlag(channel, .no_external),
        .mod_reg = world.channelHasFlag(channel, .mod_reg),
        .opmoderate = world.channelHasExtFlag(channel, .opmoderate),
        .nocomicdata = world.channelHasExtFlag(channel, .nocomicdata),
        .auditorium = world.channelHasExtFlag(channel, .auditorium),
        .authonly = world.channelHasExtFlag(channel, .authonly),
        .founderkick = world.channelHasExtFlag(channel, .founderkick),
        .invite_only = world.channelHasFlag(channel, .invite_only),
        .no_nick = world.channelHasFlag(channel, .no_nick),
        .nocolor = world.channelHasExtFlag(channel, .nocolor),
        .no_ctcp = world.channelHasFlag(channel, .no_ctcp),
        .noformat = world.channelHasExtFlag(channel, .noformat),
        .tls_only = world.channelHasFlag(channel, .tls_only),
        .oper_only = world.channelHasFlag(channel, .oper_only),
        .admin_only = world.channelHasFlag(channel, .admin_only),
        .nobot = world.channelHasExtFlag(channel, .nobot),
        .secret = world.channelHasFlag(channel, .secret),
        .private = world.isPrivate(channel),
        .hidden = world.isHidden(channel),
    };
}

fn emitRedactedNotice(self: anytype, conn: anytype, raw: []const u8) !void {
    var red_buf: [512]u8 = undefined;
    const clean = scrubText(raw, &red_buf);
    try self.noticeTo(conn, clean);
}

fn joinTrailingArgs(args: []const []const u8, buf: []u8) []const u8 {
    if (args.len == 0) return "";
    if (args.len == 1) return args[0];
    var len: usize = 0;
    for (args, 0..) |part, idx| {
        if (idx > 0) {
            if (len >= buf.len) break;
            buf[len] = ' ';
            len += 1;
        }
        const avail = buf.len - len;
        const copy_len = @min(part.len, avail);
        @memcpy(buf[len .. len + copy_len], part[0..copy_len]);
        len += copy_len;
    }
    return buf[0..len];
}

/// Read-only live inspector + dry-run evaluator for:
/// `POLICY SIMULATE <channel> <nick|mask> <action> [text_or_reason]`
pub fn handleCommand(self: anytype, conn: anytype, parsed: anytype) !void {
    if (!conn.session.isOper()) {
        try self.replyNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission Denied- You're not an IRC operator");
        return;
    }

    const params = parsed.paramSlice();
    const args = if (params.len >= 1 and std.ascii.eqlIgnoreCase(params[0], "SIMULATE"))
        params[1..]
    else
        params;

    if (args.len < 3) {
        try self.noticeTo(conn, "Usage: POLICY SIMULATE <channel> <nick|mask> <action> [text_or_reason]");
        return;
    }

    const channel = args[0];
    const target_input = args[1];
    const action = Action.parse(args[2]) orelse {
        try self.noticeTo(conn, "POLICY SIMULATE: invalid action (expected speak, join, nick, tagmsg, or media)");
        return;
    };

    if (channel.len < 2 or (channel[0] != '#' and channel[0] != '&')) {
        try self.noticeTo(conn, "POLICY SIMULATE: channel must start with # or &");
        return;
    }
    if (target_input.len == 0) {
        try self.noticeTo(conn, "Usage: POLICY SIMULATE <channel> <nick|mask> <action> [text_or_reason]");
        return;
    }

    var text_buf: [512]u8 = undefined;
    const text_or_reason = if (args.len >= 4) joinTrailingArgs(args[3..], &text_buf) else "";

    const channel_exists = self.world.channelExists(channel);
    const flags = if (channel_exists) readChannelFlags(&self.world, channel) else ChannelPolicyFlags{};

    const target_nick = extractNickFromTarget(target_input);
    var mask_buf: [256]u8 = undefined;
    var resolved_mask = synthesizeMask(target_input, &mask_buf);

    var target_account: ?[]const u8 = null;
    var target_is_online = false;
    var target_is_oper = false;
    var target_is_admin = false;
    var target_is_tls = true;
    var target_is_bot = false;
    var target_is_restricted = false;
    var is_member = false;
    var has_voice = false;
    var is_chan_op = false;
    var is_chan_founder = false;
    var has_invite = false;

    if (target_nick.len > 0) {
        if (self.world.findNick(target_nick)) |wid| {
            const cid = client_model.ClientId{ .shard = wid.shard, .slot = wid.slot, .gen = wid.gen };
            if (self.connFor(cid)) |tconn| {
                target_is_online = true;
                target_account = tconn.session.account();
                target_is_oper = tconn.session.isOper();
                target_is_admin = tconn.session.isAdmin();
                target_is_tls = tconn.is_tls;
                target_is_bot = tconn.session.umodes.contains(.bot);
                target_is_restricted = tconn.session.isRestricted();
                resolved_mask = std.fmt.bufPrint(&mask_buf, "{s}!{s}@{s}", .{
                    tconn.session.displayName(),
                    tconn.session.username(),
                    tconn.session.host(),
                }) catch resolved_mask;
            }
            if (channel_exists) {
                is_member = self.world.isMember(channel, wid);
                if (self.world.memberModes(channel, wid)) |mm| {
                    has_voice = mm.canSpeakModerated();
                    is_chan_op = mm.isOperator();
                    is_chan_founder = mm.contains(.founder);
                }
                has_invite = self.world.hasInvite(channel, wid);
            }
        }
    }

    const bans = if (channel_exists) self.world.bansOf(channel) else null;
    const mutes = if (channel_exists) self.world.mutesOf(channel) else null;
    const banned = if (channel_exists) self.world.isBanned(channel, resolved_mask) else false;
    const quieted = if (channel_exists) self.world.isMuted(channel, resolved_mask) else false;
    const invexed = if (channel_exists) self.world.isInvexed(channel, resolved_mask) else false;

    const channel_full = if (channel_exists) blk: {
        if (self.world.channelLimit(channel)) |lim| {
            break :blk self.world.memberCount(channel) >= lim;
        }
        break :blk false;
    } else false;
    const channel_has_key = if (channel_exists) (self.world.channelKey(channel) != null) else false;

    const nick_for_saccess = if (action == .nick and text_or_reason.len > 0) text_or_reason else target_nick;
    const saccess_deny = self.saccess.matchHostmask(.deny, resolved_mask) != null;
    const saccess_gag = self.saccess.matchHostmask(.gag, resolved_mask) != null;
    const saccess_grant = self.saccess.matchHostmask(.grant, resolved_mask) != null;
    const saccess_nochannel = self.saccess.matchChannel(channel) != null;
    const saccess_nonick = if (nick_for_saccess.len > 0) self.saccess.matchNick(nick_for_saccess) != null else false;
    const saccess_holdnick = if (nick_for_saccess.len > 0) self.saccess.matchHoldNick(nick_for_saccess) != null else false;

    const filter_hit = if (action == .speak and text_or_reason.len > 0)
        self.content_filter.matches(text_or_reason)
    else
        false;

    const slowmode_ms = self.channelSlowmodeGapMs(channel);
    const lag_ms = self.channelLagGapMs(channel);
    const slow_exempt_cfg = if (@hasDecl(@TypeOf(self.*), "channelSlowmodeVoiceExempt"))
        self.channelSlowmodeVoiceExempt(channel)
    else
        true;
    const slow_exempt = target_is_oper or (slow_exempt_cfg and has_voice);
    const eff_gap_ms = @max(if (slow_exempt) 0 else slowmode_ms, lag_ms);
    const slow_too_soon = if (eff_gap_ms > 0 and target_nick.len > 0 and @hasDecl(@TypeOf(self.*), "slowmodeTooSoon"))
        self.slowmodeTooSoon(channel, target_nick, eff_gap_ms)
    else
        false;

    const enc_policy = mapEncryptionPolicy(self.channelEncryptionPolicy(channel));

    const input = SimulationInput{
        .channel = channel,
        .channel_exists = channel_exists,
        .target_input = target_input,
        .resolved_hostmask = resolved_mask,
        .target_nick = target_nick,
        .target_account = target_account,
        .target_is_online = target_is_online,
        .target_is_oper = target_is_oper,
        .target_is_admin = target_is_admin,
        .target_is_tls = target_is_tls,
        .target_is_bot = target_is_bot,
        .target_is_restricted = target_is_restricted,
        .is_member = is_member,
        .has_voice = has_voice,
        .is_chan_op = is_chan_op,
        .is_chan_founder = is_chan_founder,
        .has_invite = has_invite,
        .channel_full = channel_full,
        .channel_has_key = channel_has_key,
        .flags = flags,
        .banned = banned,
        .quieted = quieted,
        .invexed = invexed,
        .ban_count = if (bans) |b| b.len else 0,
        .quiet_count = if (mutes) |m| m.len else 0,
        .saccess_deny = saccess_deny,
        .saccess_gag = saccess_gag,
        .saccess_grant = saccess_grant,
        .saccess_nochannel = saccess_nochannel,
        .saccess_nonick = saccess_nonick,
        .saccess_holdnick = saccess_holdnick,
        .content_filter_hit = filter_hit,
        .slowmode_gap_ms = slowmode_ms,
        .slowmode_voice_exempt = slow_exempt_cfg,
        .slowmode_active_too_soon = slow_too_soon,
        .lag_gap_ms = lag_ms,
        .encryption_policy = enc_policy,
        .action = action,
        .text_or_reason = text_or_reason,
    };

    const report = evaluateSimulation(input);

    var line_buf: [512]u8 = undefined;
    const summary_line = std.fmt.bufPrint(
        &line_buf,
        "POLICY SIMULATE channel={s} target={s} action={s} verdict={s} reason={s} dry_run=true",
        .{
            channel,
            resolved_mask,
            report.action.token(),
            report.verdict.token(),
            report.reason_code,
        },
    ) catch return;
    try emitRedactedNotice(self, conn, summary_line);

    const detail_line = std.fmt.bufPrint(
        &line_buf,
        "POLICY SIMULATE flags=+m:{s},+n:{s},+U:{s},+V:{s},+x:{s},+a:{s},+K:{s} bans={d} quiets={d} slowmode_ms={d} lag_ms={d} e2ee={s} filter_hit={s}",
        .{
            boolStr(flags.moderated),
            boolStr(flags.no_external),
            boolStr(flags.opmoderate),
            boolStr(flags.nocomicdata),
            boolStr(flags.auditorium),
            boolStr(flags.authonly),
            boolStr(flags.founderkick),
            report.ban_count,
            report.quiet_count,
            report.slowmode_gap_ms,
            report.lag_gap_ms,
            report.encryption_policy.token(),
            boolStr(filter_hit),
        },
    ) catch return;
    try emitRedactedNotice(self, conn, detail_line);

    if (text_or_reason.len > 0) {
        const text_line = std.fmt.bufPrint(
            &line_buf,
            "POLICY SIMULATE detail={s} input={s}",
            .{ report.summary, text_or_reason },
        ) catch return;
        try emitRedactedNotice(self, conn, text_line);
    } else {
        const note_line = std.fmt.bufPrint(
            &line_buf,
            "POLICY SIMULATE detail={s}",
            .{report.summary},
        ) catch return;
        try emitRedactedNotice(self, conn, note_line);
    }
}

fn boolStr(b: bool) []const u8 {
    return if (b) "1" else "0";
}

// ============================================================================
// Unit Tests
// ============================================================================

test "moderation_simulator: pure evaluation covers +m/+U/+n/+Z/+a/+V/+x/+K and slowmode/e2ee" {
    const testing = std.testing;

    // +m without +U denies unvoiced speak
    const m_deny = evaluateSimulation(.{
        .channel = "#room",
        .target_input = "alice",
        .is_member = true,
        .flags = .{ .moderated = true, .no_external = true },
        .action = .speak,
        .text_or_reason = "hello",
    });
    try testing.expectEqual(Verdict.deny, m_deny.verdict);
    try testing.expectEqualStrings("MODERATED_+m", m_deny.reason_code);

    // +m with +U routes speak to opmoderate, while tagmsg stays hard-denied
    const mu_speak = evaluateSimulation(.{
        .channel = "#room",
        .target_input = "alice",
        .is_member = true,
        .flags = .{ .moderated = true, .opmoderate = true, .auditorium = true, .founderkick = true, .nocomicdata = true },
        .action = .speak,
        .text_or_reason = "hello",
    });
    try testing.expectEqual(Verdict.opmoderate, mu_speak.verdict);
    try testing.expectEqualStrings("OPMODERATE_+U", mu_speak.reason_code);
    try testing.expect(mu_speak.auditorium_restricted);
    try testing.expect(mu_speak.founderkick_protected);
    try testing.expect(mu_speak.nocomicdata_blocked);

    const mu_tagmsg = evaluateSimulation(.{
        .channel = "#room",
        .target_input = "alice",
        .is_member = true,
        .flags = .{ .moderated = true, .opmoderate = true },
        .action = .tagmsg,
    });
    try testing.expectEqual(Verdict.deny, mu_tagmsg.verdict);

    // +n blocks external speaker
    const ext_deny = evaluateSimulation(.{
        .channel = "#room",
        .target_input = "outsider",
        .is_member = false,
        .flags = .{ .no_external = true },
        .action = .speak,
    });
    try testing.expectEqual(Verdict.deny, ext_deny.verdict);
    try testing.expectEqualStrings("NO_EXTERNAL_+n", ext_deny.reason_code);

    // +a blocks unauthenticated join
    const auth_deny = evaluateSimulation(.{
        .channel = "#vault",
        .target_input = "guest",
        .target_account = null,
        .flags = .{ .authonly = true },
        .action = .join,
    });
    try testing.expectEqual(Verdict.deny, auth_deny.verdict);
    try testing.expectEqualStrings("AUTHONLY_+a", auth_deny.reason_code);

    // E2EE required blocks plaintext speak, admits ONYXROOM1 envelope
    const e2ee_deny = evaluateSimulation(.{
        .channel = "#e2ee",
        .target_input = "alice",
        .is_member = true,
        .encryption_policy = .required,
        .action = .speak,
        .text_or_reason = "plaintext secret",
    });
    try testing.expectEqual(Verdict.deny, e2ee_deny.verdict);
    try testing.expectEqualStrings("E2EE_REQUIRED", e2ee_deny.reason_code);

    const e2ee_ok = evaluateSimulation(.{
        .channel = "#e2ee",
        .target_input = "alice",
        .is_member = true,
        .encryption_policy = .required,
        .action = .speak,
        .text_or_reason = "ONYXROOM1 AAAA",
    });
    try testing.expectEqual(Verdict.allow, e2ee_ok.verdict);

    // Slowmode / LAG cooldown denial
    const slow_deny = evaluateSimulation(.{
        .channel = "#slow",
        .target_input = "alice",
        .is_member = true,
        .slowmode_gap_ms = 5000,
        .lag_gap_ms = 2000,
        .slowmode_active_too_soon = true,
        .action = .speak,
    });
    try testing.expectEqual(Verdict.deny, slow_deny.verdict);
    try testing.expectEqual(@as(u64, 5000), slow_deny.effective_gap_ms);
}

test "moderation_simulator: scrubText redacts bearer credentials in simulated text/mask" {
    const testing = std.testing;
    var buf: [256]u8 = undefined;
    const scrubbed = scrubText("msg token=sst_0123456789abcdef0123456789abcdef", &buf);
    try testing.expect(std.mem.indexOf(u8, scrubbed, "sst_0123456789abcdef") == null);
    try testing.expect(std.mem.indexOf(u8, scrubbed, credential_redaction.redacted_marker) != null);
}

test "moderation_simulator: handleCommand enforces oper gate, inspects read-only, and redacts output" {
    const testing = std.testing;

    const MockParsed = struct {
        params: []const []const u8,
        pub fn paramSlice(self: *const @This()) []const []const u8 {
            return self.params;
        }
    };
    const MockSession = struct {
        oper: bool = false,
        nick: []const u8 = "op1",
        user: []const u8 = "op",
        vis_host: []const u8 = "op.staff.onyx",
        acct: ?[]const u8 = "op1",
        admin: bool = false,
        restricted: bool = false,
        umodes: struct {
            bot: bool = false,
            pub fn contains(self: *const @This(), m: anytype) bool {
                _ = self;
                _ = m;
                return false;
            }
        } = .{},
        pub fn isOper(self: *const @This()) bool {
            return self.oper;
        }
        pub fn isAdmin(self: *const @This()) bool {
            return self.admin;
        }
        pub fn isRestricted(self: *const @This()) bool {
            return self.restricted;
        }
        pub fn account(self: *const @This()) ?[]const u8 {
            return self.acct;
        }
        pub fn displayName(self: *const @This()) []const u8 {
            return self.nick;
        }
        pub fn username(self: *const @This()) []const u8 {
            return self.user;
        }
        pub fn host(self: *const @This()) []const u8 {
            return self.vis_host;
        }
    };
    const MockConn = struct {
        session: MockSession = .{},
        is_tls: bool = true,
        out: std.ArrayListUnmanaged(u8) = .empty,
        numerics: usize = 0,
    };
    const ListEntry = struct { mask: []const u8 };
    const MockWorld = struct {
        bans: [1]ListEntry = .{.{ .mask = "bad!*@*" }},
        pub fn channelExists(_: *const @This(), name: []const u8) bool {
            return std.ascii.eqlIgnoreCase(name, "#moderated");
        }
        pub fn channelHasFlag(_: *const @This(), _: []const u8, mode: anytype) bool {
            return mode == .moderated or mode == .no_external;
        }
        pub fn channelHasExtFlag(_: *const @This(), _: []const u8, flag: anytype) bool {
            return flag == .opmoderate or flag == .auditorium;
        }
        pub fn isPrivate(_: *const @This(), _: []const u8) bool {
            return false;
        }
        pub fn isHidden(_: *const @This(), _: []const u8) bool {
            return false;
        }
        pub fn findNick(_: *const @This(), _: []const u8) ?client_model.ClientId {
            return null;
        }
        pub fn bansOf(self: *const @This(), _: []const u8) ?[]const ListEntry {
            return &self.bans;
        }
        pub fn mutesOf(_: *const @This(), _: []const u8) ?[]const ListEntry {
            return &.{};
        }
        pub fn isBanned(_: *const @This(), _: []const u8, mask: []const u8) bool {
            return std.mem.startsWith(u8, mask, "bad!");
        }
        pub fn isMuted(_: *const @This(), _: []const u8, _: []const u8) bool {
            return false;
        }
        pub fn isInvexed(_: *const @This(), _: []const u8, _: []const u8) bool {
            return false;
        }
        pub fn channelLimit(_: *const @This(), _: []const u8) ?u32 {
            return null;
        }
        pub fn memberCount(_: *const @This(), _: []const u8) usize {
            return 1;
        }
        pub fn channelKey(_: *const @This(), _: []const u8) ?[]const u8 {
            return null;
        }
        pub fn isMember(_: *const @This(), _: []const u8, _: client_model.ClientId) bool {
            return false;
        }
        pub fn memberModes(_: *const @This(), _: []const u8, _: client_model.ClientId) ?struct {
            pub fn canSpeakModerated(_: *const @This()) bool {
                return false;
            }
            pub fn isOperator(_: *const @This()) bool {
                return false;
            }
            pub fn contains(_: *const @This(), _: anytype) bool {
                return false;
            }
        } {
            return null;
        }
        pub fn hasInvite(_: *const @This(), _: []const u8, _: client_model.ClientId) bool {
            return false;
        }
    };
    const MockServer = struct {
        allocator: std.mem.Allocator,
        world: MockWorld = .{},
        saccess: struct {
            pub fn matchHostmask(_: *const @This(), _: anytype, _: []const u8) ?u8 {
                return null;
            }
            pub fn matchChannel(_: *const @This(), _: []const u8) ?u8 {
                return null;
            }
            pub fn matchNick(_: *const @This(), _: []const u8) ?u8 {
                return null;
            }
            pub fn matchHoldNick(_: *const @This(), _: []const u8) ?u8 {
                return null;
            }
        } = .{},
        content_filter: struct {
            pub fn matches(_: *const @This(), text: []const u8) bool {
                return std.mem.indexOf(u8, text, "badword") != null;
            }
        } = .{},
        events_emitted: usize = 0,

        pub fn connFor(_: *const @This(), _: client_model.ClientId) ?*MockConn {
            return null;
        }
        pub fn channelSlowmodeGapMs(_: *const @This(), _: []const u8) u64 {
            return 3000;
        }
        pub fn channelLagGapMs(_: *const @This(), _: []const u8) u64 {
            return 1000;
        }
        pub fn channelSlowmodeVoiceExempt(_: *const @This(), _: []const u8) bool {
            return true;
        }
        pub fn slowmodeTooSoon(_: *const @This(), _: []const u8, _: []const u8, _: u64) bool {
            return false;
        }
        pub fn channelEncryptionPolicy(_: *const @This(), _: []const u8) EncryptionPolicy {
            return .optional;
        }
        pub fn noticeTo(self: *@This(), conn: *MockConn, text: []const u8) !void {
            try conn.out.appendSlice(self.allocator, text);
            try conn.out.appendSlice(self.allocator, "\n");
        }
        pub fn replyNumeric(self: *@This(), conn: *MockConn, code: anytype, _: []const []const u8, msg: []const u8) !void {
            _ = code;
            conn.numerics += 1;
            try conn.out.appendSlice(self.allocator, msg);
            try conn.out.appendSlice(self.allocator, "\n");
        }
    };

    var srv = MockServer{ .allocator = testing.allocator };

    // Non-oper denied
    var non_oper = MockConn{ .session = .{ .oper = false } };
    defer non_oper.out.deinit(testing.allocator);
    const cmd = MockParsed{ .params = &.{ "SIMULATE", "#moderated", "bad!u@h", "join" } };
    try handleCommand(&srv, &non_oper, &cmd);
    try testing.expectEqual(@as(usize, 1), non_oper.numerics);
    try testing.expectEqual(@as(usize, 0), srv.events_emitted);

    // Oper simulation runs dry-run and scrubs credentials
    var oper = MockConn{ .session = .{ .oper = true } };
    defer oper.out.deinit(testing.allocator);
    const sim = MockParsed{ .params = &.{ "SIMULATE", "#moderated", "bad!u@h", "speak", "Bearer topsecret_tok" } };
    try handleCommand(&srv, &oper, &sim);
    try testing.expectEqual(@as(usize, 0), srv.events_emitted);
    try testing.expect(std.mem.indexOf(u8, oper.out.items, "verdict=deny") != null);
    try testing.expect(std.mem.indexOf(u8, oper.out.items, "reason=NO_EXTERNAL_+n") != null);
    try testing.expect(std.mem.indexOf(u8, oper.out.items, "topsecret_tok") == null);
    try testing.expect(std.mem.indexOf(u8, oper.out.items, credential_redaction.redacted_marker) != null);
}
