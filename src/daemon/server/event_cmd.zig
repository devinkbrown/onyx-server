// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `EVENT` / `OBSERVE` subscriptions, media lifecycle E2EE validation, and
//! channel/member/user event dispatch extracted from `server.zig`.

const std = @import("std");

const server_mod = @import("../server.zig");
const messaging_cmd = @import("messaging_cmd.zig");
const account_identity = @import("../../proto/account_identity.zig");
const client_model = @import("../client.zig");
const cloak = @import("../../proto/cloak.zig");
const dispatch = @import("../dispatch.zig");
const event_history_mod = @import("../event_history.zig");
const event_spine = @import("../event_spine.zig");
const ircx_event_advisor = @import("../ircx_event_advisor.zig");
const ircx_prop_store = @import("../../proto/ircx_prop_store.zig");
const monitor = @import("../../proto/monitor.zig");
const observe_event = @import("../../proto/observe_event.zig");
const observe_mod = @import("../observe.zig");
const proofmark = @import("../proofmark.zig");

const ClientPrefixBuffer = server_mod.ClientPrefixBuffer;
const ConnState = server_mod.ConnState;
const activity = server_mod.activity;
const appendToConn = server_mod.appendToConn;
const auditorium = server_mod.auditorium;
const auditoriumRank = server_mod.LinuxServer.auditoriumRank;
const base64url = server_mod.base64url;
const clientPrefix = server_mod.clientPrefix;
const clientPrefixParts = server_mod.clientPrefixParts;
const default_host = server_mod.default_host;
const default_reply_bytes = server_mod.default_reply_bytes;
const formatRelativeAge = server_mod.formatRelativeAge;
const idFromToken = server_mod.idFromToken;
const irc_line = server_mod.irc_line;
const isAsciiDigits = server_mod.isAsciiDigits;
const list = server_mod.list;
const monitorIdFromClient = server_mod.monitorIdFromClient;
const platform = server_mod.platform;
const queueNumeric = server_mod.queueNumeric;
const reactor_fabric = server_mod.reactor_fabric;
const sessions_mod = server_mod.sessions_mod;
const trustedOrigin = server_mod.trustedOrigin;
const slotClientId = server_mod.LinuxServer.slotClientId;
const worldIdFromClient = server_mod.worldIdFromClient;
const writeJsonEscaped = server_mod.writeJsonEscaped;

/// EVENT ADD|CHANGE|DELETE|CLEAR|LIST — IRCX EVENT subscription control.
/// Opers manage IRCX CHANNEL/MEMBER/USER subscriptions with
/// per-type subject masks; delivery maps those IRCX types onto Event Spine
/// categories while replies stay on the IRCX numeric surface.
pub fn handleEvent(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const params = parsed.paramSlice();
    const is_oper = conn.session.isOper();
    // Operators retain the full Event Spine command (gated by the
    // `event_subscribe` privilege). Ordinary clients may LIST/ADD/CHANGE/
    // DELETE/CLEAR the channel-scoped types CHANNEL, MEMBER, and MEDIA.
    // USER, category feeds, BROADCAST, and OBSERVE stay operator-only.
    // Delivery of CHANNEL, MEMBER, and MEDIA still requires membership.
    if (is_oper and !self.requirePriv(conn, .event_subscribe)) return;
    // EVENT BROADCAST :<message> — send an oper announce (the former WALLOPS,
    // now folded into the Event Spine): delivered as a chatsvc `:<srv> EVENT
    // <oper> <message>` line to every announce-subscribed operator.
    if (params.len > 0 and std.ascii.eqlIgnoreCase(params[0], "BROADCAST")) {
        if (!is_oper) {
            try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission denied; EVENT BROADCAST is for operators");
            return;
        }
        if (params.len < 2 or params[1].len == 0) {
            try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"EVENT"}, "Not enough parameters");
            return;
        }
        var subj_buf: ClientPrefixBuffer = undefined;
        const subject = clientPrefix(conn, &subj_buf);
        var msg_buf: [512]u8 = undefined;
        const message = std.fmt.bufPrint(&msg_buf, "{s}: {s}", .{ subject, params[1] }) catch params[1];
        try self.publishOperEvent(.announce, .notice, message);
        return;
    }
    // EVENT OBSERVE <mask> [actions…] | OFF | LIST — a standing operator
    // observation subscription. Unlike a one-shot spy dump, this records the
    // operator's interest mask and pushes a live `EVENT <oper> OBSERVE …` feed
    // of matching client lifecycle events (with real hosts); subscribing also
    // emits an immediate snapshot of the currently-matching population.
    if (params.len > 0 and std.ascii.eqlIgnoreCase(params[0], "OBSERVE")) {
        if (!is_oper) {
            try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission denied; EVENT OBSERVE is for operators");
            return;
        }
        try handleObserve(self, conn, params);
        return;
    }

    if (params.len == 0 or std.ascii.eqlIgnoreCase(params[0], "LIST")) {
        const filter: ?event_spine.IrcxEventType = if (params.len >= 2) blk: {
            break :blk event_spine.IrcxEventType.parse(params[1]) orelse {
                try queueNumeric(conn, .ERR_NOSUCHEVENT, &.{params[1]}, "No such event");
                return;
            };
        } else null;

        // draft-pfenning-04: RPL_EVENTSTART (808) opens the list, one
        // RPL_EVENTLIST (809) per subscribed event, RPL_EVENTEND (810) closes.
        try queueNumeric(conn, .RPL_EVENTSTART, &.{}, "Start of event list");
        for (event_spine.ircx_event_types) |typ| {
            if (filter) |wanted| {
                if (wanted != typ) continue;
            }
            if (!conn.session.subscribesToIrcxEvent(typ)) continue;
            try queueNumeric(conn, .RPL_EVENTLIST, &.{ typ.wireName(), conn.session.ircxEventSubjectMask(typ) }, "Event subscription");
        }
        try queueNumeric(conn, .RPL_EVENTEND, &.{}, "End of event list");
        // Opers also see their Event Spine category subscriptions + severity
        // floor (the KILL/FLOOD/… plane, separate from the IRCX list above).
        if (is_oper) try replyEventCategories(self, conn, conn.session.event_mask);
        return;
    }

    if (std.ascii.eqlIgnoreCase(params[0], "SEVERITY")) {
        return handleEventSeverity(self, conn, is_oper, params);
    }

    if (std.ascii.eqlIgnoreCase(params[0], "REPLAY")) {
        return handleEventReplay(self, conn, is_oper, params);
    }

    if (std.ascii.eqlIgnoreCase(params[0], "STATS")) {
        return handleEventStats(self, conn, is_oper, params);
    }

    if (try ircx_event_advisor.handleEventAdvisor(self, conn, is_oper, params)) {
        return;
    }

    if (std.ascii.eqlIgnoreCase(params[0], "ADD")) {
        if (params.len < 2) {
            try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"EVENT ADD"}, "Not enough parameters");
            return;
        }
        // IRCX plane (CHANNEL/MEMBER/USER/MEDIA) first; a token that is not an
        // IRCX type falls through to the Event Spine CATEGORY plane below.
        if (event_spine.IrcxEventType.parse(params[1])) |typ| {
            if (!clientIrcxTypeAllowed(is_oper, typ)) {
                try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission denied; USER events are for operators");
                return;
            }
            if (conn.session.subscribesToIrcxEvent(typ)) {
                try queueNumeric(conn, .ERR_EVENTDUP, &.{params[1]}, "Event already subscribed");
                return;
            }
            const mask = if (params.len >= 3 and params[2].len != 0) params[2] else "*";
            conn.session.setIrcxEventSubscription(typ, mask) catch {
                try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"EVENT ADD"}, "EVENT subject mask too long");
                return;
            };
            // IRCX EVENT lives on its own subscription plane (token-routed by
            // type); it deliberately does NOT pollute the legacy oper category
            // mask, so a USER subscriber receives only USER events.
            try queueNumeric(conn, .RPL_EVENTADD, &.{ params[1], conn.session.ircxEventSubjectMask(typ) }, "Event added");
            return;
        }
        return handleEventCategoryOp(self, conn, is_oper, .add, params[1..]);
    }

    if (std.ascii.eqlIgnoreCase(params[0], "CHANGE")) {
        if (params.len < 2) {
            try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"EVENT CHANGE"}, "Not enough parameters");
            return;
        }
        const typ = event_spine.IrcxEventType.parse(params[1]) orelse {
            try queueNumeric(conn, .ERR_NOSUCHEVENT, &.{params[1]}, "No such event");
            return;
        };
        if (!clientIrcxTypeAllowed(is_oper, typ)) {
            try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission denied; USER events are for operators");
            return;
        }
        if (!conn.session.subscribesToIrcxEvent(typ)) {
            try queueNumeric(conn, .ERR_EVENTMIS, &.{params[1]}, "Not subscribed to event");
            return;
        }
        const mask = if (params.len >= 3 and params[2].len != 0) params[2] else "*";
        conn.session.setIrcxEventSubscription(typ, mask) catch {
            try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"EVENT CHANGE"}, "EVENT subject mask too long");
            return;
        };
        try queueNumeric(conn, .RPL_EVENTCHANGE, &.{ params[1], conn.session.ircxEventSubjectMask(typ) }, "Event updated");
        return;
    }

    if (std.ascii.eqlIgnoreCase(params[0], "DELETE") or std.ascii.eqlIgnoreCase(params[0], "DEL")) {
        if (params.len < 2) {
            try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"EVENT DELETE"}, "Not enough parameters");
            return;
        }
        if (event_spine.IrcxEventType.parse(params[1])) |typ| {
            if (!clientIrcxTypeAllowed(is_oper, typ)) {
                try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission denied; USER events are for operators");
                return;
            }
            if (!conn.session.clearIrcxEventSubscription(typ)) {
                try queueNumeric(conn, .ERR_EVENTMIS, &.{params[1]}, "Not subscribed to event");
                return;
            }
            try queueNumeric(conn, .RPL_EVENTDELETE, &.{params[1]}, "Event removed");
            return;
        }
        return handleEventCategoryOp(self, conn, is_oper, .del, params[1..]);
    }

    if (std.ascii.eqlIgnoreCase(params[0], "CLEAR")) {
        if (params.len >= 2) {
            const typ = event_spine.IrcxEventType.parse(params[1]) orelse {
                try queueNumeric(conn, .ERR_NOSUCHEVENT, &.{params[1]}, "No such event");
                return;
            };
            if (!conn.session.clearIrcxEventSubscription(typ)) {
                try queueNumeric(conn, .ERR_EVENTMIS, &.{params[1]}, "Not subscribed to event");
                return;
            }
            try queueNumeric(conn, .RPL_EVENTDELETE, &.{params[1]}, "Event removed");
        } else {
            conn.session.clearIrcxEventSubscriptions();
            // Also drop the Event Spine category subscriptions + severity floor.
            conn.session.setEventMask(event_spine.CategoryMask.empty());
            conn.session.clearEventSubjectMasks();
            conn.session.setEventMinSeverity(.debug);
            try self.noticeTo(conn, "All event subscriptions cleared");
        }
        return;
    }

    var notice_buf: [256]u8 = undefined;
    const notice = std.fmt.bufPrint(&notice_buf, "Unknown EVENT subcommand '{s}'. Usage: EVENT ADD|DEL|CLEAR|LIST|SEVERITY|REPLAY|STATS <CHANNEL|MEMBER|USER|MEDIA | category | ALL> [mask]", .{params[0]}) catch "Unknown EVENT subcommand";
    try self.noticeTo(conn, notice);
}

/// Live Event Spine CATEGORY subscription (oper-only): toggle bits on the
/// session's category mask for the KILL/FLOOD/SECURITY/… taxonomy — the plane
/// that was previously settable ONLY via `[[opers]] presubscribe` config.
/// `EVENT ADD|DEL <cat...>`; "ALL" resolves to every category. Distinct from
/// the token-routed IRCX plane (handled by the caller for known IRCX types).
fn handleEventCategoryOp(self: anytype, conn: *ConnState, is_oper: bool, op: enum { add, del }, tokens: []const []const u8) !void {
    if (!is_oper) {
        try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission denied; category events are for operators");
        return;
    }
    if (tokens.len == 0) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"EVENT"}, "Not enough parameters");
        return;
    }
    var delta = event_spine.CategoryMask.empty();
    for (tokens) |tok| {
        if (std.ascii.eqlIgnoreCase(tok, "ALL")) {
            delta = delta.include(event_spine.CategoryMask.all());
            continue;
        }
        const cat = event_spine.EventCategory.parse(tok) orelse {
            try queueNumeric(conn, .ERR_NOSUCHEVENT, &.{tok}, "No such event category");
            return;
        };
        delta.add(cat);
    }
    const cur = conn.session.event_mask;
    const next = switch (op) {
        .add => cur.include(delta),
        .del => cur.exclude(delta),
    };
    conn.session.setEventMask(next);
    try replyEventCategories(self, conn, next);
}

/// `EVENT SEVERITY [level]` (oper-only): set — or, with no arg, report — the
/// minimum Event Spine severity delivered to this session's category feed.
fn handleEventSeverity(self: anytype, conn: *ConnState, is_oper: bool, params: []const []const u8) !void {
    if (!is_oper) {
        try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission denied; EVENT SEVERITY is for operators");
        return;
    }
    if (params.len < 2 or params[1].len == 0) {
        var b: [96]u8 = undefined;
        try self.noticeTo(conn, std.fmt.bufPrint(&b, "Event minimum severity: {s} (debug|info|notice|warn|error|critical)", .{conn.session.eventMinSeverity().token()}) catch "Event minimum severity");
        return;
    }
    const sev = event_spine.EventSeverity.parse(params[1]) orelse {
        try self.noticeTo(conn, "Unknown severity; use debug|info|notice|warn|error|critical");
        return;
    };
    conn.session.setEventMinSeverity(sev);
    var b: [96]u8 = undefined;
    try self.noticeTo(conn, std.fmt.bufPrint(&b, "Event minimum severity set to {s}", .{sev.token()}) catch "Event minimum severity set");
}

/// `EVENT REPLAY [JSON] [category|ALL] [count]` (oper-only): re-send recent
/// Event Spine events from the node-wide history ring — what happened before
/// this oper connected/subscribed. Filtered by the optional category and the
/// session's minimum-severity floor; delivered oldest→newest as NOTICEs with
/// either a relative-age prefix or bounded JSON records for operator UIs.
pub fn handleEventReplay(self: anytype, conn: *ConnState, is_oper: bool, params: []const []const u8) !void {
    if (!is_oper) {
        try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission denied; EVENT REPLAY is for operators");
        return;
    }
    var filter_cat: ?u8 = null;
    var count: usize = 30;
    var argi: usize = 1;
    var json = false;
    if (params.len > argi and std.ascii.eqlIgnoreCase(params[argi], "JSON")) {
        json = true;
        argi += 1;
    }
    // A leading non-numeric arg is a category (or ALL); then an optional count.
    if (params.len > argi and params[argi].len != 0 and !isAsciiDigits(params[argi])) {
        if (!std.ascii.eqlIgnoreCase(params[argi], "ALL")) {
            filter_cat = @backingInt(event_spine.EventCategory.parse(params[argi]) orelse {
                try queueNumeric(conn, .ERR_NOSUCHEVENT, &.{params[argi]}, "No such event category");
                return;
            });
        }
        argi += 1;
    }
    if (params.len > argi and isAsciiDigits(params[argi])) {
        count = std.fmt.parseInt(usize, params[argi], 10) catch 30;
    }
    count = std.math.clamp(count, 1, 200);

    var buf: [200]event_history_mod.StoredEvent = undefined;
    const got = self.event_history.collect(filter_cat, @backingInt(conn.session.eventMinSeverity()), buf[0..count]);

    if (json) {
        var hb: [160]u8 = undefined;
        try self.noticeTo(conn, std.fmt.bufPrint(&hb, "{{\"type\":\"event-replay\",\"count\":{d},\"severity_floor\":\"{s}\"}}", .{
            got,
            conn.session.eventMinSeverity().token(),
        }) catch "{\"type\":\"event-replay\"}");
        var i = got;
        while (i > 0) {
            i -= 1;
            noticeEventReplayJson(self, conn, &buf[i]) catch continue;
        }
        var eb: [96]u8 = undefined;
        try self.noticeTo(conn, std.fmt.bufPrint(&eb, "{{\"type\":\"event-replay-end\",\"count\":{d}}}", .{got}) catch "{\"type\":\"event-replay-end\"}");
        return;
    }

    var hb: [96]u8 = undefined;
    try self.noticeTo(conn, std.fmt.bufPrint(&hb, "Event replay: {d} event(s){s}", .{ got, if (got == 0) " (history empty or nothing matched)" else "" }) catch "Event replay");
    const now = platform.realtimeMillis();
    // `collect` returned newest-first; walk backwards to render chronologically.
    var i = got;
    while (i > 0) {
        i -= 1;
        const ev = &buf[i];
        const cat = ev.categoryEnum() orelse continue;
        var age_buf: [16]u8 = undefined;
        const age = formatRelativeAge(&age_buf, now - ev.ts_unix_ms);
        var line_buf: [default_reply_bytes]u8 = undefined;
        const text = std.fmt.bufPrint(&line_buf, "[{s} ago] {s}/{s} <{s}> {s}", .{
            age, cat.code(), ev.severityEnum().token(), ev.origin(), ev.message(),
        }) catch continue;
        try self.noticeTo(conn, text);
    }
    if (got != 0) try self.noticeTo(conn, "End of event replay.");
}

fn noticeEventReplayJson(self: anytype, conn: *ConnState, ev: *const event_history_mod.StoredEvent) !void {
    const cat = ev.categoryEnum() orelse return;
    const sev = ev.severityEnum();
    var line_buf: [default_reply_bytes]u8 = undefined;
    var w = std.Io.Writer.fixed(&line_buf);
    try w.print("{{\"type\":\"event\",\"ts\":{d},\"category\":", .{ev.ts_unix_ms});
    try writeJsonEscaped(&w, cat.token());
    try w.writeAll(",\"category_code\":");
    try writeJsonEscaped(&w, cat.code());
    try w.writeAll(",\"severity\":");
    try writeJsonEscaped(&w, sev.token());
    try w.writeAll(",\"origin\":");
    try writeJsonEscaped(&w, ev.origin());
    try w.writeAll(",\"message\":");
    try writeJsonEscaped(&w, ev.message());
    try w.writeByte('}');
    try self.noticeTo(conn, w.buffered());
}

/// Render the machine-readable operator UI form of `EVENT STATS`.
fn writeEventStatsJson(self: anytype, w: *std.Io.Writer) !void {
    try w.print("{{\"total\":{d},\"history_depth\":{d},\"categories\":{{", .{ self.event_stats.totalCount(), self.event_history.len() });
    var first = true;
    inline for (@typeInfo(event_spine.EventCategory).@"enum".field_names) |field_name| {
        const cat: event_spine.EventCategory = @field(event_spine.EventCategory, field_name);
        if (!first) try w.writeAll(",");
        first = false;
        try w.print("\"{s}\":{d}", .{ cat.token(), self.event_stats.categoryCount(@backingInt(cat)) });
    }
    try w.writeAll("},\"severities\":{");
    first = true;
    inline for (@typeInfo(event_spine.EventSeverity).@"enum".field_names) |field_name| {
        const sev: event_spine.EventSeverity = @field(event_spine.EventSeverity, field_name);
        if (!first) try w.writeAll(",");
        first = false;
        try w.print("\"{s}\":{d}", .{ sev.token(), self.event_stats.severityCount(@backingInt(sev)) });
    }
    try w.writeAll(
        "},\"operator_surfaces\":{" ++
            "\"event_replay_json\":true," ++
            "\"event_stats_json\":true," ++
            "\"audit_event_spine\":true," ++
            "\"audit_json\":true," ++
            "\"audit_proof_json\":true," ++
            "\"proofmark\":true," ++
            "\"admission_security_events\":true," ++
            "\"security_reputation_events\":true," ++
            "\"security_throttle_events\":true," ++
            "\"security_clone_events\":true" ++
            "}",
    );
    try w.writeAll("}}");
}

/// `EVENT STATS [JSON]` (oper-only): per-category + per-severity Event Spine
/// event counts since boot, plus the total and the live history-ring depth.
fn handleEventStats(self: anytype, conn: *ConnState, is_oper: bool, params: []const []const u8) !void {
    if (!is_oper) {
        try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission denied; EVENT STATS is for operators");
        return;
    }
    if (params.len >= 2 and std.ascii.eqlIgnoreCase(params[1], "JSON")) {
        var buf: [1024]u8 = undefined;
        var w = std.Io.Writer.fixed(&buf);
        try writeEventStatsJson(self, &w);
        try self.noticeTo(conn, w.buffered());
        return;
    }
    var hb: [96]u8 = undefined;
    try self.noticeTo(conn, std.fmt.bufPrint(&hb, "Event stats since boot: {d} total, {d} in history ring", .{ self.event_stats.totalCount(), self.event_history.len() }) catch "Event stats");
    // Per-category line (skip zero-count categories to stay compact).
    {
        var buf: [640]u8 = undefined;
        var w = std.Io.Writer.fixed(&buf);
        w.writeAll("  by category:") catch {};
        var any = false;
        inline for (@typeInfo(event_spine.EventCategory).@"enum".field_names) |field_name| {
            const cat: event_spine.EventCategory = @field(event_spine.EventCategory, field_name);
            const n = self.event_stats.categoryCount(@backingInt(cat));
            if (n != 0) {
                var nb: [40]u8 = undefined;
                w.writeAll(std.fmt.bufPrint(&nb, " {s}={d}", .{ cat.code(), n }) catch "") catch {};
                any = true;
            }
        }
        if (!any) w.writeAll(" (none yet)") catch {};
        try self.noticeTo(conn, w.buffered());
    }
    // Per-severity line.
    {
        var buf: [320]u8 = undefined;
        var w = std.Io.Writer.fixed(&buf);
        w.writeAll("  by severity:") catch {};
        inline for (@typeInfo(event_spine.EventSeverity).@"enum".field_names) |field_name| {
            const sev: event_spine.EventSeverity = @field(event_spine.EventSeverity, field_name);
            const n = self.event_stats.severityCount(@backingInt(sev));
            if (n != 0) {
                var nb: [40]u8 = undefined;
                w.writeAll(std.fmt.bufPrint(&nb, " {s}={d}", .{ sev.token(), n }) catch "") catch {};
            }
        }
        try self.noticeTo(conn, w.buffered());
    }
}

/// NOTICE the session's current Event Spine category subscriptions + severity.
fn replyEventCategories(self: anytype, conn: *ConnState, mask: event_spine.CategoryMask) !void {
    var buf: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    w.writeAll("Event categories:") catch {};
    if (mask.isEmpty()) {
        w.writeAll(" (none)") catch {};
    } else {
        inline for (@typeInfo(event_spine.EventCategory).@"enum".field_names) |field_name| {
            const cat: event_spine.EventCategory = @field(event_spine.EventCategory, field_name);
            if (mask.contains(cat)) {
                w.writeAll(" ") catch {};
                w.writeAll(cat.code()) catch {};
            }
        }
    }
    var sb: [48]u8 = undefined;
    const sev_note = std.fmt.bufPrint(&sb, " (min severity: {s})", .{conn.session.eventMinSeverity().token()}) catch "";
    w.writeAll(sev_note) catch {};
    try self.noticeTo(conn, w.buffered());
}

/// Stable observer key for a connection (bitcast ClientId, matching the
/// monitor/session keying convention).
pub fn observeKey(conn: *const ConnState) u64 {
    return monitorIdFromClient(idFromToken(conn.token));
}

/// Build an OBSERVE subject from a live connection. `host` is the REAL host —
/// observation is an operator-trust surface, so it deliberately bypasses the
/// cloak applied to ordinary visibility.
pub fn observeSubject(conn: *const ConnState, detail: []const u8) observe_mod.Subject {
    return .{
        .nick = conn.session.displayName(),
        .user = conn.session.username(),
        .host = conn.session.realHost(),
        .account = conn.session.account(),
        .detail = detail,
    };
}

pub fn publishChannelEvent(self: anytype, action: []const u8, channel: []const u8) !void {
    var msg_buf: [256]u8 = undefined;
    const message = std.fmt.bufPrint(&msg_buf, "CHANNEL {s} {s}", .{ action, channel }) catch return error.OutputTooSmall;
    try self.publishOperEventSubject(.announce, .notice, message, channel);
}

/// CHANNEL event carrying a trailing detail token (e.g. the applied mode
/// string for MODE, or the new name for RENAME): `"CHANNEL <action> <chan>
/// <detail>"`. Subject stays the channel so CHANNEL subscribers' channel-glob
/// masks match. An empty detail degrades to the bare channel form.
pub fn publishChannelEventDetail(self: anytype, action: []const u8, channel: []const u8, detail: []const u8) !void {
    if (detail.len == 0) return publishChannelEvent(self, action, channel);
    var msg_buf: [512]u8 = undefined;
    const message = std.fmt.bufPrint(&msg_buf, "CHANNEL {s} {s} {s}", .{ action, channel, detail }) catch return error.OutputTooSmall;
    try self.publishOperEventSubject(.announce, .notice, message, channel);
}

pub fn publishMemberEvent(self: anytype, action: []const u8, channel: []const u8, nick: []const u8, detail: ?[]const u8) !void {
    var msg_buf: [512]u8 = undefined;
    const message = if (detail) |text|
        std.fmt.bufPrint(&msg_buf, "MEMBER {s} {s} {s} :{s}", .{ action, channel, nick, text }) catch return error.OutputTooSmall
    else
        std.fmt.bufPrint(&msg_buf, "MEMBER {s} {s} {s}", .{ action, channel, nick }) catch return error.OutputTooSmall;
    try self.publishOperEventSubject(.oper_action, .notice, message, channel);
}

/// Publish a MEDIA (voice/video) presence/state transition as a first-class
/// IRCX EVENT: `"MEDIA <action> <channel> <nick> [detail]"`. Routes through the
/// Event Spine — local subscribers across all shards + every mesh peer — so
/// call presence converges network-wide (the old local-only media notice
/// broadcast did not). Subject is the channel so MEDIA subscribers' channel-glob
/// masks match; delivery to a NON-oper additionally requires channel membership
/// (see `mediaEventAllowed`), preserving member-only visibility.
pub fn publishMediaEvent(self: anytype, action: []const u8, channel: []const u8, nick: []const u8, detail: []const u8) !void {
    // E2EE key-exchange envelopes are still bounded by the IRC/Event Spine
    // line ceiling, but can legitimately exceed the old presence-only
    // scratch size. The server relays these opaque tokens; it never parses
    // or stores the enclosed key material.
    var msg_buf: [event_spine.max_event_line_len]u8 = undefined;
    const message = if (detail.len != 0)
        std.fmt.bufPrint(&msg_buf, "MEDIA {s} {s} {s} {s}", .{ action, channel, nick, detail }) catch return error.OutputTooSmall
    else
        std.fmt.bufPrint(&msg_buf, "MEDIA {s} {s} {s}", .{ action, channel, nick }) catch return error.OutputTooSmall;
    if (std.ascii.eqlIgnoreCase(action, "JOIN") or std.ascii.eqlIgnoreCase(action, "LEAVE") or
        std.ascii.eqlIgnoreCase(action, "E2EE-DETACH") or std.ascii.eqlIgnoreCase(action, "E2EE-HANDSHAKE") or
        std.ascii.eqlIgnoreCase(action, "E2EE-GROUPKEY"))
    {
        _ = try self.acceptMediaLifecycleEvent(message, channel);
    } else {
        // Preserve existing collapse policy for captions/activity/log-like
        // MEDIA chatter; it cannot acknowledge a retirement/crypto edge.
        try self.publishOperEventSubject(.service, .notice, message, channel);
    }
}

pub const media_e2ee_p256_public_bytes: usize = 65;
pub const media_e2ee_attachment_bytes: usize = 16;
pub const media_e2ee_handshake_unsigned_bytes: usize = 211;
pub const media_e2ee_handshake_v2_bytes: usize = 275;
pub const media_e2ee_handshake_domain = "onyx-media-handshake-v2\x00";
pub const media_e2ee_max_wrapped_key_bytes: usize = 512;
pub const media_e2ee_max_base64_bytes: usize = std.base64.standard.Encoder.calcSize(media_e2ee_max_wrapped_key_bytes);

/// Validate canonical padded RFC 4648 base64 without interpreting the
/// decoded cryptographic payload. Decoding into fixed stack storage proves
/// both the alphabet/padding and decoded-size bounds; re-encoding rejects
/// alternate/non-canonical encodings of the same bytes.
pub fn validMediaE2eeBase64(encoded: []const u8, min_decoded: usize, max_decoded: usize) bool {
    if (encoded.len == 0 or encoded.len > media_e2ee_max_base64_bytes or encoded.len % 4 != 0) return false;
    const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(encoded) catch return false;
    if (decoded_len < min_decoded or decoded_len > max_decoded) return false;

    var decoded: [media_e2ee_max_wrapped_key_bytes]u8 = undefined;
    std.base64.standard.Decoder.decode(decoded[0..decoded_len], encoded) catch return false;
    var canonical: [media_e2ee_max_base64_bytes]u8 = undefined;
    const canonical_len = std.base64.standard.Encoder.calcSize(decoded_len);
    const reencoded = std.base64.standard.Encoder.encode(canonical[0..canonical_len], decoded[0..decoded_len]);
    return std.mem.eql(u8, encoded, reencoded);
}

/// Validate the signed-v2 handshake envelope's immutable framing while
/// leaving its cryptographic contents opaque to the relay. Return the stable
/// physical attachment id so subsequent GROUPKEY authorship can be bound to
/// this exact authenticated connection.
pub fn mediaE2eeHandshakeAttachment(encoded: []const u8) ?[media_e2ee_attachment_bytes]u8 {
    if (!validMediaE2eeBase64(encoded, media_e2ee_handshake_v2_bytes, media_e2ee_handshake_v2_bytes)) return null;
    var envelope: [media_e2ee_handshake_v2_bytes]u8 = undefined;
    std.base64.standard.Decoder.decode(&envelope, encoded) catch return null;
    if (envelope[0] != 2 or envelope[17] != 0x04 or envelope[82] != 0x04) return null;
    const attachment: [media_e2ee_attachment_bytes]u8 = envelope[1..17].*;
    _ = sessions_mod.AttachmentId.fromBytes(attachment) catch return null;
    return attachment;
}

pub fn mediaE2eeHandshakeTranscript(
    channel: []const u8,
    unsigned: []const u8,
    out: *[media_e2ee_handshake_domain.len + client_model.MAX_CHANNEL_NAME_BYTES + 1 + media_e2ee_handshake_unsigned_bytes]u8,
) ?[]const u8 {
    if (channel.len == 0 or channel.len > client_model.MAX_CHANNEL_NAME_BYTES or
        unsigned.len != media_e2ee_handshake_unsigned_bytes) return null;
    var offset: usize = 0;
    @memcpy(out[offset..][0..media_e2ee_handshake_domain.len], media_e2ee_handshake_domain);
    offset += media_e2ee_handshake_domain.len;
    for (channel) |byte| {
        out[offset] = std.ascii.toLower(byte);
        offset += 1;
    }
    out[offset] = 0;
    offset += 1;
    @memcpy(out[offset..][0..unsigned.len], unsigned);
    offset += unsigned.len;
    return out[0..offset];
}

pub fn mediaE2eeHandshakeSignatureValid(channel: []const u8, envelope: *const [media_e2ee_handshake_v2_bytes]u8) bool {
    const Ed25519 = std.crypto.sign.Ed25519;
    const public_bytes: [Ed25519.PublicKey.encoded_length]u8 = envelope[179..211].*;
    const public_key = Ed25519.PublicKey.fromBytes(public_bytes) catch return false;
    const signature_bytes: [Ed25519.Signature.encoded_length]u8 = envelope[media_e2ee_handshake_unsigned_bytes..media_e2ee_handshake_v2_bytes].*;
    const signature = Ed25519.Signature.fromBytes(signature_bytes);
    var transcript_buf: [media_e2ee_handshake_domain.len + client_model.MAX_CHANNEL_NAME_BYTES + 1 + media_e2ee_handshake_unsigned_bytes]u8 = undefined;
    const transcript = mediaE2eeHandshakeTranscript(channel, envelope[0..media_e2ee_handshake_unsigned_bytes], &transcript_buf) orelse return false;
    signature.verifyStrict(transcript, public_key) catch return false;
    return true;
}

pub fn mediaE2eeAttachmentToken(token: []const u8) ?[media_e2ee_attachment_bytes]u8 {
    if (token.len != base64url.encodedLen(media_e2ee_attachment_bytes)) return null;
    var raw: [media_e2ee_attachment_bytes]u8 = undefined;
    const decoded = base64url.decode(&raw, token) catch return null;
    if (decoded.len != raw.len) return null;
    var canonical_buf: [base64url.encodedLen(media_e2ee_attachment_bytes)]u8 = undefined;
    const canonical = base64url.encode(&canonical_buf, &raw) catch return null;
    if (!std.mem.eql(u8, canonical, token)) return null;
    _ = sessions_mod.AttachmentId.fromBytes(raw) catch return null;
    return raw;
}

pub fn accountHasMediaIdentityKey(self: anytype, account: []const u8, public_key: [account_identity.public_key_len]u8) bool {
    const entity = ircx_prop_store.Entity{ .kind = .user, .id = account };
    var views: [ircx_prop_store.default_max_props_per_entity]ircx_prop_store.EntryView = undefined;
    const rows = self.props.listProps(entity, &views) catch return false;
    for (rows) |row| {
        if (!account_identity.isPropKey(row.key)) continue;
        const claim = account_identity.parseClaimValue(row.value) orelse continue;
        if (std.crypto.timing_safe.eql([account_identity.public_key_len]u8, claim.public_key, public_key)) return true;
    }
    return false;
}

/// Epochs are opaque client ratchet coordinates, but their wire form is
/// canonical and bounded: unsigned decimal u64, no sign or leading zeroes.
pub fn validMediaE2eeEpoch(epoch: []const u8) bool {
    if (epoch.len == 0 or epoch.len > 20) return false;
    if (epoch.len > 1 and epoch[0] == '0') return false;
    for (epoch) |ch| if (!std.ascii.isDigit(ch)) return false;
    _ = std.fmt.parseInt(u64, epoch, 10) catch return false;
    return true;
}

/// Render a caller-only MEDIA response in Event Spine wire form. Transport
/// credentials and MAC keys are intentionally targeted to the requesting
/// session instead of published to all MEDIA subscribers.
pub fn sendMediaEventReply(self: anytype, conn: *ConnState, action: []const u8, channel: []const u8, detail: []const u8) !void {
    var line_buf: [event_spine.max_event_line_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &line_buf);
    try appendToConn(conn, try renderMediaEventReply(self, conn, action, channel, detail, &line_buf));
}

/// Caller-owned rendering only. A capability candidate retains these exact
/// issuer bytes until protected output and authority can publish together.
pub fn renderMediaEventReply(self: anytype, conn: *const ConnState, action: []const u8, channel: []const u8, detail: []const u8, line_buf: []u8) ![]const u8 {
    var msg_buf: [event_spine.max_event_line_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &msg_buf);
    const message = if (detail.len != 0)
        std.fmt.bufPrint(&msg_buf, "MEDIA {s} {s} {s}", .{ action, channel, detail }) catch return error.OutputTooSmall
    else
        std.fmt.bufPrint(&msg_buf, "MEDIA {s} {s}", .{ action, channel }) catch return error.OutputTooSmall;

    var tag_buf: [128]u8 = undefined;
    const tags = if (conn.session.hasCap(.message_tags))
        event_spine.buildEventTags(&tag_buf, .service, .notice) catch ""
    else
        "";
    return event_spine.renderEventTagged(tags, self.serverName(), conn.session.displayName(), message, line_buf) catch return error.OutputTooSmall;
}

/// CHANNEL, MEMBER, and MEDIA bodies put the channel in the third token.
fn mediaEventChannel(message: []const u8) ?[]const u8 {
    var it = std.mem.tokenizeScalar(u8, message, ' ');
    _ = it.next() orelse return null;
    _ = it.next() orelse return null;
    return it.next();
}

/// A non-oper may subscribe to channel-scoped IRCX types. USER names every
/// connect, so it stays an operator feed.
fn clientIrcxTypeAllowed(is_oper: bool, typ: event_spine.IrcxEventType) bool {
    if (is_oper) return true;
    return typ == .channel or typ == .member or typ == .media;
}

/// Whether `message` may be delivered to the recipient identified by `id` /
/// `session`. CHANNEL, MEMBER, and MEDIA are channel-scoped: a non-oper must
/// be a member of the event's channel. USER and every oper pass here.
pub fn mediaEventAllowed(self: anytype, id: client_model.ClientId, session: *const dispatch.ClientSession, message: []const u8) bool {
    const typ = event_spine.IrcxEventType.fromMessage(message) orelse return true;
    if (typ != .channel and typ != .member and typ != .media) return true;
    if (session.isOper()) return true;
    const chan = mediaEventChannel(message) orelse return false;
    const wid = worldIdFromClient(id);
    if (!self.world.isMember(chan, wid)) return false;
    if (typ == .member and self.world.channelHasExtFlag(chan, .auditorium)) {
        var parts = std.mem.tokenizeScalar(u8, message, ' ');
        _ = parts.next(); // "MEMBER"
        _ = parts.next(); // action
        _ = parts.next(); // channel
        if (parts.next()) |subject_nick| {
            if (!std.ascii.eqlIgnoreCase(subject_nick, session.displayName())) {
                const viewer_rank = auditoriumRank(self.world.memberModes(chan, wid) orelse server_mod.world_model.MemberModes.empty());
                const subject_rank = messaging_cmd.channelRankForNick(self, chan, subject_nick) orelse auditorium.Rank.regular;
                if (!auditorium.visibleTo(viewer_rank, subject_rank)) return false;
            }
        }
    }
    return true;
}

fn userEventSubject(conn: *const ConnState, storage: *ClientPrefixBuffer) []const u8 {
    const real_host = conn.session.realHost();
    const host = if (real_host.len == 0) default_host else real_host;
    return clientPrefixParts(conn.session.displayName(), conn.session.username(), host, storage);
}

pub fn publishUserConnectEvent(self: anytype, conn: *const ConnState) !void {
    var subject_buf: ClientPrefixBuffer = undefined;
    const subject = userEventSubject(conn, &subject_buf);
    var msg_buf: [320]u8 = undefined;
    const message = std.fmt.bufPrint(&msg_buf, "USER CONNECT {s}", .{subject}) catch return error.OutputTooSmall;
    try self.publishOperEventSubject(.connect, .notice, message, subject);
}

pub fn publishUserDisconnectEvent(self: anytype, conn: *const ConnState, reason: []const u8) !void {
    var subject_buf: ClientPrefixBuffer = undefined;
    const subject = userEventSubject(conn, &subject_buf);
    var msg_buf: [512]u8 = undefined;
    const message = std.fmt.bufPrint(&msg_buf, "USER DISCONNECT {s} :{s}", .{ subject, reason }) catch return error.OutputTooSmall;
    try self.publishOperEventSubject(.disconnect, .notice, message, subject);
}

pub fn publishUserNickEvent(self: anytype, old_prefix: []const u8, newnick: []const u8) !void {
    var msg_buf: [384]u8 = undefined;
    const message = std.fmt.bufPrint(&msg_buf, "USER NICK {s} -> {s}", .{ old_prefix, newnick }) catch return error.OutputTooSmall;
    try self.publishOperEventSubject(.oper_action, .notice, message, old_prefix);
}

/// Generic USER administrative-lifecycle event (e.g. OPER): `"USER <action>
/// <subject> [:detail]"`. Published under OPER_ACTION so legacy oper
/// subscribers see operator-status transitions, while IRCX USER subscribers
/// receive it via leading-token routing. An empty detail omits the trailer.
pub fn publishUserEvent(self: anytype, conn: *const ConnState, action: []const u8, detail: []const u8) !void {
    var subject_buf: ClientPrefixBuffer = undefined;
    const subject = userEventSubject(conn, &subject_buf);
    var msg_buf: [512]u8 = undefined;
    const message = if (detail.len != 0)
        std.fmt.bufPrint(&msg_buf, "USER {s} {s} :{s}", .{ action, subject, detail }) catch return error.OutputTooSmall
    else
        std.fmt.bufPrint(&msg_buf, "USER {s} {s}", .{ action, subject }) catch return error.OutputTooSmall;
    try self.publishOperEventSubject(.oper_action, .notice, message, subject);
}

fn willChannelDestroyOnPart(self: anytype, channel: []const u8) bool {
    return self.world.memberCount(channel) == 1 and !self.world.channelHasExtFlag(channel, .registered);
}

pub fn publishChannelDestroyEventsForClient(self: anytype, id: client_model.ClientId) void {
    const wid = worldIdFromClient(id);
    var it = self.world.channels.iterator();
    while (it.next()) |entry| {
        if (!entry.value_ptr.members.contains(wid)) continue;
        if (entry.value_ptr.members.count() != 1) continue;
        if (entry.value_ptr.ext_modes.has(.registered)) continue;
        publishChannelEvent(self, "DESTROY", entry.key_ptr.*) catch {};
    }
}

/// Push a live OBSERVE record to every operator whose standing filter matches
/// the subject for this action. Best-effort; delivery failures are ignored.
/// Publish a lifecycle OBSERVE record: deliver to THIS node's watching opers
/// (across ALL shards) AND fan it to every mesh peer so a standing
/// `EVENT OBSERVE <mask>` matches network-wide. Mirror of the Event-Spine
/// publish split (`publishOperEventSubject`).
pub fn notifyObservers(self: anytype, action: observe_mod.Action, subject: observe_mod.Subject) void {
    deliverObserveLocal(self, self.serverName(), action, subject);
    meshBroadcastObserveEvent(self, action, subject);
}

fn truncObserve(s: []const u8, max: usize) []const u8 {
    return if (s.len > max) s[0..max] else s;
}

/// Deliver one OBSERVE record to this node's watching opers across ALL shards,
/// rendered `:<origin_server> EVENT <oper> OBSERVE …` (origin = this server for
/// a local event, or the raising peer for a mesh-drained one). Pure local
/// fan-out; never touches the wire.
/// Push an OBSERVE line to watchers homed on THIS reactor only (no cross-shard
/// fan). Shared by the local-publish path and the cross-shard receive
/// (`deliverObserveFromWire`), so the receiving shard never re-fans (loop-safe).
fn deliverObserveToReactor(self: anytype, origin_server: []const u8, action: observe_mod.Action, subject: observe_mod.Subject) void {
    if (self.observe.count() == 0) return;
    var it = self.rx().clients.iterator();
    while (it.next()) |entry| {
        if (!entry.value.session.isOper()) continue;
        const filter = self.observe.get(observeKey(entry.value)) orelse continue;
        if (!observe_mod.Registry.matches(filter, subject, action)) continue;
        var buf: [default_reply_bytes]u8 = undefined;
        const line = observe_mod.Registry.formatEvent(&buf, origin_server, entry.value.session.displayName(), action, subject) orelse continue;
        self.deliver(entry.id, line) catch {};
    }
}

pub const ObserveDecoded = struct { origin: []const u8, action: observe_mod.Action, subject: observe_mod.Subject };

/// Decode an observe_event payload into an origin + action + structured
/// subject, rejecting an action `u8` that is not a defined `observe_mod.Action`
/// variant (a hostile peer could send any value). Borrows `bytes`.
pub fn decodeObserveEvent(bytes: []const u8) ?ObserveDecoded {
    const ev = observe_event.decode(bytes) catch return null;
    var action_opt: ?observe_mod.Action = null;
    inline for (@typeInfo(observe_mod.Action).@"enum".field_values) |f_value| {
        if (f_value == ev.action) action_opt = @fromBackingInt(@intCast(ev.action));
    }
    const action = action_opt orelse return null;
    return .{ .origin = ev.origin_server, .action = action, .subject = .{
        .nick = ev.nick,
        .user = ev.user,
        .host = ev.host,
        .account = ev.account,
        .detail = ev.detail,
    } };
}

/// Decode a cross-shard-handed observe_event payload and deliver it to THIS
/// reactor's watchers (no re-fan — the publishing shard already addressed every
/// other shard).
fn deliverObserveFromWire(self: anytype, bytes: []const u8) void {
    const d = decodeObserveEvent(bytes) orelse return;
    deliverObserveToReactor(self, d.origin, d.action, d.subject);
}

/// A shard-wide OBSERVE handoff is one logical delivery per matching watcher.
/// If the shared fabric record cannot be admitted, publish the ordering gap to
/// those exact live generations instead of silently leaving them connected
/// after they missed a record. Non-matching clients on the shard are untouched.
fn poisonObserveSubscribersOnShard(
    self: anytype,
    shard: u12,
    action: observe_mod.Action,
    subject: observe_mod.Subject,
) void {
    if (shard >= self.reactors.len) return;
    var it = self.reactors[shard].clients.iterator();
    while (it.next()) |entry| {
        const conn = entry.value;
        if (conn.closing or !conn.session.isOper()) continue;
        // `observeKey(conn)` reconstructs the shard from `current_reactor`
        // and is therefore valid only for owner-local iteration. This path
        // deliberately scans a FOREIGN shard after a failed shared handoff;
        // use the iterator's exact generational id so poison cannot miss or
        // select a same-slot observer on the publishing shard.
        const filter = self.observe.get(monitorIdFromClient(entry.id)) orelse continue;
        if (!observe_mod.Registry.matches(filter, subject, action)) continue;
        _ = self.poisonDeliveryGeneration(entry.id);
    }
}

pub fn deliverObserveLocal(self: anytype, origin_server: []const u8, action: observe_mod.Action, subject: observe_mod.Subject) void {
    // Watchers homed on THIS reactor.
    deliverObserveToReactor(self, origin_server, action, subject);
    // Cross-shard: watchers on OTHER reactors are not in this reactor's client
    // table. Encode the event once and hand it to each other shard's inbox; that
    // reactor decodes (`drainFabric`) and matches its own watchers. The fabric is
    // null for a single-shard daemon, so this is a no-op there.
    if (self.fabric) |*fabric| {
        var enc: [observe_event.max_encoded_len]u8 = undefined;
        const wire = observe_event.encode(.{
            .action = @backingInt(action),
            .origin_server = truncObserve(origin_server, observe_event.max_origin_len),
            .nick = truncObserve(subject.nick, observe_event.max_nick_len),
            .user = truncObserve(subject.user, observe_event.max_user_len),
            .host = truncObserve(subject.host, observe_event.max_host_len),
            .account = if (subject.account) |a| truncObserve(a, observe_event.max_account_len) else null,
            .detail = truncObserve(subject.detail, observe_event.max_detail_len),
        }, &enc) catch return;
        const my_shard = self.rx().shard_id;
        const total: u12 = @intCast(fabric.numShards());
        var shard: u12 = 0;
        while (shard < total) : (shard += 1) {
            if (shard == my_shard) continue;
            const buf = fabric.acquire(shard, wire) orelse {
                poisonObserveSubscribersOnShard(self, shard, action, subject);
                self.noteCrossShardDrop(fabric, 1);
                continue;
            };
            const fan = reactor_fabric.DeliverMsg{
                .to = client_model.ClientId.invalid,
                .buf = buf,
                .broadcast_observe = true,
            };
            if (fabric.sendTo(shard, fan)) {
                self.wakeShard(shard);
            } else {
                fabric.release(shard, buf);
                poisonObserveSubscribersOnShard(self, shard, action, subject);
                self.noteCrossShardDrop(fabric, 1);
            }
        }
    }
}

/// Fan a locally-raised OBSERVE record to every established mesh peer as a
/// signed OBSERVE_EVENT carrying our server name as the origin. Best-effort; a
/// send failure to one peer never blocks the others or the local delivery.
/// Unconditional like the Event-Spine fan-out — the fired actions (connect,
/// quit, nick, oper-up) are session-lifecycle, the same low volume the
/// `.connect`/`.disconnect` Event-Spine categories already broadcast.
fn meshBroadcastObserveEvent(self: anytype, action: observe_mod.Action, subject: observe_mod.Subject) void {
    const act: u8 = @backingInt(action);
    const origin = self.serverName();
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items, 0..) |*slot, i| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const pid = slotClientId(reactor, i, slot.gen);
            if (slot.value.s2s_secured) |link| {
                if (!link.established()) continue;
                link.sendObserveEvent(act, origin, subject.nick, subject.user, subject.host, subject.account, subject.detail) catch continue;
                if (!self.flushSecuredS2sOutboundTo(pid, link)) continue;
            } else if (slot.value.s2s) |link| {
                if (!link.established()) continue;
                link.sendObserveEvent(act, origin, subject.nick, subject.user, subject.host, subject.account, subject.detail) catch continue;
                self.flushS2sOutboundTo(pid, link.outbound()) catch continue;
                link.clearOutbound();
            }
        }
    }
}

/// Decode a peer's inbound OBSERVE_EVENT payloads and deliver each to this
/// node's watching opers (all shards), rendered with the ORIGIN server the
/// event carries (NOT this node). Never re-broadcast — a peer already fanned it
/// to every node directly. An action value that is not a defined
/// `observe_mod.Action` variant (a hostile peer could send any `u8`) is skipped.
pub fn drainObserveEvents(self: anytype, conn: *const ConnState, link: anytype) void {
    if (!conn.ownsActiveMeshLink(link)) return;
    const payloads = link.takeObserveEvents() catch return;
    defer {
        for (payloads) |p| self.allocator.free(p);
        self.allocator.free(payloads);
    }
    for (payloads) |p| {
        const d = decodeObserveEvent(p) orelse continue;
        // Mesh-drained: deliver to THIS node's watchers across all shards
        // (reactor 0 owns the link; fan to the rest). Never re-broadcast.
        // Origin is the authenticated peer, not the spoofable wire field.
        deliverObserveLocal(self, trustedOrigin(link, d.origin), d.action, d.subject);
    }
}

/// `EVENT OBSERVE <mask> [actions…] | OFF | LIST` — manage the caller's
/// observation subscription. Oper-gated by the EVENT command itself.
pub fn handleObserve(self: anytype, conn: *ConnState, params: []const []const u8) !void {
    const key = observeKey(conn);
    if (params.len < 2 or params[1].len == 0 or std.ascii.eqlIgnoreCase(params[1], "LIST")) {
        if (self.observe.get(key)) |f| {
            try self.noticeTo(conn, "OBSERVE: active");
            var lbuf: [default_reply_bytes]u8 = undefined;
            if (std.fmt.bufPrint(&lbuf, ":{s} EVENT {s} OBSERVE filter {s}\r\n", .{ self.serverName(), conn.session.displayName(), f.mask })) |line| {
                try appendToConn(conn, line);
            } else |_| {}
        } else {
            try self.noticeTo(conn, "OBSERVE: no active subscription (EVENT OBSERVE <mask>)");
        }
        return;
    }
    if (std.ascii.eqlIgnoreCase(params[1], "OFF")) {
        _ = self.observe.clear(key);
        try self.noticeTo(conn, "OBSERVE: subscription cleared");
        return;
    }
    // Optional trailing action tokens narrow the subscription; default = all.
    var actions: u16 = 0;
    for (params[2..]) |tok| {
        if (observe_mod.Action.parse(tok)) |a| actions |= a.bit();
    }
    self.observe.set(key, params[1], actions, self.nowMs()) catch {
        try self.noticeTo(conn, "OBSERVE: could not set subscription (mask too long or too many observers)");
        return;
    };
    var hbuf: [default_reply_bytes]u8 = undefined;
    if (std.fmt.bufPrint(&hbuf, ":{s} EVENT {s} OBSERVE watching {s}\r\n", .{ self.serverName(), conn.session.displayName(), params[1] })) |line| {
        try appendToConn(conn, line);
    } else |_| {}
    // Immediate snapshot: enumerate the currently-matching population so the
    // operator gets present state, not only future transitions.
    for (self.reactors) |*reactor| {
        var it = reactor.clients.iterator();
        while (it.next()) |entry| {
            if (!entry.value.session.registered()) continue;
            if (entry.value.s2s != null or entry.value.s2s_secured != null) continue;
            const subj = observeSubject(entry.value, "present");
            var hm: [512]u8 = undefined;
            const mask_str = std.fmt.bufPrint(&hm, "{s}!{s}@{s}", .{ subj.nick, subj.user, subj.host }) catch continue;
            if (!observe_mod.globMatch(params[1], mask_str)) continue;
            var lbuf: [default_reply_bytes]u8 = undefined;
            if (std.fmt.bufPrint(&lbuf, ":{s} EVENT {s} OBSERVE present {s}!{s}@{s} acct={s}\r\n", .{ self.serverName(), conn.session.displayName(), subj.nick, subj.user, subj.host, subj.account orelse "*" })) |line| {
                try appendToConn(conn, line);
            } else |_| {}
        }
    }
    try self.noticeTo(conn, "OBSERVE: end of snapshot");
}
