// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Channel fantasy bot commands (`!weather`, `!forecast`, `!news`,
//! `!localnews`, `!setweather`) and `GEOIP` / `geoTag` extracted from
//! `server.zig`.

const std = @import("std");

const server_mod = @import("../server.zig");
const irc_line = @import("irc_line.zig");
const client_model = @import("../client.zig");
const world_model = @import("../world.zig");
const dispatch = @import("../dispatch.zig");
const geoip = @import("../../substrate/geoip.zig");
const geo_services = @import("../geo_services.zig");
const s2s_link = @import("../s2s_link.zig");
const message_relay = @import("../../substrate/undertow/message_relay.zig");
const weather_units = @import("../../proto/weather_units.zig");
const news_sources = @import("../../proto/news_sources.zig");
const geo_fetch = @import("../../proto/geo_fetch.zig");
const platform = @import("../../substrate/platform.zig");

const ConnState = server_mod.ConnState;
const default_reply_bytes = server_mod.default_reply_bytes;

pub const fantasy_cooldown_slots = 64;
/// One tracked channel's last fantasy-bot reply time.
pub const FantasyCooldown = struct { key: [64]u8 = undefined, len: usize = 0, ts_ms: i64 = 0 };
/// Outstanding one-shot fantasy answers. A cache miss registers a slot; reactor
/// 0 sends the channel PRIVMSG when the background fetch settles.
pub const fantasy_wait_slots = 16;
/// Connect plus receive budget, plus a little queue delay, then one failure.
pub const fantasy_wait_ms: i64 = 25_000;
/// `[limits] channellen` tops out at 200.
pub const fantasy_chan_max = 200;

pub const FantasyWaitKind = enum(u8) { empty, weather, forecast, news };

pub const FantasyWait = struct {
    kind: FantasyWaitKind = .empty,
    chan: [fantasy_chan_max]u8 = undefined,
    chan_len: u8 = 0,
    key: [geo_services.max_key]u8 = undefined,
    key_len: u8 = 0,
    label: [geo_services.max_key]u8 = undefined,
    label_len: u8 = 0,
    units: weather_units.UnitSystem = .metric,
    count: u8 = 0,
    topic_child: bool = false,
    armed_ms: i64 = 0,

    pub fn channel(self: *const FantasyWait) []const u8 {
        return self.chan[0..self.chan_len];
    }
    pub fn keySlice(self: *const FantasyWait) []const u8 {
        return self.key[0..self.key_len];
    }
    pub fn labelSlice(self: *const FantasyWait) []const u8 {
        return self.label[0..self.label_len];
    }
};

comptime {
    if (geo_services.max_key > 255 or fantasy_chan_max > 255)
        @compileError("fantasy wait lengths must fit in u8");
}

pub fn fantasyReply(self: anytype, chan: []const u8, text: []const u8) void {
    // Fail-closed CRLF/control-byte guard (CWE-93). `text` is external-feed
    // content (weather/news bodies), NOT an IRC-line-parsed client field, so
    // it never passed through the inbound `requireNoControlBytes` gate — and
    // this sink is `broadcastChannel` + mesh relay, which bypass the
    // `emitReplyLine` choke point. A control byte in the reflected feed value
    // could inject a second wire line into the channel broadcast AND the S2S
    // relay, so a hostile/compromised feed is dropped whole here (clean feed
    // content is byte-identical). This single guard covers both sinks below.
    if (dispatch.hasControlByte(text)) return;
    const origin = self.serverName();
    var buf: [default_reply_bytes]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, ":{s} PRIVMSG {s} :{s}\r\n", .{ origin, chan, text }) catch return;
    self.broadcastChannel(chan, line, null) catch {};

    // Relay across the mesh so remote members of the channel see the reply,
    // attributed to this (the replying) server. Deduped via relay_seen.
    if (self.hasEstablishedPeer()) {
        const hlc = self.nextMeshHlc();
        _ = self.relay_seen.observe(self.config.node_id, hlc);
        var relay_msg = s2s_link.RelayMessage{
            .verb = .privmsg,
            .target = chan,
            .source_nick = origin,
            .source_prefix = origin,
            .text = text,
            .origin_node = self.config.node_id,
            .hlc = hlc,
        };
        var pk_buf: [message_relay.pubkey_len]u8 = undefined;
        var sig_buf: [message_relay.sig_len]u8 = undefined;
        self.signRelayOrigin(&relay_msg, &pk_buf, &sig_buf);
        _ = self.relayToPeers(relay_msg, .{ .channel = chan });
    }
}

/// Channel fantasy dispatch: a member's PRIVMSG starting with `!` may invoke
/// the weather/news bot. The triggering message is still delivered to the
/// channel normally; this only posts the answer. `!news` is gated by the +W
/// channel mode (see handleFantasyNews).
pub fn handleFantasy(self: anytype, id: client_model.ClientId, conn: *ConnState, chan: []const u8, text: []const u8) void {
    const sp = std.mem.indexOfScalar(u8, text, ' ');
    const cmd = if (sp) |i| text[0..i] else text;
    const rest = if (sp) |i| std.mem.trim(u8, text[i + 1 ..], " \t") else "";
    const eqi = std.ascii.eqlIgnoreCase;
    // !setweather is a chanop config command (not a bot reply): no cooldown.
    if (eqi(cmd, "!setweather") or eqi(cmd, "!sw")) {
        handleFantasySetWeather(self, id, conn, chan, rest);
        return;
    }
    const is_weather = eqi(cmd, "!weather") or eqi(cmd, "!w") or eqi(cmd, "!wx");
    const is_forecast = eqi(cmd, "!forecast") or eqi(cmd, "!fc") or eqi(cmd, "!fcast");
    const is_news = eqi(cmd, "!news") or eqi(cmd, "!n");
    const is_local = eqi(cmd, "!localnews");
    if (!(is_weather or is_forecast or is_news or is_local)) return;
    // Anti-flood: rate-limit bot replies per channel so a user can't spam
    // `!weather` to flood the channel or hammer the fetcher.
    if (!fantasyCooldownOk(self, chan)) return;
    if (is_weather) {
        handleFantasyWeather(self, conn, chan, rest);
    } else if (is_forecast) {
        handleFantasyForecast(self, conn, chan, rest);
    } else if (is_news) {
        handleFantasyNews(self, conn, chan, rest, false);
    } else {
        handleFantasyNews(self, conn, chan, rest, true);
    }
}

/// Per-channel fantasy-bot rate limit. Returns true (and records the time) if
/// the bot may reply in `chan` now; false if it is still within the cooldown
/// window and should stay silent. A new channel claims the oldest slot.
fn fantasyCooldownOk(self: anytype, chan: []const u8) bool {
    const cd: i64 = self.config.geo_cmd_cooldown_ms;
    if (cd == 0) return true;
    const now = self.nowMs();
    var oldest: *FantasyCooldown = &self.fantasy_cooldown[0];
    for (&self.fantasy_cooldown) |*e| {
        if (e.len != 0 and std.ascii.eqlIgnoreCase(e.key[0..e.len], chan)) {
            if (now - e.ts_ms < cd) return false;
            e.ts_ms = now;
            return true;
        }
        if (e.ts_ms < oldest.ts_ms) oldest = e;
    }
    const n = @min(chan.len, oldest.key.len);
    @memcpy(oldest.key[0..n], chan[0..n]);
    oldest.len = n;
    oldest.ts_ms = now;
    return true;
}

/// `!setweather <location>|clear` — set or clear this channel's default
/// `!weather` location (used when a member has no argument/`location` meta).
/// Stored as the channel's `weather_location` metadata; chanop/oper only.
fn handleFantasySetWeather(self: anytype, id: client_model.ClientId, conn: *ConnState, chan: []const u8, arg: []const u8) void {
    if (!self.config.geo_enabled) return;
    const mm = self.world.memberModes(chan, server_mod.worldIdFromClient(id)) orelse world_model.MemberModes.empty();
    if (!mm.isOperator() and !conn.session.isOper()) {
        fantasyReply(self, chan, "You need channel operator status to set the channel weather location.");
        return;
    }
    if (arg.len == 0) {
        fantasyReply(self, chan, "Usage: !setweather <location>  |  !setweather clear");
        return;
    }
    if (std.ascii.eqlIgnoreCase(arg, "clear")) {
        self.metadata.delete(chan, "weather_location") catch {};
        fantasyReply(self, chan, "Channel weather location cleared.");
        return;
    }
    const loc = arg[0..@min(arg.len, 80)];
    _ = self.metadata.set(chan, "weather_location", loc) catch {
        fantasyReply(self, chan, "Could not set the channel weather location.");
        return;
    };
    var b: [160]u8 = undefined;
    fantasyReply(self, chan, std.fmt.bufPrint(&b, "Channel weather location set to {s}.", .{loc}) catch "Channel weather location set.");
}

/// Place for `!weather` and `!forecast`: argument, nick location, channel
/// default, then `[geo] default_location`.
fn fantasyWeatherPlace(self: anytype, conn: *ConnState, chan: []const u8, arg: []const u8) []const u8 {
    if (arg.len > 0) return arg[0..@min(arg.len, 80)];
    const nick = conn.session.displayName();
    const user_loc = self.metaValue(nick, "location");
    if (user_loc.len != 0) return user_loc;
    const chan_loc = self.metaValue(chan, "weather_location");
    if (chan_loc.len != 0) return chan_loc;
    if (self.config.geo_default_location.len != 0) return self.config.geo_default_location;
    return "";
}

/// `!weather [location]` — serve cached weather for the argument, the sender's
/// `location` metadata, the channel's `!setweather` default, or
/// `[geo] default_location`; localized to the sender's `country`. A miss
/// waits for the fetcher and answers this same command.
pub fn handleFantasyWeather(self: anytype, conn: *ConnState, chan: []const u8, arg: []const u8) void {
    if (!self.config.geo_enabled) return;
    self.geo.start(); // lazy-start the fetcher thread on first use
    const place = fantasyWeatherPlace(self, conn, chan, arg);
    if (place.len == 0) {
        fantasyReply(self, chan, "Set your location first: METADATA SET location <place>  (or use !weather <place>, or a chanop can !setweather <place>)");
        return;
    }

    const country = self.metaValue(conn.session.displayName(), "country");
    const sys = weather_units.resolveSystem(self.config.weather_units, country);
    dispatchWeather(self, chan, place, sys);
}

/// `!forecast [location]` — the same place and cache entry as `!weather`,
/// rendered as up to three civil days.
fn handleFantasyForecast(self: anytype, conn: *ConnState, chan: []const u8, arg: []const u8) void {
    if (!self.config.geo_enabled) return;
    self.geo.start();
    const place = fantasyWeatherPlace(self, conn, chan, arg);
    if (place.len == 0) {
        fantasyReply(self, chan, "Set your location first: METADATA SET location <place>  (or use !forecast <place>, or a chanop can !setweather <place>)");
        return;
    }
    const country = self.metaValue(conn.session.displayName(), "country");
    const sys = weather_units.resolveSystem(self.config.weather_units, country);
    dispatchForecast(self, chan, place, sys);
}

/// `!news` / `!localnews` — only in +W (news-wire) channels. `local` is a
/// country feed. `!news` selects a source, a topic, a count, or the catalogue.
fn handleFantasyNews(self: anytype, conn: *ConnState, chan: []const u8, arg: []const u8, local: bool) void {
    if (!self.config.geo_enabled) return;
    // Gated by the +W channel mode: silent in channels that haven't enabled it.
    if (!self.world.channelHasFlag(chan, .news_wire)) return;
    self.geo.start();
    if (local) {
        replyLocalNews(self, conn, chan, arg);
        return;
    }
    switch (news_sources.parseNewsCommand(arg)) {
        .usage => fantasyReply(self, chan, "Usage: !news [source|topic|1-5]  |  !news topic <name> [1-5]  |  !news sources"),
        .sources => replyNewsCatalogue(self, chan),
        .default_source => |query| {
            const src = news_sources.defaultSource();
            var keybuf: [80]u8 = undefined;
            const key = std.fmt.bufPrint(&keybuf, "src:{s}", .{src.key}) catch return;
            replyNewsSource(self, chan, src.name, key, query.count);
        },
        .source => |query| {
            const src = news_sources.sourceByKey(query.key) orelse return;
            var keybuf: [80]u8 = undefined;
            const key = std.fmt.bufPrint(&keybuf, "src:{s}", .{src.key}) catch return;
            replyNewsSource(self, chan, src.name, key, query.count);
        },
        .topic => |query| replyNewsTopic(self, chan, query.name, query.count),
    }
}

fn replyLocalNews(self: anytype, conn: *ConnState, chan: []const u8, arg: []const u8) void {
    if (arg.len == 1) {
        fantasyReply(self, chan, "Unknown country - try: !localnews <CC>  (e.g. !localnews JP)");
        return;
    }
    const cc = if (arg.len >= 2) arg[0..2] else self.metaValue(conn.session.displayName(), "country");
    if (cc.len < 2) {
        fantasyReply(self, chan, "Unknown country - try: !localnews <CC>  (e.g. !localnews JP)");
        return;
    }
    const feed = news_sources.countryFeed(cc) orelse {
        fantasyReply(self, chan, "No country feed for that code. Try !news for general headlines.");
        return;
    };
    var keybuf: [80]u8 = undefined;
    const key = std.fmt.bufPrint(&keybuf, "cc:{s}", .{cc}) catch return;
    replyNewsSource(self, chan, feed.name, key, 0);
}

fn replyNewsSource(self: anytype, chan: []const u8, name: []const u8, key: []const u8, count: u8) void {
    dispatchNews(self, chan, name, key, count, false);
}

fn replyNewsTopic(self: anytype, chan: []const u8, topic: []const u8, count: u8) void {
    var indexes: [news_sources.sources.len]usize = undefined;
    const matched = news_sources.sourcesForTopic(topic, &indexes);
    if (matched == 0) {
        fantasyReply(self, chan, "No sources for that topic. Try !news sources.");
        return;
    }
    const show = @min(matched, 4);
    const warm = @min(matched, 16);
    const per: usize = if (count == 0) 1 else count;
    var header: [96]u8 = undefined;
    fantasyReply(self, chan, std.fmt.bufPrint(&header, "News - {s}:", .{topic}) catch "News:");
    for (0..warm) |i| {
        const src = news_sources.sources[indexes[i]];
        var keybuf: [80]u8 = undefined;
        const key = std.fmt.bufPrint(&keybuf, "src:{s}", .{src.key}) catch continue;
        if (i >= show) {
            var storage: [geo_services.max_headline * geo_services.max_headlines]u8 = undefined;
            var lines: [geo_services.max_headlines][]const u8 = undefined;
            _ = self.geo.getNews(key, &storage, &lines);
            continue;
        }
        dispatchNews(self, chan, src.name, key, @intCast(per), true);
    }
    if (matched <= show) return;
    var more: [360]u8 = undefined;
    const head = std.fmt.bufPrint(&more, "More {s} sources: ", .{topic}) catch return;
    var n = head.len;
    var listed: usize = 0;
    var i = show;
    while (i < matched and listed < 8) : (i += 1) {
        const key = news_sources.sources[indexes[i]].key;
        const sep: usize = if (listed == 0) 0 else 2;
        if (n + sep + key.len > more.len) break;
        if (sep != 0) {
            more[n] = ',';
            more[n + 1] = ' ';
        }
        @memcpy(more[n + sep ..][0..key.len], key);
        n += sep + key.len;
        listed += 1;
    }
    if (i < matched and n + 3 <= more.len) {
        @memcpy(more[n..][0..3], "...");
        n += 3;
    }
    fantasyReply(self, chan, more[0..n]);
}

fn replyNewsCatalogue(self: anytype, chan: []const u8) void {
    fantasyReply(self, chan, "News sources:");
    var index: usize = 0;
    while (index < news_sources.sources.len) {
        var buf: [360]u8 = undefined;
        const line = news_sources.writeCatalogueLine(&buf, index);
        if (line.next == index) break;
        fantasyReply(self, chan, line.text);
        index = line.next;
    }
    var topics_buf: [240]u8 = undefined;
    fantasyReply(self, chan, news_sources.formatTopics(&topics_buf));
}

fn dispatchWeather(self: anytype, chan: []const u8, place: []const u8, sys: weather_units.UnitSystem) void {
    var scratch = geo_services.WeatherScratch{};
    if (self.geo.getWeather(place, &scratch)) |view| {
        replyWeather(self, chan, view, sys);
        return;
    }
    rememberFantasyWait(self, .weather, chan, place, place, sys, 0, false);
    var again = geo_services.WeatherScratch{};
    if (self.geo.getWeather(place, &again)) |view| {
        cancelFantasyWait(self, .weather, chan, place);
        replyWeather(self, chan, view, sys);
    }
}

fn dispatchForecast(self: anytype, chan: []const u8, place: []const u8, sys: weather_units.UnitSystem) void {
    var scratch = geo_services.WeatherScratch{};
    if (self.geo.getWeather(place, &scratch)) |view| {
        if ((view.reading.flags & weather_units.flag_rich) != 0 or !self.geo.weatherBusy(place)) {
            replyForecast(self, chan, view, sys, place);
            return;
        }
    }
    rememberFantasyWait(self, .forecast, chan, place, place, sys, 0, false);
    var again = geo_services.WeatherScratch{};
    if (self.geo.getWeather(place, &again)) |view| {
        if ((view.reading.flags & weather_units.flag_rich) != 0 or !self.geo.weatherBusy(place)) {
            cancelFantasyWait(self, .forecast, chan, place);
            replyForecast(self, chan, view, sys, place);
        }
    }
}

fn dispatchNews(self: anytype, chan: []const u8, name: []const u8, key: []const u8, count: u8, topic_child: bool) void {
    const want: usize = if (count == 0) self.geo.opts.max_headlines else count;
    var storage: [geo_services.max_headline * geo_services.max_headlines]u8 = undefined;
    var lines: [geo_services.max_headlines][]const u8 = undefined;
    if (self.geo.getNews(key, &storage, &lines)) |got| {
        replyNewsBlock(self, chan, name, got, want, topic_child);
        return;
    }
    rememberFantasyWait(self, .news, chan, key, name, .metric, count, topic_child);
    var storage2: [geo_services.max_headline * geo_services.max_headlines]u8 = undefined;
    var lines2: [geo_services.max_headlines][]const u8 = undefined;
    if (self.geo.getNews(key, &storage2, &lines2)) |got| {
        cancelFantasyWait(self, .news, chan, key);
        replyNewsBlock(self, chan, name, got, want, topic_child);
    }
}

fn replyWeather(self: anytype, chan: []const u8, view: geo_services.WeatherView, sys: weather_units.UnitSystem) void {
    var primary: [256]u8 = undefined;
    var detail: [256]u8 = undefined;
    const report = weather_units.renderReport(&primary, &detail, view.location, view.reading, sys);
    var out: [320]u8 = undefined;
    const msg = std.fmt.bufPrint(&out, "Weather - {s}", .{report.primary}) catch return;
    fantasyReply(self, chan, msg);
    if (report.detail.len != 0) {
        var extra: [320]u8 = undefined;
        const line = std.fmt.bufPrint(&extra, "  {s}", .{report.detail}) catch return;
        fantasyReply(self, chan, line);
    }
}

fn replyForecast(self: anytype, chan: []const u8, view: geo_services.WeatherView, sys: weather_units.UnitSystem, place: []const u8) void {
    const shown = if (view.location.len != 0) view.location else place;
    if ((view.reading.flags & weather_units.flag_rich) == 0 or view.day_count == 0) {
        var out: [160]u8 = undefined;
        fantasyReply(self, chan, std.fmt.bufPrint(&out, "No multi-day forecast for {s}.", .{shown}) catch return);
        return;
    }
    var header: [160]u8 = undefined;
    fantasyReply(self, chan, std.fmt.bufPrint(&header, "Forecast - {s}:", .{shown}) catch return);
    const days = @min(view.day_count, weather_units.max_days);
    for (view.days[0..days]) |day| {
        var body: [160]u8 = undefined;
        var line: [180]u8 = undefined;
        const text = weather_units.renderDay(&body, day, sys);
        fantasyReply(self, chan, std.fmt.bufPrint(&line, "  {s}", .{text}) catch continue);
    }
}

fn replyNewsBlock(self: anytype, chan: []const u8, name: []const u8, headlines: []const []const u8, want: usize, topic_child: bool) void {
    if (topic_child) {
        var name_buf: [128]u8 = undefined;
        fantasyReply(self, chan, std.fmt.bufPrint(&name_buf, "  {s}:", .{name}) catch return);
    } else {
        var hb: [160]u8 = undefined;
        fantasyReply(self, chan, std.fmt.bufPrint(&hb, "News - {s}:", .{name}) catch name);
    }
    const show = @min(headlines.len, want);
    const now = @divFloor(platform.realtimeMillis(), 1000);
    for (headlines[0..show], 1..) |headline, n| {
        var lb: [320]u8 = undefined;
        fantasyReply(self, chan, geo_fetch.formatHeadline(&lb, n, headline, now));
    }
}

fn replyFantasyUnavailable(self: anytype, chan: []const u8, kind: FantasyWaitKind, label: []const u8) void {
    var out: [160]u8 = undefined;
    const msg = switch (kind) {
        .weather => std.fmt.bufPrint(&out, "Weather for {s} is unavailable right now.", .{label}) catch return,
        .forecast => std.fmt.bufPrint(&out, "Forecast for {s} is unavailable right now.", .{label}) catch return,
        .news => std.fmt.bufPrint(&out, "Headlines from {s} are unavailable right now.", .{label}) catch return,
        .empty => return,
    };
    fantasyReply(self, chan, msg);
}

fn rememberFantasyWait(
    self: anytype,
    kind: FantasyWaitKind,
    chan: []const u8,
    key: []const u8,
    label: []const u8,
    units: weather_units.UnitSystem,
    count: u8,
    topic_child: bool,
) void {
    if (kind == .empty or chan.len == 0 or key.len == 0) return;
    if (chan.len > fantasy_chan_max or key.len > geo_services.max_key) {
        replyFantasyUnavailable(self, chan, kind, label);
        return;
    }
    var found = false;
    var empty: ?*FantasyWait = null;
    var oldest: *FantasyWait = &self.fantasy_waits[0];
    var slot: *FantasyWait = &self.fantasy_waits[0];
    for (&self.fantasy_waits) |*w| {
        if (w.kind == .empty) {
            if (empty == null) empty = w;
            continue;
        }
        if (w.armed_ms < oldest.armed_ms) oldest = w;
        if (w.kind == kind and std.ascii.eqlIgnoreCase(w.channel(), chan) and std.ascii.eqlIgnoreCase(w.keySlice(), key)) {
            slot = w;
            found = true;
            break;
        }
    }
    const use_empty = !found and empty != null;
    if (!found) slot = empty orelse oldest;
    slot.kind = kind;
    slot.chan_len = @intCast(chan.len);
    @memcpy(slot.chan[0..chan.len], chan);
    slot.key_len = @intCast(key.len);
    @memcpy(slot.key[0..key.len], key);
    const lab_n = @min(label.len, slot.label.len);
    slot.label_len = @intCast(lab_n);
    @memcpy(slot.label[0..lab_n], label[0..lab_n]);
    slot.units = units;
    slot.count = count;
    slot.topic_child = topic_child;
    slot.armed_ms = self.nowMs();
    if (use_empty) _ = self.fantasy_wait_live.fetchAdd(1, .release);
}

fn cancelFantasyWait(self: anytype, kind: FantasyWaitKind, chan: []const u8, key: []const u8) void {
    for (&self.fantasy_waits) |*w| {
        if (w.kind == kind and std.ascii.eqlIgnoreCase(w.channel(), chan) and std.ascii.eqlIgnoreCase(w.keySlice(), key)) {
            w.kind = .empty;
            noteFantasyWaitCleared(self);
            return;
        }
    }
}

fn noteFantasyWaitCleared(self: anytype) void {
    var cur = self.fantasy_wait_live.load(.acquire);
    while (cur != 0) {
        if (self.fantasy_wait_live.cmpxchgWeak(cur, cur - 1, .release, .acquire) == null) return;
        cur = self.fantasy_wait_live.load(.acquire);
    }
}

fn clearFantasyWait(self: anytype, w: *FantasyWait) FantasyWait {
    const kept = w.*;
    w.kind = .empty;
    noteFantasyWaitCleared(self);
    return kept;
}

/// Reactor 0, world lock held. Sends a ready report or, once the fetch has
/// failed or the wait has expired, one unavailable PRIVMSG.
pub fn drainFantasyWaitsLocked(self: anytype) void {
    const now = self.nowMs();
    for (&self.fantasy_waits) |*w| {
        if (w.kind == .empty) continue;
        const expired = now - w.armed_ms >= fantasy_wait_ms;
        switch (w.kind) {
            .empty => {},
            .weather => drainWeatherWait(self, w, expired),
            .forecast => drainForecastWait(self, w, expired),
            .news => drainNewsWait(self, w, expired),
        }
    }
}

fn drainWeatherWait(self: anytype, w: *FantasyWait, expired: bool) void {
    const key = w.keySlice();
    switch (self.geo.weatherPhase(key)) {
        .ready => {
            var scratch = geo_services.WeatherScratch{};
            if (self.geo.getWeather(key, &scratch)) |view| {
                const kept = clearFantasyWait(self, w);
                replyWeather(self, kept.channel(), view, kept.units);
                return;
            }
        },
        .inflight => if (!expired) return,
        .absent, .failed => {},
    }
    const kept = clearFantasyWait(self, w);
    replyFantasyUnavailable(self, kept.channel(), .weather, kept.labelSlice());
}

fn drainForecastWait(self: anytype, w: *FantasyWait, expired: bool) void {
    const key = w.keySlice();
    switch (self.geo.weatherPhase(key)) {
        .ready => {
            var scratch = geo_services.WeatherScratch{};
            if (self.geo.getWeather(key, &scratch)) |view| {
                const rich = (view.reading.flags & weather_units.flag_rich) != 0;
                if (rich or expired or !self.geo.weatherBusy(key)) {
                    const kept = clearFantasyWait(self, w);
                    if (rich) replyForecast(self, kept.channel(), view, kept.units, kept.labelSlice()) else {
                        var out: [160]u8 = undefined;
                        const shown = if (view.location.len != 0) view.location else kept.labelSlice();
                        fantasyReply(self, kept.channel(), std.fmt.bufPrint(&out, "No multi-day forecast for {s}.", .{shown}) catch return);
                    }
                    return;
                }
                return;
            }
        },
        .inflight => if (!expired) return,
        .absent, .failed => {},
    }
    const kept = clearFantasyWait(self, w);
    replyFantasyUnavailable(self, kept.channel(), .forecast, kept.labelSlice());
}

fn drainNewsWait(self: anytype, w: *FantasyWait, expired: bool) void {
    const key = w.keySlice();
    switch (self.geo.newsPhase(key)) {
        .ready => {
            var storage: [geo_services.max_headline * geo_services.max_headlines]u8 = undefined;
            var lines: [geo_services.max_headlines][]const u8 = undefined;
            if (self.geo.getNews(key, &storage, &lines)) |got| {
                const kept = clearFantasyWait(self, w);
                const want: usize = if (kept.count == 0) self.geo.opts.max_headlines else kept.count;
                replyNewsBlock(self, kept.channel(), kept.labelSlice(), got, want, kept.topic_child);
                return;
            }
        },
        .inflight => if (!expired) return,
        .absent, .failed => {},
    }
    const kept = clearFantasyWait(self, w);
    replyFantasyUnavailable(self, kept.channel(), .news, kept.labelSlice());
}

/// Parse an IPv4 or IPv6 literal into a geoip.Ip, or null if malformed.
pub fn parseGeoIp(text: []const u8) ?geoip.Ip {
    if (std.Io.net.Ip4Address.parse(text, 0)) |a4| {
        return geoip.Ip{ .v4 = a4.bytes };
    } else |_| {}
    if (std.Io.net.Ip6Address.parse(text, 0)) |a6| {
        return geoip.Ip{ .v6 = a6.bytes };
    } else |_| {}
    return null;
}

/// Render a compact `[CC ASn org]` geo tag for an IP into `buf`, or "" when
/// no database is configured or the address yields no geo data. Used to
/// annotate oper reports (CLONES) with country/ASN context.
pub fn geoTag(self: anytype, ip_text: []const u8, buf: []u8) []const u8 {
    const ip = parseGeoIp(ip_text) orelse return "";
    var cc: []const u8 = "";
    var asn: ?u32 = null;
    var org: []const u8 = "";
    if (self.ensureGeoip()) |db| {
        if (db.lookupString(ip, &.{ "country", "iso_code" }) catch null) |iso| {
            cc = iso;
        }
        if (db.lookupInfo(ip) catch null) |gi| {
            if (cc.len == 0) {
                if (gi.country_iso) |iso| {
                    cc = iso;
                }
            }
            asn = gi.asn;
            if (gi.asn_org orelse gi.org) |name| {
                org = name;
            }
        }
    }
    // DB-IP ships city and ASN as two files. The city record has no AS
    // number; the configured ASN database does.
    if (asn == null or org.len == 0) {
        const extra = self.lookupGeoAsn(ip);
        if (asn == null) {
            asn = extra.asn;
        }
        if (org.len == 0) {
            if (extra.asorg) |name| {
                org = name;
            }
        }
    }
    if (cc.len == 0 and asn == null) return "";
    if (asn) |n| {
        return std.fmt.bufPrint(buf, " [{s} AS{d}{s}{s}]", .{
            if (cc.len != 0) cc else "??",
            n,
            if (org.len > 0) " " else "",
            org,
        }) catch "";
    }
    return std.fmt.bufPrint(buf, " [{s}]", .{cc}) catch "";
}

/// GEOIP <ip> — oper lookup of the configured city and ASN databases.
/// Reports place, coordinates, and AS number as NOTICE lines. The AS
/// number comes from the city record when that database carries it, and
/// otherwise from `[geoip].asn_database`.
pub fn handleGeoip(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!self.requirePriv(conn, .oper_spy)) return;
    if (parsed.param_count < 1 or parsed.paramSlice()[0].len == 0) {
        try server_mod.queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"GEOIP"}, "Usage: GEOIP <ip>");
        return;
    }
    const target = parsed.paramSlice()[0];
    const ip = parseGeoIp(target) orelse {
        try self.noticeTo(conn, "GEOIP: invalid IP address");
        return;
    };
    const want_city = self.config.geoip_db_path.len != 0;
    const want_asn = self.config.geoip_asn_db_path.len != 0;
    if (!want_city and !want_asn) {
        try self.noticeTo(conn, "GEOIP: no database configured");
        return;
    }

    const place = self.lookupGeoPlace(ip);
    const asn_info = self.lookupGeoAsn(ip);
    const gi = place.info;
    const asn: ?u32 = if (gi) |g| (g.asn orelse asn_info.asn) else asn_info.asn;
    const asorg: ?[]const u8 = if (gi) |g| (g.asn_org orelse g.org orelse asn_info.asorg) else asn_info.asorg;
    const has_place = place.city != null or place.region != null or place.country != null or gi != null;
    if (!has_place and asn == null and asorg == null) {
        const city_failed = want_city and self.geoip_db == null;
        const asn_failed = want_asn and self.geoip_asn_db == null;
        if (city_failed or asn_failed) {
            try self.noticeTo(conn, "GEOIP: database read error");
            return;
        }
        var nb: [128]u8 = undefined;
        const note = std.fmt.bufPrint(&nb, "GEOIP {s}: no data", .{target}) catch return;
        try self.noticeTo(conn, note);
        return;
    }

    var b: [default_reply_bytes]u8 = undefined;
    if (gi) |g| {
        const head = std.fmt.bufPrint(&b, "GEOIP {s}: country={s} continent={s} /{d}", .{
            target,
            g.country_iso orelse "?",
            g.continent_code orelse "?",
            g.prefix_len,
        }) catch return;
        try self.noticeTo(conn, head);
    } else if (place.city != null or place.region != null or place.country != null) {
        // A rich decode can fail after the narrow name lookups succeeded.
        // Keep those names; do not tell the operator the record is missing.
        const head = std.fmt.bufPrint(&b, "GEOIP {s}: country={s}", .{
            target,
            place.country orelse "?",
        }) catch return;
        try self.noticeTo(conn, head);
    } else {
        const head = std.fmt.bufPrint(&b, "GEOIP {s}: no city record", .{target}) catch return;
        try self.noticeTo(conn, head);
    }

    if (place.city != null or place.region != null or place.country != null) {
        var place_buf: [192]u8 = undefined;
        var w: usize = 0;
        var sep = false;
        for ([_]?[]const u8{ place.city, place.region, place.country }) |part| {
            const text = part orelse continue;
            if (text.len == 0) continue;
            if (sep and w + 2 <= place_buf.len) {
                place_buf[w] = ',';
                place_buf[w + 1] = ' ';
                w += 2;
            }
            const n = @min(text.len, place_buf.len - w);
            @memcpy(place_buf[w..][0..n], text[0..n]);
            w += n;
            sep = true;
        }
        if (w != 0) {
            const line = std.fmt.bufPrint(&b, "  place: {s}", .{place_buf[0..w]}) catch return;
            try self.noticeTo(conn, line);
        }
    }

    if (gi) |g| {
        if (g.latitude != null or g.longitude != null or g.accuracy_radius != null or g.time_zone != null or g.postal_code != null) {
            var w: usize = 0;
            const prefix = "  loc:";
            @memcpy(b[0..prefix.len], prefix);
            w = prefix.len;
            if (g.latitude != null and g.longitude != null) {
                const seg = std.fmt.bufPrint(b[w..], " {d:.4},{d:.4}", .{ g.latitude.?, g.longitude.? }) catch return;
                w += seg.len;
            }
            if (g.accuracy_radius) |km| {
                const seg = std.fmt.bufPrint(b[w..], " +/-{d}km", .{km}) catch return;
                w += seg.len;
            }
            if (g.time_zone) |tz| {
                const seg = std.fmt.bufPrint(b[w..], " tz={s}", .{tz}) catch return;
                w += seg.len;
            }
            if (g.postal_code) |postal| {
                const seg = std.fmt.bufPrint(b[w..], " postal={s}", .{postal}) catch return;
                w += seg.len;
            }
            try self.noticeTo(conn, b[0..w]);
        }
        if (g.isp != null or g.connection_type != null) {
            const net = std.fmt.bufPrint(&b, "  isp: {s} conn={s}", .{
                g.isp orelse "-",
                g.connection_type orelse "-",
            }) catch return;
            try self.noticeTo(conn, net);
        }
        const t = g.traits;
        if (t.is_anonymous or t.is_anonymous_proxy or t.is_anonymous_vpn or t.is_hosting_provider or
            t.is_public_proxy or t.is_residential_proxy or t.is_satellite_provider or t.is_tor_exit_node)
        {
            const flags = std.fmt.bufPrint(&b, "  flags:{s}{s}{s}{s}{s}{s}{s}{s}", .{
                if (t.is_anonymous) " anon" else "",
                if (t.is_anonymous_proxy) " anon-proxy" else "",
                if (t.is_anonymous_vpn) " vpn" else "",
                if (t.is_hosting_provider) " hosting" else "",
                if (t.is_public_proxy) " public-proxy" else "",
                if (t.is_residential_proxy) " residential-proxy" else "",
                if (t.is_satellite_provider) " satellite" else "",
                if (t.is_tor_exit_node) " tor" else "",
            }) catch return;
            try self.noticeTo(conn, flags);
        }
    }
    if (asn) |n| {
        const org = asorg orelse "";
        const net = if (org.len != 0)
            std.fmt.bufPrint(&b, "  net: AS{d} {s}", .{ n, org }) catch return
        else
            std.fmt.bufPrint(&b, "  net: AS{d}", .{n}) catch return;
        try self.noticeTo(conn, net);
    }
}
