// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Server info & query commands (`LUSERS`, `MOTD`, `TIME`, `ADMIN`, `VERSION`,
//! `CHANSTATS`, `INFO`, `DIRECTORY`, `USERS`, `LINKS`, `MAP`) extracted from
//! `server.zig`.

const std = @import("std");
const builtin = @import("builtin");

const server_mod = @import("../server.zig");
const build_info = @import("build_info");
const chanstats_mod = @import("../chanstats.zig");
const geo_fetch = @import("../../proto/geo_fetch.zig");
const geo_services = @import("../geo_services.zig");
const lusers = @import("../../proto/lusers.zig");
const motd = @import("../../proto/motd.zig");
const motd_template = @import("../../proto/motd_template.zig");
const news_sources = @import("../../proto/news_sources.zig");
const protocol_inventory = @import("../../proto/protocol_inventory.zig");
const server_about = @import("../../proto/server_about.zig");
const serverinfo = @import("../../proto/serverinfo.zig");
const weather_units = @import("../../proto/weather_units.zig");
const world_model = @import("../world.zig");

const ConnLineSink = server_mod.ConnLineSink;
const ConnState = server_mod.ConnState;
const Server = server_mod.Server;
const activity = server_mod.activity;
const appendToConn = server_mod.appendToConn;
const default_host = server_mod.default_host;
const default_motd_template = server_mod.default_motd_template;
const default_reply_bytes = server_mod.default_reply_bytes;
const formatNumericLine = server_mod.formatNumericLine;
const formatServerTime = server_mod.formatServerTime;
const irc_line = server_mod.irc_line;
const list = server_mod.list;
const platform = server_mod.platform;
const queueNumeric = server_mod.queueNumeric;
const sendq = server_mod.sendq;
const server_name = server_mod.server_name;
const server_version = server_mod.server_version;
const directoryRankScore = server_mod.LinuxServer.directoryRankScore;
const establishedPeerName = server_mod.LinuxServer.establishedPeerName;
const parseGeoIp = server_mod.LinuxServer.parseGeoIp;
const peerDescription = server_mod.LinuxServer.peerDescription;

pub fn handleLusers(self: anytype, conn: *ConnState) !void {
    // Classify connections: registered local users vs unknown (still in
    // registration) vs established S2S peers (counted as servers, never
    // users). Previously every connection — S2S links and half-registered
    // sockets included — was lumped into `users`, and `unknown` was always 0.
    // Local registered users come from the shared world (the nick registry
    // holds only local clients and is consistent across reactor shards) —
    // iterating `self.rx().clients` would only see THIS shard's clients and
    // report a fraction of the node's users under multithreading.
    const users: u64 = @intCast(self.world.localNickCount());
    // opers/unknown remain best-effort per-shard: both are almost always 0
    // (their 252/253 lines only emit when >0), and there is no shared source
    // for half-registered sockets. A more exact cross-shard tally is not
    // worth the lifecycle bookkeeping for these rarely-nonzero fields.
    var unknown: u64 = 0;
    var opers: u64 = 0;
    var invisible: u64 = 0;
    var it = self.rx().clients.iterator();
    while (it.next()) |entry| {
        const c = entry.value;
        if (c.s2s != null or c.s2s_secured != null) continue;
        if (c.session.registered()) {
            if (c.session.isOper()) opers += 1;
            if (c.session.umodes.contains(.invisible)) invisible += 1;
        } else {
            unknown += 1;
        }
    }
    // Distinct peers + this node. Dedup collapses a transient duplicate link
    // to the same peer so the count never double-reports a neighbour.
    const servers: u64 = 1 + self.distinctPeerCount();
    // Network-wide user total for the global (251/266) figures. `users` stays
    // local for the 255/265 "Current local users" lines.
    const mesh: u64 = self.meshUserCount();
    const counts = lusers.Counts{
        .users = mesh,
        .invisible = invisible,
        .servers = servers,
        .opers = opers,
        .unknown = unknown,
        .channels = @intCast(self.world.channelCount()),
        .local_clients = users,
        .local_max = @max(users, self.stats_peak_clients),
        .global_clients = mesh,
        .global_max = @max(mesh, self.stats_peak_clients),
        // RPL_STATSCONN (250): the running peak client count and the
        // cumulative number of connections this node has accepted.
        .highest_connections = @max(users, self.stats_peak_clients),
        .total_connections = self.stats.connections_total.load(.monotonic),
    };
    var scratch: [default_reply_bytes]u8 = undefined;
    var sink = ConnLineSink{ .conn = conn };
    lusers.emit(.{ .server_name = self.serverName(), .requester = conn.session.displayName() }, counts, &scratch, &sink) catch return;
}

/// MOTD (375/372/376).
/// Read + localize the configured weather source into `out` for the MOTD
/// `{weather}` placeholder; empty on disabled/missing/unreadable source.
/// Build the MOTD `{weather}` line for the connecting client. A configured
/// `[weather] source` file (refreshed by an external updater) takes
/// precedence; otherwise the line is served from the live geo cache,
/// personalized to the user's `location` metadata, `[weather] location`,
/// `[geo] default_location`, or — last resort — their GeoIP country, and
/// localized to their `country`. Empty when nothing resolves (the
/// `{if:weather}` block hides it).
fn motdWeatherLine(self: anytype, conn: *ConnState, io: std.Io, out: []u8) []const u8 {
    // 1) File-based source (external updater) wins when configured.
    if (self.config.weather_enabled and self.config.weather_source.len != 0) {
        const content = std.Io.Dir.cwd().readFileAlloc(io, self.config.weather_source, self.allocator, .limited(4096)) catch return "";
        defer self.allocator.free(content);
        const f = weather_units.parseForecast(content);
        const country = if (self.config.weather_country.len != 0) self.config.weather_country else f.country;
        const loc = if (self.config.weather_location.len != 0) self.config.weather_location else f.location;
        const sys = weather_units.resolveSystem(self.config.weather_units, country);
        return motdWeatherText(out, loc, f.reading, sys);
    }
    // 2) Live geo cache, personalized to the connecting user.
    if (!self.config.geo_enabled) return "";
    const nick = conn.session.displayName();
    const country = self.metaValue(nick, "country");
    var location = self.metaValue(nick, "location");
    if (location.len == 0) location = self.config.weather_location;
    if (location.len == 0) location = self.config.geo_default_location;
    if (location.len == 0) location = country; // GeoIP country geolocates on the source
    if (location.len == 0) return "";
    const sys = weather_units.resolveSystem(self.config.weather_units, country);
    var scratch = geo_services.WeatherScratch{};
    if (self.geo.getWeather(location, &scratch)) |view| {
        return motdWeatherText(out, view.location, view.reading, sys);
    }
    return "";
}

/// Build the MOTD `{news}` line for the connecting client (first two
/// headlines joined with " | "). A configured `[news] source` file wins;
/// otherwise headlines come from the live geo cache, keyed by the user's
/// GeoIP country feed when one exists, else the default wire. Empty hides the
/// `{if:news}` block.
fn motdNewsLine(self: anytype, conn: *ConnState, io: std.Io, out: []u8) []const u8 {
    // 1) File-based source (external updater) wins when configured.
    if (self.config.news_enabled and self.config.news_source.len != 0) {
        const content = std.Io.Dir.cwd().readFileAlloc(io, self.config.news_source, self.allocator, .limited(8192)) catch return "";
        defer self.allocator.free(content);
        var n: u32 = 0;
        var w: usize = 0;
        var it = std.mem.splitScalar(u8, content, '\n');
        while (it.next()) |raw| {
            if (n >= self.config.news_count) break;
            const line = std.mem.trim(u8, raw, " \t\r");
            if (line.len == 0 or line[0] == '#') continue;
            const title = geo_fetch.unpackHeadline(line).title;
            if (title.len == 0) continue;
            const sep: []const u8 = if (n == 0) "" else " | ";
            if (w + sep.len + title.len > out.len) break;
            @memcpy(out[w..][0..sep.len], sep);
            w += sep.len;
            @memcpy(out[w..][0..title.len], title);
            w += title.len;
            n += 1;
        }
        return out[0..w];
    }
    // 2) Live geo cache. Prefer the user's localized country feed; otherwise
    //    a RANDOM verified general source, varied per connect for variety.
    if (!self.config.geo_enabled) return "";
    const nick = conn.session.displayName();
    const cc = self.metaValue(nick, "country");
    var nbuf: [512]u8 = undefined;
    var lines: [5][]const u8 = undefined;
    var keybuf: [80]u8 = undefined;
    if (cc.len >= 2 and news_sources.countryFeed(cc[0..2]) != null) {
        const key = std.fmt.bufPrint(&keybuf, "cc:{s}", .{cc[0..2]}) catch return "";
        if (self.geo.getNews(key, &nbuf, &lines)) |got| return motdJoinHeadlines(got, out);
    }
    // Random general source, seeded by the clock mixed with the nick so each
    // connect varies. A cold pick enqueues a background fetch (warming the
    // pool); we try several and use the first warm one.
    const seed = self.nowU64() ^ std.hash.Wyhash.hash(0, nick);
    var attempt: usize = 0;
    while (attempt < 6) : (attempt += 1) {
        const src = news_sources.randomSource(seed +% attempt *% 0x9E3779B97F4A7C15);
        const key = std.fmt.bufPrint(&keybuf, "src:{s}", .{src.key}) catch return "";
        if (self.geo.getNews(key, &nbuf, &lines)) |got| return motdJoinHeadlines(got, out);
    }
    return "";
}

/// Join up to two cached headlines with " | " into `out` for the MOTD `{news}`
/// placeholder. Returns the written slice (borrows `out`).
fn motdJoinHeadlines(got: [][]const u8, out: []u8) []const u8 {
    var w: usize = 0;
    var n: usize = 0;
    for (got) |headline| {
        if (n >= 2) break;
        const title = geo_fetch.unpackHeadline(headline).title;
        if (title.len == 0) continue;
        const sep: []const u8 = if (n == 0) "" else " | ";
        if (w + sep.len + title.len > out.len) break;
        @memcpy(out[w..][0..sep.len], sep);
        w += sep.len;
        @memcpy(out[w..][0..title.len], title);
        w += title.len;
        n += 1;
    }
    return out[0..w];
}

/// One MOTD weather line. A classic reading stays the `renderLine` text.
/// A rich reading appends the detail when it fits.
fn motdWeatherText(out: []u8, location: []const u8, reading: weather_units.Reading, sys: weather_units.UnitSystem) []const u8 {
    var detail: [160]u8 = undefined;
    const report = weather_units.renderReport(out, &detail, location, reading, sys);
    if (report.detail.len == 0 or report.primary.len + 3 + report.detail.len > out.len) return report.primary;
    const n = report.primary.len;
    @memcpy(out[n..][0..3], " | ");
    @memcpy(out[n + 3 ..][0..report.detail.len], report.detail);
    return out[0 .. n + 3 + report.detail.len];
}

pub fn handleMotd(self: anytype, conn: *ConnState) !void {
    // The MOTD is a personalized template: the configured [motd] text, or
    // the built-in default. It is expanded per connection (greeting by time
    // of day, the client's nick/account/host, live figures, and oper/login/
    // TLS conditionals) before being split into numeric reply lines.
    const template = if (self.config.motd_text_raw.len != 0)
        self.config.motd_text_raw
    else
        default_motd_template;

    const now_ms = platform.realtimeMillis();
    const epoch_s: u64 = @intCast(@max(@as(i64, 0), @divFloor(now_ms, 1000)));

    // Optional localized weather + news, read fresh from their source files.
    var weather_buf: [256]u8 = undefined;
    var news_buf: [512]u8 = undefined;
    var weather_line: []const u8 = "";
    var news_line: []const u8 = "";
    if (self.config.crypto_io) |io| {
        // Ensure the background fetcher is running so the geo cache fills
        // (idempotent; the MOTD reads cache only, never blocks on network).
        if (self.config.geo_enabled) self.geo.start();
        weather_line = motdWeatherLine(self, conn, io, &weather_buf);
        news_line = motdNewsLine(self, conn, io, &news_buf);
    }

    var date_buf: [16]u8 = undefined;
    var clock_buf: [16]u8 = undefined;
    var uptime_buf: [32]u8 = undefined;
    var online_buf: [32]u8 = undefined;
    const now_unix = @as(i64, @intCast(epoch_s));
    const uptime_s: u64 = @intCast(@max(@as(i64, 0), now_unix - self.boot_unix));
    const now_mono = self.nowMs();
    const online_s: u64 = if (conn.connected_at_ms > 0 and now_mono >= conn.connected_at_ms)
        @intCast(@divFloor(now_mono - conn.connected_at_ms, 1000))
    else
        0;
    const channels_here: u64 = if (self.world.findNick(conn.session.displayName())) |wid|
        @intCast(self.world.channelCountOf(wid))
    else
        0;

    // Place is shown only to this connection. The address itself is not.
    var city: []const u8 = "";
    var region: []const u8 = "";
    var country: []const u8 = "";
    var longitude: ?f64 = null;
    if (parseGeoIp(conn.session.realHost())) |ip| {
        const place = self.lookupGeoPlace(ip);
        city = place.city orelse "";
        region = place.region orelse "";
        country = place.country orelse "";
        if (place.info) |info| longitude = info.longitude;
    }

    const vars = motd_template.Vars{
        .nick = conn.session.displayName(),
        .account = conn.session.account(),
        .host = conn.session.host(),
        .username = conn.session.username(),
        .realname = conn.session.realname(),
        .away = conn.session.awayMessage() orelse "",
        .network = protocol_inventory.currentNetworkName(),
        .server = self.serverName(),
        .version = server_version,
        .time = motd_template.formatClock(epoch_s, &clock_buf),
        .date = motd_template.formatDate(epoch_s, &date_buf),
        .weekday = motd_template.weekdayName(epoch_s),
        .uptime = motd_template.formatSpan(uptime_s, &uptime_buf),
        .online = motd_template.formatSpan(online_s, &online_buf),
        // Network-wide total so a MOTD that says "users online" / "across the
        // mesh" reflects the whole mesh, not just this node's local clients.
        .users = self.meshUserCount(),
        .local_users = @intCast(self.world.localNickCount()),
        .opers = self.localOperCount(),
        .channels = @intCast(self.world.channelCount()),
        .channels_here = channels_here,
        .servers = 1 + self.distinctPeerCount(),
        .city = city,
        .region = region,
        .country = country,
        .is_oper = conn.session.isOper(),
        .secure = conn.is_tls,
        .hour = motd_template.solarHour(epoch_s, longitude),
        .weather = weather_line,
        .news = news_line,
    };

    var expanded_buf: [8192]u8 = undefined;
    // On overflow/malformed template, fall back to serving the raw text.
    const expanded = motd_template.expand(template, vars, &expanded_buf) catch template;

    var line_slices: [64][]const u8 = undefined;
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, expanded, '\n');
    while (it.next()) |l| {
        if (n == line_slices.len) break;
        line_slices[n] = std.mem.trimEnd(u8, l, "\r");
        n += 1;
    }

    var out_buf: [8192]u8 = undefined;
    var lines_buf: [64]motd.MotdLine = undefined;
    var sink = motd.MotdLineSink{ .lines = &lines_buf };
    motd.writeMotdRepliesForRequester(&out_buf, self.serverName(), conn.session.displayName(), line_slices[0..n], &sink) catch return;
    for (sink.slice()) |line| {
        try appendToConn(conn, line.bytes);
        try appendToConn(conn, "\r\n");
    }
}

/// TIME (391) — current wall-clock server time.
pub fn handleTime(self: anytype, conn: *ConnState) !void {
    var tbuf: [64]u8 = undefined;
    const tstr = formatServerTime(&tbuf);
    var out_buf: [default_reply_bytes]u8 = undefined;
    const line = serverinfo.writeTimeReply(&out_buf, .{ .server_name = self.serverName(), .requester = conn.session.displayName() }, self.serverName(), tstr) catch return;
    try appendToConn(conn, line);
}

/// ADMIN (256/257/258/259).
pub fn handleAdmin(self: anytype, conn: *ConnState) !void {
    var out_buf: [default_reply_bytes]u8 = undefined;
    var lines_buf: [4]serverinfo.ReplyLine = undefined;
    var sink = serverinfo.ReplyLineSink{ .lines = &lines_buf };
    serverinfo.writeAdminReplies(&out_buf, .{ .server_name = self.serverName(), .requester = conn.session.displayName() }, .{
        .reply_server = protocol_inventory.currentServerName(),
        .location1 = self.config.admin_location,
        .email = self.config.admin_email,
    }, &sink) catch return;
    for (sink.slice()) |line| try appendToConn(conn, line.bytes);
}

/// VERSION (351).
pub fn handleVersion(self: anytype, conn: *ConnState) !void {
    const isupport = @import("../../proto/irc_isupport.zig");
    const tokens = protocol_inventory.currentIsupport();
    // queueNumeric uses the inventory's actual prefix, which can differ
    // from the configured name used by the VERSION reply itself. Validate
    // every chunk before emitting any part of this response.
    const numeric_server = protocol_inventory.currentServerName();
    const target = conn.session.displayName();
    if (tokens.len == 0) {
        if (numeric_server.len == 0 or target.len == 0) return error.LineTooLong;
        for (numeric_server) |b| if (b <= ' ' or b == 127) return error.LineTooLong;
        for (target) |b| if (b <= ' ' or b == 127) return error.LineTooLong;
        var empty_line: [512]u8 = undefined;
        _ = formatNumericLine(&empty_line, target, .RPL_ISUPPORT, &.{}, isupport.TRAILING_TEXT) catch return error.LineTooLong;
    }
    var cursor: usize = 0;
    while (cursor < tokens.len) {
        cursor = isupport.rawChunkEnd(numeric_server, target, tokens, cursor) catch return error.LineTooLong;
    }
    var out_buf: [default_reply_bytes]u8 = undefined;
    const info = serverinfo.VersionInfo{
        .version = server_version,
        // build token: compile target + git revision so opers can tell
        // binaries apart and pin the exact source commit.
        .build = @tagName(builtin.cpu.arch) ++ "-" ++ @tagName(builtin.os.tag) ++ "-" ++ build_info.git_commit,
        .branding = @tagName(builtin.mode),
        .reply_server = self.serverName(),
        .description = self.config.server_description,
    };
    const line = serverinfo.writeVersionReply(&out_buf, .{ .server_name = self.serverName(), .requester = conn.session.displayName() }, info) catch return;
    try appendToConn(conn, line);

    // Conventional ircd behaviour: VERSION re-advertises ISUPPORT (005) so a
    // client can refresh feature support without reconnecting. Each line
    // respects both the IRC wire limit and the 005 token-count limit.
    if (tokens.len == 0) {
        try queueNumeric(conn, .RPL_ISUPPORT, &.{}, isupport.TRAILING_TEXT);
        return;
    }
    cursor = 0;
    while (cursor < tokens.len) {
        const end = isupport.rawChunkEnd(numeric_server, target, tokens, cursor) catch return error.LineTooLong;
        try queueNumeric(conn, .RPL_ISUPPORT, tokens[cursor..end], isupport.TRAILING_TEXT);
        cursor = end;
    }
}

/// CHANSTATS — ophion m_chanstats subset over the native ChanStats engine.
/// Registered members may query: TOPUSERS | WORDS | ACTIVITY | RECORD | HELP [#channel]
pub fn handleChanstats(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (self.config.chanstats_dir.len == 0) {
        try self.noticeTo(conn, "CHANSTATS: channel statistics are disabled on this node");
        return;
    }
    if (!conn.session.registered()) {
        try queueNumeric(conn, .ERR_NOTREGISTERED, &.{}, "You have not registered");
        return;
    }
    const params = parsed.paramSlice();
    const sub = if (params.len >= 1) params[0] else "HELP";
    const chan_arg = if (params.len >= 2) params[1] else "";

    if (std.ascii.eqlIgnoreCase(sub, "HELP") or std.ascii.eqlIgnoreCase(sub, "USAGE")) {
        try self.noticeTo(conn, "CHANSTATS TOPUSERS|WORDS|ACTIVITY|RECORD [#channel] — live channel stats");
        try self.noticeTo(conn, "  TOPUSERS  top speakers by line count");
        try self.noticeTo(conn, "  WORDS     top words (length ≥ 4)");
        try self.noticeTo(conn, "  ACTIVITY  hourly UTC message totals");
        try self.noticeTo(conn, "  RECORD    busiest day, peak hour, peak members, actions");
        return;
    }

    if (chan_arg.len == 0 or !world_model.isChannelName(chan_arg)) {
        try self.noticeTo(conn, "CHANSTATS: usage — CHANSTATS TOPUSERS|WORDS|ACTIVITY|RECORD #channel");
        return;
    }
    const channel = chan_arg;
    const viewer_wid = self.world.findNick(conn.session.displayName());
    const viewer_is_member = if (viewer_wid) |vw| self.world.isMember(channel, vw) else false;
    if (!conn.session.isOper()) {
        if (self.world.channelExists(channel)) {
            if ((self.world.channelHasFlag(channel, .secret) or self.world.isPrivate(channel) or self.world.isHidden(channel)) and !viewer_is_member) {
                try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
                return;
            }
        } else if (self.remoteChannelSecret(channel)) {
            try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
            return;
        }
    }

    const agg: *chanstats_mod.ChannelAgg = blk: {
        if (self.chanstats.channels.get(channel)) |a| break :blk a;
        var it = self.chanstats.channels.iterator();
        while (it.next()) |e| {
            if (std.ascii.eqlIgnoreCase(e.key_ptr.*, channel)) break :blk e.value_ptr.*;
        }
        var nb: [default_reply_bytes]u8 = undefined;
        try self.noticeTo(conn, std.fmt.bufPrint(&nb, "CHANSTATS: no data for {s} yet", .{channel}) catch "CHANSTATS: no data");
        return;
    };

    var line: [default_reply_bytes]u8 = undefined;
    if (std.ascii.eqlIgnoreCase(sub, "TOPUSERS") or std.ascii.eqlIgnoreCase(sub, "TOP")) {
        if (self.rosterRefused(channel)) {
            try self.failReply(conn, "CHANSTATS", "MEMBERSHIP_SEALED", "Channel roster is sealed");
            return;
        }
        if (!conn.session.isOper() and self.world.channelHasExtFlag(channel, .auditorium)) {
            const can_view = if (viewer_wid) |vw|
                (if (self.world.memberModes(channel, vw)) |mm| mm.canSpeakModerated() else false)
            else
                false;
            if (!can_view) {
                try self.noticeTo(conn, "CHANSTATS: TOPUSERS is hidden in auditorium (+x) channels");
                return;
            }
        }
        try self.noticeTo(conn, std.fmt.bufPrint(&line, "CHANSTATS TOPUSERS for {s} ({d} lines, {d} speakers):", .{
            agg.name, agg.messages, agg.users.count(),
        }) catch "CHANSTATS TOPUSERS:");
        // Partial sort into a small stack buffer of pointers.
        const max_show = 15;
        var ptrs: [64]*chanstats_mod.UserAgg = undefined;
        var n: usize = 0;
        var uit = agg.users.valueIterator();
        while (uit.next()) |v| {
            if (n == ptrs.len) break;
            ptrs[n] = v.*;
            n += 1;
        }
        // Selection sort by messages desc, limited.
        var i: usize = 0;
        while (i < n and i < max_show) : (i += 1) {
            var best = i;
            var j = i + 1;
            while (j < n) : (j += 1) {
                if (ptrs[j].messages > ptrs[best].messages) best = j;
            }
            if (best != i) {
                const tmp = ptrs[i];
                ptrs[i] = ptrs[best];
                ptrs[best] = tmp;
            }
            try self.noticeTo(conn, std.fmt.bufPrint(&line, "  #{d}  {s}  {d} lines  {d} words  {d} actions", .{
                i + 1, ptrs[i].nick, ptrs[i].messages, ptrs[i].words, ptrs[i].actions,
            }) catch continue);
        }
        if (n == 0) try self.noticeTo(conn, "  (no speakers yet)");
        return;
    }

    if (std.ascii.eqlIgnoreCase(sub, "WORDS")) {
        try self.noticeTo(conn, std.fmt.bufPrint(&line, "CHANSTATS WORDS for {s}:", .{agg.name}) catch "CHANSTATS WORDS:");
        const Word = struct { w: []const u8, c: u64 };
        var words: [40]Word = undefined;
        var wn: usize = 0;
        var wit = agg.word_freq.iterator();
        while (wit.next()) |e| {
            if (wn == words.len) break;
            words[wn] = .{ .w = e.key_ptr.*, .c = e.value_ptr.* };
            wn += 1;
        }
        var i: usize = 0;
        const show = @min(wn, @as(usize, 15));
        while (i < show) : (i += 1) {
            var best = i;
            var j = i + 1;
            while (j < wn) : (j += 1) {
                if (words[j].c > words[best].c) best = j;
            }
            if (best != i) {
                const tmp = words[i];
                words[i] = words[best];
                words[best] = tmp;
            }
            try self.noticeTo(conn, std.fmt.bufPrint(&line, "  {s} ×{d}", .{ words[i].w, words[i].c }) catch continue);
        }
        if (wn == 0) try self.noticeTo(conn, "  (no words yet)");
        return;
    }

    if (std.ascii.eqlIgnoreCase(sub, "ACTIVITY") or std.ascii.eqlIgnoreCase(sub, "HOURS")) {
        try self.noticeTo(conn, std.fmt.bufPrint(&line, "CHANSTATS ACTIVITY for {s} (UTC hour → messages):", .{agg.name}) catch "CHANSTATS ACTIVITY:");
        var hour: usize = 0;
        while (hour < 24) : (hour += 1) {
            if (agg.hours[hour] == 0) continue;
            try self.noticeTo(conn, std.fmt.bufPrint(&line, "  {d:0>2}:00  {d}", .{ hour, agg.hours[hour] }) catch continue);
        }
        return;
    }

    if (std.ascii.eqlIgnoreCase(sub, "RECORD") or std.ascii.eqlIgnoreCase(sub, "RECORDS")) {
        var best_msgs: u64 = 0;
        for (agg.days.items) |d| {
            if (d.messages >= best_msgs) best_msgs = d.messages;
        }
        var peak_h: usize = 0;
        var peak_c: u64 = 0;
        for (agg.hours, 0..) |h, hi| {
            if (h > peak_c) {
                peak_c = h;
                peak_h = hi;
            }
        }
        try self.noticeTo(conn, std.fmt.bufPrint(&line, "CHANSTATS RECORD for {s}:", .{agg.name}) catch "CHANSTATS RECORD:");
        try self.noticeTo(conn, std.fmt.bufPrint(&line, "  messages={d} words={d} actions={d} joins={d} kicks={d}", .{
            agg.messages, agg.words, agg.actions, agg.joins, agg.kicks,
        }) catch "CHANSTATS RECORD");
        try self.noticeTo(conn, std.fmt.bufPrint(&line, "  busiest_day_msgs={d}  peak_hour={d:0>2}:00 UTC ({d} msgs)  peak_members={d}", .{
            best_msgs, peak_h, peak_c, agg.peak_members,
        }) catch "CHANSTATS RECORD");
        return;
    }

    try self.noticeTo(conn, "CHANSTATS: unknown subcommand — try CHANSTATS HELP");
}

/// INFO — RPL_INFO (371) lines bracketed by RPL_INFOSTART/RPL_ENDOFINFO.
pub fn handleInfo(self: anytype, conn: *ConnState) !void {
    const now = self.nowMs();
    const uptime_secs: u64 = @intCast(@max(@as(i64, 0), @divTrunc(now - self.start_ms, 1000)));
    const online_since: i64 = @divTrunc(platform.realtimeMillis(), 1000) - @as(i64, @intCast(uptime_secs));
    const about = server_about.AboutInfo{
        .version = server_version,
        .zig_version = builtin.zig_version_string,
        .target = @tagName(builtin.cpu.arch) ++ "-" ++ @tagName(builtin.os.tag),
        .optimize = @tagName(builtin.mode),
        .network = protocol_inventory.currentNetworkName(),
        .online_since_unix = online_since,
        .uptime_secs = uptime_secs,
    };

    var body_buf: [1024]u8 = undefined;
    var w = std.Io.Writer.fixed(&body_buf);
    server_about.renderInfo(about, &w) catch {};
    const body = w.buffered();

    try queueNumeric(conn, .RPL_INFOSTART, &.{}, self.serverName());
    var it = std.mem.splitScalar(u8, body, '\n');
    while (it.next()) |line| {
        // splitScalar yields a trailing empty segment after the final '\n';
        // emit blank separators as a single space so the numeric stays valid.
        const text = if (line.len == 0) " " else line;
        if (it.peek() == null and line.len == 0) break;
        try queueNumeric(conn, .RPL_INFO, &.{}, text);
    }
    try infoRuntimeLines(self, conn);
    try queueNumeric(conn, .RPL_ENDOFINFO, &.{}, "End of /INFO list");
}

/// Append the runtime-detail INFO block: advertised limits, connection-class
/// count, established mesh peers, and the active subsystem inventory.
fn infoRuntimeLines(self: anytype, conn: *ConnState) !void {
    try queueNumeric(conn, .RPL_INFO, &.{}, " ");
    var b: [480]u8 = undefined;
    if (std.fmt.bufPrint(&b, "Limits: NICKLEN={d} CHANNELLEN={d} TOPICLEN={d} AWAYLEN={d} KICKLEN={d} CHANLIMIT={d} MAXTARGETS={d} MONITOR={d} SILENCE={d} MAXLIST={d}", .{
        self.config.nicklen,    self.config.channellen,   self.config.topiclen,
        self.config.awaylen,    self.config.kicklen,      self.config.chanlimit,
        self.config.maxtargets, self.config.monitorlimit, self.config.silencelimit,
        self.config.maxlist,
    })) |t| try queueNumeric(conn, .RPL_INFO, &.{}, t) else |_| {}

    const nclasses = if (self.config.class_registry) |*r| r.classes.len else 0;
    if (std.fmt.bufPrint(&b, "Connection classes: {d} active (see STATS Y for per-class sendq/recvq/limits/match)", .{nclasses})) |t| try queueNumeric(conn, .RPL_INFO, &.{}, t) else |_| {}

    if (self.config.nick_delay_ms != 0) {
        if (std.fmt.bufPrint(&b, "Nick delay: {d}ms hold on release - {d} nick(s) currently held", .{ self.config.nick_delay_ms, self.nick_delay.count() })) |t| try queueNumeric(conn, .RPL_INFO, &.{}, t) else |_| {}
    }

    var peers: usize = 0;
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const c = &slot.value;
            const up = if (c.s2s_secured) |l| l.established() else if (c.s2s) |l| l.established() else false;
            if (up) peers += 1;
        }
    }
    if (std.fmt.bufPrint(&b, "Mesh: {d} established S2S peer link(s) - Undertow CRDT routing over Mooring forward-secret transport", .{peers})) |t| try queueNumeric(conn, .RPL_INFO, &.{}, t) else |_| {}

    try queueNumeric(conn, .RPL_INFO, &.{}, "Subsystems: IRCX + IRCv3, Armor TLS 1.3 (+ hardened 1.2), connection classes, Event Spine, CHATHISTORY + bouncer, native voice/video (CadenceVox/CadenceVis)");
}

/// DIRECTORY — registered-client view of the public discovery-directory
/// entry this node would publish. Mirrors the aggregate-only status.json
/// directory block: opt-in flag, liveness score, public activity, and mesh
/// peer health counts. It deliberately does not list channel names.
pub fn handleDirectory(self: anytype, conn: *ConnState) !void {
    const public_activity = self.chanstats.publicSummary(platform.realtimeMillis());
    var peers_total: u32 = 0;
    var peers_up: u32 = 0;
    for (self.peer_health.entries.items) |*slot| {
        peers_total += 1;
        if (slot.health.state == .established) peers_up += 1;
    }

    try queueNumeric(conn, .RPL_INFOSTART, &.{}, "Onyx Server discovery directory");
    var b: [640]u8 = undefined;
    if (std.fmt.bufPrint(&b, "listed={s} network={s} node={s} description={s}", .{
        if (self.config.network_discoverable) "true" else "false",
        self.config.network_name,
        self.serverName(),
        self.config.server_description,
    })) |line| try queueNumeric(conn, .RPL_INFO, &.{}, line) else |_| {}

    if (std.fmt.bufPrint(&b, "rank_score={d} users_online={d} channels={d} messages={d} active_channels_24h={d}", .{
        directoryRankScore(public_activity),
        self.meshUserCount(),
        public_activity.channels,
        public_activity.messages,
        public_activity.active_channels_24h,
    })) |line| try queueNumeric(conn, .RPL_INFO, &.{}, line) else |_| {}

    if (public_activity.last_active_ms) |last| {
        if (std.fmt.bufPrint(&b, "last_active={d} heatline_days={d}", .{ @divFloor(last, 1000), public_activity.heatline_len })) |line| try queueNumeric(conn, .RPL_INFO, &.{}, line) else |_| {}
    } else {
        try queueNumeric(conn, .RPL_INFO, &.{}, "last_active=null heatline_days=0");
    }

    if (std.fmt.bufPrint(&b, "mesh_peers_up={d} mesh_peers_total={d}", .{ peers_up, peers_total })) |line| try queueNumeric(conn, .RPL_INFO, &.{}, line) else |_| {}
    if (!self.config.network_discoverable) {
        try queueNumeric(conn, .RPL_INFO, &.{}, "private: set [network] discoverable=true to opt into public directory crawlers");
    }
    try queueNumeric(conn, .RPL_ENDOFINFO, &.{}, "End of /DIRECTORY");
}

/// USERS — local user listing (RPL_USERSSTART/RPL_USERS/RPL_ENDOFUSERS).
pub fn handleUsers(self: anytype, conn: *ConnState) !void {
    try queueNumeric(conn, .RPL_USERSSTART, &.{}, "UserID   Terminal  Host");
    const viewer_oper = conn.session.isOper();
    var any = false;
    for (self.reactors) |*reactor| {
        var it = reactor.clients.iterator();
        while (it.next()) |entry| {
            const c = entry.value;
            if (c.closing or !c.session.registered()) continue;
            if (c.s2s != null or c.s2s_secured != null) continue;
            if (!viewer_oper and c != conn and c.session.umodes.contains(.invisible)) continue;
            any = true;
            var line_buf: [128]u8 = undefined;
            const detail = std.fmt.bufPrint(&line_buf, "{s} {s} {s}", .{
                c.session.username(),
                c.session.displayName(),
                default_host,
            }) catch continue;
            try queueNumeric(conn, .RPL_USERS, &.{}, detail);
        }
    }
    if (!any) try queueNumeric(conn, .RPL_NOUSERS, &.{}, "Nobody logged in");
    try queueNumeric(conn, .RPL_ENDOFUSERS, &.{}, "End of users");
}

/// LINKS — Undertow mesh view: this server plus every established S2S peer as
/// a 1-hop neighbour (RPL_LINKS 364 / RPL_ENDOFLINKS 365). Reflects both
/// plaintext and PQ-secured links, matching the MESH peer view.
pub fn handleLinks(self: anytype, conn: *ConnState) !void {
    var line_buf: [256]u8 = undefined;
    // This server's own line carries its CONFIGURED description.
    const own_desc = if (self.config.server_description.len != 0) self.config.server_description else "Onyx Server IRC daemon";
    const detail = std.fmt.bufPrint(&line_buf, "0 {s}", .{own_desc}) catch return;
    try queueNumeric(conn, .RPL_LINKS, &.{ self.serverName(), protocol_inventory.currentServerName() }, detail);
    var seen: [32][]const u8 = undefined;
    var seen_n: usize = 0;
    // S2S peer links live ONLY on reactor 0; iterate it directly (under the
    // world lock) so LINKS finds every peer regardless of which shard answered
    // this query — previously `self.rx()` missed peers on shards 1..N.
    var it = self.reactors[0].clients.iterator();
    outer: while (it.next()) |entry| {
        const c = entry.value;
        if (!c.isActiveMeshPeer()) continue;
        const rname = establishedPeerName(c) orelse continue;
        // One line per distinct peer: a transient duplicate link to the same
        // server must not appear twice.
        for (seen[0..seen_n]) |s| {
            if (std.mem.eql(u8, s, rname)) continue :outer;
        }
        if (seen_n < seen.len) {
            seen[seen_n] = rname;
            seen_n += 1;
        }
        // The peer's REAL handshake-gossiped description (not a generic).
        const pdesc = peerDescription(c) orelse "Undertow peer";
        var lbuf: [256]u8 = undefined;
        const ldetail = std.fmt.bufPrint(&lbuf, "1 {s}", .{pdesc}) catch continue;
        try queueNumeric(conn, .RPL_LINKS, &.{ rname, protocol_inventory.currentServerName() }, ldetail);
    }
    try queueNumeric(conn, .RPL_ENDOFLINKS, &.{"*"}, "End of /LINKS list");
}

/// MAP — network topology: this server with each established S2S peer (both
/// plaintext and secured) as a child node (RPL_MAP 015 / RPL_MAPEND 017).
pub fn handleMap(self: anytype, conn: *ConnState) !void {
    var line_buf: [160]u8 = undefined;
    const detail = std.fmt.bufPrint(&line_buf, "{s} [Users: {d}]", .{
        protocol_inventory.currentServerName(),
        self.countRegisteredUsers(),
    }) catch return;
    try queueNumeric(conn, .RPL_MAP, &.{}, detail);
    // Peer names come from the reactor-0-published snapshot, not this shard's
    // own connection set — otherwise MAP run on a non-zero shard (the peer
    // links live only on reactor 0) would list no peers.
    const names = self.readPeerNames() catch {
        try queueNumeric(conn, .RPL_MAPEND, &.{}, "End of /MAP");
        return;
    };
    defer names.deinit();
    for (0..names.count) |i| {
        const rname = names.name(i);
        const pdetail = std.fmt.allocPrint(self.allocator, "  `- {s}", .{rname}) catch continue;
        defer self.allocator.free(pdetail);
        queueNumeric(conn, .RPL_MAP, &.{}, pdetail) catch continue;
    }
    try queueNumeric(conn, .RPL_MAPEND, &.{}, "End of /MAP");
}
