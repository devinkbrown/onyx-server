// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Periodic web stats, channel stats, and status JSON publishing extracted
//! from `server.zig`.

const std = @import("std");

const server_mod = @import("../server.zig");
const stats_report = @import("../stats_report.zig");
const world_model = @import("../world.zig");
const event_spine = @import("../event_spine.zig");
const event_collapse_mod = @import("../event_collapse.zig");
const platform = @import("../../substrate/platform.zig");
const protocol_inventory = @import("../../proto/protocol_inventory.zig");

/// Increment the count for `code` in the parallel tally arrays, appending a
/// new bucket if unseen. When full, unknown/overflow folds into "??".
fn tallyCountry(codes: [][]const u8, counts: []u32, n: *usize, code: []const u8) void {
    for (codes[0..n.*], 0..) |existing, i| {
        if (std.ascii.eqlIgnoreCase(existing, code)) {
            counts[i] += 1;
            return;
        }
    }
    if (n.* < codes.len) {
        codes[n.*] = code;
        counts[n.*] = 1;
        n.* += 1;
        return;
    }
    // Table full: fold into an existing "??" bucket if present.
    for (codes[0..n.*], 0..) |existing, i| {
        if (std.mem.eql(u8, existing, "??")) {
            counts[i] += 1;
            return;
        }
    }
}

/// Copy the tally into `out` sorted by count descending (selection sort over
/// a tiny fixed set); returns the number of entries written.
fn topCountries(codes: []const []const u8, counts: []const u32, out: []stats_report.CountryCount) usize {
    const n = @min(codes.len, out.len);
    for (0..n) |i| out[i] = .{ .code = codes[i], .clients = counts[i] };
    for (0..n) |i| {
        var max_j = i;
        for (i + 1..n) |j| {
            if (out[j].clients > out[max_j].clients) max_j = j;
        }
        if (max_j != i) {
            const tmp = out[i];
            out[i] = out[max_j];
            out[max_j] = tmp;
        }
    }
    return n;
}

fn publishStatsFile(
    io: anytype,
    Srv: type,
    dir: []const u8,
    name: []const u8,
    comptime render: anytype,
    snapshot: stats_report.Snapshot,
    buf: []u8,
) void {
    var w = std.Io.Writer.fixed(buf);
    render(snapshot, &w) catch return;
    Srv.writeStatsFileAtomic(io, dir, name, w.buffered());
}

/// Sanitize a channel name into a filename slug (keep [A-Za-z0-9_-], map the
/// rest to '_'); returns the byte length written. Never empty.
pub fn statsSlug(name: []const u8, out: *[64]u8) usize {
    var n: usize = 0;
    for (name) |c| {
        if (n == out.len) break;
        out[n] = switch (c) {
            'A'...'Z', 'a'...'z', '0'...'9', '-' => c,
            else => '_',
        };
        n += 1;
    }
    if (n == 0) {
        out[0] = 'c';
        n = 1;
    }
    return n;
}

pub const LocalClientTally = struct { clients: u64, opers: u64 };

/// Registered local (non-S2S) clients and opers across EVERY reactor.
/// `rx().clients` is shard-local; LUSERS peaks and the public stats page
/// must report the node total. World lock already held by the timer.
pub fn tallyRegisteredLocalClients(self: anytype) LocalClientTally {
    var clients: u64 = 0;
    var opers: u64 = 0;
    for (self.reactors) |*r| {
        var it = r.clients.iterator();
        while (it.next()) |e| {
            const c = e.value;
            if (c.s2s != null or c.s2s_secured != null) continue;
            if (!c.session.registered()) continue;
            clients += 1;
            if (c.session.isOper()) opers += 1;
        }
    }
    return .{ .clients = clients, .opers = opers };
}

pub fn maybeWriteStats(self: anytype) void {
    const SrvPtr = @TypeOf(self);
    const Srv = @typeInfo(SrvPtr).pointer.child;

    // Per-channel statistics: flush index.json + <slug>.json into the
    // channel-stats dir on the stats cadence. Runs under the completion-wide
    // world.lockWrite (the timer completion holds it), so it is serialized
    // against the recordHistory* feed even on a multi-reactor node; the
    // throttle ensures exactly one flush per interval.
    if (self.config.chanstats_dir.len != 0) {
        const cnow = self.nowMs();
        if (self.chanstats_last_write_ms == 0 or cnow - self.chanstats_last_write_ms >= self.config.stats_interval_ms) {
            self.chanstats_last_write_ms = cnow;
            if (self.config.crypto_io) |io| {
                // Presence provider: current members (local + mesh roster)
                // per channel, read under the same world.lockWrite the
                // flush already holds.
                const Presence = struct {
                    fn count(ctx: *anyopaque, channel: []const u8) usize {
                        const srv: SrvPtr = @ptrCast(@alignCast(ctx));
                        return srv.globalMemberCount(channel, srv.world.memberCount(channel));
                    }
                    // A channel STILL EXISTS if it currently has members
                    // (local + mesh roster) OR is durably registered, AND it
                    // is not concealed, sealed, E2EE-required, or auditorium.
                    fn exists(ctx: *anyopaque, channel: []const u8) bool {
                        const srv: SrvPtr = @ptrCast(@alignCast(ctx));
                        if (srv.chanstatsHiddenChannel(channel)) return false;
                        if (srv.globalMemberCount(channel, srv.world.memberCount(channel)) > 0) return true;
                        if (srv.account_services) |svc| return svc.channelIsRegistered(channel);
                        return false;
                    }
                    // Even during cold-restart convergence, never emit a
                    // concealed, sealed, E2EE-required, or auditorium room.
                    fn publicOnly(ctx: *anyopaque, channel: []const u8) bool {
                        const srv: SrvPtr = @ptrCast(@alignCast(ctx));
                        return !srv.chanstatsHiddenChannel(channel);
                    }
                };
                // The World is authoritative for a channel's current
                // topic. Reconcile it before rendering so a restart or an
                // older collector snapshot cannot leave the public feed
                // showing an obsolete wire payload. `syncTopic` only
                // repairs tracked channels and does not fabricate activity.
                var stats_channels = self.chanstats.channels.iterator();
                while (stats_channels.next()) |entry| {
                    const channel = entry.key_ptr.*;
                    if (self.chanstatsHiddenChannel(channel)) {
                        self.chanstats.syncTopic(channel, "", "", platform.realtimeMillis());
                        continue;
                    }
                    if (self.world.topicInfo(channel)) |topic| {
                        self.chanstats.syncTopic(channel, Srv.nickFromPrefix(topic.setter), topic.text, platform.realtimeMillis());
                    } else {
                        self.chanstats.syncTopic(channel, "", "", platform.realtimeMillis());
                    }
                }
                self.chanstats.writeJson(io, self.config.chanstats_dir, self.config.network_name, self.serverName(), platform.realtimeMillis(), .{
                    .users_online = self.meshUserCount(),
                    .presence_ctx = self,
                    .presence_fn = Presence.count,
                    // A cold restart temporarily has no channel projection
                    // while secured peers and resumable attachments return.
                    // Do not erase a persisted public aggregate during that
                    // convergence window; still filter private/sealed/E2EE rooms.
                    .exists_fn = if (cnow >= self.chanstats_prune_ready_ms) Presence.exists else Presence.publicOnly,
                });
                // Public status page feed: this node's health + its mesh
                // peers, written alongside the channel stats.
                self.writeStatusJson(io);
            }
        }
    }
    self.maybeRunBackups();
    self.drainMediaRecorders();
    // Event Spine history snapshot, gated to reactor 0 (the ring is shared
    // across reactors, so a single writer avoids N redundant concurrent
    // snapshots racing the same target) and throttled to the stats cadence.
    // The write itself is atomic (tmp+rename, see `saveEventHistory`), and
    // reactor 0's snapshot captures events raised on every shard.
    if (self.config.event_history_path.len != 0 and self.isMaintenanceReactor()) {
        const enow = self.nowMs();
        if (self.event_history_last_write_ms == 0 or enow - self.event_history_last_write_ms >= self.config.stats_interval_ms) {
            self.event_history_last_write_ms = enow;
            self.saveEventHistory();
        }
    }
    // Flush any elapsed flood-collapse windows (reactor 0) into a single
    // ".flood/.warn" summary each — published as >= warn so they bypass the
    // collapser (no self-collapse).
    if (self.isMaintenanceReactor()) {
        var summaries: [16]event_collapse_mod.Summary = undefined;
        const n = self.event_collapse.flush(platform.realtimeMillis(), &summaries);
        for (summaries[0..n]) |*s| {
            const cat: event_spine.EventCategory = if (s.category < @typeInfo(event_spine.EventCategory).@"enum".field_names.len)
                @fromBackingInt(@intCast(s.category))
            else
                .flood;
            var mb: [320]u8 = undefined;
            const msg = std.fmt.bufPrint(&mb, "collapsed {d}x {s} ({d} suppressed in {d}s): {s}", .{
                s.total, cat.code(), s.suppressed, @divTrunc(s.span_ms, 1000), s.message(),
            }) catch continue;
            self.publishOperEvent(.flood, .warn, msg) catch {};
        }
    }

    // Refresh the live Prometheus snapshot on the same throttled cadence as
    // the web-stats files, even when web stats are disabled — the /metrics
    // endpoint only needs the counters, not the GeoIP/web rendering below.
    if (self.metrics_server != null) {
        const now_m = self.nowMs();
        if (self.metrics_last_refresh_ms == 0 or
            now_m - self.metrics_last_refresh_ms >= self.config.stats_interval_ms)
        {
            self.metrics_last_refresh_ms = now_m;
            self.refreshMetricsSnapshot();
        }
    }

    const dir = self.config.stats_web_dir;
    if (dir.len == 0) return;
    const io = self.config.crypto_io orelse return;
    const now = self.nowMs();
    if (self.stats_last_write_ms != 0 and now - self.stats_last_write_ms < self.config.stats_interval_ms) return;
    self.stats_last_write_ms = now;

    const pop = tallyRegisteredLocalClients(self);
    const clients = pop.clients;
    const opers = pop.opers;
    // Country tally (parallel arrays): code slice borrowed from the loaded
    // GeoIP database bytes, which outlive this render. Bounded; overflow
    // beyond the cap is folded into the "??" (unknown) bucket.
    const max_countries = 24;
    var cc_codes: [max_countries][]const u8 = undefined;
    var cc_counts: [max_countries]u32 = undefined;
    var cc_n: usize = 0;
    const geodb = self.ensureGeoip();
    // Same all-reactor walk as the population tally: GeoIP buckets must
    // not under-count shards 1..N. docs/audit/timer-guard-0.7.md P0-TG-1.
    for (self.reactors) |*r| {
        var it = r.clients.iterator();
        while (it.next()) |e| {
            const c = e.value;
            if (c.s2s != null or c.s2s_secured != null) continue;
            if (!c.session.registered()) continue;
            if (geodb) |db| {
                var code: []const u8 = "??";
                if (Srv.parseGeoIp(c.session.realHost())) |gip| {
                    if (db.lookupInfo(gip) catch null) |gi| {
                        if (gi.country_iso) |iso| if (iso.len > 0) {
                            code = iso;
                        };
                    }
                }
                tallyCountry(&cc_codes, &cc_counts, &cc_n, code);
            }
        }
    }
    if (clients > self.stats_peak_clients) self.stats_peak_clients = clients;

    // Sort the country tally descending and surface the top entries.
    var top_countries: [max_countries]stats_report.CountryCount = undefined;
    const nctry = topCountries(cc_codes[0..cc_n], cc_counts[0..cc_n], &top_countries);

    // Append the current client count to the history ring, then materialize
    // it oldest→newest for the sparkline.
    self.stats_history[self.stats_hist_head] = @intCast(@min(clients, std.math.maxInt(u32)));
    self.stats_hist_head = (self.stats_hist_head + 1) % self.stats_history.len;
    if (self.stats_hist_count < self.stats_history.len) self.stats_hist_count += 1;
    var hist_buf: [60]u32 = undefined;
    const hc = self.stats_hist_count;
    const hstart = (self.stats_hist_head + self.stats_history.len - hc) % self.stats_history.len;
    var hi: usize = 0;
    while (hi < hc) : (hi += 1) hist_buf[hi] = self.stats_history[(hstart + hi) % self.stats_history.len];

    // Busiest public channels (skip secret/private/hidden/sealed/E2EE), kept sorted desc, capped.
    var tops: [20]stats_report.TopChannel = undefined;
    var ntop: usize = 0;
    var cit = self.world.channelIterator();
    while (cit.next()) |cv| {
        if (cv.secret or cv.hidden or self.world.isPrivate(cv.name) or
            self.rosterRefused(cv.name) or self.channelEncryptionPolicy(cv.name) == .required) continue;
        const entry = stats_report.TopChannel{
            .name = cv.name,
            .members = @intCast(@min(cv.members, std.math.maxInt(u32))),
            .topic = cv.topic,
        };
        if (ntop < tops.len) {
            tops[ntop] = entry;
            ntop += 1;
        } else if (entry.members <= tops[ntop - 1].members) {
            continue;
        } else {
            tops[ntop - 1] = entry;
        }
        // Bubble the new/replaced entry up to keep descending order.
        var j = ntop - 1;
        while (j > 0 and tops[j].members > tops[j - 1].members) : (j -= 1) {
            const tmp = tops[j];
            tops[j] = tops[j - 1];
            tops[j - 1] = tmp;
        }
    }

    // Assign each top channel a filename slug (post-sort, so links are stable
    // with the rendered order) for its linked detail page.
    var slug_store: [20][64]u8 = undefined;
    for (tops[0..ntop], 0..) |*t, si| {
        const slen = statsSlug(t.name, &slug_store[si]);
        t.slug = slug_store[si][0..slen];
    }

    const snapshot = stats_report.Snapshot{
        .server_name = self.serverName(),
        .network = protocol_inventory.currentNetworkName(),
        .version = server_mod.server_version,
        .generated_unix = @divTrunc(platform.realtimeMillis(), 1000),
        .uptime_secs = @intCast(@max(@as(i64, 0), @divTrunc(now - self.start_ms, 1000))),
        .clients = clients,
        .opers = opers,
        .channels = self.world.channelCount(),
        .servers = 1,
        .max_clients = self.stats_peak_clients,
        .connections_total = self.stats.connections_total.load(.monotonic),
        .messages_total = self.stats.messages_in_total.load(.monotonic),
        .bytes_in = self.stats.bytes_in_total.load(.monotonic),
        .bytes_out = self.stats.bytes_out_total.load(.monotonic),
        .node_health = self.currentNodeHealth(),
        .history = hist_buf[0..hc],
        .top_channels = tops[0..ntop],
        .top_countries = top_countries[0..nctry],
    };

    const buf = self.allocator.alloc(u8, 256 * 1024) catch return;
    defer self.allocator.free(buf);
    publishStatsFile(io, Srv, dir, "stats.json", stats_report.renderJson, snapshot, buf);
    publishStatsFile(io, Srv, dir, "index.html", stats_report.renderHtml, snapshot, buf);

    // Per-channel detail pages for each listed channel.
    for (tops[0..ntop]) |t| {
        var members: [128]stats_report.Member = undefined;
        var prefix_store: [128][1]u8 = undefined;
        var mn: usize = 0;
        const suppress_roster = self.rosterRefused(t.name) or self.world.channelHasExtFlag(t.name, .auditorium);
        if (!suppress_roster) {
            if (self.world.memberIterator(t.name)) |mit_const| {
                var mit = mit_const;
                while (mit.next()) |wid| {
                    if (mn == members.len) break;
                    const mc = self.connFor(server_mod.clientIdFromWorld(wid.*)) orelse continue;
                    const mm = self.world.memberModes(t.name, wid.*) orelse world_model.MemberModes.empty();
                    const hp = mm.highestPrefix();
                    var pfx: []const u8 = "";
                    if (hp != 0) {
                        prefix_store[mn][0] = hp;
                        pfx = prefix_store[mn][0..1];
                    }
                    members[mn] = .{ .nick = mc.session.displayName(), .prefix = pfx };
                    mn += 1;
                }
            }
        }
        var modes_buf: [40]u8 = undefined;
        const detail = stats_report.ChannelDetail{
            .name = t.name,
            .topic = t.topic,
            .modes = self.world.channelModeString(t.name, &modes_buf),
            .member_count = t.members,
            .members = members[0..mn],
            .generated_unix = snapshot.generated_unix,
        };
        var w = std.Io.Writer.fixed(buf);
        stats_report.renderChannelHtml(detail, &w) catch continue;
        var name_buf: [96]u8 = undefined;
        const name = std.fmt.bufPrint(&name_buf, "chan_{s}.html", .{t.slug}) catch continue;
        Srv.writeStatsFileAtomic(io, dir, name, w.buffered());
    }
}
