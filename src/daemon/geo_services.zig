// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Background weather/news cache for the `!weather`/`!news` fantasy commands.
//!
//! A single dedicated OS thread owns all outbound HTTP (via `http_fetch`, which
//! never touches the reactor io_uring); reactor threads only ever read/write the
//! mutex-guarded cache. A request that misses or finds a stale entry enqueues a
//! refresh job and returns "not ready". The caller keeps the channel and place,
//! and `fetch_done` wakes the reactor when that job finishes so the same
//! command can be answered once. The reactor never blocks on the fetch.
//!
//!   * Weather: wttr.in (plain HTTP, no key); cached metric reading re-localized
//!     per the requesting user's country at serve time.
//!   * News: the `news_sources` RSS feeds (HTTPS via tls_client); cached
//!     headlines keyed by source key (`src:bbc`) or country (`cc:US`).
const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const http_fetch = @import("http_fetch.zig");
const geo_fetch = @import("../proto/geo_fetch.zig");
const weather_units = @import("../proto/weather_units.zig");
const news_sources = @import("../proto/news_sources.zig");
const platform = @import("../substrate/platform.zig");
const ca_bundle = @import("ca_bundle.zig");
/// Defaults re-exported so the daemon config can name them without importing
/// `ca_bundle` itself.
pub const default_news_ca_bundle = ca_bundle.default_path;
pub const default_news_ca_bundle_max_bytes = ca_bundle.default_max_bytes;
const dlog = @import("dlog.zig");

comptime {
    if (news_sources.max_shown != max_headlines) @compileError("news show count must match the geo headline slots");
}
pub const runtime_pause = @import("runtime_pause.zig");
pub const dormant_spawn_options: std.Thread.SpawnConfig = .{};

pub const max_key = 80;
pub const max_loc = 64;
pub const max_desc = 48;
pub const max_headline = 180;
pub const max_headlines = 5;
/// A failed fetch stays pending and may be queued again after this interval.
const fetch_retry_ms: i64 = 30_000;
pub const weather_slots = 64;
pub const news_slots = 64;
pub const job_capacity = 128;

pub const State = enum(u8) { empty, pending, ready };

pub const Options = struct {
    weather_ttl_ms: i64 = 10 * 60 * 1000, // weather cache TTL 600s
    news_ttl_ms: i64 = 5 * 60 * 1000, // news cache TTL 300s
    weather_enabled: bool = true,
    news_enabled: bool = true,
    /// Skip TLS cert verification for news feeds (public read-only data).
    /// Operator escape hatch only; off by default and warned at boot. When off,
    /// the live fetch verifies against `news_ca_bundle`.
    news_insecure_tls: bool = false,
    /// PEM CA bundle (RFC 7468 CERTIFICATE blocks) used as the trust anchors
    /// for the live news fetch. Loaded once by the fetcher thread; a missing,
    /// oversize, or anchor-free bundle disables the live fetch (fail closed)
    /// instead of falling back to `news_insecure_tls`. Not part of
    /// `optionsDigest`: the anchor source never shapes cached state.
    news_ca_bundle: []const u8 = ca_bundle.default_path,
    /// Read bound for `news_ca_bundle`.
    news_ca_bundle_max_bytes: usize = ca_bundle.default_max_bytes,
    /// Directory of headline files written by a key-free updater (tools/
    /// news_update.sh: one headline per line, file `<key>.txt` where key is the
    /// cache key with ':' -> '_', e.g. `src_bbc.txt` / `cc_us.txt`). When set,
    /// news is served from these files instead of in-daemon TLS fetches — robust
    /// full coverage of all feeds regardless of the clean-room TLS reach.
    news_cache_dir: []const u8 = "",
    max_headlines: u8 = 3,
    /// Test-only loopback opt-in; production builds always reject private/loopback IPs.
    allow_private_ips_for_test: bool = false,
};

/// Chance and sun times live in this process only. The Helix geo day slot does
/// not carry them, so a restore shows temperatures until the next fetch.
const DaySlot = struct {
    has_precip: bool = false,
    min_c: f64 = 0,
    max_c: f64 = 0,
    precip_mm: f64 = 0,
    rain_pct: u8 = 0,
    snow_pct: u8 = 0,
    thunder_pct: u8 = 0,
    label_buf: [10]u8 = @splat(0),
    label_len: u8 = 0,
    desc_buf: [32]u8 = @splat(0),
    desc_len: u8 = 0,
    sunrise_buf: [12]u8 = @splat(0),
    sunrise_len: u8 = 0,
    sunset_buf: [12]u8 = @splat(0),
    sunset_len: u8 = 0,
};

const WeatherEntry = struct {
    state: State = .empty,
    key_buf: [max_key]u8 = undefined,
    key_len: usize = 0,
    loc_buf: [max_loc]u8 = undefined,
    loc_len: usize = 0,
    desc_buf: [max_desc]u8 = undefined,
    desc_len: usize = 0,
    temp_c: f64 = 0,
    wind_kph: f64 = 0,
    feels_c: f64 = 0,
    precip_mm: f64 = 0,
    humidity: u8 = 0,
    pressure: u16 = 0,
    uv: u8 = 0,
    visibility: u16 = 0,
    flags: u8 = 0,
    wind_dir_buf: [3]u8 = @splat(0),
    wind_dir_len: u8 = 0,
    /// Cloud, observation time, and today's chance are not in the Helix row.
    cloud_pct: u8 = 0,
    has_cloud: bool = false,
    rain_pct: u8 = 0,
    snow_pct: u8 = 0,
    thunder_pct: u8 = 0,
    obs_buf: [12]u8 = @splat(0),
    obs_len: u8 = 0,
    day_count: u8 = 0,
    days: [weather_units.max_days]DaySlot = .{ .{}, .{}, .{} },
    fetched_ms: i64 = 0,

    fn key(self: *const WeatherEntry) []const u8 {
        return self.key_buf[0..self.key_len];
    }
};

const NewsEntry = struct {
    state: State = .empty,
    key_buf: [max_key]u8 = undefined,
    key_len: usize = 0,
    // Headlines packed back-to-back; `lens` gives each length.
    text: [max_headline * max_headlines]u8 = undefined,
    lens: [max_headlines]u16 = @splat(0),
    count: usize = 0,
    fetched_ms: i64 = 0,

    fn key(self: *const NewsEntry) []const u8 {
        return self.key_buf[0..self.key_len];
    }
};

pub const JobKind = enum(u8) { weather, news };

const Job = struct {
    kind: JobKind,
    key_buf: [max_key]u8 = undefined,
    key_len: usize = 0,

    fn key(self: *const Job) []const u8 {
        return self.key_buf[0..self.key_len];
    }
};

/// Caller storage for a weather view. Slices in `WeatherView` borrow it.
pub const WeatherScratch = struct {
    loc: [max_loc]u8 = undefined,
    desc: [max_desc]u8 = undefined,
    wind_dir: [3]u8 = undefined,
    obs: [12]u8 = undefined,
    day_labels: [weather_units.max_days][10]u8 = undefined,
    day_descs: [weather_units.max_days][32]u8 = undefined,
    day_sunrise: [weather_units.max_days][12]u8 = undefined,
    day_sunset: [weather_units.max_days][12]u8 = undefined,
};

/// A weather reading copied into caller storage (so it stays valid after the
/// cache lock is released).
pub const WeatherView = struct {
    reading: weather_units.Reading,
    location: []const u8,
    days: [weather_units.max_days]weather_units.Day = .{ .{}, .{}, .{} },
    day_count: usize = 0,
};

pub const Service = struct {
    allocator: std.mem.Allocator,
    opts: Options,
    mutex: std.atomic.Mutex = .unlocked,
    producers: runtime_pause.ProducerState = .{},
    stop_flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    thread: ?std.Thread = null,
    runtime: runtime_pause.WorkerState = .{},
    lifecycle_mutex: std.atomic.Mutex = .unlocked,
    lazy_pause_epoch: u64 = 0,

    weather: [weather_slots]WeatherEntry = @splat(WeatherEntry{}),
    news: [news_slots]NewsEntry = @splat(NewsEntry{}),
    jobs: [job_capacity]Job = undefined,
    job_head: usize = 0,
    job_tail: usize = 0,
    job_count: usize = 0,
    /// Reactor poke. The worker calls it after a job settles, outside the cache
    /// mutex. Null in unit tests that never start the thread. The function may
    /// only wake a reactor; it must not touch the cache or the world.
    fetch_done: ?*const fn (*anyopaque) void = null,
    fetch_done_ctx: ?*anyopaque = null,
    /// News trust anchors. Owned by the fetcher thread while it runs; `stop`
    /// and `deinit` release it only after the thread is joined.
    news_trust: NewsTrust = .{},

    pub const NewsTrustState = enum(u8) { unloaded, ready, failed };
    pub const NewsTrust = struct {
        state: NewsTrustState = .unloaded,
        store: ca_bundle.TrustStore = .{},
    };

    pub fn init(allocator: std.mem.Allocator, opts: Options) Service {
        return .{ .allocator = allocator, .opts = opts };
    }

    pub fn prepareColdResources(self: *Service, io: std.Io) !void {
        lockSpin(&self.lifecycle_mutex);
        defer self.lifecycle_mutex.unlock();
        if (self.thread != null or self.runtime.view != null) return error.AlreadyStarted;
        _ = try optionsDigest(self.opts);
        try self.runtime.pause.bindIo(io);
        self.logNewsTlsPosture();
    }

    /// Boot notice for the live news TLS posture. Never fails boot: the fetch
    /// itself fails closed if the bundle is unusable.
    pub fn logNewsTlsPosture(self: *const Service) void {
        if (!self.opts.news_enabled or self.opts.news_cache_dir.len != 0) return;
        if (self.opts.news_insecure_tls) {
            dlog.log("onyx-server: WARNING [geo] news_insecure_tls = true: live news feeds are fetched WITHOUT certificate verification; set news_insecure_tls = false to verify against [geo].news_ca_bundle ({s})\n", .{self.opts.news_ca_bundle});
        } else {
            dlog.log("onyx-server: [geo] live news fetch verifies TLS against {s}\n", .{self.opts.news_ca_bundle});
        }
    }

    /// Release the news trust anchors. Call after the fetcher is stopped (or
    /// was never started). `stop` already does this.
    pub fn deinit(self: *Service) void {
        self.releaseNewsTrust();
    }

    fn releaseNewsTrust(self: *Service) void {
        if (self.news_trust.state == .ready) self.news_trust.store.deinit(self.allocator);
        self.news_trust = .{};
    }
    pub fn validateDormantRegistration(self: *Service, control: *runtime_pause.start_gate.Control, view: *const runtime_pause.start_gate.View, slot: runtime_pause.start_gate.Slot) !void {
        try self.runtime.validateRegistration(control, view, slot, .geo, 0, self, dormant_spawn_options);
    }
    pub fn prepareDormantWorker(self: *Service, control: *runtime_pause.start_gate.Control, view: *const runtime_pause.start_gate.View, slot: runtime_pause.start_gate.Slot) !void {
        try self.runtime.validatePreparation(control, view, slot, .geo, 0, self, dormant_spawn_options);
        lockSpin(&self.lifecycle_mutex);
        defer self.lifecycle_mutex.unlock();
        if (self.thread != null) return error.AlreadyStarted;
        if (!self.opts.weather_enabled and !self.opts.news_enabled) return error.NotConfigured;
        self.stop_flag.store(false, .release);
        try self.runtime.prepare(control, view, slot, .geo, 0, Service, self, worker, dormant_spawn_options);
    }
    /// Signals this owner only. Runtime Control owns all actual joins.
    pub fn requestStopAndWake(self: *Service) void {
        self.stop_flag.store(true, .release);
        self.runtime.wakeForStop();
    }
    pub fn detachAfterJoined(self: *Service) !void {
        try self.runtime.detachAfterJoined();
    }
    pub fn requireParked(self: *Service) !void {
        try self.runtime.requireParked();
    }
    pub fn requireActivated(self: *Service) !void {
        if (self.stop_flag.load(.acquire)) return error.Stopped;
        try self.runtime.requireActivated();
    }
    pub fn fenceProducers(self: *Service) !runtime_pause.ProducerFence {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        return self.producers.freezeLocked();
    }
    pub fn requireProducersFrozen(self: *Service, fence: runtime_pause.ProducerFence) !void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        try self.producers.requireLocked(fence);
    }
    pub fn resumeProducers(self: *Service, fence: runtime_pause.ProducerFence) !void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        try self.producers.resumeLocked(fence);
    }
    pub fn inspectFrozen(self: *Service, fence: runtime_pause.ProducerFence, token: ?runtime_pause.Token) !struct { execution: Execution, queued: usize } {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        try self.producers.requireLocked(fence);
        return .{ .execution = try self.requireCaptureCut(token), .queued = self.job_count };
    }
    pub fn requestPause(self: *Service, epoch: u64) !runtime_pause.Token {
        lockSpin(&self.lifecycle_mutex);
        defer self.lifecycle_mutex.unlock();
        const token = try self.runtime.pause.request(epoch);
        self.lazy_pause_epoch = epoch; // same lock as actual lazy Thread creation
        return token;
    }
    pub fn pauseExecution(self: *Service, token: runtime_pause.Token) !Execution {
        lockSpin(&self.lifecycle_mutex);
        defer self.lifecycle_mutex.unlock();
        try self.runtime.pause.requireRequested(token);
        if (self.lazy_pause_epoch != token.epoch) return error.InvalidToken;
        return if (self.thread != null or self.runtime.view != null) .paused else .unstarted;
    }
    pub fn awaitPaused(self: *Service, token: runtime_pause.Token, deadline: std.Io.Clock.Timestamp) !void {
        if (try self.pauseExecution(token) == .unstarted) return error.NotRunning;
        try self.runtime.pause.awaitPaused(token, deadline);
    }
    pub fn resumePaused(self: *Service, token: runtime_pause.Token) !void {
        lockSpin(&self.lifecycle_mutex);
        defer self.lifecycle_mutex.unlock();
        try self.runtime.pause.resumePaused(token);
        if (self.lazy_pause_epoch == token.epoch) self.lazy_pause_epoch = 0;
    }
    pub fn capturePaused(self: *Service, allocator: std.mem.Allocator, token: runtime_pause.Token, max_bytes: usize) !Snapshot {
        return self.captureCut(allocator, token, null, max_bytes);
    }
    pub fn captureUnstarted(self: *Service, allocator: std.mem.Allocator, max_bytes: usize) !Snapshot {
        return self.captureCut(allocator, null, null, max_bytes);
    }
    fn requireCaptureCut(self: *Service, token: ?runtime_pause.Token) !Execution {
        if (token) |actual| {
            if (self.thread == null and self.runtime.view == null) return error.NotRunning;
            try self.runtime.pause.requirePaused(actual);
            return .paused;
        }
        if (self.thread != null or self.runtime.view != null) return error.NotQuiescent;
        return .unstarted;
    }
    /// Source-issued producer fence is rechecked under the exact data lock
    /// used for capture; no unlocked empty-queue observation grants custody.
    pub fn captureFrozen(self: *Service, allocator: std.mem.Allocator, fence: runtime_pause.ProducerFence, token: ?runtime_pause.Token, max_bytes: usize) !Snapshot {
        try self.requireProducersFrozen(fence);
        return self.captureCut(allocator, token, fence, max_bytes);
    }
    fn captureCut(self: *Service, allocator: std.mem.Allocator, token: ?runtime_pause.Token, fence: ?runtime_pause.ProducerFence, max_bytes: usize) !Snapshot {
        lockSpin(&self.lifecycle_mutex);
        defer self.lifecycle_mutex.unlock();
        const execution = try self.requireCaptureCut(token);
        const digest = try optionsDigest(self.opts);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        if (fence) |proof| try self.producers.requireLocked(proof);
        if (self.job_count > job_capacity) return error.InvalidState;
        const bytes = @sizeOf(Snapshot) + weather_slots * @sizeOf(WeatherCarry) + news_slots * @sizeOf(NewsCarry) + self.job_count * @sizeOf(JobCarry);
        if (bytes > max_bytes) return error.Capacity;
        const weather = try allocator.alloc(WeatherCarry, weather_slots);
        errdefer allocator.free(weather);
        const news = try allocator.alloc(NewsCarry, news_slots);
        errdefer allocator.free(news);
        const jobs = try allocator.alloc(JobCarry, self.job_count);
        errdefer allocator.free(jobs);
        for (&self.weather, weather) |entry, *out| {
            if (entry.key_len > max_key or entry.loc_len > max_loc or entry.desc_len > max_desc or entry.wind_dir_len > 3 or entry.day_count > weather_units.max_days) return error.InvalidState;
            out.* = .{};
            out.state = entry.state;
            out.key_len = @intCast(entry.key_len);
            out.loc_len = @intCast(entry.loc_len);
            out.desc_len = @intCast(entry.desc_len);
            out.temp_c_bits = @bitCast(entry.temp_c);
            out.wind_kph_bits = @bitCast(entry.wind_kph);
            out.fetched_ms = entry.fetched_ms;
            out.flags = entry.flags;
            out.humidity = entry.humidity;
            out.uv = entry.uv;
            out.wind_dir_len = entry.wind_dir_len;
            out.visibility = entry.visibility;
            out.pressure = entry.pressure;
            out.feels_bits = @bitCast(entry.feels_c);
            out.precip_bits = @bitCast(entry.precip_mm);
            out.day_count = entry.day_count;
            @memcpy(out.key[0..entry.key_len], entry.key_buf[0..entry.key_len]);
            @memcpy(out.location[0..entry.loc_len], entry.loc_buf[0..entry.loc_len]);
            @memcpy(out.description[0..entry.desc_len], entry.desc_buf[0..entry.desc_len]);
            @memcpy(out.wind_dir[0..entry.wind_dir_len], entry.wind_dir_buf[0..entry.wind_dir_len]);
            for (entry.days[0..entry.day_count], 0..) |day, i| {
                if (@as(usize, day.label_len) > out.days[i].label.len or @as(usize, day.desc_len) > out.days[i].desc.len) return error.InvalidState;
                out.days[i] = .{
                    .flags = if (day.has_precip) 1 else 0,
                    .desc_len = day.desc_len,
                    .label_len = day.label_len,
                    .min_bits = @bitCast(day.min_c),
                    .max_bits = @bitCast(day.max_c),
                    .precip_bits = if (day.has_precip) @bitCast(day.precip_mm) else 0,
                };
                @memcpy(out.days[i].label[0..day.label_len], day.label_buf[0..day.label_len]);
                @memcpy(out.days[i].desc[0..day.desc_len], day.desc_buf[0..day.desc_len]);
            }
        }
        for (&self.news, news) |entry, *out| {
            if (entry.key_len > max_key or entry.count > max_headlines) return error.InvalidState;
            out.* = .{ .state = entry.state, .key_len = @intCast(entry.key_len), .count = @intCast(entry.count), .fetched_ms = entry.fetched_ms };
            @memcpy(out.key[0..entry.key_len], entry.key_buf[0..entry.key_len]);
            var off: usize = 0;
            for (entry.lens[0..entry.count], 0..) |len, i| {
                if (len > max_headline or off + len > entry.text.len) return error.InvalidState;
                out.lens[i] = len;
                @memcpy(out.text[off..][0..len], entry.text[off..][0..len]);
                off += len;
            }
        }
        for (jobs, 0..) |*out, i| {
            const job = self.jobs[(self.job_head + i) % job_capacity];
            if (job.key_len > max_key) return error.InvalidState;
            out.* = .{ .kind = job.kind, .key_len = @intCast(job.key_len) };
            @memcpy(out.key[0..job.key_len], job.key_buf[0..job.key_len]);
        }
        const result: Snapshot = .{ .allocator = allocator, .weather = weather, .news = news, .jobs = jobs, .options_digest = digest, .execution = execution, .captured_monotonic_ms = platform.monotonicMillis() };
        try result.validate(self.opts, max_bytes);
        return result;
    }
    pub fn restoreSnapshot(self: *Service, snapshot: *const Snapshot, max_bytes: usize) !void {
        try self.restoreSnapshotAt(snapshot, max_bytes, false);
    }
    /// Install a fully decoded image into a candidate whose real Geo worker is
    /// parked behind the shared start Gate. No fallible step follows the copy.
    pub fn restoreSnapshotParked(self: *Service, snapshot: *const Snapshot, max_bytes: usize) !void {
        try self.restoreSnapshotAt(snapshot, max_bytes, true);
    }
    fn restoreSnapshotAt(self: *Service, snapshot: *const Snapshot, max_bytes: usize, comptime parked: bool) !void {
        lockSpin(&self.lifecycle_mutex);
        defer self.lifecycle_mutex.unlock();
        if (self.thread != null or self.runtime.pause.request_epoch != 0 or self.stop_flag.load(.acquire)) return error.AlreadyStarted;
        if (parked) {
            try self.runtime.requireParked();
        } else if (self.runtime.view != null) return error.AlreadyStarted;
        try snapshot.validate(self.opts, max_bytes);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        if (parked) try self.runtime.requireParked();
        for (snapshot.weather, &self.weather) |entry, *out| {
            out.* = .{};
            out.state = entry.state;
            out.key_len = entry.key_len;
            out.loc_len = entry.loc_len;
            out.desc_len = entry.desc_len;
            out.temp_c = @bitCast(entry.temp_c_bits);
            out.wind_kph = @bitCast(entry.wind_kph_bits);
            out.fetched_ms = entry.fetched_ms;
            out.flags = entry.flags;
            out.humidity = entry.humidity;
            out.uv = entry.uv;
            out.wind_dir_len = entry.wind_dir_len;
            out.visibility = entry.visibility;
            out.pressure = entry.pressure;
            out.feels_c = @bitCast(entry.feels_bits);
            out.precip_mm = @bitCast(entry.precip_bits);
            out.day_count = entry.day_count;
            @memcpy(out.key_buf[0..entry.key_len], entry.key[0..entry.key_len]);
            @memcpy(out.loc_buf[0..entry.loc_len], entry.location[0..entry.loc_len]);
            @memcpy(out.desc_buf[0..entry.desc_len], entry.description[0..entry.desc_len]);
            @memcpy(out.wind_dir_buf[0..entry.wind_dir_len], entry.wind_dir[0..entry.wind_dir_len]);
            for (entry.days[0..entry.day_count], 0..) |day, i| {
                out.days[i] = .{
                    .has_precip = (day.flags & 1) != 0,
                    .min_c = @bitCast(day.min_bits),
                    .max_c = @bitCast(day.max_bits),
                    .precip_mm = @bitCast(day.precip_bits),
                    .label_len = day.label_len,
                    .desc_len = day.desc_len,
                };
                @memcpy(out.days[i].label_buf[0..day.label_len], day.label[0..day.label_len]);
                @memcpy(out.days[i].desc_buf[0..day.desc_len], day.desc[0..day.desc_len]);
            }
        }
        for (snapshot.news, &self.news) |entry, *out| {
            out.* = .{ .state = entry.state, .key_len = entry.key_len, .count = entry.count, .lens = entry.lens, .fetched_ms = entry.fetched_ms };
            @memcpy(out.key_buf[0..entry.key_len], entry.key[0..entry.key_len]);
            var off: usize = 0;
            for (entry.lens[0..entry.count]) |len| off += len;
            @memcpy(out.text[0..off], entry.text[0..off]);
        }
        for (snapshot.jobs, 0..) |job, i| {
            self.jobs[i] = .{ .kind = job.kind, .key_len = job.key_len };
            @memcpy(self.jobs[i].key_buf[0..job.key_len], job.key[0..job.key_len]);
        }
        self.job_head = 0;
        self.job_count = snapshot.jobs.len;
        self.job_tail = snapshot.jobs.len % job_capacity;
    }

    /// Spawn the fetcher thread. Safe to call once; a failure leaves the service
    /// usable but inert (requests just never become ready).
    pub fn start(self: *Service) void {
        lockSpin(&self.lifecycle_mutex);
        defer self.lifecycle_mutex.unlock();
        if (self.thread != null or self.runtime.view != null or self.lazy_pause_epoch != 0) return;
        // Publish the actual lazy worker under the same producer exclusion.
        // A fence cannot return between checking frozen and assigning Thread.
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        if (self.producers.frozen) return;
        self.stop_flag.store(false, .release);
        self.thread = std.Thread.spawn(.{}, worker, .{self}) catch null;
    }

    /// Eager startup for explicitly enabled geo service. Preserve the same
    /// lifecycle/producer exclusion as lazy start, but surface spawn refusal.
    pub fn startChecked(self: *Service) !void {
        lockSpin(&self.lifecycle_mutex);
        defer self.lifecycle_mutex.unlock();
        if (self.thread != null or self.runtime.view != null or self.lazy_pause_epoch != 0) return error.AlreadyStarted;
        if (!self.opts.weather_enabled and !self.opts.news_enabled) return error.NotConfigured;
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        if (self.producers.frozen) return error.ProducersFrozen;
        self.stop_flag.store(false, .release);
        errdefer self.stop_flag.store(true, .release);
        self.thread = try std.Thread.spawn(.{}, worker, .{self});
    }

    pub fn stop(self: *Service) void {
        self.runtime.requireDetached() catch @panic("managed stop requires Runtime Control join and source detach");
        lockSpin(&self.lifecycle_mutex);
        defer self.lifecycle_mutex.unlock();
        self.stop_flag.store(true, .release);
        self.runtime.wakeForStop();
        self.lazy_pause_epoch = 0;
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        self.releaseNewsTrust();
    }

    // ---- reactor-side API (mutex-guarded, never blocks on network) ----------

    /// Look up cached weather for `location`. Copies the reading + echoed
    /// location into the caller buffers and returns a view; on miss/stale it
    /// enqueues a refresh and returns null (stale data is still returned while a
    /// refresh runs, so users see *something*).
    pub fn getWeather(self: *Service, location: []const u8, scratch: *WeatherScratch) ?WeatherView {
        if (!self.opts.weather_enabled) return null;
        var keybuf: [max_key]u8 = undefined;
        const k = normalizeKey(location, &keybuf);
        if (k.len == 0) return null;

        lockSpin(&self.mutex);
        defer self.mutex.unlock();

        const now = platform.monotonicMillis();
        if (self.findWeather(k)) |e| {
            if (e.state == .ready) {
                const fresh = (now - e.fetched_ms) < self.opts.weather_ttl_ms;
                if (!fresh) self.enqueue(.weather, k); // refresh in background, serve stale now
                // A classic row (no rich parse) is served as-is and upgraded once.
                if ((e.flags & weather_units.flag_rich) == 0 and now - e.fetched_ms >= fetch_retry_ms) self.enqueue(.weather, k);
                return copyWeather(e, scratch);
            }
            if (e.fetched_ms != 0 and now - e.fetched_ms >= fetch_retry_ms) self.enqueue(.weather, k);
            return null; // pending, or in flight while fetched_ms == 0
        }
        self.enqueue(.weather, k);
        return null;
    }

    /// Copy cached headlines for `cache_key` (e.g. "src:bbc" / "cc:US") into
    /// `out` as up to `max` NUL-free lines, returning the slices (borrowing
    /// `out`). Null on miss/stale-without-data (a refresh is enqueued).
    pub fn getNews(self: *Service, cache_key: []const u8, out: []u8, lines: [][]const u8) ?[][]const u8 {
        if (!self.opts.news_enabled) return null;
        var keybuf: [max_key]u8 = undefined;
        const k = normalizeKey(cache_key, &keybuf);
        if (k.len == 0) return null;

        lockSpin(&self.mutex);
        defer self.mutex.unlock();

        const now = platform.monotonicMillis();
        if (self.findNews(k)) |e| {
            if (e.state == .ready and e.count > 0) {
                const fresh = (now - e.fetched_ms) < self.opts.news_ttl_ms;
                if (!fresh) self.enqueue(.news, k);
                return copyHeadlines(e, out, lines);
            }
            if (e.fetched_ms != 0 and now - e.fetched_ms >= fetch_retry_ms) self.enqueue(.news, k);
            return null;
        }
        self.enqueue(.news, k);
        return null;
    }

    /// Cache state for a place, without enqueueing. `inflight` is a queued job
    /// that has not settled; `failed` is a pending row stamped for retry.
    pub fn weatherPhase(self: *Service, location: []const u8) CachePhase {
        if (!self.opts.weather_enabled) return .absent;
        var keybuf: [max_key]u8 = undefined;
        const k = normalizeKey(location, &keybuf);
        if (k.len == 0) return .absent;
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const e = self.findWeather(k) orelse return .absent;
        return phaseOf(e.state, e.fetched_ms);
    }

    pub fn newsPhase(self: *Service, cache_key: []const u8) CachePhase {
        if (!self.opts.news_enabled) return .absent;
        var keybuf: [max_key]u8 = undefined;
        const k = normalizeKey(cache_key, &keybuf);
        if (k.len == 0) return .absent;
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const e = self.findNews(k) orelse return .absent;
        return phaseOf(e.state, e.fetched_ms);
    }

    /// True while a weather job for `location` is queued or the row is the
    /// in-flight pending state. A ready classic row stays ready during a rich
    /// upgrade, so the forecast waiter uses this instead of `weatherPhase`.
    pub fn weatherBusy(self: *Service, location: []const u8) bool {
        if (!self.opts.weather_enabled) return false;
        var keybuf: [max_key]u8 = undefined;
        const k = normalizeKey(location, &keybuf);
        if (k.len == 0) return false;
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        if (self.jobAlready(.weather, k)) return true;
        if (self.findWeather(k)) |e| return e.state == .pending and e.fetched_ms == 0;
        return false;
    }

    // ---- internals ----------------------------------------------------------

    fn findWeather(self: *Service, k: []const u8) ?*WeatherEntry {
        for (&self.weather) |*e| {
            if (e.state != .empty and std.mem.eql(u8, e.key(), k)) return e;
        }
        return null;
    }

    fn findNews(self: *Service, k: []const u8) ?*NewsEntry {
        for (&self.news) |*e| {
            if (e.state != .empty and std.mem.eql(u8, e.key(), k)) return e;
        }
        return null;
    }

    /// Reserve (or reuse) a weather slot for `k`, marking it pending.
    fn reserveWeather(self: *Service, k: []const u8) *WeatherEntry {
        if (self.findWeather(k)) |e| return e;
        const e = self.victimWeather();
        e.* = .{};
        e.key_len = copyKey(&e.key_buf, k);
        e.state = .pending;
        return e;
    }

    fn reserveNews(self: *Service, k: []const u8) *NewsEntry {
        if (self.findNews(k)) |e| return e;
        const e = self.victimNews();
        e.* = .{};
        e.key_len = copyKey(&e.key_buf, k);
        e.state = .pending;
        return e;
    }

    fn victimWeather(self: *Service) *WeatherEntry {
        var oldest: *WeatherEntry = &self.weather[0];
        for (&self.weather) |*e| {
            if (e.state == .empty) return e;
            if (e.fetched_ms < oldest.fetched_ms) oldest = e;
        }
        return oldest;
    }

    fn victimNews(self: *Service) *NewsEntry {
        var oldest: *NewsEntry = &self.news[0];
        for (&self.news) |*e| {
            if (e.state == .empty) return e;
            if (e.fetched_ms < oldest.fetched_ms) oldest = e;
        }
        return oldest;
    }

    /// Enqueue a fetch job for `k` unless one is already queued. Caller holds
    /// the mutex. A pending slot with `fetched_ms == 0` is in flight; a failed
    /// fetch stamps `fetched_ms` and stays pending so it can be retried.
    fn enqueue(self: *Service, kind: JobKind, k: []const u8) void {
        if (self.producers.frozen or self.stop_flag.load(.acquire)) return;
        switch (kind) {
            .weather => _ = self.reserveWeather(k),
            .news => _ = self.reserveNews(k),
        }
        const queued = self.queueJob(kind, k);
        self.markFetch(kind, k, queued);
    }

    fn queueJob(self: *Service, kind: JobKind, k: []const u8) bool {
        if (self.jobAlready(kind, k)) return true;
        if (self.job_count >= job_capacity) return false;
        var job = Job{ .kind = kind };
        job.key_len = copyKey(&job.key_buf, k);
        self.jobs[self.job_tail] = job;
        self.job_tail = (self.job_tail + 1) % job_capacity;
        self.job_count += 1;
        return true;
    }

    fn jobAlready(self: *const Service, kind: JobKind, k: []const u8) bool {
        var i: usize = 0;
        var idx = self.job_head;
        while (i < self.job_count) : (i += 1) {
            const j = &self.jobs[idx];
            if (j.kind == kind and std.mem.eql(u8, j.key(), k)) return true;
            idx = (idx + 1) % job_capacity;
        }
        return false;
    }

    fn markFetch(self: *Service, kind: JobKind, k: []const u8, queued: bool) void {
        const failed_at = stamp(platform.monotonicMillis());
        switch (kind) {
            .weather => if (self.findWeather(k)) |e| {
                if (e.state != .pending) return;
                e.fetched_ms = if (queued) 0 else failed_at;
            },
            .news => if (self.findNews(k)) |e| {
                if (e.state != .pending) return;
                e.fetched_ms = if (queued) 0 else failed_at;
            },
        }
    }

    fn worker(self: *Service) void {
        self.runtime.markEntered();
        defer self.runtime.markExited();
        while (!self.stop_flag.load(.acquire)) {
            self.runtime.pause.boundary();
            if (self.stop_flag.load(.acquire)) break;
            const job = self.takeJob() orelse {
                sleepMs(100); // low-rate work: poll for jobs, observe the stop flag
                continue;
            };
            // Network I/O happens OUTSIDE the lock.
            switch (job.kind) {
                .weather => self.fetchWeather(job.key()),
                .news => self.fetchNews(job.key()),
            }
            self.noteFetchDone();
        }
    }

    fn noteFetchDone(self: *Service) void {
        const hook = self.fetch_done orelse return;
        const ctx = self.fetch_done_ctx orelse return;
        hook(ctx);
    }

    /// Pop the next queued job (mutex-guarded), or null if the queue is empty.
    fn takeJob(self: *Service) ?Job {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        if (self.job_count == 0) return null;
        const job = self.jobs[self.job_head];
        self.job_head = (self.job_head + 1) % job_capacity;
        self.job_count -= 1;
        return job;
    }

    fn fetchWeather(self: *Service, k: []const u8) void {
        if (!self.tryFetchWeather(k)) self.noteFetchFailure(.weather, k);
    }

    fn tryFetchWeather(self: *Service, k: []const u8) bool {
        var req_buf: [512]u8 = undefined;
        const req = geo_fetch.buildWeatherRequest(&req_buf, geo_fetch.weather_host, k) catch return false;
        const reject_private = if (@import("builtin").is_test) !self.opts.allow_private_ips_for_test else true;
        var fetch_opts: http_fetch.Options = .{
            .max_response_bytes = 128 * 1024,
            .reject_private_ips = reject_private,
        };
        if (self.opts.news_insecure_tls) {
            fetch_opts.insecure_skip_verify = true;
        } else {
            fetch_opts.trust_anchors = self.newsTrustAnchors() orelse return false;
        }
        const resp = http_fetch.get(self.allocator, geo_fetch.weather_host, 443, true, req, fetch_opts) catch return false;
        defer self.allocator.free(resp);
        const body = geo_fetch.httpPayload(resp) orelse return false;
        const parsed = geo_fetch.parseWeatherReport(body) catch return false;
        self.storeWeather(k, parsed);
        return true;
    }

    fn storeWeather(self: *Service, k: []const u8, report: geo_fetch.WeatherReport) void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const e = self.reserveWeather(k);
        const reading = report.reading;
        e.temp_c = reading.temp_c;
        e.wind_kph = reading.wind_kph;
        e.feels_c = reading.feels_c;
        e.precip_mm = reading.precip_mm;
        e.humidity = reading.humidity_pct;
        e.pressure = reading.pressure_hpa;
        e.uv = reading.uv_index;
        e.visibility = reading.visibility_km;
        e.flags = reading.flags;
        e.cloud_pct = reading.cloud_pct;
        e.has_cloud = reading.has_cloud;
        e.rain_pct = reading.rain_pct;
        e.snow_pct = reading.snow_pct;
        e.thunder_pct = reading.thunder_pct;
        e.obs_len = @intCast(copyClamp(&e.obs_buf, geo_fetch.clipUtf8(reading.obs, e.obs_buf.len)));
        const wind = geo_fetch.clipUtf8(reading.wind_dir, e.wind_dir_buf.len);
        e.wind_dir_len = @intCast(copyClamp(&e.wind_dir_buf, wind));
        if (e.wind_dir_len == 0) e.flags &= ~weather_units.flag_wind_dir;
        const place = if (report.location.len != 0) report.location else k;
        e.loc_len = copyClamp(&e.loc_buf, geo_fetch.clipUtf8(place, e.loc_buf.len));
        e.desc_len = copyClamp(&e.desc_buf, geo_fetch.clipUtf8(reading.desc, e.desc_buf.len));
        const days = @min(report.day_count, e.days.len);
        e.day_count = @intCast(days);
        for (e.days[0..days], 0..) |*slot, i| {
            const day = report.days[i];
            slot.* = .{};
            slot.has_precip = day.has_precip;
            slot.min_c = day.min_c;
            slot.max_c = day.max_c;
            slot.precip_mm = if (day.has_precip) day.precip_mm else 0;
            slot.rain_pct = day.rain_pct;
            slot.snow_pct = day.snow_pct;
            slot.thunder_pct = day.thunder_pct;
            const label = geo_fetch.clipUtf8(day.label, slot.label_buf.len);
            const desc = geo_fetch.clipUtf8(day.desc, slot.desc_buf.len);
            const sunrise = geo_fetch.clipUtf8(day.sunrise, slot.sunrise_buf.len);
            const sunset = geo_fetch.clipUtf8(day.sunset, slot.sunset_buf.len);
            slot.label_len = @intCast(copyClamp(&slot.label_buf, label));
            slot.desc_len = @intCast(copyClamp(&slot.desc_buf, desc));
            slot.sunrise_len = @intCast(copyClamp(&slot.sunrise_buf, sunrise));
            slot.sunset_len = @intCast(copyClamp(&slot.sunset_buf, sunset));
        }
        for (e.days[days..]) |*slot| slot.* = .{};
        e.fetched_ms = stamp(platform.monotonicMillis());
        e.state = .ready;
    }

    fn fetchNews(self: *Service, k: []const u8) void {
        // File-cache path (preferred when configured): read headlines an external
        // key-free updater has written. Robust full coverage, no in-daemon TLS.
        if (self.opts.news_cache_dir.len != 0) {
            if (!self.fetchNewsFromFile(k)) self.noteFetchFailure(.news, k);
            return;
        }
        // Live path: in-daemon RSS-over-TLS fetch. crypto/tls_client verifies
        // both ECDSA and RSA leaf certs (the RSA leaf-key dangle that previously
        // failed rsa_pss hosts like NPR/Guardian is fixed). http_fetch prefers
        // TLS 1.3 and falls back to TLS 1.2; `news_cache_dir` +
        // tools/news_update.sh remain available for guaranteed full coverage.
        if (!self.tryFetchNews(k)) self.noteFetchFailure(.news, k);
    }

    fn tryFetchNews(self: *Service, k: []const u8) bool {
        const url = newsUrlForKey(k) orelse return false;
        const resp = self.fetchNewsUrl(url) catch return false;
        defer self.allocator.free(resp);
        const body = geo_fetch.httpPayload(resp) orelse return false;

        var items: [max_headlines]geo_fetch.RssItem = undefined;
        const got = geo_fetch.parseRssItems(body, &items);
        if (got.len == 0) return false;
        var packed_rows: [max_headlines][max_headline]u8 = undefined;
        var lines: [max_headlines][]const u8 = undefined;
        for (got, 0..) |item, i| {
            lines[i] = geo_fetch.packHeadline(&packed_rows[i], item.published_unix, item.title, item.deck);
        }
        return self.storeNews(k, lines[0..got.len]);
    }

    /// One live feed GET. Verifies the server certificate against the loaded
    /// `news_ca_bundle` (RFC 8446 §4.4.2.2 via `http_fetch`), unless the
    /// operator set `news_insecure_tls`. An unusable bundle refuses the fetch;
    /// it never degrades to an unverified connection.
    fn fetchNewsUrl(self: *Service, url: []const u8) ![]u8 {
        const u = try http_fetch.parseUrl(url);
        var req_buf: [1024]u8 = undefined;
        const req = try geo_fetch.buildNewsRequest(&req_buf, u.host, u.path);
        const reject_private = if (@import("builtin").is_test) !self.opts.allow_private_ips_for_test else true;
        var fetch_opts: http_fetch.Options = .{
            .max_response_bytes = 1024 * 1024,
            .reject_private_ips = reject_private,
        };
        if (u.tls) {
            if (self.opts.news_insecure_tls) {
                fetch_opts.insecure_skip_verify = true;
            } else {
                fetch_opts.trust_anchors = self.newsTrustAnchors() orelse return error.NoTrustAnchors;
            }
        }
        return http_fetch.get(self.allocator, u.host, u.port, u.tls, req, fetch_opts);
    }

    /// Load `news_ca_bundle` once per fetcher lifetime. Fetcher thread only.
    /// Failure is sticky (one clear log line, then every live fetch refuses)
    /// until `stop` resets it.
    fn newsTrustAnchors(self: *Service) ?[]const []const u8 {
        switch (self.news_trust.state) {
            .ready => return self.news_trust.store.slice(),
            .failed => return null,
            .unloaded => {},
        }
        if (loadBundle(self.allocator, self.opts.news_ca_bundle, self.opts.news_ca_bundle_max_bytes)) |store| {
            self.news_trust = .{ .state = .ready, .store = store };
            dlog.log("onyx-server: [geo] loaded {d} news trust anchors from {s}\n", .{ store.slice().len, self.opts.news_ca_bundle });
            return self.news_trust.store.slice();
        } else |err| {
            self.news_trust = .{ .state = .failed };
            dlog.log("onyx-server: ERROR [geo] news CA bundle {s} unusable ({s}); live news fetch DISABLED (fix [geo].news_ca_bundle; there is no automatic fallback to news_insecure_tls)\n", .{ self.opts.news_ca_bundle, @errorName(err) });
            return null;
        }
    }

    /// Read `<news_cache_dir>/<key with ':'->'_'>.txt` (one headline per line,
    /// `#` comments skipped) and cache its headlines. Thread-safe blocking file
    /// read (raw syscalls; never touches the reactor io).
    fn fetchNewsFromFile(self: *Service, k: []const u8) bool {
        // getNews accepts a client-supplied key. Only catalogue entries may
        // become filenames below the configured cache directory.
        if (newsUrlForKey(k) == null) return false;
        var name_buf: [max_key]u8 = undefined;
        const fname = fileKey(k, &name_buf);
        var path_buf: [512]u8 = undefined;
        const path = std.fmt.bufPrintSentinel(&path_buf, "{s}/{s}.txt", .{ self.opts.news_cache_dir, fname }, 0) catch return false;

        var file_buf: [16 * 1024]u8 = undefined;
        const contents = readFileZ(path, &file_buf) orelse return false;

        var titles: [max_headlines][]const u8 = undefined;
        var n: usize = 0;
        var it = std.mem.splitScalar(u8, contents, '\n');
        while (it.next()) |raw| {
            if (n >= titles.len) break;
            const line = std.mem.trim(u8, raw, " \t\r");
            if (line.len == 0 or line[0] == '#') continue;
            titles[n] = line;
            n += 1;
        }
        if (n == 0) return false;
        return self.storeNews(k, titles[0..n]);
    }

    /// Copy `headlines` into the news cache entry for `k` (mutex-guarded).
    /// Keeps up to `max_headlines` rows. An empty result leaves any prior data
    /// intact and returns false. The serve path, not this store, applies
    /// `opts.max_headlines`.
    fn storeNews(self: *Service, k: []const u8, headlines: []const []const u8) bool {
        if (headlines.len == 0) return false;
        var packed_text: [max_headline * max_headlines]u8 = @splat(0);
        var packed_lens: [max_headlines]u16 = @splat(0);
        var count: usize = 0;
        var off: usize = 0;
        const want = @min(headlines.len, max_headlines);
        for (headlines[0..want]) |t| {
            const clipped = geo_fetch.clipUtf8(t, max_headline);
            if (clipped.len == 0) continue;
            if (off + clipped.len > packed_text.len) break;
            @memcpy(packed_text[off..][0..clipped.len], clipped);
            packed_lens[count] = @intCast(clipped.len);
            off += clipped.len;
            count += 1;
        }
        if (count == 0) return false;
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const e = self.reserveNews(k);
        @memset(&e.text, 0);
        e.lens = @splat(0);
        @memcpy(e.text[0..off], packed_text[0..off]);
        e.lens = packed_lens;
        e.count = count;
        e.fetched_ms = stamp(platform.monotonicMillis());
        e.state = .ready;
        return true;
    }

    fn noteFetchFailure(self: *Service, kind: JobKind, k: []const u8) void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const now = stamp(platform.monotonicMillis());
        switch (kind) {
            .weather => if (self.findWeather(k)) |e| {
                if (e.state != .empty) e.fetched_ms = now;
            },
            .news => if (self.findNews(k)) |e| {
                if (e.state != .empty) e.fetched_ms = now;
            },
        }
    }

    /// Install a classic ready row. The production daemon does not call this.
    pub fn testingReadyWeather(self: *Service, location: []const u8, temp_c: f64, wind_kph: f64, desc: []const u8, shown: []const u8) void {
        if (comptime !@import("builtin").is_test) unreachable;
        var keybuf: [max_key]u8 = undefined;
        const k = normalizeKey(location, &keybuf);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const e = self.reserveWeather(k);
        e.temp_c = temp_c;
        e.wind_kph = wind_kph;
        e.feels_c = 0;
        e.precip_mm = 0;
        e.humidity = 0;
        e.pressure = 0;
        e.uv = 0;
        e.visibility = 0;
        e.flags = 0;
        e.wind_dir_len = 0;
        e.day_count = 0;
        e.loc_len = copyClamp(&e.loc_buf, geo_fetch.clipUtf8(shown, e.loc_buf.len));
        e.desc_len = copyClamp(&e.desc_buf, geo_fetch.clipUtf8(desc, e.desc_buf.len));
        e.fetched_ms = stamp(platform.monotonicMillis());
        e.state = .ready;
    }

    /// Stamp a pending row the way a failed HTTP fetch does.
    pub fn testingFailFetch(self: *Service, kind: JobKind, location: []const u8) void {
        if (comptime !@import("builtin").is_test) unreachable;
        var keybuf: [max_key]u8 = undefined;
        const k = normalizeKey(location, &keybuf);
        self.noteFetchFailure(kind, k);
    }
};

pub const CachePhase = enum { absent, inflight, failed, ready };

fn phaseOf(state: State, fetched_ms: i64) CachePhase {
    return switch (state) {
        .empty => .absent,
        .ready => .ready,
        .pending => if (fetched_ms == 0) .inflight else .failed,
    };
}

/// Map a cache key ("src:bbc"/"cc:us") to its file stem ("src_bbc"/"cc_us").
fn fileKey(k: []const u8, buf: []u8) []const u8 {
    const n = @min(buf.len, k.len);
    for (k[0..n], 0..) |c, i| buf[i] = if (c == ':') '_' else c;
    return buf[0..n];
}

/// Read and decode a PEM CA bundle with the fetcher's raw-syscall reader (no
/// reactor io). A file larger than `max_bytes` is refused, not truncated: a
/// silently cut bundle would drop roots without notice.
fn loadBundle(allocator: std.mem.Allocator, path: []const u8, max_bytes: usize) !ca_bundle.TrustStore {
    if (path.len == 0 or max_bytes == 0 or max_bytes == std.math.maxInt(usize)) return error.InvalidPath;
    const path_z = try allocator.dupeSentinel(u8, path, 0);
    defer allocator.free(path_z);
    const buf = try allocator.alloc(u8, max_bytes + 1);
    defer allocator.free(buf);
    const text = readFileZ(path_z, buf) orelse return error.Unreadable;
    if (text.len > max_bytes) return error.FileTooBig;
    return ca_bundle.TrustStore.fromPem(allocator, text);
}

/// Finite regular-cache acquisition. NONBLOCK prevents a configured FIFO from
/// trapping shutdown/pause before type validation; the held descriptor, not an
/// earlier pathname stat, supplies the regular-file proof.
fn readFileZ(path: [*:0]const u8, buf: []u8) ?[]u8 {
    const builtin = @import("builtin");
    if (comptime builtin.os.tag == .windows) return readFileWindows(path, buf);
    const sys = posix.system;
    const flags: posix.O = .{ .ACCMODE = .RDONLY, .NONBLOCK = true, .CLOEXEC = true };
    const raw = if (comptime builtin.os.tag == .linux)
        sys.open(path, flags, 0)
    else
        sys.open(path, flags, @as(posix.mode_t, 0));
    if (posix.errno(raw) != .SUCCESS) return null;
    const fd: posix.fd_t = @intCast(raw);
    defer _ = sys.close(fd);
    if (comptime builtin.os.tag == .linux) {
        var stat: linux.Statx = std.mem.zeroes(linux.Statx);
        if (posix.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &stat)) != .SUCCESS or !stat.mask.TYPE or (stat.mode & posix.S.IFMT) != posix.S.IFREG) return null;
    } else {
        var stat: posix.Stat = undefined;
        if (posix.errno(sys.fstat(fd, &stat)) != .SUCCESS or (stat.mode & posix.S.IFMT) != posix.S.IFREG) return null;
    }
    var total: usize = 0;
    while (total < buf.len) {
        const result = sys.read(fd, buf[total..].ptr, buf.len - total);
        switch (posix.errno(result)) {
            .SUCCESS => {
                const count: usize = @intCast(result);
                if (count == 0) break;
                total += count;
            },
            .INTR => continue,
            else => return null,
        }
    }
    return buf[0..total];
}

const windows_invalid_handle = std.math.maxInt(usize);
const windows_file_type_disk: u32 = 1;
const windows_file_attribute_reparse_point: u32 = 0x400;
const WindowsFileBasicInfo = extern struct {
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    attributes: u32,
};
extern "kernel32" fn CreateFileW(name: [*:0]const u16, access: u32, sharing: u32, security: ?*anyopaque, disposition: u32, flags: u32, template: ?*anyopaque) callconv(.winapi) usize;
extern "kernel32" fn GetFileType(handle: usize) callconv(.winapi) u32;
extern "kernel32" fn GetFileInformationByHandleEx(handle: usize, class: i32, info: *anyopaque, size: u32) callconv(.winapi) i32;
extern "kernel32" fn ReadFile(handle: usize, bytes: [*]u8, len: u32, count: *u32, overlapped: ?*anyopaque) callconv(.winapi) i32;
extern "kernel32" fn CloseHandle(handle: usize) callconv(.winapi) i32;

fn readFileWindows(path: [*:0]const u8, buf: []u8) ?[]u8 {
    if (comptime @import("builtin").os.tag != .windows) return null;
    const wide = std.unicode.utf8ToUtf16LeAllocZ(std.heap.page_allocator, std.mem.span(path)) catch return null;
    defer std.heap.page_allocator.free(wide);
    // OPEN_REPARSE_POINT makes the final-file check apply to the opened link
    // rather than silently reading a target outside the configured cache.
    const handle = CreateFileW(wide.ptr, 0x80000000, 0x7, null, 3, 0x00200000, null);
    if (handle == windows_invalid_handle) return null;
    defer _ = CloseHandle(handle);
    if (GetFileType(handle) != windows_file_type_disk) return null;
    var basic: WindowsFileBasicInfo = undefined;
    if (GetFileInformationByHandleEx(handle, 0, &basic, @sizeOf(WindowsFileBasicInfo)) == 0 or
        (basic.attributes & windows_file_attribute_reparse_point) != 0) return null;
    var total: usize = 0;
    while (total < buf.len) {
        var count: u32 = 0;
        if (ReadFile(handle, buf[total..].ptr, @intCast(@min(buf.len - total, std.math.maxInt(u32))), &count, null) == 0) return null;
        if (count == 0) break;
        total += @intCast(count);
    }
    return buf[0..total];
}

/// Blocking acquire on the tryLock-only `std.atomic.Mutex` (codebase idiom).
/// Cache contention is near-zero (one fetcher thread vs. rare fantasy commands).
fn lockSpin(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) std.Thread.yield() catch {};
}

fn sleepMs(ms: u32) void {
    if (comptime @import("builtin").os.tag != .linux) {
        @import("os_runtime.zig").sleepMillis(ms);
        return;
    }
    var req = linux.timespec{ .sec = @divTrunc(ms, 1000), .nsec = @as(isize, ms % 1000) * 1_000_000 };
    _ = linux.nanosleep(&req, null);
}

/// Resolve a news cache key ("src:<key>" / "cc:<CC>") to a feed URL.
pub fn newsUrlForKey(k: []const u8) ?[]const u8 {
    if (std.mem.startsWith(u8, k, "src:")) {
        const s = news_sources.sourceByKey(k["src:".len..]) orelse return null;
        return s.url;
    }
    if (std.mem.startsWith(u8, k, "cc:")) {
        const f = news_sources.countryFeed(k["cc:".len..]) orelse return null;
        return f.url;
    }
    return null;
}

fn copyHeadlines(e: *const NewsEntry, out: []u8, lines: [][]const u8) ?[][]const u8 {
    var off: usize = 0;
    var n: usize = 0;
    var src_off: usize = 0;
    while (n < e.count and n < lines.len) : (n += 1) {
        const len = e.lens[n];
        if (off + len > out.len) break;
        @memcpy(out[off .. off + len], e.text[src_off .. src_off + len]);
        lines[n] = out[off .. off + len];
        off += len;
        src_off += len;
    }
    if (n == 0) return null;
    return lines[0..n];
}

fn copyWeather(e: *const WeatherEntry, scratch: *WeatherScratch) WeatherView {
    const loc = copyInto(&scratch.loc, e.loc_buf[0..e.loc_len]);
    const desc = copyInto(&scratch.desc, e.desc_buf[0..e.desc_len]);
    const wind = copyInto(&scratch.wind_dir, e.wind_dir_buf[0..e.wind_dir_len]);
    const obs = copyInto(&scratch.obs, e.obs_buf[0..e.obs_len]);
    var view = WeatherView{
        .location = loc,
        .day_count = e.day_count,
        .reading = .{
            .temp_c = e.temp_c,
            .wind_kph = e.wind_kph,
            .precip_mm = e.precip_mm,
            .feels_c = e.feels_c,
            .humidity_pct = e.humidity,
            .pressure_hpa = e.pressure,
            .uv_index = e.uv,
            .visibility_km = e.visibility,
            .flags = e.flags,
            .desc = desc,
            .wind_dir = wind,
            .cloud_pct = e.cloud_pct,
            .has_cloud = e.has_cloud,
            .obs = obs,
            .rain_pct = e.rain_pct,
            .snow_pct = e.snow_pct,
            .thunder_pct = e.thunder_pct,
        },
    };
    for (e.days[0..e.day_count], 0..) |day, i| {
        view.days[i] = .{
            .label = copyInto(&scratch.day_labels[i], day.label_buf[0..day.label_len]),
            .desc = copyInto(&scratch.day_descs[i], day.desc_buf[0..day.desc_len]),
            .min_c = day.min_c,
            .max_c = day.max_c,
            .precip_mm = day.precip_mm,
            .has_precip = day.has_precip,
            .rain_pct = day.rain_pct,
            .snow_pct = day.snow_pct,
            .thunder_pct = day.thunder_pct,
            .sunrise = copyInto(&scratch.day_sunrise[i], day.sunrise_buf[0..day.sunrise_len]),
            .sunset = copyInto(&scratch.day_sunset[i], day.sunset_buf[0..day.sunset_len]),
        };
    }
    return view;
}

fn stamp(now: i64) i64 {
    return if (now == 0) 1 else now;
}

fn copyInto(dst: []u8, src: []const u8) []const u8 {
    const n = @min(dst.len, src.len);
    @memcpy(dst[0..n], src[0..n]);
    return dst[0..n];
}

fn copyKey(dst: *[max_key]u8, src: []const u8) usize {
    const n = @min(max_key, src.len);
    @memcpy(dst[0..n], src[0..n]);
    return n;
}

fn copyClamp(dst: anytype, src: []const u8) usize {
    const n = @min(dst.len, src.len);
    @memcpy(dst[0..n], src[0..n]);
    return n;
}

/// Lowercase + trim a key into `buf` (weather locations are case-insensitive;
/// news keys keep their `src:`/`cc:` prefix lowercased which is fine).
fn normalizeKey(s: []const u8, buf: []u8) []const u8 {
    const trimmed = std.mem.trim(u8, s, " \t\r\n");
    const n = @min(buf.len, trimmed.len);
    for (trimmed[0..n], 0..) |c, i| buf[i] = std.ascii.toLower(c);
    return buf[0..n];
}

// ---- tests ------------------------------------------------------------------

test "newsUrlForKey resolves source and country keys" {
    try std.testing.expectEqualStrings("https://feeds.bbci.co.uk/news/rss.xml", newsUrlForKey("src:bbc").?);
    try std.testing.expectEqualStrings("https://www.japantimes.co.jp/feed/", newsUrlForKey("cc:JP").?);
    try std.testing.expect(newsUrlForKey("src:nope") == null);
    try std.testing.expect(newsUrlForKey("garbage") == null);
}

test "cache miss enqueues and reports not-ready" {
    var svc = Service.init(std.testing.allocator, .{});
    // No worker thread started: requests just enqueue and return null.
    var scratch = WeatherScratch{};
    try std.testing.expect(svc.getWeather("Austin", &scratch) == null);
    // Same key again must not double-enqueue (entry now pending).
    try std.testing.expect(svc.getWeather("austin", &scratch) == null);
    try std.testing.expectEqual(@as(usize, 1), svc.job_count);
}

test "Windows geo checked startup refuses disabled and frozen workers then starts" {
    if (comptime @import("builtin").os.tag != .windows) return error.SkipZigTest;
    var disabled = Service.init(std.testing.allocator, .{ .weather_enabled = false, .news_enabled = false });
    try std.testing.expectError(error.NotConfigured, disabled.startChecked());
    var service = Service.init(std.testing.allocator, .{ .weather_enabled = false });
    const fence = try service.fenceProducers();
    try std.testing.expectError(error.ProducersFrozen, service.startChecked());
    try service.resumeProducers(fence);
    try service.startChecked();
    defer service.stop();
    try std.testing.expect(service.thread != null);
    try std.testing.expectError(error.AlreadyStarted, service.startChecked());
}

test "ready weather entry is served and localized by caller" {
    var svc = Service.init(std.testing.allocator, .{});
    {
        lockSpin(&svc.mutex);
        defer svc.mutex.unlock();
        const e = svc.reserveWeather("austin");
        e.temp_c = 22;
        e.wind_kph = 20;
        e.loc_len = copyClamp(&e.loc_buf, "Austin");
        e.desc_len = copyClamp(&e.desc_buf, "Partly cloudy");
        e.fetched_ms = platform.monotonicMillis();
        e.state = .ready;
    }
    var scratch = WeatherScratch{};
    const v = svc.getWeather("Austin", &scratch).?;
    var line: [128]u8 = undefined;
    const out = weather_units.renderLine(&line, v.location, v.reading, weather_units.forCountry("US"));
    try std.testing.expectEqualStrings("Austin: 72°F, Partly cloudy, wind 12 mph", out);
    try std.testing.expectEqual(@as(usize, 0), svc.job_count);
}

test "failed weather fetch retries after the backoff and keeps a ready row" {
    var svc = Service.init(std.testing.allocator, .{});
    var scratch = WeatherScratch{};
    try std.testing.expect(svc.getWeather("Austin", &scratch) == null);
    try std.testing.expectEqual(@as(usize, 1), svc.job_count);
    const job = svc.takeJob().?;
    try std.testing.expectEqual(@as(usize, 0), svc.job_count);
    svc.noteFetchFailure(.weather, job.key());
    try std.testing.expect(svc.getWeather("Austin", &scratch) == null);
    try std.testing.expectEqual(@as(usize, 0), svc.job_count);
    {
        lockSpin(&svc.mutex);
        defer svc.mutex.unlock();
        svc.findWeather("austin").?.fetched_ms = platform.monotonicMillis() - fetch_retry_ms;
    }
    try std.testing.expect(svc.getWeather("Austin", &scratch) == null);
    try std.testing.expectEqual(@as(usize, 1), svc.job_count);

    {
        lockSpin(&svc.mutex);
        defer svc.mutex.unlock();
        const e = svc.findWeather("austin").?;
        e.state = .ready;
        e.temp_c = 22;
        e.flags = weather_units.flag_rich;
        e.fetched_ms = 0;
    }
    svc.noteFetchFailure(.weather, "austin");
    {
        lockSpin(&svc.mutex);
        defer svc.mutex.unlock();
        const e = svc.findWeather("austin").?;
        try std.testing.expectEqual(State.ready, e.state);
        try std.testing.expectEqual(@as(f64, 22), e.temp_c);
        try std.testing.expect(e.fetched_ms != 0);
    }
    const served = svc.getWeather("Austin", &scratch).?;
    try std.testing.expectEqual(@as(f64, 22), served.reading.temp_c);
}

test "weather phase is in flight, then failed, then ready" {
    var svc = Service.init(std.testing.allocator, .{});
    try std.testing.expectEqual(CachePhase.absent, svc.weatherPhase("seattle"));
    var scratch = WeatherScratch{};
    try std.testing.expect(svc.getWeather("Seattle", &scratch) == null);
    try std.testing.expectEqual(CachePhase.inflight, svc.weatherPhase("seattle"));
    try std.testing.expect(svc.weatherBusy("Seattle"));
    const job = svc.takeJob().?;
    // The row stays in flight until the fetch stores a reading or stamps failure.
    try std.testing.expect(svc.weatherBusy("seattle"));
    svc.noteFetchFailure(.weather, job.key());
    try std.testing.expect(!svc.weatherBusy("Seattle"));
    try std.testing.expectEqual(CachePhase.failed, svc.weatherPhase("Seattle"));
    svc.testingReadyWeather("Seattle", 22, 20, "Partly cloudy", "Seattle");
    try std.testing.expectEqual(CachePhase.ready, svc.weatherPhase("seattle"));
    var notes: usize = 0;
    svc.fetch_done_ctx = &notes;
    svc.fetch_done = struct {
        fn bump(ctx: *anyopaque) void {
            const n: *usize = @ptrCast(@alignCast(ctx));
            n.* += 1;
        }
    }.bump;
    svc.noteFetchDone();
    svc.noteFetchDone();
    try std.testing.expectEqual(@as(usize, 2), notes);
}

test "classic weather row is served and queued for one rich refresh" {
    var svc = Service.init(std.testing.allocator, .{});
    {
        lockSpin(&svc.mutex);
        defer svc.mutex.unlock();
        const e = svc.reserveWeather("oslo");
        e.temp_c = 10;
        e.loc_len = copyClamp(&e.loc_buf, "Oslo");
        e.fetched_ms = platform.monotonicMillis() - fetch_retry_ms;
        e.state = .ready;
    }
    var scratch = WeatherScratch{};
    const first = svc.getWeather("Oslo", &scratch).?;
    try std.testing.expectEqual(@as(f64, 10), first.reading.temp_c);
    try std.testing.expectEqual(@as(usize, 1), svc.job_count);
    const second = svc.getWeather("oslo", &scratch).?;
    try std.testing.expectEqual(@as(f64, 10), second.reading.temp_c);
    try std.testing.expectEqual(@as(usize, 1), svc.job_count);
}

test "news store keeps five headlines and ignores an empty result" {
    var svc = Service.init(std.testing.allocator, .{ .max_headlines = 3 });
    try std.testing.expect(svc.storeNews("src:bbc", &.{ "a", "b", "c", "d", "e", "f" }));
    try std.testing.expectEqual(@as(usize, 5), svc.findNews("src:bbc").?.count);
    try std.testing.expect(!svc.storeNews("src:bbc", &.{}));
    try std.testing.expectEqual(@as(usize, 5), svc.findNews("src:bbc").?.count);
    var buf: [max_headline * max_headlines]u8 = undefined;
    var lines: [max_headlines][]const u8 = undefined;
    const got = svc.getNews("src:bbc", &buf, &lines).?;
    try std.testing.expectEqual(@as(usize, 5), got.len);
    try std.testing.expectEqualStrings("e", got[4]);
}

test "ready news entry returns its headlines" {
    var svc = Service.init(std.testing.allocator, .{});
    {
        lockSpin(&svc.mutex);
        defer svc.mutex.unlock();
        const e = svc.reserveNews("src:bbc");
        const items = [_][]const u8{ "First", "Second" };
        var off: usize = 0;
        for (items, 0..) |t, i| {
            @memcpy(e.text[off .. off + t.len], t);
            e.lens[i] = @intCast(t.len);
            off += t.len;
            e.count += 1;
        }
        e.fetched_ms = platform.monotonicMillis();
        e.state = .ready;
    }
    var buf: [256]u8 = undefined;
    var lines: [max_headlines][]const u8 = undefined;
    const got = svc.getNews("src:bbc", &buf, &lines).?;
    try std.testing.expectEqual(@as(usize, 2), got.len);
    try std.testing.expectEqualStrings("First", got[0]);
    try std.testing.expectEqualStrings("Second", got[1]);
}

pub const Execution = enum(u8) { unstarted, paused };
pub const DayCarry = struct {
    flags: u8 = 0,
    desc_len: u8 = 0,
    label_len: u8 = 0,
    min_bits: u64 = 0,
    max_bits: u64 = 0,
    precip_bits: u64 = 0,
    label: [10]u8 = @splat(0),
    desc: [32]u8 = @splat(0),
};
pub const WeatherCarry = struct {
    state: State = .empty,
    key: [max_key]u8 = @splat(0),
    key_len: u16 = 0,
    location: [max_loc]u8 = @splat(0),
    loc_len: u16 = 0,
    description: [max_desc]u8 = @splat(0),
    desc_len: u16 = 0,
    temp_c_bits: u64 = 0,
    wind_kph_bits: u64 = 0,
    fetched_ms: i64 = 0,
    flags: u8 = 0,
    humidity: u8 = 0,
    uv: u8 = 0,
    wind_dir_len: u8 = 0,
    wind_dir: [3]u8 = @splat(0),
    visibility: u16 = 0,
    pressure: u16 = 0,
    feels_bits: u64 = 0,
    precip_bits: u64 = 0,
    day_count: u8 = 0,
    days: [weather_units.max_days]DayCarry = .{ .{}, .{}, .{} },
};
pub const NewsCarry = struct {
    state: State = .empty,
    key: [max_key]u8 = @splat(0),
    key_len: u16 = 0,
    text: [max_headline * max_headlines]u8 = @splat(0),
    lens: [max_headlines]u16 = @splat(0),
    count: u8 = 0,
    fetched_ms: i64 = 0,
};
pub const JobCarry = struct {
    kind: JobKind,
    key: [max_key]u8 = @splat(0),
    key_len: u16 = 0,
};
pub const Snapshot = struct {
    allocator: std.mem.Allocator,
    weather: []WeatherCarry,
    news: []NewsCarry,
    jobs: []JobCarry,
    options_digest: [32]u8,
    execution: Execution,
    captured_monotonic_ms: i64,
    pub fn deinit(self: *Snapshot) void {
        self.allocator.free(self.weather);
        self.allocator.free(self.news);
        self.allocator.free(self.jobs);
        self.* = undefined;
    }
    pub fn validate(self: *const Snapshot, opts: Options, max_bytes: usize) !void {
        if (self.weather.len != weather_slots or self.news.len != news_slots or self.jobs.len > job_capacity) return error.InvalidState;
        if (!std.mem.eql(u8, &self.options_digest, &try optionsDigest(opts))) return error.ConfigMismatch;
        const bytes = @sizeOf(Snapshot) + weather_slots * @sizeOf(WeatherCarry) + news_slots * @sizeOf(NewsCarry) + self.jobs.len * @sizeOf(JobCarry);
        if (bytes > max_bytes) return error.Capacity;
        for (self.weather, 0..) |entry, i| {
            try validateKey(&entry.key, entry.key_len, entry.state == .empty);
            if (entry.loc_len > max_loc or entry.desc_len > max_desc) return error.InvalidState;
            if (!std.mem.allEqual(u8, entry.location[entry.loc_len..], 0) or !std.mem.allEqual(u8, entry.description[entry.desc_len..], 0)) return error.InvalidState;
            if (entry.state == .empty and (entry.loc_len != 0 or entry.desc_len != 0 or entry.temp_c_bits != 0 or entry.wind_kph_bits != 0 or entry.fetched_ms != 0)) return error.InvalidState;
            try validateWeatherDetail(entry);
            if (entry.state != .empty) for (self.weather[0..i]) |prior| {
                if (prior.state != .empty and std.mem.eql(u8, entry.key[0..entry.key_len], prior.key[0..prior.key_len])) return error.InvalidState;
            };
        }
        for (self.news, 0..) |entry, i| {
            try validateKey(&entry.key, entry.key_len, entry.state == .empty);
            if (entry.count > max_headlines) return error.InvalidState;
            var off: usize = 0;
            for (entry.lens[0..entry.count]) |len| {
                if (len > max_headline) return error.InvalidState;
                off += len;
            }
            if (!std.mem.allEqual(u16, entry.lens[entry.count..], 0) or !std.mem.allEqual(u8, entry.text[off..], 0)) return error.InvalidState;
            if (entry.state == .empty and (entry.count != 0 or entry.fetched_ms != 0)) return error.InvalidState;
            if (entry.state != .empty) for (self.news[0..i]) |prior| {
                if (prior.state != .empty and std.mem.eql(u8, entry.key[0..entry.key_len], prior.key[0..prior.key_len])) return error.InvalidState;
            };
        }
        for (self.jobs, 0..) |job, i| {
            try validateKey(&job.key, job.key_len, false);
            for (self.jobs[0..i]) |prior| if (prior.kind == job.kind and std.mem.eql(u8, prior.key[0..prior.key_len], job.key[0..job.key_len])) return error.InvalidState;
        }
    }
};
fn validateWeatherDetail(entry: WeatherCarry) !void {
    if (entry.wind_dir_len > 3 or entry.day_count > weather_units.max_days) return error.InvalidState;
    if (!std.mem.allEqual(u8, entry.wind_dir[entry.wind_dir_len..], 0)) return error.InvalidState;
    if ((entry.flags & weather_units.flag_humidity) == 0 and entry.humidity != 0) return error.InvalidState;
    if ((entry.flags & weather_units.flag_uv) == 0 and entry.uv != 0) return error.InvalidState;
    if ((entry.flags & weather_units.flag_visibility) == 0 and entry.visibility != 0) return error.InvalidState;
    if ((entry.flags & weather_units.flag_pressure) == 0 and entry.pressure != 0) return error.InvalidState;
    if ((entry.flags & weather_units.flag_feels) == 0 and entry.feels_bits != 0) return error.InvalidState;
    if ((entry.flags & weather_units.flag_precip) == 0 and entry.precip_bits != 0) return error.InvalidState;
    if ((entry.flags & weather_units.flag_wind_dir) == 0 and entry.wind_dir_len != 0) return error.InvalidState;
    if (entry.state == .empty and (entry.flags != 0 or entry.humidity != 0 or entry.uv != 0 or entry.wind_dir_len != 0 or entry.visibility != 0 or entry.pressure != 0 or entry.feels_bits != 0 or entry.precip_bits != 0 or entry.day_count != 0)) return error.InvalidState;
    for (entry.days, 0..) |day, i| {
        if ((day.flags & ~@as(u8, 1)) != 0 or @as(usize, day.label_len) > day.label.len or @as(usize, day.desc_len) > day.desc.len) return error.InvalidState;
        if (!std.mem.allEqual(u8, day.label[day.label_len..], 0) or !std.mem.allEqual(u8, day.desc[day.desc_len..], 0)) return error.InvalidState;
        if ((day.flags & 1) == 0 and day.precip_bits != 0) return error.InvalidState;
        if (i >= @as(usize, entry.day_count) and (day.flags != 0 or day.label_len != 0 or day.desc_len != 0 or day.min_bits != 0 or day.max_bits != 0 or day.precip_bits != 0)) return error.InvalidState;
    }
}
fn validateKey(key: *const [max_key]u8, len: usize, empty: bool) !void {
    if (len > max_key or (empty and len != 0) or (!empty and len == 0)) return error.InvalidState;
    if (!std.mem.allEqual(u8, key[len..], 0)) return error.InvalidState;
}
pub fn optionsDigest(opts: Options) ![32]u8 {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("onyx/companion/geo-config/v1");
    var numbers: [16]u8 = undefined;
    std.mem.writeInt(i64, numbers[0..8], opts.weather_ttl_ms, .big);
    std.mem.writeInt(i64, numbers[8..16], opts.news_ttl_ms, .big);
    hash.update(&numbers);
    hash.update(&.{ @intFromBool(opts.weather_enabled), @intFromBool(opts.news_enabled), @intFromBool(opts.news_insecure_tls), opts.max_headlines });
    try runtime_pause.hashBytes(&hash, opts.news_cache_dir);
    return hash.finalResult();
}

fn geoCaptureAllocation(allocator: std.mem.Allocator, service: *Service, token: runtime_pause.Token) !void {
    var snapshot = try service.capturePaused(allocator, token, 1024 * 1024);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 2), snapshot.jobs.len);
    try std.testing.expectEqual(@as(u8, 2), snapshot.news[0].count);
}

test "companion runtime GEO unstarted lazy membership is fenced without invented arrival" {
    var service = Service.init(std.testing.allocator, .{});
    try service.prepareColdResources(std.testing.io);
    defer service.stop();
    var scratch = WeatherScratch{};
    try std.testing.expect(service.getWeather("New York", &scratch) == null);
    const token = try service.requestPause(1);
    try std.testing.expectEqual(Execution.unstarted, try service.pauseExecution(token));
    service.start(); // actual lazy entry is blocked under the same lifecycle gate
    try std.testing.expect(service.thread == null);
    try std.testing.expectError(error.NotRunning, service.awaitPaused(token, std.Io.Clock.Timestamp.now(std.testing.io, .awake)));
    var snapshot = try service.captureUnstarted(std.testing.allocator, 1024 * 1024);
    defer snapshot.deinit();
    try std.testing.expectEqual(Execution.unstarted, snapshot.execution);
    try std.testing.expectEqual(@as(usize, 1), snapshot.jobs.len);
    try std.testing.expectEqual(State.pending, snapshot.weather[0].state);
    try service.resumePaused(token);
    try std.testing.expectEqual(@as(u64, 0), service.lazy_pause_epoch);
}

test "companion runtime GEO real gated pause carries all caches news FIFO and OOM retry" {
    var service = Service.init(std.testing.allocator, .{});
    try service.prepareColdResources(std.testing.io);
    const specs = [_]runtime_pause.start_gate.ParticipantSpec{.{ .kind = .geo, .instance = 0, .owner_identity = &service }};
    const gate = runtime_pause.start_gate.create(std.testing.allocator, std.testing.io, &specs) catch |err| {
        service.stop();
        return err;
    };
    defer {
        service.requestStopAndWake();
        if (gate.view.inspect().phase == .preparing) gate.control.cancelAllAndJoin() else gate.control.joinAll();
        service.detachAfterJoined() catch unreachable;
        service.stop();
        gate.control.destroyJoined();
    }
    service.enqueue(.weather, "oslo");
    try std.testing.expect(service.storeNews("src:bbc", &.{ "first title", "second title" }));
    service.enqueue(.news, "src:bbc");
    const token = try service.requestPause(1);
    try service.prepareDormantWorker(gate.control, gate.view, try gate.view.slot(.geo, 0, &service));
    try gate.control.awaitAllParked(std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    try std.testing.expectError(error.NotPrepared, service.requireActivated());
    gate.control.releaseAll();
    try service.awaitPaused(token, std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    try service.requireActivated();
    try std.testing.checkAllAllocationFailures(std.testing.allocator, geoCaptureAllocation, .{ &service, token });
    var snapshot = try service.capturePaused(std.testing.allocator, token, 1024 * 1024);
    defer snapshot.deinit();
    var restored = Service.init(std.testing.allocator, .{});
    defer restored.stop();
    try restored.restoreSnapshot(&snapshot, 1024 * 1024);
    try std.testing.expectEqual(@as(usize, 2), restored.job_count);
    try std.testing.expectEqualStrings("oslo", restored.jobs[0].key());
    try std.testing.expectEqualStrings("src:bbc", restored.jobs[1].key());
    try std.testing.expectEqual(@as(usize, 2), restored.news[0].count);
    try std.testing.expectEqualSlices(u8, "first titlesecond title", restored.news[0].text[0.."first titlesecond title".len]);
    snapshot.news[0].count = max_headlines + 1;
    try std.testing.expectError(error.InvalidState, restored.restoreSnapshot(&snapshot, 1024 * 1024));
    try std.testing.expectEqual(@as(usize, 2), restored.news[0].count);
    snapshot.news[0].count = 2;
    snapshot.options_digest[0] ^= 1;
    try std.testing.expectError(error.ConfigMismatch, restored.restoreSnapshot(&snapshot, 1024 * 1024));
    snapshot.options_digest[0] ^= 1;
    try std.testing.expectError(error.Capacity, service.capturePaused(std.testing.allocator, token, 1));
    try std.testing.expectEqual(@as(usize, 2), service.job_count);
}

fn cacheReadChildExit(code: u8) noreturn {
    if (comptime @import("builtin").os.tag == .linux) std.os.linux.exit_group(code) else std.posix.system._exit(code);
}
fn cacheReadChildWait(pid: std.posix.pid_t, status: *i32, nohang: bool) !bool {
    const options: u32 = if (nohang) std.posix.W.NOHANG else 0;
    if (comptime @import("builtin").os.tag == .linux) {
        const result = std.os.linux.wait4(pid, status, options, null);
        return switch (std.posix.errno(result)) {
            .SUCCESS => result != 0,
            .INTR => false,
            else => error.TestUnexpectedResult,
        };
    } else {
        const result = std.posix.system.waitpid(pid, status, @intCast(options));
        if (result < 0) {
            if (std.posix.errno(result) == .INTR) return false;
            return error.TestUnexpectedResult;
        }
        return result != 0;
    }
}
test "companion runtime geo cache regular control and FIFO finite refusal" {
    // Fork/exec-based child reads; no `fork` on Windows.
    if (comptime @import("builtin").os.tag == .windows) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const control = try tmp.dir.createFile(std.testing.io, "cache-control", .{});
    try control.writePositionalAll(std.testing.io, "actual regular", 0);
    control.close(std.testing.io);
    var fifo_buf: [256]u8 = undefined;
    const fifo_path = try std.fmt.bufPrint(&fifo_buf, ".zig-cache/tmp/{s}/cache-fifo", .{tmp.sub_path});
    const made = try std.process.run(std.testing.allocator, std.testing.io, .{ .argv = &.{ "mkfifo", fifo_path } });
    defer std.testing.allocator.free(made.stdout);
    defer std.testing.allocator.free(made.stderr);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, made.term);
    for ([_][]const u8{ "cache-control", "cache-fifo" }, 0..) |name, index| {
        var path_buf: [256]u8 = undefined;
        const printed = try std.fmt.bufPrint(path_buf[0 .. path_buf.len - 1], ".zig-cache/tmp/{s}/{s}", .{ tmp.sub_path, name });
        path_buf[printed.len] = 0;
        const path = path_buf[0..printed.len :0];
        const pid: std.posix.pid_t = if (comptime @import("builtin").os.tag == .linux) block: {
            const result = std.os.linux.fork();
            if (std.posix.errno(result) != .SUCCESS) return error.TestUnexpectedResult;
            break :block @intCast(result);
        } else std.posix.system.fork();
        if (pid < 0) return error.TestUnexpectedResult;
        if (pid == 0) {
            // The function is raw syscall-only; no inherited std.Io/thread locks.
            var buf: [64]u8 = undefined;
            const actual = readFileZ(path, &buf);
            if (index == 0) {
                const bytes = actual orelse cacheReadChildExit(12);
                if (!std.mem.eql(u8, bytes, "actual regular")) cacheReadChildExit(13);
            } else if (actual != null) cacheReadChildExit(14);
            cacheReadChildExit(0);
        }
        var reaped = false;
        defer if (!reaped) cacheReadKillReap(pid);
        const deadline = platform.monotonicMillis() + 2000;
        var status: i32 = 0;
        while (!(try cacheReadChildWait(pid, &status, true))) {
            if (platform.monotonicMillis() >= deadline) return error.TestUnexpectedResult;
            try std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake);
        }
        reaped = true;
        try std.testing.expectEqual(@as(i32, 0), status);
    }
}

test "Windows geo news cache reads regular UTF-8 files and rejects reparse points" {
    if (comptime @import("builtin").os.tag != .windows) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const control = try tmp.dir.createFile(std.testing.io, "src_bbc.txt", .{});
    try control.writePositionalAll(std.testing.io, "# updater note\r\nFirst headline\r\nSecond headline\n", 0);
    control.close(std.testing.io);
    const unicode = try tmp.dir.createFile(std.testing.io, "news-東京.txt", .{});
    try unicode.writePositionalAll(std.testing.io, "UTF-8 path", 0);
    unicode.close(std.testing.io);

    const cache_dir = try std.fmt.allocPrint(std.testing.allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer std.testing.allocator.free(cache_dir);
    var service = Service.init(std.testing.allocator, .{ .news_cache_dir = cache_dir });
    try std.testing.expect(service.fetchNewsFromFile("src:bbc"));
    var output: [256]u8 = undefined;
    var lines: [max_headlines][]const u8 = undefined;
    const headlines = service.getNews("src:bbc", &output, &lines) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 2), headlines.len);
    try std.testing.expectEqualStrings("First headline", headlines[0]);
    try std.testing.expectEqualStrings("Second headline", headlines[1]);
    try std.testing.expect(!service.fetchNewsFromFile("src:../../escape"));
    try std.testing.expect(service.findNews("src:../../escape") == null);

    var path_buf: [512]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&path_buf, "{s}/news-東京.txt", .{cache_dir}, 0);
    var read_buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("UTF-8 path", readFileZ(path, &read_buf) orelse return error.TestUnexpectedResult);
    const directory = try std.fmt.bufPrintSentinel(&path_buf, "{s}", .{cache_dir}, 0);
    try std.testing.expect(readFileZ(directory, &read_buf) == null);

    const linked = blk: {
        tmp.dir.symLink(std.testing.io, "src_bbc.txt", "src_guardian.txt", .{}) catch |err| switch (err) {
            error.AccessDenied, error.PermissionDenied => break :blk false,
            else => return err,
        };
        break :blk true;
    };
    if (linked) {
        const link_path = try std.fmt.bufPrintSentinel(&path_buf, "{s}/src_guardian.txt", .{cache_dir}, 0);
        try std.testing.expect(readFileZ(link_path, &read_buf) == null);
    }
}

fn cacheReadKillReap(pid: std.posix.pid_t) void {
    _ = std.posix.system.kill(pid, std.posix.SIG.KILL);
    var status: i32 = 0;
    while (true) {
        const done = cacheReadChildWait(pid, &status, false) catch return;
        if (done) return;
    }
}

test "companion runtime producer fence GEO carries accepted lazy FIFO and prevents late worker start" {
    var service = Service.init(std.testing.allocator, .{});
    try service.prepareColdResources(std.testing.io);
    defer service.stop();
    var scratch = WeatherScratch{};
    try std.testing.expect(service.getWeather("New York", &scratch) == null);
    const fence = try service.fenceProducers();
    try std.testing.expect(service.getWeather("London", &scratch) == null);
    service.start();
    try std.testing.expect(service.thread == null);
    try std.testing.expect(service.findWeather("london") == null);
    const cut = try service.inspectFrozen(fence, null);
    try std.testing.expectEqual(Execution.unstarted, cut.execution);
    try std.testing.expectEqual(@as(usize, 1), cut.queued);
    var snapshot = try service.captureFrozen(std.testing.allocator, fence, null, 1024 * 1024);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 1), snapshot.jobs.len);
    try service.resumeProducers(fence);
    try std.testing.expect(service.getWeather("London", &scratch) == null);
    const next = try service.fenceProducers();
    try std.testing.expectError(error.InvalidProducerFence, service.inspectFrozen(fence, null));
    try std.testing.expectEqual(@as(usize, 2), (try service.inspectFrozen(next, null)).queued);
}

/// Loopback TLS 1.3 feed server for the news trust tests (Linux sockets).
const NewsTlsFixture = struct {
    const tls_server = @import("../crypto/tls_server.zig");
    const native_io = @import("http_fetch/native_io.zig");
    const max_tls_record = @import("http_fetch/tls_exchange.zig").max_tls_record;

    listen_fd: linux.fd_t,
    port: u16,

    fn open() !NewsTlsFixture {
        const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        if (posix.errno(rc) != .SUCCESS) return error.SkipZigTest;
        const fd: linux.fd_t = @intCast(rc);
        errdefer _ = linux.close(fd);
        var addr: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
        if (posix.errno(linux.bind(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.SkipZigTest;
        if (posix.errno(linux.listen(fd, 4)) != .SUCCESS) return error.SkipZigTest;
        var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
        if (posix.errno(linux.getsockname(fd, @ptrCast(&addr), &len)) != .SUCCESS) return error.TestUnexpectedResult;
        return .{ .listen_fd = fd, .port = std.mem.bigToNative(u16, addr.port) };
    }

    fn close(self: *NewsTlsFixture) void {
        _ = linux.close(self.listen_fd);
    }

    fn pendingConnection(self: *const NewsTlsFixture) bool {
        var pfd = [_]linux.pollfd{.{ .fd = self.listen_fd, .events = linux.POLL.IN, .revents = 0 }};
        return linux.poll(&pfd, 1, 0) != 0;
    }

    const Worker = struct {
        listen_fd: linux.fd_t,
        chain: []const []const u8,
        key_pair: std.crypto.sign.Ed25519.KeyPair,
        expect_http: bool,
        request_seen: bool = false,
        alert_seen: bool = false,
        failure: ?anyerror = null,

        fn run(self: *Worker) void {
            self.exchange() catch |err| {
                self.failure = err;
            };
        }

        fn readExact(fd: linux.fd_t, bytes: []u8) !void {
            var off: usize = 0;
            while (off < bytes.len) off += try native_io.readSome(fd, bytes[off..]);
        }

        fn record(fd: linux.fd_t, buffer: []u8) ![]u8 {
            try readExact(fd, buffer[0..5]);
            const len = 5 + @as(usize, std.mem.readInt(u16, buffer[3..5], .big));
            if (len > buffer.len) return error.TestUnexpectedResult;
            try readExact(fd, buffer[5..len]);
            return buffer[0..len];
        }

        fn exchange(self: *Worker) !void {
            var pfd = [_]linux.pollfd{.{ .fd = self.listen_fd, .events = linux.POLL.IN, .revents = 0 }};
            if (linux.poll(&pfd, 1, 3000) != 1) return error.TestUnexpectedResult;
            const arc = linux.accept4(self.listen_fd, null, null, linux.SOCK.CLOEXEC);
            if (posix.errno(arc) != .SUCCESS) return error.TestUnexpectedResult;
            const fd: linux.fd_t = @intCast(arc);
            defer _ = linux.close(fd);
            try native_io.setRecvTimeout(fd, 3000);
            var engine = try tls_server.Server.init(std.heap.page_allocator, .{
                .cert_chain = self.chain,
                .signing_key = self.key_pair,
            });
            defer engine.deinit();
            var buffer: [max_tls_record]u8 = undefined;
            while (!engine.handshakeDone()) {
                switch (try engine.feed(try record(fd, &buffer))) {
                    .bytes_to_send => |bytes| {
                        defer std.heap.page_allocator.free(bytes);
                        try native_io.writeAll(fd, bytes);
                    },
                    .need_more => {},
                }
                if (!self.expect_http) {
                    // RFC 8446 §4.4.2.4 / §6.2: an untrusted chain makes the
                    // client abort with a fatal alert before application data.
                    try std.testing.expectError(error.TlsAlert, engine.feed(try record(fd, &buffer)));
                    self.alert_seen = true;
                    return;
                }
            }
            const request = try engine.decrypt(try record(fd, &buffer));
            defer std.heap.page_allocator.free(request);
            self.request_seen = std.mem.startsWith(u8, request, "GET /feed HTTP/1.1\r\n");
            const response = try engine.encrypt("HTTP/1.1 200 OK\r\nContent-Type: application/rss+xml\r\nConnection: close\r\n\r\n" ++
                "<rss><channel><item><title>Loopback headline</title></item></channel></rss>");
            defer std.heap.page_allocator.free(response);
            try native_io.writeAll(fd, response);
            // The body has no length framing, so it ends at close_notify
            // (RFC 8446 §6.1); a bare TCP close would be truncation.
            const bye = try engine.closeNotify();
            defer std.heap.page_allocator.free(bye);
            try native_io.writeAll(fd, bye);
        }
    };
};

fn newsTestCert(buf: []u8, seed: u8, kp: std.crypto.sign.Ed25519.KeyPair) ![]const u8 {
    const selfsign = @import("../proto/x509_selfsign.zig");
    return selfsign.buildSelfSigned(buf, .{
        .common_name = "127.0.0.1",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ seed, 1 },
        .key_pair = kp,
        .ip_addresses = &.{&.{ 127, 0, 0, 1 }},
        .is_ca = true,
    });
}

fn writeTestBundle(dir: std.Io.Dir, name: []const u8, der: []const u8) !void {
    const pem = @import("../proto/pem.zig");
    var pem_buf: [4096]u8 = undefined;
    const text = try pem.encode(&pem_buf, "CERTIFICATE", der);
    var file_buf: [4200]u8 = undefined;
    const body = try std.fmt.bufPrint(&file_buf, "# test bundle\n{s}\n", .{text});
    try dir.writeFile(std.testing.io, .{ .sub_path = name, .data = body });
}

fn runNewsFetch(service: *Service, fixture: *const NewsTlsFixture, url: []const u8, chain: []const []const u8, kp: std.crypto.sign.Ed25519.KeyPair, expect_http: bool, worker: *NewsTlsFixture.Worker) anyerror![]u8 {
    worker.* = .{ .listen_fd = fixture.listen_fd, .chain = chain, .key_pair = kp, .expect_http = expect_http };
    const thread = try std.Thread.spawn(.{}, NewsTlsFixture.Worker.run, .{worker});
    const resp = service.fetchNewsUrl(url);
    thread.join();
    if (worker.failure) |err| {
        if (resp) |r| service.allocator.free(r) else |_| {}
        return err;
    }
    return resp;
}

test "news live fetch verifies against news_ca_bundle and fails closed on a wrong bundle" {
    if (comptime builtin_os != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const server_kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x47));
    const other_kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x48));
    var cert_buf: [2048]u8 = undefined;
    const cert = try newsTestCert(&cert_buf, 0x47, server_kp);
    var other_buf: [2048]u8 = undefined;
    const other = try newsTestCert(&other_buf, 0x48, other_kp);
    try writeTestBundle(tmp.dir, "good.pem", cert);
    try writeTestBundle(tmp.dir, "wrong.pem", other);
    var good_path_buf: [256]u8 = undefined;
    const good_path = try std.fmt.bufPrint(&good_path_buf, ".zig-cache/tmp/{s}/good.pem", .{tmp.sub_path});
    var wrong_path_buf: [256]u8 = undefined;
    const wrong_path = try std.fmt.bufPrint(&wrong_path_buf, ".zig-cache/tmp/{s}/wrong.pem", .{tmp.sub_path});

    var fixture = try NewsTlsFixture.open();
    defer fixture.close();
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "https://127.0.0.1:{d}/feed", .{fixture.port});
    const chain = [_][]const u8{cert};
    var worker: NewsTlsFixture.Worker = undefined;

    // Trusted bundle: verification succeeds with news_insecure_tls off.
    {
        var service = Service.init(a, .{ .news_ca_bundle = good_path, .allow_private_ips_for_test = true });
        defer service.deinit();
        const resp = try runNewsFetch(&service, &fixture, url, &chain, server_kp, true, &worker);
        defer a.free(resp);
        try std.testing.expect(worker.request_seen);
        const body = geo_fetch.httpPayload(resp) orelse return error.TestUnexpectedResult;
        var items: [max_headlines]geo_fetch.RssItem = undefined;
        const got = geo_fetch.parseRssItems(body, &items);
        try std.testing.expectEqual(@as(usize, 1), got.len);
        try std.testing.expectEqualStrings("Loopback headline", got[0].title);
        try std.testing.expectEqual(Service.NewsTrustState.ready, service.news_trust.state);
    }

    // Wrong bundle: the handshake aborts before any HTTP request.
    {
        var service = Service.init(a, .{ .news_ca_bundle = wrong_path, .allow_private_ips_for_test = true });
        defer service.deinit();
        const resp = runNewsFetch(&service, &fixture, url, &chain, server_kp, false, &worker);
        defer if (resp) |r| a.free(r) else |_| {};
        try std.testing.expectError(error.UnknownCa, resp);
        try std.testing.expect(worker.alert_seen and !worker.request_seen);
        try std.testing.expect(!fixture.pendingConnection()); // no TLS 1.2 or plaintext retry
    }

    // Escape hatch: news_insecure_tls never consults the bundle.
    {
        var service = Service.init(a, .{ .news_insecure_tls = true, .news_ca_bundle = "/nonexistent/onyx-geo.pem", .allow_private_ips_for_test = true });
        defer service.deinit();
        const resp = try runNewsFetch(&service, &fixture, url, &chain, server_kp, true, &worker);
        defer a.free(resp);
        try std.testing.expect(worker.request_seen);
        try std.testing.expectEqual(Service.NewsTrustState.unloaded, service.news_trust.state);
    }

    // Default SSRF guard refuses loopback before connecting.
    {
        var service = Service.init(a, .{ .news_ca_bundle = good_path });
        defer service.deinit();
        try std.testing.expectError(error.DisallowedEgressAddress, service.fetchNewsUrl(url));
        try std.testing.expect(!fixture.pendingConnection());
    }
}

test "news live fetch refuses to connect when the CA bundle is unusable" {
    if (comptime builtin_os != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "empty.pem", .data = "no certificates here\n" });
    var empty_path_buf: [256]u8 = undefined;
    const empty_path = try std.fmt.bufPrint(&empty_path_buf, ".zig-cache/tmp/{s}/empty.pem", .{tmp.sub_path});
    var missing_path_buf: [256]u8 = undefined;
    const missing_path = try std.fmt.bufPrint(&missing_path_buf, ".zig-cache/tmp/{s}/missing.pem", .{tmp.sub_path});

    var fixture = try NewsTlsFixture.open();
    defer fixture.close();
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "https://127.0.0.1:{d}/feed", .{fixture.port});

    const cases = [_]Options{
        .{ .news_ca_bundle = missing_path },
        .{ .news_ca_bundle = empty_path },
        .{ .news_ca_bundle = empty_path, .news_ca_bundle_max_bytes = 4 }, // over the bound
        .{ .news_ca_bundle = "" },
    };
    for (cases) |opts| {
        var service = Service.init(a, opts);
        defer service.deinit();
        try std.testing.expectError(error.NoTrustAnchors, service.fetchNewsUrl(url));
        try std.testing.expectEqual(Service.NewsTrustState.failed, service.news_trust.state);
        // Sticky: a second fetch still refuses, never reverting to insecure.
        try std.testing.expectError(error.NoTrustAnchors, service.fetchNewsUrl(url));
    }
    try std.testing.expect(!fixture.pendingConnection());

    // Weather fetch over HTTPS also fails closed when the CA bundle is unusable.
    var weather_svc = Service.init(a, .{ .news_ca_bundle = missing_path });
    defer weather_svc.deinit();
    try std.testing.expect(!weather_svc.tryFetchWeather("oslo"));
    try std.testing.expectEqual(Service.NewsTrustState.failed, weather_svc.news_trust.state);
}

test "news CA bundle load is bounded and frees on failure" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x49));
    var cert_buf: [2048]u8 = undefined;
    try writeTestBundle(tmp.dir, "one.pem", try newsTestCert(&cert_buf, 0x49, kp));
    var path_buf: [256]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, ".zig-cache/tmp/{s}/one.pem", .{tmp.sub_path});
    var store = try loadBundle(a, path, ca_bundle.default_max_bytes);
    defer store.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), store.slice().len);
    try std.testing.expectError(error.FileTooBig, loadBundle(a, path, 16));
    try std.testing.expectError(error.Unreadable, loadBundle(a, ".zig-cache/tmp", ca_bundle.default_max_bytes));
    try std.testing.checkAllAllocationFailures(a, struct {
        fn run(alloc: std.mem.Allocator, p: []const u8) !void {
            var s = try loadBundle(alloc, p, 64 * 1024);
            s.deinit(alloc);
        }
    }.run, .{path});
}

const builtin_os = @import("builtin").os.tag;
