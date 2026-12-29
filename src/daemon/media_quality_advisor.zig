// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Media pre-call soundcheck, participant health grading, adaptive video
//! layout planning, and screen-share content profile hints (V01, V05, V06, V11,
//! C04, C06, C07).
//!
//! Pure, deterministic, allocation-free advisor logic plus `MEDIA` subcommand
//! handlers (`SOUNDCHECK`, `HEALTH`, `LAYOUT`, `CONTENT`) extracted from the
//! core server dispatch table to keep control-plane logic modular and
//! independently testable in Debug and ReleaseSafe modes.

const std = @import("std");
const media_room = @import("media_room.zig");
const media_abr_controller = @import("media_abr_controller.zig");

pub const Grade = enum {
    excellent,
    good,
    fair,
    poor,

    pub fn label(self: Grade) []const u8 {
        return @tagName(self);
    }
};

pub const SoundcheckInput = struct {
    peak_dbfs: i16 = -12,
    noise_floor_dbfs: i16 = -55,
    rtt_ms: u16 = 30,
    jitter_ms: u16 = 5,
    loss_pct: u8 = 0,
};

pub const SoundcheckReport = struct {
    grade: Grade,
    snr_db: i16,
    advice: []const u8,
};

/// Evaluate microphone gain, ambient SNR, and network path readiness prior to
/// joining a call (V01/C04). Zero heap allocation; bounded deterministic checks.
pub fn evaluateSoundcheck(input: SoundcheckInput) SoundcheckReport {
    const peak_dbfs: i16 = std.math.clamp(input.peak_dbfs, -120, 20);
    const noise_floor_dbfs: i16 = std.math.clamp(input.noise_floor_dbfs, -120, 20);
    const snr_i32: i32 = @as(i32, peak_dbfs) - @as(i32, noise_floor_dbfs);
    const snr_db: i16 = @intCast(std.math.clamp(snr_i32, std.math.minInt(i16), std.math.maxInt(i16)));
    if (peak_dbfs > -3) {
        return .{ .grade = .poor, .snr_db = snr_db, .advice = "clipping" };
    }
    if (peak_dbfs < -45) {
        return .{ .grade = .poor, .snr_db = snr_db, .advice = "too_quiet" };
    }
    if (input.loss_pct >= 8) {
        return .{ .grade = .poor, .snr_db = snr_db, .advice = "high_loss" };
    }
    if (snr_db < 15) {
        return .{ .grade = .fair, .snr_db = snr_db, .advice = "noisy_mic" };
    }
    if (input.rtt_ms >= 250) {
        return .{ .grade = .fair, .snr_db = snr_db, .advice = "high_rtt" };
    }
    if (input.jitter_ms >= 40 or input.loss_pct >= 3) {
        return .{ .grade = .fair, .snr_db = snr_db, .advice = "high_jitter" };
    }
    if (input.loss_pct == 0 and input.rtt_ms <= 60 and input.jitter_ms <= 12 and snr_db >= 28) {
        return .{ .grade = .excellent, .snr_db = snr_db, .advice = "ready" };
    }
    return .{ .grade = .good, .snr_db = snr_db, .advice = "ready" };
}

pub const ParticipantHealthInput = struct {
    quality: media_room.Quality = .{},
    abr: ?media_abr_controller.ReceiverState = null,
};

pub const HealthReport = struct {
    grade: Grade,
    advice: []const u8,
};

/// Combine reported SFU transport quality and stateful ABR governor signals
/// into one participant health verdict (V05/C07).
pub fn evaluateParticipantHealth(input: ParticipantHealthInput) HealthReport {
    const q = input.quality;
    const suppressed_kf = if (input.abr) |a| a.suppressed_keyframes else 0;
    const rate_limited = if (input.abr) |a| a.rate_limited_reports else 0;

    if (q.loss_pct >= 8 or q.rtt_ms >= 350 or rate_limited >= 5) {
        return .{
            .grade = .poor,
            .advice = if (q.loss_pct >= 8) "packet_loss" else if (rate_limited >= 5) "abr_flood" else "high_rtt",
        };
    }
    if (q.loss_pct >= 3 or q.rtt_ms >= 150 or suppressed_kf >= 3) {
        return .{
            .grade = .fair,
            .advice = if (suppressed_kf >= 3) "keyframe_throttled" else "elevated_latency",
        };
    }
    if (q.loss_pct == 0 and q.rtt_ms <= 60 and q.bitrate_kbps >= 600) {
        return .{ .grade = .excellent, .advice = "optimal" };
    }
    return .{ .grade = .good, .advice = "steady" };
}

pub const LayoutMode = enum {
    speaker,
    grid,
    stage,
    screen_focus,

    pub fn parse(raw: []const u8) ?LayoutMode {
        if (std.ascii.eqlIgnoreCase(raw, "speaker")) return .speaker;
        if (std.ascii.eqlIgnoreCase(raw, "grid")) return .grid;
        if (std.ascii.eqlIgnoreCase(raw, "stage")) return .stage;
        if (std.ascii.eqlIgnoreCase(raw, "screen") or std.ascii.eqlIgnoreCase(raw, "screen_focus")) return .screen_focus;
        return null;
    }

    pub fn label(self: LayoutMode) []const u8 {
        return @tagName(self);
    }
};

pub const LayoutRequest = struct {
    mode: LayoutMode = .grid,
    video_publishers: u16 = 0,
    screen_active: bool = false,
    max_tiles: u16 = 9,
    budget_kbps: u32 = 2_400,
};

pub const LayoutPlan = struct {
    effective_mode: LayoutMode,
    visible_tiles: u16,
    per_tile_kbps: u32,
    audio_only_fallback: bool,
};

/// Compute adaptive video tile count and per-tile bitrate allocation inside a
/// viewport bandwidth ceiling (V06/C06). Guarantees non-zero budget does not
/// exceed total `budget_kbps` and enters audio-only fallback below 120 kbps.
pub fn planLayout(req: LayoutRequest) LayoutPlan {
    if (req.budget_kbps < 120) {
        return .{
            .effective_mode = .speaker,
            .visible_tiles = 0,
            .per_tile_kbps = 0,
            .audio_only_fallback = true,
        };
    }
    const mode: LayoutMode = if (req.screen_active and req.mode != .grid) .screen_focus else if (req.screen_active and req.mode == .grid and req.video_publishers <= 4) .stage else req.mode;
    const cap_by_bw: u16 = @intCast(@max(@as(u32, 1), @min(@as(u32, 25), req.budget_kbps / 150)));
    const wanted: u16 = switch (mode) {
        .speaker => if (req.video_publishers > 0) 1 else 0,
        .screen_focus => 1,
        .stage => @min(req.video_publishers, @min(req.max_tiles, @as(u16, 4))),
        .grid => @min(req.video_publishers, req.max_tiles),
    };
    const tiles: u16 = @min(wanted, cap_by_bw);
    const per_tile: u32 = if (tiles == 0) 0 else @min(@as(u32, 2_500), req.budget_kbps / tiles);
    return .{
        .effective_mode = mode,
        .visible_tiles = tiles,
        .per_tile_kbps = per_tile,
        .audio_only_fallback = false,
    };
}

pub const ContentKind = enum {
    camera,
    motion,
    detail,
    text,
    slides,

    pub fn parse(raw: []const u8) ?ContentKind {
        if (std.ascii.eqlIgnoreCase(raw, "camera")) return .camera;
        if (std.ascii.eqlIgnoreCase(raw, "motion")) return .motion;
        if (std.ascii.eqlIgnoreCase(raw, "detail")) return .detail;
        if (std.ascii.eqlIgnoreCase(raw, "text")) return .text;
        if (std.ascii.eqlIgnoreCase(raw, "slides")) return .slides;
        return null;
    }

    pub fn label(self: ContentKind) []const u8 {
        return @tagName(self);
    }
};

pub const ContentProfile = struct {
    kind: ContentKind,
    target_fps: u8,
    min_kbps: u32,
    max_kbps: u32,
    keyframe_secs: u8,
    priority: []const u8,
};

/// Select encoding frame-rate, bitrate envelope, and keyframe cadence hints
/// based on capture content kind (V11).
pub fn recommendContentProfile(kind: ContentKind) ContentProfile {
    return switch (kind) {
        .camera => .{ .kind = .camera, .target_fps = 30, .min_kbps = 250, .max_kbps = 1_800, .keyframe_secs = 2, .priority = "balanced" },
        .motion => .{ .kind = .motion, .target_fps = 60, .min_kbps = 600, .max_kbps = 3_500, .keyframe_secs = 2, .priority = "framerate" },
        .detail => .{ .kind = .detail, .target_fps = 15, .min_kbps = 400, .max_kbps = 2_400, .keyframe_secs = 4, .priority = "resolution" },
        .text => .{ .kind = .text, .target_fps = 5, .min_kbps = 180, .max_kbps = 1_200, .keyframe_secs = 6, .priority = "sharpness" },
        .slides => .{ .kind = .slides, .target_fps = 10, .min_kbps = 200, .max_kbps = 1_400, .keyframe_secs = 5, .priority = "resolution" },
    };
}

fn parseKvInt(comptime T: type, params: []const []const u8, prefix: []const u8) ?T {
    for (params) |p| {
        if (std.mem.startsWith(u8, p, prefix)) {
            return std.fmt.parseInt(T, p[prefix.len..], 10) catch return null;
        }
    }
    return null;
}

/// Evaluate and reply to `MEDIA SOUNDCHECK` for either a pre-join target (`*`)
/// or a channel membership-gated target.
pub fn handleSoundcheck(self: anytype, conn: anytype, target: []const u8, kv_params: []const []const u8) !void {
    const input = SoundcheckInput{
        .peak_dbfs = parseKvInt(i16, kv_params, "peak=") orelse -12,
        .noise_floor_dbfs = parseKvInt(i16, kv_params, "noise=") orelse -55,
        .rtt_ms = parseKvInt(u16, kv_params, "rtt=") orelse 30,
        .jitter_ms = parseKvInt(u16, kv_params, "jitter=") orelse 5,
        .loss_pct = parseKvInt(u8, kv_params, "loss=") orelse 0,
    };
    const report = evaluateSoundcheck(input);
    var buf: [256]u8 = undefined;
    const detail = std.fmt.bufPrint(&buf, "grade={s} snr_db={d} advice={s}", .{
        report.grade.label(),
        report.snr_db,
        report.advice,
    }) catch return;
    try self.sendMediaEventReply(conn, "SOUNDCHECK", target, detail);
}

/// Dispatch `MEDIA SOUNDCHECK`, `MEDIA HEALTH`, `MEDIA LAYOUT`, and
/// `MEDIA CONTENT` once `media_cmd.handle` has validated channel existence and
/// membership.
pub fn handleSubcommand(self: anytype, conn: anytype, channel: []const u8, sub: []const u8, params: []const []const u8) !bool {
    const trailing = if (params.len >= 3) params[2..] else &.{};
    if (std.ascii.eqlIgnoreCase(sub, "SOUNDCHECK")) {
        try handleSoundcheck(self, conn, channel, trailing);
        return true;
    }

    if (std.ascii.eqlIgnoreCase(sub, "HEALTH")) {
        var emitted: usize = 0;
        for (self.media_rooms.roster(channel)) |p| {
            const nick = p.id.slice();
            const q = self.media_rooms.qualityOf(channel, nick) orelse media_room.Quality{};
            const abr = self.media_abr.stateOf(channel, nick);
            const rep = evaluateParticipantHealth(.{ .quality = q, .abr = abr });
            var buf: [256]u8 = undefined;
            const detail = std.fmt.bufPrint(&buf, "{s} grade={s} loss={d} rtt={d} advice={s}", .{
                nick,
                rep.grade.label(),
                q.loss_pct,
                q.rtt_ms,
                rep.advice,
            }) catch continue;
            try self.sendMediaEventReply(conn, "HEALTH", channel, detail);
            emitted += 1;
        }
        var end_buf: [64]u8 = undefined;
        const end = std.fmt.bufPrint(&end_buf, "count={d}", .{emitted}) catch return true;
        try self.sendMediaEventReply(conn, "HEALTH-END", channel, end);
        return true;
    }

    if (std.ascii.eqlIgnoreCase(sub, "LAYOUT")) {
        const requested_mode = if (trailing.len >= 1) (LayoutMode.parse(trailing[0]) orelse {
            try self.failReply(conn, "MEDIA", "INVALID_LAYOUT", "Usage: MEDIA LAYOUT <#chan> <speaker|grid|stage|screen_focus> [tiles=<n>] [kbps=<n>]");
            return true;
        }) else .grid;
        var video_count: u16 = 0;
        var screen_active = false;
        for (self.media_rooms.roster(channel)) |p| {
            if (p.joined.contains(.video) and !p.muted.contains(.video)) video_count += 1;
            if (p.joined.contains(.screen) and !p.muted.contains(.screen)) screen_active = true;
        }
        const plan = planLayout(.{
            .mode = requested_mode,
            .video_publishers = video_count,
            .screen_active = screen_active,
            .max_tiles = parseKvInt(u16, trailing, "tiles=") orelse 9,
            .budget_kbps = parseKvInt(u32, trailing, "kbps=") orelse 2_400,
        });
        var buf: [256]u8 = undefined;
        const detail = std.fmt.bufPrint(&buf, "mode={s} tiles={d} per_tile_kbps={d} audio_only={s}", .{
            plan.effective_mode.label(),
            plan.visible_tiles,
            plan.per_tile_kbps,
            if (plan.audio_only_fallback) "true" else "false",
        }) catch return true;
        try self.sendMediaEventReply(conn, "LAYOUT", channel, detail);
        return true;
    }

    if (std.ascii.eqlIgnoreCase(sub, "CONTENT")) {
        if (trailing.len < 1) {
            try self.failReply(conn, "MEDIA", "INVALID_CONTENT", "Usage: MEDIA CONTENT <#chan> <camera|motion|detail|text|slides>");
            return true;
        }
        const kind = ContentKind.parse(trailing[0]) orelse {
            try self.failReply(conn, "MEDIA", "INVALID_CONTENT", "Content kind must be camera, motion, detail, text, or slides");
            return true;
        };
        const prof = recommendContentProfile(kind);
        var buf: [256]u8 = undefined;
        const detail = std.fmt.bufPrint(&buf, "kind={s} fps={d} min_kbps={d} max_kbps={d} keyframe_s={d} priority={s}", .{
            prof.kind.label(),
            prof.target_fps,
            prof.min_kbps,
            prof.max_kbps,
            prof.keyframe_secs,
            prof.priority,
        }) catch return true;
        try self.sendMediaEventReply(conn, "CONTENT", channel, detail);
        return true;
    }

    return false;
}

test "media_quality_advisor grades soundcheck inputs and detects clipping/loss" {
    const testing = std.testing;
    const great = evaluateSoundcheck(.{ .peak_dbfs = -10, .noise_floor_dbfs = -58, .rtt_ms = 25, .jitter_ms = 4, .loss_pct = 0 });
    try testing.expectEqual(Grade.excellent, great.grade);
    try testing.expectEqualStrings("ready", great.advice);

    const clip = evaluateSoundcheck(.{ .peak_dbfs = -1 });
    try testing.expectEqual(Grade.poor, clip.grade);
    try testing.expectEqualStrings("clipping", clip.advice);

    const lossy = evaluateSoundcheck(.{ .loss_pct = 12 });
    try testing.expectEqual(Grade.poor, lossy.grade);
    try testing.expectEqualStrings("high_loss", lossy.advice);

    const noisy = evaluateSoundcheck(.{ .peak_dbfs = -20, .noise_floor_dbfs = -30 });
    try testing.expectEqual(Grade.fair, noisy.grade);
    try testing.expectEqualStrings("noisy_mic", noisy.advice);

    // Extreme i16 dBFS values must clamp safely without signed overflow panic.
    const hi_overflow = evaluateSoundcheck(.{ .peak_dbfs = std.math.maxInt(i16), .noise_floor_dbfs = -1 });
    try testing.expectEqual(Grade.poor, hi_overflow.grade);
    try testing.expectEqualStrings("clipping", hi_overflow.advice);
    try testing.expectEqual(@as(i16, 21), hi_overflow.snr_db);

    const lo_overflow = evaluateSoundcheck(.{ .peak_dbfs = std.math.minInt(i16), .noise_floor_dbfs = 1 });
    try testing.expectEqual(Grade.poor, lo_overflow.grade);
    try testing.expectEqualStrings("too_quiet", lo_overflow.advice);
    try testing.expectEqual(@as(i16, -121), lo_overflow.snr_db);

    const full_span = evaluateSoundcheck(.{ .peak_dbfs = std.math.maxInt(i16), .noise_floor_dbfs = std.math.minInt(i16) });
    try testing.expectEqual(@as(i16, 140), full_span.snr_db);
}

test "media_quality_advisor combines ABR suppression into participant health" {
    const testing = std.testing;
    const healthy = evaluateParticipantHealth(.{
        .quality = .{ .loss_pct = 0, .rtt_ms = 40, .spatial = 2, .bitrate_kbps = 1200 },
        .abr = .{},
    });
    try testing.expectEqual(Grade.excellent, healthy.grade);

    const throttled = evaluateParticipantHealth(.{
        .quality = .{ .loss_pct = 0, .rtt_ms = 45, .spatial = 1, .bitrate_kbps = 700 },
        .abr = .{ .suppressed_keyframes = 4 },
    });
    try testing.expectEqual(Grade.fair, throttled.grade);
    try testing.expectEqualStrings("keyframe_throttled", throttled.advice);

    const abusive = evaluateParticipantHealth(.{
        .quality = .{ .loss_pct = 1, .rtt_ms = 30, .spatial = 1, .bitrate_kbps = 400 },
        .abr = .{ .rate_limited_reports = 6 },
    });
    try testing.expectEqual(Grade.poor, abusive.grade);
    try testing.expectEqualStrings("abr_flood", abusive.advice);
}

test "media_quality_advisor plans adaptive layouts and content profiles" {
    const testing = std.testing;
    const grid = planLayout(.{ .mode = .grid, .video_publishers = 12, .max_tiles = 9, .budget_kbps = 1800 });
    try testing.expectEqual(LayoutMode.grid, grid.effective_mode);
    try testing.expectEqual(@as(u16, 9), grid.visible_tiles);
    try testing.expectEqual(@as(u32, 200), grid.per_tile_kbps);
    try testing.expect(!grid.audio_only_fallback);

    const screen = planLayout(.{ .mode = .speaker, .video_publishers = 5, .screen_active = true, .budget_kbps = 2000 });
    try testing.expectEqual(LayoutMode.screen_focus, screen.effective_mode);
    try testing.expectEqual(@as(u16, 1), screen.visible_tiles);

    const low_bw = planLayout(.{ .mode = .grid, .video_publishers = 4, .budget_kbps = 80 });
    try testing.expect(low_bw.audio_only_fallback);
    try testing.expectEqual(@as(u16, 0), low_bw.visible_tiles);

    const txt = recommendContentProfile(.text);
    try testing.expectEqual(@as(u8, 5), txt.target_fps);
    try testing.expectEqualStrings("sharpness", txt.priority);
    const mot = recommendContentProfile(.motion);
    try testing.expectEqual(@as(u8, 60), mot.target_fps);
}

test "media_quality_advisor emits plain-language V11 advice without peer addresses" {
    const testing = std.testing;
    const advice_cases = [_]SoundcheckReport{
        evaluateSoundcheck(.{ .peak_dbfs = -10, .noise_floor_dbfs = -58, .rtt_ms = 25, .jitter_ms = 4, .loss_pct = 0 }),
        evaluateSoundcheck(.{ .peak_dbfs = -1 }),
        evaluateSoundcheck(.{ .peak_dbfs = -55 }),
        evaluateSoundcheck(.{ .loss_pct = 10 }),
        evaluateSoundcheck(.{ .peak_dbfs = -20, .noise_floor_dbfs = -30 }),
        evaluateSoundcheck(.{ .rtt_ms = 300 }),
        evaluateSoundcheck(.{ .jitter_ms = 50 }),
    };
    const expected = [_][]const u8{ "ready", "clipping", "too_quiet", "high_loss", "noisy_mic", "high_rtt", "high_jitter" };
    for (advice_cases, expected) |rep, exp| {
        try testing.expectEqualStrings(exp, rep.advice);
        try testing.expect(std.mem.indexOfScalar(u8, rep.advice, ':') == null);
        try testing.expect(std.mem.indexOfScalar(u8, rep.advice, '.') == null);
    }

    const health_cases = [_]HealthReport{
        evaluateParticipantHealth(.{ .quality = .{ .loss_pct = 0, .rtt_ms = 30, .bitrate_kbps = 900 } }),
        evaluateParticipantHealth(.{ .quality = .{ .loss_pct = 1, .rtt_ms = 100, .bitrate_kbps = 300 } }),
        evaluateParticipantHealth(.{ .quality = .{ .loss_pct = 4, .rtt_ms = 90 } }),
        evaluateParticipantHealth(.{ .quality = .{ .loss_pct = 10, .rtt_ms = 90 } }),
        evaluateParticipantHealth(.{ .quality = .{ .loss_pct = 0, .rtt_ms = 400 } }),
        evaluateParticipantHealth(.{ .quality = .{}, .abr = .{ .suppressed_keyframes = 3 } }),
        evaluateParticipantHealth(.{ .quality = .{}, .abr = .{ .rate_limited_reports = 5 } }),
    };
    for (health_cases) |rep| {
        try testing.expect(rep.advice.len > 0);
        try testing.expect(std.mem.indexOfScalar(u8, rep.advice, ':') == null);
        try testing.expect(std.mem.indexOfScalar(u8, rep.advice, '.') == null);
    }

    // Rendered SOUNDCHECK/HEALTH/LAYOUT replies must contain only symbolic health tokens.
    var buf: [256]u8 = undefined;
    const sc = evaluateSoundcheck(.{ .rtt_ms = 300 });
    const sc_line = try std.fmt.bufPrint(&buf, "grade={s} snr_db={d} advice={s}", .{ sc.grade.label(), sc.snr_db, sc.advice });
    try testing.expect(std.mem.indexOfScalar(u8, sc_line, '.') == null);
    try testing.expect(std.mem.indexOfScalar(u8, sc_line, ':') == null);
    const lay = planLayout(.{ .mode = .stage, .video_publishers = 3, .budget_kbps = 900 });
    const lay_line = try std.fmt.bufPrint(&buf, "mode={s} tiles={d} per_tile_kbps={d} audio_only={s}", .{
        lay.effective_mode.label(),
        lay.visible_tiles,
        lay.per_tile_kbps,
        if (lay.audio_only_fallback) "true" else "false",
    });
    try testing.expect(std.mem.indexOfScalar(u8, lay_line, '.') == null);
    try testing.expect(std.mem.indexOfScalar(u8, lay_line, ':') == null);
}
