// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Media SFU codec negotiation hints, active-speaker simulcast priority
//! budgeting, packet-loss recovery tuning, auditorium stage capacity, and room
//! SFU metrics (V02, V03, V04, V07, V08, C01, C02, C03).
//!
//! Pure, deterministic, allocation-free planner functions plus `MEDIA`
//! subcommand handlers (`CODECS`, `PRIORITY`, `RECOVERY`, `STAGE`, `METRICS`)
//! ready for control-plane dispatch wiring in `media_cmd.zig`.

const std = @import("std");

pub const max_codecs_in_plan: usize = 5;
pub const max_stage_queue: usize = 256;
pub const default_stage_speaker_cap: usize = 8;

pub const CodecId = enum {
    opus,
    vp9,
    vp8,
    h264,
    av1,

    pub fn parse(raw: []const u8) ?CodecId {
        if (std.ascii.eqlIgnoreCase(raw, "opus")) return .opus;
        if (std.ascii.eqlIgnoreCase(raw, "vp8")) return .vp8;
        if (std.ascii.eqlIgnoreCase(raw, "vp9")) return .vp9;
        if (std.ascii.eqlIgnoreCase(raw, "h264") or std.ascii.eqlIgnoreCase(raw, "h.264")) return .h264;
        if (std.ascii.eqlIgnoreCase(raw, "av1")) return .av1;
        return null;
    }

    pub fn label(self: CodecId) []const u8 {
        return @tagName(self);
    }

    pub fn isAudio(self: CodecId) bool {
        return self == .opus;
    }

    pub fn isWired(self: CodecId) bool {
        return self == .opus or self == .vp8;
    }
};

pub const CodecPlan = struct {
    order: [max_codecs_in_plan]CodecId = .{ .opus, .vp8, .vp9, .h264, .av1 },
    count: usize = 0,
    audio_codec: ?CodecId = null,
    video_codec: ?CodecId = null,
    fec_scheme: []const u8 = "none",
    fec_overhead_pct: u8 = 0,
    dtx: bool = false,
    invalid_tokens: usize = 0,
    unsupported_tokens: usize = 0,

    pub fn slice(self: *const CodecPlan) []const CodecId {
        return self.order[0..self.count];
    }

    pub fn formatOrder(self: *const CodecPlan, buf: []u8) []const u8 {
        if (self.count == 0) return "none";
        var w: usize = 0;
        for (self.slice(), 0..) |c, i| {
            const name = c.label();
            const need = name.len + @as(usize, if (i > 0) 1 else 0);
            if (w + need > buf.len) break;
            if (i > 0) {
                buf[w] = ',';
                w += 1;
            }
            @memcpy(buf[w .. w + name.len], name);
            w += name.len;
        }
        return buf[0..w];
    }
};

const canonical_preference = [_]CodecId{ .opus, .vp8 };

/// Compute bounded deterministic codec preference order from an optional
/// comma-separated offer list (V02/V03/V04). Only wired codecs (`opus`, `vp8`)
/// are negotiated; parsed-but-unwired codecs are counted in
/// `unsupported_tokens`, and FEC stays honestly `"none"` (`GAP-V7`).
pub fn planCodecs(offer_csv: ?[]const u8) CodecPlan {
    var offered: std.EnumSet(CodecId) = .empty;
    var invalid_tokens: usize = 0;
    var unsupported_tokens: usize = 0;
    const raw = if (offer_csv) |s| std.mem.trim(u8, s, " \t") else "";

    if (raw.len == 0) {
        for (canonical_preference) |c| offered.insert(c);
    } else {
        var tokens_seen: usize = 0;
        var it = std.mem.splitScalar(u8, raw, ',');
        while (it.next()) |part| {
            if (tokens_seen >= 32) break;
            const tok = std.mem.trim(u8, part, " \t");
            if (tok.len == 0) continue;
            tokens_seen += 1;
            if (CodecId.parse(tok)) |cid| {
                if (cid.isWired()) {
                    offered.insert(cid);
                } else {
                    unsupported_tokens += 1;
                }
            } else {
                invalid_tokens += 1;
            }
        }
    }

    var plan = CodecPlan{
        .invalid_tokens = invalid_tokens,
        .unsupported_tokens = unsupported_tokens,
    };
    for (canonical_preference) |cid| {
        if (!offered.contains(cid)) continue;
        plan.order[plan.count] = cid;
        plan.count += 1;
        if (cid.isAudio()) {
            if (plan.audio_codec == null) plan.audio_codec = cid;
        } else {
            if (plan.video_codec == null) plan.video_codec = cid;
        }
    }

    plan.fec_scheme = "none";
    plan.fec_overhead_pct = 0;
    plan.dtx = (plan.audio_codec != null);
    return plan;
}

pub const PriorityRequest = struct {
    speaker_count: u16 = 1,
    participant_count: u16 = 1,
    video_publishers: u16 = 1,
    budget_kbps: u32 = 2_400,
};

pub const PriorityPlan = struct {
    active_speakers: u16,
    pinned_simulcast: u16,
    max_spatial: u8,
    max_temporal: u8,
    background_spatial: u8,
    per_speaker_kbps: u32,
};

/// Plan active-speaker spatial/temporal layer budget and simulcast pinning
/// count within the channel bitrate ceiling (V07/V08/C01).
pub fn planPriority(req: PriorityRequest) PriorityPlan {
    if (req.speaker_count == 0 or req.budget_kbps < 64) {
        return .{
            .active_speakers = req.speaker_count,
            .pinned_simulcast = 0,
            .max_spatial = 0,
            .max_temporal = 0,
            .background_spatial = 0,
            .per_speaker_kbps = 0,
        };
    }

    const bw_pin_cap: u16 = @intCast(@max(@as(u32, 1), @min(@as(u32, 4), req.budget_kbps / 300)));
    const pinned: u16 = @min(req.speaker_count, bw_pin_cap);
    const per_speaker_kbps: u32 = @min(@as(u32, 2_500), req.budget_kbps / @as(u32, pinned));

    const max_spatial: u8 = if (per_speaker_kbps >= 900 and pinned <= 2)
        2
    else if (per_speaker_kbps >= 300)
        1
    else
        0;
    const max_temporal: u8 = if (per_speaker_kbps >= 250)
        2
    else if (per_speaker_kbps >= 120)
        1
    else
        0;

    return .{
        .active_speakers = req.speaker_count,
        .pinned_simulcast = pinned,
        .max_spatial = max_spatial,
        .max_temporal = max_temporal,
        .background_spatial = 0,
        .per_speaker_kbps = per_speaker_kbps,
    };
}

pub const RecoveryRequest = struct {
    loss_pct: u8 = 0,
    rtt_ms: u16 = 30,
};

pub const RecoveryPlan = struct {
    mode: []const u8,
    pli_cooldown_ms: u16,
    nack_window_ms: u16,
    rtx_cache_packets: u16,
    fec_overhead_pct: u8,
};

/// Compute bounded PLI cooldown, NACK window, RTX cache usage, and FEC overhead
/// from observed packet loss and RTT (V04/C02/C03).
pub fn planRecovery(req: RecoveryRequest) RecoveryPlan {
    const loss = @min(req.loss_pct, @as(u8, 100));
    const rtt: u32 = req.rtt_ms;

    const base_pli: u32 = if (loss >= 10)
        @max(@as(u32, 2_000), rtt *| 6)
    else
        @max(@as(u32, 1_500), rtt *| 4);
    const pli_cooldown_ms: u16 = @intCast(std.math.clamp(base_pli, @as(u32, 500), @as(u32, 5_000)));

    const nack_raw: u32 = rtt *| 2 +| 40;
    const nack_window_ms: u16 = @intCast(std.math.clamp(nack_raw, @as(u32, 60), @as(u32, 1_000)));

    const rtx_raw: u32 = 64 + (nack_window_ms / 4) + (@as(u32, loss) * 8);
    const rtx_cache_packets: u16 = @intCast(std.math.clamp(rtx_raw, @as(u32, 64), @as(u32, 1_024)));

    const fec_overhead_pct: u8 = 0;

    const mode: []const u8 = if (loss <= 1)
        "nack_only"
    else if (loss <= 10)
        "nack_rtx"
    else
        "nack_rtx_throttled";

    return .{
        .mode = mode,
        .pli_cooldown_ms = pli_cooldown_ms,
        .nack_window_ms = nack_window_ms,
        .rtx_cache_packets = rtx_cache_packets,
        .fec_overhead_pct = fec_overhead_pct,
    };
}

pub const StageAction = enum {
    summary,
    on,
    off,
    raise,
    promote,
    demote,

    pub fn parse(raw: []const u8) ?StageAction {
        if (std.ascii.eqlIgnoreCase(raw, "on")) return .on;
        if (std.ascii.eqlIgnoreCase(raw, "off")) return .off;
        if (std.ascii.eqlIgnoreCase(raw, "raise")) return .raise;
        if (std.ascii.eqlIgnoreCase(raw, "promote")) return .promote;
        if (std.ascii.eqlIgnoreCase(raw, "demote")) return .demote;
        if (std.ascii.eqlIgnoreCase(raw, "summary") or std.ascii.eqlIgnoreCase(raw, "status")) return .summary;
        return null;
    }

    pub fn label(self: StageAction) []const u8 {
        return @tagName(self);
    }
};

pub const StageInput = struct {
    action: StageAction = .summary,
    participants: usize = 0,
    speaking_count: usize = 0,
    queue_len: usize = 0,
    max_participants: usize = 64,
    max_stage_speakers: usize = default_stage_speaker_cap,
};

pub const StagePlan = struct {
    action: StageAction,
    stage_cap: usize,
    slots_free: usize,
    can_raise: bool,
    can_promote: bool,
    can_demote: bool,
};

/// Summarize auditorium hand-raise queue capacity and speaker promotion/demotion
/// headroom without mutating live call state (V08).
pub fn planStage(input: StageInput) StagePlan {
    const cap = @min(@max(input.max_participants, @as(usize, 1)), input.max_stage_speakers);
    const slots_free = cap -| input.speaking_count;
    return .{
        .action = input.action,
        .stage_cap = cap,
        .slots_free = slots_free,
        .can_raise = input.queue_len < max_stage_queue,
        .can_promote = input.queue_len > 0 and slots_free > 0,
        .can_demote = input.speaking_count > 0,
    };
}

fn connIsOper(conn: anytype) bool {
    const T = @TypeOf(conn);
    const info = @typeInfo(T);
    if (info == .pointer) {
        const Child = info.pointer.child;
        if (@typeInfo(Child) == .@"struct" and @hasField(Child, "session")) {
            return conn.session.isOper();
        }
    } else if (info == .@"struct" and @hasField(T, "session")) {
        return conn.session.isOper();
    }
    return false;
}

/// Dispatch `MEDIA <CODECS|PRIORITY|RECOVERY|STAGE|METRICS> <#chan> ...` once
/// `media_cmd.handle` has validated channel existence and membership.
pub fn handleSubcommand(
    self: anytype,
    conn: anytype,
    channel: []const u8,
    sub: []const u8,
    params: []const []const u8,
) !bool {
    const trailing = if (params.len >= 3) params[2..] else &.{};

    if (std.ascii.eqlIgnoreCase(sub, "CODECS")) {
        const offer_csv: ?[]const u8 = if (trailing.len >= 1) trailing[0] else null;
        const plan = planCodecs(offer_csv);
        if (offer_csv != null and plan.count == 0) {
            try self.failReply(conn, "MEDIA", "NO_COMMON_CODEC", "No supported codecs in offer (supported: opus, vp8)");
            return true;
        }
        self.stats.onMediaSfuPlan();
        var order_buf: [64]u8 = undefined;
        const order_str = plan.formatOrder(&order_buf);
        var buf: [256]u8 = undefined;
        const detail = std.fmt.bufPrint(&buf, "order={s} audio={s} video={s} fec={s} fec_pct={d} dtx={s}", .{
            order_str,
            if (plan.audio_codec) |c| c.label() else "none",
            if (plan.video_codec) |c| c.label() else "none",
            plan.fec_scheme,
            plan.fec_overhead_pct,
            if (plan.dtx) "true" else "false",
        }) catch return true;
        try self.sendMediaEventReply(conn, "CODECS", channel, detail);
        return true;
    }

    if (std.ascii.eqlIgnoreCase(sub, "PRIORITY")) {
        const roster = self.media_rooms.roster(channel);
        var live_speakers: u16 = 0;
        var video_pubs: u16 = 0;
        for (roster) |p| {
            if (p.speaking.any()) live_speakers +|= 1;
            if (p.joined.contains(.video) and !p.muted.contains(.video)) video_pubs +|= 1;
        }
        const speaker_count: u16 = if (trailing.len >= 1)
            std.fmt.parseInt(u16, trailing[0], 10) catch {
                try self.failReply(conn, "MEDIA", "BAD_PRIORITY", "speaker_count must be 0-65535");
                return true;
            }
        else
            @max(@as(u16, 1), live_speakers);

        self.stats.onMediaSfuPlan();
        const plan = planPriority(.{
            .speaker_count = speaker_count,
            .participant_count = @intCast(@min(roster.len, std.math.maxInt(u16))),
            .video_publishers = video_pubs,
            .budget_kbps = 2_400,
        });
        var buf: [256]u8 = undefined;
        const detail = std.fmt.bufPrint(&buf, "speakers={d} pinned={d} spatial<={d} temporal<={d} bg_spatial={d} per_speaker_kbps={d}", .{
            plan.active_speakers,
            plan.pinned_simulcast,
            plan.max_spatial,
            plan.max_temporal,
            plan.background_spatial,
            plan.per_speaker_kbps,
        }) catch return true;
        try self.sendMediaEventReply(conn, "PRIORITY", channel, detail);
        return true;
    }

    if (std.ascii.eqlIgnoreCase(sub, "RECOVERY")) {
        if (trailing.len < 2) {
            try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"MEDIA"}, "Usage: MEDIA RECOVERY <#chan> <loss_pct> <rtt_ms>");
            return true;
        }
        const loss_pct = std.fmt.parseInt(u8, trailing[0], 10) catch {
            try self.failReply(conn, "MEDIA", "BAD_RECOVERY", "loss_pct must be 0-100");
            return true;
        };
        if (loss_pct > 100) {
            try self.failReply(conn, "MEDIA", "BAD_RECOVERY", "loss_pct must be 0-100");
            return true;
        }
        const rtt_ms = std.fmt.parseInt(u16, trailing[1], 10) catch {
            try self.failReply(conn, "MEDIA", "BAD_RECOVERY", "rtt_ms must be 0-65535");
            return true;
        };

        self.stats.onMediaSfuPlan();
        const plan = planRecovery(.{
            .loss_pct = loss_pct,
            .rtt_ms = rtt_ms,
        });
        var buf: [256]u8 = undefined;
        const detail = std.fmt.bufPrint(&buf, "mode={s} pli_cooldown_ms={d} nack_window_ms={d} rtx_cache_pkts={d} fec_pct={d}", .{
            plan.mode,
            plan.pli_cooldown_ms,
            plan.nack_window_ms,
            plan.rtx_cache_packets,
            plan.fec_overhead_pct,
        }) catch return true;
        try self.sendMediaEventReply(conn, "RECOVERY", channel, detail);
        return true;
    }

    if (std.ascii.eqlIgnoreCase(sub, "STAGE")) {
        const action: StageAction = if (trailing.len >= 1) (StageAction.parse(trailing[0]) orelse {
            try self.failReply(conn, "MEDIA", "INVALID_STAGE", "Stage action must be on, off, raise, promote, or demote");
            return true;
        }) else .summary;

        const roster = self.media_rooms.roster(channel);
        var speaking_count: usize = 0;
        for (roster) |p| {
            if (p.speaking.any()) speaking_count += 1;
        }
        var qbuf: [max_stage_queue][]const u8 = undefined;
        const qlen = self.media_rooms.copySpeakQueue(channel, &qbuf);
        const head = if (qlen > 0) qbuf[0] else "none";

        self.stats.onMediaSfuPlan();
        const plan = planStage(.{
            .action = action,
            .participants = roster.len,
            .speaking_count = speaking_count,
            .queue_len = qlen,
            .max_participants = self.media_rooms.config.max_participants,
        });
        var buf: [320]u8 = undefined;
        const detail = std.fmt.bufPrint(&buf, "action={s} participants={d} speaking={d} queued={d} stage_cap={d} slots_free={d} can_raise={s} can_promote={s} can_demote={s} head={s}", .{
            plan.action.label(),
            roster.len,
            speaking_count,
            qlen,
            plan.stage_cap,
            plan.slots_free,
            if (plan.can_raise) "true" else "false",
            if (plan.can_promote) "true" else "false",
            if (plan.can_demote) "true" else "false",
            head,
        }) catch return true;
        try self.sendMediaEventReply(conn, "STAGE", channel, detail);
        return true;
    }

    if (std.ascii.eqlIgnoreCase(sub, "METRICS")) {
        const roster = self.media_rooms.roster(channel);
        var speaking_count: usize = 0;
        var video_count: usize = 0;
        var screen_count: usize = 0;
        var room_kf_suppressed: u64 = 0;
        var room_rate_limited: u64 = 0;
        for (roster) |p| {
            if (p.speaking.any()) speaking_count += 1;
            if (p.joined.contains(.video) and !p.muted.contains(.video)) video_count += 1;
            if (p.joined.contains(.screen) and !p.muted.contains(.screen)) screen_count += 1;
            if (self.media_abr.stateOf(channel, p.id.slice())) |st| {
                room_kf_suppressed +|= st.suppressed_keyframes;
                room_rate_limited +|= st.rate_limited_reports;
            }
        }

        var prof_buf: [96]u8 = undefined;
        var prof_str: []const u8 = "none";
        var fec_str: []const u8 = "none";
        if (self.media_rooms.profileOf(channel)) |prof| {
            fec_str = @tagName(prof.fec.scheme);
            const codecs = prof.slice();
            if (codecs.len > 0) {
                var w: usize = 0;
                for (codecs, 0..) |codec, i| {
                    const cname = codec.tag.name();
                    const need = cname.len + @as(usize, if (i > 0) 1 else 0);
                    if (w + need > prof_buf.len) break;
                    if (i > 0) {
                        prof_buf[w] = '+';
                        w += 1;
                    }
                    @memcpy(prof_buf[w .. w + cname.len], cname);
                    w += cname.len;
                }
                prof_str = prof_buf[0..w];
            }
        }

        self.stats.onMediaSfuPlan();
        var buf: [320]u8 = undefined;
        const detail = if (connIsOper(conn))
            std.fmt.bufPrint(&buf, "participants={d} speaking={d} video={d} screen={d} abr_kf_suppressed={d} abr_rate_limited={d} total_kf_suppressed={d} total_rate_limited={d} profile={s} fec={s}", .{
                roster.len,
                speaking_count,
                video_count,
                screen_count,
                room_kf_suppressed,
                room_rate_limited,
                self.media_abr.total_keyframes_suppressed,
                self.media_abr.total_rate_limited,
                prof_str,
                fec_str,
            }) catch return true
        else
            std.fmt.bufPrint(&buf, "participants={d} speaking={d} video={d} screen={d} abr_kf_suppressed={d} abr_rate_limited={d} profile={s} fec={s}", .{
                roster.len,
                speaking_count,
                video_count,
                screen_count,
                room_kf_suppressed,
                room_rate_limited,
                prof_str,
                fec_str,
            }) catch return true;
        try self.sendMediaEventReply(conn, "METRICS", channel, detail);
        return true;
    }

    return false;
}

test "media_sfu_planner plans bounded codec preferences and FEC settings" {
    const testing = std.testing;
    const def_plan = planCodecs(null);
    var order_buf: [64]u8 = undefined;
    try testing.expectEqualStrings("opus,vp8", def_plan.formatOrder(&order_buf));
    try testing.expectEqual(CodecId.opus, def_plan.audio_codec.?);
    try testing.expectEqual(CodecId.vp8, def_plan.video_codec.?);
    try testing.expectEqualStrings("none", def_plan.fec_scheme);
    try testing.expectEqual(@as(u8, 0), def_plan.fec_overhead_pct);
    try testing.expectEqual(@as(usize, 0), def_plan.unsupported_tokens);
    try testing.expect(def_plan.dtx);

    const filtered = planCodecs("vp9, h264, av1, vp8, unknown_codec, opus");
    try testing.expectEqualStrings("opus,vp8", filtered.formatOrder(&order_buf));
    try testing.expectEqual(@as(usize, 3), filtered.unsupported_tokens);
    try testing.expectEqual(@as(usize, 1), filtered.invalid_tokens);
    try testing.expectEqual(CodecId.vp8, filtered.video_codec.?);
    try testing.expectEqualStrings("none", filtered.fec_scheme);
    try testing.expectEqual(@as(u8, 0), filtered.fec_overhead_pct);

    const audio_only = planCodecs("opus");
    try testing.expectEqualStrings("opus", audio_only.formatOrder(&order_buf));
    try testing.expectEqualStrings("none", audio_only.fec_scheme);
    try testing.expectEqual(@as(u8, 0), audio_only.fec_overhead_pct);
    try testing.expect(audio_only.dtx);

    const unwired_only = planCodecs("vp9,h264,av1");
    try testing.expectEqual(@as(usize, 0), unwired_only.count);
    try testing.expectEqual(@as(usize, 3), unwired_only.unsupported_tokens);
    try testing.expectEqual(@as(usize, 0), unwired_only.invalid_tokens);
    try testing.expectEqualStrings("none", unwired_only.formatOrder(&order_buf));

    const empty = planCodecs("bogus");
    try testing.expectEqual(@as(usize, 0), empty.count);
    try testing.expectEqual(@as(usize, 1), empty.invalid_tokens);
    try testing.expectEqualStrings("none", empty.formatOrder(&order_buf));
}

test "media_sfu_planner budgets active-speaker simulcast priority and recovery windows" {
    const testing = std.testing;
    const prio = planPriority(.{ .speaker_count = 6, .budget_kbps = 2_400 });
    try testing.expectEqual(@as(u16, 4), prio.pinned_simulcast);
    try testing.expectEqual(@as(u8, 1), prio.max_spatial);
    try testing.expectEqual(@as(u8, 2), prio.max_temporal);
    try testing.expectEqual(@as(u32, 600), prio.per_speaker_kbps);

    const zero = planPriority(.{ .speaker_count = 0, .budget_kbps = 2_400 });
    try testing.expectEqual(@as(u16, 0), zero.pinned_simulcast);

    const rec_clean = planRecovery(.{ .loss_pct = 0, .rtt_ms = 20 });
    try testing.expectEqualStrings("nack_only", rec_clean.mode);
    try testing.expectEqual(@as(u8, 0), rec_clean.fec_overhead_pct);
    try testing.expect(rec_clean.pli_cooldown_ms >= 500 and rec_clean.pli_cooldown_ms <= 5000);
    try testing.expect(rec_clean.nack_window_ms >= 60 and rec_clean.nack_window_ms <= 1000);
    try testing.expect(rec_clean.rtx_cache_packets >= 64 and rec_clean.rtx_cache_packets <= 1024);

    const rec_mid = planRecovery(.{ .loss_pct = 8, .rtt_ms = 120 });
    try testing.expectEqualStrings("nack_rtx", rec_mid.mode);
    try testing.expectEqual(@as(u8, 0), rec_mid.fec_overhead_pct);

    const rec_heavy = planRecovery(.{ .loss_pct = 30, .rtt_ms = 400 });
    try testing.expectEqualStrings("nack_rtx_throttled", rec_heavy.mode);
    try testing.expectEqual(@as(u8, 0), rec_heavy.fec_overhead_pct);
    try testing.expectEqual(@as(u16, 2400), rec_heavy.pli_cooldown_ms);
    try testing.expectEqual(@as(u16, 840), rec_heavy.nack_window_ms);
    try testing.expect(rec_heavy.rtx_cache_packets <= 1024);
}

test "media_sfu_planner stage capacity checks promotion bounds" {
    const testing = std.testing;
    const can = planStage(.{
        .action = .promote,
        .participants = 20,
        .speaking_count = 2,
        .queue_len = 3,
        .max_participants = 64,
    });
    try testing.expectEqual(@as(usize, 8), can.stage_cap);
    try testing.expectEqual(@as(usize, 6), can.slots_free);
    try testing.expect(can.can_promote);
    try testing.expect(can.can_demote);
    try testing.expect(can.can_raise);

    const full = planStage(.{
        .action = .promote,
        .participants = 10,
        .speaking_count = 4,
        .queue_len = 1,
        .max_participants = 4,
    });
    try testing.expectEqual(@as(usize, 4), full.stage_cap);
    try testing.expectEqual(@as(usize, 0), full.slots_free);
    try testing.expect(!full.can_promote);
}

test "media_sfu_planner handleSubcommand dispatches all 5 subcommands and bumps stats" {
    const testing = std.testing;

    const FakeKindSet = struct {
        bits: u8 = 0,
        pub fn contains(self: @This(), k: enum { voice, video, screen }) bool {
            const bit: u8 = switch (k) {
                .voice => 1,
                .video => 2,
                .screen => 4,
            };
            return (self.bits & bit) != 0;
        }
        pub fn any(self: @This()) bool {
            return self.bits != 0;
        }
    };
    const FakeId = struct {
        name: []const u8,
        pub fn slice(self: @This()) []const u8 {
            return self.name;
        }
    };
    const FakeParticipant = struct {
        id: FakeId,
        joined: FakeKindSet = .{},
        muted: FakeKindSet = .{},
        speaking: FakeKindSet = .{},
    };
    const FakeCodec = struct {
        tag: enum {
            opus,
            vp8,
            pub fn name(self: @This()) []const u8 {
                return @tagName(self);
            }
        },
    };
    const FakeProfile = struct {
        codecs: [2]FakeCodec = .{ .{ .tag = .opus }, .{ .tag = .vp8 } },
        fec: struct { scheme: enum { none, rateless_lt, rs_block } = .rs_block } = .{},
        pub fn slice(self: *const @This()) []const FakeCodec {
            return &self.codecs;
        }
    };
    const FakeRooms = struct {
        config: struct { max_participants: usize = 32 } = .{},
        participants: [2]FakeParticipant = .{
            .{ .id = .{ .name = "Alice" }, .joined = .{ .bits = 3 }, .speaking = .{ .bits = 1 } },
            .{ .id = .{ .name = "Bob" }, .joined = .{ .bits = 1 } },
        },
        pub fn roster(self: *const @This(), _: []const u8) []const FakeParticipant {
            return &self.participants;
        }
        pub fn copySpeakQueue(_: *const @This(), _: []const u8, out: [][]const u8) usize {
            if (out.len == 0) return 0;
            out[0] = "Bob";
            return 1;
        }
        pub fn profileOf(_: *const @This(), _: []const u8) ?FakeProfile {
            return .{};
        }
    };
    const FakeAbrState = struct {
        suppressed_keyframes: u32 = 2,
        rate_limited_reports: u32 = 1,
    };
    const FakeAbr = struct {
        total_keyframes_suppressed: u64 = 5,
        total_rate_limited: u64 = 3,
        pub fn stateOf(_: *const @This(), _: []const u8, nick: []const u8) ?FakeAbrState {
            if (std.mem.eql(u8, nick, "Alice")) return .{};
            return null;
        }
    };
    const FakeStats = struct {
        sfu_plans: u64 = 0,
        pub fn onMediaSfuPlan(s: *@This()) void {
            s.sfu_plans += 1;
        }
    };
    const FakeServer = struct {
        allocator: std.mem.Allocator,
        media_rooms: FakeRooms = .{},
        media_abr: FakeAbr = .{},
        stats: FakeStats = .{},
        replies: std.ArrayList([]u8) = .empty,

        pub fn deinit(s: *@This()) void {
            for (s.replies.items) |r| s.allocator.free(r);
            s.replies.deinit(s.allocator);
        }
        pub fn sendMediaEventReply(s: *@This(), _: anytype, action: []const u8, chan: []const u8, detail: []const u8) !void {
            const line = try std.fmt.allocPrint(s.allocator, "{s} {s} {s}", .{ action, chan, detail });
            try s.replies.append(s.allocator, line);
        }
        pub fn failReply(s: *@This(), _: anytype, cmd: []const u8, code: []const u8, msg: []const u8) !void {
            const line = try std.fmt.allocPrint(s.allocator, "FAIL {s} {s} {s}", .{ cmd, code, msg });
            try s.replies.append(s.allocator, line);
        }
        pub fn replyNumeric(s: *@This(), _: anytype, _: anytype, _: []const []const u8, msg: []const u8) !void {
            const line = try s.allocator.dupe(u8, msg);
            try s.replies.append(s.allocator, line);
        }
    };

    const FakeSession = struct {
        oper: bool = false,
        pub fn isOper(self: @This()) bool {
            return self.oper;
        }
    };
    const FakeConn = struct {
        session: FakeSession = .{},
    };

    var srv = FakeServer{ .allocator = testing.allocator };
    defer srv.deinit();
    const user_conn = FakeConn{ .session = .{ .oper = false } };
    const oper_conn = FakeConn{ .session = .{ .oper = true } };

    try testing.expect(!try handleSubcommand(&srv, &user_conn, "#call", "UNKNOWN", &.{ "UNKNOWN", "#call" }));
    try testing.expectEqual(@as(u64, 0), srv.stats.sfu_plans);

    try testing.expect(try handleSubcommand(&srv, &user_conn, "#call", "CODECS", &.{ "CODECS", "#call", "vp8,opus" }));
    try testing.expect(try handleSubcommand(&srv, &user_conn, "#call", "PRIORITY", &.{ "PRIORITY", "#call", "2" }));
    try testing.expect(try handleSubcommand(&srv, &user_conn, "#call", "RECOVERY", &.{ "RECOVERY", "#call", "8", "120" }));
    try testing.expect(try handleSubcommand(&srv, &user_conn, "#call", "STAGE", &.{ "STAGE", "#call", "promote" }));
    try testing.expect(try handleSubcommand(&srv, &user_conn, "#call", "METRICS", &.{ "METRICS", "#call" }));
    try testing.expect(try handleSubcommand(&srv, &oper_conn, "#call", "METRICS", &.{ "METRICS", "#call" }));
    try testing.expectEqual(@as(u64, 6), srv.stats.sfu_plans);
    try testing.expectEqual(@as(usize, 6), srv.replies.items.len);

    try testing.expect(std.mem.indexOf(u8, srv.replies.items[0], "CODECS #call order=opus,vp8") != null);
    try testing.expect(std.mem.indexOf(u8, srv.replies.items[1], "PRIORITY #call speakers=2 pinned=2") != null);
    try testing.expect(std.mem.indexOf(u8, srv.replies.items[2], "RECOVERY #call mode=nack_rtx") != null);
    try testing.expect(std.mem.indexOf(u8, srv.replies.items[3], "STAGE #call action=promote participants=2 speaking=1 queued=1") != null);
    // Non-oper METRICS must omit global cross-channel ABR totals.
    try testing.expect(std.mem.indexOf(u8, srv.replies.items[4], "METRICS #call participants=2 speaking=1 video=1 screen=0 abr_kf_suppressed=2 abr_rate_limited=1 profile=opus+vp8 fec=rs_block") != null);
    try testing.expect(std.mem.indexOf(u8, srv.replies.items[4], "total_kf_suppressed") == null);
    try testing.expect(std.mem.indexOf(u8, srv.replies.items[4], "total_rate_limited") == null);
    // Oper METRICS retains the global ABR totals.
    try testing.expect(std.mem.indexOf(u8, srv.replies.items[5], "METRICS #call participants=2 speaking=1 video=1 screen=0 abr_kf_suppressed=2 abr_rate_limited=1 total_kf_suppressed=5 total_rate_limited=3 profile=opus+vp8 fec=rs_block") != null);
}
