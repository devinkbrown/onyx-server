// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure IRCX ACCESS / SACCESS evaluation, hygiene audit, templates, and export.
//!
//! All evaluation, precedence resolution, hygiene grading, template catalog,
//! and formatting routines are pure and allocation-free. Command handlers wire
//! those routines to live `LinuxServer` state (`self.access`, `self.saccess`,
//! `self.world`) with fail-closed concealment checks (`ERR_NOSUCHCHANNEL`),
//! operator/owner gating (`accessCanManage`), mesh broadcast, and ProofMark
//! audit recording.

const std = @import("std");
const client_identity_limits = @import("../proto/client_identity_limits.zig");
const cloak_match = @import("../proto/cloak_match.zig");
const hostmask = @import("../proto/hostmask.zig");
const ircx_access_store = @import("../proto/ircx_access_store.zig");
const ircx_saccess = @import("../proto/ircx_saccess.zig");
const client_model = @import("client.zig");
const credential_redaction = @import("credential_redaction.zig");
const svc_operaudit = @import("svc_operaudit.zig");

pub const max_eval_rules: usize = ircx_access_store.DEFAULT_MAX_ENTRIES;
pub const max_saccess_audit_entries: usize = 512;
pub const max_audit_detail_lines: usize = 16;
pub const expiring_soon_window_seconds: u64 = 3600;

/// Full IRCX precedence ladder display order (`FOUNDER -> OWNER -> HOST ->
/// VOICE -> GRANT -> DENY`).
pub const ladder_order = [_]ircx_access_store.Level{
    .founder,
    .owner,
    .host,
    .voice,
    .grant,
    .deny,
};

pub const HygieneGrade = enum {
    healthy,
    caution,
    warning,

    pub fn token(self: HygieneGrade) []const u8 {
        return switch (self) {
            .healthy => "healthy",
            .caution => "caution",
            .warning => "warning",
        };
    }
};

pub const CheckRule = struct {
    level: ircx_access_store.Level,
    mask: []const u8,
    set_by: []const u8 = "",
    duration: ?u64 = null,
    expires_at: ?u64 = null,
    reason: ?[]const u8 = null,

    pub fn fromEntryView(ev: ircx_access_store.EntryView) CheckRule {
        return .{
            .level = ev.level,
            .mask = ev.mask,
            .set_by = ev.set_by,
            .duration = ev.duration,
            .expires_at = ev.expires_at,
            .reason = null,
        };
    }
};

pub const CheckMatch = struct {
    rule: CheckRule,
    remaining_seconds: ?u64 = null,
};

pub const CheckResult = struct {
    winning_level: ?ircx_access_store.Level = null,
    winning_mask: ?[]const u8 = null,
    total_matched: usize = 0,
    truncated: bool = false,
    matched: []const CheckMatch = &.{},
};

pub const LevelCounts = struct {
    founder: usize = 0,
    owner: usize = 0,
    host: usize = 0,
    voice: usize = 0,
    grant: usize = 0,
    deny: usize = 0,

    pub fn add(self: *LevelCounts, level: ircx_access_store.Level) void {
        switch (level) {
            .founder => self.founder += 1,
            .owner => self.owner += 1,
            .host => self.host += 1,
            .voice => self.voice += 1,
            .grant => self.grant += 1,
            .deny => self.deny += 1,
        }
    }
};

pub const AuditFindingKind = enum {
    expiring_soon,
    broad_wildcard,
    shadowed,
    redundant,
};

pub const AuditFinding = struct {
    kind: AuditFindingKind,
    level: ircx_access_store.Level,
    mask: []const u8,
    other_level: ?ircx_access_store.Level = null,
    other_mask: ?[]const u8 = null,
    remaining_seconds: ?u64 = null,
};

pub const AccessAuditReport = struct {
    total: usize = 0,
    counts: LevelCounts = .{},
    expiring_soon: usize = 0,
    shadowed_rules: usize = 0,
    redundant_rules: usize = 0,
    broad_wildcards: usize = 0,
    universal_wildcards: usize = 0,
    grade: HygieneGrade = .healthy,
    findings_total: usize = 0,
    findings: [max_audit_detail_lines]AuditFinding = undefined,
    findings_len: usize = 0,

    pub fn findingSlice(self: *const AccessAuditReport) []const AuditFinding {
        return self.findings[0..self.findings_len];
    }

    fn pushFinding(self: *AccessAuditReport, finding: AuditFinding) void {
        self.findings_total += 1;
        if (self.findings_len < self.findings.len) {
            self.findings[self.findings_len] = finding;
            self.findings_len += 1;
        }
    }
};

pub const TemplateRule = struct {
    level: ircx_access_store.Level,
    mask: []const u8,
    timeout: ?u64 = null,
};

pub const AccessTemplate = struct {
    name: []const u8,
    summary: []const u8,
    rules: []const TemplateRule,
};

pub const template_catalog = [_]AccessTemplate{
    .{
        .name = "open-community",
        .summary = "Open public room allowing general join grants",
        .rules = &.{
            .{ .level = .grant, .mask = "*!*@*", .timeout = null },
        },
    },
    .{
        .name = "staff-moderated",
        .summary = "Staff hosts and helper voices for moderated rooms",
        .rules = &.{
            .{ .level = .host, .mask = "*!*@staff.*", .timeout = null },
            .{ .level = .voice, .mask = "*!*@helpers.*", .timeout = null },
        },
    },
    .{
        .name = "auditorium-stage",
        .summary = "Stage hosts and speakers with open audience join grant",
        .rules = &.{
            .{ .level = .host, .mask = "*!*@stage-host.*", .timeout = null },
            .{ .level = .voice, .mask = "*!*@speaker.*", .timeout = null },
            .{ .level = .grant, .mask = "*!*@*", .timeout = null },
        },
    },
    .{
        .name = "private-team",
        .summary = "Team-scoped owners, ops hosts, and member join grants",
        .rules = &.{
            .{ .level = .owner, .mask = "*!*@lead.team.*", .timeout = null },
            .{ .level = .host, .mask = "*!*@ops.team.*", .timeout = null },
            .{ .level = .grant, .mask = "*!*@*.team.*", .timeout = null },
        },
    },
    .{
        .name = "lockdown-readonly",
        .summary = "Temporary 1-hour DENY lockdown blocking new joins",
        .rules = &.{
            .{ .level = .deny, .mask = "*!*@*", .timeout = 3600 },
        },
    },
};

pub fn findTemplate(name: []const u8) ?AccessTemplate {
    for (template_catalog) |tpl| {
        if (std.ascii.eqlIgnoreCase(tpl.name, name)) return tpl;
    }
    return null;
}

pub const SaccessCounts = struct {
    total: usize = 0,
    grant: usize = 0,
    deny: usize = 0,
    gag: usize = 0,
    hold: usize = 0,
    nick: usize = 0,
    channel: usize = 0,
};

pub const SaccessIssueKind = enum {
    wildcard_risk,
    conflict,
};

pub const SaccessIssue = struct {
    kind: SaccessIssueKind,
    entry_type: ircx_saccess.EntryType,
    mask: []const u8,
    other_type: ?ircx_saccess.EntryType = null,
    other_mask: ?[]const u8 = null,
    reason: ?[]const u8 = null,
};

pub const SaccessAuditReport = struct {
    counts: SaccessCounts = .{},
    wildcard_risks: usize = 0,
    conflicts: usize = 0,
    grade: HygieneGrade = .healthy,
    issues_total: usize = 0,
    issues: [max_audit_detail_lines]SaccessIssue = undefined,
    issues_len: usize = 0,

    pub fn issueSlice(self: *const SaccessAuditReport) []const SaccessIssue {
        return self.issues[0..self.issues_len];
    }

    fn pushIssue(self: *SaccessAuditReport, issue: SaccessIssue) void {
        self.issues_total += 1;
        if (self.issues_len < self.issues.len) {
            self.issues[self.issues_len] = issue;
            self.issues_len += 1;
        }
    }
};

/// Effective precedence rank matching `ircx_access_store.Level.precedence()`,
/// with deterministic tie-breaking (`HOST > GRANT`).
pub fn effectiveRank(level: ircx_access_store.Level) u8 {
    return switch (level) {
        .deny => 6,
        .founder => 5,
        .owner => 4,
        .host => 3,
        .grant => 2,
        .voice => 1,
    };
}

/// Display rank along the IRCX ladder (`FOUNDER -> OWNER -> HOST -> VOICE -> GRANT -> DENY`).
pub fn ladderDisplayRank(level: ircx_access_store.Level) u8 {
    return switch (level) {
        .founder => 0,
        .owner => 1,
        .host => 2,
        .voice => 3,
        .grant => 4,
        .deny => 5,
    };
}

fn ruleIsExpired(rule: CheckRule, now_seconds: u64) bool {
    const at = rule.expires_at orelse return false;
    if (now_seconds == 0) return false;
    return now_seconds >= at;
}

fn ruleRemainingSeconds(rule: CheckRule, now_seconds: u64) ?u64 {
    const at = rule.expires_at orelse return null;
    if (now_seconds == 0 or at <= now_seconds) return null;
    return at - now_seconds;
}

/// Pure, allocation-free evaluation of `subject_mask` against `rules` across
/// the full IRCX precedence ladder. Matched rules are written to `out` sorted
/// by `ladderDisplayRank` (`FOUNDER -> OWNER -> HOST -> VOICE -> GRANT -> DENY`),
/// while `winning_level` reflects effective enforcement precedence (`DENY` wins).
pub fn evaluateCheckRules(
    rules: []const CheckRule,
    subject_mask: []const u8,
    cloak_ctx: ?cloak_match.Context,
    now_seconds: u64,
    out: []CheckMatch,
) CheckResult {
    var result = CheckResult{};
    var filled: usize = 0;

    for (rules) |rule| {
        if (ruleIsExpired(rule, now_seconds)) continue;
        if (!cloak_match.match(rule.mask, subject_mask, cloak_ctx)) continue;

        result.total_matched += 1;
        if (result.winning_level == null or effectiveRank(rule.level) > effectiveRank(result.winning_level.?)) {
            result.winning_level = rule.level;
            result.winning_mask = rule.mask;
        }
        if (filled < out.len) {
            out[filled] = .{
                .rule = rule,
                .remaining_seconds = ruleRemainingSeconds(rule, now_seconds),
            };
            filled += 1;
        } else {
            result.truncated = true;
        }
    }

    const slice = out[0..filled];
    std.sort.insertion(CheckMatch, slice, {}, struct {
        fn lessThan(_: void, lhs: CheckMatch, rhs: CheckMatch) bool {
            const lr = ladderDisplayRank(lhs.rule.level);
            const rr = ladderDisplayRank(rhs.rule.level);
            if (lr != rr) return lr < rr;
            return std.ascii.lessThanIgnoreCase(lhs.rule.mask, rhs.rule.mask);
        }
    }.lessThan);
    result.matched = slice;
    return result;
}

fn isAllStars(raw: []const u8) bool {
    if (raw.len == 0) return false;
    for (raw) |c| {
        if (c != '*') return false;
    }
    return true;
}

/// True when `mask` matches every user on every host (e.g. `*!*@*`).
pub fn isUniversalWildcardMask(mask: []const u8) bool {
    const parts = hostmask.splitMask(mask);
    return isAllStars(parts.nick) and isAllStars(parts.user) and isAllStars(parts.host);
}

/// True when `mask` carries an unconstrained wildcard host (`*@*`, `nick!*@*`,
/// `*!user@*`, `*!*@*`).
pub fn isBroadWildcardMask(mask: []const u8) bool {
    const parts = hostmask.splitMask(mask);
    return isAllStars(parts.host);
}

fn globOnlyStarSubsumes(broader: []const u8, narrower: []const u8) bool {
    var b: usize = 0;
    var n: usize = 0;
    var star: ?usize = null;
    var star_n: usize = 0;

    while (n < narrower.len) {
        if (b < broader.len and broader[b] == '*') {
            star = b;
            star_n = n;
            b += 1;
        } else if (b < broader.len and narrower[n] != '*' and
            std.ascii.toLower(broader[b]) == std.ascii.toLower(narrower[n]))
        {
            b += 1;
            n += 1;
        } else if (star) |s| {
            b = s + 1;
            star_n += 1;
            n = star_n;
        } else {
            return false;
        }
    }
    while (b < broader.len and broader[b] == '*') b += 1;
    return b == broader.len;
}

/// Conservative glob subsumption: true when every string matched by `narrower`
/// is also matched by `broader`. Allocation-free and bounded-time.
pub fn globSubsumes(broader: []const u8, narrower: []const u8) bool {
    if (isAllStars(broader)) return true;
    if (std.ascii.eqlIgnoreCase(broader, narrower)) return true;
    if (std.mem.indexOfAny(u8, narrower, "*?") == null) {
        return hostmask.matchGlob(broader, narrower);
    }
    if (std.mem.indexOfScalar(u8, broader, '?') != null or
        std.mem.indexOfScalar(u8, narrower, '?') != null)
    {
        return false;
    }
    return globOnlyStarSubsumes(broader, narrower);
}

/// Conservative hostmask subsumption across all 3 components (`nick!user@host`).
pub fn maskSubsumes(broader: []const u8, narrower: []const u8) bool {
    const bp = hostmask.splitMask(broader);
    const np = hostmask.splitMask(narrower);
    return globSubsumes(bp.nick, np.nick) and
        globSubsumes(bp.user, np.user) and
        globSubsumes(bp.host, np.host);
}

fn ruleCoversLifetime(broader: CheckRule, narrower: CheckRule) bool {
    const b_exp = broader.expires_at orelse return true;
    const n_exp = narrower.expires_at orelse return false;
    return b_exp >= n_exp;
}

/// Pure, allocation-free hygiene audit of a channel ACL slice.
pub fn auditChannelRules(rules: []const CheckRule, now_seconds: u64) AccessAuditReport {
    var report = AccessAuditReport{};

    for (rules, 0..) |rule, idx| {
        if (ruleIsExpired(rule, now_seconds)) continue;
        report.total += 1;
        report.counts.add(rule.level);

        if (ruleRemainingSeconds(rule, now_seconds)) |rem| {
            if (rem <= expiring_soon_window_seconds) {
                report.expiring_soon += 1;
                report.pushFinding(.{
                    .kind = .expiring_soon,
                    .level = rule.level,
                    .mask = rule.mask,
                    .remaining_seconds = rem,
                });
            }
        }

        if (isUniversalWildcardMask(rule.mask)) {
            report.universal_wildcards += 1;
            report.broad_wildcards += 1;
            report.pushFinding(.{
                .kind = .broad_wildcard,
                .level = rule.level,
                .mask = rule.mask,
            });
        } else if (isBroadWildcardMask(rule.mask)) {
            report.broad_wildcards += 1;
            report.pushFinding(.{
                .kind = .broad_wildcard,
                .level = rule.level,
                .mask = rule.mask,
            });
        }

        for (rules, 0..) |other, j| {
            if (idx == j or ruleIsExpired(other, now_seconds)) continue;
            if (!ruleCoversLifetime(other, rule)) continue;
            if (!maskSubsumes(other.mask, rule.mask)) continue;

            if (effectiveRank(other.level) > effectiveRank(rule.level)) {
                report.shadowed_rules += 1;
                report.pushFinding(.{
                    .kind = .shadowed,
                    .level = rule.level,
                    .mask = rule.mask,
                    .other_level = other.level,
                    .other_mask = other.mask,
                });
                break;
            } else if (other.level == rule.level) {
                const same_mask = std.ascii.eqlIgnoreCase(other.mask, rule.mask);
                if (!same_mask or j < idx) {
                    report.redundant_rules += 1;
                    report.pushFinding(.{
                        .kind = .redundant,
                        .level = rule.level,
                        .mask = rule.mask,
                        .other_level = other.level,
                        .other_mask = other.mask,
                    });
                    break;
                }
            }
        }
    }

    const privileged_broad = hasPrivilegedBroadWildcard(rules, now_seconds);
    if (report.universal_wildcards > 0 or report.shadowed_rules > 0 or privileged_broad) {
        report.grade = .warning;
    } else if (report.expiring_soon > 0 or report.redundant_rules > 0 or report.broad_wildcards > 0) {
        report.grade = .caution;
    } else {
        report.grade = .healthy;
    }
    return report;
}

fn hasPrivilegedBroadWildcard(rules: []const CheckRule, now_seconds: u64) bool {
    for (rules) |rule| {
        if (ruleIsExpired(rule, now_seconds)) continue;
        if (!isBroadWildcardMask(rule.mask)) continue;
        switch (rule.level) {
            .founder, .owner, .host, .deny => return true,
            .voice, .grant => {},
        }
    }
    return false;
}

fn isSaccessBroadGlob(entry: ircx_saccess.Entry) bool {
    return switch (entry.entry_type) {
        .grant, .deny, .gag => isBroadWildcardMask(entry.mask),
        .nonick, .holdnick => isAllStars(entry.mask),
        .nochannel => blk: {
            if (isAllStars(entry.mask)) break :blk true;
            if (entry.mask.len >= 2 and (entry.mask[0] == '#' or entry.mask[0] == '&')) {
                break :blk isAllStars(entry.mask[1..]);
            }
            break :blk false;
        },
    };
}

fn saccessEntriesConflict(a: ircx_saccess.Entry, b: ircx_saccess.Entry) bool {
    if (a.entry_type == b.entry_type) return false;
    // Hostmask-family conflicts: GRANT vs DENY/GAG, DENY vs GAG.
    const a_host = a.entry_type == .grant or a.entry_type == .deny or a.entry_type == .gag;
    const b_host = b.entry_type == .grant or b.entry_type == .deny or b.entry_type == .gag;
    if (a_host and b_host) {
        return maskSubsumes(a.mask, b.mask) or maskSubsumes(b.mask, a.mask);
    }
    // Nick-family conflicts: NONICK vs HOLDNICK.
    const a_nick = a.entry_type == .nonick or a.entry_type == .holdnick;
    const b_nick = b.entry_type == .nonick or b.entry_type == .holdnick;
    if (a_nick and b_nick) {
        return globSubsumes(a.mask, b.mask) or globSubsumes(b.mask, a.mask);
    }
    return false;
}

/// Pure, allocation-free global `SACCESS` store audit.
pub fn auditSaccessEntries(entries: []const ircx_saccess.Entry) SaccessAuditReport {
    var report = SaccessAuditReport{};
    report.counts.total = entries.len;

    for (entries, 0..) |entry, i| {
        switch (entry.entry_type) {
            .grant => report.counts.grant += 1,
            .deny => report.counts.deny += 1,
            .gag => report.counts.gag += 1,
            .holdnick => report.counts.hold += 1,
            .nonick => report.counts.nick += 1,
            .nochannel => report.counts.channel += 1,
        }

        if (isSaccessBroadGlob(entry)) {
            report.wildcard_risks += 1;
            report.pushIssue(.{
                .kind = .wildcard_risk,
                .entry_type = entry.entry_type,
                .mask = entry.mask,
                .reason = entry.reason,
            });
        }

        for (entries[i + 1 ..]) |other| {
            if (saccessEntriesConflict(entry, other)) {
                report.conflicts += 1;
                report.pushIssue(.{
                    .kind = .conflict,
                    .entry_type = entry.entry_type,
                    .mask = entry.mask,
                    .other_type = other.entry_type,
                    .other_mask = other.mask,
                    .reason = entry.reason,
                });
            }
        }
    }

    if (report.wildcard_risks > 0 or report.conflicts > 0) {
        report.grade = .warning;
    } else if (report.counts.total >= 200) {
        report.grade = .caution;
    } else {
        report.grade = .healthy;
    }
    return report;
}

/// Scrub credentials and control characters from a text slice into `out`.
pub fn scrubText(input: []const u8, out: []u8) []const u8 {
    const redacted = credential_redaction.redactInto(input, out);
    for (out[0..redacted.len]) |*b| {
        if (b.* < 0x20 or b.* == 0x7f) b.* = ' ';
    }
    return out[0..redacted.len];
}

/// Format one `CHECK` matched-rule notice line, redacting `reason` via
/// `credential_redaction.redactInto`.
pub fn formatCheckMatchLine(buf: []u8, channel: []const u8, m: CheckMatch) ?[]const u8 {
    var reason_buf: [256]u8 = undefined;
    const reason_safe = if (m.rule.reason) |r|
        (if (r.len != 0) scrubText(r, &reason_buf) else "none")
    else
        "none";

    var raw_buf: [512]u8 = undefined;
    const raw = if (m.remaining_seconds) |rem|
        std.fmt.bufPrint(
            &raw_buf,
            "ACCESS CHECK rule channel={s} level={s} mask={s} timeout={d}s remaining={d}s reason={s}",
            .{ channel, m.rule.level.token(), m.rule.mask, m.rule.duration orelse 0, rem, reason_safe },
        ) catch return null
    else if (m.rule.duration) |dur|
        (if (dur != 0)
            std.fmt.bufPrint(
                &raw_buf,
                "ACCESS CHECK rule channel={s} level={s} mask={s} timeout={d}s reason={s}",
                .{ channel, m.rule.level.token(), m.rule.mask, dur, reason_safe },
            ) catch return null
        else
            std.fmt.bufPrint(
                &raw_buf,
                "ACCESS CHECK rule channel={s} level={s} mask={s} timeout=permanent reason={s}",
                .{ channel, m.rule.level.token(), m.rule.mask, reason_safe },
            ) catch return null)
    else
        std.fmt.bufPrint(
            &raw_buf,
            "ACCESS CHECK rule channel={s} level={s} mask={s} timeout=permanent reason={s}",
            .{ channel, m.rule.level.token(), m.rule.mask, reason_safe },
        ) catch return null;
    return scrubText(raw, buf);
}

pub fn formatCheckSummaryLine(buf: []u8, channel: []const u8, subject: []const u8, res: CheckResult) ?[]const u8 {
    const effective = if (res.winning_level) |lv| lv.token() else "NONE";
    var raw_buf: [512]u8 = undefined;
    const raw = if (res.truncated)
        std.fmt.bufPrint(
            &raw_buf,
            "ACCESS CHECK channel={s} subject={s} effective={s} matched={d} truncated=true",
            .{ channel, subject, effective, res.total_matched },
        ) catch return null
    else
        std.fmt.bufPrint(
            &raw_buf,
            "ACCESS CHECK channel={s} subject={s} effective={s} matched={d}",
            .{ channel, subject, effective, res.total_matched },
        ) catch return null;
    return scrubText(raw, buf);
}

/// Format one canonical replayable `ACCESS <#chan> ADD ...` notice line.
pub fn formatExportRuleLine(buf: []u8, channel: []const u8, rule: CheckRule, now_seconds: u64) ?[]const u8 {
    const remaining = ruleRemainingSeconds(rule, now_seconds);
    const timeout_opt: ?u64 = if (remaining) |rem|
        rem
    else if (rule.duration) |d|
        (if (d != 0) d else null)
    else
        null;

    var raw_buf: [512]u8 = undefined;
    const raw = if (timeout_opt) |t| blk: {
        if (rule.reason) |r| {
            if (r.len != 0) {
                var rbuf: [256]u8 = undefined;
                const rs = scrubText(r, &rbuf);
                break :blk std.fmt.bufPrint(&raw_buf, "ACCESS {s} ADD {s} {s} {d} :{s}", .{ channel, rule.level.token(), rule.mask, t, rs }) catch return null;
            }
        }
        break :blk std.fmt.bufPrint(&raw_buf, "ACCESS {s} ADD {s} {s} {d}", .{ channel, rule.level.token(), rule.mask, t }) catch return null;
    } else blk: {
        if (rule.reason) |r| {
            if (r.len != 0) {
                var rbuf: [256]u8 = undefined;
                const rs = scrubText(r, &rbuf);
                break :blk std.fmt.bufPrint(&raw_buf, "ACCESS {s} ADD {s} {s} :{s}", .{ channel, rule.level.token(), rule.mask, rs }) catch return null;
            }
        }
        break :blk std.fmt.bufPrint(&raw_buf, "ACCESS {s} ADD {s} {s}", .{ channel, rule.level.token(), rule.mask }) catch return null;
    };
    return scrubText(raw, buf);
}

pub fn formatAuditSummaryLine(buf: []u8, channel: []const u8, report: AccessAuditReport) ?[]const u8 {
    var raw_buf: [512]u8 = undefined;
    const raw = std.fmt.bufPrint(
        &raw_buf,
        "ACCESS AUDIT channel={s} grade={s} total={d} founder={d} owner={d} host={d} voice={d} grant={d} deny={d} expiring_1h={d} shadowed={d} redundant={d} broad_wildcards={d}",
        .{
            channel,
            report.grade.token(),
            report.total,
            report.counts.founder,
            report.counts.owner,
            report.counts.host,
            report.counts.voice,
            report.counts.grant,
            report.counts.deny,
            report.expiring_soon,
            report.shadowed_rules,
            report.redundant_rules,
            report.broad_wildcards,
        },
    ) catch return null;
    return scrubText(raw, buf);
}

pub fn formatSaccessAuditSummaryLine(buf: []u8, report: SaccessAuditReport, truncated: bool) ?[]const u8 {
    var raw_buf: [512]u8 = undefined;
    const raw = if (truncated)
        std.fmt.bufPrint(
            &raw_buf,
            "SACCESS AUDIT grade={s} total={d} grant={d} deny={d} gag={d} hold={d} nick={d} channel={d} wildcard_risks={d} conflicts={d} truncated=true",
            .{
                report.grade.token(),
                report.counts.total,
                report.counts.grant,
                report.counts.deny,
                report.counts.gag,
                report.counts.hold,
                report.counts.nick,
                report.counts.channel,
                report.wildcard_risks,
                report.conflicts,
            },
        ) catch return null
    else
        std.fmt.bufPrint(
            &raw_buf,
            "SACCESS AUDIT grade={s} total={d} grant={d} deny={d} gag={d} hold={d} nick={d} channel={d} wildcard_risks={d} conflicts={d}",
            .{
                report.grade.token(),
                report.counts.total,
                report.counts.grant,
                report.counts.deny,
                report.counts.gag,
                report.counts.hold,
                report.counts.nick,
                report.counts.channel,
                report.wildcard_risks,
                report.conflicts,
            },
        ) catch return null;
    return scrubText(raw, buf);
}

// ============================================================================
// Daemon Command Handlers
// ============================================================================

fn overrideActive(conn: anytype) bool {
    return conn.session.hasUmode(.override) and conn.session.hasPriv(.oper_override);
}

fn auditAccessChange(self: anytype, conn: anytype, action: svc_operaudit.Action, channel: []const u8, detail: []const u8) void {
    const proof_id = self.recordOperAudit(conn.session.displayName(), action, channel, detail);
    var event_buf: [1024]u8 = undefined;
    const event_note = if (proof_id) |pid|
        std.fmt.bufPrint(&event_buf, "ACCESS {s} {s} proof={s}", .{ channel, detail, pid[0..] }) catch return
    else
        std.fmt.bufPrint(&event_buf, "ACCESS {s} {s}", .{ channel, detail }) catch return;
    self.publishOperEvent(.oper_action, .notice, event_note) catch {};
}

/// Dispatch extended `ACCESS` subcommands (`CHECK`/`RULECHECK`, `AUDIT`,
/// `TEMPLATE`, `EXPORT`, or `ACCESS * AUDIT`). Returns `true` when handled.
pub fn handleAccessExtended(self: anytype, id: client_model.ClientId, conn: anytype, parsed: anytype) !bool {
    const params = parsed.paramSlice();
    if (params.len < 2) return false;
    if (std.mem.eql(u8, params[0], "*") and std.ascii.eqlIgnoreCase(params[1], "AUDIT")) {
        try handleSaccessAudit(self, conn, params[1..]);
        return true;
    }
    const sub = params[1];
    if (std.ascii.eqlIgnoreCase(sub, "CHECK") or std.ascii.eqlIgnoreCase(sub, "RULECHECK")) {
        try handleAccessCheck(self, id, conn, params);
        return true;
    }
    if (std.ascii.eqlIgnoreCase(sub, "AUDIT")) {
        try handleAccessAudit(self, id, conn, params);
        return true;
    }
    if (std.ascii.eqlIgnoreCase(sub, "TEMPLATE")) {
        try handleAccessTemplate(self, id, conn, params);
        return true;
    }
    if (std.ascii.eqlIgnoreCase(sub, "EXPORT")) {
        try handleAccessExport(self, id, conn, params);
        return true;
    }
    return false;
}

/// Dispatch extended `SACCESS` subcommands (`AUDIT`). Returns `true` when handled.
pub fn handleSaccessExtended(self: anytype, conn: anytype, parsed: anytype) !bool {
    const params = parsed.paramSlice();
    if (params.len >= 1 and std.ascii.eqlIgnoreCase(params[0], "AUDIT")) {
        try handleSaccessAudit(self, conn, params);
        return true;
    }
    return false;
}

/// `ACCESS <#channel> CHECK <nick|mask>` (also `RULECHECK`).
pub fn handleAccessCheck(self: anytype, id: client_model.ClientId, conn: anytype, params: []const []const u8) !void {
    if (params.len < 3 or params[0].len == 0 or params[2].len == 0) {
        try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"ACCESS"}, "Usage: ACCESS <#channel> CHECK <nick|mask>");
        return;
    }
    const channel = params[0];
    const query = params[2];

    if (self.channelConcealedOrMissing(id, channel, overrideActive(conn))) {
        try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }
    if (!self.accessCanManage(id, conn, channel, null)) {
        try self.replyNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "You're not channel operator");
        return;
    }

    var prefix_buf: client_identity_limits.PrefixBuffer = undefined;
    var norm_buf: [512]u8 = undefined;
    var subject_mask: []const u8 = query;
    var cloak_ctx: ?cloak_match.Context = null;

    if (std.mem.indexOfAny(u8, query, "!@") == null) {
        const audit_read = conn.session.hasPriv(.audit_read);
        if (self.world.findNick(query)) |wid| {
            const on_channel = self.world.isMember(channel, wid);
            if (audit_read or on_channel) {
                if (self.connFor(self.clientIdOfWorld(wid))) |tconn| {
                    subject_mask = self.clientPrefixOf(tconn, &prefix_buf);
                    // Opaque cloak derivation across arbitrary epochs is strictly
                    // restricted to .audit_read auditors (matching ACCESS EXPLAIN).
                    if (audit_read) cloak_ctx = self.cloakMatchContext(tconn);
                } else {
                    subject_mask = hostmask.normalize(&norm_buf, query) catch query;
                }
            } else {
                subject_mask = hostmask.normalize(&norm_buf, query) catch query;
            }
        } else {
            subject_mask = hostmask.normalize(&norm_buf, query) catch query;
        }
    } else {
        subject_mask = hostmask.normalize(&norm_buf, query) catch query;
    }

    self.access.now_seconds = self.accessNowSeconds();
    var views: [max_eval_rules]ircx_access_store.EntryView = undefined;
    const entries = self.access.list(channel, &views) catch views[0..0];
    var rules: [max_eval_rules]CheckRule = undefined;
    for (entries, 0..) |ev, i| rules[i] = CheckRule.fromEntryView(ev);

    var matches_buf: [max_eval_rules]CheckMatch = undefined;
    const res = evaluateCheckRules(rules[0..entries.len], subject_mask, cloak_ctx, self.access.now_seconds, &matches_buf);

    var line_buf: [512]u8 = undefined;
    if (formatCheckSummaryLine(&line_buf, channel, subject_mask, res)) |summary| {
        try self.noticeTo(conn, summary);
    }
    for (res.matched) |m| {
        if (formatCheckMatchLine(&line_buf, channel, m)) |line| {
            try self.noticeTo(conn, line);
        }
    }
}

/// `ACCESS <#channel> AUDIT`
pub fn handleAccessAudit(self: anytype, id: client_model.ClientId, conn: anytype, params: []const []const u8) !void {
    if (params.len < 2 or params[0].len == 0) {
        try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"ACCESS"}, "Usage: ACCESS <#channel> AUDIT");
        return;
    }
    const channel = params[0];
    if (self.channelConcealedOrMissing(id, channel, overrideActive(conn))) {
        try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }
    if (!self.accessCanManage(id, conn, channel, null)) {
        try self.replyNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "You're not channel operator");
        return;
    }

    self.access.now_seconds = self.accessNowSeconds();
    var views: [max_eval_rules]ircx_access_store.EntryView = undefined;
    const entries = self.access.list(channel, &views) catch views[0..0];
    var rules: [max_eval_rules]CheckRule = undefined;
    for (entries, 0..) |ev, i| rules[i] = CheckRule.fromEntryView(ev);

    const report = auditChannelRules(rules[0..entries.len], self.access.now_seconds);
    var line_buf: [512]u8 = undefined;
    if (formatAuditSummaryLine(&line_buf, channel, report)) |summary| {
        try self.noticeTo(conn, summary);
    }
    for (report.findingSlice()) |f| {
        var raw_buf: [512]u8 = undefined;
        const raw = switch (f.kind) {
            .expiring_soon => std.fmt.bufPrint(
                &raw_buf,
                "ACCESS AUDIT finding=expiring_soon channel={s} level={s} mask={s} remaining={d}s",
                .{ channel, f.level.token(), f.mask, f.remaining_seconds orelse 0 },
            ) catch continue,
            .broad_wildcard => std.fmt.bufPrint(
                &raw_buf,
                "ACCESS AUDIT finding=broad_wildcard channel={s} level={s} mask={s}",
                .{ channel, f.level.token(), f.mask },
            ) catch continue,
            .shadowed => std.fmt.bufPrint(
                &raw_buf,
                "ACCESS AUDIT finding=shadowed channel={s} level={s} mask={s} by_level={s} by_mask={s}",
                .{ channel, f.level.token(), f.mask, f.other_level.?.token(), f.other_mask.? },
            ) catch continue,
            .redundant => std.fmt.bufPrint(
                &raw_buf,
                "ACCESS AUDIT finding=redundant channel={s} level={s} mask={s} by_level={s} by_mask={s}",
                .{ channel, f.level.token(), f.mask, f.other_level.?.token(), f.other_mask.? },
            ) catch continue,
        };
        try self.noticeTo(conn, scrubText(raw, &line_buf));
    }
}

/// `ACCESS <#channel> TEMPLATE <LIST|PREVIEW|APPLY> [name]`
pub fn handleAccessTemplate(self: anytype, id: client_model.ClientId, conn: anytype, params: []const []const u8) !void {
    if (params.len < 3 or params[0].len == 0 or params[2].len == 0) {
        try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"ACCESS"}, "Usage: ACCESS <#channel> TEMPLATE <LIST|PREVIEW|APPLY> [name]");
        return;
    }
    const channel = params[0];
    const action = params[2];

    if (std.ascii.eqlIgnoreCase(action, "LIST")) {
        if (!std.mem.eql(u8, channel, "*") and self.channelConcealedOrMissing(id, channel, overrideActive(conn))) {
            try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
            return;
        }
        var line_buf: [512]u8 = undefined;
        for (template_catalog) |tpl| {
            var raw_buf: [512]u8 = undefined;
            const raw = std.fmt.bufPrint(
                &raw_buf,
                "ACCESS TEMPLATE {s} rules={d} :{s}",
                .{ tpl.name, tpl.rules.len, tpl.summary },
            ) catch continue;
            try self.noticeTo(conn, scrubText(raw, &line_buf));
        }
        return;
    }

    if (self.channelConcealedOrMissing(id, channel, overrideActive(conn))) {
        try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }
    if (params.len < 4 or params[3].len == 0) {
        try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"ACCESS"}, "Usage: ACCESS <#channel> TEMPLATE <PREVIEW|APPLY> <name>");
        return;
    }
    const tpl_name = params[3];
    const tpl = findTemplate(tpl_name) orelse {
        try self.failReply(conn, "ACCESS", "UNKNOWN_TEMPLATE", "Unknown ACCESS template (try ACCESS <#channel> TEMPLATE LIST)");
        return;
    };

    if (std.ascii.eqlIgnoreCase(action, "PREVIEW")) {
        var line_buf: [512]u8 = undefined;
        var raw_buf: [512]u8 = undefined;
        const head = std.fmt.bufPrint(
            &raw_buf,
            "ACCESS TEMPLATE PREVIEW channel={s} name={s} rules={d} :{s}",
            .{ channel, tpl.name, tpl.rules.len, tpl.summary },
        ) catch return;
        try self.noticeTo(conn, scrubText(head, &line_buf));
        for (tpl.rules) |rule| {
            const line = if (rule.timeout) |t|
                std.fmt.bufPrint(&raw_buf, "ACCESS TEMPLATE PREVIEW rule={s} mask={s} timeout={d}s", .{ rule.level.token(), rule.mask, t }) catch continue
            else
                std.fmt.bufPrint(&raw_buf, "ACCESS TEMPLATE PREVIEW rule={s} mask={s} timeout=permanent", .{ rule.level.token(), rule.mask }) catch continue;
            try self.noticeTo(conn, scrubText(line, &line_buf));
        }
        return;
    }

    if (std.ascii.eqlIgnoreCase(action, "APPLY")) {
        if (!self.accessCanManage(id, conn, channel, .owner)) {
            try self.replyNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "You're not channel owner");
            return;
        }
        if (overrideActive(conn) and self.accessOverrideWouldBypass(id, channel, .owner)) {
            var od_buf: [192]u8 = undefined;
            const od = std.fmt.bufPrint(&od_buf, "TEMPLATE APPLY {s}", .{tpl.name}) catch "TEMPLATE APPLY";
            self.auditOverrideUse(conn, "ACCESS", channel, od);
        }

        self.access.now_seconds = self.accessNowSeconds();
        self.syncAccessLocalNode();
        const access_hlc_before = self.access.hlc;

        var applied: usize = 0;
        for (tpl.rules) |rule| {
            self.access.add(channel, rule.level, rule.mask, conn.session.displayName(), rule.timeout) catch {
                self.broadcastAccessChangesSince(access_hlc_before, channel);
                try self.replyNumeric(conn, .ERR_NOPRIVILEGES, &.{channel}, "Cannot apply ACCESS template");
                return;
            };
            applied += 1;
        }
        self.broadcastAccessChangesSince(access_hlc_before, channel);

        var detail_buf: [256]u8 = undefined;
        const detail = std.fmt.bufPrint(&detail_buf, "TEMPLATE APPLY {s} rules={d}", .{ tpl.name, applied }) catch "TEMPLATE APPLY";
        auditAccessChange(self, conn, .access_add, channel, detail);

        var note_buf: [256]u8 = undefined;
        const note = std.fmt.bufPrint(&note_buf, "applied template {s} ({d} rules) to {s}", .{ tpl.name, applied, channel }) catch "ACCESS template applied";
        try self.noteReply(conn, "ACCESS", "TEMPLATE_APPLIED", note);
        return;
    }

    try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"ACCESS"}, "Usage: ACCESS <#channel> TEMPLATE <LIST|PREVIEW|APPLY> [name]");
}

/// `ACCESS <#channel> EXPORT`
pub fn handleAccessExport(self: anytype, id: client_model.ClientId, conn: anytype, params: []const []const u8) !void {
    if (params.len < 2 or params[0].len == 0) {
        try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"ACCESS"}, "Usage: ACCESS <#channel> EXPORT");
        return;
    }
    const channel = params[0];
    if (self.channelConcealedOrMissing(id, channel, overrideActive(conn))) {
        try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }
    if (!self.accessCanManage(id, conn, channel, null)) {
        try self.replyNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "You're not channel operator");
        return;
    }

    self.access.now_seconds = self.accessNowSeconds();
    var views: [max_eval_rules]ircx_access_store.EntryView = undefined;
    const entries = self.access.list(channel, &views) catch views[0..0];

    var line_buf: [512]u8 = undefined;
    for (entries) |ev| {
        const rule = CheckRule.fromEntryView(ev);
        if (formatExportRuleLine(&line_buf, channel, rule, self.access.now_seconds)) |line| {
            try self.noticeTo(conn, line);
        }
    }
    var summary_buf: [256]u8 = undefined;
    const summary = std.fmt.bufPrint(&summary_buf, "ACCESS EXPORT channel={s} count={d}", .{ channel, entries.len }) catch return;
    try self.noticeTo(conn, scrubText(summary, &line_buf));
}

/// `SACCESS AUDIT` (and `ACCESS * AUDIT`).
pub fn handleSaccessAudit(self: anytype, conn: anytype, params: []const []const u8) !void {
    _ = params;
    if (!self.requirePriv(conn, .service_admin)) return;

    var entries: [max_saccess_audit_entries]ircx_saccess.Entry = undefined;
    var count: usize = 0;
    var idx: usize = 0;
    var truncated = false;
    while (self.saccess.snapshotAt(idx)) |entry| : (idx += 1) {
        if (count >= entries.len) {
            truncated = true;
            break;
        }
        entries[count] = entry;
        count += 1;
    }

    const report = auditSaccessEntries(entries[0..count]);
    var line_buf: [512]u8 = undefined;
    if (formatSaccessAuditSummaryLine(&line_buf, report, truncated)) |summary| {
        try self.noticeTo(conn, summary);
    }
    for (report.issueSlice()) |issue| {
        var raw_buf: [512]u8 = undefined;
        const raw = switch (issue.kind) {
            .wildcard_risk => std.fmt.bufPrint(
                &raw_buf,
                "SACCESS AUDIT issue=wildcard_risk type={s} mask={s}",
                .{ issue.entry_type.token(), issue.mask },
            ) catch continue,
            .conflict => std.fmt.bufPrint(
                &raw_buf,
                "SACCESS AUDIT issue=conflict a={s}:{s} b={s}:{s}",
                .{ issue.entry_type.token(), issue.mask, issue.other_type.?.token(), issue.other_mask.? },
            ) catch continue,
        };
        try self.noticeTo(conn, scrubText(raw, &line_buf));
    }
}

// ============================================================================
// Unit Tests (allocation-free)
// ============================================================================

test "ircx_access_advisor: full precedence ladder and DENY override" {
    const rules = [_]CheckRule{
        .{ .level = .voice, .mask = "*!*@*.example.test", .duration = 300, .expires_at = 2000, .reason = "voice token sst_0123456789abcdef0123456789abcdef" },
        .{ .level = .grant, .mask = "alice!*@*.example.test" },
        .{ .level = .host, .mask = "alice!u@*.example.test" },
        .{ .level = .owner, .mask = "alice!u@host.example.test" },
        .{ .level = .founder, .mask = "alice!u@host.example.test" },
    };

    var out: [8]CheckMatch = undefined;
    const res = evaluateCheckRules(&rules, "alice!u@host.example.test", null, 1000, &out);
    try std.testing.expectEqual(@as(usize, 5), res.total_matched);
    try std.testing.expectEqual(ircx_access_store.Level.founder, res.winning_level.?);
    try std.testing.expectEqual(ircx_access_store.Level.founder, res.matched[0].rule.level);
    try std.testing.expectEqual(ircx_access_store.Level.owner, res.matched[1].rule.level);
    try std.testing.expectEqual(ircx_access_store.Level.host, res.matched[2].rule.level);
    try std.testing.expectEqual(ircx_access_store.Level.voice, res.matched[3].rule.level);
    try std.testing.expectEqual(ircx_access_store.Level.grant, res.matched[4].rule.level);

    // Explicit DENY outranks FOUNDER.
    const rules_with_deny = rules ++ [_]CheckRule{
        .{ .level = .deny, .mask = "alice!*@*", .duration = 60, .expires_at = 1060, .reason = "PASS hunter2secret" },
    };
    const res_deny = evaluateCheckRules(&rules_with_deny, "alice!u@host.example.test", null, 1000, &out);
    try std.testing.expectEqual(@as(usize, 6), res_deny.total_matched);
    try std.testing.expectEqual(ircx_access_store.Level.deny, res_deny.winning_level.?);
    try std.testing.expectEqual(ircx_access_store.Level.deny, res_deny.matched[5].rule.level);

    // Expired DENY is ignored and FOUNDER wins again.
    const res_expired = evaluateCheckRules(&rules_with_deny, "alice!u@host.example.test", null, 1060, &out);
    try std.testing.expectEqual(@as(usize, 5), res_expired.total_matched);
    try std.testing.expectEqual(ircx_access_store.Level.founder, res_expired.winning_level.?);
}

test "ircx_access_advisor: CHECK formatting redacts secrets in reason" {
    const m = CheckMatch{
        .rule = .{
            .level = .host,
            .mask = "alice!*@*.test",
            .duration = 120,
            .expires_at = 2120,
            .reason = "bearer sst_0123456789abcdef0123456789abcdef pass=secret123",
        },
        .remaining_seconds = 120,
    };
    var buf: [512]u8 = undefined;
    const line = formatCheckMatchLine(&buf, "#dev", m).?;
    try std.testing.expect(std.mem.indexOf(u8, line, "sst_0123456789abcdef") == null);
    try std.testing.expect(std.mem.indexOf(u8, line, "secret123") == null);
    try std.testing.expect(std.mem.indexOf(u8, line, "<redacted>") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "level=HOST") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "timeout=120s") != null);
}

test "ircx_access_advisor: channel AUDIT detects expiring, shadowed, redundant, and wildcard rules" {
    const clean = [_]CheckRule{
        .{ .level = .owner, .mask = "alice!u@staff.example.org" },
        .{ .level = .host, .mask = "bob!u@ops.example.org" },
    };
    const clean_rep = auditChannelRules(&clean, 1000);
    try std.testing.expectEqual(HygieneGrade.healthy, clean_rep.grade);
    try std.testing.expectEqual(@as(usize, 2), clean_rep.total);

    const risky = [_]CheckRule{
        .{ .level = .deny, .mask = "*!*@*.bad.test" },
        .{ .level = .voice, .mask = "troll!u@a.bad.test", .expires_at = 1500 },
        .{ .level = .host, .mask = "*!*@*.ops.test" },
        .{ .level = .host, .mask = "ops1!u@n1.ops.test" },
        .{ .level = .grant, .mask = "*!*@*" },
    };
    const risky_rep = auditChannelRules(&risky, 1000);
    try std.testing.expectEqual(HygieneGrade.warning, risky_rep.grade);
    try std.testing.expectEqual(@as(usize, 1), risky_rep.expiring_soon);
    try std.testing.expectEqual(@as(usize, 1), risky_rep.shadowed_rules);
    try std.testing.expectEqual(@as(usize, 1), risky_rep.redundant_rules);
    try std.testing.expectEqual(@as(usize, 1), risky_rep.universal_wildcards);
}

test "ircx_access_advisor: curated templates catalog is complete and unique" {
    const expected = [_][]const u8{
        "open-community",
        "staff-moderated",
        "auditorium-stage",
        "private-team",
        "lockdown-readonly",
    };
    try std.testing.expectEqual(expected.len, template_catalog.len);
    for (expected, 0..) |name, idx| {
        const tpl = findTemplate(name).?;
        try std.testing.expect(tpl.rules.len >= 1);
        for (tpl.rules) |r| {
            try std.testing.expect(std.mem.indexOfScalar(u8, r.mask, '!') != null);
            try std.testing.expect(std.mem.indexOfScalar(u8, r.mask, '@') != null);
        }
        for (template_catalog[idx + 1 ..]) |other| {
            try std.testing.expect(!std.ascii.eqlIgnoreCase(tpl.name, other.name));
        }
    }
    try std.testing.expect(findTemplate("nonexistent") == null);
}

test "ircx_access_advisor: SACCESS AUDIT summarizes counts, wildcard risks, and conflicts" {
    const entries = [_]ircx_saccess.Entry{
        .{ .entry_type = .grant, .mask = "*!*@*.trusted.net" },
        .{ .entry_type = .deny, .mask = "*!*@bad.trusted.net" },
        .{ .entry_type = .gag, .mask = "noisy!*@*" },
        .{ .entry_type = .holdnick, .mask = "admin*" },
        .{ .entry_type = .nonick, .mask = "admin_bot" },
        .{ .entry_type = .nochannel, .mask = "#*" },
    };
    const report = auditSaccessEntries(&entries);
    try std.testing.expectEqual(@as(usize, 6), report.counts.total);
    try std.testing.expectEqual(@as(usize, 1), report.counts.grant);
    try std.testing.expectEqual(@as(usize, 1), report.counts.deny);
    try std.testing.expectEqual(@as(usize, 1), report.counts.gag);
    try std.testing.expectEqual(@as(usize, 1), report.counts.hold);
    try std.testing.expectEqual(@as(usize, 1), report.counts.nick);
    try std.testing.expectEqual(@as(usize, 1), report.counts.channel);
    try std.testing.expect(report.wildcard_risks >= 2);
    try std.testing.expect(report.conflicts >= 2);
    try std.testing.expectEqual(HygieneGrade.warning, report.grade);
}

test "ircx_access_advisor: EXPORT formatting emits replayable ADD lines" {
    var buf: [512]u8 = undefined;
    const perm = formatExportRuleLine(&buf, "#zig", .{ .level = .owner, .mask = "alice!*@*.org" }, 1000).?;
    try std.testing.expectEqualStrings("ACCESS #zig ADD OWNER alice!*@*.org", perm);

    const timed = formatExportRuleLine(&buf, "#zig", .{ .level = .deny, .mask = "bad!*@*", .duration = 600, .expires_at = 1300 }, 1000).?;
    try std.testing.expectEqualStrings("ACCESS #zig ADD DENY bad!*@* 300", timed);
}

test "ircx_access_advisor: concealed channel fails closed with ERR_NOSUCHCHANNEL" {
    const MockConn = struct {
        session: struct {
            pub fn displayName(_: *const @This()) []const u8 {
                return "alice";
            }
            pub fn isOper(_: *const @This()) bool {
                return false;
            }
            pub fn hasUmode(_: *const @This(), _: anytype) bool {
                return false;
            }
            pub fn hasPriv(_: *const @This(), _: anytype) bool {
                return false;
            }
        } = .{},
        last_numeric: []const u8 = "",
        notices_len: usize = 0,
        notices: [512]u8 = undefined,
    };
    const MockAccess = struct {
        now_seconds: u64 = 1000,
        pub fn list(_: *const @This(), _: []const u8, out: []ircx_access_store.EntryView) ircx_access_store.AccessError![]const ircx_access_store.EntryView {
            return out[0..0];
        }
    };
    const MockWorld = struct {
        pub fn findNick(_: *const @This(), _: []const u8) ?u64 {
            return null;
        }
        pub fn isMember(_: *const @This(), _: []const u8, _: u64) bool {
            return false;
        }
    };
    const MockServer = struct {
        world: MockWorld = .{},
        access: MockAccess = .{},
        pub fn connFor(_: *@This(), _: client_model.ClientId) ?*MockConn {
            return null;
        }
        pub fn clientIdOfWorld(_: *@This(), _: u64) client_model.ClientId {
            return client_model.ClientId.invalid;
        }
        pub fn clientPrefixOf(_: *@This(), _: *const MockConn, _: *client_identity_limits.PrefixBuffer) []const u8 {
            return "alice!u@h";
        }
        pub fn cloakMatchContext(_: *const @This(), _: *const MockConn) ?cloak_match.Context {
            return null;
        }
        pub fn channelConcealedOrMissing(_: *const @This(), _: client_model.ClientId, _: []const u8, _: bool) bool {
            return true;
        }
        pub fn replyNumeric(_: *@This(), conn: *MockConn, code: anytype, _: []const []const u8, _: []const u8) !void {
            conn.last_numeric = @tagName(code);
        }
        pub fn noticeTo(_: *@This(), conn: *MockConn, text: []const u8) !void {
            const n = @min(text.len, conn.notices.len - conn.notices_len);
            @memcpy(conn.notices[conn.notices_len .. conn.notices_len + n], text[0..n]);
            conn.notices_len += n;
        }
        pub fn accessCanManage(_: *@This(), _: client_model.ClientId, _: *MockConn, _: []const u8, _: ?ircx_access_store.Level) bool {
            return false;
        }
        pub fn accessOverrideWouldBypass(_: *@This(), _: client_model.ClientId, _: []const u8, _: ?ircx_access_store.Level) bool {
            return false;
        }
        pub fn auditOverrideUse(_: *@This(), _: *MockConn, _: []const u8, _: []const u8, _: []const u8) void {}
        pub fn accessNowSeconds(_: *const @This()) u64 {
            return 1000;
        }
        pub fn syncAccessLocalNode(_: *@This()) void {}
        pub fn broadcastAccessChangesSince(_: *@This(), _: u64, _: ?[]const u8) void {}
        pub fn recordOperAudit(_: *@This(), _: []const u8, _: svc_operaudit.Action, _: []const u8, _: []const u8) ?[64]u8 {
            return null;
        }
        pub fn publishOperEvent(_: *@This(), _: anytype, _: anytype, _: []const u8) !void {}
        pub fn failReply(_: *@This(), _: *MockConn, _: []const u8, _: []const u8, _: []const u8) !void {}
        pub fn noteReply(_: *@This(), _: *MockConn, _: []const u8, _: []const u8, _: []const u8) !void {}
    };

    var srv = MockServer{};
    var conn = MockConn{};
    try handleAccessCheck(&srv, client_model.ClientId.invalid, &conn, &.{ "#hidden", "CHECK", "bob" });
    try std.testing.expectEqualStrings("ERR_NOSUCHCHANNEL", conn.last_numeric);
    try std.testing.expectEqual(@as(usize, 0), conn.notices_len);
}

test "ircx_access_advisor: CHECK enforces accessCanManage and gates nick lookup + cloakMatchContext" {
    const MockConn = struct {
        session: struct {
            audit_read: bool = false,
            pub fn hasUmode(_: *const @This(), _: anytype) bool {
                return false;
            }
            pub fn hasPriv(self: *const @This(), priv: anytype) bool {
                return priv == .audit_read and self.audit_read;
            }
        } = .{},
        last_numeric: []const u8 = "",
        notices_len: usize = 0,
        notices: [512]u8 = undefined,
        fn reset(self: *@This()) void {
            self.last_numeric = "";
            self.notices_len = 0;
        }
        fn noticeSlice(self: *const @This()) []const u8 {
            return self.notices[0..self.notices_len];
        }
    };
    const MockAccess = struct {
        now_seconds: u64 = 1000,
        pub fn list(_: *const @This(), _: []const u8, out: []ircx_access_store.EntryView) ircx_access_store.AccessError![]const ircx_access_store.EntryView {
            return out[0..0];
        }
    };
    const MockWorld = struct {
        target_member: bool = false,
        pub fn findNick(_: *const @This(), nick: []const u8) ?u64 {
            return if (std.ascii.eqlIgnoreCase(nick, "victim")) 7 else null;
        }
        pub fn isMember(self: *const @This(), _: []const u8, wid: u64) bool {
            return wid == 7 and self.target_member;
        }
    };
    const MockServer = struct {
        world: MockWorld = .{},
        access: MockAccess = .{},
        target: MockConn = .{},
        can_manage: bool = false,
        cloak_ctx_calls: usize = 0,

        pub fn connFor(self: *@This(), _: client_model.ClientId) ?*MockConn {
            return &self.target;
        }
        pub fn clientIdOfWorld(_: *@This(), _: u64) client_model.ClientId {
            return .{ .shard = 0, .slot = 7, .gen = 1 };
        }
        pub fn clientPrefixOf(_: *@This(), _: *const MockConn, _: *client_identity_limits.PrefixBuffer) []const u8 {
            return "victim!realuser@real.host";
        }
        pub fn cloakMatchContext(self: *@This(), _: *const MockConn) ?cloak_match.Context {
            self.cloak_ctx_calls += 1;
            return null;
        }
        pub fn channelConcealedOrMissing(_: *const @This(), _: client_model.ClientId, _: []const u8, _: bool) bool {
            return false;
        }
        pub fn replyNumeric(_: *@This(), conn: *MockConn, code: anytype, _: []const []const u8, _: []const u8) !void {
            conn.last_numeric = @tagName(code);
        }
        pub fn noticeTo(_: *@This(), conn: *MockConn, text: []const u8) !void {
            const n = @min(text.len, conn.notices.len - conn.notices_len);
            @memcpy(conn.notices[conn.notices_len .. conn.notices_len + n], text[0..n]);
            conn.notices_len += n;
        }
        pub fn accessCanManage(self: *@This(), _: client_model.ClientId, _: *MockConn, _: []const u8, _: ?ircx_access_store.Level) bool {
            return self.can_manage;
        }
        pub fn accessNowSeconds(_: *const @This()) u64 {
            return 1000;
        }
    };

    var srv = MockServer{};
    var conn = MockConn{};
    const id = client_model.ClientId{ .shard = 0, .slot = 1, .gen = 1 };

    // Non-manager must be refused with ERR_CHANOPRIVSNEEDED.
    try handleAccessCheck(&srv, id, &conn, &.{ "#probe", "CHECK", "victim" });
    try std.testing.expectEqualStrings("ERR_CHANOPRIVSNEEDED", conn.last_numeric);
    try std.testing.expectEqual(@as(usize, 0), conn.notices_len);
    try std.testing.expectEqual(@as(usize, 0), srv.cloak_ctx_calls);

    // Non-oper channel manager checking a non-member nick must not resolve
    // their live prefix or derive opaque cloak context.
    srv.can_manage = true;
    conn.reset();
    try handleAccessCheck(&srv, id, &conn, &.{ "#probe", "CHECK", "victim" });
    try std.testing.expectEqualStrings("", conn.last_numeric);
    try std.testing.expect(std.mem.indexOf(u8, conn.noticeSlice(), "real.host") == null);
    try std.testing.expectEqual(@as(usize, 0), srv.cloak_ctx_calls);

    // Non-oper channel manager checking an in-channel member sees visible
    // prefix but still cannot invoke cloakMatchContext.
    srv.world.target_member = true;
    conn.reset();
    try handleAccessCheck(&srv, id, &conn, &.{ "#probe", "CHECK", "victim" });
    try std.testing.expect(std.mem.indexOf(u8, conn.noticeSlice(), "victim!realuser@real.host") != null);
    try std.testing.expectEqual(@as(usize, 0), srv.cloak_ctx_calls);

    // Auditor (.audit_read) may resolve off-channel nicks and cloak context.
    srv.world.target_member = false;
    conn.session.audit_read = true;
    conn.reset();
    try handleAccessCheck(&srv, id, &conn, &.{ "#probe", "CHECK", "victim" });
    try std.testing.expect(std.mem.indexOf(u8, conn.noticeSlice(), "victim!realuser@real.host") != null);
    try std.testing.expectEqual(@as(usize, 1), srv.cloak_ctx_calls);
}
