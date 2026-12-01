// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! IRCX channel property inspector: computed security/mode built-ins, schema
//! catalog, metadata audit, curated templates, and secret-safe channel diff.
//!
//! Pure formatting, schema lookup, audit grading, template definitions, and
//! diff computation are allocation-free and fail-closed against secret key
//! disclosure (`FOUNDERKEY`/`OWNERKEY`/`HOSTKEY`/`VOICEKEY`/`MEMBERKEY`) and
//! internal read-marker properties (`read.marker/*`).

const std = @import("std");
const chanmode_ext = @import("../proto/chanmode_ext.zig");
const client_identity_limits = @import("../proto/client_identity_limits.zig");
const e2ee_policy = @import("../proto/e2ee_policy.zig");
const ircx_access_store = @import("../proto/ircx_access_store.zig");
const ircx_modex = @import("../proto/ircx_modex.zig");
const ircx_prop_store = @import("../proto/ircx_prop_store.zig");
const sealed_room = @import("../proto/sealed_room.zig");
const chanmode = @import("chanmode.zig");
const client_model = @import("client.zig");
const credential_redaction = @import("credential_redaction.zig");

pub const max_diff_rows: usize = ircx_prop_store.default_max_props_per_entity * 2;

pub const HistoryPolicy = enum { public, members, opers };
pub const AiPolicy = enum { unspecified, no_ai, local_only, server_ai_ok };

pub const SecurityPosture = struct {
    e2ee: e2ee_policy.Policy = .off,
    history: HistoryPolicy = .public,
    ai: AiPolicy = .unspecified,
    sealed: sealed_room.Visibility = .ordinary,
};

pub const AuditGrade = enum {
    healthy,
    caution,
    warning,

    pub fn token(self: AuditGrade) []const u8 {
        return switch (self) {
            .healthy => "healthy",
            .caution => "caution",
            .warning => "warning",
        };
    }
};

// ============================================================================
// 6 Read-Only Built-In Channel Properties
// ============================================================================

pub fn isReadOnlyBuiltinProp(key: []const u8) bool {
    return std.ascii.eqlIgnoreCase(key, "ACCESSCOUNT") or
        std.ascii.eqlIgnoreCase(key, "ACCESSLEVEL") or
        std.ascii.eqlIgnoreCase(key, "SECURITY") or
        std.ascii.eqlIgnoreCase(key, "MODES") or
        std.ascii.eqlIgnoreCase(key, "CLONEFAMILY") or
        std.ascii.eqlIgnoreCase(key, "WHISPERPOLICY");
}

pub fn formatAccessCount(count: usize, buf: []u8) ?[]const u8 {
    return std.fmt.bufPrint(buf, "{d}", .{count}) catch null;
}

pub fn formatAccessLevel(level: ?ircx_access_store.Level) []const u8 {
    return if (level) |lv| lv.token() else "NONE";
}

pub fn formatSecuritySummary(posture: SecurityPosture, buf: []u8) ?[]const u8 {
    const ai_str: []const u8 = switch (posture.ai) {
        .unspecified => "unspecified",
        .no_ai => "no-ai",
        .local_only => "local-only",
        .server_ai_ok => "server-ai-ok",
    };
    const sealed_str: []const u8 = switch (posture.sealed) {
        .ordinary => "ordinary",
        .sealed => "sealed",
    };
    return std.fmt.bufPrint(
        buf,
        "e2ee={s} hist={s} ai={s} sealed={s}",
        .{ @tagName(posture.e2ee), @tagName(posture.history), ai_str, sealed_str },
    ) catch null;
}

pub fn formatModexActive(
    base_flags: []const u8,
    ext_flags: chanmode_ext.ExtChannelFlags,
    buf: []u8,
) ?[]const u8 {
    var ext_buf: [32]u8 = undefined;
    const ext_letters = chanmode_ext.renderModes(ext_flags, &ext_buf) catch ext_buf[0..0];

    var names: [48][]const u8 = undefined;
    var count: usize = 0;

    for ([_][]const u8{ base_flags, ext_letters }) |letters| {
        for (letters) |c| {
            if (c == '+' or c == '-') continue;
            const name = ircx_modex.letterToName(c) catch continue;
            var dup = false;
            for (names[0..count]) |existing| {
                if (std.ascii.eqlIgnoreCase(existing, name)) {
                    dup = true;
                    break;
                }
            }
            if (!dup and count < names.len) {
                names[count] = name;
                count += 1;
            }
        }
    }

    if (count == 0) {
        const fallback = "PUBLIC";
        if (buf.len < fallback.len) return null;
        @memcpy(buf[0..fallback.len], fallback);
        return buf[0..fallback.len];
    }

    var len: usize = 0;
    for (names[0..count], 0..) |name, idx| {
        if (idx != 0) {
            if (len + 1 > buf.len) return null;
            buf[len] = ',';
            len += 1;
        }
        if (len + name.len > buf.len) return null;
        @memcpy(buf[len .. len + name.len], name);
        len += name.len;
    }
    return buf[0..len];
}

pub fn formatCloneFamily(is_cloneable: bool, is_clone: bool) []const u8 {
    if (is_clone) return "clone";
    if (is_cloneable) return "cloneable";
    return "standalone";
}

pub fn formatWhisperPolicy(nowhisper: bool, auditorium: bool) []const u8 {
    if (nowhisper and auditorium) return "blocked_nowhisper,auditorium";
    if (nowhisper) return "blocked_nowhisper";
    if (auditorium) return "allowed,auditorium";
    return "allowed";
}

/// Evaluate the 6 computed read-only channel inspector built-ins on live daemon
/// state (`ACCESSCOUNT`, `ACCESSLEVEL`, `SECURITY`, `MODES`, `CLONEFAMILY`,
/// `WHISPERPOLICY`). Fails closed (`null`) on concealed or non-channel targets.
pub fn channelBuiltinInspectGet(
    self: anytype,
    id: client_model.ClientId,
    conn: anytype,
    entity: ircx_prop_store.Entity,
    key: []const u8,
    buf: []u8,
) ?[]const u8 {
    if (entity.kind != .channel) return null;
    if (!isReadOnlyBuiltinProp(key)) return null;
    if (self.channelConcealedOrMissing(id, entity.id, overrideActive(conn))) return null;

    if (std.ascii.eqlIgnoreCase(key, "ACCESSCOUNT")) {
        self.access.now_seconds = self.accessNowSeconds();
        var views: [ircx_access_store.DEFAULT_MAX_ENTRIES]ircx_access_store.EntryView = undefined;
        const rows = self.access.list(entity.id, &views) catch return null;
        return formatAccessCount(rows.len, buf);
    }
    if (std.ascii.eqlIgnoreCase(key, "ACCESSLEVEL")) {
        var mask_buf: client_identity_limits.PrefixBuffer = undefined;
        const mask = self.clientPrefixOf(conn, &mask_buf);
        self.access.now_seconds = self.accessNowSeconds();
        const hit = self.access.matchHostmaskWithCloak(entity.id, mask, self.cloakMatchContext(conn)) catch null;
        const tok = formatAccessLevel(if (hit) |ev| ev.level else null);
        if (tok.len > buf.len) return null;
        @memcpy(buf[0..tok.len], tok);
        return buf[0..tok.len];
    }
    if (std.ascii.eqlIgnoreCase(key, "SECURITY")) {
        return formatSecuritySummary(readLiveSecurityPosture(self, entity.id), buf);
    }
    if (std.ascii.eqlIgnoreCase(key, "MODES")) {
        var flags_buf: [32]u8 = undefined;
        const base = self.world.channelModeString(entity.id, &flags_buf);
        const ext = self.world.channelExtModes(entity.id);
        return formatModexActive(base, ext, buf);
    }
    if (std.ascii.eqlIgnoreCase(key, "CLONEFAMILY")) {
        const tok = formatCloneFamily(
            self.world.channelHasExtFlag(entity.id, .cloneable),
            self.world.channelHasExtFlag(entity.id, .clone),
        );
        if (tok.len > buf.len) return null;
        @memcpy(buf[0..tok.len], tok);
        return buf[0..tok.len];
    }
    if (std.ascii.eqlIgnoreCase(key, "WHISPERPOLICY")) {
        const tok = formatWhisperPolicy(
            self.world.channelHasExtFlag(entity.id, .nowhisper),
            self.world.channelHasExtFlag(entity.id, .auditorium),
        );
        if (tok.len > buf.len) return null;
        @memcpy(buf[0..tok.len], tok);
        return buf[0..tok.len];
    }
    return null;
}

// ============================================================================
// SCHEMA Catalog
// ============================================================================

pub const PropSchemaEntry = struct {
    key: []const u8,
    scope: []const u8 = "channel",
    min_setter: ircx_prop_store.AccessLevel,
    max_value_bytes: usize,
    read_only: bool = false,
    secret: bool = false,
    linked_mode: ?[]const u8 = null,
    summary: []const u8,
};

pub const schema_catalog = [_]PropSchemaEntry{
    .{ .key = "OID", .min_setter = .server, .max_value_bytes = 63, .read_only = true, .summary = "IRCX channel object identifier" },
    .{ .key = "NAME", .min_setter = .server, .max_value_bytes = 63, .read_only = true, .summary = "Canonical channel name" },
    .{ .key = "CREATION", .min_setter = .server, .max_value_bytes = 63, .read_only = true, .summary = "Channel creation unix timestamp" },
    .{ .key = "MEMBERCOUNT", .min_setter = .server, .max_value_bytes = 20, .read_only = true, .summary = "Current live channel member count" },
    .{ .key = "MEMBERLIMIT", .min_setter = .host, .max_value_bytes = 20, .linked_mode = "+l", .summary = "Maximum member count linked to mode +l" },
    .{ .key = "LANGUAGE", .min_setter = .host, .max_value_bytes = 31, .summary = "Preferred channel language tag" },
    .{ .key = "FOUNDERKEY", .min_setter = .owner, .max_value_bytes = 31, .secret = true, .summary = "Secret join key granting FOUNDER tier" },
    .{ .key = "OWNERKEY", .min_setter = .owner, .max_value_bytes = 31, .secret = true, .summary = "Secret join key granting OWNER tier" },
    .{ .key = "HOSTKEY", .min_setter = .owner, .max_value_bytes = 31, .secret = true, .summary = "Secret join key granting HOST (+o) tier" },
    .{ .key = "VOICEKEY", .min_setter = .host, .max_value_bytes = 31, .secret = true, .summary = "Secret join key granting VOICE (+v) tier" },
    .{ .key = "MEMBERKEY", .min_setter = .owner, .max_value_bytes = 31, .secret = true, .linked_mode = "+k", .summary = "Secret channel join key linked to mode +k" },
    .{ .key = "PICS", .min_setter = .sysop_manager, .max_value_bytes = 255, .summary = "PICS content rating label" },
    .{ .key = "TOPIC", .min_setter = .host, .max_value_bytes = 160, .summary = "Channel topic string" },
    .{ .key = "SUBJECT", .min_setter = .host, .max_value_bytes = 31, .summary = "Short channel subject descriptor" },
    .{ .key = "CLIENT", .min_setter = .host, .max_value_bytes = 255, .summary = "Client-defined opaque channel property" },
    .{ .key = "ONJOIN", .min_setter = .host, .max_value_bytes = 255, .summary = "Join greeting message(s)" },
    .{ .key = "ONPART", .min_setter = .host, .max_value_bytes = 255, .summary = "Part farewell message(s)" },
    .{ .key = "LAG", .min_setter = .owner, .max_value_bytes = 1, .summary = "Mandatory per-message delay (0, 1, or 2 seconds)" },
    .{ .key = "ACCOUNT", .min_setter = .sysop_manager, .max_value_bytes = 31, .summary = "Registered channel account identifier" },
    .{ .key = "CLIENTGUID", .min_setter = .owner, .max_value_bytes = ircx_prop_store.default_max_value, .summary = "Client application GUID" },
    .{ .key = "SERVICEPATH", .min_setter = .owner, .max_value_bytes = ircx_prop_store.default_max_value, .summary = "Service attachment path" },
    .{ .key = "no-ai", .min_setter = .host, .max_value_bytes = 1, .summary = "Disallow AI inference (0|1)" },
    .{ .key = "local-only", .min_setter = .host, .max_value_bytes = 1, .summary = "Allow only local inference, block server AI (0|1)" },
    .{ .key = "server-ai-ok", .min_setter = .host, .max_value_bytes = 1, .summary = "Explicitly permit server-side AI plaintext (0|1)" },
    .{ .key = "history-policy", .min_setter = .host, .max_value_bytes = 16, .summary = "History visibility (public|members|opers)" },
    .{ .key = "encryption-policy", .min_setter = .host, .max_value_bytes = 16, .summary = "Room E2EE posture (off|optional|required)" },
    .{ .key = "EPHEMERAL", .min_setter = .host, .max_value_bytes = 16, .summary = "Ephemeral replay TTL in seconds (0 or 60..2592000)" },
    .{ .key = "SLOWMODE", .min_setter = .host, .max_value_bytes = 16, .summary = "Per-user message cooldown in seconds (0..86400)" },
    .{ .key = "SLOWVOICE", .min_setter = .host, .max_value_bytes = 1, .summary = "Whether voice/ops bypass SLOWMODE (0|1)" },
    .{ .key = "RETAIN", .min_setter = .host, .max_value_bytes = 16, .summary = "History storage retention TTL in seconds" },
    .{ .key = "PINS", .min_setter = .host, .max_value_bytes = ircx_prop_store.default_max_value, .summary = "Comma-separated pinned message ids" },
    .{ .key = "membership-visibility", .min_setter = .host, .max_value_bytes = 16, .summary = "Roster disclosure policy (ordinary|sealed)" },
    .{ .key = "onyx_server.topics", .min_setter = .host, .max_value_bytes = ircx_prop_store.default_max_value, .summary = "Registered conversation topic labels" },
    .{ .key = "ACCESSCOUNT", .min_setter = .server, .max_value_bytes = 20, .read_only = true, .summary = "Live count of channel ACL rules" },
    .{ .key = "ACCESSLEVEL", .min_setter = .server, .max_value_bytes = 16, .read_only = true, .summary = "Caller effective IRCX ACCESS level or NONE" },
    .{ .key = "SECURITY", .min_setter = .server, .max_value_bytes = 128, .read_only = true, .summary = "Combined e2ee/hist/ai/sealed posture summary" },
    .{ .key = "MODES", .min_setter = .server, .max_value_bytes = 256, .read_only = true, .linked_mode = "all", .summary = "Active channel flags rendered as MODEX names" },
    .{ .key = "CLONEFAMILY", .min_setter = .server, .max_value_bytes = 32, .read_only = true, .linked_mode = "+d/+E", .summary = "Channel clone status (cloneable|clone|standalone)" },
    .{ .key = "WHISPERPOLICY", .min_setter = .server, .max_value_bytes = 32, .read_only = true, .linked_mode = "+w/+x", .summary = "Effective whisper and auditorium posture" },
};

comptime {
    @setEvalBranchQuota(20_000);
    for (@typeInfo(ircx_prop_store.ChannelPropKey).@"enum".field_names) |field_name| {
        const key_enum: ircx_prop_store.ChannelPropKey = @field(ircx_prop_store.ChannelPropKey, field_name);
        const token = key_enum.token();
        const info = ircx_prop_store.channelPropInfo(token) orelse @compileError("missing channelPropInfo");
        var found = false;
        for (schema_catalog) |entry| {
            if (std.ascii.eqlIgnoreCase(entry.key, token)) {
                if (entry.max_value_bytes != info.max_value) @compileError("schema max_value mismatch");
                if (entry.min_setter != info.min_setter) @compileError("schema min_setter mismatch");
                if (entry.read_only != info.read_only) @compileError("schema read_only mismatch");
                if (entry.secret != info.secret) @compileError("schema secret mismatch");
                found = true;
                break;
            }
        }
        if (!found) @compileError("ChannelPropKey missing from schema_catalog");
    }
}

pub fn lookupSchema(key: []const u8) ?PropSchemaEntry {
    for (schema_catalog) |entry| {
        if (std.ascii.eqlIgnoreCase(entry.key, key)) return entry;
    }
    return null;
}

pub fn formatSchemaLine(buf: []u8, entry: PropSchemaEntry) ?[]const u8 {
    const mode_str = entry.linked_mode orelse "none";
    var raw_buf: [512]u8 = undefined;
    const raw = std.fmt.bufPrint(
        &raw_buf,
        "PROP SCHEMA key={s} scope={s} min_setter={s} max_bytes={d} read_only={} sensitive={} linked_mode={s} :{s}",
        .{
            entry.key,
            entry.scope,
            @tagName(entry.min_setter),
            entry.max_value_bytes,
            entry.read_only,
            entry.secret,
            mode_str,
            entry.summary,
        },
    ) catch return null;
    return scrubText(raw, buf);
}

// ============================================================================
// PROP AUDIT
// ============================================================================

pub const PropAuditInput = struct {
    subject: ?[]const u8 = null,
    language: ?[]const u8 = null,
    topic: ?[]const u8 = null,
    onjoin: ?[]const u8 = null,
    onpart: ?[]const u8 = null,
    lag_secs: u8 = 0,
    slowmode_secs: u64 = 0,
    slowvoice_exempt: bool = true,
    pins_raw: ?[]const u8 = null,
    security: SecurityPosture = .{},
};

pub const PropAuditReport = struct {
    has_subject: bool = false,
    has_language: bool = false,
    has_topic: bool = false,
    onjoin_bytes: usize = 0,
    onjoin_lines: usize = 0,
    onpart_bytes: usize = 0,
    onpart_lines: usize = 0,
    lag_secs: u8 = 0,
    slowmode_secs: u64 = 0,
    slowvoice_exempt: bool = true,
    lag_slowmode_overlap: bool = false,
    pins_count: usize = 0,
    security: SecurityPosture = .{},
    credential_redacted: bool = false,
    grade: AuditGrade = .healthy,
};

fn countHookLines(text: []const u8) usize {
    if (text.len == 0) return 0;
    var lines: usize = 1;
    for (text) |c| {
        if (c == '\n') lines += 1;
    }
    return lines;
}

fn countPins(raw: ?[]const u8) usize {
    const val = raw orelse return 0;
    if (val.len == 0) return 0;
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, val, ',');
    while (it.next()) |tok| {
        if (tok.len != 0) count += 1;
    }
    return count;
}

pub fn auditChannelProps(input: PropAuditInput) PropAuditReport {
    var rep = PropAuditReport{
        .has_subject = if (input.subject) |s| s.len != 0 else false,
        .has_language = if (input.language) |l| l.len != 0 else false,
        .has_topic = if (input.topic) |t| t.len != 0 else false,
        .onjoin_bytes = if (input.onjoin) |v| v.len else 0,
        .onjoin_lines = if (input.onjoin) |v| countHookLines(v) else 0,
        .onpart_bytes = if (input.onpart) |v| v.len else 0,
        .onpart_lines = if (input.onpart) |v| countHookLines(v) else 0,
        .lag_secs = input.lag_secs,
        .slowmode_secs = input.slowmode_secs,
        .slowvoice_exempt = input.slowvoice_exempt,
        .lag_slowmode_overlap = input.lag_secs > 0 and input.slowmode_secs > 0,
        .pins_count = countPins(input.pins_raw),
        .security = input.security,
    };

    inline for (.{ input.subject, input.language, input.topic, input.onjoin, input.onpart }) |maybe| {
        if (maybe) |val| {
            if (credential_redaction.containsBearer(val)) rep.credential_redacted = true;
        }
    }

    const e2ee_public_hist = rep.security.e2ee == .required and rep.security.history == .public;
    const e2ee_server_ai = rep.security.e2ee == .required and rep.security.ai == .server_ai_ok;
    if (rep.credential_redacted or rep.onjoin_bytes > 255 or rep.onpart_bytes > 255 or e2ee_public_hist or e2ee_server_ai) {
        rep.grade = .warning;
    } else if (!rep.has_subject or !rep.has_language or rep.lag_slowmode_overlap or
        rep.onjoin_lines > 3 or rep.onpart_lines > 3 or rep.security.ai == .unspecified)
    {
        rep.grade = .caution;
    } else {
        rep.grade = .healthy;
    }
    return rep;
}

// ============================================================================
// PROP TEMPLATES
// ============================================================================

pub const TemplateProp = struct {
    key: []const u8,
    value: []const u8,
};

pub const PropTemplate = struct {
    name: []const u8,
    summary: []const u8,
    props: []const TemplateProp,
};

pub const template_catalog = [_]PropTemplate{
    .{
        .name = "public-lounge",
        .summary = "Open public discussion room with optional E2EE and local-only AI",
        .props = &.{
            .{ .key = "SUBJECT", .value = "Public community lounge" },
            .{ .key = "LANGUAGE", .value = "en" },
            .{ .key = "LAG", .value = "0" },
            .{ .key = "ONJOIN", .value = "Welcome to the public lounge." },
            .{ .key = "history-policy", .value = "public" },
            .{ .key = "encryption-policy", .value = "optional" },
            .{ .key = "no-ai", .value = "0" },
            .{ .key = "local-only", .value = "1" },
        },
    },
    .{
        .name = "support-desk",
        .summary = "Triage room with 1s LAG, member history, and local-only AI",
        .props = &.{
            .{ .key = "SUBJECT", .value = "Support desk and triage" },
            .{ .key = "LANGUAGE", .value = "en" },
            .{ .key = "LAG", .value = "1" },
            .{ .key = "ONJOIN", .value = "Please state your question clearly." },
            .{ .key = "history-policy", .value = "members" },
            .{ .key = "encryption-policy", .value = "optional" },
            .{ .key = "no-ai", .value = "0" },
            .{ .key = "local-only", .value = "1" },
        },
    },
    .{
        .name = "e2ee-vault",
        .summary = "Required E2EE room with member-only history and AI disabled",
        .props = &.{
            .{ .key = "SUBJECT", .value = "Encrypted E2EE room" },
            .{ .key = "LANGUAGE", .value = "en" },
            .{ .key = "LAG", .value = "0" },
            .{ .key = "ONJOIN", .value = "E2EE required (+onyx/e2ee=mls)." },
            .{ .key = "history-policy", .value = "members" },
            .{ .key = "encryption-policy", .value = "required" },
            .{ .key = "no-ai", .value = "1" },
            .{ .key = "local-only", .value = "0" },
        },
    },
    .{
        .name = "stage-broadcast",
        .summary = "Moderated stage room with 2s LAG, public history, and AI disabled",
        .props = &.{
            .{ .key = "SUBJECT", .value = "Moderated stage broadcast" },
            .{ .key = "LANGUAGE", .value = "en" },
            .{ .key = "LAG", .value = "2" },
            .{ .key = "ONJOIN", .value = "Stage room: speakers hold +v." },
            .{ .key = "history-policy", .value = "public" },
            .{ .key = "encryption-policy", .value = "off" },
            .{ .key = "no-ai", .value = "1" },
            .{ .key = "local-only", .value = "0" },
        },
    },
    .{
        .name = "ephemeral-warroom",
        .summary = "Incident room with required E2EE, oper history, and AI disabled",
        .props = &.{
            .{ .key = "SUBJECT", .value = "Ephemeral incident room" },
            .{ .key = "LANGUAGE", .value = "en" },
            .{ .key = "LAG", .value = "1" },
            .{ .key = "ONJOIN", .value = "Ephemeral room: short retention." },
            .{ .key = "history-policy", .value = "opers" },
            .{ .key = "encryption-policy", .value = "required" },
            .{ .key = "no-ai", .value = "1" },
            .{ .key = "local-only", .value = "0" },
        },
    },
};

pub fn findTemplate(name: []const u8) ?PropTemplate {
    for (template_catalog) |tpl| {
        if (std.ascii.eqlIgnoreCase(tpl.name, name)) return tpl;
    }
    return null;
}

// ============================================================================
// PROP DIFF (secret-key and read-marker safe)
// ============================================================================

pub fn isReadMarkerKey(key: []const u8) bool {
    const prefix = "read.marker/";
    return key.len >= prefix.len and std.ascii.eqlIgnoreCase(key[0..prefix.len], prefix);
}

/// True for any secret channel key or internal read-marker key that must
/// NEVER appear in `PROP DIFF` output.
pub fn isExcludedFromDiff(key: []const u8) bool {
    if (isReadMarkerKey(key)) return true;
    if (ircx_prop_store.channelPropInfo(key)) |info| {
        if (info.secret) return true;
    }
    return std.ascii.eqlIgnoreCase(key, "FOUNDERKEY") or
        std.ascii.eqlIgnoreCase(key, "OWNERKEY") or
        std.ascii.eqlIgnoreCase(key, "HOSTKEY") or
        std.ascii.eqlIgnoreCase(key, "VOICEKEY") or
        std.ascii.eqlIgnoreCase(key, "MEMBERKEY") or
        std.ascii.eqlIgnoreCase(key, "OPKEY");
}

fn isChannelTarget(id: []const u8) bool {
    const entity = ircx_prop_store.Entity.fromId(id) catch return false;
    return entity.kind == .channel;
}

pub const DiffKind = enum {
    only_left,
    only_right,
    changed,

    pub fn token(self: DiffKind) []const u8 {
        return switch (self) {
            .only_left => "only_left",
            .only_right => "only_right",
            .changed => "changed",
        };
    }
};

pub const PropDiff = struct {
    key: []const u8,
    kind: DiffKind,
    left_value: []const u8 = "",
    right_value: []const u8 = "",
};

pub const DiffSummary = struct {
    same_count: usize = 0,
    diff_total: usize = 0,
    truncated: bool = false,
    diffs: []const PropDiff = &.{},
};

pub fn computePropDiff(
    left_entries: []const ircx_prop_store.EntryView,
    right_entries: []const ircx_prop_store.EntryView,
    out: []PropDiff,
) DiffSummary {
    var summary = DiffSummary{};
    var filled: usize = 0;

    for (left_entries) |le| {
        if (isExcludedFromDiff(le.key)) continue;
        var matched_right: ?ircx_prop_store.EntryView = null;
        for (right_entries) |re| {
            if (isExcludedFromDiff(re.key)) continue;
            if (std.ascii.eqlIgnoreCase(le.key, re.key)) {
                matched_right = re;
                break;
            }
        }
        if (matched_right) |re| {
            if (std.mem.eql(u8, le.value, re.value)) {
                summary.same_count += 1;
            } else {
                summary.diff_total += 1;
                if (filled < out.len) {
                    out[filled] = .{
                        .key = le.key,
                        .kind = .changed,
                        .left_value = le.value,
                        .right_value = re.value,
                    };
                    filled += 1;
                } else {
                    summary.truncated = true;
                }
            }
        } else {
            summary.diff_total += 1;
            if (filled < out.len) {
                out[filled] = .{
                    .key = le.key,
                    .kind = .only_left,
                    .left_value = le.value,
                };
                filled += 1;
            } else {
                summary.truncated = true;
            }
        }
    }

    for (right_entries) |re| {
        if (isExcludedFromDiff(re.key)) continue;
        var seen_left = false;
        for (left_entries) |le| {
            if (isExcludedFromDiff(le.key)) continue;
            if (std.ascii.eqlIgnoreCase(le.key, re.key)) {
                seen_left = true;
                break;
            }
        }
        if (!seen_left) {
            summary.diff_total += 1;
            if (filled < out.len) {
                out[filled] = .{
                    .key = re.key,
                    .kind = .only_right,
                    .right_value = re.value,
                };
                filled += 1;
            } else {
                summary.truncated = true;
            }
        }
    }

    summary.diffs = out[0..filled];
    return summary;
}

pub fn formatDiffLine(buf: []u8, left_chan: []const u8, right_chan: []const u8, d: PropDiff) ?[]const u8 {
    var lbuf: [256]u8 = undefined;
    var rbuf: [256]u8 = undefined;
    const ls = scrubText(d.left_value, &lbuf);
    const rs = scrubText(d.right_value, &rbuf);

    var raw_buf: [512]u8 = undefined;
    const raw = switch (d.kind) {
        .only_left => std.fmt.bufPrint(&raw_buf, "PROP DIFF {s} vs {s} key={s} only_in={s} val={s}", .{ left_chan, right_chan, d.key, left_chan, ls }) catch return null,
        .only_right => std.fmt.bufPrint(&raw_buf, "PROP DIFF {s} vs {s} key={s} only_in={s} val={s}", .{ left_chan, right_chan, d.key, right_chan, rs }) catch return null,
        .changed => std.fmt.bufPrint(&raw_buf, "PROP DIFF {s} vs {s} key={s} left={s} right={s}", .{ left_chan, right_chan, d.key, ls, rs }) catch return null,
    };
    return scrubText(raw, buf);
}

// ============================================================================
// Text Scrubbing & Daemon Helpers
// ============================================================================

pub fn scrubText(input: []const u8, out: []u8) []const u8 {
    const redacted = credential_redaction.redactInto(input, out);
    for (out[0..redacted.len]) |*b| {
        if (b.* < 0x20 or b.* == 0x7f) b.* = ' ';
    }
    return out[0..redacted.len];
}

fn overrideActive(conn: anytype) bool {
    return conn.session.hasUmode(.override) and conn.session.hasPriv(.oper_override);
}

fn readChannelPropOpt(self: anytype, entity: ircx_prop_store.Entity, key: []const u8) ?[]const u8 {
    const ev = self.props.getProp(entity, key) catch return null;
    return ev.value;
}

fn propIsOne(entry: ?[]const u8) bool {
    const v = entry orelse return false;
    return std.mem.eql(u8, v, "1");
}

fn readLiveSecurityPosture(self: anytype, channel: []const u8) SecurityPosture {
    const entity = ircx_prop_store.Entity{ .kind = .channel, .id = channel };
    const e2ee: e2ee_policy.Policy = if (readChannelPropOpt(self, entity, e2ee_policy.policy_prop)) |v|
        (e2ee_policy.policyValue(v) orelse .off)
    else
        .off;

    const history: HistoryPolicy = if (readChannelPropOpt(self, entity, "history-policy")) |v| blk: {
        if (std.ascii.eqlIgnoreCase(v, "public")) break :blk .public;
        if (std.ascii.eqlIgnoreCase(v, "members")) break :blk .members;
        if (std.ascii.eqlIgnoreCase(v, "opers")) break :blk .opers;
        break :blk .members;
    } else .public;

    const ai: AiPolicy = if (propIsOne(readChannelPropOpt(self, entity, "no-ai")))
        .no_ai
    else if (propIsOne(readChannelPropOpt(self, entity, "local-only")))
        .local_only
    else if (propIsOne(readChannelPropOpt(self, entity, "server-ai-ok")))
        .server_ai_ok
    else
        .unspecified;

    const sealed: sealed_room.Visibility = if (readChannelPropOpt(self, entity, sealed_room.prop_key)) |v|
        (sealed_room.visibilityValue(v) orelse .ordinary)
    else
        .ordinary;

    return .{ .e2ee = e2ee, .history = history, .ai = ai, .sealed = sealed };
}

// ============================================================================
// Daemon Command Handlers
// ============================================================================

/// Dispatch extended `PROP` subcommands (`SCHEMA`, `AUDIT`, `TEMPLATE`, `DIFF`).
/// Returns `true` when handled, `false` to fall through to standard `PROP`.
pub fn handlePropExtended(self: anytype, id: client_model.ClientId, conn: anytype, parsed: anytype) !bool {
    const params = parsed.paramSlice();
    if (params.len < 2) return false;
    const is_chan = isChannelTarget(params[0]);
    const sub = params[1];
    if ((is_chan or std.mem.eql(u8, params[0], "*")) and std.ascii.eqlIgnoreCase(sub, "SCHEMA")) {
        try handlePropSchema(self, id, conn, params);
        return true;
    }
    if (!is_chan) return false;
    if (std.ascii.eqlIgnoreCase(sub, "AUDIT")) {
        try handlePropAudit(self, id, conn, params);
        return true;
    }
    if (std.ascii.eqlIgnoreCase(sub, "TEMPLATE")) {
        try handlePropTemplate(self, id, conn, params);
        return true;
    }
    if (std.ascii.eqlIgnoreCase(sub, "DIFF")) {
        try handlePropDiff(self, id, conn, params);
        return true;
    }
    return false;
}

/// `PROP <#channel> SCHEMA [key]`
pub fn handlePropSchema(self: anytype, id: client_model.ClientId, conn: anytype, params: []const []const u8) !void {
    if (params.len < 2 or params[0].len == 0) {
        try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"PROP"}, "Usage: PROP <#channel> SCHEMA [key]");
        return;
    }
    const channel = params[0];
    if (!std.mem.eql(u8, channel, "*") and self.channelConcealedOrMissing(id, channel, overrideActive(conn))) {
        try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }

    var line_buf: [512]u8 = undefined;
    if (params.len >= 3 and params[2].len != 0) {
        const entry = lookupSchema(params[2]) orelse {
            try self.failReply(conn, "PROP", "UNKNOWN_PROPERTY", "Unknown channel property in schema");
            return;
        };
        if (formatSchemaLine(&line_buf, entry)) |line| {
            try self.noticeTo(conn, line);
        }
        return;
    }

    for (schema_catalog) |entry| {
        if (formatSchemaLine(&line_buf, entry)) |line| {
            try self.noticeTo(conn, line);
        }
    }
    var end_buf: [128]u8 = undefined;
    const end_line = std.fmt.bufPrint(&end_buf, "PROP SCHEMA entries={d}", .{schema_catalog.len}) catch return;
    try self.noticeTo(conn, end_line);
}

/// `PROP <#channel> AUDIT`
pub fn handlePropAudit(self: anytype, id: client_model.ClientId, conn: anytype, params: []const []const u8) !void {
    if (params.len < 2 or params[0].len == 0) {
        try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"PROP"}, "Usage: PROP <#channel> AUDIT");
        return;
    }
    const channel = params[0];
    if (self.channelConcealedOrMissing(id, channel, overrideActive(conn))) {
        try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }

    const entity = ircx_prop_store.Entity{ .kind = .channel, .id = channel };
    const subject = readChannelPropOpt(self, entity, "SUBJECT");
    const language = readChannelPropOpt(self, entity, "LANGUAGE");
    const topic = readChannelPropOpt(self, entity, "TOPIC");
    const onjoin = readChannelPropOpt(self, entity, "ONJOIN");
    const onpart = readChannelPropOpt(self, entity, "ONPART");
    const lag_secs: u8 = if (readChannelPropOpt(self, entity, "LAG")) |v| (ircx_prop_store.lagSeconds(v) orelse 0) else 0;
    const slowmode_secs: u64 = if (readChannelPropOpt(self, entity, "SLOWMODE")) |v| (std.fmt.parseInt(u64, v, 10) catch 0) else 0;
    const slowvoice_exempt: bool = if (readChannelPropOpt(self, entity, "SLOWVOICE")) |v| !std.mem.eql(u8, v, "0") else true;
    const pins_raw = readChannelPropOpt(self, entity, "PINS");
    const security = readLiveSecurityPosture(self, channel);

    const rep = auditChannelProps(.{
        .subject = subject,
        .language = language,
        .topic = topic,
        .onjoin = onjoin,
        .onpart = onpart,
        .lag_secs = lag_secs,
        .slowmode_secs = slowmode_secs,
        .slowvoice_exempt = slowvoice_exempt,
        .pins_raw = pins_raw,
        .security = security,
    });

    var line_buf: [512]u8 = undefined;
    var sec_buf: [128]u8 = undefined;
    const sec_str = formatSecuritySummary(rep.security, &sec_buf) orelse "";
    var raw_buf: [512]u8 = undefined;
    const summary = std.fmt.bufPrint(
        &raw_buf,
        "PROP AUDIT channel={s} grade={s} subject={} lang={} topic={} onjoin={d}B/{d}L onpart={d}B/{d}L lag={d}s slowmode={d}s slow_overlap={} pins={d} {s} redacted={}",
        .{
            channel,
            rep.grade.token(),
            rep.has_subject,
            rep.has_language,
            rep.has_topic,
            rep.onjoin_bytes,
            rep.onjoin_lines,
            rep.onpart_bytes,
            rep.onpart_lines,
            rep.lag_secs,
            rep.slowmode_secs,
            rep.lag_slowmode_overlap,
            rep.pins_count,
            sec_str,
            rep.credential_redacted,
        },
    ) catch return;
    try self.noticeTo(conn, scrubText(summary, &line_buf));

    if (subject) |s| {
        var sbuf: [128]u8 = undefined;
        const ss = scrubText(s, &sbuf);
        const line = std.fmt.bufPrint(&raw_buf, "PROP AUDIT SUBJECT={s}", .{ss}) catch "";
        if (line.len != 0) try self.noticeTo(conn, scrubText(line, &line_buf));
    }
    if (language) |l| {
        var lbuf: [64]u8 = undefined;
        const ls = scrubText(l, &lbuf);
        const line = std.fmt.bufPrint(&raw_buf, "PROP AUDIT LANGUAGE={s}", .{ls}) catch "";
        if (line.len != 0) try self.noticeTo(conn, scrubText(line, &line_buf));
    }
    try emitHookLines(self, conn, "ONJOIN", onjoin);
    try emitHookLines(self, conn, "ONPART", onpart);
}

fn emitHookLines(self: anytype, conn: anytype, label: []const u8, maybe_text: ?[]const u8) !void {
    const text = maybe_text orelse return;
    if (text.len == 0) return;
    var idx: usize = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |raw_line| : (idx += 1) {
        const trimmed = std.mem.trimEnd(u8, raw_line, "\r");
        var scrub_buf: [256]u8 = undefined;
        const safe = scrubText(trimmed, &scrub_buf);
        var msg_buf: [512]u8 = undefined;
        const line = std.fmt.bufPrint(&msg_buf, "PROP AUDIT {s}[{d}]={s}", .{ label, idx, safe }) catch continue;
        try self.noticeTo(conn, line);
    }
}

/// `PROP <#channel> TEMPLATE <LIST|PREVIEW|APPLY> [name]`
pub fn handlePropTemplate(self: anytype, id: client_model.ClientId, conn: anytype, params: []const []const u8) !void {
    if (params.len < 3 or params[0].len == 0 or params[2].len == 0) {
        try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"PROP"}, "Usage: PROP <#channel> TEMPLATE <LIST|PREVIEW|APPLY> [name]");
        return;
    }
    const channel = params[0];
    const action = params[2];

    if (std.ascii.eqlIgnoreCase(action, "LIST")) {
        if (self.channelConcealedOrMissing(id, channel, overrideActive(conn))) {
            try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
            return;
        }
        var line_buf: [512]u8 = undefined;
        for (template_catalog) |tpl| {
            var raw_buf: [512]u8 = undefined;
            const raw = std.fmt.bufPrint(
                &raw_buf,
                "PROP TEMPLATE {s} props={d} :{s}",
                .{ tpl.name, tpl.props.len, tpl.summary },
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
        try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"PROP"}, "Usage: PROP <#channel> TEMPLATE <PREVIEW|APPLY> <name>");
        return;
    }
    const tpl = findTemplate(params[3]) orelse {
        try self.failReply(conn, "PROP", "UNKNOWN_TEMPLATE", "Unknown PROP template (try PROP <#channel> TEMPLATE LIST)");
        return;
    };

    if (std.ascii.eqlIgnoreCase(action, "PREVIEW")) {
        var line_buf: [512]u8 = undefined;
        var raw_buf: [512]u8 = undefined;
        const head = std.fmt.bufPrint(
            &raw_buf,
            "PROP TEMPLATE PREVIEW channel={s} name={s} props={d} :{s}",
            .{ channel, tpl.name, tpl.props.len, tpl.summary },
        ) catch return;
        try self.noticeTo(conn, scrubText(head, &line_buf));
        for (tpl.props) |item| {
            const line = std.fmt.bufPrint(&raw_buf, "PROP TEMPLATE PREVIEW {s}={s}", .{ item.key, item.value }) catch continue;
            try self.noticeTo(conn, scrubText(line, &line_buf));
        }
        return;
    }

    if (std.ascii.eqlIgnoreCase(action, "APPLY")) {
        const entity = ircx_prop_store.Entity{ .kind = .channel, .id = channel };
        const access = self.propAccess(id, conn, entity) orelse {
            try self.replyNumeric(conn, .ERR_NOACCESS, &.{channel}, "Insufficient access to apply PROP template");
            return;
        };
        const setter = ircx_prop_store.Setter{ .id = conn.session.displayName(), .access = access };

        // Transactional preflight: ensure every prop validates and capacity fits
        // before mutating any property on the channel.
        var existing_views: [ircx_prop_store.default_max_props_per_entity]ircx_prop_store.EntryView = undefined;
        const current_rows = self.props.listPropsRaw(entity, &existing_views) catch {
            try self.failReply(conn, "PROP", "TEMPLATE_PREFLIGHT_FAILED", "Could not inspect channel properties");
            return;
        };
        var new_keys: usize = 0;
        for (tpl.props) |item| {
            self.props.preflightSetProp(entity, item.key, item.value, setter) catch {
                try self.failReply(conn, "PROP", "TEMPLATE_PREFLIGHT_FAILED", "Channel property limit or policy check failed");
                return;
            };
            var already_present = false;
            for (current_rows) |row| {
                if (std.ascii.eqlIgnoreCase(row.key, item.key)) {
                    already_present = true;
                    break;
                }
            }
            if (!already_present) new_keys += 1;
        }
        if (current_rows.len + new_keys > ircx_prop_store.default_max_props_per_entity) {
            try self.failReply(conn, "PROP", "TEMPLATE_PREFLIGHT_FAILED", "Channel property limit exceeded");
            return;
        }

        if (overrideActive(conn) and self.propOverrideWouldBypass(id, entity)) {
            var od_buf: [192]u8 = undefined;
            const od = std.fmt.bufPrint(&od_buf, "TEMPLATE APPLY {s}", .{tpl.name}) catch "TEMPLATE APPLY";
            self.auditOverrideUse(conn, "PROP", channel, od);
        }

        const Server = @TypeOf(self.*);
        for (tpl.props) |item| {
            var synth = Server.synthCommand("PROP", &.{ channel, item.key, item.value });
            try self.handleProp(id, conn, &synth);
        }

        var note_buf: [256]u8 = undefined;
        const note = std.fmt.bufPrint(&note_buf, "applied PROP template {s} ({d} properties) to {s}", .{ tpl.name, tpl.props.len, channel }) catch "PROP template applied";
        try self.noteReply(conn, "PROP", "TEMPLATE_APPLIED", note);
        return;
    }

    try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"PROP"}, "Usage: PROP <#channel> TEMPLATE <LIST|PREVIEW|APPLY> [name]");
}

/// `PROP <#channel> DIFF <#other>`
pub fn handlePropDiff(self: anytype, id: client_model.ClientId, conn: anytype, params: []const []const u8) !void {
    if (params.len < 3 or params[0].len == 0 or params[2].len == 0) {
        try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"PROP"}, "Usage: PROP <#channel> DIFF <#other>");
        return;
    }
    const left_chan = params[0];
    const right_chan = params[2];

    if (!isChannelTarget(left_chan) or self.channelConcealedOrMissing(id, left_chan, overrideActive(conn))) {
        try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{left_chan}, "No such channel");
        return;
    }
    if (!isChannelTarget(right_chan) or self.channelConcealedOrMissing(id, right_chan, overrideActive(conn))) {
        try self.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{right_chan}, "No such channel");
        return;
    }

    var line_buf: [512]u8 = undefined;
    var raw_buf: [512]u8 = undefined;

    // Mode comparison (strictly flag/MODEX names; never +k member key).
    var l_flags: [32]u8 = undefined;
    var r_flags: [32]u8 = undefined;
    var l_modex_buf: [256]u8 = undefined;
    var r_modex_buf: [256]u8 = undefined;
    const l_modex = formatModexActive(self.world.channelModeString(left_chan, &l_flags), self.world.channelExtModes(left_chan), &l_modex_buf) orelse "PUBLIC";
    const r_modex = formatModexActive(self.world.channelModeString(right_chan, &r_flags), self.world.channelExtModes(right_chan), &r_modex_buf) orelse "PUBLIC";
    if (!std.mem.eql(u8, l_modex, r_modex)) {
        const mode_line = std.fmt.bufPrint(&raw_buf, "PROP DIFF {s} vs {s} modes left={s} right={s}", .{ left_chan, right_chan, l_modex, r_modex }) catch "";
        if (mode_line.len != 0) try self.noticeTo(conn, scrubText(mode_line, &line_buf));
    }

    const left_entity = ircx_prop_store.Entity{ .kind = .channel, .id = left_chan };
    const right_entity = ircx_prop_store.Entity{ .kind = .channel, .id = right_chan };
    var left_views: [ircx_prop_store.default_max_props_per_entity]ircx_prop_store.EntryView = undefined;
    var right_views: [ircx_prop_store.default_max_props_per_entity]ircx_prop_store.EntryView = undefined;
    const left_rows = self.props.listProps(left_entity, &left_views) catch left_views[0..0];
    const right_rows = self.props.listProps(right_entity, &right_views) catch right_views[0..0];

    var diffs_buf: [max_diff_rows]PropDiff = undefined;
    const summary = computePropDiff(left_rows, right_rows, &diffs_buf);
    for (summary.diffs) |d| {
        if (formatDiffLine(&line_buf, left_chan, right_chan, d)) |line| {
            try self.noticeTo(conn, line);
        }
    }

    const tail = std.fmt.bufPrint(
        &raw_buf,
        "PROP DIFF {s} vs {s} same={d} diffs={d} modes_equal={}",
        .{ left_chan, right_chan, summary.same_count, summary.diff_total, std.mem.eql(u8, l_modex, r_modex) },
    ) catch return;
    try self.noticeTo(conn, scrubText(tail, &line_buf));
}

// ============================================================================
// Unit Tests (allocation-free)
// ============================================================================

test "ircx_prop_inspector: 6 read-only built-in formatters and policy detection" {
    var buf: [256]u8 = undefined;

    try std.testing.expect(isReadOnlyBuiltinProp("ACCESSCOUNT"));
    try std.testing.expect(isReadOnlyBuiltinProp("accesslevel"));
    try std.testing.expect(isReadOnlyBuiltinProp("SECURITY"));
    try std.testing.expect(isReadOnlyBuiltinProp("MODES"));
    try std.testing.expect(isReadOnlyBuiltinProp("CLONEFAMILY"));
    try std.testing.expect(isReadOnlyBuiltinProp("WHISPERPOLICY"));
    try std.testing.expect(!isReadOnlyBuiltinProp("SUBJECT"));

    try std.testing.expectEqualStrings("7", formatAccessCount(7, &buf).?);
    try std.testing.expectEqualStrings("OWNER", formatAccessLevel(.owner));
    try std.testing.expectEqualStrings("NONE", formatAccessLevel(null));
    try std.testing.expectEqualStrings(
        "e2ee=required hist=members ai=no-ai sealed=sealed",
        formatSecuritySummary(.{ .e2ee = .required, .history = .members, .ai = .no_ai, .sealed = .sealed }, &buf).?,
    );

    var ext = chanmode_ext.ExtChannelFlags{};
    ext.auditorium = true;
    ext.secret = true;
    try std.testing.expectEqualStrings("NOEXTERN,TOPICOP,SECRET,AUDITORIUM", formatModexActive("+nts", ext, &buf).?);
    try std.testing.expectEqualStrings("PUBLIC", formatModexActive("+", .{}, &buf).?);

    try std.testing.expectEqualStrings("standalone", formatCloneFamily(false, false));
    try std.testing.expectEqualStrings("cloneable", formatCloneFamily(true, false));
    try std.testing.expectEqualStrings("clone", formatCloneFamily(true, true));

    try std.testing.expectEqualStrings("allowed", formatWhisperPolicy(false, false));
    try std.testing.expectEqualStrings("blocked_nowhisper", formatWhisperPolicy(true, false));
    try std.testing.expectEqualStrings("allowed,auditorium", formatWhisperPolicy(false, true));
    try std.testing.expectEqualStrings("blocked_nowhisper,auditorium", formatWhisperPolicy(true, true));
}

test "ircx_prop_inspector: schema catalog covers secret flags and linked modes without values" {
    for ([_][]const u8{ "FOUNDERKEY", "OWNERKEY", "HOSTKEY", "VOICEKEY", "MEMBERKEY" }) |secret_key| {
        const entry = lookupSchema(secret_key).?;
        try std.testing.expect(entry.secret);
    }
    try std.testing.expectEqualStrings("+k", lookupSchema("MEMBERKEY").?.linked_mode.?);
    try std.testing.expectEqualStrings("+l", lookupSchema("MEMBERLIMIT").?.linked_mode.?);
    for ([_][]const u8{ "ACCESSCOUNT", "ACCESSLEVEL", "SECURITY", "MODES", "CLONEFAMILY", "WHISPERPOLICY" }) |ro_key| {
        const entry = lookupSchema(ro_key).?;
        try std.testing.expect(entry.read_only);
    }
    var buf: [512]u8 = undefined;
    const line = formatSchemaLine(&buf, lookupSchema("OWNERKEY").?).?;
    try std.testing.expect(std.mem.indexOf(u8, line, "sensitive=true") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "min_setter=owner") != null);
}

test "ircx_prop_inspector: prop AUDIT grades completeness, hooks, lag/slowmode, and redacts bearers" {
    const clean = auditChannelProps(.{
        .subject = "Zig kernel dev",
        .language = "en",
        .topic = "Welcome",
        .onjoin = "Read #rules",
        .lag_secs = 0,
        .slowmode_secs = 5,
        .pins_raw = "m1,m2,m3",
        .security = .{ .e2ee = .optional, .history = .members, .ai = .local_only, .sealed = .ordinary },
    });
    try std.testing.expectEqual(AuditGrade.healthy, clean.grade);
    try std.testing.expectEqual(@as(usize, 3), clean.pins_count);
    try std.testing.expect(!clean.lag_slowmode_overlap);
    try std.testing.expect(!clean.credential_redacted);

    const warn = auditChannelProps(.{
        .subject = "token=sst_0123456789abcdef0123456789abcdef",
        .onjoin = "line1\nline2\nline3\nline4",
        .lag_secs = 2,
        .slowmode_secs = 10,
        .security = .{ .e2ee = .required, .history = .public, .ai = .server_ai_ok, .sealed = .ordinary },
    });
    try std.testing.expectEqual(AuditGrade.warning, warn.grade);
    try std.testing.expect(warn.credential_redacted);
    try std.testing.expect(warn.lag_slowmode_overlap);
    try std.testing.expectEqual(@as(usize, 4), warn.onjoin_lines);
}

test "ircx_prop_inspector: curated PROP templates are valid and bounded" {
    const expected = [_][]const u8{
        "public-lounge",
        "support-desk",
        "e2ee-vault",
        "stage-broadcast",
        "ephemeral-warroom",
    };
    try std.testing.expectEqual(expected.len, template_catalog.len);
    for (expected, 0..) |name, idx| {
        const tpl = findTemplate(name).?;
        for (tpl.props) |item| {
            const info = ircx_prop_store.channelPropInfo(item.key).?;
            try std.testing.expect(!info.read_only);
            try std.testing.expect(!info.secret);
            try std.testing.expect(item.value.len <= info.max_value);
            if (info.key == .lag) {
                try std.testing.expect(ircx_prop_store.lagSeconds(item.value) != null);
            }
        }
        for (template_catalog[idx + 1 ..]) |other| {
            try std.testing.expect(!std.ascii.eqlIgnoreCase(tpl.name, other.name));
        }
    }
    try std.testing.expect(findTemplate("missing") == null);
}

test "ircx_prop_inspector: DIFF excludes secret keys and read-markers and redacts bearer values" {
    const chan_a = ircx_prop_store.Entity{ .kind = .channel, .id = "#a" };
    const chan_b = ircx_prop_store.Entity{ .kind = .channel, .id = "#b" };
    const left = [_]ircx_prop_store.EntryView{
        .{ .entity = chan_a, .key = "SUBJECT", .value = "Room A", .owner = "alice", .access = .host },
        .{ .entity = chan_a, .key = "LANGUAGE", .value = "en", .owner = "alice", .access = .host },
        .{ .entity = chan_a, .key = "ONJOIN", .value = "PASS hunter2secret", .owner = "alice", .access = .host },
        .{ .entity = chan_a, .key = "FOUNDERKEY", .value = "topsecret-founder", .owner = "alice", .access = .owner },
        .{ .entity = chan_a, .key = "OWNERKEY", .value = "topsecret-owner", .owner = "alice", .access = .owner },
        .{ .entity = chan_a, .key = "HOSTKEY", .value = "topsecret-host", .owner = "alice", .access = .owner },
        .{ .entity = chan_a, .key = "VOICEKEY", .value = "topsecret-voice", .owner = "alice", .access = .host },
        .{ .entity = chan_a, .key = "MEMBERKEY", .value = "topsecret-member", .owner = "alice", .access = .owner },
        .{ .entity = chan_a, .key = "read.marker/alice", .value = "12345", .owner = "alice", .access = .user },
    };
    const right = [_]ircx_prop_store.EntryView{
        .{ .entity = chan_b, .key = "SUBJECT", .value = "Room B", .owner = "bob", .access = .host },
        .{ .entity = chan_b, .key = "LANGUAGE", .value = "en", .owner = "bob", .access = .host },
        .{ .entity = chan_b, .key = "LAG", .value = "1", .owner = "bob", .access = .owner },
        .{ .entity = chan_b, .key = "OWNERKEY", .value = "other-owner-secret", .owner = "bob", .access = .owner },
        .{ .entity = chan_b, .key = "read.marker/bob", .value = "67890", .owner = "bob", .access = .user },
    };

    var diffs: [16]PropDiff = undefined;
    const summary = computePropDiff(&left, &right, &diffs);
    try std.testing.expectEqual(@as(usize, 1), summary.same_count); // LANGUAGE
    try std.testing.expectEqual(@as(usize, 3), summary.diff_total); // SUBJECT, ONJOIN, LAG

    var buf: [512]u8 = undefined;
    for (summary.diffs) |d| {
        try std.testing.expect(!isExcludedFromDiff(d.key));
        const line = formatDiffLine(&buf, "#a", "#b", d).?;
        try std.testing.expect(std.mem.indexOf(u8, line, "topsecret") == null);
        try std.testing.expect(std.mem.indexOf(u8, line, "other-owner-secret") == null);
        try std.testing.expect(std.mem.indexOf(u8, line, "hunter2secret") == null);
        try std.testing.expect(std.mem.indexOf(u8, line, "read.marker") == null);
        if (std.ascii.eqlIgnoreCase(d.key, "ONJOIN")) {
            try std.testing.expect(std.mem.indexOf(u8, line, "<redacted>") != null);
        }
    }
}

test "ircx_prop_inspector: DIFF fails closed on concealed channel" {
    const MockConn = struct {
        session: struct {
            pub fn displayName(_: *const @This()) []const u8 {
                return "alice";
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
    };
    const MockWorld = struct {
        pub fn channelModeString(_: *@This(), _: []const u8, out: []u8) []const u8 {
            if (out.len > 0) out[0] = '+';
            return out[0..@min(1, out.len)];
        }
        pub fn channelExtModes(_: *@This(), _: []const u8) chanmode_ext.ExtChannelFlags {
            return .{};
        }
    };
    const MockProps = struct {
        pub fn listProps(_: *const @This(), _: ircx_prop_store.Entity, out: []ircx_prop_store.EntryView) ircx_prop_store.PropError![]ircx_prop_store.EntryView {
            return out[0..0];
        }
    };
    const MockServer = struct {
        world: MockWorld = .{},
        props: MockProps = .{},
        pub fn channelConcealedOrMissing(_: *const @This(), _: client_model.ClientId, channel: []const u8, _: bool) bool {
            return std.ascii.eqlIgnoreCase(channel, "#secret");
        }
        pub fn replyNumeric(_: *@This(), conn: *MockConn, code: anytype, _: []const []const u8, _: []const u8) !void {
            conn.last_numeric = @tagName(code);
        }
        pub fn noticeTo(_: *@This(), conn: *MockConn, text: []const u8) !void {
            conn.notices_len += text.len;
        }
    };

    var srv = MockServer{};
    var conn = MockConn{};
    try handlePropDiff(&srv, client_model.ClientId.invalid, &conn, &.{ "#public", "DIFF", "#secret" });
    try std.testing.expectEqualStrings("ERR_NOSUCHCHANNEL", conn.last_numeric);
    try std.testing.expectEqual(@as(usize, 0), conn.notices_len);
}
