// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Privacy & cloak posture auditor (`PRIVACY AUDIT [#channel|self]`, W01/W02/W06).
//!
//! Audits:
//!   - Cloak domain separation (`cloak_key` configured, `realHost` != visible
//!     `host()`, public host is not a raw IP literal, and cloak suffix shape);
//!   - `WHOWAS` and account-linkability posture;
//!   - Anonymous cloak rotation interval in days (`cloak_anon_epoch_secs`);
//!   - Per-channel member cloak posture (`#channel`): detects whether any
//!     member's public host equals their real host or exposes a raw IP literal.
//!
//! Security guarantees:
//!   - Non-members on concealed (`+h`, `+s`, `+p`) channels fail closed with
//!     `ERR_NOSUCHCHANNEL`;
//!   - Strictly read-only: never mutates world, session, or cloak state;
//!   - NEVER exposes raw `cloak_key` seed bytes or any user's real IP address
//!     in notices, and passes every emitted line through `credential_redaction`.

const std = @import("std");
const client_model = @import("client.zig");
const credential_redaction = @import("credential_redaction.zig");

pub const AuditStatus = enum {
    pass,
    warn,
    fail,

    pub fn token(self: AuditStatus) []const u8 {
        return switch (self) {
            .pass => "pass",
            .warn => "warn",
            .fail => "fail",
        };
    }
};

pub const Target = union(enum) {
    self,
    channel: []const u8,
};

pub const ParseError = error{
    InvalidUsage,
};

pub const SelfAudit = struct {
    status: AuditStatus,
    cloak_key_configured: bool,
    cloak_prev_key_present: bool,
    account_cloak_enabled: bool,
    real_host_hidden: bool,
    public_host_is_ip: bool,
    domain_separated: bool,
    account_linked: bool,
    whowas_posture: []const u8,
    linkability: []const u8,
    source_label: []const u8,
    rotation_days: ?u64,
};

pub const ChannelAudit = struct {
    status: AuditStatus = .pass,
    members_audited: usize = 0,
    real_host_matches: usize = 0,
    raw_ip_exposed: usize = 0,
    account_linked_members: usize = 0,
    domain_separated: bool = false,
};

/// Return true if `host` parses as an IPv4 or IPv6 literal.
pub fn isRawIpLiteral(host: []const u8) bool {
    if (host.len == 0) return false;
    return if (std.Io.net.IpAddress.parse(host, 0)) |_| true else |_| false;
}

/// Parse `PRIVACY AUDIT [#channel|self]` arguments (with or without leading `AUDIT`).
pub fn parseArgs(args: []const []const u8) ParseError!Target {
    const sub = if (args.len >= 1 and std.ascii.eqlIgnoreCase(args[0], "AUDIT"))
        args[1..]
    else
        args;

    if (sub.len == 0 or sub[0].len == 0 or std.ascii.eqlIgnoreCase(sub[0], "SELF")) {
        if (sub.len > 1) return error.InvalidUsage;
        return .self;
    }
    if (sub.len == 1 and sub[0].len >= 2 and (sub[0][0] == '#' or sub[0][0] == '&')) {
        return .{ .channel = sub[0] };
    }
    return error.InvalidUsage;
}

fn rotationDaysFromSecs(cloak_key_configured: bool, epoch_secs: u64) ?u64 {
    if (!cloak_key_configured or epoch_secs == 0) return null;
    return @max(@as(u64, 1), epoch_secs / 86_400);
}

fn hasControlBytes(bytes: []const u8) bool {
    for (bytes) |b| {
        if (b < 0x20 or b == 0x7f) return true;
    }
    return false;
}

fn hostMatchesCloakSuffix(host: []const u8, suffix: []const u8) bool {
    if (suffix.len == 0 or hasControlBytes(suffix)) return false;
    var tail_buf: [300]u8 = undefined;
    const markers = [_][]const u8{ ".opq4.", ".opq.", ".ip.", ".ip6.", ".users." };
    for (markers) |marker| {
        const tail = std.fmt.bufPrint(&tail_buf, "{s}{s}", .{ marker, suffix }) catch continue;
        if (std.ascii.endsWithIgnoreCase(host, tail)) return true;
    }
    return false;
}

fn classifySource(source_tag: []const u8, cloak_configured: bool) struct {
    label: []const u8,
    linkability: []const u8,
    account_linked: bool,
} {
    if (std.mem.eql(u8, source_tag, "generated_account")) {
        return .{ .label = "account_cloak", .linkability = "account_linked", .account_linked = true };
    }
    if (std.mem.eql(u8, source_tag, "persona_claimed")) {
        return .{ .label = "claimed_persona", .linkability = "account_linked", .account_linked = true };
    }
    if (std.mem.eql(u8, source_tag, "persona_granted") or
        std.mem.eql(u8, source_tag, "persona_verified") or
        std.mem.eql(u8, source_tag, "persona_auto"))
    {
        return .{ .label = "custom_persona", .linkability = "custom_persona", .account_linked = false };
    }
    if (std.mem.eql(u8, source_tag, "operator")) {
        return .{ .label = "operator_vhost", .linkability = "operator_assigned", .account_linked = false };
    }
    if (std.mem.eql(u8, source_tag, "generated_address")) {
        return .{
            .label = if (cloak_configured) "anonymous_cloak" else "network_host",
            .linkability = "none",
            .account_linked = false,
        };
    }
    return .{
        .label = if (cloak_configured) "cloak_or_default" else "default_host",
        .linkability = "none",
        .account_linked = false,
    };
}

/// Evaluate self privacy/cloak/WHOWAS posture without leaking real IP or cloak seed.
pub fn evaluateSelf(server: anytype, conn: anytype) SelfAudit {
    const cloak_key_configured = server.config.cloak_key != null;
    const prev_key_present = if (@hasField(@TypeOf(server.config), "cloak_prev_key"))
        server.config.cloak_prev_key != null
    else
        false;
    const account_cloak_enabled = server.config.cloak_account;
    const rot_days = rotationDaysFromSecs(cloak_key_configured, server.config.cloak_anon_epoch_secs);

    const real_host = conn.session.realHost();
    const public_host = conn.session.host();
    const public_is_ip = isRawIpLiteral(public_host);
    const real_hidden = real_host.len == 0 or !std.mem.eql(u8, public_host, real_host);
    const domain_separated = cloak_key_configured and real_hidden and !public_is_ip;

    const src_tag: []const u8 = if (@hasField(@TypeOf(conn.*), "host_presentation"))
        @tagName(conn.host_presentation.source)
    else
        "unknown";
    const src_info = classifySource(src_tag, cloak_key_configured);
    const account_linked = src_info.account_linked or
        (account_cloak_enabled and conn.session.account() != null and hostMatchesCloakSuffix(public_host, server.config.cloak_suffix));

    const whowas_posture: []const u8 = if (!domain_separated)
        "uncloaked_risk"
    else if (account_linked)
        "account_linked"
    else
        "cloaked_unlinkable";

    const status: AuditStatus = if (!cloak_key_configured or !real_hidden or public_is_ip)
        .fail
    else if (rot_days == null or account_linked)
        .warn
    else
        .pass;

    return .{
        .status = status,
        .cloak_key_configured = cloak_key_configured,
        .cloak_prev_key_present = prev_key_present,
        .account_cloak_enabled = account_cloak_enabled,
        .real_host_hidden = real_hidden,
        .public_host_is_ip = public_is_ip,
        .domain_separated = domain_separated,
        .account_linked = account_linked,
        .whowas_posture = whowas_posture,
        .linkability = src_info.linkability,
        .source_label = src_info.label,
        .rotation_days = rot_days,
    };
}

/// Evaluate cloak posture for every member of `channel`.
/// Caller MUST enforce existence and concealment (`+h`/`+s`/`+p`) first.
pub fn evaluateChannelMembers(server: anytype, channel: []const u8) ChannelAudit {
    var audit = ChannelAudit{};
    const cloak_key_configured = server.config.cloak_key != null;
    var it = server.world.memberIterator(channel) orelse return audit;
    while (it.next()) |member| {
        const cid = client_model.ClientId{
            .shard = member.shard,
            .slot = member.slot,
            .gen = member.gen,
        };
        const mconn = server.connFor(cid) orelse continue;
        audit.members_audited += 1;

        const pub_host = mconn.session.host();
        const real_host = mconn.session.realHost();
        if (real_host.len != 0 and std.mem.eql(u8, pub_host, real_host)) {
            audit.real_host_matches += 1;
        }
        if (isRawIpLiteral(pub_host)) {
            audit.raw_ip_exposed += 1;
        }
        if (mconn.session.account() != null) {
            audit.account_linked_members += 1;
        }
    }

    audit.domain_separated = cloak_key_configured and audit.real_host_matches == 0 and audit.raw_ip_exposed == 0;
    audit.status = if (!cloak_key_configured or audit.real_host_matches > 0 or audit.raw_ip_exposed > 0)
        .fail
    else if (rotationDaysFromSecs(cloak_key_configured, server.config.cloak_anon_epoch_secs) == null)
        .warn
    else
        .pass;
    return audit;
}

fn emitRedactedNotice(server: anytype, conn: anytype, raw: []const u8) !void {
    var red_buf: [512]u8 = undefined;
    const clean = credential_redaction.redactInto(raw, &red_buf);
    try server.noticeTo(conn, clean);
}

fn isChannelConcealed(world: anytype, channel: []const u8) bool {
    return world.channelHasFlag(channel, .secret) or
        world.isPrivate(channel) or
        world.isHidden(channel);
}

/// Handle `PRIVACY AUDIT [#channel|self]`.
pub fn handle(server: anytype, conn: anytype, args: []const []const u8) !void {
    const target = parseArgs(args) catch {
        try server.failReply(conn, "PRIVACY", "INVALID_USAGE", "Usage: PRIVACY AUDIT [#channel|self]");
        return;
    };

    const self_audit = evaluateSelf(server, conn);
    var rot_buf: [24]u8 = undefined;
    const rot_text: []const u8 = if (self_audit.rotation_days) |days|
        std.fmt.bufPrint(&rot_buf, "{d}", .{days}) catch "disabled"
    else
        "disabled";

    switch (target) {
        .self => {
            var line_buf: [512]u8 = undefined;
            const line1 = std.fmt.bufPrint(
                &line_buf,
                "PRIVACY AUDIT scope=self status={s} cloak_configured={s} prev_cloak={s} domain_separated={s} whowas={s} anon_rotation_days={s}",
                .{
                    self_audit.status.token(),
                    if (self_audit.cloak_key_configured) "configured" else "missing",
                    if (self_audit.cloak_prev_key_present) "present" else "none",
                    boolText(self_audit.domain_separated),
                    self_audit.whowas_posture,
                    rot_text,
                },
            ) catch return;
            try emitRedactedNotice(server, conn, line1);

            const line2 = std.fmt.bufPrint(
                &line_buf,
                "PRIVACY AUDIT self source={s} linkability={s} real_host_hidden={s} public_host_ip_literal={s} account_cloak={s}",
                .{
                    self_audit.source_label,
                    self_audit.linkability,
                    boolText(self_audit.real_host_hidden),
                    boolText(self_audit.public_host_is_ip),
                    if (self_audit.account_cloak_enabled) "enabled" else "disabled",
                },
            ) catch return;
            try emitRedactedNotice(server, conn, line2);
        },
        .channel => |channel| {
            // Fail closed on missing or concealed (+s/+p/+h) channels for non-members.
            if (!server.world.channelExists(channel)) {
                try server.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
                return;
            }
            if (isChannelConcealed(&server.world, channel) and
                !server.world.isMemberByNick(channel, conn.session.displayName()))
            {
                try server.replyNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
                return;
            }

            const chan_audit = evaluateChannelMembers(server, channel);
            const overall_status: AuditStatus = if (chan_audit.status == .fail or self_audit.status == .fail)
                .fail
            else if (chan_audit.status == .warn or self_audit.status == .warn)
                .warn
            else
                .pass;

            var line_buf: [512]u8 = undefined;
            const line1 = std.fmt.bufPrint(
                &line_buf,
                "PRIVACY AUDIT scope={s} status={s} cloak_configured={s} prev_cloak={s} domain_separated={s} whowas={s} anon_rotation_days={s}",
                .{
                    channel,
                    overall_status.token(),
                    if (self_audit.cloak_key_configured) "configured" else "missing",
                    if (self_audit.cloak_prev_key_present) "present" else "none",
                    boolText(chan_audit.domain_separated),
                    self_audit.whowas_posture,
                    rot_text,
                },
            ) catch return;
            try emitRedactedNotice(server, conn, line1);

            const line2 = std.fmt.bufPrint(
                &line_buf,
                "PRIVACY AUDIT channel={s} members_audited={d} real_host_matches={d} raw_ip_exposed={d} account_linked_members={d} domain_separated={s}",
                .{
                    channel,
                    chan_audit.members_audited,
                    chan_audit.real_host_matches,
                    chan_audit.raw_ip_exposed,
                    chan_audit.account_linked_members,
                    boolText(chan_audit.domain_separated),
                },
            ) catch return;
            try emitRedactedNotice(server, conn, line2);
        },
    }
}

fn boolText(v: bool) []const u8 {
    return if (v) "true" else "false";
}

// ============================================================================
// Unit Tests
// ============================================================================

const MockSession = struct {
    nick: []const u8 = "alice",
    acct: ?[]const u8 = null,
    vis_host: []const u8 = "deadbeef0123456789abcdef01234567.opq4.onyx",
    real_host: []const u8 = "203.0.113.42",

    pub fn displayName(self: *const MockSession) []const u8 {
        return self.nick;
    }
    pub fn account(self: *const MockSession) ?[]const u8 {
        return self.acct;
    }
    pub fn host(self: *const MockSession) []const u8 {
        return self.vis_host;
    }
    pub fn realHost(self: *const MockSession) []const u8 {
        return self.real_host;
    }
};

const MockSource = enum {
    generated_address,
    generated_account,
    persona_claimed,
    persona_granted,
    operator,
    unknown,
};

const MockConn = struct {
    session: MockSession = .{},
    host_presentation: struct { source: MockSource = .generated_address } = .{},
    out: std.ArrayListUnmanaged(u8) = .empty,
    numerics: usize = 0,
};

const MockMemberIter = struct {
    ids: []const client_model.ClientId,
    idx: usize = 0,
    pub fn next(self: *MockMemberIter) ?*const client_model.ClientId {
        if (self.idx >= self.ids.len) return null;
        const ptr = &self.ids[self.idx];
        self.idx += 1;
        return ptr;
    }
};

const MockWorld = struct {
    exists: bool = true,
    secret: bool = false,
    private_flag: bool = false,
    hidden: bool = false,
    caller_member: bool = true,
    member_ids: []const client_model.ClientId = &.{},

    pub fn channelExists(self: *const MockWorld, name: []const u8) bool {
        _ = name;
        return self.exists;
    }
    pub fn channelHasFlag(self: *const MockWorld, _: []const u8, flag: anytype) bool {
        return flag == .secret and self.secret;
    }
    pub fn isPrivate(self: *const MockWorld, _: []const u8) bool {
        return self.private_flag;
    }
    pub fn isHidden(self: *const MockWorld, _: []const u8) bool {
        return self.hidden;
    }
    pub fn isMemberByNick(self: *const MockWorld, _: []const u8, _: []const u8) bool {
        return self.caller_member;
    }
    pub fn memberIterator(self: *const MockWorld, _: []const u8) ?MockMemberIter {
        return .{ .ids = self.member_ids };
    }
};

const MockServer = struct {
    allocator: std.mem.Allocator,
    config: struct {
        cloak_key: ?[32]u8 = @splat(0x7a),
        cloak_prev_key: ?[32]u8 = null,
        cloak_account: bool = true,
        cloak_suffix: []const u8 = "onyx",
        cloak_anon_epoch_secs: u64 = 14 * 86_400,
    } = .{},
    world: MockWorld = .{},
    conns: []const *MockConn = &.{},

    pub fn connFor(self: *const MockServer, id: client_model.ClientId) ?*MockConn {
        if (id.slot < self.conns.len) return self.conns[id.slot];
        return null;
    }
    pub fn noticeTo(self: *MockServer, conn: *MockConn, text: []const u8) !void {
        try conn.out.appendSlice(self.allocator, text);
        try conn.out.appendSlice(self.allocator, "\n");
    }
    pub fn failReply(self: *MockServer, conn: *MockConn, cmd: []const u8, code: []const u8, msg: []const u8) !void {
        try conn.out.appendSlice(self.allocator, cmd);
        try conn.out.appendSlice(self.allocator, " ");
        try conn.out.appendSlice(self.allocator, code);
        try conn.out.appendSlice(self.allocator, ":");
        try conn.out.appendSlice(self.allocator, msg);
        try conn.out.appendSlice(self.allocator, "\n");
    }
    pub fn replyNumeric(self: *MockServer, conn: *MockConn, code: anytype, params: []const []const u8, msg: []const u8) !void {
        _ = code;
        _ = params;
        conn.numerics += 1;
        try conn.out.appendSlice(self.allocator, "NUMERIC ");
        try conn.out.appendSlice(self.allocator, msg);
        try conn.out.appendSlice(self.allocator, "\n");
    }
};

test "cloak_audit_cmd: self audit passes for rotating anonymous cloak and never leaks IP or seed" {
    const testing = std.testing;
    var srv = MockServer{ .allocator = testing.allocator };
    var conn = MockConn{
        .session = .{
            .nick = "anon1",
            .acct = null,
            .vis_host = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.opq4.onyx",
            .real_host = "203.0.113.42",
        },
        .host_presentation = .{ .source = .generated_address },
    };
    defer conn.out.deinit(testing.allocator);

    try handle(&srv, &conn, &.{ "AUDIT", "self" });
    const out = conn.out.items;
    try testing.expect(std.mem.indexOf(u8, out, "status=pass") != null);
    try testing.expect(std.mem.indexOf(u8, out, "domain_separated=true") != null);
    try testing.expect(std.mem.indexOf(u8, out, "whowas=cloaked_unlinkable") != null);
    try testing.expect(std.mem.indexOf(u8, out, "anon_rotation_days=14") != null);
    try testing.expect(std.mem.indexOf(u8, out, "203.0.113.42") == null);
}

test "cloak_audit_cmd: self audit flags missing cloak_key and uncloaked IP" {
    const testing = std.testing;
    var srv = MockServer{
        .allocator = testing.allocator,
        .config = .{
            .cloak_key = null,
            .cloak_anon_epoch_secs = 0,
        },
    };
    var conn = MockConn{
        .session = .{
            .vis_host = "198.51.100.99",
            .real_host = "198.51.100.99",
        },
    };
    defer conn.out.deinit(testing.allocator);

    try handle(&srv, &conn, &.{});
    const out = conn.out.items;
    try testing.expect(std.mem.indexOf(u8, out, "status=fail") != null);
    try testing.expect(std.mem.indexOf(u8, out, "cloak_configured=missing") != null);
    try testing.expect(std.mem.indexOf(u8, out, "domain_separated=false") != null);
    try testing.expect(std.mem.indexOf(u8, out, "public_host_ip_literal=true") != null);
    try testing.expect(std.mem.indexOf(u8, out, "198.51.100.99") == null);
}

test "cloak_audit_cmd: channel audit detects exposed member realHost/IP without leaking it, and fails closed on concealed +h/+s" {
    const testing = std.testing;

    var c0 = MockConn{
        .session = .{
            .nick = "alice",
            .acct = "alice",
            .vis_host = "alice.users.onyx",
            .real_host = "192.0.2.10",
        },
        .host_presentation = .{ .source = .generated_account },
    };
    defer c0.out.deinit(testing.allocator);

    var c1 = MockConn{
        .session = .{
            .nick = "bob_leaky",
            .acct = null,
            .vis_host = "198.51.100.77",
            .real_host = "198.51.100.77",
        },
    };
    defer c1.out.deinit(testing.allocator);

    const ids = [_]client_model.ClientId{
        .{ .shard = 0, .slot = 0, .gen = 1 },
        .{ .shard = 0, .slot = 1, .gen = 1 },
    };
    var conns = [_]*MockConn{ &c0, &c1 };
    var srv = MockServer{
        .allocator = testing.allocator,
        .world = .{
            .exists = true,
            .secret = false,
            .hidden = false,
            .caller_member = true,
            .member_ids = &ids,
        },
        .conns = &conns,
    };

    try handle(&srv, &c0, &.{ "AUDIT", "#lobby" });
    try testing.expect(std.mem.indexOf(u8, c0.out.items, "status=fail") != null);
    try testing.expect(std.mem.indexOf(u8, c0.out.items, "members_audited=2") != null);
    try testing.expect(std.mem.indexOf(u8, c0.out.items, "real_host_matches=1") != null);
    try testing.expect(std.mem.indexOf(u8, c0.out.items, "raw_ip_exposed=1") != null);
    // Strictly never leak either user's real IP
    try testing.expect(std.mem.indexOf(u8, c0.out.items, "198.51.100.77") == null);
    try testing.expect(std.mem.indexOf(u8, c0.out.items, "192.0.2.10") == null);

    // Non-member on concealed +h/+s channel MUST fail closed with ERR_NOSUCHCHANNEL
    c0.out.clearRetainingCapacity();
    c0.numerics = 0;
    srv.world.hidden = true;
    srv.world.caller_member = false;
    try handle(&srv, &c0, &.{ "AUDIT", "#hidden" });
    try testing.expectEqual(@as(usize, 1), c0.numerics);
    try testing.expect(std.mem.indexOf(u8, c0.out.items, "No such channel") != null);

    c0.out.clearRetainingCapacity();
    c0.numerics = 0;
    srv.world.hidden = false;
    srv.world.secret = true;
    try handle(&srv, &c0, &.{ "AUDIT", "#secret" });
    try testing.expectEqual(@as(usize, 1), c0.numerics);
    try testing.expect(std.mem.indexOf(u8, c0.out.items, "No such channel") != null);
}
