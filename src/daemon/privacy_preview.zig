// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Privacy visibility and account-linkability preview (`PRIVACY` / `VHOST PREVIEW`).
//!
//! Roadmap item P07: explains the public host visibility, linkability class,
//! real-address exposure, operator real-host visibility, and anonymous cloak
//! rotation cadence before applying a persona, login, or network change.
//! Strictly read-only: never mutates session/world state, never probes account
//! existence, and never exposes moderation internals (`+b/+e/+I/+Z`, ACCESS,
//! SACCESS, AKICK, WARD, shun, or real addresses of other users).

const std = @import("std");
const cloak = @import("../proto/cloak.zig");
const chghost = @import("../proto/chghost.zig");
const guise_mod = @import("guise.zig");
const host_presentation_snapshot = @import("helix/host_presentation_snapshot.zig");

pub const Linkability = enum {
    none,
    account_linked,
    custom_persona,
    operator_assigned,

    pub fn token(self: Linkability) []const u8 {
        return switch (self) {
            .none => "none",
            .account_linked => "account_linked",
            .custom_persona => "custom_persona",
            .operator_assigned => "operator_assigned",
        };
    }
};

pub const PreviewKind = enum {
    current,
    persona,
    default_cloak,
    login_account,
    candidate_host,

    pub fn token(self: PreviewKind) []const u8 {
        return switch (self) {
            .current => "current",
            .persona => "persona",
            .default_cloak => "default",
            .login_account => "login",
            .candidate_host => "host",
        };
    }
};

pub const Request = union(enum) {
    current,
    persona: []const u8,
    default_cloak,
    login_account: []const u8,
    candidate_host: []const u8,
};

pub const ParseError = error{
    InvalidUsage,
};

pub const EvaluateError = error{
    AccountRequired,
    PersonaNotFound,
    HostNotYours,
    ReservedHost,
    InvalidHost,
    InvalidAccount,
    AccountCloakDisabled,
    CloakUnavailable,
};

pub const Preview = struct {
    kind: PreviewKind,
    public_host_buf: [cloak.max_cloak_len]u8 = undefined,
    public_host_len: usize = 0,
    source_label: []const u8,
    linkability: Linkability,
    real_address_hidden: bool,
    oper_real_host_visible: bool,
    rotation_days: ?u32,
    note: []const u8,

    pub fn publicHost(self: *const Preview) []const u8 {
        return self.public_host_buf[0..self.public_host_len];
    }

    fn setPublicHost(self: *Preview, host: []const u8) void {
        const n = @min(host.len, self.public_host_buf.len);
        @memcpy(self.public_host_buf[0..n], host[0..n]);
        self.public_host_len = n;
    }
};

/// Parse `PRIVACY [subcommand ...]` or `VHOST PREVIEW [subcommand ...]`.
pub fn parseSubcommand(args: []const []const u8) ParseError!Request {
    if (args.len == 0 or args[0].len == 0) return .current;
    const sub = args[0];
    if (std.ascii.eqlIgnoreCase(sub, "CURRENT")) {
        if (args.len != 1) return error.InvalidUsage;
        return .current;
    }
    if (std.ascii.eqlIgnoreCase(sub, "OFF") or std.ascii.eqlIgnoreCase(sub, "DEFAULT")) {
        if (args.len != 1) return error.InvalidUsage;
        return .default_cloak;
    }
    if (std.ascii.eqlIgnoreCase(sub, "PERSONA")) {
        if (args.len != 2 or args[1].len == 0) return error.InvalidUsage;
        return .{ .persona = args[1] };
    }
    if (std.ascii.eqlIgnoreCase(sub, "LOGIN")) {
        if (args.len != 2 or args[1].len == 0) return error.InvalidUsage;
        return .{ .login_account = args[1] };
    }
    if (std.ascii.eqlIgnoreCase(sub, "HOST")) {
        if (args.len != 2 or args[1].len == 0) return error.InvalidUsage;
        return .{ .candidate_host = args[1] };
    }
    return error.InvalidUsage;
}

fn configuredRotationDays(cloak_key_set: bool, epoch_secs: u64) ?u32 {
    if (!cloak_key_set or epoch_secs == 0) return null;
    const days = @max(@as(u64, 1), epoch_secs / 86_400);
    return @intCast(@min(days, std.math.maxInt(u32)));
}

fn hasControlBytes(bytes: []const u8) bool {
    for (bytes) |b| {
        if (b < 0x20 or b == 0x7f) return true;
    }
    return false;
}

fn sourceLabelForPresentation(source: host_presentation_snapshot.Source, cloaked_enabled: bool) []const u8 {
    return switch (source) {
        .generated_account => "account_cloak",
        .generated_address => if (cloaked_enabled) "anonymous_cloak" else "network_host",
        .operator => "operator_vhost",
        .persona_granted => "granted_persona",
        .persona_claimed => "claimed_persona",
        .persona_verified => "verified_persona",
        .persona_auto => "auto_persona",
        .unknown => if (cloaked_enabled) "cloak_or_default" else "default_host",
    };
}

fn linkabilityForPresentation(source: host_presentation_snapshot.Source) Linkability {
    return switch (source) {
        .generated_address, .unknown => .none,
        .generated_account, .persona_claimed => .account_linked,
        .persona_granted, .persona_verified, .persona_auto => .custom_persona,
        .operator => .operator_assigned,
    };
}

/// Evaluate a privacy preview without mutating server/connection state or
/// leaking moderation rules or account existence.
pub fn evaluate(server: anytype, conn: anytype, req: Request) EvaluateError!Preview {
    const cloak_configured = server.config.cloak_key != null;
    const real_host = conn.session.realHost();
    const rot_days = configuredRotationDays(cloak_configured, server.config.cloak_anon_epoch_secs);

    switch (req) {
        .current => {
            const public_host = conn.session.host();
            const src = conn.host_presentation.source;
            const real_hidden = cloak_configured and (real_host.len == 0 or !std.mem.eql(u8, public_host, real_host));
            const is_anon = (src == .generated_address or src == .unknown) and conn.session.account() == null;
            var out = Preview{
                .kind = .current,
                .source_label = sourceLabelForPresentation(src, cloak_configured),
                .linkability = linkabilityForPresentation(src),
                .real_address_hidden = real_hidden,
                .oper_real_host_visible = real_host.len != 0,
                .rotation_days = if (is_anon) rot_days else null,
                .note = if (is_anon and rot_days != null)
                    "Public host uses an unlinkable rotating anonymous cloak; real address is visible only to authorized operators."
                else if (src == .generated_account)
                    "Public host encodes your account name across sessions; real address stays hidden from channel peers."
                else if (src == .persona_claimed)
                    "Self-claimed persona ties your public host to your account label; real address stays hidden from channel peers."
                else if (src == .persona_granted or src == .persona_verified or src == .persona_auto or src == .operator)
                    "Custom persona hides your address and account cloak; peers see only the selected persona host."
                else if (real_hidden)
                    "Public host hides your real address from other users; operators can still audit real connection identity."
                else
                    "Cloaking is inactive or loopback applies; real connection host may be visible to peers.",
            };
            out.setPublicHost(public_host);
            return out;
        },
        .default_cloak => {
            var buf: [cloak.max_cloak_len]u8 = undefined;
            const host = server.previewDefaultHost(conn, &buf);
            const is_account = cloak_configured and server.config.cloak_account and conn.session.account() != null and !std.mem.eql(u8, host, "localhost");
            const is_anon = cloak_configured and !is_account and !std.mem.eql(u8, host, "localhost");
            const real_hidden = cloak_configured and (real_host.len == 0 or !std.mem.eql(u8, host, real_host));
            var out = Preview{
                .kind = .default_cloak,
                .source_label = if (is_account) "account_cloak" else if (is_anon) "anonymous_cloak" else "network_host",
                .linkability = if (is_account) .account_linked else .none,
                .real_address_hidden = real_hidden,
                .oper_real_host_visible = real_host.len != 0,
                .rotation_days = if (is_anon) rot_days else null,
                .note = if (is_account)
                    "Resetting to default applies your deterministic account cloak across connections."
                else if (is_anon)
                    "Resetting to default applies an anonymous address cloak without exposing your account or real IP."
                else
                    "No key-based cloak applies on this connection; the network default host is used.",
            };
            out.setPublicHost(host);
            return out;
        },
        .persona => |name| {
            const account = conn.session.account() orelse return error.AccountRequired;
            if (hasControlBytes(name)) return error.InvalidHost;
            const persona = server.guises.find(account, name) orelse return error.PersonaNotFound;
            if (persona.source == .claimed and !guise_mod.claimedHostBelongsToAccount(account, persona.host)) {
                return error.HostNotYours;
            }
            if (server.isGeneratedCloakHost(persona.host)) return error.ReservedHost;
            const linkability: Linkability = switch (persona.source) {
                .claimed => .account_linked,
                .granted, .verified, .auto => .custom_persona,
            };
            const source_label: []const u8 = switch (persona.source) {
                .claimed => "claimed_persona",
                .granted => "granted_persona",
                .verified => "verified_persona",
                .auto => "auto_persona",
            };
            var out = Preview{
                .kind = .persona,
                .source_label = source_label,
                .linkability = linkability,
                .real_address_hidden = true,
                .oper_real_host_visible = real_host.len != 0,
                .rotation_days = null,
                .note = if (persona.source == .claimed)
                    "Self-claimed persona reveals a label tied to your account while hiding your real IP."
                else
                    "Wearing this persona hides both your real IP and your default account cloak from other users.",
            };
            out.setPublicHost(persona.host);
            return out;
        },
        .login_account => |account_name| {
            if (!cloak_configured) return error.CloakUnavailable;
            if (!server.config.cloak_account) return error.AccountCloakDisabled;
            if (hasControlBytes(account_name)) return error.InvalidAccount;
            var buf: [cloak.max_cloak_len]u8 = undefined;
            // Pure deterministic cloak formatting only — never queries Services,
            // so previewing an arbitrary account name cannot become an existence oracle.
            const host = cloak.cloakAccount(&buf, account_name, server.config.cloak_suffix) catch return error.InvalidAccount;
            var out = Preview{
                .kind = .login_account,
                .source_label = "account_cloak",
                .linkability = .account_linked,
                .real_address_hidden = true,
                .oper_real_host_visible = real_host.len != 0,
                .rotation_days = null,
                .note = "Logging into an account replaces any rotating anonymous cloak with a stable account-linked host.",
            };
            out.setPublicHost(host);
            return out;
        },
        .candidate_host => |host| {
            chghost.validateHost(host) catch return error.InvalidHost;
            if (server.isGeneratedCloakHost(host)) return error.ReservedHost;
            const account_linked = if (conn.session.account()) |acct|
                guise_mod.claimedHostBelongsToAccount(acct, host)
            else
                false;
            var out = Preview{
                .kind = .candidate_host,
                .source_label = "candidate_host",
                .linkability = if (account_linked) .account_linked else .custom_persona,
                .real_address_hidden = true,
                .oper_real_host_visible = real_host.len != 0,
                .rotation_days = null,
                .note = if (account_linked)
                    "Candidate host leads with your account label; it hides your real IP but links sessions to your account."
                else
                    "Candidate host is valid for a persona or vhost and reveals neither your real IP nor your account name.",
            };
            out.setPublicHost(host);
            return out;
        },
    }
}

/// Render a single versioned machine-readable line for clients (P07 schema v=1).
pub fn formatStructured(preview: *const Preview, out: []u8) ![]const u8 {
    var rot_buf: [24]u8 = undefined;
    const rot_text: []const u8 = if (preview.rotation_days) |d|
        std.fmt.bufPrint(&rot_buf, "{d}", .{d}) catch "none"
    else
        "none";
    return std.fmt.bufPrint(
        out,
        "PRIVACY SCHEMA v=1 kind={s} host={s} source={s} linkability={s} real_addr={s} oper_visible={s} rotation_days={s}",
        .{
            preview.kind.token(),
            preview.publicHost(),
            preview.source_label,
            preview.linkability.token(),
            if (preview.real_address_hidden) "hidden" else "exposed",
            if (preview.oper_real_host_visible) "true" else "false",
            rot_text,
        },
    );
}

pub fn handle(server: anytype, conn: anytype, args: []const []const u8) !void {
    const structured = args.len != 0 and std.ascii.eqlIgnoreCase(args[0], "STRUCTURED");
    const sub_args = if (structured) args[1..] else args;
    const req = parseSubcommand(sub_args) catch {
        try server.failReply(
            conn,
            "PRIVACY",
            "INVALID_USAGE",
            "Usage: PRIVACY [STRUCTURED] [CURRENT|OFF|DEFAULT|PERSONA <name>|LOGIN <account>|HOST <host>]",
        );
        return;
    };
    const preview = evaluate(server, conn, req) catch |err| {
        const mapped = switch (err) {
            error.AccountRequired => .{ "ACCOUNT_REQUIRED", "Log in before previewing your account personas" },
            error.PersonaNotFound => .{ "PERSONA_NOT_FOUND", "No such persona on your account" },
            error.HostNotYours => .{ "HOST_NOT_YOURS", "Self-claimed persona host no longer matches your account" },
            error.ReservedHost => .{ "RESERVED_HOST", "Host is reserved for automatic cloaking" },
            error.InvalidHost => .{ "INVALID_HOST", "Host syntax is invalid for a public vhost" },
            error.InvalidAccount => .{ "INVALID_ACCOUNT", "Account name cannot form a valid account cloak" },
            error.AccountCloakDisabled => .{ "ACCOUNT_CLOAK_DISABLED", "Per-account cloaking is disabled on this server" },
            error.CloakUnavailable => .{ "CLOAK_UNAVAILABLE", "Server cloaking key is not configured" },
        };
        try server.failReply(conn, "PRIVACY", mapped[0], mapped[1]);
        return;
    };

    var line_buf: [512]u8 = undefined;
    if (structured) {
        const line = formatStructured(&preview, &line_buf) catch return;
        try server.noticeTo(conn, line);
        return;
    }

    var rot_buf: [24]u8 = undefined;
    const rot_text: []const u8 = if (preview.rotation_days) |d|
        std.fmt.bufPrint(&rot_buf, "{d}", .{d}) catch "none"
    else
        "none";

    const summary = std.fmt.bufPrint(
        &line_buf,
        "PRIVACY PREVIEW kind={s} host={s} source={s} linkability={s} real_addr={s} oper_visible={s} rotation_days={s}",
        .{
            preview.kind.token(),
            preview.publicHost(),
            preview.source_label,
            preview.linkability.token(),
            if (preview.real_address_hidden) "hidden" else "exposed",
            if (preview.oper_real_host_visible) "true" else "false",
            rot_text,
        },
    ) catch return;
    try server.noticeTo(conn, summary);
    try server.noticeTo(conn, preview.note);
}

// ============================================================================
// Unit tests (allocation-free / sandbox-safe)
// ============================================================================

const MockSession = struct {
    acct: ?[]const u8 = null,
    vis_host: []const u8 = "default.local",
    real_host: []const u8 = "203.0.113.42",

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

const MockConn = struct {
    session: MockSession = .{},
    host_presentation: struct { source: host_presentation_snapshot.Source = .generated_address } = .{},
    out: std.ArrayListUnmanaged(u8) = .empty,
};

const MockServer = struct {
    allocator: std.mem.Allocator,
    config: struct {
        cloak_key: ?cloak.SecretKey = cloak.SecretKey.init(@splat(0x42)),
        cloak_account: bool = true,
        cloak_suffix: []const u8 = "onyx",
        cloak_anon_epoch_secs: u64 = 14 * 86_400,
    } = .{},
    guises: guise_mod.Registry,
    default_preview_host: []const u8 = "deadbeef0123456789abcdef01234567.opq4.onyx",

    fn init(allocator: std.mem.Allocator) MockServer {
        return .{
            .allocator = allocator,
            .guises = guise_mod.Registry.init(allocator, .{}),
        };
    }

    fn deinit(self: *MockServer) void {
        self.guises.deinit();
    }

    pub fn previewDefaultHost(self: *const MockServer, conn: *const MockConn, buf: []u8) []const u8 {
        if (self.config.cloak_key != null and self.config.cloak_account) {
            if (conn.session.account()) |acct| {
                if (cloak.cloakAccount(buf, acct, self.config.cloak_suffix)) |h| return h else |_| {}
            }
        }
        return self.default_preview_host;
    }

    pub fn isGeneratedCloakHost(_: *const MockServer, host: []const u8) bool {
        return std.ascii.endsWithIgnoreCase(host, ".opq4.onyx") or
            std.ascii.endsWithIgnoreCase(host, ".opq.onyx") or
            std.ascii.endsWithIgnoreCase(host, ".ip.onyx") or
            std.ascii.endsWithIgnoreCase(host, ".ip6.onyx");
    }

    pub fn noticeTo(self: *MockServer, conn: *MockConn, text: []const u8) !void {
        try conn.out.appendSlice(self.allocator, "NOTICE :");
        try conn.out.appendSlice(self.allocator, text);
        try conn.out.appendSlice(self.allocator, "\r\n");
    }

    pub fn failReply(self: *MockServer, conn: *MockConn, cmd: []const u8, code: []const u8, msg: []const u8) !void {
        try conn.out.appendSlice(self.allocator, "FAIL ");
        try conn.out.appendSlice(self.allocator, cmd);
        try conn.out.appendSlice(self.allocator, " ");
        try conn.out.appendSlice(self.allocator, code);
        try conn.out.appendSlice(self.allocator, " :");
        try conn.out.appendSlice(self.allocator, msg);
        try conn.out.appendSlice(self.allocator, "\r\n");
    }
};

test "privacy_preview: current anonymous cloak shows unlinkable 14-day rotation and hides real IP" {
    const a = std.testing.allocator;
    var srv = MockServer.init(a);
    defer srv.deinit();
    var conn = MockConn{
        .session = .{
            .acct = null,
            .vis_host = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.opq4.onyx",
            .real_host = "203.0.113.42",
        },
        .host_presentation = .{ .source = .generated_address },
    };
    defer conn.out.deinit(a);

    try handle(&srv, &conn, &.{});
    const out = conn.out.items;
    try std.testing.expect(std.mem.indexOf(u8, out, "PRIVACY PREVIEW kind=current host=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.opq4.onyx source=anonymous_cloak linkability=none real_addr=hidden oper_visible=true rotation_days=14") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "203.0.113.42") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "ACCESS") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "WARD") == null);
}

test "privacy_preview: LOGIN preview is deterministic without revealing account existence" {
    const a = std.testing.allocator;
    var srv = MockServer.init(a);
    defer srv.deinit();
    var conn = MockConn{};
    defer conn.out.deinit(a);

    try handle(&srv, &conn, &.{ "LOGIN", "NonExistent_User" });
    try std.testing.expect(std.mem.indexOf(u8, conn.out.items, "kind=login") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.out.items, "source=account_cloak") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.out.items, "linkability=account_linked") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.out.items, ".users.onyx") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.out.items, "203.0.113.42") == null);
}

test "privacy_preview: PERSONA and HOST previews enforce ownership, syntax, and reserved cloak rules" {
    const a = std.testing.allocator;
    var srv = MockServer.init(a);
    defer srv.deinit();
    try srv.guises.grant("alice", "work", "alice.dev.example", .granted, 1);

    var guest_conn = MockConn{ .session = .{ .acct = null } };
    defer guest_conn.out.deinit(a);
    try handle(&srv, &guest_conn, &.{ "PERSONA", "work" });
    try std.testing.expect(std.mem.indexOf(u8, guest_conn.out.items, "FAIL PRIVACY ACCOUNT_REQUIRED") != null);

    var alice_conn = MockConn{
        .session = .{ .acct = "alice", .vis_host = "alice.users.onyx", .real_host = "198.51.100.7" },
        .host_presentation = .{ .source = .generated_account },
    };
    defer alice_conn.out.deinit(a);
    try handle(&srv, &alice_conn, &.{ "PERSONA", "work" });
    try std.testing.expect(std.mem.indexOf(u8, alice_conn.out.items, "kind=persona host=alice.dev.example source=granted_persona linkability=custom_persona real_addr=hidden") != null);
    try std.testing.expect(std.mem.indexOf(u8, alice_conn.out.items, "198.51.100.7") == null);

    alice_conn.out.clearRetainingCapacity();
    try handle(&srv, &alice_conn, &.{ "HOST", "forged.opq4.onyx" });
    try std.testing.expect(std.mem.indexOf(u8, alice_conn.out.items, "FAIL PRIVACY RESERVED_HOST") != null);

    alice_conn.out.clearRetainingCapacity();
    try handle(&srv, &alice_conn, &.{ "HOST", "alice.team.example" });
    try std.testing.expect(std.mem.indexOf(u8, alice_conn.out.items, "kind=host host=alice.team.example source=candidate_host linkability=account_linked") != null);

    alice_conn.out.clearRetainingCapacity();
    try handle(&srv, &alice_conn, &.{"OFF"});
    try std.testing.expect(std.mem.indexOf(u8, alice_conn.out.items, "kind=default host=alice.users.onyx source=account_cloak linkability=account_linked") != null);
}

test "Wave 30: structured P07, P08, and Q01 client schema contract consistency" {
    const a = std.testing.allocator;
    const ward_preview = @import("ward_preview.zig");
    const existence_privacy = @import("existence_privacy.zig");

    // P07: PRIVACY STRUCTURED emits exactly one versioned key=value line with zero prose.
    var srv = MockServer.init(a);
    defer srv.deinit();
    var conn = MockConn{
        .session = .{
            .acct = null,
            .vis_host = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.opq4.onyx",
            .real_host = "203.0.113.99",
        },
        .host_presentation = .{ .source = .generated_address },
    };
    defer conn.out.deinit(a);
    try handle(&srv, &conn, &.{"STRUCTURED"});
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, conn.out.items, "\n"));
    try std.testing.expectEqualStrings(
        "NOTICE :PRIVACY SCHEMA v=1 kind=current host=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.opq4.onyx source=anonymous_cloak linkability=none real_addr=hidden oper_visible=true rotation_days=14\r\n",
        conn.out.items,
    );
    try std.testing.expect(std.mem.indexOf(u8, conn.out.items, "203.0.113.99") == null);

    // P08: ward_preview.formatStructuredSummary emits versioned key=value fields matching evaluated preview.
    var rows: [4]ward_preview.Row = undefined;
    const prop = ward_preview.Proposal{ .match = .host, .pattern = "*.bad.example", .scope = .mesh, .action = .quarantine };
    const result = try ward_preview.evaluate(prop, .{}, 1000, &.{
        .{ .label = "s1", .facets = .{ .host = "x.bad.example" } },
        .{ .label = "s2", .facets = .{ .host = "good.example" } },
    }, &rows);
    var wbuf: [256]u8 = undefined;
    const wline = try ward_preview.formatStructuredSummary(prop, result, &wbuf);
    try std.testing.expectEqualStrings(
        "WARD SCHEMA v=1 match=host scope=mesh action=quarantine two_person=true permanent=true expired=false matched=1 total=2 close=0 quarantine=1 auth_pass=0 exempt=0 inert=0",
        wline,
    );

    // Q01: concealed non-member denial stays byte-equivalent to missing channel.
    const missing = existence_privacy.concealNonMemberDenial(.{
        .exists = false,
        .concealment = .{ .secret = false, .private = false, .hidden = false },
        .member = false,
    }, .cannot_send);
    const concealed = existence_privacy.concealNonMemberDenial(.{
        .exists = true,
        .concealment = .{ .secret = true, .private = false, .hidden = false },
        .member = false,
    }, .cannot_send);
    try std.testing.expectEqual(missing, concealed);
    try std.testing.expectEqualStrings(
        existence_privacy.outcomeReply(missing).text,
        existence_privacy.outcomeReply(concealed).text,
    );
    try std.testing.expectEqualStrings(
        existence_privacy.outcomeNextStep(missing),
        existence_privacy.outcomeNextStep(concealed),
    );
}
