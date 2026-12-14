// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! VHOST command family (`VHOST` + Guise persona wardrobe + `VHOST PREVIEW`).
//! `LinuxServer.handleVhost` is the thunk.

const std = @import("std");
const chghost = @import("../proto/chghost.zig");
const client_identity_limits = @import("../proto/client_identity_limits.zig");
const cloak = @import("../proto/cloak.zig");
const host_request_mod = @import("host_request.zig");
const privacy_preview = @import("privacy_preview.zig");

/// `VHOST <newhost|LIST [PENDING]|PENDING|USE|OFF|CLAIM|REQUEST|OFFERLIST|APPROVE|DENY|OFFER|SET|PREVIEW>`
pub fn handle(self: anytype, id: anytype, conn: anytype, parsed: anytype) !void {
    if (parsed.param_count < 1 or parsed.paramSlice()[0].len == 0) {
        return list(self, id, conn); // bare VHOST shows the wardrobe
    }
    const p = parsed.paramSlice();
    if (isPendingListCommand(p)) {
        return handleReview(self, id, conn, p);
    } else if (std.ascii.eqlIgnoreCase(p[0], "LIST")) {
        return list(self, id, conn);
    } else if (std.ascii.eqlIgnoreCase(p[0], "USE")) {
        return handleUse(self, id, conn, p);
    } else if (std.ascii.eqlIgnoreCase(p[0], "OFF")) {
        return handleOff(self, id, conn);
    } else if (std.ascii.eqlIgnoreCase(p[0], "CLAIM")) {
        return handleClaim(self, id, conn, p);
    } else if (std.ascii.eqlIgnoreCase(p[0], "REQUEST")) {
        return handleRequest(self, conn, p);
    } else if (std.ascii.eqlIgnoreCase(p[0], "OFFERLIST")) {
        return handleOfferList(self, conn);
    } else if (std.ascii.eqlIgnoreCase(p[0], "APPROVE") or std.ascii.eqlIgnoreCase(p[0], "DENY")) {
        return handleReview(self, id, conn, p);
    } else if (std.ascii.eqlIgnoreCase(p[0], "OFFER")) {
        return handleOffer(self, conn, p);
    } else if (std.ascii.eqlIgnoreCase(p[0], "SET")) {
        return handleSet(self, conn, p);
    } else if (std.ascii.eqlIgnoreCase(p[0], "PREVIEW")) {
        return privacy_preview.handle(self, conn, p[1..]);
    }

    // Bare `VHOST <host>` — oper immediate self-set (kept for convenience).
    if (!conn.session.isOper()) {
        try self.noticeTo(conn, "Usage: VHOST LIST|USE <name>|OFF|CLAIM <host>|REQUEST <host>|OFFERLIST|PREVIEW");
        return;
    }
    const new_host = p[0];
    if (self.isGeneratedCloakHost(new_host)) {
        return self.failReply(conn, "VHOST", "RESERVED_HOST", "Host is reserved for automatic cloaking");
    }
    const user = conn.session.username();
    chghost.validateHost(new_host) catch {
        try self.failReply(conn, "VHOST", "INVALID_HOST", "Invalid host");
        return;
    };

    const Server = @TypeOf(self.*);
    var prefix_buf: client_identity_limits.PrefixBuffer = undefined;
    const old_prefix = self.clientPrefixOf(conn, &prefix_buf);
    const bang = std.mem.indexOfScalar(u8, old_prefix, '!') orelse return;
    const at = std.mem.indexOfScalarPos(u8, old_prefix, bang + 1, '@') orelse return;
    const pfx = chghost.Prefix{
        .nick = old_prefix[0..bang],
        .user = old_prefix[bang + 1 .. at],
        .host = old_prefix[at + 1 ..],
    };
    var line_buf: [Server.reply_scratch_bytes]u8 = undefined;
    const body = chghost.buildChghostLine(&line_buf, pfx, user, new_host) catch {
        try self.failReply(conn, "VHOST", "INVALID_HOST", "Invalid host");
        return;
    };
    var msg_buf: [Server.reply_scratch_bytes]u8 = undefined;
    const msg = std.fmt.bufPrint(&msg_buf, "{s}\r\n", .{body}) catch return;

    // Apply the new visible host, then fan the CHGHOST out.
    Server.setPresentedHost(conn, new_host, .operator);
    try self.notifyCommonChannels(id, msg, .chghost, id, conn.session.displayName());
    if (conn.session.hasCap(.chghost)) try self.appendConnLine(conn, msg);
    var note_buf: [Server.reply_scratch_bytes]u8 = undefined;
    const note = std.fmt.bufPrint(&note_buf, ":{s} NOTICE {s} :Your host is now {s}\r\n", .{
        self.serverName(),
        conn.session.displayName(),
        new_host,
    }) catch return;
    try self.emitReply(conn, note);
}

/// `VHOST REQUEST <host>` — a logged-in user asks for a vhost; queued for oper review.
pub fn handleRequest(self: anytype, conn: anytype, p: []const []const u8) !void {
    const account = conn.session.account() orelse {
        try self.failReply(conn, "VHOST", "ACCOUNT_REQUIRED", "Log in before requesting a vhost");
        return;
    };
    if (p.len < 2 or p[1].len == 0) {
        try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"VHOST"}, "Usage: VHOST REQUEST <host>");
        return;
    }
    const want = p[1];
    if (self.isGeneratedCloakHost(want)) {
        return self.failReply(conn, "VHOST", "RESERVED_HOST", "Host is reserved for automatic cloaking");
    }
    chghost.validateHost(want) catch {
        try self.failReply(conn, "VHOST", "INVALID_HOST", "Invalid host");
        return;
    };
    self.host_requests.submit(account, want, self.nowMs()) catch {
        try self.failReply(conn, "VHOST", "TEMPORARILY_UNAVAILABLE", "Could not queue request");
        return;
    };
    try self.noticeTo(conn, "VHOST request submitted; pending operator approval");
}

fn isPendingListCommand(p: []const []const u8) bool {
    if (p.len == 0) return false;
    if (std.ascii.eqlIgnoreCase(p[0], "PENDING")) return true;
    return std.ascii.eqlIgnoreCase(p[0], "LIST") and p.len >= 2 and std.ascii.eqlIgnoreCase(p[1], "PENDING");
}

/// `VHOST PENDING|LIST PENDING|APPROVE <account>|DENY <account> [:reason]` — oper review side.
pub fn handleReview(self: anytype, id: anytype, conn: anytype, p: []const []const u8) !void {
    _ = id;
    const Server = @TypeOf(self.*);
    if (!conn.session.isOper()) {
        try self.replyNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission Denied- You're not an IRC operator");
        return;
    }
    if (std.ascii.eqlIgnoreCase(p[0], "LIST") or std.ascii.eqlIgnoreCase(p[0], "PENDING")) {
        var buf: [128]host_request_mod.Request = undefined;
        const pending = self.host_requests.pendingList(&buf) catch &.{};
        for (pending) |r| {
            var b: [Server.reply_scratch_bytes]u8 = undefined;
            const line = std.fmt.bufPrint(&b, ":{s} NOTICE {s} :VHOST pending {s} -> {s}\r\n", .{
                self.serverName(),
                conn.session.displayName(),
                r.account,
                r.vhost,
            }) catch continue;
            try self.emitReply(conn, line);
        }
        try self.noticeTo(conn, "VHOST: end of pending list");
        return;
    }
    if (p.len < 2 or p[1].len == 0) {
        try self.replyNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"VHOST"}, "Usage: VHOST APPROVE|DENY <account> [:reason]");
        return;
    }
    const account = p[1];
    if (std.ascii.eqlIgnoreCase(p[0], "DENY")) {
        const reason = if (p.len >= 3) p[2] else "denied";
        self.host_requests.deny(account, reason, self.nowMs()) catch {
            try self.noticeTo(conn, "VHOST: no such pending request");
            return;
        };
        try self.noticeTo(conn, "VHOST request denied");
        return;
    }
    const req = self.host_requests.get(account) orelse {
        try self.noticeTo(conn, "VHOST: no such pending request");
        return;
    };
    if (self.isGeneratedCloakHost(req.vhost)) {
        return self.failReply(conn, "VHOST", "RESERVED_HOST", "Host is reserved for automatic cloaking");
    }
    self.host_requests.approve(account, self.nowMs()) catch {
        try self.noticeTo(conn, "VHOST: could not approve");
        return;
    };
    var hbuf: [128]u8 = undefined;
    const host = std.fmt.bufPrint(&hbuf, "{s}", .{req.vhost}) catch return;
    self.grantDurablePersona(account, "granted", host, .granted) catch {};
    _ = self.applyVhostToAccount(account, host);
    try self.noticeTo(conn, "VHOST approved and applied");
}

/// `VHOST LIST` (or bare VHOST) — show the caller's persona wardrobe and offers.
pub fn list(self: anytype, id: anytype, conn: anytype) !void {
    _ = id;
    const Server = @TypeOf(self.*);
    if (conn.session.account()) |account| {
        for (self.guises.personas(account)) |p| {
            var b: [Server.reply_scratch_bytes]u8 = undefined;
            const line = std.fmt.bufPrint(&b, ":{s} NOTICE {s} :VHOST persona {s} = {s} ({s})\r\n", .{
                self.serverName(),
                conn.session.displayName(),
                p.name,
                p.host,
                p.source.token(),
            }) catch continue;
            try self.emitReply(conn, line);
        }
    }
    for (self.guises.offerList()) |o| {
        var b: [Server.reply_scratch_bytes]u8 = undefined;
        const line = std.fmt.bufPrint(&b, ":{s} NOTICE {s} :VHOST offer {s} :{s}\r\n", .{
            self.serverName(),
            conn.session.displayName(),
            o.template,
            o.label,
        }) catch continue;
        try self.emitReply(conn, line);
    }
    try self.noticeTo(conn, "VHOST: USE <name> to wear a persona, CLAIM <host> for an offer, REQUEST <host> to ask, PREVIEW to inspect");
}

/// `VHOST USE <name>` — instantly wear one of your granted personas.
pub fn handleUse(self: anytype, id: anytype, conn: anytype, p: []const []const u8) !void {
    const account = conn.session.account() orelse return self.failReply(conn, "VHOST", "ACCOUNT_REQUIRED", "Log in to use personas");
    if (p.len < 2 or p[1].len == 0) return self.noticeTo(conn, "Usage: VHOST USE <name>");
    const persona = self.guises.find(account, p[1]) orelse return self.noticeTo(conn, "VHOST: no such persona (try VHOST LIST)");
    if (persona.source == .claimed and !@import("guise.zig").claimedHostBelongsToAccount(account, persona.host))
        return self.failReply(conn, "VHOST", "HOST_NOT_YOURS", "Self-claimed host no longer belongs to this account");
    if (self.isGeneratedCloakHost(persona.host)) return self.failReply(conn, "VHOST", "RESERVED_HOST", "Host is reserved for automatic cloaking");
    try self.applyVhostLine(id, conn, persona.host);
}

/// `VHOST OFF` — restore the configured default/cloak host cleanly.
pub fn handleOff(self: anytype, id: anytype, conn: anytype) !void {
    var next_buf: [cloak.max_cloak_len]u8 = undefined;
    const preview = self.previewDefaultHostWithSource(conn, &next_buf) orelse return;
    try self.applyVhostLineWithSource(id, conn, preview.host, preview.source);
}

/// `VHOST CLAIM <host>` — self-service a host matching an operator offer template.
pub fn handleClaim(self: anytype, id: anytype, conn: anytype, p: []const []const u8) !void {
    const account = conn.session.account() orelse return self.failReply(conn, "VHOST", "ACCOUNT_REQUIRED", "Log in to claim a vhost");
    if (p.len < 2 or p[1].len == 0) return self.noticeTo(conn, "Usage: VHOST CLAIM <host>");
    const host = p[1];
    chghost.validateHost(host) catch return self.failReply(conn, "VHOST", "INVALID_HOST", "Invalid host");
    _ = self.claimDurablePersona(account, host) catch |err| switch (err) {
        error.NotYours => return self.failReply(conn, "VHOST", "HOST_NOT_YOURS", "You may only claim a vhost whose leading label is your account name"),
        error.HostClaimedByOther => return self.failReply(conn, "VHOST", "HOST_TAKEN", "That host is already claimed by another account"),
        else => return self.noticeTo(conn, "VHOST: no operator offer matches that host"),
    };
    try self.applyVhostLine(id, conn, host);
}

/// `VHOST OFFERLIST` — show offer templates (any user).
pub fn handleOfferList(self: anytype, conn: anytype) !void {
    const Server = @TypeOf(self.*);
    for (self.guises.offerList()) |o| {
        var b: [Server.reply_scratch_bytes]u8 = undefined;
        const line = std.fmt.bufPrint(&b, ":{s} NOTICE {s} :VHOST offer {s} :{s}\r\n", .{
            self.serverName(),
            conn.session.displayName(),
            o.template,
            o.label,
        }) catch continue;
        try self.emitReply(conn, line);
    }
    try self.noticeTo(conn, "VHOST: end of offer list");
}

/// `VHOST OFFER <template> [:label]` — oper publishes a claimable template.
pub fn handleOffer(self: anytype, conn: anytype, p: []const []const u8) !void {
    const Server = @TypeOf(self.*);
    if (!conn.session.isOper()) return self.replyNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission Denied- You're not an IRC operator");
    if (p.len < 2 or p[1].len == 0) return self.noticeTo(conn, "Usage: VHOST OFFER <template> [:label]");
    const label = if (p.len >= 3) p[2] else "vhost offer";
    self.addDurableOffer(p[1], label) catch return self.noticeTo(conn, "VHOST: could not add offer (duplicate or limit)");
    var b: [Server.reply_scratch_bytes]u8 = undefined;
    const note = std.fmt.bufPrint(&b, "VHOST OFFER {s}", .{p[1]}) catch return;
    try self.publishOperEvent(.oper_action, .notice, note);
}

/// `VHOST SET <account> <host> [name]` — oper assigns a custom vhost to an account.
pub fn handleSet(self: anytype, conn: anytype, p: []const []const u8) !void {
    const Server = @TypeOf(self.*);
    if (!conn.session.isOper()) return self.replyNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission Denied- You're not an IRC operator");
    if (p.len < 3 or p[1].len == 0 or p[2].len == 0) return self.noticeTo(conn, "Usage: VHOST SET <account> <host> [name]");
    const account = p[1];
    const host = p[2];
    const name = if (p.len >= 4) p[3] else "oper";
    chghost.validateHost(host) catch return self.failReply(conn, "VHOST", "INVALID_HOST", "Invalid host");
    self.grantDurablePersona(account, name, host, .granted) catch return self.noticeTo(conn, "VHOST: could not set (limit or invalid)");
    _ = self.applyVhostToAccount(account, host);
    var b: [Server.reply_scratch_bytes]u8 = undefined;
    const note = std.fmt.bufPrint(&b, "VHOST SET {s} -> {s}", .{ account, host }) catch return;
    try self.publishOperEvent(.oper_action, .notice, note);
    try self.noticeTo(conn, "VHOST set and applied");
}

test "vhost_cmd: VHOST PENDING and VHOST LIST PENDING reach oper pending-request review" {
    try std.testing.expect(isPendingListCommand(&.{"PENDING"}));
    try std.testing.expect(isPendingListCommand(&.{ "LIST", "PENDING" }));
    try std.testing.expect(!isPendingListCommand(&.{"LIST"}));
    try std.testing.expect(!isPendingListCommand(&.{ "LIST", "other" }));

    const MockConn = struct {
        session: struct {
            oper: bool = false,
            pub fn isOper(self: *const @This()) bool {
                return self.oper;
            }
            pub fn displayName(_: *const @This()) []const u8 {
                return "Oper";
            }
        } = .{},
        last_numeric: []const u8 = "",
        output: std.ArrayList(u8) = .empty,
        fn deinit(self: *@This(), alloc: std.mem.Allocator) void {
            self.output.deinit(alloc);
        }
    };
    const MockServer = struct {
        pub const reply_scratch_bytes: usize = 512;
        alloc: std.mem.Allocator,
        host_requests: host_request_mod.Queue,

        pub fn init(alloc: std.mem.Allocator) @This() {
            return .{ .alloc = alloc, .host_requests = host_request_mod.Queue.init(alloc, .{}) };
        }
        pub fn deinit(self: *@This()) void {
            self.host_requests.deinit();
        }
        pub fn serverName(_: *const @This()) []const u8 {
            return "irc.example";
        }
        pub fn nowMs(_: *const @This()) i64 {
            return 1000;
        }
        pub fn isGeneratedCloakHost(_: *const @This(), _: []const u8) bool {
            return false;
        }
        pub fn replyNumeric(_: *@This(), conn: *MockConn, code: anytype, _: []const []const u8, _: []const u8) !void {
            conn.last_numeric = @tagName(code);
        }
        pub fn emitReply(self: *@This(), conn: *MockConn, line: []const u8) !void {
            try conn.output.appendSlice(self.alloc, line);
        }
        pub fn noticeTo(self: *@This(), conn: *MockConn, text: []const u8) !void {
            try conn.output.appendSlice(self.alloc, text);
            try conn.output.append(self.alloc, '\n');
        }
        pub fn failReply(_: *@This(), _: *MockConn, _: []const u8, _: []const u8, _: []const u8) !void {}
        pub fn grantDurablePersona(_: *@This(), _: []const u8, _: []const u8, _: []const u8, _: anytype) !void {}
        pub fn applyVhostToAccount(_: *@This(), _: []const u8, _: []const u8) bool {
            return true;
        }
    };

    const alloc = std.testing.allocator;
    var srv = MockServer.init(alloc);
    defer srv.deinit();
    try srv.host_requests.submit("alice", "vanity.example.net", 1000);

    var conn = MockConn{};
    defer conn.deinit(alloc);

    // Non-oper is rejected with ERR_NOPRIVILEGES.
    try handleReview(&srv, @as(u32, 1), &conn, &.{"PENDING"});
    try std.testing.expectEqualStrings("ERR_NOPRIVILEGES", conn.last_numeric);
    try std.testing.expectEqual(@as(usize, 0), conn.output.items.len);

    // Oper receives pending requests via both VHOST PENDING and VHOST LIST PENDING.
    conn.session.oper = true;
    conn.last_numeric = "";
    try handleReview(&srv, @as(u32, 1), &conn, &.{"PENDING"});
    try std.testing.expect(std.mem.indexOf(u8, conn.output.items, "VHOST pending alice -> vanity.example.net") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.output.items, "VHOST: end of pending list") != null);

    conn.output.clearRetainingCapacity();
    try handleReview(&srv, @as(u32, 1), &conn, &.{ "LIST", "PENDING" });
    try std.testing.expect(std.mem.indexOf(u8, conn.output.items, "VHOST pending alice -> vanity.example.net") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn.output.items, "VHOST: end of pending list") != null);
}
