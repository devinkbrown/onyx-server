// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Incoming Discord-compatible webhooks, outbound webhooks, and bot grant
//! handlers extracted from `server.zig`.

const std = @import("std");
const builtin = @import("builtin");

const server_mod = @import("../server.zig");
const bot_grant_snapshot = @import("../helix/bot_grant_snapshot.zig");
const client_model = @import("../client.zig");
const event_spine = @import("../event_spine.zig");
const http_fetch = @import("../http_fetch.zig");
const outbound_trust = @import("../outbound_trust.zig");
const secure_fns = @import("../../proto/secure_fns.zig");
const world_model = @import("../world.zig");

const ConnState = server_mod.ConnState;
const OutboundWebhook = server_mod.OutboundWebhook;
const default_reply_bytes = server_mod.default_reply_bytes;
const formatOutboundBody = server_mod.formatOutboundBody;
const httpStatus2xx = server_mod.httpStatus2xx;
const irc_line = server_mod.irc_line;
const list = server_mod.list;
const outboundAddrPrivate = server_mod.outboundAddrPrivate;
const outboundCategoryText = server_mod.outboundCategoryText;
const outboundHostIsHostname = server_mod.outboundHostIsHostname;
const outboundHostPrivate = server_mod.outboundHostPrivate;
const outboundNormalizeHost = server_mod.outboundNormalizeHost;
const outboundSignature = server_mod.outboundSignature;
const outbound_webhook_attempt_cap = server_mod.outbound_webhook_attempt_cap;
const outbound_webhook_secret_max = server_mod.outbound_webhook_secret_max;
const outbound_webhook_url_max = server_mod.outbound_webhook_url_max;
const parseOutboundCategories = server_mod.parseOutboundCategories;
const platform = server_mod.platform;
const queueNumeric = server_mod.queueNumeric;
const shouldWindowsPinnedAAAAFallback = server_mod.shouldWindowsPinnedAAAAFallback;
const srvLog = server_mod.srvLog;
const webhook_mod = server_mod.webhook_mod;
const worldIdFromClient = server_mod.worldIdFromClient;

/// Restore persisted webhook bindings at boot (from `start`). No-op without a
/// configured path / readable file.
fn loadWebhooks(self: anytype) void {
    if (self.config.webhook_store_path.len == 0) return;
    const io = self.config.crypto_io orelse return;
    const text = std.Io.Dir.cwd().readFileAlloc(io, self.config.webhook_store_path, self.allocator, .limited(1 << 20)) catch return;
    defer self.allocator.free(text);
    const restored = self.webhook_store.load(text, self.nowMs(), self.webhookRate());
    if (restored != 0) srvLog("onyx-server: restored {d} webhook binding(s)\n", .{restored});
}

pub fn restoreWebhooksAtStart(self: anytype) void {
    if (self.inherited_webhook_store_restored) return;
    loadWebhooks(self);
}

/// `WEBHOOK CREATE <#channel> [name] | LIST <#channel> | DELETE <id>` —
/// manage Discord-compatible incoming webhook bindings. Every subcommand that
/// names a channel is gated on channel-operator status (network opers bypass).
pub fn handleWebhook(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!self.config.webhook_enabled) {
        try self.noticeTo(conn, "WEBHOOK: the webhook endpoint is not enabled on this server");
        return;
    }
    if (parsed.param_count < 1) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"WEBHOOK"}, "Usage: WEBHOOK CREATE <#channel> [name] | LIST <#channel> | DELETE <id>");
        return;
    }
    const params = parsed.paramSlice();
    const sub = params[0];
    if (std.ascii.eqlIgnoreCase(sub, "CREATE")) {
        try webhookCreate(self, id, conn, params);
    } else if (std.ascii.eqlIgnoreCase(sub, "LIST")) {
        try webhookList(self, id, conn, params);
    } else if (std.ascii.eqlIgnoreCase(sub, "DELETE")) {
        try webhookDelete(self, id, conn, params);
    } else {
        try self.noticeTo(conn, "WEBHOOK: unknown subcommand (use CREATE, LIST, or DELETE)");
    }
}

/// Channel-op gate for WEBHOOK subcommands: true if the caller is a channel
/// operator (or a network oper). On failure it queues the appropriate numeric
/// and returns false. Mirrors the KICK/MODE op predicate.
fn webhookChannelOpGate(self: anytype, id: client_model.ClientId, conn: *ConnState, channel: []const u8) bool {
    if (conn.session.isOper()) return true;
    const mm = self.world.memberModes(channel, worldIdFromClient(id)) orelse {
        queueNumeric(conn, .ERR_NOTONCHANNEL, &.{channel}, "You're not on that channel") catch {};
        return false;
    };
    if (!mm.isOperator()) {
        queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "You're not channel operator") catch {};
        return false;
    }
    return true;
}

fn webhookCreate(self: anytype, id: client_model.ClientId, conn: *ConnState, params: []const []const u8) !void {
    if (params.len < 2) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"WEBHOOK"}, "Usage: WEBHOOK CREATE <#channel> [name]");
        return;
    }
    const channel = params[1];
    if (!world_model.isChannelName(channel)) {
        try self.noticeTo(conn, "WEBHOOK: that is not a channel name");
        return;
    }
    if (conn.session.account()) |account| {
        if (accountIsGatedBot(self, account)) {
            if (!self.bot_grants.allows(account, .webhook, channel, self.grantNowU64())) {
                try self.noticeTo(conn, "BOTGRANT: webhook refused");
                return;
            }
        } else if (!webhookChannelOpGate(self, id, conn, channel)) return;
    } else if (!webhookChannelOpGate(self, id, conn, channel)) return;
    const name = if (params.len >= 3) params[2] else channel;

    var idm: [webhook_mod.id_bytes]u8 = undefined;
    var tkm: [webhook_mod.token_bytes]u8 = undefined;
    secure_fns.randomBytes(&idm);
    secure_fns.randomBytes(&tkm);
    const creator = conn.session.account() orelse conn.session.displayName();
    const now_unix: i64 = @divTrunc(platform.realtimeMillis(), 1000);
    const creds = self.webhook_store.create(channel, name, creator, now_unix, self.nowMs(), self.webhookRate(), idm, tkm) catch |e| {
        const msg = switch (e) {
            error.Full => "WEBHOOK: server webhook limit reached",
            error.ChannelFull => "WEBHOOK: this channel already has the maximum number of webhooks",
            error.BadChannel => "WEBHOOK: invalid channel name",
        };
        try self.noticeTo(conn, msg);
        return;
    };
    self.persistWebhooks();

    var url_buf: [512]u8 = undefined;
    const url = webhookUrl(self, &url_buf, &creds.id, &creds.token);
    var line: [640]u8 = undefined;
    try self.noticeTo(conn, std.fmt.bufPrint(&line, "WEBHOOK: created for {s} — POST Discord webhook JSON to {s}", .{ channel, url }) catch "WEBHOOK: created");
    try self.noticeTo(conn, "WEBHOOK: this URL contains the secret token and is shown only once — store it now.");
}

fn webhookList(self: anytype, id: client_model.ClientId, conn: *ConnState, params: []const []const u8) !void {
    if (params.len < 2) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"WEBHOOK"}, "Usage: WEBHOOK LIST <#channel>");
        return;
    }
    const channel = params[1];
    if (!webhookChannelOpGate(self, id, conn, channel)) return;
    var entries: [webhook_mod.max_per_channel]webhook_mod.ListEntry = undefined;
    const n = self.webhook_store.list(channel, &entries);
    if (n == 0) {
        var b: [128]u8 = undefined;
        try self.noticeTo(conn, std.fmt.bufPrint(&b, "WEBHOOK: no webhooks bound to {s}", .{channel}) catch "WEBHOOK: none");
        return;
    }
    for (entries[0..n]) |*e| {
        var b: [320]u8 = undefined;
        // The token is NOT stored in plaintext and is never shown here.
        try self.noticeTo(conn, std.fmt.bufPrint(&b, "WEBHOOK: id={s} name={s} by={s}", .{ e.id, e.name(), e.creator() }) catch continue);
    }
}

fn webhookDelete(self: anytype, id: client_model.ClientId, conn: *ConnState, params: []const []const u8) !void {
    if (params.len < 2) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"WEBHOOK"}, "Usage: WEBHOOK DELETE <id>");
        return;
    }
    const wid = params[1];
    var chbuf: [webhook_mod.max_channel]u8 = undefined;
    const channel = self.webhook_store.channelOf(wid, &chbuf) orelse {
        try self.noticeTo(conn, "WEBHOOK: no such webhook id");
        return;
    };
    // Check op/oper authority silently so unauthorized callers cannot discover
    // which concealed channel owns a webhook id via 442/482 channel numerics.
    const authorized = conn.session.isOper() or blk: {
        const mm = self.world.memberModes(channel, worldIdFromClient(id)) orelse break :blk false;
        break :blk mm.isOperator();
    };
    if (!authorized) {
        try self.noticeTo(conn, "WEBHOOK: no such webhook id");
        return;
    }
    _ = self.webhook_store.remove(wid);
    self.persistWebhooks();
    try self.noticeTo(conn, "WEBHOOK: deleted");
}

/// Render the full webhook URL for the CREATE reply. Uses the configured
/// public base (a reverse-proxy origin) when set; otherwise derives
/// `http://<bind-ip>:<port>` from the listener config.
fn webhookUrl(self: anytype, buf: []u8, id: []const u8, token: []const u8) []const u8 {
    const base = self.config.webhook_public_base;
    if (base.len != 0) {
        const trimmed = if (base[base.len - 1] == '/') base[0 .. base.len - 1] else base;
        return std.fmt.bufPrint(buf, "{s}/api/webhooks/{s}/{s}", .{ trimmed, id, token }) catch buf[0..0];
    }
    const a = self.config.webhook_bind_addr;
    return std.fmt.bufPrint(buf, "http://{d}.{d}.{d}.{d}:{d}/api/webhooks/{s}/{s}", .{
        (a >> 24) & 0xff, (a >> 16) & 0xff, (a >> 8) & 0xff, a & 0xff, self.config.webhook_port, id, token,
    }) catch buf[0..0];
}

pub fn destroyOutboundWebhooks(self: anytype) void {
    for (&self.outbound_webhooks) |*slot| clearOutboundSlot(self, slot);
}

pub fn clearOutboundSlot(self: anytype, slot: *?OutboundWebhook) void {
    if (slot.*) |sub| {
        self.allocator.free(sub.url);
        @memset(sub.secret, 0);
        self.allocator.free(sub.secret);
        slot.* = null;
    }
}

pub fn outboundWebhookCount(self: anytype) usize {
    var n: usize = 0;
    for (self.outbound_webhooks) |slot| {
        if (slot != null) n += 1;
    }
    return n;
}

/// `OUTHOOK ADD <url> <secret> <categories>` registers a push target.
/// `DEL` removes one. `LIST` shows URLs and categories, never the secret.
/// Private, loopback, and link-local targets are refused unless
/// `webhook_allow_private` is set. Inbound `WEBHOOK` is unchanged.
pub fn handleOutboundWebhook(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!conn.session.isOper()) {
        try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission Denied- You're not an IRC operator");
        return;
    }
    if (!self.requirePriv(conn, .server_admin)) return;
    const p = parsed.paramSlice();
    if (p.len < 1) {
        try self.noticeTo(conn, "Usage: OUTHOOK ADD <url> <secret> <categories> | DEL <url> | LIST");
        return;
    }
    if (std.ascii.eqlIgnoreCase(p[0], "LIST")) {
        if (outboundWebhookCount(self) == 0) {
            try self.noticeTo(conn, "OUTHOOK: none");
            return;
        }
        for (self.outbound_webhooks) |slot| {
            const sub = slot orelse continue;
            var cats: [256]u8 = undefined;
            const shown = outboundCategoryText(sub.mask, &cats);
            var buf: [default_reply_bytes]u8 = undefined;
            const note = std.fmt.bufPrint(&buf, "OUTHOOK: {s} categories={s}", .{ sub.url, shown }) catch continue;
            try self.noticeTo(conn, note);
        }
        return;
    }
    if (std.ascii.eqlIgnoreCase(p[0], "DEL") or std.ascii.eqlIgnoreCase(p[0], "DELETE")) {
        if (p.len < 2) {
            try self.noticeTo(conn, "Usage: OUTHOOK DEL <url>");
            return;
        }
        for (&self.outbound_webhooks) |*slot| {
            const sub = slot.* orelse continue;
            if (!std.mem.eql(u8, sub.url, p[1])) continue;
            clearOutboundSlot(self, slot);
            _ = self.recordOperAudit(conn.session.displayName(), .other, p[1], "outbound webhook del");
            try self.noticeTo(conn, "OUTHOOK: removed");
            return;
        }
        try self.noticeTo(conn, "OUTHOOK: no such url");
        return;
    }
    if (!std.ascii.eqlIgnoreCase(p[0], "ADD")) {
        try self.noticeTo(conn, "OUTHOOK: subcommand must be ADD, DEL, or LIST");
        return;
    }
    if (p.len < 4) {
        try self.noticeTo(conn, "Usage: OUTHOOK ADD <url> <secret> <categories>");
        return;
    }
    const url = p[1];
    const secret = p[2];
    if (url.len == 0 or url.len > outbound_webhook_url_max or secret.len == 0 or secret.len > outbound_webhook_secret_max) {
        try self.noticeTo(conn, "OUTHOOK: url or secret is empty or too long");
        return;
    }
    const parsed_url = http_fetch.parseUrl(url) catch {
        try self.noticeTo(conn, "OUTHOOK: bad url");
        return;
    };
    if (!self.config.webhook_allow_private and outboundHostPrivate(parsed_url.host)) {
        try self.noticeTo(conn, "OUTHOOK: refusing private or local target");
        return;
    }
    const mask = parseOutboundCategories(p[3]) orelse {
        try self.noticeTo(conn, "OUTHOOK: unknown category");
        return;
    };
    const url_copy = self.allocator.dupe(u8, url) catch {
        try self.noticeTo(conn, "OUTHOOK: out of memory");
        return;
    };
    const secret_copy = self.allocator.dupe(u8, secret) catch {
        self.allocator.free(url_copy);
        try self.noticeTo(conn, "OUTHOOK: out of memory");
        return;
    };
    var replaced = false;
    for (&self.outbound_webhooks) |*slot| {
        const sub = slot.* orelse continue;
        if (!std.mem.eql(u8, sub.url, url)) continue;
        clearOutboundSlot(self, slot);
        slot.* = .{ .url = url_copy, .secret = secret_copy, .mask = mask };
        replaced = true;
        break;
    }
    if (!replaced) {
        var stored = false;
        for (&self.outbound_webhooks) |*slot| {
            if (slot.* != null) continue;
            slot.* = .{ .url = url_copy, .secret = secret_copy, .mask = mask };
            stored = true;
            break;
        }
        if (!stored) {
            self.allocator.free(url_copy);
            @memset(secret_copy, 0);
            self.allocator.free(secret_copy);
            try self.noticeTo(conn, "OUTHOOK: limit reached");
            return;
        }
    }
    _ = self.recordOperAudit(conn.session.displayName(), .other, url, "outbound webhook");
    try self.noticeTo(conn, if (replaced) "OUTHOOK: updated" else "OUTHOOK: registered");
}

pub fn accountIsGatedBot(self: anytype, account: []const u8) bool {
    return self.bot_grants.isBot(account) or self.bot_registry.isBot(account);
}

pub fn botChannelSpeakDenied(self: anytype, conn: *ConnState, target: []const u8) bool {
    if (!world_model.isChannelName(target)) return false;
    const account = conn.session.account() orelse return false;
    if (!accountIsGatedBot(self, account)) return false;
    return !self.bot_grants.allows(account, .speak, target, self.grantNowU64());
}

/// `BOTGRANT ADD <account> <speak|webhook|history> <channel> <ttl-seconds>`
/// grants one scoped action. `DEL` revokes it. `LIST` shows live grants.
/// The account becomes a bot. The grant is not an oper bit.
pub fn handleBotGrant(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!conn.session.isOper()) {
        try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission Denied- You're not an IRC operator");
        return;
    }
    if (!self.requirePriv(conn, .server_admin)) return;
    const p = parsed.paramSlice();
    if (p.len < 1) {
        try self.noticeTo(conn, "Usage: BOTGRANT ADD <account> <speak|webhook|history> <channel> <ttl-seconds> | DEL <account> <kind> <channel> | LIST [account]");
        return;
    }
    if (std.ascii.eqlIgnoreCase(p[0], "LIST")) {
        const filter = if (p.len >= 2) p[1] else null;
        var shown: usize = 0;
        const now = self.grantNowU64();
        var live: [bot_grant_snapshot.max_grants]bot_grant_snapshot.GrantView = undefined;
        const n = self.bot_grants.copyLive(now, &live);
        for (live[0..n]) |slot| {
            if (filter) |name| {
                if (!std.ascii.eqlIgnoreCase(slot.account, name)) continue;
            }
            var buf: [default_reply_bytes]u8 = undefined;
            const note = std.fmt.bufPrint(&buf, "BOTGRANT: {s} {s} {s} expires={d}", .{
                slot.account,
                @tagName(slot.kind),
                slot.scope,
                slot.expiry_ms,
            }) catch continue;
            try self.noticeTo(conn, note);
            shown += 1;
        }
        if (shown == 0) try self.noticeTo(conn, "BOTGRANT: none");
        return;
    }
    if (std.ascii.eqlIgnoreCase(p[0], "DEL") or std.ascii.eqlIgnoreCase(p[0], "DELETE")) {
        if (p.len < 4) {
            try self.noticeTo(conn, "Usage: BOTGRANT DEL <account> <speak|webhook|history> <channel>");
            return;
        }
        const kind = bot_grant_snapshot.Kind.parse(p[2]) orelse {
            try self.noticeTo(conn, "BOTGRANT: kind must be speak, webhook, or history");
            return;
        };
        if (!self.bot_grants.remove(p[1], kind, p[3])) {
            try self.noticeTo(conn, "BOTGRANT: no such grant");
            return;
        }
        _ = self.recordOperAudit(conn.session.displayName(), .other, p[1], "bot grant del");
        try self.noticeTo(conn, "BOTGRANT: revoked");
        return;
    }
    if (!std.ascii.eqlIgnoreCase(p[0], "ADD")) {
        try self.noticeTo(conn, "Usage: BOTGRANT ADD <account> <speak|webhook|history> <channel> <ttl-seconds> | DEL <account> <kind> <channel> | LIST [account]");
        return;
    }
    if (p.len < 5) {
        try self.noticeTo(conn, "Usage: BOTGRANT ADD <account> <speak|webhook|history> <channel> <ttl-seconds>");
        return;
    }
    const account = p[1];
    const kind = bot_grant_snapshot.Kind.parse(p[2]) orelse {
        try self.noticeTo(conn, "BOTGRANT: kind must be speak, webhook, or history");
        return;
    };
    const scope = p[3];
    if (account.len == 0 or account.len > bot_grant_snapshot.max_account) {
        try self.noticeTo(conn, "BOTGRANT: account name is empty or too long");
        return;
    }
    if (!world_model.isChannelName(scope) or scope.len > bot_grant_snapshot.max_scope) {
        try self.noticeTo(conn, "BOTGRANT: scope must be a channel name");
        return;
    }
    const ttl = std.fmt.parseInt(u64, p[4], 10) catch {
        try self.noticeTo(conn, "BOTGRANT: ttl must be a positive number of seconds");
        return;
    };
    if (ttl == 0 or ttl > std.math.maxInt(u64) / 1000) {
        try self.noticeTo(conn, "BOTGRANT: ttl must be a positive number of seconds");
        return;
    }
    const now = self.grantNowU64();
    const expiry = std.math.add(u64, now, ttl * 1000) catch {
        try self.noticeTo(conn, "BOTGRANT: ttl is too large");
        return;
    };
    self.bot_registry.register(account, .{}) catch {
        try self.noticeTo(conn, "BOTGRANT: could not register the bot account");
        return;
    };
    self.bot_grants.upsert(account, kind, scope, expiry, now) catch |err| {
        const msg: []const u8 = switch (err) {
            error.TooMany => "BOTGRANT: grant table is full",
            else => "BOTGRANT: rejected",
        };
        try self.noticeTo(conn, msg);
        return;
    };
    _ = self.recordOperAudit(conn.session.displayName(), .other, account, "bot grant");
    try self.noticeTo(conn, "BOTGRANT: added");
}

/// Bounded background worker for outbound webhook HTTP POSTs so DNS, TLS
/// trust-store loading, and network retries never stall `world.lockWrite()` or
/// any reactor thread in live operation. Lazily spawned on first live enqueue
/// and joined cleanly during `LinuxServer.deinit()`.
pub const OutboundWebhookWorker = struct {
    pub const queue_capacity = 64;
    pub const max_body_len = 1024;

    const Job = struct {
        url: [outbound_webhook_url_max]u8 = @splat(0),
        url_len: u16 = 0,
        secret: [outbound_webhook_secret_max]u8 = @splat(0),
        secret_len: u16 = 0,
        body: [max_body_len]u8 = @splat(0),
        body_len: u16 = 0,

        fn wipe(self: *Job) void {
            std.crypto.secureZero(u8, self.secret[0..self.secret_len]);
            self.secret_len = 0;
            self.url_len = 0;
            self.body_len = 0;
        }
    };

    mu: std.atomic.Mutex = .unlocked,
    stop_flag: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,
    jobs: [queue_capacity]Job = @splat(.{}),
    head: usize = 0,
    count: usize = 0,

    pub fn deinit(self: *OutboundWebhookWorker) void {
        self.stop_flag.store(true, .release);
        const maybe_thread = blk: {
            server_mod.lockSpin(&self.mu);
            defer self.mu.unlock();
            const t = self.thread;
            self.thread = null;
            break :blk t;
        };
        if (maybe_thread) |t| t.join();
        server_mod.lockSpin(&self.mu);
        defer self.mu.unlock();
        while (self.count > 0) {
            self.jobs[self.head].wipe();
            self.head = (self.head + 1) % queue_capacity;
            self.count -= 1;
        }
    }

    pub fn enqueue(self: *OutboundWebhookWorker, server: *server_mod.LinuxServer, sub: OutboundWebhook, body: []const u8) bool {
        if (sub.url.len == 0 or sub.url.len > outbound_webhook_url_max) return false;
        if (sub.secret.len > outbound_webhook_secret_max or body.len > max_body_len) return false;
        server_mod.lockSpin(&self.mu);
        defer self.mu.unlock();
        if (self.stop_flag.load(.acquire)) return false;
        if (self.count >= queue_capacity) return false;
        if (self.thread == null) {
            self.thread = std.Thread.spawn(.{}, run, .{ self, server }) catch return false;
        }
        const tail = (self.head + self.count) % queue_capacity;
        var job = Job{
            .url_len = @intCast(sub.url.len),
            .secret_len = @intCast(sub.secret.len),
            .body_len = @intCast(body.len),
        };
        @memcpy(job.url[0..sub.url.len], sub.url);
        @memcpy(job.secret[0..sub.secret.len], sub.secret);
        @memcpy(job.body[0..body.len], body);
        self.jobs[tail] = job;
        self.count += 1;
        return true;
    }

    fn takeJob(self: *OutboundWebhookWorker) ?Job {
        server_mod.lockSpin(&self.mu);
        defer self.mu.unlock();
        if (self.count == 0) return null;
        const job = self.jobs[self.head];
        self.jobs[self.head].wipe();
        self.head = (self.head + 1) % queue_capacity;
        self.count -= 1;
        return job;
    }

    fn run(self: *OutboundWebhookWorker, server: *server_mod.LinuxServer) void {
        var cached_trust: ?outbound_trust.Store = null;
        defer if (cached_trust) |*store| store.deinit();
        while (!self.stop_flag.load(.acquire)) {
            var job = self.takeJob() orelse {
                server_mod.os_runtime.sleepMillis(10);
                continue;
            };
            defer job.wipe();
            if (self.stop_flag.load(.acquire)) break;
            const sub = OutboundWebhook{
                .url = job.url[0..job.url_len],
                .secret = job.secret[0..job.secret_len],
                .mask = .{},
            };
            postOutboundWebhookWithTrust(server, sub, job.body[0..job.body_len], &cached_trust);
        }
    }
};

/// Push one admitted oper event to every subscription whose mask includes
/// `category`. In live threaded operation, deliveries enqueue onto the bounded
/// async worker so DNS/TLS/HTTP never blocks `world.lockWrite()` or reactors.
pub fn deliverOutboundWebhooks(self: anytype, category: event_spine.EventCategory, severity: event_spine.EventSeverity, message: []const u8) void {
    var body_buf: [1024]u8 = undefined;
    const body = formatOutboundBody(&body_buf, category, severity, self.serverName(), message) orelse {
        _ = self.outbound_webhook_dropped.fetchAdd(1, .monotonic);
        return;
    };
    const use_async = self.shutdown != null or self.outbound_webhook_force_async;
    for (self.outbound_webhooks) |slot| {
        const sub = slot orelse continue;
        if (!sub.mask.contains(category)) continue;
        if (use_async) {
            if (!self.outbound_webhook_worker.enqueue(self, sub, body)) {
                _ = self.outbound_webhook_dropped.fetchAdd(1, .monotonic);
            }
        } else {
            postOutboundWebhook(self, sub, body);
        }
    }
}

pub fn postOutboundWebhook(self: anytype, sub: OutboundWebhook, body: []const u8) void {
    postOutboundWebhookWithTrust(self, sub, body, null);
}

fn postOutboundWebhookWithTrust(self: anytype, sub: OutboundWebhook, body: []const u8, cached_trust: ?*?outbound_trust.Store) void {
    const parsed = http_fetch.parseUrl(sub.url) catch {
        _ = self.outbound_webhook_dropped.fetchAdd(1, .monotonic);
        return;
    };
    const addr = resolveOutboundWebhookAddress(self, parsed.host, parsed.port) catch {
        _ = self.outbound_webhook_dropped.fetchAdd(1, .monotonic);
        return;
    };
    const test_anchors = outboundTrustOverrideForTest(self);
    var local_trust: ?outbound_trust.Store = null;
    defer if (local_trust) |*store| store.deinit();
    var trust_ptr: ?*const outbound_trust.Store = null;
    if (parsed.tls and test_anchors == null) {
        if (cached_trust) |cache| {
            if (cache.* == null) {
                cache.* = loadOutboundTrust(self) catch {
                    _ = self.outbound_webhook_dropped.fetchAdd(1, .monotonic);
                    return;
                };
            }
            trust_ptr = &cache.*.?;
        } else {
            local_trust = loadOutboundTrust(self) catch {
                _ = self.outbound_webhook_dropped.fetchAdd(1, .monotonic);
                return;
            };
            trust_ptr = &local_trust.?;
        }
    }
    var sig_buf: [71]u8 = undefined;
    const signature = outboundSignature(sub.secret, body, &sig_buf);
    var opts = http_fetch.Options{
        .connect_timeout_ms = 400,
        .recv_timeout_ms = 400,
        .max_response_bytes = 4096,
    };
    opts.trust_anchors = if (test_anchors) |anchors| anchors else if (trust_ptr) |store| store.anchors() else &.{};
    opts.disallowed_certs = if (trust_ptr) |store| store.disallowed() else &.{};
    opts.windows_chain_policy = builtin.os.tag == .windows and trust_ptr != null;
    var selected_addr = addr;
    var tried_aaaa = false;
    const hostname = outboundHostIsHostname(parsed.host, parsed.port);
    var attempt: u8 = 0;
    while (attempt < outbound_webhook_attempt_cap) : (attempt += 1) {
        var connected = false;
        opts.connect_established = &connected;
        _ = self.outbound_webhook_attempts.fetchAdd(1, .monotonic);
        const resp = postOutboundAtAddress(self, parsed, body, signature, selected_addr, opts) catch |err| {
            if (!tried_aaaa and shouldWindowsPinnedAAAAFallback(selected_addr, hostname, connected, err)) {
                selected_addr = resolveOutboundWebhookAAAAAddress(self, parsed.host, parsed.port) catch break;
                tried_aaaa = true;
                continue;
            }
            // A connected POST may have reached the peer. Transport errors
            // after that point cannot justify an automatic replay.
            if (connected) break;
            continue;
        };
        defer self.allocator.free(resp);
        if (httpStatus2xx(resp)) {
            _ = self.outbound_webhook_delivered.fetchAdd(1, .monotonic);
            return;
        }
    }
    _ = self.outbound_webhook_dropped.fetchAdd(1, .monotonic);
}

pub fn resolveOutboundWebhookAddress(self: anytype, host: []const u8, port: u16) !std.Io.net.IpAddress {
    if (!self.config.webhook_allow_private and outboundHostPrivate(host)) return error.PrivateOutboundAddress;
    var host_buf: [256]u8 = undefined;
    const lookup_host = outboundNormalizeHost(host, &host_buf);
    if (lookup_host.len == 0) return error.BadUrl;
    const addr = if (self.outbound_resolve_for_test) |resolve|
        try resolve(lookup_host, port)
    else
        http_fetch.resolveHostA(lookup_host, port, 400) catch |err| blk: {
            // Windows system DNS may return only an AAAA answer. This
            // fallback remains inside the screened, pinned webhook path.
            if (comptime builtin.os.tag == .windows) {
                if (err == error.HostNotFound) break :blk try http_fetch.resolveHostAAAA(lookup_host, port, 400);
            }
            return err;
        };
    if (!self.config.webhook_allow_private and outboundAddrPrivate(addr)) return error.PrivateOutboundAddress;
    return addr;
}

pub fn resolveOutboundWebhookAAAAAddress(self: anytype, host: []const u8, port: u16) !std.Io.net.IpAddress {
    if (!self.config.webhook_allow_private and outboundHostPrivate(host)) return error.PrivateOutboundAddress;
    var host_buf: [256]u8 = undefined;
    const lookup_host = outboundNormalizeHost(host, &host_buf);
    if (lookup_host.len == 0) return error.BadUrl;
    const addr = if (self.outbound_resolve_aaaa_for_test) |resolve|
        try resolve(lookup_host, port)
    else
        try http_fetch.resolveHostAAAA(lookup_host, port, 400);
    if (addr != .ip6) return error.HostNotFound;
    if (!self.config.webhook_allow_private and outboundAddrPrivate(addr)) return error.PrivateOutboundAddress;
    return addr;
}

pub fn loadOutboundTrust(self: anytype) !outbound_trust.Store {
    if (self.runtime_io) |io| return outbound_trust.load(self.allocator, io);
    if (self.config.crypto_io) |io| return outbound_trust.load(self.allocator, io);
    var local_io = std.Io.Threaded.init(std.heap.smp_allocator, .{});
    defer local_io.deinit();
    return outbound_trust.load(self.allocator, local_io.io());
}

pub fn postOutboundAtAddress(self: anytype, url: http_fetch.Url, body: []const u8, signature: []const u8, addr: std.Io.net.IpAddress, opts: http_fetch.Options) ![]u8 {
    if (comptime builtin.is_test) {
        if (self.outbound_post_at_address_for_test) |post| return post(self.allocator, url, body, signature, addr, opts);
    }
    return http_fetch.postSignedAtAddress(self.allocator, url, body, signature, addr, opts);
}

pub fn outboundTrustOverrideForTest(self: anytype) ?[]const []const u8 {
    if (comptime builtin.is_test) return self.outbound_trust_anchors_for_test;
    return null;
}
