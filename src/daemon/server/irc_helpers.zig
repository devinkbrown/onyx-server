// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! IRC formatting, nick/CTCP/DCC policy, and operator-binding helper functions
//! extracted from `src/daemon/server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");

const builtin = server_mod.builtin;
const posix = server_mod.posix;
const linux = server_mod.linux;
const LinuxServer = server_mod.LinuxServer;
const ConnState = server_mod.ConnState;
const Numeric = server_mod.Numeric;
const ServerError = server_mod.ServerError;
const Buf = server_mod.Buf;
const ClientPrefixBuffer = server_mod.ClientPrefixBuffer;
const default_host = server_mod.default_host;
const default_reply_bytes = server_mod.default_reply_bytes;
const protocol_inventory = server_mod.protocol_inventory;
const ircx_modex = server_mod.ircx_modex;
const chanmode_ext = server_mod.chanmode_ext;
const chanmode = server_mod.chanmode;
const color_strip = server_mod.color_strip;
const ident_utf8 = server_mod.ident_utf8;
const diagnostics_mod = server_mod.diagnostics_mod;
const os_runtime = server_mod.os_runtime;
const world_model = server_mod.world_model;
const oper_mod = server_mod.oper_mod;
const og_mod = server_mod.og_mod;
const config_format = server_mod.config_format;
const formatNumericCode = server_mod.formatNumericCode;
const appendToConn = server_mod.appendToConn;
const srvLog = server_mod.srvLog;

pub fn formatNumericLine(
    line_buf: []u8,
    nick: []const u8,
    code: Numeric,
    params: []const []const u8,
    trailing: []const u8,
) ServerError![]const u8 {
    var out = Buf{ .storage = line_buf };
    var code_buf: [3]u8 = undefined;

    try out.appendByte(':');
    try out.append(protocol_inventory.currentServerName());
    try out.appendByte(' ');
    try out.append(formatNumericCode(code, &code_buf));
    try out.appendByte(' ');
    try out.append(nick);
    for (params) |param| {
        try out.appendByte(' ');
        try out.append(param);
    }
    try out.append(" :");
    try out.append(trailing);
    try out.append("\r\n");
    return out.written();
}

pub fn queueNumeric(
    conn: *ConnState,
    code: Numeric,
    params: []const []const u8,
    trailing: []const u8,
) ServerError!void {
    var line_buf: [default_reply_bytes]u8 = undefined;
    const line = try formatNumericLine(&line_buf, conn.session.displayName(), code, params, trailing);
    try appendToConn(conn, line);
}

/// Append a parameterised mode change (`+k key`, `+l 50`, `+b mask`) to the
/// MODE echo accumulators: the letter goes into `applied` (with a sign flip when
/// the run direction changes), the value into `targets` as ` <param>`. Buffers
/// are generously sized; appends soft-fail rather than fault.
pub fn appendParamMode(applied: *Buf, targets: *Buf, emitted_sign: *u8, sign: u8, letter: u8, param: []const u8) void {
    appendModeLetter(applied, emitted_sign, sign, letter);
    targets.appendByte(' ') catch return;
    targets.append(param) catch return;
}

/// Append a bare mode letter (`-l`, `-k *`) to the MODE echo, flipping the sign
/// prefix when the run direction changes.
pub fn appendModeLetter(applied: *Buf, emitted_sign: *u8, sign: u8, letter: u8) void {
    if (emitted_sign.* != sign) {
        applied.appendByte(sign) catch return;
        emitted_sign.* = sign;
    }
    applied.appendByte(letter) catch return;
}

pub fn modexDirectExtFlag(change: ircx_modex.ModeChange) ?chanmode_ext.ExtChannelFlag {
    const letter = change.letter orelse return null;
    const flag = chanmode_ext.nameToFlag(change.mode_name) orelse return null;
    if (letter == 'f') return flag;
    if (chanmode.specFromLetter(letter) == null) return flag;
    return null;
}

/// Apply channel NOFORMAT without turning a non-empty IRC message body into an
/// empty trailing parameter. Formatting-only bodies keep their original bytes.
pub fn stripFormattingPreserveNonEmpty(input: []const u8, out: []u8) []const u8 {
    const stripped = color_strip.stripFormattingWith(.{ .max_output_bytes = default_reply_bytes }, input, out) catch return input;
    if (input.len != 0 and stripped.len == 0) return input;
    return stripped;
}

pub fn formatMessage(
    out_storage: []u8,
    prefix: []const u8,
    command: []const u8,
    params: []const []const u8,
    trailing: ?[]const u8,
) ServerError![]const u8 {
    var out = Buf{ .storage = out_storage };
    try out.appendByte(':');
    try out.append(prefix);
    try out.appendByte(' ');
    try out.append(command);
    for (params) |param| {
        try out.appendByte(' ');
        try out.append(param);
    }
    if (trailing) |text| {
        try out.append(" :");
        try out.append(text);
    }
    try out.append("\r\n");
    return out.written();
}

/// Return the longest prefix within the byte budget without ending inside a
/// UTF-8 codepoint. Callers validate the whole text before this helper.
pub fn utf8PrefixWithin(text: []const u8, max_bytes: usize) []const u8 {
    var end = @min(text.len, max_bytes);
    while (end < text.len and end > 0 and (text[end] & 0xc0) == 0x80) : (end -= 1) {}
    return text[0..end];
}

/// RFC-ish nick validation: 1..64 bytes, no space/comma/'*'/'?'/'!'/'@'/'.' and
/// not a channel-name lead char; first char not a digit or '-'.
pub fn isValidNick(nick: []const u8) bool {
    if (nick.len == 0 or nick.len > 64 or nick[0] == '=') return false;
    if (ident_utf8.containsIdentifierSpoof(nick)) return false;
    if (nick[0] == '-' or (nick[0] >= '0' and nick[0] <= '9')) return false;
    for (nick) |ch| {
        switch (ch) {
            ' ', ',', '*', '?', '!', '@', '.', '#', '&', '+', '~' => return false,
            else => if (ch <= 32) return false,
        }
    }
    return true;
}

/// STATUSMSG prefix -> minimum member rank (founder 4 > owner 3 > op 2 > voice
/// 1). 0 means the char is not a status prefix.
pub fn statusPrefixRank(ch: u8) u8 {
    return switch (ch) {
        '!' => 4,
        '.' => 3,
        '@' => 2,
        '+' => 1,
        else => 0,
    };
}

pub fn statusRankPrefix(rank: u8) ?u8 {
    return switch (rank) {
        4 => '!',
        3 => '.',
        2 => '@',
        1 => '+',
        else => null,
    };
}

pub fn clientPrefixParts(nick: []const u8, user: []const u8, host: []const u8, storage: *ClientPrefixBuffer) []const u8 {
    var end: usize = 0;
    inline for (.{ nick, "!", user, "@", host }) |part| {
        @memcpy(storage[end..][0..part.len], part);
        end += part.len;
    }
    return storage[0..end];
}

pub fn clientPrefix(conn: *const ConnState, storage: *ClientPrefixBuffer) []const u8 {
    return clientPrefixParts(conn.session.displayName(), conn.session.username(), hostOf(conn), storage);
}

/// Emit a server-prefixed control line `:<server_name> <rest>\r\n` to a
/// connection (pre-disconnect ERROR lines, the revoke NOTICE, etc., which have
/// no other reply context). Uses the configured per-node server name.
pub fn emitServerLine(conn: *ConnState, comptime rest: []const u8) void {
    var buf: [256]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, ":{s} " ++ rest ++ "\r\n", .{protocol_inventory.currentServerName()}) catch return;
    appendToConn(conn, line) catch {};
}

/// Emit a keepalive `PING :<server_name>\r\n` from this node.
pub fn emitPing(conn: *ConnState) void {
    var buf: [128]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, "PING :{s}\r\n", .{protocol_inventory.currentServerName()}) catch return;
    appendToConn(conn, line) catch {};
}

/// True when `s` is non-empty and all ASCII digits (a count vs. category token
/// discriminator for EVENT REPLAY).
pub fn isAsciiDigits(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| if (c < '0' or c > '9') return false;
    return true;
}

/// Format a millisecond age as a compact relative string ("5s", "3m", "2h",
/// "4d") into `buf`. Negative ages (clock skew) render as "0s".
pub fn formatRelativeAge(buf: []u8, age_ms: i64) []const u8 {
    const secs: u64 = @intCast(@max(@as(i64, 0), @divTrunc(age_ms, 1000)));
    if (secs < 60) return std.fmt.bufPrint(buf, "{d}s", .{secs}) catch "?";
    if (secs < 3600) return std.fmt.bufPrint(buf, "{d}m", .{secs / 60}) catch "?";
    if (secs < 86400) return std.fmt.bufPrint(buf, "{d}h", .{secs / 3600}) catch "?";
    return std.fmt.bufPrint(buf, "{d}d", .{secs / 86400}) catch "?";
}

/// Resolve the trustworthy origin-server name for a peer-drained kill/event.
/// These frames are fanned DIRECTLY from origin to peer (single hop, never
/// forwarded — see drainOperEvents/drainKills), so the origin IS the
/// handshake-authenticated peer. Prefer that authenticated name over the wire
/// `claimed` field (spoofable by a compromised peer); a disagreement is logged
/// as a diagnostic but the authenticated name always wins. `link` is any peer
/// link (plain/secured/substrate) exposing `remoteName()`.
pub fn trustedOrigin(link: anytype, claimed: []const u8) []const u8 {
    const authed = link.remoteName();
    if (authed.len == 0) return claimed; // pre-handshake: nothing better to trust
    if (claimed.len != 0 and !std.mem.eql(u8, claimed, authed)) {
        var claimed_buf: [256]u8 = undefined;
        var authed_buf: [256]u8 = undefined;
        srvLog("s2s: event origin mismatch (claimed '{s}', authenticated peer '{s}'); using authenticated", .{
            diagnostics_mod.escapeBounded(claimed, 64, &claimed_buf),
            diagnostics_mod.escapeBounded(authed, 64, &authed_buf),
        });
    }
    return authed;
}

/// True if `s` contains a tab, LF, or CR — any of which would corrupt the
/// tab-separated, line-oriented grants file (loadGrants trims only line edges,
/// so an embedded CR would round-trip into the field otherwise).
pub fn hasSep(s: []const u8) bool {
    return std.mem.indexOfAny(u8, s, "\t\n\r") != null;
}

/// Atomically-ish write `bytes` to `path` (O_CREAT|O_TRUNC, 0600) via raw
/// syscalls. Best-effort: a failure is silently ignored (persistence is a
/// convenience, never a correctness dependency).
pub fn writeFileAbs(allocator: std.mem.Allocator, path: []const u8, bytes: []const u8) void {
    const zpath = allocator.dupeSentinel(u8, path, 0) catch return;
    defer allocator.free(zpath);
    if (comptime builtin.os.tag == .openbsd or builtin.os.tag == .windows) {
        const fd = os_runtime.openTruncateZ(zpath, 0o600) catch return;
        defer os_runtime.close(fd);
        var off: usize = 0;
        while (off < bytes.len) {
            const n = os_runtime.write(fd, bytes[off..]) catch |err| switch (err) {
                error.Interrupted => continue,
                else => return,
            };
            if (n == 0) return;
            off += n;
        }
        return;
    }
    const rc = linux.open(zpath, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    if (posix.errno(rc) != .SUCCESS) return;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    var off: usize = 0;
    while (off < bytes.len) {
        const w = linux.write(fd, bytes[off..].ptr, bytes.len - off);
        switch (posix.errno(w)) {
            .SUCCESS => {
                const n: usize = @intCast(w);
                if (n == 0) break;
                off += n;
            },
            .INTR => {},
            else => break,
        }
    }
}

/// Parse a dotted-quad IPv4 literal ("a.b.c.d") into 4 octets, or null if it is
/// not a well-formed IPv4 address.
pub fn parseIp4(s: []const u8) ?[4]u8 {
    var out: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, s, '.');
    var i: usize = 0;
    while (it.next()) |part| : (i += 1) {
        if (i >= 4) return null;
        out[i] = std.fmt.parseInt(u8, part, 10) catch return null;
    }
    return if (i == 4) out else null;
}

/// Build the extended-ban evaluation context for `conn`. `host_mask` is the full
/// nick!user@host prefix (so plain +b masks still glob against it); `chan_buf`
/// backs the client's current channel list (for `$c:` bans). The returned
/// context borrows `host_mask` and `chan_buf`, so both must outlive its use.
pub fn banContextFor(
    self: *LinuxServer,
    conn: *const ConnState,
    wid: world_model.ClientId,
    host_mask: []const u8,
    chan_buf: [][]const u8,
) world_model.World.BanContext {
    const nchan = self.world.channelsOf(wid, chan_buf);
    const country = self.metaValue(conn.session.displayName(), "country");
    return .{
        .account = conn.session.account(),
        .realname = conn.session.realname(),
        .host = host_mask,
        .cloak_context = self.cloakMatchContext(conn),
        .country = if (country.len == 0) null else country,
        .channels = chan_buf[0..nchan],
        .secure = conn.is_tls,
        // `$z:<fp>` certfp ban: the session stores the presented client cert's
        // SHA-256 fingerprint as the same lowercase hex an operator would paste
        // (rendered via certfp.computeHex). Null for a non-TLS / no-cert client,
        // which the matcher refuses to match against a patterned `$z`.
        .certfp = conn.session.tls_certfp,
        .is_oper = conn.session.isOper(),
        // `$o:<class>` oper-class ban: empty when not an oper / class unknown.
        .oper_class = conn.session.operClass(),
    };
}

pub const ChannelLineKind = enum { privmsg, notice, tagmsg, other };

pub fn channelLineKind(bytes: []const u8) ChannelLineKind {
    var index: usize = 0;
    if (index < bytes.len and bytes[index] == '@') {
        while (index < bytes.len and bytes[index] != ' ') index += 1;
        if (index < bytes.len and bytes[index] == ' ') index += 1;
    }
    if (index < bytes.len and bytes[index] == ':') {
        while (index < bytes.len and bytes[index] != ' ') index += 1;
        if (index < bytes.len and bytes[index] == ' ') index += 1;
    }
    const rest = bytes[index..];
    if (commandTokenIs(rest, "PRIVMSG")) return .privmsg;
    if (commandTokenIs(rest, "NOTICE")) return .notice;
    if (commandTokenIs(rest, "TAGMSG")) return .tagmsg;
    return .other;
}

pub fn commandTokenIs(rest: []const u8, word: []const u8) bool {
    if (rest.len < word.len) return false;
    if (!std.ascii.eqlIgnoreCase(rest[0..word.len], word)) return false;
    if (rest.len == word.len) return true;
    const next = rest[word.len];
    return next == ' ' or next == '\r' or next == '\n';
}

/// Channel +c rejects these IRC formatting bytes, including hex colour.
pub fn containsIrcFormatting(text: []const u8) bool {
    for (text) |byte| {
        switch (byte) {
            0x02, 0x03, 0x04, 0x0f, 0x11, 0x16, 0x1d, 0x1e, 0x1f => return true,
            else => {},
        }
    }
    return false;
}

/// Rewrite every connectable DCC offer before origin signing. Replace only
/// the address span, preserving filenames, passive offers, other CTCPs, and
/// surrounding text. A rewrite that cannot fit must fail closed, not relay the
/// original spoofed address or an incomplete prefix of a multi-offer message.
pub fn rewriteDccOfferToSender(conn: *const ConnState, text: []const u8, out: []u8) error{OutputTooSmall}!?[]const u8 {
    const ctcp = @import("../../proto/ctcp.zig");
    const sender = conn.peer_addr orelse return null;
    var ip_buf: [64]u8 = undefined;
    const ip = LinuxServer.addrText(sender, &ip_buf) orelse return null;
    var addr_buf: [80]u8 = undefined;
    const address = if (sender == .ipv6)
        std.fmt.bufPrint(&addr_buf, "[{s}]", .{ip}) catch return error.OutputTooSmall
    else
        ip;
    var iterator = ctcp.iterator(.privmsg, text);
    var copied: usize = 0;
    var used: usize = 0;
    var changed = false;
    while (iterator.cursor < text.len) {
        const previous = iterator.cursor;
        const view = (iterator.next() catch {
            // A malformed complete segment cannot hide a later valid offer.
            // An unterminated segment has no next boundary to resume at.
            if (iterator.cursor <= previous) break;
            continue;
        }) orelse break;
        if (view.id != .dcc) continue;
        const offer = ctcp.parseDccView(view) catch continue;
        if ((offer.kind != .send and offer.kind != .chat) or offer.passive) continue;
        const advertised = offer.address orelse continue;
        const already_sender = switch (advertised) {
            .ipv4 => |octets| sender == .ipv4 and std.mem.eql(u8, &octets, &sender.ipv4),
            .ipv4_u32 => |value| sender == .ipv4 and value == std.mem.readInt(u32, &sender.ipv4, .big),
            .ipv6 => |literal| sender == .ipv6 and std.ascii.eqlIgnoreCase(literal, ip),
            .host => false,
        };
        if (already_sender) continue;
        const args = view.argOrEmpty();
        var start: usize = if (offer.kind == .send) blk: {
            const filename = offer.filename orelse continue;
            break :blk @intFromPtr(filename.ptr) - @intFromPtr(text.ptr) + filename.len + @intFromBool(offer.filename_quoted);
        } else blk: {
            var words = std.mem.tokenizeScalar(u8, args, ' ');
            _ = words.next(); // CHAT
            _ = words.next(); // chat protocol
            const token = words.next() orelse continue;
            break :blk @intFromPtr(token.ptr) - @intFromPtr(text.ptr);
        };
        while (start < text.len and text[start] == ' ') : (start += 1) {}
        var end = start;
        while (end < text.len and text[end] != ' ' and text[end] != ctcp.delimiter) : (end += 1) {}
        const prefix = text[copied..start];
        if (prefix.len > out.len - used) return error.OutputTooSmall;
        @memcpy(out[used..][0..prefix.len], prefix);
        used += prefix.len;
        if (address.len > out.len - used) return error.OutputTooSmall;
        @memcpy(out[used..][0..address.len], address);
        used += address.len;
        copied = end;
        changed = true;
    }
    if (!changed) return null;
    const suffix = text[copied..];
    if (suffix.len > out.len - used) return error.OutputTooSmall;
    @memcpy(out[used..][0..suffix.len], suffix);
    return out[0 .. used + suffix.len];
}

pub fn isBlockableCtcp(text: []const u8) bool {
    const ctcp = @import("../../proto/ctcp.zig");
    var cursor: usize = 0;
    while (std.mem.indexOfScalarPos(u8, text, cursor, ctcp.delimiter)) |start| {
        const end = std.mem.indexOfScalarPos(u8, text, start + 1, ctcp.delimiter) orelse return false;
        const view = (ctcp.parseFirst(.privmsg, text[start .. end + 1]) catch return true) orelse return true;
        if (view.id != .action) return true;
        cursor = end + 1;
    }
    return false;
}

/// Compose the RPL_WHOISSPECIAL geo/ASN phrase from the resolved parts:
/// `is connecting from <city>, <region>, <country> | AS<asn> <org>`. Omits any
/// missing piece; returns null when neither a location nor an ASN resolved.
pub fn buildGeoWhois(
    buf: []u8,
    city: ?[]const u8,
    region: ?[]const u8,
    country: ?[]const u8,
    asn: ?u32,
    asn_org: ?[]const u8,
) ?[]const u8 {
    const Appender = struct {
        buf: []u8,
        w: usize = 0,
        fn put(self: *@This(), s: []const u8) void {
            const n = @min(s.len, self.buf.len - self.w);
            @memcpy(self.buf[self.w..][0..n], s[0..n]);
            self.w += n;
        }
    };
    const ne = struct {
        fn f(o: ?[]const u8) []const u8 {
            return o orelse "";
        }
    }.f;
    const parts = [_][]const u8{ ne(city), ne(region), ne(country) };
    var has_loc = false;
    for (parts) |p| {
        if (p.len != 0) has_loc = true;
    }
    if (!has_loc and asn == null) return null;

    var a = Appender{ .buf = buf };
    a.put("is connecting from ");
    if (has_loc) {
        var sep = false;
        for (parts) |p| {
            if (p.len == 0) continue;
            if (sep) a.put(", ");
            a.put(p);
            sep = true;
        }
    } else {
        a.put("an unknown location");
    }
    if (asn) |n| {
        a.put(" | AS");
        var nb: [12]u8 = undefined;
        a.put(std.fmt.bufPrint(&nb, "{d}", .{n}) catch "?");
        const org = ne(asn_org);
        if (org.len != 0) {
            a.put(" ");
            a.put(org);
        }
    }
    return buf[0..a.w];
}

/// The host to show for `conn`: its visible (cloaked/vhost) host, falling back
/// to the placeholder when no peer address was captured (e.g. AF_UNIX tests).
pub fn hostOf(conn: *const ConnState) []const u8 {
    const h = conn.session.host();
    return if (h.len == 0) default_host else h;
}

pub fn buildOperBindingsFromConfig(allocator: std.mem.Allocator, parsed: config_format.Config) std.mem.Allocator.Error![]oper_mod.OperBinding {
    var groups = og_mod.Registry.init();
    defer groups.deinit(allocator);
    for (parsed.oper_groups) |g| {
        var pbuf: [32]oper_mod.Privilege = undefined;
        var pn: usize = 0;
        for (g.privileges) |ps| {
            if (std.meta.stringToEnum(oper_mod.Privilege, ps)) |p| {
                if (pn < pbuf.len) {
                    pbuf[pn] = p;
                    pn += 1;
                }
            }
        }
        groups.add(allocator, g.name, oper_mod.OperPrivileges.initMany(pbuf[0..pn]), if (g.inherits.len > 0) g.inherits else null) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => continue,
        };
    }

    var bindings: std.ArrayList(oper_mod.OperBinding) = .empty;
    errdefer bindings.deinit(allocator);
    for (parsed.opers) |o| {
        if (o.class.len == 0 or groups.get(o.class) == null) {
            srvLog("onyx-server: skipping oper binding for account '{s}': unknown or empty class\n", .{o.account});
            continue;
        }
        const privileges = groups.effectivePrivileges(o.class);
        if (privileges.count() == 0) {
            srvLog("onyx-server: skipping oper binding for account '{s}': class '{s}' has no privileges\n", .{ o.account, o.class });
            continue;
        }
        try bindings.append(allocator, .{
            .account_name = o.account,
            .class_name = o.class,
            .privileges = privileges,
            .title = o.title,
        });
    }
    return bindings.toOwnedSlice(allocator);
}
