// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Socket, address, listener-inheritance, and dial-plan helpers extracted from
//! `src/daemon/server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");

const builtin = server_mod.builtin;
const posix = server_mod.posix;
const linux = server_mod.linux;
const LinuxServer = server_mod.LinuxServer;
const Config = server_mod.Config;
const ListenerKind = server_mod.ListenerKind;
const ListenerFamily = server_mod.ListenerFamily;
const RingFdToken = server_mod.RingFdToken;
const ServerError = server_mod.ServerError;
const MeshDial = server_mod.MeshDial;
const os_runtime = server_mod.os_runtime;
const io_backend = server_mod.io_backend;
const reuseport = server_mod.reuseport;
const kernel_linux = server_mod.kernel_linux;
const http_fetch = server_mod.http_fetch;
const windows_ipv6_scope = server_mod.windows_ipv6_scope;
const client_socket_policy = server_mod.client_socket_policy;
const closeFd = server_mod.closeFd;

/// True for an IPv4-mapped IPv6 address (::ffff:a.b.c.d) — the form a dual-stack
/// AF_INET6 listener reports for an IPv4 peer.
pub fn isV4Mapped(address: [16]u8) bool {
    return std.mem.eql(u8, address[0..10], &(@as([10]u8, @splat(0)))) and address[10] == 0xff and address[11] == 0xff;
}

/// Format raw IPv6 bytes as eight colon-separated hex groups (matching the
/// cloak module's IPv6 rendering style).
pub fn formatIp6(out: []u8, address: [16]u8) ![]const u8 {
    var groups: [8]u16 = undefined;
    for (&groups, 0..) |*g, i| g.* = std.mem.readInt(u16, address[i * 2 ..][0..2], .big);
    return std.fmt.bufPrint(out, "{x}:{x}:{x}:{x}:{x}:{x}:{x}:{x}", .{
        groups[0], groups[1], groups[2], groups[3],
        groups[4], groups[5], groups[6], groups[7],
    });
}

pub fn wildcardListenerHost(host: []const u8) bool {
    return host.len == 0 or std.mem.eql(u8, host, "0.0.0.0") or std.mem.eql(u8, host, "::");
}

pub fn primaryListenerHost(host: []const u8) []const u8 {
    return if (builtin.os.tag == .openbsd and wildcardListenerHost(host)) "0.0.0.0" else host;
}

pub fn nativeManifestListener(config: Config, shard: u12, kind: ListenerKind, companion: bool) ?linux.fd_t {
    if (comptime builtin.os.tag != .openbsd and builtin.os.tag != .windows) return null;
    if (builtin.os.tag == .windows and companion) return null;
    const family: ListenerFamily = if (builtin.os.tag == .windows or companion or std.mem.indexOfScalar(u8, primaryListenerHost(config.host), ':') != null) .ipv6 else .ipv4;
    for (config.native_listener_manifest) |row| {
        if (row.shard == shard and row.kind == kind and row.family == family) return row.fd;
    }
    return null;
}

pub fn adoptNativeListener(config: Config, fd: linux.fd_t) !linux.fd_t {
    if (comptime builtin.os.tag == .windows) {
        _ = try io_backend.observeWindowsListeningTcpSocket(fd);
        if (config.native_arena_bytes != null) {
            const barrier = config.native_adopt_barrier orelse return error.InvalidInheritedListener;
            const claim = barrier.claimInertListenerSocket orelse return error.InvalidInheritedListener;
            claim(barrier.ctx, fd) catch return error.InvalidInheritedListener;
        }
        return fd;
    }
    try os_runtime.setCloexec(fd, true);
    try os_runtime.setNonblocking(fd);
    return fd;
}

pub fn nativeListenerEnabled(config: Config, shard: u12, kind: ListenerKind) bool {
    if (builtin.os.tag == .windows and shard != 0) return false;
    return switch (kind) {
        .plain => true,
        .s2s => config.s2s_port != 0 and shard == 0,
        .tls => LinuxServer.certReady(config),
        .ws => config.ws_enabled and (LinuxServer.certReady(config) or config.ws_allow_plain),
    };
}

pub fn nativeListenerPort(config: Config, kind: ListenerKind) u16 {
    return switch (kind) {
        .plain => config.port,
        .s2s => config.s2s_port,
        .tls => config.tls_port,
        .ws => config.ws_port,
    };
}

pub fn validateNativeInheritedListenerClaims(config: Config) !void {
    if (comptime builtin.os.tag != .openbsd and builtin.os.tag != .windows) return;
    const rows = config.native_listener_manifest;
    if (config.native_arena_bytes != null or config.native_adopt_barrier != null) {
        if (config.native_arena_bytes == null or config.native_adopt_barrier == null or rows.len == 0 or
            config.resume_arena_fd != null) return error.InvalidInheritedListener;
    }
    if (rows.len != 0) {
        if (config.inherited_listener_fd != null or config.inherited_listener_fds.len != 0 or
            config.inherited_listener_companion_fds.len != 0) return error.InvalidInheritedListener;
        const shards = LinuxServer.clampShards(config);
        const wildcard = wildcardListenerHost(config.host);
        const primary_family: ListenerFamily = if (builtin.os.tag == .windows or std.mem.indexOfScalar(u8, primaryListenerHost(config.host), ':') != null) .ipv6 else .ipv4;
        var expected: usize = 0;
        for (0..shards) |shard| {
            for (std.enums.values(ListenerKind)) |kind| {
                if (nativeListenerEnabled(config, @intCast(shard), kind)) expected += if (wildcard and builtin.os.tag == .openbsd) @as(usize, 2) else 1;
            }
        }
        if (rows.len != expected) return error.InvalidInheritedListener;
        for (rows, 0..) |row, i| {
            if (row.shard >= shards or row.fd < 0 or !nativeListenerEnabled(config, row.shard, row.kind) or
                (!wildcard and row.family != primary_family)) return error.InvalidInheritedListener;
            for (rows[0..i]) |prior| {
                if (prior.fd == row.fd or (prior.shard == row.shard and prior.kind == row.kind and prior.family == row.family))
                    return error.InvalidInheritedListener;
                // A port0 configuration still carries one exact selected port
                // for every shard/family of this role.
                if (prior.kind == row.kind and (try socketPort(prior.fd)) != (try socketPort(row.fd)))
                    return error.InvalidInheritedListener;
            }
            const host = if (wildcard) (if (row.family == .ipv4) "0.0.0.0" else "::") else config.host;
            try validateNativeListenerAddress(row.fd, host, nativeListenerPort(config, row.kind));
            for (config.inherited_state_fds) |fd| if (fd == row.fd) return error.InvalidInheritedListener;
            if (config.resume_arena_fd) |fd| if (fd == row.fd) return error.InvalidInheritedListener;
        }
        // Complete cardinality plus unique valid keys proves every required
        // role/shard/family is present; init may never fall back to binding.
        return;
    }
    var singular: [1]linux.fd_t = undefined;
    const primary = if (config.inherited_listener_fds.len != 0)
        config.inherited_listener_fds
    else if (config.inherited_listener_fd) |fd| blk: {
        singular[0] = fd;
        break :blk singular[0..];
    } else &.{};
    const companions = config.inherited_listener_companion_fds;
    if (wildcardListenerHost(config.host)) {
        if (primary.len != companions.len) return error.InvalidInheritedListener;
    } else if (companions.len != 0) return error.InvalidInheritedListener;
    if (config.inherited_listener_fds.len != 0) {
        if (config.inherited_listener_fd) |fd| {
            if (fd != config.inherited_listener_fds[0]) return error.InvalidInheritedListener;
        }
    }
    for (primary, 0..) |fd, i| {
        if (fd < 0) return error.InvalidInheritedListener;
        for (primary[0..i]) |prior| if (fd == prior) return error.InvalidInheritedListener;
    }
    for (companions, 0..) |fd, i| {
        if (fd < 0) return error.InvalidInheritedListener;
        for (primary) |prior| if (fd == prior) return error.InvalidInheritedListener;
        for (companions[0..i]) |prior| if (fd == prior) return error.InvalidInheritedListener;
    }
}

pub fn validateNativeListenerAddress(fd: linux.fd_t, host: []const u8, port: u16) !void {
    if (comptime builtin.os.tag == .windows) {
        const observed = io_backend.observeWindowsListeningTcpSocket(fd) catch return error.InvalidInheritedListener;
        const expected = sockaddrIn6(host, port) catch return error.InvalidInheritedListener;
        if (!windowsNativeListenerAddressMatches(observed, expected, port))
            return error.InvalidInheritedListener;
        return;
    }
    if (comptime builtin.os.tag != .openbsd) return;
    if (!os_runtime.fdValid(fd) or (os_runtime.socketType(fd) catch return error.InvalidInheritedListener) != posix.SOCK.STREAM)
        return error.InvalidInheritedListener;
    var listening: i32 = 0;
    var option_len: posix.socklen_t = @sizeOf(i32);
    const option_rc = posix.system.getsockopt(fd, posix.SOL.SOCKET, posix.SO.ACCEPTCONN, @ptrCast(&listening), &option_len);
    if (posix.errno(option_rc) != .SUCCESS or option_len != @sizeOf(i32) or listening == 0)
        return error.InvalidInheritedListener;
    var address: posix.sockaddr.storage = undefined;
    var address_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    if (posix.errno(posix.system.getsockname(fd, @ptrCast(&address), &address_len)) != .SUCCESS)
        return error.InvalidInheritedListener;
    if (std.mem.indexOfScalar(u8, host, ':') != null) {
        if (address.family != posix.AF.INET6 or address_len < @sizeOf(posix.sockaddr.in6)) return error.InvalidInheritedListener;
        const actual: *const posix.sockaddr.in6 = @ptrCast(@alignCast(&address));
        const expected = try std.Io.net.Ip6Address.parse(host, port);
        if (!std.mem.eql(u8, &actual.addr, &expected.bytes) or
            actual.scope_id != expected.interface.index or (port != 0 and actual.port != std.mem.nativeToBig(u16, port)))
            return error.InvalidInheritedListener;
    } else {
        if (address.family != posix.AF.INET or address_len < @sizeOf(posix.sockaddr.in)) return error.InvalidInheritedListener;
        const actual: *const posix.sockaddr.in = @ptrCast(@alignCast(&address));
        const expected = try std.Io.net.Ip4Address.parse(host, port);
        if (actual.addr != @as(u32, @bitCast(expected.bytes)) or
            (port != 0 and actual.port != std.mem.nativeToBig(u16, port))) return error.InvalidInheritedListener;
    }
}

pub fn windowsNativeListenerAddressMatches(
    observed: io_backend.WindowsListenerObservation,
    expected: posix.sockaddr.in6,
    requested_port: u16,
) bool {
    const actual = switch (observed.local.address) {
        .ipv6 => |bytes| bytes,
        .ipv4 => return false,
    };
    return std.mem.eql(u8, &actual, &expected.addr) and
        observed.scope_id == expected.scope_id and
        (requested_port == 0 or observed.local.port == requested_port);
}

pub fn stageListenerCompanion(
    host: []const u8,
    requested_port: u16,
    primary: linux.fd_t,
    backlog: u31,
    reuse_port: bool,
    inherited_primary: ?linux.fd_t,
    inherited_companion: ?linux.fd_t,
) !linux.fd_t {
    if (comptime builtin.os.tag != .openbsd) return -1;
    try validateNativeListenerAddress(primary, primaryListenerHost(host), requested_port);
    if (!wildcardListenerHost(host)) {
        if (inherited_companion != null) return error.InvalidInheritedListener;
        return -1;
    }
    if (inherited_primary != null and inherited_companion == null) return error.InvalidInheritedListener;
    if (inherited_companion == primary) return error.InvalidInheritedListener;
    const port = try socketPort(primary);
    const companion = inherited_companion orelse try reuseport.createOpenBsdListener("::", port, backlog, reuse_port);
    errdefer closeFd(companion);
    try validateNativeListenerAddress(companion, "::", port);
    try os_runtime.setCloexec(companion, true);
    try os_runtime.setNonblocking(companion);
    return companion;
}

pub fn createListener(host: []const u8, port: u16, backlog: u31) ServerError!linux.fd_t {
    if (comptime builtin.os.tag == .openbsd) return reuseport.createOpenBsdListener(host, port, backlog, false);
    if (comptime builtin.os.tag == .windows)
        return reuseport.createWindowsListener(host, port, backlog) catch return error.SocketUnavailable;
    // Dual-stack: a single AF_INET6 socket accepts both IPv6 and IPv4 peers (the
    // latter as IPv4-mapped ::ffff:a.b.c.d, normalized in captureClientHost).
    // V6ONLY is disabled explicitly so this never depends on the host's
    // net.ipv6.bindv6only sysctl. Used by the S2S listener and the single-shard
    // TLS/WS listeners; the SO_REUSEPORT client listeners live in reuseport.zig.
    const fd = try socketTcp6();
    errdefer closeFd(fd);

    var yes: u32 = 1;
    try setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, std.mem.asBytes(&yes));
    var v6only: u32 = 0;
    try setsockopt(fd, linux.IPPROTO.IPV6, linux.IPV6.V6ONLY, std.mem.asBytes(&v6only));

    var addr = try sockaddrIn6(host, port);
    try bindSocket6(fd, &addr);
    try kernel_linux.applyListenerOptions(fd);
    try listenSocket(fd, backlog);
    return fd;
}

/// One parsed `[mesh].connect` peer spec. Slices borrow the input spec.
pub const HostPort = struct { host: []const u8, port: u16 };

/// Split a "host:port" peer spec. IPv6 hosts may be bracketed ("[::1]:6900");
/// an unbracketed spec splits on the LAST colon so "::1:6900" also resolves to
/// host "::1". Returns null for an empty host, a missing port separator, or a
/// port outside 1..65535.
pub fn parseHostPort(spec: []const u8) ?HostPort {
    if (spec.len == 0) return null;
    var host: []const u8 = undefined;
    var port_text: []const u8 = undefined;
    if (spec[0] == '[') {
        const close = std.mem.indexOfScalar(u8, spec, ']') orelse return null;
        if (close < 2) return null; // "[]" — empty host
        if (close + 1 >= spec.len or spec[close + 1] != ':') return null;
        host = spec[1..close];
        port_text = spec[close + 2 ..];
    } else {
        const colon = std.mem.lastIndexOfScalar(u8, spec, ':') orelse return null;
        if (colon == 0) return null;
        host = spec[0..colon];
        port_text = spec[colon + 1 ..];
    }
    const port = std.fmt.parseInt(u16, port_text, 10) catch return null;
    if (port == 0) return null;
    return .{ .host = host, .port = port };
}

pub fn sameSockaddrIn(a: posix.sockaddr.in6, b: posix.sockaddr.in6) bool {
    return a.family == b.family and std.mem.eql(u8, &a.addr, &b.addr) and
        a.port == b.port and a.scope_id == b.scope_id;
}

pub fn sockaddrIn(host: []const u8, port: u16) ServerError!posix.sockaddr.in {
    const parsed = std.Io.net.Ip4Address.parse(host, port) catch return error.InvalidAddress;
    return .{
        .port = std.mem.nativeToBig(u16, parsed.port),
        .addr = @bitCast(parsed.bytes),
    };
}

pub fn meshDialTracks(dial: MeshDial, token: RingFdToken) bool {
    if (dial.token) |tok| if (tok.slot == token.slot and tok.gen == token.gen) return true;
    if (dial.alt_token) |tok| if (tok.slot == token.slot and tok.gen == token.gen) return true;
    return false;
}

pub fn saturatingAddI64(now: i64, delay: i64) i64 {
    if (delay > 0 and now > std.math.maxInt(i64) - delay) return std.math.maxInt(i64);
    return now + delay;
}

pub const DialPlan = struct {
    primary: posix.sockaddr.in6,
    alt: ?posix.sockaddr.in6 = null,
};

/// One AAAA and one A, with IPv6 first when both exist. Neither answer is null.
/// A missing family leaves `alt` empty so a v4-only or v6-only peer is dialed
/// on that family alone.
pub fn dialPlanFromAnswers(v6: ?[16]u8, v4: ?[4]u8, port: u16) ?DialPlan {
    if (v6) |bytes| {
        const primary = sockaddrIn6FromV6(.{
            .bytes = bytes,
            .port = port,
            .interface = .{ .index = 0 },
        }, port);
        const alt = if (v4) |octets| sockaddrIn6FromV4(octets, port) else null;
        return .{ .primary = primary, .alt = alt };
    }
    if (v4) |octets| return .{ .primary = sockaddrIn6FromV4(octets, port) };
    return null;
}

pub fn dialPlanForHost(host: []const u8, port: u16, timeout_ms: u31) ServerError!DialPlan {
    if (sockaddrIn6(host, port)) |addr| {
        return .{ .primary = addr };
    } else |err| {
        if (std.mem.indexOfScalar(u8, host, '%') != null) return err;
    }
    const families = http_fetch.resolveHostFamilies(host, timeout_ms) catch return error.InvalidAddress;
    return dialPlanFromAnswers(families.v6, families.v4, port) orelse error.InvalidAddress;
}

/// Resolve one address for oper `CONNECT` and other single-target callers.
/// Literals parse directly (IPv4 as IPv4-mapped ::ffff:a.b.c.d). A hostname
/// still prefers A, then AAAA: this path has no second socket to race, so a
/// broken AAAA must not hide a working A. Auto-dial uses `dialPlanForHost`.
/// Linux dials both through AF_INET6; OpenBSD translates the canonical mapped
/// address and selects a native AF_INET socket for IPv4.
pub fn sockaddrForHost(host: []const u8, port: u16, timeout_ms: u31) ServerError!posix.sockaddr.in6 {
    if (sockaddrIn6(host, port)) |addr| return addr else |err| {
        // A zone marker is a literal-only form. Reject malformed scope here
        // instead of treating it as a hostname and waiting on DNS.
        if (std.mem.indexOfScalar(u8, host, '%') != null) return err;
    }
    if (http_fetch.resolveHostA(host, port, timeout_ms)) |resolved| {
        switch (resolved) {
            .ip4 => |a4| return sockaddrIn6FromV4(a4.bytes, port),
            .ip6 => |a6| return sockaddrIn6FromV6(a6, port),
        }
    } else |_| {}
    const resolved6 = http_fetch.resolveHostAAAA(host, port, timeout_ms) catch return error.InvalidAddress;
    switch (resolved6) {
        .ip4 => |a4| return sockaddrIn6FromV4(a4.bytes, port),
        .ip6 => |a6| return sockaddrIn6FromV6(a6, port),
    }
}

pub fn sockaddrIn6FromV6(addr: std.Io.net.Ip6Address, port: u16) posix.sockaddr.in6 {
    return .{ .port = std.mem.nativeToBig(u16, port), .flowinfo = 0, .addr = addr.bytes, .scope_id = addr.interface.index };
}

pub fn sockaddrIn6FromV4(addr4: [4]u8, port: u16) posix.sockaddr.in6 {
    var a: [16]u8 = @splat(0);
    a[10] = 0xff;
    a[11] = 0xff;
    @memcpy(a[12..16], &addr4);
    return .{ .port = std.mem.nativeToBig(u16, port), .flowinfo = 0, .addr = a, .scope_id = 0 };
}

pub fn numericIpv6Scope(text: []const u8) ServerError!u32 {
    if (text.len == 0 or text.len > 10) return error.InvalidAddress;
    for (text) |digit| if (digit < '0' or digit > '9') return error.InvalidAddress;
    const index = std.fmt.parseInt(u32, text, 10) catch return error.InvalidAddress;
    if (index == 0) return error.InvalidAddress;
    return index;
}

pub const socket_system = if (builtin.os.tag == .openbsd) posix.system else linux;

pub fn socketTcp() ServerError!linux.fd_t {
    if (comptime builtin.os.tag == .windows)
        return io_backend.openWindowsTcpSocket(posix.AF.INET) catch return error.SocketUnavailable;
    // Winsock has no CLOEXEC flag.
    const flags = posix.SOCK.STREAM |
        (if (comptime builtin.os.tag == .windows) 0 else posix.SOCK.CLOEXEC) |
        (if (builtin.os.tag == .openbsd) posix.SOCK.NONBLOCK else 0);
    const rc = socket_system.socket(posix.AF.INET, flags, posix.IPPROTO.TCP);
    switch (posix.errno(rc)) {
        .SUCCESS => return @intCast(rc),
        .ACCES, .PERM => return error.PermissionDenied,
        .MFILE, .NFILE, .NOBUFS, .NOMEM => return error.SocketUnavailable,
        else => return error.Unexpected,
    }
}

pub fn socketTcp6() ServerError!linux.fd_t {
    if (comptime builtin.os.tag == .windows)
        return io_backend.openWindowsTcpSocket(posix.AF.INET6) catch return error.SocketUnavailable;
    // Winsock has no CLOEXEC flag.
    const flags = posix.SOCK.STREAM |
        (if (comptime builtin.os.tag == .windows) 0 else posix.SOCK.CLOEXEC) |
        (if (builtin.os.tag == .openbsd) posix.SOCK.NONBLOCK else 0);
    const rc = socket_system.socket(posix.AF.INET6, flags, posix.IPPROTO.TCP);
    switch (posix.errno(rc)) {
        .SUCCESS => return @intCast(rc),
        .ACCES, .PERM => return error.PermissionDenied,
        .MFILE, .NFILE, .NOBUFS, .NOMEM => return error.SocketUnavailable,
        else => return error.Unexpected,
    }
}

pub fn bindSocket(fd: linux.fd_t, addr: *const posix.sockaddr.in) ServerError!void {
    const ptr: *const posix.sockaddr = @ptrCast(addr);
    if (comptime builtin.os.tag == .windows)
        return io_backend.bindWindowsSocket(fd, ptr, @sizeOf(posix.sockaddr.in)) catch return error.Unexpected;
    const rc = socket_system.bind(fd, ptr, @sizeOf(posix.sockaddr.in));
    switch (posix.errno(rc)) {
        .SUCCESS => return,
        .ACCES, .PERM => return error.PermissionDenied,
        .ADDRINUSE => return error.AddressInUse,
        else => return error.Unexpected,
    }
}

/// Build a dual-stack IPv6 bind address. A wildcard host ("0.0.0.0", "::", or
/// empty) binds in6addr_any; an IPv6 literal binds directly; an IPv4 literal
/// binds as its IPv4-mapped form (::ffff:a.b.c.d). Anything else is rejected.
pub fn sockaddrIn6(host: []const u8, port: u16) ServerError!posix.sockaddr.in6 {
    var addr: [16]u8 = @splat(0); // in6addr_any (dual-stack wildcard)
    var scope_id: u32 = 0;
    if (host.len != 0 and !std.mem.eql(u8, host, "0.0.0.0") and !std.mem.eql(u8, host, "::")) {
        if (std.mem.indexOfScalar(u8, host, '%')) |percent| {
            const a6 = if (comptime builtin.os.tag == .windows)
                windows_ipv6_scope.parseLiteral(host, port) catch return error.InvalidAddress
            else
                std.Io.net.Ip6Address.parse(host[0..percent], port) catch return error.InvalidAddress;
            addr = a6.bytes;
            scope_id = if (comptime builtin.os.tag == .windows) a6.interface.index else try numericIpv6Scope(host[percent + 1 ..]);
        } else if (std.Io.net.Ip6Address.parse(host, port)) |a6| {
            addr = a6.bytes;
            scope_id = a6.interface.index;
        } else |_| {
            const a4 = std.Io.net.Ip4Address.parse(host, port) catch return error.InvalidAddress;
            addr = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff } ++ a4.bytes;
        }
    }
    return .{
        .port = std.mem.nativeToBig(u16, port),
        .flowinfo = 0,
        .addr = addr,
        .scope_id = scope_id,
    };
}

pub fn bindSocket6(fd: linux.fd_t, addr: *const posix.sockaddr.in6) ServerError!void {
    const ptr: *const posix.sockaddr = @ptrCast(addr);
    if (comptime builtin.os.tag == .windows)
        return io_backend.bindWindowsSocket(fd, ptr, @sizeOf(posix.sockaddr.in6)) catch return error.Unexpected;
    const rc = socket_system.bind(fd, ptr, @sizeOf(posix.sockaddr.in6));
    switch (posix.errno(rc)) {
        .SUCCESS => return,
        .ACCES, .PERM => return error.PermissionDenied,
        .ADDRINUSE => return error.AddressInUse,
        else => return error.Unexpected,
    }
}

pub fn listenSocket(fd: linux.fd_t, backlog: u31) ServerError!void {
    if (comptime builtin.os.tag == .windows)
        return io_backend.listenWindowsSocket(fd, backlog) catch return error.Unexpected;
    const rc = socket_system.listen(fd, @intCast(backlog));
    switch (posix.errno(rc)) {
        .SUCCESS => return,
        .ADDRINUSE => return error.AddressInUse,
        .ACCES, .PERM => return error.PermissionDenied,
        else => return error.Unexpected,
    }
}

pub fn setsockopt(fd: linux.fd_t, level: i32, optname: u32, opt: []const u8) ServerError!void {
    if (comptime builtin.os.tag == .windows)
        return io_backend.setWindowsSocketOption(fd, level, @intCast(optname), opt) catch return error.Unexpected;
    const rc = socket_system.setsockopt(fd, level, @intCast(optname), opt.ptr, @intCast(opt.len));
    switch (posix.errno(rc)) {
        .SUCCESS => return,
        .ACCES, .PERM => return error.PermissionDenied,
        else => return error.Unexpected,
    }
}

/// Enable TCP keepalive and NODELAY on accepted clients and outbound mesh
/// sockets. Linux shares its idle/probe timings with the listener-inherited
/// TCP_USER_TIMEOUT budget so that budget covers the configured probe window.
/// Windows keeps its 30s idle, 3s interval and OS-controlled probe count.
/// Responsive kernels answer probes without application traffic; a stalled
/// path can still expire. Socket-option failures remain non-fatal, with the
/// application PING timeout as a separate backstop.
pub fn applyClientKeepalive(fd: linux.fd_t) void {
    const on: u32 = 1;
    const idle = client_socket_policy.keepalive_idle_seconds;
    const intvl = client_socket_policy.keepalive_interval_seconds;
    const cnt = client_socket_policy.keepalive_probes;
    setsockopt(fd, posix.SOL.SOCKET, posix.SO.KEEPALIVE, std.mem.asBytes(&on)) catch {};
    if (builtin.os.tag == .linux) {
        setsockopt(fd, linux.IPPROTO.TCP, linux.TCP.KEEPIDLE, std.mem.asBytes(&idle)) catch {};
        setsockopt(fd, linux.IPPROTO.TCP, linux.TCP.KEEPINTVL, std.mem.asBytes(&intvl)) catch {};
        setsockopt(fd, linux.IPPROTO.TCP, linux.TCP.KEEPCNT, std.mem.asBytes(&cnt)) catch {};
    } else if (builtin.os.tag == .windows) {
        io_backend.setWindowsTcpKeepalive(fd, true, 30_000, 3_000) catch {
            // Keep the default-timing SO_KEEPALIVE backstop if the IOCTL fails.
            setsockopt(fd, posix.SOL.SOCKET, posix.SO.KEEPALIVE, std.mem.asBytes(&on)) catch {};
        };
    }
    io_backend.setTcpNoDelay(fd);
}

/// Opt this socket into zero-copy send. io_uring still posts the buffer
/// notification itself. A kernel that rejects the option leaves the caller
/// on the copy path.
pub fn enableSendZerocopy(fd: linux.fd_t) bool {
    if (comptime builtin.os.tag != .linux) return false;
    const enable: u32 = 1;
    return posix.errno(linux.setsockopt(fd, posix.SOL.SOCKET, linux.SO.ZEROCOPY, std.mem.asBytes(&enable), @sizeOf(u32))) == .SUCCESS;
}

pub fn socketPort(fd: linux.fd_t) ServerError!u16 {
    if (comptime builtin.os.tag == .windows)
        return io_backend.socketPort(fd) catch return error.Unexpected;
    var storage: posix.sockaddr.storage = undefined;
    var len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    const rc = socket_system.getsockname(fd, @ptrCast(&storage), &len);
    switch (posix.errno(rc)) {
        .SUCCESS => {},
        else => return error.Unexpected,
    }
    if (storage.family == posix.AF.INET and len >= @sizeOf(posix.sockaddr.in)) {
        const addr: *const posix.sockaddr.in = @ptrCast(@alignCast(&storage));
        return std.mem.bigToNative(u16, addr.port);
    }
    if (storage.family == posix.AF.INET6 and len >= @sizeOf(posix.sockaddr.in6)) {
        const addr: *const posix.sockaddr.in6 = @ptrCast(@alignCast(&storage));
        return std.mem.bigToNative(u16, addr.port);
    }
    return error.Unexpected;
}
