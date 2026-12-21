// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Linux-only validation and adoption of the experimental mixed TLS listener.

const builtin = @import("builtin");
const std = @import("std");

const net = std.Io.net;

pub const Options = struct {
    fd: std.posix.fd_t,
    port: u16,

    pub fn parse(fd_text: []const u8, port_text: []const u8) error{ InvalidArguments, UnsupportedInheritedListener }!Options {
        return parseValues(fd_text, port_text, false);
    }

    /// Parse the canonical decimal spelling used by supervisors. This is
    /// stricter than the compatibility parser above: leading zeroes are not
    /// accepted.
    pub fn parseCanonical(fd_text: []const u8, port_text: []const u8) error{ InvalidArguments, UnsupportedInheritedListener }!Options {
        return parseValues(fd_text, port_text, true);
    }
};

fn parseValues(fd_text: []const u8, port_text: []const u8, canonical: bool) error{ InvalidArguments, UnsupportedInheritedListener }!Options {
    const fd_number = try parseDecimal(fd_text, i32, canonical);
    const port_number = try parseDecimal(port_text, u16, canonical);
    if (fd_number <= 2 or port_number == 0) return error.InvalidArguments;
    if (comptime builtin.os.tag != .linux) return error.UnsupportedInheritedListener;
    return .{ .fd = @intCast(fd_number), .port = port_number };
}

pub fn adopt(options: Options) error{ InvalidInheritedListener, UnsupportedInheritedListener }!net.Server {
    if (comptime builtin.os.tag == .linux) return adoptLinux(options, false);
    return error.UnsupportedInheritedListener;
}

/// Adopt a supervisor-managed listener only when its open-file status already
/// has O_NONBLOCK set. The listener flags are read but never changed here.
pub fn adoptNonblocking(options: Options) error{ InvalidInheritedListener, UnsupportedInheritedListener }!net.Server {
    if (comptime builtin.os.tag == .linux) return adoptLinux(options, true);
    return error.UnsupportedInheritedListener;
}

fn parseDecimal(text: []const u8, comptime T: type, canonical: bool) error{InvalidArguments}!T {
    if (text.len == 0 or (canonical and text[0] == '0')) return error.InvalidArguments;
    for (text) |byte| if (byte < '0' or byte > '9') return error.InvalidArguments;
    return std.fmt.parseInt(T, text, 10) catch error.InvalidArguments;
}

fn adoptLinux(options: Options, require_nonblocking: bool) error{InvalidInheritedListener}!net.Server {
    const posix = std.posix;
    const linux = std.os.linux;
    const fd = options.fd;

    var kind: u32 = 0;
    var len: posix.socklen_t = @sizeOf(u32);
    if (posix.errno(linux.getsockopt(fd, posix.SOL.SOCKET, posix.SO.TYPE, @ptrCast(&kind), &len)) != .SUCCESS or
        len != @sizeOf(u32) or kind != posix.SOCK.STREAM)
        return error.InvalidInheritedListener;

    var protocol: u32 = 0;
    len = @sizeOf(u32);
    if (posix.errno(linux.getsockopt(fd, posix.SOL.SOCKET, posix.SO.PROTOCOL, @ptrCast(&protocol), &len)) != .SUCCESS or
        len != @sizeOf(u32) or protocol != linux.IPPROTO.TCP)
        return error.InvalidInheritedListener;

    var accepting: u32 = 0;
    len = @sizeOf(u32);
    if (posix.errno(linux.getsockopt(fd, posix.SOL.SOCKET, posix.SO.ACCEPTCONN, @ptrCast(&accepting), &len)) != .SUCCESS or
        len != @sizeOf(u32) or accepting == 0)
        return error.InvalidInheritedListener;

    const status_flags = linux.fcntl(fd, posix.F.GETFL, @as(usize, 0));
    if (posix.errno(status_flags) != .SUCCESS) return error.InvalidInheritedListener;
    const open_flags: posix.O = @bitCast(@as(u32, @intCast(status_flags)));
    if (open_flags.NONBLOCK != require_nonblocking) return error.InvalidInheritedListener;

    var address_storage: posix.sockaddr.storage = undefined;
    len = @sizeOf(posix.sockaddr.storage);
    if (posix.errno(linux.getsockname(fd, @ptrCast(&address_storage), &len)) != .SUCCESS or
        address_storage.family != posix.AF.INET or len != @sizeOf(posix.sockaddr.in))
        return error.InvalidInheritedListener;
    const address: *const posix.sockaddr.in = @ptrCast(@alignCast(&address_storage));
    if (!std.mem.eql(u8, std.mem.asBytes(&address.addr), &.{ 127, 0, 0, 1 }) or
        std.mem.bigToNative(u16, address.port) != options.port)
        return error.InvalidInheritedListener;

    // FD_CLOEXEC belongs to this descriptor table entry; O_NONBLOCK above is
    // shared by all descriptors for the open file and is intentionally untouched.
    const descriptor_flags = linux.fcntl(fd, posix.F.GETFD, @as(usize, 0));
    if (posix.errno(descriptor_flags) != .SUCCESS) return error.InvalidInheritedListener;
    const flags: usize = @intCast(descriptor_flags);
    if (flags & posix.FD_CLOEXEC == 0 and
        posix.errno(linux.fcntl(fd, posix.F.SETFD, flags | posix.FD_CLOEXEC)) != .SUCCESS)
        return error.InvalidInheritedListener;

    return .{
        .socket = .{
            .handle = fd,
            .address = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = options.port } },
        },
        .options = {},
    };
}

test "mixed listener parser retains compatibility and has canonical supervisor spelling" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const testing = std.testing;
    const legacy = try Options.parse("07", "06690");
    try testing.expectEqual(@as(i32, 7), legacy.fd);
    try testing.expectEqual(@as(u16, 6690), legacy.port);

    const canonical = try Options.parseCanonical("7", "6690");
    try testing.expectEqual(@as(i32, 7), canonical.fd);
    try testing.expectEqual(@as(u16, 6690), canonical.port);

    const invalid_cases = [_][2][]const u8{
        .{ "07", "6690" },
        .{ "7", "06690" },
        .{ "+7", "6690" },
        .{ "7", "6690x" },
        .{ "3", "0" },
        .{ "2", "6690" },
    };
    for (invalid_cases) |case|
        try testing.expectError(error.InvalidArguments, Options.parseCanonical(case[0], case[1]));
}

test "mixed listener adoption checks nonblocking mode without changing open-file flags" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const posix = std.posix;
    const linux = std.os.linux;

    const fd = try testListener(true);
    var raw_owned = true;
    defer {
        if (raw_owned) _ = linux.close(fd.fd);
    }

    const status_before = linux.fcntl(fd.fd, posix.F.GETFL, 0);
    try std.testing.expect(posix.errno(status_before) == .SUCCESS);
    var adopted = try adoptNonblocking(.{ .fd = fd.fd, .port = fd.port });
    raw_owned = false;
    defer adopted.deinit(std.testing.io);

    const status_after = linux.fcntl(fd.fd, posix.F.GETFL, 0);
    try std.testing.expect(posix.errno(status_after) == .SUCCESS);
    try std.testing.expectEqual(status_before, status_after);
    const descriptor_flags = linux.fcntl(fd.fd, posix.F.GETFD, 0);
    try std.testing.expect(posix.errno(descriptor_flags) == .SUCCESS);
    try std.testing.expect(@as(usize, @intCast(descriptor_flags)) & posix.FD_CLOEXEC != 0);
}

test "mixed listener blocking adoption preserves the existing API" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const posix = std.posix;
    const linux = std.os.linux;

    const fd = try testListener(false);
    var raw_owned = true;
    defer {
        if (raw_owned) _ = linux.close(fd.fd);
    }

    const status_before = linux.fcntl(fd.fd, posix.F.GETFL, 0);
    try std.testing.expect(posix.errno(status_before) == .SUCCESS);
    var adopted = try adopt(.{ .fd = fd.fd, .port = fd.port });
    raw_owned = false;
    defer adopted.deinit(std.testing.io);

    const status_after = linux.fcntl(fd.fd, posix.F.GETFL, 0);
    try std.testing.expect(posix.errno(status_after) == .SUCCESS);
    try std.testing.expectEqual(status_before, status_after);
    const descriptor_flags = linux.fcntl(fd.fd, posix.F.GETFD, 0);
    try std.testing.expect(posix.errno(descriptor_flags) == .SUCCESS);
    try std.testing.expect(@as(usize, @intCast(descriptor_flags)) & posix.FD_CLOEXEC != 0);
}

test "mixed listener nonblocking adoption rejects a blocking listener unchanged" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const posix = std.posix;
    const linux = std.os.linux;

    const fd = try testListener(false);
    defer _ = linux.close(fd.fd);
    const status_before = linux.fcntl(fd.fd, posix.F.GETFL, 0);
    try std.testing.expect(posix.errno(status_before) == .SUCCESS);
    try std.testing.expectError(error.InvalidInheritedListener, adoptNonblocking(.{ .fd = fd.fd, .port = fd.port }));
    const status_after = linux.fcntl(fd.fd, posix.F.GETFL, 0);
    try std.testing.expect(posix.errno(status_after) == .SUCCESS);
    try std.testing.expectEqual(status_before, status_after);
}

test "mixed listener blocking adoption rejects a nonblocking listener unchanged" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const posix = std.posix;
    const linux = std.os.linux;

    const fd = try testListener(true);
    defer _ = linux.close(fd.fd);
    const status_before = linux.fcntl(fd.fd, posix.F.GETFL, 0);
    try std.testing.expect(posix.errno(status_before) == .SUCCESS);
    try std.testing.expectError(error.InvalidInheritedListener, adopt(.{ .fd = fd.fd, .port = fd.port }));
    const status_after = linux.fcntl(fd.fd, posix.F.GETFL, 0);
    try std.testing.expect(posix.errno(status_after) == .SUCCESS);
    try std.testing.expectEqual(status_before, status_after);
}

const TestListener = struct { fd: i32, port: u16 };

fn testListener(nonblocking: bool) !TestListener {
    const posix = std.posix;
    const linux = std.os.linux;
    const nonblocking_flag: u32 = if (nonblocking) posix.SOCK.NONBLOCK else 0;
    const type_flags = posix.SOCK.STREAM | nonblocking_flag;
    const raw_fd = linux.socket(posix.AF.INET, type_flags, linux.IPPROTO.TCP);
    if (posix.errno(raw_fd) != .SUCCESS) return error.TestSocketFailed;
    const fd: i32 = @intCast(raw_fd);
    errdefer _ = linux.close(fd);

    var address = linux.sockaddr.in{
        .port = 0,
        .addr = std.mem.nativeToBig(u32, 0x7f00_0001),
    };
    if (posix.errno(linux.bind(fd, @ptrCast(&address), @sizeOf(linux.sockaddr.in))) != .SUCCESS)
        return error.TestBindFailed;
    if (posix.errno(linux.listen(fd, 8)) != .SUCCESS) return error.TestListenFailed;

    var len: posix.socklen_t = @sizeOf(linux.sockaddr.in);
    if (posix.errno(linux.getsockname(fd, @ptrCast(&address), &len)) != .SUCCESS or len != @sizeOf(linux.sockaddr.in))
        return error.TestGetSockNameFailed;
    return .{ .fd = fd, .port = std.mem.bigToNative(u16, address.port) };
}
