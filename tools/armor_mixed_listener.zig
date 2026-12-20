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
        const fd_number = try parseDecimal(fd_text, i32);
        const port_number = try parseDecimal(port_text, u16);
        if (fd_number <= 2 or port_number == 0) return error.InvalidArguments;
        if (comptime builtin.os.tag != .linux) return error.UnsupportedInheritedListener;
        return .{ .fd = @intCast(fd_number), .port = port_number };
    }
};

pub fn adopt(options: Options) error{ InvalidInheritedListener, UnsupportedInheritedListener }!net.Server {
    if (comptime builtin.os.tag == .linux) return adoptLinux(options);
    return error.UnsupportedInheritedListener;
}

fn parseDecimal(text: []const u8, comptime T: type) error{InvalidArguments}!T {
    if (text.len == 0) return error.InvalidArguments;
    for (text) |byte| if (byte < '0' or byte > '9') return error.InvalidArguments;
    return std.fmt.parseInt(T, text, 10) catch error.InvalidArguments;
}

fn adoptLinux(options: Options) error{InvalidInheritedListener}!net.Server {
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
    if (open_flags.NONBLOCK) return error.InvalidInheritedListener;

    var address_storage: posix.sockaddr.storage = undefined;
    len = @sizeOf(posix.sockaddr.storage);
    if (posix.errno(linux.getsockname(fd, @ptrCast(&address_storage), &len)) != .SUCCESS or
        address_storage.family != posix.AF.INET or len != @sizeOf(posix.sockaddr.in))
        return error.InvalidInheritedListener;
    const address: *const posix.sockaddr.in = @ptrCast(@alignCast(&address_storage));
    if (!std.mem.eql(u8, std.mem.asBytes(&address.addr), &.{ 127, 0, 0, 1 }) or
        std.mem.bigToNative(u16, address.port) != options.port)
        return error.InvalidInheritedListener;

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
