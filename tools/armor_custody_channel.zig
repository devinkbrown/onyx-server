// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded local packet transport for the experimental Armor custody provider.
//! This module carries opaque bytes only; it has no network or key API.

const std = @import("std");
const builtin = @import("builtin");

const linux = std.os.linux;
const posix = std.posix;

pub const max_packet = 8192;
const cmsg_header_size = std.mem.alignForward(usize, @sizeOf(linux.cmsghdr), linux.cmsg_align);

/// Return CLOCK_MONOTONIC milliseconds. Clock failure is represented by the
/// largest value, which causes deadline-bound operations to fail closed.
pub fn nowMs() u64 {
    if (comptime builtin.os.tag != .linux) return std.math.maxInt(u64);

    var ts: linux.timespec = .{ .sec = 0, .nsec = 0 };
    if (linux.errno(linux.clock_gettime(linux.CLOCK.MONOTONIC, &ts)) != .SUCCESS or
        ts.sec < 0 or ts.nsec < 0 or ts.nsec >= 1_000_000_000)
        return std.math.maxInt(u64);

    const seconds = std.math.cast(u64, ts.sec) orelse return std.math.maxInt(u64);
    const millis = std.math.mul(u64, seconds, 1000) catch return std.math.maxInt(u64);
    return std.math.add(u64, millis, @intCast(@divTrunc(ts.nsec, 1_000_000))) catch std.math.maxInt(u64);
}

pub const Channel = struct {
    fd: i32 = -1,

    /// Validate an inherited unnamed, connected AF_UNIX/SOCK_SEQPACKET endpoint.
    /// Ownership transfers only after every descriptor check succeeds.
    pub fn init(fd: i32) !Channel {
        if (comptime builtin.os.tag != .linux) return error.Unsupported;
        if (fd < 3) return error.InvalidDescriptor;

        var kind: u32 = 0;
        var length: posix.socklen_t = @sizeOf(u32);
        if (posix.errno(linux.getsockopt(fd, posix.SOL.SOCKET, linux.SO.TYPE, @ptrCast(&kind), &length)) != .SUCCESS or
            length != @sizeOf(u32) or kind != posix.SOCK.SEQPACKET)
            return error.InvalidDescriptor;

        var domain: u32 = 0;
        length = @sizeOf(u32);
        if (posix.errno(linux.getsockopt(fd, posix.SOL.SOCKET, linux.SO.DOMAIN, @ptrCast(&domain), &length)) != .SUCCESS or
            length != @sizeOf(u32) or domain != posix.AF.UNIX)
            return error.InvalidDescriptor;

        var accepting: u32 = 0;
        length = @sizeOf(u32);
        if (posix.errno(linux.getsockopt(fd, posix.SOL.SOCKET, linux.SO.ACCEPTCONN, @ptrCast(&accepting), &length)) != .SUCCESS or
            length != @sizeOf(u32) or accepting != 0)
            return error.InvalidDescriptor;

        var local: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
        length = @sizeOf(posix.sockaddr.storage);
        if (posix.errno(linux.getsockname(fd, @ptrCast(&local), &length)) != .SUCCESS or
            length != @sizeOf(posix.sa_family_t) or local.family != posix.AF.UNIX)
            return error.InvalidDescriptor;

        var peer: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
        length = @sizeOf(posix.sockaddr.storage);
        if (posix.errno(linux.getpeername(fd, @ptrCast(&peer), &length)) != .SUCCESS or
            length != @sizeOf(posix.sa_family_t) or peer.family != posix.AF.UNIX)
            return error.InvalidDescriptor;

        const descriptor_flags = linux.fcntl(fd, posix.F.GETFD, 0);
        if (posix.errno(descriptor_flags) != .SUCCESS) return error.InvalidDescriptor;
        const flags: usize = @intCast(descriptor_flags);
        if (flags & posix.FD_CLOEXEC == 0 and
            posix.errno(linux.fcntl(fd, posix.F.SETFD, flags | posix.FD_CLOEXEC)) != .SUCCESS)
            return error.InvalidDescriptor;

        return .{ .fd = fd };
    }

    /// Close the owned descriptor. Repeated close calls are harmless.
    pub fn close(self: *Channel) void {
        if (self.fd >= 0) _ = linux.close(self.fd);
        self.fd = -1;
    }

    /// Send one nonempty packet, preserving the absolute monotonic deadline
    /// across poll and syscall interruptions.
    pub fn send(self: *const Channel, data: []const u8, deadline_ms: u64) !void {
        if (self.fd < 0) return error.InvalidDescriptor;
        if (data.len == 0) return error.EmptyPacket;
        if (data.len > max_packet) return error.PacketTooLarge;

        while (true) {
            try waitReady(self.fd, linux.POLL.OUT, deadline_ms);
            if (nowMs() >= deadline_ms) return error.DeadlineExpired;
            const rc = linux.sendto(
                self.fd,
                data.ptr,
                data.len,
                linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL,
                null,
                0,
            );
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    if (@as(usize, @intCast(rc)) != data.len) return error.ShortWrite;
                    return;
                },
                .INTR, .AGAIN => continue,
                .PIPE, .CONNRESET, .NOTCONN => return error.PeerClosed,
                else => return error.SendFailed,
            }
        }
    }

    /// Receive exactly one packet. A short output slice or ancillary control
    /// data is rejected; Linux discards ancillary data when no buffer is given.
    pub fn receive(self: *const Channel, out: []u8, deadline_ms: u64) ![]const u8 {
        if (self.fd < 0) return error.InvalidDescriptor;
        if (out.len == 0) return error.InvalidBuffer;

        const payload_capacity = @min(out.len, max_packet);
        while (true) {
            try waitReady(self.fd, linux.POLL.IN, deadline_ms);
            if (nowMs() >= deadline_ms) return error.DeadlineExpired;

            var iov: posix.iovec = .{ .base = out[0..payload_capacity].ptr, .len = payload_capacity };
            var msg: linux.msghdr = .{
                .name = null,
                .namelen = 0,
                .iov = @ptrCast(&iov),
                .iovlen = 1,
                .control = null,
                .controllen = 0,
                .flags = 0,
            };

            const rc = linux.recvmsg(self.fd, &msg, linux.MSG.DONTWAIT | linux.MSG.TRUNC);
            switch (linux.errno(rc)) {
                .INTR, .AGAIN => continue,
                .SUCCESS => {
                    if ((msg.flags & linux.MSG.CTRUNC) != 0) return error.ControlData;

                    const count: usize = @intCast(rc);
                    if (count == 0) return error.EmptyOrEof;
                    if ((msg.flags & linux.MSG.TRUNC) != 0 or count > payload_capacity or count > max_packet)
                        return error.PacketTruncated;
                    return out[0..count];
                },
                .CONNRESET, .NOTCONN => return error.PeerClosed,
                else => return error.ReceiveFailed,
            }
        }
    }
};

fn waitReady(fd: i32, requested: i16, deadline_ms: u64) !void {
    while (true) {
        const now = nowMs();
        if (now >= deadline_ms) return error.DeadlineExpired;
        const remaining = deadline_ms - now;
        const timeout: i32 = @intCast(@min(remaining, std.math.maxInt(i32)));

        var poll_fd = linux.pollfd{ .fd = fd, .events = requested, .revents = 0 };
        const rc = linux.poll(@ptrCast(&poll_fd), 1, timeout);
        switch (linux.errno(rc)) {
            .INTR => continue,
            .SUCCESS => {
                if (rc == 0) continue;
                if ((poll_fd.revents & linux.POLL.NVAL) != 0) return error.InvalidDescriptor;
                if ((poll_fd.revents & requested) != 0) {
                    if (nowMs() >= deadline_ms) return error.DeadlineExpired;
                    return;
                }
                if ((poll_fd.revents & (linux.POLL.ERR | linux.POLL.HUP)) != 0) return error.PeerClosed;
            },
            else => return error.PollFailed,
        }
    }
}

fn socketPair(socket_type: u32) ![2]i32 {
    return socketPairWithFlags(socket_type, posix.SOCK.CLOEXEC);
}

fn socketPairWithFlags(socket_type: u32, flags: u32) ![2]i32 {
    var fds: [2]i32 = undefined;
    if (posix.errno(linux.socketpair(posix.AF.UNIX, socket_type | flags, 0, &fds)) != .SUCCESS)
        return error.SocketPairFailed;
    return fds;
}

fn closePair(fds: [2]i32) void {
    _ = linux.close(fds[0]);
    _ = linux.close(fds[1]);
}

test "custody channel validates and transfers one bounded packet" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const fds = try socketPairWithFlags(posix.SOCK.SEQPACKET, 0);
    var sender = try Channel.init(fds[0]);
    defer sender.close();
    var receiver = try Channel.init(fds[1]);
    defer receiver.close();

    try std.testing.expect(nowMs() != 0);
    const descriptor_flags = linux.fcntl(sender.fd, posix.F.GETFD, 0);
    try std.testing.expect(posix.errno(descriptor_flags) == .SUCCESS and
        (@as(usize, @intCast(descriptor_flags)) & posix.FD_CLOEXEC) != 0);
    try sender.send("custody packet", nowMs() + 1000);
    var output: [max_packet]u8 = undefined;
    const packet = try receiver.receive(&output, nowMs() + 1000);
    try std.testing.expectEqualStrings("custody packet", packet);
}

test "custody channel rejects invalid descriptors without taking ownership" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    try std.testing.expectError(error.InvalidDescriptor, Channel.init(2));

    const stream = try socketPair(posix.SOCK.STREAM);
    defer closePair(stream);
    try std.testing.expectError(error.InvalidDescriptor, Channel.init(stream[0]));

    const unconnected_raw = linux.socket(posix.AF.UNIX, posix.SOCK.SEQPACKET | posix.SOCK.CLOEXEC, 0);
    if (posix.errno(unconnected_raw) != .SUCCESS) return error.SocketFailed;
    const unconnected: i32 = @intCast(unconnected_raw);
    defer _ = linux.close(unconnected);
    try std.testing.expectError(error.InvalidDescriptor, Channel.init(unconnected));
}

test "custody channel rejects empty and oversized packets and preserves packet boundaries" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const fds = try socketPair(posix.SOCK.SEQPACKET);
    var sender = try Channel.init(fds[0]);
    defer sender.close();
    var receiver = try Channel.init(fds[1]);
    defer receiver.close();

    try std.testing.expectError(error.EmptyPacket, sender.send("", nowMs() + 1000));
    var too_large: [max_packet + 1]u8 = @splat(0x5a);
    try std.testing.expectError(error.PacketTooLarge, sender.send(&too_large, nowMs() + 1000));

    try sender.send("long", nowMs() + 1000);
    try sender.send("next", nowMs() + 1000);
    var short_output: [3]u8 = undefined;
    try std.testing.expectError(error.PacketTruncated, receiver.receive(&short_output, nowMs() + 1000));
    var output: [max_packet]u8 = undefined;
    const next = try receiver.receive(&output, nowMs() + 1000);
    try std.testing.expectEqualStrings("next", next);

    try std.testing.expectError(error.InvalidBuffer, receiver.receive(&.{}, nowMs() + 1000));
}

test "custody channel deadlines expire on the monotonic clock" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const fds = try socketPair(posix.SOCK.SEQPACKET);
    var receiver = try Channel.init(fds[1]);
    defer receiver.close();
    defer _ = linux.close(fds[0]);

    var output: [16]u8 = undefined;
    try std.testing.expectError(error.DeadlineExpired, receiver.receive(&output, nowMs() + 20));
}

test "custody channel rejects peer EOF" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const fds = try socketPair(posix.SOCK.SEQPACKET);
    var receiver = try Channel.init(fds[1]);
    defer receiver.close();
    _ = linux.close(fds[0]);

    var output: [16]u8 = undefined;
    try std.testing.expectError(error.EmptyOrEof, receiver.receive(&output, nowMs() + 1000));
}

test "custody channel rejects descriptor control data without leaking descriptors" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const fds = try socketPair(posix.SOCK.SEQPACKET);
    var receiver = try Channel.init(fds[1]);
    defer receiver.close();
    defer _ = linux.close(fds[0]);

    const donors = try socketPair(posix.SOCK.STREAM);
    defer closePair(donors);

    const header_size = cmsg_header_size;
    var control: [cmsg_header_size + std.mem.alignForward(usize, @sizeOf(i32), linux.cmsg_align)]u8 align(@alignOf(linux.cmsghdr)) = @splat(0);
    const header: *linux.cmsghdr = @ptrCast(&control);
    header.* = .{
        .len = header_size + @sizeOf(i32),
        .level = posix.SOL.SOCKET,
        .type = linux.SCM.RIGHTS,
    };
    @memcpy(control[header_size..][0..@sizeOf(i32)], std.mem.asBytes(&donors[0]));
    var iov: posix.iovec_const = .{ .base = "x", .len = 1 };
    const msg: linux.msghdr_const = .{
        .name = null,
        .namelen = 0,
        .iov = @ptrCast(&iov),
        .iovlen = 1,
        .control = &control,
        .controllen = control.len,
        .flags = 0,
    };
    const sent = linux.sendmsg(fds[0], &msg, linux.MSG.NOSIGNAL);
    try std.testing.expectEqual(@as(usize, 1), @as(usize, @intCast(sent)));

    const before = countOpenDescriptors();
    var output: [16]u8 = undefined;
    try std.testing.expectError(error.ControlData, receiver.receive(&output, nowMs() + 1000));
    try std.testing.expectEqual(before, countOpenDescriptors());
}

test "custody channel receives the queued final packet with peer hangup" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const fds = try socketPair(posix.SOCK.SEQPACKET);
    var receiver = try Channel.init(fds[1]);
    defer receiver.close();

    const sent = linux.sendto(fds[0], "last", 4, linux.MSG.NOSIGNAL, null, 0);
    try std.testing.expectEqual(@as(usize, 4), @as(usize, @intCast(sent)));
    _ = linux.close(fds[0]);

    var output: [16]u8 = undefined;
    const packet = try receiver.receive(&output, nowMs() + 1000);
    try std.testing.expectEqualStrings("last", packet);
}

fn countOpenDescriptors() usize {
    var count: usize = 0;
    var fd: i32 = 3;
    while (fd < 1024) : (fd += 1) {
        if (posix.errno(linux.fcntl(fd, posix.F.GETFD, 0)) == .SUCCESS) count += 1;
    }
    return count;
}
