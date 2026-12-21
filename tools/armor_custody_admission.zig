// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Local supervisor admission for fresh Armor custody channels.
//! The control packet selects only a provisioned ordinal; it carries no key
//! operation or network-facing protocol.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const posix = std.posix;
const custody = @import("armor_custody_channel.zig");

pub const Channel = custody.Channel;
pub const nowMs = custody.nowMs;

const packet_len = 8;
const packet_magic = "AC01";
const cmsg_header_size = std.mem.alignForward(usize, @sizeOf(linux.cmsghdr), linux.cmsg_align);
// Reserve room for Linux SCM_MAX_FD. Account for every descriptor even on
// transports that drop the truncation flag when translating recvmsg.
const max_rights_fds = 253;
const control_capacity = cmsg_header_size + std.mem.alignForward(usize, max_rights_fds * @sizeOf(i32), linux.cmsg_align);

const Ancillary = struct {
    malformed: bool = false,
    unexpected: bool = false,
    rights_messages: usize = 0,
};

/// Return whether two descriptors name the same kernel endpoint by device and
/// inode. This catches `dup` and SCM_RIGHTS aliases, not just equal fd numbers.
pub fn sameEndpoint(a: i32, b: i32) !bool {
    if (comptime builtin.os.tag != .linux) return error.Unsupported;
    const left = try endpointIdentity(a);
    const right = try endpointIdentity(b);
    return left.device_major == right.device_major and
        left.device_minor == right.device_minor and left.inode == right.inode;
}

const EndpointIdentity = struct {
    device_major: u32,
    device_minor: u32,
    inode: u64,
};

fn endpointIdentity(fd: i32) !EndpointIdentity {
    if (fd < 0) return error.InvalidDescriptor;
    var st = std.mem.zeroes(linux.Statx);
    while (true) switch (linux.errno(linux.statx(
        fd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true, .INO = true },
        &st,
    ))) {
        .SUCCESS => break,
        .INTR => continue,
        else => return error.StatFailed,
    };
    if (!st.mask.TYPE or !st.mask.INO or
        (st.mode & posix.S.IFMT) != posix.S.IFSOCK or st.ino == 0)
        return error.StatFailed;
    return .{
        .device_major = st.dev_major,
        .device_minor = st.dev_minor,
        .inode = st.ino,
    };
}

/// Receive the one newly provisioned endpoint for `ordinal` over a trusted,
/// inherited local seqpacket control channel. The absolute CLOCK_MONOTONIC
/// deadline is retained across poll and recvmsg retries.
pub fn receiveEndpoint(control: *const Channel, ordinal: u32, deadline_ms: u64) !Channel {
    if (comptime builtin.os.tag != .linux) return error.Unsupported;
    if (control.fd < 3) return error.InvalidDescriptor;

    var packet: [packet_len]u8 = undefined;
    var ancillary: [control_capacity]u8 align(@alignOf(linux.cmsghdr)) = @splat(0);
    var received_fds: [max_rights_fds]i32 = undefined;
    var received_fd_count: usize = 0;
    defer for (received_fds[0..received_fd_count]) |fd| {
        _ = linux.close(fd);
    };

    while (true) {
        try waitReadable(control.fd, deadline_ms);
        if (nowMs() >= deadline_ms) return error.DeadlineExpired;

        var iov: posix.iovec = .{ .base = &packet, .len = packet.len };
        var msg: linux.msghdr = .{
            .name = null,
            .namelen = 0,
            .iov = @ptrCast(&iov),
            .iovlen = 1,
            .control = &ancillary,
            .controllen = ancillary.len,
            .flags = 0,
        };
        const rc = linux.recvmsg(
            control.fd,
            &msg,
            linux.MSG.DONTWAIT | linux.MSG.TRUNC | linux.MSG.CMSG_CLOEXEC,
        );
        switch (linux.errno(rc)) {
            .INTR, .AGAIN => continue,
            .SUCCESS => {
                const control_len = @min(msg.controllen, ancillary.len);
                const parsed = collectAncillary(ancillary[0..control_len], &received_fds, &received_fd_count);

                // Parsing first makes every descriptor visible to the cleanup
                // defer, including on a packet that arrived after its deadline.
                if (nowMs() >= deadline_ms) return error.DeadlineExpired;
                if ((msg.flags & linux.MSG.CTRUNC) != 0 or msg.controllen > ancillary.len)
                    return error.ControlDataTruncated;
                if ((msg.flags & linux.MSG.TRUNC) != 0) return error.PacketTruncated;
                if (parsed.malformed) return error.MalformedAncillary;
                if (parsed.unexpected) return error.UnexpectedAncillary;
                if (parsed.rights_messages != 1 or received_fd_count != 1)
                    return if (received_fd_count == 0) error.MissingEndpoint else error.MultipleEndpoints;
                if (@as(usize, @intCast(rc)) != packet.len or
                    !std.mem.eql(u8, packet[0..4], packet_magic) or
                    std.mem.readInt(u32, packet[4..8], .big) != ordinal)
                    return error.InvalidPacket;

                const fd = received_fds[0];
                const descriptor_flags = linux.fcntl(fd, posix.F.GETFD, 0);
                if (posix.errno(descriptor_flags) != .SUCCESS or
                    (@as(usize, @intCast(descriptor_flags)) & posix.FD_CLOEXEC) == 0)
                    return error.CloseOnExecMissing;

                var endpoint = try Channel.init(fd);
                // Channel.init has taken ownership only after successful
                // validation. Keep it protected from all later error returns.
                received_fd_count = 0;
                errdefer endpoint.close();
                if (try sameEndpoint(endpoint.fd, control.fd)) return error.EndpointAliasesControl;
                if (nowMs() >= deadline_ms) return error.DeadlineExpired;
                return endpoint;
            },
            .CONNRESET, .NOTCONN => return error.PeerClosed,
            else => return error.ReceiveFailed,
        }
    }
}

fn collectAncillary(bytes: []const u8, fds: *[max_rights_fds]i32, fd_count: *usize) Ancillary {
    var parsed: Ancillary = .{};
    var offset: usize = 0;
    while (offset < bytes.len) {
        const remaining = bytes.len - offset;
        if (remaining < cmsg_header_size) {
            parsed.malformed = true;
            break;
        }

        const header: *const linux.cmsghdr = @ptrCast(@alignCast(bytes[offset..].ptr));
        if (header.len < cmsg_header_size or header.len > remaining) {
            parsed.malformed = true;
            break;
        }

        const payload = bytes[offset + cmsg_header_size .. offset + header.len];
        if (header.level == posix.SOL.SOCKET and
            (header.type == linux.SCM.RIGHTS or header.type == linux.SCM.PIDFD))
        {
            // A control socket inherited with SO_PASSPIDFD can also install
            // a process descriptor. Reject the packet and close that FD too.
            if (header.type == linux.SCM.RIGHTS) {
                parsed.rights_messages += 1;
            } else {
                parsed.unexpected = true;
            }
            if (payload.len % @sizeOf(i32) != 0) parsed.malformed = true;
            const count = payload.len / @sizeOf(i32);
            for (0..count) |index| {
                var fd: i32 = -1;
                const start = index * @sizeOf(i32);
                @memcpy(std.mem.asBytes(&fd), payload[start .. start + @sizeOf(i32)]);
                if (fd < 0) {
                    parsed.malformed = true;
                } else if (fd_count.* < fds.len) {
                    fds[fd_count.*] = fd;
                    fd_count.* += 1;
                } else {
                    // Keep cleanup correct if alignment allows extra rights.
                    _ = linux.close(fd);
                    parsed.malformed = true;
                }
            }
        } else {
            parsed.unexpected = true;
        }

        const aligned_len = std.mem.alignForward(usize, header.len, linux.cmsg_align);
        if (aligned_len > remaining) {
            if (header.len == remaining) break;
            parsed.malformed = true;
            break;
        }
        offset += aligned_len;
    }
    return parsed;
}

fn waitReadable(fd: i32, deadline_ms: u64) !void {
    while (true) {
        const now = nowMs();
        if (now >= deadline_ms) return error.DeadlineExpired;
        const remaining = deadline_ms - now;
        const timeout: i32 = @intCast(@min(remaining, std.math.maxInt(i32)));

        var poll_fd = linux.pollfd{ .fd = fd, .events = linux.POLL.IN, .revents = 0 };
        const rc = linux.poll(@ptrCast(&poll_fd), 1, timeout);
        switch (linux.errno(rc)) {
            .INTR => continue,
            .SUCCESS => {
                if (rc == 0) continue;
                if ((poll_fd.revents & linux.POLL.NVAL) != 0) return error.InvalidDescriptor;
                if ((poll_fd.revents & linux.POLL.IN) != 0) {
                    if (nowMs() >= deadline_ms) return error.DeadlineExpired;
                    return;
                }
                if ((poll_fd.revents & (linux.POLL.ERR | linux.POLL.HUP)) != 0) return error.PeerClosed;
            },
            else => return error.PollFailed,
        }
    }
}

/// Test fixture shared with the worker pool tests.
pub fn socketPair(socket_type: u32) ![2]i32 {
    var fds: [2]i32 = undefined;
    if (posix.errno(linux.socketpair(posix.AF.UNIX, socket_type | posix.SOCK.CLOEXEC, 0, &fds)) != .SUCCESS)
        return error.SocketPairFailed;
    return fds;
}

fn closePair(fds: [2]i32) void {
    for (fds) |fd| _ = linux.close(fd);
}

/// Test fixture shared with the worker pool tests.
pub fn sendWithRights(control_fd: i32, packet: []const u8, fds: []const i32) !void {
    if (fds.len == 0 or fds.len > max_rights_fds) return error.InvalidTestInput;
    const rights_bytes = fds.len * @sizeOf(i32);
    const control_len = cmsg_header_size + std.mem.alignForward(usize, rights_bytes, linux.cmsg_align);
    var control: [control_capacity]u8 align(@alignOf(linux.cmsghdr)) = @splat(0);
    const header: *linux.cmsghdr = @ptrCast(&control);
    header.* = .{
        .len = cmsg_header_size + rights_bytes,
        .level = posix.SOL.SOCKET,
        .type = linux.SCM.RIGHTS,
    };
    for (fds, 0..) |fd, index| {
        @memcpy(
            control[cmsg_header_size + index * @sizeOf(i32) ..][0..@sizeOf(i32)],
            std.mem.asBytes(&fd),
        );
    }
    var iov: posix.iovec_const = .{ .base = packet.ptr, .len = packet.len };
    const msg: linux.msghdr_const = .{
        .name = null,
        .namelen = 0,
        .iov = @ptrCast(&iov),
        .iovlen = 1,
        .control = &control,
        .controllen = control_len,
        .flags = 0,
    };
    const rc = linux.sendmsg(control_fd, &msg, linux.MSG.NOSIGNAL);
    if (posix.errno(rc) != .SUCCESS or @as(usize, @intCast(rc)) != packet.len)
        return error.TestSendFailed;
}

fn sendPacket(control_fd: i32, packet: []const u8) !void {
    const rc = linux.sendto(control_fd, packet.ptr, packet.len, linux.MSG.NOSIGNAL, null, 0);
    if (posix.errno(rc) != .SUCCESS or @as(usize, @intCast(rc)) != packet.len)
        return error.TestSendFailed;
}

fn makePacket(ordinal: u32) [packet_len]u8 {
    var packet: [packet_len]u8 = undefined;
    @memcpy(packet[0..4], packet_magic);
    std.mem.writeInt(u32, packet[4..8], ordinal, .big);
    return packet;
}

fn countOpenDescriptors() usize {
    var count: usize = 0;
    var fd: i32 = 3;
    while (fd < 1024) : (fd += 1) {
        if (posix.errno(linux.fcntl(fd, posix.F.GETFD, 0)) == .SUCCESS) count += 1;
    }
    return count;
}

test "admission receives one CLOEXEC endpoint for the exact ordinal" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const control_fds = try socketPair(posix.SOCK.SEQPACKET);
    defer _ = linux.close(control_fds[0]);
    var control = try Channel.init(control_fds[1]);
    defer control.close();

    const endpoint_fds = try socketPair(posix.SOCK.SEQPACKET);
    defer closePair(endpoint_fds);
    try sendWithRights(control_fds[0], &makePacket(0x0102_0304), &.{endpoint_fds[0]});

    var endpoint = try receiveEndpoint(&control, 0x0102_0304, nowMs() + 1000);
    defer endpoint.close();
    const flags = linux.fcntl(endpoint.fd, posix.F.GETFD, 0);
    try std.testing.expect(posix.errno(flags) == .SUCCESS and
        (@as(usize, @intCast(flags)) & posix.FD_CLOEXEC) != 0);
    try std.testing.expect(try sameEndpoint(endpoint.fd, endpoint_fds[0]));
    try std.testing.expect(!(try sameEndpoint(endpoint.fd, control.fd)));
}

test "admission rejects malformed packets and closes the received descriptor" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const control_fds = try socketPair(posix.SOCK.SEQPACKET);
    defer _ = linux.close(control_fds[0]);
    var control = try Channel.init(control_fds[1]);
    defer control.close();
    const endpoint_fds = try socketPair(posix.SOCK.SEQPACKET);
    defer closePair(endpoint_fds);

    const before = countOpenDescriptors();
    try sendWithRights(control_fds[0], &makePacket(7), &.{endpoint_fds[0]});
    try std.testing.expectError(error.InvalidPacket, receiveEndpoint(&control, 8, nowMs() + 1000));
    try std.testing.expectEqual(before, countOpenDescriptors());

    var bad_packet = makePacket(7);
    bad_packet[0] = 'X';
    try sendWithRights(control_fds[0], &bad_packet, &.{endpoint_fds[0]});
    try std.testing.expectError(error.InvalidPacket, receiveEndpoint(&control, 7, nowMs() + 1000));
    try std.testing.expectEqual(before, countOpenDescriptors());
}

test "admission rejects missing and extra rights and closes every delivered descriptor" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const control_fds = try socketPair(posix.SOCK.SEQPACKET);
    defer _ = linux.close(control_fds[0]);
    var control = try Channel.init(control_fds[1]);
    defer control.close();
    const first = try socketPair(posix.SOCK.SEQPACKET);
    defer closePair(first);
    const second = try socketPair(posix.SOCK.SEQPACKET);
    defer closePair(second);

    const before = countOpenDescriptors();
    try sendPacket(control_fds[0], &makePacket(3));
    try std.testing.expectError(error.MissingEndpoint, receiveEndpoint(&control, 3, nowMs() + 1000));
    try std.testing.expectEqual(before, countOpenDescriptors());

    try sendWithRights(control_fds[0], &makePacket(3), &.{ first[0], second[0] });
    try std.testing.expectError(error.MultipleEndpoints, receiveEndpoint(&control, 3, nowMs() + 1000));
    try std.testing.expectEqual(before, countOpenDescriptors());

    const maximum: [max_rights_fds]i32 = @splat(first[0]);
    try sendWithRights(control_fds[0], &makePacket(3), &maximum);
    try std.testing.expectError(error.MultipleEndpoints, receiveEndpoint(&control, 3, nowMs() + 1000));
    try std.testing.expectEqual(before, countOpenDescriptors());
}

test "admission rejects control aliases and non-seqpacket descriptors without leaks" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const control_fds = try socketPair(posix.SOCK.SEQPACKET);
    defer _ = linux.close(control_fds[0]);
    var control = try Channel.init(control_fds[1]);
    defer control.close();
    const stream = try socketPair(posix.SOCK.STREAM);
    defer closePair(stream);

    const before = countOpenDescriptors();
    try sendWithRights(control_fds[0], &makePacket(4), &.{control.fd});
    try std.testing.expectError(error.EndpointAliasesControl, receiveEndpoint(&control, 4, nowMs() + 1000));
    try std.testing.expectEqual(before, countOpenDescriptors());

    try sendWithRights(control_fds[0], &makePacket(4), &.{stream[0]});
    try std.testing.expectError(error.InvalidDescriptor, receiveEndpoint(&control, 4, nowMs() + 1000));
    try std.testing.expectEqual(before, countOpenDescriptors());
}

test "admission uses one monotonic absolute deadline" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const control_fds = try socketPair(posix.SOCK.SEQPACKET);
    defer _ = linux.close(control_fds[0]);
    var control = try Channel.init(control_fds[1]);
    defer control.close();
    try std.testing.expectError(error.DeadlineExpired, receiveEndpoint(&control, 0, nowMs() + 20));
}

test "unexpected process descriptors are rejected and collected for cleanup" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var data: [cmsg_header_size + @sizeOf(i32)]u8 align(@alignOf(linux.cmsghdr)) = @splat(0);
    const header: *linux.cmsghdr = @ptrCast(&data);
    header.* = .{ .len = data.len, .level = posix.SOL.SOCKET, .type = linux.SCM.PIDFD };
    const test_fd: i32 = 44;
    @memcpy(data[cmsg_header_size..], std.mem.asBytes(&test_fd));
    var fds: [max_rights_fds]i32 = undefined;
    var count: usize = 0;
    const result = collectAncillary(&data, &fds, &count);
    try std.testing.expect(result.unexpected and !result.malformed);
    try std.testing.expectEqual(0, result.rights_messages);
    try std.testing.expectEqualSlices(i32, &.{test_fd}, fds[0..count]);
}
