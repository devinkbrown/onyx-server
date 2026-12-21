// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Read public signed CRLs from Linux files and FIFOs under a single deadline.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const posix = std.posix;
const custody = @import("armor_custody_channel.zig");

/// Read a regular file or FIFO through EOF before the absolute monotonic
/// deadline. The returned allocation is exactly the input length and belongs
/// to the caller. FIFO bytes are not published until writer EOF is observed.
pub fn readUntil(allocator: std.mem.Allocator, path: []const u8, max_bytes: usize, deadline_ms: u64) ![]u8 {
    if (comptime builtin.os.tag != .linux) return error.Unsupported;
    if (path.len == 0 or path.len >= posix.PATH_MAX or std.mem.indexOfScalar(u8, path, 0) != null)
        return error.InvalidPath;
    if (custody.nowMs() >= deadline_ms) return error.DeadlineExpired;

    var z_path: [posix.PATH_MAX]u8 = undefined;
    @memcpy(z_path[0..path.len], path);
    z_path[path.len] = 0;
    const fd = openUntil(z_path[0..path.len :0], deadline_ms) catch |err| {
        if (custody.nowMs() >= deadline_ms) return error.DeadlineExpired;
        return err;
    };
    const result = readDescriptor(allocator, fd, max_bytes, deadline_ms) catch |err| {
        _ = linux.close(fd);
        return err;
    };
    errdefer allocator.free(result);
    if (linux.errno(linux.close(fd)) != .SUCCESS) return error.CloseFailed;
    // O_NONBLOCK cannot preempt synchronous regular file I/O.
    if (custody.nowMs() >= deadline_ms) return error.DeadlineExpired;
    return result;
}

fn readDescriptor(allocator: std.mem.Allocator, fd: i32, max_bytes: usize, deadline_ms: u64) ![]u8 {
    if (custody.nowMs() >= deadline_ms) return error.DeadlineExpired;

    var metadata = std.mem.zeroes(linux.Statx);
    while (true) switch (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &metadata))) {
        .SUCCESS => break,
        .INTR => {
            if (custody.nowMs() >= deadline_ms) return error.DeadlineExpired;
        },
        else => return error.StatFailed,
    };
    if (custody.nowMs() >= deadline_ms) return error.DeadlineExpired;
    if (!metadata.mask.TYPE) return error.StatFailed;
    const kind = metadata.mode & posix.S.IFMT;
    const is_fifo = kind == posix.S.IFIFO;
    if (kind != posix.S.IFREG and !is_fifo) return error.UnsupportedFileType;

    const capacity = std.math.add(usize, max_bytes, 1) catch return error.CrlTooLarge;
    const buffer = try allocator.alloc(u8, capacity);
    defer allocator.free(buffer);
    var used: usize = 0;

    while (true) {
        if (custody.nowMs() >= deadline_ms) return error.DeadlineExpired;
        // Poll before the first read so that a missing writer does not look
        // like EOF. Drain any final bytes when POLLIN and POLLHUP coincide.
        if (is_fifo) try waitFifo(fd, deadline_ms);

        const room = capacity - used;
        const rc = linux.read(fd, buffer[used..].ptr, room);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (custody.nowMs() >= deadline_ms) return error.DeadlineExpired;
                const count: usize = @intCast(rc);
                if (count == 0) return allocator.dupe(u8, buffer[0..used]);
                used += count;
                if (used > max_bytes) return error.CrlTooLarge;
                // A FIFO can become empty before the writer closes. Poll again
                // before reading so that partial data never implies completion.
            },
            .INTR, .AGAIN => continue,
            else => {
                if (custody.nowMs() >= deadline_ms) return error.DeadlineExpired;
                return error.ReadFailed;
            },
        }
    }
}

fn openUntil(path: [:0]const u8, deadline_ms: u64) !linux.fd_t {
    while (true) {
        if (custody.nowMs() >= deadline_ms) return error.DeadlineExpired;
        const result = linux.openat(posix.AT.FDCWD, path, .{
            .ACCMODE = .RDONLY,
            .NONBLOCK = true,
            .CLOEXEC = true,
            .NOFOLLOW = true,
            .NOCTTY = true,
        }, 0);
        switch (linux.errno(result)) {
            .SUCCESS => return @intCast(result),
            .INTR => {
                if (custody.nowMs() >= deadline_ms) return error.DeadlineExpired;
            },
            .NOENT => return error.PathMissing,
            .LOOP => return error.InvalidPath,
            else => return error.OpenFailed,
        }
    }
}

fn waitFifo(fd: i32, deadline_ms: u64) !void {
    while (true) {
        const now = custody.nowMs();
        if (now >= deadline_ms) return error.DeadlineExpired;
        const timeout: i32 = @intCast(@min(deadline_ms - now, std.math.maxInt(i32)));
        var pfd = linux.pollfd{ .fd = fd, .events = linux.POLL.IN, .revents = 0 };
        const rc = linux.poll(@ptrCast(&pfd), 1, timeout);
        switch (linux.errno(rc)) {
            .INTR => continue,
            .SUCCESS => {
                if (custody.nowMs() >= deadline_ms) return error.DeadlineExpired;
                if (rc == 0) continue;
                if ((pfd.revents & linux.POLL.NVAL) != 0) return error.InvalidDescriptor;
                if ((pfd.revents & linux.POLL.ERR) != 0) return error.PollFailed;
                if ((pfd.revents & (linux.POLL.IN | linux.POLL.HUP)) != 0) return;
            },
            else => return error.PollFailed,
        }
    }
}

test "custody CRL source accepts EOF at the limit and rejects one byte over" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "crl", .data = "1234" });
    const path = try std.fmt.allocPrint(std.testing.allocator, ".zig-cache/tmp/{s}/crl", .{tmp.sub_path});
    defer std.testing.allocator.free(path);

    const exact = try readUntil(std.testing.allocator, path, 4, custody.nowMs() + 1000);
    defer std.testing.allocator.free(exact);
    try std.testing.expectEqualStrings("1234", exact);
    try std.testing.expectError(error.CrlTooLarge, readUntil(std.testing.allocator, path, 3, custody.nowMs() + 1000));
}

test "custody CRL source enforces deadline, path, type, and strict completion" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    try std.testing.expectError(error.InvalidPath, readUntil(std.testing.allocator, "bad\x00path", 8, custody.nowMs() + 1000));

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const missing = try std.fmt.allocPrint(std.testing.allocator, ".zig-cache/tmp/{s}/missing", .{tmp.sub_path});
    defer std.testing.allocator.free(missing);
    try std.testing.expectError(error.DeadlineExpired, readUntil(std.testing.allocator, missing, 8, custody.nowMs()));
    try std.testing.expectError(error.PathMissing, readUntil(std.testing.allocator, missing, 8, custody.nowMs() + 1000));
    const path = try std.fmt.allocPrint(std.testing.allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer std.testing.allocator.free(path);
    try std.testing.expectError(error.UnsupportedFileType, readUntil(std.testing.allocator, path, 8, custody.nowMs() + 1000));
}

test "custody CRL source allocation failures free scratch and retry cleanly" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "crl", .data = "signed-crl" });
    const path = try std.fmt.allocPrint(std.testing.allocator, ".zig-cache/tmp/{s}/crl", .{tmp.sub_path});
    defer std.testing.allocator.free(path);

    var observed_success = false;
    for (0..4) |fail_index| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index });
        const result = readUntil(failing.allocator(), path, 32, custody.nowMs() + 1000);
        if (result) |bytes| {
            defer failing.allocator().free(bytes);
            try std.testing.expectEqualStrings("signed-crl", bytes);
            observed_success = true;
            break;
        } else |err| {
            try std.testing.expect(err == error.OutOfMemory);
            try std.testing.expectEqual(@as(usize, 0), failing.allocated_bytes - failing.freed_bytes);
        }
    }
    try std.testing.expect(observed_success);
}

test "custody CRL source waits for FIFO writer and drains through writer EOF" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try std.fmt.allocPrint(std.testing.allocator, ".zig-cache/tmp/{s}/crl-pipe", .{tmp.sub_path});
    defer std.testing.allocator.free(path);
    const z_path = try std.testing.allocator.dupeSentinel(u8, path, 0);
    defer std.testing.allocator.free(z_path);
    const made = linux.mknodat(posix.AT.FDCWD, z_path, posix.S.IFIFO | 0o600, 0);
    if (posix.errno(made) != .SUCCESS) return error.FifoCreateFailed;

    const writer = try std.Thread.spawn(.{}, writeFifoBytes, .{ z_path, "signed-crl" });
    defer writer.join();
    const bytes = try readUntil(std.testing.allocator, path, 16, custody.nowMs() + 2000);
    defer std.testing.allocator.free(bytes);
    try std.testing.expectEqualStrings("signed-crl", bytes);

    try std.testing.expectError(error.DeadlineExpired, readUntil(std.testing.allocator, path, 16, custody.nowMs() + 8));

    const empty_path = try std.fmt.allocPrint(std.testing.allocator, ".zig-cache/tmp/{s}/empty-pipe", .{tmp.sub_path});
    defer std.testing.allocator.free(empty_path);
    const empty_z_path = try std.testing.allocator.dupeSentinel(u8, empty_path, 0);
    defer std.testing.allocator.free(empty_z_path);
    const empty_made = linux.mknodat(posix.AT.FDCWD, empty_z_path, posix.S.IFIFO | 0o600, 0);
    if (posix.errno(empty_made) != .SUCCESS) return error.FifoCreateFailed;
    const empty_writer = try std.Thread.spawn(.{}, writeFifoBytes, .{ empty_z_path, "" });
    defer empty_writer.join();
    const empty = try readUntil(std.testing.allocator, empty_path, 16, custody.nowMs() + 2000);
    defer std.testing.allocator.free(empty);
    try std.testing.expectEqual(@as(usize, 0), empty.len);
}

fn writeFifoBytes(path: [:0]const u8, data: []const u8) void {
    const deadline = custody.nowMs() +| 1000;
    while (custody.nowMs() < deadline) {
        const opened = linux.openat(posix.AT.FDCWD, path, .{ .ACCMODE = .WRONLY, .NONBLOCK = true, .CLOEXEC = true }, 0);
        switch (linux.errno(opened)) {
            .SUCCESS => {
                const fd: i32 = @intCast(opened);
                defer _ = linux.close(fd);
                if (data.len != 0) _ = linux.write(fd, data.ptr, data.len);
                return;
            },
            .NXIO => {
                var ignored = linux.pollfd{ .fd = -1, .events = 0, .revents = 0 };
                _ = linux.poll(@ptrCast(&ignored), 1, 1);
            },
            .INTR => continue,
            else => return,
        }
    }
}
