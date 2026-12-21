// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded local worker pool for the experimental Armor custody provider.
//! This module owns only inherited local channels and opaque handler context.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const posix = std.posix;
const channel_mod = @import("armor_custody_channel.zig");
const admission = @import("armor_custody_admission.zig");

const Channel = channel_mod.Channel;
const admission_timeout_ms: u64 = 30_000;
const thread_stack_size: usize = 2 * 1024 * 1024;

pub const max_admissions: u32 = 65_535;
pub const max_workers: u8 = 8;

pub const Outcome = enum(u8) {
    signed = 1,
    cancelled = 2,
    failed = 3,
};

const Task = struct {
    channel: Channel,
    ordinal: u32,
    admitted_ms: u64,
};

fn PoolState(comptime Context: type, comptime handler: anytype) type {
    return struct {
        const Self = @This();

        io: std.Io,
        control: *const Channel,
        reserved_fd: ?i32 = null,
        context: Context,
        count: u32,
        next_ordinal: u32 = 1,
        admission_mutex: std.Io.Mutex = .init,
        active_mutex: std.Io.Mutex = .init,
        active_fds: [max_workers]i32 = @splat(-1),
        control_failed: std.atomic.Value(bool) = .init(false),
        handler_failed: std.atomic.Value(bool) = .init(false),

        fn lock(self: *Self, mutex: *std.Io.Mutex) void {
            mutex.lockUncancelable(self.io);
        }

        fn unlock(self: *Self, mutex: *std.Io.Mutex) void {
            mutex.unlock(self.io);
        }

        fn failControl(self: *Self) void {
            self.control_failed.store(true, .release);
        }

        /// Take the next endpoint while holding the admission lane. The active
        /// endpoint table has its own lock and is never held across I/O.
        fn admit(self: *Self, worker_index: usize) !?Task {
            self.lock(&self.admission_mutex);
            defer self.unlock(&self.admission_mutex);
            errdefer self.failControl();

            if (self.control_failed.load(.acquire) or self.next_ordinal > self.count)
                return null;

            const ordinal = self.next_ordinal;
            const receive_deadline_ms = channel_mod.nowMs() +| admission_timeout_ms;
            var channel = try admission.receiveEndpoint(self.control, ordinal, receive_deadline_ms);
            errdefer channel.close();
            // The issuer witness is owned for the whole signer lifetime.
            if (self.reserved_fd) |fd| {
                if (try admission.sameEndpoint(channel.fd, fd)) return error.ReservedEndpoint;
            }

            const admitted_ms = channel_mod.nowMs();
            if (self.control_failed.load(.acquire)) return error.AdmissionAborted;

            self.lock(&self.active_mutex);
            defer self.unlock(&self.active_mutex);

            for (self.active_fds) |fd| {
                if (fd >= 0 and try admission.sameEndpoint(channel.fd, fd)) {
                    return error.DuplicateEndpoint;
                }
            }

            if (self.active_fds[worker_index] >= 0) return error.ActiveSlotOccupied;
            self.active_fds[worker_index] = channel.fd;
            self.next_ordinal += 1;
            return .{ .channel = channel, .ordinal = ordinal, .admitted_ms = admitted_ms };
        }

        /// Remove a completed channel and close it while holding the table lock,
        /// preventing a reused descriptor from racing an endpoint comparison.
        fn finishChannel(self: *Self, worker_index: usize, channel: *Channel) void {
            self.lock(&self.active_mutex);
            defer self.unlock(&self.active_mutex);

            if (self.active_fds[worker_index] == channel.fd)
                self.active_fds[worker_index] = -1;
            channel.close();
        }

        fn workerMain(self: *Self, worker_index: usize) void {
            while (true) {
                const task = (self.admit(worker_index) catch return) orelse return;
                var channel = task.channel;
                const handler_deadline_ms = task.admitted_ms +| admission_timeout_ms;
                const outcome = handler(self.context, &channel, task.ordinal, handler_deadline_ms) catch Outcome.failed;
                if (outcome == .failed) self.handler_failed.store(true, .release);

                self.finishChannel(worker_index, &channel);

                var report: [9]u8 = undefined;
                @memcpy(report[0..4], "AR01");
                std.mem.writeInt(u32, report[4..8], task.ordinal, .big);
                report[8] = @backingInt(outcome);
                self.control.send(&report, channel_mod.nowMs() +| admission_timeout_ms) catch {
                    self.failControl();
                    return;
                };
            }
        }
    };
}

/// Run a bounded number of local custody handlers.
///
/// The caller retains ownership of `control`. Each successful admission moves
/// its received endpoint into this pool, which closes it before reporting the
/// handler outcome. Handler errors become `.failed`; all admitted work is
/// drained before this function returns.
pub fn run(io: std.Io, control: *const Channel, count: u32, reserved_fd: ?i32, context: anytype, comptime handler: anytype) !void {
    if (comptime builtin.os.tag != .linux) return error.UnsupportedPlatform;
    if (count == 0 or count > max_admissions) return error.InvalidCount;
    if (control.fd < 0) return error.InvalidDescriptor;

    const State = PoolState(@TypeOf(context), handler);
    var state: State = .{
        .io = io,
        .control = control,
        .reserved_fd = reserved_fd,
        .context = context,
        .count = count,
    };
    var threads: [max_workers]std.Thread = undefined;
    var started: usize = 0;
    var joined: usize = 0;
    defer while (joined < started) {
        threads[joined].join();
        joined += 1;
    };

    state.lock(&state.admission_mutex);
    var admission_locked = true;
    defer if (admission_locked) state.unlock(&state.admission_mutex);

    const capacity: usize = @intCast(@min(@as(u32, max_workers), count));
    for (0..capacity) |worker_index| {
        threads[started] = std.Thread.spawn(
            .{ .stack_size = thread_stack_size },
            State.workerMain,
            .{ &state, worker_index },
        ) catch |err| {
            state.failControl();
            return err;
        };
        started += 1;
    }

    var announcement: [9]u8 = undefined;
    @memcpy(announcement[0..4], "AV01");
    std.mem.writeInt(u32, announcement[4..8], count, .big);
    announcement[8] = @intCast(capacity);
    control.send(&announcement, channel_mod.nowMs() +| admission_timeout_ms) catch |err| {
        state.failControl();
        return err;
    };
    state.unlock(&state.admission_mutex);
    admission_locked = false;

    while (joined < started) {
        threads[joined].join();
        joined += 1;
    }

    if (state.control_failed.load(.acquire)) return error.ControlFailed;
    if (state.handler_failed.load(.acquire)) return error.WorkerFailed;
}

test "custody pool validates count before announcing" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    try std.testing.expectError(error.InvalidCount, run(std.testing.io, &Channel{}, 0, null, {}, no_op));
    try std.testing.expectError(error.InvalidCount, run(std.testing.io, &Channel{}, max_admissions + 1, null, {}, no_op));
}

fn no_op(_: void, _: *Channel, _: u32, _: u64) !Outcome {
    return .signed;
}

const pool_test_count = 3;

const PoolTestContext = struct {
    called: [pool_test_count]std.atomic.Value(bool) = .{
        .init(false),
        .init(false),
        .init(false),
    },
};

fn poolTestHandler(context: *PoolTestContext, channel: *Channel, ordinal: u32, deadline_ms: u64) !Outcome {
    if (channel.fd < 3 or ordinal == 0 or ordinal > pool_test_count or deadline_ms <= channel_mod.nowMs())
        return error.BadTestInput;
    context.called[ordinal - 1].store(true, .release);
    if (ordinal == 2) return error.InjectedHandlerFailure;
    return .signed;
}

const SupervisorTest = struct {
    control: *const Channel,
    endpoint_fds: [pool_test_count]i32,
    failed: *std.atomic.Value(bool),

    fn run(self: *SupervisorTest) void {
        var announcement: [9]u8 = undefined;
        const announcement_len = self.control.receive(&announcement, channel_mod.nowMs() + 5000) catch {
            self.fail();
            return;
        };
        if (announcement_len.len != announcement.len or
            !std.mem.eql(u8, announcement[0..4], "AV01") or
            std.mem.readInt(u32, announcement[4..8], .big) != pool_test_count or
            announcement[8] != pool_test_count)
        {
            self.fail();
            return;
        }

        for (self.endpoint_fds, 0..) |fd, index| {
            sendTestEndpoint(self.control.fd, @intCast(index + 1), fd) catch {
                self.fail();
                return;
            };
        }

        var seen: [pool_test_count]bool = @splat(false);
        for (0..pool_test_count) |_| {
            var report: [9]u8 = undefined;
            const report_len = self.control.receive(&report, channel_mod.nowMs() + 5000) catch {
                self.fail();
                return;
            };
            if (report_len.len != report.len or !std.mem.eql(u8, report[0..4], "AR01")) {
                self.fail();
                return;
            }
            const ordinal = std.mem.readInt(u32, report[4..8], .big);
            if (ordinal == 0 or ordinal > pool_test_count or seen[ordinal - 1]) {
                self.fail();
                return;
            }
            seen[ordinal - 1] = true;
            const expected: Outcome = if (ordinal == 2) .failed else .signed;
            if (report[8] != @backingInt(expected)) {
                self.fail();
                return;
            }
        }
    }

    fn fail(self: *SupervisorTest) void {
        self.failed.store(true, .release);
    }
};

test "custody pool admits in order, closes endpoints, and reports every handler result" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    const control_fds = try admission.socketPair(posix.SOCK.SEQPACKET);
    var control = try Channel.init(control_fds[0]);
    defer control.close();
    var supervisor_control = try Channel.init(control_fds[1]);
    defer supervisor_control.close();

    var endpoint_pairs: [pool_test_count][2]i32 = undefined;
    for (&endpoint_pairs) |*pair| pair.* = try admission.socketPair(posix.SOCK.SEQPACKET);
    defer for (endpoint_pairs) |pair| {
        if (pair[0] >= 0) _ = linux.close(pair[0]);
        if (pair[1] >= 0) _ = linux.close(pair[1]);
    };

    var sender_failed: std.atomic.Value(bool) = .init(false);
    var sender = SupervisorTest{
        .control = &supervisor_control,
        .endpoint_fds = .{ endpoint_pairs[0][0], endpoint_pairs[1][0], endpoint_pairs[2][0] },
        .failed = &sender_failed,
    };
    const sender_thread = try std.Thread.spawn(.{}, SupervisorTest.run, .{&sender});

    var context: PoolTestContext = .{};
    const run_result = run(std.testing.io, &control, pool_test_count, null, &context, poolTestHandler);
    sender_thread.join();
    try std.testing.expectError(error.WorkerFailed, run_result);
    try std.testing.expect(!sender_failed.load(.acquire));
    for (context.called) |called| try std.testing.expect(called.load(.acquire));

    for (&endpoint_pairs) |*pair| {
        _ = linux.close(pair[0]);
        pair[0] = -1;
        var poll_fd = linux.pollfd{ .fd = pair[1], .events = linux.POLL.HUP, .revents = 0 };
        const rc = linux.poll(@ptrCast(&poll_fd), 1, 1000);
        try std.testing.expect(posix.errno(rc) == .SUCCESS and rc == 1);
        try std.testing.expect((poll_fd.revents & linux.POLL.HUP) != 0);
    }
}

test "custody pool rejects a concurrent endpoint alias and keeps the first live channel" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    const control_fds = try admission.socketPair(posix.SOCK.SEQPACKET);
    var control = try Channel.init(control_fds[1]);
    defer control.close();
    var supervisor = try Channel.init(control_fds[0]);
    defer supervisor.close();

    const endpoint_fds = try admission.socketPair(posix.SOCK.SEQPACKET);
    defer _ = linux.close(endpoint_fds[0]);
    var peer = try Channel.init(endpoint_fds[1]);
    defer peer.close();

    var context: PoolTestContext = .{};
    const State = PoolState(*PoolTestContext, poolTestHandler);
    var state: State = .{
        .io = std.testing.io,
        .control = &control,
        .context = &context,
        .count = 2,
    };

    try sendTestEndpoint(supervisor.fd, 1, endpoint_fds[0]);
    const maybe_first = try state.admit(0);
    var first = maybe_first orelse return error.MissingEndpoint;
    defer state.finishChannel(0, &first.channel);

    try sendTestEndpoint(supervisor.fd, 2, endpoint_fds[0]);
    const descriptors_before_duplicate = countOpenDescriptors();
    const second_result = state.admit(1);
    if (second_result) |maybe_second| {
        if (maybe_second) |second| {
            var second_channel = second.channel;
            state.finishChannel(1, &second_channel);
        }
        return error.ExpectedDuplicateEndpoint;
    } else |err| {
        try std.testing.expect(err == error.DuplicateEndpoint);
    }
    try std.testing.expectEqual(descriptors_before_duplicate, countOpenDescriptors());
    try std.testing.expect(state.control_failed.load(.acquire));

    try peer.send("live", channel_mod.nowMs() + 1000);
    var output: [8]u8 = undefined;
    const packet = try first.channel.receive(&output, channel_mod.nowMs() + 1000);
    try std.testing.expectEqualStrings("live", packet);
}

test "custody admission cannot turn the issuer witness into a TLS worker" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const fds = try admission.socketPair(posix.SOCK.SEQPACKET);
    var control = try Channel.init(fds[0]);
    defer control.close();
    var supervisor = try Channel.init(fds[1]);
    defer supervisor.close();
    const pair = try admission.socketPair(posix.SOCK.SEQPACKET);
    var reserved = try Channel.init(pair[0]);
    defer reserved.close();
    var peer = try Channel.init(pair[1]);
    defer peer.close();
    var state: PoolState(void, no_op) = .{
        .io = std.testing.io,
        .control = &control,
        .reserved_fd = reserved.fd,
        .count = 1,
        .context = {},
    };
    try sendTestEndpoint(supervisor.fd, 1, reserved.fd);
    const before = countOpenDescriptors();
    try std.testing.expectError(error.ReservedEndpoint, state.admit(0));
    try std.testing.expectEqual(before, countOpenDescriptors());
    try std.testing.expect(state.control_failed.load(.acquire));
    try std.testing.expectEqual(@as(u32, 1), state.next_ordinal);
    try std.testing.expectEqual(@as(i32, -1), state.active_fds[0]);
    try peer.send("retained", channel_mod.nowMs() + 1000);
    var buf: [8]u8 = undefined;
    try std.testing.expectEqualStrings("retained", try reserved.receive(&buf, channel_mod.nowMs() + 1000));
}

fn sendTestEndpoint(control_fd: i32, ordinal: u32, endpoint_fd: i32) !void {
    var packet: [8]u8 = undefined;
    @memcpy(packet[0..4], "AC01");
    std.mem.writeInt(u32, packet[4..8], ordinal, .big);
    try admission.sendWithRights(control_fd, &packet, &.{endpoint_fd});
}

fn countOpenDescriptors() usize {
    var count: usize = 0;
    var fd: i32 = 3;
    while (fd < 1024) : (fd += 1) {
        if (posix.errno(linux.fcntl(fd, posix.F.GETFD, 0)) == .SUCCESS) count += 1;
    }
    return count;
}
