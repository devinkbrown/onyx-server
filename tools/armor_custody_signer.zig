// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Dedicated non-networked ML-DSA TLS CertificateVerify signer worker.
//!
//! The worker accepts one seed-only RFC 9881 PrivateKeyInfo on timed stdin,
//! validates it against the configured localhost server leaf, and serves one
//! pinned CertificateVerify operation per supervisor-provisioned channel.
//! The default uses inherited endpoints. With --admit, a trusted local
//! supervisor supplies a fresh one-shot endpoint for each new handshake.

const std = @import("std");
const builtin = @import("builtin");
const onyx_server = @import("onyx_server");
const registry_mod = @import("armor_mldsa_registry.zig");
const crl_args = @import("armor_mldsa_crl_args.zig");
const wire = @import("armor_custody_protocol.zig");
const admission = @import("armor_custody_admission.zig");
const pool = @import("armor_custody_pool.zig");

const linux = std.os.linux;
const SignatureScheme = onyx_server.proto.tls_signature_scheme.SignatureScheme;
const private_key_info_len: usize = 54;
const max_private_input_len: usize = private_key_info_len + 1;
const max_signature_bytes: usize = std.crypto.sign.mldsa.MLDSA87.Signature.encoded_length;
const localhost = "localhost";
const process_timeout_ms: u64 = 30_000;
const step_timeout_ms: u64 = 10_000;
const pin_lease_ms: u64 = 10_000;
const thread_stack_size: usize = 2 * 1024 * 1024;

const Outcome = pool.Outcome;
comptime {
    if (pool.max_workers > registry_mod.max_pins)
        @compileError("admission pool exceeds the registry's selection capacity");
}

const FdList = struct {
    // Keep the first over-limit descriptor too, so rejection cleanup can close
    // the accepted prefix and the descriptor that crossed the bound.
    values: [registry_mod.max_pins + 1]i32 = undefined,
    len: usize = 0,
};

const RefreshState = enum { ready, pending, failed };

const WorkerContext = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    registry: *registry_mod.Registry,
    crl_options: crl_args.Options,
    durable: ?*crl_args.DurableState,
    scheme: SignatureScheme,
    issuer_der: []const u8,
    leaf_der: []const u8,
    leaf_copy: []u8,
    mutex: std.Io.Mutex = .init,
    refresh_state: RefreshState,

    fn lock(self: *WorkerContext) void {
        self.mutex.lockUncancelable(self.io);
    }

    fn unlock(self: *WorkerContext) void {
        self.mutex.unlock(self.io);
    }
};

pub fn main(init: std.process.Init) void {
    run(init) catch {
        // This process handles private key input. Keep failures generic and
        // bounded; never print keys, digests, signatures, or configured paths.
        std.debug.print("armor_custody_signer: failed\n", .{});
        std.process.exit(1);
    };
}

fn run(init: std.process.Init) !void {
    if (builtin.os.tag != .linux) return error.UnsupportedPlatform;

    const gpa = init.gpa;
    const io = init.io;
    const start_ms = wire.nowMs();
    const process_deadline_ms = try addDeadline(start_ms, process_timeout_ms);

    var args = try std.process.Args.iterateAllocator(init.minimal.args, gpa);
    defer args.deinit();
    _ = args.next() orelse return error.InvalidArguments;

    const first = args.next() orelse return error.InvalidArguments;
    const supervised = std.mem.eql(u8, first, "--admit");
    const fd_text = if (supervised) args.next() orelse return error.InvalidArguments else first;
    var descriptors: FdList = .{};
    var channels: [registry_mod.max_pins]wire.Channel = undefined;
    var initialized_channels: usize = 0;
    defer {
        for (channels[0..initialized_channels]) |*channel| channel.close();
        for (descriptors.values[initialized_channels..descriptors.len]) |fd| closeFd(fd);
    }
    try parseFdListInto(fd_text, &descriptors);
    const admission_count = if (supervised) blk: {
        if (descriptors.len != 1) return error.InvalidControlDescriptor;
        break :blk try parseAdmissionCount(args.next() orelse return error.InvalidArguments);
    } else null;

    const scheme_text = args.next() orelse return error.InvalidArguments;
    const issuer_path = args.next() orelse return error.InvalidArguments;
    const leaf_path = args.next() orelse return error.InvalidArguments;
    const scheme = try wire.parseScheme(scheme_text);
    if (!isMldsaScheme(scheme)) return error.UnsupportedScheme;

    const crl_options = try crl_args.Options.parse(&args);
    if (crl_options.initial == null or crl_options.state == null)
        return error.InvalidCrlOptions;

    for (descriptors.values[0..descriptors.len], 0..) |fd, index| {
        channels[index] = try wire.Channel.init(fd);
        initialized_channels += 1;
    }
    try validateDistinctEndpoints(descriptors.values[0..descriptors.len]);

    const issuer_der = try wire.readCertificate(gpa, io, issuer_path);
    defer gpa.free(issuer_der);
    const leaf_der = try wire.readCertificate(gpa, io, leaf_path);
    defer gpa.free(leaf_der);
    try requireBefore(process_deadline_ms);

    var key_input: [max_private_input_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &key_input);
    const input_deadline_ms = try boundedDeadline(wire.nowMs(), step_timeout_ms, process_deadline_ms);
    const input_len = try readPrivateKeyInfo(&key_input, input_deadline_ms);
    if (input_len != private_key_info_len) return error.InvalidPrivateKeyInfo;
    try requireBefore(process_deadline_ms);

    var registry = try registry_mod.Registry.init(
        gpa,
        .{ .role = .server, .dns = localhost, .scheme = scheme },
        localhost,
        issuer_der,
        wallNow(io),
    );
    defer registry.deinit();

    var durable_state = try crl_options.openState(&registry, io);
    defer if (durable_state) |*state| state.close(io);
    const durable = if (durable_state) |*state| state else return error.CrlStateRequired;
    try crl_options.installInitialWithState(&registry, gpa, io, wallNow(io), durable);
    try requireBefore(process_deadline_ms);

    const generation = registry.stage(
        leaf_der,
        key_input[0..private_key_info_len],
        wallNow(io),
    ) catch |err| {
        std.crypto.secureZero(u8, &key_input);
        return err;
    };
    std.crypto.secureZero(u8, &key_input);
    try requireBefore(process_deadline_ms);
    try registry.activate(generation, wallNow(io));
    try requireBefore(process_deadline_ms);

    const leaf_copy = try gpa.alloc(u8, leaf_der.len);
    defer gpa.free(leaf_copy);
    var context = WorkerContext{
        .gpa = gpa,
        .io = io,
        .registry = &registry,
        .crl_options = crl_options,
        .durable = durable,
        .scheme = scheme,
        .issuer_der = issuer_der,
        .leaf_der = leaf_der,
        .leaf_copy = leaf_copy,
        .refresh_state = if (crl_options.refresh == null) .ready else .pending,
    };

    if (admission_count) |count| {
        // The startup deadline ends at activation. Subsequent admissions
        // have independent deadlines. The registry and refresh latch live
        // for the entire run, including when a worker slot becomes free.
        try requireBefore(process_deadline_ms);
        return pool.run(io, &channels[0], count, &context, processConnection);
    }

    if (descriptors.len == 1) {
        const outcome = try processConnection(&context, &channels[0], 1, process_deadline_ms);
        channels[0].close();
        return writeOutcome(io, outcome, scheme);
    }

    var outcomes: [registry_mod.max_pins]Outcome = @splat(.failed);
    var threads: [registry_mod.max_pins]std.Thread = undefined;
    var started: usize = 0;
    var joined: usize = 0;
    defer while (joined < started) {
        threads[joined].join();
        joined += 1;
    };

    for (0..descriptors.len) |index| {
        threads[started] = std.Thread.spawn(
            .{ .stack_size = thread_stack_size },
            workerMain,
            .{ &context, &channels[index], @as(u32, @intCast(index + 1)), process_deadline_ms, &outcomes[index] },
        ) catch break; // Unstarted slots retain their failed status.
        started += 1;
    }

    while (joined < started) {
        threads[joined].join();
        joined += 1;
    }

    var failed = false;
    for (outcomes[0..descriptors.len], 0..) |outcome, index| {
        try writeBatchOutcome(io, index + 1, outcome, scheme);
        if (outcome == .failed) failed = true;
    }
    if (failed) return error.WorkerFailed;
}

fn workerMain(context: *WorkerContext, channel: *wire.Channel, ordinal: u32, deadline_ms: u64, outcome: *Outcome) void {
    defer channel.close();
    outcome.* = processConnection(context, channel, ordinal, deadline_ms) catch .failed;
}

fn processConnection(context: *WorkerContext, channel: *const wire.Channel, ordinal: u32, deadline_ms: u64) !Outcome {
    // The owner names an admission, never the reusable thread or FD.
    const owner: registry_mod.OwnerId = ordinal;
    try requireBefore(deadline_ms);
    const ready_deadline_ms = try boundedDeadline(wire.nowMs(), step_timeout_ms, deadline_ms);
    try wire.sendReady(channel, context.scheme, context.leaf_der, context.issuer_der, ready_deadline_ms);

    const pin_deadline_ms = try boundedDeadline(wire.nowMs(), step_timeout_ms, deadline_ms);
    const hash_len = (try wire.receivePin(
        channel,
        context.scheme,
        context.leaf_der,
        context.issuer_der,
        pin_deadline_ms,
    )) orelse return .cancelled;
    const digest_kind: registry_mod.DigestKind = switch (hash_len) {
        32 => .sha256,
        48 => .sha384,
        else => return error.UnsupportedDigestLength,
    };

    var pinned: registry_mod.Pinned = undefined;
    var pin_live = false;
    var lease_deadline_ms: u64 = undefined;
    defer if (pin_live) cancelPin(context, pinned.id, owner);
    {
        context.lock();
        defer context.unlock();

        const pin_start_ms = wire.nowMs();
        lease_deadline_ms = try boundedDeadline(pin_start_ms, pin_lease_ms, deadline_ms);
        pinned = try context.registry.pin(.{
            .owner = owner,
            .role = .server,
            .name = localhost,
            .sni = localhost,
            .scheme = context.scheme,
            .digest_kind = digest_kind,
            .monotonic_deadline = lease_deadline_ms,
        }, wallNow(context.io), pin_start_ms, context.leaf_copy);
        pin_live = true;
        if (pinned.leaf_len != context.leaf_der.len or
            !std.mem.eql(u8, context.leaf_copy, context.leaf_der)) return error.PinnedCertificateMismatch;
    }

    try wire.sendPinned(channel, hash_len, lease_deadline_ms);
    const digest = (try wire.receiveDigest(channel, hash_len, lease_deadline_ms)) orelse return .cancelled;

    var signature: [max_signature_bytes]u8 = undefined;
    const signed = blk: {
        context.lock();
        defer context.unlock();

        if (wire.nowMs() >= lease_deadline_ms) return error.DeadlineExpired;
        if (context.refresh_state == .pending) {
            // A failure latch is installed before CRL I/O can release another
            // worker into proof generation.
            context.refresh_state = .failed;
            context.crl_options.installRefreshWithState(
                context.registry,
                context.gpa,
                context.io,
                wallNow(context.io),
                context.durable,
            ) catch return error.CrlRefreshFailed;
            context.refresh_state = .ready;
        }
        if (context.refresh_state == .failed) return error.CrlRefreshFailed;

        const wall_now = wallNow(context.io);
        const monotonic_now = wire.nowMs();
        if (monotonic_now >= lease_deadline_ms) return error.DeadlineExpired;
        break :blk try context.registry.sign(.{
            .pin_id = pinned.id,
            .owner = owner,
            .role = .server,
            .name = localhost,
            .sni = localhost,
            .scheme = context.scheme,
            .digest = digest,
        }, wall_now, monotonic_now, &signature);
    };
    pin_live = false;
    if (wire.nowMs() >= lease_deadline_ms) return error.DeadlineExpired;
    if (signed.scheme != context.scheme.toInt()) return error.SignatureSchemeMismatch;
    if (signed.signature.len > signature.len) return error.SignatureTooLarge;

    try wire.sendProof(channel, context.scheme, signed.signature, lease_deadline_ms);
    return .signed;
}

fn readPrivateKeyInfo(destination: *[max_private_input_len]u8, deadline_ms: u64) !usize {
    var used: usize = 0;
    while (true) {
        try waitReadable(0, deadline_ms);
        try requireBefore(deadline_ms);
        const rc = linux.read(0, destination[used..].ptr, destination.len - used);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .INTR, .AGAIN => continue,
            else => return error.PrivateInputReadFailed,
        }
        if (rc == 0) {
            try requireBefore(deadline_ms);
            return used;
        }
        used += rc;
        if (used == destination.len) return error.InvalidPrivateKeyInfo;
    }
}

fn waitReadable(fd: i32, deadline_ms: u64) !void {
    while (true) {
        const now_ms = wire.nowMs();
        if (now_ms >= deadline_ms) return error.PrivateInputTimeout;
        const remaining_ms = deadline_ms - now_ms;
        const timeout_ms: i32 = @intCast(@min(remaining_ms, @as(u64, std.math.maxInt(i32))));
        var descriptors = [_]linux.pollfd{.{
            .fd = fd,
            .events = linux.POLL.IN,
            .revents = 0,
        }};
        const rc = linux.poll(&descriptors, descriptors.len, timeout_ms);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.PrivateInputPollFailed,
        }
        if (rc == 0) continue;
        const events = descriptors[0].revents;
        if (events & linux.POLL.NVAL != 0) return error.PrivateInputDescriptorInvalid;
        if (events & (linux.POLL.IN | linux.POLL.HUP | linux.POLL.ERR) != 0) return;
        return error.PrivateInputPollFailed;
    }
}

fn cancelPin(context: *WorkerContext, pin_id: registry_mod.PinId, owner: registry_mod.OwnerId) void {
    context.lock();
    defer context.unlock();
    context.registry.cancel(pin_id, owner, wire.nowMs()) catch {};
}

fn addDeadline(start_ms: u64, duration_ms: u64) !u64 {
    return std.math.add(u64, start_ms, duration_ms) catch error.InvalidDeadline;
}

fn boundedDeadline(start_ms: u64, duration_ms: u64, process_deadline_ms: u64) !u64 {
    const deadline_ms = @min(try addDeadline(start_ms, duration_ms), process_deadline_ms);
    if (deadline_ms <= start_ms) return error.DeadlineExpired;
    return deadline_ms;
}

fn requireBefore(deadline_ms: u64) !void {
    if (wire.nowMs() >= deadline_ms) return error.DeadlineExpired;
}

fn parseFdListInto(text: []const u8, result: *FdList) !void {
    result.len = 0;
    var parts = std.mem.splitScalar(u8, text, ',');
    while (parts.next()) |part| {
        const fd = try wire.parseFd(part);
        for (result.values[0..result.len]) |existing| {
            if (existing == fd) return error.DuplicateSocketDescriptor;
        }
        if (result.len == registry_mod.max_pins) {
            result.values[result.len] = fd;
            result.len += 1;
            return error.TooManySocketDescriptors;
        }
        result.values[result.len] = fd;
        result.len += 1;
    }
    if (result.len == 0) return error.InvalidSocketDescriptor;
}

fn parseAdmissionCount(text: []const u8) !u32 {
    if (text.len == 0 or text[0] == '0' or text.len > 5) return error.InvalidAdmissionCount;
    for (text) |ch| if (!std.ascii.isDigit(ch)) return error.InvalidAdmissionCount;
    const count = std.fmt.parseUnsigned(u32, text, 10) catch return error.InvalidAdmissionCount;
    if (count > pool.max_admissions) return error.InvalidAdmissionCount;
    return count;
}

fn validateDistinctEndpoints(fds: []const i32) !void {
    for (fds, 0..) |fd, index| {
        for (fds[0..index]) |other| {
            if (try admission.sameEndpoint(fd, other)) return error.DuplicateSocketDescriptor;
        }
    }
}

fn isMldsaScheme(scheme: SignatureScheme) bool {
    return scheme == .mldsa44 or scheme == .mldsa65 or scheme == .mldsa87;
}

fn wallNow(io: std.Io) i64 {
    return std.Io.Timestamp.now(io, .real).toSeconds();
}

fn closeFd(fd: i32) void {
    _ = linux.close(@intCast(fd));
}

fn writeOutcome(io: std.Io, outcome: Outcome, scheme: SignatureScheme) !void {
    const line = switch (outcome) {
        .failed => return error.WorkerFailed,
        .cancelled => "CANCELLED\n",
        .signed => switch (scheme) {
            .mldsa44 => "SIGNED mldsa44\n",
            .mldsa65 => "SIGNED mldsa65\n",
            .mldsa87 => "SIGNED mldsa87\n",
            else => return error.UnsupportedScheme,
        },
    };
    try std.Io.File.stdout().writeStreamingAll(io, line);
}

fn writeBatchOutcome(io: std.Io, index: usize, outcome: Outcome, scheme: SignatureScheme) !void {
    var line: [64]u8 = undefined;
    const formatted = switch (outcome) {
        .signed => try std.fmt.bufPrint(&line, "SLOT {d} SIGNED {s}\n", .{ index, @tagName(scheme) }),
        .cancelled => try std.fmt.bufPrint(&line, "SLOT {d} CANCELLED\n", .{index}),
        .failed => try std.fmt.bufPrint(&line, "SLOT {d} FAILED\n", .{index}),
    };
    try std.Io.File.stdout().writeStreamingAll(io, formatted);
}

test "supervised service requires a finite canonical admission count" {
    const t = std.testing;
    try t.expectEqual(@as(u32, 1), try parseAdmissionCount("1"));
    try t.expectEqual(pool.max_admissions, try parseAdmissionCount("65535"));
    for ([_][]const u8{ "", "0", "01", "+3", "-1", "2_3", "65536", "999999", " 1", "2 " }) |text|
        try t.expectError(error.InvalidAdmissionCount, parseAdmissionCount(text));
}

test "custody signer fd list requires one to max distinct canonical descriptors" {
    const t = std.testing;
    var list: FdList = .{};

    try parseFdListInto("3", &list);
    try t.expectEqual(@as(usize, 1), list.len);
    try t.expectEqual(@as(i32, 3), list.values[0]);

    try parseFdListInto("3,4,5", &list);
    try t.expectEqual(@as(usize, 3), list.len);
    try t.expectEqualSlices(i32, &.{ 3, 4, 5 }, list.values[0..list.len]);

    for ([_][]const u8{ "", ",3", "3,", "3,,4", "03" }) |text|
        try t.expectError(error.InvalidDescriptor, parseFdListInto(text, &list));
    try t.expectError(error.DuplicateSocketDescriptor, parseFdListInto("3,3", &list));
    try t.expectError(error.TooManySocketDescriptors, parseFdListInto("3,4,5,6,7,8,9,10,11", &list));
}

test "custody signer fd validation rejects duplicated seqpacket endpoints" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const t = std.testing;
    var fds: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0, &fds)) != .SUCCESS)
        return error.SocketPairFailed;
    defer closeFd(fds[0]);
    defer closeFd(fds[1]);

    try validateDistinctEndpoints(&fds);
    const duplicate_rc = linux.dup(fds[0]);
    if (linux.errno(duplicate_rc) != .SUCCESS) return error.DuplicateFailed;
    const duplicate: i32 = @intCast(duplicate_rc);
    defer closeFd(duplicate);

    try t.expectError(error.DuplicateSocketDescriptor, validateDistinctEndpoints(&.{ fds[0], duplicate }));
}
