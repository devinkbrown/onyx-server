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
const Refresh = @import("armor_custody_refresh.zig").Refresh;
const Witness = @import("armor_custody_witness.zig").Client;
const Floor = @import("armor_mldsa_crl_floor.zig");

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
const witness_timeout_ms: u64 = 5_000;

// The startup thread hands the client to the storage thread, then joins
// storage before requesting a clean close. It never shares a request stream
// with a TLS handler. Both channels remain owned by run().
const RetainedIssuer = struct {
    client: Witness,
    startup_deadline_ms: ?u64,

    fn deadline(startup: ?u64, read_deadline: ?u64) u64 {
        const limit = std.math.maxInt(u64);
        return @min(wire.nowMs() +| witness_timeout_ms, startup orelse limit, read_deadline orelse limit);
    }

    fn commit(ptr: *anyopaque, encoded: *const [Floor.encoded_len]u8, read_deadline_ms: ?u64) anyerror!void {
        const self: *RetainedIssuer = @ptrCast(@alignCast(ptr));
        try self.client.commit(encoded, deadline(self.startup_deadline_ms, read_deadline_ms));
    }
};

// Never consume an acknowledgement from a TLS thread. A nonblocking poll
// detects a disconnected witness even between updates. This is an observed
// hangup check, not a guarantee that the other process will stay alive.
fn checkWitness(fd: ?i32) !void {
    const descriptor = fd orelse return;
    const poll_rdhup = 0x2000; // Linux POLLRDHUP
    var entry = linux.pollfd{ .fd = descriptor, .events = poll_rdhup, .revents = 0 };
    const rc = linux.poll(@ptrCast(&entry), 1, 0);
    if (linux.errno(rc) != .SUCCESS or rc != 0) return error.WitnessUnavailable;
}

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

// The storage thread owns the durable issuer transaction. It never holds
// the registry lock over filesystem I/O. Shutdown drains an update that
// already started, even if the requesting connection has since expired.
fn refreshMain(context: *WorkerContext) void {
    context.lock();
    defer context.unlock();
    while (context.refresh.awaitWork(context.io, &context.mutex) catch {
        context.refresh.finish(context.io, false, wire.nowMs());
        return;
    }) {
        context.unlock();
        // Never reuse a deadline across updates. Include the time spent
        // persisting the pending issuer decision in this read budget.
        var options = context.crl_options;
        if (context.refresh_timeout_ms) |budget| {
            options.refresh.?.read_deadline_ms = wire.nowMs() +| budget;
        }
        const installation = options.installRefreshWithState(
            RefreshRegistry{ .context = context },
            context.gpa,
            context.io,
            wallNow(context.io),
            context.durable,
        );
        context.lock();
        const success = if (installation) |_| true else |_| false;
        context.refresh.finish(context.io, success, wire.nowMs());
    }
}

// The issuer bytes are immutable. Serialize registry changes, leaving
// the mutex available for pin and cancellation while storage is blocked.
const RefreshRegistry = struct {
    context: *WorkerContext,

    pub fn issuerDer(self: RefreshRegistry) []const u8 {
        return self.context.issuer_der;
    }

    pub fn installCrl(self: RefreshRegistry, der: []const u8, minimum: u160, _: i64) !void {
        const context = self.context;
        context.lock();
        defer context.unlock();
        try context.registry.installCrl(der, minimum, wallNow(context.io));
    }

    pub fn rejectCrl(self: RefreshRegistry, minimum: u160) void {
        const context = self.context;
        context.lock();
        defer context.unlock();
        context.registry.rejectCrl(minimum);
    }
};

const WorkerContext = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    registry: *registry_mod.Registry,
    crl_options: crl_args.Options,
    durable: ?*crl_args.DurableState,
    scheme: SignatureScheme,
    public_scope: wire.Scope,
    issuer_der: []const u8,
    leaf_der: []const u8,
    leaf_copy: []u8,
    mutex: std.Io.Mutex = .init,
    refresh: Refresh,
    refresh_timeout_ms: ?u32 = null,
    witness_fd: ?i32 = null,

    const Sample = struct { wall: i64, monotonic: u64 };

    // Called while holding the registry lock. The same clock samples are
    // used for the subsequent registry operation without an intervening
    // unlock. Every wakeup must recheck the list, schedule and original lease.
    fn beforeUse(self: *WorkerContext, proof: bool, deadline_ms: u64) !Sample {
        while (true) {
            try checkWitness(self.witness_fd);
            const wall = wallNow(self.io);
            const now = wire.nowMs();
            if (now >= deadline_ms) return error.DeadlineExpired;
            const sample: Sample = .{ .wall = wall, .monotonic = now };
            if (self.crl_options.refresh == null) return sample;
            const expired = self.refresh.interval_ms != null and
                wall >= (self.registry.installedCrlNextUpdate() orelse return error.CrlUnavailable);
            if (!try self.refresh.needsWait(self.io, now, proof, expired)) return sample;
            try self.refresh.waitForUpdate(self.io, &self.mutex, deadline_ms);
        }
    }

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

    var scheme_text = args.next() orelse return error.InvalidArguments;
    const interval_ms = if (std.mem.eql(u8, scheme_text, "--refresh-interval-ms")) blk: {
        if (!supervised) return error.InvalidArguments;
        const interval = try parseRefreshInterval(args.next() orelse return error.InvalidArguments);
        scheme_text = args.next() orelse return error.InvalidArguments;
        break :blk interval;
    } else null;
    const refresh_timeout_ms = if (std.mem.eql(u8, scheme_text, "--refresh-timeout-ms")) blk: {
        if (!supervised) return error.InvalidArguments;
        const timeout = try parseRefreshTimeout(args.next() orelse return error.InvalidArguments);
        scheme_text = args.next() orelse return error.InvalidArguments;
        break :blk timeout;
    } else null;
    var witness_channel: wire.Channel = .{};
    defer witness_channel.close();
    const witness_fd: ?i32 = if (std.mem.eql(u8, scheme_text, "--witness-fd")) blk: {
        if (!supervised) return error.InvalidArguments;
        const fd = try wire.parseFd(args.next() orelse return error.InvalidArguments);
        if (try admission.sameEndpoint(fd, descriptors.values[0])) return error.DuplicateSocketDescriptor;
        witness_channel = try wire.Channel.init(fd);
        scheme_text = args.next() orelse return error.InvalidArguments;
        break :blk fd;
    } else null;
    const issuer_path = args.next() orelse return error.InvalidArguments;
    const leaf_path = args.next() orelse return error.InvalidArguments;
    const scheme = try wire.parseScheme(scheme_text);
    if (!isMldsaScheme(scheme)) return error.UnsupportedScheme;

    const crl_options = try crl_args.Options.parse(&args);
    if (crl_options.initial == null or crl_options.state == null or
        ((interval_ms != null or refresh_timeout_ms != null) and crl_options.refresh == null))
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

    var retained: RetainedIssuer = undefined;
    const retention: ?crl_args.Retention = if (witness_fd != null) blk: {
        var issuer_hash: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(issuer_der, &issuer_hash, .{});
        retained = .{
            .client = try Witness.init(&witness_channel, issuer_hash, RetainedIssuer.deadline(process_deadline_ms, null)),
            .startup_deadline_ms = process_deadline_ms,
        };
        break :blk .{
            .initial = retained.client.initial(),
            .context = &retained,
            .commit = RetainedIssuer.commit,
        };
    } else null;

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

    var durable_state = try crl_options.openRetainedState(&registry, io, retention);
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
    if (witness_fd != null) retained.startup_deadline_ms = null;
    var context = WorkerContext{
        .gpa = gpa,
        .io = io,
        .registry = &registry,
        .crl_options = crl_options,
        .durable = durable,
        .scheme = scheme,
        .public_scope = try wire.scope(scheme, leaf_der, issuer_der),
        .issuer_der = issuer_der,
        .leaf_der = leaf_der,
        .leaf_copy = leaf_copy,
        .refresh = try Refresh.init(interval_ms, wire.nowMs()),
        .refresh_timeout_ms = refresh_timeout_ms,
        .witness_fd = witness_fd,
    };

    // Start before advertising readiness. Wake an unused worker on exit
    // and join it before releasing the registry, issuer store or inputs.
    const refresh_thread = if (crl_options.refresh != null)
        try std.Thread.spawn(.{ .stack_size = thread_stack_size }, refreshMain, .{&context})
    else
        null;
    const serving = serve(&context, channels[0..initialized_channels], admission_count, process_deadline_ms);
    // All signing handlers are joined. Retire this process's only credential
    // before closing control, even if the public issuer transaction is stuck.
    // An earlier CRL may already have withdrawn the generation.
    context.lock();
    context.refresh.stop(io);
    registry.withdraw(generation) catch |err| switch (err) {
        error.UnknownGeneration => {},
    };
    context.unlock();
    // Public issuer state stays owned until the storage thread drains.
    for (channels[0..initialized_channels]) |*channel| channel.close();
    if (refresh_thread) |thread| {
        thread.join();
        // An idle refresh can fail independently of any worker result.
        if (context.refresh.failed()) return error.CrlRefreshFailed;
    }
    try serving;
    if (witness_fd != null) try retained.client.finish(RetainedIssuer.deadline(null, null));
}

fn serve(context: *WorkerContext, channels: []wire.Channel, admission_count: ?u32, process_deadline_ms: u64) !void {
    const io = context.io;
    const scheme = context.scheme;
    if (admission_count) |count| {
        // The startup deadline ends at activation. Subsequent admissions
        // have independent deadlines. The registry and refresh latch live
        // for the entire run, including when a worker slot becomes free.
        try requireBefore(process_deadline_ms);
        try checkWitness(context.witness_fd);
        return pool.run(io, &channels[0], count, context.witness_fd, context, processConnection);
    }

    if (channels.len == 1) {
        var outcome: Outcome = .failed;
        workerMain(context, &channels[0], 1, process_deadline_ms, &outcome);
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

    for (0..channels.len) |index| {
        threads[started] = std.Thread.spawn(
            .{ .stack_size = thread_stack_size },
            workerMain,
            .{ context, &channels[index], @as(u32, @intCast(index + 1)), process_deadline_ms, &outcomes[index] },
        ) catch break; // Unstarted slots retain their failed status.
        started += 1;
    }

    while (joined < started) {
        threads[joined].join();
        joined += 1;
    }

    var failed = false;
    for (outcomes[0..channels.len], 0..) |outcome, index| {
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
    try wire.sendReady(channel, &context.public_scope, ready_deadline_ms);

    const pin_deadline_ms = try boundedDeadline(wire.nowMs(), step_timeout_ms, deadline_ms);
    const hash_len = (try wire.receivePin(channel, &context.public_scope, pin_deadline_ms)) orelse return .cancelled;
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

        lease_deadline_ms = try boundedDeadline(wire.nowMs(), pin_lease_ms, deadline_ms);
        const clock = try context.beforeUse(false, @min(pin_deadline_ms, lease_deadline_ms));
        pinned = try context.registry.pin(.{
            .owner = owner,
            .role = .server,
            .name = localhost,
            .sni = localhost,
            .scheme = context.scheme,
            .digest_kind = digest_kind,
            .monotonic_deadline = lease_deadline_ms,
        }, clock.wall, clock.monotonic, context.leaf_copy);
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

        const clock = try context.beforeUse(true, lease_deadline_ms);
        break :blk try context.registry.sign(.{
            .pin_id = pinned.id,
            .owner = owner,
            .role = .server,
            .name = localhost,
            .sni = localhost,
            .scheme = context.scheme,
            .digest = digest,
        }, clock.wall, clock.monotonic, &signature);
    };
    pin_live = false;
    try checkWitness(context.witness_fd);
    return deliverProof(channel, context.scheme, signed, lease_deadline_ms);
}

// Signing consumes the pin. Report success only after sending a proof
// within its original lease, even if computation itself took too long.
fn deliverProof(channel: *const wire.Channel, scheme: SignatureScheme, signed: registry_mod.CertificateVerify, deadline_ms: u64) !Outcome {
    try requireBefore(deadline_ms);
    if (signed.scheme != scheme.toInt()) return error.SignatureSchemeMismatch;
    if (signed.signature.len > max_signature_bytes) return error.SignatureTooLarge;
    try wire.sendProof(channel, scheme, signed.signature, deadline_ms);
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

fn parseRefreshInterval(text: []const u8) !u32 {
    if (text.len == 0 or text[0] == '0' or text.len > 10) return error.InvalidRefreshInterval;
    for (text) |ch| if (!std.ascii.isDigit(ch)) return error.InvalidRefreshInterval;
    return std.fmt.parseUnsigned(u32, text, 10) catch return error.InvalidRefreshInterval;
}

fn parseRefreshTimeout(text: []const u8) !u32 {
    const value = parseRefreshInterval(text) catch return error.InvalidRefreshTimeout;
    if (value > process_timeout_ms) return error.InvalidRefreshTimeout;
    return value;
}

test "supervised refresh timeout is a bounded canonical duration in milliseconds" {
    const t = std.testing;
    try t.expectEqual(@as(u32, 1), try parseRefreshTimeout("1"));
    try t.expectEqual(@as(u32, 30_000), try parseRefreshTimeout("30000"));
    for ([_][]const u8{ "", "0", "01", "+1", "1_0", " 1", "30001", "4294967296" }) |text|
        try t.expectError(error.InvalidRefreshTimeout, parseRefreshTimeout(text));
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

test "witness status detects disconnection without consuming a storage result" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const pair = try admission.socketPair(std.posix.SOCK.SEQPACKET);
    var local = try wire.Channel.init(pair[0]);
    defer local.close();
    var remote = try wire.Channel.init(pair[1]);
    defer remote.close();
    try checkWitness(null);
    try checkWitness(local.fd);
    try remote.send("WA01", wire.nowMs() + 1000);
    try checkWitness(local.fd);
    var buf: [4]u8 = undefined;
    try std.testing.expectEqualStrings("WA01", try local.receive(&buf, wire.nowMs() + 1000));
    remote.close();
    try std.testing.expectError(error.WitnessUnavailable, checkWitness(local.fd));
}

test "completed proof is withheld after its lease expires" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const t = std.testing;
    const sockets = try admission.socketPair(std.posix.SOCK.SEQPACKET);
    var signer = try wire.Channel.init(sockets[0]);
    defer signer.close();
    var peer = try wire.Channel.init(sockets[1]);
    defer peer.close();
    const scheme = SignatureScheme.mldsa44;
    const proof: [std.crypto.sign.mldsa.MLDSA44.Signature.encoded_length]u8 = @splat(0);
    try t.expectError(error.DeadlineExpired, deliverProof(&signer, scheme, .{
        .scheme = scheme.toInt(),
        .signature = &proof,
    }, wire.nowMs()));
    var packet: [16]u8 = undefined;
    try t.expectError(error.DeadlineExpired, peer.receive(&packet, wire.nowMs() + 10));
}

test "a timed out proof leaves the issuer decision pending for later waiters" {
    const t = std.testing;
    var mutex: std.Io.Mutex = .init;
    var refresh = try Refresh.init(null, wire.nowMs());
    mutex.lockUncancelable(t.io);
    defer mutex.unlock(t.io);
    try t.expect(try refresh.needsWait(t.io, wire.nowMs(), true, false));
    const deadline = wire.nowMs() + 20;
    try t.expectError(error.DeadlineExpired, refresh.waitForUpdate(t.io, &mutex, deadline));
    try t.expect(wire.nowMs() >= deadline);
    try t.expect(try refresh.needsWait(t.io, wire.nowMs(), true, false));
    refresh.finish(t.io, true, wire.nowMs());
    try t.expect(!try refresh.needsWait(t.io, wire.nowMs(), true, false));
}

test "periodic update interval is positive canonical decimal milliseconds" {
    const t = std.testing;
    try t.expectEqual(@as(u32, 1), try parseRefreshInterval("1"));
    try t.expectEqual(std.math.maxInt(u32), try parseRefreshInterval("4294967295"));
    for ([_][]const u8{ "", "0", "01", "+3", "-1", "2_3", "4294967296", " 1", "2 " }) |text|
        try t.expectError(error.InvalidRefreshInterval, parseRefreshInterval(text));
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
