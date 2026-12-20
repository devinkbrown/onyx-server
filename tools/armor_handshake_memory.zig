// SPDX-License-Identifier: AGPL-3.0-or-later

//! Socketless TLS handshake memory probe. Run directly with Zig 0.17:
//!
//!   zig run -ODebug --dep onyx_server -Mroot=tools/armor_handshake_memory.zig \
//!     -Monyx_server=src/root.zig
//!
//! Measurements are live requested allocator bytes, not RSS. Each worker owns
//! separate forwarding allocators for its client and server, while all peers
//! share one immutable trusted Ed25519 certificate fixture.

const std = @import("std");
const onyx_server = @import("onyx_server");

const tls_client = onyx_server.crypto.tls_client;
const tls_server = onyx_server.crypto.tls_server;
const tls_policy = onyx_server.crypto.tls;
const Group = onyx_server.proto.supported_groups.NamedGroup;
const Ed25519 = std.crypto.sign.Ed25519;

const FIXED_VERIFY_TIME: i64 = 1_704_067_200;
const MAX_ALLOCATOR_BYTES: usize = 8 * 1024 * 1024;
const MAX_CONCURRENCY = 8;
const ROUNDS = 3;
const BARRIER_TIMEOUT_NS: i96 = 60 * std.time.ns_per_s;
const CLIENT_ECHO = "armor-memory-client-to-server";
const SERVER_ECHO = "armor-memory-server-to-client";

const Profiles = struct {
    const x25519_only = [_]Group{.x25519};
    const x25519_hybrid_only = [_]Group{.x25519mlkem768};
    const p256_hybrid_only = [_]Group{.secp256r1mlkem768};
    const four_share_server = [_]Group{.secp256r1mlkem768};

    const values = [_]Profile{
        .{
            .name = "default",
            .client_groups = &tls_policy.default_groups,
            .server_groups = &tls_policy.default_groups,
            .expected_group = .x25519mlkem768,
        },
        .{
            .name = "x25519-only",
            .client_groups = &x25519_only,
            .server_groups = &x25519_only,
            .expected_group = .x25519,
        },
        .{
            .name = "x25519mlkem768-only",
            .client_groups = &x25519_hybrid_only,
            .server_groups = &x25519_hybrid_only,
            .expected_group = .x25519mlkem768,
        },
        .{
            .name = "secp256r1mlkem768-only",
            .client_groups = &p256_hybrid_only,
            .server_groups = &p256_hybrid_only,
            .expected_group = .secp256r1mlkem768,
        },
        .{
            .name = "four-shares-grease",
            .client_groups = &tls_policy.implemented_groups,
            .server_groups = &four_share_server,
            .expected_group = .secp256r1mlkem768,
        },
    };
};

const Profile = struct {
    name: []const u8,
    client_groups: []const Group,
    server_groups: []const Group,
    expected_group: Group,
};

const Mode = enum { direct, empty_share_hrr };

const Case = struct {
    profile: *const Profile,
    mode: Mode,

    fn at(index: usize) Case {
        return .{
            .profile = &Profiles.values[index / 2],
            .mode = if (index % 2 == 0) .direct else .empty_share_hrr,
        };
    }
};

const CASE_COUNT = Profiles.values.len * 2;
const CONCURRENCY = [_]usize{ 1, 4, 8 };

const Fixture = struct {
    der: []const u8,
    key_pair: Ed25519.KeyPair,
};

/// Counts and bounds bytes requested from the backing allocator. Resize and
/// remap preserve the live-byte ledger only when the backing operation succeeds;
/// allocator fallback copies are then charged through alloc/free as usual.
const TrackingAllocator = struct {
    backing: std.mem.Allocator = std.heap.page_allocator,
    limit: usize = MAX_ALLOCATOR_BYTES,
    live_bytes: usize = 0,
    peak_bytes: usize = 0,
    alloc_calls: usize = 0,
    resize_calls: usize = 0,
    remap_calls: usize = 0,
    free_calls: usize = 0,
    ceiling_hits: usize = 0,
    accounting_errors: usize = 0,

    fn allocator(self: *TrackingAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = alloc,
            .resize = resize,
            .remap = remap,
            .free = free,
        } };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *TrackingAllocator = @ptrCast(@alignCast(ctx));
        self.alloc_calls += 1;
        if (!self.canGrow(self.live_bytes, len)) {
            self.ceiling_hits += 1;
            return null;
        }
        const memory = self.backing.rawAlloc(len, alignment, ret_addr) orelse return null;
        self.accountGrow(len);
        return memory;
    }

    fn resize(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) bool {
        const self: *TrackingAllocator = @ptrCast(@alignCast(ctx));
        self.resize_calls += 1;
        const old_len = memory.len;
        const base = self.baseAfterFree(old_len) orelse return false;
        if (!self.canGrow(base, new_len)) {
            self.ceiling_hits += 1;
            return false;
        }
        if (!self.backing.rawResize(memory, alignment, new_len, ret_addr)) return false;
        self.live_bytes = base + new_len;
        self.recordPeak();
        return true;
    }

    fn remap(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *TrackingAllocator = @ptrCast(@alignCast(ctx));
        self.remap_calls += 1;
        const old_len = memory.len;
        const base = self.baseAfterFree(old_len) orelse return null;
        if (!self.canGrow(base, new_len)) {
            self.ceiling_hits += 1;
            return null;
        }
        const result = self.backing.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        self.live_bytes = base + new_len;
        self.recordPeak();
        return result;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *TrackingAllocator = @ptrCast(@alignCast(ctx));
        self.free_calls += 1;
        if (memory.len > self.live_bytes) {
            self.accounting_errors += 1;
            self.live_bytes = 0;
        } else {
            self.live_bytes -= memory.len;
        }
        self.backing.rawFree(memory, alignment, ret_addr);
    }

    fn canGrow(self: *const TrackingAllocator, base: usize, new_len: usize) bool {
        return base <= self.limit and new_len <= self.limit - base;
    }

    fn baseAfterFree(self: *TrackingAllocator, old_len: usize) ?usize {
        if (old_len > self.live_bytes) {
            self.accounting_errors += 1;
            return null;
        }
        return self.live_bytes - old_len;
    }

    fn accountGrow(self: *TrackingAllocator, len: usize) void {
        self.live_bytes += len;
        self.recordPeak();
    }

    fn recordPeak(self: *TrackingAllocator) void {
        self.peak_bytes = @max(self.peak_bytes, self.live_bytes);
    }
};

const StartGate = struct {
    /// 0 = hold, 1 = start, 2 = cancel because thread setup was incomplete.
    state: std.atomic.Value(u8) = .init(0),

    fn release(self: *StartGate) void {
        self.state.store(1, .release);
    }

    fn cancel(self: *StartGate) void {
        self.state.store(2, .release);
    }

    fn await(self: *const StartGate) bool {
        while (true) {
            const state = self.state.load(.acquire);
            if (state != 0) return state == 1;
            std.Thread.yield() catch {};
        }
    }
};

/// A reusable spin barrier. Its timeout bounds a broken worker round; a
/// separate start gate ensures partially spawned batches never enter it.
const Barrier = struct {
    participants: usize,
    arrived: std.atomic.Value(usize) = .init(0),
    generation: std.atomic.Value(usize) = .init(0),

    fn wait(self: *Barrier, io: std.Io) bool {
        const generation = self.generation.load(.acquire);
        const prior = self.arrived.fetchAdd(1, .acq_rel);
        if (prior + 1 == self.participants) {
            self.arrived.store(0, .monotonic);
            self.generation.store(generation + 1, .release);
            return true;
        }

        const deadline = std.Io.Clock.awake.now(io).nanoseconds + BARRIER_TIMEOUT_NS;
        while (self.generation.load(.acquire) == generation) {
            if (std.Io.Clock.awake.now(io).nanoseconds >= deadline) return false;
            std.Thread.yield() catch {};
        }
        return true;
    }
};

const Worker = struct {
    io: std.Io,
    fixture: *const Fixture,
    case: Case,
    worker_index: usize,
    concurrency: usize,
    round: usize,
    gate: *StartGate,
    barrier: *Barrier,
    certificate_chain: [1][]const u8 = undefined,
    client_allocator: TrackingAllocator = .{},
    server_allocator: TrackingAllocator = .{},
    client: tls_client.Client = undefined,
    server: tls_server.Server = undefined,
    client_ready: bool = false,
    server_ready: bool = false,
    failure: ?anyerror = null,
    verified_count: usize = 0,
    elapsed_ns: u64 = 0,
    retained_client_bytes: usize = 0,
    retained_server_bytes: usize = 0,
    residual_client_bytes: usize = 0,
    residual_server_bytes: usize = 0,

    fn execute(self: *Worker) !void {
        self.certificate_chain = .{self.fixture.der};
        self.server = try tls_server.Server.init(self.server_allocator.allocator(), .{
            .cert_chain = &self.certificate_chain,
            .signing_key = self.fixture.key_pair,
            .groups = self.case.profile.server_groups,
            .alpn_protocols = &.{"irc"},
            .enable_session_tickets = false,
            .now_unix_seconds = FIXED_VERIFY_TIME,
        });
        self.server_ready = true;
        self.client = try tls_client.Client.init(self.client_allocator.allocator(), .{
            .server_name = "localhost",
            .trust_anchors = &self.certificate_chain,
            .groups = self.case.profile.client_groups,
            .initial_share_count = if (self.case.mode == .empty_share_hrr) 0 else self.case.profile.client_groups.len,
            .alpn_protocols = &.{"irc"},
            .now_unix_seconds = FIXED_VERIFY_TIME,
            .grease = true,
        });
        self.client_ready = true;
        try self.driveHandshakeAndEcho();
        self.verified_count = 1;
    }

    fn driveHandshakeAndEcho(self: *Worker) !void {
        const ca = self.client_allocator.allocator();
        const sa = self.server_allocator.allocator();

        const hello1 = try self.client.start();
        defer ca.free(hello1);
        const first_flight = switch (try self.server.feed(hello1)) {
            .bytes_to_send => |bytes| bytes,
            .need_more => return error.MissingServerFlight,
        };
        defer sa.free(first_flight);

        var final_server_flight = first_flight;
        var retry_server_flight: ?[]u8 = null;
        defer if (retry_server_flight) |bytes| sa.free(bytes);
        if (self.case.mode == .empty_share_hrr) {
            if (!self.server.hrr_sent) return error.ExpectedHelloRetryRequest;
            const hello2 = switch (try self.client.feed(first_flight)) {
                .bytes_to_send => |bytes| bytes,
                .need_more => return error.MissingSecondClientHello,
            };
            defer ca.free(hello2);
            retry_server_flight = switch (try self.server.feed(hello2)) {
                .bytes_to_send => |bytes| bytes,
                .need_more => return error.MissingRetryServerFlight,
            };
            final_server_flight = retry_server_flight.?;
        } else if (self.server.hrr_sent) {
            return error.UnexpectedHelloRetryRequest;
        }

        const client_finished = switch (try self.client.feed(final_server_flight)) {
            .bytes_to_send => |bytes| bytes,
            .need_more => return error.MissingClientFinished,
        };
        defer ca.free(client_finished);
        switch (try self.server.feed(client_finished)) {
            .need_more => {},
            .bytes_to_send => |bytes| {
                defer sa.free(bytes);
                return error.UnexpectedPostFinishedFlight;
            },
        }

        if (!self.client.handshakeDone() or !self.server.handshakeDone()) return error.IncompleteHandshake;
        const session = self.client.sessionInfo() orelse return error.MissingSessionInfo;
        if (session.group.toInt() != self.case.profile.expected_group.toInt() or
            self.server.selected_group.toInt() != self.case.profile.expected_group.toInt()) return error.WrongNegotiatedGroup;
        if (session.hello_retry_request != (self.case.mode == .empty_share_hrr) or
            self.server.hrr_sent != (self.case.mode == .empty_share_hrr)) return error.WrongRetryState;
        if (session.proof_source != .x509 or session.peer_signature != .ed25519) return error.UnverifiedX509Peer;
        const certificate = session.certificate orelse return error.MissingVerifiedCertificate;
        if (certificate.presented_count != 1 or certificate.leaf_not_after_unix <= FIXED_VERIFY_TIME)
            return error.InvalidVerifiedCertificate;
        if (session.resumed or session.alpn == null or !std.mem.eql(u8, session.alpn.?, "irc"))
            return error.UnexpectedSessionPolicy;
        const selected_alpn = self.server.selectedAlpn() orelse return error.MissingServerAlpn;
        if (!std.mem.eql(u8, selected_alpn, "irc")) return error.UnexpectedServerAlpn;

        const down = try self.server.encrypt(SERVER_ECHO);
        defer sa.free(down);
        const down_plain = try self.client.decrypt(down);
        defer ca.free(down_plain);
        if (!std.mem.eql(u8, down_plain, SERVER_ECHO)) return error.ServerEchoMismatch;

        const up = try self.client.encrypt(CLIENT_ECHO);
        defer ca.free(up);
        const up_plain = try self.server.decrypt(up);
        defer sa.free(up_plain);
        if (!std.mem.eql(u8, up_plain, CLIENT_ECHO)) return error.ClientEchoMismatch;
    }

    fn destroyEngines(self: *Worker) void {
        if (self.client_ready) {
            self.client.deinit();
            self.client_ready = false;
        }
        if (self.server_ready) {
            self.server.deinit();
            self.server_ready = false;
        }
    }
};

fn workerMain(worker: *Worker) void {
    if (!worker.gate.await()) return;
    const started = std.Io.Clock.awake.now(worker.io);
    worker.execute() catch |err| {
        worker.failure = err;
        worker.destroyEngines();
    };
    worker.elapsed_ns = @intCast(started.durationTo(std.Io.Clock.awake.now(worker.io)).nanoseconds);

    if (!worker.barrier.wait(worker.io)) {
        worker.failure = error.ReadyBarrierTimeout;
        worker.destroyEngines();
        return;
    }
    worker.retained_client_bytes = worker.client_allocator.live_bytes;
    worker.retained_server_bytes = worker.server_allocator.live_bytes;
    if (!worker.barrier.wait(worker.io)) {
        worker.failure = error.SnapshotBarrierTimeout;
        worker.destroyEngines();
        return;
    }

    worker.destroyEngines();
    worker.residual_client_bytes = worker.client_allocator.live_bytes;
    worker.residual_server_bytes = worker.server_allocator.live_bytes;
}

fn createFixture(cert_buf: []u8) !Fixture {
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x5c)));
    const der = try onyx_server.proto.x509_selfsign.buildSelfSigned(cert_buf, .{
        .common_name = "localhost",
        .not_before = FIXED_VERIFY_TIME,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x5c, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"localhost"},
        .is_ca = true,
    });
    return .{ .der = der, .key_pair = kp };
}

fn runBatch(io: std.Io, fixture: *const Fixture, concurrency: usize, round: usize, case_index: usize) !usize {
    const count = concurrency;
    var gate: StartGate = .{};
    var barrier = Barrier{ .participants = count };
    var workers: [MAX_CONCURRENCY]Worker = undefined;
    var threads: [MAX_CONCURRENCY]std.Thread = undefined;
    var spawned: usize = 0;

    for (0..count) |index| {
        workers[index] = .{
            .io = io,
            .fixture = fixture,
            .case = Case.at(case_index),
            .worker_index = index,
            .concurrency = concurrency,
            .round = round,
            .gate = &gate,
            .barrier = &barrier,
        };
        threads[index] = std.Thread.spawn(.{}, workerMain, .{&workers[index]}) catch |err| {
            gate.cancel();
            for (threads[0..spawned]) |thread| thread.join();
            return err;
        };
        spawned += 1;
    }

    gate.release();
    for (threads[0..spawned]) |thread| thread.join();

    for (workers[0..count]) |*worker| {
        if (worker.failure) |err| {
            std.debug.print(
                "FAIL profile={s} mode={s} concurrency={d} round={d} worker={d} error={s}\n",
                .{ worker.case.profile.name, @tagName(worker.case.mode), concurrency, round, worker.worker_index, @errorName(err) },
            );
            return error.PairRoundFailed;
        }
        if (worker.verified_count == 0) return error.EmptySample;
        if (worker.residual_client_bytes != 0 or worker.residual_server_bytes != 0 or
            worker.client_allocator.accounting_errors != 0 or worker.server_allocator.accounting_errors != 0 or
            worker.client_allocator.ceiling_hits != 0 or worker.server_allocator.ceiling_hits != 0) return error.AllocatorAccountingFailed;
    }

    var retained_total: usize = 0;
    var verified_total: usize = 0;
    var elapsed_max: u64 = 0;
    for (workers[0..count]) |*worker| {
        retained_total += worker.retained_client_bytes + worker.retained_server_bytes;
        verified_total += worker.verified_count;
        elapsed_max = @max(elapsed_max, worker.elapsed_ns);
        printRole(worker, "client", &worker.client_allocator, worker.retained_client_bytes, worker.residual_client_bytes, @sizeOf(tls_client.Client));
        printRole(worker, "server", &worker.server_allocator, worker.retained_server_bytes, worker.residual_server_bytes, @sizeOf(tls_server.Server));
    }
    std.debug.print(
        "barrier profile={s} mode={s} concurrency={d} round={d} workers={d} verified_count={d} elapsed_max_us={d} retained_requested_heap_bytes={d}\n",
        .{ workers[0].case.profile.name, @tagName(workers[0].case.mode), concurrency, round, count, verified_total, elapsed_max / std.time.ns_per_us, retained_total },
    );
    return verified_total;
}

fn printRole(
    worker: *const Worker,
    role: []const u8,
    allocator: *const TrackingAllocator,
    retained: usize,
    residual: usize,
    object_bytes: usize,
) void {
    const group = worker.case.profile.expected_group;
    std.debug.print(
        "sample profile={s} mode={s} group={s} group_id=0x{x:0>4} role={s} concurrency={d} round={d} worker={d} verified_count={d} elapsed_us={d} peak_requested_heap_bytes={d} retained_requested_heap_bytes={d} object_bytes={d} residual_after_deinit_bytes={d} alloc_calls={d} resize_calls={d} remap_calls={d} free_calls={d}\n",
        .{
            worker.case.profile.name,
            @tagName(worker.case.mode),
            groupName(group),
            group.toInt(),
            role,
            worker.concurrency,
            worker.round,
            worker.worker_index,
            worker.verified_count,
            worker.elapsed_ns / std.time.ns_per_us,
            allocator.peak_bytes,
            retained,
            object_bytes,
            residual,
            allocator.alloc_calls,
            allocator.resize_calls,
            allocator.remap_calls,
            allocator.free_calls,
        },
    );
}

fn groupName(group: Group) []const u8 {
    return switch (group) {
        .x25519mlkem768 => "X25519MLKEM768",
        .x25519 => "X25519",
        .secp256r1 => "secp256r1",
        .secp256r1mlkem768 => "SecP256r1MLKEM768",
        else => "unsupported",
    };
}

fn run(io: std.Io) !void {
    var cert_buf: [1024]u8 = undefined;
    const fixture = try createFixture(&cert_buf);
    std.debug.print(
        "armor_handshake_memory rounds={d} allocator_limit_bytes={d} client_object_bytes={d} server_object_bytes={d}\n",
        .{ ROUNDS, MAX_ALLOCATOR_BYTES, @sizeOf(tls_client.Client), @sizeOf(tls_server.Server) },
    );
    var total_samples: usize = 0;
    for (CONCURRENCY) |concurrency| {
        for (0..ROUNDS) |round| {
            for (0..CASE_COUNT) |case_index| {
                total_samples += try runBatch(io, &fixture, concurrency, round, case_index);
            }
        }
    }
    const expected_samples = ROUNDS * CASE_COUNT * (CONCURRENCY[0] + CONCURRENCY[1] + CONCURRENCY[2]);
    if (total_samples == 0 or total_samples != expected_samples) return error.IncompleteSampleSet;
    std.debug.print("complete verified_count={d} residual_after_deinit_bytes=0\n", .{total_samples});
}

pub fn main(init: std.process.Init) void {
    run(init.io) catch |err| {
        std.debug.print("armor_handshake_memory: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
}

test "tracking allocator accounts live requested bytes and enforces its ceiling" {
    var tracker = TrackingAllocator{ .limit = 256 };
    const allocator = tracker.allocator();
    const first = try allocator.alloc(u8, 128);
    try std.testing.expectEqual(@as(usize, 128), tracker.live_bytes);
    try std.testing.expectError(error.OutOfMemory, allocator.alloc(u8, 129));
    try std.testing.expectEqual(@as(usize, 128), tracker.live_bytes);
    try std.testing.expectEqual(@as(usize, 128), tracker.peak_bytes);

    const second = try allocator.alloc(u8, 128);
    try std.testing.expectEqual(@as(usize, 256), tracker.live_bytes);
    try std.testing.expectEqual(@as(usize, 256), tracker.peak_bytes);

    try std.testing.expect(!allocator.resize(first, 129));
    try std.testing.expectEqual(@as(usize, 256), tracker.live_bytes);
    try std.testing.expectEqual(@as(usize, 256), tracker.peak_bytes);

    try std.testing.expect(allocator.remap(second, 129) == null);
    try std.testing.expectEqual(@as(usize, 256), tracker.live_bytes);
    try std.testing.expectEqual(@as(usize, 256), tracker.peak_bytes);

    allocator.free(second);
    allocator.free(first);
    try std.testing.expectEqual(@as(usize, 0), tracker.live_bytes);
    try std.testing.expectEqual(@as(usize, 3), tracker.ceiling_hits);
    try std.testing.expectEqual(@as(usize, 0), tracker.accounting_errors);
}
