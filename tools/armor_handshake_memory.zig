// SPDX-License-Identifier: AGPL-3.0-or-later

//! Socketless TLS handshake memory probe. Run directly with Zig 0.17:
//!
//!   zig run -ODebug --dep onyx_server -Mroot=tools/armor_handshake_memory.zig \
//!     -Monyx_server=src/root.zig
//!
//! Measurements are live requested allocator bytes, not RSS. Each worker owns
//! separate forwarding allocators for its client and server. Every run shares
//! immutable certificate DER, with the signing key kept outside the measured
//! engines.

const std = @import("std");
const onyx_server = @import("onyx_server");

const tls_client = onyx_server.crypto.tls_client;
const tls_server = onyx_server.crypto.tls_server;
const tls_policy = onyx_server.crypto.tls;
const tls_cert_message = onyx_server.proto.tls_cert_message;
const x509 = onyx_server.crypto.x509;
const x509_verify = onyx_server.crypto.x509_verify;
const Group = onyx_server.proto.supported_groups.NamedGroup;
const Ed25519 = std.crypto.sign.Ed25519;

const FIXED_VERIFY_TIME: i64 = 1_704_067_200;
const MAX_ALLOCATOR_BYTES: usize = 8 * 1024 * 1024;
const MAX_CONCURRENCY = 8;
const ROUNDS = 3;
const BARRIER_TIMEOUT_NS: i96 = 60 * std.time.ns_per_s;
const CLIENT_ECHO = "armor-memory-client-to-server";
const SERVER_ECHO = "armor-memory-server-to-client";
const ED25519_SCHEME: u16 = 0x0807;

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

const RecordLimits = struct {
    client_receive: u16,
    server_receive: u16,
};

const RecordMetrics = struct {
    client_to_server_records: usize,
    server_to_client_records: usize,
    payload_bytes: usize,
};

const RECORD_LIMIT_VALUES = [_]u16{ 64, 1024, 16_385 };
const RECORD_LIMIT_PAYLOAD_BYTES = 32_777;

const CASE_COUNT = Profiles.values.len * 2;
const CONCURRENCY = [_]usize{ 1, 4, 8 };

pub const Fixture = struct {
    label: []const u8,
    server_name: []const u8,
    presented_storage: [9][]const u8 = undefined,
    presented_count: usize,
    trust_anchor_storage: [1][]const u8 = undefined,
    trust_anchor_count: usize = 1,
    key_pair: Ed25519.KeyPair,
    verify_time: i64,
    expected_issuer_signature_storage: [9]u16 = undefined,
    expected_issuer_signature_count: usize,

    pub fn presented(self: *const Fixture) []const []const u8 {
        return self.presented_storage[0..self.presented_count];
    }

    pub fn trustAnchors(self: *const Fixture) []const []const u8 {
        return self.trust_anchor_storage[0..self.trust_anchor_count];
    }

    pub fn expectedIssuerIds(self: *const Fixture) []const u16 {
        return self.expected_issuer_signature_storage[0..self.expected_issuer_signature_count];
    }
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
    expected_leaf_not_after: i64,
    client_allocator: TrackingAllocator = .{},
    server_allocator: TrackingAllocator = .{},
    client: tls_client.Client = undefined,
    server: tls_server.Server = undefined,
    client_ready: bool = false,
    server_ready: bool = false,
    failure: ?anyerror = null,
    verified_count: usize = 0,
    record_limits: ?RecordLimits = null,
    record_metrics: ?RecordMetrics = null,
    elapsed_ns: u64 = 0,
    retained_client_bytes: usize = 0,
    retained_server_bytes: usize = 0,
    residual_client_bytes: usize = 0,
    residual_server_bytes: usize = 0,

    fn execute(self: *Worker) !void {
        self.server = try tls_server.Server.init(self.server_allocator.allocator(), .{
            .cert_chain = self.fixture.presented(),
            .signing_key = self.fixture.key_pair,
            .groups = self.case.profile.server_groups,
            .alpn_protocols = &.{"irc"},
            .receive_record_size_limit = if (self.record_limits) |limits| limits.server_receive else 16_385,
            .enable_session_tickets = false,
            .now_unix_seconds = self.fixture.verify_time,
        });
        self.server_ready = true;
        self.client = try tls_client.Client.init(self.client_allocator.allocator(), .{
            .server_name = self.fixture.server_name,
            .trust_anchors = self.fixture.trustAnchors(),
            .groups = self.case.profile.client_groups,
            .initial_share_count = if (self.case.mode == .empty_share_hrr) 0 else self.case.profile.client_groups.len,
            .alpn_protocols = &.{"irc"},
            .receive_record_size_limit = if (self.record_limits) |limits| limits.client_receive else 16_385,
            .now_unix_seconds = self.fixture.verify_time,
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
        if (certificate.backend != .native or
            certificate.presented_count != self.fixture.presented_count or
            certificate.leaf_not_after_unix != self.expected_leaf_not_after or
            certificate.leaf_not_after_unix <= self.fixture.verify_time or
            certificate.issuer_signature_count != self.fixture.expected_issuer_signature_count)
            return error.InvalidVerifiedCertificate;
        for (self.fixture.expectedIssuerIds(), 0..) |expected_id, i| {
            if (certificate.issuer_signature_ids[i] == null or certificate.issuer_signature_ids[i].? != expected_id)
                return error.WrongIssuerSignatureIds;
        }
        try verifyCertificateTranscript(&self.client, self.fixture.presented());
        if (session.resumed or session.alpn == null or !std.mem.eql(u8, session.alpn.?, "irc"))
            return error.UnexpectedSessionPolicy;
        const selected_alpn = self.server.selectedAlpn() orelse return error.MissingServerAlpn;
        if (!std.mem.eql(u8, selected_alpn, "irc")) return error.UnexpectedServerAlpn;

        if (self.record_limits) |limits| {
            if (!self.client.record_size_limit_negotiated or !self.server.record_size_limit_offered)
                return error.RecordSizeLimitNotNegotiated;
            if (self.client.receive_record_size_limit != limits.client_receive or
                self.server.receive_record_size_limit != limits.server_receive or
                self.client.peer_record_size_limit != limits.server_receive or
                self.server.peer_record_size_limit != limits.client_receive)
                return error.WrongNegotiatedRecordSizeLimit;

            var down_payload: [RECORD_LIMIT_PAYLOAD_BYTES]u8 = undefined;
            var up_payload: [RECORD_LIMIT_PAYLOAD_BYTES]u8 = undefined;
            fillRecordLimitPayload(&down_payload, 0x93);
            fillRecordLimitPayload(&up_payload, 0x5a);

            const down = try self.server.encrypt(&down_payload);
            defer sa.free(down);
            const down_records = try verifyProtectedPayload(&self.client, ca, down, &down_payload, limits.client_receive);

            const up = try self.client.encrypt(&up_payload);
            defer ca.free(up);
            const up_records = try verifyProtectedPayload(&self.server, sa, up, &up_payload, limits.server_receive);

            self.record_metrics = .{
                .client_to_server_records = up_records,
                .server_to_client_records = down_records,
                .payload_bytes = RECORD_LIMIT_PAYLOAD_BYTES,
            };
            return;
        }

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

fn fillRecordLimitPayload(payload: []u8, seed: u8) void {
    for (payload, 0..) |*byte, index| byte.* = seed +% @as(u8, @truncate(index));
}

/// Walks a concatenated TLS 1.3 application-data flight, authenticates every
/// record with the receiver, and checks that each plaintext fragment matches
/// the negotiated content limit and original payload.
fn verifyProtectedPayload(
    receiver: anytype,
    allocator: std.mem.Allocator,
    wire: []const u8,
    expected_payload: []const u8,
    receive_limit: u16,
) !usize {
    if (receive_limit < 64 or receive_limit > 16_385) return error.InvalidRecordSizeLimit;
    const content_limit = @as(usize, receive_limit) - 1;
    const expected_records = std.math.divCeil(usize, expected_payload.len, content_limit) catch
        return error.InvalidRecordBatch;
    var offset: usize = 0;
    var consumed: usize = 0;
    var records: usize = 0;
    while (offset < wire.len) {
        if (wire.len - offset < 5 or wire[offset] != 23 or wire[offset + 1] != 3 or wire[offset + 2] != 3)
            return error.InvalidProtectedRecordHeader;
        const record_len = (@as(usize, wire[offset + 3]) << 8) | wire[offset + 4];
        offset += 5;
        if (record_len > wire.len - offset or record_len < 17) return error.InvalidProtectedRecordLength;
        // This profile uses a 16-byte AEAD tag. The receiver limit includes
        // the inner content type and any padding, before decrypt strips them.
        if (record_len - 16 > receive_limit) return error.InvalidRecordFragmentSize;

        const plaintext = try receiver.decrypt(wire[offset - 5 .. offset + record_len]);
        defer allocator.free(plaintext);
        if (plaintext.len == 0 or plaintext.len > content_limit or plaintext.len > expected_payload.len - consumed)
            return error.InvalidRecordFragmentSize;
        if (!std.mem.eql(u8, plaintext, expected_payload[consumed .. consumed + plaintext.len]))
            return error.RecordLimitPayloadMismatch;
        consumed += plaintext.len;
        records += 1;
        offset += record_len;
    }
    if (consumed != expected_payload.len or records != expected_records) return error.IncompleteRecordBatch;
    return records;
}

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

fn readU24(bytes: []const u8) usize {
    return (@as(usize, bytes[0]) << 16) | (@as(usize, bytes[1]) << 8) | bytes[2];
}

fn clientCertificateBody(client: *const tls_client.Client) ![]const u8 {
    const transcript = client.transcript.items;
    var offset: usize = 0;
    while (offset < transcript.len) {
        if (transcript.len - offset < 4) return error.TruncatedHandshakeTranscript;
        const message_type = transcript[offset];
        const body_len = readU24(transcript[offset + 1 ..][0..3]);
        offset += 4;
        if (body_len > transcript.len - offset) return error.TruncatedHandshakeTranscript;
        if (message_type == tls_cert_message.certificate_msg_type) return transcript[offset .. offset + body_len];
        offset += body_len;
    }
    return error.CertificateMessageMissingFromTranscript;
}

fn verifyCertificateTranscript(client: *const tls_client.Client, expected_chain: []const []const u8) !void {
    var iterator = try tls_cert_message.parseCertificate(try clientCertificateBody(client));
    var count: usize = 0;
    while (try iterator.next()) |der| {
        if (count >= expected_chain.len) return error.CertificateTranscriptHadExtraEntries;
        if (!std.mem.eql(u8, der, expected_chain[count])) return error.CertificateTranscriptDerMismatch;
        count += 1;
    }
    if (count != expected_chain.len) return error.CertificateTranscriptMissingEntries;
}

const ShortMaterial = struct {
    der: []const u8,
    key_pair: Ed25519.KeyPair,
};

fn createShortFixture(cert_buf: []u8) !ShortMaterial {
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

fn createLongEdFixture(cert_buffers: *[10][2048]u8) !Fixture {
    const names = [_][]const u8{
        "Armor-QUIC-Root-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-abcdefghij-uvwxyzab",
        "Armor-QUIC-CA01-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-abcdefghij-uvwxyzab",
        "Armor-QUIC-CA02-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-abcdefghij-uvwxyzab",
        "Armor-QUIC-CA03-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-abcdefghij-uvwxyzab",
        "Armor-QUIC-CA04-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-abcdefghij-uvwxyzab",
        "Armor-QUIC-CA05-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-abcdefghij-uvwxyzab",
        "Armor-QUIC-CA06-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-abcdefghij-uvwxyzab",
        "Armor-QUIC-CA07-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-abcdefghij-uvwxyzab",
        "Armor-QUIC-CA08-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789-abcdefghij-uvwxyzab",
        "localhost",
    };
    const not_before: i64 = 1_704_067_200;
    const not_after: i64 = 1_924_991_999;
    const verify_at: i64 = 1_800_000_000;
    var keys: [10]Ed25519.KeyPair = undefined;
    var certs: [10][]const u8 = undefined;
    for (&keys, 0..) |*key, i| {
        key.* = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(@intCast(0x30 + i))));
    }

    certs[0] = try x509_verify.mintEd25519CertExt(
        &cert_buffers[0],
        names[0],
        names[0],
        keys[0].public_key.toBytes(),
        keys[0],
        not_before,
        not_after,
        .{ .is_ca = true, .path_len = 8 },
    );
    for (1..9) |i| {
        certs[i] = try x509_verify.mintEd25519CertExt(
            &cert_buffers[i],
            names[i - 1],
            names[i],
            keys[i].public_key.toBytes(),
            keys[i - 1],
            not_before,
            not_after,
            .{ .is_ca = true, .path_len = @intCast(8 - i) },
        );
    }
    certs[9] = try x509_verify.mintEd25519CertExt(
        &cert_buffers[9],
        names[8],
        names[9],
        keys[9].public_key.toBytes(),
        keys[8],
        not_before,
        not_after,
        .{ .dns_names = &.{"localhost"}, .key_usage_digital_signature = true },
    );

    var fixture = Fixture{
        .label = "long-ed25519",
        .server_name = "localhost",
        .presented_count = 9,
        .trust_anchor_count = 1,
        .key_pair = keys[9],
        .verify_time = verify_at,
        .expected_issuer_signature_count = 9,
    };
    fixture.presented_storage[0] = certs[9];
    for (0..8) |i| fixture.presented_storage[i + 1] = certs[8 - i];
    fixture.trust_anchor_storage[0] = certs[0];
    @memset(fixture.expected_issuer_signature_storage[0..9], ED25519_SCHEME);
    return fixture;
}

fn fixtureDerBytes(certs: []const []const u8) usize {
    var total: usize = 0;
    for (certs) |der| total += der.len;
    return total;
}

fn preflightFixture(fixture: *const Fixture) !i64 {
    const presented = fixture.presented();
    const anchors = fixture.trustAnchors();
    if (presented.len == 0 or anchors.len != 1 or fixture.expectedIssuerIds().len > x509_verify.max_path_certs)
        return error.InvalidFixtureShape;

    for (presented, 0..) |der, i| {
        const cert = try x509.parse(der);
        if (cert.der.len != der.len or !std.mem.eql(u8, cert.der, der)) return error.CertificateDerMismatch;
        if (fixture.verify_time < cert.not_before.epoch_seconds or fixture.verify_time > cert.not_after.epoch_seconds)
            return error.CertificateOutsideVerificationTime;
        if (i == 0) {
            var name_match = false;
            for (cert.san_dns[0..cert.san_dns_count]) |name| {
                if (std.mem.eql(u8, name, fixture.server_name)) name_match = true;
            }
            if (!name_match) return error.CertificateSanMismatch;
            const leaf_key = try x509.extractPublicKey(cert.spki_der);
            const expected_public = fixture.key_pair.public_key.toBytes();
            switch (leaf_key) {
                .ed25519 => |public| {
                    if (!std.mem.eql(u8, public, &expected_public)) return error.CertificateSigningKeyMismatch;
                },
                else => return error.CertificateSigningKeyMismatch,
            }
        } else if (!cert.basic_constraints_ca) {
            return error.IntermediateNotCa;
        }
    }
    const anchor = try x509.parse(anchors[0]);
    if (anchor.der.len != anchors[0].len or !std.mem.eql(u8, anchor.der, anchors[0])) return error.TrustAnchorDerMismatch;
    if (fixture.verify_time < anchor.not_before.epoch_seconds or fixture.verify_time > anchor.not_after.epoch_seconds)
        return error.TrustAnchorOutsideVerificationTime;

    if (fixture.expectedIssuerIds().len == 0) {
        if (presented.len != 1 or !std.mem.eql(u8, presented[0], anchors[0])) return error.InvalidDirectTrustFixture;
    } else {
        const validated = try tls_client.verifyServerChainWithIssuerPolicy(
            presented,
            anchors,
            fixture.server_name,
            fixture.verify_time,
            fixture.expectedIssuerIds(),
        );
        if (!std.mem.eql(u8, validated.path.anchor, anchors[0]) or validated.path.len != presented.len)
            return error.ValidatedPathMismatch;
        for (presented, 0..) |der, i| {
            if (!std.mem.eql(u8, validated.path.certs[i], der)) return error.ValidatedPathMismatch;
        }
        if (validated.signature_count != fixture.expectedIssuerIds().len) return error.IssuerSignatureCountMismatch;
        for (fixture.expectedIssuerIds(), 0..) |expected, i| {
            if (validated.signatures[i].scheme == null or validated.signatures[i].scheme.? != expected)
                return error.IssuerSignatureIdMismatch;
        }
    }

    std.debug.print(
        "preflight chain={s} presented_count={d} issuer_signature_ids_count={d} presented_der_bytes={d} trust_der_bytes={d} verify_time={d}\n",
        .{ fixture.label, presented.len, fixture.expectedIssuerIds().len, fixtureDerBytes(presented), fixtureDerBytes(anchors), fixture.verify_time },
    );
    return (try x509.parse(presented[0])).not_after.epoch_seconds;
}

fn runBatch(io: std.Io, fixture: *const Fixture, expected_leaf_not_after: i64, case: Case, concurrency: usize, round: usize) !usize {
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
            .case = case,
            .worker_index = index,
            .concurrency = concurrency,
            .round = round,
            .gate = &gate,
            .barrier = &barrier,
            .expected_leaf_not_after = expected_leaf_not_after,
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
                "FAIL chain={s} profile={s} mode={s} concurrency={d} round={d} worker={d} error={s}\n",
                .{ fixture.label, worker.case.profile.name, @tagName(worker.case.mode), concurrency, round, worker.worker_index, @errorName(err) },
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
        "barrier chain={s} profile={s} mode={s} concurrency={d} round={d} workers={d} verified_count={d} elapsed_max_us={d} retained_requested_heap_bytes={d}\n",
        .{ fixture.label, workers[0].case.profile.name, @tagName(workers[0].case.mode), concurrency, round, count, verified_total, elapsed_max / std.time.ns_per_us, retained_total },
    );
    return verified_total;
}

pub fn measureLongFixture(io: std.Io, fixture: *const Fixture) !usize {
    const expected_leaf_not_after = try preflightFixture(fixture);
    var verified_total: usize = 0;
    for (CONCURRENCY) |concurrency| {
        for (0..ROUNDS) |round| {
            for (0..2) |mode_index| {
                const case: Case = .{
                    .profile = &Profiles.values[0],
                    .mode = if (mode_index == 0) .direct else .empty_share_hrr,
                };
                verified_total += try runBatch(io, fixture, expected_leaf_not_after, case, concurrency, round);
            }
        }
    }
    const expected = ROUNDS * 2 * (CONCURRENCY[0] + CONCURRENCY[1] + CONCURRENCY[2]);
    if (verified_total != expected) return error.IncompleteLongChainSampleSet;
    std.debug.print("complete chain={s} verified_pairs={d} residual_after_deinit_bytes=0\n", .{ fixture.label, verified_total });
    return verified_total;
}

fn runRecordLimitPair(
    io: std.Io,
    fixture: *const Fixture,
    expected_leaf_not_after: i64,
    mode: Mode,
    limits: RecordLimits,
) !void {
    var gate: StartGate = .{};
    var barrier = Barrier{ .participants = 1 };
    var worker = Worker{
        .io = io,
        .fixture = fixture,
        .case = .{ .profile = &Profiles.values[0], .mode = mode },
        .worker_index = 0,
        .concurrency = 1,
        .round = 0,
        .gate = &gate,
        .barrier = &barrier,
        .expected_leaf_not_after = expected_leaf_not_after,
        .record_limits = limits,
    };
    defer worker.destroyEngines();

    try worker.execute();
    const metrics = worker.record_metrics orelse return error.MissingRecordLimitMetrics;
    worker.retained_client_bytes = worker.client_allocator.live_bytes;
    worker.retained_server_bytes = worker.server_allocator.live_bytes;
    worker.destroyEngines();
    worker.residual_client_bytes = worker.client_allocator.live_bytes;
    worker.residual_server_bytes = worker.server_allocator.live_bytes;
    if (worker.residual_client_bytes != 0 or worker.residual_server_bytes != 0 or
        worker.client_allocator.accounting_errors != 0 or worker.server_allocator.accounting_errors != 0 or
        worker.client_allocator.ceiling_hits != 0 or worker.server_allocator.ceiling_hits != 0)
        return error.RecordLimitAllocatorAccountingFailed;

    std.debug.print(
        "record-limit chain={s} mode={s} client_receive={d} server_receive={d} payload_bytes={d} client_to_server_records={d} server_to_client_records={d} exact_chain=1 peak_client_requested_heap_bytes={d} peak_server_requested_heap_bytes={d} retained_client_requested_heap_bytes={d} retained_server_requested_heap_bytes={d} residual_client_bytes={d} residual_server_bytes={d}\n",
        .{
            fixture.label,
            @tagName(mode),
            limits.client_receive,
            limits.server_receive,
            metrics.payload_bytes,
            metrics.client_to_server_records,
            metrics.server_to_client_records,
            worker.client_allocator.peak_bytes,
            worker.server_allocator.peak_bytes,
            worker.retained_client_bytes,
            worker.retained_server_bytes,
            worker.residual_client_bytes,
            worker.residual_server_bytes,
        },
    );
}

/// Opt-in RFC 8449 acceptance matrix over the supplied long issuer chain.
/// Each pair is isolated so peak and residual allocator measurements are clear.
pub fn measureRecordLimitMatrix(io: std.Io, fixture: *const Fixture) !usize {
    const expected_leaf_not_after = try preflightFixture(fixture);
    var verified_pairs: usize = 0;
    for ([_]Mode{ .direct, .empty_share_hrr }) |mode| {
        for (RECORD_LIMIT_VALUES) |client_receive| {
            for (RECORD_LIMIT_VALUES) |server_receive| {
                try runRecordLimitPair(io, fixture, expected_leaf_not_after, mode, .{
                    .client_receive = client_receive,
                    .server_receive = server_receive,
                });
                verified_pairs += 1;
            }
        }
    }
    if (verified_pairs != 18) return error.IncompleteRecordLimitMatrix;
    std.debug.print("record-limit-complete chain={s} verified_pairs={d} residual_after_deinit_bytes=0\n", .{ fixture.label, verified_pairs });
    return verified_pairs;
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
        "sample chain={s} presented_der_bytes={d} trust_der_bytes={d} profile={s} mode={s} group={s} group_id=0x{x:0>4} role={s} concurrency={d} round={d} worker={d} verified_count={d} elapsed_us={d} peak_requested_heap_bytes={d} retained_requested_heap_bytes={d} object_bytes={d} residual_after_deinit_bytes={d} alloc_calls={d} resize_calls={d} remap_calls={d} free_calls={d}\n",
        .{
            worker.fixture.label,
            fixtureDerBytes(worker.fixture.presented()),
            fixtureDerBytes(worker.fixture.trustAnchors()),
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
    var short_cert_buf: [1024]u8 = undefined;
    const short_material = try createShortFixture(&short_cert_buf);
    var short_fixture = Fixture{
        .label = "short-ed25519",
        .server_name = "localhost",
        .presented_count = 1,
        .trust_anchor_count = 1,
        .key_pair = short_material.key_pair,
        .verify_time = FIXED_VERIFY_TIME,
        .expected_issuer_signature_count = 0,
    };
    short_fixture.presented_storage[0] = short_material.der;
    short_fixture.trust_anchor_storage[0] = short_material.der;

    std.debug.print(
        "armor_handshake_memory rounds={d} allocator_limit_bytes={d} client_object_bytes={d} server_object_bytes={d}\n",
        .{ ROUNDS, MAX_ALLOCATOR_BYTES, @sizeOf(tls_client.Client), @sizeOf(tls_server.Server) },
    );
    const short_leaf_not_after = try preflightFixture(&short_fixture);
    var total_samples: usize = 0;
    for (CONCURRENCY) |concurrency| {
        for (0..ROUNDS) |round| {
            for (0..CASE_COUNT) |case_index| {
                total_samples += try runBatch(io, &short_fixture, short_leaf_not_after, Case.at(case_index), concurrency, round);
            }
        }
    }
    const expected_samples = ROUNDS * CASE_COUNT * (CONCURRENCY[0] + CONCURRENCY[1] + CONCURRENCY[2]);
    if (total_samples == 0 or total_samples != expected_samples) return error.IncompleteSampleSet;
    std.debug.print("complete chain=short-ed25519 verified_pairs={d} residual_after_deinit_bytes=0\n", .{total_samples});

    var ed_cert_buffers: [10][2048]u8 = undefined;
    const long_ed_fixture = try createLongEdFixture(&ed_cert_buffers);
    const long_ed_total = try measureLongFixture(io, &long_ed_fixture);
    const expected_long = ROUNDS * 2 * (CONCURRENCY[0] + CONCURRENCY[1] + CONCURRENCY[2]);
    if (long_ed_total != expected_long) return error.IncompleteLongEdSampleSet;
    const all_samples = total_samples + long_ed_total;
    if (all_samples != 468) return error.IncompleteCombinedSampleSet;
    std.debug.print("complete chain=all-ed25519 verified_pairs={d} residual_after_deinit_bytes=0\n", .{all_samples});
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
