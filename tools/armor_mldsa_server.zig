// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! One-shot loopback acceptance peer for the next-major TLS server provider.
//!
//! Its only private input is canonical seed-only RFC 9881 PrivateKeyInfo on
//! stdin. The registry owns accepted keys and performs every CertificateVerify
//! signature. This tool never exports a key into the TLS engine.

const std = @import("std");
const builtin = @import("builtin");
const onyx_server = @import("onyx_server");
const transport = @import("tls_transport");
const registry_mod = @import("armor_mldsa_registry.zig");
const crl_args = @import("armor_mldsa_crl_args.zig");

const tls_server = onyx_server.crypto.tls_server;
const SignatureScheme = onyx_server.proto.tls_signature_scheme.SignatureScheme;
const x509 = onyx_server.crypto.x509;
const net = std.Io.net;
const Allocator = std.mem.Allocator;

const private_key_info_len: usize = 54;
const max_private_input_len: usize = 2 * private_key_info_len;
const provider_leaf_capacity: usize = 64 * 1024;
const localhost = "localhost";
const handshake_timeout_ms: i64 = 10_000;
const accept_timeout_ms: i64 = 20_000;
const application_timeout_ms: i64 = 10_000;
const lease_timeout_ms: u64 = 30_000;

const Action = enum { stable, renew, withdraw, revoke };

/// Provider object passed by pointer to `tls_server.Next`; its address stays
/// fixed for the full connection. The registry copies the pinned leaf into the
/// inline buffer so `chain()` always returns stable storage.
pub const ArmorTlsV2ServerIdentity = struct {
    registry: *registry_mod.Registry,
    io: std.Io,
    owner: registry_mod.OwnerId = 1,
    signature_scheme: SignatureScheme,
    pin: ?registry_mod.Pinned = null,
    pin_live: bool = false,
    pin_cancelled: bool = false,
    selected_hash_len: usize = 0,
    selected_sni: []const u8 = &.{},
    lease_deadline_ms: u64 = 0,
    withdrawn: bool = false,
    withdraw_sign_rejected: bool = false,
    leaf_buffer: [provider_leaf_capacity]u8 = undefined,
    leaf_len: usize = 0,
    chain_storage: [1][]const u8 = .{&.{}},

    pub fn scheme(self: *ArmorTlsV2ServerIdentity) SignatureScheme {
        return self.signature_scheme;
    }

    /// Pin exactly once on ClientHello1. A retry checks and retains the first
    /// pin even after the registry's active generation has changed.
    pub fn select(self: *ArmorTlsV2ServerIdentity, sni: []const u8, hash_len: usize, retry: bool) !void {
        if (!std.mem.eql(u8, sni, localhost)) return error.ServerNameMismatch;
        if (hash_len != 32 and hash_len != 48) return error.UnsupportedDigestLength;

        if (self.pin) |pinned| {
            _ = pinned;
            if (retry) {
                if (!self.pin_live or monotonicNow(self.io) >= self.lease_deadline_ms)
                    return error.PinExpired;
                if (self.selected_hash_len != hash_len or !std.mem.eql(u8, self.selected_sni, sni))
                    return error.RetrySelectionChanged;
                return;
            }
            return error.AlreadySelected;
        }
        if (retry) return error.RetryBeforeSelection;

        const mono_now = monotonicNow(self.io);
        const deadline = std.math.add(u64, mono_now, lease_timeout_ms) catch return error.InvalidDeadline;
        const digest_kind: registry_mod.DigestKind = if (hash_len == 32) .sha256 else .sha384;
        const pinned = try self.registry.pin(.{
            .owner = self.owner,
            .role = .server,
            .name = localhost,
            .sni = sni,
            .scheme = self.signature_scheme,
            .digest_kind = digest_kind,
            .monotonic_deadline = deadline,
        }, wallNow(self.io), mono_now, &self.leaf_buffer);

        self.pin = pinned;
        self.pin_live = true;
        self.pin_cancelled = false;
        self.selected_hash_len = hash_len;
        self.selected_sni = localhost;
        self.lease_deadline_ms = deadline;
        self.leaf_len = pinned.leaf_len;
        self.chain_storage[0] = self.leaf_buffer[0..self.leaf_len];
    }

    /// The exact one-leaf chain selected at ClientHello1, while its lease is
    /// still in time. Expiry fails closed because this interface cannot return
    /// an error.
    pub fn chain(self: *ArmorTlsV2ServerIdentity) []const []const u8 {
        if (self.pin == null or self.leaf_len == 0 or
            monotonicNow(self.io) >= self.lease_deadline_ms) return &.{};
        return self.chain_storage[0..1];
    }

    /// Return the registry-owned direct issuer for this locally selected leaf
    /// while its copied chain is still in lease time. This does not inspect or
    /// mutate registry pin state; the slice remains stable until teardown.
    pub fn directIssuer(self: *const ArmorTlsV2ServerIdentity) []const u8 {
        if (self.pin == null or self.leaf_len == 0 or
            monotonicNow(self.io) >= self.lease_deadline_ms) return &.{};
        return self.registry.issuerDer();
    }

    /// Sign only through the pinned registry entry, and reject a result whose
    /// scheme differs from the provider's configured scheme.
    pub fn sign(self: *ArmorTlsV2ServerIdentity, digest: []const u8, out: []u8) !usize {
        const pinned = self.pin orelse return error.NotSelected;
        if (digest.len != self.selected_hash_len) return error.DigestLengthMismatch;
        if (monotonicNow(self.io) >= self.lease_deadline_ms) return error.PinExpired;

        const typed_digest: registry_mod.Digest = switch (digest.len) {
            32 => .{ .sha256 = digest[0..32].* },
            48 => .{ .sha384 = digest[0..48].* },
            else => return error.UnsupportedDigestLength,
        };
        const signed = self.registry.sign(.{
            .pin_id = pinned.id,
            .owner = self.owner,
            .role = .server,
            .name = localhost,
            .sni = self.selected_sni,
            .scheme = self.signature_scheme,
            .digest = typed_digest,
        }, wallNow(self.io), monotonicNow(self.io), out) catch |err| {
            if (self.withdrawn and err == error.PinNotFound) self.withdraw_sign_rejected = true;
            return err;
        };
        if (signed.scheme != self.signature_scheme.toInt()) return error.SignatureSchemeMismatch;
        if (signed.signature.len > out.len) return error.SignatureTooLarge;
        self.pin_live = false;
        return signed.signature.len;
    }

    /// Cancel once and release any lease not already consumed by sign.
    pub fn cancel(self: *ArmorTlsV2ServerIdentity) void {
        if (self.pin_cancelled) return;
        self.pin_cancelled = true;
        if (self.pin_live) {
            if (self.pin) |pinned|
                self.registry.cancel(pinned.id, self.owner, monotonicNow(self.io)) catch {};
            self.pin_live = false;
        }
    }

    fn markWithdrawn(self: *ArmorTlsV2ServerIdentity) void {
        self.withdrawn = true;
    }

    fn pinnedGeneration(self: *const ArmorTlsV2ServerIdentity) ?registry_mod.GenerationId {
        return if (self.pin) |pinned| pinned.generation else null;
    }
};

const VerifiedConnection = struct {
    hrr: bool,
    generation: registry_mod.GenerationId,
    echoed: usize,
};

const ConnectionResult = union(enum) {
    verified: VerifiedConnection,
    withdrawal_rejected,
};

const RunContext = struct {
    allocator: Allocator,
    action: Action,
    connection_index: usize,
    registry: *registry_mod.Registry,
    generation_a: registry_mod.GenerationId,
    generation_b: ?registry_mod.GenerationId = null,
    leaf_b: ?[]const u8 = null,
    key_input: ?[]u8 = null,
    crl_options: crl_args.Options = .{},
    durable_state: ?*crl_args.DurableState = null,
    hrr_seen: bool = false,
    rotation_done: bool = false,
    withdrawal_done: bool = false,
    crl_refresh_done: bool = false,
};

pub fn main(init: std.process.Init) void {
    run(init) catch |err| {
        std.debug.print("armor_mldsa_server: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
}

fn run(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    var args = try std.process.Args.iterateAllocator(init.minimal.args, gpa);
    defer args.deinit();
    _ = args.next() orelse return error.InvalidArguments;

    const scheme_text = args.next() orelse return error.InvalidArguments;
    const action_text = args.next() orelse return error.InvalidArguments;
    const root_path = args.next() orelse return error.InvalidArguments;
    const leaf_a_path = args.next() orelse return error.InvalidArguments;

    const signature_scheme = parseScheme(scheme_text) orelse return error.UnsupportedScheme;
    const action = parseAction(action_text) orelse return error.InvalidAction;
    const leaf_b_path: ?[]const u8 = if (action == .renew) blk: {
        break :blk args.next() orelse return error.InvalidArguments;
    } else null;
    const crl_options = try crl_args.Options.parse(&args);
    if ((action == .revoke) != (crl_options.refresh != null)) return error.InvalidArguments;

    const root_der = try readBoundedDer(gpa, io, root_path);
    defer gpa.free(root_der);
    const leaf_a_der = try readBoundedDer(gpa, io, leaf_a_path);
    defer gpa.free(leaf_a_der);
    const leaf_b_der = if (leaf_b_path) |path| try readBoundedDer(gpa, io, path) else null;
    defer if (leaf_b_der) |der| gpa.free(der);

    var key_input: [max_private_input_len + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &key_input);
    const input_len = try readSeedInput(io, &key_input);
    const expected_len = if (action == .renew) max_private_input_len else private_key_info_len;
    if (input_len != expected_len) return error.InvalidPrivateKeyInfo;

    var durable_state: ?crl_args.DurableState = null;
    defer if (durable_state) |*state| state.close(io);
    var registry = try registry_mod.Registry.init(
        gpa,
        .{ .role = .server, .dns = localhost, .scheme = signature_scheme },
        localhost,
        root_der,
        wallNow(io),
    );
    defer registry.deinit();
    durable_state = try crl_options.openState(&registry, io);
    try crl_options.installInitialWithState(
        &registry,
        gpa,
        io,
        wallNow(io),
        if (durable_state) |*state| state else null,
    );

    const generation_a = try registry.stage(leaf_a_der, key_input[0..private_key_info_len], wallNow(io));
    try registry.activate(generation_a, wallNow(io));

    const loopback = net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var listener = try loopback.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    try writeStdout(io, "LISTENING 127.0.0.1:{d}\n", .{listener.socket.address.getPort()});

    const connection_count: usize = if (action == .renew) 2 else 1;
    var generation_b: ?registry_mod.GenerationId = null;
    for (0..connection_count) |connection_index| {
        {
            const stream = try acceptBy(io, &listener, deadlineAfter(io, accept_timeout_ms));
            defer stream.close(io);

            var context: RunContext = .{
                .allocator = gpa,
                .action = action,
                .connection_index = connection_index,
                .registry = &registry,
                .generation_a = generation_a,
                .generation_b = generation_b,
                .leaf_b = leaf_b_der,
                .key_input = if (action == .renew) key_input[private_key_info_len..max_private_input_len] else null,
                .crl_options = crl_options,
                .durable_state = if (durable_state) |*state| state else null,
            };
            const result = try serveConnection(gpa, io, stream, signature_scheme, &context);
            generation_b = context.generation_b;
            switch (result) {
                .verified => |verified| {
                    if (action == .withdraw) return error.WithdrawalUnexpectedlySucceeded;
                    if (action == .revoke) return error.CrlDidNotRevokeExpectedGeneration;
                    const expected_generation = if (action == .renew and connection_index == 1)
                        context.generation_b orelse return error.RotationNotActivated
                    else
                        generation_a;
                    if (verified.generation != expected_generation) return error.WrongGeneration;
                    const label = generationLabel(verified.generation, generation_a, context.generation_b) orelse
                        return error.UnknownGeneration;
                    try writeStdout(io, "PASS scheme={s} hrr={s} generation={s} echoed={d}\n", .{
                        scheme_text,
                        if (verified.hrr) "true" else "false",
                        label,
                        verified.echoed,
                    });
                },
                .withdrawal_rejected => {
                    if (connection_index != 0) return error.UnexpectedWithdrawalRejection;
                    if (action == .withdraw and context.withdrawal_done) return error.WithdrawnCredential;
                    if (action == .revoke and context.crl_refresh_done) return error.WithdrawnCredential;
                    return error.UnexpectedWithdrawalRejection;
                },
            }
        }
    }
}

fn serveConnection(
    gpa: Allocator,
    io: std.Io,
    stream: net.Stream,
    signature_scheme: SignatureScheme,
    context: *RunContext,
) !ConnectionResult {
    var provider: ArmorTlsV2ServerIdentity = .{
        .registry = context.registry,
        .io = io,
        .signature_scheme = signature_scheme,
    };
    defer provider.cancel();

    const config: tls_server.Config = .{
        .cert_chain = &.{},
        .enforce_cert_signature_algorithms = true,
        .groups = &.{.x25519mlkem768},
        .alpn_protocols = &.{"irc"},
        .enable_session_tickets = false,
        .max_early_data_size = 0,
    };
    var engine = try tls_server.Next.init(gpa, config, &provider);
    defer engine.deinit();

    var records: transport.RecordReader = .{};
    defer records.deinit(gpa);
    const handshake_deadline = deadlineAfter(io, handshake_timeout_ms);
    while (!engine.handshakeDone()) {
        const record = try transport.readRecordBy(gpa, io, stream, &records, handshake_deadline) orelse
            return error.ConnectionClosed;
        const response = engine.feed(record) catch |err| {
            if (engine.takeAlert(err)) |alert| {
                defer gpa.free(alert);
                transport.sendAll(io, stream, alert) catch {};
            }
            if (context.connection_index == 0 and provider.withdraw_sign_rejected and
                ((context.action == .withdraw and context.withdrawal_done) or
                    (context.action == .revoke and context.crl_refresh_done)))
                return .withdrawal_rejected;
            return err;
        };

        switch (response) {
            .need_more => {},
            .bytes_to_send => |bytes| {
                defer gpa.free(bytes);
                try observeHrr(&provider, engine.hrr_sent, context);
                if (context.connection_index == 0 and
                    (context.action == .renew or context.action == .withdraw or context.action == .revoke) and !context.hrr_seen)
                    return error.ExpectedHelloRetryRequest;
                try transport.sendAll(io, stream, bytes);
            },
        }
    }

    if (engine.selected_alpn == null or !std.mem.eql(u8, engine.selected_alpn.?, "irc"))
        return error.AlpnNotNegotiated;
    const generation = provider.pinnedGeneration() orelse return error.NotSelected;
    try flushPending(gpa, io, stream, &engine);

    var echoed: usize = 0;
    const application_deadline = deadlineAfter(io, application_timeout_ms);
    while (true) {
        const record = try transport.readRecordBy(gpa, io, stream, &records, application_deadline) orelse
            return error.ConnectionClosed;
        const plaintext = engine.decrypt(record) catch |err| {
            if (err == error.TlsAlert and engine.peer_alert != null and
                engine.peer_alert.?.description == .close_notify)
            {
                const close = try engine.closeNotify();
                defer gpa.free(close);
                try transport.sendAll(io, stream, close);
                return .{ .verified = .{ .hrr = context.hrr_seen, .generation = generation, .echoed = 0 } };
            }
            if (engine.takeAlert(err)) |alert| {
                defer gpa.free(alert);
                transport.sendAll(io, stream, alert) catch {};
            }
            return err;
        };
        defer gpa.free(plaintext);
        try flushPending(gpa, io, stream, &engine);
        if (plaintext.len == 0) continue;

        const sealed = try engine.encrypt(plaintext);
        defer gpa.free(sealed);
        try transport.sendAll(io, stream, sealed);
        echoed = plaintext.len;

        const close = try engine.closeNotify();
        defer gpa.free(close);
        try transport.sendAll(io, stream, close);
        return .{ .verified = .{ .hrr = context.hrr_seen, .generation = generation, .echoed = echoed } };
    }
}

fn observeHrr(provider: *ArmorTlsV2ServerIdentity, hrr_sent: bool, context: *RunContext) !void {
    if (!hrr_sent or context.hrr_seen) return;
    context.hrr_seen = true;
    if (context.connection_index != 0) return;
    if (context.action == .renew) {
        if (provider.pinnedGeneration() != context.generation_a or context.rotation_done)
            return error.InvalidRotationState;
        const leaf_b = context.leaf_b orelse return error.MissingRenewalLeaf;
        const key_b = context.key_input orelse return error.MissingRenewalKey;
        const generation_b = try context.registry.stage(leaf_b, key_b, wallNow(provider.io));
        try context.registry.activate(generation_b, wallNow(provider.io));
        if (context.registry.activeGeneration() != generation_b or
            context.registry.drainingGeneration() != context.generation_a or
            provider.pinnedGeneration() != context.generation_a)
            return error.InvalidRotationState;
        context.generation_b = generation_b;
        context.rotation_done = true;
    } else if (context.action == .withdraw) {
        if (provider.pinnedGeneration() != context.generation_a or context.withdrawal_done)
            return error.InvalidWithdrawalState;
        provider.markWithdrawn();
        try context.registry.withdraw(context.generation_a);
        context.withdrawal_done = true;
    } else if (context.action == .revoke) {
        if (provider.pinnedGeneration() != context.generation_a or context.crl_refresh_done)
            return error.InvalidWithdrawalState;
        try context.crl_options.installRefreshWithState(
            context.registry,
            context.allocator,
            provider.io,
            wallNow(provider.io),
            context.durable_state,
        );
        if (context.registry.activeGeneration() != null)
            return error.CrlDidNotRevokeExpectedGeneration;
        provider.markWithdrawn();
        context.crl_refresh_done = true;
    }
}

fn flushPending(gpa: Allocator, io: std.Io, stream: net.Stream, engine: anytype) !void {
    if (try engine.takePendingSend()) |bytes| {
        defer gpa.free(bytes);
        try transport.sendAll(io, stream, bytes);
    }
}

fn acceptBy(io: std.Io, listener: *net.Server, deadline_ms: i64) !net.Stream {
    if (comptime builtin.os.tag == .windows) return listener.accept(io);
    const posix = std.posix;
    while (true) {
        const left = deadline_ms - std.Io.Clock.awake.now(io).toMilliseconds();
        if (left <= 0) return error.AcceptTimeout;
        var fds = [_]posix.pollfd{.{ .fd = listener.socket.handle, .events = posix.POLL.IN, .revents = 0 }};
        const ready = try posix.poll(&fds, @intCast(@min(left, std.math.maxInt(i32))));
        if (ready == 0) return error.AcceptTimeout;
        if (fds[0].revents & (posix.POLL.ERR | posix.POLL.HUP | posix.POLL.NVAL) != 0)
            return error.ListenerFailed;
        if (fds[0].revents & posix.POLL.IN != 0) return listener.accept(io);
    }
}

fn readSeedInput(io: std.Io, destination: *[max_private_input_len + 1]u8) !usize {
    var reader_buffer: [max_private_input_len + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &reader_buffer);
    var reader = std.Io.File.stdin().readerStreaming(io, &reader_buffer);
    return reader.interface.readSliceShort(destination);
}

fn readBoundedDer(gpa: Allocator, io: std.Io, path: []const u8) ![]u8 {
    const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(x509.MaxDerLen + 1)) catch |err| switch (err) {
        error.StreamTooLong => return error.CertificateTooLarge,
        else => return err,
    };
    if (bytes.len > x509.MaxDerLen) {
        gpa.free(bytes);
        return error.CertificateTooLarge;
    }
    return bytes;
}

fn writeStdout(io: std.Io, comptime format: []const u8, args: anytype) !void {
    var output_buffer: [512]u8 = undefined;
    var output = std.Io.File.stdout().writerStreaming(io, &output_buffer);
    try output.interface.print(format, args);
    try output.interface.flush();
}

fn wallNow(io: std.Io) i64 {
    return std.Io.Timestamp.now(io, .real).toSeconds();
}

fn monotonicNow(io: std.Io) u64 {
    return @intCast(@max(0, std.Io.Clock.awake.now(io).toMilliseconds()));
}

fn deadlineAfter(io: std.Io, duration_ms: i64) i64 {
    return std.math.add(i64, std.Io.Clock.awake.now(io).toMilliseconds(), duration_ms) catch std.math.maxInt(i64);
}

fn parseScheme(text: []const u8) ?SignatureScheme {
    if (std.mem.eql(u8, text, "mldsa44")) return .mldsa44;
    if (std.mem.eql(u8, text, "mldsa65")) return .mldsa65;
    if (std.mem.eql(u8, text, "mldsa87")) return .mldsa87;
    return null;
}

fn parseAction(text: []const u8) ?Action {
    if (std.mem.eql(u8, text, "stable")) return .stable;
    if (std.mem.eql(u8, text, "renew")) return .renew;
    if (std.mem.eql(u8, text, "withdraw")) return .withdraw;
    if (std.mem.eql(u8, text, "revoke")) return .revoke;
    return null;
}

fn generationLabel(
    generation: registry_mod.GenerationId,
    generation_a: registry_mod.GenerationId,
    generation_b: ?registry_mod.GenerationId,
) ?[]const u8 {
    if (generation == generation_a) return "A";
    if (generation_b) |b| if (generation == b) return "B";
    return null;
}
