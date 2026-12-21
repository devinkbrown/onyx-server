// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Caller-owned ECH service-binding attempt for outbound TLS.
//!
//! The caller supplies an already authenticated service binding, including its
//! ECHConfigList. This module does not perform DNS, authenticate DNSSEC, resolve
//! a target, cache configs, or change the selected destination. The binding's
//! hostname and service port must be the exact origin the application
//! requested; the destination is a fixed IP address and port for this attempt.
//!
//! The caller drives every transport write explicitly. `flushed()` must be
//! called only after the complete preceding `Output.bytes` has reached the
//! transport. After client Finished and the engine-generated `ech_required`
//! alert are flushed, it returns `.reconnect_needed`. The caller must establish
//! a fresh transport and then call `startRetry()`. The retry config is read
//! only from that same attempt's authenticated `Client.echRetryConfigs()`.
//!
//! The original `tls_client.Options` value is copied and pinned for both
//! attempts. Its scalar settings and slice identities do not change. The
//! provisioner owns a copy of `server_name`; all other caller-owned slices
//! nested in `Options` (trust anchors and their DER, groups, ALPN entries,
//! disallowed certificates, CRL, signature schemes, and CT log keys) must stay
//! readable and unchanged until `deinit()`. The binding's ECHConfigList has the
//! same lifetime requirement. Each `tls_client.Client` copies the fields that
//! its own API promises to copy.

const std = @import("std");
const tls_client = @import("tls_client.zig");
const ech_seal = @import("ech_seal.zig");
const ech_config = @import("../proto/ech_config.zig");
const tls_alert = @import("../proto/tls_alert.zig");

const Allocator = std.mem.Allocator;

pub const Error = tls_client.Error || error{
    /// The caller did not supply a positive, usable Unix timestamp.
    NoUsableClock,
    /// The authenticated binding expired before this attempt could start.
    BindingExpired,
    /// The binding hostname or original service port did not match the request.
    OriginMismatch,
    /// An IP destination or port was not usable.
    InvalidDestination,
    /// The ECHConfigList was malformed.
    InvalidEchConfigList,
    /// Options tried to supply a second ECHConfigList outside the binding.
    ConflictingEchConfigList,
    /// The ECHConfigList contains no config this ECH implementation can seal.
    NoUsableEchConfig,
    /// The cover name is the protected origin name, so the outer SNI would
    /// reveal the private name even though ECH was required.
    CoverNameMatchesOrigin,
    /// ECH cannot be used with an unverified client mode or without trust anchors.
    UnverifiedMode,
    /// The peer did not provide authenticated retry_configs for this attempt.
    NoRetryConfigs,
    /// The one permitted retry was already used.
    RetryExhausted,
    /// The timestamp moved backwards between attempts.
    ClockRollback,
};

/// An IP-only destination. There is deliberately no hostname or resolver form.
pub const IpAddress = union(enum) {
    ipv4: [4]u8,
    ipv6: [16]u8,
};

/// Fixed transport destination pinned for the whole provisioner lifetime.
pub const Destination = struct {
    address: IpAddress,
    port: u16,
};

/// Authenticated service-binding data supplied by the caller after its
/// configured provenance checks have succeeded. This is an input contract:
/// the caller must not construct this value from unauthenticated DNS answers.
/// `original_hostname` must be the exact DNS name the application requested;
/// `original_port` is that request's service port. `destination` is already
/// resolved and remains fixed for both ECH attempts.
pub const AuthenticatedServiceBinding = struct {
    original_hostname: []const u8,
    original_port: u16,
    destination: Destination,
    expires_at_unix_seconds: i64,
    ech_config_list: []const u8,
};

pub const OutputKind = enum {
    client_hello,
    retry_client_hello,
    handshake_flight,
    client_finished,
    rejected_client_finished,
    ech_required_alert,
};

/// Owned bytes for one complete TLS flight. The caller frees `bytes` after
/// fully writing it, then reports that completion with `flushed()`.
pub const Output = struct {
    bytes: []u8,
    kind: OutputKind,
};

pub const InputResult = union(enum) {
    need_more,
    send: Output,
};

pub const FlushResult = union(enum) {
    no_output,
    send: Output,
    connected,
    reconnect_needed,
};

const Phase = enum {
    idle,
    waiting_for_peer,
    waiting_for_output_flush,
    retry_ready,
    connected,
    failed,
};

pub const Provisioner = struct {
    allocator: Allocator,
    options: tls_client.Options,
    owned_server_name: []u8,
    original_port: u16,
    destination_value: Destination,
    expires_at_unix_seconds: i64,
    initial_ech_config_list: []const u8,
    last_time_unix_seconds: ?i64 = null,
    client: ?tls_client.Client = null,
    phase: Phase = .idle,
    pending: ?OutputKind = null,
    retry_used: bool = false,
    attempts: u8 = 0,
    offer_compression: bool = false,
    offer_delegated: bool = false,

    /// Create one caller-owned connection attempt from an authenticated
    /// binding. `requested_service_port` must be the port the application
    /// requested before service binding processing. Options must carry that
    /// exact protected hostname, a nonempty normal X.509 trust set, and no raw
    /// public-key mode. Every other proof, group, trust, and ALPN option is
    /// copied unchanged and used on both attempts.
    pub fn init(
        allocator: Allocator,
        options: tls_client.Options,
        requested_service_port: u16,
        binding: AuthenticatedServiceBinding,
    ) Error!Provisioner {
        if (requested_service_port == 0 or binding.original_port != requested_service_port or
            !std.mem.eql(u8, options.server_name, binding.original_hostname)) return error.OriginMismatch;
        if (!ech_config.isValidPublicName(options.server_name)) return error.OriginMismatch;
        if (binding.destination.port == 0) return error.InvalidDestination;
        if (binding.expires_at_unix_seconds <= 0) return error.BindingExpired;
        if (options.offer_raw_public_key or options.trust_anchors.len == 0) return error.UnverifiedMode;
        if (options.ech_config_list != null) return error.ConflictingEchConfigList;
        _ = try selectUsableConfig(binding.ech_config_list, options.server_name);

        const owned_name = try allocator.dupe(u8, options.server_name);
        var pinned = options;
        pinned.server_name = owned_name;
        return .{
            .allocator = allocator,
            .options = pinned,
            .owned_server_name = owned_name,
            .original_port = binding.original_port,
            .destination_value = binding.destination,
            .expires_at_unix_seconds = binding.expires_at_unix_seconds,
            .initial_ech_config_list = binding.ech_config_list,
        };
    }

    /// Initialize from a binding selected at a known time. Seed the clock
    /// before any transport opens so a rollback between selection and the
    /// first ClientHello cannot extend an expired selection.
    pub fn initAt(
        allocator: Allocator,
        options: tls_client.Options,
        requested_service_port: u16,
        binding: AuthenticatedServiceBinding,
        now_unix_seconds: i64,
    ) Error!Provisioner {
        var result = try init(allocator, options, requested_service_port, binding);
        errdefer result.deinit();
        try result.checkTime(now_unix_seconds);
        return result;
    }

    pub fn deinit(self: *Provisioner) void {
        if (self.client) |*client| client.deinit();
        self.allocator.free(self.owned_server_name);
        self.* = undefined;
    }

    /// Configure optional extensions before the first ClientHello. The same
    /// offers apply to an authenticated retry on the fresh connection.
    pub fn setOffers(self: *Provisioner, compression: bool, delegated: bool) Error!void {
        if (self.phase != .idle) return error.BadState;
        if (delegated and self.options.require_mldsa) return error.UnverifiedMode;
        self.offer_compression = compression;
        self.offer_delegated = delegated;
    }

    /// Start attempt one. Call with a trustworthy current Unix timestamp for
    /// each attempt; null, zero, or negative time fails closed.
    pub fn start(self: *Provisioner, now_unix_seconds: ?i64) Error!Output {
        if (self.phase != .idle) return error.BadState;
        try self.checkTime(now_unix_seconds);
        const config_list = self.initial_ech_config_list;
        _ = try selectUsableConfig(config_list, self.owned_server_name);
        var client = try self.newClient(config_list, now_unix_seconds.?);
        errdefer client.deinit();
        const hello = try client.start();
        self.client = client;
        self.phase = .waiting_for_output_flush;
        self.pending = .client_hello;
        self.attempts = 1;
        return .{ .bytes = hello, .kind = .client_hello };
    }

    /// Feed one received TLS byte sequence after all previous output has been
    /// flushed. ECH rejection is surfaced only after the client has generated
    /// its Finished; no server bytes can start a retry by themselves.
    pub fn receive(self: *Provisioner, received: []const u8) tls_client.Error!InputResult {
        if (self.phase != .waiting_for_peer or self.pending != null) return error.BadState;
        const client = if (self.client) |*active| active else return error.BadState;
        const result = client.feed(received) catch |err| {
            self.phase = .failed;
            return err;
        };
        return switch (result) {
            .need_more => .need_more,
            .bytes_to_send => |bytes| blk: {
                const kind: OutputKind = if (client.echRejectionReady())
                    .rejected_client_finished
                else if (client.handshakeDone())
                    .client_finished
                else
                    .handshake_flight;
                self.pending = kind;
                self.phase = .waiting_for_output_flush;
                break :blk .{ .send = .{ .bytes = bytes, .kind = kind } };
            },
        };
    }

    /// Report that the entire previous output reached the transport. Partial
    /// stream writes must be completed by the caller before this call.
    /// Supplying a fresh timestamp here is required only when this flush ends
    /// an ECH-rejected attempt and the one permitted retry is about to start.
    pub fn flushed(self: *Provisioner, now_unix_seconds: ?i64) Error!FlushResult {
        if (self.phase != .waiting_for_output_flush) return error.BadState;
        const pending = self.pending orelse return error.BadState;
        self.pending = null;

        switch (pending) {
            .client_hello, .retry_client_hello, .handshake_flight => {
                self.phase = .waiting_for_peer;
                return .no_output;
            },
            .client_finished => {
                const client = if (self.client) |*active| active else return error.BadState;
                if (!client.handshakeDone() or client.echAccepted() != true) return self.fail(error.EchNotUsable);
                self.phase = .connected;
                return .connected;
            },
            .rejected_client_finished => {
                const client = if (self.client) |*active| active else return error.BadState;
                if (!client.echRejectionReady()) return self.fail(error.BadState);
                const alert = client.takeAlert(error.EchRejected) orelse return self.fail(error.EchRejected);
                self.pending = .ech_required_alert;
                self.phase = .waiting_for_output_flush;
                return .{ .send = .{ .bytes = alert, .kind = .ech_required_alert } };
            },
            .ech_required_alert => {
                _ = self.retryConfigFor(now_unix_seconds) catch |err| return self.fail(err);
                self.phase = .retry_ready;
                return .reconnect_needed;
            },
        }
    }

    /// Fixed endpoint for the whole attempt. It is never changed by retry_configs.
    pub fn destination(self: *const Provisioner) Destination {
        return self.destination_value;
    }

    pub fn requestedServicePort(self: *const Provisioner) u16 {
        return self.original_port;
    }

    pub fn attemptCount(self: *const Provisioner) u8 {
        return self.attempts;
    }

    /// The TLS client becomes available only after a successful Finished flush.
    /// The caller can then use its established record API while this provisioner
    /// remains alive.
    pub fn establishedClient(self: *Provisioner) ?*tls_client.Client {
        if (self.phase != .connected) return null;
        if (self.client) |*client| return client;
        return null;
    }

    /// Start the one permitted retry on a fresh transport after
    /// `flushed()` returned `.reconnect_needed`. This returns a ClientHello;
    /// it never writes to or reuses the transport that carried the rejected
    /// attempt. Missing, malformed, unsupported, or unauthenticated replacement
    /// configs fail closed with no retry ClientHello.
    pub fn startRetry(self: *Provisioner, now_unix_seconds: ?i64) Error!Output {
        if (self.phase != .retry_ready) return error.BadState;
        const retry_list = self.retryConfigFor(now_unix_seconds) catch |err| return self.fail(err);
        self.retry_used = true;
        const old = if (self.client) |*active| active else return self.fail(error.BadState);

        // Client.init copies retry_list before the old attempt is deinitialized.
        // Start also occurs while the old Client (and its authenticated retry
        // bytes) remains alive, so no borrowed retry data can dangle.
        var replacement = self.newClient(retry_list, now_unix_seconds.?) catch |err| return self.fail(err);
        errdefer replacement.deinit();
        const hello = replacement.start() catch |err| return self.fail(err);

        old.deinit();
        self.client = replacement;
        self.attempts = 2;
        self.pending = .retry_client_hello;
        self.phase = .waiting_for_output_flush;
        return .{ .bytes = hello, .kind = .retry_client_hello };
    }

    fn retryConfigFor(self: *Provisioner, now_unix_seconds: ?i64) Error![]const u8 {
        if (self.retry_used) return error.RetryExhausted;
        try self.checkTime(now_unix_seconds);
        const client = if (self.client) |*active| active else return error.BadState;
        const retry_list = client.echRetryConfigs() orelse return error.NoRetryConfigs;
        _ = try selectUsableConfig(retry_list, self.owned_server_name);
        return retry_list;
    }

    fn newClient(self: *Provisioner, config_list: []const u8, now_unix_seconds: i64) Error!tls_client.Client {
        var attempt_options = self.options;
        attempt_options.server_name = self.owned_server_name;
        attempt_options.ech_config_list = config_list;
        attempt_options.require_ech = true;
        attempt_options.now_unix_seconds = now_unix_seconds;
        var client = try tls_client.Client.init(self.allocator, attempt_options);
        if (self.offer_compression) client.offerCertCompression();
        if (self.offer_delegated) client.offerDelegatedCredentials();
        return client;
    }

    fn checkTime(self: *Provisioner, now_unix_seconds: ?i64) Error!void {
        const now = now_unix_seconds orelse return error.NoUsableClock;
        if (now <= 0) return error.NoUsableClock;
        if (self.last_time_unix_seconds) |previous| {
            if (now < previous) return error.ClockRollback;
        }
        self.last_time_unix_seconds = now;
        if (now >= self.expires_at_unix_seconds) {
            self.phase = .failed;
            return error.BindingExpired;
        }
    }

    fn fail(self: *Provisioner, err: anytype) @TypeOf(err) {
        self.phase = .failed;
        self.pending = null;
        return err;
    }
};

/// Check a candidate without opening a connection or mutating a client.
/// Selection uses the same suites and cover-name rules as actual attempts.
pub fn selectUsableConfig(list: []const u8, origin_name: []const u8) Error!ech_config.AeadSelection {
    if (list.len < 2 or list.len > @as(usize, std.math.maxInt(u16)) + 2) return error.InvalidEchConfigList;
    ech_config.validateList(list) catch return error.InvalidEchConfigList;
    const selection = (ech_config.selectSupportedAead(
        list,
        ech_seal.kem_id,
        ech_seal.kdf_id,
        ech_seal.hpke_public_key_len,
        ech_seal.selectAeadId,
    ) catch return error.InvalidEchConfigList) orelse return error.NoUsableEchConfig;
    if (std.ascii.eqlIgnoreCase(selection.config.public_name, origin_name)) return error.CoverNameMatchesOrigin;
    return selection;
}

test "ECH provisioner accepts ECH and never emits the protected name in the outer ClientHello" {
    const testing = std.testing;
    const allocator = testing.allocator;
    const tls_server = @import("tls_server.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");

    const signing_key = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x71)));
    var cert_storage: [2048]u8 = undefined;
    const cert = try x509_selfsign.buildSelfSigned(&cert_storage, .{
        .common_name = "origin.example",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x71, 0x01 },
        .key_pair = signing_key,
        .dns_names = &.{ "origin.example", "cover.example" },
        .is_ca = true,
    });
    const hpke_key = try @import("hpke.zig").KeyPair.generateDeterministic(@as([32]u8, @splat(0x72)));
    var list_storage: [600]u8 = undefined;
    const list = buildTestEchList(&list_storage, 0x72, &hpke_key.public_key, "cover.example", ech_seal.aead_id);
    const cert_chain = [_][]const u8{cert};
    const ech_keys = [_]tls_server.EchKey{.{ .config = list, .private_key = hpke_key.secret_key }};
    var server = try tls_server.Server.init(allocator, .{
        .cert_chain = &cert_chain,
        .signing_key = signing_key,
        .ech_keys = &ech_keys,
    });
    defer server.deinit();

    var provisioner = try testProvisioner(allocator, .{
        .server_name = "origin.example",
        .trust_anchors = &.{cert},
        .alpn_protocols = &.{"h2"},
    }, list, 443, 2_100_000_000);
    defer provisioner.deinit();

    const hello = try provisioner.start(2_000_000_000);
    defer allocator.free(hello.bytes);
    try testing.expectEqual(OutputKind.client_hello, hello.kind);
    try testing.expect(std.mem.indexOf(u8, hello.bytes, "cover.example") != null);
    try testing.expect(std.mem.indexOf(u8, hello.bytes, "origin.example") == null);
    try testing.expectEqual(@as(u16, 443), provisioner.requestedServicePort());
    try testing.expectEqual(@as(u16, 8443), provisioner.destination().port);
    switch (provisioner.destination().address) {
        .ipv4 => |ip| try testing.expectEqualSlices(u8, &.{ 192, 0, 2, 77 }, &ip),
        .ipv6 => return error.TestUnexpectedResult,
    }

    try expectNoOutput(try provisioner.flushed(null));
    const server_flight = try serverFlight(&server, hello.bytes);
    defer allocator.free(server_flight);
    try testing.expect(server.ech_accepted);
    const finished = try expectSend(try provisioner.receive(server_flight));
    defer allocator.free(finished.bytes);
    try testing.expectEqual(OutputKind.client_finished, finished.kind);
    try expectNeedMore(try server.feed(finished.bytes));
    try testing.expect(server.handshakeDone());
    try expectConnected(try provisioner.flushed(null));
    const client = provisioner.establishedClient() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(?bool, true), client.echAccepted());
}

test "ECH provisioner stale config retries once on a fresh connection with the same origin and destination" {
    const testing = std.testing;
    const allocator = testing.allocator;
    const tls_server = @import("tls_server.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const hpke = @import("hpke.zig");

    const signing_key = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x73)));
    var cover_cert_storage: [2048]u8 = undefined;
    const cover_cert = try x509_selfsign.buildSelfSigned(&cover_cert_storage, .{
        .common_name = "cover.example",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x73, 0x01 },
        .key_pair = signing_key,
        .dns_names = &.{"cover.example"},
        .is_ca = true,
    });
    var origin_cert_storage: [2048]u8 = undefined;
    const origin_cert = try x509_selfsign.buildSelfSigned(&origin_cert_storage, .{
        .common_name = "origin.example",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x73, 0x02 },
        .key_pair = signing_key,
        .dns_names = &.{"origin.example"},
        .is_ca = true,
    });

    const stale_key = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x74)));
    const active_key = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x75)));
    var stale_storage: [600]u8 = undefined;
    var active_storage: [600]u8 = undefined;
    const stale_list = buildTestEchList(&stale_storage, 0x74, &stale_key.public_key, "cover.example", ech_seal.aead_id);
    const active_list = buildTestEchList(&active_storage, 0x75, &active_key.public_key, "cover.example", ech_seal.aead_id);
    const cert_chain = [_][]const u8{cover_cert};
    const origin_chain = [_][]const u8{origin_cert};
    const origin_name = [_][]const u8{"origin.example"};
    const sni_certs = [_]tls_server.SniCert{.{
        .server_names = &origin_name,
        .cert_chain = &origin_chain,
        .signing_key = signing_key,
    }};
    const ech_keys = [_]tls_server.EchKey{.{ .config = active_list, .private_key = active_key.secret_key }};

    // The same server identity and IP endpoint are used for both TLS
    // connections. The first server object closes after ECH rejection; the
    // replacement server object represents a fresh accepted transport.
    var rejecting_peer = try tls_server.Server.init(allocator, .{
        .cert_chain = &cert_chain,
        .signing_key = signing_key,
        .ech_keys = &ech_keys,
        .ech_retry_config_list = active_list,
        .sni_certs = &sni_certs,
        .alpn_protocols = &.{"h2"},
    });
    defer rejecting_peer.deinit();
    var provisioner = try testProvisioner(allocator, .{
        .server_name = "origin.example",
        .trust_anchors = &.{ cover_cert, origin_cert },
        .groups = &.{.x25519},
        .alpn_protocols = &.{"h2"},
        .require_mldsa = false,
    }, stale_list, 443, 2_100_000_000);
    defer provisioner.deinit();

    try provisioner.setOffers(true, true);
    const alert = try driveToRejectedAlert(&provisioner, &rejecting_peer, 2_000_000_000);
    defer allocator.free(alert.bytes);
    try expectPeerEchRequired(&rejecting_peer, alert.bytes);
    try expectReconnect(try provisioner.flushed(2_000_000_001));

    const endpoint = provisioner.destination();
    const retry_hello = try provisioner.startRetry(2_000_000_002);
    defer allocator.free(retry_hello.bytes);
    try testing.expectEqual(OutputKind.retry_client_hello, retry_hello.kind);
    try testing.expect(provisioner.client.?.offer_cert_compression);
    try testing.expect(provisioner.client.?.offer_delegated_credential);
    try testing.expectError(error.BadState, provisioner.setOffers(false, false));
    try testing.expect(std.mem.indexOf(u8, retry_hello.bytes, "origin.example") == null);
    try testing.expectEqual(@as(u8, 2), provisioner.attemptCount());
    try testing.expectEqual(endpoint.port, provisioner.destination().port);
    switch (endpoint.address) {
        .ipv4 => |ip| switch (provisioner.destination().address) {
            .ipv4 => |retry_ip| try testing.expectEqualSlices(u8, &ip, &retry_ip),
            .ipv6 => return error.TestUnexpectedResult,
        },
        .ipv6 => |ip| switch (provisioner.destination().address) {
            .ipv6 => |retry_ip| try testing.expectEqualSlices(u8, &ip, &retry_ip),
            .ipv4 => return error.TestUnexpectedResult,
        },
    }
    try testing.expectEqual(@as(u16, 443), provisioner.requestedServicePort());

    var accepting_peer = try tls_server.Server.init(allocator, .{
        .cert_chain = &cert_chain,
        .signing_key = signing_key,
        .ech_keys = &ech_keys,
        .sni_certs = &sni_certs,
        .alpn_protocols = &.{"h2"},
    });
    defer accepting_peer.deinit();
    try expectNoOutput(try provisioner.flushed(null));
    const server_flight = try serverFlight(&accepting_peer, retry_hello.bytes);
    defer allocator.free(server_flight);
    try testing.expect(accepting_peer.ech_accepted);
    try testing.expectEqual(@as(?usize, 0), accepting_peer.sni_cert);
    const finished = try expectSend(try provisioner.receive(server_flight));
    defer allocator.free(finished.bytes);
    try testing.expectEqual(OutputKind.client_finished, finished.kind);
    try expectNeedMore(try accepting_peer.feed(finished.bytes));
    try expectConnected(try provisioner.flushed(null));
    const client = provisioner.establishedClient() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(?bool, true), client.echAccepted());
    const session = client.sessionInfo() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(.x25519, session.group);
    try testing.expectEqualStrings("h2", session.alpn orelse return error.TestUnexpectedResult);
}

test "ECH provisioner binds the first ClientHello to the selection clock" {
    const key = try @import("hpke.zig").KeyPair.generateDeterministic(@as([32]u8, @splat(0x76)));
    var storage: [600]u8 = undefined;
    const origin = "origin.example";
    const options = tls_client.Options{ .server_name = origin, .trust_anchors = &.{"anchor"} };
    const binding = AuthenticatedServiceBinding{
        .original_hostname = origin,
        .original_port = 443,
        .destination = .{ .address = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = 8443 },
        .expires_at_unix_seconds = 120,
        .ech_config_list = buildTestEchList(&storage, 0x76, &key.public_key, "cover.example", ech_seal.aead_id),
    };
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.NoUsableClock, Provisioner.initAt(allocator, options, 443, binding, 0));
    try std.testing.expectError(error.BindingExpired, Provisioner.initAt(allocator, options, 443, binding, 120));
    var earlier = try Provisioner.initAt(allocator, options, 443, binding, 100);
    defer earlier.deinit();
    try std.testing.expectError(error.ClockRollback, earlier.start(99));
    try std.testing.expectEqual(@as(u8, 0), earlier.attemptCount());
    var later = try Provisioner.initAt(allocator, options, 443, binding, 100);
    defer later.deinit();
    try std.testing.expectError(error.BindingExpired, later.start(120));
    try std.testing.expectEqual(@as(u8, 0), later.attemptCount());
}

test "ECH provisioner validates origin, clock, authentication mode, and ECHConfigList closed" {
    const testing = std.testing;
    const allocator = testing.allocator;
    const hpke = @import("hpke.zig");
    const hpke_key = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x76)));
    var valid_storage: [600]u8 = undefined;
    const valid_list = buildTestEchList(&valid_storage, 0x76, &hpke_key.public_key, "cover.example", ech_seal.aead_id);
    const dummy_anchor = [_]u8{1};
    const base_options = tls_client.Options{ .server_name = "origin.example", .trust_anchors = &.{&dummy_anchor} };

    try testing.expectError(error.OriginMismatch, testProvisionerWithOrigin(allocator, base_options, "other.example", 443, 443, valid_list));
    try testing.expectError(error.OriginMismatch, testProvisionerWithOrigin(allocator, base_options, "origin.example", 443, 444, valid_list));
    try testing.expectError(error.UnverifiedMode, testProvisioner(allocator, .{
        .server_name = "origin.example",
        .trust_anchors = &.{&dummy_anchor},
        .offer_raw_public_key = true,
    }, valid_list, 443, 2_100_000_000));
    try testing.expectError(error.ConflictingEchConfigList, testProvisioner(allocator, .{
        .server_name = "origin.example",
        .trust_anchors = &.{&dummy_anchor},
        .ech_config_list = valid_list,
    }, valid_list, 443, 2_100_000_000));
    var same_name_storage: [600]u8 = undefined;
    const same_name_list = buildSameNameList(&same_name_storage, &hpke_key.public_key);
    try testing.expectError(error.CoverNameMatchesOrigin, testProvisioner(allocator, .{
        .server_name = "ORIGIN.EXAMPLE",
        .trust_anchors = &.{&dummy_anchor},
    }, same_name_list, 443, 2_100_000_000));

    const malformed_storage: [2]u8 = .{ 0, 0 };
    try testing.expectError(error.InvalidEchConfigList, testProvisioner(allocator, .{
        .server_name = "origin.example",
        .trust_anchors = &.{&dummy_anchor},
    }, &malformed_storage, 443, 2_100_000_000));

    var unsupported_storage: [600]u8 = undefined;
    const unsupported = buildTestEchList(&unsupported_storage, 0x77, &hpke_key.public_key, "cover.example", 0x9999);
    try testing.expectError(error.NoUsableEchConfig, testProvisioner(allocator, .{
        .server_name = "origin.example",
        .trust_anchors = &.{&dummy_anchor},
    }, unsupported, 443, 2_100_000_000));

    var expired = try testProvisioner(allocator, base_options, valid_list, 443, 2_000_000_000);
    defer expired.deinit();
    try testing.expectError(error.NoUsableClock, expired.start(null));
    try testing.expectError(error.NoUsableClock, expired.start(0));
    try testing.expectError(error.BindingExpired, expired.start(2_000_000_000));
    try testing.expectError(error.BadState, expired.start(1_999_999_999));

    var valid = try testProvisioner(allocator, base_options, valid_list, 443, 2_100_000_000);
    defer valid.deinit();
    const hello = try valid.start(2_000_000_000);
    defer allocator.free(hello.bytes);
    try testing.expectError(error.BadState, valid.start(2_000_000_000));
}

test "ECH provisioner rejects unauthenticated cover identity before retry eligibility" {
    const testing = std.testing;
    const allocator = testing.allocator;
    const tls_server = @import("tls_server.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const hpke = @import("hpke.zig");

    const signing_key = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x78)));
    var cert_storage: [2048]u8 = undefined;
    const cert = try x509_selfsign.buildSelfSigned(&cert_storage, .{
        .common_name = "origin.example",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x78, 0x01 },
        .key_pair = signing_key,
        .dns_names = &.{"origin.example"},
        .is_ca = true,
    });
    const stale_key = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x79)));
    const active_key = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x7a)));
    var stale_storage: [600]u8 = undefined;
    var active_storage: [600]u8 = undefined;
    const stale_list = buildTestEchList(&stale_storage, 0x79, &stale_key.public_key, "cover.example", ech_seal.aead_id);
    const active_list = buildTestEchList(&active_storage, 0x7a, &active_key.public_key, "cover.example", ech_seal.aead_id);
    const cert_chain = [_][]const u8{cert};
    const ech_keys = [_]tls_server.EchKey{.{ .config = active_list, .private_key = active_key.secret_key }};
    var server = try tls_server.Server.init(allocator, .{
        .cert_chain = &cert_chain,
        .signing_key = signing_key,
        .ech_keys = &ech_keys,
        .ech_retry_config_list = active_list,
    });
    defer server.deinit();
    var provisioner = try testProvisioner(allocator, .{
        .server_name = "origin.example",
        .trust_anchors = &.{cert},
    }, stale_list, 443, 2_100_000_000);
    defer provisioner.deinit();

    const hello = try provisioner.start(2_000_000_000);
    defer allocator.free(hello.bytes);
    try expectNoOutput(try provisioner.flushed(null));
    const flight = try serverFlight(&server, hello.bytes);
    defer allocator.free(flight);
    try testing.expect(!server.ech_accepted);
    try testing.expectError(error.CertificateNameMismatch, provisioner.receive(flight));
    try testing.expectEqual(@as(u8, 1), provisioner.attemptCount());
    try testing.expect(provisioner.establishedClient() == null);
}

test "ECH provisioner expires or rejects clock rollback between reconnect and retry" {
    const testing = std.testing;
    const allocator = testing.allocator;
    const tls_server = @import("tls_server.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const hpke = @import("hpke.zig");

    const signing_key = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x80)));
    var cert_storage: [2048]u8 = undefined;
    const cert = try x509_selfsign.buildSelfSigned(&cert_storage, .{
        .common_name = "origin.example",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x80, 0x01 },
        .key_pair = signing_key,
        .dns_names = &.{ "origin.example", "cover.example" },
        .is_ca = true,
    });
    const stale_key = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x81)));
    const active_key = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x82)));
    var stale_storage: [600]u8 = undefined;
    var active_storage: [600]u8 = undefined;
    const stale_list = buildTestEchList(&stale_storage, 0x81, &stale_key.public_key, "cover.example", ech_seal.aead_id);
    const active_list = buildTestEchList(&active_storage, 0x82, &active_key.public_key, "cover.example", ech_seal.aead_id);
    const cert_chain = [_][]const u8{cert};
    const ech_keys = [_]tls_server.EchKey{.{ .config = active_list, .private_key = active_key.secret_key }};

    // A timestamp at the exact binding expiry is rejected even after the
    // caller has closed the old transport and received reconnect_needed.
    var expiring_peer = try tls_server.Server.init(allocator, .{
        .cert_chain = &cert_chain,
        .signing_key = signing_key,
        .ech_keys = &ech_keys,
        .ech_retry_config_list = active_list,
    });
    defer expiring_peer.deinit();
    var expiring = try testProvisioner(allocator, .{
        .server_name = "origin.example",
        .trust_anchors = &.{cert},
    }, stale_list, 443, 2_000_000_002);
    defer expiring.deinit();
    const expiring_alert = try driveToRejectedAlert(&expiring, &expiring_peer, 2_000_000_000);
    defer allocator.free(expiring_alert.bytes);
    try expectPeerEchRequired(&expiring_peer, expiring_alert.bytes);
    try expectReconnect(try expiring.flushed(2_000_000_001));
    try testing.expectError(error.BindingExpired, expiring.startRetry(2_000_000_002));
    try testing.expectEqual(@as(u8, 1), expiring.attemptCount());

    // A clock rollback between the flush check and explicit fresh-transport
    // retry also fails before a retry ClientHello can be produced.
    var rollback_peer = try tls_server.Server.init(allocator, .{
        .cert_chain = &cert_chain,
        .signing_key = signing_key,
        .ech_keys = &ech_keys,
        .ech_retry_config_list = active_list,
    });
    defer rollback_peer.deinit();
    var rollback = try testProvisioner(allocator, .{
        .server_name = "origin.example",
        .trust_anchors = &.{cert},
    }, stale_list, 443, 2_100_000_000);
    defer rollback.deinit();
    const rollback_alert = try driveToRejectedAlert(&rollback, &rollback_peer, 2_000_000_000);
    defer allocator.free(rollback_alert.bytes);
    try expectPeerEchRequired(&rollback_peer, rollback_alert.bytes);
    try expectReconnect(try rollback.flushed(2_000_000_001));
    try testing.expectError(error.ClockRollback, rollback.startRetry(2_000_000_000));
    try testing.expectEqual(@as(u8, 1), rollback.attemptCount());
}

test "ECH provisioner refuses missing replacement and a second refusal without reconnecting" {
    const testing = std.testing;
    const allocator = testing.allocator;
    const tls_server = @import("tls_server.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const hpke = @import("hpke.zig");

    const signing_key = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x7b)));
    var cert_storage: [2048]u8 = undefined;
    const cert = try x509_selfsign.buildSelfSigned(&cert_storage, .{
        .common_name = "origin.example",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x7b, 0x01 },
        .key_pair = signing_key,
        .dns_names = &.{ "origin.example", "cover.example" },
        .is_ca = true,
    });
    const key_a = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x7c)));
    const key_b = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x7d)));
    const key_c = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x7e)));
    const key_d = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x7f)));
    var list_a_storage: [600]u8 = undefined;
    var list_b_storage: [600]u8 = undefined;
    var list_c_storage: [600]u8 = undefined;
    var list_d_storage: [600]u8 = undefined;
    const list_a = buildTestEchList(&list_a_storage, 0x7c, &key_a.public_key, "cover.example", ech_seal.aead_id);
    const list_b = buildTestEchList(&list_b_storage, 0x7d, &key_b.public_key, "cover.example", ech_seal.aead_id);
    const list_c = buildTestEchList(&list_c_storage, 0x7e, &key_c.public_key, "cover.example", ech_seal.aead_id);
    const list_d = buildTestEchList(&list_d_storage, 0x7f, &key_d.public_key, "cover.example", ech_seal.aead_id);
    const cert_chain = [_][]const u8{cert};

    // First branch: a valid ECH rejection with no retry_configs must send the
    // alert and then terminate without asking for reconnect.
    const no_retry_keys = [_]tls_server.EchKey{.{ .config = list_b, .private_key = key_b.secret_key }};
    var no_retry_peer = try tls_server.Server.init(allocator, .{
        .cert_chain = &cert_chain,
        .signing_key = signing_key,
        .ech_keys = &no_retry_keys,
    });
    defer no_retry_peer.deinit();
    var no_retry = try testProvisioner(allocator, .{
        .server_name = "origin.example",
        .trust_anchors = &.{cert},
    }, list_a, 443, 2_100_000_000);
    defer no_retry.deinit();
    const no_retry_alert = try driveToRejectedAlert(&no_retry, &no_retry_peer, 2_000_000_000);
    defer allocator.free(no_retry_alert.bytes);
    try expectPeerEchRequired(&no_retry_peer, no_retry_alert.bytes);
    try testing.expectError(error.NoRetryConfigs, no_retry.flushed(2_000_000_001));
    try testing.expectEqual(@as(u8, 1), no_retry.attemptCount());

    // Second branch: first peer advertises a valid replacement which the new
    // connection also rejects and replaces. The second alert is still flushed,
    // but no third connection is requested.
    const first_keys = [_]tls_server.EchKey{.{ .config = list_b, .private_key = key_b.secret_key }};
    var first_peer = try tls_server.Server.init(allocator, .{
        .cert_chain = &cert_chain,
        .signing_key = signing_key,
        .ech_keys = &first_keys,
        .ech_retry_config_list = list_c,
    });
    defer first_peer.deinit();
    var provisioner = try testProvisioner(allocator, .{
        .server_name = "origin.example",
        .trust_anchors = &.{cert},
    }, list_a, 443, 2_100_000_000);
    defer provisioner.deinit();
    const first_alert = try driveToRejectedAlert(&provisioner, &first_peer, 2_000_000_000);
    defer allocator.free(first_alert.bytes);
    try expectPeerEchRequired(&first_peer, first_alert.bytes);
    try expectReconnect(try provisioner.flushed(2_000_000_001));

    const retry_hello = try provisioner.startRetry(2_000_000_002);
    defer allocator.free(retry_hello.bytes);
    try expectNoOutput(try provisioner.flushed(null));
    const second_keys = [_]tls_server.EchKey{.{ .config = list_d, .private_key = key_d.secret_key }};
    var second_peer = try tls_server.Server.init(allocator, .{
        .cert_chain = &cert_chain,
        .signing_key = signing_key,
        .ech_keys = &second_keys,
        .ech_retry_config_list = list_d,
    });
    defer second_peer.deinit();
    const second_flight = try serverFlight(&second_peer, retry_hello.bytes);
    defer allocator.free(second_flight);
    const second_finished = try expectSend(try provisioner.receive(second_flight));
    defer allocator.free(second_finished.bytes);
    try testing.expectEqual(OutputKind.rejected_client_finished, second_finished.kind);
    try expectNeedMore(try second_peer.feed(second_finished.bytes));
    const second_alert = switch (try provisioner.flushed(null)) {
        .send => |out| out,
        else => return error.TestUnexpectedResult,
    };
    defer allocator.free(second_alert.bytes);
    try expectPeerEchRequired(&second_peer, second_alert.bytes);
    try testing.expectError(error.RetryExhausted, provisioner.flushed(2_000_000_003));
    try testing.expectEqual(@as(u8, 2), provisioner.attemptCount());
}

fn testProvisioner(
    allocator: Allocator,
    options: tls_client.Options,
    config_list: []const u8,
    service_port: u16,
    expires_at: i64,
) Error!Provisioner {
    return Provisioner.init(allocator, options, service_port, .{
        .original_hostname = options.server_name,
        .original_port = service_port,
        .destination = .{ .address = .{ .ipv4 = .{ 192, 0, 2, 77 } }, .port = 8443 },
        .expires_at_unix_seconds = expires_at,
        .ech_config_list = config_list,
    });
}

fn testProvisionerWithOrigin(
    allocator: Allocator,
    options: tls_client.Options,
    binding_name: []const u8,
    binding_port: u16,
    service_port: u16,
    config_list: []const u8,
) Error!Provisioner {
    return Provisioner.init(allocator, options, service_port, .{
        .original_hostname = binding_name,
        .original_port = binding_port,
        .destination = .{ .address = .{ .ipv4 = .{ 192, 0, 2, 77 } }, .port = 8443 },
        .expires_at_unix_seconds = 2_100_000_000,
        .ech_config_list = config_list,
    });
}

fn buildSameNameList(buf: []u8, public_key: []const u8) []const u8 {
    return buildTestEchList(buf, 0x80, public_key, "origin.example", ech_seal.aead_id);
}

fn buildTestEchList(buf: []u8, config_id: u8, public_key: []const u8, public_name: []const u8, aead_id: u16) []const u8 {
    var contents: [512]u8 = undefined;
    var n: usize = 0;
    contents[n] = config_id;
    n += 1;
    std.mem.writeInt(u16, contents[n..][0..2], ech_seal.kem_id, .big);
    n += 2;
    std.mem.writeInt(u16, contents[n..][0..2], @intCast(public_key.len), .big);
    n += 2;
    @memcpy(contents[n .. n + public_key.len], public_key);
    n += public_key.len;
    std.mem.writeInt(u16, contents[n..][0..2], 4, .big);
    n += 2;
    std.mem.writeInt(u16, contents[n..][0..2], ech_seal.kdf_id, .big);
    n += 2;
    std.mem.writeInt(u16, contents[n..][0..2], aead_id, .big);
    n += 2;
    contents[n] = 64;
    n += 1;
    contents[n] = @intCast(public_name.len);
    n += 1;
    @memcpy(contents[n .. n + public_name.len], public_name);
    n += public_name.len;
    std.mem.writeInt(u16, contents[n..][0..2], 0, .big);
    n += 2;

    var entry: [560]u8 = undefined;
    var m: usize = 0;
    std.mem.writeInt(u16, entry[m..][0..2], ech_config.version_draft13, .big);
    m += 2;
    std.mem.writeInt(u16, entry[m..][0..2], @intCast(n), .big);
    m += 2;
    @memcpy(entry[m .. m + n], contents[0..n]);
    m += n;
    std.mem.writeInt(u16, buf[0..2], @intCast(m), .big);
    @memcpy(buf[2 .. 2 + m], entry[0..m]);
    return buf[0 .. 2 + m];
}

fn serverFlight(server: anytype, hello: []const u8) ![]u8 {
    return switch (try server.feed(hello)) {
        .bytes_to_send => |bytes| bytes,
        .need_more => error.TestUnexpectedResult,
    };
}

fn driveToRejectedAlert(provisioner: *Provisioner, server: anytype, now: i64) !Output {
    const allocator = std.testing.allocator;
    const hello = try provisioner.start(now);
    defer allocator.free(hello.bytes);
    try expectNoOutput(try provisioner.flushed(null));
    const flight = try serverFlight(server, hello.bytes);
    defer allocator.free(flight);
    const finished = try expectSend(try provisioner.receive(flight));
    defer allocator.free(finished.bytes);
    try std.testing.expectEqual(OutputKind.rejected_client_finished, finished.kind);
    try expectNeedMore(try server.feed(finished.bytes));
    return switch (try provisioner.flushed(null)) {
        .send => |out| out,
        else => error.TestUnexpectedResult,
    };
}

fn expectPeerEchRequired(server: anytype, alert_bytes: []const u8) !void {
    try std.testing.expectError(error.TlsAlert, server.decrypt(alert_bytes));
    try std.testing.expectEqual(tls_alert.AlertDescription.ech_required, server.peer_alert.?.description);
}

fn expectSend(input: InputResult) !Output {
    return switch (input) {
        .send => |out| out,
        .need_more => error.TestUnexpectedResult,
    };
}

fn expectNeedMore(result: anytype) !void {
    switch (result) {
        .need_more => {},
        else => return error.TestUnexpectedResult,
    }
}

fn expectNoOutput(result: FlushResult) !void {
    switch (result) {
        .no_output => {},
        else => return error.TestUnexpectedResult,
    }
}

fn expectReconnect(result: FlushResult) !void {
    switch (result) {
        .reconnect_needed => {},
        else => return error.TestUnexpectedResult,
    }
}

fn expectConnected(result: FlushResult) !void {
    switch (result) {
        .connected => {},
        else => return error.TestUnexpectedResult,
    }
}
