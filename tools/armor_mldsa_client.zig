// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Isolated loopback TLS client for the next-major ML-DSA client-proof path.
//!
//! This tool accepts one canonical seed-only RFC 9881 PrivateKeyInfo on stdin.
//! The credential registry owns the private seed and supplies a pinned
//! X.509 client leaf plus one TLS CertificateVerify signature to tls_client.Next.

const std = @import("std");
const onyx_server = @import("onyx_server");
const transport = @import("tls_transport");
const registry_mod = @import("armor_mldsa_registry.zig");
const crl_args = @import("armor_mldsa_crl_args.zig");

const tls_client = onyx_server.crypto.tls_client;
const SignatureScheme = onyx_server.proto.tls_signature_scheme.SignatureScheme;
const x509 = onyx_server.crypto.x509;
const net = std.Io.net;
const Allocator = std.mem.Allocator;

const private_key_info_len: usize = 54;
const localhost = "localhost";
const client_dns_name = "client.armor.test";
const app_message = "armor-mldsa-client-echo\n";
const handshake_timeout_ms: i64 = 10_000;
const application_timeout_ms: i64 = 10_000;
const lease_timeout_ms: u64 = 30_000;

const accepted_issuer_schemes = [_]SignatureScheme{
    .rsa_pss_rsae_sha256,
    .ecdsa_secp256r1_sha256,
    .ecdsa_secp384r1_sha384,
    .ed25519,
    .rsa_pkcs1_sha256,
    .mldsa65,
    .mldsa44,
    .mldsa87,
};

/// The stable identity object passed to `tls_client.Next`. It pins once per
/// handshake, copies the selected leaf into owned storage, and exposes no raw
/// signing key or generic-message signing method.
pub const ArmorTlsV2ClientIdentity = struct {
    registry: *registry_mod.Registry,
    io: std.Io,
    owner: registry_mod.OwnerId = 1,
    signature_scheme: SignatureScheme,
    pin: ?registry_mod.Pinned = null,
    pin_live: bool = false,
    pin_cancelled: bool = false,
    selected_hash_len: usize = 0,
    lease_deadline_ms: u64 = 0,
    leaf_buffer: [x509.MaxDerLen]u8 = undefined,
    leaf_len: usize = 0,
    chain_storage: [1][]const u8 = .{&.{}},
    pin_count: usize = 0,
    sign_count: usize = 0,
    cancel_count: usize = 0,

    /// Decline client authentication unless the verified server proof is the
    /// ML-DSA-65 identity used by this isolated peer scenario.
    pub fn acceptsServerProof(self: *const ArmorTlsV2ClientIdentity, server_scheme: SignatureScheme) bool {
        _ = self;
        return server_scheme == .mldsa65;
    }

    pub fn select(self: *ArmorTlsV2ClientIdentity, sni: []const u8, hash_len: usize) !void {
        if (!std.mem.eql(u8, sni, localhost)) return error.ServerNameMismatch;
        if (hash_len != 32 and hash_len != 48) return error.UnsupportedDigestLength;

        if (self.pin) |_| {
            if (!self.pin_live) return error.PinConsumed;
            if (self.selected_hash_len != hash_len) return error.RetrySelectionChanged;
            if (monotonicNow(self.io) >= self.lease_deadline_ms) return error.PinExpired;
            return;
        }

        const monotonic_now = monotonicNow(self.io);
        const deadline = std.math.add(u64, monotonic_now, lease_timeout_ms) catch return error.InvalidDeadline;
        const digest_kind: registry_mod.DigestKind = if (hash_len == 32) .sha256 else .sha384;
        const pinned = try self.registry.pin(.{
            .owner = self.owner,
            .role = .client,
            .name = client_dns_name,
            .sni = localhost,
            .scheme = self.signature_scheme,
            .digest_kind = digest_kind,
            .monotonic_deadline = deadline,
        }, wallNow(self.io), monotonic_now, &self.leaf_buffer);

        self.pin = pinned;
        self.pin_live = true;
        self.pin_cancelled = false;
        self.selected_hash_len = hash_len;
        self.lease_deadline_ms = deadline;
        self.leaf_len = pinned.leaf_len;
        self.chain_storage[0] = self.leaf_buffer[0..self.leaf_len];
        self.pin_count += 1;
    }

    pub fn scheme(self: *ArmorTlsV2ClientIdentity) SignatureScheme {
        return self.signature_scheme;
    }

    pub fn chain(self: *ArmorTlsV2ClientIdentity) []const []const u8 {
        if (self.pin == null or self.leaf_len == 0 or
            monotonicNow(self.io) >= self.lease_deadline_ms)
            return &.{};
        return self.chain_storage[0..1];
    }

    /// Return the registry-owned direct issuer for this locally selected leaf
    /// while its copied chain is still in lease time. This does not inspect or
    /// mutate registry pin state; the slice remains stable until teardown.
    pub fn directIssuer(self: *const ArmorTlsV2ClientIdentity) []const u8 {
        if (self.pin == null or self.leaf_len == 0 or
            monotonicNow(self.io) >= self.lease_deadline_ms)
            return &.{};
        return self.registry.issuerDer();
    }

    /// Sign only the TLS transcript hash selected by Next and consume the
    /// registry's client-role pin through its typed CertificateVerify path.
    pub fn sign(self: *ArmorTlsV2ClientIdentity, transcript_hash: []const u8, out: []u8) !usize {
        const pinned = self.pin orelse return error.NotSelected;
        if (!self.pin_live) return error.PinConsumed;
        if (transcript_hash.len != self.selected_hash_len) return error.DigestLengthMismatch;
        if (monotonicNow(self.io) >= self.lease_deadline_ms) return error.PinExpired;

        const digest: registry_mod.Digest = switch (transcript_hash.len) {
            32 => .{ .sha256 = transcript_hash[0..32].* },
            48 => .{ .sha384 = transcript_hash[0..48].* },
            else => return error.UnsupportedDigestLength,
        };
        const signed = try self.registry.sign(.{
            .pin_id = pinned.id,
            .owner = self.owner,
            .role = .client,
            .name = client_dns_name,
            .sni = localhost,
            .scheme = self.signature_scheme,
            .digest = digest,
        }, wallNow(self.io), monotonicNow(self.io), out);
        if (signed.scheme != self.signature_scheme.toInt()) return error.SignatureSchemeMismatch;
        if (signed.signature.len > out.len) return error.SignatureTooLarge;
        self.pin_live = false;
        self.sign_count += 1;
        return signed.signature.len;
    }

    /// Cancel once, releasing an unused pin. A consumed pin needs no registry
    /// cancellation, but still records one provider teardown.
    pub fn cancel(self: *ArmorTlsV2ClientIdentity) void {
        if (self.pin_cancelled) return;
        self.pin_cancelled = true;
        self.cancel_count += 1;
        if (self.pin_live) {
            if (self.pin) |pinned|
                self.registry.cancel(pinned.id, self.owner, monotonicNow(self.io)) catch {};
            self.pin_live = false;
        }
    }
};

pub fn main(init: std.process.Init) void {
    run(init) catch |err| {
        std.debug.print("armor_mldsa_client: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
}

fn run(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;
    var args = try std.process.Args.iterateAllocator(init.minimal.args, allocator);
    defer args.deinit();
    _ = args.next() orelse return error.InvalidArguments;

    var positional: [6][]const u8 = undefined;
    for (&positional) |*arg| arg.* = args.next() orelse return error.InvalidArguments;

    const crl_options = try crl_args.Options.parse(&args);

    const scheme = parseScheme(positional[0]) orelse return error.UnsupportedScheme;
    const endpoint = try transport.splitHostPort(positional[1]);
    if (endpoint.port == 0) return error.InvalidEndpoint;
    const initial_shares = std.fmt.parseInt(usize, positional[2], 10) catch return error.InvalidInitialShares;
    if (initial_shares > 1) return error.InvalidInitialShares;
    if (crl_options.refresh != null and initial_shares != 0) return error.InvalidArguments;
    const address = net.IpAddress.parse(endpoint.host, endpoint.port) catch return error.InvalidEndpoint;
    if (!isLoopback(address)) return error.NonLoopbackEndpoint;

    const server_root_der = try readBoundedDer(allocator, io, positional[3]);
    defer allocator.free(server_root_der);
    const client_root_der = try readBoundedDer(allocator, io, positional[4]);
    defer allocator.free(client_root_der);
    const client_leaf_der = try readBoundedDer(allocator, io, positional[5]);
    defer allocator.free(client_leaf_der);

    var key_input: [private_key_info_len + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &key_input);
    const input_len = try readSeedInput(io, &key_input);
    if (input_len != private_key_info_len) return error.InvalidPrivateKeyInfo;

    const now = wallNow(io);
    var durable_state: ?crl_args.DurableState = null;
    defer if (durable_state) |*state| state.close(io);
    var registry = try registry_mod.Registry.init(
        allocator,
        .{ .role = .client, .dns = client_dns_name, .scheme = scheme },
        localhost,
        client_root_der,
        now,
    );
    defer registry.deinit();
    durable_state = try crl_options.openState(&registry, io);
    try crl_options.installInitialWithState(
        &registry,
        allocator,
        io,
        wallNow(io),
        if (durable_state) |*state| state else null,
    );
    const generation = try registry.stage(client_leaf_der, key_input[0..private_key_info_len], wallNow(io));
    try registry.activate(generation, wallNow(io));

    var provider: ArmorTlsV2ClientIdentity = .{
        .registry = &registry,
        .io = io,
        .signature_scheme = scheme,
    };
    defer provider.cancel();

    var client = try tls_client.Next.init(allocator, .{
        .server_name = localhost,
        .trust_anchors = &.{server_root_der},
        .groups = &.{.x25519mlkem768},
        .initial_share_count = initial_shares,
        .alpn_protocols = &.{"irc"},
        .now_unix_seconds = wallNow(io),
        .offer_raw_public_key = false,
        .require_mldsa = true,
        .ech_config_list = null,
        .require_ech = false,
        .ech_grease = false,
        .cert_signature_schemes = &accepted_issuer_schemes,
        .enforce_cert_signature_schemes = true,
        .grease = false,
    }, &provider);
    defer client.deinit();

    var stream = try address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var records: transport.RecordReader = .{};
    defer records.deinit(allocator);

    const crl_refresh_done = try exchange(
        allocator,
        io,
        stream,
        &client,
        &records,
        &registry,
        generation,
        crl_options,
        if (durable_state) |*state| state else null,
    );
    if (crl_options.refresh != null and !crl_refresh_done) return error.ExpectedCrlRefresh;
    const session = client.sessionInfo() orelse return error.MissingVerifiedSession;
    if (session.hello_retry_request != (initial_shares == 0)) return error.UnexpectedRetryState;
    if (session.group != .x25519mlkem768) return error.UnexpectedKeyExchangeGroup;
    if (session.peer_signature == null or session.peer_signature.? != .mldsa65)
        return error.UnexpectedServerSignatureScheme;
    if (session.alpn == null or !std.mem.eql(u8, session.alpn.?, "irc")) return error.AlpnNotNegotiated;
    if (session.resumed or session.proof_source != .x509 or session.certificate == null)
        return error.ServerCertificateNotVerified;
    const verified_certificate = session.certificate.?;
    if (verified_certificate.issuer_signature_count == 0 or
        verified_certificate.issuer_signature_count > verified_certificate.issuer_signature_ids.len)
        return error.IneligibleServerIssuer;
    for (verified_certificate.issuer_signature_ids[0..verified_certificate.issuer_signature_count]) |maybe_scheme| {
        const issuer_scheme = maybe_scheme orelse return error.IneligibleServerIssuer;
        if (std.mem.indexOfScalar(SignatureScheme, &accepted_issuer_schemes, SignatureScheme.fromInt(issuer_scheme)) == null)
            return error.IneligibleServerIssuer;
    }
    if (provider.pin_count != 1 or provider.sign_count != 1 or provider.pin_live)
        return error.ClientProofCountMismatch;

    const echoed = try exchangeEcho(allocator, io, stream, &client, &records);
    if (client.takeSessionTicket()) |ticket| {
        allocator.free(ticket);
        return error.UnexpectedSessionTicket;
    }
    provider.cancel();
    if (provider.cancel_count != 1 or provider.pin_live) return error.ClientPinCleanupFailed;
    if (echoed != app_message.len) return error.EchoLengthMismatch;

    if (crl_refresh_done) {
        try writeStdout(io, "PASS scheme={s} hrr={s} echoed={d} crl_refresh=true\n", .{
            positional[0],
            if (session.hello_retry_request) "true" else "false",
            echoed,
        });
    } else {
        try writeStdout(io, "PASS scheme={s} hrr={s} echoed={d}\n", .{
            positional[0],
            if (session.hello_retry_request) "true" else "false",
            echoed,
        });
    }
}

fn exchange(
    allocator: Allocator,
    io: std.Io,
    stream: net.Stream,
    client: anytype,
    records: *transport.RecordReader,
    registry: *registry_mod.Registry,
    generation: registry_mod.GenerationId,
    crl_options: crl_args.Options,
    durable_state: ?*crl_args.DurableState,
) !bool {
    const hello = try client.start();
    defer allocator.free(hello);
    try transport.sendAll(io, stream, hello);

    const handshake_deadline = deadlineAfter(io, handshake_timeout_ms);
    var crl_refresh_done = false;
    while (!client.handshakeDone()) {
        const record = try transport.readRecordBy(allocator, io, stream, records, handshake_deadline) orelse
            return error.ConnectionClosed;
        const response = client.feed(record) catch |err| {
            if (client.takeAlert(err)) |alert| {
                defer allocator.free(alert);
                transport.sendAll(io, stream, alert) catch {};
            }
            return err;
        };
        switch (response) {
            .need_more => {},
            .bytes_to_send => |bytes| {
                defer allocator.free(bytes);
                if (crl_options.refresh != null and client.hrr_seen and !crl_refresh_done) {
                    try crl_options.installRefreshWithState(
                        registry,
                        allocator,
                        io,
                        wallNow(io),
                        durable_state,
                    );
                    if (registry.activeGeneration() != generation)
                        return error.WithdrawnCredential;
                    crl_refresh_done = true;
                }
                try transport.sendAll(io, stream, bytes);
            },
        }
    }
    if (client.pendingBytes().len != 0) return error.UnexpectedHandshakeRemainder;
    if (client.sessionInfo() == null) return error.MissingVerifiedSession;
    return crl_refresh_done;
}

fn exchangeEcho(allocator: Allocator, io: std.Io, stream: net.Stream, client: anytype, records: *transport.RecordReader) !usize {
    const encrypted = try client.encrypt(app_message);
    defer allocator.free(encrypted);
    try transport.sendAll(io, stream, encrypted);

    var expected: [app_message.len]u8 = undefined;
    reversedEcho(&expected, app_message);
    var received: [app_message.len]u8 = undefined;
    var received_len: usize = 0;
    const application_deadline = deadlineAfter(io, application_timeout_ms);
    while (received_len < expected.len) {
        const record = try transport.readRecordBy(allocator, io, stream, records, application_deadline) orelse
            return error.ConnectionClosedBeforeEcho;
        const plaintext = client.decrypt(record) catch |err| {
            if (client.takeAlert(err)) |alert| {
                defer allocator.free(alert);
                transport.sendAll(io, stream, alert) catch {};
            }
            return err;
        };
        defer allocator.free(plaintext);
        if (plaintext.len > expected.len - received_len) return error.EchoTooLong;
        @memcpy(received[received_len .. received_len + plaintext.len], plaintext);
        received_len += plaintext.len;

        if (try client.takePendingSend()) |pending| {
            defer allocator.free(pending);
            try transport.sendAll(io, stream, pending);
        }
    }
    if (!std.mem.eql(u8, &expected, &received)) return error.EchoMismatch;

    const close_notify = try client.closeNotify();
    defer allocator.free(close_notify);
    try transport.sendAll(io, stream, close_notify);
    return received_len;
}

fn reversedEcho(out: *[app_message.len]u8, message: []const u8) void {
    const body_len = if (message.len != 0 and message[message.len - 1] == '\n') message.len - 1 else message.len;
    for (0..body_len) |index| out[index] = message[body_len - index - 1];
    if (body_len < message.len) out[body_len] = '\n';
}

fn isLoopback(address: net.IpAddress) bool {
    return switch (address) {
        .ip4 => |ip| ip.bytes[0] == 127,
        .ip6 => |ip| std.mem.eql(u8, &ip.bytes, &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }),
    };
}

fn readBoundedDer(allocator: Allocator, io: std.Io, path: []const u8) ![]u8 {
    const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(x509.MaxDerLen + 1)) catch |err| switch (err) {
        error.StreamTooLong => return error.CertificateTooLarge,
        else => return err,
    };
    if (bytes.len > x509.MaxDerLen) {
        allocator.free(bytes);
        return error.CertificateTooLarge;
    }
    return bytes;
}

fn readSeedInput(io: std.Io, destination: *[private_key_info_len + 1]u8) !usize {
    var reader_buffer: [private_key_info_len + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &reader_buffer);
    var reader = std.Io.File.stdin().readerStreaming(io, &reader_buffer);
    return reader.interface.readSliceShort(destination);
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

fn writeStdout(io: std.Io, comptime format: []const u8, args: anytype) !void {
    var output_buffer: [256]u8 = undefined;
    var output = std.Io.File.stdout().writerStreaming(io, &output_buffer);
    try output.interface.print(format, args);
    try output.interface.flush();
}
