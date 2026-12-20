// SPDX-License-Identifier: AGPL-3.0-or-later

//! Socketless mixed v2 HelloRetryRequest and offer-change conformance check.

const std = @import("std");
const onyx_server = @import("onyx_server");
const provider_mod = @import("armor_mldsa_server.zig");
const registry_mod = @import("armor_mldsa_registry.zig");

const tls_server = onyx_server.crypto.tls_server;
const tls_client = onyx_server.crypto.tls_client;
const signature_scheme = onyx_server.proto.tls_signature_scheme;
const SignatureScheme = signature_scheme.SignatureScheme;
const x509 = onyx_server.crypto.x509;
const Allocator = std.mem.Allocator;

pub const ArmorTlsV2ServerIdentity = provider_mod.ArmorTlsV2ServerIdentity;

const localhost = "localhost";
const pq_key_info_len = 54;
const ed_key_info_len = 48;

const OfferChange = enum { issuer_removed, proof_withdrawn };

pub fn main(init: std.process.Init) void {
    run(init) catch |err| {
        std.debug.print("armor_mixed_retry: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
}

fn run(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;
    var args = try std.process.Args.iterateAllocator(init.minimal.args, allocator);
    defer args.deinit();
    _ = args.next() orelse return error.InvalidArguments;
    const pq_root_path = args.next() orelse return error.InvalidArguments;
    const pq_leaf_path = args.next() orelse return error.InvalidArguments;
    const ed_root_path = args.next() orelse return error.InvalidArguments;
    const ed_leaf_path = args.next() orelse return error.InvalidArguments;
    if (args.next() != null) return error.InvalidArguments;

    const pq_root = try readBoundedDer(allocator, io, pq_root_path);
    defer allocator.free(pq_root);
    const pq_leaf = try readBoundedDer(allocator, io, pq_leaf_path);
    defer allocator.free(pq_leaf);
    const ed_root = try readBoundedDer(allocator, io, ed_root_path);
    defer allocator.free(ed_root);
    const ed_leaf = try readBoundedDer(allocator, io, ed_leaf_path);
    defer allocator.free(ed_leaf);

    var key_input: [pq_key_info_len + ed_key_info_len + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &key_input);
    var input_buffer: [pq_key_info_len + ed_key_info_len + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &input_buffer);
    var reader = std.Io.File.stdin().readerStreaming(io, &input_buffer);
    const input_len = try reader.interface.readSliceShort(&key_input);
    if (input_len != pq_key_info_len + ed_key_info_len) return error.InvalidPrivateKeyInfo;

    var pq_registry = try registry_mod.Registry.init(
        allocator,
        .{ .role = .server, .dns = localhost, .scheme = .mldsa65 },
        localhost,
        pq_root,
        wallNow(io),
    );
    defer pq_registry.deinit();
    const pq_generation = try pq_registry.stage(pq_leaf, key_input[0..pq_key_info_len], wallNow(io));
    try pq_registry.activate(pq_generation, wallNow(io));

    var ed_registry = try registry_mod.Registry.init(
        allocator,
        .{ .role = .server, .dns = localhost, .scheme = .ed25519 },
        localhost,
        ed_root,
        wallNow(io),
    );
    defer ed_registry.deinit();
    const ed_generation = try ed_registry.stage(ed_leaf, key_input[pq_key_info_len .. pq_key_info_len + ed_key_info_len], wallNow(io));
    try ed_registry.activate(ed_generation, wallNow(io));

    try checkMixedProviderRetry(io, &pq_registry, &ed_registry);
    try runPositive(allocator, io, pq_root, &pq_registry, &ed_registry);
    try runRefusal(allocator, io, pq_root, &pq_registry, &ed_registry, .issuer_removed);
    try runRefusal(allocator, io, pq_root, &pq_registry, &ed_registry, .proof_withdrawn);

    var output_buffer: [64]u8 = undefined;
    var output = std.Io.File.stdout().writerStreaming(io, &output_buffer);
    try output.interface.writeAll("PASS mixed retry\n");
    try output.interface.flush();
}

fn makeProvider(io: std.Io, pq_registry: *registry_mod.Registry, ed_registry: *registry_mod.Registry) ArmorTlsV2ServerIdentity {
    return .{
        .registry = pq_registry,
        .ed_registry = ed_registry,
        .mixed_policy = .prefer_pq,
        .io = io,
        .pq_signature_scheme = .mldsa65,
        .signature_scheme = .mldsa65,
    };
}

fn checkMixedProviderRetry(
    io: std.Io,
    pq_registry: *registry_mod.Registry,
    ed_registry: *registry_mod.Registry,
) !void {
    var provider = makeProvider(io, pq_registry, ed_registry);
    defer provider.cancel();

    var proofs_storage: [16]u8 = undefined;
    var certs_storage: [16]u8 = undefined;
    const proofs = try signature_scheme.build(&proofs_storage, &.{ .mldsa65, .ed25519 });
    const certs = try signature_scheme.build(&certs_storage, &.{ .ecdsa_secp256r1_sha256, .ed25519 });
    try provider.selectOffered(localhost, 32, false, proofs, certs);
    const first_pin = provider.pin orelse return error.ProviderPinMissing;
    if (provider.selected_registry != pq_registry or provider.scheme() != .mldsa65 or
        try pq_registry.activeIssuerScheme() != .ecdsa_secp256r1_sha256)
    {
        return error.MixedSelectionMismatch;
    }

    const ed_proofs = try signature_scheme.build(&proofs_storage, &.{.ed25519});
    const ed_certs = try signature_scheme.build(&certs_storage, &.{.ed25519});
    try provider.selectOffered(localhost, 32, true, ed_proofs, ed_certs);
    const retry_pin = provider.pin orelse return error.ProviderPinMissing;
    if (retry_pin.id != first_pin.id or retry_pin.generation != first_pin.generation or
        provider.selected_registry != pq_registry or provider.scheme() != .mldsa65)
    {
        return error.ProviderRepinnedOnRetry;
    }
}

fn clientOptions(trust_anchors: []const []const u8) tls_client.Options {
    return .{
        .server_name = localhost,
        .trust_anchors = trust_anchors,
        .initial_share_count = 0,
        .require_mldsa = true,
        .cert_signature_schemes = &.{.ecdsa_secp256r1_sha256},
        .enforce_cert_signature_schemes = true,
        .grease = false,
    };
}

fn newServer(allocator: Allocator, provider: *ArmorTlsV2ServerIdentity) !tls_server.Server {
    return tls_server.Next.init(allocator, .{
        .cert_chain = &.{},
        .enforce_cert_signature_algorithms = true,
        .enable_session_tickets = false,
        .max_early_data_size = 0,
        .request_client_cert = false,
        .allow_mldsa_client_cert = false,
        .enable_raw_public_key = false,
        .delegated_credential = null,
    }, provider);
}

fn startToHrr(allocator: Allocator, client: *tls_client.Client, server: *tls_server.Server) ![]u8 {
    const ch1 = try client.start();
    defer allocator.free(ch1);
    return switch (try server.feed(ch1)) {
        .bytes_to_send => |bytes| bytes,
        .need_more => error.ExpectedHelloRetryRequest,
    };
}

fn runPositive(
    allocator: Allocator,
    io: std.Io,
    pq_root: []const u8,
    pq_registry: *registry_mod.Registry,
    ed_registry: *registry_mod.Registry,
) !void {
    var provider = makeProvider(io, pq_registry, ed_registry);
    var server = try newServer(allocator, &provider);
    defer server.deinit();
    const trust_anchors = [_][]const u8{pq_root};
    var client = try tls_client.Client.init(allocator, clientOptions(&trust_anchors));
    defer client.deinit();

    const hrr = try startToHrr(allocator, &client, &server);
    defer allocator.free(hrr);
    if (provider.selected_registry != pq_registry or provider.scheme() != .mldsa65 or
        try pq_registry.activeIssuerScheme() != .ecdsa_secp256r1_sha256)
    {
        return error.MixedSelectionMismatch;
    }
    const pinned = provider.pin orelse return error.ProviderPinMissing;

    const ch2 = switch (try client.feed(hrr)) {
        .bytes_to_send => |bytes| bytes,
        .need_more => return error.ExpectedSecondClientHello,
    };
    defer allocator.free(ch2);
    const server_flight = switch (try server.feed(ch2)) {
        .bytes_to_send => |bytes| bytes,
        .need_more => return error.ExpectedServerFlight,
    };
    defer allocator.free(server_flight);
    const client_finished = switch (try client.feed(server_flight)) {
        .bytes_to_send => |bytes| bytes,
        .need_more => return error.ExpectedClientFinished,
    };
    defer allocator.free(client_finished);
    switch (try server.feed(client_finished)) {
        .bytes_to_send => |bytes| allocator.free(bytes),
        .need_more => {},
    }

    const info = client.sessionInfo() orelse return error.HandshakeNotVerified;
    const certificate = info.certificate orelse return error.CertificateNotVerified;
    if (info.peer_signature != .mldsa65 or !info.hello_retry_request or
        certificate.issuer_signature_count != 1 or
        certificate.issuer_signature_ids[0] != @backingInt(SignatureScheme.ecdsa_secp256r1_sha256) or
        provider.pin == null or provider.pin.?.id != pinned.id or !server.handshakeDone())
    {
        return error.PositiveControlMismatch;
    }
}

fn runRefusal(
    allocator: Allocator,
    io: std.Io,
    pq_root: []const u8,
    pq_registry: *registry_mod.Registry,
    ed_registry: *registry_mod.Registry,
    change: OfferChange,
) !void {
    var provider = makeProvider(io, pq_registry, ed_registry);
    var server = try newServer(allocator, &provider);
    defer server.deinit();
    const trust_anchors = [_][]const u8{pq_root};
    var options = clientOptions(&trust_anchors);
    if (change == .proof_withdrawn)
        options.cert_signature_schemes = &.{ .ecdsa_secp256r1_sha256, .ed25519 };
    var client = try tls_client.Client.init(allocator, options);
    defer client.deinit();

    const hrr = try startToHrr(allocator, &client, &server);
    defer allocator.free(hrr);
    const original_pin = provider.pin orelse return error.ProviderPinMissing;
    if (provider.selected_registry != pq_registry or provider.scheme() != .mldsa65)
        return error.MixedSelectionMismatch;

    // Change exactly one offer after the retry. In the proof case both
    // issuers remain acceptable and the alternate Ed25519 identity is usable.
    switch (change) {
        .issuer_removed => {
            const cert_schemes = client.cert_signature_schemes orelse return error.InvalidClientOffers;
            if (cert_schemes.len != 1) return error.InvalidClientOffers;
            cert_schemes[0] = .ed25519;
        },
        .proof_withdrawn => client.require_mldsa = false,
    }

    const ch2 = switch (try client.feed(hrr)) {
        .bytes_to_send => |bytes| bytes,
        .need_more => return error.ExpectedSecondClientHello,
    };
    defer allocator.free(ch2);
    const result = server.feed(ch2) catch |err| {
        const expected = switch (change) {
            .issuer_removed => error.NoCompatibleCertificate,
            .proof_withdrawn => error.NoCommonSignatureAlgorithms,
        };
        if (@as(anyerror, err) != expected) return error.WrongTypedRefusal;
        const retry_pin = provider.pin orelse return error.ProviderPinMissing;
        if (retry_pin.id != original_pin.id or retry_pin.generation != original_pin.generation or
            provider.selected_registry != pq_registry or provider.scheme() != .mldsa65 or
            client.handshakeDone() or server.handshakeDone())
        {
            return error.ProviderRepinnedOnRetry;
        }
        if (try server.takePendingSend()) |proof_flight| {
            allocator.free(proof_flight);
            return error.ProofUnexpectedlyQueued;
        }
        return;
    };
    switch (result) {
        .bytes_to_send => |bytes| allocator.free(bytes),
        .need_more => {},
    }
    return error.ExpectedTypedRefusal;
}

fn readBoundedDer(allocator: Allocator, io: std.Io, path: []const u8) ![]u8 {
    const der = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(x509.MaxDerLen + 1));
    if (der.len > x509.MaxDerLen) {
        allocator.free(der);
        return error.CertificateTooLarge;
    }
    return der;
}

fn wallNow(io: std.Io) i64 {
    return std.Io.Timestamp.now(io, .real).toSeconds();
}
