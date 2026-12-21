// SPDX-License-Identifier: AGPL-3.0-or-later

//! Loopback caller for the authenticated TLS ECH provisioner.

const std = @import("std");
const onyx_server = @import("onyx_server");
const transport = @import("tls_transport");

const provision = onyx_server.crypto.tls_ech_provision;
const svcb = onyx_server.crypto.tls_ech_svcb;
const Options = onyx_server.crypto.tls_client.Options;
const SignatureScheme = onyx_server.proto.tls_signature_scheme.SignatureScheme;
const Group = onyx_server.proto.supported_groups.NamedGroup;

const localhost = "localhost";
const original_port: u16 = 443;
const alpn = [_][]const u8{"irc"};
const groups = [_]Group{.x25519mlkem768};
const issuer_schemes = [_]SignatureScheme{.mldsa65};
const handshake_timeout_ms: i64 = 10_000;
const max_svcb_rdata_count: usize = 32;
const max_svcb_rdata_total_len: usize = 65_535;
const max_svcb_rdata_file_len: usize = max_svcb_rdata_total_len + 2 * max_svcb_rdata_count;

const DriveResult = enum { connected, reconnect_needed };

pub fn main(init: std.process.Init) void {
    run(init) catch |err| {
        std.debug.print("armor_ech_provision_client: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
}

fn run(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;
    var args = try std.process.Args.iterateAllocator(init.minimal.args, allocator);
    defer args.deinit();
    _ = args.next() orelse return error.InvalidArguments;
    const port = std.fmt.parseInt(u16, args.next() orelse return error.InvalidArguments, 10) catch
        return error.InvalidArguments;
    if (port == 0) return error.InvalidArguments;
    const ca_path = args.next() orelse return error.InvalidArguments;
    const binding_path = args.next() orelse return error.InvalidArguments;
    const use_svcb = if (args.next()) |mode| blk: {
        if (!std.mem.eql(u8, mode, "--svcb")) return error.InvalidArguments;
        break :blk true;
    } else false;
    if (args.next() != null) return error.InvalidArguments;

    const ca_der = try std.Io.Dir.cwd().readFileAlloc(io, ca_path, allocator, .limited(1024 * 1024));
    defer allocator.free(ca_der);
    const binding_bytes = try std.Io.Dir.cwd().readFileAlloc(
        io,
        binding_path,
        allocator,
        .limited(if (use_svcb) max_svcb_rdata_file_len else 65_537),
    );
    defer allocator.free(binding_bytes);
    const rrdata_storage = if (use_svcb) try parseLengthFramedRdatas(allocator, binding_bytes) else null;
    defer if (rrdata_storage) |rdatas| allocator.free(rdatas);
    const trust_anchors = [_][]const u8{ca_der};

    const now = wallNow(io);
    if (now <= 0) return error.NoUsableClock;
    const expiry = std.math.add(i64, now, 60) catch return error.NoUsableClock;
    const options: Options = .{
        .server_name = localhost,
        .trust_anchors = &trust_anchors,
        .groups = &groups,
        .initial_share_count = groups.len,
        .alpn_protocols = &alpn,
        .now_unix_seconds = now,
        .require_mldsa = true,
        .cert_signature_schemes = &issuer_schemes,
        .enforce_cert_signature_schemes = true,
        .ech_config_list = null,
    };
    const authenticated_addresses = [_]svcb.AuthenticatedAddress{.{
        .hostname = "alternate.test",
        .address = .{ .ipv4 = .{ 127, 0, 0, 1 } },
        .expires_at_unix_seconds = expiry,
    }};
    var seed_bytes: [8]u8 = undefined;
    io.random(&seed_bytes);
    var prng = std.Random.DefaultPrng.init(std.mem.readInt(u64, &seed_bytes, .little));
    var provisioner = if (rrdata_storage) |rdatas| blk: {
        const authenticated_rrset = svcb.AuthenticatedRrset{
            .profile = .irc,
            .owner = "_443._irc.localhost",
            .rdatas = rdatas,
            .expires_at_unix_seconds = expiry,
        };
        break :blk try svcb.init(
            allocator,
            options,
            original_port,
            .irc,
            authenticated_rrset,
            &authenticated_addresses,
            now,
            prng.random(),
        );
    } else blk: {
        const binding = provision.AuthenticatedServiceBinding{
            .original_hostname = localhost,
            .original_port = original_port,
            .destination = .{
                .address = .{ .ipv4 = .{ 127, 0, 0, 1 } },
                .port = port,
            },
            .expires_at_unix_seconds = expiry,
            .ech_config_list = binding_bytes,
        };
        break :blk try provision.Provisioner.init(allocator, options, original_port, binding);
    };
    defer provisioner.deinit();

    var retry = false;
    var reconnects: u8 = 0;
    while (true) {
        switch (try driveConnection(allocator, io, port, &provisioner, retry)) {
            .connected => {
                try verifySession(&provisioner, port);
                std.debug.print("PASS attempts={d}\n", .{provisioner.attemptCount()});
                return;
            },
            .reconnect_needed => {
                if (reconnects != 0) return error.RetryExhausted;
                reconnects += 1;
                retry = true;
            },
        }
    }
}

/// Decode the harness's bounded sequence of big-endian u16-length-framed
/// ServiceMode RDATA values. The returned slices borrow `encoded`, which stays
/// live until after the provisioner is deinitialized.
fn parseLengthFramedRdatas(allocator: std.mem.Allocator, encoded: []const u8) ![][]const u8 {
    if (encoded.len == 0 or encoded.len > max_svcb_rdata_file_len) return error.InvalidServiceBinding;
    var rdatas: std.ArrayList([]const u8) = .empty;
    errdefer rdatas.deinit(allocator);
    var cursor: usize = 0;
    var total_rdata_len: usize = 0;
    while (cursor < encoded.len) {
        if (encoded.len - cursor < 2) return error.InvalidServiceBinding;
        const length = (@as(u16, encoded[cursor]) << 8) | encoded[cursor + 1];
        cursor += 2;
        const frame_len: usize = length;
        if (frame_len == 0 or frame_len > encoded.len - cursor or rdatas.items.len >= max_svcb_rdata_count or
            frame_len > max_svcb_rdata_total_len - total_rdata_len)
            return error.InvalidServiceBinding;
        try rdatas.append(allocator, encoded[cursor .. cursor + frame_len]);
        cursor += frame_len;
        total_rdata_len += frame_len;
    }
    if (rdatas.items.len == 0) return error.InvalidServiceBinding;
    return try rdatas.toOwnedSlice(allocator);
}

fn driveConnection(
    allocator: std.mem.Allocator,
    io: std.Io,
    expected_port: u16,
    provisioner: *provision.Provisioner,
    retry: bool,
) !DriveResult {
    const destination = provisioner.destination();
    if (provisioner.requestedServicePort() != original_port or destination.port != expected_port)
        return error.DestinationChanged;
    switch (destination.address) {
        .ipv4 => |ip| if (!std.mem.eql(u8, &ip, &.{ 127, 0, 0, 1 })) return error.DestinationChanged,
        .ipv6 => return error.DestinationChanged,
    }

    var stream = try transport.connect(io, "127.0.0.1", destination.port);
    defer stream.close(io);
    var records: transport.RecordReader = .{};
    defer records.deinit(allocator);
    const deadline = deadlineAfter(io, handshake_timeout_ms);

    var next_output: ?provision.Output = if (retry)
        try provisioner.startRetry(wallNow(io))
    else
        try provisioner.start(wallNow(io));
    errdefer if (next_output) |output| allocator.free(output.bytes);
    while (true) {
        if (next_output) |output| {
            next_output = null;
            defer allocator.free(output.bytes);
            try transport.sendAll(io, stream, output.bytes);
            switch (try provisioner.flushed(wallNow(io))) {
                .no_output => {},
                .send => |pending| next_output = pending,
                .connected => return .connected,
                .reconnect_needed => return .reconnect_needed,
            }
            continue;
        }

        const record = try transport.readRecordBy(allocator, io, stream, &records, deadline) orelse
            return error.ConnectionClosed;
        switch (try provisioner.receive(record)) {
            .need_more => {},
            .send => |pending| next_output = pending,
        }
    }
}

fn verifySession(provisioner: *provision.Provisioner, expected_destination_port: u16) !void {
    if (provisioner.requestedServicePort() != original_port) return error.OriginPortChanged;
    const destination = provisioner.destination();
    if (destination.port != expected_destination_port) return error.DestinationChanged;
    switch (destination.address) {
        .ipv4 => |ip| if (!std.mem.eql(u8, &ip, &.{ 127, 0, 0, 1 })) return error.DestinationChanged,
        .ipv6 => return error.DestinationChanged,
    }

    const client = provisioner.establishedClient() orelse return error.MissingEstablishedClient;
    const session = client.sessionInfo() orelse return error.MissingVerifiedSession;
    if (session.group != .x25519mlkem768) return error.WrongKeyExchangeGroup;
    if (session.alpn == null or !std.mem.eql(u8, session.alpn.?, "irc")) return error.AlpnNotNegotiated;
    if (session.hello_retry_request or session.resumed or session.ech_accepted != true)
        return error.WrongEstablishedSession;
    if (session.proof_source != .x509 or session.peer_signature == null or
        session.peer_signature.? != .mldsa65)
        return error.WrongServerProof;
    const certificate = session.certificate orelse return error.MissingVerifiedCertificate;
    if (certificate.backend != .native or certificate.issuer_signature_count != 1)
        return error.WrongVerifiedIssuer;
    const issuer_id = certificate.issuer_signature_ids[0] orelse return error.WrongVerifiedIssuer;
    if (issuer_id != SignatureScheme.mldsa65.toInt())
        return error.WrongVerifiedIssuer;
}

fn wallNow(io: std.Io) i64 {
    return std.Io.Timestamp.now(io, .real).toSeconds();
}

fn deadlineAfter(io: std.Io, duration_ms: i64) i64 {
    return std.math.add(i64, std.Io.Clock.awake.now(io).toMilliseconds(), duration_ms) catch
        std.math.maxInt(i64);
}
