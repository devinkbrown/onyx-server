// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Dedicated non-networked ML-DSA TLS CertificateVerify signer worker.
//!
//! The worker accepts one seed-only RFC 9881 PrivateKeyInfo on timed stdin,
//! validates it against the configured localhost server leaf, and serves one
//! pinned CertificateVerify operation over a supervisor-provisioned inherited
//! Unix seqpacket channel. It has no general signing operation.

const std = @import("std");
const builtin = @import("builtin");
const onyx_server = @import("onyx_server");
const registry_mod = @import("armor_mldsa_registry.zig");
const crl_args = @import("armor_mldsa_crl_args.zig");
const wire = @import("armor_custody_protocol.zig");

const linux = std.os.linux;
const SignatureScheme = onyx_server.proto.tls_signature_scheme.SignatureScheme;
const private_key_info_len: usize = 54;
const max_private_input_len: usize = private_key_info_len + 1;
const max_signature_bytes: usize = std.crypto.sign.mldsa.MLDSA87.Signature.encoded_length;
const localhost = "localhost";
const process_timeout_ms: u64 = 30_000;
const step_timeout_ms: u64 = 10_000;
const pin_lease_ms: u64 = 10_000;
const signer_owner: registry_mod.OwnerId = 1;

const Outcome = enum { signed, cancelled };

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

    const fd_text = args.next() orelse return error.InvalidArguments;
    const scheme_text = args.next() orelse return error.InvalidArguments;
    const issuer_path = args.next() orelse return error.InvalidArguments;
    const leaf_path = args.next() orelse return error.InvalidArguments;
    const fd = try wire.parseFd(fd_text);
    if (fd < 3) return error.InvalidSocketDescriptor;
    const scheme = try wire.parseScheme(scheme_text);
    if (!isMldsaScheme(scheme)) return error.UnsupportedScheme;

    const crl_options = try crl_args.Options.parse(&args);
    if (crl_options.initial == null or crl_options.state == null)
        return error.InvalidCrlOptions;
    if (crl_options.state.?.bootstrap and crl_options.state.?.checkpoint != null)
        return error.InvalidCrlOptions;

    var channel = wire.Channel.init(fd) catch |err| {
        closeFd(fd);
        return err;
    };
    defer channel.close();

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

    const ready_deadline_ms = try boundedDeadline(wire.nowMs(), step_timeout_ms, process_deadline_ms);
    try wire.sendReady(&channel, scheme, leaf_der, issuer_der, ready_deadline_ms);
    const pin_deadline_ms = try boundedDeadline(wire.nowMs(), step_timeout_ms, process_deadline_ms);
    const hash_len = (try wire.receivePin(&channel, scheme, leaf_der, issuer_der, pin_deadline_ms)) orelse {
        try writeOutcome(io, .cancelled, scheme);
        return;
    };
    const digest_kind: registry_mod.DigestKind = switch (hash_len) {
        32 => .sha256,
        48 => .sha384,
        else => return error.UnsupportedDigestLength,
    };

    const pin_start_ms = wire.nowMs();
    const lease_deadline_ms = try boundedDeadline(pin_start_ms, pin_lease_ms, process_deadline_ms);
    const leaf_copy = try gpa.alloc(u8, leaf_der.len);
    defer gpa.free(leaf_copy);
    const pinned = try registry.pin(.{
        .owner = signer_owner,
        .role = .server,
        .name = localhost,
        .sni = localhost,
        .scheme = scheme,
        .digest_kind = digest_kind,
        .monotonic_deadline = lease_deadline_ms,
    }, wallNow(io), pin_start_ms, leaf_copy);
    var pin_live = true;
    defer if (pin_live) cancelPin(&registry, pinned, wire.nowMs());
    if (pinned.leaf_len != leaf_der.len or !std.mem.eql(u8, leaf_copy, leaf_der))
        return error.PinnedCertificateMismatch;

    try wire.sendPinned(&channel, hash_len, lease_deadline_ms);
    const digest = (try wire.receiveDigest(&channel, hash_len, lease_deadline_ms)) orelse {
        cancelPin(&registry, pinned, wire.nowMs());
        pin_live = false;
        try writeOutcome(io, .cancelled, scheme);
        return;
    };
    if (crl_options.refresh != null) {
        try crl_options.installRefreshWithState(&registry, gpa, io, wallNow(io), durable);
    }
    try requireBefore(lease_deadline_ms);

    var signature: [max_signature_bytes]u8 = undefined;
    const signed = registry.sign(.{
        .pin_id = pinned.id,
        .owner = signer_owner,
        .role = .server,
        .name = localhost,
        .sni = localhost,
        .scheme = scheme,
        .digest = digest,
    }, wallNow(io), wire.nowMs(), &signature) catch |err| {
        cancelPin(&registry, pinned, wire.nowMs());
        pin_live = false;
        return err;
    };
    pin_live = false;
    try requireBefore(lease_deadline_ms);
    if (signed.scheme != scheme.toInt()) return error.SignatureSchemeMismatch;
    if (signed.signature.len > signature.len) return error.SignatureTooLarge;

    try wire.sendProof(&channel, scheme, signed.signature, lease_deadline_ms);
    try writeOutcome(io, .signed, scheme);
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

fn cancelPin(registry: *registry_mod.Registry, pinned: registry_mod.Pinned, now_ms: u64) void {
    registry.cancel(pinned.id, signer_owner, now_ms) catch {};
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
