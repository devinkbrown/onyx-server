// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Isolated next-major ML-DSA credential rotation scenario.
//!
//! Command line:
//!   armor_mldsa_rotation server|client mldsa44|mldsa65|mldsa87 root.der a.der b.der c.der
//!
//! Stdin is exactly three canonical 54-byte seed-only PKCS#8 blocks in A/B/C
//! order. Success writes four raw public signatures and nothing else. Errors
//! are one sanitized stderr line and no stdout bytes.

const std = @import("std");
const onyx_server = @import("onyx_server");
const rotation = @import("armor_mldsa_registry.zig");
const crl_args = @import("armor_mldsa_crl_args.zig");

const x509 = onyx_server.crypto.x509;
const crl = onyx_server.crypto.crl;
const SignatureScheme = onyx_server.proto.tls_signature_scheme.SignatureScheme;
const Role = rotation.Role;
const Digest = rotation.Digest;
const Identity = rotation.Identity;
const Registry = rotation.Registry;
const PinRequest = rotation.PinRequest;
const SignRequest = rotation.SignRequest;

const transcript = @embedFile("fixtures/armor_mldsa_cv/transcript.bin");
const private_key_info_len = 54;
const input_key_count = 3;
const input_key_stream_len = private_key_info_len * input_key_count;
const max_signature_len = 4627;
const max_output_len = max_signature_len * 4;

const CrlPaths = struct {
    clean: []const u8,
    revoked_a: []const u8,
};

pub fn main(init: std.process.Init) void {
    run(init) catch |err| {
        std.debug.print("armor_mldsa_rotation: {s}\n", .{@errorName(err)});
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
    var crl_paths: ?CrlPaths = null;
    if (args.next()) |option| {
        if (!std.mem.eql(u8, option, "--crl")) return error.InvalidArguments;
        crl_paths = .{
            .clean = args.next() orelse return error.InvalidArguments,
            .revoked_a = args.next() orelse return error.InvalidArguments,
        };
        if (args.next() != null) return error.InvalidArguments;
    }

    const role = parseRole(positional[0]) orelse return error.InvalidRole;
    const scheme = parseScheme(positional[1]) orelse return error.UnsupportedScheme;
    const role_dns = roleDns(role);
    const expected_server_sni = "server.armor.test";

    const root_der = try readBoundedDer(allocator, io, positional[2]);
    defer allocator.free(root_der);
    const clean_crl_der = if (crl_paths) |paths| try crl_args.readBounded(allocator, io, paths.clean) else null;
    defer if (clean_crl_der) |der| allocator.free(der);
    const revoked_a_crl_der = if (crl_paths) |paths| try crl_args.readBounded(allocator, io, paths.revoked_a) else null;
    defer if (revoked_a_crl_der) |der| allocator.free(der);
    var leaf_der: [input_key_count][]u8 = undefined;
    var leaf_count: usize = 0;
    defer {
        for (leaf_der[0..leaf_count]) |leaf| allocator.free(leaf);
    }
    for (0..input_key_count) |index| {
        leaf_der[leaf_count] = try readBoundedDer(allocator, io, positional[index + 3]);
        leaf_count += 1;
    }

    var key_stream: [input_key_stream_len + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &key_stream);
    const key_stream_len = try readKeyStream(io, &key_stream);
    if (key_stream_len != input_key_stream_len) return error.InvalidPrivateKeyInfo;

    const wall_now = std.Io.Clock.real.now(io).toSeconds();
    const identity: Identity = .{ .role = role, .dns = role_dns, .scheme = scheme };

    try allocationFailureSweep(
        allocator,
        identity,
        expected_server_sni,
        root_der,
        leaf_der[0],
        key_stream[0..private_key_info_len],
        leaf_der[1],
        key_stream[private_key_info_len .. private_key_info_len * 2],
        wall_now,
    );

    var registry = try Registry.init(allocator, identity, expected_server_sni, root_der, wall_now);
    defer registry.deinit();

    // A valid seed for B must not stage against leaf A. The failure also proves
    // that stage consumes its mutable PKCS#8 buffer and leaves no staged slot.
    var mismatch_key = keyCopy(&key_stream, 1);
    try expectErrorValue(rotation.GenerationId, error.PublicKeyMismatch, registry.stage(leaf_der[0], &mismatch_key, wall_now));
    if (!allZero(&mismatch_key) or registry.stagedGeneration() != null) return error.ScenarioAssertionFailed;

    const generation_a = try stageFromStream(&registry, leaf_der[0], &key_stream, 0, wall_now);
    try registry.activate(generation_a, wall_now);
    // Two registries with the same owner and generation shape still receive
    // process-unique pin IDs.
    try exerciseCrossRegistryPinIds(allocator, identity, expected_server_sni, root_der, leaf_der[0], &key_stream, wall_now, &registry);
    try exercisePinFailures(&registry, identity, leaf_der[0], wall_now);

    var transcript_hash: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &transcript_hash);
    std.crypto.hash.sha2.Sha256.hash(transcript, &transcript_hash, .{});
    const digest: Digest = .{ .sha256 = transcript_hash };

    const rollback_suffix = " after rollback";
    var rollback_transcript: [transcript.len + rollback_suffix.len]u8 = undefined;
    defer std.crypto.secureZero(u8, &rollback_transcript);
    @memcpy(rollback_transcript[0..transcript.len], transcript);
    @memcpy(rollback_transcript[transcript.len..], rollback_suffix);
    var rollback_hash: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &rollback_hash);
    std.crypto.hash.sha2.Sha256.hash(&rollback_transcript, &rollback_hash, .{});
    const rollback_digest: Digest = .{ .sha256 = rollback_hash };

    var output: [max_output_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &output);
    var output_len: usize = 0;

    // Keep A pinned across B activation. The first proof is signed by retained
    // generation A after it has become draining.
    const pin_a_before = try pinChecked(&registry, identity, 1, 10_000, wall_now, 100, leaf_der[0]);
    const generation_b = try stageFromStream(&registry, leaf_der[1], &key_stream, 1, wall_now);
    try registry.activate(generation_b, wall_now);

    // A far-future rollback must reject the expired retained A without
    // changing B's active role or removing A from the predecessor slot.
    try expectErrorVoid(error.Expired, registry.rollback(generation_a, wall_now + 100_000_000));
    if (registry.activeGeneration() != generation_b or registry.drainingGeneration() != generation_a)
        return error.ScenarioAssertionFailed;

    // A second activation must fail while the old draining A still has its
    // first pin. C remains staged and B remains active on this failure.
    const generation_c = try stageFromStream(&registry, leaf_der[2], &key_stream, 2, wall_now);
    try expectErrorVoid(error.DrainingGenerationPinned, registry.activate(generation_c, wall_now));
    if (registry.activeGeneration() != generation_b or registry.stagedGeneration() != generation_c or
        registry.drainingGeneration() != generation_a)
        return error.ScenarioAssertionFailed;

    const sign_a_request = signRequest(pin_a_before, identity, 1, digest);
    const first = try registry.sign(sign_a_request, wall_now, 110, output[output_len..]);
    output_len = try appendSignature(&output, output_len, first, scheme);
    try expectErrorValue(rotation.CertificateVerify, error.PinNotFound, registry.sign(sign_a_request, wall_now, 110, output[output_len..]));

    // B becomes active and signs once. Then roll back to its retained A
    // predecessor and sign A under a new pin.
    const pin_b = try pinChecked(&registry, identity, 2, 10_000, wall_now, 120, leaf_der[1]);
    const second = try registry.sign(signRequest(pin_b, identity, 2, digest), wall_now, 121, output[output_len..]);
    output_len = try appendSignature(&output, output_len, second, scheme);
    try registry.rollback(generation_a, wall_now);

    const pin_a_after = try pinChecked(&registry, identity, 3, 10_000, wall_now, 130, leaf_der[0]);
    const third = try registry.sign(signRequest(pin_a_after, identity, 3, rollback_digest), wall_now, 131, output[output_len..]);
    output_len = try appendSignature(&output, output_len, third, scheme);

    const pin_a_for_withdrawal = try pinChecked(&registry, identity, 31, 10_000, wall_now, 132, leaf_der[0]);

    // C activation drops only unpinned B, leaves A draining, and withdrawal of
    // A invalidates any old pins and denies restaging that same certificate.
    try registry.activate(generation_c, wall_now);
    try registry.withdraw(generation_a);
    var failed_output: [max_signature_len]u8 = @splat(0xA5);
    const failed_output_before = failed_output;
    try expectErrorValue(
        rotation.CertificateVerify,
        error.PinNotFound,
        registry.sign(signRequest(pin_a_for_withdrawal, identity, 31, digest), wall_now, 133, &failed_output),
    );
    if (!std.mem.eql(u8, &failed_output, &failed_output_before)) return error.ScenarioAssertionFailed;
    try expectErrorVoid(error.NotRetainedPredecessor, registry.rollback(generation_a, wall_now));
    std.crypto.secureZero(u8, &failed_output);
    var restage_key = keyCopy(&key_stream, 0);
    try expectErrorValue(rotation.GenerationId, error.WithdrawnCredential, registry.stage(leaf_der[0], &restage_key, wall_now));
    if (!allZero(&restage_key) or registry.activeGeneration() != generation_c) return error.ScenarioAssertionFailed;

    const pin_c = try pinChecked(&registry, identity, 4, 10_000, wall_now, 140, leaf_der[2]);
    const fourth = try registry.sign(signRequest(pin_c, identity, 4, digest), wall_now, 141, output[output_len..]);
    output_len = try appendSignature(&output, output_len, fourth, scheme);

    if (output_len != expectedSignatureLen(scheme) * 4) return error.ScenarioAssertionFailed;
    if (clean_crl_der) |clean_der| {
        const revoked_der = revoked_a_crl_der orelse return error.InvalidArguments;
        try exerciseCrlScenarios(
            allocator,
            io,
            identity,
            expected_server_sni,
            positional[2],
            root_der,
            leaf_der[0..input_key_count],
            &key_stream,
            clean_der,
            revoked_der,
            wall_now,
        );
    }
    try std.Io.File.stdout().writeStreamingAll(io, output[0..output_len]);
}

fn exercisePinFailures(registry: *Registry, identity: Identity, leaf_der: []const u8, wall_now: i64) !void {
    var leaf_out: [x509.MaxDerLen]u8 = undefined;
    defer std.crypto.secureZero(u8, &leaf_out);

    const base_request = PinRequest{
        .owner = 200,
        .role = identity.role,
        .name = identity.dns,
        .sni = "server.armor.test",
        .scheme = identity.scheme,
        .digest_kind = .sha256,
        .monotonic_deadline = 900,
    };
    try expectErrorValue(rotation.Pinned, error.InvalidDeadline, registry.pin(base_request, wall_now, 900, &leaf_out));

    var wrong = base_request;
    wrong.name = "wrong.armor.test";
    try expectErrorValue(rotation.Pinned, error.IdentityMismatch, registry.pin(wrong, wall_now, 100, &leaf_out));
    wrong = base_request;
    wrong.sni = "other.armor.test";
    try expectErrorValue(rotation.Pinned, error.ServerNameMismatch, registry.pin(wrong, wall_now, 100, &leaf_out));
    wrong = base_request;
    wrong.scheme = if (identity.scheme == .mldsa44) .mldsa65 else .mldsa44;
    try expectErrorValue(rotation.Pinned, error.SignatureSchemeMismatch, registry.pin(wrong, wall_now, 100, &leaf_out));

    var capacity: [rotation.max_pins]rotation.Pinned = undefined;
    for (&capacity, 0..) |*saved, index| {
        var request = base_request;
        request.owner = 1000 + @as(u64, @intCast(index));
        saved.* = try registry.pin(request, wall_now, 100, &leaf_out);
        if (saved.leaf_len != leaf_der.len or !std.mem.eql(u8, leaf_out[0..saved.leaf_len], leaf_der))
            return error.ScenarioAssertionFailed;
    }
    var extra = base_request;
    extra.owner = 2000;
    try expectErrorValue(rotation.Pinned, error.PinCapacity, registry.pin(extra, wall_now, 100, &leaf_out));
    extra.owner = 1000;
    try expectErrorValue(rotation.Pinned, error.OwnerAlreadyPinned, registry.pin(extra, wall_now, 100, &leaf_out));
    for (capacity, 0..) |saved, index| try registry.cancel(saved.id, 1000 + @as(u64, @intCast(index)), 101);

    var digest_bytes: [32]u8 = @splat(0xA5);
    defer std.crypto.secureZero(u8, &digest_bytes);
    const digest: Digest = .{ .sha256 = digest_bytes };

    const cancelled = try registry.pin(base_request, wall_now, 100, &leaf_out);
    try registry.cancel(cancelled.id, base_request.owner, 101);
    try expectErrorValue(rotation.CertificateVerify, error.PinNotFound, registry.sign(signRequest(cancelled, identity, base_request.owner, digest), wall_now, 102, &leaf_out));

    var forged_request = base_request;
    forged_request.owner = 201;
    const forged = try registry.pin(forged_request, wall_now, 100, &leaf_out);
    var forged_sign = signRequest(forged, identity, forged_request.owner, digest);
    forged_sign.name = "forged.armor.test";
    try expectErrorValue(rotation.CertificateVerify, error.PinBindingMismatch, registry.sign(forged_sign, wall_now, 101, &leaf_out));
    try expectErrorValue(rotation.CertificateVerify, error.PinNotFound, registry.sign(signRequest(forged, identity, forged_request.owner, digest), wall_now, 102, &leaf_out));

    var owner_request = base_request;
    owner_request.owner = 202;
    const owner_pin = try registry.pin(owner_request, wall_now, 100, &leaf_out);
    try expectErrorValue(rotation.CertificateVerify, error.WrongOwner, registry.sign(signRequest(owner_pin, identity, 203, digest), wall_now, 101, &leaf_out));
    const owner_proof = try registry.sign(signRequest(owner_pin, identity, owner_request.owner, digest), wall_now, 102, &leaf_out);
    if (owner_proof.signature.len != expectedSignatureLen(identity.scheme)) return error.ScenarioAssertionFailed;

    var expired_request = base_request;
    expired_request.owner = 204;
    expired_request.monotonic_deadline = 110;
    const expired = try registry.pin(expired_request, wall_now, 100, &leaf_out);
    try expectErrorValue(rotation.CertificateVerify, error.PinExpired, registry.sign(signRequest(expired, identity, expired_request.owner, digest), wall_now, 110, &leaf_out));

    var reaped_request = base_request;
    reaped_request.owner = 205;
    reaped_request.monotonic_deadline = 120;
    const reaped = try registry.pin(reaped_request, wall_now, 100, &leaf_out);
    if (registry.reapExpired(120) != 1) return error.ScenarioAssertionFailed;
    try expectErrorValue(rotation.CertificateVerify, error.PinNotFound, registry.sign(signRequest(reaped, identity, reaped_request.owner, digest), wall_now, 121, &leaf_out));
}

fn exerciseCrlScenarios(
    allocator: std.mem.Allocator,
    io: std.Io,
    identity: Identity,
    expected_sni: []const u8,
    root_path: []const u8,
    root_der: []const u8,
    leaf_der: []const []u8,
    key_stream: *const [input_key_stream_len + 1]u8,
    clean_crl_der: []const u8,
    revoked_a_crl_der: []const u8,
    wall_now: i64,
) !void {
    const clean = try crl.parse(clean_crl_der);
    const next_update = if (clean.next_update) |time| time.epoch_seconds else return error.CrlScenarioNeedsNextUpdate;
    const leaf_a = try x509.parse(leaf_der[0]);
    if (leaf_a.not_before.epoch_seconds > wall_now or leaf_a.not_after.epoch_seconds <= next_update)
        return error.CrlScenarioCertificateExpiresTooSoon;

    try exerciseCrlRevocationSlots(
        allocator,
        identity,
        expected_sni,
        root_der,
        leaf_der,
        key_stream,
        clean_crl_der,
        revoked_a_crl_der,
        wall_now,
    );
    try exerciseCrlBlockedRepair(
        allocator,
        identity,
        expected_sni,
        root_der,
        leaf_der,
        key_stream,
        clean_crl_der,
        revoked_a_crl_der,
        wall_now,
    );
    try exerciseCrlAcquisitionFailure(
        allocator,
        io,
        identity,
        expected_sni,
        root_path,
        root_der,
        leaf_der,
        key_stream,
        clean_crl_der,
        revoked_a_crl_der,
        wall_now,
    );
    try exerciseCrlExpiry(
        allocator,
        identity,
        expected_sni,
        root_der,
        leaf_der,
        key_stream,
        clean_crl_der,
        next_update,
        wall_now,
    );
    try exerciseCrlInstallAllocationFailures(
        allocator,
        identity,
        expected_sni,
        root_der,
        leaf_der,
        key_stream,
        clean_crl_der,
        revoked_a_crl_der,
        wall_now,
    );
}

fn exerciseCrlRevocationSlots(
    allocator: std.mem.Allocator,
    identity: Identity,
    expected_sni: []const u8,
    root_der: []const u8,
    leaf_der: []const []u8,
    key_stream: *const [input_key_stream_len + 1]u8,
    clean_crl_der: []const u8,
    revoked_a_crl_der: []const u8,
    wall_now: i64,
) !void {
    var registry = try initCrlRegistry(allocator, identity, expected_sni, root_der, clean_crl_der, wall_now);
    defer registry.deinit();

    const generation_a = try stageFromStream(&registry, leaf_der[0], key_stream, 0, wall_now);
    try registry.activate(generation_a, wall_now);
    const pin_a = try pinChecked(&registry, identity, 401, 10_000, wall_now, 100, leaf_der[0]);

    const generation_b = try stageFromStream(&registry, leaf_der[1], key_stream, 1, wall_now);
    try registry.activate(generation_b, wall_now);
    const pin_b = try pinChecked(&registry, identity, 402, 10_000, wall_now, 101, leaf_der[1]);
    const generation_c = try stageFromStream(&registry, leaf_der[2], key_stream, 2, wall_now);
    try expectErrorVoid(error.DrainingGenerationPinned, registry.activate(generation_c, wall_now));
    if (registry.activeGeneration() != generation_b or registry.drainingGeneration() != generation_a or
        registry.stagedGeneration() != generation_c)
        return error.ScenarioAssertionFailed;

    try registry.installCrl(revoked_a_crl_der, 0, wall_now);
    if (registry.activeGeneration() != generation_b or registry.drainingGeneration() != null or
        registry.stagedGeneration() != generation_c)
        return error.ScenarioAssertionFailed;

    var failed_output: [max_signature_len]u8 = @splat(0xA5);
    const failed_output_before = failed_output;
    try expectErrorValue(
        rotation.CertificateVerify,
        error.PinNotFound,
        registry.sign(signRequest(pin_a, identity, 401, scenarioDigest()), wall_now, 102, &failed_output),
    );
    if (!std.mem.eql(u8, &failed_output, &failed_output_before)) return error.ScenarioAssertionFailed;

    var surviving_output: [max_signature_len]u8 = undefined;
    const surviving = try registry.sign(signRequest(pin_b, identity, 402, scenarioDigest()), wall_now, 103, &surviving_output);
    if (surviving.scheme != identity.scheme.toInt() or surviving.signature.len != expectedSignatureLen(identity.scheme))
        return error.ScenarioAssertionFailed;

    var staged_registry = try initCrlRegistry(allocator, identity, expected_sni, root_der, clean_crl_der, wall_now);
    defer staged_registry.deinit();
    const staged_a = try stageFromStream(&staged_registry, leaf_der[0], key_stream, 0, wall_now);
    if (staged_registry.activeGeneration() != null or staged_registry.stagedGeneration() != staged_a)
        return error.ScenarioAssertionFailed;
    try staged_registry.installCrl(revoked_a_crl_der, 0, wall_now);
    if (staged_registry.activeGeneration() != null or staged_registry.stagedGeneration() != null)
        return error.ScenarioAssertionFailed;
    var restage_key = keyCopy(key_stream, 0);
    try expectErrorValue(rotation.GenerationId, error.WithdrawnCredential, staged_registry.stage(leaf_der[0], &restage_key, wall_now));
    if (!allZero(&restage_key)) return error.ScenarioAssertionFailed;
}

fn exerciseCrlBlockedRepair(
    allocator: std.mem.Allocator,
    identity: Identity,
    expected_sni: []const u8,
    root_der: []const u8,
    leaf_der: []const []u8,
    key_stream: *const [input_key_stream_len + 1]u8,
    clean_crl_der: []const u8,
    revoked_a_crl_der: []const u8,
    wall_now: i64,
) !void {
    var registry = try initCrlRegistry(allocator, identity, expected_sni, root_der, clean_crl_der, wall_now);
    defer registry.deinit();
    const clean_number = registry.installedCrlNumber() orelse return error.ScenarioAssertionFailed;
    const generation_a = try stageFromStream(&registry, leaf_der[0], key_stream, 0, wall_now);
    try registry.activate(generation_a, wall_now);
    const pin_a = try pinChecked(&registry, identity, 411, 10_000, wall_now, 100, leaf_der[0]);

    try expectErrorVoid(error.CrlNumberTooLow, registry.installCrl(clean_crl_der, 0, wall_now));
    try expectInstalledCrlNumber(&registry, clean_number);
    if (registry.activeGeneration() != generation_a) return error.ScenarioAssertionFailed;
    var failed_output: [max_signature_len]u8 = @splat(0x5A);
    const failed_output_before = failed_output;
    try expectErrorValue(
        rotation.CertificateVerify,
        error.PinNotFound,
        registry.sign(signRequest(pin_a, identity, 411, scenarioDigest()), wall_now, 101, &failed_output),
    );
    if (!std.mem.eql(u8, &failed_output, &failed_output_before)) return error.ScenarioAssertionFailed;

    var unavailable_leaf: [x509.MaxDerLen]u8 = undefined;
    defer std.crypto.secureZero(u8, &unavailable_leaf);
    try expectErrorValue(rotation.Pinned, error.CrlUnavailable, registry.pin(.{
        .owner = 412,
        .role = identity.role,
        .name = identity.dns,
        .sni = expected_sni,
        .scheme = identity.scheme,
        .digest_kind = .sha256,
        .monotonic_deadline = 10_000,
    }, wall_now, 101, &unavailable_leaf));

    try registry.installCrl(revoked_a_crl_der, 0, wall_now);
    if (registry.activeGeneration() != null) return error.ScenarioAssertionFailed;
    try expectErrorValue(
        rotation.CertificateVerify,
        error.PinNotFound,
        registry.sign(signRequest(pin_a, identity, 411, scenarioDigest()), wall_now, 102, &failed_output),
    );
    const generation_b = try stageFromStream(&registry, leaf_der[1], key_stream, 1, wall_now);
    try registry.activate(generation_b, wall_now);
    if (registry.activeGeneration() != generation_b) return error.ScenarioAssertionFailed;
}

fn exerciseCrlAcquisitionFailure(
    allocator: std.mem.Allocator,
    io: std.Io,
    identity: Identity,
    expected_sni: []const u8,
    root_path: []const u8,
    root_der: []const u8,
    leaf_der: []const []u8,
    key_stream: *const [input_key_stream_len + 1]u8,
    clean_crl_der: []const u8,
    revoked_a_crl_der: []const u8,
    wall_now: i64,
) !void {
    var number_registry = try Registry.init(allocator, identity, expected_sni, root_der, wall_now);
    defer number_registry.deinit();
    try number_registry.installCrl(clean_crl_der, 0, wall_now);
    const clean_number = number_registry.installedCrlNumber() orelse return error.ScenarioAssertionFailed;
    try number_registry.installCrl(revoked_a_crl_der, 0, wall_now);
    const revoked_number = number_registry.installedCrlNumber() orelse return error.ScenarioAssertionFailed;
    if (revoked_number <= clean_number) return error.CrlScenarioNumbersNotIncreasing;
    const above_revoked = std.math.add(u160, revoked_number, 1) catch return error.CrlScenarioNumbersExhausted;

    var registry = try initCrlRegistry(allocator, identity, expected_sni, root_der, clean_crl_der, wall_now);
    defer registry.deinit();
    const generation_a = try stageFromStream(&registry, leaf_der[0], key_stream, 0, wall_now);
    try registry.activate(generation_a, wall_now);
    const pin_a = try pinChecked(&registry, identity, 416, 10_000, wall_now, 100, leaf_der[0]);

    const missing_crl_path = try std.fmt.allocPrint(allocator, "{s}/.armor-mldsa-missing-crl.der", .{root_path});
    defer allocator.free(missing_crl_path);
    try expectErrorVoid(error.NotDir, (crl_args.Source{
        .path = missing_crl_path,
        .min_number = revoked_number,
    }).install(&registry, allocator, io, wall_now));
    try expectInstalledCrlNumber(&registry, clean_number);
    if (registry.activeGeneration() != generation_a) return error.ScenarioAssertionFailed;

    var failed_output: [max_signature_len]u8 = @splat(0x87);
    const failed_output_before = failed_output;
    try expectErrorValue(
        rotation.CertificateVerify,
        error.PinNotFound,
        registry.sign(signRequest(pin_a, identity, 416, scenarioDigest()), wall_now, 101, &failed_output),
    );
    if (!std.mem.eql(u8, &failed_output, &failed_output_before)) return error.ScenarioAssertionFailed;
    var unavailable_leaf: [x509.MaxDerLen]u8 = undefined;
    defer std.crypto.secureZero(u8, &unavailable_leaf);
    try expectErrorValue(rotation.Pinned, error.CrlUnavailable, registry.pin(.{
        .owner = 417,
        .role = identity.role,
        .name = identity.dns,
        .sni = expected_sni,
        .scheme = identity.scheme,
        .digest_kind = .sha256,
        .monotonic_deadline = 10_000,
    }, wall_now, 101, &unavailable_leaf));
    try expectErrorVoid(error.CrlNumberTooLow, registry.installCrl(clean_crl_der, 0, wall_now));
    try expectInstalledCrlNumber(&registry, clean_number);
    try registry.installCrl(revoked_a_crl_der, 0, wall_now);
    try expectInstalledCrlNumber(&registry, revoked_number);
    if (registry.activeGeneration() != null) return error.ScenarioAssertionFailed;

    var fresh = try Registry.init(allocator, identity, expected_sni, root_der, wall_now);
    defer fresh.deinit();
    fresh.rejectCrl(revoked_number);
    try expectInstalledCrlNumber(&fresh, null);
    try expectErrorVoid(error.CrlNumberTooLow, fresh.installCrl(clean_crl_der, 0, wall_now));
    try expectInstalledCrlNumber(&fresh, null);
    try fresh.installCrl(revoked_a_crl_der, 0, wall_now);
    try expectInstalledCrlNumber(&fresh, revoked_number);

    var ongoing = try initCrlRegistry(allocator, identity, expected_sni, root_der, clean_crl_der, wall_now);
    defer ongoing.deinit();
    try expectErrorVoid(error.NotDir, (crl_args.Source{
        .path = missing_crl_path,
        .min_number = above_revoked,
    }).install(&ongoing, allocator, io, wall_now));
    try expectInstalledCrlNumber(&ongoing, clean_number);
    try expectErrorVoid(error.CrlNumberTooLow, ongoing.installCrl(revoked_a_crl_der, 0, wall_now));
    try expectInstalledCrlNumber(&ongoing, clean_number);
}

fn expectInstalledCrlNumber(registry: *const Registry, expected: ?u160) !void {
    if (registry.installedCrlNumber() != expected) return error.ScenarioAssertionFailed;
}

fn exerciseCrlExpiry(
    allocator: std.mem.Allocator,
    identity: Identity,
    expected_sni: []const u8,
    root_der: []const u8,
    leaf_der: []const []u8,
    key_stream: *const [input_key_stream_len + 1]u8,
    clean_crl_der: []const u8,
    next_update: i64,
    wall_now: i64,
) !void {
    var registry = try initCrlRegistry(allocator, identity, expected_sni, root_der, clean_crl_der, wall_now);
    defer registry.deinit();
    const generation_a = try stageFromStream(&registry, leaf_der[0], key_stream, 0, wall_now);
    try registry.activate(generation_a, wall_now);
    const pin_a = try pinChecked(&registry, identity, 421, 10_000, wall_now, 100, leaf_der[0]);
    const generation_b = try stageFromStream(&registry, leaf_der[1], key_stream, 1, wall_now);
    try registry.activate(generation_b, wall_now);
    const generation_c = try stageFromStream(&registry, leaf_der[2], key_stream, 2, wall_now);

    var failed_output: [max_signature_len]u8 = @splat(0x3C);
    const failed_output_before = failed_output;
    try expectErrorValue(
        rotation.CertificateVerify,
        error.CrlNotCurrent,
        registry.sign(signRequest(pin_a, identity, 421, scenarioDigest()), next_update, 101, &failed_output),
    );
    if (!std.mem.eql(u8, &failed_output, &failed_output_before)) return error.ScenarioAssertionFailed;
    try expectErrorVoid(error.CrlNotCurrent, registry.rollback(generation_a, next_update));
    try expectErrorVoid(error.CrlNotCurrent, registry.activate(generation_c, next_update));

    var leaf_out: [x509.MaxDerLen]u8 = undefined;
    defer std.crypto.secureZero(u8, &leaf_out);
    try expectErrorValue(rotation.Pinned, error.CrlNotCurrent, registry.pin(.{
        .owner = 422,
        .role = identity.role,
        .name = identity.dns,
        .sni = expected_sni,
        .scheme = identity.scheme,
        .digest_kind = .sha256,
        .monotonic_deadline = 10_000,
    }, next_update, 101, &leaf_out));
    if (registry.activeGeneration() != generation_b or registry.drainingGeneration() != generation_a or
        registry.stagedGeneration() != generation_c)
        return error.ScenarioAssertionFailed;
}

fn exerciseCrlInstallAllocationFailures(
    allocator: std.mem.Allocator,
    identity: Identity,
    expected_sni: []const u8,
    root_der: []const u8,
    leaf_der: []const []u8,
    key_stream: *const [input_key_stream_len + 1]u8,
    clean_crl_der: []const u8,
    revoked_a_crl_der: []const u8,
    wall_now: i64,
) !void {
    var probe = std.testing.FailingAllocator.init(allocator, .{});
    var probe_registry = try initCrlRegistry(probe.allocator(), identity, expected_sni, root_der, clean_crl_der, wall_now);
    var probe_scope = RegistryScope{ .registry = &probe_registry, .failing = &probe };
    defer probe_scope.deinit();
    const clean_number = probe_registry.installedCrlNumber() orelse return error.ScenarioAssertionFailed;
    const probe_generation = try stageFromStream(&probe_registry, leaf_der[0], key_stream, 0, wall_now);
    try probe_registry.activate(probe_generation, wall_now);
    _ = try pinChecked(&probe_registry, identity, 431, 10_000, wall_now, 100, leaf_der[0]);
    const probe_refresh_start = probe.alloc_index;
    try probe_registry.installCrl(revoked_a_crl_der, 0, wall_now);
    const refresh_allocations = probe.alloc_index - probe_refresh_start;
    if (refresh_allocations == 0 or probe_registry.activeGeneration() != null)
        return error.ScenarioAssertionFailed;

    for (0..refresh_allocations + 1) |fail_offset| {
        var failing = std.testing.FailingAllocator.init(allocator, .{});
        var registry = try initCrlRegistry(failing.allocator(), identity, expected_sni, root_der, clean_crl_der, wall_now);
        var scope = RegistryScope{ .registry = &registry, .failing = &failing };
        defer scope.deinit();
        const generation_a = try stageFromStream(&registry, leaf_der[0], key_stream, 0, wall_now);
        try registry.activate(generation_a, wall_now);
        const pin_a = try pinChecked(&registry, identity, 432, 10_000, wall_now, 100, leaf_der[0]);

        const refresh_start = failing.alloc_index;
        failing.fail_index = refresh_start + fail_offset;
        const install = registry.installCrl(revoked_a_crl_der, 0, wall_now);
        if (fail_offset < refresh_allocations) {
            if (install) |_| return error.ScenarioAssertionFailed else |err| {
                if (err != error.OutOfMemory or !failing.has_induced_failure or
                    registry.activeGeneration() != generation_a)
                    return error.ScenarioAssertionFailed;
            }
            try expectInstalledCrlNumber(&registry, clean_number);

            var failed_output: [max_signature_len]u8 = @splat(0x69);
            const failed_output_before = failed_output;
            try expectErrorValue(
                rotation.CertificateVerify,
                error.PinNotFound,
                registry.sign(signRequest(pin_a, identity, 432, scenarioDigest()), wall_now, 101, &failed_output),
            );
            if (!std.mem.eql(u8, &failed_output, &failed_output_before)) return error.ScenarioAssertionFailed;

            var unavailable_leaf: [x509.MaxDerLen]u8 = undefined;
            defer std.crypto.secureZero(u8, &unavailable_leaf);
            try expectErrorValue(rotation.Pinned, error.CrlUnavailable, registry.pin(.{
                .owner = 433,
                .role = identity.role,
                .name = identity.dns,
                .sni = expected_sni,
                .scheme = identity.scheme,
                .digest_kind = .sha256,
                .monotonic_deadline = 10_000,
            }, wall_now, 101, &unavailable_leaf));

            failing.fail_index = std.math.maxInt(usize);
            try registry.installCrl(revoked_a_crl_der, 0, wall_now);
            if (registry.activeGeneration() != null) return error.ScenarioAssertionFailed;
            try expectErrorValue(
                rotation.CertificateVerify,
                error.PinNotFound,
                registry.sign(signRequest(pin_a, identity, 432, scenarioDigest()), wall_now, 102, &failed_output),
            );
        } else {
            if (install) |_| {
                if (failing.has_induced_failure or registry.activeGeneration() != null)
                    return error.ScenarioAssertionFailed;
            } else |_| return error.ScenarioAssertionFailed;
        }
    }
}

fn initCrlRegistry(
    allocator: std.mem.Allocator,
    identity: Identity,
    expected_sni: []const u8,
    root_der: []const u8,
    clean_crl_der: []const u8,
    wall_now: i64,
) !Registry {
    var registry = try Registry.init(allocator, identity, expected_sni, root_der, wall_now);
    errdefer registry.deinit();
    try registry.installCrl(clean_crl_der, 0, wall_now);
    return registry;
}

fn scenarioDigest() Digest {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(transcript, &digest, .{});
    return .{ .sha256 = digest };
}

fn exerciseCrossRegistryPinIds(
    allocator: std.mem.Allocator,
    identity: Identity,
    expected_sni: []const u8,
    root_der: []const u8,
    leaf_der: []const u8,
    key_stream: *const [input_key_stream_len + 1]u8,
    wall_now: i64,
    first_registry: *Registry,
) !void {
    var other = try Registry.init(allocator, identity, expected_sni, root_der, wall_now);
    defer other.deinit();
    const generation = try stageFromStream(&other, leaf_der, key_stream, 0, wall_now);
    try other.activate(generation, wall_now);

    var leaf_out: [x509.MaxDerLen]u8 = undefined;
    defer std.crypto.secureZero(u8, &leaf_out);
    const request = PinRequest{
        .owner = 300,
        .role = identity.role,
        .name = identity.dns,
        .sni = expected_sni,
        .scheme = identity.scheme,
        .digest_kind = .sha256,
        .monotonic_deadline = 1000,
    };
    const first = try other.pin(request, wall_now, 100, &leaf_out);
    const second = try first_registry.pin(request, wall_now, 100, &leaf_out);
    if (first.id == second.id) return error.ScenarioAssertionFailed;
    try expectErrorVoid(error.PinNotFound, first_registry.cancel(first.id, request.owner, 101));
    try expectErrorVoid(error.PinNotFound, other.cancel(second.id, request.owner, 101));
    try other.cancel(first.id, request.owner, 101);
    try first_registry.cancel(second.id, request.owner, 101);
}

fn allocationFailureSweep(
    allocator: std.mem.Allocator,
    identity: Identity,
    expected_sni: []const u8,
    root_der: []const u8,
    active_leaf_der: []const u8,
    active_source_key: []const u8,
    candidate_leaf_der: []const u8,
    candidate_source_key: []const u8,
    wall_now: i64,
) !void {
    var init_probe = std.testing.FailingAllocator.init(allocator, .{});
    var init_registry = try Registry.init(init_probe.allocator(), identity, expected_sni, root_der, wall_now);
    var init_scope = RegistryScope{ .registry = &init_registry, .failing = &init_probe };
    defer init_scope.deinit();
    const init_allocations = init_probe.alloc_index;
    init_scope.deinit();

    for (0..init_allocations + 1) |fail_index| {
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index });
        const result = Registry.init(failing.allocator(), identity, expected_sni, root_der, wall_now);
        if (result) |created| {
            var owned = created;
            var scope = RegistryScope{ .registry = &owned, .failing = &failing };
            defer scope.deinit();
            if (fail_index != init_allocations or failing.has_induced_failure)
                return error.ScenarioAssertionFailed;
        } else |err| {
            if (fail_index >= init_allocations or err != error.OutOfMemory or !failing.has_induced_failure or
                !allocatorBalanced(&failing))
                return error.ScenarioAssertionFailed;
        }
    }

    var stage_probe = std.testing.FailingAllocator.init(allocator, .{});
    var stage_probe_registry = try Registry.init(stage_probe.allocator(), identity, expected_sni, root_der, wall_now);
    var stage_probe_scope = RegistryScope{ .registry = &stage_probe_registry, .failing = &stage_probe };
    defer stage_probe_scope.deinit();
    var baseline_active_key: [private_key_info_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &baseline_active_key);
    @memcpy(&baseline_active_key, active_source_key);
    const baseline_active_id = try stage_probe_registry.stage(active_leaf_der, &baseline_active_key, wall_now);
    if (!allZero(&baseline_active_key)) return error.ScenarioAssertionFailed;
    try stage_probe_registry.activate(baseline_active_id, wall_now);
    const candidate_start = stage_probe.alloc_index;
    var baseline_candidate_key: [private_key_info_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &baseline_candidate_key);
    @memcpy(&baseline_candidate_key, candidate_source_key);
    const candidate_result = stage_probe_registry.stage(candidate_leaf_der, &baseline_candidate_key, wall_now);
    if (!allZero(&baseline_candidate_key)) return error.ScenarioAssertionFailed;
    const stage_allocations = if (candidate_result) |_| blk: {
        if (stage_probe_registry.activeGeneration() != baseline_active_id or
            stage_probe_registry.stagedGeneration() == null)
            return error.ScenarioAssertionFailed;
        break :blk stage_probe.alloc_index - candidate_start;
    } else |err| {
        if (err != error.PublicKeyMismatch or stage_probe_registry.activeGeneration() != baseline_active_id or
            stage_probe_registry.stagedGeneration() != null)
            return error.ScenarioAssertionFailed;
        // The negative input case is expected to stop before the allocation
        // sweep. Scope cleanup below still verifies every prior allocation.
        stage_probe_scope.deinit();
        return;
    };
    stage_probe_scope.deinit();

    for (0..stage_allocations + 1) |fail_offset| {
        var failing = std.testing.FailingAllocator.init(allocator, .{});
        var candidate = try Registry.init(failing.allocator(), identity, expected_sni, root_der, wall_now);
        var candidate_scope = RegistryScope{ .registry = &candidate, .failing = &failing };
        defer candidate_scope.deinit();
        var active_key: [private_key_info_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &active_key);
        @memcpy(&active_key, active_source_key);
        const active_id = try candidate.stage(active_leaf_der, &active_key, wall_now);
        if (!allZero(&active_key)) return error.ScenarioAssertionFailed;
        try candidate.activate(active_id, wall_now);
        const current_stage_start = failing.alloc_index;
        failing.fail_index = current_stage_start + fail_offset;
        var key: [private_key_info_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &key);
        @memcpy(&key, candidate_source_key);
        const result = candidate.stage(candidate_leaf_der, &key, wall_now);
        if (!allZero(&key)) return error.ScenarioAssertionFailed;
        if (fail_offset < stage_allocations) {
            if (result) |_| return error.ScenarioAssertionFailed else |err| {
                if (err != error.OutOfMemory or !failing.has_induced_failure or candidate.stagedGeneration() != null or
                    candidate.activeGeneration() != active_id)
                    return error.ScenarioAssertionFailed;
            }
            failing.fail_index = std.math.maxInt(usize);
            var retry_key: [private_key_info_len]u8 = undefined;
            defer std.crypto.secureZero(u8, &retry_key);
            @memcpy(&retry_key, candidate_source_key);
            _ = try candidate.stage(candidate_leaf_der, &retry_key, wall_now);
            if (!allZero(&retry_key) or candidate.stagedGeneration() == null or candidate.activeGeneration() != active_id)
                return error.ScenarioAssertionFailed;
        } else {
            if (result) |_| {
                if (failing.has_induced_failure or candidate.stagedGeneration() == null or candidate.activeGeneration() != active_id)
                    return error.ScenarioAssertionFailed;
            } else |_| return error.ScenarioAssertionFailed;
        }
    }
}

const RegistryScope = struct {
    registry: *Registry,
    failing: *std.testing.FailingAllocator,
    live: bool = true,

    /// Always releases the registry before checking the backing allocator,
    /// including when a scenario branch returns early.
    fn deinit(self: *RegistryScope) void {
        if (!self.live) return;
        self.registry.deinit();
        self.live = false;
        if (!allocatorBalanced(self.failing)) @panic("rotation allocation sweep leaked registry allocations");
    }
};

fn allocatorBalanced(failing: *const std.testing.FailingAllocator) bool {
    return failing.allocated_bytes == failing.freed_bytes and failing.allocations == failing.deallocations;
}

fn stageFromStream(registry: *Registry, leaf_der: []const u8, key_stream: *const [input_key_stream_len + 1]u8, index: usize, wall_now: i64) !rotation.GenerationId {
    var key = keyCopy(key_stream, index);
    const result = registry.stage(leaf_der, &key, wall_now);
    if (!allZero(&key)) return error.ScenarioAssertionFailed;
    return result;
}

fn keyCopy(key_stream: *const [input_key_stream_len + 1]u8, index: usize) [private_key_info_len]u8 {
    var key: [private_key_info_len]u8 = undefined;
    const start = index * private_key_info_len;
    @memcpy(&key, key_stream[start .. start + private_key_info_len]);
    return key;
}

fn pinChecked(registry: *Registry, identity: Identity, owner: u64, deadline: u64, wall_now: i64, monotonic_now: u64, expected_leaf: []const u8) !rotation.Pinned {
    var leaf_out: [x509.MaxDerLen]u8 = undefined;
    defer std.crypto.secureZero(u8, &leaf_out);
    const pinned = try registry.pin(.{
        .owner = owner,
        .role = identity.role,
        .name = identity.dns,
        .sni = "server.armor.test",
        .scheme = identity.scheme,
        .digest_kind = .sha256,
        .monotonic_deadline = deadline,
    }, wall_now, monotonic_now, &leaf_out);
    if (pinned.leaf_len != expected_leaf.len or !std.mem.eql(u8, leaf_out[0..pinned.leaf_len], expected_leaf))
        return error.ScenarioAssertionFailed;
    return pinned;
}

fn signRequest(pinned: rotation.Pinned, identity: Identity, owner: u64, digest: Digest) SignRequest {
    return .{
        .pin_id = pinned.id,
        .owner = owner,
        .role = identity.role,
        .name = identity.dns,
        .sni = "server.armor.test",
        .scheme = identity.scheme,
        .digest = digest,
    };
}

fn appendSignature(output: *[max_output_len]u8, output_len: usize, cv: rotation.CertificateVerify, scheme: SignatureScheme) !usize {
    const expected_len = expectedSignatureLen(scheme);
    if (cv.scheme != scheme.toInt() or cv.signature.len != expected_len or output.len - output_len < cv.signature.len)
        return error.ScenarioAssertionFailed;
    if (cv.signature.ptr != output[output_len .. output_len + cv.signature.len].ptr)
        return error.ScenarioAssertionFailed;
    return output_len + cv.signature.len;
}

fn expectedSignatureLen(scheme: SignatureScheme) usize {
    return switch (scheme) {
        .mldsa44 => 2420,
        .mldsa65 => 3309,
        .mldsa87 => 4627,
        else => unreachable,
    };
}

fn expectErrorVoid(expected: anyerror, result: anyerror!void) !void {
    if (result) |_| return error.ScenarioAssertionFailed else |err| {
        if (err != expected) return error.ScenarioAssertionFailed;
    }
}

fn expectErrorValue(comptime T: type, expected: anyerror, result: anyerror!T) !void {
    if (result) |_| return error.ScenarioAssertionFailed else |err| {
        if (err != expected) return error.ScenarioAssertionFailed;
    }
}

fn allZero(bytes: []const u8) bool {
    for (bytes) |byte| if (byte != 0) return false;
    return true;
}

fn parseRole(text: []const u8) ?Role {
    if (std.mem.eql(u8, text, "server")) return .server;
    if (std.mem.eql(u8, text, "client")) return .client;
    return null;
}

fn parseScheme(text: []const u8) ?SignatureScheme {
    if (std.mem.eql(u8, text, "mldsa44")) return .mldsa44;
    if (std.mem.eql(u8, text, "mldsa65")) return .mldsa65;
    if (std.mem.eql(u8, text, "mldsa87")) return .mldsa87;
    return null;
}

fn roleDns(role: Role) []const u8 {
    return switch (role) {
        .server => "server.armor.test",
        .client => "client.armor.test",
    };
}

fn readBoundedDer(allocator: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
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

fn readKeyStream(io: std.Io, destination: *[input_key_stream_len + 1]u8) !usize {
    var reader_buffer: [input_key_stream_len + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &reader_buffer);
    var reader = std.Io.File.stdin().readerStreaming(io, &reader_buffer);
    return reader.interface.readSliceShort(destination);
}
