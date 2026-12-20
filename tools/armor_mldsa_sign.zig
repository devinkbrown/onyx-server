// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Isolated fixture signer for Armor's post-quantum roadmap proof.
//!
//! The command accepts only the fixed CertificateVerify fixture profile and a
//! canonical seed-only RFC 9881 PrivateKeyInfo on stdin. Credential validation,
//! key ownership, and internally verified signing live in the shared provider.

const std = @import("std");
const CredentialModule = @import("armor_mldsa_credential.zig");
const x509 = @import("onyx_server").crypto.x509;

const transcript = @embedFile("fixtures/armor_mldsa_cv/transcript.bin");
const private_key_info_len = 54;
const max_certificate_bytes = x509.MaxDerLen;
const max_signature_bytes = 4627;

const Hash = enum { sha256, sha384 };

pub fn main(init: std.process.Init) void {
    run(init) catch |err| {
        std.debug.print("armor_mldsa_sign: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
}

fn run(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    var args = try std.process.Args.iterateAllocator(init.minimal.args, gpa);
    defer args.deinit();
    _ = args.next() orelse return error.InvalidArguments;

    var positional: [5][]const u8 = undefined;
    for (&positional) |*arg| arg.* = args.next() orelse return error.InvalidArguments;
    if (args.next() != null) return error.InvalidArguments;

    const role = parseRole(positional[0]) orelse return error.InvalidRole;
    const scheme = parseScheme(positional[1]) orelse return error.UnsupportedScheme;
    const hash = parseHash(positional[2]) orelse return error.UnsupportedHash;
    const expected_dns = dnsName(role);

    const anchor_der = try readBoundedDer(gpa, io, positional[3]);
    defer gpa.free(anchor_der);
    const leaf_der = try readBoundedDer(gpa, io, positional[4]);
    defer gpa.free(leaf_der);

    var private_key_info: [private_key_info_len + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &private_key_info);
    const private_key_info_len_read = try readSeedInput(io, &private_key_info);

    const now = std.Io.Clock.real.now(io).toSeconds();
    var credential: CredentialModule.Credential = .{};
    try credential.init(
        gpa,
        .{ .role = role, .dns = expected_dns, .scheme = scheme },
        anchor_der,
        leaf_der,
        private_key_info[0..private_key_info_len_read],
        now,
    );
    defer credential.deinit();

    const digest = transcriptDigest(hash);
    var signature: [max_signature_bytes]u8 = undefined;
    const signing_now = std.Io.Clock.real.now(io).toSeconds();
    const signature_len = try credential.signCertificateVerify(digest, signing_now, &signature);
    try std.Io.File.stdout().writeStreamingAll(io, signature[0..signature_len]);
}

fn parseRole(text: []const u8) ?CredentialModule.Role {
    if (std.mem.eql(u8, text, "server")) return .server;
    if (std.mem.eql(u8, text, "client")) return .client;
    return null;
}

fn dnsName(role: CredentialModule.Role) []const u8 {
    return switch (role) {
        .server => "server.armor.test",
        .client => "client.armor.test",
    };
}

fn parseScheme(text: []const u8) ?onyxScheme {
    if (std.mem.eql(u8, text, "mldsa44")) return .mldsa44;
    if (std.mem.eql(u8, text, "mldsa65")) return .mldsa65;
    if (std.mem.eql(u8, text, "mldsa87")) return .mldsa87;
    return null;
}

const onyxScheme = @import("onyx_server").proto.tls_signature_scheme.SignatureScheme;

fn parseHash(text: []const u8) ?Hash {
    if (std.mem.eql(u8, text, "sha256")) return .sha256;
    if (std.mem.eql(u8, text, "sha384")) return .sha384;
    return null;
}

fn transcriptDigest(hash: Hash) CredentialModule.Digest {
    return switch (hash) {
        .sha256 => blk: {
            var digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(transcript, &digest, .{});
            break :blk .{ .sha256 = digest };
        },
        .sha384 => blk: {
            var digest: [48]u8 = undefined;
            std.crypto.hash.sha2.Sha384.hash(transcript, &digest, .{});
            break :blk .{ .sha384 = digest };
        },
    };
}

fn readBoundedDer(gpa: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(max_certificate_bytes + 1)) catch |err| switch (err) {
        error.StreamTooLong => return error.CertificateTooLarge,
        else => return err,
    };
    if (bytes.len > max_certificate_bytes) {
        gpa.free(bytes);
        return error.CertificateTooLarge;
    }
    return bytes;
}

fn readSeedInput(io: std.Io, destination: *[private_key_info_len + 1]u8) !usize {
    var reader_buffer: [private_key_info_len + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &reader_buffer);
    var reader = std.Io.File.stdin().readerStreaming(io, &reader_buffer);
    // A valid 54-byte value succeeds only after EOF; byte 55 makes it invalid.
    return reader.interface.readSliceShort(destination);
}

test "CLI role parser accepts only server and client" {
    try std.testing.expectEqual(CredentialModule.Role.server, parseRole("server").?);
    try std.testing.expectEqual(CredentialModule.Role.client, parseRole("client").?);
    try std.testing.expect(parseRole("Server") == null);
    try std.testing.expect(parseRole("other") == null);
}

test "CLI scheme and hash parsers preserve the fixed profile" {
    try std.testing.expectEqual(onyxScheme.mldsa44, parseScheme("mldsa44").?);
    try std.testing.expectEqual(onyxScheme.mldsa65, parseScheme("mldsa65").?);
    try std.testing.expectEqual(onyxScheme.mldsa87, parseScheme("mldsa87").?);
    try std.testing.expect(parseScheme("ed25519") == null);
    try std.testing.expectEqual(Hash.sha256, parseHash("sha256").?);
    try std.testing.expectEqual(Hash.sha384, parseHash("sha384").?);
    try std.testing.expect(parseHash("sha512") == null);
}
