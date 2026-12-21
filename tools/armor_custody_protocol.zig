// SPDX-License-Identifier: AGPL-3.0-or-later

//! One server CertificateVerify over a private inherited socketpair.
//! The supervisor provisions the identity in both processes. There are no
//! key selectors or message-signing operations. Only the signer holds a pin.

const std = @import("std");
const onyx = @import("onyx_server");
const ipc = @import("armor_custody_channel.zig");
const Scheme = onyx.proto.tls_signature_scheme.SignatureScheme;
const Digest = @import("armor_mldsa_registry.zig").Digest;
const mldsa = std.crypto.sign.mldsa;

pub const Channel = ipc.Channel;
pub const nowMs = ipc.nowMs;

const Kind = enum(u8) { ready = 1, pin = 2, pinned = 3, digest = 4, proof = 5, cancel = 6 };
const version = 1;
pub const Scope = [2 + 32 + 32]u8;
const Packet = [4 + mldsa.MLDSA87.Signature.encoded_length]u8;

comptime {
    if (@sizeOf(Packet) > ipc.max_packet) @compileError("ML-DSA proof exceeds local packet limit");
}

pub fn parseFd(text: []const u8) !i32 {
    if (text.len == 0 or text.len > 10 or text[0] == '0') return error.InvalidDescriptor;
    for (text) |c| if (!std.ascii.isDigit(c)) return error.InvalidDescriptor;
    const fd = try std.fmt.parseInt(i32, text, 10);
    if (fd < 3) return error.InvalidDescriptor;
    return fd;
}

pub fn parseScheme(text: []const u8) !Scheme {
    inline for (.{ Scheme.mldsa44, Scheme.mldsa65, Scheme.mldsa87 }) |s| {
        if (std.mem.eql(u8, text, @tagName(s))) return s;
    }
    return error.UnsupportedScheme;
}

pub fn readCertificate(gpa: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    const der = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(onyx.crypto.x509.MaxDerLen));
    errdefer gpa.free(der);
    if (der.len == 0) return error.EmptyCertificate;
    _ = try onyx.crypto.x509.parse(der);
    return der;
}

pub fn signatureLength(scheme: Scheme) !usize {
    return switch (scheme) {
        .mldsa44 => mldsa.MLDSA44.Signature.encoded_length,
        .mldsa65 => mldsa.MLDSA65.Signature.encoded_length,
        .mldsa87 => mldsa.MLDSA87.Signature.encoded_length,
        else => error.UnsupportedScheme,
    };
}

/// Public credential identifier only. Prepare it once for the signer's
/// immutable activation. Each TLS worker derives its own expected bytes.
pub fn scope(scheme: Scheme, leaf: []const u8, issuer: []const u8) !Scope {
    _ = try signatureLength(scheme);
    var result: Scope = undefined;
    std.mem.writeInt(u16, result[0..2], scheme.toInt(), .big);
    std.crypto.hash.sha2.Sha256.hash(leaf, result[2..34], .{});
    std.crypto.hash.sha2.Sha256.hash(issuer, result[34..66], .{});
    return result;
}

fn header(kind: Kind) [2]u8 {
    return .{ version, @backingInt(kind) };
}

fn body(packet: []const u8, kind: Kind, len: usize) ![]const u8 {
    if (packet.len != 2 + len or !std.mem.eql(u8, packet[0..2], &header(kind)))
        return error.UnexpectedPacket;
    return packet[2..];
}

fn receive(channel: *const Channel, packet: *Packet, deadline: u64) ![]const u8 {
    const received = try channel.receive(packet, deadline);
    if (nowMs() >= deadline) return error.DeadlineExpired;
    return received;
}

fn checkHashLen(len: usize) !u8 {
    if (len != 32 and len != 48) return error.UnsupportedDigestLength;
    return @intCast(len);
}

pub fn sendReady(channel: *const Channel, identity: *const Scope, deadline: u64) !void {
    const msg = header(.ready) ++ identity.*;
    try channel.send(&msg, deadline);
}

pub fn expectReady(channel: *const Channel, scheme: Scheme, leaf: []const u8, issuer: []const u8, deadline: u64) !void {
    var packet: Packet = undefined;
    const identity = try scope(scheme, leaf, issuer);
    const got = try body(try receive(channel, &packet, deadline), .ready, identity.len);
    if (!std.mem.eql(u8, got, &identity)) return error.IdentityMismatch;
}

pub fn requestPin(channel: *const Channel, scheme: Scheme, leaf: []const u8, issuer: []const u8, hash_len: usize, deadline: u64) !void {
    const len = try checkHashLen(hash_len);
    const msg = header(.pin) ++ (try scope(scheme, leaf, issuer)) ++ [_]u8{len};
    try channel.send(&msg, deadline);
    var packet: Packet = undefined;
    const ack = try body(try receive(channel, &packet, deadline), .pinned, 1);
    if (ack[0] != len) return error.PinMismatch;
}

pub fn receivePin(channel: *const Channel, identity: *const Scope, deadline: u64) !?usize {
    var packet: Packet = undefined;
    const received = try receive(channel, &packet, deadline);
    if (std.mem.eql(u8, received, &header(.cancel))) return null;
    const got = try body(received, .pin, identity.len + 1);
    if (!std.mem.eql(u8, got[0..identity.len], identity)) return error.IdentityMismatch;
    return try checkHashLen(got[identity.len]);
}

pub fn sendPinned(channel: *const Channel, hash_len: usize, deadline: u64) !void {
    const msg = header(.pinned) ++ [_]u8{try checkHashLen(hash_len)};
    try channel.send(&msg, deadline);
}

pub fn receiveDigest(channel: *const Channel, hash_len: usize, deadline: u64) !?Digest {
    _ = try checkHashLen(hash_len);
    var packet: Packet = undefined;
    const received = try receive(channel, &packet, deadline);
    if (std.mem.eql(u8, received, &header(.cancel))) return null;
    const hash = try body(received, .digest, hash_len);
    if (hash_len == 32) return Digest{ .sha256 = hash[0..32].* };
    return Digest{ .sha384 = hash[0..48].* };
}

pub fn sendProof(channel: *const Channel, scheme: Scheme, sig: []const u8, deadline: u64) !void {
    if (sig.len != try signatureLength(scheme)) return error.InvalidSignatureLength;
    var packet: Packet = undefined;
    packet[0..2].* = header(.proof);
    std.mem.writeInt(u16, packet[2..4], scheme.toInt(), .big);
    @memcpy(packet[4..][0..sig.len], sig);
    try channel.send(packet[0 .. 4 + sig.len], deadline);
}

pub fn requestProof(channel: *const Channel, scheme: Scheme, digest: []const u8, out: []u8, deadline: u64) !usize {
    const len = try signatureLength(scheme);
    _ = try checkHashLen(digest.len);
    if (out.len < len) return error.OutputTooSmall;
    var request: [2 + 48]u8 = undefined;
    request[0..2].* = header(.digest);
    @memcpy(request[2..][0..digest.len], digest);
    try channel.send(request[0 .. 2 + digest.len], deadline);
    var packet: Packet = undefined;
    const proof = try body(try receive(channel, &packet, deadline), .proof, len + 2);
    if (std.mem.readInt(u16, proof[0..2], .big) != scheme.toInt()) return error.ProofSchemeMismatch;
    @memcpy(out[0..len], proof[2..]);
    return len;
}

pub fn sendCancel(channel: *const Channel, deadline: u64) !void {
    try channel.send(&header(.cancel), deadline);
}

test "custody packet requires exact version, operation and body length" {
    const testing = std.testing;
    const ok = [_]u8{ version, @backingInt(Kind.pinned), 32 };
    try testing.expectEqualSlices(u8, &.{32}, try body(&ok, .pinned, 1));
    for (0..ok.len) |n| try testing.expectError(error.UnexpectedPacket, body(ok[0..n], .pinned, 1));
    try testing.expectError(error.UnexpectedPacket, body(&ok, .pin, 1));
    try testing.expectError(error.UnexpectedPacket, body(&ok, .pinned, 0));
    var changed = ok;
    changed[0] += 1;
    try testing.expectError(error.UnexpectedPacket, body(&changed, .pinned, 1));
}

test "custody scope binds both certificates and the configured ML-DSA scheme" {
    const testing = std.testing;
    const a = try scope(.mldsa44, "leaf", "issuer");
    try testing.expect(!std.mem.eql(u8, &a, &try scope(.mldsa44, "other", "issuer")));
    try testing.expect(!std.mem.eql(u8, &a, &try scope(.mldsa44, "leaf", "other")));
    try testing.expect(!std.mem.eql(u8, &a, &try scope(.mldsa65, "leaf", "issuer")));
    try testing.expectError(error.UnsupportedScheme, scope(.ed25519, "leaf", "issuer"));
    try testing.expectError(error.UnsupportedScheme, parseScheme("ed25519"));
    try testing.expectEqual(Scheme.mldsa87, try parseScheme("mldsa87"));
    try testing.expectEqual(@as(i32, 3), try parseFd("3"));
    for ([_][]const u8{ "", "0", "1", "2", "-3", "03", "+4", "4_0", "3x" }) |text|
        try testing.expectError(error.InvalidDescriptor, parseFd(text));
}

fn testChannels() ![2]Channel {
    const linux = std.os.linux;
    var fds: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0, &fds)) != .SUCCESS)
        return error.SocketPairFailed;
    errdefer for (fds) |fd| {
        _ = linux.close(fd);
    };
    return .{ try Channel.init(fds[0]), try Channel.init(fds[1]) };
}

test "prepared signer identity preserves READY and both PIN encodings" {
    const t = std.testing;
    var ends = try testChannels();
    defer ends[0].close();
    defer ends[1].close();
    const deadline = nowMs() + 2000;
    const identity = try scope(.mldsa65, "A", "CA");
    // ML-DSA-65 followed by independent sha256sum outputs for A and CA.
    var expected: [66]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, "0905" ++
        "559aead08264d5795d3909718cdd05abd49572e84fe55590eef31a88a08fdffd" ++
        "4b650e5c4785025dee7bd65e3c5c527356717d7a1c0bfef5b4ada8ca1e9cbe17");
    try sendReady(&ends[0], &identity, deadline);
    var raw: [68]u8 = undefined;
    try t.expectEqualSlices(u8, &([_]u8{ 1, 1 } ++ expected), try ends[1].receive(&raw, deadline));
    for ([_]u8{ 32, 48 }) |len| {
        const packet = [_]u8{ 1, 2 } ++ expected ++ [_]u8{len};
        try ends[1].send(&packet, deadline);
        try t.expectEqual(@as(?usize, len), try receivePin(&ends[0], &identity, deadline));
    }
}

test "custody pin binds digest kind and both peers verify the same public identity" {
    const t = std.testing;
    var ends = try testChannels();
    defer ends[0].close();
    defer ends[1].close();
    const deadline = nowMs() + 2000;
    const identity = try scope(.mldsa65, "A", "CA");
    try sendReady(&ends[0], &identity, deadline);
    try t.expectError(error.IdentityMismatch, expectReady(&ends[1], .mldsa65, "B", "CA", deadline));
    try sendPinned(&ends[0], 32, deadline);
    try t.expectError(error.PinMismatch, requestPin(&ends[1], .mldsa65, "A", "CA", 48, deadline));
    try t.expectError(error.IdentityMismatch, receivePin(&ends[0], &try scope(.mldsa65, "A", "other"), deadline));
    try t.expectError(error.UnsupportedDigestLength, requestPin(&ends[1], .mldsa65, "A", "CA", 64, deadline));
    try sendCancel(&ends[1], deadline);
    try t.expect(try receivePin(&ends[0], &identity, deadline) == null);
    try sendCancel(&ends[1], deadline);
    try t.expect(try receiveDigest(&ends[0], 32, deadline) == null);
    try ends[1].send(&.{ version, @backingInt(Kind.cancel), 0 }, deadline);
    try t.expectError(error.UnexpectedPacket, receiveDigest(&ends[0], 32, deadline));
}

test "custody rejects malformed proof without changing caller output" {
    const t = std.testing;
    var ends = try testChannels();
    defer ends[0].close();
    defer ends[1].close();
    const deadline = nowMs() + 2000;
    const digest: [32]u8 = @splat(42);
    const size = mldsa.MLDSA44.Signature.encoded_length;
    var out: [size]u8 = @splat(0x5a);
    const saved = out;
    var packet: [4 + size]u8 = @splat(0);
    packet[0..2].* = header(.proof);
    std.mem.writeInt(u16, packet[2..4], Scheme.mldsa65.toInt(), .big);
    try ends[0].send(&packet, deadline);
    try t.expectError(error.ProofSchemeMismatch, requestProof(&ends[1], .mldsa44, &digest, &out, deadline));
    try t.expectEqualSlices(u8, &saved, &out);
    try t.expectError(error.UnexpectedPacket, receiveDigest(&ends[0], 48, deadline));
    std.mem.writeInt(u16, packet[2..4], Scheme.mldsa44.toInt(), .big);
    try ends[0].send(packet[0 .. packet.len - 1], deadline);
    try t.expectError(error.UnexpectedPacket, requestProof(&ends[1], .mldsa44, &digest, &out, deadline));
    try t.expectEqualSlices(u8, &saved, &out);
    const got = (try receiveDigest(&ends[0], 32, deadline)).?;
    try t.expectEqualSlices(u8, &digest, &got.sha256);
    try t.expectError(error.InvalidSignatureLength, sendProof(&ends[0], .mldsa44, out[1..], deadline));
    try t.expectError(error.OutputTooSmall, requestProof(&ends[1], .mldsa44, &digest, out[1..], deadline));
}
