// SPDX-License-Identifier: AGPL-3.0-or-later

//! Compact JWS verifier for the Armor CT v2 list policy.
//!
//! Local profile (RFC 7515 compact serialization, RFC 9964 pure ML-DSA JOSE):
//!   BASE64URL(header) "." BASE64URL(payload) "." BASE64URL(signature)
//!
//! * The protected header must be byte-for-byte one of
//!   {"alg":"ML-DSA-44","typ":"armor-ct-v2+jws"}
//!   {"alg":"ML-DSA-65","typ":"armor-ct-v2+jws"}
//!   {"alg":"ML-DSA-87","typ":"armor-ct-v2+jws"}
//!   and must correspond exactly to the parameter set of the caller-supplied
//!   RFC 9881 DER SubjectPublicKeyInfo. The header is compared as bytes; no
//!   JSON is parsed.
//! * The signature covers the original ASCII bytes
//!   BASE64URL(header) "." BASE64URL(payload) exactly as received, using pure
//!   ML-DSA with the empty context.
//! * Every segment is nonempty, canonical, unpadded URL-safe base64 with zero
//!   unused trailing bits. No alternative alphabets, padding or whitespace.
//! * No I/O. Stack use is bounded by the signature and header buffers; the
//!   only heap allocation is the returned payload (at most max_payload_len).
const std = @import("std");
const tls_mldsa = @import("tls_mldsa.zig");
const Scheme = @import("../proto/tls_signature_scheme.zig").SignatureScheme;

pub const max_compact_len: usize = 65536;
pub const max_payload_len: usize = 32768;

pub const Error = std.mem.Allocator.Error || error{ InvalidJws, InvalidAuthority, BadSignature };

const header_44 = "{\"alg\":\"ML-DSA-44\",\"typ\":\"armor-ct-v2+jws\"}";
const header_65 = "{\"alg\":\"ML-DSA-65\",\"typ\":\"armor-ct-v2+jws\"}";
const header_87 = "{\"alg\":\"ML-DSA-87\",\"typ\":\"armor-ct-v2+jws\"}";

comptime {
    std.debug.assert(header_44.len == header_65.len and header_65.len == header_87.len);
}

const header_len = header_65.len;

// FIPS 204 signature sizes.
const sig_len_44: usize = 2420;
const sig_len_65: usize = 3309;
const sig_len_87: usize = 4627;
const max_sig_len = sig_len_87;

const Profile = struct {
    header: []const u8,
    sig_len: usize,
};

fn profileFor(scheme: Scheme) ?Profile {
    return switch (scheme) {
        .mldsa44 => .{ .header = header_44, .sig_len = sig_len_44 },
        .mldsa65 => .{ .header = header_65, .sig_len = sig_len_65 },
        .mldsa87 => .{ .header = header_87, .sig_len = sig_len_87 },
        else => null,
    };
}

const decoder = std.base64.url_safe_no_pad.Decoder;

/// The standard decoder checks the alphabet, the no-padding rule and all
/// unused trailing bits. Reject absent values before passing them to it.
pub fn decode(dest: []u8, encoded: []const u8) Error![]u8 {
    const n = decoder.calcSizeForSlice(encoded) catch return error.InvalidJws;
    if (n == 0 or n > dest.len) return error.InvalidJws;
    decoder.decode(dest[0..n], encoded) catch return error.InvalidJws;
    return dest[0..n];
}

/// Verify a compact JWS against an RFC 9881 DER SPKI and return the owned,
/// decoded payload. Caller frees with `allocator`.
///
/// Errors: InvalidJws for any structural, encoding, size or header problem
/// (including a header that does not match the authority's parameter set),
/// InvalidAuthority when the SPKI is not a supported ML-DSA key, BadSignature
/// when the signature does not verify.
pub fn verify(allocator: std.mem.Allocator, compact: []const u8, authority_spki_der: []const u8) Error![]u8 {
    if (compact.len == 0 or compact.len > max_compact_len) return error.InvalidJws;

    // Exactly two separators.
    const dot1 = std.mem.indexOfScalar(u8, compact, '.') orelse return error.InvalidJws;
    const dot2 = std.mem.indexOfScalarPos(u8, compact, dot1 + 1, '.') orelse return error.InvalidJws;
    if (std.mem.indexOfScalarPos(u8, compact, dot2 + 1, '.') != null) return error.InvalidJws;

    const header_b64 = compact[0..dot1];
    const payload_b64 = compact[dot1 + 1 .. dot2];
    const sig_b64 = compact[dot2 + 1 ..];
    const signing_input = compact[0..dot2];

    const key = tls_mldsa.parseSpki(authority_spki_der) catch return error.InvalidAuthority;
    const profile = profileFor(key.scheme) orelse return error.InvalidAuthority;

    // Exact protected header bytes, bound to the authority's parameter set.
    var header_buf: [header_len]u8 = undefined;
    const header = try decode(&header_buf, header_b64);
    if (!std.mem.eql(u8, header, profile.header)) return error.InvalidJws;

    // Canonical signature of exactly the expected size.
    var sig_buf: [max_sig_len]u8 = undefined;
    const sig = try decode(&sig_buf, sig_b64);
    if (sig.len != profile.sig_len) return error.InvalidJws;

    // Payload shape is checked before the expensive verification.
    const payload_len = decoder.calcSizeForSlice(payload_b64) catch return error.InvalidJws;
    if (payload_len == 0 or payload_len > max_payload_len) return error.InvalidJws;

    key.verify(key.scheme, signing_input, sig) catch |err| switch (err) {
        error.BadSignature => return error.BadSignature,
        error.UnsupportedSignatureScheme => return error.InvalidAuthority,
    };

    const payload = try allocator.alloc(u8, payload_len);
    errdefer allocator.free(payload);
    const decoded = try decode(payload, payload_b64);
    std.debug.assert(decoded.len == payload_len);
    return payload;
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

/// Shared fixtures for the snapshot parser. Signing is test-only.
pub const Fixture = if (@import("builtin").is_test) struct {
    pub const encode = encodeAlloc;
    pub const authoritySpki = spki65;

    pub fn sign(allocator: std.mem.Allocator, key: *const pq.KeyPair, payload: []const u8) ![]u8 {
        return makeCompact(allocator, key, header_65, payload);
    }
} else void;

const pq = @import("pq_sign.zig");

const b64 = std.base64.url_safe_no_pad;

fn encodeAlloc(allocator: std.mem.Allocator, data: []const u8) ![]u8 {
    const out = try allocator.alloc(u8, b64.Encoder.calcSize(data.len));
    _ = b64.Encoder.encode(out, data);
    return out;
}

/// RFC 9881 id-ML-DSA-65 SPKI with absent parameters.
fn spki65(public_key: pq.PublicKey) [22 + pq.public_key_len]u8 {
    const header = [_]u8{ 0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0 };
    return header ++ public_key;
}

/// Build "h.p.s" signing the encoded header and payload with the given key.
fn makeCompact(allocator: std.mem.Allocator, kp: *const pq.KeyPair, header: []const u8, payload: []const u8) ![]u8 {
    const h = try encodeAlloc(allocator, header);
    defer allocator.free(h);
    const p = try encodeAlloc(allocator, payload);
    defer allocator.free(p);
    const input = try std.mem.concat(allocator, u8, &.{ h, ".", p });
    defer allocator.free(input);
    const sig = try kp.signCtx("", input, null);
    const s = try encodeAlloc(allocator, &sig);
    defer allocator.free(s);
    return std.mem.concat(allocator, u8, &.{ input, ".", s });
}

test "decode accepts canonical unpadded URL-safe base64" {
    var buf: [16]u8 = undefined;
    try testing.expectEqualStrings("f", try decode(&buf, "Zg"));
    try testing.expectEqualStrings("fo", try decode(&buf, "Zm8"));
    try testing.expectEqualStrings("foo", try decode(&buf, "Zm9v"));
    try testing.expectEqualStrings("foob", try decode(&buf, "Zm9vYg"));
    try testing.expectEqualSlices(u8, &.{0xfb}, try decode(&buf, "-w"));
    try testing.expectEqualSlices(u8, &.{ 0xfb, 0xff }, try decode(&buf, "-_8"));
}

test "decode rejects empty, padding, wrong alphabet, whitespace and bad lengths" {
    var buf: [16]u8 = undefined;
    try testing.expectError(error.InvalidJws, decode(&buf, ""));
    try testing.expectError(error.InvalidJws, decode(&buf, "Z"));
    try testing.expectError(error.InvalidJws, decode(&buf, "Zm9vY"));
    try testing.expectError(error.InvalidJws, decode(&buf, "Zg=="));
    try testing.expectError(error.InvalidJws, decode(&buf, "Zm8="));
    try testing.expectError(error.InvalidJws, decode(&buf, "+w"));
    try testing.expectError(error.InvalidJws, decode(&buf, "/w"));
    try testing.expectError(error.InvalidJws, decode(&buf, "Zm9v\n"));
    try testing.expectError(error.InvalidJws, decode(&buf, "Zm 9v"));
    try testing.expectError(error.InvalidJws, decode(&buf, "Zm9\x00"));
    try testing.expectError(error.InvalidJws, decode(&buf, "Zm9\xff"));
}

test "decode rejects nonzero unused trailing bits" {
    var buf: [16]u8 = undefined;
    try testing.expectError(error.InvalidJws, decode(&buf, "Zh"));
    try testing.expectError(error.InvalidJws, decode(&buf, "Zm9"));
    try testing.expectError(error.InvalidJws, decode(&buf, "Zm9vYh"));
    try testing.expectError(error.InvalidJws, decode(&buf, "-_"));
}

test "decode destination boundary" {
    var exact: [3]u8 = undefined;
    try testing.expectEqualStrings("foo", try decode(&exact, "Zm9v"));
    var small: [2]u8 = undefined;
    try testing.expectError(error.InvalidJws, decode(&small, "Zm9v"));
    var none: [0]u8 = undefined;
    try testing.expectError(error.InvalidJws, decode(&none, "Zg"));
}

test "verify accepts a valid ML-DSA-65 compact JWS and returns the payload" {
    const a = testing.allocator;
    var kp = try pq.KeyPair.fromSeed(@splat(0x39));
    defer kp.deinit();
    const spki = spki65(kp.public_key);
    const compact = try makeCompact(a, &kp, header_65, "ct-v2 list payload");
    defer a.free(compact);

    const payload = try verify(a, compact, &spki);
    defer a.free(payload);
    try testing.expectEqualStrings("ct-v2 list payload", payload);

    var failing = testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, verify(failing.allocator(), compact, &spki));
}

test "verify rejects tampered payload, signature and swapped authority" {
    const a = testing.allocator;
    var kp = try pq.KeyPair.fromSeed(@splat(0x39));
    defer kp.deinit();
    var other = try pq.KeyPair.fromSeed(@splat(0x3a));
    defer other.deinit();
    const spki = spki65(kp.public_key);
    const other_spki = spki65(other.public_key);

    const compact = try makeCompact(a, &kp, header_65, "payload");
    defer a.free(compact);

    try testing.expectError(error.BadSignature, verify(a, compact, &other_spki));

    const dot1 = std.mem.indexOfScalar(u8, compact, '.').?;
    const tampered = try a.dupe(u8, compact);
    defer a.free(tampered);
    // Flip a payload character to another canonical one (first char, full 6 bits used).
    tampered[dot1 + 1] = if (tampered[dot1 + 1] == 'A') 'B' else 'A';
    try testing.expectError(error.BadSignature, verify(a, tampered, &spki));

    const bad_sig = try a.dupe(u8, compact);
    defer a.free(bad_sig);
    bad_sig[bad_sig.len - 2] = if (bad_sig[bad_sig.len - 2] == 'A') 'B' else 'A';
    try testing.expectError(error.BadSignature, verify(a, bad_sig, &spki));
}

test "verify enforces exact header bytes and authority correspondence" {
    const a = testing.allocator;
    var kp = try pq.KeyPair.fromSeed(@splat(0x39));
    defer kp.deinit();
    const spki = spki65(kp.public_key);

    const headers = [_][]const u8{
        header_44, // parameter set does not match the 65 authority
        header_87,
        "{ \"alg\":\"ML-DSA-65\",\"typ\":\"armor-ct-v2+jws\"}",
        "{\"typ\":\"armor-ct-v2+jws\",\"alg\":\"ML-DSA-65\"}",
        "{\"alg\":\"ML-DSA-65\",\"typ\":\"armor-ct-v1+jws\"}",
        "{\"alg\":\"ML-DSA-65\",\"typ\":\"armor-ct-v2+jws\"} ",
        "{\"alg\":\"none\",\"typ\":\"armor-ct-v2+jws\"}",
        "",
    };
    for (headers) |h| {
        if (h.len == 0) {
            const bad = ".Zg.Zg";
            try testing.expectError(error.InvalidJws, verify(a, bad, &spki));
            continue;
        }
        const compact = try makeCompact(a, &kp, h, "payload");
        defer a.free(compact);
        try testing.expectError(error.InvalidJws, verify(a, compact, &spki));
    }
}

test "verify rejects malformed structure" {
    const a = testing.allocator;
    var kp = try pq.KeyPair.fromSeed(@splat(0x39));
    defer kp.deinit();
    const spki = spki65(kp.public_key);

    const compact = try makeCompact(a, &kp, header_65, "payload");
    defer a.free(compact);

    try testing.expectError(error.InvalidJws, verify(a, "", &spki));
    try testing.expectError(error.InvalidJws, verify(a, "abc", &spki));
    try testing.expectError(error.InvalidJws, verify(a, "a.b", &spki));
    try testing.expectError(error.InvalidJws, verify(a, "..", &spki));

    const four = try std.mem.concat(a, u8, &.{ compact, ".AA" });
    defer a.free(four);
    try testing.expectError(error.InvalidJws, verify(a, four, &spki));

    // Padded or whitespace-extended compact forms.
    const padded = try std.mem.concat(a, u8, &.{ compact, "=" });
    defer a.free(padded);
    try testing.expectError(error.InvalidJws, verify(a, padded, &spki));
    const spaced = try std.mem.concat(a, u8, &.{ compact, "\n" });
    defer a.free(spaced);
    try testing.expectError(error.InvalidJws, verify(a, spaced, &spki));

    // Truncated signature.
    try testing.expectError(error.InvalidJws, verify(a, compact[0 .. compact.len - 4], &spki));

    // Empty payload and empty signature segments.
    const dot1 = std.mem.indexOfScalar(u8, compact, '.').?;
    const dot2 = std.mem.lastIndexOfScalar(u8, compact, '.').?;
    const no_payload = try std.mem.concat(a, u8, &.{ compact[0 .. dot1 + 1], compact[dot2..] });
    defer a.free(no_payload);
    try testing.expectError(error.InvalidJws, verify(a, no_payload, &spki));
    try testing.expectError(error.InvalidJws, verify(a, compact[0 .. dot2 + 1], &spki));
}

test "verify rejects a bad authority SPKI" {
    const a = testing.allocator;
    var kp = try pq.KeyPair.fromSeed(@splat(0x39));
    defer kp.deinit();
    var spki = spki65(kp.public_key);

    const compact = try makeCompact(a, &kp, header_65, "payload");
    defer a.free(compact);

    try testing.expectError(error.InvalidAuthority, verify(a, compact, ""));
    try testing.expectError(error.InvalidAuthority, verify(a, compact, spki[0..30]));
    spki[16] = 0x11; // wrong OID
    try testing.expectError(error.InvalidAuthority, verify(a, compact, &spki));
}

test "verify compact length boundary" {
    const a = testing.allocator;
    var kp = try pq.KeyPair.fromSeed(@splat(0x39));
    defer kp.deinit();
    const spki = spki65(kp.public_key);

    const over = try a.alloc(u8, max_compact_len + 1);
    defer a.free(over);
    @memset(over, 'A');
    try testing.expectError(error.InvalidJws, verify(a, over, &spki));

    // At the limit the length check passes and structure checks decide.
    @memset(over[0..max_compact_len], 'A');
    try testing.expectError(error.InvalidJws, verify(a, over[0..max_compact_len], &spki));
}

test "verify payload length boundary" {
    const a = testing.allocator;
    var kp = try pq.KeyPair.fromSeed(@splat(0x39));
    defer kp.deinit();
    const spki = spki65(kp.public_key);

    const big = try a.alloc(u8, max_payload_len + 1);
    defer a.free(big);
    for (big, 0..) |*b, i| b.* = @truncate(i *% 31);

    const at_limit = try makeCompact(a, &kp, header_65, big[0..max_payload_len]);
    defer a.free(at_limit);
    try testing.expect(at_limit.len <= max_compact_len);
    const payload = try verify(a, at_limit, &spki);
    defer a.free(payload);
    try testing.expectEqualSlices(u8, big[0..max_payload_len], payload);

    const over = try makeCompact(a, &kp, header_65, big);
    defer a.free(over);
    try testing.expect(over.len <= max_compact_len);
    try testing.expectError(error.InvalidJws, verify(a, over, &spki));
}

test "verify rejects a validly signed but noncanonical payload encoding" {
    const a = testing.allocator;
    var kp = try pq.KeyPair.fromSeed(@splat(0x39));
    defer kp.deinit();
    const spki = spki65(kp.public_key);

    const h = try encodeAlloc(a, header_65);
    defer a.free(h);
    const input = try std.mem.concat(a, u8, &.{ h, ".", "Zh" }); // nonzero trailing bits
    defer a.free(input);
    const sig = try kp.signCtx("", input, null);
    const s = try encodeAlloc(a, &sig);
    defer a.free(s);
    const compact = try std.mem.concat(a, u8, &.{ input, ".", s });
    defer a.free(compact);
    try testing.expectError(error.InvalidJws, verify(a, compact, &spki));
}

test "verify signs the original encoded bytes with the empty context" {
    const a = testing.allocator;
    var kp = try pq.KeyPair.fromSeed(@splat(0x39));
    defer kp.deinit();
    const spki = spki65(kp.public_key);

    const h = try encodeAlloc(a, header_65);
    defer a.free(h);
    const p = try encodeAlloc(a, "payload");
    defer a.free(p);
    const input = try std.mem.concat(a, u8, &.{ h, ".", p });
    defer a.free(input);

    // Signature made over the decoded payload instead of the encoded form.
    const wrong_input = try std.mem.concat(a, u8, &.{ h, ".", "payload" });
    defer a.free(wrong_input);
    const sig_wrong = try kp.signCtx("", wrong_input, null);
    const s_wrong = try encodeAlloc(a, &sig_wrong);
    defer a.free(s_wrong);
    const c1 = try std.mem.concat(a, u8, &.{ input, ".", s_wrong });
    defer a.free(c1);
    try testing.expectError(error.BadSignature, verify(a, c1, &spki));

    // Nonempty context must not verify.
    const sig_ctx = try kp.signCtx("ctx", input, null);
    const s_ctx = try encodeAlloc(a, &sig_ctx);
    defer a.free(s_ctx);
    const c2 = try std.mem.concat(a, u8, &.{ input, ".", s_ctx });
    defer a.free(c2);
    try testing.expectError(error.BadSignature, verify(a, c2, &spki));
}
