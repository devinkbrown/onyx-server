// SPDX-License-Identifier: AGPL-3.0-or-later

//! Opt-in TLS 1.3 CertificateVerify verification (draft-ietf-tls-mldsa-06).
//! Certificate path validation stays in tls_client. This adapter binds the
//! authenticated leaf's RFC 9881 SPKI to exactly one TLS signature scheme.
const std = @import("std");
const x509 = @import("x509.zig");
const ml_dsa = @import("ml_dsa.zig");
const Scheme = @import("../proto/tls_signature_scheme.zig").SignatureScheme;
const Allocator = std.mem.Allocator;

pub const KeyView = struct {
    scheme: Scheme,
    bytes: []const u8,

    pub fn verify(self: KeyView, scheme: Scheme, input: []const u8, sig: []const u8) error{ UnsupportedSignatureScheme, BadSignature }!void {
        if (scheme != self.scheme) return error.UnsupportedSignatureScheme;
        // The TLS context string is already in the CertificateVerify input.
        // Pure ML-DSA uses the empty FIPS 204 context for this protocol.
        const ok = switch (scheme) {
            .mldsa44 => ml_dsa.verify44(self.bytes, input, "", sig),
            .mldsa65 => ml_dsa.verify65(self.bytes, input, "", sig),
            .mldsa87 => ml_dsa.verify87(self.bytes, input, "", sig),
            else => return error.UnsupportedSignatureScheme,
        };
        if (!ok) return error.BadSignature;
    }
};

/// Borrow the key for inspection. Only a different OID can advance to the
/// next extractor. Structural errors from the matching extractor are final.
pub fn parseSpki(der: []const u8) x509.Error!KeyView {
    inline for (.{
        .{ Scheme.mldsa44, x509.extractMlDsa44PublicKey },
        .{ Scheme.mldsa65, x509.extractMlDsa65PublicKey },
        .{ Scheme.mldsa87, x509.extractMlDsa87PublicKey },
    }) |variant| {
        if (variant[1](der)) |pk| {
            return .{ .scheme = variant[0], .bytes = pk };
        } else |err| if (err != error.UnsupportedKey) return err;
    }
    return error.UnsupportedKey;
}

pub const Leaf = struct {
    scheme: Scheme,
    bytes: []const u8,

    /// The handshake reassembly buffer is consumed before CertificateVerify.
    /// Copy only the exact, validated public key and only on this opt-in path.
    pub fn init(allocator: Allocator, der: []const u8) !Leaf {
        const key = try parseSpki(der);
        return .{ .scheme = key.scheme, .bytes = try allocator.dupe(u8, key.bytes) };
    }

    pub fn deinit(self: *Leaf, allocator: Allocator) void {
        allocator.free(self.bytes);
        self.* = undefined;
    }

    pub fn verify(self: Leaf, scheme: Scheme, input: []const u8, sig: []const u8) error{ UnsupportedSignatureScheme, BadSignature }!void {
        const view = KeyView{ .scheme = self.scheme, .bytes = self.bytes };
        return view.verify(scheme, input, sig);
    }
};

test "TLS ML-DSA leaf owns its SPKI key, binds the scheme and uses the pure empty context" {
    const testing = std.testing;
    const pq = @import("pq_sign.zig");
    var kp = try pq.KeyPair.fromSeed(@splat(0x39));
    defer kp.deinit();
    // RFC 9881 id-ML-DSA-65, absent parameters, byte-aligned BIT STRING.
    const header = [_]u8{ 0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0 };
    var spki = header ++ kp.public_key;
    var leaf = try Leaf.init(testing.allocator, &spki);
    defer leaf.deinit(testing.allocator);
    try testing.expectEqual(Scheme.mldsa65, leaf.scheme);
    var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, Leaf.init(failing.allocator(), &spki));
    spki[16] = 0x11;
    try testing.expectError(error.InvalidKey, Leaf.init(testing.allocator, &spki));
    @memset(&spki, 0);
    const input = "TLS 1.3, server CertificateVerify test input";
    const sig = try kp.signCtx("", input, null);
    try leaf.verify(.mldsa65, input, &sig);
    try testing.expectError(error.UnsupportedSignatureScheme, leaf.verify(.mldsa44, input, &sig));
    try testing.expectError(error.UnsupportedSignatureScheme, leaf.verify(.ed25519, input, &sig));
    try testing.expectError(error.BadSignature, leaf.verify(.mldsa65, "other", &sig));
    const other_ctx = try kp.signCtx("other", input, null);
    try testing.expectError(error.BadSignature, leaf.verify(.mldsa65, input, &other_ctx));
}
