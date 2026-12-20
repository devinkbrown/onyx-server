// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Strict local-signer CRL status for the next-major Armor registry.
//!
//! This deliberately accepts only a direct, full, issuer-signed CRL with a
//! v2 CRL number, authorityKeyIdentifier keyIdentifier, and no other CRL or
//! revoked-entry extensions. It does not implement indirect, delta, or
//! distribution-point scoped CRLs.

const std = @import("std");
const onyx_server = @import("onyx_server");
const credential = @import("armor_mldsa_credential.zig");

const x509 = onyx_server.crypto.x509;
const x509_verify = onyx_server.crypto.x509_verify;
const crl = onyx_server.crypto.crl;

const oid_key_usage = [_]u8{ 0x55, 0x1d, 0x0f };
const oid_subject_key_identifier = [_]u8{ 0x55, 0x1d, 0x0e };
const oid_authority_key_identifier = [_]u8{ 0x55, 0x1d, 0x23 };
const oid_crl_number = [_]u8{ 0x55, 0x1d, 0x14 };
const oid_ed25519 = [_]u8{ 0x2b, 0x65, 0x70 };
const oid_ecdsa_sha256 = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };
const ed25519_algorithm_identifier = [_]u8{ 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70 };
const ecdsa_sha256_algorithm_identifier = [_]u8{ 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };

pub const Error = error{
    BadSignature,
    CrlAuthorityMismatch,
    CrlIssuerMismatch,
    CrlNotCurrent,
    CrlNumberTooLow,
    CrlSigningNotAllowed,
    CrlUpdateRollback,
    UnsupportedCrlProfile,
    WithdrawnCredential,
};

/// An owned, authenticated direct-issuer CRL snapshot. The embedded parser
/// slices remain valid until `deinit`.
pub const Status = struct {
    allocator: std.mem.Allocator,
    crl_der: []u8,
    parsed: crl.CertificateRevocationList,
    number: u160,
    this_update: i64,
    next_update: i64,

    /// Borrow the validated registry anchor for this call. All retained views
    /// point into the owned CRL copy.
    pub fn init(
        allocator: std.mem.Allocator,
        anchor_der: []const u8,
        crl_der: []const u8,
        min_number: u160,
        now: i64,
    ) !Status {
        if (anchor_der.len == 0 or anchor_der.len > x509.MaxDerLen or
            crl_der.len == 0 or crl_der.len > x509.MaxDerLen)
            return error.UnsupportedCrlProfile;

        const owned_crl = try allocator.dupe(u8, crl_der);
        errdefer allocator.free(owned_crl);

        const root = x509.parse(anchor_der) catch return error.UnsupportedCrlProfile;
        if (!root.basic_constraints_ca or !root.key_usage_present or !root.key_usage_cert_sign)
            return error.CrlSigningNotAllowed;
        const issuer_key = credential.parseIssuerKey(root.spki_der) catch return error.UnsupportedCrlProfile;
        if (isMldsaScheme(issuer_key.scheme)) credential.requireMldsaKeyUsage(root.tbs_der) catch
            return error.CrlSigningNotAllowed;
        try requireCrlSign(root.tbs_der);
        const subject_key_id = try subjectKeyIdentifier(root.tbs_der);

        const parsed = crl.parse(owned_crl) catch return error.UnsupportedCrlProfile;
        if (!std.mem.eql(u8, parsed.issuer_der, root.subject_der)) return error.CrlIssuerMismatch;

        const fields = parseV2FullCrl(parsed.tbs_der) catch |err| switch (err) {
            error.CrlAuthorityMismatch => return error.CrlAuthorityMismatch,
            error.UnsupportedCrlProfile => return error.UnsupportedCrlProfile,
            else => return error.UnsupportedCrlProfile,
        };
        if (!std.mem.eql(u8, fields.authority_key_id, subject_key_id)) return error.CrlAuthorityMismatch;
        if (fields.number < min_number) return error.CrlNumberTooLow;

        try requireSupportedCrlSignature(parsed, root.spki_der);
        crl.verifyParsedCrlSignature(parsed, root.spki_der) catch |err| switch (err) {
            error.BadSignature => return error.BadSignature,
            else => return error.UnsupportedCrlProfile,
        };
        if (!crl.crlIsCurrent(parsed, now)) return error.CrlNotCurrent;
        const next_update = parsed.next_update orelse return error.CrlNotCurrent;

        return .{
            .allocator = allocator,
            .crl_der = owned_crl,
            .parsed = parsed,
            .number = fields.number,
            .this_update = parsed.this_update.epoch_seconds,
            .next_update = next_update.epoch_seconds,
        };
    }

    pub fn deinit(self: *Status) void {
        self.allocator.free(self.crl_der);
        self.* = undefined;
    }

    pub fn checkCurrent(self: *const Status, now: i64) Error!void {
        if (!crl.crlIsCurrent(self.parsed, now)) return error.CrlNotCurrent;
    }

    /// Check a direct leaf against the authenticated CRL at `now`.
    pub fn checkAt(self: *const Status, leaf_der: []const u8, now: i64) Error!void {
        try self.checkCurrent(now);
        const leaf = x509.parse(leaf_der) catch return error.UnsupportedCrlProfile;
        if (!x509_verify.namesEqual(leaf.issuer_der, self.parsed.issuer_der)) return error.CrlIssuerMismatch;
        if (crl.isSerialRevoked(self.parsed, leaf.serial_der)) return error.WithdrawnCredential;
    }
};

const ParsedProfile = struct {
    number: u160,
    authority_key_id: []const u8,
};

fn requireCrlSign(tbs_der: []const u8) Error!void {
    const extension = credential.findCertificateExtension(tbs_der, &oid_key_usage) catch
        return error.CrlSigningNotAllowed;
    const key_usage = extension orelse return error.CrlSigningNotAllowed;
    var top = x509.DerReader.init(key_usage.value);
    const bits = top.readExpected(x509.Tag.bit_string) catch return error.CrlSigningNotAllowed;
    top.expectEmpty() catch return error.CrlSigningNotAllowed;
    if (bits.value.len < 2) return error.CrlSigningNotAllowed;
    if ((bits.value[1] & 0x02) == 0) return error.CrlSigningNotAllowed;
}

fn subjectKeyIdentifier(tbs_der: []const u8) Error![]const u8 {
    const extension = credential.findCertificateExtension(tbs_der, &oid_subject_key_identifier) catch
        return error.CrlAuthorityMismatch;
    const ski_extension = extension orelse return error.CrlAuthorityMismatch;
    if (ski_extension.critical) return error.CrlAuthorityMismatch;
    var top = x509.DerReader.init(ski_extension.value);
    const octets = top.readExpected(x509.Tag.octet_string) catch return error.CrlAuthorityMismatch;
    top.expectEmpty() catch return error.CrlAuthorityMismatch;
    if (octets.value.len == 0) return error.CrlAuthorityMismatch;
    return octets.value;
}

fn requireSupportedCrlSignature(parsed: crl.CertificateRevocationList, issuer_spki_der: []const u8) Error!void {
    const key = credential.parseIssuerKey(issuer_spki_der) catch return error.UnsupportedCrlProfile;
    switch (key.scheme) {
        .ed25519 => {
            if (!std.mem.eql(u8, parsed.signature_algorithm_oid, &oid_ed25519) or
                !std.mem.eql(u8, parsed.signature_algorithm_raw, &ed25519_algorithm_identifier))
                return error.UnsupportedCrlProfile;
        },
        .ecdsa_secp256r1_sha256 => {
            if (!std.mem.eql(u8, parsed.signature_algorithm_oid, &oid_ecdsa_sha256) or
                !std.mem.eql(u8, parsed.signature_algorithm_raw, &ecdsa_sha256_algorithm_identifier))
                return error.UnsupportedCrlProfile;
        },
        .mldsa44, .mldsa65, .mldsa87 => {
            const expected = mldsaSignatureAlgorithmIdentifier(key.scheme);
            if (!std.mem.eql(u8, parsed.signature_algorithm_oid, expected[4..]) or
                !std.mem.eql(u8, parsed.signature_algorithm_raw, &expected))
                return error.UnsupportedCrlProfile;
        },
        else => return error.UnsupportedCrlProfile,
    }
}

fn isMldsaScheme(scheme: onyx_server.proto.tls_signature_scheme.SignatureScheme) bool {
    return scheme == .mldsa44 or scheme == .mldsa65 or scheme == .mldsa87;
}

fn mldsaSignatureAlgorithmIdentifier(
    scheme: onyx_server.proto.tls_signature_scheme.SignatureScheme,
) [13]u8 {
    var raw = [_]u8{ 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x00 };
    raw[12] = switch (scheme) {
        .mldsa44 => 0x11,
        .mldsa65 => 0x12,
        .mldsa87 => 0x13,
        else => unreachable,
    };
    return raw;
}

fn parseV2FullCrl(tbs_der: []const u8) !ParsedProfile {
    var outer = x509.DerReader.init(tbs_der);
    const tbs_seq = try outer.readExpected(x509.Tag.sequence);
    try outer.expectEmpty();
    var tbs = try outer.child(tbs_seq);

    const version = try tbs.readExpected(x509.Tag.integer);
    if (!std.mem.eql(u8, version.value, &.{1})) return error.UnsupportedCrlProfile;
    _ = try tbs.readExpected(x509.Tag.sequence); // signature AlgorithmIdentifier
    _ = try tbs.readExpected(x509.Tag.sequence); // issuer Name
    _ = try tbs.readTlv(); // thisUpdate
    if (tbs.hasRemaining() and isTimeTag(try tbs.peekTag())) _ = try tbs.readTlv(); // nextUpdate

    if (tbs.hasRemaining() and try tbs.peekTag() == x509.Tag.sequence) {
        const revoked = try tbs.readExpected(x509.Tag.sequence);
        var entries = try tbs.child(revoked);
        while (entries.hasRemaining()) {
            const entry_tlv = try entries.readExpected(x509.Tag.sequence);
            var entry = try entries.child(entry_tlv);
            _ = try entry.readExpected(x509.Tag.integer);
            _ = try entry.readTlv(); // revocationDate
            if (entry.hasRemaining()) return error.UnsupportedCrlProfile;
        }
    }

    const extensions = try tbs.readExpected(x509.Tag.context_0_constructed);
    try tbs.expectEmpty();
    var explicit = try tbs.child(extensions);
    const extension_seq = try explicit.readExpected(x509.Tag.sequence);
    try explicit.expectEmpty();
    var extension_reader = try explicit.child(extension_seq);

    var found_number = false;
    var found_authority_key_id = false;
    var number: u160 = 0;
    var authority_key_id: []const u8 = &.{};
    while (extension_reader.hasRemaining()) {
        const extension_tlv = try extension_reader.readExpected(x509.Tag.sequence);
        var extension = try extension_reader.child(extension_tlv);
        const oid = try extension.readExpected(x509.Tag.oid);
        if (extension.hasRemaining() and try extension.peekTag() == x509.Tag.boolean) {
            if (std.mem.eql(u8, oid.value, &oid_authority_key_identifier))
                return error.CrlAuthorityMismatch;
            return error.UnsupportedCrlProfile;
        }
        const value = try extension.readExpected(x509.Tag.octet_string);
        try extension.expectEmpty();

        if (std.mem.eql(u8, oid.value, &oid_crl_number)) {
            if (found_number) return error.UnsupportedCrlProfile;
            found_number = true;
            number = try parseCrlNumber(value.value);
        } else if (std.mem.eql(u8, oid.value, &oid_authority_key_identifier)) {
            if (found_authority_key_id) return error.CrlAuthorityMismatch;
            found_authority_key_id = true;
            authority_key_id = try parseAuthorityKeyIdentifier(value.value);
        } else {
            return error.UnsupportedCrlProfile;
        }
    }
    if (!found_number) return error.UnsupportedCrlProfile;
    if (!found_authority_key_id) return error.CrlAuthorityMismatch;
    return .{ .number = number, .authority_key_id = authority_key_id };
}

fn parseCrlNumber(encoded: []const u8) Error!u160 {
    var top = x509.DerReader.init(encoded);
    const integer = top.readExpected(x509.Tag.integer) catch return error.UnsupportedCrlProfile;
    top.expectEmpty() catch return error.UnsupportedCrlProfile;
    const bytes = integer.value;
    if (bytes.len == 0 or bytes.len > 20) return error.UnsupportedCrlProfile;
    if ((bytes[0] & 0x80) != 0) return error.UnsupportedCrlProfile;
    if (bytes.len > 1 and bytes[0] == 0 and (bytes[1] & 0x80) == 0)
        return error.UnsupportedCrlProfile;

    var value: u160 = 0;
    for (bytes) |byte| {
        if (value > (std.math.maxInt(u160) >> 8)) return error.UnsupportedCrlProfile;
        value = (value << 8) | byte;
    }
    return value;
}

fn parseAuthorityKeyIdentifier(encoded: []const u8) Error![]const u8 {
    var top = x509.DerReader.init(encoded);
    const sequence = top.readExpected(x509.Tag.sequence) catch return error.CrlAuthorityMismatch;
    top.expectEmpty() catch return error.CrlAuthorityMismatch;
    var fields = top.child(sequence) catch return error.CrlAuthorityMismatch;
    const key_id = fields.readTlv() catch return error.CrlAuthorityMismatch;
    if (key_id.tag != 0x80 or key_id.value.len == 0 or fields.hasRemaining())
        return error.CrlAuthorityMismatch;
    return key_id.value;
}

fn isTimeTag(tag: u8) bool {
    return tag == x509.Tag.utc_time or tag == x509.Tag.generalized_time;
}

test "CRL number accepts the full positive 20-octet RFC 5280 range" {
    const max_crl_number = (@as(u160, 1) << 159) - 1;
    var max_u160_der: [22]u8 = undefined;
    max_u160_der[0] = 0x02;
    max_u160_der[1] = 20;
    max_u160_der[2] = 0x7f;
    @memset(max_u160_der[3..], 0xff);
    try std.testing.expectEqual(max_crl_number, try parseCrlNumber(&max_u160_der));

    var sign_padded_20_octets: [22]u8 = @splat(0);
    sign_padded_20_octets[0] = 0x02;
    sign_padded_20_octets[1] = 20;
    sign_padded_20_octets[3] = 0x80;
    sign_padded_20_octets[21] = 0x01;
    try std.testing.expectEqual((@as(u160, 1) << 151) + 1, try parseCrlNumber(&sign_padded_20_octets));
}

test "CRL number rejects negative, noncanonical, oversized and truncated encodings" {
    try std.testing.expectError(error.UnsupportedCrlProfile, parseCrlNumber(&.{ 0x02, 0x01, 0x80 }));
    try std.testing.expectError(error.UnsupportedCrlProfile, parseCrlNumber(&.{ 0x02, 0x02, 0x00, 0x01 }));
    var too_long: [23]u8 = @splat(0x01);
    too_long[0] = 0x02;
    too_long[1] = 0x15;
    try std.testing.expectError(error.UnsupportedCrlProfile, parseCrlNumber(&too_long));
    try std.testing.expectError(error.UnsupportedCrlProfile, parseCrlNumber(&.{ 0x02, 0x02, 0x01 }));
}

test "authority key identifier permits only a nonempty keyIdentifier" {
    try std.testing.expectEqualSlices(u8, "ski", try parseAuthorityKeyIdentifier(&.{ 0x30, 0x05, 0x80, 0x03, 's', 'k', 'i' }));
    try std.testing.expectError(error.CrlAuthorityMismatch, parseAuthorityKeyIdentifier(&.{ 0x30, 0x03, 0x81, 0x01, 0x00 }));
    try std.testing.expectError(error.CrlAuthorityMismatch, parseAuthorityKeyIdentifier(&.{ 0x30, 0x00 }));
}
