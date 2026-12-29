// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Generic RFC 5280 X.509 v3 certificate DER builder.
//!
//! Pure, zero-heap-allocation encoder accepting pre-encoded signature
//! `AlgorithmIdentifier` and `SubjectPublicKeyInfo` DER sequences so both
//! classical (ECDSA P-256, Ed25519) and post-quantum (ML-DSA-44/65/87)
//! self-signed certificates share one strict code path.

const std = @import("std");
const der_oid = @import("der_oid.zig");
const asn1_bitstring = @import("asn1_bitstring.zig");
const asn1_time = @import("asn1_time.zig");

comptime {
    if (@bitSizeOf(usize) != 64) @compileError("x509_cert requires a 64-bit target");
}

pub const Params = struct {
    /// Raw big-endian positive serial octets (1..20 bytes).
    serial_number: []const u8,
    /// Subject and issuer commonName (1..255 non-control UTF-8 bytes).
    common_name: []const u8,
    /// SubjectAltName dNSName entries. Must be non-empty unless `is_ca` is true.
    dns_names: []const []const u8 = &.{},
    /// Validity start (Unix epoch seconds).
    not_before_unix: i64,
    /// Validity end (Unix epoch seconds; must be strictly greater than `not_before_unix`).
    not_after_unix: i64,
    /// Validated DER SEQUENCE for the signature AlgorithmIdentifier.
    sig_alg_der: []const u8,
    /// Validated DER SEQUENCE for the SubjectPublicKeyInfo.
    spki_der: []const u8,
    /// When true, emit BasicConstraints cA=TRUE and keyCertSign|cRLSign KeyUsage,
    /// and omit serverAuth EKU.
    is_ca: bool = false,
};

pub const Error = error{
    NoSpaceLeft,
    LengthTooLarge,
    InvalidSerial,
    SerialTooLarge,
    InvalidCommonName,
    CommonNameTooLong,
    InvalidDnsName,
    DnsNameTooLong,
    InvalidValidity,
    InvalidTime,
    InvalidSignatureAlgorithm,
    InvalidSubjectPublicKeyInfo,
    InvalidTbsCertificate,
    InvalidSignature,
    InvalidDer,
};

const tag_boolean: u8 = 0x01;
const tag_integer: u8 = 0x02;
const tag_octet_string: u8 = 0x04;
const tag_oid: u8 = 0x06;
const tag_utf8_string: u8 = 0x0c;
const tag_sequence: u8 = 0x30;
const tag_set: u8 = 0x31;
const tag_context_0_constructed: u8 = 0xa0;
const tag_context_3_constructed: u8 = 0xa3;
const tag_dns_name: u8 = 0x82;

const max_serial_len = 20;
const max_common_name_len = 255;
const max_dns_name_len = 253;

const oid_basic_constraints = [_]u8{ 0x55, 0x1d, 0x13 }; // 2.5.29.19
const oid_key_usage = [_]u8{ 0x55, 0x1d, 0x0f }; // 2.5.29.15
const oid_ext_key_usage = [_]u8{ 0x55, 0x1d, 0x25 }; // 2.5.29.37
const oid_subject_alt_name = [_]u8{ 0x55, 0x1d, 0x11 }; // 2.5.29.17
const oid_eku_server_auth = [_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 }; // 1.3.6.1.5.5.7.3.1

const basic_constraints_ca = [_]u8{ 0x30, 0x03, tag_boolean, 0x01, 0xff };
const basic_constraints_ee = [_]u8{ 0x30, 0x00 };
const der_true = [_]u8{0xff};

const SerialView = struct {
    needs_zero_prefix: bool,
    bytes: []const u8,

    fn contentLen(self: SerialView) usize {
        return self.bytes.len + @intFromBool(self.needs_zero_prefix);
    }
};

/// Build an RFC 5280 v3 self-signed `TBSCertificate` DER sequence into `out`.
pub fn tbsCertificate(out: []u8, params: Params) Error![]const u8 {
    const serial = try validateParams(params);

    var not_before_buf: [asn1_time.generalized_der_len]u8 = undefined;
    var not_after_buf: [asn1_time.generalized_der_len]u8 = undefined;
    const not_before = asn1_time.chooseValidityTime(&not_before_buf, params.not_before_unix) catch return error.InvalidTime;
    const not_after = asn1_time.chooseValidityTime(&not_after_buf, params.not_after_unix) catch return error.InvalidTime;

    const version_tlv_len = try tlvLen(try tlvLen(1)); // [0] { INTEGER 2 }
    const serial_tlv_len = try tlvLen(serial.contentLen());
    const name_tlv_len = try nameLen(params.common_name);
    const validity_body_len = try addLen(not_before.derTlv().len, not_after.derTlv().len);
    const validity_tlv_len = try tlvLen(validity_body_len);

    var ku_buf: [8]u8 = undefined;
    const ku_value = try encodeKeyUsage(&ku_buf, params.is_ca);
    const bc_value: []const u8 = if (params.is_ca) &basic_constraints_ca else &basic_constraints_ee;

    var exts_body_len: usize = 0;
    exts_body_len = try addLen(exts_body_len, try extensionLen(&oid_basic_constraints, true, bc_value.len));
    exts_body_len = try addLen(exts_body_len, try extensionLen(&oid_key_usage, true, ku_value.len));

    const eku_value_len = try tlvLen(try tlvLen(oid_eku_server_auth.len));
    if (!params.is_ca) {
        exts_body_len = try addLen(exts_body_len, try extensionLen(&oid_ext_key_usage, false, eku_value_len));
    }
    var san_value_len: usize = 0;
    if (params.dns_names.len > 0) {
        san_value_len = try generalNamesLen(params.dns_names);
        exts_body_len = try addLen(exts_body_len, try extensionLen(&oid_subject_alt_name, false, san_value_len));
    }

    const exts_seq_len = try tlvLen(exts_body_len);
    const exts_tlv_len = try tlvLen(exts_seq_len);

    const tbs_body_len = try sumLens(&.{
        version_tlv_len,
        serial_tlv_len,
        params.sig_alg_der.len,
        name_tlv_len, // issuer
        validity_tlv_len,
        name_tlv_len, // subject
        params.spki_der.len,
        exts_tlv_len,
    });

    var writer = DerWriter.init(out);
    try writer.header(tag_sequence, tbs_body_len);

    // [0] EXPLICIT Version ::= INTEGER { v3(2) }
    try writer.header(tag_context_0_constructed, try tlvLen(1));
    try writer.tlv(tag_integer, &.{2});

    // serialNumber
    try writer.header(tag_integer, serial.contentLen());
    if (serial.needs_zero_prefix) try writer.write(&.{0x00});
    try writer.write(serial.bytes);

    // signature
    try writer.write(params.sig_alg_der);

    // issuer
    try writeName(&writer, params.common_name);

    // validity
    try writer.header(tag_sequence, validity_body_len);
    try writer.write(not_before.derTlv());
    try writer.write(not_after.derTlv());

    // subject
    try writeName(&writer, params.common_name);

    // subjectPublicKeyInfo
    try writer.write(params.spki_der);

    // [3] EXPLICIT Extensions
    try writer.header(tag_context_3_constructed, exts_seq_len);
    try writer.header(tag_sequence, exts_body_len);

    try writeExtension(&writer, &oid_basic_constraints, true, bc_value);
    try writeExtension(&writer, &oid_key_usage, true, ku_value);

    if (!params.is_ca) {
        const oid_tlv_len = try tlvLen(oid_eku_server_auth.len);
        const ext_body_len = try sumLens(&.{ try tlvLen(oid_ext_key_usage.len), try tlvLen(eku_value_len) });
        try writer.header(tag_sequence, ext_body_len);
        try writer.tlv(tag_oid, &oid_ext_key_usage);
        try writer.header(tag_octet_string, eku_value_len);
        try writer.header(tag_sequence, oid_tlv_len);
        try writer.tlv(tag_oid, &oid_eku_server_auth);
    }

    if (params.dns_names.len > 0) {
        const ext_body_len = try sumLens(&.{ try tlvLen(oid_subject_alt_name.len), try tlvLen(san_value_len) });
        try writer.header(tag_sequence, ext_body_len);
        try writer.tlv(tag_oid, &oid_subject_alt_name);
        try writer.header(tag_octet_string, san_value_len);
        try writeGeneralNames(&writer, params.dns_names);
    }

    return writer.bytes();
}

/// Assemble the signed X.509 `Certificate`:
/// `SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }`.
pub fn assemble(out: []u8, tbs_der: []const u8, sig_alg_der: []const u8, signature: []const u8) Error![]const u8 {
    try validateDerSequence(tbs_der, error.InvalidTbsCertificate);
    try validateDerSequence(sig_alg_der, error.InvalidSignatureAlgorithm);
    if (signature.len == 0) return error.InvalidSignature;

    const bit_string_len = asn1_bitstring.encodedLen(signature.len) catch |err| switch (err) {
        error.InvalidBitString => return error.InvalidSignature,
        error.LengthTooLarge => return error.LengthTooLarge,
        error.NoSpaceLeft => return error.NoSpaceLeft,
    };
    const body_len = try sumLens(&.{ tbs_der.len, sig_alg_der.len, bit_string_len });

    var writer = DerWriter.init(out);
    try writer.header(tag_sequence, body_len);
    try writer.write(tbs_der);
    try writer.write(sig_alg_der);
    const bit_string = asn1_bitstring.encodeBytes(writer.remaining(), signature) catch |err| switch (err) {
        error.InvalidBitString => return error.InvalidSignature,
        error.LengthTooLarge => return error.LengthTooLarge,
        error.NoSpaceLeft => return error.NoSpaceLeft,
    };
    writer.advance(bit_string.len);
    return writer.bytes();
}

fn encodeKeyUsage(out: *[8]u8, is_ca: bool) Error![]const u8 {
    if (is_ca) {
        // digitalSignature (0) | keyCertSign (5) | cRLSign (6) => 0x86, 1 unused bit.
        return asn1_bitstring.encode(out, &.{0x86}, 1) catch return error.NoSpaceLeft;
    }
    // digitalSignature (0) => 0x80, 7 unused bits.
    return asn1_bitstring.encode(out, &.{0x80}, 7) catch return error.NoSpaceLeft;
}

fn validateParams(params: Params) Error!SerialView {
    if (params.serial_number.len == 0) return error.InvalidSerial;
    if (params.serial_number.len > max_serial_len) return error.SerialTooLarge;
    var start: usize = 0;
    while (start + 1 < params.serial_number.len and params.serial_number[start] == 0) : (start += 1) {}
    const trimmed = params.serial_number[start..];
    var all_zero = true;
    for (trimmed) |b| {
        if (b != 0) {
            all_zero = false;
            break;
        }
    }
    if (all_zero) return error.InvalidSerial;

    if (params.common_name.len == 0) return error.InvalidCommonName;
    if (params.common_name.len > max_common_name_len) return error.CommonNameTooLong;
    for (params.common_name) |b| {
        if (b < 0x20 or b == 0x7f) return error.InvalidCommonName;
    }

    if (!params.is_ca and params.dns_names.len == 0) return error.InvalidDnsName;
    for (params.dns_names) |name| {
        if (name.len == 0) return error.InvalidDnsName;
        if (name.len > max_dns_name_len) return error.DnsNameTooLong;
        for (name) |b| {
            if (b <= 0x20 or b >= 0x7f) return error.InvalidDnsName;
        }
    }

    if (params.not_after_unix <= params.not_before_unix) return error.InvalidValidity;
    try validateDerSequence(params.sig_alg_der, error.InvalidSignatureAlgorithm);
    try validateDerSequence(params.spki_der, error.InvalidSubjectPublicKeyInfo);

    return .{
        .needs_zero_prefix = (trimmed[0] & 0x80) != 0,
        .bytes = trimmed,
    };
}

fn nameLen(common_name: []const u8) Error!usize {
    const attr_value_len = try sumLens(&.{ try tlvLen(der_oid.common_name.len), try tlvLen(common_name.len) });
    return tlvLen(try tlvLen(try tlvLen(attr_value_len)));
}

fn extensionLen(oid: []const u8, critical: bool, value_len: usize) Error!usize {
    var body_len = try tlvLen(oid.len);
    if (critical) body_len = try addLen(body_len, try tlvLen(1));
    body_len = try addLen(body_len, try tlvLen(value_len));
    return tlvLen(body_len);
}

fn generalNamesLen(dns_names: []const []const u8) Error!usize {
    var content_len: usize = 0;
    for (dns_names) |name| {
        content_len = try addLen(content_len, try tlvLen(name.len));
    }
    return tlvLen(content_len);
}

fn writeName(writer: *DerWriter, common_name: []const u8) Error!void {
    const attr_value_len = try sumLens(&.{ try tlvLen(der_oid.common_name.len), try tlvLen(common_name.len) });
    try writer.header(tag_sequence, try tlvLen(try tlvLen(attr_value_len)));
    try writer.header(tag_set, try tlvLen(attr_value_len));
    try writer.header(tag_sequence, attr_value_len);
    try writer.tlv(tag_oid, &der_oid.common_name);
    try writer.tlv(tag_utf8_string, common_name);
}

fn writeExtension(writer: *DerWriter, oid: []const u8, critical: bool, value: []const u8) Error!void {
    var body_len = try tlvLen(oid.len);
    if (critical) body_len = try addLen(body_len, try tlvLen(1));
    body_len = try addLen(body_len, try tlvLen(value.len));
    try writer.header(tag_sequence, body_len);
    try writer.tlv(tag_oid, oid);
    if (critical) try writer.tlv(tag_boolean, &der_true);
    try writer.tlv(tag_octet_string, value);
}

fn writeGeneralNames(writer: *DerWriter, dns_names: []const []const u8) Error!void {
    var content_len: usize = 0;
    for (dns_names) |name| {
        content_len = try addLen(content_len, try tlvLen(name.len));
    }
    try writer.header(tag_sequence, content_len);
    for (dns_names) |name| {
        try writer.tlv(tag_dns_name, name);
    }
}

fn validateDerSequence(input: []const u8, err: Error) Error!void {
    var cursor: usize = 0;
    const tlv = readTlv(input, &cursor) catch return err;
    if (tlv.tag != tag_sequence or cursor != input.len) return err;
}

fn sumLens(parts: []const usize) Error!usize {
    var total: usize = 0;
    for (parts) |part| total = try addLen(total, part);
    return total;
}

fn addLen(a: usize, b: usize) Error!usize {
    return std.math.add(usize, a, b) catch error.LengthTooLarge;
}

fn tlvLen(value_len: usize) Error!usize {
    return addLen(try addLen(1, lengthFieldLen(value_len)), value_len);
}

fn lengthFieldLen(len: usize) usize {
    if (len < 0x80) return 1;
    var octets: usize = 0;
    var n = len;
    while (n != 0) : (n >>= 8) octets += 1;
    return 1 + octets;
}

const DerWriter = struct {
    buf: []u8,
    pos: usize = 0,

    fn init(buf: []u8) DerWriter {
        return .{ .buf = buf };
    }

    fn bytes(self: *const DerWriter) []const u8 {
        return self.buf[0..self.pos];
    }

    fn remaining(self: *DerWriter) []u8 {
        return self.buf[self.pos..];
    }

    fn advance(self: *DerWriter, len: usize) void {
        self.pos += len;
    }

    fn write(self: *DerWriter, input: []const u8) Error!void {
        if (input.len > self.buf.len - self.pos) return error.NoSpaceLeft;
        @memcpy(self.buf[self.pos .. self.pos + input.len], input);
        self.pos += input.len;
    }

    fn tlv(self: *DerWriter, tag: u8, value: []const u8) Error!void {
        try self.header(tag, value.len);
        try self.write(value);
    }

    fn header(self: *DerWriter, tag: u8, len: usize) Error!void {
        if (self.buf.len - self.pos < 1) return error.NoSpaceLeft;
        self.buf[self.pos] = tag;
        self.pos += 1;
        try self.length(len);
    }

    fn length(self: *DerWriter, len: usize) Error!void {
        if (len < 0x80) {
            if (self.buf.len - self.pos < 1) return error.NoSpaceLeft;
            self.buf[self.pos] = @intCast(len);
            self.pos += 1;
            return;
        }
        var tmp: [@sizeOf(usize)]u8 = undefined;
        var n = len;
        var count: usize = 0;
        while (n != 0) : (n >>= 8) {
            tmp[tmp.len - 1 - count] = @intCast(n & 0xff);
            count += 1;
        }
        if (self.buf.len - self.pos < 1 + count) return error.NoSpaceLeft;
        self.buf[self.pos] = 0x80 | @as(u8, @intCast(count));
        self.pos += 1;
        try self.write(tmp[tmp.len - count ..]);
    }
};

const Tlv = struct {
    tag: u8,
    value: []const u8,
};

fn readTlv(input: []const u8, cursor: *usize) Error!Tlv {
    if (input.len - cursor.* < 2) return error.InvalidDer;
    const tag = input[cursor.*];
    cursor.* += 1;
    const len = try readLength(input, cursor);
    if (len > input.len - cursor.*) return error.InvalidDer;
    cursor.* += len;
    return .{ .tag = tag, .value = input[cursor.* - len .. cursor.*] };
}

fn readLength(input: []const u8, cursor: *usize) Error!usize {
    if (cursor.* >= input.len) return error.InvalidDer;
    const first = input[cursor.*];
    cursor.* += 1;
    if (first & 0x80 == 0) return first;
    const count = first & 0x7f;
    if (count == 0 or count > @sizeOf(usize)) return error.InvalidDer;
    if (count > input.len - cursor.*) return error.InvalidDer;
    if (input[cursor.*] == 0) return error.InvalidDer;
    var len: usize = 0;
    for (0..count) |_| {
        len = (len << 8) | input[cursor.*];
        cursor.* += 1;
    }
    if (len < 0x80) return error.InvalidDer;
    return len;
}

// ===========================================================================
// Tests
// ===========================================================================

const testing = std.testing;

const test_ed25519_alg = [_]u8{ 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70 };
const test_ed25519_spki = [_]u8{
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3,
    0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
    0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
};

test "x509_cert encodes UTCTime, GeneralizedTime, minimal positive serial, and leaf/CA extensions" {
    // UTCTime (2026) -> GeneralizedTime (2055) boundary + high-bit serial prefix.
    var tbs_buf: [1024]u8 = undefined;
    var cert_buf: [1536]u8 = undefined;
    const not_before: i64 = 1_767_225_600; // 2026-01-01T00:00:00Z (UTCTime)
    const not_after: i64 = 2_682_374_400; // 2055-01-01T00:00:00Z (GeneralizedTime)

    const tbs_leaf = try tbsCertificate(&tbs_buf, .{
        .serial_number = &.{ 0x00, 0x00, 0x8f, 0x12 },
        .common_name = "leaf.onyx.test",
        .dns_names = &.{ "leaf.onyx.test", "alt.onyx.test" },
        .not_before_unix = not_before,
        .not_after_unix = not_after,
        .sig_alg_der = &test_ed25519_alg,
        .spki_der = &test_ed25519_spki,
        .is_ca = false,
    });
    try testing.expect(std.mem.indexOf(u8, tbs_leaf, &.{ 0x02, 0x03, 0x00, 0x8f, 0x12 }) != null);
    try testing.expect(std.mem.indexOf(u8, tbs_leaf, "260101000000Z") != null);
    try testing.expect(std.mem.indexOf(u8, tbs_leaf, "20550101000000Z") != null);
    try testing.expect(std.mem.indexOf(u8, tbs_leaf, &basic_constraints_ee) != null);
    try testing.expect(std.mem.indexOf(u8, tbs_leaf, &.{ 0x03, 0x02, 0x07, 0x80 }) != null);
    try testing.expect(std.mem.indexOf(u8, tbs_leaf, &oid_eku_server_auth) != null);

    const sig: [64]u8 = @splat(0x42);
    const cert = try assemble(&cert_buf, tbs_leaf, &test_ed25519_alg, &sig);
    try testing.expectEqual(@as(u8, tag_sequence), cert[0]);

    // CA cert allows empty dns_names and emits basicConstraints cA=TRUE + keyCertSign|cRLSign.
    const tbs_ca = try tbsCertificate(&tbs_buf, .{
        .serial_number = &.{0x01},
        .common_name = "Onyx Root CA",
        .dns_names = &.{},
        .not_before_unix = not_before,
        .not_after_unix = not_before + 365 * 86_400,
        .sig_alg_der = &test_ed25519_alg,
        .spki_der = &test_ed25519_spki,
        .is_ca = true,
    });
    try testing.expect(std.mem.indexOf(u8, tbs_ca, &basic_constraints_ca) != null);
    try testing.expect(std.mem.indexOf(u8, tbs_ca, &.{ 0x03, 0x02, 0x01, 0x86 }) != null);
    try testing.expect(std.mem.indexOf(u8, tbs_ca, &oid_eku_server_auth) == null);
    try testing.expect(std.mem.indexOf(u8, tbs_ca, &oid_subject_alt_name) == null);
}

test "x509_cert rejects invalid parameters and small buffers fail closed" {
    var tbs_buf: [1024]u8 = undefined;
    var tiny_buf: [16]u8 = undefined;
    const base = Params{
        .serial_number = &.{0x01},
        .common_name = "ok.test",
        .dns_names = &.{"ok.test"},
        .not_before_unix = 1_767_225_600,
        .not_after_unix = 1_767_312_000,
        .sig_alg_der = &test_ed25519_alg,
        .spki_der = &test_ed25519_spki,
    };

    var p = base;
    p.not_after_unix = p.not_before_unix;
    try testing.expectError(error.InvalidValidity, tbsCertificate(&tbs_buf, p));

    p = base;
    p.serial_number = &.{ 0x00, 0x00 };
    try testing.expectError(error.InvalidSerial, tbsCertificate(&tbs_buf, p));

    p = base;
    p.common_name = "";
    try testing.expectError(error.InvalidCommonName, tbsCertificate(&tbs_buf, p));

    p = base;
    p.dns_names = &.{"bad space.test"};
    try testing.expectError(error.InvalidDnsName, tbsCertificate(&tbs_buf, p));

    p = base;
    p.dns_names = &.{};
    p.is_ca = false;
    try testing.expectError(error.InvalidDnsName, tbsCertificate(&tbs_buf, p));

    try testing.expectError(error.NoSpaceLeft, tbsCertificate(&tiny_buf, base));
}
