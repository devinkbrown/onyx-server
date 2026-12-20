// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Isolated seed-only ML-DSA / server Ed25519 TLS credential validation and
//! CertificateVerify.
//!
//! This fixture-facing provider owns its DNS name, leaf DER, and private seed.
//! It accepts only canonical seed-only RFC 9881 ML-DSA or RFC 8410 Ed25519
//! PrivateKeyInfo (Ed25519 is server-only) and never exposes a generic signing
//! operation.

const std = @import("std");
const onyx_server = @import("onyx_server");

const x509 = onyx_server.crypto.x509;
const x509_verify = onyx_server.crypto.x509_verify;
const tls_mldsa = onyx_server.crypto.tls_mldsa;
const SignatureScheme = onyx_server.proto.tls_signature_scheme.SignatureScheme;
const Allocator = std.mem.Allocator;
const Seed = onyx_server.crypto.secret.Secret(32);

const private_key_info_len = 54;
const private_key_info_prefix_len = 22;
const ed25519_private_key_info_len = 48;
const ed25519_private_key_info_prefix_len = 16;
const ed25519_spki_len = 44;
const ed25519_spki_prefix_len = 12;
const max_cv_input_len = 64 + "TLS 1.3, server CertificateVerify".len + 1 + 48;

pub const Role = enum {
    server,
    client,

    fn context(self: Role) []const u8 {
        return switch (self) {
            .server => "TLS 1.3, server CertificateVerify",
            .client => "TLS 1.3, client CertificateVerify",
        };
    }

    fn ekuOid(self: Role) []const u8 {
        return switch (self) {
            .server => &eku_server_auth_oid,
            .client => &eku_client_auth_oid,
        };
    }
};

pub const Digest = union(enum) {
    sha256: [32]u8,
    sha384: [48]u8,
};

pub const Identity = struct {
    role: Role,
    dns: []const u8,
    scheme: SignatureScheme,
};

const eku_extension_oid = [_]u8{ 0x55, 0x1D, 0x25 };
const san_extension_oid = [_]u8{ 0x55, 0x1D, 0x11 };
const key_usage_extension_oid = [_]u8{ 0x55, 0x1D, 0x0F };
/// Borrowed issuer public-key material decoded through the narrow ML-DSA
/// adapter first, then the existing classical X.509 key decoder.
pub const IssuerKey = struct {
    scheme: SignatureScheme,
    bytes: []const u8,
};

/// Decode the issuer SPKI without copying key material. A structurally invalid
/// ML-DSA SPKI is final; only an unsupported ML-DSA OID falls back to the
/// classical X.509 decoder. RSA issuers are outside this credential profile.
pub fn parseIssuerKey(spki_der: []const u8) !IssuerKey {
    const mldsa_key = tls_mldsa.parseSpki(spki_der) catch |err| switch (err) {
        error.UnsupportedKey => null,
        else => return err,
    };
    if (mldsa_key) |key| return .{ .scheme = key.scheme, .bytes = key.bytes };

    const key = try x509.extractPublicKey(spki_der);
    return switch (key) {
        .ed25519 => |bytes| .{ .scheme = .ed25519, .bytes = bytes },
        .ecdsa_p256 => |bytes| .{ .scheme = .ecdsa_secp256r1_sha256, .bytes = bytes },
        .rsa => error.UnsupportedIssuerKey,
    };
}
const eku_server_auth_oid = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 };
const eku_client_auth_oid = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };

/// A single-use credential. Initialize a zero-valued instance (`var c: Credential = .{}`),
/// then call `deinit` once after successful initialization.
pub const Credential = struct {
    identity: Identity = undefined,
    /// Owned leaf certificate DER.
    leaf_der: []const u8 = &.{},
    fingerprint: [32]u8 = @splat(0),

    allocator: ?Allocator = null,
    owned_dns: []u8 = &.{},
    owned_leaf_der: []u8 = &.{},
    seed: Seed = Seed.init(@splat(0)),
    valid_from: i64 = 0,
    valid_until: i64 = 0,
    initialized: bool = false,

    /// Validate a direct leaf-to-anchor chain and consume a seed-only PKCS#8
    /// value. `key_info` is wiped on every outcome. On failure, this credential
    /// releases any partial allocations and returns to its empty state.
    pub fn init(
        self: *Credential,
        allocator: Allocator,
        identity: Identity,
        anchor_der: []const u8,
        leaf_der: []const u8,
        key_info: []u8,
        now: i64,
    ) !void {
        defer std.crypto.secureZero(u8, key_info);
        if (self.initialized or self.allocator != null or self.owned_dns.len != 0 or self.owned_leaf_der.len != 0)
            return error.AlreadyInitialized;
        errdefer self.deinit();

        if (!validDnsName(identity.dns)) return error.InvalidDnsName;
        if (!isSupportedSchemeForRole(identity.role, identity.scheme)) return error.UnsupportedScheme;
        if (anchor_der.len > x509.MaxDerLen or leaf_der.len > x509.MaxDerLen)
            return error.CertificateTooLarge;

        self.allocator = allocator;
        self.owned_dns = try allocator.dupe(u8, identity.dns);
        self.identity = identity;
        self.identity.dns = self.owned_dns;
        self.owned_leaf_der = try allocator.dupe(u8, leaf_der);
        self.leaf_der = self.owned_leaf_der;

        const leaf = try x509.parse(self.leaf_der);
        const anchor = try x509.parse(anchor_der);
        const issuer_key = parseIssuerKey(anchor.spki_der) catch |err| switch (err) {
            error.UnsupportedIssuerKey => return error.UnsupportedRootKey,
            else => return err,
        };
        try validateRoot(anchor, issuer_key.scheme);
        try validateLeaf(leaf, self.identity);

        try x509_verify.verifySimpleChainAt(&.{ self.leaf_der, anchor_der }, now);
        try x509_verify.enforceExternalAnchorFor(&.{self.leaf_der}, anchor_der, self.identity.dns);

        switch (self.identity.scheme) {
            .ed25519 => {
                if (self.identity.role != .server) return error.UnsupportedScheme;
                const leaf_key = try parseCanonicalEd25519Spki(leaf.spki_der);
                try parseEd25519SeedOnlyKey(key_info, &self.seed);
                try verifyEd25519SeedMatchesLeaf(&self.seed, leaf_key);
            },
            else => {
                const leaf_key = try tls_mldsa.parseSpki(leaf.spki_der);
                if (leaf_key.scheme != self.identity.scheme) return error.LeafKeySchemeMismatch;
                try parseSeedOnlyKey(key_info, self.identity.scheme, &self.seed);
                try verifySeedMatchesLeaf(self.identity.scheme, &self.seed, leaf_key);
            },
        }

        self.fingerprint = leaf.certSha256();
        self.valid_from = @max(leaf.not_before.epoch_seconds, anchor.not_before.epoch_seconds);
        self.valid_until = @min(leaf.not_after.epoch_seconds, anchor.not_after.epoch_seconds);
        if (self.valid_from > self.valid_until) return error.InvalidCertificateValidity;
        if (now < self.valid_from) return error.NotYetValid;
        if (now > self.valid_until) return error.Expired;
        self.initialized = true;
    }

    /// Check the validity intersection of the stored leaf and direct anchor.
    pub fn checkAt(self: *const Credential, now: i64) !void {
        if (!self.initialized) return error.UninitializedCredential;
        if (now < self.valid_from) return error.NotYetValid;
        if (now > self.valid_until) return error.Expired;
    }

    /// Sign a TLS 1.3 CertificateVerify input for the credential's fixed role.
    /// The raw signature is copied only after native verification succeeds.
    pub fn signCertificateVerify(self: *const Credential, digest: Digest, now: i64, out: []u8) !usize {
        try self.checkAt(now);

        var cv_buf: [max_cv_input_len]u8 = undefined;
        const cv_input = certificateVerifyInput(&cv_buf, self.identity.role, digest);
        const leaf = try x509.parse(self.leaf_der);

        switch (self.identity.scheme) {
            .ed25519 => {
                if (self.identity.role != .server) return error.UnsupportedScheme;
                const leaf_key = try parseCanonicalEd25519Spki(leaf.spki_der);
                return signEd25519Verified(&self.seed, leaf_key, cv_input, out);
            },
            else => {},
        }

        const leaf_key = try tls_mldsa.parseSpki(leaf.spki_der);
        if (leaf_key.scheme != self.identity.scheme) return error.LeafKeySchemeMismatch;
        return switch (self.identity.scheme) {
            .mldsa44 => signVerified(std.crypto.sign.mldsa.MLDSA44, .mldsa44, &self.seed, leaf_key, cv_input, out),
            .mldsa65 => signVerified(std.crypto.sign.mldsa.MLDSA65, .mldsa65, &self.seed, leaf_key, cv_input, out),
            .mldsa87 => signVerified(std.crypto.sign.mldsa.MLDSA87, .mldsa87, &self.seed, leaf_key, cv_input, out),
            else => error.UnsupportedScheme,
        };
    }

    pub fn deinit(self: *Credential) void {
        if (self.allocator) |allocator| {
            if (self.owned_dns.len != 0) allocator.free(self.owned_dns);
            if (self.owned_leaf_der.len != 0) allocator.free(self.owned_leaf_der);
        }
        self.seed.wipe();
        self.* = .{};
    }
};

fn isMldsaScheme(scheme: SignatureScheme) bool {
    return switch (scheme) {
        .mldsa44, .mldsa65, .mldsa87 => true,
        else => false,
    };
}

fn isSupportedSchemeForRole(role: Role, scheme: SignatureScheme) bool {
    return isMldsaScheme(scheme) or (role == .server and scheme == .ed25519);
}

pub fn validDnsName(name: []const u8) bool {
    if (name.len == 0 or name.len > 253) return false;
    if (x509.IpAddress.parseLiteral(name) != null) return false;

    var label_len: usize = 0;
    var previous_hyphen = false;
    var labels: usize = 0;
    for (name) |byte| {
        if (byte == '.') {
            if (label_len == 0 or previous_hyphen) return false;
            labels += 1;
            label_len = 0;
            previous_hyphen = false;
            continue;
        }
        if (label_len >= 63) return false;
        const is_alpha = (byte >= 'a' and byte <= 'z') or (byte >= 'A' and byte <= 'Z');
        const is_digit = byte >= '0' and byte <= '9';
        if (!is_alpha and !is_digit and byte != '-') return false;
        if (label_len == 0 and byte == '-') return false;
        previous_hyphen = byte == '-';
        label_len += 1;
    }
    if (label_len == 0 or previous_hyphen) return false;
    labels += 1;
    return labels >= 2 or std.ascii.eqlIgnoreCase(name, "localhost");
}

fn parseSeedOnlyKey(key_info: []const u8, scheme: SignatureScheme, seed: *Seed) !void {
    if (key_info.len != private_key_info_len) return error.InvalidPrivateKeyInfo;
    const expected_prefix = privateKeyInfoPrefix(scheme);
    if (!std.mem.eql(u8, key_info[0..private_key_info_prefix_len], &expected_prefix))
        return error.InvalidPrivateKeyInfo;
    @memcpy(&seed.value, key_info[private_key_info_prefix_len..private_key_info_len]);
}

fn parseEd25519SeedOnlyKey(key_info: []const u8, seed: *Seed) !void {
    const expected_prefix = ed25519PrivateKeyInfoPrefix();
    if (key_info.len != ed25519_private_key_info_len or
        !std.mem.eql(u8, key_info[0..ed25519_private_key_info_prefix_len], &expected_prefix))
        return error.InvalidPrivateKeyInfo;
    @memcpy(&seed.value, key_info[ed25519_private_key_info_prefix_len..ed25519_private_key_info_len]);
}

fn ed25519PrivateKeyInfoPrefix() [ed25519_private_key_info_prefix_len]u8 {
    return .{
        0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
        0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    };
}

fn parseCanonicalEd25519Spki(spki_der: []const u8) ![]const u8 {
    const expected_prefix = ed25519SpkiPrefix();
    if (spki_der.len != ed25519_spki_len or
        !std.mem.eql(u8, spki_der[0..ed25519_spki_prefix_len], &expected_prefix))
        return error.InvalidEd25519SubjectPublicKeyInfo;
    const key = try x509.extractPublicKey(spki_der);
    return switch (key) {
        .ed25519 => |raw| raw,
        else => error.InvalidEd25519SubjectPublicKeyInfo,
    };
}

fn ed25519SpkiPrefix() [ed25519_spki_prefix_len]u8 {
    return .{
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03,
        0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
    };
}

fn privateKeyInfoPrefix(scheme: SignatureScheme) [private_key_info_prefix_len]u8 {
    const oid_tail: u8 = switch (scheme) {
        .mldsa44 => 0x11,
        .mldsa65 => 0x12,
        .mldsa87 => 0x13,
        else => unreachable,
    };
    return .{
        0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0B,     0x06, 0x09, 0x60, 0x86,
        0x48, 0x01, 0x65, 0x03, 0x04, 0x03, oid_tail, 0x04, 0x22, 0x80, 0x20,
    };
}

fn validateRoot(root: x509.Certificate, issuer_scheme: SignatureScheme) !void {
    if (!root.basic_constraints_ca) return error.InvalidTrustAnchor;
    if (!root.key_usage_present or !root.key_usage_cert_sign) return error.InvalidTrustAnchor;
    if (root.eku_present) return error.InvalidTrustAnchor;
    if (isMldsaScheme(issuer_scheme)) requireMldsaKeyUsage(root.tbs_der) catch
        return error.InvalidTrustAnchor;
}

fn validateLeaf(leaf: x509.Certificate, identity: Identity) !void {
    if (leaf.basic_constraints_ca) return error.InvalidLeafCertificate;
    if (!leaf.key_usage_present or !leaf.key_usage_digital_signature or leaf.key_usage_cert_sign)
        return error.InvalidLeafCertificate;
    if (leaf.san_dns_count != 1 or leaf.san_ip_count != 0) return error.InvalidLeafCertificate;
    if (!std.mem.eql(u8, leaf.san_dns[0], identity.dns)) return error.InvalidLeafCertificate;
    if (isMldsaScheme(identity.scheme)) requireMldsaKeyUsage(leaf.tbs_der) catch
        return error.InvalidLeafCertificate;
    try requireExactLeafSan(leaf.tbs_der, identity.dns);
    try requireExactLeafEku(leaf.tbs_der, identity.role.ekuOid());
}

/// Enforce the RFC 9881 KeyUsage subset for an ML-DSA subject public key. An
/// absent extension is allowed. If present, it must set at least one of
/// digitalSignature, nonRepudiation, keyCertSign, or cRLSign and no other bit.
pub fn requireMldsaKeyUsage(tbs_der: []const u8) error{InvalidMldsaKeyUsage}!void {
    const extension = findCertificateExtension(tbs_der, &key_usage_extension_oid) catch
        return error.InvalidMldsaKeyUsage;
    const key_usage = extension orelse return;
    var top = x509.DerReader.init(key_usage.value);
    const bits = top.readExpected(x509.Tag.bit_string) catch return error.InvalidMldsaKeyUsage;
    top.expectEmpty() catch return error.InvalidMldsaKeyUsage;
    if (bits.value.len != 2) return error.InvalidMldsaKeyUsage;

    const unused = bits.value[0];
    const usage = bits.value[1];
    const allowed_mask: u8 = 0xC6; // digitalSignature, nonRepudiation, keyCertSign, cRLSign
    if (usage == 0 or (usage & ~allowed_mask) != 0 or unused != @ctz(usage))
        return error.InvalidMldsaKeyUsage;
}

fn requireExactLeafEku(tbs_der: []const u8, expected_oid: []const u8) !void {
    const extension = (try findCertificateExtension(tbs_der, &eku_extension_oid)) orelse
        return error.InvalidExtendedKeyUsage;
    try requireSingleEkuPurpose(extension.value, expected_oid);
}

fn requireExactLeafSan(tbs_der: []const u8, expected_dns: []const u8) !void {
    if (!validDnsName(expected_dns)) return error.InvalidDnsName;
    const extension = (try findCertificateExtension(tbs_der, &san_extension_oid)) orelse
        return error.InvalidLeafCertificate;
    var top = x509.DerReader.init(extension.value);
    const sequence = try top.readExpected(x509.Tag.sequence);
    try top.expectEmpty();
    var names = try top.child(sequence);
    const name = try names.readTlv();
    if (name.tag != x509.Tag.san_dns_name or !validDnsName(name.value) or
        !std.mem.eql(u8, name.value, expected_dns)) return error.InvalidLeafCertificate;
    try names.expectEmpty();
}

pub const CertificateExtension = struct {
    value: []const u8,
    critical: bool,
};

/// Return the decoded `extnValue` payload and critical flag for one unique
/// certificate extension. Slices alias the supplied TBSCertificate DER.
pub fn findCertificateExtension(tbs_der: []const u8, wanted_oid: []const u8) !?CertificateExtension {
    var top = x509.DerReader.init(tbs_der);
    const tbs_sequence = try top.readExpected(x509.Tag.sequence);
    try top.expectEmpty();
    var tbs = try top.child(tbs_sequence);

    var found_extensions = false;
    var found_value: ?CertificateExtension = null;
    while (tbs.hasRemaining()) {
        const field = try tbs.readTlv();
        if (field.tag != x509.Tag.context_3_constructed) continue;
        if (found_extensions) return error.InvalidLeafCertificate;
        found_extensions = true;

        var explicit_extensions = try tbs.child(field);
        const extensions_sequence = try explicit_extensions.readExpected(x509.Tag.sequence);
        try explicit_extensions.expectEmpty();
        var extensions = try explicit_extensions.child(extensions_sequence);
        while (extensions.hasRemaining()) {
            const extension_tlv = try extensions.readExpected(x509.Tag.sequence);
            var extension = try extensions.child(extension_tlv);
            const oid = try extension.readExpected(x509.Tag.oid);
            var critical = false;
            if (extension.hasRemaining() and try extension.peekTag() == x509.Tag.boolean) {
                const critical_tlv = try extension.readExpected(x509.Tag.boolean);
                if (critical_tlv.value.len != 1 or (critical_tlv.value[0] != 0 and critical_tlv.value[0] != 0xFF))
                    return error.InvalidLeafCertificate;
                critical = critical_tlv.value[0] == 0xFF;
            }
            const value = try extension.readExpected(x509.Tag.octet_string);
            try extension.expectEmpty();
            if (!std.mem.eql(u8, oid.value, wanted_oid)) continue;
            if (found_value != null) return error.InvalidLeafCertificate;
            found_value = .{ .value = value.value, .critical = critical };
        }
    }
    return found_value;
}

fn requireSingleEkuPurpose(encoded: []const u8, expected_oid: []const u8) !void {
    var top = x509.DerReader.init(encoded);
    const sequence = try top.readExpected(x509.Tag.sequence);
    try top.expectEmpty();
    var purposes = try top.child(sequence);
    const purpose = try purposes.readExpected(x509.Tag.oid);
    if (!std.mem.eql(u8, purpose.value, expected_oid)) return error.InvalidExtendedKeyUsage;
    try purposes.expectEmpty();
}

fn certificateVerifyInput(out: []u8, role: Role, digest: Digest) []const u8 {
    const context = role.context();
    @memset(out[0..64], 0x20);
    @memcpy(out[64..][0..context.len], context);
    out[64 + context.len] = 0;
    const hash_start = 64 + context.len + 1;
    return switch (digest) {
        .sha256 => |bytes| blk: {
            @memcpy(out[hash_start..][0..bytes.len], &bytes);
            break :blk out[0 .. hash_start + bytes.len];
        },
        .sha384 => |bytes| blk: {
            @memcpy(out[hash_start..][0..bytes.len], &bytes);
            break :blk out[0 .. hash_start + bytes.len];
        },
    };
}

fn seedBytes(seed: *const Seed) *const [32]u8 {
    return @ptrCast(seed.expose().ptr);
}

fn verifySeedMatchesLeaf(scheme: SignatureScheme, seed: *const Seed, leaf_key: tls_mldsa.KeyView) !void {
    switch (scheme) {
        .mldsa44 => try verifySeedFor(std.crypto.sign.mldsa.MLDSA44, seed, leaf_key),
        .mldsa65 => try verifySeedFor(std.crypto.sign.mldsa.MLDSA65, seed, leaf_key),
        .mldsa87 => try verifySeedFor(std.crypto.sign.mldsa.MLDSA87, seed, leaf_key),
        else => return error.UnsupportedScheme,
    }
}

fn verifySeedFor(comptime MLDSA: type, seed: *const Seed, leaf_key: tls_mldsa.KeyView) !void {
    var keys = MLDSA.newKeyFromSeed(seedBytes(seed));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&keys));
    var derived_public = keys.pk.toBytes();
    defer std.crypto.secureZero(u8, &derived_public);
    if (!std.mem.eql(u8, &derived_public, leaf_key.bytes)) return error.PublicKeyMismatch;
}

fn verifyEd25519SeedMatchesLeaf(seed: *const Seed, leaf_key: []const u8) !void {
    if (leaf_key.len != std.crypto.sign.Ed25519.PublicKey.encoded_length)
        return error.InvalidEd25519SubjectPublicKeyInfo;
    var keys = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seedBytes(seed).*);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&keys));
    var derived_public = keys.public_key.toBytes();
    defer std.crypto.secureZero(u8, &derived_public);
    if (!std.mem.eql(u8, &derived_public, leaf_key)) return error.PublicKeyMismatch;
}

fn signVerified(
    comptime MLDSA: type,
    scheme: SignatureScheme,
    seed: *const Seed,
    leaf_key: tls_mldsa.KeyView,
    message: []const u8,
    out: []u8,
) !usize {
    var keys = MLDSA.newKeyFromSeed(seedBytes(seed));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&keys));

    var derived_public = keys.pk.toBytes();
    defer std.crypto.secureZero(u8, &derived_public);
    if (!std.mem.eql(u8, &derived_public, leaf_key.bytes)) return error.PublicKeyMismatch;

    var noise: [MLDSA.noise_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &noise);
    try onyx_server.crypto.random.fillOsEntropy(&noise);

    var signer = try keys.sk.signerWithContext(noise, "");
    defer std.crypto.secureZero(u8, std.mem.asBytes(&signer));
    signer.update(message);
    var signature = signer.finalize();
    defer std.crypto.secureZero(u8, std.mem.asBytes(&signature));
    var signature_bytes = signature.toBytes();
    defer std.crypto.secureZero(u8, &signature_bytes);

    if (out.len < signature_bytes.len) return error.OutputTooSmall;
    try leaf_key.verify(scheme, message, &signature_bytes);
    @memcpy(out[0..signature_bytes.len], &signature_bytes);
    return signature_bytes.len;
}

fn signEd25519Verified(seed: *const Seed, leaf_key: []const u8, message: []const u8, out: []u8) !usize {
    const Ed25519 = std.crypto.sign.Ed25519;
    if (leaf_key.len != Ed25519.PublicKey.encoded_length)
        return error.InvalidEd25519SubjectPublicKeyInfo;
    if (out.len < Ed25519.Signature.encoded_length) return error.OutputTooSmall;

    var keys = try Ed25519.KeyPair.generateDeterministic(seedBytes(seed).*);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&keys));
    var derived_public = keys.public_key.toBytes();
    defer std.crypto.secureZero(u8, &derived_public);
    if (!std.mem.eql(u8, &derived_public, leaf_key)) return error.PublicKeyMismatch;

    var signature = try Ed25519.KeyPair.sign(keys, message, null);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&signature));
    var signature_bytes = signature.toBytes();
    defer std.crypto.secureZero(u8, &signature_bytes);

    try Ed25519.Signature.fromBytes(signature_bytes).verify(message, keys.public_key);
    @memcpy(out[0..signature_bytes.len], &signature_bytes);
    return signature_bytes.len;
}

test "ML-DSA PrivateKeyInfo prefixes bind all three RFC 9881 OIDs" {
    const schemes = [_]SignatureScheme{ .mldsa44, .mldsa65, .mldsa87 };
    const tails = [_]u8{ 0x11, 0x12, 0x13 };
    for (schemes, tails) |scheme, tail| {
        const prefix = privateKeyInfoPrefix(scheme);
        try std.testing.expectEqual(tail, prefix[17]);
        try std.testing.expectEqual(@as(usize, private_key_info_prefix_len), prefix.len);
        try std.testing.expectEqualSlices(u8, &.{ 0x04, 0x22, 0x80, 0x20 }, prefix[18..]);
    }
}

test "Ed25519 admits only server credentials and canonical seed-only RFC 8410 encodings" {
    const Ed25519 = std.crypto.sign.Ed25519;
    const seed_bytes: [32]u8 = @splat(0x5A);
    var pair = try Ed25519.KeyPair.generateDeterministic(seed_bytes);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pair));

    var key_info: [ed25519_private_key_info_len]u8 = undefined;
    @memcpy(key_info[0..ed25519_private_key_info_prefix_len], &ed25519PrivateKeyInfoPrefix());
    @memcpy(key_info[ed25519_private_key_info_prefix_len..], &seed_bytes);
    var parsed_seed = Seed.init(@splat(0));
    defer parsed_seed.wipe();
    try parseEd25519SeedOnlyKey(&key_info, &parsed_seed);
    try verifyEd25519SeedMatchesLeaf(&parsed_seed, &pair.public_key.toBytes());
    try std.testing.expect(isSupportedSchemeForRole(.server, .ed25519));
    try std.testing.expect(!isSupportedSchemeForRole(.client, .ed25519));

    var parameterized: [50]u8 = undefined;
    parameterized[0..18].* = .{
        0x30, 0x30, 0x02, 0x01, 0x00, 0x30, 0x07, 0x06, 0x03,
        0x2B, 0x65, 0x70, 0x05, 0x00, 0x04, 0x22, 0x04, 0x20,
    };
    @memcpy(parameterized[18..], &seed_bytes);
    try std.testing.expectError(error.InvalidPrivateKeyInfo, parseEd25519SeedOnlyKey(&parameterized, &parsed_seed));

    var expanded: [80]u8 = undefined;
    expanded[0..16].* = ed25519PrivateKeyInfoPrefix();
    expanded[0] = 0x30;
    expanded[1] = 0x4E;
    expanded[12..16].* = .{ 0x04, 0x42, 0x04, 0x40 };
    @memcpy(expanded[16..48], &seed_bytes);
    @memset(expanded[48..], 0xA5);
    try std.testing.expectError(error.InvalidPrivateKeyInfo, parseEd25519SeedOnlyKey(&expanded, &parsed_seed));
    try std.testing.expectError(error.InvalidPrivateKeyInfo, parseEd25519SeedOnlyKey(&seed_bytes, &parsed_seed));

    var canonical_spki: [ed25519_spki_len]u8 = undefined;
    @memcpy(canonical_spki[0..ed25519_spki_prefix_len], &ed25519SpkiPrefix());
    @memcpy(canonical_spki[ed25519_spki_prefix_len..], &pair.public_key.toBytes());
    try std.testing.expectEqualSlices(u8, &pair.public_key.toBytes(), try parseCanonicalEd25519Spki(&canonical_spki));

    var parameterized_spki: [46]u8 = undefined;
    parameterized_spki[0..12].* = .{ 0x30, 0x2C, 0x30, 0x07, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x05, 0x00, 0x03 };
    parameterized_spki[12] = 0x21;
    parameterized_spki[13] = 0x00;
    @memcpy(parameterized_spki[14..], &pair.public_key.toBytes());
    try std.testing.expectError(error.InvalidEd25519SubjectPublicKeyInfo, parseCanonicalEd25519Spki(&parameterized_spki));
    canonical_spki[11] = 0x01;
    try std.testing.expectError(error.InvalidEd25519SubjectPublicKeyInfo, parseCanonicalEd25519Spki(&canonical_spki));

    var client_key_info: [ed25519_private_key_info_len]u8 = @splat(0xA5);
    var client_credential: Credential = .{};
    try std.testing.expectError(
        error.UnsupportedScheme,
        client_credential.init(std.testing.allocator, .{ .role = .client, .dns = "client.armor.test", .scheme = .ed25519 }, &.{}, &.{}, &client_key_info, 0),
    );
    try std.testing.expectEqualSlices(u8, &@as([ed25519_private_key_info_len]u8, @splat(0)), &client_key_info);
}

test "server Ed25519 CertificateVerify signs complete SHA-256 and SHA-384 inputs" {
    const Ed25519 = std.crypto.sign.Ed25519;
    const seed_bytes: [32]u8 = @splat(0x6B);
    var seed = Seed.init(seed_bytes);
    defer seed.wipe();
    var pair = try Ed25519.KeyPair.generateDeterministic(seed_bytes);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pair));
    const leaf_public = pair.public_key.toBytes();

    const digests = [_]Digest{
        .{ .sha256 = @splat(0x23) },
        .{ .sha384 = @splat(0x47) },
    };
    for (digests) |digest| {
        var input_buffer: [max_cv_input_len]u8 = undefined;
        const input = certificateVerifyInput(&input_buffer, .server, digest);
        var signature_bytes: [Ed25519.Signature.encoded_length]u8 = undefined;
        const signature_len = try signEd25519Verified(&seed, &leaf_public, input, &signature_bytes);
        try std.testing.expectEqual(@as(usize, Ed25519.Signature.encoded_length), signature_len);
        const signature = Ed25519.Signature.fromBytes(signature_bytes);
        try signature.verify(input, pair.public_key);
        var wrong_role_input_buffer: [max_cv_input_len]u8 = undefined;
        const wrong_role_input = certificateVerifyInput(&wrong_role_input_buffer, .client, digest);
        try std.testing.expectError(error.SignatureVerificationFailed, signature.verify(wrong_role_input, pair.public_key));
    }
}

test "CertificateVerify construction binds role, digest and RFC 9846 padding" {
    const digest: [32]u8 = @splat(0xA5);
    var buffer: [max_cv_input_len]u8 = undefined;
    const server = certificateVerifyInput(&buffer, .server, .{ .sha256 = digest });
    const server_context = Role.server.context();
    const server_hash_start = 64 + server_context.len + 1;
    try std.testing.expectEqual(@as(u8, 0x20), server[0]);
    try std.testing.expectEqualSlices(u8, server_context, server[64..][0..server_context.len]);
    try std.testing.expectEqual(@as(u8, 0), server[64 + server_context.len]);
    try std.testing.expectEqualSlices(u8, &digest, server[server_hash_start..]);

    const client = certificateVerifyInput(&buffer, .client, .{ .sha256 = digest });
    const client_context = Role.client.context();
    try std.testing.expectEqualSlices(u8, client_context, client[64..][0..client_context.len]);
    try std.testing.expectEqual(@as(u8, 0), client[64 + client_context.len]);
}

test "leaf EKU parser accepts one exact purpose and rejects wrong or multiple purposes" {
    const server_eku = [_]u8{ 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 };
    const client_eku = [_]u8{ 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };
    const both_eku = [_]u8{ 0x30, 0x14, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };
    try requireSingleEkuPurpose(&server_eku, &eku_server_auth_oid);
    try requireSingleEkuPurpose(&client_eku, &eku_client_auth_oid);
    try std.testing.expectError(error.InvalidExtendedKeyUsage, requireSingleEkuPurpose(&client_eku, &eku_server_auth_oid));
    try std.testing.expectError(error.TrailingData, requireSingleEkuPurpose(&both_eku, &eku_server_auth_oid));
}

test "strict DNS identity rejects wildcards and malformed labels and wipes key input" {
    try std.testing.expect(validDnsName("server.armor.test"));
    try std.testing.expect(validDnsName("localhost"));
    const zeroed: [private_key_info_len]u8 = @splat(0);
    const invalid_dns = [_][]const u8{ "*.armor.test", "server..armor.test", "-server.armor.test", "server-.armor.test", "server.armor.test.", "single", "srv_armor.test", "127.0.0.1", "::1" };
    for (invalid_dns) |bad_dns| {
        var key_info: [private_key_info_len]u8 = @splat(0xA5);
        var credential: Credential = .{};
        try std.testing.expectError(
            error.InvalidDnsName,
            credential.init(std.testing.allocator, .{ .role = .server, .dns = bad_dns, .scheme = .mldsa65 }, &.{}, &.{}, &key_info, 0),
        );
        try std.testing.expectEqualSlices(u8, &zeroed, &key_info);
        try std.testing.expect(!credential.initialized);
    }
}

test "SAN parser accepts one exact DNS name and rejects mismatch and wildcard" {
    const dns = "server.armor.test";
    const tbs_der = "\x30\x22\xA3\x20\x30\x1E\x30\x1C\x06\x03\x55\x1D\x11\x04\x15\x30\x13\x82\x11" ++ dns;
    try requireExactLeafSan(tbs_der[0..], dns);
    try std.testing.expectError(error.InvalidLeafCertificate, requireExactLeafSan(tbs_der[0..], "client.armor.test"));

    const wildcard_dns = "*.armor.test";
    const wildcard_tbs = "\x30\x1B\xA3\x19\x30\x19\x30\x17\x06\x03\x55\x1D\x11\x04\x10\x30\x0E\x82\x0C" ++ wildcard_dns;
    try std.testing.expectError(error.InvalidDnsName, requireExactLeafSan(wildcard_tbs[0..], wildcard_dns));
}

test "issuer SPKI decoder recognizes ML-DSA, Ed25519 and P-256 and rejects RSA" {
    const vectors = .{
        .{ .scheme = SignatureScheme.mldsa44, .path = "fixtures/armor_mldsa_cv/mldsa44.spki.der", .key_len = 1312 },
        .{ .scheme = SignatureScheme.mldsa65, .path = "fixtures/armor_mldsa_cv/mldsa65.spki.der", .key_len = 1952 },
        .{ .scheme = SignatureScheme.mldsa87, .path = "fixtures/armor_mldsa_cv/mldsa87.spki.der", .key_len = 2592 },
    };
    inline for (vectors) |vector| {
        const parsed = try parseIssuerKey(@embedFile(vector.path));
        try std.testing.expectEqual(vector.scheme, parsed.scheme);
        try std.testing.expectEqual(vector.key_len, parsed.bytes.len);
    }

    const ed_key: [32]u8 = @splat(0x42);
    const ed_spki = [_]u8{ 0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00 } ++ ed_key;
    const ed = try parseIssuerKey(&ed_spki);
    try std.testing.expectEqual(SignatureScheme.ed25519, ed.scheme);
    try std.testing.expectEqualSlices(u8, &ed_key, ed.bytes);

    const p256_prefix = [_]u8{
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        0x04,
    };
    const p256_spki = p256_prefix ++ @as([64]u8, @splat(0));
    const p256 = try parseIssuerKey(&p256_spki);
    try std.testing.expectEqual(SignatureScheme.ecdsa_secp256r1_sha256, p256.scheme);
    try std.testing.expectEqual(@as(usize, x509.ec_p256_sec1_len), p256.bytes.len);

    const rsa_spki = [_]u8{
        0x30, 0x1A, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01,
        0x05, 0x00, 0x03, 0x09, 0x00, 0x30, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x03,
    };
    try std.testing.expectError(error.UnsupportedIssuerKey, parseIssuerKey(&rsa_spki));
}

test "RFC 9881 ML-DSA KeyUsage accepts signing bits and rejects encryption usages" {
    const absent = [_]u8{ 0x30, 0x00 };
    try requireMldsaKeyUsage(&absent);

    const allowed = [_]struct { unused: u8, usage: u8 }{
        .{ .unused = 7, .usage = 0x80 }, // digitalSignature
        .{ .unused = 6, .usage = 0x40 }, // nonRepudiation
        .{ .unused = 2, .usage = 0x04 }, // keyCertSign
        .{ .unused = 1, .usage = 0x02 }, // cRLSign
        .{ .unused = 1, .usage = 0x82 }, // digitalSignature + cRLSign
    };
    for (allowed) |usage| try requireMldsaKeyUsage(&keyUsageTbs(usage.unused, usage.usage));

    const forbidden = [_]struct { unused: u8, usage: u8 }{
        .{ .unused = 5, .usage = 0xA0 }, // keyEncipherment
        .{ .unused = 4, .usage = 0x90 }, // dataEncipherment
        .{ .unused = 3, .usage = 0x88 }, // keyAgreement
        .{ .unused = 0, .usage = 0x81 }, // encipherOnly
        .{ .unused = 0, .usage = 0x00 }, // no permitted use
    };
    for (forbidden) |usage| try std.testing.expectError(
        error.InvalidMldsaKeyUsage,
        requireMldsaKeyUsage(&keyUsageTbs(usage.unused, usage.usage)),
    );

    // A trailing zero octet and a second-octet decipherOnly bit are both
    // rejected, even when digitalSignature is also set.
    try std.testing.expectError(
        error.InvalidMldsaKeyUsage,
        requireMldsaKeyUsage(&keyUsageTwoByteTbs(7, .{ 0x80, 0x00 })),
    );
    try std.testing.expectError(
        error.InvalidMldsaKeyUsage,
        requireMldsaKeyUsage(&keyUsageTwoByteTbs(7, .{ 0x80, 0x80 })),
    );
    try std.testing.expectError(
        error.InvalidMldsaKeyUsage,
        requireMldsaKeyUsage(&keyUsageTwoByteTbs(7, .{ 0x00, 0x80 })),
    );

    // cRLSign has exactly one unused bit. Both an excessive count and an
    // insufficient count violate DER NamedBitList encoding.
    try std.testing.expectError(
        error.InvalidMldsaKeyUsage,
        requireMldsaKeyUsage(&keyUsageTbs(2, 0x02)),
    );
    try std.testing.expectError(
        error.InvalidMldsaKeyUsage,
        requireMldsaKeyUsage(&keyUsageTbs(0, 0x02)),
    );
    try std.testing.expectError(
        error.InvalidMldsaKeyUsage,
        requireMldsaKeyUsage(&keyUsageTbs(6, 0x80)),
    );
}

fn keyUsageTbs(unused: u8, usage: u8) [19]u8 {
    return .{
        0x30, 0x11, 0xA3, 0x0F, 0x30, 0x0D, 0x30, 0x0B,   0x06,  0x03,
        0x55, 0x1D, 0x0F, 0x04, 0x04, 0x03, 0x02, unused, usage,
    };
}

fn keyUsageTwoByteTbs(unused: u8, usage: [2]u8) [20]u8 {
    return .{
        0x30, 0x12, 0xA3, 0x10, 0x30, 0x0E, 0x30, 0x0C,   0x06,     0x03,
        0x55, 0x1D, 0x0F, 0x04, 0x05, 0x03, 0x03, unused, usage[0], usage[1],
    };
}
