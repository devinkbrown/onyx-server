// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! MLS (RFC 9420) Key Schedule — per-epoch secret derivation.
//!
//! Implements the labeled KDF (`ExpandWithLabel`, `DeriveSecret`) and the full
//! epoch key schedule as specified in RFC 9420 §8.
//!
//! Cipher suite assumed: MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
//!   Hash:   SHA-256  (Nh = 32)
//!   KDF:    HKDF-SHA256
//!
//! Self-contained: std.crypto only, no sibling @import.

const std = @import("std");
const mem = std.mem;
const Allocator = mem.Allocator;

const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;

/// Output length of the hash / PRK for this cipher suite (SHA-256 → 32 bytes).
pub const Nh: usize = HkdfSha256.prk_length; // 32

// ---------------------------------------------------------------------------
// KDFLabel struct encoding (RFC 9420 §5.2)
//
//   struct {
//       uint16 length;
//       opaque label<V>;   // "MLS 1.0 " + label
//       opaque context<V>;
//   } KDFLabel;
//
// All length-prefixed vectors use a 1-byte prefix for the label (max 255)
// and a 4-byte prefix for context (per the RFC's variable-length encoding).
// ---------------------------------------------------------------------------

const MLS_PREFIX = "MLS 1.0 ";

pub const Error = error{
    OutputTooLong,
    LabelTooLong,
    ContextTooLong,
};

fn encodeVarInt(buf: *[4]u8, len: usize) usize {
    if (len < 64) {
        buf[0] = @intCast(len);
        return 1;
    } else if (len < 16384) {
        std.mem.writeInt(u16, buf[0..2], @as(u16, 0x4000) | @as(u16, @intCast(len)), .big);
        return 2;
    } else {
        std.mem.writeInt(u32, buf, @as(u32, 0x8000_0000) | @as(u32, @intCast(len)), .big);
        return 4;
    }
}

fn varIntSize(len: usize) usize {
    if (len < 64) return 1;
    if (len < 16384) return 2;
    return 4;
}

/// Encode a KDFLabel into `buf` and return the number of bytes written.
fn encodeKdfLabel(
    buf: []u8,
    length: u16,
    label: []const u8,
    context: []const u8,
) Error!usize {
    const full_label_len: usize = MLS_PREFIX.len + label.len;
    if (full_label_len > 255) return error.LabelTooLong;
    if (context.len > (1 << 30) - 1) return error.ContextTooLong;

    var offset: usize = 0;

    // uint16 length (big-endian)
    buf[offset] = @truncate(length >> 8);
    buf[offset + 1] = @truncate(length & 0xFF);
    offset += 2;

    // opaque label<V> — RFC 9420 §2.1.2 variable-length vector
    var len_buf: [4]u8 = undefined;
    const label_v_len = encodeVarInt(&len_buf, full_label_len);
    @memcpy(buf[offset..][0..label_v_len], len_buf[0..label_v_len]);
    offset += label_v_len;
    @memcpy(buf[offset .. offset + MLS_PREFIX.len], MLS_PREFIX);
    offset += MLS_PREFIX.len;
    @memcpy(buf[offset .. offset + label.len], label);
    offset += label.len;

    // opaque context<V> — RFC 9420 §2.1.2 variable-length vector
    const ctx_v_len = encodeVarInt(&len_buf, context.len);
    @memcpy(buf[offset..][0..ctx_v_len], len_buf[0..ctx_v_len]);
    offset += ctx_v_len;
    @memcpy(buf[offset .. offset + context.len], context);
    offset += context.len;

    return offset;
}

/// Compute the maximum buffer size needed for `encodeKdfLabel`.
fn kdfLabelSize(label: []const u8, context: []const u8) usize {
    return 2 + varIntSize(MLS_PREFIX.len + label.len) + MLS_PREFIX.len + label.len + varIntSize(context.len) + context.len;
}

// ---------------------------------------------------------------------------
// Core labeled KDF primitives
// ---------------------------------------------------------------------------

/// RFC 9420 §5.2  ExpandWithLabel(secret, label, context, length)
///
/// Derives `length` bytes from `secret` using the MLS-labeled KDF.
/// `out` must be exactly `length` bytes (caller-allocated).
pub fn expandWithLabel(
    out: []u8,
    secret: *const [Nh]u8,
    label: []const u8,
    context: []const u8,
) Error!void {
    if (out.len > 255 * Nh) return error.OutputTooLong;
    const full_label_len: usize = MLS_PREFIX.len + label.len;
    if (full_label_len > 255) return error.LabelTooLong;
    if (context.len > (1 << 30) - 1) return error.ContextTooLong;
    if (out.len == 0) return;

    const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
    const out_len: u16 = @intCast(out.len);

    var len_be: [2]u8 = undefined;
    std.mem.writeInt(u16, &len_be, out_len, .big);

    var label_v_buf: [4]u8 = undefined;
    const label_v_len = encodeVarInt(&label_v_buf, full_label_len);

    var ctx_v_buf: [4]u8 = undefined;
    const ctx_v_len = encodeVarInt(&ctx_v_buf, context.len);

    var prev: [Nh]u8 = undefined;
    defer std.crypto.secureZero(u8, &prev);
    var block: [Nh]u8 = undefined;
    defer std.crypto.secureZero(u8, &block);

    var off: usize = 0;
    var counter: u8 = 1;
    while (off < out.len) : (counter += 1) {
        var h = HmacSha256.init(secret);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&h));
        if (counter > 1) h.update(&prev);
        h.update(&len_be);
        h.update(label_v_buf[0..label_v_len]);
        h.update(MLS_PREFIX);
        h.update(label);
        h.update(ctx_v_buf[0..ctx_v_len]);
        h.update(context);
        h.update(&[_]u8{counter});
        h.final(&block);

        const copy_len = @min(Nh, out.len - off);
        @memcpy(out[off..][0..copy_len], block[0..copy_len]);
        prev = block;
        off += copy_len;
    }
}

/// RFC 9420 §5.2  DeriveSecret(secret, label)
///
/// Returns a [Nh]u8 derived with empty context.
pub fn deriveSecret(secret: *const [Nh]u8, label: []const u8) Error![Nh]u8 {
    var out: [Nh]u8 = undefined;
    try expandWithLabel(&out, secret, label, "");
    return out;
}

// ---------------------------------------------------------------------------
// Epoch key schedule
// ---------------------------------------------------------------------------

/// All named secrets derived for a single MLS epoch (RFC 9420 §8.1).
pub const EpochSecrets = struct {
    /// Input to the next epoch's schedule.
    init_secret: [Nh]u8,

    joiner_secret: [Nh]u8,
    epoch_secret: [Nh]u8,

    sender_data_secret: [Nh]u8,
    encryption_secret: [Nh]u8,
    exporter_secret: [Nh]u8,
    external_secret: [Nh]u8,
    confirmation_key: [Nh]u8,
    membership_key: [Nh]u8,
    resumption_psk: [Nh]u8,
    epoch_authenticator: [Nh]u8,

    pub fn wipe(self: *EpochSecrets) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};

/// Derive the MLS PSK secret from a slice of pre-shared keys.
/// For simplicity this implementation uses the all-zeros PSK secret when
/// `psk_secret` is null (the common case with no external PSKs).
/// Callers that handle external/resumption PSKs should compute the
/// PSK secret themselves and pass it here.
fn pskOrZero(psk_secret: ?*const [Nh]u8) [Nh]u8 {
    if (psk_secret) |p| return p.*;
    return @as([Nh]u8, @splat(0));
}

/// RFC 9420 §8.1 — derive all epoch secrets.
///
/// Parameters
/// ----------
/// `prev_init_secret`  — `init_secret` from the previous epoch (or all-zeros
///                        for the first epoch / welcome).
/// `commit_secret`     — the path secret from the ratchet tree commit.
/// `group_context`     — the serialised GroupContext for this epoch (used as
///                        the HKDF extraction salt input context).
/// `psk_secret`        — optional pre-shared key secret; pass null for none.
pub fn deriveEpochSecrets(
    prev_init_secret: *const [Nh]u8,
    commit_secret: *const [Nh]u8,
    group_context: []const u8,
    psk_secret: ?*const [Nh]u8,
) Error!EpochSecrets {
    // RFC 9420 §8.1:
    //   joiner_secret = ExpandWithLabel(
    //       HKDF-Extract(init_secret_[n-1], commit_secret),
    //       "joiner", GroupContext, Nh)
    //   member_secret = HKDF-Extract(joiner_secret, psk_secret)
    //   epoch_secret  = ExpandWithLabel(member_secret, "epoch", GroupContext, Nh)
    var intermediate = HkdfSha256.extract(prev_init_secret, commit_secret);
    defer std.crypto.secureZero(u8, &intermediate);

    var joiner_secret: [Nh]u8 = undefined;
    try expandWithLabel(&joiner_secret, &intermediate, "joiner", group_context);

    var psk = pskOrZero(psk_secret);
    defer std.crypto.secureZero(u8, &psk);
    var member_secret = HkdfSha256.extract(&joiner_secret, &psk);
    defer std.crypto.secureZero(u8, &member_secret);

    var epoch_secret: [Nh]u8 = undefined;
    try expandWithLabel(&epoch_secret, &member_secret, "epoch", group_context);

    // Step 3: derive all named secrets from epoch_secret.
    const sender_data_secret = try deriveSecret(&epoch_secret, "sender data");
    const encryption_secret = try deriveSecret(&epoch_secret, "encryption");
    const exporter_secret = try deriveSecret(&epoch_secret, "exporter");
    const external_secret = try deriveSecret(&epoch_secret, "external");
    const confirmation_key = try deriveSecret(&epoch_secret, "confirm");
    const membership_key = try deriveSecret(&epoch_secret, "membership");
    const resumption_psk = try deriveSecret(&epoch_secret, "resumption");
    const epoch_authenticator = try deriveSecret(&epoch_secret, "authentication");

    // Step 4: init_secret for next epoch.
    const init_secret = try deriveSecret(&epoch_secret, "init");

    return .{
        .init_secret = init_secret,
        .joiner_secret = joiner_secret,
        .epoch_secret = epoch_secret,
        .sender_data_secret = sender_data_secret,
        .encryption_secret = encryption_secret,
        .exporter_secret = exporter_secret,
        .external_secret = external_secret,
        .confirmation_key = confirmation_key,
        .membership_key = membership_key,
        .resumption_psk = resumption_psk,
        .epoch_authenticator = epoch_authenticator,
    };
}

// ---------------------------------------------------------------------------
// Exporter (RFC 9420 §8.5)
//
//   MLS-Exporter(label, context, length) =
//       ExpandWithLabel(
//           DeriveSecret(exporter_secret, label),
//           "exporter",
//           Hash(context),
//           length)
// ---------------------------------------------------------------------------

/// Export a secret from an epoch's `exporter_secret`.
///
/// `out` must be pre-allocated by the caller to the desired length.
pub fn exporter(
    out: []u8,
    exporter_secret: *const [Nh]u8,
    label: []const u8,
    context: []const u8,
) Error!void {
    const Sha256 = std.crypto.hash.sha2.Sha256;

    // DeriveSecret(exporter_secret, label)
    var derived = try deriveSecret(exporter_secret, label);
    defer std.crypto.secureZero(u8, &derived);

    // Hash(context)
    var ctx_hash: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(context, &ctx_hash, .{});

    // ExpandWithLabel(derived, "exporter", Hash(context), len(out))
    try expandWithLabel(out, &derived, "exporter", &ctx_hash);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "encodeKdfLabel basic structure" {
    const label = "test";
    const context = "ctx";
    var buf: [64]u8 = undefined;
    const n = try encodeKdfLabel(&buf, 32, label, context);

    // 2 (length) + 1 (label varint <64) + 8 (MLS_PREFIX) + 4 (label) + 1 (ctx varint <64) + 3 (ctx)
    const expected_n: usize = 2 + 1 + MLS_PREFIX.len + label.len + 1 + context.len;
    try std.testing.expectEqual(expected_n, n);

    // uint16 length = 32
    try std.testing.expectEqual(@as(u8, 0), buf[0]);
    try std.testing.expectEqual(@as(u8, 32), buf[1]);

    // label length varint
    try std.testing.expectEqual(@as(u8, MLS_PREFIX.len + label.len), buf[2]);
}

test "expandWithLabel output length correctness" {
    const secret = @as([Nh]u8, @splat(0xAB));
    var out16: [16]u8 = undefined;
    var out32: [32]u8 = undefined;
    var out64: [64]u8 = undefined;

    try expandWithLabel(&out16, &secret, "test", "");
    try expandWithLabel(&out32, &secret, "test", "");
    try expandWithLabel(&out64, &secret, "test", "");

    // Each call produces the correct number of bytes.
    try std.testing.expectEqual(@as(usize, 16), out16.len);
    try std.testing.expectEqual(@as(usize, 32), out32.len);
    try std.testing.expectEqual(@as(usize, 64), out64.len);

    // Outputs for different requested lengths must all be non-zero (not degenerate).
    const zero16 = @as([16]u8, @splat(0));
    const zero32 = @as([32]u8, @splat(0));
    try std.testing.expect(!mem.eql(u8, &out16, &zero16));
    try std.testing.expect(!mem.eql(u8, &out32, &zero32));

    // Requesting the same label/context/length again must be identical (determinism).
    var out32b: [32]u8 = undefined;
    try expandWithLabel(&out32b, &secret, "test", "");
    try std.testing.expectEqualSlices(u8, &out32, &out32b);
}

test "expandWithLabel determinism" {
    const secret = @as([Nh]u8, @splat(0x42));
    var a: [Nh]u8 = undefined;
    var b: [Nh]u8 = undefined;

    try expandWithLabel(&a, &secret, "sender data", "group-ctx");
    try expandWithLabel(&b, &secret, "sender data", "group-ctx");

    try std.testing.expectEqualSlices(u8, &a, &b);
}

test "expandWithLabel label separation" {
    const secret = @as([Nh]u8, @splat(0x01));
    var a: [Nh]u8 = undefined;
    var b: [Nh]u8 = undefined;

    try expandWithLabel(&a, &secret, "label-one", "ctx");
    try expandWithLabel(&b, &secret, "label-two", "ctx");

    try std.testing.expect(!mem.eql(u8, &a, &b));
}

test "expandWithLabel context separation" {
    const secret = @as([Nh]u8, @splat(0x02));
    var a: [Nh]u8 = undefined;
    var b: [Nh]u8 = undefined;

    try expandWithLabel(&a, &secret, "key", "context-A");
    try expandWithLabel(&b, &secret, "key", "context-B");

    try std.testing.expect(!mem.eql(u8, &a, &b));
}

test "deriveSecret determinism and Nh-length output" {
    const secret = @as([Nh]u8, @splat(0xFF));
    const a = try deriveSecret(&secret, "encryption");
    const b = try deriveSecret(&secret, "encryption");
    try std.testing.expectEqualSlices(u8, &a, &b);
    try std.testing.expectEqual(Nh, a.len);
}

test "deriveSecret label separation" {
    const secret = @as([Nh]u8, @splat(0x10));
    const a = try deriveSecret(&secret, "init");
    const b = try deriveSecret(&secret, "member");
    try std.testing.expect(!mem.eql(u8, &a, &b));
}

test "epoch derivation is deterministic" {
    const init = @as([Nh]u8, @splat(0x00));
    const commit = @as([Nh]u8, @splat(0x11));
    const gc = "group-context-v1";

    const e1 = try deriveEpochSecrets(&init, &commit, gc, null);
    const e2 = try deriveEpochSecrets(&init, &commit, gc, null);

    try std.testing.expectEqualSlices(u8, &e1.epoch_secret, &e2.epoch_secret);
    try std.testing.expectEqualSlices(u8, &e1.sender_data_secret, &e2.sender_data_secret);
    try std.testing.expectEqualSlices(u8, &e1.encryption_secret, &e2.encryption_secret);
    try std.testing.expectEqualSlices(u8, &e1.exporter_secret, &e2.exporter_secret);
    try std.testing.expectEqualSlices(u8, &e1.external_secret, &e2.external_secret);
    try std.testing.expectEqualSlices(u8, &e1.confirmation_key, &e2.confirmation_key);
    try std.testing.expectEqualSlices(u8, &e1.membership_key, &e2.membership_key);
    try std.testing.expectEqualSlices(u8, &e1.resumption_psk, &e2.resumption_psk);
    try std.testing.expectEqualSlices(u8, &e1.epoch_authenticator, &e2.epoch_authenticator);
    try std.testing.expectEqualSlices(u8, &e1.init_secret, &e2.init_secret);
}

test "all named epoch secrets are distinct" {
    const init = @as([Nh]u8, @splat(0x00));
    const commit = @as([Nh]u8, @splat(0x22));
    const gc = "group-context-separation";

    const e = try deriveEpochSecrets(&init, &commit, gc, null);

    const secrets = [_]*const [Nh]u8{
        &e.sender_data_secret,
        &e.encryption_secret,
        &e.exporter_secret,
        &e.external_secret,
        &e.confirmation_key,
        &e.membership_key,
        &e.resumption_psk,
        &e.epoch_authenticator,
        &e.init_secret,
    };

    for (secrets, 0..) |a, i| {
        for (secrets[i + 1 ..]) |b| {
            try std.testing.expect(!mem.eql(u8, a, b));
        }
    }
}

test "different commit_secret produces different epoch_secret" {
    const init = @as([Nh]u8, @splat(0x00));
    const commit_a = @as([Nh]u8, @splat(0x33));
    const commit_b = @as([Nh]u8, @splat(0x44));
    const gc = "group-context";

    const ea = try deriveEpochSecrets(&init, &commit_a, gc, null);
    const eb = try deriveEpochSecrets(&init, &commit_b, gc, null);

    try std.testing.expect(!mem.eql(u8, &ea.epoch_secret, &eb.epoch_secret));
}

test "different init_secret produces different epoch_secret" {
    const init_a = @as([Nh]u8, @splat(0xAA));
    const init_b = @as([Nh]u8, @splat(0xBB));
    const commit = @as([Nh]u8, @splat(0x55));
    const gc = "group-context";

    const ea = try deriveEpochSecrets(&init_a, &commit, gc, null);
    const eb = try deriveEpochSecrets(&init_b, &commit, gc, null);

    try std.testing.expect(!mem.eql(u8, &ea.epoch_secret, &eb.epoch_secret));
}

test "PSK changes epoch_secret" {
    const init = @as([Nh]u8, @splat(0x00));
    const commit = @as([Nh]u8, @splat(0x66));
    const gc = "psk-test";

    const psk = @as([Nh]u8, @splat(0x77));

    const e_no_psk = try deriveEpochSecrets(&init, &commit, gc, null);
    const e_psk = try deriveEpochSecrets(&init, &commit, gc, &psk);

    try std.testing.expect(!mem.eql(u8, &e_no_psk.epoch_secret, &e_psk.epoch_secret));
}

test "epoch chaining: init_secret of epoch N feeds epoch N+1" {
    const init0 = @as([Nh]u8, @splat(0x00));
    const commit0 = @as([Nh]u8, @splat(0xC0));
    const commit1 = @as([Nh]u8, @splat(0xC1));
    const gc = "chain-test";

    const e0 = try deriveEpochSecrets(&init0, &commit0, gc, null);
    const e1_from_chain = try deriveEpochSecrets(&e0.init_secret, &commit1, gc, null);

    // Recompute e1 from the same inputs — must be identical
    const e1_repeat = try deriveEpochSecrets(&e0.init_secret, &commit1, gc, null);

    try std.testing.expectEqualSlices(u8, &e1_from_chain.epoch_secret, &e1_repeat.epoch_secret);
    try std.testing.expectEqualSlices(u8, &e1_from_chain.init_secret, &e1_repeat.init_secret);

    // epoch 0 and epoch 1 must differ despite same group_context
    try std.testing.expect(!mem.eql(u8, &e0.epoch_secret, &e1_from_chain.epoch_secret));
}

test "epoch chaining is sensitive to commit_secret at each epoch" {
    const init0 = @as([Nh]u8, @splat(0x00));
    const commit0 = @as([Nh]u8, @splat(0xD0));
    const commit1_a = @as([Nh]u8, @splat(0xD1));
    const commit1_b = @as([Nh]u8, @splat(0xD2));
    const gc = "chain-sensitivity";

    const e0 = try deriveEpochSecrets(&init0, &commit0, gc, null);
    const e1_a = try deriveEpochSecrets(&e0.init_secret, &commit1_a, gc, null);
    const e1_b = try deriveEpochSecrets(&e0.init_secret, &commit1_b, gc, null);

    try std.testing.expect(!mem.eql(u8, &e1_a.epoch_secret, &e1_b.epoch_secret));
}

test "exporter is deterministic" {
    const es = @as([Nh]u8, @splat(0x88));
    var out_a: [32]u8 = undefined;
    var out_b: [32]u8 = undefined;

    try exporter(&out_a, &es, "test-label", "app-context");
    try exporter(&out_b, &es, "test-label", "app-context");

    try std.testing.expectEqualSlices(u8, &out_a, &out_b);
}

test "exporter label separation" {
    const es = @as([Nh]u8, @splat(0x99));
    var out_a: [32]u8 = undefined;
    var out_b: [32]u8 = undefined;

    try exporter(&out_a, &es, "label-alpha", "ctx");
    try exporter(&out_b, &es, "label-beta", "ctx");

    try std.testing.expect(!mem.eql(u8, &out_a, &out_b));
}

test "exporter context separation" {
    const es = @as([Nh]u8, @splat(0xAA));
    var out_a: [32]u8 = undefined;
    var out_b: [32]u8 = undefined;

    try exporter(&out_a, &es, "shared-label", "ctx-1");
    try exporter(&out_b, &es, "shared-label", "ctx-2");

    try std.testing.expect(!mem.eql(u8, &out_a, &out_b));
}

test "exporter variable output lengths" {
    const es = @as([Nh]u8, @splat(0xBB));
    var out16: [16]u8 = undefined;
    var out48: [48]u8 = undefined;

    try exporter(&out16, &es, "var-len", "ctx");
    try exporter(&out48, &es, "var-len", "ctx");

    // Both outputs have the requested length (compile-time guarantee, but sanity-check).
    try std.testing.expectEqual(@as(usize, 16), out16.len);
    try std.testing.expectEqual(@as(usize, 48), out48.len);

    // Outputs must be non-degenerate.
    const zero16 = @as([16]u8, @splat(0));
    const zero48 = @as([48]u8, @splat(0));
    try std.testing.expect(!mem.eql(u8, &out16, &zero16));
    try std.testing.expect(!mem.eql(u8, &out48, &zero48));

    // Repeating same call produces same result.
    var out16b: [16]u8 = undefined;
    try exporter(&out16b, &es, "var-len", "ctx");
    try std.testing.expectEqualSlices(u8, &out16, &out16b);
}

test "exporter uses epoch exporter_secret correctly" {
    const init = @as([Nh]u8, @splat(0x00));
    const commit = @as([Nh]u8, @splat(0xEE));
    const gc = "exporter-epoch-test";

    const epoch = try deriveEpochSecrets(&init, &commit, gc, null);

    var out: [Nh]u8 = undefined;
    try exporter(&out, &epoch.exporter_secret, "app", "data");

    // Re-derive and compare
    var out2: [Nh]u8 = undefined;
    try exporter(&out2, &epoch.exporter_secret, "app", "data");

    try std.testing.expectEqualSlices(u8, &out, &out2);

    // Using a different epoch's exporter_secret must produce a different value
    const init2 = @as([Nh]u8, @splat(0x01));
    const epoch2 = try deriveEpochSecrets(&init2, &commit, gc, null);

    var out3: [Nh]u8 = undefined;
    try exporter(&out3, &epoch2.exporter_secret, "app", "data");

    try std.testing.expect(!mem.eql(u8, &out, &out3));
}

test "mls keyschedule supports large contexts without stack overflow and EpochSecrets.wipe clears state" {
    const secret = @as([Nh]u8, @splat(0x42));
    var big_ctx: [5000]u8 = @splat(0x7a);
    var derived: [Nh]u8 = undefined;
    try expandWithLabel(&derived, &secret, "epoch", &big_ctx);
    try std.testing.expect(!mem.eql(u8, &derived, &@as([Nh]u8, @splat(0))));
    try std.testing.expectError(error.LabelTooLong, expandWithLabel(&derived, &secret, &@as([250]u8, @splat('x')), ""));

    const init = @as([Nh]u8, @splat(0x11));
    const commit = @as([Nh]u8, @splat(0x22));
    var ep = try deriveEpochSecrets(&init, &commit, "ctx", null);
    ep.wipe();
    try std.testing.expectEqualSlices(u8, &@as([Nh]u8, @splat(0)), &ep.epoch_secret);
    try std.testing.expectEqualSlices(u8, &@as([Nh]u8, @splat(0)), &ep.init_secret);
}
