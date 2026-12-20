// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! NIST ACVP ML-DSA key generation and signature generation known-answer tests.
//!
//! Run `python3 tools/armor_mldsa_acvp.py --source-dir .zig-cache/rmap-acvp`.
//! The harness verifies the pinned upstream JSON hashes, extracts only the
//! selected cases into a temporary directory under `.zig-cache`, then runs this
//! standalone file in Debug and ReleaseSafe. No ACVP example secret keys are
//! kept in the source tree.

const std = @import("std");
const mldsa = std.crypto.sign.mldsa;
const vectors = @import("vectors");

fn checkKeyGen(comptime M: type, vector: anytype) !void {
    const kp = try M.KeyPair.generateDeterministic(vector.seed);
    const public_key = kp.public_key.toBytes();
    const secret_key = kp.secret_key.toBytes();

    try std.testing.expect(std.mem.eql(u8, &public_key, &vector.public_key));
    try std.testing.expect(std.mem.eql(u8, &secret_key, &vector.secret_key));
}

fn checkSigGen(comptime M: type, vector: anytype) !void {
    const secret_key = try M.SecretKey.fromBytes(vector.secret_key);
    const kp = try M.KeyPair.fromSecretKey(secret_key);
    const public_key = kp.public_key.toBytes();

    try std.testing.expect(std.mem.eql(u8, &public_key, &vector.public_key));

    const noise: ?[M.noise_length]u8 = vector.randomness;
    const signature = try kp.signWithContext(&vector.message, noise, &vector.context);
    const signature_bytes = signature.toBytes();
    try std.testing.expect(std.mem.eql(u8, &signature_bytes, &vector.signature));

    const expected_signature = try M.Signature.fromBytes(vector.signature);
    try expected_signature.verifyWithContext(&vector.message, kp.public_key, &vector.context);
}

test "NIST ACVP ML-DSA-44 keyGen tcId 1" {
    try checkKeyGen(mldsa.MLDSA44, vectors.keygen_44);
}

test "NIST ACVP ML-DSA-65 keyGen tcId 26" {
    try checkKeyGen(mldsa.MLDSA65, vectors.keygen_65);
}

test "NIST ACVP ML-DSA-87 keyGen tcId 51" {
    try checkKeyGen(mldsa.MLDSA87, vectors.keygen_87);
}

test "NIST ACVP ML-DSA-44 deterministic external pure sigGen tcId 8" {
    try checkSigGen(mldsa.MLDSA44, vectors.siggen_44_deterministic);
}

test "NIST ACVP ML-DSA-65 deterministic external pure sigGen tcId 45" {
    try checkSigGen(mldsa.MLDSA65, vectors.siggen_65_deterministic);
}

test "NIST ACVP ML-DSA-87 deterministic external pure sigGen tcId 66" {
    try checkSigGen(mldsa.MLDSA87, vectors.siggen_87_deterministic);
}

test "NIST ACVP ML-DSA-44 randomized external pure sigGen tcId 194" {
    try checkSigGen(mldsa.MLDSA44, vectors.siggen_44_randomized);
}

test "NIST ACVP ML-DSA-65 randomized external pure sigGen tcId 223" {
    try checkSigGen(mldsa.MLDSA65, vectors.siggen_65_randomized);
}

test "NIST ACVP ML-DSA-87 randomized external pure sigGen tcId 247" {
    try checkSigGen(mldsa.MLDSA87, vectors.siggen_87_randomized);
}
