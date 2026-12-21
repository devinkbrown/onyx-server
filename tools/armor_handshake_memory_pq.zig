// SPDX-License-Identifier: AGPL-3.0-or-later

//! Long ML-DSA issuer-chain runner for the shared Armor handshake memory probe.
//! The temporary fixture module contains only public DER and the verification
//! time. The deterministic Ed25519 leaf key is regenerated for CertificateVerify.

const std = @import("std");
const memory = @import("memory");
const fixture = @import("fixture");

const Ed25519 = std.crypto.sign.Ed25519;

fn run(io: std.Io) !void {
    const key_pair = try Ed25519.KeyPair.generateDeterministic(@splat(0x38));
    const presented = [_][]const u8{
        fixture.leaf,
        fixture.intermediate_44,
        fixture.intermediate_65_3,
        fixture.intermediate_65_2,
        fixture.intermediate_65_1,
    };
    var value = memory.Fixture{
        .label = "long-mldsa65",
        .server_name = "quic.test",
        .presented_count = presented.len,
        .trust_anchor_count = 1,
        .key_pair = key_pair,
        .verify_time = fixture.now,
        .expected_issuer_signature_count = presented.len,
    };
    @memcpy(value.presented_storage[0..presented.len], &presented);
    value.trust_anchor_storage[0] = fixture.root;
    value.expected_issuer_signature_storage[0..presented.len].* = .{ 0x0904, 0x0905, 0x0905, 0x0905, 0x0905 };

    const measured = try memory.measureLongFixture(io, &value);
    if (measured != 78) return error.IncompleteLongMldsaSampleSet;
    if (fixture.measure_record_limits) {
        const record_limit_pairs = try memory.measureRecordLimitMatrix(io, &value);
        if (record_limit_pairs != 18) return error.IncompleteRecordLimitMatrix;
    }
}

pub fn main(init: std.process.Init) void {
    run(init.io) catch |err| {
        std.debug.print("armor_handshake_memory_pq: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
}
