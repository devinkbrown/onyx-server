// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Fixed process-wide counters for authenticated outbound TLS 1.3 sessions.
//!
//! Recording happens once after a successful client handshake and uses only
//! atomics. Prometheus rendering is a cold path and emits the complete fixed
//! service/proof matrix, including zero-valued samples.
const std = @import("std");
const tls_client = @import("../crypto/tls_client.zig");

pub const Service = enum { http, acme, smtp };
pub const ProofSource = @TypeOf(@as(tls_client.Client.SessionInfo, undefined).proof_source);

const service_names = [_][]const u8{ "http", "acme", "smtp" };
const proof_source_names = @typeInfo(ProofSource).@"enum".field_names;
const service_count = service_names.len;
const proof_source_count = proof_source_names.len;
const AtomicU64 = std.atomic.Value(u64);

const Stats = struct {
    counts: [service_count][proof_source_count]AtomicU64 = @splat(@splat(.init(0))),

    fn observe(self: *Stats, service: Service, proof_source: ProofSource) void {
        _ = self.counts[@backingInt(service)][@backingInt(proof_source)].fetchAdd(1, .monotonic);
    }

    fn observeSession(self: *Stats, service: Service, proof_source: ?ProofSource, secure: bool) void {
        if (!secure) return;
        const proof = proof_source orelse return;
        self.observe(service, proof);
    }

    fn observeClient(self: *Stats, service: Service, client: *const tls_client.Client) void {
        const session = client.sessionInfo();
        self.observeSession(service, if (session) |info| info.proof_source else null, !client.skip_cert_verify_for_test);
    }

    fn writePrometheus(self: *const Stats, allocator: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
        try out.appendSlice(allocator, "# HELP onyx_tls_outbound_handshakes_total Successful authenticated outbound TLS 1.3 client handshakes by service and proof source\n# TYPE onyx_tls_outbound_handshakes_total counter\n");
        inline for (service_names, 0..) |service_name, service_index| {
            inline for (proof_source_names, 0..) |proof_name, proof_index| {
                const value = self.counts[service_index][proof_index].load(.monotonic);
                try out.print(allocator, "onyx_tls_outbound_handshakes_total{{service=\"{s}\",proof_source=\"{s}\"}} {d}\n", .{ service_name, proof_name, value });
            }
        }
    }
};

var process_stats = Stats{};

/// Record a successfully completed, verified outbound TLS 1.3 session.
/// Incomplete handshakes and test-only skipped certificate verification are
/// deliberately absent from the counters.
pub fn observe(service: Service, client: *const tls_client.Client) void {
    process_stats.observeClient(service, client);
}

pub fn writePrometheus(allocator: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
    try process_stats.writePrometheus(allocator, out);
}

test "outbound TLS stats render the fixed zero-valued service and proof matrix" {
    var stats = Stats{};
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(std.testing.allocator);

    try stats.writePrometheus(std.testing.allocator, &out);
    try std.testing.expectEqualStrings(
        "# HELP onyx_tls_outbound_handshakes_total Successful authenticated outbound TLS 1.3 client handshakes by service and proof source\n" ++
            "# TYPE onyx_tls_outbound_handshakes_total counter\n" ++
            "onyx_tls_outbound_handshakes_total{service=\"http\",proof_source=\"x509\"} 0\n" ++
            "onyx_tls_outbound_handshakes_total{service=\"http\",proof_source=\"delegated_credential\"} 0\n" ++
            "onyx_tls_outbound_handshakes_total{service=\"http\",proof_source=\"raw_public_key\"} 0\n" ++
            "onyx_tls_outbound_handshakes_total{service=\"http\",proof_source=\"resumed_psk\"} 0\n" ++
            "onyx_tls_outbound_handshakes_total{service=\"acme\",proof_source=\"x509\"} 0\n" ++
            "onyx_tls_outbound_handshakes_total{service=\"acme\",proof_source=\"delegated_credential\"} 0\n" ++
            "onyx_tls_outbound_handshakes_total{service=\"acme\",proof_source=\"raw_public_key\"} 0\n" ++
            "onyx_tls_outbound_handshakes_total{service=\"acme\",proof_source=\"resumed_psk\"} 0\n" ++
            "onyx_tls_outbound_handshakes_total{service=\"smtp\",proof_source=\"x509\"} 0\n" ++
            "onyx_tls_outbound_handshakes_total{service=\"smtp\",proof_source=\"delegated_credential\"} 0\n" ++
            "onyx_tls_outbound_handshakes_total{service=\"smtp\",proof_source=\"raw_public_key\"} 0\n" ++
            "onyx_tls_outbound_handshakes_total{service=\"smtp\",proof_source=\"resumed_psk\"} 0\n",
        out.items,
    );
}

test "outbound TLS stats increment isolated cells and skip incomplete or insecure handshakes" {
    var stats = Stats{};
    const allocator = std.testing.allocator;
    var incomplete = try tls_client.Client.init(allocator, .{ .server_name = "stats.test", .trust_anchors = &.{} });
    defer incomplete.deinit();
    stats.observeClient(.http, &incomplete);
    incomplete.skip_cert_verify_for_test = true;
    stats.observeClient(.http, &incomplete);

    stats.observeSession(.http, .x509, true);
    stats.observeSession(.http, .delegated_credential, true);
    stats.observeSession(.acme, .raw_public_key, true);
    stats.observeSession(.smtp, .resumed_psk, true);
    stats.observeSession(.smtp, null, true);
    stats.observeSession(.smtp, .x509, false);

    try std.testing.expectEqual(@as(u64, 1), stats.counts[@backingInt(Service.http)][@backingInt(ProofSource.x509)].load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), stats.counts[@backingInt(Service.http)][@backingInt(ProofSource.delegated_credential)].load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), stats.counts[@backingInt(Service.acme)][@backingInt(ProofSource.raw_public_key)].load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), stats.counts[@backingInt(Service.smtp)][@backingInt(ProofSource.resumed_psk)].load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), stats.counts[@backingInt(Service.smtp)][@backingInt(ProofSource.x509)].load(.monotonic));

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(std.testing.allocator);
    try stats.writePrometheus(std.testing.allocator, &out);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "service=\"http\",proof_source=\"delegated_credential\"} 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "service=\"smtp\",proof_source=\"x509\"} 0\n") != null);
}
