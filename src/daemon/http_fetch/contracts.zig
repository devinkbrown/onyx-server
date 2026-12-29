// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Outbound HTTP errors and caller-owned request policy.

const std = @import("std");
const posix = std.posix;
const tls_client = @import("../../crypto/tls_client.zig");
const tls12_client = @import("../../crypto/tls12_client.zig");
const sct = @import("../../crypto/sct.zig");
const sct_v2 = @import("../../crypto/sct_v2.zig");
const ct_log_store = @import("../../crypto/ct_log_store.zig");
const outbound_tls_stats = @import("../outbound_tls_stats.zig");

pub const Error = error{
    BadUrl,
    NoNameservers,
    HostNotFound,
    ResolveTimeout,
    ConnectFailed,
    ConnectTimeout,
    SocketUnavailable,
    ConnectionClosed,
    RecvTimeout,
    ResponseTooLarge,
    DisallowedEgressAddress,
} || std.mem.Allocator.Error || tls_client.Error || tls12_client.Error;

pub const Options = struct {
    /// Per-origin minimums. Each one requires verified HTTPS and precludes a
    /// second connection using TLS 1.2. Unrelated services keep their defaults.
    require_tls13: bool = false,
    require_hybrid_kex: bool = false,
    require_mldsa: bool = false,
    require_mldsa_issuers: bool = false,
    /// Service label for successful, verified TLS 1.3 handshakes.
    proof_service: outbound_tls_stats.Service = .http,
    /// Trust anchors (DER certs) for TLS verification; required when `url.tls`
    /// unless `insecure_skip_verify` is set.
    trust_anchors: []const []const u8 = &.{},
    /// Exact DER certificates that must never appear in the presented chain.
    /// Windows outbound HTTPS supplies its Disallowed store here.
    disallowed_certs: []const []const u8 = &.{},
    /// Require the Windows native HTTPS chain and CTL policy in addition to
    /// the Zig verifier. Production daemon HTTPS sets this with system roots.
    windows_chain_policy: bool = false,
    /// Skip server-certificate verification (TLS transport only). Intended as a
    /// documented escape hatch for public read-only feeds when a usable system
    /// CA bundle is unavailable; off by default.
    insecure_skip_verify: bool = false,
    /// Set after the first TCP connection succeeds. A caller may retry a
    /// different address only while this remains false; later failures could
    /// follow TLS or application bytes on the wire.
    connect_established: ?*bool = null,
    connect_timeout_ms: u31 = 5000,
    recv_timeout_ms: u31 = 10000,
    max_response_bytes: usize = 512 * 1024,
    /// Optional leaf CRL (DER) forwarded to both TLS clients. Empty/absent is
    /// the historical fail-open ACME/HTTPS posture.
    crl: ?[]const u8 = null,
    /// When true AND `crl` is set, an unusable CRL fails the handshake closed.
    require_crl: bool = false,
    /// Optional pinned CT v1 logs for the TLS 1.3 client. Empty (default) skips
    /// the SCT path so ACME/HTTPS stay byte-identical. TLS 1.2 has no SCT
    /// wire. Required CT verification also rules out a TLS 1.2 retry.
    ct_logs: []const sct.CtLog = &.{},
    enforce_sct: bool = false,
    require_sct: u8 = 0,
    /// Optional RFC 9162 CT v2 log pins for the TLS 1.3 client. Independent of
    /// the v1 fields above. When both are set, both checks run. Null skips v2.
    ct_v2_policy: ?sct_v2.Policy = null,
    /// Borrow a managed policy exclusively for the entire request. The caller
    /// serializes reloads with requests. No fallback to static pins or TLS 1.2.
    ct_v2_store: ?*ct_log_store.Store = null,
    /// When true, reject loopback/private/link-local/reserved egress addresses
    /// immediately before connecting to the pinned target address.
    reject_private_ips: bool = false,

    pub fn ctV2Policy(self: Options, host: []const u8, now: i64) Error!?sct_v2.Policy {
        if (self.ct_v2_store) |store| {
            if (self.ct_v2_policy != null) return error.BadSct;
            return store.policy(host, now) catch return error.BadSct;
        }
        return self.ct_v2_policy;
    }

    pub fn requiresTls13(self: Options) bool {
        return self.require_tls13 or self.require_hybrid_kex or self.require_mldsa or
            self.require_mldsa_issuers or self.require_sct != 0 or self.enforce_sct or
            self.ct_v2_policy != null or self.ct_v2_store != null;
    }

    pub fn validateTransport(self: Options, tls: bool) Error!void {
        if ((self.windows_chain_policy or self.requiresTls13()) and (!tls or self.insecure_skip_verify))
            return error.BadCertificate;
        if (self.require_sct > self.ct_logs.len or (self.enforce_sct and self.ct_logs.len == 0))
            return error.InsufficientScts;
        if (self.ct_v2_policy != null and self.ct_v2_store != null) return error.BadSct;
        if (self.ct_v2_policy) |policy| sct_v2.validatePolicy(policy) catch return error.BadSct;
    }
};

/// Both address families for `host`, from one wait per nameserver. IPv4 and
/// IPv6 literals skip DNS. A nameserver of either family is queried; A and
/// AAAA share the timeout instead of walking the resolver twice.
pub const HostFamilies = struct {
    v4: ?[4]u8 = null,
    v6: ?[16]u8 = null,
};
