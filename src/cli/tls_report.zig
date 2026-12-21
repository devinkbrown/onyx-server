// SPDX-License-Identifier: AGPL-3.0-or-later

//! JSON views of Armor policy and completed client sessions. Numeric IDs are
//! wire values. All lists come from policy, with the same names in both views.
const std = @import("std");
const onyx = @import("onyx_server");
const tls = onyx.crypto.tls;
const Client = onyx.crypto.tls_client.Client;
const transport = @import("tls_transport.zig");
const Writer = std.Io.Writer;

const Algorithm = struct {
    id: u16,
    name: []const u8,
};

const CertificateReport = struct {
    presented_count: u8,
    leaf_not_after_unix: i64,
    ocsp_stapled: bool,
    backend: @TypeOf(@as(Client.VerifiedCertificate, undefined).backend),
    issuer_signature_ids: []const ?u16,
    path_entry_indices: []const u16,
    trust_anchor_index: usize,
};

fn suites(comptime version: tls.ProtocolVersion) []const Algorithm {
    comptime {
        @setEvalBranchQuota(10000);
        var result: []const Algorithm = &.{};
        for (@typeInfo(tls.CipherSuite).@"enum".field_values) |id| {
            const suite: tls.CipherSuite = @fromBackingInt(@intCast(id));
            if (!tls.isAllowed(version, suite)) continue;
            const tag = @tagName(suite);
            var buf: [tag.len]u8 = undefined;
            const name = std.fmt.comptimePrint("{s}", .{std.ascii.upperString(&buf, tag)});
            result = result ++ .{Algorithm{ .id = id, .name = name }};
        }
        return result;
    }
}

const tls13_suites = suites(.tls13);
const tls12_suites = suites(.tls12);

fn group(g: onyx.proto.supported_groups.NamedGroup) Algorithm {
    return .{ .id = g.toInt(), .name = transport.groupName(g.toInt()) };
}

fn scheme(s: onyx.proto.tls_signature_scheme.SignatureScheme) Algorithm {
    return .{ .id = s.toInt(), .name = @tagName(s) };
}

pub fn cipher(s: tls.CipherSuite) Algorithm {
    for (tls13_suites) |entry| if (entry.id == @backingInt(s)) return entry;
    unreachable; // SessionInfo only exposes negotiated, allowed TLS 1.3 suites.
}

pub fn writeCatalog(out: *Writer) !void {
    var groups: [tls.default_groups.len]Algorithm = undefined;
    var ordinary: [tls.default_signature_schemes.len]Algorithm = undefined;
    var verification: [tls.mldsa_schemes.len]Algorithm = undefined;
    for (&groups, tls.default_groups) |*item, g| item.* = group(g);
    for (&ordinary, tls.default_signature_schemes) |*item, s| item.* = scheme(s);
    for (&verification, tls.mldsa_schemes) |*item, s| item.* = scheme(s);
    try writeLine(out, .{
        .schema_version = 1,
        .tls13_suites = tls13_suites,
        .tls12_suites = tls12_suites,
        .tls13_groups = groups,
        .default_signature_schemes = ordinary,
        .mldsa_verification_schemes = verification,
    });
}

/// The CLI authenticates a named X.509 peer. Don't attach its verification
/// result to a PSK, raw key, test bypass or an ECH cover identity.
pub fn checkedSession(client: *const Client) !Client.SessionInfo {
    const session = client.sessionInfo() orelse return error.HandshakeIncomplete;
    if (client.echOffered() and session.ech_accepted != true) return error.EchRejected;
    if (session.certificate == null or session.peer_signature == null) return error.UnverifiedPeer;
    return session;
}

pub fn writeSession(client: *const Client, out: *Writer) !void {
    const s = try checkedSession(client);
    var certificate: ?CertificateReport = null;
    // Zig serializes byte slices as strings. Widen the bounded path indices
    // here so even a path consisting of entry zero is a JSON number array.
    var indices: [onyx.crypto.x509_verify.max_path_certs]u16 = undefined;
    if (s.certificate) |*cert| {
        const count = cert.issuer_signature_count;
        if (count > cert.issuer_signature_ids.len or cert.trust_anchor_index >= client.trust_anchors.len)
            return error.BadCertificate;
        for (cert.path_entry_indices[0..count], 0..) |entry, i| {
            if (entry >= cert.presented_count) return error.BadCertificate;
            indices[i] = entry;
        }
        certificate = .{
            .presented_count = cert.presented_count,
            .leaf_not_after_unix = cert.leaf_not_after_unix,
            .ocsp_stapled = cert.ocsp_stapled,
            .backend = cert.backend,
            .issuer_signature_ids = cert.issuer_signature_ids[0..count],
            .path_entry_indices = indices[0..count],
            .trust_anchor_index = cert.trust_anchor_index,
        };
    }
    // ALPN names are opaque bytes. Preserve non-UTF-8 selections losslessly.
    const binary = if (s.alpn) |p| !std.unicode.utf8ValidateSlice(p) else false;
    var hex: [255 * 2]u8 = undefined;
    try writeLine(out, .{
        .schema_version = 1,
        .protocol = "TLSv1.3",
        .cipher = cipher(s.cipher),
        .group = group(s.group),
        .peer_signature = scheme(s.peer_signature.?),
        .proof_source = s.proof_source,
        .certificate = certificate,
        .certificate_compressed = s.certificate_compressed,
        .alpn = if (binary) null else s.alpn,
        .alpn_hex = if (binary) try std.fmt.bufPrint(&hex, "{x}", .{s.alpn.?}) else null,
        .ech_accepted = s.ech_accepted,
        .early_data_accepted = s.early_data_accepted,
        .resumed = s.resumed,
        .hello_retry_request = s.hello_retry_request,
    });
}

/// Bounded operational diagnostics for `s_client -json`. Values in this
/// contract are intentionally enums: they cannot include a host, path,
/// certificate name, error string, or other caller/peer input.
pub const DiagnosticStage = enum {
    configuration,
    input,
    connect,
    handshake,
    verification,
    report,
};

pub const DiagnosticClass = enum {
    invalid_input,
    resource,
    transport,
    peer_refusal,
    protocol,
    trust,
    identity,
    policy,
    ech,
    output,
    internal,
};

pub fn writeFailure(out: *Writer, stage: DiagnosticStage, class: DiagnosticClass) !void {
    try writeLine(out, .{
        .schema_version = 1,
        .status = "error",
        .stage = stage,
        .class = class,
    });
}

/// Map implementation errors into a stable, privacy-safe diagnostic class.
/// Error names are inspected only for classification and are never serialized.
pub fn classifyFailure(stage: DiagnosticStage, err: anyerror) DiagnosticClass {
    switch (err) {
        error.OutOfMemory => return .resource,
        error.WriteFailed => return if (stage == .report) .output else .transport,
        error.EchNotUsable, error.EchRejected, error.EchInconsistent, error.NoRetryConfigs, error.RetryExhausted => return .ech,
        error.TlsAlert => return .peer_refusal,
        error.CertificateNameMismatch => return .identity,
        error.IssuerSignaturePolicy,
        error.BadGroupConfig,
        error.UnsupportedGroup,
        error.UnsupportedCipherSuite,
        error.UnsupportedSignatureScheme,
        error.ProtocolVersion,
        error.NoApplicationProtocol,
        => return .policy,
        error.UnknownCa,
        error.BindingExpired,
        error.NotYetValid,
        error.Expired,
        error.CertificateRevoked,
        error.BadCertificate,
        error.BadSignature,
        => return .trust,
        error.ConnectionClosed,
        error.ConnectionRefused,
        error.ConnectionResetByPeer,
        error.NetworkUnreachable,
        error.HostUnreachable,
        error.TimedOut,
        error.Timeout,
        error.ConnectTimeout,
        error.ConnectionTimedOut,
        error.EndOfStream,
        => return .transport,
        else => {},
    }
    return switch (stage) {
        .configuration, .input => .invalid_input,
        .connect => .transport,
        .handshake => .protocol,
        .verification => .trust,
        .report => .output,
    };
}

pub fn isVerificationFailure(err: anyerror) bool {
    return switch (err) {
        error.CertificateNameMismatch,
        error.IssuerSignaturePolicy,
        error.UnknownCa,
        error.BindingExpired,
        error.NotYetValid,
        error.Expired,
        error.CertificateRevoked,
        error.BadCertificate,
        error.BadSignature,
        error.EmptyCertificateChain,
        => true,
        else => false,
    };
}

fn writeLine(out: *Writer, data: anytype) !void {
    try std.json.Stringify.value(data, .{}, out);
    try out.writeByte('\n');
}

test "s_client diagnostic schema is stable and classifies issuer policy, peer, and output errors" {
    const testing = std.testing;
    try testing.expect(isVerificationFailure(error.BindingExpired));
    try testing.expectEqual(DiagnosticClass.trust, classifyFailure(.verification, error.BindingExpired));
    try testing.expectEqual(DiagnosticClass.transport, classifyFailure(.verification, error.Timeout));
    try testing.expectEqual(DiagnosticClass.transport, classifyFailure(.handshake, error.Timeout));
    try testing.expectEqual(DiagnosticClass.ech, classifyFailure(.verification, error.NoRetryConfigs));
    try testing.expectEqual(DiagnosticClass.ech, classifyFailure(.handshake, error.RetryExhausted));
    try testing.expectEqual(DiagnosticClass.peer_refusal, classifyFailure(.handshake, error.TlsAlert));
    try testing.expectEqual(DiagnosticClass.output, classifyFailure(.report, error.WriteFailed));
    try testing.expectEqual(DiagnosticClass.transport, classifyFailure(.handshake, error.WriteFailed));
    try testing.expectEqual(DiagnosticClass.identity, classifyFailure(.verification, error.CertificateNameMismatch));
    try testing.expectEqual(DiagnosticClass.trust, classifyFailure(.verification, error.UnknownCa));
    try testing.expectEqual(DiagnosticClass.policy, classifyFailure(.verification, error.IssuerSignaturePolicy));
    try testing.expect(isVerificationFailure(error.CertificateNameMismatch));
    try testing.expect(isVerificationFailure(error.UnknownCa));
    try testing.expect(isVerificationFailure(error.IssuerSignaturePolicy));
    try testing.expectEqual(DiagnosticClass.invalid_input, classifyFailure(.configuration, error.Usage));
    try testing.expectEqual(DiagnosticClass.invalid_input, classifyFailure(.input, error.FileNotFound));
    try testing.expectEqual(DiagnosticClass.transport, classifyFailure(.connect, error.ConnectionRefused));

    var aw = Writer.Allocating.init(testing.allocator);
    defer aw.deinit();
    try writeFailure(&aw.writer, .handshake, .peer_refusal);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, aw.written(), .{});
    defer parsed.deinit();
    try testing.expectEqual(@as(i64, 1), parsed.value.object.get("schema_version").?.integer);
    try testing.expectEqualStrings("error", parsed.value.object.get("status").?.string);
    try testing.expectEqualStrings("handshake", parsed.value.object.get("stage").?.string);
    try testing.expectEqualStrings("peer_refusal", parsed.value.object.get("class").?.string);
    try testing.expectEqual(@as(usize, 4), parsed.value.object.count());
}
