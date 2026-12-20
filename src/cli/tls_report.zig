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
        .certificate = s.certificate,
        .certificate_compressed = s.certificate_compressed,
        .alpn = if (binary) null else s.alpn,
        .alpn_hex = if (binary) try std.fmt.bufPrint(&hex, "{x}", .{s.alpn.?}) else null,
        .ech_accepted = s.ech_accepted,
        .early_data_accepted = s.early_data_accepted,
        .resumed = s.resumed,
        .hello_retry_request = s.hello_retry_request,
    });
}

fn writeLine(out: *Writer, data: anytype) !void {
    try std.json.Stringify.value(data, .{}, out);
    try out.writeByte('\n');
}
