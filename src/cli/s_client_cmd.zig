// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `armor s_client` — standalone TLS 1.3 client over the Armor `tls_client`
//! engine and a real TCP socket. It completes the handshake (full chain and
//! hostname verification against `-CAfile`, stapled-OCSP verification, optional
//! ECH and delegated credentials), prints the negotiated session, then relays
//! stdin to the server and the server's application data to stdout until either
//! side closes. Not the daemon reactor.
//!
//! The engine reports the group and peer signature after Finished.
//! The engine records the verified OCSP result. The transcript provides
//! uncompressed certificate details for the interactive display only.
//!
//! On stdin EOF the client emits a `close_notify` alert (RFC 8446 §6.1),
//! half-closes TCP, and keeps reading until the server closes.

const std = @import("std");
const builtin = @import("builtin");
const onyx_server = @import("onyx_server");
const common = @import("common.zig");
const transport = @import("tls_transport.zig");
const x509_cmd = @import("x509_cmd.zig");

const tls_client = onyx_server.crypto.tls_client;
const tls_server = onyx_server.crypto.tls_server;
const tls_policy = onyx_server.crypto.tls;
const ct_list = @import("ct_list_cmd.zig");
const ech_connect = @import("ech_connect.zig");
const ct_log_list = onyx_server.crypto.ct_log_list;
const x509 = onyx_server.crypto.x509;
const report = @import("tls_report.zig");
const acme_cli = onyx_server.daemon.acme_cli;

const Allocator = std.mem.Allocator;
const Writer = common.Writer;
const net = std.Io.net;

pub const max_ech_file_bytes: usize = 64 * 1024;

pub const Input = union(enum) {
    /// Interactive: relay the process's stdin (poll(2) based; POSIX only).
    stdin,
    /// Send these bytes, half-close, and print the reply (tests, scripting).
    bytes: []const u8,
    /// Handshake and summary only (`-brief`).
    none,
    /// Write a single JSON object after a verified handshake. Never relay.
    json,
};

pub const Options = struct {
    connect: ?[]const u8 = null,
    server_name: ?[]const u8 = null,
    name: ?[]const u8 = null,
    ca_file: []const u8 = "",
    alpn: ?[]const u8 = null,
    groups: ?transport.Groups = null,
    initial_share_count: ?usize = null,
    ech_file: ?[]const u8 = null,
    ech_resolver: ech_connect.Settings = .{},
    offer_dc: bool = false,
    offer_certificate_compression: bool = false,
    middlebox_compat: bool = false,
    require_mldsa: bool = false,
    require_mldsa_issuers: bool = false,
    ct_list_file: ?[]const u8 = null,
    ct_authority_file: ?[]const u8 = null,
    ct_checkpoint: ?ct_log_list.Checkpoint = null,
    ct_min_logs: u8 = 1,
    /// On stdin EOF keep the connection open (no TCP half-close) and wait for
    /// the server to close, like `openssl s_client -ign_eof`.
    ign_eof: bool = false,
    input: Input = .stdin,
};

pub fn usage(w: *Writer) Writer.Error!void {
    try w.writeAll(
        \\usage: armor s_client -connect host:port -CAfile <bundle> [options]
        \\  -connect host:port   TCP endpoint (use [address]:port for IPv6)
        \\  -CAfile <bundle>     PEM trust anchors (required)
        \\  -servername <dns>    SNI and verified name (default is the connect host)
        \\  -name <dns>          override both names, including -servername
        \\  -groups g1:g2        ordered groups from X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512, MLKEM768, MLKEM1024, X25519, P-256
        \\  -initial-shares <0..4> number of first groups to send as key shares (0=none, default=all)
        \\  -require-mldsa       require an ML-DSA handshake signature (excludes -dc)
        \\  -require-mldsa-issuers require ML-DSA signatures on certificates in the validated path
        \\  -alpn p1,p2          offer ALPN protocols in preference order
        \\  -ech <file>          require ECH using a binary or base64 ECHConfigList
        \\  -ech-dot <ip:port>  require ECH via a validating DNS-over-TLS resolver
        \\  -ech-resolver-name <dns> verify this resolver name, without OS lookup
        \\  -ech-resolver-ca <file> PEM trust anchors for the resolver
        \\  -ech-service irc|https  use SVCB or HTTPS for the original -connect name
        \\  All four resolver flags and matching -alpn are required together.
        \\  Resolver mode excludes -ech, -name and -servername.
        \\  -dc                  offer delegated credentials
        \\  -cert-compression    offer TLS certificate compression
        \\  -middlebox-compat   send the TLS 1.3 compatibility CCS
        \\  -ct-list <file>      signed CT v2 compact list (requires authority and checkpoint)
        \\  -ct-authority <file> DER SPKI of the CT list signing authority
        \\  -ct-checkpoint <v:d> trusted prior version and payload SHA-256 hex
        \\  -ct-min-logs <1..24> require at least this many distinct CT logs (default 1)
        \\  -ign_eof             keep reading after stdin closes
        \\  -brief               print the session and exit without relaying stdin
        \\  -json                print one verified session as JSON and exit
        \\
        \\By default, print the verified session and relay application data.
        \\Use -groups X25519MLKEM768 to require hybrid key exchange independently
        \\of the certificate signature. See "armor ciphers" for supported values.
        \\CT checkpoint state is not stored by the client; retain trusted version/hash values externally.
        \\
    );
}

pub fn parseArgs(args: []const []const u8) common.Error!Options {
    var opts = Options{};
    var ct_min_logs_seen = false;
    var cur = common.ArgCursor{ .args = args };
    while (cur.next()) |a| {
        if (std.mem.eql(u8, a, "-connect")) {
            opts.connect = try cur.value();
        } else if (std.mem.eql(u8, a, "-servername")) {
            opts.server_name = try cur.value();
        } else if (std.mem.eql(u8, a, "-name")) {
            opts.name = try cur.value();
        } else if (std.mem.eql(u8, a, "-CAfile")) {
            opts.ca_file = try cur.value();
        } else if (std.mem.eql(u8, a, "-ct-list")) {
            if (opts.ct_list_file != null) return error.Usage;
            opts.ct_list_file = try cur.value();
        } else if (std.mem.eql(u8, a, "-ct-authority")) {
            if (opts.ct_authority_file != null) return error.Usage;
            opts.ct_authority_file = try cur.value();
        } else if (std.mem.eql(u8, a, "-ct-checkpoint")) {
            if (opts.ct_checkpoint != null) return error.Usage;
            opts.ct_checkpoint = try ct_list.parseCtCheckpoint(try cur.value());
        } else if (std.mem.eql(u8, a, "-ct-min-logs")) {
            if (ct_min_logs_seen) return error.Usage;
            opts.ct_min_logs = try ct_list.parseCtMinLogs(try cur.value());
            ct_min_logs_seen = true;
        } else if (std.mem.eql(u8, a, "-groups")) {
            if (opts.groups != null) return error.Usage;
            opts.groups = try transport.Groups.parse(try cur.value());
        } else if (std.mem.eql(u8, a, "-initial-shares")) {
            if (opts.initial_share_count != null) return error.Usage;
            opts.initial_share_count = try parseInitialShareCount(try cur.value());
        } else if (std.mem.eql(u8, a, "-alpn")) {
            opts.alpn = try cur.value();
        } else if (ech_connect.Settings.isFlag(a)) {
            try opts.ech_resolver.add(a, try cur.value());
        } else if (std.mem.eql(u8, a, "-ech")) {
            opts.ech_file = try cur.value();
        } else if (std.mem.eql(u8, a, "-require-mldsa")) {
            opts.require_mldsa = true;
        } else if (std.mem.eql(u8, a, "-require-mldsa-issuers")) {
            opts.require_mldsa_issuers = true;
        } else if (std.mem.eql(u8, a, "-dc")) {
            opts.offer_dc = true;
        } else if (std.mem.eql(u8, a, "-cert-compression")) {
            opts.offer_certificate_compression = true;
        } else if (std.mem.eql(u8, a, "-middlebox-compat")) {
            opts.middlebox_compat = true;
        } else if (std.mem.eql(u8, a, "-ign_eof")) {
            opts.ign_eof = true;
        } else if (std.mem.eql(u8, a, "-brief")) {
            if (opts.input != .json) opts.input = .none;
        } else if (std.mem.eql(u8, a, "-json")) {
            opts.input = .json;
        } else {
            return error.Usage;
        }
    }
    if (opts.require_mldsa and opts.offer_dc) return error.Usage;
    if (opts.input == .json and opts.ign_eof) return error.Usage;
    if (ct_min_logs_seen and opts.ct_list_file == null) return error.Usage;
    try validateCtInputs(opts);
    try opts.ech_resolver.validate(opts);
    const configured_group_count = if (opts.groups) |groups| groups.count else tls_server.default_groups.len;
    if (opts.initial_share_count) |count| if (count > configured_group_count) return error.Usage;
    return opts;
}

fn validateCtInputs(opts: Options) common.Error!void {
    if (opts.ct_list_file) |file| {
        const authority = opts.ct_authority_file orelse return error.Usage;
        const checkpoint = opts.ct_checkpoint orelse return error.Usage;
        if (file.len == 0 or authority.len == 0 or checkpoint.version == 0 or
            opts.ct_min_logs == 0 or opts.ct_min_logs > onyx_server.crypto.sct_v2.max_logs) return error.Usage;
    } else if (opts.ct_authority_file != null or opts.ct_checkpoint != null or opts.ct_min_logs != 1) {
        return error.Usage;
    }
}

fn parseInitialShareCount(text: []const u8) common.Error!usize {
    if (text.len == 0) return error.Usage;
    var count: usize = 0;
    for (text) |byte| {
        if (byte < '0' or byte > '9') return error.Usage;
        count = count * 10 + (byte - '0');
        if (count > tls_policy.max_groups) return error.Usage;
    }
    return count;
}

pub fn run(gpa: Allocator, io: std.Io, opts: Options, out: *Writer) !void {
    return runWithDiagnostics(gpa, io, opts, out, null);
}

/// Run with an optional diagnostic writer. `null` writes diagnostics to stderr;
/// the injectable writer keeps the operational JSON contract directly testable.
pub fn runWithDiagnostics(gpa: Allocator, io: std.Io, opts: Options, out: *Writer, diagnostic_out: ?*Writer) !void {
    var stage: report.DiagnosticStage = .configuration;
    runInner(gpa, io, opts, out, &stage) catch |err| {
        if (opts.input == .json) {
            writeDiagnostic(io, diagnostic_out, stage, report.classifyFailure(stage, err));
        }
        return err;
    };
}

fn runInner(gpa: Allocator, io: std.Io, opts: Options, out: *Writer, stage: *report.DiagnosticStage) !void {
    try validateCtInputs(opts);
    try opts.ech_resolver.validate(opts);
    const spec = opts.connect orelse return error.Usage;
    if (opts.ca_file.len == 0) return error.Usage;
    const hp = transport.splitHostPort(spec) catch return error.Usage;
    if (hp.port == 0) return error.Usage;
    // tls_client sends and verifies one name (RFC 6066 §3 SNI, RFC 6125
    // matching), so `-name` overrides `-servername`, which defaults to the
    // connect host.
    const verify_name = opts.name orelse opts.server_name orelse hp.host;

    var verified_ct: ?ct_log_list.Verified = null;
    defer if (verified_ct) |*verified| verified.deinit();

    stage.* = .input;
    const bundle_text = try common.readInput(gpa, io, opts.ca_file);
    defer gpa.free(bundle_text);
    var anchors = try acme_cli.loadTrustAnchors(gpa, bundle_text);
    defer {
        for (anchors.items) |a| gpa.free(a);
        anchors.deinit(gpa);
    }
    if (anchors.items.len == 0) return error.NoMatchingIssuer;
    const view = try gpa.alloc([]const u8, anchors.items.len);
    defer gpa.free(view);
    for (anchors.items, 0..) |a, i| view[i] = a;

    var alpn_storage: [transport.max_alpn][]const u8 = undefined;
    stage.* = .configuration;
    const alpn: []const []const u8 = if (opts.alpn) |text| try transport.splitAlpn(text, &alpn_storage) else &.{};

    stage.* = .input;
    const ech_list: ?[]u8 = if (opts.ech_file) |p| try readEchConfigList(gpa, io, p) else null;
    defer if (ech_list) |l| gpa.free(l);

    // Read every potentially blocking input first (notably -CAfile -). The
    // signed-list verification and current-time checks below then sit directly
    // on the path to dialing the endpoint.
    const now = if (opts.ct_list_file) |list_path| blk: {
        const compact = try ct_list.readCtCompactList(gpa, io, list_path);
        defer gpa.free(compact);
        const authority = try ct_list.readCtAuthority(gpa, io, opts.ct_authority_file.?);
        defer gpa.free(authority);
        const checked_at = common.wallClockSeconds();
        verified_ct = try ct_log_list.verify(gpa, compact, .{
            .authority_spki_der = authority,
            .audience = verify_name,
            .min_distinct_logs = opts.ct_min_logs,
        }, checked_at, opts.ct_checkpoint.?);
        break :blk checked_at;
    } else common.wallClockSeconds();
    const ct_v2_policy = if (verified_ct) |*verified| try verified.policy(verify_name, now) else null;

    stage.* = .configuration;
    const options: tls_client.Options = .{
        .server_name = verify_name,
        .now_unix_seconds = now,
        .ct_v2_policy = ct_v2_policy,
        .require_mldsa = opts.require_mldsa,
        .cert_signature_schemes = if (opts.require_mldsa_issuers) &tls_policy.mldsa_schemes else null,
        .enforce_cert_signature_schemes = opts.require_mldsa_issuers,
        .trust_anchors = view,
        .alpn_protocols = alpn,
        .groups = if (opts.groups) |*groups| groups.slice() else &tls_server.default_groups,
        .initial_share_count = opts.initial_share_count,
        .ech_config_list = ech_list,
        .require_ech = ech_list != null,
    };
    if (opts.ech_resolver.profile) |profile| {
        const saved = if (verified_ct) |*v| v else null;
        var selection = try ech_connect.lookup(gpa, io, opts.ech_resolver, options, hp.port, saved, stage);
        defer selection.deinit();
        const attempt = &selection.provisioner;
        try attempt.setOffers(opts.offer_certificate_compression, opts.offer_dc);
        var reader: transport.RecordReader = .{};
        defer reader.deinit(gpa);
        const socket = try ech_connect.establish(gpa, io, attempt, profile, saved, opts.middlebox_compat, &reader, stage);
        defer socket.close();
        const established = attempt.establishedClient() orelse return error.BadState;
        if (opts.input != .json) try out.writeAll("CONNECTED (verified ECH)\n");
        return reportAndRelay(gpa, io, opts, out, stage, socket.stream, established, &reader);
    }

    var client = try tls_client.Client.init(gpa, options);
    defer client.deinit();
    if (opts.offer_certificate_compression) client.offerCertCompression();
    if (opts.offer_dc) client.offerDelegatedCredentials();

    stage.* = .connect;
    if (verified_ct) |*verified| _ = try verified.policy(verify_name, common.wallClockSeconds());
    const stream = try transport.connect(io, hp.host, hp.port);
    defer stream.close(io);
    if (opts.input != .json) {
        try common.writeDisplayLine(out, "CONNECTED ", spec);
        try out.flush();
    }

    // One reader spans handshake and relay: records the server sent right
    // after its Finished (0.5-RTT data, RFC 8446 §4.4.4 / §2.3) may share a
    // TCP segment with the handshake flight and must not be dropped.
    var rr: transport.RecordReader = .{};
    defer rr.deinit(gpa);
    stage.* = .handshake;
    handshake(gpa, io, stream, &client, &rr, .{
        .require_ech = ech_list != null,
        .middlebox_compat = opts.middlebox_compat,
    }) catch |err| {
        if (report.isVerificationFailure(err)) stage.* = .verification;
        if (opts.input == .json) return err;
        switch (err) {
            error.EchNotUsable => try out.writeAll("ECH       : no usable ECHConfig in -ech file; ClientHello not sent\n"),
            error.EchRejected => try writeEchRejection(&client, out),
            else => {},
        }
        try out.flush();
        return err;
    };
    stage.* = .verification;
    if (verified_ct) |*verified| _ = try verified.policy(verify_name, common.wallClockSeconds());
    return reportAndRelay(gpa, io, opts, out, stage, stream, &client, &rr);
}

fn reportAndRelay(gpa: Allocator, io: std.Io, opts: Options, out: *Writer, stage: *report.DiagnosticStage, stream: net.Stream, client: *tls_client.Client, rr: *transport.RecordReader) !void {
    if (opts.input == .json) {
        _ = try report.checkedSession(client);
        stage.* = .report;
        var record = Writer.Allocating.init(gpa);
        defer record.deinit();
        try report.writeSession(client, &record.writer);
        try out.writeAll(record.written());
    } else {
        try writeSession(client, out);
    }
    try out.flush();

    switch (opts.input) {
        .none, .json => sendCloseNotify(gpa, io, stream, client),
        .bytes => |b| try relayBytes(gpa, io, stream, client, rr, b, out),
        .stdin => try relayStdin(gpa, io, stream, client, rr, opts.ign_eof, out),
    }
}

fn writeDiagnostic(io: std.Io, diagnostic_out: ?*Writer, stage: report.DiagnosticStage, class: report.DiagnosticClass) void {
    if (diagnostic_out) |w| {
        report.writeFailure(w, stage, class) catch {};
        w.flush() catch {};
        return;
    }
    var buffer: [256]u8 = undefined;
    var stderr = std.Io.File.stderr().writerStreaming(io, &buffer);
    report.writeFailure(&stderr.interface, stage, class) catch {};
    stderr.interface.flush() catch {};
}

pub fn writeUsageDiagnostic(io: std.Io) void {
    writeDiagnostic(io, null, .configuration, .invalid_input);
}

/// Detect JSON mode without mistaking a value such as `-CAfile -json` for the
/// JSON switch. This is also used by the top-level exit mapper after parsing
/// has failed, when no `Options` value exists.
pub fn requestsJsonOutput(args: []const []const u8) bool {
    var i: usize = 0;
    while (i < args.len) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-connect") or
            std.mem.eql(u8, arg, "-servername") or
            std.mem.eql(u8, arg, "-name") or
            std.mem.eql(u8, arg, "-CAfile") or
            std.mem.eql(u8, arg, "-ct-list") or
            std.mem.eql(u8, arg, "-ct-authority") or
            std.mem.eql(u8, arg, "-ct-checkpoint") or
            std.mem.eql(u8, arg, "-ct-min-logs") or
            std.mem.eql(u8, arg, "-groups") or
            std.mem.eql(u8, arg, "-initial-shares") or
            std.mem.eql(u8, arg, "-alpn") or
            ech_connect.Settings.isFlag(arg) or
            std.mem.eql(u8, arg, "-ech"))
        {
            i += @min(2, args.len - i);
            continue;
        }
        if (std.mem.eql(u8, arg, "-json")) return true;
        i += 1;
    }
    return false;
}

pub const HandshakeOptions = struct {
    /// The caller supplied an ECHConfigList, so ECH is mandatory: a list with
    /// no usable config must not fall back to a cleartext inner SNI, and a
    /// server rejection must abort (RFC 9849 §6.1.6).
    require_ech: bool = false,
    /// Send the optional RFC 9846 Appendix E.4 compatibility CCS before the
    /// client's second flight. Disabled by default.
    middlebox_compat: bool = false,
};

/// Drive the handshake over `stream`, one record at a time. On an engine
/// failure the matching fatal alert is sent before the error returns. Records
/// after the server Finished stay in `rr` for the caller.
///
/// With `require_ech`, fails with `error.EchNotUsable` before anything is
/// written when `tls_client` found no usable ECHConfig (it would otherwise
/// send an ordinary ClientHello carrying the real SNI), and with
/// `error.EchRejected` after sending an `ech_required` alert when the server
/// rejected ECH: then only the ECHConfig `public_name` was authenticated, so
/// the connection must not be used for the requested name (RFC 9849 §6.1.6).
pub fn handshake(gpa: Allocator, io: std.Io, stream: net.Stream, client: *tls_client.Client, rr: *transport.RecordReader, hs: HandshakeOptions) !void {
    if (hs.middlebox_compat and client.early_data != null) return error.UnsupportedEarlyDataWithMiddleboxCompat;
    {
        const hello = try client.start();
        defer gpa.free(hello);
        if (hs.require_ech and !client.echOffered()) return error.EchNotUsable;
        try transport.sendAll(io, stream, hello);
    }
    var ccs_pending = hs.middlebox_compat;
    while (!client.transportHandshakeDone()) {
        const rec = try transport.readRecord(gpa, io, stream, rr) orelse return error.ConnectionClosed;
        const result = client.feed(rec) catch |err| {
            if (client.takeAlert(err)) |alert| {
                defer gpa.free(alert);
                transport.sendAll(io, stream, alert) catch {};
            }
            return err;
        };
        switch (result) {
            .need_more => {},
            .bytes_to_send => |b| {
                defer gpa.free(b);
                if (ccs_pending) {
                    const ccs = [_]u8{ 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 };
                    try transport.sendAll(io, stream, &ccs);
                    ccs_pending = false;
                }
                try transport.sendAll(io, stream, b);
            },
        }
    }
    // RFC 9849 §6.1.6: after a rejection the handshake authenticated only the
    // outer public_name; the client MUST abort with ech_required.
    if (client.echRejectionReady()) {
        if (client.takeAlert(error.EchRejected)) |alert| {
            defer gpa.free(alert);
            transport.sendAll(io, stream, alert) catch {};
        }
        return error.EchRejected;
    }
    // Whole records were fed one at a time, so the engine holds nothing back.
    if (client.pendingBytes().len != 0) return error.UnexpectedRecord;
}

/// Report an ECH rejection: the inner name was never authenticated, and the
/// server's retry_configs (authenticated by the public_name certificate,
/// RFC 9849 §6.1.6) are printed in the DNS HTTPS `ech=` base64 form for a
/// retry with `-ech`.
fn writeEchRejection(client: *const tls_client.Client, out: *Writer) !void {
    try out.writeAll("ECH       : rejected by server; aborted with ech_required (inner name not verified)\n");
    if (client.echRetryConfigs()) |rc| {
        try out.writeAll("retry_configs: ");
        try std.base64.standard.Encoder.encodeWriter(out, rc);
        try out.writeByte('\n');
    } else {
        try out.writeAll("retry_configs: (none)\n");
    }
}

const Step = enum { more, closed };

/// Decrypt one record and act on it.
fn onRecord(gpa: Allocator, io: std.Io, stream: net.Stream, client: *tls_client.Client, rec: []const u8, out: *Writer) !Step {
    const read = client.decryptApp(rec) catch |err| switch (err) {
        error.EndOfStream => {
            try out.writeAll("\nclosed by peer (close_notify)\n");
            return .closed;
        },
        error.TlsAlert => {
            const alert = client.last_alert;
            if (alert) |al| {
                if (al.description == .close_notify) {
                    try out.writeAll("\nclosed by peer (close_notify)\n");
                    return .closed;
                }
                if (al.description.isUnknown()) {
                    try out.print("\npeer alert: unknown({d})\n", .{@backingInt(al.description)});
                } else {
                    try out.print("\npeer alert: {s}\n", .{@tagName(al.description)});
                }
            }
            return err;
        },
        else => {
            if (client.takeAlert(err)) |alert| {
                defer gpa.free(alert);
                transport.sendAll(io, stream, alert) catch {};
            }
            return err;
        },
    };
    switch (read) {
        .application_data => |pt| {
            defer gpa.free(pt);
            try out.writeAll(pt);
            try out.flush();
        },
        .control => {},
    }
    // A server KeyUpdate(update_requested) queues our KeyUpdate reply.
    if (try client.takePendingSend()) |reply| {
        defer gpa.free(reply);
        try transport.sendAll(io, stream, reply);
    }
    return .more;
}

fn sendCloseNotify(gpa: Allocator, io: std.Io, stream: net.Stream, client: *tls_client.Client) void {
    const cn = client.closeNotify() catch return;
    defer gpa.free(cn);
    transport.sendAll(io, stream, cn) catch {};
}

/// Send `bytes`, send close_notify + half-close, and print everything until the server closes.
pub fn relayBytes(gpa: Allocator, io: std.Io, stream: net.Stream, client: *tls_client.Client, rr: *transport.RecordReader, bytes: []const u8, out: *Writer) !void {
    if (bytes.len != 0) {
        const sealed = try client.encrypt(bytes);
        defer gpa.free(sealed);
        try transport.sendAll(io, stream, sealed);
    }
    sendCloseNotify(gpa, io, stream, client);
    stream.shutdown(io, .send) catch {};
    while (try transport.readRecord(gpa, io, stream, rr)) |rec| {
        if (try onRecord(gpa, io, stream, client, rec, out) == .closed) return;
    }
}

/// Interactive relay: poll(2) over the socket and stdin.
pub fn relayStdin(gpa: Allocator, io: std.Io, stream: net.Stream, client: *tls_client.Client, rr: *transport.RecordReader, ign_eof: bool, out: *Writer) !void {
    if (comptime builtin.os.tag == .windows) return error.NotImplemented;
    const posix = std.posix;
    const stdin_fd = std.Io.File.stdin().handle;
    while (try rr.next()) |rec| {
        if (try onRecord(gpa, io, stream, client, rec, out) == .closed) return;
    }
    var fds = [_]posix.pollfd{
        .{ .fd = stream.socket.handle, .events = posix.POLL.IN, .revents = 0 },
        .{ .fd = stdin_fd, .events = posix.POLL.IN, .revents = 0 },
    };
    var nfds: usize = 2;
    var scratch: [16 * 1024]u8 = undefined;
    while (true) {
        _ = try posix.poll(fds[0..nfds], -1);
        if (fds[0].revents != 0) {
            const n = try transport.readSome(io, stream, &scratch);
            if (n == 0) {
                if (rr.hasPartial()) return error.TruncatedRecord;
                try out.writeAll("\nconnection closed by peer\n");
                return;
            }
            try rr.push(gpa, scratch[0..n]);
            while (try rr.next()) |rec| {
                if (try onRecord(gpa, io, stream, client, rec, out) == .closed) return;
            }
        }
        if (nfds == 2 and fds[1].revents != 0) {
            const n = posix.read(stdin_fd, &scratch) catch 0;
            if (n == 0) {
                if (!ign_eof) {
                    sendCloseNotify(gpa, io, stream, client);
                    stream.shutdown(io, .send) catch {};
                }
                nfds = 1;
            } else {
                const sealed = try client.encrypt(scratch[0..n]);
                defer gpa.free(sealed);
                try transport.sendAll(io, stream, sealed);
            }
        }
    }
}

/// Read an ECHConfigList file: raw bytes (2-byte length covering the rest) or
/// base64 text (the DNS HTTPS `ech=` form `armor ech-gen` prints).
pub fn readEchConfigList(gpa: Allocator, io: std.Io, path: []const u8) ![]u8 {
    const raw = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(max_ech_file_bytes));
    errdefer gpa.free(raw);
    if (raw.len >= 2 and @as(usize, std.mem.readInt(u16, raw[0..2], .big)) + 2 == raw.len) return raw;
    const text = std.mem.trim(u8, raw, " \t\r\n");
    const dec = std.base64.standard.Decoder;
    const n = dec.calcSizeForSlice(text) catch return error.BadEchConfigList;
    const list = try gpa.alloc(u8, n);
    errdefer gpa.free(list);
    dec.decode(list, text) catch return error.BadEchConfigList;
    if (list.len < 2 or @as(usize, std.mem.readInt(u16, list[0..2], .big)) + 2 != list.len) return error.BadEchConfigList;
    gpa.free(raw);
    return list;
}

/// Drive a ClientHello / server flight / client Finished exchange against an
/// in-memory `tls_server.Server` (no socket).
pub fn handshakeInMemory(
    gpa: Allocator,
    server: *tls_server.Server,
    client: *tls_client.Client,
) !void {
    const ch = try client.start();
    defer gpa.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.HandshakeIncomplete,
    };
    defer gpa.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.HandshakeIncomplete,
    };
    defer gpa.free(cfin);
    switch (try server.feed(cfin)) {
        .bytes_to_send => |b| gpa.free(b),
        .need_more => {},
    }
    if (!client.handshakeDone()) return error.HandshakeIncomplete;
}

/// What the verified transcript says about the server's flight.
pub const TranscriptInfo = struct {
    /// Body of the server Certificate message (RFC 8446 §4.4.2), if sent
    /// uncompressed.
    certificate: ?[]const u8 = null,
    compressed_certificate: bool = false,
};

/// Locate certificate messages in the verified handshake transcript.
pub fn scanTranscript(t: []const u8) TranscriptInfo {
    var off: usize = 0;
    while (off + 4 <= t.len) {
        const typ = t[off];
        const len: usize = std.mem.readInt(u24, t[off + 1 ..][0..3], .big);
        if (off + 4 + len > t.len) break;
        const body = t[off + 4 ..][0..len];
        switch (typ) {
            // The first certificate flight belongs to the server. A later
            // client Certificate (possibly empty) must never replace it.
            11 => return .{ .certificate = body },
            25 => return .{ .compressed_certificate = true },
            else => {},
        }
        off += 4 + len;
    }
    return .{};
}

/// Iterates a Certificate message body's CertificateEntry list.
pub const CertIterator = struct {
    list: []const u8,
    off: usize = 0,

    pub fn init(body: []const u8) ?CertIterator {
        if (body.len < 1) return null;
        const ctx_len: usize = body[0];
        if (body.len < 1 + ctx_len + 3) return null;
        const p = 1 + ctx_len;
        const list_len: usize = std.mem.readInt(u24, body[p..][0..3], .big);
        if (body.len != p + 3 + list_len) return null;
        return .{ .list = body[p + 3 ..] };
    }

    pub fn next(self: *CertIterator) ?[]const u8 {
        const l = self.list;
        if (self.off + 3 > l.len) return null;
        const der_len: usize = std.mem.readInt(u24, l[self.off..][0..3], .big);
        const der_start = self.off + 3;
        if (der_start + der_len + 2 > l.len) return null;
        const ext_len: usize = std.mem.readInt(u16, l[der_start + der_len ..][0..2], .big);
        const ext_start = der_start + der_len + 2;
        if (ext_start + ext_len > l.len) return null;
        self.off = ext_start + ext_len;
        return l[der_start..][0..der_len];
    }
};

pub fn writeSession(client: *const tls_client.Client, out: *Writer) !void {
    const session = try report.checkedSession(client);
    const info = scanTranscript(client.transcript.items);
    try out.writeAll("Protocol  : TLSv1.3\n");
    try out.print("Cipher    : {s}\n", .{report.cipher(session.cipher).name});
    const g = session.group.toInt();
    try out.print("Group     : {s} (0x{x:0>4})\n", .{ transport.groupName(g), g });
    try out.print("Peer signature: {s}\n", .{@tagName(session.peer_signature.?)});
    try common.writeDisplayLine(out, "SNI       : ", client.server_name);
    try common.writeDisplayLine(out, "ALPN      : ", session.alpn orelse "(none)");
    try out.print("ECH       : {s}\n", .{if (session.ech_accepted == true) "accepted" else "not offered"});
    if (client.offer_delegated_credential) {
        try out.print("Delegated : {s}\n", .{if (session.proof_source == .delegated_credential) "used (CertificateVerify by DC key)" else "not presented"});
    }

    if (info.certificate) |body| {
        try out.writeAll("Certificate chain\n");
        if (CertIterator.init(body)) |it_init| {
            var it = it_init;
            var i: usize = 0;
            while (it.next()) |der| : (i += 1) {
                const cert = x509.parse(der) catch {
                    try out.print(" {d} <unparsable certificate>\n", .{i});
                    continue;
                };
                try out.print(" {d} s:", .{i});
                try x509_cmd.writeNameTlv(cert.subject_der, out);
                try out.writeAll("\n   i:");
                try x509_cmd.writeNameTlv(cert.issuer_der, out);
                try out.print("\n   v:{d} .. {d}\n", .{ cert.not_before.epoch_seconds, cert.not_after.epoch_seconds });
            }
        }
    } else if (info.compressed_certificate) {
        try out.print("Certificate chain: {d} presented (compressed, RFC 8879)\n", .{session.certificate.?.presented_count});
    } else {
        try out.writeAll("Certificate chain: details unavailable\n");
    }
    try out.print("OCSP      : {s}\n", .{if (session.certificate.?.ocsp_stapled) "good (stapled, verified)" else "no response sent"});
    try out.writeAll("Verify return code: 0 (ok)\n");
}

// ===========================================================================
// Tests
// ===========================================================================

const testing = std.testing;
const x509_selfsign = onyx_server.proto.x509_selfsign;
const pem = onyx_server.proto.pem;
const s_server_cmd = @import("s_server_cmd.zig");
const ech_gen_cmd = @import("ech_gen_cmd.zig");
const Ed25519 = std.crypto.sign.Ed25519;

test "armorcli s_client parseArgs accepts connect, SNI, ALPN, ECH and DC flags" {
    try testing.expectError(error.Usage, parseArgs(&.{"-bogus"}));
    try testing.expectError(error.Usage, parseArgs(&.{ "-groups", "X25519", "-groups", "P256" }));
    try testing.expectError(error.Usage, parseArgs(&.{ "-require-mldsa", "-dc" }));
    try testing.expectError(error.Usage, parseArgs(&.{ "-json", "-ign_eof" }));
    try testing.expectError(error.Usage, parseArgs(&.{ "-ign_eof", "-json" }));
    try testing.expect((try parseArgs(&.{ "-brief", "-json" })).input == .json);
    try testing.expect((try parseArgs(&.{ "-json", "-brief" })).input == .json);
    const strict = try parseArgs(&.{ "-groups", "X25519MLKEM768", "-require-mldsa" });
    try testing.expect(strict.require_mldsa);
    try testing.expectEqualSlices(onyx_server.proto.supported_groups.NamedGroup, &.{.x25519mlkem768}, strict.groups.?.slice());
    const opts = try parseArgs(&.{
        "-connect",    "irc.test:6697",
        "-servername", "irc.test",
        "-CAfile",     "ca.pem",
        "-alpn",       "irc,h2",
        "-ech",        "ech.bin",
        "-dc",         "-brief",
    });
    try testing.expectEqualStrings("irc.test:6697", opts.connect.?);
    try testing.expectEqualStrings("irc.test", opts.server_name.?);
    try testing.expectEqualStrings("ca.pem", opts.ca_file);
    try testing.expectEqualStrings("irc,h2", opts.alpn.?);
    try testing.expectEqualStrings("ech.bin", opts.ech_file.?);
    try testing.expect(opts.offer_dc);
    try testing.expect(opts.input == .none);
}

test "armorcli s_client parses the complete signed CT v2 list configuration" {
    const digest = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const opts = try parseArgs(&.{
        "-ct-list",       "logs.jws",
        "-ct-authority",  "authority.der",
        "-ct-checkpoint", "9:" ++ digest,
        "-ct-min-logs",   "3",
    });
    try testing.expectEqualStrings("logs.jws", opts.ct_list_file.?);
    try testing.expectEqualStrings("authority.der", opts.ct_authority_file.?);
    try testing.expectEqual(@as(u64, 9), opts.ct_checkpoint.?.version);
    try testing.expectEqual(@as(u8, 3), opts.ct_min_logs);
    try testing.expectEqualSlices(u8, &.{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    }, &opts.ct_checkpoint.?.payload_sha256);
    try testing.expectError(error.Usage, parseArgs(&.{ "-ct-list", "logs.jws" }));
    try testing.expectError(error.Usage, parseArgs(&.{ "-ct-list", "logs.jws", "-ct-authority", "authority.der" }));
    try testing.expectError(error.Usage, parseArgs(&.{ "-ct-min-logs", "2" }));
    try testing.expectError(error.Usage, parseArgs(&.{
        "-ct-list",       "a",
        "-ct-authority",  "b",
        "-ct-checkpoint", "1:" ++ digest,
        "-ct-list",       "c",
    }));
    try testing.expectError(error.Usage, parseArgs(&.{
        "-ct-list",       "a",
        "-ct-authority",  "b",
        "-ct-authority",  "c",
        "-ct-checkpoint", "1:" ++ digest,
    }));
    try testing.expectError(error.Usage, parseArgs(&.{
        "-ct-list",       "a",
        "-ct-authority",  "b",
        "-ct-checkpoint", "1:" ++ digest,
        "-ct-checkpoint", "2:" ++ digest,
    }));
    try testing.expectError(error.Usage, parseArgs(&.{
        "-ct-list",       "a",
        "-ct-authority",  "b",
        "-ct-checkpoint", "1:" ++ digest,
        "-ct-min-logs",   "1",
        "-ct-min-logs",   "2",
    }));
    for ([_][]const u8{ "0", "25", "2x", "+2", "" }) |value| {
        try testing.expectError(error.Usage, parseArgs(&.{
            "-ct-list",       "a",
            "-ct-authority",  "b",
            "-ct-checkpoint", "1:" ++ digest,
            "-ct-min-logs",   value,
        }));
    }
    for ([_][]const u8{ "0:" ++ digest, "1:00", "1:" ++ digest ++ "00", "1:" ++ digest ++ ":extra", "+1:" ++ digest }) |value| {
        try testing.expectError(error.Usage, parseArgs(&.{
            "-ct-list",       "a",
            "-ct-authority",  "b",
            "-ct-checkpoint", value,
        }));
    }
}

test "armorcli s_client certificate compression is opt-in and accepts strict verification policy" {
    const defaults = try parseArgs(&.{});
    try testing.expect(!defaults.offer_certificate_compression);

    const enabled = try parseArgs(&.{"-cert-compression"});
    try testing.expect(enabled.offer_certificate_compression);

    const strict = try parseArgs(&.{
        "-cert-compression",
        "-require-mldsa",
        "-require-mldsa-issuers",
    });
    try testing.expect(strict.offer_certificate_compression);
    try testing.expect(strict.require_mldsa and strict.require_mldsa_issuers);

    try testing.expectError(error.Usage, parseArgs(&.{ "-cert-compression", "yes" }));
    try testing.expectError(error.Usage, parseArgs(&.{ "-cert-compression", "-require-mldsa", "-dc" }));
}

test "armorcli s_client middlebox compatibility is opt-in and bare" {
    const defaults = try parseArgs(&.{});
    try testing.expect(!defaults.middlebox_compat);

    const enabled = try parseArgs(&.{"-middlebox-compat"});
    try testing.expect(enabled.middlebox_compat);
    try testing.expectError(error.Usage, parseArgs(&.{ "-middlebox-compat", "yes" }));
}

test "armorcli s_client middlebox compatibility rejects early data before socket writes" {
    const gpa = testing.allocator;
    var client = try tls_client.Client.init(gpa, .{ .server_name = "early.test", .trust_anchors = &.{} });
    defer client.deinit();
    client.early_data = try gpa.dupe(u8, "early");
    var rr: transport.RecordReader = .{};
    defer rr.deinit(gpa);

    try testing.expectError(
        error.UnsupportedEarlyDataWithMiddleboxCompat,
        handshake(gpa, testing.io, undefined, &client, &rr, .{ .middlebox_compat = true }),
    );
}

test "armorcli s_client initial share count is independent of group flag order and bounded" {
    const before_groups = try parseArgs(&.{ "-initial-shares", "1", "-groups", "X25519:P256" });
    try testing.expectEqual(@as(?usize, 1), before_groups.initial_share_count);
    try testing.expectEqual(@as(usize, 2), before_groups.groups.?.count);

    const after_groups = try parseArgs(&.{ "-groups", "X25519:P256", "-initial-shares", "2" });
    try testing.expectEqual(@as(?usize, 2), after_groups.initial_share_count);
    try testing.expectEqual(@as(usize, 2), after_groups.groups.?.count);
    try testing.expectEqual(@as(?usize, 0), (try parseArgs(&.{ "-initial-shares", "0" })).initial_share_count);
    try testing.expectEqual(@as(?usize, 3), (try parseArgs(&.{ "-initial-shares", "3" })).initial_share_count);
    try testing.expect((try parseArgs(&.{})).initial_share_count == null);

    const all_four = try parseArgs(&.{
        "-groups",         "X25519MLKEM768:X25519:secp256r1:SecP256r1MLKEM768",
        "-initial-shares", "4",
    });
    try testing.expectEqual(@as(usize, 4), all_four.groups.?.count);
    try testing.expectEqual(@as(?usize, 4), all_four.initial_share_count);
    try testing.expectError(error.Usage, parseArgs(&.{ "-initial-shares", "4" }));

    for ([_][]const []const u8{
        &.{ "-initial-shares", "5" },
        &.{ "-initial-shares", "-1" },
        &.{ "-initial-shares", "1x" },
        &.{ "-initial-shares", "1", "-initial-shares", "0" },
        &.{ "-initial-shares", "2", "-groups", "X25519" },
        &.{ "-groups", "X25519", "-initial-shares", "2" },
        &.{"-initial-shares"},
    }) |args| try testing.expectError(error.Usage, parseArgs(args));
}

test "armorcli s_client ML-DSA issuer policy is a separate CLI control" {
    const issuers_only = try parseArgs(&.{ "-require-mldsa-issuers", "-dc" });
    try testing.expect(issuers_only.require_mldsa_issuers);
    try testing.expect(!issuers_only.require_mldsa);
    try testing.expect(issuers_only.offer_dc);

    const both = try parseArgs(&.{ "-require-mldsa", "-require-mldsa-issuers" });
    try testing.expect(both.require_mldsa and both.require_mldsa_issuers);
}

test "armorcli s_client JSON mode detection skips option values" {
    try testing.expect(requestsJsonOutput(&.{ "-connect", "localhost:443", "-json" }));
    try testing.expect(requestsJsonOutput(&.{ "-CAfile", "ca.pem", "-json", "-broken" }));
    try testing.expect(!requestsJsonOutput(&.{ "-CAfile", "-json" }));
    try testing.expect(!requestsJsonOutput(&.{ "-initial-shares", "-json" }));
    try testing.expect(!requestsJsonOutput(&.{ "-ct-list", "-json" }));
}

test "armorcli s_client direct callers must supply complete CT inputs before I/O" {
    var out = Writer.Allocating.init(testing.allocator);
    defer out.deinit();
    for ([_]Options{
        .{ .ct_list_file = "list" },
        .{ .ct_authority_file = "pin" },
        .{ .ct_checkpoint = .{ .version = 1, .payload_sha256 = @splat(1) } },
        .{ .ct_min_logs = 2 },
    }) |partial| {
        var opts = partial;
        opts.connect = "localhost:443";
        opts.ca_file = "absent-ca.pem";
        try testing.expectError(error.Usage, run(testing.allocator, testing.io, opts, &out.writer));
    }
    try testing.expectEqual(0, out.written().len);
}

test "armorcli s_client CT list input is rejected before opening the network connection" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var cert_buf: [1024]u8 = undefined;
    var fx = try writeFixture(gpa, &tmp, &cert_buf, 0x7a);
    defer fx.deinit(gpa);
    try tmp.dir.writeFile(io, .{ .sub_path = "list.jws", .data = "eyJhbGciOiJ...\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "authority.der", .data = "placeholder" });
    const list_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/list.jws", .{tmp.sub_path});
    defer gpa.free(list_path);
    const authority_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/authority.der", .{tmp.sub_path});
    defer gpa.free(authority_path);
    const checkpoint = "1:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const opts = try parseArgs(&.{
        "-connect",       "127.0.0.1:1",
        "-CAfile",        fx.cert_path,
        "-ct-list",       list_path,
        "-ct-authority",  authority_path,
        "-ct-checkpoint", checkpoint,
        "-brief",
    });
    var out = Writer.Allocating.init(gpa);
    defer out.deinit();
    try testing.expectError(error.BadCtListInput, run(gpa, io, opts, &out.writer));
    try testing.expectEqual(@as(usize, 0), out.written().len);
}

test "armorcli s_client loopback handshake prints suite, group, chain, and verify ok" {
    const gpa = testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x37)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x12, 0x34 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try tls_server.Server.init(gpa, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer server.deinit();
    var client = try tls_client.Client.init(gpa, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    try handshakeInMemory(gpa, &server, &client);
    try testing.expect(client.handshakeDone());
    try testing.expect(server.handshakeDone());

    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();
    try writeSession(&client, &aw.writer);
    const w = aw.written();
    try testing.expect(std.mem.indexOf(u8, w, "Protocol  : TLSv1.3") != null);
    try testing.expect(std.mem.indexOf(u8, w, "Peer signature: ed25519") != null);
    try testing.expect(std.mem.indexOf(u8, w, "TLS_") != null);
    try testing.expect(std.mem.indexOf(u8, w, "SNI       : irc.test") != null);
    try testing.expect(std.mem.indexOf(u8, w, "s:CN=irc.test") != null);
    try testing.expect(std.mem.indexOf(u8, w, "OCSP      : no response sent") != null);
    try testing.expect(std.mem.indexOf(u8, w, "Verify return code: 0 (ok)") != null);
    // The group printed is the one the server actually selected.
    var buf: [64]u8 = undefined;
    const line = try std.fmt.bufPrint(&buf, "Group     : {s}", .{transport.groupName(@backingInt(server.selected_group))});
    try testing.expect(std.mem.indexOf(u8, w, line) != null);
}

test "armorcli s_client scanTranscript handles a truncated Certificate and compression" {
    try testing.expect(scanTranscript(&.{ 11, 0, 0, 9 }).certificate == null);
    try testing.expect(scanTranscript(&.{ 25, 0, 0, 1, 0 }).compressed_certificate);
    try testing.expect(CertIterator.init(&.{ 0, 0, 0, 5 }) == null);
    const client_empty = [_]u8{ 11, 0, 0, 4, 0, 0, 0, 0 };
    const server_cert = [_]u8{ 11, 0, 0, 1, 7 };
    try testing.expectEqualSlices(u8, &.{7}, scanTranscript(&(server_cert ++ client_empty)).certificate.?);
    const compressed = scanTranscript(&([_]u8{ 25, 0, 0, 1, 1 } ++ client_empty));
    try testing.expect(compressed.compressed_certificate and compressed.certificate == null);
}

test "armorcli s_client reports only a verified session and preserves opaque ALPN bytes" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [1024]u8 = undefined;
    var unrelated_buf: [1024]u8 = undefined;
    var unrelated = try writeFixture(gpa, &tmp, &unrelated_buf, 0x67);
    defer unrelated.deinit(gpa);
    var fx = try writeFixture(gpa, &tmp, &buf, 0x66);
    defer fx.deinit(gpa);
    for ([_][]const u8{ "ir\"c\n", "\xff\x00" }, 0..) |alpn, i| {
        var server = try tls_server.Server.init(gpa, .{
            .cert_chain = &.{fx.der},
            .signing_key = fx.kp,
            .alpn_protocols = &.{alpn},
            .groups = &.{.x25519},
        });
        defer server.deinit();
        var client = try tls_client.Client.init(gpa, .{
            .server_name = "localhost",
            .trust_anchors = &.{ unrelated.der, fx.der },
            .alpn_protocols = &.{alpn},
        });
        defer client.deinit();
        var aw = Writer.Allocating.init(gpa);
        defer aw.deinit();
        try testing.expectError(error.HandshakeIncomplete, report.writeSession(&client, &aw.writer));
        try testing.expectEqual(@as(usize, 0), aw.written().len);
        try handshakeInMemory(gpa, &server, &client);
        try report.writeSession(&client, &aw.writer);
        try testing.expectEqual(@as(usize, 1), std.mem.countScalar(u8, aw.written(), '\n'));
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, aw.written(), .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        try testing.expectEqual(@as(i64, 1), obj.get("schema_version").?.integer);
        try testing.expectEqualStrings("X25519", obj.get("group").?.object.get("name").?.string);
        try testing.expectEqualStrings("ed25519", obj.get("peer_signature").?.object.get("name").?.string);
        const certificate = obj.get("certificate").?.object;
        // The second configured anchor is the leaf itself. It has no
        // separately verified issuer or corresponding peer path entry.
        try testing.expectEqual(@as(usize, 0), certificate.get("issuer_signature_ids").?.array.items.len);
        try testing.expectEqual(@as(usize, 0), certificate.get("path_entry_indices").?.array.items.len);
        try testing.expectEqual(@as(i64, 1), certificate.get("trust_anchor_index").?.integer);
        try testing.expect(obj.get("ech_accepted").? == .null);
        try testing.expect(!obj.get("resumed").?.bool);
        if (i == 0) {
            try testing.expectEqualStrings(alpn, obj.get("alpn").?.string);
            try testing.expect(obj.get("alpn_hex").? == .null);
        } else {
            try testing.expect(obj.get("alpn").? == .null);
            try testing.expectEqualStrings("ff00", obj.get("alpn_hex").?.string);
        }
        try testing.expect(std.mem.indexOf(u8, aw.written(), "localhost") == null);
    }
}

test "armorcli s_client JSON diagnostics distinguish peer refusal and report output failure" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [1024]u8 = undefined;
    var fx = try writeFixture(gpa, &tmp, &buf, 0x69);
    defer fx.deinit(gpa);

    var refused_server: ServerThread = undefined;
    const refused_thread = try startServer(gpa, &refused_server, .{
        .cert_chain = &.{fx.der},
        .signing_key = fx.kp,
        .alpn_protocols = &.{"irc"},
    });
    var refused_joined = false;
    defer if (!refused_joined) {
        refused_thread.join();
        refused_server.listener.deinit(io);
        refused_server.log.deinit();
    };
    const refused_port = refused_server.listener.socket.address.getPort();
    var refused_connect_buf: [32]u8 = undefined;
    const refused_connect = try std.fmt.bufPrint(&refused_connect_buf, "127.0.0.1:{d}", .{refused_port});
    var refused_stdout = Writer.Allocating.init(gpa);
    defer refused_stdout.deinit();
    var refused_stderr = Writer.Allocating.init(gpa);
    defer refused_stderr.deinit();
    const refused_opts = try parseArgs(&.{
        "-connect", refused_connect, "-servername", "localhost", "-CAfile", fx.cert_path,
        "-alpn",    "h2",            "-json",
    });
    try testing.expectError(error.TlsAlert, runWithDiagnostics(gpa, io, refused_opts, &refused_stdout.writer, &refused_stderr.writer));
    refused_thread.join();
    refused_server.listener.deinit(io);
    refused_server.log.deinit();
    refused_joined = true;
    try testing.expectEqual(@as(usize, 0), refused_stdout.written().len);
    try expectFailureDiagnostic(refused_stderr.written(), .handshake, .peer_refusal);
    try testing.expect(std.mem.indexOf(u8, refused_stderr.written(), "localhost") == null);
    try testing.expect(std.mem.indexOf(u8, refused_stderr.written(), fx.cert_path) == null);

    var report_server: ServerThread = undefined;
    const report_thread = try startServer(gpa, &report_server, .{
        .cert_chain = &.{fx.der},
        .signing_key = fx.kp,
    });
    var report_joined = false;
    defer if (!report_joined) {
        report_thread.join();
        report_server.listener.deinit(io);
        report_server.log.deinit();
    };
    const report_port = report_server.listener.socket.address.getPort();
    var report_connect_buf: [32]u8 = undefined;
    const report_connect = try std.fmt.bufPrint(&report_connect_buf, "127.0.0.1:{d}", .{report_port});
    var too_small_stdout_buf: [1]u8 = undefined;
    var too_small_stdout = Writer.fixed(&too_small_stdout_buf);
    var report_stderr = Writer.Allocating.init(gpa);
    defer report_stderr.deinit();
    const report_opts = try parseArgs(&.{
        "-connect", report_connect, "-servername", "localhost", "-CAfile", fx.cert_path, "-json",
    });
    try testing.expectError(error.WriteFailed, runWithDiagnostics(gpa, io, report_opts, &too_small_stdout, &report_stderr.writer));
    report_thread.join();
    report_server.listener.deinit(io);
    report_server.log.deinit();
    report_joined = true;
    try expectFailureDiagnostic(report_stderr.written(), .report, .output);
}

fn expectFailureDiagnostic(json: []const u8, expected_stage: report.DiagnosticStage, expected_class: report.DiagnosticClass) !void {
    try testing.expectEqual(@as(usize, 1), std.mem.countScalar(u8, json, '\n'));
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    try testing.expectEqual(@as(i64, 1), parsed.value.object.get("schema_version").?.integer);
    try testing.expectEqualStrings("error", parsed.value.object.get("status").?.string);
    try testing.expectEqualStrings(@tagName(expected_stage), parsed.value.object.get("stage").?.string);
    try testing.expectEqualStrings(@tagName(expected_class), parsed.value.object.get("class").?.string);
    try testing.expectEqual(@as(usize, 4), parsed.value.object.count());
}

test "armorcli s_client verification bypass cannot produce a verified session" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [1024]u8 = undefined;
    var fx = try writeFixture(gpa, &tmp, &buf, 0x67);
    defer fx.deinit(gpa);
    var server = try tls_server.Server.init(gpa, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
    defer server.deinit();
    var client = try tls_client.Client.init(gpa, .{ .server_name = "localhost", .trust_anchors = &.{} });
    defer client.deinit();
    client.disableServerCertVerification();
    try handshakeInMemory(gpa, &server, &client);
    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();
    try testing.expectError(error.UnverifiedPeer, report.writeSession(&client, &aw.writer));
    try testing.expectError(error.UnverifiedPeer, writeSession(&client, &aw.writer));
    try testing.expectEqual(@as(usize, 0), aw.written().len);
}

/// Mint a fixture cert + key on disk and return its pieces.
const Fixture = struct {
    kp: Ed25519.KeyPair,
    der: []const u8,
    cert_path: []u8,
    key_path: []u8,
    buf: [1024]u8 = undefined,

    fn deinit(self: *Fixture, gpa: Allocator) void {
        gpa.free(self.cert_path);
        gpa.free(self.key_path);
    }
};

fn writeFixture(gpa: Allocator, tmp: *std.testing.TmpDir, buf: *[1024]u8, seed: u8) !Fixture {
    return writeFixtureNames(gpa, tmp, buf, seed, &.{ "localhost", "cover.example" });
}

fn writeFixtureNames(gpa: Allocator, tmp: *std.testing.TmpDir, buf: *[1024]u8, seed: u8, dns_names: []const []const u8) !Fixture {
    const io = testing.io;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(seed)));
    const now = common.wallClockSeconds();
    const der = try x509_selfsign.buildSelfSigned(buf, .{
        .common_name = "localhost",
        .not_before = now - 3600,
        .not_after = now + 30 * 86400,
        .serial = &.{seed},
        .key_pair = kp,
        .dns_names = dns_names,
        .is_ca = true,
        .delegation_usage = true,
        .key_usage_digital_signature = true,
    });
    var pem_buf: [2048]u8 = undefined;
    try tmp.dir.writeFile(io, .{ .sub_path = "cert.pem", .data = try pem.encode(&pem_buf, "CERTIFICATE", der) });
    var key_seed = kp.secret_key.seed();
    defer std.crypto.secureZero(u8, &key_seed);
    var key_der = @import("pkey_cmd.zig").ed25519Pkcs8Der(&key_seed);
    defer std.crypto.secureZero(u8, &key_der);
    try tmp.dir.writeFile(io, .{ .sub_path = "key.pem", .data = try pem.encode(&pem_buf, "PRIVATE KEY", &key_der) });
    return .{
        .kp = kp,
        .der = der,
        .cert_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/cert.pem", .{tmp.sub_path}),
        .key_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/key.pem", .{tmp.sub_path}),
    };
}

const ServerThread = struct {
    gpa: Allocator,
    listener: net.Server,
    cfg: tls_server.Config,
    log: Writer.Allocating,
    err: ?anyerror = null,
    handshake_timeout_ms: u32 = s_server_cmd.default_handshake_timeout_ms,

    fn main(self: *ServerThread) void {
        s_server_cmd.serveListener(self.gpa, testing.io, &self.listener, self.cfg, .{ .naccept = 1, .handshake_timeout_ms = self.handshake_timeout_ms }, &self.log.writer) catch |e| {
            self.err = e;
        };
    }
};

fn startServer(gpa: Allocator, st: *ServerThread, cfg: tls_server.Config) !std.Thread {
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    st.* = .{ .gpa = gpa, .listener = try addr.listen(testing.io, .{ .reuse_address = true }), .cfg = cfg, .log = .init(gpa) };
    return std.Thread.spawn(.{}, ServerThread.main, .{st});
}

test "armorcli s_client and s_server complete a real TCP handshake and echo" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [1024]u8 = undefined;
    var fx = try writeFixture(gpa, &tmp, &buf, 0x41);
    defer fx.deinit(gpa);

    var st: ServerThread = undefined;
    const thread = try startServer(gpa, &st, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .alpn_protocols = &.{"irc"} });
    defer {
        st.listener.deinit(io);
        st.log.deinit();
    }
    const port = st.listener.socket.address.getPort();
    var connect_buf: [32]u8 = undefined;
    const connect = try std.fmt.bufPrint(&connect_buf, "127.0.0.1:{d}", .{port});

    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();
    var opts = try parseArgs(&.{ "-connect", connect, "-servername", "localhost", "-CAfile", fx.cert_path, "-alpn", "h2,irc" });
    opts.input = .{ .bytes = "PING :armor\r\n" };
    try run(gpa, io, opts, &aw.writer);
    thread.join();
    if (st.err) |e| return e;

    const w = aw.written();
    try testing.expect(std.mem.indexOf(u8, w, "CONNECTED 127.0.0.1:") != null);
    try testing.expect(std.mem.indexOf(u8, w, "ALPN      : irc") != null);
    try testing.expect(std.mem.indexOf(u8, w, "s:CN=localhost") != null);
    try testing.expect(std.mem.indexOf(u8, w, "Verify return code: 0 (ok)") != null);
    try testing.expect(std.mem.endsWith(u8, w, "PING :armor\r\n"));
    try testing.expect(std.mem.indexOf(u8, st.log.written(), "DONE echoed 13 bytes") != null);
    try testing.expect(std.mem.indexOf(u8, st.log.written(), "ALPN      : irc") != null);
}

test "armorcli s_client rejects an untrusted server and the wrong name" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [1024]u8 = undefined;
    var fx = try writeFixture(gpa, &tmp, &buf, 0x42);
    defer fx.deinit(gpa);
    // A stranger CA bundle.
    var other_buf: [1024]u8 = undefined;
    const other_kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x43)));
    const other = try x509_selfsign.buildSelfSigned(&other_buf, .{
        .common_name = "other",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{0x43},
        .key_pair = other_kp,
        .is_ca = true,
    });
    var pem_buf: [2048]u8 = undefined;
    try tmp.dir.writeFile(io, .{ .sub_path = "other.pem", .data = try pem.encode(&pem_buf, "CERTIFICATE", other) });
    const other_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/other.pem", .{tmp.sub_path});
    defer gpa.free(other_path);

    for ([_]struct { ca: []const u8, sni: []const u8 }{
        .{ .ca = other_path, .sni = "localhost" },
        .{ .ca = fx.cert_path, .sni = "wrong.example" },
    }) |case| {
        var st: ServerThread = undefined;
        const thread = try startServer(gpa, &st, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
        defer {
            st.listener.deinit(io);
            st.log.deinit();
        }
        var connect_buf: [32]u8 = undefined;
        const connect = try std.fmt.bufPrint(&connect_buf, "127.0.0.1:{d}", .{st.listener.socket.address.getPort()});
        var aw = Writer.Allocating.init(gpa);
        defer aw.deinit();
        const result = run(gpa, io, try parseArgs(&.{ "-connect", connect, "-servername", case.sni, "-CAfile", case.ca, "-brief" }), &aw.writer);
        thread.join();
        try testing.expect(std.meta.isError(result));
        try testing.expect(std.mem.indexOf(u8, aw.written(), "Verify return code") == null);
        try testing.expect(std.mem.indexOf(u8, st.log.written(), "connection error") != null);
    }
}

test "armorcli s_client -ech against s_server with ech-gen keys is accepted" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [1024]u8 = undefined;
    var fx = try writeFixture(gpa, &tmp, &buf, 0x44);
    defer fx.deinit(gpa);

    const cfg_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/ech.bin", .{tmp.sub_path});
    defer gpa.free(cfg_path);
    const key_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/ech.key", .{tmp.sub_path});
    defer gpa.free(key_path);
    var gen_out = Writer.Allocating.init(gpa);
    defer gen_out.deinit();
    try ech_gen_cmd.run(gpa, io, try ech_gen_cmd.parseArgs(&.{ "-public-name", "cover.example", "-config-out", cfg_path, "-key-out", key_path }), &gen_out.writer);

    var key = try ech_gen_cmd.readKeyFile(gpa, io, key_path);
    defer std.crypto.secureZero(u8, &key);
    var loaded = try onyx_server.daemon.tls_ech_load.load(gpa, io, &.{.{ .config_path = cfg_path, .private_key = key }});
    defer loaded.deinit(gpa);

    var st: ServerThread = undefined;
    const thread = try startServer(gpa, &st, .{
        .cert_chain = &.{fx.der},
        .signing_key = fx.kp,
        .ech_keys = loaded.keys,
        .ech_retry_config_list = loaded.retry_config_list,
    });
    defer {
        st.listener.deinit(io);
        st.log.deinit();
    }
    var connect_buf: [32]u8 = undefined;
    const connect = try std.fmt.bufPrint(&connect_buf, "127.0.0.1:{d}", .{st.listener.socket.address.getPort()});
    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();
    try run(gpa, io, try parseArgs(&.{ "-connect", connect, "-servername", "localhost", "-CAfile", fx.cert_path, "-ech", cfg_path, "-brief" }), &aw.writer);
    thread.join();
    if (st.err) |e| return e;
    try testing.expect(std.mem.indexOf(u8, aw.written(), "ECH       : accepted") != null);
    try testing.expect(std.mem.indexOf(u8, st.log.written(), "ECH       : accepted") != null);
}

test "armorcli s_client -ech aborts with ech_required when the server rejects ECH" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [1024]u8 = undefined;
    // The server holds only the cover certificate: a rejected handshake can
    // authenticate public_name, never the requested inner name.
    var fx = try writeFixtureNames(gpa, &tmp, &buf, 0x46, &.{"cover.example"});
    defer fx.deinit(gpa);

    var paths: [4][]u8 = undefined;
    for ([_][]const u8{ "client.bin", "client.key", "server.bin", "server.key" }, 0..) |n, i| {
        paths[i] = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/{s}", .{ tmp.sub_path, n });
    }
    defer for (paths) |p| gpa.free(p);
    var gen_out = Writer.Allocating.init(gpa);
    defer gen_out.deinit();
    // Client config and server key come from two different ech-gen runs.
    try ech_gen_cmd.run(gpa, io, try ech_gen_cmd.parseArgs(&.{ "-public-name", "cover.example", "-config-out", paths[0], "-key-out", paths[1], "-config-id", "1" }), &gen_out.writer);
    try ech_gen_cmd.run(gpa, io, try ech_gen_cmd.parseArgs(&.{ "-public-name", "cover.example", "-config-out", paths[2], "-key-out", paths[3], "-config-id", "2" }), &gen_out.writer);

    var key = try ech_gen_cmd.readKeyFile(gpa, io, paths[3]);
    defer std.crypto.secureZero(u8, &key);
    var loaded = try onyx_server.daemon.tls_ech_load.load(gpa, io, &.{.{ .config_path = paths[2], .private_key = key }});
    defer loaded.deinit(gpa);

    var st: ServerThread = undefined;
    const thread = try startServer(gpa, &st, .{
        .cert_chain = &.{fx.der},
        .signing_key = fx.kp,
        .ech_keys = loaded.keys,
        .ech_retry_config_list = loaded.retry_config_list,
    });
    defer {
        st.listener.deinit(io);
        st.log.deinit();
    }
    var connect_buf: [32]u8 = undefined;
    const connect = try std.fmt.bufPrint(&connect_buf, "127.0.0.1:{d}", .{st.listener.socket.address.getPort()});
    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();
    var opts = try parseArgs(&.{ "-connect", connect, "-servername", "secret.example", "-CAfile", fx.cert_path, "-ech", paths[0] });
    opts.input = .{ .bytes = "PASSWORD hunter2" };
    const result = run(gpa, io, opts, &aw.writer);
    thread.join();
    if (st.err) |e| return e;

    try testing.expectError(error.EchRejected, result);
    const w = aw.written();
    try testing.expect(std.mem.indexOf(u8, w, "rejected by server; aborted with ech_required") != null);
    try testing.expect(std.mem.indexOf(u8, w, "Verify return code") == null);
    try testing.expect(std.mem.indexOf(u8, w, "SNI       :") == null);
    try testing.expect(std.mem.indexOf(u8, w, "hunter2") == null);
    // The server's retry_configs are reported for a retry.
    var b64_buf: [512]u8 = undefined;
    const b64 = std.base64.standard.Encoder.encode(&b64_buf, loaded.retry_config_list);
    try testing.expect(std.mem.indexOf(u8, w, b64) != null);
    // The server decrypted our alert (an alert ends the echo loop cleanly) and
    // received no application data.
    const log = st.log.written();
    try testing.expect(std.mem.indexOf(u8, log, "ECH       : not accepted") != null);
    try testing.expect(std.mem.indexOf(u8, log, "DONE echoed 0 bytes") != null);
}

test "armorcli s_client -ech with no usable config sends nothing" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [1024]u8 = undefined;
    var fx = try writeFixture(gpa, &tmp, &buf, 0x47);
    defer fx.deinit(gpa);
    // Passes the 2-byte length check but holds no parseable ECHConfig.
    try tmp.dir.writeFile(io, .{ .sub_path = "junk.bin", .data = &[_]u8{ 0x00, 0x03, 0xaa, 0xbb, 0xcc } });
    const junk_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/junk.bin", .{tmp.sub_path});
    defer gpa.free(junk_path);

    var st: ServerThread = undefined;
    const thread = try startServer(gpa, &st, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
    defer {
        st.listener.deinit(io);
        st.log.deinit();
    }
    var connect_buf: [32]u8 = undefined;
    const connect = try std.fmt.bufPrint(&connect_buf, "127.0.0.1:{d}", .{st.listener.socket.address.getPort()});
    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();
    const result = run(gpa, io, try parseArgs(&.{ "-connect", connect, "-servername", "localhost", "-CAfile", fx.cert_path, "-ech", junk_path, "-brief" }), &aw.writer);
    thread.join();
    if (st.err) |e| return e;
    try testing.expectError(error.EchNotUsable, result);
    try testing.expect(std.mem.indexOf(u8, aw.written(), "ClientHello not sent") != null);
    // The server saw EOF before any record: no cleartext SNI left the client.
    try testing.expect(std.mem.indexOf(u8, st.log.written(), "connection error: ConnectionClosed") != null);
}

test "armorcli s_client -dc verifies a dc_mint credential served by s_server" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [1024]u8 = undefined;
    var fx = try writeFixture(gpa, &tmp, &buf, 0x45);
    defer fx.deinit(gpa);
    const dc_mint = onyx_server.daemon.delegated_credential_cli.dc_mint;
    var minted = try dc_mint.mint(gpa, io, .{
        .leaf_der = fx.der,
        .leaf_key = .{ .ed25519 = fx.kp },
        .now_unix = common.wallClockSeconds(),
        .lifetime_seconds = 3600,
    });
    defer minted.deinit(gpa);

    var st: ServerThread = undefined;
    const thread = try startServer(gpa, &st, .{
        .cert_chain = &.{fx.der},
        .signing_key = fx.kp,
        .delegated_credential = minted.serverCredential(),
    });
    defer {
        st.listener.deinit(io);
        st.log.deinit();
    }
    var connect_buf: [32]u8 = undefined;
    const connect = try std.fmt.bufPrint(&connect_buf, "127.0.0.1:{d}", .{st.listener.socket.address.getPort()});
    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();
    try run(gpa, io, try parseArgs(&.{ "-connect", connect, "-servername", "localhost", "-CAfile", fx.cert_path, "-dc", "-brief" }), &aw.writer);
    thread.join();
    if (st.err) |e| return e;
    try testing.expect(std.mem.indexOf(u8, aw.written(), "Delegated : used") != null);
}

test "armorcli s_server refuses a -key or -dc-key of the right type that does not match" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp_a = testing.tmpDir(.{});
    defer tmp_a.cleanup();
    var tmp_b = testing.tmpDir(.{});
    defer tmp_b.cleanup();
    var buf_a: [1024]u8 = undefined;
    var fx = try writeFixture(gpa, &tmp_a, &buf_a, 0x48);
    defer fx.deinit(gpa);
    var buf_b: [1024]u8 = undefined;
    var wrong = try writeFixture(gpa, &tmp_b, &buf_b, 0x49); // another Ed25519 key
    defer wrong.deinit(gpa);
    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();

    try testing.expectError(error.LeafKeyMismatch, s_server_cmd.run(gpa, io, try s_server_cmd.parseArgs(&.{
        "-accept", "127.0.0.1:0", "-cert", fx.cert_path, "-key", wrong.key_path, "-naccept", "1",
    }), &aw.writer));

    // An Ed25519 DC served with a different Ed25519 -dc-key.
    const dc_mint = onyx_server.daemon.delegated_credential_cli.dc_mint;
    var minted = try dc_mint.mint(gpa, io, .{
        .leaf_der = fx.der,
        .leaf_key = .{ .ed25519 = fx.kp },
        .dc_algorithm = .ed25519,
        .now_unix = common.wallClockSeconds(),
        .lifetime_seconds = 3600,
    });
    defer minted.deinit(gpa);
    try tmp_a.dir.writeFile(io, .{ .sub_path = "dc.bin", .data = minted.wire });
    const dc_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/dc.bin", .{tmp_a.sub_path});
    defer gpa.free(dc_path);
    try testing.expectError(error.DcKeyMismatch, s_server_cmd.run(gpa, io, try s_server_cmd.parseArgs(&.{
        "-accept", "127.0.0.1:0", "-cert",   fx.cert_path,   "-key", fx.key_path,
        "-dc",     dc_path,       "-dc-key", wrong.key_path,
    }), &aw.writer));
    // Nothing was ever listening.
    try testing.expect(std.mem.indexOf(u8, aw.written(), "ACCEPT") == null);
}

test "armorcli s_server drops a client that never finishes the handshake" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [1024]u8 = undefined;
    var fx = try writeFixture(gpa, &tmp, &buf, 0x4a);
    defer fx.deinit(gpa);

    var st: ServerThread = undefined;
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    st = .{
        .gpa = gpa,
        .listener = try addr.listen(io, .{ .reuse_address = true }),
        .cfg = .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp },
        .log = .init(gpa),
        .handshake_timeout_ms = 200,
    };
    defer {
        st.listener.deinit(io);
        st.log.deinit();
    }
    const thread = try std.Thread.spawn(.{}, ServerThread.main, .{&st});
    // Connect and stay silent; the server must give up on its own.
    const idle = try transport.connect(io, "127.0.0.1", st.listener.socket.address.getPort());
    defer idle.close(io);
    thread.join();
    if (st.err) |e| return e;
    try testing.expect(std.mem.indexOf(u8, st.log.written(), "connection error: HandshakeTimeout") != null);
}

test "armorcli s_client reads ECHConfigList files as binary or base64 and rejects garbage" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const list = [_]u8{ 0x00, 0x03, 0xaa, 0xbb, 0xcc };
    try tmp.dir.writeFile(io, .{ .sub_path = "bin", .data = &list });
    try tmp.dir.writeFile(io, .{ .sub_path = "b64", .data = "AAOqu8w=\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "bad", .data = "AAQ=" }); // length says 4, has 0
    const names = [_][]const u8{ "bin", "b64", "bad" };
    var paths: [3][]u8 = undefined;
    for (names, 0..) |n, i| paths[i] = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/{s}", .{ tmp.sub_path, n });
    defer for (paths) |p| gpa.free(p);
    for (paths[0..2]) |p| {
        const got = try readEchConfigList(gpa, io, p);
        defer gpa.free(got);
        try testing.expectEqualSlices(u8, &list, got);
    }
    try testing.expectError(error.BadEchConfigList, readEchConfigList(gpa, io, paths[2]));
}

test "armorcli s_client live path still requires -connect and -CAfile" {
    try testing.expectError(error.Usage, run(testing.allocator, std.testing.io, .{}, undefined));
    try testing.expectError(error.Usage, run(
        testing.allocator,
        std.testing.io,
        .{ .connect = "127.0.0.1:1" },
        undefined,
    ));
    try testing.expectError(error.Usage, run(
        testing.allocator,
        std.testing.io,
        .{ .connect = "noport", .ca_file = "x" },
        undefined,
    ));
}

fn sealServerAlertForTest(gpa: Allocator, client: *const tls_client.Client, desc: u8) ![]u8 {
    const tls_record = onyx_server.crypto.tls_record;
    const suite = client.selected_suite orelse return error.BadState;
    const inner = [_]u8{ 2, desc, 21 }; // fatal(2), desc, ContentType.alert(21)
    const keys = &client.server_app_keys;
    const tag_len: usize = 16;
    const out = try gpa.alloc(u8, tls_record.record_header_len + inner.len + tag_len);
    errdefer gpa.free(out);
    const aad = tls_record.makeAdditionalData(@intCast(inner.len + tag_len));
    @memcpy(out[0..tls_record.record_header_len], &aad);
    const nonce = tls_record.deriveNonce(keys.iv, client.app_read_seq);
    const ct = out[tls_record.record_header_len..][0..inner.len];
    var tag: [16]u8 = undefined;
    switch (suite) {
        .tls_aes_128_gcm_sha256 => {
            const A = std.crypto.aead.aes_gcm.Aes128Gcm;
            A.encrypt(ct, &tag, &inner, &aad, nonce, keys.key[0..A.key_length].*);
        },
        .tls_aes_256_gcm_sha384 => {
            const A = std.crypto.aead.aes_gcm.Aes256Gcm;
            A.encrypt(ct, &tag, &inner, &aad, nonce, keys.key[0..A.key_length].*);
        },
        .tls_chacha20_poly1305_sha256 => {
            const A = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
            A.encrypt(ct, &tag, &inner, &aad, nonce, keys.key[0..A.key_length].*);
        },
    }
    @memcpy(out[tls_record.record_header_len + inner.len ..], &tag);
    return out;
}

test "armorcli s_client onRecord formats unknown alert descriptions without panicking" {
    const gpa = testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x61)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "alert.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{0x61},
        .key_pair = kp,
        .dns_names = &.{"alert.test"},
        .is_ca = true,
    });

    const cases = [_]struct { desc: u8, expect: []const u8 }{
        .{ .desc = 121, .expect = "peer alert: ech_required\n" },
        .{ .desc = 255, .expect = "peer alert: unknown(255)\n" },
        .{ .desc = 80, .expect = "peer alert: internal_error\n" },
    };
    for (cases) |c| {
        var server = try tls_server.Server.init(gpa, .{ .cert_chain = &.{der}, .signing_key = kp });
        defer server.deinit();
        var client = try tls_client.Client.init(gpa, .{ .server_name = "alert.test", .trust_anchors = &.{der} });
        defer client.deinit();
        try handshakeInMemory(gpa, &server, &client);

        const alert_rec = try sealServerAlertForTest(gpa, &client, c.desc);
        defer gpa.free(alert_rec);

        var aw = Writer.Allocating.init(gpa);
        defer aw.deinit();
        try testing.expectError(error.TlsAlert, onRecord(gpa, testing.io, undefined, &client, alert_rec, &aw.writer));
        try testing.expect(std.mem.indexOf(u8, aw.written(), c.expect) != null);
    }
}

test "armorcli s_client transcript parsers reject max u8 lengths without overflow" {
    try testing.expect(CertIterator.init(&.{ 252, 0, 0, 0 }) == null);
    try testing.expect(CertIterator.init(&.{ 255, 0, 0, 0 }) == null);
}

test "armorcli s_client relayBytes sends close_notify before TCP half-close" {
    const gpa = testing.allocator;
    const io = testing.io;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x62)));
    const now = common.wallClockSeconds();
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "localhost",
        .not_before = now - 3600,
        .not_after = now + 86400,
        .serial = &.{0x62},
        .key_pair = kp,
        .dns_names = &.{"localhost"},
        .is_ca = true,
    });

    const CloseNotifyProbe = struct {
        gpa: Allocator,
        listener: net.Server,
        cfg: tls_server.Config,
        saw_close_notify: bool = false,
        err: ?anyerror = null,

        fn main(self: *@This()) void {
            self.runServer() catch |e| {
                self.err = e;
            };
        }

        fn runServer(self: *@This()) !void {
            const stream = try self.listener.accept(testing.io);
            defer stream.close(testing.io);
            var engine = try tls_server.Server.init(self.gpa, self.cfg);
            defer engine.deinit();
            var rr: transport.RecordReader = .{};
            defer rr.deinit(self.gpa);
            while (!engine.handshakeDone()) {
                const rec = try transport.readRecord(self.gpa, testing.io, stream, &rr) orelse return error.ConnectionClosed;
                switch (try engine.feed(rec)) {
                    .need_more => {},
                    .bytes_to_send => |b| {
                        defer self.gpa.free(b);
                        try transport.sendAll(testing.io, stream, b);
                    },
                }
            }
            while (try transport.readRecord(self.gpa, testing.io, stream, &rr)) |rec| {
                const plain = engine.decrypt(rec) catch |e| switch (e) {
                    error.TlsAlert => {
                        if (engine.peer_alert) |al| {
                            self.saw_close_notify = (al.description == .close_notify);
                        }
                        break;
                    },
                    else => return e,
                };
                self.gpa.free(plain);
            }
        }
    };

    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var probe: CloseNotifyProbe = .{
        .gpa = gpa,
        .listener = try addr.listen(io, .{ .reuse_address = true }),
        .cfg = .{ .cert_chain = &.{der}, .signing_key = kp },
    };
    defer probe.listener.deinit(io);
    const thread = try std.Thread.spawn(.{}, CloseNotifyProbe.main, .{&probe});

    var client = try tls_client.Client.init(gpa, .{
        .server_name = "localhost",
        .trust_anchors = &.{der},
        .now_unix_seconds = now,
    });
    defer client.deinit();
    const stream = try transport.connect(io, "127.0.0.1", probe.listener.socket.address.getPort());
    defer stream.close(io);
    var rr: transport.RecordReader = .{};
    defer rr.deinit(gpa);
    try handshake(gpa, io, stream, &client, &rr, .{});
    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();
    try relayBytes(gpa, io, stream, &client, &rr, "hello", &aw.writer);
    thread.join();
    if (probe.err) |e| return e;
    try testing.expect(probe.saw_close_notify);
}

const ClientFlightProbe = struct {
    gpa: Allocator,
    listener: net.Server,
    cfg: tls_server.Config,
    record_types: [4]u8 = undefined,
    record_count: usize = 0,
    ccs_count: usize = 0,
    exact_ccs_seen: bool = false,
    err: ?anyerror = null,

    fn main(self: *@This()) void {
        self.runServer() catch |e| {
            self.err = e;
        };
    }

    fn runServer(self: *@This()) !void {
        const stream = try self.listener.accept(testing.io);
        defer stream.close(testing.io);
        var engine = try tls_server.Server.init(self.gpa, self.cfg);
        defer engine.deinit();
        var rr: transport.RecordReader = .{};
        defer rr.deinit(self.gpa);
        while (!engine.handshakeDone()) {
            const rec = try transport.readRecord(self.gpa, testing.io, stream, &rr) orelse return error.ConnectionClosed;
            if (self.record_count == self.record_types.len) return error.TooManyClientRecords;
            self.record_types[self.record_count] = rec[0];
            self.record_count += 1;
            if (rec[0] == 0x14) {
                self.ccs_count += 1;
                self.exact_ccs_seen = std.mem.eql(u8, rec, &.{ 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 });
            }
            switch (try engine.feed(rec)) {
                .need_more => {},
                .bytes_to_send => |b| {
                    defer self.gpa.free(b);
                    try transport.sendAll(testing.io, stream, b);
                },
            }
        }
    }
};

fn checkClientFlight(gpa: Allocator, der: []const u8, kp: Ed25519.KeyPair, middlebox_compat: bool, initial_share_count: usize, expected_types: []const u8) !void {
    const groups = &[_]onyx_server.proto.supported_groups.NamedGroup{.x25519};
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var probe: ClientFlightProbe = .{
        .gpa = gpa,
        .listener = try addr.listen(testing.io, .{ .reuse_address = true }),
        .cfg = .{ .cert_chain = &.{der}, .signing_key = kp, .groups = groups },
    };
    defer probe.listener.deinit(testing.io);
    var client = try tls_client.Client.init(gpa, .{
        .server_name = "localhost",
        .trust_anchors = &.{der},
        .now_unix_seconds = common.wallClockSeconds(),
        .groups = groups,
        .initial_share_count = initial_share_count,
    });
    defer client.deinit();
    const stream = try transport.connect(testing.io, "127.0.0.1", probe.listener.socket.address.getPort());
    const thread = std.Thread.spawn(.{}, ClientFlightProbe.main, .{&probe}) catch |err| {
        stream.close(testing.io);
        return err;
    };
    var join_needed = true;
    defer if (join_needed) thread.join();
    defer stream.close(testing.io);

    var rr: transport.RecordReader = .{};
    defer rr.deinit(gpa);
    try handshake(gpa, testing.io, stream, &client, &rr, .{ .middlebox_compat = middlebox_compat });
    thread.join();
    join_needed = false;
    if (probe.err) |err| return err;
    try testing.expectEqualSlices(u8, expected_types, probe.record_types[0..probe.record_count]);
    if (middlebox_compat) {
        try testing.expectEqual(@as(usize, 1), probe.ccs_count);
        try testing.expect(probe.exact_ccs_seen);
    } else {
        try testing.expectEqual(@as(usize, 0), probe.ccs_count);
    }
}

test "armorcli s_client middlebox compatibility CCS is exact and precedes direct and HRR flights" {
    const gpa = testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x63)));
    const now = common.wallClockSeconds();
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "localhost",
        .not_before = now - 3600,
        .not_after = now + 86400,
        .serial = &.{0x63},
        .key_pair = kp,
        .dns_names = &.{"localhost"},
        .is_ca = true,
    });

    try checkClientFlight(gpa, der, kp, false, 1, &.{ 0x16, 0x17 });
    try checkClientFlight(gpa, der, kp, false, 0, &.{ 0x16, 0x16, 0x17 });
    try checkClientFlight(gpa, der, kp, true, 1, &.{ 0x16, 0x14, 0x17 });
    try checkClientFlight(gpa, der, kp, true, 0, &.{ 0x16, 0x14, 0x16, 0x17 });
}

const dot_args = [_][]const u8{
    "-connect",         "chat.example:6697", "-CAfile",            "origin.pem",
    "-ech-dot",         "127.0.0.1:853",     "-ech-resolver-name", "resolver.example",
    "-ech-resolver-ca", "resolver.pem",      "-ech-service",       "irc",
    "-alpn",            "irc",
};

test "armorcli ECH resolver keeps the two identities and trust inputs separate" {
    const opts = try parseArgs(&(dot_args ++ .{ "-require-mldsa", "-require-mldsa-issuers", "-json" }));
    try testing.expect(opts.require_mldsa and opts.require_mldsa_issuers and opts.input == .json);
    try testing.expectEqualStrings("origin.pem", opts.ca_file);
    try testing.expectEqualStrings("resolver.pem", opts.ech_resolver.ca.?);
    try testing.expectEqualStrings("resolver.example", opts.ech_resolver.name.?);
    try testing.expectEqualStrings("chat.example:6697", opts.connect.?);
    try testing.expectEqual(@as(u16, 853), opts.ech_resolver.address.?.getPort());
    try testing.expect(opts.ech_resolver.profile.? == .irc);
    var https = dot_args;
    https[1] = "www.example:443";
    https[5] = "[::1]:853";
    https[11] = "https";
    https[13] = "h2,http/1.1";
    const parsed = try parseArgs(&https);
    try testing.expect(parsed.ech_resolver.profile.? == .https);
    try testing.expect(parsed.ech_resolver.address.? == .ip6);
}

test "armorcli ECH resolver requires a complete configuration and literal resolver address" {
    inline for (.{ 4, 6, 8, 10, 12 }) |i| {
        try testing.expectError(error.Usage, parseArgs(&(dot_args[0..i].* ++ dot_args[i + 2 ..].*)));
        try testing.expect(!requestsJsonOutput(&.{ dot_args[i], "-json" }));
        try testing.expect(requestsJsonOutput(&.{ dot_args[i], "-json", "-json" }));
    }
    inline for (.{ 4, 6, 8, 10 }) |i| {
        try testing.expectError(error.Usage, parseArgs(&(dot_args ++ dot_args[i .. i + 2].*)));
    }
    for ([_][]const u8{ "resolver.example:853", "[127.0.0.1]:853", "::1:853", "127.0.0.1:0", "127.0.0.1", "" }) |bad| {
        var args = dot_args;
        args[5] = bad;
        try testing.expectError(error.Usage, parseArgs(&args));
    }
}

test "armorcli ECH resolver rejects ambiguous origins and protocol offers before dialing" {
    inline for (.{ "-name", "-servername", "-ech" }) |flag| {
        try testing.expectError(error.Usage, parseArgs(&(dot_args ++ .{ flag, "alternate.example" })));
    }
    inline for (.{
        .{ 1, "127.0.0.1:443" }, .{ 1, "bad..test:443" }, .{ 1, "host.test:0" },
        .{ 7, "127.0.0.1" },     .{ 7, "bad..test" },     .{ 9, "-" },
        .{ 11, "http" },         .{ 11, "https" },        .{ 13, "irc,h2" },
        .{ 13, "h3" },           .{ 13, "" },
    }) |item| {
        var args = dot_args;
        args[item[0]] = item[1];
        try testing.expectError(error.Usage, parseArgs(&args));
    }
}
