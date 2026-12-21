// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `armor ocsp` — display and verify a stapled OCSP response (RFC 6960), or
//! fetch one online with `-fetch`.
//!
//! All parse / signature / staple-servable decisions are substrate calls
//! (`src/crypto/ocsp.zig`). `-fetch` builds the RFC 6960 §4.1 OCSPRequest for
//! the leaf (CertID from the issuer Name and key, SHA-1 per RFC 5019 §2.1.1),
//! POSTs it (RFC 6960 Appendix A.1) through the daemon's `http_fetch` client to
//! the leaf's AIA id-ad-ocsp URL (RFC 5280 §4.2.2.1) or `-url`, and then fails
//! closed unless the response is signed by the issuer or an issuer-delegated
//! responder (RFC 6960 §4.2.2.2), names this exact CertID, says `good`, and is
//! current (thisUpdate/nextUpdate, RFC 6960 §4.2.2.1).

const std = @import("std");
const onyx_server = @import("onyx_server");
const common = @import("common.zig");

const ocsp = onyx_server.crypto.ocsp;
const x509 = onyx_server.crypto.x509;
const x509_verify = onyx_server.crypto.x509_verify;
const pem = onyx_server.proto.pem;
const acme_cli = onyx_server.daemon.acme_cli;
const http_fetch = onyx_server.daemon.http_fetch;
const ocsp_staple = onyx_server.daemon.ocsp_staple;
const tls_certs = onyx_server.daemon.tls_certs;

const Allocator = std.mem.Allocator;
const Writer = common.Writer;

pub const pem_label = "OCSP RESPONSE";

pub const Options = struct {
    in_path: []const u8 = "-",
    inform: common.Form = .auto,
    text: bool = false,
    noout: bool = false,
    verify: bool = false,
    ca_file: []const u8 = "",
    serial: ?[]const u8 = null,
    at_epoch: ?i64 = null,
    /// `-fetch` mode: query the responder for `cert`.
    fetch: bool = false,
    cert: ?[]const u8 = null,
    issuer: ?[]const u8 = null,
    url: ?[]const u8 = null,
    out_path: ?[]const u8 = null,
    timeout_ms: u31 = 10_000,
};

/// Largest OCSP response `-fetch` accepts (the daemon stapler uses the same).
pub const max_fetch_response_bytes: usize = 64 * 1024;

pub fn usage(w: *Writer) Writer.Error!void {
    try w.writeAll(
        \\usage: armor ocsp [-in <path>] [options]
        \\  -in <path>        OCSP response PEM/DER (default stdin)
        \\  -inform pem|der   force the input encoding (default: auto-detect)
        \\  -text             dump status, responder, serials, this/nextUpdate
        \\  -noout            suppress the response PEM reprint
        \\  -verify           authenticate the response (requires -CAfile)
        \\  -CAfile <bundle>  PEM trust anchors used as issuer / delegating CA
        \\  -serial <hex>     require that serial to be staple-servable (good + current)
        \\  -at <epoch>       evaluate freshness at this Unix time (default: now)
        \\
        \\       armor ocsp -fetch -cert <leaf|chain.pem> [-issuer <ca.pem>] [-url <uri>]
        \\                  [-CAfile <bundle>] [-out <resp.der>] [-at <epoch>] [-text]
        \\  -fetch            POST an OCSPRequest for -cert to its responder and verify
        \\  -cert <pem>       leaf (or leaf-first chain; chain[1] is the default issuer)
        \\  -issuer <pem>     issuing CA certificate
        \\  -url <uri>        responder URL (default: the leaf's AIA OCSP URL)
        \\  -CAfile <bundle>  with -fetch: trust anchors for an https:// responder
        \\  -out <file>       save the verified DER response (for s_server -status_file)
        \\
        \\Fail-closed on bad signature, unknown, revoked, or stale.
        \\
    );
}

pub fn parseArgs(args: []const []const u8) common.Error!Options {
    var opts = Options{};
    var cur = common.ArgCursor{ .args = args };
    while (cur.next()) |a| {
        if (std.mem.eql(u8, a, "-in")) {
            opts.in_path = try cur.value();
        } else if (std.mem.eql(u8, a, "-inform")) {
            opts.inform = try common.Form.parse(try cur.value());
        } else if (std.mem.eql(u8, a, "-text")) {
            opts.text = true;
        } else if (std.mem.eql(u8, a, "-noout")) {
            opts.noout = true;
        } else if (std.mem.eql(u8, a, "-verify")) {
            opts.verify = true;
        } else if (std.mem.eql(u8, a, "-CAfile")) {
            opts.ca_file = try cur.value();
        } else if (std.mem.eql(u8, a, "-serial")) {
            opts.serial = try cur.value();
        } else if (std.mem.eql(u8, a, "-at")) {
            opts.at_epoch = std.fmt.parseInt(i64, try cur.value(), 10) catch return error.Usage;
        } else if (std.mem.eql(u8, a, "-fetch")) {
            opts.fetch = true;
        } else if (std.mem.eql(u8, a, "-cert")) {
            opts.cert = try cur.value();
        } else if (std.mem.eql(u8, a, "-issuer")) {
            opts.issuer = try cur.value();
        } else if (std.mem.eql(u8, a, "-url")) {
            opts.url = try cur.value();
        } else if (std.mem.eql(u8, a, "-out")) {
            opts.out_path = try cur.value();
        } else if (a.len > 0 and a[0] == '-' and a.len > 1) {
            return error.Usage;
        } else {
            opts.in_path = a;
        }
    }
    if (opts.fetch) {
        // -fetch always verifies against the issuer; -verify/-serial belong to
        // the file mode.
        if (opts.cert == null or opts.verify or opts.serial != null) return error.Usage;
        return opts;
    }
    if (opts.cert != null or opts.issuer != null or opts.url != null or opts.out_path != null) return error.Usage;
    if (opts.verify and opts.ca_file.len == 0) return error.Usage;
    if (opts.serial != null and !opts.verify) return error.Usage;
    return opts;
}

pub fn run(gpa: Allocator, io: std.Io, opts: Options, out: *Writer) !void {
    if (opts.fetch) return runFetch(gpa, io, opts, out);
    const text = try common.readInput(gpa, io, opts.in_path);
    defer gpa.free(text);
    const der = try common.loadDer(gpa, text, pem_label, opts.inform);
    defer gpa.free(der);
    try runOnDer(gpa, io, opts, der, out);
}

pub fn runOnDer(gpa: Allocator, io: std.Io, opts: Options, der: []const u8, out: *Writer) !void {
    const parsed = try ocsp.parse(der);

    if (opts.text) try dumpText(&parsed, out);

    if (opts.verify) {
        const bundle_text = try common.readInput(gpa, io, opts.ca_file);
        defer gpa.free(bundle_text);
        var anchors = try acme_cli.loadTrustAnchors(gpa, bundle_text);
        defer {
            for (anchors.items) |a| gpa.free(a);
            anchors.deinit(gpa);
        }
        try authenticate(gpa, opts, parsed, der, anchors.items, out);
    }

    if (!opts.noout) {
        const buf = try gpa.alloc(u8, pem.encodedLen(pem_label, der.len));
        defer gpa.free(buf);
        try out.writeAll(try pem.encode(buf, pem_label, der));
    }
}

/// `-fetch`: build, send, and verify an OCSP request for the leaf.
pub fn runFetch(gpa: Allocator, io: std.Io, opts: Options, out: *Writer) !void {
    const chain = try tls_certs.loadCertChain(gpa, io, opts.cert orelse return error.Usage);
    defer {
        for (chain) |der| gpa.free(der);
        gpa.free(chain);
    }
    if (chain.len == 0) return error.EmptyCertificateChain;
    const issuer_chain: ?[][]const u8 = if (opts.issuer) |p| try tls_certs.loadCertChain(gpa, io, p) else null;
    defer if (issuer_chain) |ic| {
        for (ic) |der| gpa.free(der);
        gpa.free(ic);
    };
    const issuer_der: []const u8 = if (issuer_chain) |ic| blk: {
        if (ic.len == 0) return error.EmptyCertificateChain;
        break :blk ic[0];
    } else if (chain.len > 1) chain[1] else return error.Usage;

    const leaf = try x509.parse(chain[0]);
    const issuer = try x509.parse(issuer_der);
    // RFC 6960 §4.1.1: the CertID names the leaf's issuer; refuse to ask about
    // a pairing the responder could only answer `unknown` for.
    if (!x509_verify.namesEqual(leaf.issuer_der, issuer.subject_der)) return error.IssuerMismatch;

    const url_text = opts.url orelse leaf.aia_ocsp_url;
    if (url_text.len == 0) return error.NoOcspUrl;
    const url = try http_fetch.parseUrl(url_text);

    var anchors: std.ArrayList([]u8) = .empty;
    defer {
        for (anchors.items) |a| gpa.free(a);
        anchors.deinit(gpa);
    }
    if (opts.ca_file.len != 0) {
        const bundle_text = try common.readInput(gpa, io, opts.ca_file);
        defer gpa.free(bundle_text);
        anchors = try acme_cli.loadTrustAnchors(gpa, bundle_text);
    }
    if (url.tls and anchors.items.len == 0) return error.Usage; // https needs -CAfile
    const view = try gpa.alloc([]const u8, anchors.items.len);
    defer gpa.free(view);
    for (anchors.items, 0..) |a, i| view[i] = a;

    const request = try ocsp.buildRequestForCerts(gpa, leaf, issuer);
    defer gpa.free(request);
    const http_resp = try http_fetch.post(gpa, url, "application/ocsp-request", request, .{
        .trust_anchors = view,
        .connect_timeout_ms = opts.timeout_ms,
        .recv_timeout_ms = opts.timeout_ms,
        .max_response_bytes = max_fetch_response_bytes,
    });
    defer gpa.free(http_resp);
    const der = ocsp_staple.extractOcspBody(http_resp) orelse return error.BadOcspResponse;

    try out.print("Responder: {s}\n", .{url_text});
    const parsed = try ocsp.parse(der);
    if (opts.text) try dumpText(&parsed, out);
    const now = opts.at_epoch orelse common.wallClockSeconds();
    try verifyFetched(parsed, der, leaf, issuer, now, out);
    if (opts.out_path) |p| try common.writePublicFile(io, std.Io.Dir.cwd(), p, der);
}

/// Fail-closed verdict on a fetched response for exactly (`leaf`, `issuer`).
pub fn verifyFetched(parsed: ocsp.Parsed, der: []const u8, leaf: x509.Certificate, issuer: x509.Certificate, now: i64, out: *Writer) !void {
    if (!std.mem.eql(u8, parsed.der, der)) return error.BadOcspResponse;
    if (!ocsp.verifyResponseSignatureWithIssuer(parsed, issuer, now)) return error.BadSignature;
    const identity: ocsp.CertIdInput = .{
        .issuer_name_der = leaf.issuer_der,
        .issuer_key_bytes = issuer.subject_public_key,
        .serial_der = leaf.serial_der,
    };
    const single = ocsp.singleForCertId(parsed, identity) orelse return error.NoMatchingResponse;
    try out.print("Cert Status: {s}\n", .{@tagName(single.cert_status)});
    switch (single.cert_status) {
        .good => {},
        .revoked => return error.Revoked,
        .unknown => return error.UnknownStatus,
    }
    if (!ocsp.singleServable(single, now, ocsp.default_staple_skew_seconds)) {
        return error.Stale;
    }
    try out.writeAll("Response verifies: OK\n");
}

/// Authenticate `parsed` against already-decoded CA DERs. Tests drive this
/// directly so they do not need a temp file.
pub fn authenticate(
    gpa: Allocator,
    opts: Options,
    parsed: ocsp.Parsed,
    der: []const u8,
    anchors: []const []const u8,
    out: *Writer,
) !void {
    if (anchors.len == 0) return error.NoMatchingIssuer;
    if (!std.mem.eql(u8, parsed.der, der)) return error.BadOcspResponse;
    const now = opts.at_epoch orelse common.wallClockSeconds();
    const serial: ?[]u8 = if (opts.serial) |hex| try common.parseHexSerial(gpa, hex) else null;
    defer if (serial) |s| gpa.free(s);

    var verified_any = false;
    var last_err: anyerror = error.BadSignature;
    for (anchors) |anchor| {
        const cert = x509.parse(anchor) catch continue;
        if (!ocsp.verifyResponseSignatureWithIssuer(parsed, cert, now)) continue;
        verified_any = true;

        if (serial) |s| {
            const identity: ocsp.CertIdInput = .{
                .issuer_name_der = cert.subject_der,
                .issuer_key_bytes = cert.subject_public_key,
                .serial_der = s,
            };
            const single = ocsp.singleForCertId(parsed, identity) orelse {
                last_err = error.UnknownStatus;
                continue;
            };
            if (ocsp.singleServable(single, now, 0)) {
                try out.writeAll("serial ");
                try common.writeHex(out, s);
                try out.writeAll(": staple servable\n");
                return;
            }
            last_err = stapleFailureForSingle(single);
        } else {
            assertAllGoodAndCurrentForIssuer(&parsed, cert, now) catch |err| {
                last_err = err;
                continue;
            };
            try out.writeAll("Response verifies: OK\n");
            return;
        }
    }
    return if (verified_any) last_err else error.BadSignature;
}

fn stapleFailureForSingle(single: ocsp.SingleResponse) anyerror {
    return switch (single.cert_status) {
        .revoked => error.Revoked,
        .unknown => error.UnknownStatus,
        .good => error.Stale,
    };
}

const oid_sha1 = [_]u8{ 0x2B, 0x0E, 0x03, 0x02, 0x1A };
const oid_sha256 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
const oid_sha384 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };
const oid_sha512 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03 };

fn hashMatches(comptime Hash: type, single: ocsp.SingleResponse, issuer_name_der: []const u8, issuer_key_bytes: []const u8) bool {
    if (single.issuer_name_hash.len != Hash.digest_length or
        single.issuer_key_hash.len != Hash.digest_length) return false;
    var name_hash: [Hash.digest_length]u8 = undefined;
    Hash.hash(issuer_name_der, &name_hash, .{});
    var key_hash: [Hash.digest_length]u8 = undefined;
    Hash.hash(issuer_key_bytes, &key_hash, .{});
    return std.mem.eql(u8, single.issuer_name_hash, &name_hash) and
        std.mem.eql(u8, single.issuer_key_hash, &key_hash);
}

fn issuerHashesMatch(single: ocsp.SingleResponse, issuer_name_der: []const u8, issuer_key_bytes: []const u8) bool {
    if (issuer_name_der.len == 0 or issuer_key_bytes.len == 0) return false;
    if (std.mem.eql(u8, single.hash_algorithm_oid, &oid_sha1)) {
        return hashMatches(std.crypto.hash.Sha1, single, issuer_name_der, issuer_key_bytes);
    }
    if (std.mem.eql(u8, single.hash_algorithm_oid, &oid_sha256)) {
        return hashMatches(std.crypto.hash.sha2.Sha256, single, issuer_name_der, issuer_key_bytes);
    }
    if (std.mem.eql(u8, single.hash_algorithm_oid, &oid_sha384)) {
        return hashMatches(std.crypto.hash.sha2.Sha384, single, issuer_name_der, issuer_key_bytes);
    }
    if (std.mem.eql(u8, single.hash_algorithm_oid, &oid_sha512)) {
        return hashMatches(std.crypto.hash.sha2.Sha512, single, issuer_name_der, issuer_key_bytes);
    }
    return false;
}

fn assertAllGoodAndCurrentForIssuer(parsed: *const ocsp.Parsed, issuer: x509.Certificate, now: i64) !void {
    if (parsed.response_status != .successful) return error.UnknownStatus;
    if (parsed.response_count == 0) return error.UnknownStatus;
    var i: usize = 0;
    while (i < parsed.response_count) : (i += 1) {
        const single = parsed.responses[i];
        if (!issuerHashesMatch(single, issuer.subject_der, issuer.subject_public_key)) {
            return error.UnknownStatus;
        }
        // Fail closed on duplicate CertID/serial entries (e.g. good + revoked).
        const identity: ocsp.CertIdInput = .{
            .issuer_name_der = issuer.subject_der,
            .issuer_key_bytes = issuer.subject_public_key,
            .serial_der = single.serial,
        };
        if (ocsp.singleForCertId(parsed.*, identity) == null) return error.UnknownStatus;
        switch (single.cert_status) {
            .good => {},
            .revoked => return error.Revoked,
            .unknown => return error.UnknownStatus,
        }
        const next_bytes = single.next_update orelse return error.Stale;
        const this_epoch = x509.generalizedTimeToEpoch(single.this_update) catch return error.Stale;
        const next_epoch = x509.generalizedTimeToEpoch(next_bytes) catch return error.Stale;
        if (next_epoch <= this_epoch) return error.Stale;
        if (now < this_epoch) return error.Stale;
        if (now >= next_epoch) return error.Stale;
    }
}

fn dumpText(parsed: *const ocsp.Parsed, out: *Writer) !void {
    try out.writeAll("OCSP Response:\n");
    try out.print("  Status: {s}\n", .{@tagName(parsed.response_status)});
    try out.writeAll("  Responder: ");
    switch (parsed.responder_id_kind) {
        .none => try out.writeAll("none\n"),
        .by_name => {
            try out.writeAll("byName ");
            try common.writeColonHex(out, parsed.responder_id_value);
            try out.writeByte('\n');
        },
        .by_key => {
            try out.writeAll("byKey ");
            try common.writeColonHex(out, parsed.responder_id_value);
            try out.writeByte('\n');
        },
    }
    try out.print("  Responses: {d}\n", .{parsed.response_count});
    var i: usize = 0;
    while (i < parsed.response_count) : (i += 1) {
        const single = parsed.responses[i];
        try out.writeAll("    Serial: ");
        try common.writeHex(out, single.serial);
        try out.writeByte('\n');
        try out.print("    Cert Status: {s}\n", .{@tagName(single.cert_status)});
        try out.print("    This Update: {s}\n", .{single.this_update});
        if (single.next_update) |nu| {
            try out.print("    Next Update: {s}\n", .{nu});
        } else {
            try out.writeAll("    Next Update: <absent>\n");
        }
    }
}

const testing = std.testing;
const x509_selfsign = onyx_server.proto.x509_selfsign;
const Ed25519 = std.crypto.sign.Ed25519;

/// Mid-window instant for the mint fixture (thisUpdate 2026-01-02, nextUpdate 2026-02-02).
const fixture_now: i64 = 1_768_000_000;

fn mintCaAndGoodResponse(gpa: Allocator) !struct { ca_der: []u8, response: []u8, kp: Ed25519.KeyPair } {
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x5A)));
    var ca_buf: [2048]u8 = undefined;
    const ca_view = try x509_selfsign.buildSelfSigned(&ca_buf, .{
        .common_name = "armorcli ocsp ca",
        .not_before = fixture_now - 1000,
        .not_after = fixture_now + 100_000,
        .serial = &.{0x01},
        .key_pair = kp,
        .dns_names = &.{"ocsp-ca.test"},
        .is_ca = true,
    });
    const ca_cert = try x509.parse(ca_view);
    const response = try ocsp.testSignedOcspResponseForCertId(gpa, kp, .{
        .issuer_name_der = ca_cert.subject_der,
        .issuer_key_bytes = ca_cert.subject_public_key,
        .serial_der = &[_]u8{0x44},
    }, .good, "20260202030405Z");
    errdefer gpa.free(response);
    return .{ .ca_der = try gpa.dupe(u8, ca_view), .response = response, .kp = kp };
}

test "armorcli ocsp -text dumps a successful basic response" {
    const gpa = testing.allocator;
    const minted = try mintCaAndGoodResponse(gpa);
    defer gpa.free(minted.ca_der);
    defer gpa.free(minted.response);

    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();
    try runOnDer(gpa, std.testing.io, .{ .text = true, .noout = true }, minted.response, &aw.writer);
    try testing.expect(std.mem.indexOf(u8, aw.written(), "Status: successful") != null);
    try testing.expect(std.mem.indexOf(u8, aw.written(), "Serial: 44") != null);
    try testing.expect(std.mem.indexOf(u8, aw.written(), "Cert Status: good") != null);
    try testing.expect(std.mem.indexOf(u8, aw.written(), "This Update: 20260102030405Z") != null);
}

test "armorcli ocsp -verify accepts the issuing CA and rejects a stranger" {
    const gpa = testing.allocator;
    const minted = try mintCaAndGoodResponse(gpa);
    defer gpa.free(minted.ca_der);
    defer gpa.free(minted.response);

    const other_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x11)));
    var other_buf: [2048]u8 = undefined;
    const other_der = try x509_selfsign.buildSelfSigned(&other_buf, .{
        .common_name = "stranger",
        .not_before = fixture_now - 1000,
        .not_after = fixture_now + 100_000,
        .serial = &.{0x02},
        .key_pair = other_kp,
        .dns_names = &.{"other.test"},
        .is_ca = true,
    });

    const parsed = try ocsp.parse(minted.response);
    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();
    try authenticate(gpa, .{ .at_epoch = fixture_now }, parsed, minted.response, &.{minted.ca_der}, &aw.writer);
    try testing.expect(std.mem.indexOf(u8, aw.written(), "Response verifies: OK") != null);

    aw.clearRetainingCapacity();
    try testing.expectError(error.BadSignature, authenticate(
        gpa,
        .{ .at_epoch = fixture_now },
        parsed,
        minted.response,
        &.{other_der},
        &aw.writer,
    ));
}

test "armorcli ocsp -verify -serial is fail-closed on revoked, unknown, and stale" {
    const gpa = testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x5A)));
    var ca_buf: [2048]u8 = undefined;
    const ca_der = try x509_selfsign.buildSelfSigned(&ca_buf, .{
        .common_name = "armorcli ocsp ca",
        .not_before = fixture_now - 1000,
        .not_after = fixture_now + 100_000,
        .serial = &.{0x01},
        .key_pair = kp,
        .dns_names = &.{"ocsp-ca.test"},
        .is_ca = true,
    });

    const ca_cert = try x509.parse(ca_der);
    const identity: ocsp.CertIdInput = .{
        .issuer_name_der = ca_cert.subject_der,
        .issuer_key_bytes = ca_cert.subject_public_key,
        .serial_der = &[_]u8{0x44},
    };
    const good = try ocsp.testSignedOcspResponseForCertId(gpa, kp, identity, .good, "20260202030405Z");
    defer gpa.free(good);
    const revoked = try ocsp.testSignedOcspResponseForCertId(gpa, kp, identity, .revoked, "20260202030405Z");
    defer gpa.free(revoked);

    const good_parsed = try ocsp.parse(good);
    const revoked_parsed = try ocsp.parse(revoked);

    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();
    try authenticate(gpa, .{ .serial = "44", .at_epoch = fixture_now }, good_parsed, good, &.{ca_der}, &aw.writer);
    try testing.expect(std.mem.indexOf(u8, aw.written(), "staple servable") != null);

    try testing.expectError(error.Revoked, authenticate(
        gpa,
        .{ .serial = "44", .at_epoch = fixture_now },
        revoked_parsed,
        revoked,
        &.{ca_der},
        &aw.writer,
    ));
    try testing.expectError(error.UnknownStatus, authenticate(
        gpa,
        .{ .serial = "99", .at_epoch = fixture_now },
        good_parsed,
        good,
        &.{ca_der},
        &aw.writer,
    ));
    try testing.expectError(error.Stale, authenticate(
        gpa,
        .{ .serial = "44", .at_epoch = 1_900_000_000 },
        good_parsed,
        good,
        &.{ca_der},
        &aw.writer,
    ));
}

test "armorcli ocsp parseArgs requires -CAfile for -verify and -verify for -serial" {
    try testing.expectError(error.Usage, parseArgs(&.{"-verify"}));
    try testing.expectError(error.Usage, parseArgs(&.{ "-serial", "44" }));
    const opts = try parseArgs(&.{ "-verify", "-CAfile", "ca.pem", "-serial", "44", "-text", "-noout" });
    try testing.expect(opts.verify);
    try testing.expectEqualStrings("ca.pem", opts.ca_file);
    try testing.expectEqualStrings("44", opts.serial.?);
    try testing.expect(opts.text);
    try testing.expect(opts.noout);
}

test "armorcli ocsp rejects empty and truncated DER" {
    const gpa = testing.allocator;
    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();
    try testing.expectError(error.EmptyInput, runOnDer(gpa, std.testing.io, .{ .noout = true }, &.{}, &aw.writer));
    try testing.expectError(error.Truncated, runOnDer(
        gpa,
        std.testing.io,
        .{ .noout = true },
        &[_]u8{ 0x30, 0x10, 0x0A },
        &aw.writer,
    ));
}

test "armorcli ocsp -fetch parseArgs keeps fetch and file modes apart" {
    try testing.expectError(error.Usage, parseArgs(&.{"-fetch"}));
    try testing.expectError(error.Usage, parseArgs(&.{ "-fetch", "-cert", "c", "-verify", "-CAfile", "x" }));
    try testing.expectError(error.Usage, parseArgs(&.{ "-cert", "c" }));
    const o = try parseArgs(&.{ "-fetch", "-cert", "leaf.pem", "-issuer", "ca.pem", "-url", "http://ocsp.test/", "-out", "r.der" });
    try testing.expect(o.fetch);
    try testing.expectEqualStrings("ca.pem", o.issuer.?);
}

/// One-shot plain-HTTP OCSP responder: reads a complete POST, checks the
/// content type and that the body is the expected OCSPRequest, replies `der`.
const Responder = struct {
    listener: std.Io.net.Server,
    expect_request: []const u8,
    der: []const u8,
    request_ok: bool = false,

    fn main(self: *Responder) void {
        self.serve() catch {};
    }

    fn serve(self: *Responder) !void {
        const io = testing.io;
        const stream = try self.listener.accept(io);
        defer stream.close(io);
        var buf: [8192]u8 = undefined;
        var len: usize = 0;
        while (true) {
            var bufs = [_][]u8{buf[len..]};
            const n = (try stream.readWithControl(io, &bufs, &.{})).data_len;
            if (n == 0) return error.EndOfStream;
            len += n;
            const head_end = std.mem.indexOf(u8, buf[0..len], "\r\n\r\n") orelse continue;
            const body = buf[head_end + 4 .. len];
            if (body.len < self.expect_request.len) continue;
            const head = buf[0..head_end];
            self.request_ok = std.mem.startsWith(u8, head, "POST ") and
                std.mem.indexOf(u8, head, "Content-Type: application/ocsp-request") != null and
                std.mem.eql(u8, body, self.expect_request);
            break;
        }
        var w = stream.writer(io, &.{});
        try w.interface.print("HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{self.der.len});
        try w.interface.writeAll(self.der);
        try w.interface.flush();
    }
};

fn fetchFixture(gpa: Allocator, tmp: *std.testing.TmpDir, port: u16) !struct { kp: Ed25519.KeyPair, der: []u8, path: []u8 } {
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x5B)));
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/ocsp", .{port});
    var cert_buf: [2048]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "armorcli ocsp fetch",
        .not_before = fixture_now - 1000,
        .not_after = fixture_now + 100_000,
        .serial = &.{0x46},
        .key_pair = kp,
        .is_ca = true,
        .ocsp_url = url,
    });
    var pem_buf: [4096]u8 = undefined;
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "leaf.pem", .data = try pem.encode(&pem_buf, "CERTIFICATE", der) });
    return .{ .kp = kp, .der = try gpa.dupe(u8, der), .path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/leaf.pem", .{tmp.sub_path}) };
}

fn runFetchAgainst(gpa: Allocator, status: ocsp.CertStatus, out: *Writer) !bool {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var responder = Responder{ .listener = try addr.listen(io, .{ .reuse_address = true }), .expect_request = &.{}, .der = &.{} };
    defer responder.listener.deinit(io);
    const fx = try fetchFixture(gpa, &tmp, responder.listener.socket.address.getPort());
    defer gpa.free(fx.der);
    defer gpa.free(fx.path);

    // Self-issued fixture: the leaf is its own issuer, as in the daemon's
    // stapler tests.
    const cert = try x509.parse(fx.der);
    const request = try ocsp.buildRequestForCerts(gpa, cert, cert);
    defer gpa.free(request);
    const response = try ocsp.testSignedOcspResponseForCertId(gpa, fx.kp, .{
        .issuer_name_der = cert.subject_der,
        .issuer_key_bytes = cert.subject_public_key,
        .serial_der = cert.serial_der,
    }, status, "20260202030405Z");
    defer gpa.free(response);
    responder.expect_request = request;
    responder.der = response;

    const out_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/resp.der", .{tmp.sub_path});
    defer gpa.free(out_path);
    const thread = try std.Thread.spawn(.{}, Responder.main, .{&responder});
    var opts = try parseArgs(&.{ "-fetch", "-cert", fx.path, "-issuer", fx.path, "-out", out_path });
    opts.at_epoch = fixture_now;
    opts.timeout_ms = 5000;
    const result = runFetch(gpa, io, opts, out);
    thread.join();
    try testing.expect(responder.request_ok);
    try result;
    const saved = try tmp.dir.readFileAlloc(io, "resp.der", gpa, .limited(max_fetch_response_bytes));
    defer gpa.free(saved);
    return std.mem.eql(u8, saved, response);
}

test "armorcli ocsp -fetch posts the CertID request and verifies a good response" {
    const gpa = testing.allocator;
    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();
    try testing.expect(try runFetchAgainst(gpa, .good, &aw.writer));
    try testing.expect(std.mem.indexOf(u8, aw.written(), "Cert Status: good") != null);
    try testing.expect(std.mem.indexOf(u8, aw.written(), "Response verifies: OK") != null);
}

test "armorcli ocsp -fetch accepts equivalent issuer Names and hashes leaf issuer DER" {
    const gpa = testing.allocator;
    const issuer_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x71)));
    const leaf_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x72)));
    var issuer_buf: [2048]u8 = undefined;
    const issuer_der = try x509_selfsign.buildSelfSigned(&issuer_buf, .{
        .common_name = "ocsp.case.test",
        .not_before = fixture_now - 1000,
        .not_after = fixture_now + 100_000,
        .serial = &.{0x71},
        .key_pair = issuer_kp,
        .is_ca = true,
    });
    const issuer = try x509.parse(issuer_der);
    var leaf_buf: [2048]u8 = undefined;
    const leaf_der = try x509_selfsign.buildSelfSigned(&leaf_buf, .{
        .common_name = "OCSP.CASE.TEST",
        .not_before = fixture_now - 1000,
        .not_after = fixture_now + 100_000,
        .serial = &.{0x72},
        .key_pair = leaf_kp,
    });
    const leaf = try x509.parse(leaf_der);
    try testing.expect(!std.mem.eql(u8, leaf.issuer_der, issuer.subject_der));
    try testing.expect(x509_verify.namesEqual(leaf.issuer_der, issuer.subject_der));

    const response = try ocsp.testSignedOcspResponseForCertId(gpa, issuer_kp, .{
        .issuer_name_der = leaf.issuer_der,
        .issuer_key_bytes = issuer.subject_public_key,
        .serial_der = leaf.serial_der,
    }, .good, "20260202030405Z");
    defer gpa.free(response);
    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();
    try verifyFetched(try ocsp.parse(response), response, leaf, issuer, fixture_now, &aw.writer);
    try testing.expect(std.mem.indexOf(u8, aw.written(), "Response verifies: OK") != null);
}

test "armorcli ocsp -fetch fails closed on a revoked response and saves nothing" {
    const gpa = testing.allocator;
    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();
    try testing.expectError(error.Revoked, runFetchAgainst(gpa, .revoked, &aw.writer));
    try testing.expect(std.mem.indexOf(u8, aw.written(), "Response verifies: OK") == null);
}

test "armorcli ocsp verifyFetched rejects a stranger signature and a stale window" {
    const gpa = testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x5C)));
    const other = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x5D)));
    var cert_buf: [2048]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "armorcli ocsp verify",
        .not_before = fixture_now - 1000,
        .not_after = fixture_now + 100_000,
        .serial = &.{0x47},
        .key_pair = kp,
        .is_ca = true,
    });
    const cert = try x509.parse(der);
    const identity: ocsp.CertIdInput = .{ .issuer_name_der = cert.subject_der, .issuer_key_bytes = cert.subject_public_key, .serial_der = cert.serial_der };
    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();

    const forged = try ocsp.testSignedOcspResponseForCertId(gpa, other, identity, .good, "20260202030405Z");
    defer gpa.free(forged);
    try testing.expectError(error.BadSignature, verifyFetched(try ocsp.parse(forged), forged, cert, cert, fixture_now, &aw.writer));

    const good = try ocsp.testSignedOcspResponseForCertId(gpa, kp, identity, .good, "20260202030405Z");
    defer gpa.free(good);
    try testing.expectError(error.Stale, verifyFetched(try ocsp.parse(good), good, cert, cert, 1_900_000_000, &aw.writer));
    try verifyFetched(try ocsp.parse(good), good, cert, cert, fixture_now, &aw.writer);
}

fn appendTestDerLen(allocator: Allocator, out: *std.ArrayList(u8), len: usize) !void {
    if (len < 128) {
        try out.append(allocator, @intCast(len));
        return;
    }
    var tmp: [@sizeOf(usize)]u8 = undefined;
    var n = len;
    var count: usize = 0;
    while (n != 0) : (n >>= 8) {
        tmp[tmp.len - 1 - count] = @intCast(n & 0xff);
        count += 1;
    }
    try out.append(allocator, 0x80 | @as(u8, @intCast(count)));
    try out.appendSlice(allocator, tmp[tmp.len - count ..]);
}

fn appendTestDerTlv(allocator: Allocator, out: *std.ArrayList(u8), tag: u8, value: []const u8) !void {
    try out.append(allocator, tag);
    try appendTestDerLen(allocator, out, value.len);
    try out.appendSlice(allocator, value);
}

fn mintDuplicateSerialOcspResponse(
    allocator: Allocator,
    kp: Ed25519.KeyPair,
    identity: ocsp.CertIdInput,
) ![]u8 {
    var name_hash: [std.crypto.hash.Sha1.digest_length]u8 = undefined;
    std.crypto.hash.Sha1.hash(identity.issuer_name_der, &name_hash, .{});
    var key_hash: [std.crypto.hash.Sha1.digest_length]u8 = undefined;
    std.crypto.hash.Sha1.hash(identity.issuer_key_bytes, &key_hash, .{});

    var tbs_body: std.ArrayList(u8) = .empty;
    defer tbs_body.deinit(allocator);
    const pub_bytes = kp.public_key.toBytes();
    var rid_hash: [std.crypto.hash.Sha1.digest_length]u8 = undefined;
    std.crypto.hash.Sha1.hash(&pub_bytes, &rid_hash, .{});
    var rid_inner: std.ArrayList(u8) = .empty;
    defer rid_inner.deinit(allocator);
    try appendTestDerTlv(allocator, &rid_inner, x509.Tag.octet_string, &rid_hash);
    try appendTestDerTlv(allocator, &tbs_body, 0xA2, rid_inner.items);
    try appendTestDerTlv(allocator, &tbs_body, x509.Tag.generalized_time, "20260102030405Z");

    var responses_body: std.ArrayList(u8) = .empty;
    defer responses_body.deinit(allocator);
    for ([_]ocsp.CertStatus{ .good, .revoked }) |status| {
        var sha1_alg: std.ArrayList(u8) = .empty;
        defer sha1_alg.deinit(allocator);
        try appendTestDerTlv(allocator, &sha1_alg, x509.Tag.oid, &oid_sha1);
        try appendTestDerTlv(allocator, &sha1_alg, x509.Tag.null_value, "");

        var cert_id_body: std.ArrayList(u8) = .empty;
        defer cert_id_body.deinit(allocator);
        try appendTestDerTlv(allocator, &cert_id_body, x509.Tag.sequence, sha1_alg.items);
        try appendTestDerTlv(allocator, &cert_id_body, x509.Tag.octet_string, &name_hash);
        try appendTestDerTlv(allocator, &cert_id_body, x509.Tag.octet_string, &key_hash);
        try appendTestDerTlv(allocator, &cert_id_body, x509.Tag.integer, identity.serial_der);

        var single_body: std.ArrayList(u8) = .empty;
        defer single_body.deinit(allocator);
        try appendTestDerTlv(allocator, &single_body, x509.Tag.sequence, cert_id_body.items);
        if (status == .good) {
            try appendTestDerTlv(allocator, &single_body, 0x80, "");
        } else {
            var rev_body: std.ArrayList(u8) = .empty;
            defer rev_body.deinit(allocator);
            try appendTestDerTlv(allocator, &rev_body, x509.Tag.generalized_time, "20260102030405Z");
            try appendTestDerTlv(allocator, &single_body, x509.Tag.context_1_constructed, rev_body.items);
        }
        try appendTestDerTlv(allocator, &single_body, x509.Tag.generalized_time, "20260102030405Z");
        var next_body: std.ArrayList(u8) = .empty;
        defer next_body.deinit(allocator);
        try appendTestDerTlv(allocator, &next_body, x509.Tag.generalized_time, "20260202030405Z");
        try appendTestDerTlv(allocator, &single_body, x509.Tag.context_0_constructed, next_body.items);
        try appendTestDerTlv(allocator, &responses_body, x509.Tag.sequence, single_body.items);
    }
    try appendTestDerTlv(allocator, &tbs_body, x509.Tag.sequence, responses_body.items);

    var tbs: std.ArrayList(u8) = .empty;
    defer tbs.deinit(allocator);
    try appendTestDerTlv(allocator, &tbs, x509.Tag.sequence, tbs_body.items);
    const sig_bytes = (try kp.sign(tbs.items, null)).toBytes();

    var ed_alg: std.ArrayList(u8) = .empty;
    defer ed_alg.deinit(allocator);
    try appendTestDerTlv(allocator, &ed_alg, x509.Tag.oid, &[_]u8{ 0x2B, 0x65, 0x70 });
    var sig_bits: std.ArrayList(u8) = .empty;
    defer sig_bits.deinit(allocator);
    try sig_bits.append(allocator, 0);
    try sig_bits.appendSlice(allocator, &sig_bytes);

    var basic_body: std.ArrayList(u8) = .empty;
    defer basic_body.deinit(allocator);
    try basic_body.appendSlice(allocator, tbs.items);
    try appendTestDerTlv(allocator, &basic_body, x509.Tag.sequence, ed_alg.items);
    try appendTestDerTlv(allocator, &basic_body, x509.Tag.bit_string, sig_bits.items);
    var basic: std.ArrayList(u8) = .empty;
    defer basic.deinit(allocator);
    try appendTestDerTlv(allocator, &basic, x509.Tag.sequence, basic_body.items);

    var rb_body: std.ArrayList(u8) = .empty;
    defer rb_body.deinit(allocator);
    try appendTestDerTlv(allocator, &rb_body, x509.Tag.oid, &[_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01 });
    try appendTestDerTlv(allocator, &rb_body, x509.Tag.octet_string, basic.items);
    var rb: std.ArrayList(u8) = .empty;
    defer rb.deinit(allocator);
    try appendTestDerTlv(allocator, &rb, x509.Tag.sequence, rb_body.items);

    var outer_body: std.ArrayList(u8) = .empty;
    defer outer_body.deinit(allocator);
    try appendTestDerTlv(allocator, &outer_body, 0x0A, &[_]u8{0});
    try appendTestDerTlv(allocator, &outer_body, x509.Tag.context_0_constructed, rb.items);
    var outer: std.ArrayList(u8) = .empty;
    errdefer outer.deinit(allocator);
    try appendTestDerTlv(allocator, &outer, x509.Tag.sequence, outer_body.items);
    return outer.toOwnedSlice(allocator);
}

test "armorcli ocsp -verify rejects cross-CA CertID issuer hashes and duplicate serials" {
    const gpa = testing.allocator;
    const ca1_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x6A)));
    const ca2_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x6B)));

    var ca1_buf: [2048]u8 = undefined;
    const ca1_der = try x509_selfsign.buildSelfSigned(&ca1_buf, .{
        .common_name = "ocsp ca one",
        .not_before = fixture_now - 1000,
        .not_after = fixture_now + 100_000,
        .serial = &.{0x01},
        .key_pair = ca1_kp,
        .is_ca = true,
    });
    var ca2_buf: [2048]u8 = undefined;
    const ca2_der = try x509_selfsign.buildSelfSigned(&ca2_buf, .{
        .common_name = "ocsp ca two",
        .not_before = fixture_now - 1000,
        .not_after = fixture_now + 100_000,
        .serial = &.{0x02},
        .key_pair = ca2_kp,
        .is_ca = true,
    });
    const ca1 = try x509.parse(ca1_der);
    const ca2 = try x509.parse(ca2_der);

    var aw = Writer.Allocating.init(gpa);
    defer aw.deinit();

    // (a) Signed by CA1, but CertID carries CA2's issuerNameHash / issuerKeyHash.
    const cross_ca = try ocsp.testSignedOcspResponseForCertId(gpa, ca1_kp, .{
        .issuer_name_der = ca2.subject_der,
        .issuer_key_bytes = ca2.subject_public_key,
        .serial_der = &[_]u8{0x44},
    }, .good, "20260202030405Z");
    defer gpa.free(cross_ca);
    const cross_parsed = try ocsp.parse(cross_ca);
    try testing.expectError(error.UnknownStatus, authenticate(gpa, .{ .serial = "44", .at_epoch = fixture_now }, cross_parsed, cross_ca, &.{ca1_der}, &aw.writer));
    try testing.expectError(error.UnknownStatus, authenticate(gpa, .{ .at_epoch = fixture_now }, cross_parsed, cross_ca, &.{ca1_der}, &aw.writer));
    try testing.expectError(error.UnknownStatus, authenticate(gpa, .{ .serial = "44", .at_epoch = fixture_now }, cross_parsed, cross_ca, &.{ ca1_der, ca2_der }, &aw.writer));

    // (b) Duplicate serial 44 (good + revoked) under CA1 must fail closed.
    const dup_der = try mintDuplicateSerialOcspResponse(gpa, ca1_kp, .{
        .issuer_name_der = ca1.subject_der,
        .issuer_key_bytes = ca1.subject_public_key,
        .serial_der = &[_]u8{0x44},
    });
    defer gpa.free(dup_der);
    const dup_parsed = try ocsp.parse(dup_der);
    try testing.expectEqual(@as(usize, 2), dup_parsed.response_count);
    try testing.expectError(error.UnknownStatus, authenticate(gpa, .{ .serial = "44", .at_epoch = fixture_now }, dup_parsed, dup_der, &.{ca1_der}, &aw.writer));
    try testing.expectError(error.UnknownStatus, authenticate(gpa, .{ .at_epoch = fixture_now }, dup_parsed, dup_der, &.{ca1_der}, &aw.writer));
}
