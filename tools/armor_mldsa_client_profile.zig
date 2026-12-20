// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Focused executable profile for the opt-in Armor v2 TLS client boundary.
//! Its identity provider is inert, so policy and cleanup checks never sign.

const std = @import("std");
const onyx_server = @import("onyx_server");

const tls_client = onyx_server.crypto.tls_client;
const SignatureScheme = onyx_server.proto.tls_signature_scheme.SignatureScheme;
const NamedGroup = onyx_server.proto.supported_groups.NamedGroup;

/// Root declaration enables the isolated `tls_client.Next` API in `zig run`.
pub const ArmorTlsV2ClientIdentity = FakeIdentity;

const FakeIdentity = struct {
    cancel_count: usize = 0,
    select_count: usize = 0,
    sign_count: usize = 0,

    pub fn acceptsServerProof(self: *const FakeIdentity, server_scheme: SignatureScheme) bool {
        _ = self;
        return server_scheme == .mldsa65;
    }

    pub fn select(self: *FakeIdentity, sni: []const u8, hash_len: usize) error{UnexpectedProviderUse}!void {
        _ = sni;
        _ = hash_len;
        self.select_count += 1;
        return error.UnexpectedProviderUse;
    }

    pub fn scheme(self: *const FakeIdentity) SignatureScheme {
        _ = self;
        return .mldsa65;
    }

    pub fn chain(self: *const FakeIdentity) []const []const u8 {
        _ = self;
        return &.{};
    }

    pub fn directIssuer(self: *const FakeIdentity) []const u8 {
        _ = self;
        return &.{};
    }

    pub fn sign(self: *FakeIdentity, digest: []const u8, out: []u8) error{UnexpectedProviderUse}!usize {
        _ = digest;
        _ = out;
        self.sign_count += 1;
        return error.UnexpectedProviderUse;
    }

    pub fn cancel(self: *FakeIdentity) void {
        self.cancel_count += 1;
    }
};

const Fixture = struct {
    key_pair: std.crypto.sign.Ed25519.KeyPair = undefined,
    client_key_pair: onyx_server.crypto.sign.KeyPair = undefined,
    anchor_buf: [2048]u8 = undefined,
    anchor_der: []const u8 = &.{},
    anchors: [1][]const u8 = undefined,

    fn init(self: *Fixture) !void {
        const seed: [std.crypto.sign.Ed25519.KeyPair.seed_length]u8 = @splat(0x6d);
        self.key_pair = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seed);
        self.client_key_pair = try onyx_server.crypto.sign.KeyPair.fromSeed(seed);
        self.anchor_der = try onyx_server.proto.x509_selfsign.buildSelfSigned(&self.anchor_buf, .{
            .common_name = "server.armor.test",
            .not_before = 1_700_000_000,
            .not_after = 4_000_000_000,
            .serial = &.{ 0x6d, 1 },
            .key_pair = self.key_pair,
            .dns_names = &.{"server.armor.test"},
            .is_ca = true,
        });
        self.anchors[0] = self.anchor_der;
    }

    fn deinit(self: *Fixture) void {
        self.client_key_pair.deinit();
    }

    fn options(self: *const Fixture) tls_client.Options {
        return .{
            .server_name = "server.armor.test",
            .trust_anchors = &self.anchors,
            .groups = &.{.x25519},
            .initial_share_count = 0,
            .now_unix_seconds = 1_800_000_000,
            .require_mldsa = true,
            .enforce_cert_signature_schemes = true,
            .cert_signature_schemes = &.{.ed25519},
            .grease = false,
        };
    }
};

fn expectInitRejected(allocator: std.mem.Allocator, options: tls_client.Options, expected: anyerror) !void {
    var provider: FakeIdentity = .{};
    try std.testing.expectError(expected, tls_client.Next.init(allocator, options, &provider));
    try expectProviderUnused(&provider, 1);
}

fn expectProviderUnused(provider: *const FakeIdentity, expected_cancel_count: usize) !void {
    try std.testing.expectEqual(expected_cancel_count, provider.cancel_count);
    try std.testing.expectEqual(@as(usize, 0), provider.select_count);
    try std.testing.expectEqual(@as(usize, 0), provider.sign_count);
}

fn checkInitRejectsPrerequisites(allocator: std.mem.Allocator, fixture: *const Fixture) !void {
    var options = fixture.options();
    options.trust_anchors = &.{};
    try expectInitRejected(allocator, options, error.UnknownCa);

    options = fixture.options();
    options.now_unix_seconds = null;
    try expectInitRejected(allocator, options, error.BadState);

    options = fixture.options();
    options.require_mldsa = false;
    try expectInitRejected(allocator, options, error.BadState);

    options = fixture.options();
    options.enforce_cert_signature_schemes = false;
    try expectInitRejected(allocator, options, error.BadState);

    options = fixture.options();
    options.cert_signature_schemes = null;
    try expectInitRejected(allocator, options, error.BadState);

    options = fixture.options();
    options.server_name = "";
    try expectInitRejected(allocator, options, error.BadHandshake);

    options = fixture.options();
    options.offer_raw_public_key = true;
    try expectInitRejected(allocator, options, error.BadState);

    options = fixture.options();
    options.ech_config_list = &.{0x00};
    try expectInitRejected(allocator, options, error.BadState);

    options = fixture.options();
    options.require_ech = true;
    try expectInitRejected(allocator, options, error.BadState);

    options = fixture.options();
    options.ech_grease = true;
    try expectInitRejected(allocator, options, error.BadState);
}

fn checkRuntimeRejectsLegacy(allocator: std.mem.Allocator, fixture: *const Fixture) !void {
    {
        var provider: FakeIdentity = .{};
        var client = try tls_client.Next.init(allocator, fixture.options(), &provider);
        var client_needs_deinit = true;
        defer if (client_needs_deinit) client.deinit();

        client.disableServerCertVerification();
        try std.testing.expectError(error.BadState, client.start());
        try std.testing.expect(client.sessionInfo() == null);
        try std.testing.expect(client.takeSessionTicket() == null);
        try expectProviderUnused(&provider, 1);

        client.deinit();
        client_needs_deinit = false;
        try expectProviderUnused(&provider, 1);
    }

    {
        var provider: FakeIdentity = .{};
        var client = try tls_client.Next.init(allocator, fixture.options(), &provider);
        var client_needs_deinit = true;
        defer if (client_needs_deinit) client.deinit();

        client.setClientCertForTest(fixture.anchor_der, fixture.client_key_pair);
        try std.testing.expectError(error.BadState, client.start());
        try std.testing.expect(client.sessionInfo() == null);
        try expectProviderUnused(&provider, 1);

        client.deinit();
        client_needs_deinit = false;
        try expectProviderUnused(&provider, 1);
    }
}

fn checkRawKeyRejection(allocator: std.mem.Allocator, fixture: *const Fixture) !void {
    const parsed_anchor = try onyx_server.crypto.x509.parse(fixture.anchor_der);

    {
        var provider: FakeIdentity = .{};
        var client = try tls_client.Next.init(allocator, fixture.options(), &provider);
        var client_needs_deinit = true;
        defer if (client_needs_deinit) client.deinit();

        client.setClientRawPublicKeyForTest(parsed_anchor.spki_der, fixture.client_key_pair);
        client.declineClientCertForTest();
        try std.testing.expectError(error.BadState, client.start());
        try std.testing.expect(client.sessionInfo() == null);
        try std.testing.expect(client.takeSessionTicket() == null);
        try expectProviderUnused(&provider, 1);

        client.deinit();
        client_needs_deinit = false;
        try expectProviderUnused(&provider, 1);
    }

    {
        var provider: FakeIdentity = .{};
        var client = try tls_client.Next.init(allocator, fixture.options(), &provider);
        var client_needs_deinit = true;
        defer if (client_needs_deinit) client.deinit();

        const hello = try client.start();
        defer allocator.free(hello);
        client.setClientRawPublicKeyForTest(parsed_anchor.spki_der, fixture.client_key_pair);
        client.declineClientCertForTest();
        try std.testing.expectError(error.BadState, client.feed(&.{}));
        try std.testing.expect(client.sessionInfo() == null);
        try std.testing.expect(client.takeSessionTicket() == null);
        try expectProviderUnused(&provider, 1);

        client.deinit();
        client_needs_deinit = false;
        try expectProviderUnused(&provider, 1);
    }
}

fn checkTicketsAndUnfinishedHandshake(allocator: std.mem.Allocator, fixture: *const Fixture) !void {
    var provider: FakeIdentity = .{};
    var client = try tls_client.Next.init(allocator, fixture.options(), &provider);
    var client_needs_deinit = true;
    defer if (client_needs_deinit) client.deinit();

    try std.testing.expectError(error.BadState, client.setSessionTicket("not a ticket", 0));
    try std.testing.expectError(error.BadState, client.setEarlyData("early"));
    try std.testing.expect(client.takeSessionTicket() == null);
    try std.testing.expect(client.earlyDataAccepted() == null);
    try std.testing.expect(client.sessionInfo() == null);

    const hello = try client.start();
    defer allocator.free(hello);
    try std.testing.expect(hello.len != 0);
    try std.testing.expect(client.takeSessionTicket() == null);
    try std.testing.expect(client.earlyDataAccepted() == null);
    try std.testing.expect(client.sessionInfo() == null);
    try std.testing.expectEqual(@as(usize, 0), provider.select_count);
    try std.testing.expectEqual(@as(usize, 0), provider.sign_count);

    const result = try client.feed(&.{});
    try std.testing.expect(result == .need_more);
    try std.testing.expect(client.sessionInfo() == null);
    try std.testing.expectEqual(@as(usize, 0), provider.sign_count);

    client.deinit();
    client_needs_deinit = false;
    try expectProviderUnused(&provider, 1);
}

fn allocationProbe(allocator: std.mem.Allocator, anchor_der: []const u8) !void {
    var provider: FakeIdentity = .{};
    var anchors = [_][]const u8{anchor_der};
    const options: tls_client.Options = .{
        .server_name = "server.armor.test",
        .trust_anchors = &anchors,
        .groups = &.{NamedGroup.x25519},
        .initial_share_count = 0,
        .now_unix_seconds = 1_800_000_000,
        .require_mldsa = true,
        .enforce_cert_signature_schemes = true,
        .cert_signature_schemes = &.{SignatureScheme.ed25519},
        .grease = false,
    };

    var maybe_client: ?tls_client.Client = null;
    var operation_error: ?anyerror = null;
    var handshake_started = false;
    if (tls_client.Next.init(allocator, options, &provider)) |client| {
        maybe_client = client;
    } else |err| {
        operation_error = err;
    }

    if (maybe_client) |*client| {
        if (client.start()) |hello| {
            handshake_started = true;
            allocator.free(hello);
        } else |err| {
            operation_error = err;
        }
        client.deinit();
    }

    try expectProviderUnused(&provider, 1);
    if (operation_error) |err| return err;
    try std.testing.expect(handshake_started);
}

pub fn main(init: std.process.Init) !void {
    var fixture: Fixture = .{};
    try fixture.init();
    defer fixture.deinit();

    try checkInitRejectsPrerequisites(init.gpa, &fixture);
    try checkRuntimeRejectsLegacy(init.gpa, &fixture);
    try checkRawKeyRejection(init.gpa, &fixture);
    try checkTicketsAndUnfinishedHandshake(init.gpa, &fixture);
    try std.testing.checkAllAllocationFailures(init.gpa, allocationProbe, .{fixture.anchor_der});

    std.debug.print("PASS Armor v2 client profile checks=5\n", .{});
}
