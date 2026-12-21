// SPDX-License-Identifier: AGPL-3.0-or-later
//! Selects an ECH-required TLS destination from a caller-authenticated SVCB
//! RRset. This module performs no DNS, authentication, or network I/O.
//! Supply the complete ALPN offer for TLS over TCP in options.alpn_protocols.
//! Each profile requires an explicit overlap. Do not include QUIC-only protocols.
//! Matching selects a transport and preserves the caller's entire TLS offer.

const std = @import("std");
const tls_client = @import("tls_client.zig");
const provision = @import("tls_ech_provision.zig");
const svcb_rdata = @import("../proto/svcb_rdata.zig");

pub const max_rrs = 32;
pub const max_addresses = 32;
pub const max_rrset_bytes = 65535;
pub const max_chain = 8;
pub const max_chain_bytes = 4 * max_rrset_bytes;

pub const Profile = enum {
    https,
    irc,

    /// Only the supported TCP application protocols may be requested by
    /// the resolver. Other ALPNs can require a different transport.
    pub fn accepts(self: Profile, id: []const u8) bool {
        return switch (self) {
            .https => std.mem.eql(u8, id, "h2") or std.mem.eql(u8, id, "http/1.1"),
            .irc => std.mem.eql(u8, id, "irc"),
        };
    }
};

/// Complete authenticated SVCB/HTTPS input for one requested service name.
/// `owner` and each RDATA are borrowed; the selected ECH bytes must remain
/// readable and unchanged until the returned provisioner is deinitialized.
pub const AuthenticatedRrset = struct {
    profile: Profile,
    owner: []const u8,
    rdatas: []const []const u8,
    expires_at_unix_seconds: i64,
};

/// An authenticated address record supplied by the caller. No address hints
/// from SVCB RDATA are used to construct the destination.
pub const AuthenticatedAddress = struct {
    hostname: []const u8,
    address: provision.IpAddress,
    expires_at_unix_seconds: i64,
};

pub const Error = provision.Error || error{
    InvalidPort,
    ProfileMismatch,
    InvalidOwner,
    NoUsableClock,
    RrsetExpired,
    TooManyRecords,
    RrsetTooLarge,
    TooManyAddresses,
    MalformedRdata,
    AliasModeUnsupported,
    AliasChainTooLong,
    IncompleteAliasChain,
    AliasTargetMismatch,
    AliasLoop,
    ServiceUnavailable,
    NoCompatibleRecord,
    NoLiveAuthenticatedAddress,
};

/// Validate all authenticated records, select the lowest compatible positive
/// priority (reservoir-randomizing equal priorities), then pin one live address
/// for the selected target. The TLS origin remains `options.server_name` and
/// `requested_port`; only the transport destination may follow SVCB target and
/// port parameters.
pub fn init(
    allocator: std.mem.Allocator,
    options: tls_client.Options,
    requested_port: u16,
    profile: Profile,
    rrset: AuthenticatedRrset,
    addresses: []const AuthenticatedAddress,
    now: i64,
    random: std.Random,
) Error!provision.Provisioner {
    return initChain(allocator, options, requested_port, profile, &.{rrset}, addresses, now, random) catch |err| switch (err) {
        error.IncompleteAliasChain, error.ServiceUnavailable => error.AliasModeUnsupported,
        else => err,
    };
}

/// Follows a strict, caller-authenticated AliasMode chain (RFC 9460 section
/// 2.4) and selects the final ServiceMode record. Alias names never reach SNI,
/// certificate verification or the protected ClientHello. The caller supplies
/// a complete path including the final ServiceMode RRset. A path can contain
/// up to seven aliases. Resolution and authentication remain caller duties.
pub fn initChain(
    allocator: std.mem.Allocator,
    options: tls_client.Options,
    requested_port: u16,
    profile: Profile,
    chain: []const AuthenticatedRrset,
    addresses: []const AuthenticatedAddress,
    now: i64,
    random: std.Random,
) Error!provision.Provisioner {
    if (now <= 0) return error.NoUsableClock;
    if (requested_port == 0) return error.InvalidPort;
    if (chain.len == 0) return error.IncompleteAliasChain;
    if (chain.len > max_chain) return error.AliasChainTooLong;
    if (addresses.len > max_addresses) return error.TooManyAddresses;

    var total_bytes: usize = 0;
    for (chain) |hop| {
        if (hop.profile != profile) return error.ProfileMismatch;
        if (hop.expires_at_unix_seconds <= now) return error.RrsetExpired;
        if (hop.rdatas.len > max_rrs) return error.TooManyRecords;
        var bytes: usize = 0;
        for (hop.rdatas) |rdata| {
            if (rdata.len > max_rrset_bytes - bytes) return error.RrsetTooLarge;
            bytes += rdata.len;
        }
        if (bytes > max_chain_bytes - total_bytes) return error.RrsetTooLarge;
        total_bytes += bytes;
    }

    var expected_owner_buf: [300]u8 = undefined;
    const expected_owner = expectedOwner(&expected_owner_buf, profile, requested_port, options.server_name) orelse
        return error.InvalidOwner;
    const first_owner = trimFinalDot(chain[0].owner);
    if (first_owner.len == 0 or first_owner[first_owner.len - 1] == '.' or
        !std.ascii.eqlIgnoreCase(first_owner, expected_owner)) return error.InvalidOwner;

    // Parse every record of each hop before following a link. Only one
    // RRset needs to be live at a time. Selected ECH bytes borrow RDATA.
    var storage: [max_rrs]svcb_rdata.Record = undefined;
    var expiry: i64 = std.math.maxInt(i64);
    for (chain, 0..) |hop, i| {
        const records = storage[0..hop.rdatas.len];
        for (hop.rdatas, records) |raw, *record| {
            record.* = svcb_rdata.parse(raw) catch return error.MalformedRdata;
        }
        expiry = @min(expiry, hop.expires_at_unix_seconds);
        if (i + 1 == chain.len) {
            for (records) |record| {
                if (record.priority != 0) continue;
                if (record.target.len == 1) return error.ServiceUnavailable;
                return error.IncompleteAliasChain;
            }
            return selectService(allocator, options, requested_port, profile, expiry, trimFinalDot(hop.owner), records, addresses, now, random);
        }
        if (!hasAlias(records)) return error.IncompleteAliasChain;
        const next_owner = trimFinalDot(chain[i + 1].owner);
        if (next_owner.len == 0 or next_owner.len > 253 or next_owner[next_owner.len - 1] == '.') return error.InvalidOwner;
        for (chain[0 .. i + 1]) |seen| {
            if (std.ascii.eqlIgnoreCase(trimFinalDot(seen.owner), next_owner)) return error.AliasLoop;
        }
        try aliasTargetFor(records, next_owner);
    }
    unreachable;
}

fn hasAlias(records: []const svcb_rdata.Record) bool {
    for (records) |record| if (record.priority == 0) return true;
    return false;
}

/// `next_owner` must equal the TargetName of some AliasMode record. A root
/// TargetName means the service is unavailable. SvcParams are ignored.
fn aliasTargetFor(records: []const svcb_rdata.Record, next_owner: []const u8) Error!void {
    var saw_root = false;
    for (records) |record| {
        if (record.priority != 0) continue;
        if (record.target.len == 1) {
            saw_root = true;
            continue;
        }
        if (record.targetMatches("", next_owner)) return;
    }
    if (saw_root) return error.ServiceUnavailable;
    return error.AliasTargetMismatch;
}

fn selectService(
    allocator: std.mem.Allocator,
    options: tls_client.Options,
    requested_port: u16,
    profile: Profile,
    expiry: i64,
    owner: []const u8,
    records: []const svcb_rdata.Record,
    addresses: []const AuthenticatedAddress,
    now: i64,
    random: std.Random,
) Error!provision.Provisioner {
    var best_index: ?usize = null;
    var best_priority: u16 = std.math.maxInt(u16);
    var best_ties: usize = 0;
    var first_ech_error: ?provision.Error = null;
    var unusable_port = false;

    for (records, 0..) |record, index| {
        if (!record.mandatory_supported) continue;
        if (!alpnCompatible(profile, record, options.alpn_protocols)) continue;
        if (!hasLiveAddress(record, owner, addresses, now)) continue;
        const ech_list = record.ech orelse continue;

        _ = provision.selectUsableConfig(ech_list, options.server_name) catch |err| {
            if (first_ech_error == null) first_ech_error = err;
            continue;
        };

        // A wire-valid port zero cannot be used by this TCP transport. It
        // must not outrank a reachable service or enter a priority tie.
        if (record.port == 0) {
            unusable_port = true;
            continue;
        }

        if (best_index == null or record.priority < best_priority) {
            best_index = index;
            best_priority = record.priority;
            best_ties = 1;
        } else if (record.priority == best_priority) {
            best_ties += 1;
            if (random.uintLessThan(usize, best_ties) == 0) best_index = index;
        }
    }

    const selected_index = best_index orelse {
        if (unusable_port) return error.InvalidPort;
        if (first_ech_error) |err| return err;
        return error.NoCompatibleRecord;
    };
    const selected = records[selected_index];

    var selected_address: ?AuthenticatedAddress = null;
    var address_ties: usize = 0;
    for (addresses) |address| {
        if (address.expires_at_unix_seconds <= now) continue;
        if (!selected.targetMatches(owner, trimFinalDot(address.hostname))) continue;
        address_ties += 1;
        if (address_ties == 1 or random.uintLessThan(usize, address_ties) == 0) {
            selected_address = address;
        }
    }
    const address = selected_address orelse return error.NoLiveAuthenticatedAddress;
    const destination_port = selected.port orelse requested_port;
    std.debug.assert(destination_port != 0);

    const binding: provision.AuthenticatedServiceBinding = .{
        .original_hostname = options.server_name,
        .original_port = requested_port,
        .destination = .{ .address = address.address, .port = destination_port },
        .expires_at_unix_seconds = @min(expiry, address.expires_at_unix_seconds),
        .ech_config_list = selected.ech orelse return error.NoCompatibleRecord,
    };
    return provision.Provisioner.initAt(allocator, options, requested_port, binding, now);
}

pub fn expectedOwner(buf: []u8, profile: Profile, port: u16, hostname: []const u8) ?[]const u8 {
    const owner = switch (profile) {
        .https => if (port == 443)
            hostname
        else
            std.fmt.bufPrint(buf, "_{d}._https.{s}", .{ port, hostname }) catch return null,
        .irc => std.fmt.bufPrint(buf, "_{d}._irc.{s}", .{ port, hostname }) catch return null,
    };
    if (owner.len == 0 or owner.len > 253) return null;
    return owner;
}

fn trimFinalDot(name: []const u8) []const u8 {
    if (name.len > 1 and name[name.len - 1] == '.') return name[0 .. name.len - 1];
    return name;
}

fn hasLiveAddress(
    record: svcb_rdata.Record,
    owner: []const u8,
    addresses: []const AuthenticatedAddress,
    now: i64,
) bool {
    for (addresses) |address| {
        if (address.expires_at_unix_seconds > now and
            record.targetMatches(owner, trimFinalDot(address.hostname))) return true;
    }
    return false;
}

pub fn alpnCompatible(profile: Profile, record: svcb_rdata.Record, client_alpn: []const []const u8) bool {
    switch (profile) {
        .https => {
            for (client_alpn) |protocol| {
                if (std.mem.eql(u8, protocol, "h2") and record.offersAlpn("h2")) return true;
                if (std.mem.eql(u8, protocol, "http/1.1") and
                    (record.offersAlpn("http/1.1") or !record.no_default_alpn)) return true;
            }
            return false;
        },
        .irc => {
            if (!record.offersAlpn("irc")) return false;
            for (client_alpn) |protocol| if (std.mem.eql(u8, protocol, "irc")) return true;
            return false;
        },
    }
}

const TestRdata = struct {
    bytes: [2048]u8 = undefined,
    len: usize = 0,

    fn init(priority: u16, target: []const u8) TestRdata {
        var result = TestRdata{};
        result.put16(priority);
        result.putName(target);
        return result;
    }

    fn put(self: *TestRdata, value: []const u8) void {
        @memcpy(self.bytes[self.len..][0..value.len], value);
        self.len += value.len;
    }

    fn put16(self: *TestRdata, value: u16) void {
        var bytes: [2]u8 = undefined;
        std.mem.writeInt(u16, &bytes, value, .big);
        self.put(&bytes);
    }

    fn putName(self: *TestRdata, name: []const u8) void {
        if (std.mem.eql(u8, name, ".")) {
            self.put(&.{0});
            return;
        }
        var labels = std.mem.splitScalar(u8, name, '.');
        while (labels.next()) |label| {
            self.bytes[self.len] = @intCast(label.len);
            self.len += 1;
            self.put(label);
        }
        self.put(&.{0});
    }

    fn param(self: *TestRdata, key: u16, value: []const u8) void {
        self.put16(key);
        self.put16(@intCast(value.len));
        self.put(value);
    }

    fn alpn(self: *TestRdata, protocols: []const []const u8) void {
        var encoded: [128]u8 = undefined;
        var n: usize = 0;
        for (protocols) |protocol| {
            encoded[n] = @intCast(protocol.len);
            n += 1;
            @memcpy(encoded[n..][0..protocol.len], protocol);
            n += protocol.len;
        }
        self.param(1, encoded[0..n]);
    }

    fn noDefaultAlpn(self: *TestRdata) void {
        self.param(2, &.{});
    }

    fn port(self: *TestRdata, value: u16) void {
        var encoded: [2]u8 = undefined;
        std.mem.writeInt(u16, &encoded, value, .big);
        self.param(3, &encoded);
    }

    fn ech(self: *TestRdata, list: []const u8) void {
        self.param(5, list);
    }

    fn bytesSlice(self: *const TestRdata) []const u8 {
        return self.bytes[0..self.len];
    }
};

fn testEchConfigList(storage: []u8, aead_id: u16) []const u8 {
    const ech_seal = @import("ech_seal.zig");
    const hpke = @import("hpke.zig");
    const key = hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x57))) catch unreachable;
    var contents: [512]u8 = undefined;
    var n: usize = 0;
    contents[n] = 0x57;
    n += 1;
    std.mem.writeInt(u16, contents[n..][0..2], ech_seal.kem_id, .big);
    n += 2;
    std.mem.writeInt(u16, contents[n..][0..2], @intCast(key.public_key.len), .big);
    n += 2;
    @memcpy(contents[n..][0..key.public_key.len], &key.public_key);
    n += key.public_key.len;
    std.mem.writeInt(u16, contents[n..][0..2], 4, .big);
    n += 2;
    std.mem.writeInt(u16, contents[n..][0..2], ech_seal.kdf_id, .big);
    n += 2;
    std.mem.writeInt(u16, contents[n..][0..2], aead_id, .big);
    n += 2;
    contents[n] = 64;
    n += 1;
    const public_name = "cover.example";
    contents[n] = @intCast(public_name.len);
    n += 1;
    @memcpy(contents[n..][0..public_name.len], public_name);
    n += public_name.len;
    std.mem.writeInt(u16, contents[n..][0..2], 0, .big);
    n += 2;

    const entry_len = 4 + n;
    std.mem.writeInt(u16, storage[0..2], @intCast(entry_len), .big);
    std.mem.writeInt(u16, storage[2..4], @import("../proto/ech_config.zig").version_draft13, .big);
    std.mem.writeInt(u16, storage[4..6], @intCast(n), .big);
    @memcpy(storage[6..][0..n], contents[0..n]);
    return storage[0 .. 6 + n];
}

fn makeOptions(alpn: []const []const u8) tls_client.Options {
    const anchor = [_]u8{1};
    return .{ .server_name = "example.com", .trust_anchors = &.{&anchor}, .alpn_protocols = alpn };
}

fn makeRrset(profile: Profile, owner: []const u8, rdatas: []const []const u8, expires: i64) AuthenticatedRrset {
    return .{ .profile = profile, .owner = owner, .rdatas = rdatas, .expires_at_unix_seconds = expires };
}

fn makeAddress(hostname: []const u8, ip: [4]u8, expires: i64) AuthenticatedAddress {
    return .{ .hostname = hostname, .address = .{ .ipv4 = ip }, .expires_at_unix_seconds = expires };
}

test "SVCB ECH selection pins target address and port while preserving TLS origin and ALPN" {
    const allocator = std.testing.allocator;
    const ech_id = @import("ech_seal.zig").aead_id;
    var ech_storage: [600]u8 = undefined;
    const ech_list = testEchConfigList(&ech_storage, ech_id);
    var rdata = TestRdata.init(10, "svc.example.net");
    rdata.alpn(&.{"h2"});
    rdata.port(8443);
    rdata.ech(ech_list);
    const records = [_][]const u8{rdata.bytesSlice()};
    const addresses = [_]AuthenticatedAddress{
        makeAddress("wrong.example.net", .{ 192, 0, 2, 8 }, 500),
        makeAddress("SVC.EXAMPLE.NET.", .{ 192, 0, 2, 77 }, 130),
    };
    const offered = [_][]const u8{ "h2", "http/1.1", "custom-alpn" };
    var prng = std.Random.DefaultPrng.init(0x1234);
    var selected = try init(allocator, makeOptions(&offered), 443, .https, makeRrset(.https, "EXAMPLE.COM.", &records, 150), &addresses, 100, prng.random());
    defer selected.deinit();

    try std.testing.expectEqual(@as(u16, 443), selected.requestedServicePort());
    try std.testing.expectEqual(@as(u16, 8443), selected.destination().port);
    switch (selected.destination().address) {
        .ipv4 => |ip| try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 77 }, &ip),
        .ipv6 => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(i64, 130), selected.expires_at_unix_seconds);
    try std.testing.expectEqual(@as(usize, offered.len), selected.options.alpn_protocols.len);
    for (offered, selected.options.alpn_protocols) |expected, actual| {
        try std.testing.expectEqualStrings(expected, actual);
    }
    try std.testing.expectEqualStrings("example.com", selected.options.server_name);
}

test "SVCB ECH selection uses lowest priority and randomizes equal-priority ties" {
    const allocator = std.testing.allocator;
    const ech_id = @import("ech_seal.zig").aead_id;
    var ech_storage: [600]u8 = undefined;
    const ech_list = testEchConfigList(&ech_storage, ech_id);
    var high_priority = TestRdata.init(30, "svc-30.example.net");
    high_priority.alpn(&.{"h2"});
    high_priority.ech(ech_list);
    var first_tie = TestRdata.init(10, "svc-10a.example.net");
    first_tie.alpn(&.{"h2"});
    first_tie.ech(ech_list);
    var second_tie = TestRdata.init(10, "svc-10b.example.net");
    second_tie.alpn(&.{"h2"});
    second_tie.ech(ech_list);
    const records = [_][]const u8{ high_priority.bytesSlice(), first_tie.bytesSlice(), second_tie.bytesSlice() };
    const addresses = [_]AuthenticatedAddress{
        makeAddress("svc-30.example.net", .{ 192, 0, 2, 30 }, 500),
        makeAddress("svc-10a.example.net", .{ 192, 0, 2, 10 }, 500),
        makeAddress("svc-10b.example.net", .{ 192, 0, 2, 11 }, 500),
    };
    const offered = [_][]const u8{"h2"};
    const seed: u64 = 0x9876;
    var expected_prng = std.Random.DefaultPrng.init(seed);
    const expected_second = expected_prng.random().uintLessThan(usize, 2) == 0;
    var selected_prng = std.Random.DefaultPrng.init(seed);
    var selected = try init(allocator, makeOptions(&offered), 443, .https, makeRrset(.https, "example.com", &records, 500), &addresses, 100, selected_prng.random());
    defer selected.deinit();

    const expected_ip = if (expected_second) [_]u8{ 192, 0, 2, 11 } else [_]u8{ 192, 0, 2, 10 };
    switch (selected.destination().address) {
        .ipv4 => |ip| try std.testing.expectEqualSlices(u8, &expected_ip, &ip),
        .ipv6 => return error.TestUnexpectedResult,
    }
}

test "SVCB ECH excludes unusable TCP port zero before preference and ties" {
    var storage: [600]u8 = undefined;
    const list = testEchConfigList(&storage, @import("ech_seal.zig").aead_id);
    const opts = makeOptions(&.{"http/1.1"});
    const address = [_]AuthenticatedAddress{makeAddress("example.com", .{ 192, 0, 2, 1 }, 500)};
    var random = std.Random.DefaultPrng.init(7);
    var unusable = TestRdata.init(1, ".");
    unusable.port(0);
    unusable.ech(list);
    const only = makeRrset(.https, "example.com", &.{unusable.bytesSlice()}, 500);
    try std.testing.expectError(error.InvalidPort, init(std.testing.allocator, opts, 443, .https, only, &address, 100, random.random()));

    for ([_]u16{ 1, 2 }) |priority| {
        var usable = TestRdata.init(priority, ".");
        usable.port(8443);
        usable.ech(list);
        const both = makeRrset(.https, "example.com", &.{ unusable.bytesSlice(), usable.bytesSlice() }, 500);
        var selected = try init(std.testing.allocator, opts, 443, .https, both, &address, 100, random.random());
        defer selected.deinit();
        try std.testing.expectEqual(@as(u16, 8443), selected.destination().port);
    }
}

test "SVCB ECH HTTPS and IRC ALPN and owner rules are exact" {
    const allocator = std.testing.allocator;
    const ech_id = @import("ech_seal.zig").aead_id;
    var ech_storage: [600]u8 = undefined;
    const ech_list = testEchConfigList(&ech_storage, ech_id);
    const address = [_]AuthenticatedAddress{makeAddress("example.com", .{ 192, 0, 2, 44 }, 500)};

    // The HTTPS default is HTTP/1.1 unless no-default-alpn is present.
    var default_https = TestRdata.init(1, ".");
    default_https.ech(ech_list);
    const default_records = [_][]const u8{default_https.bytesSlice()};
    var default_prng = std.Random.DefaultPrng.init(1);
    try std.testing.expectError(error.NoCompatibleRecord, init(allocator, makeOptions(&.{}), 443, .https, makeRrset(.https, "example.com", &default_records, 500), &address, 100, default_prng.random()));
    var default_selected = try init(allocator, makeOptions(&.{"http/1.1"}), 443, .https, makeRrset(.https, "example.com", &default_records, 500), &address, 100, default_prng.random());
    defer default_selected.deinit();

    var h2_only = TestRdata.init(2, ".");
    h2_only.alpn(&.{"h2"});
    h2_only.noDefaultAlpn();
    h2_only.ech(ech_list);
    const h2_records = [_][]const u8{h2_only.bytesSlice()};
    const h1_offer = [_][]const u8{"http/1.1"};
    var wrong_alpn_prng = std.Random.DefaultPrng.init(2);
    try std.testing.expectError(error.NoCompatibleRecord, init(allocator, makeOptions(&h1_offer), 443, .https, makeRrset(.https, "example.com", &h2_records, 500), &address, 100, wrong_alpn_prng.random()));
    const h2_offer = [_][]const u8{"h2"};
    var h2_prng = std.Random.DefaultPrng.init(3);
    var h2_selected = try init(allocator, makeOptions(&h2_offer), 443, .https, makeRrset(.https, "example.com", &h2_records, 500), &address, 100, h2_prng.random());
    defer h2_selected.deinit();

    var alternate_https = TestRdata.init(6, "alt-backend.example.net");
    alternate_https.alpn(&.{"h2"});
    alternate_https.ech(ech_list);
    const alternate_records = [_][]const u8{alternate_https.bytesSlice()};
    const alternate_addresses = [_]AuthenticatedAddress{makeAddress("alt-backend.example.net", .{ 192, 0, 2, 46 }, 500)};
    var alternate_prng = std.Random.DefaultPrng.init(8);
    var alternate_selected = try init(allocator, makeOptions(&h2_offer), 8443, .https, makeRrset(.https, "_8443._https.example.com", &alternate_records, 500), &alternate_addresses, 100, alternate_prng.random());
    defer alternate_selected.deinit();
    try std.testing.expectEqual(@as(u16, 8443), alternate_selected.requestedServicePort());
    try std.testing.expectEqual(@as(u16, 8443), alternate_selected.destination().port);

    var irc_record = TestRdata.init(5, "irc-backend.example");
    irc_record.alpn(&.{"irc"});
    irc_record.port(6698);
    irc_record.ech(ech_list);
    const irc_records = [_][]const u8{irc_record.bytesSlice()};
    const irc_address = [_]AuthenticatedAddress{makeAddress("irc-backend.example", .{ 192, 0, 2, 45 }, 500)};
    const irc_offer = [_][]const u8{"irc"};
    var irc_prng = std.Random.DefaultPrng.init(4);
    var irc_selected = try init(allocator, makeOptions(&irc_offer), 6697, .irc, makeRrset(.irc, "_6697._irc.EXAMPLE.COM.", &irc_records, 500), &irc_address, 100, irc_prng.random());
    defer irc_selected.deinit();
    try std.testing.expectEqual(@as(u16, 6697), irc_selected.requestedServicePort());
    try std.testing.expectEqual(@as(u16, 6698), irc_selected.destination().port);

    var wrong_owner_prng = std.Random.DefaultPrng.init(5);
    try std.testing.expectError(error.InvalidOwner, init(allocator, makeOptions(&irc_offer), 6697, .irc, makeRrset(.irc, "_6697._https.example.com", &irc_records, 500), &irc_address, 100, wrong_owner_prng.random()));

    var duplicate_dot_prng = std.Random.DefaultPrng.init(11);
    try std.testing.expectError(error.InvalidOwner, init(allocator, makeOptions(&irc_offer), 6697, .irc, makeRrset(.irc, "_6697._irc.example.com..", &irc_records, 500), &irc_address, 100, duplicate_dot_prng.random()));
}

test "SVCB ECH rejects bad clocks, expired inputs, alias mode, and profile mismatch" {
    const allocator = std.testing.allocator;
    const ech_id = @import("ech_seal.zig").aead_id;
    var ech_storage: [600]u8 = undefined;
    const ech_list = testEchConfigList(&ech_storage, ech_id);
    var record = TestRdata.init(1, ".");
    record.alpn(&.{"h2"});
    record.ech(ech_list);
    const records = [_][]const u8{record.bytesSlice()};
    const addresses = [_]AuthenticatedAddress{makeAddress("example.com", .{ 192, 0, 2, 44 }, 500)};
    const offered = [_][]const u8{"h2"};
    var prng = std.Random.DefaultPrng.init(6);

    try std.testing.expectError(error.NoUsableClock, init(allocator, makeOptions(&offered), 443, .https, makeRrset(.https, "example.com", &records, 500), &addresses, 0, prng.random()));
    try std.testing.expectError(error.RrsetExpired, init(allocator, makeOptions(&offered), 443, .https, makeRrset(.https, "example.com", &records, 100), &addresses, 100, prng.random()));
    try std.testing.expectError(error.ProfileMismatch, init(allocator, makeOptions(&offered), 443, .irc, makeRrset(.https, "example.com", &records, 500), &addresses, 100, prng.random()));

    var alias = TestRdata.init(0, "alias.example.com");
    const alias_records = [_][]const u8{ records[0], alias.bytesSlice() };
    try std.testing.expectError(error.AliasModeUnsupported, init(allocator, makeOptions(&offered), 443, .https, makeRrset(.https, "example.com", &alias_records, 500), &addresses, 100, prng.random()));

    const expired_addresses = [_]AuthenticatedAddress{makeAddress("example.com", .{ 192, 0, 2, 44 }, 100)};
    try std.testing.expectError(error.NoCompatibleRecord, init(allocator, makeOptions(&offered), 443, .https, makeRrset(.https, "example.com", &records, 500), &expired_addresses, 100, prng.random()));
}

test "SVCB ECH parses every RR and enforces count and byte limits" {
    const allocator = std.testing.allocator;
    const ech_id = @import("ech_seal.zig").aead_id;
    var ech_storage: [600]u8 = undefined;
    const ech_list = testEchConfigList(&ech_storage, ech_id);
    var valid = TestRdata.init(1, ".");
    valid.alpn(&.{"h2"});
    valid.ech(ech_list);
    const malformed = [_]u8{0};
    const records = [_][]const u8{ valid.bytesSlice(), &malformed };
    const addresses = [_]AuthenticatedAddress{makeAddress("example.com", .{ 192, 0, 2, 44 }, 500)};
    const offered = [_][]const u8{"h2"};
    var prng = std.Random.DefaultPrng.init(7);
    try std.testing.expectError(error.MalformedRdata, init(allocator, makeOptions(&offered), 443, .https, makeRrset(.https, "example.com", &records, 500), &addresses, 100, prng.random()));

    var many_records: [max_rrs + 1][]const u8 = undefined;
    for (&many_records) |*rdata| rdata.* = valid.bytesSlice();
    try std.testing.expectError(error.TooManyRecords, init(allocator, makeOptions(&offered), 443, .https, makeRrset(.https, "example.com", &many_records, 500), &addresses, 100, prng.random()));

    const too_large = try allocator.alloc(u8, max_rrset_bytes + 1);
    defer allocator.free(too_large);
    const large_records = [_][]const u8{too_large};
    try std.testing.expectError(error.RrsetTooLarge, init(allocator, makeOptions(&offered), 443, .https, makeRrset(.https, "example.com", &large_records, 500), &addresses, 100, prng.random()));

    var too_many_addresses: [max_addresses + 1]AuthenticatedAddress = undefined;
    @memset(&too_many_addresses, makeAddress("example.com", .{ 192, 0, 2, 44 }, 500));
    const good_records = [_][]const u8{valid.bytesSlice()};
    try std.testing.expectError(error.TooManyAddresses, init(allocator, makeOptions(&offered), 443, .https, makeRrset(.https, "example.com", &good_records, 500), &too_many_addresses, 100, prng.random()));
}

test "SVCB ECH has no clear fallback and rejects unusable ECH lists" {
    const allocator = std.testing.allocator;
    const offered = [_][]const u8{"h2"};
    const addresses = [_]AuthenticatedAddress{makeAddress("example.com", .{ 192, 0, 2, 44 }, 500)};

    var no_ech = TestRdata.init(1, ".");
    no_ech.alpn(&.{"h2"});
    const no_ech_records = [_][]const u8{no_ech.bytesSlice()};
    var no_ech_prng = std.Random.DefaultPrng.init(9);
    try std.testing.expectError(error.NoCompatibleRecord, init(allocator, makeOptions(&offered), 443, .https, makeRrset(.https, "example.com", &no_ech_records, 500), &addresses, 100, no_ech_prng.random()));

    var unsupported_storage: [600]u8 = undefined;
    const unsupported_list = testEchConfigList(&unsupported_storage, 0x9999);
    var unsupported = TestRdata.init(1, ".");
    unsupported.alpn(&.{"h2"});
    unsupported.ech(unsupported_list);
    const unsupported_records = [_][]const u8{unsupported.bytesSlice()};
    var unsupported_prng = std.Random.DefaultPrng.init(10);
    try std.testing.expectError(error.NoUsableEchConfig, init(allocator, makeOptions(&offered), 443, .https, makeRrset(.https, "example.com", &unsupported_records, 500), &addresses, 100, unsupported_prng.random()));
}
// Append these focused tests to tls_ech_svcb.zig after initChain is integrated.

test "SVCB ECH initChain follows an HTTPS alias and preserves the original TLS origin" {
    const allocator = std.testing.allocator;
    const ech_id = @import("ech_seal.zig").aead_id;
    var ech_storage: [600]u8 = undefined;
    const ech_list = testEchConfigList(&ech_storage, ech_id);

    var alias = TestRdata.init(0, "svc.b.example");
    var service = TestRdata.init(1, ".");
    service.alpn(&.{"h2"});
    service.ech(ech_list);
    const alias_rdatas = [_][]const u8{alias.bytesSlice()};
    const service_rdatas = [_][]const u8{service.bytesSlice()};
    const chain = [_]AuthenticatedRrset{
        makeRrset(.https, "_8443._https.a.example", &alias_rdatas, 200),
        makeRrset(.https, "svc.b.example", &service_rdatas, 300),
    };
    const addresses = [_]AuthenticatedAddress{
        makeAddress("svc.b.example", .{ 203, 0, 113, 7 }, 250),
    };
    const offered = [_][]const u8{"h2"};
    var options = makeOptions(&offered);
    options.server_name = "a.example";
    var prng = std.Random.DefaultPrng.init(0xa11a5);

    var selected = try initChain(allocator, options, 8443, .https, &chain, &addresses, 100, prng.random());
    defer selected.deinit();

    try std.testing.expectEqual(@as(u16, 8443), selected.requestedServicePort());
    try std.testing.expectEqual(@as(u16, 8443), selected.destination().port);
    switch (selected.destination().address) {
        .ipv4 => |ip| try std.testing.expectEqualSlices(u8, &.{ 203, 0, 113, 7 }, &ip),
        .ipv6 => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqualStrings("a.example", selected.options.server_name);
    try std.testing.expectEqual(@as(i64, 200), selected.expires_at_unix_seconds);
}

test "SVCB ECH initChain rejects an expired middle alias RRset" {
    const allocator = std.testing.allocator;
    const ech_id = @import("ech_seal.zig").aead_id;
    var ech_storage: [600]u8 = undefined;
    const ech_list = testEchConfigList(&ech_storage, ech_id);

    var first_alias = TestRdata.init(0, "middle.b.example");
    var expired_alias = TestRdata.init(0, "svc.c.example");
    var service = TestRdata.init(1, ".");
    service.alpn(&.{"h2"});
    service.ech(ech_list);
    const first_rdatas = [_][]const u8{first_alias.bytesSlice()};
    const middle_rdatas = [_][]const u8{expired_alias.bytesSlice()};
    const final_rdatas = [_][]const u8{service.bytesSlice()};
    const chain = [_]AuthenticatedRrset{
        makeRrset(.https, "_8443._https.a.example", &first_rdatas, 500),
        makeRrset(.https, "middle.b.example", &middle_rdatas, 99),
        makeRrset(.https, "svc.c.example", &final_rdatas, 500),
    };
    const addresses = [_]AuthenticatedAddress{
        makeAddress("svc.c.example", .{ 203, 0, 113, 8 }, 500),
    };
    const offered = [_][]const u8{"h2"};
    var options = makeOptions(&offered);
    options.server_name = "a.example";
    var prng = std.Random.DefaultPrng.init(0xa11a6);

    try std.testing.expectError(error.RrsetExpired, initChain(allocator, options, 8443, .https, &chain, &addresses, 100, prng.random()));
}

test "SVCB ECH initChain rejects empty, premature, mismatched, and misanchored chains" {
    const allocator = std.testing.allocator;
    const ech_id = @import("ech_seal.zig").aead_id;
    var ech_storage: [600]u8 = undefined;
    const ech_list = testEchConfigList(&ech_storage, ech_id);
    const offered = [_][]const u8{"h2"};
    var options = makeOptions(&offered);
    options.server_name = "a.example";
    const addresses = [_]AuthenticatedAddress{
        makeAddress("svc.b.example", .{ 203, 0, 113, 9 }, 500),
    };

    const empty_chain: [0]AuthenticatedRrset = .{};
    var empty_prng = std.Random.DefaultPrng.init(1);
    try std.testing.expectError(error.IncompleteAliasChain, initChain(allocator, options, 8443, .https, &empty_chain, &addresses, 100, empty_prng.random()));

    var alias = TestRdata.init(0, "svc.b.example");
    const alias_rdatas = [_][]const u8{alias.bytesSlice()};
    const premature = [_]AuthenticatedRrset{
        makeRrset(.https, "_8443._https.a.example", &alias_rdatas, 500),
    };
    var premature_prng = std.Random.DefaultPrng.init(2);
    try std.testing.expectError(error.IncompleteAliasChain, initChain(allocator, options, 8443, .https, &premature, &addresses, 100, premature_prng.random()));

    var service = TestRdata.init(1, ".");
    service.alpn(&.{"h2"});
    service.ech(ech_list);
    const service_rdatas = [_][]const u8{service.bytesSlice()};
    const mismatched = [_]AuthenticatedRrset{
        makeRrset(.https, "_8443._https.a.example", &alias_rdatas, 500),
        makeRrset(.https, "wrong.b.example", &service_rdatas, 500),
    };
    var mismatch_prng = std.Random.DefaultPrng.init(3);
    try std.testing.expectError(error.AliasTargetMismatch, initChain(allocator, options, 8443, .https, &mismatched, &addresses, 100, mismatch_prng.random()));

    const wrong_anchor = [_]AuthenticatedRrset{
        makeRrset(.https, "wrong.a.example", &service_rdatas, 500),
    };
    var anchor_prng = std.Random.DefaultPrng.init(4);
    try std.testing.expectError(error.InvalidOwner, initChain(allocator, options, 8443, .https, &wrong_anchor, &addresses, 100, anchor_prng.random()));

    const nonfinal_service = [_]AuthenticatedRrset{
        makeRrset(.https, "_8443._https.a.example", &service_rdatas, 500),
        makeRrset(.https, "svc.b.example", &service_rdatas, 500),
    };
    var service_prng = std.Random.DefaultPrng.init(5);
    try std.testing.expectError(error.IncompleteAliasChain, initChain(allocator, options, 8443, .https, &nonfinal_service, &addresses, 100, service_prng.random()));
}

test "SVCB ECH mixed AliasMode ignores ServiceMode and preserves single-init rejection" {
    const allocator = std.testing.allocator;
    const ech_id = @import("ech_seal.zig").aead_id;
    var ech_storage: [600]u8 = undefined;
    const ech_list = testEchConfigList(&ech_storage, ech_id);
    const offered = [_][]const u8{"h2"};
    var options = makeOptions(&offered);
    options.server_name = "a.example";

    var alias = TestRdata.init(0, "svc.b.example");
    var service = TestRdata.init(1, ".");
    service.alpn(&.{"h2"});
    service.ech(ech_list);
    const mixed_rdatas = [_][]const u8{ alias.bytesSlice(), service.bytesSlice() };
    const mixed = makeRrset(.https, "_8443._https.a.example", &mixed_rdatas, 500);
    const chain = [_]AuthenticatedRrset{mixed};
    const addresses = [_]AuthenticatedAddress{
        makeAddress("_8443._https.a.example", .{ 203, 0, 113, 10 }, 500),
    };
    var chain_prng = std.Random.DefaultPrng.init(6);
    try std.testing.expectError(error.IncompleteAliasChain, initChain(allocator, options, 8443, .https, &chain, &addresses, 100, chain_prng.random()));

    var single_prng = std.Random.DefaultPrng.init(7);
    try std.testing.expectError(error.AliasModeUnsupported, init(allocator, options, 8443, .https, mixed, &addresses, 100, single_prng.random()));
}

test "SVCB ECH initChain detects alias loops and unavailable root aliases" {
    const allocator = std.testing.allocator;
    const ech_id = @import("ech_seal.zig").aead_id;
    var ech_storage: [600]u8 = undefined;
    const ech_list = testEchConfigList(&ech_storage, ech_id);
    const offered = [_][]const u8{"h2"};
    var options = makeOptions(&offered);
    options.server_name = "a.example";

    var to_b = TestRdata.init(0, "b.example");
    var to_a = TestRdata.init(0, "_8443._https.a.example");
    var service = TestRdata.init(1, ".");
    service.alpn(&.{"h2"});
    service.ech(ech_list);
    const a_rdatas = [_][]const u8{to_a.bytesSlice()};
    const b_rdatas = [_][]const u8{to_b.bytesSlice()};
    const service_rdatas = [_][]const u8{service.bytesSlice()};
    const loop = [_]AuthenticatedRrset{
        makeRrset(.https, "_8443._https.a.example", &b_rdatas, 500),
        makeRrset(.https, "b.example", &a_rdatas, 500),
        makeRrset(.https, "_8443._https.a.example", &service_rdatas, 500),
    };
    const addresses = [_]AuthenticatedAddress{
        makeAddress("_8443._https.a.example", .{ 203, 0, 113, 11 }, 500),
    };
    var loop_prng = std.Random.DefaultPrng.init(8);
    try std.testing.expectError(error.AliasLoop, initChain(allocator, options, 8443, .https, &loop, &addresses, 100, loop_prng.random()));

    var root_alias = TestRdata.init(0, ".");
    const root_rdatas = [_][]const u8{root_alias.bytesSlice()};
    const root_chain = [_]AuthenticatedRrset{
        makeRrset(.https, "_8443._https.a.example", &root_rdatas, 500),
    };
    var root_prng = std.Random.DefaultPrng.init(9);
    try std.testing.expectError(error.ServiceUnavailable, initChain(allocator, options, 8443, .https, &root_chain, &addresses, 100, root_prng.random()));
}

test "SVCB ECH initChain enforces hop and aggregate byte limits" {
    const allocator = std.testing.allocator;
    const offered = [_][]const u8{"h2"};
    var options = makeOptions(&offered);
    options.server_name = "a.example";
    const no_rdatas: [0][]const u8 = .{};
    var too_many: [9]AuthenticatedRrset = undefined;
    for (&too_many) |*rrset| {
        rrset.* = makeRrset(.https, "_8443._https.a.example", &no_rdatas, 500);
    }
    const addresses = [_]AuthenticatedAddress{};
    var hop_prng = std.Random.DefaultPrng.init(10);
    try std.testing.expectError(error.AliasChainTooLong, initChain(allocator, options, 8443, .https, &too_many, &addresses, 100, hop_prng.random()));

    const full_rdata = try allocator.alloc(u8, 65535);
    defer allocator.free(full_rdata);
    @memset(full_rdata, 0);
    const one_full_rdata = [_][]const u8{full_rdata};
    var oversized: [5]AuthenticatedRrset = undefined;
    for (&oversized, 0..) |*rrset, i| {
        const owner = if (i == 0) "_8443._https.a.example" else "target.example";
        rrset.* = makeRrset(.https, owner, &one_full_rdata, 500);
    }
    var bytes_prng = std.Random.DefaultPrng.init(11);
    try std.testing.expectError(error.RrsetTooLarge, initChain(allocator, options, 8443, .https, &oversized, &addresses, 100, bytes_prng.random()));
}
