// SPDX-License-Identifier: AGPL-3.0-or-later
//! Mandatory-ECH acquisition over a caller-authenticated DNS-over-TLS channel.
//!
//! Scope: SVCB/HTTPS, A and AAAA queries only. There is no OS resolver, no
//! cleartext path and no cache. Every failure is fatal to the attempt.
//!
//! Trust model: `Channel.exchange` MUST be backed by a DoT connection the
//! caller has already authenticated to a DNSSEC-validating resolver. This
//! module enforces the AD bit through `ech_answer.parse`, but it cannot verify
//! the channel. Timeouts and cancellation are enforced by the channel
//! implementation; any error from `exchange` or `parse` leaves the stream in
//! an unknown state, so the caller must drop that channel.
//!
//! Selection is delegated to `svcb.initChain`, which re-verifies owners,
//! alias links, expiry, ports, ALPN and ECH before a provisioner is built.
//! Nothing from an earlier `Resolution` is reused: to refresh, call `resolve`
//! again from the origin and replace the old value only after success.
//!
//! Caps (exceeding any of them is an error, never a silent truncation):
//! 8 hops, 4 distinct ServiceMode targets, 32 RDATAs per hop, 32 addresses
//! in total, and 16 queries.
//!
//! Lifetime: the returned `Resolution` owns a heap copy of the selected
//! ECHConfigList and the provisioner. The caller-owned `Options` slices must
//! outlive `Resolution.deinit`, as `Provisioner` already requires.

const std = @import("std");
const tls_client = @import("tls_client.zig");
const provision = @import("tls_ech_provision.zig");
const svcb = @import("tls_ech_svcb.zig");
const ech_config = @import("../proto/ech_config.zig");
const svcb_rdata = @import("../proto/svcb_rdata.zig");
const ech_answer = @import("../proto/dns/ech_answer.zig");
const name_codec = @import("../proto/dns/name_codec.zig");

const max_hops = svcb.max_chain;
const max_targets = 4;
const max_rdatas = svcb.max_rrs;
const max_addresses = svcb.max_addresses;
const max_queries = max_hops + 2 * max_targets;
const max_ttl: u32 = 86400;
const max_packet = 65535;
const max_wire_name = 255;
const max_query_bytes = 512;

/// Errors raised by this module itself, in addition to those of `svcb`,
/// `provision` and `ech_answer`. `resolve` returns `anyerror` so transport
/// errors from the channel pass through unchanged. No error carries a name.
pub const ResolverError = error{
    InvalidOwner,
    UnsupportedAlpn,
    QueryBudgetExceeded,
    ChannelOverrun,
    NoServiceBinding,
    AmbiguousAlias,
    TooManyTargets,
    BadAddressRdata,
    ClockRollback,
    TtlOverflow,
};

/// Trusted, validating, authenticated DoT exchange. `exchange` sends one DNS
/// message, writes the reply into `out` and returns its length. The
/// implementation enforces timeout and cancellation. `now` returns wall-clock
/// Unix seconds.
pub const Channel = struct {
    ctx: *anyopaque,
    exchange: *const fn (*anyopaque, []const u8, []u8) anyerror!usize,
    now: *const fn (*anyopaque) i64,
};

/// Result of a successful resolution. Safe to move: every pointer in it
/// refers to heap memory or to caller-owned memory, never to a stack frame.
pub const Resolution = struct {
    provisioner: provision.Provisioner,
    allocator: std.mem.Allocator,
    /// Heap copy of the selected ECHConfigList. The provisioner's
    /// `initial_ech_config_list` points at it.
    ech_config_list: []u8,

    pub fn deinit(self: *Resolution) void {
        self.provisioner.deinit();
        self.allocator.free(self.ech_config_list);
        self.* = undefined;
    }
};

const Reply = struct {
    answer: ech_answer.Answer,
    /// t0 + min(ttl, max_ttl), where t0 was read before the query. Zero for NODATA.
    expires: i64,
    /// Clock reading taken after the reply arrived.
    now: i64,
};

/// Per-resolution query state. `scratch` holds the latest response, so any
/// slice in a returned `Reply` is valid only until the next `query` call.
const Session = struct {
    channel: Channel,
    random: std.Random,
    scratch: []u8,
    queries: usize = 0,
    last_now: i64 = 0,
    service_expiry: i64 = std.math.maxInt(i64),

    /// Read the wall clock. The time must be positive and must not run
    /// backwards relative to any earlier reading in this session.
    fn readClock(self: *Session) anyerror!i64 {
        const t = self.channel.now(self.channel.ctx);
        if (t <= 0) return error.NoUsableClock;
        if (t < self.last_now) return error.ClockRollback;
        if (t >= self.service_expiry) return error.RrsetExpired;
        self.last_now = t;
        return t;
    }

    fn query(self: *Session, owner: []const u8, kind: ech_answer.Type) anyerror!Reply {
        if (self.queries >= max_queries) return error.QueryBudgetExceeded;
        self.queries += 1;

        // The TTL is anchored to the time before the query. A slow exchange
        // can therefore never extend how long an answer is trusted.
        const t0 = try self.readClock();

        var query_buf: [max_query_bytes]u8 = undefined;
        const id = self.random.int(u16);
        const packet_out = try ech_answer.encode(&query_buf, id, owner, kind);

        const n = try self.channel.exchange(self.channel.ctx, packet_out, self.scratch);
        if (n > self.scratch.len) return error.ChannelOverrun;

        const t1 = try self.readClock();

        const answer = try ech_answer.parse(self.scratch[0..n], id, owner, kind);
        if (answer.len > answer.rdatas.len) return error.TooManyRecords;
        if (answer.len == 0) return .{ .answer = answer, .expires = 0, .now = t1 };

        const capped: u32 = @min(answer.ttl, max_ttl);
        const expires = std.math.add(i64, t0, capped) catch return error.TtlOverflow;
        return .{ .answer = answer, .expires = expires, .now = t1 };
    }
};

/// Reject any request that could not end in a verified ECH connection before
/// a single query is sent.
fn preflight(options: tls_client.Options, port: u16, profile: svcb.Profile) anyerror!void {
    if (port == 0) return error.InvalidPort;
    if (!ech_config.isValidPublicName(options.server_name)) return error.OriginMismatch;
    if (options.offer_raw_public_key or options.trust_anchors.len == 0) return error.UnverifiedMode;
    if (options.ech_config_list != null) return error.ConflictingEchConfigList;
    if (options.alpn_protocols.len == 0) return error.UnsupportedAlpn;
    for (options.alpn_protocols) |id| {
        if (!profile.accepts(id)) return error.UnsupportedAlpn;
    }
}

/// Copy each RDATA into the arena so the slices survive the next query, which
/// overwrites the response buffer.
fn copyRdatas(arena: std.mem.Allocator, answer: ech_answer.Answer) anyerror![]const []const u8 {
    if (answer.len > max_rdatas) return error.TooManyRecords;
    const list = try arena.alloc([]const u8, answer.len);
    for (answer.rdatas[0..answer.len], list) |raw, *dst| dst.* = try arena.dupe(u8, raw);
    return list;
}

/// Convert a wire-valid, uncompressed, non-root SVCB target into dotted text
/// owned by the arena. `svcb_rdata.parse` already guarantees the wire form.
fn wireToText(arena: std.mem.Allocator, wire: []const u8) anyerror![]const u8 {
    var text: [max_wire_name]u8 = undefined;
    var len: usize = 0;
    const end = name_codec.decode(max_wire_name, wire, 0, &text, &len) catch return error.InvalidOwner;
    if (end != wire.len or len == 0) return error.InvalidOwner;
    return arena.dupe(u8, text[0..len]);
}

/// Wire names are compared case-insensitively. Length octets are at most 63
/// and never fall in the ASCII letter range, so a bytewise fold is exact.
fn wireEqual(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(a, b);
}

/// If this RRset contains AliasMode records, return the next owner and ignore
/// every ServiceMode record in the set (RFC 9460 section 2.4.1). Strict
/// profile: at most one distinct alias target is allowed. A root target means
/// the service is unavailable. Returns null for a pure ServiceMode set.
fn aliasNext(
    arena: std.mem.Allocator,
    records: []const svcb_rdata.Record,
    seen: []const svcb.AuthenticatedRrset,
) anyerror!?[]const u8 {
    var target: ?[]const u8 = null;
    for (records) |record| {
        if (record.priority != 0) continue;
        if (target) |existing| {
            if (!wireEqual(existing, record.target)) return error.AmbiguousAlias;
        } else {
            target = record.target;
        }
    }
    const wire = target orelse return null;
    if (wire.len == 1) return error.ServiceUnavailable;

    const next = try wireToText(arena, wire);
    for (seen) |hop| {
        if (std.ascii.eqlIgnoreCase(hop.owner, next)) return error.AliasLoop;
    }
    return next;
}

/// Pick the usable ServiceMode targets of the final RRset. A record is usable
/// under the same rules `svcb.initChain` applies: supported mandatory keys,
/// ALPN overlap, a usable ECH config, and a non-zero port. Targets are taken
/// in priority order (stable) and deduplicated case-insensitively. A root
/// target maps to the hop owner. More than `max_targets` distinct usable
/// targets is an error.
fn collectTargets(
    arena: std.mem.Allocator,
    options: tls_client.Options,
    profile: svcb.Profile,
    owner: []const u8,
    records: []const svcb_rdata.Record,
    out: *[max_targets][]const u8,
) anyerror!usize {
    var order: [max_rdatas]usize = undefined;
    var n: usize = 0;
    var zero_port = false;
    var first_ech_error: ?anyerror = null;

    for (records, 0..) |record, index| {
        if (record.priority == 0) continue;
        if (!record.mandatory_supported) continue;
        if (!svcb.alpnCompatible(profile, record, options.alpn_protocols)) continue;
        const ech = record.ech orelse continue;
        _ = provision.selectUsableConfig(ech, options.server_name) catch |err| {
            if (first_ech_error == null) first_ech_error = err;
            continue;
        };
        if (record.port) |p| {
            if (p == 0) {
                zero_port = true;
                continue;
            }
        }
        // Stable insertion by priority.
        var pos = n;
        while (pos > 0 and records[order[pos - 1]].priority > record.priority) : (pos -= 1) {
            order[pos] = order[pos - 1];
        }
        order[pos] = index;
        n += 1;
    }

    var count: usize = 0;
    for (order[0..n]) |index| {
        const record = records[index];
        const text = if (record.target.len == 1) owner else try wireToText(arena, record.target);

        var duplicate = false;
        for (out[0..count]) |existing| {
            if (std.ascii.eqlIgnoreCase(existing, text)) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;
        if (count == max_targets) return error.TooManyTargets;
        out[count] = text;
        count += 1;
    }

    if (count == 0) {
        if (zero_port) return error.InvalidPort;
        if (first_ech_error) |err| return err;
        return error.NoCompatibleRecord;
    }
    return count;
}

/// Resolve the ECH-required destination for `options.server_name` and
/// `requested_port`. See the module comment for the trust model and caps.
pub fn resolve(
    allocator: std.mem.Allocator,
    channel: Channel,
    options: tls_client.Options,
    requested_port: u16,
    profile: svcb.Profile,
    random: std.Random,
) anyerror!Resolution {
    try preflight(options, requested_port, profile);

    var owner_buf: [300]u8 = undefined;
    const origin_owner = svcb.expectedOwner(&owner_buf, profile, requested_port, options.server_name) orelse
        return error.InvalidOwner;

    // Everything borrowed while walking the chain (hop RDATA, owner text,
    // target names) lives in this arena until selection has finished.
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const scratch = try allocator.alloc(u8, max_packet);
    defer allocator.free(scratch);

    var session: Session = .{ .channel = channel, .random = random, .scratch = scratch };
    const kind: ech_answer.Type = switch (profile) {
        .https => .https,
        .irc => .svcb,
    };

    // Walk the AliasMode chain from the origin. The cap check happens before
    // the query, so a ninth hop is never requested.
    var hops: [max_hops]svcb.AuthenticatedRrset = undefined;
    var hop_count: usize = 0;
    var bytes_left: usize = svcb.max_chain_bytes;
    var owner: []const u8 = origin_owner;
    var targets: [max_targets][]const u8 = undefined;
    var target_count: usize = 0;

    while (true) {
        if (hop_count == max_hops) return error.AliasChainTooLong;

        const reply = try session.query(owner, kind);
        if (reply.answer.len == 0) return error.NoServiceBinding;
        if (reply.expires <= reply.now) return error.RrsetExpired;

        session.service_expiry = @min(session.service_expiry, reply.expires);
        for (reply.answer.rdatas[0..reply.answer.len]) |raw| {
            if (raw.len > bytes_left) return error.RrsetTooLarge;
            bytes_left -= raw.len;
        }
        const rdatas = try copyRdatas(arena, reply.answer);
        hops[hop_count] = .{
            .profile = profile,
            .owner = owner,
            .rdatas = rdatas,
            .expires_at_unix_seconds = reply.expires,
        };
        hop_count += 1;

        var parsed: [max_rdatas]svcb_rdata.Record = undefined;
        for (rdatas, parsed[0..rdatas.len]) |raw, *record| {
            record.* = svcb_rdata.parse(raw) catch return error.MalformedRdata;
        }
        const records = parsed[0..rdatas.len];

        if (try aliasNext(arena, records, hops[0..hop_count])) |next| {
            owner = next;
            continue;
        }

        target_count = try collectTargets(arena, options, profile, owner, records, &targets);
        break;
    }

    // Fresh A, then AAAA, for every target. NODATA on one family is fine; a
    // target with neither family simply contributes nothing. Expired address
    // answers are dropped. SVCB address hints are never used.
    var addresses: [max_addresses]svcb.AuthenticatedAddress = undefined;
    var address_count: usize = 0;
    for (targets[0..target_count]) |target| {
        const families = [_]ech_answer.Type{ .a, .aaaa };
        for (families) |family| {
            const reply = try session.query(target, family);
            if (reply.answer.len == 0) continue;
            if (reply.expires <= reply.now) continue;

            const want: usize = if (family == .a) 4 else 16;
            for (reply.answer.rdatas[0..reply.answer.len]) |raw| {
                if (raw.len != want) return error.BadAddressRdata;
                if (address_count == max_addresses) return error.TooManyAddresses;
                const ip: provision.IpAddress = if (family == .a)
                    .{ .ipv4 = raw[0..4].* }
                else
                    .{ .ipv6 = raw[0..16].* };
                addresses[address_count] = .{
                    .hostname = target,
                    .address = ip,
                    .expires_at_unix_seconds = reply.expires,
                };
                address_count += 1;
            }
        }
    }
    if (address_count == 0) return error.NoLiveAuthenticatedAddress;

    // Authoritative selection and ECH validation.
    const now = try session.readClock();
    var prov = try svcb.initChain(
        allocator,
        options,
        requested_port,
        profile,
        hops[0..hop_count],
        addresses[0..address_count],
        now,
        random,
    );
    errdefer prov.deinit();

    // Reject anything that expired while we were working.
    const end = try session.readClock();
    if (prov.expires_at_unix_seconds <= end) return error.RrsetExpired;
    prov.last_time_unix_seconds = end;

    // The selected ECH list still points into the arena. Replace it with an
    // allocator-owned copy before the arena is released.
    const ech_copy = try allocator.dupe(u8, prov.initial_ech_config_list);
    errdefer allocator.free(ech_copy);
    prov.initial_ech_config_list = ech_copy;

    return .{
        .provisioner = prov,
        .allocator = allocator,
        .ech_config_list = ech_copy,
    };
}

test "ECH resolver refuses incompatible settings before the first DNS query" {
    const Unused = struct {
        fn exchange(_: *anyopaque, _: []const u8, _: []u8) anyerror!usize {
            return error.UnexpectedQuery;
        }
        fn now(_: *anyopaque) i64 {
            return 1;
        }
    };
    const testing = std.testing;
    var random = std.Random.DefaultPrng.init(1);
    var token: u8 = 0;
    const unused: Channel = .{ .ctx = &token, .exchange = Unused.exchange, .now = Unused.now };
    var options = tls_client.Options{
        .server_name = "origin.example",
        .alpn_protocols = &.{"irc"},
        .trust_anchors = &.{"test"},
    };
    try testing.expectError(error.InvalidPort, resolve(testing.allocator, unused, options, 0, .irc, random.random()));
    try testing.expectError(error.UnsupportedAlpn, resolve(testing.allocator, unused, options, 443, .https, random.random()));
    options.alpn_protocols = &.{ "h2", "h3" };
    try testing.expectError(error.UnsupportedAlpn, resolve(testing.allocator, unused, options, 443, .https, random.random()));
    options.alpn_protocols = &.{"h2"};
    options.ech_config_list = "other";
    try testing.expectError(error.ConflictingEchConfigList, resolve(testing.allocator, unused, options, 443, .https, random.random()));
    options.ech_config_list = null;
    options.offer_raw_public_key = true;
    try testing.expectError(error.UnverifiedMode, resolve(testing.allocator, unused, options, 443, .https, random.random()));
    options.offer_raw_public_key = false;
    options.trust_anchors = &.{};
    try testing.expectError(error.UnverifiedMode, resolve(testing.allocator, unused, options, 443, .https, random.random()));
    options.server_name = "127.0.0.1";
    try testing.expectError(error.OriginMismatch, resolve(testing.allocator, unused, options, 443, .https, random.random()));
}

test {
    _ = @import("tls_ech_resolver_tests.zig");
}
