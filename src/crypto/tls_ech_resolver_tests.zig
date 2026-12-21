// SPDX-License-Identifier: AGPL-3.0-or-later
//! Adversarial tests for the authenticated DNS-over-TLS ECH resolver.

const std = @import("std");
const resolver = @import("tls_ech_resolver.zig");
const tls_client = @import("tls_client.zig");
const ech_seal = @import("ech_seal.zig");
const hpke = @import("hpke.zig");
const names = @import("../proto/dns/name_codec.zig");
const ech_answer = @import("../proto/dns/ech_answer.zig");

const trust_anchor = [_]u8{0x01};
const trust_anchors = [_][]const u8{&trust_anchor};

const Step = struct {
    rdatas: []const []const u8 = &.{},
    ttl: u32 = 300,
    clock_after: ?i64 = null,
    overrun: bool = false,
};

const Call = struct {
    owner_bytes: [names.max_text_len]u8 = undefined,
    owner_len: usize = 0,
    kind: u16 = 0,

    fn owner(self: *const Call) []const u8 {
        return self.owner_bytes[0..self.owner_len];
    }
};

const Fake = struct {
    steps: []const Step,
    clock: i64 = 100,
    step_index: usize = 0,
    calls: [32]Call = undefined,
    call_count: usize = 0,

    fn channel(self: *Fake) resolver.Channel {
        return .{ .ctx = @ptrCast(self), .exchange = exchange, .now = now };
    }

    fn exchange(ctx: *anyopaque, request: []const u8, out: []u8) anyerror!usize {
        const self: *Fake = @ptrCast(@alignCast(ctx));
        if (self.step_index >= self.steps.len) return error.UnexpectedQuery;
        if (self.call_count == self.calls.len) return error.TooManyTestQueries;
        if (request.len < 12 or readU16(request, 2) != 0x0120 or
            readU16(request, 4) != 1 or readU16(request, 6) != 0 or
            readU16(request, 8) != 0 or readU16(request, 10) != 0)
            return error.InvalidTestQuery;

        var call: Call = .{};
        const question_end = try names.decode(ech_answer.max_packet_len, request, 12, &call.owner_bytes, &call.owner_len);
        if (request.len != question_end + 4 or readU16(request, question_end + 2) != 1)
            return error.InvalidTestQuestion;
        call.kind = readU16(request, question_end);
        self.calls[self.call_count] = call;
        self.call_count += 1;

        const step = self.steps[self.step_index];
        self.step_index += 1;
        if (step.clock_after) |clock_after| self.clock = clock_after;
        if (step.overrun) return out.len + 1;
        if (request.len > out.len) return error.TestBufferTooSmall;

        @memcpy(out[0..request.len], request);
        writeU16(out, 2, 0x81a0); // QR + RD + RA + AD, no TC or CD.
        writeU16(out, 6, @intCast(step.rdatas.len));
        writeU16(out, 8, 0);
        writeU16(out, 10, 0);

        var pos = request.len;
        for (step.rdatas) |rdata| {
            if (rdata.len > std.math.maxInt(u16) or out.len - pos < 12 + rdata.len)
                return error.TestBufferTooSmall;
            out[pos] = 0xc0;
            out[pos + 1] = 12;
            pos += 2;
            writeU16(out, pos, call.kind);
            pos += 2;
            writeU16(out, pos, 1);
            pos += 2;
            writeU32(out, pos, step.ttl);
            pos += 4;
            writeU16(out, pos, @intCast(rdata.len));
            pos += 2;
            @memcpy(out[pos..][0..rdata.len], rdata);
            pos += rdata.len;
        }
        return pos;
    }

    fn now(ctx: *anyopaque) i64 {
        const self: *Fake = @ptrCast(@alignCast(ctx));
        return self.clock;
    }
};

const Rdata = struct {
    bytes: [4096]u8 = undefined,
    len: usize = 0,

    fn put(self: *Rdata, value: []const u8) void {
        @memcpy(self.bytes[self.len..][0..value.len], value);
        self.len += value.len;
    }

    fn put8(self: *Rdata, value: u8) void {
        self.bytes[self.len] = value;
        self.len += 1;
    }

    fn put16(self: *Rdata, value: u16) void {
        writeU16(&self.bytes, self.len, value);
        self.len += 2;
    }

    fn putName(self: *Rdata, name: []const u8) void {
        if (std.mem.eql(u8, name, ".")) {
            self.put8(0);
            return;
        }
        var labels = std.mem.splitScalar(u8, name, '.');
        while (labels.next()) |label| {
            self.put8(@intCast(label.len));
            self.put(label);
        }
        self.put8(0);
    }

    fn param(self: *Rdata, key: u16, value: []const u8) void {
        self.put16(key);
        self.put16(@intCast(value.len));
        self.put(value);
    }

    fn alpn(self: *Rdata, protocols: []const []const u8) void {
        var encoded: [256]u8 = undefined;
        var pos: usize = 0;
        for (protocols) |protocol| {
            encoded[pos] = @intCast(protocol.len);
            pos += 1;
            @memcpy(encoded[pos..][0..protocol.len], protocol);
            pos += protocol.len;
        }
        self.param(1, encoded[0..pos]);
    }

    fn noDefaultAlpn(self: *Rdata) void {
        self.param(2, &.{});
    }

    fn ech(self: *Rdata, list: []const u8) void {
        self.param(5, list);
    }

    fn slice(self: *const Rdata) []const u8 {
        return self.bytes[0..self.len];
    }
};

fn makeEchList(out: []u8, config_id: u8) []const u8 {
    const key = hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(config_id))) catch unreachable;
    var contents: [256]u8 = undefined;
    var n: usize = 0;
    contents[n] = config_id;
    n += 1;
    writeU16(&contents, n, ech_seal.kem_id);
    n += 2;
    writeU16(&contents, n, @intCast(key.public_key.len));
    n += 2;
    @memcpy(contents[n..][0..key.public_key.len], &key.public_key);
    n += key.public_key.len;
    writeU16(&contents, n, 4);
    n += 2;
    writeU16(&contents, n, ech_seal.kdf_id);
    n += 2;
    writeU16(&contents, n, ech_seal.aead_id);
    n += 2;
    contents[n] = 64;
    n += 1;
    const public_name = "cover.example";
    contents[n] = @intCast(public_name.len);
    n += 1;
    @memcpy(contents[n..][0..public_name.len], public_name);
    n += public_name.len;
    writeU16(&contents, n, 0);
    n += 2;

    const entry_len: u16 = @intCast(4 + n);
    writeU16(out, 0, entry_len);
    writeU16(out, 2, @import("../proto/ech_config.zig").version_draft13);
    writeU16(out, 4, @intCast(n));
    @memcpy(out[6..][0..n], contents[0..n]);
    return out[0 .. 6 + n];
}

fn serviceRecord(
    ech_list: []const u8,
    priority: u16,
    target: []const u8,
    protocols: ?[]const []const u8,
    no_default_alpn: bool,
    include_ech: bool,
) Rdata {
    var record: Rdata = .{};
    record.put16(priority);
    record.putName(target);
    if (protocols) |alpn| record.alpn(alpn);
    if (no_default_alpn) record.noDefaultAlpn();
    if (include_ech) record.ech(ech_list);
    return record;
}

fn aliasRecord(target: []const u8) Rdata {
    var record: Rdata = .{};
    record.put16(0);
    record.putName(target);
    return record;
}

fn optionsFor(alpn: []const []const u8) tls_client.Options {
    return .{
        .server_name = "origin.example",
        .trust_anchors = &trust_anchors,
        .alpn_protocols = alpn,
    };
}

fn readU16(bytes: []const u8, pos: usize) u16 {
    return std.mem.readInt(u16, bytes[pos..][0..2], .big);
}

fn writeU16(bytes: []u8, pos: usize, value: u16) void {
    std.mem.writeInt(u16, bytes[pos..][0..2], value, .big);
}

fn writeU32(bytes: []u8, pos: usize, value: u32) void {
    std.mem.writeInt(u32, bytes[pos..][0..4], value, .big);
}

fn expectOwner(call: Call, expected: []const u8) !void {
    try std.testing.expect(names.equal(call.owner(), expected));
}

fn expectKind(call: Call, expected: ech_answer.Type) !void {
    try std.testing.expectEqual(@backingInt(expected), call.kind);
}

test "ECH resolver asks HTTPS and IRC service owners with exact query types" {
    var ech_storage: [512]u8 = undefined;
    const ech_list = makeEchList(&ech_storage, 0x51);
    var https_service = serviceRecord(ech_list, 1, ".", null, false, true);
    const https_rrset = [_][]const u8{https_service.slice()};
    const ip4 = [_]u8{ 192, 0, 2, 10 };
    const ip4_records = [_][]const u8{&ip4};
    const https_steps = [_]Step{
        .{ .rdatas = &https_rrset },
        .{ .rdatas = &ip4_records },
        .{},
    };
    var https_fake = Fake{ .steps = &https_steps };
    var https_random = std.Random.DefaultPrng.init(0x1001);
    var https_result = try resolver.resolve(
        std.testing.allocator,
        https_fake.channel(),
        optionsFor(&.{"http/1.1"}),
        443,
        .https,
        https_random.random(),
    );
    defer https_result.deinit();
    try std.testing.expectEqual(@as(usize, 3), https_fake.call_count);
    try expectOwner(https_fake.calls[0], "origin.example");
    try expectKind(https_fake.calls[0], .https);
    try expectOwner(https_fake.calls[1], "origin.example");
    try expectKind(https_fake.calls[1], .a);
    try expectKind(https_fake.calls[2], .aaaa);

    var irc_service = serviceRecord(ech_list, 1, ".", &.{"irc"}, true, true);
    const irc_rrset = [_][]const u8{irc_service.slice()};
    const irc_ip = [_]u8{ 192, 0, 2, 11 };
    const irc_ip_records = [_][]const u8{&irc_ip};
    const irc_steps = [_]Step{
        .{ .rdatas = &irc_rrset },
        .{ .rdatas = &irc_ip_records },
        .{},
    };
    var irc_fake = Fake{ .steps = &irc_steps };
    var irc_random = std.Random.DefaultPrng.init(0x1002);
    var irc_result = try resolver.resolve(
        std.testing.allocator,
        irc_fake.channel(),
        optionsFor(&.{"irc"}),
        6697,
        .irc,
        irc_random.random(),
    );
    defer irc_result.deinit();
    try std.testing.expectEqual(@as(usize, 3), irc_fake.call_count);
    try expectOwner(irc_fake.calls[0], "_6697._irc.origin.example");
    try expectKind(irc_fake.calls[0], .svcb);
    try expectOwner(irc_fake.calls[1], "_6697._irc.origin.example");
    try expectKind(irc_fake.calls[1], .a);
    try expectKind(irc_fake.calls[2], .aaaa);
}

test "ECH resolver queries both address families and tolerates NODATA" {
    var ech_storage: [512]u8 = undefined;
    const ech_list = makeEchList(&ech_storage, 0x52);
    var v4_service = serviceRecord(ech_list, 1, "v4.example", &.{"http/1.1"}, true, true);
    var v6_service = serviceRecord(ech_list, 2, "v6.example", &.{"http/1.1"}, true, true);
    const services = [_][]const u8{ v4_service.slice(), v6_service.slice() };
    const ipv4 = [_]u8{ 192, 0, 2, 44 };
    const ipv4_records = [_][]const u8{&ipv4};
    const ipv6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    const ipv6_records = [_][]const u8{&ipv6};
    const steps = [_]Step{
        .{ .rdatas = &services },
        .{ .rdatas = &ipv4_records },
        .{},
        .{},
        .{ .rdatas = &ipv6_records },
    };
    var fake = Fake{ .steps = &steps };
    var random = std.Random.DefaultPrng.init(0x2001);
    var result = try resolver.resolve(
        std.testing.allocator,
        fake.channel(),
        optionsFor(&.{"http/1.1"}),
        443,
        .https,
        random.random(),
    );
    defer result.deinit();

    try std.testing.expectEqual(@as(usize, 5), fake.call_count);
    try expectOwner(fake.calls[1], "v4.example");
    try expectKind(fake.calls[1], .a);
    try expectOwner(fake.calls[2], "v4.example");
    try expectKind(fake.calls[2], .aaaa);
    try expectOwner(fake.calls[3], "v6.example");
    try expectKind(fake.calls[3], .a);
    try expectOwner(fake.calls[4], "v6.example");
    try expectKind(fake.calls[4], .aaaa);
    switch (result.provisioner.destination().address) {
        .ipv4 => |address| try std.testing.expectEqualSlices(u8, &ipv4, &address),
        .ipv6 => return error.TestUnexpectedResult,
    }
}

test "ECH resolver refresh starts at origin and follows changed alias targets" {
    var first_ech_storage: [512]u8 = undefined;
    var second_ech_storage: [512]u8 = undefined;
    const first_ech_list = makeEchList(&first_ech_storage, 0x53);
    const second_ech_list = makeEchList(&second_ech_storage, 0x54);
    var alias_one = aliasRecord("one.example");
    var alias_two = aliasRecord("two.example");
    var service_one = serviceRecord(first_ech_list, 1, ".", null, false, true);
    var service_two = serviceRecord(second_ech_list, 1, ".", null, false, true);
    const alias_one_rr = [_][]const u8{alias_one.slice()};
    const alias_two_rr = [_][]const u8{alias_two.slice()};
    const service_one_rr = [_][]const u8{service_one.slice()};
    const service_two_rr = [_][]const u8{service_two.slice()};
    const ip4 = [_]u8{ 192, 0, 2, 1 };
    const ip4_rr = [_][]const u8{&ip4};
    const ip6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    const ip6_rr = [_][]const u8{&ip6};
    const steps = [_]Step{
        .{ .rdatas = &alias_one_rr, .ttl = 300 },
        .{ .rdatas = &service_one_rr, .ttl = 120 },
        .{ .rdatas = &ip4_rr, .ttl = 40 },
        .{},
        .{ .rdatas = &alias_two_rr, .ttl = 250 },
        .{ .rdatas = &service_two_rr, .ttl = 70 },
        .{},
        .{ .rdatas = &ip6_rr, .ttl = 25 },
    };
    var fake = Fake{ .steps = &steps };
    var random = std.Random.DefaultPrng.init(0x3001);
    var first = try resolver.resolve(
        std.testing.allocator,
        fake.channel(),
        optionsFor(&.{"http/1.1"}),
        443,
        .https,
        random.random(),
    );
    defer first.deinit();
    var second = try resolver.resolve(
        std.testing.allocator,
        fake.channel(),
        optionsFor(&.{"http/1.1"}),
        443,
        .https,
        random.random(),
    );
    defer second.deinit();

    try std.testing.expectEqual(@as(usize, 8), fake.call_count);
    try expectOwner(fake.calls[0], "origin.example");
    try expectOwner(fake.calls[1], "one.example");
    try expectOwner(fake.calls[2], "one.example");
    try expectOwner(fake.calls[4], "origin.example");
    try expectOwner(fake.calls[5], "two.example");
    try expectOwner(fake.calls[6], "two.example");
    try expectKind(fake.calls[0], .https);
    try expectKind(fake.calls[1], .https);
    try std.testing.expectEqualStrings("origin.example", first.provisioner.options.server_name);
    try std.testing.expectEqualStrings("origin.example", second.provisioner.options.server_name);
    try std.testing.expectEqual(@as(u16, 443), first.provisioner.requestedServicePort());
    try std.testing.expectEqual(@as(u16, 443), second.provisioner.requestedServicePort());
    try std.testing.expectEqual(@as(i64, 140), first.provisioner.expires_at_unix_seconds);
    try std.testing.expectEqual(@as(i64, 125), second.provisioner.expires_at_unix_seconds);
    try std.testing.expectEqualSlices(u8, first_ech_list, first.ech_config_list);
    try std.testing.expectEqualSlices(u8, second_ech_list, second.ech_config_list);
    try std.testing.expectEqualSlices(u8, first_ech_list, first.provisioner.initial_ech_config_list);
    try std.testing.expectEqualSlices(u8, second_ech_list, second.provisioner.initial_ech_config_list);
    try std.testing.expect(first_ech_list[6] != second_ech_list[6]);
    switch (first.provisioner.destination().address) {
        .ipv4 => |address| try std.testing.expectEqualSlices(u8, &ip4, &address),
        .ipv6 => return error.TestUnexpectedResult,
    }
    switch (second.provisioner.destination().address) {
        .ipv6 => |address| try std.testing.expectEqualSlices(u8, &ip6, &address),
        .ipv4 => return error.TestUnexpectedResult,
    }
}

test "ECH resolver stops before another query when a middle alias expires" {
    var middle_alias = aliasRecord("middle.example");
    var final_alias = aliasRecord("final.example");
    const middle_rr = [_][]const u8{middle_alias.slice()};
    const final_rr = [_][]const u8{final_alias.slice()};
    const steps = [_]Step{
        .{ .rdatas = &middle_rr, .ttl = 300 },
        .{ .rdatas = &final_rr, .ttl = 5, .clock_after = 106 },
    };
    var fake = Fake{ .steps = &steps, .clock = 100 };
    var random = std.Random.DefaultPrng.init(0x3501);
    try std.testing.expectError(error.RrsetExpired, resolver.resolve(
        std.testing.allocator,
        fake.channel(),
        optionsFor(&.{"http/1.1"}),
        443,
        .https,
        random.random(),
    ));
    try std.testing.expectEqual(@as(usize, 2), fake.call_count);
    try expectOwner(fake.calls[0], "origin.example");
    try expectOwner(fake.calls[1], "middle.example");
}

test "ECH resolver rejects alias loops and ambiguous AliasMode RRsets" {
    var loop = aliasRecord("origin.example");
    const loop_rr = [_][]const u8{loop.slice()};
    const loop_steps = [_]Step{.{ .rdatas = &loop_rr }};
    var loop_fake = Fake{ .steps = &loop_steps };
    var loop_random = std.Random.DefaultPrng.init(0x4001);
    try std.testing.expectError(error.AliasLoop, resolver.resolve(
        std.testing.allocator,
        loop_fake.channel(),
        optionsFor(&.{"http/1.1"}),
        443,
        .https,
        loop_random.random(),
    ));
    try std.testing.expectEqual(@as(usize, 1), loop_fake.call_count);

    var alias_a = aliasRecord("first.example");
    var alias_b = aliasRecord("second.example");
    const ambiguous_rr = [_][]const u8{ alias_a.slice(), alias_b.slice() };
    const ambiguous_steps = [_]Step{.{ .rdatas = &ambiguous_rr }};
    var ambiguous_fake = Fake{ .steps = &ambiguous_steps };
    var ambiguous_random = std.Random.DefaultPrng.init(0x4002);
    try std.testing.expectError(error.AmbiguousAlias, resolver.resolve(
        std.testing.allocator,
        ambiguous_fake.channel(),
        optionsFor(&.{"http/1.1"}),
        443,
        .https,
        ambiguous_random.random(),
    ));
    try std.testing.expectEqual(@as(usize, 1), ambiguous_fake.call_count);
}

test "ECH resolver anchors TTL before exchange and rejects clock rollback" {
    var ech_storage: [512]u8 = undefined;
    const ech_list = makeEchList(&ech_storage, 0x55);
    var service = serviceRecord(ech_list, 1, ".", null, false, true);
    const rrset = [_][]const u8{service.slice()};
    const elapsed_steps = [_]Step{.{ .rdatas = &rrset, .ttl = 5, .clock_after = 106 }};
    var elapsed_fake = Fake{ .steps = &elapsed_steps, .clock = 100 };
    var elapsed_random = std.Random.DefaultPrng.init(0x5001);
    try std.testing.expectError(error.RrsetExpired, resolver.resolve(
        std.testing.allocator,
        elapsed_fake.channel(),
        optionsFor(&.{"http/1.1"}),
        443,
        .https,
        elapsed_random.random(),
    ));

    const rollback_steps = [_]Step{.{ .rdatas = &rrset, .ttl = 60, .clock_after = 99 }};
    var rollback_fake = Fake{ .steps = &rollback_steps, .clock = 100 };
    var rollback_random = std.Random.DefaultPrng.init(0x5002);
    try std.testing.expectError(error.ClockRollback, resolver.resolve(
        std.testing.allocator,
        rollback_fake.channel(),
        optionsFor(&.{"http/1.1"}),
        443,
        .https,
        rollback_random.random(),
    ));
}

test "ECH resolver rejects response buffer overrun and excessive usable targets" {
    const overrun_steps = [_]Step{.{ .overrun = true }};
    var overrun_fake = Fake{ .steps = &overrun_steps };
    var overrun_random = std.Random.DefaultPrng.init(0x6001);
    try std.testing.expectError(error.ChannelOverrun, resolver.resolve(
        std.testing.allocator,
        overrun_fake.channel(),
        optionsFor(&.{"http/1.1"}),
        443,
        .https,
        overrun_random.random(),
    ));

    var ech_storage: [512]u8 = undefined;
    const ech_list = makeEchList(&ech_storage, 0x56);
    var one = serviceRecord(ech_list, 1, "one.example", null, false, true);
    var two = serviceRecord(ech_list, 2, "two.example", null, false, true);
    var three = serviceRecord(ech_list, 3, "three.example", null, false, true);
    var four = serviceRecord(ech_list, 4, "four.example", null, false, true);
    var five = serviceRecord(ech_list, 5, "five.example", null, false, true);
    const records = [_][]const u8{ one.slice(), two.slice(), three.slice(), four.slice(), five.slice() };
    const target_steps = [_]Step{.{ .rdatas = &records }};
    var target_fake = Fake{ .steps = &target_steps };
    var target_random = std.Random.DefaultPrng.init(0x6002);
    try std.testing.expectError(error.TooManyTargets, resolver.resolve(
        std.testing.allocator,
        target_fake.channel(),
        optionsFor(&.{"http/1.1"}),
        443,
        .https,
        target_random.random(),
    ));
    try std.testing.expectEqual(@as(usize, 1), target_fake.call_count);
}

test "ECH resolver ignores unsupported ALPN and missing ECH before priority selection" {
    var ech_storage: [512]u8 = undefined;
    const ech_list = makeEchList(&ech_storage, 0x57);
    var unsupported = serviceRecord(ech_list, 1, "unsupported.example", &.{"h3"}, true, true);
    var missing_ech = serviceRecord(ech_list, 2, "missing.example", &.{"http/1.1"}, true, false);
    var slower = serviceRecord(ech_list, 20, "slower.example", &.{"http/1.1"}, true, true);
    var fastest = serviceRecord(ech_list, 10, "fastest.example", &.{"http/1.1"}, true, true);
    const services = [_][]const u8{ unsupported.slice(), missing_ech.slice(), slower.slice(), fastest.slice() };
    const slow_ip = [_]u8{ 192, 0, 2, 20 };
    const fast_ip = [_]u8{ 192, 0, 2, 10 };
    const slow_rr = [_][]const u8{&slow_ip};
    const fast_rr = [_][]const u8{&fast_ip};
    const steps = [_]Step{
        .{ .rdatas = &services },
        .{ .rdatas = &fast_rr },
        .{},
        .{ .rdatas = &slow_rr },
        .{},
    };
    var fake = Fake{ .steps = &steps };
    var random = std.Random.DefaultPrng.init(0x7001);
    var result = try resolver.resolve(
        std.testing.allocator,
        fake.channel(),
        optionsFor(&.{"http/1.1"}),
        443,
        .https,
        random.random(),
    );
    defer result.deinit();

    try std.testing.expectEqual(@as(usize, 5), fake.call_count);
    try expectOwner(fake.calls[1], "fastest.example");
    try expectOwner(fake.calls[3], "slower.example");
    switch (result.provisioner.destination().address) {
        .ipv4 => |address| try std.testing.expectEqualSlices(u8, &fast_ip, &address),
        .ipv6 => return error.TestUnexpectedResult,
    }
}

test "ECH resolver owns selected ECH bytes after response and arena lifetimes" {
    var ech_storage: [512]u8 = undefined;
    const ech_list = makeEchList(&ech_storage, 0x58);
    var expected: [512]u8 = undefined;
    @memcpy(expected[0..ech_list.len], ech_list);
    var service = serviceRecord(ech_list, 1, ".", null, false, true);
    const rrset = [_][]const u8{service.slice()};
    const ip = [_]u8{ 192, 0, 2, 77 };
    const addresses = [_][]const u8{&ip};
    const steps = [_]Step{ .{ .rdatas = &rrset }, .{ .rdatas = &addresses }, .{} };
    var fake = Fake{ .steps = &steps };
    var random = std.Random.DefaultPrng.init(0x8001);
    var result = try resolver.resolve(
        std.testing.allocator,
        fake.channel(),
        optionsFor(&.{"http/1.1"}),
        443,
        .https,
        random.random(),
    );
    defer result.deinit();

    @memset(service.bytes[0..service.len], 0xff);
    try std.testing.expectEqualSlices(u8, expected[0..ech_list.len], result.ech_config_list);
    try std.testing.expectEqualSlices(u8, expected[0..ech_list.len], result.provisioner.initial_ech_config_list);
    try std.testing.expect(result.ech_config_list.ptr == result.provisioner.initial_ech_config_list.ptr);
}

fn allocationProbe(allocator: std.mem.Allocator) !void {
    var ech_storage: [512]u8 = undefined;
    const ech_list = makeEchList(&ech_storage, 0x59);
    var service = serviceRecord(ech_list, 1, ".", null, false, true);
    const rrset = [_][]const u8{service.slice()};
    const ip = [_]u8{ 192, 0, 2, 99 };
    const addresses = [_][]const u8{&ip};
    const steps = [_]Step{ .{ .rdatas = &rrset }, .{ .rdatas = &addresses }, .{} };
    var fake = Fake{ .steps = &steps };
    var random = std.Random.DefaultPrng.init(0x9001);
    var result = try resolver.resolve(
        allocator,
        fake.channel(),
        optionsFor(&.{"http/1.1"}),
        443,
        .https,
        random.random(),
    );
    defer result.deinit();
}

test "ECH resolver resolution is atomic across every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationProbe, .{});
}
