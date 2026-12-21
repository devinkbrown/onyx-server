// SPDX-License-Identifier: AGPL-3.0-or-later

//! Mandatory ECH for s_client with an explicitly trusted validating DoT
//! resolver. Only the resolver IP and selected destination IP reach connect.
//! Keep DNS data and TLS retry state scoped to one request.

const std = @import("std");
const onyx = @import("onyx_server");
const transport = @import("tls_transport.zig");
const dot = @import("ech_dot.zig");
const common = @import("common.zig");
const report = @import("tls_report.zig");
const net = std.Io.net;
const crypto = onyx.crypto;
const resolver = crypto.tls_ech_resolver;
const provision = crypto.tls_ech_provision;
const svcb = crypto.tls_ech_svcb;
const Allocator = std.mem.Allocator;

pub const Settings = struct {
    address: ?net.IpAddress = null,
    name: ?[]const u8 = null,
    ca: ?[]const u8 = null,
    profile: ?svcb.Profile = null,

    pub fn add(self: *Settings, flag: []const u8, value: []const u8) common.Error!void {
        if (value.len == 0) return error.Usage;
        if (std.mem.eql(u8, flag, "-ech-dot")) {
            if (self.address != null) return error.Usage;
            const hp = transport.splitHostPort(value) catch return error.Usage;
            if (hp.port == 0) return error.Usage;
            const ip = net.IpAddress.parse(hp.host, hp.port) catch return error.Usage;
            if ((ip == .ip6) != (value[0] == '[')) return error.Usage;
            self.address = ip;
        } else if (std.mem.eql(u8, flag, "-ech-resolver-name")) {
            if (self.name != null) return error.Usage;
            try requireDnsName(value);
            self.name = value;
        } else if (std.mem.eql(u8, flag, "-ech-resolver-ca")) {
            if (self.ca != null or std.mem.eql(u8, value, "-")) return error.Usage;
            self.ca = value;
        } else if (std.mem.eql(u8, flag, "-ech-service")) {
            if (self.profile != null) return error.Usage;
            self.profile = std.meta.stringToEnum(svcb.Profile, value) orelse return error.Usage;
        } else return error.Usage;
    }

    pub fn isFlag(flag: []const u8) bool {
        return std.mem.eql(u8, flag, "-ech-dot") or
            std.mem.eql(u8, flag, "-ech-resolver-name") or
            std.mem.eql(u8, flag, "-ech-resolver-ca") or
            std.mem.eql(u8, flag, "-ech-service");
    }

    pub fn validate(self: Settings, opts: anytype) common.Error!void {
        if (self.address == null and self.name == null and self.ca == null and self.profile == null) return;
        if (self.address == null or self.address.?.getPort() == 0 or self.name == null or
            self.ca == null or self.ca.?.len == 0 or self.profile == null or
            std.mem.eql(u8, self.ca.?, "-")) return error.Usage;
        try requireDnsName(self.name.?);
        // The original service is the only inner SNI and certificate identity.
        if (opts.ech_file != null or opts.name != null or opts.server_name != null) return error.Usage;
        const hp = transport.splitHostPort(opts.connect orelse return error.Usage) catch return error.Usage;
        if (hp.port == 0) return error.Usage;
        try requireDnsName(hp.host);
        var storage: [transport.max_alpn][]const u8 = undefined;
        const alpn = try transport.splitAlpn(opts.alpn orelse return error.Usage, &storage);
        if (alpn.len == 0) return error.Usage;
        for (alpn) |id| if (!self.profile.?.accepts(id)) return error.Usage;
    }
};

fn requireDnsName(name: []const u8) common.Error!void {
    if (name.len == 0 or name[name.len - 1] == '.') return error.Usage;
    _ = net.HostName.init(name) catch return error.Usage;
    if (net.IpAddress.parse(name, 0)) |_| return error.Usage else |_| {}
}

fn exchange(ctx: *anyopaque, query: []const u8, out: []u8) anyerror!usize {
    const client: *dot.Client = @ptrCast(@alignCast(ctx));
    return client.exchange(query, out);
}

fn now(_: *anyopaque) i64 {
    return common.wallClockSeconds();
}

pub fn lookup(gpa: Allocator, io: std.Io, settings: Settings, options: crypto.tls_client.Options, port: u16, ct: ?*const crypto.ct_log_list.Verified, stage: *report.DiagnosticStage) !resolver.Resolution {
    stage.* = .input;
    const text = try common.readInput(gpa, io, settings.ca.?);
    defer gpa.free(text);
    var anchors = try onyx.daemon.acme_cli.loadTrustAnchors(gpa, text);
    defer {
        for (anchors.items) |a| gpa.free(a);
        anchors.deinit(gpa);
    }
    if (anchors.items.len == 0) return error.NoMatchingIssuer;
    const view = try gpa.alloc([]const u8, anchors.items.len);
    defer gpa.free(view);
    for (anchors.items, view) |a, *v| v.* = a;

    stage.* = .verification;
    if (ct) |list| _ = try list.policy(options.server_name, common.wallClockSeconds());
    stage.* = .connect;
    var client: dot.Client = undefined;
    client.init(gpa, io, settings.address.?, settings.name.?, view) catch |err| {
        if (report.isVerificationFailure(err)) stage.* = .verification;
        return err;
    };
    defer client.deinit();
    var seed: [8]u8 = undefined;
    io.random(&seed);
    var rng = std.Random.DefaultPrng.init(std.mem.readInt(u64, &seed, .little));
    stage.* = .verification;
    return resolver.resolve(gpa, .{ .ctx = &client, .exchange = exchange, .now = now }, options, port, settings.profile.?, rng.random());
}

fn fresh(p: *provision.Provisioner, ct: ?*const crypto.ct_log_list.Verified) !i64 {
    const time = common.wallClockSeconds();
    if (time <= 0) return error.NoUsableClock;
    if (p.last_time_unix_seconds) |last| if (time < last) return error.ClockRollback;
    if (time >= p.expires_at_unix_seconds) return error.BindingExpired;
    if (ct) |list| _ = try list.policy(p.owned_server_name, time);
    p.last_time_unix_seconds = time;
    return time;
}

/// Each iteration gets a new socket and reader. Only a verified rejection
/// flushed through the provisioner can authorize the second iteration.
pub fn establish(gpa: Allocator, io: std.Io, p: *provision.Provisioner, profile: svcb.Profile, ct: ?*const crypto.ct_log_list.Verified, middlebox: bool, rr: *transport.RecordReader, stage: *report.DiagnosticStage) !transport.PinnedStream {
    const destination = p.destination();
    const addr: net.IpAddress = switch (destination.address) {
        .ipv4 => |bytes| .{ .ip4 = .{ .bytes = bytes, .port = destination.port } },
        .ipv6 => |bytes| .{ .ip6 = .{ .bytes = bytes, .port = destination.port } },
    };
    for (0..2) |attempt| {
        stage.* = .verification;
        _ = try fresh(p, ct);
        stage.* = .connect;
        const deadline = std.Io.Clock.Timestamp.fromNow(io, .{
            .raw = .fromSeconds(10),
            .clock = .awake,
        });
        const connection = try transport.connectUntil(io, addr, deadline);
        errdefer connection.close();
        stage.* = .handshake;
        const ready = drive(gpa, io, connection, p, ct, middlebox, rr, attempt != 0, deadline) catch |err| {
            if (report.isVerificationFailure(err)) stage.* = .verification;
            return err;
        };
        if (ready) {
            stage.* = .verification;
            _ = try fresh(p, ct);
            const client = p.establishedClient() orelse return error.BadState;
            const session = client.sessionInfo() orelse return error.BadState;
            const alpn = session.alpn orelse return error.NoApplicationProtocol;
            if (!profile.accepts(alpn)) return error.NoApplicationProtocol;
            return connection;
        }
        connection.close();
        rr.deinit(gpa);
        rr.* = .{};
    }
    return error.RetryExhausted;
}

fn drive(gpa: Allocator, io: std.Io, stream: transport.PinnedStream, p: *provision.Provisioner, ct: ?*const crypto.ct_log_list.Verified, middlebox: bool, rr: *transport.RecordReader, retry: bool, deadline: std.Io.Clock.Timestamp) !bool {
    const start = try fresh(p, ct);
    var pending: ?provision.Output = if (retry) try p.startRetry(start) else try p.start(start);
    var ccs_pending = middlebox;
    while (true) {
        if (pending) |output| {
            pending = null;
            defer gpa.free(output.bytes);
            // Recheck before sending a flight after waiting for the peer.
            // Once a rejected Finished is on the wire, always complete its
            // ech_required alert before considering any further connection.
            if (output.kind != .ech_required_alert) _ = try fresh(p, ct);
            if (ccs_pending and output.kind != .client_hello and output.kind != .retry_client_hello) {
                try transport.sendAllUntil(io, stream, &.{ 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 }, deadline);
                ccs_pending = false;
            }
            try transport.sendAllUntil(io, stream, output.bytes, deadline);
            const flushed_at = if (output.kind == .rejected_client_finished) null else try fresh(p, ct);
            switch (try p.flushed(flushed_at)) {
                .no_output => {},
                .send => |next| pending = next,
                .connected => return true,
                .reconnect_needed => return false,
            }
            continue;
        }
        const rec = try transport.readRecordUntil(gpa, io, stream, rr, deadline) orelse return error.ConnectionClosed;
        const input = p.receive(rec) catch |err| {
            if (p.client) |*client| if (client.takeAlert(err)) |alert| {
                defer gpa.free(alert);
                transport.sendAllUntil(io, stream, alert, deadline) catch {};
            };
            return err;
        };
        switch (input) {
            .need_more => {},
            .send => |output| pending = output,
        }
    }
}
