// SPDX-License-Identifier: AGPL-3.0-or-later

//! Disposable loopback exercise of managed CT updates and HTTP. The fixture
//! journal survives a Store restart in this process only.
const std = @import("std");
const onyx = @import("onyx_server");
const fetch = onyx.daemon.http_fetch;
const managed = onyx.crypto.ct_log_store;
const list = onyx.crypto.ct_log_list;
const Checkpoint = list.Checkpoint;

const Journal = struct {
    current: ?Checkpoint = null,
    fail: bool = false,
    writes: usize = 0,

    fn commit(ctx: *anyopaque, previous: ?Checkpoint, next: Checkpoint) error{CheckpointUnavailable}!void {
        const self: *Journal = @ptrCast(@alignCast(ctx));
        if (self.fail or !std.meta.eql(previous, self.current)) return error.CheckpointUnavailable;
        self.current = next;
        self.writes += 1;
    }

    fn handle(self: *Journal) managed.Persistence {
        return .{ .context = self, .compareAndCommit = commit };
    }
};

fn expect(ok: bool) !void {
    if (!ok) return error.UnexpectedPolicyState;
}

fn expectError(want: anyerror, result: anytype) !void {
    if (result) |_| return error.UnexpectedSuccess else |err| if (err != want) return err;
}

fn read(init: std.process.Init, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(init.io, path, init.gpa, .limited(list.max_compact_len));
}

pub fn main(init: std.process.Init) void {
    const ok = run(init) catch |err| {
        std.debug.print("ERROR {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
    if (!ok) {
        std.debug.print("REFUSED InsufficientScts\n", .{});
        std.process.exit(2);
    }
    std.debug.print("HTTP OK 200\n", .{});
}

fn run(init: std.process.Init) !bool {
    const a = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    // Same leading arguments as armor_tls_status_client for tls.run_case.
    if (args.len != 15 or !std.mem.eql(u8, args[1], "13") or !std.mem.eql(u8, args[8], "--ct-v2-http"))
        return error.InvalidArguments;
    const port = try std.fmt.parseInt(u16, args[2], 10);
    if (port == 0) return error.InvalidArguments;
    const now = try std.fmt.parseInt(i64, args[6], 10);
    const ca = try read(init, args[3]);
    defer a.free(ca);
    const authority = try read(init, args[9]);
    defer a.free(authority);
    const first = try read(init, args[10]);
    defer a.free(first);
    const reissued = try read(init, args[11]);
    defer a.free(reissued);
    const conflict = try read(init, args[12]);
    defer a.free(conflict);
    const withdrawn = try read(init, args[13]);
    defer a.free(withdrawn);
    const replacement = try read(init, args[14]);
    defer a.free(replacement);

    const host = "localhost";
    const trust = list.Trust{ .authority_spki_der = authority, .audience = host };
    var journal: Journal = .{};
    var connected = false;
    const addr: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };
    const request = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    var opts: fetch.Options = .{
        .trust_anchors = &.{ca},
        .require_hybrid_kex = true,
        .require_mldsa = true,
        .connect_established = &connected,
    };
    {
        var store = managed.Store.init(a, trust, null, journal.handle());
        defer store.deinit();
        const v1 = try store.reload(first, now);
        try expect(v1.version == 1);
        try expect(std.meta.eql(v1, try store.reload(reissued, now)));
        const before = try store.policy(host, now);
        try expect(before.logs.len == 1 and before.logs[0].scheme == .ed25519);
        try expectError(error.CheckpointConflict, store.reload(conflict, now));
        try expect(journal.writes == 2 and std.meta.eql(journal.current.?, v1));
        try expect((try store.policy(host, now)).logs[0].scheme == .ed25519);

        journal.fail = true;
        try expectError(error.CheckpointUnavailable, store.reload(withdrawn, now));
        try expectError(error.NoActivePolicy, store.policy(host, now));
        journal.fail = false;
        try expectError(error.VersionRollback, store.reload(first, now));
        try expect(journal.writes == 2 and store.seen.?.version == 2);
        const v2 = try store.reload(withdrawn, now);
        try expect(v2.version == 2 and journal.writes == 3);
        try expectError(error.PolicyWithdrawn, store.policy(host, now));

        var stale = managed.Store.init(a, trust, v1, journal.handle());
        defer stale.deinit();
        try expectError(error.CheckpointUnavailable, stale.reload(first, now));
        try expectError(error.NoActivePolicy, stale.policy(host, now));
        opts.ct_v2_store = &store;
        try expectError(error.BadSct, fetch.getAtAddress(a, host, port, true, request, addr, opts));
        try expect(!connected);
    }

    var store = managed.Store.init(a, trust, journal.current, journal.handle());
    defer store.deinit();
    try expectError(error.VersionRollback, store.reload(first, now));
    _ = try store.reload(withdrawn, now);
    try expectError(error.PolicyWithdrawn, store.policy(host, now));
    const v3 = try store.reload(replacement, now);
    try expect(v3.version == 3 and journal.writes == 5);
    const after = try store.policy(host, now);
    try expect(after.logs.len == 1 and after.logs[0].scheme == .ecdsa_secp256r1_sha256);

    opts.ct_v2_store = &store;
    try expectError(error.BadSct, fetch.getAtAddress(a, "other.test", port, true, request, addr, opts));
    try expect(!connected);
    const response = fetch.getAtAddress(a, host, port, true, request, addr, opts) catch |err| {
        if (connected and err == error.InsufficientScts) return false;
        return err;
    };
    defer a.free(response);
    try expect(connected and std.mem.startsWith(u8, response, "HTTP/1.0 200"));
    try expectError(error.Expired, store.policy(host, now + 3600));
    try expectError(error.ClockRollback, store.policy(host, now));
    return true;
}
