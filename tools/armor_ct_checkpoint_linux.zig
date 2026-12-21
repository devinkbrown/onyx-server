// SPDX-License-Identifier: AGPL-3.0-or-later

//! Linux single-owner checkpoint adapter for signed CT v2 lists. The
//! supervisor provisions the authority, audience and trusted recovery floor.
//! A local checksum detects damage. It cannot establish the latest version
//! across a filesystem restore. Always use an external floor after recovery.
const std = @import("std");
const onyx = @import("onyx_server");
const disk = @import("armor_mldsa_crl_store_linux.zig");

const ct_list = onyx.crypto.ct_log_list;
const ct_store = onyx.crypto.ct_log_store;
const tls_mldsa = onyx.crypto.tls_mldsa;
const Checkpoint = ct_list.Checkpoint;
const Sha256 = std.crypto.hash.sha2.Sha256;

const record_len = 145;
const record_magic = "ONYXCT1\x00";
const max_authority_len = 4096;

const Binding = struct {
    authority: [32]u8,
    name: [32]u8,
    quorum: u8,
};

const Args = struct {
    state: []const u8,
    authority: []const u8,
    replace_authority: ?[]const u8,
    name: []const u8,
    list: []const u8,
    min_logs: u8,
    bootstrap: bool,
    checkpoint: ?Checkpoint,
    restore_record: ?[]const u8,
};

fn encodeRecord(binding: Binding, cp: Checkpoint) [record_len]u8 {
    var out: [record_len]u8 = undefined;
    @memcpy(out[0..8], record_magic);
    @memcpy(out[8..40], &binding.authority);
    @memcpy(out[40..72], &binding.name);
    out[72] = binding.quorum;
    std.mem.writeInt(u64, out[73..81], cp.version, .big);
    @memcpy(out[81..113], &cp.payload_sha256);
    var sum: [32]u8 = undefined;
    Sha256.hash(out[0..113], &sum, .{});
    @memcpy(out[113..145], &sum);
    return out;
}

fn decodeRecord(bytes: []const u8, binding: Binding) !Checkpoint {
    if (bytes.len != record_len) return error.WrongRecordSize;
    if (!std.mem.eql(u8, bytes[0..8], record_magic)) return error.BadMagic;
    var sum: [32]u8 = undefined;
    Sha256.hash(bytes[0..113], &sum, .{});
    if (!std.crypto.timing_safe.eql([32]u8, sum, bytes[113..145][0..32].*)) return error.BadChecksum;
    if (!std.mem.eql(u8, bytes[8..40], &binding.authority)) return error.BindingMismatch;
    if (!std.mem.eql(u8, bytes[40..72], &binding.name)) return error.BindingMismatch;
    if (bytes[72] != binding.quorum) return error.BindingMismatch;
    const version = std.mem.readInt(u64, bytes[73..81], .big);
    if (version == 0) return error.InvalidVersion;
    return .{ .version = version, .payload_sha256 = bytes[81..113][0..32].* };
}

fn sameCheckpoint(a: Checkpoint, b: Checkpoint) bool {
    return a.version == b.version and std.mem.eql(u8, &a.payload_sha256, &b.payload_sha256);
}

fn matchesRequiredInitial(required: ?Checkpoint, next: Checkpoint) bool {
    return if (required) |checkpoint| sameCheckpoint(checkpoint, next) else true;
}

fn readDurable(store: *disk.Store, io: std.Io, binding: Binding) !Checkpoint {
    var buf: [record_len]u8 = undefined;
    try store.read(io, &buf);
    return decodeRecord(&buf, binding);
}

const Committer = struct {
    store: *disk.Store,
    io: std.Io,
    binding: Binding,
    required_initial: ?Checkpoint = null,
    replacement_mismatch: bool = false,
};

fn compareAndCommit(ctx: *anyopaque, expected: ?Checkpoint, next: Checkpoint) error{CheckpointUnavailable}!void {
    const self: *Committer = @ptrCast(@alignCast(ctx));
    if (next.version == 0) return error.CheckpointUnavailable;
    if (expected) |want| {
        const have = readDurable(self.store, self.io, self.binding) catch return error.CheckpointUnavailable;
        if (!sameCheckpoint(have, want)) return error.CheckpointUnavailable;
        if (next.version < want.version) return error.CheckpointUnavailable;
        if (next.version == want.version) {
            if (!sameCheckpoint(next, want)) return error.CheckpointUnavailable;
            return;
        }
    } else {
        if (!matchesRequiredInitial(self.required_initial, next)) {
            self.replacement_mismatch = true;
            return error.CheckpointUnavailable;
        }
        if (!self.store.bootstrap_pending) return error.CheckpointUnavailable;
        if (readDurable(self.store, self.io, self.binding)) |_| {
            return error.CheckpointUnavailable;
        } else |err| if (err != error.RecordMissing) return error.CheckpointUnavailable;
    }
    const rec = encodeRecord(self.binding, next);
    self.store.persist(self.io, &rec) catch return error.CheckpointUnavailable;
}

fn parseDecimal(s: []const u8) !u64 {
    if (s.len == 0) return error.InvalidNumber;
    for (s) |c| {
        if (c < '0' or c > '9') return error.InvalidNumber;
    }
    return std.fmt.parseUnsigned(u64, s, 10) catch error.InvalidNumber;
}

fn parseCheckpoint(s: []const u8) !Checkpoint {
    const colon = std.mem.indexOfScalar(u8, s, ':') orelse return error.InvalidCheckpoint;
    const version = parseDecimal(s[0..colon]) catch return error.InvalidCheckpoint;
    if (version == 0) return error.InvalidCheckpoint;
    const hex = s[colon + 1 ..];
    if (hex.len != 64) return error.InvalidCheckpoint;
    var digest: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&digest, hex) catch return error.InvalidCheckpoint;
    return .{ .version = version, .payload_sha256 = digest };
}

fn parseArgs(argv: []const [:0]const u8) !Args {
    var state: ?[]const u8 = null;
    var authority: ?[]const u8 = null;
    var replace_authority: ?[]const u8 = null;
    var name: ?[]const u8 = null;
    var list: ?[]const u8 = null;
    var min_logs: ?u8 = null;
    var checkpoint: ?Checkpoint = null;
    var restore_record: ?[]const u8 = null;
    var bootstrap = false;

    var i: usize = 1;
    while (i < argv.len) : (i += 1) {
        const key: []const u8 = argv[i];
        if (std.mem.eql(u8, key, "--bootstrap")) {
            if (bootstrap) return error.DuplicateArgument;
            bootstrap = true;
            continue;
        }
        const known = std.mem.eql(u8, key, "--state") or
            std.mem.eql(u8, key, "--authority") or
            std.mem.eql(u8, key, "--replace-authority") or
            std.mem.eql(u8, key, "--name") or
            std.mem.eql(u8, key, "--list") or
            std.mem.eql(u8, key, "--min-logs") or
            std.mem.eql(u8, key, "--restore-record") or
            std.mem.eql(u8, key, "--checkpoint");
        if (!known) return error.UnknownArgument;
        i += 1;
        if (i >= argv.len) return error.MissingValue;
        const value: []const u8 = argv[i];
        if (value.len == 0) return error.MissingValue;
        if (std.mem.eql(u8, key, "--state")) {
            if (state != null) return error.DuplicateArgument;
            state = value;
        } else if (std.mem.eql(u8, key, "--authority")) {
            if (authority != null) return error.DuplicateArgument;
            authority = value;
        } else if (std.mem.eql(u8, key, "--replace-authority")) {
            if (replace_authority != null) return error.DuplicateArgument;
            replace_authority = value;
        } else if (std.mem.eql(u8, key, "--name")) {
            if (name != null) return error.DuplicateArgument;
            name = value;
        } else if (std.mem.eql(u8, key, "--list")) {
            if (list != null) return error.DuplicateArgument;
            list = value;
        } else if (std.mem.eql(u8, key, "--min-logs")) {
            if (min_logs != null) return error.DuplicateArgument;
            const n = try parseDecimal(value);
            if (n == 0 or n > onyx.crypto.sct_v2.max_logs) return error.InvalidNumber;
            min_logs = @intCast(n);
        } else if (std.mem.eql(u8, key, "--restore-record")) {
            if (restore_record != null or checkpoint != null) return error.DuplicateArgument;
            restore_record = value;
        } else {
            if (checkpoint != null or restore_record != null) return error.DuplicateArgument;
            checkpoint = try parseCheckpoint(value);
        }
    }

    const result: Args = .{
        .state = state orelse return error.MissingArgument,
        .authority = authority orelse return error.MissingArgument,
        .replace_authority = replace_authority,
        .name = name orelse return error.MissingArgument,
        .list = list orelse return error.MissingArgument,
        .min_logs = min_logs orelse 1,
        .bootstrap = bootstrap,
        .checkpoint = checkpoint,
        .restore_record = restore_record,
    };
    if (result.replace_authority != null and
        (!result.bootstrap or result.restore_record == null or result.checkpoint != null or min_logs == null))
    {
        return error.InvalidReplacementArguments;
    }
    return result;
}

fn sameAuthority(a: tls_mldsa.KeyView, b: tls_mldsa.KeyView) bool {
    return a.scheme == b.scheme and std.mem.eql(u8, a.bytes, b.bytes);
}

fn isCanonicalDnsName(name: []const u8) bool {
    if (name.len == 0 or name.len > 253) return false;
    var label_start: usize = 0;
    for (name, 0..) |c, i| {
        if (c == '.') {
            if (!validDnsLabel(name[label_start..i])) return false;
            label_start = i + 1;
            continue;
        }
        if (!((c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '-')) return false;
    }
    return validDnsLabel(name[label_start..]);
}

fn validDnsLabel(label: []const u8) bool {
    if (label.len == 0 or label.len > 63 or label[0] == '-' or label[label.len - 1] == '-') return false;
    return true;
}

fn currentTime() !i64 {
    return @divTrunc(onyx.substrate.platform.realtimeMillisChecked() orelse return error.NoClock, 1000);
}

fn run(init: std.process.Init) !void {
    const io = init.io;
    const allocator = init.arena.allocator();

    const argv = try init.minimal.args.toSlice(allocator);
    const args = try parseArgs(argv);

    if (!isCanonicalDnsName(args.name)) return error.InvalidName;

    const authority = try std.Io.Dir.cwd().readFileAlloc(io, args.authority, allocator, .limited(max_authority_len));
    const new_authority_key = tls_mldsa.parseSpki(authority) catch return error.InvalidAuthority;

    var binding: Binding = undefined;
    Sha256.hash(authority, &binding.authority, .{});
    Sha256.hash(args.name, &binding.name, .{});
    binding.quorum = args.min_logs;

    var required_initial: ?Checkpoint = null;
    if (args.replace_authority) |old_path| {
        const old_authority = try std.Io.Dir.cwd().readFileAlloc(io, old_path, allocator, .limited(max_authority_len));
        const old_authority_key = tls_mldsa.parseSpki(old_authority) catch return error.InvalidReplacementAuthority;
        if (sameAuthority(new_authority_key, old_authority_key)) return error.ReplacementAuthoritySame;

        var old_binding = binding;
        Sha256.hash(old_authority, &old_binding.authority, .{});
        const backup_path = args.restore_record orelse return error.InvalidReplacementArguments;
        const backup = try std.Io.Dir.cwd().readFileAlloc(io, backup_path, allocator, .limited(record_len + 1));
        required_initial = decodeRecord(backup, old_binding) catch |err| switch (err) {
            error.BindingMismatch => return error.ReplacementRecordBindingMismatch,
            else => return err,
        };
    }

    var store = try disk.Store.openFor(io, args.state, args.bootstrap, .ct_log_list);
    defer store.close(io);

    var committer: Committer = .{
        .store = &store,
        .io = io,
        .binding = binding,
        .required_initial = required_initial,
    };

    var previous: ?Checkpoint = null;
    if (!args.bootstrap) previous = try readDurable(&store, io, binding);

    // The caller authenticates the external backup. A complete record also
    // lets us check its authority, audience and quorum before raising the
    // floor. Raw checkpoints require those bindings at the supervisor.
    const floor = if (args.replace_authority != null) null else if (args.restore_record) |path| blk: {
        // Leave a byte for the EOF check. decodeRecord requires exactly 145.
        const backup = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(record_len + 1));
        break :blk try decodeRecord(backup, binding);
    } else args.checkpoint;
    if (floor) |external| {
        if (previous) |have| {
            if (external.version < have.version) return error.CheckpointRollback;
            if (external.version == have.version) {
                if (!sameCheckpoint(external, have)) return error.CheckpointConflict;
            } else {
                try compareAndCommit(&committer, have, external);
                previous = external;
            }
        } else {
            try compareAndCommit(&committer, null, external);
            previous = external;
        }
    }

    const compact = try std.Io.Dir.cwd().readFileAlloc(io, args.list, allocator, .limited(ct_list.max_compact_len));

    var cts = ct_store.Store.init(allocator, .{
        .authority_spki_der = authority,
        .audience = args.name,
        .min_distinct_logs = args.min_logs,
        .min_version = 1,
    }, previous, .{
        .context = &committer,
        .compareAndCommit = compareAndCommit,
    });
    defer cts.deinit();

    const committed = cts.reload(compact, try currentTime()) catch |err| {
        if (committer.replacement_mismatch) return error.ReplacementCheckpointMismatch;
        return err;
    };

    const durable = try readDurable(&store, io, binding);
    if (!sameCheckpoint(durable, committed)) return error.DurableMismatch;

    var accepted = false;
    if (cts.policy(args.name, try currentTime())) |_| {
        accepted = true;
    } else |err| switch (err) {
        error.PolicyWithdrawn => {},
        else => return err,
    }

    const hex = std.fmt.bytesToHex(committed.payload_sha256, .lower);
    var line: [128]u8 = undefined;
    const text = try std.fmt.bufPrint(&line, "{s} {d}:{s}\n", .{
        if (accepted) "accept" else "withdraw",
        committed.version,
        &hex,
    });
    try std.Io.File.stdout().writeStreamingAll(io, text);
}

pub fn main(init: std.process.Init) u8 {
    run(init) catch |err| {
        const io = init.io;
        std.Io.File.stderr().writeStreamingAll(io, @errorName(err)) catch {};
        std.Io.File.stderr().writeStreamingAll(io, "\n") catch {};
        return 1;
    };
    return 0;
}

fn testBinding() Binding {
    var b: Binding = undefined;
    Sha256.hash("authority", &b.authority, .{});
    Sha256.hash("ct.example", &b.name, .{});
    b.quorum = 2;
    return b;
}

fn testCheckpoint() Checkpoint {
    var d: [32]u8 = undefined;
    Sha256.hash("payload", &d, .{});
    return .{ .version = 0x0102030405060708, .payload_sha256 = d };
}

test "record layout is fixed and round trips" {
    const b = testBinding();
    const cp = testCheckpoint();
    const rec = encodeRecord(b, cp);
    try std.testing.expectEqual(@as(usize, 145), rec.len);
    try std.testing.expectEqualSlices(u8, "ONYXCT1\x00", rec[0..8]);
    try std.testing.expectEqual(@as(u8, 2), rec[72]);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4, 5, 6, 7, 8 }, rec[73..81]);
    const back = try decodeRecord(&rec, b);
    try std.testing.expect(sameCheckpoint(back, cp));
}

test "any single byte change or size change is rejected" {
    const b = testBinding();
    const rec = encodeRecord(b, testCheckpoint());
    for (0..record_len) |i| {
        var bad = rec;
        bad[i] ^= 0x01;
        try std.testing.expect(std.meta.isError(decodeRecord(&bad, b)));
    }
    try std.testing.expectError(error.WrongRecordSize, decodeRecord(rec[0 .. record_len - 1], b));
}

test "authority, name and quorum bindings are enforced" {
    const b = testBinding();
    const rec = encodeRecord(b, testCheckpoint());

    var other = b;
    other.authority[0] ^= 1;
    try std.testing.expectError(error.BindingMismatch, decodeRecord(&rec, other));

    other = b;
    other.name[31] ^= 1;
    try std.testing.expectError(error.BindingMismatch, decodeRecord(&rec, other));

    other = b;
    other.quorum = 3;
    try std.testing.expectError(error.BindingMismatch, decodeRecord(&rec, other));
}

test "replacement authorities must have different validated public keys" {
    const a = tls_mldsa.KeyView{ .scheme = .mldsa44, .bytes = "new public key" };
    const same = tls_mldsa.KeyView{ .scheme = .mldsa44, .bytes = "new public key" };
    const other_key = tls_mldsa.KeyView{ .scheme = .mldsa44, .bytes = "old public key" };
    const other_scheme = tls_mldsa.KeyView{ .scheme = .mldsa65, .bytes = "new public key" };
    try std.testing.expect(sameAuthority(a, same));
    try std.testing.expect(!sameAuthority(a, other_key));
    try std.testing.expect(!sameAuthority(a, other_scheme));
}

test "replacement initial checkpoint must exactly match version and decoded payload hash" {
    const required = testCheckpoint();
    try std.testing.expect(matchesRequiredInitial(required, required));
    try std.testing.expect(matchesRequiredInitial(null, required));

    var higher = required;
    higher.version += 1;
    try std.testing.expect(!matchesRequiredInitial(required, higher));

    var lower = required;
    lower.version -= 1;
    try std.testing.expect(!matchesRequiredInitial(required, lower));

    var conflict = required;
    conflict.payload_sha256[0] ^= 1;
    try std.testing.expect(!matchesRequiredInitial(required, conflict));
}

test "version zero is refused even with a valid checksum" {
    const b = testBinding();
    var cp = testCheckpoint();
    cp.version = 0;
    const rec = encodeRecord(b, cp);
    try std.testing.expectError(error.InvalidVersion, decodeRecord(&rec, b));
}

test "numbers and checkpoints parse strictly" {
    try std.testing.expectEqual(@as(u64, 12), try parseDecimal("12"));
    try std.testing.expectError(error.InvalidNumber, parseDecimal(""));
    try std.testing.expectError(error.InvalidNumber, parseDecimal("-1"));
    try std.testing.expectError(error.InvalidNumber, parseDecimal("+1"));
    try std.testing.expectError(error.InvalidNumber, parseDecimal("1_0"));

    const hex = "00000000000000000000000000000000000000000000000000000000000000ff";
    const cp = try parseCheckpoint("7:" ++ hex);
    try std.testing.expectEqual(@as(u64, 7), cp.version);
    try std.testing.expectEqual(@as(u8, 0xff), cp.payload_sha256[31]);
    try std.testing.expectError(error.InvalidCheckpoint, parseCheckpoint("0:" ++ hex));
    try std.testing.expectError(error.InvalidCheckpoint, parseCheckpoint("7:" ++ hex[2..]));
    try std.testing.expectError(error.InvalidCheckpoint, parseCheckpoint("-7:" ++ hex));
    try std.testing.expectError(error.InvalidCheckpoint, parseCheckpoint(hex));
}

test "recovery accepts exactly one trusted checkpoint representation" {
    const required = [_][:0]const u8{ "ct", "--list", "list", "--authority", "pin", "--name", "localhost", "--state", "private" };
    const raw = [_][:0]const u8{ "--checkpoint", "1:1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a" };
    const bound = [_][:0]const u8{ "--restore-record", "backup" };
    try std.testing.expectError(error.DuplicateArgument, parseArgs(&(required ++ raw ++ bound)));
    try std.testing.expectError(error.DuplicateArgument, parseArgs(&(required ++ bound ++ raw)));
    try std.testing.expectError(error.DuplicateArgument, parseArgs(&(required ++ bound ++ bound)));
    try std.testing.expectEqualStrings("backup", (try parseArgs(&(required ++ bound))).restore_record.?);
    try std.testing.expectError(error.InvalidNumber, parseArgs(&(required ++ [_][:0]const u8{ "--min-logs", "25" })));
}

test "authority replacement requires bootstrap, a bound record and explicit quorum" {
    const required = [_][:0]const u8{ "ct", "--list", "list", "--authority", "new.der", "--name", "localhost", "--state", "fresh" };
    const valid = [_][:0]const u8{ "--bootstrap", "--replace-authority", "old.der", "--restore-record", "old.record", "--min-logs", "2" };
    const args = try parseArgs(&(required ++ valid));
    try std.testing.expect(args.bootstrap);
    try std.testing.expectEqualStrings("old.der", args.replace_authority.?);
    try std.testing.expectEqualStrings("old.record", args.restore_record.?);
    try std.testing.expectEqual(@as(u8, 2), args.min_logs);

    const without_bootstrap = [_][:0]const u8{ "--replace-authority", "old.der", "--restore-record", "old.record", "--min-logs", "2" };
    try std.testing.expectError(error.InvalidReplacementArguments, parseArgs(&(required ++ without_bootstrap)));

    const without_record = [_][:0]const u8{ "--bootstrap", "--replace-authority", "old.der", "--min-logs", "2" };
    try std.testing.expectError(error.InvalidReplacementArguments, parseArgs(&(required ++ without_record)));

    const without_quorum = [_][:0]const u8{ "--bootstrap", "--replace-authority", "old.der", "--restore-record", "old.record" };
    try std.testing.expectError(error.InvalidReplacementArguments, parseArgs(&(required ++ without_quorum)));

    const with_raw_checkpoint = [_][:0]const u8{ "--bootstrap", "--replace-authority", "old.der", "--checkpoint", "1:00000000000000000000000000000000000000000000000000000000000000ff", "--min-logs", "2" };
    try std.testing.expectError(error.InvalidReplacementArguments, parseArgs(&(required ++ with_raw_checkpoint)));
}

test "dns names must be canonical lowercase" {
    try std.testing.expect(isCanonicalDnsName("ct.example"));
    try std.testing.expect(!isCanonicalDnsName("CT.example"));
    try std.testing.expect(!isCanonicalDnsName("ct..example"));
    try std.testing.expect(!isCanonicalDnsName("-ct.example"));
    try std.testing.expect(!isCanonicalDnsName(""));
}
