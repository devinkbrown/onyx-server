// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Linux witness process for one supervised signer. It retains only public
//! AMCF issuer metadata and accepts canonical reconciled advances over one
//! inherited unnamed Unix seqpacket channel. Invoke as:
//!   armor_custody_witness FD ISSUER_DER [--bootstrap] RETAINED_DIR

const std = @import("std");
const builtin = @import("builtin");
const floor = @import("armor_mldsa_crl_floor.zig");
const disk = @import("armor_mldsa_crl_store_linux.zig");
const custody = @import("armor_custody_channel.zig");

const State = floor.State;
const record_len = floor.encoded_len;
const header_len = 12;
const packet_len = header_len + record_len;
const max_issuer_der_len = 1024 * 1024;
const send_timeout_ms = 5_000;
const failure_line = "armor_custody_witness: failed\n";
const Sha256 = std.crypto.hash.sha2.Sha256;

const Args = struct {
    fd: i32,
    issuer_path: []const u8,
    retained_path: []const u8,
    bootstrap: bool,
};

pub fn main(init: std.process.Init) void {
    run(init) catch {
        std.Io.File.stderr().writeStreamingAll(init.io, failure_line) catch {};
        std.process.exit(1);
    };
}

fn run(init: std.process.Init) !void {
    if (comptime builtin.os.tag != .linux) return error.Unsupported;

    const allocator = init.gpa;
    const io = init.io;
    var iter = try std.process.Args.iterateAllocator(init.minimal.args, allocator);
    defer iter.deinit();
    _ = iter.next() orelse return error.InvalidArguments;
    const args = try parseArgs(&iter);

    const issuer_der = try readBoundedIssuer(allocator, io, args.issuer_path);
    defer allocator.free(issuer_der);
    const issuer_sha256 = sha256(issuer_der);

    var channel = try custody.Channel.init(args.fd);
    defer channel.close();
    var store = try disk.Store.open(io, args.retained_path, args.bootstrap);
    defer store.close(io);

    const initial_state = if (args.bootstrap)
        State.init(issuer_sha256)
    else
        try readState(&store, io, issuer_sha256);

    var witness = Witness{
        .io = io,
        .store = &store,
        .issuer_sha256 = issuer_sha256,
        .state = initial_state,
    };

    const initial_record = initial_state.encode();
    const initial_packet = makePacket("WH01", 0, &initial_record);
    try channel.send(&initial_packet, boundedSendDeadline());

    while (true) {
        var buffer: [packet_len]u8 = undefined;
        const packet = try channel.receive(&buffer, std.math.maxInt(u64));
        if (packet.len < 4) return error.InvalidPacket;

        if (std.mem.eql(u8, packet[0..4], "WP01")) {
            const acknowledgement = try witness.commitPacket(packet);
            try channel.send(&acknowledgement, boundedSendDeadline());
            continue;
        }
        if (std.mem.eql(u8, packet[0..4], "WF01")) {
            const acknowledgement = try witness.finishPacket(packet);
            try channel.send(&acknowledgement, boundedSendDeadline());
            return;
        }
        return error.InvalidPacket;
    }
}

fn parseArgs(iter: anytype) !Args {
    const fd_text = iter.next() orelse return error.InvalidArguments;
    if (fd_text.len == 0 or fd_text[0] == '0') return error.InvalidArguments;
    for (fd_text) |byte| if (byte < '0' or byte > '9') return error.InvalidArguments;
    const fd = std.fmt.parseInt(i32, fd_text, 10) catch return error.InvalidArguments;
    if (fd < 3) return error.InvalidArguments;
    const issuer_path = iter.next() orelse return error.InvalidArguments;
    const maybe_option = iter.next() orelse return error.InvalidArguments;
    const bootstrap = std.mem.eql(u8, maybe_option, "--bootstrap");
    const retained_path = if (bootstrap) iter.next() orelse return error.InvalidArguments else maybe_option;
    if (iter.next() != null) return error.InvalidArguments;
    return .{
        .fd = fd,
        .issuer_path = issuer_path,
        .retained_path = retained_path,
        .bootstrap = bootstrap,
    };
}

fn readBoundedIssuer(allocator: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(max_issuer_der_len + 1));
    if (bytes.len == 0 or bytes.len > max_issuer_der_len) {
        allocator.free(bytes);
        return error.InvalidIssuerDer;
    }
    return bytes;
}

fn sha256(bytes: []const u8) [32]u8 {
    var digest: [32]u8 = undefined;
    Sha256.hash(bytes, &digest, .{});
    return digest;
}

fn readState(store: *disk.Store, io: std.Io, issuer_sha256: [32]u8) !State {
    var encoded: [record_len]u8 = undefined;
    try store.read(io, &encoded);
    return decodeCanonical(&encoded, issuer_sha256);
}

fn decodeCanonical(bytes: *const [record_len]u8, issuer_sha256: [32]u8) !State {
    const state = try State.decode(bytes, issuer_sha256);
    const canonical = state.encode();
    if (!std.mem.eql(u8, &canonical, bytes)) return error.NonCanonicalRecord;
    return state;
}

fn makePacket(magic: *const [4]u8, sequence: u64, record: *const [record_len]u8) [packet_len]u8 {
    var packet: [packet_len]u8 = undefined;
    @memcpy(packet[0..4], magic);
    std.mem.writeInt(u64, packet[4..12], sequence, .big);
    @memcpy(packet[header_len..], record);
    return packet;
}

fn packetSequence(packet: []const u8) u64 {
    return std.mem.readInt(u64, packet[4..12], .big);
}

fn boundedSendDeadline() u64 {
    return custody.nowMs() +| send_timeout_ms;
}

const Witness = struct {
    io: std.Io,
    store: *disk.Store,
    issuer_sha256: [32]u8,
    state: State,
    next_sequence: u64 = 1,
    committed: bool = false,
    finished: bool = false,

    fn commitPacket(self: *Witness, packet: []const u8) ![packet_len]u8 {
        if (self.finished) return error.WitnessFinished;
        if (packet.len != packet_len or !std.mem.eql(u8, packet[0..4], "WP01")) return error.InvalidPacket;
        if (self.next_sequence == std.math.maxInt(u64) or packetSequence(packet) != self.next_sequence)
            return error.InvalidSequence;

        var proposed_bytes: [record_len]u8 = undefined;
        @memcpy(&proposed_bytes, packet[header_len..]);
        const proposed = try decodeCanonical(&proposed_bytes, self.issuer_sha256);
        const reconciled = try self.state.reconcile(proposed);
        const canonical_reconciliation = reconciled.encode();
        if (!std.mem.eql(u8, &canonical_reconciliation, &proposed_bytes))
            return error.ProposalNotReconciled;

        // Do not change the in-memory state or acknowledge until the durable
        // retained record has been atomically published.
        try self.store.persist(self.io, &proposed_bytes);
        self.state = proposed;
        self.committed = true;
        const sequence = self.next_sequence;
        self.next_sequence += 1;
        return makePacket("WA01", sequence, &proposed_bytes);
    }

    fn finishPacket(self: *Witness, packet: []const u8) ![packet_len]u8 {
        if (self.finished) return error.WitnessFinished;
        if (packet.len != packet_len or !std.mem.eql(u8, packet[0..4], "WF01")) return error.InvalidPacket;
        if (!self.committed) return error.NoCommit;
        if (packetSequence(packet) != self.next_sequence) return error.InvalidSequence;

        const expected = self.state.encode();
        if (!std.mem.eql(u8, packet[header_len..], &expected))
            return error.FinalStateMismatch;

        self.finished = true;
        return makePacket("WD01", self.next_sequence, &expected);
    }
};

/// Signer-side adapter for the witness wire protocol. The channel remains
/// owned by the caller and must outlive this client.
pub const Client = struct {
    channel: *const custody.Channel,
    issuer_sha256: [32]u8,
    initial_record: [record_len]u8,
    current_record: [record_len]u8,
    next_sequence: u64 = 1,
    committed: bool = false,
    finished: bool = false,
    poisoned: bool = false,

    pub fn init(channel: *const custody.Channel, issuer_sha256: [32]u8, deadline_ms: u64) !Client {
        var buffer: [packet_len]u8 = undefined;
        const packet = try channel.receive(&buffer, deadline_ms);
        try checkDeadline(deadline_ms);
        if (packet.len != packet_len or !std.mem.eql(u8, packet[0..4], "WH01") or packetSequence(packet) != 0)
            return error.InvalidInitialPacket;

        var initial_record: [record_len]u8 = undefined;
        @memcpy(&initial_record, packet[header_len..]);
        _ = try decodeCanonical(&initial_record, issuer_sha256);
        return .{
            .channel = channel,
            .issuer_sha256 = issuer_sha256,
            .initial_record = initial_record,
            .current_record = initial_record,
        };
    }

    pub fn initial(self: *const Client) [record_len]u8 {
        return self.initial_record;
    }

    pub fn commit(self: *Client, bytes: *const [record_len]u8, deadline_ms: u64) !void {
        self.commitInner(bytes, deadline_ms) catch |err| {
            self.poisoned = true;
            return err;
        };
    }

    fn commitInner(self: *Client, bytes: *const [record_len]u8, deadline_ms: u64) !void {
        try self.requireUsable();
        if (self.next_sequence == std.math.maxInt(u64)) return error.SequenceExhausted;

        const proposed = try decodeCanonical(bytes, self.issuer_sha256);
        const current = try decodeCanonical(&self.current_record, self.issuer_sha256);
        const reconciled = try current.reconcile(proposed);
        const expected = reconciled.encode();
        if (!std.mem.eql(u8, &expected, bytes)) return error.ProposalNotReconciled;

        const request = makePacket("WP01", self.next_sequence, bytes);
        try self.channel.send(&request, deadline_ms);
        var buffer: [packet_len]u8 = undefined;
        const response = try self.channel.receive(&buffer, deadline_ms);
        try checkDeadline(deadline_ms);
        if (response.len != packet_len or !std.mem.eql(u8, response[0..4], "WA01") or
            packetSequence(response) != self.next_sequence or
            !std.mem.eql(u8, response[header_len..], bytes))
            return error.InvalidAcknowledgement;

        self.current_record = bytes.*;
        self.committed = true;
        self.next_sequence += 1;
    }

    pub fn finish(self: *Client, deadline_ms: u64) !void {
        self.finishInner(deadline_ms) catch |err| {
            self.poisoned = true;
            return err;
        };
    }

    fn finishInner(self: *Client, deadline_ms: u64) !void {
        try self.requireUsable();
        if (!self.committed) return error.NoCommit;
        const request = makePacket("WF01", self.next_sequence, &self.current_record);
        try self.channel.send(&request, deadline_ms);
        var buffer: [packet_len]u8 = undefined;
        const response = try self.channel.receive(&buffer, deadline_ms);
        try checkDeadline(deadline_ms);
        if (response.len != packet_len or !std.mem.eql(u8, response[0..4], "WD01") or
            packetSequence(response) != self.next_sequence or
            !std.mem.eql(u8, response[header_len..], &self.current_record))
            return error.InvalidAcknowledgement;
        self.finished = true;
    }

    fn requireUsable(self: *const Client) !void {
        if (self.poisoned) return error.ClientPoisoned;
        if (self.finished) return error.ClientFinished;
    }
};

fn checkDeadline(deadline_ms: u64) !void {
    if (custody.nowMs() >= deadline_ms) return error.DeadlineExpired;
}

test "witness commit persists before acknowledgement and finish requires a commit" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try temporary.dir.createDir(std.testing.io, "retained", .fromMode(0o700));
    const retained_path = try temporary.dir.realPathFileAlloc(std.testing.io, "retained", allocator);
    defer allocator.free(retained_path);

    const issuer = sha256("deterministic witness issuer");
    var store = try disk.Store.open(std.testing.io, retained_path, true);
    defer store.close(std.testing.io);
    const initial_state = State.init(issuer);
    const initial_bytes = initial_state.encode();
    var witness = Witness{ .io = std.testing.io, .store = &store, .issuer_sha256 = issuer, .state = initial_state };

    var stored: [record_len]u8 = undefined;
    try std.testing.expectError(error.RecordMissing, store.read(std.testing.io, &stored));

    const premature_finish = makePacket("WF01", 1, &initial_bytes);
    try std.testing.expectError(error.NoCommit, witness.finishPacket(&premature_finish));
    try std.testing.expectEqual(@as(u64, 1), witness.next_sequence);

    const proposed = try initial_state.begin(19, false);
    const proposed_bytes = proposed.encode();
    const request = makePacket("WP01", 1, &proposed_bytes);
    const acknowledgement = try witness.commitPacket(&request);
    try std.testing.expectEqualStrings("WA01", acknowledgement[0..4]);
    try std.testing.expectEqual(@as(u64, 1), packetSequence(&acknowledgement));
    try std.testing.expectEqualSlices(u8, &proposed_bytes, acknowledgement[header_len..]);
    try std.testing.expectEqual(@as(u160, 19), witness.state.minimum);
    try std.testing.expectEqual(@as(u64, 2), witness.next_sequence);
    try std.testing.expectError(error.DirectoryBusy, disk.Store.open(std.testing.io, retained_path, false));

    try store.read(std.testing.io, &stored);
    try std.testing.expectEqualSlices(u8, &proposed_bytes, &stored);

    const stale_finish = makePacket("WF01", 2, &initial_bytes);
    try std.testing.expectError(error.FinalStateMismatch, witness.finishPacket(&stale_finish));
    try std.testing.expectError(error.InvalidSequence, witness.commitPacket(&request));
    const finish_request = makePacket("WF01", 2, &proposed_bytes);
    const finish_ack = try witness.finishPacket(&finish_request);
    try std.testing.expectEqualStrings("WD01", finish_ack[0..4]);
    try std.testing.expectEqual(@as(u64, 2), packetSequence(&finish_ack));
    try std.testing.expectEqualSlices(u8, &proposed_bytes, finish_ack[header_len..]);
}

test "witness rejects stale and equivocal proposals without changing retained bytes" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try temporary.dir.createDir(std.testing.io, "retained", .fromMode(0o700));
    const retained_path = try temporary.dir.realPathFileAlloc(std.testing.io, "retained", allocator);
    defer allocator.free(retained_path);

    const issuer = sha256("witness rejection issuer");
    var store = try disk.Store.open(std.testing.io, retained_path, true);
    defer store.close(std.testing.io);
    const baseline = try State.init(issuer).begin(20, false);
    const baseline_bytes = baseline.encode();
    try store.persist(std.testing.io, &baseline_bytes);
    var witness = Witness{ .io = std.testing.io, .store = &store, .issuer_sha256 = issuer, .state = baseline };

    const stale = try State.init(issuer).begin(19, false);
    const stale_bytes = stale.encode();
    const stale_request = makePacket("WP01", 1, &stale_bytes);
    try std.testing.expectError(error.ProposalNotReconciled, witness.commitPacket(&stale_request));
    try std.testing.expectEqual(@as(u64, 1), witness.next_sequence);

    const first = try State.init(issuer).accept(.{
        .number = 7,
        .this_update = 100,
        .next_update = 200,
        .tbs_sha256 = sha256("snapshot one"),
    });
    var first_witness = Witness{ .io = std.testing.io, .store = &store, .issuer_sha256 = issuer, .state = first };
    const conflict = try State.init(issuer).accept(.{
        .number = 7,
        .this_update = 100,
        .next_update = 200,
        .tbs_sha256 = sha256("snapshot two"),
    });
    const conflict_bytes = conflict.encode();
    const conflict_request = makePacket("WP01", 1, &conflict_bytes);
    try std.testing.expectError(error.CrlNumberConflict, first_witness.commitPacket(&conflict_request));

    var stored: [record_len]u8 = undefined;
    try store.read(std.testing.io, &stored);
    try std.testing.expectEqualSlices(u8, &baseline_bytes, &stored);
    try std.testing.expectEqual(@as(u160, 20), witness.state.minimum);
}

test "client exchanges initial commit and finish packets with exact records" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    const posix = std.posix;
    const Context = struct {
        fd: i32,
        issuer: [32]u8,
        good: bool = false,

        fn run(self: *@This()) void {
            var channel = custody.Channel.init(self.fd) catch return;
            defer channel.close();
            const initial = State.init(self.issuer).encode();
            const greeting = makePacket("WH01", 0, &initial);
            channel.send(&greeting, boundedSendDeadline()) catch return;

            var input: [packet_len]u8 = undefined;
            const commit_packet = channel.receive(&input, boundedSendDeadline()) catch return;
            if (commit_packet.len != packet_len or !std.mem.eql(u8, commit_packet[0..4], "WP01") or packetSequence(commit_packet) != 1) return;
            var committed: [record_len]u8 = undefined;
            @memcpy(&committed, commit_packet[header_len..]);
            const commit_ack = makePacket("WA01", 1, &committed);
            channel.send(&commit_ack, boundedSendDeadline()) catch return;

            const finish_packet = channel.receive(&input, boundedSendDeadline()) catch return;
            if (finish_packet.len != packet_len or !std.mem.eql(u8, finish_packet[0..4], "WF01") or packetSequence(finish_packet) != 2 or
                !std.mem.eql(u8, finish_packet[header_len..], &committed)) return;
            const finish_ack = makePacket("WD01", 2, &committed);
            channel.send(&finish_ack, boundedSendDeadline()) catch return;
            self.good = true;
        }
    };

    var fds: [2]i32 = undefined;
    if (posix.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.SEQPACKET | posix.SOCK.CLOEXEC, 0, &fds)) != .SUCCESS)
        return error.TestSetupFailed;
    var client_channel = try custody.Channel.init(fds[0]);
    defer client_channel.close();
    const issuer = sha256("client wire issuer");
    var context = Context{ .fd = fds[1], .issuer = issuer };
    const peer = try std.Thread.spawn(.{}, Context.run, .{&context});
    var joined = false;
    defer if (!joined) peer.join();

    var client = try Client.init(&client_channel, issuer, boundedSendDeadline());
    const initial = client.initial();
    try std.testing.expectEqualSlices(u8, &State.init(issuer).encode(), &initial);
    const proposal = try State.init(issuer).begin(23, false);
    const proposal_bytes = proposal.encode();
    try client.commit(&proposal_bytes, boundedSendDeadline());
    try client.finish(boundedSendDeadline());
    peer.join();
    joined = true;
    try std.testing.expect(context.good);
    try std.testing.expect(client.finished);
}

test "client poisons after a commit acknowledgement deadline" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    const posix = std.posix;
    var fds: [2]i32 = undefined;
    if (posix.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.SEQPACKET | posix.SOCK.CLOEXEC, 0, &fds)) != .SUCCESS)
        return error.TestSetupFailed;
    var client_channel = try custody.Channel.init(fds[0]);
    defer client_channel.close();
    var peer_channel = try custody.Channel.init(fds[1]);
    defer peer_channel.close();

    const issuer = sha256("client timeout issuer");
    const initial = State.init(issuer).encode();
    const greeting = makePacket("WH01", 0, &initial);
    try peer_channel.send(&greeting, boundedSendDeadline());
    var client = try Client.init(&client_channel, issuer, boundedSendDeadline());
    const proposed = try State.init(issuer).begin(3, false);
    const proposed_bytes = proposed.encode();
    try std.testing.expectError(error.DeadlineExpired, client.commit(&proposed_bytes, custody.nowMs() +| 20));
    try std.testing.expect(client.poisoned);
    try std.testing.expectError(error.ClientPoisoned, client.finish(boundedSendDeadline()));
}
