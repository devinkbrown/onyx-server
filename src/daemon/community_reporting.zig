// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Opt-in private community report custody. Each Linux node owns its local
//! queue. No payload is copied to mesh, chat, history, or notification paths.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

pub const max_note_bytes = 240;
const max_queue_entries = 2048;
const page_size = 24;
const record_capacity = 512;
const receipt_bytes = 32;
const pending_suffix = ".report";
const resolved_suffix = ".resolved";

pub const Config = struct {
    directory: ?[]const u8 = null,
    recipient: ?[]const u8 = null,
    reviewer_account: ?[]const u8 = null,

    pub fn valid(self: Config) bool {
        if (self.directory == null and self.recipient == null and self.reviewer_account == null)
            return true;
        const dir = self.directory orelse return false;
        const recipient = self.recipient orelse return false;
        const reviewer = self.reviewer_account orelse return false;
        return builtin.os.tag == .linux and dir.len > 1 and dir.len <= 4095 and
            std.fs.path.isAbsolute(dir) and std.mem.indexOfScalar(u8, dir, 0) == null and
            recipient.len > 0 and recipient.len <= 80 and cleanText(recipient) and
            std.mem.eql(u8, recipient, std.mem.trim(u8, recipient, " ")) and validAccount(reviewer);
    }

    pub fn enabled(self: Config) bool {
        return self.directory != null and self.valid();
    }

    pub fn canReview(self: Config, account: []const u8) bool {
        return std.ascii.eqlIgnoreCase(self.reviewer_account orelse return false, account);
    }

    pub fn recipientContext(self: Config) [32]u8 {
        var hash = std.crypto.hash.sha2.Sha256.init(.{});
        hash.update(self.directory.?);
        hash.update("\x00");
        hash.update(self.recipient.?);
        hash.update("\x00");
        hash.update(self.reviewer_account.?);
        var digest: [32]u8 = undefined;
        hash.final(&digest);
        return digest;
    }
};

/// The World gate serializes this short process-local window. Charge all
/// attempts, including retries, before the first queue I/O.
pub const Admission = struct {
    const window_ms = 60_000;
    const per_account = 3;
    const Slot = struct { account: [32]u8, at_ms: i64 };
    slots: [12]?Slot = @splat(null),

    pub fn admit(self: *Admission, account: []const u8, now_ms: i64) bool {
        var hash = std.crypto.hash.sha2.Sha256.init(.{});
        for (account) |byte| hash.update(&.{std.ascii.toLower(byte)});
        var key: [32]u8 = undefined;
        hash.final(&key);
        var free: ?usize = null;
        var same: usize = 0;
        for (self.slots, 0..) |maybe, index| {
            if (maybe) |slot| {
                if (now_ms -| slot.at_ms < window_ms) {
                    if (std.mem.eql(u8, &slot.account, &key)) same += 1;
                    continue;
                }
            }
            if (free == null) free = index;
        }
        if (same >= per_account) return false;
        const index = free orelse return false;
        self.slots[index] = .{ .account = key, .at_ms = now_ms };
        return true;
    }
};

pub const Reason = enum {
    harassment,
    spam,
    impersonation,
    other,
};

fn cleanText(text: []const u8) bool {
    var view = std.unicode.Utf8View.init(text) catch return false;
    var iter = view.iterator();
    while (iter.nextCodepoint()) |cp| {
        if (cp < 0x20 or (cp >= 0x7f and cp <= 0x9f) or cp == 0x2028 or cp == 0x2029) return false;
    }
    return true;
}

fn validAccount(account: []const u8) bool {
    if (account.len == 0 or account.len > 64) return false;
    for (account) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '_' and byte != '-' and byte != '.') return false;
    }
    return true;
}

fn validNick(nick: []const u8) bool {
    if (nick.len == 0 or nick.len > 64 or !cleanText(nick)) return false;
    return std.mem.indexOfAny(u8, nick, " ,:*?!@#&") == null;
}

pub fn validId(value: []const u8) bool {
    if (value.len != receipt_bytes) return false;
    for (value) |byte| {
        if (!std.ascii.isDigit(byte) and !(byte >= 'a' and byte <= 'f')) return false;
    }
    return true;
}

pub const Record = struct {
    reporter: []const u8,
    target: []const u8,
    reason: Reason,
    note: []const u8,

    fn valid(self: Record) bool {
        return validAccount(self.reporter) and validNick(self.target) and
            self.note.len <= max_note_bytes and cleanText(self.note);
    }

    fn encode(self: Record, out: *[record_capacity]u8) ![]const u8 {
        if (!self.valid()) return error.InvalidReport;
        return std.fmt.bufPrint(out, "onyx-report/1\n{s}\n{s}\n{s}\n{s}", .{
            self.reporter, self.target, @tagName(self.reason), self.note,
        });
    }

    fn decode(bytes: []const u8) !Record {
        var lines = std.mem.splitScalar(u8, bytes, '\n');
        if (!std.mem.eql(u8, lines.next() orelse return error.InvalidStoredReport, "onyx-report/1"))
            return error.InvalidStoredReport;
        const result: Record = .{
            .reporter = lines.next() orelse return error.InvalidStoredReport,
            .target = lines.next() orelse return error.InvalidStoredReport,
            .reason = std.meta.stringToEnum(Reason, lines.next() orelse return error.InvalidStoredReport) orelse return error.InvalidStoredReport,
            .note = lines.next() orelse return error.InvalidStoredReport,
        };
        if (lines.next() != null or !result.valid()) return error.InvalidStoredReport;
        return result;
    }
};

const Id = [receipt_bytes]u8;
const Name = struct {
    bytes: [receipt_bytes + resolved_suffix.len]u8 = undefined,
    len: usize = 0,

    fn init(id: []const u8, suffix: []const u8) Name {
        var name: Name = .{};
        name.len = id.len + suffix.len;
        @memcpy(name.bytes[0..id.len], id);
        @memcpy(name.bytes[id.len..name.len], suffix);
        return name;
    }

    fn slice(self: *const Name) []const u8 {
        return self.bytes[0..self.len];
    }
};

fn receiptFor(account: []const u8, request: []const u8) Id {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("onyx-report/1\x00");
    for (account) |byte| hash.update(&.{std.ascii.toLower(byte)});
    hash.update("\x00");
    hash.update(request);
    var digest: [32]u8 = undefined;
    hash.final(&digest);
    return std.fmt.bytesToHex(digest[0..16].*, .lower);
}

fn statPrivate(handle: Io.File.Handle, kind: u16, mode: u16) !void {
    if (comptime builtin.os.tag != .linux) return error.Unsupported;
    const linux = std.os.linux;
    var info: linux.Statx = std.mem.zeroes(linux.Statx);
    while (true) switch (linux.errno(linux.statx(handle, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .MODE = true, .UID = true }, &info))) {
        .SUCCESS => break,
        .INTR => continue,
        else => return error.StorageUnavailable,
    };
    if (!info.mask.TYPE or !info.mask.MODE or !info.mask.UID or
        info.mode & std.posix.S.IFMT != kind or info.mode & 0o7777 != mode or info.uid != linux.geteuid())
        return error.InsecureStorage;
}

/// A separate nonblocking flock for each command spans inspection, update
/// and directory fsync. Closing the directory releases it on every exit.
pub const Queue = struct {
    directory: Io.Dir,
    io: Io,

    pub fn open(io: Io, config: Config) !Queue {
        if (comptime builtin.os.tag != .linux) return error.Unsupported;
        if (!config.enabled()) return error.Disabled;
        const dir = try Io.Dir.openDirAbsolute(io, config.directory.?, .{ .iterate = true, .follow_symlinks = false });
        errdefer dir.close(io);
        try statPrivate(dir.handle, std.posix.S.IFDIR, 0o700);
        const linux = std.os.linux;
        while (true) switch (linux.errno(linux.flock(dir.handle, std.posix.LOCK.EX | std.posix.LOCK.NB))) {
            .SUCCESS => break,
            .INTR => continue,
            .AGAIN => return error.QueueBusy,
            else => return error.StorageUnavailable,
        };
        return .{ .directory = dir, .io = io };
    }

    pub fn deinit(self: Queue) void {
        self.directory.close(self.io);
    }

    fn syncDirectory(self: Queue) !void {
        if (comptime builtin.os.tag != .linux) return error.Unsupported;
        const linux = std.os.linux;
        while (true) switch (linux.errno(linux.fsync(self.directory.handle))) {
            .SUCCESS => return,
            .INTR => continue,
            else => return error.StorageUnavailable,
        };
    }

    const Stored = struct {
        bytes: [record_capacity]u8 = undefined,
        len: usize = 0,
        resolved: bool,

        pub fn record(self: *const Stored) !Record {
            return Record.decode(self.bytes[0..self.len]);
        }
    };

    fn readName(self: Queue, name: Name, resolved: bool) !?Stored {
        if (comptime builtin.os.tag != .linux) return error.Unsupported;
        const linux = std.os.linux;
        var path: [name.bytes.len + 1]u8 = undefined;
        @memcpy(path[0..name.len], name.slice());
        path[name.len] = 0;
        const file: Io.File = while (true) {
            // Nonblocking open prevents a misprovisioned FIFO from
            // stalling a reactor before the inode type can be verified.
            const fd = linux.openat(self.directory.handle, path[0..name.len :0], .{
                .ACCMODE = .RDONLY,
                .CLOEXEC = true,
                .NOFOLLOW = true,
                .NONBLOCK = true,
            }, 0);
            switch (linux.errno(fd)) {
                .SUCCESS => break .{ .handle = @intCast(fd), .flags = .{ .nonblocking = true } },
                .INTR => continue,
                .NOENT => return null,
                .LOOP => return error.SymLinkLoop,
                else => return error.StorageUnavailable,
            }
        };
        defer file.close(self.io);
        try statPrivate(file.handle, std.posix.S.IFREG, 0o600);
        var stored: Stored = .{ .resolved = resolved };
        stored.len = try file.readPositionalAll(self.io, &stored.bytes, 0);
        if (stored.len == stored.bytes.len) return error.InvalidStoredReport;
        _ = try stored.record();
        return stored;
    }

    pub fn read(self: Queue, receipt: []const u8) !?Stored {
        if (!validId(receipt)) return error.InvalidReceipt;
        const pending = try self.readName(.init(receipt, pending_suffix), false);
        const resolved = try self.readName(.init(receipt, resolved_suffix), true);
        if (pending != null and resolved != null) return error.InvalidStoredReport;
        return pending orelse resolved;
    }

    pub fn submit(self: Queue, request: []const u8, report: Record) !Id {
        if (!validId(request)) return error.InvalidReport;
        var buffer: [record_capacity]u8 = undefined;
        defer std.crypto.secureZero(u8, &buffer);
        const bytes = try report.encode(&buffer);
        const id = receiptFor(report.reporter, request);
        if (try self.read(&id)) |stored_value| {
            var stored = stored_value;
            defer std.crypto.secureZero(u8, &stored.bytes);
            if (!std.mem.eql(u8, bytes, stored.bytes[0..stored.len])) return error.RequestConflict;
            // A retry can follow a prior directory sync failure.
            try self.syncDirectory();
            return id;
        }

        // This directory is dedicated to the queue. Bound traversal and fail
        // closed before adding more files, including failed-write artifacts.
        var iter = self.directory.iterate();
        var count: usize = 0;
        while (try iter.next(self.io) != null) {
            count += 1;
            if (count >= max_queue_entries) return error.QueueFull;
        }

        const name = Name.init(&id, pending_suffix);
        var atomic = try self.directory.createFileAtomic(self.io, name.slice(), .{ .permissions = private_file_permissions });
        defer atomic.deinit(self.io);
        // A service umask may remove owner permissions. Be explicit about
        // the exact private mode we require when reopening the final inode.
        // Windows has no POSIX modes; the queue directory's ACL already
        // restricts access to the owner.
        if (comptime builtin.os.tag != .windows) {
            try atomic.file.setPermissions(self.io, private_file_permissions);
        }
        try atomic.file.writeStreamingAll(self.io, bytes);
        try atomic.file.sync(self.io);
        try atomic.link(self.io);
        try self.syncDirectory();
        return id;
    }

    pub const Page = struct {
        ids: [page_size]Id = undefined,
        len: usize = 0,
        more: bool = false,
    };

    pub fn list(self: Queue, after: ?[]const u8) !Page {
        if (after) |cursor| if (!validId(cursor)) return error.InvalidReceipt;
        var page: Page = .{};
        var iter = self.directory.iterate();
        var count: usize = 0;
        while (try iter.next(self.io)) |entry| {
            count += 1;
            if (count > max_queue_entries) return error.QueueFull;
            if (entry.kind != .file or entry.name.len != receipt_bytes + pending_suffix.len or !std.mem.endsWith(u8, entry.name, pending_suffix)) continue;
            const id = entry.name[0..receipt_bytes];
            if (!validId(id)) continue;
            if (after) |cursor| if (std.mem.order(u8, id, cursor) != .gt) continue;
            var index: usize = 0;
            while (index < page.len and std.mem.order(u8, &page.ids[index], id) == .lt) index += 1;
            if (page.len == page.ids.len) {
                page.more = true;
                if (index == page.len) continue;
            } else {
                page.len += 1;
            }
            std.mem.copyBackwards(Id, page.ids[index + 1 .. page.len], page.ids[index .. page.len - 1]);
            page.ids[index] = id[0..receipt_bytes].*;
        }
        return page;
    }

    pub fn resolve(self: Queue, receipt: []const u8) !bool {
        var stored = (try self.read(receipt)) orelse return false;
        defer std.crypto.secureZero(u8, &stored.bytes);
        if (!stored.resolved) {
            const source = Name.init(receipt, pending_suffix);
            const dest = Name.init(receipt, resolved_suffix);
            try self.directory.renamePreserve(source.slice(), self.directory, dest.slice(), self.io);
        }
        try self.syncDirectory();
        return true;
    }
};

const private_file_permissions: std.Io.File.Permissions = if (builtin.os.tag == .windows)
    .default_file
else
    .fromMode(0o600);

test "community reporting queue verifies file custody, persistence, retries and resolution" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const testing = std.testing;
    const io = testing.io;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.setPermissions(io, .fromMode(0o700));
    const path = try tmp.dir.realPathFileAlloc(io, ".", testing.allocator);
    defer testing.allocator.free(path);
    const config: Config = .{ .directory = path, .recipient = "Room care team", .reviewer_account = "Reviewer" };
    try testing.expect(config.canReview("reviewer"));
    try testing.expect(!config.canReview("reporter"));

    const reporter: Record = .{
        .reporter = "reporter",
        .target = "Nick",
        .reason = .harassment,
        .note = "My selected note",
    };
    const request = "1234567890abcdef1234567890abcdef";
    const receipt = create: {
        const queue = try Queue.open(io, config);
        defer queue.deinit();
        try testing.expectError(error.QueueBusy, Queue.open(io, config));
        const id = try queue.submit(request, reporter);
        const same = try queue.submit(request, reporter);
        try testing.expectEqual(id, same);
        var changed = reporter;
        changed.note = "Different note";
        try testing.expectError(error.RequestConflict, queue.submit(request, changed));
        changed.note = "line\nforged";
        try testing.expectError(error.InvalidReport, queue.submit("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", changed));
        try testing.expect(validId(&id));
        break :create id;
    };

    const reopened = try Queue.open(io, config);
    defer reopened.deinit();
    const page = try reopened.list(null);
    try testing.expectEqual(@as(usize, 1), page.len);
    try testing.expectEqual(receipt, page.ids[0]);
    var stored = (try reopened.read(&receipt)).?;
    defer std.crypto.secureZero(u8, &stored.bytes);
    try testing.expectEqualStrings(reporter.note, (try stored.record()).note);
    try testing.expect(!stored.resolved);
    try testing.expect(try reopened.resolve(&receipt));
    try testing.expect(try reopened.resolve(&receipt));
    try testing.expectEqual(@as(usize, 0), (try reopened.list(null)).len);
    try testing.expectEqual(receipt, try reopened.submit(request, reporter));
    try testing.expect((try reopened.read(&receipt)).?.resolved);

    const relative: Config = .{ .directory = "untrusted", .recipient = "Room care team", .reviewer_account = "reviewer" };
    try testing.expectError(error.Disabled, Queue.open(io, relative));
}

test "community reporting queue refuses world-readable storage and symlinked records" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const testing = std.testing;
    const io = testing.io;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const path = try tmp.dir.realPathFileAlloc(io, ".", testing.allocator);
    defer testing.allocator.free(path);
    const config: Config = .{ .directory = path, .recipient = "Room care team", .reviewer_account = "reviewer" };

    try tmp.dir.setPermissions(io, .fromMode(0o755));
    try testing.expectError(error.InsecureStorage, Queue.open(io, config));
    try tmp.dir.setPermissions(io, .fromMode(0o700));
    const queue = try Queue.open(io, config);
    defer queue.deinit();
    const id = receiptFor("reporter", "1234567890abcdef1234567890abcdef");
    const name = Name.init(&id, pending_suffix);
    try tmp.dir.symLink(io, "unrelated", name.slice(), .{});
    try testing.expectError(error.SymLinkLoop, queue.read(&id));
}

test "community reporting admission bounds shared and account queue writes" {
    const testing = std.testing;
    var admission: Admission = .{};
    for (0..3) |_| try testing.expect(admission.admit("alice", 5));
    try testing.expect(!admission.admit("Alice", 10));
    for ([_][]const u8{ "bob", "chris", "drew" }) |account| {
        for (0..3) |_| try testing.expect(admission.admit(account, 20));
    }
    try testing.expect(!admission.admit("new-account", 25));
    try testing.expect(admission.admit("alice", 60_006));
}
