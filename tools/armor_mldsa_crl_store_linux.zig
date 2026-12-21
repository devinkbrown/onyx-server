// SPDX-License-Identifier: AGPL-3.0-or-later
//! Linux-only private storage for fixed Armor trust-state records.
//! The record format is owned by the caller; this module only guards bytes.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;

pub const record_name = "issuer-crl-state";
pub const ct_log_list_record_name = "ct-log-list-state";

pub const Record = enum { issuer_crl, ct_log_list };

fn recordName(record: Record) [:0]const u8 {
    return switch (record) {
        .issuer_crl => record_name,
        .ct_log_list => ct_log_list_record_name,
    };
}

const Fd = linux.fd_t;
const metadata_mask: linux.STATX = .{
    .TYPE = true,
    .MODE = true,
    .NLINK = true,
    .UID = true,
    .GID = true,
    .MTIME = true,
    .CTIME = true,
    .INO = true,
    .SIZE = true,
};

fn closeFd(fd: Fd) void {
    if (fd >= 0) _ = linux.close(fd);
}

fn zPath(path: []const u8) [std.posix.PATH_MAX]u8 {
    var result: [std.posix.PATH_MAX]u8 = undefined;
    @memcpy(result[0..path.len], path);
    result[path.len] = 0;
    return result;
}

fn openAt(dir_fd: Fd, path: []const u8, flags: linux.O, mode: u32) error{
    InvalidPath,
    PathMissing,
    InsecureDirectory,
    StorageUnavailable,
}!Fd {
    if (path.len == 0 or path.len >= std.posix.PATH_MAX or std.mem.indexOfScalar(u8, path, 0) != null)
        return error.InvalidPath;
    const z_path = zPath(path);
    while (true) {
        const result = linux.openat(dir_fd, z_path[0..path.len :0], flags, mode);
        switch (linux.errno(result)) {
            .SUCCESS => return @intCast(result),
            .INTR => continue,
            .NOENT => return error.PathMissing,
            .LOOP, .NOTDIR => return error.InsecureDirectory,
            else => return error.StorageUnavailable,
        }
    }
}

fn statFd(fd: Fd) error{StorageUnavailable}!linux.Statx {
    var info: linux.Statx = std.mem.zeroes(linux.Statx);
    while (true) switch (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, metadata_mask, &info))) {
        .SUCCESS => break,
        .INTR => continue,
        else => return error.StorageUnavailable,
    };
    if (!info.mask.TYPE or !info.mask.MODE or !info.mask.NLINK or !info.mask.UID or
        !info.mask.GID or !info.mask.MTIME or !info.mask.CTIME or !info.mask.INO or !info.mask.SIZE)
        return error.StorageUnavailable;
    return info;
}

fn trustedParent(info: linux.Statx, uid: u32) bool {
    if (info.mode & std.posix.S.IFMT != std.posix.S.IFDIR) return false;
    if (info.uid != 0 and info.uid != uid) return false;
    if (info.mode & 0o022 == 0) return true;
    return info.uid == 0 and info.mode & 0o1000 != 0;
}

fn requireTrustedParent(fd: Fd, uid: u32) !void {
    if (!trustedParent(try statFd(fd), uid)) return error.InsecureDirectory;
}

fn requirePrivateDirectory(fd: Fd, uid: u32) !void {
    const info = try statFd(fd);
    if (info.mode & std.posix.S.IFMT != std.posix.S.IFDIR or info.uid != uid or info.mode & 0o7777 != 0o700)
        return error.InsecureDirectory;
}

fn nextComponent(parts: *std.mem.TokenIterator(u8, .scalar)) error{InvalidPath}!?[]const u8 {
    while (parts.next()) |component| {
        if (std.mem.eql(u8, component, "..")) return error.InvalidPath;
        if (!std.mem.eql(u8, component, ".")) return component;
    }
    return null;
}

fn openPrivateDirectory(path: []const u8) !Fd {
    if (comptime builtin.os.tag != .linux) return error.Unsupported;
    if (path.len == 0 or path.len >= std.posix.PATH_MAX or std.mem.indexOfScalar(u8, path, 0) != null)
        return error.InvalidPath;

    const absolute = std.fs.path.isAbsolute(path);
    var current = try openAt(linux.AT.FDCWD, if (absolute) "/" else ".", .{
        .ACCMODE = .RDONLY,
        .DIRECTORY = true,
        .CLOEXEC = true,
        .NOFOLLOW = true,
    }, 0);
    errdefer closeFd(current);

    const uid = linux.geteuid();
    try requireTrustedParent(current, uid);
    var parts = std.mem.tokenizeScalar(u8, path, '/');
    var component = try nextComponent(&parts);
    while (component) |name| {
        const following = try nextComponent(&parts);
        const next_fd = try openAt(current, name, .{
            .ACCMODE = .RDONLY,
            .DIRECTORY = true,
            .CLOEXEC = true,
            .NOFOLLOW = true,
        }, 0);
        if (following == null) {
            requirePrivateDirectory(next_fd, uid) catch |err| {
                closeFd(next_fd);
                return err;
            };
        } else {
            requireTrustedParent(next_fd, uid) catch |err| {
                closeFd(next_fd);
                return err;
            };
        }
        closeFd(current);
        current = next_fd;
        component = following;
    }
    try requirePrivateDirectory(current, uid);
    return current;
}

fn lockDirectory(fd: Fd) error{ DirectoryBusy, StorageUnavailable }!void {
    while (true) switch (linux.errno(linux.flock(fd, std.posix.LOCK.EX | std.posix.LOCK.NB))) {
        .SUCCESS => return,
        .INTR => continue,
        .AGAIN => return error.DirectoryBusy,
        else => return error.StorageUnavailable,
    };
}

fn recordExists(fd: Fd, record: Record) error{StorageUnavailable}!bool {
    var info: linux.Statx = std.mem.zeroes(linux.Statx);
    while (true) switch (linux.errno(linux.statx(fd, recordName(record), linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true }, &info))) {
        .SUCCESS => return true,
        .INTR => continue,
        .NOENT => return false,
        else => return error.StorageUnavailable,
    };
}

fn privateRecord(info: linux.Statx, uid: u32) bool {
    return info.mode & std.posix.S.IFMT == std.posix.S.IFREG and
        info.uid == uid and info.mode & 0o7777 == 0o600 and info.nlink == 1 and info.size > 0;
}

fn sameRecord(a: linux.Statx, b: linux.Statx) bool {
    return a.dev_major == b.dev_major and a.dev_minor == b.dev_minor and a.ino == b.ino and
        a.size == b.size and a.uid == b.uid and a.gid == b.gid and a.mode == b.mode and a.nlink == b.nlink and
        a.mtime.sec == b.mtime.sec and a.mtime.nsec == b.mtime.nsec and
        a.ctime.sec == b.ctime.sec and a.ctime.nsec == b.ctime.nsec;
}

fn openRecord(dir_fd: Fd, record: Record) error{ RecordMissing, InsecureRecord, StorageUnavailable }!Fd {
    while (true) {
        const result = linux.openat(dir_fd, recordName(record), .{
            .ACCMODE = .RDONLY,
            .CLOEXEC = true,
            .NOFOLLOW = true,
            .NONBLOCK = true,
        }, 0);
        switch (linux.errno(result)) {
            .SUCCESS => return @intCast(result),
            .INTR => continue,
            .NOENT => return error.RecordMissing,
            .LOOP, .NOTDIR => return error.InsecureRecord,
            else => return error.StorageUnavailable,
        }
    }
}

fn validateRecordFd(fd: Fd) error{ InsecureRecord, StorageUnavailable }!linux.Statx {
    const info = try statFd(fd);
    if (!privateRecord(info, linux.geteuid())) return error.InsecureRecord;
    return info;
}

fn syncDirectory(fd: Fd) error{DirectorySyncFailed}!void {
    while (true) switch (linux.errno(linux.fsync(fd))) {
        .SUCCESS => return,
        .INTR => continue,
        else => return error.DirectorySyncFailed,
    };
}

pub const Store = struct {
    directory_fd: Fd,
    bootstrap_pending: bool,
    record: Record,
    poisoned: bool = false,

    /// `bootstrap` requires the state record to be absent. Open never creates a
    /// directory or record; callers provision the private directory first.
    pub fn open(io: std.Io, dir_path: []const u8, bootstrap: bool) !Store {
        return openFor(io, dir_path, bootstrap, .issuer_crl);
    }

    /// Opens one of the fixed private record names in an already provisioned
    /// directory. All record kinds share the directory's process lock.
    pub fn openFor(io: std.Io, dir_path: []const u8, bootstrap: bool, record: Record) !Store {
        _ = io;
        if (comptime builtin.os.tag != .linux) return error.Unsupported;
        const directory_fd = try openPrivateDirectory(dir_path);
        errdefer closeFd(directory_fd);
        try lockDirectory(directory_fd);
        try requirePrivateDirectory(directory_fd, linux.geteuid());

        if (bootstrap) {
            if (try recordExists(directory_fd, record)) return error.RecordExists;
        } else {
            const record_fd = try openRecord(directory_fd, record);
            defer closeFd(record_fd);
            _ = try validateRecordFd(record_fd);
        }

        return .{ .directory_fd = directory_fd, .bootstrap_pending = bootstrap, .record = record };
    }

    pub fn close(self: *Store, io: std.Io) void {
        _ = io;
        closeFd(self.directory_fd);
        self.* = undefined;
    }

    /// Reads exactly the caller-provided state size. This method never creates
    /// a missing record and rejects a short or oversized record.
    pub fn read(self: *Store, io: std.Io, buf: []u8) !void {
        _ = io;
        if (comptime builtin.os.tag != .linux) return error.Unsupported;
        if (self.poisoned) return error.StoreFailed;
        try requirePrivateDirectory(self.directory_fd, linux.geteuid());
        const fd = try openRecord(self.directory_fd, self.record);
        defer closeFd(fd);
        const before = try validateRecordFd(fd);
        if (before.size != buf.len) return error.WrongRecordSize;

        var offset: usize = 0;
        while (offset < buf.len) {
            const count = linux.pread(fd, buf[offset..].ptr, buf.len - offset, @intCast(offset));
            switch (linux.errno(count)) {
                .SUCCESS => {
                    if (count == 0) return error.RecordChanged;
                    offset += count;
                },
                .INTR => continue,
                else => return error.ReadFailed,
            }
        }

        const after = try validateRecordFd(fd);
        if (!sameRecord(before, after)) return error.RecordChanged;
    }

    /// Publishes a complete record through a same-directory atomic file. The
    /// first bootstrap publication is create-only; later calls replace.
    pub fn persist(self: *Store, io: std.Io, bytes: []const u8) !void {
        if (comptime builtin.os.tag != .linux) return error.Unsupported;
        if (self.poisoned) return error.StoreFailed;
        if (bytes.len == 0) return error.InvalidRecordSize;
        try requirePrivateDirectory(self.directory_fd, linux.geteuid());
        if (!self.bootstrap_pending) {
            const fd = try openRecord(self.directory_fd, self.record);
            defer closeFd(fd);
            _ = try validateRecordFd(fd);
        }

        // Any error after writer setup may leave publication state uncertain;
        // close and reopen the store before trying another write.
        self.poisoned = true;
        const dir: std.Io.Dir = .{ .handle = self.directory_fd };
        var atomic = dir.createFileAtomic(io, recordName(self.record), .{
            .replace = !self.bootstrap_pending,
            .permissions = .fromMode(0o600),
        }) catch return error.WriteFailed;
        defer atomic.deinit(io);

        atomic.file.setPermissions(io, .fromMode(0o600)) catch return error.FilePermissionFailed;
        atomic.file.writeStreamingAll(io, bytes) catch return error.WriteFailed;
        atomic.file.sync(io) catch return error.FileSyncFailed;
        if (self.bootstrap_pending) {
            atomic.link(io) catch return error.PublishFailed;
        } else {
            atomic.replace(io) catch return error.PublishFailed;
        }
        try requirePrivateDirectory(self.directory_fd, linux.geteuid());
        try syncDirectory(self.directory_fd);

        self.bootstrap_pending = false;
        self.poisoned = false;
    }
};

test "bootstrap publishes without replacement and later replacement is atomic" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try temporary.dir.createDir(std.testing.io, "store", .fromMode(0o700));
    const allocator = std.testing.allocator;
    const root = try temporary.dir.realPathFileAlloc(std.testing.io, "store", allocator);
    defer allocator.free(root);

    var replacement: [11]u8 = undefined;
    {
        var store = try Store.open(std.testing.io, root, true);
        defer store.close(std.testing.io);
        try std.testing.expectError(error.DirectoryBusy, Store.open(std.testing.io, root, true));
        var missing: [5]u8 = undefined;
        try std.testing.expectError(error.RecordMissing, store.read(std.testing.io, &missing));

        try store.persist(std.testing.io, "first");
        var first: [5]u8 = undefined;
        try store.read(std.testing.io, &first);
        try std.testing.expectEqualStrings("first", &first);

        var directory = try temporary.dir.openDir(std.testing.io, "store", .{ .iterate = true });
        defer directory.close(std.testing.io);
        const file = try directory.openFile(std.testing.io, record_name, .{});
        defer file.close(std.testing.io);
        if (linux.errno(linux.fchmod(file.handle, 0o644)) != .SUCCESS) return error.TestSetupFailed;
        try std.testing.expectError(error.InsecureRecord, store.persist(std.testing.io, "rejected"));
        if (linux.errno(linux.fchmod(file.handle, 0o600)) != .SUCCESS) return error.TestSetupFailed;

        try store.persist(std.testing.io, "replacement");
        try store.read(std.testing.io, &replacement);
        try std.testing.expectEqualStrings("replacement", &replacement);
        try std.testing.expectError(error.WrongRecordSize, store.read(std.testing.io, &first));
    }
    var reopened = try Store.open(std.testing.io, root, false);
    defer reopened.close(std.testing.io);
    try reopened.read(std.testing.io, &replacement);
    try std.testing.expectEqualStrings("replacement", &replacement);
}

test "normal open rejects missing and insecure record metadata" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try temporary.dir.createDir(std.testing.io, "store", .fromMode(0o700));
    const allocator = std.testing.allocator;
    const root = try temporary.dir.realPathFileAlloc(std.testing.io, "store", allocator);
    defer allocator.free(root);

    try std.testing.expectError(error.RecordMissing, Store.open(std.testing.io, root, false));
    {
        var store = try Store.open(std.testing.io, root, true);
        defer store.close(std.testing.io);
        try store.persist(std.testing.io, "state");
    }
    var directory = try temporary.dir.openDir(std.testing.io, "store", .{ .iterate = true });
    defer directory.close(std.testing.io);
    const file = try directory.openFile(std.testing.io, record_name, .{});
    defer file.close(std.testing.io);
    if (linux.errno(linux.fchmod(file.handle, 0o644)) != .SUCCESS) return error.TestSetupFailed;
    try std.testing.expectError(error.InsecureRecord, Store.open(std.testing.io, root, false));
}

test "bootstrap publication cannot replace an entry created after open" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try temporary.dir.createDir(std.testing.io, "store", .fromMode(0o700));
    const allocator = std.testing.allocator;
    const root = try temporary.dir.realPathFileAlloc(std.testing.io, "store", allocator);
    defer allocator.free(root);

    var store = try Store.open(std.testing.io, root, true);
    defer store.close(std.testing.io);
    var directory = try temporary.dir.openDir(std.testing.io, "store", .{ .iterate = true });
    defer directory.close(std.testing.io);
    var existing = try directory.createFile(std.testing.io, record_name, .{
        .exclusive = true,
        .permissions = .fromMode(0o600),
    });
    defer existing.close(std.testing.io);
    try existing.writeStreamingAll(std.testing.io, "external");

    try std.testing.expectError(error.PublishFailed, store.persist(std.testing.io, "new"));
    try std.testing.expectError(error.StoreFailed, store.persist(std.testing.io, "retry"));
}

test "path walk rejects parent traversal and symlink directories" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try temporary.dir.createDir(std.testing.io, "store", .fromMode(0o700));
    const allocator = std.testing.allocator;
    const root = try temporary.dir.realPathFileAlloc(std.testing.io, ".", allocator);
    defer allocator.free(root);
    const link_path = try std.fs.path.join(allocator, &.{ root, "linked" });
    defer allocator.free(link_path);
    if (linux.errno(linux.symlinkat("store", temporary.dir.handle, "linked")) != .SUCCESS)
        return error.TestSetupFailed;

    try std.testing.expectError(error.InvalidPath, Store.open(std.testing.io, "../escape", true));
    try std.testing.expectError(error.InsecureDirectory, Store.open(std.testing.io, link_path, true));
}

test "private directory permissions and record symlinks are rejected" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try temporary.dir.createDir(std.testing.io, "store", .fromMode(0o700));
    const allocator = std.testing.allocator;
    const root = try temporary.dir.realPathFileAlloc(std.testing.io, "store", allocator);
    defer allocator.free(root);

    var directory = try temporary.dir.openDir(std.testing.io, "store", .{ .iterate = true });
    defer directory.close(std.testing.io);
    if (linux.errno(linux.fchmod(directory.handle, 0o755)) != .SUCCESS) return error.TestSetupFailed;
    try std.testing.expectError(error.InsecureDirectory, Store.open(std.testing.io, root, true));
    if (linux.errno(linux.fchmod(directory.handle, 0o700)) != .SUCCESS) return error.TestSetupFailed;

    if (linux.errno(linux.symlinkat("absent", directory.handle, record_name)) != .SUCCESS)
        return error.TestSetupFailed;
    try std.testing.expectError(error.InsecureRecord, Store.open(std.testing.io, root, false));
    try std.testing.expectError(error.RecordExists, Store.open(std.testing.io, root, true));
}

test "relative private paths are walked from cwd without following symlinks" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try temporary.dir.createDir(std.testing.io, "store", .fromMode(0o700));
    const relative = try std.fmt.allocPrint(std.testing.allocator, ".zig-cache/tmp/{s}/store", .{temporary.sub_path});
    defer std.testing.allocator.free(relative);

    var store = try Store.open(std.testing.io, relative, true);
    defer store.close(std.testing.io);
    try store.persist(std.testing.io, "relative");
}

test "issuer and CT records keep independent filenames without bootstrap fallback" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try temporary.dir.createDir(std.testing.io, "store", .fromMode(0o700));
    const allocator = std.testing.allocator;
    const root = try temporary.dir.realPathFileAlloc(std.testing.io, "store", allocator);
    defer allocator.free(root);

    {
        var issuer = try Store.open(std.testing.io, root, true);
        defer issuer.close(std.testing.io);
        try issuer.persist(std.testing.io, "issuer state");
    }
    try std.testing.expectError(error.RecordMissing, Store.openFor(std.testing.io, root, false, .ct_log_list));

    {
        var ct = try Store.openFor(std.testing.io, root, true, .ct_log_list);
        defer ct.close(std.testing.io);
        try ct.persist(std.testing.io, "ct state");
    }

    {
        var issuer = try Store.open(std.testing.io, root, false);
        defer issuer.close(std.testing.io);
        var bytes: [12]u8 = undefined;
        try issuer.read(std.testing.io, &bytes);
        try std.testing.expectEqualStrings("issuer state", &bytes);
    }
    {
        var ct = try Store.openFor(std.testing.io, root, false, .ct_log_list);
        defer ct.close(std.testing.io);
        var bytes: [8]u8 = undefined;
        try ct.read(std.testing.io, &bytes);
        try std.testing.expectEqualStrings("ct state", &bytes);
    }

    var directory = try temporary.dir.openDir(std.testing.io, "store", .{ .iterate = true });
    defer directory.close(std.testing.io);
    const issuer_file = try directory.openFile(std.testing.io, record_name, .{});
    defer issuer_file.close(std.testing.io);
    const ct_file = try directory.openFile(std.testing.io, ct_log_list_record_name, .{});
    defer ct_file.close(std.testing.io);
}

test "issuer and CT record stores contend on the same private directory" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try temporary.dir.createDir(std.testing.io, "store", .fromMode(0o700));
    const allocator = std.testing.allocator;
    const root = try temporary.dir.realPathFileAlloc(std.testing.io, "store", allocator);
    defer allocator.free(root);

    var issuer = try Store.open(std.testing.io, root, true);
    defer issuer.close(std.testing.io);
    try std.testing.expectError(error.DirectoryBusy, Store.openFor(std.testing.io, root, true, .ct_log_list));
}
