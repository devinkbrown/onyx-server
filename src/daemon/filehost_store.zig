// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Upload tickets and on-disk blob storage for the Comic Chat art file host.
//!
//! Two independent owners, both safe to share between the reactor thread and
//! the `filehost_http` listener thread:
//!
//! * `TicketStore` — short-lived, single-use upload capabilities. The reactor
//!   mints a ticket for a logged-in account and a fixed art kind (`.avb`
//!   character or `.bgb` backdrop). Only SHA-256(ticket) is retained. The HTTP
//!   thread presents the ticket text; `consume` hashes it, scans every slot with
//!   a constant-time digest comparison, and removes a matching entry whatever
//!   the outcome (wrong kind or expired tickets are burned, never retried).
//!   Bounded table; expired entries are reclaimed first; full ⇒ refuse.
//!   Tickets are deliberately NOT carried across Helix: a successor starts with
//!   an empty table and a client simply mints again (fail-closed).
//!
//! * `BlobDir` — content-addressed-by-random-id storage. Every stored name is
//!   `<32 lowercase hex>.<avb|bgb>` where the id is 128 random bits; no request
//!   or account string ever reaches a path. Writes go to `<name>.part` (0600,
//!   exclusive) → fsync → rename → fsync dir. The owning account is recorded in
//!   a sidecar `<id>.owner` (same atomic pattern, written before the blob is
//!   published). Per-account and global byte usage live in memory and are
//!   rebuilt at `open` by scanning the directory: blob sizes from `stat`, owner
//!   from the sidecar. Torn `.part` files and owner sidecars without a blob are
//!   removed at open. This keeps the on-disk format trivially self-describing
//!   with no index file that could disagree with the blobs.

const std = @import("std");
const builtin = @import("builtin");
const platform = @import("../substrate/platform.zig");

const Sha256 = std.crypto.hash.sha2.Sha256;

// ---------------------------------------------------------------------------
// Kinds
// ---------------------------------------------------------------------------

pub const Kind = enum(u8) {
    /// Comic Chat character art.
    avb = 0,
    /// Comic Chat backdrop art.
    bgb = 1,

    pub fn ext(self: Kind) []const u8 {
        return switch (self) {
            .avb => "avb",
            .bgb => "bgb",
        };
    }

    /// Exact lowercase match only.
    pub fn parse(text: []const u8) ?Kind {
        if (std.mem.eql(u8, text, "avb")) return .avb;
        if (std.mem.eql(u8, text, "bgb")) return .bgb;
        return null;
    }
};

// ---------------------------------------------------------------------------
// Tickets
// ---------------------------------------------------------------------------

pub const ticket_bytes: usize = 32;
pub const ticket_hex_len: usize = ticket_bytes * 2;
pub const TicketText = [ticket_hex_len]u8;
pub const max_account_len: usize = 64;
pub const max_tickets: usize = 1024;
/// Live tickets one account may hold; minting beyond evicts its oldest.
pub const max_tickets_per_account: usize = 8;
pub const default_ticket_ttl_secs: u32 = 120;

pub const MintError = error{ AccountInvalid, Full };

pub const ConsumeResult = enum { ok, invalid, expired, wrong_kind };

/// Account bound to a consumed ticket (copied out under the lock).
pub const Grant = struct {
    account_buf: [max_account_len]u8 = undefined,
    account_len: usize = 0,
    kind: Kind = .avb,

    pub fn account(self: *const Grant) []const u8 {
        return self.account_buf[0..self.account_len];
    }
};

const TicketSlot = struct {
    used: bool = false,
    hash: [Sha256.digest_length]u8 = @splat(0),
    kind: Kind = .avb,
    expires_ms: i64 = 0,
    account_buf: [max_account_len]u8 = @splat(0),
    account_len: u8 = 0,

    fn account(self: *const TicketSlot) []const u8 {
        return self.account_buf[0..self.account_len];
    }
};

/// Account names are opaque to the file host but must be printable,
/// non-space ASCII so the owner sidecar stays a single unambiguous line.
pub fn validAccount(account: []const u8) bool {
    if (account.len == 0 or account.len > max_account_len) return false;
    for (account) |b| if (b <= 0x20 or b >= 0x7f) return false;
    return true;
}

pub const TicketStore = struct {
    mutex: std.atomic.Mutex = .unlocked,
    ttl_ms: i64 = @as(i64, default_ticket_ttl_secs) * 1000,
    slots: [max_tickets]TicketSlot = @splat(.{}),

    pub fn init(ttl_secs: u32) TicketStore {
        return .{ .ttl_ms = @as(i64, @max(ttl_secs, 1)) * 1000 };
    }

    /// Mint a ticket from 32 caller-supplied CSPRNG bytes. Returns the 64-char
    /// lowercase hex ticket; only its SHA-256 is retained. `now_ms` must come
    /// from `platform.monotonicMillis()` (see `mintNow`).
    pub fn mint(self: *TicketStore, account: []const u8, kind: Kind, now_ms: i64, random: [ticket_bytes]u8) MintError!TicketText {
        if (!validAccount(account)) return error.AccountInvalid;
        const text = std.fmt.bytesToHex(random, .lower);
        var digest: [Sha256.digest_length]u8 = undefined;
        Sha256.hash(&text, &digest, .{});

        lockSpin(&self.mutex);
        defer self.mutex.unlock();

        // Reclaim expired entries first; count this account's live tickets.
        var free_idx: ?usize = null;
        var live_for_account: usize = 0;
        var oldest_for_account: ?usize = null;
        for (&self.slots, 0..) |*slot, i| {
            if (slot.used and slot.expires_ms <= now_ms) slot.* = .{};
            if (!slot.used) {
                if (free_idx == null) free_idx = i;
                continue;
            }
            if (std.mem.eql(u8, slot.account(), account)) {
                live_for_account += 1;
                if (oldest_for_account == null or slot.expires_ms < self.slots[oldest_for_account.?].expires_ms)
                    oldest_for_account = i;
            }
        }
        const idx = if (live_for_account >= max_tickets_per_account)
            oldest_for_account.?
        else
            free_idx orelse return error.Full;

        var slot: TicketSlot = .{
            .used = true,
            .hash = digest,
            .kind = kind,
            .expires_ms = now_ms +| self.ttl_ms,
            .account_len = @intCast(account.len),
        };
        @memcpy(slot.account_buf[0..account.len], account);
        self.slots[idx] = slot;
        return text;
    }

    /// Mint with fresh randomness from `io` and the shared monotonic clock.
    pub fn mintNow(self: *TicketStore, io: std.Io, account: []const u8, kind: Kind) MintError!TicketText {
        var random: [ticket_bytes]u8 = undefined;
        io.random(&random);
        defer std.crypto.secureZero(u8, &random);
        return self.mint(account, kind, platform.monotonicMillis(), random);
    }

    /// Verify and consume a presented ticket. Any matching entry is removed,
    /// including on `expired` and `wrong_kind` (single use, fail-closed). The
    /// digest comparison runs against every slot without early exit.
    pub fn consume(self: *TicketStore, presented: []const u8, kind: Kind, now_ms: i64, out: *Grant) ConsumeResult {
        var digest: [Sha256.digest_length]u8 = undefined;
        Sha256.hash(presented, &digest, .{});

        lockSpin(&self.mutex);
        defer self.mutex.unlock();

        var found: usize = max_tickets;
        for (&self.slots, 0..) |*slot, i| {
            const eq = std.crypto.timing_safe.eql([Sha256.digest_length]u8, slot.hash, digest);
            const hit = @intFromBool(eq) & @intFromBool(slot.used);
            // Branch-free selection of the (unique) matching index.
            const mask = @as(usize, 0) -% @as(usize, hit);
            found = (found & ~mask) | (i & mask);
        }
        if (found == max_tickets) return .invalid;
        const slot = self.slots[found];
        self.slots[found] = .{};
        if (slot.expires_ms <= now_ms) return .expired;
        if (slot.kind != kind) return .wrong_kind;
        out.* = .{ .account_len = slot.account_len, .kind = slot.kind };
        @memcpy(out.account_buf[0..slot.account_len], slot.account());
        return .ok;
    }

    pub fn consumeNow(self: *TicketStore, presented: []const u8, kind: Kind, out: *Grant) ConsumeResult {
        return self.consume(presented, kind, platform.monotonicMillis(), out);
    }

    /// Live (unexpired) ticket count.
    pub fn pending(self: *TicketStore, now_ms: i64) usize {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        var n: usize = 0;
        for (&self.slots) |*slot| {
            if (slot.used and slot.expires_ms > now_ms) n += 1;
        }
        return n;
    }
};

fn lockSpin(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) std.Thread.yield() catch {};
}

// ---------------------------------------------------------------------------
// Content validation
// ---------------------------------------------------------------------------

pub const min_blob_bytes: usize = 16;

pub const ContentError = error{ TooSmall, Rejected };

/// Refuse content that a browser, OS shell, or archive tool could treat as an
/// active document or executable. The real `.avb`/`.bgb` signatures are not
/// enforced (no authoritative format reference); safety instead rests on this
/// denylist plus attachment/nosniff/CSP-sandbox serving.
pub fn validateContent(kind: Kind, bytes: []const u8) ContentError!void {
    _ = kind;
    if (bytes.len < min_blob_bytes) return error.TooSmall;
    const raw_deny = [_][]const u8{
        "%PDF",         "%!PS",             "PK\x03\x04",       "PK\x05\x06", "PK\x07\x08",
        "MZ",           "\x7fELF",          "#!",               "{\\rtf",     "\xca\xfe\xba\xbe",
        "\xfe\xed\xfa", "\xcf\xfa\xed\xfe", "\xce\xfa\xed\xfe", "\x00asm",
    };
    for (raw_deny) |sig| if (std.mem.startsWith(u8, bytes, sig)) return error.Rejected;

    // Markup sniffing: skip any BOM and leading whitespace, then refuse `<`
    // (covers HTML, SVG, XML, `<script`). UTF-16 BOMs also check `<\0`/`\0<`.
    var rest = bytes;
    var utf16: enum { none, le, be } = .none;
    if (std.mem.startsWith(u8, rest, "\xef\xbb\xbf")) {
        rest = rest[3..];
    } else if (std.mem.startsWith(u8, rest, "\xff\xfe")) {
        rest = rest[2..];
        utf16 = .le;
    } else if (std.mem.startsWith(u8, rest, "\xfe\xff")) {
        rest = rest[2..];
        utf16 = .be;
    }
    switch (utf16) {
        .none => {
            var i: usize = 0;
            while (i < rest.len and isSpace(rest[i])) : (i += 1) {}
            if (i < rest.len and rest[i] == '<') return error.Rejected;
            if (i < rest.len and std.mem.startsWith(u8, rest[i..], "#!")) return error.Rejected;
        },
        .le, .be => {
            var i: usize = 0;
            while (i + 1 < rest.len) : (i += 2) {
                const c, const z = if (utf16 == .le) .{ rest[i], rest[i + 1] } else .{ rest[i + 1], rest[i] };
                if (z != 0) break;
                if (isSpace(c)) continue;
                if (c == '<') return error.Rejected;
                break;
            }
        },
    }
}

fn isSpace(b: u8) bool {
    return b == ' ' or b == '\t' or b == '\r' or b == '\n' or b == 0x0b or b == 0x0c;
}

// ---------------------------------------------------------------------------
// Blob names
// ---------------------------------------------------------------------------

pub const id_bytes: usize = 16;
pub const id_hex_len: usize = id_bytes * 2;
/// `<32hex>.<ext>`
pub const name_len: usize = id_hex_len + 4;
pub const Name = [name_len]u8;

pub const ParsedName = struct { id: [id_hex_len]u8, kind: Kind };

/// Strictly parse `<32 lowercase hex>.<avb|bgb>`. Anything else (slashes,
/// dots, uppercase, other extensions) is refused, so a served path can never
/// name a sidecar, a part file, or anything outside the directory.
pub fn parseName(text: []const u8) ?ParsedName {
    if (text.len != name_len) return null;
    if (text[id_hex_len] != '.') return null;
    for (text[0..id_hex_len]) |b| if (!isLowerHex(b)) return null;
    const kind = Kind.parse(text[id_hex_len + 1 ..]) orelse return null;
    return .{ .id = text[0..id_hex_len].*, .kind = kind };
}

fn isLowerHex(b: u8) bool {
    return (b >= '0' and b <= '9') or (b >= 'a' and b <= 'f');
}

fn makeName(id: [id_hex_len]u8, kind: Kind) Name {
    var out: Name = undefined;
    @memcpy(out[0..id_hex_len], &id);
    out[id_hex_len] = '.';
    @memcpy(out[id_hex_len + 1 ..], kind.ext());
    return out;
}

fn ownerName(id: [id_hex_len]u8) [id_hex_len + 6]u8 {
    var out: [id_hex_len + 6]u8 = undefined;
    @memcpy(out[0..id_hex_len], &id);
    @memcpy(out[id_hex_len..], ".owner");
    return out;
}

// ---------------------------------------------------------------------------
// BlobDir
// ---------------------------------------------------------------------------

pub const default_account_quota_bytes: u64 = 8 * 1024 * 1024;
pub const default_total_quota_bytes: u64 = 1024 * 1024 * 1024;

pub const Limits = struct {
    account_quota_bytes: u64 = default_account_quota_bytes,
    total_quota_bytes: u64 = default_total_quota_bytes,
};

pub const StoreError = ContentError || error{
    AccountInvalid,
    AccountQuota,
    TotalQuota,
    IdCollision,
    OutOfMemory,
    StorageFailed,
};

const file_permissions: std.Io.File.Permissions = if (std.posix.mode_t == u0 or builtin.os.tag == .windows)
    .default_file
else
    .fromMode(0o600);
const dir_permissions: std.Io.File.Permissions = if (std.posix.mode_t == u0 or builtin.os.tag == .windows)
    .default_dir
else
    .fromMode(0o700);

pub const BlobDir = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    dir: std.Io.Dir,
    limits: Limits,
    mutex: std.atomic.Mutex = .unlocked,
    total_bytes: u64 = 0,
    /// account (owned key) → bytes stored.
    usage: std.StringHashMapUnmanaged(u64) = .empty,

    /// Open (creating 0700 if absent) the directory at `path`. A pre-existing
    /// directory with broader permissions is refused, never chmodded.
    pub fn openPath(allocator: std.mem.Allocator, io: std.Io, path: []const u8, limits: Limits) !BlobDir {
        const trimmed = std.mem.trimEnd(u8, path, "/");
        if (trimmed.len == 0) return error.InvalidName;
        const parent_path = std.fs.path.dirname(trimmed);
        const base = std.fs.path.basename(trimmed);
        if (parent_path) |pp| {
            var parent = try std.Io.Dir.cwd().openDir(io, pp, .{});
            defer parent.close(io);
            return openIn(allocator, io, parent, base, limits);
        }
        return openIn(allocator, io, std.Io.Dir.cwd(), base, limits);
    }

    /// Open (creating 0700) `name` under `parent` and rebuild usage.
    pub fn openIn(allocator: std.mem.Allocator, io: std.Io, parent: std.Io.Dir, name: []const u8, limits: Limits) !BlobDir {
        if (name.len == 0 or std.mem.indexOfAny(u8, name, "/\\") != null or
            std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.InvalidName;
        parent.createDir(io, name, dir_permissions) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return err,
        };
        const dir = try parent.openDir(io, name, .{ .iterate = true });
        errdefer dir.close(io);
        try requirePrivateDir(io, dir);
        var self: BlobDir = .{ .allocator = allocator, .io = io, .dir = dir, .limits = limits };
        errdefer self.freeUsage();
        try self.rescan();
        return self;
    }

    pub fn deinit(self: *BlobDir) void {
        self.freeUsage();
        self.dir.close(self.io);
        self.* = undefined;
    }

    fn freeUsage(self: *BlobDir) void {
        var it = self.usage.keyIterator();
        while (it.next()) |k| self.allocator.free(k.*);
        self.usage.deinit(self.allocator);
        self.usage = .empty;
    }

    pub fn totalBytes(self: *BlobDir) u64 {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        return self.total_bytes;
    }

    pub fn accountBytes(self: *BlobDir, account: []const u8) u64 {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        return self.usage.get(account) orelse 0;
    }

    fn rescan(self: *BlobDir) !void {
        var doomed: std.ArrayList([]u8) = .empty;
        defer {
            for (doomed.items) |n| self.allocator.free(n);
            doomed.deinit(self.allocator);
        }
        var owners: std.ArrayList([id_hex_len]u8) = .empty;
        defer owners.deinit(self.allocator);

        var it = self.dir.iterate();
        while (try it.next(self.io)) |entry| {
            if (entry.kind != .file) continue;
            const n = entry.name;
            if (std.mem.endsWith(u8, n, ".part") and n.len > id_hex_len and allHex(n[0..id_hex_len])) {
                try doomed.append(self.allocator, try self.allocator.dupe(u8, n));
                continue;
            }
            if (n.len == id_hex_len + 6 and std.mem.endsWith(u8, n, ".owner") and allHex(n[0..id_hex_len])) {
                try owners.append(self.allocator, n[0..id_hex_len].*);
                continue;
            }
            const parsed = parseName(n) orelse continue;
            const st = try self.dir.statFile(self.io, n, .{});
            try self.credit(self.readOwner(parsed.id), st.size);
        }
        // Owner sidecars whose blob never got published are torn writes.
        for (owners.items) |id| {
            if (self.blobExists(id)) continue;
            const on = ownerName(id);
            try doomed.append(self.allocator, try self.allocator.dupe(u8, &on));
        }
        for (doomed.items) |n| self.dir.deleteFile(self.io, n) catch {};
    }

    fn blobExists(self: *BlobDir, id: [id_hex_len]u8) bool {
        inline for (.{ Kind.avb, Kind.bgb }) |k| {
            const nm = makeName(id, k);
            if (self.dir.statFile(self.io, &nm, .{})) |_| return true else |_| {}
        }
        return false;
    }

    /// Owner account from the sidecar, or "" when absent/invalid (the bytes
    /// still count toward the global total).
    fn readOwner(self: *BlobDir, id: [id_hex_len]u8) OwnerBuf {
        var out: OwnerBuf = .{};
        const on = ownerName(id);
        var file = self.dir.openFile(self.io, &on, .{ .mode = .read_only }) catch return out;
        defer file.close(self.io);
        var buf: [max_account_len + 2]u8 = undefined;
        const n = file.readPositionalAll(self.io, &buf, 0) catch return out;
        const line = std.mem.trimEnd(u8, buf[0..n], "\n");
        if (!validAccount(line)) return out;
        @memcpy(out.buf[0..line.len], line);
        out.len = line.len;
        return out;
    }

    const OwnerBuf = struct {
        buf: [max_account_len]u8 = undefined,
        len: usize = 0,
    };

    fn credit(self: *BlobDir, owner: OwnerBuf, size: u64) !void {
        // Allocate first so an OOM leaves both counters untouched.
        if (owner.len == 0) {
            self.total_bytes +|= size;
            return;
        }
        const acct = owner.buf[0..owner.len];
        const gop = try self.usage.getOrPut(self.allocator, acct);
        if (!gop.found_existing) {
            gop.key_ptr.* = self.allocator.dupe(u8, acct) catch |e| {
                self.usage.removeByPtr(gop.key_ptr);
                return e;
            };
            gop.value_ptr.* = 0;
        }
        gop.value_ptr.* +|= size;
        self.total_bytes +|= size;
    }

    /// Reserve quota for `size` bytes for `account` (under the lock).
    fn reserve(self: *BlobDir, account: []const u8, size: u64) StoreError!void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const used = self.usage.get(account) orelse 0;
        if (used +| size > self.limits.account_quota_bytes) return error.AccountQuota;
        if (self.total_bytes +| size > self.limits.total_quota_bytes) return error.TotalQuota;
        var owner: OwnerBuf = .{ .len = account.len };
        @memcpy(owner.buf[0..account.len], account);
        try self.credit(owner, size);
    }

    fn release(self: *BlobDir, account: []const u8, size: u64) void {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        self.total_bytes -|= size;
        if (self.usage.getPtr(account)) |v| v.* -|= size;
    }

    /// Validate, account, and durably publish `bytes`. `random_id` must be 16
    /// CSPRNG bytes. Returns the public name `<32hex>.<ext>`.
    pub fn store(self: *BlobDir, account: []const u8, kind: Kind, bytes: []const u8, random_id: [id_bytes]u8) StoreError!Name {
        if (!validAccount(account)) return error.AccountInvalid;
        try validateContent(kind, bytes);
        try self.reserve(account, bytes.len);
        errdefer self.release(account, bytes.len);

        const id = std.fmt.bytesToHex(random_id, .lower);
        const name = makeName(id, kind);
        var part_buf: [name_len + 5]u8 = undefined;
        const part = std.fmt.bufPrint(&part_buf, "{s}.part", .{&name}) catch unreachable;
        const owner = ownerName(id);
        var owner_part_buf: [owner.len + 5]u8 = undefined;
        const owner_part = std.fmt.bufPrint(&owner_part_buf, "{s}.part", .{&owner}) catch unreachable;

        if (self.blobExists(id)) return error.IdCollision;
        if (self.dir.statFile(self.io, &owner, .{})) |_| return error.IdCollision else |_| {}

        writeSynced(self.io, self.dir, part, bytes) catch return error.StorageFailed;
        errdefer self.dir.deleteFile(self.io, part) catch {};
        var line: [max_account_len + 1]u8 = undefined;
        @memcpy(line[0..account.len], account);
        line[account.len] = '\n';
        writeSynced(self.io, self.dir, owner_part, line[0 .. account.len + 1]) catch {
            self.dir.deleteFile(self.io, owner_part) catch {};
            return error.StorageFailed;
        };
        self.dir.rename(owner_part, self.dir, &owner, self.io) catch {
            self.dir.deleteFile(self.io, owner_part) catch {};
            return error.StorageFailed;
        };
        errdefer self.dir.deleteFile(self.io, &owner) catch {};
        self.dir.rename(part, self.dir, &name, self.io) catch return error.StorageFailed;
        // Published. A failed directory sync leaves a durable-enough file the
        // next open will account; do not unwind a visible blob.
        syncDir(self.io, self.dir) catch {};
        return name;
    }

    pub fn storeNow(self: *BlobDir, account: []const u8, kind: Kind, bytes: []const u8) StoreError!Name {
        var random: [id_bytes]u8 = undefined;
        self.io.random(&random);
        return self.store(account, kind, bytes, random);
    }

    pub const Opened = struct { file: std.Io.File, size: u64 };

    /// Open a published blob by its public name for reading. Names failing
    /// `parseName` are `error.FileNotFound`.
    pub fn openBlob(self: *BlobDir, name: []const u8) !Opened {
        _ = parseName(name) orelse return error.FileNotFound;
        const file = try self.dir.openFile(self.io, name, .{ .mode = .read_only });
        errdefer file.close(self.io);
        const st = try file.stat(self.io);
        if (st.kind != .file) return error.FileNotFound;
        return .{ .file = file, .size = st.size };
    }
};

fn allHex(s: []const u8) bool {
    for (s) |b| if (!isLowerHex(b)) return false;
    return true;
}

fn writeSynced(io: std.Io, dir: std.Io.Dir, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, name, .{ .exclusive = true, .permissions = file_permissions });
    defer file.close(io);
    try file.writeStreamingAll(io, bytes);
    try file.sync(io);
}

fn requirePrivateDir(io: std.Io, dir: std.Io.Dir) !void {
    if (comptime builtin.os.tag == .windows or std.posix.mode_t == u0) return;
    var as_file = try dir.openFile(io, ".", .{ .mode = .read_only, .allow_directory = true });
    defer as_file.close(io);
    const stat = try as_file.stat(io);
    if (stat.kind != .directory) return error.UnprotectedDirectory;
    if (stat.permissions.toMode() & 0o7777 != 0o700) return error.UnprotectedDirectory;
}

fn syncDir(io: std.Io, dir: std.Io.Dir) !void {
    if (comptime builtin.os.tag == .windows) return;
    var as_file = try dir.openFile(io, ".", .{ .mode = .read_only, .allow_directory = true });
    defer as_file.close(io);
    try as_file.sync(io);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

fn rnd(seed: u8) [ticket_bytes]u8 {
    var r: [ticket_bytes]u8 = undefined;
    for (&r, 0..) |*b, i| b.* = seed +% @as(u8, @intCast(i));
    return r;
}

test "filehost ticket mint then consume once binds account and kind" {
    var store = TicketStore.init(120);
    const t = try store.mint("alice", .avb, 1000, rnd(1));
    try testing.expectEqual(@as(usize, 1), store.pending(1000));
    var g: Grant = .{};
    try testing.expectEqual(ConsumeResult.ok, store.consume(&t, .avb, 2000, &g));
    try testing.expectEqualStrings("alice", g.account());
    try testing.expectEqual(Kind.avb, g.kind);
    // Single use.
    try testing.expectEqual(ConsumeResult.invalid, store.consume(&t, .avb, 2000, &g));
    try testing.expectEqual(@as(usize, 0), store.pending(2000));
}

test "filehost ticket expiry, kind mismatch, and bad tickets fail closed" {
    var store = TicketStore.init(120);
    var g: Grant = .{};
    const t1 = try store.mint("bob", .bgb, 0, rnd(2));
    try testing.expectEqual(ConsumeResult.expired, store.consume(&t1, .bgb, 120_000, &g));
    try testing.expectEqual(ConsumeResult.invalid, store.consume(&t1, .bgb, 0, &g));

    const t2 = try store.mint("bob", .bgb, 0, rnd(3));
    try testing.expectEqual(ConsumeResult.wrong_kind, store.consume(&t2, .avb, 1, &g));
    // Burned on mismatch.
    try testing.expectEqual(ConsumeResult.invalid, store.consume(&t2, .bgb, 1, &g));

    try testing.expectEqual(ConsumeResult.invalid, store.consume("", .avb, 1, &g));
    var wrong = try store.mint("bob", .avb, 0, rnd(4));
    wrong[0] ^= 1;
    try testing.expectEqual(ConsumeResult.invalid, store.consume(&wrong, .avb, 1, &g));
    try testing.expectError(error.AccountInvalid, store.mint("", .avb, 0, rnd(5)));
    try testing.expectError(error.AccountInvalid, store.mint("a b", .avb, 0, rnd(5)));
}

test "filehost ticket table is bounded and reclaims expired first" {
    var store = TicketStore.init(1);
    var name_buf: [16]u8 = undefined;
    var i: usize = 0;
    while (i < max_tickets) : (i += 1) {
        const acct = try std.fmt.bufPrint(&name_buf, "u{d}", .{i});
        var r = rnd(0);
        std.mem.writeInt(u64, r[0..8], i, .little);
        _ = try store.mint(acct, .avb, 0, r);
    }
    try testing.expectError(error.Full, store.mint("late", .avb, 10, rnd(9)));
    // After expiry the table is reusable.
    _ = try store.mint("late", .avb, 1000, rnd(9));
    try testing.expectEqual(@as(usize, 1), store.pending(1000));
}

test "filehost ticket per-account cap evicts the oldest" {
    var store = TicketStore.init(120);
    var tickets: [max_tickets_per_account + 1]TicketText = undefined;
    for (&tickets, 0..) |*t, i| t.* = try store.mint("carol", .avb, @intCast(i), rnd(@intCast(i * 7)));
    try testing.expectEqual(max_tickets_per_account, store.pending(0));
    var g: Grant = .{};
    try testing.expectEqual(ConsumeResult.invalid, store.consume(&tickets[0], .avb, 50, &g));
    try testing.expectEqual(ConsumeResult.ok, store.consume(&tickets[max_tickets_per_account], .avb, 50, &g));
}

test "filehost content denylist rejects active formats" {
    const ok = "AVB\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c";
    try validateContent(.avb, ok);
    try testing.expectError(error.TooSmall, validateContent(.avb, "short"));
    const bad = [_][]const u8{
        "<html><body>xxxxxxxxxxxxxxx",
        "   \n<svg xmlns='x'>xxxxxxxxx",
        "<?xml version='1.0'?>xxxxxxx",
        "%PDF-1.7 xxxxxxxxxxxxxxxxxxxx",
        "PK\x03\x04xxxxxxxxxxxxxxxxxxxx",
        "MZ\x90\x00xxxxxxxxxxxxxxxxxxxx",
        "\x7fELF\x02\x01xxxxxxxxxxxxxxxx",
        "#!/bin/sh\nxxxxxxxxxxxxxxxxxxx",
        "\xef\xbb\xbf<script>xxxxxxxxxxxx",
        "\xff\xfe<\x00h\x00t\x00m\x00l\x00>\x00xxxxx",
        "\xfe\xff\x00 \x00<\x00s\x00v\x00g\x00xxxx",
    };
    for (bad) |b| try testing.expectError(error.Rejected, validateContent(.bgb, b));
}

test "filehost name parsing refuses traversal and sidecars" {
    try testing.expect(parseName("0123456789abcdef0123456789abcdef.avb") != null);
    try testing.expect(parseName("0123456789abcdef0123456789abcdef.bgb") != null);
    const bad = [_][]const u8{
        "../../../../../../etc/passwd.avb",
        "0123456789ABCDEF0123456789abcdef.avb",
        "0123456789abcdef0123456789abcdef.owner",
        "0123456789abcdef0123456789abcdef.avb.part",
        "0123456789abcdef0123456789abcde/.avb",
        "0123456789abcdef0123456789abcdef.png",
        "",
    };
    for (bad) |b| try testing.expect(parseName(b) == null);
}

fn testBody(comptime n: usize, fill: u8) [n]u8 {
    var b: [n]u8 = @splat(fill);
    b[0] = 0x81;
    return b;
}

test "filehost blob store round-trips, accounts quota, and rebuilds on reopen" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;
    const body = testBody(64, 'a');
    var id: [id_bytes]u8 = @splat(0x11);
    var name: Name = undefined;
    {
        var blobs = try BlobDir.openIn(testing.allocator, io, tmp.dir, "art", .{ .account_quota_bytes = 100, .total_quota_bytes = 150 });
        defer blobs.deinit();
        name = try blobs.store("alice", .avb, &body, id);
        try testing.expect(parseName(&name) != null);
        try testing.expect(std.mem.endsWith(u8, &name, ".avb"));
        try testing.expectEqual(@as(u64, 64), blobs.accountBytes("alice"));

        var opened = try blobs.openBlob(&name);
        defer opened.file.close(io);
        try testing.expectEqual(@as(u64, 64), opened.size);
        var got: [64]u8 = undefined;
        _ = try opened.file.readPositionalAll(io, &got, 0);
        try testing.expectEqualSlices(u8, &body, &got);

        id[0] = 0x22;
        try testing.expectError(error.AccountQuota, blobs.store("alice", .avb, &body, id));
        _ = try blobs.store("bob", .bgb, &body, id);
        id[0] = 0x33;
        try testing.expectError(error.TotalQuota, blobs.store("carol", .bgb, &body, id));
        try testing.expectEqual(@as(u64, 128), blobs.totalBytes());
        // Collision on an existing id is refused (and its reservation released).
        try testing.expectError(error.IdCollision, blobs.store("dave", .avb, body[0..16], @splat(0x11)));
        try testing.expectEqual(@as(u64, 0), blobs.accountBytes("dave"));
        try testing.expectEqual(@as(u64, 128), blobs.totalBytes());
        try testing.expectError(error.Rejected, blobs.store("dave", .avb, "<html>xxxxxxxxxxxxxxxxxxxxxx", @splat(0x44)));
        try testing.expectError(error.FileNotFound, blobs.openBlob("../art"));
        const owner = ownerName(std.fmt.bytesToHex(@as([id_bytes]u8, @splat(0x11)), .lower));
        try testing.expectError(error.FileNotFound, blobs.openBlob(&owner));
    }
    // Torn writes are swept and usage is rebuilt from sidecars.
    var art = try tmp.dir.openDir(io, "art", .{});
    {
        const f = try art.createFile(io, "ffffffffffffffffffffffffffffffff.avb.part", .{});
        f.close(io);
        const o = try art.createFile(io, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee.owner", .{});
        o.close(io);
    }
    art.close(io);
    var blobs = try BlobDir.openIn(testing.allocator, io, tmp.dir, "art", .{});
    defer blobs.deinit();
    try testing.expectEqual(@as(u64, 128), blobs.totalBytes());
    try testing.expectEqual(@as(u64, 64), blobs.accountBytes("alice"));
    try testing.expectEqual(@as(u64, 64), blobs.accountBytes("bob"));
    try testing.expectError(error.FileNotFound, blobs.dir.statFile(io, "ffffffffffffffffffffffffffffffff.avb.part", .{}));
    try testing.expectError(error.FileNotFound, blobs.dir.statFile(io, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee.owner", .{}));
}

test "filehost blob dir refuses a world-readable existing directory" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(testing.io, "open", .fromMode(0o700));
    const public_dir = try tmp.dir.openDir(testing.io, "open", .{ .iterate = true });
    defer public_dir.close(testing.io);
    // Create the insecure mode explicitly because mkdir applies the process umask.
    try public_dir.setPermissions(testing.io, .fromMode(0o755));
    try testing.expectError(error.UnprotectedDirectory, BlobDir.openIn(testing.allocator, testing.io, tmp.dir, "open", .{}));
    try testing.expectError(error.InvalidName, BlobDir.openIn(testing.allocator, testing.io, tmp.dir, "..", .{}));
}
