// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Threaded plaintext HTTP listener hosting Microsoft Comic Chat custom art.
//!
//! Modeled on `webhook_http.zig`: one loopback-by-default HTTP/1.1 accept loop
//! on its own thread, one request per connection, finite per-request deadline,
//! and a pause/resume lifecycle that retains the bound listener for Helix.
//! TLS is out of scope — front it with a reverse proxy that terminates HTTPS
//! and buffers request bodies (so the loopback transfer is fast and the
//! single-connection accept loop is never pinned by a slow uploader).
//!
//! Routes:
//!   POST /upload?kind=avb|bgb   `Authorization: Bearer <64-hex ticket>`,
//!                               raw body (Content-Type ignored)
//!        → 201 `<public_url_base>/f/<32hex>.<ext>\n`
//!   GET|HEAD /f/<32hex>.(avb|bgb)  public, served as an opaque attachment
//!   anything else → 404 / 405.
//!
//! The ticket is checked (and consumed) from the request head before any body
//! byte is read, so unauthenticated clients can never make the server buffer a
//! body. The body buffer is heap-allocated at exactly the declared length,
//! which is bounded by the configured `max_body` (hard ceiling 4 MiB).
//!
//! The listener never touches reactor state: it shares only the mutex-guarded
//! `filehost_store.TicketStore` and `filehost_store.BlobDir`.
//!
//! POSIX only. On Windows `init` returns `error.Unsupported`.

const std = @import("std");
const builtin = @import("builtin");
const store = @import("filehost_store.zig");
const metrics_http = @import("metrics_http.zig");
const platform = @import("../substrate/platform.zig");
const os_runtime = @import("os_runtime.zig");

const sys = std.posix.system;
const posix = std.posix;
pub const Socket = posix.fd_t;
const invalid_socket: Socket = -1;

pub const default_max_body: usize = 512 * 1024;
pub const max_body_hard: usize = 4 * 1024 * 1024;
pub const max_header: usize = 8 * 1024;
pub const max_public_url_base: usize = 256;
pub const default_port: u16 = 9150;
pub const default_listen_backlog: u31 = 16;
pub const default_accept_poll_ms: u32 = 250;
pub const default_conn_read_timeout_sec: u32 = 10;
pub const loopback_addr: u32 = 0x7f00_0001;

pub const ListenerError = error{
    Unsupported,
    SocketUnavailable,
    BindFailed,
    ListenFailed,
    AddrLookupFailed,
    TimeoutSetupFailed,
    InvalidConfig,
};

/// Plain-old-data listener tunables (comparable with `std.meta.eql`).
pub const Config = struct {
    bind_addr: u32 = loopback_addr,
    listen_backlog: u31 = default_listen_backlog,
    accept_poll_ms: u32 = default_accept_poll_ms,
    conn_read_timeout_sec: u32 = default_conn_read_timeout_sec,
    max_body: usize = default_max_body,
};

pub const Execution = enum(u8) { unstarted = 0, paused = 1 };

/// Helix carry for the retained listener. Tickets are intentionally not
/// carried (single-use, short-lived: clients re-mint); blobs live on disk.
pub const Snapshot = struct {
    listener: metrics_http.ListenerObservation,
    config: Config,
    execution: Execution,

    pub fn validate(self: *const Snapshot, config: Config) !void {
        if (!std.meta.eql(self.config, normalizedConfig(config))) return error.ConfigMismatch;
        if (self.config.max_body > max_body_hard) return error.InvalidSnapshot;
        try validateEndpoint(self.listener, self.listener.port, self.config);
    }
};

pub const Listener = struct {
    allocator: std.mem.Allocator,
    tickets: *store.TicketStore,
    blobs: *store.BlobDir,
    config: Config,
    public_base_buf: [max_public_url_base]u8 = undefined,
    public_base_len: usize = 0,
    listen_fd: Socket,
    port: u16,
    lifecycle_mutex: std.atomic.Mutex = .unlocked,
    thread: ?std.Thread = null,
    stop_flag: std.atomic.Value(bool) = .init(false),

    /// Bind `<bind_addr>:port` (0 = ephemeral). No thread runs until `spawn`.
    /// The value must then live at a stable address. `public_url_base` is
    /// copied (trailing `/` trimmed).
    pub fn init(
        allocator: std.mem.Allocator,
        tickets: *store.TicketStore,
        blobs: *store.BlobDir,
        port: u16,
        public_url_base: []const u8,
        config: Config,
    ) ListenerError!Listener {
        if (comptime builtin.os.tag == .windows) return error.Unsupported;
        const cfg = normalizedConfig(config);
        if (cfg.max_body > max_body_hard or cfg.max_body < store.min_blob_bytes) return error.InvalidConfig;
        const base = std.mem.trimEnd(u8, public_url_base, "/");
        if (base.len == 0 or base.len > max_public_url_base) return error.InvalidConfig;

        const fd = try socketTcp();
        errdefer closeFd(fd);
        var yes: u32 = 1;
        _ = sys.setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, std.mem.asBytes(&yes), @sizeOf(u32));
        var addr = sys.sockaddr.in{
            .port = std.mem.nativeToBig(u16, port),
            .addr = std.mem.nativeToBig(u32, cfg.bind_addr),
        };
        if (posix.errno(sys.bind(fd, @ptrCast(&addr), @sizeOf(sys.sockaddr.in))) != .SUCCESS) return error.BindFailed;
        if (posix.errno(sys.listen(fd, cfg.listen_backlog)) != .SUCCESS) return error.ListenFailed;
        os_runtime.setNonblocking(fd) catch return error.ListenFailed;
        if (!installTimeoutMs(fd, cfg.accept_poll_ms)) return error.TimeoutSetupFailed;

        var self: Listener = .{
            .allocator = allocator,
            .tickets = tickets,
            .blobs = blobs,
            .config = cfg,
            .listen_fd = fd,
            .port = try boundPort(fd),
        };
        @memcpy(self.public_base_buf[0..base.len], base);
        self.public_base_len = base.len;
        return self;
    }

    /// Adopt a listener fd inherited through Helix (POSIX). Consumes `fd`.
    pub fn initInherited(
        allocator: std.mem.Allocator,
        tickets: *store.TicketStore,
        blobs: *store.BlobDir,
        fd: Socket,
        public_url_base: []const u8,
        carry: *const Snapshot,
        config: Config,
    ) !Listener {
        errdefer closeFd(fd);
        if (comptime builtin.os.tag == .windows) return error.Unsupported;
        try carry.validate(config);
        const observed = try metrics_http.observeListener(fd);
        if (!std.meta.eql(observed, carry.listener)) return error.ListenerMismatch;
        const base = std.mem.trimEnd(u8, public_url_base, "/");
        if (base.len == 0 or base.len > max_public_url_base) return error.InvalidConfig;
        var self: Listener = .{
            .allocator = allocator,
            .tickets = tickets,
            .blobs = blobs,
            .config = carry.config,
            .listen_fd = fd,
            .port = observed.port,
        };
        @memcpy(self.public_base_buf[0..base.len], base);
        self.public_base_len = base.len;
        return self;
    }

    pub fn publicBase(self: *const Listener) []const u8 {
        return self.public_base_buf[0..self.public_base_len];
    }

    pub const ResumeError = std.Thread.SpawnError || error{ListenerClosed};

    pub fn spawn(self: *Listener) ResumeError!void {
        try self.resumeServing();
    }

    /// Stop accepting and join the worker (an in-flight request is aborted at
    /// its next poll), retaining the bound fd. Exact producer barrier for Helix.
    pub fn pause(self: *Listener) void {
        lockSpin(&self.lifecycle_mutex);
        defer self.lifecycle_mutex.unlock();
        self.stop_flag.store(true, .release);
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
    }

    /// Resume on the same fd. Harmless while running.
    pub fn resumeServing(self: *Listener) ResumeError!void {
        lockSpin(&self.lifecycle_mutex);
        defer self.lifecycle_mutex.unlock();
        if (self.thread != null) return;
        if (self.listen_fd < 0) return error.ListenerClosed;
        self.stop_flag.store(false, .release);
        self.thread = std.Thread.spawn(.{}, acceptLoop, .{self}) catch |err| {
            self.stop_flag.store(true, .release);
            return err;
        };
    }

    /// Join the worker and close the listener.
    pub fn shutdown(self: *Listener) void {
        lockSpin(&self.lifecycle_mutex);
        defer self.lifecycle_mutex.unlock();
        self.stop_flag.store(true, .release);
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        if (self.listen_fd >= 0) closeFd(self.listen_fd);
        self.listen_fd = invalid_socket;
    }

    pub fn captureUnstarted(self: *Listener) !Snapshot {
        if (self.thread != null) return error.NotQuiescent;
        return self.captureCut(.unstarted);
    }

    /// After `pause()`: capture the retained listener under the lifecycle lock.
    pub fn captureQuiescedAfterJoin(self: *Listener) !Snapshot {
        lockSpin(&self.lifecycle_mutex);
        defer self.lifecycle_mutex.unlock();
        if (self.thread != null or !self.stop_flag.load(.acquire)) return error.NotQuiescent;
        return self.captureCut(.paused);
    }

    fn captureCut(self: *Listener, execution: Execution) !Snapshot {
        const observed = try metrics_http.observeListener(self.listen_fd);
        try validateEndpoint(observed, self.port, self.config);
        return .{ .listener = observed, .config = self.config, .execution = execution };
    }

    fn acceptLoop(self: *Listener) void {
        var retry_ms: u32 = 1;
        while (!self.stop_flag.load(.acquire)) {
            var pfd = [_]posix.pollfd{.{ .fd = self.listen_fd, .events = posix.POLL.IN, .revents = 0 }};
            const ready = sys.poll(&pfd, 1, @intCast(@min(self.config.accept_poll_ms, std.math.maxInt(i32))));
            if (posix.errno(ready) != .SUCCESS or ready == 0) continue;
            const rc = sys.accept4(self.listen_fd, null, null, posix.SOCK.CLOEXEC);
            switch (posix.errno(rc)) {
                .SUCCESS => {
                    retry_ms = 1;
                    self.serveConn(@intCast(rc));
                },
                .AGAIN, .INTR, .CONNABORTED => {},
                .MFILE, .NFILE, .NOBUFS, .NOMEM => {
                    var waited: u32 = 0;
                    while (waited < retry_ms and !self.stop_flag.load(.acquire)) : (waited += 1) os_runtime.sleepMillis(1);
                    retry_ms = @min(retry_ms * 2, 64);
                },
                else => return,
            }
        }
    }

    fn serveConn(self: *Listener, fd: Socket) void {
        defer closeFd(fd);
        // Drain briefly after replying so an early 401/413 is not destroyed by
        // the RST a close-with-unread-data would send.
        defer lingerClose(fd, &self.stop_flag);
        const timeout_ms = @as(i64, self.config.conn_read_timeout_sec) * 1000;
        const deadline = platform.monotonicMillis() + timeout_ms;
        if (!installTimeoutMs(fd, self.config.conn_read_timeout_sec * 1000)) return;

        var head_buf: [max_header]u8 = undefined;
        const got = readHead(fd, &head_buf, &self.stop_flag, deadline) orelse return;
        var resp_buf: [1024]u8 = undefined;
        const head = parseHead(head_buf[0..got.total], got.head_end) orelse
            return self.reply(fd, simple(&resp_buf, .bad_request), deadline);

        switch (route(head)) {
            .not_found => return self.reply(fd, simple(&resp_buf, .not_found), deadline),
            .bad_request => return self.reply(fd, simple(&resp_buf, .bad_request), deadline),
            .method_not_allowed_upload => return self.reply(fd, simple(&resp_buf, .method_upload), deadline),
            .method_not_allowed_file => return self.reply(fd, simple(&resp_buf, .method_file), deadline),
            .upload => |kind| {
                const status = self.handleUpload(fd, head, kind, head_buf[got.head_end + 4 .. got.total], deadline, &resp_buf);
                return self.reply(fd, status, deadline);
            },
            .file => |f| self.serveFile(fd, f.name, f.head_only, &resp_buf),
        }
    }

    fn reply(self: *Listener, fd: Socket, bytes: []const u8, deadline: i64) void {
        _ = metrics_http.writeUntil(fd, bytes, &self.stop_flag, @max(deadline, platform.monotonicMillis() + 1000));
    }

    fn handleUpload(
        self: *Listener,
        fd: Socket,
        head: Head,
        kind: store.Kind,
        early_body: []const u8,
        deadline: i64,
        out: []u8,
    ) []const u8 {
        if (head.chunked) return simple(out, .length_required);
        const declared = head.content_length orelse return simple(out, .length_required);
        if (declared > self.config.max_body) return simple(out, .too_large);
        const ticket = bearer(head.authorization) orelse return simple(out, .unauthorized);
        var grant: store.Grant = .{};
        switch (self.tickets.consumeNow(ticket, kind, &grant)) {
            .ok => {},
            .invalid, .expired, .wrong_kind => return simple(out, .unauthorized),
        }
        if (declared < store.min_blob_bytes) return simple(out, .unprocessable);

        const body = self.allocator.alloc(u8, declared) catch return simple(out, .unavailable);
        defer self.allocator.free(body);
        const have = @min(early_body.len, declared);
        @memcpy(body[0..have], early_body[0..have]);
        if (!readExact(fd, body[have..], &self.stop_flag, deadline)) return simple(out, .bad_request);

        const name = self.blobs.storeNow(grant.account(), kind, body) catch |err| return switch (err) {
            error.TooSmall, error.Rejected => simple(out, .unprocessable),
            error.AccountQuota => simple(out, .account_quota),
            error.TotalQuota => simple(out, .insufficient_storage),
            error.AccountInvalid, error.IdCollision, error.OutOfMemory, error.StorageFailed => simple(out, .unavailable),
        };
        return created(out, self.publicBase(), &name) catch simple(out, .unavailable);
    }

    fn serveFile(self: *Listener, fd: Socket, name: []const u8, head_only: bool, out: []u8) void {
        const deadline = platform.monotonicMillis() + @as(i64, self.config.conn_read_timeout_sec) * 1000;
        var opened = self.blobs.openBlob(name) catch return self.reply(fd, simple(out, .not_found), deadline);
        defer opened.file.close(self.blobs.io);
        const hdr = std.fmt.bufPrint(
            out,
            "HTTP/1.1 200 OK\r\n" ++
                "Content-Type: application/octet-stream\r\n" ++
                "Content-Disposition: attachment; filename=\"{s}\"\r\n" ++
                "X-Content-Type-Options: nosniff\r\n" ++
                "Content-Security-Policy: default-src 'none'; sandbox\r\n" ++
                "Cache-Control: public, max-age=31536000, immutable\r\n" ++
                "Content-Length: {d}\r\nConnection: close\r\n\r\n",
            .{ name, opened.size },
        ) catch return;
        if (!metrics_http.writeUntil(fd, hdr, &self.stop_flag, deadline)) return;
        if (head_only) return;
        var chunk: [16 * 1024]u8 = undefined;
        var off: u64 = 0;
        while (off < opened.size) {
            const want: usize = @intCast(@min(opened.size - off, chunk.len));
            const n = opened.file.readPositionalAll(self.blobs.io, chunk[0..want], off) catch return;
            if (n == 0) return;
            if (!metrics_http.writeUntil(fd, chunk[0..n], &self.stop_flag, deadline)) return;
            off += n;
        }
    }
};

// ---------------------------------------------------------------------------
// Pure request parsing (unit-testable)
// ---------------------------------------------------------------------------

pub const Head = struct {
    method: []const u8,
    target: []const u8,
    content_length: ?usize = null,
    authorization: ?[]const u8 = null,
    chunked: bool = false,
};

/// Parse the request line and the few headers we use. Null = malformed
/// (including a duplicate/unparseable Content-Length).
pub fn parseHead(bytes: []const u8, head_end: usize) ?Head {
    const block = bytes[0..head_end];
    var lines = std.mem.splitSequence(u8, block, "\r\n");
    const line = lines.next() orelse return null;
    var parts = std.mem.splitScalar(u8, line, ' ');
    const method = parts.next() orelse return null;
    const target = parts.next() orelse return null;
    const version = parts.next() orelse return null;
    if (parts.next() != null or !std.mem.startsWith(u8, version, "HTTP/1.")) return null;
    var head: Head = .{ .method = method, .target = target };
    var saw_length = false;
    var saw_auth = false;
    while (lines.next()) |h| {
        const colon = std.mem.indexOfScalar(u8, h, ':') orelse return null;
        const key = h[0..colon];
        const val = std.mem.trim(u8, h[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(key, "content-length")) {
            if (saw_length) return null;
            saw_length = true;
            for (val) |b| if (b < '0' or b > '9') return null;
            head.content_length = std.fmt.parseInt(usize, val, 10) catch return null;
        } else if (std.ascii.eqlIgnoreCase(key, "authorization")) {
            if (saw_auth) return null;
            saw_auth = true;
            head.authorization = val;
        } else if (std.ascii.eqlIgnoreCase(key, "transfer-encoding")) {
            head.chunked = true;
        }
    }
    return head;
}

pub const Route = union(enum) {
    upload: store.Kind,
    file: struct { name: []const u8, head_only: bool },
    not_found,
    bad_request,
    method_not_allowed_upload,
    method_not_allowed_file,
};

pub fn route(head: Head) Route {
    const q = std.mem.indexOfScalar(u8, head.target, '?');
    const path = head.target[0 .. q orelse head.target.len];
    const query = if (q) |i| head.target[i + 1 ..] else "";
    if (std.mem.eql(u8, path, "/upload")) {
        if (!std.mem.eql(u8, head.method, "POST")) return .method_not_allowed_upload;
        if (!std.mem.startsWith(u8, query, "kind=")) return .bad_request;
        const kind = store.Kind.parse(query["kind=".len..]) orelse return .bad_request;
        return .{ .upload = kind };
    }
    if (std.mem.startsWith(u8, path, "/f/")) {
        const name = path["/f/".len..];
        if (store.parseName(name) == null or q != null) return .not_found;
        const is_get = std.mem.eql(u8, head.method, "GET");
        const is_head = std.mem.eql(u8, head.method, "HEAD");
        if (!is_get and !is_head) return .method_not_allowed_file;
        return .{ .file = .{ .name = name, .head_only = is_head } };
    }
    return .not_found;
}

/// Extract a 64-hex bearer ticket. Anything else is null (→ 401).
pub fn bearer(authorization: ?[]const u8) ?[]const u8 {
    const v = authorization orelse return null;
    if (v.len < 7 or !std.ascii.eqlIgnoreCase(v[0..7], "bearer ")) return null;
    const t = std.mem.trim(u8, v[7..], " \t");
    if (t.len != store.ticket_hex_len) return null;
    return t;
}

const Status = enum {
    bad_request,
    unauthorized,
    account_quota,
    not_found,
    method_upload,
    method_file,
    length_required,
    too_large,
    unprocessable,
    unavailable,
    insufficient_storage,
};

fn simple(out: []u8, status: Status) []const u8 {
    const line, const extra, const body = switch (status) {
        .bad_request => .{ "400 Bad Request", "", "bad request\n" },
        .unauthorized => .{ "401 Unauthorized", "WWW-Authenticate: Bearer\r\n", "invalid ticket\n" },
        .account_quota => .{ "403 Forbidden", "", "account quota exceeded\n" },
        .not_found => .{ "404 Not Found", "", "not found\n" },
        .method_upload => .{ "405 Method Not Allowed", "Allow: POST\r\n", "method not allowed\n" },
        .method_file => .{ "405 Method Not Allowed", "Allow: GET, HEAD\r\n", "method not allowed\n" },
        .length_required => .{ "411 Length Required", "", "length required\n" },
        .too_large => .{ "413 Payload Too Large", "", "payload too large\n" },
        .unprocessable => .{ "422 Unprocessable Content", "", "unsupported content\n" },
        .unavailable => .{ "503 Service Unavailable", "", "storage unavailable\n" },
        .insufficient_storage => .{ "507 Insufficient Storage", "", "storage full\n" },
    };
    return std.fmt.bufPrint(
        out,
        "HTTP/1.1 {s}\r\n{s}Content-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ line, extra, body.len, body },
    ) catch out[0..0];
}

fn created(out: []u8, base: []const u8, name: []const u8) ![]const u8 {
    const url_len = base.len + "/f/".len + name.len + 1;
    return std.fmt.bufPrint(
        out,
        "HTTP/1.1 201 Created\r\nLocation: {s}/f/{s}\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}/f/{s}\n",
        .{ base, name, url_len, base, name },
    );
}

// ---------------------------------------------------------------------------
// Socket I/O
// ---------------------------------------------------------------------------

const HeadRead = struct { total: usize, head_end: usize };

/// Read until the end of the header block. Null on error, EOF, stop,
/// deadline, or a header block larger than `buf`.
fn readHead(fd: Socket, buf: []u8, stop: *const std.atomic.Value(bool), deadline: i64) ?HeadRead {
    var total: usize = 0;
    while (total < buf.len) {
        const n = recvSome(fd, buf[total..], stop, deadline) orelse return null;
        if (n == 0) return null;
        const scan_from = total -| 3;
        total += n;
        if (std.mem.indexOf(u8, buf[scan_from..total], "\r\n\r\n")) |rel| return .{ .total = total, .head_end = scan_from + rel };
    }
    return null;
}

fn lingerClose(fd: Socket, stop: *const std.atomic.Value(bool)) void {
    _ = sys.shutdown(fd, posix.SHUT.WR);
    const deadline = platform.monotonicMillis() + 250;
    var scratch: [4096]u8 = undefined;
    var drained: usize = 0;
    while (drained < 1024 * 1024) {
        const n = recvSome(fd, &scratch, stop, deadline) orelse return;
        if (n == 0) return;
        drained += n;
    }
}

fn readExact(fd: Socket, buf: []u8, stop: *const std.atomic.Value(bool), deadline: i64) bool {
    var off: usize = 0;
    while (off < buf.len) {
        const n = recvSome(fd, buf[off..], stop, deadline) orelse return false;
        if (n == 0) return false;
        off += n;
    }
    return true;
}

fn recvSome(fd: Socket, buf: []u8, stop: *const std.atomic.Value(bool), deadline: i64) ?usize {
    while (true) {
        if (stop.load(.acquire)) return null;
        const remaining = deadline - platform.monotonicMillis();
        if (remaining <= 0) return null;
        var pfd = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.IN, .revents = 0 }};
        const ready = sys.poll(&pfd, 1, @intCast(@min(remaining, 50)));
        switch (posix.errno(ready)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return null,
        }
        if (ready == 0) continue;
        const rc = sys.recvfrom(fd, buf.ptr, buf.len, posix.MSG.DONTWAIT, null, null);
        switch (posix.errno(rc)) {
            .SUCCESS => return @intCast(rc),
            .INTR, .AGAIN => continue,
            else => return null,
        }
    }
}

fn lockSpin(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) std.Thread.yield() catch {};
}

fn installTimeoutMs(fd: Socket, timeout_ms: u32) bool {
    const ms = @max(timeout_ms, 1);
    const tv: sys.timeval = .{ .sec = @intCast(ms / 1000), .usec = @intCast((ms % 1000) * 1000) };
    if (posix.errno(sys.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv), @sizeOf(sys.timeval))) != .SUCCESS) return false;
    if (posix.errno(sys.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDTIMEO, std.mem.asBytes(&tv), @sizeOf(sys.timeval))) != .SUCCESS) return false;
    return true;
}

fn socketTcp() ListenerError!Socket {
    const rc = sys.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, posix.IPPROTO.TCP);
    return switch (posix.errno(rc)) {
        .SUCCESS => @intCast(rc),
        else => error.SocketUnavailable,
    };
}

fn boundPort(fd: Socket) ListenerError!u16 {
    var storage: posix.sockaddr.storage = undefined;
    var slen: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    if (posix.errno(sys.getsockname(fd, @ptrCast(&storage), &slen)) != .SUCCESS) return error.AddrLookupFailed;
    const a: *const sys.sockaddr.in = @ptrCast(@alignCast(&storage));
    return std.mem.bigToNative(u16, a.port);
}

fn closeFd(fd: Socket) void {
    if (fd >= 0) _ = sys.close(fd);
}

fn normalizedConfig(config: Config) Config {
    var result = config;
    result.accept_poll_ms = @min(@max(result.accept_poll_ms, 1), std.math.maxInt(i32));
    result.conn_read_timeout_sec = @min(@max(result.conn_read_timeout_sec, 1), 3600);
    return result;
}

fn validateEndpoint(observed: metrics_http.ListenerObservation, port: u16, config: Config) !void {
    var address: [16]u8 = @splat(0);
    std.mem.writeInt(u32, address[0..4], config.bind_addr, .big);
    if (observed.family != posix.AF.INET or port == 0 or observed.port != port or
        observed.scope_id != 0 or observed.flow_info != 0 or !std.mem.eql(u8, &observed.address, &address)) return error.ListenerMismatch;
    const wanted = @as(u64, normalizedConfig(config).accept_poll_ms) * 1000;
    if (observed.recv_timeout_us < wanted or observed.recv_timeout_us - wanted > 10_000) return error.ListenerMismatch;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "filehost route and head parsing" {
    const req = "POST /upload?kind=bgb HTTP/1.1\r\nHost: x\r\ncontent-length: 20\r\nAuthorization: Bearer abc\r\n\r\n";
    const h = parseHead(req, std.mem.indexOf(u8, req, "\r\n\r\n").?).?;
    try testing.expectEqual(@as(?usize, 20), h.content_length);
    try testing.expectEqualStrings("Bearer abc", h.authorization.?);
    try testing.expectEqual(store.Kind.bgb, route(h).upload);

    const dup = "POST /upload?kind=avb HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n";
    try testing.expect(parseHead(dup, std.mem.indexOf(u8, dup, "\r\n\r\n").?) == null);

    const dup_auth = "POST /upload?kind=avb HTTP/1.1\r\nAuthorization: Bearer aaa\r\nAuthorization: Bearer bbb\r\n\r\n";
    try testing.expect(parseHead(dup_auth, std.mem.indexOf(u8, dup_auth, "\r\n\r\n").?) == null);

    const name = "0123456789abcdef0123456789abcdef.avb";
    try testing.expect(route(.{ .method = "GET", .target = "/f/" ++ name }) == .file);
    try testing.expect(route(.{ .method = "HEAD", .target = "/f/" ++ name }).file.head_only);
    try testing.expect(route(.{ .method = "DELETE", .target = "/f/" ++ name }) == .method_not_allowed_file);
    try testing.expect(route(.{ .method = "GET", .target = "/upload?kind=avb" }) == .method_not_allowed_upload);
    try testing.expect(route(.{ .method = "POST", .target = "/upload?kind=exe" }) == .bad_request);
    try testing.expect(route(.{ .method = "GET", .target = "/f/../../etc/passwd" }) == .not_found);
    try testing.expect(route(.{ .method = "GET", .target = "/f/%2e%2e%2fsecret.avb" }) == .not_found);
    try testing.expect(route(.{ .method = "GET", .target = "/" }) == .not_found);

    try testing.expect(bearer("Bearer short") == null);
    try testing.expect(bearer(null) == null);
    const t64: [64]u8 = @splat('a');
    try testing.expectEqualStrings(&t64, bearer("bearer " ++ t64).?);
}

fn connectLoopback(port: u16) !Socket {
    const fd = try socketTcp();
    errdefer closeFd(fd);
    var addr = sys.sockaddr.in{ .port = std.mem.nativeToBig(u16, port), .addr = std.mem.nativeToBig(u32, loopback_addr) };
    if (posix.errno(sys.connect(fd, @ptrCast(&addr), @sizeOf(sys.sockaddr.in))) != .SUCCESS) return error.ConnectFailed;
    _ = installTimeoutMs(fd, 3000);
    return fd;
}

/// Send `req` and read the full response (until close) into `out`.
fn roundTrip(port: u16, req: []const []const u8, out: []u8) ![]const u8 {
    const fd = try connectLoopback(port);
    defer closeFd(fd);
    for (req) |part| {
        var off: usize = 0;
        while (off < part.len) {
            const rc = sys.write(fd, part[off..].ptr, part.len - off);
            if (posix.errno(rc) != .SUCCESS) break;
            off += @intCast(rc);
        }
        if (off < part.len) break; // server may close early (e.g. 401/413)
    }
    var total: usize = 0;
    while (total < out.len) {
        const rc = sys.read(fd, out[total..].ptr, out.len - total);
        if (posix.errno(rc) != .SUCCESS or rc == 0) break;
        total += @intCast(rc);
    }
    return out[0..total];
}

test "filehost listener serves upload, download, and error statuses over loopback" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var blobs = try store.BlobDir.openIn(testing.allocator, io, tmp.dir, "art", .{});
    defer blobs.deinit();
    var tickets = store.TicketStore.init(120);

    var listener = try Listener.init(testing.allocator, &tickets, &blobs, 0, "https://art.example.net/", .{
        .accept_poll_ms = 10,
        .conn_read_timeout_sec = 2,
        .max_body = 1024,
    });
    defer listener.shutdown();
    try testing.expectError(error.NotQuiescent, listener.captureQuiescedAfterJoin());
    try listener.spawn();

    var resp_buf: [8192]u8 = undefined;
    var head_buf: [512]u8 = undefined;
    var body: [100]u8 = @splat('Z');
    body[0] = 0x00;

    // Valid upload.
    const ticket = try tickets.mintNow(io, "alice", .bgb);
    const req = try std.fmt.bufPrint(&head_buf, "POST /upload?kind=bgb HTTP/1.1\r\nHost: x\r\nContent-Type: text/html\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n", .{ &ticket, body.len });
    const r201 = try roundTrip(listener.port, &.{ req, &body }, &resp_buf);
    try testing.expect(std.mem.startsWith(u8, r201, "HTTP/1.1 201 Created\r\n"));
    const url_start = std.mem.indexOf(u8, r201, "\r\n\r\n").? + 4;
    const url = std.mem.trimEnd(u8, r201[url_start..], "\n");
    try testing.expect(std.mem.startsWith(u8, url, "https://art.example.net/f/"));
    const name = url["https://art.example.net/f/".len..];
    try testing.expect(store.parseName(name) != null);
    try testing.expect(std.mem.endsWith(u8, name, ".bgb"));
    try testing.expectEqual(@as(u64, 100), blobs.accountBytes("alice"));

    // Ticket replay is refused.
    const replay = try roundTrip(listener.port, &.{ req, &body }, &resp_buf);
    try testing.expect(std.mem.startsWith(u8, replay, "HTTP/1.1 401 Unauthorized\r\n"));

    // Download with security headers.
    var get_buf: [256]u8 = undefined;
    const get = try std.fmt.bufPrint(&get_buf, "GET /f/{s} HTTP/1.1\r\nHost: x\r\n\r\n", .{name});
    var dl_buf: [8192]u8 = undefined;
    const r200 = try roundTrip(listener.port, &.{get}, &dl_buf);
    try testing.expect(std.mem.startsWith(u8, r200, "HTTP/1.1 200 OK\r\n"));
    const hdr_end = std.mem.indexOf(u8, r200, "\r\n\r\n").?;
    const hdrs = r200[0..hdr_end];
    try testing.expect(std.mem.indexOf(u8, hdrs, "Content-Type: application/octet-stream\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, hdrs, "X-Content-Type-Options: nosniff\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, hdrs, "Content-Security-Policy: default-src 'none'; sandbox\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, hdrs, "Cache-Control: public, max-age=31536000, immutable\r\n") != null);
    var disp_buf: [128]u8 = undefined;
    try testing.expect(std.mem.indexOf(u8, hdrs, try std.fmt.bufPrint(&disp_buf, "Content-Disposition: attachment; filename=\"{s}\"\r\n", .{name})) != null);
    try testing.expectEqualSlices(u8, &body, r200[hdr_end + 4 ..]);

    // Bad ticket → 401 (body never read).
    const bad_req = try std.fmt.bufPrint(&head_buf, "POST /upload?kind=bgb HTTP/1.1\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n", .{ &@as([64]u8, @splat('0')), body.len });
    const r401 = try roundTrip(listener.port, &.{ bad_req, &body }, &resp_buf);
    try testing.expect(std.mem.startsWith(u8, r401, "HTTP/1.1 401 Unauthorized\r\n"));

    // Kind mismatch → 401.
    const avb_ticket = try tickets.mintNow(io, "alice", .avb);
    const mismatch = try std.fmt.bufPrint(&head_buf, "POST /upload?kind=bgb HTTP/1.1\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n", .{ &avb_ticket, body.len });
    try testing.expect(std.mem.startsWith(u8, try roundTrip(listener.port, &.{ mismatch, &body }, &resp_buf), "HTTP/1.1 401 "));

    // Oversize → 413.
    const t2 = try tickets.mintNow(io, "alice", .avb);
    const big = try std.fmt.bufPrint(&head_buf, "POST /upload?kind=avb HTTP/1.1\r\nAuthorization: Bearer {s}\r\nContent-Length: 4096\r\n\r\n", .{&t2});
    try testing.expect(std.mem.startsWith(u8, try roundTrip(listener.port, &.{big}, &resp_buf), "HTTP/1.1 413 "));

    // Missing length → 411.
    const nolen = try std.fmt.bufPrint(&head_buf, "POST /upload?kind=avb HTTP/1.1\r\nAuthorization: Bearer {s}\r\n\r\n", .{&t2});
    try testing.expect(std.mem.startsWith(u8, try roundTrip(listener.port, &.{ nolen, &body }, &resp_buf), "HTTP/1.1 411 "));

    // Denylisted content → 422 and nothing stored.
    const t3 = try tickets.mintNow(io, "alice", .avb);
    const html = "<html><script>alert(1)</script></html>";
    const hreq = try std.fmt.bufPrint(&head_buf, "POST /upload?kind=avb HTTP/1.1\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n", .{ &t3, html.len });
    try testing.expect(std.mem.startsWith(u8, try roundTrip(listener.port, &.{ hreq, html }, &resp_buf), "HTTP/1.1 422 "));
    try testing.expectEqual(@as(u64, 100), blobs.totalBytes());

    // Unknown paths / methods.
    try testing.expect(std.mem.startsWith(u8, try roundTrip(listener.port, &.{"GET / HTTP/1.1\r\n\r\n"}, &resp_buf), "HTTP/1.1 404 "));
    try testing.expect(std.mem.startsWith(u8, try roundTrip(listener.port, &.{"GET /f/0123456789abcdef0123456789abcdef.avb HTTP/1.1\r\n\r\n"}, &resp_buf), "HTTP/1.1 404 "));
    try testing.expect(std.mem.startsWith(u8, try roundTrip(listener.port, &.{"GET /f/../art HTTP/1.1\r\n\r\n"}, &resp_buf), "HTTP/1.1 404 "));
    try testing.expect(std.mem.startsWith(u8, try roundTrip(listener.port, &.{"GET /upload?kind=avb HTTP/1.1\r\n\r\n"}, &resp_buf), "HTTP/1.1 405 "));

    // Pause retains the exact listener; resume serves again on the same port.
    const port = listener.port;
    listener.pause();
    const carry = try listener.captureQuiescedAfterJoin();
    try testing.expectEqual(Execution.paused, carry.execution);
    try carry.validate(listener.config);
    try listener.resumeServing();
    try testing.expectEqual(port, listener.port);
    try testing.expect(std.mem.startsWith(u8, try roundTrip(listener.port, &.{"GET / HTTP/1.1\r\n\r\n"}, &resp_buf), "HTTP/1.1 404 "));
}

test "filehost listener rejects invalid configuration" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var blobs = try store.BlobDir.openIn(testing.allocator, testing.io, tmp.dir, "art", .{});
    defer blobs.deinit();
    var tickets = store.TicketStore.init(120);
    try testing.expectError(error.InvalidConfig, Listener.init(testing.allocator, &tickets, &blobs, 0, "", .{}));
    try testing.expectError(error.InvalidConfig, Listener.init(testing.allocator, &tickets, &blobs, 0, "https://x", .{ .max_body = max_body_hard + 1 }));
}
