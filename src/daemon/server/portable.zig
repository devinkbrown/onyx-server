// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Portable non-Linux reactor (`PortableServer`) extracted from `server.zig`.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;

const server_mod = @import("../server.zig");
const irc_line = @import("irc_line.zig");
const ringlane = @import("../ringlane.zig");
const io_backend = @import("../io_backend.zig");
const kernel_other = @import("../kernel_other.zig");
const services_mod = @import("../services.zig");
const platform = @import("../../substrate/platform.zig");
const ident_utf8 = @import("../../substrate/utf8.zig");
const protocol_inventory = @import("../../proto/protocol_inventory.zig");

const Config = server_mod.Config;
const ServerError = server_mod.ServerError;
const RingFdToken = server_mod.RingFdToken;
const ConnState = server_mod.ConnState;
const default_reply_bytes = server_mod.default_reply_bytes;
const isValidNick = server_mod.isValidNick;
const processLine = server_mod.processLine;

pub const PortableChan = struct {
    name: []u8,
    members: []*PortableConn,
    live: usize = 0,
};

pub const PortableConn = struct {
    fd: linux.fd_t = -1,
    token: RingFdToken = .{ .slot = 0, .gen = 0 },
    state: *ConnState,
    recv_buf: [512]u8 = undefined,
    line_buf: [512]u8 = undefined,
    line_len: usize = 0,
    send_buf: [default_reply_bytes]u8 = undefined,
    send_len: usize = 0,
    send_off: usize = 0,
    pending_output: std.ArrayList(u8) = .empty,
    recv_armed: bool = false,
    send_armed: bool = false,
    live: bool = true,
    graceful_close: bool = false,
    write_shutdown: bool = false,
    peer_closed: bool = false,
    close_deadline_ms: i64 = 0,
    recv_cancel_queued: bool = false,
    send_cancel_queued: bool = false,
    drop_pending: bool = false,
};

pub const PortableSendSink = struct {
    conn: *PortableConn,
    allocator: std.mem.Allocator,

    pub fn write(self: *PortableSendSink, bytes: []const u8) ServerError!void {
        try portableQueueBytes(self.conn, self.allocator, bytes);
    }
};

pub const max_portable_pending_output: usize = 1024 * 1024;

fn portableQueueBytes(conn: *PortableConn, allocator: std.mem.Allocator, bytes: []const u8) ServerError!void {
    if (conn.pending_output.items.len != 0 or bytes.len > conn.send_buf.len - conn.send_len) {
        if (bytes.len > max_portable_pending_output -| conn.pending_output.items.len)
            return error.OutputTooSmall;
        try conn.pending_output.appendSlice(allocator, bytes);
        return;
    }
    @memcpy(conn.send_buf[conn.send_len..][0..bytes.len], bytes);
    conn.send_len += bytes.len;
}

pub fn portableMessageLine(buf: *[512]u8, nick: []const u8, username: []const u8, command: []const u8, target: []const u8, message: []const u8) ServerError![]const u8 {
    const prefix = std.fmt.bufPrint(buf, ":{s}!{s}@localhost {s} {s} :", .{
        nick, username, command, target,
    }) catch return error.OutputTooSmall;
    if (prefix.len + 2 > buf.len) return error.OutputTooSmall;
    const text_len = @min(message.len, buf.len - prefix.len - 2);
    @memcpy(buf[prefix.len..][0..text_len], message[0..text_len]);
    @memcpy(buf[prefix.len + text_len ..][0..2], "\r\n");
    return buf[0 .. prefix.len + text_len + 2];
}

pub const PortableServer = struct {
    allocator: std.mem.Allocator = std.heap.page_allocator,
    backend: io_backend.IoBackend = undefined,
    listener: linux.fd_t = -1,
    port: u16 = 0,
    max_clients: usize = 0,
    chanlimit: usize = 0,
    channellen: usize = 0,
    conns: std.ArrayList(*PortableConn) = .empty,
    chans: std.ArrayList(PortableChan) = .empty,
    next_slot: u32 = 1,
    pending: bool = false,
    wake_armed: bool = false,
    wake: linux.kernel_timespec = .{ .sec = 0, .nsec = 200_000_000 },
    runtime_failure: ?ServerError = null,
    fanout_depth: usize = 0,
    flushing_drops: bool = false,

    pub fn init(allocator: std.mem.Allocator, config: Config) ServerError!PortableServer {
        var backend = io_backend.IoBackend.openOwned(io_backend.familyFor(builtin.os.tag), config.ring_entries, .{}) catch return error.Unsupported;
        backend.requireAll() catch {
            backend.deinit();
            return error.Unsupported;
        };
        const listener = io_backend.listenTcp(config.host, config.port) catch |err| {
            backend.deinit();
            return err;
        };
        const listen_token = RingFdToken{ .slot = 0, .gen = 1 };
        backend.accept(listen_token, listener.fd) catch {
            io_backend.closeSocket(listener.fd);
            backend.deinit();
            return error.Unsupported;
        };
        _ = backend.submit() catch {
            io_backend.closeSocket(listener.fd);
            backend.deinit();
            return error.Unsupported;
        };
        if (comptime builtin.os.tag == .freebsd) {
            kernel_other.enterDaemonCapsicum(&.{ listener.fd, backend.queueFd() }) catch {
                io_backend.closeSocket(listener.fd);
                backend.deinit();
                return error.Unsupported;
            };
        }
        return .{
            .allocator = allocator,
            .backend = backend,
            .listener = listener.fd,
            .port = listener.port,
            .max_clients = config.max_clients,
            .chanlimit = config.chanlimit,
            .channellen = config.channellen,
        };
    }
    /// Heap slot used by `main`. Same listener and backend as `init`.
    pub fn initInPlace(self: *PortableServer, allocator: std.mem.Allocator, config: Config) ServerError!void {
        self.* = try init(allocator, config);
    }
    pub fn deinit(self: *PortableServer) void {
        const listen_token = RingFdToken{ .slot = 0, .gen = 1 };
        self.backend.cancel(.accept, listen_token) catch {};
        for (self.conns.items) |conn| {
            if (conn.recv_armed) self.backend.cancel(.recv, conn.token) catch {};
            if (conn.send_armed) self.backend.cancel(.send, conn.token) catch {};
        }
        _ = self.backend.submit() catch {};
        if (comptime builtin.os.tag == .windows) {
            // The kernel can still write into recv/send buffers after a
            // cancellation request. Retire every IOCP slot before freeing
            // any connection storage or the backend's status blocks.
            self.backend.quiesce() catch @panic("IOCP requests could not be drained");
        } else {
            var evs: [8]io_backend.Reaped = undefined;
            var spins: u8 = 0;
            while (spins < 8) : (spins += 1) {
                // wait_ms 0 does not block. A positive wait on the ring asks for
                // one CQE and will sit there after the last completion.
                const n = self.backend.reap(&evs, 0) catch break;
                if (n == 0) break;
            }
        }
        self.backend.deinit();
        self.freeChans();
        for (self.conns.items) |conn| {
            io_backend.closeSocket(conn.fd);
            conn.pending_output.deinit(self.allocator);
            self.allocator.destroy(conn.state);
            self.allocator.destroy(conn);
        }
        self.conns.deinit(self.allocator);
        self.conns = .empty;
        io_backend.closeSocket(self.listener);
        self.listener = -1;
    }

    pub fn start(_: *PortableServer) void {}

    pub fn boundPort(self: *PortableServer) ServerError!u16 {
        if (self.port == 0) return error.Unsupported;
        return self.port;
    }
    pub fn s2sBoundPort(_: *PortableServer) ServerError!u16 {
        return error.Unsupported;
    }
    pub fn runOnce(self: *PortableServer) ServerError!void {
        if (self.backend.family == .ringlane and !self.wake_armed) {
            self.backend.timeout(.{ .slot = 0, .gen = 0 }, &self.wake) catch return error.Unsupported;
            self.wake_armed = true;
            self.pending = true;
        }
        if (self.pending) {
            _ = self.backend.submit() catch return error.Unsupported;
            self.pending = false;
        }
        var evs: [16]io_backend.Reaped = undefined;
        const n = self.backend.reap(&evs, 200) catch return error.Unsupported;
        var i: usize = 0;
        while (i < n) : (i += 1) try self.dispatch(evs[i]);
        if (self.pending) {
            _ = self.backend.submit() catch return error.Unsupported;
            self.pending = false;
        }
        try self.retireClosedConns();
    }
    /// Serve loop `main` runs after `init` returns a listener.
    pub fn runThreaded(self: *PortableServer, run: *std.atomic.Value(bool)) void {
        while (run.load(.acquire)) {
            self.runOnce() catch |err| {
                std.debug.print("onyx-server: portable reactor failed ({s})\n", .{@errorName(err)});
                self.runtime_failure = err;
                return;
            };
        }
    }
    /// Cooperative stop (DIE/RESTART, console/service hooks): clear the run
    /// flag. `runOnce` reaps with a 200 ms timeout, so the loop observes the
    /// clear without a wake; symbol parity with `LinuxServer.requestStop`.
    pub fn requestStop(_: *PortableServer, run: *std.atomic.Value(bool)) void {
        run.store(false, .release);
    }
    pub fn runtimeFailure(self: *const PortableServer) ?ServerError {
        return self.runtime_failure;
    }
    /// Symbol parity for the services → world +r bridge (see LinuxServer).
    pub fn markChannelRegistered(_: *PortableServer, _: []const u8, _: bool) std.mem.Allocator.Error!void {}
    /// Services bridge. A non-Linux boot does not replay a Linux Helix capsule.
    pub fn replayServicesLiveState(_: *PortableServer, _: *services_mod.Services) void {}
    pub fn loadWasmPlugins(_: *PortableServer) void {}

    pub fn dispatch(self: *PortableServer, ev: io_backend.Reaped) ServerError!void {
        switch (ev.op) {
            .timeout => self.wake_armed = false,
            .cancel, .poll, .connect => {},
            .accept => try self.onAccept(ev),
            .recv => try self.onRecv(ev),
            .send => try self.onSend(ev),
        }
    }

    fn onAccept(self: *PortableServer, ev: io_backend.Reaped) ServerError!void {
        if (ev.token.slot != 0 or ev.token.gen != 1) return;
        if (!self.backend.levelTriggered() and !ev.more) self.armAccept() catch |err| {
            if (ev.result >= 0) io_backend.closeSocket(@intCast(ev.result));
            return err;
        };
        if (ev.result < 0) return;
        try self.adopt(@intCast(ev.result));
    }

    fn onRecv(self: *PortableServer, ev: io_backend.Reaped) ServerError!void {
        const conn = self.findConn(ev.token) orelse return;
        if (!self.backend.levelTriggered()) conn.recv_armed = false;
        if (!conn.live) {
            if (conn.graceful_close) {
                if ((ev.result > 0 or portableAgain(ev.result)) and
                    platform.monotonicMillis() < conn.close_deadline_ms)
                {
                    try self.armRecv(conn);
                } else {
                    conn.peer_closed = true;
                }
            }
            return;
        }
        if (ev.result < 0) {
            if (portableAgain(ev.result)) {
                if (!self.backend.levelTriggered()) try self.armRecv(conn);
                return;
            }
            self.dropConn(conn);
            return;
        }
        if (ev.result == 0) {
            self.dropConn(conn);
            return;
        }
        try self.takeBytes(conn, @intCast(ev.result));
        if (conn.live and !self.backend.levelTriggered()) try self.armRecv(conn);
    }

    fn onSend(self: *PortableServer, ev: io_backend.Reaped) ServerError!void {
        const conn = self.findConn(ev.token) orelse return;
        conn.send_armed = false;
        if (!conn.live and !conn.graceful_close) return;
        if (ev.result < 0) {
            if (portableAgain(ev.result)) {
                try self.armSend(conn);
                return;
            }
            conn.graceful_close = false;
            self.dropConn(conn);
            return;
        }
        const sent: usize = @intCast(ev.result);
        if (sent == 0 or conn.send_off + sent > conn.send_len) {
            conn.graceful_close = false;
            self.dropConn(conn);
            return;
        }
        conn.send_off += sent;
        try self.armSend(conn);
    }

    fn adopt(self: *PortableServer, fd: linux.fd_t) ServerError!void {
        // Closing connections still own backend buffers and count toward the
        // allocation bound until their original completions are retired.
        if (self.conns.items.len >= self.max_clients) {
            io_backend.closeSocket(fd);
            return;
        }
        if (self.next_slot == 0) {
            io_backend.closeSocket(fd);
            return error.Unexpected;
        }
        io_backend.setTcpNoDelay(fd);
        const conn = self.allocator.create(PortableConn) catch {
            io_backend.closeSocket(fd);
            return error.OutOfMemory;
        };
        const state = self.allocator.create(ConnState) catch {
            self.allocator.destroy(conn);
            io_backend.closeSocket(fd);
            return error.OutOfMemory;
        };
        state.* = .{};
        // This local-only reactor implements no negotiated IRCv3 extensions.
        // Keep registration and CAP advertising aligned with the commands
        // actually handled by PortableServer.
        state.session.setAvailableCapabilities(&.{});
        conn.* = .{
            .fd = fd,
            .token = .{ .slot = self.next_slot, .gen = 1 },
            .state = state,
        };
        self.conns.append(self.allocator, conn) catch {
            self.allocator.destroy(state);
            self.allocator.destroy(conn);
            io_backend.closeSocket(fd);
            return error.OutOfMemory;
        };
        self.next_slot +%= 1;
        self.armRecv(conn) catch |err| {
            self.dropConn(conn);
            return err;
        };
    }

    fn takeBytes(self: *PortableServer, conn: *PortableConn, n: usize) ServerError!void {
        if (n > conn.recv_buf.len) return error.Unexpected;
        var i: usize = 0;
        while (i < n) {
            if (!conn.live) return;
            if (conn.line_len >= conn.line_buf.len) {
                self.dropConn(conn);
                return;
            }
            const byte = conn.recv_buf[i];
            i += 1;
            if (byte != '\n') {
                conn.line_buf[conn.line_len] = byte;
                conn.line_len += 1;
                continue;
            }
            var end = conn.line_len;
            if (end > 0 and conn.line_buf[end - 1] == '\r') end -= 1;
            const line = conn.line_buf[0..end];
            conn.line_len = 0;
            if (line.len == 0) continue;
            try self.handleLine(conn, line);
        }
    }

    fn armAccept(self: *PortableServer) ServerError!void {
        self.backend.accept(.{ .slot = 0, .gen = 1 }, self.listener) catch |err| {
            try self.flushIocpBatch(err);
            self.backend.accept(.{ .slot = 0, .gen = 1 }, self.listener) catch return error.Unsupported;
        };
        self.pending = true;
    }

    fn armRecv(self: *PortableServer, conn: *PortableConn) ServerError!void {
        if ((!conn.live and !conn.graceful_close) or conn.peer_closed or conn.recv_armed) return;
        self.backend.recv(conn.token, conn.fd, &conn.recv_buf) catch |err| {
            try self.flushIocpBatch(err);
            self.backend.recv(conn.token, conn.fd, &conn.recv_buf) catch return error.Unsupported;
        };
        conn.recv_armed = true;
        self.pending = true;
    }

    fn flushIocpBatch(self: *PortableServer, err: anyerror) ServerError!void {
        if (self.backend.family != .iocp or err != error.SubmissionQueueFull) return error.Unsupported;
        _ = self.backend.submit() catch return error.Unsupported;
        self.pending = false;
    }

    fn cancelWindows(self: *PortableServer, kind: ringlane.OpKind, token: RingFdToken) ServerError!void {
        self.backend.cancel(kind, token) catch |err| {
            if (err == error.MissingOp) return;
            // A wave of disconnected clients can fill the bounded submission
            // batch before the next reap. Submit this batch and retry the
            // exact cancellation without dropping reactor liveness.
            try self.flushIocpBatch(err);
            self.backend.cancel(kind, token) catch |retry_err| {
                if (retry_err == error.MissingOp) return;
                return error.Unsupported;
            };
        };
        self.pending = self.backend.queuedCount() != 0;
    }

    fn armSend(self: *PortableServer, conn: *PortableConn) ServerError!void {
        if ((!conn.live and !conn.graceful_close) or conn.send_armed) return;
        if (conn.send_off >= conn.send_len) {
            conn.send_off = 0;
            conn.send_len = 0;
            if (conn.pending_output.items.len != 0) {
                const n = @min(conn.pending_output.items.len, conn.send_buf.len);
                @memcpy(conn.send_buf[0..n], conn.pending_output.items[0..n]);
                const remaining = conn.pending_output.items.len - n;
                std.mem.copyForwards(u8, conn.pending_output.items[0..remaining], conn.pending_output.items[n..]);
                conn.pending_output.items.len = remaining;
                conn.send_len = n;
            } else return;
        }
        self.backend.send(conn.token, conn.fd, conn.send_buf[conn.send_off..conn.send_len]) catch |err| {
            try self.flushIocpBatch(err);
            self.backend.send(conn.token, conn.fd, conn.send_buf[conn.send_off..conn.send_len]) catch return error.Unsupported;
        };
        conn.send_armed = true;
        self.pending = true;
    }

    fn dropConn(self: *PortableServer, conn: *PortableConn) void {
        self.dropConnReason(conn, "Connection closed");
    }

    fn dropConnReason(self: *PortableServer, conn: *PortableConn, reason: []const u8) void {
        if (!conn.live or conn.drop_pending) return;
        if (self.fanout_depth != 0) {
            // All recursive failures in a fanout use the generic reason.
            // Finish delivering the original event before sending QUIT.
            conn.drop_pending = true;
            return;
        }
        self.dropConnNow(conn, reason);
    }

    fn dropConnNow(self: *PortableServer, conn: *PortableConn, reason: []const u8) void {
        conn.live = false;
        if (conn.state.session.registered()) {
            var buf: [1024]u8 = undefined;
            const quit_line = std.fmt.bufPrint(&buf, ":{s}!{s}@localhost QUIT :{s}\r\n", .{
                conn.state.session.displayName(), conn.state.session.username(), reason,
            }) catch null;
            if (quit_line) |line| self.broadcastShared(conn, line, false);
        }
        self.detachChan(conn);
    }

    fn endFanout(self: *PortableServer) void {
        self.fanout_depth -= 1;
        if (self.fanout_depth == 0) self.flushPendingDrops();
    }

    fn flushPendingDrops(self: *PortableServer) void {
        if (self.fanout_depth != 0 or self.flushing_drops) return;
        self.flushing_drops = true;
        defer self.flushing_drops = false;
        while (true) {
            var next: ?*PortableConn = null;
            for (self.conns.items) |conn| {
                if (conn.drop_pending) {
                    next = conn;
                    break;
                }
            }
            const conn = next orelse break;
            conn.drop_pending = false;
            if (conn.live) self.dropConnNow(conn, "Connection closed");
        }
    }

    fn retireClosedConns(self: *PortableServer) ServerError!void {
        // Reap and dispatch the whole batch first: kqueue may already have
        // forgotten a send registration whose completion follows an EOF here.
        // Ring/IOCP buffers remain owned until their original CQEs arrive.
        var i: usize = 0;
        while (i < self.conns.items.len) {
            const conn = self.conns.items[i];
            if (conn.live) {
                i += 1;
                continue;
            }
            if (conn.fd >= 0) {
                if (comptime builtin.os.tag == .windows) {
                    // Bound the whole QUIT drain, including a send to a peer
                    // that stopped reading. After the deadline, cancel exact
                    // in-flight requests and retain buffers until completion.
                    if (conn.graceful_close and platform.monotonicMillis() >= conn.close_deadline_ms)
                        conn.graceful_close = false;
                    // QUIT must finish replies already queued for this client.
                    // Closing a socket with an overlapped send still pending
                    // turns its final TCP bytes into a reset on Windows.
                    if (conn.graceful_close and !conn.send_armed) try self.armSend(conn);
                    if (conn.graceful_close and (conn.send_armed or conn.send_off < conn.send_len or
                        conn.pending_output.items.len != 0))
                    {
                        i += 1;
                        continue;
                    }
                    if (conn.graceful_close and !conn.write_shutdown) {
                        io_backend.shutdownSocketWrite(conn.fd);
                        conn.write_shutdown = true;
                    }
                    if (conn.graceful_close and !conn.peer_closed and
                        platform.monotonicMillis() < conn.close_deadline_ms)
                    {
                        if (!conn.recv_armed) try self.armRecv(conn);
                        i += 1;
                        continue;
                    }
                    if (conn.recv_armed and !conn.recv_cancel_queued) {
                        // MissingOp means the original completion is already
                        // queued for a later batch. Keep buffer custody until
                        // dispatch clears recv_armed.
                        try self.cancelWindows(.recv, conn.token);
                        conn.recv_cancel_queued = true;
                    }
                    if (conn.send_armed and !conn.send_cancel_queued) {
                        try self.cancelWindows(.send, conn.token);
                        conn.send_cancel_queued = true;
                    }
                    if (conn.recv_armed or conn.send_armed) {
                        i += 1;
                        continue;
                    }
                    io_backend.closeSocket(conn.fd);
                    conn.fd = -1;
                } else {
                    var cancelled = false;
                    if (conn.recv_armed) {
                        self.backend.cancel(.recv, conn.token) catch return error.Unsupported;
                        cancelled = true;
                    }
                    if (conn.send_armed) {
                        self.backend.cancel(.send, conn.token) catch return error.Unsupported;
                        cancelled = true;
                    }
                    if (cancelled) _ = self.backend.submit() catch return error.Unsupported;
                    if (self.backend.levelTriggered()) {
                        conn.recv_armed = false;
                        conn.send_armed = false;
                    }
                    io_backend.closeSocket(conn.fd);
                    conn.fd = -1;
                }
            }
            if (conn.recv_armed or conn.send_armed) {
                i += 1;
                continue;
            }
            _ = self.conns.swapRemove(i);
            conn.pending_output.deinit(self.allocator);
            self.allocator.destroy(conn.state);
            self.allocator.destroy(conn);
        }
        // Channel pointers can be in use by the current fanout, so reclaim
        // empty channels only after the entire completion batch has finished.
        i = 0;
        while (i < self.chans.items.len) {
            if (self.chans.items[i].live != 0) {
                i += 1;
                continue;
            }
            const chan = self.chans.swapRemove(i);
            self.allocator.free(chan.name);
            self.allocator.free(chan.members);
        }
    }

    fn handleLine(self: *PortableServer, conn: *PortableConn, line: []const u8) ServerError!void {
        const parsed = irc_line.parseLine(line) catch {
            self.dropConn(conn);
            return;
        };
        const was_registered = conn.state.session.registered();
        if (std.ascii.eqlIgnoreCase(parsed.command, "QUIT")) {
            conn.graceful_close = true;
            conn.close_deadline_ms = platform.monotonicMillis() + 5_000;
            self.dropConnReason(conn, if (parsed.param_count > 0) parsed.paramSlice()[0] else "Client quit");
            return;
        }
        if (std.ascii.eqlIgnoreCase(parsed.command, "NICK")) {
            if (parsed.param_count == 0 or parsed.paramSlice()[0].len == 0)
                return self.portableNumeric(conn, "431", "", "No nickname given");
            const requested = parsed.paramSlice()[0];
            if (!isValidNick(requested)) {
                const shown = if (ident_utf8.containsIdentifierSpoof(requested)) "*" else requested;
                return self.portableNumeric(conn, "432", shown, "Erroneous nickname");
            }
            for (self.conns.items) |other| {
                if (!other.live or other == conn or !other.state.session.registration.nick_seen) continue;
                if (std.ascii.eqlIgnoreCase(other.state.session.displayName(), requested))
                    return self.portableNumeric(conn, "433", requested, "Nickname is already in use");
            }
        }
        const portable_command = std.ascii.eqlIgnoreCase(parsed.command, "JOIN") or
            std.ascii.eqlIgnoreCase(parsed.command, "PART") or
            std.ascii.eqlIgnoreCase(parsed.command, "NAMES") or
            std.ascii.eqlIgnoreCase(parsed.command, "PRIVMSG") or
            std.ascii.eqlIgnoreCase(parsed.command, "NOTICE");
        if (portable_command and !conn.state.session.registered()) {
            if (!std.ascii.eqlIgnoreCase(parsed.command, "NOTICE"))
                try self.portableNumeric(conn, "451", parsed.command, "You have not registered");
            return;
        }
        if (portable_command) {
            self.handleChannel(conn, parsed) catch self.dropConn(conn);
            return;
        }
        var old_nick: [128]u8 = undefined;
        var old_nick_len: usize = 0;
        const nick_change = was_registered and std.ascii.eqlIgnoreCase(parsed.command, "NICK");
        if (nick_change) {
            const before = conn.state.session.displayName();
            old_nick_len = @min(before.len, old_nick.len);
            @memcpy(old_nick[0..old_nick_len], before[0..old_nick_len]);
        }
        var sink = PortableSendSink{ .conn = conn, .allocator = self.allocator };
        processLine(conn.state, line, &sink) catch {
            self.dropConn(conn);
            return;
        };
        if (conn.state.session.client.registration.prereg == .closing) {
            self.dropConn(conn);
            return;
        }
        if (nick_change and !std.mem.eql(u8, old_nick[0..old_nick_len], conn.state.session.displayName())) {
            var buf: [512]u8 = undefined;
            const nick_line = std.fmt.bufPrint(&buf, ":{s}!{s}@localhost NICK :{s}\r\n", .{
                old_nick[0..old_nick_len], conn.state.session.username(), conn.state.session.displayName(),
            }) catch return error.OutputTooSmall;
            self.broadcastShared(conn, nick_line, true);
        }
        try self.armSend(conn);
    }

    /// Small shared-state IRC surface for the portable reactor. Linux/OpenBSD
    /// use the full server path; these commands must work across live clients.
    pub fn handleChannel(self: *PortableServer, conn: *PortableConn, parsed: irc_line.LineView) ServerError!void {
        if (std.ascii.eqlIgnoreCase(parsed.command, "JOIN")) {
            if (parsed.param_count == 0) return self.portableNumeric(conn, "461", "JOIN", "Not enough parameters");
            const name = parsed.paramSlice()[0];
            if (!portableChanName(name, self.channellen)) return self.portableNumeric(conn, "479", name, "Illegal channel name");
            if (self.findChan(name)) |existing| {
                if (self.onChan(existing, conn)) return;
            }
            var joined: usize = 0;
            for (self.chans.items) |*joined_chan| {
                if (self.onChan(joined_chan, conn)) joined += 1;
            }
            if (joined >= self.chanlimit)
                return self.portableNumeric(conn, "405", name, "You have joined too many channels");
            const chan = try self.ensureChan(name);
            try self.addMember(chan, conn);
            try self.broadcastJoin(chan, conn);
            try self.namesAndEnd(chan, conn);
            return;
        }
        if (std.ascii.eqlIgnoreCase(parsed.command, "PART")) {
            if (parsed.param_count == 0) return self.portableNumeric(conn, "461", "PART", "Not enough parameters");
            const name = parsed.paramSlice()[0];
            const chan = self.findChan(name) orelse return self.portableNumeric(conn, "403", name, "No such channel");
            if (!self.onChan(chan, conn)) return self.portableNumeric(conn, "442", name, "You're not on that channel");
            var buf: [1024]u8 = undefined;
            const reason = if (parsed.param_count > 1) parsed.paramSlice()[1] else "Leaving";
            const line = std.fmt.bufPrint(&buf, ":{s}!{s}@localhost PART {s} :{s}\r\n", .{
                conn.state.session.displayName(), conn.state.session.username(), chan.name, reason,
            }) catch return error.OutputTooSmall;
            self.fanout_depth += 1;
            defer self.endFanout();
            var i: usize = 0;
            while (i < chan.live) {
                const dest = chan.members[i];
                if (!dest.drop_pending) self.enqueueBytes(dest, line) catch self.dropConn(dest);
                if (i < chan.live and chan.members[i] == dest) i += 1;
            }
            self.removeMember(chan, conn);
            return;
        }
        if (std.ascii.eqlIgnoreCase(parsed.command, "NAMES")) {
            if (parsed.param_count == 0) return self.portableNumeric(conn, "461", "NAMES", "Not enough parameters");
            const name = parsed.paramSlice()[0];
            if (self.findChan(name)) |chan| return self.namesAndEnd(chan, conn);
            return self.portableNumeric(conn, "366", name, "End of /NAMES list");
        }
        const is_notice = std.ascii.eqlIgnoreCase(parsed.command, "NOTICE");
        if (parsed.param_count < 2) {
            if (!is_notice) return self.portableNumeric(conn, "461", "PRIVMSG", "Not enough parameters");
            return;
        }
        const target = parsed.paramSlice()[0];
        const text = parsed.paramSlice()[1];
        const command = if (is_notice) "NOTICE" else "PRIVMSG";
        if (target.len != 0 and (target[0] == '#' or target[0] == '&')) {
            if (!portableChanName(target, self.channellen)) {
                if (!is_notice) return self.portableNumeric(conn, "403", target, "No such channel");
                return;
            }
            const chan = self.findChan(target) orelse {
                if (!is_notice) try self.portableNumeric(conn, "403", target, "No such channel");
                return;
            };
            if (!self.onChan(chan, conn)) {
                if (!is_notice) try self.portableNumeric(conn, "442", target, "You're not on that channel");
                return;
            }
            return self.broadcastMessage(chan, conn, command, text);
        }
        const dest = self.findNick(target) orelse {
            if (!is_notice) try self.portableNumeric(conn, "401", target, "No such nick/channel");
            return;
        };
        var buf: [512]u8 = undefined;
        const line = try portableMessageLine(&buf, conn.state.session.displayName(), conn.state.session.username(), command, dest.state.session.displayName(), text);
        self.enqueueBytes(dest, line) catch self.dropConn(dest);
    }

    fn portableNumeric(self: *PortableServer, conn: *PortableConn, code: []const u8, target: []const u8, msg: []const u8) ServerError!void {
        var buf: [1024]u8 = undefined;
        const line = std.fmt.bufPrint(&buf, ":{s} {s} {s} {s} :{s}\r\n", .{
            protocol_inventory.currentServerName(),
            code,
            conn.state.session.displayName(),
            target,
            msg,
        }) catch {
            self.dropConn(conn);
            return;
        };
        self.enqueueBytes(conn, line) catch self.dropConn(conn);
    }

    fn broadcastJoin(self: *PortableServer, chan: *PortableChan, joiner: *PortableConn) ServerError!void {
        var buf: [512]u8 = undefined;
        const line = std.fmt.bufPrint(&buf, ":{s}!{s}@localhost JOIN {s}\r\n", .{
            joiner.state.session.displayName(),
            joiner.state.session.username(),
            chan.name,
        }) catch return error.OutputTooSmall;
        self.fanout_depth += 1;
        defer self.endFanout();
        var i: usize = 0;
        while (i < chan.live) {
            const dest = chan.members[i];
            if (!dest.live or dest.drop_pending) {
                i += 1;
                continue;
            }
            self.enqueueBytes(dest, line) catch self.dropConn(dest);
            if (i < chan.live and chan.members[i] == dest) i += 1;
        }
    }

    fn namesAndEnd(self: *PortableServer, chan: *PortableChan, conn: *PortableConn) ServerError!void {
        var buf: [512]u8 = undefined;
        const prefix = std.fmt.bufPrint(&buf, ":{s} 353 {s} = {s} :", .{
            protocol_inventory.currentServerName(),
            conn.state.session.displayName(),
            chan.name,
        }) catch return error.OutputTooSmall;
        const prefix_len = prefix.len;
        if (prefix_len + 2 > buf.len) return error.OutputTooSmall;
        var line_len = prefix_len;
        var count: usize = 0;
        for (chan.members[0..chan.live]) |member| {
            if (!member.live) continue;
            const nick = member.state.session.displayName();
            const extra = nick.len + @intFromBool(count != 0);
            if (line_len + extra + 2 > buf.len) {
                if (count == 0) return error.OutputTooSmall;
                @memcpy(buf[line_len..][0..2], "\r\n");
                try self.enqueueBytes(conn, buf[0 .. line_len + 2]);
                line_len = prefix_len;
                count = 0;
            }
            if (line_len + nick.len + 2 > buf.len) return error.OutputTooSmall;
            if (count != 0) {
                buf[line_len] = ' ';
                line_len += 1;
            }
            @memcpy(buf[line_len..][0..nick.len], nick);
            line_len += nick.len;
            count += 1;
        }
        @memcpy(buf[line_len..][0..2], "\r\n");
        try self.enqueueBytes(conn, buf[0 .. line_len + 2]);
        const end = std.fmt.bufPrint(&buf, ":{s} 366 {s} {s} :End of /NAMES list\r\n", .{
            protocol_inventory.currentServerName(),
            conn.state.session.displayName(),
            chan.name,
        }) catch return error.OutputTooSmall;
        try self.enqueueBytes(conn, end);
    }

    fn broadcastMessage(self: *PortableServer, chan: *PortableChan, from: *PortableConn, command: []const u8, text: []const u8) ServerError!void {
        var buf: [512]u8 = undefined;
        const line = try portableMessageLine(&buf, from.state.session.displayName(), from.state.session.username(), command, chan.name, text);
        self.fanout_depth += 1;
        defer self.endFanout();
        var i: usize = 0;
        while (i < chan.live) {
            const dest = chan.members[i];
            if (!dest.live or dest.drop_pending or dest == from) {
                i += 1;
                continue;
            }
            self.enqueueBytes(dest, line) catch self.dropConn(dest);
            if (i < chan.live and chan.members[i] == dest) i += 1;
        }
    }

    fn enqueueBytes(self: *PortableServer, conn: *PortableConn, bytes: []const u8) ServerError!void {
        if (!conn.live or conn.drop_pending) return;
        try portableQueueBytes(conn, self.allocator, bytes);
        try self.armSend(conn);
    }

    pub fn ensureChan(self: *PortableServer, name: []const u8) ServerError!*PortableChan {
        if (self.findChan(name)) |existing| return existing;
        const owned = self.allocator.alloc(u8, name.len) catch return error.OutOfMemory;
        errdefer self.allocator.free(owned);
        @memcpy(owned, name);
        self.chans.append(self.allocator, .{
            .name = owned,
            .members = &.{},
            .live = 0,
        }) catch return error.OutOfMemory;
        return &self.chans.items[self.chans.items.len - 1];
    }

    pub fn addMember(self: *PortableServer, chan: *PortableChan, conn: *PortableConn) ServerError!void {
        if (self.onChan(chan, conn)) return;
        if (chan.live == chan.members.len) {
            const nlen: usize = if (chan.members.len == 0) 4 else chan.members.len * 2;
            const grown = self.allocator.alloc(*PortableConn, nlen) catch return error.OutOfMemory;
            if (chan.members.len != 0) {
                @memcpy(grown[0..chan.members.len], chan.members);
                self.allocator.free(chan.members);
            }
            chan.members = grown;
        }
        chan.members[chan.live] = conn;
        chan.live += 1;
    }

    fn onChan(_: *PortableServer, chan: *PortableChan, conn: *PortableConn) bool {
        var i: usize = 0;
        while (i < chan.live) : (i += 1) {
            if (chan.members[i] == conn) return true;
        }
        return false;
    }

    pub fn findChan(self: *PortableServer, name: []const u8) ?*PortableChan {
        for (self.chans.items) |*chan| {
            if (std.ascii.eqlIgnoreCase(chan.name, name)) return chan;
        }
        return null;
    }

    fn findNick(self: *PortableServer, name: []const u8) ?*PortableConn {
        for (self.conns.items) |conn| {
            if (conn.live and conn.state.session.registered() and
                std.ascii.eqlIgnoreCase(conn.state.session.displayName(), name)) return conn;
        }
        return null;
    }

    pub fn broadcastShared(self: *PortableServer, from: *PortableConn, bytes: []const u8, include_self: bool) void {
        self.fanout_depth += 1;
        defer self.endFanout();
        for (self.conns.items) |dest| {
            if (!dest.live or dest.drop_pending) continue;
            if (dest == from) {
                if (include_self) self.enqueueBytes(dest, bytes) catch self.dropConn(dest);
                continue;
            }
            var shared = false;
            for (self.chans.items) |*chan| {
                if (self.onChan(chan, from) and self.onChan(chan, dest)) {
                    shared = true;
                    break;
                }
            }
            if (shared) self.enqueueBytes(dest, bytes) catch self.dropConn(dest);
        }
    }

    fn removeMember(_: *PortableServer, chan: *PortableChan, conn: *PortableConn) void {
        var w: usize = 0;
        for (chan.members[0..chan.live]) |member| {
            if (member == conn) continue;
            chan.members[w] = member;
            w += 1;
        }
        chan.live = w;
    }

    fn detachChan(self: *PortableServer, conn: *PortableConn) void {
        for (self.chans.items) |*chan| {
            var w: usize = 0;
            var i: usize = 0;
            while (i < chan.live) : (i += 1) {
                if (chan.members[i] == conn) continue;
                chan.members[w] = chan.members[i];
                w += 1;
            }
            chan.live = w;
        }
    }

    pub fn freeChans(self: *PortableServer) void {
        for (self.chans.items) |chan| {
            self.allocator.free(chan.name);
            if (chan.members.len != 0) self.allocator.free(chan.members);
        }
        self.chans.deinit(self.allocator);
        self.chans = .empty;
    }

    pub fn findConn(self: *PortableServer, token: RingFdToken) ?*PortableConn {
        for (self.conns.items) |conn| {
            if (conn.token.slot == token.slot and conn.token.gen == token.gen) return conn;
        }
        return null;
    }
};

fn portableAgain(result: i32) bool {
    return result == -4 or result == -11 or result == -35;
}

pub fn portableChanName(name: []const u8, max_len: usize) bool {
    if (name.len < 2 or name.len > max_len) return false;
    if (name[0] != '#' and name[0] != '&') return false;
    for (name) |byte| {
        if (byte <= 0x20 or byte == 0x7f or byte == ',' or byte == ':') return false;
    }
    return true;
}
