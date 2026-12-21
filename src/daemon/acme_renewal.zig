// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! In-daemon ACME certificate renewal scheduler.
//!
//! The ACME issuance driver is blocking by design, so renewal runs on a
//! dedicated OS thread and never touches live TLS listener state. The thread
//! checks the configured certificate file's leaf expiry, renews through
//! `acme_runner.issue` when the configured threshold is reached, then only
//! signals the server reactor to hot-reload the same `[tls]` cert/key paths
//! REHASH uses.
//!
//! The ACME account key is persisted at `[acme].account_key_path` (default:
//! `acme-account.key.pem` beside `[tls].key_path`), created once with mode
//! 0600 and reused for every renewal; each renewal mints a fresh certificate
//! key. For `challenge = "tls-alpn-01"` the worker publishes challenge
//! certificates into `tls_alpn01`, which the TLS listener must consult (see
//! `tlsAlpn01Store`).

const std = @import("std");
const runtime_pause = @import("runtime_pause.zig");
pub const dormant_spawn_options: std.Thread.SpawnConfig = .{};
const dlog = @import("dlog.zig");
const linux = std.os.linux;

const ari = @import("../proto/acme_ari.zig");
const tls_clock = @import("tls_clock.zig");
const acme_cli = @import("acme_cli.zig");
const acme_runner = @import("acme_runner.zig");
const config_format = @import("config_format.zig");
const ecdsa_p256 = @import("../crypto/ecdsa_p256.zig");
const http01 = @import("acme_http01_server.zig");
const listener = @import("acme_http01_listener.zig");
const pem = @import("../proto/pem.zig");
const platform = @import("../substrate/platform.zig");
const server_mod = @import("server.zig");
const x509 = @import("../crypto/x509.zig");

const seconds_per_day: i64 = 24 * 60 * 60;
const wake_poll_ms: u64 = 1000;
/// First expiry check after a cold boot: the certificate may have entered its
/// renewal window, or expired, while the daemon was down, so it is checked
/// soon instead of a full `check_interval` later. A check that is not due only
/// reads the local certificate file unless renewal_info is enabled. Helix successors
/// restore the predecessor's exact schedule from the HXAC checkpoint.
const initial_check_delay_ms: u64 = 60_000;
const max_cert_file_bytes: usize = 256 * 1024;

/// Pure renewal predicate: renew when the leaf is expired or when its remaining
/// lifetime is at or below the configured threshold.
pub fn shouldRenew(not_after_unix: i64, now_unix: i64, renew_before_days: u16) bool {
    if (now_unix >= not_after_unix) return true;
    const threshold_seconds: i64 = @as(i64, renew_before_days) * seconds_per_day;
    return (not_after_unix - now_unix) <= threshold_seconds;
}

pub const Advice = struct {
    leaf_hash: [32]u8 = @splat(0),
    window_start: i64 = 0,
    window_end: i64 = 0,
    due_unix: i64 = 0,
    next_poll_ms: i64 = 0,
    failures: u8 = 0,

    pub fn validate(self: Advice) error{InvalidSnapshot}!void {
        if (self.next_poll_ms == 0) {
            if (!std.meta.eql(self, Advice{})) return error.InvalidSnapshot;
            return;
        }
        if (self.next_poll_ms < 0 or std.mem.allEqual(u8, &self.leaf_hash, 0) or self.failures > 8) return error.InvalidSnapshot;
        if (self.window_start == 0 and self.window_end == 0 and self.due_unix == 0) {
            if (self.failures == 0) return error.InvalidSnapshot;
        } else if (self.window_start < -62167305600 or self.window_end > 253402387200 or
            self.due_unix < self.window_start or self.due_unix >= self.window_end) return error.InvalidSnapshot;
    }

    pub fn validateAt(self: Advice, captured_ms: i64, checks: u64) error{InvalidSnapshot}!void {
        try self.validate();
        if ((checks == 0 and self.next_poll_ms != 0) or
            self.next_poll_ms > captured_ms +| (@as(i64, ari.max_retry_seconds) * 1000)) return error.InvalidSnapshot;
    }

    fn forLeaf(self: Advice, hash: [32]u8) bool {
        return self.next_poll_ms > 0 and std.mem.eql(u8, &self.leaf_hash, &hash);
    }

    fn hasWindow(self: Advice) bool {
        return self.window_end > self.window_start;
    }

    fn accept(self: *Advice, hash: [32]u8, info: acme_runner.RenewalInfo, mono: i64, io: std.Io) void {
        const window = info.window;
        if (!self.forLeaf(hash) or self.window_start != window.start or self.window_end != window.end) {
            var seed: u64 = undefined;
            io.random(std.mem.asBytes(&seed));
            var prng = std.Random.DefaultPrng.init(seed);
            const offset = prng.random().uintLessThan(u64, @intCast(window.end - window.start));
            self.* = .{ .leaf_hash = hash, .window_start = window.start, .window_end = window.end, .due_unix = window.start + @as(i64, @intCast(offset)) };
        }
        self.failures = 0;
        self.next_poll_ms = mono +| (@as(i64, info.retry_seconds) * 1000);
    }

    // Retain an accepted appointment while retrying a refresh. After seven
    // transient errors, switch to the six-hour long-term interval (§4.3.3).
    fn deferPoll(self: *Advice, hash: [32]u8, mono: i64, err: anyerror) void {
        if (!self.forLeaf(hash)) self.* = .{ .leaf_hash = hash };
        self.failures = switch (err) {
            error.ConnectTimeout, error.RecvTimeout, error.ConnectionClosed, error.TemporaryServerError => @min(8, self.failures + 1),
            else => 8,
        };
        const delay: i64 = if (self.failures == 8) 6 * 3600 else @as(i64, 60) << @intCast(self.failures - 1);
        self.next_poll_ms = mono +| delay * 1000;
    }

    fn deadline(self: Advice, local_cutoff: i64, now: i64, mono: i64) i64 {
        const due = if (self.hasWindow()) @min(local_cutoff, self.due_unix) else local_cutoff;
        const next = mono +| (@max(0, due -| now) *| 1000);
        return if (self.next_poll_ms > mono) @min(next, self.next_poll_ms) else next;
    }
};

pub const Service = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    server: *server_mod.Server,
    acme: config_format.Config.Acme,
    tls: *const config_format.Config.Tls,
    stop_flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    thread: ?std.Thread = null,
    runtime: runtime_pause.WorkerState = .{},
    next_check_ms: i64 = 0,
    completed_checks: u64 = 0,
    last_outcome: Outcome = .none,
    advice: Advice = .{},
    /// Live tls-alpn-01 challenge certificates (empty outside an issuance).
    tls_alpn01: acme_runner.TlsAlpn01Store = .{},

    /// The store the TLS listener consults for `acme-tls/1` handshakes
    /// (`selectForClientHello` on a connection's first record). Stable for the
    /// Service's lifetime; safe to call from any thread.
    pub fn tlsAlpn01Store(self: *Service) *acme_runner.TlsAlpn01Store {
        return &self.tls_alpn01;
    }

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        server: *server_mod.Server,
        acme: config_format.Config.Acme,
        tls: *const config_format.Config.Tls,
    ) Service {
        return .{
            .allocator = allocator,
            .io = io,
            .server = server,
            .acme = acme,
            .tls = tls,
            .next_check_ms = platform.monotonicMillis() +| (std.math.cast(i64, @min(acme.check_interval_ms, initial_check_delay_ms)) orelse std.math.maxInt(i64)),
        };
    }

    pub fn start(self: *Service) void {
        if (self.thread != null or self.runtime.view != null) return;
        self.startChecked() catch |err| {
            dlog.log("onyx-server: acme scheduler start failed ({s}); renewal disabled\n", .{@errorName(err)});
        };
    }

    /// Strict boot path for an explicitly configured renewal worker.
    pub fn startChecked(self: *Service) !void {
        if (self.thread != null or self.runtime.view != null) return error.AlreadyStarted;
        if (!self.acme.enabled) return error.NotConfigured;
        try validateConfig(self.acme);
        self.stop_flag.store(false, .release);
        errdefer self.stop_flag.store(true, .release);
        self.thread = try std.Thread.spawn(.{}, worker, .{self});
        dlog.log("onyx-server: acme renewal scheduler enabled (interval {d}ms, threshold {d}d)\n", .{
            self.acme.check_interval_ms,
            self.acme.renew_before_days,
        });
    }

    pub fn stop(self: *Service) void {
        self.runtime.requireDetached() catch @panic("managed stop requires Runtime Control join and source detach");
        self.stop_flag.store(true, .release);
        self.runtime.wakeForStop();
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
    }

    pub fn prepareColdResources(self: *Service, io: std.Io) !void {
        if (io.userdata != self.io.userdata or io.vtable != self.io.vtable) return error.IoMismatch;
        if (self.thread != null or self.runtime.view != null) return error.AlreadyStarted;
        try validateConfig(self.acme);
        try self.runtime.pause.bindIo(io);
    }
    pub fn validateDormantRegistration(self: *Service, control: *runtime_pause.start_gate.Control, view: *const runtime_pause.start_gate.View, slot: runtime_pause.start_gate.Slot) !void {
        try self.runtime.validateRegistration(control, view, slot, .acme, 0, self, dormant_spawn_options);
    }
    pub fn prepareDormantWorker(self: *Service, control: *runtime_pause.start_gate.Control, view: *const runtime_pause.start_gate.View, slot: runtime_pause.start_gate.Slot) !void {
        try self.runtime.validatePreparation(control, view, slot, .acme, 0, self, dormant_spawn_options);
        if (self.thread != null) return error.AlreadyStarted;
        if (!self.acme.enabled) return error.NotConfigured;
        try validateConfig(self.acme);
        self.stop_flag.store(false, .release);
        try self.runtime.prepare(control, view, slot, .acme, 0, Service, self, worker, dormant_spawn_options);
    }
    /// Signals this owner only. Runtime Control owns all actual joins.
    pub fn requestStopAndWake(self: *Service) void {
        self.stop_flag.store(true, .release);
        self.runtime.wakeForStop();
    }
    pub fn detachAfterJoined(self: *Service) !void {
        try self.runtime.detachAfterJoined();
    }
    pub fn requireParked(self: *Service) !void {
        try self.runtime.requireParked();
    }
    pub fn requireActivated(self: *Service) !void {
        if (self.stop_flag.load(.acquire)) return error.Stopped;
        try self.runtime.requireActivated();
    }
    pub fn requestPause(self: *Service, epoch: u64) !runtime_pause.Token {
        return self.runtime.pause.request(epoch);
    }
    pub fn awaitPaused(self: *Service, token: runtime_pause.Token, deadline: std.Io.Clock.Timestamp) !void {
        try self.runtime.pause.awaitPaused(token, deadline);
    }
    pub fn resumePaused(self: *Service, token: runtime_pause.Token) !void {
        try self.runtime.pause.resumePaused(token);
    }
    pub fn capturePaused(self: *Service, token: runtime_pause.Token) !Snapshot {
        if (self.thread == null and self.runtime.view == null) return error.NotRunning;
        try self.runtime.pause.requirePaused(token);
        return self.captureCut(.paused);
    }
    pub fn captureUnstarted(self: *Service) !Snapshot {
        if (self.thread != null or self.runtime.view != null) return error.NotQuiescent;
        return self.captureCut(.unstarted);
    }
    fn captureCut(self: *Service, execution: Execution) !Snapshot {
        return .{ .config_digest = try configDigest(self.acme, self.tls), .next_check_ms = self.next_check_ms, .completed_checks = self.completed_checks, .last_outcome = self.last_outcome, .advice = if (self.acme.renewal_info) self.advice else null, .captured_monotonic_ms = platform.monotonicMillis(), .execution = execution };
    }
    /// Source arrival proves there is no live runIssue child: its deferred
    /// challenge.shutdown/join and TokenStore/key/anchor cleanup have finished.
    /// Server reload intent/material and file namespace remain separately joined
    /// mandatory state; this scheduler row is not a TLS publication receipt.
    pub fn restoreSnapshot(self: *Service, snapshot: *const Snapshot) !void {
        if (self.thread != null or self.runtime.view != null or self.runtime.pause.request_epoch != 0) return error.NotQuiescent;
        try snapshot.validate(self.acme, self.tls);
        self.publishSnapshot(snapshot);
    }
    /// The successor's real worker may be prepared behind the shared Gate
    /// before HELIX state is decoded. It cannot run until COMMIT releases the
    /// Gate, so validate on both sides of the parked-owner check and publish
    /// these scalar fields without allocation.
    pub fn restoreSnapshotParked(self: *Service, snapshot: *const Snapshot) !void {
        if (self.thread != null or self.runtime.pause.request_epoch != 0) return error.NotQuiescent;
        try self.requireParked();
        try snapshot.validate(self.acme, self.tls);
        try self.requireParked();
        self.publishSnapshot(snapshot);
    }
    fn publishSnapshot(self: *Service, snapshot: *const Snapshot) void {
        self.next_check_ms = snapshot.next_check_ms;
        self.completed_checks = snapshot.completed_checks;
        self.last_outcome = snapshot.last_outcome;
        self.advice = snapshot.advice orelse .{};
    }
    fn worker(self: *Service) void {
        self.runtime.markEntered();
        defer self.runtime.markExited();
        while (!self.stop_flag.load(.acquire)) {
            // This is after the preceding complete operation, all nested child
            // cleanup and the Server reload callback. No in-flight issuance is
            // encoded as an empty snapshot when the pause deadline expires.
            self.runtime.pause.boundary();
            if (self.stop_flag.load(.acquire)) break;
            const now = platform.monotonicMillis();
            if (now < self.next_check_ms) {
                sleepMs(@intCast(@min(self.next_check_ms - now, wake_poll_ms)));
                continue;
            }
            if (self.completed_checks == std.math.maxInt(u64)) {
                self.stop_flag.store(true, .release);
                break;
            }
            self.checkOnce();
            self.completed_checks += 1;
        }
    }

    fn checkOnce(self: *Service) void {
        var wake: i64 = std.math.maxInt(i64);
        self.checkAt(&wake);
        const interval = std.math.cast(i64, self.acme.check_interval_ms) orelse std.math.maxInt(i64);
        self.next_check_ms = @min(wake, platform.monotonicMillis() +| interval);
    }

    fn checkAt(self: *Service, wake: *i64) void {
        self.last_outcome = .skipped;
        const domain = self.acme.domain orelse {
            dlog.log("onyx-server: acme renewal skipped: [acme].domain is not configured\n", .{});
            return;
        };
        if (domain.len == 0) {
            dlog.log("onyx-server: acme renewal skipped: [acme].domain is empty\n", .{});
            return;
        }
        const cert_path = self.tls.cert_path orelse {
            dlog.log("onyx-server: acme renewal skipped: [tls].cert_path is required\n", .{});
            return;
        };
        const key_path = self.tls.key_path orelse {
            dlog.log("onyx-server: acme renewal skipped: [tls].key_path is required\n", .{});
            return;
        };

        const leaf = readLeaf(self.allocator, self.io, cert_path, if (self.acme.renewal_info) domain else null) catch |err| {
            self.last_outcome = .failed;
            dlog.log("onyx-server: acme renewal skipped: cannot read TLS cert file {s} ({s})\n", .{ cert_path, @errorName(err) });
            return;
        };
        const now = tls_clock.realtimeUnixSeconds() orelse {
            self.last_outcome = .failed;
            dlog.log("onyx-server: acme renewal skipped: clock unavailable\n", .{});
            return;
        };
        const not_after = leaf.not_after;
        if (self.acme.renewal_info and !self.advice.forLeaf(leaf.hash)) self.advice = .{};
        const local_due = shouldRenew(not_after, now, self.acme.renew_before_days);
        const early = !local_due and self.acme.renewal_info and (self.consult(cert_path, &leaf, wake) catch {
            self.last_outcome = .failed;
            wake.* = platform.monotonicMillis() +| 60_000;
            dlog.log("onyx-server: acme renewal advisory interrupted, rechecking current leaf\n", .{});
            return;
        });
        const remaining_days: i64 = if (not_after > now) @divTrunc(not_after - now, seconds_per_day) else 0;
        if (!local_due and !early) {
            self.last_outcome = .not_due;
            dlog.log("onyx-server: acme renewal not due for {s}: leaf expires in {d}d\n", .{ domain, remaining_days });
            return;
        }

        dlog.log("onyx-server: acme renewal due for {s}: leaf expires in {d}d\n", .{ domain, remaining_days });
        const wrote = self.runIssue(domain, cert_path, key_path, &leaf) catch |err| {
            self.last_outcome = .failed;
            dlog.log("onyx-server: acme renewal failed for {s} ({s})\n", .{ domain, @errorName(err) });
            return;
        };
        if (!wrote) {
            self.last_outcome = .not_written;
            dlog.log("onyx-server: acme renewal completed for {s} without writing a certificate\n", .{domain});
            return;
        }

        const full_server = @import("builtin").os.tag == .linux or @import("builtin").os.tag == .openbsd or @import("builtin").os.tag == .windows;
        if (comptime full_server) {
            self.server.requestAcmeTlsReload();
            self.last_outcome = .reload_requested;
            dlog.log("onyx-server: acme renewal wrote certs for {s}; TLS reload requested on reactor 0\n", .{domain});
            if (self.acme.renewal_info) self.afterIssue(cert_path, &leaf, wake);
        } else {
            self.last_outcome = .failed;
            dlog.log("onyx-server: acme renewal wrote certs for {s} but TLS reload is unsupported on this platform\n", .{domain});
        }
    }

    fn fetchAdvice(self: *Service, leaf: *const Leaf, guard: LeafGuard) !acme_runner.RenewalInfo {
        const bundle = try std.Io.Dir.cwd().readFileAlloc(self.io, self.acme.ca_bundle_path, self.allocator, .limited(@intCast(self.acme.ca_bundle_max_bytes)));
        defer self.allocator.free(bundle);
        var anchors = try acme_cli.loadTrustAnchors(self.allocator, bundle);
        defer freeTrustAnchors(self.allocator, &anchors);
        return acme_runner.RenewalInfo.fetch(self.allocator, self.io, self.acme, anchors.items, leaf.id[0..leaf.id_len], guard);
    }

    // The local threshold always wins. Leave time for DNS and two bounded
    // TLS exchanges before either an appointment or the local deadline.
    fn consult(self: *Service, path: []const u8, leaf: *const Leaf, wake: *i64) !bool {
        if (!self.advice.forLeaf(leaf.hash)) self.advice = .{};
        const cutoff = leaf.not_after - @as(i64, self.acme.renew_before_days) * seconds_per_day;
        var now = tls_clock.realtimeUnixSeconds() orelse return error.ClockUnavailable;
        var mono = platform.monotonicMillisChecked() orelse return error.ClockUnavailable;
        const first_due = if (self.advice.hasWindow()) @min(cutoff, self.advice.due_unix) else cutoff;
        if (now >= first_due) return true;
        if (leaf.id_len > 0 and mono >= self.advice.next_poll_ms and first_due - now > 60) {
            const guard = LeafGuard{ .service = self, .cert_path = path, .hash = leaf.hash, .cutoff = cutoff };
            const result = self.fetchAdvice(leaf, guard);
            try guard.current();
            now = tls_clock.realtimeUnixSeconds() orelse return error.ClockUnavailable;
            mono = platform.monotonicMillisChecked() orelse return error.ClockUnavailable;
            if (now >= cutoff) return true;
            if (result) |info| {
                self.advice.accept(leaf.hash, info, mono, self.io);
                dlog.log("onyx-server: acme renewal advisory accepted\n", .{});
            } else |err| {
                self.advice.deferPoll(leaf.hash, mono, err);
                dlog.log("onyx-server: acme renewal advisory unavailable, retaining renewal schedule\n", .{});
            }
        }
        if (self.advice.hasWindow() and self.advice.due_unix <= now) return true;
        wake.* = self.advice.deadline(cutoff, now, mono);
        return false;
    }

    fn afterIssue(self: *Service, path: []const u8, previous: *const Leaf, wake: *i64) void {
        self.advice = .{};
        const leaf = readLeaf(self.allocator, self.io, path, self.acme.domain) catch return;
        if (std.mem.eql(u8, &leaf.hash, &previous.hash)) return;
        // Never recursively place another order, even if a new leaf is
        // already due. Preserve the normal issuance retry interval.
        _ = self.consult(path, &leaf, wake) catch return;
    }

    fn runIssue(self: *Service, domain: []const u8, cert_path: []const u8, key_path: []const u8, previous: *const Leaf) !bool {
        const guard = LeafGuard{ .service = self, .cert_path = cert_path, .hash = previous.hash, .cutoff = previous.not_after };
        if (self.acme.renewal_info) try guard.current();
        const bundle_text = try std.Io.Dir.cwd().readFileAlloc(self.io, self.acme.ca_bundle_path, self.allocator, .limited(@intCast(self.acme.ca_bundle_max_bytes)));
        defer self.allocator.free(bundle_text);

        var anchors = try acme_cli.loadTrustAnchors(self.allocator, bundle_text);
        defer freeTrustAnchors(self.allocator, &anchors);
        if (anchors.items.len == 0) return error.NoTrustAnchors;
        dlog.log("onyx-server: acme loaded {d} trust anchors from {s}\n", .{ anchors.items.len, self.acme.ca_bundle_path });

        // Persistent account key, separate from the per-renewal cert key.
        const derived_account_path = try acme_runner.defaultAccountKeyPath(self.allocator, key_path);
        defer self.allocator.free(derived_account_path);
        const account_path = self.acme.account_key_path orelse derived_account_path;
        try acme_runner.checkAccountKeyPath(account_path, cert_path, key_path);
        var account = try acme_runner.loadOrCreateAccountKey(self.io, std.Io.Dir.cwd(), account_path);
        defer account.wipe();
        if (account.created) {
            dlog.log("onyx-server: acme created account key {s}; registering a new ACME account (RFC 8555 §7.3)\n", .{account_path});
        }
        var cert_key = ecdsa_p256.generate(self.io);
        defer ecdsa_p256.wipeKeyPair(&cert_key);

        var store = http01.TokenStore.init(self.allocator);
        defer store.deinit();
        var challenge: ?listener.ChallengeServer = null;
        defer if (challenge) |*c| c.shutdown();
        if (self.acme.challenge == .http_01) {
            challenge = try listener.ChallengeServer.initWithConfig(&store, self.acme.challenge_port, .{
                .listen_backlog = @intCast(self.acme.http01_listen_backlog),
                .accept_poll_ms = self.acme.http01_accept_poll_ms,
                .conn_read_timeout_sec = self.acme.http01_conn_read_timeout_sec,
            });
            // spawn() shuts the listener down itself on failure.
            challenge.?.spawn() catch |err| {
                challenge = null;
                return err;
            };
            dlog.log("onyx-server: acme HTTP-01 listener on 127.0.0.1:{d}\n", .{challenge.?.port});
        }

        const domains = [_][]const u8{domain};
        var contacts_storage: [1][]const u8 = undefined;
        const contacts: []const []const u8 = if (self.acme.contact) |contact| blk: {
            contacts_storage[0] = contact;
            break :blk contacts_storage[0..1];
        } else &.{};

        const result = try acme_runner.issue(self.allocator, self.io, .{
            .directory_url = self.acme.directory_url,
            .domains = &domains,
            .predecessor_guard = if (self.acme.renewal_info) .{ .ctx = &guard, .checkFn = LeafGuard.checkPredecessor } else null,
            .replaces = if (self.acme.renewal_info and !account.created and previous.id_len != 0 and
                self.advice.forLeaf(previous.hash) and self.advice.hasWindow()) previous.id[0..previous.id_len] else null,
            .contacts = contacts,
            .trust_anchors = anchors.items,
            .cert_out_path = cert_path,
            .key_out_path = key_path,
            .max_steps = self.acme.max_steps,
            .debug = self.acme.debug,
            .max_response_bytes = @intCast(self.acme.max_response_bytes),
            .error_body_preview_bytes = @intCast(self.acme.error_body_preview_bytes),
            .resolv_conf_max_bytes = @intCast(self.acme.resolv_conf_max_bytes),
            .dns_port = self.acme.dns_port,
            .challenge = self.acme.challenge,
            .dns_hook = if (self.acme.dns_hook) |h| .{ .path = h, .timeout_ms = self.acme.dns_hook_timeout_ms } else null,
            .dns_propagation_delay_ms = self.acme.dns_propagation_delay_ms,
            .tls_alpn01_store = &self.tls_alpn01,
        }, account.key_pair, cert_key, if (self.acme.challenge == .http_01) &store else null, null);
        return result.cert_written;
    }
};

fn sleepInterruptible(total_ms: u64, stop_flag: *std.atomic.Value(bool)) bool {
    var remaining = total_ms;
    while (remaining > 0) {
        if (stop_flag.load(.acquire)) return false;
        const chunk = @min(remaining, wake_poll_ms);
        sleepMs(@intCast(chunk));
        remaining -= chunk;
    }
    return !stop_flag.load(.acquire);
}

fn sleepMs(ms: u32) void {
    if (comptime @import("builtin").os.tag != .linux) return @import("os_runtime.zig").sleepMillis(ms);
    var req = linux.timespec{ .sec = @divTrunc(ms, 1000), .nsec = @as(isize, ms % 1000) * 1_000_000 };
    _ = linux.nanosleep(&req, null);
}

const Leaf = struct {
    not_after: i64,
    hash: [32]u8 = @splat(0),
    id: [128]u8 = undefined,
    id_len: usize = 0,

    fn parse(der: []const u8, renewal_domain: ?[]const u8) !Leaf {
        const cert = try x509.parse(der);
        var result = Leaf{ .not_after = cert.not_after.epoch_seconds };
        const domain = renewal_domain orelse return result;
        std.crypto.hash.sha2.Sha256.hash(der, &result.hash, .{});
        // Only disclose a CertID for the configured DNS identifier. In
        // particular, an unrelated manually installed leaf is not a renewal.
        for (cert.san_dns[0..cert.san_dns_count]) |dns| {
            if (std.ascii.eqlIgnoreCase(dns, domain)) break;
        } else return result;
        const key_id = (x509.authorityKeyIdentifier(der) catch null) orelse return result;
        const id = ari.certId(&result.id, key_id, cert.serial_der) catch return result;
        result.id_len = id.len;
        return result;
    }
};

fn readLeaf(allocator: std.mem.Allocator, io: std.Io, cert_path: []const u8, renewal_domain: ?[]const u8) !Leaf {
    const raw = try std.Io.Dir.cwd().readFileAlloc(io, cert_path, allocator, .limited(max_cert_file_bytes));
    defer allocator.free(raw);
    if (!isPem(raw)) return Leaf.parse(raw, renewal_domain);
    const der_buf = try allocator.alloc(u8, raw.len);
    defer allocator.free(der_buf);
    return Leaf.parse(try pem.decode(raw, "CERTIFICATE", der_buf), renewal_domain);
}

pub fn certFileLeafNotAfterUnix(allocator: std.mem.Allocator, io: std.Io, cert_path: []const u8) !i64 {
    return (try readLeaf(allocator, io, cert_path, null)).not_after;
}

const LeafGuard = struct {
    service: *Service,
    cert_path: []const u8,
    hash: [32]u8,
    cutoff: i64,

    fn current(self: LeafGuard) !void {
        if (self.service.stop_flag.load(.acquire)) return error.Stopped;
        const actual = try readLeaf(self.service.allocator, self.service.io, self.cert_path, self.service.acme.domain);
        if (!std.mem.eql(u8, &self.hash, &actual.hash)) return error.Replaced;
    }

    fn checkPredecessor(ctx: *const anyopaque) anyerror!void {
        const guard: *const LeafGuard = @ptrCast(@alignCast(ctx));
        try guard.current();
    }

    pub fn check(self: LeafGuard) !void {
        try self.current();
        const now = tls_clock.realtimeUnixSeconds() orelse return error.ClockUnavailable;
        if (now >= self.cutoff) return error.LocalRenewalDue;
    }
};

fn isPem(bytes: []const u8) bool {
    return std.mem.indexOf(u8, bytes, "-----BEGIN") != null;
}

fn freeTrustAnchors(allocator: std.mem.Allocator, anchors: *std.ArrayList([]u8)) void {
    for (anchors.items) |anchor| allocator.free(anchor);
    anchors.deinit(allocator);
}

test "ACME ARI keeps the appointment for an unchanged window and honors earlier local deadlines" {
    const hash: [32]u8 = @splat(1);
    var advice: Advice = .{};
    const info = acme_runner.RenewalInfo{ .window = .{ .start = 1000, .end = 1200 }, .retry_seconds = 60 };
    advice.accept(hash, info, 10, std.testing.io);
    try advice.validate();
    const due = advice.due_unix;
    try std.testing.expect(due >= 1000 and due < 1200);
    try std.testing.expectEqual(@as(i64, 60010), advice.deadline(1500, 900, 10));
    try std.testing.expectEqual(@as(i64, 10010), advice.deadline(910, 900, 10));
    try std.testing.expectEqual(@as(i64, 1010), advice.deadline(1400, due - 1, 10));
    advice.accept(hash, info, 60010, std.testing.io);
    try std.testing.expectEqual(due, advice.due_unix);
    try std.testing.expectEqual(@as(i64, 120010), advice.next_poll_ms);
    advice.accept(hash, .{ .window = .{ .start = 1, .end = 2 }, .retry_seconds = 120 }, 70000, std.testing.io);
    try std.testing.expectEqual(@as(i64, 1), advice.due_unix);
    try std.testing.expectEqual(@as(i64, 70000), advice.deadline(1400, 900, 70000));
}

test "ACME ARI refresh failures preserve an appointment, back off and reset for another leaf" {
    const hash: [32]u8 = @splat(1);
    var advice: Advice = .{};
    advice.accept(hash, .{ .window = .{ .start = 42, .end = 43 }, .retry_seconds = 60 }, 100, std.testing.io);
    for ([_]i64{ 60, 120, 240, 480, 960, 1920, 3840, 21600, 21600 }) |secs| {
        advice.deferPoll(hash, 1000, error.RecvTimeout);
        try advice.validate();
        try std.testing.expectEqual(@as(i64, 42), advice.due_unix);
        try std.testing.expectEqual(1000 + secs * 1000, advice.next_poll_ms);
    }
    const other: [32]u8 = @splat(2);
    advice.deferPoll(other, 2000, error.TemporaryServerError);
    try advice.validate();
    try std.testing.expectEqual(@as(u8, 1), advice.failures);
    try std.testing.expect(!advice.hasWindow() and !advice.forLeaf(hash));
    advice.deferPoll(other, 3000, error.InvalidWindow);
    try std.testing.expectEqual(@as(i64, 21603000), advice.next_poll_ms);
    advice.accept(other, .{ .window = .{ .start = 123, .end = 124 }, .retry_seconds = 86400 }, std.math.maxInt(i64) - 1, std.testing.io);
    try std.testing.expectEqual(@as(u8, 0), advice.failures);
    try std.testing.expectEqual(std.math.maxInt(i64), advice.next_poll_ms);
}

test "ACME ARI only the exact current leaf can make an early renewal due" {
    var server: server_mod.Server = undefined;
    const tls: config_format.Config.Tls = .{};
    var svc = Service.init(std.testing.allocator, std.testing.io, &server, .{ .enabled = true, .renewal_info = true, .renew_before_days = 1 }, &tls);
    const now = tls_clock.realtimeUnixSeconds() orelse return error.SkipZigTest;
    var leaf = Leaf{ .hash = @splat(3), .not_after = now + 45 * seconds_per_day };
    svc.advice.accept(leaf.hash, .{ .window = .{ .start = now - 2, .end = now - 1 }, .retry_seconds = 600 }, 1, std.testing.io);
    var wake: i64 = std.math.maxInt(i64);
    try std.testing.expect(try svc.consult("unused", &leaf, &wake));
    leaf.hash = @splat(4);
    try std.testing.expect(!try svc.consult("unused", &leaf, &wake));
    try std.testing.expectEqualDeep(Advice{}, svc.advice);
    try std.testing.expect(wake > platform.monotonicMillis());
    leaf.id_len = 1;
    leaf.not_after = now - 1;
    try std.testing.expect(try svc.consult("unused", &leaf, &wake));
    try std.testing.expectEqualDeep(Advice{}, svc.advice);
}

test "shouldRenew: due inside threshold and at the boundary" {
    const now: i64 = 1_700_000_000;
    const thirty_days = 30 * seconds_per_day;

    try std.testing.expect(shouldRenew(now + thirty_days - 1, now, 30));
    try std.testing.expect(shouldRenew(now + thirty_days, now, 30));
    try std.testing.expect(!shouldRenew(now + thirty_days + 1, now, 30));
}

test "shouldRenew: expired leaves are due" {
    const now: i64 = 1_700_000_000;

    try std.testing.expect(shouldRenew(now, now, 30));
    try std.testing.expect(shouldRenew(now - 1, now, 30));
}

test "shouldRenew: handles large timestamps without addition overflow" {
    const not_after = std.math.maxInt(i64);

    try std.testing.expect(shouldRenew(not_after, not_after - seconds_per_day, 1));
    try std.testing.expect(!shouldRenew(not_after, not_after - (2 * seconds_per_day), 1));
}

test "Windows ACME renewal worker starts and joins without a certificate path" {
    if (comptime @import("builtin").os.tag != .windows) return error.SkipZigTest;
    const server = try std.testing.allocator.create(server_mod.Server);
    defer std.testing.allocator.destroy(server);
    const tls: config_format.Config.Tls = .{};
    var service = Service.init(std.testing.allocator, std.testing.io, server, .{ .enabled = true }, &tls);
    try service.startChecked();
    defer service.stop();
    try std.testing.expect(service.thread != null);
    try std.testing.expectError(error.AlreadyStarted, service.startChecked());
    const start = platform.monotonicMillis();
    service.stop();
    try std.testing.expect(platform.monotonicMillis() - start < 2000);
    try std.testing.expect(service.thread == null);
    try std.testing.expect(service.runtime.entered.load(.acquire));
    try std.testing.expect(service.runtime.exited.load(.acquire));
}

test "certFileLeafNotAfterUnix reads the leaf expiry from a PEM certificate file" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const Ed25519 = std.crypto.sign.Ed25519;
    const allocator = std.testing.allocator;
    const expected_not_after: i64 = 1_735_689_599;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x88)));
    var der_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&der_buf, .{
        .common_name = "acme.test",
        .not_before = 1_704_067_200,
        .not_after = expected_not_after,
        .serial = &.{ 0x88, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"acme.test"},
        .is_ca = true,
    });

    var pem_buf: [4096]u8 = undefined;
    const cert_pem = try pem.encode(&pem_buf, "CERTIFICATE", der);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "leaf.pem", .data = cert_pem });
    const path = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/leaf.pem", .{tmp.sub_path});
    defer allocator.free(path);

    try std.testing.expectEqual(expected_not_after, try certFileLeafNotAfterUnix(allocator, std.testing.io, path));
}

test {
    std.testing.refAllDecls(@This());
}

pub const Execution = enum(u8) { unstarted = 0, paused = 1 };
pub const Outcome = enum(u8) { none = 0, skipped = 1, not_due = 2, failed = 3, not_written = 4, reload_requested = 5 };
pub const Snapshot = struct {
    config_digest: [32]u8,
    next_check_ms: i64,
    completed_checks: u64,
    last_outcome: Outcome,
    captured_monotonic_ms: i64,
    execution: Execution,
    advice: ?Advice = null,
    pub fn validate(self: *const Snapshot, acme: config_format.Config.Acme, tls: *const config_format.Config.Tls) !void {
        try validateConfig(acme);
        if (acme.renewal_info != (self.advice != null)) return error.ConfigMismatch;
        if (self.advice) |advice| try advice.validateAt(self.captured_monotonic_ms, self.completed_checks);
        if (self.next_check_ms < 0 or self.captured_monotonic_ms < 0 or (self.completed_checks == 0 and self.last_outcome != .none)) return error.InvalidSnapshot;
        if (!std.mem.eql(u8, &self.config_digest, &try configDigest(acme, tls))) return error.ConfigMismatch;
    }
};
fn validateConfig(acme: config_format.Config.Acme) !void {
    if (acme.check_interval_ms == 0 or acme.check_interval_ms > std.math.maxInt(i64) or acme.http01_accept_poll_ms == 0 or
        acme.http01_conn_read_timeout_sec == 0 or acme.max_steps == 0 or acme.max_response_bytes == 0 or
        acme.ca_bundle_max_bytes == 0 or acme.resolv_conf_max_bytes == 0 or acme.http01_listen_backlog > std.math.maxInt(u31)) return error.InvalidConfig;
    if (acme.challenge == .dns_01) {
        const hook = acme.dns_hook orelse return error.InvalidConfig;
        if (!std.fs.path.isAbsolute(hook) or acme.dns_hook_timeout_ms == 0) return error.InvalidConfig;
    }
    if (acme.account_key_path) |p| if (p.len == 0) return error.InvalidConfig;
}

/// `Config.Acme` fields added after the version-1 companion digest. They are
/// hashed only when they differ from their defaults, so a deployment that does
/// not use them keeps the exact digest an older binary computed and a Helix
/// handoff across the upgrade still validates (`Snapshot.validate`); setting
/// any of them changes the digest, which correctly refuses a handoff to or
/// from a binary that would ignore them.
const post_v1_acme_fields = [_][]const u8{
    "renewal_info",
    "account_key_path",
    "challenge",
    "dns_hook",
    "dns_hook_timeout_ms",
    "dns_propagation_delay_ms",
};

fn isPostV1AcmeField(comptime name: []const u8) bool {
    inline for (post_v1_acme_fields) |f| if (comptime std.mem.eql(u8, f, name)) return true;
    return false;
}

fn fieldIsDefault(comptime name: []const u8, value: anytype) bool {
    const default = @field(config_format.Config.Acme{}, name);
    return switch (@typeInfo(@TypeOf(value))) {
        .optional => if (value) |v| (if (default) |d| std.mem.eql(u8, v, d) else false) else default == null,
        else => value == default,
    };
}

pub fn configDigest(acme: config_format.Config.Acme, tls: *const config_format.Config.Tls) ![32]u8 {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("onyx/companion/acme/config/1");
    // Version-1 fields, in declaration order (identical bytes to hashing the
    // version-1 struct whole).
    inline for (@typeInfo(config_format.Config.Acme).@"struct".field_names) |name| {
        if (comptime isPostV1AcmeField(name)) continue;
        try runtime_pause.hashConfigValue(&hash, @field(acme, name));
    }
    try runtime_pause.hashOptional(&hash, tls.cert_path);
    try runtime_pause.hashOptional(&hash, tls.key_path);
    inline for (post_v1_acme_fields) |name| {
        if (!fieldIsDefault(name, @field(acme, name))) {
            hash.update("onyx/companion/acme/config/ext/");
            hash.update(name);
            try runtime_pause.hashConfigValue(&hash, @field(acme, name));
        }
    }
    return hash.finalResult();
}

test "acme configDigest is unchanged for default post-v1 fields and covers them when set" {
    // Version-1 field layout, verbatim, hashed the way the previous binary did.
    const V1 = struct {
        enabled: bool,
        directory_url: []const u8,
        domain: ?[]const u8,
        contact: ?[]const u8,
        renew_before_days: u16,
        check_interval_ms: u64,
        ca_bundle_path: []const u8,
        ca_bundle_max_bytes: u64,
        challenge_port: u16,
        max_steps: u32,
        debug: bool,
        max_response_bytes: u64,
        error_body_preview_bytes: u64,
        resolv_conf_max_bytes: u64,
        dns_port: u16,
        http01_listen_backlog: u32,
        http01_accept_poll_ms: u32,
        http01_conn_read_timeout_sec: u32,
    };
    const tls: config_format.Config.Tls = .{ .cert_path = "/c.pem", .key_path = "/k.pem" };
    var acme: config_format.Config.Acme = .{ .enabled = true, .domain = "irc.example.test", .contact = "mailto:a@b" };
    var v1: V1 = undefined;
    inline for (@typeInfo(V1).@"struct".field_names) |name| @field(v1, name) = @field(acme, name);
    var legacy = std.crypto.hash.sha2.Sha256.init(.{});
    legacy.update("onyx/companion/acme/config/1");
    try runtime_pause.hashConfigValue(&legacy, v1);
    try runtime_pause.hashOptional(&legacy, tls.cert_path);
    try runtime_pause.hashOptional(&legacy, tls.key_path);
    const base = try configDigest(acme, &tls);
    try std.testing.expectEqualSlices(u8, &legacy.finalResult(), &base);

    acme.renewal_info = true;
    try std.testing.expect(!std.mem.eql(u8, &base, &try configDigest(acme, &tls)));
    acme.renewal_info = false;
    acme.challenge = .dns_01;
    const with_challenge = try configDigest(acme, &tls);
    try std.testing.expect(!std.mem.eql(u8, &base, &with_challenge));
    acme.dns_hook = "/usr/local/bin/hook";
    try std.testing.expect(!std.mem.eql(u8, &with_challenge, &try configDigest(acme, &tls)));
    acme = .{ .enabled = true, .domain = "irc.example.test", .contact = "mailto:a@b", .account_key_path = "/k/acct.pem" };
    try std.testing.expect(!std.mem.eql(u8, &base, &try configDigest(acme, &tls)));
}

test "acme validateConfig requires an absolute dns_hook for dns-01" {
    var acme: config_format.Config.Acme = .{ .enabled = true, .challenge = .dns_01 };
    try std.testing.expectError(error.InvalidConfig, validateConfig(acme));
    acme.dns_hook = "relative/hook";
    try std.testing.expectError(error.InvalidConfig, validateConfig(acme));
    acme.dns_hook = "/usr/local/bin/hook";
    try validateConfig(acme);
    acme.account_key_path = "";
    try std.testing.expectError(error.InvalidConfig, validateConfig(acme));
    try validateConfig(.{ .enabled = true, .challenge = .tls_alpn_01 });
}

test "companion runtime acme retained worker carries deadline and actual skipped outcome" {
    // Missing domain exercises the actual source checkOnce skip path without
    // any file/network/Server access. No successful issuance/reload is claimed.
    var server: server_mod.Server = undefined;
    const tls: config_format.Config.Tls = .{};
    const acme: config_format.Config.Acme = .{ .enabled = true };
    var service = Service.init(std.testing.allocator, std.testing.io, &server, acme, &tls);
    service.checkOnce();
    service.completed_checks = 1;
    const original_deadline = service.next_check_ms;
    try service.prepareColdResources(std.testing.io);
    const specs = [_]runtime_pause.start_gate.ParticipantSpec{.{ .kind = .acme, .instance = 0, .owner_identity = &service }};
    const gate = runtime_pause.start_gate.create(std.testing.allocator, std.testing.io, &specs) catch |err| {
        service.stop();
        return err;
    };
    defer {
        service.requestStopAndWake();
        if (gate.view.inspect().phase == .preparing) gate.control.cancelAllAndJoin() else gate.control.joinAll();
        service.detachAfterJoined() catch unreachable;
        service.stop();
        gate.control.destroyJoined();
    }
    const token = try service.requestPause(1);
    try service.prepareDormantWorker(gate.control, gate.view, try gate.view.slot(.acme, 0, &service));
    try gate.control.awaitAllParked(std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    gate.control.releaseAll();
    try service.awaitPaused(token, std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    try service.requireActivated();
    var carry = try service.capturePaused(token);
    try std.testing.expectEqual(original_deadline, carry.next_check_ms);
    try std.testing.expectEqual(Outcome.skipped, carry.last_outcome);
    try std.testing.expectEqual(@as(u64, 1), carry.completed_checks);
    var restored = Service.init(std.testing.allocator, std.testing.io, &server, acme, &tls);
    try restored.restoreSnapshot(&carry);
    try std.testing.expectEqual(original_deadline, restored.next_check_ms);
    try std.testing.expectEqual(Outcome.skipped, restored.last_outcome);
    carry.next_check_ms = -1;
    try std.testing.expectError(error.InvalidSnapshot, restored.restoreSnapshot(&carry));
    try std.testing.expectEqual(original_deadline, restored.next_check_ms);
    carry.next_check_ms = original_deadline;
    var changed = acme;
    changed.http01_listen_backlog += 1;
    try std.testing.expectError(error.ConfigMismatch, carry.validate(changed, &tls));
    carry.completed_checks = 0;
    try std.testing.expectError(error.InvalidSnapshot, carry.validate(acme, &tls));
}

test "acme cold-started worker with a bound clock parks for Helix and resumes" {
    // Linux/OpenBSD Helix path: main.zig binds the pause clock, then start()
    // spawns a plain thread (no Gate). The upgrade must be able to park it at
    // a complete-operation boundary and resume it if the upgrade aborts.
    var server: server_mod.Server = undefined;
    const tls: config_format.Config.Tls = .{};
    const acme: config_format.Config.Acme = .{ .enabled = true };
    var service = Service.init(std.testing.allocator, std.testing.io, &server, acme, &tls);
    // A fresh worker checks soon after boot instead of a full interval later,
    // so frequent reloads cannot postpone renewal indefinitely.
    try std.testing.expect(service.next_check_ms - platform.monotonicMillis() <= @as(i64, @intCast(initial_check_delay_ms)));
    try service.prepareColdResources(std.testing.io);
    try service.startChecked();
    defer service.stop();

    const token = try service.requestPause(1);
    try service.awaitPaused(token, std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromMilliseconds(10_000) }));
    const snapshot = try service.capturePaused(token);
    try std.testing.expectEqual(Execution.paused, snapshot.execution);
    try service.resumePaused(token);

    // A second upgrade attempt after the resume parks again. Departure from the
    // boundary is asynchronous; until the worker has left it a new request is
    // refused as Busy (a real retry arrives much later), so poll for it.
    const again = blk: {
        var attempts: usize = 0;
        while (true) : (attempts += 1) {
            break :blk service.requestPause(2) catch |err| {
                if (err != error.Busy or attempts >= 500) return err;
                sleepMs(10);
                continue;
            };
        }
    };
    try service.awaitPaused(again, std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromMilliseconds(10_000) }));
    try service.resumePaused(again);
}
