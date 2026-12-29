// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Transactional TLS certificate/SNI/ECH/OCSP/WebTransport reload extracted
//! from `server.zig`.

const std = @import("std");
const builtin = @import("builtin");
const server_mod = @import("../server.zig");
const config_format = @import("../config_format.zig");
const tls_certs = @import("../tls_certs.zig");
const tls_ech_load = @import("../tls_ech_load.zig");
const managed_ocsp = @import("../ocsp_staple.zig");
const managed_wt = @import("../webtransport_listener.zig");
const native_windows_tls_proof = @import("../helix/native_windows_tls_proof.zig");
const runtime_pause = @import("../runtime_pause.zig");
const tls_server = @import("../../crypto/tls_server.zig");
const ecdsa_p256 = @import("../../crypto/ecdsa_p256.zig");
const ocsp = @import("../../crypto/ocsp.zig");

const platform = server_mod.platform;
const srvLog = server_mod.srvLog;
const tls_sni_ech_hot_reload = server_mod.tls_sni_ech_hot_reload;
const RetiredTlsGeneration = server_mod.RetiredTlsGeneration;
const TlsSniGeneration = server_mod.TlsSniGeneration;

pub fn pruneRetiredTlsGenerations(self: anytype) void {
    var index: usize = 0;
    while (index < self.reload_tls_retired.items.len) {
        if (self.tlsGenerationBorrowed(&self.reload_tls_retired.items[index])) {
            index += 1;
        } else {
            var retired = self.reload_tls_retired.orderedRemove(index);
            retired.deinit(self.allocator);
        }
    }
}

pub fn reloadTlsCertsLocked(
    self: anytype,
    io: std.Io,
    tls: *const config_format.Config.Tls,
    unchanged_tls_proven: bool,
    scope: @TypeOf(self.*).TlsReloadScope,
) !@TypeOf(self.*).TlsReloadOutcome {
    const Server = @TypeOf(self.*);

    // Mirror the boot gate in main.zig: only [tls] enabled nodes load certs.
    if (!tls.enabled or self.config.tls_cert_chain.len == 0) return .not_configured;

    // Load + validate the new material BEFORE touching any live field, so a
    // failure cannot leave the listener half-swapped.
    const tls_options: tls_certs.Options = .{
        .enabled = true,
        .cert_path = tls.cert_path,
        .key_path = tls.key_path,
        .dns_name = tls.dns_name,
    };
    var loaded = if (builtin.os.tag == .windows and self.config.webtransport_port != 0)
        try tls_certs.loadOrBootstrapWebTransport(self.allocator, io, tls_options)
    else
        try tls_certs.loadOrBootstrap(self.allocator, io, tls_options);
    errdefer loaded.deinit(self.allocator);
    try Server.validateReloadedChain(loaded.cert_chain);
    try native_windows_tls_proof.validateIdentity(native_windows_tls_proof.fromLoaded(&loaded));

    // A REHASH that only changes live limits must not rotate the TLS
    // generation just because it re-read the same on-disk certificate.
    // Active QUIC streams cannot release WebTransport's old generation;
    // exact material equality lets them continue without a pause or swap.
    // Do this before minting an unrelated TLS 1.2 side leaf, and retain
    // the existing OCSP view and all server-owned generation custody.
    if (builtin.os.tag == .windows and self.config.webtransport_port != 0 and
        tls.cert_path != null and tls.key_path != null)
    {
        const serving = try self.windowsServingTlsSnapshot();
        const disk_digest = try native_windows_tls_proof.digestLoaded(&loaded);
        const serving_digest = try native_windows_tls_proof.digest(serving.default);
        if (native_windows_tls_proof.equal(disk_digest, serving_digest)) {
            loaded.deinit(self.allocator);
            return .unchanged;
        }
    }

    // Resolve the hardened TLS 1.2 leg the same way main.zig does at boot:
    // an ECDSA-P256 or RSA leaf serves 1.2 natively (reusing the 1.3 chain);
    // an Ed25519 leaf needs a freshly-minted ECDSA-P256 leaf for the 1.2 leg.
    // Only mint the side leaf when the node already had a 1.2 leg configured.
    const want_tls12 = self.config.tls12_cert_chain.len != 0;
    var new_tls12: ?tls_certs.Tls12 = null;
    errdefer if (new_tls12) |*t| t.deinit(self.allocator);
    var tls12_chain: []const []const u8 = &.{};
    var tls12_key: ?ecdsa_p256.KeyPair = null;
    if (want_tls12) {
        switch (loaded.key_kind) {
            .ecdsa_p256 => {
                tls12_chain = loaded.cert_chain;
                tls12_key = loaded.ecdsa_p256_signing_key;
            },
            .rsa => {
                tls12_chain = loaded.cert_chain;
                // 1.2 RSA leg signs with the shared tls_rsa_signing_key (set below).
            },
            .ed25519, .mldsa => {
                new_tls12 = try tls_certs.bootstrapTls12(self.allocator, io, tls.dns_name);
                tls12_chain = new_tls12.?.cert_chain;
                tls12_key = new_tls12.?.key;
            },
        }
    }

    // `[[tls.sni]]` and `[[tls.ech_keys]]` reload in the same transaction as
    // the default leaf: every entry is loaded and the complete candidate is
    // proven by constructing a TLS engine from it before anything is
    // published, so one bad file keeps the whole current set serving.
    // Native Windows keeps them as static Helix-proof inputs (restart).
    // A default-only (ACME) reload keeps the serving SNI/ECH generations
    // and proves the new default certificate against them.
    const swap_sni_ech = tls_sni_ech_hot_reload and scope == .with_sni_ech;
    var new_sni: ?TlsSniGeneration = null;
    errdefer if (new_sni) |*g| g.deinit(self.allocator);
    var new_ech: ?tls_ech_load.Loaded = null;
    errdefer if (new_ech) |*e| e.deinit(self.allocator);
    if (swap_sni_ech) {
        new_sni = self.loadTlsSniGeneration(io, tls) catch |err| {
            srvLog("onyx-server: TLS reload: [[tls.sni]] failed to load ({s}); keeping current certificates\n", .{@errorName(err)});
            return err;
        };
        new_ech = tls_ech_load.load(self.allocator, io, tls.ech_keys) catch |err| {
            srvLog("onyx-server: TLS reload: [[tls.ech_keys]] failed to load ({s}); keeping current certificates\n", .{@errorName(err)});
            return err;
        };
    }
    if (comptime tls_sni_ech_hot_reload) {
        var probe = try tls_server.Server.init(self.allocator, .{
            .cert_chain = loaded.cert_chain,
            .signing_key = loaded.signing_key,
            .ecdsa_p256_signing_key = loaded.ecdsa_p256_signing_key,
            .rsa_signing_key = loaded.rsa_signing_key,
            .sni_certs = if (new_sni) |g| g.certs else self.config.tls_sni_certs,
            .ech_keys = if (new_ech) |e| e.keys else self.config.tls_ech_keys,
            .ech_retry_config_list = if (new_ech) |e| e.retry_config_list else self.config.tls_ech_retry_config_list,
        });
        probe.deinit();
    }

    const still_servable_expiry: ?i64 = if (self.ocsp_staple_owned) |der|
        managed_ocsp.stapleValidUntilForChain(
            der,
            loaded.cert_chain,
            @divFloor(platform.realtimeMillis(), 1000),
            ocsp.default_staple_skew_seconds,
        )
    else
        null;
    const still_servable_staple: ?[]u8 = if (still_servable_expiry != null) self.ocsp_staple_owned else null;

    pruneRetiredTlsGenerations(self);
    const retiring = RetiredTlsGeneration{
        .primary = self.reload_tls_prev,
        .side = self.reload_tls12_prev,
        .sni = if (swap_sni_ech) self.reload_sni_prev else null,
        .ech = if (swap_sni_ech) self.reload_ech_prev else null,
    };
    const retain_retiring = self.tlsGenerationBorrowed(&retiring);
    if (retain_retiring) try self.reload_tls_retired.ensureUnusedCapacity(self.allocator, 1);

    // WebTransport owns its own QUIC TLS view. Park its pump and require
    // that no connection still borrows the old certificate before changing
    // the serving generation. A busy listener retries the reload later;
    // the ordinary TLS and QUIC views never diverge after publication.
    const windows_wt_owner: ?*managed_wt.WebTransportListener =
        if (builtin.os.tag == .windows and self.config.webtransport_port != 0)
            self.windows_webtransport_owner orelse return error.InvalidRuntime
        else
            null;
    var windows_wt_pause: ?runtime_pause.Token = null;
    defer if (windows_wt_owner) |owner| {
        if (windows_wt_pause) |token|
            owner.resumePaused(token) catch @panic("WebTransport TLS reload pause could not resume");
    };
    if (windows_wt_owner) |owner| {
        const epoch = std.math.add(u64, self.windows_webtransport_pause_epoch, 1) catch return error.InvalidRuntime;
        const token = try owner.requestPause(epoch);
        self.windows_webtransport_pause_epoch = epoch;
        windows_wt_pause = token;
        try owner.awaitPaused(token, std.Io.Clock.Timestamp.fromNow(io, .{
            .clock = .awake,
            .raw = .fromMilliseconds(2_000),
        }));
        const signing_key: @TypeOf(owner.tls.signing_key) =
            if (loaded.ecdsa_p256_signing_key) |key| .{ .ecdsa_p256 = key } else if (loaded.signing_key) |key| .{ .ed25519 = key } else if (loaded.rsa_signing_key) |key| .{ .rsa = key } else return error.InvalidRuntime;
        owner.replaceTlsPausedIdle(token, .{ .cert_chain = loaded.cert_chain, .signing_key = signing_key }) catch |err| {
            // Pathless WebTransport bootstrap mints a fresh leaf on every
            // reload. A proven cap-only REHASH has no TLS rotation intent:
            // if active QUIC still borrows the old view, keep it and the
            // generated TLS 1.2/OCSP generations exactly as they serve.
            // Other callers and all explicit disk material changes keep
            // the normal busy-owner refusal.
            if (err == error.ActiveQuicContinuityUnsupported and unchanged_tls_proven and
                tls.cert_path == null and tls.key_path == null)
            {
                if (new_ech) |*e| e.deinit(self.allocator);
                if (new_sni) |*g| g.deinit(self.allocator);
                if (new_tls12) |*side| side.deinit(self.allocator);
                loaded.deinit(self.allocator);
                return .unchanged;
            }
            return err;
        };
    }

    if (comptime builtin.os.tag == .linux) {
        if (self.linuxWebTransportOwner() != null) {
            const wt_signing_key: @TypeOf(self.linuxWebTransportOwner().?.tls.signing_key) = switch (loaded.key_kind) {
                .ecdsa_p256 => .{ .ecdsa_p256 = loaded.ecdsa_p256_signing_key orelse return error.InvalidRuntime },
                .ed25519 => .{ .ed25519 = loaded.signing_key orelse return error.InvalidRuntime },
                .rsa => .{ .rsa = loaded.rsa_signing_key orelse return error.InvalidRuntime },
                .mldsa => .{ .mldsa = loaded.mldsa_signing_key orelse return error.InvalidRuntime },
            };
            const wt_candidate: managed_wt.TlsConfig = .{ .cert_chain = loaded.cert_chain, .signing_key = wt_signing_key };
            if (!(try self.linux_webtransport.tlsMatches(wt_candidate))) {
                self.linux_webtransport.rotateTls(self.allocator, io, wt_candidate) catch |err| {
                    if (err == error.ActiveQuicContinuityUnsupported and unchanged_tls_proven and
                        tls.cert_path == null and tls.key_path == null)
                    {
                        if (new_ech) |*e| e.deinit(self.allocator);
                        if (new_sni) |*g| g.deinit(self.allocator);
                        if (new_tls12) |*side| side.deinit(self.allocator);
                        loaded.deinit(self.allocator);
                        return .unchanged;
                    }
                    return err;
                };
            }
        }
    }

    // Commit the live config after reserving any retired-generation custody.
    // The boot generation is main-owned and never freed here.
    self.config.tls_cert_chain = loaded.cert_chain;
    self.config.tls_signing_key = loaded.signing_key;
    self.config.tls_ecdsa_signing_key = loaded.ecdsa_p256_signing_key;
    self.config.tls_rsa_signing_key = loaded.rsa_signing_key;
    if (want_tls12) {
        self.config.tls12_cert_chain = tls12_chain;
        self.config.tls12_signing_key = tls12_key;
    }
    if (swap_sni_ech) {
        self.config.tls_sni_certs = new_sni.?.certs;
        self.config.tls_ech_keys = new_ech.?.keys;
        self.config.tls_ech_retry_config_list = new_ech.?.retry_config_list;
        self.reload_sni_prev = self.reload_sni;
        self.reload_ech_prev = self.reload_ech;
        self.reload_sni = new_sni;
        self.reload_ech = new_ech;
    }

    // Keep a generation older than `*_prev` for as long as any unfinished
    // TLS handshake still borrows it. The retired-list reservation above
    // makes this ownership transfer allocation-free after publication.
    if (retain_retiring) {
        self.reload_tls_retired.appendAssumeCapacity(retiring);
    } else {
        var unused = retiring;
        unused.deinit(self.allocator);
    }
    self.reload_tls_prev = self.reload_tls;
    self.reload_tls12_prev = self.reload_tls12;
    self.reload_tls = loaded;
    self.reload_tls12 = new_tls12;

    // An unchanged leaf can keep its still-valid response. A rotated or
    // expired leaf clears the active view and wakes the worker's retry lane;
    // it must not wait out the former certificate's refresh deadline.
    self.config.tls_ocsp_staple = still_servable_staple;
    self.ocsp_staple_valid_until_unix = still_servable_expiry orelse 0;
    self.ocsp_staple_validated_at_unix = std.math.minInt(i64);
    if (self.ocsp_worker != null and still_servable_staple == null)
        self.ocsp_staple_rejected.store(true, .release);
    return .reloaded;
}
