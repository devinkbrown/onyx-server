// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Reusable session drop, resume, reclaim, migration, group readiness, and replica convergence handlers
//! Extracted from `server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");

const ConnState = server_mod.ConnState;
const ListedSessionRevoke = server_mod.LinuxServer.ListedSessionRevoke;
const PeerNameSnapshot = server_mod.LinuxServer.PeerNameSnapshot;
const Reactor = server_mod.Reactor;
const SessionGroupTrustContext = server_mod.SessionGroupTrustContext;
const SessionMeshListTurn = server_mod.SessionMeshListTurn;
const SessionMeshPageCache = server_mod.SessionMeshPageCache;
const SessionReplicaConvergenceSource = server_mod.SessionReplicaConvergenceSource;
const SessionReplicaIdentity = server_mod.SessionReplicaIdentity;
const SessionReplicaNickCandidates = server_mod.SessionReplicaNickCandidates;
const SessionReplicaNickKey = server_mod.SessionReplicaNickKey;
const SessionReplicaRoute = server_mod.SessionReplicaRoute;
const builtin = server_mod.builtin;
const clientIdFromMonitor = server_mod.clientIdFromMonitor;
const client_model = server_mod.client_model;
const crypto_sign = server_mod.crypto_sign;
const default_reply_bytes = server_mod.default_reply_bytes;
const init = server_mod.LinuxServer.init;
const irc_line = server_mod.irc_line;
const list = server_mod.list;
const lockSpin = server_mod.lockSpin;
const mesh_clock_mod = server_mod.mesh_clock_mod;
const mesh_reclaim_ttl_ms = server_mod.LinuxServer.mesh_reclaim_ttl_ms;
const migration_relay = server_mod.migration_relay;
const monitorIdFromClient = server_mod.monitorIdFromClient;
const node_identity = server_mod.node_identity;
const node_short_id = server_mod.node_short_id;
const offer_retry_reuse = server_mod.offer_retry_reuse;
const s2s_link = server_mod.s2s_link;
const secured_s2s_link = server_mod.secured_s2s_link;
const server_doctor_cmd = server_mod.server_doctor_cmd;
const sessionTokenFromHex = server_mod.LinuxServer.sessionTokenFromHex;
const session_attachment_lease_ttl_ms = server_mod.LinuxServer.session_attachment_lease_ttl_ms;
const session_attachment_revoke = server_mod.session_attachment_revoke;
const session_group_durable = server_mod.session_group_durable;
const session_migrate = server_mod.session_migrate;
const session_reclaim_attachment = server_mod.session_reclaim_attachment;
const session_reclaim_mesh = server_mod.session_reclaim_mesh;
const session_replica_account_max = server_mod.session_replica_account_max;
const session_replica_dirty_retry_batch = server_mod.session_replica_dirty_retry_batch;
const session_replica_nick_max = server_mod.session_replica_nick_max;
const session_replica_refresh_interval_ms = server_mod.session_replica_refresh_interval_ms;
const session_replica_v2 = server_mod.session_replica_v2;
const session_resume_credential = server_mod.session_resume_credential;
const session_sid = server_mod.session_sid;
const sessions_mod = server_mod.sessions_mod;
const slotClientId = server_mod.LinuxServer.slotClientId;
const tokenIsNull = server_mod.LinuxServer.tokenIsNull;
const usermode = server_mod.usermode;
const workloadConnPeerKey = server_mod.LinuxServer.workloadConnPeerKey;
const worldIdFromClient = server_mod.worldIdFromClient;

pub fn handleSessionDrop(
    self: anytype,
    conn: *ConnState,
    account: []const u8,
    caller_cid: sessions_mod.ClientId,
    target: session_sid.DropTarget,
) !void {
    const account_sessions = self.sessions.copySessionsAlloc(self.allocator, account) catch {
        try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "could not snapshot the session list");
        return;
    };
    defer self.allocator.free(account_sessions);

    var buf: [default_reply_bytes]u8 = undefined;
    switch (target) {
        .ordinal => |idx| {
            const cached = conn.session_list_cache.lookup(self.session_list_epoch, account, idx) catch {
                try self.failReply(conn, "SESSION", "STALE_LIST", "SESSION LIST snapshot is no longer valid; list again");
                return;
            };
            const current = session_sid.resolveCachedRow(account_sessions, cached) catch {
                try self.failReply(conn, "SESSION", "STALE_LIST", "SESSION LIST snapshot is no longer valid; list again");
                return;
            };
            switch (self.revokeListedSessionRow(account, clientIdFromMonitor(caller_cid), current, .{ .ordinal = idx })) {
                .removed => {},
                .self_target => {
                    try self.failReply(conn, "SESSION", "CANNOT_DROP_CURRENT", "Cannot drop this connection; use LOGOUT or disconnect");
                    return;
                },
                .stale => {
                    try self.failReply(conn, "SESSION", "STALE_LIST", "Session changed; list again");
                    return;
                },
                .temporarily_unavailable => {
                    try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "Cross-reactor session revoke is temporarily unavailable");
                    return;
                },
            }
            // Keep ordinal numbering stable but erase the successfully
            // revoked row's token/AID immediately.
            conn.session_list_cache.invalidate(idx);
            const ok_line = std.fmt.bufPrint(&buf, "SESSION DROP #{d} ok", .{idx}) catch "SESSION DROP ok";
            try self.noticeTo(conn, ok_line);
        },
        .sid => |sid| {
            const matched = session_sid.matchSid(account_sessions, sid);
            const row = switch (matched) {
                .none => {
                    try self.failReply(conn, "SESSION", "NO_SUCH_SESSION", "No session matches that sid");
                    return;
                },
                .ambiguous => {
                    try self.failReply(conn, "SESSION", "AMBIGUOUS_SID", "Session sid is ambiguous; refuse to revoke");
                    return;
                },
                .unique => |value| value,
            };
            const current = session_sid.resolveCachedRow(account_sessions, row) catch {
                try self.failReply(conn, "SESSION", "STALE_LIST", "Session changed; list again");
                return;
            };
            switch (self.revokeListedSessionRow(account, clientIdFromMonitor(caller_cid), current, .{ .sid = sid })) {
                .removed => {},
                .self_target => {
                    try self.failReply(conn, "SESSION", "CANNOT_DROP_CURRENT", "Cannot drop this connection; use LOGOUT or disconnect");
                    return;
                },
                .stale => {
                    try self.failReply(conn, "SESSION", "STALE_LIST", "Session changed; list again");
                    return;
                },
                .temporarily_unavailable => {
                    try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "Cross-reactor session revoke is temporarily unavailable");
                    return;
                },
            }
            conn.session_list_cache.invalidateExact(row);
            const sid_hex = session_sid.formatSid(sid);
            const ok_line = std.fmt.bufPrint(&buf, "SESSION DROP sid={s} ok", .{sid_hex}) catch "SESSION DROP ok";
            try self.noticeTo(conn, ok_line);
        },
    }
}

/// A declared validated cohort is immutable replica issuer authority even
/// while authoring/readiness is disabled. Missing cached roots fail closed.
pub fn hasSessionReplicaCohort(self: anytype) bool {
    return self.relay_v2_activation_state.activation_epoch != 0 or
        self.config.relay_v2_activation_epoch != 0 or self.config.relay_v2_roster.len != 0;
}

pub fn currentOfferCohortStamp(self: anytype) offer_retry_reuse.CohortStamp {
    return .{
        .declared = hasSessionReplicaCohort(self),
        .epoch = self.relay_v2_activation_state.activation_epoch,
        .roster_digest = self.relay_v2_activation_state.roster_digest,
    };
}

/// This node's own retained `current_ready` receipt for exactly
/// `revision`, latest expiry first. Receipts are the publication path's
/// readiness evidence; a reused OFFER may skip only a receipt still live.
pub fn ownCurrentReadyReceipt(self: anytype, token: sessions_mod.Token, revision: session_replica_v2.Revision) ?offer_retry_reuse.OwnReceipt {
    var best: ?offer_retry_reuse.OwnReceipt = null;
    for (self.session_group_receipts) |receipt| if (receipt) |known| {
        if (known.node != self.config.node_id or known.status != .current_ready or
            !std.crypto.timing_safe.eql(sessions_mod.Token, known.token, token) or
            !known.offered.eql(revision)) continue;
        if (best == null or known.expires_at_ms > best.?.expires_at_ms)
            best = .{ .offered = known.offered, .expires_at_ms = known.expires_at_ms };
    };
    return best;
}

pub const ReplicaIssuerView = struct {
    declared: bool,
    epoch: u64,
    roots: []const [32]u8,

    pub fn allows(self: ReplicaIssuerView, key: [32]u8, origin: u64) bool {
        if (!self.declared) return true; // frozen no-cohort compatibility
        if (self.epoch == 0 or self.roots.len == 0) return false;
        if (node_short_id.shortId(node_identity.nodeIdFromPublicKey(key)) != origin) return false;
        // The validated cached roster already contains self. Do not let a
        // mutable runtime identity pointer add an issuer outside that cohort.
        var low: usize = 0;
        var high = self.roots.len;
        while (low < high) {
            const middle = low + (high - low) / 2;
            switch (std.mem.order(u8, &self.roots[middle], &key)) {
                .lt => low = middle + 1,
                .gt => high = middle,
                .eq => return true,
            }
        }
        return false;
    }
};

pub fn replicaIssuerView(self: anytype) ReplicaIssuerView {
    return .{ .declared = hasSessionReplicaCohort(self), .epoch = self.relay_v2_activation_state.activation_epoch, .roots = self.session_group_roster_keys };
}

pub fn sessionReplicaIssuerAllowed(self: anytype, key: [32]u8, origin: u64) bool {
    return replicaIssuerView(self).allows(key, origin);
}

pub fn sessionReplicaEntryTrusted(self: anytype, entry: *const session_replica_v2.Store.Entry) bool {
    const signed = session_replica_v2.decodeOffer(entry.wire) catch return false;
    return sessionReplicaIssuerAllowed(self, signed.signer, signed.offer.revision.origin_node);
}

pub fn sessionReplicaTrustedGet(self: anytype, token: session_replica_v2.Token) ?*const session_replica_v2.Store.Entry {
    const entry = self.session_replica_store.get(token) orelse return null;
    return if (sessionReplicaEntryTrusted(self, entry)) entry else null;
}

pub fn sessionReplicaTrustedOrigin(self: anytype, token: session_replica_v2.Token, origin: u64) ?*const session_replica_v2.Store.Entry {
    const entry = self.session_replica_store.getOrigin(token, origin) orelse return null;
    return if (sessionReplicaEntryTrusted(self, entry)) entry else null;
}

pub fn sessionReplicaTrustedIdentity(self: anytype, token: session_replica_v2.Token) ?*const session_replica_v2.Store.Entry {
    const entry = self.session_replica_store.bestIdentity(token) orelse return null;
    return if (sessionReplicaEntryTrusted(self, entry)) entry else null;
}

pub fn sessionReplicaTrustedLiveIdentity(self: anytype, token: session_replica_v2.Token, now: i64) ?*const session_replica_v2.Store.Entry {
    const entry = self.session_replica_store.bestLiveIdentity(token, now) orelse return null;
    return if (sessionReplicaEntryTrusted(self, entry)) entry else null;
}

pub fn sessionReplicaTrustedOriginNick(self: anytype, origin: u64, nick: []const u8, now: i64) error{Ambiguous}!?session_replica_v2.Store.LiveIdentity {
    const match = try self.session_replica_store.uniqueLiveOriginNick(origin, nick, now) orelse return null;
    return if (sessionReplicaEntryTrusted(self, match.entry)) match else null;
}

pub fn sessionReplicaTrustedLease(self: anytype, token: session_replica_v2.Token, origin: u64) ?*const session_replica_v2.Store.AttachmentLeaseEntry {
    const lease = self.session_replica_store.getAttachmentLease(token, origin) orelse return null;
    return if (sessionReplicaIssuerAllowed(self, lease.signer, lease.revision.origin_node)) lease else null;
}

pub fn sessionReplicaTrustedAttachedOther(self: anytype, token: session_replica_v2.Token, excluded: u64, now: i64) bool {
    if (self.session_replica_store.isQuarantined(token)) return false;
    var leases = @constCast(&self.session_replica_store.attachment_leases).iterator();
    while (leases.next()) |slot| {
        if (!std.crypto.timing_safe.eql(session_replica_v2.Token, slot.key_ptr.token, token) or slot.key_ptr.origin_node == excluded) continue;
        const lease = slot.value_ptr;
        if (lease.conflicted or !sessionReplicaIssuerAllowed(self, lease.signer, lease.revision.origin_node)) continue;
        const entry = sessionReplicaTrustedOrigin(self, token, slot.key_ptr.origin_node) orelse continue;
        if (entry.quarantine_until_ms != null or now > entry.expires_at_ms or lease.revision.compare(entry.revision) != .gt) continue;
        const signed = session_replica_v2.decodeOffer(entry.wire) catch continue;
        // Preserve the existing teardown semantics: lease expiry is only a
        // refresh hint; exact signed OFFER expiry bounds logical presence.
        if (std.crypto.timing_safe.eql([32]u8, lease.signer, signed.signer)) return true;
    }
    return false;
}

pub fn stagedSessionReplicaTrusted(self: anytype, store: *const session_replica_v2.Store, token: session_replica_v2.Token, entry: *const session_migrate.PendingMigrations.Entry) bool {
    if (!hasSessionReplicaCohort(self) and store.originCountForToken(token) == 0 and store.getTombstone(token) == null and !store.isQuarantined(token) and store.groupRevokeForToken(token) == null) return true;
    const authority = store.bestIdentity(token) orelse return false;
    if (!sessionReplicaEntryTrusted(self, authority)) return false;
    const revision = entry.replica_revision orelse return false;
    return revision.eql(authority.revision) and entry.replica_expires_at_ms == authority.expires_at_ms and
        std.ascii.eqlIgnoreCase(entry.account, authority.account) and std.mem.eql(u8, entry.snapshot, authority.snapshot);
}

pub fn validateInheritedReplicaIssuerTrust(self: anytype, store: *const session_replica_v2.Store, pending: ?*const session_migrate.PendingMigrations) !void {
    try validateReplicaIssuerView(replicaIssuerView(self), sessionGroupTrustContext(self), store, pending);
}

pub fn validateReplicaIssuerView(view: ReplicaIssuerView, trust: SessionGroupTrustContext, store: *const session_replica_v2.Store, pending: ?*const session_migrate.PendingMigrations) !void {
    if (!view.declared) return;
    const Check = struct {
        fn offer(issuer: ReplicaIssuerView, wire: []const u8) !void {
            const signed = try session_replica_v2.decodeOffer(wire);
            if (!issuer.allows(signed.signer, signed.offer.revision.origin_node)) return error.UntrustedInheritedSessionIssuer;
        }
        fn lease(issuer: ReplicaIssuerView, wire: []const u8) !void {
            const signed = try session_replica_v2.decodeAttachmentLease(wire);
            if (!issuer.allows(signed.signer, signed.lease.revision.origin_node)) return error.UntrustedInheritedSessionIssuer;
        }
    };
    var entries = @constCast(&store.entries).valueIterator();
    while (entries.next()) |entry| try Check.offer(view, entry.wire);
    var tombstones = @constCast(&store.tombstones).valueIterator();
    while (tombstones.next()) |entry| try Check.offer(view, entry.wire);
    var quarantines = @constCast(&store.quarantines).valueIterator();
    while (quarantines.next()) |entry| {
        try Check.offer(view, entry.first_wire);
        try Check.offer(view, entry.second_wire);
    }
    var leases = @constCast(&store.attachment_leases).valueIterator();
    while (leases.next()) |entry| {
        try Check.lease(view, entry.wire);
        if (entry.conflict_wire) |wire| try Check.lease(view, wire);
    }
    var fences = @constCast(&store.group_revocations).valueIterator();
    while (fences.next()) |entry| _ = try session_group_durable.authorizeFence(entry.wire, trust.trust());
    if (pending) |cache| {
        var staged = @constCast(&cache.map).iterator();
        while (staged.next()) |slot| {
            const authority = store.bestIdentity(slot.key_ptr.*) orelse return error.UntrustedInheritedSessionProjection;
            try Check.offer(view, authority.wire);
            const entry = slot.value_ptr.*;
            const revision = entry.replica_revision orelse return error.UntrustedInheritedSessionProjection;
            if (!revision.eql(authority.revision) or entry.replica_expires_at_ms != authority.expires_at_ms or
                !std.ascii.eqlIgnoreCase(entry.account, authority.account) or !std.mem.eql(u8, entry.snapshot, authority.snapshot))
                return error.UntrustedInheritedSessionProjection;
        }
    }
}

pub fn sessionGroupTrustContext(self: anytype) SessionGroupTrustContext {
    return .{ .local = if (self.config.node_identity) |identity| identity.sign_kp.public_key else null, .roots = self.session_group_roster_keys, .retired_grants = self.config.retired_session_group_fences };
}

pub fn sessionGroupEnabled(self: anytype) bool {
    return !self.session_group_restart_required and self.account_services != null and
        self.config.node_identity != null and self.session_group_roster_keys.len != 0 and
        self.session_group_roster_keys.len <= self.session_group_receipts.len / 2;
}

pub fn broadcastSessionGroup(self: anytype, kind: s2s_link.SessionReplicaKind, wire: []const u8, skip: ?u64) void {
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items, 0..) |*slot, index| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const link = slot.value.s2s_secured orelse continue;
            if (!link.supportsSessionGroupV4()) continue;
            if (skip) |node| if (link.peerShortId() == node) continue;
            const id = slotClientId(reactor, index, slot.gen);
            if (!self.securedS2sReadyForAppend(id, link)) continue;
            link.sendSessionReplica(kind, wire) catch continue;
            _ = self.flushSecuredS2sOutboundStatus(id, link);
        }
    }
}

// A duplicate terminal request can refer to another origin's first fence.
// It must cross already-fenced intermediates to collect end-to-end receipts.
// Suppress mesh loops, but reopen a bounded retry window so a lost receipt
// cannot pin a valid durable operation forever. This is disposable routing
// metadata, never authority; Helix loss safely permits retransmission.
pub fn forwardSessionGroupRequestDue(self: anytype, wire: []const u8) bool {
    const now = self.nowMs();
    var digest: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(wire, &digest, .{});
    for (&self.session_group_forwarded) |*entry| if (entry.*) |known| {
        if (!std.mem.eql(u8, &known.digest, &digest)) continue;
        if (now < known.retry_at_ms) return false;
        entry.*.?.retry_at_ms = now +| 250;
        return true;
    };
    self.session_group_forwarded[self.session_group_forward_next] = .{ .digest = digest, .retry_at_ms = now +| 250 };
    self.session_group_forward_next = (self.session_group_forward_next + 1) % self.session_group_forwarded.len;
    return true;
}

/// Only configured signers can attest semantic readiness/durable denial.
/// This cache never creates a route or grants resume authority.
pub fn acceptSessionGroupReceipt(self: anytype, wire: []const u8, now: i64, skip: ?u64) void {
    const signed = session_replica_v2.decodeAck(wire) catch return;
    const ack = signed.ack;
    if (ack.status != .current_ready and ack.status != .group_revoked) return;
    session_replica_v2.verifyAck(signed) catch return;
    const trust = sessionGroupTrustContext(self);
    if (ack.membership_epoch != self.relay_v2_activation_state.activation_epoch or
        !std.crypto.timing_safe.eql([32]u8, ack.roster_digest, self.relay_v2_activation_state.roster_digest)) return;
    if (!SessionGroupTrustContext.allows(&trust, signed.signer, ack.ack_node) or
        ack.issued_at_ms > now or ack.expires_at_ms <= now or ack.expires_at_ms - ack.issued_at_ms > (if (ack.status == .current_ready) session_group_readiness_ttl_ms else 30_000)) return;
    var digest: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(wire, &digest, .{});
    for (self.session_group_receipts) |receipt| if (receipt) |known| {
        if (std.mem.eql(u8, &known.digest, &digest)) return;
    };
    self.session_group_receipts[self.session_group_receipt_next] = .{
        .token = ack.token,
        .node = ack.ack_node,
        .status = ack.status,
        .offered = ack.offered_revision,
        .expires_at_ms = ack.expires_at_ms,
        .digest = digest,
    };
    self.session_group_receipt_next = (self.session_group_receipt_next + 1) % self.session_group_receipts.len;
    broadcastSessionGroup(self, .ack, wire, skip);
    if (ack.status == .current_ready and sessionGroupCoverage(self, ack.token, .current_ready, null, now)) {
        if (self.session_replica_store.getOriginInventory(ack.token, self.config.node_id)) |entry| {
            const original = session_replica_v2.decodeOffer(entry.wire) catch return;
            if (original.offer.operation == .upsert)
                _ = self.sessions.markTokenInventoryDirty(ack.token);
        }
    }
}

pub const session_group_readiness_ttl_ms: i64 = 90_000;

pub fn sessionGroupReadinessRefreshDue(self: anytype, token: sessions_mod.Token, now: i64) bool {
    for (self.session_group_receipts) |receipt| if (receipt) |known| {
        if (known.node != self.config.node_id or known.status != .current_ready or
            !std.crypto.timing_safe.eql(sessions_mod.Token, known.token, token)) continue;
        if (known.expires_at_ms > now +| (session_group_readiness_ttl_ms / 2)) return false;
    };
    return true;
}

pub fn sendSessionGroupReceipt(self: anytype, status: session_replica_v2.AckStatus, request: session_replica_v2.Offer, now: i64) void {
    if (!sessionGroupEnabled(self)) return;
    if (status == .current_ready and !sessionGroupReadinessRefreshDue(self, request.token, now)) return;
    const observed = if (status == .group_revoked) blk: {
        if (self.sessions.containsToken(request.token)) return;
        const fence = self.session_replica_store.groupRevokeForToken(request.token) orelse return;
        if (!std.ascii.eqlIgnoreCase(fence.account, request.account)) return;
        break :blk fence.revision;
    } else request.revision;
    const identity = self.config.node_identity.?;
    const wire = session_replica_v2.encodeAck(self.allocator, .{
        .status = status,
        .token = request.token,
        .offered_revision = request.revision,
        .observed_revision = observed,
        .ack_node = self.config.node_id,
        .issued_at_ms = now,
        .expires_at_ms = now + (if (status == .current_ready) session_group_readiness_ttl_ms else @as(i64, 30_000)),
        .membership_epoch = self.relay_v2_activation_state.activation_epoch,
        .roster_digest = self.relay_v2_activation_state.roster_digest,
    }, &identity.sign_kp) catch return;
    defer self.allocator.free(wire);
    acceptSessionGroupReceipt(self, wire, now, null);
}

pub fn sessionGroupCoverage(self: anytype, token: sessions_mod.Token, status: session_replica_v2.AckStatus, revision: ?session_replica_v2.Revision, now: i64) bool {
    if (!sessionGroupEnabled(self)) return false;
    for (self.session_group_roster_keys) |key| {
        const node = node_short_id.shortId(node_identity.nodeIdFromPublicKey(key));
        if (node == self.config.node_id) continue;
        var found = false;
        for (self.session_group_receipts) |receipt| if (receipt) |known| {
            if (known.node != node or known.status != status or known.expires_at_ms <= now or
                !std.crypto.timing_safe.eql(sessions_mod.Token, known.token, token)) continue;
            if (revision) |expected| if (!expected.eql(known.offered)) continue;
            found = true;
            break;
        };
        if (!found) return false;
    }
    return true;
}

/// World's exclusive mutation lane remains held through prepare, WAL sync,
/// and no-fail commit. No Store iterator/borrow survives a mutation.
pub fn installSessionGroupFence(self: anytype, provided: session_replica_v2.SignedOffer, wire: []const u8, now: i64) !void {
    if (!sessionGroupEnabled(self)) return error.SessionGroupUnavailable;
    const trust = sessionGroupTrustContext(self);
    // Canonical wire is authoritative. A retired issuer can only replay an
    // explicitly pinned terminal fact; it never enters active ACK/peer trust.
    const signed = try session_group_durable.authorizeFence(wire, trust.trust());
    if (!std.mem.eql(u8, provided.transcript, signed.transcript) or
        !std.mem.eql(u8, &provided.signer, &signed.signer) or
        !std.mem.eql(u8, &provided.signature, &signed.signature)) return error.TranscriptMismatch;
    var account_buf: [session_replica_account_max]u8 = undefined;
    if (self.sessions.findByTokenInto(signed.offer.token, &account_buf)) |known| {
        if (!std.ascii.eqlIgnoreCase(known.account, signed.offer.account)) return error.AccountMismatch;
    }
    const rows = try self.sessions.copySessionsAlloc(self.allocator, signed.offer.account);
    defer self.allocator.free(rows);
    var ticket = try self.session_replica_store.prepareGroupRevoke(signed, now);
    defer ticket.deinit();
    session_group_durable.persist(self.account_services.?.store, wire) catch |err| {
        if (session_group_durable.requiresColdReopen(err)) {
            _ = ticket.commit();
            self.session_group_restart_required = true;
            for (rows) |row| if (std.crypto.timing_safe.eql(sessions_mod.Token, row.token, signed.offer.token)) {
                const id = clientIdFromMonitor(row.client);
                if (self.media_plane.routing_domain) |domain| if (!id.isNone()) {
                    _ = domain.fenceClientRetirement(id) catch {};
                };
                _ = self.poisonDeliveryGeneration(id);
            };
            if (self.shutdown) |run| self.requestStop(run);
        }
        return err;
    };
    const committed = ticket.commit();
    if (committed != .duplicate) self.session_replica_store_generation +%= 1;
    self.offer_retry_stamps.forget(signed.offer.token);
    self.cancelSessionDropsForToken(signed.offer.account, signed.offer.token);
    for (rows) |row| {
        if (!std.crypto.timing_safe.eql(sessions_mod.Token, row.token, signed.offer.token)) continue;
        const id = clientIdFromMonitor(row.client);
        if (self.media_plane.routing_domain) |domain| {
            if (!id.isNone()) _ = domain.fenceClientRetirement(id) catch {
                self.session_group_restart_required = true;
                if (self.shutdown) |run| self.requestStop(run);
                return error.SessionGroupMediaFenceFailed;
            };
        }
        if (row.attached) _ = self.poisonDeliveryGeneration(id);
    }
    for (rows) |row| {
        if (!std.crypto.timing_safe.eql(sessions_mod.Token, row.token, signed.offer.token)) continue;
        if (row.attached) {
            _ = self.poisonDeliveryGeneration(clientIdFromMonitor(row.client));
        }
        if (self.sessions.removeExact(signed.offer.account, row) != null) {
            lockSpin(&self.attachment_delivery_mu);
            self.discardReusableAttachmentDeliveriesLocked(row.client);
            self.attachment_delivery_mu.unlock();
        }
    }
    if (self.sessions.containsToken(signed.offer.token)) return error.SessionGroupCleanupPending;
    _ = self.projectBestSessionReplicaV2(signed.offer.token);
}

pub fn handleSessionMeshList(self: anytype, conn: *ConnState, account: []const u8, nonce: ?session_sid.Sid) !void {
    if (!sessionGroupEnabled(self)) {
        try self.failReply(conn, "SESSION", "UNSUPPORTED", "Mesh inventory requires durable accounts and the complete configured node set");
        return;
    }
    const turn = server_mod.current_session_mesh_list_turn orelse return error.BadState;
    if (turn.server != self or turn.conn != conn or conn.reply_capture != turn.capture or turn.candidate != null) return error.BadState;
    stageSessionMeshPage(self, turn, account, nonce) catch |err| {
        // No partial rendered prefix escapes on failure and no nonce is
        // consumed. The previous complete page remains retryable.
        turn.capture.len = 0;
        turn.capture.overflowed = false;
        if (turn.candidate) |*candidate| candidate.reset();
        turn.candidate = null;
        switch (err) {
            error.StaleCursor, error.InvalidCursor => try self.failReply(conn, "SESSION", "STALE_LIST", "Inventory cursor is stale or belongs to another connection; restart SESSION LIST MESH"),
            else => try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "Could not prepare a complete inventory page; retry the same request"),
        }
    };
}

pub fn stageSessionMeshPage(self: anytype, turn: *SessionMeshListTurn, account: []const u8, nonce: ?session_sid.Sid) !void {
    const conn = turn.conn;
    const old = &conn.session_mesh_page_cache;
    const monotonic = @max(@as(i64, 0), self.nowMs());
    var after: ?session_replica_v2.InventoryScanCursor = null;
    if (nonce) |request| {
        if (!old.bound(turn.id, account, conn.session.displayName(), monotonic)) return error.StaleCursor;
        // Validate the account structure even for a lost-page replay. A
        // changed physical inventory must restart, never replay stale scope.
        const proof_cursor = old.next_cursor orelse return error.StaleCursor;
        var probe: [0]session_replica_v2.InventoryRow = .{};
        _ = self.session_replica_store.accountInventoryBatchInto(account, @intCast(self.meshWallMs()), proof_cursor, &probe) catch return error.StaleCursor;
        if (old.served_nonce) |served| if (session_sid.eql(request, served)) {
            turn.capture.append(old.payload);
            if (turn.capture.overflowed) return error.OutputTooSmall;
            return;
        };
        if (old.next_nonce == null or !session_sid.eql(request, old.next_nonce.?)) return error.StaleCursor;
        after = old.next_cursor;
    }
    const now: i64 = @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    var rows: [32]session_replica_v2.InventoryRow = undefined;
    const page = try self.session_replica_store.accountInventoryBatchInto(account, now, after, &rows);
    if (!page.integrity_ok) return error.InvalidInventory;
    if (!page.complete and page.next == null) return error.InvalidInventory;
    var next_nonce: ?session_sid.Sid = null;
    if (!page.complete) {
        const io = self.config.crypto_io orelse return error.MissingCryptoIo;
        for (0..4) |_| {
            var random: session_sid.Sid = undefined;
            if (builtin.is_test and server_mod.test_session_mesh_nonce_override != null) random = server_mod.test_session_mesh_nonce_override.? else io.random(&random);
            if (std.mem.allEqual(u8, &random, 0)) continue;
            if (nonce) |value| if (session_sid.eql(random, value)) continue;
            if (old.served_nonce) |value| if (session_sid.eql(random, value)) continue;
            if (old.next_nonce) |value| if (session_sid.eql(random, value)) continue;
            next_nonce = random;
            break;
        }
        if (next_nonce == null) return error.InvalidEntropy;
    }
    var buf: [default_reply_bytes]u8 = undefined;
    for (page.items) |row| {
        const group = session_sid.formatSid(session_sid.deriveGroup(row.token));
        const aid = if (row.attachment_id) |value| std.fmt.bytesToHex(value, .lower) else @as([32]u8, @splat('-'));
        const body = try std.fmt.bufPrint(&buf, "SESSION MESH group={s} attachment={s} node={x} state={s} inventory={s} coverage={s}", .{ group, aid, row.origin_node, if (row.revoked) @as([]const u8, "revoked") else if (!row.fresh) "unknown" else if (row.attached) "attached" else "detached", if (row.inventory_complete) @as([]const u8, "complete") else "legacy-incomplete", if (sessionGroupCoverage(self, row.token, .current_ready, null, now)) @as([]const u8, "ready") else "partial" });
        try self.noticeTo(conn, body);
    }
    const formatted_nonce = if (next_nonce) |value| session_sid.formatSid(value) else @as([32]u8, @splat('-'));
    const ending = try std.fmt.bufPrint(&buf, "SESSION MESH end rows={d} complete={d} cursor={s} observed_at={d}; observations=per-page", .{ page.items.len, @intFromBool(page.complete), if (next_nonce != null) @as([]const u8, &formatted_nonce) else "none", now });
    try self.noticeTo(conn, ending);
    if (turn.capture.overflowed) return error.OutputTooSmall;
    var candidate = SessionMeshPageCache{ .allocator = self.allocator };
    errdefer candidate.reset();
    candidate.account = try self.allocator.dupe(u8, account);
    candidate.nick = try self.allocator.dupe(u8, conn.session.displayName());
    candidate.payload = try self.allocator.dupe(u8, turn.capture.captured());
    candidate.owner = turn.id;
    candidate.epoch = if (nonce == null) old.epoch +% 1 else old.epoch;
    candidate.generation = page.generation;
    candidate.expires_at_ms = monotonic +| 120_000;
    candidate.served_nonce = nonce;
    candidate.next_nonce = next_nonce;
    // Preserve a generation proof even on the final page, for idempotent
    // retries of its request. The leaf cursor carries no public bearer.
    candidate.next_cursor = page.next orelse after;
    turn.candidate = candidate;
}

pub fn sessionAttachmentRevokeNow(self: anytype) i64 {
    return @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64))));
}

/// A fence lives as long as any credential that could rebind the revoked
/// attachment: the mesh reclaim lifetime.
pub const session_attachment_fence_ttl_ms: i64 = @intCast(mesh_reclaim_ttl_ms);

pub fn sessionAttachmentRevokeNodeState(self: anytype) ?*session_attachment_revoke.NodeState {
    if (self.session_attachment_revoke_state) |state| return state;
    const state = self.allocator.create(session_attachment_revoke.NodeState) catch return null;
    state.* = .{};
    self.session_attachment_revoke_state = state;
    return state;
}

/// Mandatory gate before binding a connection to `token`. `attachment_id`
/// names the exact existing attachment being resumed, or null when the
/// admission would mint a new attachment under the shared bearer token.
pub fn sessionAttachmentFenced(self: anytype, token: sessions_mod.Token, attachment_id: ?[16]u8) bool {
    const state = self.session_attachment_revoke_state orelse return false;
    return state.denials.gateAttach(token, attachment_id, sessionAttachmentRevokeNow(self)) != .allow;
}

pub fn findLocalAttachmentRow(self: anytype, account: []const u8, token: sessions_mod.Token, attachment_id: [16]u8) !?sessions_mod.Session {
    const rows = try self.sessions.copySessionsAlloc(self.allocator, account);
    defer self.allocator.free(rows);
    for (rows) |row| {
        const aid = row.attachment_id orelse continue;
        if (std.crypto.timing_safe.eql(sessions_mod.Token, row.token, token) and
            std.crypto.timing_safe.eql([16]u8, aid.raw, attachment_id)) return row;
    }
    return null;
}

/// Close one fenced local row through the same exact-CAS paths as SESSION
/// DROP (successor nick handoff for attached rows). The journal requester
/// is the target itself because no local caller exists for a mesh request.
/// Contention leaves the fence armed for `enforceSessionAttachmentDenials`.
pub fn closeFencedAttachment(self: anytype, state: *session_attachment_revoke.NodeState, account: []const u8, row: sessions_mod.Session) bool {
    const sid = session_sid.sidOf(row) orelse return false;
    const outcome: ListedSessionRevoke = if (row.attached)
        self.revokeAttachedSessionReserved(account, clientIdFromMonitor(row.client), row, .{ .sid = sid })
    else if (self.removeTrackedSessionExact(account, row)) .removed else .stale;
    if (outcome == .removed) return true;
    state.enforce_pending = true;
    return false;
}

/// Maintenance-reactor sweep: no local row may outlive a live fence on
/// this node. Runs only after a close could not complete immediately.
pub fn enforceSessionAttachmentDenials(self: anytype) void {
    const state = self.session_attachment_revoke_state orelse return;
    if (!state.enforce_pending) return;
    state.enforce_pending = false;
    const now = sessionAttachmentRevokeNow(self);
    var account_buf: [session_replica_account_max]u8 = undefined;
    for (0..session_attachment_revoke.Denials.capacity) |index| {
        const pair = state.denials.liveAt(index, now) orelse continue;
        const known = self.sessions.findByTokenInto(pair.token, &account_buf) orelse continue;
        const row = (findLocalAttachmentRow(self, known.account, pair.token, pair.attachment_id) catch {
            state.enforce_pending = true;
            continue;
        }) orelse continue;
        _ = closeFencedAttachment(self, state, known.account, row);
    }
}

/// Offer one signed SAR1 request on every established secured link. It
/// rides the opaque SESSION_MIGRATE_CONSUMED family: a peer without this
/// capability fails its consume-notice decode (distinct magic) and drops
/// it, so mixed meshes keep working. Retention, not socket success, is the
/// recovery boundary; receivers dedupe through their ReplayGuard.
pub fn broadcastSessionAttachmentRevoke(self: anytype, wire: []const u8, skip_peer: ?u64) void {
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items, 0..) |*slot, i| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const link = slot.value.s2s_secured orelse continue;
            if (!link.established()) continue;
            if (skip_peer) |node| if (link.peerShortId() == node) continue;
            const pid = slotClientId(reactor, i, slot.gen);
            link.sendSessionMigrateConsumed(wire) catch continue;
            _ = self.flushSecuredS2sOutboundTo(pid, link);
        }
    }
}

/// Establishment/RESYNC anti-entropy for requests still inside their own
/// lifetime, so a link that was down when a request was admitted still
/// learns it (including multi-hop forwarding through this node).
pub fn offerRetainedSessionAttachmentRevokes(self: anytype, conn: *ConnState, link: *secured_s2s_link.SecuredLink) void {
    const state = self.session_attachment_revoke_state orelse return;
    const now = sessionAttachmentRevokeNow(self);
    for (0..session_attachment_revoke.Retained.capacity) |index| {
        const wire = state.retained.liveAt(index, now) orelse continue;
        link.sendSessionMigrateConsumed(wire) catch break;
    }
    _ = self.flushMeshBurstStage(conn);
}

/// Inbound SAR1: decode, verify signature and lifetime, require a
/// configured session-group signer, then admit allocation-free (replay
/// identity and fence commit together or not at all). Whichever node holds
/// the exact row closes only that attachment; every admitting node keeps
/// the fence and forwards the unchanged bytes once.
pub fn acceptSessionAttachmentRevoke(self: anytype, wire: []const u8, via_peer: ?u64) void {
    if (!sessionGroupEnabled(self) or wire.len > session_attachment_revoke.max_wire_len) return;
    const signed = session_attachment_revoke.decodeRequest(wire) catch return;
    const now = sessionAttachmentRevokeNow(self);
    session_attachment_revoke.verifyRequest(signed, now) catch return;
    const trust = sessionGroupTrustContext(self);
    session_attachment_revoke.authorize(signed, .{ .ctx = &trust, .allows = SessionGroupTrustContext.allows }) catch return;
    const request = signed.request;
    if (request.requester_node == self.config.node_id) return;
    const state = sessionAttachmentRevokeNodeState(self) orelse return;
    var account_buf: [session_replica_account_max]u8 = undefined;
    var local_account: []const u8 = "";
    var local_row: ?sessions_mod.Session = null;
    if (self.sessions.findByTokenInto(request.token, &account_buf)) |known| {
        local_account = known.account;
        local_row = findLocalAttachmentRow(self, known.account, request.token, request.attachment_id) catch return;
    }
    const admission = session_attachment_revoke.admit(
        &state.replay,
        &state.denials,
        signed,
        self.config.node_id,
        if (local_row != null) .{ .account = local_account } else null,
        now +| session_attachment_fence_ttl_ms,
        now,
    ) catch |err| {
        if (err == error.Equivocation)
            self.traceLog(.warn, .s2s, "SESSION attachment revoke equivocation: one requester sequence signed over different content");
        return;
    };
    switch (admission) {
        .duplicate, .reject_self, .account_mismatch => return,
        .drop, .already_absent, .not_owner => {},
    }
    state.retained.retain(wire, request.expires_at_ms, now);
    if (admission == .drop) _ = closeFencedAttachment(self, state, local_account, local_row.?);
    broadcastSessionAttachmentRevoke(self, wire, via_peer);
}

/// Sign one SAR1 request as this node, retain it for later links, and
/// offer it to every established peer. `admit_locally` installs this
/// node's own fence and replay identity first (remote target); a row
/// closed locally is already fenced through `Denials.deny`.
pub fn publishSessionAttachmentRevoke(
    self: anytype,
    state: *session_attachment_revoke.NodeState,
    account: []const u8,
    token: sessions_mod.Token,
    attachment_id: [16]u8,
    target_origin: u64,
    now: i64,
    admit_locally: bool,
) error{ Unavailable, Full }!void {
    const identity = self.config.node_identity orelse return error.Unavailable;
    const wire = session_attachment_revoke.encodeRequest(self.allocator, .{
        .account = account,
        .token = token,
        .attachment_id = attachment_id,
        .target_origin = target_origin,
        .requester_node = self.config.node_id,
        .requester_sequence = state.nextSequence(self.meshWallMs()),
        .issued_at_ms = now,
        .expires_at_ms = now +| @as(i64, @intCast(session_attachment_revoke.max_request_ttl_ms)),
    }, &identity.sign_kp) catch return error.Unavailable;
    defer self.allocator.free(wire);
    const signed = session_attachment_revoke.decodeRequest(wire) catch return error.Unavailable;
    if (admit_locally) {
        // Admission is evaluated as a non-requester node so the fence
        // lands here even though this node signed the request.
        _ = session_attachment_revoke.admit(&state.replay, &state.denials, signed, target_origin, null, now +| session_attachment_fence_ttl_ms, now) catch return error.Full;
    }
    state.retained.retain(wire, signed.request.expires_at_ms, now);
    broadcastSessionAttachmentRevoke(self, wire, null);
}

/// `SESSION REVOKE group=<id> attachment=<id>`: close exactly one physical
/// attachment named by `SESSION LIST MESH`, wherever it lives, without
/// touching any sibling. A row held here is fenced, then closed through
/// the local DROP path (the caller's own attachment is refused first).
/// Otherwise a signed SAR1 request is admitted locally (fence and replay
/// identity, all or nothing), retained, then offered to every peer.
pub fn handleSessionAttachmentRevoke(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    account: []const u8,
    selector: session_attachment_revoke.Selector,
) !void {
    if (!sessionGroupEnabled(self)) {
        try self.failReply(conn, "SESSION", "UNSUPPORTED", "Attachment revoke requires durable accounts and the complete configured node set");
        return;
    }
    const now = sessionAttachmentRevokeNow(self);
    var resolver = session_attachment_revoke.Resolver.init(selector);
    var cursor: ?session_replica_v2.InventoryCursor = null;
    var rows: [32]session_replica_v2.InventoryRow = undefined;
    while (true) {
        const page = self.session_replica_store.accountInventoryPageInto(account, now, cursor, &rows);
        if (!page.integrity_ok) {
            try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "Account inventory integrity check failed; retry after repair");
            return;
        }
        resolver.consider(page.items);
        if (page.complete) break;
        cursor = page.next;
    }
    const target = switch (resolver.resolve()) {
        .unique => |value| value,
        .none, .group_mismatch => {
            try self.failReply(conn, "SESSION", "NO_SUCH_SESSION", "No attachment in this account matches that group and attachment");
            return;
        },
        .ambiguous => {
            try self.failReply(conn, "SESSION", "AMBIGUOUS_SID", "Attachment selector is ambiguous; refuse to revoke");
            return;
        },
        .revoked => {
            try self.failReply(conn, "SESSION", "SESSION_REVOKED", "Logical session is revoked");
            return;
        },
    };
    const state = sessionAttachmentRevokeNodeState(self) orelse {
        try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "Could not stage attachment revocation; retry");
        return;
    };
    const aid_hex = std.fmt.bytesToHex(target.attachment_id, .lower);
    var line_buf: [default_reply_bytes]u8 = undefined;
    const local_row = findLocalAttachmentRow(self, account, target.token, target.attachment_id) catch {
        try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "could not snapshot the session list");
        return;
    };
    if (local_row) |row| {
        if (row.client == monitorIdFromClient(id)) {
            try self.failReply(conn, "SESSION", "CANNOT_DROP_CURRENT", "Cannot drop this connection; use LOGOUT or disconnect");
            return;
        }
        state.denials.deny(target.token, target.attachment_id, session_attachment_revoke.accountKey(account), now +| session_attachment_fence_ttl_ms, now) catch {
            try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "Too many pending attachment revocations; retry later");
            return;
        };
        const closed = closeFencedAttachment(self, state, account, row);
        // Fence the shared bearer token on every other node too, so the
        // closed holder cannot rejoin elsewhere. Best effort: the local
        // close above is already final.
        _ = publishSessionAttachmentRevoke(self, state, account, target.token, target.attachment_id, self.config.node_id, now, false) catch {};
        const line = std.fmt.bufPrint(&line_buf, "SESSION REVOKE {s} scope=attachment attachment={s}", .{ if (closed) "OK" else "PENDING", &aid_hex }) catch return;
        try self.noticeTo(conn, line);
        return;
    }
    if (target.origin_node == self.config.node_id) {
        try self.failReply(conn, "SESSION", "STALE_LIST", "Attachment is no longer held here; list again");
        return;
    }
    publishSessionAttachmentRevoke(self, state, account, target.token, target.attachment_id, target.origin_node, now, true) catch |err| {
        try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", switch (err) {
            error.Unavailable => "Could not sign attachment revocation; retry",
            error.Full => "Too many pending attachment revocations; retry later",
        });
        return;
    };
    const line = std.fmt.bufPrint(&line_buf, "SESSION REVOKE SENT scope=attachment attachment={s}; the node holding it closes only that attachment", .{&aid_hex}) catch return;
    try self.noticeTo(conn, line);
}

pub fn handleSessionGroupRevoke(self: anytype, conn: *ConnState, account: []const u8, group: session_sid.Sid) !void {
    if (!sessionGroupEnabled(self)) {
        try self.failReply(conn, "SESSION", "UNSUPPORTED", "Logical revoke requires durable accounts and the complete configured node set");
        return;
    }
    const now: i64 = @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    var cursor: ?session_replica_v2.InventoryCursor = null;
    var rows: [32]session_replica_v2.InventoryRow = undefined;
    var target: ?sessions_mod.Token = null;
    var target_origin: u64 = 0;
    while (true) {
        const page = self.session_replica_store.accountInventoryPageInto(account, now, cursor, &rows);
        if (!page.integrity_ok) {
            try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "Account inventory integrity check failed; retry after repair");
            return;
        }
        for (page.items) |row| {
            if (!session_sid.eql(group, session_sid.deriveGroup(row.token))) continue;
            if (target) |existing| if (!std.crypto.timing_safe.eql(sessions_mod.Token, existing, row.token)) {
                try self.failReply(conn, "SESSION", "AMBIGUOUS_GROUP", "Logical group selector is ambiguous");
                return;
            };
            target = row.token;
            target_origin = row.origin_node;
        }
        if (page.complete) break;
        cursor = page.next;
    }
    const token = target orelse {
        try self.failReply(conn, "SESSION", "NO_SUCH_SESSION", "No logical session in this account matches that group");
        return;
    };
    if (self.session_replica_store.groupRevokeForToken(token)) |retained| {
        const request = try session_replica_v2.decodeOffer(retained.wire);
        installSessionGroupFence(self, request, retained.wire, now) catch {
            try self.warnReply(conn, "SESSION", "PENDING", "Logical session is fenced; local physical retirement is still pending");
            return;
        };
        sendSessionGroupReceipt(self, .group_revoked, request.offer, now);
        const complete = sessionGroupCoverage(self, token, .group_revoked, retained.revision, now);
        broadcastSessionGroup(self, .revoke, retained.wire, null);
        try self.noticeTo(conn, if (complete) "SESSION REVOKE OK scope=logical-session; every configured node confirmed durable denial" else "SESSION REVOKE PENDING scope=logical-session; local denial is durable; repeat from any other attachment of this account to verify configured-node receipts");
        return;
    }
    if (!sessionGroupCoverage(self, token, .current_ready, null, now)) {
        if (self.session_replica_store.getOriginInventory(token, target_origin)) |entry| broadcastSessionGroup(self, .offer, entry.wire, null);
        try self.warnReply(conn, "SESSION", "PENDING", "Configured nodes have not all confirmed current durable group support; no revocation committed; retry");
        return;
    }
    const identity = self.config.node_identity.?;
    const wire = try session_replica_v2.encodeOffer(self.allocator, .{
        .operation = .group_revoke,
        .token = token,
        .account = account,
        .revision = nextSessionReplicaRevision(self),
        .issued_at_ms = now,
        .expires_at_ms = now + @as(i64, @intCast(mesh_reclaim_ttl_ms)),
    }, &identity.sign_kp);
    defer self.allocator.free(wire);
    const signed = try session_replica_v2.decodeOffer(wire);
    installSessionGroupFence(self, signed, wire, now) catch {
        try self.failReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "Durable logical revoke failed; do not assume mesh completion");
        return;
    };
    sendSessionGroupReceipt(self, .group_revoked, signed.offer, now);
    _ = forwardSessionGroupRequestDue(self, wire);
    broadcastSessionGroup(self, .revoke, wire, null);
    try self.noticeTo(conn, "SESSION REVOKE PENDING scope=logical-session; durable local denial committed; selected attachments including this connection will close; repeat from another account attachment to verify mesh receipts");
}

/// `SESSION [LIST [MESH]|TOKEN|RESUME|DROP|REVOKE]` — inventory this node's physical
/// attachments, reveal/reuse the caller's credential, or revoke one local
/// attachment by SID or by the caller's last LIST ordinal. LIST MESH reports
/// this account's signed physical observations; REVOKE group=<id> installs a
/// terminal logical-session fence with explicit configured-cohort receipts.
pub fn handleSession(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const account = conn.session.account() orelse {
        try self.noticeTo(conn, "SESSION: you are not logged in to an account");
        return;
    };
    // Exact-grammar pre-filter: only `REVOKE group=<id> attachment=<id>`;
    // every other form stays with session_sid.parseCommand below.
    if (session_attachment_revoke.parseCommand(parsed.paramSlice())) |selector|
        return handleSessionAttachmentRevoke(self, id, conn, account, selector);
    if (parsed.param_count >= 1 and (std.ascii.eqlIgnoreCase(parsed.paramSlice()[0], "HEALTH") or std.ascii.eqlIgnoreCase(parsed.paramSlice()[0], "INSPECT"))) {
        return server_doctor_cmd.handleSessionDoctor(self, id, conn, account, parsed.paramSlice());
    }
    // Validate the complete command before inventory, selector-cache, or
    // credential state can change. DROP has no implicit logical/ALL scope.
    const command = session_sid.parseCommand(parsed.paramSlice()) catch |err| {
        switch (err) {
            error.UnknownSubcommand => try self.failReply(conn, "SESSION", "INVALID_SUBCOMMAND", "Use SESSION LIST [MESH], TOKEN, RESUME <credential>, DROP <sid|#n>, or REVOKE group=<id> [attachment=<id>]"),
            error.ExtraParameters => try self.failReply(conn, "SESSION", "INVALID_PARAMS", "Unexpected parameters; DROP selects one local attachment and accepts no ALL scope"),
            error.MissingDropTarget => try self.failReply(conn, "SESSION", "NEED_MORE_PARAMS", "Usage: SESSION DROP <sid|#n>"),
            error.MissingResumeCredential => try self.failReply(conn, "SESSION", "INVALID_TOKEN", "RESUME requires a valid session token"),
            error.InvalidCursor => try self.failReply(conn, "SESSION", "INVALID_CURSOR", "Usage: SESSION LIST MESH [cursor=<opaque page id>]"),
            error.InvalidGroupTarget => try self.failReply(conn, "SESSION", "INVALID_GROUP", "Usage: SESSION REVOKE group=<id from SESSION LIST MESH>"),
            error.InvalidDropTarget => try self.failReply(conn, "SESSION", "INVALID_INDEX", "DROP requires a session sid or a positive index from SESSION LIST"),
        }
        return;
    };
    const cid = monitorIdFromClient(id);
    switch (command) {
        .mesh_list => |nonce| return handleSessionMeshList(self, conn, account, nonce),
        .revoke_group => |group| return handleSessionGroupRevoke(self, conn, account, group),
        .resume_credential => {
            try handleSessionResume(self, id, conn, account, parsed);
            return;
        },
        .drop => |target| {
            // Exactly one local physical row; the caller's current
            // attachment remains protected by the authoritative DROP path.
            try handleSessionDrop(self, conn, account, cid, target);
            return;
        },
        .list, .token => {},
    }
    var buf: [default_reply_bytes]u8 = undefined;
    if (command == .token) {
        if (conn.preserve_resume_credential_once) {
            conn.preserve_resume_credential_once = false;
            if (!conn.resume_autojoin_deferred) conn.resume_autojoin_deadline_ms = 0;
            try self.warnReply(conn, "SESSION", "RESUME_CREDENTIAL_PRESERVED", "retryable resume did not consume the stored credential; repeat SESSION TOKEN to replace it");
            self.noteSessionCredentialReused();
            return;
        }
        if (self.sessions.resumeHandleForClient(account, cid)) |handle| {
            if (!tokenIsNull(handle.token)) {
                if (self.session_group_restart_required or self.session_replica_store.groupRevokeForToken(handle.token) != null) {
                    try self.failReply(conn, "SESSION", "SESSION_REVOKED", "Logical session is revoked");
                    return;
                }
                const token_hex = std.fmt.bytesToHex(handle.token, .lower);
                const attachment_id = handle.attachment_id;
                const exact_issuance = self.config.session_resume_composite_issuance and
                    attachment_id != null;
                const line = if (exact_issuance) blk: {
                    const aid = attachment_id.?;
                    const credential = session_resume_credential.encodeLocal(handle.token, aid) catch return;
                    break :blk std.fmt.bufPrint(
                        &buf,
                        "SESSION TOKEN {s}",
                        .{credential},
                    ) catch return;
                } else std.fmt.bufPrint(&buf, "SESSION TOKEN {s}", .{token_hex}) catch return;
                try self.noticeTo(conn, line);
                self.noteSessionCredentialPublished(conn, account, handle.token);
                // Also offer a mesh-sealed token usable to reclaim/redirect from
                // ANY node in the mesh (only when a mesh shared key is set).
                var mbuf: [1024]u8 = undefined;
                const mesh_authority = if (exact_issuance)
                    self.meshExactReclaimClaim(account, handle.token, attachment_id.?, &mbuf)
                else
                    self.meshReclaimToken(account, &token_hex, &mbuf);
                if (mesh_authority) |mhex| {
                    // Set the replication gate before emitting the credential: if
                    // the connection drops after the write is queued, detach must
                    // still ship the snapshot that this token can unlock.
                    if (!self.markPortableResumeIssuedForConn(id, conn, account)) return;
                    // Replicate LIVE state too. A second client may present this
                    // MTOKEN on another node while the issuer remains connected;
                    // waiting until detach would force a redirect/ownership race
                    // and violate mesh-wide multi-attachment semantics.
                    if (!shipSessionMigration(self, id, conn, account, handle.token)) {
                        try self.failReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "Could not publish exact mesh session authority");
                        return;
                    }
                    // Receiver-side exact-token MEMBERSHIP resolution discards
                    // token-less route rows once an OFFER arrives. Reannounce
                    // this connection only after its signed OFFER and current
                    // attachment lease are durable, so the internal presence
                    // nick claim can bind to the exact portable session.
                    self.reannounceVisibleHost(conn);
                    var lb: [1152]u8 = undefined;
                    const expires_unix = (self.meshWallMs() + mesh_reclaim_ttl_ms) / 1000;
                    const mline = if (exact_issuance) blk: {
                        var credential_buf: [1200]u8 = undefined;
                        const credential = session_resume_credential.encodeMesh(
                            &credential_buf,
                            mhex,
                            attachment_id.?,
                        ) catch return;
                        break :blk std.fmt.bufPrint(
                            &lb,
                            "SESSION MTOKEN {s} expires={d}",
                            .{ credential, expires_unix },
                        ) catch return;
                    } else std.fmt.bufPrint(
                        &lb,
                        "SESSION MTOKEN {s} expires={d}",
                        .{ mhex, expires_unix },
                    ) catch return;
                    try self.noticeTo(conn, mline);
                }
                // Onyx sends RESUME then TOKEN in order. If this is a fresh
                // login, release autojoin only after its credential and any
                // signed mesh authority have been staged successfully.
                self.finishDeferredSessionAutojoin(id, conn, false);
                return;
            }
        }
        try self.noticeTo(conn, "SESSION: no token for this session");
        return;
    }
    // LIST (default): never reveal tokens here. Bind #n to this emission.
    // LIST failure must invalidate the previous selector image before any
    // allocation can fail; a caller cannot reuse stale ordinals after OOM.
    conn.session_list_cache.reset();
    const account_sessions = self.sessions.copySessionsAlloc(self.allocator, account) catch {
        try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "could not snapshot the session list");
        return;
    };
    defer self.allocator.free(account_sessions);
    // Never let an old or precomputed image select a row that was not
    // actually emitted. Any formatting/write/allocation failure leaves the
    // cache empty and requires the client to LIST again.
    var staged_cache = session_sid.ListCache{};
    defer staged_cache.reset();
    staged_cache.prepare(self.allocator, self.session_list_epoch, account, account_sessions.len) catch {
        try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "could not securely stage the complete session list");
        return;
    };
    var emitted: usize = 0;
    for (account_sessions) |s| {
        const current: []const u8 = if (s.client == cid) "*" else "-";
        const state: []const u8 = if (s.attached) "attached" else "detached";
        const sid = session_sid.sidOf(s);
        const next_idx = emitted + 1;
        const line = if (sid) |id_bytes| blk: {
            const sid_hex = session_sid.formatSid(id_bytes);
            break :blk std.fmt.bufPrint(
                &buf,
                "SESSION LIST {s} #{d} signon={d} {s} sid={s} scope=local-attachment",
                .{ current, next_idx, s.signon_ms, state, sid_hex },
            ) catch continue;
        } else std.fmt.bufPrint(
            &buf,
            "SESSION LIST {s} #{d} signon={d} {s} scope=local-attachment",
            .{ current, next_idx, s.signon_ms, state },
        ) catch continue;
        try self.noticeTo(conn, line);
        staged_cache.rows.appendAssumeCapacity(.{ .token = s.token, .client = s.client, .signon_ms = s.signon_ms, .attachment_id = s.attachment_id });
        emitted += 1;
    }
    try self.noticeTo(conn, "SESSION: end of session list (this node's physical attachments only)");
    conn.session_list_cache.reset();
    conn.session_list_cache = staged_cache;
    staged_cache = .{};
}

/// `SESSION RESUME <token>` — attach this client to the caller's logical
/// account session. Tokens are stable, reusable group credentials: if another
/// attachment is live we clone its current state and KEEP it connected; if
/// only a detached attachment exists we replace that ghost. Every successful
/// attachment carries the same token so later reconnects can land on any live
/// sibling instead of racing for one-shot ownership.
pub fn markSessionResumeRetryable(self: anytype, conn: *ConnState) void {
    conn.preserve_resume_credential_once = true;
    // A WARN means the exact credential is still authoritative and the
    // client is expected to retry it. Preservation itself owns this bounded
    // deadline even for a later manual RESUME with no autojoin hold; when a
    // hold exists the same deadline also prevents seating a temporary
    // account-room identity before the next attempt.
    conn.resume_autojoin_deadline_ms = self.nowMs() + 2_000;
}

pub fn handleExactLocalResume(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    account: []const u8,
    token: sessions_mod.Token,
    attachment_id: sessions_mod.AttachmentId,
    cross_server: bool,
) !void {
    if (self.session_group_restart_required or self.session_replica_store.groupRevokeForToken(token) != null) {
        try self.failReply(conn, "SESSION", "SESSION_REVOKED", "Logical session is revoked");
        return;
    }
    if (self.config.session_local_token_ttl_seconds != 0 and
        self.sessions.attachmentExpiredForAccount(account, token, attachment_id, self.nowMs(), self.config.session_local_token_ttl_seconds *| 1000))
    {
        try self.failReply(conn, "SESSION", "TOKEN_EXPIRED", "Local session token has expired");
        return;
    }
    if (sessionAttachmentFenced(self, token, attachment_id.raw)) {
        try self.failReply(conn, "SESSION", "SESSION_REVOKED", "Session attachment is revoked");
        return;
    }
    const outcome = self.restoreExactAttachment(id, conn, account, token, attachment_id);
    switch (outcome) {
        .missing => {
            try self.failReply(conn, "SESSION", "NO_ATTACHMENT", "No exact session attachment matches that credential");
            return;
        },
        .busy => {
            try self.failReply(conn, "SESSION", "ATTACHMENT_IN_USE", "Exact session attachment is already active");
            return;
        },
        .retryable => {
            markSessionResumeRetryable(self, conn);
            try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "exact session restore failed; credential remains valid");
            return;
        },
        .already_attached => {
            self.finishDeferredSessionAutojoin(id, conn, true);
            try self.noticeTo(conn, "SESSION RESUME: already attached to this exact session");
            return;
        },
        .restored, .reclaimed => {},
    }

    conn.preserve_resume_credential_once = false;
    self.finishDeferredSessionAutojoin(id, conn, outcome == .restored);
    if (self.refreshPortableSessionReplicas(id, conn, account, token))
        self.flushDeferredSessionMeshAnnouncements(id, conn);
    const action: []const u8 = if (outcome == .restored) "restored" else "reclaimed";
    var line_buf: [default_reply_bytes]u8 = undefined;
    const line = std.fmt.bufPrint(
        &line_buf,
        "SESSION RESUME: exact session {s}{s}",
        .{ action, if (cross_server) " (cross-server)" else "" },
    ) catch return;
    try self.noticeTo(conn, line);
    var event_buf: [default_reply_bytes]u8 = undefined;
    const event = std.fmt.bufPrint(
        &event_buf,
        "SESSION exact-{s}{s} account={s}",
        .{ action, if (cross_server) " cross-server" else "", account },
    ) catch return;
    self.publishOperEvent(.service, .notice, event) catch {};
}

pub fn handleSessionResume(self: anytype, id: client_model.ClientId, conn: *ConnState, account: []const u8, parsed: *const irc_line.LineView) !void {
    // Preservation belongs to exactly one retryable attempt. Clear any prior
    // WARN latch before parsing this attempt; only a retryable outcome below
    // may arm it again. Terminal and already-attached results therefore can
    // never leave SESSION TOKEN stuck behind a stale preservation warning.
    conn.preserve_resume_credential_once = false;
    if (!conn.resume_autojoin_deferred) conn.resume_autojoin_deadline_ms = 0;
    const cid = monitorIdFromClient(id);
    const params = parsed.paramSlice();
    if (params.len < 2 or params[1].len == 0) {
        try self.failReply(conn, "SESSION", "INVALID_TOKEN", "RESUME requires a valid session token");
        return;
    }
    // Credential verification is session-recovery work, rate-bounded per
    // source address so one churning source cannot drain the class budget.
    const verify_ticket = self.tryWorkloadTicket(.session_recovery, .verify, workloadConnPeerKey(conn)) catch {
        markSessionResumeRetryable(self, conn);
        try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "session recovery is busy; retry the same token");
        return;
    };
    defer self.releaseWorkloadTicketValue(verify_ticket);
    const raw_credential = params[1];
    if (std.mem.startsWith(u8, raw_credential, session_resume_credential.local_prefix ++ ".") or
        std.mem.startsWith(u8, raw_credential, session_resume_credential.mesh_prefix ++ "."))
    {
        const credential = session_resume_credential.decode(raw_credential) catch {
            try self.failReply(conn, "SESSION", "INVALID_TOKEN", "RESUME credential is malformed or noncanonical");
            return;
        };
        switch (credential) {
            .local => |exact| {
                try handleExactLocalResume(
                    self,
                    id,
                    conn,
                    account,
                    exact.group_token,
                    exact.attachment_id,
                    false,
                );
            },
            .mesh => |exact| try handleMeshExactReclaim(
                self,
                id,
                conn,
                account,
                exact.sealed_hex,
                exact.attachment_id,
            ),
        }
        return;
    }
    const token = sessionTokenFromHex(raw_credential) orelse {
        if (raw_credential.len == 2 * @sizeOf(sessions_mod.Token)) {
            try self.failReply(conn, "SESSION", "INVALID_TOKEN", "RESUME requires a valid session token");
            return;
        }
        // Unprefixed non-local credentials are the rolling SRM1 path.
        try handleMeshReclaim(self, id, conn, account, raw_credential);
        return;
    };
    if (self.session_group_restart_required or self.session_replica_store.groupRevokeForToken(token) != null) {
        try self.failReply(conn, "SESSION", "SESSION_REVOKED", "Logical session is revoked");
        return;
    }
    if (self.config.session_local_token_ttl_seconds != 0 and
        self.sessions.tokenExpiredForAccount(account, token, self.nowMs(), self.config.session_local_token_ttl_seconds *| 1000))
    {
        try self.failReply(conn, "SESSION", "TOKEN_EXPIRED", "Local session token has expired");
        return;
    }
    if (self.sessions.clientHasToken(account, cid, token)) {
        self.finishDeferredSessionAutojoin(id, conn, true);
        try self.noticeTo(conn, "SESSION RESUME: already attached to this session");
        return;
    }
    // A bare token mints a new attachment; the revoked holder still has it.
    if (sessionAttachmentFenced(self, token, null)) {
        try self.failReply(conn, "SESSION", "SESSION_REVOKED", "An attachment of this session was revoked; resume with an exact credential");
        return;
    }

    // A live sibling is not an error and is never disconnected. Snapshot its
    // current identity/channels, attach this client to the same token group,
    // and leave the source untouched.
    if (self.sessions.findAttachedTokenSessionInAccount(account, token, cid)) |source| {
        const source_id = clientIdFromMonitor(source.client);
        const source_conn = self.connFor(source_id) orelse {
            markSessionResumeRetryable(self, conn);
            try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "live session attachment is converging; retry the same token");
            return;
        };
        const snapshot = encodeMigrationSnapshot(self, source_id, source_conn) orelse {
            markSessionResumeRetryable(self, conn);
            try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "could not snapshot the live session; retry the same token");
            return;
        };
        defer self.allocator.free(snapshot);
        if (!self.restoreEncodedMigrationSnapshot(id, conn, account, token, snapshot, .join_existing)) {
            markSessionResumeRetryable(self, conn);
            try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "live session attach failed; token remains valid");
            return;
        }
        conn.preserve_resume_credential_once = false;
        self.finishDeferredSessionAutojoin(id, conn, true);
        if (self.refreshPortableSessionReplicas(id, conn, account, token))
            self.flushDeferredSessionMeshAnnouncements(id, conn);
        try self.noticeTo(conn, "SESSION RESUME: attached to live session");
        return;
    }

    _ = self.sessions.findDetachedTokenSessionInAccount(account, token) orelse {
        try self.failReply(conn, "SESSION", "NO_SESSION", "No session matches that token");
        return;
    };
    const snapshot = self.sessions.copyDetachedSnapshotInAccount(self.allocator, account, token) catch null;
    defer if (snapshot) |bytes| self.allocator.free(bytes);
    // Bare legacy tokens carry no stable physical selector. They may clone
    // group state into this freshly minted attachment, but must never consume
    // a detached sibling or transfer its attachment-specific spool.
    const restored = if (snapshot) |bytes| self.restoreEncodedMigrationSnapshot(
        id,
        conn,
        account,
        token,
        bytes,
        .join_existing,
    ) else false;
    if (snapshot != null and !restored) {
        markSessionResumeRetryable(self, conn);
        try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "session restore failed; token remains valid");
        return;
    }
    if (snapshot == null and !self.sessions.joinTokenGroup(account, cid, token)) {
        markSessionResumeRetryable(self, conn);
        try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "session registry changed during resume; retry the same token");
        return;
    }
    if (snapshot == null) self.bindDeferredSessionMeshAnnouncements(id, conn, token);
    conn.preserve_resume_credential_once = false;
    self.finishDeferredSessionAutojoin(id, conn, true);
    if (self.refreshPortableSessionReplicas(id, conn, account, token))
        self.flushDeferredSessionMeshAnnouncements(id, conn);
    if (restored) {
        try self.noticeTo(conn, "SESSION RESUME: legacy session state cloned into a new attachment");
    } else {
        try self.noticeTo(conn, "SESSION RESUME: legacy session attached as a new attachment");
    }
    var event_buf: [default_reply_bytes]u8 = undefined;
    const event = std.fmt.bufPrint(&event_buf, "SESSION legacy-create-new account={s}", .{account}) catch return;
    self.publishOperEvent(.service, .notice, event) catch {};
}

pub const TrustedReclaimRoute = union(enum) {
    local,
    remote: struct {
        name: []u8,

        pub fn slice(self: *const @This()) []const u8 {
            return self.name;
        }
    },
};

pub fn trustedReclaimRoute(
    self: anytype,
    origin_node: u64,
    signer: session_reclaim_attachment.SignedClaim,
) ?TrustedReclaimRoute {
    const identity = self.config.node_identity orelse return null;
    if (origin_node == identity.shortId()) {
        if (!std.mem.eql(u8, &signer.signer, &identity.sign_kp.public_key)) return null;
        return .local;
    }
    lockSpin(&self.mesh_peer_identity_mu);
    defer self.mesh_peer_identity_mu.unlock();
    const count = @min(
        @as(usize, @intCast(self.net_peer_count.load(.acquire))),
        self.mesh_published_peers.items.len,
    );
    for (self.mesh_published_peers.items[0..count]) |peer| {
        if (peer.node_id != origin_node or
            !peer.public_key_present or
            !std.mem.eql(u8, &peer.public_key, &signer.signer)) continue;
        if (peer.name.len == 0) return null;
        const name = self.allocator.dupe(u8, peer.name) catch return null;
        return .{ .remote = .{ .name = name } };
    }
    return null;
}

pub fn handleMeshExactReclaim(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    account: []const u8,
    claim_hex: []const u8,
    attachment_id: sessions_mod.AttachmentId,
) !void {
    if (claim_hex.len % 2 != 0 or
        claim_hex.len / 2 < session_reclaim_attachment.min_claim_wire_len or
        claim_hex.len / 2 > session_reclaim_attachment.max_claim_wire_len)
    {
        try self.failReply(conn, "SESSION", "INVALID_TOKEN", "malformed exact mesh credential");
        return;
    }
    var raw: [session_reclaim_attachment.max_claim_wire_len]u8 = undefined;
    const wire = std.fmt.hexToBytes(raw[0 .. claim_hex.len / 2], claim_hex) catch {
        try self.failReply(conn, "SESSION", "INVALID_TOKEN", "exact mesh credential is not valid hex");
        return;
    };
    const signed = session_reclaim_attachment.decodeClaim(wire) catch {
        try self.failReply(conn, "SESSION", "INVALID_TOKEN", "malformed exact mesh claim");
        return;
    };
    session_reclaim_attachment.verifyClaim(signed) catch {
        try self.failReply(conn, "SESSION", "INVALID_TOKEN", "exact mesh claim failed verification");
        return;
    };
    const claim = signed.claim;
    if (self.session_group_restart_required or self.session_replica_store.groupRevokeForToken(claim.group_token) != null) {
        try self.failReply(conn, "SESSION", "SESSION_REVOKED", "Logical session is revoked");
        return;
    }
    const now: i64 = @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    session_reclaim_attachment.validateAt(claim, now, .{}) catch {
        try self.failReply(conn, "SESSION", "INVALID_TOKEN", "exact mesh claim expired or is not yet valid");
        return;
    };
    if (claim.kind != .exact_restore or
        claim.origin_node != claim.destination_node or
        !std.ascii.eqlIgnoreCase(claim.account, account) or
        !claim.attachment_id.eql(attachment_id))
    {
        try self.failReply(conn, "SESSION", "INVALID_TOKEN", "exact mesh claim does not match this session");
        return;
    }
    const route = trustedReclaimRoute(self, claim.origin_node, signed) orelse {
        try self.failReply(conn, "SESSION", "INVALID_TOKEN", "exact mesh claim signer is not a trusted route");
        return;
    };
    switch (route) {
        .local => try handleExactLocalResume(
            self,
            id,
            conn,
            account,
            claim.group_token,
            attachment_id,
            true,
        ),
        .remote => |remote_route| {
            defer self.allocator.free(remote_route.name);
            markSessionResumeRetryable(self, conn);
            var buf: [default_reply_bytes]u8 = undefined;
            const line = std.fmt.bufPrint(
                &buf,
                "SESSION REDIRECT: exact session lives on {s}; reconnect there to reclaim",
                .{remote_route.slice()},
            ) catch return;
            try self.noticeTo(conn, line);
        },
    }
}

/// Cross-server reclaim: `SESSION RESUME <mesh-token>` where the token is a
/// mesh-sealed `session_reclaim_mesh` blob (hex). Verify it under the mesh
/// shared key, confirm it is for the caller's OWN authenticated account, then
/// either attach to a local/replicated session or tell the client where a
/// replica can be obtained. Portable credentials are reusable for their
/// bounded lifetime: replay rejection would make two legitimate clients race
/// for ownership, contradicting the multi-attachment session contract.
pub fn handleMeshReclaim(self: anytype, id: client_model.ClientId, conn: *ConnState, account: []const u8, tok_hex: []const u8) !void {
    const key = self.config.mesh_pass;
    if (key.len == 0) {
        try self.failReply(conn, "SESSION", "INVALID_TOKEN", "cross-server reclaim is not enabled");
        return;
    }
    if (tok_hex.len % 2 != 0 or tok_hex.len / 2 > 512) {
        try self.failReply(conn, "SESSION", "INVALID_TOKEN", "malformed reclaim token");
        return;
    }
    var raw: [512]u8 = undefined;
    const rb = std.fmt.hexToBytes(raw[0 .. tok_hex.len / 2], tok_hex) catch {
        try self.failReply(conn, "SESSION", "INVALID_TOKEN", "reclaim token is not valid hex");
        return;
    };
    const now = self.meshWallMs();
    const fields = session_reclaim_mesh.open(key, rb, now) catch |e| {
        const msg = switch (e) {
            error.Expired => "reclaim token expired",
            error.BadMac => "reclaim token failed verification",
            else => "malformed reclaim token",
        };
        try self.failReply(conn, "SESSION", "INVALID_TOKEN", msg);
        return;
    };
    // A client may only reclaim sessions of its OWN authenticated account.
    if (!std.ascii.eqlIgnoreCase(fields.account, account)) {
        try self.failReply(conn, "SESSION", "INVALID_TOKEN", "reclaim token is for a different account");
        return;
    }
    const cid = monitorIdFromClient(id);
    const migrate_token = sessionTokenFromHex(fields.session_id) orelse {
        try self.failReply(conn, "SESSION", "INVALID_TOKEN", "reclaim token carries an invalid session id");
        return;
    };
    if (self.session_group_restart_required or self.session_replica_store.groupRevokeForToken(migrate_token) != null) {
        try self.failReply(conn, "SESSION", "SESSION_REVOKED", "Logical session is revoked");
        return;
    }
    if (self.sessions.clientHasToken(account, cid, migrate_token)) {
        self.finishDeferredSessionAutojoin(id, conn, true);
        try self.noticeTo(conn, "SESSION RESUME: already attached to this mesh session");
        return;
    }
    if (sessionAttachmentFenced(self, migrate_token, null)) {
        try self.failReply(conn, "SESSION", "SESSION_REVOKED", "An attachment of this session was revoked; resume with an exact credential");
        return;
    }

    // Join an already-live local attachment without disturbing it. This is
    // the common same-node multi-client path for an MTOKEN shared by browser
    // tabs/devices.
    if (self.sessions.findAttachedTokenSessionInAccount(account, migrate_token, cid)) |source| {
        const source_id = clientIdFromMonitor(source.client);
        const source_conn = self.connFor(source_id) orelse {
            markSessionResumeRetryable(self, conn);
            try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "live mesh attachment is converging; retry the same token");
            return;
        };
        const snapshot = encodeMigrationSnapshot(self, source_id, source_conn) orelse {
            markSessionResumeRetryable(self, conn);
            try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "could not snapshot the live mesh session; retry the same token");
            return;
        };
        defer self.allocator.free(snapshot);
        if (!self.restoreEncodedMigrationSnapshot(id, conn, account, migrate_token, snapshot, .join_existing)) {
            markSessionResumeRetryable(self, conn);
            try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "mesh session attach failed; token remains valid");
            return;
        }
        conn.preserve_resume_credential_once = false;
        _ = self.markPortableResumeIssuedForConn(id, conn, account);
        self.finishDeferredSessionAutojoin(id, conn, true);
        if (self.refreshPortableSessionReplicas(id, conn, account, migrate_token))
            self.flushDeferredSessionMeshAnnouncements(id, conn);
        try self.noticeTo(conn, "SESSION RESUME: attached to live mesh session");
        return;
    }

    const detached = self.sessions.findDetachedTokenSessionInAccount(account, migrate_token);
    const ghost: ?sessions_mod.ClientId = if (detached) |session| session.client else null;
    const origin_is_self = std.mem.eql(u8, fields.origin_node, self.serverName());
    // A live-session migration capsule for this exact session token may have
    // been shipped ahead of the client by the owning node. The token's HMAC,
    // expiry and account-ownership checks above gate this restore
    // EXACTLY as they gate the legacy grant paths — migration never weakens
    // them. A staged capsule means the full session state is now HERE, so a
    // would-be redirect becomes a local restore.
    const have_capsule = if (self.pending_migrations) |*pm|
        pm.getLive(migrate_token, @intCast(@min(now, @as(u64, std.math.maxInt(i64))))) != null
    else
        false;
    var buf: [default_reply_bytes]u8 = undefined;
    // A signed staged snapshot is a bounded replica, not a one-shot transfer.
    // Keep it staged so every authenticated client presenting the same valid
    // MTOKEN can attach on this node.
    if (have_capsule and now <= fields.expiry_ms) {
        const staged_bind: sessions_mod.TokenBindKind = if (ghost != null)
            .join_existing
        else
            .{ .adopt_verified = true };
        if (self.restoreStagedMigration(id, conn, account, migrate_token, staged_bind, null)) {
            conn.preserve_resume_credential_once = false;
            _ = self.markPortableResumeIssuedForConn(id, conn, account);
            self.finishDeferredSessionAutojoin(id, conn, true);
            if (self.refreshPortableSessionReplicas(id, conn, account, migrate_token))
                self.flushDeferredSessionMeshAnnouncements(id, conn);
            try self.noticeTo(conn, "SESSION RESUME: attached to replicated mesh session");
            const event = std.fmt.bufPrint(&buf, "SESSION replica-attached account={s}", .{account}) catch return;
            self.publishOperEvent(.service, .notice, event) catch {};
            return;
        }
        // Restore failed mid-way: fall through to the legacy decision so the
        // client still gets a coherent (redirect/deny) answer.
    }
    const peer_names = self.readPeerNames() catch PeerNameSnapshot{
        .names = &.{},
        .count = 0,
        .allocator = self.allocator,
        .owned = false,
    };
    defer peer_names.deinit();
    var origin_reachable = origin_is_self;
    for (0..peer_names.count) |i| {
        const name = peer_names.name(i);
        if (std.ascii.eqlIgnoreCase(name, fields.origin_node)) {
            origin_reachable = true;
            break;
        }
    }
    switch (session_reclaim_mesh.decide(fields, ghost != null, origin_is_self, origin_reachable, false, now)) {
        .grant_local => {
            // Legacy SRM1 has only group authority. Clone its state into the
            // claimant's fresh attachment; never consume a detached sibling
            // or transfer attachment-specific durable delivery ownership.
            const local_snapshot = self.sessions.copyDetachedSnapshotInAccount(self.allocator, account, migrate_token) catch null;
            defer if (local_snapshot) |bytes| self.allocator.free(bytes);
            const restored = if (local_snapshot) |bytes| self.restoreEncodedMigrationSnapshot(
                id,
                conn,
                account,
                migrate_token,
                bytes,
                .join_existing,
            ) else false;

            if (local_snapshot != null and !restored) {
                markSessionResumeRetryable(self, conn);
                try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "session restore failed; token remains valid");
                return;
            }

            if (ghost) |g| {
                _ = g;
                if (local_snapshot == null and !self.sessions.joinTokenGroup(account, cid, migrate_token)) {
                    markSessionResumeRetryable(self, conn);
                    try self.warnReply(conn, "SESSION", "TEMPORARILY_UNAVAILABLE", "mesh session registry changed during resume; retry the same token");
                    return;
                }
            } else unreachable;
            if (local_snapshot == null) self.bindDeferredSessionMeshAnnouncements(id, conn, migrate_token);
            conn.preserve_resume_credential_once = false;
            _ = self.markPortableResumeIssuedForConn(id, conn, account);
            self.finishDeferredSessionAutojoin(id, conn, restored);
            if (self.refreshPortableSessionReplicas(id, conn, account, migrate_token))
                self.flushDeferredSessionMeshAnnouncements(id, conn);
            if (restored) {
                try self.noticeTo(conn, "SESSION RESUME: session restored (cross-server)");
            } else {
                try self.noticeTo(conn, "SESSION RESUME: session reclaimed (cross-server)");
            }
            const event = std.fmt.bufPrint(&buf, "SESSION {s} cross-server account={s}", .{ if (restored) "restored" else "reclaimed", account }) catch return;
            self.publishOperEvent(.service, .notice, event) catch {};
        },
        .grant_redirect => |node| {
            // The session lives on `node`; the client must reconnect there. The
            // owning node ships the migration capsule from its own grant_local
            // path (above) when it consumes the ghost, so the peer the client
            // lands on already has the staged capsule to restore from.
            markSessionResumeRetryable(self, conn);
            const line = std.fmt.bufPrint(&buf, "SESSION REDIRECT: session lives on {s}; reconnect there to reclaim", .{node}) catch return;
            try self.noticeTo(conn, line);
        },
        .deny_expired => try self.failReply(conn, "SESSION", "INVALID_TOKEN", "reclaim token expired"),
        .deny_replay => unreachable, // reusable credentials are never probed as consumed
        .deny_unknown => try self.failReply(conn, "SESSION", "NO_SESSION", "no matching session on origin node"),
        .deny_unreachable => {
            markSessionResumeRetryable(self, conn);
            try self.warnReply(conn, "SESSION", "ORIGIN_UNREACHABLE", "origin is disconnected; retry this resume credential when the mesh converges");
        },
    }
}

// -----------------------------------------------------------------------
// Live cross-mesh session migration (Helix migration_relay over Undertow).
//
// A node that holds a detached session ("origin"/owner) ships a signed
// migration capsule to its secured peers ahead of the client's reconnect.
// The peer that receives the capsule verifies it (`MigrationTarget.accept`)
// and stages it in `pending_migrations`, keyed by the 16-byte session token.
// When the client reconnects there and presents its mesh-sealed reclaim
// token, `handleMeshReclaim` consumes the staged capsule and restores the
// full session, REUSING the same restore helpers as the Helix UPGRADE path
// (`session.restore` + `world.registerNick` + `world.restoreMember`).
// -----------------------------------------------------------------------

/// The Ed25519 signing identity for migration capsules — the SAME key used to
/// sign oper grants (node identity), so a receiving peer verifies a capsule
/// against `peerNodeKey()` exactly as it does an oper grant.
pub fn migrationKeypair(self: anytype) ?migration_relay.KeyPair {
    return self.meshSignKey();
}

/// Build a borrowed `migration_relay.Snapshot` of `conn`'s session into the
/// caller-provided channel-name buffer. The returned snapshot borrows `conn`'s
/// inline session buffers + `chan_buf`, so it must be encoded before `conn` is
/// mutated. Mirrors the field set the Helix UPGRADE snapshot carries.
pub fn buildMigrationSnapshot(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    chan_buf: [][]const u8,
    chan_mode_buf: []u8,
    umode_buf: []u8,
) migration_relay.Snapshot {
    const wid = worldIdFromClient(id);
    const nch = self.world.channelsOf(wid, chan_buf);
    var chan_n: usize = 0;
    for (chan_buf[0..nch]) |chan| {
        const modes = self.world.memberModes(chan, wid) orelse continue;
        chan_buf[chan_n] = chan;
        chan_mode_buf[chan_n] = modes.bits;
        chan_n += 1;
    }
    const umodes = conn.session.umodeString(umode_buf);
    return .{
        .nick = conn.session.displayName(),
        .umodes = umodes,
        .channels = chan_buf[0..chan_n],
        .channel_modes = chan_mode_buf[0..chan_n],
        .realname = conn.session.realname(),
        .host = conn.session.host(),
        .account = conn.session.account() orelse "",
        .away = conn.session.awayMessage() orelse "",
        .username = conn.session.username(),
        .is_oper = conn.session.isOper(),
    };
}

pub fn encodeMigrationSnapshot(self: anytype, id: client_model.ClientId, conn: *ConnState) ?[]u8 {
    const chan_cap = self.world.channelCountOf(worldIdFromClient(id));
    const chan_buf = self.allocator.alloc([]const u8, chan_cap) catch return null;
    defer self.allocator.free(chan_buf);
    const chan_mode_buf = self.allocator.alloc(u8, chan_cap) catch return null;
    defer self.allocator.free(chan_mode_buf);
    var umode_buf: [usermode.MAX_MODE_CHANGES + 2]u8 = undefined;
    const snapshot = buildMigrationSnapshot(self, id, conn, chan_buf, chan_mode_buf, umode_buf[0..]);
    return snapshot.encode(self.allocator) catch null;
}

/// Ship a migration capsule for the live attachment `conn` (the session
/// identified by the 16-byte `session_token`) to every established secured
/// peer, so another client can attach there immediately and a resumed node
/// can establish reciprocal routes. Detach snapshots use the companion
/// detached-copy path below. Best-effort: a missing signing key or any
/// encode/ship failure silently no-ops (the legacy redirect path still
/// works). Uses `MigrationOrigin.prepare` for canonical hashing/signatures.
pub fn shipSessionMigration(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    account: []const u8,
    session_token: session_migrate.Token,
) bool {
    const chan_cap = self.world.channelCountOf(worldIdFromClient(id));
    const chan_buf = self.allocator.alloc([]const u8, chan_cap) catch {
        _ = self.sessions.markTokenReplicaDirty(session_token);
        return false;
    };
    defer self.allocator.free(chan_buf);
    const chan_mode_buf = self.allocator.alloc(u8, chan_cap) catch {
        _ = self.sessions.markTokenReplicaDirty(session_token);
        return false;
    };
    defer self.allocator.free(chan_mode_buf);
    var umode_buf: [usermode.MAX_MODE_CHANGES + 2]u8 = undefined;
    const snapshot = buildMigrationSnapshot(self, id, conn, chan_buf, chan_mode_buf, umode_buf[0..]);

    const snapshot_bytes = snapshot.encode(self.allocator) catch {
        _ = self.sessions.markTokenReplicaDirty(session_token);
        return false;
    };
    defer self.allocator.free(snapshot_bytes);
    // Set the durable retry bit BEFORE crossing the Store boundary. A
    // successful accept clears it; every allocation/signing/capacity failure
    // leaves both the exact publication and deferred sidecars retryable.
    _ = self.sessions.markTokenReplicaDirty(session_token);
    const published = publishSessionReplicaUpsert(
        self,
        session_token,
        account,
        snapshot.nick,
        snapshot_bytes,
        self.sessions.tokenHasAttachedPortable(session_token),
        .resume_eligible,
    );
    // Rolling-old compatibility is an independent best-effort sidecar. A
    // legacy encode/send failure must never suppress the v2 signed OFFER.
    const wire = encodeSessionMigration(self, account, session_token, snapshot) orelse return published;
    defer self.allocator.free(wire);
    self.broadcastSessionMigration(session_token, wire);
    recordSessionReplicaIdentity(self, session_token, account, snapshot.nick);
    return published;
}

pub fn recordSessionReplicaRoute(self: anytype, token: session_migrate.Token, peer: u64) void {
    const key = SessionReplicaRoute{ .token = token, .peer = peer };
    if (self.session_replica_routes.contains(key)) return;
    // Bound stale routes without evicting a token that still belongs to a
    // live/detached local logical session.  Independent arbitrary eviction
    // used to delete an active route while its identity row survived (or the
    // reverse), permanently disabling a valid remote attachment at the cap.
    const cap = @max(@as(usize, 64), self.config.session_max_pending_migrations *| 16);
    if (self.session_replica_routes.count() >= cap) {
        var it = self.session_replica_routes.keyIterator();
        var stale: ?SessionReplicaRoute = null;
        while (it.next()) |candidate| {
            if (!sessionReplicaTokenTracked(self, candidate.token)) {
                stale = candidate.*;
                break;
            }
        }
        if (stale) |evict| {
            _ = self.session_replica_routes.remove(evict);
        } else return; // all entries are pinned active; refuse unsafe eviction
    }
    self.session_replica_routes.put(self.allocator, key, {}) catch {};
    if (self.session_replica_identities.get(token)) |identity| rebuildSessionReplicaNick(self, identity.nickSlice());
}

pub fn sessionReplicaIndexCap(self: anytype) usize {
    return @max(@as(usize, 64), self.config.session_max_pending_migrations *| 16);
}

pub fn sessionReplicaTokenTracked(self: anytype, token: session_migrate.Token) bool {
    var account_buf: [session_replica_account_max]u8 = undefined;
    return self.sessions.findByTokenInto(token, &account_buf) != null;
}

pub fn removeSessionReplicaRoutes(self: anytype, token: session_migrate.Token) void {
    while (true) {
        var it = self.session_replica_routes.keyIterator();
        var found: ?SessionReplicaRoute = null;
        while (it.next()) |route| {
            if (std.crypto.timing_safe.eql(session_migrate.Token, route.token, token)) {
                found = route.*;
                break;
            }
        }
        if (found) |route| {
            _ = self.session_replica_routes.remove(route);
        } else return;
    }
}

pub fn recordSessionReplicaIdentity(
    self: anytype,
    token: session_migrate.Token,
    account: []const u8,
    nick: []const u8,
) void {
    if (account.len == 0 or account.len > session_replica_account_max or nick.len == 0 or nick.len > session_replica_nick_max) return;
    if (!self.session_replica_identities.contains(token) and self.session_replica_identities.count() >= sessionReplicaIndexCap(self)) {
        var it = self.session_replica_identities.keyIterator();
        var stale: ?session_migrate.Token = null;
        while (it.next()) |candidate| {
            if (!sessionReplicaTokenTracked(self, candidate.*)) {
                stale = candidate.*;
                break;
            }
        }
        if (stale) |evicted_token| {
            const evicted = self.session_replica_identities.get(evicted_token);
            _ = self.session_replica_identities.remove(evicted_token);
            removeSessionReplicaRoutes(self, evicted_token);
            if (evicted) |identity| rebuildSessionReplicaNick(self, identity.nickSlice());
        } else return; // never split an active identity from its route
    }
    const result = self.session_replica_identities.getOrPut(self.allocator, token) catch return;
    const previous: ?SessionReplicaIdentity = if (result.found_existing) result.value_ptr.* else null;
    const identity = result.value_ptr;
    @memcpy(identity.account[0..account.len], account);
    identity.account_len = @intCast(account.len);
    @memcpy(identity.nick[0..nick.len], nick);
    identity.nick_len = @intCast(nick.len);
    if (previous) |old| {
        if (!std.ascii.eqlIgnoreCase(old.nickSlice(), nick)) rebuildSessionReplicaNick(self, old.nickSlice());
    }
    rebuildSessionReplicaNick(self, nick);
}

pub fn sessionReplicaIdentityIsCurrentDetached(
    self: anytype,
    token: session_migrate.Token,
    identity: *const SessionReplicaIdentity,
    nick: []const u8,
) bool {
    if (!hasSessionReplicaRoute(self, token)) return false;
    const encoded_opt = self.sessions.copyDetachedSnapshotInAccount(self.allocator, identity.accountSlice(), token) catch return false;
    const encoded = encoded_opt orelse return false;
    defer self.allocator.free(encoded);
    var snapshot = migration_relay.Snapshot.decode(self.allocator, encoded) catch return false;
    defer snapshot.deinit(self.allocator);
    return std.ascii.eqlIgnoreCase(snapshot.account, identity.accountSlice()) and
        std.ascii.eqlIgnoreCase(snapshot.nick, nick);
}

pub fn rebuildSessionReplicaNick(self: anytype, nick: []const u8) void {
    const key = SessionReplicaNickKey.init(nick) orelse return;
    var candidates = SessionReplicaNickCandidates{};
    var it = self.session_replica_identities.iterator();
    while (it.next()) |entry| {
        if (!std.ascii.eqlIgnoreCase(entry.value_ptr.nickSlice(), nick)) continue;
        // Only current detached snapshots can authorize the fallback lookup.
        // Historical identity rows therefore cannot make a live token
        // permanently ambiguous, and the hot path remains O(1)/two checks.
        if (!sessionReplicaIdentityIsCurrentDetached(self, entry.key_ptr.*, entry.value_ptr, nick)) continue;
        if (candidates.count < candidates.tokens.len) {
            candidates.tokens[candidates.count] = entry.key_ptr.*;
            candidates.count += 1;
        } else {
            candidates.ambiguous = true;
            break;
        }
    }
    if (candidates.count == 0) {
        _ = self.session_replica_nicks.remove(key);
    } else {
        self.session_replica_nicks.put(self.allocator, key, candidates) catch {};
    }
}

pub fn hasSessionReplicaRoute(self: anytype, token: session_migrate.Token) bool {
    var it = self.session_replica_routes.keyIterator();
    while (it.next()) |route| {
        if (std.crypto.timing_safe.eql(session_migrate.Token, route.token, token)) return true;
    }
    return false;
}

/// Resolve an otherwise-unroutable nick through one detached portable
/// session snapshot that this node already replicated to authenticated peers.
/// The case-folded primary index makes attacker-controlled misses O(1) and
/// validates at most two matching current snapshots. More candidates are an
/// explicit ambiguity marker and fail closed.
pub fn detachedReplicaTokenForNick(self: anytype, nick: []const u8) ?session_migrate.Token {
    const key = SessionReplicaNickKey.init(nick) orelse return null;
    const candidates = self.session_replica_nicks.get(key) orelse return null;
    if (candidates.ambiguous) return null;
    var found: ?session_migrate.Token = null;
    for (candidates.tokens[0..candidates.count]) |token| {
        if (!hasSessionReplicaRoute(self, token)) continue;
        const identity = self.session_replica_identities.getPtr(token) orelse continue;
        const encoded = self.sessions.copyDetachedSnapshotInAccount(self.allocator, identity.accountSlice(), token) catch null orelse continue;
        defer self.allocator.free(encoded);
        var snapshot = migration_relay.Snapshot.decode(self.allocator, encoded) catch continue;
        defer snapshot.deinit(self.allocator);
        if (!std.ascii.eqlIgnoreCase(snapshot.account, identity.accountSlice())) continue;
        if (!std.ascii.eqlIgnoreCase(snapshot.nick, nick)) continue;
        if (found) |previous| {
            if (!std.crypto.timing_safe.eql(session_migrate.Token, previous, token)) return null;
        } else {
            found = token;
        }
    }
    return found;
}

pub const LiveRecipientReplica = union(enum) {
    none,
    exact: session_migrate.Token,
    unresolved,
};

pub fn hasActiveSecuredSessionReplicaPeer(self: anytype, peer: u64) bool {
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const link = slot.value.s2s_secured orelse continue;
            if (link.established() and link.remoteNodeId() == peer) return true;
        }
    }
    return false;
}

pub fn hasSecureRelayV2GuestPeer(self: anytype, peer: u64) bool {
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const link = slot.value.s2s_secured orelse continue;
            if (link.established() and link.remoteNodeId() == peer and link.supportsSecureRelayV2Guest())
                return true;
        }
    }
    return false;
}

pub const ReadMarkerMeshStateForTest = struct {
    found: bool = false,
    established: bool = false,
    supports: bool = false,
    supports_relay_v2: bool = false,
    marker_seen: bool = false,
    burst_done: bool = false,
    replay_pending: bool = false,
    replay_burst_pending: bool = false,
    burst_stage: u8 = 0,
    fact_count: usize = 0,
    secured_slots: usize = 0,
};

pub fn readMarkerMeshStateForTest(self: anytype, peer: u64) ReadMarkerMeshStateForTest {
    self.world.lockWrite();
    defer self.world.unlockWrite();
    var state = ReadMarkerMeshStateForTest{ .fact_count = self.read_marker_facts.count() };
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied or slot.value.closing) continue;
            const link = slot.value.s2s_secured orelse continue;
            state.secured_slots += 1;
            if (link.remoteNodeId() != peer) continue;
            state.found = true;
            state.established = link.established();
            state.supports = link.supportsReadMarkers();
            state.supports_relay_v2 = link.supportsSecureRelayV2();
            state.marker_seen = slot.value.read_marker_capability_seen;
            state.burst_done = slot.value.s2s_burst_done;
            state.replay_pending = slot.value.session_replica_replay_pending;
            state.replay_burst_pending = slot.value.session_replica_resync_burst_pending;
            state.burst_stage = @backingInt(slot.value.mesh_burst_stage);
            return state;
        }
    }
    return state;
}

pub fn setSecureRelayV2GuestPeerForTest(self: anytype, peer: u64, enabled: bool) bool {
    if (comptime !builtin.is_test) return false;
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const link = slot.value.s2s_secured orelse continue;
            if (!link.established() or link.remoteNodeId() != peer) continue;
            const inner = link.inner orelse continue;
            inner.peer.peer_supports_message_v2_guest = enabled;
            return true;
        }
    }
    return false;
}

/// Resolve a live portable target only from the winning nick home plus its
/// unique signed OFFER, a current nonconflicted remote attachment lease, and
/// Store provenance through an active authenticated secured peer. A bare
/// nickname claim or a stale compatibility row never supplies MESSAGE_V2's
/// recipient route.
pub fn liveAttachedReplicaForNick(self: anytype, nick: []const u8) LiveRecipientReplica {
    const now_wall: i64 = @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    const home = self.meshNickHomeNode(nick);
    const Candidate = struct { token: session_migrate.Token, origin: u64 };
    const identity = if (home) |origin| blk: {
        const exact = (self.session_replica_store.uniqueLiveOriginNick(origin, nick, now_wall) catch
            return .unresolved) orelse return .none;
        break :blk Candidate{ .token = exact.token, .origin = origin };
    } else blk: {
        // Nick MEMBERSHIP is intentionally direct-origin scoped. A signed
        // portable OFFER can still be the only authenticated authority for
        // a far attached recipient, so select a unique current best token
        // identity by signed nick while refusing concurrent token claims.
        var candidate: ?Candidate = null;
        var entries = self.session_replica_store.entries.iterator();
        while (entries.next()) |slot| {
            const key = slot.key_ptr.*;
            const entry = slot.value_ptr;
            if (now_wall > entry.expires_at_ms or entry.quarantine_until_ms != null or
                !std.ascii.eqlIgnoreCase(entry.nick, nick)) continue;
            const best = self.session_replica_store.bestLiveIdentity(key.token, now_wall) orelse continue;
            if (best != entry) continue;
            if (candidate) |prior| {
                if (!std.crypto.timing_safe.eql(sessions_mod.Token, prior.token, key.token))
                    return .unresolved;
                continue;
            }
            candidate = .{ .token = key.token, .origin = key.origin_node };
        }
        break :blk candidate orelse return .none;
    };
    const origin = identity.origin;
    const exact = (self.session_replica_store.uniqueLiveOriginNick(origin, nick, now_wall) catch
        return .unresolved) orelse return .none;
    if (!std.crypto.timing_safe.eql(sessions_mod.Token, exact.token, identity.token)) return .unresolved;
    if (!self.session_replica_store.hasAttachedOriginOtherThan(identity.token, self.config.node_id, now_wall))
        return .none;

    var routes: [64]session_replica_v2.Store.Route = undefined;
    const route_count = self.session_replica_store.routesInto(identity.token, &routes);
    if (route_count != self.session_replica_store.routeCountForToken(identity.token)) return .unresolved;
    var active_route = false;
    for (routes[0..route_count]) |route| {
        if (route.destination == self.config.node_id or route.next_hop == 0) continue;
        if (home) |home_node| if (route.destination != home_node) continue;
        if (!sessionReplicaOriginHasCurrentAttachmentLease(self, identity.token, route.destination, now_wall)) continue;
        if (!self.session_replica_store.hasReplicaParent(identity.token, route.destination, route.next_hop)) continue;
        if (!hasActiveSecuredSessionReplicaPeer(self, route.next_hop)) continue;
        active_route = true;
        break;
    }
    return if (active_route) .{ .exact = identity.token } else .unresolved;
}

pub fn sessionReplicaOriginHasCurrentAttachmentLease(
    self: anytype,
    token: session_migrate.Token,
    origin: u64,
    now_wall: i64,
) bool {
    var leases = self.session_replica_store.attachment_leases.iterator();
    while (leases.next()) |slot| {
        const key = slot.key_ptr;
        if (key.origin_node != origin or
            !std.crypto.timing_safe.eql(session_migrate.Token, key.token, token)) continue;
        if (self.relayV2AttachmentLeaseIsCurrent(token, origin, slot.value_ptr, now_wall)) return true;
    }
    return false;
}

/// Sign and wrap one portable snapshot. Detach-time fanout and peer-rejoin
/// anti-entropy deliberately share this path so nonce/epoch ordering,
/// account binding, and replay policy cannot drift apart.
pub fn encodeSessionMigration(
    self: anytype,
    account: []const u8,
    session_token: session_migrate.Token,
    snapshot: migration_relay.Snapshot,
) ?[]u8 {
    const kp = migrationKeypair(self) orelse return null;

    // The relay object verifies and signs one message. Durable replay/order
    // state lives in the bounded token-keyed pending/tombstone store, not in
    // the relay's unbounded account/nonce maps (which also collide across
    // independent origin peers whose counters start at the same value).
    var origin = migration_relay.MigrationOrigin.init(self.allocator, kp);
    defer origin.deinit();

    // Reserve six decimal digits per wall-clock millisecond for same-tick
    // offers. The process-local floor makes every offer strictly newer;
    // wall time makes restart/USR2 epochs comparable at another host.
    const wall_epoch = @max(@as(u64, 1), self.meshWallMs()) *| 1_000_000;
    lockSpin(&self.mesh_clock_lock);
    const next_epoch = std.math.add(u64, self.migration_offer_epoch, 1) catch {
        self.mesh_clock_lock.unlock();
        return null;
    };
    const epoch = @max(wall_epoch, next_epoch);
    if (epoch <= self.migration_offer_epoch) {
        self.mesh_clock_lock.unlock();
        return null;
    }
    self.migration_offer_epoch = epoch;
    self.mesh_clock_lock.unlock();
    var prepared = origin.prepare(account, snapshot, epoch, epoch) catch return null;
    defer prepared.deinit(self.allocator);

    // Wrap the relay frame in a session_migrate.Capsule keyed by the 16-byte
    // session token (the key the attachment side looks up), and ship it over the
    // secured mesh. The relay frame bytes ARE the capsule's snapshot blob.
    const cap = session_migrate.Capsule{
        .token = session_token,
        .account = account,
        .snapshot = prepared.frame_bytes,
    };
    return session_migrate.encode(self.allocator, cap) catch null;
}

pub const SessionPublicationCause = enum { mutation, renewal, retry };

/// Re-encode one dirty portable token from a live attachment (preferred) or
/// its retained detached snapshot. The dirty bit remains set until
/// `publishSessionReplicaUpsert` synchronously accepts the canonical signed
/// object into the local Store; allocation/signing/Store failures therefore
/// become retryable rather than silently losing a JOIN/PART mutation.
pub fn publishCurrentSessionReplicaToken(self: anytype, token: session_migrate.Token) bool {
    return publishCurrentSessionReplicaTokenFor(self, token, .mutation);
}

pub fn publishCurrentSessionReplicaTokenFor(self: anytype, token: session_migrate.Token, cause: SessionPublicationCause) bool {
    var account_buf: [session_replica_account_max]u8 = undefined;
    const match = self.sessions.findByTokenInto(token, &account_buf) orelse return false;
    const rows = self.sessions.copySessionsAlloc(self.allocator, match.account) catch return false;
    defer self.allocator.free(rows);
    const handle = self.sessions.resumeHandleForClient(match.account, match.client) orelse return false;
    if (!handle.portable) {
        if (!sessionGroupEnabled(self)) return false;
        var attached = false;
        var registered = false;
        for (rows) |row| if (row.attached and std.crypto.timing_safe.eql(sessions_mod.Token, row.token, token)) {
            attached = true;
            if (self.connFor(clientIdFromMonitor(row.client))) |conn| registered = registered or conn.session.registered();
        };
        if (attached and !registered) return false;
        return publishSessionReplicaUpsertFor(self, token, match.account, "", "", attached, .inventory_only, cause);
    }

    for (rows) |row| {
        if (!row.attached or !std.crypto.timing_safe.eql(sessions_mod.Token, row.token, token)) continue;
        const id = clientIdFromMonitor(row.client);
        const conn = self.connFor(id) orelse continue;
        if (conn.closing or conn.s2s != null or conn.s2s_secured != null) continue;
        const account = conn.session.account() orelse continue;
        if (!std.ascii.eqlIgnoreCase(account, match.account)) continue;
        const snapshot = encodeMigrationSnapshot(self, id, conn) orelse continue;
        defer self.allocator.free(snapshot);
        if (publishSessionReplicaUpsertFor(self, token, match.account, conn.session.displayName(), snapshot, true, .resume_eligible, cause)) return true;
    }

    // A disconnect may race the retry turn after preserving an exact owned
    // snapshot in SessionStore. That detached copy is still a valid source;
    // it keeps the mutation retryable without retaining a dead ConnState.
    const encoded = self.sessions.copyDetachedSnapshotInAccount(self.allocator, match.account, token) catch null orelse return false;
    defer self.allocator.free(encoded);
    var snapshot = migration_relay.Snapshot.decode(self.allocator, encoded) catch return false;
    defer snapshot.deinit(self.allocator);
    if (!std.ascii.eqlIgnoreCase(snapshot.account, match.account)) return false;
    return publishSessionReplicaUpsertFor(self, token, match.account, snapshot.nick, encoded, false, .resume_eligible, cause);
}

/// Cross the publication boundary for one exact logical token. Remote
/// projection deliberately does nothing: the accepted signed object was
/// already forwarded canonically by `drainSessionReplicaV2`.
pub fn convergeSessionReplicaToken(
    self: anytype,
    token: session_migrate.Token,
    source: SessionReplicaConvergenceSource,
) void {
    switch (source) {
        .remote_projection => return,
        .local_mutation => {},
    }
    if (tokenIsNull(token)) return;
    const armed = if (sessionGroupEnabled(self)) self.sessions.markTokenInventoryDirty(token) else self.sessions.markTokenReplicaDirty(token);
    if (!armed) return;
    _ = publishCurrentSessionReplicaToken(self, token);
}

pub fn commitPortableSessionMutation(self: anytype, id: client_model.ClientId, conn: *ConnState) bool {
    const account = conn.session.account() orelse return true;
    const handle = self.sessions.resumeHandleForClient(account, monitorIdFromClient(id)) orelse return true;
    if ((!handle.portable and !sessionGroupEnabled(self)) or tokenIsNull(handle.token)) return true;
    const armed = if (sessionGroupEnabled(self)) self.sessions.markTokenInventoryDirty(handle.token) else self.sessions.markTokenReplicaDirty(handle.token);
    if (!armed) return false;
    return publishCurrentSessionReplicaToken(self, handle.token);
}

/// Reactor-0 bounded retry for local mutations that could not allocate,
/// encode, sign, or enter the local Store on their command turn. Successful
/// tokens clear themselves only at Store acceptance; failures stay dirty for
/// the next turn.
pub fn retryDirtySessionReplicaTokens(self: anytype) void {
    var tokens: [session_replica_dirty_retry_batch]sessions_mod.Token = undefined;
    const dirty = self.sessions.dirtyReplicaTokensInto(&tokens);
    for (dirty) |token| {
        self.stats.onSessionPublication(.retry_attempt);
        if (publishCurrentSessionReplicaTokenFor(self, token, .retry))
            self.stats.onSessionPublication(.retry_completed);
    }
    self.flushReadyDeferredSessionMeshAnnouncements();
}

pub fn retryDirtySessionReplicaProjections(self: anytype) void {
    var tokens: [session_replica_dirty_retry_batch]sessions_mod.Token = undefined;
    const dirty = self.sessions.dirtyProjectionTokensInto(&tokens);
    for (dirty) |token| _ = self.projectBestSessionReplicaV2(token);
}

/// Retry final removal authority after the row that would normally carry a
/// dirty bit no longer exists. A failed REVOKE leaves the local-origin OFFER
/// in the checkpointed Store, so this ordered bounded scan is both the retry
/// journal and its hot-upgrade recovery path.
pub fn retryOrphanedLocalSessionReplicaRevokes(self: anytype) void {
    if (self.config.node_identity == null) return;
    const now_wall: i64 = @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    var tokens: [session_replica_dirty_retry_batch]session_migrate.Token = undefined;
    const page = self.session_replica_store.storedTokensAfter(
        self.session_replica_orphan_revoke_cursor,
        &tokens,
    );
    if (page.len == 0) {
        self.session_replica_orphan_revoke_cursor = null;
        return;
    }
    for (page) |token| {
        const entry = self.session_replica_store.getOriginInventory(token, self.config.node_id) orelse continue;
        if (self.sessions.containsToken(token)) {
            if (!entry.resume_eligible and sessionGroupEnabled(self) and
                now_wall >= entry.expires_at_ms - @as(i64, @intCast(mesh_reclaim_ttl_ms / 2)))
                _ = publishCurrentSessionReplicaToken(self, token);
            continue;
        }
        self.publishSessionReplicaRevoke(token);
    }
    self.session_replica_orphan_revoke_cursor = if (page.len == tokens.len) page[page.len - 1] else null;
}

pub fn scheduleSessionReplicaStageRetry(self: anytype) void {
    if (self.session_replica_stage_retry_pending) {
        // A new failed token may sort behind the active value cursor. Force
        // one wrap after this pass so mutation churn cannot strand it.
        self.session_replica_stage_retry_pass_failed = true;
    } else {
        self.session_replica_stage_retry_cursor = null;
        self.session_replica_stage_retry_pass_failed = false;
    }
    self.session_replica_stage_retry_pending = true;
}

pub fn retrySessionReplicaStoreStages(self: anytype) void {
    if (!self.session_replica_stage_retry_pending) return;

    const now_wall: i64 = @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    var tokens: [session_replica_dirty_retry_batch]session_migrate.Token = undefined;
    const page = self.session_replica_store.authorityTokensAfter(
        now_wall,
        self.session_replica_stage_retry_cursor,
        &tokens,
    );
    if (page.len == 0) {
        if (self.session_replica_stage_retry_pass_failed) {
            self.session_replica_stage_retry_cursor = null;
            self.session_replica_stage_retry_pass_failed = false;
        } else {
            self.session_replica_stage_retry_pending = false;
            self.session_replica_stage_retry_cursor = null;
        }
        return;
    }

    for (page) |token| _ = self.projectBestSessionReplicaV2(token);
    self.session_replica_stage_retry_cursor = page[page.len - 1];
    if (page.len < tokens.len) {
        if (self.session_replica_stage_retry_pass_failed) {
            self.session_replica_stage_retry_cursor = null;
            self.session_replica_stage_retry_pass_failed = false;
        } else {
            self.session_replica_stage_retry_pending = false;
            self.session_replica_stage_retry_cursor = null;
        }
    }
}

pub fn nextSessionReplicaRevision(self: anytype) session_replica_v2.Revision {
    // The mesh HLC is snapshotted across Helix UPGRADE and never regresses.
    // Reusing it here makes revisions restart-safe without a second volatile
    // counter that could repeat after exec/resume.
    const stamp = self.nextMeshHlc();
    return .{
        .epoch = mesh_clock_mod.MeshClock.physicalOf(stamp),
        .sequence = stamp,
        .origin_node = self.config.node_id,
    };
}

/// Mint one short positive proof for this node's current local OFFER. The
/// lease uses a strictly newer HLC revision and is stored before fanout, so
/// reconnect replay can recover a socket-send failure. A failure keeps the
/// token dirty: exact-token retry can reuse a still-current accepted OFFER
/// and finish its lease without relying on volatile per-link state.
pub fn publishSessionAttachmentLease(self: anytype, token: session_migrate.Token) bool {
    if (self.session_group_restart_required or self.session_replica_store.groupRevokeForToken(token) != null) return false;
    if (!self.sessions.tokenHasAttachedPortable(token)) {
        if (!sessionGroupEnabled(self)) return false;
        var account_buf: [session_replica_account_max]u8 = undefined;
        const match = self.sessions.findByTokenInto(token, &account_buf) orelse return false;
        const rows = self.sessions.copySessionsAlloc(self.allocator, match.account) catch return false;
        defer self.allocator.free(rows);
        var attached = false;
        for (rows) |row| if (row.attached and std.crypto.timing_safe.eql(sessions_mod.Token, row.token, token)) {
            attached = true;
            break;
        };
        if (!attached) return false;
    }
    const ident = self.config.node_identity orelse return false;
    if (ident.shortId() != self.config.node_id) return false;
    const offer = self.session_replica_store.getOriginInventory(token, self.config.node_id) orelse return false;
    const signed_offer = session_replica_v2.decodeOffer(offer.wire) catch return false;
    if (!std.crypto.timing_safe.eql(crypto_sign.PublicKey, signed_offer.signer, ident.sign_kp.public_key))
        return false;

    const revision = nextSessionReplicaRevision(self);
    if (revision.compare(offer.revision) != .gt) return false;
    const latest_issue = @as(u64, std.math.maxInt(i64)) - session_attachment_lease_ttl_ms;
    const issued_u = @min(@min(self.meshWallMs(), revision.epoch), latest_issue);
    const issued: i64 = @intCast(issued_u);
    const signed_wire = session_replica_v2.encodeAttachmentLease(self.allocator, .{
        .token = token,
        .revision = revision,
        .issued_at_ms = issued,
        .expires_at_ms = issued + @as(i64, @intCast(session_attachment_lease_ttl_ms)),
    }, &ident.sign_kp) catch {
        _ = self.sessions.markTokenReplicaDirty(token);
        return false;
    };
    defer self.allocator.free(signed_wire);
    const signed = session_replica_v2.decodeAttachmentLease(signed_wire) catch {
        _ = self.sessions.markTokenReplicaDirty(token);
        return false;
    };
    const disposition = self.session_replica_store.applySignedAttachmentLease(signed, issued) catch {
        _ = self.sessions.markTokenReplicaDirty(token);
        return false;
    };
    switch (disposition) {
        .inserted, .superseded => {},
        .duplicate, .conflict, .stale => {
            _ = self.sessions.markTokenReplicaDirty(token);
            return false;
        },
    }
    self.stats.onSessionPublication(.lease_accepted);
    self.session_replica_store_generation +%= 1;
    self.broadcastSessionReplicaV2(.attachment_lease, signed_wire, null);
    sendSessionGroupReceipt(self, .current_ready, signed_offer.offer, issued);
    return true;
}

/// Sign one exact local snapshot, seed the local authority Store, then send
/// the SAME canonical object to every v2-capable secured peer. Minting once
/// is essential: per-link revisions would make arrival order choose a route.
pub fn publishPreparedFreshSessionReplica(
    self: anytype,
    token: session_migrate.Token,
    account: []const u8,
    nick: []const u8,
    snapshot: []const u8,
) bool {
    if (self.session_group_restart_required or self.session_replica_store.groupRevokeForToken(token) != null) return false;
    // Called while PreparedBootstrapTokenAttach retains SessionStore's
    // exclusive lock. Do not consult or mutate SessionStore here. Every
    // fallible signing/Store step precedes the ticket's no-fail commit.
    const ident = self.config.node_identity orelse return false;
    if (ident.shortId() != self.config.node_id) return false;
    const issued_u = @min(self.meshWallMs(), @as(u64, std.math.maxInt(i64)) - mesh_reclaim_ttl_ms);
    const issued: i64 = @intCast(issued_u);
    const signed_wire = session_replica_v2.encodeOffer(self.allocator, .{
        .operation = .upsert,
        .token = token,
        .revision = nextSessionReplicaRevision(self),
        .issued_at_ms = issued,
        .expires_at_ms = issued + @as(i64, @intCast(mesh_reclaim_ttl_ms)),
        .account = account,
        .nick = nick,
        .snapshot = snapshot,
    }, &ident.sign_kp) catch return false;
    defer self.allocator.free(signed_wire);
    const signed = session_replica_v2.decodeOffer(signed_wire) catch return false;
    const result = self.session_replica_store.applySignedOffer(signed, 0, issued) catch return false;
    const accepted = switch (result.disposition) {
        .inserted, .conflict_replaced, .superseded => true,
        .duplicate, .conflict, .quarantined, .stale, .tombstoned => false,
    };
    if (!accepted) {
        self.forgetStaleOfferRetryStamp(token);
        return false;
    }
    self.offer_retry_stamps.record(token, signed.offer.revision, currentOfferCohortStamp(self));
    self.stats.onSessionPublication(.offer_mutation);
    self.session_replica_store_generation +%= 1;
    self.broadcastSessionReplicaV2(.offer, signed_wire, null);
    return true;
}

pub const SessionReplicaPublication = enum { resume_eligible, inventory_only };

pub fn publishSessionReplicaUpsert(
    self: anytype,
    token: session_migrate.Token,
    account: []const u8,
    nick: []const u8,
    snapshot: []const u8,
    attached: bool,
    publication: SessionReplicaPublication,
) bool {
    return publishSessionReplicaUpsertFor(self, token, account, nick, snapshot, attached, publication, .mutation);
}

pub fn publishSessionReplicaUpsertFor(
    self: anytype,
    token: session_migrate.Token,
    account: []const u8,
    nick: []const u8,
    snapshot: []const u8,
    attached: bool,
    publication: SessionReplicaPublication,
    cause: SessionPublicationCause,
) bool {
    if (self.session_group_restart_required or self.session_replica_store.groupRevokeForToken(token) != null) return false;
    // Arm the row-backed retry before any fallible encode/sign/Store step.
    // Periodic refresh calls this function directly; without this boundary a
    // transient failure would disappear until the next four-hour pass.
    if (sessionGroupEnabled(self)) {
        _ = self.sessions.markTokenInventoryDirty(token);
    } else _ = self.sessions.markTokenReplicaDirty(token);
    const ident = self.config.node_identity orelse return false;
    if (ident.shortId() != self.config.node_id) return false;
    const issued_u = @min(self.meshWallMs(), @as(u64, std.math.maxInt(i64)) - mesh_reclaim_ttl_ms);
    const issued: i64 = @intCast(issued_u);
    var inventory_bytes: [session_replica_v2.max_inventory_attachments * session_replica_v2.inventory_row_len]u8 = undefined;
    var inventory: []const u8 = "";
    const inventory_only = publication == .inventory_only;
    if (inventory_only and !sessionGroupEnabled(self)) return false;
    // Inventory is never legacy resume authority. Current-only private
    // metadata can bootstrap cohort readiness without exporting a profile.
    const current = inventory_only or sessionGroupCoverage(self, token, .current_ready, null, issued);
    if (current) {
        const rows = self.sessions.copySessionsAlloc(self.allocator, account) catch return false;
        defer self.allocator.free(rows);
        var metadata: [session_replica_v2.max_inventory_attachments]session_replica_v2.AttachmentMetadata = undefined;
        var count: usize = 0;
        for (rows) |row| {
            if (!std.crypto.timing_safe.eql(sessions_mod.Token, token, row.token)) continue;
            const aid = row.attachment_id orelse return false;
            if (count == metadata.len) return false;
            metadata[count] = .{ .attachment_id = aid.raw, .signon_ms = row.signon_ms, .attached = row.attached };
            count += 1;
        }
        if (count == 0) return false;
        std.mem.sort(session_replica_v2.AttachmentMetadata, metadata[0..count], {}, struct {
            fn before(_: void, a: session_replica_v2.AttachmentMetadata, b: session_replica_v2.AttachmentMetadata) bool {
                return std.mem.order(u8, &a.attachment_id, &b.attachment_id) == .lt;
            }
        }.before);
        inventory = session_replica_v2.encodeInventory(&inventory_bytes, metadata[0..count]) catch return false;
    }
    // Retry can finish the second half of an already accepted publication.
    // The Store remains the sole owner of signed bytes. Compare every signed
    // authority field, plus the current signing key and renewal window;
    // explicit mutation/renewal callers always publish their own revision.
    // Cohort activation epochs are not carried by OFFER itself, so a
    // declared cohort additionally needs this process's stamp of the exact
    // accepted revision under the unchanged cohort (and a live own receipt
    // when readiness receipts are enabled). Every retry gets a reason.
    // World serializes this read with Store replacement and local mutation.
    const cohort = currentOfferCohortStamp(self);
    var retry_decision: ?offer_retry_reuse.Decision = null;
    if (cause == .retry) {
        const reuse_path_eligible = attached and self.sessions.tokenReplicaDirty(token);
        retry_decision = if (self.session_replica_store.getOriginInventory(token, self.config.node_id)) |entry| blk: {
            const prior = session_replica_v2.decodeOffer(entry.wire) catch {
                if (reuse_path_eligible) return false;
                break :blk .{ .publish_new = .content_changed };
            };
            const offer = prior.offer;
            const lease = self.session_replica_store.getAttachmentLease(token, self.config.node_id);
            break :blk offer_retry_reuse.decide(.{
                .prior_present = true,
                .lease_revision = if (lease) |known| known.revision else null,
                .issued_ms = issued,
                .offer_issued_ms = offer.issued_at_ms,
                .offer_expires_ms = offer.expires_at_ms,
                .refresh_interval_ms = session_replica_refresh_interval_ms,
                .ttl_ms = @intCast(mesh_reclaim_ttl_ms),
                .entry_trusted = sessionReplicaEntryTrusted(self, entry),
                .signer_matches = std.crypto.timing_safe.eql(crypto_sign.PublicKey, prior.signer, ident.sign_kp.public_key),
                .origin_matches = offer.revision.origin_node == self.config.node_id,
                .operation_matches = offer.operation == (if (current) session_replica_v2.OfferOperation.inventory_upsert else .upsert),
                .resume_eligible_matches = offer.resume_eligible == (if (current) @as(?bool, !inventory_only) else null),
                .content_matches = std.mem.eql(u8, offer.account, account) and
                    std.mem.eql(u8, offer.nick, if (inventory_only) "" else nick) and
                    std.mem.eql(u8, offer.snapshot, if (inventory_only) "" else snapshot) and
                    std.mem.eql(u8, offer.inventory, inventory),
                .offer_revision = offer.revision,
                .current_cohort = cohort,
                .stamp = self.offer_retry_stamps.lookup(token),
                // sendSessionGroupReceipt is a no-op while groups are disabled.
                .receipt_required = sessionGroupEnabled(self),
                .own_receipt = ownCurrentReadyReceipt(self, token, offer.revision),
                .receipt_refresh_margin_ms = session_group_readiness_ttl_ms / 2,
                .reuse_path_eligible = reuse_path_eligible,
            });
        } else .{ .publish_new = .no_prior };
        if (retry_decision.? == .reuse) {
            // No borrow of entry/offer survives lease Store mutation.
            if (!publishSessionAttachmentLease(self, token)) return false;
            self.stats.onSessionPublication(.offer_retry_reused);
            self.offer_retry_reason_stats.note(.reuse, cohort.declared);
            _ = self.sessions.clearTokenReplicaDirty(token);
            return true;
        }
    }
    const signed_wire = session_replica_v2.encodeOffer(self.allocator, .{
        .operation = if (current) .inventory_upsert else .upsert,
        .resume_eligible = if (current) !inventory_only else null,
        .inventory = inventory,
        .token = token,
        .revision = nextSessionReplicaRevision(self),
        .issued_at_ms = issued,
        .expires_at_ms = issued + @as(i64, @intCast(mesh_reclaim_ttl_ms)),
        .account = account,
        .nick = if (inventory_only) "" else nick,
        .snapshot = if (inventory_only) "" else snapshot,
    }, &ident.sign_kp) catch return false;
    defer self.allocator.free(signed_wire);
    const signed = session_replica_v2.decodeOffer(signed_wire) catch return false;
    const result = self.session_replica_store.applySignedOffer(signed, 0, issued) catch return false;
    const accepted = switch (result.disposition) {
        .inserted, .conflict_replaced, .superseded => true,
        .duplicate, .conflict, .quarantined, .stale, .tombstoned => false,
    };
    if (!accepted) {
        self.forgetStaleOfferRetryStamp(token);
        return false;
    }
    self.offer_retry_stamps.record(token, signed.offer.revision, cohort);
    self.stats.onSessionPublication(switch (cause) {
        .mutation => .offer_mutation,
        .renewal => .offer_renewal,
        .retry => .offer_retry_new,
    });
    if (retry_decision) |decision| self.offer_retry_reason_stats.note(decision, cohort.declared);
    self.session_replica_store_generation +%= 1;
    // Store acceptance is the durability boundary. Socket fanout is
    // best-effort because the canonical signed object now participates in
    // retained anti-entropy replay; only after this point may an OOM dirty
    // bit be cleared.
    _ = self.projectBestSessionReplicaV2(token);
    sendSessionGroupReceipt(self, .current_ready, signed.offer, issued);
    self.broadcastSessionReplicaV2(.offer, signed_wire, null);
    if (attached and !publishSessionAttachmentLease(self, token)) return false;
    _ = self.sessions.clearTokenReplicaDirty(token);
    return true;
}
