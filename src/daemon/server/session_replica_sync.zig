// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Reusable session v2 replica replay, channel projection, drain, and migration snapshot restore
//! Extracted from `server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");

const ClientPrefixBuffer = server_mod.ClientPrefixBuffer;
const ConnState = server_mod.ConnState;
const DeferredSessionMeshIdentity = server_mod.DeferredSessionMeshIdentity;
const DeferredSessionMeshPart = server_mod.DeferredSessionMeshPart;
const PreparedMonitorTransition = server_mod.PreparedMonitorTransition;
const PreparedResumeAttachmentTransfer = server_mod.LinuxServer.PreparedResumeAttachmentTransfer;
const RemoteIntroductionCapture = server_mod.LinuxServer.RemoteIntroductionCapture;
const ReplyCapture = server_mod.ReplyCapture;
const SessionGroupTrustContext = server_mod.SessionGroupTrustContext;
const SessionReplicaProjectionMode = server_mod.SessionReplicaProjectionMode;
const appendToConn = server_mod.appendToConn;
const auditorium = server_mod.auditorium;
const auditoriumRank = server_mod.LinuxServer.auditoriumRank;
const clientIdFromMonitor = server_mod.clientIdFromMonitor;
const clientIdFromWorld = server_mod.clientIdFromWorld;
const clientPrefix = server_mod.clientPrefix;
const clientPrefixParts = server_mod.clientPrefixParts;
const client_model = server_mod.client_model;
const default_host = server_mod.default_host;
const default_reply_bytes = server_mod.default_reply_bytes;
const dispatch = server_mod.dispatch;
const finishSessionReplicaReplayPass = server_mod.LinuxServer.finishSessionReplicaReplayPass;
const formatMessage = server_mod.formatMessage;
const init = server_mod.LinuxServer.init;
const isPresenceChannel = server_mod.isPresenceChannel;
const isValidNick = server_mod.isValidNick;
const lockSpin = server_mod.lockSpin;
const migration_relay = server_mod.migration_relay;
const monitor = server_mod.monitor;
const monitorIdFromClient = server_mod.monitorIdFromClient;
const node_identity = server_mod.node_identity;
const observeSubject = server_mod.LinuxServer.observeSubject;
const prepareMigratedSessionProfile = server_mod.LinuxServer.prepareMigratedSessionProfile;
const presence_channel = server_mod.presence_channel;
const reserveRawAppendToConn = server_mod.reserveRawAppendToConn;
const retainedHostPresentation = server_mod.LinuxServer.retainedHostPresentation;
const s2s_link = server_mod.s2s_link;
const secured_s2s_link = server_mod.secured_s2s_link;
const serverTimeTag = server_mod.serverTimeTag;
const sessionReplicaSecuredRecordLen = server_mod.sessionReplicaSecuredRecordLen;
const session_attachment_revoke = server_mod.session_attachment_revoke;
const session_migrate = server_mod.session_migrate;
const session_reclaim_mesh = server_mod.session_reclaim_mesh;
const session_replica_v2 = server_mod.session_replica_v2;
const sessions_mod = server_mod.sessions_mod;
const slotClientId = server_mod.LinuxServer.slotClientId;
const tokenIsNull = server_mod.LinuxServer.tokenIsNull;
const usermode = server_mod.usermode;
const worldIdFromClient = server_mod.worldIdFromClient;
const world_model = server_mod.world_model;
const world_projection = server_mod.world_projection;

pub fn replaySessionReplicaStoreTo(
    self: anytype,
    conn: *ConnState,
    link: *secured_s2s_link.SecuredLink,
) void {
    if (!conn.ownsActiveMeshLink(link)) return;
    if (!conn.session_replica_replay_pending) return;
    if (!link.established()) {
        conn.session_replica_replay_pending = false;
        conn.session_replica_replay_after = null;
        return;
    }
    const replica_v2 = link.supportsSessionReplicaV2();
    if (!replica_v2) {
        // A legacy peer is safe only when portable mesh sessions are
        // disabled. Otherwise there is no wire representation for reusable
        // authority expiry/revoke/quarantine; never release the membership
        // burst on a link that cannot converge those facts.
        if (self.config.session_migrate_on_detach) conn.closing = true;
        conn.session_replica_replay_pending = false;
        conn.session_replica_replay_after = null;
        return;
    }

    const max_frames_per_turn: usize = 8;
    const max_bytes_per_turn: usize = 256 * 1024;
    var queued_bytes: usize = 0;
    var frames_queued: usize = 0;

    // A RESYNC may interrupt a retryable mesh family whose complete sealed
    // records are still in the shared secured-link buffer. They cannot be
    // discarded or reordered past newly sealed authority records. Page them
    // through the same whole-record SendQ edge before selecting an object;
    // `mesh_burst_restart_pending` guarantees a fresh full family pass after
    // this authority generation completes.
    if (link.outbound().len != 0) {
        if (!self.flushMeshBurstStage(conn)) return;
    }

    const current_now: i64 = @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    const now = conn.session_replica_replay_now_ms;
    if (frames_queued >= max_frames_per_turn or
        (frames_queued != 0 and queued_bytes >= max_bytes_per_turn)) return;

    var objects: [max_frames_per_turn]session_replica_v2.Store.RetainedObject = undefined;
    const remaining_frames = max_frames_per_turn - frames_queued;
    const n = self.session_replica_store.retainedObjectsAfter(
        now,
        conn.session_replica_replay_after,
        objects[0..remaining_frames],
    );
    if (n == 0) {
        finishSessionReplicaReplayPass(conn, current_now);
        return;
    }
    for (objects[0..n]) |object| {
        const object_cursor = object.cursor();
        const kind: s2s_link.SessionReplicaKind = switch (object.kind) {
            .offer => .offer,
            .revoke => .revoke,
            .group_revoke => blk: {
                if (!link.supportsSessionGroupV4()) {
                    conn.session_replica_replay_after = object_cursor;
                    conn.session_replica_replay_cursor += 1;
                    continue;
                }
                break :blk .revoke;
            },
            .attachment_lease => blk: {
                const lease = session_replica_v2.decodeAttachmentLease(object.wire) catch return;
                const origin = self.session_replica_store.getOriginInventory(lease.lease.token, lease.lease.revision.origin_node);
                const private = origin != null and !origin.?.resume_eligible;
                if (!link.supportsSessionAttachmentLeaseV2() or (private and !link.supportsSessionGroupV4())) {
                    // Rolling-old v2 peers must skip the extension without
                    // pinning this value cursor and blocking their residence
                    // burst forever.
                    conn.session_replica_replay_after = object_cursor;
                    conn.session_replica_replay_cursor += 1;
                    continue;
                }
                break :blk .attachment_lease;
            },
        };
        if (kind == .offer and !link.supportsSessionGroupV4()) {
            const offered = session_replica_v2.decodeOffer(object.wire) catch return;
            if (offered.offer.operation == .inventory_upsert) {
                conn.session_replica_replay_after = object_cursor;
                conn.session_replica_replay_cursor += 1;
                continue;
            }
        }
        const ciphertext_len = sessionReplicaSecuredRecordLen(object.wire.len) orelse {
            conn.closing = true;
            return;
        };
        // Decide both byte budget and physical SendQ capacity before
        // encoding. `sendSessionReplica` advances the secured record counter;
        // once called, its exact ciphertext must have a no-fail commit edge.
        if (queued_bytes != 0 and
            (queued_bytes >= max_bytes_per_turn or ciphertext_len > max_bytes_per_turn - queued_bytes))
        {
            return;
        }
        reserveRawAppendToConn(conn, ciphertext_len) catch return;
        std.debug.assert(link.outbound().len == 0);
        link.sendSessionReplica(kind, object.wire) catch return;
        if (link.outbound().len != ciphertext_len) {
            conn.closing = true;
            return;
        }
        // Capacity and any overflow allocation were reserved above; failure
        // here is an internal invariant violation, not recoverable
        // backpressure. Keep the exact ciphertext and fail the peer closed.
        appendToConn(conn, link.outbound()) catch {
            conn.closing = true;
            return;
        };
        self.stats.onSessionPublication(.replay_queued);
        link.clearOutbound();
        conn.session_replica_replay_after = object_cursor;
        conn.session_replica_replay_cursor += 1;
        frames_queued += 1;
        self.armSendIfNeeded(conn) catch {
            conn.closing = true;
            return;
        };
        queued_bytes = std.math.add(usize, queued_bytes, ciphertext_len) catch std.math.maxInt(usize);
    }
    if (n < remaining_frames) finishSessionReplicaReplayPass(conn, current_now);
}

pub fn resumeSessionReplicaReplays(self: anytype) void {
    for (self.rx().clients.slots.items) |*slot| {
        if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
        const link = slot.value.s2s_secured orelse continue;
        if (slot.value.session_replica_replay_pending)
            replaySessionReplicaStoreTo(self, &slot.value, link);
        self.releaseMeshBurstAfterSessionReplicaReplay(&slot.value, link);
    }
}

/// Renew every locally held portable token once per lease cadence. A token
/// shared by several live attachments is emitted exactly once per pass.
pub fn refreshPortableSessionReplicasV2(self: anytype) void {
    if (!self.config.session_migrate_on_detach or self.config.node_identity == null) return;
    var refreshed: std.AutoHashMapUnmanaged(session_migrate.Token, void) = .empty;
    defer refreshed.deinit(self.allocator);

    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items, 0..) |*slot, i| {
            if (!slot.occupied) continue;
            const conn = &slot.value;
            if (conn.s2s != null or conn.s2s_secured != null or conn.closing) continue;
            const account = conn.session.account() orelse continue;
            const id = slotClientId(reactor, i, slot.gen);
            const handle = self.sessions.resumeHandleForClient(account, monitorIdFromClient(id)) orelse continue;
            if ((!handle.portable and !self.sessionGroupEnabled()) or tokenIsNull(handle.token) or refreshed.contains(handle.token) or !conn.session.registered()) continue;
            if (!handle.portable) {
                refreshed.put(self.allocator, handle.token, {}) catch {
                    _ = self.sessions.markTokenInventoryDirty(handle.token);
                    continue;
                };
                _ = self.sessions.markTokenInventoryDirty(handle.token);
                _ = self.publishCurrentSessionReplicaTokenFor(handle.token, .renewal);
                continue;
            }
            const snapshot_bytes = self.encodeMigrationSnapshot(id, conn) orelse continue;
            defer self.allocator.free(snapshot_bytes);
            var snapshot = migration_relay.Snapshot.decode(self.allocator, snapshot_bytes) catch continue;
            defer snapshot.deinit(self.allocator);
            refreshed.put(self.allocator, handle.token, {}) catch {
                _ = self.sessions.markTokenReplicaDirty(handle.token);
                continue;
            };
            _ = self.publishSessionReplicaUpsertFor(handle.token, account, snapshot.nick, snapshot_bytes, true, .resume_eligible, .renewal);
        }
    }

    const copies = self.sessions.copyPortableDetachedSnapshots(self.allocator) catch return;
    defer {
        for (copies) |*copy| copy.deinit(self.allocator);
        self.allocator.free(copies);
    }
    for (copies) |copy| {
        if (refreshed.contains(copy.token)) continue;
        var snapshot = migration_relay.Snapshot.decode(self.allocator, copy.snapshot) catch continue;
        defer snapshot.deinit(self.allocator);
        if (!std.ascii.eqlIgnoreCase(snapshot.account, copy.account)) continue;
        refreshed.put(self.allocator, copy.token, {}) catch {
            _ = self.sessions.markTokenReplicaDirty(copy.token);
            continue;
        };
        _ = self.publishSessionReplicaUpsertFor(copy.token, copy.account, snapshot.nick, copy.snapshot, false, .resume_eligible, .renewal);
    }
}

/// Renew only short positive attachment evidence. Detached rows never enter
/// this walk, so their long-lived OFFER remains resumable without suppressing
/// a final mesh QUIT. Allocation pressure in the dedup set marks the exact
/// token dirty instead of silently missing a lease window.
pub fn refreshAttachedSessionReplicaLeases(self: anytype) void {
    if (!self.config.session_migrate_on_detach or self.config.node_identity == null) return;
    var renewed: std.AutoHashMapUnmanaged(session_migrate.Token, void) = .empty;
    defer renewed.deinit(self.allocator);

    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items, 0..) |*slot, i| {
            if (!slot.occupied) continue;
            const conn = &slot.value;
            if (conn.s2s != null or conn.s2s_secured != null or conn.closing) continue;
            const account = conn.session.account() orelse continue;
            const id = slotClientId(reactor, i, slot.gen);
            const handle = self.sessions.resumeHandleForClient(account, monitorIdFromClient(id)) orelse continue;
            if ((!handle.portable and !self.sessionGroupEnabled()) or tokenIsNull(handle.token) or renewed.contains(handle.token) or !conn.session.registered()) continue;
            renewed.put(self.allocator, handle.token, {}) catch {
                _ = self.sessions.markTokenReplicaDirty(handle.token);
                continue;
            };
            if (self.session_replica_store.getOriginInventory(handle.token, self.config.node_id) == null) {
                _ = self.sessions.markTokenReplicaDirty(handle.token);
                _ = self.publishCurrentSessionReplicaToken(handle.token);
                continue;
            }
            _ = self.publishSessionAttachmentLease(handle.token);
        }
    }
}

/// Broadcast an encoded `session_migrate` capsule to every established secured
/// peer (the encrypted, authenticated leg — never the plaintext S2S path,
/// since the capsule carries account/host state). Mirrors `broadcastOperGrant`.
pub fn broadcastSessionMigration(self: anytype, token: session_migrate.Token, wire: []const u8) void {
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items, 0..) |*slot, i| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const link = slot.value.s2s_secured orelse continue;
            if (!link.established()) continue;
            const pid = slotClientId(reactor, i, slot.gen);
            link.sendSessionMigrate(wire) catch continue;
            if (!self.flushSecuredS2sOutboundTo(pid, link)) {
                // A foreign owner deliberately retains the complete encrypted
                // record and drains it from its wake turn (see
                // flushSecuredS2sOutboundTo). The capsule was therefore
                // successfully offered to this peer even though no foreign
                // thread touched SendQ, mirroring relayLegacyToPeers.
                // Skipping the route here strands reverse delivery: the
                // home node later demands this exact route (or a peer-origin
                // OFFER) before accepting that peer's messages for its own
                // session token.
                const foreign_owner = pid.shard != self.rx().shard_id;
                if (!foreign_owner or !slot.value.ownsActiveMeshLink(link)) continue;
            }
            if (link.peerShortId()) |peer| self.recordSessionReplicaRoute(token, peer);
        }
    }
}

/// Legacy rolling-version compatibility for pre-multi-attachment peers that
/// still emit one-shot consume notices. New code never calls this for a
/// successful attach: reusable session replicas are retained until TTL.
pub fn convergeSessionConsumed(self: anytype, account: []const u8, token: session_migrate.Token, nonce: ?u64) void {
    if (self.pending_migrations) |*pm| pm.markConsumed(token, self.nowMs()) catch {};
    if (nonce) |n| self.session_reclaim_replay.record(n);

    var payload_buf: [512]u8 = undefined;
    const payload = session_reclaim_mesh.encodeConsumeNotice(.{
        .session_token = token,
        .account = account,
        .nonce = nonce,
    }, &payload_buf) catch return;
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items, 0..) |*slot, i| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const link = slot.value.s2s_secured orelse continue;
            if (!link.established()) continue;
            const pid = slotClientId(reactor, i, slot.gen);
            link.sendSessionMigrateConsumed(payload) catch continue;
            _ = self.flushSecuredS2sOutboundTo(pid, link);
        }
    }
}

pub fn drainSessionMigrationConsumed(self: anytype, conn: *const ConnState, link: anytype) void {
    if (!conn.ownsActiveMeshLink(link)) return;
    const notices = link.takeSessionMigrateConsumed() catch return;
    defer self.allocator.free(notices);
    for (notices) |wire| {
        defer self.allocator.free(wire);
        if (session_attachment_revoke.hasMagic(wire)) {
            self.acceptSessionAttachmentRevoke(wire, link.peerShortId());
            continue;
        }
        const notice = session_reclaim_mesh.decodeConsumeNotice(wire) catch continue;
        if (notice.account.len == 0) continue;
        applySessionConsumedNotice(self, notice);
    }
}

pub fn sendSessionReplicaAckV2(
    self: anytype,
    conn: *const ConnState,
    link: *secured_s2s_link.SecuredLink,
    status: session_replica_v2.AckStatus,
    offered: session_replica_v2.Revision,
    observed: session_replica_v2.Revision,
    token: session_migrate.Token,
    now_wall: i64,
) void {
    if (!conn.ownsActiveMeshLink(link)) return;
    const ident = self.config.node_identity orelse return;
    if (ident.shortId() != self.config.node_id) return;
    const ack_ttl_ms: i64 = 5 * 60 * 1000;
    const wire = session_replica_v2.encodeAck(self.allocator, .{
        .status = status,
        .token = token,
        .offered_revision = offered,
        .observed_revision = observed,
        .ack_node = self.config.node_id,
        .issued_at_ms = now_wall,
        .expires_at_ms = now_wall + ack_ttl_ms,
    }, &ident.sign_kp) catch return;
    defer self.allocator.free(wire);
    // ACK is a direct receipt only. It is intentionally never flooded: ACK
    // carries no path vector and therefore cannot safely create reachability.
    link.sendSessionReplicaAck(wire) catch {};
}

pub fn stageSessionReplicaV2Entry(self: anytype, token: session_migrate.Token, entry: *const session_replica_v2.Store.Entry) bool {
    if (!self.sessionReplicaEntryTrusted(entry)) return false;
    if (!entry.resume_eligible) return true;
    const pm = if (self.pending_migrations) |*pending| pending else return true;
    var snapshot = migration_relay.Snapshot.decode(self.allocator, entry.snapshot) catch |err| {
        // Malformed signed state is terminal; only allocator pressure is
        // retryable. The live World projection makes the same distinction.
        return err != error.OutOfMemory;
    };
    defer snapshot.deinit(self.allocator);
    // The signed envelope and the exact encoded snapshot must describe one
    // identity. A relay-controlled account field is never consulted here.
    if (!std.mem.eql(u8, snapshot.account, entry.account) or
        !std.mem.eql(u8, snapshot.nick, entry.nick)) return true;
    pm.putReplica(.{
        .token = token,
        .account = entry.account,
        .snapshot = entry.snapshot,
    }, self.nowMs(), entry.revision, entry.expires_at_ms) catch |err| return switch (err) {
        error.OutOfMemory, error.PendingFull => false,
        error.AlreadyConsumed, error.StaleOffer, error.TokenAccountMismatch => true,
    };
    return true;
}

/// Remove checkpointed v2 reconnect projections that are not the exact
/// deterministic winner in the independently restored signed Store. PMST is
/// a cache of reclaim-ready snapshots, never an authority source: retaining
/// an orphan after SRST revoke/quarantine would resurrect a denied session.
/// Repeated single removals keep the boot-time pass allocation-free.
pub fn prunePendingReplicasWithoutStoreAuthority(self: anytype, now_wall: i64) usize {
    const pm = if (self.pending_migrations) |*pending| pending else return 0;
    var removed: usize = 0;
    while (true) {
        var victim: ?session_migrate.Token = null;
        var it = pm.map.iterator();
        while (it.next()) |slot| {
            const revision = slot.value_ptr.replica_revision orelse continue;
            const best = self.sessionReplicaTrustedLiveIdentity(slot.key_ptr.*, now_wall);
            if (best == null or
                !revision.eql(best.?.revision) or
                slot.value_ptr.replica_expires_at_ms != best.?.expires_at_ms or
                !std.mem.eql(u8, slot.value_ptr.account, best.?.account) or
                !std.mem.eql(u8, slot.value_ptr.snapshot, best.?.snapshot))
            {
                victim = slot.key_ptr.*;
                break;
            }
        }
        const token = victim orelse break;
        if (pm.removeReplica(token)) removed += 1;
    }
    return removed;
}

/// Re-evaluate receiver-owned token metadata on every negotiated v2 roster
/// after one signed origin/nick authority changes. Ambiguity preserves the
/// existing tag; allocation failure is reported so the exact token remains
/// projection-dirty and the operation can be retried.
pub fn rebindSessionReplicaRoutes(self: anytype, origin_node: u64, nick: []const u8) bool {
    if (origin_node == 0 or nick.len == 0) return true;
    const now_wall: i64 = @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    // Ambiguity is not absence: preserve existing receiver-owned tags until
    // exact Store reconciliation resolves them. Clearing here would turn a
    // protected row back into a token-less compatibility mutation target.
    const match = self.sessionReplicaTrustedOriginNick(origin_node, nick, now_wall) catch return true;
    const token: ?session_migrate.Token = if (match) |identity| identity.token else null;
    var complete = true;
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const link = slot.value.s2s_secured orelse continue;
            if (!link.established() or !link.supportsSessionReplicaV2()) continue;
            _ = link.rebindSessionToken(origin_node, nick, token) catch {
                complete = false;
                continue;
            };
        }
    }
    return complete;
}

/// Bind every current origin/nick authority for one exact token before
/// reconciliation. This ordering makes OFFER-after-MEMBERSHIP safe and is
/// repeated by retries, so a partial first pass cannot strand an untagged
/// compatibility row with contradictory channel state.
pub fn bindSessionReplicaRouteAuthorities(
    self: anytype,
    token: session_migrate.Token,
    now_wall: i64,
) bool {
    var complete = true;
    var cursor: ?u64 = null;
    while (true) {
        var identities: [16]session_replica_v2.Store.OriginIdentity = undefined;
        const page = self.session_replica_store.liveOriginIdentitiesAfter(token, now_wall, cursor, &identities);
        if (page.len == 0) return complete;
        for (page) |identity| {
            if (!rebindSessionReplicaRoutes(self, identity.origin_node, identity.nick)) complete = false;
        }
        cursor = page[page.len - 1].origin_node;
        if (page.len < identities.len) return complete;
    }
}

/// Remove only roster rows receiver-tagged with this exact token and absent
/// from the deterministic best signed snapshot. The internal presence
/// channel is a signed nick-routing claim rather than a user channel, so a
/// portable snapshot must preserve an already-bound presence row. Malformed
/// signed snapshots fail closed to an empty desired set; allocation pressure
/// is retryable.
pub fn reconcileSessionReplicaRoutes(
    self: anytype,
    token: session_migrate.Token,
    entry: *const session_replica_v2.Store.Entry,
    mode: SessionReplicaProjectionMode,
) bool {
    var snapshot = migration_relay.Snapshot.decode(self.allocator, entry.snapshot) catch |err| {
        if (err == error.OutOfMemory) return false;
        return reconcileSessionReplicaRouteProjection(self, token, null, &.{}, mode);
    };
    defer snapshot.deinit(self.allocator);
    const identity_matches = std.ascii.eqlIgnoreCase(snapshot.account, entry.account) and
        std.ascii.eqlIgnoreCase(snapshot.nick, entry.nick);
    var desired: std.ArrayListUnmanaged([]const u8) = .empty;
    defer desired.deinit(self.allocator);
    if (identity_matches) {
        desired.appendSlice(self.allocator, snapshot.channels) catch return false;
        var has_presence = false;
        for (snapshot.channels) |channel| {
            if (isPresenceChannel(channel)) {
                has_presence = true;
                break;
            }
        }
        if (!has_presence) desired.append(self.allocator, presence_channel) catch return false;
    }
    return reconcileSessionReplicaRouteProjection(
        self,
        token,
        if (identity_matches) entry.nick else null,
        desired.items,
        mode,
    );
}

pub fn reconcileSessionReplicaRouteProjection(
    self: anytype,
    token: session_migrate.Token,
    desired_nick: ?[]const u8,
    desired_channels: []const []const u8,
    mode: SessionReplicaProjectionMode,
) bool {
    var complete = true;
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const link = slot.value.s2s_secured orelse continue;
            if (!link.established() or !link.supportsSessionReplicaV2()) continue;
            _ = link.reconcileSessionToken(token, desired_nick, desired_channels) catch {
                complete = false;
                if (mode == .live)
                    self.drainIdentityTransitions(&slot.value, link)
                else
                    self.discardIdentityTransitions(link);
                continue;
            };
            // OFFER-only rename/revoke still has a client-visible event even
            // when no compatibility NICK/PART sidecar follows this feed.
            if (mode == .live)
                self.drainIdentityTransitions(&slot.value, link)
            else
                self.discardIdentityTransitions(link);
        }
    }
    return complete;
}

pub fn sessionSnapshotChannelMode(snapshot: *const migration_relay.Snapshot, channel: []const u8) ?u8 {
    for (snapshot.channels, 0..) |candidate, i| {
        if (!std.ascii.eqlIgnoreCase(candidate, channel)) continue;
        return if (i < snapshot.channel_modes.len) snapshot.channel_modes[i] else 0;
    }
    return null;
}

pub fn renderReplicaJoin(
    self: anytype,
    snapshot: *const migration_relay.Snapshot,
    channel: []const u8,
    only: ?client_model.ClientId,
) void {
    const user = if (snapshot.username.len != 0) snapshot.username else world_projection.remote_user_placeholder;
    const host = if (snapshot.host.len != 0) snapshot.host else default_host;
    var line_buf: [900]u8 = undefined;
    const line = std.fmt.bufPrint(
        &line_buf,
        ":{s}!{s}@{s} JOIN :{s}\r\n",
        .{ snapshot.nick, user, host, channel },
    ) catch return;
    if (only) |id| {
        var tag_buf: [48]u8 = undefined;
        self.deliverTimed(id, serverTimeTag(&tag_buf), line) catch {};
    } else {
        self.broadcastChannel(channel, line, null) catch {};
    }
}

pub fn renderReplicaPart(
    self: anytype,
    snapshot: *const migration_relay.Snapshot,
    channel: []const u8,
) void {
    const user = if (snapshot.username.len != 0) snapshot.username else world_projection.remote_user_placeholder;
    const host = if (snapshot.host.len != 0) snapshot.host else default_host;
    var line_buf: [900]u8 = undefined;
    const line = std.fmt.bufPrint(
        &line_buf,
        ":{s}!{s}@{s} PART {s}\r\n",
        .{ snapshot.nick, user, host, channel },
    ) catch return;
    self.broadcastChannel(channel, line, null) catch {};
}

/// Only client-owned modes are portable profile state. `+M` is the sole
/// server-managed exception: a remote authority may carry the restrictive
/// media deny forward, but absence never clears a locally imposed deny.
pub fn portableReplicaUmode(mode: usermode.UserMode) bool {
    const spec = usermode.specFor(mode) orelse return false;
    return spec.policy == .client_writable or mode == .media_tx_deny;
}

/// Parse the rendered migration form without trusting it as a raw bitset.
/// Derived/server privilege letters (`o`, `r`, `z`, `x`, `a`) are accepted
/// for compatibility but ignored; unknown/malformed input is terminal.
pub fn parsePortableReplicaUmodes(mode_str: []const u8) ?usermode.UmodeSet {
    if (mode_str.len > usermode.MAX_MODE_CHANGES + 2) return null;
    var desired = usermode.UmodeSet.empty();
    var adding: ?bool = null;
    for (mode_str) |letter| {
        switch (letter) {
            '+' => adding = true,
            '-' => adding = false,
            'o' => if (adding == null) return null,
            else => {
                const on = adding orelse return null;
                const mode = usermode.modeFromLetter(letter) orelse return null;
                if (!portableReplicaUmode(mode)) continue;
                if (on) desired.add(mode) else desired.remove(mode);
            },
        }
    }
    return desired;
}

pub fn writeReplicaUmodeDelta(
    out: []u8,
    added: usermode.UmodeSet,
    removed: usermode.UmodeSet,
) ?[]const u8 {
    var n: usize = 0;
    if (!added.isEmpty()) {
        if (n >= out.len) return null;
        out[n] = '+';
        n += 1;
        for (usermode.default_specs) |spec| {
            if (!portableReplicaUmode(spec.mode) or !added.contains(spec.mode)) continue;
            if (n >= out.len) return null;
            out[n] = spec.letter;
            n += 1;
        }
    }
    if (!removed.isEmpty()) {
        if (n >= out.len) return null;
        out[n] = '-';
        n += 1;
        for (usermode.default_specs) |spec| {
            if (!portableReplicaUmode(spec.mode) or !removed.contains(spec.mode)) continue;
            if (n >= out.len) return null;
            out[n] = spec.letter;
            n += 1;
        }
    }
    return out[0..n];
}

/// Deliver a remote logical-session profile transition once to observers
/// and once to every exact attachment that negotiated the relevant cap.
/// Different tokens sharing account/nick are never selected.
pub fn notifyReplicaProfileEvent(
    self: anytype,
    source_id: client_model.ClientId,
    logical_ids: []const client_model.ClientId,
    msg: []const u8,
    cap: dispatch.CapId,
    monitor_nick: []const u8,
) void {
    self.notifyCommonChannels(source_id, msg, cap, source_id, monitor_nick) catch {};
    const source_wid = worldIdFromClient(source_id);
    for (logical_ids) |logical_id| {
        const logical_conn = self.connFor(logical_id) orelse continue;
        if (!logical_conn.session.hasCap(cap)) continue;
        if (!logical_id.eql(source_id) and
            self.sharesAnyChannelWith(source_wid, worldIdFromClient(logical_id))) continue;
        self.deliver(logical_id, msg) catch {};
    }
}

/// Diff one accepted best signed snapshot into attached LOCAL rows bearing
/// exactly `token`. Account+nick alone never selects an attachment. JOIN is
/// restored to every exact row before one logical broadcast; PART broadcasts
/// while the rows are still members, then removes them. Duplicate projection
/// is therefore idempotent and produces no second event.
pub fn projectSessionReplicaChannels(
    self: anytype,
    token: session_migrate.Token,
    entry: *const session_replica_v2.Store.Entry,
    mode: SessionReplicaProjectionMode,
) bool {
    var snapshot = migration_relay.Snapshot.decode(self.allocator, entry.snapshot) catch |err| {
        if (err != error.OutOfMemory) {
            // A cryptographically valid authority can still carry a
            // permanently malformed snapshot. It is terminal for live
            // projection, not a reason to pin a retry slot forever.
            return true;
        }
        return false;
    };
    defer snapshot.deinit(self.allocator);
    if (!std.mem.eql(u8, snapshot.account, entry.account) or
        !std.mem.eql(u8, snapshot.nick, entry.nick))
    {
        return true;
    }
    // Decode success alone does not make reflected text safe. Validate the
    // complete profile before mutating any attachment so malformed signed
    // state is terminal and can never leave a half-updated token group.
    if (snapshot.realname.len > 256 or dispatch.hasControlByte(snapshot.realname) or
        snapshot.away.len > self.config.awaylen or dispatch.hasControlByte(snapshot.away))
    {
        return true;
    }
    const desired_umodes = parsePortableReplicaUmodes(snapshot.umodes) orelse return true;

    const rows = self.sessions.copySessionsAlloc(self.allocator, entry.account) catch return false;
    defer self.allocator.free(rows);
    var logical_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer logical_ids.deinit(self.allocator);
    for (rows) |row| {
        if (!row.attached or !std.crypto.timing_safe.eql(sessions_mod.Token, row.token, token)) continue;
        const id = clientIdFromMonitor(row.client);
        const conn = self.connFor(id) orelse continue;
        if (conn.closing or conn.s2s != null or conn.s2s_secured != null) continue;
        const account = conn.session.account() orelse continue;
        if (!std.ascii.eqlIgnoreCase(account, entry.account)) continue;
        logical_ids.append(self.allocator, id) catch return false;
    }
    if (logical_ids.items.len == 0) return true;

    var logical_world_ids: std.ArrayList(world_model.ClientId) = .empty;
    defer logical_world_ids.deinit(self.allocator);
    self.exactWorldIds(logical_ids.items, &logical_world_ids) catch return false;
    const registry_id = self.existingExactWorldOwner(logical_ids.items);
    const registry_wid = worldIdFromClient(registry_id);

    var event_id: ?client_model.ClientId = null;
    for (logical_ids.items) |logical_id| {
        const logical_conn = self.connFor(logical_id) orelse continue;
        if (!std.mem.eql(u8, logical_conn.session.displayName(), entry.nick)) {
            event_id = logical_id;
            break;
        }
    }
    var old_buf: [session_replica_v2.max_nick_len]u8 = undefined;
    var prefix_buf: ClientPrefixBuffer = undefined;
    var msg_buf: [default_reply_bytes]u8 = undefined;
    var old_nick: []const u8 = "";
    var old_prefix: []const u8 = "";
    var nick_msg: []const u8 = "";
    var old_remains_online = false;
    const new_was_announced_online = self.monitor.isOnline(entry.nick);
    if (event_id) |source_id| {
        const source = self.connFor(source_id) orelse return false;
        const old = source.session.displayName();
        if (old.len > old_buf.len) return true;
        @memcpy(old_buf[0..old.len], old);
        old_nick = old_buf[0..old.len];
        if (mode == .live) {
            old_prefix = clientPrefix(source, &prefix_buf);
            nick_msg = formatMessage(&msg_buf, old_prefix, "NICK", &.{}, entry.nick) catch return true;
        }
        for (rows) |row| {
            if (!row.attached or std.crypto.timing_safe.eql(sessions_mod.Token, row.token, token)) continue;
            const sibling = self.connFor(clientIdFromMonitor(row.client)) orelse continue;
            if (sibling.closing or !sibling.session.registered()) continue;
            if (std.ascii.eqlIgnoreCase(sibling.session.displayName(), old_nick)) {
                old_remains_online = true;
                break;
            }
        }
    }
    var nick_recipients: std.ArrayList(client_model.ClientId) = .empty;
    defer nick_recipients.deinit(self.allocator);
    if (event_id != null and mode == .live)
        self.collectExactLogicalNickRecipients(logical_ids.items, &nick_recipients) catch return false;

    const case_only_nick = event_id != null and std.ascii.eqlIgnoreCase(old_nick, entry.nick);
    var monitor_plan: ?PreparedMonitorTransition = null;
    defer if (monitor_plan) |*plan| plan.deinit(self.allocator);
    // MONITOR's derived online map participates in the same live rename.
    // Prepare both dynamic watcher output and map capacity before World or
    // profile mutation; apply after commit performs no allocation.
    if (event_id != null and mode == .live) {
        if (case_only_nick) {
            self.monitor.reserveOnlineTransition(
                old_nick,
                entry.nick,
                true,
                new_was_announced_online,
            ) catch return false;
        } else {
            monitor_plan = self.prepareMonitorOccupancyTransition(
                old_nick,
                entry.nick,
                new_was_announced_online,
            ) catch return false;
        }
    }

    var new_nick_shared = false;
    _ = self.world.replaceExactSessionNickOwner(entry.nick, registry_wid, logical_world_ids.items) catch |err| switch (err) {
        error.NickInUse => {
            new_nick_shared = true;
            const foreign_owner = self.world.findNick(entry.nick) orelse return false;
            if (!self.nickHeldBySameAccount(entry.nick, entry.account, registry_wid)) return false;
            _ = self.world.relinquishExactSessionNickOwners(
                entry.nick,
                foreign_owner,
                logical_world_ids.items,
            ) catch return false;
        },
        else => return false,
    };
    for (logical_ids.items) |logical_id| {
        const logical_conn = self.connFor(logical_id) orelse continue;
        logical_conn.session.setNick(entry.nick) catch unreachable;
    }
    if (old_nick.len != 0) self.moveNickMetadata(old_nick, entry.nick, new_nick_shared);
    if (event_id != null and !case_only_nick)
        old_remains_online = old_remains_online or self.world.findNick(old_nick) != null;
    if (event_id != null and mode == .live) {
        self.deliverLogicalNickEvent(nick_recipients.items, nick_msg);
        var nick_body_buf: [session_replica_v2.max_nick_len + 1]u8 = undefined;
        const nick_body = std.fmt.bufPrint(&nick_body_buf, ":{s}", .{entry.nick}) catch entry.nick;
        var logical_channels = self.world.channels.iterator();
        while (logical_channels.next()) |channel_entry| {
            var belongs = false;
            for (logical_ids.items) |logical_id| {
                if (channel_entry.value_ptr.members.contains(worldIdFromClient(logical_id))) {
                    belongs = true;
                    break;
                }
            }
            if (belongs) self.recordHistoryEventSender(channel_entry.key_ptr.*, old_prefix, "NICK", nick_body);
        }
        if (case_only_nick)
            self.monitor.transitionOnlineSilent(old_nick, entry.nick, true) catch {}
        else
            self.applyPreparedMonitorOccupancyTransition(
                &monitor_plan.?,
                old_nick,
                entry.nick,
                old_remains_online,
                new_was_announced_online,
            ) catch {};
    } else if (mode == .helix_silent) {
        if (event_id != null) {
            const display = if (self.world.findNick(entry.nick)) |owner|
                self.world.nickOf(owner) orelse entry.nick
            else
                entry.nick;
            self.monitor.transitionOnlineSilent(old_nick, display, old_remains_online) catch return false;
        } else self.monitor.restoreOnline(entry.nick) catch return false;
    }

    // Snapshot all channels that must be removed before mutating World: a
    // PART may destroy the last-local-member channel and invalidate a live
    // channel-map iterator. Owned names make the subsequent diff safe.
    var removals: std.ArrayListUnmanaged([]u8) = .empty;
    defer {
        for (removals.items) |channel| self.allocator.free(channel);
        removals.deinit(self.allocator);
    }
    for (logical_ids.items) |id| {
        const cap = self.world.channelCountOf(worldIdFromClient(id));
        const names = self.allocator.alloc([]const u8, cap) catch return false;
        defer self.allocator.free(names);
        const n = self.world.channelsOf(worldIdFromClient(id), names);
        for (names[0..n]) |channel| {
            if (sessionSnapshotChannelMode(&snapshot, channel) != null) continue;
            var duplicate = false;
            for (removals.items) |existing| {
                if (std.ascii.eqlIgnoreCase(existing, channel)) {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate) continue;
            const owned = self.allocator.dupe(u8, channel) catch return false;
            removals.append(self.allocator, owned) catch {
                self.allocator.free(owned);
                return false;
            };
        }
    }

    var complete = true;
    for (snapshot.channels, 0..) |channel, i| {
        const modes = world_model.MemberModes{
            .bits = if (i < snapshot.channel_modes.len) snapshot.channel_modes[i] else 0,
        };
        var logical_was_present = false;
        for (logical_ids.items) |id| {
            if (self.world.isMember(channel, worldIdFromClient(id))) {
                logical_was_present = true;
                break;
            }
        }

        var restored_any = false;
        for (logical_ids.items) |id| {
            const wid = worldIdFromClient(id);
            const was_member = self.world.isMember(channel, wid);
            self.world.restoreMember(channel, wid, modes) catch |err| {
                if (err == error.OutOfMemory) complete = false;
                continue;
            };
            restored_any = true;
            if (mode == .live and logical_was_present and !was_member)
                renderReplicaJoin(self, &snapshot, channel, id);
        }
        if (mode == .live and !logical_was_present and restored_any)
            renderReplicaJoin(self, &snapshot, channel, null);
    }

    for (removals.items) |channel| {
        var logical_was_present = false;
        for (logical_ids.items) |id| {
            if (self.world.isMember(channel, worldIdFromClient(id))) {
                logical_was_present = true;
                break;
            }
        }
        if (!logical_was_present) continue;
        if (mode == .live) renderReplicaPart(self, &snapshot, channel);
        for (logical_ids.items) |id| {
            if (self.connFor(id)) |physical| {
                _ = self.retireMediaPhysicalChannel(id, physical, channel, physical.session.displayName()) catch {
                    self.fenceMediaAndPoison(id);
                    complete = false;
                    continue;
                };
            }
            self.world.part(channel, worldIdFromClient(id)) catch |err| {
                if (err == error.OutOfMemory) complete = false;
            };
        }
    }

    // Do not expose profile state ahead of a retryable channel projection.
    // Once the World diff is complete, applying profile fields is entirely
    // allocation-free and therefore atomic across this exact token group.
    if (!complete) return false;
    const profile_source_id = logical_ids.items[0];
    const profile_source = self.connFor(profile_source_id) orelse return false;
    var away_changed = false;
    var realname_changed = false;
    var modes_added = usermode.UmodeSet.empty();
    var modes_removed = usermode.UmodeSet.empty();
    for (logical_ids.items) |logical_id| {
        const logical_conn = self.connFor(logical_id) orelse continue;
        const old_away = logical_conn.session.awayMessage() orelse "";
        away_changed = away_changed or !std.mem.eql(u8, old_away, snapshot.away);
        realname_changed = realname_changed or !std.mem.eql(u8, logical_conn.session.realname(), snapshot.realname);
        for (usermode.default_specs) |spec| {
            if (!portableReplicaUmode(spec.mode)) continue;
            var want = desired_umodes.contains(spec.mode);
            if (spec.mode == .override and !logical_conn.session.hasPriv(.oper_override)) want = false;
            // A missing remote +M cannot clear a stricter local policy.
            if (spec.mode == .media_tx_deny and !want) continue;
            const had = logical_conn.session.hasUmode(spec.mode);
            if (had == want) continue;
            _ = logical_conn.session.setUmode(spec.mode, want);
            if (want) modes_added.add(spec.mode) else modes_removed.add(spec.mode);
        }
        if (snapshot.away.len == 0) logical_conn.session.clearAway() else logical_conn.session.setAway(snapshot.away);
        logical_conn.session.setRealname(snapshot.realname) catch unreachable;
    }

    if (mode == .live) {
        var profile_prefix_buf: ClientPrefixBuffer = undefined;
        const profile_prefix = clientPrefix(profile_source, &profile_prefix_buf);
        if (away_changed and profile_prefix.len != 0) {
            var away_buf: [default_reply_bytes]u8 = undefined;
            const away_msg = formatMessage(
                &away_buf,
                profile_prefix,
                "AWAY",
                &.{},
                if (snapshot.away.len == 0) null else snapshot.away,
            ) catch "";
            if (away_msg.len != 0) notifyReplicaProfileEvent(
                self,
                profile_source_id,
                logical_ids.items,
                away_msg,
                .away_notify,
                snapshot.nick,
            );
            self.pushPresenceActivity(
                profile_source_id,
                profile_source,
                if (snapshot.away.len == 0) .active else .away,
            );
        }
        if (realname_changed and profile_prefix.len != 0) {
            var setname_buf: [default_reply_bytes]u8 = undefined;
            const setname_msg = formatMessage(
                &setname_buf,
                profile_prefix,
                "SETNAME",
                &.{},
                snapshot.realname,
            ) catch "";
            if (setname_msg.len != 0) notifyReplicaProfileEvent(
                self,
                profile_source_id,
                logical_ids.items,
                setname_msg,
                .setname,
                snapshot.nick,
            );
        }
        if ((!modes_added.isEmpty() or !modes_removed.isEmpty()) and profile_prefix.len != 0) {
            var delta_buf: [usermode.MAX_MODE_CHANGES + 2]u8 = undefined;
            if (writeReplicaUmodeDelta(&delta_buf, modes_added, modes_removed)) |delta| {
                var mode_buf: [default_reply_bytes]u8 = undefined;
                const mode_msg = formatMessage(&mode_buf, profile_prefix, "MODE", &.{ snapshot.nick, delta }, null) catch "";
                if (mode_msg.len != 0) {
                    for (logical_ids.items) |logical_id| self.deliver(logical_id, mode_msg) catch {};
                }
            }
        }
    }

    // Make the receive-side no-republish rule explicit at the same boundary
    // local JOIN/PART uses. This is intentionally a no-op.
    self.convergeSessionReplicaToken(token, .remote_projection);
    return true;
}

/// Project only the Store's deterministic best signed identity. The pending
/// store owns a distinct v2 revision domain, so legacy epochs cannot
/// downgrade it and arrival permutations across origins converge identically.
pub fn projectBestSessionReplicaV2(self: anytype, token: session_migrate.Token) bool {
    return projectBestSessionReplicaV2Mode(self, token, .live);
}

pub fn validateSessionReplicaProjectionEntry(
    self: anytype,
    entry: *const session_replica_v2.Store.Entry,
) bool {
    if (!self.sessionReplicaEntryTrusted(entry)) return false;
    var snapshot = migration_relay.Snapshot.decode(self.allocator, entry.snapshot) catch return false;
    defer snapshot.deinit(self.allocator);
    return std.mem.eql(u8, snapshot.account, entry.account) and
        std.mem.eql(u8, snapshot.nick, entry.nick) and
        snapshot.realname.len <= 256 and
        !dispatch.hasControlByte(snapshot.realname) and
        snapshot.away.len <= self.config.awaylen and
        !dispatch.hasControlByte(snapshot.away) and
        parsePortableReplicaUmodes(snapshot.umodes) != null;
}

pub fn projectBestSessionReplicaV2Mode(
    self: anytype,
    token: session_migrate.Token,
    mode: SessionReplicaProjectionMode,
) bool {
    const now_wall: i64 = @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    if (self.sessionReplicaTrustedLiveIdentity(token, now_wall)) |surviving| {
        if (mode == .helix_silent and !validateSessionReplicaProjectionEntry(self, surviving))
            return false;
        const marked = self.sessions.markTokenReplicaProjectionDirty(token);
        const staged = stageSessionReplicaV2Entry(self, token, surviving);
        if (!staged) self.scheduleSessionReplicaStageRetry();
        const projected = projectSessionReplicaChannels(self, token, surviving, mode);
        const authorities_bound = bindSessionReplicaRouteAuthorities(self, token, now_wall);
        const routes_reconciled = reconcileSessionReplicaRoutes(self, token, surviving, mode);
        if (!authorities_bound or !routes_reconciled) self.scheduleSessionReplicaStageRetry();
        const complete = staged and projected and authorities_bound and routes_reconciled;
        if (marked and complete)
            _ = self.sessions.clearTokenReplicaProjectionDirty(token);
        return complete;
    } else {
        if (self.pending_migrations) |*pm| _ = pm.removeReplica(token);
        const marked = self.sessions.markTokenReplicaProjectionDirty(token);
        const routes_reconciled = reconcileSessionReplicaRouteProjection(self, token, null, &.{}, mode);
        if (!routes_reconciled) self.scheduleSessionReplicaStageRetry();
        if (marked and routes_reconciled) _ = self.sessions.clearTokenReplicaProjectionDirty(token);
        return routes_reconciled;
    }
}

/// After expiry sweeping removes a formerly-best origin, reproject each token
/// that still has at least one live signed OFFER so Pending falls back to the
/// Store-selected surviving origin even when its revision is lower.
pub fn reprojectLiveSessionReplicasV2(self: anytype, mode: SessionReplicaProjectionMode) bool {
    const now_wall: i64 = @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    var cursor: ?session_migrate.Token = null;
    while (true) {
        var tokens: [32]session_migrate.Token = undefined;
        const page = self.session_replica_store.liveTokensAfter(now_wall, cursor, &tokens);
        if (page.len == 0) return true;
        for (page) |token|
            if (!projectBestSessionReplicaV2Mode(self, token, mode)) return false;
        cursor = page[page.len - 1];
        if (page.len < tokens.len) return true;
    }
}

/// Drain signed SESSION_REPLICA v2 objects from one secured link. OFFER and
/// REVOKE authority is retained by the Store and forwarded unchanged only
/// when it advances local state. ACKs are verified direct receipts and stop
/// here. Invalid objects are isolated to this frame and never kill the link.
pub fn drainSessionReplicaV2(
    self: anytype,
    conn: *ConnState,
    link: *secured_s2s_link.SecuredLink,
) bool {
    if (!conn.ownsActiveMeshLink(link)) return false;
    const dropped = link.takeDroppedSessionReplicaFrames();
    var residence_batch_complete = dropped == 0;
    var replica_resync_needed = dropped != 0;
    if (dropped != 0) {
        var detail_buf: [160]u8 = undefined;
        const detail = std.fmt.bufPrint(
            &detail_buf,
            "dropped {d} inbound SESSION_REPLICA frames; requesting bounded anti-entropy replay",
            .{dropped},
        ) catch "dropped inbound SESSION_REPLICA frames; requesting anti-entropy replay";
        self.traceLog(.warn, .s2s, detail);
        // Queue pressure dropped authenticated objects before application.
        // The common incomplete-batch path below requests bounded replay.
    }
    const authenticated_peer = link.peerShortId() orelse {
        while (link.takeNextSessionReplicaFrame()) |owned| {
            var frame = owned;
            frame.deinit(self.allocator);
        }
        return false;
    };
    const now_wall: i64 = @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64))));
    while (link.takeNextSessionReplicaFrame()) |owned| {
        var frame = owned;
        defer frame.deinit(self.allocator);
        if (frame.via_peer == 0 or frame.via_peer != authenticated_peer) {
            residence_batch_complete = false;
            replica_resync_needed = true;
            continue;
        }
        switch (frame.kind) {
            .ack => {
                const signed = session_replica_v2.decodeAck(frame.signed_payload) catch continue;
                if (signed.ack.status == .current_ready or signed.ack.status == .group_revoked) {
                    if (frame.version == .current_v4) self.acceptSessionGroupReceipt(frame.signed_payload, now_wall, authenticated_peer);
                    continue;
                }
                if (!self.sessionReplicaIssuerAllowed(signed.signer, signed.ack.ack_node)) {
                    residence_batch_complete = false;
                    continue;
                }
                _ = self.session_replica_store.applySignedAck(signed, authenticated_peer, now_wall) catch continue;
            },
            .attachment_lease => {
                const signed = session_replica_v2.decodeAttachmentLease(frame.signed_payload) catch {
                    replica_resync_needed = true;
                    continue;
                };
                if (!self.sessionReplicaIssuerAllowed(signed.signer, signed.lease.revision.origin_node)) {
                    residence_batch_complete = false;
                    continue;
                }
                const before = self.sessionReplicaTrustedLease(
                    signed.lease.token,
                    signed.lease.revision.origin_node,
                );
                const was_conflicted = if (before) |entry| entry.conflicted else false;
                const had_conflict_witness = if (before) |entry| entry.conflict_wire != null else false;
                const disposition = self.session_replica_store.applySignedAttachmentLease(signed, now_wall) catch |err| {
                    const after = self.sessionReplicaTrustedLease(
                        signed.lease.token,
                        signed.lease.revision.origin_node,
                    );
                    if (!was_conflicted and after != null and after.?.conflicted)
                        self.session_replica_store_generation +%= 1;
                    switch (err) {
                        error.OutOfMemory, error.AttachmentLeaseFull => replica_resync_needed = true,
                        else => {},
                    }
                    continue;
                };
                if (frame.version == .current_v4 and (disposition == .inserted or disposition == .superseded or disposition == .duplicate)) {
                    const trust = self.sessionGroupTrustContext();
                    if (SessionGroupTrustContext.allows(&trust, signed.signer, signed.lease.revision.origin_node)) {
                        if (self.session_replica_store.getOriginInventory(signed.lease.token, signed.lease.revision.origin_node)) |entry| {
                            const offered = session_replica_v2.decodeOffer(entry.wire) catch continue;
                            self.sendSessionGroupReceipt(.current_ready, offered.offer, now_wall);
                        }
                    }
                }
                switch (disposition) {
                    .inserted, .superseded => {
                        self.observeSessionReplicaRevision(signed.lease.revision);
                        self.session_replica_store_generation +%= 1;
                        self.broadcastSessionReplicaV2(.attachment_lease, frame.signed_payload, authenticated_peer);
                    },
                    .conflict => {
                        const current = self.sessionReplicaTrustedLease(
                            signed.lease.token,
                            signed.lease.revision.origin_node,
                        ) orelse continue;
                        const captured_witness = current.conflict_wire != null;
                        if (!was_conflicted or (!had_conflict_witness and captured_witness))
                            self.session_replica_store_generation +%= 1;
                        // The ingress peer is only known to possess the wire
                        // it sent. Replay the retained pair back over this
                        // same authenticated link; skipping it during flood
                        // fanout could leave one side falsely live forever.
                        if (captured_witness and !conn.session_replica_replay_pending)
                            self.scheduleSessionReplicaReplay(conn);
                        // Forward both authenticated witnesses together. A
                        // peer that missed the historical first transcript
                        // must still learn portable fail-closed evidence.
                        if (captured_witness and (!had_conflict_witness or !was_conflicted)) {
                            self.broadcastSessionReplicaV2(.attachment_lease, current.wire, authenticated_peer);
                            self.broadcastSessionReplicaV2(.attachment_lease, current.conflict_wire.?, authenticated_peer);
                        }
                    },
                    .duplicate => {
                        const current = self.sessionReplicaTrustedLease(
                            signed.lease.token,
                            signed.lease.revision.origin_node,
                        );
                        if (current != null and current.?.conflicted and current.?.conflict_wire != null and
                            !conn.session_replica_replay_pending)
                            self.scheduleSessionReplicaReplay(conn);
                    },
                    .stale => {},
                }
            },
            .offer, .revoke => {
                const signed = session_replica_v2.decodeOffer(frame.signed_payload) catch {
                    residence_batch_complete = false;
                    replica_resync_needed = true;
                    continue;
                };
                if (signed.offer.operation == .group_revoke) {
                    if (frame.version != .current_v4 or frame.kind != .revoke) continue;
                    self.installSessionGroupFence(signed, frame.signed_payload, now_wall) catch {
                        residence_batch_complete = false;
                        replica_resync_needed = true;
                        continue;
                    };
                    self.observeSessionReplicaRevision(signed.offer.revision);
                    self.sendSessionGroupReceipt(.group_revoked, signed.offer, now_wall);
                    if (self.forwardSessionGroupRequestDue(frame.signed_payload))
                        self.broadcastSessionGroup(.revoke, frame.signed_payload, authenticated_peer);
                    continue;
                }
                const valid_operation = if (frame.kind == .offer)
                    signed.offer.operation == .upsert or (frame.version == .current_v4 and signed.offer.operation == .inventory_upsert)
                else
                    signed.offer.operation == .remove;
                if (!valid_operation) {
                    residence_batch_complete = false;
                    replica_resync_needed = true;
                    continue;
                }
                if (!self.sessionReplicaIssuerAllowed(signed.signer, signed.offer.revision.origin_node)) {
                    residence_batch_complete = false;
                    continue;
                }
                const was_quarantined = self.session_replica_store.isQuarantined(signed.offer.token);
                // Applying a newer revision may free/replace the old Store
                // entry, so retain its bounded nick by value for receiver-
                // owned RouteTable token metadata cleanup afterward.
                var previous_nick_buf: [session_replica_v2.max_nick_len]u8 = undefined;
                var previous_nick_len: usize = 0;
                if (self.sessionReplicaTrustedOrigin(
                    signed.offer.token,
                    signed.offer.revision.origin_node,
                )) |previous| {
                    previous_nick_len = previous.nick.len;
                    @memcpy(previous_nick_buf[0..previous_nick_len], previous.nick);
                }
                // Peer ownership/frame provenance and CURRENT issuer admission
                // above remain mandatory even on an exact signature memo hit.
                // Reuse the validated canonical full-roster binding; it is
                // independent of authoring readiness and requires no scan.
                const applied = if (frame.kind == .offer)
                    self.session_replica_store.applySignedOfferMemoized(signed, authenticated_peer, now_wall, &self.session_offer_signature_memo, .{
                        .declared = self.hasSessionReplicaCohort(),
                        .epoch = self.relay_v2_activation_state.activation_epoch,
                        .roster_digest = self.relay_v2_activation_state.roster_digest,
                    })
                else
                    self.session_replica_store.applySignedOffer(signed, authenticated_peer, now_wall);
                const result = applied catch |err| {
                    residence_batch_complete = false;
                    replica_resync_needed = true;
                    switch (err) {
                        error.EntryFull, error.RouteFull, error.TombstoneFull, error.QuarantineFull => sendSessionReplicaAckV2(
                            self,
                            conn,
                            link,
                            .capacity,
                            signed.offer.revision,
                            signed.offer.revision,
                            signed.offer.token,
                            now_wall,
                        ),
                        else => {},
                    }
                    continue;
                };
                switch (result.disposition) {
                    .inserted, .conflict_replaced, .superseded, .duplicate, .tombstoned => self.observeSessionReplicaRevision(result.current_revision),
                    .conflict, .quarantined, .stale => {},
                }
                if (frame.version == .current_v4 and frame.kind == .offer and
                    (result.disposition == .inserted or result.disposition == .superseded or result.disposition == .duplicate))
                {
                    const trust = self.sessionGroupTrustContext();
                    if (SessionGroupTrustContext.allows(&trust, signed.signer, signed.offer.revision.origin_node))
                        self.sendSessionGroupReceipt(.current_ready, signed.offer, now_wall);
                }
                sendSessionReplicaAckV2(
                    self,
                    conn,
                    link,
                    result.disposition.ackStatus(),
                    signed.offer.revision,
                    result.current_revision,
                    signed.offer.token,
                    now_wall,
                );
                const advances = switch (result.disposition) {
                    .inserted, .conflict_replaced, .superseded, .tombstoned => true,
                    .duplicate, .conflict, .quarantined, .stale => false,
                };
                if (!advances and result.disposition != .duplicate and result.disposition != .quarantined) {
                    residence_batch_complete = false;
                    replica_resync_needed = true;
                }
                const quarantine_changed = result.disposition == .quarantined and !was_quarantined;
                if (advances or quarantine_changed) {
                    self.session_replica_store_generation +%= 1;
                    // T03: a peer-delivered tombstone or quarantine of this
                    // node's own OFFER ends the authority its stamp proved.
                    self.forgetStaleOfferRetryStamp(signed.offer.token);
                }
                // Reconcile exact-token rows while their receiver-owned tag
                // is still present. Clearing/rebinding the old nick first
                // would make revoke, quarantine, and nick-change cleanup
                // unable to find the stale compatibility route.
                const projection_complete = if (advances or result.disposition == .duplicate or quarantine_changed)
                    projectBestSessionReplicaV2(self, signed.offer.token)
                else
                    false;
                if ((advances or quarantine_changed) and projection_complete) {
                    if (previous_nick_len != 0) _ = rebindSessionReplicaRoutes(
                        self,
                        signed.offer.revision.origin_node,
                        previous_nick_buf[0..previous_nick_len],
                    );
                }
                if (advances or quarantine_changed)
                    self.broadcastSessionReplicaV2(frame.kind, frame.signed_payload, authenticated_peer);
            },
        }
    }
    // Any incomplete authority batch invalidates the residence sidecars
    // correlated with this feed. Ask the peer to replay its retained
    // canonical Store before a later membership re-burst.
    if (replica_resync_needed) link.sendResync() catch {
        conn.closing = true;
        return false;
    };
    const out = link.outbound();
    if (out.len != 0) {
        if (!self.flushMeshBurstStage(conn) and conn.closing) return false;
    }
    return residence_batch_complete;
}

pub fn applySessionConsumedNotice(self: anytype, notice: session_reclaim_mesh.ConsumeNotice) void {
    // Compatibility-only wire input from one-shot migration releases. A
    // modern logical session is reusable and may have other live clients, so
    // deleting its replica/ghost here would strand those attachments. Fresh
    // signed offers supersede legacy tombstones in PendingMigrations.
    _ = self;
    _ = notice;
}

/// Drain a secured link's inbound session-migration capsules: verify each via
/// `MigrationTarget.accept` (pinned to the peer's node key), then stage the
/// decoded session into the bounded, epoch-ordered `pending_migrations` store
/// keyed by its 16-byte session token. A capsule that fails verification or
/// whose outer/inner accounts disagree is dropped, never fatal to the link.
pub fn drainSessionMigrations(self: anytype, conn: *const ConnState, link: anytype) void {
    if (!conn.ownsActiveMeshLink(link)) return;
    const caps = link.takeSessionMigrations() catch return;
    defer self.allocator.free(caps);
    const expected_signer = link.peerNodeKey() orelse {
        for (caps) |c| self.allocator.free(c);
        return;
    };
    const pm = if (self.pending_migrations) |*p| p else {
        for (caps) |c| self.allocator.free(c);
        return;
    };
    for (caps) |c| {
        defer self.allocator.free(c);
        stageSessionMigration(self, pm, expected_signer, c);
    }
}

pub fn sessionReplicaHasRetainedToken(self: anytype, token: session_migrate.Token) bool {
    return self.session_replica_store.originCountForToken(token) != 0 or
        self.session_replica_store.getTombstone(token) != null or
        self.session_replica_store.isQuarantined(token) or
        self.session_replica_store.groupRevokeForToken(token) != null;
}

/// Verify + stage one inbound `session_migrate` capsule wire blob. Splits the
/// 16-byte session-token key from the embedded relay frame, runs the relay's
/// `MigrationTarget.accept` signature/account/hash checks for the authenticated
/// peer, then copies the decoded snapshot into the bounded token-keyed store.
/// That store enforces signed-epoch order and consumed tombstones without a
/// global nonce journal that could collide across peers or grow forever.
pub fn stageSessionMigration(
    self: anytype,
    pm: *session_migrate.PendingMigrations,
    expected_signer: migration_relay.PublicKey,
    wire: []const u8,
) void {
    const outer = session_migrate.decode(wire) catch return;
    if (self.session_group_restart_required or self.session_replica_store.groupRevokeForToken(outer.token) != null) return;

    var target = migration_relay.MigrationTarget.init(self.allocator, expected_signer);
    defer target.deinit();

    var capsule = target.accept(outer.snapshot) catch return;
    defer capsule.deinit(self.allocator);

    // The relay capsule's account must match the outer session_migrate
    // account — a spliced token/snapshot pairing is dropped.
    if (!std.mem.eql(u8, capsule.account, outer.account)) return;

    if (self.hasSessionReplicaCohort()) return;

    // Signed current state owns this token's eligibility and exact staged
    // image. A replayed legacy sidecar cannot overwrite it or re-promote an
    // inventory-only observation after explicit demotion.
    if (sessionReplicaHasRetainedToken(self, outer.token)) return;

    // Re-encode the verified snapshot so the staged blob is a self-contained
    // migration_relay.Snapshot the attachment side decodes directly.
    const snap_bytes = capsule.snapshot.encode(self.allocator) catch return;
    defer self.allocator.free(snap_bytes);

    pm.putAtEpoch(.{
        .token = outer.token,
        .account = outer.account,
        .snapshot = snap_bytes,
    }, self.nowMs(), capsule.token.epoch) catch return;
}

/// Borrow the staged replica for `session_token` and restore the full session
/// into the live `conn`, REUSING the Helix-upgrade restore
/// helpers (`session.restore` + `world.registerNick` + `world.restoreMember`)
/// so join/mode logic is never duplicated. Returns true on a successful
/// restore; false if no replica was staged or it failed to decode. The entry
/// stays staged so concurrent clients may attach until its TTL expires.
/// Caller has ALREADY passed the mesh token HMAC/expiry/account gates.
pub fn isGuestPlaceholderNick(nick: []const u8, account: []const u8) bool {
    if (account.len == 0 or nick.len == 0) return false;
    if (std.ascii.eqlIgnoreCase(account, nick)) return false;
    return std.ascii.eqlIgnoreCase(nick, "guest") or
        std.ascii.startsWithIgnoreCase(nick, "guest-");
}

pub fn canAdoptAccountNick(self: anytype, id: client_model.ClientId, conn: *ConnState, account: []const u8) bool {
    if (account.len == 0 or account.len > self.config.nicklen) return false;
    if (!self.isValidNickCached(account)) return false;
    if (self.saccess.matchNick(account) != null) return false;
    if (self.nickReservationBlocks(conn, account) != null) return false;
    const wid = worldIdFromClient(id);
    if (self.world.findNick(account)) |owner| {
        if (!owner.eql(wid) and !self.nickHeldBySameAccount(account, account, wid)) return false;
    }
    if (self.findRemoteWhois(account)) |remote| {
        if (!std.ascii.eqlIgnoreCase(remote.account, account)) return false;
    }
    return true;
}

pub fn tryRenameGuestToAccountNick(self: anytype, id: client_model.ClientId, conn: *ConnState, account: []const u8) void {
    if (!isGuestPlaceholderNick(conn.session.displayName(), account)) return;
    if (!canAdoptAccountNick(self, id, conn, account)) return;
    if (conn.session.account() == null) {
        _ = self.claimAccountAttachNick(id, conn, account) catch false;
        return;
    }
    var nick_buf: [client_model.MAX_NICK_BYTES + 8]u8 = undefined;
    const line = std.fmt.bufPrint(&nick_buf, "NICK {s}", .{account}) catch return;
    const parsed = server_mod.irc_line.parseLine(line) catch return;
    self.handleNickChange(id, conn, &parsed) catch {};
}

fn canonicalizeGuestResumeSnapNick(self: anytype, id: client_model.ClientId, conn: *ConnState, account: []const u8, snap: *migration_relay.Snapshot) void {
    if (!std.ascii.eqlIgnoreCase(snap.account, account)) return;
    if (!isGuestPlaceholderNick(snap.nick, account)) return;
    if (!canAdoptAccountNick(self, id, conn, account)) return;
    const canonical = self.allocator.dupe(u8, account) catch return;
    self.allocator.free(snap.nick);
    snap.nick = canonical;
}

pub fn restoreStagedMigration(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    account: []const u8,
    session_token: session_migrate.Token,
    bind_kind: sessions_mod.TokenBindKind,
    attachment_transfer: ?RestoreAttachmentTransfer,
) bool {
    if (self.session_group_restart_required or self.session_replica_store.groupRevokeForToken(session_token) != null) return false;
    // T07: an inbound migration capsule binds a new attachment under the
    // shared token, so any live attachment fence on it refuses the bind.
    if (self.sessionAttachmentFenced(session_token, null)) return false;
    const pm = if (self.pending_migrations) |*p| p else return false;
    const entry = pm.getLive(
        session_token,
        @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64)))),
    ) orelse return false;
    if (!std.ascii.eqlIgnoreCase(entry.account, account)) return false;

    if (!self.stagedSessionReplicaTrusted(&self.session_replica_store, session_token, entry)) return false;

    var snap = migration_relay.Snapshot.decode(self.allocator, entry.snapshot) catch return false;
    defer snap.deinit(self.allocator);
    canonicalizeGuestResumeSnapNick(self, id, conn, account, &snap);

    if (attachment_transfer == null)
        return restoreAndBindMigrationSnapshot(self, id, conn, account, session_token, bind_kind, &snap);
    if (!migrationRestorePreflight(self, id, conn, account, &snap)) return false;

    const cid = monitorIdFromClient(id);
    var token_ticket = self.sessions.prepareTokenBind(account, cid, session_token, bind_kind) orelse return false;
    defer token_ticket.deinit();
    return restoreAndBindMigrationSnapshotWithTicket(
        self,
        id,
        conn,
        account,
        session_token,
        &snap,
        &token_ticket,
        attachment_transfer,
    );
}

pub fn restoreEncodedMigrationSnapshot(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    account: []const u8,
    session_token: sessions_mod.Token,
    bytes: []const u8,
    bind_kind: sessions_mod.TokenBindKind,
) bool {
    if (self.session_group_restart_required or self.session_replica_store.groupRevokeForToken(session_token) != null) return false;
    if (self.sessionAttachmentFenced(session_token, null)) return false;
    var snap = migration_relay.Snapshot.decode(self.allocator, bytes) catch return false;
    defer snap.deinit(self.allocator);
    canonicalizeGuestResumeSnapNick(self, id, conn, account, &snap);
    return restoreAndBindMigrationSnapshot(self, id, conn, account, session_token, bind_kind, &snap);
}

pub const ExactAttachmentResumeOutcome = enum {
    already_attached,
    restored,
    reclaimed,
    missing,
    busy,
    retryable,
};

/// Replace only the detached physical attachment selected by the composite
/// credential. The retained exact ticket freezes token/id ownership while
/// the common World/output restore planner and durable delivery remap are
/// prepared; no sibling selection or token-only fallback is permitted.
pub fn restoreExactAttachment(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    account: []const u8,
    session_token: sessions_mod.Token,
    attachment_id: sessions_mod.AttachmentId,
) ExactAttachmentResumeOutcome {
    if (self.session_group_restart_required or self.session_replica_store.groupRevokeForToken(session_token) != null) return .missing;
    // T07: the exact named attachment is refused when it is fenced; an
    // unfenced exact sibling of the same token stays resumable.
    if (self.sessionAttachmentFenced(session_token, attachment_id.raw)) return .missing;
    const cid = monitorIdFromClient(id);
    if (self.sessions.clientHasAttachment(account, cid, session_token, attachment_id))
        return .already_attached;
    const target = self.sessions.findAttachmentSessionInAccount(
        account,
        session_token,
        attachment_id,
    ) orelse return .missing;
    if (target.attached) return .busy;

    var ticket = self.sessions.prepareExactAttachmentRebind(
        account,
        cid,
        session_token,
        attachment_id,
    ) orelse return .retryable;
    defer ticket.deinit();
    const remap = ticket.remap();
    var delivery_ticket = self.prepareResumeAttachmentTransfer(
        remap.old_client,
        remap.new_client,
    ) catch return .retryable;
    defer delivery_ticket.deinit();
    if (ticket.snapshot()) |bytes| {
        var snap = migration_relay.Snapshot.decode(self.allocator, bytes) catch return .retryable;
        defer snap.deinit(self.allocator);
        canonicalizeGuestResumeSnapNick(self, id, conn, account, &snap);
        if (!migrationRestorePreflight(self, id, conn, account, &snap)) return .retryable;
        if (!restoreAndBindMigrationSnapshotWithTicket(
            self,
            id,
            conn,
            account,
            session_token,
            &snap,
            &ticket,
            .{ .prepared_exact = &delivery_ticket },
        )) return .retryable;
        return .restored;
    }

    if (!ticket.commit()) {
        ticket.abort();
        return .retryable;
    }
    delivery_ticket.commit();
    // SessionStore remains exclusively retained by `ticket`; release ADS1
    // before finish or any helper can reacquire SessionStore. This preserves
    // the global SessionStore -> attachment_delivery_mu lock order.
    delivery_ticket.release();
    ticket.finish();
    self.bindDeferredSessionMeshAnnouncements(id, conn, session_token);
    tryRenameGuestToAccountNick(self, id, conn, account);
    return .reclaimed;
}

/// Restore one detached physical attachment and move its retained delivery
/// ownership inside the same prepared SessionStore/World transaction. A
/// conflicting event-id rendering therefore aborts before the claimant's
/// token, identity, membership, or output becomes visible.
pub fn restoreEncodedMigrationSnapshotReplacingAttachment(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    account: []const u8,
    session_token: sessions_mod.Token,
    bytes: []const u8,
    bind_kind: sessions_mod.TokenBindKind,
    old_client: sessions_mod.ClientId,
) bool {
    if (self.session_group_restart_required or self.session_replica_store.groupRevokeForToken(session_token) != null) return false;
    if (self.sessionAttachmentFenced(session_token, null)) return false;
    var snap = migration_relay.Snapshot.decode(self.allocator, bytes) catch return false;
    defer snap.deinit(self.allocator);
    canonicalizeGuestResumeSnapNick(self, id, conn, account, &snap);
    if (!migrationRestorePreflight(self, id, conn, account, &snap)) return false;

    const new_client = monitorIdFromClient(id);
    var token_ticket = self.sessions.prepareTokenBind(
        account,
        new_client,
        session_token,
        bind_kind,
    ) orelse return false;
    defer token_ticket.deinit();
    return restoreAndBindMigrationSnapshotWithTicket(
        self,
        id,
        conn,
        account,
        session_token,
        &snap,
        &token_ticket,
        .{ .legacy = .{ .old_client = old_client, .new_client = new_client } },
    );
}

/// Join an existing reusable-token group while replacing one detached
/// attachment's durable delivery ownership. The retained SessionStore
/// ticket prevents registry drift between spool conflict preflight and the
/// allocation-free token commit, including the degraded no-snapshot path.
pub fn bindTokenReplacingAttachment(
    self: anytype,
    account: []const u8,
    new_client: sessions_mod.ClientId,
    session_token: sessions_mod.Token,
    bind_kind: sessions_mod.TokenBindKind,
    old_client: sessions_mod.ClientId,
) bool {
    if (self.session_group_restart_required or self.session_replica_store.groupRevokeForToken(session_token) != null) return false;
    if (self.sessionAttachmentFenced(session_token, null)) return false;
    var token_ticket = self.sessions.prepareTokenBind(
        account,
        new_client,
        session_token,
        bind_kind,
    ) orelse return false;
    defer token_ticket.deinit();

    self.transferAttachmentDeliveries(old_client, new_client) catch return false;
    if (!token_ticket.commit()) {
        token_ticket.abort();
        return false;
    }
    token_ticket.finish();
    return true;
}

pub fn restoreBootstrapLiveMigrationSnapshot(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    account: []const u8,
    session_token: sessions_mod.Token,
    bytes: []const u8,
    kind: sessions_mod.TokenBindKind,
) bool {
    if (self.session_group_restart_required or self.session_replica_store.groupRevokeForToken(session_token) != null) return false;
    if (self.sessionAttachmentFenced(session_token, null)) return false;
    var snap = migration_relay.Snapshot.decode(self.allocator, bytes) catch return false;
    defer snap.deinit(self.allocator);
    if (!migrationRestorePreflight(self, id, conn, account, &snap)) return false;
    const signon: i64 = @intCast(@max(@as(i64, 0), self.nowMs()));
    const attachment_id = sessions_mod.AttachmentId.mint(self.config.crypto_io orelse return false) catch return false;
    const client = monitorIdFromClient(id);
    const ticket_for_login = if (conn.session.account() == null and conn.session.auth_factor == .password)
        self.sessions.prepareLiveSiblingTokenAttach(account, client, session_token, kind, signon, attachment_id)
    else
        self.sessions.prepareBootstrapTokenAttachWithAttachment(account, client, session_token, kind, signon, attachment_id);
    var ticket = ticket_for_login orelse return false;
    defer ticket.deinit();
    return restoreAndBindMigrationSnapshotWithTicket(
        self,
        id,
        conn,
        account,
        session_token,
        &snap,
        &ticket,
        null,
    );
}

pub fn restoreBootstrapDetachedMigrationSnapshot(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    account: []const u8,
    session_token: sessions_mod.Token,
) bool {
    if (self.session_group_restart_required or self.session_replica_store.groupRevokeForToken(session_token) != null) return false;
    if (self.sessionAttachmentFenced(session_token, null)) return false;
    // Flush/check deferred authority before taking SessionStore's retained
    // lock. The snapshot itself is borrowed only after preparation, so its
    // pure identity validation happens separately below.
    if (!migrationRestoreAuthorityReady(self, id, conn)) return false;
    const signon: i64 = @intCast(@max(@as(i64, 0), self.nowMs()));
    const attachment_id = sessions_mod.AttachmentId.mint(self.config.crypto_io orelse return false) catch return false;
    var ticket = self.sessions.prepareBootstrapTokenAttachWithAttachment(
        account,
        monitorIdFromClient(id),
        session_token,
        .join_existing,
        signon,
        attachment_id,
    ) orelse return false;
    defer ticket.deinit();
    const source = ticket.detachedSource() orelse return false;
    var snap = migration_relay.Snapshot.decode(self.allocator, source.snapshot) catch return false;
    defer snap.deinit(self.allocator);
    if (!migrationSnapshotMatchesIdentity(account, &snap)) return false;
    return restoreAndBindMigrationSnapshotWithTicket(
        self,
        id,
        conn,
        account,
        session_token,
        &snap,
        &ticket,
        .{ .legacy = .{
            .old_client = source.client,
            .new_client = monitorIdFromClient(id),
        } },
    );
}

pub const ResumePartPlan = struct {
    channel: []u8,
    line: []u8,
    recipients: []client_model.ClientId,
    logical_part: bool,
    time_tag: ResumeEventTime,

    pub fn deinit(self: *ResumePartPlan, allocator: std.mem.Allocator) void {
        allocator.free(self.recipients);
        allocator.free(self.line);
        allocator.free(self.channel);
        self.* = undefined;
    }
};

pub const ResumeJoinPlan = struct {
    channel: []const u8,
    plain: []u8,
    extended: []u8,
    recipients: []client_model.ClientId,
    logical_join: bool,
    time_tag: ResumeEventTime,

    pub fn deinit(self: *ResumeJoinPlan, allocator: std.mem.Allocator) void {
        allocator.free(self.recipients);
        allocator.free(self.extended);
        allocator.free(self.plain);
        self.* = undefined;
    }
};

/// Immutable server-time metadata minted once while a logical resume event
/// is planned. Claimant bootstrap capture and post-commit peer delivery must
/// reuse these exact bytes rather than sampling the wall clock independently.
pub const ResumeEventTime = struct {
    storage: [48]u8 = undefined,
    len: u8 = 0,

    pub fn init() ResumeEventTime {
        var result = ResumeEventTime{};
        const rendered = serverTimeTag(&result.storage);
        result.len = @intCast(rendered.len);
        return result;
    }

    pub fn bytes(self: *const ResumeEventTime) []const u8 {
        return self.storage[0..self.len];
    }
};

pub const ResumeNamesProjection = struct {
    exact_world_ids: []const world_model.ClientId,
    nick: []const u8,
    user: []const u8,
    modes: world_model.MemberModes,
    is_override_oper: bool,

    pub fn contains(self: ResumeNamesProjection, candidate: world_model.ClientId) bool {
        return worldIdInResumeSet(self.exact_world_ids, candidate);
    }
};

pub fn appendUniqueResumeRecipient(
    self: anytype,
    recipients: *std.ArrayList(client_model.ClientId),
    id: client_model.ClientId,
) std.mem.Allocator.Error!void {
    for (recipients.items) |existing| if (existing.eql(id)) return;
    try recipients.append(self.allocator, id);
}

pub fn prepareResumePartPlan(
    self: anytype,
    id: client_model.ClientId,
    channel: []const u8,
    old_prefix: []const u8,
    surviving_old_identity_ids: []const world_model.ClientId,
) !ResumePartPlan {
    const owned_channel = try self.allocator.dupe(u8, channel);
    errdefer self.allocator.free(owned_channel);
    var line_buf: [default_reply_bytes]u8 = undefined;
    const rendered = try formatMessage(&line_buf, old_prefix, "PART", &.{channel}, null);
    const line = try self.allocator.dupe(u8, rendered);
    errdefer self.allocator.free(line);

    const claimant_wid = worldIdFromClient(id);
    var old_sibling_remains = false;
    for (surviving_old_identity_ids) |exact_wid| {
        if (exact_wid.eql(claimant_wid)) continue;
        if (self.world.isMember(channel, exact_wid)) {
            old_sibling_remains = true;
            break;
        }
    }
    var recipients: std.ArrayList(client_model.ClientId) = .empty;
    defer recipients.deinit(self.allocator);
    if (old_sibling_remains) {
        try appendUniqueResumeRecipient(self, &recipients, id);
    } else {
        const claimant_rank = auditoriumRank(
            self.world.memberModes(channel, claimant_wid) orelse world_model.MemberModes.empty(),
        );
        const restricted = self.world.channelHasExtFlag(channel, .auditorium) and
            !auditorium.shouldRelayJoinPart(claimant_rank);
        var members = self.world.memberIterator(channel) orelse return error.NoSuchChannel;
        while (members.next()) |member| {
            if (restricted and !member.*.eql(claimant_wid)) {
                const rank = auditoriumRank(
                    self.world.memberModes(channel, member.*) orelse world_model.MemberModes.empty(),
                );
                if (!auditorium.shouldRelayJoinPart(rank)) continue;
            }
            try appendUniqueResumeRecipient(self, &recipients, clientIdFromWorld(member.*));
        }
    }
    return .{
        .channel = owned_channel,
        .line = line,
        .recipients = try recipients.toOwnedSlice(self.allocator),
        .logical_part = !old_sibling_remains,
        .time_tag = .init(),
    };
}

pub fn prepareResumeJoinPlan(
    self: anytype,
    id: client_model.ClientId,
    channel: []const u8,
    desired_prefix: []const u8,
    account: []const u8,
    realname: []const u8,
    desired_modes: world_model.MemberModes,
    exact_sibling_was_member: bool,
) !ResumeJoinPlan {
    var plain_buf: [default_reply_bytes]u8 = undefined;
    const plain = try formatMessage(&plain_buf, desired_prefix, "JOIN", &.{channel}, null);
    const owned_plain = try self.allocator.dupe(u8, plain);
    errdefer self.allocator.free(owned_plain);
    var ext_buf: [default_reply_bytes]u8 = undefined;
    const extended = try formatMessage(&ext_buf, desired_prefix, "JOIN", &.{ channel, account }, realname);
    const owned_extended = try self.allocator.dupe(u8, extended);
    errdefer self.allocator.free(owned_extended);

    var recipients: std.ArrayList(client_model.ClientId) = .empty;
    defer recipients.deinit(self.allocator);
    if (exact_sibling_was_member) {
        try appendUniqueResumeRecipient(self, &recipients, id);
    } else {
        const restricted = self.world.channelHasExtFlag(channel, .auditorium) and
            !auditorium.shouldRelayJoinPart(auditoriumRank(desired_modes));
        if (self.world.memberIterator(channel)) |members_src| {
            var members = members_src;
            while (members.next()) |member| {
                if (restricted) {
                    const rank = auditoriumRank(
                        self.world.memberModes(channel, member.*) orelse world_model.MemberModes.empty(),
                    );
                    if (!auditorium.shouldRelayJoinPart(rank)) continue;
                }
                try appendUniqueResumeRecipient(self, &recipients, clientIdFromWorld(member.*));
            }
        }
        try appendUniqueResumeRecipient(self, &recipients, id);
    }
    return .{
        .channel = channel,
        .plain = owned_plain,
        .extended = owned_extended,
        .recipients = try recipients.toOwnedSlice(self.allocator),
        .logical_join = !exact_sibling_was_member,
        .time_tag = .init(),
    };
}

pub fn snapshotContainsChannel(snap: *const migration_relay.Snapshot, channel: []const u8) bool {
    for (snap.channels) |desired| {
        if (std.ascii.eqlIgnoreCase(desired, channel)) return true;
    }
    return false;
}

pub fn worldIdInResumeSet(ids: []const world_model.ClientId, candidate: world_model.ClientId) bool {
    for (ids) |id| if (id.eql(candidate)) return true;
    return false;
}

pub fn memberRestoreContainsChannel(members: []const world_model.MemberRestore, channel: []const u8) bool {
    for (members) |member|
        if (std.ascii.eqlIgnoreCase(member.channel, channel)) return true;
    return false;
}

pub fn resumeRecipientsContain(recipients: []const client_model.ClientId, id: client_model.ClientId) bool {
    for (recipients) |recipient| if (recipient.eql(id)) return true;
    return false;
}

pub fn appendResumeTimed(
    capture: *ReplyCapture,
    conn: *const ConnState,
    time_tag: []const u8,
    line: []const u8,
) void {
    if (conn.session.hasCap(.server_time)) capture.append(time_tag);
    capture.append(line);
}

/// Conservative raw SendQ bytes consumed when one complete plaintext resume
/// bootstrap crosses WebSocket and/or userspace TLS. WebSocket emits one frame
/// per IRC line (10 bytes is the largest server-frame header); TLS record
/// ciphertext is bounded by plaintext plus 256 bytes per <=16 KiB record.
pub fn resumeBootstrapRawBound(conn: *const ConnState, plaintext: []const u8) ?usize {
    var bytes = plaintext.len;
    var records: usize = 0;
    if (conn.ws) |ws| {
        if (ws.phase == .open) {
            if (ws.tx_len != 0) return null;
            const lines = std.mem.count(u8, plaintext, "\n");
            const terminators = std.math.mul(usize, lines, 2) catch return null;
            if (terminators > bytes) return null;
            bytes -= terminators;
            bytes = std.math.add(usize, bytes, std.math.mul(usize, lines, 10) catch return null) catch return null;
            records = lines;
        }
    }
    if (conn.tls) |tls| {
        if (tls.handshakeDone()) {
            if (records == 0)
                records = if (bytes == 0) 0 else (bytes + 16 * 1024 - 1) / (16 * 1024);
            bytes = std.math.add(usize, bytes, std.math.mul(usize, records, 256) catch return null) catch return null;
        }
    }
    return bytes;
}

pub const PreparedResumeClaimantOutput = struct {
    storage: []u8,
    len: usize,
    introductions: RemoteIntroductionCapture,

    pub fn bytes(self: *const PreparedResumeClaimantOutput) []const u8 {
        return self.storage[0..self.len];
    }

    pub fn deinit(self: *PreparedResumeClaimantOutput, allocator: std.mem.Allocator) void {
        self.introductions.deinit();
        allocator.free(self.storage);
        self.* = undefined;
    }
};

/// Prepare the complete claimant-local restore stream while World and
/// SessionStore remain abortable. It includes claimant-visible PART/NICK,
/// attachment-local JOIN/topic, and—unless no-implicit-names was negotiated—
/// one projected 353..366 completion for every desired channel, including a
/// channel where this physical World row was already present.
pub fn prepareResumeClaimantOutput(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    desired_session: dispatch.ClientSession,
    exact_world_ids: []const world_model.ClientId,
    desired: []const world_model.MemberRestore,
    part_plans: []const ResumePartPlan,
    nick_line: ?[]const u8,
    nick_recipients: []const client_model.ClientId,
    join_plans: []const ResumeJoinPlan,
) ?PreparedResumeClaimantOutput {
    const inline_queued = conn.send_len - conn.send_offset;
    const queued = std.math.add(usize, inline_queued, conn.send_overflow.items.len) catch return null;
    if (queued >= conn.sendq_cap) return null;
    const storage = self.allocator.alloc(u8, conn.sendq_cap - queued) catch return null;
    var retained = false;
    defer if (!retained) self.allocator.free(storage);
    var introductions = RemoteIntroductionCapture{ .server = self, .conn = conn };
    defer if (!retained) introductions.deinit();
    var capture = ReplyCapture{ .buf = storage, .remote_introductions = &introductions };

    for (part_plans) |plan| {
        if (resumeRecipientsContain(plan.recipients, id))
            appendResumeTimed(&capture, conn, plan.time_tag.bytes(), plan.line);
    }
    if (nick_line) |line| {
        if (resumeRecipientsContain(nick_recipients, id)) capture.append(line);
    }

    var preview = conn.*;
    preview.session = desired_session;
    preview.reply_capture = &capture;
    for (desired) |member| {
        for (join_plans) |plan| {
            if (!std.ascii.eqlIgnoreCase(plan.channel, member.channel)) continue;
            if (resumeRecipientsContain(plan.recipients, id)) {
                appendResumeTimed(
                    &capture,
                    conn,
                    plan.time_tag.bytes(),
                    if (desired_session.hasCap(.extended_join)) plan.extended else plan.plain,
                );
                self.sendTopicReply(&preview, member.channel) catch return null;
            }
            break;
        }
        if (!desired_session.hasCap(.no_implicit_names)) {
            self.sendNamesWithProjection(&preview, member.channel, .{
                .exact_world_ids = exact_world_ids,
                .nick = desired_session.displayName(),
                .user = desired_session.username(),
                .modes = member.modes,
                .is_override_oper = desired_session.hasPriv(.oper_override),
            }) catch return null;
        }
    }
    if (capture.overflowed) return null;

    const output = storage[0..capture.len];
    const raw_bound = resumeBootstrapRawBound(conn, output) orelse return null;
    reserveRawAppendToConn(conn, raw_bound) catch return null;
    retained = true;
    return .{ .storage = storage, .len = capture.len, .introductions = introductions };
}

/// Restore one decoded migration image and bind its reusable token as a
/// single failure-atomic operation. Every fallible allocation and every
/// recipient/message snapshot precedes the World and SessionStore tickets;
/// after the token ticket commits, the remaining state changes cannot fail.
pub fn migrationSnapshotMatchesIdentity(
    account: []const u8,
    snap: *const migration_relay.Snapshot,
) bool {
    if (snap.account.len != 0 and !std.ascii.eqlIgnoreCase(snap.account, account)) return false;
    return snap.nick.len != 0 and !std.mem.eql(u8, snap.nick, "*") and isValidNick(snap.nick);
}

pub fn migrationRestoreAuthorityReady(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
) bool {
    if (conn.session_mesh_announce_pending and self.deferredSessionMeshAuthorityReady(id, conn))
        self.flushDeferredSessionMeshAnnouncements(id, conn);
    return !conn.session_mesh_announce_pending;
}

pub fn migrationRestorePreflight(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    account: []const u8,
    snap: *const migration_relay.Snapshot,
) bool {
    return migrationSnapshotMatchesIdentity(account, snap) and
        migrationRestoreAuthorityReady(self, id, conn);
}

pub fn restoreAndBindMigrationSnapshot(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    account: []const u8,
    session_token: sessions_mod.Token,
    bind_kind: sessions_mod.TokenBindKind,
    snap: *const migration_relay.Snapshot,
) bool {
    if (self.session_group_restart_required or self.session_replica_store.groupRevokeForToken(session_token) != null) return false;
    // The authenticated account and mesh-token HMAC are the authorization
    // boundary. A signed peer snapshot may restore only that same account;
    // never let carried snapshot data switch the live connection's identity.
    if (!migrationRestorePreflight(self, id, conn, account, snap)) return false;

    const cid = monitorIdFromClient(id);
    var token_ticket = self.sessions.prepareTokenBind(account, cid, session_token, bind_kind) orelse return false;
    defer token_ticket.deinit();
    return restoreAndBindMigrationSnapshotWithTicket(
        self,
        id,
        conn,
        account,
        session_token,
        snap,
        &token_ticket,
        null,
    );
}

pub const RestoreAttachmentTransfer = union(enum) {
    legacy: struct {
        old_client: sessions_mod.ClientId,
        new_client: sessions_mod.ClientId,
    },
    prepared_exact: *PreparedResumeAttachmentTransfer,
};

/// Complete a restore with either an ordinary token-bind ticket or the
/// non-destructive bootstrap ticket used by tokenless SASL EXTERNAL. The
/// caller owns the prepared ticket and must defer its deinit.
pub fn restoreAndBindMigrationSnapshotWithTicket(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    account: []const u8,
    session_token: sessions_mod.Token,
    snap: *const migration_relay.Snapshot,
    token_ticket: anytype,
    attachment_transfer: ?RestoreAttachmentTransfer,
) bool {
    if (self.session_group_restart_required or self.session_replica_store.groupRevokeForToken(session_token) != null) return false;

    // Lock order is the completion-wide World write lock (already held by
    // the reactor), then SessionStore exclusive, then World's internal RCU
    // writer stages. The retained bind ticket freezes every folded-account
    // row through World/profile/output planning and both no-fail commits.
    // No SessionStore API may be called again before token_ticket.finish().
    const wid = worldIdFromClient(id);
    const cid = monitorIdFromClient(id);
    const session_rows = token_ticket.accountRows();

    // Decide exact-token attachment semantics before any live identity,
    // World, Store, output, or sidecar mutation. The claimant's current row
    // may belong to another reusable group. Moving its World nick while a
    // sibling still sustains that group would orphan the old identity, so
    // require a fresh connection for that cross-group attach.
    var claimant_token: ?sessions_mod.Token = null;
    var displaced_handle: ?sessions_mod.ResumeHandle = null;
    for (session_rows) |row| {
        if (row.client == cid) {
            claimant_token = row.token;
            displaced_handle = .{ .token = row.token, .portable = row.portable_resume };
        }
    }
    const requires_v2_authority = token_ticket.resultPortable();
    if (claimant_token) |current_token| {
        if (!tokenIsNull(current_token) and
            !std.crypto.timing_safe.eql(sessions_mod.Token, current_token, session_token))
        {
            for (session_rows) |row| {
                if (row.client == cid or !row.attached) continue;
                if (std.crypto.timing_safe.eql(sessions_mod.Token, row.token, current_token)) return false;
            }
        }
    }

    // Public IRC lifecycle follows rendered nick occupancy, not token
    // authority. Any OTHER attached row that will keep rendering old_nick
    // suppresses a public PART, even if it belongs to another token; a target
    // sibling rendering a different nick must not suppress old identity exit.
    var surviving_old_identity_ids: std.ArrayList(world_model.ClientId) = .empty;
    defer surviving_old_identity_ids.deinit(self.allocator);
    for (session_rows) |row| {
        if (!row.attached or row.client == cid) continue;
        const old_id = clientIdFromMonitor(row.client);
        const old_conn = self.connFor(old_id) orelse continue;
        const old_account = old_conn.session.account() orelse continue;
        if (!std.ascii.eqlIgnoreCase(old_account, account) or
            !std.ascii.eqlIgnoreCase(old_conn.session.displayName(), conn.session.displayName())) continue;
        const old_wid = worldIdFromClient(old_id);
        if (!worldIdInResumeSet(surviving_old_identity_ids.items, old_wid))
            surviving_old_identity_ids.append(self.allocator, old_wid) catch return false;
    }
    var surviving_target_identity_ids: std.ArrayList(world_model.ClientId) = .empty;
    defer surviving_target_identity_ids.deinit(self.allocator);
    for (session_rows) |row| {
        if (!row.attached or row.client == cid) continue;
        const target_id = clientIdFromMonitor(row.client);
        const target_conn = self.connFor(target_id) orelse continue;
        const target_account = target_conn.session.account() orelse continue;
        if (!std.ascii.eqlIgnoreCase(target_account, account) or
            !std.ascii.eqlIgnoreCase(target_conn.session.displayName(), snap.nick)) continue;
        const target_wid = worldIdFromClient(target_id);
        if (!worldIdInResumeSet(surviving_target_identity_ids.items, target_wid))
            surviving_target_identity_ids.append(self.allocator, target_wid) catch return false;
    }
    if (!std.ascii.eqlIgnoreCase(conn.session.displayName(), snap.nick) and
        surviving_old_identity_ids.items.len != 0)
    {
        if (self.world.findNick(conn.session.displayName())) |old_owner|
            if (old_owner.eql(wid)) return false;
    }

    var exact_world_ids: std.ArrayList(world_model.ClientId) = .empty;
    defer exact_world_ids.deinit(self.allocator);
    for (session_rows) |row| {
        // A prepared bootstrap ticket includes the claimant's staged row.
        // Its account is installed by this transaction after validating the other siblings.
        if (row.client == cid or !row.attached or !std.crypto.timing_safe.eql(sessions_mod.Token, row.token, session_token)) continue;
        const sibling_id = clientIdFromMonitor(row.client);
        const sibling = self.connFor(sibling_id) orelse return false;
        if (sibling.closing or sibling.s2s != null or sibling.s2s_secured != null) return false;
        const sibling_account = sibling.session.account() orelse return false;
        if (!std.ascii.eqlIgnoreCase(sibling_account, account)) return false;
        const sibling_wid = worldIdFromClient(sibling_id);
        if (!worldIdInResumeSet(exact_world_ids.items, sibling_wid))
            exact_world_ids.append(self.allocator, sibling_wid) catch return false;
    }
    if (!worldIdInResumeSet(exact_world_ids.items, wid))
        exact_world_ids.append(self.allocator, wid) catch return false;

    const disposition: world_model.World.SessionNickDisposition = if (self.world.findNick(snap.nick)) |owner|
        if (worldIdInResumeSet(exact_world_ids.items, owner))
            .{ .claim_exact = owner }
        else blk: {
            const owner_conn = self.connFor(clientIdFromWorld(owner)) orelse return false;
            if (owner_conn.closing or owner_conn.s2s != null or owner_conn.s2s_secured != null) return false;
            const owner_account = owner_conn.session.account() orelse return false;
            if (!std.ascii.eqlIgnoreCase(owner_account, account)) return false;
            break :blk .{ .preserve_foreign = owner };
        }
    else
        .{ .claim_exact = wid };
    const target_owner_is_other = switch (disposition) {
        .claim_exact => |owner| !owner.eql(wid),
        .preserve_foreign => |owner| !owner.eql(wid),
    };
    const exclusive_rename = !std.ascii.eqlIgnoreCase(conn.session.displayName(), snap.nick) and
        surviving_old_identity_ids.items.len == 0 and !target_owner_is_other;
    const nonexclusive_rename = !std.ascii.eqlIgnoreCase(conn.session.displayName(), snap.nick) and
        !exclusive_rename;

    // Preview the SAME merged retry journal the retained ticket's no-fail
    // commit will publish. A detached snapshot may lag an accepted
    // PART/JOIN/MODE intent; overlaying here prevents RESUME from visibly
    // replaying stale membership for even one event-loop turn.
    var projection_buf: [sessions_mod.local_channel_projection_capacity]sessions_mod.LocalChannelProjection = undefined;
    const pending_projections = token_ticket.mergedLocalChannelProjectionsInto(&projection_buf);

    const desired_members = self.allocator.alloc(
        world_model.MemberRestore,
        snap.channels.len + pending_projections.len,
    ) catch return false;
    defer self.allocator.free(desired_members);
    var desired_member_len: usize = snap.channels.len;
    for (snap.channels, 0..) |channel, i| {
        desired_members[i] = .{
            .channel = channel,
            .modes = .{ .bits = if (i < snap.channel_modes.len) snap.channel_modes[i] else 0 },
        };
    }
    for (pending_projections) |*projection| {
        var found: ?usize = null;
        for (desired_members[0..desired_member_len], 0..) |member, i| {
            if (std.ascii.eqlIgnoreCase(member.channel, projection.channel())) {
                found = i;
                break;
            }
        }
        if (projection.present) {
            if (found) |index| {
                desired_members[index].modes.bits = projection.member_mode_bits;
            } else {
                desired_members[desired_member_len] = .{
                    .channel = projection.channel(),
                    .modes = .{ .bits = projection.member_mode_bits },
                };
                desired_member_len += 1;
            }
        } else if (found) |index| {
            var cursor = index;
            while (cursor + 1 < desired_member_len) : (cursor += 1)
                desired_members[cursor] = desired_members[cursor + 1];
            desired_member_len -= 1;
        }
    }
    const desired = desired_members[0..desired_member_len];

    // Profile preparation runs on a value copy. restore() deliberately does
    // not touch negotiated capabilities, transport callbacks, or the SASL
    // nonce, but the latter is self-referential and must be repointed after
    // assigning the value into ConnState.
    var nonce_buf: [32]u8 = undefined;
    const nonce_len = @min(conn.session.sasl_server_nonce.len, nonce_buf.len);
    @memcpy(nonce_buf[0..nonce_len], conn.session.sasl_server_nonce[0..nonce_len]);
    var desired_session = conn.session;
    const configured_binding = self.operBindingIfFactorAllows(account, conn.session.auth_factor);
    const profile = prepareMigratedSessionProfile(
        &desired_session,
        account,
        snap,
        conn.is_tls,
        configured_binding,
        self.grantNowU64(),
    );

    var old_nick_buf: [64]u8 = undefined;
    const old_nick_src = conn.session.displayName();
    const old_nick_len = @min(old_nick_src.len, old_nick_buf.len);
    @memcpy(old_nick_buf[0..old_nick_len], old_nick_src[0..old_nick_len]);
    const old_nick = old_nick_buf[0..old_nick_len];
    var old_user_buf: [64]u8 = undefined;
    const old_user_src = conn.session.username();
    const old_user_len = @min(old_user_src.len, old_user_buf.len);
    @memcpy(old_user_buf[0..old_user_len], old_user_src[0..old_user_len]);
    const old_user = old_user_buf[0..old_user_len];
    const old_mesh_identity = DeferredSessionMeshIdentity.init(conn);

    var old_prefix_buf: ClientPrefixBuffer = undefined;
    const old_prefix = clientPrefix(conn, &old_prefix_buf);
    const announce_nick = snap.nick.len != 0 and
        !std.mem.eql(u8, snap.nick, "*") and
        old_nick.len != 0 and
        !std.mem.eql(u8, old_nick, "*") and
        !std.ascii.eqlIgnoreCase(old_nick, snap.nick);
    var part_plans: std.ArrayListUnmanaged(ResumePartPlan) = .empty;
    defer {
        for (part_plans.items) |*plan| plan.deinit(self.allocator);
        part_plans.deinit(self.allocator);
    }
    var join_plans: std.ArrayListUnmanaged(ResumeJoinPlan) = .empty;
    defer {
        for (join_plans.items) |*plan| plan.deinit(self.allocator);
        join_plans.deinit(self.allocator);
    }

    const old_channel_count = self.world.channelCountOf(wid);
    const old_channels = self.allocator.alloc([]const u8, old_channel_count) catch return false;
    defer self.allocator.free(old_channels);
    const old_channel_len = self.world.channelsOf(wid, old_channels);
    for (old_channels[0..old_channel_len]) |channel| {
        var old_identity_survives = false;
        for (surviving_old_identity_ids.items) |old_wid| {
            if (self.world.isMember(channel, old_wid)) {
                old_identity_survives = true;
                break;
            }
        }
        if (memberRestoreContainsChannel(desired, channel) and
            (!nonexclusive_rename or old_identity_survives)) continue;
        var plan = prepareResumePartPlan(
            self,
            id,
            channel,
            old_prefix,
            surviving_old_identity_ids.items,
        ) catch return false;
        part_plans.append(self.allocator, plan) catch {
            plan.deinit(self.allocator);
            return false;
        };
    }

    var nick_line: ?[]u8 = null;
    defer if (nick_line) |line| self.allocator.free(line);
    var nick_recipients: std.ArrayList(client_model.ClientId) = .empty;
    defer nick_recipients.deinit(self.allocator);
    if (announce_nick and old_prefix.len != 0) {
        var nick_buf: [default_reply_bytes]u8 = undefined;
        const rendered = formatMessage(&nick_buf, old_prefix, "NICK", &.{}, snap.nick) catch return false;
        nick_line = self.allocator.dupe(u8, rendered) catch return false;
        appendUniqueResumeRecipient(self, &nick_recipients, id) catch return false;
        if (!nonexclusive_rename) {
            for (old_channels[0..old_channel_len]) |channel| {
                if (!memberRestoreContainsChannel(desired, channel)) continue;
                var members = self.world.memberIterator(channel) orelse continue;
                while (members.next()) |member|
                    appendUniqueResumeRecipient(self, &nick_recipients, clientIdFromWorld(member.*)) catch return false;
            }
        }
    }

    var desired_prefix_buf: ClientPrefixBuffer = undefined;
    const desired_prefix = clientPrefixParts(desired_session.displayName(), desired_session.username(), if (desired_session.host().len == 0) default_host else desired_session.host(), &desired_prefix_buf);
    // Password attach has already verified a live canonical sibling.
    // Its existing remote roster entry counts as the same room member.
    const joining_live_account = conn.session.account() == null and conn.session.auth_factor == .password;
    const remote_account_visible = if (joining_live_account)
        if (self.findRemoteWhois(snap.nick)) |remote|
            std.mem.eql(u8, remote.account, account)
        else
            false
    else
        false;
    const remote_operator_visible = remote_account_visible and self.remoteHasOverridePrefix(account);
    const prior_room = self.allocator.alloc(struct { claimant_member: bool, oper_visible: bool }, desired.len) catch return false;
    defer self.allocator.free(prior_room);
    for (desired, 0..) |member, i| {
        const chan = member.channel;
        const remote_member = remote_account_visible and self.remoteMemberOfChannel(chan, snap.nick);
        var target_identity_was_member = remote_member;
        var oper_visible = remote_member and remote_operator_visible;
        for (surviving_target_identity_ids.items) |target_wid| {
            if (!self.world.isMember(chan, target_wid)) continue;
            target_identity_was_member = true;
            if (!joining_live_account) break;
            if (self.connFor(clientIdFromWorld(target_wid))) |sibling| {
                oper_visible = oper_visible or sibling.session.hasPriv(.oper_override);
            }
        }
        prior_room[i] = .{ .claimant_member = self.world.isMember(chan, wid), .oper_visible = oper_visible };
        if (prior_room[i].claimant_member and
            (!nonexclusive_rename or target_identity_was_member)) continue;
        var plan = prepareResumeJoinPlan(
            self,
            id,
            chan,
            desired_prefix,
            account,
            desired_session.realname(),
            member.modes,
            target_identity_was_member,
        ) catch return false;
        join_plans.append(self.allocator, plan) catch {
            plan.deinit(self.allocator);
            return false;
        };
    }

    var deferred_parts: []DeferredSessionMeshPart = &.{};
    var deferred_parts_transferred = false;
    defer if (!deferred_parts_transferred and deferred_parts.len != 0) self.allocator.free(deferred_parts);
    var logical_part_count: usize = 0;
    for (part_plans.items) |plan| {
        logical_part_count += @intFromBool(plan.logical_part);
    }
    if (logical_part_count != 0) {
        deferred_parts = self.allocator.alloc(DeferredSessionMeshPart, logical_part_count) catch return false;
        var next_part: usize = 0;
        for (part_plans.items) |plan| {
            if (!plan.logical_part) continue;
            deferred_parts[next_part] = DeferredSessionMeshPart.init(plan.channel) catch return false;
            next_part += 1;
        }
    }
    const monitor_display_changes = old_nick.len != 0 and snap.nick.len != 0 and
        !std.mem.eql(u8, old_nick, snap.nick);
    const monitor_case_only = monitor_display_changes and
        std.ascii.eqlIgnoreCase(old_nick, snap.nick);
    const new_was_announced_online = target_owner_is_other or
        surviving_target_identity_ids.items.len != 0;
    var monitor_plan: ?PreparedMonitorTransition = null;
    defer if (monitor_plan) |*plan| plan.deinit(self.allocator);
    if (monitor_display_changes) {
        // Prepare every fallible MONITOR operation while the session and
        // World tickets are still abortable. The later observable apply is
        // allocation-free even for an unbounded watcher set.
        if (monitor_case_only) {
            self.monitor.reserveOnlineTransition(
                old_nick,
                snap.nick,
                true,
                new_was_announced_online,
            ) catch return false;
        } else {
            monitor_plan = self.prepareMonitorOccupancyTransition(
                old_nick,
                snap.nick,
                new_was_announced_online,
            ) catch return false;
        }
    }
    var claimant_output = prepareResumeClaimantOutput(
        self,
        id,
        conn,
        desired_session,
        exact_world_ids.items,
        desired,
        part_plans.items,
        nick_line,
        nick_recipients.items,
        join_plans.items,
    ) orelse return false;
    defer claimant_output.deinit(self.allocator);
    // The token ticket above retains SessionStore's exclusive lock across
    // this World preparation, guaranteeing the previewed journal overlay is
    // exactly what the following no-fail cross-component commit installs.
    var world_ticket = self.world.prepareSessionRestore(
        snap.nick,
        wid,
        exact_world_ids.items,
        disposition,
        desired,
    ) catch return false;
    defer world_ticket.abort();
    // Attachment delivery ownership moves only after every fallible World,
    // profile, and output plan has succeeded. The spool transfer performs
    // conflict preflight before its allocation-free commit; after it
    // succeeds, both retained tickets have no-fail commits remaining.
    if (attachment_transfer) |transfer| switch (transfer) {
        .legacy => |legacy| self.transferAttachmentDeliveries(
            legacy.old_client,
            legacy.new_client,
        ) catch return false,
        .prepared_exact => {},
    };
    var bootstrap_eviction: ?sessions_mod.EvictedSession = null;
    if (@TypeOf(token_ticket.*) == sessions_mod.PreparedTokenBind) {
        if (!token_ticket.commit()) {
            token_ticket.abort();
            return false;
        }
    } else if (@TypeOf(token_ticket.*) == sessions_mod.PreparedAttachmentRebind) {
        if (!token_ticket.commit()) {
            token_ticket.abort();
            return false;
        }
    } else if (@TypeOf(token_ticket.*) == sessions_mod.PreparedBootstrapTokenAttach) {
        const outcome = token_ticket.commit();
        bootstrap_eviction = outcome.evicted;
    } else {
        @compileError("unsupported session restore ticket type");
    }
    world_ticket.commit();
    if (attachment_transfer) |transfer| switch (transfer) {
        .legacy => {},
        .prepared_exact => |prepared| {
            prepared.commit();
            // Do not carry ADS1 into token_ticket.finish() or any later
            // SessionStore helper: teardown takes these locks in the
            // opposite temporal phase under the documented global order.
            prepared.release();
        },
    };
    const retained_host_intent = retainedHostPresentation(conn, &desired_session);
    conn.session = desired_session;
    conn.host_presentation = retained_host_intent;
    if (!conn.session_mesh_announce_pending) {
        conn.session_mesh_announce_pending = true;
        conn.session_mesh_announce_token_bound = true;
        conn.session_mesh_announce_requires_authority = requires_v2_authority;
        conn.session_mesh_announce_token = session_token;
        conn.session_mesh_announce_old_retracted = false;
        conn.session_mesh_announce_nick_change = announce_nick and exclusive_rename;
        conn.session_mesh_announce_old_nick_len = if (announce_nick or deferred_parts.len != 0) @intCast(old_nick.len) else 0;
        if (announce_nick or deferred_parts.len != 0)
            @memcpy(conn.session_mesh_announce_old_nick[0..old_nick.len], old_nick);
        conn.session_mesh_announce_old_identity = old_mesh_identity;
        conn.session_mesh_announce_parts = deferred_parts;
        deferred_parts_transferred = true;
    }
    conn.nick_claimed_at_ms = 0;
    token_ticket.finish();

    // Only retire displaced token authority after SessionStore, World, and
    // the physical attachment delivery mapping are all committed.
    if (bootstrap_eviction) |evicted| {
        lockSpin(&self.attachment_delivery_mu);
        self.discardReusableAttachmentDeliveriesLocked(evicted.client);
        self.attachment_delivery_mu.unlock();
        self.finalizeRemovedSessionAuthority(evicted.resumeHandle());
    }

    // Restore runtime callbacks/policy only after the transaction is visible,
    // then repair the nonce's self pointer to ConnState's inline backing.
    self.injectSessionState(conn);
    conn.session.setSaslServerNonce(nonce_buf[0..nonce_len]);
    if (displaced_handle) |old_handle| {
        if (!std.crypto.timing_safe.eql(sessions_mod.Token, old_handle.token, session_token))
            self.finalizeRemovedSessionAuthority(old_handle);
    }

    // Capacity and overflow storage for this exact transport representation
    // were reserved before either ticket committed. Emit the complete
    // claimant-local PART/NICK/JOIN/topic/NAMES stream as one prepared
    // plaintext batch; an unexpected transport-crypto failure poisons the
    // connection, so it can never observe a successful resume after a
    // partial roster.
    if (claimant_output.len != 0) {
        appendToConn(conn, claimant_output.bytes()) catch {
            self.poisonOwnedDelivery(conn);
            return true;
        };
        claimant_output.introductions.commit();
        self.armSendIfNeeded(conn) catch {
            self.poisonOwnedDelivery(conn);
            return true;
        };
    }

    // Observable ordering mirrors a real client transition: leave obsolete
    // channels under the old prefix, rename while common peers still see the
    // identity, then enter/bootstrap target-only channels under the new one.
    for (part_plans.items) |plan| {
        for (plan.recipients) |recipient| {
            if (recipient.eql(id)) continue;
            self.deliverTimed(recipient, plan.time_tag.bytes(), plan.line) catch {};
        }
        if (!plan.logical_part) continue;
        self.recordHistoryEventSender(plan.channel, old_prefix, "PART", plan.channel);
        self.publishMemberEvent("PART", plan.channel, old_nick, null) catch {};
        self.notifyObservers(.part, .{
            .nick = old_nick,
            .user = old_user,
            .host = old_mesh_identity.real_host[0..old_mesh_identity.real_host_len],
            .account = account,
            .detail = plan.channel,
        });
        if (!self.world.channelExists(plan.channel)) self.publishChannelEvent("DESTROY", plan.channel) catch {};
    }
    if (nick_line) |line| {
        for (nick_recipients.items) |recipient| {
            if (recipient.eql(id)) continue;
            self.deliver(recipient, line) catch {};
        }
        var nick_body_buf: [64]u8 = undefined;
        const nick_body = std.fmt.bufPrint(&nick_body_buf, ":{s}", .{snap.nick}) catch snap.nick;
        if (exclusive_rename) {
            for (desired, 0..) |member, i|
                if (prior_room[i].claimant_member) self.recordHistoryEventSender(member.channel, old_prefix, "NICK", nick_body);
        }
    }
    if (monitor_case_only) {
        const display = if (self.world.findNick(snap.nick)) |owner|
            self.world.nickOf(owner) orelse snap.nick
        else
            snap.nick;
        self.monitor.transitionOnlineSilent(old_nick, display, true) catch {};
    } else if (monitor_display_changes) {
        self.applyPreparedMonitorOccupancyTransition(
            &monitor_plan.?,
            old_nick,
            snap.nick,
            surviving_old_identity_ids.items.len != 0,
            new_was_announced_online,
        ) catch {};
    }
    for (join_plans.items) |plan| {
        for (plan.recipients) |recipient| {
            if (recipient.eql(id)) continue;
            const recipient_conn = self.connFor(recipient) orelse continue;
            self.deliverTimed(
                recipient,
                plan.time_tag.bytes(),
                if (recipient_conn.session.hasCap(.extended_join)) plan.extended else plan.plain,
            ) catch {};
        }
        if (plan.logical_join) {
            self.recordHistoryEventSender(plan.channel, desired_prefix, "JOIN", plan.channel);
            self.publishMemberEvent("JOIN", plan.channel, conn.session.displayName(), null) catch {};
            self.notifyObservers(.join, observeSubject(conn, plan.channel));
        }
    }
    // Mirror broadcastJoin for every restored channel: resume often skips a
    // logical JOIN (claimant already in world, or a live sibling holds the
    // membership image), but existing peers still need the derived `*` prefix.
    if (conn.session.hasPriv(.oper_override)) {
        const resume_nick = conn.session.displayName();
        for (desired, prior_room) |member, prior| {
            if (!prior.oper_visible) self.emitOperPrefixMode(member.channel, resume_nick, true);
        }
    }
    if (profile.override_activated) {
        self.auditOverrideUse(conn, "UMODE", conn.session.displayName(), "override restored via migration");
    }
    return true;
}
