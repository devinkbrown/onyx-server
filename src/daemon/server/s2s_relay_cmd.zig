// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! S2S Relay V2 admission, outbox retry scheduling, peer ack/confirm handling, and mesh digest sync
//! Extracted from `server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");

const ChannelSpeechResult = server_mod.LinuxServer.ChannelSpeechResult;
const ConnState = server_mod.ConnState;
const DeferredRelayV2 = server_mod.DeferredRelayV2;
const HistoryStore = server_mod.HistoryStore;
const MsgTags = server_mod.LinuxServer.MsgTags;
const PreparedAttachmentDeliveryBatch = server_mod.LinuxServer.PreparedAttachmentDeliveryBatch;
const PreparedRelaySlowmodeSend = server_mod.LinuxServer.PreparedRelaySlowmodeSend;
const Reactor = server_mod.Reactor;
const RelayV2DeferredReason = server_mod.RelayV2DeferredReason;
const RelayV2ExactTarget = server_mod.LinuxServer.RelayV2ExactTarget;
const RelayV2GuestSenderProof = server_mod.LinuxServer.RelayV2GuestSenderProof;
const RelayV2History = server_mod.LinuxServer.RelayV2History;
const RelayV2RetryWork = server_mod.RelayV2RetryWork;
const TaggedDeliveryMode = server_mod.LinuxServer.TaggedDeliveryMode;
const account_identity = server_mod.account_identity;
const activity = server_mod.activity;
const addMeshDigestContentRow = server_mod.LinuxServer.addMeshDigestContentRow;
const backoff = server_mod.backoff;
const builtin = server_mod.builtin;
const channelChatterOf = server_mod.LinuxServer.channelChatterOf;
const clientIdFromWorld = server_mod.clientIdFromWorld;
const clientOnlyTags = server_mod.clientOnlyTags;
const clientTagsForSession = server_mod.clientTagsForSession;
const client_model = server_mod.client_model;
const color_strip = server_mod.color_strip;
const default_reply_bytes = server_mod.default_reply_bytes;
const dmHistoryKey = server_mod.LinuxServer.dmHistoryKey;
const e2ee_policy = server_mod.e2ee_policy;
const guest_presence_route = server_mod.guest_presence_route;
const init = server_mod.LinuxServer.init;
const irc_line = server_mod.irc_line;
const ircx_prop_store = server_mod.ircx_prop_store;
const isReadMarkerPropKey = server_mod.LinuxServer.isReadMarkerPropKey;
const key_transparency = server_mod.key_transparency;
const lockSpin = server_mod.lockSpin;
const platform = server_mod.platform;
const membershipIdentityOf = server_mod.LinuxServer.membershipIdentityOf;
const meshDigestLink = server_mod.LinuxServer.meshDigestLink;
const meshDigestPropKey = server_mod.LinuxServer.meshDigestPropKey;
const meshDigestEntityPropKey = server_mod.LinuxServer.meshDigestEntityPropKey;
const meshDigestReadMarkerKey = server_mod.LinuxServer.meshDigestReadMarkerKey;
const meshDigestOperKey = server_mod.LinuxServer.meshDigestOperKey;
const meshDigestAccessKey = server_mod.LinuxServer.meshDigestAccessKey;
const mesh_backpressure = server_mod.mesh_backpressure;
const mesh_clock_mod = server_mod.mesh_clock_mod;
const mesh_digest_sync = server_mod.mesh_digest_sync;
const message_relay = server_mod.message_relay;
const message_relay_v2 = server_mod.message_relay_v2;
const migration_relay = server_mod.migration_relay;
const monitorIdFromClient = server_mod.monitorIdFromClient;
const msgid_mod = server_mod.msgid_mod;
const node_identity = server_mod.node_identity;
const protocol_inventory = server_mod.protocol_inventory;
const relayOriginAttestsExternalMembership = server_mod.LinuxServer.relayOriginAttestsExternalMembership;
const relaySourceNickFromPrefix = server_mod.LinuxServer.relaySourceNickFromPrefix;
const relay_v2_deferred_capacity = server_mod.relay_v2_deferred_capacity;
const relay_v2_event_log = server_mod.relay_v2_event_log;
const relay_v2_initial_retry_ms = server_mod.relay_v2_initial_retry_ms;
const relay_v2_outbox = server_mod.relay_v2_outbox;
const relay_v2_replay_guard = server_mod.relay_v2_replay_guard;
const relay_v2_retry_byte_budget = server_mod.relay_v2_retry_byte_budget;
const relay_v2_retry_frame_budget = server_mod.relay_v2_retry_frame_budget;
const relay_v2_unknown_home_retry_limit = server_mod.relay_v2_unknown_home_retry_limit;
const relay_v2_unknown_home_retry_ttl_ms = server_mod.relay_v2_unknown_home_retry_ttl_ms;
const route_cost = server_mod.route_cost;
const s2s_link = server_mod.s2s_link;
const secured_s2s_link = server_mod.secured_s2s_link;
const serverTimeValue = server_mod.serverTimeValue;
const serverTimeValueAt = server_mod.serverTimeValueAt;
const session_migrate = server_mod.session_migrate;
const session_replica_account_max = server_mod.session_replica_account_max;
const session_replica_v2 = server_mod.session_replica_v2;
const sessions_mod = server_mod.sessions_mod;
const slotClientId = server_mod.LinuxServer.slotClientId;
const statusRankPrefix = server_mod.statusRankPrefix;
const stripFormattingPreserveNonEmpty = server_mod.stripFormattingPreserveNonEmpty;
const tagmsgHistoryEligible = server_mod.LinuxServer.tagmsgHistoryEligible;
const tokenIsNull = server_mod.LinuxServer.tokenIsNull;
const warden = server_mod.warden;
const whisper = server_mod.whisper;
const whoisLinkOperInfo = server_mod.LinuxServer.whoisLinkOperInfo;
const whoisLinkSupportsProfile = server_mod.LinuxServer.whoisLinkSupportsProfile;
const whois_profile = server_mod.whois_profile;
const world_model = server_mod.world_model;

pub const RelayV2AdmitOutcome = union(enum) {
    accepted: relay_v2_replay_guard.RelayId,
    duplicate: relay_v2_replay_guard.RelayId,
    rejected,
};

pub const RelayV2OutboxReservation = struct {
    peers: []const u64,
    /// Exact event-time custody set. Null preserves the configured full
    /// direct-neighbor set for scopes whose contract is network-wide.
    required_nodes: ?[]const u64 = null,
    receipt_peer: ?u64 = null,
    wire: []const u8,
    unbound_excluded_peer: u64 = relay_v2_outbox.local_origin_exclusion,
};

/// Reserve MESSAGE_V2 replay authority for one authenticated origin, optionally
/// enter the same accepted RelayId into Lotus, and publish both only at the
/// no-fail boundary. Callers must finish routing/policy checks before asking
/// for a history row: `.inserted` is the only outcome that authorizes live
/// delivery, SearchIndex projection, or exact-wire re-forwarding. A duplicate,
/// equivocation, malformed row, capacity failure, or OOM leaves the live
/// RVG2 authority unchanged; Lotus' ingestExactOnce contract likewise leaves
/// all non-insert outcomes byte-exact.
pub fn admitRelayV2Detailed(
    self: anytype,
    msg: message_relay_v2.RelayMessage,
    history: ?RelayV2History,
    outbox: ?RelayV2OutboxReservation,
    delivery: ?*PreparedAttachmentDeliveryBatch,
) std.mem.Allocator.Error!RelayV2AdmitOutcome {
    lockSpin(&self.relay_v2_replay_mu);
    defer self.relay_v2_replay_mu.unlock();
    var prepared_replay = try self.relay_v2_replay_guard.prepareMessage(self.allocator, msg);
    const replay_plan = switch (prepared_replay) {
        .ready => |*plan| plan,
        .checked => |admission| return switch (admission) {
            .duplicate => |id| .{ .duplicate = id },
            else => .rejected,
        },
    };
    defer replay_plan.deinit();
    const relay_id = replay_plan.relayId();

    var event_log_plan: ?relay_v2_event_log.PreparedAccepted = null;
    defer if (event_log_plan) |*plan| plan.deinit();
    if (outbox) |reservation| {
        const required_nodes = reservation.required_nodes orelse self.relay_v2_required_nodes;
        if (required_nodes.len < 2) return .rejected;
        // M07: RVG2 says this RelayId is new, so it would take a fresh RVL2
        // row. Shed before staging when its signed origin's share is spent.
        // A transit shed withholds the ACK; the sender keeps the exact wire
        // and re-presents it on its paced RTO, so nothing accepted is lost.
        if (!relayV2BackpressureAdmits(self, msg.origin_node, reservation, required_nodes.len)) return .rejected;
        const prepared = self.relay_v2_event_log.prepareAccepted(
            relay_id,
            reservation.wire,
            self.config.node_id,
            reservation.receipt_peer,
            required_nodes,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.CapacityExceeded => {
                if (msg.origin_node != self.config.node_id) self.relay_v2_gate.noteTransitCapacityWithheld();
                return .rejected;
            },
            else => return .rejected,
        };
        event_log_plan = switch (prepared) {
            .ready => |plan| plan,
            .conflict => return .rejected,
        };
        if (event_log_plan.?.outcome() != .inserted) return .rejected;
    }

    // Lotus admission is prepared (validated, exact-once checked, fully
    // allocated) here and made live in the allocation-free publish cut below,
    // without cloning the whole history store per relayed message. Nothing
    // mutates `self.history` between this prepare and that commit.
    var lotus_plan: ?HistoryStore.PreparedAppend = null;
    defer if (lotus_plan) |*plan| self.history.discardPrepared(plan);
    if (history) |row| {
        var msgid_buf: [msgid_mod.id_len]u8 = undefined;
        const stable_msgid = msgid_mod.fromStableId(relay_id, &msgid_buf);
        const prepared = self.history.prepareExactOnce(row.target, .{
            .msgid = stable_msgid,
            .sender = row.sender,
            .text = row.text,
            .timestamp = row.timestamp_ms,
            .command = row.command,
            .client_tags = row.client_tags,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .rejected,
        };
        switch (prepared) {
            .insert => |plan| lotus_plan = plan,
            .exact_duplicate, .equivocation => return .rejected,
        }
    }

    // Reserve every immediate-hop retransmission before either RVG2 or
    // Lotus becomes live. putBatch is itself failure-atomic, and no fallible
    // work follows this point.
    if (outbox) |reservation| {
        self.relay_v2_outbox.putBatchExcluding(
            reservation.peers,
            reservation.receipt_peer,
            relay_id,
            reservation.wire,
            self.meshWallMs() +| relay_v2_initial_retry_ms,
            reservation.unbound_excluded_peer,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .rejected,
        };
    }

    // Every fallible authority reservation is complete. Publish the exact
    // per-attachment rendered records in the same allocation-free cut as
    // Lotus and RVG2, before an inbound caller can emit ACK.
    if (delivery) |prepared_delivery| prepared_delivery.commit();

    if (lotus_plan) |*plan| {
        _ = self.history.commitPrepared(plan);
        lotus_plan = null;
    }

    replay_plan.commit();
    if (event_log_plan) |*plan| _ = plan.commit();
    if (comptime builtin.is_test) self.test_last_relay_v2_admitted = relay_id;
    if (history) |row| {
        var thread_msgid_buf: [msgid_mod.id_len]u8 = undefined;
        const thread_msgid = msgid_mod.fromStableId(relay_id, &thread_msgid_buf);
        self.noteThreadFromTags(thread_msgid, row.client_tags);
    }
    return .{ .accepted = relay_id };
}

/// M07 admission for one new RVL2 row of signed `origin_node`: this node's
/// own origin takes the local gate (hysteresis), any other origin the
/// stateless transit gate. Each origin may hold
/// at most `1/membership` of RVL2's rows and bytes here, so rows that each
/// await a different full node can never fill every node at once; the
/// whole-store totals stay a fail-closed backstop. An unusable quota (log
/// bounds too small for the membership) sheds. Caller holds
/// `relay_v2_replay_mu`.
///
/// The deferred queue is deliberately absent from `total` (its dimension
/// keeps the non-tripping default). Rows reach this gate only after
/// authority resolved, so they never enter that queue and gating them on
/// its occupancy cannot slow its inflow; and `retryDeferredRelayV2` drains
/// it only through this gate, so a full queue would shed every retry and
/// never drain. The queue keeps its own hard bound in `deferRelayV2` and
/// is exported as `onyx_relay_v2_deferred`.
pub fn relayV2BackpressureAdmits(
    self: anytype,
    origin_node: u64,
    reservation: RelayV2OutboxReservation,
    required_len: usize,
) bool {
    const log = &self.relay_v2_event_log;
    const origins = @max(self.relay_v2_required_nodes.len, required_len);
    const quota = mesh_backpressure.OriginQuota.forLog(log, origins) catch return false;
    var total = mesh_backpressure.logOccupancy(log);
    total.outbox_len = self.relay_v2_outbox.len();
    total.outbox_max = self.relay_v2_outbox.max_entries;
    const request: mesh_backpressure.Request = .{
        .quota = quota,
        .origin = mesh_backpressure.originUsage(log, origin_node),
        .total = total,
        .incoming_bytes = mesh_backpressure.rowFootprint(reservation.wire.len, required_len),
    };
    const decision = if (origin_node == self.config.node_id)
        self.relay_v2_gate.classifyLocal(request)
    else
        self.relay_v2_gate.classifyTransit(request);
    return decision == .admit;
}

pub fn probeRelayV2(
    self: anytype,
    msg: message_relay_v2.RelayMessage,
    via_peer: u64,
) std.mem.Allocator.Error!relay_v2_replay_guard.Probe {
    lockSpin(&self.relay_v2_replay_mu);
    defer self.relay_v2_replay_mu.unlock();
    const probe = try self.relay_v2_replay_guard.probeMessage(msg);
    return switch (probe) {
        .unseen => |id| if (self.relay_v2_event_log.contains(id) or
            self.relay_v2_outbox.containsReceipt(via_peer, id))
            .{ .duplicate = id }
        else
            probe,
        .retired => |id| if (self.relay_v2_event_log.contains(id) or
            self.relay_v2_outbox.containsReceipt(via_peer, id))
            .{ .duplicate = id }
        else
            probe,
        else => probe,
    };
}

/// An RVG2 duplicate can still be a new authenticated ingress edge in a
/// cycle, or a replay whose prior ACK was lost. Reserve that peer's durable
/// receipt and the RVL2 one-sweep exclusion transactionally before ACKing.
/// A row already retired from RVL2 is re-ACKable only when RVO2 still holds
/// this exact peer receipt.
pub fn retainRelayV2DuplicateIngress(
    self: anytype,
    relay_id: relay_v2_replay_guard.RelayId,
    wire: []const u8,
    via_peer: u64,
) std.mem.Allocator.Error!bool {
    if (!relayV2DirectNeighbor(self, via_peer)) return false;
    const peers = try collectRelayV2OutboxPeers(self, via_peer, false);
    defer self.allocator.free(peers);

    lockSpin(&self.relay_v2_replay_mu);
    defer self.relay_v2_replay_mu.unlock();
    if (!self.relay_v2_event_log.contains(relay_id))
        return self.relay_v2_outbox.containsReceipt(via_peer, relay_id);
    const retained = self.relay_v2_event_log.viewFor(relay_id) orelse return false;
    if (retained.required_nodes.len < 2) return false;
    const prepared = self.relay_v2_event_log.prepareAccepted(
        relay_id,
        wire,
        self.config.node_id,
        via_peer,
        retained.required_nodes,
    ) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => false,
    };
    var plan = switch (prepared) {
        .ready => |ready| ready,
        .conflict => return false,
    };
    defer plan.deinit();
    if (plan.outcome() != .exact_duplicate) return false;
    // An exact ingress replay cannot undo a durable neighbor ACK or widen
    // the event's original coverage set. Keep its receipt, but reserve
    // retries only for still-unconfirmed peers in the retained authority.
    var pending_len: usize = 0;
    for (peers) |peer| {
        if (std.mem.indexOfScalar(u64, retained.required_nodes, peer) == null or
            std.mem.indexOfScalar(u64, retained.confirmed_nodes, peer) != null) continue;
        peers[pending_len] = peer;
        pending_len += 1;
    }
    self.relay_v2_outbox.putBatchExcluding(
        peers[0..pending_len],
        via_peer,
        relay_id,
        wire,
        self.meshWallMs() +| relay_v2_initial_retry_ms,
        via_peer,
    ) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => false,
    };
    _ = plan.commit();
    return true;
}

pub fn admitRelayV2(
    self: anytype,
    msg: message_relay_v2.RelayMessage,
    history: ?RelayV2History,
) std.mem.Allocator.Error!?relay_v2_replay_guard.RelayId {
    return switch (try admitRelayV2Detailed(self, msg, history, null, null)) {
        .accepted => |id| id,
        .duplicate, .rejected => null,
    };
}

pub const AcceptedAuthoredRelayV2 = struct {
    relay_id: relay_v2_replay_guard.RelayId,
    wire: []u8,
    /// True when ADS1 reserved the reusable-session recipient batch in the
    /// same no-fail cut as RVG2/Lotus. False when spool pressure forced a
    /// soft-fail: callers must use ordinary/mesh_busy_local delivery, not
    /// prepared_batch (which only drains the empty spool and drops the line).
    has_attachment_batch: bool = true,

    pub fn deinit(self: *AcceptedAuthoredRelayV2, allocator: std.mem.Allocator) void {
        allocator.free(self.wire);
        self.* = undefined;
    }

    pub fn deliveryMode(self: AcceptedAuthoredRelayV2) TaggedDeliveryMode {
        return if (self.has_attachment_batch) .prepared_batch else .ordinary;
    }
};

pub const AuthoredRelayV2Delivery = struct {
    recipients: []const client_model.ClientId,
    line: []const u8,
    is_bot: bool = false,
};

pub fn collectRelayV2OutboxPeers(
    self: anytype,
    exclude_peer: ?u64,
    include_unbound_when_empty: bool,
) std.mem.Allocator.Error![]u64 {
    var peers: std.ArrayList(u64) = .empty;
    errdefer peers.deinit(self.allocator);
    _ = include_unbound_when_empty;
    for (self.relay_v2_required_nodes) |peer| {
        if (peer == self.config.node_id) continue;
        if (exclude_peer != null and peer == exclude_peer.?) continue;
        try peers.append(self.allocator, peer);
    }
    return peers.toOwnedSlice(self.allocator);
}

pub fn relayV2DirectNeighbor(self: anytype, node: u64) bool {
    if (node == 0 or node == self.config.node_id) return false;
    for (self.relay_v2_required_nodes) |required| {
        if (required == node) return true;
    }
    return false;
}

pub fn appendRelayV2RequiredNode(self: anytype, nodes: *std.ArrayList(u64), node: u64) !void {
    if (node == 0 or node == self.config.node_id) return;
    if (!relayV2DirectNeighbor(self, node)) return error.UnroutableCustodyPeer;
    for (nodes.items) |present| if (present == node) return;
    try nodes.append(self.allocator, node);
}

pub fn relayV2AttachmentLeaseIsCurrent(
    self: anytype,
    token: session_migrate.Token,
    origin: u64,
    lease: *const session_replica_v2.Store.AttachmentLeaseEntry,
    now_ms: i64,
) bool {
    if (lease.conflicted or now_ms > lease.expires_at_ms) return false;
    const offer = self.session_replica_store.getOrigin(token, origin) orelse return false;
    if (offer.quarantine_until_ms != null or now_ms > offer.expires_at_ms or
        lease.revision.compare(offer.revision) != .gt) return false;
    const signed_offer = session_replica_v2.decodeOffer(offer.wire) catch return false;
    return std.crypto.timing_safe.eql([32]u8, signed_offer.signer, lease.signer);
}

/// Build the signed direct_guest event's immediate custody path. Only the
/// exact target's authenticated presence hop and current attachment routes
/// for the sender's exact token become obligations; an unrelated neighbor
/// cannot pin this origin's ordered RVL2 stream when it lacks the guest xcap.
pub fn collectDirectGuestRequiredNodes(
    self: anytype,
    target: ?guest_presence_route.SubjectView,
    sender_token: ?session_migrate.Token,
    receipt_peer: ?u64,
) (std.mem.Allocator.Error || error{ UnroutableCustodyPeer, UnroutableGuestCustody, UnroutableSessionCustody })![]u64 {
    var nodes: std.ArrayList(u64) = .empty;
    errdefer nodes.deinit(self.allocator);
    try nodes.append(self.allocator, self.config.node_id);
    if (receipt_peer) |peer| try appendRelayV2RequiredNode(self, &nodes, peer);
    if (target) |guest| {
        if (!guest.local) {
            if (guest.next_hop == 0) return error.UnroutableGuestCustody;
            try appendRelayV2RequiredNode(self, &nodes, guest.next_hop);
        }
    }
    if (sender_token) |token| {
        if (self.session_replica_store.isQuarantined(token)) return error.UnroutableSessionCustody;
        const route_count = self.session_replica_store.routeCountForToken(token);
        const routes = try self.allocator.alloc(session_replica_v2.Store.Route, route_count);
        defer self.allocator.free(routes);
        const copied_routes = self.session_replica_store.routesInto(token, routes);
        if (copied_routes != route_count) return error.UnroutableSessionCustody;
        const now_wall: i64 = @intCast(@min(self.meshWallMs(), @as(u64, std.math.maxInt(i64))));
        var active_remote_origins: usize = 0;
        var leases = self.session_replica_store.attachment_leases.iterator();
        while (leases.next()) |slot| {
            const key = slot.key_ptr;
            if (!std.crypto.timing_safe.eql(session_migrate.Token, key.token, token) or
                key.origin_node == self.config.node_id or
                !relayV2AttachmentLeaseIsCurrent(self, token, key.origin_node, slot.value_ptr, now_wall)) continue;
            active_remote_origins += 1;
            var route_found = false;
            for (routes[0..copied_routes]) |route| {
                if (route.destination != key.origin_node or route.next_hop == 0) continue;
                try appendRelayV2RequiredNode(self, &nodes, route.next_hop);
                route_found = true;
            }
            if (!route_found) return error.UnroutableSessionCustody;
        }
        if (active_remote_origins == 0 and
            self.session_replica_store.hasAttachedOriginOtherThan(token, self.config.node_id, now_wall))
            return error.UnroutableSessionCustody;
    }
    std.mem.sort(u64, nodes.items, {}, std.sort.asc(u64));
    var unique_len: usize = 0;
    for (nodes.items) |node| {
        if (unique_len != 0 and nodes.items[unique_len - 1] == node) continue;
        nodes.items[unique_len] = node;
        unique_len += 1;
    }
    nodes.items.len = unique_len;
    if (nodes.items.len > relay_v2_event_log.default_max_confirmed_nodes_per_row)
        return error.UnroutableGuestCustody;
    return nodes.toOwnedSlice(self.allocator);
}

pub fn collectRelayV2OutboxPeersForRequired(
    self: anytype,
    required_nodes: []const u64,
    exclude_peer: ?u64,
) std.mem.Allocator.Error![]u64 {
    var peers: std.ArrayList(u64) = .empty;
    errdefer peers.deinit(self.allocator);
    for (required_nodes) |node| {
        if (node == self.config.node_id or (exclude_peer != null and node == exclude_peer.?)) continue;
        try peers.append(self.allocator, node);
    }
    return peers.toOwnedSlice(self.allocator);
}

/// Build and sign one immutable local MESSAGE_V2, finish every allocation
/// (including canonical encode) before authority publication, then enter it
/// through the same RVG2/Lotus transaction as inbound traffic.
pub fn admitAuthoredRelayV2(
    self: anytype,
    verb: message_relay_v2.Verb,
    target: []const u8,
    min_rank: u8,
    source_prefix: []const u8,
    account: []const u8,
    tags: []const u8,
    data_tag: []const u8,
    text: []const u8,
    scope_kind: message_relay_v2.ScopeKind,
    recipient: []const u8,
    sender_token: ?sessions_mod.Token,
    sender_member_modes: ?u8,
    recipient_token: ?sessions_mod.Token,
    hlc: u64,
    history: ?RelayV2History,
    delivery: ?AuthoredRelayV2Delivery,
) !?AcceptedAuthoredRelayV2 {
    return admitAuthoredRelayV2WithGuestRecipient(
        self,
        verb,
        target,
        min_rank,
        source_prefix,
        account,
        tags,
        data_tag,
        text,
        scope_kind,
        recipient,
        sender_token,
        sender_member_modes,
        recipient_token,
        null,
        hlc,
        history,
        delivery,
    );
}

/// Build a signed direct message for an already-resolved guest incarnation
/// or portable logical session. Guest recipients use the explicit negotiated
/// schema-3 scope, carrying the exact presence origin and incarnation rather
/// than overloading a portable-session route ID.
pub fn admitAuthoredRelayV2WithGuestRecipient(
    self: anytype,
    verb: message_relay_v2.Verb,
    target: []const u8,
    min_rank: u8,
    source_prefix: []const u8,
    account: []const u8,
    tags: []const u8,
    data_tag: []const u8,
    text: []const u8,
    scope_kind: message_relay_v2.ScopeKind,
    recipient: []const u8,
    sender_token: ?sessions_mod.Token,
    sender_member_modes: ?u8,
    recipient_token: ?sessions_mod.Token,
    guest_recipient: ?guest_presence_route.SubjectView,
    hlc: u64,
    history: ?RelayV2History,
    delivery: ?AuthoredRelayV2Delivery,
) !?AcceptedAuthoredRelayV2 {
    const identity = self.config.node_identity orelse return null;
    const sender_route = if (sender_token) |token|
        message_relay_v2.routeId(token) catch return null
    else
        null;
    if (guest_recipient != null and sender_route == null) return null;
    const recipient_route = if (recipient_token) |token|
        (message_relay_v2.routeId(token) catch return null)
    else
        null;
    const event_scope = if (guest_recipient != null) .direct_guest else scope_kind;
    const guest_origin = if (guest_recipient) |guest| guest.origin else null;
    const guest_id = if (guest_recipient) |guest| guest.guest else null;
    var pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
    var signature: [message_relay_v2.sig_len]u8 = undefined;
    var msg = message_relay_v2.RelayMessage{
        .wire_schema = if (guest_recipient != null) 3 else 2,
        .verb = verb,
        .target = target,
        .min_rank = min_rank,
        .source_prefix = source_prefix,
        .account = account,
        .tags = tags,
        .data_tag = data_tag,
        .text = text,
        .recipient = recipient,
        .scope_kind = event_scope,
        .sender_route_id = sender_route,
        .sender_member_modes = sender_member_modes,
        .recipient_route_id = recipient_route,
        .recipient_guest_origin = guest_origin,
        .recipient_guest_id = guest_id,
        .origin_node = self.config.node_id,
        .hlc = hlc,
    };
    try message_relay_v2.stampOrigin(
        self.allocator,
        &msg,
        &identity.sign_kp,
        &pubkey,
        &signature,
    );
    const wire = try message_relay_v2.encode(self.allocator, msg);
    errdefer self.allocator.free(wire);
    var prepared_delivery: ?PreparedAttachmentDeliveryBatch = null;
    defer if (prepared_delivery) |*prepared| prepared.deinit();
    if (delivery) |plan| {
        const predicted_relay_id = try message_relay_v2.relayId(self.allocator, msg);
        var msgid_buf: [msgid_mod.id_len]u8 = undefined;
        var time_buf: [40]u8 = undefined;
        const stable_msgid = msgid_mod.fromStableId(predicted_relay_id, &msgid_buf);
        // ADS1 spool pressure must not abort RVG2/Lotus/RVL2 admission.
        // When the attachment batch cannot be reserved, continue without it
        // so mesh durability still publishes and local delivery uses
        // mesh_busy_local SendQ (not a skip of durable admit).
        prepared_delivery = self.prepareAttachmentDeliveryBatch(
            plan.recipients,
            .{
                .time_value = serverTimeValueAt(
                    &time_buf,
                    mesh_clock_mod.MeshClock.physicalOf(hlc),
                ),
                .account = if (account.len != 0) account else null,
                .client_tags = if (tags.len != 0) tags else null,
                .msgid = stable_msgid,
                .is_bot = plan.is_bot,
            },
            plan.line,
        ) catch |err| switch (err) {
            error.OutOfMemory, error.CapacityExceeded => null,
            else => return err,
        };
    }
    var required_guest_nodes: []u64 = &.{};
    defer if (required_guest_nodes.len != 0) self.allocator.free(required_guest_nodes);
    var peers: []u64 = &.{};
    defer if (peers.len != 0) self.allocator.free(peers);
    const outbox_reservation: ?RelayV2OutboxReservation = if (guest_recipient) |guest| blk: {
        required_guest_nodes = try collectDirectGuestRequiredNodes(self, guest, sender_token, null);
        if (required_guest_nodes.len < 2) break :blk null;
        peers = try collectRelayV2OutboxPeersForRequired(self, required_guest_nodes, null);
        break :blk .{
            .peers = peers,
            .required_nodes = required_guest_nodes,
            .wire = wire,
            .unbound_excluded_peer = self.config.node_id,
        };
    } else blk: {
        peers = try collectRelayV2OutboxPeers(self, null, true);
        break :blk .{
            .peers = peers,
            .wire = wire,
            .unbound_excluded_peer = self.config.node_id,
        };
    };
    // Only a staged ADS1 batch counts. An empty prepare (no reusable
    // recipients) returns a non-null shell with prepared=null — that must
    // NOT force prepared_batch delivery (wake-only drain of an empty spool
    // would drop every recipient that later becomes reusable mid-fanout).
    const has_attachment_batch = if (prepared_delivery) |pd| pd.prepared != null else false;
    const relay_id = switch (try admitRelayV2Detailed(self, msg, history, outbox_reservation, if (prepared_delivery) |*prepared| prepared else null)) {
        .accepted => |id| id,
        .duplicate, .rejected => {
            self.allocator.free(wire);
            return null;
        },
    };
    if (prepared_delivery) |*prepared| prepared.release();
    return .{
        .relay_id = relay_id,
        .wire = wire,
        .has_attachment_batch = has_attachment_batch,
    };
}

/// Re-flood one already-admitted MESSAGE_V2 object without decode/re-encode
/// drift. Only secured, negotiated v2 links are eligible; inbound v2 is
/// never downgraded into legacy MESSAGE, whose mutable fields and bounded
/// seen set cannot preserve the same authority.
pub fn forwardAcceptedRelayV2(self: anytype, wire: []const u8) void {
    _ = wire;
    // All MESSAGE_V2 egress, including the just-accepted live case, flows
    // through RVL2's per-origin ordered scheduler. Direct forwarding here
    // could let e1..e65 overtake a retained e0 and make RVG2 retire e0 at the
    // receiver. Reactor 0 owns S2S links; foreign shards only wake it.
    if (server_mod.current_reactor == &self.reactors[0]) {
        retryRelayV2Outbox(self);
    } else if (self.reactors[0].wake) |*wake| {
        wake.wake();
    }
}

pub fn deferRelayV2(
    self: anytype,
    item: *s2s_link.InboundMessageV2,
    reason: RelayV2DeferredReason,
) bool {
    for (self.relay_v2_deferred[0..self.relay_v2_deferred_len]) |*pending| {
        if (std.mem.eql(u8, pending.inbound.wire, item.wire)) {
            if (reason == .unknown_home_authority) pending.reason = .unknown_home_authority;
            item.deinit(self.allocator);
            return true;
        }
    }
    if (self.relay_v2_deferred_len == relay_v2_deferred_capacity) return false;
    self.relay_v2_deferred[self.relay_v2_deferred_len] = .{
        .inbound = item.*,
        .reason = reason,
        .first_deferred_ms = self.meshWallMs(),
        .retries = 0,
    };
    self.relay_v2_deferred_len += 1;
    self.relay_v2_deferred_published.store(self.relay_v2_deferred_len, .monotonic);
    item.* = undefined;
    return true;
}

pub fn relayV2UnknownHomeRetryExpired(_: anytype, pending: *const DeferredRelayV2, now_ms: u64) bool {
    if (pending.reason != .unknown_home_authority) return false;
    if (pending.retries >= relay_v2_unknown_home_retry_limit) return true;
    return now_ms >= pending.first_deferred_ms and
        now_ms - pending.first_deferred_ms >= relay_v2_unknown_home_retry_ttl_ms;
}

pub const RelayV2DeliveryOutcome = union(enum) {
    accepted: relay_v2_replay_guard.RelayId,
    duplicate: relay_v2_replay_guard.RelayId,
    permanent,
    retry: RelayV2DeferredReason,
};

pub fn sendRelayV2AckToPeer(
    self: anytype,
    peer: u64,
    relay_id: relay_v2_replay_guard.RelayId,
) bool {
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items, 0..) |*slot, slot_index| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const link = slot.value.s2s_secured orelse continue;
            if (!link.established() or !link.supportsSecureRelayV2()) continue;
            if ((link.remoteNodeId() orelse continue) != peer) continue;
            const peer_id = slotClientId(reactor, slot_index, slot.gen);
            // A prior retry may already own complete ciphertext in the
            // shared secured buffer. Drain it first; encoding the same
            // receipt again on every due pass would grow unbounded while a
            // healthy peer's SendQ remains congested.
            if (!self.flushSecuredS2sOutboundTo(peer_id, link)) return false;
            link.sendMessageV2Ack(relay_id) catch return false;
            if (!self.flushSecuredS2sOutboundTo(peer_id, link)) return false;
            return true;
        }
    }
    return false;
}

/// ACK one accepted (or duplicate) ingress immediately. When the link
/// cannot take it yet (not active/negotiated, or congested), make the
/// durable receipt due now instead of after its initial backoff, so the
/// next outbox pass on link activity sends it. Under M07 pacing the
/// sender re-presents its head only after an RTO, so a first ACK that is
/// silently deferred by the receipt backoff would otherwise stall that
/// neighbor's per-origin head for the whole backoff.
pub fn ackRelayV2Ingress(self: anytype, peer: u64, relay_id: relay_v2_replay_guard.RelayId) void {
    if (sendRelayV2AckToPeer(self, peer, relay_id)) return;
    lockSpin(&self.relay_v2_replay_mu);
    defer self.relay_v2_replay_mu.unlock();
    for (self.relay_v2_outbox.mutableReceiptItems()) |*live| {
        if (live.peer != peer or !std.mem.eql(u8, &live.relay_id, &relay_id)) continue;
        live.retry_after_ms = 0;
        return;
    }
}

pub fn sendRelayV2AckConfirmToPeer(
    self: anytype,
    peer: u64,
    relay_id: relay_v2_replay_guard.RelayId,
) void {
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items, 0..) |*slot, slot_index| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const link = slot.value.s2s_secured orelse continue;
            if (!link.established() or !link.supportsRelayV2AckConfirm()) continue;
            if ((link.remoteNodeId() orelse continue) != peer) continue;
            const peer_id = slotClientId(reactor, slot_index, slot.gen);
            if (!self.flushSecuredS2sOutboundTo(peer_id, link)) return;
            link.sendMessageV2AckConfirm(relay_id) catch return;
            if (!self.flushSecuredS2sOutboundTo(peer_id, link)) return;
            return;
        }
    }
}

pub fn commitRelayV2NeighborAck(
    self: anytype,
    peer: u64,
    relay_id: relay_v2_replay_guard.RelayId,
) bool {
    if (!relayV2DirectNeighbor(self, peer)) return false;
    lockSpin(&self.relay_v2_replay_mu);
    defer self.relay_v2_replay_mu.unlock();
    if (!self.relay_v2_event_log.contains(relay_id)) {
        // A duplicate ACK after the last required confirmation retired RVL2
        // still needs another ACK_CONFIRM; the 128-bit ID came from the
        // authenticated neighbor and RVG2 remains the retired-ID authority.
        _ = self.relay_v2_outbox.acknowledge(peer, relay_id);
        if (self.relay_v2_pressure) |*pacing| pacing.noteAck(peer, relay_id);
        return true;
    }
    var plan = self.relay_v2_event_log.prepareAuthenticatedDurableAck(
        relay_id,
        peer,
    ) catch return false;
    defer plan.deinit();
    _ = self.relay_v2_outbox.acknowledge(peer, relay_id);
    _ = plan.commit();
    if (self.relay_v2_pressure) |*pacing| pacing.noteAck(peer, relay_id);
    return true;
}

pub fn commitRelayV2IngressAckConfirm(
    self: anytype,
    peer: u64,
    relay_id: relay_v2_replay_guard.RelayId,
) bool {
    if (!relayV2DirectNeighbor(self, peer)) return false;
    lockSpin(&self.relay_v2_replay_mu);
    defer self.relay_v2_replay_mu.unlock();
    // ACK_CONFIRM is meaningful only for a receipt we durably reserved when
    // accepting this exact neighbor's ingress. This blocks unsolicited
    // confirmations from manufacturing coverage.
    if (!self.relay_v2_outbox.containsReceipt(peer, relay_id)) return false;
    if (!self.relay_v2_event_log.contains(relay_id)) {
        _ = self.relay_v2_outbox.acknowledge(peer, relay_id);
        return self.relay_v2_outbox.confirmReceipt(peer, relay_id);
    }
    var plan = self.relay_v2_event_log.prepareAuthenticatedDurableAck(
        relay_id,
        peer,
    ) catch return false;
    defer plan.deinit();
    _ = self.relay_v2_outbox.acknowledge(peer, relay_id);
    _ = self.relay_v2_outbox.confirmReceipt(peer, relay_id);
    _ = plan.commit();
    if (self.relay_v2_pressure) |*pacing| pacing.noteAck(peer, relay_id);
    return true;
}

pub fn drainRelayV2Acks(
    self: anytype,
    conn: *const ConnState,
    link: *secured_s2s_link.SecuredLink,
) void {
    if (!conn.ownsActiveMeshLink(link)) return;
    const peer = link.remoteNodeId() orelse return;
    const acks = link.takeInboundV2Acks() catch return;
    defer self.allocator.free(acks);
    // Confirmation has its own negotiated payload shape, so it is safe to
    // answer even a duplicate ACK after the outbound row was already removed.
    // A lost confirmation therefore triggers another ACK/confirm round rather
    // than pinning the receiver's durable admission proof forever.
    for (acks) |id| {
        if (comptime builtin.is_test)
            if (consumeRelayV2AckDropForTest(self, peer, id)) continue;
        if (commitRelayV2NeighborAck(self, peer, id))
            sendRelayV2AckConfirmToPeer(self, peer, id);
    }

    const confirms = link.takeInboundV2AckConfirms() catch return;
    defer self.allocator.free(confirms);
    for (confirms) |id| _ = commitRelayV2IngressAckConfirm(self, peer, id);
    if (acks.len != 0 or confirms.len != 0) forwardAcceptedRelayV2(self, &.{});
}

pub fn consumeRelayV2AckDropForTest(
    self: anytype,
    peer: u64,
    relay_id: relay_v2_replay_guard.RelayId,
) bool {
    if (comptime !builtin.is_test) return false;
    lockSpin(&self.relay_v2_replay_mu);
    defer self.relay_v2_replay_mu.unlock();
    if (!self.test_drop_relay_v2_ack.armed or
        self.test_drop_relay_v2_ack.peer != peer or
        !std.mem.eql(u8, &self.test_drop_relay_v2_ack.relay_id, &relay_id))
    {
        return false;
    }
    self.test_drop_relay_v2_ack = .{};
    return true;
}

pub fn dropRelayV2AckForMsgidFromForTest(
    self: anytype,
    peer: u64,
    msgid: []const u8,
) !relay_v2_replay_guard.RelayId {
    if (comptime !builtin.is_test) return error.Unsupported;
    if (peer == 0 or msgid.len != msgid_mod.id_len) return error.InvalidFaultTarget;
    lockSpin(&self.relay_v2_replay_mu);
    defer self.relay_v2_replay_mu.unlock();
    if (self.test_drop_relay_v2_ack.armed) return error.AlreadyArmed;

    var matched: ?relay_v2_replay_guard.RelayId = null;
    var rendered_buf: [msgid_mod.id_len]u8 = undefined;
    var index: usize = 0;
    while (index < self.relay_v2_event_log.len()) : (index += 1) {
        const row = self.relay_v2_event_log.viewAt(index);
        const rendered = msgid_mod.fromStableId(row.relay_id, &rendered_buf);
        if (!std.mem.eql(u8, rendered, msgid)) continue;
        if (matched != null) return error.AmbiguousFaultTarget;
        matched = row.relay_id;
    }
    self.test_drop_relay_v2_ack = .{
        .armed = true,
        .peer = peer,
        .relay_id = matched orelse return error.RelayNotRetained,
    };
    return self.test_drop_relay_v2_ack.relay_id;
}

pub fn relayV2AckDropArmedForTest(self: anytype) bool {
    if (comptime !builtin.is_test) return false;
    lockSpin(&self.relay_v2_replay_mu);
    defer self.relay_v2_replay_mu.unlock();
    return self.test_drop_relay_v2_ack.armed;
}

pub const RelayV2AuthorityStateForTest = struct {
    event_retained: bool,
    outbox_retained: bool,
    receipt_retained: bool,
};

pub fn relayV2AuthorityStateForTest(
    self: anytype,
    peer: u64,
    relay_id: relay_v2_replay_guard.RelayId,
) RelayV2AuthorityStateForTest {
    self.world.lockWrite();
    defer self.world.unlockWrite();
    lockSpin(&self.relay_v2_replay_mu);
    defer self.relay_v2_replay_mu.unlock();
    return .{
        .event_retained = self.relay_v2_event_log.contains(relay_id),
        .outbox_retained = self.relay_v2_outbox.contains(peer, relay_id),
        .receipt_retained = self.relay_v2_outbox.containsReceipt(peer, relay_id),
    };
}

pub const RelayV2MsgidAuthorityForTest = struct {
    admitted: bool,
    retained: bool,
};

pub fn relayV2MsgidAuthorityForTest(
    self: anytype,
    msgid: []const u8,
) RelayV2MsgidAuthorityForTest {
    if (comptime !builtin.is_test) return .{ .admitted = false, .retained = false };
    if (msgid.len != msgid_mod.id_len) return .{ .admitted = false, .retained = false };
    self.world.lockWrite();
    defer self.world.unlockWrite();
    lockSpin(&self.relay_v2_replay_mu);
    defer self.relay_v2_replay_mu.unlock();

    var rendered_buf: [msgid_mod.id_len]u8 = undefined;
    var state = RelayV2MsgidAuthorityForTest{
        .admitted = false,
        .retained = false,
    };
    if (self.test_last_relay_v2_admitted) |relay_id| {
        const rendered = msgid_mod.fromStableId(relay_id, &rendered_buf);
        state.admitted = std.mem.eql(u8, rendered, msgid);
    }
    var index: usize = 0;
    while (index < self.relay_v2_event_log.len()) : (index += 1) {
        const rendered = msgid_mod.fromStableId(
            self.relay_v2_event_log.viewAt(index).relay_id,
            &rendered_buf,
        );
        if (std.mem.eql(u8, rendered, msgid)) {
            state.retained = true;
            return state;
        }
    }
    for (self.relay_v2_outbox.items()) |entry| {
        const rendered = msgid_mod.fromStableId(entry.relay_id, &rendered_buf);
        if (std.mem.eql(u8, rendered, msgid)) {
            state.retained = true;
            return state;
        }
    }
    for (self.relay_v2_outbox.receiptItems()) |receipt| {
        const rendered = msgid_mod.fromStableId(receipt.relay_id, &rendered_buf);
        if (std.mem.eql(u8, rendered, msgid)) {
            state.retained = true;
            return state;
        }
    }
    return state;
}

pub fn sessionReplicaChannelFromOriginForTest(
    self: anytype,
    token: session_migrate.Token,
    origin: u64,
    channel: []const u8,
) bool {
    self.world.lockWrite();
    defer self.world.unlockWrite();
    const entry = self.sessionReplicaTrustedOrigin(token, origin) orelse return false;
    if (entry.revision.origin_node != origin) return false;
    var snapshot = migration_relay.Snapshot.decode(self.allocator, entry.snapshot) catch return false;
    defer snapshot.deinit(self.allocator);
    return server_mod.LinuxServer.sessionSnapshotChannelMode(&snapshot, channel) != null;
}

pub fn replayRelayV2WireToPeer(self: anytype, peer: u64, wire: []const u8) bool {
    var decoded = message_relay_v2.decode(self.allocator, wire) catch return false;
    defer decoded.deinit(self.allocator);
    const requires_guest_scope = decoded.msg.scope_kind == .direct_guest;
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items, 0..) |*slot, slot_index| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const link = slot.value.s2s_secured orelse continue;
            if (!link.established() or !link.supportsSecureRelayV2()) continue;
            // Preserve the exact event-log/outbox obligation until this
            // authenticated next hop answers the guest-scope xcap probe.
            // Never serialize a schema-3 guest event to an older peer.
            if (requires_guest_scope and !link.supportsSecureRelayV2Guest()) continue;
            if ((link.remoteNodeId() orelse continue) != peer) continue;
            const peer_id = slotClientId(reactor, slot_index, slot.gen);
            if (!self.flushSecuredS2sOutboundTo(peer_id, link)) return false;
            link.replayRetainedMessageV2Wire(wire) catch return false;
            if (!self.flushSecuredS2sOutboundTo(peer_id, link)) return false;
            return true;
        }
    }
    return false;
}

pub fn collectRelayV2RetryWork(
    self: anytype,
    work: []RelayV2RetryWork,
) usize {
    if (work.len == 0 or self.relay_v2_required_nodes.len == 0) return 0;
    var work_len: usize = 0;
    var bytes_staged: usize = 0;
    const pacing_now = self.nowU64();

    lockSpin(&self.relay_v2_replay_mu);
    defer self.relay_v2_replay_mu.unlock();
    const peer_count = self.relay_v2_required_nodes.len;
    var cursor = self.relay_v2_peer_cursor % peer_count;
    var remaining = peer_count;
    while (remaining != 0 and work_len < work.len) {
        if (work_len != 0 and bytes_staged >= relay_v2_retry_byte_budget) break;

        const peer = self.relay_v2_required_nodes[cursor];
        cursor = (cursor + 1) % peer_count;
        self.relay_v2_peer_cursor = cursor;
        remaining -= 1;
        if (peer == self.config.node_id) continue;

        var page: [1]relay_v2_event_log.PageItem = undefined;
        const page_len = self.relay_v2_event_log.collectPageForNode(peer, &page) catch continue;
        if (page_len == 0) continue;
        const item = page[0];
        // M07: an in-flight head waits out its RTO instead of being
        // re-sent on every wake/ACK; the durable log still owns it.
        if (self.relay_v2_pressure) |*pacing| {
            if (pacing.shouldEmit(peer, item.relay_id, pacing_now) != .emit) continue;
        }
        if (work_len != 0 and item.wire.len > relay_v2_retry_byte_budget - bytes_staged)
            continue;
        const wire = self.allocator.dupe(u8, item.wire) catch continue;
        work[work_len] = .{ .peer = peer, .relay_id = item.relay_id, .wire = wire };
        work_len += 1;
        bytes_staged +|= item.wire.len;
    }
    return work_len;
}

/// M04: emit this round's already-selected heads to the cheapest measured
/// peers first. A pure stable permutation of `work`: the set of (peer,
/// relay id, wire) items, and therefore every custody obligation, retry
/// budget, and exact-once outcome, is unchanged. Items for one peer keep
/// their relative order, so per-origin ordering on each link is preserved.
pub fn orderRelayV2RetryWorkByRoute(self: anytype, work: []RelayV2RetryWork) void {
    orderRetryWorkByRoute(self, RelayV2RetryWork, relay_v2_retry_frame_budget, work);
}

/// Generic form for every bounded per-peer custody retry batch whose item
/// carries a direct-neighbor `peer`. A batch larger than `budget` is left
/// in its original order (ordering is advisory; it can never fail a send).
pub fn orderRetryWorkByRoute(self: anytype, comptime T: type, comptime budget: usize, work: []T) void {
    if (work.len < 2) return;
    const Keyed = struct { key: route_cost.RankKey, item: T };
    var keyed: [budget]Keyed = undefined;
    if (work.len > keyed.len) return;
    lockSpin(&self.route_rank_mu);
    for (work, keyed[0..work.len]) |item, *slot| slot.* = .{ .key = self.route_rank.key(item.peer), .item = item };
    self.route_rank_mu.unlock();
    const Ctx = struct {
        fn less(_: void, a: Keyed, b: Keyed) bool {
            return route_cost.RankKey.lessThan(a.key, b.key);
        }
    };
    std.sort.insertion(Keyed, keyed[0..work.len], {}, Ctx.less);
    for (keyed[0..work.len], work) |slot, *item| item.* = slot.item;
}

/// M04: one refresh pass over reactor 0's established secured mesh links,
/// feeding `route_cost.measuredLinkCost` from `peer_health`. Peers whose
/// link is absent or not established are demoted by `endRefresh`.
pub fn refreshRouteRanking(self: anytype) void {
    const now = self.nowU64();
    if (self.last_route_rank_refresh_ms != 0 and now -| self.last_route_rank_refresh_ms < route_rank_refresh_interval_ms) return;
    self.last_route_rank_refresh_ms = now;
    lockSpin(&self.route_rank_mu);
    defer self.route_rank_mu.unlock();
    self.route_rank.beginRefresh();
    for (self.rx().clients.slots.items) |*slot| {
        if (!slot.occupied or !slot.value.isActiveMeshPeer() or slot.value.s2s_dedup) continue;
        const link = slot.value.s2s_secured orelse continue;
        const node = link.remoteNodeId() orelse continue;
        if (node == 0 or node == self.config.node_id) continue;
        const cost: ?u32 = if (!link.established())
            null
        else if (self.peer_health.get(link.remoteName())) |health|
            route_cost.measuredLinkCost(health, now)
        else
            null;
        _ = self.route_rank.observe(node, cost, now);
    }
    self.route_rank.endRefresh(now);
}

/// Ranking refresh cadence. Link measurements change on RTT probes and
/// reads; one pass per second bounds the reactor-0 slot walk.
pub const route_rank_refresh_interval_ms: u64 = if (builtin.is_test) 0 else 1_000;

pub fn noteRoutePeerDown(self: anytype, node: u64) void {
    const now = self.nowU64();
    lockSpin(&self.route_rank_mu);
    defer self.route_rank_mu.unlock();
    self.route_rank.noteDown(node, now);
}

pub fn retryRelayV2Outbox(self: anytype) void {
    const now = self.meshWallMs();
    // Accepted inbound receipts first: an ACK is a few bytes and is the
    // only thing that advances the neighbor's paced head (M07), so it
    // must not wait behind this node's own head forwarding. They use the
    // same bounded, fair retry shape. ACK confirmation removes them; a
    // lost ACK or confirmation cannot age the proof out behind unrelated
    // messages.
    var receipts: [relay_v2_retry_frame_budget]relay_v2_outbox.Receipt = undefined;
    lockSpin(&self.relay_v2_replay_mu);
    const receipt_len = self.relay_v2_outbox.collectDueReceipts(now, &receipts);
    self.relay_v2_replay_mu.unlock();
    for (receipts[0..receipt_len]) |receipt| {
        if (!sendRelayV2AckToPeer(self, receipt.peer, receipt.relay_id)) continue;
        lockSpin(&self.relay_v2_replay_mu);
        for (self.relay_v2_outbox.mutableReceiptItems()) |*live| {
            if (live.peer != receipt.peer or
                !std.mem.eql(u8, &live.relay_id, &receipt.relay_id)) continue;
            live.attempts +|= 1;
            const shift: u5 = @intCast(@min(live.attempts, 5));
            live.retry_after_ms = now +| (relay_v2_initial_retry_ms << shift);
            break;
        }
        self.relay_v2_replay_mu.unlock();
    }

    var work: [relay_v2_retry_frame_budget]RelayV2RetryWork = undefined;
    const work_len = collectRelayV2RetryWork(self, &work);

    defer for (work[0..work_len]) |item| self.allocator.free(item.wire);
    orderRelayV2RetryWorkByRoute(self, work[0..work_len]);
    const pacing_now = self.nowU64();
    for (work[0..work_len]) |item| {
        // Only a frame that reached the link's SendQ starts an RTO; an
        // absent or congested link leaves the head immediately eligible.
        if (!replayRelayV2WireToPeer(self, item.peer, item.wire)) continue;
        lockSpin(&self.relay_v2_replay_mu);
        if (self.relay_v2_pressure) |*pacing| pacing.noteEmitted(item.peer, item.relay_id, pacing_now);
        self.relay_v2_replay_mu.unlock();
    }
}

pub fn retryDeferredRelayV2(self: anytype) void {
    const now_ms = self.meshWallMs();
    var index: usize = 0;
    while (index < self.relay_v2_deferred_len) {
        const pending = &self.relay_v2_deferred[index];
        switch (deliverRelayV2(
            self,
            pending.inbound.owned.msg,
            pending.inbound.wire,
            pending.inbound.via_peer,
        )) {
            .retry => |reason| {
                pending.reason = reason;
                pending.retries +|= 1;
                if (relayV2UnknownHomeRetryExpired(self, pending, now_ms)) {
                    pending.deinit(self.allocator);
                    self.relay_v2_deferred_len -= 1;
                    if (index != self.relay_v2_deferred_len)
                        self.relay_v2_deferred[index] = self.relay_v2_deferred[self.relay_v2_deferred_len];
                    continue;
                }
                index += 1;
                continue;
            },
            .accepted => |id| ackRelayV2Ingress(self, pending.inbound.via_peer, id),
            .duplicate => |id| ackRelayV2Ingress(self, pending.inbound.via_peer, id),
            .permanent => {},
        }
        pending.deinit(self.allocator);
        self.relay_v2_deferred_len -= 1;
        if (index != self.relay_v2_deferred_len)
            self.relay_v2_deferred[index] = self.relay_v2_deferred[self.relay_v2_deferred_len];
    }
    self.relay_v2_deferred_published.store(self.relay_v2_deferred_len, .monotonic);
}

pub fn drainRelayV2(
    self: anytype,
    conn: *ConnState,
    link: *secured_s2s_link.SecuredLink,
) void {
    if (!conn.ownsActiveMeshLink(link)) return;
    const inbound = link.takeInboundV2() catch return;
    defer self.allocator.free(inbound);
    for (inbound, 0..) |*item, inbound_index| {
        if (item.owned.msg.scope_kind == .direct_guest and !link.supportsSecureRelayV2Guest()) {
            // A peer that has not completed the explicit feature probe is
            // not authorized to send this schema. Do not admit/ACK it; the
            // sender keeps its retained exact wire for negotiation/retry.
            item.deinit(self.allocator);
            continue;
        }
        switch (deliverRelayV2(self, item.owned.msg, item.wire, item.via_peer)) {
            .accepted => |id| {
                ackRelayV2Ingress(self, item.via_peer, id);
                item.deinit(self.allocator);
            },
            .duplicate => |id| {
                ackRelayV2Ingress(self, item.via_peer, id);
                item.deinit(self.allocator);
            },
            .permanent => item.deinit(self.allocator),
            .retry => |reason| if (!deferRelayV2(self, item, reason)) {
                // Do not keep consuming a feed after the exact deferred
                // authority is full. Closing forces retained sender replay;
                // silently accepting or evicting would create an event gap.
                item.deinit(self.allocator);
                for (inbound[inbound_index + 1 ..]) |*later| later.deinit(self.allocator);
                conn.closing = true;
                self.traceLog(.err, .s2s, "MESSAGE_V2 deferred queue exhausted; closing peer feed");
                return;
            },
        }
    }
}

/// Dedicated signed MESSAGE_V2 live path. All routing and policy resolution
/// that can fail is completed before `admitRelayV2`; only its accepted
/// RelayId authorizes tags, local fanout, projections, or exact-wire flood.
pub fn deliverRelayV2(
    self: anytype,
    msg: message_relay_v2.RelayMessage,
    wire: []const u8,
    via_peer: u64,
) RelayV2DeliveryOutcome {
    if (!relayV2DirectNeighbor(self, via_peer)) return .permanent;
    message_relay_v2.validateSemantic(msg) catch return .permanent;
    // Lost ACKs are replayed against immutable authenticated identity, not
    // today's mutable route or policy state. Re-ack an exact retained
    // duplicate before target/session resolution; unseen events still run
    // every first-admission check below before RVG2 can advance.
    switch (probeRelayV2(self, msg, via_peer) catch return .{ .retry = .transient }) {
        .duplicate => |id| return if (retainRelayV2DuplicateIngress(
            self,
            id,
            wire,
            via_peer,
        ) catch return .{ .retry = .transient }) .{ .duplicate = id } else .permanent,
        .unseen => {},
        .equivocation,
        .retired,
        .origin_mismatch,
        .bad_signature,
        .invalid_semantic,
        => return .permanent,
    }
    const source_nick = msg.sourceNick() orelse return .permanent;
    if (!self.relayV2OriginKnown(msg)) return .{ .retry = .transient };
    const latest_physical = std.math.add(
        u64,
        self.meshWallMs(),
        mesh_clock_mod.default_max_future_skew_ms,
    ) catch std.math.maxInt(u64);
    if (mesh_clock_mod.MeshClock.physicalOf(msg.hlc) > latest_physical) return .{ .retry = .transient };
    var safe_tag_buf: [irc_line.max_client_tags_raw_len]u8 = undefined;
    const safe_tags = clientOnlyTags(msg.tags, &safe_tag_buf);
    const clean_msg = s2s_link.RelayMessage{
        .verb = msg.verb,
        .target = msg.target,
        .min_rank = msg.min_rank,
        .source_nick = source_nick,
        .source_prefix = msg.source_prefix,
        .account = msg.account,
        .tags = safe_tags,
        .text = msg.text,
        .data_tag = msg.data_tag,
        .recipient = msg.recipient,
        .origin_node = msg.origin_node,
        .hlc = msg.hlc,
        .origin_pubkey = msg.origin_pubkey,
        .origin_sig = msg.origin_sig,
    };

    const replica_proof = self.replicatedSessionProofV2(msg);
    const guest_sender_proof: ?RelayV2GuestSenderProof = if (msg.scope_kind == .direct_guest and replica_proof == null)
        self.relayV2GuestSenderAuthority(msg, source_nick)
    else
        null;
    const guest_sender_account = if (guest_sender_proof) |proof| proof.account else null;
    // A direct-guest sender's +R/+g/SILENCE decisions use the account in a
    // current authenticated OFFER+attachment lease, never the signed string
    // by itself. Missing authority is deferred before the global replay guard.
    if (msg.scope_kind == .direct_guest and replica_proof == null and guest_sender_account == null)
        return .{ .retry = .transient };
    // SESSION_REPLICA and MESSAGE_V2 may arrive in adjacent records. A
    // locally resident sender without its exact signed route proof is
    // unresolved authority, not a policy denial: retaining the immutable
    // wire lets the authority drain complete before RVG2 is consumed.
    if (msg.sender_route_id) |sender_route| {
        var sender_account_buf: [session_replica_account_max]u8 = undefined;
        const receiver_owns_route = self.localPortableSessionByRoute(
            sender_route,
            &sender_account_buf,
        ) != null;
        if (receiver_owns_route and replica_proof == null) return .{ .retry = .transient };
    }
    const signed_member_modes: ?world_model.MemberModes = if (msg.sender_member_modes) |bits|
        .{ .bits = bits }
    else
        null;
    // Roster rows are link-local, so a far receiver in A-B-C cannot know a
    // node-C direct sender's home. A signed, non-null sender route is the
    // origin's existing wire-compatible assertion that this event came
    // from one locally attached reusable session. It can bridge only an
    // absent roster claim; a known conflicting home remains a permanent
    // rejection below. Old peers continue to decode the exact same schema.
    const signed_direct_residence = (msg.scope_kind == .direct or msg.scope_kind == .direct_guest) and
        msg.sender_route_id != null;
    const sender_home = self.relaySenderHome(source_nick, msg.origin_node);
    const verified_webhook = message_relay_v2.isWebhookSourceNick(source_nick) and
        msg.scope_kind == .channel and
        msg.sender_route_id == null and msg.sender_member_modes == null and
        msg.account.len == 0 and self.isVerifiedWebhookRelay(clean_msg, .verified);
    if (verified_webhook and self.nickIsLiveLocal(source_nick)) return .permanent;
    // replica_proof is a portable session — it may override residence.
    // signed_member_modes is only the origin's assertion of mode bits: it
    // may skip the unknown-home retry (no residence yet), but must never
    // launder a known-home mismatch.
    if (replica_proof == null) {
        switch (sender_home) {
            .mismatch => |home| {
                self.recordRelayHomeMismatch(clean_msg, home);
                return .permanent;
            },
            .unknown => if (signed_member_modes == null and !signed_direct_residence and !verified_webhook)
                return .{ .retry = .unknown_home_authority },
            .match => {},
        }
    }
    const local_sender_allowed = !(self.nickIsLiveLocal(source_nick) and replica_proof == null);
    const residence_account: ?[]const u8 = if (replica_proof == null)
        self.trustedRemoteAccountAtNode(source_nick, msg.origin_node)
    else
        null;
    const policy_account = if (replica_proof) |proof|
        proof.trusted_account
    else if (guest_sender_account) |account|
        account
    else if (residence_account) |account|
        account
    else
        "";
    const is_data_family = switch (msg.verb) {
        .data, .request, .reply => true,
        else => false,
    };
    var recipient_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer recipient_ids.deinit(self.allocator);
    var sender_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer sender_ids.deinit(self.allocator);
    var exact_target: ?RelayV2ExactTarget = null;
    var terminal_guest_target = false;
    var guest_target_route: ?guest_presence_route.SubjectView = null;
    var speech: ChannelSpeechResult = .deny;
    var slowmode_send = PreparedRelaySlowmodeSend{ .server = self };
    defer slowmode_send.deinit();
    var effective_text = msg.text;
    // Bound the strip buffer to the largest deliverable line body so an
    // oversized colour-formatted MESSAGE_V2 cannot fail the strip and fall
    // through with raw mIRC codes on a +f channel (CWE-400 / policy bypass).
    // Required-room ciphertext is validated on the original body first;
    // +f must never rewrite an admitted ONYXROOM1 envelope.
    var noformat_buf: [default_reply_bytes]u8 = undefined;
    var dm_key_buf: [320]u8 = undefined;
    var recipient_account_buf: [session_replica_account_max]u8 = undefined;
    var history_row: ?RelayV2History = null;

    if (replica_proof) |proof| {
        self.collectAttachedTokenAuthorityClients(
            proof.trusted_account,
            proof.token,
            &sender_ids,
        ) catch return .{ .retry = .transient };
    }

    switch (msg.scope_kind) {
        .channel => {
            // Topology is never channel-membership authority. A third-hop
            // origin signature proves authorship, not +n bypass rights;
            // only the separately authenticated webhook shape is external.
            const allow_external = verified_webhook;
            if (self.world.channelHasFlag(msg.target, .no_external) and
                !allow_external and replica_proof == null and signed_member_modes == null and
                !self.remoteMemberOfChannelAtNode(msg.target, source_nick, msg.origin_node))
            {
                // A membership burst can trail the immutable message on a
                // newly converging multi-hop route. Do not turn missing
                // receiver-owned membership authority into either a +n
                // bypass or a consumed-and-lost denial.
                return .{ .retry = .transient };
            }
            const effective_sender_modes = if (replica_proof) |proof|
                proof.modes
            else
                signed_member_modes orelse self.relaySenderModes(msg.target, source_nick);
            if (is_data_family and !self.remoteDataTagAuthorized(
                msg.data_tag,
                true,
                effective_sender_modes,
                policy_account,
            )) return .permanent;
            // DATA/REQUEST/REPLY stay on the pre-envelope contract: required
            // rooms only asked for a legacy e2ee tag, never ONYXROOM1 text.
            const e2ee_ok = if (is_data_family)
                self.channelEncryptionPolicy(msg.target) != .required or
                    e2ee_policy.encryptedTagPresent(if (safe_tags.len != 0) safe_tags else null)
            else
                self.messageSatisfiesEncryptionPolicy(
                    msg.target,
                    if (safe_tags.len != 0) safe_tags else null,
                    msg.text,
                    msg.verb == .tagmsg,
                );
            const local_content_allowed = e2ee_ok and !(is_data_family and
                self.world.channelHasExtFlag(msg.target, .nocomicdata) and
                effective_sender_modes.rank() < 2);
            if (local_content_allowed and msg.verb != .tagmsg and !is_data_family and
                self.channelEncryptionPolicy(msg.target) != .required and
                self.world.channelHasExtFlag(msg.target, .noformat) and
                color_strip.hasFormatting(msg.text))
            {
                effective_text = stripFormattingPreserveNonEmpty(msg.text, &noformat_buf);
            }
            if (local_sender_allowed and local_content_allowed) {
                speech = self.relayChannelSpeechGate(
                    msg.target,
                    source_nick,
                    msg.source_prefix,
                    policy_account,
                    effective_text,
                    msg.verb == .notice,
                    msg.min_rank,
                    if (replica_proof) |proof| proof.modes else signed_member_modes,
                    allow_external,
                    self.cloakRemoteContext(msg.origin_node, source_nick, msg.source_prefix, policy_account),
                );
                if (speech != .deny) slowmode_send = self.prepareRelaySlowmodeSend(
                    msg.target,
                    source_nick,
                    policy_account,
                    effective_sender_modes,
                ) catch return .{ .retry = .transient };
            }
            if (speech != .deny and speech != .opmoderate and msg.min_rank == 0) {
                const command: ?[]const u8 = switch (msg.verb) {
                    .privmsg => "PRIVMSG",
                    .notice => "NOTICE",
                    .tagmsg => if (tagmsgHistoryEligible(safe_tags)) "TAGMSG" else null,
                    else => null,
                };
                if (command) |history_command| history_row = .{
                    .target = msg.target,
                    .sender = msg.source_prefix,
                    .text = if (msg.verb == .tagmsg) "" else effective_text,
                    .command = history_command,
                    .client_tags = if (safe_tags.len != 0) safe_tags else null,
                    .timestamp_ms = mesh_clock_mod.MeshClock.physicalOf(msg.hlc),
                };
            }
        },
        .direct, .direct_guest => if (local_sender_allowed) {
            if (is_data_family and !self.remoteDataTagAuthorized(
                msg.data_tag,
                false,
                null,
                policy_account,
            )) return .permanent;
            const target_resolution = if (msg.scope_kind == .direct_guest) blk: {
                const guest_origin = msg.recipient_guest_origin orelse return .permanent;
                const guest_id = msg.recipient_guest_id orelse return .permanent;
                break :blk self.collectRelayV2ExactGuestTarget(
                    guest_origin,
                    guest_id,
                    &recipient_ids,
                    &guest_target_route,
                ) catch return .{ .retry = .transient };
            } else blk: {
                const signed_route = msg.recipient_route_id orelse return .permanent;
                break :blk self.collectRelayV2ExactTarget(
                    msg.target,
                    signed_route,
                    null,
                    &recipient_account_buf,
                    &recipient_ids,
                ) catch return .{ .retry = .transient };
            };
            switch (target_resolution) {
                .ready => |target| exact_target = target,
                .pending => return .{ .retry = .transient },
                .invalid => return .permanent,
                .terminal => terminal_guest_target = true,
                .transit => {},
            }
            if (exact_target) |target| {
                var index: usize = 0;
                while (index < recipient_ids.items.len) {
                    if (self.relayDirectMessagePolicyBlocks(
                        clean_msg,
                        policy_account,
                        recipient_ids.items[index],
                    )) {
                        _ = recipient_ids.orderedRemove(index);
                    } else {
                        index += 1;
                    }
                }
                if (recipient_ids.items.len == 0) {
                    exact_target = null;
                    // Match the legacy policy invariant: a recipient-side
                    // SILENCE/+g/+C/+R denial also suppresses the author's
                    // exact-token sent copy on this node.
                    sender_ids.clearRetainingCapacity();
                }
                if (exact_target != null and msg.verb == .privmsg) {
                    const sender_account: ?[]const u8 = if (replica_proof) |proof|
                        proof.trusted_account
                    else
                        self.trustedRemoteAccountAtNode(source_nick, msg.origin_node);
                    if (sender_account) |sender| {
                        if (dmHistoryKey(source_nick, sender, msg.target, target.account, &dm_key_buf)) |key| {
                            history_row = .{
                                .target = key,
                                .sender = msg.source_prefix,
                                .text = msg.text,
                                .command = "PRIVMSG",
                                .client_tags = if (safe_tags.len != 0) safe_tags else null,
                                .timestamp_ms = mesh_clock_mod.MeshClock.physicalOf(msg.hlc),
                            };
                        }
                    }
                }
            }
            if (terminal_guest_target) recipient_ids.clearRetainingCapacity();
        },
        .channel_whisper => if (local_sender_allowed) {
            const signed_route = msg.recipient_route_id orelse return .permanent;
            const sender_member = replica_proof != null or signed_member_modes != null or
                self.remoteMemberOfChannelAtNode(msg.target, source_nick, msg.origin_node);
            // Signed mode bits are not a visibility proof. +x uses the local
            // member table or the converged roster, and skips local delivery
            // when this sender cannot see the recipient.
            const whisper_hidden = self.auditoriumHidesWhisper(msg.target, source_nick, msg.recipient);
            if (sender_member and !self.world.channelHasExtFlag(msg.target, .nowhisper) and !whisper_hidden) {
                const target_resolution = self.collectRelayV2ExactTarget(
                    msg.recipient,
                    signed_route,
                    msg.target,
                    &recipient_account_buf,
                    &recipient_ids,
                ) catch return .{ .retry = .transient };
                switch (target_resolution) {
                    .ready => |target| exact_target = target,
                    .pending => return .{ .retry = .transient },
                    .invalid => return .permanent,
                    .terminal => return .permanent,
                    .transit => {},
                }
            }
        },
    }

    // Pre-render before authority publication. A locally unrenderable object
    // is rejected without consuming RVG2 so an upgraded implementation can
    // retry it; a pure-transit node uses the same bounded IRC grammar.
    const verb = msg.verb.commandWord();
    var render_target_buf: [128]u8 = undefined;
    const render_target = if (msg.scope_kind == .channel)
        if (statusRankPrefix(msg.min_rank)) |prefix|
            std.fmt.bufPrint(&render_target_buf, "{c}{s}", .{ prefix, msg.target }) catch
                return .permanent
        else
            msg.target
    else
        msg.target;
    var line_buf: [default_reply_bytes]u8 = undefined;
    const line = if (msg.scope_kind == .channel_whisper)
        std.fmt.bufPrint(&line_buf, ":{s} WHISPER {s} {s} :{s}\r\n", .{
            msg.source_prefix, msg.target, msg.recipient, msg.text,
        }) catch return .permanent
    else if (msg.verb == .tagmsg)
        std.fmt.bufPrint(&line_buf, ":{s} TAGMSG {s}\r\n", .{
            msg.source_prefix, render_target,
        }) catch return .permanent
    else if (is_data_family)
        std.fmt.bufPrint(&line_buf, ":{s} {s} {s} {s} :{s}\r\n", .{
            msg.source_prefix, verb, render_target, msg.data_tag, effective_text,
        }) catch return .permanent
    else
        std.fmt.bufPrint(&line_buf, ":{s} {s} {s} :{s}\r\n", .{
            msg.source_prefix, verb, render_target, effective_text,
        }) catch return .permanent;

    // RelayId is a deterministic digest of the immutable signed object. Use
    // it to render the complete attachment batch before live RVG2 authority
    // moves; `admitMessage` below still performs the signature/origin checks
    // and must return the same identity before publication.
    const predicted_relay_id = message_relay_v2.relayId(self.allocator, msg) catch return .{ .retry = .transient };
    var msgid_buf: [msgid_mod.id_len]u8 = undefined;
    var time_buf: [40]u8 = undefined;
    const stable_msgid = msgid_mod.fromStableId(predicted_relay_id, &msgid_buf);
    const tags = MsgTags{
        .time_value = serverTimeValueAt(
            &time_buf,
            mesh_clock_mod.MeshClock.physicalOf(msg.hlc),
        ),
        .account = if (policy_account.len != 0) policy_account else null,
        .client_tags = safe_tags,
        .msgid = stable_msgid,
        .is_bot = verified_webhook,
    };
    const relay_chatter = channelChatterOf(line);

    var delivery_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer delivery_ids.deinit(self.allocator);
    switch (msg.scope_kind) {
        .channel => if (speech != .deny) {
            if (self.world.memberIterator(msg.target)) |*iter| {
                var members = iter.*;
                const min_rank: u8 = if (speech == .opmoderate) 2 else msg.min_rank;
                while (members.next()) |member| {
                    if (min_rank != 0) {
                        const modes = self.world.memberModes(msg.target, member.*) orelse continue;
                        if (modes.rank() < min_rank) continue;
                    }
                    const id = clientIdFromWorld(member.*);
                    if (self.memberSkipsChatter(id, relay_chatter)) continue;
                    if (msg.verb == .tagmsg) {
                        const target_conn = self.connFor(id) orelse continue;
                        var visible: [irc_line.max_client_tags_raw_len]u8 = undefined;
                        if (clientTagsForSession(&target_conn.session, safe_tags, &visible).len == 0) continue;
                    }
                    delivery_ids.append(self.allocator, id) catch return .{ .retry = .transient };
                }
            }
        },
        .direct, .direct_guest, .channel_whisper => {
            for (recipient_ids.items) |id| {
                if (msg.verb == .tagmsg) {
                    const target_conn = self.connFor(id) orelse continue;
                    var visible: [irc_line.max_client_tags_raw_len]u8 = undefined;
                    if (clientTagsForSession(&target_conn.session, safe_tags, &visible).len == 0) continue;
                }
                delivery_ids.append(self.allocator, id) catch return .{ .retry = .transient };
            }
            for (sender_ids.items) |sender_id| {
                var already_recipient = false;
                for (recipient_ids.items) |recipient_id| if (sender_id.eql(recipient_id)) {
                    already_recipient = true;
                    break;
                };
                if (already_recipient) continue;
                if (msg.verb == .tagmsg) {
                    const target_conn = self.connFor(sender_id) orelse continue;
                    var visible: [irc_line.max_client_tags_raw_len]u8 = undefined;
                    if (clientTagsForSession(&target_conn.session, safe_tags, &visible).len == 0) continue;
                }
                delivery_ids.append(self.allocator, sender_id) catch return .{ .retry = .transient };
            }
        },
    }
    var prepared_delivery = self.prepareAttachmentDeliveryBatch(
        delivery_ids.items,
        tags,
        line,
    ) catch return .{ .retry = .transient };
    defer prepared_delivery.deinit();

    var guest_required_nodes: []u64 = &.{};
    defer if (guest_required_nodes.len != 0) self.allocator.free(guest_required_nodes);
    var outbox_peers: []u64 = &.{};
    defer if (outbox_peers.len != 0) self.allocator.free(outbox_peers);
    const outbox_reservation: ?RelayV2OutboxReservation = if (msg.scope_kind == .direct_guest) blk: {
        const sender_token = if (replica_proof) |proof|
            proof.token
        else if (guest_sender_proof) |proof|
            proof.token
        else
            return .{ .retry = .transient };
        guest_required_nodes = collectDirectGuestRequiredNodes(
            self,
            guest_target_route,
            sender_token,
            via_peer,
        ) catch return .{ .retry = .transient };
        if (guest_required_nodes.len < 2) break :blk null;
        outbox_peers = collectRelayV2OutboxPeersForRequired(self, guest_required_nodes, via_peer) catch
            return .{ .retry = .transient };
        break :blk .{
            .peers = outbox_peers,
            .required_nodes = guest_required_nodes,
            .receipt_peer = via_peer,
            .wire = wire,
            .unbound_excluded_peer = via_peer,
        };
    } else blk: {
        outbox_peers = collectRelayV2OutboxPeers(self, via_peer, true) catch return .{ .retry = .transient };
        break :blk .{
            .peers = outbox_peers,
            .receipt_peer = via_peer,
            .wire = wire,
            .unbound_excluded_peer = via_peer,
        };
    };
    const relay_id = switch (admitRelayV2Detailed(self, msg, history_row, outbox_reservation, &prepared_delivery) catch return .{ .retry = .transient }) {
        .accepted => |id| id,
        .duplicate => |id| return .{ .duplicate = id },
        .rejected => return .permanent,
    };
    slowmode_send.commit();
    std.debug.assert(std.mem.eql(u8, &relay_id, &predicted_relay_id));
    // The joint cut is published. Release the spool lane before the ordinary
    // fanout helpers encounter the now-exact-duplicate records and drain them.
    prepared_delivery.release();

    if (history_row) |row| {
        self.indexHistoryBody(stable_msgid, row.text, null);
        self.chanstatsMessage(row.target, row.sender, row.command, row.text);
    }

    self.beginWakeBatch();
    defer self.endWakeBatch();
    switch (msg.scope_kind) {
        .channel => if (speech != .deny) {
            if (self.world.memberIterator(msg.target)) |*iter| {
                var members = iter.*;
                const min_rank: u8 = if (speech == .opmoderate) 2 else msg.min_rank;
                while (members.next()) |member| {
                    if (min_rank != 0) {
                        const modes = self.world.memberModes(msg.target, member.*) orelse continue;
                        if (modes.rank() < min_rank) continue;
                    }
                    const id = clientIdFromWorld(member.*);
                    if (self.memberSkipsChatter(id, relay_chatter)) continue;
                    if (msg.verb == .tagmsg) {
                        const conn = self.connFor(id) orelse continue;
                        var visible: [irc_line.max_client_tags_raw_len]u8 = undefined;
                        if (clientTagsForSession(&conn.session, safe_tags, &visible).len == 0) continue;
                    }
                    self.deliverTaggedFanout(id, tags, line, .prepared_batch, null, true) catch {};
                }
            }
        },
        .direct, .direct_guest, .channel_whisper => {
            for (recipient_ids.items) |id| {
                if (msg.verb == .tagmsg) {
                    const target_conn = self.connFor(id) orelse continue;
                    var visible: [irc_line.max_client_tags_raw_len]u8 = undefined;
                    if (clientTagsForSession(&target_conn.session, safe_tags, &visible).len == 0) continue;
                }
                self.deliverTaggedFanout(id, tags, line, .prepared_batch, null, true) catch {};
            }
        },
    }
    for (sender_ids.items) |sender_id| {
        var already_recipient = false;
        for (recipient_ids.items) |recipient_id| {
            if (sender_id.eql(recipient_id)) {
                already_recipient = true;
                break;
            }
        }
        if (already_recipient) continue;
        if (msg.scope_kind == .channel) {
            // Channel fanout above already visits every eligible physical
            // member, including all exact-token sender attachments. A
            // second sender-mirror delivery duplicates ordinary messages
            // and leaks denied/status/TAGMSG-invisible events.
            continue;
        }
        if (msg.verb == .tagmsg) {
            const target_conn = self.connFor(sender_id) orelse continue;
            var visible: [irc_line.max_client_tags_raw_len]u8 = undefined;
            if (clientTagsForSession(&target_conn.session, safe_tags, &visible).len == 0) continue;
        }
        self.deliverTaggedFanout(sender_id, tags, line, .prepared_batch, null, true) catch {};
    }
    self.drainAttachmentSpoolForCurrentReactorDeep();
    forwardAcceptedRelayV2(self, wire);
    return .{ .accepted = relay_id };
}

/// Deliver an inbound legacy relayed user message to LOCAL recipients only.
/// Multi-hop propagation is owned exclusively by accepted MESSAGE_V2 objects.
pub fn deliverRelay(self: anytype, msg: s2s_link.RelayMessage) void {
    // Decode enforces this for wire traffic, but tests and in-process paths
    // can call deliverRelay directly. Keep the semantic trust boundary here
    // too, before signature work or dedup observation: no authenticated peer
    // may smuggle CR/LF/control bytes or an ambiguous prefix/tag/account into
    // a rendered IRC line, and an invalid frame cannot poison `(origin,hlc)`.
    message_relay.validateSemantic(msg) catch {
        self.recordRelaySignatureReject(msg, "unsafe relay semantics");
        return;
    };
    // End-to-end origin authentication at EVERY hop. A message that carries a
    // self-contained signature is verified against the CLAIMED origin (self-
    // certifying: the signing key must derive `origin_node`). On failure the
    // message is dropped here — never delivered, never re-forwarded — so a
    // relay cannot forge or tamper with an authored message. A message with
    // no signature follows the legacy (unsigned) path unchanged.
    const origin_auth = self.relayOriginAuth(msg) orelse return;
    // Authenticate BEFORE observing the dedup key. A forged frame must not be
    // able to poison `(origin, hlc)` and suppress the valid signed frame that
    // arrives on another mesh path later.
    const already_seen = switch (origin_auth) {
        .verified => self.relay_seen.observe(msg.origin_node, msg.hlc),
        .unsigned => self.relay_seen.observeUnsigned(msg.origin_node, msg.hlc),
    };
    if (already_seen) return;
    const source_nick = relaySourceNickFromPrefix(msg.source_prefix) orelse {
        self.recordRelaySignatureReject(msg, "source prefix has no nick");
        return;
    };
    var safe_tag_buf: [256]u8 = undefined;
    const safe_tags = clientOnlyTags(msg.tags, &safe_tag_buf);
    const clean_msg = s2s_link.RelayMessage{
        .verb = msg.verb,
        .target = msg.target,
        .min_rank = msg.min_rank,
        .source_nick = source_nick,
        .source_prefix = msg.source_prefix,
        .account = msg.account,
        .tags = safe_tags,
        .text = msg.text,
        .data_tag = msg.data_tag,
        .recipient = msg.recipient,
        .origin_node = msg.origin_node,
        .hlc = msg.hlc,
        // Preserve the ORIGINAL author's signature verbatim so a 3rd-hop node
        // re-verifies the true origin, not this relay. `tags` is sanitized
        // above (server-stamped msgid / client-tag filtered) but is NOT a
        // signed field, so the carried signature stays valid downstream.
        .origin_pubkey = msg.origin_pubkey,
        .origin_sig = msg.origin_sig,
    };
    const replica_proof = if (origin_auth == .verified)
        self.replicatedSessionProof(
            clean_msg.origin_node,
            clean_msg.source_nick,
            if (world_model.isChannelName(clean_msg.target)) clean_msg.target else null,
        )
    else
        null;
    // WHISPER is nick-scoped within a shared channel; it never fans out to all
    // channel members, so it follows a dedicated inbound path below.
    if (clean_msg.verb == .whisper) {
        self.deliverRelayWhisper(clean_msg, replica_proof);
        return;
    }
    const verb = clean_msg.verb.commandWord();
    const is_data_family = switch (clean_msg.verb) {
        .data, .request, .reply => true,
        else => false,
    };
    var line_buf: [default_reply_bytes]u8 = undefined;
    const line = if (clean_msg.verb == .tagmsg)
        std.fmt.bufPrint(&line_buf, ":{s} TAGMSG {s}\r\n", .{ clean_msg.source_prefix, clean_msg.target }) catch return
    else if (is_data_family)
        // IRCX typed line: `:prefix <CMD> <target> <data_tag> :<text>`.
        std.fmt.bufPrint(&line_buf, ":{s} {s} {s} {s} :{s}\r\n", .{ clean_msg.source_prefix, verb, clean_msg.target, clean_msg.data_tag, clean_msg.text }) catch return
    else
        std.fmt.bufPrint(&line_buf, ":{s} {s} {s} :{s}\r\n", .{ clean_msg.source_prefix, verb, clean_msg.target, clean_msg.text }) catch return;
    var time_buf: [40]u8 = undefined;
    var msgid_buf: [msgid_mod.id_len]u8 = undefined;
    const stable_event_identity = origin_auth == .verified and clean_msg.hlc != 0;
    const replica_modes: ?world_model.MemberModes = if (replica_proof) |proof| proof.modes else null;
    // For a portable sibling, every account-sensitive local decision uses
    // the Store-derived account. The relay-v1 account field remains mutable
    // hop data and cannot become authority merely because origin signed the
    // distinct prefix transcript.
    const residence_account: ?[]const u8 = if (origin_auth == .verified and replica_proof == null)
        self.trustedRemoteAccountAtNode(clean_msg.source_nick, clean_msg.origin_node)
    else
        null;
    const policy_account = if (replica_proof) |proof|
        proof.trusted_account
    else if (residence_account) |account|
        account
    else
        "";
    const target_is_channel = world_model.isChannelName(clean_msg.target);
    const effective_remote_modes: ?world_model.MemberModes = if (target_is_channel)
        replica_modes orelse self.relaySenderModes(clean_msg.target, clean_msg.source_nick)
    else
        null;
    if (is_data_family and !self.remoteDataTagAuthorized(
        clean_msg.data_tag,
        target_is_channel,
        effective_remote_modes,
        policy_account,
    )) return;
    const relay_tags = MsgTags{
        .time_value = if (stable_event_identity)
            serverTimeValueAt(&time_buf, mesh_clock_mod.MeshClock.physicalOf(clean_msg.hlc))
        else
            serverTimeValue(&time_buf),
        .account = if (policy_account.len != 0) policy_account else null,
        .client_tags = clean_msg.tags,
        .msgid = if (stable_event_identity)
            msgid_mod.fromMeshEvent(clean_msg.origin_node, clean_msg.hlc, &msgid_buf)
        else
            self.msgid_gen.next(&msgid_buf),
    };

    const verified_webhook = self.isVerifiedWebhookRelay(clean_msg, origin_auth);
    const verified_multihop_membership = relayOriginAttestsExternalMembership(
        origin_auth,
        self.relayOriginIsDirectPeer(clean_msg.origin_node),
    );

    // Origin spoof guard: a relayed message must never be RENDERED locally as a
    // nick that is live & local on THIS node — UNLESS it is the SAME account.
    // Multi-client / one-nick is by design: `kain` may be live on this node and
    // on a peer at once (same authenticated account), so a relayed line from that
    // sibling session is legitimate and must be delivered (so the user's other
    // devices + co-channel members see it). Only a DIFFERENT account asserting a
    // local nick's prefix is a real spoof. Legacy MESSAGE is a terminal
    // compatibility leaf; only MESSAGE_V2 may re-flood across the mesh.
    if (self.nickIsLiveLocal(clean_msg.source_nick) and replica_proof == null) {
        return;
    }

    // Sender-identity binding: a keyed-but-Byzantine peer can deliberately
    // SIGN a `source_prefix` that renders another node's user's nick. The
    // standalone `source_nick` field is unsigned but ignored above (we derive
    // it from the signed prefix). `account`, `tags`, and `min_rank` are also
    // unsigned/hop-mutable and cannot establish nick ownership.
    // Legacy v1 is fail-closed on sender-home uncertainty unless a signed
    // portable proof supplies authority or the self-certifying origin has
    // authored the daemon's exact synthetic webhook identity.
    if (replica_modes == null and !verified_webhook) {
        switch (self.relaySenderHome(clean_msg.source_nick, clean_msg.origin_node)) {
            .match => {},
            .mismatch => |home| {
                self.recordRelayHomeMismatch(clean_msg, home);
                return;
            },
            .unknown => {
                self.recordRelayUnknownHomeV1(clean_msg);
                return;
            },
        }
    }

    if (world_model.isChannelName(clean_msg.target)) {
        // Receiver-side defense-in-depth: re-enforce THIS node's channel
        // policy (+n/+m/+M/+b/+Z) against the REMOTE sender before delivering
        // to local members. A mode/ban that has desynced across the mesh (or
        // a hostile/buggy peer) must not let a remote actor bypass local
        // policy. Channels without those flags always deliver.
        // Typed DATA/REQUEST/REPLY never used the room-text pairing; keep
        // the legacy relay path ungated so comic-chat frames still fan out.
        if (!is_data_family and !self.messageSatisfiesEncryptionPolicy(
            clean_msg.target,
            if (clean_msg.tags.len != 0) clean_msg.tags else null,
            clean_msg.text,
            clean_msg.verb == .tagmsg,
        )) return;
        const speech = self.relayChannelSpeechGate(
            clean_msg.target,
            clean_msg.source_nick,
            clean_msg.source_prefix,
            policy_account,
            clean_msg.text,
            clean_msg.verb == .notice,
            clean_msg.min_rank,
            replica_modes,
            verified_webhook or verified_multihop_membership,
            self.cloakRemoteContext(clean_msg.origin_node, clean_msg.source_nick, clean_msg.source_prefix, policy_account),
        );
        if (speech == .deny) {
            return;
        }
        var target_buf: [128]u8 = undefined;
        const render_target = if (statusRankPrefix(clean_msg.min_rank)) |prefix|
            std.fmt.bufPrint(&target_buf, "{c}{s}", .{ prefix, clean_msg.target }) catch clean_msg.target
        else
            clean_msg.target;
        var eff_text = clean_msg.text;
        var nf_text_buf: [default_reply_bytes]u8 = undefined;
        // +V NOCOMICDATA: re-enforce the local channel's comic-chat-DATA ban
        // against a remote sender (the local handleData rejects non-op DATA
        // here with 531; on the receive side we silently drop).
        if (is_data_family and self.world.channelHasExtFlag(clean_msg.target, .nocomicdata) and
            (replica_modes orelse self.relaySenderModes(clean_msg.target, clean_msg.source_nick)).rank() < 2)
        {
            return;
        }
        if (clean_msg.verb != .tagmsg and !is_data_family and
            self.channelEncryptionPolicy(clean_msg.target) != .required and
            self.world.channelHasExtFlag(clean_msg.target, .noformat) and
            color_strip.hasFormatting(clean_msg.text))
        {
            eff_text = stripFormattingPreserveNonEmpty(clean_msg.text, &nf_text_buf);
        }
        var channel_line_buf: [default_reply_bytes]u8 = undefined;
        const channel_line = if (clean_msg.verb == .tagmsg)
            std.fmt.bufPrint(&channel_line_buf, ":{s} TAGMSG {s}\r\n", .{ clean_msg.source_prefix, render_target }) catch return
        else if (is_data_family)
            std.fmt.bufPrint(&channel_line_buf, ":{s} {s} {s} {s} :{s}\r\n", .{ clean_msg.source_prefix, verb, render_target, clean_msg.data_tag, eff_text }) catch return
        else
            std.fmt.bufPrint(&channel_line_buf, ":{s} {s} {s} :{s}\r\n", .{ clean_msg.source_prefix, verb, render_target, eff_text }) catch return;
        var slowmode_send = self.prepareRelaySlowmodeSend(
            clean_msg.target,
            clean_msg.source_nick,
            policy_account,
            replica_modes orelse self.relaySenderModes(clean_msg.target, clean_msg.source_nick),
        ) catch return;
        defer slowmode_send.deinit();
        slowmode_send.commit();
        const relay_rank: u8 = if (speech == .opmoderate) 2 else clean_msg.min_rank;
        if (clean_msg.verb == .tagmsg) {
            const relay_chatter = channelChatterOf(channel_line);
            if (self.world.memberIterator(clean_msg.target)) |*it| {
                var members = it.*;
                while (members.next()) |member| {
                    if (relay_rank != 0) {
                        const mm = self.world.memberModes(clean_msg.target, member.*) orelse continue;
                        if (mm.rank() < relay_rank) continue;
                    }
                    const mid = clientIdFromWorld(member.*);
                    if (self.memberSkipsChatter(mid, relay_chatter)) continue;
                    const mconn = self.connFor(mid) orelse continue;
                    var visible_tags_buf: [irc_line.max_client_tags_raw_len]u8 = undefined;
                    if (clientTagsForSession(&mconn.session, clean_msg.tags, &visible_tags_buf).len == 0) continue;
                    self.deliverTagged(mid, relay_tags, channel_line) catch {};
                }
            }
        } else {
            self.broadcastTagged(clean_msg.target, relay_tags, channel_line, null, .ordinary, relay_rank) catch {};
        }
        // Record the incoming relayed channel message into the CHATHISTORY
        // ring so cross-node CHATHISTORY works: a member reading back on THIS
        // node sees messages authored on a peer, not just locally-originated
        // ones. Gated exactly like the locally-originated record path
        // (`min_rank == 0`, general delivery only): opmoderate / status-
        // prefixed messages are not recorded, and TAGMSG / data-family ride
        // their own history mechanisms. Locally-originated messages never
        // reach here — the relay seen-set drops our own origin_node above.
        if (clean_msg.min_rank == 0 and speech != .opmoderate) {
            if (relay_tags.msgid) |rid| {
                switch (clean_msg.verb) {
                    .privmsg, .notice => {
                        if (stable_event_identity)
                            self.recordHistoryRelayAt(clean_msg.target, clean_msg.source_prefix, rid, verb, eff_text, if (clean_msg.tags.len != 0) clean_msg.tags else null, mesh_clock_mod.MeshClock.physicalOf(clean_msg.hlc))
                        else
                            self.recordHistoryRelay(clean_msg.target, clean_msg.source_prefix, rid, verb, eff_text, if (clean_msg.tags.len != 0) clean_msg.tags else null);
                        if (clean_msg.account.len != 0) self.recordHistoryAuthorAccount(rid, clean_msg.account);
                    },
                    .tagmsg => if (tagmsgHistoryEligible(clean_msg.tags)) {
                        if (stable_event_identity)
                            self.recordHistoryRelayAt(clean_msg.target, clean_msg.source_prefix, rid, "TAGMSG", "", clean_msg.tags, mesh_clock_mod.MeshClock.physicalOf(clean_msg.hlc))
                        else
                            self.recordHistoryRelay(clean_msg.target, clean_msg.source_prefix, rid, "TAGMSG", "", clean_msg.tags);
                    },
                    else => {},
                }
            }
        }
    } else {
        var recipient_id: ?client_model.ClientId = null;
        var recipient_account: ?[]const u8 = null;
        var recipient_token: ?sessions_mod.Token = null;
        var sender_copy_allowed = true;
        var recipient_ids: std.ArrayList(client_model.ClientId) = .empty;
        defer recipient_ids.deinit(self.allocator);
        var sender_ids: std.ArrayList(client_model.ClientId) = .empty;
        defer sender_ids.deinit(self.allocator);
        if (self.world.findNick(clean_msg.target)) |wid| {
            recipient_id = clientIdFromWorld(wid);
            if (self.relayDirectMessagePolicyBlocks(clean_msg, policy_account, recipient_id.?)) {
                // Match the origin-local policy path: SILENCE/+g/+C/+R blocks
                // both recipient delivery and the author's sibling sent-copy.
                sender_copy_allowed = false;
            } else {
                if (self.connFor(recipient_id.?)) |rconn| {
                    recipient_account = rconn.session.account();
                    self.collectAttachedExactTokenClients(recipient_id.?, rconn, &recipient_ids) catch return;
                    if (recipient_account) |account| {
                        if (self.sessions.resumeHandleForClient(account, monitorIdFromClient(recipient_id.?))) |handle| {
                            if (!tokenIsNull(handle.token)) recipient_token = handle.token;
                        }
                    }
                } else {
                    recipient_ids.append(self.allocator, recipient_id.?) catch return;
                }
            }
        }

        // Sender sent-copy mirror: a relay may reach this peer solely through
        // the author's authenticated portable-session route, even when the DM
        // target is not local. Exact token identity, not account/nick affinity,
        // selects that mandatory sent-copy set.
        if (sender_copy_allowed) {
            if (replica_proof) |proof| {
                const sender_is_recipient_token = if (recipient_token) |token|
                    (if (recipient_account) |account|
                        std.ascii.eqlIgnoreCase(account, proof.trusted_account)
                    else
                        false) and std.crypto.timing_safe.eql(sessions_mod.Token, token, proof.token)
                else
                    false;
                if (!sender_is_recipient_token)
                    self.collectAttachedTokenAuthorityClients(proof.trusted_account, proof.token, &sender_ids) catch return;
            }
        }

        // Both complete sets were snapshotted before the first delivery.
        // Congestion/closure of one transport is isolated from every sibling.
        for (recipient_ids.items) |logical_id| self.deliverTagged(logical_id, relay_tags, line) catch {};
        for (sender_ids.items) |logical_id| self.deliverTagged(logical_id, relay_tags, line) catch {};
        const sender_is_recipient_account = if (replica_proof) |proof|
            if (recipient_account) |account| std.ascii.eqlIgnoreCase(proof.trusted_account, account) else false
        else
            false;
        if (sender_copy_allowed and sender_is_recipient_account) {
            if (replica_proof) |proof| self.deliverSessionSyncSiblingsNick(
                proof.trusted_account,
                recipient_token,
                proof.token,
                relay_tags,
                line,
                recipient_id,
                null,
                clean_msg.target,
                clean_msg.source_nick,
            );
        } else if (sender_copy_allowed) {
            if (recipient_account) |account| self.deliverSessionSyncSiblingsNick(
                account,
                recipient_token,
                null,
                relay_tags,
                line,
                recipient_id,
                null,
                clean_msg.target,
                null,
            );
            if (replica_proof) |proof| self.deliverSessionSyncSiblingsNick(
                proof.trusted_account,
                proof.token,
                null,
                relay_tags,
                line,
                recipient_id,
                null,
                clean_msg.source_nick,
                null,
            );
        }

        // Store a remote PRIVMSG under the same account-canonical DM key the
        // origin uses, but only when BOTH identities are locally proven. The
        // recipient account comes from the local session. The sender account
        // comes either from an authenticated portable-replica route or from a
        // residence-verified roster row bound to the signed-prefix nick and
        // origin node. The relay's mutable `account` field alone never creates
        // or selects `$dm:acct` history; ambiguity/missing proof skips storage.
        if (clean_msg.verb == .privmsg and origin_auth == .verified) {
            const sender_account: ?[]const u8 = if (replica_proof) |proof|
                proof.trusted_account
            else
                self.trustedRemoteAccountAtNode(clean_msg.source_nick, clean_msg.origin_node);
            if (sender_account) |sa| if (recipient_account) |ra| if (relay_tags.msgid) |rid| {
                var dm_key_buf: [320]u8 = undefined;
                if (dmHistoryKey(clean_msg.source_nick, sa, clean_msg.target, ra, &dm_key_buf)) |store_target| {
                    const history_tags: ?[]const u8 = if (clean_msg.tags.len != 0) clean_msg.tags else null;
                    if (stable_event_identity)
                        self.recordHistoryRelayAt(store_target, clean_msg.source_prefix, rid, "PRIVMSG", clean_msg.text, history_tags, mesh_clock_mod.MeshClock.physicalOf(clean_msg.hlc))
                    else
                        self.recordHistoryRelay(store_target, clean_msg.source_prefix, rid, "PRIVMSG", clean_msg.text, history_tags);
                }
            };
        }
    }
    // Legacy MESSAGE is local-delivery-only. Multi-hop propagation is owned
    // exclusively by accepted MESSAGE_V2 exact-wire forwarding.
}

pub fn collectMeshDigestRows(self: anytype, conn: *ConnState, family: mesh_digest_sync.Family, rows: *mesh_digest_sync.Rows) !bool {
    const RowHasher = mesh_digest_sync.RowHasher;
    const link = conn.s2s_secured orelse return false;
    switch (family) {
        .membership => {
            var cit = self.world.channelIterator();
            while (cit.next()) |cv| {
                var members = self.world.memberIterator(cv.name) orelse continue;
                while (members.next()) |member| {
                    const mconn = self.connFor(clientIdFromWorld(member.*)) orelse continue;
                    if (mconn.s2s != null or mconn.s2s_secured != null) continue;
                    if (mconn.session_mesh_announce_pending) return false;
                    const status: u4 = @truncate((self.world.memberModes(cv.name, member.*) orelse world_model.MemberModes.empty()).bits);
                    var h = RowHasher.init(.membership);
                    h.bytes("member");
                    h.bytes(cv.name);
                    h.bytes(mconn.session.displayName());
                    h.int(status);
                    h.any(membershipIdentityOf(mconn));
                    try addMeshDigestContentRow(rows, &h);
                }
                const lists = [_]struct { tag: []const u8, entries: ?[]const world_model.ListEntry }{
                    .{ .tag = "ban", .entries = self.world.bansOf(cv.name) },
                    .{ .tag = "exempt", .entries = self.world.exemptsOf(cv.name) },
                    .{ .tag = "invex", .entries = self.world.invexOf(cv.name) },
                    .{ .tag = "quiet", .entries = self.world.mutesOf(cv.name) },
                };
                for (lists) |channel_list| {
                    for (channel_list.entries orelse continue) |entry| {
                        var h = RowHasher.init(.membership);
                        h.bytes(channel_list.tag);
                        h.bytes(cv.name);
                        h.any(entry);
                        try addMeshDigestContentRow(rows, &h);
                    }
                }
            }
            for (self.reactors) |*reactor| {
                for (reactor.clients.slots.items) |*slot| {
                    if (!slot.occupied) continue;
                    const mc = &slot.value;
                    if (mc.s2s != null or mc.s2s_secured != null) continue;
                    if (!mc.session.registered()) continue;
                    if (mc.session_mesh_announce_pending) return false;
                    const pnick = mc.session.displayName();
                    if (std.mem.eql(u8, pnick, "*")) continue;
                    var h = RowHasher.init(.membership);
                    h.bytes("presence");
                    h.bytes(pnick);
                    h.any(membershipIdentityOf(mc));
                    // The same stage re-sends this user's WHOIS profile
                    // (`sendOneWhoisProfile`). Hash it at a fixed revision
                    // so only a real profile change (away, modes, idle,
                    // TLS, class, rDNS) changes the row.
                    if (whoisLinkSupportsProfile(conn)) {
                        var whois_buf: [whois_profile.max_encoded_len]u8 = undefined;
                        const wire = self.encodeUserWhois(mc, whoisLinkOperInfo(conn), 1, &whois_buf);
                        h.flag(wire != null);
                        if (wire) |w| {
                            h.bytes(w);
                            // Reserved slot (formerly the legacy-profile
                            // fallback): kept so the row digest stays
                            // byte-identical with older mesh peers.
                            h.optBytes(null);
                        }
                    }
                    try addMeshDigestContentRow(rows, &h);
                }
            }
        },
        .mode_flags => {
            var cit = self.world.channelIterator();
            while (cit.next()) |cv| {
                var h = RowHasher.init(.mode_flags);
                h.bytes(cv.name);
                h.int(self.channelModeFlagBits(cv.name));
                try rows.add(cv.name, 0, h.final());
            }
        },
        .mode_state => {
            var cit = self.world.channelIterator();
            while (cit.next()) |cv| {
                var h = RowHasher.init(.mode_state);
                h.any(self.channelModeStateEvent(cv.name, 0));
                try rows.add(cv.name, 0, h.final());
            }
        },
        .channel_props => {
            var cit = self.world.channelIterator();
            while (cit.next()) |cv| {
                const entity = ircx_prop_store.Entity{ .kind = .channel, .id = cv.name };
                var views: [ircx_prop_store.default_max_props_per_entity]ircx_prop_store.EntryView = undefined;
                const listed = try self.props.listProps(entity, &views);
                for (listed) |entry| {
                    // An unclocked prop is seeded (and then sent) by the
                    // producer; its row differs from any committed one.
                    if (self.channelPropClock(entry.entity.id, entry.key) != null) continue;
                    var h = RowHasher.init(.channel_props);
                    h.bytes("unclocked");
                    h.bytes(entry.value);
                    h.bytes(entry.owner);
                    const key = meshDigestPropKey(entry.entity.id, entry.key);
                    try rows.add(&key, 0, h.final());
                }
            }
            var it = self.channel_prop_clocks.iterator();
            while (it.next()) |entry| {
                const clock = entry.value_ptr;
                var present = clock.present;
                var value: []const u8 = "";
                var owner: []const u8 = clock.owner;
                if (clock.present) {
                    const entity = ircx_prop_store.Entity{ .kind = .channel, .id = clock.channel };
                    if (self.props.getProp(entity, clock.key)) |ev| {
                        value = ev.value;
                        owner = ev.owner;
                    } else |_| {
                        present = false;
                    }
                }
                var h = RowHasher.init(.channel_props);
                h.any(clock.*);
                h.flag(present);
                h.bytes(value);
                h.bytes(owner);
                const key = meshDigestPropKey(clock.channel, clock.key);
                try rows.add(&key, clock.hlc, h.final());
            }
        },
        .entity_props => {
            var it = self.entity_prop_clocks.iterator();
            while (it.next()) |entry| {
                const clock = entry.value_ptr;
                if (isReadMarkerPropKey(clock.key)) continue;
                if (clock.kind == .user and account_identity.isReservedNamespace(clock.key)) continue;
                var present = clock.present;
                var value: []const u8 = "";
                var owner: []const u8 = clock.owner;
                if (clock.present) {
                    const entity = ircx_prop_store.Entity{ .kind = clock.kind.toStoreKind(), .id = clock.entity };
                    if (self.props.getProp(entity, clock.key)) |ev| {
                        value = ev.value;
                        owner = ev.owner;
                    } else |_| {
                        present = false;
                    }
                }
                var h = RowHasher.init(.entity_props);
                h.bytes("prop");
                h.any(clock.*);
                h.flag(present);
                h.bytes(value);
                h.bytes(owner);
                const key = meshDigestEntityPropKey(clock.kind, clock.entity, clock.key);
                try rows.add(&key, clock.hlc, h.final());
            }
            if (!self.read_marker_unavailable and link.supportsReadMarkers()) {
                var markers = self.read_marker_facts.iterator();
                while (markers.next()) |entry| {
                    var h = RowHasher.init(.entity_props);
                    h.bytes("read-marker");
                    h.bytes(entry.value_ptr.*);
                    const key = meshDigestReadMarkerKey(entry.key_ptr.*);
                    try rows.add(&key, 0, h.final());
                }
            }
        },
        .topics => {
            var cit = self.world.channelIterator();
            while (cit.next()) |cv| {
                const info = self.world.topicInfo(cv.name) orelse continue;
                if (info.text.len == 0) continue;
                var h = RowHasher.init(.topics);
                h.bytes(cv.name);
                h.bytes(info.text);
                h.bytes(info.setter);
                h.any(info.set_at);
                try rows.add(cv.name, 0, h.final());
            }
        },
        .opers => {
            if (self.meshSignKey() == null) return true;
            const me = protocol_inventory.currentServerName();
            var it = self.oper_grants.liveIterator(self.grantNowU64());
            while (it.next()) |fields| {
                if (!std.ascii.eqlIgnoreCase(fields.issuer_node, me)) continue;
                if (fields.privilege_bits == 0) continue;
                var h = RowHasher.init(.opers);
                h.any(fields);
                const key = meshDigestOperKey(fields.account);
                try rows.add(&key, fields.incarnation, h.final());
            }
        },
        .wards => {
            if (!link.established()) return true;
            const now = platform.realtimeMillis();
            for (self.warden.all()) |w| {
                if (w.scope != .mesh) continue;
                var h = RowHasher.init(.wards);
                h.bytes("ward");
                h.any(w);
                try addMeshDigestContentRow(rows, &h);
            }
            for (self.warden.allTombstones()) |t| {
                if (t.isExpired(now)) continue;
                var h = RowHasher.init(.wards);
                h.bytes("tombstone");
                h.any(t);
                try addMeshDigestContentRow(rows, &h);
            }
        },
        .access_entries => {
            if (!link.established() or !link.supportsAccessEventV1()) return true;
            const identity = self.config.node_identity orelse return true;
            const local_node = identity.shortId();
            if (local_node == 0) return true;
            const now = self.accessNowSeconds();
            for (self.access.entries.items) |entry| {
                if (entry.origin_node != local_node) continue;
                if (entry.expires_at) |expires_at| {
                    if (now >= expires_at) continue;
                }
                var h = RowHasher.init(.access_entries);
                h.bytes("entry");
                h.any(entry);
                const key = meshDigestAccessKey("entry", true, entry.origin_node, entry.channel, entry.level, entry.mask);
                try rows.add(&key, entry.hlc, h.final());
            }
            for (self.access.tombstones.items) |marker| {
                if (marker.origin_node != local_node) continue;
                var h = RowHasher.init(.access_entries);
                h.bytes("tombstone");
                h.any(marker);
                const key = meshDigestAccessKey("tombstone", false, marker.origin_node, marker.channel, marker.level, marker.mask);
                try rows.add(&key, marker.hlc, h.final());
            }
            var foreign = self.access.signedFacts(now);
            while (foreign.next()) |fact| {
                if (fact.origin_node == local_node) continue;
                if (fact.present and now -| fact.hlc / 1000 >= self.access.tombstone_ttl_seconds) continue;
                var h = RowHasher.init(.access_entries);
                h.bytes("foreign");
                h.any(fact);
                const key = meshDigestAccessKey("foreign", fact.present, fact.origin_node, fact.channel, fact.level, fact.mask);
                try rows.add(&key, fact.hlc, h.final());
            }
        },
        .clones => {
            if (self.config.max_clones_per_ip_net == 0) return true;
            var it = self.mesh_clones.localIterator();
            while (it.next()) |e| {
                var h = RowHasher.init(.clones);
                h.int(e.key_ptr.*);
                h.int(e.value_ptr.*);
                try addMeshDigestContentRow(rows, &h);
            }
        },
        .keytrans => {
            // The producer emits nothing to a peer without the extension.
            if (!link.supportsKeyTransHead()) return true;
            var buf: [key_transparency.head_wire_len]u8 = undefined;
            const wire = self.localKeyTransHeadWire(&buf) orelse return true;
            var h = RowHasher.init(.keytrans);
            h.bytes(wire);
            try addMeshDigestContentRow(rows, &h);
        },
    }
    return true;
}

/// Queue the digest of the family stage just encoded, ordered right
/// after its records, so the peer records exactly what it now holds. A
/// family that cannot be digested sends an invalidating commit so the
/// peer never keeps an older digest for it. False only when queueing
/// failed; the caller then retries the whole (idempotent) family.
///
/// Only passes started by a DIGEST_NEED commit. Establishment, RESYNC,
/// Helix-resume and fallback bursts stay byte-identical to the pre-M03
/// wire; the first answered round after them finds an empty book and
/// needs every family, which is the full burst the periodic cadence
/// would have sent anyway, and its commits seed the book.
pub fn emitMeshDigestCommit(self: anytype, conn: *ConnState, family: mesh_digest_sync.Family) bool {
    const link = meshDigestLink(conn) orelse return true;
    const state = link.digest_sync orelse return true;
    if (!state.plan_active) return true;
    const digest = self.meshDigestFamily(conn, family);
    const commit = mesh_digest_sync.Commit{
        .id = @backingInt(family),
        .digest = digest,
        .buckets = if (digest) |d| mesh_digest_sync.commitCarriesBuckets(family, d.entry_count) else false,
    };
    var buf: [mesh_digest_sync.max_commit_len]u8 = undefined;
    const body = mesh_digest_sync.encodeCommit(&commit, &buf) catch return false;
    link.sendDigestFrame(.DIGEST_COMMIT, body) catch return false;
    return true;
}

/// Before encoding one stage of a digest-gated burst: false when the peer
/// already holds the family (skip it); true to encode it, with a bucket
/// filter installed for a bucket-scoped family the peer held earlier.
/// Bursts not started from a DIGEST_NEED always encode every family.
pub fn prepareMeshDigestStage(self: anytype, conn: *ConnState, family: mesh_digest_sync.Family) bool {
    const link = conn.s2s_secured orelse return true;
    const state = link.digest_sync orelse return true;
    state.active_family = null;
    if (!state.plan_active) return true;
    if (!state.plan.sends(family)) {
        // A skipped stage still runs the side effects its producer
        // performs besides emitting rows: membership drives the
        // guest-presence side channel (own retry and frontier state);
        // opers mints a grant for a live local oper that lacks one (the
        // mint broadcasts it and changes the next opers digest).
        switch (family) {
            .membership => self.driveMeshBurstGuestPresence(conn),
            .opers => if (self.meshSignKey() != null) self.mintMissingLocalOperGrants(self.grantNowU64()),
            else => {},
        }
        return false;
    }
    const prev = state.plan.prevFor(family) orelse return true;
    const current = self.meshDigestFamily(conn, family) orelse return true;
    state.active_family = family;
    state.active_buckets = mesh_digest_sync.differingBuckets(prev, &current);
    return true;
}

pub fn clearMeshDigestStageFilter(conn: *ConnState) void {
    const link = conn.s2s_secured orelse return;
    const state = link.digest_sync orelse return;
    state.active_family = null;
}
