// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Mesh replication of public user METADATA (USER_METADATA frame 0x35).
//!
//! A node publishes its own users' public keys; every node keeps the keys of
//! remote users in `remote_user_metadata` (last writer wins by revision, with
//! tombstones), relays accepted changes once, and serves them to local
//! subscribers (JOIN sync, change fan-out) and to METADATA GET/LIST. Only
//! users present in the authenticated mesh roster (i.e. in at least one
//! channel) are cached; a periodic sweep drops departed users.
//!
//! A peer that has not answered the `onyx-xcap-user-metadata-1?` probe is
//! never sent the frame, so mixed-version meshes keep working (the old node
//! simply sees no remote metadata).

const std = @import("std");
const server_mod = @import("../server.zig");
const user_metadata_event = @import("../../proto/user_metadata_event.zig");
const metadata_store = server_mod.metadata_store;

const ConnState = server_mod.ConnState;
const slotClientId = server_mod.LinuxServer.slotClientId;
const remote_whois_sync = @import("remote_whois_sync.zig");

pub fn linkSupports(peer: *ConnState) bool {
    if (peer.s2s_secured) |link| return link.supportsUserMetadata();
    if (peer.s2s) |link| return link.supportsUserMetadata();
    return false;
}

fn sendWire(peer: *ConnState, wire: []const u8) bool {
    if (peer.s2s_secured) |link| {
        link.sendUserMetadata(wire) catch return false;
        return true;
    }
    if (peer.s2s) |link| {
        link.sendUserMetadata(wire) catch return false;
        return true;
    }
    return false;
}

/// Send `wire` to every capable active mesh peer except `except`, flushing
/// each link (same reactor discipline as WHOIS profile publication).
fn emitToPeers(self: anytype, wire: []const u8, except: ?*ConnState) void {
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items, 0..) |*slot, i| {
            if (!slot.occupied) continue;
            const peer = &slot.value;
            if (except) |skip| if (peer == skip) continue;
            if (!peer.isActiveMeshPeer() or !linkSupports(peer)) continue;
            if (!sendWire(peer, wire)) continue;
            const pid = slotClientId(reactor, i, slot.gen);
            if (peer.s2s_secured) |link| {
                _ = self.flushSecuredS2sOutboundTo(pid, link);
            } else if (peer.s2s) |link| {
                self.flushS2sOutboundTo(pid, link.outbound()) catch continue;
                link.clearOutbound();
            }
        }
    }
}

fn localPublisher(conn: *ConnState) ?[]const u8 {
    if (conn.s2s != null or conn.s2s_secured != null) return null;
    if (!conn.session.registered()) return null;
    const nick = conn.session.displayName();
    if (nick.len == 0 or std.mem.eql(u8, nick, "*")) return null;
    if (!user_metadata_event.nickOk(nick)) return null;
    return nick;
}

fn encodeKey(self: anytype, nick: []const u8, key: []const u8, value: ?[]const u8, out: []u8) ?[]const u8 {
    return user_metadata_event.encode(.{
        .present = value != null,
        .origin_node = self.config.node_id,
        .revision = self.nextMeshHlc(),
        .nick = nick,
        .key = key,
        .value = value orelse "",
    }, out) catch null;
}

/// Publish one change to a local user's own key. `value` null clears it. A
/// key that is not public is replicated as a clear when it was public before.
pub fn publishKey(self: anytype, conn: *ConnState, key: []const u8, value: ?[]const u8, visibility: metadata_store.Visibility, was_public: bool) void {
    const nick = localPublisher(conn) orelse return;
    const public = visibility == .public;
    if (!public and !was_public) return;
    var buf: [user_metadata_event.max_encoded_len]u8 = undefined;
    const wire = encodeKey(self, nick, key, if (public) value else null, &buf) orelse return;
    emitToPeers(self, wire, null);
}

/// Publish every public key a local user currently holds (after login
/// restore, NICK, or the user's first channel JOIN).
pub fn publishAll(self: anytype, conn: *ConnState) void {
    const nick = localPublisher(conn) orelse return;
    var views: [64]metadata_store.EntryView = undefined;
    const all = self.metadata.list(nick, &views) catch return;
    for (all) |ev| {
        if (ev.visibility != .public) continue;
        var buf: [user_metadata_event.max_encoded_len]u8 = undefined;
        const wire = encodeKey(self, nick, ev.key, ev.value, &buf) orelse continue;
        emitToPeers(self, wire, null);
    }
}

/// One local user's public keys on an already-open membership burst. Must not
/// flush: the burst commits its stage as one family.
pub fn sendUserTo(self: anytype, peer: *ConnState, user: *ConnState) bool {
    if (!linkSupports(peer)) return true;
    const nick = localPublisher(user) orelse return true;
    var views: [64]metadata_store.EntryView = undefined;
    const all = self.metadata.list(nick, &views) catch return true;
    for (all) |ev| {
        if (ev.visibility != .public) continue;
        var buf: [user_metadata_event.max_encoded_len]u8 = undefined;
        const wire = encodeKey(self, nick, ev.key, ev.value, &buf) orelse continue;
        if (!sendWire(peer, wire)) return false;
    }
    return true;
}

/// Ready edge: a peer just answered the probe; send it every local user's keys.
pub fn publishLocalTo(self: anytype, peer: *ConnState) void {
    if (!peer.isActiveMeshPeer() or !linkSupports(peer)) return;
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied) continue;
            if (!sendUserTo(self, peer, &slot.value)) {
                _ = self.flushMeshBurstStage(peer);
                return;
            }
        }
    }
    _ = self.flushMeshBurstStage(peer);
}

/// Take, verify, cache, relay and fan out received USER_METADATA records.
pub fn drain(self: anytype, conn: *ConnState, link: anytype) void {
    if (!conn.ownsActiveMeshLink(link)) return;
    const payloads = link.takeUserMetadata() catch null;
    if (payloads) |taken| {
        defer {
            for (taken) |payload| self.allocator.free(payload);
            if (taken.len != 0) self.allocator.free(taken);
        }
        for (taken) |payload| applyOne(self, conn, payload);
    }
    if (link.takeUserMetadataLost()) {
        server_mod.srvLog("onyx-server: USER_METADATA receive queue overflowed; the next burst repairs it\n", .{});
    }
    if (link.takeUserMetadataReady()) publishLocalTo(self, conn);
}

fn applyOne(self: anytype, source: *ConnState, payload: []const u8) void {
    const rec = user_metadata_event.decode(payload) orelse return;
    if (rec.visibility != .public) return;
    // Our own users are authoritative here; a reflected record is ignored.
    if (rec.origin_node == self.config.node_id) return;
    if (self.nickIsLiveLocal(rec.nick)) return;
    if (!remote_whois_sync.remoteRosterSubjectPresent(self, rec.origin_node, rec.nick)) return;
    const before: ?[]const u8 = if (self.remote_user_metadata.getFrom(rec.origin_node, rec.nick, rec.key)) |v| v.value else null;
    const same_value = if (before) |b| rec.present and std.mem.eql(u8, b, rec.value) else !rec.present;
    const outcome = self.remote_user_metadata.applyRecord(rec) catch return;
    if (!outcome.changed()) return;
    emitToPeers(self, payload, source);
    // Refreshed revisions of an unchanged value are relayed (convergence) but
    // not shown to clients again.
    if (same_value) return;
    switch (outcome) {
        .set => self.notifyRemoteMetadataChange(rec.nick, rec.key, rec.value),
        .cleared => self.notifyRemoteMetadataChange(rec.nick, rec.key, null),
        else => {},
    }
}

/// Live public value of a remote user's key, if cached.
pub fn remoteValue(self: anytype, nick: []const u8, key: []const u8) ?[]const u8 {
    if (self.nickIsLiveLocal(nick)) return null;
    const view = self.remote_user_metadata.get(nick, key) orelse return null;
    return view.value;
}

fn inRoster(srv: anytype, node: u64, nick: []const u8) bool {
    return remote_whois_sync.remoteRosterSubjectPresent(srv, node, nick);
}

/// A remote nick left a channel or the network: drop its cached rows on any
/// node it is no longer in the roster for. Touches only that nick.
pub fn forgetIfDeparted(self: anytype, nick: []const u8) void {
    if (self.remote_user_metadata.userCount() == 0) return;
    _ = self.remote_user_metadata.pruneNick(nick, self, struct {
        fn keep(srv: @TypeOf(self), node: u64, n: []const u8) bool {
            return inRoster(srv, node, n);
        }
    }.keep);
}

/// A remote user renamed on `node`: its old nick's rows are gone, and rows
/// left under the new nick belonged to a previous holder (the user re-sends
/// its own keys after the NICK), so neither may be shown for it.
pub fn forgetRename(self: anytype, node: u64, old: []const u8, new: []const u8) void {
    if (self.remote_user_metadata.userCount() == 0) return;
    _ = self.remote_user_metadata.removeUser(node, new);
    if (!std.ascii.eqlIgnoreCase(old, new)) _ = self.remote_user_metadata.removeUser(node, old);
}

/// Full sweep for anything the event-driven paths missed (netsplit, stale
/// roster expiry), at most once a minute.
pub fn pruneDepartedThrottled(self: anytype, now_ms: i64) void {
    if (self.remote_user_metadata.userCount() == 0) return;
    if (self.remote_user_metadata_swept_ms != 0 and now_ms - self.remote_user_metadata_swept_ms < 60_000) return;
    self.remote_user_metadata_swept_ms = now_ms;
    _ = self.remote_user_metadata.pruneUsers(self, struct {
        fn keep(srv: @TypeOf(self), node: u64, nick: []const u8) bool {
            return inRoster(srv, node, nick);
        }
    }.keep);
}
