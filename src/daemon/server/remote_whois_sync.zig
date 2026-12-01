// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Remote WHOIS synchronization and cross-node identity presentation helpers.
//! Extracted from `server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");

const ConnState = server_mod.ConnState;
const PendingRemoteHostRecord = server_mod.PendingRemoteHostRecord;
const PreparedAttachmentDeliveryBatch = server_mod.LinuxServer.PreparedAttachmentDeliveryBatch;
const RemotePublicHost = server_mod.RemotePublicHost;
const RemotePublicHostView = server_mod.RemotePublicHostView;
const RemoteVisibleKey = server_mod.RemoteVisibleKey;
const RemoteVisibleKeyContext = server_mod.RemoteVisibleKeyContext;
const RemoteVisibleMap = server_mod.RemoteVisibleMap;
const RemoteVisibleProjection = server_mod.RemoteVisibleProjection;
const RemoteWhoisProfile = server_mod.RemoteWhoisProfile;
const RingFdToken = server_mod.RingFdToken;
const appendToConn = server_mod.appendToConn;
const attachment_delivery_spool = server_mod.attachment_delivery_spool;
const buildGeoWhois = server_mod.buildGeoWhois;
const certfp = server_mod.certfp;
const chghost = server_mod.chghost;
const clientIdFromMonitor = server_mod.clientIdFromMonitor;
const clientIdFromWorld = server_mod.clientIdFromWorld;
const client_model = server_mod.client_model;
const cloak = server_mod.cloak;
const default_host = server_mod.default_host;
const default_reply_bytes = server_mod.default_reply_bytes;
const filterWhoisModeText = server_mod.filterWhoisModeText;
const helix_live = server_mod.helix_live;
const idFromToken = server_mod.idFromToken;
const init = server_mod.LinuxServer.init;
const irc_line = server_mod.irc_line;
const lockSpin = server_mod.lockSpin;
const lookupPhysicalClientRemap = server_mod.LinuxServer.lookupPhysicalClientRemap;
const matchCtx = server_mod.LinuxServer.matchCtx;
const max_remote_whois_profiles = server_mod.max_remote_whois_profiles;
const message_relay = server_mod.message_relay;
const monitor = server_mod.monitor;
const monitorIdFromClient = server_mod.monitorIdFromClient;
const parseGeoIp = server_mod.LinuxServer.parseGeoIp;
const platform = server_mod.platform;
const profileAway = server_mod.profileAway;
const profileModesOk = server_mod.profileModesOk;
const profileToken = server_mod.profileToken;
const query_who_cmd = server_mod.LinuxServer.query_who_cmd;
const rdns = server_mod.rdns;
const remote_presentation_snapshot = server_mod.remote_presentation_snapshot;
const ringTokenEql = server_mod.ringTokenEql;
const s2s_peer_mod = server_mod.s2s_peer_mod;
const secured_s2s_link = server_mod.secured_s2s_link;
const slotClientId = server_mod.LinuxServer.slotClientId;
const srvLog = server_mod.srvLog;
const stale_member_ttl_ms = server_mod.stale_member_ttl_ms;
const websocket = server_mod.websocket;
const whois = server_mod.whois;
const whois_profile = server_mod.whois_profile;
const whois_profile_refresh_ms = server_mod.whois_profile_refresh_ms;
const world_model = server_mod.world_model;
const world_projection = server_mod.world_projection;

pub fn deinitRemoteWhoisProfiles(self: anytype) void {
    var it = self.remote_whois_profiles.iterator();
    while (it.next()) |entry| entry.value_ptr.deinit(self.allocator);
    var keys = self.remote_whois_profiles.keyIterator();
    while (keys.next()) |key| self.allocator.free(key.*);
    self.remote_whois_profiles.deinit(self.allocator);
}

pub fn remoteWhoisProfile(self: anytype, nick: []const u8, origin_node: u64) ?*RemoteWhoisProfile {
    var key_buf: [whois_profile.max_nick_len]u8 = undefined;
    if (nick.len == 0 or nick.len > key_buf.len) return null;
    const key = std.ascii.lowerString(key_buf[0..nick.len], nick);
    const slot = self.remote_whois_profiles.getPtr(key) orelse return null;
    if (origin_node != 0 and slot.origin_node != 0 and slot.origin_node != origin_node) return null;
    if ((slot.flags & whois_profile.flag_present) == 0) return null;
    return slot;
}

pub fn dupeProfileText(self: anytype, bytes: []const u8) ?[]u8 {
    if (bytes.len == 0) return &.{};
    return self.allocator.dupe(u8, bytes) catch null;
}

pub fn copyWhoisProfile(self: anytype, view: whois_profile.View) ?RemoteWhoisProfile {
    var profile = RemoteWhoisProfile{
        .origin_node = view.origin_node,
        .revision_ms = view.revision_ms,
        .signon_unix = view.signon_unix,
        .last_active_unix = view.last_active_unix,
        .flags = view.flags,
    };
    const cipher = dupeProfileText(self, view.cipher) orelse {
        profile.deinit(self.allocator);
        return null;
    };
    profile.cipher = cipher;
    const away = dupeProfileText(self, view.away_text) orelse {
        profile.deinit(self.allocator);
        return null;
    };
    profile.away = away;
    const rdns_text = dupeProfileText(self, view.rdns) orelse {
        profile.deinit(self.allocator);
        return null;
    };
    profile.rdns = rdns_text;
    const modes = dupeProfileText(self, view.modes) orelse {
        profile.deinit(self.allocator);
        return null;
    };
    profile.modes = modes;
    const class_name = dupeProfileText(self, view.class_name) orelse {
        profile.deinit(self.allocator);
        return null;
    };
    profile.class_name = class_name;
    return profile;
}

/// Accept a verified WHOIS_PROFILE payload. Equal or older revisions are
/// dropped. A departure with no stored row is not forwarded. The table
/// fails closed at its cap instead of evicting a live profile.
pub fn storeWhoisProfile(self: anytype, payload: []const u8) bool {
    const view = whois_profile.decode(payload) orelse return false;
    var key_buf: [whois_profile.max_nick_len]u8 = undefined;
    const key = std.ascii.lowerString(key_buf[0..view.nick.len], view.nick);
    if (!view.present()) {
        const slot = self.remote_whois_profiles.getPtr(key) orelse return false;
        if (view.revision_ms <= slot.revision_ms) return false;
        if (self.remote_whois_profiles.fetchRemove(key)) |removed| {
            self.allocator.free(removed.key);
            var dropped = removed.value;
            dropped.deinit(self.allocator);
        }
        return true;
    }
    if (self.remote_whois_profiles.getPtr(key) == null and
        self.remote_whois_profiles.count() >= max_remote_whois_profiles)
    {
        return false;
    }
    var copy = copyWhoisProfile(self, view) orelse return false;
    const gop = self.remote_whois_profiles.getOrPut(self.allocator, key) catch {
        copy.deinit(self.allocator);
        return false;
    };
    if (gop.found_existing) {
        if (view.revision_ms <= gop.value_ptr.revision_ms) {
            copy.deinit(self.allocator);
            return false;
        }
        gop.value_ptr.deinit(self.allocator);
        gop.value_ptr.* = copy;
        return true;
    }
    const owned_key = self.allocator.dupe(u8, key) catch {
        copy.deinit(self.allocator);
        _ = self.remote_whois_profiles.remove(key);
        return false;
    };
    gop.key_ptr.* = owned_key;
    gop.value_ptr.* = copy;
    return true;
}

pub fn whoisUnix(self: anytype, mono_ms: i64) u64 {
    const age_ms = @max(@as(i64, 0), self.nowMs() - mono_ms);
    const unix_ms = platform.realtimeMillis() - age_ms;
    if (unix_ms <= 0) return 0;
    return @intCast(@divTrunc(unix_ms, 1000));
}

pub fn checkedWhoisRevision(previous: u64, wall_ms: i64) !u64 {
    const successor = std.math.add(u64, previous, 1) catch return error.WhoisRevisionExhausted;
    const revision = @max(successor, if (wall_ms > 0) @as(u64, @intCast(wall_ms)) else 0);
    // Keep a strictly greater value available for a later profile/gone
    // transition in the same existing revision domain.
    if (revision == std.math.maxInt(u64)) return error.WhoisRevisionExhausted;
    return revision;
}

pub fn nextWhoisRevision(_: anytype, conn: *ConnState) !u64 {
    const revision = try checkedWhoisRevision(conn.whois_profile_revision, platform.realtimeMillis());
    conn.whois_profile_revision = revision;
    return revision;
}

pub const WhoisProfileWires = struct {
    full: []const u8,
    legacy: ?[]const u8 = null,
};

pub fn encodeUserWhois(
    self: anytype,
    conn: *ConnState,
    include_rdns: bool,
    revision: u64,
    out: []u8,
) ?[]const u8 {
    return encodeUserWhoisVariant(self, conn, include_rdns, revision, out, false);
}

pub fn encodeUserWhoisPair(
    self: anytype,
    conn: *ConnState,
    include_rdns: bool,
    revision: u64,
    full_out: []u8,
    legacy_out: []u8,
) ?WhoisProfileWires {
    const full = encodeUserWhoisVariant(self, conn, include_rdns, revision, full_out, false) orelse return null;
    if (!conn.tls_rx_offloaded) return .{ .full = full };
    const legacy = encodeUserWhoisVariant(self, conn, include_rdns, revision, legacy_out, true) orelse return null;
    return .{ .full = full, .legacy = legacy };
}

pub fn encodeUserWhoisVariant(
    self: anytype,
    conn: *ConnState,
    include_rdns: bool,
    revision: u64,
    out: []u8,
    omit_rx: bool,
) ?[]const u8 {
    const nick = conn.session.displayName();
    var modes_buf: [whois_profile.max_modes_len]u8 = undefined;
    const raw_modes = conn.session.umodeString(&modes_buf);
    const modes = if (raw_modes.len <= whois_profile.max_modes_len and profileModesOk(raw_modes)) raw_modes else "";
    var rdns_buf: [whois_profile.max_rdns_len]u8 = undefined;
    var rdns_name: []const u8 = "";
    var rdns_confirmed = true;
    if (include_rdns) {
        if (self.config.rdns) |res| {
            if (conn.peer_addr) |paddr| {
                if (res.lookupObserved(paddr, &rdns_buf)) |seen| {
                    const token = profileToken(seen.name, whois_profile.max_rdns_len);
                    if (token.len != 0) {
                        rdns_name = token;
                        rdns_confirmed = seen.confirmed;
                    }
                } else {
                    res.request(paddr);
                }
            }
        }
    }
    var class_name: []const u8 = "";
    if (self.config.class_registry) |*reg| {
        const name = reg.classFor(matchCtx(conn)).name;
        const token = profileToken(name, whois_profile.max_class_len);
        if (token.len != 0) {
            class_name = token;
        }
    }
    var cipher: []const u8 = "";
    if (conn.is_tls) {
        if (conn.session.tls_cipher) |name| {
            cipher = profileToken(name, whois_profile.max_cipher_len);
        }
    }
    var away_text: []const u8 = "";
    var away = false;
    if (conn.session.awayMessage()) |text| {
        away = true;
        away_text = profileAway(text);
    }
    const signon = whoisUnix(self, conn.connected_at_ms);
    var last_active = if (conn.last_message_ms == 0) signon else whoisUnix(self, conn.last_message_ms);
    if (last_active == 0) {
        last_active = signon;
    }
    const wire = whois_profile.encode(.{
        .present = true,
        .tls = conn.is_tls,
        .ktls_tx = conn.tls_tx_offloaded,
        .ktls_rx = conn.tls_rx_offloaded and !omit_rx,
        .bot = conn.session.isBot(),
        .regonly = conn.session.umodes.contains(.regonly_pm),
        .callerid = conn.session.umodes.contains(.callerid),
        .common_chan = conn.session.umodes.contains(.common_chan),
        .tls_only = conn.session.umodes.contains(.tls_only_pm),
        .no_invite = conn.session.umodes.contains(.no_invite),
        .hide_idle = conn.session.umodes.contains(.hide_idle),
        .hide_chans = conn.session.umodes.contains(.hide_chans),
        .away = away,
        .has_rdns = rdns_name.len != 0,
        .rdns_unconfirmed = rdns_name.len != 0 and !rdns_confirmed,
        .hide_oper = conn.session.umodes.contains(.hide_oper),
        .websocket = conn.ws != null,
        .signon_unix = signon,
        .last_active_unix = last_active,
        .revision_ms = revision,
        .origin_node = self.config.node_id,
        .nick = nick,
        .cipher = cipher,
        .away_text = away_text,
        .rdns = rdns_name,
        .modes = modes,
        .class_name = class_name,
    }, out) catch return null;
    return wire;
}

pub fn whoisLinkSupportsProfile(peer: *ConnState) bool {
    if (peer.s2s_secured) |link| return link.supportsWhoisProfile();
    if (peer.s2s) |link| return link.supportsWhoisProfile();
    return false;
}

pub fn whoisLinkOperInfo(peer: *ConnState) bool {
    const link = peer.s2s_secured orelse return false;
    return link.supportsMemberOperInfo();
}

pub fn sendWhoisWire(peer: *ConnState, wire: []const u8) bool {
    if (peer.s2s_secured) |link| {
        link.sendWhoisProfile(wire) catch return false;
        return true;
    }
    if (peer.s2s) |link| {
        link.sendWhoisProfile(wire) catch return false;
        return true;
    }
    return false;
}

pub fn sendWhoisWires(peer: *ConnState, wires: WhoisProfileWires) bool {
    // Send the current encoding first. A current peer stores it and then
    // drops the same-revision legacy fallback; an older peer drops the
    // version 2 encoding and stores the version 1 fallback instead.
    if (!sendWhoisWire(peer, wires.full)) return false;
    if (wires.legacy) |legacy| return sendWhoisWire(peer, legacy);
    return true;
}

pub fn emitWhoisToPeers(self: anytype, wires_rdns: WhoisProfileWires, wires_plain: WhoisProfileWires) void {
    // Client commands run on the socket's own reactor. The mesh link and its
    // send buffer live on reactor 0. Encoding into the link buffer is safe
    // under the completion world lock; paging that ciphertext into a SendQ
    // or submitting it on this shard's ring is not. A foreign shard wakes
    // the owner and leaves the records in the link.
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items, 0..) |*slot, i| {
            if (!slot.occupied) continue;
            const peer = &slot.value;
            if (!peer.isActiveMeshPeer() or !whoisLinkSupportsProfile(peer)) continue;
            const wires = if (whoisLinkOperInfo(peer)) wires_rdns else wires_plain;
            if (!sendWhoisWires(peer, wires)) continue;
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

pub fn publishWhoisProfile(self: anytype, conn: *ConnState, force: bool) void {
    if (conn.s2s != null or conn.s2s_secured != null) return;
    if (!conn.session.registered()) return;
    const nick = conn.session.displayName();
    if (nick.len == 0 or std.mem.eql(u8, nick, "*")) return;
    const now = self.nowMs();
    if (!force and conn.whois_profile_sent_ms != 0 and now - conn.whois_profile_sent_ms < whois_profile_refresh_ms) return;
    const revision = self.nextWhoisRevision(conn) catch {
        srvLog("onyx-server: WHOIS publication refused: revision exhausted\n", .{});
        return;
    };
    var with_rdns: [whois_profile.max_encoded_len]u8 = undefined;
    var with_rdns_legacy: [whois_profile.max_encoded_len]u8 = undefined;
    var plain: [whois_profile.max_encoded_len]u8 = undefined;
    var plain_legacy: [whois_profile.max_encoded_len]u8 = undefined;
    const wires_rdns = encodeUserWhoisPair(self, conn, true, revision, &with_rdns, &with_rdns_legacy) orelse return;
    const wires_plain = encodeUserWhoisPair(self, conn, false, revision, &plain, &plain_legacy) orelse return;
    conn.whois_profile_sent_ms = now;
    emitWhoisToPeers(self, wires_rdns, wires_plain);
}

pub fn publishWhoisGone(self: anytype, conn: *ConnState, nick: []const u8) void {
    if (nick.len == 0 or std.mem.eql(u8, nick, "*") or !whois_profile.nickOk(nick)) return;
    const revision = self.nextWhoisRevision(conn) catch {
        srvLog("onyx-server: WHOIS publication refused: revision exhausted\n", .{});
        return;
    };
    var buf: [whois_profile.max_encoded_len]u8 = undefined;
    const wire = whois_profile.encode(.{
        .present = false,
        .nick = nick,
        .revision_ms = revision,
        .origin_node = self.config.node_id,
    }, &buf) catch return;
    emitWhoisToPeers(self, .{ .full = wire }, .{ .full = wire });
}

/// One local user's profile on an already-open membership burst. The burst
/// flushes the stage; this must not, or a partial family would commit early.
pub fn sendOneWhoisProfile(self: anytype, peer: *ConnState, user: *ConnState) bool {
    if (!whoisLinkSupportsProfile(peer)) return true;
    const revision = self.nextWhoisRevision(user) catch {
        srvLog("onyx-server: WHOIS burst refused: revision exhausted\n", .{});
        return false;
    };
    var buf: [whois_profile.max_encoded_len]u8 = undefined;
    var legacy_buf: [whois_profile.max_encoded_len]u8 = undefined;
    const wires = encodeUserWhoisPair(self, user, whoisLinkOperInfo(peer), revision, &buf, &legacy_buf) orelse return true;
    if (!sendWhoisWires(peer, wires)) return false;
    user.whois_profile_sent_ms = self.nowMs();
    return true;
}

pub fn publishLocalWhoisProfilesTo(self: anytype, peer: *ConnState) void {
    if (!peer.isActiveMeshPeer() or !whoisLinkSupportsProfile(peer)) return;
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied) continue;
            const user = &slot.value;
            if (user.s2s != null or user.s2s_secured != null) continue;
            if (!user.session.registered()) continue;
            const nick = user.session.displayName();
            if (nick.len == 0 or std.mem.eql(u8, nick, "*")) continue;
            if (!sendOneWhoisProfile(self, peer, user)) {
                _ = self.flushMeshBurstStage(peer);
                return;
            }
        }
    }
    _ = self.flushMeshBurstStage(peer);
}

pub fn relayWhoisProfile(self: anytype, view: whois_profile.View, source: *ConnState) void {
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied) continue;
            const peer = &slot.value;
            if (peer == source or !peer.isActiveMeshPeer() or !whoisLinkSupportsProfile(peer)) continue;
            var buf: [whois_profile.max_encoded_len]u8 = undefined;
            var legacy_buf: [whois_profile.max_encoded_len]u8 = undefined;
            const record = view.record(whoisLinkOperInfo(peer));
            const full = whois_profile.encode(record, &buf) catch continue;
            var wires = WhoisProfileWires{ .full = full };
            if (record.ktls_rx) {
                var legacy_record = record;
                legacy_record.ktls_rx = false;
                wires.legacy = whois_profile.encode(legacy_record, &legacy_buf) catch continue;
            }
            if (!sendWhoisWires(peer, wires)) continue;
            _ = self.flushMeshBurstStage(peer);
        }
    }
}

pub fn drainWhoisProfiles(self: anytype, conn: *ConnState, link: anytype) void {
    if (!conn.ownsActiveMeshLink(link)) return;
    const payloads = link.takeWhoisProfiles() catch null;
    if (payloads) |taken| {
        defer {
            for (taken) |payload| self.allocator.free(payload);
            if (taken.len != 0) self.allocator.free(taken);
        }
        for (taken) |payload| {
            const view = whois_profile.decode(payload) orelse continue;
            if (!storeWhoisProfile(self, payload)) continue;
            relayWhoisProfile(self, view, conn);
        }
    }
    if (link.takeWhoisProfileReady()) publishLocalWhoisProfilesTo(self, conn);
}

/// Oper/self WHOIS address line (320). RPL_WHOISACTUALLY (338) already
/// carries the reverse name and the literal address, so this line must
/// not repeat the address: it adds only the rDNS label (with the
/// not-forward-confirmed mark when applicable) and the GeoIP/ASN text.
/// With neither a distinct name nor geo text there is nothing extra to
/// say, so it returns null and no 320 address line is emitted. The
/// public cloak is not this string.
pub fn formatWhoisAddressLine(buf: []u8, name: []const u8, confirmed: bool, ip: []const u8, geo: ?[]const u8) ?[]const u8 {
    return query_who_cmd.formatWhoisAddressLine(buf, name, confirmed, ip, geo);
}

pub fn whoisModesLine(self: anytype, conn: *const ConnState, hide_oper_letters: bool, out: []u8) ?[]const u8 {
    return query_who_cmd.whoisModesLine(self, conn, hide_oper_letters, out);
}

pub fn whoisClassLine(self: anytype, conn: *const ConnState, show: bool, out: []u8) ?[]const u8 {
    return query_who_cmd.whoisClassLine(self, conn, show, out);
}

pub fn handleWhois(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return query_who_cmd.handleWhois(self, conn, parsed);
}

pub const RemoteWhois = struct {
    nick: []const u8,
    username: []const u8,
    realname: []const u8,
    host: []const u8,
    server: []const u8,
    server_info: ?[]const u8,
    /// The member's authenticated account ("" = not logged in / unknown),
    /// propagated via cap_member_account — drives the 330 "logged in as" line.
    account: []const u8,
    /// REAL (uncloaked) host/IP, propagated only over a secured oper-info link
    /// ("" = withheld) — oper-only 338 + GeoIP/ASN 320 for the remote user.
    real_host: []const u8,
    /// TLS client-cert fingerprint ("" = none) — oper-only 276.
    certfp: []const u8,
    /// Home node from the roster. A stored WHOIS_PROFILE is used only when
    /// its origin matches, or when either side has not recorded an origin.
    origin_node: u64 = 0,
    roster_hlc: u64 = 0,
    provenance: enum { roster, signed_presence } = .roster,
};

/// Resolve `nick` as a remote mesh member via any established S2S peer
/// (secured or plaintext). Borrowed slices; valid within this handler turn.
pub fn deinitRemoteVisibleIdentities(self: anytype) void {
    var it = self.remote_visible_identities.valueIterator();
    while (it.next()) |projection| {
        projection.*.deinit(self.allocator);
        self.allocator.destroy(projection.*);
    }
    self.remote_visible_identities.deinit(self.allocator);
}

pub fn forgetRemoteIdentityRecipient(self: anytype, physical: u64) void {
    lockSpin(&self.attachment_delivery_mu);
    if (self.connFor(clientIdFromMonitor(physical))) |conn| self.retireLocalQuitRecipientLocked(conn);
    var at = &self.remote_departures;
    while (at.*) |image| {
        image.retirePhysicalLocked(physical);
        if (image.cursor == image.records.items.len) {
            at.* = image.next;
            image.deinit();
            self.allocator.destroy(image);
        } else at = &image.next;
    }
    retirePendingRemoteHostRecordsLocked(self, physical);
    _ = self.attachment_delivery_spool.discardOutputBarriers(physical);
    _ = self.attachment_delivery_spool.discardUncheckpointedOutput(physical);
    self.attachment_delivery_mu.unlock();
    var it = self.remote_visible_identities.valueIterator();
    while (it.next()) |projection| {
        if (projection.*.frontiers.fetchRemove(physical)) |removed| {
            var identity = removed.value;
            identity.deinit(self.allocator);
        }
    }
}

/// Only registry-owned remote identity/split notifications are retired on
/// physical close. Generic reusable chat/event obligations stay untouched.
pub fn retirePendingRemoteHostRecordsLocked(self: anytype, physical: u64) void {
    while (true) {
        var key: ?PendingRemoteHostRecord = null;
        var it = self.pending_remote_host_records.keyIterator();
        while (it.next()) |candidate| if (candidate.client == physical) {
            key = candidate.*;
            break;
        };
        const found = key orelse return;
        _ = self.attachment_delivery_spool.discardRecord(found.client, found.event);
        _ = self.pending_remote_host_records.remove(found);
    }
}

pub fn preservePendingRemoteHostRecord(self: anytype, physical: u64, event: attachment_delivery_spool.EventId) bool {
    return self.pending_remote_host_records.contains(.{ .client = physical, .event = event });
}

pub fn discardReusableAttachmentDeliveriesLocked(self: anytype, physical: u64) void {
    _ = self.attachment_delivery_spool.discardAttachmentExcept(physical, self, preservePendingRemoteHostRecord);
}

pub fn hasPendingRemoteHostForPhysicalLocked(self: anytype, physical: u64) bool {
    var it = self.pending_remote_host_records.keyIterator();
    while (it.next()) |key| if (key.client == physical) return true;
    return false;
}

pub fn pendingRemoteHostRecordCount(self: anytype) usize {
    lockSpin(&self.attachment_delivery_mu);
    defer self.attachment_delivery_mu.unlock();
    return self.pending_remote_host_records.count();
}

pub fn remoteRosterSubjectPresent(self: anytype, node: u64, nick: []const u8) bool {
    for (self.reactors) |*reactor| for (reactor.clients.slots.items) |*slot| {
        if (!slot.occupied or !self.meshRetainsSemanticOwner(&slot.value)) continue;
        if (slot.value.s2s_secured) |secured| {
            if (secured.inner) |link| if (link.peer.routes.findMemberOwnedBy(nick, node) != null) return true;
        } else if (slot.value.s2s) |link| {
            if (link.peer.routes.findMemberOwnedBy(nick, node) != null) return true;
        }
    };
    return false;
}

pub fn remoteRosterMemberForPresentation(self: anytype, channel: []const u8, nick: []const u8, node: u64) bool {
    // A closing link with retained pending admission still owns its exact
    // authenticated old roster. It cannot disappear before that cut retries.
    for (self.reactors) |*reactor| for (reactor.clients.slots.items) |*slot| {
        if (!slot.occupied or !self.meshRetainsSemanticOwner(&slot.value)) continue;
        const rows = if (slot.value.s2s_secured) |link|
            link.channelMembers(channel)
        else if (slot.value.s2s) |link|
            link.channelMembers(channel)
        else
            continue;
        for (rows) |row| if (row.node == node and std.ascii.eqlIgnoreCase(row.nick, nick)) return true;
    };
    return false;
}

/// Explicit accepted departure/rename/local-shadow boundary only. A peer
/// transport drop does NOT call this: accepted physical output survives it.
/// Rendered ADS1 records remain independently owned even at incarnation end.
pub fn retireRemoteVisibleIfDeparted(self: anytype, nick: []const u8) void {
    while (true) {
        var retired: ?*RemoteVisibleProjection = null;
        var it = self.remote_visible_identities.valueIterator();
        while (it.next()) |entry| {
            const projection = entry.*;
            if (!std.ascii.eqlIgnoreCase(projection.nick, nick)) continue;
            if (self.nickIsLiveLocal(nick) or !remoteRosterSubjectPresent(self, projection.node, nick)) {
                retired = projection;
                break;
            }
        }
        const projection = retired orelse return;
        _ = self.remote_visible_identities.remove(.{ .node = projection.node, .nick = projection.nick });
        projection.deinit(self.allocator);
        self.allocator.destroy(projection);
    }
}

/// Current roster absence plus the existing stale-member interval proves
/// expiry of dormant ROSTER presentation metadata. Pending ADS1 records
/// have independent typed custody and are never removed by this sweep.
pub fn pruneExpiredRemoteVisibleIdentities(self: anytype, now_ms: i64) void {
    while (true) {
        var expired: ?*RemoteVisibleProjection = null;
        var it = self.remote_visible_identities.valueIterator();
        while (it.next()) |slot| {
            const projection = slot.*;
            if (remoteRosterSubjectPresent(self, projection.node, projection.nick)) {
                projection.roster_absent_since_ms = null;
                continue;
            }
            const absent_since = projection.roster_absent_since_ms orelse {
                projection.roster_absent_since_ms = now_ms;
                continue;
            };
            if (now_ms < absent_since or now_ms - absent_since < stale_member_ttl_ms) continue;
            expired = projection;
            break;
        }
        const projection = expired orelse return;
        _ = self.remote_visible_identities.remove(.{ .node = projection.node, .nick = projection.nick });
        projection.deinit(self.allocator);
        self.allocator.destroy(projection);
    }
}

pub fn reconcilePendingRemotePublicIdentities(self: anytype) void {
    var it = self.remote_visible_identities.valueIterator();
    while (it.next()) |entry| {
        const projection = entry.*;
        if (projection.pending_channel.len == 0) continue;
        // RPS1 retains an intent, never authority. In particular a fresh
        // successor cannot treat absence of signed presence as agreement.
        const winner = self.liveOrdinaryGuest(projection.nick) orelse continue;
        if (winner.local or message_relay.originShortId(winner.origin) != projection.node or
            !projection.pending_public.equal(winner.username, winner.host)) continue;
        // This is the retained authenticated roster postimage, not guest
        // membership inferred from the signed presence's nick or host.
        if (!remoteRosterMemberForPresentation(self, projection.pending_channel, projection.nick, projection.node)) continue;
        const transition = s2s_peer_mod.MembershipIdentityTransition{
            .channel = projection.pending_channel,
            .nick = projection.nick,
            .origin_node = projection.node,
            .hlc = projection.pending_hlc,
            .old = .{ .username = projection.visible.username, .host = projection.visible.host },
            .new = .{ .username = projection.pending_public.username, .host = projection.pending_public.host },
        };
        var prepared = prepareRemoteMembershipIdentity(self, &transition) catch continue;
        prepared.commit();
        prepared.release();
    }
}

pub fn hasUnmappableAttachmentCustody(self: anytype) bool {
    lockSpin(&self.attachment_delivery_mu);
    const count = self.attachment_delivery_spool.attachmentCount();
    if (count == 0) {
        self.attachment_delivery_mu.unlock();
        return false;
    }
    const clients = self.allocator.alloc(u64, count) catch {
        self.attachment_delivery_mu.unlock();
        return true;
    };
    defer self.allocator.free(clients);
    const written = self.attachment_delivery_spool.collectAttachmentClients(clients).len;
    self.attachment_delivery_mu.unlock();
    if (written != count) return true;
    for (clients) |physical| if (!self.attachmentHasReusableSession(clientIdFromMonitor(physical))) return true;
    return false;
}

pub const RemoteIntroductionMode = enum { names_nick_only, public_host };

pub const PreparedRemoteHostIntroduction = struct {
    server: *server_mod.LinuxServer,
    projection: ?*RemoteVisibleProjection = null,
    new_projection: bool = false,
    physical: u64 = 0,
    next: RemotePublicHost = .{},
    committed: bool = false,
    pub fn commit(self: *@This()) void {
        if (self.committed) @panic("remote introduction committed twice");
        if (self.projection) |projection| {
            if (projection.frontiers.getPtr(self.physical)) |old| {
                old.deinit(self.server.allocator);
                old.* = self.next;
            } else projection.frontiers.putAssumeCapacityNoClobber(self.physical, self.next);
            self.next = .{};
            if (self.new_projection) self.server.remote_visible_identities.putAssumeCapacityNoClobber(.{ .node = projection.node, .nick = projection.nick }, projection);
        }
        self.committed = true;
    }
    pub fn deinit(self: *@This()) void {
        if (!self.committed and self.new_projection) if (self.projection) |projection| {
            projection.deinit(self.server.allocator);
            self.server.allocator.destroy(projection);
        };
        self.next.deinit(self.server.allocator);
    }
};

pub fn remoteVisibleProjectionLimit(self: anytype) !usize {
    // Membership rows are bounded PER CHANNEL. The routing nick index alone
    // is not an aggregate membership census; include every configured
    // channel on every possible physical peer, with checked arithmetic.
    const physical = try std.math.mul(usize, self.config.max_clients, self.reactors.len);
    const per_peer = try std.math.mul(usize, self.config.s2s_config.routes.max_channels, self.config.s2s_config.routes.max_nicks);
    return std.math.mul(usize, physical, per_peer);
}

pub const RemoteIntroductionCapture = struct {
    server: *server_mod.LinuxServer,
    conn: *ConnState,
    tickets: std.ArrayList(PreparedRemoteHostIntroduction) = .empty,
    seen: std.HashMapUnmanaged(RemoteVisibleKey, void, RemoteVisibleKeyContext, 80) = .empty,
    new_count: usize = 0,

    pub fn prepare(self: *@This(), remote: RemoteWhois, mode: RemoteIntroductionMode) !void {
        const key: RemoteVisibleKey = .{ .node = remote.origin_node, .nick = remote.nick };
        if (self.seen.contains(key)) return;
        try self.tickets.ensureUnusedCapacity(self.server.allocator, 1);
        try self.seen.ensureUnusedCapacity(self.server.allocator, 1);
        const existing = self.server.remote_visible_identities.contains(key);
        if (!existing) {
            const limit = try self.server.remoteVisibleProjectionLimit();
            const additional = try std.math.add(usize, self.new_count, 1);
            if (try std.math.add(usize, self.server.remote_visible_identities.count(), additional) > limit) return error.CapacityExceeded;
            try self.server.remote_visible_identities.ensureUnusedCapacity(self.server.allocator, @intCast(additional));
        }
        const ticket = try self.server.prepareRemoteHostIntroductionImpl(idFromToken(self.conn.token), self.conn, remote, mode, true, null);
        const projection = ticket.projection orelse return;
        self.seen.putAssumeCapacity(.{ .node = projection.node, .nick = projection.nick }, {});
        self.tickets.appendAssumeCapacity(ticket);
        if (ticket.new_projection) self.new_count += 1;
    }
    pub fn commit(self: *@This()) void {
        for (self.tickets.items) |*ticket| ticket.commit();
    }
    pub fn deinit(self: *@This()) void {
        self.seen.deinit(self.server.allocator);
        for (self.tickets.items) |*ticket| ticket.deinit();
        self.tickets.deinit(self.server.allocator);
    }
};

pub fn reserveRemoteIntroductionPopulation(self: anytype, presented: []const RemoteWhois) !void {
    var additional: usize = 0;
    for (presented, 0..) |remote, index| {
        if (remote.provenance != .roster or remote.origin_node == 0) continue;
        if (self.remote_visible_identities.contains(.{ .node = remote.origin_node, .nick = remote.nick })) continue;
        for (presented[0..index]) |prior| if (prior.origin_node == remote.origin_node and std.ascii.eqlIgnoreCase(prior.nick, remote.nick)) return error.DuplicateRemoteIntroduction;
        additional = try std.math.add(usize, additional, 1);
    }
    const projection_limit = try remoteVisibleProjectionLimit(self);
    if (try std.math.add(usize, self.remote_visible_identities.count(), additional) > projection_limit) return error.CapacityExceeded;
    try self.remote_visible_identities.ensureUnusedCapacity(self.allocator, @intCast(additional));
}

/// Called only by typed publication sites, before the actual SendQ append.
/// Nick-only NAMES establishes initial eligibility, but cannot overwrite an
/// observer's previously published OLD host. Public host replies can do so.
pub fn prepareRemoteHostIntroduction(self: anytype, conn: *ConnState, remote: RemoteWhois, mode: RemoteIntroductionMode) !PreparedRemoteHostIntroduction {
    return prepareRemoteHostIntroductionImpl(self, idFromToken(conn.token), conn, remote, mode, false, null);
}

pub fn prepareRemoteHostIntroductionImpl(self: anytype, id: client_model.ClientId, conn: *ConnState, remote: RemoteWhois, mode: RemoteIntroductionMode, captured: bool, staged_projection: ?*RemoteVisibleProjection) !PreparedRemoteHostIntroduction {
    var result = PreparedRemoteHostIntroduction{ .server = self };
    if ((!captured and conn.reply_capture != null) or remote.provenance != .roster or remote.origin_node == 0 or
        remote.username.len == 0 or remote.host.len == 0 or self.nickIsLiveLocal(remote.nick)) return result;
    // Fanout may prepare a foreign-shard recipient under the same World
    // cut. A ring token is shard-local; use the caller's exact physical id.
    if (self.connFor(id) != conn or conn.token.slot != id.slot or conn.token.gen != id.gen)
        return error.StaleConnection;
    const key: RemoteVisibleKey = .{ .node = remote.origin_node, .nick = remote.nick };
    const existing = self.remote_visible_identities.get(key) orelse staged_projection;
    if (existing) |projection| if (projection.node != key.node or !std.ascii.eqlIgnoreCase(projection.nick, key.nick)) return error.BadState;
    const physical = monitorIdFromClient(id);
    if (existing) |projection| if (projection.frontiers.get(physical)) |old| {
        if (mode == .names_nick_only or old.equal(remote.username, remote.host)) return result;
    };
    const physical_limit = try std.math.mul(usize, self.config.max_clients, self.reactors.len);
    const projection_limit = try remoteVisibleProjectionLimit(self);
    if (existing == null and self.remote_visible_identities.count() >= projection_limit) return error.CapacityExceeded;
    const projection = existing orelse blk: {
        const created = try self.allocator.create(RemoteVisibleProjection);
        errdefer self.allocator.destroy(created);
        created.* = .{ .node = remote.origin_node, .nick = try self.allocator.dupe(u8, remote.nick), .watermark = remote.roster_hlc, .transition_stamp = remote.roster_hlc, .last_roster_seen_ms = self.nowMs() };
        errdefer created.deinit(self.allocator);
        created.visible = try RemotePublicHost.copy(self.allocator, remote.username, remote.host);
        break :blk created;
    };
    result = .{ .server = self, .projection = projection, .new_projection = existing == null, .physical = physical };
    errdefer result.deinit();
    if (existing == null) try self.remote_visible_identities.ensureUnusedCapacity(self.allocator, 1);
    if (!projection.frontiers.contains(physical)) {
        if (projection.frontiers.count() >= physical_limit) return error.CapacityExceeded;
        try projection.frontiers.ensureUnusedCapacity(self.allocator, 1);
    }
    result.next = try RemotePublicHost.copy(self.allocator, remote.username, remote.host);
    return result;
}

pub fn remotePresentationLimits(self: anytype) !remote_presentation_snapshot.Limits {
    const physical = try std.math.mul(usize, self.config.max_clients, self.reactors.len);
    const projections = try remoteVisibleProjectionLimit(self);
    // The existing arena envelope is an independent structural bound.
    // Saturate only the theoretical product before intersecting it with
    // that bound; a valid sparse deployment must not fail on count overflow.
    const frontiers = std.math.mul(usize, projections, physical) catch std.math.maxInt(usize);
    return .{
        .max_projections = @min(projections, helix_live.max_arena_bytes / 54),
        .max_frontiers = @min(frontiers, helix_live.max_arena_bytes / 16),
        .max_string_bytes = helix_live.max_arena_bytes,
        .max_wire_bytes = helix_live.max_arena_bytes,
    };
}

pub fn validateRemotePresentationRow(self: anytype, row: remote_presentation_snapshot.Projection) !void {
    // These are retained published bytes, not new CHGHOST authorship. The
    // publication constructors prove nonempty identities, not an alphabet,
    // wire length or normalization policy for every historical source.
    if (row.node == 0 or row.nick.len == 0 or row.visible.username.len == 0 or row.visible.host.len == 0 or
        self.nickIsLiveLocal(row.nick) or row.transition_stamp > row.watermark) return error.InvalidRemotePresentation;
    if (row.roster_absent_since_ms) |absent| if (absent < row.last_roster_seen_ms) return error.InvalidRemotePresentation;
    if (row.pending) |pending| {
        if (pending.channel.len == 0 or pending.hlc != row.watermark or
            pending.identity.username.len == 0 or pending.identity.host.len == 0) return error.InvalidRemotePresentation;
    }
    const physical = try std.math.mul(usize, self.config.max_clients, self.reactors.len);
    if (row.frontiers.len > physical) return error.InvalidRemotePresentation;
    for (row.frontiers) |frontier| {
        if (frontier.identity.username.len == 0 or frontier.identity.host.len == 0) return error.InvalidRemotePresentation;
    }
    // Absence from all current rosters is legitimate retained presentation
    // history. Its expiry facts must survive exactly, not be reconstructed.
    // The short origin key never supplies a full signing key or GuestId.
}

pub fn presentationRecipient(self: anytype, physical: u64) !*ConnState {
    const conn = self.connFor(clientIdFromMonitor(physical)) orelse return error.InvalidRemotePresentation;
    if (conn.fd < 0 or conn.closing or conn.s2s != null or conn.s2s_secured != null or !conn.session.registered()) return error.InvalidRemotePresentation;
    return conn;
}

pub fn deinitRemoteVisibleMap(a: std.mem.Allocator, map: *RemoteVisibleMap) void {
    var it = map.valueIterator();
    while (it.next()) |projection| {
        projection.*.deinit(a);
        a.destroy(projection.*);
    }
    map.deinit(a);
    map.* = .empty;
}

pub const PreparedRemotePresentation = struct {
    allocator: std.mem.Allocator,
    map: RemoteVisibleMap = .empty,

    pub fn deinit(self: *@This()) void {
        deinitRemoteVisibleMap(self.allocator, &self.map);
    }
    pub fn commit(self: *@This(), server: *server_mod.LinuxServer) void {
        std.mem.swap(RemoteVisibleMap, &server.remote_visible_identities, &self.map);
    }
};

/// Boot-only candidate cut: every IRC/S2S owner and the World replacement
/// already exist, but no reactor or I/O is active and no authority publishes.
pub fn prepareRemotePresentationAdopt(
    self: anytype,
    snapshot: *const remote_presentation_snapshot.OwnedSnapshot,
    physical_remaps: []const attachment_delivery_spool.AttachmentRemap,
) !PreparedRemotePresentation {
    const limits = try remotePresentationLimits(self);
    if (snapshot.projections.len > limits.max_projections) return error.InvalidRemotePresentation;
    var result = PreparedRemotePresentation{ .allocator = self.allocator };
    errdefer result.deinit();
    try result.map.ensureTotalCapacity(self.allocator, @intCast(snapshot.projections.len));
    var frontier_count: usize = 0;
    for (snapshot.projections) |row| {
        try validateRemotePresentationRow(self, row);
        frontier_count = try std.math.add(usize, frontier_count, row.frontiers.len);
        if (frontier_count > limits.max_frontiers) return error.InvalidRemotePresentation;
        const projection = try self.allocator.create(RemoteVisibleProjection);
        errdefer self.allocator.destroy(projection);
        projection.* = .{
            .node = row.node,
            .nick = try self.allocator.dupe(u8, row.nick),
            .watermark = row.watermark,
            .transition_stamp = row.transition_stamp,
            .last_roster_seen_ms = row.last_roster_seen_ms,
            .roster_absent_since_ms = row.roster_absent_since_ms,
        };
        errdefer projection.deinit(self.allocator);
        projection.visible = try RemotePublicHost.copy(self.allocator, row.visible.username, row.visible.host);
        if (row.pending) |pending| {
            projection.pending_public = try RemotePublicHost.copy(self.allocator, pending.identity.username, pending.identity.host);
            projection.pending_channel = try self.allocator.dupe(u8, pending.channel);
            projection.pending_hlc = pending.hlc;
        }
        try projection.frontiers.ensureTotalCapacity(self.allocator, @intCast(row.frontiers.len));
        for (row.frontiers) |frontier| {
            const physical = lookupPhysicalClientRemap(physical_remaps, frontier.old_client) orelse return error.InvalidRemotePresentation;
            _ = try presentationRecipient(self, physical);
            if (projection.frontiers.contains(physical)) return error.InvalidRemotePresentation;
            const owned = try RemotePublicHost.copy(self.allocator, frontier.identity.username, frontier.identity.host);
            projection.frontiers.putAssumeCapacityNoClobber(physical, owned);
        }
        const key = RemoteVisibleKey{ .node = projection.node, .nick = projection.nick };
        if (result.map.contains(key)) return error.InvalidRemotePresentation;
        result.map.putAssumeCapacityNoClobber(key, projection);
    }
    return result;
}

/// The caller holds the World write cut. ADS is acquired second so accepted
/// notices and already drained observer frontiers describe the same instant.
pub fn sealRemotePresentationCheckpoint(self: anytype, pieces: *std.ArrayList(helix_live.StatePiece), blobs: *std.ArrayList([]u8)) !void {
    try self.world.lock.requireExclusiveHeldByCurrentThread();
    lockSpin(&self.attachment_delivery_mu);
    defer self.attachment_delivery_mu.unlock();
    // Typed notifications/departure images are the next carry slice. Never
    // serialize a projection while dropping its independently accepted work.
    if (self.pending_remote_host_records.count() != 0) return error.PendingRemoteHostCustody;
    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const temp = arena.allocator();
    const rows = try temp.alloc(remote_presentation_snapshot.Projection, self.remote_visible_identities.count());
    var projections = self.remote_visible_identities.valueIterator();
    var index: usize = 0;
    while (projections.next()) |value| : (index += 1) {
        const projection = value.*;
        const frontiers = try temp.alloc(remote_presentation_snapshot.Frontier, projection.frontiers.count());
        var source_frontiers = projection.frontiers.iterator();
        var f: usize = 0;
        while (source_frontiers.next()) |frontier| : (f += 1) {
            _ = try presentationRecipient(self, frontier.key_ptr.*);
            frontiers[f] = .{ .old_client = frontier.key_ptr.*, .identity = .{ .username = frontier.value_ptr.username, .host = frontier.value_ptr.host } };
        }
        rows[index] = .{
            .node = projection.node,
            .nick = projection.nick,
            .visible = .{ .username = projection.visible.username, .host = projection.visible.host },
            .watermark = projection.watermark,
            .transition_stamp = projection.transition_stamp,
            .last_roster_seen_ms = projection.last_roster_seen_ms,
            .roster_absent_since_ms = projection.roster_absent_since_ms,
            .pending = if (projection.pending_channel.len != 0) .{
                .channel = projection.pending_channel,
                .identity = .{ .username = projection.pending_public.username, .host = projection.pending_public.host },
                .hlc = projection.pending_hlc,
            } else null,
            .frontiers = frontiers,
        };
        try validateRemotePresentationRow(self, rows[index]);
        if (rows[index].pending == null and (projection.pending_public.username.len != 0 or projection.pending_public.host.len != 0 or projection.pending_hlc != 0)) return error.InvalidRemotePresentation;
    }
    const wire = try remote_presentation_snapshot.encode(self.allocator, rows, try remotePresentationLimits(self));
    var retained = false;
    defer if (!retained) self.allocator.free(wire);
    var prior: ?usize = null;
    for (pieces.items, 0..) |piece, i| if (piece.kind == .mesh_checkpoint and remote_presentation_snapshot.isCheckpoint(piece.bytes)) {
        if (prior != null) return error.InvalidRemotePresentation;
        prior = i;
    };
    if (prior) |i| {
        const old = pieces.items[i].bytes;
        var old_blob: ?usize = null;
        for (blobs.items, 0..) |blob, j| if (blob.ptr == old.ptr and blob.len == old.len) {
            if (old_blob != null) return error.InvalidRemotePresentation;
            old_blob = j;
        };
        const j = old_blob orelse return error.InvalidRemotePresentation;
        pieces.items[i] = .{ .kind = .mesh_checkpoint, .bytes = wire, .min_supported = 2 };
        blobs.items[j] = wire;
        retained = true;
        self.allocator.free(old);
    } else {
        try pieces.ensureUnusedCapacity(self.allocator, 1);
        try blobs.ensureUnusedCapacity(self.allocator, 1);
        pieces.appendAssumeCapacity(.{ .kind = .mesh_checkpoint, .bytes = wire, .min_supported = 2 });
        blobs.appendAssumeCapacity(wire);
        retained = true;
    }
}

pub const RemoteMembershipIdentityOwner = struct {
    server: *server_mod.LinuxServer,
    token: RingFdToken,
    link: usize,
    secured: bool,
};

pub fn remoteMembershipIdentityPreparerFor(self: anytype, conn: *ConnState, link: anytype) s2s_peer_mod.MembershipIdentityPreparer {
    conn.remote_membership_identity_owner = .{
        .server = self,
        .token = conn.token,
        .link = @intFromPtr(link),
        .secured = @TypeOf(link) == *secured_s2s_link.SecuredLink,
    };
    return .{ .ctx = &conn.remote_membership_identity_owner.?, .prepare_fn = prepareOwnedRemoteMembershipIdentity };
}

pub fn prepareOwnedRemoteMembershipIdentity(raw: *anyopaque, change: *const s2s_peer_mod.MembershipIdentityTransition) anyerror!s2s_peer_mod.PreparedMembershipIdentityChange {
    const owner: *RemoteMembershipIdentityOwner = @ptrCast(@alignCast(raw));
    const self = owner.server;
    const conn = self.connFor(idFromToken(owner.token)) orelse return error.MembershipPreparePending;
    if (!ringTokenEql(conn.token, owner.token) or conn.remote_membership_identity_owner == null or
        &conn.remote_membership_identity_owner.? != owner or !self.meshRetainsSemanticOwner(conn)) return error.MembershipPreparePending;
    const current_link = if (owner.secured)
        if (conn.s2s_secured) |link| @intFromPtr(link) else return error.MembershipPreparePending
    else if (conn.s2s) |link| @intFromPtr(link) else return error.MembershipPreparePending;
    if (current_link != owner.link) return error.MembershipPreparePending;
    // No global sidecar admission, candidate allocation, projection/frontier
    // edit or output reservation precedes this exact admitted-owner proof.
    return prepareRemoteMembershipIdentity(self, change);
}

pub fn remoteMembershipIdentityPreparer(self: anytype) s2s_peer_mod.MembershipIdentityPreparer {
    return .{ .ctx = self, .prepare_fn = prepareRemoteMembershipIdentity };
}

pub const PreparedRemoteVisibleIdentity = struct {
    server: *server_mod.LinuxServer,
    projection: *RemoteVisibleProjection,
    new_projection: bool,
    old_visible: RemotePublicHost = .{},
    next_visible: RemotePublicHost = .{},
    pending_channel: []u8 = &.{},
    defer_for_presence: bool = false,
    watermark: u64,
    stamp: u64,
    changes: std.ArrayList(FrontierChange) = .empty,
    recipients: std.ArrayList(client_model.ClientId) = .empty,
    batch: ?PreparedAttachmentDeliveryBatch = null,
    committed: bool = false,
    const FrontierChange = struct { physical: u64, event_id: attachment_delivery_spool.EventId, next: RemotePublicHost };

    fn commitOpaque(raw: *anyopaque) void {
        const ctx: *@This() = @ptrCast(@alignCast(raw));
        const server = ctx.server;
        if (ctx.committed) @panic("remote identity preparation committed twice");
        if (ctx.batch) |*batch| batch.commit();
        for (ctx.changes.items) |*change| {
            server.pending_remote_host_records.putAssumeCapacity(.{ .client = change.physical, .event = change.event_id }, {});
            if (ctx.projection.frontiers.getPtr(change.physical)) |old| {
                old.deinit(server.allocator);
                old.* = change.next;
            } else ctx.projection.frontiers.putAssumeCapacityNoClobber(change.physical, change.next);
            change.next = .{};
        }
        ctx.projection.pending_public.deinit(server.allocator);
        if (ctx.projection.pending_channel.len != 0) server.allocator.free(ctx.projection.pending_channel);
        ctx.projection.pending_channel = &.{};
        ctx.projection.pending_hlc = 0;
        if (ctx.defer_for_presence) {
            if (ctx.new_projection) {
                ctx.projection.visible = ctx.old_visible;
                ctx.old_visible = .{};
            }
            ctx.projection.pending_public = ctx.next_visible;
            ctx.next_visible = .{};
            ctx.projection.pending_channel = ctx.pending_channel;
            ctx.pending_channel = &.{};
            ctx.projection.pending_hlc = ctx.watermark;
        } else {
            ctx.projection.visible.deinit(server.allocator);
            ctx.projection.visible = ctx.next_visible;
            ctx.next_visible = .{};
        }
        ctx.projection.watermark = ctx.watermark;
        if (!ctx.defer_for_presence) ctx.projection.transition_stamp = ctx.stamp;
        ctx.projection.last_roster_seen_ms = server.nowMs();
        ctx.projection.roster_absent_since_ms = null;
        if (ctx.new_projection) server.remote_visible_identities.putAssumeCapacityNoClobber(.{ .node = ctx.projection.node, .nick = ctx.projection.nick }, ctx.projection);
        ctx.committed = true;
    }

    fn releaseOpaque(raw: *anyopaque) void {
        const ctx: *@This() = @ptrCast(@alignCast(raw));
        const server = ctx.server;
        if (ctx.batch) |*batch| batch.deinit();
        if (ctx.committed) {
            // ADS1 is published and the spool lane released. Wake/drain
            // physical owners; pressure retains exact immutable records.
            server.driveE2eeGroupAttachmentDeliveries(ctx.recipients.items);
        } else if (ctx.new_projection) {
            ctx.projection.deinit(server.allocator);
            server.allocator.destroy(ctx.projection);
        }
        for (ctx.changes.items) |*change| change.next.deinit(server.allocator);
        ctx.changes.deinit(server.allocator);
        ctx.recipients.deinit(server.allocator);
        ctx.old_visible.deinit(server.allocator);
        ctx.next_visible.deinit(server.allocator);
        if (ctx.pending_channel.len != 0) server.allocator.free(ctx.pending_channel);
        server.allocator.destroy(ctx);
    }
};

pub fn remoteHostEventId(node: u64, nick: []const u8, stamp: u64, old: RemotePublicHostView, next: RemotePublicHost) attachment_delivery_spool.EventId {
    var hasher = std.crypto.hash.Blake3.init(.{});
    hasher.update("onyx-roster-host-notification-v1\x00");
    var number: [8]u8 = undefined;
    std.mem.writeInt(u64, &number, node, .little);
    hasher.update(&number);
    std.mem.writeInt(u64, &number, stamp, .little);
    hasher.update(&number);
    for ([_][]const u8{ nick, old.username, old.host, next.username, next.host }) |field| {
        std.mem.writeInt(u64, &number, @intCast(field.len), .little);
        hasher.update(&number);
        hasher.update(field);
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    return digest[0..16].*;
}

pub fn collectRemoteHostRecipients(self: anytype, nick: []const u8, node: u64, out: *std.ArrayList(client_model.ClientId)) !void {
    var seen = std.AutoHashMap(u64, void).init(self.allocator);
    defer seen.deinit();
    var channels = self.world.channels.iterator();
    while (channels.next()) |channel| {
        if (!remoteRosterMemberForPresentation(self, channel.key_ptr.*, nick, node)) continue;
        var members = self.world.memberIterator(channel.key_ptr.*) orelse continue;
        while (members.next()) |member| {
            const id = clientIdFromWorld(member.*);
            const conn = self.connFor(id) orelse continue;
            if (conn.s2s != null or conn.s2s_secured != null or !conn.session.registered() or !conn.session.hasCap(.chghost)) continue;
            const entry = try seen.getOrPut(monitorIdFromClient(id));
            if (!entry.found_existing) try out.append(self.allocator, id);
        }
    }
    const count = self.monitor.watcherCount(nick);
    const watchers = try self.allocator.alloc(monitor.ClientId, count);
    defer self.allocator.free(watchers);
    const written = self.monitor.watchersOf(nick, watchers);
    for (watchers[0..written]) |physical| {
        const id = clientIdFromMonitor(physical);
        const conn = self.connFor(id) orelse continue;
        if (conn.s2s != null or conn.s2s_secured != null or !conn.session.registered() or !conn.session.hasCap(.chghost) or !conn.session.hasCap(.extended_monitor)) continue;
        const entry = try seen.getOrPut(physical);
        if (!entry.found_existing) try out.append(self.allocator, id);
    }
}

pub fn prepareRemoteMembershipIdentity(raw: *anyopaque, change: *const s2s_peer_mod.MembershipIdentityTransition) anyerror!s2s_peer_mod.PreparedMembershipIdentityChange {
    const self: *server_mod.LinuxServer = @ptrCast(@alignCast(raw));
    try self.world.lock.requireExclusiveHeldByCurrentThread();
    // Earlier verified presence frames can be queued by the SAME inner
    // feed currently admitting MEMBERSHIP. Admit those originals through
    // the existing authority before consulting the exposed winner.
    try self.admitPriorGuestPresenceForHostHook();
    if (self.nickIsLiveLocal(change.nick)) return .{};
    const key: RemoteVisibleKey = .{ .node = change.origin_node, .nick = change.nick };
    const existing = self.remote_visible_identities.get(key);
    var defer_for_presence = existing != null and existing.?.pending_channel.len != 0;
    if (self.liveOrdinaryGuest(change.nick)) |winner| {
        // Different visible owner is a terminal authority refusal. For the
        // SAME owner an old sender may place roster before presence: keep
        // an owned unpublished intent and let verified presence progress.
        // Neither case infers any GuestId membership from node/nick.
        if (winner.local or message_relay.originShortId(winner.origin) != change.origin_node) return error.PublicIdentityProvenanceConflict;
        defer_for_presence = !std.mem.eql(u8, winner.username, change.new.username) or !std.mem.eql(u8, winner.host, change.new.host);
    }
    if (change.new.username.len == 0 or change.new.host.len == 0) return .{};
    // An already published presentation remains owned through a closing
    // peer's retained retry. It does not depend on that transport still
    // being exposed as an active WHOIS route.
    const found = if (existing) |projection|
        RemoteWhois{ .nick = projection.nick, .username = projection.visible.username, .host = projection.visible.host, .realname = "", .server = "", .server_info = null, .account = "", .real_host = "", .certfp = "", .origin_node = projection.node }
    else
        findRemoteWhois(self, change.nick) orelse return .{};
    if (found.origin_node != change.origin_node or found.username.len == 0 or found.host.len == 0) return .{};
    if (existing) |projection| {
        if (change.hlc < projection.watermark or
            (change.hlc == projection.watermark and !projection.visible.equal(change.new.username, change.new.host) and
                !(projection.pending_hlc == change.hlc and projection.pending_public.equal(change.new.username, change.new.host)))) return .{};
    } else if (std.mem.eql(u8, found.username, change.new.username) and std.mem.eql(u8, found.host, change.new.host)) return .{};

    // Bound live presentation subjects by the existing configured physical
    // peer/route limits, and frontiers by the physical population limit.
    const physical_limit = try std.math.mul(usize, self.config.max_clients, self.reactors.len);
    const projection_limit = try remoteVisibleProjectionLimit(self);
    if (existing == null and self.remote_visible_identities.count() >= projection_limit) return error.CapacityExceeded;
    const ctx = try self.allocator.create(PreparedRemoteVisibleIdentity);
    var initialized = false;
    errdefer if (!initialized) self.allocator.destroy(ctx);
    const projection = existing orelse blk: {
        const created = try self.allocator.create(RemoteVisibleProjection);
        errdefer self.allocator.destroy(created);
        created.* = .{ .node = change.origin_node, .nick = try self.allocator.dupe(u8, found.nick) };
        break :blk created;
    };
    ctx.* = .{ .server = self, .projection = projection, .new_projection = existing == null, .defer_for_presence = defer_for_presence, .watermark = change.hlc, .stamp = if (existing) |prior| if (prior.visible.equal(change.new.username, change.new.host)) prior.transition_stamp else change.hlc else change.hlc };
    initialized = true;
    errdefer PreparedRemoteVisibleIdentity.releaseOpaque(ctx);
    ctx.old_visible = try RemotePublicHost.copy(self.allocator, found.username, found.host);
    ctx.next_visible = try RemotePublicHost.copy(self.allocator, change.new.username, change.new.host);
    if (existing == null) try self.remote_visible_identities.ensureUnusedCapacity(self.allocator, 1);
    if (defer_for_presence) {
        ctx.pending_channel = try self.allocator.dupe(u8, change.channel);
        return .{ .ctx = ctx, .commit_fn = PreparedRemoteVisibleIdentity.commitOpaque, .release_fn = PreparedRemoteVisibleIdentity.releaseOpaque };
    }
    try collectRemoteHostRecipients(self, change.nick, change.origin_node, &ctx.recipients);
    try self.fundFabricPredecessorsForCut(ctx.recipients.items);
    var records: std.ArrayList(attachment_delivery_spool.OwnedBatchRecord) = .empty;
    defer {
        for (records.items) |record| if (record.bytes.len != 0) self.allocator.free(record.bytes);
        records.deinit(self.allocator);
    }
    var missing: usize = 0;
    for (ctx.recipients.items) |id| if (!projection.frontiers.contains(monitorIdFromClient(id))) {
        missing += 1;
    };
    if (projection.frontiers.count() + missing > physical_limit) return error.CapacityExceeded;
    try projection.frontiers.ensureUnusedCapacity(self.allocator, @intCast(missing));
    for (ctx.recipients.items) |id| {
        const physical = monitorIdFromClient(id);
        const frontier = projection.frontiers.get(physical) orelse continue;
        if (frontier.equal(change.new.username, change.new.host)) continue;
        const prior: RemotePublicHostView = .{ .username = frontier.username, .host = frontier.host };
        if (prior.username.len == 0 or prior.host.len == 0 or prior.equal(change.new.username, change.new.host)) continue;
        var line_buffer: [default_reply_bytes]u8 = undefined;
        const body = try chghost.buildChghostLine(&line_buffer, .{ .nick = projection.nick, .user = prior.username, .host = prior.host }, change.new.username, change.new.host);
        const line = try std.fmt.allocPrint(self.allocator, "{s}\r\n", .{body});
        const event_id = remoteHostEventId(change.origin_node, projection.nick, ctx.stamp, prior, ctx.next_visible);
        records.append(self.allocator, .{ .client = physical, .event_id = event_id, .bytes = line }) catch |err| {
            self.allocator.free(line);
            return err;
        };
        var next = try RemotePublicHost.copy(self.allocator, change.new.username, change.new.host);
        errdefer next.deinit(self.allocator);
        try ctx.changes.append(self.allocator, .{ .physical = physical, .event_id = event_id, .next = next });
    }
    if (records.items.len != 0) {
        lockSpin(&self.attachment_delivery_mu);
        var batch = PreparedAttachmentDeliveryBatch{ .server = self, .locked = true };
        errdefer batch.deinit();
        try self.pending_remote_host_records.ensureUnusedCapacity(self.allocator, @intCast(ctx.changes.items.len));
        batch.prepared = try self.attachment_delivery_spool.prepareOwnedBatch(records.items);
        ctx.batch = batch;
    }
    return .{ .ctx = ctx, .commit_fn = PreparedRemoteVisibleIdentity.commitOpaque, .release_fn = PreparedRemoteVisibleIdentity.releaseOpaque };
}

pub fn findRemoteWhois(self: anytype, nick: []const u8) ?RemoteWhois {
    var found = findRemoteWhoisRaw(self, nick) orelse return null;
    if (self.remote_visible_identities.get(.{ .node = found.origin_node, .nick = found.nick })) |projection| {
        found.username = projection.visible.username;
        found.host = projection.visible.host;
    }
    return found;
}

pub fn findRemoteWhoisRaw(self: anytype, nick: []const u8) ?RemoteWhois {
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            if (slot.value.s2s_secured) |link| {
                if (!link.established()) continue;
                if (remoteWhoisFromLink(link, nick)) |rw| return rw;
            } else if (slot.value.s2s) |link| {
                if (!link.established()) continue;
                if (remoteWhoisFromLink(link, nick)) |rw| return rw;
            }
        }
    }
    return null;
}

/// Per-link roster probe (duck-typed over S2sLink / SecuredLink — both
/// expose findRemoteMember + nodeName + nodeDescription + remoteName).
pub fn remoteWhoisFromLink(link: anytype, nick: []const u8) ?RemoteWhois {
    const member = link.findRemoteMember(nick) orelse return null;
    // RPL_WHOISSERVER (312): the owning node's registry entry names the
    // remote user's actual home server; an unmapped multi-hop node falls
    // back to the direct peer's name.
    if (link.nodeName(member.node)) |name| {
        return .{
            .nick = member.nick,
            .username = member.username,
            .realname = member.realname,
            .host = member.host,
            .server = name,
            .server_info = link.nodeDescription(member.node),
            .account = member.account,
            .real_host = member.real_host,
            .certfp = member.certfp,
            .origin_node = member.node,
            .roster_hlc = member.hlc,
        };
    }
    const direct = link.remoteName();
    return .{
        .nick = member.nick,
        .username = member.username,
        .realname = member.realname,
        .host = member.host,
        .server = if (direct.len != 0) direct else default_host,
        .server_info = null,
        .account = member.account,
        .real_host = member.real_host,
        .certfp = member.certfp,
        .origin_node = member.node,
        .roster_hlc = member.hlc,
    };
}

/// Emit the minimal WHOIS sequence for a remote mesh member: 311 with the
/// member's PROPAGATED identity (real username, realname, and cloaked/
/// visible host — falling back to the placeholder/origin-server forms only
/// when the origin never supplied identity), 312 with the actual home
/// server, RPL_WHOISCHANNELS (319) from the mesh roster, RPL_WHOISACCOUNT
/// (330) when the member's account propagated, RPL_WHOISOPERATOR (313) when
/// a live mesh display grant covers the account, and 318. To an OPERATOR
/// requester it ALSO surfaces the deanonymized identity a secured oper-info
/// link propagated: the real host/IP (338), GeoIP/ASN (320, computed locally
/// from that IP), the TLS cert fingerprint (276), and rDNS when the profile
/// carried it. Idle, away, TLS, modes, and class come from WHOIS_PROFILE.
/// With no profile those lines stay absent.
pub fn sendRemoteWhois(
    self: anytype,
    conn: *ConnState,
    sink: *whois.WhoisLineSink,
    remote: RemoteWhois,
) !void {
    // Channels the remote user is in, resolved from the mesh rosters (they are
    // not in the local world member set). Gives the 319 line that was missing.
    var memberships: [32]whois.ChannelMembership = undefined;
    var prefix_store: [32][2]u8 = undefined;
    const requester_wid = self.world.findNick(conn.session.displayName()) orelse world_model.ClientId.invalid;
    var nchan = remoteMemberChannels(self, remote.nick, requester_wid, memberships[0..], prefix_store[0..]);
    // Oper-only deanonymized identity: the real IP (338) + GeoIP/ASN (320,
    // resolved locally from that IP via the same MaxMind path the local WHOIS
    // uses) + TLS cert fingerprint (276). real_host/certfp are non-empty ONLY
    // when a secured oper-info link propagated them; additionally gate display
    // on the REQUESTER being an operator so a regular user never sees them.
    const requester_is_oper = conn.session.isOper();
    const profile = remoteWhoisProfile(self, remote.nick, remote.origin_node);
    if (profile) |p| {
        if ((p.flags & whois_profile.flag_hide_chans) != 0 and !requester_is_oper) nchan = 0;
    }
    var geo_buf: [256]u8 = undefined;
    var geo_text: ?[]const u8 = null;
    if (requester_is_oper and remote.real_host.len != 0) {
        if (parseGeoIp(remote.real_host)) |gip| {
            const place = self.lookupGeoPlace(gip);
            const asn_info = self.lookupGeoAsn(gip);
            geo_text = buildGeoWhois(&geo_buf, place.city, place.region, place.country, asn_info.asn, asn_info.asorg);
        }
    }
    var special_buf: [640]u8 = undefined;
    var rdns_name: []const u8 = "";
    var rdns_confirmed = true;
    if (requester_is_oper) {
        if (profile) |p| {
            if ((p.flags & whois_profile.flag_has_rdns) != 0 and p.rdns.len != 0) {
                rdns_name = p.rdns;
                rdns_confirmed = (p.flags & whois_profile.flag_rdns_unconfirmed) == 0;
            }
        }
    }
    const ip_text: []const u8 = if (requester_is_oper and remote.real_host.len != 0) remote.real_host else "";
    const special: ?[]const u8 = if (requester_is_oper)
        formatWhoisAddressLine(&special_buf, rdns_name, rdns_confirmed, ip_text, geo_text)
    else
        null;
    var modes_text_buf: [48]u8 = undefined;
    var modes_line_buf: [96]u8 = undefined;
    var class_line_buf: [128]u8 = undefined;
    var ban_host_buf: [cloak.max_cloak_len]u8 = undefined;
    var ban_line_buf: [cloak.max_cloak_len + 16]u8 = undefined;
    var modes_line: ?[]const u8 = null;
    var class_line: ?[]const u8 = null;
    var idle_secs: u64 = 0;
    var signon_ts: u64 = 0;
    var show_idle = false;
    var is_secure = false;
    var secure_cipher: ?[]const u8 = null;
    var ktls_tx = false;
    var ktls_rx = false;
    var away: ?[]const u8 = null;
    var is_bot = false;
    var regonly = false;
    var callerid = false;
    var common_chan = false;
    var tls_only = false;
    var no_invite = false;
    var via_websocket = false;
    if (profile) |p| {
        const hide_oper_letters = (p.flags & whois_profile.flag_hide_oper) != 0 and !requester_is_oper;
        if (filterWhoisModeText(p.modes, hide_oper_letters, &modes_text_buf)) |modes| {
            modes_line = std.fmt.bufPrint(&modes_line_buf, "is using modes {s}", .{modes}) catch null;
        }
        if (requester_is_oper and p.class_name.len != 0) {
            class_line = std.fmt.bufPrint(&class_line_buf, "is in connection class {s}", .{p.class_name}) catch null;
        }
        const hide_idle = (p.flags & whois_profile.flag_hide_idle) != 0 and !requester_is_oper;
        if (!hide_idle and p.signon_unix != 0 and p.last_active_unix != 0) {
            const now_unix: u64 = @intCast(@max(@as(i64, 0), @divTrunc(platform.realtimeMillis(), 1000)));
            idle_secs = if (now_unix > p.last_active_unix) now_unix - p.last_active_unix else 0;
            signon_ts = p.signon_unix;
            show_idle = true;
        }
        is_secure = (p.flags & whois_profile.flag_tls) != 0;
        if (is_secure and p.cipher.len != 0) secure_cipher = p.cipher;
        ktls_tx = is_secure and (p.flags & whois_profile.flag_ktls_tx) != 0;
        ktls_rx = is_secure and (p.flags & whois_profile.flag_ktls_rx) != 0;
        if ((p.flags & whois_profile.flag_away) != 0) away = if (p.away.len != 0) p.away else "Away";
        is_bot = (p.flags & whois_profile.flag_bot) != 0;
        regonly = (p.flags & whois_profile.flag_regonly) != 0;
        callerid = (p.flags & whois_profile.flag_callerid) != 0;
        common_chan = (p.flags & whois_profile.flag_common_chan) != 0;
        tls_only = (p.flags & whois_profile.flag_tls_only) != 0;
        no_invite = (p.flags & whois_profile.flag_no_invite) != 0;
        via_websocket = (p.flags & whois_profile.flag_websocket) != 0;
    }
    const oper_display = self.remoteOperDisplay(remote.account);
    const subject = whois.WhoisSubject{
        .nick = remote.nick,
        .user = if (remote.username.len != 0) remote.username else world_projection.remote_user_placeholder,
        .host = if (remote.host.len != 0) remote.host else remote.server,
        .realname = if (remote.realname.len != 0) remote.realname else "Remote mesh user",
        .server = remote.server,
        .server_info = remote.server_info,
        // 330 "is logged in as <account>" for a remote member whose account the
        // mesh propagated (cap_member_account) — matches a local user's WHOIS.
        .account = if (remote.account.len != 0) remote.account else null,
        // Display-only projection from a live signed grant. Privilege
        // (KICK immunity, DATA, isOverrideOper) stays configured-local;
        // OCG2 activation remains separately held.
        .is_oper = oper_display != null,
        .is_admin = if (oper_display) |oper| oper.is_admin else false,
        .oper_title = if (oper_display) |oper|
            if (oper.title.len > 0) oper.title else null
        else
            null,
        .show_idle = show_idle,
        .idle_secs = idle_secs,
        .signon_ts = signon_ts,
        .is_bot = is_bot,
        .away = away,
        .is_secure = is_secure,
        .secure_cipher = secure_cipher,
        .ktls_tx = ktls_tx,
        .ktls_rx = ktls_rx,
        .regonly_msgs = regonly,
        .callerid = callerid,
        .common_chan = common_chan,
        .tls_only_pm = tls_only,
        .no_invite = no_invite,
        .modes_line = modes_line,
        .class_line = class_line,
        .ban_cloak = if (requester_is_oper) self.whoisBanCloakLine(ip_text, &ban_host_buf, &ban_line_buf) else null,
        .via_websocket = via_websocket,
        .channels = memberships[0..nchan],
        // Oper-only. The reverse name is the host parameter; the address
        // is the following parameter when it is a different string.
        .actual_host = if (!requester_is_oper) null else if (rdns_name.len != 0) rdns_name else if (ip_text.len > 0) ip_text else null,
        .actual_ip = if (requester_is_oper and rdns_name.len != 0 and ip_text.len != 0 and !std.mem.eql(u8, rdns_name, ip_text)) ip_text else null,
        .certfp = if (requester_is_oper and remote.certfp.len != 0) remote.certfp else null,
        .geo = special,
    };
    whois.writeWhois(sink, self.serverName(), conn.session.displayName(), subject) catch {
        // Mirror the local path: never leave a remote WHOIS unterminated
        // when the full burst cannot be built.
        sink.reset();
        whois.writeEndOfWhois(sink, self.serverName(), conn.session.displayName(), remote.nick) catch return;
        for (sink.slice()) |line| try appendToConn(conn, line.bytes);
        return;
    };
    if (conn.reply_capture) |capture| if (capture.remote_introductions) |captured| try captured.prepare(remote, .public_host);
    var introduction = try prepareRemoteHostIntroduction(self, conn, remote, .public_host);
    defer introduction.deinit();
    for (sink.slice(), 0..) |line, index| {
        try appendToConn(conn, line.bytes);
        if (index == 0) introduction.commit();
    }
}

/// Enumerate the channels a REMOTE mesh `nick` belongs to, for its WHOIS 319.
/// Remote members live in per-link rosters (not the world member set), so scan
/// every known channel's established-peer roster for the nick. WHOIS is rare and
/// the whole completion holds `world.lockWrite`, so the cross-reactor read is
/// race-free (the guarantee `sendNames` relies on). Honors WHOIS channel
/// visibility exactly like the local path and prepends the derived `*`
/// network-operator prefix for an override oper, mirroring NAMES. Each
/// `prefix_store` slot holds up to two bytes ("*" + the stored highest prefix).
/// Returns the count written into `out`.
pub fn remoteMemberChannels(
    self: anytype,
    nick: []const u8,
    requester_wid: world_model.ClientId,
    out: []whois.ChannelMembership,
    prefix_store: [][2]u8,
) usize {
    var n: usize = 0;
    var cit = self.world.channelIterator();
    outer: while (cit.next()) |cv| {
        if (n >= out.len) break;
        if (self.channelHiddenFromWhois(cv.name, requester_wid)) continue;
        for (self.reactors) |*reactor| {
            for (reactor.clients.slots.items) |*slot| {
                if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
                const members = blk: {
                    if (slot.value.s2s_secured) |link| {
                        if (link.established()) break :blk link.channelMembers(cv.name);
                    } else if (slot.value.s2s) |link| {
                        if (link.established()) break :blk link.channelMembers(cv.name);
                    }
                    continue;
                };
                for (members) |rm| {
                    if (!std.ascii.eqlIgnoreCase(rm.nick, nick)) continue;
                    const modes = world_model.MemberModes{ .bits = @as(u8, rm.status) };
                    var plen: usize = 0;
                    if (self.isOverrideOper(nick) or self.remoteHasOverridePrefix(rm.account)) {
                        prefix_store[n][plen] = '*';
                        plen += 1;
                    }
                    const hp = modes.highestPrefix();
                    if (hp != 0) {
                        prefix_store[n][plen] = hp;
                        plen += 1;
                    }
                    out[n] = .{ .prefix = prefix_store[n][0..plen], .channel = cv.name };
                    n += 1;
                    continue :outer; // found in this channel; move to the next
                }
            }
        }
    }
    return n;
}
