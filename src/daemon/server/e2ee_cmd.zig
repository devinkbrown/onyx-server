// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Group E2EE control relay (`E2EEGROUP`) and device key directory (`E2EEKEY`)
//! command handlers extracted from `server.zig`.

const std = @import("std");

const server_mod = @import("../server.zig");
const irc_line = @import("irc_line.zig");
const client_model = @import("../client.zig");
const e2ee_policy = @import("../../proto/e2ee_policy.zig");
const e2ee_group_control = @import("../../proto/e2ee_group_control.zig");
const e2ee_group_relay = @import("../../substrate/undertow/e2ee_group_relay.zig");
const mesh_clock_mod = @import("../../substrate/undertow/mesh_clock.zig");
const ircx_prop_store = @import("../../proto/ircx_prop_store.zig");

const ConnState = server_mod.ConnState;
const ServerError = server_mod.ServerError;
const ClientPrefixBuffer = server_mod.ClientPrefixBuffer;
const default_reply_bytes = server_mod.default_reply_bytes;
const e2ee_group_max_line_bytes = server_mod.e2ee_group_max_line_bytes;

pub fn e2eeDeviceCount(self: anytype, account: []const u8) !usize {
    const entity = ircx_prop_store.Entity{ .kind = .user, .id = account };
    var views: [ircx_prop_store.user_max_props_per_entity]ircx_prop_store.EntryView = undefined;
    const rows = try self.props.listPropsRaw(entity, &views);
    var count: usize = 0;
    for (rows) |ev| {
        if (e2ee_policy.isDevicePropKey(ev.key)) count += 1;
    }
    return count;
}

pub fn e2eeDeviceOwnedByAccount(self: anytype, account: []const u8, device: []const u8) bool {
    const Srv = @typeInfo(@TypeOf(self)).pointer.child;
    var key_buf: [e2ee_policy.device_prop_prefix.len + e2ee_policy.max_device_id_len]u8 = undefined;
    const key = e2ee_policy.devicePropKey(device, &key_buf) orelse return false;
    const entity = ircx_prop_store.Entity{ .kind = .user, .id = account };
    const entry = self.props.getProp(entity, key) catch return false;
    return Srv.splitE2eeDeviceValue(entry.value) != null;
}

fn appendE2eeGroupRecipient(
    self: anytype,
    recipients: *std.ArrayList(client_model.ClientId),
    id: client_model.ClientId,
) std.mem.Allocator.Error!void {
    const target = self.connFor(id) orelse return;
    if (target.closing or target.s2s != null or target.s2s_secured != null) return;
    if (!target.session.hasCap(.onyx_e2ee)) return;
    // The CAP is only a feature negotiation bit, not durable participation
    // authority. E2EEGROUP recipients must have an HSSN-tracked reusable
    // attachment so their opaque row can survive SendQ pressure, reconnect,
    // and Helix remap. Anonymous or session-cap-exhausted sockets are
    // explicitly ineligible here; they cannot veto a room's accepted event.
    if (!self.attachmentHasReusableSession(id)) return;
    try self.appendUniqueDeliveryId(recipients, id);
}

pub fn collectE2eeGroupRecipients(
    self: anytype,
    record: e2ee_group_control.Record,
    recipients: *std.ArrayList(client_model.ClientId),
) std.mem.Allocator.Error!void {
    if (record.kind != .welcome) {
        var members = self.world.memberIterator(record.channel) orelse return;
        while (members.next()) |member| {
            try appendE2eeGroupRecipient(self, recipients, server_mod.clientIdFromWorld(member.*));
        }
        return;
    }

    // Route targeted account authority through SessionStore rather than a
    // nick lookup. One logical session may have several physical
    // attachments; every live, capable attachment in the room receives the
    // same opaque Welcome and lets its client filter by `to_device`.
    const account = record.to_account.?;
    var canonical_account_buf: [e2ee_group_control.max_account_len]u8 = undefined;
    const canonical_account = std.ascii.lowerString(canonical_account_buf[0..account.len], account);
    const sessions = try self.sessions.copySessionsAlloc(self.allocator, canonical_account);
    defer self.allocator.free(sessions);
    for (sessions) |session| {
        if (!session.attached) continue;
        const id = server_mod.clientIdFromMonitor(session.client);
        const target = self.connFor(id) orelse continue;
        const live_account = target.session.account() orelse continue;
        if (!std.ascii.eqlIgnoreCase(live_account, account)) continue;
        if (!self.world.isMember(record.channel, server_mod.worldIdFromClient(id))) continue;
        try appendE2eeGroupRecipient(self, recipients, id);
    }
}

pub fn renderE2eeGroupLine(
    conn: *const ConnState,
    record: e2ee_group_control.Record,
    out: []u8,
) ServerError![]const u8 {
    const from_account = conn.session.account() orelse return error.OutputTooSmall;
    var prefix_buf: ClientPrefixBuffer = undefined;
    const prefix = server_mod.clientPrefix(conn, &prefix_buf);
    return server_mod.LinuxServer.renderE2eeGroupLineFromPrefix(prefix, from_account, record, out);
}

/// Operator-only process-local activation barrier:
///
///   E2EEGROUP STATUS
///   E2EEGROUP OFF      (quiesce local authorship)
///   E2EEGROUP ON       (resume local authorship)
///
/// Count-only status deliberately omits RelayIds, origin keys, signed wires,
/// and opaque client payloads. Privilege is checked before any state read
/// so non-operators never observe drain/peer gauges through this command.
/// Returns false for every ordinary E2EEGROUP record so the module registry
/// retains its established min-params / feature-gate behavior.
pub fn handleE2eeGroupOperatorControl(
    self: anytype,
    conn: *ConnState,
    parsed: *const irc_line.LineView,
) !bool {
    if (!std.ascii.eqlIgnoreCase(parsed.command, "E2EEGROUP")) return false;
    const params = parsed.paramSlice();
    if (params.len != 1) return false;
    const sub = params[0];
    const is_status = std.ascii.eqlIgnoreCase(sub, "STATUS");
    const is_on = std.ascii.eqlIgnoreCase(sub, "ON");
    const is_off = std.ascii.eqlIgnoreCase(sub, "OFF");
    if (!is_status and !is_on and !is_off) return false;

    // Match SerpentRegistry oper/registration gates before any barrier or
    // observability side effects. Unregistered sockets never become oper.
    if (!conn.session.registered()) {
        try server_mod.queueNumeric(conn, .ERR_NOTREGISTERED, &.{}, "You have not registered");
        return true;
    }
    if (!conn.session.isOper()) {
        try server_mod.queueNumeric(
            conn,
            .ERR_NOPRIVILEGES,
            &.{"E2EEGROUP"},
            "Permission denied: E2EEGROUP authoring control is operator-only",
        );
        return true;
    }

    if (is_on) {
        // Re-read readiness under the same operational snapshot used by
        // metrics so ON cannot race a stale peer count against STATUS.
        const readiness = self.e2eeGroupOperationalState();
        if (!readiness.activationReady()) {
            var reason_buf: [192]u8 = undefined;
            const reason = std.fmt.bufPrint(
                &reason_buf,
                "Cannot enable local authoring: current-capable peers={d} required peers={d}",
                .{ readiness.current_peers, readiness.required_peers },
            ) catch unreachable;
            try self.failReply(
                conn,
                "E2EEGROUP",
                "PEERS_NOT_CURRENT",
                reason,
            );
            return true;
        }
    }

    if (is_on or is_off) {
        const enabled = is_on;
        const prior = self.e2ee_group_local_authoring_enabled.swap(enabled, .acq_rel);
        if (prior != enabled) {
            // Log only the operator nick and the barrier transition — never
            // relay IDs, peer shortIds, or payload material.
            server_mod.srvLog(
                "onyx-server: E2EEGROUP local authoring {s} by operator {s}\n",
                .{ if (enabled) "enabled" else "quiesced", conn.session.displayName() },
            );
            // Make the live scrape reflect the barrier transition without
            // waiting for the ordinary stats cadence.
            if (self.config.metrics_port != 0) self.refreshMetricsSnapshot();
        }
    }

    const state = self.e2eeGroupOperationalState();
    var buf: [512]u8 = undefined;
    const reply = std.fmt.bufPrint(
        &buf,
        "E2EEGROUP STATUS local_authoring={s} quiesced={d} current_peers={d} required_peers={d} activation_ready={d} custody={d} receipts={d} pending={d}",
        .{
            if (state.authoring_enabled) "ON" else "OFF",
            @as(u8, if (state.authoring_enabled) 0 else 1),
            state.current_peers,
            state.required_peers,
            @as(u8, if (state.activationReady()) 1 else 0),
            state.custody,
            state.receipts,
            state.pending,
        },
    ) catch unreachable;
    try self.noticeTo(conn, reply);
    return true;
}

/// Local Phase 4a E2EEGROUP admission. The opaque payload is validated and
/// copied only into the final bounded IRC line. It is never decrypted,
/// logged, or placed in history; mesh-enabled delivery retains only the
/// bounded exact per-attachment ADS1 record until that SendQ accepts it.
pub fn handleE2eeGroup(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const Srv = @typeInfo(@TypeOf(self)).pointer.child;
    const account = conn.session.account() orelse
        return self.failReply(conn, "E2EEGROUP", "NOT_LOGGED_IN", "Authenticate before sending group E2EE controls");
    if (!conn.ircx)
        return self.failReply(conn, "E2EEGROUP", "IRCX_REQUIRED", "Opt in with IRCX before sending group E2EE controls");
    if (!conn.session.hasCap(.onyx_e2ee))
        return self.failReply(conn, "E2EEGROUP", "CAP_REQUIRED", "Negotiate onyx/e2ee before sending group E2EE controls");
    if (!self.e2ee_group_local_authoring_enabled.load(.acquire))
        return self.warnReply(conn, "E2EEGROUP", "AUTHORING_QUIESCED", "Local group E2EE authoring is quiesced by an operator");

    const record = e2ee_group_control.parse(parsed.paramSlice()) catch |err| {
        const code: []const u8 = switch (err) {
            error.NeedMoreParams => "NEED_MORE_PARAMS",
            error.TooManyParams => "TOO_MANY_PARAMS",
            error.InvalidChannel => "BAD_CHANNEL",
            error.InvalidKind => "BAD_KIND",
            error.InvalidDevice => "BAD_DEVICE",
            error.InvalidAccount => "BAD_ACCOUNT",
            error.InvalidPayload => "BAD_PAYLOAD",
        };
        return self.failReply(conn, "E2EEGROUP", code, "Malformed group E2EE control record");
    };

    const sender_id = server_mod.idFromToken(conn.token);
    if (!self.attachmentHasReusableSession(sender_id))
        return self.warnReply(conn, "E2EEGROUP", "TEMPORARILY_UNAVAILABLE", "A reusable session is required for group E2EE");
    if (!self.world.isMember(record.channel, server_mod.worldIdFromClient(sender_id)))
        return self.failReply(conn, "E2EEGROUP", "NOT_ON_CHANNEL", "Sender is not a member of the target channel");
    if (!e2eeDeviceOwnedByAccount(self, account, record.from_device))
        return self.failReply(conn, "E2EEGROUP", "DEVICE_NOT_OWNED", "The sending account does not own from-device");
    if (record.kind == .welcome and
        !e2eeDeviceOwnedByAccount(self, record.to_account.?, record.to_device.?))
    {
        return self.failReply(conn, "E2EEGROUP", "TARGET_UNAVAILABLE", "Target account/device is absent or offline");
    }

    // Complete every fallible parse, authority, recipient-set, and render
    // step before publishing the first socket delivery.
    var recipients: std.ArrayList(client_model.ClientId) = .empty;
    defer recipients.deinit(self.allocator);
    collectE2eeGroupRecipients(self, record, &recipients) catch
        return self.warnReply(conn, "E2EEGROUP", "TEMPORARILY_UNAVAILABLE", "Could not stage group E2EE delivery");
    if (record.kind == .welcome and recipients.items.len == 0)
        return self.failReply(conn, "E2EEGROUP", "TARGET_UNAVAILABLE", "Target account/device is absent or offline");

    var source_prefix_buf: ClientPrefixBuffer = undefined;
    const source_prefix = server_mod.clientPrefix(conn, &source_prefix_buf);
    var line_buf: [e2ee_group_max_line_bytes]u8 = undefined;
    const line = Srv.renderE2eeGroupLineFromPrefix(source_prefix, account, record, &line_buf) catch
        return self.failReply(conn, "E2EEGROUP", "BAD_PAYLOAD", "Group E2EE control record is too large");

    // A standalone server has no mesh signing authority and preserves the
    // Phase 4a local-only behavior. Once a node identity exists, every local
    // control enters the exact same signed replay/custody authority as
    // inbound mesh controls before any client delivery becomes visible.
    if (self.config.node_identity) |ident| {
        var origin_pubkey: [e2ee_group_relay.pubkey_len]u8 = undefined;
        var origin_sig: [e2ee_group_relay.sig_len]u8 = undefined;
        var relay_record = e2ee_group_relay.RelayRecord{
            .kind = record.kind,
            .channel = record.channel,
            .source_prefix = source_prefix,
            .account = account,
            .from_device = record.from_device,
            .to_account = record.to_account orelse "",
            .to_device = record.to_device orelse "",
            .payload = record.payload,
            .origin_node = ident.shortId(),
            .hlc = self.nextMeshHlc(),
        };
        e2ee_group_relay.stampOrigin(
            self.allocator,
            &relay_record,
            &ident.sign_kp,
            &origin_pubkey,
            &origin_sig,
        ) catch
            return self.warnReply(conn, "E2EEGROUP", "TEMPORARILY_UNAVAILABLE", "Could not sign group E2EE control");
        const wire = e2ee_group_relay.encode(self.allocator, relay_record) catch
            return self.warnReply(conn, "E2EEGROUP", "TEMPORARILY_UNAVAILABLE", "Could not stage group E2EE custody");
        defer self.allocator.free(wire);
        const peers = self.collectE2eeGroupOutboxPeers(null) catch
            return self.warnReply(conn, "E2EEGROUP", "TEMPORARILY_UNAVAILABLE", "Could not stage group E2EE custody");
        defer self.allocator.free(peers);

        server_mod.lockSpin(&self.e2ee_group_mesh_mu);
        const verification = self.e2ee_group_mesh_authority.verifyRecord(
            relay_record,
            self.meshWallMs(),
            mesh_clock_mod.default_max_future_skew_ms,
        ) catch {
            self.e2ee_group_mesh_mu.unlock();
            return self.warnReply(conn, "E2EEGROUP", "TEMPORARILY_UNAVAILABLE", "Could not verify group E2EE origin");
        };
        const verified = switch (verification) {
            .verified => |identity| identity,
            else => {
                self.e2ee_group_mesh_mu.unlock();
                return self.failReply(conn, "E2EEGROUP", "ORIGIN_REJECTED", "Group E2EE origin was rejected");
            },
        };
        self.e2ee_group_mesh_mu.unlock();
        var prepared_delivery = self.prepareE2eeGroupAttachmentDeliveryBatch(
            recipients.items,
            verified.relay_id,
            line,
        ) catch
            return self.warnReply(conn, "E2EEGROUP", "TEMPORARILY_UNAVAILABLE", "Could not retain group E2EE delivery");
        defer prepared_delivery.deinit();

        // Hold ADS1 through the authority admit. Once accepted, both
        // publications complete allocation-free before either lane opens.
        server_mod.lockSpin(&self.e2ee_group_mesh_mu);
        const admitted = self.e2ee_group_mesh_authority.admitAuthorizedWithCustody(
            verified,
            peers,
            wire,
        ) catch {
            self.e2ee_group_mesh_mu.unlock();
            return self.warnReply(conn, "E2EEGROUP", "TEMPORARILY_UNAVAILABLE", "Could not retain group E2EE custody");
        };
        switch (admitted.admission) {
            .accepted => prepared_delivery.commit(),
            else => {},
        }
        self.e2ee_group_mesh_mu.unlock();
        switch (admitted.admission) {
            .accepted => {
                prepared_delivery.release();
                self.driveE2eeGroupAttachmentDeliveries(recipients.items);
            },
            .duplicate => return,
            .origin_capacity => return self.warnReply(
                conn,
                "E2EEGROUP",
                "TEMPORARILY_UNAVAILABLE",
                "Group E2EE custody or receipt capacity is temporarily full",
            ),
            .equivocation, .retired => return self.failReply(
                conn,
                "E2EEGROUP",
                "ORIGIN_REJECTED",
                "Group E2EE origin was rejected",
            ),
        }
        self.driveAcceptedE2eeGroupCustody();
        return;
    }

    const delivered = self.deliverE2eeGroupLine(recipients.items, line);
    if (record.kind == .welcome and delivered == 0)
        return self.failReply(conn, "E2EEGROUP", "TARGET_UNAVAILABLE", "Target account/device is absent or offline");
}

pub fn handleE2eeKey(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const Srv = @typeInfo(@TypeOf(self)).pointer.child;
    const p = parsed.paramSlice();
    const sub = if (p.len == 0) "STATUS" else p[0];

    if (std.ascii.eqlIgnoreCase(sub, "STATUS")) {
        const account = conn.session.account() orelse
            return self.failReply(conn, "E2EEKEY", "NOT_LOGGED_IN", "Log in before managing E2EE device keys");
        const count = e2eeDeviceCount(self, account) catch
            return self.failReply(conn, "E2EEKEY", "TEMPORARILY_UNAVAILABLE", "Could not inspect the complete device directory");
        var b: [128]u8 = undefined;
        const body = std.fmt.bufPrint(&b, "STATUS account={s} devices={d}", .{ account, count }) catch return;
        return self.e2eeKeyReply(conn, body);
    }

    if (std.ascii.eqlIgnoreCase(sub, "LIST")) {
        const account = if (p.len >= 2) p[1] else (conn.session.account() orelse
            return self.failReply(conn, "E2EEKEY", "NOT_LOGGED_IN", "Log in before listing your E2EE device keys"));
        const entity = ircx_prop_store.Entity{ .kind = .user, .id = account };
        var views: [ircx_prop_store.user_max_props_per_entity]ircx_prop_store.EntryView = undefined;
        const rows = self.props.listPropsRaw(entity, &views) catch
            return self.failReply(conn, "E2EEKEY", "TEMPORARILY_UNAVAILABLE", "Could not inspect the complete device directory");
        var count: usize = 0;
        for (rows) |ev| {
            if (!e2ee_policy.isDevicePropKey(ev.key)) continue;
            const device = ev.key[e2ee_policy.device_prop_prefix.len..];
            const parsed_value = Srv.splitE2eeDeviceValue(ev.value) orelse continue;
            var b: [default_reply_bytes]u8 = undefined;
            const body = std.fmt.bufPrint(
                &b,
                "DEVICE account={s} id={s} alg={s} key={s}",
                .{ account, device, parsed_value.algorithm, parsed_value.public_key },
            ) catch continue;
            try self.e2eeKeyReply(conn, body);
            count += 1;
        }
        var end_buf: [128]u8 = undefined;
        const end = std.fmt.bufPrint(&end_buf, "END account={s} devices={d}", .{ account, count }) catch return;
        return self.e2eeKeyReply(conn, end);
    }

    if (std.ascii.eqlIgnoreCase(sub, "ADD")) {
        _ = conn.session.account() orelse
            return self.failReply(conn, "E2EEKEY", "NOT_LOGGED_IN", "Log in before adding E2EE device keys");
        if (p.len < 4) return self.failReply(conn, "E2EEKEY", "NEED_MORE_PARAMS", "Usage: E2EEKEY ADD <device-id> <algorithm> <public-key>");
        var key_buf: [e2ee_policy.device_prop_prefix.len + e2ee_policy.max_device_id_len]u8 = undefined;
        const key = e2ee_policy.devicePropKey(p[1], &key_buf) orelse
            return self.failReply(conn, "E2EEKEY", "BAD_DEVICE", "Device id must use A-Z, a-z, 0-9, dot, dash, or underscore");
        e2ee_policy.validateAdvertisement(p[1], p[2], p[3]) catch |err| switch (err) {
            error.InvalidDevice => return self.failReply(
                conn,
                "E2EEKEY",
                "BAD_DEVICE",
                "Device id must match the OGC1 directory identifier",
            ),
            error.InvalidKey => return self.failReply(conn, "E2EEKEY", "BAD_KEY", "Algorithm or public key is invalid"),
        };
        var value_buf: [e2ee_policy.max_device_value_len]u8 = undefined;
        const value = e2ee_policy.deviceValue(p[2], p[3], &value_buf) orelse
            return self.failReply(conn, "E2EEKEY", "BAD_KEY", "Algorithm or public key is invalid");
        const outcome = self.commitLocalDurableDeviceProp(conn, null, key, value, true);
        if (outcome != .committed)
            return self.durableDeviceFailureReply(conn, "E2EEKEY", outcome);
        var b: [128]u8 = undefined;
        const body = std.fmt.bufPrint(&b, "ADDED id={s} alg={s}", .{ p[1], p[2] }) catch return;
        return self.e2eeKeyReply(conn, body);
    }

    if (std.ascii.eqlIgnoreCase(sub, "DEL") or std.ascii.eqlIgnoreCase(sub, "DELETE")) {
        _ = conn.session.account() orelse
            return self.failReply(conn, "E2EEKEY", "NOT_LOGGED_IN", "Log in before deleting E2EE device keys");
        if (p.len < 2) return self.failReply(conn, "E2EEKEY", "NEED_MORE_PARAMS", "Usage: E2EEKEY DEL <device-id>");
        var key_buf: [e2ee_policy.device_prop_prefix.len + e2ee_policy.max_device_id_len]u8 = undefined;
        const key = e2ee_policy.devicePropKey(p[1], &key_buf) orelse
            return self.failReply(conn, "E2EEKEY", "BAD_DEVICE", "Device id must use A-Z, a-z, 0-9, dot, dash, or underscore");
        const outcome = self.commitLocalDurableDeviceProp(conn, null, key, "", false);
        if (outcome != .committed)
            return self.durableDeviceFailureReply(conn, "E2EEKEY", outcome);
        var b: [96]u8 = undefined;
        const body = std.fmt.bufPrint(&b, "DELETED id={s}", .{p[1]}) catch return;
        return self.e2eeKeyReply(conn, body);
    }

    return self.failReply(conn, "E2EEKEY", "INVALID_SUBCOMMAND", "Usage: E2EEKEY [STATUS|LIST [account]|ADD <device-id> <algorithm> <public-key>|DEL <device-id>]");
}
