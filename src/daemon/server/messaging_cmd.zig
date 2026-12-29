// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! TAGMSG, activity/typing/reactions, PRIVMSG/NOTICE/multiline, TOPIC, QUIT, and mask/auditorium helpers
//! Extracted from `server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");
const LiveRecipientReplica = server_mod.LinuxServer.LiveRecipientReplica;

const AcceptedAuthoredRelayV2 = server_mod.LinuxServer.AcceptedAuthoredRelayV2;
const ClientPrefixBuffer = server_mod.ClientPrefixBuffer;
const ConnState = server_mod.ConnState;
const MsgTags = server_mod.LinuxServer.MsgTags;
const MultilineState = server_mod.MultilineState;
const Numeric = server_mod.Numeric;
const RelayScope = server_mod.LinuxServer.RelayScope;
const RelayV2History = server_mod.LinuxServer.RelayV2History;
const ServerError = server_mod.ServerError;
const TaggedDeliveryMode = server_mod.LinuxServer.TaggedDeliveryMode;
const activity = server_mod.activity;
const appendToConn = server_mod.appendToConn;
const auditorium = server_mod.auditorium;
const batchTagValue = server_mod.batchTagValue;
const builtin = server_mod.builtin;
const channelChatterOf = server_mod.LinuxServer.channelChatterOf;
const channel_util_cmd = server_mod.LinuxServer.channel_util_cmd;
const clientIdFromMonitor = server_mod.clientIdFromMonitor;
const clientIdFromWorld = server_mod.clientIdFromWorld;
const clientOnlyTags = server_mod.clientOnlyTags;
const clientPrefix = server_mod.clientPrefix;
const clientTagsForSession = server_mod.clientTagsForSession;
const client_model = server_mod.client_model;
const color_strip = server_mod.color_strip;
const default_reply_bytes = server_mod.default_reply_bytes;
const dispatch = server_mod.dispatch;
const dmHistoryKey = server_mod.LinuxServer.dmHistoryKey;
const e2ee_policy = server_mod.e2ee_policy;
const findTagValue = server_mod.findTagValue;
const formatMessage = server_mod.formatMessage;
const guest_presence_route = server_mod.guest_presence_route;
const hostOf = server_mod.hostOf;
const irc_line = server_mod.irc_line;
const isBlockableCtcp = server_mod.isBlockableCtcp;
const isMultilineOpen = server_mod.isMultilineOpen;
const list = server_mod.list;
const lockSpin = server_mod.lockSpin;
const logConnectionDiagnostic = server_mod.logConnectionDiagnostic;
const mesh_clock_mod = server_mod.mesh_clock_mod;
const message_relay = server_mod.message_relay;
const mod_registry = server_mod.mod_registry;
const module_core = server_mod.module_core;
const monitorIdFromClient = server_mod.monitorIdFromClient;
const msgedit = server_mod.msgedit;
const msgid_mod = server_mod.msgid_mod;
const multiline = server_mod.multiline;
const node_identity = server_mod.node_identity;
const oper_mod = server_mod.oper_mod;
const overrideActive = server_mod.LinuxServer.overrideActive;
const permission_explain = server_mod.permission_explain;
const platform = server_mod.platform;
const queueNumeric = server_mod.queueNumeric;
const rate_budget_governor = server_mod.rate_budget_governor;
const retainCloseReason = server_mod.LinuxServer.retainCloseReason;
const rewriteDccOfferToSender = server_mod.rewriteDccOfferToSender;
const s2s_link = server_mod.s2s_link;
const sanitizeTopicClientTags = server_mod.sanitizeTopicClientTags;
const serverTimeValue = server_mod.serverTimeValue;
const serverTimeValueAt = server_mod.serverTimeValueAt;
const server_version = server_mod.server_version;
const services_mod = server_mod.services_mod;
const sessionCanUseTagmsg = server_mod.sessionCanUseTagmsg;
const session_migrate = server_mod.session_migrate;
const sessions_mod = server_mod.sessions_mod;
const silence = server_mod.silence;
const statusPrefixRank = server_mod.statusPrefixRank;
const stripFormattingPreserveNonEmpty = server_mod.stripFormattingPreserveNonEmpty;
const tagmsgHistoryEligible = server_mod.LinuxServer.tagmsgHistoryEligible;
const tokenIsNull = server_mod.LinuxServer.tokenIsNull;
const topic_tag = server_mod.topic_tag;
const utf8PrefixWithin = server_mod.utf8PrefixWithin;
const utf8_guard = server_mod.utf8_guard;
const wasmLogCb = server_mod.wasmLogCb;
const wasmNowCb = server_mod.wasmNowCb;
const wasmReplyCb = server_mod.wasmReplyCb;
const wasm_bridge = server_mod.wasm_bridge;
const who = server_mod.who;
const worldIdFromClient = server_mod.worldIdFromClient;
const world_model = server_mod.world_model;

pub fn handleTagmsg(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!sessionCanUseTagmsg(&conn.session)) {
        try queueNumeric(conn, .ERR_UNKNOWNCOMMAND, &.{"TAGMSG"}, "Unknown command");
        return;
    }
    if (senderSilenced(self, conn)) return;
    if (parsed.param_count < 1 or parsed.paramSlice()[0].len == 0) return;
    const raw_tags = parsed.tags_raw orelse return; // nothing to relay
    var tag_buf: [irc_line.max_client_tags_raw_len]u8 = undefined;
    var topic_strip_buf: [irc_line.max_client_tags_raw_len]u8 = undefined;
    var topic_label_buf: [topic_tag.max_label_len]u8 = undefined;
    const client_tags = clientOnlyTags(raw_tags, &tag_buf);
    const tags = sanitizeTopicClientTags(client_tags, &topic_strip_buf, null, &topic_label_buf);
    if (tags.len == 0) return;
    const target = parsed.paramSlice()[0];

    // Allocate one mesh event identity before local/remote fan-out. Every
    // reusable attachment receives the same stable msgid/time and remote
    // history can replay the exact event clients saw live.
    const event_hlc = self.nextMeshHlc();
    const event_time_ms = mesh_clock_mod.MeshClock.physicalOf(event_hlc);
    var msgid_buf: [msgid_mod.id_len]u8 = undefined;
    var message_id = msgid_mod.fromMeshEvent(self.config.node_id, event_hlc, &msgid_buf);

    var prefix_buf: ClientPrefixBuffer = undefined;
    const prefix = clientPrefix(conn, &prefix_buf);
    var msg_buf: [default_reply_bytes]u8 = undefined;
    const msg = std.fmt.bufPrint(&msg_buf, ":{s} TAGMSG {s}\r\n", .{
        prefix, target,
    }) catch return error.OutputTooSmall;
    var time_buf: [40]u8 = undefined;
    const ctags = MsgTags{
        .time_value = serverTimeValueAt(&time_buf, event_time_ms),
        .account = conn.session.account(),
        .client_tags = tags,
        .msgid = message_id,
        .is_bot = conn.session.isBot(),
    };
    const echo = conn.session.hasCap(.echo_message);

    if (world_model.isChannelName(target)) {
        if (self.channelConcealedOrMissing(id, target, overrideActive(conn))) {
            try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{target}, "No such channel");
            return;
        }
        if (self.botChannelSpeakDenied(conn, target)) {
            try queueNumeric(conn, .ERR_CANNOTSENDTOCHAN, &.{target}, "Cannot send to channel (bot grant)");
            return;
        }
        if (!self.messageSatisfiesEncryptionPolicy(target, tags, "", true)) {
            try self.messageFailReply(conn, "TAGMSG", "E2EE_REQUIRED", target, "Channel requires encrypted messages");
            return;
        }
        if (try self.channelSpeechGate(id, conn, target, target, "", false, 0, false) != .allow) return;
        const history_plan: ?RelayV2History = if (tagmsgHistoryEligible(tags)) .{
            .target = target,
            .sender = prefix,
            .text = "",
            .command = "TAGMSG",
            .client_tags = tags,
            .timestamp_ms = event_time_ms,
        } else null;
        var delivery_ids: std.ArrayList(client_model.ClientId) = .empty;
        defer delivery_ids.deinit(self.allocator);
        var accepted_v2: ?AcceptedAuthoredRelayV2 = null;
        defer if (accepted_v2) |*accepted| accepted.deinit(self.allocator);
        if (self.authoredRelayV2Configured()) {
            self.collectChannelDeliveryIds(
                target,
                0,
                if (echo) null else id,
                tags,
                &delivery_ids,
                .speech,
            ) catch {
                try self.failReply(conn, "TAGMSG", "TEMPORARILY_UNAVAILABLE", "Could not resolve the complete attachment delivery set");
                return;
            };
            accepted_v2 = self.admitAuthoredRelayV2(
                .tagmsg,
                target,
                0,
                prefix,
                conn.session.account() orelse "",
                tags,
                "",
                "",
                .channel,
                "",
                self.portableSessionTokenForClient(id, conn),
                (self.world.memberModes(target, worldIdFromClient(id)) orelse
                    world_model.MemberModes.empty()).bits,
                null,
                event_hlc,
                history_plan,
                .{ .recipients = delivery_ids.items, .line = msg, .is_bot = conn.session.isBot() },
            ) catch {
                try self.failReply(conn, "TAGMSG", "TEMPORARILY_UNAVAILABLE", "Mesh durable admit failed; event not sent — check mesh peers and retry");
                return;
            };
            if (accepted_v2) |accepted|
                message_id = msgid_mod.fromStableId(accepted.relay_id, &msgid_buf)
            else {
                try self.failReply(conn, "TAGMSG", "TEMPORARILY_UNAVAILABLE", "Mesh authority rejected the event; not delivered — retry or contact opers");
                return;
            }
        }
        var members = self.world.memberIterator(target) orelse return;
        const tagmsg_chatter = channelChatterOf(msg);
        while (members.next()) |member| {
            const mid = clientIdFromWorld(member.*);
            if (mid.eql(id) and !echo) continue;
            if (self.memberSkipsChatter(mid, tagmsg_chatter)) continue;
            const mconn = self.connFor(mid) orelse continue;
            if (!tagmsgHistoryEligible(tags) and
                @backingInt(self.connectionShedLevel(mconn)) >= @backingInt(rate_budget_governor.ShedLevel.drop_optional))
                continue;
            var visible_tags_buf: [irc_line.max_client_tags_raw_len]u8 = undefined;
            if (clientTagsForSession(&mconn.session, tags, &visible_tags_buf).len == 0) continue;
            self.deliverTaggedMode(
                mid,
                ctags,
                msg,
                if (accepted_v2) |accepted| accepted.deliveryMode() else .ordinary,
            ) catch continue;
        }
        if (accepted_v2 == null) self.recordHistoryTagmsgAt(target, conn, message_id, tags, event_time_ms);
        // Channel TAGMSG is a first-class mesh event. Relay the sanitized
        // client-only tags with the SAME origin HLC used above; receivers
        // filter tags per-capability before delivery and store eligible
        // reaction events under the same msgid (typing is never stored).
        var relay_msg = s2s_link.RelayMessage{
            .verb = .tagmsg,
            .target = target,
            .source_nick = conn.session.displayName(),
            .source_prefix = prefix,
            .account = conn.session.account() orelse "",
            .tags = tags,
            .text = "",
            .origin_node = self.config.node_id,
            .hlc = event_hlc,
        };
        var pk_buf: [message_relay.pubkey_len]u8 = undefined;
        var sig_buf: [message_relay.sig_len]u8 = undefined;
        self.signRelayOrigin(&relay_msg, &pk_buf, &sig_buf);
        if (relay_msg.origin_sig.len != 0)
            _ = self.relay_seen.observe(self.config.node_id, event_hlc)
        else
            _ = self.relay_seen.observeUnsigned(self.config.node_id, event_hlc);
        if (accepted_v2) |accepted| self.forwardAcceptedRelayV2(accepted.wire);
        _ = self.relayLegacyToPeers(relay_msg, .{ .channel = target }, accepted_v2 != null);
        // #33: typing and reaction tags also feed the ACTIVITY stream.
        var tag_it = std.mem.splitScalar(u8, tags, ';');
        while (tag_it.next()) |pair| {
            const eq = std.mem.indexOfScalar(u8, pair, '=') orelse {
                if (msgedit.isTypingTag(pair)) pushTypingActivity(self, id, conn, target, pair[0..0]) catch {};
                continue;
            };
            if (msgedit.isTypingTag(pair[0..eq])) {
                pushTypingActivity(self, id, conn, target, pair[eq + 1 ..]) catch {};
                break;
            }
        }
        if (findTagValue(tags, "+draft/react")) |rv| {
            pushReactionActivity(self, id, conn, target, rv, findTagValue(tags, "+draft/reply"), .add) catch {};
        } else if (findTagValue(tags, "+draft/unreact")) |rv| {
            pushReactionActivity(self, id, conn, target, rv, findTagValue(tags, "+draft/reply"), .remove) catch {};
        }
        return;
    }
    const recipient = self.world.findNick(target) orelse {
        const live_replica = if (self.authoredRelayV2Configured())
            self.liveAttachedReplicaForNick(target)
        else
            LiveRecipientReplica.none;
        const live_token: ?session_migrate.Token = switch (live_replica) {
            .none => null,
            .exact => |token| token,
            .unresolved => {
                try self.failReply(conn, "TAGMSG", "TEMPORARILY_UNAVAILABLE", "Live recipient session authority is ambiguous or unreachable; event not sent");
                return;
            },
        };
        const recipient_token = live_token orelse self.detachedReplicaTokenForNick(target) orelse {
            const target_home = self.meshNickHomeNode(target);
            const trusted_target_account = if (target_home) |home|
                self.trustedRemoteAccountAtNode(target, home)
            else
                null;
            if (self.authoredRelayV2Configured() and trusted_target_account != null)
                try self.failReply(conn, "TAGMSG", "TEMPORARILY_UNAVAILABLE", "Live recipient has no unambiguous portable session route; event not sent");
            if (self.liveOrdinaryGuest(target)) |guest_route| {
                const guest_home = message_relay.originShortId(guest_route.origin);
                const matching_home = target_home == null or target_home.? == guest_home;
                if (matching_home and trusted_target_account == null and !guest_route.local and guest_route.next_hop != 0) {
                    const account_guest_v2 = self.authoredRelayV2Configured() and conn.session.account() != null;
                    if (!account_guest_v2 and target_home == null and guest_route.next_hop != guest_home) {
                        try self.failReply(conn, "TAGMSG", "TEMPORARILY_UNAVAILABLE", "Far ordinary guests require a portable recipient route for TAGMSG");
                        return;
                    }
                    if (self.config.node_identity == null) return;
                    const sender_token = self.portableSessionTokenForClient(id, conn);
                    const exact_sender_token: ?sessions_mod.Token = if (conn.session.account()) |account| blk: {
                        const handle = self.sessions.resumeHandleForClient(account, monitorIdFromClient(id)) orelse break :blk null;
                        break :blk if (tokenIsNull(handle.token)) null else handle.token;
                    } else null;
                    var sender_ids: std.ArrayList(client_model.ClientId) = .empty;
                    defer sender_ids.deinit(self.allocator);
                    self.collectAttachedExactTokenClients(id, conn, &sender_ids) catch return;
                    if (account_guest_v2) {
                        if (exact_sender_token == null) {
                            try self.failReply(conn, "TAGMSG", "TEMPORARILY_UNAVAILABLE", "Authenticated guest delivery lacks an exact sender route; event not sent");
                            return;
                        }
                        var delivery_ids: std.ArrayList(client_model.ClientId) = .empty;
                        defer delivery_ids.deinit(self.allocator);
                        self.collectDirectDeliveryIds(
                            &.{},
                            sender_ids.items,
                            id,
                            echo,
                            tags,
                            &delivery_ids,
                        ) catch return;
                        var accepted = (self.admitAuthoredRelayV2WithGuestRecipient(
                            .tagmsg,
                            target,
                            0,
                            prefix,
                            conn.session.account() orelse "",
                            tags,
                            "",
                            "",
                            .direct_guest,
                            "",
                            exact_sender_token,
                            null,
                            null,
                            guest_route,
                            event_hlc,
                            null,
                            .{ .recipients = delivery_ids.items, .line = msg, .is_bot = conn.session.isBot() },
                        ) catch {
                            try self.failReply(conn, "TAGMSG", "TEMPORARILY_UNAVAILABLE", "Mesh durable admit failed; event not sent — check mesh peers and retry");
                            return;
                        }) orelse {
                            try self.failReply(conn, "TAGMSG", "TEMPORARILY_UNAVAILABLE", "Mesh authority rejected the event; not delivered — retry or contact opers");
                            return;
                        };
                        defer accepted.deinit(self.allocator);
                        message_id = msgid_mod.fromStableId(accepted.relay_id, &msgid_buf);
                        self.forwardAcceptedRelayV2(accepted.wire);
                        var guest_tags_time: [40]u8 = undefined;
                        const guest_tags = MsgTags{
                            .time_value = serverTimeValueAt(&guest_tags_time, event_time_ms),
                            .account = conn.session.account(),
                            .client_tags = tags,
                            .msgid = message_id,
                            .is_bot = conn.session.isBot(),
                        };
                        for (sender_ids.items) |sender_attachment| {
                            if (sender_attachment.eql(id) and !echo) continue;
                            const attachment = self.connFor(sender_attachment) orelse continue;
                            var visible_tags_buf: [irc_line.max_client_tags_raw_len]u8 = undefined;
                            if (clientTagsForSession(&attachment.session, tags, &visible_tags_buf).len == 0) continue;
                            self.deliverTaggedMode(sender_attachment, guest_tags, msg, accepted.deliveryMode()) catch {};
                        }
                        return;
                    }
                    var relay_msg = s2s_link.RelayMessage{
                        .verb = .tagmsg,
                        .target = target,
                        .source_nick = conn.session.displayName(),
                        .source_prefix = prefix,
                        .account = conn.session.account() orelse "",
                        .tags = tags,
                        .text = "",
                        .origin_node = self.config.node_id,
                        .hlc = event_hlc,
                    };
                    var pubkey_buf: [message_relay.pubkey_len]u8 = undefined;
                    var signature_buf: [message_relay.sig_len]u8 = undefined;
                    self.signRelayOrigin(&relay_msg, &pubkey_buf, &signature_buf);
                    const scope: RelayScope = if (target_home == null)
                        .{ .guest_next_hop = .{ .node = guest_route.next_hop, .sender_token = sender_token } }
                    else if (sender_token) |token|
                        .{ .session_nick = .{ .nick = target, .token = token } }
                    else
                        .{ .nick = target };
                    if (self.relayLegacyToPeers(relay_msg, scope, false) == 0) {
                        try self.failReply(conn, "TAGMSG", "TEMPORARILY_UNAVAILABLE", "Signed guest route is not reachable; event not sent");
                        return;
                    }
                    for (sender_ids.items) |sender_attachment| {
                        if (sender_attachment.eql(id) and !echo) continue;
                        const attachment = self.connFor(sender_attachment) orelse continue;
                        var visible_tags_buf: [irc_line.max_client_tags_raw_len]u8 = undefined;
                        if (clientTagsForSession(&attachment.session, tags, &visible_tags_buf).len == 0) continue;
                        self.deliverTaggedMode(sender_attachment, ctags, msg, .ordinary) catch {};
                    }
                    return;
                }
            }
            return;
        };
        if (self.config.node_identity == null) return;
        const sender_token = self.portableSessionTokenForClient(id, conn);
        var sender_ids: std.ArrayList(client_model.ClientId) = .empty;
        defer sender_ids.deinit(self.allocator);
        self.collectAttachedExactTokenClients(id, conn, &sender_ids) catch return;
        var delivery_ids: std.ArrayList(client_model.ClientId) = .empty;
        defer delivery_ids.deinit(self.allocator);
        self.collectDirectDeliveryIds(
            &.{},
            sender_ids.items,
            id,
            echo,
            tags,
            &delivery_ids,
        ) catch return;
        var accepted = (self.admitAuthoredRelayV2(
            .tagmsg,
            target,
            0,
            prefix,
            conn.session.account() orelse "",
            tags,
            "",
            "",
            .direct,
            "",
            sender_token,
            null,
            recipient_token,
            event_hlc,
            null,
            .{ .recipients = delivery_ids.items, .line = msg, .is_bot = conn.session.isBot() },
        ) catch {
            try self.failReply(conn, "TAGMSG", "TEMPORARILY_UNAVAILABLE", "Mesh durable admit failed; event not sent — check mesh peers and retry");
            return;
        }) orelse {
            try self.failReply(conn, "TAGMSG", "TEMPORARILY_UNAVAILABLE", "Mesh authority rejected the event; not delivered — retry or contact opers");
            return;
        };
        defer accepted.deinit(self.allocator);
        message_id = msgid_mod.fromStableId(accepted.relay_id, &msgid_buf);
        self.forwardAcceptedRelayV2(accepted.wire);

        var relay_msg = s2s_link.RelayMessage{
            .verb = .tagmsg,
            .target = target,
            .source_nick = conn.session.displayName(),
            .source_prefix = prefix,
            .account = conn.session.account() orelse "",
            .tags = tags,
            .text = "",
            .origin_node = self.config.node_id,
            .hlc = event_hlc,
        };
        var pk_buf: [message_relay.pubkey_len]u8 = undefined;
        var sig_buf: [message_relay.sig_len]u8 = undefined;
        self.signRelayOrigin(&relay_msg, &pk_buf, &sig_buf);
        _ = self.relayLegacyToPeers(relay_msg, .{ .session_nick = .{
            .nick = target,
            .token = recipient_token,
            .also_token = sender_token,
        } }, true);

        for (sender_ids.items) |sender_attachment| {
            if (sender_attachment.eql(id) and !echo) continue;
            const attachment = self.connFor(sender_attachment) orelse continue;
            var visible_tags_buf: [irc_line.max_client_tags_raw_len]u8 = undefined;
            if (clientTagsForSession(&attachment.session, tags, &visible_tags_buf).len == 0) continue;
            self.deliverPreparedTagged(sender_attachment, ctags, msg) catch {};
        }
        return;
    };
    const recipient_id = clientIdFromWorld(recipient);
    const rconn = self.connFor(recipient_id) orelse return;
    var recipient_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer recipient_ids.deinit(self.allocator);
    self.collectAttachedExactTokenClients(recipient_id, rconn, &recipient_ids) catch {
        try self.failReply(conn, "TAGMSG", "TEMPORARILY_UNAVAILABLE", "Could not resolve the complete session recipient set");
        return;
    };
    var sender_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer sender_ids.deinit(self.allocator);
    if (!self.clientsShareExactToken(id, conn, recipient_id, rconn)) {
        self.collectAttachedExactTokenClients(id, conn, &sender_ids) catch {
            try self.failReply(conn, "TAGMSG", "TEMPORARILY_UNAVAILABLE", "Could not resolve the complete session sender set");
            return;
        };
    }
    const recipient_account = rconn.session.account();
    if (!try dmRecipientAllowed(self, id, conn, recipient_id, rconn, target, "TAGMSG", "", false)) return;
    var dm_key_buf: [320]u8 = undefined;
    const store_target = dmHistoryKey(
        conn.session.displayName(),
        conn.session.account(),
        target,
        recipient_account,
        &dm_key_buf,
    );
    const sender_token = self.portableSessionTokenForClient(id, conn);
    const recipient_token = self.portableSessionTokenForClient(recipient_id, rconn);
    const recipient_guest_route = self.localGuestRouteForClient(rconn);
    const guest_v2 = self.authoredRelayV2Configured() and
        sender_token != null and recipient_guest_route != null;
    if (self.authoredRelayV2Configured() and sender_token != null and
        !std.mem.allEqual(u8, &rconn.guest_id, 0) and recipient_guest_route == null)
    {
        try self.failReply(conn, "TAGMSG", "TEMPORARILY_UNAVAILABLE", "Local guest incarnation authority is unavailable; event not sent");
        return;
    }
    var delivery_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer delivery_ids.deinit(self.allocator);
    self.collectDirectDeliveryIds(
        recipient_ids.items,
        sender_ids.items,
        id,
        echo,
        tags,
        &delivery_ids,
    ) catch {
        try self.failReply(conn, "TAGMSG", "TEMPORARILY_UNAVAILABLE", "Could not resolve the complete attachment delivery set");
        return;
    };
    var accepted_v2: ?AcceptedAuthoredRelayV2 = null;
    defer if (accepted_v2) |*accepted| accepted.deinit(self.allocator);
    if ((recipient_token != null or guest_v2) and self.authoredRelayV2Configured()) {
        accepted_v2 = (if (guest_v2) self.admitAuthoredRelayV2WithGuestRecipient(
            .tagmsg,
            target,
            0,
            prefix,
            conn.session.account() orelse "",
            tags,
            "",
            "",
            .direct_guest,
            "",
            sender_token,
            null,
            null,
            recipient_guest_route,
            event_hlc,
            null,
            .{ .recipients = delivery_ids.items, .line = msg, .is_bot = conn.session.isBot() },
        ) else self.admitAuthoredRelayV2(
            .tagmsg,
            target,
            0,
            prefix,
            conn.session.account() orelse "",
            tags,
            "",
            "",
            .direct,
            "",
            sender_token,
            null,
            recipient_token,
            event_hlc,
            if (store_target) |key| if (tagmsgHistoryEligible(tags)) .{
                .target = key,
                .sender = prefix,
                .text = "",
                .command = "TAGMSG",
                .client_tags = tags,
                .timestamp_ms = event_time_ms,
            } else null else null,
            .{ .recipients = delivery_ids.items, .line = msg, .is_bot = conn.session.isBot() },
        )) catch {
            try self.failReply(conn, "TAGMSG", "TEMPORARILY_UNAVAILABLE", "Mesh durable admit failed; event not sent — check mesh peers and retry");
            return;
        };
        if (accepted_v2) |accepted|
            message_id = msgid_mod.fromStableId(accepted.relay_id, &msgid_buf)
        else {
            try self.failReply(conn, "TAGMSG", "TEMPORARILY_UNAVAILABLE", "Mesh authority rejected the event; not delivered — retry or contact opers");
            return;
        }
    }
    for (recipient_ids.items) |recipient_attachment| {
        const attachment = self.connFor(recipient_attachment) orelse continue;
        var visible_tags_buf: [irc_line.max_client_tags_raw_len]u8 = undefined;
        if (clientTagsForSession(&attachment.session, tags, &visible_tags_buf).len == 0) continue;
        self.deliverTaggedMode(
            recipient_attachment,
            ctags,
            msg,
            if (accepted_v2) |accepted| accepted.deliveryMode() else .ordinary,
        ) catch {};
    }
    for (sender_ids.items) |sender_attachment| {
        if (sender_attachment.eql(id) and !echo) continue;
        var already_recipient = false;
        for (recipient_ids.items) |recipient_attachment| if (sender_attachment.eql(recipient_attachment)) {
            already_recipient = true;
            break;
        };
        if (already_recipient) continue;
        const attachment = self.connFor(sender_attachment) orelse continue;
        var visible_tags_buf: [irc_line.max_client_tags_raw_len]u8 = undefined;
        if (clientTagsForSession(&attachment.session, tags, &visible_tags_buf).len == 0) continue;
        self.deliverTaggedMode(
            sender_attachment,
            ctags,
            msg,
            if (accepted_v2) |accepted| accepted.deliveryMode() else .ordinary,
        ) catch {};
    }
    if (accepted_v2) |accepted| {
        self.forwardAcceptedRelayV2(accepted.wire);
        var relay_msg = s2s_link.RelayMessage{
            .verb = .tagmsg,
            .target = target,
            .source_nick = conn.session.displayName(),
            .source_prefix = prefix,
            .account = conn.session.account() orelse "",
            .tags = tags,
            .text = "",
            .origin_node = self.config.node_id,
            .hlc = event_hlc,
        };
        var pk_buf: [message_relay.pubkey_len]u8 = undefined;
        var sig_buf: [message_relay.sig_len]u8 = undefined;
        self.signRelayOrigin(&relay_msg, &pk_buf, &sig_buf);
        if (recipient_token) |token| {
            _ = self.relayLegacyToPeers(relay_msg, .{ .session_nick = .{
                .nick = target,
                .token = token,
                .also_token = sender_token,
            } }, true);
        }
    }
    if (accepted_v2 == null) {
        if (store_target) |key| self.recordHistoryTagmsgAt(key, conn, message_id, tags, event_time_ms);
    }
}

pub fn handleActivity(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    return channel_util_cmd.handleActivity(self, id, conn, parsed);
}

fn activityRecipientVisible(self: anytype, channel: []const u8, sender_id: client_model.ClientId, recipient_id: client_model.ClientId) bool {
    if (!self.world.channelHasExtFlag(channel, .auditorium)) return true;
    const rconn = self.connFor(recipient_id) orelse return false;
    if (rconn.session.isOper()) return true;
    const swid = worldIdFromClient(sender_id);
    const rwid = worldIdFromClient(recipient_id);
    if (swid.eql(rwid)) return true;
    const sender_rank = auditoriumRank(self.world.memberModes(channel, swid) orelse world_model.MemberModes.empty());
    const viewer_rank = auditoriumRank(self.world.memberModes(channel, rwid) orelse world_model.MemberModes.empty());
    return auditorium.visibleTo(viewer_rank, sender_rank);
}

/// Push a typing ActivityEvent to a channel's activity-stream subscribers
/// (server-relayed as `:<typer> ACTIVITY <#chan> typing <state>`), skipping
/// the typer. Best-effort; an unknown typing value is dropped.
pub fn pushTypingActivity(self: anytype, id: client_model.ClientId, conn: *ConnState, channel: []const u8, state_value: []const u8) !void {
    const subs = self.activity_subs.subscribers(channel);
    if (subs.len == 0) return;
    const state = activity.TypingState.parse(state_value) catch return;
    var prefix_buf: ClientPrefixBuffer = undefined;
    var line_buf: [default_reply_bytes]u8 = undefined;
    const line = try formatMessage(&line_buf, clientPrefix(conn, &prefix_buf), "ACTIVITY", &.{ channel, "typing", state.token() }, null);
    for (subs) |sid| {
        const cid = clientIdFromMonitor(sid);
        if (cid.eql(id)) continue;
        if (!self.world.isMember(channel, worldIdFromClient(cid))) continue;
        if (!activityRecipientVisible(self, channel, id, cid)) continue;
        self.deliver(cid, line) catch continue;
    }
}

/// Push a reaction ActivityEvent (`:reactor ACTIVITY <#chan> react|unreact
/// <msgid> <reaction>`) to subscribers. Requires a `+draft/reply` target
/// msgid; an empty/oversized reaction is dropped.
///
/// The tally is recorded before the subscriber check. An empty subscriber
/// set used to return first, so a client who subscribed after this returned
/// had no stored tally to read.
pub fn pushReactionActivity(self: anytype, id: client_model.ClientId, conn: *ConnState, channel: []const u8, react_value: []const u8, reply_target: ?[]const u8, op: activity.ReactionOp) !void {
    const r = activity.Reaction.fromTagsWithOp(react_value, reply_target, op) catch return;
    self.activity_subs.recordReaction(channel, monitorIdFromClient(id), r) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => {},
    };
    const subs = self.activity_subs.subscribers(channel);
    if (subs.len == 0) return;
    const verb: []const u8 = if (r.op == .add) "react" else "unreact";
    var prefix_buf: ClientPrefixBuffer = undefined;
    var line_buf: [default_reply_bytes]u8 = undefined;
    const line = try formatMessage(&line_buf, clientPrefix(conn, &prefix_buf), "ACTIVITY", &.{ channel, verb, r.target_msgid, r.reaction }, null);
    for (subs) |sid| {
        const cid = clientIdFromMonitor(sid);
        if (cid.eql(id)) continue;
        if (!self.world.isMember(channel, worldIdFromClient(cid))) continue;
        if (!activityRecipientVisible(self, channel, id, cid)) continue;
        self.deliver(cid, line) catch continue;
    }
}

/// Push a presence ActivityEvent to the activity-stream subscribers of every
/// channel the client is in (`:client ACTIVITY <#chan> presence <state>`),
/// on AWAY set/clear. Best-effort; skips the client itself.
pub fn pushPresenceActivity(self: anytype, id: client_model.ClientId, conn: *ConnState, availability: activity.Availability) void {
    var prefix_buf: ClientPrefixBuffer = undefined;
    const prefix = clientPrefix(conn, &prefix_buf);
    var line_buf: [default_reply_bytes]u8 = undefined;
    var it = self.world.channels.iterator();
    while (it.next()) |entry| {
        if (!entry.value_ptr.members.contains(worldIdFromClient(id))) continue;
        const chan = entry.key_ptr.*;
        const subs = self.activity_subs.subscribers(chan);
        if (subs.len == 0) continue;
        const line = formatMessage(&line_buf, prefix, "ACTIVITY", &.{ chan, "presence", availability.token() }, null) catch continue;
        for (subs) |sid| {
            const cid = clientIdFromMonitor(sid);
            if (cid.eql(id)) continue;
            if (!self.world.isMember(chan, worldIdFromClient(cid))) continue;
            if (!activityRecipientVisible(self, chan, id, cid)) continue;
            self.deliver(cid, line) catch continue;
        }
    }
}

/// Whether `conn`'s outbound messages must be silently dropped before
/// delivery. Unifies the three independent silencing mechanisms so they
/// always work together on every message path (PRIVMSG/NOTICE, IRCX DATA,
/// reassembled multiline):
///   * +z GAG (IRCX, IP-keyed, oper-set; authoritative via the `gags` set so
///     it survives reconnect and covers every nick on the IP)
///   * Warden quarantine (network silence set by a WARD quarantine action)
///   * SHUN (network-wide silence; matches by IP, nick, or host-mask; opers
///     exempt)
pub fn senderSilenced(self: anytype, conn: *ConnState) bool {
    return senderSilenceKind(self, conn) != .none;
}

/// Which network silence drops this sender's messages, in check order.
pub fn senderSilenceKind(self: anytype, conn: *ConnState) permission_explain.Silence {
    if (conn.gagged) return .gag;
    const real_ip = conn.session.realHost();
    if (real_ip.len > 0 and self.gags.count() > 0 and self.gags.contains(real_ip)) return .gag;
    if (conn.session.isRestricted()) return .restricted;
    if (self.shuns.count() > 0 and !conn.session.isOper()) {
        const now = self.nowMs();
        // A SHUN pattern may be an IP, a nick, or a nick!user@host glob — so
        // test the active shuns against each identity facet the client
        // presents. Any match silences the sender.
        const nick = conn.session.displayName();
        const ip = conn.session.realHost();
        if (nick.len > 0 and self.shuns.isShunned(nick, now)) return .shun;
        if (ip.len > 0 and self.shuns.isShunned(ip, now)) return .shun;
        var hm_buf: ClientPrefixBuffer = undefined;
        {
            const hm = clientPrefix(conn, &hm_buf);
            if (self.shuns.isShunned(hm, now)) return .shun;
        }
    }
    return .none;
}

pub fn handleMessage(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    parsed: *const irc_line.LineView,
    command: []const u8,
) !void {
    // GAG + quarantine + SHUN are applied together for every message path.
    if (senderSilenced(self, conn)) return;
    // NOTICE must never generate an automatic error reply (RFC 1459):
    // missing recipient/text is silently dropped to prevent bot reply loops.
    const is_notice = std.ascii.eqlIgnoreCase(command, "NOTICE");
    if (parsed.param_count < 1 or parsed.paramSlice()[0].len == 0) {
        if (!is_notice) {
            var reason_buf: [64]u8 = undefined;
            const reason = std.fmt.bufPrint(&reason_buf, "No recipient given ({s})", .{command}) catch "No recipient given";
            try queueNumeric(conn, .ERR_NORECIPIENT, &.{}, reason);
        }
        return;
    }
    if (parsed.param_count < 2 or parsed.paramSlice()[1].len == 0) {
        if (!is_notice) try queueNumeric(conn, .ERR_NOTEXTTOSEND, &.{}, "No text to send");
        return;
    }
    const text = parsed.paramSlice()[1];
    if (!try messageContentGates(self, id, conn, command, parsed.paramSlice()[0], text, is_notice)) return;
    // Reset the WHOIS idle clock on a real PRIVMSG (NOTICE never resets idle,
    // by convention — so bots/services don't keep a user looking "active").
    if (!is_notice) {
        conn.last_message_ms = self.nowMs();
        self.publishWhoisProfile(conn, false);
    }

    // `PRIVMSG a,#b,c :text`: deliver to each comma-separated target, capped
    // at MAXTARGETS to bound fan-out / resist spam amplification.
    var targets = std.mem.splitScalar(u8, parsed.paramSlice()[0], ',');
    var ntarget: u32 = 0;
    var unique_targets: [64][]const u8 = undefined;
    var unique_count: usize = 0;
    // A per-connection-class `max_targets` cap (when set) overrides the global
    // advertised MAXTARGETS for this client's fan-out.
    const target_cap: u32 = if (conn.class_policy.max_targets != 0)
        conn.class_policy.max_targets
    else
        self.config.maxtargets;
    while (targets.next()) |target| {
        if (target.len == 0) continue;
        var duplicate = false;
        for (unique_targets[0..unique_count]) |seen| {
            if (sameResolvedMessageTarget(self, seen, target)) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;
        ntarget += 1;
        if (ntarget > target_cap) {
            try queueNumeric(conn, .ERR_TOOMANYTARGETS, &.{target}, "Too many recipients");
            break;
        }
        if (unique_count < unique_targets.len) {
            unique_targets[unique_count] = target;
            unique_count += 1;
        }
        const bare_target = stripStatusMsgPrefix(target);
        if (world_model.isChannelName(bare_target) and self.channelConcealedOrMissing(id, bare_target, overrideActive(conn))) {
            if (!is_notice) try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{target}, "No such channel");
            continue;
        }
        if (self.botChannelSpeakDenied(conn, bare_target)) {
            if (!is_notice) try queueNumeric(conn, .ERR_CANNOTSENDTOCHAN, &.{target}, "Cannot send to channel (bot grant)");
            continue;
        }
        if (!try chanBadwordGate(self, id, conn, command, bare_target, text, is_notice)) continue;
        try messageOne(self, id, conn, command, target, text, parsed.tags_raw);
    }
}

/// Body-dependent veto gates shared by PRIVMSG/NOTICE and reassembled
/// draft/multiline: the message_pre_deliver hook, utf8only, and the
/// content filter. Returns true if delivery may proceed; on a drop it emits
/// the appropriate FAIL (PRIVMSG) or stays silent (NOTICE) and returns
/// false. Callers apply gag/shun and parameter checks beforehand.
pub fn messageContentGates(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    command: []const u8,
    target: []const u8,
    text: []const u8,
    is_notice: bool,
) !bool {
    // message_pre_deliver typed hook (veto-capable): a subscribed module/plugin
    // may drop the message by clearing `approved`. No subscriber today =>
    // approved stays true. An unavailable or failed veto subscriber denies
    // delivery through the runtime bus; its failure is counted.
    {
        var mpd = mod_registry.MessagePreDeliverPayload{
            .source_id = @as(u64, @bitCast(id)),
            .target = target,
            .text = text,
        };
        if (!self.module_runtime.approve(.message_pre_deliver, self, &mpd)) return false;
    }
    if (self.wasm.count() > 0 and self.wasm.hasHook("message_pre_deliver")) {
        var parsed_stub = irc_line.LineView{ .raw = "", .command = command };
        var wcore = module_core.Core{
            .services = .{ .allocator = self.allocator, .config = &self.config },
            .server = self,
            .id = id,
            .conn = conn,
            .parsed = &parsed_stub,
            .line = "",
        };
        const host = wasm_bridge.HostBindings{
            .ctx = &wcore,
            .reply = wasmReplyCb,
            .log = wasmLogCb,
            .now_ms = wasmNowCb,
        };
        switch (self.wasm.dispatchHook("message_pre_deliver", host)) {
            .stop => return false,
            .continue_, .not_found, .denied, .trap => {},
        }
    }
    // utf8only: reject malformed UTF-8 bodies with a standard-replies FAIL and
    // drop the message (ISUPPORT advertises UTF8ONLY). Arbitrary standard
    // replies require capability negotiation, so legacy PRIVMSG clients get
    // failReply's server-NOTICE fallback. NOTICE stays silent.
    if (!utf8_guard.isValidMessageBody(text)) {
        if (!is_notice) try self.failReply(
            conn,
            command,
            utf8_guard.INVALID_UTF8_CODE,
            utf8_guard.DEFAULT_INVALID_UTF8_DESCRIPTION,
        );
        return false;
    }
    // Content filter: block messages matching an oper-curated pattern.
    // Opers are exempt; NOTICE drops silently (no auto-reply), PRIVMSG FAILs.
    // Match both the raw text AND a formatting-stripped copy so a filtered
    // word can't be smuggled past the content filter via embedded mIRC color/format codes.
    // The strip buffer matches the largest deliverable body so an oversized
    // colour-formatted message still gets a full strip (not a silent skip
    // that would leave only the raw-text match — CWE-693 policy bypass).
    if (!conn.session.isOper()) {
        var filtered = self.content_filter.matches(text);
        if (!filtered and color_strip.hasFormatting(text)) {
            var strip_buf: [default_reply_bytes]u8 = undefined;
            if (color_strip.stripFormattingWith(.{ .max_output_bytes = default_reply_bytes }, text, &strip_buf)) |clean| {
                filtered = self.content_filter.matches(clean);
            } else |_| {}
        }
        if (filtered) {
            if (!is_notice) try self.failReply(conn, command, "ONYX_FILTERED", "Message blocked by the content filter");
            return false;
        }
    }
    // Per-channel bad-word filter (svc_chanbadwords): channel-op-managed list,
    // channel targets only (after stripping any leading STATUSMSG prefix).
    // Comma-separated targets are also checked per-target in handleMessage.
    if (std.mem.indexOfScalar(u8, target, ',') == null) {
        if (!try chanBadwordGate(self, id, conn, command, stripStatusMsgPrefix(target), text, is_notice)) return false;
    }
    return true;
}

fn stripStatusMsgPrefix(target: []const u8) []const u8 {
    if (target.len >= 2 and statusPrefixRank(target[0]) > 0 and world_model.isChannelName(target[1..])) {
        return target[1..];
    }
    return target;
}

fn chanBadwordGate(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    command: []const u8,
    chan: []const u8,
    text: []const u8,
    is_notice: bool,
) !bool {
    if (chan.len != 0 and world_model.isChannelName(chan) and !conn.session.isOper()) {
        if (self.channelConcealedOrMissing(id, chan, overrideActive(conn))) return true;
        const exempt = if (self.world.memberModes(chan, worldIdFromClient(id))) |mm| mm.isOperator() else false;
        if (!exempt) {
            if (self.account_services) |svc| {
                if (svc.chanBadwordMatches(chan, text)) {
                    if (!is_notice) try self.failReply(conn, command, "ONYX_FILTERED", "Message blocked by the channel word filter");
                    return false;
                }
            }
        }
    }
    return true;
}

pub fn sameResolvedMessageTarget(self: anytype, a: []const u8, b: []const u8) bool {
    if (std.ascii.eqlIgnoreCase(a, b)) return true;
    const an = self.world.findNick(a) orelse return false;
    const bn = self.world.findNick(b) orelse return false;
    return an.eql(bn);
}

/// Route one line from a draft/multiline-capable client into the per-conn
/// reassembler. Returns true when the line was consumed (a multiline BATCH
/// open/close or a tagged chunk); false to let normal dispatch handle it.
pub fn routeMultiline(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    parsed: *const irc_line.LineView,
    line: []const u8,
) !bool {
    const is_batch = std.ascii.eqlIgnoreCase(parsed.command, "BATCH");

    if (conn.multiline) |ms| {
        // A batch is open: a BATCH line is its close, anything tagged with
        // our reference is a chunk. Any assembler error aborts + FAILs.
        if (is_batch) {
            const msg = ms.assembler.finish(line, ms.out) catch {
                abortMultiline(self, conn);
                try self.failReply(conn, "BATCH", "MULTILINE_INVALID", "Invalid multiline batch");
                return true;
            };
            try deliverMultiline(self, id, conn, msg.command, msg.target, msg.value, ms.clientTags());
            abortMultiline(self, conn); // batch closed; release the buffer
            return true;
        }
        if (batchTagValue(parsed)) |ref| {
            if (std.mem.eql(u8, ref, ms.assembler.reference())) {
                if (ms.assembler.line_count >= self.config.multiline_max_lines) {
                    abortMultiline(self, conn);
                    try self.failReply(conn, "BATCH", "MULTILINE_INVALID", "Invalid multiline batch");
                    return true;
                }
                ms.assembler.append(line, ms.out) catch {
                    abortMultiline(self, conn);
                    try self.failReply(conn, "BATCH", "MULTILINE_INVALID", "Invalid multiline batch");
                    return true;
                };
                return true;
            }
        }
        return false; // unrelated line; leave the open batch untouched
    }

    // No open batch: only consume a `BATCH +ref draft/multiline target` open.
    if (is_batch and isMultilineOpen(parsed)) {
        const ms = self.allocator.create(MultilineState) catch return false;
        const out = self.allocator.alloc(u8, self.config.multiline_max_bytes) catch {
            self.allocator.destroy(ms);
            return false;
        };
        ms.* = .{ .out = out };
        ms.assembler.begin(line) catch {
            self.allocator.free(ms.out);
            self.allocator.destroy(ms);
            try self.failReply(conn, "BATCH", "MULTILINE_INVALID", "Invalid multiline batch");
            return true;
        };
        if (ms.assembler.reference().len > self.config.multiline_ref_len or
            ms.assembler.target().len > self.config.multiline_target_len)
        {
            self.allocator.free(ms.out);
            self.allocator.destroy(ms);
            try self.failReply(conn, "BATCH", "MULTILINE_INVALID", "Invalid multiline batch");
            return true;
        }
        if (parsed.tags_raw) |raw| {
            const trimmed = if (raw.len != 0 and raw[0] == '@') raw[1..] else raw;
            const clean = clientOnlyTags(trimmed, &ms.client_tags_buf);
            ms.client_tags_len = clean.len;
        }
        conn.multiline = ms;
        return true;
    }
    return false;
}

/// Deliver a reassembled multiline message, preserving opening client-only
/// tags. Recipients that negotiated both `draft/multiline` and `batch` receive
/// an outbound `BATCH +<ref> draft/multiline <target>` envelope; all other
/// recipients receive the fallback per-newline PRIVMSG/NOTICE lines.
pub fn deliverMultiline(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    command: multiline.PayloadCommand,
    target: []const u8,
    value: []const u8,
    client_tags: ?[]const u8,
) !void {
    if (senderSilenced(self, conn)) return;
    const cmd = command.token();
    const is_notice = command == .notice;
    const bare_target = stripStatusMsgPrefix(target);
    const is_channel = world_model.isChannelName(bare_target);
    if (is_channel and self.channelConcealedOrMissing(id, bare_target, overrideActive(conn))) {
        if (!is_notice) try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{target}, "No such channel");
        return;
    }
    if (self.botChannelSpeakDenied(conn, bare_target)) {
        if (!is_notice) try queueNumeric(conn, .ERR_CANNOTSENDTOCHAN, &.{target}, "Cannot send to channel (bot grant)");
        return;
    }
    if (!try messageContentGates(self, id, conn, cmd, target, value, is_notice)) return;

    const budget = (try ordinaryMessageTextBudget(conn, cmd, target)) orelse {
        try self.failReply(conn, "BATCH", "MULTILINE_INVALID", "Multiline target exceeds the IRC line limit");
        return;
    };
    var seg_count: usize = 0;
    var it = std.mem.splitScalar(u8, value, '\n');
    while (it.next()) |segment| {
        if (segment.len > budget) {
            try self.failReply(conn, "BATCH", "MULTILINE_INVALID", "Multiline segment exceeds the IRC line limit");
            return;
        }
        seg_count += 1;
    }

    const min_rank: u8 = if (target.len >= 2 and is_channel) statusPrefixRank(target[0]) else 0;
    const wants_batch_fanout = multilineHasBatchRecipient(self, id, conn, target, bare_target, is_channel, min_rank);
    const skip_batch = wants_batch_fanout and !self.authoredRelayV2Configured();

    var delivered_segments: std.ArrayList([]const u8) = .empty;
    defer delivered_segments.deinit(self.allocator);
    var first_msgid_buf: [msgid_mod.id_len]u8 = undefined;
    var first_msgid_len: usize = 0;
    var first_time_ms: u64 = 0;

    var deliver_it = std.mem.splitScalar(u8, value, '\n');
    while (deliver_it.next()) |segment| {
        var delivered = false;
        var seg_time_ms: u64 = 0;
        var seg_msgid_buf: [msgid_mod.id_len]u8 = undefined;
        var seg_msgid_len: usize = 0;
        try messageOneLongOpts(self, id, conn, cmd, target, segment, client_tags, .{
            .skip_multiline_batch = skip_batch,
            .out_delivered = &delivered,
            .out_event_time_ms = &seg_time_ms,
            .out_msgid = &seg_msgid_buf,
            .out_msgid_len = &seg_msgid_len,
        });
        if (delivered and skip_batch) {
            if (delivered_segments.items.len == 0) {
                first_time_ms = seg_time_ms;
                first_msgid_len = seg_msgid_len;
                @memcpy(first_msgid_buf[0..seg_msgid_len], seg_msgid_buf[0..seg_msgid_len]);
            }
            delivered_segments.append(self.allocator, segment) catch {};
        }
    }

    if (!skip_batch or delivered_segments.items.len == 0) return;

    var ref_buf: [24]u8 = undefined;
    const ref = buildMultilineBatchRef(first_msgid_buf[0..first_msgid_len], first_time_ms, &ref_buf);
    var prefix_buf: ClientPrefixBuffer = undefined;
    const sender_prefix = clientPrefix(conn, &prefix_buf);
    var time_buf: [40]u8 = undefined;
    var clean_tag_buf: [irc_line.max_client_tags_raw_len]u8 = undefined;
    const clean_tags: ?[]const u8 = if (client_tags) |raw| blk: {
        const clean = clientOnlyTags(raw, &clean_tag_buf);
        break :blk if (clean.len == 0) null else clean;
    } else null;
    const open_tags = MsgTags{
        .time_value = serverTimeValueAt(&time_buf, first_time_ms),
        .account = conn.session.account(),
        .client_tags = clean_tags,
        .msgid = if (first_msgid_len != 0) first_msgid_buf[0..first_msgid_len] else null,
        .is_bot = conn.session.isBot(),
    };
    var open_line_buf: [default_reply_bytes]u8 = undefined;
    const open_line = std.fmt.bufPrint(&open_line_buf, ":{s} BATCH +{s} {s} {s}\r\n", .{
        sender_prefix,
        ref,
        multiline.draft_multiline_batch,
        target,
    }) catch return;
    var close_line_buf: [160]u8 = undefined;
    const close_line = std.fmt.bufPrint(&close_line_buf, ":{s} BATCH -{s}\r\n", .{ sender_prefix, ref }) catch return;

    const echo = conn.session.hasCap(.echo_message);
    if (is_channel) {
        var members = self.world.memberIterator(bare_target) orelse return;
        const strip_fmt = self.channelEncryptionPolicy(bare_target) != .required and
            self.world.channelHasExtFlag(bare_target, .noformat);
        while (members.next()) |member| {
            if (min_rank != 0) {
                const modes = self.world.memberModes(bare_target, member.*) orelse continue;
                if (modes.rank() < min_rank) continue;
            }
            const rid = clientIdFromWorld(member.*);
            if (rid.eql(id) and !echo) continue;
            if (!self.recipientWantsMultilineBatch(rid)) continue;
            emitMultilineBatchTo(self, rid, open_tags, open_line, ref, sender_prefix, cmd, target, delivered_segments.items, strip_fmt, close_line);
        }
    } else {
        if (self.world.findNick(target)) |recipient| {
            const rid = clientIdFromWorld(recipient);
            if (!rid.eql(id) and self.recipientWantsMultilineBatch(rid)) {
                emitMultilineBatchTo(self, rid, open_tags, open_line, ref, sender_prefix, cmd, target, delivered_segments.items, false, close_line);
            }
        }
        if (echo and self.recipientWantsMultilineBatch(id)) {
            emitMultilineBatchTo(self, id, open_tags, open_line, ref, sender_prefix, cmd, target, delivered_segments.items, false, close_line);
        }
    }
}

fn multilineHasBatchRecipient(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    target: []const u8,
    bare_target: []const u8,
    is_channel: bool,
    min_rank: u8,
) bool {
    const echo = conn.session.hasCap(.echo_message);
    if (is_channel) {
        var members = self.world.memberIterator(bare_target) orelse return false;
        while (members.next()) |member| {
            if (min_rank != 0) {
                const modes = self.world.memberModes(bare_target, member.*) orelse continue;
                if (modes.rank() < min_rank) continue;
            }
            const rid = clientIdFromWorld(member.*);
            if (rid.eql(id) and !echo) continue;
            if (self.recipientWantsMultilineBatch(rid)) return true;
        }
        return false;
    }
    if (self.world.findNick(target)) |recipient| {
        const rid = clientIdFromWorld(recipient);
        if (!rid.eql(id) and self.recipientWantsMultilineBatch(rid)) return true;
    }
    return echo and self.recipientWantsMultilineBatch(id);
}

fn buildMultilineBatchRef(msgid: []const u8, time_ms: u64, out: *[24]u8) []const u8 {
    var n: usize = 0;
    for (msgid) |c| {
        if (n >= 16) break;
        if (std.ascii.isAlphanumeric(c) or c == '-') {
            out[n] = c;
            n += 1;
        }
    }
    if (n != 0) return out[0..n];
    return std.fmt.bufPrint(out, "ml{x}", .{time_ms}) catch "ml0";
}

fn emitMultilineBatchTo(
    self: anytype,
    rid: client_model.ClientId,
    open_tags: MsgTags,
    open_line: []const u8,
    ref: []const u8,
    sender_prefix: []const u8,
    cmd: []const u8,
    target: []const u8,
    segments: []const []const u8,
    strip_fmt: bool,
    close_line: []const u8,
) void {
    const rconn = self.connFor(rid) orelse return;
    if (rconn.closing) return;
    var tagbuf: [server_mod.LinuxServer.max_delivery_prefix_bytes]u8 = undefined;
    const open_prefix = server_mod.buildTagPrefix(&rconn.session, open_tags, &tagbuf);
    self.deliverPrefixed(rid, open_prefix, open_line) catch return;
    var line_buf: [default_reply_bytes]u8 = undefined;
    var strip_buf: [default_reply_bytes]u8 = undefined;
    for (segments) |seg| {
        const body = if (strip_fmt and color_strip.hasFormatting(seg))
            stripFormattingPreserveNonEmpty(seg, &strip_buf)
        else
            seg;
        const msg = formatMessage(&line_buf, sender_prefix, cmd, &.{target}, body) catch continue;
        var btag_buf: [64]u8 = undefined;
        const btag = std.fmt.bufPrint(&btag_buf, "@batch={s} ", .{ref}) catch continue;
        self.deliverPrefixed(rid, btag, msg) catch return;
    }
    self.deliverPrefixed(rid, "", close_line) catch {};
}

/// Free and clear a connection's open multiline batch state, if any.
pub fn abortMultiline(self: anytype, conn: *ConnState) void {
    if (conn.multiline) |ms| {
        self.allocator.free(ms.out);
        self.allocator.destroy(ms);
        conn.multiline = null;
    }
}

/// The ordinary IRC message limit includes the server-added source prefix
/// and CRLF. Bound the text before minting an event identity so live
/// delivery, history, and mesh forwarding all contain the same UTF-8 text.
/// Room envelopes have their own explicit 4096-byte Onyx capability bound.
pub fn messageOne(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    command: []const u8,
    target: []const u8,
    text: []const u8,
    client_tags: ?[]const u8,
) !void {
    const room_target = if (target.len >= 2 and statusPrefixRank(target[0]) > 0 and
        world_model.isChannelName(target[1..])) target[1..] else target;
    if (world_model.isChannelName(room_target) and
        self.channelEncryptionPolicy(room_target) == .required and
        e2ee_policy.requiredEncryptedTagPresent(client_tags) and
        e2ee_policy.isCanonicalRoomEnvelope(text))
        return messageOneLong(self, id, conn, command, target, text, client_tags);

    // +f strips before the 512-byte wire budget. Stripping only inside
    // messageOneLong keeps colour codes in the budgeted prefix and drops
    // the visible tail of an oversized formatted line.
    var stripped_buf: [default_reply_bytes]u8 = undefined;
    var body = text;
    if (world_model.isChannelName(room_target) and
        self.channelEncryptionPolicy(room_target) != .required and
        self.world.channelHasExtFlag(room_target, .noformat) and
        color_strip.hasFormatting(text))
    {
        if (color_strip.stripFormattingWith(.{ .max_output_bytes = stripped_buf.len }, text, &stripped_buf)) |clean| {
            if (clean.len != 0) body = clean;
        } else |_| {}
    }

    const budget = (try ordinaryMessageTextBudget(conn, command, target)) orelse {
        if (!std.ascii.eqlIgnoreCase(command, "NOTICE"))
            try self.failReply(conn, command, "INPUT_TOO_LONG", "Message target leaves no room for text");
        return;
    };
    const bounded_text = utf8PrefixWithin(body, budget);
    if (bounded_text.len == 0) {
        if (!std.ascii.eqlIgnoreCase(command, "NOTICE"))
            try self.failReply(conn, command, "INPUT_TOO_LONG", "Message text does not fit in an IRC line");
        return;
    }
    return messageOneLong(self, id, conn, command, target, bounded_text, client_tags);
}

pub fn ordinaryMessageTextBudget(conn: *ConnState, command: []const u8, target: []const u8) ServerError!?usize {
    var prefix_buf: ClientPrefixBuffer = undefined;
    const prefix = clientPrefix(conn, &prefix_buf);
    const fixed_bytes = 1 + prefix.len + 1 + command.len + 1 + target.len + 2 + 2;
    return if (fixed_bytes <= 512) 512 - fixed_bytes else null;
}

pub const MessageOneLongOpts = struct {
    skip_multiline_batch: bool = false,
    out_delivered: ?*bool = null,
    out_event_time_ms: ?*u64 = null,
    out_msgid: ?*[msgid_mod.id_len]u8 = null,
    out_msgid_len: ?*usize = null,
};

pub fn messageOneLong(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    command: []const u8,
    target: []const u8,
    text_in: []const u8,
    client_tags: ?[]const u8,
) !void {
    return messageOneLongOpts(self, id, conn, command, target, text_in, client_tags, .{});
}

pub fn messageOneLongOpts(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    command: []const u8,
    target: []const u8,
    text_in: []const u8,
    client_tags: ?[]const u8,
    opts: MessageOneLongOpts,
) !void {
    // Spamtrap: a non-oper messaging an operator-designated honeypot nick
    // trips the trap (channel honeypots trip on JOIN instead). Lock-free
    // no-op when no nick traps are configured; checked before delivery so a
    // trap nick need not be online to flag the sender.
    if (!world_model.isChannelName(target)) {
        self.spamtrapCheck(conn.session.displayName(), .nick, target, conn.session.isOper());
    }

    // RFC 1459: NOTICE must NEVER generate an error
    // reply (prevents NOTICE/error ping-pong between bots and servers). All
    // delivery-failure numerics below are suppressed for NOTICE.
    const is_notice = std.ascii.eqlIgnoreCase(command, "NOTICE");
    var clean_tag_buf: [irc_line.max_client_tags_raw_len]u8 = undefined;
    var topic_strip_buf: [irc_line.max_client_tags_raw_len]u8 = undefined;
    var topic_label_buf: [topic_tag.max_label_len]u8 = undefined;
    // Named conversations ("topics"): a channel message may carry a
    // `+onyx/topic=<label>` client-only tag. A valid label is kept verbatim
    // (it rides the ordinary client-tag path to members, echo, mesh and
    // history) and captured for the per-channel topic registry; an
    // oversized/invalid label is stripped fail-closed so it never reaches the
    // wire, store, or registry. No topic tag => byte-identical to before.
    var topic_label: ?[]const u8 = null;
    const clean_client_tags: ?[]const u8 = if (client_tags) |raw| blk: {
        const clean = clientOnlyTags(raw, &clean_tag_buf);
        if (clean.len == 0) break :blk null;
        const sanitized = sanitizeTopicClientTags(clean, &topic_strip_buf, &topic_label, &topic_label_buf);
        break :blk if (sanitized.len == 0) null else sanitized;
    } else null;

    // STATUSMSG: a leading prefix (!/./@/+) before a channel name restricts
    // delivery to members of that rank or higher. `chan` is the bare channel
    // for world lookups; `target` keeps the prefix for the displayed line.
    var chan = target;
    var min_rank: u8 = 0;
    if (target.len >= 2) {
        const r = statusPrefixRank(target[0]);
        if (r > 0 and world_model.isChannelName(target[1..])) {
            min_rank = r;
            chan = target[1..];
        }
    }

    // DCC offers in a DM are rewritten to the sender's observed address
    // before authorship (see rewriteDccOfferToSender); channel text and
    // non-DCC text pass through byte-identical.
    var dcc_rewrite_buf: [default_reply_bytes]u8 = undefined;
    var text: []const u8 = text_in;
    if (!world_model.isChannelName(chan)) {
        const rewritten = rewriteDccOfferToSender(conn, text_in, &dcc_rewrite_buf) catch {
            if (!is_notice) try self.messageFailReply(conn, command, "INPUT_TOO_LONG", target, "DCC offer rewrite exceeds the delivery limit");
            return;
        };
        if (rewritten) |value| text = value;
    }

    if (world_model.isChannelName(chan)) {
        // Q01: a concealed channel never accepts or refuses a non-member's
        // speech differently from a missing name, even when it is -n.
        if (self.channelConcealedOrMissing(id, chan, overrideActive(conn))) {
            if (!is_notice) try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{target}, "No such channel");
            return;
        }
        if (!self.messageSatisfiesEncryptionPolicy(chan, clean_client_tags, text, false)) {
            if (!is_notice) try self.messageFailReply(conn, command, "E2EE_REQUIRED", target, "Channel requires encrypted messages");
            return;
        }
    }

    // Required-room admission happened above, before we format an IRC line
    // or allocate an event identity. In particular, an oversized tagged
    // plaintext candidate produces E2EE_REQUIRED (or silent NOTICE), not an
    // OutputTooSmall error or a partially admitted event.
    var prefix_buf: ClientPrefixBuffer = undefined;
    var msg_buf: [default_reply_bytes]u8 = undefined;
    const msg = try formatMessage(&msg_buf, clientPrefix(conn, &prefix_buf), command, &.{target}, text);

    // Allocate one event identity before any local/mesh fan-out. The same
    // authenticated `(origin,hlc)` deterministically yields msgid + time on
    // every node, so all attachments can reference and order one event.
    const event_hlc = self.nextMeshHlc();
    const event_time_ms = mesh_clock_mod.MeshClock.physicalOf(event_hlc);
    var msgid_buf: [msgid_mod.id_len]u8 = undefined;
    var message_id = msgid_mod.fromMeshEvent(self.config.node_id, event_hlc, &msgid_buf);

    // IRCv3 echo-message: a sender that negotiated the cap also receives its
    // own message back, byte-identical to what recipients see (`msg`).
    const echo = conn.session.hasCap(.echo_message);

    if (world_model.isChannelName(chan)) {
        const speech = try self.channelSpeechGate(id, conn, target, chan, text, is_notice, min_rank, true);
        if (speech == .deny) return;
        if (!is_notice and min_rank == 0 and self.captureFirstHold(conn, chan, text)) return;
        const opmod_route = speech == .opmoderate;
        // +f noformat (IRCX NOFORMAT; chm_nocolour): strip mIRC
        // colour/formatting from the message body for every recipient.
        // Buffer sized to the deliverable body ceiling so an oversized
        // colour-formatted PRIVMSG still strips (fail-closed on policy)
        // rather than silently keeping the raw codes (CWE-400 / CWE-693).
        var nf_text_buf: [default_reply_bytes]u8 = undefined;
        var nf_msg_buf: [default_reply_bytes]u8 = undefined;
        var eff_text = text;
        var eff_msg = msg;
        if (self.channelEncryptionPolicy(chan) != .required and
            self.world.channelHasExtFlag(chan, .noformat) and color_strip.hasFormatting(text))
        {
            const clean = stripFormattingPreserveNonEmpty(text, &nf_text_buf);
            if (!std.mem.eql(u8, clean, text)) {
                var nf_prefix_buf: ClientPrefixBuffer = undefined;
                const pfx = clientPrefix(conn, &nf_prefix_buf);
                if (formatMessage(&nf_msg_buf, pfx, command, &.{target}, clean)) |rebuilt| {
                    eff_text = clean;
                    eff_msg = rebuilt;
                } else |_| {}
            }
        }
        if (opmod_route) {
            // +U is intentionally a local moderation side-channel: it has
            // no mesh authority, no Lotus row, and no cross-node flood.
            var held_time_buf: [40]u8 = undefined;
            const held_tags = MsgTags{ .time_value = serverTimeValueAt(&held_time_buf, event_time_ms), .account = conn.session.account(), .client_tags = clean_client_tags, .msgid = message_id, .is_bot = conn.session.isBot() };
            const fanout_started_at_ms = if (!is_notice) self.nowMs() else 0;
            {
                defer if (!is_notice) self.recordElapsedLatency(.privmsg_fanout, fanout_started_at_ms);
                try self.broadcastChannelMinRank(chan, held_tags, eff_msg, id, 2, .ordinary);
            }
            self.publishModerationHeld(chan, conn, eff_text);
            return;
        }
        // The member walk exists only to build the durable MESSAGE_V2
        // recipient set. Ordinary local delivery walks the channel once.
        // When authoring is active, admit MUST succeed before broadcast.
        // ADS1 spool soft-fails inside admitAuthoredRelayV2 without
        // aborting mesh publish.
        var delivery_ids: std.ArrayList(client_model.ClientId) = .empty;
        defer delivery_ids.deinit(self.allocator);
        var accepted_v2: ?AcceptedAuthoredRelayV2 = null;
        defer if (accepted_v2) |*accepted| accepted.deinit(self.allocator);
        const sender_token = self.portableSessionTokenForClient(id, conn);
        if (self.authoredRelayV2Configured()) {
            self.collectChannelDeliveryIds(
                chan,
                min_rank,
                if (echo) null else id,
                null,
                &delivery_ids,
                if (is_notice) .notice else .speech,
            ) catch {
                self.publishMessageBusyReject(conn, command, target, "delivery-set-resolution");
                if (!is_notice) try self.messageFailReply(conn, command, "TEMPORARILY_UNAVAILABLE", target, "Could not resolve the complete attachment delivery set");
                return;
            };
            var authored_prefix_buf: ClientPrefixBuffer = undefined;
            const authored_prefix = clientPrefix(conn, &authored_prefix_buf);
            const history_plan: ?RelayV2History = if (min_rank == 0) .{
                .target = chan,
                .sender = authored_prefix,
                .text = eff_text,
                .command = command,
                .client_tags = clean_client_tags,
                .timestamp_ms = event_time_ms,
            } else null;
            accepted_v2 = self.admitAuthoredRelayV2(
                if (is_notice) .notice else .privmsg,
                chan,
                min_rank,
                authored_prefix,
                conn.session.account() orelse "",
                clean_client_tags orelse "",
                "",
                eff_text,
                .channel,
                "",
                sender_token,
                (self.world.memberModes(chan, worldIdFromClient(id)) orelse
                    world_model.MemberModes.empty()).bits,
                null,
                event_hlc,
                history_plan,
                .{ .recipients = delivery_ids.items, .line = eff_msg, .is_bot = conn.session.isBot() },
            ) catch {
                self.publishMessageBusyReject(conn, command, target, "durable-admission");
                if (!is_notice) try self.messageFailReply(conn, command, "TEMPORARILY_UNAVAILABLE", target, "Mesh durable admit failed; message not sent — check mesh peers and retry");
                return;
            };
            if (accepted_v2) |accepted| {
                message_id = msgid_mod.fromStableId(accepted.relay_id, &msgid_buf);
            } else {
                self.publishMessageBusyReject(conn, command, target, "authority-rejection");
                if (!is_notice) try self.messageFailReply(conn, command, "TEMPORARILY_UNAVAILABLE", target, "Mesh authority rejected the message; not delivered — retry or contact opers");
                return;
            }
        }
        // Fantasy dispatch is an accepted-message side effect. Run it only
        // after complete delivery-set resolution and durable MESSAGE_V2
        // admission, and never for +U held-only messages (which returned
        // above without crossing the ordinary message authority). The
        // message is still delivered to the channel normally below; this
        // only posts the server's answer as a PRIVMSG. Required rooms
        // never treat ciphertext as a bot command.
        if (!is_notice and self.channelEncryptionPolicy(chan) != .required and
            text.len > 1 and text[0] == '!')
        {
            self.handleFantasy(id, conn, chan, text);
        }
        const delivery_mode: TaggedDeliveryMode = if (accepted_v2) |accepted|
            accepted.deliveryMode()
        else
            .ordinary;
        var time_buf: [40]u8 = undefined;
        const ctags = MsgTags{ .time_value = serverTimeValueAt(&time_buf, event_time_ms), .account = conn.session.account(), .client_tags = clean_client_tags, .msgid = message_id, .is_bot = conn.session.isBot() };
        const fanout_started_at_ms = if (!is_notice) self.nowMs() else 0;
        {
            defer if (!is_notice) self.recordElapsedLatency(.privmsg_fanout, fanout_started_at_ms);
            if (min_rank == 0) {
                try self.broadcastChannelTaggedOpts(
                    chan,
                    ctags,
                    eff_msg,
                    id,
                    delivery_mode,
                    0,
                    opts.skip_multiline_batch,
                );
            } else {
                try self.broadcastChannelTaggedOpts(
                    chan,
                    ctags,
                    eff_msg,
                    id,
                    delivery_mode,
                    min_rank,
                    opts.skip_multiline_batch,
                );
            }
        }
        if (echo and !(opts.skip_multiline_batch and self.recipientWantsMultilineBatch(id))) try self.deliverTaggedMode(
            id,
            ctags,
            eff_msg,
            delivery_mode,
        );
        if (opts.out_delivered) |d| d.* = true;
        if (opts.out_event_time_ms) |t| t.* = event_time_ms;
        if (opts.out_msgid) |m| {
            const copy_len = @min(message_id.len, m.len);
            @memcpy(m[0..copy_len], message_id[0..copy_len]);
            if (opts.out_msgid_len) |l| l.* = copy_len;
        }
        // Era 3 C3: closed-tab Web Push for nick mentions (best-effort).
        if (!is_notice and min_rank == 0) {
            self.webpushNotifyChannelMentions(chan, conn.session.displayName(), eff_text);
        }
        // Cross-node relay: forward this channel message to mesh peers so
        // remote members of `chan` receive it. Loop-guarded; the far side
        // delivers only to its own local members. Best-effort.
        {
            var pbuf: ClientPrefixBuffer = undefined;
            {
                const prefix = clientPrefix(conn, &pbuf);
                _ = self.relay_seen.observe(self.config.node_id, event_hlc); // drop an echo back
                var relay_tag_buf: [256]u8 = undefined;
                var relay_msg = s2s_link.RelayMessage{
                    .verb = if (is_notice) .notice else .privmsg,
                    .target = chan,
                    .min_rank = min_rank,
                    .source_nick = conn.session.displayName(),
                    .source_prefix = prefix,
                    .account = conn.session.account() orelse "",
                    .tags = clientOnlyTags(clean_client_tags orelse "", &relay_tag_buf),
                    .text = eff_text,
                    .origin_node = self.config.node_id,
                    .hlc = event_hlc,
                };
                var pk_buf: [message_relay.pubkey_len]u8 = undefined;
                var sig_buf: [message_relay.sig_len]u8 = undefined;
                self.signRelayOrigin(&relay_msg, &pk_buf, &sig_buf);
                if (accepted_v2) |accepted| self.forwardAcceptedRelayV2(accepted.wire);
                const relay_scope: RelayScope = if (sender_token) |token|
                    .{ .session_channel = .{ .channel = chan, .token = token, .account = relay_msg.account, .nick = relay_msg.source_nick } }
                else
                    .{ .channel = chan };
                _ = self.relayLegacyToPeers(
                    relay_msg,
                    relay_scope,
                    accepted_v2 != null,
                ); // route_table: only peers with members
            }
        }
        // Record into the CHATHISTORY ring (full status-prefix stripped: bare
        // chan). Only the message body + sender prefix are stored.
        if (min_rank == 0) {
            if (accepted_v2 != null) {
                self.indexHistoryBody(message_id, eff_text, clean_client_tags);
                var history_prefix_buf: ClientPrefixBuffer = undefined;
                const history_prefix = clientPrefix(conn, &history_prefix_buf);
                self.chanstatsMessage(chan, history_prefix, command, eff_text);
            } else {
                self.recordHistoryAt(chan, conn, message_id, command, eff_text, clean_client_tags, event_time_ms);
            }
            // Record the conversation label in the channel's browsable topic
            // registry (mesh-propagated channel PROP), gated to rank-0 so the
            // registry stays aligned with the history CHATHISTORY can filter
            // (a STATUSMSG's op-only line is not browsable). Best-effort.
            if (topic_label) |lbl| self.registerChannelTopic(chan, lbl);
        }
        return;
    }

    var ordinary_guest_route: ?guest_presence_route.SubjectView = null;
    const recipient = self.world.findNick(target) orelse {
        const live_replica = if (self.authoredRelayV2Configured())
            self.liveAttachedReplicaForNick(target)
        else
            LiveRecipientReplica.none;
        if (comptime builtin.is_test) {
            if (std.mem.eql(u8, text, "direct-after-origin-detach")) {
                std.debug.print("guest-dm-route target_home={?d} live_replica={s} replica_rows={d}\n", .{
                    self.meshNickHomeNode(target),
                    @tagName(live_replica),
                    self.session_replica_store.entries.count(),
                });
            }
        }
        const active_recipient_token: ?session_migrate.Token = switch (live_replica) {
            .none => null,
            .exact => |token| token,
            .unresolved => {
                self.publishMessageBusyReject(conn, command, target, "route-resolution");
                if (!is_notice) try self.messageFailReply(conn, command, "TEMPORARILY_UNAVAILABLE", target, "Live recipient session authority is ambiguous or unreachable; message not sent");
                return;
            },
        };
        // A live ordinary guest is a signed subject with its own direct
        // scope. Do not also emit a legacy nick relay for that subject. A
        // registered target's signed session authority takes precedence over
        // stale guest-presence copies still converging across the mesh.
        if (active_recipient_token == null) {
            if (self.liveOrdinaryGuest(target)) |route| {
                const guest_home = message_relay.originShortId(route.origin);
                const target_home = self.meshNickHomeNode(target);
                const matching_home = target_home == null or target_home.? == guest_home;
                if (matching_home and self.trustedRemoteAccountAtNode(target, guest_home) == null) {
                    ordinary_guest_route = route;
                    // The exact-incarnation OGDM frame is for a true guest
                    // sender. Authenticated connections retire that identity
                    // at login and use the signed nick/next-hop relay below.
                    if (!is_notice and conn.session.account() == null and
                        !std.mem.allEqual(u8, &conn.guest_id, 0))
                    {
                        if (!self.authorOrdinaryGuestDirect(conn, route, text, event_hlc)) {
                            try queueNumeric(conn, .ERR_NOSUCHNICK, &.{target}, "No such nick");
                            return;
                        }
                        var guest_time_buf: [40]u8 = undefined;
                        const guest_tags = MsgTags{ .time_value = serverTimeValueAt(&guest_time_buf, event_time_ms), .account = conn.session.account(), .client_tags = clean_client_tags, .msgid = message_id, .is_bot = conn.session.isBot() };
                        if (echo) self.deliverTaggedMode(id, guest_tags, msg, .ordinary) catch {};
                        return;
                    }
                }
            }
        }
        if (ordinary_guest_route) |route| {
            const guest_home = message_relay.originShortId(route.origin);
            const account_guest_v2 = self.authoredRelayV2Configured() and
                conn.session.account() != null and active_recipient_token == null;
            if (!account_guest_v2 and self.meshNickHomeNode(target) == null and route.next_hop != guest_home) {
                self.publishMessageBusyReject(conn, command, target, "route-resolution");
                if (!is_notice)
                    try self.messageFailReply(conn, command, "TEMPORARILY_UNAVAILABLE", target, "Far ordinary guests require a portable recipient route for direct messages");
                return;
            }
        }
        // Not local: relay to mesh peers so the node that owns this nick can
        // deliver (loop-guarded; a truly-nonexistent nick is dropped far-side).
        if (self.hasEstablishedPeer() or active_recipient_token != null or self.detachedReplicaTokenForNick(target) != null) {
            var pbuf2: ClientPrefixBuffer = undefined;
            {
                const prefix = clientPrefix(conn, &pbuf2);
                const recipient_token = active_recipient_token orelse self.detachedReplicaTokenForNick(target);
                const target_home = self.meshNickHomeNode(target);
                const trusted_target_account = if (target_home) |home|
                    self.trustedRemoteAccountAtNode(target, home)
                else
                    null;
                const target_route_known = target_home != null or recipient_token != null or trusted_target_account != null or ordinary_guest_route != null;
                if (!target_route_known) {
                    if (!is_notice) try queueNumeric(conn, .ERR_NOSUCHNICK, &.{target}, "No such nick");
                    return;
                }
                if (self.authoredRelayV2Configured() and recipient_token == null and trusted_target_account != null) {
                    self.publishMessageBusyReject(conn, command, target, "route-resolution");
                    if (!is_notice) try self.messageFailReply(conn, command, "TEMPORARILY_UNAVAILABLE", target, "Live recipient has no unambiguous portable session route; message not sent");
                    return;
                }
                var local_sender_ids: std.ArrayList(client_model.ClientId) = .empty;
                defer local_sender_ids.deinit(self.allocator);
                self.collectAttachedExactTokenClients(id, conn, &local_sender_ids) catch {
                    self.publishMessageBusyReject(conn, command, target, "sender-set-resolution");
                    if (!is_notice) try self.messageFailReply(conn, command, "TEMPORARILY_UNAVAILABLE", target, "Could not resolve the complete session sender set");
                    return;
                };
                var delivery_ids: std.ArrayList(client_model.ClientId) = .empty;
                defer delivery_ids.deinit(self.allocator);
                self.collectDirectDeliveryIds(
                    &.{},
                    local_sender_ids.items,
                    id,
                    echo,
                    null,
                    &delivery_ids,
                ) catch {
                    self.publishMessageBusyReject(conn, command, target, "delivery-set-resolution");
                    if (!is_notice) try self.messageFailReply(conn, command, "TEMPORARILY_UNAVAILABLE", target, "Could not resolve the complete attachment delivery set");
                    return;
                };
                const exact_sender_token: ?sessions_mod.Token = if (conn.session.account()) |account| blk: {
                    const handle = self.sessions.resumeHandleForClient(account, monitorIdFromClient(id)) orelse break :blk null;
                    break :blk if (tokenIsNull(handle.token)) null else handle.token;
                } else null;
                const account_guest_v2 = self.authoredRelayV2Configured() and
                    conn.session.account() != null and recipient_token == null and ordinary_guest_route != null;
                const guest_recipient: ?guest_presence_route.SubjectView = if (account_guest_v2)
                    ordinary_guest_route
                else
                    null;
                var accepted_v2: ?AcceptedAuthoredRelayV2 = null;
                defer if (accepted_v2) |*accepted| accepted.deinit(self.allocator);
                // Fail closed: durable admit required when authoring active.
                if ((recipient_token != null or account_guest_v2) and self.authoredRelayV2Configured()) {
                    if (account_guest_v2 and (exact_sender_token == null or guest_recipient == null)) {
                        self.publishMessageBusyReject(conn, command, target, "route-resolution");
                        if (!is_notice) try self.messageFailReply(conn, command, "TEMPORARILY_UNAVAILABLE", target, "Authenticated guest delivery lacks an exact signed route; message not sent");
                        return;
                    }
                    const admitted = if (guest_recipient) |guest|
                        self.admitAuthoredRelayV2WithGuestRecipient(
                            if (is_notice) .notice else .privmsg,
                            target,
                            0,
                            prefix,
                            conn.session.account() orelse "",
                            clean_client_tags orelse "",
                            "",
                            text,
                            .direct_guest,
                            "",
                            exact_sender_token,
                            null,
                            null,
                            guest,
                            event_hlc,
                            null,
                            .{ .recipients = delivery_ids.items, .line = msg, .is_bot = conn.session.isBot() },
                        )
                    else
                        self.admitAuthoredRelayV2(
                            if (is_notice) .notice else .privmsg,
                            target,
                            0,
                            prefix,
                            conn.session.account() orelse "",
                            clean_client_tags orelse "",
                            "",
                            text,
                            .direct,
                            "",
                            exact_sender_token,
                            null,
                            recipient_token,
                            event_hlc,
                            null,
                            .{ .recipients = delivery_ids.items, .line = msg, .is_bot = conn.session.isBot() },
                        );
                    accepted_v2 = admitted catch {
                        self.publishMessageBusyReject(conn, command, target, "durable-admission");
                        if (!is_notice) try self.messageFailReply(conn, command, "TEMPORARILY_UNAVAILABLE", target, "Mesh durable admit failed; message not sent — check mesh peers and retry");
                        return;
                    };
                    if (accepted_v2 == null) {
                        self.publishMessageBusyReject(conn, command, target, "authority-rejection");
                        if (!is_notice) try self.messageFailReply(conn, command, "TEMPORARILY_UNAVAILABLE", target, "Mesh authority rejected the message; not delivered — retry or contact opers");
                        return;
                    }
                    if (accepted_v2) |accepted| {
                        message_id = msgid_mod.fromStableId(accepted.relay_id, &msgid_buf);
                    }
                }
                _ = self.relay_seen.observe(self.config.node_id, event_hlc);
                var relay_tag_buf: [256]u8 = undefined;
                var relay_msg = s2s_link.RelayMessage{
                    .verb = if (is_notice) .notice else .privmsg,
                    .target = target,
                    .source_nick = conn.session.displayName(),
                    .source_prefix = prefix,
                    .account = conn.session.account() orelse "",
                    .tags = clientOnlyTags(clean_client_tags orelse "", &relay_tag_buf),
                    .text = text,
                    .origin_node = self.config.node_id,
                    .hlc = event_hlc,
                };
                var pk_buf: [message_relay.pubkey_len]u8 = undefined;
                var sig_buf: [message_relay.sig_len]u8 = undefined;
                self.signRelayOrigin(&relay_msg, &pk_buf, &sig_buf);
                // Route to the target's ordinary nick home or detached
                // portable replica, plus the author's other portable-session
                // peers so every sender attachment observes the sent event.
                // `target_route_known` was checked independently: a sender-
                // only replica route can never hide an unreachable target.
                const sender_token = self.portableSessionTokenForClient(id, conn);
                const relay_scope: RelayScope = if (recipient_token orelse sender_token) |token|
                    if (target_home == null and recipient_token == null) blk: {
                        if (ordinary_guest_route) |route| break :blk .{ .guest_next_hop = .{
                            .node = route.next_hop,
                            .sender_token = sender_token,
                        } };
                        break :blk .{ .session_nick = .{ .nick = target, .token = token } };
                    } else .{ .session_nick = .{
                        .nick = target,
                        .token = token,
                        .also_token = if (recipient_token != null) sender_token else null,
                    } }
                else if (target_home == null) if (ordinary_guest_route) |route|
                    .{ .guest_next_hop = .{ .node = route.next_hop } }
                else
                    .{ .nick = target } else .{ .nick = target };
                if (accepted_v2) |accepted| self.forwardAcceptedRelayV2(accepted.wire);
                const legacy_relays = self.relayLegacyToPeers(
                    relay_msg,
                    relay_scope,
                    accepted_v2 != null,
                );
                if (legacy_relays == 0 and accepted_v2 == null) {
                    if (!is_notice) try queueNumeric(conn, .ERR_NOSUCHNICK, &.{target}, "No such nick");
                    return;
                }
                var et_buf: [40]u8 = undefined;
                const etags = MsgTags{ .time_value = serverTimeValueAt(&et_buf, event_time_ms), .account = conn.session.account(), .client_tags = clean_client_tags, .msgid = message_id, .is_bot = conn.session.isBot() };
                const remote_dm_mode: TaggedDeliveryMode = if (accepted_v2) |accepted|
                    accepted.deliveryMode()
                else if (self.authoredRelayV2Configured() and recipient_token != null)
                    .mesh_busy_local
                else
                    .ordinary;
                for (local_sender_ids.items) |logical_id| {
                    if (logical_id.eql(id) and !echo) continue;
                    self.deliverTaggedMode(
                        logical_id,
                        etags,
                        msg,
                        remote_dm_mode,
                    ) catch {};
                }
                if (conn.session.account()) |sender_account| {
                    self.deliverSessionSyncSiblingsNick(sender_account, exact_sender_token, null, etags, msg, id, null, conn.session.displayName(), null);
                }
                return;
            }
        }
        if (!is_notice) try queueNumeric(conn, .ERR_NOSUCHNICK, &.{target}, "No such nick");
        return;
    };
    const recipient_id = clientIdFromWorld(recipient);
    const recipient_conn = self.connFor(recipient_id);
    if (recipient_conn) |rconn| {
        if (!try dmRecipientAllowed(self, id, conn, recipient_id, rconn, target, command, text, is_notice)) return;
    } else {
        var smask_buf: ClientPrefixBuffer = undefined;
        const sender_mask = clientPrefix(conn, &smask_buf);
        if (self.silence.isSilenced(target, sender_mask)) return;
    }

    // Snapshot both exact logical-session recipient sets before the first
    // delivery. Allocation failure is retryable for PRIVMSG and silent for
    // NOTICE; it must never expose a partial account/nick-selected fan-out.
    var recipient_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer recipient_ids.deinit(self.allocator);
    if (recipient_conn) |rconn| {
        self.collectAttachedExactTokenClients(recipient_id, rconn, &recipient_ids) catch {
            self.publishMessageBusyReject(conn, command, target, "recipient-set-resolution");
            if (!is_notice) try self.messageFailReply(conn, command, "TEMPORARILY_UNAVAILABLE", target, "Could not resolve the complete session recipient set");
            return;
        };
    } else {
        recipient_ids.append(self.allocator, recipient_id) catch {
            self.publishMessageBusyReject(conn, command, target, "recipient-set-resolution");
            if (!is_notice) try self.messageFailReply(conn, command, "TEMPORARILY_UNAVAILABLE", target, "Could not resolve the complete session recipient set");
            return;
        };
    }
    const same_logical_session = if (recipient_conn) |rconn|
        self.clientsShareExactToken(id, conn, recipient_id, rconn)
    else
        false;
    const sender_exact_token: ?sessions_mod.Token = if (conn.session.account()) |account| blk: {
        const handle = self.sessions.resumeHandleForClient(account, monitorIdFromClient(id)) orelse break :blk null;
        break :blk if (tokenIsNull(handle.token)) null else handle.token;
    } else null;
    const recipient_exact_token: ?sessions_mod.Token = if (recipient_conn) |rconn| if (rconn.session.account()) |account| blk: {
        const handle = self.sessions.resumeHandleForClient(account, monitorIdFromClient(recipient_id)) orelse break :blk null;
        break :blk if (tokenIsNull(handle.token)) null else handle.token;
    } else null else null;
    const recipient_guest_route = if (recipient_conn) |rconn| self.localGuestRouteForClient(rconn) else null;
    var sender_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer sender_ids.deinit(self.allocator);
    if (!same_logical_session) {
        self.collectAttachedExactTokenClients(id, conn, &sender_ids) catch {
            self.publishMessageBusyReject(conn, command, target, "sender-set-resolution");
            if (!is_notice) try self.messageFailReply(conn, command, "TEMPORARILY_UNAVAILABLE", target, "Could not resolve the complete session sender set");
            return;
        };
    }
    var delivery_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer delivery_ids.deinit(self.allocator);
    self.collectDirectDeliveryIds(
        recipient_ids.items,
        sender_ids.items,
        id,
        echo,
        null,
        &delivery_ids,
    ) catch {
        self.publishMessageBusyReject(conn, command, target, "delivery-set-resolution");
        if (!is_notice) try self.messageFailReply(conn, command, "TEMPORARILY_UNAVAILABLE", target, "Could not resolve the complete attachment delivery set");
        return;
    };
    const recipient_account = if (recipient_conn) |rconn| rconn.session.account() else null;
    var accepted_direct_v2: ?AcceptedAuthoredRelayV2 = null;
    defer if (accepted_direct_v2) |*accepted| accepted.deinit(self.allocator);
    var direct_history_key_buf: [320]u8 = undefined;
    var direct_history_key: ?[]const u8 = null;
    const guest_v2 = recipient_guest_route != null and sender_exact_token != null and
        conn.session.account() != null and self.authoredRelayV2Configured();
    if (self.authoredRelayV2Configured() and sender_exact_token != null and
        recipient_conn != null and !std.mem.allEqual(u8, &recipient_conn.?.guest_id, 0) and
        recipient_guest_route == null and recipient_exact_token == null)
    {
        self.publishMessageBusyReject(conn, command, target, "route-resolution");
        if (!is_notice) try self.messageFailReply(conn, command, "TEMPORARILY_UNAVAILABLE", target, "Local guest incarnation authority is unavailable; message not sent");
        return;
    }
    if ((recipient_exact_token != null or guest_v2) and self.authoredRelayV2Configured()) {
        const authored_prefix = clientPrefix(conn, &prefix_buf);
        const history_plan: ?RelayV2History = if (!is_notice)
            if (dmHistoryKey(
                conn.session.displayName(),
                conn.session.account(),
                target,
                recipient_account,
                &direct_history_key_buf,
            )) |key| blk: {
                direct_history_key = key;
                break :blk .{
                    .target = key,
                    .sender = authored_prefix,
                    .text = text,
                    .command = command,
                    .client_tags = clean_client_tags,
                    .timestamp_ms = event_time_ms,
                };
            } else null
        else
            null;
        // Fail closed on durable DM admit — same contract as channel.
        accepted_direct_v2 = (if (guest_v2) self.admitAuthoredRelayV2WithGuestRecipient(
            if (is_notice) .notice else .privmsg,
            target,
            0,
            authored_prefix,
            conn.session.account() orelse "",
            clean_client_tags orelse "",
            "",
            text,
            .direct_guest,
            "",
            sender_exact_token,
            null,
            null,
            recipient_guest_route,
            event_hlc,
            history_plan,
            .{ .recipients = delivery_ids.items, .line = msg, .is_bot = conn.session.isBot() },
        ) else self.admitAuthoredRelayV2(
            if (is_notice) .notice else .privmsg,
            target,
            0,
            authored_prefix,
            conn.session.account() orelse "",
            clean_client_tags orelse "",
            "",
            text,
            .direct,
            "",
            sender_exact_token,
            null,
            recipient_exact_token,
            event_hlc,
            history_plan,
            .{ .recipients = delivery_ids.items, .line = msg, .is_bot = conn.session.isBot() },
        )) catch {
            self.publishMessageBusyReject(conn, command, target, "durable-admission");
            if (!is_notice) try self.messageFailReply(conn, command, "TEMPORARILY_UNAVAILABLE", target, "Mesh durable admit failed; message not sent — check mesh peers and retry");
            return;
        };
        if (accepted_direct_v2) |accepted| {
            message_id = msgid_mod.fromStableId(accepted.relay_id, &msgid_buf);
            if (direct_history_key) |key| {
                self.indexHistoryBody(message_id, text, clean_client_tags);
                self.chanstatsMessage(key, authored_prefix, command, text);
            }
        } else {
            self.publishMessageBusyReject(conn, command, target, "authority-rejection");
            if (!is_notice) try self.messageFailReply(conn, command, "TEMPORARILY_UNAVAILABLE", target, "Mesh authority rejected the message; not delivered — retry or contact opers");
            return;
        }
    }
    const direct_delivery_mode: TaggedDeliveryMode = if (accepted_direct_v2) |accepted|
        accepted.deliveryMode()
    else if (self.authoredRelayV2Configured() and (recipient_exact_token != null or guest_v2))
        .mesh_busy_local
    else
        .ordinary;
    var time_buf: [40]u8 = undefined;
    const dtags = MsgTags{ .time_value = serverTimeValueAt(&time_buf, event_time_ms), .account = conn.session.account(), .client_tags = clean_client_tags, .msgid = message_id, .is_bot = conn.session.isBot() };
    // Every exact recipient attachment participates independently. A full or
    // closing owner's queue cannot prevent its siblings from receiving the
    // event. Same-account/same-nick DIFFERENT tokens are absent by design.
    for (recipient_ids.items) |logical_id| {
        if (opts.skip_multiline_batch and self.recipientWantsMultilineBatch(logical_id)) continue;
        self.deliverTaggedMode(
            logical_id,
            dtags,
            msg,
            direct_delivery_mode,
        ) catch {};
    }
    if (opts.out_delivered) |d| d.* = true;
    if (opts.out_event_time_ms) |t| t.* = event_time_ms;
    if (opts.out_msgid) |m| {
        const copy_len = @min(message_id.len, m.len);
        @memcpy(m[0..copy_len], message_id[0..copy_len]);
        if (opts.out_msgid_len) |l| l.* = copy_len;
    }
    const sender_account = conn.session.account();
    const same_account = if (sender_account) |sa|
        if (recipient_account) |ra| std.ascii.eqlIgnoreCase(sa, ra) else false
    else
        false;
    if (!same_logical_session) {
        for (sender_ids.items) |logical_id| {
            if (logical_id.eql(id) and !echo) continue;
            if (opts.skip_multiline_batch and self.recipientWantsMultilineBatch(logical_id)) continue;
            self.deliverTaggedMode(
                logical_id,
                dtags,
                msg,
                direct_delivery_mode,
            ) catch {};
        }
    }
    if (same_account) {
        if (sender_account) |account| self.deliverSessionSyncSiblingsNick(
            account,
            recipient_exact_token,
            sender_exact_token,
            dtags,
            msg,
            id,
            recipient_id,
            target,
            conn.session.displayName(),
        );
    } else {
        if (recipient_account) |account| self.deliverSessionSyncSiblingsNick(
            account,
            recipient_exact_token,
            null,
            dtags,
            msg,
            recipient_id,
            id,
            target,
            null,
        );
        if (sender_account) |account| self.deliverSessionSyncSiblingsNick(
            account,
            sender_exact_token,
            null,
            dtags,
            msg,
            id,
            recipient_id,
            conn.session.displayName(),
            null,
        );
    }
    // Cross-node multi-client relay: the target nick resolved LOCALLY, but
    // the same identity may hold live sessions on other mesh nodes (one nick
    // on many devices — by design), so a local-only short-circuit here
    // split-brains the DM. Forward it: the peer's `deliverRelay` DM branch +
    // same-nick sibling fan-out complete delivery to the remote devices, and
    // its sender mirror hands the sent-copy to the author's remote sessions.
    // Loop-guarded via `relay_seen`; scoped via route_table, so a
    // single-homed nick matches zero links (per-link route tables only hold
    // the direct peer's members) and this is a cheap no-op in the common
    // single-device case. Best-effort, like the channel relay above.
    if (accepted_direct_v2) |accepted| self.forwardAcceptedRelayV2(accepted.wire);
    if (self.hasEstablishedPeer()) {
        var rp_buf: ClientPrefixBuffer = undefined;
        {
            const prefix = clientPrefix(conn, &rp_buf);
            // Route by the recipient's CANONICAL nick (the per-link nick
            // index is an exact-key map); fall back to the typed target.
            const route_nick = if (recipient_conn) |rconn| rconn.session.displayName() else target;
            _ = self.relay_seen.observe(self.config.node_id, event_hlc); // drop an echo back
            var relay_tag_buf: [256]u8 = undefined;
            var relay_msg = s2s_link.RelayMessage{
                .verb = if (is_notice) .notice else .privmsg,
                .target = route_nick,
                .source_nick = conn.session.displayName(),
                .source_prefix = prefix,
                .account = conn.session.account() orelse "",
                .tags = clientOnlyTags(clean_client_tags orelse "", &relay_tag_buf),
                .text = text,
                .origin_node = self.config.node_id,
                .hlc = event_hlc,
            };
            var pk_buf: [message_relay.pubkey_len]u8 = undefined;
            var sig_buf: [message_relay.sig_len]u8 = undefined;
            self.signRelayOrigin(&relay_msg, &pk_buf, &sig_buf);
            // A portable reusable session has an authenticated token->peer
            // route independent of nick residence. That route is essential
            // when the remote attachment has not published an account-key
            // residence proof: the F1 gate correctly refuses to home its
            // same-account nick, but the signed migration capsule still
            // authorizes delivery to this exact logical session on that peer.
            const recipient_token = if (recipient_conn) |rconn| self.portableSessionTokenForClient(recipient_id, rconn) else null;
            const sender_token = self.portableSessionTokenForClient(id, conn);
            const relay_scope: RelayScope = if (recipient_token orelse sender_token) |token|
                .{ .session_nick = .{
                    .nick = route_nick,
                    .token = token,
                    .also_token = if (recipient_token != null) sender_token else null,
                } }
            else
                .{ .nick = route_nick };
            _ = self.relayLegacyToPeers(
                relay_msg,
                relay_scope,
                accepted_direct_v2 != null,
            );
        }
    }
    if (!is_notice and accepted_direct_v2 == null) {
        var dm_key_buf: [320]u8 = undefined;
        if (dmHistoryKey(conn.session.displayName(), conn.session.account(), target, recipient_account, &dm_key_buf)) |store_target| {
            self.recordHistoryAt(store_target, conn, message_id, command, text, clean_client_tags, event_time_ms);
        }
    }

    // RFC 1459: a PRIVMSG (not NOTICE) to an away user returns RPL_AWAY so
    // the sender sees the auto-reply. NOTICE never auto-responds.
    if (std.ascii.eqlIgnoreCase(command, "PRIVMSG")) {
        if (recipient_conn) |rconn| {
            try autoReplyCtcp(self, conn, rconn, text);
            if (rconn.session.awayMessage()) |reason| {
                try queueNumeric(conn, .RPL_AWAY, &.{target}, reason);
            }
        }
    }
}

pub fn autoReplyCtcp(self: anytype, sender: *ConnState, recipient: *ConnState, text: []const u8) !void {
    const ctcp = @import("../../proto/ctcp.zig");
    const view = ctcp.parseFirst(.privmsg, text) catch return;
    const req = view orelse return;
    if (req.id == .action) return;

    var ping_arg_buf: [256]u8 = undefined;
    var time_buf: [40]u8 = undefined;
    const reply_arg: ?[]const u8 = switch (req.id) {
        .version => server_version,
        .ping => req.dequoteArg(&ping_arg_buf) catch return,
        .time => serverTimeValue(&time_buf),
        .clientinfo => "ACTION CLIENTINFO PING SOURCE TIME VERSION",
        .source => "https://github.com/devinkbrown/onyx-server",
        else => return,
    };
    const command_name = ctcp.commandName(req.id) orelse return;

    var payload_buf: [512]u8 = undefined;
    const payload = ctcp.buildPayload(command_name, reply_arg, &payload_buf) catch return;
    var prefix_buf: ClientPrefixBuffer = undefined;
    var line_buf: [default_reply_bytes]u8 = undefined;
    const line = try formatMessage(&line_buf, clientPrefix(recipient, &prefix_buf), "NOTICE", &.{sender.session.displayName()}, payload);
    try appendToConn(sender, line);
    _ = self;
}

pub fn handleTopic(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (parsed.param_count < 1) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"TOPIC"}, "Not enough parameters");
        return;
    }

    const channel = parsed.paramSlice()[0];
    // A secret, private, or hidden channel the caller is not in is the same
    // 403 as a missing name. Members still read and set the topic.
    if (!self.world.channelExists(channel) or self.channelHiddenFromWhois(channel, worldIdFromClient(id))) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }

    if (parsed.param_count == 1) {
        try sendTopicReply(self, conn, channel);
        return;
    }

    const topic_setter = self.world.memberModes(channel, worldIdFromClient(id)) orelse {
        try queueNumeric(conn, .ERR_NOTONCHANNEL, &.{channel}, "You're not on that channel");
        return;
    };
    // +t: only channel operators (op or higher) may change the topic — unless
    // the actor holds the oper_override privilege (network admin override).
    // TOPICLOCK (CHANNEL SET): a registered channel's persistent topic lock
    // gates the topic exactly like +t even when +t is not set live, so the
    // lock holds across recreation. The oper-override still bypasses it.
    const topic_locked = if (self.account_services) |svc|
        svc.channelFlagSet(channel, services_mod.channel_flag_topiclock)
    else
        false;
    if ((self.world.channelHasFlag(channel, .topic_ops) or topic_locked) and
        !topic_setter.isOperator() and !conn.session.hasPriv(.oper_override))
    {
        try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "You're not channel operator");
        return;
    }

    // Cap the topic at the configured TOPICLEN (advertised in ISUPPORT).
    // Truncate on a UTF-8 codepoint boundary so the stored topic stays valid
    // under UTF8ONLY, and broadcast the truncated form so every member sees
    // the same text.
    const text = utf8TruncateBytes(parsed.paramSlice()[1], self.config.topiclen);
    var setter_buf: ClientPrefixBuffer = undefined;
    const setter = clientPrefix(conn, &setter_buf);
    const set_at = @divFloor(platform.realtimeMillis(), 1000);
    try self.world.setTopic(channel, text, setter, set_at);
    // KEEPTOPIC: persist the new topic — with the setter and set-time that set
    // it — for a registered channel that opted in, so recreation restores all
    // three (not a fake serverName()/now).
    if (self.account_services) |kt| kt.chanKeepTopicSave(channel, text, setter, set_at) catch {};

    var prefix_buf: ClientPrefixBuffer = undefined;
    var msg_buf: [default_reply_bytes]u8 = undefined;
    const msg = try formatMessage(&msg_buf, clientPrefix(conn, &prefix_buf), "TOPIC", &.{channel}, text);
    try self.broadcastChannel(channel, msg, null);
    try self.publishChannelEvent("TOPIC", channel);
    // draft/event-playback: record the topic change in channel history so it
    // replays as a TOPIC event (`:setter TOPIC #chan :topic`) to event-playback
    // clients. The event body is the full post-command text (target + trailing).
    var topic_ev_buf: [640]u8 = undefined;
    if (std.fmt.bufPrint(&topic_ev_buf, "{s} :{s}", .{ channel, text })) |body| {
        self.recordHistoryEvent(channel, conn, "TOPIC", body);
    } else |_| {}
    // Propagate the topic across the mesh so remote members see it live.
    self.announceTopic(channel, text, setter, set_at, text.len != 0);
}

/// Truncate `s` to at most `max` bytes without splitting a UTF-8 codepoint:
/// if the cut would land inside a multibyte sequence, back off to its start.
pub fn utf8TruncateBytes(s: []const u8, max: usize) []const u8 {
    if (s.len <= max) return s;
    var i = max;
    while (i > 0 and (s[i] & 0xC0) == 0x80) i -= 1; // skip back over continuation bytes
    return s[0..i];
}

pub fn handleQuit(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const acquired_world = self.lockModulePolicy();
    defer self.unlockModulePolicy(acquired_world);
    // QUIT retires this exact physical attachment before handoff or World removal.
    _ = self.fenceClosingPhysicalMedia(id);
    logConnectionDiagnostic(conn, .command_quit, 0, null, .none);
    const reason = if (parsed.param_count >= 1) parsed.paramSlice()[0] else "Client quit";
    conn.clean_quit_requested = true;
    retainCloseReason(conn, reason);
    // QUIT closes this transport, not the shared logical identity. If another
    // attachment is live, hand ownership/state to it and let the ordinary
    // close path detach this row without emitting offline/QUIT for the user.
    const handed_off = self.handoffLiveSessionIdentity(id, conn) catch {
        retainCloseReason(conn, reason);
        conn.session_handoff_retry = true;
        conn.closing = true;
        return;
    };
    if (handed_off) {
        conn.session_handoff_complete = true;
        conn.session_handoff_checked = true;
        conn.closing = true;
        return;
    }
    conn.session_handoff_checked = true;
    // A live other-origin Store row for this exact portable token is the
    // remote equivalent of a local sibling. Leave World intact so closeConn
    // can retain/ship the complete image, then suppress identity-wide QUIT.
    if (self.connHasExactRemoteSessionAuthority(id, conn)) {
        conn.closing = true;
        return;
    }
    self.acceptLocalQuitOutput(id, conn, reason) catch {
        retainCloseReason(conn, reason);
        conn.session_handoff_retry = true;
        conn.closing = true;
        return;
    };
    // SEEN: record this account's logout for the LASTSEEN history.
    if (conn.session.account()) |acct| {
        var mb: ClientPrefixBuffer = undefined;
        const mask = clientPrefix(conn, &mb);
        self.recordSeen(acct, mask, .logout);
    }
    self.publishUserDisconnectEvent(conn, reason) catch {};
    self.recordWhowas(conn); // before removeClient: snapshot the live identity
    try self.broadcastQuitEffects(id, conn, reason);
    lockSpin(&self.attachment_delivery_mu);
    _ = self.drainLocalQuitsLocked();
    self.attachment_delivery_mu.unlock();
    self.publishChannelDestroyEventsForClient(id);
    self.holdNickOnExit(id, conn); // hold the nick before the world drops it
    self.world.removeClient(worldIdFromClient(id));
    conn.closing = true;
}

pub fn sendTopicReply(self: anytype, conn: *ConnState, channel: []const u8) !void {
    if (conn.session.registered()) {
        if (self.world.topicInfo(channel)) |topic| {
            try queueNumeric(conn, .RPL_TOPIC, &.{channel}, topic.text);
            var ts_buf: [32]u8 = undefined;
            const ts = std.fmt.bufPrint(&ts_buf, "{d}", .{topic.set_at}) catch "0";
            try queueNumeric(conn, .RPL_TOPICWHOTIME, &.{ channel, topic.setter, ts }, "");
        } else {
            try queueNumeric(conn, .RPL_NOTOPIC, &.{channel}, "No topic is set");
        }
    }
}

/// RPL_BANLIST (367) for each +b mask, terminated by RPL_ENDOFBANLIST (368).
pub fn sendBanList(self: anytype, conn: *ConnState, channel: []const u8) !void {
    try sendMaskList(self, conn, channel, self.world.bansOf(channel), .RPL_BANLIST, .RPL_ENDOFBANLIST, "End of channel ban list");
}

/// Emit a channel mask list (one `list_code` per mask, then `end_code`).
/// Shared by +b (367/368), +e (348/349), +I (346/347).
pub fn sendMaskList(
    self: anytype,
    conn: *ConnState,
    channel: []const u8,
    masks: ?[]const world_model.ListEntry,
    list_code: Numeric,
    end_code: Numeric,
    end_text: []const u8,
) !void {
    _ = self;
    if (masks) |entries| {
        for (entries) |entry| {
            var ts_buf: [32]u8 = undefined;
            const ts = std.fmt.bufPrint(&ts_buf, "{d}", .{entry.set_at}) catch "0";
            try queueNumeric(conn, list_code, &.{ channel, entry.mask, entry.setter, ts }, "");
        }
    }
    try queueNumeric(conn, end_code, &.{channel}, end_text);
}

/// Shared DM recipient policy gate (+R, +C, +Z, +G, +g callerid with cross-shard
/// safe 718 delivery, and SILENCE) used by PRIVMSG/NOTICE, TAGMSG, and EDIT.
pub fn dmRecipientAllowed(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    recipient_id: client_model.ClientId,
    rconn: *ConnState,
    target: []const u8,
    command: []const u8,
    text: []const u8,
    is_notice: bool,
) !bool {
    if (conn.session.account() == null and !conn.session.isOper()) {
        if (rconn.session.umodes.contains(.regonly_pm)) {
            if (!is_notice) try queueNumeric(conn, .ERR_NEEDREGGEDNICK, &.{target}, "Cannot message this user (+R: identify to a registered account)");
            return false;
        }
    }
    if (!is_notice and text.len != 0 and isBlockableCtcp(text)) {
        if (rconn.session.umodes.contains(.no_ctcp)) {
            try self.messageFailReply(conn, command, "CTCP_BLOCKED", target, "Cannot message this user (+C: no CTCP)");
            return false;
        }
    }
    const self_msg = recipient_id.eql(id);
    const sender_account = conn.session.account();
    const same_account = if (sender_account) |sa|
        if (rconn.session.account()) |ra| std.mem.eql(u8, sa, ra) else false
    else
        false;
    const sender_nick = conn.session.displayName();
    if (rconn.session.umodes.contains(.tls_only_pm)) {
        const bypass = self_msg or conn.is_tls or conn.session.isOper() or same_account;
        if (!bypass) {
            if (!is_notice) try queueNumeric(conn, .ERR_CANTSENDTOUSER, &.{target}, "is in +Z mode (TLS required)");
            return false;
        }
    }
    if (rconn.session.umodes.contains(.common_chan)) {
        const accepted = self.accepts.contains(target, sender_nick) catch false;
        const shares = self.clientsShareChannel(worldIdFromClient(id), worldIdFromClient(recipient_id));
        const bypass = self_msg or accepted or conn.session.isOper() or same_account or shares;
        if (!bypass) {
            if (!is_notice) try queueNumeric(conn, .ERR_CANTSENDTOUSER, &.{target}, "is in +G mode (share a channel or ACCEPT)");
            return false;
        }
    }
    if (rconn.session.umodes.contains(.callerid)) {
        const accepted = self.accepts.contains(target, sender_nick) catch false;
        const bypass = self_msg or accepted or conn.session.isOper() or same_account;
        if (!bypass) {
            if (!is_notice) {
                try queueNumeric(conn, .ERR_CANTSENDTOUSER, &.{target}, "is in +g mode (must be accepted)");
                try queueNumeric(conn, .RPL_TARGNOTIFY, &.{target}, "has been informed that you messaged them");
            }
            var umask_buf: [256]u8 = undefined;
            const sender_uh = std.fmt.bufPrint(&umask_buf, "{s}@{s}", .{ conn.session.username(), hostOf(conn) }) catch sender_nick;
            var line_buf: [default_reply_bytes]u8 = undefined;
            if (server_mod.formatNumericLine(&line_buf, rconn.session.displayName(), .RPL_UMODEGMSG, &.{ sender_nick, sender_uh }, "is messaging you, and you have umode +g set. Use ACCEPT to allow")) |line| {
                self.deliver(recipient_id, line) catch {};
            } else |_| {}
            return false;
        }
    }
    var smask_buf: ClientPrefixBuffer = undefined;
    const sender_mask = clientPrefix(conn, &smask_buf);
    if (self.silence.isSilenced(target, sender_mask)) return false;
    return true;
}

/// Map a member's channel-status modes to an auditorium visibility rank.
pub fn auditoriumRank(mm: world_model.MemberModes) auditorium.Rank {
    if (mm.isOperator()) return .op;
    if (mm.contains(.voice)) return .voice;
    return .regular;
}

/// The less visible of two ranks. A disagreed roster must not promote a
/// regular into someone a hidden member can be whispered by.
pub fn lessVisibleRank(a: auditorium.Rank, b: auditorium.Rank) auditorium.Rank {
    if (a == .regular or b == .regular) return .regular;
    if (a == .voice or b == .voice) return .voice;
    return .op;
}

/// Rank of `nick` on `channel`. Local membership wins. Otherwise every
/// converged remote row for that nick is folded to the less visible rank.
/// Null means this node has no membership row at all.
pub fn channelRankForNick(self: anytype, channel: []const u8, nick: []const u8) ?auditorium.Rank {
    if (self.world.memberModesByNick(channel, nick)) |modes| return auditoriumRank(modes);
    var found: ?auditorium.Rank = null;
    for (self.reactors) |*reactor| {
        for (reactor.clients.slots.items) |*slot| {
            if (!slot.occupied or !slot.value.isActiveMeshPeer()) continue;
            const members = if (slot.value.s2s_secured) |link| blk: {
                if (!link.established()) continue;
                break :blk link.channelMembers(channel);
            } else if (slot.value.s2s) |link| blk: {
                if (!link.established()) continue;
                break :blk link.channelMembers(channel);
            } else continue;
            for (members) |member| {
                if (!std.ascii.eqlIgnoreCase(member.nick, nick)) continue;
                const rank = auditoriumRank(.{ .bits = @as(u8, member.status) });
                found = if (found) |prior| lessVisibleRank(prior, rank) else rank;
            }
        }
    }
    return found;
}

/// True when +x hides `recipient_nick` from `sender_nick`. The sender's own
/// nick is visible to the sender. An unknown rank counts as regular, so a
/// missing roster row cannot reveal a hidden member. A channel that is not
/// an auditorium returns false.
pub fn auditoriumHidesWhisper(self: anytype, channel: []const u8, sender_nick: []const u8, recipient_nick: []const u8) bool {
    if (std.ascii.eqlIgnoreCase(sender_nick, recipient_nick)) return false;
    if (!self.world.channelHasExtFlag(channel, .auditorium)) return false;
    const viewer = channelRankForNick(self, channel, sender_nick) orelse .regular;
    const member = channelRankForNick(self, channel, recipient_nick) orelse .regular;
    return !auditorium.visibleTo(viewer, member);
}

/// Display projection of a live signed mesh grant. Privilege bits of 0 are
/// a tombstone. Never use this for KICK/DATA/session authority.
pub const RemoteOperDisplay = struct {
    is_admin: bool,
    is_override: bool,
    title: []const u8,
};

pub fn remoteOperDisplay(self: anytype, account: []const u8) ?RemoteOperDisplay {
    if (account.len == 0) return null;
    const grant = self.oper_grants.lookup(account, self.grantNowU64()) orelse return null;
    if (grant.privilege_bits == 0) return null;
    const priv = oper_mod.OperPrivileges.fromBits(grant.privilege_bits);
    return .{
        .is_admin = priv.has(.server_admin),
        .is_override = priv.has(.oper_override),
        .title = grant.title,
    };
}

pub fn remoteHasOverridePrefix(self: anytype, account: []const u8) bool {
    const display = remoteOperDisplay(self, account) orelse return false;
    return display.is_override;
}

/// Whether `nick` is a locally projected IRC operator holding oper_override.
/// Authority only: KICK immunity, DATA admission, local NAMES `*`. Remote
/// display uses `remoteOperDisplay` / `remoteHasOverridePrefix` instead.
pub fn isOverrideOper(self: anytype, nick: []const u8) bool {
    for (self.reactors) |*reactor| {
        var it = reactor.clients.iterator();
        while (it.next()) |entry| {
            const c = entry.value;
            if (c.s2s != null or c.s2s_secured != null) continue;
            if (!c.session.registered()) continue;
            if (c.session.hasPriv(.oper_override) and std.ascii.eqlIgnoreCase(c.session.displayName(), nick)) return true;
        }
    }
    return false;
}
