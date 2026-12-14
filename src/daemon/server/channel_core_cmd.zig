// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Channel creation, JOIN/PART, NAMES, MODE/UMODE, and KICK handlers
//! Extracted from `server.zig`.

const std = @import("std");
const server_mod = @import("../server.zig");
const ircx_cmd = @import("ircx_cmd.zig");

const accessEntryAllowsJoin = server_mod.LinuxServer.accessEntryAllowsJoin;
const appendModeLetter = server_mod.appendModeLetter;
const appendParamMode = server_mod.appendParamMode;
const appendToConn = server_mod.appendToConn;
const auditoriumRank = server_mod.LinuxServer.auditoriumRank;
const clientPrefix = server_mod.clientPrefix;
const emitReplyLine = server_mod.emitReplyLine;
const formatMessage = server_mod.formatMessage;
const hostOf = server_mod.hostOf;
const membershipIdentityOf = server_mod.LinuxServer.membershipIdentityOf;
const nextJoinPartLine = server_mod.nextJoinPartLine;
const observeSubject = server_mod.LinuxServer.observeSubject;
const overrideActive = server_mod.LinuxServer.overrideActive;
const queueNumeric = server_mod.queueNumeric;
const serverAccessReason = server_mod.LinuxServer.serverAccessReason;
const utf8TruncateBytes = server_mod.LinuxServer.utf8TruncateBytes;

const Buf = server_mod.Buf;
const ClientPrefixBuffer = server_mod.ClientPrefixBuffer;
const ConnState = server_mod.ConnState;
const PolicyUndo = server_mod.PolicyUndo;
const PreparedMediaChannelRetirementSet = server_mod.LinuxServer.PreparedMediaChannelRetirementSet;
const ReversibleLocalChannelProjectionArm = server_mod.LinuxServer.ReversibleLocalChannelProjectionArm;
const Server = server_mod.Server;
const ServerError = server_mod.ServerError;
const auditorium = server_mod.auditorium;
const chan_forward = server_mod.chan_forward;
const chanmode = server_mod.chanmode;
const chanmode_ext = server_mod.chanmode_ext;
const clientIdFromWorld = server_mod.clientIdFromWorld;
const client_model = server_mod.client_model;
const default_reply_bytes = server_mod.default_reply_bytes;
const dispatch = server_mod.dispatch;
const invite = server_mod.invite;
const irc_line = server_mod.irc_line;
const ircx_prop_store = server_mod.ircx_prop_store;
const kick = server_mod.kick;
const list = server_mod.list;
const mode_lock_mod = server_mod.mode_lock_mod;
const platform = server_mod.platform;
const serverTimeTag = server_mod.serverTimeTag;
const servicesAccessMode = server_mod.servicesAccessMode;
const services_mod = server_mod.services_mod;
const sessions_mod = server_mod.sessions_mod;
const tiered_keys = server_mod.tiered_keys;
const usermode = server_mod.usermode;
const who = server_mod.who;
const worldIdFromClient = server_mod.worldIdFromClient;
const world_model = server_mod.world_model;

pub fn joinDenied(self: anytype, conn: *ConnState, id: client_model.ClientId, channel: []const u8, supplied_key: ?[]const u8, quiet: bool) !bool {
    const gate = self.joinPolicyGate(conn, id, channel, supplied_key, true);
    if (gate.numeric) |number| {
        if (!quiet) try queueNumeric(conn, number, &.{channel}, gate.message);
        return true;
    }
    return false;
}

/// True when `channel` has a +l member limit and is at or over it.
pub fn isChannelFull(self: anytype, channel: []const u8) bool {
    const limit = self.world.channelLimit(channel) orelse return false;
    return self.world.memberCount(channel) >= limit;
}

pub const CloneTarget = struct { name: []const u8, create: bool };

/// Select a +d clone without mutating World. Fresh clone materialization is
/// delayed until the exact-token JOIN journal has accepted the intent.
pub fn selectCloneTarget(self: anytype, parent: []const u8, buf: []u8) ?CloneTarget {
    var n: u32 = 1;
    while (n < 1000) : (n += 1) {
        const name = std.fmt.bufPrint(buf, "{s}{d}", .{ parent, n }) catch return null;
        if (!self.world.channelExists(name)) return .{ .name = name, .create = true };
        // An existing clone with room takes the join; a full one is skipped.
        if (self.world.channelHasExtFlag(name, .clone) and !isChannelFull(self, name)) {
            return .{ .name = name, .create = false };
        }
    }
    return null;
}

pub fn handleJoin(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (parsed.param_count < 1) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"JOIN"}, "Not enough parameters");
        return;
    }
    // `JOIN 0` (RFC 2812 §3.2.1): the special channel name "0" is a request to
    // PART from ALL channels the client is currently in. It is NOT a real
    // channel, so handle it before the comma-split / channel-name path.
    if (std.mem.eql(u8, parsed.paramSlice()[0], "0")) {
        try partAllChannels(self, id, conn);
        return;
    }
    // `JOIN #a,#b key1,key2`: channels and keys are positional comma lists.
    var channels = std.mem.splitScalar(u8, parsed.paramSlice()[0], ',');
    var keys = std.mem.splitScalar(u8, if (parsed.param_count >= 2) parsed.paramSlice()[1] else "", ',');
    while (channels.next()) |channel| {
        if (channel.len == 0) continue;
        const key_part = keys.next() orelse "";
        const key: ?[]const u8 = if (key_part.len != 0) key_part else null;
        try joinOne(self, id, conn, channel, key, 0);
    }
}

/// `JOIN 0` — PART the client from every channel it is in. Snapshots the
/// membership list first (partOne mutates the world's per-client channel set,
/// so iterating it live would be unsound) and parts each with no reason.
pub fn partAllChannels(self: anytype, id: client_model.ClientId, conn: *ConnState) !void {
    var chan_names: [256][]const u8 = undefined;
    const nchan = self.world.channelsOf(worldIdFromClient(id), &chan_names);
    if (nchan == 0) return;
    // channelsOf returns slices borrowed from world storage that partOne may
    // free as a channel empties; copy each name into a heap snapshot so every
    // PART operates on stable bytes. Heap (not a large stack buffer) keeps this
    // frame small since it sits on the deep JOIN/PART dispatch chain.
    var total: usize = 0;
    for (chan_names[0..nchan]) |cn| total += cn.len;
    const backing = try self.allocator.alloc(u8, total);
    defer self.allocator.free(backing);
    const copies = try self.allocator.alloc([]const u8, nchan);
    defer self.allocator.free(copies);
    var off: usize = 0;
    for (chan_names[0..nchan], 0..) |cn, i| {
        @memcpy(backing[off .. off + cn.len], cn);
        copies[i] = backing[off .. off + cn.len];
        off += cn.len;
    }
    for (copies) |cn| {
        try partOne(self, id, conn, cn, null);
    }
}

/// If `channel` has a usable +f forward target (one hop only, gated by
/// `depth`), emit RPL_LINKCHANNEL (470), copy the target into `out`, and
/// return it for the caller to JOIN. Returns null when no usable forward
/// exists. Does NOT call joinOne itself (keeps joinOne's error set clean).
pub fn forwardTarget(self: anytype, conn: *ConnState, channel: []const u8, depth: u8, out: []u8) !?[]const u8 {
    if (depth != 0) return null;
    // User mode +Q (no-forward): a user who opted out is never redirected to a
    // +f forward target — the original blocked-JOIN deny numeric fires instead.
    if (conn.session.hasUmode(.no_forward)) return null;
    const fwd = self.world.forwardOf(channel) orelse return null;
    if (std.ascii.eqlIgnoreCase(fwd, channel)) return null;
    if (!world_model.isChannelName(fwd)) return null;
    // +D disforward (MODE_DISFORWARD): a channel that refuses to be a
    // forward destination is skipped — the original blocked-JOIN deny fires.
    if (self.world.channelHasExtFlag(fwd, .disforward)) return null;
    if (fwd.len > out.len) return null;
    @memcpy(out[0..fwd.len], fwd);
    const ftarget = out[0..fwd.len];
    var lb: [256]u8 = undefined;
    const line = std.fmt.bufPrint(&lb, ":{s} 470 {s} {s} {s} :Forwarding to another channel\r\n", .{ self.serverName(), conn.session.displayName(), channel, ftarget }) catch return null;
    try appendToConn(conn, line);
    return ftarget;
}

pub fn joinOne(self: anytype, id: client_model.ClientId, conn: *ConnState, channel: []const u8, key: ?[]const u8, depth: u8) !void {
    // Resolve an OID before joinOneWith mutates World. A miss keeps the
    // caller's token so the 403 parameter cannot be the real channel name.
    var oid_name: [256]u8 = undefined;
    const channel_name = resolveJoinChannelOid(self, id, conn, channel, &oid_name) orelse channel;
    return joinOneWith(self, id, conn, channel_name, key, depth, false, null);
}

/// `0` plus exactly eight hex digits. `000000000` parses as 0 and is not a channel.
pub fn ircxOidToken(token: []const u8) ?u32 {
    if (token.len != 9 or token[0] != '0') return null;
    var value: u32 = 0;
    for (token[1..9]) |byte| {
        const digit: u32 = switch (byte) {
            '0'...'9' => byte - '0',
            'a'...'f' => byte - 'a' + 10,
            'A'...'F' => byte - 'A' + 10,
            else => return null,
        };
        value = (value << 4) | digit;
    }
    return value;
}

/// Secret, private, and hidden channels are not visible to a non-member.
pub fn channelConcealedFromJoinOid(self: anytype, name: []const u8) bool {
    return self.world.channelHasFlag(name, .secret) or
        self.world.isPrivate(name) or
        self.world.isHidden(name);
}

/// Canonical name for a JOIN OID, copied into `out`. Null leaves the
/// original token on the ordinary name path: unknown, id 0, a duplicate
/// id, and an invisible channel the caller may not see all produce the
/// same 403. A network operator is `conn.session.isOper()`, not a channel op.
pub fn resolveJoinChannelOid(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    token: []const u8,
    out: *[256]u8,
) ?[]const u8 {
    const oid = ircxOidToken(token) orelse return null;
    if (oid == 0) return null;
    const name = self.world.channelNameForOid(oid, out) orelse return null;
    if (channelConcealedFromJoinOid(self, name) and
        !self.world.isMember(name, worldIdFromClient(id)) and
        !conn.session.isOper())
    {
        @memset(out[0..name.len], 0);
        return null;
    }
    return name;
}

pub fn joinOneWith(
    self: anytype,
    id: client_model.ClientId,
    conn: *ConnState,
    channel: []const u8,
    key: ?[]const u8,
    depth: u8,
    prejoined_create: bool,
    prearmed_projection: ?sessions_mod.LocalChannelProjectionWork,
) !void {
    // Reject malformed or over-long channel names (CHANNELLEN, advertised in
    // ISUPPORT and enforced here — the name validator checks only the prefix).
    if (!self.isChannelNameCached(channel) or channel.len > self.config.channellen) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }
    if (self.saccess.matchChannel(channel)) |entry| {
        try queueNumeric(conn, .ERR_UNAVAILRESOURCE, &.{channel}, serverAccessReason(entry, "Channel blocked by SACCESS"));
        return;
    }
    const wid = worldIdFromClient(id);
    // Channel RESV applies before the existing-channel mode gates. A
    // reserved name must be refused when its first member would create it
    // as well as when a later client tries to join it.
    const active_override = overrideActive(conn);
    if (!self.world.isMember(channel, wid)) {
        if (self.chan_resv.match(channel, self.nowMs())) |resv| {
            if (!conn.session.isOper()) {
                try queueNumeric(conn, .ERR_UNAVAILRESOURCE, &.{channel}, resv.reason);
                return;
            }
            if (active_override) self.auditOverrideUse(conn, "JOIN", channel, "bypassed channel RESV");
        }
    }

    // Enforce channel modes only when joining an EXISTING channel as a new
    // member. Creating a fresh channel (founder path) bypasses channel-mode gates.
    // CHANLIMIT: cap how many channels a non-oper may be in. Only a NEW join
    // counts; re-JOIN of a channel already joined is a no-op and exempt. The
    // connection class may override the global limit (`max_channels`, 0 =
    // inherit `[limits].chanlimit`).
    const chan_cap = if (conn.class_policy.max_channels != 0) conn.class_policy.max_channels else self.config.chanlimit;
    if (!conn.session.isOper() and !self.world.isMember(channel, wid) and
        self.world.channelCountOf(wid) >= chan_cap)
    {
        try queueNumeric(conn, .ERR_TOOMANYCHANNELS, &.{channel}, "You have joined too many channels");
        return;
    }
    var clone_buf: [160]u8 = undefined;
    var fwd_buf: [80]u8 = undefined;
    var join_target = channel;
    var clone_parent: ?[]const u8 = null;
    if (self.world.channelExists(channel) and !self.world.isMember(channel, wid)) {
        const invited = self.world.hasInvite(channel, wid);
        // +f forward: when refused, redirect to the forward target (one hop).
        // Suppress the deny numeric while a forward is a candidate, then either
        // redirect quietly or, if the forward is unusable, emit the real deny.
        const fwd_quiet = depth == 0 and self.world.forwardOf(channel) != null;
        if (try joinDenied(self, conn, id, channel, key, fwd_quiet)) {
            if (fwd_quiet) {
                if (try forwardTarget(self, conn, channel, depth, &fwd_buf)) |target| {
                    return joinOneWith(self, id, conn, target, null, depth + 1, false, null);
                }
                _ = try joinDenied(self, conn, id, channel, key, false);
            }
            return;
        }
        // Join throttle: deny if the window is full. The effective rate is the
        // channel's explicit +j, else the network-wide raid-guard default
        // (`raid_joins`/`raid_secs`, 0 = off). Opers and invited users bypass.
        // Checked after the hard gates so a denied join consumes no slot. The
        // first denial in a window fires a one-shot raid alert on the Spine.
        if (!conn.session.isOper() and !invited) {
            switch (self.world.throttleAdmit(channel, self.nowMs(), self.config.raid_joins, self.config.raid_secs)) {
                .admitted => {},
                .throttled => {
                    try queueNumeric(conn, .ERR_THROTTLE, &.{channel}, "Cannot join channel (+j) - join rate exceeded, try again shortly");
                    return;
                },
                .throttled_alert => {
                    self.raidAlert(channel);
                    try queueNumeric(conn, .ERR_THROTTLE, &.{channel}, "Cannot join channel (+j) - join rate exceeded, try again shortly");
                    return;
                },
            }
        }
        // +l full: IRCX +d cloneable channels redirect the join to a clone;
        // otherwise it is a hard 471.
        const access_override = if (self.ircxAccessJoinEntry(channel, conn) catch {
            try queueNumeric(conn, .ERR_BANNEDFROMCHAN, &.{channel}, "Cannot evaluate channel access");
            return;
        }) |entry| accessEntryAllowsJoin(entry) else false;
        if (!access_override and !invited and isChannelFull(self, channel)) {
            if (active_override) {
                self.auditOverrideUse(conn, "JOIN", channel, "bypassed +l limit");
            } else if (self.world.channelHasExtFlag(channel, .cloneable)) {
                const clone_target = selectCloneTarget(self, channel, &clone_buf) orelse {
                    try queueNumeric(conn, .ERR_CHANNELISFULL, &.{channel}, "Cannot join channel (+l)");
                    return;
                };
                join_target = clone_target.name;
                if (clone_target.create) clone_parent = channel;
                // Re-validate channel policies against the redirected clone target.
                if (self.saccess.matchChannel(join_target)) |entry| {
                    try queueNumeric(conn, .ERR_UNAVAILRESOURCE, &.{join_target}, serverAccessReason(entry, "Channel blocked by SACCESS"));
                    return;
                }
                if (self.chan_resv.match(join_target, self.nowMs())) |resv| {
                    if (!conn.session.isOper()) {
                        try queueNumeric(conn, .ERR_UNAVAILRESOURCE, &.{join_target}, resv.reason);
                        return;
                    }
                }
                if (try self.akickDenied(conn, join_target, null, false)) return;
                if (!clone_target.create and self.world.channelExists(join_target) and !self.world.isMember(join_target, wid)) {
                    if (try joinDenied(self, conn, id, join_target, key, false)) return;
                }
            } else {
                // +l full: redirect to +f forward target if set, else hard 471.
                if (try forwardTarget(self, conn, channel, depth, &fwd_buf)) |target| {
                    return joinOneWith(self, id, conn, target, null, depth + 1, false, null);
                }
                try queueNumeric(conn, .ERR_CHANNELISFULL, &.{channel}, "Cannot join channel (+l)");
                return;
            }
        }
    }

    // Founder creating a brand-new channel: purge any orphaned IRCX state from
    // a prior same-named incarnation so stale ACCESS DENY/GRANT entries or
    // secret PROP keys can never bleed into the new channel. (A clone target is
    // already set up by cloneChannel, so it is never "creating" here.)
    const creating = !self.world.channelExists(join_target) and clone_parent == null;
    if (creating) {
        // Registered-channel AKICK must bite even when re-creating an empty
        // registered channel: joinDenied's gate only runs for live channels,
        // so a masked user could otherwise re-create the channel and enter.
        if (try self.akickDenied(conn, join_target, null, false)) return;
    }

    // Resolve and validate before any World publication. A malformed
    // observed USER identity must never become catch-null admission.
    const matched_access = self.ircxAccessJoinEntry(join_target, conn) catch {
        try queueNumeric(conn, .ERR_BANNEDFROMCHAN, &.{join_target}, "Cannot evaluate channel access");
        return;
    };
    // A newly-created incarnation discards old orphaned rules at commit.
    const joined_access = if (creating) null else matched_access;
    if (joined_access) |entry| {
        if (entry.level == .deny and !active_override) {
            try queueNumeric(conn, .ERR_BANNEDFROMCHAN, &.{join_target}, "Cannot join channel (ACCESS DENY)");
            return;
        }
    }

    // Arm the exact PRE-state after every denial and before the first World
    // mutation. If the JOIN transaction fails before finalization, retrying
    // this image restores the old membership instead of fabricating a plain
    // member. Replacement with post-automode state is allocation-free.
    const old_modes = self.world.memberModes(join_target, wid);
    var reversible_arm: ?ReversibleLocalChannelProjectionArm = null;
    var local_projection: ?sessions_mod.LocalChannelProjectionWork = if (prearmed_projection) |pending|
        pending
    else blk: {
        const armed = self.armReversibleLocalChannelProjectionForClient(
            id,
            conn,
            join_target,
            old_modes != null,
            if (old_modes) |modes| modes.bits else 0,
        ) catch {
            try self.failReply(conn, "JOIN", "TEMPORARILY_UNAVAILABLE", "Session channel state is busy; retry JOIN");
            return;
        };
        reversible_arm = armed;
        break :blk armed.work;
    };

    if (clone_parent) |parent| {
        const clone_policy = world_model.World.ClonePolicy{
            .copy_key = true,
            .copy_lists = true,
            .copy_oper_modes = conn.session.isOper(),
        };
        var prepared_clone = (self.world.prepareCloneTemplateWith(parent, join_target, clone_policy) catch |err| {
            if (reversible_arm) |armed| self.rollbackReversibleLocalChannelProjection(armed);
            return err;
        }) orelse {
            if (reversible_arm) |armed| self.rollbackReversibleLocalChannelProjection(armed);
            try queueNumeric(conn, .ERR_CHANNELEXIST, &.{join_target}, "Channel already exists");
            return;
        };
        defer prepared_clone.abort();
        prepared_clone.commitSeated(wid, world_model.MemberModes.fromModes(&.{.founder})) catch {
            if (reversible_arm) |armed| self.rollbackReversibleLocalChannelProjection(armed);
            try self.failReply(conn, "JOIN", "TEMPORARILY_UNAVAILABLE", "Channel state is busy; retry JOIN");
            return;
        };
        self.clonePublicChannelProps(parent, join_target);
    }

    const pre_join_modes = old_modes;
    // Prepared clone/CREATE paths have already seated this exact World id.
    // Avoid a second fallible World operation after their atomic commit.
    const newly_joined = if (clone_parent != null or prejoined_create)
        false
    else
        self.world.join(join_target, wid) catch {
            // World JOIN is failure-atomic, so no accepted mutation remains
            // and an older exact accepted intent must be restored.
            if (reversible_arm) |armed| self.rollbackReversibleLocalChannelProjection(armed);
            self.failReply(conn, "JOIN", "TEMPORARILY_UNAVAILABLE", "Channel state is busy; retry JOIN") catch {};
            return;
        };
    const logical_joined = newly_joined or prejoined_create or clone_parent != null;
    if (logical_joined) self.noteRaidJoin(join_target, self.serverName());
    if (creating) {
        // The World commit is the acceptance boundary. Purge orphaned
        // external metadata only after it succeeds so a failed JOIN cannot
        // destroy a prior incarnation's durable policy.
        self.resetChannelPropsOnCreate(join_target);
        self.access.now_seconds = self.accessNowSeconds();
        self.syncAccessLocalNode();
        const access_hlc_before = self.access.hlc;
        if ((self.access.clear(.{ .channel = join_target }) catch null) != null)
            self.broadcastAccessChangesSince(access_hlc_before, join_target);
        // KEEPTOPIC: restore a registered channel's saved topic on recreation,
        // so a topic the founder set isn't lost when the channel empties.
        if (self.account_services) |kt| {
            var kttext: [512]u8 = undefined;
            var ktsetter: [256]u8 = undefined;
            if (kt.chanKeepTopicGet(join_target, &kttext, &ktsetter)) |saved| {
                if (self.world.topic(join_target) == null) {
                    // A legacy value carries no setter/set_at (setter == null);
                    // fall back to serverName()/now exactly as before. A
                    // versioned value restores the original setter + set-time.
                    const restore_setter = saved.setter orelse self.serverName();
                    const restore_at = if (saved.setter != null) saved.set_at else @divFloor(platform.realtimeMillis(), 1000);
                    self.world.setTopic(join_target, saved.text, restore_setter, restore_at) catch {};
                }
            }
            // PRIVATE (CHANNEL SET): a registered channel marked private comes
            // back hidden from public LIST/NAMES, so apply +s on recreation.
            if (kt.channelFlagSet(join_target, services_mod.channel_flag_private)) {
                _ = self.world.setChannelFlag(join_target, .secret, true) catch {};
            }
        }
    }

    // An admin who already wields full channel authority via the +j override
    // umode must NOT also seize founder-by-creation. World.join grants the
    // founder tier (+Q) to the first member of a channel with no LOCAL members,
    // and such an admin renders with the `*` oper prefix and manages the channel
    // via +j — they neither need nor should hold a stored founder status just
    // for being first into an empty channel (e.g. autojoining after a restart
    // wiped channel state).
    //
    // Gate on the join having ACTUALLY granted founder, NOT on `creating`
    // (= !channelExists). Those two disagree across the mesh: after a node
    // restart the relink re-creates the channel ENTITY from a peer's membership
    // burst (remote members live in the link roster, not the local member set),
    // so `channelExists` is true while the LOCAL member count is still zero —
    // the admin then autojoins, world.join founds them (zero local members), but
    // a `creating`-gated strip was skipped. A freshly-joined member can hold
    // founder ONLY via founder-by-creation here (no ACCESS/services grant has run
    // yet — those re-apply a genuine registered/ACCESS founder below), so the
    // newly-joined + holds-founder pair detects exactly founder-by-creation.
    //
    // Gate on the +j umode (not the bare oper_override privilege): an oper
    // WITHOUT +j has no override authority and still needs founder-by-creation to
    // manage what it creates.
    if (logical_joined and conn.session.hasUmode(.override)) {
        if (self.world.memberModes(join_target, wid)) |mm| {
            if (mm.contains(.founder))
                _ = self.world.setMemberMode(join_target, wid, .founder, false) catch {};
        }
    }

    // IRCX tiered keys: a presented key matching the channel's HOSTKEY/OWNERKEY
    // property grants graduated status (op / owner) on join — additive, so a
    // founder keeps founder. Member-tier (+k) is already enforced as the gate.
    if (key) |presented| {
        var tkeys = tiered_keys.ChannelKeys{};
        defer tkeys.deinit(self.allocator);
        const chan_entity = ircx_prop_store.Entity{ .kind = .channel, .id = join_target };
        if (self.props.getPropRaw(chan_entity, "HOSTKEY")) |ev| {
            tkeys.setKey(self.allocator, .host, ev.value) catch {};
        } else |_| {}
        if (self.props.getPropRaw(chan_entity, "OWNERKEY")) |ev| {
            tkeys.setKey(self.allocator, .owner, ev.value) catch {};
        } else |_| {}
        // FOUNDERKEY is a secret prop, so it must be read RAW (getProp hides
        // secrets) — matching HOSTKEY/OWNERKEY above.
        if (self.props.getPropRaw(chan_entity, "FOUNDERKEY")) |ev| {
            tkeys.setKey(self.allocator, .founder, ev.value) catch {};
        } else |_| {}
        switch (tkeys.grantFor(presented)) {
            .founder => _ = self.world.setMemberMode(join_target, wid, .founder, true) catch {},
            .owner => _ = self.world.setMemberMode(join_target, wid, .owner, true) catch {},
            .host => _ = self.world.setMemberMode(join_target, wid, .op, true) catch {},
            .member, .none => {},
        }
    }

    // IRCX ACCESS GRANT: a stored channel ACCESS entry matching the joiner and
    // resolving to a status tier auto-applies that member status on join — the
    // IRCX analog of services auto-op/-voice, and the positive counterpart to
    // the ACCESS DENY join gate. DENY is enforced earlier in joinDenied and so
    // never reaches here, leaving the joiner's highest non-DENY tier. Additive
    // (a founder-by-creation keeps founder). The complete identity is built
    // without truncation or a formatting-error admission fallback.
    if (joined_access) |entry| {
        const granted: ?chanmode.MemberMode = switch (entry.level) {
            .founder => .founder,
            .owner => .owner,
            .host, .grant => .op,
            .voice => .voice,
            .deny => null,
        };
        if (granted) |mm| _ = self.world.setMemberMode(join_target, wid, mm, true) catch {};
    }

    // Services CHANNEL ACCESS automode: registered account grants apply on
    // join alongside IRCX hostmask ACCESS. This uses the durable ChanServ
    // account list, not the separate IRCX mask store above.
    if (self.account_services) |svc| {
        if (conn.session.account()) |acct| {
            if (svc.channelAccessLevelFor(join_target, acct) catch null) |level| {
                _ = self.world.setMemberMode(join_target, wid, servicesAccessMode(level), true) catch {};
            }
        }
    }

    if (local_projection) |prepared| {
        const final_modes = self.world.memberModes(join_target, wid) orelse world_model.MemberModes.empty();
        local_projection = self.finalizeLocalChannelProjection(prepared, true, final_modes.bits);
    }

    // The accepted World transition and its final post-automode journal are
    // committed above. Ancillary event publication must not abort the client
    // bootstrap and strand the command behind an unrelated event sink error.
    if (creating) self.publishChannelEvent("CREATE", join_target) catch {};

    if (logical_joined) self.broadcastJoin(join_target, conn) catch {};
    const jmodes = self.world.memberModes(join_target, wid) orelse world_model.MemberModes.empty();
    // Commit the complete signed token image before clearing the local retry
    // journal or publishing the token-less MEMBERSHIP rendering sidecar.
    // A re-JOIN may still change status through a tiered key or ACCESS grant;
    // identical re-JOINs mint no revision.
    const pre_join_bits = if (pre_join_modes) |modes| modes.bits else 0;
    const changed_logical_image = logical_joined or pre_join_bits != jmodes.bits;
    if (changed_logical_image) _ = self.commitPortableSessionMutation(id, conn);
    if (local_projection) |pending| _ = self.projectLocalChannelProjection(pending, true);
    if (changed_logical_image and !conn.session_mesh_announce_pending)
        self.announceMembership(join_target, conn.session.displayName(), @truncate(jmodes.bits), true, membershipIdentityOf(conn), "");

    // Spamtrap: a non-oper joining an operator-designated honeypot channel
    // trips the trap (oper alert + offender flag). Lock-free no-op when no
    // channel traps are configured.
    if (logical_joined) {
        self.spamtrapCheck(conn.session.displayName(), .channel, join_target, conn.session.isOper());
        self.publishMemberEvent("JOIN", join_target, conn.session.displayName(), null) catch {};
        // Standing OBSERVE feed: fire the join action so an oper watching a
        // host sees channel joins (previously defined but never emitted).
        self.notifyObservers(.join, observeSubject(conn, join_target));
    }
    if (creating) {
        var flags_buf: [16]u8 = undefined;
        const flags = self.world.channelModeString(join_target, &flags_buf);
        var line_buf: [default_reply_bytes]u8 = undefined;
        if (formatMessage(&line_buf, self.serverName(), "MODE", &.{ join_target, flags }, null)) |msg|
            self.broadcastChannel(join_target, msg, null) catch {}
        else |_| {}
    }
    if (logical_joined) {
        self.sendTopicReply(conn, join_target) catch {};
        // draft/no-implicit-names: a capable client suppresses the automatic
        // NAMES burst on JOIN (it can still request NAMES explicitly).
        // Fail-closed like explicit NAMES / resume bootstrap: never certify a
        // successful JOIN with a swallowed empty roster (nicklist desync —
        // client arms an implicit NAMES burst and will not re-poll while it
        // believes the burst is in flight). InvalidNamesRoster / OutputTooSmall
        // propagate to processLiveLine which marks conn.closing.
        if (!conn.session.hasCap(.no_implicit_names)) try self.sendNames(conn, join_target);

        self.pushMarkreadOnJoin(conn, join_target) catch {};

        // Bouncer rewind: a reconnecting client with onyx/bouncer gets the
        // channel messages it missed (everything after its stored read marker)
        // right after the NAMES burst. The replay renderer adds BATCH only when
        // the client negotiated the `batch` cap.
        self.replayRewindOnJoin(conn, join_target) catch {};

        // draft/metadata-2: subscribed keys flow both ways on join.
        ircx_cmd.metadataJoinSync(self, id, conn, join_target);
        // A user's first channel puts it in the mesh roster: replicate its
        // public METADATA now (peers cache only roster members).
        if (self.world.channelCountOf(worldIdFromClient(id)) == 1) self.publishUserMetadataAll(conn);
    }

    // IRCX ONJOIN: one PRIVMSG per line, sender is the channel, joiner only.
    if (logical_joined) deliverChannelPropMessage(self, conn, join_target, "ONJOIN");
}

/// Deliver a channel's IRCX ONJOIN or ONPART text to this client only.
/// ONJOIN is a PRIVMSG and ONPART is a NOTICE. The channel name is the
/// sender. The stored bytes `\` + `n` start another line. A real control
/// byte drops the whole value so a stored CR/LF cannot open a second command.
pub fn deliverChannelPropMessage(self: anytype, conn: *ConnState, channel: []const u8, key: []const u8) void {
    const command: []const u8 = if (std.mem.eql(u8, key, "ONJOIN"))
        "PRIVMSG"
    else if (std.mem.eql(u8, key, "ONPART"))
        "NOTICE"
    else
        return;
    const ev = self.props.getProp(.{ .kind = .channel, .id = channel }, key) catch return;
    if (ev.value.len == 0) return;
    const nick = conn.session.displayName();
    if (nick.len == 0 or dispatch.hasControlByte(ev.value) or dispatch.hasControlByte(nick) or dispatch.hasControlByte(channel)) return;
    var rest = ev.value;
    while (rest.len > 0) {
        const cut = nextJoinPartLine(rest);
        rest = cut.rest;
        var buf: [default_reply_bytes]u8 = undefined;
        const out = formatMessage(&buf, channel, command, &.{nick}, cut.line) catch return;
        emitReplyLine(conn, out) catch {};
    }
}

pub fn handlePart(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (parsed.param_count < 1) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"PART"}, "Not enough parameters");
        return;
    }
    const reason = if (parsed.param_count >= 2) parsed.paramSlice()[1] else null;
    // `PART #a,#b :reason`: comma-separated channel list, shared reason.
    var channels = std.mem.splitScalar(u8, parsed.paramSlice()[0], ',');
    while (channels.next()) |channel| {
        if (channel.len == 0) continue;
        try partOne(self, id, conn, channel, reason);
    }
}

pub fn partOne(self: anytype, id: client_model.ClientId, conn: *ConnState, channel: []const u8, reason: ?[]const u8) !void {
    if (self.channelConcealedOrMissing(id, channel, false)) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }
    if (!self.world.isMember(channel, worldIdFromClient(id))) {
        try queueNumeric(conn, .ERR_NOTONCHANNEL, &.{channel}, "You're not on that channel");
        return;
    }

    // Render the logical event before the acceptance arm. A formatting
    // failure therefore rejects without publishing an absent intent.
    var prefix_buf: ClientPrefixBuffer = undefined;
    var msg_buf: [default_reply_bytes]u8 = undefined;
    const msg = try formatMessage(&msg_buf, clientPrefix(conn, &prefix_buf), "PART", &.{channel}, reason);
    var logical_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer logical_ids.deinit(self.allocator);
    self.collectAttachedExactTokenClients(id, conn, &logical_ids) catch {
        try self.failReply(conn, "PART", "TEMPORARILY_UNAVAILABLE", "Session channel state is busy; retry PART");
        return;
    };

    var media_retirement = PreparedMediaChannelRetirementSet.prepare(self, logical_ids.items, channel) catch {
        try self.failReply(conn, "PART", "TEMPORARILY_UNAVAILABLE", "Media channel state is busy; retry PART");
        return;
    };
    defer media_retirement.deinit();

    // Once accepted, PART is a one-way exact-token intent. Arm every row
    // before broadcasting or touching World; OOM rejects the command while
    // the old membership is still intact. Any later ancillary failure leaves
    // the durable absent image for the timer projector to finish.
    const local_projection = self.armLocalChannelProjectionForClient(
        id,
        conn,
        channel,
        false,
        0,
    ) catch {
        try self.failReply(conn, "PART", "TEMPORARILY_UNAVAILABLE", "Session channel state is busy; retry PART");
        return;
    };

    media_retirement.commit();
    // Channel membership removal also retires each affected transport's
    // media authority while the old nick/member route is still intact.
    for (logical_ids.items) |logical_id| {
        if (!self.world.isMember(channel, worldIdFromClient(logical_id))) continue;
        const logical_conn = self.connFor(logical_id) orelse continue;
        _ = self.retireMediaPhysicalChannel(logical_id, logical_conn, channel, logical_conn.session.displayName()) catch {
            self.fenceMediaAndPoison(logical_id);
        };
    }

    // IRCX ONPART: one NOTICE per line, sender is the channel, leaver only.
    deliverChannelPropMessage(self, conn, channel, "ONPART");

    // +x AUDITORIUM: a regular member's PART is only relayed to ops/voiced (and
    // the parter itself), mirroring the JOIN relay gating.
    const wid = worldIdFromClient(id);
    const parted_nick = conn.session.displayName();
    const nick_survives = self.renderedNickSurvivesTokenRemoval(id, conn, channel, parted_nick);
    const parter_rank = auditoriumRank(self.world.memberModes(channel, wid) orelse world_model.MemberModes.empty());
    if (nick_survives) {
        for (logical_ids.items) |logical_id| {
            if (!self.world.isMember(channel, worldIdFromClient(logical_id))) continue;
            self.deliverTimed(logical_id, "", msg) catch {};
        }
    } else if (self.world.channelHasExtFlag(channel, .auditorium) and !auditorium.shouldRelayJoinPart(parter_rank)) {
        var tag_buf: [48]u8 = undefined;
        const tag = serverTimeTag(&tag_buf);
        var members = self.world.memberIterator(channel) orelse unreachable;
        while (members.next()) |member| {
            const is_self = member.*.eql(wid);
            const mrank = auditoriumRank(self.world.memberModes(channel, member.*) orelse world_model.MemberModes.empty());
            if (!is_self and !auditorium.shouldRelayJoinPart(mrank)) continue;
            self.deliverTimed(clientIdFromWorld(member.*), tag, msg) catch {};
        }
    } else {
        self.broadcastChannel(channel, msg, null) catch {};
    }
    if (!nick_survives) {
        // Only the rendered identity's public 1 -> 0 transition belongs in
        // shared event-playback history. Skip regular audience departures in
        // +x auditorium channels so CHATHISTORY cannot leak hidden attendees.
        const hide_auditorium_history = self.world.channelHasExtFlag(channel, .auditorium) and !auditorium.shouldRelayJoinPart(parter_rank);
        if (!hide_auditorium_history) {
            var part_ev_buf: [600]u8 = undefined;
            const part_body = if (reason) |r|
                (std.fmt.bufPrint(&part_ev_buf, "{s} :{s}", .{ channel, r }) catch channel)
            else
                channel;
            self.recordHistoryEvent(channel, conn, "PART", part_body);
        }
        self.publishMemberEvent("PART", channel, parted_nick, reason) catch {};
    }
    // Standing OBSERVE feed: fire the part action (previously never emitted).
    if (!nick_survives) self.notifyObservers(.part, observeSubject(conn, channel));
    self.completeLocalChannelRemoval(id, conn, channel, parted_nick, logical_ids.items, local_projection, !nick_survives);
    if (!self.world.channelExists(channel)) self.publishChannelEvent("DESTROY", channel) catch {};
}

pub fn handleNames(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (parsed.param_count < 1) {
        // Bare NAMES lists every visible channel. A non-oper must not see a
        // secret(+s) or hidden(+h) channel, and — consistent with the
        // single-channel ShowChannel gate below — must not see a private(+p)
        // channel it is not a member of. Opers see everything; members see
        // their own private channels. Fail-closed on an unknown viewer.
        const viewer_is_oper = conn.session.isOper();
        const viewer_wid = self.world.findNick(conn.session.displayName());
        var it = self.world.channelIterator();
        while (it.next()) |ch| {
            if (!viewer_is_oper) {
                if (ch.secret or ch.hidden) continue;
                if (self.world.isPrivate(ch.name)) {
                    const is_member = if (viewer_wid) |vw| self.world.isMember(ch.name, vw) else false;
                    if (!is_member) continue;
                }
            }
            if (self.rosterRefused(ch.name)) continue;
            try self.sendNames(conn, ch.name);
        }
        // A channel can be fully converged in the established S2S route
        // rosters before this node has any local World row for it. Include
        // that remote-only half of the mesh union too; the helper excludes
        // World channels, so the two passes cannot emit a channel twice.
        const remote_only = self.remoteOnlyChannelNames() catch &.{};
        defer self.allocator.free(remote_only);
        for (remote_only) |name| {
            if (self.globalMemberCount(name, 0) == 0) continue;
            if (self.rosterRefused(name)) continue;
            if (!viewer_is_oper and self.remoteChannelSecret(name)) continue;
            try self.sendNames(conn, name);
        }
        return;
    }

    const channel = parsed.paramSlice()[0];
    if (!self.world.channelExists(channel)) {
        if (!world_model.isChannelName(channel)) {
            try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
            return;
        }
        // Established route rosters are the authoritative remote membership
        // projection. A nonempty roster makes this a real remote-only
        // channel for NAMES even when no local member has materialized a
        // World row yet. Remote +s still hides the roster fail-closed from
        // non-opers; +p/+h state materializes World during mode convergence.
        if (self.globalMemberCount(channel, 0) == 0 or
            (!conn.session.isOper() and self.remoteChannelSecret(channel)))
        {
            try queueNumeric(conn, .RPL_ENDOFNAMES, &.{channel}, "End of /NAMES list");
            return;
        }
        if (self.rosterRefused(channel)) {
            try self.failReply(conn, "NAMES", "MEMBERSHIP_SEALED", "Channel roster is sealed");
            return;
        }
        try self.sendNames(conn, channel);
        return;
    }
    // Check concealment BEFORE sealed-roster refusal so probing a concealed
    // (+s/+p/+h) sealed channel never leaks existence via MEMBERSHIP_SEALED.
    if (!conn.session.isOper() and
        (self.world.channelHasFlag(channel, .secret) or self.world.isPrivate(channel) or self.world.isHidden(channel)))
    {
        const viewer_wid = self.world.findNick(conn.session.displayName());
        const is_member = if (viewer_wid) |vw| self.world.isMember(channel, vw) else false;
        if (!is_member) {
            try queueNumeric(conn, .RPL_ENDOFNAMES, &.{channel}, "End of /NAMES list");
            return;
        }
    }
    // A sealed room has no clear member list, including for members and opers.
    // An empty 366 would look like an empty channel, so the command fails.
    if (self.rosterRefused(channel)) {
        try self.failReply(conn, "NAMES", "MEMBERSHIP_SEALED", "Channel roster is sealed");
        return;
    }
    try self.sendNames(conn, channel);
}

/// Apply IRCX +z/-z GAG to another user (operator-only; caller verified oper).
///
/// GAG binds to the target's IP address, not the single connection: adding it
/// records the IP in the persistent `gags` set, so every nick from that IP is
/// silenced and the gag survives reconnection. The per-connection `gagged`
/// flag is mirrored onto every live client sharing the IP for display/WHOIS.
pub fn applyGag(self: anytype, conn: *ConnState, target_nick: []const u8, mode_str: []const u8) !void {
    const twid = self.world.findNick(target_nick) orelse {
        try queueNumeric(conn, .ERR_NOSUCHNICK, &.{target_nick}, "No such nick");
        return;
    };
    const tconn = self.connFor(clientIdFromWorld(twid)) orelse {
        try queueNumeric(conn, .ERR_NOSUCHNICK, &.{target_nick}, "No such nick");
        return;
    };
    var sign = true;
    var adding: ?bool = null;
    for (mode_str) |ch| switch (ch) {
        '+' => sign = true,
        '-' => sign = false,
        'z' => adding = sign,
        else => {},
    };
    const turn_on = adding orelse return; // no 'z' in the mode string

    const ip = tconn.session.realHost();
    if (turn_on) {
        if (ip.len > 0) self.recordGag(ip);
    } else {
        if (ip.len > 0) self.forgetGag(ip);
    }
    // Mirror the display flag onto every live connection from this IP (and
    // the target itself, covering the IP-unknown edge case).
    tconn.gagged = turn_on;
    if (ip.len > 0) mirrorGagFlag(self, ip, turn_on);

    var buf: [128]u8 = undefined;
    const reflect = std.fmt.bufPrint(&buf, ":{s} MODE {s} {s}z\r\n", .{ self.serverName(), target_nick, if (turn_on) "+" else "-" }) catch return;
    try appendToConn(conn, reflect);
}

/// Set the per-connection `gagged` display flag on every registered client
/// whose real IP equals `ip`. Silencing itself is authoritative via `gags`.
pub fn mirrorGagFlag(self: anytype, ip: []const u8, on: bool) void {
    if (ip.len == 0) return;
    for (self.reactors) |*reactor| {
        var it = reactor.clients.iterator();
        while (it.next()) |entry| {
            const c = entry.value;
            if (std.ascii.eqlIgnoreCase(c.session.realHost(), ip)) c.gagged = on;
        }
    }
}

/// MODE for channel member status modes (+Q/+q/+o/+v, founder +Q is creation-
/// only) gated by tier rank, flag modes (i/m/n/t/s), and parameterised modes
/// (+k key, +l limit, +b ban; `MODE #c b` lists bans). User-target MODE is not
/// handled on this path.
/// Emit focused list-mode errors for cap/validation failures; other errors
/// (e.g. NoSuchChannel) are swallowed by the MODE loop as before.
pub fn maybeListFull(self: anytype, conn: *ConnState, channel: []const u8, mask: []const u8, err: anyerror) ServerError!void {
    _ = self;
    if (err == error.ListFull) {
        try queueNumeric(conn, .ERR_BANLISTFULL, &.{ channel, mask }, "Channel list is full");
    } else if (err == error.InvalidMask) {
        try queueNumeric(conn, .ERR_BADCHANMASK, &.{mask}, "Invalid channel mask");
    }
}

pub fn handleMode(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (parsed.param_count < 1) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"MODE"}, "Not enough parameters");
        return;
    }
    const channel = parsed.paramSlice()[0];
    // `MODE ISIRCX` is the IRCX discovery form (draft-pfenning): reply RPL_IRCX.
    if (std.ascii.eqlIgnoreCase(channel, "ISIRCX")) {
        try self.handleIrcx(conn, false);
        return;
    }
    if (parsed.param_count >= 2 and
        std.ascii.eqlIgnoreCase(channel, conn.session.displayName()) and
        std.ascii.eqlIgnoreCase(parsed.paramSlice()[1], "ISIRCX"))
    {
        try self.handleIrcx(conn, false);
        return;
    }
    if (!world_model.isChannelName(channel)) {
        // IRCX +z GAG: an operator may set/clear GAG on ANOTHER user; the
        // server then silently drops that user's messages. Other cross-user
        // umode changes remain forbidden.
        if (conn.session.isOper() and parsed.param_count >= 2 and
            !std.mem.eql(u8, channel, conn.session.displayName()))
        {
            const ms = parsed.paramSlice()[1];
            if (std.mem.indexOfScalar(u8, ms, 'z') != null) {
                try applyGag(self, conn, channel, ms);
                return;
            }
        }
        // User-target MODE: only the client's own nick is settable.
        try handleUserMode(self, id, conn, parsed, channel);
        return;
    }
    // A secret, private, or hidden channel the caller is not in is the same
    // 403 as a missing name. A member still reads and changes modes.
    if (!self.world.channelExists(channel) or self.channelHiddenFromWhois(channel, worldIdFromClient(id))) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{channel}, "No such channel");
        return;
    }

    // Query form: MODE #chan -> RPL_CHANNELMODEIS. Per the channel-mode rules:
    // the +l/+k LETTERS are shown to everyone, but their PARAM VALUES (limit,
    // key) only to members. Param order matches letter order (l before k).
    if (parsed.param_count == 1) {
        var flags_buf: [16]u8 = undefined;
        const flags = self.world.channelModeString(channel, &flags_buf); // "+imnt"
        const limit = self.world.channelLimit(channel);
        const key = self.world.channelKey(channel);
        const is_member = self.world.isMember(channel, worldIdFromClient(id));

        var modes_buf: [48]u8 = undefined;
        var mb = Buf{ .storage = &modes_buf };
        mb.append(flags) catch {};
        if (limit != null) mb.appendByte('l') catch {};
        if (key != null) mb.appendByte('k') catch {};
        // Append IRCX extended flag letters (rendered "+abc"; drop the sign).
        var ext_buf: [32]u8 = undefined;
        if (chanmode_ext.renderModes(self.world.channelExtModes(channel), &ext_buf)) |ext_str| {
            if (ext_str.len > 1) mb.append(ext_str[1..]) catch {};
        } else |_| {}

        var parts: [4][]const u8 = undefined;
        var n: usize = 0;
        parts[n] = channel;
        n += 1;
        parts[n] = mb.written();
        n += 1;
        var lim_buf: [16]u8 = undefined;
        if (is_member) {
            if (limit) |lv| {
                parts[n] = std.fmt.bufPrint(&lim_buf, "{d}", .{lv}) catch "0";
                n += 1;
            }
            if (key) |k| {
                parts[n] = k;
                n += 1;
            }
        }
        try queueNumeric(conn, .RPL_CHANNELMODEIS, parts[0..n], "");
        if (self.world.channelCreatedUnix(channel)) |created| {
            var created_buf: [32]u8 = undefined;
            if (std.fmt.bufPrint(&created_buf, "{d}", .{created})) |created_text| {
                try queueNumeric(conn, .RPL_CREATIONTIME, &.{ channel, created_text }, "");
            } else |_| {}
        }
        return;
    }

    const active_override = overrideActive(conn);
    const setter_opt = self.world.memberModes(channel, worldIdFromClient(id));
    if (setter_opt == null and !active_override) {
        try queueNumeric(conn, .ERR_NOTONCHANNEL, &.{channel}, "You're not on that channel");
        return;
    }
    const setter = setter_opt orelse world_model.MemberModes.empty();
    if (!setter.isOperator() and !active_override) {
        try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "You're not channel operator");
        return;
    }
    var override_mode_bypass = active_override and !setter.isOperator();

    const mode_str = parsed.paramSlice()[1];

    // MLOCK: a services mode-lock forbids non-founder, non-oper ops from
    // changing locked flags. The founder (+Q) and server opers bypass it.
    if (!conn.session.isOper() and !setter.contains(.founder)) {
        if (self.mlocks.get(channel)) |spec_str| {
            if (mode_lock_mod.LockSpec.parse(spec_str)) |spec| {
                var sign_on = true;
                for (mode_str) |ch| {
                    switch (ch) {
                        '+' => sign_on = true,
                        '-' => sign_on = false,
                        // Param/status modes are not lockable simple flags.
                        'Q', 'q', 'o', 'v', 'b', 'e', 'I', 'k', 'l' => {},
                        else => {
                            if (mode_lock_mod.evaluate(spec, ch, sign_on) == .forbid) {
                                var nb: [default_reply_bytes]u8 = undefined;
                                const note = std.fmt.bufPrint(&nb, "Mode +{c} is locked by services (MLOCK {s})", .{ ch, spec_str }) catch return;
                                try self.noticeTo(conn, note);
                                return;
                            }
                        },
                    }
                }
            } else |_| {}
        }
    }
    // Sized generously; appends soft-fail (break) rather than erroring so a
    // pathological toggle string ("+i-i+i...") truncates instead of faulting.
    var applied_buf: [256]u8 = undefined;
    var applied = Buf{ .storage = &applied_buf };
    var targets_buf: [default_reply_bytes / 2]u8 = undefined;
    var targets = Buf{ .storage = &targets_buf };
    var arg_index: usize = 2;
    var adding = true;
    var emitted_sign: u8 = 0;
    var list_setter_buf: ClientPrefixBuffer = undefined;
    const list_setter = clientPrefix(conn, &list_setter_buf);
    const list_set_at = @divFloor(platform.realtimeMillis(), 1000);
    var channel_flags_changed = false;
    var channel_state_changed = false;

    for (mode_str) |ch| {
        switch (ch) {
            '+' => adding = true,
            '-' => adding = false,
            'Q', 'q', 'o', 'v' => {
                if (arg_index >= parsed.param_count) continue;
                const target_nick = parsed.paramSlice()[arg_index];
                arg_index += 1;
                const mode: world_model.MemberMode = switch (ch) {
                    'Q' => .founder,
                    'q' => .owner,
                    'o' => .op,
                    'v' => .voice,
                    else => unreachable,
                };
                // Founder is singular and granted only at channel creation;
                // it cannot be handed out via MODE (a founder may still drop
                // or transfer their own via dedicated mechanisms later).
                if (mode == .founder and adding) {
                    try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "Founder is set at channel creation, not by MODE");
                    continue;
                }
                const target = self.world.findNick(target_nick) orelse {
                    try queueNumeric(conn, .ERR_NOSUCHNICK, &.{target_nick}, "No such nick");
                    continue;
                };
                const target_modes = self.world.memberModes(channel, target) orelse {
                    try queueNumeric(conn, .ERR_USERNOTINCHANNEL, &.{ target_nick, channel }, "They aren't on that channel");
                    continue;
                };
                // Cumulative-authority tier hierarchy (founder > owner > op):
                // expand the named change into the concrete tier ops it implies.
                // A deop strips the higher tiers it carries; a higher-tier
                // removal demotes one rank. Voice is independent. See
                // `chanmode.cascadeStatusOps`.
                var ops_buf: [3]chanmode.TierOp = undefined;
                const ops = ops_buf[0..chanmode.cascadeStatusOps(target_modes, mode, adding, &ops_buf)];
                if (ops.len == 0) continue; // already in the desired state
                // Authority: the actor must outrank the HIGHEST tier the cascade
                // touches, not just the letter typed (a `-o` that strips a founder
                // needs founder-level authority). Server opers with active
                // override bypass and are audited.
                var required_rank: u8 = 0;
                for (ops) |op| required_rank = @max(required_rank, chanmode.rankOfMode(op.mode));
                if (setter.rank() < required_rank) {
                    if (active_override) {
                        override_mode_bypass = true;
                    } else {
                        try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "Insufficient channel privilege for that mode");
                        continue;
                    }
                }
                // Rank protection: you cannot change a member ranked above you
                // (acting on yourself is always allowed). Server opers bypass.
                if (!target.eql(worldIdFromClient(id))) {
                    const target_rank = target_modes.rank();
                    if (!conn.session.isOper() and setter.rank() < target_rank) {
                        try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{channel}, "Cannot change the modes of a higher-ranked member");
                        continue;
                    } else if (active_override and setter.rank() < target_rank) {
                        override_mode_bypass = true;
                    }
                }
                var desired_modes = target_modes;
                for (ops) |op| {
                    if (op.on) desired_modes.add(op.mode) else desired_modes.remove(op.mode);
                }
                const target_id = clientIdFromWorld(target);
                const target_conn = self.connFor(target_id);
                const local_projection = if (target_conn) |local_target|
                    self.armLocalChannelProjectionForClient(
                        target_id,
                        local_target,
                        channel,
                        true,
                        desired_modes.bits,
                    ) catch {
                        try self.failReply(conn, "MODE", "TEMPORARILY_UNAVAILABLE", "Session channel state is busy; retry MODE");
                        continue;
                    }
                else
                    null;
                // Apply each concrete tier op; echo every one that actually
                // flipped (so the cascade is visible on the wire).
                var any_changed = false;
                for (ops) |op| {
                    const changed = self.world.setMemberMode(channel, target, op.mode, op.on) catch unreachable;
                    std.debug.assert(changed);
                    any_changed = true;
                    channel_flags_changed = true;
                    const want_sign: u8 = if (op.on) '+' else '-';
                    if (emitted_sign != want_sign) {
                        applied.appendByte(want_sign) catch break;
                        emitted_sign = want_sign;
                    }
                    applied.appendByte(chanmode.memberModeLetter(op.mode)) catch break;
                    targets.appendByte(' ') catch break;
                    targets.append(target_nick) catch break;
                }
                if (any_changed) {
                    // Propagate the member's new prefix status to mesh peers so
                    // remote rosters + clients converge immediately (not only via
                    // the periodic re-burst). Local target only — a remote member's
                    // status is owned by its home node.
                    const nm = self.world.memberModes(channel, target) orelse world_model.MemberModes.empty();
                    // Carry the SETTER (the oper running /MODE) so the remote node
                    // renders `:setter MODE …`, not the origin server placeholder.
                    if (target_conn) |local_target| {
                        self.completeLocalMemberModeMutation(
                            target_id,
                            local_target,
                            channel,
                            target_nick,
                            nm,
                            local_projection,
                            conn.session.displayName(),
                        );
                    } else {
                        self.announceMembership(channel, target_nick, @truncate(nm.bits), true, .{}, conn.session.displayName());
                    }
                }
            },
            'i', 'm', 'n', 't', 's', 'C', 'T', 'N', 'g', 'S', 'M', 'W', 'O', 'A' => {
                const mode: world_model.ChannelMode = switch (ch) {
                    'i' => .invite_only,
                    'm' => .moderated,
                    'n' => .no_external,
                    't' => .topic_ops,
                    's' => .secret,
                    'C' => .no_ctcp,
                    'T' => .no_notice,
                    'N' => .no_nick,
                    'g' => .free_invite,
                    'S' => .tls_only,
                    'M' => .mod_reg,
                    'W' => .news_wire,
                    'O' => .oper_only,
                    'A' => .admin_only,
                    else => unreachable,
                };
                if ((mode == .oper_only or mode == .admin_only) and !conn.session.isOper()) {
                    try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "That channel mode is operator-only");
                    continue;
                }
                const changed = self.world.setChannelFlag(channel, mode, adding) catch continue;
                if (changed) {
                    channel_flags_changed = true;
                    const want_sign: u8 = if (adding) '+' else '-';
                    if (emitted_sign != want_sign) {
                        applied.appendByte(want_sign) catch break;
                        emitted_sign = want_sign;
                    }
                    applied.appendByte(ch) catch break;
                }
            },
            'p', 'h' => {
                // +p private / +h IRCX HIDDEN (world.Channel flags, not chanmode).
                const changed = if (ch == 'p')
                    (self.world.setPrivate(channel, adding) catch continue)
                else
                    (self.world.setHidden(channel, adding) catch continue);
                if (changed) {
                    channel_state_changed = true;
                    appendModeLetter(&applied, &emitted_sign, if (adding) '+' else '-', ch);
                }
            },
            'k' => {
                if (adding) {
                    if (arg_index >= parsed.param_count) continue;
                    const key = parsed.paramSlice()[arg_index];
                    arg_index += 1;
                    // KEYLEN: reject (do not truncate — a shortened key is a
                    // different secret) an over-long +k key. Advertised in
                    // ISUPPORT and enforced here, the primary key set-path.
                    if (key.len > self.config.keylen) continue;
                    self.world.setChannelKey(channel, key) catch continue;
                    channel_state_changed = true;
                    appendParamMode(&applied, &targets, &emitted_sign, '+', 'k', key);
                } else {
                    self.world.setChannelKey(channel, null) catch continue;
                    channel_state_changed = true;
                    appendParamMode(&applied, &targets, &emitted_sign, '-', 'k', "*");
                }
            },
            'l' => {
                if (adding) {
                    if (arg_index >= parsed.param_count) continue;
                    const arg = parsed.paramSlice()[arg_index];
                    arg_index += 1;
                    const limit = std.fmt.parseInt(u32, arg, 10) catch continue;
                    self.world.setChannelLimit(channel, limit) catch continue;
                    channel_state_changed = true;
                    appendParamMode(&applied, &targets, &emitted_sign, '+', 'l', arg);
                } else {
                    self.world.setChannelLimit(channel, null) catch continue;
                    channel_state_changed = true;
                    appendModeLetter(&applied, &emitted_sign, '-', 'l');
                }
            },
            'b' => {
                // No argument => RPL_BANLIST query.
                if (arg_index >= parsed.param_count) {
                    try self.sendBanList(conn, channel);
                    continue;
                }
                const mask = parsed.paramSlice()[arg_index];
                arg_index += 1;
                var policy_snap: ?PolicyUndo = self.snapshotBan() catch null;
                defer if (policy_snap) |*snap| self.destroyPolicyUndo(snap);
                const list_before = self.channelListSnapshot(channel, .ban, mask);
                const changed = if (adding)
                    (self.world.addBan(channel, mask, list_setter, list_set_at) catch |e| {
                        try maybeListFull(self, conn, channel, mask, e);
                        continue;
                    })
                else
                    (self.world.removeBan(channel, mask) catch continue);
                if (changed) {
                    if (policy_snap) |snap| {
                        self.commitPolicy(snap);
                        policy_snap = null;
                    }
                    const audit_mark = self.oper_audit.newestSeq();
                    const ban_proof = self.recordOperAudit(list_setter, .other, mask, "ban change");
                    const ban_seq = self.oper_audit.newestSeq() orelse 0;
                    const paired_seq = if (audit_mark != null and audit_mark.? == ban_seq) 0 else ban_seq;
                    self.recordChannelListChange(&list_before, conn.session.displayName(), paired_seq, if (ban_proof) |*pid| pid[0..] else "");
                    const sign: u8 = if (adding) '+' else '-';
                    appendParamMode(&applied, &targets, &emitted_sign, sign, 'b', mask);
                    self.announceChannelList(channel, .ban, mask, list_setter, list_set_at, adding);
                }
            },
            'e' => {
                // No argument => RPL_EXCEPTLIST query (348/349).
                if (arg_index >= parsed.param_count) {
                    try self.sendMaskList(conn, channel, self.world.exemptsOf(channel), .RPL_EXCEPTLIST, .RPL_ENDOFEXCEPTLIST, "End of channel exception list");
                    continue;
                }
                const mask = parsed.paramSlice()[arg_index];
                arg_index += 1;
                const list_before = self.channelListSnapshot(channel, .exempt, mask);
                const changed = if (adding)
                    (self.world.addExempt(channel, mask, list_setter, list_set_at) catch |e| {
                        try maybeListFull(self, conn, channel, mask, e);
                        continue;
                    })
                else
                    (self.world.removeExempt(channel, mask) catch continue);
                if (changed) {
                    self.recordChannelListChange(&list_before, conn.session.displayName(), 0, "");
                    appendParamMode(&applied, &targets, &emitted_sign, if (adding) '+' else '-', 'e', mask);
                    self.announceChannelList(channel, .exempt, mask, list_setter, list_set_at, adding);
                }
            },
            'I' => {
                // No argument => RPL_INVITELIST query (346/347).
                if (arg_index >= parsed.param_count) {
                    try self.sendMaskList(conn, channel, self.world.invexOf(channel), .RPL_INVITELIST, .RPL_ENDOFINVITELIST, "End of channel invite exception list");
                    continue;
                }
                const mask = parsed.paramSlice()[arg_index];
                arg_index += 1;
                const list_before = self.channelListSnapshot(channel, .invex, mask);
                const changed = if (adding)
                    (self.world.addInvex(channel, mask, list_setter, list_set_at) catch |e| {
                        try maybeListFull(self, conn, channel, mask, e);
                        continue;
                    })
                else
                    (self.world.removeInvex(channel, mask) catch continue);
                if (changed) {
                    self.recordChannelListChange(&list_before, conn.session.displayName(), 0, "");
                    appendParamMode(&applied, &targets, &emitted_sign, if (adding) '+' else '-', 'I', mask);
                    self.announceChannelList(channel, .invex, mask, list_setter, list_set_at, adding);
                }
            },
            'Z' => {
                // +Z quiet (MUTE) list — like +b but only suppresses speech.
                // No argument => list query (RPL_QUIETLIST 728 / 729).
                if (arg_index >= parsed.param_count) {
                    try self.sendMaskList(conn, channel, self.world.mutesOf(channel), .RPL_QUIETLIST, .RPL_ENDOFQUIETLIST, "End of channel quiet list");
                    continue;
                }
                const mask = parsed.paramSlice()[arg_index];
                arg_index += 1;
                const list_before = self.channelListSnapshot(channel, .quiet, mask);
                const changed = if (adding)
                    (self.world.addMute(channel, mask, list_setter, list_set_at) catch |e| {
                        try maybeListFull(self, conn, channel, mask, e);
                        continue;
                    })
                else
                    (self.world.removeMute(channel, mask) catch continue);
                if (changed) {
                    self.recordChannelListChange(&list_before, conn.session.displayName(), 0, "");
                    appendParamMode(&applied, &targets, &emitted_sign, if (adding) '+' else '-', 'Z', mask);
                    self.announceChannelList(channel, .quiet, mask, list_setter, list_set_at, adding);
                }
            },
            'j' => {
                // +j join throttle: param "joins:seconds" on set, bare on unset.
                if (adding) {
                    if (arg_index >= parsed.param_count) continue;
                    const spec = parsed.paramSlice()[arg_index];
                    arg_index += 1;
                    const colon = std.mem.indexOfScalar(u8, spec, ':') orelse continue;
                    const joins = std.fmt.parseInt(u16, spec[0..colon], 10) catch continue;
                    const secs = std.fmt.parseInt(u32, spec[colon + 1 ..], 10) catch continue;
                    if (joins == 0 or secs == 0) continue;
                    self.world.setThrottle(channel, joins, secs) catch continue;
                    channel_state_changed = true;
                    appendParamMode(&applied, &targets, &emitted_sign, '+', 'j', spec);
                } else {
                    if (self.world.throttleOf(channel) == null) continue;
                    self.world.clearThrottle(channel) catch continue;
                    channel_state_changed = true;
                    appendModeLetter(&applied, &emitted_sign, '-', 'j');
                }
            },
            'f' => {
                // +f forward: param is the target channel on set, bare on unset.
                if (adding) {
                    if (arg_index >= parsed.param_count) continue;
                    const target = parsed.paramSlice()[arg_index];
                    arg_index += 1;
                    if (!chan_forward.validForwardTarget(target, channel)) continue;
                    // Target-side permission (forward-target check): the target
                    // must exist, and unless it is +F (freetarget) the setter
                    // must hold ops there — so you can't dump users into an
                    // arbitrary channel you don't run.
                    if (!conn.session.isOper()) {
                        if (self.channelConcealedOrMissing(id, target, false)) {
                            try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{target}, "No such channel");
                            continue;
                        }
                        if (!self.world.channelHasExtFlag(target, .freetarget)) {
                            const tm = self.world.memberModes(target, worldIdFromClient(id)) orelse world_model.MemberModes.empty();
                            if (tm.rank() < 2) {
                                try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{target}, "You're not channel operator on the forward target");
                                continue;
                            }
                        }
                    }
                    self.world.setForward(channel, target) catch continue;
                    channel_state_changed = true;
                    appendParamMode(&applied, &targets, &emitted_sign, '+', 'f', target);
                } else {
                    if (self.world.forwardOf(channel) == null) continue;
                    self.world.setForward(channel, null) catch continue;
                    channel_state_changed = true;
                    appendModeLetter(&applied, &emitted_sign, '-', 'f');
                }
            },
            else => {
                // IRCX extended channel flags (AUTHONLY a, AUDITORIUM x,
                // NOWHISPER w, CLONEABLE d, KNOCK u, etc.) with no base-mode slot.
                if (chanmode_ext.letterToFlag(ch)) |flag| {
                    if (chanmode_ext.requiresOper(flag) and !conn.session.isOper()) {
                        try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "That channel mode is operator-only");
                        continue;
                    }
                    const changed = self.world.setChannelExtFlag(channel, flag, adding) catch continue;
                    if (changed) {
                        channel_state_changed = true;
                        appendModeLetter(&applied, &emitted_sign, if (adding) '+' else '-', ch);
                    }
                } else {
                    var mode_buf: [1]u8 = .{ch};
                    try queueNumeric(conn, .ERR_UNKNOWNMODE, &.{&mode_buf}, "is unknown mode char to me");
                }
            },
        }
    }

    if (channel_flags_changed) self.announceChannelModeFlags(channel, self.channelModeFlagBits(channel));
    if (channel_state_changed) self.announceChannelModeState(channel);
    if (applied.written().len == 0) return;
    if (override_mode_bypass) self.auditOverrideUse(conn, "MODE", channel, "changed channel modes without normal channel authority");

    var prefix_buf: ClientPrefixBuffer = undefined;
    var line_buf: [default_reply_bytes]u8 = undefined;
    var line = Buf{ .storage = &line_buf };
    try line.append(":");
    try line.append(clientPrefix(conn, &prefix_buf));
    try line.append(" MODE ");
    try line.append(channel);
    try line.appendByte(' ');
    try line.append(applied.written());
    try line.append(targets.written());
    try line.append("\r\n");
    try self.broadcastChannel(channel, line.written(), null);
    // Redact +k channel keys to `*` before publishing to Event Spine or
    // recording in CHATHISTORY so secrets never leak to logs or late joiners.
    var redacted_targets_buf: [default_reply_bytes / 2]u8 = undefined;
    const event_targets = redactModeKeyTargets(applied.written(), targets.written(), &redacted_targets_buf);
    // CHANNEL MODE event carries the applied mode delta + params so subscribers
    // see WHAT changed (e.g. "CHANNEL MODE #c +nt-l", "CHANNEL MODE #c +o nick"),
    // not just that a mode changed.
    var mode_detail_buf: [default_reply_bytes]u8 = undefined;
    if (std.fmt.bufPrint(&mode_detail_buf, "{s}{s}", .{ applied.written(), event_targets })) |mode_detail| {
        try self.publishChannelEventDetail("MODE", channel, mode_detail);
    } else |_| {
        try self.publishChannelEvent("MODE", channel);
    }
    // draft/event-playback: record the channel mode change as a MODE event
    // (`:setter MODE #chan <applied> <params>`) for event-playback replay.
    var mode_ev_buf: [default_reply_bytes]u8 = undefined;
    if (std.fmt.bufPrint(&mode_ev_buf, "{s} {s}{s}", .{ channel, applied.written(), event_targets })) |mbody| {
        self.recordHistoryEvent(channel, conn, "MODE", mbody);
    } else |_| {}
}

fn redactModeKeyTargets(applied_modes: []const u8, targets: []const u8, out: []u8) []const u8 {
    var b = Buf{ .storage = out };
    var tok_it = std.mem.tokenizeScalar(u8, targets, ' ');
    var adding = true;
    for (applied_modes) |ch| {
        switch (ch) {
            '+' => adding = true,
            '-' => adding = false,
            'Q', 'q', 'o', 'v', 'b', 'e', 'I', 'Z', 'f', 'j', 'l', 'k' => {
                if (ch == 'l' and !adding) continue;
                if (ch == 'f' and !adding) continue;
                if (ch == 'j' and !adding) continue;
                const tok = tok_it.next() orelse break;
                b.appendByte(' ') catch break;
                b.append(if (ch == 'k' and adding) "*" else tok) catch break;
            },
            else => {},
        }
    }
    return b.written();
}

/// MODE <nick> [modes] — user modes. A client may only view/change its own
/// (ERR_USERSDONTMATCH 502 otherwise). Query form returns RPL_UMODEIS (221).
/// Supports +i invisible and +B bot today (IRCv3 bot-mode).
pub fn handleUserMode(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView, target: []const u8) !void {
    if (!std.ascii.eqlIgnoreCase(target, conn.session.displayName())) {
        if (conn.session.isOper() and parsed.param_count >= 2) {
            try handleOperUserMode(self, conn, parsed, target);
            return;
        }
        try queueNumeric(conn, .ERR_USERSDONTMATCH, &.{}, "Cannot change mode for other users");
        return;
    }
    // Query form: MODE <ownnick>.
    if (parsed.param_count == 1) {
        var ms_buf: [40]u8 = undefined;
        try queueNumeric(conn, .RPL_UMODEIS, &.{}, conn.session.umodeString(&ms_buf));
        return;
    }

    const mode_str = parsed.paramSlice()[1];
    var logical_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer logical_ids.deinit(self.allocator);
    try self.collectAttachedExactTokenClients(id, conn, &logical_ids);
    var applied_buf: [32]u8 = undefined;
    var applied = Buf{ .storage = &applied_buf };
    var adding = true;
    var emitted_sign: u8 = 0;
    for (mode_str) |ch| {
        switch (ch) {
            '+' => adding = true,
            '-' => adding = false,
            else => {
                // Catalog-driven: apply any client-writable user mode (i, B, D,
                // g, C, R, p, …). Server-managed modes (r/z/x) and unknown
                // letters are silently ignored. +j override is client-toggled
                // but privilege-gated because it grants audited operator power.
                const mode = usermode.modeFromLetter(ch) orelse continue;
                const spec = usermode.specFor(mode) orelse continue;
                if (spec.policy != .client_writable) continue;
                if (mode == .override and adding and !conn.session.hasPriv(.oper_override)) {
                    try queueNumeric(conn, .ERR_NOPRIVILEGES, &.{}, "Permission denied: requires the 'oper_override' operator privilege");
                    continue;
                }
                var changed = false;
                for (logical_ids.items) |logical_id| {
                    const logical_conn = self.connFor(logical_id) orelse continue;
                    changed = logical_conn.session.setUmode(mode, adding) or changed;
                }
                if (changed) {
                    appendModeLetter(&applied, &emitted_sign, if (adding) '+' else '-', ch);
                    if (mode == .override) {
                        const detail = if (adding) "enabled override" else "disabled override";
                        self.auditOverrideUse(conn, "UMODE", conn.session.displayName(), detail);
                    }
                }
            },
        }
    }
    if (applied.written().len == 0) return;
    self.publishWhoisProfile(conn, true);

    // User modes are logical-session state. Publish the complete exact-token
    // snapshot before any attachment observes the reflection; a failed Store
    // accept remains dirty and retryable rather than emitting token-less mesh
    // state ahead of its authority.
    _ = self.commitPortableSessionMutation(id, conn);

    var prefix_buf: ClientPrefixBuffer = undefined;
    var line_buf: [default_reply_bytes]u8 = undefined;
    const nick = conn.session.displayName();
    const msg = try formatMessage(&line_buf, clientPrefix(conn, &prefix_buf), "MODE", &.{ nick, applied.written() }, null);
    for (logical_ids.items) |logical_id| self.deliver(logical_id, msg) catch {};
}

pub fn handleOperUserMode(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView, target: []const u8) !void {
    const twid = self.world.findNick(target) orelse {
        try queueNumeric(conn, .ERR_NOSUCHNICK, &.{target}, "No such nick");
        return;
    };
    const tid = clientIdFromWorld(twid);
    const tconn = self.connFor(tid) orelse {
        try queueNumeric(conn, .ERR_NOSUCHNICK, &.{target}, "No such nick");
        return;
    };
    const mode_str = parsed.paramSlice()[1];
    var logical_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer logical_ids.deinit(self.allocator);
    try self.collectAttachedExactTokenClients(tid, tconn, &logical_ids);
    var applied_buf: [40]u8 = undefined;
    var applied = Buf{ .storage = &applied_buf };
    var adding = true;
    var emitted_sign: u8 = 0;
    for (mode_str) |ch| {
        switch (ch) {
            '+' => adding = true,
            '-' => adding = false,
            else => {
                const mode = usermode.modeFromLetter(ch) orelse continue;
                switch (mode) {
                    .media_tx_deny, .media_presence_private => {},
                    else => continue,
                }
                var changed = false;
                for (logical_ids.items) |logical_id| {
                    const logical_conn = self.connFor(logical_id) orelse continue;
                    changed = logical_conn.session.setUmode(mode, adding) or changed;
                }
                if (changed) {
                    appendModeLetter(&applied, &emitted_sign, if (adding) '+' else '-', ch);
                }
            },
        }
    }
    if (applied.written().len == 0) return;
    self.publishWhoisProfile(tconn, true);
    _ = self.commitPortableSessionMutation(tid, tconn);

    var line_buf: [default_reply_bytes]u8 = undefined;
    const msg = try formatMessage(&line_buf, self.serverName(), "MODE", &.{ target, applied.written() }, null);
    appendToConn(conn, msg) catch {};
    for (logical_ids.items) |logical_id| {
        const logical_conn = self.connFor(logical_id) orelse continue;
        if (logical_conn == conn) continue;
        self.deliver(logical_id, msg) catch {};
    }
}

/// Convert the protocol builder's validated command body into one complete
/// IRC wire line. `buildKickBroadcastWith` intentionally omits framing (as
/// do the other protocol builders); this sole production boundary appends
/// CRLF exactly once before channel delivery.
pub fn buildKickWire(
    out: []u8,
    kicker_prefix: kick.Prefix,
    channel: []const u8,
    user: []const u8,
    reason: []const u8,
) kick.KickError![]const u8 {
    if (out.len < 2) return error.OutputTooSmall;
    const body = try kick.buildKickBroadcastWith(
        .{ .require_utf8 = false },
        out[0 .. out.len - 2],
        kicker_prefix,
        channel,
        user,
        reason,
    );
    out[body.len] = '\r';
    out[body.len + 1] = '\n';
    return out[0 .. body.len + 2];
}

/// KICK <channel> <user> [:reason]. Kicker must be op-or-higher and may not
/// kick a member who outranks them (tier rank). The target sees their own
/// kick (broadcast before removal).
pub fn handleKick(self: anytype, id: client_model.ClientId, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const args = kick.parseKickArgs(parsed.paramSlice()) catch {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"KICK"}, "Not enough parameters");
        return;
    };
    if (self.channelConcealedOrMissing(id, args.channel, overrideActive(conn))) {
        try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{args.channel}, "No such channel");
        return;
    }
    const active_override = overrideActive(conn);
    const kicker_opt = self.world.memberModes(args.channel, worldIdFromClient(id));
    if (kicker_opt == null and !active_override) {
        try queueNumeric(conn, .ERR_NOTONCHANNEL, &.{args.channel}, "You're not on that channel");
        return;
    }
    const kicker = kicker_opt orelse world_model.MemberModes.empty();
    if (!kicker.isOperator() and !active_override) {
        try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{args.channel}, "You're not channel operator");
        return;
    }
    var override_kick_bypass = active_override and !kicker.isOperator();
    const target = self.world.findNick(args.user) orelse {
        try queueNumeric(conn, .ERR_USERNOTINCHANNEL, &.{ args.user, args.channel }, "They aren't on that channel");
        return;
    };
    const target_mm = self.world.memberModes(args.channel, target) orelse {
        try queueNumeric(conn, .ERR_USERNOTINCHANNEL, &.{ args.user, args.channel }, "They aren't on that channel");
        return;
    };
    // Always protect +Y: a network operator (oper holding oper_override, the
    // `*` prefix above founder) outranks every channel member. +Y is
    // oper-derived, NOT a member-mode bit, so the rank check below misses it —
    // gate explicitly. Only a server operator may kick a +Y; an owner/op who
    // is not an operator cannot. Covers local + propagated cross-mesh opers.
    if (!conn.session.isOper() and self.isOverrideOper(args.user)) {
        try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{args.channel}, "Cannot kick a network operator");
        return;
    }
    if (!conn.session.isOper() and kicker.rank() < target_mm.rank()) {
        try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{args.channel}, "Cannot kick a higher-ranked member");
        return;
    } else if (active_override and kicker.rank() < target_mm.rank()) {
        override_kick_bypass = true;
    }
    // +K FOUNDERKICK: an ordinary channel op cannot kick. The founder and
    // a server operator can. Rank already stops an op from kicking the founder.
    if (self.world.channelHasExtFlag(args.channel, .founderkick) and !kicker.contains(.founder) and !conn.session.isOper()) {
        try queueNumeric(conn, .ERR_CHANOPRIVSNEEDED, &.{args.channel}, "Cannot kick (+K: founder only)");
        return;
    }

    const kicker_prefix = kick.Prefix{ .nick = conn.session.displayName(), .user = conn.session.username(), .host = hostOf(conn) };
    // Cap the kick comment at the configured KICKLEN (advertised in ISUPPORT),
    // truncated on a UTF-8 codepoint boundary. Render before the acceptance
    // arm so a malformed/oversized event cannot strand an absent intent.
    const reason = utf8TruncateBytes(args.reason, self.config.kicklen);
    var msg_buf: [default_reply_bytes]u8 = undefined;
    const msg = buildKickWire(&msg_buf, kicker_prefix, args.channel, args.user, reason) catch return;

    const target_id = clientIdFromWorld(target);
    const target_conn = self.connFor(target_id);
    var logical_ids: std.ArrayList(client_model.ClientId) = .empty;
    defer logical_ids.deinit(self.allocator);
    if (target_conn) |local_target| {
        self.collectAttachedExactTokenClients(target_id, local_target, &logical_ids) catch {
            try self.failReply(conn, "KICK", "TEMPORARILY_UNAVAILABLE", "Session channel state is busy; retry KICK");
            return;
        };
    }
    var media_retirement = PreparedMediaChannelRetirementSet.prepare(self, logical_ids.items, args.channel) catch {
        try self.failReply(conn, "KICK", "TEMPORARILY_UNAVAILABLE", "Media channel state is busy; retry KICK");
        return;
    };
    defer media_retirement.deinit();
    const local_projection = if (target_conn) |local_target|
        self.armLocalChannelProjectionForClient(
            target_id,
            local_target,
            args.channel,
            false,
            0,
        ) catch {
            try self.failReply(conn, "KICK", "TEMPORARILY_UNAVAILABLE", "Session channel state is busy; retry KICK");
            return;
        }
    else
        null;
    const nick_survives = if (target_conn) |local_target|
        self.renderedNickSurvivesTokenRemoval(target_id, local_target, args.channel, args.user)
    else
        false;

    media_retirement.commit();
    // KICK removes the exact-token channel projection, so retire media for
    // every local physical attachment that projection will remove.
    for (logical_ids.items) |logical_id| {
        if (!self.world.isMember(args.channel, worldIdFromClient(logical_id))) continue;
        const logical_conn = self.connFor(logical_id) orelse continue;
        _ = self.retireMediaPhysicalChannel(logical_id, logical_conn, args.channel, logical_conn.session.displayName()) catch {
            self.fenceMediaAndPoison(logical_id);
        };
    }

    if (nick_survives) {
        for (logical_ids.items) |logical_id| {
            if (!self.world.isMember(args.channel, worldIdFromClient(logical_id))) continue;
            self.deliverTimed(logical_id, "", msg) catch {};
        }
    } else {
        self.broadcastChannel(args.channel, msg, null) catch {};
    }
    if (override_kick_bypass) self.auditOverrideUse(conn, "KICK", args.channel, args.user);
    if (!nick_survives) {
        self.publishMemberEvent("KICK", args.channel, args.user, reason) catch {};
        // draft/event-playback: record only the rendered identity's public
        // 1 -> 0 transition in shared channel history.
        var kick_ev_buf: [600]u8 = undefined;
        if (std.fmt.bufPrint(&kick_ev_buf, "{s} {s} :{s}", .{ args.channel, args.user, reason })) |kbody| {
            self.recordHistoryEvent(args.channel, conn, "KICK", kbody);
        } else |_| {}
    }
    if (target_conn) |local_target| {
        self.completeLocalChannelRemoval(target_id, local_target, args.channel, args.user, logical_ids.items, local_projection, !nick_survives);
    } else {
        self.world.part(args.channel, target) catch {};
    }
    if (!self.world.channelExists(args.channel)) self.publishChannelEvent("DESTROY", args.channel) catch {};
}

test "redactModeKeyTargets masks +k secret while preserving other mode arguments" {
    var buf: [256]u8 = undefined;
    try std.testing.expectEqualStrings(" *", redactModeKeyTargets("+k", " s3cret", &buf));
    try std.testing.expectEqualStrings(" * 42", redactModeKeyTargets("+kl", " s3cret 42", &buf));
    try std.testing.expectEqualStrings(" Alice * Bob", redactModeKeyTargets("+okv", " Alice s3cret Bob", &buf));
    try std.testing.expectEqualStrings(" *", redactModeKeyTargets("-k", " *", &buf));
    try std.testing.expectEqualStrings(" 10 *", redactModeKeyTargets("+l-l+k", " 10 s3cret", &buf));
}
