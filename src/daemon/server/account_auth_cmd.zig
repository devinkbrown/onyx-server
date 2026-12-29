// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Account identity, key transparency, WebAuthn, and account/channel
//! management command handlers extracted from `server.zig`.

const std = @import("std");

const server_mod = @import("../server.zig");
const account_services_cmd = @import("account_services_cmd.zig");
const account_identity = @import("../../proto/account_identity.zig");
const certfp = @import("../../proto/certfp.zig");
const chanserv_cmd = @import("../../proto/chanserv_cmd.zig");
const event_spine = @import("../event_spine.zig");
const ircx_prop_store = @import("../../proto/ircx_prop_store.zig");
const key_transparency = @import("../key_transparency.zig");
const mode_lock_mod = @import("../../proto/mode_lock.zig");
const nick_enforcement = @import("../nick_enforcement.zig");
const protocol_inventory = @import("../../proto/protocol_inventory.zig");
const silence = @import("../../proto/silence.zig");
const svc_akick = @import("../svc_akick.zig");
const svc_recover = @import("../svc_recover.zig");
const world_model = @import("../world.zig");

const ConnState = server_mod.ConnState;
const Server = server_mod.Server;
const account_register = server_mod.account_register;
const akickLiveFailCode = server_mod.akickLiveFailCode;
const appendToConn = server_mod.appendToConn;
const base64url = server_mod.base64url;
const channelAccessLevel = server_mod.channelAccessLevel;
const channelAccessLevelName = server_mod.channelAccessLevelName;
const clientIdFromWorld = server_mod.clientIdFromWorld;
const default_reply_bytes = server_mod.default_reply_bytes;
const emitReplyLine = server_mod.emitReplyLine;
const irc_line = server_mod.irc_line;
const joinChannelAkickReason = server_mod.joinChannelAkickReason;
const list = server_mod.list;
const node_identity = server_mod.node_identity;
const PreparedAkickReap = server_mod.LinuxServer.PreparedAkickReap;
const parseOnOff = server_mod.LinuxServer.parseOnOff;
const setFieldBoolOn = server_mod.LinuxServer.setFieldBoolOn;
const channelFailCode = server_mod.LinuxServer.channelFailCode;
const platform = server_mod.platform;
const queueNumeric = server_mod.queueNumeric;
const services_mod = server_mod.services_mod;
const webauthn = server_mod.webauthn;
const webauthn_attobj_max = server_mod.webauthn_attobj_max;
const webauthn_authdata_max = server_mod.webauthn_authdata_max;
const webauthn_creds_mod = server_mod.webauthn_creds_mod;
const who = server_mod.who;

fn identityReply(self: anytype, conn: *ConnState, body: []const u8) !void {
    var buf: [default_reply_bytes]u8 = undefined;
    const text = std.fmt.bufPrint(&buf, "IDENTITY {s}", .{body}) catch return;
    try self.noticeTo(conn, text);
}

fn identityKeyCount(self: anytype, account: []const u8) usize {
    const entity = ircx_prop_store.Entity{ .kind = .user, .id = account };
    var views: [ircx_prop_store.default_max_props_per_entity]ircx_prop_store.EntryView = undefined;
    const rows = self.props.listProps(entity, &views) catch return 0;
    var count: usize = 0;
    for (rows) |ev| {
        if (account_identity.isPropKey(ev.key)) count += 1;
    }
    return count;
}

pub fn handleIdentity(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const p = parsed.paramSlice();
    const sub = if (p.len == 0) "STATUS" else p[0];

    if (std.ascii.eqlIgnoreCase(sub, "VERIFY")) {
        if (p.len < 5) return self.failReply(conn, "IDENTITY", "NEED_MORE_PARAMS", "Usage: IDENTITY VERIFY <account> <label> <public-key-hex> <signature-hex>");
        const ok = account_identity.verifyClaim(p[1], p[2], p[3], p[4]);
        var b: [160]u8 = undefined;
        const body = std.fmt.bufPrint(&b, "VERIFY account={s} label={s} result={s}", .{ p[1], p[2], if (ok) "valid" else "invalid" }) catch return;
        return identityReply(self, conn, body);
    }

    if (std.ascii.eqlIgnoreCase(sub, "STATUS")) {
        const account = conn.session.account() orelse
            return self.failReply(conn, "IDENTITY", "NOT_LOGGED_IN", "Log in before managing portable identity keys");
        var b: [128]u8 = undefined;
        const body = std.fmt.bufPrint(&b, "STATUS account={s} keys={d}", .{ account, identityKeyCount(self, account) }) catch return;
        return identityReply(self, conn, body);
    }

    if (std.ascii.eqlIgnoreCase(sub, "LIST")) {
        const account = if (p.len >= 2) p[1] else (conn.session.account() orelse
            return self.failReply(conn, "IDENTITY", "NOT_LOGGED_IN", "Log in before listing your portable identity keys"));
        const entity = ircx_prop_store.Entity{ .kind = .user, .id = account };
        var views: [ircx_prop_store.default_max_props_per_entity]ircx_prop_store.EntryView = undefined;
        const rows = self.props.listProps(entity, &views) catch rows: {
            break :rows views[0..0];
        };
        var count: usize = 0;
        for (rows) |ev| {
            if (!account_identity.isPropKey(ev.key)) continue;
            if (account_identity.parseClaimValue(ev.value) == null) continue;
            const label = ev.key[account_identity.prop_prefix.len..];
            var b: [default_reply_bytes]u8 = undefined;
            const body = std.fmt.bufPrint(
                &b,
                "KEY account={s} label={s} pub={s} sig={s}",
                .{ account, label, ev.value[0..account_identity.public_key_hex_len], ev.value[account_identity.public_key_hex_len + 1 ..] },
            ) catch continue;
            try identityReply(self, conn, body);
            count += 1;
        }
        var end_buf: [128]u8 = undefined;
        const end = std.fmt.bufPrint(&end_buf, "END account={s} keys={d}", .{ account, count }) catch return;
        return identityReply(self, conn, end);
    }

    if (std.ascii.eqlIgnoreCase(sub, "ADD")) {
        const account = conn.session.account() orelse
            return self.failReply(conn, "IDENTITY", "NOT_LOGGED_IN", "Log in before adding portable identity keys");
        if (p.len < 4) return self.failReply(conn, "IDENTITY", "NEED_MORE_PARAMS", "Usage: IDENTITY ADD <label> <public-key-hex> <signature-hex>");
        if (!account_identity.verifyClaim(account, p[1], p[2], p[3]))
            return self.failReply(conn, "IDENTITY", "BAD_ASSERTION", "Identity key assertion did not verify for this account and label");
        var key_buf: [account_identity.prop_prefix.len + account_identity.max_label_len]u8 = undefined;
        const key = account_identity.propKey(p[1], &key_buf) orelse
            return self.failReply(conn, "IDENTITY", "BAD_LABEL", "Identity label must use A-Z, a-z, 0-9, dot, dash, or underscore");
        var value_buf: [account_identity.max_value_len]u8 = undefined;
        const value = account_identity.claimValue(p[2], p[3], &value_buf) orelse
            return self.failReply(conn, "IDENTITY", "BAD_ASSERTION", "Identity public key or signature is invalid");
        const entity = ircx_prop_store.Entity{ .kind = .user, .id = account };
        const ev = self.props.setProp(entity, key, value, .{ .id = account, .access = .member }) catch
            return self.failReply(conn, "IDENTITY", "STORE_FAILED", "Could not store portable identity key");
        const hlc = self.nextChannelPropHlc();
        self.observeLocalUserCredentialProp(true, ev.entity.kind, ev.entity.id, ev.key, ev.value, hlc);
        self.propagateLocalEntityPropAt(true, ev.entity.kind, ev.entity.id, ev.key, ev.value, ev.owner, hlc);
        self.notifyLocalPropChange(conn, ev.entity, ev.key, ev.value);
        var b: [128]u8 = undefined;
        const body = std.fmt.bufPrint(&b, "ADDED label={s}", .{p[1]}) catch return;
        return identityReply(self, conn, body);
    }

    if (std.ascii.eqlIgnoreCase(sub, "RESIDENCE")) {
        // Design C (F1): publish/refresh this account's signed residence
        // proof for THIS node as the replicated `identity.residence.<node>`
        // user prop. The CLIENT signs (the daemon never holds account keys);
        // the daemon verifies the binding against the caller's own enrolled
        // identity keys before storing — fail-closed at every step, so an
        // account with no proof simply stays on the conservative UID path.
        const account = conn.session.account() orelse
            return self.failReply(conn, "IDENTITY", "NOT_LOGGED_IN", "Log in before publishing a residence proof");
        if (p.len < 5) return self.failReply(conn, "IDENTITY", "NEED_MORE_PARAMS", "Usage: IDENTITY RESIDENCE <node-shortid-hex> <epoch> <expiry-ms> <signature-hex>");
        const ident = self.config.node_identity orelse
            return self.failReply(conn, "IDENTITY", "TEMPORARILY_UNAVAILABLE", "This server has no mesh identity; residence proofs are unavailable");
        const local_node = ident.shortId();
        const node = std.fmt.parseUnsigned(u64, p[1], 16) catch
            return self.failReply(conn, "IDENTITY", "BAD_NODE", "Node must be this server's 16-hex mesh shortId (see ISUPPORT ACCOUNTRESIDENCE)");
        // A proof binds the node the client is actually logged in to. This
        // node never publishes (or relays as its own) a residence claim for
        // a DIFFERENT node — that is exactly the forgery the proof exists to
        // prevent.
        if (node != local_node)
            return self.failReply(conn, "IDENTITY", "WRONG_NODE", "A residence proof must bind the server you are connected to");
        const epoch = std.fmt.parseUnsigned(u64, p[2], 10) catch
            return self.failReply(conn, "IDENTITY", "BAD_EPOCH", "Epoch must be an unsigned integer");
        const expiry_ms = std.fmt.parseUnsigned(u64, p[3], 10) catch
            return self.failReply(conn, "IDENTITY", "BAD_EXPIRY", "Expiry must be wall-clock unix milliseconds");
        const sig = account_identity.parseSignatureHex(p[4]) orelse
            return self.failReply(conn, "IDENTITY", "BAD_ASSERTION", "Residence signature must be 128 hex chars");
        var wire_buf: [account_identity.max_residence_len]u8 = undefined;
        const wire = account_identity.encodeResidence(
            .{ .account = account, .node = node, .epoch = epoch, .expiry_ms = expiry_ms },
            sig,
            &wire_buf,
        ) orelse return self.failReply(conn, "IDENTITY", "BAD_ASSERTION", "Residence binding is malformed");
        // Verify against ANY of the caller's own enrolled identity keys —
        // the same replicated `identity.key.*` props every mesh node holds.
        // verifyResidence also enforces freshness and the hard max window.
        const entity = ircx_prop_store.Entity{ .kind = .user, .id = account };
        const now_ms = self.grantNowU64();
        const verified = blk: {
            var views: [ircx_prop_store.default_max_props_per_entity]ircx_prop_store.EntryView = undefined;
            const rows = self.props.listProps(entity, &views) catch break :blk false;
            for (rows) |kv| {
                if (!account_identity.isPropKey(kv.key)) continue;
                const claim = account_identity.parseClaimValue(kv.value) orelse continue;
                _ = account_identity.verifyResidence(wire, claim.public_key, account, node, now_ms) catch continue;
                break :blk true;
            }
            break :blk false;
        };
        if (!verified)
            return self.failReply(conn, "IDENTITY", "BAD_ASSERTION", "Residence proof did not verify against any enrolled identity key (check enrollment, node binding, epoch/expiry)");
        var rkey_buf: [account_identity.residence_prop_prefix.len + account_identity.residence_node_hex_len]u8 = undefined;
        const rkey = account_identity.residencePropKey(node, &rkey_buf) orelse
            return self.failReply(conn, "IDENTITY", "BAD_NODE", "Residence prop key overflow");
        // Per-(account, node) monotonic epoch floor: the CURRENTLY stored
        // proof IS the floor (state = the replicated prop itself, so the
        // supersede rule survives USR2 for free). A non-increasing epoch is
        // a stale re-publish / replay and is rejected.
        if (self.props.getProp(entity, rkey)) |prev| {
            var prev_buf: [account_identity.max_residence_len]u8 = undefined;
            if (decodeResidenceHex(prev.value, &prev_buf)) |prev_wire| {
                if (account_identity.parseResidence(prev_wire)) |prev_parsed| {
                    if (epoch <= prev_parsed.res.epoch)
                        return self.failReply(conn, "IDENTITY", "STALE_EPOCH", "Residence epoch must exceed the currently-published epoch");
                }
            }
        } else |_| {}
        var value_buf: [account_identity.max_residence_hex_len]u8 = undefined;
        const value = encodeResidenceHex(wire, &value_buf) orelse
            return self.failReply(conn, "IDENTITY", "STORE_FAILED", "Could not encode residence proof");
        const ev = self.props.setProp(entity, rkey, value, .{ .id = account, .access = .member }) catch
            return self.failReply(conn, "IDENTITY", "STORE_FAILED", "Could not store residence proof");
        self.propagateLocalEntityProp(true, ev.entity.kind, ev.entity.id, ev.key, ev.value, ev.owner);
        self.notifyLocalPropChange(conn, ev.entity, ev.key, ev.value);
        var b: [160]u8 = undefined;
        const body = std.fmt.bufPrint(&b, "RESIDENCE PUBLISHED node={x:0>16} epoch={d} expiry={d}", .{ node, epoch, expiry_ms }) catch return;
        return identityReply(self, conn, body);
    }

    if (std.ascii.eqlIgnoreCase(sub, "DEL") or std.ascii.eqlIgnoreCase(sub, "DELETE")) {
        const account = conn.session.account() orelse
            return self.failReply(conn, "IDENTITY", "NOT_LOGGED_IN", "Log in before deleting portable identity keys");
        if (p.len < 2) return self.failReply(conn, "IDENTITY", "NEED_MORE_PARAMS", "Usage: IDENTITY DEL <label>");
        var key_buf: [account_identity.prop_prefix.len + account_identity.max_label_len]u8 = undefined;
        const key = account_identity.propKey(p[1], &key_buf) orelse
            return self.failReply(conn, "IDENTITY", "BAD_LABEL", "Identity label must use A-Z, a-z, 0-9, dot, dash, or underscore");
        const entity = ircx_prop_store.Entity{ .kind = .user, .id = account };
        const existed = if (self.props.getProp(entity, key)) |_| true else |_| false;
        self.props.deleteProp(entity, key) catch {};
        const hlc = self.nextChannelPropHlc();
        if (existed) {
            self.observeLocalUserCredentialProp(false, entity.kind, entity.id, key, "", hlc);
        }
        self.propagateLocalEntityPropAt(false, entity.kind, entity.id, key, "", account, hlc);
        self.notifyLocalPropChange(conn, entity, key, "");
        var b: [96]u8 = undefined;
        const body = std.fmt.bufPrint(&b, "DELETED label={s}", .{p[1]}) catch return;
        return identityReply(self, conn, body);
    }

    return self.failReply(conn, "IDENTITY", "INVALID_SUBCOMMAND", "Usage: IDENTITY [STATUS|LIST [account]|ADD <label> <public-key-hex> <signature-hex>|DEL <label>|RESIDENCE <node-shortid-hex> <epoch> <expiry-ms> <signature-hex>|VERIFY <account> <label> <public-key-hex> <signature-hex>]");
}

/// Hex-decode a stored `identity.residence.*` prop value into `out`,
/// returning the raw wire bytes, or null on any malformation (odd length,
/// non-hex, oversize) — fail-closed, the caller treats null as "no proof".
pub fn decodeResidenceHex(value: []const u8, out: *[account_identity.max_residence_len]u8) ?[]const u8 {
    if (value.len == 0 or value.len % 2 != 0 or value.len / 2 > out.len) return null;
    return std.fmt.hexToBytes(out[0 .. value.len / 2], value) catch null;
}

/// Lowercase-hex encode a residence wire into `out` (the replicated prop
/// VALUE is text). Null when `wire` exceeds the codec's bound.
fn encodeResidenceHex(wire: []const u8, out: *[account_identity.max_residence_hex_len]u8) ?[]const u8 {
    if (wire.len * 2 > out.len) return null;
    const alphabet = "0123456789abcdef";
    for (wire, 0..) |byte, i| {
        out[i * 2] = alphabet[byte >> 4];
        out[i * 2 + 1] = alphabet[byte & 0xF];
    }
    return out[0 .. wire.len * 2];
}

pub fn handleKeyTrans(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const p = parsed.paramSlice();
    const sub = if (p.len == 0) "STATUS" else p[0];
    if (std.ascii.eqlIgnoreCase(sub, "REQUIRE")) {
        if (p.len < 2) return self.failReply(conn, "KEYTRANS", "NEED_MORE_PARAMS", "Usage: KEYTRANS REQUIRE <on|off>");
        if (std.ascii.eqlIgnoreCase(p[1], "on")) {
            conn.keytrans_require = true;
        } else if (std.ascii.eqlIgnoreCase(p[1], "off")) {
            conn.keytrans_require = false;
        } else return self.failReply(conn, "KEYTRANS", "BAD_VALUE", "REQUIRE must be on or off");
        return self.keyTransReply(conn, if (conn.keytrans_require) "REQUIRE on" else "REQUIRE off");
    }
    const svc = self.account_services orelse {
        if (conn.keytrans_require) return self.failReply(conn, "KEYTRANS", "MISSING_LOG", "Key transparency log is missing");
        return self.failReply(conn, "KEYTRANS", "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    };

    if (std.ascii.eqlIgnoreCase(sub, "STATUS") or std.ascii.eqlIgnoreCase(sub, "ROOT")) {
        const status = svc.keyTransparencyStatus();
        if (conn.keytrans_require and (!status.enabled or !status.available)) {
            return self.failReply(conn, "KEYTRANS", "MISSING_LOG", "Key transparency log is missing");
        }
        if (!status.enabled) return self.keyTransReply(conn, "STATUS disabled semantics=observational scope=node-local");
        if (!status.available) return self.keyTransReply(conn, "STATUS unavailable semantics=observational scope=node-local");
        const root_hex = std.fmt.bytesToHex(status.root, .lower);
        var b: [220]u8 = undefined;
        const body = std.fmt.bufPrint(
            &b,
            "STATUS enabled semantics=observational scope=node-local entries={d} root={s}",
            .{ status.entries, &root_hex },
        ) catch return;
        return self.keyTransReply(conn, body);
    }

    if (std.ascii.eqlIgnoreCase(sub, "PROOF")) {
        if (p.len < 2) return self.failReply(conn, "KEYTRANS", "NEED_MORE_PARAMS", "Usage: KEYTRANS PROOF <position>");
        const position = std.fmt.parseInt(usize, p[1], 10) catch
            return self.failReply(conn, "KEYTRANS", "BAD_POSITION", "Proof position must be a decimal leaf index");
        var proof = svc.keyTransparencyProof(self.allocator, position) catch |err| {
            const code: []const u8 = switch (err) {
                error.Disabled => "DISABLED",
                error.Unavailable => "TEMPORARILY_UNAVAILABLE",
                error.IndexOutOfRange => "NO_SUCH_LEAF",
                error.OutOfMemory => "INTERNAL_ERROR",
            };
            const reason: []const u8 = switch (err) {
                error.Disabled => "Key transparency log is not enabled",
                error.Unavailable => "Key transparency log is unavailable",
                error.IndexOutOfRange => "No key transparency leaf exists at that position",
                error.OutOfMemory => "Could not allocate proof snapshot",
            };
            return self.failReply(conn, "KEYTRANS", code, reason);
        };
        defer proof.deinit(self.allocator);

        const root_hex = std.fmt.bytesToHex(proof.root, .lower);
        var hb: [192]u8 = undefined;
        const header = std.fmt.bufPrint(
            &hb,
            "PROOF position={d} size={d} root={s} path={d} peaks={d}",
            .{ proof.position, proof.size, &root_hex, proof.path.len, proof.peaks.len },
        ) catch return;
        try self.keyTransReply(conn, header);

        for (proof.path, 0..) |step, i| {
            const hash_hex = std.fmt.bytesToHex(step.hash, .lower);
            const side: []const u8 = switch (step.side) {
                .left => "left",
                .right => "right",
            };
            var lb: [160]u8 = undefined;
            const line = std.fmt.bufPrint(&lb, "PATH {d} {s} {s}", .{ i, side, &hash_hex }) catch continue;
            try self.keyTransReply(conn, line);
        }

        for (proof.peaks, 0..) |peak, i| {
            const hash_hex = std.fmt.bytesToHex(peak, .lower);
            var lb: [160]u8 = undefined;
            const line = std.fmt.bufPrint(&lb, "PEAK {d} {s}", .{ i, &hash_hex }) catch continue;
            try self.keyTransReply(conn, line);
        }

        var eb: [80]u8 = undefined;
        const end = std.fmt.bufPrint(&eb, "PROOF-END position={d}", .{proof.position}) catch return;
        return self.keyTransReply(conn, end);
    }

    // EVENT/DEVICE are a public transparency surface: they reveal the
    // canonical account, kind, action, key id, material hash, timestamp,
    // and leaf. They never emit raw COSE keys, identity signatures, or
    // passwords. Anyone who can walk positions can audit the log; that is
    // the point, not a directory of live credentials.
    if (std.ascii.eqlIgnoreCase(sub, "EVENT")) {
        if (p.len < 2) return self.failReply(conn, "KEYTRANS", "NEED_MORE_PARAMS", "Usage: KEYTRANS EVENT <position>");
        const position = std.fmt.parseInt(usize, p[1], 10) catch
            return self.failReply(conn, "KEYTRANS", "BAD_POSITION", "Event position must be a decimal leaf index");
        const snapshot = svc.keyTransparencyEvent(position) catch |err| {
            const code: []const u8 = switch (err) {
                error.Disabled => "DISABLED",
                error.Unavailable => "TEMPORARILY_UNAVAILABLE",
                error.IndexOutOfRange => "NO_SUCH_LEAF",
            };
            const reason: []const u8 = switch (err) {
                error.Disabled => "Key transparency log is not enabled",
                error.Unavailable => "Key transparency log is unavailable",
                error.IndexOutOfRange => "No key transparency event exists at that position",
            };
            return self.failReply(conn, "KEYTRANS", code, reason);
        };
        const key_hash_hex = std.fmt.bytesToHex(snapshot.event.key_hash, .lower);
        const leaf_hex = std.fmt.bytesToHex(snapshot.event.leaf, .lower);
        var b: [default_reply_bytes]u8 = undefined;
        const body = std.fmt.bufPrint(
            &b,
            "EVENT position={d} size={d} account={s} kind={s} action={s} key_id={s} key_hash={s} time={d} leaf={s}",
            .{
                snapshot.position,
                snapshot.size,
                snapshot.event.account(),
                snapshot.event.kind.wireName(),
                snapshot.event.action.wireName(),
                snapshot.event.keyId(),
                &key_hash_hex,
                snapshot.event.timestamp_ms,
                &leaf_hex,
            },
        ) catch return;
        return self.keyTransReply(conn, body);
    }

    if (std.ascii.eqlIgnoreCase(sub, "DEVICE")) {
        if (p.len < 3) return self.failReply(conn, "KEYTRANS", "NEED_MORE_PARAMS", "Usage: KEYTRANS DEVICE <account> <device-id>");
        const snapshot = svc.keyTransparencyDevice(p[1], p[2]) catch |err| {
            const code: []const u8 = switch (err) {
                error.Disabled => "DISABLED",
                error.Unavailable => "TEMPORARILY_UNAVAILABLE",
                error.InvalidName => "BAD_ACCOUNT",
                error.InvalidKeyId => "BAD_DEVICE",
                error.NotFound => "NO_SUCH_DEVICE",
            };
            const reason: []const u8 = switch (err) {
                error.Disabled => "Key transparency log is not enabled",
                error.Unavailable => "Key transparency log is unavailable",
                error.InvalidName => "Account must be a canonical services name",
                error.InvalidKeyId => "Device id contains unsupported bytes",
                error.NotFound => "No key transparency event exists for that account and device",
            };
            return self.failReply(conn, "KEYTRANS", code, reason);
        };
        const key_hash_hex = std.fmt.bytesToHex(snapshot.event.key_hash, .lower);
        const leaf_hex = std.fmt.bytesToHex(snapshot.event.leaf, .lower);
        var b: [default_reply_bytes]u8 = undefined;
        const body = std.fmt.bufPrint(
            &b,
            "DEVICE account={s} id={s} observation={s} scope=node-local position={d} size={d} key_hash={s} time={d} leaf={s}",
            .{
                snapshot.event.account(),
                snapshot.event.keyId(),
                snapshot.observation.wireName(),
                snapshot.position,
                snapshot.size,
                &key_hash_hex,
                snapshot.event.timestamp_ms,
                &leaf_hex,
            },
        ) catch return;
        return self.keyTransReply(conn, body);
    }

    if (std.ascii.eqlIgnoreCase(sub, "CONSISTENCY")) {
        if (p.len < 2) return self.failReply(conn, "KEYTRANS", "NEED_MORE_PARAMS", "Usage: KEYTRANS CONSISTENCY <old-size>");
        const old_size = std.fmt.parseInt(usize, p[1], 10) catch
            return self.failReply(conn, "KEYTRANS", "BAD_SIZE", "Consistency size must be a decimal prefix length");
        const cmp = svc.keyTransparencyConsistency(old_size) catch |err| {
            const code: []const u8 = switch (err) {
                error.Disabled => "DISABLED",
                error.Unavailable => "TEMPORARILY_UNAVAILABLE",
                error.SizeAhead => "BAD_SIZE",
                error.UnknownCheckpoint => "UNKNOWN_CHECKPOINT",
                error.Corrupt => "CORRUPT",
                error.OutOfMemory => "INTERNAL_ERROR",
            };
            const reason: []const u8 = switch (err) {
                error.Disabled => "Observational key log is not enabled",
                error.Unavailable => "Observational key log is unavailable",
                error.SizeAhead => "Requested size is ahead of the current log",
                error.UnknownCheckpoint => "No durable checkpoint exists at that size",
                error.Corrupt => "Durable checkpoint is corrupt or does not match this log",
                error.OutOfMemory => "Could not compare checkpoint",
            };
            return self.failReply(conn, "KEYTRANS", code, reason);
        };
        const prefix: []const u8 = switch (cmp.prefix) {
            .match => "match",
            .mismatch => "mismatch",
        };
        const old_root_hex = std.fmt.bytesToHex(cmp.old_root, .lower);
        const root_hex = std.fmt.bytesToHex(cmp.root, .lower);
        var b: [360]u8 = undefined;
        const body = std.fmt.bufPrint(
            &b,
            "CONSISTENCY old_size={d} old_root={s} size={d} root={s} prefix={s} scheme=mmr-consistency-v1",
            .{ cmp.old_size, &old_root_hex, cmp.size, &root_hex, prefix },
        ) catch return;
        return self.keyTransReply(conn, body);
    }

    if (std.ascii.eqlIgnoreCase(sub, "CONSISTENCY-PROOF")) {
        if (p.len < 2) return self.failReply(conn, "KEYTRANS", "NEED_MORE_PARAMS", "Usage: KEYTRANS CONSISTENCY-PROOF <old-size>");
        const old_size = std.fmt.parseInt(usize, p[1], 10) catch
            return self.failReply(conn, "KEYTRANS", "BAD_SIZE", "Old size must be a decimal integer");
        var res = svc.keyTransparencyConsistencyProof(old_size) catch |err| {
            const code: []const u8 = switch (err) {
                error.Disabled => "DISABLED",
                error.Unavailable => "TEMPORARILY_UNAVAILABLE",
                error.SizeAhead => "BAD_SIZE",
                error.UnknownCheckpoint => "UNKNOWN_CHECKPOINT",
                error.Corrupt => "CORRUPT_CHECKPOINT",
                error.OutOfMemory => "TEMPORARILY_UNAVAILABLE",
            };
            const reason: []const u8 = switch (err) {
                error.Disabled => "Observational key log is not enabled",
                error.Unavailable => "Observational key log is unavailable",
                error.SizeAhead => "Requested size is ahead of the current log",
                error.UnknownCheckpoint => "No durable checkpoint exists at that size",
                error.Corrupt => "Durable checkpoint is corrupt or does not match this log",
                error.OutOfMemory => "Could not compute consistency proof",
            };
            return self.failReply(conn, "KEYTRANS", code, reason);
        };
        defer res.deinit();
        const old_root_hex = std.fmt.bytesToHex(res.old_root, .lower);
        const root_hex = std.fmt.bytesToHex(res.root, .lower);
        var hb: [256]u8 = undefined;
        const header = std.fmt.bufPrint(
            &hb,
            "CONSISTENCY-PROOF old_size={d} old_root={s} size={d} root={s} old_peaks={d} rhs={d} scheme=mmr-consistency-v1",
            .{ res.old_size, &old_root_hex, res.size, &root_hex, res.proof.old_peaks.len, res.proof.right_hashes.len },
        ) catch return;
        try self.keyTransReply(conn, header);

        for (res.proof.old_peaks, 0..) |peak, idx| {
            const phex = std.fmt.bytesToHex(peak, .lower);
            var lb: [160]u8 = undefined;
            const line = std.fmt.bufPrint(&lb, "CONSISTENCY-PEAK {d} {s}", .{ idx, &phex }) catch continue;
            try self.keyTransReply(conn, line);
        }

        for (res.proof.right_hashes, 0..) |rh, idx| {
            const rhex = std.fmt.bytesToHex(rh, .lower);
            var lb: [160]u8 = undefined;
            const line = std.fmt.bufPrint(&lb, "CONSISTENCY-RHS {d} {s}", .{ idx, &rhex }) catch continue;
            try self.keyTransReply(conn, line);
        }

        var eb: [96]u8 = undefined;
        const end = std.fmt.bufPrint(&eb, "CONSISTENCY-PROOF-END old_size={d} size={d}", .{ res.old_size, res.size }) catch return;
        return self.keyTransReply(conn, end);
    }

    if (std.ascii.eqlIgnoreCase(sub, "STORE")) {
        if (!conn.session.isOper()) {
            return self.failReply(conn, "KEYTRANS", "NOPRIVILEGES", "Operator privileges required to store signed peer heads");
        }
        if (p.len < 7) return self.failReply(conn, "KEYTRANS", "NEED_MORE_PARAMS", "Usage: KEYTRANS STORE <node> <entries> <root-hex> <sig-hex> <pubkey-hex> <action> [key-id]");
        const node_id = std.fmt.parseInt(u64, p[1], 10) catch
            return self.failReply(conn, "KEYTRANS", "BAD_NODE", "Node id must be a decimal integer");
        const entries = std.fmt.parseInt(u64, p[2], 10) catch
            return self.failReply(conn, "KEYTRANS", "BAD_SIZE", "Entry count must be a decimal integer");
        const key_id = if (p.len >= 8) p[7] else "";
        const head = key_transparency.parseSignedHead(node_id, entries, p[3], p[4], p[5], p[6], key_id) catch
            return self.failReply(conn, "KEYTRANS", "BAD_HEAD", "Signed head fields are not canonical");
        svc.storeKeyTransparencyHead(head) catch |err| {
            if (err == error.KeyMismatch or err == error.BadHead) {
                self.traceLog(.warn, .s2s, "KEYTRANS peer head equivocation or key substitution rejected");
            }
            const code: []const u8 = switch (err) {
                error.Disabled => "DISABLED",
                error.Unavailable => "TEMPORARILY_UNAVAILABLE",
                error.BadSignature => "BAD_SIGNATURE",
                error.KeyMismatch => "KEY_MISMATCH",
                error.BadHead => "BAD_HEAD",
                error.StaleHead => "STALE_HEAD",
                error.OutOfMemory => "INTERNAL_ERROR",
            };
            const reason: []const u8 = switch (err) {
                error.Disabled => "Key transparency log is not enabled",
                error.Unavailable => "Key transparency log is unavailable",
                error.BadSignature => "Signed head did not verify",
                error.KeyMismatch => "That node id is already pinned to a different key",
                error.BadHead => "Signed head fields are not canonical",
                error.StaleHead => "A newer signed head is already stored",
                error.OutOfMemory => "Could not store the signed head",
            };
            return self.failReply(conn, "KEYTRANS", code, reason);
        };
        var b: [160]u8 = undefined;
        const body = std.fmt.bufPrint(&b, "STORE node={d} entries={d} action={s}", .{
            head.node_id,
            head.entries,
            head.action.wireName(),
        }) catch return;
        return self.keyTransReply(conn, body);
    }

    if (std.ascii.eqlIgnoreCase(sub, "PEER")) {
        if (p.len < 2) return self.failReply(conn, "KEYTRANS", "NEED_MORE_PARAMS", "Usage: KEYTRANS PEER <node>");
        const node_id = std.fmt.parseInt(u64, p[1], 10) catch
            return self.failReply(conn, "KEYTRANS", "BAD_NODE", "Node id must be a decimal integer");
        const stored = svc.keyTransparencyPeerHead(node_id) catch |err| {
            const code: []const u8 = switch (err) {
                error.Disabled => "DISABLED",
                error.Unavailable => "TEMPORARILY_UNAVAILABLE",
            };
            const reason: []const u8 = switch (err) {
                error.Disabled => "Key transparency log is not enabled",
                error.Unavailable => "Key transparency log is unavailable",
            };
            if (conn.keytrans_require and err == error.Disabled) {
                return self.failReply(conn, "KEYTRANS", "MISSING_LOG", "Key transparency log is missing");
            }
            return self.failReply(conn, "KEYTRANS", code, reason);
        };
        if (stored) |head| {
            const root_hex = std.fmt.bytesToHex(head.root, .lower);
            const pk_hex = std.fmt.bytesToHex(head.public_key, .lower);
            const sig_hex = std.fmt.bytesToHex(head.signature, .lower);
            var b: [640]u8 = undefined;
            const body = std.fmt.bufPrint(
                &b,
                "PEER node={d} entries={d} root={s} action={s} key_id={s} pubkey={s} sig={s} scheme=signed-head",
                .{ head.node_id, head.entries, &root_hex, head.action.wireName(), head.keyId(), &pk_hex, &sig_hex },
            ) catch return;
            return self.keyTransReply(conn, body);
        }
        if (conn.keytrans_require) {
            return self.failReply(conn, "KEYTRANS", "MISSING_LOG", "No signed head is stored for that node");
        }
        var absent: [64]u8 = undefined;
        const body = std.fmt.bufPrint(&absent, "PEER node={d} present=no", .{node_id}) catch return;
        return self.keyTransReply(conn, body);
    }

    return self.failReply(conn, "KEYTRANS", "INVALID_SUBCOMMAND", "Usage: KEYTRANS [STATUS|ROOT|PROOF <position>|EVENT <position>|DEVICE <account> <device-id>|CONSISTENCY <old-size>|CONSISTENCY-PROOF <old-size>|STORE <node> <entries> <root-hex> <sig-hex> <pubkey-hex> <action> [key-id]|PEER <node>|REQUIRE <on|off>]");
}

// ── WEBAUTHN: passkey (FIDO2) registration + passwordless login ──────────
//
// Ceremony state lives in `conn.webauthn_pending` (per-connection, single-
// use, TTL-bounded). Durable credential records live in the account store
// (`services.webauthn*`, mirroring certfp). Signature/COSE/attested-data
// verification lives in `crypto/webauthn.zig`; this handler orchestrates the
// challenge issue, clientDataJSON binding (type/challenge/origin), and login.

/// Resolved `[webauthn]` config, or null when the feature is inert (missing
/// rp_id or origins). WEBAUTHN fails closed until both are set.
const WebauthnRp = struct {
    rp_id: []const u8,
    origins: []const []const u8,
    require_uv: bool,
    require_attestation: bool,
};
fn webauthnRp(self: anytype) ?WebauthnRp {
    const rp_id = self.config.webauthn_rp_id orelse return null;
    if (rp_id.len == 0 or self.config.webauthn_origins.len == 0) return null;
    return .{
        .rp_id = rp_id,
        .origins = self.config.webauthn_origins,
        .require_uv = self.config.webauthn_require_uv,
        .require_attestation = self.config.webauthn_require_attestation,
    };
}

/// Emit a WEBAUTHN service reply as a caller-targeted Event Spine line:
/// `:<server> EVENT <caller-nick> WEBAUTHN <body>`. `body` is a preformatted,
/// CRLF-free `<SUBTYPE> <args>` payload. This mirrors the MEDIA EVENT plane
/// (`sendMediaEventReply`) — the result is targeted to the requesting
/// connection, never published to subscribers. The Event Spine renderer
/// validates every message byte (rejecting CR/LF/control), so a hostile
/// label can never smuggle a forged line; a render failure drops the reply,
/// fail-closed, exactly like the old NOTICE control-byte guard did.
pub fn webauthnReply(self: anytype, conn: *ConnState, body: []const u8) !void {
    var msg_buf: [event_spine.max_event_line_len]u8 = undefined;
    const message = std.fmt.bufPrint(&msg_buf, "WEBAUTHN {s}", .{body}) catch return;
    var tag_buf: [128]u8 = undefined;
    const tags = if (conn.session.hasCap(.message_tags))
        event_spine.buildEventTags(&tag_buf, .service, .notice) catch ""
    else
        "";
    var line_buf: [event_spine.max_event_line_len]u8 = undefined;
    const line = event_spine.renderEventTagged(tags, self.serverName(), conn.session.displayName(), message, &line_buf) catch return;
    try appendToConn(conn, line);
}

pub fn handleWebauthn(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    if (!self.authenticationAvailable())
        return self.failReply(conn, "WEBAUTHN", "TEMPORARILY_UNAVAILABLE", "Account storage requires recovery");
    const svc = self.account_services orelse
        return self.failReply(conn, "WEBAUTHN", "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    const rp = webauthnRp(self) orelse
        return self.failReply(conn, "WEBAUTHN", "NOT_CONFIGURED", "Passkey login is not configured on this network");
    const p = parsed.paramSlice();
    if (p.len == 0)
        return self.failReply(conn, "WEBAUTHN", "NEED_MORE_PARAMS", "Usage: WEBAUTHN <REGISTER|REGISTER-FINISH|AUTH|AUTH-FINISH|LIST|REMOVE|RENAME|STATUS|LOCK>");
    const sub = p[0];

    if (std.ascii.eqlIgnoreCase(sub, "STATUS")) return webauthnStatus(self, conn, svc);
    if (std.ascii.eqlIgnoreCase(sub, "LIST")) return webauthnListCmd(self, conn, svc);
    if (!conn.is_tls)
        return self.failReply(conn, "WEBAUTHN", "INSECURE_TRANSPORT", "Passkey operations require TLS");
    if (std.ascii.eqlIgnoreCase(sub, "REGISTER")) return webauthnRegister(self, conn, svc, rp, p);
    if (std.ascii.eqlIgnoreCase(sub, "REGISTER-FINISH")) return webauthnRegisterFinish(self, conn, svc, rp, p);
    if (std.ascii.eqlIgnoreCase(sub, "AUTH")) return webauthnAuth(self, conn, svc, rp, p);
    if (std.ascii.eqlIgnoreCase(sub, "AUTH-FINISH")) return webauthnAuthFinish(self, conn, svc, rp, p);
    if (std.ascii.eqlIgnoreCase(sub, "REMOVE")) return webauthnRemove(self, conn, svc, p);
    if (std.ascii.eqlIgnoreCase(sub, "RENAME")) return webauthnRename(self, conn, svc, p);
    if (std.ascii.eqlIgnoreCase(sub, "LOCK")) return webauthnLock(self, conn, svc, p);
    return self.failReply(conn, "WEBAUTHN", "INVALID_SUBCOMMAND", "Usage: WEBAUTHN <REGISTER|REGISTER-FINISH|AUTH|AUTH-FINISH|LIST|REMOVE|RENAME|STATUS|LOCK>");
}

/// `WEBAUTHN LOCK [<current-password> [<2fa-code>]]` — refuse password, PLAIN,
/// and SCRAM until a recovery code replaces the password. Requires step-up auth
/// and a passkey that is already stored. The same cut arms the operator step-up
/// latch and revokes session tokens.
fn webauthnLock(self: anytype, conn: *ConnState, svc: *services_mod.Services, p: []const []const u8) !void {
    const account = conn.session.account() orelse
        return self.failReply(conn, "WEBAUTHN", "NOT_LOGGED_IN", "Log in before locking out password login");
    const pw_opt: ?[]const u8 = if (p.len >= 2) p[1] else null;
    const totp_opt: ?[]const u8 = if (p.len >= 3) p[2] else null;
    if (!try account_services_cmd.verifyCredentialEnrollStepUp(
        self,
        conn,
        svc,
        account,
        pw_opt,
        totp_opt,
        "WEBAUTHN",
        "Supply your current password (and TOTP code if enabled): WEBAUTHN LOCK <current-password> [<2fa-code>]",
    )) return;
    var scratch: [1024]u8 = undefined;
    svc.enablePasskeyOnly(account, &scratch) catch |err| switch (err) {
        error.Forbidden => return self.failReply(conn, "WEBAUTHN", "PASSKEY_REQUIRED", "Bind a passkey before locking out password login"),
        else => return self.failReply(conn, "WEBAUTHN", "TEMPORARILY_UNAVAILABLE", "Could not lock password login"),
    };
    try webauthnReply(self, conn, "LOCKED :password login disabled");
}

/// Fill `out` with a fresh CSPRNG challenge. Returns false (fail-closed) when
/// no randomness source is configured.
fn webauthnChallenge(self: anytype, out: *[webauthn_creds_mod.challenge_len]u8) bool {
    const io = self.config.crypto_io orelse return false;
    io.random(out);
    return true;
}

fn webauthnStatus(self: anytype, conn: *ConnState, svc: *services_mod.Services) !void {
    const account = conn.session.account() orelse
        return self.failReply(conn, "WEBAUTHN", "NOT_LOGGED_IN", "Log in to see your passkeys");
    var entries: [webauthn_creds_mod.max_creds_per_account]services_mod.Services.WebauthnListEntry = undefined;
    const listed = svc.webauthnList(account, entries[0..]) catch
        return self.failReply(conn, "WEBAUTHN", "INTERNAL_ERROR", "Could not read passkeys");
    var b: [128]u8 = undefined;
    const body = std.fmt.bufPrint(&b, "STATUS :{d} passkey(s) registered", .{listed.len}) catch return;
    try webauthnReply(self, conn, body);
}

/// `WEBAUTHN REGISTER [label [current-password [2fa-code]]]` — issue a
/// registration challenge to the caller's own logged-in account after step-up
/// authentication (current password + TOTP if enabled, or an already-strong
/// `.passkey`/`.external` session).
fn webauthnRegister(self: anytype, conn: *ConnState, svc: *services_mod.Services, rp: WebauthnRp, p: []const []const u8) !void {
    const account = conn.session.account() orelse
        return self.failReply(conn, "WEBAUTHN", "NOT_LOGGED_IN", "Log in before registering a passkey");
    const label = if (p.len >= 2) p[1] else "";
    if (label.len > webauthn_creds_mod.max_label_bytes)
        return self.failReply(conn, "WEBAUTHN", "LABEL_TOO_LONG", "Passkey label is too long");
    if (!webauthn_creds_mod.validLabel(label))
        return self.failReply(conn, "WEBAUTHN", "BAD_LABEL", "Passkey label contains control characters");
    const pw_opt: ?[]const u8 = if (p.len >= 3) p[2] else null;
    const totp_opt: ?[]const u8 = if (p.len >= 4) p[3] else null;
    if (!try account_services_cmd.verifyCredentialEnrollStepUp(
        self,
        conn,
        svc,
        account,
        pw_opt,
        totp_opt,
        "WEBAUTHN",
        "Supply your current password (and TOTP code if enabled): WEBAUTHN REGISTER <label> <current-password> [<2fa-code>]",
    )) return;
    var challenge: [webauthn_creds_mod.challenge_len]u8 = undefined;
    if (!webauthnChallenge(self, &challenge))
        return self.failReply(conn, "WEBAUTHN", "TEMPORARILY_UNAVAILABLE", "No randomness source configured");
    conn.webauthn_pending.arm(.register, challenge, label, self.nowMs());

    var cb: [base64url.encodedLen(webauthn_creds_mod.challenge_len)]u8 = undefined;
    const chal_b64 = base64url.encode(&cb, &challenge) catch return;
    var b: [512]u8 = undefined;
    const body = std.fmt.bufPrint(&b, "REGISTER-CHALLENGE {s} {s} :{s}", .{ chal_b64, rp.rp_id, account }) catch return;
    try webauthnReply(self, conn, body);
}

/// `WEBAUTHN REGISTER-FINISH <cred_id_b64> <client_data_json_b64> <authdata_b64> [attestation_object_b64]`
/// — verify the ceremony and store the credential.
///
/// When the optional 4th arg (`attestationObject`, CBOR {fmt, attStmt,
/// authData}) is present, the attestation statement is cryptographically
/// verified (packed self/basic, fido-u2f; `none` accepted as unattested
/// unless `[webauthn] require_attestation`). When absent, the legacy
/// trust-on-first-use path runs over the raw `authData` (3-arg form) — this
/// keeps existing clients byte-identical. `[webauthn] require_uv` (when set)
/// additionally requires the UV flag on either path.
fn webauthnRegisterFinish(self: anytype, conn: *ConnState, svc: *services_mod.Services, rp: WebauthnRp, p: []const []const u8) !void {
    const account = conn.session.account() orelse
        return self.failReply(conn, "WEBAUTHN", "NOT_LOGGED_IN", "Log in before registering a passkey");
    if (svc.accountAuthBlocked(account)) {
        conn.webauthn_pending.clear();
        return self.failReply(conn, "WEBAUTHN", "ACCOUNT_BLOCKED", "Account is suspended or forbidden");
    }
    if (svc.operStepUpRequired(account) and !account_services_cmd.sessionHasStrongPossessionFactor(self, conn, account)) {
        conn.webauthn_pending.clear();
        return self.failReply(conn, "WEBAUTHN", "STEPUP_REQUIRED", "Operator step-up requires an existing passkey or bound client certificate before enrolling new credentials");
    }
    if (p.len < 4)
        return self.failReply(conn, "WEBAUTHN", "NEED_MORE_PARAMS", "Usage: WEBAUTHN REGISTER-FINISH <cred_id> <client_data_json> <authdata> [attestation_object]");
    const cred_id_b64 = p[1];
    // Consume the single-use challenge FIRST (cleared regardless of outcome).
    const taken = conn.webauthn_pending.take(.register, self.nowMs()) orelse
        return self.failReply(conn, "WEBAUTHN", "NO_PENDING", "No pending registration challenge (expired or never issued)");
    const label = taken.aux();

    if (!webauthn_creds_mod.validCredIdB64(cred_id_b64))
        return self.failReply(conn, "WEBAUTHN", "BAD_CREDENTIAL_ID", "Malformed credential id");

    // Decode clientDataJSON.
    var cdj_buf: [webauthn_creds_mod.max_client_data_bytes]u8 = undefined;
    const client_data_json = base64url.decode(&cdj_buf, p[2]) catch
        return self.failReply(conn, "WEBAUTHN", "BAD_CLIENT_DATA", "clientDataJSON is not valid base64url");

    // Bind clientDataJSON: type == webauthn.create, challenge, origin.
    var json_scratch: [16384]u8 = undefined;
    const cd = webauthn_creds_mod.parseClientData(client_data_json, &json_scratch) catch
        return self.failReply(conn, "WEBAUTHN", "BAD_CLIENT_DATA", "clientDataJSON did not parse");
    if (!std.mem.eql(u8, cd.type_str, webauthn_creds_mod.type_create))
        return self.failReply(conn, "WEBAUTHN", "WRONG_TYPE", "clientDataJSON type is not webauthn.create");
    if (!webauthn_creds_mod.challengeMatchesB64(&taken.challenge, cd.challenge_b64))
        return self.failReply(conn, "WEBAUTHN", "CHALLENGE_MISMATCH", "clientDataJSON challenge does not match");
    if (!webauthn_creds_mod.originAllowed(cd.origin, rp.origins))
        return self.failReply(conn, "WEBAUTHN", "BAD_ORIGIN", "clientDataJSON origin is not allowed");

    // clientDataHash binds the attestation signature (attestation path).
    var client_data_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(client_data_json, &client_data_hash, .{});

    const has_attestation = p.len >= 5;
    if (rp.require_attestation and !has_attestation)
        return self.failReply(conn, "WEBAUTHN", "ATTESTATION_REQUIRED", "This network requires a passkey attestation object");

    // Decode buffers live at function scope: `att` borrows whichever buffer
    // the taken branch fills, and that borrow must survive through
    // webauthnBind in the common tail below.
    var ao_buf: [webauthn_attobj_max]u8 = undefined;
    var ad_buf: [webauthn_authdata_max]u8 = undefined;
    var att: webauthn.AttestedCredential = undefined;
    var reg_sign_count: u32 = undefined;

    if (has_attestation) {
        const att_obj = base64url.decode(&ao_buf, p[4]) catch
            return self.failReply(conn, "WEBAUTHN", "BAD_ATTESTATION", "attestationObject is not valid base64url");
        const verified = webauthn.verifyAttestation(att_obj, .{
            .rp_id = rp.rp_id,
            .client_data_hash = client_data_hash,
            .require_uv = rp.require_uv,
            .require_attestation = rp.require_attestation,
        }) catch |err|
            return self.failReply(conn, "WEBAUTHN", webauthnAttestationFailCode(err), "Attestation verification failed");
        att = verified.credential;
        reg_sign_count = verified.sign_count;
    } else {
        // Legacy trust-on-first-use: verify authData binding only. Behaviour
        // is byte-identical to the pre-attestation command unless require_uv
        // is set (the sole added check on this path).
        const auth_data = base64url.decode(&ad_buf, p[3]) catch
            return self.failReply(conn, "WEBAUTHN", "BAD_AUTHDATA", "authenticatorData is not valid base64url");
        const ad = webauthn.parseAuthData(auth_data) catch
            return self.failReply(conn, "WEBAUTHN", "BAD_AUTHDATA", "authenticatorData did not parse");
        var rp_hash: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(rp.rp_id, &rp_hash, .{});
        if (!std.mem.eql(u8, &ad.rp_id_hash, &rp_hash))
            return self.failReply(conn, "WEBAUTHN", "RP_MISMATCH", "authenticatorData rpIdHash does not match rp_id");
        // User Presence is mandatory at registration (WebAuthn §7.1), matching
        // the attestation path (webauthn.verifyAttestation checks UP always).
        if (!webauthn.userPresent(ad))
            return self.failReply(conn, "WEBAUTHN", "USER_PRESENCE_REQUIRED", "authenticatorData has no user-presence (UP) flag");
        if (rp.require_uv and !webauthn.userVerified(ad))
            return self.failReply(conn, "WEBAUTHN", "USER_VERIFICATION_REQUIRED", "This network requires user verification (UV)");
        if (!webauthn.hasAttestedCredentialData(auth_data))
            return self.failReply(conn, "WEBAUTHN", "NO_CREDENTIAL", "authenticatorData carries no attested credential");
        att = webauthn.parseAttestedCredentialData(auth_data) catch
            return self.failReply(conn, "WEBAUTHN", "BAD_CREDENTIAL", "Could not parse attested credential data");
        reg_sign_count = ad.sign_count;
    }

    // Cross-check the embedded credential id against the presented id.
    var cred_id_raw: [webauthn_creds_mod.max_cred_id_bytes]u8 = undefined;
    const cred_id = base64url.decode(&cred_id_raw, cred_id_b64) catch
        return self.failReply(conn, "WEBAUTHN", "BAD_CREDENTIAL_ID", "Malformed credential id");
    if (!std.mem.eql(u8, cred_id, att.credential_id))
        return self.failReply(conn, "WEBAUTHN", "CREDENTIAL_ID_MISMATCH", "credential id does not match authenticatorData");

    // Validate the COSE key is a supported public key we can verify later.
    _ = webauthn.parseCoseKey(att.cose_public_key) catch
        return self.failReply(conn, "WEBAUTHN", "UNSUPPORTED_KEY", "Unsupported credential public key (need ES256 or Ed25519)");

    // Store, keyed by credential id, bound to the account. The registration
    // signCount seeds the stored monotonic counter.
    svc.webauthnBind(account, cred_id_b64, att.cose_public_key, reg_sign_count, label, @divTrunc(platform.realtimeMillis(), 1000)) catch |err| {
        const code: []const u8 = switch (err) {
            error.AlreadyExists => "ALREADY_REGISTERED",
            error.InvalidValue => "BAD_CREDENTIAL",
            else => "STORE_FAILED",
        };
        return self.failReply(conn, "WEBAUTHN", code, "Could not store the passkey");
    };

    var b: [512]u8 = undefined;
    const body = std.fmt.bufPrint(&b, "REGISTERED {s} :{s}", .{ cred_id_b64, label }) catch return;
    try webauthnReply(self, conn, body);
}

/// Map a `webauthn.verifyAttestation` error to a stable FAIL code. The
/// `else` default covers the folded
/// signature/encoding failure sets (all render as a generic verify failure).
fn webauthnAttestationFailCode(err: webauthn.AttestationError) []const u8 {
    return switch (err) {
        error.RpIdHashMismatch => "RP_MISMATCH",
        error.UserPresenceRequired => "USER_PRESENCE_REQUIRED",
        error.UserVerificationRequired => "USER_VERIFICATION_REQUIRED",
        error.AttestationRequired => "ATTESTATION_REQUIRED",
        error.UnsupportedFormat => "UNSUPPORTED_ATTESTATION",
        error.AttestationAlgMismatch => "ATTESTATION_ALG_MISMATCH",
        error.UnsupportedAttestationKey => "UNSUPPORTED_ATTESTATION_KEY",
        error.InvalidCredentialData => "NO_CREDENTIAL",
        error.TooShort => "BAD_AUTHDATA",
        error.MalformedAttestation, error.MissingAttestationField => "BAD_ATTESTATION",
        error.Overflow, error.InvalidEncoding, error.UnexpectedType, error.MapKeyNotFound => "BAD_ATTESTATION",
        error.UnsupportedAlgorithm, error.MissingField, error.InvalidKeyType, error.InvalidCurve, error.InvalidKeyLength => "UNSUPPORTED_KEY",
        else => "ATTESTATION_VERIFY_FAILED",
    };
}

/// `WEBAUTHN AUTH <account>` — issue an authentication challenge + the
/// account's allowed credential ids (caller not yet identified).
fn webauthnAuth(self: anytype, conn: *ConnState, svc: *services_mod.Services, rp: WebauthnRp, p: []const []const u8) !void {
    if (p.len < 2)
        return self.failReply(conn, "WEBAUTHN", "NEED_MORE_PARAMS", "Usage: WEBAUTHN AUTH <account>");
    const account = p[1];
    if (account.len == 0 or account.len > account_register.MAX_ACCOUNT_BYTES)
        return self.failReply(conn, "WEBAUTHN", "BAD_ACCOUNT", "Invalid account name");

    // Gate challenge issuance behind the shared login lockout: once an
    // account/IP is throttled by failed AUTH-FINISH (or password) attempts,
    // refuse to mint further challenges or disclose credential ids — this
    // ties the passkey allow-list oracle to the same brute-force backpressure
    // as every other login surface. (AUTH itself records no failure, so a
    // legitimate user who abandons a ceremony is never penalised.)
    if (self.loginLockedFor(conn, account)) |retry_ms| return self.rejectLoginLocked(conn, retry_ms);

    var challenge: [webauthn_creds_mod.challenge_len]u8 = undefined;
    if (!webauthnChallenge(self, &challenge))
        return self.failReply(conn, "WEBAUTHN", "TEMPORARILY_UNAVAILABLE", "No randomness source configured");
    conn.webauthn_pending.arm(.auth, challenge, account, self.nowMs());

    var cb: [base64url.encodedLen(webauthn_creds_mod.challenge_len)]u8 = undefined;
    const chal_b64 = base64url.encode(&cb, &challenge) catch return;
    var b: [512]u8 = undefined;
    const body = std.fmt.bufPrint(&b, "AUTH-CHALLENGE {s} {s} :{s}", .{ chal_b64, rp.rp_id, account }) catch return;
    try webauthnReply(self, conn, body);

    // Advertise the account's allowed credential ids only when the caller is
    // already authenticated to that exact account, avoiding an unauthenticated
    // account-existence / credential-enumeration oracle.
    if (conn.session.account()) |caller| {
        if (std.ascii.eqlIgnoreCase(caller, account)) {
            var entries: [webauthn_creds_mod.max_creds_per_account]services_mod.Services.WebauthnListEntry = undefined;
            const listed = svc.webauthnList(account, entries[0..]) catch entries[0..0];
            for (listed) |*e| {
                var lb: [webauthn_creds_mod.max_cred_id_b64 + 32]u8 = undefined;
                const line = std.fmt.bufPrint(&lb, "ALLOW-CRED {s}", .{e.credId()}) catch continue;
                try webauthnReply(self, conn, line);
            }
        }
    }
}

/// `WEBAUTHN AUTH-FINISH <cred_id> <client_data_json_b64> <authdata_b64> <sig_b64>`
/// — verify the assertion and, on success, log the caller into the bound
/// account via the shared IDENTIFY login path (`finishLogin`).
fn webauthnAuthFinish(self: anytype, conn: *ConnState, svc: *services_mod.Services, rp: WebauthnRp, p: []const []const u8) !void {
    if (p.len < 5)
        return self.failReply(conn, "WEBAUTHN", "NEED_MORE_PARAMS", "Usage: WEBAUTHN AUTH-FINISH <cred_id> <client_data_json> <authdata> <signature>");
    const cred_id_b64 = p[1];
    // Consume the single-use challenge FIRST (cleared regardless of outcome).
    const taken = conn.webauthn_pending.take(.auth, self.nowMs()) orelse
        return self.failReply(conn, "WEBAUTHN", "NO_PENDING", "No pending authentication challenge (expired or never issued)");
    const target_account = taken.aux();

    // Brute-force guard: a failed passkey assertion counts against the same
    // login throttle as a password attempt.
    if (self.loginLockedFor(conn, target_account)) |retry_ms| return self.rejectLoginLocked(conn, retry_ms);

    if (!webauthn_creds_mod.validCredIdB64(cred_id_b64))
        return webauthnAuthFail(self, conn, target_account, "BAD_CREDENTIAL_ID", "Malformed credential id");

    // Decode the base64url wire args.
    var cdj_buf: [webauthn_creds_mod.max_client_data_bytes]u8 = undefined;
    const client_data_json = base64url.decode(&cdj_buf, p[2]) catch
        return webauthnAuthFail(self, conn, target_account, "BAD_CLIENT_DATA", "clientDataJSON is not valid base64url");
    var ad_buf: [webauthn_authdata_max]u8 = undefined;
    const auth_data = base64url.decode(&ad_buf, p[3]) catch
        return webauthnAuthFail(self, conn, target_account, "BAD_AUTHDATA", "authenticatorData is not valid base64url");
    var sig_buf: [256]u8 = undefined;
    const signature = base64url.decode(&sig_buf, p[4]) catch
        return webauthnAuthFail(self, conn, target_account, "BAD_SIGNATURE", "signature is not valid base64url");

    // Bind clientDataJSON: type == webauthn.get, challenge, origin.
    var json_scratch: [16384]u8 = undefined;
    const cd = webauthn_creds_mod.parseClientData(client_data_json, &json_scratch) catch
        return webauthnAuthFail(self, conn, target_account, "BAD_CLIENT_DATA", "clientDataJSON did not parse");
    if (!std.mem.eql(u8, cd.type_str, webauthn_creds_mod.type_get))
        return webauthnAuthFail(self, conn, target_account, "WRONG_TYPE", "clientDataJSON type is not webauthn.get");
    if (!webauthn_creds_mod.challengeMatchesB64(&taken.challenge, cd.challenge_b64))
        return webauthnAuthFail(self, conn, target_account, "CHALLENGE_MISMATCH", "clientDataJSON challenge does not match");
    if (!webauthn_creds_mod.originAllowed(cd.origin, rp.origins))
        return webauthnAuthFail(self, conn, target_account, "BAD_ORIGIN", "clientDataJSON origin is not allowed");

    // Look up the stored credential. It MUST be bound to the target account.
    var cred: services_mod.Services.WebauthnCredential = .{};
    svc.webauthnLookup(cred_id_b64, &cred) catch
        return webauthnAuthFail(self, conn, target_account, "UNKNOWN_CREDENTIAL", "No such passkey");
    if (!std.ascii.eqlIgnoreCase(cred.account(), target_account))
        return webauthnAuthFail(self, conn, target_account, "CREDENTIAL_ACCOUNT_MISMATCH", "Passkey is not bound to that account");
    if (svc.accountAuthBlocked(cred.account()))
        return webauthnAuthFail(self, conn, target_account, "ACCOUNT_BLOCKED", "Account is suspended or forbidden");

    const cose_key = webauthn.parseCoseKey(cred.coseKey()) catch
        return webauthnAuthFail(self, conn, target_account, "STORED_KEY_INVALID", "Stored credential key is unreadable");

    // Verify the assertion: signature + rpIdHash + UP flag + sign_count
    // monotonic regression (clone detection). verifyAssertion returns the
    // authenticator's counter on success.
    const new_count = webauthn.verifyAssertion(auth_data, client_data_json, signature, .{
        .rp_id = rp.rp_id,
        .credential_public_key = cose_key,
        .stored_sign_count = cred.sign_count,
        .require_uv = rp.require_uv,
    }) catch |err| {
        const code: []const u8 = switch (err) {
            error.CounterRegression => "SIGN_COUNT_REGRESSION",
            error.RpIdHashMismatch => "RP_MISMATCH",
            error.UserPresenceRequired => "USER_PRESENCE_REQUIRED",
            error.UserVerificationRequired => "USER_VERIFICATION_REQUIRED",
            else => "ASSERTION_FAILED",
        };
        return webauthnAuthFail(self, conn, target_account, code, "Passkey assertion rejected");
    };

    // Persist the advanced counter (best-effort; a store hiccup must not
    // fail an already-verified login, but a monotonic counter is important
    // for clone detection, so surface nothing and continue on error).
    if (new_count > cred.sign_count) svc.webauthnUpdateSignCount(cred_id_b64, new_count) catch {};

    // Success: clear the throttle and log the caller in via the shared path.
    // Log in as the CANONICAL stored owner (cred.account(), already lowercased
    // at bind time), not the client-echoed AUTH argument case-variant — the
    // eqlIgnoreCase gate above already proved they name the same account, and
    // downstream account keying (metadata/silence restore) is case-sensitive.
    // A verified passkey retires the post-recovery operator latch before
    // elevation. A store failure does not log the session in.
    self.loginRecordSuccess(conn, target_account);
    var step_scratch: [1024]u8 = undefined;
    svc.notePasskeyAuthentication(cred.account(), &step_scratch) catch
        return self.failReply(conn, "WEBAUTHN", "TEMPORARILY_UNAVAILABLE", "Account storage requires recovery");
    self.finishLoginWithFactor(conn, cred.account(), .passkey) catch |err| switch (err) {
        error.AccountBlocked => return webauthnAuthFail(self, conn, target_account, "ACCOUNT_BLOCKED", "Account is suspended or forbidden"),
        error.StorePoisoned => return self.failReply(conn, "WEBAUTHN", "TEMPORARILY_UNAVAILABLE", "Account storage requires recovery"),
        error.GuestPresenceUnavailable => return self.failReply(conn, "WEBAUTHN", "TEMPORARILY_UNAVAILABLE", "Could not retire the previous guest route"),
        else => return err,
    };
    self.recordAccountLogin(conn, cred.account(), .passkey, cred_id_b64);
    var b: [default_reply_bytes]u8 = undefined;
    const line = std.fmt.bufPrint(&b, ":{s} NOTICE {s} :You are now identified as {s}\r\n", .{ self.serverName(), conn.session.displayName(), conn.session.account() orelse target_account }) catch return;
    try emitReplyLine(conn, line);
}

/// Record a failed passkey assertion against the brute-force throttle and
/// send a FAIL reply. Shared by every AUTH-FINISH rejection path so a probe
/// can't distinguish "wrong account" from "bad signature" by throttle state.
fn webauthnAuthFail(self: anytype, conn: *ConnState, account: []const u8, code: []const u8, reason: []const u8) !void {
    self.loginRecordFailure(conn, account);
    return self.failReply(conn, "WEBAUTHN", code, reason);
}

fn webauthnListCmd(self: anytype, conn: *ConnState, svc: *services_mod.Services) !void {
    const account = conn.session.account() orelse
        return self.failReply(conn, "WEBAUTHN", "NOT_LOGGED_IN", "Log in to list your passkeys");
    var entries: [webauthn_creds_mod.max_creds_per_account]services_mod.Services.WebauthnListEntry = undefined;
    const listed = svc.webauthnList(account, entries[0..]) catch
        return self.failReply(conn, "WEBAUTHN", "INTERNAL_ERROR", "Could not list passkeys");
    for (listed) |*e| {
        var b: [webauthn_creds_mod.max_cred_id_b64 + 128]u8 = undefined;
        // `CRED <credId> <sign_count> <created_unix> :<label>` — the 3rd
        // numeric column is backward-compatible (older clients parse it as
        // an optional field).
        const body = std.fmt.bufPrint(&b, "CRED {s} {d} {d} :{s}", .{ e.credId(), e.sign_count, e.created_unix, e.label() }) catch continue;
        try webauthnReply(self, conn, body);
    }
    var eb: [64]u8 = undefined;
    const end = std.fmt.bufPrint(&eb, "LIST :end ({d})", .{listed.len}) catch return;
    try webauthnReply(self, conn, end);
}

fn webauthnRemove(self: anytype, conn: *ConnState, svc: *services_mod.Services, p: []const []const u8) !void {
    const account = conn.session.account() orelse
        return self.failReply(conn, "WEBAUTHN", "NOT_LOGGED_IN", "Log in before removing a passkey");
    if (p.len < 2)
        return self.failReply(conn, "WEBAUTHN", "NEED_MORE_PARAMS", "Usage: WEBAUTHN REMOVE <cred_id|label> [<current-password> [<2fa-code>]]");
    const pw_opt: ?[]const u8 = if (p.len >= 3) p[2] else null;
    const totp_opt: ?[]const u8 = if (p.len >= 4) p[3] else null;
    if (!try account_services_cmd.verifyCredentialEnrollStepUp(
        self,
        conn,
        svc,
        account,
        pw_opt,
        totp_opt,
        "WEBAUTHN",
        "Supply your current password (and TOTP code if enabled): WEBAUTHN REMOVE <cred_id|label> <current-password> [<2fa-code>]",
    )) return;
    const target = p[1];
    svc.webauthnDelete(account, target) catch |err| {
        const code: []const u8 = switch (err) {
            error.Forbidden => "NOT_OWNED",
            error.NotFound => "NOT_FOUND",
            else => "REMOVE_FAILED",
        };
        return self.failReply(conn, "WEBAUTHN", code, "No matching passkey bound to your account");
    };
    var b: [256]u8 = undefined;
    const body = std.fmt.bufPrint(&b, "REMOVED :{s}", .{target}) catch return;
    try webauthnReply(self, conn, body);
}

/// `WEBAUTHN RENAME <cred_id> :<label>` — update the stored label of a
/// passkey the caller owns, keyed by credential id. Replies
/// `WEBAUTHN RENAMED <cred_id> :<label>` through the Event Spine.
fn webauthnRename(self: anytype, conn: *ConnState, svc: *services_mod.Services, p: []const []const u8) !void {
    const account = conn.session.account() orelse
        return self.failReply(conn, "WEBAUTHN", "NOT_LOGGED_IN", "Log in before renaming a passkey");
    if (p.len < 3)
        return self.failReply(conn, "WEBAUTHN", "NEED_MORE_PARAMS", "Usage: WEBAUTHN RENAME <cred_id> :<label>");
    const cred_id = p[1];
    const label = p[2];
    if (label.len > webauthn_creds_mod.max_label_bytes)
        return self.failReply(conn, "WEBAUTHN", "LABEL_TOO_LONG", "Passkey label is too long");
    if (!webauthn_creds_mod.validLabel(label))
        return self.failReply(conn, "WEBAUTHN", "BAD_LABEL", "Passkey label contains control characters");
    svc.webauthnRename(account, cred_id, label) catch |err| {
        const code: []const u8 = switch (err) {
            error.Forbidden => "NOT_OWNED",
            error.NotFound => "NOT_FOUND",
            error.InvalidValue => "BAD_CREDENTIAL_ID",
            else => "RENAME_FAILED",
        };
        return self.failReply(conn, "WEBAUTHN", code, "No matching passkey bound to your account");
    };
    var b: [256]u8 = undefined;
    const body = std.fmt.bufPrint(&b, "RENAMED {s} :{s}", .{ cred_id, label }) catch return;
    try webauthnReply(self, conn, body);
}

/// `ACCOUNTSET <account> <password> <field> <value>` — update an account
/// setting (field = `email` or `flags`). Backed by services.setAccount.
pub fn handleAccountSet(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const svc = self.account_services orelse return self.failReply(conn, "ACCOUNTSET", "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    if (!conn.is_tls)
        return self.failReply(conn, "ACCOUNTSET", "INSECURE_TRANSPORT", "Updating account settings requires TLS");
    if (parsed.param_count < 4) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"ACCOUNTSET"}, "Usage: ACCOUNTSET <account> <password> <email|flags|secure|enforce> <value> [<2fa-code>]");
        return;
    }
    const p = parsed.paramSlice();
    const account = p[0];
    if (self.loginLockedFor(conn, account)) |retry_ms| return self.rejectLoginLocked(conn, retry_ms);
    const field: services_mod.AccountSetField = blk: {
        if (std.ascii.eqlIgnoreCase(p[2], "email")) break :blk .{ .email = p[3] };
        if (std.ascii.eqlIgnoreCase(p[2], "flags")) {
            const flags = std.fmt.parseInt(u32, p[3], 10) catch {
                try self.failReply(conn, "ACCOUNTSET", "INVALID_VALUE", "flags must be a number");
                return;
            };
            break :blk .{ .flags = flags };
        }
        // SECURE: recognize this account only via identify. ENFORCE: protect
        // the registered nick from unauthenticated holders (on by default).
        if (std.ascii.eqlIgnoreCase(p[2], "secure")) {
            const on = parseOnOff(p[3]) orelse {
                try self.failReply(conn, "ACCOUNTSET", "INVALID_VALUE", "secure must be on or off");
                return;
            };
            break :blk .{ .secure = on };
        }
        if (std.ascii.eqlIgnoreCase(p[2], "enforce")) {
            const on = parseOnOff(p[3]) orelse {
                try self.failReply(conn, "ACCOUNTSET", "INVALID_VALUE", "enforce must be on or off");
                return;
            };
            break :blk .{ .enforce = on };
        }
        try self.failReply(conn, "ACCOUNTSET", "INVALID_FIELD", "Unknown field (use email, flags, secure, or enforce)");
        return;
    };
    _ = svc.identifyAccount(account, p[1]) catch {
        self.loginRecordFailure(conn, account);
        try queueNumeric(conn, .ERR_PASSWDMISMATCH, &.{}, "Invalid account, password, or authentication code");
        return;
    };
    if (self.totpRequired(account)) {
        const now_s = server_mod.LinuxServer.totpUnixSecondsChecked() orelse
            return self.failReply(conn, "ACCOUNTSET", "TEMPORARILY_UNAVAILABLE", "System clock unavailable");
        _ = self.totpActiveForAccount(account);
        const code = if (p.len >= 5) p[4] else "";
        const ok = code.len != 0 and (self.totp.verify(account, code, now_s) catch .bad_code) == .ok;
        if (!ok) {
            self.loginRecordFailure(conn, account);
            try queueNumeric(conn, .ERR_PASSWDMISMATCH, &.{}, "Invalid account, password, or authentication code");
            return;
        }
    }
    var scratch: [512]u8 = undefined;
    _ = svc.setAccount(account, p[1], field, &scratch) catch |err| {
        if (err == error.Forbidden) {
            try self.failReply(conn, "ACCOUNTSET", "PRIVILEGED_FLAGS", "Lifecycle flags require service_admin");
            return;
        }
        self.loginRecordFailure(conn, account);
        try queueNumeric(conn, .ERR_PASSWDMISMATCH, &.{}, "Invalid account, password, or authentication code");
        return;
    };
    self.loginRecordSuccess(conn, account);
    var buf: [default_reply_bytes]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, ":{s} NOTICE {s} :Account {s} updated ({s})\r\n", .{ self.serverName(), conn.session.displayName(), account, p[2] }) catch return;
    try emitReplyLine(conn, line);
}

/// `GHOST <nick> <password>` — disconnect a stale session occupying a nick
/// that belongs to the caller's account (password-verified). The victim is
/// torn down via the standard drain-close path.
pub fn handleGhost(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const svc = self.account_services orelse return self.failReply(conn, "GHOST", "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    if (parsed.param_count < 2) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"GHOST"}, "Usage: GHOST <nick> <password>");
        return;
    }
    const target = parsed.paramSlice()[0];
    const account = conn.session.account() orelse {
        try self.failReply(conn, "GHOST", "ACCOUNT_REQUIRED", "Log in before ghosting a nick");
        return;
    };
    if (self.loginLockedFor(conn, account)) |retry_ms| return self.rejectLoginLocked(conn, retry_ms);
    _ = svc.ghostAccount(account, parsed.paramSlice()[1], target) catch {
        self.loginRecordFailure(conn, account);
        try queueNumeric(conn, .ERR_PASSWDMISMATCH, &.{}, "Invalid account or password");
        return;
    };
    self.loginRecordSuccess(conn, account);
    const victim_wid = self.world.findNick(target) orelse {
        try self.failReply(conn, "GHOST", "NICK_NOT_OWNED", "Nick is not logged in to your account");
        return;
    };
    const victim_id = clientIdFromWorld(victim_wid);
    const victim = self.connFor(victim_id) orelse {
        try self.failReply(conn, "GHOST", "NICK_NOT_OWNED", "Nick is not logged in to your account");
        return;
    };
    if (victim == conn) {
        try self.failReply(conn, "GHOST", "NICK_NOT_OWNED", "Cannot ghost your own session");
        return;
    }
    const victim_account = victim.session.account() orelse {
        try self.failReply(conn, "GHOST", "NICK_NOT_OWNED", "Nick is not logged in to your account");
        return;
    };
    if (!std.ascii.eqlIgnoreCase(victim_account, account)) {
        try self.failReply(conn, "GHOST", "NICK_NOT_OWNED", "Nick is not logged in to your account");
        return;
    }
    var buf: [default_reply_bytes]u8 = undefined;
    const ln = std.fmt.bufPrint(&buf, ":{s} ERROR :Ghosted by {s}\r\n", .{ self.serverName(), conn.session.displayName() }) catch return;
    try self.enqueueDeliveryThenClose(victim_id, ln, "Ghosted");
    const line = std.fmt.bufPrint(&buf, ":{s} NOTICE {s} :Ghost session for {s} removed\r\n", .{ self.serverName(), conn.session.displayName(), target }) catch return;
    try emitReplyLine(conn, line);
}

/// Shared RECOVER/RELEASE gate: whether `nick` maps to a registered account,
/// and whether the requester is identified to (owns) that account. Both feed
/// `svc_recover.decide`; kept in one place so the two commands never drift.
fn recoverOwnership(svc: *services_mod.Services, conn: *ConnState, nick: []const u8) struct { registered: bool, owns: bool } {
    const registered = blk: {
        _ = svc.accountInfo(nick) catch break :blk false;
        break :blk true;
    };
    const owns = if (conn.session.account()) |a| svc_recover.namesEqual(a, nick) else false;
    return .{ .registered = registered, .owns = owns };
}

/// `RECOVER <nick>` — the account owner forces an unauthenticated holder off
/// their registered nick immediately (instead of waiting out the protection
/// grace), then briefly holds the nick (nick-delay) so the owner can reclaim
/// it. The requester MUST be identified to the account that owns the nick.
/// Real server command; decision logic is the pure `svc_recover`.
pub fn handleRecover(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const svc = self.account_services orelse return self.failReply(conn, "RECOVER", "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    if (parsed.param_count < 1) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"RECOVER"}, "Usage: RECOVER <nick>");
        return;
    }
    const nick = parsed.paramSlice()[0];
    const gate = recoverOwnership(svc, conn, nick);

    // Holder state: is some OTHER live connection sitting on the nick, and is
    // it the owner's own authed session (which must never be ejected)?
    var holder_present = false;
    var holder_authed = false;
    var holder_wid: ?world_model.ClientId = null;
    if (self.world.findNick(nick)) |wid| {
        const id = clientIdFromWorld(wid);
        if (self.connFor(id)) |hc| {
            if (hc != conn) {
                holder_present = true;
                holder_wid = wid;
                if (hc.session.account()) |ha| holder_authed = svc_recover.namesEqual(ha, nick);
            }
        }
    }

    switch (svc_recover.decide(.{
        .command = .recover,
        .nick_is_registered = gate.registered,
        .requester_owns_account = gate.owns,
        .holder_present = holder_present,
        .holder_authenticated_to_owner = holder_authed,
        .reservation_held = false,
    })) {
        .no_such_account => try self.failReply(conn, "RECOVER", "NICK_NOT_REGISTERED", "That nick is not registered"),
        .not_owner => try self.failReply(conn, "RECOVER", "ACCESS_DENIED", "You must be identified to that account to recover its nick"),
        .nothing_to_recover => try self.noticeTo(conn, "RECOVER: nobody else is holding that nick"),
        .recover_holder => {
            const wid = holder_wid.?;
            const id = clientIdFromWorld(wid);
            if (self.connFor(id)) |hc| {
                var gbuf: [32]u8 = undefined;
                const seed: u64 = @as(u64, @bitCast(id)) & 0xFFFFFF;
                if (nick_enforcement.guestNick(&gbuf, seed)) |guest| {
                    self.forceRenameTo(id, hc, guest);
                    if (id.shard == self.rx().shard_id) self.armSendIfNeeded(hc) catch {};
                } else |_| {}
            }
            // Briefly hold the freed nick for the owner to reclaim.
            if (self.config.nick_delay_ms != 0) {
                const expires = self.nowMs() + @as(i64, @intCast(self.config.nick_delay_ms));
                self.nick_delay.hold(nick, expires, conn.session.account()) catch {};
            }
            var b: [default_reply_bytes]u8 = undefined;
            const note = std.fmt.bufPrint(&b, "RECOVER: forced the holder off {s}; reclaim it now", .{nick}) catch return;
            try self.noticeTo(conn, note);
        },
        .release_reservation => {},
    }
}

/// `RELEASE <nick>` — the account owner drops a server-held nick reservation
/// (nick-delay) on their own registered nick ahead of its window, making the
/// nick immediately available again. Requires identification to the account.
pub fn handleRelease(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const svc = self.account_services orelse return self.failReply(conn, "RELEASE", "TEMPORARILY_UNAVAILABLE", "Accounts are unavailable");
    if (parsed.param_count < 1) {
        try queueNumeric(conn, .ERR_NEEDMOREPARAMS, &.{"RELEASE"}, "Usage: RELEASE <nick>");
        return;
    }
    const nick = parsed.paramSlice()[0];
    const gate = recoverOwnership(svc, conn, nick);
    const reservation_held = self.config.nick_delay_ms != 0 and self.nick_delay.check(nick, self.nowMs()) != null;

    switch (svc_recover.decide(.{
        .command = .release,
        .nick_is_registered = gate.registered,
        .requester_owns_account = gate.owns,
        .holder_present = false,
        .holder_authenticated_to_owner = false,
        .reservation_held = reservation_held,
    })) {
        .no_such_account => try self.failReply(conn, "RELEASE", "NICK_NOT_REGISTERED", "That nick is not registered"),
        .not_owner => try self.failReply(conn, "RELEASE", "ACCESS_DENIED", "You must be identified to that account to release its nick"),
        .nothing_to_recover => try self.noticeTo(conn, "RELEASE: there is no server hold on that nick"),
        .release_reservation => {
            self.nick_delay.release(nick);
            var b: [default_reply_bytes]u8 = undefined;
            const note = std.fmt.bufPrint(&b, "RELEASE: dropped the server hold on {s}", .{nick}) catch return;
            try self.noticeTo(conn, note);
        },
        .recover_holder => {},
    }
}

/// Emit a `NOTICE` from the server to this connection (services replies use
/// real server NOTICEs — Onyx Server has NO pseudo-clients).
pub fn channelNotice(conn: *ConnState, comptime fmt: []const u8, args: anytype) !void {
    // Assemble the header and the (reflected-args) body into ONE contiguous
    // line so the whole thing routes through the emitReplyLine guard —
    // otherwise a control byte in `args` would smuggle a forged line
    // (CWE-93). The header carries only the server name + the caller's own
    // (validated) nick; the guard covers the body's reflected fields.
    var buf: [default_reply_bytes]u8 = undefined;
    const head = std.fmt.bufPrint(&buf, ":{s} NOTICE {s} :", .{ protocol_inventory.currentServerName(), conn.session.displayName() }) catch return;
    const body = std.fmt.bufPrint(buf[head.len..], fmt ++ "\r\n", args) catch return;
    try emitReplyLine(conn, buf[0 .. head.len + body.len]);
}

/// `CHANNEL <subcommand> …` (alias `CS`) — channel registration services as a
/// real server command (no pseudo-client). REGISTER/DROP/INFO are backed by
/// `services.zig`; REGISTER/DROP additionally reflect into the live `+r`
/// REGISTERED flag via the installed state hook. Founder/actor identity is the
/// caller's logged-in account.
pub fn handleChannel(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const svc = self.account_services orelse return self.failReply(conn, "CHANNEL", "TEMPORARILY_UNAVAILABLE", "Channel services are unavailable");
    if (parsed.param_count < 1) {
        try self.failReply(conn, "CHANNEL", "NEED_MORE_PARAMS", "Usage: CHANNEL <REGISTER|DROP|INFO|ACCESS|AKICK|SET|TRANSFER> <#channel> …");
        return;
    }
    const account = conn.session.account() orelse {
        try self.failReply(conn, "CHANNEL", "ACCOUNT_REQUIRED", "You must be logged in to use channel services");
        return;
    };
    // The CHANNEL parser expects argv[0] to be the command verb; paramSlice()
    // holds only the trailing params, so prepend the command token.
    var argv: [16][]const u8 = undefined;
    argv[0] = parsed.command;
    const params = parsed.paramSlice();
    const take = @min(params.len, argv.len - 1);
    for (params[0..take], 0..) |p, i| argv[1 + i] = p;
    const req = chanserv_cmd.parse(argv[0 .. 1 + take]) catch {
        try self.failReply(conn, "CHANNEL", "INVALID_PARAMS", "Bad CHANNEL syntax");
        return;
    };
    var scratch: [2048]u8 = undefined;
    switch (req) {
        .register => |r| {
            const caller_id = server_mod.idFromToken(conn.token);
            const active_override = server_mod.LinuxServer.overrideActive(conn);
            if (!conn.session.isOper()) {
                if (self.chan_resv.match(r.channel, self.nowMs()) != null) {
                    try self.failReply(conn, "CHANNEL", "CHANNEL_RESERVED", "Channel name is reserved");
                    return;
                }
                if (self.saccess.matchChannel(r.channel) != null) {
                    try self.failReply(conn, "CHANNEL", "CHANNEL_FORBIDDEN", "Channel name is blocked by SACCESS");
                    return;
                }
            }
            if (self.world.channelExists(r.channel)) {
                if (self.channelConcealedOrMissing(caller_id, r.channel, active_override)) {
                    try queueNumeric(conn, .ERR_NOSUCHCHANNEL, &.{r.channel}, "No such channel");
                    return;
                }
                const mm = self.world.memberModes(r.channel, server_mod.worldIdFromClient(caller_id));
                const is_op = if (mm) |m| m.isOperator() else false;
                if (!is_op and !active_override) {
                    try self.failReply(conn, "CHANNEL", "ACCESS_DENIED", "You must be a channel operator to register an active channel");
                    return;
                }
            }
            _ = svc.registerChannel(r.channel, account, &scratch) catch |err| {
                try self.failReply(conn, "CHANNEL", channelFailCode(err), "Channel registration failed");
                return;
            };
            try channelNotice(conn, "Channel {s} registered to {s}", .{ r.channel, account });
        },
        .drop => |r| {
            _ = svc.dropChannel(r.channel, account) catch |err| {
                try self.failReply(conn, "CHANNEL", channelFailCode(err), "Channel drop failed");
                return;
            };
            try channelNotice(conn, "Channel {s} dropped", .{r.channel});
        },
        .info => |r| {
            const caller_id = server_mod.idFromToken(conn.token);
            const active_override = server_mod.LinuxServer.overrideActive(conn);
            const result = svc.channelInfo(r.channel) catch |err| {
                try self.failReply(conn, "CHANNEL", channelFailCode(err), "No such registered channel");
                return;
            };
            const ci = result.channel_info;
            const private = (ci.flags & services_mod.channel_flag_private) != 0;
            const live_concealed = self.world.channelExists(r.channel) and
                self.channelConcealedOrMissing(caller_id, r.channel, active_override);
            const has_access = conn.session.isOper() or
                self.world.isMember(r.channel, server_mod.worldIdFromClient(caller_id)) or
                (svc.channelAccessLevelFor(r.channel, account) catch null) != null;
            if ((private or live_concealed) and !has_access) {
                try self.failReply(conn, "CHANNEL", channelFailCode(error.NotFound), "No such registered channel");
                return;
            }
            const mlock = ci.mlock.asSlice();
            const topiclock = (ci.flags & services_mod.channel_flag_topiclock) != 0;
            const guard = (ci.flags & services_mod.channel_flag_guard) != 0;
            try channelNotice(conn, "channel={s} founder={s} flags={d} mlock={s} topiclock={} guard={} private={}", .{ ci.name.asSlice(), ci.founder.asSlice(), ci.flags, mlock, topiclock, guard, private });
            var meta_buf: [512]u8 = undefined;
            if (svc.chanDescGet(r.channel, &meta_buf)) |desc| {
                try channelNotice(conn, "  desc: {s}", .{desc});
            }
            if (svc.chanUrlGet(r.channel, &meta_buf)) |url| {
                try channelNotice(conn, "  url: {s}", .{url});
            }
        },
        .set => |r| {
            // Only the registered founder may SET channel properties.
            const info = svc.channelInfo(r.channel) catch |err| {
                try self.failReply(conn, "CHANNEL", channelFailCode(err), "No such registered channel");
                return;
            };
            if (!std.ascii.eqlIgnoreCase(info.channel_info.founder.asSlice(), account)) {
                try self.failReply(conn, "CHANNEL", "ACCESS_DENIED", "Only the founder may SET channel properties");
                return;
            }
            if (r.field == .mlock) {
                _ = mode_lock_mod.LockSpec.parse(r.value) catch {
                    try self.failReply(conn, "CHANNEL", "INVALID_PARAMS", "Bad MLOCK spec (e.g. +nt-k)");
                    return;
                };
                _ = svc.setChannel(r.channel, account, .{ .mlock = r.value }, &scratch) catch |err| {
                    try self.failReply(conn, "CHANNEL", channelFailCode(err), "Could not persist MLOCK");
                    return;
                };
                self.setMlock(r.channel, r.value) catch {
                    try self.failReply(conn, "CHANNEL", "TEMPORARILY_UNAVAILABLE", "Could not store MLOCK");
                    return;
                };
                try channelNotice(conn, "Channel {s} MLOCK set to {s}", .{ r.channel, r.value });
            } else if (r.field == .keeptopic) {
                const on = std.ascii.eqlIgnoreCase(r.value, "on") or std.ascii.eqlIgnoreCase(r.value, "true") or std.ascii.eqlIgnoreCase(r.value, "yes") or std.mem.eql(u8, r.value, "1");
                svc.chanKeepTopicEnable(r.channel, on) catch {
                    try self.failReply(conn, "CHANNEL", "TEMPORARILY_UNAVAILABLE", "Could not store KEEPTOPIC");
                    return;
                };
                // On enable, snapshot the current live topic — with its setter
                // and set-time — so recreation restores all three, not a fake
                // serverName()/now.
                if (on) {
                    if (self.world.topicInfo(r.channel)) |cur| {
                        if (cur.text.len != 0) svc.chanKeepTopicSave(r.channel, cur.text, cur.setter, cur.set_at) catch {};
                    }
                }
                try channelNotice(conn, "Channel {s} KEEPTOPIC {s}", .{ r.channel, if (on) "on" else "off" });
            } else if (r.field == .topiclock or r.field == .guard or r.field == .private) {
                // Boolean settings persisted as channel-record flags. GUARD and
                // PRIVATE also take immediate live effect (see below).
                const on = setFieldBoolOn(r.value);
                const flag: u32 = switch (r.field) {
                    .topiclock => services_mod.channel_flag_topiclock,
                    .guard => services_mod.channel_flag_guard,
                    .private => services_mod.channel_flag_private,
                    else => unreachable,
                };
                svc.setChannelFlag(r.channel, account, flag, on, &scratch) catch |err| {
                    try self.failReply(conn, "CHANNEL", channelFailCode(err), "Could not store channel setting");
                    return;
                };
                // PRIVATE flips the live channel's secret flag so it drops out of
                // public LIST/NAMES enumeration immediately, not just on recreate.
                if (r.field == .private and self.world.channelExists(r.channel)) {
                    _ = self.world.setChannelFlag(r.channel, .secret, on) catch {};
                }
                try channelNotice(conn, "Channel {s} {s} {s}", .{ r.channel, @tagName(r.field), if (on) "on" else "off" });
            } else if (r.field == .desc) {
                svc.chanDescSet(r.channel, r.value) catch |err| {
                    try self.failReply(conn, "CHANNEL", channelFailCode(err), "Could not store DESC");
                    return;
                };
                if (r.value.len == 0) {
                    try channelNotice(conn, "Channel {s} DESC cleared", .{r.channel});
                } else {
                    try channelNotice(conn, "Channel {s} DESC set", .{r.channel});
                }
            } else if (r.field == .url) {
                svc.chanUrlSet(r.channel, r.value) catch |err| {
                    try self.failReply(conn, "CHANNEL", channelFailCode(err), "Could not store URL");
                    return;
                };
                if (r.value.len == 0) {
                    try channelNotice(conn, "Channel {s} URL cleared", .{r.channel});
                } else {
                    try channelNotice(conn, "Channel {s} URL set to {s}", .{ r.channel, r.value });
                }
            } else {
                try channelNotice(conn, "CHANNEL SET {s} is not available yet", .{@tagName(r.field)});
            }
        },
        .access => |r| {
            if (r.action == .list and r.account == null) {
                var entries_buf: [64]services_mod.AccessInfo = undefined;
                const entries = svc.channelAccessList(r.channel, account, &entries_buf) catch |err| {
                    try self.failReply(conn, "CHANNEL", channelFailCode(err), "Channel access list failed");
                    return;
                };
                for (entries) |access| {
                    try channelNotice(conn, "ACCESS {s} {s} {s}", .{ access.channel.asSlice(), access.account.asSlice(), channelAccessLevelName(access.level) });
                }
                try channelNotice(conn, "End of ACCESS list for {s}", .{r.channel});
                return;
            }

            const target = r.account orelse {
                try self.failReply(conn, "CHANNEL", "NEED_MORE_PARAMS", "Usage: CHANNEL ACCESS <#channel> <ADD|DEL|LIST> <account> <FOUNDER|OP|VOICE>");
                return;
            };
            const level = channelAccessLevel(r.level orelse .voice) orelse {
                try self.failReply(conn, "CHANNEL", "INVALID_PARAMS", "ACCESS level AKICK belongs under CHANNEL AKICK");
                return;
            };
            const action: services_mod.AccessAction = switch (r.action) {
                .add => .grant,
                .del => .revoke,
                .list => .query,
            };
            const result = svc.channelAccess(r.channel, account, target, action, level, &scratch) catch |err| {
                try self.failReply(conn, "CHANNEL", channelFailCode(err), "Channel access operation failed");
                return;
            };
            switch (result) {
                .access => |access| try channelNotice(conn, "ACCESS {s} {s} {s}", .{ access.channel.asSlice(), access.account.asSlice(), channelAccessLevelName(access.level) }),
                .access_revoked => |access| try channelNotice(conn, "ACCESS removed {s} {s} {s}", .{ access.channel.asSlice(), access.account.asSlice(), channelAccessLevelName(access.level) }),
                else => try channelNotice(conn, "ACCESS updated {s}", .{r.channel}),
            }
        },
        .akick => |r| {
            switch (r.action) {
                .list => {
                    if (r.mask) |mask| {
                        const result = svc.channelAkick(r.channel, account, mask, .query, "", &scratch) catch |err| {
                            try self.failReply(conn, "CHANNEL", channelFailCode(err), "Channel AKICK query failed");
                            return;
                        };
                        if (result == .akick) {
                            const ak = result.akick;
                            try channelNotice(conn, "AKICK {s} {s} :{s}", .{ ak.channel.asSlice(), ak.mask.asSlice(), ak.reason.asSlice() });
                        }
                    } else {
                        var entries_buf: [64]services_mod.AkickInfo = undefined;
                        const entries = svc.channelAkickList(r.channel, account, &entries_buf) catch |err| {
                            try self.failReply(conn, "CHANNEL", channelFailCode(err), "Channel AKICK list failed");
                            return;
                        };
                        for (entries) |ak| {
                            try channelNotice(conn, "AKICK {s} {s} :{s}", .{ ak.channel.asSlice(), ak.mask.asSlice(), ak.reason.asSlice() });
                        }
                        try channelNotice(conn, "End of AKICK list for {s}", .{r.channel});
                    }
                },
                .add => {
                    const mask = r.mask orelse {
                        try self.failReply(conn, "CHANNEL", "NEED_MORE_PARAMS", "Usage: CHANNEL AKICK <#channel> ADD <mask> [reason...]");
                        return;
                    };
                    const reason = try joinChannelAkickReason(r.reason, &scratch);
                    // Authorize against canonical Services before staging
                    // any victim journal; the atomic writer rechecks it.
                    var auth_rows: [svc_akick.default_max_per_channel]services_mod.AkickInfo = undefined;
                    _ = svc.channelAkickList(r.channel, account, &auth_rows) catch |err| {
                        try self.failReply(conn, "CHANNEL", channelFailCode(err), "Channel AKICK add failed");
                        return;
                    };
                    const info = svc.channelInfo(r.channel) catch |err| {
                        try self.failReply(conn, "CHANNEL", channelFailCode(err), "Channel AKICK add failed");
                        return;
                    };
                    const canonical_channel = info.channel_info.name.asSlice();
                    const clean_mask = svc_akick.validateAddMask(mask) catch |err| {
                        try self.failReply(conn, "CHANNEL", akickLiveFailCode(err), "Channel AKICK add failed");
                        return;
                    };
                    var accepted_buf: [default_reply_bytes]u8 = undefined;
                    const accepted = std.fmt.bufPrint(&accepted_buf, ":{s} NOTICE {s} :AKICK added on {s}: {s}\r\n", .{
                        protocol_inventory.currentServerName(), conn.session.displayName(), canonical_channel, clean_mask,
                    }) catch {
                        try self.failReply(conn, "CHANNEL", "TEMPORARILY_UNAVAILABLE", "Could not stage AKICK completion");
                        return;
                    };
                    var reaper = PreparedAkickReap.prepare(self, canonical_channel, clean_mask, reason) catch |err| {
                        try self.failReply(conn, "CHANNEL", akickLiveFailCode(err), "Could not stage AKICK enforcement");
                        return;
                    };
                    defer reaper.deinit();
                    _ = svc.channelAkickAdd(&self.chan_akick, canonical_channel, account, clean_mask, reason, self.nowMs(), &scratch) catch |err| {
                        const code = switch (err) {
                            error.Duplicate, error.ListFull, error.InvalidMask => akickLiveFailCode(err),
                            else => channelFailCode(err),
                        };
                        try self.failReply(conn, "CHANNEL", code, "Channel AKICK add failed");
                        return;
                    };
                    reaper.commit();
                    emitReplyLine(conn, accepted) catch self.poisonOwnedDelivery(conn);
                },
                .del => {
                    const mask = r.mask orelse {
                        try self.failReply(conn, "CHANNEL", "NEED_MORE_PARAMS", "Usage: CHANNEL AKICK <#channel> DEL <mask>");
                        return;
                    };
                    const result = svc.channelAkick(r.channel, account, mask, .remove, "", &scratch) catch |err| {
                        try self.failReply(conn, "CHANNEL", channelFailCode(err), "Channel AKICK delete failed");
                        return;
                    };
                    if (result == .akick_removed) {
                        const ak = result.akick_removed;
                        _ = self.chan_akick.remove(ak.channel.asSlice(), ak.mask.asSlice());
                        try channelNotice(conn, "AKICK removed on {s}: {s}", .{ ak.channel.asSlice(), ak.mask.asSlice() });
                    }
                },
            }
        },
        .transfer => |r| {
            const result = svc.transferChannel(r.channel, account, r.account, &scratch) catch |err| {
                try self.failReply(conn, "CHANNEL", channelFailCode(err), "Channel TRANSFER failed");
                return;
            };
            if (result == .registered_channel) {
                try channelNotice(conn, "Channel {s} founder transferred to {s}", .{ result.registered_channel.name.asSlice(), result.registered_channel.founder.asSlice() });
            }
        },
    }
}
