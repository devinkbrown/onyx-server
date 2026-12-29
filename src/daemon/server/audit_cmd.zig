// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Operator audit log (`AUDIT`), ProofMark verification (`AUDIT PROOF`), and
//! moderation change/undo (`AUDIT CHANGES`, `AUDIT UNDO`) extracted from
//! `server.zig`.

const std = @import("std");

const server_mod = @import("../server.zig");
const irc_line = @import("irc_line.zig");
const svc_operaudit = @import("../svc_operaudit.zig");
const moderation_undo = @import("../moderation_undo.zig");
const proofmark = @import("../proofmark.zig");
const oper_cmd = @import("../oper_cmd.zig");
const channel_list_event = @import("../../proto/channel_list_event.zig");
const platform = @import("../../substrate/platform.zig");

const ConnState = server_mod.ConnState;
const ClientPrefixBuffer = server_mod.ClientPrefixBuffer;
const default_reply_bytes = server_mod.default_reply_bytes;
const ModerationFact = server_mod.LinuxServer.ModerationFact;
const PolicyUndo = server_mod.PolicyUndo;
const TwoPersonKind = server_mod.TwoPersonKind;
const warden = server_mod.warden;

pub const ModerationReceipt = struct {
    proof_id: ?[proofmark.proof_id_hex_len]u8,
    change_id: ?u64 = null,
};

/// Audit one ward/shun change exactly as `recordOperAudit` does, then
/// record it as undoable, paired with that audit entry. `before` was taken
/// before the store mutation; the after state is read live now. Nothing is
/// recorded when the audit entry was not written, the fact did not change,
/// or the ledger refuses (bounds, allocation): such a change is simply not
/// undoable.
pub fn recordModerationAudit(self: anytype, before: *const ModerationFact, oper: []const u8, action: svc_operaudit.Action, reason: []const u8) ModerationReceipt {
    const audit_mark = self.oper_audit.newestSeq();
    const proof_id = self.recordOperAudit(oper, action, before.key.mask, reason);
    var receipt = ModerationReceipt{ .proof_id = proof_id };
    const audit_seq = self.oper_audit.newestSeq() orelse return receipt;
    if (audit_mark) |mark| if (mark == audit_seq) return receipt;
    if (!before.recordable) return receipt;
    var after = self.moderationFactState(before.key) orelse return receipt;
    if (!before.present and !after.present) return receipt;
    after.version = self.nextMeshHlc();
    const ledger = self.moderationLedger() orelse return receipt;
    receipt.change_id = ledger.record(.{
        .action = action,
        .audit_seq = audit_seq,
        .proof_id = if (receipt.proof_id) |*pid| pid[0..] else "",
        .actor = oper,
        .key = before.key,
        .before = before.state(),
        .after = after,
        .at_ms = platform.realtimeMillis(),
    }) catch null;
    return receipt;
}

/// `note` with ` change=<id>` appended when the change was recorded.
pub fn withChangeId(buf: []u8, note: []const u8, change_id: ?u64) []const u8 {
    const id = change_id orelse return note;
    return std.fmt.bufPrint(buf, "{s} change={d}", .{ note, id }) catch note;
}

/// An inbound mesh write touched `key`; earlier local changes of it can no
/// longer be undone safely.
pub fn observeExternalModeration(self: anytype, key: moderation_undo.FactKey) void {
    if (self.moderation_ledger) |ledger| ledger.observeExternal(key);
}

fn moderationRefusalText(refusal: moderation_undo.Refusal) []const u8 {
    return switch (refusal) {
        .unknown_or_evicted => "unknown or no longer retained",
        .unauthorized => "not authorized for this change",
        .already_undone => "already undone",
        .conflict_superseded => "a later change to the same fact is still in effect",
        .conflict_state_drift => "the fact changed since (another operator, a peer, or expiry)",
        .target_expired => "the state it would restore has already expired",
    };
}

fn noticeUndoRefused(self: anytype, conn: *ConnState, change_id: u64, refusal: moderation_undo.Refusal) !void {
    var b: [default_reply_bytes]u8 = undefined;
    const line = std.fmt.bufPrint(&b, "AUDIT UNDO {d}: refused ({s}: {s})", .{ change_id, @tagName(refusal), moderationRefusalText(refusal) }) catch return;
    try self.noticeTo(conn, line);
}

/// `AUDIT UNDO <change-id>`: reverse one recorded ward, shun or
/// channel-list (+b/+e/+I/+Z) change as a new, audited change. The
/// decision is staged without mutation, a mesh ward passes the two-person
/// gate, every allocation happens in `prepareUndo`, and only then is the
/// store changed; the `.undo` audit entry names the original and
/// `finishUndo` links it. History is never deleted. A channel-list undo is
/// published to peers as an ordinary CHANNEL_LIST fact with a fresh mesh
/// HLC, so no wire or capability change is involved and mixed-version
/// peers converge by the existing last-writer-wins rule.
/// `AUDIT UNDO <action>` names why that action kind is not reversible
/// (AKILL/GLINE: see `moderation_undo.nonReversibleReason`).
pub fn handleModerationUndo(self: anytype, conn: *ConnState, args: []const []const u8) !void {
    if (!self.requirePriv(conn, .client_moderate)) return;
    const change_id = if (args.len == 1) std.fmt.parseInt(u64, args[0], 10) catch null else null;
    const id = change_id orelse {
        // An action label instead of an id (e.g. `AUDIT UNDO akill`) gets
        // the explicit reason that kind of action is not reversible.
        if (args.len == 1) {
            var label_buf: [24]u8 = undefined;
            if (args[0].len <= label_buf.len) {
                const label = std.ascii.lowerString(&label_buf, args[0]);
                if (std.meta.stringToEnum(svc_operaudit.Action, label)) |action| {
                    if (moderation_undo.nonReversibleReason(action)) |why| {
                        var b: [default_reply_bytes]u8 = undefined;
                        try self.noticeTo(conn, std.fmt.bufPrint(&b, "AUDIT UNDO: {s} is not reversible: {s}", .{ action.label(), why }) catch "AUDIT UNDO: not reversible");
                        return;
                    }
                }
            }
        }
        try self.noticeTo(conn, "Usage: AUDIT UNDO <change-id> (see AUDIT CHANGES)");
        return;
    };
    const ledger = self.moderationLedgerFor(id) orelse return noticeUndoRefused(self, conn, id, .unknown_or_evicted);
    const original = ledger.find(id) orelse return noticeUndoRefused(self, conn, id, .unknown_or_evicted);
    const requester = moderation_undo.Requester{
        .identity = conn.session.displayName(),
        .is_oper = conn.session.isOper(),
        .chanop_of = "",
    };
    // Expiry clock of the fact's own store: wards stamp the wall clock,
    // shuns the reactor clock (`handleShun` / `senderSilenced`).
    const now_ms = switch (original.key.family) {
        .shun => self.nowMs(),
        .ward, .channel_list => platform.realtimeMillis(),
    };
    // A channel-list fact whose channel is gone or was re-created is
    // drift: the list the change was made to no longer exists.
    const current = self.moderationFactState(original.key) orelse return noticeUndoRefused(self, conn, id, .conflict_state_drift);
    const plan = switch (ledger.planUndo(id, requester, current, now_ms)) {
        .refusal => |r| return noticeUndoRefused(self, conn, id, r),
        .ok => |ok| ok,
    };
    // A mesh-scope ward is network authority: reversing it needs the same
    // two-person approval as the WARD ADD/DEL it amounts to.
    const target_mesh = if (plan.target.ward) |w| plan.target.present and w.scope == .mesh else false;
    const current_mesh = if (current.ward) |w| current.present and w.scope == .mesh else false;
    if (target_mesh or current_mesh) {
        const kind: TwoPersonKind = if (plan.target.present) .ward_add else .ward_del;
        switch (try self.twoPersonAdmit(conn, kind, plan.key.mask)) {
            .waiting => return,
            .proceed, .confirmed => {},
        }
    }
    const prep = ledger.prepareUndo(id, requester, current, self.nextMeshHlc(), now_ms) catch {
        try self.noticeTo(conn, "AUDIT UNDO: temporarily unavailable");
        return;
    };
    var prepared = switch (prep) {
        .refused => |r| return noticeUndoRefused(self, conn, id, r),
        .prepared => |p| p,
    };
    const key = prepared.key();
    const target = prepared.target();
    switch (key.family) {
        .ward => |match| {
            var policy_snap: ?PolicyUndo = self.snapshotWard() catch null;
            defer if (policy_snap) |*snap| self.destroyPolicyUndo(snap);
            if (target.asWard(key)) |ward| {
                self.warden.add(ward) catch {
                    ledger.abortUndo(&prepared);
                    try self.noticeTo(conn, "AUDIT UNDO: could not restore ward (limit or invalid input)");
                    return;
                };
                self.persistWardMirror(conn, ward);
                if (ward.scope == .mesh) self.broadcastMeshWard(ward, .add);
            } else {
                _ = self.warden.remove(match, key.mask);
                self.deleteWardMirror(match, key.mask);
            }
            // A ward that leaves mesh scope is withdrawn from peers too.
            if (current_mesh and !target_mesh) {
                const now = platform.realtimeMillis();
                const expires_ms = std.math.add(i64, now, warden.default_tombstone_ttl_ms) catch std.math.maxInt(i64);
                _ = self.warden.recordTombstone(match, key.mask, now, expires_ms) catch {};
                self.broadcastMeshWard(.{ .match = match, .pattern = key.mask, .scope = .mesh, .action = .expel, .created_ms = now, .expires_ms = expires_ms }, .remove);
            }
            if (policy_snap) |snap| {
                self.commitPolicy(snap);
                policy_snap = null;
            }
            if (target.present) self.reapWardMatches();
        },
        .shun => {
            if (target.asShun(key)) |sh| {
                self.shuns.add(sh) catch {
                    ledger.abortUndo(&prepared);
                    try self.noticeTo(conn, "AUDIT UNDO: could not restore shun (limit or invalid input)");
                    return;
                };
            } else {
                _ = self.shuns.remove(key.mask);
            }
            self.snapshotShuns();
        },
        .channel_list => |kind| {
            var actor_prefix_buf: ClientPrefixBuffer = undefined;
            const actor_prefix = server_mod.clientPrefix(conn, &actor_prefix_buf);
            // A restored entry keeps its original setter and set time; a
            // removal is attributed to the operator who undid the add.
            const setter = if (target.present) target.setter else actor_prefix;
            const set_at = if (target.present) target.set_at else @divFloor(platform.realtimeMillis(), 1000);
            var policy_snap: ?PolicyUndo = if (kind == .ban) self.snapshotBan() catch null else null;
            defer if (policy_snap) |*snap| self.destroyPolicyUndo(snap);
            const changed = self.applyChannelListFact(key.scope, kind, key.mask, target.present, setter, set_at) catch false;
            if (!changed) {
                // Planned against the same locked World, so only a full
                // list or allocation failure lands here. Nothing changed.
                ledger.abortUndo(&prepared);
                try self.noticeTo(conn, "AUDIT UNDO: could not apply the channel list change (list full or out of memory)");
                return;
            }
            if (policy_snap) |snap| {
                self.commitPolicy(snap);
                policy_snap = null;
            }
            var mode_buf: [default_reply_bytes]u8 = undefined;
            const sign: u8 = if (target.present) '+' else '-';
            if (std.fmt.bufPrint(&mode_buf, ":{s} MODE {s} {c}{c} {s}\r\n", .{ actor_prefix, key.scope, sign, kind.letter(), key.mask })) |mode_line| {
                self.broadcastChannel(key.scope, mode_line, null) catch {};
            } else |_| {}
            // Same CHANNEL MODE event and event-playback record as a
            // MODE command, so subscribers and replay see the undo.
            var detail_buf: [default_reply_bytes]u8 = undefined;
            if (std.fmt.bufPrint(&detail_buf, "{c}{c} {s}", .{ sign, kind.letter(), key.mask })) |detail| {
                self.publishChannelEventDetail("MODE", key.scope, detail) catch {};
            } else |_| {}
            var mode_ev_buf: [default_reply_bytes]u8 = undefined;
            if (std.fmt.bufPrint(&mode_ev_buf, "{s} {c}{c} {s}", .{ key.scope, sign, kind.letter(), key.mask })) |mbody| {
                self.recordHistoryEvent(key.scope, conn, "MODE", mbody);
            } else |_| {}
            self.announceChannelList(key.scope, kind, key.mask, setter, set_at, target.present);
        },
    }
    var reason_buf: [moderation_undo.max_undo_reason_len]u8 = undefined;
    const audit_mark = self.oper_audit.newestSeq();
    const proof_id = self.recordOperAudit(requester.identity, .undo, key.mask, prepared.auditReason(&reason_buf));
    const audit_seq = self.oper_audit.newestSeq() orelse 0;
    const paired_seq = if (audit_mark != null and audit_mark.? == audit_seq) 0 else audit_seq;
    const new_id = ledger.finishUndo(&prepared, paired_seq, if (proof_id) |*pid| pid[0..] else "") catch {
        try self.noticeTo(conn, "AUDIT UNDO: applied, but the ledger could not link it");
        return;
    };
    const rec = ledger.find(new_id).?;
    var target_buf: [moderation_target_text_len]u8 = undefined;
    const target_text = moderationTargetText(&target_buf, rec.key);
    var b: [default_reply_bytes]u8 = undefined;
    const note = if (proof_id) |pid|
        std.fmt.bufPrint(&b, "UNDO change={d} {s}: {s} change={d} proof={s}", .{ id, target_text, if (rec.after.present) "restored" else "removed", new_id, pid[0..] }) catch return
    else
        std.fmt.bufPrint(&b, "UNDO change={d} {s}: {s} change={d}", .{ id, target_text, if (rec.after.present) "restored" else "removed", new_id }) catch return;
    try self.publishOperEvent(.oper_action, .notice, note);
}

const moderation_target_text_len = 16 + channel_list_event.max_channel_len + 1 + channel_list_event.max_mask_len;

/// `<facet> <pattern>` for a ward, `shun <mask>`, or `+<letter> <channel>
/// <mask>` for a channel-list entry.
fn moderationTargetText(buf: *[moderation_target_text_len]u8, key: moderation_undo.FactKey) []const u8 {
    return switch (key.family) {
        .ward => |m| std.fmt.bufPrint(buf, "{s} {s}", .{ m.token(), key.mask }),
        .shun => std.fmt.bufPrint(buf, "shun {s}", .{key.mask}),
        .channel_list => |kind| std.fmt.bufPrint(buf, "+{c} {s} {s}", .{ kind.letter(), key.scope, key.mask }),
    } catch key.mask;
}

/// `AUDIT CHANGES [count]`: newest reversible moderation changes first.
pub fn handleModerationChanges(self: anytype, conn: *ConnState, args: []const []const u8) !void {
    if (!self.requirePriv(conn, .audit_read)) return;
    const want: usize = if (args.len >= 1) std.math.clamp(std.fmt.parseInt(usize, args[0], 10) catch 10, 1, 50) else 10;
    var shown: usize = 0;
    // Both rings, merged newest first by record time.
    var gi: usize = if (self.moderation_ledger) |l| l.len() else 0;
    var li: usize = if (self.moderation_list_ledger) |l| l.len() else 0;
    while (shown < want and (gi > 0 or li > 0)) : (shown += 1) {
        const g_rec: ?*const moderation_undo.ChangeRecord = if (gi > 0) self.moderation_ledger.?.at(gi - 1) else null;
        const l_rec: ?*const moderation_undo.ChangeRecord = if (li > 0) self.moderation_list_ledger.?.at(li - 1) else null;
        const take_list = if (g_rec) |g| (if (l_rec) |l| l.at_ms > g.at_ms else false) else true;
        const rec = if (take_list) blk: {
            li -= 1;
            break :blk l_rec.?;
        } else blk: {
            gi -= 1;
            break :blk g_rec.?;
        };
        var target_buf: [moderation_target_text_len]u8 = undefined;
        const target_text = moderationTargetText(&target_buf, rec.key);
        var undone_buf: [32]u8 = undefined;
        const undone = if (rec.undone_by) |u| std.fmt.bufPrint(&undone_buf, "{d}", .{u}) catch "?" else "-";
        var undoes_buf: [32]u8 = undefined;
        const undoes = if (rec.undoes) |u| std.fmt.bufPrint(&undoes_buf, "{d}", .{u}) catch "?" else "-";
        var b: [default_reply_bytes]u8 = undefined;
        const line = std.fmt.bufPrint(&b, "CHANGE {d} {s} {s} {s}->{s} by {s} audit={d} undoes={s} undone_by={s}{s}", .{
            rec.change_id,
            rec.action.label(),
            target_text,
            if (rec.before.present) "present" else "absent",
            if (rec.after.present) "present" else "absent",
            rec.actor,
            rec.audit_seq,
            undoes,
            undone,
            if (rec.externally_changed) " (peer-changed)" else "",
        }) catch continue;
        try self.noticeTo(conn, line);
    }
    var eb: [64]u8 = undefined;
    try self.noticeTo(conn, std.fmt.bufPrint(&eb, "CHANGE end of list ({d})", .{shown}) catch "CHANGE end of list");
}

fn proofHashHex(hash: proofmark.Digest, out: *[proofmark.proof_id_hex_len]u8) []const u8 {
    const hex = std.fmt.bytesToHex(hash, .lower);
    @memcpy(out, &hex);
    return out[0..];
}

pub fn auditProofVerified(entry: *const svc_operaudit.Entry) bool {
    if (entry.proof_id.len != proofmark.proof_id_hex_len) return false;
    if (entry.proof_signature.len != @sizeOf(proofmark.Signature) * 2) return false;
    if (entry.proof_public_key.len != @sizeOf(proofmark.PublicKey) * 2) return false;
    var sig: proofmark.Signature = undefined;
    var public_key: proofmark.PublicKey = undefined;
    _ = std.fmt.hexToBytes(&sig, entry.proof_signature) catch return false;
    _ = std.fmt.hexToBytes(&public_key, entry.proof_public_key) catch return false;
    const proof = proofmark.Proof{
        .actor = entry.oper,
        .target = entry.target,
        .action = entry.proof_action,
        .reason_hash = entry.proof_reason_hash,
        .policy_version = entry.proof_policy_version,
        .issued_ms = entry.proof_issued_ms,
        .expiry_ms = entry.proof_expiry_ms,
    };
    if (!proofmark.verify(proof, sig, public_key)) return false;
    var id_buf: [proofmark.proof_id_hex_len]u8 = undefined;
    const id = proofmark.proofIdHex(proof, sig, &id_buf) catch return false;
    return std.mem.eql(u8, id, entry.proof_id);
}

pub fn appendAuditEventPayload(self: anytype, conn: *ConnState, payload: []const u8) !void {
    var line_buf: [default_reply_bytes]u8 = undefined;
    const line = std.fmt.bufPrint(&line_buf, ":{s} EVENT {s} AUDIT {s}\r\n", .{ self.serverName(), conn.session.displayName(), payload }) catch return;
    try server_mod.appendToConn(conn, line);
}

fn writeAuditEntryJson(w: *std.Io.Writer, entry: *const svc_operaudit.Entry) !void {
    try w.print("{{\"type\":\"audit-entry\",\"seq\":{d},\"ts\":{d},\"oper\":", .{ entry.seq, entry.ts });
    try server_mod.writeJsonEscaped(w, entry.oper);
    try w.writeAll(",\"action\":");
    try server_mod.writeJsonEscaped(w, entry.action.label());
    try w.writeAll(",\"target\":");
    try server_mod.writeJsonEscaped(w, entry.target);
    try w.writeAll(",\"reason\":");
    try server_mod.writeJsonEscaped(w, entry.reason);
    try w.writeAll(",\"proof_id\":");
    if (entry.proof_id.len != 0) {
        try server_mod.writeJsonEscaped(w, entry.proof_id);
    } else {
        try w.writeAll("null");
    }
    try w.print(",\"proof_action\":{d}}}", .{entry.proof_action});
}

pub fn appendAuditEntryJson(self: anytype, conn: *ConnState, entry: *const svc_operaudit.Entry) !void {
    var payload: [default_reply_bytes]u8 = undefined;
    var w = std.Io.Writer.fixed(&payload);
    writeAuditEntryJson(&w, entry) catch return;
    try appendAuditEventPayload(self, conn, w.buffered());
}

fn appendAuditProofJson(self: anytype, conn: *ConnState, proof_id: []const u8) !void {
    if (proof_id.len == 0 or proof_id.len > 128) {
        try self.noticeTo(conn, "AUDIT: invalid proof id");
        return;
    }
    const entry = self.oper_audit.findByProofId(proof_id) orelse {
        var payload: [512]u8 = undefined;
        var w = std.Io.Writer.fixed(&payload);
        w.writeAll("{\"type\":\"audit-proof\",\"found\":false,\"proof_id\":") catch return self.noticeTo(conn, "AUDIT: invalid proof id");
        server_mod.writeJsonEscaped(&w, proof_id) catch return self.noticeTo(conn, "AUDIT: invalid proof id");
        w.writeByte('}') catch return self.noticeTo(conn, "AUDIT: invalid proof id");
        try appendAuditEventPayload(self, conn, w.buffered());
        return;
    };

    if (entry.proof_signature.len == 0 or entry.proof_public_key.len == 0) {
        var payload: [default_reply_bytes]u8 = undefined;
        var w = std.Io.Writer.fixed(&payload);
        try w.writeAll("{\"type\":\"audit-proof\",\"found\":true,\"has_evidence\":false,\"proof_id\":");
        try server_mod.writeJsonEscaped(&w, proof_id);
        try w.print(",\"seq\":{d}}}", .{entry.seq});
        try appendAuditEventPayload(self, conn, w.buffered());
        return;
    }

    const verified = auditProofVerified(entry);
    var hash_buf: [proofmark.proof_id_hex_len]u8 = undefined;
    const reason_hash = proofHashHex(entry.proof_reason_hash, &hash_buf);
    var payload: [default_reply_bytes]u8 = undefined;
    var w = std.Io.Writer.fixed(&payload);
    try w.print("{{\"type\":\"audit-proof\",\"found\":true,\"has_evidence\":true,\"valid\":{s},\"seq\":{d},\"proof_id\":", .{
        if (verified) "true" else "false",
        entry.seq,
    });
    try server_mod.writeJsonEscaped(&w, entry.proof_id);
    try w.writeAll(",\"actor\":");
    try server_mod.writeJsonEscaped(&w, entry.oper);
    try w.writeAll(",\"action\":");
    try server_mod.writeJsonEscaped(&w, entry.action.label());
    try w.print(",\"proof_action\":{d},\"target\":", .{entry.proof_action});
    try server_mod.writeJsonEscaped(&w, entry.target);
    try w.print(",\"policy\":{d},\"issued_ms\":{d},\"expiry_ms\":{d},\"reason_hash\":", .{
        entry.proof_policy_version,
        entry.proof_issued_ms,
        entry.proof_expiry_ms,
    });
    try server_mod.writeJsonEscaped(&w, reason_hash);
    try w.writeAll(",\"public_key\":");
    try server_mod.writeJsonEscaped(&w, entry.proof_public_key);
    try w.writeAll(",\"signature\":");
    try server_mod.writeJsonEscaped(&w, entry.proof_signature);
    try w.writeByte('}');
    try appendAuditEventPayload(self, conn, w.buffered());
}

pub fn handleAuditProof(self: anytype, conn: *ConnState, proof_id: []const u8, json: bool) !void {
    if (proof_id.len == 0 or proof_id.len > 128) {
        try self.noticeTo(conn, "AUDIT: invalid proof id");
        return;
    }
    if (json) return appendAuditProofJson(self, conn, proof_id);
    const entry = self.oper_audit.findByProofId(proof_id) orelse {
        var buf: [default_reply_bytes]u8 = undefined;
        const line = std.fmt.bufPrint(&buf, ":{s} EVENT {s} AUDIT Proof {s} not found\r\n", .{ self.serverName(), conn.session.displayName(), proof_id }) catch return;
        try server_mod.appendToConn(conn, line);
        return;
    };
    if (entry.proof_signature.len == 0 or entry.proof_public_key.len == 0) {
        var buf: [default_reply_bytes]u8 = undefined;
        const line = std.fmt.bufPrint(&buf, ":{s} EVENT {s} AUDIT Proof {s} has no stored evidence\r\n", .{ self.serverName(), conn.session.displayName(), proof_id }) catch return;
        try server_mod.appendToConn(conn, line);
        return;
    }
    const target = if (entry.target.len != 0) entry.target else "-";
    const verified = auditProofVerified(entry);
    var hash_buf: [proofmark.proof_id_hex_len]u8 = undefined;
    const reason_hash = proofHashHex(entry.proof_reason_hash, &hash_buf);
    var line1: [default_reply_bytes]u8 = undefined;
    const out1 = std.fmt.bufPrint(&line1, ":{s} EVENT {s} AUDIT Proof {s} seq={d} valid={s} actor={s} action={s}/{d} target={s}\r\n", .{
        self.serverName(),
        conn.session.displayName(),
        entry.proof_id,
        entry.seq,
        if (verified) "true" else "false",
        entry.oper,
        entry.action.label(),
        entry.proof_action,
        target,
    }) catch return;
    try server_mod.appendToConn(conn, out1);
    var line2: [default_reply_bytes]u8 = undefined;
    const out2 = std.fmt.bufPrint(&line2, ":{s} EVENT {s} AUDIT Proof policy={d} issued_ms={d} expiry_ms={d} reason_hash={s}\r\n", .{
        self.serverName(),
        conn.session.displayName(),
        entry.proof_policy_version,
        entry.proof_issued_ms,
        entry.proof_expiry_ms,
        reason_hash,
    }) catch return;
    try server_mod.appendToConn(conn, out2);
    var line3: [default_reply_bytes]u8 = undefined;
    const out3 = std.fmt.bufPrint(&line3, ":{s} EVENT {s} AUDIT Proof public_key={s} signature={s}\r\n", .{
        self.serverName(),
        conn.session.displayName(),
        entry.proof_public_key,
        entry.proof_signature,
    }) catch return;
    try server_mod.appendToConn(conn, out3);
}

/// `AUDIT [JSON] [oper] [count]` — dump the oper-action audit ring, most
/// recent first. A leading non-numeric arg filters to one operator's actions.
/// Gated on the audit_read privilege (the same priv guarding the DEBUG flight
/// recorder). `AUDIT PROOF [JSON] <id>` inspects one ProofMark record.
/// `AUDIT CHANGES [count]` lists reversible moderation changes and
/// `AUDIT UNDO <change-id>` reverses one as a new audited change.
pub fn handleAudit(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const p = parsed.paramSlice();
    if (p.len >= 1 and std.ascii.eqlIgnoreCase(p[0], "UNDO")) return handleModerationUndo(self, conn, p[1..]);
    if (p.len >= 1 and std.ascii.eqlIgnoreCase(p[0], "CHANGES")) return handleModerationChanges(self, conn, p[1..]);
    return oper_cmd.handleAudit(self, conn, parsed);
}
