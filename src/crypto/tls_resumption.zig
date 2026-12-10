// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! TLS 1.3 session-resumption ticket helpers.
//!
//! This module owns only the opaque, local formats used by the clean-room
//! TLS stack:
//!
//! * server tickets are self-contained ChaCha20-Poly1305 sealed blobs carrying
//!   the cipher-suite id, PSK, ticket nonce, and issue time;
//! * client session snapshots are serialized values callers may persist and
//!   later feed to a fresh client.

const std = @import("std");

const Allocator = std.mem.Allocator;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;

pub const TicketKey = [ChaCha20Poly1305.key_length]u8;
pub const ticket_nonce_len: usize = 8;
pub const max_hash_len: usize = 48;

const sealed_magic_v1: u8 = 1;
const sealed_magic_v2: u8 = 2;
const sealed_magic_v3: u8 = 3;
const sealed_magic_v4: u8 = 4;
/// Current sealed-ticket version. v3 added `ticket_age_add`. v4 seals the
/// lifetime advertised at mint so a later config cannot extend it. v5 binds
/// the negotiated ALPN protocol and SNI digest to prevent cross-protocol/vhost
/// ticket replay.
const sealed_magic: u8 = 5;
const stored_magic = [_]u8{ 'O', 'T', 'S', '2' };
const sealed_aad = "onyx tls13 session ticket v1";

pub const Error = error{
    BadTicket,
    BadSession,
    PskTooLarge,
    TicketTooLarge,
    NonceTooLarge,
} || Allocator.Error;

pub const OpenedTicket = struct {
    suite: u16,
    issued_unix_ms: i64,
    ticket_nonce: []const u8,
    psk: []const u8,
    max_early_data_size: u32,
    /// The RFC 8446 §4.6.1 `ticket_age_add` sealed into the ticket (v3+), used
    /// server-side to un-obfuscate the client's `obfuscated_ticket_age` for the
    /// §8.2–8.3 freshness window. Null for legacy v1/v2 tickets — those degrade
    /// to no window check, never to a failure.
    ticket_age_add: ?u32,
    /// Lifetime in seconds advertised when the ticket was minted (v4+). Null
    /// when the ticket cannot prove that window.
    ticket_lifetime: ?u32 = null,
    /// True for v5+ tickets that seal ALPN and SNI host binding.
    has_binding: bool = false,
    alpn: []const u8 = &.{},
    has_sni: bool = false,
    sni_digest: [32]u8 = @splat(0),
};

pub const StoredSession = struct {
    /// Original handshake's peer receive bound. OTS2 requires it before 0-RTT;
    /// OTS1 caches cannot silently acquire a larger guessed send allowance.
    peer_record_size_limit: u16,
    suite: u16,
    ticket_lifetime: u32,
    ticket_age_add: u32,
    ticket: []const u8,
    psk: []const u8,
    max_early_data_size: u32 = 0,
};

/// Largest PSK binder this guard retains (SHA-384 digest size).
pub const max_binder_len: usize = max_hash_len;

/// Blocking acquire for the project's try-lock-only atomic mutex. TLS accepts
/// run on reactor threads, so the shared replay cache must serialize without
/// depending on `std.Thread.Mutex`.
fn lockSpin(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) std.Thread.yield() catch {};
}

/// Bounded single-use guard against 0-RTT early-data replay (RFC 8446 §8): it
/// records the PSK binders of accepted 0-RTT attempts and reports a repeat as a
/// replay. A fixed ring of `capacity` recent binders bounds memory; a binder
/// evicted after `capacity` distinct attempts could be replayed, but the ticket
/// lifetime window bounds that exposure further.
///
/// Internally synchronized with a small spin/yield mutex so one guard may be
/// shared by all daemon reactor threads.
pub const ReplayGuard = struct {
    pub const capacity: usize = 2048;

    /// Entries in oldest-to-newest order. This detached form lets a Helix
    /// candidate validate and own the complete ring before changing the live
    /// guard. Only the first `count` entries and their declared bytes are live.
    pub const Snapshot = struct {
        count: usize = 0,
        entries: [capacity][max_binder_len]u8 = @splat(@splat(0)),
        lens: [capacity]u8 = @splat(0),
        expires_at: [capacity]u32 = @splat(0),
    };

    mutex: std.atomic.Mutex = .unlocked,
    initialized: bool = false,
    entries: [capacity][max_binder_len]u8 = undefined,
    lens: [capacity]u8 = @splat(0),
    expires_at: [capacity]u32 = @splat(0),
    next: usize = 0,
    wrapped: bool = false,

    fn ensureInitialized(self: *ReplayGuard) void {
        if (self.initialized) return;
        std.crypto.secureZero(u8, std.mem.asBytes(&self.entries));
        self.initialized = true;
    }

    /// Returns true when `binder` is fresh (and records it); false when it was
    /// already seen (a replay), is malformed, or the guard is saturated with
    /// unexpired entries (fail-closed, non-evicting).
    pub fn checkAndRecord(self: *ReplayGuard, binder: []const u8) bool {
        return self.checkAndRecordAt(binder, 0, 0);
    }

    pub fn checkAndRecordAt(self: *ReplayGuard, binder: []const u8, now_s: i64, ttl_s: u32) bool {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        return self.checkAndRecordLockedAt(binder, now_s, ttl_s);
    }

    /// Capture one synchronized logical ring image. Allocation happens before
    /// the lock, so failure cannot change the live guard. The caller owns and
    /// must securely clear the returned image before freeing it.
    pub fn captureSnapshot(self: *ReplayGuard, allocator: Allocator) Allocator.Error!*Snapshot {
        const snapshot = try allocator.create(Snapshot);
        snapshot.* = .{};
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        self.ensureInitialized();
        var out_idx: usize = 0;
        for (0..capacity) |offset| {
            const source = (self.next + offset) % capacity;
            const len = self.lens[source];
            if (len == 0) continue;
            snapshot.lens[out_idx] = len;
            snapshot.expires_at[out_idx] = self.expires_at[source];
            @memcpy(snapshot.entries[out_idx][0..len], self.entries[source][0..len]);
            out_idx += 1;
        }
        snapshot.count = out_idx;
        return snapshot;
    }

    /// Commit a previously validated snapshot without allocation or moving
    /// this guard: TLS configs retain pointers to its stable address.
    pub fn installSnapshot(self: *ReplayGuard, snapshot: *const Snapshot) void {
        std.debug.assert(snapshot.count <= capacity);
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        std.crypto.secureZero(u8, std.mem.asBytes(&self.entries));
        self.initialized = true;
        @memset(&self.lens, 0);
        @memset(&self.expires_at, 0);
        for (0..snapshot.count) |ordinal| {
            const len = snapshot.lens[ordinal];
            std.debug.assert(len == 16 or len == 32 or len == 48);
            self.lens[ordinal] = len;
            self.expires_at[ordinal] = snapshot.expires_at[ordinal];
            @memcpy(self.entries[ordinal][0..len], snapshot.entries[ordinal][0..len]);
        }
        self.next = if (snapshot.count == capacity) 0 else snapshot.count;
        self.wrapped = snapshot.count == capacity;
    }

    fn ctEqlFixed48(a: *const [max_binder_len]u8, b: *const [max_binder_len]u8, a_len: u8, b_len: u8) bool {
        var diff: u8 = a_len ^ b_len;
        for (0..max_binder_len) |j| {
            diff |= a[j] ^ b[j];
        }
        std.mem.doNotOptimizeAway(diff);
        return diff == 0;
    }

    /// Locked non-evicting constant-time lookup + insert. Unexpired entries
    /// are never evicted; when all `capacity` slots are occupied by unexpired
    /// binders, fail closed (return false).
    fn checkAndRecordLockedAt(self: *ReplayGuard, binder: []const u8, now_s: i64, ttl_s: u32) bool {
        if (binder.len == 0 or binder.len > max_binder_len) return false;
        self.ensureInitialized();
        var padded: [max_binder_len]u8 = @splat(0);
        @memcpy(padded[0..binder.len], binder);
        defer std.crypto.secureZero(u8, &padded);
        const binder_len_u8: u8 = @intCast(binder.len);

        const now_u32: u32 = if (now_s <= 0) 0 else @intCast(@min(now_s, std.math.maxInt(u32)));
        var matched: u8 = 0;
        var free_slot: ?usize = null;
        for (0..capacity) |step| {
            const idx = (self.next + step) % capacity;
            var slot_len = self.lens[idx];
            if (now_u32 > 0 and slot_len != 0 and self.expires_at[idx] != 0 and now_u32 > self.expires_at[idx]) {
                std.crypto.secureZero(u8, &self.entries[idx]);
                self.lens[idx] = 0;
                self.expires_at[idx] = 0;
                slot_len = 0;
            }
            if (ctEqlFixed48(&self.entries[idx], &padded, slot_len, binder_len_u8)) {
                matched |= 1;
            }
            if (free_slot == null and slot_len == 0) {
                free_slot = idx;
            }
        }
        if (matched != 0) return false;
        const slot = free_slot orelse return false;
        std.crypto.secureZero(u8, &self.entries[slot]);
        @memcpy(self.entries[slot][0..binder.len], binder);
        self.lens[slot] = binder_len_u8;
        self.expires_at[slot] = if (now_u32 > 0 and ttl_s > 0)
            std.math.add(u32, now_u32, ttl_s) catch std.math.maxInt(u32)
        else
            0;
        self.next = (slot + 1) % capacity;
        if (self.next == 0) self.wrapped = true;
        return true;
    }
};

test "ReplayGuard reports repeats and bounds memory" {
    var g = ReplayGuard{};
    const a = @as([32]u8, @splat(0xAA));
    const b = @as([48]u8, @splat(0xBB));
    try std.testing.expect(g.checkAndRecord(&a)); // fresh
    try std.testing.expect(!g.checkAndRecord(&a)); // replay
    try std.testing.expect(g.checkAndRecord(&b)); // different
    try std.testing.expect(!g.checkAndRecord(&b)); // replay
    try std.testing.expect(!g.checkAndRecord("")); // malformed
}

/// Seal a server-side ticket blob with a caller-supplied AEAD nonce.
pub fn sealTicket(
    allocator: Allocator,
    key: TicketKey,
    aead_nonce: [ChaCha20Poly1305.nonce_length]u8,
    suite: u16,
    psk: []const u8,
    ticket_nonce: []const u8,
    issued_unix_ms: i64,
    max_early_data_size: u32,
    ticket_age_add: u32,
    ticket_lifetime: u32,
) Error![]u8 {
    return sealTicketBound(
        allocator,
        key,
        aead_nonce,
        suite,
        psk,
        ticket_nonce,
        issued_unix_ms,
        max_early_data_size,
        ticket_age_add,
        ticket_lifetime,
        &.{},
        null,
    );
}

/// Seal a server-side v5 ticket blob bound to the negotiated ALPN and SNI digest.
pub fn sealTicketBound(
    allocator: Allocator,
    key: TicketKey,
    aead_nonce: [ChaCha20Poly1305.nonce_length]u8,
    suite: u16,
    psk: []const u8,
    ticket_nonce: []const u8,
    issued_unix_ms: i64,
    max_early_data_size: u32,
    ticket_age_add: u32,
    ticket_lifetime: u32,
    alpn: []const u8,
    sni_digest: ?[32]u8,
) Error![]u8 {
    if (psk.len > max_hash_len) return error.PskTooLarge;
    if (ticket_nonce.len > std.math.maxInt(u8)) return error.NonceTooLarge;
    if (alpn.len > std.math.maxInt(u8)) return error.BadTicket;

    const sni_extra: usize = if (sni_digest != null) 32 else 0;
    var plain = try allocator.alloc(
        u8,
        1 + 2 + 8 + 4 + 4 + 1 + ticket_nonce.len + 4 + 1 + psk.len + 1 + alpn.len + 1 + sni_extra,
    );
    defer {
        std.crypto.secureZero(u8, plain);
        allocator.free(plain);
    }

    var off: usize = 0;
    plain[off] = sealed_magic;
    off += 1;
    std.mem.writeInt(u16, plain[off..][0..2], suite, .big);
    off += 2;
    std.mem.writeInt(i64, plain[off..][0..8], issued_unix_ms, .big);
    off += 8;
    std.mem.writeInt(u32, plain[off..][0..4], ticket_age_add, .big);
    off += 4;
    std.mem.writeInt(u32, plain[off..][0..4], ticket_lifetime, .big);
    off += 4;
    plain[off] = @intCast(ticket_nonce.len);
    off += 1;
    @memcpy(plain[off..][0..ticket_nonce.len], ticket_nonce);
    off += ticket_nonce.len;
    std.mem.writeInt(u32, plain[off..][0..4], max_early_data_size, .big);
    off += 4;
    plain[off] = @intCast(psk.len);
    off += 1;
    @memcpy(plain[off..][0..psk.len], psk);
    off += psk.len;
    plain[off] = @intCast(alpn.len);
    off += 1;
    @memcpy(plain[off..][0..alpn.len], alpn);
    off += alpn.len;
    if (sni_digest) |digest| {
        plain[off] = 1;
        off += 1;
        @memcpy(plain[off..][0..32], &digest);
        off += 32;
    } else {
        plain[off] = 0;
        off += 1;
    }

    var out = try allocator.alloc(u8, 1 + aead_nonce.len + plain.len + ChaCha20Poly1305.tag_length);
    errdefer allocator.free(out);
    out[0] = sealed_magic;
    @memcpy(out[1..][0..aead_nonce.len], &aead_nonce);
    var tag: [ChaCha20Poly1305.tag_length]u8 = undefined;
    ChaCha20Poly1305.encrypt(
        out[1 + aead_nonce.len ..][0..plain.len],
        &tag,
        plain,
        sealed_aad,
        aead_nonce,
        key,
    );
    @memcpy(out[1 + aead_nonce.len + plain.len ..][0..tag.len], &tag);
    return out;
}

/// Open a server-side ticket blob. Returned slices alias `out_plain`.
/// Result of opening a ticket: the decrypted plaintext (caller frees) plus the
/// parsed session fields.
pub const OpenedTicketResult = struct { plain: []u8, opened: OpenedTicket };

/// Open a ticket trying the current key first, then an optional previous key.
/// Lets a server rotate its ticket key (install a fresh current, keep the old
/// as `previous`) without invalidating tickets still in flight — the same
/// rotate-with-previous pattern as the host-cloak `previous_secret`. A retired
/// or forged ticket fails AEAD-open under both keys, so nothing is accepted that
/// wasn't sealed by one of them.
pub fn openTicketWithRotation(
    allocator: Allocator,
    current: TicketKey,
    previous: ?TicketKey,
    ticket: []const u8,
) Error!OpenedTicketResult {
    return openTicket(allocator, current, ticket) catch |err| {
        if (previous) |pk| return openTicket(allocator, pk, ticket);
        return err;
    };
}

pub fn openTicket(
    allocator: Allocator,
    key: TicketKey,
    ticket: []const u8,
) Error!OpenedTicketResult {
    if (ticket.len < 1 + ChaCha20Poly1305.nonce_length + ChaCha20Poly1305.tag_length) return error.BadTicket;
    if (ticket[0] != sealed_magic and ticket[0] != sealed_magic_v4 and ticket[0] != sealed_magic_v3 and ticket[0] != sealed_magic_v2 and ticket[0] != sealed_magic_v1) return error.BadTicket;
    const nonce = ticket[1..][0..ChaCha20Poly1305.nonce_length].*;
    const sealed = ticket[1 + ChaCha20Poly1305.nonce_length ..];
    const clen = sealed.len - ChaCha20Poly1305.tag_length;
    const tag = sealed[clen..][0..ChaCha20Poly1305.tag_length].*;
    var plain = try allocator.alloc(u8, clen);
    errdefer {
        std.crypto.secureZero(u8, plain);
        allocator.free(plain);
    }
    ChaCha20Poly1305.decrypt(plain, sealed[0..clen], tag, sealed_aad, nonce, key) catch return error.BadTicket;

    var off: usize = 0;
    if (plain.len - off < 1) return error.BadTicket;
    const version = plain[off];
    if (version != ticket[0]) return error.BadTicket;
    if (version != sealed_magic and version != sealed_magic_v4 and version != sealed_magic_v3 and version != sealed_magic_v2 and version != sealed_magic_v1) return error.BadTicket;
    off += 1;
    if (plain.len - off < 2 + 8 + 1) return error.BadTicket;
    const suite = std.mem.readInt(u16, plain[off..][0..2], .big);
    off += 2;
    const issued = std.mem.readInt(i64, plain[off..][0..8], .big);
    off += 8;
    // v3+ : ticket_age_add sits between the issue time and the nonce. Legacy
    // v1/v2 tickets carry none — they decode as before, with a null age_add.
    const ticket_age_add: ?u32 = if (version >= sealed_magic_v3) blk: {
        if (plain.len - off < 4) return error.BadTicket;
        const v = std.mem.readInt(u32, plain[off..][0..4], .big);
        off += 4;
        break :blk v;
    } else null;
    // v4+ seals the lifetime advertised at mint. Older tickets have no such field.
    const ticket_lifetime: ?u32 = if (version >= sealed_magic_v4) blk: {
        if (plain.len - off < 4) return error.BadTicket;
        const v = std.mem.readInt(u32, plain[off..][0..4], .big);
        off += 4;
        break :blk v;
    } else null;
    if (plain.len - off < 1) return error.BadTicket;
    const nonce_len = plain[off];
    off += 1;
    if (plain.len - off < nonce_len + 1) return error.BadTicket;
    const ticket_nonce = plain[off .. off + nonce_len];
    off += nonce_len;
    const max_early_data_size = if (version != sealed_magic_v1) blk: {
        if (plain.len - off < 4) return error.BadTicket;
        const limit = std.mem.readInt(u32, plain[off..][0..4], .big);
        off += 4;
        break :blk limit;
    } else 0;
    // Defense-in-depth: `plain` is AEAD-authenticated under the server's own
    // ticket key so only well-formed tickets reach here, but re-bound before the
    // psk_len read so a leaked-key forgery is a typed BadTicket, never OOB/UB.
    if (plain.len - off < 1) return error.BadTicket;
    const psk_len = plain[off];
    off += 1;
    if (psk_len == 0 or psk_len > max_hash_len or plain.len - off < psk_len) return error.BadTicket;
    const psk = plain[off .. off + psk_len];
    off += psk_len;

    var has_binding = false;
    var alpn: []const u8 = &.{};
    var has_sni = false;
    var sni_digest: [32]u8 = @splat(0);
    if (version >= sealed_magic) {
        if (plain.len - off < 1) return error.BadTicket;
        const alpn_len = plain[off];
        off += 1;
        if (plain.len - off < alpn_len + 1) return error.BadTicket;
        alpn = plain[off .. off + alpn_len];
        off += alpn_len;
        const sni_flag = plain[off];
        off += 1;
        if (sni_flag == 1) {
            if (plain.len - off != 32) return error.BadTicket;
            @memcpy(&sni_digest, plain[off..][0..32]);
            has_sni = true;
        } else if (sni_flag == 0) {
            if (plain.len - off != 0) return error.BadTicket;
        } else return error.BadTicket;
        has_binding = true;
    } else if (plain.len - off != 0) {
        return error.BadTicket;
    }

    return .{
        .plain = plain,
        .opened = .{
            .suite = suite,
            .issued_unix_ms = issued,
            .ticket_nonce = ticket_nonce,
            .psk = psk,
            .max_early_data_size = max_early_data_size,
            .ticket_age_add = ticket_age_add,
            .ticket_lifetime = ticket_lifetime,
            .has_binding = has_binding,
            .alpn = alpn,
            .has_sni = has_sni,
            .sni_digest = sni_digest,
        },
    };
}

/// Serialize a client-side resumable session snapshot.
pub fn encodeStoredSession(allocator: Allocator, session: StoredSession) Error![]u8 {
    if (session.peer_record_size_limit < 64) return error.BadSession;
    if (session.ticket.len > std.math.maxInt(u16)) return error.TicketTooLarge;
    if (session.psk.len == 0 or session.psk.len > max_hash_len) return error.PskTooLarge;

    var out = try allocator.alloc(u8, stored_magic.len + 2 + 4 + 4 + 2 + session.ticket.len + 4 + 2 + 1 + session.psk.len);
    errdefer allocator.free(out);
    var off: usize = 0;
    @memcpy(out[off..][0..stored_magic.len], &stored_magic);
    off += stored_magic.len;
    std.mem.writeInt(u16, out[off..][0..2], session.suite, .big);
    off += 2;
    std.mem.writeInt(u32, out[off..][0..4], session.ticket_lifetime, .big);
    off += 4;
    std.mem.writeInt(u32, out[off..][0..4], session.ticket_age_add, .big);
    off += 4;
    std.mem.writeInt(u16, out[off..][0..2], @intCast(session.ticket.len), .big);
    off += 2;
    @memcpy(out[off..][0..session.ticket.len], session.ticket);
    off += session.ticket.len;
    std.mem.writeInt(u32, out[off..][0..4], session.max_early_data_size, .big);
    off += 4;
    std.mem.writeInt(u16, out[off..][0..2], session.peer_record_size_limit, .big);
    off += 2;
    out[off] = @intCast(session.psk.len);
    off += 1;
    @memcpy(out[off..][0..session.psk.len], session.psk);
    off += session.psk.len;
    return out[0..off];
}

/// Decode a serialized client-side resumable session. Returned slices alias `bytes`.
pub fn decodeStoredSession(bytes: []const u8) Error!StoredSession {
    var off: usize = 0;
    if (bytes.len < stored_magic.len or !std.mem.eql(u8, bytes[0..stored_magic.len], &stored_magic)) {
        return error.BadSession;
    }
    off += stored_magic.len;
    if (bytes.len - off < 2 + 4 + 4 + 2) return error.BadSession;
    const suite = std.mem.readInt(u16, bytes[off..][0..2], .big);
    off += 2;
    const lifetime = std.mem.readInt(u32, bytes[off..][0..4], .big);
    off += 4;
    const age_add = std.mem.readInt(u32, bytes[off..][0..4], .big);
    off += 4;
    const ticket_len: usize = std.mem.readInt(u16, bytes[off..][0..2], .big);
    off += 2;
    if (bytes.len - off < ticket_len + 1) return error.BadSession;
    const ticket = bytes[off .. off + ticket_len];
    off += ticket_len;
    if (bytes.len - off < 4 + 2 + 1) return error.BadSession;
    const max_early_data_size = std.mem.readInt(u32, bytes[off..][0..4], .big);
    off += 4;
    const peer_record_size_limit = std.mem.readInt(u16, bytes[off..][0..2], .big);
    off += 2;
    if (peer_record_size_limit < 64) return error.BadSession;
    const psk_len = bytes[off];
    off += 1;
    if (psk_len == 0 or psk_len > max_hash_len or bytes.len - off != psk_len) return error.BadSession;
    return .{
        .peer_record_size_limit = peer_record_size_limit,
        .suite = suite,
        .ticket_lifetime = lifetime,
        .ticket_age_add = age_add,
        .ticket = ticket,
        .psk = bytes[off .. off + psk_len],
        .max_early_data_size = max_early_data_size,
    };
}

test "stored client session round-trips" {
    const allocator = std.testing.allocator;
    const encoded = try encodeStoredSession(allocator, .{
        .peer_record_size_limit = 64,
        .suite = 0x1301,
        .ticket_lifetime = 86_400,
        .ticket_age_add = 0x1122_3344,
        .ticket = "opaque-ticket",
        .psk = &(@as([32]u8, @splat(0xaa))),
        .max_early_data_size = 4096,
    });
    defer allocator.free(encoded);

    const parsed = try decodeStoredSession(encoded);
    try std.testing.expectEqual(@as(u16, 0x1301), parsed.suite);
    try std.testing.expectEqual(@as(u32, 86_400), parsed.ticket_lifetime);
    try std.testing.expectEqual(@as(u32, 0x1122_3344), parsed.ticket_age_add);
    try std.testing.expectEqualSlices(u8, "opaque-ticket", parsed.ticket);
    try std.testing.expectEqualSlices(u8, &(@as([32]u8, @splat(0xaa))), parsed.psk);
    try std.testing.expectEqual(@as(u32, 4096), parsed.max_early_data_size);
}

test "sealed server ticket opens with the same key" {
    const allocator = std.testing.allocator;
    const key = @as([ChaCha20Poly1305.key_length]u8, @splat(0x11));
    const nonce = @as([ChaCha20Poly1305.nonce_length]u8, @splat(0x22));
    const psk = @as([32]u8, @splat(0x33));
    const ticket = try sealTicket(allocator, key, nonce, 0x1301, &psk, "nonce", 1234, 8192, 0xC0FFEE, 86_400);
    defer allocator.free(ticket);

    const opened = try openTicket(allocator, key, ticket);
    defer allocator.free(opened.plain);
    try std.testing.expectEqual(@as(u16, 0x1301), opened.opened.suite);
    try std.testing.expectEqual(@as(i64, 1234), opened.opened.issued_unix_ms);
    try std.testing.expectEqualSlices(u8, "nonce", opened.opened.ticket_nonce);
    try std.testing.expectEqualSlices(u8, &psk, opened.opened.psk);
    try std.testing.expectEqual(@as(u32, 8192), opened.opened.max_early_data_size);
    // v3 tickets carry the ticket_age_add for the 0-RTT freshness window.
    try std.testing.expectEqual(@as(?u32, 0xC0FFEE), opened.opened.ticket_age_add);
    try std.testing.expectEqual(@as(?u32, 86_400), opened.opened.ticket_lifetime);
}

/// Seal a legacy v2 ticket blob (magic 2, no ticket_age_add) so the graceful
/// backward-compat decode arm can be exercised without a v2 build.
pub fn sealLegacyV2(
    allocator: Allocator,
    key: TicketKey,
    aead_nonce: [ChaCha20Poly1305.nonce_length]u8,
    suite: u16,
    psk: []const u8,
    ticket_nonce: []const u8,
    issued_unix_ms: i64,
    max_early_data_size: u32,
) ![]u8 {
    var plain = try allocator.alloc(u8, 1 + 2 + 8 + 1 + ticket_nonce.len + 4 + 1 + psk.len);
    defer {
        std.crypto.secureZero(u8, plain);
        allocator.free(plain);
    }
    var off: usize = 0;
    plain[off] = sealed_magic_v2;
    off += 1;
    std.mem.writeInt(u16, plain[off..][0..2], suite, .big);
    off += 2;
    std.mem.writeInt(i64, plain[off..][0..8], issued_unix_ms, .big);
    off += 8;
    plain[off] = @intCast(ticket_nonce.len);
    off += 1;
    @memcpy(plain[off..][0..ticket_nonce.len], ticket_nonce);
    off += ticket_nonce.len;
    std.mem.writeInt(u32, plain[off..][0..4], max_early_data_size, .big);
    off += 4;
    plain[off] = @intCast(psk.len);
    off += 1;
    @memcpy(plain[off..][0..psk.len], psk);
    off += psk.len;

    var out = try allocator.alloc(u8, 1 + aead_nonce.len + plain.len + ChaCha20Poly1305.tag_length);
    errdefer allocator.free(out);
    out[0] = sealed_magic_v2;
    @memcpy(out[1..][0..aead_nonce.len], &aead_nonce);
    var tag: [ChaCha20Poly1305.tag_length]u8 = undefined;
    ChaCha20Poly1305.encrypt(out[1 + aead_nonce.len ..][0..plain.len], &tag, plain, sealed_aad, aead_nonce, key);
    @memcpy(out[1 + aead_nonce.len + plain.len ..][0..tag.len], &tag);
    return out;
}

test "legacy v2 ticket opens with a null ticket_age_add (graceful degrade)" {
    const allocator = std.testing.allocator;
    const key = @as([ChaCha20Poly1305.key_length]u8, @splat(0x44));
    const nonce = @as([ChaCha20Poly1305.nonce_length]u8, @splat(0x55));
    const psk = @as([32]u8, @splat(0x66));
    const ticket = try sealLegacyV2(allocator, key, nonce, 0x1301, &psk, "nn", 9999, 4096);
    defer allocator.free(ticket);

    const opened = try openTicket(allocator, key, ticket);
    defer allocator.free(opened.plain);
    try std.testing.expectEqual(@as(u16, 0x1301), opened.opened.suite);
    try std.testing.expectEqual(@as(i64, 9999), opened.opened.issued_unix_ms);
    try std.testing.expectEqualSlices(u8, "nn", opened.opened.ticket_nonce);
    try std.testing.expectEqualSlices(u8, &psk, opened.opened.psk);
    try std.testing.expectEqual(@as(u32, 4096), opened.opened.max_early_data_size);
    // The decisive assertion: a legacy ticket carries no age_add, so the server
    // skips the freshness window rather than crashing on a missing field.
    try std.testing.expectEqual(@as(?u32, null), opened.opened.ticket_age_add);
    try std.testing.expectEqual(@as(?u32, null), opened.opened.ticket_lifetime);
}

test "openTicketWithRotation accepts current and previous keys, rejects retired" {
    const allocator = std.testing.allocator;
    const key_a = @as([ChaCha20Poly1305.key_length]u8, @splat(0xaa));
    const key_b = @as([ChaCha20Poly1305.key_length]u8, @splat(0xbb));
    const nonce = @as([ChaCha20Poly1305.nonce_length]u8, @splat(0x22));
    const psk = @as([32]u8, @splat(0x33));

    // A ticket sealed under the OLD key A.
    const ticket_a = try sealTicket(allocator, key_a, nonce, 0x1301, &psk, "n", 1, 0, 0, 100);
    defer allocator.free(ticket_a);

    // After rotation: current = B, previous = A. The A-ticket still opens.
    {
        const opened = try openTicketWithRotation(allocator, key_b, key_a, ticket_a);
        defer allocator.free(opened.plain);
        try std.testing.expectEqualSlices(u8, &psk, opened.opened.psk);
    }
    // A ticket sealed under the new current key B also opens.
    {
        const ticket_b = try sealTicket(allocator, key_b, nonce, 0x1301, &psk, "n", 1, 0, 0, 100);
        defer allocator.free(ticket_b);
        const opened = try openTicketWithRotation(allocator, key_b, key_a, ticket_b);
        defer allocator.free(opened.plain);
        try std.testing.expectEqualSlices(u8, &psk, opened.opened.psk);
    }
    // After a SECOND rotation A is fully retired (current = B, previous = none):
    // the A-ticket no longer opens.
    try std.testing.expectError(error.BadTicket, openTicketWithRotation(allocator, key_b, null, ticket_a));
}

test "TLS record limit: OTS2 requires prior bound at every prefix and rejects OTS1" {
    const a = std.testing.allocator;
    const encoded = try encodeStoredSession(a, .{ .peer_record_size_limit = 65535, .suite = 0x1301, .ticket_lifetime = 3600, .ticket_age_add = 7, .ticket = "ticket", .psk = &(@as([32]u8, @splat(0x42))) });
    defer a.free(encoded);
    for (0..encoded.len) |len| try std.testing.expectError(error.BadSession, decodeStoredSession(encoded[0..len]));
    const parsed = try decodeStoredSession(encoded);
    try std.testing.expectEqual(@as(u16, 65535), parsed.peer_record_size_limit);
    const invalid = try a.dupe(u8, encoded);
    defer a.free(invalid);
    invalid[3] = '1';
    try std.testing.expectError(error.BadSession, decodeStoredSession(invalid));
    invalid[3] = '2';
    const bound_offset = 4 + 2 + 4 + 4 + 2 + 6 + 4;
    std.mem.writeInt(u16, invalid[bound_offset..][0..2], 63, .big);
    try std.testing.expectError(error.BadSession, decodeStoredSession(invalid));
    try std.testing.expectError(error.BadSession, encodeStoredSession(a, .{ .peer_record_size_limit = 63, .suite = 0x1301, .ticket_lifetime = 1, .ticket_age_add = 0, .ticket = "x", .psk = "x" }));
}

test "security: ReplayGuard is non-evicting when full and expires only after TTL" {
    var g = ReplayGuard{};
    var i: usize = 0;
    while (i < ReplayGuard.capacity) : (i += 1) {
        var b: [32]u8 = @splat(0);
        std.mem.writeInt(u64, b[0..8], @intCast(i + 1), .big);
        try std.testing.expect(g.checkAndRecordAt(&b, 1000, 60));
    }
    var extra: [32]u8 = @splat(0xEE);
    // Unexpired full guard fails closed rather than evicting earlier binders.
    try std.testing.expect(!g.checkAndRecordAt(&extra, 1010, 60));
    // Replaying entry 1 still fails closed even after filling the capacity.
    var first: [32]u8 = @splat(0);
    std.mem.writeInt(u64, first[0..8], 1, .big);
    try std.testing.expect(!g.checkAndRecordAt(&first, 1010, 60));
    // Once TTL elapses (> 1060), expired slots can be reclaimed.
    try std.testing.expect(g.checkAndRecordAt(&extra, 1061, 60));
}

test "security: ReplayGuard mixed timed and untimed entries never make timed entries immortal" {
    var g = ReplayGuard{};
    var untimed: [32]u8 = @splat(0x11);
    try std.testing.expect(g.checkAndRecord(&untimed));

    var timed: [32]u8 = @splat(0x22);
    try std.testing.expect(g.checkAndRecordAt(&timed, 1000, 10));

    // Before expiry (inclusive <= 1010), timed replay is rejected.
    try std.testing.expect(!g.checkAndRecordAt(&timed, 1010, 10));
    // Once timed entry expires (now > 1010), it is evicted despite the untimed entry;
    // the untimed entry remains non-expiring.
    try std.testing.expect(!g.checkAndRecord(&untimed));
    try std.testing.expect(g.checkAndRecordAt(&timed, 1011, 10));
}
