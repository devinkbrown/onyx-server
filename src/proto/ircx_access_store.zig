// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! IRCX per-channel ACCESS parsing, storage, matching, and reply builders.
//!
//! This complements `ircx_saccess.zig`: SACCESS handles server-level entries,
//! while this module owns channel-scoped ACCESS entries with setter metadata.
const std = @import("std");
const client_identity_limits = @import("client_identity_limits.zig");
const cloak_match = @import("cloak_match.zig");
const listx = @import("listx.zig");
const limits_config = @import("limits_config.zig");

pub const RPL_ACCESSADD: u16 = 801;
pub const RPL_ACCESSDELETE: u16 = 802;
pub const RPL_ACCESSSTART: u16 = 803;
pub const RPL_ACCESSENTRY: u16 = 804;
pub const RPL_ACCESSEND: u16 = 805;

pub const DEFAULT_MAX_ENTRIES: usize = 256;
/// Retained delete markers. A tombstone must outlive the mesh re-broadcast
/// window of the ADD it retracts, or a relayed ADD resurrects a revoked grant
/// (see `applyRemote`). Bounded so a delete storm cannot grow memory without
/// limit; when full, the oldest (lowest HLC) marker is evicted first.
pub const DEFAULT_MAX_TOMBSTONES: usize = 256;
/// How long a delete marker is kept, in wall-clock seconds. Generous relative to
/// any realistic mesh convergence or anti-entropy repair cycle.
pub const DEFAULT_TOMBSTONE_TTL_SECONDS: u64 = 7 * 24 * 60 * 60;
/// Default rows one `ACCESS ... LIST` page carries when the caller does not
/// impose its own smaller window.
pub const DEFAULT_PAGE_ROWS: usize = 64;
pub const DEFAULT_MAX_CHANNEL_BYTES: usize = 128;
pub const DEFAULT_MAX_MASK_BYTES: usize = 128;
pub const DEFAULT_MAX_SET_BY_BYTES: usize = 64;
pub const DEFAULT_MAX_REASON_BYTES: usize = 256;
pub const DEFAULT_MAX_LINE_BYTES: usize = 512;
pub const DEFAULT_MAX_SERVER_BYTES: usize = 255;
pub const DEFAULT_MAX_REQUESTER_BYTES: usize = 64;
pub const DEFAULT_MAX_DURATION_DIGITS: usize = 20;

pub const AccessError = error{
    MissingChannel,
    InvalidChannel,
    MissingSubcommand,
    InvalidSubcommand,
    MissingLevel,
    InvalidLevel,
    MissingMask,
    InvalidMask,
    MaskTooLong,
    InvalidSetBy,
    InvalidDuration,
    DurationTooLong,
    InvalidReason,
    ReasonTooLong,
    TooManyParameters,
    TooManyEntries,
    InvalidServerName,
    InvalidRequester,
    LineTooLong,
    OutputTooSmall,
    /// A remote fact's HLC is beyond the local wall clock plus the bounded
    /// future-skew allowance; accepting it would poison every later local
    /// write's rank and make the fact practically unrevocable.
    FutureHlc,
};

pub const StoreError = AccessError || std.mem.Allocator.Error;

pub const Params = struct {
    max_entries: usize = DEFAULT_MAX_ENTRIES,
    max_channel_bytes: usize = DEFAULT_MAX_CHANNEL_BYTES,
    max_mask_bytes: usize = DEFAULT_MAX_MASK_BYTES,
    max_set_by_bytes: usize = DEFAULT_MAX_SET_BY_BYTES,
    max_reason_bytes: usize = DEFAULT_MAX_REASON_BYTES,
    max_line_bytes: usize = DEFAULT_MAX_LINE_BYTES,
    max_server_bytes: usize = DEFAULT_MAX_SERVER_BYTES,
    max_requester_bytes: usize = DEFAULT_MAX_REQUESTER_BYTES,
    max_duration_digits: usize = DEFAULT_MAX_DURATION_DIGITS,

    /// Derive `Params` from the central policy limits (config-driven).
    /// `max_set_by_bytes` and `max_line_bytes` keep their defaults.
    pub fn fromLimits(limits: *const limits_config.Limits) Params {
        return .{
            .max_entries = limits.ircx_access_max_entries,
            .max_channel_bytes = limits.target_len_128,
            .max_mask_bytes = limits.ircx_access_mask_len,
            .max_reason_bytes = limits.ircx_access_reason_len,
            .max_server_bytes = limits.server_name_len,
            .max_requester_bytes = limits.nick_len,
            .max_duration_digits = limits.ircx_duration_digits,
        };
    }
};

pub const Level = enum {
    voice,
    host,
    owner,
    founder,
    grant,
    deny,

    pub fn token(self: Level) []const u8 {
        return switch (self) {
            .founder => "FOUNDER",
            .owner => "OWNER",
            .host => "HOST",
            .voice => "VOICE",
            .deny => "DENY",
            .grant => "GRANT",
        };
    }

    pub fn parse(raw: []const u8) ?Level {
        if (std.ascii.eqlIgnoreCase(raw, "FOUNDER")) return .founder;
        if (std.ascii.eqlIgnoreCase(raw, "OWNER")) return .owner;
        if (std.ascii.eqlIgnoreCase(raw, "HOST")) return .host;
        if (std.ascii.eqlIgnoreCase(raw, "VOICE")) return .voice;
        if (std.ascii.eqlIgnoreCase(raw, "DENY")) return .deny;
        if (std.ascii.eqlIgnoreCase(raw, "GRANT")) return .grant;
        return null;
    }

    pub fn precedence(self: Level) u8 {
        return switch (self) {
            .deny => 70,
            .founder => 60,
            .owner => 50,
            .host, .grant => 40,
            .voice => 30,
        };
    }
};

pub const AddRequest = struct {
    channel: []const u8,
    level: Level,
    mask: []const u8,
    timeout: ?u64 = null,
    reason: ?[]const u8 = null,
};

pub const DeleteRequest = struct {
    channel: []const u8,
    level: Level,
    mask: []const u8,
};

pub const Selector = struct {
    channel: []const u8,
    level: ?Level = null,
    mask: ?[]const u8 = null,
    /// Rows to skip before the first returned row, for `listPage`. Parsed from an
    /// optional trailing numeric token on `ACCESS <chan> LIST`; 0 (the default)
    /// is the first page and keeps the pre-pagination wire behavior.
    offset: usize = 0,

    fn matches(self: Selector, entry: Entry) bool {
        if (!std.ascii.eqlIgnoreCase(self.channel, entry.channel)) return false;
        if (self.level) |level| {
            if (level != entry.level) return false;
        }
        if (self.mask) |mask| {
            if (!std.ascii.eqlIgnoreCase(mask, entry.mask)) return false;
        }
        return true;
    }
};

/// `ACCESS <destination> COPY <source> [REPLACE]` — seed one channel's ACL from
/// another (a template channel, or inheritance from a parent). Distinct from a
/// per-entry ADD so the daemon can gate it on the destination's FOUNDER tier
/// rather than the per-level rank a single ADD needs.
pub const CopyRequest = struct {
    destination: []const u8,
    source: []const u8,
    mode: AccessStore.CopyMode = .merge,
};

pub const Request = union(enum) {
    add: AddRequest,
    delete: DeleteRequest,
    list: Selector,
    clear: Selector,
    copy: CopyRequest,
};

pub const EntryView = struct {
    channel: []const u8,
    level: Level,
    mask: []const u8,
    set_by: []const u8,
    duration: ?u64 = null,
    /// Actual absolute Unix-second expiry; null is permanent. This is not the
    /// original requested duration and is never reconstructed from it.
    expires_at: ?u64 = null,
    /// Hybrid logical clock of the write that produced this entry, and the node
    /// that authored it. Together they are the total order `applyRemote` resolves
    /// against; both are 0 on a store that has never stamped (a pure-local
    /// deployment or a test), which sorts below every real write.
    hlc: u64 = 0,
    origin_node: u64 = 0,
};

pub const ReplyContext = struct {
    server_name: []const u8,
    requester: []const u8,
};

/// One replicated ACCESS fact as it arrives from a mesh peer (see
/// `ircx_access_event.zig`). Slices borrow the frame bytes; `applyRemote` copies
/// anything it retains before returning.
pub const RemoteFact = struct {
    /// False is a TOMBSTONE: the entry is absent as of `hlc`.
    present: bool,
    channel: []const u8,
    level: Level,
    mask: []const u8,
    set_by: []const u8 = "",
    duration: ?u64 = null,
    hlc: u64,
    origin_node: u64,
    /// The author's self-contained origin signature when the fact arrived
    /// signed (`ircx_access_event.toRemoteFact`), else null. Retained opaque
    /// so the exact fact can be re-flooded; see `OriginProof`.
    origin_proof: ?OriginProof = null,
};

pub const origin_pubkey_len: usize = 32;
pub const origin_sig_len: usize = 64;

/// Opaque copy of an author's ACCESS origin signature (Ed25519 public key and
/// signature; see `ircx_access_event`). The store never verifies it: the
/// secured link verified the wire before `applyRemote`, and every re-flood is
/// verified again by the link before it leaves this node. It is retained only
/// on rows whose stored fields are EXACTLY the signed fields, so any node
/// holding a fact can re-flood that fact unchanged (`signedFacts`). That is
/// how an author that cold-restarted with an empty store re-learns the timed
/// rules it signed, at their original stamp and therefore at the same
/// anchored expiry as every other node. Fixed-width and inline: retaining it
/// never allocates.
pub const OriginProof = struct {
    pubkey: [origin_pubkey_len]u8,
    sig: [origin_sig_len]u8,
};

/// One retained origin-signed fact, borrowed from the store by
/// `AccessStore.signedFacts`. `ircx_access_event.fromSignedFact` rebuilds the
/// signed event from it. Valid until the next store mutation.
pub const SignedFact = struct {
    present: bool,
    channel: []const u8,
    level: Level,
    mask: []const u8,
    /// Empty for a delete marker, matching the signed delete transcript.
    set_by: []const u8,
    /// Null for a permanent write and for every delete marker.
    duration: ?u64,
    hlc: u64,
    origin_node: u64,
    proof: *const OriginProof,
};

/// What `applyRemote` did with a fact. Every outcome is a success — a `.stale`
/// fact is correct convergence behavior, not an error.
pub const ApplyOutcome = enum {
    /// The fact was newer and is now the stored state (added or updated).
    applied,
    /// A tombstone was newer than the local entry: the entry is gone and the
    /// marker is retained so a re-broadcast ADD cannot resurrect it.
    deleted,
    /// Local state already ranks at or above the fact's `(hlc, origin_node)`;
    /// nothing changed. This is the loop-breaker for re-broadcast facts.
    stale,
};

/// Total order over writes: HLC first, then the authoring node id as a
/// deterministic tie-break so two nodes that stamp the same HLC converge on the
/// same winner instead of oscillating.
fn ranksAbove(hlc_a: u64, node_a: u64, hlc_b: u64, node_b: u64) bool {
    if (hlc_a != hlc_b) return hlc_a > hlc_b;
    return node_a > node_b;
}

const Entry = struct {
    channel: []u8,
    level: Level,
    mask: []u8,
    set_by: []u8,
    /// Original requested timeout in seconds, echoed verbatim in ACCESS replies
    /// (kept for wire-display stability). A value of 0 or null means permanent.
    duration: ?u64,
    /// Absolute expiry as wall-clock unix seconds; null when the entry never
    /// expires. `anchoredExpiry(_, hlc, duration)`: a function of the signed
    /// write stamp, so every node stores the same instant for one fact.
    expires_at: ?u64,
    /// Write order stamp; see `EntryView.hlc`.
    hlc: u64 = 0,
    origin_node: u64 = 0,
    /// Origin signature of the remote write that produced this row, when the
    /// row's channel, level, mask, set_by, duration, hlc and origin are
    /// byte-for-byte the signed fields. Null for local writes (the daemon
    /// signs those itself) and for unsigned remote writes.
    origin_proof: ?OriginProof = null,

    fn view(self: *const Entry) EntryView {
        return .{
            .channel = self.channel,
            .level = self.level,
            .mask = self.mask,
            .set_by = self.set_by,
            .duration = self.duration,
            .expires_at = self.expires_at,
            .hlc = self.hlc,
            .origin_node = self.origin_node,
        };
    }
};

/// A retained delete marker. Only the identity triple plus the retracting write
/// stamp is kept — never the setter or reason, which the delete already dropped.
const Tombstone = struct {
    channel: []u8,
    level: Level,
    mask: []u8,
    hlc: u64,
    origin_node: u64,
    /// Store-clock second the marker was recorded, for TTL reclaim.
    recorded_at: u64,
    /// Origin signature of the signed remote DELETE that set this marker's
    /// stamp; null for local deletes, expiry markers, and lapsed timed ADDs
    /// (whose signed wire says `present`, not deleted).
    origin_proof: ?OriginProof = null,
};

/// Exact Helix custody uses these owned row types to rebuild the store without
/// replaying writes (which would change expiry, insertion order, and clocks).
pub const CheckpointEntry = Entry;
pub const CheckpointTombstone = Tombstone;

/// The store's live ADD and remote-apply paths use these same default bounds.
pub fn validateCheckpointIdentity(channel: []const u8, mask: []const u8) AccessError!void {
    try validateChannelWith(.{}, channel);
    try validateMaskWith(.{}, mask);
}

pub fn validateCheckpointSetBy(set_by: []const u8) AccessError!void {
    try validateSetByWith(.{}, set_by);
}

/// Absolute expiry for `duration` relative to `now` (wall-clock seconds). A
/// null or zero duration is permanent (no expiry). Saturating add avoids wrap.
fn computeExpiry(now: u64, duration: ?u64) ?u64 {
    const d = duration orelse return null;
    if (d == 0) return null;
    return now +| d;
}

/// Absolute expiry of a timed write, as a pure function of its signed
/// `(hlc, duration)` pair: `hlc / 1000 + duration`. `hlc` is the write stamp
/// from `nextHlc` (local) or a peer's `RemoteFact.hlc` (remote), wall-clock
/// milliseconds, so `hlc / 1000` is the stamp's wall-clock second.
///
/// Receive time never enters the result. A fact applied live, replayed late by
/// mesh anti-entropy, or first received by a cold-restarted node lands on the
/// SAME absolute instant on every node, which is what keeps timed ACCESS
/// restrictions mesh-wide consistent and restart-survivable. A receiver-side
/// `min(now, stamp)` clamp is deliberately absent: it would make a fact seen
/// within the author's clock lead expire earlier than the same fact replayed
/// after the lead, i.e. reintroduce receive-time divergence, while giving no
/// durable bound (a late receiver computes the unclamped value anyway). The
/// bound on a forward-skewed author is `AccessStore.max_future_hlc_skew_ms`,
/// enforced by `applyRemote` before this function sees a remote stamp. The
/// local author folds its own HLC lead out of the stored duration instead
/// (see `AccessStore.stampDuration`), so it agrees with every receiver.
///
/// `now_s == 0` is a clock-agnostic store (pure-local callers and tests) and
/// keeps the historical `computeExpiry(0, duration)` behavior.
fn anchoredExpiry(now_s: u64, hlc: u64, duration: ?u64) ?u64 {
    const d = duration orelse return null;
    if (d == 0) return null;
    if (now_s == 0) return computeExpiry(now_s, d);
    return (hlc / 1000) +| d;
}

fn compareFieldIgnoreCase(a: []const u8, b: []const u8) std.math.Order {
    const shared = @min(a.len, b.len);
    for (a[0..shared], b[0..shared]) |lhs, rhs| {
        const l = std.ascii.toLower(lhs);
        const r = std.ascii.toLower(rhs);
        if (l != r) return std.math.order(l, r);
    }
    if (a.len != b.len) return std.math.order(a.len, b.len);
    return std.mem.order(u8, a, b);
}

/// Deterministic sweep order: earliest expiry first, then row identity
/// (`channel`, `level`, `mask`), matching the store's identity triple.
fn expiryViewLess(lhs: EntryView, rhs: EntryView) bool {
    const lhs_at = lhs.expires_at orelse std.math.maxInt(u64);
    const rhs_at = rhs.expires_at orelse std.math.maxInt(u64);
    if (lhs_at != rhs_at) return lhs_at < rhs_at;
    switch (compareFieldIgnoreCase(lhs.channel, rhs.channel)) {
        .lt => return true,
        .gt => return false,
        .eq => {},
    }
    if (lhs.level != rhs.level) return @backingInt(lhs.level) < @backingInt(rhs.level);
    switch (compareFieldIgnoreCase(lhs.mask, rhs.mask)) {
        .lt => return true,
        .gt => return false,
        .eq => {},
    }
    switch (compareFieldIgnoreCase(lhs.set_by, rhs.set_by)) {
        .lt => return true,
        .gt => return false,
        .eq => {},
    }
    if (lhs.hlc != rhs.hlc) return lhs.hlc < rhs.hlc;
    return lhs.origin_node < rhs.origin_node;
}

/// Insert `view` into the sorted prefix `out[0..filled.*]`, keeping only the
/// earliest `out.len` rows; the row that falls off the end is discarded.
fn insertExpiryBounded(out: []EntryView, filled: *usize, view: EntryView) void {
    if (out.len == 0) return;
    var pos: usize = 0;
    while (pos < filled.* and !expiryViewLess(view, out[pos])) pos += 1;
    if (pos >= out.len) return;
    var end = @min(filled.*, out.len - 1);
    while (end > pos) : (end -= 1) out[end] = out[end - 1];
    out[pos] = view;
    if (filled.* < out.len) filled.* += 1;
}

pub const AccessStore = struct {
    allocator: std.mem.Allocator,
    entries: std.ArrayList(Entry) = .empty,
    /// Retained delete markers, ordered by insertion. See `Tombstone`.
    tombstones: std.ArrayList(Tombstone) = .empty,
    max_entries: usize = DEFAULT_MAX_ENTRIES,
    max_tombstones: usize = DEFAULT_MAX_TOMBSTONES,
    tombstone_ttl_seconds: u64 = DEFAULT_TOMBSTONE_TTL_SECONDS,
    /// Current wall-clock unix seconds, refreshed by the daemon before store
    /// reads/writes (see `handleAccess`/`onTimerTick`). Defaults to 0 so
    /// clock-agnostic callers/tests see timed entries as always-live.
    now_seconds: u64 = 0,
    /// This node's mesh short id, stamped onto local writes so a peer can
    /// tie-break two writes that share an HLC. 0 on a store with no node
    /// identity (single-node or test), which ranks below every identified node.
    local_node: u64 = 0,
    /// Monotonic hybrid logical clock. Advanced past both wall-clock time and
    /// every stamp the store has observed, so a local write always ranks above
    /// the remote facts it has already seen — the property that makes a local
    /// DELETE beat an in-flight re-broadcast of the ADD it retracts.
    hlc: u64 = 0,

    pub fn init(allocator: std.mem.Allocator) AccessStore {
        return .{ .allocator = allocator };
    }

    pub fn initWith(allocator: std.mem.Allocator, max_entries: usize) AccessStore {
        return .{ .allocator = allocator, .max_entries = max_entries };
    }

    /// Stamp the next local write. Monotonic even when the store clock stalls or
    /// steps backwards: the counter never returns a value it has already issued.
    fn nextHlc(self: *AccessStore) u64 {
        const wall = self.now_seconds *| 1000;
        // Saturating: a store restored with an extreme stamp must keep issuing
        // that stamp, never panic on overflow or wrap to ~0 (which would make
        // every future local write lose every LWW comparison).
        self.hlc = @max(self.hlc +| 1, wall);
        return self.hlc;
    }

    /// Fold an observed remote stamp into the local clock so a subsequent local
    /// write outranks it. Called for every fact `applyRemote` inspects, including
    /// stale ones — a stale fact still proves the peer's clock reached that value.
    fn observeHlc(self: *AccessStore, hlc_value: u64) void {
        self.hlc = @max(self.hlc, hlc_value);
    }

    /// Duration to store and replicate for a LOCAL timed write stamped
    /// `stamp`, so that `anchoredExpiry(stamp, result)` lands on the
    /// requested `now_seconds + duration` instead of `stamp_s + duration`.
    /// The two differ only when the local HLC leads the wall clock (it folded
    /// a peer stamp from up to `max_future_hlc_skew_ms` ahead, or issued more
    /// than 1000 stamps in one second); without this a 60-second local DENY
    /// could live minutes longer on every node. Never returns 0 for a timed
    /// write (0 means permanent): when the lead already covers the whole
    /// lifetime the write keeps the 1-second minimum, bounded by the lead.
    /// Permanent writes and clock-agnostic stores pass through unchanged.
    fn stampDuration(self: *const AccessStore, duration: ?u64, stamp: u64) ?u64 {
        const d = duration orelse return null;
        if (d == 0 or self.now_seconds == 0) return duration;
        const target = self.now_seconds +| d;
        const stamp_s = stamp / 1000;
        return if (target > stamp_s) target - stamp_s else 1;
    }

    /// True when `entry` carries an expiry that the store clock has passed.
    fn isExpiredAt(entry: Entry, now_seconds: u64) bool {
        const at = entry.expires_at orelse return false;
        return now_seconds >= at;
    }
    fn isExpired(self: *const AccessStore, entry: Entry) bool {
        return isExpiredAt(entry, self.now_seconds);
    }

    /// Drop every entry whose timeout has elapsed against the store clock,
    /// returning how many were removed. Called by the daemon on its timer tick;
    /// reads (`matchHostmask`/`list`) already skip expired entries, so this is a
    /// bounded-memory reclaim, not a correctness dependency. Each lapsed entry
    /// leaves a tombstone at its own write stamp: without one, a peer that
    /// retained the signed ADD wire could replay it after the lapse and the
    /// timed grant would resurrect with a fresh lifetime.
    pub fn pruneExpired(self: *AccessStore) usize {
        var removed_count: usize = 0;
        var idx: usize = 0;
        while (idx < self.entries.items.len) {
            if (self.isExpired(self.entries.items[idx])) {
                const removed = self.entries.orderedRemove(idx);
                self.recordTombstone(removed.channel, removed.level, removed.mask, removed.hlc, removed.origin_node, null) catch {};
                freeEntry(self.allocator, removed);
                removed_count += 1;
            } else {
                idx += 1;
            }
        }
        removed_count += self.pruneTombstones();
        return removed_count;
    }

    /// Drop delete markers older than the tombstone TTL. Safe because the TTL is
    /// far longer than any mesh convergence window: past it, no peer is still
    /// re-broadcasting the retracted ADD. A store with no clock (`now_seconds`
    /// 0) retains every marker rather than guessing.
    fn pruneTombstones(self: *AccessStore) usize {
        if (self.now_seconds == 0) return 0;
        var removed_count: usize = 0;
        var idx: usize = 0;
        while (idx < self.tombstones.items.len) {
            const marker = self.tombstones.items[idx];
            if (self.now_seconds -| marker.recorded_at >= self.tombstone_ttl_seconds) {
                const removed = self.tombstones.orderedRemove(idx);
                freeTombstone(self.allocator, removed);
                removed_count += 1;
            } else {
                idx += 1;
            }
        }
        return removed_count;
    }

    /// Result of `expirySweep`: bounded views into caller buffers plus the
    /// uncapped totals, so a caller can tell truncation from emptiness.
    pub const ExpirySweep = struct {
        /// Entries expiring in `(now_seconds, now_seconds + window_seconds]`.
        expiring: []const EntryView,
        /// Entries already expired at `now_seconds` (`expires_at <= now`).
        expired: []const EntryView,
        expiring_total: usize,
        expired_total: usize,
    };

    /// Pure expiry sweep for authorized reminders: classify every timed entry
    /// against an injected `now_seconds` without mutating the store, reading
    /// `self.now_seconds`, or pruning anything. Permanent entries are in
    /// neither list. Both lists are ordered by `expires_at`, then by row
    /// identity (`channel`, `level`, `mask`), and each is truncated to its
    /// caller buffer keeping the earliest rows in that order; the totals
    /// report the full counts. Edge rules match `isExpiredAt`: an expiry
    /// exactly at `now_seconds` is expired, and an expiry exactly at
    /// `now_seconds + window_seconds` (saturating) is still expiring.
    pub fn expirySweep(
        self: *const AccessStore,
        now_seconds: u64,
        window_seconds: u64,
        expiring_out: []EntryView,
        expired_out: []EntryView,
    ) ExpirySweep {
        const horizon = now_seconds +| window_seconds;
        var expiring_filled: usize = 0;
        var expired_filled: usize = 0;
        var expiring_total: usize = 0;
        var expired_total: usize = 0;
        for (self.entries.items) |*entry| {
            const at = entry.expires_at orelse continue;
            if (now_seconds >= at) {
                expired_total += 1;
                insertExpiryBounded(expired_out, &expired_filled, entry.view());
            } else if (at <= horizon) {
                expiring_total += 1;
                insertExpiryBounded(expiring_out, &expiring_filled, entry.view());
            }
        }
        return .{
            .expiring = expiring_out[0..expiring_filled],
            .expired = expired_out[0..expired_filled],
            .expiring_total = expiring_total,
            .expired_total = expired_total,
        };
    }

    /// Candidate rule for `previewMatch`: a not-yet-stored ACCESS entry.
    pub const PreviewRule = struct {
        channel: []const u8,
        level: Level,
        mask: []const u8,
        /// Requested lifetime in seconds; null or 0 is permanent.
        timeout: ?u64 = null,
        /// Second the candidate is (or would be) issued at, as the base for
        /// `computeExpiry`. Null means issued at the preview's `now_seconds`,
        /// so a fresh candidate is never already expired.
        issued_at: ?u64 = null,
    };

    /// One previewed subject, borrowing the caller's subject slice.
    pub const PreviewRow = struct {
        /// Representative subject in `nick!ident@host` form, exactly as the
        /// existing matcher consumes it (see `matchHostmaskWithCloakAt`).
        subject: []const u8,
        /// Pattern outcome from `cloak_match.match`, independent of expiry:
        /// an expired candidate still reports which subjects its mask would
        /// have matched, with `Preview.expired` carrying the expiry verdict.
        matches: bool,
    };

    /// Result of `previewMatch`: candidate expiry plus bounded rows.
    pub const Preview = struct {
        channel: []const u8,
        level: Level,
        mask: []const u8,
        /// Absolute expiry from `computeExpiry`; null is permanent.
        expires_at: ?u64,
        /// True when `expires_at` is at or before the injected `now_seconds`
        /// (the same `now >= expires_at` rule as `isExpiredAt`).
        expired: bool,
        /// Rows filled into the caller's buffer, in subject input order.
        rows: []const PreviewRow,
        /// Full subject count, so truncation by the caller cap is visible.
        subjects_total: usize,
        /// Matches across the full subject list, not just returned rows.
        matched_total: usize,
    };

    pub fn previewMatch(
        self: *const AccessStore,
        rule: PreviewRule,
        subjects: []const []const u8,
        now_seconds: u64,
        out: []PreviewRow,
    ) AccessError!Preview {
        return self.previewMatchWithCloak(rule, subjects, null, now_seconds, out);
    }

    /// Pure moderation-impact preview: report how a candidate rule would
    /// match representative subjects without mutating the store, reading
    /// `self.now_seconds`, stamping, or pruning. Matching reuses
    /// `cloak_match.match`, the matcher `matchHostmaskWithCloakAt` enforces
    /// with, and expiry reuses `computeExpiry` against `issued_at` (or
    /// `now_seconds` when unset). Returned rows keep subject input order
    /// and are truncated to `out.len`; totals cover the full subject list.
    pub fn previewMatchWithCloak(
        self: *const AccessStore,
        rule: PreviewRule,
        subjects: []const []const u8,
        ctx: ?cloak_match.Context,
        now_seconds: u64,
        out: []PreviewRow,
    ) AccessError!Preview {
        _ = self;
        try validateChannelWith(.{}, rule.channel);
        try validateMaskWith(.{}, rule.mask);
        for (subjects) |subject| try validateObservedHostmask(subject);

        const expires_at = computeExpiry(rule.issued_at orelse now_seconds, rule.timeout);
        var matched_total: usize = 0;
        var filled: usize = 0;
        for (subjects) |subject| {
            const matches = cloak_match.match(rule.mask, subject, ctx);
            if (matches) matched_total += 1;
            if (filled < out.len) {
                out[filled] = .{ .subject = subject, .matches = matches };
                filled += 1;
            }
        }
        return .{
            .channel = rule.channel,
            .level = rule.level,
            .mask = rule.mask,
            .expires_at = expires_at,
            .expired = if (expires_at) |at| now_seconds >= at else false,
            .rows = out[0..filled],
            .subjects_total = subjects.len,
            .matched_total = matched_total,
        };
    }

    pub const PrecedenceHint = enum {
        effective,
        duplicate_exact,
        shadowed_by_higher_level,

        pub fn token(self: PrecedenceHint) []const u8 {
            return switch (self) {
                .effective => "effective",
                .duplicate_exact => "duplicate_exact",
                .shadowed_by_higher_level => "shadowed_by_higher_level",
            };
        }
    };

    fn levelRank(level: Level) u8 {
        return switch (level) {
            .founder => 5,
            .owner => 4,
            .host => 3,
            .voice => 2,
            .grant => 1,
            .deny => 0,
        };
    }

    /// Read-only precedence hint comparing a proposed rule against live,
    /// non-expired entries for the exact `(channel, mask)` tuple (P08).
    pub fn previewPrecedence(
        self: *const AccessStore,
        channel: []const u8,
        level: Level,
        mask: []const u8,
        now_seconds: u64,
    ) PrecedenceHint {
        var exact_dup = false;
        var higher = false;
        for (self.entries.items) |entry| {
            if (!std.ascii.eqlIgnoreCase(entry.channel, channel)) continue;
            if (!std.ascii.eqlIgnoreCase(entry.mask, mask)) continue;
            if (entry.expires_at) |exp| {
                if (now_seconds >= exp) continue;
            }
            if (entry.level == level) {
                exact_dup = true;
            } else if (levelRank(entry.level) > levelRank(level)) {
                higher = true;
            }
        }
        if (exact_dup) return .duplicate_exact;
        if (higher) return .shadowed_by_higher_level;
        return .effective;
    }

    /// Snapshot the current live entry fields matching `(channel, level, mask)`
    /// into caller-owned fixed buffers for conflict-checked undo recording.
    pub fn snapshotEntry(self: *const AccessStore, channel: []const u8, level: Level, mask: []const u8) ?AccessUndoEntrySnapshot {
        const idx = self.findIndex(channel, level, mask) orelse return null;
        const entry = self.entries.items[idx];
        var snap = AccessUndoEntrySnapshot{
            .present = true,
            .duration = entry.duration,
        };
        const n = @min(entry.set_by.len, snap.set_by_buf.len);
        @memcpy(snap.set_by_buf[0..n], entry.set_by[0..n]);
        snap.set_by_len = @intCast(n);
        return snap;
    }

    pub fn deinit(self: *AccessStore) void {
        for (self.entries.items) |entry| freeEntry(self.allocator, entry);
        self.entries.deinit(self.allocator);
        for (self.tombstones.items) |marker| freeTombstone(self.allocator, marker);
        self.tombstones.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn add(
        self: *AccessStore,
        channel: []const u8,
        level: Level,
        mask: []const u8,
        set_by: []const u8,
        duration: ?u64,
    ) StoreError!void {
        try validateChannelWith(.{}, channel);
        try validateMaskWith(.{}, mask);
        try validateSetByWith(.{}, set_by);

        const stamp = self.nextHlc();
        try self.upsert(channel, level, mask, set_by, self.stampDuration(duration, stamp), stamp, self.local_node, null);
        // A local ADD is an explicit re-grant: retire any marker that would make
        // the store treat this very entry as already-deleted.
        self.dropTombstone(channel, level, mask);
    }

    /// Add or replace an entry at a caller-chosen write stamp. Shared by the
    /// local `add` path and `applyRemote`; the caller owns rank resolution.
    /// `proof` (null for local writes) replaces the row's retained origin
    /// signature. Every allocation precedes the first mutation, so failure
    /// leaves an existing row byte-identical.
    fn upsert(
        self: *AccessStore,
        channel: []const u8,
        level: Level,
        mask: []const u8,
        set_by: []const u8,
        duration: ?u64,
        hlc_value: u64,
        origin_node: u64,
        proof: ?OriginProof,
    ) StoreError!void {
        if (self.findIndex(channel, level, mask)) |idx| {
            const row = &self.entries.items[idx];
            // A signed write adopts the exact identity bytes it signed (rows
            // match case-insensitively), so its retained proof rebuilds the
            // same fact instead of one that fails origin verification.
            const adopt = proof != null and !(std.mem.eql(u8, row.channel, channel) and std.mem.eql(u8, row.mask, mask));
            const channel_copy: ?[]u8 = if (adopt) try self.allocator.dupe(u8, channel) else null;
            errdefer if (channel_copy) |bytes| self.allocator.free(bytes);
            const mask_copy: ?[]u8 = if (adopt) try self.allocator.dupe(u8, mask) else null;
            errdefer if (mask_copy) |bytes| self.allocator.free(bytes);
            const set_by_copy = try self.allocator.dupe(u8, set_by);
            if (channel_copy) |bytes| {
                self.allocator.free(row.channel);
                row.channel = bytes;
            }
            if (mask_copy) |bytes| {
                self.allocator.free(row.mask);
                row.mask = bytes;
            }
            self.allocator.free(row.set_by);
            row.set_by = set_by_copy;
            row.duration = duration;
            row.expires_at = anchoredExpiry(self.now_seconds, hlc_value, duration);
            row.hlc = hlc_value;
            row.origin_node = origin_node;
            row.origin_proof = proof;
            return;
        }

        if (self.entries.items.len >= self.max_entries) return error.TooManyEntries;

        const channel_copy = try self.allocator.dupe(u8, channel);
        errdefer self.allocator.free(channel_copy);
        const mask_copy = try self.allocator.dupe(u8, mask);
        errdefer self.allocator.free(mask_copy);
        const set_by_copy = try self.allocator.dupe(u8, set_by);
        errdefer self.allocator.free(set_by_copy);

        try self.entries.append(self.allocator, .{
            .channel = channel_copy,
            .level = level,
            .mask = mask_copy,
            .set_by = set_by_copy,
            .duration = duration,
            .expires_at = anchoredExpiry(self.now_seconds, hlc_value, duration),
            .hlc = hlc_value,
            .origin_node = origin_node,
            .origin_proof = proof,
        });
    }

    pub fn remove(self: *AccessStore, channel: []const u8, level: Level, mask: []const u8) AccessError!bool {
        try validateChannelWith(.{}, channel);
        try validateMaskWith(.{}, mask);

        const stamp = self.nextHlc();
        const idx = self.findIndex(channel, level, mask) orelse {
            // Tombstone even a miss: the ADD this retracts may still be in
            // flight from a peer, and only a marker can outrank its arrival.
            self.recordTombstone(channel, level, mask, stamp, self.local_node, null) catch {};
            return false;
        };
        // Marker attempt precedes removal (best-effort: a local operator
        // delete still proceeds under OOM, but the common path records the
        // tombstone while the entry is intact).
        self.recordTombstone(channel, level, mask, stamp, self.local_node, null) catch {};
        const removed = self.entries.orderedRemove(idx);
        freeEntry(self.allocator, removed);
        return true;
    }

    pub fn clear(self: *AccessStore, selector: Selector) AccessError!usize {
        try validateSelectorWith(.{}, selector);

        const stamp = self.nextHlc();
        var removed_count: usize = 0;
        var idx: usize = 0;
        while (idx < self.entries.items.len) {
            if (selector.matches(self.entries.items[idx])) {
                const entry = self.entries.items[idx];
                self.recordTombstone(entry.channel, entry.level, entry.mask, stamp, self.local_node, null) catch {};
                const removed = self.entries.orderedRemove(idx);
                freeEntry(self.allocator, removed);
                removed_count += 1;
            } else {
                idx += 1;
            }
        }
        return removed_count;
    }

    /// How far a remote fact's HLC (wall-clock milliseconds plus a per-write
    /// counter, see `nextHlc`) may run ahead of this store's wall clock.
    /// Matches the mesh-wide future-skew budget so a peer the rest of the
    /// mesh accepts is not singled out here.
    pub const max_future_hlc_skew_ms: u64 = 5 * 60 * 1000;

    /// Converge one replicated fact from a mesh peer. Last-writer-wins over
    /// `(hlc, origin_node)`, with delete markers so a re-broadcast ADD cannot
    /// resurrect a revoked grant. Returns what it did; a `.stale` fact is normal
    /// (that is how a re-broadcast loop terminates), never an error.
    ///
    /// Field bounds are enforced here too, not just at the codec: a peer is
    /// untrusted input, and this is the last gate before the fact reaches memory.
    pub fn applyRemote(self: *AccessStore, fact: RemoteFact) StoreError!ApplyOutcome {
        try validateChannelWith(.{}, fact.channel);
        try validateMaskWith(.{}, fact.mask);
        if (fact.present) try validateSetByWith(.{}, fact.set_by);

        // Freshness window, enforced before the stamp can fold into the local
        // clock. A self-signed fact needs only its author's key, so without a
        // bound one peer could stamp `maxInt(u64)`, poison every receiver's
        // clock, and make its grant outrank every future write forever. A
        // clock-agnostic store (`now_seconds` 0) keeps the historical
        // unbounded behavior for pure-local callers and tests.
        var origin_lapsed = false;
        if (self.now_seconds != 0) {
            const now_ms = self.now_seconds *| 1000;
            if (fact.hlc > now_ms +| max_future_hlc_skew_ms) return error.FutureHlc;
            // A timed grant whose lifetime already lapsed must not
            // resurrect with a fresh local lifetime on replay.
            // `anchoredExpiry` derives the SAME absolute expiry every node
            // stores for this fact, so the lapse test here is exactly the
            // `isExpiredAt` test a node holding it live would apply now: no
            // extra skew slack, so a lapsed fact is never (re)admitted as
            // live. The fact still carries rank: below, a lapsed timed ADD
            // that outranks the stored state converges as a tombstone at its
            // own stamp instead of being dropped, which would leave a
            // superseded predecessor grant live forever on this receiver.
            if (fact.present) {
                if (anchoredExpiry(self.now_seconds, fact.hlc, fact.duration)) |anchored_at| {
                    if (self.now_seconds >= anchored_at) origin_lapsed = true;
                }
            }
        }

        self.observeHlc(fact.hlc);

        // Retain the origin signature only where the stored row reproduces
        // the signed fields exactly. A marker keeps no set_by/duration, so a
        // signed DELETE carrying either (never minted by this daemon) and a
        // lapsed timed ADD (signed as present) leave an unsigned marker.
        const entry_proof: ?OriginProof = if (fact.present) fact.origin_proof else null;
        const marker_proof: ?OriginProof = if (!fact.present and fact.set_by.len == 0 and fact.duration == null)
            fact.origin_proof
        else
            null;

        if (self.findTombstone(fact.channel, fact.level, fact.mask)) |marker| {
            // A tombstone at or above the fact's rank wins: the entry stays gone.
            if (!ranksAbove(fact.hlc, fact.origin_node, marker.hlc, marker.origin_node)) return .stale;
        }

        if (self.findIndex(fact.channel, fact.level, fact.mask)) |idx| {
            const current = self.entries.items[idx];
            if (!ranksAbove(fact.hlc, fact.origin_node, current.hlc, current.origin_node)) return .stale;
            if (!fact.present or origin_lapsed) {
                // Tombstone FIRST: if recording it fails, the entry is still
                // present and unmodified, so the caller can retry the same
                // fact without a leaked entry or a delete that applied
                // locally but left no marker against re-broadcast.
                try self.recordTombstone(fact.channel, fact.level, fact.mask, fact.hlc, fact.origin_node, marker_proof);
                const removed = self.entries.orderedRemove(idx);
                freeEntry(self.allocator, removed);
                return .deleted;
            }
        } else if (!fact.present or origin_lapsed) {
            try self.recordTombstone(fact.channel, fact.level, fact.mask, fact.hlc, fact.origin_node, marker_proof);
            return .deleted;
        }

        try self.upsert(
            fact.channel,
            fact.level,
            fact.mask,
            fact.set_by,
            fact.duration,
            fact.hlc,
            fact.origin_node,
            entry_proof,
        );
        self.dropTombstone(fact.channel, fact.level, fact.mask);
        return .applied;
    }

    /// Borrowing iterator over every retained origin-signed fact; see
    /// `signedFacts`.
    pub const SignedFactIterator = struct {
        store: *const AccessStore,
        now_seconds: u64,
        entry_idx: usize = 0,
        tombstone_idx: usize = 0,

        pub fn next(self: *SignedFactIterator) ?SignedFact {
            const entries = self.store.entries.items;
            while (self.entry_idx < entries.len) {
                const entry = &entries[self.entry_idx];
                self.entry_idx += 1;
                const proof = if (entry.origin_proof) |*p| p else continue;
                if (isExpiredAt(entry.*, self.now_seconds)) continue;
                return .{
                    .present = true,
                    .channel = entry.channel,
                    .level = entry.level,
                    .mask = entry.mask,
                    .set_by = entry.set_by,
                    .duration = entry.duration,
                    .hlc = entry.hlc,
                    .origin_node = entry.origin_node,
                    .proof = proof,
                };
            }
            const markers = self.store.tombstones.items;
            while (self.tombstone_idx < markers.len) {
                const marker = &markers[self.tombstone_idx];
                self.tombstone_idx += 1;
                const proof = if (marker.origin_proof) |*p| p else continue;
                return .{
                    .present = false,
                    .channel = marker.channel,
                    .level = marker.level,
                    .mask = marker.mask,
                    .set_by = "",
                    .duration = null,
                    .hlc = marker.hlc,
                    .origin_node = marker.origin_node,
                    .proof = proof,
                };
            }
            return null;
        }
    };

    /// Every retained origin-signed fact a peer burst can re-flood unchanged:
    /// rows still live at `now_seconds` first, then delete markers, in store
    /// order. Lapsed timed rows are skipped (a receiver would only tombstone
    /// them). Facts authored by this node are included when they came back
    /// signed; the daemon's own re-signing burst already covers its local
    /// writes, so callers normally skip `origin_node == local_node`.
    /// Borrowed: do not mutate the store while iterating.
    pub fn signedFacts(self: *const AccessStore, now_seconds: u64) SignedFactIterator {
        return .{ .store = self, .now_seconds = now_seconds };
    }

    /// Re-derive every timed row's `expires_at` from its own `(hlc, duration)`
    /// via `anchoredExpiry`, returning how many rows changed. Rows written by
    /// this binary already satisfy it, so the call is idempotent. Run it after
    /// adopting rows written by an older binary that anchored expiry to
    /// arrival time (Helix `access_checkpoint` version 1 capsules): without
    /// it such a node keeps an expiry that differs from what cold-started or
    /// upgraded peers compute for the same signed fact. Every row converges
    /// on the mesh-wide instant, including this node's own legacy rows, whose
    /// signed `(hlc, duration)` peers already replay. A row can become
    /// expired; reads already skip it and `pruneExpired` tombstones it.
    /// Allocation-free and infallible, so it is safe inside a transactional
    /// adopt after the staged decode. A clock-agnostic store (`now_seconds`
    /// 0) is left unchanged; refresh the clock first.
    pub fn reanchorTimedExpiries(self: *AccessStore) usize {
        if (self.now_seconds == 0) return 0;
        var changed: usize = 0;
        for (self.entries.items) |*entry| {
            const anchored = anchoredExpiry(self.now_seconds, entry.hlc, entry.duration);
            if (anchored == entry.expires_at) continue;
            entry.expires_at = anchored;
            changed += 1;
        }
        return changed;
    }

    /// Snapshot the write stamp the store would replicate for one entry, so the
    /// daemon can frame an `ircx_access_event` after a local mutation.
    pub fn lastStamp(self: *const AccessStore) struct { hlc: u64, origin_node: u64 } {
        return .{ .hlc = self.hlc, .origin_node = self.local_node };
    }

    fn findTombstone(self: *const AccessStore, channel: []const u8, level: Level, mask: []const u8) ?Tombstone {
        for (self.tombstones.items) |marker| {
            if (marker.level == level and
                std.ascii.eqlIgnoreCase(marker.channel, channel) and
                std.ascii.eqlIgnoreCase(marker.mask, mask))
            {
                return marker;
            }
        }
        return null;
    }

    /// Record or raise the delete marker for one identity. `proof` (null for
    /// every local marker) replaces the marker's retained origin signature
    /// when the stamp is raised. Every allocation precedes the first
    /// mutation, so failure leaves the marker set unchanged.
    fn recordTombstone(
        self: *AccessStore,
        channel: []const u8,
        level: Level,
        mask: []const u8,
        hlc_value: u64,
        origin_node: u64,
        proof: ?OriginProof,
    ) StoreError!void {
        for (self.tombstones.items) |*marker| {
            if (marker.level == level and
                std.ascii.eqlIgnoreCase(marker.channel, channel) and
                std.ascii.eqlIgnoreCase(marker.mask, mask))
            {
                if (!ranksAbove(hlc_value, origin_node, marker.hlc, marker.origin_node)) return;
                // Same identity-byte adoption as `upsert`, for the same reason.
                const adopt = proof != null and !(std.mem.eql(u8, marker.channel, channel) and std.mem.eql(u8, marker.mask, mask));
                const channel_copy: ?[]u8 = if (adopt) try self.allocator.dupe(u8, channel) else null;
                errdefer if (channel_copy) |bytes| self.allocator.free(bytes);
                const mask_copy: ?[]u8 = if (adopt) try self.allocator.dupe(u8, mask) else null;
                if (channel_copy) |bytes| {
                    self.allocator.free(marker.channel);
                    marker.channel = bytes;
                }
                if (mask_copy) |bytes| {
                    self.allocator.free(marker.mask);
                    marker.mask = bytes;
                }
                marker.hlc = hlc_value;
                marker.origin_node = origin_node;
                marker.recorded_at = self.now_seconds;
                marker.origin_proof = proof;
                return;
            }
        }

        if (self.max_tombstones == 0) return error.TooManyEntries;
        // Allocate everything before evicting: an allocation failure must not
        // lose an existing delete marker (applyRemote is failure-atomic).
        const channel_copy = try self.allocator.dupe(u8, channel);
        errdefer self.allocator.free(channel_copy);
        const mask_copy = try self.allocator.dupe(u8, mask);
        errdefer self.allocator.free(mask_copy);
        try self.tombstones.ensureUnusedCapacity(self.allocator, 1);

        if (self.tombstones.items.len >= self.max_tombstones) self.evictOldestTombstone();
        if (self.tombstones.items.len >= self.max_tombstones) return error.TooManyEntries;

        self.tombstones.appendAssumeCapacity(.{
            .channel = channel_copy,
            .level = level,
            .mask = mask_copy,
            .hlc = hlc_value,
            .origin_node = origin_node,
            .recorded_at = self.now_seconds,
            .origin_proof = proof,
        });
    }

    /// Evict the lowest-ranked marker when the tombstone budget is full. The
    /// oldest write is the one whose ADD is least likely to still be in flight.
    fn evictOldestTombstone(self: *AccessStore) void {
        if (self.tombstones.items.len == 0) return;
        var victim: usize = 0;
        for (self.tombstones.items, 0..) |marker, idx| {
            const lowest = self.tombstones.items[victim];
            if (ranksAbove(lowest.hlc, lowest.origin_node, marker.hlc, marker.origin_node)) victim = idx;
        }
        const removed = self.tombstones.orderedRemove(victim);
        freeTombstone(self.allocator, removed);
    }

    fn dropTombstone(self: *AccessStore, channel: []const u8, level: Level, mask: []const u8) void {
        for (self.tombstones.items, 0..) |marker, idx| {
            if (marker.level == level and
                std.ascii.eqlIgnoreCase(marker.channel, channel) and
                std.ascii.eqlIgnoreCase(marker.mask, mask))
            {
                const removed = self.tombstones.orderedRemove(idx);
                freeTombstone(self.allocator, removed);
                return;
            }
        }
    }

    pub fn tombstoneCount(self: *const AccessStore) usize {
        return self.tombstones.items.len;
    }

    pub fn list(self: *const AccessStore, channel: []const u8, out: []EntryView) AccessError![]const EntryView {
        return self.listMatching(.{ .channel = channel }, out);
    }

    pub fn listMatching(self: *const AccessStore, selector: Selector, out: []EntryView) AccessError![]const EntryView {
        try validateSelectorWith(.{}, selector);

        var count: usize = 0;
        for (self.entries.items) |*entry| {
            if (self.isExpired(entry.*)) continue;
            if (!selector.matches(entry.*)) continue;
            if (count >= out.len) return error.OutputTooSmall;
            out[count] = entry.view();
            count += 1;
        }
        return out[0..count];
    }

    /// One page of `listPage` results.
    pub const Page = struct {
        /// Rows filled into the caller's buffer, in stable store order.
        rows: []const EntryView,
        /// Offset to pass for the next page, or null when this page is the last.
        /// Never equal to the requested offset, so a paging caller cannot loop.
        next_offset: ?usize,
        /// Total matching entries, so a client can render "1-64 of 210" without
        /// walking every page.
        total: usize,
    };

    /// Page through matching entries instead of demanding a buffer sized for the
    /// whole ACL. Unlike `listMatching`, a buffer smaller than the match set is
    /// NOT an error: this fills what fits and reports where to resume.
    ///
    /// `listMatching` returns `error.OutputTooSmall` when the ACL outgrows the
    /// caller's array, and the historical daemon call site turned that error into
    /// an EMPTY reply — a full ACL rendering as no entries at all. Paging removes
    /// that cliff. Ordering is store insertion order, kept stable by the ordered
    /// (never swap) removals above, so a page boundary cannot skip or duplicate
    /// an entry across calls in the absence of a concurrent mutation.
    pub fn listPage(
        self: *const AccessStore,
        selector: Selector,
        offset: usize,
        out: []EntryView,
    ) AccessError!Page {
        try validateSelectorWith(.{}, selector);

        var matched: usize = 0;
        var filled: usize = 0;
        var next_offset: ?usize = null;
        for (self.entries.items) |*entry| {
            if (self.isExpired(entry.*)) continue;
            if (!selector.matches(entry.*)) continue;
            const position = matched;
            matched += 1;
            if (position < offset) continue;
            if (filled < out.len) {
                out[filled] = entry.view();
                filled += 1;
            } else if (next_offset == null) {
                next_offset = offset + filled;
            }
        }

        return .{ .rows = out[0..filled], .next_offset = next_offset, .total = matched };
    }

    /// How a template copy treats entries already present on the destination.
    pub const CopyMode = enum {
        /// Keep existing destination entries; add only levels/masks not there.
        merge,
        /// Clear the destination's ACL first, then copy. The clear tombstones
        /// what it drops, so the removals replicate like any other delete.
        replace,
    };

    pub const CopyResult = struct {
        copied: usize,
        /// Entries dropped by a `.replace` clear before copying.
        removed: usize,
    };

    /// Copy `source`'s live ACL onto `destination` — the primitive behind
    /// template channels and per-channel ACL inheritance.
    ///
    /// Copied entries are stamped with fresh local write stamps, so they
    /// replicate as this node's own facts rather than forging the source
    /// author's origin. Timed entries carry their remaining lifetime, not the
    /// original duration, so a copy cannot silently extend a grant. Refuses
    /// (`error.TooManyEntries`) before writing anything if the destination would
    /// exceed `max_entries`, so a partial ACL is never left behind.
    pub fn copyFrom(
        self: *AccessStore,
        destination: []const u8,
        source: []const u8,
        mode: CopyMode,
    ) StoreError!CopyResult {
        try validateChannelWith(.{}, destination);
        try validateChannelWith(.{}, source);
        if (std.ascii.eqlIgnoreCase(destination, source)) return error.InvalidChannel;

        const removed = switch (mode) {
            .replace => try self.clear(.{ .channel = destination }),
            .merge => 0,
        };

        // Count the copy up front: the destination must fit the whole template or
        // the operator gets a refusal, not a truncated ACL.
        var incoming: usize = 0;
        for (self.entries.items) |*entry| {
            if (self.isExpired(entry.*)) continue;
            if (!std.ascii.eqlIgnoreCase(entry.channel, source)) continue;
            if (self.findIndex(destination, entry.level, entry.mask) != null) continue;
            incoming += 1;
        }
        if (self.entries.items.len + incoming > self.max_entries) return error.TooManyEntries;

        // `upsert` may grow `entries`, invalidating every pointer into it, so the
        // source rows are snapshotted into owned copies before any write.
        var staged: std.ArrayList(Entry) = .empty;
        defer {
            for (staged.items) |row| freeEntry(self.allocator, row);
            staged.deinit(self.allocator);
        }
        for (self.entries.items) |*entry| {
            if (self.isExpired(entry.*)) continue;
            if (!std.ascii.eqlIgnoreCase(entry.channel, source)) continue;
            const mask_copy = try self.allocator.dupe(u8, entry.mask);
            errdefer self.allocator.free(mask_copy);
            const set_by_copy = try self.allocator.dupe(u8, entry.set_by);
            errdefer self.allocator.free(set_by_copy);
            const channel_copy = try self.allocator.dupe(u8, destination);
            errdefer self.allocator.free(channel_copy);
            try staged.append(self.allocator, .{
                .channel = channel_copy,
                .level = entry.level,
                .mask = mask_copy,
                .set_by = set_by_copy,
                .duration = self.remainingDuration(entry.*),
                .expires_at = entry.expires_at,
            });
        }

        var copied: usize = 0;
        for (staged.items) |row| {
            const stamp = self.nextHlc();
            try self.upsert(destination, row.level, row.mask, row.set_by, self.stampDuration(row.duration, stamp), stamp, self.local_node, null);
            self.dropTombstone(destination, row.level, row.mask);
            copied += 1;
        }

        return .{ .copied = copied, .removed = removed };
    }

    /// Remaining lifetime of a timed entry against the store clock. A permanent
    /// entry stays permanent; an entry whose clock is unknown keeps its original
    /// duration rather than being silently made permanent.
    fn remainingDuration(self: *const AccessStore, entry: Entry) ?u64 {
        const expires_at = entry.expires_at orelse return null;
        if (self.now_seconds == 0) return entry.duration;
        if (expires_at <= self.now_seconds) return 1;
        return expires_at - self.now_seconds;
    }

    pub fn matchHostmask(self: *const AccessStore, channel: []const u8, hostmask: []const u8) AccessError!?EntryView {
        return self.matchHostmaskWithCloak(channel, hostmask, null);
    }

    pub fn matchHostmaskWithCloak(self: *const AccessStore, channel: []const u8, hostmask: []const u8, ctx: ?cloak_match.Context) AccessError!?EntryView {
        return self.matchHostmaskWithCloakAt(channel, hostmask, ctx, self.now_seconds);
    }

    /// Read-only effective lookup at the same authoritative clock snapshot as
    /// enforcement, without refreshing the store clock or pruning any row.
    pub fn matchHostmaskWithCloakAt(self: *const AccessStore, channel: []const u8, hostmask: []const u8, ctx: ?cloak_match.Context, now_seconds: u64) AccessError!?EntryView {
        try validateChannelWith(.{}, channel);
        try validateObservedHostmask(hostmask);

        var best: ?*const Entry = null;
        for (self.entries.items) |*entry| {
            if (isExpiredAt(entry.*, now_seconds)) continue;
            if (!std.ascii.eqlIgnoreCase(entry.channel, channel)) continue;
            if (!cloak_match.match(entry.mask, hostmask, ctx)) continue;
            if (best == null or entry.level.precedence() > best.?.level.precedence()) {
                best = entry;
            }
        }

        if (best) |entry| return entry.view();
        return null;
    }

    fn findIndex(self: *const AccessStore, channel: []const u8, level: Level, mask: []const u8) ?usize {
        for (self.entries.items, 0..) |entry, idx| {
            if (entry.level == level and
                std.ascii.eqlIgnoreCase(entry.channel, channel) and
                std.ascii.eqlIgnoreCase(entry.mask, mask))
            {
                return idx;
            }
        }
        return null;
    }
};

const Subcommand = enum {
    add,
    delete,
    list,
    clear,
    copy,

    fn parse(raw: []const u8) ?Subcommand {
        if (std.ascii.eqlIgnoreCase(raw, "ADD")) return .add;
        if (std.ascii.eqlIgnoreCase(raw, "DEL") or std.ascii.eqlIgnoreCase(raw, "DELETE")) return .delete;
        if (std.ascii.eqlIgnoreCase(raw, "LIST")) return .list;
        if (std.ascii.eqlIgnoreCase(raw, "CLEAR")) return .clear;
        if (std.ascii.eqlIgnoreCase(raw, "COPY") or std.ascii.eqlIgnoreCase(raw, "INHERIT")) return .copy;
        return null;
    }
};

pub fn parse(params: []const []const u8) AccessError!Request {
    return parseWith(.{}, params);
}

pub fn parseWith(comptime limits: Params, params: []const []const u8) AccessError!Request {
    if (params.len == 0) return error.MissingChannel;
    const channel = params[0];
    try validateChannelWith(limits, channel);

    if (params.len == 1) return error.MissingSubcommand;
    const subcommand = Subcommand.parse(params[1]) orelse return error.InvalidSubcommand;
    const tail = params[2..];

    return switch (subcommand) {
        .add => .{ .add = try parseAddWith(limits, channel, tail) },
        .delete => .{ .delete = try parseDeleteWith(limits, channel, tail) },
        .list => .{ .list = try parseListSelectorWith(limits, channel, tail) },
        .clear => .{ .clear = try parseSelectorWith(limits, channel, tail) },
        .copy => .{ .copy = try parseCopyWith(limits, channel, tail) },
    };
}

pub fn buildAccessStart(out: []u8, ctx: ReplyContext, channel: []const u8) AccessError![]const u8 {
    try validateContextWith(.{}, ctx);
    try validateChannelWith(.{}, channel);

    var b = LineBuilder.init(out, DEFAULT_MAX_LINE_BYTES);
    try b.numericPrefix(RPL_ACCESSSTART, ctx.server_name, ctx.requester);
    try b.spaceParam(channel);
    try b.spaceTrailing("ACCESS list begins");
    try b.crlf();
    return b.slice();
}

pub fn buildAccessEntry(out: []u8, ctx: ReplyContext, entry: EntryView) AccessError![]const u8 {
    try validateContextWith(.{}, ctx);
    try validateEntryViewWith(.{}, entry);

    var b = LineBuilder.init(out, DEFAULT_MAX_LINE_BYTES);
    try b.numericPrefix(RPL_ACCESSENTRY, ctx.server_name, ctx.requester);
    try appendEntryFields(&b, entry);
    try b.crlf();
    return b.slice();
}

pub fn buildAccessEnd(out: []u8, ctx: ReplyContext, channel: []const u8) AccessError![]const u8 {
    try validateContextWith(.{}, ctx);
    try validateChannelWith(.{}, channel);

    var b = LineBuilder.init(out, DEFAULT_MAX_LINE_BYTES);
    try b.numericPrefix(RPL_ACCESSEND, ctx.server_name, ctx.requester);
    try b.spaceParam(channel);
    try b.spaceTrailing("End of ACCESS list");
    try b.crlf();
    return b.slice();
}

pub fn buildAccessAdd(out: []u8, ctx: ReplyContext, entry: EntryView) AccessError![]const u8 {
    try validateContextWith(.{}, ctx);
    try validateEntryViewWith(.{}, entry);

    var b = LineBuilder.init(out, DEFAULT_MAX_LINE_BYTES);
    try b.numericPrefix(RPL_ACCESSADD, ctx.server_name, ctx.requester);
    try b.spaceParam(entry.channel);
    try b.spaceParam(entry.level.token());
    try b.spaceParam(entry.mask);
    try b.spaceTrailing("ACCESS entry added");
    try b.crlf();
    return b.slice();
}

pub fn buildAccessDelete(out: []u8, ctx: ReplyContext, entry: DeleteRequest) AccessError![]const u8 {
    try validateContextWith(.{}, ctx);
    try validateChannelWith(.{}, entry.channel);
    try validateMaskWith(.{}, entry.mask);

    var b = LineBuilder.init(out, DEFAULT_MAX_LINE_BYTES);
    try b.numericPrefix(RPL_ACCESSDELETE, ctx.server_name, ctx.requester);
    try b.spaceParam(entry.channel);
    try b.spaceParam(entry.level.token());
    try b.spaceParam(entry.mask);
    try b.spaceTrailing("ACCESS entry deleted");
    try b.crlf();
    return b.slice();
}

fn parseAddWith(comptime limits: Params, channel: []const u8, params: []const []const u8) AccessError!AddRequest {
    if (params.len == 0) return error.MissingLevel;
    if (params.len == 1) return error.MissingMask;
    if (params.len > 4) return error.TooManyParameters;

    const level = Level.parse(params[0]) orelse return error.InvalidLevel;
    const mask = params[1];
    try validateMaskWith(limits, mask);

    var request = AddRequest{ .channel = channel, .level = level, .mask = mask };
    if (params.len >= 3) {
        if (params[2].len > 0 and params[2][0] == ':') {
            if (params.len > 3) return error.TooManyParameters;
            request.reason = try parseReasonWith(limits, params[2]);
        } else {
            request.timeout = try parseDurationWith(limits, params[2]);
        }
    }
    if (params.len == 4) request.reason = try parseReasonWith(limits, params[3]);
    return request;
}

fn parseDeleteWith(comptime limits: Params, channel: []const u8, params: []const []const u8) AccessError!DeleteRequest {
    if (params.len == 0) return error.MissingLevel;
    if (params.len == 1) return error.MissingMask;
    if (params.len > 2) return error.TooManyParameters;

    const level = Level.parse(params[0]) orelse return error.InvalidLevel;
    const mask = params[1];
    try validateMaskWith(limits, mask);
    return .{ .channel = channel, .level = level, .mask = mask };
}

fn parseSelectorWith(comptime limits: Params, channel: []const u8, params: []const []const u8) AccessError!Selector {
    if (params.len > 2) return error.TooManyParameters;

    var selector = Selector{ .channel = channel };
    if (params.len >= 1) {
        selector.level = Level.parse(params[0]) orelse return error.InvalidLevel;
    }
    if (params.len == 2) {
        try validateMaskWith(limits, params[1]);
        selector.mask = params[1];
    }
    return selector;
}

/// `ACCESS <chan> LIST [level] [mask] [offset]` — `parseSelectorWith` plus the
/// optional trailing page offset. The offset is only recognized as the LAST
/// token and only when it is all digits, so a numeric-looking MASK (a bare
/// `*!*@1234` is not all digits) is never mistaken for a page cursor. No `Level`
/// token is numeric (FOUNDER/OWNER/HOST/VOICE/DENY/GRANT), so a lone all-digits
/// token is unambiguously a cursor — `ACCESS #c LIST 64` pages an unfiltered
/// list, which is the form a paging client actually needs.
fn parseListSelectorWith(comptime limits: Params, channel: []const u8, params: []const []const u8) AccessError!Selector {
    if (params.len == 0) return .{ .channel = channel };
    if (params.len > 3) return error.TooManyParameters;

    const last = params[params.len - 1];
    if (isAllDigits(last)) {
        var selector = try parseSelectorWith(limits, channel, params[0 .. params.len - 1]);
        selector.offset = try parseOffsetWith(limits, last);
        return selector;
    }
    if (params.len > 2) return error.TooManyParameters;
    return parseSelectorWith(limits, channel, params);
}

fn isAllDigits(raw: []const u8) bool {
    if (raw.len == 0) return false;
    for (raw) |byte| {
        if (byte < '0' or byte > '9') return false;
    }
    return true;
}

/// Bounded page offset. Digit-count capped like every other numeric parameter so
/// a hostile client cannot feed an unbounded token, and range-capped to the
/// store's entry ceiling: an offset past the largest possible ACL is a client
/// error, not a silently empty page.
fn parseOffsetWith(comptime limits: Params, raw: []const u8) AccessError!usize {
    if (raw.len == 0 or raw.len > limits.max_duration_digits) return error.InvalidDuration;
    var value: usize = 0;
    for (raw) |byte| {
        if (byte < '0' or byte > '9') return error.InvalidDuration;
        const digit: usize = byte - '0';
        if (value > (limits.max_entries - digit) / 10) return error.TooManyParameters;
        value = value * 10 + digit;
    }
    if (value > limits.max_entries) return error.TooManyParameters;
    return value;
}

/// `ACCESS <destination> COPY <source> [MERGE|REPLACE]`.
fn parseCopyWith(comptime limits: Params, channel: []const u8, params: []const []const u8) AccessError!CopyRequest {
    if (params.len == 0) return error.MissingChannel;
    if (params.len > 2) return error.TooManyParameters;

    const source = params[0];
    try validateChannelWith(limits, source);
    if (std.ascii.eqlIgnoreCase(source, channel)) return error.InvalidChannel;

    var request = CopyRequest{ .destination = channel, .source = source };
    if (params.len == 2) {
        if (std.ascii.eqlIgnoreCase(params[1], "REPLACE")) {
            request.mode = .replace;
        } else if (std.ascii.eqlIgnoreCase(params[1], "MERGE")) {
            request.mode = .merge;
        } else {
            return error.InvalidSubcommand;
        }
    }
    return request;
}

fn parseDurationWith(comptime limits: Params, raw: []const u8) AccessError!u64 {
    if (raw.len == 0) return error.InvalidDuration;
    if (raw.len > limits.max_duration_digits) return error.DurationTooLong;

    var value: u64 = 0;
    for (raw) |byte| {
        if (byte < '0' or byte > '9') return error.InvalidDuration;
        const digit: u64 = byte - '0';
        if (value > (std.math.maxInt(u64) - digit) / 10) return error.InvalidDuration;
        value = value * 10 + digit;
    }
    return value;
}

fn parseReasonWith(comptime limits: Params, raw: []const u8) AccessError![]const u8 {
    const reason = if (raw.len > 0 and raw[0] == ':') raw[1..] else raw;
    try validateReasonWith(limits, reason);
    return reason;
}

fn validateSelectorWith(comptime limits: Params, selector: Selector) AccessError!void {
    try validateChannelWith(limits, selector.channel);
    if (selector.mask) |mask| try validateMaskWith(limits, mask);
}

fn validateEntryViewWith(comptime limits: Params, entry: EntryView) AccessError!void {
    try validateChannelWith(limits, entry.channel);
    try validateMaskWith(limits, entry.mask);
    try validateSetByWith(limits, entry.set_by);
}

fn validateContextWith(comptime limits: Params, ctx: ReplyContext) AccessError!void {
    try validateParamBounded(ctx.server_name, limits.max_server_bytes, error.InvalidServerName);
    try validateParamBounded(ctx.requester, limits.max_requester_bytes, error.InvalidRequester);
}

fn validateChannelWith(comptime limits: Params, channel: []const u8) AccessError!void {
    if (channel.len == 0 or channel.len > limits.max_channel_bytes) return error.InvalidChannel;
    try validateSafeText(channel, error.InvalidChannel);
    if (!validChannelNamePrefix(channel)) return error.InvalidChannel;
    for (channel) |byte| {
        if (byte == ' ' or byte == ',' or byte == 7) return error.InvalidChannel;
    }
}

fn validChannelNamePrefix(channel: []const u8) bool {
    return switch (channel[0]) {
        '#', '&' => true,
        '%' => channel.len >= 2 and (channel[1] == '#' or channel[1] == '&'),
        else => false,
    };
}

fn validateMaskWith(comptime limits: Params, mask: []const u8) AccessError!void {
    if (mask.len == 0) return error.InvalidMask;
    if (mask.len > limits.max_mask_bytes) return error.MaskTooLong;
    if (mask[0] == ':') return error.InvalidMask;
    try validateSafeText(mask, error.InvalidMask);

    var bang: ?usize = null;
    var at: ?usize = null;
    for (mask, 0..) |byte, idx| {
        switch (byte) {
            ' ', '\t', ',' => return error.InvalidMask,
            '!' => {
                if (bang == null) bang = idx;
            },
            '@' => {
                if (at == null) at = idx;
            },
            else => {},
        }
    }

    const bang_idx = bang orelse return error.InvalidMask;
    const at_idx = at orelse return error.InvalidMask;
    if (bang_idx == 0 or at_idx <= bang_idx + 1 or at_idx == mask.len - 1) return error.InvalidMask;
}

fn validateObservedHostmask(hostmask: []const u8) AccessError!void {
    // Observed client identity is not a stored glob. Preserve the stored rule
    // budget while admitting the complete supported nick!username@host value.
    try validateMaskWith(.{ .max_mask_bytes = client_identity_limits.max_prefix_bytes }, hostmask);
    if (std.mem.indexOfScalar(u8, hostmask, '*') != null) return error.InvalidMask;
    if (std.mem.indexOfScalar(u8, hostmask, '?') != null) return error.InvalidMask;
}

fn validateSetByWith(comptime limits: Params, set_by: []const u8) AccessError!void {
    try validateParamBounded(set_by, limits.max_set_by_bytes, error.InvalidSetBy);
}

fn validateReasonWith(comptime limits: Params, reason: []const u8) AccessError!void {
    if (reason.len > limits.max_reason_bytes) return error.ReasonTooLong;
    for (reason) |byte| {
        switch (byte) {
            0, '\r', '\n' => return error.InvalidReason,
            else => {},
        }
    }
}

fn validateParamBounded(param: []const u8, max_len: usize, err: AccessError) AccessError!void {
    if (param.len == 0 or param.len > max_len) return err;
    if (param[0] == ':') return err;
    for (param) |byte| {
        if (byte <= ' ' or byte == 0x7f) return err;
    }
}

fn validateSafeText(bytes: []const u8, err: AccessError) AccessError!void {
    for (bytes) |byte| {
        switch (byte) {
            0, '\r', '\n' => return err,
            1...8, 11, 12, 14...31, 127 => return err,
            else => {},
        }
    }
}

fn appendEntryFields(b: *LineBuilder, entry: EntryView) AccessError!void {
    try b.spaceParam(entry.channel);
    try b.spaceParam(entry.level.token());
    try b.spaceParam(entry.mask);
    try b.spaceParam(entry.set_by);
    try b.spaceUnsigned(entry.duration orelse 0);
}

fn freeEntry(allocator: std.mem.Allocator, entry: Entry) void {
    allocator.free(entry.channel);
    allocator.free(entry.mask);
    allocator.free(entry.set_by);
}

fn freeTombstone(allocator: std.mem.Allocator, marker: Tombstone) void {
    allocator.free(marker.channel);
    allocator.free(marker.mask);
}

fn formatCodeValue(value: u16, buf: []u8) []const u8 {
    if (buf.len < 3) return buf[0..0];
    buf[0] = @as(u8, '0') + @as(u8, @intCast((value / 100) % 10));
    buf[1] = @as(u8, '0') + @as(u8, @intCast((value / 10) % 10));
    buf[2] = @as(u8, '0') + @as(u8, @intCast(value % 10));
    return buf[0..3];
}

const LineBuilder = struct {
    out: []u8,
    max_line_bytes: usize,
    len: usize = 0,

    fn init(out: []u8, max_line_bytes: usize) LineBuilder {
        return .{ .out = out, .max_line_bytes = max_line_bytes };
    }

    fn slice(self: *const LineBuilder) []const u8 {
        return self.out[0..self.len];
    }

    fn numericPrefix(self: *LineBuilder, code_value: u16, server_name: []const u8, requester: []const u8) AccessError!void {
        try self.appendByte(':');
        try self.appendBytes(server_name);
        try self.appendByte(' ');
        var code_buf: [3]u8 = undefined;
        try self.appendBytes(formatCodeValue(code_value, &code_buf));
        try self.appendByte(' ');
        try self.appendBytes(requester);
    }

    fn spaceParam(self: *LineBuilder, param: []const u8) AccessError!void {
        try self.appendByte(' ');
        try self.appendBytes(param);
    }

    fn spaceTrailing(self: *LineBuilder, param: []const u8) AccessError!void {
        try self.appendBytes(" :");
        try self.appendBytes(param);
    }

    fn spaceUnsigned(self: *LineBuilder, value: u64) AccessError!void {
        try self.appendByte(' ');
        try self.appendUnsigned(value);
    }

    fn appendUnsigned(self: *LineBuilder, value: u64) AccessError!void {
        var buf: [20]u8 = undefined;
        var cursor: usize = buf.len;
        var current = value;
        while (true) {
            cursor -= 1;
            buf[cursor] = @as(u8, '0') + @as(u8, @intCast(current % 10));
            current /= 10;
            if (current == 0) break;
        }
        try self.appendBytes(buf[cursor..]);
    }

    fn crlf(self: *LineBuilder) AccessError!void {
        try self.appendBytes("\r\n");
    }

    fn appendBytes(self: *LineBuilder, bytes: []const u8) AccessError!void {
        if (self.len + bytes.len > self.out.len) return error.OutputTooSmall;
        if (self.len + bytes.len > self.max_line_bytes) return error.LineTooLong;
        @memcpy(self.out[self.len .. self.len + bytes.len], bytes);
        self.len += bytes.len;
    }

    fn appendByte(self: *LineBuilder, byte: u8) AccessError!void {
        if (self.len == self.out.len) return error.OutputTooSmall;
        if (self.len + 1 > self.max_line_bytes) return error.LineTooLong;
        self.out[self.len] = byte;
        self.len += 1;
    }
};

test "add match precedence and update without leaks" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();

    try store.add("#zig", .voice, "nick!*@example.test", "alice", 10);
    try store.add("#zig", .host, "*!*@example.test", "alice", 20);
    try store.add("#zig", .owner, "nick!*@example.test", "bob", 30);
    try store.add("#zig", .grant, "nick!*@example.test", "carol", 40);
    try store.add("#zig", .deny, "nick!*@example.test", "dan", 50);

    const best = (try store.matchHostmask("#zig", "Nick!u@example.test")).?;
    try std.testing.expectEqual(Level.deny, best.level);
    try std.testing.expectEqual(@as(?u64, 50), best.duration);

    try store.add("#zig", .deny, "nick!*@example.test", "erin", 60);
    const updated = (try store.matchHostmask("#zig", "nick!u@example.test")).?;
    try std.testing.expectEqual(Level.deny, updated.level);
    try std.testing.expectEqualStrings("erin", updated.set_by);
    try std.testing.expectEqual(@as(?u64, 60), updated.duration);
}

test "parse each ACCESS subcommand" {
    const add_req = try parse(&.{ "#zig", "ADD", "OWNER", "nick!*@host.test", "3600", ":founder" });
    try std.testing.expectEqual(Level.owner, add_req.add.level);
    try std.testing.expectEqualStrings("#zig", add_req.add.channel);
    try std.testing.expectEqualStrings("nick!*@host.test", add_req.add.mask);
    try std.testing.expectEqual(@as(?u64, 3600), add_req.add.timeout);
    try std.testing.expectEqualStrings("founder", add_req.add.reason.?);

    const del_req = try parse(&.{ "#zig", "DEL", "VOICE", "*!*@guest.test" });
    try std.testing.expectEqual(Level.voice, del_req.delete.level);
    try std.testing.expectEqualStrings("*!*@guest.test", del_req.delete.mask);

    const list_req = try parse(&.{ "#zig", "LIST", "HOST", "*!*@staff.test" });
    try std.testing.expectEqual(@as(?Level, .host), list_req.list.level);
    try std.testing.expectEqualStrings("*!*@staff.test", list_req.list.mask.?);

    const clear_req = try parse(&.{ "#zig", "CLEAR", "DENY" });
    try std.testing.expectEqual(@as(?Level, .deny), clear_req.clear.level);
    try std.testing.expectEqual(@as(?[]const u8, null), clear_req.clear.mask);
}

test "list remove clear and reply builders" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();

    try store.add("#zig", .voice, "a!*@host.test", "oper", null);
    try store.add("#zig", .host, "b!*@host.test", "oper", 25);
    try store.add("#ops", .deny, "*!*@bad.test", "oper", null);

    var views: [4]EntryView = undefined;
    const listed = try store.list("#zig", &views);
    try std.testing.expectEqual(@as(usize, 2), listed.len);
    try std.testing.expectEqual(Level.voice, listed[0].level);
    try std.testing.expectEqual(Level.host, listed[1].level);

    try std.testing.expect(try store.remove("#zig", .voice, "a!*@host.test"));
    try std.testing.expectEqual(@as(usize, 1), (try store.list("#zig", &views)).len);
    try std.testing.expectEqual(@as(usize, 1), try store.clear(.{ .channel = "#ops" }));

    const ctx = ReplyContext{ .server_name = "irc.example.test", .requester = "dan" };
    var buf: [256]u8 = undefined;
    try std.testing.expectEqualStrings(
        ":irc.example.test 803 dan #zig :ACCESS list begins\r\n",
        try buildAccessStart(&buf, ctx, "#zig"),
    );
    try std.testing.expectEqualStrings(
        ":irc.example.test 804 dan #zig HOST b!*@host.test oper 25\r\n",
        try buildAccessEntry(&buf, ctx, listed[1]),
    );
    try std.testing.expectEqualStrings(
        ":irc.example.test 805 dan #zig :End of ACCESS list\r\n",
        try buildAccessEnd(&buf, ctx, "#zig"),
    );
    try std.testing.expectEqualStrings(
        ":irc.example.test 801 dan #zig HOST b!*@host.test :ACCESS entry added\r\n",
        try buildAccessAdd(&buf, ctx, listed[1]),
    );
    try std.testing.expectEqualStrings(
        ":irc.example.test 802 dan #zig HOST b!*@host.test :ACCESS entry deleted\r\n",
        try buildAccessDelete(&buf, ctx, .{ .channel = "#zig", .level = .host, .mask = "b!*@host.test" }),
    );
}

test "ACCESS timed entry stops matching once its timeout elapses" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();

    store.now_seconds = 1000;
    // 50s DENY added at t=1000 expires at t=1050.
    try store.add("#zig", .deny, "bad!*@evil.test", "oper", 50);

    // Still live at t=1049.
    store.now_seconds = 1049;
    try std.testing.expect((try store.matchHostmask("#zig", "bad!u@evil.test")) != null);
    var views: [4]EntryView = undefined;
    try std.testing.expectEqual(@as(usize, 1), (try store.list("#zig", &views)).len);

    // Exactly at expiry (>=) it is gone from every read path.
    store.now_seconds = 1050;
    try std.testing.expectEqual(@as(?EntryView, null), try store.matchHostmask("#zig", "bad!u@evil.test"));
    try std.testing.expectEqual(@as(usize, 0), (try store.list("#zig", &views)).len);
    try std.testing.expectEqual(
        @as(usize, 0),
        (try store.listMatching(.{ .channel = "#zig", .level = .deny }, &views)).len,
    );
}

test "ACCESS permanent entries never expire regardless of the clock" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();

    store.now_seconds = 500;
    try store.add("#zig", .owner, "boss!*@corp.test", "oper", null); // null == permanent
    try store.add("#zig", .voice, "reg!*@corp.test", "oper", 0); // 0 == permanent

    store.now_seconds = std.math.maxInt(u64);
    var views: [4]EntryView = undefined;
    try std.testing.expectEqual(@as(usize, 2), (try store.list("#zig", &views)).len);
    try std.testing.expect((try store.matchHostmask("#zig", "boss!u@corp.test")) != null);
    try std.testing.expectEqual(@as(usize, 0), store.pruneExpired());
}

test "ACCESS pruneExpired reclaims only lapsed entries" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();

    store.now_seconds = 100;
    try store.add("#zig", .deny, "a!*@h.test", "oper", 10); // expires 110
    try store.add("#zig", .host, "b!*@h.test", "oper", null); // permanent
    try store.add("#zig", .voice, "c!*@h.test", "oper", 1000); // expires 1100

    store.now_seconds = 200; // only the 10s entry has lapsed
    try std.testing.expectEqual(@as(usize, 1), store.pruneExpired());

    var views: [4]EntryView = undefined;
    const rows = try store.list("#zig", &views);
    try std.testing.expectEqual(@as(usize, 2), rows.len);
    try std.testing.expect(!try store.remove("#zig", .deny, "a!*@h.test")); // already reclaimed
    try std.testing.expect(try store.remove("#zig", .host, "b!*@h.test"));
}

test "ACCESS re-add refreshes an expired entry's timeout" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();

    store.now_seconds = 100;
    try store.add("#zig", .deny, "x!*@h.test", "oper", 10); // expires 110

    store.now_seconds = 200; // lapsed but not yet pruned
    try std.testing.expectEqual(@as(?EntryView, null), try store.matchHostmask("#zig", "x!u@h.test"));

    // Re-adding the same mask must revive it with a fresh window (no duplicate).
    try store.add("#zig", .deny, "x!*@h.test", "oper", 50); // expires 250
    var views: [4]EntryView = undefined;
    try std.testing.expectEqual(@as(usize, 1), (try store.list("#zig", &views)).len);
    try std.testing.expect((try store.matchHostmask("#zig", "x!u@h.test")) != null);
}

test "validation and bounded outputs" {
    var tiny = AccessStore.initWith(std.testing.allocator, 1);
    defer tiny.deinit();

    try tiny.add("#zig", .voice, "a!*@host.test", "oper", null);
    try std.testing.expectError(error.TooManyEntries, tiny.add("#zig", .host, "b!*@host.test", "oper", null));
    try std.testing.expectError(error.InvalidMask, parse(&.{ "#zig", "ADD", "VOICE", "not-a-hostmask" }));
    try std.testing.expectError(error.InvalidDuration, parse(&.{ "#zig", "ADD", "VOICE", "a!*@h", "abc" }));

    const ctx = ReplyContext{ .server_name = "irc.example.test", .requester = "dan" };
    var short: [8]u8 = undefined;
    try std.testing.expectError(error.OutputTooSmall, buildAccessEnd(&short, ctx, "#zig"));
}

test "ACCESS applyRemote converges last-writer-wins on (hlc, origin_node)" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();
    store.local_node = 1;

    const base = RemoteFact{
        .present = true,
        .channel = "#mesh",
        .level = .host,
        .mask = "*!*@a.test",
        .set_by = "alice",
        .hlc = 100,
        .origin_node = 7,
    };
    try std.testing.expectEqual(ApplyOutcome.applied, try store.applyRemote(base));

    // Re-broadcast of the SAME fact is stale, not an error: that is what makes a
    // gossip loop terminate instead of ping-ponging writes forever.
    try std.testing.expectEqual(ApplyOutcome.stale, try store.applyRemote(base));

    // An older writer loses even though it arrives later in wall time.
    var older = base;
    older.hlc = 99;
    older.set_by = "stale-writer";
    try std.testing.expectEqual(ApplyOutcome.stale, try store.applyRemote(older));
    try std.testing.expectEqualStrings("alice", (try store.matchHostmask("#mesh", "x!u@a.test")).?.set_by);

    // Equal HLC is broken by the higher origin_node, so both directions of a
    // concurrent write agree on the same winner.
    var tie_low = base;
    tie_low.origin_node = 6;
    tie_low.set_by = "loser";
    try std.testing.expectEqual(ApplyOutcome.stale, try store.applyRemote(tie_low));

    var tie_high = base;
    tie_high.origin_node = 8;
    tie_high.set_by = "winner";
    try std.testing.expectEqual(ApplyOutcome.applied, try store.applyRemote(tie_high));
    try std.testing.expectEqualStrings("winner", (try store.matchHostmask("#mesh", "x!u@a.test")).?.set_by);
}

test "ACCESS tombstone keeps a revoked grant from being resurrected" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();

    const grant = RemoteFact{
        .present = true,
        .channel = "#mesh",
        .level = .grant,
        .mask = "*!*@b.test",
        .set_by = "alice",
        .hlc = 200,
        .origin_node = 3,
    };
    try std.testing.expectEqual(ApplyOutcome.applied, try store.applyRemote(grant));

    var revoke = grant;
    revoke.present = false;
    revoke.hlc = 300;
    try std.testing.expectEqual(ApplyOutcome.deleted, try store.applyRemote(revoke));
    try std.testing.expectEqual(@as(?EntryView, null), try store.matchHostmask("#mesh", "x!u@b.test"));

    // The original ADD re-arriving from a slow peer must NOT bring the grant
    // back — this is the privilege-resurrection bug the tombstone exists for.
    try std.testing.expectEqual(ApplyOutcome.stale, try store.applyRemote(grant));
    try std.testing.expectEqual(@as(?EntryView, null), try store.matchHostmask("#mesh", "x!u@b.test"));

    // A genuinely NEWER re-grant still wins, and clears the marker.
    var regrant = grant;
    regrant.hlc = 400;
    regrant.set_by = "bob";
    try std.testing.expectEqual(ApplyOutcome.applied, try store.applyRemote(regrant));
    try std.testing.expectEqualStrings("bob", (try store.matchHostmask("#mesh", "x!u@b.test")).?.set_by);
}

test "ACCESS applyRemote order does not change the converged state" {
    const a = RemoteFact{ .present = true, .channel = "#c", .level = .voice, .mask = "*!*@1.test", .set_by = "a", .hlc = 10, .origin_node = 1 };
    const b = RemoteFact{ .present = true, .channel = "#c", .level = .voice, .mask = "*!*@1.test", .set_by = "b", .hlc = 20, .origin_node = 2 };
    const c = RemoteFact{ .present = false, .channel = "#c", .level = .host, .mask = "*!*@2.test", .hlc = 15, .origin_node = 5 };

    var forward = AccessStore.init(std.testing.allocator);
    defer forward.deinit();
    _ = try forward.applyRemote(a);
    _ = try forward.applyRemote(b);
    _ = try forward.applyRemote(c);

    var reverse = AccessStore.init(std.testing.allocator);
    defer reverse.deinit();
    _ = try reverse.applyRemote(c);
    _ = try reverse.applyRemote(b);
    _ = try reverse.applyRemote(a);

    const lhs = (try forward.matchHostmask("#c", "n!u@1.test")).?;
    const rhs = (try reverse.matchHostmask("#c", "n!u@1.test")).?;
    try std.testing.expectEqualStrings(lhs.set_by, rhs.set_by);
    try std.testing.expectEqualStrings("b", rhs.set_by);
    try std.testing.expectEqual(@as(?EntryView, null), try forward.matchHostmask("#c", "n!u@2.test"));
    try std.testing.expectEqual(@as(?EntryView, null), try reverse.matchHostmask("#c", "n!u@2.test"));
}

test "ACCESS applyRemote refuses a far-future HLC without poisoning the local clock" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();
    store.now_seconds = 1_700_000_000;

    const poison = RemoteFact{
        .present = true,
        .channel = "#mesh",
        .level = .founder,
        .mask = "*!*@evil.test",
        .set_by = "mallory",
        .hlc = std.math.maxInt(u64),
        .origin_node = 9,
    };
    try std.testing.expectError(error.FutureHlc, store.applyRemote(poison));
    // The local clock never folded the poison stamp, so the next local write
    // is an ordinary wall-clock stamp — no overflow, no wrap to ~0.
    try std.testing.expectEqual(@as(u64, 0), store.hlc);
    try store.add("#mesh", .voice, "*!*@ok.test", "alice", null);
    try std.testing.expect(store.hlc >= 1_700_000_000_000);
    try std.testing.expect(store.hlc < 1_700_000_001_000);

    // A fact inside the skew allowance still applies.
    var near = poison;
    near.level = .voice;
    near.mask = "*!*@near.test";
    near.hlc = 1_700_000_000_000 + AccessStore.max_future_hlc_skew_ms;
    try std.testing.expectEqual(ApplyOutcome.applied, try store.applyRemote(near));
}

test "ACCESS applyRemote refuses a timed fact whose origin lifetime already lapsed" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();
    store.now_seconds = 1_700_000_000;

    // Authored two hours ago with a 60-second lifetime: replaying it now
    // must not mint a fresh minute of access.
    const lapsed = RemoteFact{
        .present = true,
        .channel = "#mesh",
        .level = .host,
        .mask = "*!*@old.test",
        .set_by = "alice",
        .duration = 60,
        .hlc = (1_700_000_000 - 7200) * 1000,
        .origin_node = 4,
    };
    // Converges as a tombstone at its own stamp: absent, and ranked so an
    // older predecessor arriving later cannot resurrect underneath it.
    try std.testing.expectEqual(ApplyOutcome.deleted, try store.applyRemote(lapsed));
    try std.testing.expectEqual(@as(?EntryView, null), try store.matchHostmask("#mesh", "x!u@old.test"));

    // The same shape inside its origin lifetime applies normally.
    var live = lapsed;
    live.mask = "*!*@live.test";
    live.hlc = (1_700_000_000 - 30) * 1000;
    try std.testing.expectEqual(ApplyOutcome.applied, try store.applyRemote(live));
}

test "ACCESS lapsed timed replacement retires its permanent predecessor" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();
    store.now_seconds = 1_700_000_000;

    const permanent = RemoteFact{
        .present = true,
        .channel = "#mesh",
        .level = .host,
        .mask = "*!*@swap.test",
        .set_by = "alice",
        .hlc = (1_700_000_000 - 10_000) * 1000,
        .origin_node = 4,
    };
    try std.testing.expectEqual(ApplyOutcome.applied, try store.applyRemote(permanent));

    // A newer timed replacement was authored two hours ago with a 60-second
    // lifetime and only reaches this receiver now. Dropping it as stale
    // would leave the superseded permanent grant live forever here.
    var timed = permanent;
    timed.set_by = "bob";
    timed.duration = 60;
    timed.hlc = (1_700_000_000 - 7200) * 1000;
    try std.testing.expectEqual(ApplyOutcome.deleted, try store.applyRemote(timed));
    try std.testing.expectEqual(@as(?EntryView, null), try store.matchHostmask("#mesh", "x!u@swap.test"));

    // The permanent predecessor re-arriving later loses to the tombstone.
    try std.testing.expectEqual(ApplyOutcome.stale, try store.applyRemote(permanent));
    try std.testing.expectEqual(@as(?EntryView, null), try store.matchHostmask("#mesh", "x!u@swap.test"));
}

test "ACCESS remote timed fact expiry is anchored to origin HLC not receive time" {
    // Q06(A): the SAME fact (same hlc, same duration) must converge on the
    // SAME absolute expires_at on every node, independent of when each node
    // happens to apply it — live, replayed by anti-entropy, or caught up
    // after a cold restart.
    const origin_t: u64 = 1_700_000_000;
    const fact = RemoteFact{
        .present = true,
        .channel = "#mesh",
        .level = .host,
        .mask = "*!*@anchored.test",
        .set_by = "alice",
        .duration = 600,
        .hlc = origin_t * 1000,
        .origin_node = 4,
    };

    var soon = AccessStore.init(std.testing.allocator);
    defer soon.deinit();
    soon.now_seconds = origin_t + 10;
    try std.testing.expectEqual(ApplyOutcome.applied, try soon.applyRemote(fact));

    var late = AccessStore.init(std.testing.allocator);
    defer late.deinit();
    late.now_seconds = origin_t + 500;
    try std.testing.expectEqual(ApplyOutcome.applied, try late.applyRemote(fact));

    const soon_entry = (try soon.matchHostmaskWithCloakAt("#mesh", "x!u@anchored.test", null, origin_t + 10)).?;
    const late_entry = (try late.matchHostmaskWithCloakAt("#mesh", "x!u@anchored.test", null, origin_t + 500)).?;
    try std.testing.expectEqual(origin_t + 600, soon_entry.expires_at.?);
    try std.testing.expectEqual(origin_t + 600, late_entry.expires_at.?);
}

test "ACCESS cold-restart replay does not extend a timed restriction" {
    // Q06(A): a fresh (just-restarted) store that only now receives the fact
    // must NOT mint a new full lifetime from its own clock.
    const origin_t: u64 = 1_700_000_000;
    const fact = RemoteFact{
        .present = true,
        .channel = "#mesh",
        .level = .host,
        .mask = "*!*@restart.test",
        .set_by = "alice",
        .duration = 600,
        .hlc = origin_t * 1000,
        .origin_node = 4,
    };

    var fresh = AccessStore.init(std.testing.allocator);
    defer fresh.deinit();
    fresh.now_seconds = origin_t + 590;
    try std.testing.expectEqual(ApplyOutcome.applied, try fresh.applyRemote(fact));
    const entry = (try fresh.matchHostmaskWithCloakAt("#mesh", "x!u@restart.test", null, origin_t + 590)).?;
    try std.testing.expectEqual(origin_t + 600, entry.expires_at.?);
    try std.testing.expect(entry.expires_at.? != origin_t + 590 + 600);

    fresh.now_seconds = origin_t + 601;
    try std.testing.expectEqual(@as(?EntryView, null), try fresh.matchHostmask("#mesh", "x!u@restart.test"));
}

test "ACCESS future-skewed HLC within window anchors expiry identically on every receiver" {
    // A forward-skewed author's fact must land on ONE absolute instant no
    // matter whether a receiver applies it before or after its own clock
    // reaches the stamp; a receive-time clamp would split the mesh.
    const t: u64 = 1_700_000_000;
    const skewed = RemoteFact{
        .present = true,
        .channel = "#mesh",
        .level = .voice,
        .mask = "*!*@skew.test",
        .set_by = "alice",
        .duration = 120,
        .hlc = t * 1000 + AccessStore.max_future_hlc_skew_ms,
        .origin_node = 9,
    };
    const skew_s = AccessStore.max_future_hlc_skew_ms / 1000;

    var behind = AccessStore.init(std.testing.allocator);
    defer behind.deinit();
    behind.now_seconds = t;
    try std.testing.expectEqual(ApplyOutcome.applied, try behind.applyRemote(skewed));

    var caught_up = AccessStore.init(std.testing.allocator);
    defer caught_up.deinit();
    caught_up.now_seconds = t + skew_s + 60;
    try std.testing.expectEqual(ApplyOutcome.applied, try caught_up.applyRemote(skewed));

    const lhs = (try behind.matchHostmask("#mesh", "x!u@skew.test")).?;
    const rhs = (try caught_up.matchHostmask("#mesh", "x!u@skew.test")).?;
    try std.testing.expectEqual(t + skew_s + 120, lhs.expires_at.?);
    try std.testing.expectEqual(lhs.expires_at, rhs.expires_at);

    // One millisecond past the skew budget is refused outright and never
    // folds into the receiver clock.
    var hostile = skewed;
    hostile.mask = "*!*@hostile.test";
    hostile.hlc += 1;
    var fresh = AccessStore.init(std.testing.allocator);
    defer fresh.deinit();
    fresh.now_seconds = t;
    try std.testing.expectError(error.FutureHlc, fresh.applyRemote(hostile));
    try std.testing.expectEqual(@as(u64, 0), fresh.hlc);
    try std.testing.expectEqual(@as(usize, 0), fresh.entries.items.len);
}

test "ACCESS local add folds HLC lead out of expiry so author and receivers agree" {
    const t: u64 = 1_700_000_000;
    var author = AccessStore.init(std.testing.allocator);
    defer author.deinit();
    author.now_seconds = t;
    author.local_node = 2;

    // A peer two minutes ahead pushes the author's HLC past its wall clock.
    try std.testing.expectEqual(ApplyOutcome.applied, try author.applyRemote(.{
        .present = true,
        .channel = "#lead",
        .level = .voice,
        .mask = "*!*@peer.test",
        .set_by = "peer",
        .hlc = (t + 120) * 1000,
        .origin_node = 7,
    }));

    try author.add("#mesh", .deny, "*!*@lead.test", "alice", 600);
    const own = (try author.matchHostmask("#mesh", "x!u@lead.test")).?;
    try std.testing.expect(own.hlc / 1000 == t + 120);
    // Requested lifetime is honored against the author's wall clock, not
    // extended by the two-minute HLC lead.
    try std.testing.expectEqual(t + 600, own.expires_at.?);
    try std.testing.expectEqual(@as(?u64, 480), own.duration);

    // The replicated (hlc, duration) pair reproduces the same instant on a
    // live receiver and on a cold-restarted one replaying it later.
    const fact = RemoteFact{
        .present = true,
        .channel = own.channel,
        .level = own.level,
        .mask = own.mask,
        .set_by = own.set_by,
        .duration = own.duration,
        .hlc = own.hlc,
        .origin_node = own.origin_node,
    };
    for ([_]u64{ t + 1, t + 300, t + 599 }) |receiver_now| {
        var receiver = AccessStore.init(std.testing.allocator);
        defer receiver.deinit();
        receiver.now_seconds = receiver_now;
        try std.testing.expectEqual(ApplyOutcome.applied, try receiver.applyRemote(fact));
        const got = (try receiver.matchHostmask("#mesh", "x!u@lead.test")).?;
        try std.testing.expectEqual(t + 600, got.expires_at.?);
    }

    // A lead that covers the whole lifetime keeps the write TIMED (never the
    // permanent 0) at the 1-second minimum past its stamp.
    try author.add("#mesh", .deny, "*!*@short.test", "alice", 60);
    const short = (try author.matchHostmask("#mesh", "x!u@short.test")).?;
    try std.testing.expectEqual(@as(?u64, 1), short.duration);
    try std.testing.expectEqual(t + 121, short.expires_at.?);
}

test "ACCESS copyFrom under HLC lead never extends a timed template row" {
    const t: u64 = 1_700_000_000;
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();
    store.now_seconds = t;
    try store.add("#template", .deny, "*!*@copy.test", "alice", 600);

    store.now_seconds = t + 100;
    _ = try store.applyRemote(.{
        .present = true,
        .channel = "#other",
        .level = .voice,
        .mask = "*!*@peer.test",
        .set_by = "peer",
        .hlc = (t + 250) * 1000,
        .origin_node = 7,
    });
    const result = try store.copyFrom("#copy", "#template", .merge);
    try std.testing.expectEqual(@as(usize, 1), result.copied);
    const copied = (try store.matchHostmask("#copy", "x!u@copy.test")).?;
    try std.testing.expectEqual(t + 600, copied.expires_at.?);
    try std.testing.expectEqual(t + 600, (copied.hlc / 1000) + copied.duration.?);
}

test "ACCESS timed remote apply is allocation-failure atomic" {
    const t: u64 = 1_700_000_000;
    const first = RemoteFact{
        .present = true,
        .channel = "#mesh",
        .level = .host,
        .mask = "*!*@oom.test",
        .set_by = "alice",
        .duration = 600,
        .hlc = t * 1000,
        .origin_node = 4,
    };
    var replacement = first;
    replacement.set_by = "bob";
    replacement.duration = 900;
    replacement.hlc = (t + 10) * 1000;

    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index });
        var store = AccessStore.init(failing.allocator());
        defer store.deinit();
        store.now_seconds = t + 20;

        const first_ok = if (store.applyRemote(first)) |outcome| blk: {
            try std.testing.expectEqual(ApplyOutcome.applied, outcome);
            break :blk true;
        } else |err| blk: {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expectEqual(@as(usize, 0), store.entries.items.len);
            break :blk false;
        };
        if (!first_ok) continue;

        if (store.applyRemote(replacement)) |outcome| {
            try std.testing.expectEqual(ApplyOutcome.applied, outcome);
            const got = (try store.matchHostmask("#mesh", "x!u@oom.test")).?;
            try std.testing.expectEqualStrings("bob", got.set_by);
            try std.testing.expectEqual(t + 10 + 900, got.expires_at.?);
            try std.testing.expect(!failing.has_induced_failure);
            break;
        } else |err| {
            // The failed replacement leaves the prior row byte-identical.
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expectEqual(@as(usize, 1), store.entries.items.len);
            const kept = store.entries.items[0];
            try std.testing.expectEqualStrings("alice", kept.set_by);
            try std.testing.expectEqual(@as(?u64, 600), kept.duration);
            try std.testing.expectEqual(@as(?u64, t + 600), kept.expires_at);
            try std.testing.expectEqual(t * 1000, kept.hlc);
        }
    }
}

test "ACCESS tombstone insert at full budget is allocation-failure atomic" {
    const markers = [_]RemoteFact{
        .{ .present = false, .channel = "#a", .level = .grant, .mask = "a!u@h", .hlc = 1_000, .origin_node = 7 },
        .{ .present = false, .channel = "#b", .level = .grant, .mask = "b!u@h", .hlc = 2_000, .origin_node = 7 },
    };
    const incoming = RemoteFact{ .present = false, .channel = "#c", .level = .deny, .mask = "c!u@h", .hlc = 3_000, .origin_node = 8 };

    const setup_allocs = blk: {
        var counting = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        var store = AccessStore.init(counting.allocator());
        defer store.deinit();
        store.max_tombstones = markers.len;
        store.now_seconds = 10;
        for (markers) |fact| _ = try store.applyRemote(fact);
        break :blk counting.alloc_index;
    };
    var extra: usize = 0;
    while (true) : (extra += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = setup_allocs + extra });
        var store = AccessStore.init(failing.allocator());
        defer store.deinit();
        store.max_tombstones = markers.len;
        store.now_seconds = 10;
        for (markers) |fact| _ = try store.applyRemote(fact);
        try std.testing.expectEqual(markers.len, store.tombstoneCount());
        if (store.applyRemote(incoming)) |_| {
            try std.testing.expectEqual(markers.len, store.tombstoneCount());
            try std.testing.expectEqualStrings("#b", store.tombstones.items[0].channel);
            try std.testing.expectEqualStrings("#c", store.tombstones.items[1].channel);
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expectEqual(markers.len, store.tombstoneCount());
            for (markers, store.tombstones.items) |want, got| {
                try std.testing.expectEqualStrings(want.channel, got.channel);
                try std.testing.expectEqual(want.hlc, got.hlc);
                try std.testing.expectEqual(want.origin_node, got.origin_node);
            }
        }
    }
}

test "ACCESS local add expiry equals now plus duration and checkpoint round trip preserves it" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();
    store.now_seconds = 1_700_000_000;

    try store.add("#mesh", .voice, "*!*@local.test", "alice", 300);
    const entry = (try store.matchHostmask("#mesh", "x!u@local.test")).?;
    try std.testing.expectEqual(store.now_seconds + 300, entry.expires_at.?);

    // The owned row the Helix checkpoint custody path round-trips (see
    // `access_checkpoint.zig`) carries the SAME absolute value, not the
    // original duration.
    try std.testing.expectEqual(@as(usize, 1), store.entries.items.len);
    const checkpoint_row: CheckpointEntry = store.entries.items[0];
    try std.testing.expectEqual(store.now_seconds + 300, checkpoint_row.expires_at.?);
    try std.testing.expectEqual(@as(?u64, 300), checkpoint_row.duration);
}

test "ACCESS applyRemote timed fact already past anchored expiry converges as tombstone" {
    // Tightened origin_lapsed: no skew cushion on top of `anchoredExpiry`,
    // so a fact already past its anchored expiry is never (re)admitted as
    // live, even inside the old 300-second allowance.
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();
    store.now_seconds = 1_700_000_000;

    const lapsed = RemoteFact{
        .present = true,
        .channel = "#mesh",
        .level = .host,
        .mask = "*!*@tight.test",
        .set_by = "alice",
        .duration = 60,
        // Anchored expiry = (now - 200) + 60 = now - 140, already past "now".
        // The OLD formula (origin_expiry_s + 300s skew) would have computed
        // now + 160 here and NOT treated this as lapsed.
        .hlc = (1_700_000_000 - 200) * 1000,
        .origin_node = 4,
    };
    try std.testing.expectEqual(ApplyOutcome.deleted, try store.applyRemote(lapsed));
    try std.testing.expectEqual(@as(?EntryView, null), try store.matchHostmask("#mesh", "x!u@tight.test"));
    try std.testing.expectEqual(@as(usize, 1), store.tombstoneCount());
}

fn testProof(fill: u8) OriginProof {
    var proof: OriginProof = undefined;
    @memset(&proof.pubkey, fill);
    @memset(&proof.sig, fill +% 1);
    return proof;
}

fn testSignedCount(store: *const AccessStore, now_seconds: u64) usize {
    var it = store.signedFacts(now_seconds);
    var count: usize = 0;
    while (it.next()) |_| count += 1;
    return count;
}

test "ACCESS origin proof is retained only where the row reproduces the signed fact" {
    const t: u64 = 1_700_000_000;
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();
    store.now_seconds = t;
    store.local_node = 2;

    // Signed timed ADD: retained, re-floodable with every signed field.
    try std.testing.expectEqual(ApplyOutcome.applied, try store.applyRemote(.{
        .present = true,
        .channel = "#mesh",
        .level = .deny,
        .mask = "*!*@kept.test",
        .set_by = "alice",
        .duration = 600,
        .hlc = t * 1000,
        .origin_node = 9,
        .origin_proof = testProof(0x10),
    }));
    var it = store.signedFacts(t);
    const kept = it.next().?;
    try std.testing.expect(kept.present);
    try std.testing.expectEqualStrings("*!*@kept.test", kept.mask);
    try std.testing.expectEqualStrings("alice", kept.set_by);
    try std.testing.expectEqual(@as(?u64, 600), kept.duration);
    try std.testing.expectEqual(t * 1000, kept.hlc);
    try std.testing.expectEqual(@as(u64, 9), kept.origin_node);
    try std.testing.expectEqualSlices(u8, &testProof(0x10).pubkey, &kept.proof.pubkey);
    try std.testing.expectEqual(@as(?SignedFact, null), it.next());
    // Past its anchored expiry it is no longer offered for re-flood.
    try std.testing.expectEqual(@as(usize, 0), testSignedCount(&store, t + 600));

    // A local overwrite is this node's own write: the stale foreign proof
    // must not survive on the replaced row.
    try store.add("#mesh", .deny, "*!*@kept.test", "oper", null);
    try std.testing.expectEqual(@as(usize, 0), testSignedCount(&store, t));

    // A lapsed signed timed ADD converges as an UNSIGNED marker: its wire
    // says present, so it cannot be re-flooded as a delete.
    try std.testing.expectEqual(ApplyOutcome.deleted, try store.applyRemote(.{
        .present = true,
        .channel = "#mesh",
        .level = .voice,
        .mask = "*!*@lapsed.test",
        .set_by = "alice",
        .duration = 60,
        .hlc = (t - 120) * 1000,
        .origin_node = 9,
        .origin_proof = testProof(0x20),
    }));
    // A signed delete whose transcript carries fields a marker cannot keep is
    // likewise retained unsigned.
    try std.testing.expectEqual(ApplyOutcome.deleted, try store.applyRemote(.{
        .present = false,
        .channel = "#mesh",
        .level = .host,
        .mask = "*!*@odd.test",
        .set_by = "not-empty",
        .hlc = t * 1000 + 1,
        .origin_node = 9,
        .origin_proof = testProof(0x30),
    }));
    try std.testing.expectEqual(@as(usize, 2), store.tombstoneCount());
    try std.testing.expectEqual(@as(usize, 0), testSignedCount(&store, t));

    // A canonical signed delete is retained; a later local delete of the same
    // identity outranks it and clears the foreign proof.
    try std.testing.expectEqual(ApplyOutcome.deleted, try store.applyRemote(.{
        .present = false,
        .channel = "#mesh",
        .level = .owner,
        .mask = "*!*@del.test",
        .hlc = t * 1000 + 2,
        .origin_node = 9,
        .origin_proof = testProof(0x40),
    }));
    var marker_it = store.signedFacts(t);
    const marker = marker_it.next().?;
    try std.testing.expect(!marker.present);
    try std.testing.expectEqualStrings("", marker.set_by);
    try std.testing.expectEqual(@as(?u64, null), marker.duration);
    try std.testing.expectEqual(t * 1000 + 2, marker.hlc);
    try std.testing.expect(!(try store.remove("#mesh", .owner, "*!*@del.test")));
    try std.testing.expectEqual(@as(usize, 0), testSignedCount(&store, t));
}

test "ACCESS signed replacement adopts signed identity bytes and is allocation-failure atomic" {
    const t: u64 = 1_700_000_000;
    const first = RemoteFact{
        .present = true,
        .channel = "#Mesh",
        .level = .deny,
        .mask = "*!*@Case.test",
        .set_by = "alice",
        .duration = 600,
        .hlc = t * 1000,
        .origin_node = 9,
        .origin_proof = testProof(0x50),
    };
    var second = first;
    second.channel = "#mesh";
    second.mask = "*!*@case.test";
    second.set_by = "bob";
    second.hlc = t * 1000 + 7;
    second.origin_proof = testProof(0x60);
    var gone = second;
    gone.present = false;
    gone.channel = "#MESH";
    gone.mask = "*!*@CASE.test";
    gone.set_by = "";
    gone.duration = null;
    gone.hlc = t * 1000 + 9;
    gone.origin_proof = testProof(0x70);
    var regone = gone;
    regone.channel = "#mEsh";
    regone.hlc = t * 1000 + 11;
    regone.origin_proof = testProof(0x80);

    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index });
        var store = AccessStore.init(failing.allocator());
        defer store.deinit();
        store.now_seconds = t;
        _ = store.applyRemote(first) catch continue;

        if (store.applyRemote(second)) |outcome| {
            try std.testing.expectEqual(ApplyOutcome.applied, outcome);
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            const row = store.entries.items[0];
            try std.testing.expectEqualStrings("#Mesh", row.channel);
            try std.testing.expectEqualStrings("*!*@Case.test", row.mask);
            try std.testing.expectEqualStrings("alice", row.set_by);
            try std.testing.expectEqual(t * 1000, row.hlc);
            try std.testing.expectEqualSlices(u8, &testProof(0x50).sig, &row.origin_proof.?.sig);
            continue;
        }
        const row = store.entries.items[0];
        try std.testing.expectEqualStrings("#mesh", row.channel);
        try std.testing.expectEqualStrings("*!*@case.test", row.mask);
        try std.testing.expectEqualStrings("bob", row.set_by);
        try std.testing.expectEqualSlices(u8, &testProof(0x60).sig, &row.origin_proof.?.sig);

        // The delete marker is recorded first (fresh), then raised by a
        // later signed delete spelled differently: same adoption rule.
        _ = store.applyRemote(gone) catch |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expectEqual(@as(usize, 1), store.entries.items.len);
            try std.testing.expectEqual(@as(usize, 0), store.tombstoneCount());
            continue;
        };
        try std.testing.expectEqual(@as(usize, 0), store.entries.items.len);
        if (store.applyRemote(regone)) |outcome| {
            try std.testing.expectEqual(ApplyOutcome.deleted, outcome);
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            const kept = store.tombstones.items[0];
            try std.testing.expectEqualStrings("#MESH", kept.channel);
            try std.testing.expectEqual(t * 1000 + 9, kept.hlc);
            try std.testing.expectEqualSlices(u8, &testProof(0x70).sig, &kept.origin_proof.?.sig);
            continue;
        }
        const marker = store.tombstones.items[0];
        try std.testing.expectEqualStrings("#mEsh", marker.channel);
        try std.testing.expectEqualStrings("*!*@CASE.test", marker.mask);
        try std.testing.expectEqual(t * 1000 + 11, marker.hlc);
        try std.testing.expectEqualSlices(u8, &testProof(0x80).sig, &marker.origin_proof.?.sig);
        try std.testing.expect(!failing.has_induced_failure);
        break;
    }
}

test "ACCESS reanchor normalizes arrival-anchored legacy expiries to the signed instant" {
    const t: u64 = 1_700_000_000;
    const fact = RemoteFact{
        .present = true,
        .channel = "#mesh",
        .level = .deny,
        .mask = "*!*@legacy.test",
        .set_by = "alice",
        .duration = 3 * 3600,
        .hlc = t * 1000,
        .origin_node = 9,
    };
    var adopted = AccessStore.init(std.testing.allocator);
    defer adopted.deinit();
    adopted.now_seconds = t + 2 * 3600;
    try std.testing.expectEqual(ApplyOutcome.applied, try adopted.applyRemote(fact));
    try adopted.add("#mesh", .voice, "*!*@perm.test", "oper", null);
    // Simulate the rows a v1 checkpoint from the previous binary restores:
    // the timed row anchored to its arrival two hours late.
    adopted.entries.items[0].expires_at = t + 5 * 3600;
    adopted.now_seconds = t + 2 * 3600 + 5;

    try std.testing.expectEqual(@as(usize, 1), adopted.reanchorTimedExpiries());
    try std.testing.expectEqual(@as(?u64, t + 3 * 3600), adopted.entries.items[0].expires_at);
    try std.testing.expectEqual(@as(?u64, null), adopted.entries.items[1].expires_at);
    try std.testing.expectEqual(@as(usize, 0), adopted.reanchorTimedExpiries());

    // A cold-started peer applying the same signed fact agrees exactly.
    var fresh = AccessStore.init(std.testing.allocator);
    defer fresh.deinit();
    fresh.now_seconds = t + 2 * 3600 + 5;
    try std.testing.expectEqual(ApplyOutcome.applied, try fresh.applyRemote(fact));
    try std.testing.expectEqual(fresh.entries.items[0].expires_at, adopted.entries.items[0].expires_at);
    adopted.now_seconds = t + 3 * 3600;
    try std.testing.expectEqual(@as(?EntryView, null), try adopted.matchHostmask("#mesh", "x!u@legacy.test"));

    // Clock-agnostic stores are left untouched.
    var agnostic = AccessStore.init(std.testing.allocator);
    defer agnostic.deinit();
    try agnostic.add("#mesh", .deny, "*!*@zero.test", "oper", 60);
    agnostic.entries.items[0].expires_at = 61;
    try std.testing.expectEqual(@as(usize, 0), agnostic.reanchorTimedExpiries());
    try std.testing.expectEqual(@as(?u64, 61), agnostic.entries.items[0].expires_at);
}

test "ACCESS expired timed entry leaves a tombstone against ADD replay" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();
    store.now_seconds = 1_700_000_000;

    const grant = RemoteFact{
        .present = true,
        .channel = "#mesh",
        .level = .host,
        .mask = "*!*@temp.test",
        .set_by = "alice",
        .duration = 60,
        .hlc = 1_700_000_000_000,
        .origin_node = 4,
    };
    try std.testing.expectEqual(ApplyOutcome.applied, try store.applyRemote(grant));

    // Advance inside the replay-skew allowance but past the local expiry, so
    // only the prune-time tombstone (not the origin-lifetime check) can stop
    // the resurrection.
    store.now_seconds = 1_700_000_000 + 120;
    _ = store.pruneExpired();
    try std.testing.expectEqual(@as(?EntryView, null), try store.matchHostmask("#mesh", "x!u@temp.test"));
    try std.testing.expectEqual(ApplyOutcome.stale, try store.applyRemote(grant));
    try std.testing.expectEqual(@as(?EntryView, null), try store.matchHostmask("#mesh", "x!u@temp.test"));
}

test "ACCESS applyRemote enforces field bounds on peer input" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();

    var channel_buf: [200]u8 = undefined;
    @memset(&channel_buf, 'a');
    channel_buf[0] = '#';
    try std.testing.expectError(error.InvalidChannel, store.applyRemote(.{
        .present = true,
        .channel = &channel_buf,
        .level = .voice,
        .mask = "*!*@h.test",
        .set_by = "a",
        .hlc = 1,
        .origin_node = 1,
    }));

    var mask_buf: [400]u8 = undefined;
    @memset(&mask_buf, 'a');
    try std.testing.expectError(error.MaskTooLong, store.applyRemote(.{
        .present = true,
        .channel = "#ok",
        .level = .voice,
        .mask = &mask_buf,
        .set_by = "a",
        .hlc = 1,
        .origin_node = 1,
    }));
}

test "ACCESS listPage walks every entry exactly once" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();

    var i: usize = 0;
    while (i < 10) : (i += 1) {
        var mask_buf: [32]u8 = undefined;
        const mask = try std.fmt.bufPrint(&mask_buf, "n{d}!*@h.test", .{i});
        try store.add("#page", .voice, mask, "oper", null);
    }

    var views: [4]EntryView = undefined;
    var seen: usize = 0;
    var offset: usize = 0;
    var pages: usize = 0;
    while (true) {
        const page = try store.listPage(.{ .channel = "#page" }, offset, &views);
        try std.testing.expectEqual(@as(usize, 10), page.total);
        seen += page.rows.len;
        pages += 1;
        offset = page.next_offset orelse break;
        try std.testing.expect(offset > 0);
        try std.testing.expect(pages < 10); // a cursor that never advances would spin
    }
    try std.testing.expectEqual(@as(usize, 10), seen);
    try std.testing.expectEqual(@as(usize, 3), pages);

    // An offset past the end is an empty LAST page, never a loop.
    const past = try store.listPage(.{ .channel = "#page" }, 99, &views);
    try std.testing.expectEqual(@as(usize, 0), past.rows.len);
    try std.testing.expectEqual(@as(?usize, null), past.next_offset);
}

test "ACCESS copyFrom seeds a template channel in merge and replace modes" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();

    try store.add("#tmpl", .host, "*!*@staff.test", "alice", null);
    try store.add("#tmpl", .voice, "*!*@member.test", "alice", null);
    try store.add("#live", .deny, "*!*@spam.test", "bob", null);

    const merged = try store.copyFrom("#live", "#tmpl", .merge);
    try std.testing.expectEqual(@as(usize, 2), merged.copied);
    try std.testing.expectEqual(@as(usize, 0), merged.removed);
    // MERGE keeps what the destination already enforced.
    try std.testing.expectEqual(Level.deny, (try store.matchHostmask("#live", "x!u@spam.test")).?.level);
    try std.testing.expectEqual(Level.host, (try store.matchHostmask("#live", "x!u@staff.test")).?.level);

    const replaced = try store.copyFrom("#live", "#tmpl", .replace);
    try std.testing.expectEqual(@as(usize, 2), replaced.copied);
    try std.testing.expectEqual(@as(usize, 3), replaced.removed);
    // REPLACE drops the destination's own entries first.
    try std.testing.expectEqual(@as(?EntryView, null), try store.matchHostmask("#live", "x!u@spam.test"));
    try std.testing.expectEqual(Level.host, (try store.matchHostmask("#live", "x!u@staff.test")).?.level);

    // Copying a channel onto itself would be a self-clearing no-op in REPLACE.
    try std.testing.expectError(error.InvalidChannel, store.copyFrom("#live", "#LIVE", .merge));
}

test "ACCESS parses the LIST page cursor and COPY subcommand" {
    // A bare trailing cursor pages an unfiltered list: no Level token is numeric,
    // so this is unambiguous.
    const bare = (try parse(&.{ "#c", "LIST", "64" })).list;
    try std.testing.expectEqual(@as(usize, 64), bare.offset);
    try std.testing.expectEqual(@as(?Level, null), bare.level);

    const filtered = (try parse(&.{ "#c", "LIST", "VOICE", "128" })).list;
    try std.testing.expectEqual(@as(usize, 128), filtered.offset);
    try std.testing.expectEqual(@as(?Level, .voice), filtered.level);

    // A mask is not a cursor, and the default page starts at zero.
    const masked = (try parse(&.{ "#c", "LIST", "VOICE", "*!*@1234.test" })).list;
    try std.testing.expectEqual(@as(usize, 0), masked.offset);
    try std.testing.expectEqualStrings("*!*@1234.test", masked.mask.?);

    // Hostile cursors are refused rather than clamped.
    try std.testing.expectError(error.TooManyParameters, parse(&.{ "#c", "LIST", "999999999" }));
    try std.testing.expectError(error.InvalidDuration, parse(&.{ "#c", "LIST", "VOICE", "*!*@h", "999999999999999999999999" }));

    const merge = (try parse(&.{ "#dst", "COPY", "#src" })).copy;
    try std.testing.expectEqualStrings("#dst", merge.destination);
    try std.testing.expectEqualStrings("#src", merge.source);
    try std.testing.expectEqual(AccessStore.CopyMode.merge, merge.mode);

    const replace = (try parse(&.{ "#dst", "COPY", "#src", "REPLACE" })).copy;
    try std.testing.expectEqual(AccessStore.CopyMode.replace, replace.mode);
}

test "cloak ACCESS continuity preserves grant identity and precedence" {
    const c = @import("cloak.zig");
    const key = c.SecretKey.init(@splat(7));
    var old: [253]u8 = undefined;
    const before = try c.cloakOpaqueEpochV4(&old, &key, "203.0.113.9", 1, 86400, .{});
    var mask_buf: [512]u8 = undefined;
    const mask = try std.fmt.bufPrint(&mask_buf, "Nick!*@{s}", .{before});
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();
    try store.add("#cloak", .grant, mask, "oper", null);
    const ctx: cloak_match.Context = .{ .key = key, .suffix = "onyx", .address = "203.0.113.9" };
    try std.testing.expect((try store.matchHostmaskWithCloak("#cloak", "Nick!u@current.onyx", ctx)) != null);
    try std.testing.expect((try store.matchHostmaskWithCloak("#cloak", "Other!u@current.onyx", ctx)) == null);
    try std.testing.expect((try store.matchHostmask("#cloak", "Nick!u@current.onyx")) == null);
    try store.add("#cloak", .deny, "*!*@*", "oper", null);
    try std.testing.expectEqual(Level.deny, (try store.matchHostmaskWithCloak("#cloak", "Nick!u@current.onyx", ctx)).?.level);
}

// DRAFT ONLY — append to src/proto/ircx_access_store.zig after source release.
test "ACCESS observed full identity is distinct from the stored pattern budget" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();
    const nick = "NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN";
    const user = "uuuuuuuuuuuuuuuu";
    const short_v4_host = "0123456789abcdef0123456789abcdef.e2.c127500.opq4.onyx";
    const observed = nick ++ "!" ++ user ++ "@" ++ short_v4_host;
    try std.testing.expect(observed.len > DEFAULT_MAX_MASK_BYTES and observed.len <= 256);
    try store.add("#policy", .deny, nick ++ "!" ++ user ++ "@*", "Owner", null);
    try std.testing.expectEqual(Level.deny, (try store.matchHostmask("#policy", observed)).?.level);
    const unrelated = ("OOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOO") ++ "!" ++ user ++ "@" ++ short_v4_host;
    try std.testing.expect((try store.matchHostmask("#policy", unrelated)) == null);
    // The accepted query must never widen persistent rule budgets.
    const oversized_rule = ("RRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRR") ++ "!*@*";
    try std.testing.expectEqual(@as(usize, 129), oversized_rule.len);
    try std.testing.expectError(error.MaskTooLong, store.add("#policy", .voice, oversized_rule, "Owner", null));
    try std.testing.expectError(error.InvalidMask, store.matchHostmask("#policy", nick ++ "!*@host.test"));
    try std.testing.expectError(error.InvalidMask, store.matchHostmask("#policy", nick ++ "!u@host.test\r\n"));
    const oversized_observed = nick ++ "!" ++ ("uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu") ++ "@" ++ ("hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh");
    try std.testing.expectEqual(@as(usize, 386), oversized_observed.len);
    try std.testing.expectError(error.MaskTooLong, store.matchHostmask("#policy", oversized_observed));
}

test "ACCESS explain typed absolute expiry and readonly lookup share enforcement boundary" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();
    store.now_seconds = 100;
    try store.add("#expiry", .deny, "*!u@private.example", "PrivateIssuer", 10);
    const early = (try store.matchHostmaskWithCloakAt("#expiry", "n!u@private.example", null, 109)).?;
    try std.testing.expectEqual(@as(?u64, 110), early.expires_at);
    try std.testing.expectEqualStrings("PrivateIssuer", early.set_by);
    try std.testing.expectEqual(@as(u64, 100), store.now_seconds);
    try std.testing.expect((try store.matchHostmaskWithCloakAt("#expiry", "n!u@private.example", null, 110)) == null);
    try std.testing.expectEqual(@as(usize, 1), store.entries.items.len);
    store.now_seconds = 109;
    try std.testing.expect((try store.matchHostmask("#expiry", "n!u@private.example")) != null);
    store.now_seconds = 110;
    try std.testing.expect((try store.matchHostmask("#expiry", "n!u@private.example")) == null);
    try std.testing.expectEqual(@as(usize, 1), store.entries.items.len);
}

test "expiry sweep separates expired from expiring within window" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();

    store.now_seconds = 900;
    try store.add("#a", .voice, "old1!*@h.test", "oper", 50); // expires 950
    try store.add("#a", .voice, "old2!*@h.test", "oper", 90); // expires 990
    store.now_seconds = 1000;
    try store.add("#a", .host, "soon!*@h.test", "oper", 50); // expires 1050
    try store.add("#a", .voice, "near!*@h.test", "oper", 10); // expires 1010
    try store.add("#a", .owner, "edge!*@h.test", "oper", 100); // expires 1100
    try store.add("#a", .deny, "far!*@h.test", "oper", 101); // expires 1101
    try store.add("#a", .grant, "perm!*@h.test", "oper", null); // permanent

    var expiring: [8]EntryView = undefined;
    var expired: [8]EntryView = undefined;
    const sweep = store.expirySweep(1000, 100, &expiring, &expired);

    try std.testing.expectEqual(@as(usize, 3), sweep.expiring.len);
    try std.testing.expectEqual(@as(usize, 3), sweep.expiring_total);
    try std.testing.expectEqualStrings("near!*@h.test", sweep.expiring[0].mask);
    try std.testing.expectEqualStrings("soon!*@h.test", sweep.expiring[1].mask);
    try std.testing.expectEqualStrings("edge!*@h.test", sweep.expiring[2].mask);
    try std.testing.expectEqual(@as(usize, 2), sweep.expired.len);
    try std.testing.expectEqual(@as(usize, 2), sweep.expired_total);
    try std.testing.expectEqualStrings("old1!*@h.test", sweep.expired[0].mask);
    try std.testing.expectEqualStrings("old2!*@h.test", sweep.expired[1].mask);
    // Pure: no prune, no clock refresh.
    try std.testing.expectEqual(@as(usize, 7), store.entries.items.len);
    try std.testing.expectEqual(@as(u64, 1000), store.now_seconds);
}

test "expiry sweep cap truncates deterministically and empty store is empty" {
    var empty = AccessStore.init(std.testing.allocator);
    defer empty.deinit();
    var e1: [2]EntryView = undefined;
    var e2: [2]EntryView = undefined;
    const none = empty.expirySweep(1000, 60, &e1, &e2);
    try std.testing.expectEqual(@as(usize, 0), none.expiring.len);
    try std.testing.expectEqual(@as(usize, 0), none.expired.len);
    try std.testing.expectEqual(@as(usize, 0), none.expiring_total);
    try std.testing.expectEqual(@as(usize, 0), none.expired_total);

    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();
    store.now_seconds = 900;
    try store.add("#b", .voice, "z-old!*@h.test", "oper", 10); // 910
    try store.add("#a", .voice, "a-old!*@h.test", "oper", 10); // 910, identity wins tie
    try store.add("#a", .host, "m-old!*@h.test", "oper", 20); // 920
    store.now_seconds = 1000;
    try store.add("#b", .voice, "z-soon!*@h.test", "oper", 10); // 1010
    try store.add("#a", .voice, "a-soon!*@h.test", "oper", 10); // 1010, identity wins tie
    try store.add("#a", .host, "m-soon!*@h.test", "oper", 20); // 1020

    var expiring: [2]EntryView = undefined;
    var expired: [1]EntryView = undefined;
    const sweep = store.expirySweep(1000, 60, &expiring, &expired);
    try std.testing.expectEqual(@as(usize, 3), sweep.expiring_total);
    try std.testing.expectEqual(@as(usize, 3), sweep.expired_total);
    try std.testing.expectEqual(@as(usize, 2), sweep.expiring.len);
    try std.testing.expectEqualStrings("a-soon!*@h.test", sweep.expiring[0].mask);
    try std.testing.expectEqualStrings("z-soon!*@h.test", sweep.expiring[1].mask);
    try std.testing.expectEqual(@as(usize, 1), sweep.expired.len);
    try std.testing.expectEqualStrings("a-old!*@h.test", sweep.expired[0].mask);
    try std.testing.expectEqual(@as(usize, 6), store.entries.items.len);
}

test "expiry sweep pins window edges exactly" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();
    // Build exact expiries by moving the add clock FORWARD only: a local
    // write's expiry is anchored to its HLC stamp, which never steps back.
    store.now_seconds = 990;
    try store.add("#a", .voice, "at-now2!*@h.test", "oper", 10); // expires 1000 == now
    store.now_seconds = 1000;
    try store.add("#a", .voice, "at-now!*@h.test", "oper", 0); // permanent via 0, excluded below
    try store.add("#a", .host, "at-edge!*@h.test", "oper", 100); // expires 1100 == now+window
    try store.add("#a", .owner, "past-edge!*@h.test", "oper", 101); // expires 1101

    var expiring: [4]EntryView = undefined;
    var expired: [4]EntryView = undefined;
    const sweep = store.expirySweep(1000, 100, &expiring, &expired);
    // Expiry == now is expired (same >= rule as isExpiredAt), not expiring.
    try std.testing.expectEqual(@as(usize, 1), sweep.expired.len);
    try std.testing.expectEqualStrings("at-now2!*@h.test", sweep.expired[0].mask);
    // Expiry == now+window is inside the window; now+window+1 is outside.
    try std.testing.expectEqual(@as(usize, 1), sweep.expiring.len);
    try std.testing.expectEqualStrings("at-edge!*@h.test", sweep.expiring[0].mask);

    // Zero window: nothing is expiring, expiry at now stays expired.
    const zero = store.expirySweep(1000, 0, &expiring, &expired);
    try std.testing.expectEqual(@as(usize, 0), zero.expiring.len);
    try std.testing.expectEqual(@as(usize, 1), zero.expired.len);
}

test "preview flags matching subject and not non-matching in input order" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();

    var out: [4]AccessStore.PreviewRow = undefined;
    const result = try store.previewMatch(
        .{ .channel = "#zig", .level = .deny, .mask = "*!*@bad.test", .timeout = 60 },
        &.{ "mallory!u@bad.test", "alice!u@good.test", "bob!u@bad.test" },
        1000,
        &out,
    );
    try std.testing.expectEqualStrings("#zig", result.channel);
    try std.testing.expectEqual(Level.deny, result.level);
    try std.testing.expectEqualStrings("*!*@bad.test", result.mask);
    try std.testing.expectEqual(@as(?u64, 1060), result.expires_at);
    try std.testing.expect(!result.expired);
    try std.testing.expectEqual(@as(usize, 3), result.subjects_total);
    try std.testing.expectEqual(@as(usize, 2), result.matched_total);
    try std.testing.expectEqual(@as(usize, 3), result.rows.len);
    try std.testing.expectEqualStrings("mallory!u@bad.test", result.rows[0].subject);
    try std.testing.expect(result.rows[0].matches);
    try std.testing.expectEqualStrings("alice!u@good.test", result.rows[1].subject);
    try std.testing.expect(!result.rows[1].matches);
    try std.testing.expectEqualStrings("bob!u@bad.test", result.rows[2].subject);
    try std.testing.expect(result.rows[2].matches);
}

test "preview reports expired candidate rule at injected now" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();

    var out: [2]AccessStore.PreviewRow = undefined;
    // Issued at 900 with a 100s timeout: expiry is exactly 1000, which the
    // store's `now >= expires_at` rule treats as expired.
    const result = try store.previewMatch(
        .{ .channel = "#zig", .level = .host, .mask = "*!*@h.test", .timeout = 100, .issued_at = 900 },
        &.{"nick!u@h.test"},
        1000,
        &out,
    );
    try std.testing.expectEqual(@as(?u64, 1000), result.expires_at);
    try std.testing.expect(result.expired);
    try std.testing.expect(result.rows[0].matches);

    const live = try store.previewMatch(
        .{ .channel = "#zig", .level = .host, .mask = "*!*@h.test", .timeout = 100, .issued_at = 900 },
        &.{"nick!u@h.test"},
        999,
        &out,
    );
    try std.testing.expectEqual(@as(?u64, 1000), live.expires_at);
    try std.testing.expect(!live.expired);

    const permanent = try store.previewMatch(
        .{ .channel = "#zig", .level = .host, .mask = "*!*@h.test" },
        &.{"nick!u@h.test"},
        1000,
        &out,
    );
    try std.testing.expectEqual(@as(?u64, null), permanent.expires_at);
    try std.testing.expect(!permanent.expired);
}

test "preview cap truncates in input order and store is unchanged" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();
    store.now_seconds = 500;
    try store.add("#zig", .voice, "keep!*@h.test", "oper", null);
    try store.add("#ops", .host, "other!*@h.test", "oper", 25);

    var before: [4]EntryView = undefined;
    const before_rows = try store.listMatching(.{ .channel = "#zig" }, &before);
    const before_count = store.entries.items.len;
    const before_now = store.now_seconds;
    const before_hlc = store.hlc;
    const before_tombstones = store.tombstoneCount();

    var out: [2]AccessStore.PreviewRow = undefined;
    const result = try store.previewMatch(
        .{ .channel = "#zig", .level = .deny, .mask = "*!*@h.test", .timeout = 10 },
        &.{ "a!u@h.test", "b!u@other.test", "c!u@h.test", "d!u@h.test" },
        1000,
        &out,
    );
    // Caller cap: only the first two subjects, in input order, are returned,
    // while totals describe the full subject list.
    try std.testing.expectEqual(@as(usize, 2), result.rows.len);
    try std.testing.expectEqualStrings("a!u@h.test", result.rows[0].subject);
    try std.testing.expect(result.rows[0].matches);
    try std.testing.expectEqualStrings("b!u@other.test", result.rows[1].subject);
    try std.testing.expect(!result.rows[1].matches);
    try std.testing.expectEqual(@as(usize, 4), result.subjects_total);
    try std.testing.expectEqual(@as(usize, 3), result.matched_total);

    // Pure preview: count, rows, clock, stamps, and tombstones are identical.
    try std.testing.expectEqual(before_count, store.entries.items.len);
    try std.testing.expectEqual(before_now, store.now_seconds);
    try std.testing.expectEqual(before_hlc, store.hlc);
    try std.testing.expectEqual(before_tombstones, store.tombstoneCount());
    var after: [4]EntryView = undefined;
    const after_rows = try store.listMatching(.{ .channel = "#zig" }, &after);
    try std.testing.expectEqual(before_rows.len, after_rows.len);
    for (before_rows, after_rows) |want, got| {
        try std.testing.expectEqualStrings(want.channel, got.channel);
        try std.testing.expectEqual(want.level, got.level);
        try std.testing.expectEqualStrings(want.mask, got.mask);
        try std.testing.expectEqualStrings(want.set_by, got.set_by);
        try std.testing.expectEqual(want.duration, got.duration);
        try std.testing.expectEqual(want.expires_at, got.expires_at);
        try std.testing.expectEqual(want.hlc, got.hlc);
        try std.testing.expectEqual(want.origin_node, got.origin_node);
    }
}

pub const AccessUndoEntrySnapshot = struct {
    present: bool = false,
    set_by_buf: [DEFAULT_MAX_SET_BY_BYTES]u8 = undefined,
    set_by_len: u8 = 0,
    duration: ?u64 = null,

    pub fn setBy(self: *const AccessUndoEntrySnapshot) []const u8 {
        return self.set_by_buf[0..self.set_by_len];
    }

    pub fn eql(a: AccessUndoEntrySnapshot, b: AccessUndoEntrySnapshot) bool {
        if (a.present != b.present) return false;
        if (!a.present) return true;
        return a.duration == b.duration and std.mem.eql(u8, a.setBy(), b.setBy());
    }
};

pub const AccessUndoApplied = struct {
    undo_id: u64,
    level: Level,
    mask: []const u8,
};

pub const AccessUndoError = error{
    NotFound,
    AlreadyUndone,
    Conflict,
} || StoreError;

/// Bounded, zero-heap-allocation ring of reversible channel ACCESS ADD/DELETE
/// changes with exact conflict detection against live store state (Q05).
pub const AccessUndoLedger = struct {
    pub const max_entries: usize = 64;

    const Record = struct {
        occupied: bool = false,
        id: u64 = 0,
        channel_buf: [DEFAULT_MAX_CHANNEL_BYTES]u8 = undefined,
        channel_len: u8 = 0,
        level: Level = .voice,
        mask_buf: [DEFAULT_MAX_MASK_BYTES]u8 = undefined,
        mask_len: u8 = 0,
        before: AccessUndoEntrySnapshot = .{},
        after: AccessUndoEntrySnapshot = .{},
        undone_by: ?u64 = null,

        fn channel(self: *const Record) []const u8 {
            return self.channel_buf[0..self.channel_len];
        }

        fn mask(self: *const Record) []const u8 {
            return self.mask_buf[0..self.mask_len];
        }
    };

    slots: [max_entries]Record = @splat(.{}),
    next_id: u64 = 1,
    write_idx: usize = 0,

    pub fn record(
        self: *AccessUndoLedger,
        channel: []const u8,
        level: Level,
        mask: []const u8,
        before: AccessUndoEntrySnapshot,
        after: AccessUndoEntrySnapshot,
    ) ?u64 {
        if (channel.len == 0 or channel.len > DEFAULT_MAX_CHANNEL_BYTES) return null;
        if (mask.len == 0 or mask.len > DEFAULT_MAX_MASK_BYTES) return null;
        const id = self.next_id;
        self.next_id +%= 1;
        if (self.next_id == 0) self.next_id = 1;
        var slot = &self.slots[self.write_idx];
        slot.* = .{
            .occupied = true,
            .id = id,
            .channel_len = @intCast(channel.len),
            .level = level,
            .mask_len = @intCast(mask.len),
            .before = before,
            .after = after,
            .undone_by = null,
        };
        @memcpy(slot.channel_buf[0..channel.len], channel);
        @memcpy(slot.mask_buf[0..mask.len], mask);
        self.write_idx = (self.write_idx + 1) % max_entries;
        return id;
    }

    fn find(self: *AccessUndoLedger, change_id: u64, channel: []const u8) ?*Record {
        for (&self.slots) |*slot| {
            if (!slot.occupied or slot.id != change_id) continue;
            if (!std.ascii.eqlIgnoreCase(slot.channel(), channel)) return null;
            return slot;
        }
        return null;
    }

    pub fn levelFor(self: *AccessUndoLedger, change_id: u64, channel: []const u8) ?Level {
        const rec = self.find(change_id, channel) orelse return null;
        return rec.level;
    }

    pub fn applyUndo(
        self: *AccessUndoLedger,
        store: *AccessStore,
        change_id: u64,
        channel: []const u8,
        actor: []const u8,
    ) AccessUndoError!AccessUndoApplied {
        const rec = self.find(change_id, channel) orelse return error.NotFound;
        if (rec.undone_by != null) return error.AlreadyUndone;
        const live = store.snapshotEntry(rec.channel(), rec.level, rec.mask()) orelse AccessUndoEntrySnapshot{};
        if (!live.eql(rec.after)) return error.Conflict;

        if (rec.before.present) {
            try store.add(rec.channel(), rec.level, rec.mask(), actor, rec.before.duration);
        } else {
            _ = try store.remove(rec.channel(), rec.level, rec.mask());
        }
        const after_undo = store.snapshotEntry(rec.channel(), rec.level, rec.mask()) orelse AccessUndoEntrySnapshot{};
        const undo_id = self.record(rec.channel(), rec.level, rec.mask(), live, after_undo) orelse 0;
        rec.undone_by = undo_id;
        return .{ .undo_id = undo_id, .level = rec.level, .mask = rec.mask() };
    }
};

test "Wave 31: AccessUndoLedger enforces conflict checks and previewPrecedence detects duplicates and shadowing" {
    var store = AccessStore.init(std.testing.allocator);
    defer store.deinit();
    var ledger: AccessUndoLedger = .{};
    store.now_seconds = 100;

    // Empty store -> effective.
    try std.testing.expectEqual(AccessStore.PrecedenceHint.effective, store.previewPrecedence("#ops", .voice, "*!*@example.com", 100));

    // Record ADD.
    const before = store.snapshotEntry("#ops", .voice, "*!*@example.com") orelse AccessUndoEntrySnapshot{};
    try store.add("#ops", .voice, "*!*@example.com", "Op", null);
    const after = store.snapshotEntry("#ops", .voice, "*!*@example.com").?;
    const id1 = ledger.record("#ops", .voice, "*!*@example.com", before, after).?;

    // Duplicate exact and shadowed by higher level.
    try std.testing.expectEqual(AccessStore.PrecedenceHint.duplicate_exact, store.previewPrecedence("#ops", .voice, "*!*@example.com", 100));
    try store.add("#ops", .host, "*!*@example.com", "Op", null);
    try std.testing.expectEqual(AccessStore.PrecedenceHint.shadowed_by_higher_level, store.previewPrecedence("#ops", .grant, "*!*@example.com", 100));

    // Wrong channel fails closed.
    try std.testing.expectError(error.NotFound, ledger.applyUndo(&store, id1, "#other", "Op"));

    // Undo removes the VOICE entry; double-undo fails closed.
    const applied = try ledger.applyUndo(&store, id1, "#ops", "Op");
    try std.testing.expect(applied.undo_id != 0);
    try std.testing.expect(store.snapshotEntry("#ops", .voice, "*!*@example.com") == null);
    try std.testing.expectError(error.AlreadyUndone, ledger.applyUndo(&store, id1, "#ops", "Op"));

    // External modification causes conflict refusal.
    const b2 = store.snapshotEntry("#ops", .voice, "*!*@conflict.test") orelse AccessUndoEntrySnapshot{};
    try store.add("#ops", .voice, "*!*@conflict.test", "Op", null);
    const a2 = store.snapshotEntry("#ops", .voice, "*!*@conflict.test").?;
    const id2 = ledger.record("#ops", .voice, "*!*@conflict.test", b2, a2).?;
    try store.add("#ops", .voice, "*!*@conflict.test", "OtherOp", 300);
    try std.testing.expectError(error.Conflict, ledger.applyUndo(&store, id2, "#ops", "Op"));
}
