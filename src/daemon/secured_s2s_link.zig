// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Framed secured S2S link: the live-path Mooring handshake over a byte stream.
//!
//! `mooring_session` drives the AKE message-at-a-time; on a real TCP stream the
//! TOFU preamble, M1, and M2 must be delimited so they survive coalescing and
//! splitting. This adapter length-prefixes ONLY those three handshake messages
//! (u32 LE length + payload, reassembled through an inbound buffer). Those three
//! messages — the prekey preamble plus M1/M2 — ARE the handshake and travel in
//! plaintext (their own contents are already AKE-protected).
//!
//! Once the AKE establishes, the inner `S2sLink` CRDT stream is NOT trusted to
//! the wire raw: every byte is wrapped in an AEAD record layer keyed on the
//! Mooring `Established` directional keys (`send_key`/`recv_key`) so the entire
//! post-handshake MESSAGE/MEMBERSHIP/MODE/TOPIC/NICK stream is confidential and
//! tamper-evident on secured mesh links. See `record_*` constants for the wire
//! format. The inner link's own `s2s_frame` decoder still frames the *plaintext*
//! CRDT messages inside each record, so there is no semantic double-framing — the
//! AEAD layer only secures the byte stream the inner decoder consumes.
//!
//! TOFU bootstrap (decision: trust-on-first-use): the responder announces its
//! signed prekey as the preamble; the initiator verifies the signature + validity
//! window and adopts the node id (optionally pinned via `expected_remote`), then
//! runs Noise-IK. Identity keypairs/prekeys are borrowed — keep them alive.
const std = @import("std");

const node_identity = @import("node_identity.zig");
const mooring_session = @import("../crypto/mooring_session.zig");
const hs = @import("../crypto/mooring_handshake.zig");
const xwing = @import("../crypto/xwing.zig");
const node_short_id = @import("../crypto/node_short_id.zig");
const s2s_link = @import("s2s_link.zig");
const mesh_config_compat = @import("mesh_config_compat.zig");
const mesh_digest_sync = @import("mesh_digest_sync.zig");
const session_replica = @import("helix/session_replica.zig");
const s2s_frame = @import("../proto/s2s_frame.zig");
const session_replica_frame = @import("../proto/session_replica_frame.zig");
const signed_frame = @import("../substrate/undertow/signed_frame.zig");
const s2s_peer = @import("../substrate/undertow/s2s_peer.zig");
const message_relay_v2 = @import("../substrate/undertow/message_relay_v2.zig");
const e2ee_group_relay = @import("../substrate/undertow/e2ee_group_relay.zig");
const partition_detector = @import("../substrate/undertow/partition_detector.zig");
const entity_prop_event = @import("../proto/entity_prop_event.zig");
const oper_event = @import("../proto/oper_event.zig");

pub const Role = mooring_session.Role;

/// Bound on a single buffered handshake message (prekey ~1.3KB, M1/M2 a few KB).
const max_handshake_msg: u32 = 64 * 1024;
/// Aligns with `relay_v2_activation.max_roster_entries`: a mesh roster may
/// pin every known node, so the pin table must hold a full roster.
pub const max_expected_remotes: usize = 4096;

// --- Post-AKE AEAD record layer -------------------------------------------
//
// Wire format of one secured record (little-endian), emitted back-to-back:
//
//   [u32 len][ciphertext (len - tag_len bytes)][Poly1305 tag (tag_len bytes)]
//
// `len` counts the ciphertext+tag that follow the 4-byte length prefix (i.e.
// `plaintext_len + record_tag_len`). The ciphertext is the inner CRDT bytes
// sealed with the session `send_key` and a per-record nonce derived from the
// base `send_nonce` plus a strictly-incrementing 64-bit record counter (one
// record per `drainInner` chunk). The peer parses the length prefix, opens the
// record with `recv_key` + the matching counter, and feeds the recovered
// plaintext to the inner link. A tag/length failure drops the link.

const RecordChaCha = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const record_len_prefix: usize = 4;
const record_tag_len: usize = RecordChaCha.tag_length;
/// Keep one complete emitted record within even the 1 MiB pre-registration
/// SendQ. Once matched, server links have a larger floor, but this bound also
/// makes progress safe before that class assignment and under custom classes.
const max_outbound_record_wire_len: usize = 1 * 1024 * 1024;
const max_outbound_record_plaintext: usize = max_outbound_record_wire_len - record_len_prefix - record_tag_len;

/// Upper bound on a single inbound record's `len` field. A drained inner chunk
/// is at most one CRDT frame batch; cap generously but finitely so a desync or
/// hostile peer can't make us buffer unboundedly.
const max_record_len: u32 = 16 * 1024 * 1024;

/// AAD bound into every record: the record counter as 8 LE bytes. This binds the
/// ordinal into the tag so a reordered/replayed record cannot validate against a
/// different position even if an attacker rewrote the length prefix.
fn recordAad(counter: u64) [8]u8 {
    var aad: [8]u8 = undefined;
    std.mem.writeInt(u64, &aad, counter, .little);
    return aad;
}

/// Named errors this adapter raises (it also surfaces handshake, allocation, and
/// inner-link errors; the methods use `anyerror` to carry the union).
pub const HandshakeError = error{ HandshakeTooLarge, RecordTooLarge, PrekeyRejected, UnexpectedRemote, TooManyExpectedRemotes, DuplicateExpectedRemote, PqTrustRootsRequired };

pub const Options = struct {
    allocator: std.mem.Allocator,
    /// Stable Core callback, installed before lazy/resumed inner input exists.
    membership_identity_preparer: ?s2s_peer.MembershipIdentityPreparer = null,
    role: Role,
    /// Borrowed local identity (provides the static + KEM keys and realm).
    identity: *const node_identity.NodeIdentity,
    /// This node's signed prekey (build via `identity.signedPrekey(...)`).
    local_prekey: hs.SignedPrekey,
    cfg: hs.Config,
    rng: std.Io,
    server_name: []const u8,
    /// Human description of THIS node, gossiped to the peer in the CRDT handshake
    /// so remote WHOIS (312) names the right per-server description. Empty = none.
    description: []const u8 = "",
    local_epoch_ms: u64 = 1000,
    channel_name: []const u8 = "#undertow",
    /// Config for the inner Undertow CRDT link created after the AKE.
    inner_config: s2s_link.PeerConfig = .{},
    /// Optional trust pin: require the peer's node id to equal this. Null = TOFU.
    expected_remote: ?[20]u8 = null,
    /// Optional trust pins: require the peer's node id to match one entry. Empty
    /// keeps TOFU. Copied into the link at init.
    expected_remotes: []const [20]u8 = &.{},
    /// Optional node-signing-key allowlist. Empty keeps TOFU. Borrowed; caller
    /// must keep it alive for the link lifetime.
    trusted_node_keys: []const [32]u8 = &.{},
};

const Phase = enum { await_prekey, ake, established };

pub const SecuredLink = struct {
    pub const SessionToken = s2s_link.S2sLink.SessionToken;
    pub const SessionTokenDecision = s2s_link.S2sLink.SessionTokenDecision;
    pub const SessionTokenResolver = s2s_link.S2sLink.SessionTokenResolver;
    pub const SessionTokenNickDecision = s2s_link.S2sLink.SessionTokenNickDecision;
    pub const SessionTokenNickAuthorizer = s2s_link.S2sLink.SessionTokenNickAuthorizer;
    pub const SessionTokenReconcileResult = s2s_link.S2sLink.SessionTokenReconcileResult;

    allocator: std.mem.Allocator,
    role: Role,
    identity: *const node_identity.NodeIdentity,
    local_prekey: hs.SignedPrekey,
    cfg: hs.Config,
    rng: std.Io,
    /// Allocator-owned pin table (see `collectExpectedRemotes`); freed in
    /// `deinit`. A slice, not a `[max_expected_remotes][20]u8` array, so a
    /// full-roster table costs no 80 KiB of struct/stack per link.
    expected_remotes: [][20]u8,
    expected_remote_count: usize = 0,
    trusted_node_keys: []const [32]u8 = &.{},
    server_name: []const u8,
    description: []const u8,
    local_epoch_ms: u64,
    channel_name: []const u8,
    inner_config: s2s_link.PeerConfig,

    phase: Phase,
    session: ?mooring_session.Session = null,
    ephemeral_kem: ?*xwing.KeyPair = null,
    /// Set ONLY on a link resumed across a Helix hot-upgrade: the post-AKE
    /// `Established` (record keys + peer identity) rebuilt from its capsule instead
    /// of re-running the handshake. When present, `session` is null and every
    /// identity/key accessor reads here. See `resumeOuter`.
    resumed_established: ?hs.Established = null,
    inner: ?*s2s_link.S2sLink = null,
    /// Borrowed local-world nick predicate for cross-namespace NICK collision
    /// resolution, retained so it survives the lazy `inner` stand-up (the inner
    /// S2sLink does not exist until the AKE completes). Re-applied to `inner` on
    /// creation. Null until the daemon installs it.
    local_nicks: ?s2s_link.S2sLink.LocalNickResolver = null,
    /// Borrowed residence-proof verifier (Design C / F1), retained so it survives
    /// the lazy `inner` stand-up and is re-applied when the inner peer is created.
    /// Null until the daemon installs it (then no account is ever trusted).
    residence_verifier: ?s2s_link.S2sLink.ResidenceVerifier = null,
    /// Borrowed receiver-side exact-session resolver, retained across the lazy
    /// inner-link stand-up exactly like the residence verifier.
    session_token_resolver: ?SessionTokenResolver = null,
    /// Borrowed exact-token NICKCHANGE authorizer, retained across lazy inner
    /// link creation like the membership token resolver.
    session_token_nick_authorizer: ?SessionTokenNickAuthorizer = null,
    membership_identity_preparer: ?s2s_peer.MembershipIdentityPreparer = null,
    inbuf: std.ArrayList(u8) = .empty,
    out: std.ArrayList(u8) = .empty,
    feed_seq: u64 = 0,
    /// Post-AKE AEAD record counters (per direction). Strictly incremented for
    /// every record so no (key, nonce) pair is ever reused.
    send_counter: u64 = 0,
    recv_counter: u64 = 0,
    /// Reassembly buffer for inbound secured records: the transport delivers a
    /// byte stream, so partial records carry across `feedInner` calls here.
    rec_inbuf: std.ArrayList(u8) = .empty,
    record_stream_poisoned: bool = false,
    /// Peer's latest config-compat record, retained so it can be re-evaluated
    /// after a local reload (`configCompatReport`). Fixed slot, no allocation;
    /// zero length means none received on this link.
    config_compat_peer: [mesh_config_compat.max_record_len]u8 = undefined,
    config_compat_peer_len: std.math.IntFittingRange(0, mesh_config_compat.max_record_len) = 0,
    /// Daemon bookkeeping: this node's record was sent on the current
    /// handshake. Not carried by Helix; a resumed link simply sends again.
    config_compat_sent: bool = false,
    /// M03 digest-exchange bookkeeping for this link (both directions),
    /// allocated on first use and freed with the link. Process-local: not
    /// carried by Helix, so a resumed link starts empty and its first
    /// periodic round re-sends every family.
    digest_sync: ?*mesh_digest_sync.LinkState = null,

    /// Collect `expected_remote` + `expected_remotes` into one owned pin
    /// table. Never truncates: exceeding `max_expected_remotes` is
    /// `error.TooManyExpectedRemotes` and any repeated pin (including
    /// `expected_remote` repeated in the list) is
    /// `error.DuplicateExpectedRemote`. Caller owns the returned slice.
    fn collectExpectedRemotes(allocator: std.mem.Allocator, expected_remote: ?[20]u8, expected_remotes: []const [20]u8) anyerror![][20]u8 {
        const total = expected_remotes.len + @as(usize, if (expected_remote != null) 1 else 0);
        if (total > max_expected_remotes) return error.TooManyExpectedRemotes;
        const out = try allocator.alloc([20]u8, total);
        errdefer allocator.free(out);
        var count: usize = 0;
        if (expected_remote) |pin| {
            out[count] = pin;
            count += 1;
        }
        for (expected_remotes) |pin| {
            for (out[0..count]) |existing| {
                if (std.mem.eql(u8, &existing, &pin)) return error.DuplicateExpectedRemote;
            }
            out[count] = pin;
            count += 1;
        }
        return out;
    }

    fn pqAuthEnabled(opts: Options) bool {
        return (opts.local_prekey.supported_features & hs.feature_pq_auth_mldsa65) != 0 and
            (opts.cfg.supported_features & hs.feature_pq_auth_mldsa65) != 0;
    }

    fn validatePqPolicy(opts: Options, use_pq_auth: bool) anyerror!void {
        if ((opts.cfg.require_pq_auth or opts.cfg.trusted_pq_roots.len != 0) and !use_pq_auth) {
            return error.PqAuthRequired;
        }
        const has_classical_pins = opts.trusted_node_keys.len != 0 or
            opts.expected_remotes.len != 0 or
            opts.expected_remote != null or
            opts.cfg.meshpass_roots.len != 0;
        if (opts.cfg.require_pq_auth and has_classical_pins and opts.cfg.trusted_pq_roots.len == 0) {
            return error.PqTrustRootsRequired;
        }
    }

    /// Initialize. The responder immediately queues its prekey preamble and stands
    /// up its session; the initiator waits for the responder's preamble.
    pub fn init(opts: Options) anyerror!SecuredLink {
        const use_pq_auth = pqAuthEnabled(opts);
        try validatePqPolicy(opts, use_pq_auth);
        const expected = try collectExpectedRemotes(opts.allocator, opts.expected_remote, opts.expected_remotes);
        errdefer opts.allocator.free(expected);
        const expected_count = expected.len;
        var self = SecuredLink{
            .allocator = opts.allocator,
            .membership_identity_preparer = opts.membership_identity_preparer,
            .role = opts.role,
            .identity = opts.identity,
            .local_prekey = opts.local_prekey,
            .cfg = opts.cfg,
            .rng = opts.rng,
            .expected_remotes = expected,
            .expected_remote_count = expected_count,
            .trusted_node_keys = opts.trusted_node_keys,
            .server_name = opts.server_name,
            .description = opts.description,
            .local_epoch_ms = opts.local_epoch_ms,
            .channel_name = opts.channel_name,
            .inner_config = opts.inner_config,
            .phase = if (opts.role == .responder) .ake else .await_prekey,
        };
        if (opts.role == .responder) {
            const ephem = try opts.allocator.create(xwing.KeyPair);
            var ephem_owned = true;
            errdefer if (ephem_owned) {
                ephem.wipe();
                opts.allocator.destroy(ephem);
            };
            ephem.* = xwing.KeyPair.generate(opts.rng);
            const ttl_ms = opts.local_prekey.not_after_ms -| opts.local_prekey.not_before_ms;
            const ephem_prekey = if (use_pq_auth)
                try hs.SignedPrekey.createHybrid(
                    &opts.identity.sign_kp,
                    &opts.identity.pq_sign_kp,
                    ephem,
                    opts.local_prekey.realm,
                    opts.local_prekey.prekey_id,
                    opts.local_prekey.not_before_ms,
                    ttl_ms,
                    opts.local_prekey.usage_bits,
                    opts.local_prekey.supported_bands,
                    opts.local_prekey.supported_features,
                )
            else
                try hs.SignedPrekey.create(
                    &opts.identity.sign_kp,
                    ephem,
                    opts.local_prekey.realm,
                    opts.local_prekey.prekey_id,
                    opts.local_prekey.not_before_ms,
                    ttl_ms,
                    opts.local_prekey.usage_bits,
                    opts.local_prekey.supported_bands,
                    opts.local_prekey.supported_features & ~hs.feature_pq_auth_mldsa65,
                );
            self.ephemeral_kem = ephem;
            ephem_owned = false;
            errdefer self.wipeEphemeralKem();
            self.session = if (use_pq_auth)
                mooring_session.Session.initResponderWithPq(
                    opts.allocator,
                    &opts.identity.sign_kp,
                    &opts.identity.pq_sign_kp,
                    ephem_prekey,
                    &ephem.secret_key,
                    opts.cfg,
                )
            else
                mooring_session.Session.initResponder(
                    opts.allocator,
                    &opts.identity.sign_kp,
                    ephem_prekey,
                    &ephem.secret_key,
                    opts.cfg,
                );
            errdefer if (self.session) |*s| s.deinit();
            // Preamble: announce our signed ephemeral prekey so the initiator runs IK with full FS.
            const wire = try hs.encodeSignedPrekey(opts.allocator, &ephem_prekey);
            defer opts.allocator.free(wire);
            try self.writeFramed(wire);
        }
        return self;
    }

    fn wipeEphemeralKem(self: *SecuredLink) void {
        if (self.ephemeral_kem) |kp| {
            kp.wipe();
            self.allocator.destroy(kp);
            self.ephemeral_kem = null;
        }
    }

    /// Everything needed to rebuild an established secured link across a Helix hot
    /// upgrade WITHOUT re-running the AKE: the outer record-layer secrets/counters
    /// (from `exportOuter` + `Established.deserialize`) plus the inner CRDT link's
    /// bounded identity/transport header (`s2s_link.ResumeHeader` + remote name).
    /// The converged roster rides the capsule's SEPARATE v4 roster block: after
    /// `resumeOuter` the caller primes it via `primeResumedMember`, then RESYNCs —
    /// the peer (whose socket was preserved so it never saw a drop) re-bursts, and
    /// the primed rows dedup instead of re-announcing every member as a JOIN.
    pub const ResumeState = struct {
        established: hs.Established,
        send_counter: u64,
        recv_counter: u64,
        feed_seq: u64,
        inner: s2s_link.S2sLink.ResumeHeader,
        remote_name: []const u8,
        rec_inbuf: []const u8,
        inner_inbuf: []const u8 = &.{},
        now_ms: u64,
        rng_seed: u64,
    };

    /// Rebuild an established secured link from a resume capsule. Borrows the same
    /// identity/config as `init` (via `opts`) and takes ownership of `rs.established`
    /// (moved into `resumed_established`; do NOT deinit it separately). The inner
    /// CRDT link is stood up established with a FRESH empty replica; the caller
    /// restores the carried roster via `primeResumedMember` before feeding bytes.
    pub fn resumeOuter(opts: Options, rs: ResumeState) anyerror!SecuredLink {
        // Validate PQ policy and collect pins before taking ownership of
        // `rs.established`: on any failure the capsule stays the caller's to wipe.
        const use_pq_auth = pqAuthEnabled(opts);
        try validatePqPolicy(opts, use_pq_auth);
        if ((opts.cfg.require_pq_auth or opts.cfg.trusted_pq_roots.len != 0) and
            (rs.established.accepted_features & hs.feature_pq_auth_mldsa65) == 0)
        {
            return error.PqAuthRequired;
        }
        const expected = try collectExpectedRemotes(opts.allocator, opts.expected_remote, opts.expected_remotes);
        errdefer opts.allocator.free(expected);
        const expected_count = expected.len;
        var self = SecuredLink{
            .allocator = opts.allocator,
            .membership_identity_preparer = opts.membership_identity_preparer,
            .role = opts.role,
            .identity = opts.identity,
            .local_prekey = opts.local_prekey,
            .cfg = opts.cfg,
            .rng = opts.rng,
            .expected_remotes = expected,
            .expected_remote_count = expected_count,
            .trusted_node_keys = opts.trusted_node_keys,
            .server_name = opts.server_name,
            .description = opts.description,
            .local_epoch_ms = opts.local_epoch_ms,
            .channel_name = opts.channel_name,
            .inner_config = opts.inner_config,
            .phase = .established,
            .resumed_established = rs.established,
            .send_counter = rs.send_counter,
            .recv_counter = rs.recv_counter,
            .feed_seq = rs.feed_seq,
        };
        // On any failure below, wipe the moved-in record keys (secret hygiene) and
        // free the partial-record carry.
        errdefer self.resumed_established.?.deinit();
        errdefer self.rec_inbuf.deinit(self.allocator);
        try s2s_frame.Decoder.validatePartial(rs.inner_inbuf, opts.inner_config.max_frame_size);
        try self.rec_inbuf.appendSlice(self.allocator, rs.rec_inbuf);

        const link = try self.allocator.create(s2s_link.S2sLink);
        errdefer self.allocator.destroy(link);
        // The peer wipes whatever page it stores. Seal a new one so the
        // borrowed identity key stays mapped for its owner.
        var owned_key = try self.identity.sign_kp.clone();
        link.resumeEstablished(.{
            .allocator = self.allocator,
            .local_node_id = node_short_id.shortId(self.identity.node_id),
            .remote_node_id = rs.inner.remote_node_id,
            .local_epoch_ms = self.local_epoch_ms,
            .server_name = self.server_name,
            .description = self.description,
            .channel_name = self.channel_name,
            .config = self.inner_config,
            .now_ms = rs.now_ms,
            .signing_key = owned_key,
            .admitted_frame_families = rs.established.admitted_frame_families,
            .session_replica_transport_enabled = true,
            .secure_relay_transport_enabled = true,
            .event_spine_v2_transport_enabled = true,
        }, rs.inner, rs.remote_name, rs.rng_seed) catch |err| {
            owned_key.deinit();
            return err;
        };
        // The peer stored this page. Drop the stack handle without unmapping.
        owned_key.secret_key.page = null;
        errdefer link.deinit();
        if (self.membership_identity_preparer) |preparer| link.setMembershipIdentityPreparer(preparer);
        // Restore authenticated plaintext without dispatch or counter changes.
        // The next decrypted record completes this same inner frame.
        try link.peer.decoder.feed(rs.inner_inbuf);
        self.inner = link;
        return self;
    }

    pub fn deinit(self: *SecuredLink) void {
        if (self.session) |*s| s.deinit();
        self.wipeEphemeralKem();
        if (self.resumed_established) |*e| e.deinit();
        if (self.inner) |l| {
            l.deinit();
            self.allocator.destroy(l);
        }
        self.inbuf.deinit(self.allocator);
        self.out.deinit(self.allocator);
        self.rec_inbuf.deinit(self.allocator);
        self.allocator.free(self.expected_remotes);
        if (self.digest_sync) |state| self.allocator.destroy(state);
        self.* = undefined;
    }

    pub fn outbound(self: *const SecuredLink) []const u8 {
        return self.out.items;
    }

    /// Largest prefix of complete encrypted records that fits `max_bytes`.
    /// SendQ pagination must never split a `[len][ciphertext][tag]` record: the
    /// receiver authenticates and advances its counter only at record edges.
    pub fn outboundRecordPrefix(self: *const SecuredLink, max_bytes: usize) []const u8 {
        var cursor: usize = 0;
        while (cursor < self.out.items.len) {
            if (self.out.items.len - cursor < record_len_prefix) break;
            const body_len: usize = std.mem.readInt(
                u32,
                self.out.items[cursor..][0..record_len_prefix],
                .little,
            );
            const record_len = std.math.add(usize, record_len_prefix, body_len) catch break;
            if (record_len > self.out.items.len - cursor or record_len > max_bytes -| cursor) break;
            cursor += record_len;
        }
        return self.out.items[0..cursor];
    }

    /// Consume a prefix previously returned by `outboundRecordPrefix`. Reject a
    /// non-boundary length defensively so callers cannot create an authenticated
    /// stream gap by discarding half a record.
    pub fn consumeOutboundPrefix(self: *SecuredLink, prefix_len: usize) bool {
        if (prefix_len == 0 or prefix_len > self.out.items.len) return false;
        var cursor: usize = 0;
        while (cursor < prefix_len) {
            if (prefix_len - cursor < record_len_prefix) return false;
            const body_len: usize = std.mem.readInt(
                u32,
                self.out.items[cursor..][0..record_len_prefix],
                .little,
            );
            const record_len = std.math.add(usize, record_len_prefix, body_len) catch return false;
            if (record_len > prefix_len - cursor) return false;
            cursor += record_len;
        }
        if (cursor != prefix_len) return false;
        const rest = self.out.items.len - prefix_len;
        std.mem.copyForwards(u8, self.out.items[0..rest], self.out.items[prefix_len..]);
        self.out.shrinkRetainingCapacity(rest);
        return true;
    }

    pub fn clearOutbound(self: *SecuredLink) void {
        self.out.clearRetainingCapacity();
    }
    pub fn established(self: *const SecuredLink) bool {
        return if (self.inner) |l| l.established() else false;
    }

    /// Bounded outer (Mooring record-layer) resume state for the Helix s2s-link
    /// capsule. `established` is a by-value COPY of the live record keys — the
    /// capsule layer serializes it and should wipe its copy afterward. The
    /// `rec_inbuf`/`pending_out` slices are borrowed and valid only until the next
    /// link mutation. Only meaningful once `phase == .established`.
    pub const OuterResume = struct {
        role: Role,
        send_counter: u64,
        recv_counter: u64,
        feed_seq: u64,
        established: hs.Established,
        /// Partial inbound record awaiting more bytes (reassembly carry).
        rec_inbuf: []const u8,
        /// Authenticated prefix of an inner frame spanning encrypted records.
        inner_inbuf: []const u8,
        /// Sealed records not yet drained to the transport (self.out). The
        /// kernel-buffered tail rides the preserved fd; the ConnState app-send
        /// buffer is captured separately by the daemon and ordered BEFORE this.
        pending_out: []const u8,
    };

    /// Snapshot the outer record-layer state needed to resume this link across a
    /// hot upgrade without re-running the AKE. Asserts the link is established.
    pub fn exportOuter(self: *const SecuredLink) OuterResume {
        return self.exportOuterChecked() catch @panic("poisoned or pending secured stream cannot be captured");
    }

    pub fn exportOuterChecked(self: *const SecuredLink) error{ PendingMembership, RecordStreamPoisoned }!OuterResume {
        if (self.record_stream_poisoned) return error.RecordStreamPoisoned;
        if (self.membershipDispatchPaused()) return error.PendingMembership;
        std.debug.assert(self.phase == .established);
        return .{
            .role = self.role,
            .send_counter = self.send_counter,
            .recv_counter = self.recv_counter,
            .feed_seq = self.feed_seq,
            .established = self.establishedKeys().*,
            .rec_inbuf = self.rec_inbuf.items,
            .inner_inbuf = self.inner.?.peer.decoder.accumulator.items,
            .pending_out = self.out.items,
        };
    }

    /// The inner CRDT link's bounded resume header (identity/transport), or null if
    /// the inner link isn't stood up yet.
    pub fn snapshotInner(self: *const SecuredLink) ?s2s_link.S2sLink.ResumeHeader {
        if (self.record_stream_poisoned or self.membershipDispatchPaused()) return null;
        return if (self.inner) |l| l.snapshotResume() else null;
    }

    /// The remote server name for the resume capsule's variable-length field.
    pub fn snapshotInnerRemoteName(self: *const SecuredLink) []const u8 {
        return if (self.inner) |l| l.snapshotRemoteName() else "";
    }

    /// Ask the peer to re-send its full state (post-resume reconverge). Seals the
    /// RESYNC frame into an outbound record; caller flushes `outbound()`.
    pub fn sendResync(self: *SecuredLink) anyerror!void {
        const link = self.inner orelse return;
        try link.sendResync();
        try self.drainInner();
    }

    /// Prime one carried remote member into the resumed inner link's route table
    /// (see `S2sLink.primeResumedMember`). Valid only on a link built by
    /// `resumeOuter`, BEFORE any inbound bytes are fed: the primed roster is what
    /// makes the peer's RESYNC re-burst dedup to `.unchanged` instead of
    /// re-announcing every surviving member as a spurious client-visible JOIN.
    /// Fails closed on a duplicate/conflicting record (`RosterConflict`) so the
    /// adoption path can abort transactionally.
    pub fn primeResumedMember(
        self: *SecuredLink,
        channel: []const u8,
        nick: []const u8,
        node: u64,
        status: u4,
        hlc: u64,
        ident: s2s_peer.MemberIdentity,
        now_ms: i64,
    ) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.primeResumedMember(channel, nick, node, status, hlc, ident, now_ms);
    }

    /// Consume a pending peer RESYNC request; the daemon answers with a full burst.
    pub fn takeResyncRequest(self: *SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.takeResyncRequest();
    }

    /// Consume a repair-triggered daemon resync request from the inner link.
    pub fn takeRepairResyncRequest(self: *SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.takeRepairResyncRequest();
    }

    /// Install (or clear) the borrowed local-world nick predicate for
    /// cross-namespace NICK collision resolution. Retained across the lazy inner
    /// stand-up and applied immediately when `inner` already exists.
    pub fn setLocalNickResolver(self: *SecuredLink, resolver: ?s2s_link.S2sLink.LocalNickResolver) void {
        self.local_nicks = resolver;
        if (self.inner) |l| l.setLocalNickResolver(resolver);
    }

    /// Install (or clear) the daemon's residence-proof verifier (Design C / F1).
    /// Retained across the lazy inner stand-up and applied when `inner` exists.
    pub fn setResidenceVerifier(self: *SecuredLink, verifier: ?s2s_link.S2sLink.ResidenceVerifier) void {
        self.residence_verifier = verifier;
        if (self.inner) |l| l.setResidenceVerifier(verifier);
    }

    /// Install (or clear) the receiver-owned signed-session resolver. Retained
    /// until the encrypted inner link exists, then applied immediately.
    pub fn setSessionTokenResolver(self: *SecuredLink, resolver: ?SessionTokenResolver) void {
        self.session_token_resolver = resolver;
        if (self.inner) |l| l.setSessionTokenResolver(resolver);
    }

    pub fn setSessionTokenNickAuthorizer(self: *SecuredLink, authorizer: ?SessionTokenNickAuthorizer) void {
        self.session_token_nick_authorizer = authorizer;
        if (self.inner) |l| l.setSessionTokenNickAuthorizer(authorizer);
    }

    pub fn setMembershipIdentityPreparer(self: *SecuredLink, preparer: ?s2s_peer.MembershipIdentityPreparer) void {
        self.membership_identity_preparer = preparer;
        if (self.inner) |l| l.setMembershipIdentityPreparer(preparer);
    }

    pub fn rebindSessionToken(self: *SecuredLink, origin_node: u64, nick: []const u8, token: ?SessionToken) anyerror!usize {
        const link = self.inner orelse return 0;
        return link.rebindSessionToken(origin_node, nick, token);
    }

    pub fn reconcileSessionToken(
        self: *SecuredLink,
        token: SessionToken,
        desired_nick: ?[]const u8,
        desired_channels: []const []const u8,
    ) anyerror!SessionTokenReconcileResult {
        const link = self.inner orelse return .{};
        return link.reconcileSessionToken(token, desired_nick, desired_channels);
    }
    pub fn peerShortId(self: *const SecuredLink) ?u64 {
        if (self.session) |s| return s.peerShortId();
        if (self.resumed_established) |e| return node_short_id.shortId(e.peer_node_id);
        return null;
    }
    /// The peer's node id as a `u64` (the authenticated session short id),
    /// matching the plaintext link's `remoteNodeId` shape so generic mesh code
    /// (e.g. network-wide clone aggregation) can key uniformly on either leg.
    pub fn remoteNodeId(self: *const SecuredLink) ?u64 {
        return self.peerShortId();
    }
    pub fn peerNodeId(self: *const SecuredLink) ?[20]u8 {
        if (self.session) |s| return s.peerNodeId();
        if (self.resumed_established) |e| return e.peer_node_id;
        return null;
    }

    /// The peer's authenticated raw Ed25519 signing public key (null before the
    /// AKE establishes). Verifies peer-signed cross-mesh operator grants.
    pub fn peerNodeKey(self: *const SecuredLink) ?[32]u8 {
        if (self.session) |s| return s.peerNodeKey();
        if (self.resumed_established) |e| return e.peer_node_key;
        return null;
    }

    fn trustRootAllows(self: *const SecuredLink, key: [32]u8) bool {
        if (self.trusted_node_keys.len == 0) return true;
        for (self.trusted_node_keys) |trusted| {
            if (std.mem.eql(u8, trusted[0..], key[0..])) return true;
        }
        return false;
    }

    pub fn channelMembers(self: *const SecuredLink, channel: []const u8) []const s2s_peer.MemberInfo {
        return if (self.inner) |l| l.channelMembers(channel) else &.{};
    }

    /// Aggregate mesh-replicated channel MODE flags for `channel` (null if never
    /// gossiped, or the inner link is not yet established).
    pub fn channelModeFlags(self: *const SecuredLink, channel: []const u8) ?s2s_peer.ChannelModeFlags {
        return if (self.inner) |l| l.channelModeFlags(channel) else null;
    }

    /// Topic the inner peer has published for `channel` (borrowed; null if none).
    pub fn channelTopic(self: *const SecuredLink, channel: []const u8) ?s2s_peer.TopicView {
        return if (self.inner) |l| l.channelTopic(channel) else null;
    }

    /// Iterator over channel names with a live remote roster on this peer, or
    /// null when the inner link is absent. Used by LIST/LISTX for mesh-wide
    /// channel enumeration.
    pub fn channelNames(self: *const SecuredLink) ?s2s_peer.ChannelNameIterator {
        return if (self.inner) |l| l.channelNames() else null;
    }

    /// Distinct remote nicks announced across this link (mesh user-count input).
    pub fn remoteNickCount(self: *const SecuredLink) usize {
        return if (self.inner) |l| l.remoteNickCount() else 0;
    }

    pub fn remoteName(self: *const SecuredLink) []const u8 {
        return if (self.inner) |l| l.remoteName() else "";
    }

    /// Latest sampled mesh PING→PONG RTT in ms (null until the first sample).
    pub fn lastRttMs(self: *const SecuredLink) ?u32 {
        return if (self.inner) |l| l.lastRttMs() else null;
    }

    /// Emit a timestamped RTT probe over the secured inner CRDT stream.
    pub fn probeRtt(self: *SecuredLink, now_ms: u64) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.probeRtt(now_ms);
        try self.drainInner();
    }

    /// The remote peer's own gossiped server description, resolved in the
    /// route-table/registry id space (matching WHOIS 312) rather than via
    /// `remoteNodeId()` (the authenticated shortId, which does NOT key the
    /// registry). Null before the inner link stands up / when none was carried.
    pub fn remoteDescription(self: *const SecuredLink) ?[]const u8 {
        return if (self.inner) |l| l.remoteDescription() else null;
    }

    /// Which node (if known) owns `nick`, per this peer's route table.
    pub fn routeNickNode(self: *const SecuredLink, nick: []const u8) ?u64 {
        return if (self.inner) |l| l.routeNickNode(nick) else null;
    }

    pub fn bestNickClaim(self: *const SecuredLink, nick: []const u8) ?s2s_link.NickClaim {
        return if (self.inner) |l| l.bestNickClaim(nick) else null;
    }

    /// Find `nick` in this peer's converged remote channel rosters (ASCII
    /// case-insensitive). Borrowed; valid until the next membership mutation.
    pub fn findRemoteMember(self: *const SecuredLink, nick: []const u8) ?s2s_peer.MemberInfo {
        return if (self.inner) |l| l.findRemoteMember(nick) else null;
    }

    /// Server name registered for `node` (handshake or gossiped registry).
    pub fn nodeName(self: *const SecuredLink, node: u64) ?[]const u8 {
        return if (self.inner) |l| l.nodeName(node) else null;
    }

    /// Server description registered for `node`, or null when unknown/empty.
    pub fn nodeDescription(self: *const SecuredLink, node: u64) ?[]const u8 {
        return if (self.inner) |l| l.nodeDescription(node) else null;
    }

    /// Announce a local member to the peer over the secured CRDT link (no-op until
    /// established), carrying the member's real username/realname/visible-host.
    /// Outbound bytes accumulate in `out`.
    pub fn sendMembership(self: *SecuredLink, channel: []const u8, nick: []const u8, status: u4, hlc: u64, present: bool, ident: s2s_peer.MemberIdentity, setter: []const u8) anyerror!void {
        const link = self.inner orelse return;
        try link.sendMembership(channel, nick, status, hlc, present, ident, setter);
        try self.drainInner();
    }

    /// Mark completion of one full outbound membership snapshot and seal the
    /// authenticated marker after every preceding membership record.
    pub fn sendMembershipSync(self: *SecuredLink) anyerror!void {
        const link = self.inner orelse return;
        try link.sendMembershipSync();
        try self.drainInner();
    }

    /// Announce aggregate local boolean MODE flags for `channel` over the
    /// secured CRDT link (no-op until established). Outbound bytes accumulate in
    /// `out`.
    pub fn sendChannelModeFlags(self: *SecuredLink, channel: []const u8, flags: u16, hlc: u64) anyerror!void {
        const link = self.inner orelse return;
        try link.sendChannelModeFlags(channel, flags, hlc);
        try self.drainInner();
    }

    /// Announce a full local parameter/IRCX channel-state snapshot over the
    /// secured CRDT link. Outbound bytes accumulate in `out`.
    pub fn sendChannelModeState(self: *SecuredLink, ev: s2s_link.ChannelModeStateEvent) anyerror!void {
        const link = self.inner orelse return;
        try link.sendChannelModeState(ev);
        try self.drainInner();
    }

    /// Announce a local IRCX channel PROP set/delete (or re-broadcast a remote
    /// one) over the secured CRDT link. Outbound bytes accumulate in `out`.
    /// `origin` carries the ORIGINAL author's node id + self-contained multi-hop
    /// origin signature (see `S2sLink.sendChannelProp`).
    pub fn sendChannelProp(
        self: *SecuredLink,
        channel: []const u8,
        key: []const u8,
        value: []const u8,
        owner: []const u8,
        hlc: u64,
        present: bool,
        origin: s2s_peer.S2sPeer.PropOrigin,
    ) anyerror!void {
        const link = self.inner orelse return;
        try link.sendChannelProp(channel, key, value, owner, hlc, present, origin);
        try self.drainInner();
    }

    /// Announce a local IRCX user/member PROP set/delete (or re-broadcast a remote
    /// one) over the secured CRDT link via ENTITY_PROP. Outbound bytes accumulate
    /// in `out`. `origin` carries the ORIGINAL author's node id + self-contained
    /// multi-hop origin signature (see `S2sLink.sendEntityProp`).
    pub fn sendEntityProp(
        self: *SecuredLink,
        kind: entity_prop_event.EntityKind,
        entity: []const u8,
        key: []const u8,
        value: []const u8,
        owner: []const u8,
        hlc: u64,
        present: bool,
        origin: s2s_peer.S2sPeer.PropOrigin,
    ) anyerror!void {
        const link = self.inner orelse return;
        if (key.len >= 12 and std.ascii.eqlIgnoreCase(key[0..12], "read.marker/")) {
            if (!link.supportsReadMarkers()) return error.ReadMarkersUnavailable;
            // Reserve both queues before publishing private plaintext. A retry
            // must not duplicate a fact left behind by outer ciphertext OOM.
            if (link.outbound().len != 0) return error.PendingInnerOutbound;
            const transport_len = try entity_prop_event.encodedLen(.{
                .kind = kind,
                .entity = entity,
                .key = key,
                .value = value,
                .owner = owner,
                .hlc = hlc,
                .present = present,
                .origin_node = origin.node,
                .origin_pubkey = origin.pubkey,
                .origin_sig = origin.sig,
            });
            const inner_len = s2s_frame.header_len + signed_frame.header_len + transport_len;
            try self.out.ensureUnusedCapacity(self.allocator, record_len_prefix + record_tag_len + inner_len);
            try link.reserveOutboundCapacity(inner_len);
        }
        try link.sendEntityProp(kind, entity, key, value, owner, hlc, present, origin);
        try self.drainInner();
    }

    /// Announce a local channel topic change over the secured CRDT link.
    pub fn sendTopic(
        self: *SecuredLink,
        channel: []const u8,
        topic: []const u8,
        setter: []const u8,
        set_at: i64,
        hlc: u64,
        present: bool,
    ) anyerror!void {
        const link = self.inner orelse return;
        try link.sendTopic(channel, topic, setter, set_at, hlc, present);
        try self.drainInner();
    }

    /// Announce a local user's nick change over the secured CRDT link.
    pub fn sendNickChange(
        self: *SecuredLink,
        old_nick: []const u8,
        new_nick: []const u8,
        ident: s2s_peer.MemberIdentity,
        hlc: u64,
    ) anyerror!void {
        const link = self.inner orelse return;
        try link.sendNickChange(old_nick, new_nick, ident, hlc);
        try self.drainInner();
    }

    /// Drain remote channel topic changes for the daemon to apply + emit.
    pub fn takeTopicChanges(self: *SecuredLink) anyerror![]s2s_peer.S2sPeer.TopicDelta {
        const link = self.inner orelse return &.{};
        return link.takeTopicChanges();
    }

    /// Drain remote user nick changes for the daemon to surface as NICK lines.
    pub fn takeNickChanges(self: *SecuredLink) anyerror![]s2s_peer.S2sPeer.NickDelta {
        const link = self.inner orelse return &.{};
        return link.takeNickChanges();
    }

    /// Transfer the next MEMBERSHIP/NICK delta in peer application order.
    pub fn takeNextIdentityTransition(self: *SecuredLink) ?s2s_peer.S2sPeer.IdentityTransition {
        const link = self.inner orelse return null;
        return link.takeNextIdentityTransition();
    }

    /// Peek a leading membership delta without crossing an intervening NICK.
    pub fn peekNextMembershipTransition(self: *const SecuredLink) ?*const s2s_peer.S2sPeer.MembershipDelta {
        const link = self.inner orelse return null;
        return link.peekNextMembershipTransition();
    }

    /// Forward a cross-node user message over the secured CRDT link.
    pub fn sendMessage(self: *SecuredLink, msg: s2s_link.RelayMessage) anyerror!void {
        const link = self.inner orelse return;
        try link.sendMessage(msg);
        try self.drainInner();
    }

    /// Drain inbound cross-node messages decoded by the inner link. Caller owns
    /// the slice + each Owned (deinit each, free the slice).
    pub fn takeInbound(self: *SecuredLink) anyerror![]s2s_peer.InboundMessage {
        const link = self.inner orelse return &.{};
        return link.takeInbound();
    }

    pub fn supportsSecureRelayV2(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsSecureRelayV2();
    }

    pub fn supportsSecureRelayV2Guest(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsSecureRelayV2Guest();
    }

    pub fn supportsRelayV2AckConfirm(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsRelayV2AckConfirm();
    }

    pub fn sendMessageV2(self: *SecuredLink, msg: s2s_link.RelayMessageV2) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.sendMessageV2(msg);
        try self.drainInner();
    }

    pub fn forwardMessageV2(self: *SecuredLink, wire: []const u8) anyerror!bool {
        const link = self.inner orelse return error.NotEstablished;
        const emitted = try link.forwardMessageV2(wire);
        if (emitted) try self.drainInner();
        return emitted;
    }

    pub fn replayRetainedMessageV2Wire(self: *SecuredLink, wire: []const u8) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.replayRetainedMessageV2Wire(wire);
        try self.drainInner();
    }

    pub fn takeInboundV2(self: *SecuredLink) anyerror![]s2s_link.InboundMessageV2 {
        const link = self.inner orelse return self.allocator.alloc(s2s_link.InboundMessageV2, 0);
        return link.takeInboundV2();
    }

    pub fn supportsE2eeGroup(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsE2eeGroup();
    }

    pub fn supportsE2eeGroupAckConfirm(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsE2eeGroupAckConfirm();
    }

    pub fn sendE2eeGroup(self: *SecuredLink, record: s2s_link.E2eeGroupRelay) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.sendE2eeGroup(record);
        try self.drainInner();
    }

    pub fn forwardE2eeGroup(self: *SecuredLink, wire: []const u8) anyerror!bool {
        const link = self.inner orelse return error.NotEstablished;
        const emitted = try link.forwardE2eeGroup(wire);
        if (emitted) try self.drainInner();
        return emitted;
    }

    pub fn replayRetainedE2eeGroupWire(
        self: *SecuredLink,
        wire: []const u8,
    ) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.replayRetainedE2eeGroupWire(wire);
        try self.drainInner();
    }

    pub fn takeInboundE2eeGroup(self: *SecuredLink) anyerror![]s2s_link.InboundE2eeGroup {
        const link = self.inner orelse
            return self.allocator.alloc(s2s_link.InboundE2eeGroup, 0);
        return link.takeInboundE2eeGroup();
    }

    pub fn sendE2eeGroupAck(
        self: *SecuredLink,
        id: s2s_link.E2eeGroupRelayId,
    ) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.sendE2eeGroupAck(id);
        try self.drainInner();
    }

    pub fn sendE2eeGroupAckConfirm(
        self: *SecuredLink,
        id: s2s_link.E2eeGroupRelayId,
    ) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.sendE2eeGroupAckConfirm(id);
        try self.drainInner();
    }

    pub fn takeInboundE2eeGroupAcks(
        self: *SecuredLink,
    ) anyerror![]s2s_link.E2eeGroupRelayId {
        const link = self.inner orelse
            return self.allocator.alloc(s2s_link.E2eeGroupRelayId, 0);
        return link.takeInboundE2eeGroupAcks();
    }

    pub fn takeInboundE2eeGroupAckConfirms(
        self: *SecuredLink,
    ) anyerror![]s2s_link.E2eeGroupRelayId {
        const link = self.inner orelse
            return self.allocator.alloc(s2s_link.E2eeGroupRelayId, 0);
        return link.takeInboundE2eeGroupAckConfirms();
    }

    pub fn probeE2eeGroupCurrent(self: *SecuredLink) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.probeE2eeGroupCurrent();
        try self.drainInner();
    }

    pub fn takeDroppedE2eeGroupFrames(self: *SecuredLink) u64 {
        const link = self.inner orelse return 0;
        return link.takeDroppedE2eeGroupFrames();
    }

    pub fn takeRejectedE2eeGroupFrames(self: *SecuredLink) u64 {
        const link = self.inner orelse return 0;
        return link.takeRejectedE2eeGroupFrames();
    }

    pub fn sendMessageV2Ack(self: *SecuredLink, id: message_relay_v2.RelayId) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.sendMessageV2Ack(id);
        try self.drainInner();
    }

    pub fn sendMessageV2AckConfirm(self: *SecuredLink, id: message_relay_v2.RelayId) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.sendMessageV2AckConfirm(id);
        try self.drainInner();
    }

    pub fn probeRelayV2Current(self: *SecuredLink) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.probeRelayV2Current();
        try self.drainInner();
    }

    pub fn probeSecureRelayV2Guest(self: *SecuredLink) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.probeSecureRelayV2Guest();
        try self.drainInner();
    }

    pub fn takeInboundV2Acks(self: *SecuredLink) anyerror![]message_relay_v2.RelayId {
        const link = self.inner orelse
            return self.allocator.alloc(message_relay_v2.RelayId, 0);
        return link.takeInboundV2Acks();
    }

    pub fn takeInboundV2AckConfirms(self: *SecuredLink) anyerror![]message_relay_v2.RelayId {
        const link = self.inner orelse
            return self.allocator.alloc(message_relay_v2.RelayId, 0);
        return link.takeInboundV2AckConfirms();
    }

    pub fn takeDroppedRelayV2Frames(self: *SecuredLink) u64 {
        const link = self.inner orelse return 0;
        return link.takeDroppedRelayV2Frames();
    }

    pub fn takeRejectedRelayV2Frames(self: *SecuredLink) u64 {
        const link = self.inner orelse return 0;
        return link.takeRejectedRelayV2Frames();
    }

    /// Drain remote channel membership changes (JOIN/PART) for the daemon to
    /// surface to local members. Caller owns the slice + each delta's strings.
    pub fn takeMembershipChanges(self: *SecuredLink) anyerror![]s2s_peer.S2sPeer.MembershipDelta {
        const link = self.inner orelse return &.{};
        return link.takeMembershipChanges();
    }

    pub fn processDeferredResidenceFrames(self: *SecuredLink, now_ms: u64) void {
        const link = self.inner orelse return;
        link.processDeferredResidenceFrames(now_ms);
    }

    pub fn discardDeferredResidenceFrames(self: *SecuredLink) void {
        const link = self.inner orelse return;
        link.discardDeferredResidenceFrames();
    }

    /// Drain remote channel MODE flag changes for the daemon to apply and
    /// surface to local members. Caller owns the slice + each delta's string.
    pub fn takeChannelModeFlagChanges(self: *SecuredLink) anyerror![]s2s_peer.S2sPeer.ChannelModeFlagsDelta {
        const link = self.inner orelse return &.{};
        return link.takeChannelModeFlagChanges();
    }

    /// Drain remote parameter/IRCX channel-state snapshots for daemon-side apply.
    pub fn takeChannelModeStateChanges(self: *SecuredLink) anyerror![]s2s_peer.S2sPeer.ChannelModeStateDelta {
        const link = self.inner orelse return &.{};
        return link.takeChannelModeStateChanges();
    }

    /// Drain remote direct-owned frames rejected for origin/peer mismatch.
    pub fn takeRejectedOriginFrames(self: *SecuredLink) u64 {
        const link = self.inner orelse return 0;
        return link.takeRejectedOriginFrames();
    }

    /// Announce a local channel list-mode (+b/+e/+I) change over the secured
    /// link. Outbound bytes accumulate in `out`.
    pub fn sendChannelList(
        self: *SecuredLink,
        channel: []const u8,
        kind: s2s_peer.S2sPeer.ChannelListDelta.Kind,
        mask: []const u8,
        setter: []const u8,
        set_at: i64,
        hlc: u64,
        present: bool,
    ) anyerror!void {
        const link = self.inner orelse return;
        try link.sendChannelList(channel, kind, mask, setter, set_at, hlc, present);
        try self.drainInner();
    }

    /// Drain remote channel list-mode changes decoded by the inner link.
    pub fn takeChannelListChanges(self: *SecuredLink) anyerror![]s2s_peer.S2sPeer.ChannelListDelta {
        const link = self.inner orelse return &.{};
        return link.takeChannelListChanges();
    }

    /// Drain remote channel PROP changes for daemon-side LWW apply.
    pub fn takeChannelPropChanges(self: *SecuredLink) anyerror![]s2s_peer.S2sPeer.ChannelPropDelta {
        const link = self.inner orelse return &.{};
        return link.takeChannelPropChanges();
    }

    /// Drain remote user/member PROP changes (ENTITY_PROP) for daemon-side LWW
    /// apply.
    pub fn takeEntityPropChanges(self: *SecuredLink) anyerror![]s2s_peer.S2sPeer.EntityPropDelta {
        const link = self.inner orelse return &.{};
        return link.takeEntityPropChanges();
    }

    /// Forward a signed cross-mesh operator grant to the peer over the secured
    /// CRDT link (no-op until established). Outbound bytes accumulate in `out`.
    pub fn sendOperGrant(self: *SecuredLink, signed: []const u8) anyerror!void {
        const link = self.inner orelse return;
        try link.sendOperGrant(signed);
        try self.drainInner();
    }

    /// Drain queued inbound oper-grant payloads decoded by the inner link. Caller
    /// owns + frees each slice and the outer slice. Verify each against
    /// `peerNodeKey()` before trusting it.
    pub fn takeOperGrants(self: *SecuredLink) anyerror![][]u8 {
        const link = self.inner orelse return &.{};
        return link.takeOperGrants();
    }

    /// Send this node's config/cloak compatibility record. The record is bound
    /// to the local node signing key, this link's Mooring-authenticated peer
    /// key, a fresh nonce from the link RNG and the binding derived from this
    /// Mooring session's root key, so it verifies only at this peer on this
    /// session. Fails closed with `error.ConfigCompatUnavailable` before the
    /// AKE establishes. An encode error queues nothing. If sealing fails after
    /// the inner frame is queued, `out` gains no partial record and the frame
    /// stays queued for the next drain; a retry only adds a newer record,
    /// which the peer's latest-wins slot absorbs.
    pub fn sendConfigCompat(self: *SecuredLink, profile: *const mesh_config_compat.LocalProfile) anyerror!void {
        const link = self.inner orelse return error.ConfigCompatUnavailable;
        var buf: [mesh_config_compat.max_record_len]u8 = undefined;
        const record = try self.sealConfigCompat(profile, &buf);
        try link.sendConfigCompat(record);
        try self.drainInner();
    }

    /// Move the latest pending peer record (if any) into this link's retained
    /// slot and evaluate it against `profile`. Null when no new record
    /// arrived. The returned report holds no peer bytes.
    pub fn takeConfigCompatReport(self: *SecuredLink, profile: *const mesh_config_compat.LocalProfile) ?mesh_config_compat.Report {
        const link = self.inner orelse return null;
        var buf: [mesh_config_compat.max_record_len]u8 = undefined;
        const record = link.takeConfigCompat(&buf) orelse return null;
        self.retainConfigCompat(record);
        return self.configCompatReport(profile);
    }

    /// Move a pending peer record (if any) into the retained slot without
    /// evaluating it. True when a new record arrived.
    pub fn absorbConfigCompat(self: *SecuredLink) bool {
        const link = self.inner orelse return false;
        var buf: [mesh_config_compat.max_record_len]u8 = undefined;
        const record = link.takeConfigCompat(&buf) orelse return false;
        self.retainConfigCompat(record);
        return true;
    }

    /// One-shot edge: the peer proved the config-compat extension on this
    /// handshake, so this node's record must be (re)sent.
    pub fn takeConfigCompatReady(self: *SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.takeConfigCompatReady();
    }

    pub fn supportsConfigCompat(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsConfigCompat();
    }

    /// Queue one M03 digest-exchange body on the secured stream. Fails closed
    /// with `error.DigestSyncUnavailable` before the AKE or without the
    /// peer's extension proof. Like `sendConfigCompat`, a seal failure after
    /// the inner frame is queued leaves it for the next drain.
    pub fn sendDigestFrame(self: *SecuredLink, frame_type: s2s_frame.FrameType, payload: []const u8) anyerror!void {
        const link = self.inner orelse return error.DigestSyncUnavailable;
        try link.sendDigestFrame(frame_type, payload);
        try self.drainInner();
    }

    pub fn takeDigestFrames(self: *SecuredLink) ![][]u8 {
        const link = self.inner orelse return &.{};
        return link.takeDigestFrames();
    }

    pub fn takeDigestFramesLost(self: *SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.takeDigestFramesLost();
    }

    pub fn supportsDigestSync(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsDigestSync();
    }

    /// This link's digest-exchange state, allocated on first use. Null only
    /// on allocation failure; callers then take the full-burst path.
    pub fn digestSyncState(self: *SecuredLink) ?*mesh_digest_sync.LinkState {
        if (self.digest_sync) |state| return state;
        const state = self.allocator.create(mesh_digest_sync.LinkState) catch return null;
        state.* = .{};
        self.digest_sync = state;
        return state;
    }

    /// Re-evaluate the peer's last received record against `profile` without
    /// consuming it, e.g. after a local config reload, so a fix on this node
    /// is reflected without the peer resending. Null when no record has been
    /// retained on this link (the slot does not ride a Helix capsule; the
    /// caller then keeps its previous report until the peer sends again).
    pub fn configCompatReport(self: *const SecuredLink, profile: *const mesh_config_compat.LocalProfile) ?mesh_config_compat.Report {
        if (self.config_compat_peer_len == 0) return null;
        const record = self.config_compat_peer[0..self.config_compat_peer_len];
        const peer_key = self.peerNodeKey() orelse return .unknown(.misbound);
        var binding = self.configCompatBinding() orelse return .unknown(.misbound);
        defer std.crypto.secureZero(u8, &binding);
        return mesh_config_compat.evaluate(profile, self.identity.sign_kp.public_key, peer_key, &binding, record);
    }

    /// Encode this node's record for the authenticated peer on this session.
    fn sealConfigCompat(self: *SecuredLink, profile: *const mesh_config_compat.LocalProfile, out: *[mesh_config_compat.max_record_len]u8) anyerror![]const u8 {
        const peer_key = self.peerNodeKey() orelse return error.ConfigCompatUnavailable;
        var binding = self.configCompatBinding() orelse return error.ConfigCompatUnavailable;
        defer std.crypto.secureZero(u8, &binding);
        var nonce: [mesh_config_compat.nonce_len]u8 = undefined;
        self.rng.random(&nonce);
        return mesh_config_compat.encodeRecord(profile, self.identity.sign_kp.public_key, peer_key, &binding, nonce, out);
    }

    /// Latest wins. The bytes arrived inside this session's AEAD records from
    /// the authenticated peer; `evaluate` still checks their addressing and
    /// session binding on every read.
    fn retainConfigCompat(self: *SecuredLink, record: []const u8) void {
        std.debug.assert(record.len != 0 and record.len <= mesh_config_compat.max_record_len);
        @memcpy(self.config_compat_peer[0..record.len], record);
        self.config_compat_peer_len = @intCast(record.len);
    }

    /// Per-session binding from the Mooring root key (live or Helix-resumed).
    /// Secret: the caller wipes it. Null before establishment.
    fn configCompatBinding(self: *const SecuredLink) ?[mesh_config_compat.link_binding_len]u8 {
        if (self.inner == null) return null;
        return mesh_config_compat.deriveLinkBinding(self.establishedKeys().root_key.expose());
    }

    /// Ship a live-session migration capsule (`migration_relay` frame bytes) to
    /// the peer over the secured CRDT link (no-op until established). The capsule
    /// carries sensitive session state, so it only rides the authenticated,
    /// encrypted leg — never the plaintext S2S path.
    pub fn sendSessionMigrate(self: *SecuredLink, frame_bytes: []const u8) anyerror!void {
        const link = self.inner orelse return;
        try link.sendSessionMigrate(frame_bytes);
        try self.drainInner();
    }

    /// Drain queued inbound session-migration capsules decoded by the inner link.
    /// Caller owns + frees each raw frame-bytes slice and the outer slice; each is
    /// verified+decoded by `MigrationTarget.accept` before any state is restored.
    pub fn takeSessionMigrations(self: *SecuredLink) anyerror![][]u8 {
        const link = self.inner orelse return &.{};
        return link.takeSessionMigrations();
    }

    pub fn sendSessionMigrateConsumed(self: *SecuredLink, payload: []const u8) anyerror!void {
        const link = self.inner orelse return;
        try link.sendSessionMigrateConsumed(payload);
        try self.drainInner();
    }

    pub fn takeSessionMigrateConsumed(self: *SecuredLink) anyerror![][]u8 {
        const link = self.inner orelse return &.{};
        return link.takeSessionMigrateConsumed();
    }

    pub fn supportsSessionGroupV4(self: *const SecuredLink) bool {
        return if (self.inner) |link| link.supportsSessionGroupV4() else false;
    }

    pub fn supportsSessionReplicaV2(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsSessionReplicaV2();
    }

    pub fn sendSessionReplica(self: *SecuredLink, kind: s2s_link.SessionReplicaKind, signed_payload: []const u8) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        // SESSION_REPLICA replay advances its retained cursor only after this
        // method succeeds, so it cannot tolerate plaintext residue when an outer
        // allocation fails. Reserve both no-fail commit edges before the pure
        // peer encoder allocates/signs anything: all scratch failures then occur
        // before ByteSink mutation, and drainInner seals without allocation.
        if (link.outbound().len != 0) return error.PendingInnerOutbound;
        const transport_len = try session_replica_frame.encodedLen(signed_payload.len);
        const inner_len = try std.math.add(
            usize,
            s2s_frame.header_len + signed_frame.header_len,
            transport_len,
        );
        const record_len = try std.math.add(
            usize,
            record_len_prefix + record_tag_len,
            inner_len,
        );
        try self.out.ensureUnusedCapacity(self.allocator, record_len);
        try link.reserveOutboundCapacity(inner_len);
        try link.sendSessionReplica(kind, signed_payload);
        try self.drainInner();
    }

    pub fn sendSessionReplicaOffer(self: *SecuredLink, signed_offer: []const u8) anyerror!void {
        try self.sendSessionReplica(.offer, signed_offer);
    }

    pub fn sendSessionReplicaAck(self: *SecuredLink, signed_ack: []const u8) anyerror!void {
        try self.sendSessionReplica(.ack, signed_ack);
    }

    pub fn sendSessionReplicaRevoke(self: *SecuredLink, signed_revoke: []const u8) anyerror!void {
        try self.sendSessionReplica(.revoke, signed_revoke);
    }

    pub fn supportsSessionAttachmentLeaseV2(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsSessionAttachmentLeaseV2();
    }

    pub fn sendSessionAttachmentLease(self: *SecuredLink, signed_lease: []const u8) anyerror!void {
        try self.sendSessionReplica(.attachment_lease, signed_lease);
    }

    /// Caller owns the slice and must deinit each item. `via_peer` is preserved
    /// from the authenticated inner link for future multipath Store application.
    pub fn takeSessionReplicaFrames(self: *SecuredLink) anyerror![]s2s_link.InboundSessionReplica {
        const link = self.inner orelse return self.allocator.alloc(s2s_link.InboundSessionReplica, 0);
        return link.takeSessionReplicaFrames();
    }

    pub fn takeNextSessionReplicaFrame(self: *SecuredLink) ?s2s_link.InboundSessionReplica {
        const link = self.inner orelse return null;
        return link.takeNextSessionReplicaFrame();
    }

    pub fn takeDroppedSessionReplicaFrames(self: *SecuredLink) u64 {
        const link = self.inner orelse return 0;
        return link.takeDroppedSessionReplicaFrames();
    }

    /// Emit a CLONE_COUNT batch over the encrypted leg, then flush ciphertext.
    pub fn sendCloneCounts(self: *SecuredLink, payload: []const u8) anyerror!void {
        const link = self.inner orelse return;
        try link.sendCloneCounts(payload);
        try self.drainInner();
    }

    /// Drain queued inbound CLONE_COUNT payloads decoded by the inner link.
    pub fn takeCloneCounts(self: *SecuredLink) anyerror![][]u8 {
        const link = self.inner orelse return &.{};
        return link.takeCloneCounts();
    }

    /// Emit a signed OPER_EVENT over the encrypted leg, then flush ciphertext.
    pub fn sendOperEvent(self: *SecuredLink, category: u6, severity: u8, origin_server: []const u8, message: []const u8) anyerror!void {
        const link = self.inner orelse return;
        try link.sendOperEvent(category, severity, origin_server, message);
        try self.drainInner();
    }

    /// Drain queued inbound OPER_EVENT payloads decoded by the inner link.
    pub fn takeOperEvents(self: *SecuredLink) anyerror![][]u8 {
        const link = self.inner orelse return &.{};
        return link.takeOperEvents();
    }

    pub fn supportsEventSpineV2(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsEventSpineV2();
    }

    pub fn sendOperEventV2Authored(self: *SecuredLink, category: u6, severity: u8, hlc: u64, origin_server: []const u8, subject: []const u8, message: []const u8) anyerror!bool {
        const link = self.inner orelse return error.NotEstablished;
        const emitted = try link.sendOperEventV2Authored(category, severity, hlc, origin_server, subject, message);
        if (emitted) try self.drainInner();
        return emitted;
    }

    pub fn sendOperEventV2(self: *SecuredLink, event: s2s_link.SignedOperEventV2) anyerror!bool {
        const link = self.inner orelse return error.NotEstablished;
        const emitted = try link.sendOperEventV2(event);
        if (emitted) try self.drainInner();
        return emitted;
    }

    pub fn forwardOperEventV2(self: *SecuredLink, wire: []const u8) anyerror!bool {
        const link = self.inner orelse return error.NotEstablished;
        const emitted = try link.forwardOperEventV2(wire);
        if (emitted) try self.drainInner();
        return emitted;
    }

    pub fn takeOperEventsV2(self: *SecuredLink) anyerror![]s2s_link.InboundOperEventV2 {
        const link = self.inner orelse return self.allocator.alloc(s2s_link.InboundOperEventV2, 0);
        return link.takeOperEventsV2();
    }

    pub fn takeDroppedOperEventV2Frames(self: *SecuredLink) u64 {
        const link = self.inner orelse return 0;
        return link.takeDroppedOperEventV2Frames();
    }

    pub fn takeRejectedOperEventV2Frames(self: *SecuredLink) u64 {
        const link = self.inner orelse return 0;
        return link.takeRejectedOperEventV2Frames();
    }

    pub fn supportsAccessEventV1(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsAccessEventV1();
    }

    pub fn sendAccessEvent(self: *SecuredLink, event: s2s_link.AccessEvent) anyerror!bool {
        const link = self.inner orelse return error.NotEstablished;
        const emitted = try link.sendAccessEvent(event);
        if (emitted) try self.drainInner();
        return emitted;
    }

    pub fn forwardAccessEventFrame(self: *SecuredLink, wire: []const u8) anyerror!bool {
        const link = self.inner orelse return error.NotEstablished;
        const emitted = try link.forwardAccessEventFrame(wire);
        if (emitted) try self.drainInner();
        return emitted;
    }

    pub fn resendAccessEventFrame(self: *SecuredLink, wire: []const u8) anyerror!bool {
        const link = self.inner orelse return error.NotEstablished;
        const emitted = try link.resendAccessEventFrame(wire);
        if (emitted) try self.drainInner();
        return emitted;
    }

    pub fn takeAccessEventFrames(self: *SecuredLink) anyerror![]s2s_link.InboundAccessEventV1 {
        const link = self.inner orelse return self.allocator.alloc(s2s_link.InboundAccessEventV1, 0);
        return link.takeAccessEventFrames();
    }

    pub fn takeDroppedAccessEventFrames(self: *SecuredLink) u64 {
        const link = self.inner orelse return 0;
        return link.takeDroppedAccessEventFrames();
    }

    pub fn takeRejectedAccessEventFrames(self: *SecuredLink) u64 {
        const link = self.inner orelse return 0;
        return link.takeRejectedAccessEventFrames();
    }

    pub fn supportsGuestPresence(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsGuestPresence();
    }

    pub fn supportsGuestFrontier(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsGuestFrontier();
    }

    pub fn takeGuestFrontierReady(self: *SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.takeGuestFrontierReady();
    }

    pub fn forwardGuestPresence(self: *SecuredLink, original: []const u8) anyerror!bool {
        const link = self.inner orelse return error.NotEstablished;
        const emitted = try link.forwardGuestPresence(original);
        if (emitted) try self.drainInner();
        return emitted;
    }

    pub fn forwardGuestFrontier(self: *SecuredLink, original: []const u8) anyerror!bool {
        const link = self.inner orelse return error.NotEstablished;
        const emitted = try link.forwardGuestFrontier(original);
        if (emitted) try self.drainInner();
        return emitted;
    }

    pub fn forwardGuestDirect(self: *SecuredLink, original: []const u8) anyerror!bool {
        const link = self.inner orelse return error.NotEstablished;
        const emitted = try link.forwardGuestDirect(original);
        if (emitted) try self.drainInner();
        return emitted;
    }

    pub fn takeGuestPresence(self: *SecuredLink) anyerror![]s2s_link.InboundGuestFrame {
        const link = self.inner orelse return self.allocator.alloc(s2s_link.InboundGuestFrame, 0);
        return link.takeGuestPresence();
    }

    pub fn takeGuestDirects(self: *SecuredLink) anyerror![]s2s_link.InboundGuestFrame {
        const link = self.inner orelse return self.allocator.alloc(s2s_link.InboundGuestFrame, 0);
        return link.takeGuestDirects();
    }

    pub fn takeGuestFrontiers(self: *SecuredLink) anyerror![]s2s_link.InboundGuestFrontier {
        const link = self.inner orelse return self.allocator.alloc(s2s_link.InboundGuestFrontier, 0);
        return link.takeGuestFrontiers();
    }

    /// Emit a signed OBSERVE_EVENT over the encrypted leg, then flush ciphertext.
    pub fn sendObserveEvent(self: *SecuredLink, action: u8, origin_server: []const u8, nick: []const u8, user: []const u8, host: []const u8, account: ?[]const u8, detail: []const u8) anyerror!void {
        const link = self.inner orelse return;
        try link.sendObserveEvent(action, origin_server, nick, user, host, account, detail);
        try self.drainInner();
    }

    /// Drain queued inbound OBSERVE_EVENT payloads decoded by the inner link.
    pub fn takeObserveEvents(self: *SecuredLink) anyerror![][]u8 {
        const link = self.inner orelse return &.{};
        return link.takeObserveEvents();
    }

    pub fn sendKill(self: *SecuredLink, origin_server: []const u8, killer: []const u8, target: []const u8, reason: []const u8) anyerror!void {
        const link = self.inner orelse return;
        try link.sendKill(origin_server, killer, target, reason);
        try self.drainInner();
    }

    /// Drain queued inbound KILL payloads decoded by the inner link.
    pub fn takeKills(self: *SecuredLink) anyerror![][]u8 {
        const link = self.inner orelse return &.{};
        return link.takeKills();
    }

    /// Emit a signed WARD (mesh-scope network-ban add/remove) over the encrypted
    /// leg, then flush ciphertext. `wire` is a `warden.encodeWire` record.
    pub fn sendWard(self: *SecuredLink, wire: []const u8) anyerror!void {
        const link = self.inner orelse return;
        try link.sendWard(wire);
        try self.drainInner();
    }

    /// Drain queued inbound WARD payloads decoded by the inner link. Caller owns +
    /// frees each slice and the outer slice; decode each with `warden.decodeWire`.
    pub fn takeWards(self: *SecuredLink) anyerror![][]u8 {
        const link = self.inner orelse return &.{};
        return link.takeWards();
    }

    pub fn supportsReadMarkers(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsReadMarkers();
    }

    pub fn supportsMeshSearch(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsMeshSearch();
    }

    pub fn sendSearchQuery(self: *SecuredLink, wire: []const u8) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.sendSearchQuery(wire);
        try self.drainInner();
    }

    pub fn sendSearchReply(self: *SecuredLink, wire: []const u8) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.sendSearchReply(wire);
        try self.drainInner();
    }

    pub fn takeSearchQueries(self: *SecuredLink) anyerror![][]u8 {
        const link = self.inner orelse return &.{};
        return link.takeSearchQueries();
    }

    pub fn takeSearchReplies(self: *SecuredLink) anyerror![][]u8 {
        const link = self.inner orelse return &.{};
        return link.takeSearchReplies();
    }

    pub fn supportsKeyTransHead(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsKeyTransHead();
    }

    pub fn sendKeyTransHead(self: *SecuredLink, wire: []const u8) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.sendKeyTransHead(wire);
        try self.drainInner();
    }

    pub fn takeKeyTransHeads(self: *SecuredLink) anyerror![][]u8 {
        const link = self.inner orelse return &.{};
        return link.takeKeyTransHeads();
    }

    pub fn supportsWhoisProfile(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsWhoisProfile();
    }

    pub fn supportsMemberOperInfo(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsMemberOperInfo();
    }

    pub fn takeWhoisProfileReady(self: *SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.takeWhoisProfileReady();
    }

    pub fn sendWhoisProfile(self: *SecuredLink, wire: []const u8) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.sendWhoisProfile(wire);
        try self.drainInner();
    }

    pub fn takeWhoisProfiles(self: *SecuredLink) anyerror![][]u8 {
        const link = self.inner orelse return &.{};
        return link.takeWhoisProfiles();
    }

    pub fn supportsUserMetadata(self: *const SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.supportsUserMetadata();
    }

    pub fn takeUserMetadataReady(self: *SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.takeUserMetadataReady();
    }

    pub fn takeUserMetadataLost(self: *SecuredLink) bool {
        const link = self.inner orelse return false;
        return link.takeUserMetadataLost();
    }

    pub fn sendUserMetadata(self: *SecuredLink, wire: []const u8) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.sendUserMetadata(wire);
        try self.drainInner();
    }

    pub fn takeUserMetadata(self: *SecuredLink) anyerror![][]u8 {
        const link = self.inner orelse return &.{};
        return link.takeUserMetadata();
    }

    /// Emit a signed Web Push hint for an offline memo/DM over the encrypted
    /// S2S leg. The inner peer requires frame signing, so old/non-signing peers
    /// silently get no hint.
    pub fn sendMemoPush(self: *SecuredLink, account: []const u8, from: []const u8, text: []const u8) anyerror!void {
        const link = self.inner orelse return;
        try link.sendMemoPush(account, from, text);
        try self.drainInner();
    }

    /// Drain queued MEMO_PUSH payloads decoded by the inner link.
    pub fn takeMemoPushes(self: *SecuredLink) anyerror![][]u8 {
        const link = self.inner orelse return &.{};
        return link.takeMemoPushes();
    }

    pub fn sendMessageRedact(self: *SecuredLink, ev: @import("../proto/message_mutation_relay.zig").Redact) anyerror!void {
        const link = self.inner orelse return;
        try link.sendMessageRedact(ev);
        try self.drainInner();
    }

    pub fn takeMessageRedacts(self: *SecuredLink) anyerror![][]u8 {
        const link = self.inner orelse return &.{};
        return link.takeMessageRedacts();
    }

    pub fn sendMessageEdit(self: *SecuredLink, ev: @import("../proto/message_mutation_relay.zig").Edit) anyerror!void {
        const link = self.inner orelse return;
        try link.sendMessageEdit(ev);
        try self.drainInner();
    }

    pub fn takeMessageEdits(self: *SecuredLink) anyerror![][]u8 {
        const link = self.inner orelse return &.{};
        return link.takeMessageEdits();
    }

    /// Emit a signed origin-only MEDIA_WS_DATAGRAM cascade over the encrypted
    /// S2S leg. The inner peer requires frame signing.
    pub fn sendMediaWsDatagram(self: *SecuredLink, channel: []const u8, datagram: []const u8) anyerror!void {
        const link = self.inner orelse return;
        try link.sendMediaWsDatagram(channel, datagram);
        try self.drainInner();
    }

    /// Drain queued MEDIA_WS_DATAGRAM payloads decoded by the inner link.
    pub fn takeMediaWsDatagrams(self: *SecuredLink) anyerror![][]u8 {
        const link = self.inner orelse return &.{};
        return link.takeMediaWsDatagrams();
    }

    /// Copy this peer's known-server topology into `out` for partition analysis
    /// (empty until the inner CRDT link is established).
    pub fn collectTopology(self: *const SecuredLink, out: []partition_detector.TopoNode) usize {
        const link = self.inner orelse return 0;
        return link.collectTopology(out);
    }

    fn writeFramed(self: *SecuredLink, payload: []const u8) anyerror!void {
        var hdr: [4]u8 = undefined;
        std.mem.writeInt(u32, &hdr, @intCast(payload.len), .little);
        try self.out.appendSlice(self.allocator, &hdr);
        try self.out.appendSlice(self.allocator, payload);
    }

    /// Feed inbound stream bytes. Handshake messages are length-deframed; once
    /// established, bytes are deframed as AEAD records, decrypted, and fed to the
    /// inner CRDT link (see the record-layer constants for the wire format).
    pub fn feed(self: *SecuredLink, bytes: []const u8, now_ms: u64) anyerror!void {
        if (self.record_stream_poisoned) return error.RecordStreamPoisoned;
        if (self.phase == .established) {
            try self.feedInner(bytes, now_ms);
            return;
        }
        try self.inbuf.appendSlice(self.allocator, bytes);
        try self.drainHandshake(now_ms);
    }

    fn drainHandshake(self: *SecuredLink, now_ms: u64) anyerror!void {
        while (self.phase != .established) {
            if (self.inbuf.items.len < 4) return;
            const len = std.mem.readInt(u32, self.inbuf.items[0..4], .little);
            if (len > max_handshake_msg) return error.HandshakeTooLarge;
            if (self.inbuf.items.len < 4 + len) return; // wait for the rest
            const msg = self.inbuf.items[4 .. 4 + len];
            try self.processHandshake(msg, now_ms);
            // Consume the framed message.
            const consumed = 4 + len;
            const rest = self.inbuf.items.len - consumed;
            std.mem.copyForwards(u8, self.inbuf.items[0..rest], self.inbuf.items[consumed..]);
            self.inbuf.shrinkRetainingCapacity(rest);
        }
        // Established: any trailing bytes are the start of the secured record
        // stream — route them through feedInner so they buffer + decrypt.
        if (self.inbuf.items.len != 0) {
            const tail = try self.allocator.dupe(u8, self.inbuf.items);
            defer self.allocator.free(tail);
            self.inbuf.clearRetainingCapacity();
            try self.feedInner(tail, now_ms);
        }
    }

    fn processHandshake(self: *SecuredLink, msg: []const u8, now_ms: u64) anyerror!void {
        switch (self.phase) {
            .await_prekey => {
                // Initiator: verify + adopt the responder's announced prekey (TOFU).
                if (now_ms > self.cfg.now_ms) self.cfg.now_ms = now_ms;
                const remote_prekey = hs.decodeSignedPrekey(msg) catch return error.PrekeyRejected;
                remote_prekey.verify(self.cfg.now_ms) catch return error.PrekeyRejected;
                if (!self.allowsExpectedRemote(remote_prekey.node_id)) return error.UnexpectedRemote;
                if (!self.trustRootAllows(remote_prekey.node_key)) return error.PrekeyRejected;
                const nego_pq = ((remote_prekey.supported_features & hs.feature_pq_auth_mldsa65) != 0) and
                    ((self.cfg.supported_features & hs.feature_pq_auth_mldsa65) != 0) and
                    ((self.local_prekey.supported_features & hs.feature_pq_auth_mldsa65) != 0);
                if ((self.cfg.require_pq_auth or self.cfg.trusted_pq_roots.len != 0) and !nego_pq) return error.PqAuthRequired;
                if (self.cfg.trusted_pq_roots.len != 0 and !hs.pqRootAllowed(self.cfg.trusted_pq_roots, remote_prekey.node_key, remote_prekey.pq_public_key)) {
                    return error.PrekeyRejected;
                }
                self.wipeEphemeralKem();
                const ephem = try self.allocator.create(xwing.KeyPair);
                var ephem_owned = true;
                errdefer if (ephem_owned) {
                    ephem.wipe();
                    self.allocator.destroy(ephem);
                };
                ephem.* = xwing.KeyPair.generate(self.rng);
                const ttl_ms = self.local_prekey.not_after_ms -| self.local_prekey.not_before_ms;
                const ephem_prekey = if (nego_pq)
                    try hs.SignedPrekey.createHybrid(
                        &self.identity.sign_kp,
                        &self.identity.pq_sign_kp,
                        ephem,
                        self.local_prekey.realm,
                        self.local_prekey.prekey_id,
                        self.local_prekey.not_before_ms,
                        ttl_ms,
                        self.local_prekey.usage_bits,
                        self.local_prekey.supported_bands,
                        self.local_prekey.supported_features,
                    )
                else
                    try hs.SignedPrekey.create(
                        &self.identity.sign_kp,
                        ephem,
                        self.local_prekey.realm,
                        self.local_prekey.prekey_id,
                        self.local_prekey.not_before_ms,
                        ttl_ms,
                        self.local_prekey.usage_bits,
                        self.local_prekey.supported_bands,
                        self.local_prekey.supported_features & ~hs.feature_pq_auth_mldsa65,
                    );
                self.ephemeral_kem = ephem;
                ephem_owned = false;
                errdefer {
                    if (self.session) |*s| {
                        s.deinit();
                        self.session = null;
                    }
                    self.wipeEphemeralKem();
                }
                self.session = if (nego_pq)
                    mooring_session.Session.initInitiatorWithPq(
                        self.allocator,
                        &self.identity.sign_kp,
                        &self.identity.pq_sign_kp,
                        ephem_prekey,
                        &ephem.secret_key,
                        remote_prekey,
                        self.cfg,
                    )
                else
                    mooring_session.Session.initInitiator(
                        self.allocator,
                        &self.identity.sign_kp,
                        ephem_prekey,
                        &ephem.secret_key,
                        remote_prekey,
                        self.cfg,
                    );
                const m1 = try self.session.?.open(self.rng);
                defer self.allocator.free(m1);
                try self.writeFramed(m1);
                self.phase = .ake;
            },
            .ake => {
                if (now_ms > self.cfg.now_ms) self.cfg.now_ms = now_ms;
                if (self.session) |*sess| sess.setNowMs(self.cfg.now_ms);
                const reply_opt = try self.session.?.feed(msg, self.rng);
                defer if (reply_opt) |r| self.allocator.free(r);
                if (self.session.?.isEstablished()) {
                    if (self.session.?.peerNodeId()) |peer| {
                        if (!self.allowsExpectedRemote(peer)) return error.UnexpectedRemote;
                    }
                    if (self.peerNodeKey()) |key| {
                        if (!self.trustRootAllows(key)) return error.PrekeyRejected;
                    }
                }
                if (reply_opt) |reply| {
                    try self.writeFramed(reply);
                }
                if (self.session.?.isEstablished()) {
                    try self.beginCrdt(now_ms);
                }
            },
            .established => unreachable,
        }
    }

    fn allowsExpectedRemote(self: *const SecuredLink, node_id: [20]u8) bool {
        if (self.expected_remote_count == 0) return true;
        for (self.expected_remotes[0..self.expected_remote_count]) |pin| {
            if (std.mem.eql(u8, &pin, &node_id)) return true;
        }
        return false;
    }

    fn beginCrdt(self: *SecuredLink, now_ms: u64) anyerror!void {
        if (self.peerNodeKey()) |key| {
            if (!self.trustRootAllows(key)) return error.PrekeyRejected;
        }
        self.wipeEphemeralKem();
        const peer_short = self.session.?.peerShortId().?;
        const link = try self.allocator.create(s2s_link.S2sLink);
        var link_initialized = false;
        errdefer {
            if (self.inner == link) {
                self.inner = null;
                self.phase = .ake;
            }
            if (link_initialized) link.deinit();
            self.allocator.destroy(link);
        }
        // End-to-end frame signing: hand the inner peer this node's signing
        // key so direct-owned state frames carry a self-certifying origin
        // proof. `local_node_id` above is derived from the SAME identity, so
        // the receiver's `originShortId(pubkey) == origin_node` invariant
        // holds. The page sealed here is the peer's: its deinit wipes that
        // page only, and `self.identity.sign_kp` stays mapped.
        var owned_key = try self.identity.sign_kp.clone();
        link.init(.{
            .allocator = self.allocator,
            .local_node_id = node_short_id.shortId(self.identity.node_id),
            .remote_node_id = peer_short,
            .local_epoch_ms = self.local_epoch_ms,
            .server_name = self.server_name,
            .description = self.description,
            .channel_name = self.channel_name,
            .config = self.inner_config,
            .now_ms = now_ms,
            .signing_key = owned_key,
            .admitted_frame_families = self.establishedKeys().admitted_frame_families,
            .session_replica_transport_enabled = true,
            .secure_relay_transport_enabled = true,
            .event_spine_v2_transport_enabled = true,
        }) catch |err| {
            owned_key.deinit();
            return err;
        };
        owned_key.secret_key.page = null;
        link_initialized = true;
        if (self.local_nicks) |resolver| link.setLocalNickResolver(resolver);
        if (self.residence_verifier) |v| link.setResidenceVerifier(v);
        if (self.session_token_resolver) |resolver| link.setSessionTokenResolver(resolver);
        if (self.session_token_nick_authorizer) |authorizer| link.setSessionTokenNickAuthorizer(authorizer);
        if (self.membership_identity_preparer) |preparer| link.setMembershipIdentityPreparer(preparer);
        self.inner = link;
        self.phase = .established;
        if (self.role == .initiator) {
            try link.start(now_ms);
            try self.drainInner();
        }
    }

    /// The established Mooring keys (present once `phase == .established`). The
    /// inner link is only created alongside establishment, so this never returns
    /// null on the post-AKE paths that call it.
    fn establishedKeys(self: *const SecuredLink) *const hs.Established {
        if (self.session) |*s| return s.established().?;
        return &self.resumed_established.?;
    }

    /// Owned append receipt only: caller may release its leased transport
    /// buffer after success, then drive an empty feed to decrypt/dispatch.
    pub fn stageRetainedTransport(self: *SecuredLink, bytes: []const u8) anyerror!void {
        if (self.record_stream_poisoned) return error.RecordStreamPoisoned;
        if (self.phase != .established) return error.NotEstablished;
        if (self.membershipDispatchPaused()) return error.MembershipDispatchPaused;
        try self.rec_inbuf.appendSlice(self.allocator, bytes);
    }

    pub fn membershipProvenanceConflict(self: *const SecuredLink) bool {
        return if (self.inner) |link| link.membershipProvenanceConflict() else false;
    }

    /// Owner immediately terminal-closes after this irreversible negative cut.
    /// Preserved peer successors never become accepted/capturable continuation.
    pub fn rejectPendingMembershipProvenanceConflict(self: *SecuredLink) anyerror!void {
        const link = self.inner orelse return error.NotEstablished;
        try link.rejectPendingMembershipProvenanceConflict();
        self.record_stream_poisoned = true;
        std.crypto.secureZero(u8, self.rec_inbuf.items);
        self.rec_inbuf.items.len = 0;
    }

    pub fn membershipDispatchPaused(self: *const SecuredLink) bool {
        return if (self.inner) |link| link.membershipDispatchPaused() else false;
    }

    /// Paused membership owns its original and decoder tail. It is a successful
    /// authenticated-record handoff, distinct from any fatal decrypt/feed error.
    pub fn retryPendingMembership(self: *SecuredLink, now_ms: u64) anyerror!void {
        if (self.record_stream_poisoned) return error.RecordStreamPoisoned;
        const link = self.inner orelse return;
        // The original authenticated record already consumed its feed sequence.
        // Funding retries do not invent another record/counter advancement.
        try link.retryPendingMembership(now_ms, self.feed_seq);
        if (!self.membershipDispatchPaused()) try self.drainRecordsOrPoison(now_ms);
        try self.drainInner();
    }

    /// Inbound: append the transport bytes to the record reassembly buffer, then
    /// open every complete length-prefixed AEAD record and feed the recovered
    /// plaintext to the inner CRDT link. Leftover partial-record bytes stay
    /// buffered for the next call. A tag/length failure returns an error so the
    /// caller drops the link (no corrupt plaintext is ever delivered).
    fn feedInner(self: *SecuredLink, bytes: []const u8, now_ms: u64) anyerror!void {
        if (self.record_stream_poisoned) return error.RecordStreamPoisoned;
        if (self.membershipDispatchPaused()) {
            if (bytes.len != 0) return error.MembershipDispatchPaused;
            return;
        }
        try self.rec_inbuf.appendSlice(self.allocator, bytes);
        try self.drainRecordsOrPoison(now_ms);
        try self.drainInner();
    }

    fn drainRecordsOrPoison(self: *SecuredLink, now_ms: u64) anyerror!void {
        self.drainRecords(now_ms) catch |err| {
            self.record_stream_poisoned = true;
            std.crypto.secureZero(u8, self.rec_inbuf.items);
            // Pinned clearRetainingCapacity overwrites zeroes with undefined.
            self.rec_inbuf.items.len = 0;
            return err;
        };
    }

    fn drainRecords(self: *SecuredLink, now_ms: u64) anyerror!void {
        const link = self.inner.?;
        const keys = self.establishedKeys();
        var consumed: usize = 0;
        while (!link.membershipDispatchPaused()) {
            const buf = self.rec_inbuf.items[consumed..];
            if (buf.len < record_len_prefix) break;
            const body_len = std.mem.readInt(u32, buf[0..4], .little);
            if (body_len > max_record_len) return error.RecordTooLarge;
            if (body_len < record_tag_len) return error.AuthFailed; // malformed: no room for a tag, can never authenticate
            const total = record_len_prefix + body_len;
            if (buf.len < total) break; // wait for the rest of this record
            const body = buf[record_len_prefix..total];
            const ct = body[0 .. body.len - record_tag_len];
            const tag = body[body.len - record_tag_len ..][0..record_tag_len].*;

            if (self.recv_counter == std.math.maxInt(u64)) return error.SequenceExhausted;
            const aad = recordAad(self.recv_counter);
            // Exact aliasing is supported by the pinned ChaCha xor path.
            // Header length, tag and AAD are copied before mutating ciphertext.
            // Authentication completes before xor; failed output is undefined,
            // so feedInner poisons/wipes carry on every error from this routine.
            try keys.openRecord(self.recv_counter, &aad, ct, tag, ct);
            self.recv_counter += 1;

            self.feed_seq +%= 1;
            try link.feed(ct, now_ms, self.feed_seq);
            // S2sPeer.feed copied into its owned decoder before dispatch. No
            // borrowed plaintext survives this call; retain no plaintext padding.
            std.crypto.secureZero(u8, ct);
            consumed += total;
        }
        if (consumed != 0) {
            const rest = self.rec_inbuf.items.len - consumed;
            std.mem.copyForwards(u8, self.rec_inbuf.items[0..rest], self.rec_inbuf.items[consumed..]);
            self.rec_inbuf.shrinkRetainingCapacity(rest);
        }
    }

    /// Outbound: split the inner link's pending plaintext into length-prefixed
    /// AEAD records no larger than the SendQ-safe outbound bound, append them to `self.out`,
    /// then clear the inner queue. The counter advances once per record so nonces
    /// never repeat. Record boundaries may split an inner frame; the peer's stream
    /// parser reassembles those bytes after authenticating each record.
    fn drainInner(self: *SecuredLink) anyerror!void {
        return self.drainInnerWithChunkLimit(max_outbound_record_plaintext);
    }

    /// Reserve every encoded record before sealing any of them. That keeps an
    /// allocation failure from leaving a partial batch in `out` with advanced
    /// counters while the full plaintext remains queued for a later retry.
    fn drainInnerWithChunkLimit(self: *SecuredLink, chunk_limit: usize) anyerror!void {
        std.debug.assert(chunk_limit > 0 and chunk_limit <= max_outbound_record_plaintext);
        const link = self.inner.?;
        const o = link.outbound();
        if (o.len == 0) return;

        const record_count = 1 + (o.len - 1) / chunk_limit;
        const overhead = std.math.mul(usize, record_count, record_len_prefix + record_tag_len) catch return error.OutOfMemory;
        const additional = std.math.add(usize, o.len, overhead) catch return error.OutOfMemory;
        _ = std.math.add(usize, self.out.items.len, additional) catch return error.OutOfMemory;
        try self.out.ensureUnusedCapacity(self.allocator, additional);

        var offset: usize = 0;
        while (offset < o.len) {
            const chunk_len = @min(chunk_limit, o.len - offset);
            try self.sealRecordTo(o[offset .. offset + chunk_len]);
            offset += chunk_len;
        }
        link.clearOutbound();
    }

    /// Seal `pt` into one record (`[u32 len][ct][tag]`) and append to `self.out`.
    fn sealRecordTo(self: *SecuredLink, pt: []const u8) anyerror!void {
        if (pt.len > max_outbound_record_plaintext) return error.RecordTooLarge;
        if (self.send_counter == std.math.maxInt(u64)) return error.SequenceExhausted;
        const keys = self.establishedKeys();
        const body_len = pt.len + record_tag_len;

        const start = self.out.items.len;
        try self.out.resize(self.allocator, start + record_len_prefix + body_len);
        const rec = self.out.items[start..];
        std.mem.writeInt(u32, rec[0..4], @intCast(body_len), .little);

        const aad = recordAad(self.send_counter);
        keys.sealRecord(self.send_counter, &aad, pt, rec[record_len_prefix..]);
        self.send_counter += 1;
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

const s2s_snapshot = @import("helix/s2s_snapshot.zig");

/// Drain every queued identity transition on `link`, returning how many were
/// membership deltas of `kind` for `nick` — the exact deltas the daemon's
/// `drainIdentityTransitions` turns into client-visible JOIN/PART/MODE
/// broadcasts (`emitRemoteMembership`). Frees each drained delta.
fn drainMembershipKindFor(
    link: *SecuredLink,
    kind: s2s_peer.S2sPeer.MembershipDelta.Kind,
    nick: []const u8,
) usize {
    var hits: usize = 0;
    while (link.takeNextIdentityTransition()) |queued| {
        var transition = queued;
        switch (transition) {
            .membership => |*d| {
                if (d.kind == kind and std.mem.eql(u8, d.nick, nick)) hits += 1;
                d.deinit(testing.allocator);
            },
            .nick => |*d| d.deinit(testing.allocator),
        }
    }
    return hits;
}

const DeterministicIo = struct {
    s: u64,
    fn io(self: *DeterministicIo) std.Io {
        return .{ .userdata = self, .vtable = &vtable };
    }
    fn random(userdata: ?*anyopaque, buffer: []u8) void {
        var self: *DeterministicIo = @ptrCast(@alignCast(userdata.?));
        for (buffer) |*b| {
            self.s = self.s *% 6364136223846793005 +% 1442695040888963407;
            b.* = @truncate(self.s >> 56);
        }
    }
    const vtable: std.Io.VTable = blk: {
        var vt = std.Io.failing.vtable.*;
        vt.random = random;
        break :blk vt;
    };
};

fn cfgFor(realm: [32]u8, mesh_pass: []const u8) hs.Config {
    return .{ .realm = realm, .supported_bands = 0b1111, .supported_features = 0b1, .mesh_pass = mesh_pass, .now_ms = 20 };
}

/// Pump two links, optionally splitting each transfer into 1-byte feeds to prove
/// the handshake framing survives arbitrary TCP fragmentation.
fn pump(a: *SecuredLink, b: *SecuredLink, split: bool) !void {
    var now: u64 = 1;
    var rounds: usize = 0;
    while (rounds < 64) : (rounds += 1) {
        const a_out = a.outbound();
        const b_out = b.outbound();
        if (a_out.len == 0 and b_out.len == 0) break;
        const a_copy = try testing.allocator.dupe(u8, a_out);
        defer testing.allocator.free(a_copy);
        const b_copy = try testing.allocator.dupe(u8, b_out);
        defer testing.allocator.free(b_copy);
        a.clearOutbound();
        b.clearOutbound();
        if (a_copy.len != 0) try feedMaybeSplit(b, a_copy, now, split);
        if (b_copy.len != 0) try feedMaybeSplit(a, b_copy, now, split);
        now += 1;
    }
}

fn feedMaybeSplit(link: *SecuredLink, bytes: []const u8, now: u64, split: bool) !void {
    if (!split) {
        try link.feed(bytes, now);
        return;
    }
    for (bytes) |byte| try link.feed(&[_]u8{byte}, now);
}

fn runScenario(split: bool) !void {
    var ida = try node_identity.fromSeed(@as([32]u8, @splat(0x11)), "local");
    defer ida.deinit();
    var idb = try node_identity.fromSeed(@as([32]u8, @splat(0x22)), "local");
    defer idb.deinit();
    const pre_a = try ida.signedPrekey(1, 10, 1000, 0b1111, 0b1);
    const pre_b = try idb.signedPrekey(2, 10, 1000, 0b1111, 0b1);

    var rng = DeterministicIo{ .s = 0xABCDEF };

    var a = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .initiator,
        .identity = &ida,
        .local_prekey = pre_a,
        .cfg = cfgFor(ida.realm, "mp"),
        .rng = rng.io(),
        .server_name = "a.onyx",
    });
    defer a.deinit();
    var b = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .responder,
        .identity = &idb,
        .local_prekey = pre_b,
        .cfg = cfgFor(idb.realm, ""),
        .rng = rng.io(),
        .server_name = "b.onyx",
    });
    defer b.deinit();

    try pump(&a, &b, split);

    try testing.expect(a.established());
    try testing.expect(b.established());
    // TOFU: each side adopted the other's bridged identity.
    try testing.expectEqual(idb.shortId(), a.peerShortId().?);
    try testing.expectEqual(ida.shortId(), b.peerShortId().?);
    // Each side recovered the peer's authenticated raw Ed25519 sign key — the
    // key cross-mesh oper grants are verified against.
    try testing.expectEqualSlices(u8, &idb.sign_kp.public_key, &a.peerNodeKey().?);
    try testing.expectEqualSlices(u8, &ida.sign_kp.public_key, &b.peerNodeKey().?);
}

test "secured link: TOFU preamble + IK handshake + CRDT over a whole-buffer stream" {
    try runScenario(false);
}

test "secured link survives 1-byte fragmentation of every handshake message" {
    try runScenario(true);
}

test "secured link threads inner peer config after AKE" {
    var ida = try node_identity.fromSeed(@as([32]u8, @splat(0x31)), "local");
    defer ida.deinit();
    var idb = try node_identity.fromSeed(@as([32]u8, @splat(0x32)), "local");
    defer idb.deinit();
    const pre_a = try ida.signedPrekey(1, 10, 1000, 0b1111, 0b1);
    const pre_b = try idb.signedPrekey(2, 10, 1000, 0b1111, 0b1);
    var rng = DeterministicIo{ .s = 0x7777 };
    var inner_cfg = s2s_link.PeerConfig{};
    inner_cfg.routes.max_nicks = 256;
    inner_cfg.link.peer_link_config.send_credit = 16384;
    inner_cfg.link.peer_link_config.replay_window = 96;
    inner_cfg.link.gossip_interval_ms = 1750;
    inner_cfg.link.gossip_config.fanout = 2;

    var a = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .initiator,
        .identity = &ida,
        .local_prekey = pre_a,
        .cfg = cfgFor(ida.realm, "mp"),
        .rng = rng.io(),
        .server_name = "a.onyx",
        .inner_config = inner_cfg,
    });
    defer a.deinit();
    var b = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .responder,
        .identity = &idb,
        .local_prekey = pre_b,
        .cfg = cfgFor(idb.realm, ""),
        .rng = rng.io(),
        .server_name = "b.onyx",
        .inner_config = inner_cfg,
    });
    defer b.deinit();

    try pump(&a, &b, false);
    try testing.expect(a.established());
    try testing.expect(b.established());
    try testing.expectEqual(@as(usize, 256), a.inner.?.peer.config.routes.max_nicks);
    try testing.expectEqual(@as(u32, 16384), a.inner.?.peer.config.link.peer_link_config.send_credit);
    try testing.expectEqual(@as(u64, 96), a.inner.?.peer.session.link.replay_window);
    try testing.expectEqual(@as(u64, 1750), a.inner.?.peer.session.config.gossip_interval_ms);
    try testing.expectEqual(@as(usize, 2), a.inner.?.peer.session.config.gossip_config.fanout);
}

/// Fully-built initiator/responder pair sharing the test allocator. Drives the
/// AKE to establishment so data-path tests start from a secured link.
const EstablishedPair = struct {
    ida: node_identity.NodeIdentity,
    idb: node_identity.NodeIdentity,
    a: SecuredLink,
    b: SecuredLink,

    fn init() !EstablishedPair {
        return initWithMembershipPreparer(null);
    }

    fn initWithMembershipPreparer(preparer: ?s2s_peer.MembershipIdentityPreparer) !EstablishedPair {
        var ida = try node_identity.fromSeed(@as([32]u8, @splat(0x11)), "local");
        errdefer ida.deinit();
        var idb = try node_identity.fromSeed(@as([32]u8, @splat(0x22)), "local");
        errdefer idb.deinit();
        const pre_a = try ida.signedPrekey(1, 10, 1000, 0b1111, 0b1);
        const pre_b = try idb.signedPrekey(2, 10, 1000, 0b1111, 0b1);
        var rng = DeterministicIo{ .s = 0x5151 };
        var a = try SecuredLink.init(.{
            .allocator = testing.allocator,
            .role = .initiator,
            .identity = &ida,
            .local_prekey = pre_a,
            .cfg = cfgFor(ida.realm, "mp"),
            .rng = rng.io(),
            .server_name = "a.onyx",
        });
        errdefer a.deinit();
        var b = try SecuredLink.init(.{
            .allocator = testing.allocator,
            .role = .responder,
            .identity = &idb,
            .local_prekey = pre_b,
            .cfg = cfgFor(idb.realm, ""),
            .rng = rng.io(),
            .server_name = "b.onyx",
            .membership_identity_preparer = preparer,
        });
        errdefer b.deinit();
        try pump(&a, &b, false);
        return .{ .ida = ida, .idb = idb, .a = a, .b = b };
    }

    fn deinit(self: *EstablishedPair) void {
        self.a.deinit();
        self.b.deinit();
        self.ida.deinit();
        self.idb.deinit();
    }
};

const FixedSessionTokenResolver = struct {
    token: s2s_link.S2sLink.SessionToken,
    calls: usize = 0,

    fn resolve(
        ctx: *anyopaque,
        _: u64,
        _: []const u8,
        _: []const u8,
        present: bool,
    ) s2s_link.S2sLink.SessionTokenDecision {
        const self: *FixedSessionTokenResolver = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        return if (present) .{ .bind = self.token } else .unbound;
    }

    fn resolver(self: *FixedSessionTokenResolver) s2s_link.S2sLink.SessionTokenResolver {
        return .{ .ctx = self, .resolve_fn = resolve };
    }
};

test "E2EEGROUP is negotiated encrypted and drained through SecuredLink" {
    var p = try EstablishedPair.init();
    defer p.deinit();
    try testing.expect(p.a.supportsE2eeGroup());
    try testing.expect(p.b.supportsE2eeGroup());
    try testing.expect(p.a.supportsE2eeGroupAckConfirm());
    try testing.expect(p.b.supportsE2eeGroupAckConfirm());
    p.a.clearOutbound();
    p.b.clearOutbound();

    var pubkey: [e2ee_group_relay.pubkey_len]u8 = undefined;
    var signature: [e2ee_group_relay.sig_len]u8 = undefined;
    var record = e2ee_group_relay.RelayRecord{
        .kind = .commit,
        .channel = "#root",
        .source_prefix = "alice!u@example.invalid",
        .account = "alice",
        .from_device = "laptop.1",
        .payload = "AQIDBA",
        .origin_node = p.ida.shortId(),
        .hlc = 900,
    };
    try e2ee_group_relay.stampOrigin(
        testing.allocator,
        &record,
        &p.ida.sign_kp,
        &pubkey,
        &signature,
    );
    try p.a.sendE2eeGroup(record);
    try testing.expect(p.a.outbound().len != 0);
    try testing.expect(std.mem.indexOf(u8, p.a.outbound(), record.payload) == null);
    try testing.expect(std.mem.indexOf(u8, p.a.outbound(), record.channel) == null);
    try pump(&p.a, &p.b, false);

    const inbound = try p.b.takeInboundE2eeGroup();
    defer {
        for (inbound) |*item| item.deinit(testing.allocator);
        testing.allocator.free(inbound);
    }
    try testing.expectEqual(@as(usize, 1), inbound.len);
    try testing.expectEqual(p.ida.shortId(), inbound[0].via_peer);
    try testing.expectEqualStrings("#root", inbound[0].owned.record.channel);
    try testing.expectEqual(
        e2ee_group_relay.VerifyAndIdOutcome{ .verified = inbound[0].relay_id },
        try e2ee_group_relay.verifyAndRelayId(testing.allocator, inbound[0].owned.record),
    );

    // ACK round-trip is encrypted: RelayId never appears in Mooring ciphertext.
    try p.b.sendE2eeGroupAck(inbound[0].relay_id);
    try testing.expect(p.b.outbound().len != 0);
    try testing.expect(std.mem.indexOf(u8, p.b.outbound(), &inbound[0].relay_id) == null);
    try pump(&p.a, &p.b, false);
    {
        const acks = try p.a.takeInboundE2eeGroupAcks();
        defer testing.allocator.free(acks);
        try testing.expectEqual(@as(usize, 1), acks.len);
        try testing.expectEqualSlices(u8, &inbound[0].relay_id, &acks[0]);
    }

    // Duplicate ACK coalesces; lost-then-retry delivers once more after drain.
    try p.b.sendE2eeGroupAck(inbound[0].relay_id);
    try p.b.sendE2eeGroupAck(inbound[0].relay_id);
    try pump(&p.a, &p.b, false);
    {
        const acks = try p.a.takeInboundE2eeGroupAcks();
        defer testing.allocator.free(acks);
        try testing.expectEqual(@as(usize, 1), acks.len);
        try testing.expectEqualSlices(u8, &inbound[0].relay_id, &acks[0]);
    }

    // ACK_CONFIRM (flag=1) is independently queued and also hop-encrypted.
    try p.a.sendE2eeGroupAckConfirm(inbound[0].relay_id);
    try p.a.sendE2eeGroupAckConfirm(inbound[0].relay_id);
    try testing.expect(p.a.outbound().len != 0);
    try testing.expect(std.mem.indexOf(u8, p.a.outbound(), &inbound[0].relay_id) == null);
    try pump(&p.a, &p.b, false);
    {
        const confirms = try p.b.takeInboundE2eeGroupAckConfirms();
        defer testing.allocator.free(confirms);
        try testing.expectEqual(@as(usize, 1), confirms.len);
        try testing.expectEqualSlices(u8, &inbound[0].relay_id, &confirms[0]);
    }
    {
        const empty_acks = try p.b.takeInboundE2eeGroupAcks();
        defer testing.allocator.free(empty_acks);
        try testing.expectEqual(@as(usize, 0), empty_acks.len);
    }

    // Independent bounds: full ACK queue does not block ACK_CONFIRM.
    p.a.inner.?.peer.config.max_e2ee_group_ack_frames = 1;
    p.b.inner.?.peer.config.max_e2ee_group_ack_frames = 1;
    const id_ack: s2s_link.E2eeGroupRelayId = @splat(0x71);
    const id_ack2: s2s_link.E2eeGroupRelayId = @splat(0x72);
    const id_conf: s2s_link.E2eeGroupRelayId = @splat(0x73);
    try p.b.sendE2eeGroupAck(id_ack);
    try p.b.sendE2eeGroupAck(id_ack2);
    try p.b.sendE2eeGroupAckConfirm(id_conf);
    try pump(&p.a, &p.b, false);
    try testing.expectEqual(@as(u64, 1), p.a.takeDroppedE2eeGroupFrames());
    {
        const acks = try p.a.takeInboundE2eeGroupAcks();
        defer testing.allocator.free(acks);
        try testing.expectEqual(@as(usize, 1), acks.len);
        try testing.expectEqualSlices(u8, &id_ack, &acks[0]);
    }
    {
        const confirms = try p.a.takeInboundE2eeGroupAckConfirms();
        defer testing.allocator.free(confirms);
        try testing.expectEqual(@as(usize, 1), confirms.len);
        try testing.expectEqualSlices(u8, &id_conf, &confirms[0]);
    }

    // Old schema / unnegotiated: clear v2 flag and prove fail-closed send.
    p.b.inner.?.peer.peer_supports_e2ee_group_current = false;
    try testing.expect(!p.b.supportsE2eeGroup());
    try testing.expect(!p.b.supportsE2eeGroupAckConfirm());
    try testing.expectError(error.CapabilityNotNegotiated, p.b.sendE2eeGroupAck(id_ack));
    try testing.expectError(error.CapabilityNotNegotiated, p.b.sendE2eeGroupAckConfirm(id_conf));
}

test "secure relay v2 is negotiated encrypted and drained through SecuredLink" {
    var p = try EstablishedPair.init();
    defer p.deinit();
    try testing.expect(p.a.supportsSecureRelayV2());
    try testing.expect(p.b.supportsSecureRelayV2());
    try testing.expect(p.a.supportsSecureRelayV2Guest());
    try testing.expect(p.b.supportsSecureRelayV2Guest());
    p.a.clearOutbound();
    p.b.clearOutbound();

    // Exercise the public secured wrapper seam for a bounded re-probe.
    try p.a.probeSecureRelayV2Guest();
    try pump(&p.a, &p.b, false);
    try testing.expect(p.a.supportsSecureRelayV2Guest());

    var pubkey: [message_relay_v2.pubkey_len]u8 = undefined;
    var signature: [message_relay_v2.sig_len]u8 = undefined;
    var msg = message_relay_v2.RelayMessage{
        .verb = .privmsg,
        .target = "#secure",
        .source_prefix = "alice!u@example.invalid",
        .account = "alice",
        .text = "secured relay payload",
        .scope_kind = .channel,
        .sender_route_id = try message_relay_v2.routeId(@splat(0x41)),
        .origin_node = p.ida.shortId(),
        .hlc = 500,
    };
    try message_relay_v2.stampOrigin(testing.allocator, &msg, &p.ida.sign_kp, &pubkey, &signature);
    try p.a.sendMessageV2(msg);
    try testing.expect(p.a.outbound().len != 0);
    try testing.expect(std.mem.indexOf(u8, p.a.outbound(), msg.text) == null);
    try testing.expect(std.mem.indexOf(u8, p.a.outbound(), msg.target) == null);
    try pump(&p.a, &p.b, false);

    const inbound = try p.b.takeInboundV2();
    defer {
        for (inbound) |*item| item.deinit(testing.allocator);
        testing.allocator.free(inbound);
    }
    try testing.expectEqual(@as(usize, 1), inbound.len);
    try testing.expectEqual(p.ida.shortId(), inbound[0].via_peer);
    try testing.expectEqualStrings("#secure", inbound[0].owned.msg.target);
    try testing.expectEqual(
        message_relay_v2.VerifyOutcome.verified,
        try message_relay_v2.verifyOrigin(testing.allocator, inbound[0].owned.msg),
    );
}

test "event spine v2 is negotiated encrypted authored and drained through SecuredLink" {
    var p = try EstablishedPair.init();
    defer p.deinit();
    try testing.expect(p.a.supportsEventSpineV2());
    try testing.expect(p.b.supportsEventSpineV2());
    p.a.clearOutbound();
    p.b.clearOutbound();

    try testing.expect(try p.a.sendOperEventV2Authored(
        13,
        2,
        0x300_000,
        "a.onyx",
        "#secure",
        "encrypted event spine payload",
    ));
    try testing.expect(p.a.outbound().len != 0);
    try testing.expect(std.mem.indexOf(u8, p.a.outbound(), "encrypted event spine payload") == null);
    try testing.expect(std.mem.indexOf(u8, p.a.outbound(), "a.onyx") == null);
    try pump(&p.a, &p.b, false);

    const inbound = try p.b.takeOperEventsV2();
    defer {
        for (inbound) |*item| item.deinit(testing.allocator);
        testing.allocator.free(inbound);
    }
    try testing.expectEqual(@as(usize, 1), inbound.len);
    try testing.expectEqual(p.ida.shortId(), inbound[0].via_peer);
    const event = try oper_event.decodeV2(inbound[0].wire);
    try testing.expectEqual(p.ida.shortId(), event.origin_node);
    try testing.expectEqualStrings("a.onyx", event.origin_server);
    try testing.expectEqualStrings("#secure", event.subject);
    try testing.expectEqualStrings("encrypted event spine payload", event.message);
    try testing.expectEqual(oper_event.VerifyOutcome.verified, oper_event.verifyOrigin(event));
}

test "session replica v2 activates only inside established Mooring SecuredLink" {
    var p = try EstablishedPair.init();
    defer p.deinit();
    try testing.expect(p.a.supportsSessionReplicaV2());
    try testing.expect(p.b.supportsSessionReplicaV2());
    try testing.expect(p.a.supportsSessionAttachmentLeaseV2());
    try testing.expect(p.b.supportsSessionAttachmentLeaseV2());
    p.a.clearOutbound();
    p.b.clearOutbound();

    var token: session_replica.Token = @splat(0);
    token[15] = 0x42;
    const revision = session_replica.Revision{
        .epoch = 7,
        .sequence = (7 << 16) | 1,
        .origin_node = p.ida.shortId(),
    };
    const offer = try session_replica.encodeOffer(testing.allocator, .{
        .operation = .upsert,
        .token = token,
        .revision = revision,
        .issued_at_ms = 100,
        .expires_at_ms = 10_000,
        .account = "alice",
        .nick = "Alice",
        .snapshot = "portable-state",
    }, &p.ida.sign_kp);
    defer testing.allocator.free(offer);
    const ack = try session_replica.encodeAck(testing.allocator, .{
        .status = .accepted,
        .token = token,
        .offered_revision = revision,
        .observed_revision = revision,
        .ack_node = p.ida.shortId(),
        .issued_at_ms = 101,
        .expires_at_ms = 10_000,
    }, &p.ida.sign_kp);
    defer testing.allocator.free(ack);
    const revoke = try session_replica.encodeOffer(testing.allocator, .{
        .operation = .remove,
        .token = token,
        .revision = .{ .epoch = 7, .sequence = (7 << 16) | 2, .origin_node = p.ida.shortId() },
        .issued_at_ms = 102,
        .expires_at_ms = 10_000,
    }, &p.ida.sign_kp);
    defer testing.allocator.free(revoke);
    const lease = try session_replica.encodeAttachmentLease(testing.allocator, .{
        .token = token,
        .revision = .{ .epoch = 103, .sequence = (103 << 16) | 1, .origin_node = p.ida.shortId() },
        .issued_at_ms = 103,
        .expires_at_ms = 10_000,
    }, &p.ida.sign_kp);
    defer testing.allocator.free(lease);

    try p.a.sendSessionReplicaOffer(offer);
    try p.a.sendSessionReplicaAck(ack);
    try p.a.sendSessionReplicaRevoke(revoke);
    try p.a.sendSessionAttachmentLease(lease);
    // The transport object is inside an authenticated encrypted record; neither
    // its inner magic nor plaintext payload is exposed on the TCP wire.
    try testing.expect(p.a.outbound().len != 0);
    try testing.expect(std.mem.indexOf(u8, p.a.outbound(), "SRTF") == null);
    try testing.expect(std.mem.indexOf(u8, p.a.outbound(), "SRA2") == null);
    try pump(&p.a, &p.b, false);

    const frames = try p.b.takeSessionReplicaFrames();
    defer {
        for (frames) |*frame| frame.deinit(testing.allocator);
        testing.allocator.free(frames);
    }
    try testing.expectEqual(@as(usize, 4), frames.len);
    try testing.expectEqual(s2s_link.SessionReplicaKind.offer, frames[0].kind);
    try testing.expectEqual(s2s_link.SessionReplicaKind.ack, frames[1].kind);
    try testing.expectEqual(s2s_link.SessionReplicaKind.revoke, frames[2].kind);
    try testing.expectEqual(s2s_link.SessionReplicaKind.attachment_lease, frames[3].kind);
    for (frames) |frame| try testing.expectEqual(p.ida.shortId(), frame.via_peer);

    const decoded_offer = try session_replica.decodeOffer(frames[0].signed_payload);
    try session_replica.verifyOffer(decoded_offer);
    const decoded_ack = try session_replica.decodeAck(frames[1].signed_payload);
    try session_replica.verifyAck(decoded_ack);
    const decoded_revoke = try session_replica.decodeOffer(frames[2].signed_payload);
    try session_replica.verifyOffer(decoded_revoke);
    try testing.expectEqual(session_replica.OfferOperation.upsert, decoded_offer.offer.operation);
    try testing.expectEqual(session_replica.OfferOperation.remove, decoded_revoke.offer.operation);
}

test "post-handshake bytes on the wire are ciphertext, not inner plaintext" {
    var p = try EstablishedPair.init();
    defer p.deinit();
    try testing.expect(p.a.established());
    try testing.expect(p.b.established());

    // Both sides have drained the establishment exchange; start clean.
    p.a.clearOutbound();
    p.b.clearOutbound();

    // Snapshot the inner link's plaintext for this membership announcement, then
    // produce the secured wire bytes for the same announcement.
    const ident = s2s_peer.MemberIdentity{ .username = "u", .realname = "real name", .host = "h.example" };
    try p.a.inner.?.sendMembership("#undertow", "alice", 0, 100, true, ident, "");
    const plaintext = try testing.allocator.dupe(u8, p.a.inner.?.outbound());
    defer testing.allocator.free(plaintext);
    try testing.expect(plaintext.len != 0);

    try p.a.drainInner(); // seals the pending inner bytes into one record
    const wire = p.a.outbound();
    // Framed record is longer than the plaintext (4-byte len + tag) and does not
    // contain the plaintext verbatim.
    try testing.expect(wire.len == plaintext.len + 4 + 16);
    try testing.expect(std.mem.indexOf(u8, wire, plaintext) == null);
}

test "secured link splits large outbound batches into bounded records" {
    var p = try EstablishedPair.init();
    defer p.deinit();
    p.a.clearOutbound();
    p.b.clearOutbound();

    const plaintext = try testing.allocator.alloc(u8, 8 * 1024 * 1024 + max_outbound_record_plaintext + 73);
    defer testing.allocator.free(plaintext);
    for (plaintext, 0..) |*byte, i| byte.* = @truncate(i);
    try p.a.inner.?.out.appendSlice(testing.allocator, plaintext);

    const initial_wire = try testing.allocator.dupe(u8, p.a.outbound());
    defer testing.allocator.free(initial_wire);
    const initial_counter = p.a.send_counter;
    var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    const original_allocator = p.a.allocator;
    p.a.allocator = failing.allocator();
    defer p.a.allocator = original_allocator;
    try testing.expectError(error.OutOfMemory, p.a.drainInner());
    try testing.expectEqual(initial_counter, p.a.send_counter);
    try testing.expectEqualSlices(u8, initial_wire, p.a.outbound());
    try testing.expectEqualSlices(u8, plaintext, p.a.inner.?.outbound());

    failing.fail_index = std.math.maxInt(usize);
    try p.a.drainInner();
    const wire = p.a.outbound();
    const recovered = try testing.allocator.alloc(u8, plaintext.len);
    defer testing.allocator.free(recovered);
    var wire_offset: usize = 0;
    var plain_offset: usize = 0;
    var counter = initial_counter;
    while (wire_offset < wire.len) {
        try testing.expect(wire.len - wire_offset >= record_len_prefix + record_tag_len);
        const body_len = std.mem.readInt(u32, wire[wire_offset..][0..4], .little);
        try testing.expect(body_len <= max_record_len);
        try testing.expect(body_len >= record_tag_len);
        try testing.expect(record_len_prefix + @as(usize, body_len) <= max_outbound_record_wire_len);
        const body_start = wire_offset + record_len_prefix;
        const body_end = body_start + @as(usize, body_len);
        try testing.expect(body_end <= wire.len);
        const ct_len: usize = @as(usize, body_len) - record_tag_len;
        const tag = wire[body_start + ct_len .. body_end][0..record_tag_len].*;
        const aad = recordAad(counter);
        try p.b.establishedKeys().openRecord(
            counter,
            &aad,
            wire[body_start .. body_start + ct_len],
            tag,
            recovered[plain_offset..][0..ct_len],
        );
        wire_offset = body_end;
        plain_offset += ct_len;
        counter += 1;
    }

    const expected_records: u64 = @intCast(1 + (plaintext.len - 1) / max_outbound_record_plaintext);
    try testing.expectEqual(initial_counter + expected_records, counter);
    try testing.expectEqual(plaintext.len, plain_offset);
    try testing.expectEqualSlices(u8, plaintext, recovered);
    try testing.expectEqual(@as(usize, 0), p.a.inner.?.outbound().len);
    try testing.expectEqual(initial_counter + expected_records, p.a.send_counter);
}

test "secured link reassembles an inner frame split across records" {
    var p = try EstablishedPair.init();
    defer p.deinit();
    p.a.clearOutbound();
    p.b.clearOutbound();

    const ident = s2s_peer.MemberIdentity{ .username = "u", .realname = "real name", .host = "h.example" };
    try p.a.inner.?.sendMembership("#undertow", "split-member", 0, 100, true, ident, "");
    const plaintext_len = p.a.inner.?.outbound().len;
    try testing.expect(plaintext_len > 2 * s2s_frame.header_len);
    const initial_send_counter = p.a.send_counter;
    const initial_recv_counter = p.b.recv_counter;
    const chunk_limit = plaintext_len / 2;
    const expected_records: u64 = @intCast(1 + (plaintext_len - 1) / chunk_limit);

    try p.a.drainInnerWithChunkLimit(chunk_limit);
    try testing.expectEqual(initial_send_counter + expected_records, p.a.send_counter);
    try p.b.feed(p.a.outbound(), 100);
    p.b.processDeferredResidenceFrames(100);

    try testing.expectEqual(initial_recv_counter + expected_records, p.b.recv_counter);
    try testing.expect(p.b.findRemoteMember("split-member") != null);
}

test "secured link distinguishes an oversized record from a handshake message" {
    var p = try EstablishedPair.init();
    defer p.deinit();

    var header: [record_len_prefix]u8 = undefined;
    std.mem.writeInt(u32, &header, max_record_len + 1, .little);
    try testing.expectError(error.RecordTooLarge, p.b.feed(&header, 99));
}

test "secured link resumes partial inner frame atomically across every allocation failure" {
    var p = try EstablishedPair.init();
    defer p.deinit();
    // This fixture returns its identities by value; resume clones the identity
    // key, so bind that borrow to its final address before exercising adoption.
    p.b.identity = &p.idb;
    p.a.clearOutbound();
    p.b.clearOutbound();
    const ident = s2s_peer.MemberIdentity{ .username = "u", .realname = "r", .host = "h" };
    try p.a.inner.?.sendMembership("#carry", "carried", 0, 100, true, ident, "");
    const plaintext_len = p.a.inner.?.outbound().len;
    try p.a.drainInnerWithChunkLimit(plaintext_len / 2);
    const wire = p.a.outbound();
    const first_len = record_len_prefix + @as(usize, std.mem.readInt(u32, wire[0..4], .little));
    const received = first_len + 3; // also carry a partial next record header
    try p.b.feed(wire[0..received], 100);
    const outer = p.b.exportOuter();
    try testing.expect(outer.inner_inbuf.len > 0);
    try testing.expectEqual(@as(usize, 3), outer.rec_inbuf.len);
    try testing.expect(p.b.findRemoteMember("carried") == null);
    const expected_inner = try testing.allocator.dupe(u8, outer.inner_inbuf);
    defer testing.allocator.free(expected_inner);
    const expected_record = try testing.allocator.dupe(u8, outer.rec_inbuf);
    defer testing.allocator.free(expected_record);

    const Sweep = struct {
        fn make(allocator: std.mem.Allocator, predecessor: *SecuredLink) !SecuredLink {
            const old = predecessor.exportOuter();
            var secret: [hs.Established.serialized_len]u8 = undefined;
            defer std.crypto.secureZero(u8, &secret);
            old.established.serialize(&secret);
            return SecuredLink.resumeOuter(.{
                .allocator = allocator,
                .role = predecessor.role,
                .identity = predecessor.identity,
                .local_prekey = predecessor.local_prekey,
                .cfg = predecessor.cfg,
                .rng = predecessor.rng,
                .server_name = predecessor.server_name,
                .inner_config = predecessor.inner_config,
            }, .{
                .established = hs.Established.deserialize(&secret),
                .send_counter = old.send_counter,
                .recv_counter = old.recv_counter,
                .feed_seq = old.feed_seq,
                .inner = predecessor.snapshotInner().?,
                .remote_name = predecessor.snapshotInnerRemoteName(),
                .rec_inbuf = old.rec_inbuf,
                .inner_inbuf = old.inner_inbuf,
                .now_ms = 100,
                .rng_seed = 17,
            });
        }
        fn run(allocator: std.mem.Allocator, predecessor: *SecuredLink) !void {
            const old = predecessor.exportOuter();
            var resumed = try make(allocator, predecessor);
            defer resumed.deinit();
            try testing.expectEqual(old.recv_counter, resumed.recv_counter);
            try testing.expectEqualSlices(u8, old.inner_inbuf, resumed.exportOuter().inner_inbuf);
            try testing.expectEqualSlices(u8, old.rec_inbuf, resumed.rec_inbuf.items);
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Sweep.run, .{&p.b});
    try testing.expectEqual(outer.recv_counter, p.b.recv_counter);
    try testing.expectEqualSlices(u8, expected_inner, p.b.exportOuter().inner_inbuf);
    try testing.expectEqualSlices(u8, expected_record, p.b.rec_inbuf.items);
    var resumed = try Sweep.make(testing.allocator, &p.b);
    defer resumed.deinit();
    try resumed.feed(wire[received..], 100);
    resumed.processDeferredResidenceFrames(100);
    try testing.expect(resumed.findRemoteMember("carried") != null);
    try testing.expectEqual(@as(usize, 1), drainMembershipKindFor(&resumed, .joined, "carried"));
    try testing.expectEqual(@as(usize, 0), resumed.exportOuter().inner_inbuf.len);
    try testing.expectEqual(p.a.send_counter, resumed.recv_counter);
}

test "a single flipped bit in a transit record fails decryption" {
    var p = try EstablishedPair.init();
    defer p.deinit();
    p.a.clearOutbound();
    p.b.clearOutbound();

    const ident = s2s_peer.MemberIdentity{ .username = "u", .realname = "r", .host = "h" };
    try p.a.sendMembership("#undertow", "bob", 0, 200, true, ident, "");
    const record = try testing.allocator.dupe(u8, p.a.outbound());
    defer testing.allocator.free(record);
    try testing.expect(record.len > 4 + 16);
    p.a.clearOutbound();

    // Flip a bit in the ciphertext body (past the 4-byte length prefix).
    record[record.len - 1] ^= 1;
    // The tamper must surface as an AEAD auth failure, not silent plaintext.
    try testing.expectError(error.AuthFailed, p.b.feed(record, 99));
}

test "a CRDT membership frame round-trips end-to-end over the secured record layer" {
    var p = try EstablishedPair.init();
    defer p.deinit();
    p.a.clearOutbound();
    p.b.clearOutbound();

    const ident = s2s_peer.MemberIdentity{ .username = "ann", .realname = "Ann Real", .host = "host.a" };
    try p.a.sendMembership("#undertow", "ann", 0, 300, true, ident, "");

    // Pump the secured record(s) A->B (and any B->A acks) to convergence.
    try pump(&p.a, &p.b, false);
    p.b.processDeferredResidenceFrames(300);

    p.b.setSessionTokenResolver(null);
    const token: s2s_link.S2sLink.SessionToken = @splat(0xD7);
    try testing.expectEqual(@as(usize, 1), try p.b.rebindSessionToken(p.ida.shortId(), "ann", token));
    const desired = [_][]const u8{"#undertow"};
    const reconciled = try p.b.reconcileSessionToken(token, "ann", &desired);
    try testing.expectEqual(@as(usize, 0), reconciled.removed);
    try testing.expectEqual(@as(usize, 0), reconciled.renamed);
    try testing.expect(std.crypto.timing_safe.eql(s2s_link.S2sLink.SessionToken, token, p.b.channelMembers("#undertow")[0].session_token.?));

    const changes = try p.b.takeMembershipChanges();
    defer {
        for (changes) |*c| c.deinit(testing.allocator);
        testing.allocator.free(changes);
    }
    var saw_ann = false;
    for (changes) |c| {
        if (std.mem.eql(u8, c.nick, "ann")) saw_ann = true;
    }
    try testing.expect(saw_ann);
}

test "secured link retains session token resolver across lazy inner establishment" {
    var ida = try node_identity.fromSeed(@as([32]u8, @splat(0x61)), "local");
    defer ida.deinit();
    var idb = try node_identity.fromSeed(@as([32]u8, @splat(0x62)), "local");
    defer idb.deinit();
    const pre_a = try ida.signedPrekey(1, 10, 1000, 0b1111, 0b1);
    const pre_b = try idb.signedPrekey(2, 10, 1000, 0b1111, 0b1);
    var rng = DeterministicIo{ .s = 0x6162 };
    var a = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .initiator,
        .identity = &ida,
        .local_prekey = pre_a,
        .cfg = cfgFor(ida.realm, "mp"),
        .rng = rng.io(),
        .server_name = "a.onyx",
    });
    defer a.deinit();
    var b = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .responder,
        .identity = &idb,
        .local_prekey = pre_b,
        .cfg = cfgFor(idb.realm, ""),
        .rng = rng.io(),
        .server_name = "b.onyx",
    });
    defer b.deinit();

    const token: s2s_link.S2sLink.SessionToken = @splat(0xE6);
    var resolver = FixedSessionTokenResolver{ .token = token };
    b.setSessionTokenResolver(resolver.resolver());
    try pump(&a, &b, false);
    a.clearOutbound();
    b.clearOutbound();

    try a.sendMembership("#resume", "multi", 0, 400, true, .{}, "");
    try pump(&a, &b, false);
    b.processDeferredResidenceFrames(400);

    try testing.expectEqual(@as(usize, 1), resolver.calls);
    const members = b.channelMembers("#resume");
    try testing.expectEqual(@as(usize, 1), members.len);
    try testing.expect(std.crypto.timing_safe.eql(s2s_link.S2sLink.SessionToken, token, members[0].session_token.?));
}

test "resumeOuter continues the encrypted stream and reconverges via RESYNC" {
    var ida = try node_identity.fromSeed(@as([32]u8, @splat(0x11)), "local");
    defer ida.deinit();
    var idb = try node_identity.fromSeed(@as([32]u8, @splat(0x22)), "local");
    defer idb.deinit();
    const pre_a = try ida.signedPrekey(1, 10, 1000, 0b1111, 0b1);
    const pre_b = try idb.signedPrekey(2, 10, 1000, 0b1111, 0b1);
    var rng = DeterministicIo{ .s = 0x9e3d };

    const optsA = Options{
        .allocator = testing.allocator,
        .role = .initiator,
        .identity = &ida,
        .local_prekey = pre_a,
        .cfg = cfgFor(ida.realm, "mp"),
        .rng = rng.io(),
        .server_name = "a.onyx",
    };
    var a = try SecuredLink.init(optsA);
    var a_live = true;
    defer if (a_live) a.deinit();
    var b = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .responder,
        .identity = &idb,
        .local_prekey = pre_b,
        .cfg = cfgFor(idb.realm, ""),
        .rng = rng.io(),
        .server_name = "b.onyx",
    });
    defer b.deinit();

    try pump(&a, &b, false);
    try testing.expect(a.established() and b.established());

    // B announces a member; A converges to it over the secured link.
    const ident = s2s_peer.MemberIdentity{ .username = "u", .realname = "Bob", .host = "h.b" };
    try b.sendMembership("#undertow", "bob", 0, 100, true, ident, "");
    try pump(&a, &b, false);
    a.processDeferredResidenceFrames(100);
    try testing.expect(a.findRemoteMember("bob") != null);

    // --- Simulate a Helix hot upgrade of A: snapshot, tear down, resume. ---
    const outer = a.exportOuter();
    var est_buf: [hs.Established.serialized_len]u8 = undefined;
    outer.established.serialize(&est_buf);
    const inner_hdr = a.snapshotInner().?;
    const remote_name = try testing.allocator.dupe(u8, a.snapshotInnerRemoteName());
    defer testing.allocator.free(remote_name);
    const saved_send = outer.send_counter;
    const saved_recv = outer.recv_counter;
    // At quiescence there is no partial record / undrained ciphertext to carry.
    try testing.expectEqual(@as(usize, 0), outer.rec_inbuf.len);
    try testing.expectEqual(@as(usize, 0), outer.pending_out.len);

    a.deinit();
    a_live = false;

    var a2 = try SecuredLink.resumeOuter(optsA, .{
        .established = hs.Established.deserialize(&est_buf),
        .send_counter = saved_send,
        .recv_counter = saved_recv,
        .feed_seq = outer.feed_seq,
        .inner = inner_hdr,
        .remote_name = remote_name,
        .rec_inbuf = &.{},
        .now_ms = 1000,
        .rng_seed = 0x5151,
    });
    defer a2.deinit();

    // The resumed link is established with the peer identity intact, but its CRDT
    // replica is fresh — the converged roster was intentionally dropped.
    try testing.expect(a2.established());
    try testing.expectEqual(idb.shortId(), a2.peerShortId().?);
    try testing.expect(a2.findRemoteMember("bob") == null);

    // A2 asks the (untouched) peer to re-burst; the record stream continues from
    // the saved counters — B decrypts it with its live recv counter.
    try a2.sendResync();
    try pump(&a2, &b, false);
    try testing.expect(b.takeResyncRequest());

    // The daemon answers a RESYNC with a full membership burst. A2 reconverges.
    try b.sendMembership("#undertow", "bob", 0, 200, true, ident, "");
    try pump(&a2, &b, false);
    a2.processDeferredResidenceFrames(200);
    try testing.expect(a2.findRemoteMember("bob") != null);

    // The encrypted stream truly continued (records flowed post-resume).
    try testing.expect(a2.send_counter > saved_send);
    try testing.expect(a2.recv_counter > saved_recv);
}

test "resumeOuter without the carried s2s roster re-announces the survivor on RESYNC (spurious JOIN)" {
    // The ORIGINAL bug this pins: a resumed link starts with an EMPTY route
    // table, so the peer's RESYNC re-burst of a member who never left returns
    // `.joined` and queues the delta the daemon broadcasts as ":trev JOIN #root"
    // to local clients whose view was preserved across the zero-drop upgrade.
    // This negative control proves the suppression in the companion test comes
    // from the roster prime — i.e. that the fix's test has teeth.
    var ida = try node_identity.fromSeed(@as([32]u8, @splat(0x33)), "local");
    defer ida.deinit();
    var idb = try node_identity.fromSeed(@as([32]u8, @splat(0x44)), "local");
    defer idb.deinit();
    const pre_a = try ida.signedPrekey(1, 10, 1000, 0b1111, 0b1);
    const pre_b = try idb.signedPrekey(2, 10, 1000, 0b1111, 0b1);
    var rng = DeterministicIo{ .s = 0x7a7a };

    const optsA = Options{
        .allocator = testing.allocator,
        .role = .initiator,
        .identity = &ida,
        .local_prekey = pre_a,
        .cfg = cfgFor(ida.realm, "mp"),
        .rng = rng.io(),
        .server_name = "a.onyx",
    };
    var a = try SecuredLink.init(optsA);
    var a_live = true;
    defer if (a_live) a.deinit();
    var b = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .responder,
        .identity = &idb,
        .local_prekey = pre_b,
        .cfg = cfgFor(idb.realm, ""),
        .rng = rng.io(),
        .server_name = "b.onyx",
    });
    defer b.deinit();
    try pump(&a, &b, false);

    // B announces a member; A converges and legitimately queues ONE JOIN delta.
    const ident = s2s_peer.MemberIdentity{ .username = "trev", .realname = "Trevor", .host = "cloak.b" };
    try b.sendMembership("#root", "trev", 0b0010, 100, true, ident, "");
    try pump(&a, &b, false);
    a.processDeferredResidenceFrames(100);
    try testing.expectEqual(@as(usize, 1), drainMembershipKindFor(&a, .joined, "trev"));

    // --- Helix swap of A WITHOUT carrying the roster (the pre-v4 behavior). ---
    const outer = a.exportOuter();
    var est_buf: [hs.Established.serialized_len]u8 = undefined;
    outer.established.serialize(&est_buf);
    const inner_hdr = a.snapshotInner().?;
    const remote_name = try testing.allocator.dupe(u8, a.snapshotInnerRemoteName());
    defer testing.allocator.free(remote_name);
    const saved_send = outer.send_counter;
    const saved_recv = outer.recv_counter;
    try testing.expectEqual(@as(usize, 0), outer.rec_inbuf.len);
    try testing.expectEqual(@as(usize, 0), outer.pending_out.len);
    a.deinit();
    a_live = false;

    var a2 = try SecuredLink.resumeOuter(optsA, .{
        .established = hs.Established.deserialize(&est_buf),
        .send_counter = saved_send,
        .recv_counter = saved_recv,
        .feed_seq = outer.feed_seq,
        .inner = inner_hdr,
        .remote_name = remote_name,
        .rec_inbuf = &.{},
        .now_ms = 1000,
        .rng_seed = 0x2222,
    });
    defer a2.deinit();
    try testing.expect(a2.findRemoteMember("trev") == null);

    try a2.sendResync();
    try pump(&a2, &b, false);
    try testing.expect(b.takeResyncRequest());
    // The daemon answers a RESYNC with a full membership burst (fresh hlc).
    try b.sendMembership("#root", "trev", 0b0010, 200, true, ident, "");
    try pump(&a2, &b, false);
    a2.processDeferredResidenceFrames(200);

    // THE BUG: the empty roster makes the surviving member re-announce as a
    // fresh JOIN delta — the daemon would broadcast a spurious ":trev JOIN".
    try testing.expectEqual(@as(usize, 1), drainMembershipKindFor(&a2, .joined, "trev"));
}

test "resumeOuter primed with the carried s2s roster suppresses the spurious RESYNC re-JOIN" {
    var ida = try node_identity.fromSeed(@as([32]u8, @splat(0x55)), "local");
    defer ida.deinit();
    var idb = try node_identity.fromSeed(@as([32]u8, @splat(0x66)), "local");
    defer idb.deinit();
    const pre_a = try ida.signedPrekey(1, 10, 1000, 0b1111, 0b1);
    const pre_b = try idb.signedPrekey(2, 10, 1000, 0b1111, 0b1);
    var rng = DeterministicIo{ .s = 0x5b5b };

    const optsA = Options{
        .allocator = testing.allocator,
        .role = .initiator,
        .identity = &ida,
        .local_prekey = pre_a,
        .cfg = cfgFor(ida.realm, "mp"),
        .rng = rng.io(),
        .server_name = "a.onyx",
    };
    var a = try SecuredLink.init(optsA);
    var a_live = true;
    defer if (a_live) a.deinit();
    var b = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .responder,
        .identity = &idb,
        .local_prekey = pre_b,
        .cfg = cfgFor(idb.realm, ""),
        .rng = rng.io(),
        .server_name = "b.onyx",
    });
    defer b.deinit();
    try pump(&a, &b, false);

    const ident = s2s_peer.MemberIdentity{ .username = "trev", .realname = "Trevor", .host = "cloak.b" };
    try b.sendMembership("#root", "trev", 0b0010, 100, true, ident, "");
    try pump(&a, &b, false);
    a.processDeferredResidenceFrames(100);
    try testing.expectEqual(@as(usize, 1), drainMembershipKindFor(&a, .joined, "trev"));

    // --- SEAL: capture the converged roster exactly as `sealSecuredLink` does,
    // and push it through the REAL v4 capsule codec (encode → decode). ---
    var roster: std.ArrayList(u8) = .empty;
    defer roster.deinit(testing.allocator);
    var roster_count: u32 = 0;
    if (a.channelNames()) |names| {
        var nit = names;
        while (nit.next()) |chan| {
            for (a.channelMembers(chan)) |m| {
                try s2s_snapshot.appendRosterMember(testing.allocator, &roster, .{
                    .channel = chan,
                    .nick = m.nick,
                    .node = m.node,
                    .status = m.status,
                    .hlc = m.hlc,
                    .username = m.username,
                    .realname = m.realname,
                    .host = m.host,
                    .account = m.account,
                    .real_host = m.real_host,
                    .certfp = m.certfp,
                    .session_token = m.session_token,
                });
                roster_count += 1;
            }
        }
    }
    try testing.expectEqual(@as(u32, 1), roster_count);

    const outer = a.exportOuter();
    var snap = s2s_snapshot.Snapshot{
        .fd = 5,
        .role = @backingInt(outer.role),
        .send_counter = outer.send_counter,
        .recv_counter = outer.recv_counter,
        .feed_seq = outer.feed_seq,
        .remote_node_id = idb.shortId(),
        .remote_name = a.snapshotInnerRemoteName(),
        .roster = roster.items,
        .roster_count = roster_count,
    };
    outer.established.serialize(&snap.established);
    const blob = try s2s_snapshot.encode(testing.allocator, snap);
    defer testing.allocator.free(blob);
    const carried = try s2s_snapshot.decode(blob, s2s_snapshot.schema_version);

    const inner_hdr = a.snapshotInner().?;
    const remote_name = try testing.allocator.dupe(u8, a.snapshotInnerRemoteName());
    defer testing.allocator.free(remote_name);
    const saved_send = outer.send_counter;
    const saved_recv = outer.recv_counter;
    a.deinit();
    a_live = false;

    var a2 = try SecuredLink.resumeOuter(optsA, .{
        .established = hs.Established.deserialize(&carried.established),
        .send_counter = carried.send_counter,
        .recv_counter = carried.recv_counter,
        .feed_seq = carried.feed_seq,
        .inner = inner_hdr,
        .remote_name = remote_name,
        .rec_inbuf = &.{},
        .now_ms = 1000,
        .rng_seed = 0x3333,
    });
    defer a2.deinit();

    // --- ADOPT: prime the carried roster BEFORE any RESYNC processing. ---
    var rit = s2s_snapshot.rosterIterator(&carried);
    while (try rit.next()) |m| {
        try a2.primeResumedMember(m.channel, m.nick, m.node, m.status, m.hlc, .{
            .username = m.username,
            .realname = m.realname,
            .host = m.host,
            .account = m.account,
            .real_host = m.real_host,
            .certfp = m.certfp,
            .session_token = m.session_token,
        }, 1000);
    }

    // NAMES stays correct even before the RESYNC lands: the member is already
    // projected with its real identity, status, origin node, and HLC.
    const primed = a2.findRemoteMember("trev").?;
    try testing.expectEqualStrings("trev", primed.username);
    try testing.expectEqualStrings("cloak.b", primed.host);
    try testing.expectEqual(@as(u4, 0b0010), primed.status);
    try testing.expectEqual(idb.shortId(), primed.node);
    try testing.expectEqual(@as(u64, 100), primed.hlc);
    // And a prime queues NO delta — restored state was visible pre-swap.
    try testing.expectEqual(@as(usize, 0), drainMembershipKindFor(&a2, .joined, "trev"));

    try a2.sendResync();
    try pump(&a2, &b, false);
    try testing.expect(b.takeResyncRequest());
    // The daemon answers with the same full burst a fresh establishment sends.
    try b.sendMembership("#root", "trev", 0b0010, 200, true, ident, "");
    try pump(&a2, &b, false);
    a2.processDeferredResidenceFrames(200);

    // THE FIX: the primed roster dedups the re-burst — no `.joined` delta, so
    // the daemon never broadcasts a spurious ":trev JOIN #root".
    try testing.expectEqual(@as(usize, 0), drainMembershipKindFor(&a2, .joined, "trev"));

    // The RESYNC still ran and still won LWW: the member remains present and
    // its clock advanced to the re-burst HLC (prime is a prime, not a veto).
    const after = a2.findRemoteMember("trev").?;
    try testing.expectEqual(@as(u4, 0b0010), after.status);
    try testing.expectEqual(@as(u64, 200), after.hlc);
    try testing.expect(a2.send_counter > saved_send);
    try testing.expect(a2.recv_counter > saved_recv);

    // A subsequent genuine departure still applies and surfaces normally: the
    // primed row is an ordinary converged row, never a frozen one — the PART
    // removes it and queues exactly the client-visible `.parted` delta.
    try b.sendMembership("#root", "trev", 0b0010, 300, false, ident, "");
    try pump(&a2, &b, false);
    a2.processDeferredResidenceFrames(300);
    try testing.expectEqual(@as(usize, 1), drainMembershipKindFor(&a2, .parted, "trev"));
    try testing.expect(a2.findRemoteMember("trev") == null);
}

test "a trust-pin mismatch rejects the peer prekey" {
    var ida = try node_identity.fromSeed(@as([32]u8, @splat(0x11)), "local");
    defer ida.deinit();
    var idb = try node_identity.fromSeed(@as([32]u8, @splat(0x22)), "local");
    defer idb.deinit();
    const pre_a = try ida.signedPrekey(1, 10, 1000, 0b1111, 0b1);
    const pre_b = try idb.signedPrekey(2, 10, 1000, 0b1111, 0b1);
    var rng = DeterministicIo{ .s = 1 };

    // Initiator pins a WRONG expected remote id.
    var a = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .initiator,
        .identity = &ida,
        .local_prekey = pre_a,
        .cfg = cfgFor(ida.realm, "mp"),
        .rng = rng.io(),
        .server_name = "a.onyx",
        .expected_remote = @as([20]u8, @splat(0xFF)),
    });
    defer a.deinit();
    var b = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .responder,
        .identity = &idb,
        .local_prekey = pre_b,
        .cfg = cfgFor(idb.realm, ""),
        .rng = rng.io(),
        .server_name = "b.onyx",
    });
    defer b.deinit();

    // Feed B's preamble to A -> A rejects on the pin mismatch.
    const preamble = try testing.allocator.dupe(u8, b.outbound());
    defer testing.allocator.free(preamble);
    try testing.expectError(error.UnexpectedRemote, a.feed(preamble, 1));
}

fn expectedRemotePin(seed: u32) [20]u8 {
    var pin: [20]u8 = @splat(0);
    std.mem.writeInt(u32, pin[0..4], seed, .little);
    return pin;
}

test "expected remote pins retain more than sixteen entries" {
    var ida = try node_identity.fromSeed(@as([32]u8, @splat(0x11)), "local");
    defer ida.deinit();
    const pre_a = try ida.signedPrekey(1, 10, 1000, 0b1111, 0b1);
    var rng = DeterministicIo{ .s = 1 };

    var pins: [32][20]u8 = undefined;
    for (&pins, 0..) |*pin, i| pin.* = expectedRemotePin(@intCast(i + 1));

    var a = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .initiator,
        .identity = &ida,
        .local_prekey = pre_a,
        .cfg = cfgFor(ida.realm, "mp"),
        .rng = rng.io(),
        .server_name = "a.onyx",
        .expected_remotes = &pins,
    });
    defer a.deinit();
    try testing.expectEqual(@as(usize, 32), a.expected_remote_count);
    // The 21st peer (index 20) would have been silently dropped at the old cap.
    try testing.expect(a.allowsExpectedRemote(pins[20]));
    try testing.expect(a.allowsExpectedRemote(pins[31]));
    try testing.expect(!a.allowsExpectedRemote(expectedRemotePin(999)));
}

test "expected remote duplicate pins are rejected" {
    var ida = try node_identity.fromSeed(@as([32]u8, @splat(0x11)), "local");
    defer ida.deinit();
    const pre_a = try ida.signedPrekey(1, 10, 1000, 0b1111, 0b1);
    var rng = DeterministicIo{ .s = 1 };
    const pin = expectedRemotePin(7);

    // expected_remote duplicated inside expected_remotes.
    try testing.expectError(error.DuplicateExpectedRemote, SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .initiator,
        .identity = &ida,
        .local_prekey = pre_a,
        .cfg = cfgFor(ida.realm, "mp"),
        .rng = rng.io(),
        .server_name = "a.onyx",
        .expected_remote = pin,
        .expected_remotes = &.{pin},
    }));
    // Duplicate within expected_remotes alone.
    try testing.expectError(error.DuplicateExpectedRemote, SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .initiator,
        .identity = &ida,
        .local_prekey = pre_a,
        .cfg = cfgFor(ida.realm, "mp"),
        .rng = rng.io(),
        .server_name = "a.onyx",
        .expected_remotes = &.{ expectedRemotePin(1), expectedRemotePin(2), expectedRemotePin(1) },
    }));
}

test "expected remote resumeOuter rejects duplicates and overflow" {
    var pair = try EstablishedPair.init();
    defer pair.deinit();
    const outer = try pair.b.exportOuterChecked();
    var secret: [hs.Established.serialized_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &secret);
    outer.established.serialize(&secret);
    // resumeOuter only consumes `established` on success; both calls below
    // fail during pin collection, so this copy stays ours to wipe.
    var est = hs.Established.deserialize(&secret);
    defer est.deinit();

    const resume_state = SecuredLink.ResumeState{
        .established = est,
        .send_counter = outer.send_counter,
        .recv_counter = outer.recv_counter,
        .feed_seq = outer.feed_seq,
        .inner = pair.b.snapshotInner().?,
        .remote_name = pair.b.snapshotInnerRemoteName(),
        .rec_inbuf = outer.rec_inbuf,
        .inner_inbuf = outer.inner_inbuf,
        .now_ms = 1000,
        .rng_seed = 1,
    };
    const pin = expectedRemotePin(7);
    try testing.expectError(error.DuplicateExpectedRemote, SecuredLink.resumeOuter(.{
        .allocator = testing.allocator,
        .role = pair.b.role,
        .identity = &pair.idb,
        .local_prekey = pair.b.local_prekey,
        .cfg = pair.b.cfg,
        .rng = testing.io,
        .server_name = pair.b.server_name,
        .expected_remote = pin,
        .expected_remotes = &.{pin},
    }, resume_state));

    const too_many = try testing.allocator.alloc([20]u8, max_expected_remotes + 1);
    defer testing.allocator.free(too_many);
    for (too_many, 0..) |*p, i| p.* = expectedRemotePin(@intCast(i + 1));
    try testing.expectError(error.TooManyExpectedRemotes, SecuredLink.resumeOuter(.{
        .allocator = testing.allocator,
        .role = pair.b.role,
        .identity = &pair.idb,
        .local_prekey = pair.b.local_prekey,
        .cfg = pair.b.cfg,
        .rng = testing.io,
        .server_name = pair.b.server_name,
        .expected_remotes = too_many,
    }, resume_state));
}

test "secured membership preparer is installed before lazy inner creation and resumed partial dispatch" {
    const Probe = struct {
        calls: usize = 0,
        fn prepare(raw: *anyopaque, transition: *const s2s_peer.MembershipIdentityTransition) anyerror!s2s_peer.PreparedMembershipIdentityChange {
            const self: *@This() = @ptrCast(@alignCast(raw));
            try testing.expectEqualStrings("retained", transition.nick);
            try testing.expectEqualStrings(if (self.calls == 0) "old.public" else "middle.public", transition.old.host);
            try testing.expectEqualStrings(if (self.calls == 0) "middle.public" else "new.public", transition.new.host);
            self.calls += 1;
            return .{};
        }
    };
    var probe = Probe{};
    const hook = s2s_peer.MembershipIdentityPreparer{ .ctx = &probe, .prepare_fn = Probe.prepare };
    var pair = try EstablishedPair.initWithMembershipPreparer(hook);
    defer pair.deinit();
    pair.b.identity = &pair.idb;
    try testing.expect(pair.b.inner.?.peer.membership_identity_preparer != null);
    pair.a.clearOutbound();
    pair.b.clearOutbound();
    try pair.a.sendMembership("#restore-hook", "retained", 0, 100, true, .{ .username = "u", .host = "old.public" }, "");
    try pair.b.feed(pair.a.outbound(), 100);
    pair.b.processDeferredResidenceFrames(100);
    pair.a.clearOutbound();
    try pair.a.sendMembership("#restore-hook", "retained", 0, 101, true, .{ .username = "u", .host = "middle.public" }, "");
    try pair.b.feed(pair.a.outbound(), 101);
    pair.b.processDeferredResidenceFrames(101);
    try testing.expectEqual(@as(usize, 1), probe.calls);
    pair.a.clearOutbound();
    try pair.a.inner.?.sendMembership("#restore-hook", "retained", 0, 102, true, .{ .username = "u", .host = "new.public" }, "");
    const plaintext_len = pair.a.inner.?.outbound().len;
    try pair.a.drainInnerWithChunkLimit(plaintext_len / 2);
    const wire = pair.a.outbound();
    const first_len = record_len_prefix + @as(usize, std.mem.readInt(u32, wire[0..4], .little));
    try pair.b.feed(wire[0..first_len], 102);
    const outer = try pair.b.exportOuterChecked();
    try testing.expect(outer.inner_inbuf.len != 0);
    try testing.expectEqual(@as(usize, 1), probe.calls);
    var secret: [hs.Established.serialized_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &secret);
    outer.established.serialize(&secret);
    var resumed = try SecuredLink.resumeOuter(.{
        .allocator = testing.allocator,
        .role = pair.b.role,
        .identity = &pair.idb,
        .local_prekey = pair.b.local_prekey,
        .cfg = pair.b.cfg,
        .rng = testing.io,
        .server_name = pair.b.server_name,
        .inner_config = pair.b.inner_config,
        .membership_identity_preparer = hook,
    }, .{
        .established = hs.Established.deserialize(&secret),
        .send_counter = outer.send_counter,
        .recv_counter = outer.recv_counter,
        .feed_seq = outer.feed_seq,
        .inner = pair.b.snapshotInner().?,
        .remote_name = pair.b.snapshotInnerRemoteName(),
        .rec_inbuf = outer.rec_inbuf,
        .inner_inbuf = outer.inner_inbuf,
        .now_ms = 102,
        .rng_seed = 1,
    });
    defer resumed.deinit();
    try resumed.primeResumedMember("#restore-hook", "retained", pair.ida.shortId(), 0, 101, .{ .username = "u", .host = "middle.public" }, 101);
    try testing.expect(resumed.inner.?.peer.membership_identity_preparer != null);
    try resumed.feed(wire[first_len..], 102);
    resumed.processDeferredResidenceFrames(102);
    try testing.expectEqual(@as(usize, 2), probe.calls);
    try testing.expectEqualStrings("new.public", resumed.findRemoteMember("retained").?.host);
}

fn recordThroughputPlaintextForTest(length: usize) ![]u8 {
    if (length < s2s_frame.header_len or length > s2s_frame.default_max_frame_size) return error.InvalidTestLength;
    const bytes = try testing.allocator.alloc(u8, length);
    @memset(bytes, 0x5A);
    // A valid length-delimited future frame: authenticated, copied by the real
    // decoder and skipped under the existing forward-compatibility contract.
    bytes[0] = 0xFF;
    std.mem.writeInt(u32, bytes[1..5], @intCast(length - s2s_frame.header_len), .little);
    return bytes;
}

test "secured record in-place cipher exact alias authenticates before plaintext delivery" {
    const key: [RecordChaCha.key_length]u8 = @splat(0xA1);
    const nonce: [RecordChaCha.nonce_length]u8 = @splat(0xB2);
    const aad = recordAad(17);
    for ([_]usize{ 0, 1, 15, 16, 63, 64, 65, 255, 256, 257, 4095, 4096, 4097 }) |length| {
        const plain = try testing.allocator.alloc(u8, length);
        defer testing.allocator.free(plain);
        for (plain, 0..) |*byte, index| byte.* = @truncate(index);
        const cipher = try testing.allocator.alloc(u8, length);
        defer testing.allocator.free(cipher);
        var tag: [record_tag_len]u8 = undefined;
        RecordChaCha.encrypt(cipher, &tag, plain, &aad, nonce, key);
        try RecordChaCha.decrypt(cipher, cipher, tag, &aad, nonce, key);
        try testing.expectEqualSlices(u8, plain, cipher);
    }
}

test "secured record in-place zero boundary partial and coalesced records preserve wire and counters" {
    var p = try EstablishedPair.init();
    defer p.deinit();
    p.a.clearOutbound();
    p.b.clearOutbound();
    const before_counter = p.b.recv_counter;
    const before_seq = p.b.feed_seq;
    try p.a.sealRecordTo(&.{});
    inline for (.{ s2s_frame.header_len, 63, 64, 65, max_outbound_record_plaintext }) |length| {
        const plain = try recordThroughputPlaintextForTest(length);
        defer testing.allocator.free(plain);
        try p.a.sealRecordTo(plain);
    }
    const wire = try testing.allocator.dupe(u8, p.a.outbound());
    defer testing.allocator.free(wire);
    const expected_wire = try testing.allocator.dupe(u8, wire);
    defer testing.allocator.free(expected_wire);
    // Split the first header, ciphertext/tag boundary and final record tail.
    try p.b.feed(wire[0..1], 100);
    try testing.expectEqual(before_counter, p.b.recv_counter);
    try p.b.feed(wire[1 .. record_len_prefix + record_tag_len - 1], 101);
    try testing.expectEqual(before_counter, p.b.recv_counter);
    try p.b.feed(wire[record_len_prefix + record_tag_len - 1 .. wire.len - 1], 102);
    try testing.expectEqual(before_counter + 5, p.b.recv_counter);
    const carry = try p.b.exportOuterChecked();
    try testing.expect(carry.rec_inbuf.len != 0);
    // Carry remains the original incomplete ciphertext, never recovered bytes.
    try testing.expectEqualSlices(u8, wire[wire.len - 1 - carry.rec_inbuf.len .. wire.len - 1], carry.rec_inbuf);
    try p.b.feed(wire[wire.len - 1 ..], 103);
    try testing.expectEqual(before_counter + 6, p.b.recv_counter);
    try testing.expectEqual(before_seq + 6, p.b.feed_seq);
    try testing.expectEqual(@as(usize, 0), p.b.rec_inbuf.items.len);
    try testing.expectEqual(@as(usize, 0), p.b.inner.?.peer.decoder.accumulator.items.len);
    try testing.expectEqualSlices(u8, expected_wire, wire);
    _ = try p.b.exportOuterChecked();
}

test "secured record in-place tamper malformed length and counter poison without unauthenticated delivery" {
    inline for (.{ "cipher", "tag", "short", "oversize", "counter" }) |fault| {
        var p = try EstablishedPair.init();
        defer p.deinit();
        p.a.clearOutbound();
        p.b.clearOutbound();
        try p.a.sendMembership("#undertow", "NeverAuthenticated", 0, 200, true, .{ .username = "u", .realname = "r", .host = "public.example" }, "");
        const wire = try testing.allocator.dupe(u8, p.a.outbound());
        defer testing.allocator.free(wire);
        if (comptime std.mem.eql(u8, fault, "cipher")) wire[record_len_prefix] ^= 1;
        if (comptime std.mem.eql(u8, fault, "tag")) wire[wire.len - 1] ^= 1;
        if (comptime std.mem.eql(u8, fault, "short")) std.mem.writeInt(u32, wire[0..4], record_tag_len - 1, .little);
        if (comptime std.mem.eql(u8, fault, "oversize")) std.mem.writeInt(u32, wire[0..4], max_record_len + 1, .little);
        if (comptime std.mem.eql(u8, fault, "counter")) p.b.recv_counter += 1;
        const before_counter = p.b.recv_counter;
        const before_seq = p.b.feed_seq;
        const expected: anyerror = if (comptime std.mem.eql(u8, fault, "oversize")) error.RecordTooLarge else error.AuthFailed;
        try testing.expectError(expected, p.b.feed(wire, 201));
        try testing.expect(p.b.record_stream_poisoned);
        try testing.expectEqual(before_counter, p.b.recv_counter);
        try testing.expectEqual(before_seq, p.b.feed_seq);
        try testing.expectEqual(@as(usize, 0), p.b.rec_inbuf.items.len);
        try testing.expect(p.b.findRemoteMember("NeverAuthenticated") == null);
        try testing.expectError(error.RecordStreamPoisoned, p.b.feed(&.{}, 202));
        try testing.expectError(error.RecordStreamPoisoned, p.b.feed(wire, 203));
        try testing.expectError(error.RecordStreamPoisoned, p.b.exportOuterChecked());
        try testing.expect(p.b.snapshotInner() == null);
    }
}

test "secured record in-place inner OOM after decrypt wipes carry and forbids retry or capture" {
    inline for (.{ false, true }) |payload_allocation| {
        var p = try EstablishedPair.init();
        defer p.deinit();
        p.a.clearOutbound();
        p.b.clearOutbound();
        try p.a.sendMembership("#undertow", "InnerOom", 0, 200, true, .{ .username = "u", .realname = "r", .host = "public.example" }, "");
        const wire = p.a.outbound();
        try p.b.rec_inbuf.ensureTotalCapacity(testing.allocator, wire.len);
        const owned_record_memory = p.b.rec_inbuf.items.ptr;
        const decoder = &p.b.inner.?.peer.decoder;
        decoder.accumulator.deinit(testing.allocator);
        decoder.accumulator = .empty;
        decoder.payload_buf.deinit(testing.allocator);
        decoder.payload_buf = .empty;
        if (payload_allocation) try decoder.accumulator.ensureTotalCapacity(testing.allocator, wire.len);
        var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
        const original = decoder.allocator;
        decoder.allocator = failing.allocator();
        defer decoder.allocator = original;
        const before_counter = p.b.recv_counter;
        const before_seq = p.b.feed_seq;
        try testing.expectError(error.OutOfMemory, p.b.feed(wire, 201));
        try testing.expect(failing.has_induced_failure);
        try testing.expect(p.b.record_stream_poisoned);
        try testing.expectEqual(before_counter + 1, p.b.recv_counter);
        try testing.expectEqual(before_seq + 1, p.b.feed_seq);
        try testing.expectEqual(@as(usize, 0), p.b.rec_inbuf.items.len);
        try testing.expect(std.mem.allEqual(u8, owned_record_memory[0..wire.len], 0));
        try testing.expect(p.b.findRemoteMember("InnerOom") == null);
        try testing.expectError(error.RecordStreamPoisoned, p.b.feed(wire, 202));
        try testing.expectError(error.RecordStreamPoisoned, p.b.exportOuterChecked());
        try testing.expect(p.b.snapshotInner() == null);
    }
}

// Reproducible, opt-in measurement. Copy this test and its two helpers unchanged
// into a baseline-only private context for an identical workload. Run both with
// ONYX_SECURED_RECORD_BENCH=1, the same optimize mode/machine, >=2 repeats, and
// filter `secured record allocation CPU microbenchmark`. This measures outer
// open+inner decoder copying/framing, not network throughput or signed dispatch.
fn securedRecordBenchmarkEnabled() bool {
    if (comptime @import("builtin").os.tag == .linux) {
        // The runner supplies this environment explicitly. Procfs files may
        // report length zero and are unsuitable for opt-in discovery here.
        for (testing.environ.block.slice) |entry| {
            const raw = entry orelse continue;
            if (std.mem.eql(u8, std.mem.span(raw), "ONYX_SECURED_RECORD_BENCH=1")) return true;
        }
    }
    return false;
}

fn securedRecordBenchmarkClock(cpu: bool) !u64 {
    if (comptime @import("builtin").os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    var ts: linux.timespec = undefined;
    if (linux.errno(linux.clock_gettime(if (cpu) .THREAD_CPUTIME_ID else .MONOTONIC, &ts)) != .SUCCESS) return error.BenchmarkClockFailed;
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

test "secured record allocation CPU microbenchmark" {
    if (!securedRecordBenchmarkEnabled()) return error.SkipZigTest;
    const samples = 7;
    inline for (.{ .{ @as(usize, 64), @as(usize, 4096) }, .{ max_outbound_record_plaintext, @as(usize, 16) } }) |workload| {
        for (0..samples + 2) |iteration| {
            var p = try EstablishedPair.init();
            defer p.deinit();
            p.a.clearOutbound();
            p.b.clearOutbound();
            const plain = try recordThroughputPlaintextForTest(workload[0]);
            defer testing.allocator.free(plain);
            const before_counter = p.b.recv_counter;
            for (0..workload[1]) |_| try p.a.sealRecordTo(plain);
            const wire = p.a.outbound();
            var digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(wire, &digest, .{});
            // Retire the original test-owned buffers with their original allocators.
            // The measured buffers use native SMP; return them before restoring the
            // allocators so the enclosing pair still owns only its original storage.
            const original = p.b.allocator;
            const decoder = &p.b.inner.?.peer.decoder;
            const original_decoder = decoder.allocator;
            p.b.rec_inbuf.deinit(original);
            p.b.rec_inbuf = .empty;
            decoder.accumulator.deinit(original_decoder);
            decoder.accumulator = .empty;
            decoder.payload_buf.deinit(original_decoder);
            decoder.payload_buf = .empty;
            var counted = testing.FailingAllocator.init(std.heap.smp_allocator, .{});
            p.b.allocator = counted.allocator();
            decoder.allocator = std.heap.smp_allocator;
            defer {
                p.b.rec_inbuf.deinit(p.b.allocator);
                p.b.rec_inbuf = .empty;
                decoder.accumulator.deinit(decoder.allocator);
                decoder.accumulator = .empty;
                decoder.payload_buf.deinit(decoder.allocator);
                decoder.payload_buf = .empty;
                decoder.allocator = original_decoder;
                p.b.allocator = original;
            }
            // Capacity funding is outside timing and excluded from counters.
            try p.b.rec_inbuf.ensureTotalCapacity(p.b.allocator, wire.len);
            try decoder.accumulator.ensureTotalCapacity(decoder.allocator, plain.len);
            const alloc_before = counted.allocations;
            const frees_before = counted.deallocations;
            const bytes_before = counted.allocated_bytes;
            const cpu_start = try securedRecordBenchmarkClock(true);
            const wall_start = try securedRecordBenchmarkClock(false);
            try p.b.feed(wire, 200);
            const wall_ns = (try securedRecordBenchmarkClock(false)) - wall_start;
            const cpu_ns = (try securedRecordBenchmarkClock(true)) - cpu_start;
            try testing.expectEqual(before_counter + workload[1], p.b.recv_counter);
            try testing.expectEqual(@as(usize, 0), p.b.rec_inbuf.items.len);
            try testing.expectEqual(@as(usize, 0), p.b.inner.?.peer.decoder.accumulator.items.len);
            if (iteration >= 2) std.debug.print("SECURED_RECORD_BENCH sample={d} plaintext={d} records={d} wire={d} sha256={s} cpu_ns={d} wall_ns={d} outer_allocs={d} outer_frees={d} outer_alloc_bytes={d}\n", .{ iteration - 2, workload[0], workload[1], wire.len, std.fmt.bytesToHex(digest, .lower), cpu_ns, wall_ns, counted.allocations - alloc_before, counted.deallocations - frees_before, counted.allocated_bytes - bytes_before });
        }
    }
}

test "secured record in-place good then tampered coalesced records retain only authenticated first event" {
    var p = try EstablishedPair.init();
    defer p.deinit();
    p.a.clearOutbound();
    p.b.clearOutbound();
    const initial = try p.b.takeMembershipChanges();
    for (initial) |*change| change.deinit(testing.allocator);
    testing.allocator.free(initial);
    const ident = s2s_peer.MemberIdentity{ .username = "u", .realname = "r", .host = "public.example" };
    try p.a.sendMembership("#undertow", "AcceptedFirst", 0, 200, true, ident, "");
    const first_wire_length = p.a.outbound().len;
    try testing.expect(first_wire_length != 0);
    try p.a.sendMembership("#undertow", "RejectedSecond", 0, 201, true, ident, "");
    const wire = try testing.allocator.dupe(u8, p.a.outbound());
    defer testing.allocator.free(wire);
    try testing.expect(wire.len > first_wire_length + record_len_prefix + record_tag_len);
    try testing.expectEqual(first_wire_length, record_len_prefix + @as(usize, std.mem.readInt(u32, wire[0..4], .little)));
    try testing.expectEqual(wire.len - first_wire_length, record_len_prefix + @as(usize, std.mem.readInt(u32, wire[first_wire_length..][0..4], .little)));
    wire[wire.len - 1] ^= 1;
    try p.b.rec_inbuf.ensureTotalCapacity(testing.allocator, wire.len);
    const owned_record_memory = p.b.rec_inbuf.items.ptr;
    const before_counter = p.b.recv_counter;
    const before_seq = p.b.feed_seq;
    try testing.expectError(error.AuthFailed, p.b.feed(wire, 202));
    // Complete only previously authenticated deferred work. No bytes of the
    // second record ever reached the inner decoder or membership authority.
    p.b.processDeferredResidenceFrames(202);
    try testing.expect(p.b.findRemoteMember("AcceptedFirst") != null);
    try testing.expect(p.b.findRemoteMember("RejectedSecond") == null);
    const changes = try p.b.takeMembershipChanges();
    defer {
        for (changes) |*change| change.deinit(testing.allocator);
        testing.allocator.free(changes);
    }
    try testing.expectEqual(@as(usize, 1), changes.len);
    try testing.expectEqualStrings("AcceptedFirst", changes[0].nick);
    try testing.expectEqual(before_counter + 1, p.b.recv_counter);
    try testing.expectEqual(before_seq + 1, p.b.feed_seq);
    try testing.expect(p.b.record_stream_poisoned);
    try testing.expectEqual(@as(usize, 0), p.b.rec_inbuf.items.len);
    try testing.expect(std.mem.allEqual(u8, owned_record_memory[0..wire.len], 0));
    try testing.expectError(error.RecordStreamPoisoned, p.b.feed(wire, 203));
    try testing.expectError(error.RecordStreamPoisoned, p.b.feed(&.{}, 204));
    try testing.expectError(error.RecordStreamPoisoned, p.b.exportOuterChecked());
    try testing.expect(p.b.snapshotInner() == null);
}

fn establishConfigCompatPair(
    ida: *const node_identity.NodeIdentity,
    idb: *const node_identity.NodeIdentity,
    rng: *DeterministicIo,
) !struct { a: SecuredLink, b: SecuredLink } {
    var a = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .initiator,
        .identity = ida,
        .local_prekey = try ida.signedPrekey(1, 10, 1000, 0b1111, 0b1),
        .cfg = cfgFor(ida.realm, ""),
        .rng = rng.io(),
        .server_name = "a.onyx",
    });
    errdefer a.deinit();
    var b = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .responder,
        .identity = idb,
        .local_prekey = try idb.signedPrekey(2, 10, 1000, 0b1111, 0b1),
        .cfg = cfgFor(idb.realm, ""),
        .rng = rng.io(),
        .server_name = "b.onyx",
    });
    errdefer b.deinit();
    return .{ .a = a, .b = b };
}

test "secured link: config-compat records evaluate over the encrypted link and fail closed before AKE" {
    if (comptime s2s_link.config_compat_transport_ready) {
        var ida = try node_identity.fromSeed(@as([32]u8, @splat(0x11)), "local");
        defer ida.deinit();
        var idb = try node_identity.fromSeed(@as([32]u8, @splat(0x22)), "local");
        defer idb.deinit();
        var rng = DeterministicIo{ .s = 0xC0FFEE };
        var pair = try establishConfigCompatPair(&ida, &idb, &rng);
        defer pair.a.deinit();
        defer pair.b.deinit();

        const shared: mesh_config_compat.LocalProfile = .{ .cloak_key = .init(@splat(0x44)), .cloak_suffix = "onyx", .network_name = "Onyx" };
        var other = shared;
        other.cloak_key = .init(@splat(0x55));

        // Before the AKE nothing is sent or reported.
        try testing.expectError(error.ConfigCompatUnavailable, pair.a.sendConfigCompat(&shared));
        try testing.expect(pair.b.takeConfigCompatReport(&shared) == null);

        try pump(&pair.a, &pair.b, false);
        try testing.expect(pair.a.established() and pair.b.established());

        try pair.a.sendConfigCompat(&shared);
        try pair.b.sendConfigCompat(&other);
        try pump(&pair.a, &pair.b, false);

        const at_b = pair.b.takeConfigCompatReport(&shared) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(mesh_config_compat.Status.compatible, at_b.status);
        try testing.expect(pair.b.takeConfigCompatReport(&shared) == null);

        const at_a = pair.a.takeConfigCompatReport(&shared) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(mesh_config_compat.Status.mismatch, at_a.status);
        try testing.expect(at_a.findings.contains(.cloak_secret_mismatch));
        try testing.expectEqual(@as(usize, 1), at_a.findings.count());

        // Latest record wins: a corrected config replaces the stale report.
        try pair.b.sendConfigCompat(&shared);
        try pump(&pair.a, &pair.b, false);
        const fixed = pair.a.takeConfigCompatReport(&shared) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(mesh_config_compat.Status.compatible, fixed.status);
    } else return error.SkipZigTest;
}

const compat_shared: mesh_config_compat.LocalProfile = .{ .cloak_key = .init(@splat(0x44)), .cloak_suffix = "onyx", .network_name = "Onyx" };
const compat_other: mesh_config_compat.LocalProfile = .{ .cloak_key = .init(@splat(0x55)), .cloak_suffix = "onyx", .network_name = "Onyx" };

test "secured link: config-compat binding comes from the Mooring root key and rejects a prior session's record" {
    var ida = try node_identity.fromSeed(@as([32]u8, @splat(0x11)), "local");
    defer ida.deinit();
    var idb = try node_identity.fromSeed(@as([32]u8, @splat(0x22)), "local");
    defer idb.deinit();

    var rng1 = DeterministicIo{ .s = 0xC0FFEE };
    var first = try establishConfigCompatPair(&ida, &idb, &rng1);
    defer first.a.deinit();
    defer first.b.deinit();
    var buf: [mesh_config_compat.max_record_len]u8 = undefined;
    try testing.expectError(error.ConfigCompatUnavailable, first.a.sealConfigCompat(&compat_shared, &buf));
    try testing.expect(first.a.configCompatBinding() == null);
    try pump(&first.a, &first.b, false);
    try testing.expect(first.a.established() and first.b.established());

    // Both endpoints derive the same binding, and it is the root-key HMAC.
    const bind_a = first.a.configCompatBinding().?;
    try testing.expectEqualSlices(u8, &bind_a, &first.b.configCompatBinding().?);
    try testing.expectEqualSlices(u8, &mesh_config_compat.deriveLinkBinding(first.a.establishedKeys().root_key.expose()), &bind_a);

    var old_buf: [mesh_config_compat.max_record_len]u8 = undefined;
    const old_record = try first.a.sealConfigCompat(&compat_shared, &old_buf);
    first.b.retainConfigCompat(old_record);
    try testing.expectEqual(mesh_config_compat.Status.compatible, first.b.configCompatReport(&compat_shared).?.status);

    // Reconnect with the same identities: a fresh AKE yields a fresh root key.
    var rng2 = DeterministicIo{ .s = 0xBADC0DE };
    var second = try establishConfigCompatPair(&ida, &idb, &rng2);
    defer second.a.deinit();
    defer second.b.deinit();
    try pump(&second.a, &second.b, false);
    try testing.expect(second.a.established() and second.b.established());
    try testing.expect(!std.mem.eql(u8, &bind_a, &second.b.configCompatBinding().?));

    // The earlier session's correctly addressed record is stale here.
    try testing.expect(second.b.configCompatReport(&compat_shared) == null);
    second.b.retainConfigCompat(old_record);
    const stale = second.b.configCompatReport(&compat_shared).?;
    try testing.expectEqual(mesh_config_compat.Status.unknown, stale.status);
    try testing.expectEqual(mesh_config_compat.UnknownReason.stale_session, stale.reason);
    try testing.expectEqual(@as(usize, 0), stale.findings.count());

    // A record sealed on the current session is accepted.
    const fresh = try second.a.sealConfigCompat(&compat_shared, &buf);
    second.b.retainConfigCompat(fresh);
    try testing.expectEqual(mesh_config_compat.Status.compatible, second.b.configCompatReport(&compat_shared).?.status);
}

test "secured link: retained config-compat record re-evaluates after a local reload without a resend" {
    var ida = try node_identity.fromSeed(@as([32]u8, @splat(0x11)), "local");
    defer ida.deinit();
    var idb = try node_identity.fromSeed(@as([32]u8, @splat(0x22)), "local");
    defer idb.deinit();
    var rng = DeterministicIo{ .s = 0x7E57 };
    var pair = try establishConfigCompatPair(&ida, &idb, &rng);
    defer pair.a.deinit();
    defer pair.b.deinit();
    try pump(&pair.a, &pair.b, false);

    // B's record reaches A while A still runs a different cloak secret.
    var buf: [mesh_config_compat.max_record_len]u8 = undefined;
    pair.a.retainConfigCompat(try pair.b.sealConfigCompat(&compat_shared, &buf));
    const before = pair.a.configCompatReport(&compat_other).?;
    try testing.expectEqual(mesh_config_compat.Status.mismatch, before.status);
    try testing.expect(before.findings.contains(.cloak_secret_mismatch));

    // A reloads with the shared secret; re-evaluation needs no new record and
    // does not consume the retained one.
    for (0..2) |_| {
        const after = pair.a.configCompatReport(&compat_shared).?;
        try testing.expectEqual(mesh_config_compat.Status.compatible, after.status);
        try testing.expectEqual(@as(usize, 0), after.findings.count());
    }
    try testing.expectEqual(mesh_config_compat.Status.mismatch, pair.a.configCompatReport(&compat_other).?.status);

    // A smaller later record fully replaces the slot (latest wins, no tail).
    var short: mesh_config_compat.LocalProfile = compat_shared;
    short.cloak_key = null;
    pair.a.retainConfigCompat(try pair.b.sealConfigCompat(&short, &buf));
    try testing.expect(pair.a.configCompatReport(&compat_shared).?.findings.contains(.cloak_secret_missing_peer));
    try testing.expectEqual(mesh_config_compat.Status.compatible, pair.a.configCompatReport(&short).?.status);
}

test "secured link: Helix-resumed link keeps the config-compat session binding" {
    var ida = try node_identity.fromSeed(@as([32]u8, @splat(0x11)), "local");
    defer ida.deinit();
    var idb = try node_identity.fromSeed(@as([32]u8, @splat(0x22)), "local");
    defer idb.deinit();
    const pre_a = try ida.signedPrekey(1, 10, 1000, 0b1111, 0b1);
    var rng = DeterministicIo{ .s = 0x4E11 };
    var pair = try establishConfigCompatPair(&ida, &idb, &rng);
    var a_live = true;
    defer if (a_live) pair.a.deinit();
    defer pair.b.deinit();
    try pump(&pair.a, &pair.b, false);

    var buf: [mesh_config_compat.max_record_len]u8 = undefined;
    pair.b.retainConfigCompat(try pair.a.sealConfigCompat(&compat_shared, &buf));
    pair.a.retainConfigCompat(try pair.b.sealConfigCompat(&compat_shared, &buf));

    var outer = pair.a.exportOuter();
    defer outer.established.deinit();
    var est_buf: [hs.Established.serialized_len]u8 = undefined;
    outer.established.serialize(&est_buf);
    defer std.crypto.secureZero(u8, &est_buf);
    const inner_hdr = pair.a.snapshotInner().?;
    const remote_name = try testing.allocator.dupe(u8, pair.a.snapshotInnerRemoteName());
    defer testing.allocator.free(remote_name);
    pair.a.deinit();
    a_live = false;

    var a2 = try SecuredLink.resumeOuter(.{
        .allocator = testing.allocator,
        .role = .initiator,
        .identity = &ida,
        .local_prekey = pre_a,
        .cfg = cfgFor(ida.realm, ""),
        .rng = rng.io(),
        .server_name = "a.onyx",
    }, .{
        .established = hs.Established.deserialize(&est_buf),
        .send_counter = outer.send_counter,
        .recv_counter = outer.recv_counter,
        .feed_seq = outer.feed_seq,
        .inner = inner_hdr,
        .remote_name = remote_name,
        .rec_inbuf = &.{},
        .now_ms = 1000,
        .rng_seed = 0x5151,
    });
    defer a2.deinit();
    try testing.expect(a2.established());

    // Same session, same binding: records cross the upgrade in both directions.
    try testing.expectEqualSlices(u8, &pair.b.configCompatBinding().?, &a2.configCompatBinding().?);
    try testing.expectEqual(mesh_config_compat.Status.compatible, pair.b.configCompatReport(&compat_shared).?.status);
    pair.b.retainConfigCompat(try a2.sealConfigCompat(&compat_shared, &buf));
    try testing.expectEqual(mesh_config_compat.Status.compatible, pair.b.configCompatReport(&compat_shared).?.status);
    // The retained slot does not ride the capsule; the caller keeps its report.
    try testing.expect(a2.configCompatReport(&compat_shared) == null);
    a2.retainConfigCompat(try pair.b.sealConfigCompat(&compat_shared, &buf));
    try testing.expectEqual(mesh_config_compat.Status.compatible, a2.configCompatReport(&compat_shared).?.status);
}

test "Mooring security: ephemeral X-Wing keys provide FS and counters fail closed on exhaustion" {
    var ida = try node_identity.fromSeed(@as([32]u8, @splat(0xaa)), "fs.realm");
    defer ida.deinit();
    var idb = try node_identity.fromSeed(@as([32]u8, @splat(0xbb)), "fs.realm");
    defer idb.deinit();
    const pre_a = try ida.signedPrekey(1, 10, 1000, 0b1111, 0b1);
    const pre_b = try idb.signedPrekey(1, 10, 1000, 0b1111, 0b1);
    var rng = DeterministicIo{ .s = 0xfeedface };

    var b1 = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .responder,
        .identity = &idb,
        .local_prekey = pre_b,
        .cfg = cfgFor(idb.realm, ""),
        .rng = rng.io(),
        .server_name = "b.onyx",
    });
    defer b1.deinit();
    var b2 = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .responder,
        .identity = &idb,
        .local_prekey = pre_b,
        .cfg = cfgFor(idb.realm, ""),
        .rng = rng.io(),
        .server_name = "b.onyx",
    });
    defer b2.deinit();

    const p1_wire = b1.outbound()[4..];
    const p2_wire = b2.outbound()[4..];
    const p1 = try hs.decodeSignedPrekey(p1_wire);
    const p2 = try hs.decodeSignedPrekey(p2_wire);
    try testing.expect(!std.mem.eql(u8, &p1.public_key, &p2.public_key));
    try testing.expect(!std.mem.eql(u8, &p1.public_key, &idb.kem_kp.public_key));

    var a1 = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .initiator,
        .identity = &ida,
        .local_prekey = pre_a,
        .cfg = cfgFor(ida.realm, ""),
        .rng = rng.io(),
        .server_name = "a.onyx",
    });
    defer a1.deinit();
    try pump(&a1, &b1, false);
    try testing.expect(a1.established() and b1.established());
    try testing.expect(a1.ephemeral_kem == null);
    try testing.expect(b1.ephemeral_kem == null);

    // Exhausted send/recv sequence counters must fail closed rather than wrapping nonces.
    a1.send_counter = std.math.maxInt(u64);
    try testing.expectError(error.SequenceExhausted, a1.sealRecordTo("x"));
    b1.recv_counter = std.math.maxInt(u64);
    var dummy: [4 + 16]u8 = @splat(0);
    std.mem.writeInt(u32, dummy[0..4], 16, .little);
    try testing.expectError(error.SequenceExhausted, b1.feed(&dummy, 30));
}

test "Mooring security: zero-bands prekey error leaves no UAF/double-free and pinned responder suppresses M2" {
    var ida = try node_identity.fromSeed(@as([32]u8, @splat(0xac)), "uaf.realm");
    defer ida.deinit();
    var idb = try node_identity.fromSeed(@as([32]u8, @splat(0xbc)), "uaf.realm");
    defer idb.deinit();
    var idc = try node_identity.fromSeed(@as([32]u8, @splat(0xcc)), "uaf.realm");
    defer idc.deinit();

    const pre_a = try ida.signedPrekey(1, 10, 1000, 0b1111, 0b1);
    const bad_pre_b = try idb.signedPrekey(1, 10, 1000, 0, 0);
    var rng = DeterministicIo{ .s = 0x12345678 };

    // (a) Initiator fails open() on supported_bands == 0: deinit must not double-free ephemeral_kem.
    {
        var init_link = try SecuredLink.init(.{
            .allocator = testing.allocator,
            .role = .initiator,
            .identity = &ida,
            .local_prekey = pre_a,
            .cfg = cfgFor(ida.realm, ""),
            .rng = rng.io(),
            .server_name = "a.onyx",
        });
        defer init_link.deinit();
        const wire = try hs.encodeSignedPrekey(testing.allocator, &bad_pre_b);
        defer testing.allocator.free(wire);
        var frame: [4 + 2048]u8 = undefined;
        std.mem.writeInt(u32, frame[0..4], @intCast(wire.len), .little);
        @memcpy(frame[4..][0..wire.len], wire);
        try testing.expectError(error.NoCommonBands, init_link.feed(frame[0 .. 4 + wire.len], 20));
        try testing.expect(init_link.ephemeral_kem == null);
    }

    // (b) Pinned responder suppresses M2 reply on unauthorized peer M1.
    const pre_b = try idb.signedPrekey(2, 10, 1000, 0b1111, 0b1);
    var resp_link = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .responder,
        .identity = &idb,
        .local_prekey = pre_b,
        .cfg = cfgFor(idb.realm, ""),
        .rng = rng.io(),
        .expected_remote = idc.node_id,
        .server_name = "b.onyx",
    });
    defer resp_link.deinit();
    const preamble = try testing.allocator.dupe(u8, resp_link.outbound());
    defer testing.allocator.free(preamble);
    try testing.expect(resp_link.consumeOutboundPrefix(preamble.len));

    var rogue_init = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .initiator,
        .identity = &ida,
        .local_prekey = pre_a,
        .cfg = cfgFor(ida.realm, ""),
        .rng = rng.io(),
        .server_name = "a.onyx",
    });
    defer rogue_init.deinit();
    try rogue_init.feed(preamble, 20);
    try testing.expectError(error.UnexpectedRemote, resp_link.feed(rogue_init.outbound(), 20));
    try testing.expectEqual(@as(usize, 0), resp_link.outbound().len);
}

test "secured link negotiates hybrid Ed25519 + ML-DSA-65 authentication and enforces require_pq_auth" {
    var ida = try node_identity.fromSeed(@as([32]u8, @splat(0x51)), "local");
    defer ida.deinit();
    var idb = try node_identity.fromSeed(@as([32]u8, @splat(0x52)), "local");
    defer idb.deinit();
    const pq_features: u128 = 0b1 | hs.feature_pq_auth_mldsa65;
    const pre_a = try ida.signedPrekey(1, 10, 1000, 0b1111, pq_features);
    const pre_b = try idb.signedPrekey(2, 10, 1000, 0b1111, pq_features);

    var rng = DeterministicIo{ .s = 0xBEEF01 };
    var cfg_a = cfgFor(ida.realm, "mp");
    cfg_a.supported_features = pq_features;
    cfg_a.require_pq_auth = true;
    var cfg_b = cfgFor(idb.realm, "mp");
    cfg_b.supported_features = pq_features;
    cfg_b.require_pq_auth = true;

    var a = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .initiator,
        .identity = &ida,
        .local_prekey = pre_a,
        .cfg = cfg_a,
        .rng = rng.io(),
        .server_name = "a.onyx",
    });
    defer a.deinit();
    var b = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .responder,
        .identity = &idb,
        .local_prekey = pre_b,
        .cfg = cfg_b,
        .rng = rng.io(),
        .server_name = "b.onyx",
    });
    defer b.deinit();

    try pump(&a, &b, false);
    try testing.expect(a.established());
    try testing.expect(b.established());
    try testing.expect((a.session.?.established().?.accepted_features & hs.feature_pq_auth_mldsa65) != 0);

    // A classical-only responder must be refused when require_pq_auth = true.
    const classical_pre_b = try idb.signedPrekey(3, 10, 1000, 0b1111, 0b1);
    var strict_a = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .initiator,
        .identity = &ida,
        .local_prekey = pre_a,
        .cfg = cfg_a,
        .rng = rng.io(),
        .server_name = "a.onyx",
    });
    defer strict_a.deinit();
    var classical_b = try SecuredLink.init(.{
        .allocator = testing.allocator,
        .role = .responder,
        .identity = &idb,
        .local_prekey = classical_pre_b,
        .cfg = cfgFor(idb.realm, "mp"),
        .rng = rng.io(),
        .server_name = "b-legacy.onyx",
    });
    defer classical_b.deinit();
    try testing.expectError(error.PqAuthRequired, strict_a.feed(classical_b.outbound(), 20));
}

test "secured link: initiator beginCrdt allocation failure cleans up without UAF or leaks" {
    var ida = try node_identity.fromSeed(@as([32]u8, @splat(0x61)), "local");
    defer ida.deinit();
    var idb = try node_identity.fromSeed(@as([32]u8, @splat(0x62)), "local");
    defer idb.deinit();
    const pre_a = try ida.signedPrekey(1, 10, 1000, 0b1111, 0b1);
    const pre_b = try idb.signedPrekey(2, 10, 1000, 0b1111, 0b1);

    const Sweep = struct {
        fn run(
            allocator: std.mem.Allocator,
            id_a: *const node_identity.NodeIdentity,
            id_b: *const node_identity.NodeIdentity,
            p_a: hs.SignedPrekey,
            p_b: hs.SignedPrekey,
        ) !void {
            var rng = DeterministicIo{ .s = 0xCAFE01 };
            var a = try SecuredLink.init(.{
                .allocator = allocator,
                .role = .initiator,
                .identity = id_a,
                .local_prekey = p_a,
                .cfg = cfgFor(id_a.realm, "mp"),
                .rng = rng.io(),
                .server_name = "a.onyx",
            });
            defer a.deinit();

            var b = try SecuredLink.init(.{
                .allocator = testing.allocator,
                .role = .responder,
                .identity = id_b,
                .local_prekey = p_b,
                .cfg = cfgFor(id_b.realm, "mp"),
                .rng = rng.io(),
                .server_name = "b.onyx",
            });
            defer b.deinit();

            const preamble = try testing.allocator.dupe(u8, b.outbound());
            defer testing.allocator.free(preamble);
            b.clearOutbound();
            try a.feed(preamble, 20);

            const m1 = try testing.allocator.dupe(u8, a.outbound());
            defer testing.allocator.free(m1);
            a.clearOutbound();
            try b.feed(m1, 20);

            const m2 = try testing.allocator.dupe(u8, b.outbound());
            defer testing.allocator.free(m2);
            b.clearOutbound();
            try a.feed(m2, 20);

            try testing.expectEqual(Phase.established, a.phase);
            try testing.expect(a.inner != null);
            try testing.expect(a.outbound().len > 0);
        }
    };

    try testing.checkAllAllocationFailures(
        testing.allocator,
        Sweep.run,
        .{ &ida, &idb, pre_a, pre_b },
    );
}

test "secured link enforces PqTrustRootsRequired, trusted_pq_roots pinning, and blocks quantum-MITM" {
    const pq_sign = @import("../crypto/pq_sign.zig");

    var ida = try node_identity.fromSeed(@as([32]u8, @splat(0x71)), "pqpin");
    defer ida.deinit();
    var idb = try node_identity.fromSeed(@as([32]u8, @splat(0x72)), "pqpin");
    defer idb.deinit();
    var mitm_pq = try pq_sign.KeyPair.fromSeed(@as([32]u8, @splat(0xEE)));
    defer mitm_pq.deinit();

    const pq_features: u128 = 0b1 | hs.feature_pq_auth_mldsa65;
    const pre_a = try ida.signedPrekey(1, 10, 1000, 0b1111, pq_features);
    const pre_b = try idb.signedPrekey(2, 10, 1000, 0b1111, pq_features);
    const cls_pre_a = try ida.signedPrekey(3, 10, 1000, 0b1111, 0b1);
    const cls_pre_b = try idb.signedPrekey(4, 10, 1000, 0b1111, 0b1);

    const root_a = [_][32]u8{ida.hybridRootDigest()};
    const root_b = [_][32]u8{idb.hybridRootDigest()};
    const cls_key_a = [_][32]u8{ida.sign_kp.public_key};
    const cls_key_b = [_][32]u8{idb.sign_kp.public_key};
    const exp_a = [_][20]u8{ida.node_id};
    const exp_b = [_][20]u8{idb.node_id};

    var rng = DeterministicIo{ .s = 0xD00D01 };

    // 1. require_pq_auth = true with classical pins and no trusted_pq_roots fails closed
    //    with PqTrustRootsRequired across expected_remote, expected_remotes, and trusted_node_keys.
    var strict_no_roots = cfgFor(ida.realm, "mp");
    strict_no_roots.supported_features = pq_features;
    strict_no_roots.require_pq_auth = true;

    for ([_]Role{ .initiator, .responder }) |role| {
        try testing.expectError(error.PqTrustRootsRequired, SecuredLink.init(.{
            .allocator = testing.allocator,
            .role = role,
            .identity = &ida,
            .local_prekey = pre_a,
            .cfg = strict_no_roots,
            .rng = rng.io(),
            .server_name = "a.onyx",
            .expected_remote = idb.node_id,
        }));
        try testing.expectError(error.PqTrustRootsRequired, SecuredLink.init(.{
            .allocator = testing.allocator,
            .role = role,
            .identity = &ida,
            .local_prekey = pre_a,
            .cfg = strict_no_roots,
            .rng = rng.io(),
            .server_name = "a.onyx",
            .expected_remotes = &exp_b,
        }));
        try testing.expectError(error.PqTrustRootsRequired, SecuredLink.init(.{
            .allocator = testing.allocator,
            .role = role,
            .identity = &ida,
            .local_prekey = pre_a,
            .cfg = strict_no_roots,
            .rng = rng.io(),
            .server_name = "a.onyx",
            .trusted_node_keys = &cls_key_b,
        }));
    }

    // 2. trusted_pq_roots non-empty requires local PQ auth capability at init.
    var roots_without_pq_cfg = cfgFor(ida.realm, "mp");
    roots_without_pq_cfg.trusted_pq_roots = &root_b;
    for ([_]Role{ .initiator, .responder }) |role| {
        try testing.expectError(error.PqAuthRequired, SecuredLink.init(.{
            .allocator = testing.allocator,
            .role = role,
            .identity = &ida,
            .local_prekey = cls_pre_a,
            .cfg = roots_without_pq_cfg,
            .rng = rng.io(),
            .server_name = "a.onyx",
        }));
    }

    // 3. Matching classical + PQ trust roots establish cleanly.
    var cfg_a = cfgFor(ida.realm, "mp");
    cfg_a.supported_features = pq_features;
    cfg_a.require_pq_auth = true;
    cfg_a.trusted_pq_roots = &root_b;

    var cfg_b = cfgFor(idb.realm, "mp");
    cfg_b.supported_features = pq_features;
    cfg_b.require_pq_auth = true;
    cfg_b.trusted_pq_roots = &root_a;

    {
        var a = try SecuredLink.init(.{
            .allocator = testing.allocator,
            .role = .initiator,
            .identity = &ida,
            .local_prekey = pre_a,
            .cfg = cfg_a,
            .rng = rng.io(),
            .server_name = "a.onyx",
            .expected_remote = idb.node_id,
            .trusted_node_keys = &cls_key_b,
        });
        defer a.deinit();
        var b = try SecuredLink.init(.{
            .allocator = testing.allocator,
            .role = .responder,
            .identity = &idb,
            .local_prekey = pre_b,
            .cfg = cfg_b,
            .rng = rng.io(),
            .server_name = "b.onyx",
            .expected_remotes = &exp_a,
            .trusted_node_keys = &cls_key_a,
        });
        defer b.deinit();
        try pump(&a, &b, false);
        try testing.expect(a.established() and b.established());
        try testing.expect((a.session.?.established().?.accepted_features & hs.feature_pq_auth_mldsa65) != 0);
    }

    // 4. Initiator .await_prekey rejects quantum-MITM (same Ed25519 key, fresh ML-DSA-65 key)
    //    BEFORE generating ephemeral KEM or sending M1.
    {
        var a = try SecuredLink.init(.{
            .allocator = testing.allocator,
            .role = .initiator,
            .identity = &ida,
            .local_prekey = pre_a,
            .cfg = cfg_a,
            .rng = rng.io(),
            .server_name = "a.onyx",
            .expected_remote = idb.node_id,
            .trusted_node_keys = &cls_key_b,
        });
        defer a.deinit();

        var mitm_kem = xwing.KeyPair.generate(rng.io());
        defer mitm_kem.wipe();
        const mitm_pre_b = try hs.SignedPrekey.createHybrid(
            &idb.sign_kp,
            &mitm_pq,
            &mitm_kem,
            idb.realm,
            9,
            10,
            1000,
            1,
            0b1111,
            pq_features,
        );
        const wire = try hs.encodeSignedPrekey(testing.allocator, &mitm_pre_b);
        defer testing.allocator.free(wire);
        const framed = try testing.allocator.alloc(u8, 4 + wire.len);
        defer testing.allocator.free(framed);
        std.mem.writeInt(u32, framed[0..4], @intCast(wire.len), .little);
        @memcpy(framed[4..], wire);

        try testing.expectError(error.PrekeyRejected, a.feed(framed, 20));
        try testing.expect(a.ephemeral_kem == null);
        try testing.expectEqual(@as(usize, 0), a.outbound().len);
    }

    // 5. Initiator with trusted_pq_roots (even require_pq_auth = false) rejects classical-only responder.
    {
        var pin_only_a = cfg_a;
        pin_only_a.require_pq_auth = false;
        var a = try SecuredLink.init(.{
            .allocator = testing.allocator,
            .role = .initiator,
            .identity = &ida,
            .local_prekey = pre_a,
            .cfg = pin_only_a,
            .rng = rng.io(),
            .server_name = "a.onyx",
        });
        defer a.deinit();
        var cls_b = try SecuredLink.init(.{
            .allocator = testing.allocator,
            .role = .responder,
            .identity = &idb,
            .local_prekey = cls_pre_b,
            .cfg = cfgFor(idb.realm, "mp"),
            .rng = rng.io(),
            .server_name = "b-cls.onyx",
        });
        defer cls_b.deinit();
        try testing.expectError(error.PqAuthRequired, a.feed(cls_b.outbound(), 20));
        try testing.expect(a.ephemeral_kem == null);
        try testing.expectEqual(@as(usize, 0), a.outbound().len);
    }

    // 6. Responder rejects quantum-MITM initiator (same Ed25519 key, fresh ML-DSA-65 key)
    //    without emitting M2.
    {
        var b = try SecuredLink.init(.{
            .allocator = testing.allocator,
            .role = .responder,
            .identity = &idb,
            .local_prekey = pre_b,
            .cfg = cfg_b,
            .rng = rng.io(),
            .server_name = "b.onyx",
            .expected_remote = ida.node_id,
            .trusted_node_keys = &cls_key_a,
        });
        defer b.deinit();
        const preamble = try testing.allocator.dupe(u8, b.outbound());
        defer testing.allocator.free(preamble);
        b.clearOutbound();

        const resp_pre = try hs.decodeSignedPrekey(preamble[4..]);
        var mitm_kem = xwing.KeyPair.generate(rng.io());
        defer mitm_kem.wipe();
        const mitm_pre_a = try hs.SignedPrekey.createHybrid(
            &ida.sign_kp,
            &mitm_pq,
            &mitm_kem,
            ida.realm,
            10,
            10,
            1000,
            1,
            0b1111,
            pq_features,
        );
        var mitm_cfg = cfgFor(ida.realm, "mp");
        mitm_cfg.supported_features = pq_features;
        var mitm_initr = hs.Initiator.initWithPq(testing.allocator, &ida.sign_kp, &mitm_pq, mitm_pre_a, &mitm_kem.secret_key, resp_pre, mitm_cfg);
        defer mitm_initr.deinit();
        const m1 = try mitm_initr.start(rng.io());
        defer testing.allocator.free(m1);
        const framed_m1 = try testing.allocator.alloc(u8, 4 + m1.len);
        defer testing.allocator.free(framed_m1);
        std.mem.writeInt(u32, framed_m1[0..4], @intCast(m1.len), .little);
        @memcpy(framed_m1[4..], m1);

        try testing.expectError(error.IdentityMismatch, b.feed(framed_m1, 20));
        try testing.expectEqual(@as(usize, 0), b.outbound().len);
        try testing.expect(!b.established());
    }

    // 7. Responder with trusted_pq_roots (even require_pq_auth = false) rejects classical-only initiator.
    {
        var pin_only_b = cfg_b;
        pin_only_b.require_pq_auth = false;
        var b = try SecuredLink.init(.{
            .allocator = testing.allocator,
            .role = .responder,
            .identity = &idb,
            .local_prekey = pre_b,
            .cfg = pin_only_b,
            .rng = rng.io(),
            .server_name = "b.onyx",
        });
        defer b.deinit();
        const preamble = try testing.allocator.dupe(u8, b.outbound());
        defer testing.allocator.free(preamble);
        b.clearOutbound();

        var cls_a = try SecuredLink.init(.{
            .allocator = testing.allocator,
            .role = .initiator,
            .identity = &ida,
            .local_prekey = cls_pre_a,
            .cfg = cfgFor(ida.realm, "mp"),
            .rng = rng.io(),
            .server_name = "a-cls.onyx",
        });
        defer cls_a.deinit();
        try cls_a.feed(preamble, 20);
        try testing.expectError(error.PqAuthRequired, b.feed(cls_a.outbound(), 20));
        try testing.expectEqual(@as(usize, 0), b.outbound().len);
    }
}

test "resumeOuter enforces PQ policy, rejects classical-only carried links, and enforces meshpass_roots parity" {
    var rng = DeterministicIo{ .s = 0x7711 };
    const meshpass_mod = @import("../proto/meshpass.zig");
    const meshpass_roots = [_]meshpass_mod.TrustRoot{.{ .public_key = @as([32]u8, @splat(0x5a)) }};

    // 1. Classical-only carried Established must be rejected on resumeOuter when
    // require_pq_auth = true OR trusted_pq_roots is non-empty, leaving `est` intact
    // for caller cleanup (no leak, no double-wipe). Also verify meshpass_roots parity
    // on both init and resumeOuter.
    {
        var pair = try EstablishedPair.init();
        defer pair.deinit();
        const outer = try pair.b.exportOuterChecked();
        var secret: [hs.Established.serialized_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &secret);
        outer.established.serialize(&secret);
        var est = hs.Established.deserialize(&secret);
        defer est.deinit();
        try testing.expectEqual(@as(u32, 0), est.accepted_features & hs.feature_pq_auth_mldsa65);

        const pq_features = 0b1 | hs.feature_pq_auth_mldsa65;
        const pq_pre_b = try pair.idb.signedPrekey(3, 10, 1000, 0b1111, pq_features);
        const pq_roots = [_][32]u8{pair.ida.hybridRootDigest()};

        const rs = SecuredLink.ResumeState{
            .established = est,
            .send_counter = outer.send_counter,
            .recv_counter = outer.recv_counter,
            .feed_seq = outer.feed_seq,
            .inner = pair.b.snapshotInner().?,
            .remote_name = pair.b.snapshotInnerRemoteName(),
            .rec_inbuf = outer.rec_inbuf,
            .inner_inbuf = outer.inner_inbuf,
            .now_ms = 1000,
            .rng_seed = 1,
        };

        // 1a. init refuses require_pq_auth + meshpass_roots without trusted_pq_roots.
        var cfg_mp = cfgFor(pair.idb.realm, "mp");
        cfg_mp.supported_features = pq_features;
        cfg_mp.require_pq_auth = true;
        cfg_mp.meshpass_roots = &meshpass_roots;
        try testing.expectError(error.PqTrustRootsRequired, SecuredLink.init(.{
            .allocator = testing.allocator,
            .role = .responder,
            .identity = &pair.idb,
            .local_prekey = pq_pre_b,
            .cfg = cfg_mp,
            .rng = rng.io(),
            .server_name = "b.onyx",
        }));

        // 1b. resumeOuter refuses require_pq_auth + meshpass_roots without trusted_pq_roots.
        try testing.expectError(error.PqTrustRootsRequired, SecuredLink.resumeOuter(.{
            .allocator = testing.allocator,
            .role = pair.b.role,
            .identity = &pair.idb,
            .local_prekey = pq_pre_b,
            .cfg = cfg_mp,
            .rng = rng.io(),
            .server_name = pair.b.server_name,
        }, rs));

        // 1c. resumeOuter refuses classical-only carried link when require_pq_auth = true.
        var cfg_req = cfgFor(pair.idb.realm, "mp");
        cfg_req.supported_features = pq_features;
        cfg_req.require_pq_auth = true;
        try testing.expectError(error.PqAuthRequired, SecuredLink.resumeOuter(.{
            .allocator = testing.allocator,
            .role = pair.b.role,
            .identity = &pair.idb,
            .local_prekey = pq_pre_b,
            .cfg = cfg_req,
            .rng = rng.io(),
            .server_name = pair.b.server_name,
        }, rs));

        // 1d. resumeOuter refuses classical-only carried link when trusted_pq_roots != 0 (even require_pq_auth = false).
        var cfg_pin = cfgFor(pair.idb.realm, "mp");
        cfg_pin.supported_features = pq_features;
        cfg_pin.require_pq_auth = false;
        cfg_pin.trusted_pq_roots = &pq_roots;
        try testing.expectError(error.PqAuthRequired, SecuredLink.resumeOuter(.{
            .allocator = testing.allocator,
            .role = pair.b.role,
            .identity = &pair.idb,
            .local_prekey = pq_pre_b,
            .cfg = cfg_pin,
            .rng = rng.io(),
            .server_name = pair.b.server_name,
        }, rs));
    }

    // 2. Positive: PQ-negotiated Established resumes cleanly with require_pq_auth +
    // trusted_pq_roots + meshpass_roots populated.
    {
        var ida = try node_identity.fromSeed(@as([32]u8, @splat(0x41)), "local");
        defer ida.deinit();
        var idb = try node_identity.fromSeed(@as([32]u8, @splat(0x42)), "local");
        defer idb.deinit();
        const pq_features = 0b1 | hs.feature_pq_auth_mldsa65;
        const pre_a = try ida.signedPrekey(1, 10, 1000, 0b1111, pq_features);
        const pre_b = try idb.signedPrekey(2, 10, 1000, 0b1111, pq_features);
        const roots_a = [_][32]u8{idb.hybridRootDigest()};
        const roots_b = [_][32]u8{ida.hybridRootDigest()};

        var cfg_a = cfgFor(ida.realm, "mp");
        cfg_a.supported_features = pq_features;
        cfg_a.require_pq_auth = true;
        cfg_a.trusted_pq_roots = &roots_a;

        var cfg_b = cfgFor(idb.realm, "mp");
        cfg_b.supported_features = pq_features;
        cfg_b.require_pq_auth = true;
        cfg_b.trusted_pq_roots = &roots_b;

        var a = try SecuredLink.init(.{
            .allocator = testing.allocator,
            .role = .initiator,
            .identity = &ida,
            .local_prekey = pre_a,
            .cfg = cfg_a,
            .rng = rng.io(),
            .server_name = "a.onyx",
        });
        defer a.deinit();
        var b = try SecuredLink.init(.{
            .allocator = testing.allocator,
            .role = .responder,
            .identity = &idb,
            .local_prekey = pre_b,
            .cfg = cfg_b,
            .rng = rng.io(),
            .server_name = "b.onyx",
        });
        defer b.deinit();
        try pump(&a, &b, false);
        try testing.expect(a.established() and b.established());

        const outer = try b.exportOuterChecked();
        var secret: [hs.Established.serialized_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &secret);
        outer.established.serialize(&secret);
        const est = hs.Established.deserialize(&secret);
        try testing.expect((est.accepted_features & hs.feature_pq_auth_mldsa65) != 0);

        cfg_b.meshpass_roots = &meshpass_roots;
        var resumed = try SecuredLink.resumeOuter(.{
            .allocator = testing.allocator,
            .role = .responder,
            .identity = &idb,
            .local_prekey = pre_b,
            .cfg = cfg_b,
            .rng = rng.io(),
            .server_name = "b.onyx",
        }, .{
            .established = est,
            .send_counter = outer.send_counter,
            .recv_counter = outer.recv_counter,
            .feed_seq = outer.feed_seq,
            .inner = b.snapshotInner().?,
            .remote_name = b.snapshotInnerRemoteName(),
            .rec_inbuf = outer.rec_inbuf,
            .inner_inbuf = outer.inner_inbuf,
            .now_ms = 1000,
            .rng_seed = 7,
        });
        defer resumed.deinit();
        try testing.expect(resumed.established());
    }
}
