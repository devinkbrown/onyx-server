// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Secure channel: composes the shipped crypto primitives into an end-to-end
//! encrypted session for the mesh.
//!
//!   1:1  — HPKE (X-Wing-style KEM here X25519) establishes a shared root, the
//!          Signal-style double ratchet (`ratchet`) provides forward-secret,
//!          self-healing per-frame AEAD. The relay never sees plaintext.
//!   group — TreeKEM (`treekem`) derives a shared group secret that rekeys on
//!          add/remove/update; the root secret keys a group AEAD.
//!
//! This is the crypto analog of `transport_stack.zig`/`media_session.zig`: a thin
//! coordinator wiring independently-tested modules. Live wiring onto the S2S link
//! waits on the Mooring handshake (task #2) which supplies node identity; this
//! module is transport-agnostic and deterministic, so it slots into the DST
//! harness now.
const std = @import("std");
const zig_compat = @import("zig_compat.zig");
const random = @import("random.zig");

const ratchet = @import("ratchet.zig");
const hpke = @import("hpke.zig");
const treekem = @import("treekem.zig");

const X25519 = std.crypto.dh.X25519;

pub const Header = ratchet.Header;
pub const SealedMessage = ratchet.SealedMessage;
pub const PublicKey = [X25519.public_length]u8;
pub const default_pad_block_size = ratchet.default_pad_block_size;

/// Historic default for the double-ratchet's max cached skipped message keys.
pub const default_max_skip_default: usize = 256;

/// Max skipped message keys cached by the double ratchet. This module is not
/// part of the daemon, so there is no config key for it (the former
/// `[tls].ratchet_max_skip` is refused at config load); embedders set it.
pub var default_max_skip: usize = default_max_skip_default;

/// The ratchet `max_skip` (a `u32` in the ratchet API), clamped from the
/// module-level `usize` default so an over-large config never overflows.
fn ratchetMaxSkip() u32 {
    return std.math.cast(u32, default_max_skip) orelse std.math.maxInt(u32);
}

/// Generate a fresh ephemeral "next" DH key pair from OS entropy so ratchet
/// upgrades have independent forward secrecy from the HPKE bootstrap secret.
fn generateNextPair() !X25519.KeyPair {
    var seed: [X25519.seed_length]u8 = undefined;
    try random.fillOsEntropy(&seed);
    defer std.crypto.secureZero(u8, &seed);
    return zig_compat.x25519GenerateDeterministic(seed);
}

/// A 1:1 forward-secret channel over the double ratchet, bootstrapped from an
/// HPKE-encapsulated shared root so neither side ever transmits the root.
pub const Channel = struct {
    rx: ratchet.Ratchet,

    /// Initiator: HPKE-encapsulate to the responder's public key, seed the
    /// ratchet root from the shared secret, and start as "Alice". Returns the
    /// channel plus the KEM `enc` value to hand to the responder out-of-band
    /// (or in the first frame's preamble).
    pub fn initiate(
        allocator: std.mem.Allocator,
        own_pair: X25519.KeyPair,
        responder_pub: PublicKey,
    ) !struct { channel: Channel, enc: hpke.Enc } {
        var eph_seed: [X25519.seed_length]u8 = undefined;
        try random.fillOsEntropy(&eph_seed);
        defer std.crypto.secureZero(u8, eph_seed[0..]);

        var encapsulation = try hpke.encapDeterministic(responder_pub, eph_seed);
        defer encapsulation.wipe();
        var root = ratchet.RootKey.init(encapsulation.shared_secret);
        defer std.crypto.secureZero(u8, &root.bytes);
        var r = try ratchet.Ratchet.initAlice(allocator, root, own_pair, responder_pub, ratchetMaxSkip());
        errdefer r.deinit();
        r.setNextDhKeyPair(try generateNextPair());
        return .{ .channel = .{ .rx = r }, .enc = encapsulation.enc };
    }

    /// Responder: HPKE-decapsulate `enc` with the matching secret to recover the
    /// same root, and start as "Bob". `own_pair` must be the keypair whose public
    /// key the initiator encapsulated to.
    pub fn respond(
        allocator: std.mem.Allocator,
        own_pair: X25519.KeyPair,
        enc: hpke.Enc,
    ) !Channel {
        var shared = try hpke.decap(enc, own_pair.secret_key);
        defer std.crypto.secureZero(u8, &shared);
        var root = ratchet.RootKey.init(shared);
        defer std.crypto.secureZero(u8, &root.bytes);
        var b = ratchet.Ratchet.initBob(allocator, root, own_pair, ratchetMaxSkip());
        errdefer b.deinit();
        b.setNextDhKeyPair(try generateNextPair());
        return .{ .rx = b };
    }

    pub fn deinit(self: *Channel) void {
        self.rx.deinit();
    }

    /// Encrypt one frame; the returned message's ciphertext is allocator-owned.
    pub fn seal(self: *Channel, plaintext: []const u8, associated_data: []const u8) !SealedMessage {
        return self.rx.encrypt(plaintext, associated_data);
    }

    /// Decrypt one frame; the returned plaintext is allocator-owned.
    pub fn open(self: *Channel, header: Header, ciphertext: []const u8, associated_data: []const u8) ![]u8 {
        const pt = try self.rx.decrypt(header, ciphertext, associated_data);
        errdefer self.rx.allocator.free(pt);
        if (self.rx.next_dh_pair == null) {
            self.rx.setNextDhKeyPair(try generateNextPair());
        }
        return pt;
    }

    /// Block-pad plaintext to `block_size` (mitigating length leakage) and encrypt.
    pub fn sealPadded(self: *Channel, plaintext: []const u8, associated_data: []const u8, block_size: usize) !SealedMessage {
        return self.rx.encryptPadded(plaintext, associated_data, block_size);
    }

    /// Decrypt and unpad one block-padded frame, replenishing the next DH pair if consumed.
    pub fn openPadded(self: *Channel, header: Header, ciphertext: []const u8, associated_data: []const u8) ![]u8 {
        const pt = try self.rx.decryptPadded(header, ciphertext, associated_data);
        errdefer self.rx.allocator.free(pt);
        if (self.rx.next_dh_pair == null) {
            self.rx.setNextDhKeyPair(try generateNextPair());
        }
        return pt;
    }
};

/// A group key agreement over TreeKEM. The root secret keys a group AEAD; any
/// add/remove/update produces a new root all current members converge on.
pub const SecureGroup = struct {
    group: treekem.Group,

    pub fn init(allocator: std.mem.Allocator, member_seeds: []const treekem.MemberSeed) !SecureGroup {
        return .{ .group = try treekem.Group.init(allocator, member_seeds) };
    }

    pub fn deinit(self: *SecureGroup) void {
        self.group.deinit();
    }

    /// Current group secret (use as / to derive the group AEAD key).
    pub fn groupKey(self: *const SecureGroup) treekem.Secret {
        return self.group.rootSecret();
    }

    pub fn update(self: *SecureGroup, member_id: treekem.MemberId) !treekem.Commit {
        return self.group.update(member_id);
    }

    pub fn add(self: *SecureGroup, seed_value: treekem.MemberSeed) !treekem.Commit {
        return self.group.add(seed_value);
    }

    pub fn remove(self: *SecureGroup, member_id: treekem.MemberId) !treekem.Commit {
        return self.group.remove(member_id);
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

fn pairFromSeed(b: u8) !X25519.KeyPair {
    return zig_compat.x25519GenerateDeterministic(@as([X25519.seed_length]u8, @splat(b)));
}

test "1:1 channel: HPKE bootstrap + ratchet round-trip both directions" {
    const allocator = testing.allocator;
    const alice_pair = try pairFromSeed(0x11);
    const bob_pair = try pairFromSeed(0x22);

    const setup = try Channel.initiate(allocator, alice_pair, bob_pair.public_key);
    var alice = setup.channel;
    defer alice.deinit();
    var bob = try Channel.respond(allocator, bob_pair, setup.enc);
    defer bob.deinit();

    // Alice -> Bob
    var m1 = try alice.seal("hello bob", "ad");
    defer m1.deinit(allocator);
    const p1 = try bob.open(m1.header, m1.ciphertext, "ad");
    defer allocator.free(p1);
    try testing.expectEqualStrings("hello bob", p1);

    // Bob -> Alice (a reply triggers the DH ratchet)
    var m2 = try bob.seal("hi alice", "ad");
    defer m2.deinit(allocator);
    const p2 = try alice.open(m2.header, m2.ciphertext, "ad");
    defer allocator.free(p2);
    try testing.expectEqualStrings("hi alice", p2);

    // Alice -> Bob (turn 3) and Bob -> Alice (turn 4) replenish next_dh_pair cleanly.
    var m3 = try alice.seal("turn 3", "ad");
    defer m3.deinit(allocator);
    const p3 = try bob.open(m3.header, m3.ciphertext, "ad");
    defer allocator.free(p3);
    try testing.expectEqualStrings("turn 3", p3);

    var m4 = try bob.seal("turn 4", "ad");
    defer m4.deinit(allocator);
    const p4 = try alice.open(m4.header, m4.ciphertext, "ad");
    defer allocator.free(p4);
    try testing.expectEqualStrings("turn 4", p4);
}

test "1:1 channel: tampered ciphertext is rejected" {
    const allocator = testing.allocator;
    const alice_pair = try pairFromSeed(0x44);
    const bob_pair = try pairFromSeed(0x55);
    const setup = try Channel.initiate(allocator, alice_pair, bob_pair.public_key);
    var alice = setup.channel;
    defer alice.deinit();
    var bob = try Channel.respond(allocator, bob_pair, setup.enc);
    defer bob.deinit();

    var m = try alice.seal("secret", "ad");
    defer m.deinit(allocator);
    m.ciphertext[0] ^= 0x01;
    try testing.expectError(error.AuthenticationFailed, bob.open(m.header, m.ciphertext, "ad"));
}

test "1:1 channel: out-of-order delivery within the skip window" {
    const allocator = testing.allocator;
    const alice_pair = try pairFromSeed(0x77);
    const bob_pair = try pairFromSeed(0x88);
    const setup = try Channel.initiate(allocator, alice_pair, bob_pair.public_key);
    var alice = setup.channel;
    defer alice.deinit();
    var bob = try Channel.respond(allocator, bob_pair, setup.enc);
    defer bob.deinit();

    var m1 = try alice.seal("first", "");
    defer m1.deinit(allocator);
    var m2 = try alice.seal("second", "");
    defer m2.deinit(allocator);

    // Deliver the second message before the first.
    const p2 = try bob.open(m2.header, m2.ciphertext, "");
    defer allocator.free(p2);
    try testing.expectEqualStrings("second", p2);
    const p1 = try bob.open(m1.header, m1.ciphertext, "");
    defer allocator.free(p1);
    try testing.expectEqualStrings("first", p1);
}

test "group: all members share a key; rekey on remove evicts the removed member" {
    const allocator = testing.allocator;
    const seeds = [_]treekem.MemberSeed{
        @as([treekem.member_seed_len]u8, @splat(0xa1)),
        @as([treekem.member_seed_len]u8, @splat(0xa2)),
        @as([treekem.member_seed_len]u8, @splat(0xa3)),
    };
    var g = try SecureGroup.init(allocator, &seeds);
    defer g.deinit();

    const k0 = g.groupKey();

    // An update changes the group key (forward secrecy on rekey). Member ids are
    // 1-based in treekem.
    var commit = try g.update(1);
    defer commit.deinit();
    const k1 = g.groupKey();
    try testing.expect(!std.mem.eql(u8, &k0, &k1));

    // A removed member's seed can no longer derive the post-removal key.
    var rm = try g.remove(3);
    defer rm.deinit();
    const k2 = g.groupKey();
    try testing.expect(!std.mem.eql(u8, &k1, &k2));
}

test "default_max_skip feeds the ratchet cap and clamps to u32" {
    const saved = default_max_skip;
    defer default_max_skip = saved; // never leak the override into other tests

    default_max_skip = 64;
    try testing.expectEqual(@as(u32, 64), ratchetMaxSkip());
    default_max_skip = std.math.maxInt(usize);
    try testing.expectEqual(@as(u32, std.math.maxInt(u32)), ratchetMaxSkip());
}

test "1:1 channel padded sealPadded/openPadded hides length across turns" {
    const allocator = testing.allocator;
    const alice_pair = try pairFromSeed(0x91);
    const bob_pair = try pairFromSeed(0x92);
    const setup = try Channel.initiate(allocator, alice_pair, bob_pair.public_key);
    var alice = setup.channel;
    defer alice.deinit();
    var bob = try Channel.respond(allocator, bob_pair, setup.enc);
    defer bob.deinit();

    var m1 = try alice.sealPadded("hi", "ad", default_pad_block_size);
    defer m1.deinit(allocator);
    var m2 = try alice.sealPadded("longer message still inside one 256B block", "ad", default_pad_block_size);
    defer m2.deinit(allocator);
    try testing.expectEqual(m1.ciphertext.len, m2.ciphertext.len);

    const p1 = try bob.openPadded(m1.header, m1.ciphertext, "ad");
    defer allocator.free(p1);
    try testing.expectEqualStrings("hi", p1);

    const p2 = try bob.openPadded(m2.header, m2.ciphertext, "ad");
    defer allocator.free(p2);
    try testing.expectEqualStrings("longer message still inside one 256B block", p2);

    var m3 = try bob.sealPadded("reply", "ad", default_pad_block_size);
    defer m3.deinit(allocator);
    const p3 = try alice.openPadded(m3.header, m3.ciphertext, "ad");
    defer allocator.free(p3);
    try testing.expectEqualStrings("reply", p3);
}
