// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A small, self-contained TreeKEM-style ratchet tree.
//!
//! This module intentionally imports only Zig's standard library. It models an
//! MLS-like left-balanced binary tree whose leaves are X25519 member keys and
//! whose parent/path secrets are derived with HKDF-SHA256. Operations produce a
//! commit carrying one X25519/HKDF envelope per current member, allowing all
//! retained members to converge on the same root secret while omitted members
//! cannot decrypt the new epoch.
const std = @import("std");
const random = @import("random.zig");
const sign = @import("sign.zig");
const zig_compat = @import("zig_compat.zig");

const X25519 = std.crypto.dh.X25519;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const ChaCha = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const testing = std.testing;

pub const member_seed_len = X25519.seed_length;
pub const public_key_len = X25519.public_length;
pub const secret_key_len = X25519.secret_length;
pub const secret_len = 32;

pub const MemberId = u64;
pub const MemberSeed = [member_seed_len]u8;
pub const PublicKey = [public_key_len]u8;
pub const SecretKey = [secret_key_len]u8;
pub const Secret = [secret_len]u8;

const suite_label = "onyx-treekem-v1";

/// Historic default for the maximum TreeKEM group size.
pub const default_max_members: usize = 1024;

/// Maximum TreeKEM group members. This module is not part of the daemon, so
/// there is no config key for it (the former `[tls].treekem_max_members` is
/// refused at config load); embedders set it.
pub var max_members: usize = default_max_members;

pub const Error = error{
    EmptyGroup,
    TooManyMembers,
    UnknownMember,
    Evicted,
    MissingEnvelope,
    InvalidEnvelope,
    KeyChangedWithoutSecret,
    InvalidPublicKey,
    InvalidCommit,
    InvalidSignature,
    StaleEpoch,
    TreeHashMismatch,
};

pub const Operation = enum(u8) {
    init = 0,
    update = 1,
    add = 2,
    remove = 3,
};

pub const KeyPair = struct {
    public_key: PublicKey,
    secret_key: SecretKey,

    pub fn fromSeed(seed_value: MemberSeed) Error!KeyPair {
        return keyPairFromMaterial("member-seed", &seed_value);
    }

    pub fn wipe(self: *KeyPair) void {
        secureZero(&self.secret_key);
    }
};

pub const MemberPublic = struct {
    id: MemberId,
    public_key: PublicKey,
    signing_key: sign.PublicKey,
};

const Member = struct {
    id: MemberId,
    key_pair: KeyPair,
    sign_pair: sign.KeyPair,
};

pub const Envelope = struct {
    member_id: MemberId,
    ephemeral_public: PublicKey,
    ciphertext: Secret,
    tag: [ChaCha.tag_length]u8,
};

pub const Commit = struct {
    allocator: std.mem.Allocator,
    epoch: u64,
    operation: Operation,
    sender_id: MemberId,
    roster: []MemberPublic,
    envelopes: []Envelope,
    prev_tree_hash: Secret,
    tree_hash: Secret,
    confirmation_tag: [32]u8,
    signature: sign.Signature,

    pub fn deinit(self: Commit) void {
        self.allocator.free(self.roster);
        self.allocator.free(self.envelopes);
    }
};

pub const MemberView = struct {
    allocator: std.mem.Allocator,
    member_id: MemberId,
    key_pair: KeyPair,
    sign_pair: sign.KeyPair,
    epoch: u64,
    tree_hash: Secret,
    root_secret: Secret,
    roster: []MemberPublic,

    pub fn initFromSeed(
        allocator: std.mem.Allocator,
        member_id: MemberId,
        seed_value: MemberSeed,
        commit: *const Commit,
    ) (std.mem.Allocator.Error || Error)!MemberView {
        try validateRosterAndEnvelopes(commit);
        if (!equalSecret(rosterHash(commit.roster, commit.epoch, commit.operation, commit.prev_tree_hash), commit.tree_hash)) {
            return error.TreeHashMismatch;
        }
        const sender_pub = findPublic(commit.roster, commit.sender_id) orelse return error.InvalidCommit;
        if (!verifyCommitSignature(commit, sender_pub.signing_key)) return error.InvalidSignature;

        var key_pair = try KeyPair.fromSeed(seed_value);
        errdefer key_pair.wipe();
        var sign_pair = try signingKeyPairFromSeed(seed_value);
        errdefer sign_pair.deinit();

        var root_secret = try decryptCommitRoot(member_id, key_pair.secret_key, commit);
        errdefer secureZero(&root_secret);
        if (!verifyConfirmationTag(root_secret, commit)) return error.InvalidCommit;

        const roster = try copyRosterSlice(allocator, commit.roster);
        errdefer allocator.free(roster);

        const roster_public = findPublic(roster, member_id) orelse return error.Evicted;
        if (!equalPublic(roster_public.public_key, key_pair.public_key) or
            !std.crypto.timing_safe.eql(sign.PublicKey, roster_public.signing_key, sign_pair.public_key))
        {
            return error.KeyChangedWithoutSecret;
        }

        return .{
            .allocator = allocator,
            .member_id = member_id,
            .key_pair = key_pair,
            .sign_pair = sign_pair,
            .epoch = commit.epoch,
            .tree_hash = commit.tree_hash,
            .root_secret = root_secret,
            .roster = roster,
        };
    }

    pub fn deinit(self: *MemberView) void {
        self.key_pair.wipe();
        self.sign_pair.deinit();
        secureZero(&self.root_secret);
        self.allocator.free(self.roster);
        self.* = undefined;
    }

    pub fn apply(self: *MemberView, commit: *const Commit) (std.mem.Allocator.Error || Error)!Secret {
        return self.applyInternal(commit, null);
    }

    pub fn applyOwnUpdate(self: *MemberView, commit: *const Commit, new_key_pair: KeyPair) (std.mem.Allocator.Error || Error)!Secret {
        return self.applyInternal(commit, new_key_pair);
    }

    fn applyInternal(
        self: *MemberView,
        commit: *const Commit,
        own_next_key: ?KeyPair,
    ) (std.mem.Allocator.Error || Error)!Secret {
        if (commit.epoch != self.epoch + 1) return error.StaleEpoch;
        const roster_self = findPublic(commit.roster, self.member_id) orelse return error.Evicted;
        if (!equalSecret(commit.prev_tree_hash, self.tree_hash)) return error.TreeHashMismatch;
        try validateRosterAndEnvelopes(commit);
        if (!equalSecret(rosterHash(commit.roster, commit.epoch, commit.operation, commit.prev_tree_hash), commit.tree_hash)) {
            return error.TreeHashMismatch;
        }
        const sender_pub = findPublic(self.roster, commit.sender_id) orelse return error.InvalidCommit;
        if (!verifyCommitSignature(commit, sender_pub.signing_key)) return error.InvalidSignature;
        try validateRosterTransitions(self.roster, commit);

        const active_key: KeyPair = if (own_next_key) |next_kp| blk: {
            if (commit.sender_id != self.member_id) return error.KeyChangedWithoutSecret;
            if (commit.operation != .update and commit.operation != .remove) return error.KeyChangedWithoutSecret;
            if (!equalPublic(roster_self.public_key, next_kp.public_key)) return error.KeyChangedWithoutSecret;
            break :blk next_kp;
        } else blk: {
            if (!equalPublic(roster_self.public_key, self.key_pair.public_key)) return error.KeyChangedWithoutSecret;
            break :blk self.key_pair;
        };

        var new_root = try decryptCommitRoot(self.member_id, active_key.secret_key, commit);
        errdefer secureZero(&new_root);
        if (!verifyConfirmationTag(new_root, commit)) return error.InvalidCommit;

        const new_roster = try copyRosterSlice(self.allocator, commit.roster);
        errdefer self.allocator.free(new_roster);

        if (own_next_key) |next_kp| {
            self.key_pair.wipe();
            self.key_pair = next_kp;
        }
        secureZero(&self.root_secret);
        self.allocator.free(self.roster);
        self.root_secret = new_root;
        self.roster = new_roster;
        self.epoch = commit.epoch;
        self.tree_hash = commit.tree_hash;
        return new_root;
    }
};

pub const Group = struct {
    allocator: std.mem.Allocator,
    members: std.ArrayList(Member) = .empty,
    next_id: MemberId = 1,
    epoch: u64 = 0,
    tree_hash: Secret = @splat(0),
    root_secret: Secret = @splat(0),

    pub fn init(allocator: std.mem.Allocator, seeds: []const MemberSeed) (std.mem.Allocator.Error || Error)!Group {
        if (seeds.len == 0) return error.EmptyGroup;
        if (seeds.len > max_members) return error.TooManyMembers;

        var group = Group{ .allocator = allocator };
        errdefer group.deinit();

        for (seeds) |seed_value| {
            var kp = try KeyPair.fromSeed(seed_value);
            errdefer kp.wipe();
            var sp = try signingKeyPairFromSeed(seed_value);
            errdefer sp.deinit();
            try group.members.append(allocator, .{
                .id = group.next_id,
                .key_pair = kp,
                .sign_pair = sp,
            });
            group.next_id += 1;
        }
        const initial_roster = try group.copyRoster();
        defer allocator.free(initial_roster);
        group.tree_hash = rosterHash(initial_roster, 0, .init, @splat(0));
        group.root_secret = try deriveRoot(group.members.items);
        return group;
    }

    pub fn deinit(self: *Group) void {
        for (self.members.items) |*member| {
            member.key_pair.wipe();
            member.sign_pair.deinit();
        }
        secureZero(&self.root_secret);
        secureZero(&self.tree_hash);
        self.members.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn rootSecret(self: *const Group) Secret {
        return self.root_secret;
    }

    pub fn memberKeyPair(self: *const Group, member_id: MemberId) Error!KeyPair {
        const member = self.findMember(member_id) orelse return error.UnknownMember;
        return member.key_pair;
    }

    pub fn viewFor(self: *const Group, member_id: MemberId) (std.mem.Allocator.Error || Error)!MemberView {
        const member = self.findMember(member_id) orelse return error.UnknownMember;
        const roster = try self.copyRoster();
        errdefer self.allocator.free(roster);

        var sp = member.sign_pair.clone() catch return error.InvalidPublicKey;
        errdefer sp.deinit();

        return .{
            .allocator = self.allocator,
            .member_id = member_id,
            .key_pair = member.key_pair,
            .sign_pair = sp,
            .epoch = self.epoch,
            .tree_hash = self.tree_hash,
            .root_secret = self.root_secret,
            .roster = roster,
        };
    }

    pub fn update(self: *Group, member_id: MemberId) (std.mem.Allocator.Error || Error)!Commit {
        const idx = self.findMemberIndex(member_id) orelse return error.UnknownMember;
        var fresh_seed: MemberSeed = undefined;
        random.fillOsEntropy(&fresh_seed) catch return error.InvalidPublicKey;
        defer secureZero(&fresh_seed);
        var next_kp = try KeyPair.fromSeed(fresh_seed);
        var next_kp_owned = true;
        errdefer if (next_kp_owned) next_kp.wipe();

        var prev_kp = self.members.items[idx].key_pair;
        const prev_epoch = self.epoch;
        const prev_root = self.root_secret;
        const prev_tree_hash = self.tree_hash;
        self.epoch += 1;
        self.members.items[idx].key_pair = next_kp;
        next_kp_owned = false;
        errdefer {
            self.members.items[idx].key_pair.wipe();
            self.members.items[idx].key_pair = prev_kp;
            self.epoch = prev_epoch;
            self.root_secret = prev_root;
            self.tree_hash = prev_tree_hash;
        }
        self.root_secret = try deriveRoot(self.members.items);
        const commit = try self.makeCommit(.update, member_id, &self.members.items[idx].sign_pair, prev_tree_hash);
        self.tree_hash = commit.tree_hash;
        prev_kp.wipe();
        return commit;
    }

    pub fn add(self: *Group, seed_value: MemberSeed) (std.mem.Allocator.Error || Error)!Commit {
        if (self.members.items.len >= max_members) return error.TooManyMembers;

        const member_id = self.next_id;
        const committer_id = self.members.items[0].id;
        var kp = try KeyPair.fromSeed(seed_value);
        var kp_owned = true;
        errdefer if (kp_owned) kp.wipe();
        var sp = try signingKeyPairFromSeed(seed_value);
        var sp_owned = true;
        errdefer if (sp_owned) sp.deinit();

        const prev_epoch = self.epoch;
        const prev_next_id = self.next_id;
        const prev_root = self.root_secret;
        const prev_tree_hash = self.tree_hash;
        try self.members.append(self.allocator, .{
            .id = member_id,
            .key_pair = kp,
            .sign_pair = sp,
        });
        kp_owned = false;
        sp_owned = false;
        self.epoch += 1;
        self.next_id += 1;
        errdefer {
            var pushed = self.members.pop().?;
            pushed.key_pair.wipe();
            pushed.sign_pair.deinit();
            self.epoch = prev_epoch;
            self.next_id = prev_next_id;
            self.root_secret = prev_root;
            self.tree_hash = prev_tree_hash;
        }
        self.root_secret = try deriveRoot(self.members.items);
        const commit = try self.makeCommit(.add, committer_id, &self.members.items[0].sign_pair, prev_tree_hash);
        self.tree_hash = commit.tree_hash;
        return commit;
    }

    pub fn remove(self: *Group, member_id: MemberId) (std.mem.Allocator.Error || Error)!Commit {
        const idx = self.findMemberIndex(member_id) orelse return error.UnknownMember;
        if (self.members.items.len <= 1) return error.EmptyGroup;
        // Pick an existing non-removed member as committer so sender_id stays in self.roster on both sides.
        if (idx == 0) return error.UnknownMember;

        var fresh_seed: MemberSeed = undefined;
        random.fillOsEntropy(&fresh_seed) catch return error.InvalidPublicKey;
        defer secureZero(&fresh_seed);
        var next_kp = try KeyPair.fromSeed(fresh_seed);
        var next_kp_owned = true;
        errdefer if (next_kp_owned) next_kp.wipe();

        const prev_epoch = self.epoch;
        const prev_root = self.root_secret;
        const prev_tree_hash = self.tree_hash;
        var prev_sender_kp = self.members.items[0].key_pair;
        var removed = self.members.orderedRemove(idx);
        self.epoch += 1;
        self.members.items[0].key_pair = next_kp;
        next_kp_owned = false;
        errdefer {
            self.members.items[0].key_pair.wipe();
            self.members.items[0].key_pair = prev_sender_kp;
            self.members.insertAssumeCapacity(idx, removed);
            self.epoch = prev_epoch;
            self.root_secret = prev_root;
            self.tree_hash = prev_tree_hash;
        }
        const sender_id = self.members.items[0].id;
        self.root_secret = try deriveRoot(self.members.items);
        const commit = try self.makeCommit(.remove, sender_id, &self.members.items[0].sign_pair, prev_tree_hash);
        self.tree_hash = commit.tree_hash;
        prev_sender_kp.wipe();
        removed.key_pair.wipe();
        removed.sign_pair.deinit();
        return commit;
    }

    fn makeCommit(
        self: *const Group,
        operation: Operation,
        sender_id: MemberId,
        signer: *const sign.KeyPair,
        prev_tree_hash: Secret,
    ) (std.mem.Allocator.Error || Error)!Commit {
        const roster = try self.copyRoster();
        errdefer self.allocator.free(roster);
        const tree_hash = rosterHash(roster, self.epoch, operation, prev_tree_hash);

        var envelopes: std.ArrayList(Envelope) = .empty;
        errdefer envelopes.deinit(self.allocator);

        for (self.members.items) |member| {
            try envelopes.append(self.allocator, try sealRootFor(
                self.root_secret,
                self.epoch,
                operation,
                sender_id,
                tree_hash,
                member.id,
                member.key_pair.public_key,
            ));
        }

        const owned_envelopes = try envelopes.toOwnedSlice(self.allocator);
        errdefer self.allocator.free(owned_envelopes);

        const confirmation_tag = computeConfirmationTag(
            self.root_secret,
            self.epoch,
            operation,
            sender_id,
            prev_tree_hash,
            tree_hash,
        );
        var commit = Commit{
            .allocator = self.allocator,
            .epoch = self.epoch,
            .operation = operation,
            .sender_id = sender_id,
            .roster = roster,
            .envelopes = owned_envelopes,
            .prev_tree_hash = prev_tree_hash,
            .tree_hash = tree_hash,
            .confirmation_tag = confirmation_tag,
            .signature = @splat(0),
        };
        const digest = commitDigest(&commit);
        commit.signature = signer.signCtx("onyx-treekem-commit-v1", &digest) catch return error.InvalidCommit;
        return commit;
    }

    fn copyRoster(self: *const Group) std.mem.Allocator.Error![]MemberPublic {
        var out: std.ArrayList(MemberPublic) = .empty;
        errdefer out.deinit(self.allocator);
        for (self.members.items) |member| {
            try out.append(self.allocator, .{
                .id = member.id,
                .public_key = member.key_pair.public_key,
                .signing_key = member.sign_pair.public_key,
            });
        }
        return out.toOwnedSlice(self.allocator);
    }

    fn findMember(self: *const Group, member_id: MemberId) ?Member {
        const idx = self.findMemberIndex(member_id) orelse return null;
        return self.members.items[idx];
    }

    fn findMemberIndex(self: *const Group, member_id: MemberId) ?usize {
        for (self.members.items, 0..) |member, i| {
            if (member.id == member_id) return i;
        }
        return null;
    }
};

fn deriveRoot(members: []const Member) Error!Secret {
    if (members.len == 0) return error.EmptyGroup;
    return deriveRange(members, 0, members.len);
}

fn deriveRange(members: []const Member, start: usize, count: usize) Error!Secret {
    if (count == 1) return leafSecret(&members[start]);

    const left_count = leftBalancedSplit(count);
    var left = try deriveRange(members, start, left_count);
    defer secureZero(&left);
    var right = try deriveRange(members, start + left_count, count - left_count);
    defer secureZero(&right);
    return parentSecret(left, right, start, count);
}

fn leafSecret(member: *const Member) Error!Secret {
    var ikm: [8 + public_key_len + secret_key_len]u8 = undefined;
    defer secureZero(&ikm);
    std.mem.writeInt(u64, ikm[0..8], member.id, .big);
    @memcpy(ikm[8..][0..public_key_len], &member.key_pair.public_key);
    @memcpy(ikm[8 + public_key_len ..], &member.key_pair.secret_key);
    return labeledSecret("leaf", &ikm);
}

fn parentSecret(left: Secret, right: Secret, start: usize, count: usize) Secret {
    var ikm: [secret_len * 2 + 16]u8 = undefined;
    defer secureZero(&ikm);
    @memcpy(ikm[0..secret_len], &left);
    @memcpy(ikm[secret_len..][0..secret_len], &right);
    std.mem.writeInt(u64, ikm[secret_len * 2 ..][0..8], @intCast(start), .big);
    std.mem.writeInt(u64, ikm[secret_len * 2 + 8 ..], @intCast(count), .big);
    return labeledSecret("parent", &ikm);
}

fn leftBalancedSplit(count: usize) usize {
    std.debug.assert(count > 1);
    var p: usize = 1;
    while (p < count) p <<= 1;
    p >>= 1;
    if (p == count) p >>= 1;
    return p;
}

const EnvelopeAeadKeys = struct {
    key: [ChaCha.key_length]u8,
    nonce: [ChaCha.nonce_length]u8,
};

fn envelopeAeadKeys(
    dh: [X25519.shared_length]u8,
    aad: []const u8,
) EnvelopeAeadKeys {
    var prk = HkdfSha256.extract("onyx-treekem-env-salt", &dh);
    defer secureZero(&prk);
    var material: [ChaCha.key_length + ChaCha.nonce_length]u8 = undefined;
    defer secureZero(&material);
    var ctx = std.crypto.hash.sha2.Sha256.init(.{});
    ctx.update("onyx-treekem-aead");
    ctx.update(aad);
    var info_hash: [32]u8 = undefined;
    ctx.final(&info_hash);
    HkdfSha256.expand(&material, &info_hash, prk);
    return .{
        .key = material[0..ChaCha.key_length].*,
        .nonce = material[ChaCha.key_length..][0..ChaCha.nonce_length].*,
    };
}

fn envelopeAad(
    epoch: u64,
    operation: Operation,
    sender_id: MemberId,
    target_id: MemberId,
    tree_hash: Secret,
    ephemeral_public: PublicKey,
) [8 + 1 + 8 + 8 + secret_len + public_key_len]u8 {
    var aad: [8 + 1 + 8 + 8 + secret_len + public_key_len]u8 = undefined;
    std.mem.writeInt(u64, aad[0..8], epoch, .big);
    aad[8] = @backingInt(operation);
    std.mem.writeInt(u64, aad[9..17], sender_id, .big);
    std.mem.writeInt(u64, aad[17..25], target_id, .big);
    @memcpy(aad[25..][0..secret_len], &tree_hash);
    @memcpy(aad[25 + secret_len ..], &ephemeral_public);
    return aad;
}

fn sealRootFor(
    root_secret: Secret,
    epoch: u64,
    operation: Operation,
    sender_id: MemberId,
    tree_hash: Secret,
    member_id: MemberId,
    recipient_public: PublicKey,
) Error!Envelope {
    var eph = try envelopeKeyPair();
    defer eph.wipe();
    var dh = X25519.scalarmult(eph.secret_key, recipient_public) catch return error.InvalidPublicKey;
    defer secureZero(&dh);

    const aad = envelopeAad(epoch, operation, sender_id, member_id, tree_hash, eph.public_key);
    var keys = envelopeAeadKeys(dh, &aad);
    defer secureZero(&keys);
    var ct: Secret = undefined;
    var tag: [ChaCha.tag_length]u8 = undefined;
    ChaCha.encrypt(&ct, &tag, &root_secret, &aad, keys.nonce, keys.key);
    return .{
        .member_id = member_id,
        .ephemeral_public = eph.public_key,
        .ciphertext = ct,
        .tag = tag,
    };
}

fn decryptCommitRoot(
    member_id: MemberId,
    secret_key: SecretKey,
    commit: *const Commit,
) Error!Secret {
    const envelope = findEnvelope(commit.envelopes, member_id) orelse return error.MissingEnvelope;
    var dh = X25519.scalarmult(secret_key, envelope.ephemeral_public) catch return error.InvalidEnvelope;
    defer secureZero(&dh);

    const aad = envelopeAad(commit.epoch, commit.operation, commit.sender_id, member_id, commit.tree_hash, envelope.ephemeral_public);
    var keys = envelopeAeadKeys(dh, &aad);
    defer secureZero(&keys);
    var pt: Secret = undefined;
    ChaCha.decrypt(&pt, &envelope.ciphertext, envelope.tag, &aad, keys.nonce, keys.key) catch return error.InvalidEnvelope;
    return pt;
}

fn signingKeyPairFromSeed(seed_value: MemberSeed) Error!sign.KeyPair {
    var derived = hkdfExpand(&seed_value, "onyx-treekem-sign-v1", suite_label);
    defer secureZero(&derived);
    return sign.KeyPair.fromSeed(derived) catch return error.InvalidPublicKey;
}

fn validateRosterAndEnvelopes(commit: *const Commit) Error!void {
    if (commit.roster.len == 0 or commit.roster.len > max_members) return error.InvalidCommit;
    if (commit.envelopes.len != commit.roster.len) return error.InvalidCommit;
    for (commit.roster, 0..) |m, i| {
        for (commit.roster[0..i]) |prev| {
            if (prev.id == m.id) return error.InvalidCommit;
        }
        const env = findEnvelope(commit.envelopes, m.id) orelse return error.MissingEnvelope;
        _ = env;
    }
    for (commit.envelopes, 0..) |env, i| {
        for (commit.envelopes[0..i]) |prev| {
            if (prev.member_id == env.member_id) return error.InvalidCommit;
        }
        if (findPublic(commit.roster, env.member_id) == null) return error.InvalidCommit;
    }
}

fn validateRosterTransitions(prev_roster: []const MemberPublic, commit: *const Commit) Error!void {
    switch (commit.operation) {
        .init => return error.InvalidCommit,
        .add => {
            if (commit.roster.len != prev_roster.len + 1) return error.InvalidCommit;
            for (prev_roster) |prev| {
                const cur = findPublic(commit.roster, prev.id) orelse return error.InvalidCommit;
                if (!equalPublic(cur.public_key, prev.public_key) or
                    !std.crypto.timing_safe.eql(sign.PublicKey, cur.signing_key, prev.signing_key))
                {
                    return error.InvalidCommit;
                }
            }
        },
        .remove => {
            if (prev_roster.len <= 1 or commit.roster.len != prev_roster.len - 1) return error.InvalidCommit;
            if (findPublic(commit.roster, commit.sender_id) == null) return error.InvalidCommit;
            for (commit.roster) |cur| {
                const prev = findPublic(prev_roster, cur.id) orelse return error.InvalidCommit;
                if (!std.crypto.timing_safe.eql(sign.PublicKey, cur.signing_key, prev.signing_key)) {
                    return error.InvalidCommit;
                }
                if (cur.id != commit.sender_id and !equalPublic(cur.public_key, prev.public_key)) {
                    return error.InvalidCommit;
                }
            }
        },
        .update => {
            if (commit.roster.len != prev_roster.len) return error.InvalidCommit;
            for (commit.roster) |cur| {
                const prev = findPublic(prev_roster, cur.id) orelse return error.InvalidCommit;
                if (!std.crypto.timing_safe.eql(sign.PublicKey, cur.signing_key, prev.signing_key)) {
                    return error.InvalidCommit;
                }
                if (cur.id != commit.sender_id and !equalPublic(cur.public_key, prev.public_key)) {
                    return error.InvalidCommit;
                }
            }
        },
    }
}

fn computeConfirmationTag(
    root_secret: Secret,
    epoch: u64,
    operation: Operation,
    sender_id: MemberId,
    prev_tree_hash: Secret,
    tree_hash: Secret,
) [32]u8 {
    var confirm_key = hkdfExpand(&root_secret, "onyx-treekem-confirm-key-v1", &tree_hash);
    defer secureZero(&confirm_key);
    var h = std.crypto.auth.hmac.sha2.HmacSha256.init(&confirm_key);
    defer secureZero(&h);
    var buf8: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf8, epoch, .big);
    h.update(&buf8);
    h.update(&[_]u8{@backingInt(operation)});
    std.mem.writeInt(u64, &buf8, sender_id, .big);
    h.update(&buf8);
    h.update(&prev_tree_hash);
    h.update(&tree_hash);
    var tag: [32]u8 = undefined;
    h.final(&tag);
    return tag;
}

fn verifyConfirmationTag(root_secret: Secret, commit: *const Commit) bool {
    var expected = computeConfirmationTag(
        root_secret,
        commit.epoch,
        commit.operation,
        commit.sender_id,
        commit.prev_tree_hash,
        commit.tree_hash,
    );
    defer secureZero(&expected);
    return std.crypto.timing_safe.eql([32]u8, expected, commit.confirmation_tag);
}

fn commitDigest(commit: *const Commit) [32]u8 {
    var h = std.crypto.hash.Blake3.init(.{});
    h.update("onyx-treekem-commit-digest-v2");
    var buf8: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf8, commit.epoch, .big);
    h.update(&buf8);
    h.update(&[_]u8{@backingInt(commit.operation)});
    std.mem.writeInt(u64, &buf8, commit.sender_id, .big);
    h.update(&buf8);
    h.update(&commit.prev_tree_hash);
    h.update(&commit.tree_hash);
    h.update(&commit.confirmation_tag);
    for (commit.envelopes) |env| {
        std.mem.writeInt(u64, &buf8, env.member_id, .big);
        h.update(&buf8);
        h.update(&env.ephemeral_public);
        h.update(&env.ciphertext);
        h.update(&env.tag);
    }
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

fn verifyCommitSignature(commit: *const Commit, signer_pub: sign.PublicKey) bool {
    const digest = commitDigest(commit);
    return sign.verifyCtx("onyx-treekem-commit-v1", &digest, commit.signature, signer_pub) catch false;
}

fn equalSecret(a: Secret, b: Secret) bool {
    return std.crypto.timing_safe.eql(Secret, a, b);
}

fn envelopeKeyPair() Error!KeyPair {
    var seed: MemberSeed = undefined;
    random.fillOsEntropy(&seed) catch return error.InvalidPublicKey;
    defer secureZero(&seed);
    const kp = zig_compat.x25519GenerateDeterministic(seed) catch return error.InvalidPublicKey;
    return .{ .public_key = kp.public_key, .secret_key = kp.secret_key };
}

fn keyPairFromMaterial(label: []const u8, material: []const u8) Error!KeyPair {
    var counter: u8 = 0;
    while (true) : (counter +%= 1) {
        var seed_ctx: [1]u8 = .{counter};
        var seed_bytes = hkdfExpand(material, label, &seed_ctx);
        defer secureZero(&seed_bytes);
        const kp = zig_compat.x25519GenerateDeterministic(seed_bytes) catch {
            if (counter == std.math.maxInt(u8)) return error.InvalidPublicKey;
            continue;
        };
        return .{ .public_key = kp.public_key, .secret_key = kp.secret_key };
    }
}

fn labeledSecret(label: []const u8, ikm: []const u8) Secret {
    return hkdfExpand(ikm, label, suite_label);
}

fn rosterHash(roster: []const MemberPublic, epoch: u64, operation: Operation, prev_tree_hash: Secret) Secret {
    var prk = HkdfSha256.extract(suite_label, "roster-hash");
    defer secureZero(&prk);
    var out: Secret = undefined;
    var ctx: [secret_len + 9]u8 = undefined;
    @memcpy(ctx[0..secret_len], &prev_tree_hash);
    std.mem.writeInt(u64, ctx[secret_len..][0..8], epoch, .big);
    ctx[secret_len + 8] = @backingInt(operation);
    HkdfSha256.expand(&out, &ctx, prk);
    for (roster) |member| {
        var ikm: [secret_len + 8 + public_key_len + sign.public_key_len]u8 = undefined;
        defer secureZero(&ikm);
        @memcpy(ikm[0..secret_len], &out);
        std.mem.writeInt(u64, ikm[secret_len..][0..8], member.id, .big);
        @memcpy(ikm[secret_len + 8 ..][0..public_key_len], &member.public_key);
        @memcpy(ikm[secret_len + 8 + public_key_len ..], &member.signing_key);
        prk = HkdfSha256.extract(suite_label, &ikm);
        HkdfSha256.expand(&out, "roster-member", prk);
    }
    return out;
}

fn hkdfExpand(ikm: []const u8, label: []const u8, ctx: []const u8) Secret {
    var prk = HkdfSha256.extract(label, ikm);
    defer secureZero(&prk);

    var out: Secret = undefined;
    HkdfSha256.expand(&out, ctx, prk);
    return out;
}

fn copyRosterSlice(
    allocator: std.mem.Allocator,
    roster: []const MemberPublic,
) std.mem.Allocator.Error![]MemberPublic {
    const out = try allocator.alloc(MemberPublic, roster.len);
    @memcpy(out, roster);
    return out;
}

fn findPublic(roster: []const MemberPublic, member_id: MemberId) ?MemberPublic {
    for (roster) |member| {
        if (member.id == member_id) return member;
    }
    return null;
}

fn findEnvelope(envelopes: []const Envelope, member_id: MemberId) ?Envelope {
    for (envelopes) |envelope| {
        if (envelope.member_id == member_id) return envelope;
    }
    return null;
}

fn equalPublic(a: PublicKey, b: PublicKey) bool {
    return std.mem.eql(u8, &a, &b);
}

fn secureZero(ptr: anytype) void {
    std.crypto.secureZero(u8, std.mem.asBytes(ptr));
}

fn fixedSeed(byte: u8) MemberSeed {
    return @as([member_seed_len]u8, @splat(byte));
}

fn expectSameRoot(group: *const Group, views: []const MemberView) !void {
    const root = group.rootSecret();
    for (views) |view| {
        try testing.expectEqualSlices(u8, &root, &view.root_secret);
    }
}

test "left-balanced split shapes power-of-two and uneven trees" {
    try testing.expectEqual(@as(usize, 1), leftBalancedSplit(2));
    try testing.expectEqual(@as(usize, 2), leftBalancedSplit(3));
    try testing.expectEqual(@as(usize, 2), leftBalancedSplit(4));
    try testing.expectEqual(@as(usize, 4), leftBalancedSplit(5));
    try testing.expectEqual(@as(usize, 4), leftBalancedSplit(7));
    try testing.expectEqual(@as(usize, 4), leftBalancedSplit(8));
}

test "initial group members derive the same root secret" {
    const allocator = testing.allocator;
    const seeds = [_]MemberSeed{ fixedSeed(0x11), fixedSeed(0x22), fixedSeed(0x33), fixedSeed(0x44) };

    var group = try Group.init(allocator, &seeds);
    defer group.deinit();

    var views = [_]MemberView{
        try group.viewFor(1),
        try group.viewFor(2),
        try group.viewFor(3),
        try group.viewFor(4),
    };
    defer for (&views) |*view| view.deinit();

    try expectSameRoot(&group, &views);
}

test "update changes root and all retained members converge" {
    const allocator = testing.allocator;
    const seeds = [_]MemberSeed{ fixedSeed(0x10), fixedSeed(0x20), fixedSeed(0x30) };

    var group = try Group.init(allocator, &seeds);
    defer group.deinit();

    var views = [_]MemberView{
        try group.viewFor(1),
        try group.viewFor(2),
        try group.viewFor(3),
    };
    defer for (&views) |*view| view.deinit();

    const old_root = group.rootSecret();
    var stale_v2 = try group.viewFor(2);
    defer stale_v2.deinit();
    var commit = try group.update(2);
    defer commit.deinit();

    // Without the newly generated local keypair, even a view holding the pre-update keypair cannot open the update.
    try testing.expectError(error.KeyChangedWithoutSecret, stale_v2.apply(&commit));
    _ = try views[0].apply(&commit);
    _ = try views[1].applyOwnUpdate(&commit, try group.memberKeyPair(2));
    _ = try views[2].apply(&commit);

    try testing.expect(!std.mem.eql(u8, &old_root, &group.root_secret));
    try expectSameRoot(&group, &views);
}

test "add grows the tree and re-keys the group" {
    const allocator = testing.allocator;
    const seeds = [_]MemberSeed{ fixedSeed(0xa1), fixedSeed(0xa2), fixedSeed(0xa3) };

    var group = try Group.init(allocator, &seeds);
    defer group.deinit();

    var views = [_]MemberView{
        try group.viewFor(1),
        try group.viewFor(2),
        try group.viewFor(3),
    };
    defer for (&views) |*view| view.deinit();

    const old_root = group.rootSecret();
    var commit = try group.add(fixedSeed(0xa4));
    defer commit.deinit();

    for (&views) |*view| _ = try view.apply(&commit);
    var added = try MemberView.initFromSeed(allocator, 4, fixedSeed(0xa4), &commit);
    defer added.deinit();

    try testing.expectEqual(@as(usize, 4), commit.roster.len);
    try testing.expect(!std.mem.eql(u8, &old_root, &group.root_secret));
    try expectSameRoot(&group, &views);
    try testing.expectEqualSlices(u8, &group.root_secret, &added.root_secret);
}

test "remove evicts a member and retained members converge" {
    const allocator = testing.allocator;
    const seeds = [_]MemberSeed{ fixedSeed(0xb1), fixedSeed(0xb2), fixedSeed(0xb3), fixedSeed(0xb4) };

    var group = try Group.init(allocator, &seeds);
    defer group.deinit();

    var one = try group.viewFor(1);
    defer one.deinit();
    var two = try group.viewFor(2);
    defer two.deinit();
    var three = try group.viewFor(3);
    defer three.deinit();
    var four = try group.viewFor(4);
    defer four.deinit();

    const old_root = group.rootSecret();
    var commit = try group.remove(3);
    defer commit.deinit();

    _ = try one.applyOwnUpdate(&commit, try group.memberKeyPair(1));
    _ = try two.apply(&commit);
    try testing.expectError(error.Evicted, three.apply(&commit));
    _ = try four.apply(&commit);

    try testing.expectEqual(@as(usize, 3), commit.roster.len);
    try testing.expect(!std.mem.eql(u8, &old_root, &group.root_secret));
    try testing.expectEqualSlices(u8, &group.root_secret, &one.root_secret);
    try testing.expectEqualSlices(u8, &group.root_secret, &two.root_secret);
    try testing.expectEqualSlices(u8, &group.root_secret, &four.root_secret);
    try testing.expect(!std.mem.eql(u8, &group.root_secret, &three.root_secret));
}

test "deterministic fixed seeds reproduce roots and public commit metadata" {
    const allocator = testing.allocator;
    const seeds = [_]MemberSeed{ fixedSeed(0xc1), fixedSeed(0xc2), fixedSeed(0xc3) };

    var left = try Group.init(allocator, &seeds);
    defer left.deinit();
    var right = try Group.init(allocator, &seeds);
    defer right.deinit();

    try testing.expectEqualSlices(u8, &left.root_secret, &right.root_secret);

    var left_commit = try left.update(1);
    defer left_commit.deinit();
    var right_commit = try right.update(1);
    defer right_commit.deinit();

    // Updates mix fresh OS entropy so identical initial groups never derive identical update roots.
    try testing.expect(!std.mem.eql(u8, &left.root_secret, &right.root_secret));
    try testing.expectEqual(left_commit.envelopes.len, right_commit.envelopes.len);
    for (left_commit.envelopes, right_commit.envelopes) |a, b| {
        try testing.expectEqual(a.member_id, b.member_id);
        try testing.expect(!std.mem.eql(u8, &a.ephemeral_public, &b.ephemeral_public));
    }
}

test "treekem security: removed member cannot derive post-removal secret and commit verification fails closed" {
    const allocator = testing.allocator;
    const seeds = [_]MemberSeed{ fixedSeed(0xe1), fixedSeed(0xe2), fixedSeed(0xe3) };

    var group = try Group.init(allocator, &seeds);
    defer group.deinit();

    var v1 = try group.viewFor(1);
    defer v1.deinit();
    var v2 = try group.viewFor(2);
    defer v2.deinit();
    var v3 = try group.viewFor(3);
    defer v3.deinit();

    var rm = try group.remove(3);
    defer rm.deinit();

    // Tampered envelope tag is caught both by commit signature verification and direct AEAD decrypt.
    const saved_v2_root = v2.root_secret;
    const saved_v2_epoch = v2.epoch;
    rm.envelopes[1].tag[0] ^= 0x01;
    try testing.expectError(error.InvalidSignature, v2.apply(&rm));
    try testing.expectError(error.InvalidEnvelope, decryptCommitRoot(2, v2.key_pair.secret_key, &rm));
    try testing.expectEqual(saved_v2_epoch, v2.epoch);
    try testing.expectEqualSlices(u8, &saved_v2_root, &v2.root_secret);
    rm.envelopes[1].tag[0] ^= 0x01;

    // Tampered commit signature, tree_hash, confirmation_tag, and stale/replay epoch fail closed.
    rm.signature[0] ^= 0x01;
    try testing.expectError(error.InvalidSignature, v2.apply(&rm));
    rm.signature[0] ^= 0x01;

    rm.tree_hash[0] ^= 0x01;
    try testing.expectError(error.TreeHashMismatch, v2.apply(&rm));
    rm.tree_hash[0] ^= 0x01;

    // Resigned commit with wrong confirmation_tag is caught after decrypting root_secret.
    const saved_tag = rm.confirmation_tag;
    const saved_sig = rm.signature;
    rm.confirmation_tag[0] ^= 0x01;
    const committer = group.findMember(1).?;
    const tampered_digest = commitDigest(&rm);
    rm.signature = try committer.sign_pair.signCtx("onyx-treekem-commit-v1", &tampered_digest);
    try testing.expectError(error.InvalidCommit, v2.apply(&rm));
    rm.confirmation_tag = saved_tag;
    rm.signature = saved_sig;

    // Genuine apply succeeds for retained members and rejects epoch replay afterwards.
    _ = try v1.applyOwnUpdate(&rm, try group.memberKeyPair(1));
    _ = try v2.apply(&rm);
    try testing.expectError(error.StaleEpoch, v2.apply(&rm));

    // Removed member v3 fails apply and cannot open v1's or v2's envelope.
    try testing.expectError(error.Evicted, v3.apply(&rm));
    try testing.expectError(error.InvalidEnvelope, decryptCommitRoot(1, v3.key_pair.secret_key, &rm));
    try testing.expectError(error.InvalidEnvelope, decryptCommitRoot(2, v3.key_pair.secret_key, &rm));
}

test "treekem security: malicious committer roster/key substitution and bad op deltas fail closed" {
    const allocator = testing.allocator;
    const seeds = [_]MemberSeed{ fixedSeed(0xf1), fixedSeed(0xf2), fixedSeed(0xf3) };

    var group = try Group.init(allocator, &seeds);
    defer group.deinit();
    var v2 = try group.viewFor(2);
    defer v2.deinit();
    const attacker = group.findMember(1).?;

    // (a) Update commit trying to swap member 3's signing_key or public_key fails closed.
    var bad_swap = try group.update(1);
    defer bad_swap.deinit();
    bad_swap.roster[2].public_key[0] ^= 0x01;
    bad_swap.tree_hash = rosterHash(bad_swap.roster, bad_swap.epoch, bad_swap.operation, bad_swap.prev_tree_hash);
    const swap_digest = commitDigest(&bad_swap);
    bad_swap.signature = try attacker.sign_pair.signCtx("onyx-treekem-commit-v1", &swap_digest);
    try testing.expectError(error.InvalidCommit, v2.apply(&bad_swap));

    // (b) Duplicate member_id in roster fails closed (cannot silently shadow/duplicate ID).
    const dup_roster = try allocator.alloc(MemberPublic, bad_swap.roster.len);
    defer allocator.free(dup_roster);
    @memcpy(dup_roster, bad_swap.roster);
    dup_roster[2].id = dup_roster[1].id;
    const saved_roster = bad_swap.roster;
    bad_swap.roster = dup_roster;
    bad_swap.tree_hash = rosterHash(bad_swap.roster, bad_swap.epoch, bad_swap.operation, bad_swap.prev_tree_hash);
    const dup_digest = commitDigest(&bad_swap);
    bad_swap.signature = try attacker.sign_pair.signCtx("onyx-treekem-commit-v1", &dup_digest);
    try testing.expectError(error.InvalidCommit, v2.apply(&bad_swap));
    bad_swap.roster = saved_roster;

    // (c) Broken prev_tree_hash chain fails closed with TreeHashMismatch.
    var v2_e1 = try group.viewFor(2);
    defer v2_e1.deinit();
    var prev_chain_bad = try group.add(fixedSeed(0xf4));
    defer prev_chain_bad.deinit();
    prev_chain_bad.prev_tree_hash[0] ^= 0xff;
    prev_chain_bad.tree_hash = rosterHash(prev_chain_bad.roster, prev_chain_bad.epoch, prev_chain_bad.operation, prev_chain_bad.prev_tree_hash);
    const chain_digest = commitDigest(&prev_chain_bad);
    prev_chain_bad.signature = try attacker.sign_pair.signCtx("onyx-treekem-commit-v1", &chain_digest);
    try testing.expectError(error.TreeHashMismatch, v2_e1.apply(&prev_chain_bad));
}

test "max_members caps group init" {
    const saved = max_members;
    defer max_members = saved; // never leak the override into other tests
    const allocator = testing.allocator;

    max_members = 2;
    // A 3-member init now exceeds the cap.
    const seeds = [_]MemberSeed{ fixedSeed(0xd1), fixedSeed(0xd2), fixedSeed(0xd3) };
    try testing.expectError(error.TooManyMembers, Group.init(allocator, &seeds));
}
