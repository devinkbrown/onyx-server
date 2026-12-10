// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Self-contained symmetric + X25519 double ratchet for Onyx Server channels.
const std = @import("std");
const zig_compat = @import("zig_compat.zig");

const X25519 = std.crypto.dh.X25519;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const Aead = std.crypto.aead.chacha_poly.ChaCha20Poly1305;

pub const Key = [32]u8;
pub const PublicKey = [32]u8;
pub const header_len = 40;
pub const max_skip_ceiling: u32 = 2048;
pub const default_pad_block_size: usize = 256;

pub const RatchetError = error{
    AuthenticationFailed,
    CiphertextTooShort,
    CounterExhausted,
    DuplicateOrStaleMessage,
    InvalidPadding,
    LowOrderPoint,
    MissingDhKeyPair,
    MissingReceiveChain,
    MissingSendChain,
    SkipLimitExceeded,
};

/// ISO/IEC 7816-4 block padding (`0x80` followed by zero bytes) to mitigate
/// E2EE message-length metadata leakage. `block_size` must be a power of two
/// in `[16, 65536]`.
pub fn padPlaintext(allocator: std.mem.Allocator, plaintext: []const u8, block_size: usize) ![]u8 {
    if (block_size < 16 or block_size > 65536 or !std.math.isPowerOfTwo(block_size)) {
        return error.InvalidPadding;
    }
    const min_len = std.math.add(usize, plaintext.len, 1) catch return error.InvalidPadding;
    const rem = min_len & (block_size - 1);
    const pad_extra = if (rem == 0) 0 else block_size - rem;
    const padded_len = std.math.add(usize, min_len, pad_extra) catch return error.InvalidPadding;
    const out = try allocator.alloc(u8, padded_len);
    @memcpy(out[0..plaintext.len], plaintext);
    out[plaintext.len] = 0x80;
    @memset(out[plaintext.len + 1 ..], 0);
    return out;
}

/// Constant-time ISO/IEC 7816-4 unpadding scanning all bytes without early exit
/// on the marker byte.
pub fn unpadPlaintext(allocator: std.mem.Allocator, padded: []const u8) ![]u8 {
    if (padded.len == 0) return error.InvalidPadding;
    var found: u8 = 0;
    var valid_marker: u8 = 0;
    var marker_idx: usize = 0;
    var i: usize = padded.len;
    while (i > 0) {
        i -= 1;
        const b = padded[i];
        const is_nz: u8 = @intFromBool(b != 0);
        const first_nz: u8 = (1 - found) & is_nz;
        const mask: usize = 0 -% @as(usize, first_nz);
        marker_idx = (marker_idx & ~mask) | (i & mask);
        valid_marker |= first_nz & @as(u8, @intFromBool(b == 0x80));
        found |= is_nz;
    }
    if (found == 0 or valid_marker == 0) return error.InvalidPadding;
    return try allocator.dupe(u8, padded[0..marker_idx]);
}

pub const RootKey = struct {
    bytes: Key,

    pub fn init(bytes: Key) RootKey {
        return .{ .bytes = bytes };
    }

    fn derive(self: RootKey, dh_output: Key) RootStep {
        var out: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &out);
        hkdf(&out, &self.bytes, &dh_output, "onyx ratchet root v1");
        return .{
            .root = .{ .bytes = out[0..32].* },
            .chain = .{ .bytes = out[32..64].* },
        };
    }
};

pub const ChainKey = struct {
    bytes: Key,

    pub fn init(bytes: Key) ChainKey {
        return .{ .bytes = bytes };
    }

    pub fn advance(self: *ChainKey) Key {
        var out: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &out);
        hkdf(&out, "onyx ratchet chain salt v1", &self.bytes, "message");
        self.bytes = out[32..64].*;
        return out[0..32].*;
    }
};

pub const Header = struct {
    dh_pub: PublicKey,
    pn: u32,
    n: u32,

    pub fn encode(self: Header) [header_len]u8 {
        var out: [header_len]u8 = undefined;
        @memcpy(out[0..32], &self.dh_pub);
        std.mem.writeInt(u32, out[32..36], self.pn, .little);
        std.mem.writeInt(u32, out[36..40], self.n, .little);
        return out;
    }
};

pub const SealedMessage = struct {
    header: Header,
    ciphertext: []u8,

    pub fn deinit(self: SealedMessage, allocator: std.mem.Allocator) void {
        allocator.free(self.ciphertext);
    }
};

pub const Ratchet = struct {
    allocator: std.mem.Allocator,
    root_key: RootKey,
    dh_pair: X25519.KeyPair,
    remote_pub: ?PublicKey,
    send_chain: ?ChainKey,
    recv_chain: ?ChainKey,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: std.ArrayList(SkippedKey),
    max_skip: u32,
    next_dh_pair: ?X25519.KeyPair,

    pub fn initAlice(
        allocator: std.mem.Allocator,
        root_key: RootKey,
        own_pair: X25519.KeyPair,
        remote_pub: PublicKey,
        max_skip: u32,
    ) !Ratchet {
        var dh_output = try dh(own_pair.secret_key, remote_pub);
        defer std.crypto.secureZero(u8, &dh_output);
        const step = root_key.derive(dh_output);
        return .{
            .allocator = allocator,
            .root_key = step.root,
            .dh_pair = own_pair,
            .remote_pub = remote_pub,
            .send_chain = step.chain,
            .recv_chain = null,
            .ns = 0,
            .nr = 0,
            .pn = 0,
            .skipped = .empty,
            .max_skip = @min(max_skip, max_skip_ceiling),
            .next_dh_pair = null,
        };
    }

    pub fn initBob(
        allocator: std.mem.Allocator,
        root_key: RootKey,
        own_pair: X25519.KeyPair,
        max_skip: u32,
    ) Ratchet {
        return .{
            .allocator = allocator,
            .root_key = root_key,
            .dh_pair = own_pair,
            .remote_pub = null,
            .send_chain = null,
            .recv_chain = null,
            .ns = 0,
            .nr = 0,
            .pn = 0,
            .skipped = .empty,
            .max_skip = @min(max_skip, max_skip_ceiling),
            .next_dh_pair = null,
        };
    }

    pub fn deinit(self: *Ratchet) void {
        for (self.skipped.items) |*entry| {
            std.crypto.secureZero(u8, &entry.key);
        }
        self.skipped.deinit(self.allocator);
        std.crypto.secureZero(u8, &self.root_key.bytes);
        std.crypto.secureZero(u8, &self.dh_pair.secret_key);
        if (self.send_chain) |*c| std.crypto.secureZero(u8, &c.bytes);
        if (self.recv_chain) |*c| std.crypto.secureZero(u8, &c.bytes);
        if (self.next_dh_pair) |*p| std.crypto.secureZero(u8, &p.secret_key);
        self.* = undefined;
    }

    pub fn setNextDhKeyPair(self: *Ratchet, pair: X25519.KeyPair) void {
        self.next_dh_pair = pair;
    }

    pub fn encrypt(self: *Ratchet, plaintext: []const u8, associated_data: []const u8) !SealedMessage {
        if (self.ns == std.math.maxInt(u32)) return error.CounterExhausted;
        const chain = self.send_chain orelse return error.MissingSendChain;
        const header = Header{
            .dh_pub = self.dh_pair.public_key,
            .pn = self.pn,
            .n = self.ns,
        };
        const aad = try makeAad(self.allocator, header, associated_data);
        defer self.allocator.free(aad);

        var ciphertext = try self.allocator.alloc(u8, plaintext.len + Aead.tag_length);
        errdefer self.allocator.free(ciphertext);

        var live_chain = chain;
        var message_key = live_chain.advance();
        defer std.crypto.secureZero(u8, &message_key);
        var material = messageMaterial(message_key);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&material));
        var tag: [Aead.tag_length]u8 = undefined;
        Aead.encrypt(ciphertext[0..plaintext.len], &tag, plaintext, aad, material.nonce, material.key);
        @memcpy(ciphertext[plaintext.len..], &tag);

        self.send_chain = live_chain;
        self.ns += 1;
        return .{ .header = header, .ciphertext = ciphertext };
    }

    /// Encrypt `plaintext` after ISO/IEC 7816-4 padding to `block_size`.
    pub fn encryptPadded(
        self: *Ratchet,
        plaintext: []const u8,
        associated_data: []const u8,
        block_size: usize,
    ) !SealedMessage {
        const padded = try padPlaintext(self.allocator, plaintext, block_size);
        defer {
            std.crypto.secureZero(u8, padded);
            self.allocator.free(padded);
        }
        return self.encrypt(padded, associated_data);
    }

    /// Decrypt and unpad an ISO/IEC 7816-4 block-padded message.
    pub fn decryptPadded(
        self: *Ratchet,
        header: Header,
        ciphertext: []const u8,
        associated_data: []const u8,
    ) ![]u8 {
        const padded = try self.decrypt(header, ciphertext, associated_data);
        defer {
            std.crypto.secureZero(u8, padded);
            self.allocator.free(padded);
        }
        return unpadPlaintext(self.allocator, padded);
    }

    pub fn decrypt(
        self: *Ratchet,
        header: Header,
        ciphertext: []const u8,
        associated_data: []const u8,
    ) ![]u8 {
        if (try self.trySkipped(header, ciphertext, associated_data)) |plaintext| {
            return plaintext;
        }

        // Stage the entire DH ratchet step, skipped-key generation, and receive
        // chain advance into temporaries so an unauthenticated packet never
        // corrupts live ratchet state.
        var staged = Ratchet{
            .allocator = self.allocator,
            .root_key = self.root_key,
            .dh_pair = self.dh_pair,
            .remote_pub = self.remote_pub,
            .send_chain = self.send_chain,
            .recv_chain = self.recv_chain,
            .ns = self.ns,
            .nr = self.nr,
            .pn = self.pn,
            .skipped = .empty,
            .max_skip = @min(self.max_skip, max_skip_ceiling),
            .next_dh_pair = self.next_dh_pair,
        };
        var committed = false;
        defer {
            if (!committed) {
                for (staged.skipped.items) |*entry| std.crypto.secureZero(u8, &entry.key);
                staged.skipped.deinit(staged.allocator);
            }
            staged.wipeKeyMaterial();
        }

        try staged.skipped.appendSlice(self.allocator, self.skipped.items);

        if (staged.remote_pub == null or !std.mem.eql(u8, &staged.remote_pub.?, &header.dh_pub)) {
            try staged.dhRatchet(header.dh_pub, header.pn);
        }

        try staged.skipMessageKeys(header.n);
        if (header.n < staged.nr) return error.DuplicateOrStaleMessage;
        if (staged.nr == std.math.maxInt(u32)) return error.CounterExhausted;

        var advanced = staged.recv_chain orelse return error.MissingReceiveChain;
        defer std.crypto.secureZero(u8, &advanced.bytes);
        var message_key = advanced.advance();
        defer std.crypto.secureZero(u8, &message_key);
        const plaintext = try open(self.allocator, message_key, header, ciphertext, associated_data);

        // Authentication succeeded: erase superseded epoch key material and skipped copies, then commit.
        for (self.skipped.items) |*entry| std.crypto.secureZero(u8, &entry.key);
        self.skipped.deinit(self.allocator);
        self.wipeKeyMaterial();
        self.root_key = staged.root_key;
        self.dh_pair = staged.dh_pair;
        self.remote_pub = staged.remote_pub;
        self.send_chain = staged.send_chain;
        self.recv_chain = advanced;
        self.ns = staged.ns;
        self.nr = staged.nr + 1;
        self.pn = staged.pn;
        self.skipped = staged.skipped;
        self.next_dh_pair = staged.next_dh_pair;
        committed = true;
        return plaintext;
    }

    fn wipeKeyMaterial(self: *Ratchet) void {
        std.crypto.secureZero(u8, &self.root_key.bytes);
        std.crypto.secureZero(u8, &self.dh_pair.secret_key);
        if (self.send_chain) |*c| std.crypto.secureZero(u8, &c.bytes);
        if (self.recv_chain) |*c| std.crypto.secureZero(u8, &c.bytes);
        if (self.next_dh_pair) |*p| std.crypto.secureZero(u8, &p.secret_key);
    }

    fn dhRatchet(self: *Ratchet, remote_pub: PublicKey, previous_send_count: u32) !void {
        try self.skipMessageKeys(previous_send_count);

        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.remote_pub = remote_pub;

        var recv_dh = try dh(self.dh_pair.secret_key, remote_pub);
        defer std.crypto.secureZero(u8, &recv_dh);
        const recv_step = self.root_key.derive(recv_dh);
        self.root_key = recv_step.root;
        self.recv_chain = recv_step.chain;

        const next_pair = self.next_dh_pair orelse return error.MissingDhKeyPair;
        self.next_dh_pair = null;
        self.dh_pair = next_pair;

        var send_dh = try dh(self.dh_pair.secret_key, remote_pub);
        defer std.crypto.secureZero(u8, &send_dh);
        const send_step = self.root_key.derive(send_dh);
        self.root_key = send_step.root;
        self.send_chain = send_step.chain;
    }

    fn skipMessageKeys(self: *Ratchet, until: u32) !void {
        if (until < self.nr) return;
        const cap = @min(self.max_skip, max_skip_ceiling);
        if (until - self.nr > cap) return error.SkipLimitExceeded;
        if (until == self.nr) return;

        var chain = self.recv_chain orelse return error.MissingReceiveChain;
        const remote_pub = self.remote_pub orelse return error.MissingReceiveChain;
        while (self.nr < until) : (self.nr += 1) {
            if (self.nr == std.math.maxInt(u32)) return error.CounterExhausted;
            const key = chain.advance();
            if (self.skipped.items.len >= cap) {
                var evicted = self.skipped.orderedRemove(0);
                std.crypto.secureZero(u8, &evicted.key);
            }
            try self.skipped.append(self.allocator, .{
                .dh_pub = remote_pub,
                .n = self.nr,
                .key = key,
            });
        }
        self.recv_chain = chain;
    }

    fn trySkipped(
        self: *Ratchet,
        header: Header,
        ciphertext: []const u8,
        associated_data: []const u8,
    ) !?[]u8 {
        var i: usize = 0;
        while (i < self.skipped.items.len) : (i += 1) {
            const skipped = self.skipped.items[i];
            if (skipped.n == header.n and std.mem.eql(u8, &skipped.dh_pub, &header.dh_pub)) {
                const plaintext = try open(self.allocator, skipped.key, header, ciphertext, associated_data);
                var used = self.skipped.swapRemove(i);
                std.crypto.secureZero(u8, &used.key);
                return plaintext;
            }
        }
        return null;
    }
};

const RootStep = struct {
    root: RootKey,
    chain: ChainKey,
};

const SkippedKey = struct {
    dh_pub: PublicKey,
    n: u32,
    key: Key,
};

const MessageMaterial = struct {
    key: [Aead.key_length]u8,
    nonce: [Aead.nonce_length]u8,
};

fn hkdf(out: []u8, salt: []const u8, ikm: []const u8, info: []const u8) void {
    var prk = HkdfSha256.extract(salt, ikm);
    defer std.crypto.secureZero(u8, &prk);
    HkdfSha256.expand(out, info, prk);
}

fn dh(secret_key: Key, public_key: PublicKey) !Key {
    const out = X25519.scalarmult(secret_key, public_key) catch return error.LowOrderPoint;
    if (allZero(&out)) return error.LowOrderPoint;
    return out;
}

fn allZero(bytes: []const u8) bool {
    var acc: u8 = 0;
    for (bytes) |b| acc |= b;
    return acc == 0;
}

fn messageMaterial(message_key: Key) MessageMaterial {
    var out: [Aead.key_length + Aead.nonce_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &out);
    hkdf(&out, "onyx ratchet message salt v1", &message_key, "aead");
    return .{
        .key = out[0..Aead.key_length].*,
        .nonce = out[Aead.key_length..][0..Aead.nonce_length].*,
    };
}

fn makeAad(allocator: std.mem.Allocator, header: Header, associated_data: []const u8) ![]u8 {
    const encoded = header.encode();
    var aad = try allocator.alloc(u8, associated_data.len + encoded.len);
    @memcpy(aad[0..associated_data.len], associated_data);
    @memcpy(aad[associated_data.len..], &encoded);
    return aad;
}

fn open(
    allocator: std.mem.Allocator,
    message_key: Key,
    header: Header,
    ciphertext: []const u8,
    associated_data: []const u8,
) ![]u8 {
    if (ciphertext.len < Aead.tag_length) return error.CiphertextTooShort;
    const body_len = ciphertext.len - Aead.tag_length;
    const tag = ciphertext[body_len..][0..Aead.tag_length].*;
    const aad = try makeAad(allocator, header, associated_data);
    defer allocator.free(aad);

    const plaintext = try allocator.alloc(u8, body_len);
    errdefer allocator.free(plaintext);

    var material = messageMaterial(message_key);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&material));
    Aead.decrypt(plaintext, ciphertext[0..body_len], tag, aad, material.nonce, material.key) catch {
        return error.AuthenticationFailed;
    };
    return plaintext;
}

fn seed(byte: u8) [32]u8 {
    return @as([32]u8, @splat(byte));
}

fn rootForTests() RootKey {
    var root = seed(0x42);
    root[0] = 0xa5;
    root[31] = 0x5a;
    return .init(root);
}

fn kp(byte: u8) !X25519.KeyPair {
    return try zig_compat.x25519GenerateDeterministic(seed(byte));
}

fn pairForTests(max_skip: u32) !struct { alice: Ratchet, bob: Ratchet } {
    const allocator = std.testing.allocator;
    const a0 = try kp(1);
    const b0 = try kp(2);
    const a1 = try kp(3);
    const b1 = try kp(4);
    var alice = try Ratchet.initAlice(allocator, rootForTests(), a0, b0.public_key, max_skip);
    var bob = Ratchet.initBob(allocator, rootForTests(), b0, max_skip);
    alice.setNextDhKeyPair(a1);
    bob.setNextDhKeyPair(b1);
    return .{ .alice = alice, .bob = bob };
}

test "chain key advances to distinct message keys" {
    var ck = ChainKey.init(seed(9));
    const first = ck.advance();
    const second = ck.advance();
    try std.testing.expect(!std.mem.eql(u8, &first, &second));
    try std.testing.expect(!std.mem.eql(u8, &first, &ck.bytes));
}

test "in-order exchange both directions and first reply advances DH ratchet" {
    var pair = try pairForTests(8);
    defer pair.alice.deinit();
    defer pair.bob.deinit();

    const ad = "session transcript";
    const m1 = try pair.alice.encrypt("hello bob", ad);
    defer m1.deinit(std.testing.allocator);
    const p1 = try pair.bob.decrypt(m1.header, m1.ciphertext, ad);
    defer std.testing.allocator.free(p1);
    try std.testing.expectEqualStrings("hello bob", p1);

    const bob_dh_after_receive = pair.bob.dh_pair.public_key;
    try std.testing.expect(!std.mem.eql(u8, &bob_dh_after_receive, &m1.header.dh_pub));

    const m2 = try pair.bob.encrypt("hello alice", ad);
    defer m2.deinit(std.testing.allocator);
    try std.testing.expect(std.mem.eql(u8, &m2.header.dh_pub, &bob_dh_after_receive));

    const p2 = try pair.alice.decrypt(m2.header, m2.ciphertext, ad);
    defer std.testing.allocator.free(p2);
    try std.testing.expectEqualStrings("hello alice", p2);
}

test "out-of-order messages within skip bound are recovered" {
    var pair = try pairForTests(4);
    defer pair.alice.deinit();
    defer pair.bob.deinit();

    const first = try pair.alice.encrypt("one", "ad");
    defer first.deinit(std.testing.allocator);
    const second = try pair.alice.encrypt("two", "ad");
    defer second.deinit(std.testing.allocator);
    const third = try pair.alice.encrypt("three", "ad");
    defer third.deinit(std.testing.allocator);

    const p3 = try pair.bob.decrypt(third.header, third.ciphertext, "ad");
    defer std.testing.allocator.free(p3);
    try std.testing.expectEqualStrings("three", p3);

    const p1 = try pair.bob.decrypt(first.header, first.ciphertext, "ad");
    defer std.testing.allocator.free(p1);
    try std.testing.expectEqualStrings("one", p1);

    const p2 = try pair.bob.decrypt(second.header, second.ciphertext, "ad");
    defer std.testing.allocator.free(p2);
    try std.testing.expectEqualStrings("two", p2);
}

test "ciphertext associated data and header tampering are rejected" {
    {
        var pair = try pairForTests(4);
        defer pair.alice.deinit();
        defer pair.bob.deinit();
        const msg = try pair.alice.encrypt("secret", "ad");
        defer msg.deinit(std.testing.allocator);
        msg.ciphertext[0] ^= 1;
        try std.testing.expectError(error.AuthenticationFailed, pair.bob.decrypt(msg.header, msg.ciphertext, "ad"));
    }
    {
        var pair = try pairForTests(4);
        defer pair.alice.deinit();
        defer pair.bob.deinit();
        const msg = try pair.alice.encrypt("secret", "ad");
        defer msg.deinit(std.testing.allocator);
        try std.testing.expectError(error.AuthenticationFailed, pair.bob.decrypt(msg.header, msg.ciphertext, "wrong ad"));
    }
    {
        var pair = try pairForTests(4);
        defer pair.alice.deinit();
        defer pair.bob.deinit();
        const msg = try pair.alice.encrypt("secret", "ad");
        defer msg.deinit(std.testing.allocator);
        var bad_header = msg.header;
        bad_header.n += 1;
        try std.testing.expectError(error.AuthenticationFailed, pair.bob.decrypt(bad_header, msg.ciphertext, "ad"));
    }
}

test "skip bound rejects large out-of-order gaps" {
    var pair = try pairForTests(2);
    defer pair.alice.deinit();
    defer pair.bob.deinit();

    var messages: std.ArrayList(SealedMessage) = .empty;
    defer {
        for (messages.items) |msg| msg.deinit(std.testing.allocator);
        messages.deinit(std.testing.allocator);
    }

    var i: usize = 0;
    while (i < 5) : (i += 1) {
        try messages.append(std.testing.allocator, try pair.alice.encrypt("gap", "ad"));
    }
    const latest = messages.items[4];
    try std.testing.expectError(error.SkipLimitExceeded, pair.bob.decrypt(latest.header, latest.ciphertext, "ad"));
}

test "deterministic with fixed X25519 key pairs" {
    var first = try pairForTests(8);
    defer first.alice.deinit();
    defer first.bob.deinit();
    var second = try pairForTests(8);
    defer second.alice.deinit();
    defer second.bob.deinit();

    const a = try first.alice.encrypt("repeatable", "ad");
    defer a.deinit(std.testing.allocator);
    const b = try second.alice.encrypt("repeatable", "ad");
    defer b.deinit(std.testing.allocator);

    try std.testing.expectEqual(a.header, b.header);
    try std.testing.expectEqualSlices(u8, a.ciphertext, b.ciphertext);
}

test "ratchet security: forged message with new DH public key leaves state unmutated" {
    var pair = try pairForTests(4);
    defer pair.alice.deinit();
    defer pair.bob.deinit();

    const legit = try pair.alice.encrypt("hello", "ad");
    defer legit.deinit(std.testing.allocator);

    const bogus_pair = try zig_compat.x25519GenerateDeterministic(@splat(0x7f));
    var forged_header = legit.header;
    forged_header.dh_pub = bogus_pair.public_key;

    try std.testing.expectError(
        error.AuthenticationFailed,
        pair.bob.decrypt(forged_header, legit.ciphertext, "ad"),
    );

    // Genuine message still decrypts cleanly because forged packet did not commit DH ratchet state.
    const pt = try pair.bob.decrypt(legit.header, legit.ciphertext, "ad");
    defer std.testing.allocator.free(pt);
    try std.testing.expectEqualStrings("hello", pt);
}

test "ratchet ISO 7816-4 padded encrypt/decrypt hides plaintext lengths and rejects invalid padding" {
    const allocator = std.testing.allocator;
    var pair = try pairForTests(4);
    defer pair.alice.deinit();
    defer pair.bob.deinit();

    // 1-byte and 200-byte plaintexts produce identical ciphertext lengths under 256-byte blocks.
    const short_msg = try pair.alice.encryptPadded("a", "ad", default_pad_block_size);
    defer short_msg.deinit(allocator);
    const medium_msg = try pair.alice.encryptPadded(&@as([200]u8, @splat('x')), "ad", default_pad_block_size);
    defer medium_msg.deinit(allocator);
    try std.testing.expectEqual(short_msg.ciphertext.len, medium_msg.ciphertext.len);
    try std.testing.expectEqual(@as(usize, default_pad_block_size + Aead.tag_length), short_msg.ciphertext.len);

    const out_short = try pair.bob.decryptPadded(short_msg.header, short_msg.ciphertext, "ad");
    defer allocator.free(out_short);
    try std.testing.expectEqualStrings("a", out_short);

    const out_med = try pair.bob.decryptPadded(medium_msg.header, medium_msg.ciphertext, "ad");
    defer allocator.free(out_med);
    try std.testing.expectEqualSlices(u8, &@as([200]u8, @splat('x')), out_med);

    // Boundary lengths around 256-byte block: 0, 1, 254, 255 -> 256; 256, 257 -> 512.
    inline for (.{
        .{ 0, 256 },
        .{ 1, 256 },
        .{ 254, 256 },
        .{ 255, 256 },
        .{ 256, 512 },
        .{ 257, 512 },
    }) |spec| {
        const input = try allocator.alloc(u8, spec[0]);
        defer allocator.free(input);
        @memset(input, 0x41);
        const padded = try padPlaintext(allocator, input, default_pad_block_size);
        defer allocator.free(padded);
        try std.testing.expectEqual(@as(usize, spec[1]), padded.len);
        const unpadded = try unpadPlaintext(allocator, padded);
        defer allocator.free(unpadded);
        try std.testing.expectEqualSlices(u8, input, unpadded);
    }

    // Invalid block sizes and malformed padding fail cleanly.
    try std.testing.expectError(error.InvalidPadding, padPlaintext(allocator, "a", 8));
    try std.testing.expectError(error.InvalidPadding, padPlaintext(allocator, "a", 300));
    try std.testing.expectError(error.InvalidPadding, unpadPlaintext(allocator, ""));
    try std.testing.expectError(error.InvalidPadding, unpadPlaintext(allocator, &@as([16]u8, @splat(0))));
    var bad_tail: [16]u8 = @splat(0);
    bad_tail[0] = 0x80;
    bad_tail[15] = 0x01;
    try std.testing.expectError(error.InvalidPadding, unpadPlaintext(allocator, &bad_tail));
}
