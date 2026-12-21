// SPDX-License-Identifier: AGPL-3.0-or-later
//! RFC 9162 Merkle inclusion and consistency proof verification for offline
//! CT monitoring. This module accepts already-decoded hashes and performs no
//! parsing, signature verification, allocation, or I/O.

const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const Hash = [Sha256.digest_length]u8;

const max_inclusion_path_len: usize = 64;
const max_consistency_path_len: usize = 65;

/// Hashes one complete RFC 9162 TransItem as a Merkle leaf.
pub fn leafHash(trans_item: []const u8) Hash {
    var hasher = Sha256.init(.{});
    hasher.update(&.{0x00});
    hasher.update(trans_item);
    var digest: Hash = undefined;
    hasher.final(&digest);
    return digest;
}

/// Verifies an RFC 9162 §2.1.3.2 inclusion path.
pub fn verifyInclusion(leaf_hash: Hash, index: u64, size: u64, root: Hash, path: []const Hash) bool {
    if (size == 0 or index >= size or path.len > max_inclusion_path_len) return false;

    var fn_index = index;
    var sn = size - 1;
    var calculated = leaf_hash;

    for (path) |sibling| {
        if (sn == 0) return false;
        if ((fn_index & 1) != 0 or fn_index == sn) {
            calculated = nodeHash(sibling, calculated);
            if ((fn_index & 1) == 0) {
                while (fn_index != 0 and (fn_index & 1) == 0) {
                    fn_index >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            calculated = nodeHash(calculated, sibling);
        }
        fn_index >>= 1;
        sn >>= 1;
    }

    return sn == 0 and std.mem.eql(u8, &calculated, &root);
}

/// Verifies an RFC 9162 §2.1.4.2 append-only consistency path.
pub fn verifyConsistency(
    first_size: u64,
    second_size: u64,
    first_root: Hash,
    second_root: Hash,
    path: []const Hash,
) bool {
    if (first_size == 0 or second_size == 0 or first_size > second_size) return false;
    if (first_size == second_size)
        return path.len == 0 and std.mem.eql(u8, &first_root, &second_root);
    if (path.len == 0 or path.len > max_consistency_path_len) return false;

    var fn_index = first_size - 1;
    var sn = second_size - 1;
    while ((fn_index & 1) != 0) {
        fn_index >>= 1;
        sn >>= 1;
    }

    var fr: Hash = undefined;
    var sr: Hash = undefined;
    var next_path_index: usize = 0;
    if (isPowerOfTwo(first_size)) {
        // RFC 9162 prepends the known first root for power-of-two trees.
        fr = first_root;
        sr = first_root;
    } else {
        fr = path[0];
        sr = path[0];
        next_path_index = 1;
    }

    for (path[next_path_index..]) |sibling| {
        if (sn == 0) return false;
        if ((fn_index & 1) != 0 or fn_index == sn) {
            fr = nodeHash(sibling, fr);
            sr = nodeHash(sibling, sr);
            if ((fn_index & 1) == 0) {
                while (fn_index != 0 and (fn_index & 1) == 0) {
                    fn_index >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            sr = nodeHash(sr, sibling);
        }
        fn_index >>= 1;
        sn >>= 1;
    }

    return sn == 0 and std.mem.eql(u8, &fr, &first_root) and std.mem.eql(u8, &sr, &second_root);
}

fn isPowerOfTwo(value: u64) bool {
    return (value & (value - 1)) == 0;
}

fn nodeHash(left: Hash, right: Hash) Hash {
    var input: [1 + 2 * Sha256.digest_length]u8 = undefined;
    input[0] = 0x01;
    @memcpy(input[1 .. 1 + Sha256.digest_length], &left);
    @memcpy(input[1 + Sha256.digest_length ..], &right);
    var digest: Hash = undefined;
    Sha256.hash(&input, &digest, .{});
    return digest;
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

const SevenLeafTree = struct {
    leaves: [7]Hash,
    d2_d3: Hash,
    d4_d5: Hash,
    d0_d1: Hash,
    d0_d3: Hash,
    d4_d6: Hash,
    d0_d5: Hash,
    root: Hash,
};

fn sevenLeafTree() SevenLeafTree {
    const leaves = [_]Hash{
        leafHash("d0"),
        leafHash("d1"),
        leafHash("d2"),
        leafHash("d3"),
        leafHash("d4"),
        leafHash("d5"),
        leafHash("d6"),
    };
    const d0_d1 = nodeHash(leaves[0], leaves[1]);
    const d2_d3 = nodeHash(leaves[2], leaves[3]);
    const d4_d5 = nodeHash(leaves[4], leaves[5]);
    const d0_d3 = nodeHash(d0_d1, d2_d3);
    const d4_d6 = nodeHash(d4_d5, leaves[6]);
    const root = nodeHash(d0_d3, d4_d6);
    return .{
        .leaves = leaves,
        .d2_d3 = d2_d3,
        .d4_d5 = d4_d5,
        .d0_d1 = d0_d1,
        .d0_d3 = d0_d3,
        .d4_d6 = d4_d6,
        .d0_d5 = nodeHash(d0_d3, d4_d5),
        .root = root,
    };
}

test "leaf hash uses RFC 9162 zero domain byte" {
    var expected_input = [_]u8{ 0x00, 'a', 'b', 'c' };
    var expected: Hash = undefined;
    Sha256.hash(&expected_input, &expected, .{});
    try testing.expectEqualSlices(u8, &expected, &leafHash("abc"));
}

test "RFC 9162 seven-leaf inclusion cases verify" {
    const tree = sevenLeafTree();
    const d0_path = [_]Hash{ tree.leaves[1], tree.d2_d3, tree.d4_d6 };
    const d3_path = [_]Hash{ tree.leaves[2], tree.d0_d1, tree.d4_d6 };
    const d4_path = [_]Hash{ tree.leaves[5], tree.leaves[6], tree.d0_d3 };
    const d6_path = [_]Hash{ tree.d4_d5, tree.d0_d3 };

    try testing.expect(verifyInclusion(tree.leaves[0], 0, 7, tree.root, &d0_path));
    try testing.expect(verifyInclusion(tree.leaves[3], 3, 7, tree.root, &d3_path));
    try testing.expect(verifyInclusion(tree.leaves[4], 4, 7, tree.root, &d4_path));
    try testing.expect(verifyInclusion(tree.leaves[6], 6, 7, tree.root, &d6_path));
}

test "inclusion rejects extra or missing nodes, invalid indices, and oversized paths" {
    const tree = sevenLeafTree();
    const path = [_]Hash{ tree.leaves[1], tree.d2_d3, tree.d4_d6 };
    const extra = [_]Hash{ tree.leaves[1], tree.d2_d3, tree.d4_d6, tree.leaves[0] };
    const oversized: [max_inclusion_path_len + 1]Hash = @splat(@splat(0));

    try testing.expect(!verifyInclusion(tree.leaves[0], 0, 7, tree.root, path[0..2]));
    try testing.expect(!verifyInclusion(tree.leaves[0], 0, 7, tree.root, &extra));
    try testing.expect(!verifyInclusion(tree.leaves[0], 7, 7, tree.root, &path));
    try testing.expect(!verifyInclusion(tree.leaves[0], 0, 0, tree.root, &.{}));
    try testing.expect(!verifyInclusion(tree.leaves[0], 0, 7, tree.root, &oversized));
    try testing.expect(verifyInclusion(tree.leaves[0], 0, 1, tree.leaves[0], &.{}));
    try testing.expect(!verifyInclusion(tree.leaves[0], 0, 1, tree.leaves[0], &.{tree.leaves[1]}));
}

test "RFC 9162 seven-leaf consistency cases verify" {
    const tree = sevenLeafTree();
    const size3_root = nodeHash(tree.d0_d1, tree.leaves[2]);
    const size3_path = [_]Hash{ tree.leaves[2], tree.leaves[3], tree.d0_d1, tree.d4_d6 };
    const size4_path = [_]Hash{tree.d4_d6};
    const size6_path = [_]Hash{ tree.d4_d5, tree.leaves[6], tree.d0_d3 };

    try testing.expect(verifyConsistency(3, 7, size3_root, tree.root, &size3_path));
    try testing.expect(verifyConsistency(4, 7, tree.d0_d3, tree.root, &size4_path));
    try testing.expect(verifyConsistency(6, 7, tree.d0_d5, tree.root, &size6_path));
}

test "consistency handles equal and small trees and refuses malformed bounds" {
    const tree = sevenLeafTree();
    const two_leaf_root = nodeHash(tree.leaves[0], tree.leaves[1]);
    const one_to_two = [_]Hash{tree.leaves[1]};
    const too_long: [max_consistency_path_len + 1]Hash = @splat(@splat(0));

    try testing.expect(verifyConsistency(1, 2, tree.leaves[0], two_leaf_root, &one_to_two));
    try testing.expect(verifyConsistency(7, 7, tree.root, tree.root, &.{}));
    try testing.expect(!verifyConsistency(7, 7, tree.root, tree.root, &.{tree.leaves[0]}));
    try testing.expect(!verifyConsistency(7, 7, tree.root, tree.d0_d3, &.{}));
    try testing.expect(!verifyConsistency(0, 7, tree.root, tree.root, &.{}));
    try testing.expect(!verifyConsistency(3, 0, tree.root, tree.root, &.{}));
    try testing.expect(!verifyConsistency(8, 7, tree.root, tree.root, &.{}));
    try testing.expect(!verifyConsistency(3, 7, tree.root, tree.root, &.{}));
    try testing.expect(!verifyConsistency(3, 7, tree.root, tree.root, &too_long));
    try testing.expect(verifyConsistency(std.math.maxInt(u64), std.math.maxInt(u64), tree.root, tree.root, &.{}));
    try testing.expect(!verifyConsistency(std.math.maxInt(u64), std.math.maxInt(u64) - 1, tree.root, tree.root, &.{}));
}
