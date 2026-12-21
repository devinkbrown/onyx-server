// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded DNS wire codec for authenticated ECH service-binding lookups.
//!
//! This module handles DNS payloads only. A caller is responsible for obtaining
//! the packet from a trusted validating transport such as DNS over TLS.

const std = @import("std");
const names = @import("name_codec.zig");

pub const max_packet_len: usize = 65_535;
pub const max_answers: usize = 32;
pub const max_section_records: usize = 256;

pub const Type = enum(u16) {
    a = 1,
    aaaa = 28,
    svcb = 64,
    https = 65,
};

pub const Error = error{
    OutputTooSmall,
    InvalidName,
    NameTooLong,
    TruncatedMessage,
    OversizeMessage,
    CompressionLoop,
    IdMismatch,
    InvalidResponse,
    UnauthenticatedAnswer,
    QuestionMismatch,
    WrongOwner,
    WrongType,
    UnsupportedClass,
    InvalidTtl,
    TooManyAnswers,
    TooManyRecords,
    MalformedRData,
    UnexpectedOpt,
    TrailingBytes,
};

/// RDATA slices borrow the parsed DNS packet. Keep that packet alive while
/// using these records. `ttl` is the minimum TTL across all returned answers.
pub const Answer = struct {
    rdatas: [max_answers][]const u8 = undefined,
    len: usize = 0,
    ttl: u32 = 0,
};

/// Encode a plain DNS query payload with RD and AD set, CD clear, and no EDNS.
pub fn encode(out: []u8, id: u16, owner: []const u8, kind: Type) Error![]const u8 {
    var name_buf: [names.max_wire_len]u8 = undefined;
    const name_len = names.encode(&name_buf, owner) catch |err| return mapEncodeError(err);
    const message_len = 12 + name_len + 4;
    if (out.len < message_len) return error.OutputTooSmall;

    writeU16(out, 0, id);
    writeU16(out, 2, 0x0120); // RD + AD; CD, TC, and all section counts clear.
    writeU16(out, 4, 1);
    writeU16(out, 6, 0);
    writeU16(out, 8, 0);
    writeU16(out, 10, 0);
    @memcpy(out[12..][0..name_len], name_buf[0..name_len]);
    writeU16(out, 12 + name_len, @backingInt(kind));
    writeU16(out, 14 + name_len, 1); // IN
    return out[0..message_len];
}

/// Validate and inspect a complete response to the exact query encoded above.
/// Authority and additional records are parsed only enough to bound and skip
/// them; they can never be returned as answer data.
pub fn parse(packet: []const u8, id: u16, owner: []const u8, kind: Type) Error!Answer {
    if (packet.len > max_packet_len) return error.OversizeMessage;
    if (packet.len < 12) return error.TruncatedMessage;
    if (readU16(packet, 0) != id) return error.IdMismatch;
    try validateOwner(owner);
    const flags = readU16(packet, 2);
    if (flags & 0x8000 == 0 or // QR
        flags & 0x7800 != 0 or // standard QUERY opcode
        flags & 0x0200 != 0 or // TC
        flags & 0x0100 == 0 or // RD echoes the question
        flags & 0x0080 == 0 or // RA
        flags & 0x0040 != 0 or // reserved Z
        flags & 0x0010 != 0 or // CD
        flags & 0x000f != 0) // NOERROR only
        return error.InvalidResponse;
    if (flags & 0x0020 == 0) return error.UnauthenticatedAnswer; // AD

    const qdcount = readU16(packet, 4);
    const ancount: usize = readU16(packet, 6);
    const nscount: usize = readU16(packet, 8);
    const arcount: usize = readU16(packet, 10);
    if (qdcount != 1) return error.QuestionMismatch;
    if (ancount > max_answers) return error.TooManyAnswers;
    const other_count = nscount + arcount;
    if (other_count > max_section_records or ancount + other_count > max_section_records)
        return error.TooManyRecords;

    var pos: usize = 12;
    var question_name: [names.max_text_len]u8 = undefined;
    var question_name_len: usize = 0;
    pos = try decodeName(packet, pos, &question_name, &question_name_len);
    if (packet.len - pos < 4) return error.TruncatedMessage;
    if (!names.equal(question_name[0..question_name_len], owner) or
        readU16(packet, pos) != @backingInt(kind) or readU16(packet, pos + 2) != 1)
        return error.QuestionMismatch;
    pos += 4;

    var answer = Answer{};
    for (0..ancount) |_| {
        var record_owner: [names.max_text_len]u8 = undefined;
        var record_owner_len: usize = 0;
        pos = try decodeName(packet, pos, &record_owner, &record_owner_len);
        if (packet.len - pos < 10) return error.TruncatedMessage;
        const rr_type = readU16(packet, pos);
        const class = readU16(packet, pos + 2);
        const ttl = readU32(packet, pos + 4);
        const rdlength: usize = readU16(packet, pos + 8);
        pos += 10;
        if (rdlength > packet.len - pos) return error.TruncatedMessage;
        const rdata = packet[pos..][0..rdlength];
        pos += rdlength;

        if (rr_type == 41) return error.UnexpectedOpt;
        if (class != 1) return error.UnsupportedClass;
        if (!names.equal(record_owner[0..record_owner_len], owner)) return error.WrongOwner;
        if (rr_type != @backingInt(kind)) return error.WrongType;
        if (ttl == 0 or ttl & 0x80000000 != 0) return error.InvalidTtl;
        try validateRData(rdata, kind);

        answer.rdatas[answer.len] = rdata;
        answer.len += 1;
        answer.ttl = if (answer.ttl == 0) ttl else @min(answer.ttl, ttl);
    }

    const remaining_sections = nscount + arcount;
    for (0..remaining_sections) |_| {
        var ignored_owner: [names.max_text_len]u8 = undefined;
        var ignored_owner_len: usize = 0;
        pos = try decodeName(packet, pos, &ignored_owner, &ignored_owner_len);
        if (packet.len - pos < 10) return error.TruncatedMessage;
        const rr_type = readU16(packet, pos);
        const rdlength: usize = readU16(packet, pos + 8);
        pos += 10;
        if (rdlength > packet.len - pos) return error.TruncatedMessage;
        if (rr_type == 41) return error.UnexpectedOpt;
        pos += rdlength;
    }
    if (pos != packet.len) return error.TrailingBytes;
    return answer;
}

fn validateOwner(owner: []const u8) Error!void {
    var encoded: [names.max_wire_len]u8 = undefined;
    _ = names.encode(&encoded, owner) catch |err| return mapEncodeError(err);
}

fn validateRData(rdata: []const u8, kind: Type) Error!void {
    if (rdata.len == 0) return error.MalformedRData;
    switch (kind) {
        .a => if (rdata.len != 4) return error.MalformedRData,
        .aaaa => if (rdata.len != 16) return error.MalformedRData,
        .svcb, .https => {},
    }
}

fn decodeName(packet: []const u8, start: usize, out: []u8, out_len: *usize) Error!usize {
    return names.decode(max_packet_len, packet, start, out, out_len) catch |err| switch (err) {
        error.TruncatedMessage => error.TruncatedMessage,
        error.OversizeMessage => error.OversizeMessage,
        error.InvalidName => error.InvalidName,
        error.NameTooLong => error.NameTooLong,
        error.CompressionLoop => error.CompressionLoop,
    };
}

fn mapEncodeError(err: names.EncodeError) Error {
    return switch (err) {
        error.OutputTooSmall => error.OutputTooSmall,
        error.InvalidName => error.InvalidName,
        error.NameTooLong => error.NameTooLong,
    };
}

fn readU16(bytes: []const u8, pos: usize) u16 {
    return std.mem.readInt(u16, bytes[pos..][0..2], .big);
}

fn readU32(bytes: []const u8, pos: usize) u32 {
    return std.mem.readInt(u32, bytes[pos..][0..4], .big);
}

fn writeU16(bytes: []u8, pos: usize, value: u16) void {
    std.mem.writeInt(u16, bytes[pos..][0..2], value, .big);
}

fn writeU32(bytes: []u8, pos: usize, value: u32) void {
    std.mem.writeInt(u32, bytes[pos..][0..4], value, .big);
}

fn testResponse(
    packet: []u8,
    id: u16,
    owner: []const u8,
    kind: Type,
    answer_count: u16,
    authority_count: u16,
    additional_count: u16,
) !usize {
    const query = try encode(packet, id, owner, kind);
    writeU16(packet, 2, 0x81a0); // QR + RD + RA + AD
    writeU16(packet, 6, answer_count);
    writeU16(packet, 8, authority_count);
    writeU16(packet, 10, additional_count);
    return query.len;
}

fn putU16(packet: []u8, pos: *usize, value: u16) void {
    writeU16(packet, pos.*, value);
    pos.* += 2;
}

fn putU32(packet: []u8, pos: *usize, value: u32) void {
    writeU32(packet, pos.*, value);
    pos.* += 4;
}

fn putCompressedRecord(packet: []u8, pos: *usize, kind: Type, ttl: u32, rdata: []const u8) void {
    packet[pos.*] = 0xc0;
    packet[pos.* + 1] = 12;
    pos.* += 2;
    putU16(packet, pos, @backingInt(kind));
    putU16(packet, pos, 1);
    putU32(packet, pos, ttl);
    putU16(packet, pos, @intCast(rdata.len));
    @memcpy(packet[pos.*..][0..rdata.len], rdata);
    pos.* += rdata.len;
}

test "ECH DNS query has exact RD and AD wire flags without EDNS" {
    var packet: [128]u8 = undefined;
    const query = try encode(&packet, 0x1234, "ech.example", .https);
    const expected = [_]u8{
        0x12, 0x34, 0x01, 0x20, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03, 'e',  'c',  'h',  0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',
        0x00, 0x00, 0x41, 0x00, 0x01,
    };
    try std.testing.expectEqualSlices(u8, &expected, query);
    try std.testing.expectError(error.OutputTooSmall, encode(packet[0..28], 1, "ech.example", .https));
    try std.testing.expectError(error.InvalidName, encode(&packet, 1, "ech..example", .https));
}

test "ECH DNS parser accepts compressed matching answers and takes minimum TTL" {
    var packet: [512]u8 = undefined;
    var pos = try testResponse(&packet, 0x2233, "ech.example", .https, 2, 0, 0);
    putCompressedRecord(&packet, &pos, .https, 120, &.{ 0, 1, 0 });
    putCompressedRecord(&packet, &pos, .https, 45, &.{ 0, 2, 0 });
    const parsed = try parse(packet[0..pos], 0x2233, "ECH.EXAMPLE.", .https);
    try std.testing.expectEqual(@as(usize, 2), parsed.len);
    try std.testing.expectEqual(@as(u32, 45), parsed.ttl);
    try std.testing.expectEqualSlices(u8, &.{ 0, 1, 0 }, parsed.rdatas[0]);
    try std.testing.expectEqualSlices(u8, &.{ 0, 2, 0 }, parsed.rdatas[1]);
}

test "ECH DNS parser returns authenticated NODATA and skips bounded non-answer sections" {
    var packet: [512]u8 = undefined;
    var pos = try testResponse(&packet, 7, "ech.example", .https, 0, 1, 1);
    // Authority SOA-shaped bytes and a generic additional record are skipped.
    packet[pos] = 0xc0;
    packet[pos + 1] = 12;
    pos += 2;
    putU16(&packet, &pos, 6);
    putU16(&packet, &pos, 1);
    putU32(&packet, &pos, 30);
    putU16(&packet, &pos, 1);
    packet[pos] = 0;
    pos += 1;
    packet[pos] = 0xc0;
    packet[pos + 1] = 12;
    pos += 2;
    putU16(&packet, &pos, 16);
    putU16(&packet, &pos, 1);
    putU32(&packet, &pos, 30);
    putU16(&packet, &pos, 1);
    packet[pos] = 0xaa;
    pos += 1;
    const parsed = try parse(packet[0..pos], 7, "ech.example", .https);
    try std.testing.expectEqual(@as(usize, 0), parsed.len);
    try std.testing.expectEqual(@as(u32, 0), parsed.ttl);
    try std.testing.expectError(error.TrailingBytes, parse(packet[0 .. pos + 1], 7, "ech.example", .https));
}

test "ECH DNS parser distinguishes authentication, refusal, and malformed answer failures" {
    var packet: [256]u8 = undefined;
    var pos = try testResponse(&packet, 9, "ech.example", .https, 1, 0, 0);
    putCompressedRecord(&packet, &pos, .https, 10, &.{});
    try std.testing.expectError(error.MalformedRData, parse(packet[0..pos], 9, "ech.example", .https));

    for ([_]u16{ 0x80a0, 0x81e0 }) |flags| {
        writeU16(&packet, 2, flags);
        try std.testing.expectError(error.InvalidResponse, parse(packet[0..pos], 9, "ech.example", .https));
    }
    writeU16(&packet, 2, 0x8180); // authenticated bit absent
    try std.testing.expectError(error.UnauthenticatedAnswer, parse(packet[0..pos], 9, "ech.example", .https));
    writeU16(&packet, 2, 0x81a5); // REFUSED
    try std.testing.expectError(error.InvalidResponse, parse(packet[0..pos], 9, "ech.example", .https));

    writeU16(&packet, 2, 0x81b0); // CD set
    try std.testing.expectError(error.InvalidResponse, parse(packet[0..pos], 9, "ech.example", .https));
}

test "ECH DNS parser enforces exact question, answer owner, type, class, and TTL" {
    var packet: [256]u8 = undefined;
    var pos = try testResponse(&packet, 3, "ech.example", .a, 1, 0, 0);
    putCompressedRecord(&packet, &pos, .a, 20, &.{ 192, 0, 2, 1 });
    try std.testing.expectError(error.QuestionMismatch, parse(packet[0..pos], 3, "other.example", .a));
    try std.testing.expectError(error.QuestionMismatch, parse(packet[0..pos], 3, "ech.example", .aaaa));

    packet[13] = 'x'; // Change the question's first label while keeping it valid ASCII.
    try std.testing.expectError(error.QuestionMismatch, parse(packet[0..pos], 3, "ech.example", .a));
    packet[13] = 'e';

    packet[29] = 0xc0; // The example suffix is a valid, different owner.
    packet[30] = 0x10;
    try std.testing.expectError(error.WrongOwner, parse(packet[0..pos], 3, "ech.example", .a));
    packet[29] = 0xc0;
    packet[30] = 0x0c;

    writeU16(&packet, 31, 28);
    try std.testing.expectError(error.WrongType, parse(packet[0..pos], 3, "ech.example", .a));
    writeU16(&packet, 31, 1);
    writeU16(&packet, 33, 3);
    try std.testing.expectError(error.UnsupportedClass, parse(packet[0..pos], 3, "ech.example", .a));
    writeU16(&packet, 33, 1);
    writeU32(&packet, 35, 0x80000001);
    try std.testing.expectError(error.InvalidTtl, parse(packet[0..pos], 3, "ech.example", .a));
    writeU32(&packet, 35, 0);
    try std.testing.expectError(error.InvalidTtl, parse(packet[0..pos], 3, "ech.example", .a));
    writeU32(&packet, 35, 20);
    writeU16(&packet, 39, 3);
    try std.testing.expectError(error.MalformedRData, parse(packet[0 .. pos - 1], 3, "ech.example", .a));
}

test "ECH DNS parser rejects unexpected OPT and excessive section counts" {
    var packet: [256]u8 = undefined;
    var pos = try testResponse(&packet, 11, "ech.example", .https, 0, 0, 1);
    packet[pos] = 0;
    pos += 1;
    putU16(&packet, &pos, 41);
    putU16(&packet, &pos, 1232);
    putU32(&packet, &pos, 0);
    putU16(&packet, &pos, 0);
    try std.testing.expectError(error.UnexpectedOpt, parse(packet[0..pos], 11, "ech.example", .https));
    writeU16(&packet, 10, @intCast(max_section_records + 1));
    try std.testing.expectError(error.TooManyRecords, parse(packet[0..pos], 11, "ech.example", .https));
}
