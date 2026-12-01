// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded IRC wire line parser (`LineView` / `parseLine`) used by `server.zig`.

const std = @import("std");

pub const MAXPARA: usize = 15;
pub const MAX_LINE_BODY: usize = 8191;

pub const ParseError = error{
    EmptyLine,
    OversizeLine,
    EmbeddedNul,
    EmbeddedLineBreak,
    MissingCommand,
    MalformedPrefix,
    MalformedTags,
    TooManyParams,
};

pub const max_client_tags_raw_len: usize = 4094;
pub const max_client_tag_count: usize = 32;
const max_client_tag_key_len: usize = 96;

pub const LineView = struct {
    raw: []const u8,
    prefix: ?[]const u8 = null,
    /// IRCv3 client message-tags segment WITHOUT the leading '@' (null if
    /// none). Relayed verbatim by TAGMSG to message-tags recipients.
    tags_raw: ?[]const u8 = null,
    command: []const u8,
    params: [MAXPARA][]const u8 = @splat(""),
    param_count: usize = 0,
    /// True only when the parser consumed a trailing-parameter marker.
    /// Its body (including an empty body) is the final params entry.
    has_trailing: bool = false,

    pub fn paramSlice(self: *const LineView) []const []const u8 {
        return self.params[0..self.param_count];
    }
};

pub fn parseLine(input: []const u8) ParseError!LineView {
    const body = stripLineEnding(input);
    if (body.len == 0) return error.EmptyLine;
    if (body.len > MAX_LINE_BODY) return error.OversizeLine;

    for (body) |ch| switch (ch) {
        0 => return error.EmbeddedNul,
        '\r', '\n' => return error.EmbeddedLineBreak,
        else => {},
    };

    var view = LineView{ .raw = body, .command = "" };
    var cursor = skipSpaces(body, 0);
    if (cursor >= body.len) return error.MissingCommand;

    if (body[cursor] == '@') {
        const tag_end = findSpace(body, cursor) orelse return error.MissingCommand;
        if (tag_end > cursor + 1) {
            const tags = body[cursor + 1 .. tag_end];
            try validateTagSegment(tags);
            view.tags_raw = tags;
        }
        cursor = skipSpaces(body, tag_end);
        if (cursor >= body.len) return error.MissingCommand;
    }

    if (body[cursor] == ':') {
        const prefix_end = findSpace(body, cursor) orelse return error.MissingCommand;
        if (prefix_end == cursor + 1) return error.MalformedPrefix;
        view.prefix = body[cursor + 1 .. prefix_end];
        cursor = skipSpaces(body, prefix_end);
        if (cursor >= body.len) return error.MissingCommand;
    }

    const command_end = findSpace(body, cursor) orelse body.len;
    if (command_end == cursor) return error.MissingCommand;
    view.command = body[cursor..command_end];
    cursor = skipSpaces(body, command_end);

    while (cursor < body.len) {
        if (view.param_count == MAXPARA) return error.TooManyParams;
        if (body[cursor] == ':') {
            view.params[view.param_count] = body[cursor + 1 ..];
            view.has_trailing = true;
            view.param_count += 1;
            break;
        }
        const end = findSpace(body, cursor) orelse body.len;
        view.params[view.param_count] = body[cursor..end];
        view.param_count += 1;
        cursor = skipSpaces(body, end);
    }

    return view;
}

fn validateTagSegment(raw: []const u8) ParseError!void {
    if (raw.len > max_client_tags_raw_len) return error.MalformedTags;

    var count: usize = 0;
    var it = std.mem.splitScalar(u8, raw, ';');
    while (it.next()) |tag| {
        if (tag.len == 0) return error.MalformedTags;
        count += 1;
        if (count > max_client_tag_count) return error.MalformedTags;

        const eq = std.mem.indexOfScalar(u8, tag, '=') orelse tag.len;
        const key = tag[0..eq];
        if (!validTagKey(key)) return error.MalformedTags;

        if (eq < tag.len) {
            for (tag[eq + 1 ..]) |ch| {
                switch (ch) {
                    0, '\r', '\n', ' ', ';' => return error.MalformedTags,
                    else => {},
                }
            }
        }
    }
}

fn validTagKey(key: []const u8) bool {
    if (key.len == 0 or key.len > max_client_tag_key_len) return false;
    const start: usize = if (key[0] == '+') 1 else 0;
    if (start == key.len) return false;
    for (key[start..]) |ch| {
        switch (ch) {
            'A'...'Z', 'a'...'z', '0'...'9', '-', '.', '/' => {},
            else => return false,
        }
    }
    return true;
}

fn stripLineEnding(input: []const u8) []const u8 {
    if (input.len >= 2 and input[input.len - 2] == '\r' and input[input.len - 1] == '\n') {
        return input[0 .. input.len - 2];
    }
    if (input.len >= 1 and (input[input.len - 1] == '\r' or input[input.len - 1] == '\n')) {
        return input[0 .. input.len - 1];
    }
    return input;
}

fn skipSpaces(bytes: []const u8, start: usize) usize {
    var cursor = start;
    while (cursor < bytes.len and bytes[cursor] == ' ') {
        cursor += 1;
    }
    return cursor;
}

fn findSpace(bytes: []const u8, start: usize) ?usize {
    var cursor = start;
    while (cursor < bytes.len) : (cursor += 1) {
        if (bytes[cursor] == ' ') return cursor;
    }
    return null;
}
