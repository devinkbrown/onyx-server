// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Client command dispatch and preregistration pipeline.
//!
//! Transport code feeds already parsed IRC lines into this module. Dispatch
//! runs preregistration middleware, enforces command arity, calls typed
//! handlers, and writes replies into caller-owned storage for deterministic
//! tests and reactor integration.
const std = @import("std");
const dlog = @import("dlog.zig");
const sasl = @import("../proto/sasl.zig");
const sasl_mechrouter = @import("../proto/sasl_mechrouter.zig");
const scram_server = @import("../proto/sasl_scram_server.zig");
const scram512_server = @import("../proto/sasl_scram512_server.zig");
const usermode = @import("../proto/usermode.zig");
const chanmode = @import("chanmode.zig");
const protocol_inventory = @import("../proto/protocol_inventory.zig");
const irc_isupport = @import("../proto/irc_isupport.zig");
const sts_policy = @import("../proto/sts_policy.zig");
const event_spine = @import("event_spine.zig");
const oper = @import("oper.zig");
const oper_session_provenance = @import("oper_session_provenance.zig");
const oper_cred_share = @import("../proto/oper_cred_share.zig");
const node_identity = @import("node_identity.zig");
const node_short_id = @import("../crypto/node_short_id.zig");
const session_snapshot = @import("helix/session_snapshot.zig");
const labeled_response = @import("../proto/labeled_response.zig");
const msgid = @import("../proto/msgid.zig");
const ident_utf8 = @import("../substrate/utf8.zig");

pub const UserMode = usermode.UserMode;

pub const DispatchError = error{
    ControlByte,
    OutputTooSmall,
    TextTooLong,
};

const SERVER_NAME = "onyx.local";
const NETWORK_NAME = protocol_inventory.network_name;
const SERVER_VERSION = "onyx-server-" ++ @import("build_info").version;
const DEFAULT_HOST = "localhost";
const MAX_PARAMS: usize = 15;
const MAX_NICK_BYTES: usize = 64;
const MAX_UID_BYTES: usize = 16;
const MAX_REALNAME_BYTES: usize = 256;
const MAX_ACCOUNT_BYTES: usize = 64;
const MAX_CLASS_BYTES: usize = 32;
const MAX_OPER_TITLE_BYTES: usize = oper_session_provenance.max_title_len;
const MAX_AWAY_BYTES: usize = 256;
const MAX_HOST_BYTES: usize = 255;
/// Per-category Event Spine subject-mask byte budget. A subscriber may scope an
/// event category to a glob over the event's subject (e.g. `EVENT ADD CHANNEL
/// #foo*`); this caps each stored mask. Matches the OBSERVE mask byte budget.
const MAX_EVENT_MASK_BYTES: usize = 256;
/// Number of Event Spine categories — the length of the per-session per-category
/// subject-mask array. Derived from the enum so it tracks new categories.
const EVENT_CATEGORY_COUNT: usize = @typeInfo(event_spine.EventCategory).@"enum".field_names.len;

/// ISUPPORT CHANMODES token. Every advertised letter MUST be enforced by the
/// channel-MODE handler (see `server.zig` handleChannelMode). The inventory
/// derives its classes from the compact and IRCX mode catalogs, plus the
/// world-layer Z/f/j handlers; the test below checks the advertised surface.
pub const CHANMODES_TOKEN = protocol_inventory.chanmodes_token;

/// Max bytes retained for a captured `@label` value (post-unescape). Matches
/// the framing helper's `labeled_response.MAX_LABEL_LEN`; longer labels are
/// dropped (treated as no label) rather than truncated.
const MAX_LABEL_BYTES: usize = labeled_response.MAX_LABEL_LEN;

/// Parsed IRC line view. Slices borrow from the caller-owned input buffer,
/// except `label_store` which owns the unescaped inbound `@label` value.
pub const LineView = struct {
    command: []const u8,
    params: [MAX_PARAMS][]const u8 = @splat(""),
    param_count: usize = 0,
    /// Unescaped `@label=<x>` tag value captured from the client, or null.
    /// Backed by `label_store`; never borrows from the input buffer because the
    /// wire form may be escaped (e.g. `\s`, `\:`).
    label_store: [MAX_LABEL_BYTES]u8 = undefined,
    label_len: usize = 0,
    has_label: bool = false,

    pub fn paramSlice(self: *const LineView) []const []const u8 {
        return self.params[0..self.param_count];
    }

    /// The captured inbound label, or null when the client sent none.
    pub fn label(self: *const LineView) ?[]const u8 {
        if (!self.has_label) return null;
        return self.label_store[0..self.label_len];
    }
};

/// Minimal parser used by this file's isolation tests.
pub fn parseLine(input: []const u8) error{ EmptyLine, EmbeddedNul, EmbeddedLineBreak, MissingCommand, TooManyParams }!LineView {
    var body = input;
    if (body.len >= 2 and body[body.len - 2] == '\r' and body[body.len - 1] == '\n') {
        body = body[0 .. body.len - 2];
    } else if (body.len >= 1 and (body[body.len - 1] == '\r' or body[body.len - 1] == '\n')) {
        body = body[0 .. body.len - 1];
    }
    if (body.len == 0) return error.EmptyLine;
    for (body) |ch| {
        switch (ch) {
            0 => return error.EmbeddedNul,
            '\r', '\n' => return error.EmbeddedLineBreak,
            else => {},
        }
    }

    var cursor = skipSpaces(body, 0);
    if (cursor >= body.len) return error.MissingCommand;

    // IRCv3 message tags: a leading `@tags` segment terminated by a space.
    var captured_label: ?[]const u8 = null;
    var label_buf: [MAX_LABEL_BYTES]u8 = undefined;
    if (body[cursor] == '@') {
        const tags_end = findSpace(body, cursor) orelse return error.MissingCommand;
        captured_label = captureLabel(body[cursor + 1 .. tags_end], &label_buf);
        cursor = skipSpaces(body, tags_end);
        if (cursor >= body.len) return error.MissingCommand;
    }

    if (body[cursor] == ':') {
        cursor = skipSpaces(body, findSpace(body, cursor) orelse return error.MissingCommand);
    }

    const command_end = findSpace(body, cursor) orelse body.len;
    if (command_end == cursor) return error.MissingCommand;
    var line = LineView{ .command = body[cursor..command_end] };
    if (captured_label) |value| {
        @memcpy(line.label_store[0..value.len], value);
        line.label_len = value.len;
        line.has_label = true;
    }
    cursor = skipSpaces(body, command_end);

    while (cursor < body.len) {
        if (line.param_count == MAX_PARAMS) return error.TooManyParams;
        if (body[cursor] == ':') {
            line.params[line.param_count] = body[cursor + 1 ..];
            line.param_count += 1;
            break;
        }
        const end = findSpace(body, cursor) orelse body.len;
        line.params[line.param_count] = body[cursor..end];
        line.param_count += 1;
        cursor = skipSpaces(body, end);
    }

    return line;
}

const Numeric = enum(u16) {
    RPL_WELCOME = 1,
    RPL_YOURHOST = 2,
    RPL_CREATED = 3,
    RPL_MYINFO = 4,
    RPL_ISUPPORT = 5,
    ERR_NOORIGIN = 409,
    ERR_INVALIDCAPCMD = 410,
    ERR_UNKNOWNCOMMAND = 421,
    ERR_ERRONEUSNICKNAME = 432,
    ERR_NOTREGISTERED = 451,
    ERR_NEEDMOREPARAMS = 461,
    ERR_ALREADYREGISTRED = 462,
    RPL_LOGGEDIN = 900,
    RPL_LOGGEDOUT = 901,
    RPL_SASLSUCCESS = 903,
    ERR_SASLFAIL = 904,
    ERR_SASLTOOLONG = 905,
    ERR_SASLABORTED = 906,
    ERR_SASLALREADY = 907,
    RPL_SASLMECHS = 908,
};

fn formatCode(numeric: Numeric, buf: []u8) []const u8 {
    const value: u16 = @backingInt(numeric);
    buf[0] = @as(u8, '0') + @as(u8, @intCast((value / 100) % 10));
    buf[1] = @as(u8, '0') + @as(u8, @intCast((value / 10) % 10));
    buf[2] = @as(u8, '0') + @as(u8, @intCast(value % 10));
    return buf[0..3];
}

fn FixedString(comptime capacity: usize) type {
    return struct {
        bytes: [capacity]u8 = @splat(0),
        len: usize = 0,

        fn slice(self: *const @This()) []const u8 {
            return self.bytes[0..self.len];
        }

        fn set(self: *@This(), value: []const u8) DispatchError!void {
            try requireNoControlBytes(value);
            if (value.len > capacity) return error.TextTooLong;
            @memcpy(self.bytes[0..value.len], value);
            self.len = value.len;
        }
    };
}

const PreregState = enum {
    fresh,
    pass_seen,
    nick_seen,
    user_seen,
    registered,
    closing,
};

const CapState = enum {
    idle,
    negotiating,
    complete,
};

const SaslState = enum {
    idle,
    authenticating,
    failed,
    succeeded,
};

const Client = struct {
    identity: struct {
        nick: FixedString(MAX_NICK_BYTES) = .{},
        uid: FixedString(MAX_UID_BYTES) = .{},
        realname: FixedString(MAX_REALNAME_BYTES) = .{},
    } = .{},
    registration: struct {
        prereg: PreregState = .fresh,
        cap: CapState = .idle,
        sasl: SaslState = .idle,
    } = .{},
    protocol: struct {
        negotiated_caps: u128 = 0,
    } = .{},
};

const live_cap_metadata = @import("../proto/live_cap_metadata.zig");
pub const CapId = live_cap_metadata.CapId;
const CapSpec = live_cap_metadata.CapSpec;

const CapSet = struct {
    bits: u64 = 0,

    fn add(self: *CapSet, id: CapId) void {
        self.bits |= capBit(id);
    }

    fn remove(self: *CapSet, id: CapId) void {
        self.bits &= ~capBit(id);
    }

    fn contains(self: CapSet, id: CapId) bool {
        return (self.bits & capBit(id)) != 0;
    }
};

const cap_specs = live_cap_metadata.cap_specs;

/// Exact upper bound on the rendered, space-separated negotiated-cap-name list
/// (every cap name + one separator each). A buffer of this size can hold the full
/// set, so the Helix UPGRADE seal never truncates a client's carried caps.
pub const max_cap_names_len = blk: {
    var total: usize = 0;
    for (cap_specs) |spec| total += spec.name.len + 1;
    break :blk total;
};

/// Resolve a CAP name back to its CapId. Returns null for a name this build does
/// not define — so a cap carried across an UPGRADE that since removed it is simply
/// dropped rather than mis-mapped onto a shifted bit position.
fn capIdFromName(name: []const u8) ?CapId {
    for (cap_specs) |spec| {
        if (std.mem.eql(u8, spec.name, name)) return spec.id;
    }
    return null;
}

/// Per-session STS advertisement policy.
///
/// DEFAULT OFF: a freshly initialized session has `enabled == false`, so the
/// `sts` cap is never advertised. An operator enables STS exactly once, after a
/// TLS listener is live, by building this from config and storing it on the
/// session's CAP layer before LS is answered.
///
/// Config wiring point (owned by config_*.zig / server.zig, not this file):
///   1. Parse the `[sts]` config fragment with `sts_policy.parseConfig`.
///   2. Build the wire value with `sts_policy.writeCapValue(policy, .combined, ..)`.
///   3. Call `ClientSession.enableSts(value)` so LS emits `sts=<value>`.
/// Until step 3 runs the default-off invariant holds.
pub const StsPolicy = struct {
    /// Whether STS is advertised at all. Stays false on the default path.
    enabled: bool = false,
    /// Backing storage for the formatted wire value (no protocol-path alloc).
    value_buf: [sts_policy.MAX_CAP_VALUE_LEN]u8 = undefined,
    value_len: usize = 0,

    /// The wire value (without the `sts=` name), or null when disabled.
    pub fn value(self: *const StsPolicy) ?[]const u8 {
        if (!self.enabled) return null;
        return self.value_buf[0..self.value_len];
    }
};

const CapReplyKind = enum {
    ls,
    list,
    ack,
    nak,
};

const CapReply = struct {
    kind: CapReplyKind,
    continuation: bool = false,
    body: []const u8,
};

const CapReplySink = struct {
    replies: []CapReply,
    storage: []u8,
    count: usize = 0,
    used: usize = 0,

    fn append(self: *CapReplySink, kind: CapReplyKind, continuation: bool, body: []const u8) DispatchError!void {
        if (self.count >= self.replies.len) return error.OutputTooSmall;
        if (self.used + body.len > self.storage.len) return error.OutputTooSmall;
        @memcpy(self.storage[self.used .. self.used + body.len], body);
        self.replies[self.count] = .{
            .kind = kind,
            .continuation = continuation,
            .body = self.storage[self.used .. self.used + body.len],
        };
        self.used += body.len;
        self.count += 1;
    }

    fn slice(self: *const CapReplySink) []const CapReply {
        return self.replies[0..self.count];
    }
};

const CapSession = struct {
    state: CapState = .idle,
    negotiated: CapSet = .{},
    /// Which capabilities this connection's runtime can actually serve. The
    /// full daemon keeps the complete set; smaller runtimes narrow it before
    /// the first CAP LS so advertised and requestable caps agree.
    available: CapSet = .{ .bits = std.math.maxInt(u64) & ~capBit(.onyx_report) },
    /// A runtime that narrows CAP also uses the conservative 004/005 welcome
    /// profile. It must not advertise channel/user modes or query extensions
    /// that are implemented only by the full daemon.
    limited_runtime: bool = false,
    cap_302: bool = false,
    /// STS advertisement policy. Default-constructed = disabled (see StsPolicy).
    sts: StsPolicy = .{},
    /// Runtime multiline CAP value (`max-bytes=...,max-lines=...`) supplied by
    /// the daemon config layer. Empty = use the static build default above.
    multiline_value_buf: [64]u8 = undefined,
    multiline_value_len: usize = 0,

    fn multilineValue(self: *const CapSession) ?[]const u8 {
        return if (self.multiline_value_len == 0) null else self.multiline_value_buf[0..self.multiline_value_len];
    }

    fn registrationHeld(self: CapSession) bool {
        return self.state == .negotiating;
    }

    fn handle(
        self: *CapSession,
        subcommand: []const u8,
        params: []const []const u8,
        sasl_value: ?[]const u8,
        sink: *CapReplySink,
    ) DispatchError!CapHandleResult {
        if (std.ascii.eqlIgnoreCase(subcommand, "LS")) {
            self.state = .negotiating;
            self.cap_302 = self.cap_302 or (params.len != 0 and std.mem.eql(u8, params[0], "302"));
            try emitCapLs(self.available, self.cap_302, self.sts.value(), sasl_value, self.multilineValue(), sink);
            return .ok;
        }
        if (std.ascii.eqlIgnoreCase(subcommand, "LIST")) {
            try emitCapList(self.negotiated, self.available, sink);
            return .ok;
        }
        if (std.ascii.eqlIgnoreCase(subcommand, "REQ")) {
            if (params.len == 0) return .missing_parameter;
            self.state = .negotiating;
            if (applyCapRequest(&self.negotiated, self.available, params[0], self.sts.value(), sasl_value, self.multilineValue())) {
                try sink.append(.ack, false, params[0]);
            } else {
                try sink.append(.nak, false, params[0]);
            }
            return .ok;
        }
        if (std.ascii.eqlIgnoreCase(subcommand, "END")) {
            self.state = .complete;
            return .ok;
        }
        return .invalid_command;
    }
};

const CapHandleResult = enum {
    ok,
    invalid_command,
    missing_parameter,
};

fn capBit(id: CapId) u64 {
    return @as(u64, 1) << @as(u6, @intCast(@backingInt(id)));
}

/// Emit CAP LS, chunked across multiple `CAP * LS *` continuation lines when the
/// advertised set no longer fits one IRC message. Every chunk but the last is
/// flagged as a continuation (gets the trailing `*` parameter); the final chunk
/// closes the list. A space is left for the `:<server> CAP <nick> LS * :` framing
/// so each emitted line stays under the 512-byte wire limit.
fn emitCapLs(available: CapSet, cap_302: bool, sts_value: ?[]const u8, sasl_value: ?[]const u8, multiline_value: ?[]const u8, sink: *CapReplySink) DispatchError!void {
    const seg_max: usize = 400;
    var seg: [seg_max]u8 = undefined;
    var len: usize = 0;
    for (cap_specs) |spec| {
        if (!available.contains(spec.id)) continue;
        // Policy-gated caps (sts) are omitted entirely until the session
        // supplies a runtime value. This is the default-off honesty guard:
        // no policy -> the cap never reaches CAP LS.
        const policy_value: ?[]const u8 = if (spec.requires_policy) sts_value else null;
        if (spec.requires_policy and policy_value == null) continue;
        if (spec.id == .sasl and sasl_value == null) continue;

        // 302 clients see values; bare LS suppresses them. A policy-gated cap's
        // value is the policy itself, surfaced regardless of 302 since its
        // presence is already the operator's explicit, actionable signal.
        const static_value = if (cap_302) spec.value_302 else null;
        const value = policy_value orelse
            if (spec.id == .sasl and cap_302) sasl_value else if (spec.id == .multiline and cap_302) (multiline_value orelse static_value) else static_value;
        const value_len: usize = if (value) |v| 1 + v.len else 0;
        const space_len: usize = if (len == 0) 0 else 1;
        if (len + space_len + spec.name.len + value_len > seg.len) {
            // The current chunk is full and at least one more cap follows, so it
            // is a continuation. Flush it and start a fresh chunk.
            try sink.append(.ls, true, seg[0..len]);
            len = 0;
        }
        if (len != 0) {
            seg[len] = ' ';
            len += 1;
        }
        @memcpy(seg[len .. len + spec.name.len], spec.name);
        len += spec.name.len;
        if (value) |v| {
            seg[len] = '=';
            len += 1;
            @memcpy(seg[len .. len + v.len], v);
            len += v.len;
        }
    }
    // Final chunk closes the list (also covers the empty-set case).
    try sink.append(.ls, false, seg[0..len]);
}

fn emitCapList(negotiated: CapSet, available: CapSet, sink: *CapReplySink) DispatchError!void {
    const seg_max: usize = 400;
    var seg: [seg_max]u8 = undefined;
    var len: usize = 0;
    for (cap_specs) |spec| {
        if (!negotiated.contains(spec.id) or !available.contains(spec.id)) continue;

        const space_len: usize = if (len == 0) 0 else 1;
        if (len != 0 and len + space_len + spec.name.len > seg.len) {
            try sink.append(.list, true, seg[0..len]);
            len = 0;
        }
        if (len != 0) {
            seg[len] = ' ';
            len += 1;
        }
        @memcpy(seg[len .. len + spec.name.len], spec.name);
        len += spec.name.len;
    }
    try sink.append(.list, false, seg[0..len]);
}

fn applyCapRequest(negotiated: *CapSet, available: CapSet, raw_list_in: []const u8, sts_value: ?[]const u8, sasl_value: ?[]const u8, multiline_value: ?[]const u8) bool {
    var raw_list = std.mem.trim(u8, raw_list_in, " ");
    if (raw_list.len != 0 and raw_list[0] == ':') raw_list = raw_list[1..];
    var cursor: usize = 0;
    var saw_token = false;
    var changes = negotiated.*;

    while (cursor < raw_list.len) {
        cursor = skipSpaces(raw_list, cursor);
        if (cursor >= raw_list.len) break;

        const start = cursor;
        while (cursor < raw_list.len and raw_list[cursor] != ' ') : (cursor += 1) {}
        var token = raw_list[start..cursor];
        const remove = token.len != 0 and token[0] == '-';
        if (remove) token = token[1..];
        if (token.len == 0) return false;

        const eq_index = std.mem.indexOfScalar(u8, token, '=');
        const name = if (eq_index) |index| token[0..index] else token;
        const requested_value = if (eq_index) |index| token[index + 1 ..] else null;
        if (name.len == 0) return false;

        const spec = findCap(name) orelse return false;
        if (!available.contains(spec.id)) return false;
        if (!remove and !capRequestable(spec, sts_value, sasl_value)) return false;
        if (requested_value) |value| {
            if (value.len == 0) return false;
            const offered = capRequestValue(spec, sts_value, sasl_value, multiline_value) orelse return false;
            if (!capValueAllowed(offered, value)) return false;
        }
        if (remove) {
            changes.remove(spec.id);
        } else {
            changes.add(spec.id);
        }
        saw_token = true;
    }

    if (!saw_token) return false;
    negotiated.* = changes;
    return true;
}

fn capRequestable(spec: CapSpec, sts_value: ?[]const u8, sasl_value: ?[]const u8) bool {
    if (spec.requires_policy) return sts_value != null;
    if (spec.id == .sasl) return sasl_value != null;
    return true;
}

fn capRequestValue(spec: CapSpec, sts_value: ?[]const u8, sasl_value: ?[]const u8, multiline_value: ?[]const u8) ?[]const u8 {
    if (spec.requires_policy) return sts_value;
    if (spec.id == .sasl) return sasl_value;
    if (spec.id == .multiline) return multiline_value orelse spec.value_302;
    return spec.value_302;
}

fn capValueAllowed(offered: []const u8, requested: []const u8) bool {
    if (std.mem.eql(u8, offered, requested)) return true;

    var parts = std.mem.splitScalar(u8, offered, ',');
    while (parts.next()) |part| {
        if (std.mem.eql(u8, part, requested)) return true;
    }
    return false;
}

fn findCap(name: []const u8) ?CapSpec {
    for (cap_specs) |spec| {
        if (std.mem.eql(u8, spec.name, name)) return spec;
    }
    return null;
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

/// Scan a `key=value;key2=value2` tag segment for `label`, unescaping its value
/// into `out` per the IRCv3 message-tags value escape rules. Returns the
/// unescaped label slice, or null when absent, empty, or too long to retain.
fn captureLabel(tags: []const u8, out: []u8) ?[]const u8 {
    var cursor: usize = 0;
    while (cursor < tags.len) {
        const seg_end = std.mem.indexOfScalarPos(u8, tags, cursor, ';') orelse tags.len;
        const item = tags[cursor..seg_end];
        const eq = std.mem.indexOfScalar(u8, item, '=');
        const key = if (eq) |i| item[0..i] else item;
        if (std.mem.eql(u8, key, "label")) {
            const raw = if (eq) |i| item[i + 1 ..] else "";
            return unescapeTagValue(raw, out);
        }
        cursor = if (seg_end < tags.len) seg_end + 1 else tags.len;
    }
    return null;
}

/// Unescape an IRCv3 tag value (`\:`->`;`, `\s`->space, `\\`->`\`, `\r`, `\n`)
/// into `out`. Returns null if the result is empty or would exceed `out`.
fn unescapeTagValue(raw: []const u8, out: []u8) ?[]const u8 {
    var len: usize = 0;
    var i: usize = 0;
    while (i < raw.len) : (i += 1) {
        var ch = raw[i];
        if (ch == '\\' and i + 1 < raw.len) {
            i += 1;
            ch = switch (raw[i]) {
                ':' => ';',
                's' => ' ',
                'r' => '\r',
                'n' => '\n',
                '\\' => '\\',
                else => raw[i],
            };
        } else if (ch == '\\') {
            // Trailing lone backslash: dropped per the spec.
            break;
        }
        if (len >= out.len) return null;
        out[len] = ch;
        len += 1;
    }
    if (len == 0) return null;
    return out[0..len];
}

pub const LoginThrottleHook = struct {
    ptr: *anyopaque,
    lockedFn: *const fn (ptr: *anyopaque, session: *const ClientSession, account: []const u8) bool,
    recordFailureFn: *const fn (ptr: *anyopaque, session: *const ClientSession, account: []const u8) void,
    recordSuccessFn: *const fn (ptr: *anyopaque, session: *const ClientSession, account: []const u8) void,

    pub fn locked(self: LoginThrottleHook, session: *const ClientSession, account: []const u8) bool {
        return self.lockedFn(self.ptr, session, account);
    }
    pub fn recordFailure(self: LoginThrottleHook, session: *const ClientSession, account: []const u8) void {
        self.recordFailureFn(self.ptr, session, account);
    }
    pub fn recordSuccess(self: LoginThrottleHook, session: *const ClientSession, account: []const u8) void {
        self.recordSuccessFn(self.ptr, session, account);
    }
};

/// Authoritative registration flags for local dispatch; `Client.registration`
/// is a compatibility mirror kept in sync for component-facing state.
pub const RegistrationState = struct {
    pass_seen: bool = false,
    nick_seen: bool = false,
    user_seen: bool = false,
    registered: bool = false,
};

/// Optional login-audit callback. Null keeps dispatch tests unchanged.
/// The hook must not fail SASL: a store error is the callback's problem.
pub const LoginAuditHook = struct {
    ptr: *anyopaque,
    record: *const fn (
        ptr: *anyopaque,
        session: *ClientSession,
        account: []const u8,
        mechanism: sasl.Mechanism,
        tls: bool,
        certfp: []const u8,
    ) void,
};

/// Per-local-client dispatch state.
pub const ClientSession = struct {
    client: Client = .{},
    registration: RegistrationState = .{},
    /// When set, NICK+USER must not emit 001. The live server clears it after
    /// the challenge ladder admits the connection. Admission is not an account.
    challenge_hold: bool = false,
    cap: CapSession = .{},

    /// SASL mechanism awaiting its credentials line (null = none selected).
    sasl_pending: ?sasl.Mechanism = null,
    /// Injected PLAIN verifier. The live server sets this to a services-backed
    /// checker; left null (e.g. no account store yet) SASL PLAIN fails closed.
    sasl_plain: ?sasl.PlainChecker = null,
    /// PLAIN and SCRAM may be advertised and completed. The live server sets
    /// this false on a plaintext accept. Dispatch tests leave the default.
    password_sasl_allowed: bool = true,
    /// Injected EXTERNAL verifier (account ←→ TLS certfp). Null fails closed.
    sasl_external: ?sasl_mechrouter.ExternalLookup = null,
    /// Injected SCRAM-SHA-256 credential lookup. Null fails closed.
    sasl_scram256: ?sasl_mechrouter.Scram256Lookup = null,
    /// Injected SCRAM-SHA-512 credential lookup. Null fails closed. Set from the
    /// same SCRAM store as `sasl_scram256`; advertised/served only when both this
    /// callback and the per-connection server nonce are present.
    sasl_scram512: ?sasl_mechrouter.Scram512Lookup = null,
    /// Injected SESSION-TOKEN verifier. Null fails closed.
    sasl_session_token: ?sasl_mechrouter.SessionTokenLookup = null,
    /// Injected OAUTHBEARER verifier. Null fails closed.
    sasl_oauthbearer: ?sasl_mechrouter.OAuthBearerLookup = null,
    /// Injected TOTP second-factor gate: reports whether an account has active
    /// 2FA. The live server backs it with the persisted enrollment store; null
    /// means no gate (2FA never required, e.g. no account store). A knowledge-
    /// factor SASL success (PLAIN/SCRAM) for a 2FA-active account is refused —
    /// the user must complete the second factor via IDENTIFY.
    sasl_totp_gate: ?sasl.TotpGate = null,
    /// Injected SCRAM credential-rotation gate: re-checks, at SASL success,
    /// that the account's durable SCRAM verifier still matches the exact
    /// verifier the exchange proved against. Null = no checker installed
    /// (e.g. unit fixtures); the live server always installs it with SASL.
    sasl_scram_gate: ?sasl.ScramCredentialGate = null,
    /// Fingerprint of the SCRAM verifier bound at the current login, retained
    /// for audit/extban-style identity checks. Cleared on every login change.
    sasl_scram_fingerprint: ?sasl.ScramCredentialFingerprint = null,
    /// Injected account-status gate: reports whether the just-authenticated
    /// account is SUSPENDED or FORBIDDEN. Consulted at SASL success for every
    /// non-guest mechanism so SCRAM / OAUTHBEARER cannot bind a locked account —
    /// their verifiers never consult account status. Null = no gate (e.g. no
    /// account store, where a registered account cannot exist to succeed anyway).
    sasl_account_gate: ?sasl.AccountStatusGate = null,
    /// Registered-account lookup for default-closed OAUTHBEARER binding.
    sasl_account_known: ?sasl.AccountKnownGate = null,
    /// Config gate for SASL ANONYMOUS. Default false.
    sasl_allow_anonymous: bool = false,
    sasl_oauth_auto_provision: bool = false,
    /// Effective maximum decoded SASL message bytes for this session. The router
    /// has a compile-time hard cap; config may lower it for stricter deployments.
    sasl_decode_max_bytes: usize = sasl_mechrouter.MAX_RAW_MESSAGE,
    /// Per-session SASL mechanism router. Lazily initialized on the first
    /// AUTHENTICATE <mech> line so the heavy fixed buffers cost nothing for
    /// connections that never authenticate. Reset to null on abort/failure so a
    /// re-auth always starts from a clean exchange.
    sasl_router: ?sasl_mechrouter.Router = null,
    /// Hex-encoded TLS client-certificate fingerprint, set at accept when the
    /// connection presents a client cert. Drives SASL EXTERNAL; null = no cert.
    tls_certfp: ?[]const u8 = null,
    /// TLS 1.3 exporter bytes for SCRAM-SHA-512-PLUS channel binding. Null on
    /// plaintext, pre-handshake, or exporter failure.
    tls_exporter: ?[scram512_server.tls_exporter_len]u8 = null,
    /// IANA name of the negotiated TLS cipher suite (e.g.
    /// "TLS_AES_128_GCM_SHA256"), captured when the handshake completes. Points
    /// at a static string table, so no per-connection backing is needed; null on
    /// plaintext connections. Surfaced in the WHOIS 671 (RPL_WHOISSECURE) text.
    tls_cipher: ?[]const u8 = null,
    /// Server nonce for SCRAM challenges. Borrowed for the router's lifetime; the
    /// live server points this at `sasl_server_nonce_buf` via setSaslServerNonce.
    sasl_server_nonce: []const u8 = "",
    /// Stable per-connection backing for `sasl_server_nonce` (hex CSPRNG output).
    sasl_server_nonce_buf: [32]u8 = undefined,
    account_store: FixedString(MAX_ACCOUNT_BYTES) = .{},
    logged_in: bool = false,
    /// True only for default-off SASL ANONYMOUS. Guests complete SASL but never
    /// become a registered services account and never receive account privileges.
    sasl_guest: bool = false,
    /// True only when the most recent SASL account login came from a local
    /// verifier that may map to configured oper bindings.
    sasl_oper_elevation_allowed: bool = false,
    /// How this process authenticated the current account. Runtime only: not
    /// part of the Helix snapshot. A successor that did not observe the factor
    /// keeps `.none`, and a step-up account then fails closed for operator
    /// elevation. `loginAs` clears it; the caller sets the new factor after.
    auth_factor: SessionAuthFactor = .none,
    /// Set after a non-token SASL success so the server services command surface
    /// can issue and deliver a fresh session token once the live connection layer
    /// regains control.
    sasl_issue_session_token: bool = false,
    /// Set by the live server when account services are attached. Dispatch
    /// calls it after a non-guest SASL success. Password checks stay silent.
    login_audit: ?LoginAuditHook = null,
    /// Set by the live server to enforce login rate-limiting on SASL AUTHENTICATE.
    login_throttle: ?LoginThrottleHook = null,

    /// Real peer host/IP captured at accept (never shown to other users once a
    /// cloak/vhost is set). `host_store` is the *visible* host: the auto-cloak of
    /// the real host, or a VHOST/CHGHOST override. An empty visible host falls
    /// back to the real host, and an empty real host falls back to the caller's
    /// default at the prefix-building site.
    real_host_store: FixedString(MAX_HOST_BYTES) = .{},
    host_store: FixedString(MAX_HOST_BYTES) = .{},

    /// AWAY state (RFC 1459 / IRCv3 away-notify). `away_active` gates whether
    /// `away_store` holds a live message; cleared by a parameterless AWAY.
    away_store: FixedString(MAX_AWAY_BYTES) = .{},
    away_active: bool = false,
    /// Set once the client completes a successful OPER. Gates oper-only commands
    /// (WALLOPS, REHASH, KILL, ...) and the RPL_WHOISOPERATOR line.
    is_oper: bool = false,
    /// The granted operator privilege set + class name, captured at elevation.
    /// Empty for non-opers. Handlers gate sensitive actions on specific
    /// privileges via `hasPriv`; the registry still gates the coarse oper flag.
    oper_priv: oper.OperPrivileges = .{},
    oper_class_store: FixedString(MAX_CLASS_BYTES) = .{},
    /// Optional custom operator title (e.g. "Network Guardian"), shown in WHOIS.
    oper_title_store: FixedString(MAX_OPER_TITLE_BYTES) = .{},
    /// Source of the current operator projection. This is never serialized as
    /// session authority; Helix successors must recompute it from live policy.
    oper_provenance: oper_session_provenance.Provenance = .none,
    /// Quarantined by a Warden `quarantine` action: the client stays connected
    /// but may not JOIN channels or send PRIVMSG/NOTICE (network silence / SHUN).
    restricted: bool = false,
    /// User modes (+i invisible, +B bot, ...). Set via MODE on the own nick.
    umodes: usermode.UmodeSet = .{},
    /// IRCX Event Spine subscription mask. WALLOPS/SNOMASK/oper notices are
    /// delivered as typed events to sessions subscribed to the matching category
    /// (replacing the legacy +w umode). Opers are subscribed on OPER.
    event_mask: event_spine.CategoryMask = .{},
    /// Minimum Event Spine severity this session wants delivered. Events whose
    /// severity ranks below this are filtered out (the severity enum is ordered
    /// low→high: debug<info<notice<warn<error<critical). Default `.debug` shows
    /// everything, so this is a pure opt-in narrowing on top of the category mask.
    event_min_severity: event_spine.EventSeverity = .debug,
    /// Per-category Event Spine subject-glob scope, indexed by
    /// `@intFromEnum(EventCategory)`. An empty mask (`len == 0`) means the wildcard
    /// `*` — match every subject for that category, which is the default and keeps
    /// pure category-only subscriptions (the historic behavior) unchanged. A
    /// non-empty mask narrows delivery: an event of category C reaches this session
    /// only when its subject glob-matches `event_subject_masks[@intFromEnum(C)]`
    /// (per-event-type subject masks, one entry per category). Owned
    /// in-struct (FixedString), so there is nothing to free on clear/deinit.
    event_subject_masks: [EVENT_CATEGORY_COUNT]FixedString(MAX_EVENT_MASK_BYTES) = @splat(.{}),
    /// IRCX EVENT subscriptions in IRCX wire terms. This state is separate from
    /// the daemon-native Event Spine category mask so `EVENT ADD CHANNEL`, `LIST`,
    /// duplicate checks, and missing-subscription errors follow the established
    /// IRCX EVENT semantics even when an operator is already subscribed to daemon
    /// oper notices.
    ircx_event_mask: event_spine.IrcxEventMask = .{},
    ircx_event_subject_masks: [event_spine.IRCX_EVENT_TYPE_COUNT]FixedString(MAX_EVENT_MASK_BYTES) = @splat(.{}),

    pub fn init() ClientSession {
        return .{};
    }

    /// Restrict CAP to behavior this connection's runtime actually provides.
    /// Call before the first CAP LS. A later restriction also revokes caps that
    /// were negotiated under a broader policy, including the client mirror.
    pub fn setAvailableCapabilities(self: *ClientSession, ids: []const CapId) void {
        var available = CapSet{};
        for (ids) |id| available.add(id);
        self.cap.available = available;
        self.cap.limited_runtime = true;
        self.cap.negotiated.bits &= available.bits;
        syncCapState(self);
    }

    /// Private reporting is advertised only for TLS sessions on a configured node.
    pub fn setCommunityReportingAvailable(self: *ClientSession, enabled: bool) void {
        if (enabled) {
            self.cap.available.add(.onyx_report);
        } else {
            self.cap.available.remove(.onyx_report);
            self.cap.negotiated.remove(.onyx_report);
        }
    }

    /// The client's AWAY message, or null when not marked away.
    pub fn awayMessage(self: *const ClientSession) ?[]const u8 {
        return if (self.away_active) self.away_store.slice() else null;
    }

    /// Mark the client away with `text`, truncating to the buffer if needed.
    pub fn setAway(self: *ClientSession, text: []const u8) void {
        const n = @min(text.len, self.away_store.bytes.len);
        @memcpy(self.away_store.bytes[0..n], text[0..n]);
        self.away_store.len = n;
        self.away_active = true;
    }

    /// Clear any away state (parameterless AWAY).
    pub fn clearAway(self: *ClientSession) void {
        self.away_store.len = 0;
        self.away_active = false;
    }

    /// Replace the client's realname (IRCv3 SETNAME). Rejects control bytes and
    /// over-length values via the underlying FixedString validation.
    pub fn setRealname(self: *ClientSession, value: []const u8) DispatchError!void {
        try self.client.identity.realname.set(value);
    }

    /// Replace the client's nick (registered NICK change). Validation/collision
    /// is the caller's responsibility; this only rewrites the inline buffer.
    pub fn setNick(self: *ClientSession, value: []const u8) DispatchError!void {
        try self.client.identity.nick.set(value);
    }

    /// Whether the client has completed OPER authentication.
    pub fn isOper(self: *const ClientSession) bool {
        return self.is_oper;
    }

    /// Current operator authority source. A value of `.none` is the only
    /// non-authoritative state and is restored by every account lifecycle
    /// transition that clears operator status.
    pub fn operProvenance(self: *const ClientSession) oper_session_provenance.Provenance {
        return self.oper_provenance;
    }

    /// Whether this operator holds a specific privilege. Non-opers never do.
    pub fn hasPriv(self: *const ClientSession, privilege: oper.Privilege) bool {
        return self.is_oper and self.oper_priv.has(privilege);
    }

    /// Whether this operator is a network administrator (server_admin).
    pub fn isAdmin(self: *const ClientSession) bool {
        return self.hasPriv(.server_admin);
    }

    /// The operator class name (empty for non-opers).
    pub fn operClass(self: *const ClientSession) []const u8 {
        return self.oper_class_store.slice();
    }

    /// The custom operator title, or empty when none is configured.
    pub fn operTitle(self: *const ClientSession) []const u8 {
        return self.oper_title_store.slice();
    }

    fn setOperProjection(
        self: *ClientSession,
        privileges: oper.OperPrivileges,
        class_name: []const u8,
        title: []const u8,
        provenance: oper_session_provenance.Provenance,
    ) void {
        self.is_oper = true;
        self.oper_priv = privileges;
        self.oper_class_store.set(class_name[0..@min(class_name.len, MAX_CLASS_BYTES)]) catch {};
        self.oper_title_store.set(title[0..@min(title.len, MAX_OPER_TITLE_BYTES)]) catch {};
        self.oper_provenance = provenance;
        // Network administrators carry the server-managed +a umode automatically:
        // the server_admin privilege is what `isAdmin()` keys on, so the visible
        // mode tracks it (set on elevation, cleared on logout below).
        if (privileges.has(.server_admin)) {
            self.umodes.add(.admin);
        } else {
            self.umodes.remove(.admin);
        }
    }

    fn applyProjectionVisitor(
        ctx: *anyopaque,
        data: oper_session_provenance.ProjectionData,
    ) void {
        const self: *ClientSession = @ptrCast(@alignCast(ctx));
        const authenticated_account = self.account() orelse {
            self.clearOper();
            return;
        };
        if (!std.mem.eql(u8, authenticated_account, data.account())) {
            self.clearOper();
            return;
        }
        self.setOperProjection(data.privileges, data.className(), data.titleText(), data.provenance);
    }

    fn clearProjectionVisitor(ctx: *anyopaque, _: oper_session_provenance.ClearReason) void {
        const self: *ClientSession = @ptrCast(@alignCast(ctx));
        self.clearOper();
    }

    fn unavailableProjectionVisitor(ctx: *anyopaque) void {
        const self: *ClientSession = @ptrCast(@alignCast(ctx));
        self.clearOper();
    }

    /// Reconcile and apply authority through a synchronous visitor. No
    /// replacement/projection value escapes this call, and the callback
    /// re-verifies the exact signed OCG2 bytes/current registry before touching
    /// session state.
    pub fn reconcileOperAuthority(
        self: *ClientSession,
        configured_binding: ?oper_session_provenance.ConfiguredLocalBinding,
        durable: oper_session_provenance.DurableOperLookup,
        now_ms: u64,
    ) oper_session_provenance.ReconcileOutcome {
        return oper_session_provenance.reconcile(.{
            .current = self.oper_provenance,
            .authenticated_account = self.account(),
            .configured_binding = configured_binding,
            .durable = durable,
            .now_ms = now_ms,
        }, .{
            .context = self,
            .apply = applyProjectionVisitor,
            .clear = clearProjectionVisitor,
            .unavailable = unavailableProjectionVisitor,
        });
    }

    /// Drop operator status. Because oper is SASL-account-derived, ending the
    /// account login that granted it must also revoke +o, the privilege set,
    /// class/title, and the oper-notice event subscriptions.
    pub fn clearOper(self: *ClientSession) void {
        self.is_oper = false;
        self.oper_priv = .{};
        self.oper_class_store = .{};
        self.oper_title_store = .{};
        self.oper_provenance = .none;
        self.event_mask = .{};
        self.clearEventSubjectMasks();
        self.clearIrcxEventSubscriptions();
        self.umodes.remove(.admin);
        self.umodes.remove(.override);
    }

    /// Whether the client is quarantined (Warden quarantine / SHUN): connected
    /// but barred from JOIN and PRIVMSG/NOTICE.
    pub fn isRestricted(self: *const ClientSession) bool {
        return self.restricted;
    }

    /// Set or clear the quarantine restriction.
    pub fn setRestricted(self: *ClientSession, on: bool) void {
        self.restricted = on;
    }

    /// Set or clear a user mode. Returns true if the set changed.
    pub fn setUmode(self: *ClientSession, mode: usermode.UserMode, on: bool) bool {
        const before = self.umodes.contains(mode);
        if (on) self.umodes.add(mode) else self.umodes.remove(mode);
        return before != on;
    }

    pub fn hasUmode(self: *const ClientSession, mode: usermode.UserMode) bool {
        return self.umodes.contains(mode);
    }

    /// Whether the client flagged itself a bot (+B / IRCv3 bot-mode).
    pub fn isBot(self: *const ClientSession) bool {
        return self.umodes.contains(.bot);
    }

    /// Whether the session is subscribed to an Event Spine category (oper notices).
    pub fn subscribesTo(self: *const ClientSession, category: event_spine.EventCategory) bool {
        return self.event_mask.contains(category);
    }

    /// Replace the session's Event Spine subscription mask.
    pub fn setEventMask(self: *ClientSession, mask: event_spine.CategoryMask) void {
        self.event_mask = mask;
    }

    /// The session's minimum wanted Event Spine severity (default `.debug`).
    pub fn eventMinSeverity(self: *const ClientSession) event_spine.EventSeverity {
        return self.event_min_severity;
    }

    /// Set the minimum Event Spine severity delivered to this session.
    pub fn setEventMinSeverity(self: *ClientSession, sev: event_spine.EventSeverity) void {
        self.event_min_severity = sev;
    }

    /// True when `sev` meets the session's minimum-severity threshold. Routed
    /// through `EventSeverity.atLeast` so the ordinal ordering has one owner.
    pub fn severityWanted(self: *const ClientSession, sev: event_spine.EventSeverity) bool {
        return sev.atLeast(self.event_min_severity);
    }

    /// The subject-glob scope for `category`, or `*` when none is set. Returns
    /// `*` (match-all) whenever the stored mask is empty, so a plain category-only
    /// subscription behaves exactly as before this feature existed.
    pub fn eventSubjectMask(self: *const ClientSession, category: event_spine.EventCategory) []const u8 {
        const stored = self.event_subject_masks[@backingInt(category)].slice();
        return if (stored.len == 0) "*" else stored;
    }

    /// Scope `category` to events whose subject glob-matches `mask`. An empty or
    /// `*` mask resets to match-all. Over-length/control-byte masks are rejected
    /// (the caller surfaces the error); on rejection the prior mask is unchanged.
    pub fn setEventSubjectMask(self: *ClientSession, category: event_spine.EventCategory, mask: []const u8) DispatchError!void {
        const slot = &self.event_subject_masks[@backingInt(category)];
        if (mask.len == 0 or (mask.len == 1 and mask[0] == '*')) {
            slot.len = 0;
            return;
        }
        try slot.set(mask);
    }

    /// Reset `category`'s subject scope back to the wildcard `*` (match-all).
    pub fn clearEventSubjectMask(self: *ClientSession, category: event_spine.EventCategory) void {
        self.event_subject_masks[@backingInt(category)].len = 0;
    }

    /// Reset every category's subject scope to `*`. Used on CLEAR and oper logout.
    pub fn clearEventSubjectMasks(self: *ClientSession) void {
        for (&self.event_subject_masks) |*slot| slot.len = 0;
    }

    pub fn subscribesToIrcxEvent(self: *const ClientSession, typ: event_spine.IrcxEventType) bool {
        return self.ircx_event_mask.contains(typ);
    }

    pub fn hasIrcxEventSubscriptions(self: *const ClientSession) bool {
        return !self.ircx_event_mask.isEmpty();
    }

    pub fn ircxEventSubjectMask(self: *const ClientSession, typ: event_spine.IrcxEventType) []const u8 {
        const stored = self.ircx_event_subject_masks[@backingInt(typ)].slice();
        return if (stored.len == 0) "*" else stored;
    }

    pub fn setIrcxEventSubscription(self: *ClientSession, typ: event_spine.IrcxEventType, mask: []const u8) DispatchError!void {
        try self.setIrcxEventSubjectMask(typ, mask);
        self.ircx_event_mask.add(typ);
    }

    pub fn clearIrcxEventSubscription(self: *ClientSession, typ: event_spine.IrcxEventType) bool {
        if (!self.ircx_event_mask.contains(typ)) return false;
        self.ircx_event_mask.remove(typ);
        self.clearIrcxEventSubjectMask(typ);
        return true;
    }

    pub fn clearIrcxEventSubscriptions(self: *ClientSession) void {
        self.ircx_event_mask = .{};
        for (&self.ircx_event_subject_masks) |*slot| slot.len = 0;
    }

    pub fn setIrcxEventSubjectMask(self: *ClientSession, typ: event_spine.IrcxEventType, mask: []const u8) DispatchError!void {
        const slot = &self.ircx_event_subject_masks[@backingInt(typ)];
        if (mask.len == 0 or (mask.len == 1 and mask[0] == '*')) {
            slot.len = 0;
            return;
        }
        try slot.set(mask);
    }

    pub fn clearIrcxEventSubjectMask(self: *ClientSession, typ: event_spine.IrcxEventType) void {
        self.ircx_event_subject_masks[@backingInt(typ)].len = 0;
    }

    /// Render active user modes as "+iB" into `out` (caller-owned, >= 32 bytes
    /// to hold '+', the derived 'o', and every catalog letter).
    pub fn umodeString(self: *const ClientSession, out: []u8) []const u8 {
        var n: usize = 0;
        if (n < out.len) {
            out[n] = '+';
            n += 1;
        }
        // +o operator: derived from is_oper (set by OPER, not client-settable).
        if (self.is_oper and n < out.len) {
            out[n] = 'o';
            n += 1;
        }
        // Catalog-driven so display always matches the parser's letters and
        // every settable mode (R/p/Q/H included) round-trips. The catalog is the
        // single source of truth for user-mode letters.
        for (usermode.default_specs) |spec| {
            if (self.umodes.contains(spec.mode) and n < out.len) {
                out[n] = spec.letter;
                n += 1;
            }
        }
        return out[0..n];
    }

    /// Authenticated account name, or null when not logged in (SASL).
    pub fn account(self: *const ClientSession) ?[]const u8 {
        return if (self.logged_in) self.account_store.slice() else null;
    }

    /// Mark the session logged in as `account` (callers should pass the canonical
    /// lowercased form). Truncates to the account-name capacity.
    pub fn loginAs(self: *ClientSession, account_name: []const u8) void {
        // An account switch or re-authentication cannot carry authority from
        // the previous identity. Reconciliation may apply a fresh grant after
        // this transition returns.
        self.clearOper();
        self.account_store.set(account_name) catch {
            // Over-capacity: store the prefix that fits rather than failing login.
            self.account_store.set(account_name[0..@min(account_name.len, MAX_ACCOUNT_BYTES)]) catch return;
        };
        self.logged_in = true;
        self.sasl_guest = false;
        self.sasl_oper_elevation_allowed = false;
        self.auth_factor = .none;
        self.sasl_scram_fingerprint = null;
        // Server-managed +r: a logged-in identity is "registered". Set here so SASL,
        // IDENTIFY, REGISTER, EXTERNAL, and session restore all surface it uniformly.
        self.umodes.add(.registered);
    }

    /// Record a non-privileged guest identity for SASL ANONYMOUS. This completes
    /// the SASL exchange but deliberately leaves account() null and +r unset.
    pub fn loginGuest(self: *ClientSession, guest_name: []const u8) void {
        self.clearOper();
        self.account_store.set(guest_name) catch {
            self.account_store.set(guest_name[0..@min(guest_name.len, MAX_ACCOUNT_BYTES)]) catch return;
        };
        self.logged_in = false;
        self.sasl_guest = true;
        self.sasl_oper_elevation_allowed = false;
        self.auth_factor = .none;
        self.sasl_scram_fingerprint = null;
        self.umodes.remove(.registered);
    }

    pub fn logout(self: *ClientSession) void {
        self.clearOper();
        self.logged_in = false;
        self.sasl_guest = false;
        self.sasl_oper_elevation_allowed = false;
        self.auth_factor = .none;
        self.sasl_scram_fingerprint = null;
        self.sasl_issue_session_token = false;
        self.account_store.len = 0;
        self.umodes.remove(.registered);
    }

    pub fn registered(self: ClientSession) bool {
        return self.registration.registered;
    }

    /// Capture this session's carry-over state for a Helix UPGRADE. The returned
    /// snapshot borrows the session's inline buffers (valid until the session is
    /// next mutated); callers serialize it immediately via session_snapshot.encode.
    pub fn snapshot(self: *const ClientSession) session_snapshot.Snapshot {
        return .{
            .nick = self.client.identity.nick.slice(),
            .realname = self.client.identity.realname.slice(),
            .account = self.account_store.slice(),
            .real_host = self.real_host_store.slice(),
            .host = self.host_store.slice(),
            .away = self.away_store.slice(),
            // The USER ident (or account/"user" fallback), so it survives a
            // Helix UPGRADE instead of resetting to "user" on the successor.
            .username = self.username(),
            .logged_in = self.logged_in,
            .away_active = self.away_active,
            .is_oper = self.is_oper,
            // Keep decoding/encoding the historical oper grant block for rolling
            // compatibility. The successor treats it as profile history only and
            // clears it until live authority reconciliation succeeds.
            .oper_priv_bits = self.oper_priv.toBits(),
            .oper_class = self.operClass(),
            .oper_title = self.operTitle(),
            // Carry the user-mode bitset so client-set modes (+i/+g/+R/...)
            // survive the upgrade; server-managed bits are re-derived on
            // restore by the normal login/oper paths.
            .umode_bits = self.umodes.bits,
        };
    }

    /// Reconstruct a carried-over session from its snapshot (successor side). A
    /// restored session is registered by definition — only registered clients are
    /// snapshotted. Best-effort: a field that fails validation is left empty.
    pub fn restore(self: *ClientSession, snap: session_snapshot.Snapshot) void {
        // Restore the carried user-mode bitset FIRST, then let loginAs/logout
        // re-assert +r. A pre-v4 snapshot carries 0 — exactly the historical
        // start-empty behavior (client-set modes were reset).
        self.umodes = .{ .bits = snap.umode_bits };
        self.client.identity.nick.set(snap.nick) catch {
            self.client.identity.nick.len = 0;
        };
        self.client.identity.realname.set(snap.realname) catch {
            self.client.identity.realname.len = 0;
        };
        // Restore the USER ident so a migrated/reclaimed session keeps it instead
        // of falling back to the account/"user" default. Empty for a pre-username
        // snapshot, which leaves the fallback in place.
        self.client.identity.uid.set(snap.username) catch {
            self.client.identity.uid.len = 0;
        };
        self.real_host_store.set(snap.real_host) catch {
            self.real_host_store.len = 0;
        };
        self.host_store.set(snap.host) catch {
            self.host_store.len = 0;
        };
        if (snap.logged_in and snap.account.len > 0) self.loginAs(snap.account) else self.logout();
        if (snap.away_active) self.setAway(snap.away) else self.clearAway();
        // A carried oper block is profile history, never successor authority.
        // It has no provenance and may come from an older binary, so trusting it
        // as configured-local would launder OCG2/legacy state across Helix. Keep
        // the append-only wire block decodable, but require live reconciliation
        // to reapply any current local or durable grant.
        _ = snap.is_oper;
        _ = snap.oper_priv_bits;
        _ = snap.oper_class;
        _ = snap.oper_title;
        self.clearOper();
        // Re-enable the negotiated IRCv3 caps carried across the UPGRADE (by name),
        // so echo-message and friends keep working without a client reconnect.
        self.restoreNegotiatedCaps(snap.caps);
        self.registration.registered = true;
    }

    pub fn displayName(self: *const ClientSession) []const u8 {
        const nick = self.client.identity.nick.slice();
        return if (nick.len == 0) "*" else nick;
    }

    /// The client's username (from USER). When absent — e.g. a session reclaimed
    /// across the mesh, whose transfer snapshot doesn't carry the USER ident —
    /// surface the account name for a logged-in client (a meaningful ident)
    /// instead of the bare "user" default; only a true guest shows "user".
    pub fn username(self: *const ClientSession) []const u8 {
        const u = self.client.identity.uid.slice();
        if (u.len != 0) return u;
        if (self.account()) |acct| {
            if (acct.len != 0) return acct;
        }
        return "user";
    }

    /// The client's realname (from USER), or the nick if unset.
    pub fn realname(self: *const ClientSession) []const u8 {
        const r = self.client.identity.realname.slice();
        return if (r.len == 0) self.displayName() else r;
    }

    /// The client's *visible* host: the cloak/vhost if set, else the real host.
    /// Returns "" when neither is known (caller substitutes a default).
    pub fn host(self: *const ClientSession) []const u8 {
        const v = self.host_store.slice();
        if (v.len != 0) return v;
        return self.real_host_store.slice();
    }

    /// The client's real (uncloaked) host/IP, or "" if not captured. Oper-only
    /// surfaces (OPERSPY/WHOIS for opers) may show this.
    pub fn realHost(self: *const ClientSession) []const u8 {
        return self.real_host_store.slice();
    }

    /// Record the real peer host/IP (set once at accept). Truncates to capacity.
    pub fn setRealHost(self: *ClientSession, value: []const u8) void {
        self.real_host_store.set(value) catch {
            self.real_host_store.set(value[0..@min(value.len, MAX_HOST_BYTES)]) catch return;
        };
    }

    /// Set the visible host (auto-cloak result, or VHOST/CHGHOST override).
    pub fn setVisibleHost(self: *ClientSession, value: []const u8) void {
        self.host_store.set(value) catch {
            self.host_store.set(value[0..@min(value.len, MAX_HOST_BYTES)]) catch return;
        };
    }

    /// Whether this client negotiated `id` via CAP. Lets the message path apply
    /// per-recipient IRCv3 behavior (echo-message, extended-join, ...).
    pub fn hasCap(self: *const ClientSession, id: CapId) bool {
        return self.cap.available.contains(id) and self.cap.negotiated.contains(id);
    }

    /// Force-enable a negotiated cap (used by the server's internal SASL grant
    /// and by tests; normal clients arrive here via CAP REQ).
    pub fn addCap(self: *ClientSession, id: CapId) void {
        if (self.cap.available.contains(id)) self.cap.negotiated.add(id);
    }

    /// Render the negotiated CAP set into `buf` as a space-separated name list
    /// (e.g. "echo-message server-time sasl"), returning the used slice. Carried
    /// across a Helix UPGRADE BY NAME so the set stays correct even when an upgrade
    /// shifts CapId bit positions. `buf` should be `max_cap_names_len`; anything
    /// that would overflow is dropped (the buffer is sized to never overflow).
    pub fn renderNegotiatedCaps(self: *const ClientSession, buf: []u8) []const u8 {
        var w: usize = 0;
        for (cap_specs) |spec| {
            if (!self.hasCap(spec.id)) continue;
            const sep: usize = if (w == 0) 0 else 1;
            if (w + sep + spec.name.len > buf.len) break;
            if (sep == 1) {
                buf[w] = ' ';
                w += 1;
            }
            @memcpy(buf[w .. w + spec.name.len], spec.name);
            w += spec.name.len;
        }
        return buf[0..w];
    }

    /// Restore the negotiated CAP set from a space-separated name list (the inverse
    /// of `renderNegotiatedCaps`). Unknown names are skipped — a cap the successor
    /// build no longer defines is dropped rather than mis-mapped. Called from
    /// `restore` when adopting a session across a Helix UPGRADE.
    pub fn restoreNegotiatedCaps(self: *ClientSession, names: []const u8) void {
        var it = std.mem.tokenizeScalar(u8, names, ' ');
        while (it.next()) |name| {
            if (capIdFromName(name)) |id| self.addCap(id);
        }
    }

    /// Point `sasl_server_nonce` at a stable per-connection copy of `nonce`
    /// (the server supplies fresh CSPRNG hex at accept). Truncated to the buffer.
    pub fn setSaslServerNonce(self: *ClientSession, nonce: []const u8) void {
        const n = @min(nonce.len, self.sasl_server_nonce_buf.len);
        @memcpy(self.sasl_server_nonce_buf[0..n], nonce[0..n]);
        self.sasl_server_nonce = self.sasl_server_nonce_buf[0..n];
    }

    /// Operator-facing STS enable: store the formatted wire value so the `sts`
    /// cap is advertised on the next CAP LS. This is the single flip that breaks
    /// the default-off invariant, and the server/config layer calls it only
    /// after a TLS listener is live. `wire_value` is the `sts=` value WITHOUT the
    /// name (e.g. "duration=2592000,port=6697"); build it with
    /// `sts_policy.writeCapValue(policy, .combined, ..)`.
    pub fn enableSts(self: *ClientSession, wire_value: []const u8) error{OutputTooSmall}!void {
        if (wire_value.len > self.cap.sts.value_buf.len) return error.OutputTooSmall;
        @memcpy(self.cap.sts.value_buf[0..wire_value.len], wire_value);
        self.cap.sts.value_len = wire_value.len;
        self.cap.sts.enabled = true;
    }

    /// Disable STS advertisement (policy removal / TLS listener taken down).
    pub fn disableSts(self: *ClientSession) void {
        self.cap.sts.enabled = false;
        self.cap.sts.value_len = 0;
    }

    /// Configure the advertised draft/multiline limits for this session. The
    /// server calls this from accepted-connection setup after TOML projection.
    pub fn configureMultiline(self: *ClientSession, max_bytes: usize, max_lines: usize) error{OutputTooSmall}!void {
        const wire = std.fmt.bufPrint(&self.cap.multiline_value_buf, "max-bytes={d},max-lines={d}", .{ max_bytes, max_lines }) catch return error.OutputTooSmall;
        self.cap.multiline_value_len = wire.len;
    }
};

fn passwordMechEnabled(session: *const ClientSession, configured: bool) bool {
    return configured and session.password_sasl_allowed;
}

fn writeSaslCapValue(session: *const ClientSession, out: []u8) ?[]const u8 {
    var len: usize = 0;
    appendSaslMechanism(out, &len, passwordMechEnabled(session, session.sasl_plain != null), "PLAIN") catch return null;
    appendSaslMechanism(out, &len, session.sasl_external != null, "EXTERNAL") catch return null;
    appendSaslMechanism(out, &len, passwordMechEnabled(session, session.sasl_scram256 != null and session.sasl_server_nonce.len != 0), "SCRAM-SHA-256") catch return null;
    appendSaslMechanism(out, &len, passwordMechEnabled(session, session.sasl_scram512 != null and session.sasl_server_nonce.len != 0), "SCRAM-SHA-512") catch return null;
    appendSaslMechanism(out, &len, passwordMechEnabled(session, session.sasl_scram512 != null and session.sasl_server_nonce.len != 0 and session.tls_exporter != null), "SCRAM-SHA-512-PLUS") catch return null;
    appendSaslMechanism(out, &len, session.sasl_session_token != null, "SESSION-TOKEN") catch return null;
    appendSaslMechanism(out, &len, session.sasl_oauthbearer != null, "OAUTHBEARER") catch return null;
    appendSaslMechanism(out, &len, session.sasl_allow_anonymous, "ANONYMOUS") catch return null;
    return if (len == 0) null else out[0..len];
}

fn writeSaslMechanismList(session: *const ClientSession, out: []u8) ?[]const u8 {
    var len: usize = 0;
    appendSaslMechanismSep(out, &len, passwordMechEnabled(session, session.sasl_plain != null), "PLAIN", ' ') catch return null;
    appendSaslMechanismSep(out, &len, session.sasl_external != null, "EXTERNAL", ' ') catch return null;
    appendSaslMechanismSep(out, &len, passwordMechEnabled(session, session.sasl_scram256 != null and session.sasl_server_nonce.len != 0), "SCRAM-SHA-256", ' ') catch return null;
    appendSaslMechanismSep(out, &len, passwordMechEnabled(session, session.sasl_scram512 != null and session.sasl_server_nonce.len != 0), "SCRAM-SHA-512", ' ') catch return null;
    appendSaslMechanismSep(out, &len, passwordMechEnabled(session, session.sasl_scram512 != null and session.sasl_server_nonce.len != 0 and session.tls_exporter != null), "SCRAM-SHA-512-PLUS", ' ') catch return null;
    appendSaslMechanismSep(out, &len, session.sasl_session_token != null, "SESSION-TOKEN", ' ') catch return null;
    appendSaslMechanismSep(out, &len, session.sasl_oauthbearer != null, "OAUTHBEARER", ' ') catch return null;
    appendSaslMechanismSep(out, &len, session.sasl_allow_anonymous, "ANONYMOUS", ' ') catch return null;
    return if (len == 0) null else out[0..len];
}

/// Factor that produced the current account binding. Not serialized.
pub const SessionAuthFactor = enum(u8) {
    none,
    password,
    scram,
    external,
    passkey,
    recovery,
    token,
    oauth,
};

fn sessionAuthFactorFromSasl(mechanism: ?sasl.Mechanism) SessionAuthFactor {
    return switch (mechanism orelse return .none) {
        .plain => .password,
        .scram_sha_256, .scram_sha_256_plus, .scram_sha_512, .scram_sha_512_plus => .scram,
        .external => .external,
        .session_token => .token,
        .oauthbearer => .oauth,
        .anonymous => .none,
    };
}

fn saslMechanismAllowsOperElevation(mechanism: ?sasl.Mechanism) bool {
    return switch (mechanism orelse return false) {
        .plain,
        .external,
        .scram_sha_256,
        .scram_sha_256_plus,
        .scram_sha_512,
        .scram_sha_512_plus,
        .session_token,
        => true,
        .oauthbearer,
        .anonymous,
        => false,
    };
}

fn appendSaslMechanism(out: []u8, len: *usize, enabled: bool, name: []const u8) error{OutputTooSmall}!void {
    return appendSaslMechanismSep(out, len, enabled, name, ',');
}

fn appendSaslMechanismSep(out: []u8, len: *usize, enabled: bool, name: []const u8, sep: u8) error{OutputTooSmall}!void {
    if (!enabled) return;
    const comma_len: usize = if (len.* == 0) 0 else 1;
    if (len.* + comma_len + name.len > out.len) return error.OutputTooSmall;
    if (len.* != 0) {
        out[len.*] = sep;
        len.* += 1;
    }
    @memcpy(out[len.* .. len.* + name.len], name);
    len.* += name.len;
}

/// Caller-owned reply collector.
pub const ReplyCtx = struct {
    storage: []u8,
    used: usize = 0,
    server_name: []const u8 = SERVER_NAME,
    network_name: []const u8 = NETWORK_NAME,

    pub fn init(storage: []u8) ReplyCtx {
        // Pick up the configured network name (set once at boot) at runtime; the
        // field default stays comptime-known for struct initialization.
        return .{ .storage = storage, .network_name = protocol_inventory.currentNetworkName(), .server_name = protocol_inventory.currentServerName() };
    }

    pub fn written(self: *const ReplyCtx) []const u8 {
        return self.storage[0..self.used];
    }

    pub fn clear(self: *ReplyCtx) void {
        self.used = 0;
    }

    pub fn message(
        self: *ReplyCtx,
        prefix: ?[]const u8,
        command: []const u8,
        params: []const []const u8,
        trailing: ?[]const u8,
    ) DispatchError!void {
        if (prefix) |value| try requireNoControlBytes(value);
        try requireNoControlBytes(command);
        for (params) |param| try requireNoControlBytes(param);
        if (trailing) |value| try requireNoControlBytes(value);

        if (prefix) |value| {
            try self.appendByte(':');
            try self.append(value);
            try self.appendByte(' ');
        }

        try self.append(command);
        for (params) |param| {
            try self.appendByte(' ');
            try self.append(param);
        }

        if (trailing) |value| {
            try self.appendByte(' ');
            try self.appendByte(':');
            try self.append(value);
        }

        try self.append("\r\n");
    }

    pub fn numeric(
        self: *ReplyCtx,
        session: *const ClientSession,
        code: Numeric,
        params: []const []const u8,
        trailing: []const u8,
    ) DispatchError!void {
        try self.numericTarget(session.displayName(), code, params, trailing);
    }

    fn numericTarget(
        self: *ReplyCtx,
        target: []const u8,
        code: Numeric,
        params: []const []const u8,
        trailing: []const u8,
    ) DispatchError!void {
        try requireNoControlBytes(target);
        for (params) |param| try requireNoControlBytes(param);
        try requireNoControlBytes(trailing);

        var code_buf: [3]u8 = undefined;
        try self.appendByte(':');
        try self.append(self.server_name);
        try self.appendByte(' ');
        try self.append(formatCode(code, &code_buf));
        try self.appendByte(' ');
        try self.append(target);
        for (params) |param| {
            try self.appendByte(' ');
            try self.append(param);
        }
        try self.appendByte(' ');
        try self.appendByte(':');
        try self.append(trailing);
        try self.append("\r\n");
    }

    fn append(self: *ReplyCtx, bytes: []const u8) DispatchError!void {
        if (self.used + bytes.len > self.storage.len) return error.OutputTooSmall;
        @memcpy(self.storage[self.used .. self.used + bytes.len], bytes);
        self.used += bytes.len;
    }

    fn appendByte(self: *ReplyCtx, byte: u8) DispatchError!void {
        if (self.used == self.storage.len) return error.OutputTooSmall;
        self.storage[self.used] = byte;
        self.used += 1;
    }
};

/// Dispatch one parsed client line.
///
/// When the client tagged the command with `@label=<x>` and negotiated the
/// `labeled-response` cap, every reply line this dispatch produces is reframed
/// under the label: a single tagged line, a `labeled-response` BATCH for
/// multi-line output, or a bare labeled ACK when the command emits nothing.
pub fn dispatchLine(
    session: *ClientSession,
    replies: *ReplyCtx,
    line: *const LineView,
) DispatchError!void {
    const active_label: ?[]const u8 = if (session.hasCap(.labeled_response)) line.label() else null;
    if (active_label) |label_value| {
        // Buffer the command's raw replies, then reframe under the label into
        // the caller's storage. The scratch must hold the un-framed lines.
        var scratch_buf: [LABELED_SCRATCH_BYTES]u8 = undefined;
        var scratch = ReplyCtx.init(&scratch_buf);
        scratch.server_name = replies.server_name;
        scratch.network_name = replies.network_name;
        try dispatchInner(session, &scratch, line);
        try emitLabeled(replies, label_value, scratch.written());
        return;
    }
    try dispatchInner(session, replies, line);
}

/// Scratch capacity for a single command's pre-framing reply bytes. Sized to
/// hold a full registration burst (the largest reply set produced here).
const LABELED_SCRATCH_BYTES: usize = 4096;

fn dispatchInner(
    session: *ClientSession,
    replies: *ReplyCtx,
    line: *const LineView,
) DispatchError!void {
    const entry = lookupCommand(line.command) orelse {
        try emitUnknownCommand(session, replies, line.command);
        return;
    };

    const params = line.paramSlice();
    if (params.len < entry.min_params) {
        try emitNeedMoreParams(session, replies, entry.name);
        return;
    }

    if (!session.registered() and !entry.prereg_allowed) {
        try replies.numeric(session, .ERR_NOTREGISTERED, &.{}, "You have not registered");
        return;
    }

    const before_registered = session.registered();
    try entry.handler(.{
        .session = session,
        .replies = replies,
        .line = line,
        .entry = entry,
    });
    syncClientRegistration(session);

    if (!before_registered) {
        try maybeCompleteRegistration(session, replies);
    }
}

/// Reframe `raw` (zero or more CRLF-terminated reply lines) under `label` into
/// `out` using the labeled-response framing helper.
fn emitLabeled(out: *ReplyCtx, label: []const u8, raw: []const u8) DispatchError!void {
    var sink = ReplyCtxSink{ .ctx = out };
    var it = CrlfLineIterator{ .bytes = raw };
    labeled_response.emitIterator(&sink, label, LABELED_BATCH_REF, &it) catch
        return error.OutputTooSmall;
}

/// Batch reference used for labeled-response BATCH framing. Per-dispatch
/// uniqueness is not required by the spec since the open/close bracket the
/// label's own lines on a single connection.
const LABELED_BATCH_REF = "suzu-label";

/// Adapter exposing `ReplyCtx` as a labeled_response sink (`appendLine`).
const ReplyCtxSink = struct {
    ctx: *ReplyCtx,

    pub fn appendLine(self: *ReplyCtxSink, line: []const u8) DispatchError!void {
        try self.ctx.append(line);
    }
};

/// Iterates CRLF-terminated lines, yielding each line *including* its CRLF so
/// the framing helper sees complete wire lines.
const CrlfLineIterator = struct {
    bytes: []const u8,
    index: usize = 0,

    pub fn next(self: *CrlfLineIterator) ?[]const u8 {
        if (self.index >= self.bytes.len) return null;
        const rest = self.bytes[self.index..];
        const nl = std.mem.indexOfScalar(u8, rest, '\n') orelse {
            // No terminator: yield the remainder as a final line.
            self.index = self.bytes.len;
            return rest;
        };
        const line = rest[0 .. nl + 1];
        self.index += nl + 1;
        return line;
    }
};

const Handler = *const fn (ctx: DispatchCtx) DispatchError!void;

const CommandEntry = struct {
    name: []const u8,
    min_params: usize,
    prereg_allowed: bool = false,
    handler: Handler,
};

const DispatchCtx = struct {
    session: *ClientSession,
    replies: *ReplyCtx,
    line: *const LineView,
    entry: CommandEntry,

    fn params(self: DispatchCtx) []const []const u8 {
        return self.line.paramSlice();
    }
};

const command_table = [_]CommandEntry{
    .{ .name = "PASS", .min_params = 1, .prereg_allowed = true, .handler = handlePass },
    .{ .name = "NICK", .min_params = 1, .prereg_allowed = true, .handler = handleNick },
    .{ .name = "USER", .min_params = 4, .prereg_allowed = true, .handler = handleUser },
    .{ .name = "CAP", .min_params = 1, .prereg_allowed = true, .handler = handleCap },
    .{ .name = "AUTHENTICATE", .min_params = 1, .prereg_allowed = true, .handler = handleAuthenticate },
    // PING/PONG accept zero params so a bare `PING`/`PONG` yields 409
    // ERR_NOORIGIN (the RFC error for a missing origin) instead of the generic
    // 461 ERR_NEEDMOREPARAMS.
    .{ .name = "PING", .min_params = 0, .prereg_allowed = true, .handler = handlePing },
    .{ .name = "PONG", .min_params = 0, .prereg_allowed = true, .handler = handlePong },
    .{ .name = "QUIT", .min_params = 0, .prereg_allowed = true, .handler = handleQuit },
};

fn lookupCommand(name: []const u8) ?CommandEntry {
    for (command_table) |entry| {
        if (std.ascii.eqlIgnoreCase(entry.name, name)) return entry;
    }
    return null;
}

fn handlePass(ctx: DispatchCtx) DispatchError!void {
    if (ctx.session.registered()) {
        try ctx.replies.numeric(ctx.session, .ERR_ALREADYREGISTRED, &.{}, "You may not reregister");
        return;
    }

    ctx.session.registration.pass_seen = true;
    if (ctx.session.client.registration.prereg == .fresh) {
        ctx.session.client.registration.prereg = .pass_seen;
    }
}

fn handleNick(ctx: DispatchCtx) DispatchError!void {
    const nick = ctx.params()[0];
    if (hasControlByte(nick) or ident_utf8.containsIdentifierSpoof(nick)) {
        try ctx.replies.numeric(ctx.session, .ERR_ERRONEUSNICKNAME, &.{"*"}, "Erroneous nickname");
        return;
    }
    // Enforce the configured NICKLEN (the pre-registration path reads it from the
    // boot-set runtime limits, since it has no server/config handle).
    if (nick.len > protocol_inventory.currentLimits().nicklen) {
        try ctx.replies.numeric(ctx.session, .ERR_ERRONEUSNICKNAME, &.{nick}, "Erroneous nickname (too long)");
        return;
    }

    try ctx.session.client.identity.nick.set(nick);
    ctx.session.registration.nick_seen = true;
    if (!ctx.session.registration.user_seen) {
        ctx.session.client.registration.prereg = .nick_seen;
    }
}

fn handleUser(ctx: DispatchCtx) DispatchError!void {
    if (ctx.session.registered()) {
        try ctx.replies.numeric(ctx.session, .ERR_ALREADYREGISTRED, &.{}, "You may not reregister");
        return;
    }

    const params = ctx.params();
    try requireNoControlBytes(params[0]);
    try requireNoControlBytes(params[3]);
    try ctx.session.client.identity.uid.set(params[0]);
    try ctx.session.client.identity.realname.set(params[3]);
    ctx.session.registration.user_seen = true;
    if (!ctx.session.registration.nick_seen) {
        ctx.session.client.registration.prereg = .user_seen;
    }
}

fn handleCap(ctx: DispatchCtx) DispatchError!void {
    var cap_replies: [8]CapReply = undefined;
    var cap_storage: [2048]u8 = undefined;
    var sink = CapReplySink{
        .replies = &cap_replies,
        .storage = &cap_storage,
    };

    const params = ctx.params();
    var sasl_value_buf: [128]u8 = undefined;
    const sasl_value = writeSaslCapValue(ctx.session, &sasl_value_buf);
    switch (try ctx.session.cap.handle(params[0], params[1..], sasl_value, &sink)) {
        .ok => {},
        .invalid_command => {
            try ctx.replies.numeric(ctx.session, .ERR_INVALIDCAPCMD, &.{params[0]}, "Invalid CAP command");
            return;
        },
        .missing_parameter => {
            try emitNeedMoreParams(ctx.session, ctx.replies, ctx.entry.name);
            return;
        },
    }

    syncCapState(ctx.session);
    try emitCapReplies(ctx.session, ctx.replies, sink.slice());
}

fn handleAuthenticate(ctx: DispatchCtx) DispatchError!void {
    if (ctx.session.registered()) {
        return saslAlready(ctx);
    }

    if (ctx.session.logged_in or ctx.session.client.registration.sasl == .succeeded) {
        return saslAlready(ctx);
    }

    if (!ctx.session.cap.negotiated.contains(.sasl)) {
        try ctx.replies.numeric(ctx.session, .ERR_SASLFAIL, &.{}, "SASL authentication failed");
        return;
    }

    const payload = ctx.params()[0];

    // Phase 1 — mechanism selection. No exchange is in progress, so this line
    // names the mechanism. Route the choice through the mechanism router; PLAIN,
    // EXTERNAL, and SCRAM-SHA-256 are all live (each fails closed if its checker
    // is not injected on this session).
    if (ctx.session.sasl_router == null) {
        if (std.mem.eql(u8, payload, "*")) {
            // Abort with no exchange in progress: nothing to tear down.
            ctx.session.client.registration.sasl = .failed;
            try ctx.replies.numeric(ctx.session, .ERR_SASLABORTED, &.{}, "SASL authentication aborted");
            return;
        }
        if (sasl.Mechanism.parse(payload)) |mech| {
            if (sasl.mechanismIsKnowledgeFactor(mech) and !ctx.session.password_sasl_allowed) {
                return saslUnsupportedMechanism(ctx);
            }
        }

        var router = sasl_mechrouter.Router.initWithLimit(.{
            .plain = saslPlainAdapter(ctx.session),
            .external = ctx.session.sasl_external,
            .scram256 = ctx.session.sasl_scram256,
            .scram512 = ctx.session.sasl_scram512,
            .session_token = ctx.session.sasl_session_token,
            .oauthbearer = ctx.session.sasl_oauthbearer,
            .anonymous = ctx.session.sasl_allow_anonymous,
        }, ctx.session.sasl_server_nonce, ctx.session.sasl_decode_max_bytes);
        router.tls_certfp = ctx.session.tls_certfp;
        router.tls_exporter = ctx.session.tls_exporter;

        switch (router.start(payload)) {
            .continue_ => |challenge| {
                // Starting a fresh exchange clears any prior login so a re-auth
                // can never leave logged_in set with a stale/failed account.
                ctx.session.logged_in = false;
                ctx.session.account_store.len = 0;
                ctx.session.sasl_guest = false;
                ctx.session.sasl_oper_elevation_allowed = false;
                ctx.session.auth_factor = .none;
                ctx.session.sasl_issue_session_token = false;
                ctx.session.sasl_pending = sasl.Mechanism.parse(payload);
                if (ctx.session.sasl_pending) |mech| {
                    if (ctx.session.login_throttle) |throttle| {
                        if (sasl.mechanismIsKnowledgeFactor(mech) and throttle.locked(ctx.session, "")) {
                            return saslFail(ctx, "SASL authentication failed");
                        }
                    }
                }
                ctx.session.sasl_router = router;
                ctx.session.client.registration.sasl = .authenticating;
                try ctx.replies.message(null, "AUTHENTICATE", &.{challenge}, null);
                return;
            },
            .fail => |failure| return switch (failure) {
                .unknown_mechanism => saslUnsupportedMechanism(ctx),
                .too_long => saslTooLong(ctx),
                else => saslFail(ctx, "Unsupported SASL mechanism"),
            },
            // start() only ever yields continue_/fail.
            .success => return saslFail(ctx, "SASL authentication failed"),
        }
    }

    // Phase 2+ — feed the response chunk into the in-progress exchange. The
    // router owns "*" abort, base64 decoding, and multi-step SCRAM challenges.
    var out_buf: [sasl_mechrouter.MAX_B64_MESSAGE]u8 = undefined;
    defer std.crypto.secureZero(u8, &out_buf);
    const outcome = ctx.session.sasl_router.?.receive(payload, &out_buf);
    switch (outcome) {
        .continue_ => |challenge| {
            // Check per-account lockout as soon as client-first / initial step reveals target account.
            if (ctx.session.sasl_pending) |mech| if (sasl.mechanismIsKnowledgeFactor(mech)) {
                const raw_acct = if (ctx.session.sasl_router) |*r| r.attemptedAccount() else "";
                if (raw_acct.len > 0 and raw_acct.len <= MAX_ACCOUNT_BYTES) {
                    var acct_buf: [MAX_ACCOUNT_BYTES]u8 = undefined;
                    const acct = std.ascii.lowerString(acct_buf[0..raw_acct.len], raw_acct);
                    if (ctx.session.login_throttle) |throttle| {
                        if (throttle.locked(ctx.session, acct)) {
                            ctx.session.sasl_router = null;
                            ctx.session.sasl_pending = null;
                            return saslFail(ctx, "SASL authentication failed");
                        }
                    }
                }
            };
            // SCRAM emits a server-first challenge; await the client-final line.
            // A literal "+" / empty slice means "send empty and keep waiting".
            const reply = if (challenge.len == 0) "+" else challenge;
            try ctx.replies.message(null, "AUTHENTICATE", &.{reply}, null);
            return;
        },
        .fail => |failure| {
            const pending = ctx.session.sasl_pending;
            var acct_buf: [MAX_ACCOUNT_BYTES]u8 = undefined;
            const raw_acct = if (ctx.session.sasl_router) |*r| r.attemptedAccount() else "";
            const acct: []const u8 = if (raw_acct.len > 0 and raw_acct.len <= MAX_ACCOUNT_BYTES)
                std.ascii.lowerString(acct_buf[0..raw_acct.len], raw_acct)
            else
                "";
            ctx.session.sasl_router = null;
            ctx.session.sasl_pending = null;
            return switch (failure) {
                .aborted => saslAbort(ctx),
                .too_long => saslTooLong(ctx),
                else => blk: {
                    if (pending) |mech| if (sasl.mechanismIsKnowledgeFactor(mech)) {
                        if (ctx.session.login_throttle) |throttle| throttle.recordFailure(ctx.session, acct);
                    };
                    break :blk saslFail(ctx, "SASL authentication failed");
                },
            };
        },
        .success => |result| {
            // `result.account` and `result.final_data` borrow from the router's
            // internal buffers, so copy everything out BEFORE clearing the router
            // (clearing the optional invalidates those slices).
            //
            // Store the CANONICAL (ASCII-lowercased) account name, matching how
            // the account store keys accounts (services.accountKey). Otherwise
            // account() would report the client's claimed casing ("Alice") while
            // authz uses the canonical form ("alice") — an identity mismatch.
            if (result.account.len > MAX_ACCOUNT_BYTES) return saslFail(ctx, "SASL authentication failed");
            var account_buf: [MAX_ACCOUNT_BYTES]u8 = undefined;
            const account = std.ascii.lowerString(account_buf[0..result.account.len], result.account);

            // SCRAM carries a server-final verifier the client checks before it
            // trusts the success; emit it as a final AUTHENTICATE before 900/903.
            // Copy it out of the router buffer before the router is cleared.
            var final_buf: [sasl_mechrouter.MAX_B64_MESSAGE]u8 = undefined;
            const final_copy: ?[]const u8 = if (result.final_data) |final| blk: {
                if (final.len > final_buf.len) break :blk null;
                @memcpy(final_buf[0..final.len], final);
                break :blk final_buf[0..final.len];
            } else null;

            const oper_elevation_allowed = saslMechanismAllowsOperElevation(ctx.session.sasl_pending);
            const mechanism = ctx.session.sasl_pending;
            if (mechanism) |mech| {
                if (sasl.mechanismIsKnowledgeFactor(mech) and !ctx.session.password_sasl_allowed) {
                    ctx.session.sasl_router = null;
                    ctx.session.sasl_pending = null;
                    return saslFail(ctx, "SASL authentication failed");
                }
            }
            ctx.session.sasl_router = null;
            ctx.session.sasl_pending = null;

            if (result.guest) {
                ctx.session.loginGuest(account);
            } else {
                // Account-status chokepoint: a SUSPENDED or FORBIDDEN account must
                // never bind, even though the mechanism's own verification passed
                // (a SCRAM proof verifies from stored key material alone; an
                // OAUTHBEARER token from the IdP — neither consults account
                // status). Same failure surface as a bad credential, so suspended
                // vs forbidden vs bad-cred are indistinguishable (no enumeration).
                if (!result.guest) {
                    if (mechanism) |mech| {
                        if (sasl.mechanismIsKnowledgeFactor(mech)) {
                            if (ctx.session.login_throttle) |throttle| {
                                if (throttle.locked(ctx.session, account)) {
                                    return saslFail(ctx, "SASL authentication failed");
                                }
                            }
                        }
                    }
                }
                if (ctx.session.sasl_account_gate) |gate| {
                    if (gate.blocked(account)) {
                        if (mechanism) |mech| if (sasl.mechanismIsKnowledgeFactor(mech)) {
                            if (ctx.session.login_throttle) |throttle| throttle.recordFailure(ctx.session, account);
                        };
                        return saslFail(ctx, "SASL authentication failed");
                    }
                }
                if (mechanism == .oauthbearer and !ctx.session.sasl_oauth_auto_provision) {
                    const gate = ctx.session.sasl_account_known orelse return saslFail(ctx, "SASL authentication failed");
                    if (!gate.known(account)) return saslFail(ctx, "SASL authentication failed");
                }
                // TOTP second factor: a knowledge-factor SASL success (PLAIN/
                // SCRAM) for a 2FA-active account is refused without leaking
                // whether the primary password/proof matched — SASL carries no
                // second factor, so the user must complete 2FA via IDENTIFY.
                if (mechanism) |mech| {
                    if (sasl.mechanismIsKnowledgeFactor(mech)) {
                        if (ctx.session.sasl_totp_gate) |gate| {
                            if (gate.active(account)) {
                                if (ctx.session.login_throttle) |throttle| throttle.recordFailure(ctx.session, account);
                                return saslFail(ctx, "SASL authentication failed");
                            }
                        }
                    }
                }
                // SCRAM rotation gate: the verifier proved during the exchange
                // must still be the account's durable verifier at bind time.
                // A rotation (password change / credential re-issue) between
                // client-first and now invalidates this proof.
                if (result.scram_credential) |fingerprint| {
                    if (ctx.session.sasl_scram_gate) |gate| {
                        if (!gate.matches(account, fingerprint)) {
                            if (mechanism) |mech| if (sasl.mechanismIsKnowledgeFactor(mech)) {
                                if (ctx.session.login_throttle) |throttle| throttle.recordFailure(ctx.session, account);
                            };
                            return saslFail(ctx, "SASL authentication failed");
                        }
                    }
                }
                if (!result.guest) {
                    if (mechanism) |mech| if (sasl.mechanismIsKnowledgeFactor(mech)) {
                        if (ctx.session.login_throttle) |throttle| throttle.recordSuccess(ctx.session, account);
                    };
                }
                ctx.session.loginAs(account);
                if (result.scram_credential) |fingerprint| ctx.session.sasl_scram_fingerprint = fingerprint;
                ctx.session.sasl_oper_elevation_allowed = oper_elevation_allowed;
                ctx.session.auth_factor = sessionAuthFactorFromSasl(mechanism);
                ctx.session.sasl_issue_session_token = result.issue_session_token;
                if (ctx.session.login_audit) |hook| if (mechanism) |mech| {
                    if (mech != .anonymous) {
                        const tls_on = ctx.session.tls_cipher != null or ctx.session.tls_exporter != null or ctx.session.tls_certfp != null;
                        const fp = ctx.session.tls_certfp orelse "";
                        hook.record(hook.ptr, ctx.session, account, mech, tls_on, fp);
                    }
                };
            }

            if (final_copy) |final| {
                const reply = if (final.len == 0) "+" else final;
                try ctx.replies.message(null, "AUTHENTICATE", &.{reply}, null);
            }

            ctx.session.client.registration.sasl = .succeeded;
            try ctx.replies.numeric(ctx.session, .RPL_LOGGEDIN, &.{ ctx.session.displayName(), account }, "You are now logged in");
            try ctx.replies.numeric(ctx.session, .RPL_SASLSUCCESS, &.{}, "SASL authentication successful");
        },
    }
}

/// Adapt the session's bool-returning PLAIN checker to the router's
/// account-returning `PlainLookup`. Returns null when no PLAIN checker is
/// injected so PLAIN fails closed exactly as before.
fn saslPlainAdapter(session: *ClientSession) ?sasl_mechrouter.PlainLookup {
    if (session.sasl_plain == null) return null;
    return .{ .ptr = session, .verifyFn = saslPlainVerify };
}

/// `PlainLookup` shim: verify via the injected bool checker, then return the
/// authcid as the account name on success (the router copies it into its own
/// buffer, so borrowing from the decoded creds for the call is safe).
fn saslPlainVerify(ptr: *anyopaque, creds: sasl.PlainCredentials) ?[]const u8 {
    const session: *ClientSession = @ptrCast(@alignCast(ptr));
    const checker = session.sasl_plain orelse return null;
    if (!checker.verify(creds)) return null;
    return creds.authcid;
}

fn saslFail(ctx: DispatchCtx, message: []const u8) DispatchError!void {
    ctx.session.sasl_pending = null;
    ctx.session.sasl_router = null;
    ctx.session.logged_in = false;
    ctx.session.sasl_guest = false;
    ctx.session.sasl_oper_elevation_allowed = false;
    ctx.session.auth_factor = .none;
    ctx.session.sasl_issue_session_token = false;
    ctx.session.account_store.len = 0;
    ctx.session.client.registration.sasl = .failed;
    try ctx.replies.numeric(ctx.session, .ERR_SASLFAIL, &.{}, message);
}

fn saslTooLong(ctx: DispatchCtx) DispatchError!void {
    ctx.session.sasl_pending = null;
    ctx.session.sasl_router = null;
    ctx.session.logged_in = false;
    ctx.session.sasl_guest = false;
    ctx.session.sasl_oper_elevation_allowed = false;
    ctx.session.auth_factor = .none;
    ctx.session.sasl_issue_session_token = false;
    ctx.session.account_store.len = 0;
    ctx.session.client.registration.sasl = .failed;
    try ctx.replies.numeric(ctx.session, .ERR_SASLTOOLONG, &.{}, "SASL message too long");
}

fn saslAbort(ctx: DispatchCtx) DispatchError!void {
    // If the connection had already authenticated (a re-auth that is now being
    // aborted), the abort clears that account session — announce it with 901
    // RPL_LOGGEDOUT before tearing the binding down, so the client learns its
    // login no longer holds.
    const was_logged_in = ctx.session.logged_in and ctx.session.account_store.len != 0;
    var mask_buf: [MAX_ACCOUNT_BYTES]u8 = undefined;
    const account_copy: []const u8 = if (was_logged_in) blk: {
        const acct = ctx.session.account_store.slice();
        const n = @min(acct.len, mask_buf.len);
        @memcpy(mask_buf[0..n], acct[0..n]);
        break :blk mask_buf[0..n];
    } else "";
    ctx.session.sasl_pending = null;
    ctx.session.sasl_router = null;
    ctx.session.logged_in = false;
    ctx.session.sasl_guest = false;
    ctx.session.sasl_oper_elevation_allowed = false;
    ctx.session.auth_factor = .none;
    ctx.session.sasl_issue_session_token = false;
    ctx.session.account_store.len = 0;
    ctx.session.client.registration.sasl = .failed;
    if (was_logged_in) {
        try ctx.replies.numeric(ctx.session, .RPL_LOGGEDOUT, &.{account_copy}, "You are now logged out");
    }
    try ctx.replies.numeric(ctx.session, .ERR_SASLABORTED, &.{}, "SASL authentication aborted");
}

fn saslAlready(ctx: DispatchCtx) DispatchError!void {
    try ctx.replies.numeric(ctx.session, .ERR_SASLALREADY, &.{}, "You have already authenticated using SASL");
}

fn saslUnsupportedMechanism(ctx: DispatchCtx) DispatchError!void {
    var mech_buf: [64]u8 = undefined;
    const mechanisms = writeSaslMechanismList(ctx.session, &mech_buf) orelse "";
    try ctx.replies.numeric(
        ctx.session,
        .RPL_SASLMECHS,
        &.{mechanisms},
        "are available SASL mechanisms",
    );
    try saslFail(ctx, "Unsupported SASL mechanism");
}

fn handlePing(ctx: DispatchCtx) DispatchError!void {
    // A bare `PING` with no origin token is 409 ERR_NOORIGIN, not 461.
    if (ctx.params().len == 0) {
        try ctx.replies.numeric(ctx.session, .ERR_NOORIGIN, &.{}, "No origin specified");
        return;
    }
    try ctx.replies.message(ctx.replies.server_name, "PONG", &.{ctx.replies.server_name}, ctx.params()[0]);
}

fn handlePong(ctx: DispatchCtx) DispatchError!void {
    // `PONG` is otherwise a no-op, but a bare `PONG` (no origin) is 409.
    if (ctx.params().len == 0) {
        try ctx.replies.numeric(ctx.session, .ERR_NOORIGIN, &.{}, "No origin specified");
        return;
    }
}

fn handleQuit(ctx: DispatchCtx) DispatchError!void {
    ctx.session.client.registration.prereg = .closing;
}

fn maybeCompleteRegistration(session: *ClientSession, replies: *ReplyCtx) DispatchError!void {
    if (session.registration.registered) return;
    if (!session.registration.nick_seen or !session.registration.user_seen) return;
    if (session.cap.registrationHeld()) return;
    if (session.challenge_hold) return;

    session.registration.registered = true;
    session.client.registration.prereg = .registered;
    try emitWelcome(session, replies);
}

/// Clear the pre-001 hold and emit 001 when NICK and USER have already been
/// seen. Clearing the hold does not log the client into an account.
pub fn releaseChallengeHold(session: *ClientSession, replies: *ReplyCtx) DispatchError!void {
    session.challenge_hold = false;
    try maybeCompleteRegistration(session, replies);
}

fn emitWelcome(session: *ClientSession, replies: *ReplyCtx) DispatchError!void {
    const nick = session.displayName();
    const user = session.username();
    const host = displayHost(session);

    var mask_buf: [MAX_NICK_BYTES + MAX_UID_BYTES + MAX_HOST_BYTES + 2]u8 = undefined;
    const mask = std.fmt.bufPrint(&mask_buf, "{s}!{s}@{s}", .{ nick, user, host }) catch nick;

    var welcome_buf: [512]u8 = undefined;
    const welcome_line = std.fmt.bufPrint(
        &welcome_buf,
        "Welcome to the {s} network, {s} - you are {s}",
        .{ replies.network_name, nick, mask },
    ) catch "Welcome to Onyx Server";
    try replies.numeric(session, .RPL_WELCOME, &.{}, welcome_line);

    var host_buf: [256]u8 = undefined;
    const host_line = if (protocol_inventory.currentNodeId()) |node_id|
        std.fmt.bufPrint(&host_buf, "Your host is {s} (node {d}), running {s}", .{ replies.server_name, node_id, SERVER_VERSION }) catch "Your host is this server"
    else
        std.fmt.bufPrint(&host_buf, "Your host is {s}, running {s}", .{ replies.server_name, SERVER_VERSION }) catch "Your host is this server";
    try replies.numeric(session, .RPL_YOURHOST, &.{}, host_line);

    var date_buf: [64]u8 = undefined;
    const created = std.fmt.bufPrint(
        &host_buf,
        "This node has been weaving the mesh since {s}",
        .{formatBootDate(protocol_inventory.currentBootUnix() orelse 0, &date_buf)},
    ) catch "This node has been weaving the mesh since 01 Jan 1970 00:00 UTC";
    try replies.numeric(session, .RPL_CREATED, &.{}, created);

    if (session.cap.limited_runtime) {
        // 004 requires both mode fields. A single '-' means this runtime offers
        // no mode letters; omitting fields would make clients misparse 004.
        try replies.message(replies.server_name, "004", &.{ nick, replies.server_name, SERVER_VERSION, "-", "-" }, null);
        var tokens: [6][]const u8 = undefined;
        var count: usize = 0;
        for (protocol_inventory.currentIsupport()) |token| {
            if (!portableIsupportToken(token)) continue;
            if (count == tokens.len) return error.OutputTooSmall;
            tokens[count] = token;
            count += 1;
        }
        try emitIsupport(session, replies, tokens[0..count]);
    } else {
        try replies.message(
            replies.server_name,
            "004",
            &.{ nick, replies.server_name, SERVER_VERSION, usermode.default_mode_letters, chanmode.default_mode_letters, chanmode.default_param_mode_letters },
            null,
        );
        try emitIsupport(session, replies, protocol_inventory.currentIsupport());
    }
    try emitWelcomeNotices(session, replies, host);
}

fn emitIsupport(session: *ClientSession, replies: *ReplyCtx, tokens: []const []const u8) DispatchError!void {
    var cursor: usize = 0;
    while (cursor < tokens.len) {
        cursor = irc_isupport.rawChunkEnd(replies.server_name, session.displayName(), tokens, cursor) catch return error.OutputTooSmall;
    }
    cursor = 0;
    while (cursor < tokens.len) {
        const end = irc_isupport.rawChunkEnd(replies.server_name, session.displayName(), tokens, cursor) catch return error.OutputTooSmall;
        try replies.numeric(session, .RPL_ISUPPORT, tokens[cursor..end], irc_isupport.TRAILING_TEXT);
        cursor = end;
    }
}

fn portableIsupportToken(token: []const u8) bool {
    const key = token[0 .. std.mem.indexOfScalar(u8, token, '=') orelse token.len];
    inline for (.{ "NETWORK", "CHANTYPES", "NICKLEN", "CHANNELLEN", "CHANLIMIT", "CASEMAPPING" }) |allowed| {
        if (std.mem.eql(u8, key, allowed)) return true;
    }
    return false;
}

fn displayHost(session: *const ClientSession) []const u8 {
    const host = session.host();
    return if (host.len == 0) DEFAULT_HOST else host;
}

fn formatBootDate(unix: i64, out: []u8) []const u8 {
    const secs: u64 = @intCast(@max(unix, 0));
    const es = std.time.epoch.EpochSeconds{ .secs = secs };
    const yd = es.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    return std.fmt.bufPrint(out, "{d:0>2} {s} {d:0>4} {d:0>2}:{d:0>2} UTC", .{
        @as(u16, md.day_index) + 1,
        monthName(@intCast(md.month.numeric())),
        yd.year,
        ds.getHoursIntoDay(),
        ds.getMinutesIntoHour(),
    }) catch "01 Jan 1970 00:00 UTC";
}

fn monthName(month: u8) []const u8 {
    return switch (month) {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        12 => "Dec",
        else => "Jan",
    };
}

fn emitWelcomeNotices(session: *const ClientSession, replies: *ReplyCtx, host: []const u8) DispatchError!void {
    var account_buf: [MAX_ACCOUNT_BYTES + 16]u8 = undefined;
    const account_text = if (session.account()) |account|
        std.fmt.bufPrint(&account_buf, "logged in as {s}", .{account}) catch "logged in"
    else if (session.sasl_guest)
        "guest session"
    else
        "not logged in";

    var security_buf: [512]u8 = undefined;
    const security_text = if (session.tls_cipher) |cipher|
        std.fmt.bufPrint(&security_buf, "secured ({s} {s}) | you are {s} | {s}", .{
            tlsVersionLabel(cipher),
            tlsCipherLabel(cipher),
            host,
            account_text,
        }) catch "secured | account state unavailable"
    else if (session.cap.limited_runtime)
        std.fmt.bufPrint(&security_buf, "plaintext | you are {s} | {s}", .{
            host,
            account_text,
        }) catch "plaintext | account state unavailable"
    else
        std.fmt.bufPrint(&security_buf, "plaintext - consider connecting over TLS | you are {s} | {s}", .{
            host,
            account_text,
        }) catch "plaintext - consider connecting over TLS";
    try replies.message(replies.server_name, "NOTICE", &.{session.displayName()}, security_text);

    const peers = protocol_inventory.currentMeshPeerCount();
    const nodes: u32 = peers + 1;
    var mesh_buf: [128]u8 = undefined;
    const mesh_text = if (session.cap.limited_runtime)
        "local IRC service active"
    else if (peers == 0)
        std.fmt.bufPrint(&mesh_buf, "mesh: 1 node active | /HELP to get started", .{}) catch "mesh: 1 node active"
    else
        std.fmt.bufPrint(&mesh_buf, "mesh: {d} {s} linked | /HELP to get started", .{
            nodes,
            if (nodes == 1) "node" else "nodes",
        }) catch "mesh linked | /HELP to get started";
    try replies.message(replies.server_name, "NOTICE", &.{session.displayName()}, mesh_text);
}

fn tlsVersionLabel(cipher: []const u8) []const u8 {
    if (std.mem.startsWith(u8, cipher, "TLS_AES_") or
        std.mem.startsWith(u8, cipher, "TLS_CHACHA20_"))
    {
        return "TLS1.3";
    }
    return "TLS";
}

fn tlsCipherLabel(cipher: []const u8) []const u8 {
    if (std.mem.eql(u8, cipher, "TLS_AES_256_GCM_SHA384")) return "AES-256-GCM";
    if (std.mem.eql(u8, cipher, "TLS_AES_128_GCM_SHA256")) return "AES-128-GCM";
    if (std.mem.eql(u8, cipher, "TLS_CHACHA20_POLY1305_SHA256")) return "CHACHA20-POLY1305";
    return cipher;
}

fn emitUnknownCommand(
    session: *const ClientSession,
    replies: *ReplyCtx,
    command: []const u8,
) DispatchError!void {
    try requireNoControlBytes(command);
    try replies.numeric(session, .ERR_UNKNOWNCOMMAND, &.{command}, "Unknown command");
}

fn emitNeedMoreParams(
    session: *const ClientSession,
    replies: *ReplyCtx,
    command: []const u8,
) DispatchError!void {
    try replies.numeric(session, .ERR_NEEDMOREPARAMS, &.{command}, "Not enough parameters");
}

fn emitCapReplies(
    session: *ClientSession,
    replies: *ReplyCtx,
    cap_replies: []const CapReply,
) DispatchError!void {
    for (cap_replies) |reply| {
        const verb = switch (reply.kind) {
            .ls => "LS",
            .list => "LIST",
            .ack => "ACK",
            .nak => "NAK",
        };

        var params: [3][]const u8 = undefined;
        params[0] = session.displayName();
        params[1] = verb;
        var param_count: usize = 2;
        if (reply.continuation) {
            params[2] = "*";
            param_count = 3;
        }

        try replies.message(replies.server_name, "CAP", params[0..param_count], reply.body);
    }
}

fn syncClientRegistration(session: *ClientSession) void {
    syncCapState(session);
    if (session.registration.registered) {
        session.client.registration.prereg = .registered;
    } else if (session.registration.nick_seen and session.registration.user_seen) {
        session.client.registration.prereg = .user_seen;
    }
}

fn syncCapState(session: *ClientSession) void {
    session.client.registration.cap = switch (session.cap.state) {
        .idle => .idle,
        .negotiating => .negotiating,
        .complete => .complete,
    };
    session.client.protocol.negotiated_caps = session.cap.negotiated.bits;
}

fn dispatchText(session: *ClientSession, replies: *ReplyCtx, text: []const u8) DispatchError!void {
    const line = parseLine(text) catch return;
    try dispatchLine(session, replies, &line);
}

/// True if `bytes` contains any C0 control (< 0x20, incl. CR/LF/NUL/TAB) or DEL
/// (0x7f). The single predicate behind every outbound control-byte guard — the
/// ReplyCtx builders (`requireNoControlBytes`) AND the server-side FAIL/NOTICE
/// reply sinks reuse it so no wire-facing reflection path can smuggle a raw
/// CR/LF that starts a forged IRC line (CWE-93).
pub fn hasControlByte(bytes: []const u8) bool {
    for (bytes) |byte| {
        if (byte < 0x20 or byte == 0x7f) return true;
    }
    return false;
}

fn requireNoControlBytes(bytes: []const u8) DispatchError!void {
    if (hasControlByte(bytes)) return error.ControlByte;
}

fn expectContains(haystack: []const u8, needle: []const u8) !void {
    try std.testing.expect(std.mem.indexOf(u8, haystack, needle) != null);
}

fn expectNotContains(haystack: []const u8, needle: []const u8) !void {
    try std.testing.expect(std.mem.indexOf(u8, haystack, needle) == null);
}

/// True when `name` appears as a CAP token (optionally `name=value`), bounded
/// by a space or the start of an LS/LIST body.
fn expectCapNameAbsent(haystack: []const u8, name: []const u8) !void {
    var cursor: usize = 0;
    while (cursor < haystack.len) {
        const found = std.mem.indexOfPos(u8, haystack, cursor, name) orelse return;
        const before_ok = found == 0 or haystack[found - 1] == ' ' or haystack[found - 1] == ':';
        const after = found + name.len;
        const after_ok = after == haystack.len or haystack[after] == ' ' or haystack[after] == '=' or haystack[after] == '\r';
        if (before_ok and after_ok) return error.TestExpectedEqual;
        cursor = found + 1;
    }
}

fn expectCodesInOrder(haystack: []const u8, codes: []const []const u8) !void {
    var pos: usize = 0;
    for (codes) |code| {
        const found = std.mem.indexOfPos(u8, haystack, pos, code) orelse return error.TestExpectedEqual;
        pos = found + code.len;
    }
}

const dispatch_test_bindings = [_]oper.OperBinding{.{
    .account_name = "alice",
    .class_name = "netadmin",
    .privileges = oper.OperPrivileges.full,
    .title = "Network Admin",
}};
const dispatch_test_registry = oper.OperRegistry.init(&dispatch_test_bindings) catch unreachable;

fn dispatchTestCapability() oper_session_provenance.ConfiguredLocalBinding {
    return oper_session_provenance.configuredLocalBinding(&dispatch_test_registry, "alice").?;
}

fn dispatchTestOcg2Copy(
    revision: u64,
    title: []const u8,
    issued_ms: u64,
    expiry_ms: u64,
) !oper_session_provenance.DurableOperGrantCopy {
    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0xD1)));
    const authority_pubkey = kp.public_key.toBytes();
    const authority_node_id = node_short_id.shortId(node_identity.nodeIdFromPublicKey(authority_pubkey));
    var wire: [oper_cred_share.ocg2_max_wire_len]u8 = undefined;
    const wire_len = try oper_cred_share.signOcg2(kp, .{
        .kind = .grant,
        .account = "alice",
        .revision = revision,
        .privilege_bits = 1 << 3,
        .class = "moderator",
        .title = title,
        .authority_node_id = authority_node_id,
        .authority_pubkey = authority_pubkey,
        .issued_ms = issued_ms,
        .expiry_ms = expiry_ms,
    }, issued_ms, &wire);
    var digest: [oper_session_provenance.digest_len]u8 = undefined;
    std.crypto.hash.Blake3.hash(wire[0..wire_len], &digest, .{});
    return oper_session_provenance.DurableOperGrantCopy.copyFromVerified(
        "alice",
        "moderator",
        title,
        1 << 3,
        revision,
        digest,
        authority_node_id,
        authority_pubkey,
        issued_ms,
        expiry_ms,
        .grant,
        false,
        wire[0..wire_len],
    ) orelse error.TestUnexpectedResult;
}

test "session snapshot -> encode -> decode -> restore round-trips" {
    var s = ClientSession.init();
    try s.setNick("alice");
    try s.setRealname("Alice Example");
    s.loginAs("alice");
    s.setRealHost("10.0.0.7");
    s.setVisibleHost("cloak-ab12.onyx");
    s.setAway("brb");
    _ = s.reconcileOperAuthority(dispatchTestCapability(), .disabled, 100);
    // Negotiated caps must survive the UPGRADE too (carried by name).
    s.addCap(.echo_message);
    s.addCap(.server_time);
    s.addCap(.message_tags);

    const allocator = std.testing.allocator;
    var snap = s.snapshot();
    var caps_buf: [max_cap_names_len]u8 = undefined;
    snap.caps = s.renderNegotiatedCaps(&caps_buf);
    const bytes = try session_snapshot.encode(allocator, snap);
    defer allocator.free(bytes);
    const decoded = try session_snapshot.decode(bytes);

    var s2 = ClientSession.init();
    s2.restore(decoded);
    try std.testing.expectEqualStrings("alice", s2.displayName());
    try std.testing.expectEqualStrings("Alice Example", s2.client.identity.realname.slice());
    try std.testing.expect(s2.logged_in);
    try std.testing.expectEqualStrings("alice", s2.account().?);
    try std.testing.expectEqualStrings("10.0.0.7", s2.real_host_store.slice());
    try std.testing.expectEqualStrings("cloak-ab12.onyx", s2.host_store.slice());
    try std.testing.expectEqualStrings("brb", s2.awayMessage().?);
    try std.testing.expect(!s2.isOper());
    try std.testing.expectEqual(oper_session_provenance.Source.none, std.meta.activeTag(s2.operProvenance()));
    try std.testing.expectEqualStrings("", s2.operClass());
    try std.testing.expect(!s2.hasUmode(.admin));
    try std.testing.expect(s2.registered());
    // Caps carried across the round-trip; an un-negotiated cap stays off.
    try std.testing.expect(s2.hasCap(.echo_message));
    try std.testing.expect(s2.hasCap(.server_time));
    try std.testing.expect(s2.hasCap(.message_tags));
    try std.testing.expect(!s2.hasCap(.sasl));
}

test "restore carries client umodes; a forged +a on a non-oper snapshot is stripped" {
    // Client-set modes ride the v4 umode_bits tail and must survive restore.
    var s = ClientSession.init();
    try s.setNick("bob");
    _ = s.setUmode(.invisible, true);
    _ = s.setUmode(.callerid, true);
    var s2 = ClientSession.init();
    s2.restore(s.snapshot());
    try std.testing.expect(s2.hasUmode(.invisible));
    try std.testing.expect(s2.hasUmode(.callerid));
    try std.testing.expect(!s2.hasUmode(.admin));

    // Fail-closed: a (corrupt/forged) snapshot claiming the server-managed +a
    // WITHOUT an oper grant must not surface it — restore strips it on the
    // non-oper branch; only a live configured binding or verified OCG2 visitor
    // projection may derive it.
    var forged = s.snapshot();
    forged.umode_bits |= @as(u64, 1) << @backingInt(usermode.UserMode.admin);
    forged.is_oper = false;
    var s3 = ClientSession.init();
    s3.restore(forged);
    try std.testing.expect(!s3.hasUmode(.admin));
    try std.testing.expect(s3.hasUmode(.invisible)); // client-set bits still land

    // Even a legacy/full oper block is authorization history only. Rolling
    // decode remains compatible, but successor authority starts empty.
    forged.is_oper = true;
    forged.oper_priv_bits = oper.OperPrivileges.full.toBits();
    forged.oper_class = "netadmin";
    forged.oper_title = "Network Admin";
    var s4 = ClientSession.init();
    s4.restore(forged);
    try std.testing.expect(!s4.isOper());
    try std.testing.expectEqual(oper_session_provenance.Source.none, std.meta.activeTag(s4.operProvenance()));
    try std.testing.expect(!s4.hasUmode(.admin));
}

test "full registration handshake emits welcome numerics" {
    const allocator = std.testing.allocator;
    _ = allocator;

    var session = ClientSession.init();
    var storage: [2048]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "NICK kain");
    try std.testing.expect(!session.registered());
    try std.testing.expectEqual(@as(usize, 0), replies.written().len);

    try dispatchText(&session, &replies, "USER kain 0 * :Kain Onyx");
    try std.testing.expect(session.registered());
    try expectCodesInOrder(replies.written(), &.{ " 001 ", " 002 ", " 003 ", " 004 ", " 005 " });
    // ISUPPORT advertises extended-ban support so clients enable $-typed bans.
    try expectContains(replies.written(), "EXTBAN=$,acgmrz");
    try expectContains(replies.written(), "CHANTYPES=#&");
}

test "CAP negotiation holds registration until CAP END" {
    const allocator = std.testing.allocator;
    _ = allocator;

    var session = ClientSession.init();
    var storage: [4096]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "CAP LS 302");
    try expectContains(replies.written(), " CAP * LS :");
    // IRCv3 discovery caps for already-implemented behavior are advertised.
    try expectContains(replies.written(), "account-extban=a");
    try expectContains(replies.written(), "utf8-only");
    try expectContains(replies.written(), "draft/netsplit");
    try expectContains(replies.written(), "draft/netjoin");
    try expectContains(replies.written(), "onyx/topics");
    replies.clear();

    try dispatchText(&session, &replies, "NICK kain");
    try dispatchText(&session, &replies, "USER kain 0 * :Kain Onyx");
    try std.testing.expect(!session.registered());
    try expectNotContains(replies.written(), " 001 ");

    try dispatchText(&session, &replies, "CAP END");
    try std.testing.expect(session.registered());
    try expectCodesInOrder(replies.written(), &.{ " 001 ", " 002 ", " 003 ", " 004 ", " 005 " });
}

test "runtime capability policy keeps CAP LS REQ and LIST honest" {
    var session = ClientSession.init();
    session.setAvailableCapabilities(&.{ .server_time, .no_implicit_names });
    var storage: [4096]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "CAP LS 302");
    try expectContains(replies.written(), "server-time");
    // Both public names for one supported bit stay available.
    try expectContains(replies.written(), "draft/no-implicit-names");
    try expectNotContains(replies.written(), "draft/chathistory");
    try expectNotContains(replies.written(), "message-tags");
    replies.clear();

    // REQ is atomic: an unsupported token prevents the allowed one from being
    // negotiated, regardless of order.
    try dispatchText(&session, &replies, "CAP REQ :server-time draft/chathistory");
    try expectContains(replies.written(), " CAP * NAK :server-time draft/chathistory");
    try std.testing.expect(!session.hasCap(.server_time));
    replies.clear();

    try dispatchText(&session, &replies, "CAP REQ :server-time draft/no-implicit-names");
    try expectContains(replies.written(), " CAP * ACK :server-time draft/no-implicit-names");
    try std.testing.expect(session.hasCap(.server_time));
    try std.testing.expect(session.hasCap(.no_implicit_names));
    replies.clear();

    try dispatchText(&session, &replies, "CAP LIST");
    try expectContains(replies.written(), "server-time");
    try expectContains(replies.written(), "draft/no-implicit-names");
    try expectNotContains(replies.written(), "draft/chathistory");
}

test "empty runtime capability policy revokes negotiated caps and rejects REQ" {
    var session = ClientSession.init();
    var storage: [4096]u8 = undefined;
    var replies = ReplyCtx.init(&storage);
    try dispatchText(&session, &replies, "CAP REQ :server-time");
    try std.testing.expect(session.hasCap(.server_time));
    try std.testing.expect(session.client.protocol.negotiated_caps != 0);

    session.setAvailableCapabilities(&.{});
    try std.testing.expect(!session.hasCap(.server_time));
    try std.testing.expectEqual(@as(u128, 0), session.client.protocol.negotiated_caps);
    var names: [max_cap_names_len]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), session.renderNegotiatedCaps(&names).len);
    session.restoreNegotiatedCaps("server-time draft/chathistory");
    try std.testing.expect(!session.hasCap(.server_time));
    replies.clear();

    try dispatchText(&session, &replies, "CAP LS 302");
    try expectContains(replies.written(), " CAP * LS :\r\n");
    try expectNotContains(replies.written(), "server-time");
    replies.clear();
    try dispatchText(&session, &replies, "CAP REQ :server-time");
    try expectContains(replies.written(), " CAP * NAK :server-time");
    replies.clear();
    try dispatchText(&session, &replies, "CAP LIST");
    try expectContains(replies.written(), " CAP * LIST :\r\n");
}

test "limited runtime welcome advertises only implemented ISUPPORT and no mode letters" {
    var session = ClientSession.init();
    session.setAvailableCapabilities(&.{});
    var storage: [2048]u8 = undefined;
    var replies = ReplyCtx.init(&storage);
    try dispatchText(&session, &replies, "NICK portable");
    try dispatchText(&session, &replies, "USER portable 0 * :Portable Client");
    const welcome = replies.written();
    try expectContains(welcome, " 004 portable ");
    try expectContains(welcome, " - -\r\n");
    try expectContains(welcome, " 005 portable NETWORK=");
    try expectContains(welcome, "CHANTYPES=#&");
    try expectContains(welcome, "NICKLEN=");
    try expectContains(welcome, "CHANNELLEN=");
    try expectContains(welcome, "CHANLIMIT=");
    try expectContains(welcome, "CASEMAPPING=ascii");
    try expectNotContains(welcome, "CHANMODES=");
    try expectNotContains(welcome, "MONITOR=");
    try expectNotContains(welcome, "IRCX");
    try expectNotContains(welcome, "CHATHISTORY=");
    try expectContains(welcome, "local IRC service active");
    try expectNotContains(welcome, "consider connecting over TLS");
    try expectNotContains(welcome, "/HELP");
}

test "default config never advertises the sts cap" {
    var session = ClientSession.init();
    var storage: [4096]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    // Honesty guard: a fresh session has STS disabled, so CAP LS (302 or bare)
    // must not promise TLS the default build does not serve.
    try dispatchText(&session, &replies, "CAP LS 302");
    try expectContains(replies.written(), " CAP * LS :");
    try expectNotContains(replies.written(), "sts=");
    try expectNotContains(replies.written(), " sts ");
    try expectNotContains(replies.written(), ":sts ");
    replies.clear();

    var bare = ClientSession.init();
    var bare_storage: [4096]u8 = undefined;
    var bare_replies = ReplyCtx.init(&bare_storage);
    try dispatchText(&bare, &bare_replies, "CAP LS");
    try expectNotContains(bare_replies.written(), "sts");
}

test "enabled sts policy advertises a well-formed value" {
    var session = ClientSession.init();
    var storage: [4096]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    // Operator wiring point: build the wire value from config, then flip it on.
    var value_buf: [sts_policy.MAX_CAP_VALUE_LEN]u8 = undefined;
    const policy = sts_policy.Policy{ .duration_seconds = 2_592_000, .port = 6697 };
    const wire = try sts_policy.writeCapValue(policy, .combined, &value_buf);
    try session.enableSts(wire);

    try dispatchText(&session, &replies, "CAP LS 302");
    try expectContains(replies.written(), "sts=duration=2592000,port=6697");

    // And the value parses back to the same policy (round-trip sanity).
    const parsed = try @import("../proto/sts.zig").parseValue(wire);
    try std.testing.expectEqual(@as(?u64, 2_592_000), parsed.duration_seconds);
    try std.testing.expectEqual(@as(?u16, 6697), parsed.port);

    // Disabling restores the default-off invariant.
    session.disableSts();
    replies.clear();
    try dispatchText(&session, &replies, "CAP LS 302");
    try expectNotContains(replies.written(), "sts=");
}

test "CAP LS gates sasl on configured session mechanisms" {
    var session = ClientSession.init();
    var storage: [4096]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "CAP LS 302");
    try expectNotContains(replies.written(), "sasl");
    replies.clear();

    var anchor: u8 = 0;
    session.sasl_plain = .{ .ptr = &anchor, .verifyFn = TestPlainChecker.verify };
    try dispatchText(&session, &replies, "CAP LS 302");
    try expectContains(replies.written(), "sasl=PLAIN");
}

test "GAP-P0b advertises IDENTIFY for 2FA before AUTHENTICATE" {
    var session = ClientSession.init();
    var storage: [4096]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "CAP LS 302");
    try expectContains(replies.written(), "onyx/2fa=IDENTIFY");
    try expectNotContains(replies.written(), "sasl=");
    replies.clear();

    var anchor: u8 = 0;
    session.sasl_plain = .{ .ptr = &anchor, .verifyFn = TestPlainChecker.verify };
    try dispatchText(&session, &replies, "CAP LS 302");
    try expectContains(replies.written(), "onyx/2fa=IDENTIFY");
    try expectContains(replies.written(), "sasl=PLAIN");
    try expectNotContains(replies.written(), "sasl=IDENTIFY");

    std.debug.print("GAP-P0b branch=cap onyx/2fa=IDENTIFY before AUTHENTICATE\n", .{});
}

test "GAP-P0c cap-notify is static and whoami file-upload and oper stay off the live list" {
    var session = ClientSession.init();
    var storage: [8192]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "CAP LS 302");
    const listed = replies.written();
    try expectContains(listed, "cap-notify");
    try expectContains(listed, "draft/multiline=max-bytes=40000,max-lines=64");
    try expectNotContains(listed, "draft/whoami");
    try expectNotContains(listed, "file-upload");
    try expectNotContains(listed, " CAP * NEW ");
    try expectNotContains(listed, " CAP * DEL ");
    try expectCapNameAbsent(listed, "oper");

    const stale = @import("../proto/cap.zig");
    try std.testing.expect(stale.CapRegistry.default().find("file-upload") != null);
    try std.testing.expect(stale.CapRegistry.default().find("draft/whoami") == null);
    try std.testing.expect(stale.capForTag("oper") == null);

    replies.clear();
    try dispatchText(&session, &replies, "CAP NEW cap-notify");
    try expectContains(replies.written(), " 410 ");
    try expectNotContains(replies.written(), " CAP * NEW ");
    replies.clear();
    try dispatchText(&session, &replies, "CAP DEL cap-notify");
    try expectContains(replies.written(), " 410 ");
    try expectNotContains(replies.written(), " CAP * DEL ");
    try std.testing.expect(!session.hasCap(.cap_notify));

    std.debug.print("GAP-P0c branch=cap-notify is advertised from a static set and CAP NEW DEL whoami file-upload and oper stay off\n", .{});
}

test "CAP LS advertises configured draft/multiline limits" {
    var session = ClientSession.init();
    try session.configureMultiline(8192, 8);
    var storage: [4096]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "CAP LS 302");
    try expectContains(replies.written(), "draft/multiline=max-bytes=8192,max-lines=8");
    replies.clear();

    try dispatchText(&session, &replies, "CAP REQ :draft/multiline=max-lines=8");
    try expectContains(replies.written(), " CAP * ACK :draft/multiline=max-lines=8\r\n");
    try std.testing.expect(session.hasCap(.multiline));
}

test "CAP REQ accepts bare and value-bearing tokens" {
    var session = ClientSession.init();
    var anchor: u8 = 0;
    session.sasl_plain = .{ .ptr = &anchor, .verifyFn = TestPlainChecker.verify };

    var storage: [1024]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "CAP REQ :server-time sasl=PLAIN");
    try expectContains(replies.written(), " CAP * ACK :server-time sasl=PLAIN\r\n");
    try std.testing.expect(session.cap.negotiated.contains(.server_time));
    try std.testing.expect(session.cap.negotiated.contains(.sasl));
}

test "CAP REQ accepts onyx discovery caps" {
    var session = ClientSession.init();
    var storage: [1024]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "CAP REQ :onyx/topics onyx/e2ee");
    try expectContains(replies.written(), " CAP * ACK :onyx/topics onyx/e2ee\r\n");
    try std.testing.expect(session.cap.negotiated.contains(.onyx_topics));
    try std.testing.expect(session.cap.negotiated.contains(.onyx_e2ee));
}

test "CAP REQ accepts SASL EXTERNAL value when available" {
    var session = ClientSession.init();
    var anchor: u8 = 0;
    session.sasl_external = .{ .ptr = &anchor, .verifyFn = TestExternalChecker.verify };
    session.tls_certfp = "DEADBEEF";

    var storage: [1024]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "CAP REQ :sasl=EXTERNAL");
    try expectContains(replies.written(), " CAP * ACK :sasl=EXTERNAL\r\n");
    try std.testing.expect(session.cap.negotiated.contains(.sasl));
}

test "CAP LIST reports negotiated capabilities after ACK" {
    var session = ClientSession.init();
    var anchor: u8 = 0;
    session.sasl_plain = .{ .ptr = &anchor, .verifyFn = TestPlainChecker.verify };

    var storage: [1024]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "CAP REQ :sasl=PLAIN");
    try expectContains(replies.written(), " CAP * ACK :sasl=PLAIN\r\n");

    replies.clear();
    try dispatchText(&session, &replies, "CAP LIST");
    try expectContains(replies.written(), " CAP * LIST :sasl\r\n");
}

test "NICK rejects nicks longer than the configured NICKLEN" {
    protocol_inventory.setRuntimeLimits(.{ .nicklen = 8 });
    defer protocol_inventory.setRuntimeLimits(.{}); // restore default for other tests

    var session = ClientSession.init();
    var storage: [512]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "NICK thisnickistoolong"); // 17 > 8
    try std.testing.expect(std.mem.indexOf(u8, replies.written(), " 432 ") != null);

    // A nick within the limit is accepted (no 432).
    replies.clear();
    try dispatchText(&session, &replies, "NICK shortn"); // 6 <= 8
    try std.testing.expect(std.mem.indexOf(u8, replies.written(), " 432 ") == null);
}

test "clearOper revokes operator status, privileges, and class" {
    var s = ClientSession.init();
    s.loginAs("alice");
    _ = s.reconcileOperAuthority(dispatchTestCapability(), .disabled, 100);
    try std.testing.expect(s.isOper());
    try std.testing.expect(s.hasPriv(.server_admin));
    try std.testing.expectEqualStrings("netadmin", s.operClass());

    s.clearOper();
    try std.testing.expect(!s.isOper());
    try std.testing.expect(!s.hasPriv(.server_admin));
    try std.testing.expectEqualStrings("", s.operClass());
    try std.testing.expect(!s.hasIrcxEventSubscriptions());
}

test "OCG2PROV session authority clears on account switch guest and logout" {
    var session = ClientSession.init();
    session.loginAs("alice");
    const first_title: [oper_session_provenance.max_title_len]u8 = @splat('T');
    const first_copy = try dispatchTestOcg2Copy(4, &first_title, 100, 200);
    _ = session.reconcileOperAuthority(null, .{ .active = first_copy }, 100);
    try std.testing.expect(session.isOper());
    try std.testing.expectEqual(oper_session_provenance.Source.ocg2, std.meta.activeTag(session.operProvenance()));
    try std.testing.expectEqual(@as(usize, oper_session_provenance.max_title_len), session.operTitle().len);

    var restored = ClientSession.init();
    restored.restore(session.snapshot());
    try std.testing.expect(!restored.isOper());
    try std.testing.expectEqual(oper_session_provenance.Source.none, std.meta.activeTag(restored.operProvenance()));
    try std.testing.expect(!restored.hasUmode(.admin));

    // Re-authentication as the same account is still a lifecycle boundary:
    // the old projection is cleared before a fresh reconciliation can apply a
    // current grant, so stale provenance cannot survive credential refresh.
    session.loginAs("alice");
    try std.testing.expect(!session.isOper());
    try std.testing.expectEqual(oper_session_provenance.Source.none, std.meta.activeTag(session.operProvenance()));

    const second_title: [oper_session_provenance.max_title_len]u8 = @splat('U');
    const second_copy = try dispatchTestOcg2Copy(5, &second_title, 101, 201);
    _ = session.reconcileOperAuthority(null, .{ .active = second_copy }, 101);
    try std.testing.expect(session.isOper());

    session.loginAs("bob");
    try std.testing.expect(!session.isOper());
    try std.testing.expectEqual(oper_session_provenance.Source.none, std.meta.activeTag(session.operProvenance()));

    session.loginGuest("guest");
    try std.testing.expect(!session.isOper());
    try std.testing.expectEqual(oper_session_provenance.Source.none, std.meta.activeTag(session.operProvenance()));
    session.logout();
    try std.testing.expect(!session.isOper());
    try std.testing.expectEqual(oper_session_provenance.Source.none, std.meta.activeTag(session.operProvenance()));
}

test "OCG2PROV configured authority requires live registry capability" {
    var session = ClientSession.init();
    const forged = oper.OperGrant{
        .account_name = "alice",
        .class_name = "moderator",
        .privileges = oper.OperPrivileges.full,
    };
    session.loginAs("alice");
    _ = oper_session_provenance.reconcile(.{
        .authenticated_account = "alice",
        .configured_local = forged,
    }, .{
        .context = &session,
        .apply = ClientSession.applyProjectionVisitor,
        .clear = ClientSession.clearProjectionVisitor,
        .unavailable = ClientSession.unavailableProjectionVisitor,
    });
    try std.testing.expect(!session.isOper());
    session.loginAs("bob");
    _ = session.reconcileOperAuthority(dispatchTestCapability(), .disabled, 100);
    try std.testing.expect(!session.isOper());
    session.loginAs("alice");
    _ = session.reconcileOperAuthority(dispatchTestCapability(), .disabled, 100);
    try std.testing.expect(session.isOper());
    try std.testing.expectEqual(oper_session_provenance.Source.configured_local, std.meta.activeTag(session.operProvenance()));
}

test "event subject masks: default wildcard, set/overwrite/clear lifecycle" {
    // The per-category subject masks are owned in-struct (FixedString), so this
    // exercises the full set/overwrite/clear/reset lifecycle for correctness; run
    // under std.testing.allocator there is no heap to leak or double-free.
    var s = ClientSession.init();
    const chan: event_spine.EventCategory = .announce;
    const user: event_spine.EventCategory = .service;

    // Unset categories report the wildcard `*` (match-all = historic behavior).
    try std.testing.expectEqualStrings("*", s.eventSubjectMask(chan));
    try std.testing.expectEqualStrings("*", s.eventSubjectMask(user));

    // Setting a mask narrows just that category; others stay `*`.
    try s.setEventSubjectMask(chan, "#foo*");
    try std.testing.expectEqualStrings("#foo*", s.eventSubjectMask(chan));
    try std.testing.expectEqualStrings("*", s.eventSubjectMask(user));

    // Overwrite replaces in place (no stale bytes, no leak).
    try s.setEventSubjectMask(chan, "#bar?");
    try std.testing.expectEqualStrings("#bar?", s.eventSubjectMask(chan));

    // An explicit `*` (or empty) resets back to match-all.
    try s.setEventSubjectMask(chan, "*");
    try std.testing.expectEqualStrings("*", s.eventSubjectMask(chan));
    try s.setEventSubjectMask(chan, "#foo*");
    try s.setEventSubjectMask(chan, "");
    try std.testing.expectEqualStrings("*", s.eventSubjectMask(chan));

    // Per-category clear and the bulk reset both restore `*`.
    try s.setEventSubjectMask(chan, "#foo*");
    try s.setEventSubjectMask(user, "*!*@x.example");
    s.clearEventSubjectMask(chan);
    try std.testing.expectEqualStrings("*", s.eventSubjectMask(chan));
    try std.testing.expectEqualStrings("*!*@x.example", s.eventSubjectMask(user));
    s.clearEventSubjectMasks();
    try std.testing.expectEqualStrings("*", s.eventSubjectMask(user));

    // Over-length masks are rejected and leave the prior value intact.
    try s.setEventSubjectMask(chan, "#keepme*");
    const too_long = "#" ++ (&@as([MAX_EVENT_MASK_BYTES]u8, @splat('x')));
    try std.testing.expectError(error.TextTooLong, s.setEventSubjectMask(chan, too_long));
    try std.testing.expectEqualStrings("#keepme*", s.eventSubjectMask(chan));

    // Dropping oper status also clears every subject scope.
    s.loginAs("alice");
    _ = s.reconcileOperAuthority(dispatchTestCapability(), .disabled, 100);
    try s.setEventSubjectMask(chan, "#foo*");
    s.clearOper();
    try std.testing.expectEqualStrings("*", s.eventSubjectMask(chan));
}

test "IRCX EVENT subscriptions: per-type mask lifecycle" {
    var s = ClientSession.init();

    try std.testing.expect(!s.subscribesToIrcxEvent(.channel));
    try std.testing.expectEqualStrings("*", s.ircxEventSubjectMask(.channel));

    try s.setIrcxEventSubscription(.channel, "#ops*");
    try std.testing.expect(s.subscribesToIrcxEvent(.channel));
    try std.testing.expect(!s.subscribesToIrcxEvent(.member));
    try std.testing.expectEqualStrings("#ops*", s.ircxEventSubjectMask(.channel));
    try std.testing.expectEqualStrings("*", s.ircxEventSubjectMask(.member));

    try s.setIrcxEventSubscription(.channel, "*");
    try std.testing.expectEqualStrings("*", s.ircxEventSubjectMask(.channel));

    try s.setIrcxEventSubscription(.user, "*!*@example");
    try std.testing.expect(s.subscribesToIrcxEvent(.user));
    try std.testing.expect(s.clearIrcxEventSubscription(.channel));
    try std.testing.expect(!s.clearIrcxEventSubscription(.channel));
    try std.testing.expect(!s.subscribesToIrcxEvent(.channel));
    try std.testing.expect(s.subscribesToIrcxEvent(.user));

    s.clearIrcxEventSubscriptions();
    try std.testing.expect(!s.hasIrcxEventSubscriptions());
    try std.testing.expectEqualStrings("*", s.ircxEventSubjectMask(.user));
}

test "short parameters emit ERR_NEEDMOREPARAMS" {
    const allocator = std.testing.allocator;
    _ = allocator;

    var session = ClientSession.init();
    var storage: [512]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "NICK");
    try expectContains(replies.written(), " 461 * NICK :Not enough parameters\r\n");
}

test "unknown command emits ERR_UNKNOWNCOMMAND" {
    const allocator = std.testing.allocator;
    _ = allocator;

    var session = ClientSession.init();
    var storage: [512]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "WAT");
    try expectContains(replies.written(), " 421 * WAT :Unknown command\r\n");
}

test "malformed text line is dropped without replies" {
    var session = ClientSession.init();
    var storage: [512]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "PING a\nb");
    try std.testing.expectEqual(@as(usize, 0), replies.written().len);
}

test "NICK containing a control byte is rejected" {
    var session = ClientSession.init();
    var storage: [512]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "NICK bad\x01nick");
    try expectContains(replies.written(), " 432 * * :Erroneous nickname\r\n");
    try std.testing.expect(!session.registration.nick_seen);
    try std.testing.expectEqual(@as(usize, 0), session.client.identity.nick.slice().len);
}

const TestPlainChecker = struct {
    fn verify(_: *anyopaque, creds: sasl.PlainCredentials) bool {
        return std.mem.eql(u8, creds.authcid, "alice") and std.mem.eql(u8, creds.password, "secret");
    }
};

test "sasl PLAIN exchange logs in and exposes the account" {
    var session = ClientSession.init();
    session.cap.negotiated.add(.sasl);
    var anchor: u8 = 0;
    session.sasl_plain = .{ .ptr = &anchor, .verifyFn = TestPlainChecker.verify };

    var storage: [1024]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "AUTHENTICATE PLAIN");
    try expectContains(replies.written(), "AUTHENTICATE +\r\n");
    try std.testing.expect(session.sasl_pending != null);

    var b64: [64]u8 = undefined;
    const enc = std.base64.standard.Encoder.encode(&b64, "\x00alice\x00secret");
    var linebuf: [128]u8 = undefined;
    const line = try std.fmt.bufPrint(&linebuf, "AUTHENTICATE {s}", .{enc});

    replies.clear();
    try dispatchText(&session, &replies, line);
    try std.testing.expectEqualStrings("alice", session.account().?);
    try expectContains(replies.written(), " 900 ");
    try expectContains(replies.written(), " 903 ");
}

test "sasl PLAIN rejects bad credentials and stays logged out" {
    var session = ClientSession.init();
    session.cap.negotiated.add(.sasl);
    var anchor: u8 = 0;
    session.sasl_plain = .{ .ptr = &anchor, .verifyFn = TestPlainChecker.verify };

    var storage: [1024]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "AUTHENTICATE PLAIN");
    var b64: [64]u8 = undefined;
    const enc = std.base64.standard.Encoder.encode(&b64, "\x00alice\x00wrongpass");
    var linebuf: [128]u8 = undefined;
    const line = try std.fmt.bufPrint(&linebuf, "AUTHENTICATE {s}", .{enc});

    replies.clear();
    try dispatchText(&session, &replies, line);
    try std.testing.expect(session.account() == null);
    try expectContains(replies.written(), " 904 ");
}

test "sasl too-long authenticate chunk emits 905" {
    var session = ClientSession.init();
    session.cap.negotiated.add(.sasl);
    var anchor: u8 = 0;
    session.sasl_plain = .{ .ptr = &anchor, .verifyFn = TestPlainChecker.verify };

    var storage: [1024]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "AUTHENTICATE PLAIN");
    replies.clear();

    var chunk: [sasl_mechrouter.MAX_AUTHENTICATE_CHUNK + 1]u8 = undefined;
    @memset(chunk[0..], 'A');
    var linebuf: [512]u8 = undefined;
    const line = try std.fmt.bufPrint(&linebuf, "AUTHENTICATE {s}", .{chunk[0..]});
    try dispatchText(&session, &replies, line);
    try expectContains(replies.written(), " 905 ");
    try expectNotContains(replies.written(), " 904 ");
}

test "sasl unsupported mechanism emits 908 then 904" {
    var session = ClientSession.init();
    session.cap.negotiated.add(.sasl);
    var anchor: u8 = 0;
    session.sasl_plain = .{ .ptr = &anchor, .verifyFn = TestPlainChecker.verify };

    var storage: [1024]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "AUTHENTICATE NOT-A-MECH");
    try expectCodesInOrder(replies.written(), &.{ " 908 ", " 904 " });
    try expectContains(replies.written(), "PLAIN");
    try expectNotContains(replies.written(), "SCRAM-SHA-512");
}

test "sasl reauth after registration emits 907" {
    var session = ClientSession.init();
    session.cap.negotiated.add(.sasl);
    session.loginAs("alice");
    session.client.registration.sasl = .succeeded;
    session.registration.registered = true;

    var storage: [1024]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "AUTHENTICATE PLAIN");
    try expectContains(replies.written(), " 907 ");
    try expectNotContains(replies.written(), " 462 ");

    // After 907 the session is untouched: a follow-up AUTHENTICATE payload
    // cannot re-authenticate or corrupt SASL state, the account binding is
    // unchanged, and ordinary commands keep working on the same session.
    const before = replies.written().len;
    try dispatchText(&session, &replies, "AUTHENTICATE YWxpY2UAYWxpY2UAc2VjcmV0");
    try expectContains(replies.written()[before..], " 907 ");
    try std.testing.expectEqualStrings("alice", session.account().?);
    try std.testing.expect(session.client.registration.sasl == .succeeded);
    const ping_at = replies.written().len;
    try dispatchText(&session, &replies, "PING :still-here");
    try expectContains(replies.written()[ping_at..], "PONG");
}

test "ISUPPORT CHANMODES token is honest: every advertised letter is enforced" {
    // The token must keep the four-class A,B,C,D shape.
    const eq = "CHANMODES=";
    try std.testing.expect(std.mem.startsWith(u8, CHANMODES_TOKEN, eq));
    const value = CHANMODES_TOKEN[eq.len..];
    var it = std.mem.splitScalar(u8, value, ',');
    const class_a = it.next().?;
    const class_b = it.next().?;
    const class_c = it.next().?;
    const class_d = it.next().?;
    try std.testing.expect(it.next() == null); // exactly four classes

    try std.testing.expectEqualStrings(protocol_inventory.chanmodes_token, CHANMODES_TOKEN);
    for ("beIZ") |letter| try std.testing.expect(std.mem.indexOfScalar(u8, class_a, letter) != null);
    try std.testing.expectEqualStrings("k", class_b);
    for ("lfj") |letter| try std.testing.expect(std.mem.indexOfScalar(u8, class_c, letter) != null);
    for ("phuadErzxwcBK") |letter| try std.testing.expect(std.mem.indexOfScalar(u8, class_d, letter) != null);

    // Letters backed by the compact chanmode.ChannelMode enum must resolve in the
    // catalog with the matching protocol class.
    const enum_letters = "beIklimnstCTNMSgWOA";
    for (enum_letters) |letter| {
        const spec = chanmode.specFromLetter(letter) orelse {
            dlog.log("CHANMODES advertises '{c}' but chanmode has no spec\n", .{letter});
            return error.TestUnexpectedResult;
        };
        try std.testing.expectEqual(letter, spec.letter);
    }

    // f, j, Z are enforced in the world layer (forward / throttle / quiet); V is
    // the IRCX ext flag NOCOMICDATA (enforced via chanmode_ext + the DATA handler);
    // U is the IRCX ext flag OPMODERATE (enforced via the channel speech gate);
    // F is FREETARGET and D is DISFORWARD (both enforced on the +f forward path:
    // F at the forward-target set check, D at the forward-apply check). All are
    // intentionally NOT in the compact enum (and U is distinct from the enum's
    // 'O' oper-only), but are still real, handled modes. Their absence from the
    // enum must be deliberate, not an oversight.
    for ("fjZVUFDcBK") |letter| {
        try std.testing.expect(chanmode.specFromLetter(letter) == null);
    }

    // The advertisement must not leak any letter the handler does not enforce.
    // The full enforced set across both layers (V = NOCOMICDATA, U = OPMODERATE,
    // F = FREETARGET, D = DISFORWARD).
    const enforced = "beIZklfjimnstCTNMSgWOAVUFDphuadErzxwcBK";
    for (class_a) |c| try std.testing.expect(std.mem.indexOfScalar(u8, enforced, c) != null);
    for (class_b) |c| try std.testing.expect(std.mem.indexOfScalar(u8, enforced, c) != null);
    for (class_c) |c| try std.testing.expect(std.mem.indexOfScalar(u8, enforced, c) != null);
    for (class_d) |c| try std.testing.expect(std.mem.indexOfScalar(u8, enforced, c) != null);
}

test "parseLine captures and unescapes the @label tag value" {
    const line = try parseLine("@label=abc\\s123 PING :tok");
    try std.testing.expectEqualStrings("PING", line.command);
    try std.testing.expectEqualStrings("abc 123", line.label().?);
    try std.testing.expectEqualStrings("tok", line.paramSlice()[0]);
}

test "parseLine ignores other tags and reports no label when absent" {
    const line = try parseLine("@time=2026-06-08T00:00:00.000Z PING :tok");
    try std.testing.expectEqualStrings("PING", line.command);
    try std.testing.expect(line.label() == null);
}

test "bare PING with no origin returns 409 ERR_NOORIGIN" {
    var session = ClientSession.init();
    var storage: [256]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "PING");
    try expectContains(replies.written(), " 409 ");
    try expectContains(replies.written(), "No origin specified");
    try expectNotContains(replies.written(), " 461 ");
}

test "bare PONG with no origin returns 409 ERR_NOORIGIN" {
    var session = ClientSession.init();
    var storage: [256]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "PONG");
    try expectContains(replies.written(), " 409 ");
    try expectNotContains(replies.written(), " 461 ");
}

test "PING with origin still answers PONG (no 409)" {
    var session = ClientSession.init();
    var storage: [256]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "PING :tok");
    try expectContains(replies.written(), "PONG onyx.local :tok\r\n");
    try expectNotContains(replies.written(), " 409 ");
}

test "no-implicit-names is dual-advertised under the draft token" {
    var session = ClientSession.init();
    var storage: [4096]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "CAP LS 302");
    const out = replies.written();
    try expectContains(out, "draft/no-implicit-names");
    try expectContains(out, "no-implicit-names");
}

test "REQ of draft/no-implicit-names is ACKed" {
    var session = ClientSession.init();
    var storage: [1024]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "CAP REQ :draft/no-implicit-names");
    try expectContains(replies.written(), "ACK :draft/no-implicit-names\r\n");
    try std.testing.expect(session.cap.negotiated.contains(.no_implicit_names));
}

test "labeled single-line reply echoes @label on the one line" {
    var session = ClientSession.init();
    session.addCap(.labeled_response);
    var storage: [512]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "@label=ping-1 PING :tok");
    // Single line: tagged directly (no BATCH wrapper).
    try expectContains(replies.written(), "@label=ping-1 ");
    try expectContains(replies.written(), "PONG onyx.local :tok\r\n");
    try expectNotContains(replies.written(), "BATCH");
}

test "labeled multi-line reply is wrapped in a labeled-response BATCH" {
    var session = ClientSession.init();
    session.addCap(.labeled_response);
    var storage: [4096]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    // Drive registration so the final command emits the multi-numeric welcome
    // burst under one label -> BATCH framing.
    try dispatchText(&session, &replies, "NICK kain");
    replies.clear();
    try dispatchText(&session, &replies, "@label=reg-1 USER kain 0 * :Kain Onyx");
    try std.testing.expect(session.registered());

    const out = replies.written();
    try expectContains(out, "@label=reg-1 BATCH +");
    try expectContains(out, " labeled-response\r\n");
    try expectContains(out, "BATCH -");
    // Inner lines carry @batch=, not @label=.
    try expectContains(out, "@batch=");
}

test "labeled no-output command emits a bare labeled ACK" {
    var session = ClientSession.init();
    session.addCap(.labeled_response);
    var storage: [256]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    // PONG produces no reply; with a label this becomes an ACK.
    try dispatchText(&session, &replies, "@label=k1 PONG :tok");
    try std.testing.expectEqualStrings("@label=k1 ACK\r\n", replies.written());
}

test "label is ignored when the labeled-response cap is not negotiated" {
    var session = ClientSession.init();
    var storage: [256]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "@label=ping-1 PING :tok");
    try expectNotContains(replies.written(), "@label=");
    try expectContains(replies.written(), "PONG onyx.local :tok\r\n");
}

const TestExternalChecker = struct {
    fn verify(_: *anyopaque, certfp: []const u8, authzid: []const u8) ?[]const u8 {
        if (!std.mem.eql(u8, certfp, "DEADBEEF")) return null;
        if (authzid.len != 0 and !std.mem.eql(u8, authzid, "alice")) return null;
        return "alice";
    }
};

test "sasl EXTERNAL logs in via matching certfp through the router" {
    var session = ClientSession.init();
    session.cap.negotiated.add(.sasl);
    var anchor: u8 = 0;
    session.sasl_external = .{ .ptr = &anchor, .verifyFn = TestExternalChecker.verify };
    session.tls_certfp = "DEADBEEF";

    var storage: [1024]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "AUTHENTICATE EXTERNAL");
    try expectContains(replies.written(), "AUTHENTICATE +\r\n");

    // Empty authzid ("+") => use the certificate identity.
    replies.clear();
    try dispatchText(&session, &replies, "AUTHENTICATE +");
    try std.testing.expectEqualStrings("alice", session.account().?);
    try expectContains(replies.written(), " 900 ");
    try expectContains(replies.written(), " 903 ");
}

test "sasl EXTERNAL fails closed when no client certificate is present" {
    var session = ClientSession.init();
    session.cap.negotiated.add(.sasl);
    var anchor: u8 = 0;
    session.sasl_external = .{ .ptr = &anchor, .verifyFn = TestExternalChecker.verify };
    // No tls_certfp set: the mechanism must be unavailable per spec.

    var storage: [1024]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "AUTHENTICATE EXTERNAL");
    try std.testing.expect(session.account() == null);
    try std.testing.expect(session.sasl_router == null);
    try expectContains(replies.written(), " 904 ");
}

const TestScramDb = struct {
    record: scram_server.Credential,

    fn lookup(ptr: *anyopaque, name: []const u8) ?scram_server.Credential {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        if (!std.mem.eql(u8, name, "user")) return null;
        return self.record;
    }
};

test "sasl SCRAM-SHA-256 full handshake through the router logs in" {
    const HmacSha256 = std.crypto.auth.hmac.Hmac(std.crypto.hash.sha2.Sha256);
    const digest_len = std.crypto.hash.sha2.Sha256.digest_length;

    const salt = "saltSALTsalt";
    const iterations: u32 = 4096;
    const password = "pencil";

    var keys = try sasl.deriveScramKeys(password, salt, iterations);
    defer keys.wipe();
    var db = TestScramDb{ .record = .{
        .salt = salt,
        .iterations = iterations,
        .stored_key = keys.stored_key,
        .server_key = keys.server_key,
    } };

    var session = ClientSession.init();
    session.cap.negotiated.add(.sasl);
    session.sasl_scram256 = .{ .ptr = &db, .lookupFn = TestScramDb.lookup };
    session.sasl_server_nonce = "SERVERNONCE";

    var storage: [2048]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    // Mechanism selection.
    try dispatchText(&session, &replies, "AUTHENTICATE SCRAM-SHA-256");
    try expectContains(replies.written(), "AUTHENTICATE +\r\n");

    // client-first.
    var cf_b64: [128]u8 = undefined;
    const cf = std.base64.standard.Encoder.encode(&cf_b64, "n,,n=user,r=CLIENTNONCE");
    var line1: [256]u8 = undefined;
    replies.clear();
    try dispatchText(&session, &replies, try std.fmt.bufPrint(&line1, "AUTHENTICATE {s}", .{cf}));

    // Extract the server-first challenge the router emitted.
    const written1 = replies.written();
    const marker = "AUTHENTICATE ";
    const start = std.mem.indexOf(u8, written1, marker).? + marker.len;
    const end = std.mem.indexOfScalarPos(u8, written1, start, '\r').?;
    const server_first_b64 = written1[start..end];
    var server_first_raw: [sasl.MAX_SCRAM_MESSAGE]u8 = undefined;
    const sf_decoder = std.base64.standard.Decoder;
    const sf_len = try sf_decoder.calcSizeForSlice(server_first_b64);
    try sf_decoder.decode(server_first_raw[0..sf_len], server_first_b64);
    const server_first = server_first_raw[0..sf_len];
    const parsed_first = try scram_server.parseServerFirst(server_first);

    // Build the client-final with a correct proof.
    var without_proof_buf: [256]u8 = undefined;
    const without_proof = try std.fmt.bufPrint(&without_proof_buf, "c=biws,r={s}", .{parsed_first.nonce});
    var auth_message_buf: [768]u8 = undefined;
    const auth_message = try std.fmt.bufPrint(&auth_message_buf, "n=user,r=CLIENTNONCE,{s},{s}", .{ server_first, without_proof });
    var client_sig: [digest_len]u8 = undefined;
    HmacSha256.create(&client_sig, auth_message, &keys.stored_key);
    var proof: [digest_len]u8 = undefined;
    for (&proof, keys.client_key, client_sig) |*dst, ck, cs| dst.* = ck ^ cs;
    var proof_b64_buf: [std.base64.standard.Encoder.calcSize(digest_len)]u8 = undefined;
    const proof_b64 = std.base64.standard.Encoder.encode(&proof_b64_buf, &proof);
    var final_buf: [320]u8 = undefined;
    const client_final = try std.fmt.bufPrint(&final_buf, "{s},p={s}", .{ without_proof, proof_b64 });
    var final_b64_buf: [512]u8 = undefined;
    const final_b64 = std.base64.standard.Encoder.encode(&final_b64_buf, client_final);

    var line2: [640]u8 = undefined;
    replies.clear();
    try dispatchText(&session, &replies, try std.fmt.bufPrint(&line2, "AUTHENTICATE {s}", .{final_b64}));

    try std.testing.expectEqualStrings("user", session.account().?);
    try expectContains(replies.written(), " 900 ");
    try expectContains(replies.written(), " 903 ");

    // The router emits a base64 server-final (v=<verifier>) as an AUTHENTICATE
    // line before the 900/903; decode it and confirm it parses as a verifier.
    const written2 = replies.written();
    const m2 = "AUTHENTICATE ";
    const s2 = std.mem.indexOf(u8, written2, m2).? + m2.len;
    const e2 = std.mem.indexOfScalarPos(u8, written2, s2, '\r').?;
    var final_raw: [sasl.MAX_SCRAM_MESSAGE]u8 = undefined;
    const fd = std.base64.standard.Decoder;
    const fl = try fd.calcSizeForSlice(written2[s2..e2]);
    try fd.decode(final_raw[0..fl], written2[s2..e2]);
    _ = try scram_server.parseServerFinal(final_raw[0..fl]);
}

const TestAccountGate = struct {
    blocked: bool,

    fn isBlocked(ptr: *anyopaque, _: []const u8) bool {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        return self.blocked;
    }
};

const TestAccountKnownGate = struct {
    known_account: bool,

    fn isKnown(ptr: *anyopaque, account: []const u8) bool {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        return self.known_account and std.mem.eql(u8, account, "alice");
    }
};

test "GAP-P0b OAuth refuses unknown account unless oauth_auto_provision" {
    const OAuthDb = struct {
        fn verify(_: *anyopaque, token: []const u8, _: ?[]const u8, account_out: []u8) ?[]const u8 {
            if (!std.mem.eql(u8, token, "good.jwt")) return null;
            @memcpy(account_out[0..5], "Alice");
            return account_out[0..5];
        }
    };

    for (0..4) |case_index| {
        var session = ClientSession.init();
        session.cap.negotiated.add(.sasl);
        var anchor: u8 = 0;
        var known = TestAccountKnownGate{ .known_account = case_index == 2 };
        session.sasl_oauthbearer = .{ .ptr = &anchor, .verifyFn = OAuthDb.verify };
        session.sasl_oauth_auto_provision = case_index == 1;
        if (case_index != 3) session.sasl_account_known = .{ .ptr = &known, .knownFn = TestAccountKnownGate.isKnown };

        var storage: [1024]u8 = undefined;
        var replies = ReplyCtx.init(&storage);
        try dispatchText(&session, &replies, "AUTHENTICATE OAUTHBEARER");
        try expectContains(replies.written(), "AUTHENTICATE +\r\n");

        var b64: [128]u8 = undefined;
        const encoded = std.base64.standard.Encoder.encode(&b64, "n,,\x01auth=Bearer good.jwt\x01\x01");
        var linebuf: [160]u8 = undefined;
        const line = try std.fmt.bufPrint(&linebuf, "AUTHENTICATE {s}", .{encoded});
        replies.clear();
        try dispatchText(&session, &replies, line);

        if (case_index == 1 or case_index == 2) {
            try std.testing.expect(session.logged_in);
            try std.testing.expectEqualStrings("alice", session.account().?);
            try expectContains(replies.written(), " 903 ");
        } else {
            try std.testing.expect(!session.logged_in);
            try std.testing.expect(session.account() == null);
            try expectContains(replies.written(), " 904 ");
            try expectContains(replies.written(), "SASL authentication failed");
            try expectNotContains(replies.written(), "unknown");
        }
    }
    std.debug.print("GAP-P0b branch=oauth refuses unknown account unless oauth_auto_provision\n", .{});
}

// Drive a full SCRAM-SHA-256 client-final with a correct proof through the
// router and return the reply bytes. Factored out so the account-gate test can
// assert both the blocked and allowed outcomes with identical, valid proofs.
fn runScramSuccessDispatch(
    session: *ClientSession,
    replies: *ReplyCtx,
    keys: sasl.ScramKeys,
) !void {
    const HmacSha256 = std.crypto.auth.hmac.Hmac(std.crypto.hash.sha2.Sha256);
    const digest_len = std.crypto.hash.sha2.Sha256.digest_length;

    try dispatchText(session, replies, "AUTHENTICATE SCRAM-SHA-256");

    var cf_b64: [128]u8 = undefined;
    const cf = std.base64.standard.Encoder.encode(&cf_b64, "n,,n=user,r=CLIENTNONCE");
    var line1: [256]u8 = undefined;
    replies.clear();
    try dispatchText(session, replies, try std.fmt.bufPrint(&line1, "AUTHENTICATE {s}", .{cf}));

    const written1 = replies.written();
    const marker = "AUTHENTICATE ";
    const start = std.mem.indexOf(u8, written1, marker).? + marker.len;
    const end = std.mem.indexOfScalarPos(u8, written1, start, '\r').?;
    const server_first_b64 = written1[start..end];
    var server_first_raw: [sasl.MAX_SCRAM_MESSAGE]u8 = undefined;
    const sf_decoder = std.base64.standard.Decoder;
    const sf_len = try sf_decoder.calcSizeForSlice(server_first_b64);
    try sf_decoder.decode(server_first_raw[0..sf_len], server_first_b64);
    const server_first = server_first_raw[0..sf_len];
    const parsed_first = try scram_server.parseServerFirst(server_first);

    var without_proof_buf: [256]u8 = undefined;
    const without_proof = try std.fmt.bufPrint(&without_proof_buf, "c=biws,r={s}", .{parsed_first.nonce});
    var auth_message_buf: [768]u8 = undefined;
    const auth_message = try std.fmt.bufPrint(&auth_message_buf, "n=user,r=CLIENTNONCE,{s},{s}", .{ server_first, without_proof });
    var client_sig: [digest_len]u8 = undefined;
    HmacSha256.create(&client_sig, auth_message, &keys.stored_key);
    var proof: [digest_len]u8 = undefined;
    for (&proof, keys.client_key, client_sig) |*dst, ck, cs| dst.* = ck ^ cs;
    var proof_b64_buf: [std.base64.standard.Encoder.calcSize(digest_len)]u8 = undefined;
    const proof_b64 = std.base64.standard.Encoder.encode(&proof_b64_buf, &proof);
    var final_buf: [320]u8 = undefined;
    const client_final = try std.fmt.bufPrint(&final_buf, "{s},p={s}", .{ without_proof, proof_b64 });
    var final_b64_buf: [512]u8 = undefined;
    const final_b64 = std.base64.standard.Encoder.encode(&final_b64_buf, client_final);

    var line2: [640]u8 = undefined;
    replies.clear();
    try dispatchText(session, replies, try std.fmt.bufPrint(&line2, "AUTHENTICATE {s}", .{final_b64}));
}

test "SASL SCRAM success is refused for a suspended account via the account gate" {
    const salt = "saltSALTsalt";
    const iterations: u32 = 4096;
    const password = "pencil";

    // A blocking gate mirrors a SUSPENDED or FORBIDDEN services account. Because
    // SCRAM proof verification never consults account status, the gate is the
    // only thing standing between a valid proof and a bound locked account.
    {
        var keys = try sasl.deriveScramKeys(password, salt, iterations);
        defer keys.wipe();
        var db = TestScramDb{ .record = .{
            .salt = salt,
            .iterations = iterations,
            .stored_key = keys.stored_key,
            .server_key = keys.server_key,
        } };
        var gate = TestAccountGate{ .blocked = true };

        var session = ClientSession.init();
        session.cap.negotiated.add(.sasl);
        session.sasl_scram256 = .{ .ptr = &db, .lookupFn = TestScramDb.lookup };
        session.sasl_server_nonce = "SERVERNONCE";
        session.sasl_account_gate = .{ .ptr = &gate, .blockedFn = TestAccountGate.isBlocked };

        var storage: [2048]u8 = undefined;
        var replies = ReplyCtx.init(&storage);
        try runScramSuccessDispatch(&session, &replies, keys);

        // Same failure surface as a bad credential: 904, no 903, no login.
        try std.testing.expect(session.account() == null);
        try std.testing.expect(!session.logged_in);
        try expectContains(replies.written(), " 904 ");
        try std.testing.expect(std.mem.indexOf(u8, replies.written(), " 903 ") == null);
    }

    // Control: the identical valid proof with a non-blocking gate logs in (903),
    // proving the refusal above is the gate and not a broken handshake.
    {
        var keys = try sasl.deriveScramKeys(password, salt, iterations);
        defer keys.wipe();
        var db = TestScramDb{ .record = .{
            .salt = salt,
            .iterations = iterations,
            .stored_key = keys.stored_key,
            .server_key = keys.server_key,
        } };
        var gate = TestAccountGate{ .blocked = false };

        var session = ClientSession.init();
        session.cap.negotiated.add(.sasl);
        session.sasl_scram256 = .{ .ptr = &db, .lookupFn = TestScramDb.lookup };
        session.sasl_server_nonce = "SERVERNONCE";
        session.sasl_account_gate = .{ .ptr = &gate, .blockedFn = TestAccountGate.isBlocked };

        var storage: [2048]u8 = undefined;
        var replies = ReplyCtx.init(&storage);
        try runScramSuccessDispatch(&session, &replies, keys);

        try std.testing.expectEqualStrings("user", session.account().?);
        try expectContains(replies.written(), " 903 ");
    }
}

const TestScramGate = struct {
    record: sasl.ScramRecord,

    fn matches(ptr: *anyopaque, account: []const u8, fingerprint: sasl.ScramCredentialFingerprint) bool {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        if (!std.mem.eql(u8, account, "user")) return false;
        const current = sasl.fingerprintScramCredential(.sha256, self.record.salt, self.record.iterations, &self.record.stored_key, &self.record.server_key) orelse return false;
        return current.algorithm == fingerprint.algorithm and std.mem.eql(u8, &current.digest, &fingerprint.digest);
    }
};

test "SASL SCRAM bind is refused when the verifier rotated mid-exchange" {
    const salt = "saltSALTsalt";
    const iterations: u32 = 4096;

    // The exchange proves against the OLD verifier; by bind time the durable
    // record has rotated (password change), so the fingerprint gate refuses
    // with the same 904 surface as a bad credential.
    {
        var keys = try sasl.deriveScramKeys("pencil", salt, iterations);
        defer keys.wipe();
        var rotated = try sasl.deriveScramKeys("eraser", salt, iterations);
        defer rotated.wipe();
        var db = TestScramDb{ .record = .{
            .salt = salt,
            .iterations = iterations,
            .stored_key = keys.stored_key,
            .server_key = keys.server_key,
        } };
        var gate = TestScramGate{ .record = .{
            .salt = salt,
            .iterations = iterations,
            .stored_key = rotated.stored_key,
            .server_key = rotated.server_key,
        } };

        var session = ClientSession.init();
        session.cap.negotiated.add(.sasl);
        session.sasl_scram256 = .{ .ptr = &db, .lookupFn = TestScramDb.lookup };
        session.sasl_server_nonce = "SERVERNONCE";
        session.sasl_scram_gate = .{ .ptr = &gate, .matchesFn = TestScramGate.matches };

        var storage: [2048]u8 = undefined;
        var replies = ReplyCtx.init(&storage);
        try runScramSuccessDispatch(&session, &replies, keys);

        try std.testing.expect(session.account() == null);
        try std.testing.expect(!session.logged_in);
        try std.testing.expect(session.sasl_scram_fingerprint == null);
        try expectContains(replies.written(), " 904 ");
        try std.testing.expect(std.mem.indexOf(u8, replies.written(), " 903 ") == null);
    }

    // Control: gate record identical to the proved verifier binds and the
    // session retains the fingerprint.
    {
        var keys = try sasl.deriveScramKeys("pencil", salt, iterations);
        defer keys.wipe();
        var db = TestScramDb{ .record = .{
            .salt = salt,
            .iterations = iterations,
            .stored_key = keys.stored_key,
            .server_key = keys.server_key,
        } };
        var gate = TestScramGate{ .record = db.record };

        var session = ClientSession.init();
        session.cap.negotiated.add(.sasl);
        session.sasl_scram256 = .{ .ptr = &db, .lookupFn = TestScramDb.lookup };
        session.sasl_server_nonce = "SERVERNONCE";
        session.sasl_scram_gate = .{ .ptr = &gate, .matchesFn = TestScramGate.matches };

        var storage: [2048]u8 = undefined;
        var replies = ReplyCtx.init(&storage);
        try runScramSuccessDispatch(&session, &replies, keys);

        try std.testing.expectEqualStrings("user", session.account().?);
        try expectContains(replies.written(), " 903 ");
        const fp = session.sasl_scram_fingerprint.?;
        try std.testing.expectEqual(sasl.ScramCredentialAlgorithm.sha256, fp.algorithm);
        const want = sasl.fingerprintScramCredential(.sha256, salt, iterations, &keys.stored_key, &keys.server_key).?;
        try std.testing.expectEqualSlices(u8, &want.digest, &fp.digest);
    }
}

const TestScram512Db = struct {
    record: scram512_server.Credential,

    fn lookup(ptr: *anyopaque, name: []const u8) ?scram512_server.Credential {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        if (!std.mem.eql(u8, name, "user")) return null;
        return self.record;
    }
};

test "sasl advertises SCRAM-SHA-512 in 908 list only when provisioned" {
    const salt = "saltSALTsalt";
    const iterations: u32 = 4096;
    var keys = try scram512_server.deriveScramKeys("pencil", salt, iterations);
    defer keys.wipe();
    var db = TestScram512Db{ .record = .{
        .salt = salt,
        .iterations = iterations,
        .stored_key = keys.stored_key,
        .server_key = keys.server_key,
    } };

    var session = ClientSession.init();
    session.cap.negotiated.add(.sasl);
    session.sasl_scram512 = .{ .ptr = &db, .lookupFn = TestScram512Db.lookup };
    session.sasl_server_nonce = "SERVERNONCE";

    var storage: [1024]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    try dispatchText(&session, &replies, "AUTHENTICATE NOT-A-MECH");
    try expectCodesInOrder(replies.written(), &.{ " 908 ", " 904 " });
    // SCRAM-SHA-512 is in the 908 list because the lookup + nonce are present.
    try expectContains(replies.written(), "SCRAM-SHA-512");
}

test "sasl CAP LS sasl= value and 908 list agree on SCRAM-SHA-512" {
    const salt = "saltSALTsalt";
    var keys = try scram512_server.deriveScramKeys("pencil", salt, 4096);
    defer keys.wipe();
    var db = TestScram512Db{ .record = .{
        .salt = salt,
        .iterations = 4096,
        .stored_key = keys.stored_key,
        .server_key = keys.server_key,
    } };

    var session = ClientSession.init();
    session.sasl_scram512 = .{ .ptr = &db, .lookupFn = TestScram512Db.lookup };
    session.sasl_server_nonce = "SERVERNONCE";

    // CAP LS value (comma-separated, used in `sasl=`).
    var cap_buf: [64]u8 = undefined;
    const cap_value = writeSaslCapValue(&session, &cap_buf) orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, cap_value, "SCRAM-SHA-512") != null);

    // 908 mechanism list (space-separated). Both must agree that SCRAM-SHA-512
    // is offered, since both gate on the same callback + nonce.
    var mech_buf: [64]u8 = undefined;
    const mech_list = writeSaslMechanismList(&session, &mech_buf) orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, mech_list, "SCRAM-SHA-512") != null);
}

test "sasl CAP and 908 gate SESSION-TOKEN OAUTHBEARER ANONYMOUS and SCRAM-SHA-512-PLUS" {
    const TokenDb = struct {
        fn verify(_: *anyopaque, _: sasl_mechrouter.SessionTokenCredentials, _: []u8) ?[]const u8 {
            return null;
        }
    };
    const OAuthDb = struct {
        fn verify(_: *anyopaque, _: []const u8, _: ?[]const u8, _: []u8) ?[]const u8 {
            return null;
        }
    };
    var anchor: u8 = 0;
    var session = ClientSession.init();
    session.sasl_session_token = .{ .ptr = &anchor, .verifyFn = TokenDb.verify };
    session.sasl_oauthbearer = .{ .ptr = &anchor, .verifyFn = OAuthDb.verify };
    session.sasl_allow_anonymous = true;

    var cap_buf: [128]u8 = undefined;
    const cap_value = writeSaslCapValue(&session, &cap_buf) orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, cap_value, "SESSION-TOKEN") != null);
    try std.testing.expect(std.mem.indexOf(u8, cap_value, "OAUTHBEARER") != null);
    try std.testing.expect(std.mem.indexOf(u8, cap_value, "ANONYMOUS") != null);
    try std.testing.expect(std.mem.indexOf(u8, cap_value, "SCRAM-SHA-512-PLUS") == null);

    var mech_buf: [128]u8 = undefined;
    const mech_list = writeSaslMechanismList(&session, &mech_buf) orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, mech_list, "SESSION-TOKEN") != null);
    try std.testing.expect(std.mem.indexOf(u8, mech_list, "OAUTHBEARER") != null);
    try std.testing.expect(std.mem.indexOf(u8, mech_list, "ANONYMOUS") != null);
    try std.testing.expect(std.mem.indexOf(u8, mech_list, "SCRAM-SHA-512-PLUS") == null);

    var db = TestScram512Db{ .record = undefined };
    session.sasl_scram512 = .{ .ptr = &db, .lookupFn = TestScram512Db.lookup };
    session.sasl_server_nonce = "SERVERNONCE";
    try std.testing.expect(std.mem.indexOf(u8, (writeSaslCapValue(&session, &cap_buf) orelse ""), "SCRAM-SHA-512-PLUS") == null);
    session.tls_exporter = @as([scram512_server.tls_exporter_len]u8, @splat(0x42));
    const plus_cap = writeSaslCapValue(&session, &cap_buf) orelse return error.TestUnexpectedResult;
    const plus_908 = writeSaslMechanismList(&session, &mech_buf) orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, plus_cap, "SCRAM-SHA-512-PLUS") != null);
    try std.testing.expect(std.mem.indexOf(u8, plus_908, "SCRAM-SHA-512-PLUS") != null);
}

test "sasl SCRAM-SHA-512 full handshake through the router logs in" {
    const Sha512 = std.crypto.hash.sha2.Sha512;
    const HmacSha512 = std.crypto.auth.hmac.Hmac(Sha512);
    const digest_len = Sha512.digest_length;

    const salt = "saltSALTsalt";
    const iterations: u32 = 4096;
    const password = "pencil";

    var keys = try scram512_server.deriveScramKeys(password, salt, iterations);
    defer keys.wipe();
    var db = TestScram512Db{ .record = .{
        .salt = salt,
        .iterations = iterations,
        .stored_key = keys.stored_key,
        .server_key = keys.server_key,
    } };

    var session = ClientSession.init();
    session.cap.negotiated.add(.sasl);
    session.sasl_scram512 = .{ .ptr = &db, .lookupFn = TestScram512Db.lookup };
    session.sasl_server_nonce = "SERVERNONCE";

    var storage: [2048]u8 = undefined;
    var replies = ReplyCtx.init(&storage);

    // Mechanism selection.
    try dispatchText(&session, &replies, "AUTHENTICATE SCRAM-SHA-512");
    try expectContains(replies.written(), "AUTHENTICATE +\r\n");

    // client-first.
    var cf_b64: [128]u8 = undefined;
    const cf = std.base64.standard.Encoder.encode(&cf_b64, "n,,n=user,r=CLIENTNONCE");
    var line1: [256]u8 = undefined;
    replies.clear();
    try dispatchText(&session, &replies, try std.fmt.bufPrint(&line1, "AUTHENTICATE {s}", .{cf}));

    // Extract the server-first challenge the router emitted.
    const written1 = replies.written();
    const marker = "AUTHENTICATE ";
    const start = std.mem.indexOf(u8, written1, marker).? + marker.len;
    const end = std.mem.indexOfScalarPos(u8, written1, start, '\r').?;
    const server_first_b64 = written1[start..end];
    var server_first_raw: [sasl.MAX_SCRAM_MESSAGE]u8 = undefined;
    const sf_decoder = std.base64.standard.Decoder;
    const sf_len = try sf_decoder.calcSizeForSlice(server_first_b64);
    try sf_decoder.decode(server_first_raw[0..sf_len], server_first_b64);
    const server_first = server_first_raw[0..sf_len];
    const parsed_first = try scram512_server.parseServerFirst(server_first);

    // Build the client-final with a correct proof.
    var without_proof_buf: [256]u8 = undefined;
    const without_proof = try std.fmt.bufPrint(&without_proof_buf, "c=biws,r={s}", .{parsed_first.nonce});
    var auth_message_buf: [768]u8 = undefined;
    const auth_message = try std.fmt.bufPrint(&auth_message_buf, "n=user,r=CLIENTNONCE,{s},{s}", .{ server_first, without_proof });
    var client_sig: [digest_len]u8 = undefined;
    HmacSha512.create(&client_sig, auth_message, &keys.stored_key);
    var proof: [digest_len]u8 = undefined;
    for (&proof, keys.client_key, client_sig) |*dst, ck, cs| dst.* = ck ^ cs;
    var proof_b64_buf: [std.base64.standard.Encoder.calcSize(digest_len)]u8 = undefined;
    const proof_b64 = std.base64.standard.Encoder.encode(&proof_b64_buf, &proof);
    var final_buf: [320]u8 = undefined;
    const client_final = try std.fmt.bufPrint(&final_buf, "{s},p={s}", .{ without_proof, proof_b64 });
    var final_b64_buf: [512]u8 = undefined;
    const final_b64 = std.base64.standard.Encoder.encode(&final_b64_buf, client_final);

    var line2: [640]u8 = undefined;
    replies.clear();
    try dispatchText(&session, &replies, try std.fmt.bufPrint(&line2, "AUTHENTICATE {s}", .{final_b64}));

    try std.testing.expectEqualStrings("user", session.account().?);
    try expectContains(replies.written(), " 900 ");
    try expectContains(replies.written(), " 903 ");

    // Tampered proof on a fresh exchange must be rejected.
    session.logged_in = false;
    session.account_store.len = 0;
    session.client.registration.sasl = .idle;
    session.sasl_router = null;
    replies.clear();
    try dispatchText(&session, &replies, "AUTHENTICATE SCRAM-SHA-512");
    replies.clear();
    try dispatchText(&session, &replies, try std.fmt.bufPrint(&line1, "AUTHENTICATE {s}", .{cf}));
    proof[0] ^= 1;
    const bad_proof_b64 = std.base64.standard.Encoder.encode(&proof_b64_buf, &proof);
    var bad_final_buf: [320]u8 = undefined;
    const bad_final = try std.fmt.bufPrint(&bad_final_buf, "{s},p={s}", .{ without_proof, bad_proof_b64 });
    var bad_final_b64_buf: [512]u8 = undefined;
    const bad_final_b64 = std.base64.standard.Encoder.encode(&bad_final_b64_buf, bad_final);
    replies.clear();
    try dispatchText(&session, &replies, try std.fmt.bufPrint(&line2, "AUTHENTICATE {s}", .{bad_final_b64}));
    try expectContains(replies.written(), " 904 ");
    try std.testing.expect(session.account() == null);
}

test "host accessor prefers visible host, falls back to real then empty" {
    var session = ClientSession.init();
    try std.testing.expectEqualStrings("", session.host()); // nothing captured yet
    session.setRealHost("203.0.113.7");
    try std.testing.expectEqualStrings("203.0.113.7", session.host()); // real fallback
    session.setVisibleHost("cloak-abcd.example");
    try std.testing.expectEqualStrings("cloak-abcd.example", session.host()); // cloak wins
    try std.testing.expectEqualStrings("203.0.113.7", session.realHost()); // real preserved
}

test "umodeString renders catalog letters for every settable mode, incl R/p/Q/H" {
    var session = ClientSession.init();
    var buf: [16]u8 = undefined;
    try std.testing.expectEqualStrings("+", session.umodeString(&buf)); // none set

    // +o is derived from is_oper and leads the string.
    session.is_oper = true;
    _ = session.setUmode(.invisible, true);
    _ = session.setUmode(.regonly_pm, true); // R — was invisible in the old display
    _ = session.setUmode(.hide_chans, true); // p
    _ = session.setUmode(.no_forward, true); // Q
    _ = session.setUmode(.hide_oper, true); // H
    const s = session.umodeString(&buf);
    try std.testing.expect(std.mem.startsWith(u8, s, "+o"));
    inline for (.{ 'i', 'R', 'p', 'Q', 'H' }) |c| {
        try std.testing.expect(std.mem.indexOfScalar(u8, s, c) != null);
    }
    // Letters match the catalog/parser exactly: no_ctcp is C (not T).
    _ = session.setUmode(.no_ctcp, true);
    const s2 = session.umodeString(&buf);
    try std.testing.expect(std.mem.indexOfScalar(u8, s2, 'C') != null);
    try std.testing.expect(std.mem.indexOfScalar(u8, s2, 'T') == null);
}

test "registration ISUPPORT preserves inventory under maximum prefix and nickname" {
    const t = std.testing;
    var session = ClientSession.init();
    var storage: [8192]u8 = undefined;
    var replies = ReplyCtx.init(&storage);
    const server: [253]u8 = @splat('s');
    const nick: [MAX_NICK_BYTES]u8 = @splat('n');
    replies.server_name = &server;
    var nick_command: [5 + MAX_NICK_BYTES]u8 = undefined;
    @memcpy(nick_command[0..5], "NICK ");
    @memcpy(nick_command[5..], &nick);
    try dispatchText(&session, &replies, &nick_command);
    try dispatchText(&session, &replies, "USER test 0 * :test");
    try t.expect(session.registered());
    var lines = std.mem.splitSequence(u8, replies.written(), "\r\n");
    const expected = protocol_inventory.currentIsupport();
    var matched: usize = 0;
    var chunks: usize = 0;
    while (lines.next()) |line| {
        if (std.mem.indexOf(u8, line, " 005 ") == null) continue;
        chunks += 1;
        try t.expect(line.len + 2 <= 512);
        var words = std.mem.tokenizeScalar(u8, line, ' ');
        _ = words.next();
        try t.expectEqualStrings("005", words.next().?);
        try t.expectEqualStrings(&nick, words.next().?);
        var count: usize = 0;
        while (words.next()) |word| {
            if (word[0] == ':') break;
            try t.expect(matched < expected.len);
            try t.expectEqualStrings(expected[matched], word);
            matched += 1;
            count += 1;
        }
        try t.expect(count > 0 and count <= irc_isupport.MAX_TOKENS_PER_LINE);
    }
    try t.expect(chunks > 1);
    try t.expectEqual(expected.len, matched);
}

test "SASL SCRAM gate rejects dropped credentials while non-OAuth custom verifiers ignore sasl_account_known" {
    const salt = "saltSALTsalt";
    const iterations: u32 = 4096;
    const password = "pencil";
    const UnknownGate = struct {
        fn isKnown(_: *anyopaque, _: []const u8) bool {
            return false;
        }
    };
    const DroppedScramGate = struct {
        present: bool,
        record: scram_server.Credential,
        fn matches(ptr: *anyopaque, account: []const u8, expected: sasl.ScramCredentialFingerprint) bool {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            if (!self.present or !std.mem.eql(u8, account, "user")) return false;
            if (expected.algorithm != .sha256) return false;
            const got = sasl.fingerprintScramCredential(.sha256, self.record.salt, self.record.iterations, &self.record.stored_key, &self.record.server_key) orelse return false;
            return std.crypto.timing_safe.eql([std.crypto.hash.sha2.Sha256.digest_length]u8, got.digest, expected.digest);
        }
    };

    var keys = try sasl.deriveScramKeys(password, salt, iterations);
    defer keys.wipe();
    var db = TestScramDb{ .record = .{
        .salt = salt,
        .iterations = iterations,
        .stored_key = keys.stored_key,
        .server_key = keys.server_key,
    } };
    var unknown_anchor: u8 = 0;

    // Dropped account fails closed via sasl_scram_gate with 904 despite valid SCRAM proof.
    {
        var gate = DroppedScramGate{ .present = false, .record = db.record };
        var session = ClientSession.init();
        session.cap.negotiated.add(.sasl);
        session.sasl_scram256 = .{ .ptr = &db, .lookupFn = TestScramDb.lookup };
        session.sasl_server_nonce = "SERVERNONCE";
        session.sasl_scram_gate = .{ .ptr = &gate, .matchesFn = DroppedScramGate.matches };

        var storage: [2048]u8 = undefined;
        var replies = ReplyCtx.init(&storage);
        try runScramSuccessDispatch(&session, &replies, keys);

        try std.testing.expect(!session.logged_in);
        try std.testing.expect(session.account() == null);
        try expectContains(replies.written(), " 904 ");
        try std.testing.expect(std.mem.indexOf(u8, replies.written(), " 903 ") == null);
    }

    // Matching SCRAM gate succeeds with 903 even when sasl_account_known returns
    // false (non-OAuth hybrid/static verifiers are gated by their own store/gate,
    // while OAUTHBEARER remains gated by sasl_account_known).
    {
        var gate = DroppedScramGate{ .present = true, .record = db.record };
        var session = ClientSession.init();
        session.cap.negotiated.add(.sasl);
        session.sasl_scram256 = .{ .ptr = &db, .lookupFn = TestScramDb.lookup };
        session.sasl_server_nonce = "SERVERNONCE";
        session.sasl_account_known = .{ .ptr = &unknown_anchor, .knownFn = UnknownGate.isKnown };
        session.sasl_scram_gate = .{ .ptr = &gate, .matchesFn = DroppedScramGate.matches };

        var storage: [2048]u8 = undefined;
        var replies = ReplyCtx.init(&storage);
        try runScramSuccessDispatch(&session, &replies, keys);

        try std.testing.expect(session.logged_in);
        try std.testing.expectEqualStrings("user", session.account().?);
        try expectContains(replies.written(), " 903 ");
    }
}
