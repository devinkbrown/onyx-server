// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! ircx module — IRCX protocol command family (CREATE lives in channel.ops;
//! this covers IRCX/ISIRCX/DATA/REQUEST/REPLY/WHISPER/PROP/ACCESS/EVENT/MODEX/
//! LISTX). Thin thunks over existing LinuxServer handlers. See 17-module-system.md.
const registry = @import("../registry.zig");
const Core = @import("../module_core.zig").Core;
const ircx_directory = @import("../ircx_directory.zig");
const I = registry.CommandInvocation;

fn ircxOn(c: *anyopaque, _: I) anyerror!void {
    const x = Core.from(c);
    if (x.parsed.param_count >= 1) {
        try ircx_directory.handleIrcxExtended(x.server, x.id, x.conn, x.parsed);
        return;
    }
    try x.server.handleIrcx(x.conn, true);
}
fn ircxQuery(c: *anyopaque, _: I) anyerror!void {
    const x = Core.from(c);
    try x.server.handleIrcx(x.conn, false);
}
fn data(c: *anyopaque, _: I) anyerror!void {
    const x = Core.from(c);
    try x.server.handleData(x.id, x.conn, x.parsed);
}
fn whisper(c: *anyopaque, _: I) anyerror!void {
    const x = Core.from(c);
    try x.server.handleWhisper(x.id, x.conn, x.parsed);
}
fn prop(c: *anyopaque, _: I) anyerror!void {
    const x = Core.from(c);
    try x.server.handleProp(x.id, x.conn, x.parsed);
}
fn access(c: *anyopaque, _: I) anyerror!void {
    const x = Core.from(c);
    try x.server.handleAccess(x.id, x.conn, x.parsed);
}
fn saccess(c: *anyopaque, _: I) anyerror!void {
    const x = Core.from(c);
    try x.server.handleSaccess(x.conn, x.parsed);
}
fn auth(c: *anyopaque, _: I) anyerror!void {
    const x = Core.from(c);
    try x.server.handleIrcxAuth(x.id, x.conn, x.parsed);
}
fn event(c: *anyopaque, _: I) anyerror!void {
    const x = Core.from(c);
    try x.server.handleEvent(x.conn, x.parsed);
}
fn modex(c: *anyopaque, _: I) anyerror!void {
    const x = Core.from(c);
    try x.server.handleModex(x.id, x.conn, x.parsed);
}
fn listx(c: *anyopaque, _: I) anyerror!void {
    const x = Core.from(c);
    try x.server.handleListx(x.conn, x.parsed);
}

pub const module = registry.Module{
    .id = "ircx",
    .commands = &.{
        .{ .name = "IRCX", .handler = ircxOn },
        .{ .name = "ISIRCX", .handler = ircxQuery },
        .{ .name = "DATA", .handler = data },
        .{ .name = "REQUEST", .handler = data },
        .{ .name = "REPLY", .handler = data },
        .{ .name = "WHISPER", .handler = whisper },
        .{ .name = "PROP", .handler = prop },
        .{
            .name = "ACCESS",
            .handler = access,
            .summary = "manage, explain, preview, or undo channel ACCESS entries",
            .help_long =
            \\Usage: ACCESS <channel> <LIST|ADD|DELETE|CLEAR|EXPLAIN|PREVIEW|UNDO> ...
            \\Example: ACCESS #room PREVIEW HOST *!*@example.com alice!u@example.com
            \\Example: ACCESS #room UNDO 1
            ,
        },
        .{ .name = "SACCESS", .access = .oper, .handler = saccess },
        .{ .name = "AUTH", .handler = auth },
        .{ .name = "EVENT", .handler = event },
        .{ .name = "MODEX", .handler = modex },
        .{ .name = "LISTX", .handler = listx },
    },
};
