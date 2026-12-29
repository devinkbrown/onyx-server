// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! IRC `FILEHOST` command handler (`TICKET <avb|bgb>` and `STATUS`).
//!
//! Issues single-use upload tickets over TLS for authenticated accounts and
//! reports per-account/global disk quotas. Never broadcasts ticket material;
//! scratch buffers holding ticket bytes are zeroized before return.

const std = @import("std");
const server_mod = @import("../server.zig");
const filehost_store = @import("../filehost_store.zig");
const dispatch = @import("../dispatch.zig");

const ConnState = server_mod.ConnState;
const irc_line = server_mod.irc_line;
const default_reply_bytes = server_mod.default_reply_bytes;

pub fn handleFilehost(self: anytype, conn: *ConnState, parsed: *const irc_line.LineView) !void {
    const listener = if (self.filehost_listener) |*l| l else {
        try self.failReply(conn, "FILEHOST", "DISABLED", "Filehost is not enabled on this server");
        return;
    };
    const blobs = if (self.filehost_blobs) |*b| b else {
        try self.failReply(conn, "FILEHOST", "DISABLED", "Filehost is not enabled on this server");
        return;
    };
    const tickets = self.filehost_tickets orelse {
        try self.failReply(conn, "FILEHOST", "DISABLED", "Filehost is not enabled on this server");
        return;
    };
    if (parsed.param_count < 1) {
        try self.failReply(conn, "FILEHOST", "NEED_MORE_PARAMS", "Usage: FILEHOST TICKET <avb|bgb> | FILEHOST STATUS");
        return;
    }
    const sub = parsed.paramSlice()[0];
    if (std.ascii.eqlIgnoreCase(sub, "TICKET")) {
        if (!conn.is_tls) {
            try self.failReply(conn, "FILEHOST", "TLS_REQUIRED", "TLS is required to mint upload tickets");
            return;
        }
        const account = conn.session.account() orelse {
            try self.failReply(conn, "FILEHOST", "ACCOUNT_REQUIRED", "Log in to an account before minting upload tickets");
            return;
        };
        if (parsed.param_count < 2) {
            try self.failReply(conn, "FILEHOST", "NEED_MORE_PARAMS", "Usage: FILEHOST TICKET <avb|bgb>");
            return;
        }
        const kind = filehost_store.Kind.parse(parsed.paramSlice()[1]) orelse {
            try self.failReply(conn, "FILEHOST", "INVALID_KIND", "Kind must be avb or bgb");
            return;
        };
        if (blobs.accountBytes(account) >= self.config.filehost_account_quota_bytes) {
            try self.failReply(conn, "FILEHOST", "ACCOUNT_QUOTA", "Account filehost storage quota exceeded");
            return;
        }
        if (blobs.totalBytes() >= self.config.filehost_total_quota_bytes) {
            try self.failReply(conn, "FILEHOST", "STORAGE_FULL", "Server filehost storage quota exceeded");
            return;
        }
        var ticket = tickets.mintNow(blobs.io, account, kind) catch |err| {
            return switch (err) {
                error.AccountInvalid => self.failReply(conn, "FILEHOST", "ACCOUNT_INVALID", "Account name is not valid for filehost uploads"),
                error.Full => self.failReply(conn, "FILEHOST", "TEMPORARILY_UNAVAILABLE", "Upload ticket table is full; retry shortly"),
            };
        };
        defer std.crypto.secureZero(u8, &ticket);

        var line_buf: [default_reply_bytes]u8 = undefined;
        defer std.crypto.secureZero(u8, &line_buf);
        const base = listener.publicBase();
        if (dispatch.hasControlByte(base)) {
            try self.failReply(conn, "FILEHOST", "TEMPORARILY_UNAVAILABLE", "Filehost URL configuration is invalid");
            return;
        }
        const line = std.fmt.bufPrint(
            &line_buf,
            "NOTE FILEHOST TICKET {s} {s}/upload?kind={s} {d} {d} :{s}\r\n",
            .{
                kind.ext(),
                base,
                kind.ext(),
                self.config.filehost_ticket_ttl_secs,
                listener.config.max_body,
                &ticket,
            },
        ) catch {
            try self.failReply(conn, "FILEHOST", "TEMPORARILY_UNAVAILABLE", "Reply buffer overflow");
            return;
        };
        if (conn.session.hasCap(.standard_replies)) {
            try server_mod.appendToConn(conn, line);
        } else {
            var notice_buf: [default_reply_bytes]u8 = undefined;
            defer std.crypto.secureZero(u8, &notice_buf);
            const notice = std.fmt.bufPrint(
                &notice_buf,
                "NOTE FILEHOST TICKET {s} {s}/upload?kind={s} {d} {d} :{s}",
                .{
                    kind.ext(),
                    base,
                    kind.ext(),
                    self.config.filehost_ticket_ttl_secs,
                    listener.config.max_body,
                    &ticket,
                },
            ) catch {
                try self.failReply(conn, "FILEHOST", "TEMPORARILY_UNAVAILABLE", "Reply buffer overflow");
                return;
            };
            try self.noticeTo(conn, notice);
        }
        return;
    }
    if (std.ascii.eqlIgnoreCase(sub, "STATUS")) {
        const account = conn.session.account() orelse {
            try self.failReply(conn, "FILEHOST", "ACCOUNT_REQUIRED", "Log in to an account to inspect filehost quota");
            return;
        };
        var detail_buf: [default_reply_bytes]u8 = undefined;
        const base = listener.publicBase();
        const detail = std.fmt.bufPrint(
            &detail_buf,
            "used={d} account_quota={d} total_used={d} total_quota={d} max_body={d} ttl={d} base={s}",
            .{
                blobs.accountBytes(account),
                self.config.filehost_account_quota_bytes,
                blobs.totalBytes(),
                self.config.filehost_total_quota_bytes,
                listener.config.max_body,
                self.config.filehost_ticket_ttl_secs,
                base,
            },
        ) catch return;
        try self.noteReply(conn, "FILEHOST", "STATUS", detail);
        return;
    }
    try self.failReply(conn, "FILEHOST", "INVALID_SUBCOMMAND", "Usage: FILEHOST TICKET <avb|bgb> | FILEHOST STATUS");
}
