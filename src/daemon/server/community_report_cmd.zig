// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

const std = @import("std");
const irc_line = @import("irc_line.zig");
const reporting = @import("../community_reporting.zig");
const server = @import("../server.zig");

pub fn handle(self: *server.LinuxServer, conn: *server.ConnState, parsed: *const irc_line.LineView) !void {
    const config = self.config.community_reporting;
    if (!conn.is_tls or !conn.session.hasCap(.onyx_report) or !config.enabled() or
        !self.authenticationAvailable() or self.config.account_services == null)
        return self.failReply(conn, "REPORT", "UNAVAILABLE", "Private reporting is unavailable");
    const params = parsed.paramSlice();
    if (params.len == 0)
        return self.failReply(conn, "REPORT", "INVALID_REQUEST", "Use REPORT INFO to find the private recipient");
    const io = self.config.crypto_io orelse
        return self.failReply(conn, "REPORT", "UNAVAILABLE", "Private reporting is unavailable");

    if (std.ascii.eqlIgnoreCase(params[0], "INFO") and params.len == 1) {
        // INFO is available before account proof. Describe configuration
        // without giving a guest a synchronous storage operation.
        var buffer: [96]u8 = undefined;
        try self.noticeTo(conn, try std.fmt.bufPrint(&buffer, "REPORT INFO {s}", .{config.recipient.?}));
        conn.community_report_confirmation = config.recipientContext();
        return;
    }
    const account = conn.session.account() orelse
        return self.failReply(conn, "REPORT", "ACCOUNT_REQUIRED", "Sign in to submit a private report");
    const services = self.config.account_services.?;
    if (!services.accountIsRegistered(account) or services.accountAuthBlocked(account))
        return self.failReply(conn, "REPORT", "ACCOUNT_REQUIRED", "Sign in with an active account to use private reporting");

    if (std.ascii.eqlIgnoreCase(params[0], "SUBMIT") and params.len == 5) {
        const confirmed = conn.community_report_confirmation orelse
            return self.failReply(conn, "REPORT", "INVALID_REQUEST", "Open the report form again to confirm the recipient");
        if (!std.mem.eql(u8, &confirmed, &config.recipientContext()))
            return self.failReply(conn, "REPORT", "INVALID_REQUEST", "Open the report form again to confirm the recipient");
        const reason = std.meta.stringToEnum(reporting.Reason, params[3]) orelse
            return self.failReply(conn, "REPORT", "INVALID_REQUEST", "Choose a supported report reason");
        if (!self.community_report_admission.admit(account, self.nowMs()))
            return self.failReply(conn, "REPORT", "BUSY", "The private queue is busy. Retry the same request later");
        const queue = reporting.Queue.open(io, config) catch |err| return failure(self, conn, err);
        defer queue.deinit();
        const receipt = queue.submit(params[1], .{
            .reporter = account,
            .target = params[2],
            .reason = reason,
            .note = params[4],
        }) catch |err| return failure(self, conn, err);
        var buffer: [96]u8 = undefined;
        return self.noticeTo(conn, try std.fmt.bufPrint(&buffer, "REPORT STORED {s} {s}", .{ params[1], &receipt }));
    }

    if (!config.canReview(account))
        return self.failReply(conn, "REPORT", "REVIEW_DENIED", "This account cannot review community reports");
    const queue = reporting.Queue.open(io, config) catch |err| return failure(self, conn, err);
    defer queue.deinit();

    if (std.ascii.eqlIgnoreCase(params[0], "LIST") and params.len <= 2) {
        const cursor = if (params.len == 2) params[1] else null;
        const page = queue.list(cursor) catch |err| return failure(self, conn, err);
        for (page.ids[0..page.len]) |receipt| {
            var buffer: [64]u8 = undefined;
            try self.noticeTo(conn, try std.fmt.bufPrint(&buffer, "REPORT CASE {s}", .{&receipt}));
        }
        if (page.more) {
            var buffer: [64]u8 = undefined;
            return self.noticeTo(conn, try std.fmt.bufPrint(&buffer, "REPORT MORE {s}", .{&page.ids[page.len - 1]}));
        }
        return self.noticeTo(conn, "REPORT END");
    }
    if (std.ascii.eqlIgnoreCase(params[0], "READ") and params.len == 2) {
        var stored = (queue.read(params[1]) catch |err| return failure(self, conn, err)) orelse
            return self.failReply(conn, "REPORT", "NOT_FOUND", "The requested report is unavailable");
        defer std.crypto.secureZero(u8, &stored.bytes);
        const record = stored.record() catch |err| return failure(self, conn, err);
        var buffer: [512]u8 = undefined;
        defer std.crypto.secureZero(u8, &buffer);
        return self.noticeTo(conn, try std.fmt.bufPrint(&buffer, "REPORT DETAIL {s} {s} {s} {s} {s} :{s}", .{
            params[1], if (stored.resolved) "resolved" else "open", record.reporter, record.target, @tagName(record.reason), record.note,
        }));
    }
    if (std.ascii.eqlIgnoreCase(params[0], "RESOLVE") and params.len == 2) {
        if (!(queue.resolve(params[1]) catch |err| return failure(self, conn, err)))
            return self.failReply(conn, "REPORT", "NOT_FOUND", "The requested report is unavailable");
        var buffer: [64]u8 = undefined;
        return self.noticeTo(conn, try std.fmt.bufPrint(&buffer, "REPORT RESOLVED {s}", .{params[1]}));
    }

    return self.failReply(conn, "REPORT", "INVALID_REQUEST", "Unsupported private reporting command");
}

fn failure(self: *server.LinuxServer, conn: *server.ConnState, err: anyerror) !void {
    return switch (err) {
        error.InvalidReport, error.InvalidReceipt => self.failReply(conn, "REPORT", "INVALID_REQUEST", "Check the report fields"),
        error.RequestConflict => self.failReply(conn, "REPORT", "REQUEST_CONFLICT", "This request ID was already used for a different report"),
        error.QueueBusy => self.failReply(conn, "REPORT", "BUSY", "The private queue is busy. Retry the same request"),
        error.QueueFull => self.failReply(conn, "REPORT", "QUEUE_FULL", "The private queue is full"),
        else => self.failReply(conn, "REPORT", "UNAVAILABLE", "Private reporting storage is unavailable"),
    };
}
