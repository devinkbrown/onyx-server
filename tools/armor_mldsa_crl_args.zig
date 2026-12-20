// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Strict trailing CRL options shared by the isolated Armor ML-DSA peers.

const std = @import("std");
const onyx_server = @import("onyx_server");

const x509 = onyx_server.crypto.x509;

pub const Source = struct {
    path: []const u8,
    min_number: u160,

    pub fn install(self: Source, registry: anytype, allocator: std.mem.Allocator, io: std.Io, now: i64) !void {
        const der = readBounded(allocator, io, self.path) catch |err| {
            registry.rejectCrl(self.min_number);
            return err;
        };
        defer allocator.free(der);
        try registry.installCrl(der, self.min_number, now);
    }
};

pub const Options = struct {
    initial: ?Source = null,
    refresh: ?Source = null,

    /// Parse only the supported trailing flag pairs. Unknown flags, duplicate
    /// flags, missing values, and refresh-before-initial all fail closed.
    pub fn parse(args: anytype) !Options {
        var options: Options = .{};
        while (args.next()) |option| {
            if (std.mem.eql(u8, option, "--crl")) {
                if (options.initial != null) return error.InvalidArguments;
                options.initial = .{
                    .path = args.next() orelse return error.InvalidArguments,
                    .min_number = try parseNumber(args.next() orelse return error.InvalidArguments),
                };
            } else if (std.mem.eql(u8, option, "--refresh-crl")) {
                if (options.refresh != null or options.initial == null) return error.InvalidArguments;
                options.refresh = .{
                    .path = args.next() orelse return error.InvalidArguments,
                    .min_number = try parseNumber(args.next() orelse return error.InvalidArguments),
                };
            } else return error.InvalidArguments;
        }
        return options;
    }

    pub fn installInitial(self: Options, registry: anytype, allocator: std.mem.Allocator, io: std.Io, now: i64) !void {
        if (self.initial) |source| try source.install(registry, allocator, io, now);
    }
};

pub fn readBounded(allocator: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    const der = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(x509.MaxDerLen + 1)) catch |err| switch (err) {
        error.StreamTooLong, error.FileTooBig => return error.CrlTooLarge,
        else => return err,
    };
    if (der.len > x509.MaxDerLen) {
        allocator.free(der);
        return error.CrlTooLarge;
    }
    return der;
}

fn parseNumber(text: []const u8) !u160 {
    if (text.len == 0) return error.InvalidCrlNumber;
    for (text) |byte| if (byte < '0' or byte > '9') return error.InvalidCrlNumber;
    return std.fmt.parseInt(u160, text, 10) catch return error.InvalidCrlNumber;
}
