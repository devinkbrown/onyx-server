// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Checked Unix-second timestamps for live TLS certificate validation.

const std = @import("std");
const platform = @import("../substrate/platform.zig");

/// Convert a checked realtime reading to positive Unix seconds. Certificate
/// validation must not start when the clock read failed or predates Unix time.
pub fn unixSecondsFromMillis(millis: ?i64) ?i64 {
    const value = millis orelse return null;
    if (value < 1000) return null;
    return @divTrunc(value, 1000);
}

pub fn realtimeUnixSeconds() ?i64 {
    return unixSecondsFromMillis(platform.realtimeMillisChecked());
}

test "TLS wall clock rejects unavailable and non-positive Unix timestamps" {
    try std.testing.expect(unixSecondsFromMillis(null) == null);
    try std.testing.expect(unixSecondsFromMillis(0) == null);
    try std.testing.expect(unixSecondsFromMillis(999) == null);
    try std.testing.expectEqual(@as(?i64, 1), unixSecondsFromMillis(1000));
}
