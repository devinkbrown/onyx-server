// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared SSRF egress address screening for outbound HTTP/HTTPS fetches.
//!
//! Rejects loopback, private, link-local, shared/CGNAT, multicast, ULA,
//! unspecified, documentation, benchmarking, NAT64, transition, and unallocated
//! IPv6 space so callers can fail closed before establishing a TCP connection.

const std = @import("std");
const net = std.Io.net;

/// True when an IPv4 target is private, shared, or reserved for a purpose other
/// than public unicast delivery.
fn isDisallowedIp4(b: [4]u8) bool {
    return switch (b[0]) {
        0 => true, // 0.0.0.0/8 (incl. unspecified)
        10 => true, // 10.0.0.0/8 private
        100 => b[1] >= 64 and b[1] <= 127, // 100.64.0.0/10 shared address space
        127 => true, // 127.0.0.0/8 loopback
        169 => b[1] == 254, // 169.254.0.0/16 link-local
        172 => b[1] >= 16 and b[1] <= 31, // 172.16.0.0/12 private
        192 => (b[1] == 168) or // 192.168.0.0/16 private
            (b[1] == 0 and (b[2] == 0 or b[2] == 2)) or // protocol assignments and TEST-NET-1
            (b[1] == 88 and b[2] == 99), // deprecated 6to4 relay anycast
        198 => (b[1] == 18 or b[1] == 19) or // 198.18.0.0/15 benchmarking
            (b[1] == 51 and b[2] == 100), // TEST-NET-2
        203 => b[1] == 0 and b[2] == 113, // TEST-NET-3
        224...255 => true, // multicast and reserved future-use space
        else => false,
    };
}

/// Current broad public allocations from the IANA IPv6 Global Unicast Address
/// Space registry (2025-10), excluding special-purpose 2001:db8::/32. IPv4-
/// mapped addresses are handled by `isDisallowedIp4` before this function.
fn isAllocatedPublicIp6(b: [16]u8) bool {
    const first = std.mem.readInt(u16, b[0..2], .big);
    const second = std.mem.readInt(u16, b[2..4], .big);
    if (first == 0x2001) {
        if (second == 0x0db8) return false;
        return (second >= 0x0200 and second <= 0x0fff) or
            (second >= 0x1200 and second <= 0x4dff) or
            (second >= 0x5000 and second <= 0x5fff) or
            (second >= 0x8000 and second <= 0xbfff);
    }
    if (first == 0x2003) return second < 0x4000; // 2003::/18
    if (first >= 0x2400 and first <= 0x241f) return true;
    if (first >= 0x2600 and first <= 0x260f) return true;
    if ((first == 0x2610 or first == 0x2620) and second < 0x0200) return true;
    if (first >= 0x2630 and first <= 0x263f) return true;
    if (first >= 0x2800 and first <= 0x280f) return true;
    if (first >= 0x2a00 and first <= 0x2a1f) return true;
    if (first >= 0x2c00 and first <= 0x2c0f) return true;
    return false;
}

/// True when a resolved egress target falls outside allocated public unicast
/// space (loopback, private, link-local, ULA, unspecified, documentation, etc.).
pub fn isDisallowedEgressAddr(addr: net.IpAddress) bool {
    switch (addr) {
        .ip4 => |a| return isDisallowedIp4(a.bytes),
        .ip6 => |a| {
            // An IPv4-mapped address (::ffff:a.b.c.d) is screened as its IPv4.
            if (net.Ip4Address.fromIp6(a)) |mapped| return isDisallowedIp4(mapped.bytes);
            const b = a.bytes;
            var hi_zero = true;
            for (b[0..12]) |x| {
                if (x != 0) {
                    hi_zero = false;
                    break;
                }
            }
            if (hi_zero) return true; // ::, ::1, and the deprecated ::a.b.c.d space
            return !isAllocatedPublicIp6(b);
        },
    }
}
