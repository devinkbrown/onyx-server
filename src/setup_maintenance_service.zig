// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Supervised maintenance plan generator for OpenRC, systemd, and OpenBSD rcctl (W12).
//!
//! Pure, side-effect-free checklist generator. Never executes supervisor
//! commands and explicitly marks live service custody as operator-supervised.

const std = @import("std");

pub const Supervisor = enum {
    openrc,
    systemd,
    openbsd_rc,

    pub fn token(self: Supervisor) []const u8 {
        return switch (self) {
            .openrc => "openrc",
            .systemd => "systemd",
            .openbsd_rc => "openbsd_rc",
        };
    }
};

pub const MaintenancePlan = struct {
    supervisor: Supervisor,
    check_cmd: []const u8,
    backup_note: []const u8,
    apply_cmd: []const u8,
    rollback_cmd: []const u8,
    client_impact: []const u8,
    custody_note: []const u8,
};

pub fn planFor(supervisor: Supervisor) MaintenancePlan {
    return switch (supervisor) {
        .openrc => .{
            .supervisor = .openrc,
            .check_cmd = "rc-service onyx-server checkconfig",
            .backup_note = "Snapshot /etc/onyx-server and /var/lib/onyx-server with private 0700 permissions before applying.",
            .apply_cmd = "rc-service onyx-server reload",
            .rollback_cmd = "Restore previous binary/config snapshot, then run rc-service onyx-server restart",
            .client_impact = "Compatible Helix reload preserves attached clients; listener changes require cold restart.",
            .custody_note = "Operator-supervised only: setup does not invoke rc-service directly.",
        },
        .systemd => .{
            .supervisor = .systemd,
            .check_cmd = "onyx-server --check-config /etc/onyx-server/onyx-server.toml",
            .backup_note = "Snapshot /etc/onyx-server and /var/lib/onyx-server with private 0700 permissions before applying.",
            .apply_cmd = "systemctl reload onyx-server.service",
            .rollback_cmd = "Restore previous binary/config snapshot, then run systemctl restart onyx-server.service",
            .client_impact = "Compatible Helix reload preserves attached clients; listener changes require cold restart.",
            .custody_note = "Operator-supervised only: setup does not invoke systemctl directly.",
        },
        .openbsd_rc => .{
            .supervisor = .openbsd_rc,
            .check_cmd = "doas rcctl check onyx_server",
            .backup_note = "Snapshot /etc/onyx-server (including service.nscf) and /var/onyx-server as root (0700) before applying.",
            .apply_cmd = "doas rcctl reload onyx_server",
            .rollback_cmd = "Restore previous binary and service.nscf snapshot, then run doas rcctl restart onyx_server",
            .client_impact = "Managed helper reload preserves policy invariants; ambiguous operations never auto-signal.",
            .custody_note = "Operator-supervised only: setup does not invoke rcctl or onyx-server-helper directly.",
        },
    };
}

pub fn renderChecklist(plan: MaintenancePlan, out: []u8) error{OutputTooSmall}![]const u8 {
    return std.fmt.bufPrint(
        out,
        "Maintenance plan ({s}):\n  check:    {s}\n  backup:   {s}\n  apply:    {s}\n  rollback: {s}\n  impact:   {s}\n  custody:  {s}\n",
        .{
            plan.supervisor.token(),
            plan.check_cmd,
            plan.backup_note,
            plan.apply_cmd,
            plan.rollback_cmd,
            plan.client_impact,
            plan.custody_note,
        },
    ) catch return error.OutputTooSmall;
}

test "Wave 32: setup_maintenance_service covers OpenRC, systemd, and OpenBSD rcctl" {
    inline for (.{ Supervisor.openrc, Supervisor.systemd, Supervisor.openbsd_rc }) |sup| {
        const plan = planFor(sup);
        try std.testing.expect(plan.check_cmd.len > 0);
        try std.testing.expect(plan.backup_note.len > 0);
        try std.testing.expect(plan.apply_cmd.len > 0);
        try std.testing.expect(plan.rollback_cmd.len > 0);
        try std.testing.expect(plan.client_impact.len > 0);
        try std.testing.expect(std.mem.indexOf(u8, plan.custody_note, "Operator-supervised only") != null);

        var buf: [1024]u8 = undefined;
        const rendered = try renderChecklist(plan, &buf);
        try std.testing.expect(std.mem.indexOf(u8, rendered, sup.token()) != null);
    }
}
