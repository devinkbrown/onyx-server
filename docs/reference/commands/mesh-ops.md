# Mesh operations commands

*Undertow mesh introspection, routing, health, and Helix in-place upgrade.*

The `oper.security` module registers the mesh oper commands `MESH`, `NETSTAT`, `ROUTE`, and `NETHEALTH` (`src/daemon/modules/oper_security.zig`). The `query.info` module registers `LINKS` and `MAP` as server-information commands (`src/daemon/modules/query_info.zig`). The upgrade module registers `UPGRADE`, which checks oper status inside its handler (`src/daemon/modules/upgrade.zig`, `src/daemon/server.zig`).

## MESH

- Syntax: `MESH [LOG|GRANTS|ADMISSION|PROP <#channel> <key>|REHEARSE <TOPOLOGY|LOSS|DRAIN|BUDGETS>|AUTOPILOT|MATRIX|REPAIR-PLAN]`
- Description: Without a subcommand, renders live mesh peer/link health and then a partition/quorum summary (`mesh intact`, `PARTITIONED (quorum held)`, or `PARTITIONED (NO QUORUM ...)`). `MESH LOG` prints recent mesh audit events. `MESH GRANTS` lists recognized cross-mesh operator grants. `MESH ADMISSION` reports MeshPass admission posture (`open`, shared-secret fallback, or signed roots) without exposing shared secret or token bytes, plus the local MESSAGE_V2 implementation marker (`relay_v2_bridge_implemented`), authoring mode/eligibility, activation epoch, roster count, and roster digest (`relay_v2_roster_digest`). The implementation marker is not peer or full-mesh readiness proof. `MESH PROP` reports the stored origin node and hybrid logical clock of one channel property. It does not include the signing key, the signature, the owner, the value, or a trusted bit. `MESH REHEARSE` (`mesh_rehearsal.zig`) performs non-mutating topology redundancy (`TOPOLOGY`), packet/peer loss simulation (`LOSS [drop=<pct>] [peers_lost=<n>]`), drain readiness (`DRAIN [rate=<n>]`), and capacity budget (`BUDGETS`) audits. `MESH AUTOPILOT`, `MESH MATRIX`, and `MESH REPAIR-PLAN` (`mesh_autopilot.zig`, incrementing `onyx_mesh_rehearsals_total`) evaluate non-destructive remediation posture, per-peer S2S matrix rows, and deterministic repair steps without altering live sockets or Helix state.
- Privileges: Oper (`.access = .oper`).
- Parameters: Optional `LOG`, `GRANTS`, `ADMISSION`, `PROP <#channel> <key>`, `REHEARSE <TOPOLOGY|LOSS|DRAIN|BUDGETS>`, `AUTOPILOT`, `MATRIX`, or `REPAIR-PLAN`.
- Replies: Server notices containing report lines. A property witness is `PROP witness channel=<channel> key=<key> origin=<node> hlc=<clock> present=<true|false>`, or `PROP witness none`.
- Errors: `ERR_NOPRIVILEGES 481`.
- Example: `MESH ADMISSION` or `MESH REHEARSE TOPOLOGY`
- Sources: `src/daemon/modules/oper_security.zig`, `src/daemon/mesh_rehearsal.zig`, `src/daemon/mesh_autopilot.zig`, `src/daemon/server.zig`

## NETSTAT

- Syntax: `NETSTAT [LOG|GRANTS|ADMISSION|PROP <#channel> <key>|REHEARSE ...|AUTOPILOT|MATRIX|REPAIR-PLAN]`
- Description: Alias of `MESH`; dispatches to the same handler and supports the same subcommands.
- Privileges: Oper (`.access = .oper`).
- Parameters: Same as `MESH`.
- Replies: Same as `MESH`.
- Errors: `ERR_NOPRIVILEGES 481`.
- Example: `NETSTAT`
- Sources: `src/daemon/modules/oper_security.zig`, `src/daemon/server.zig`

## ROUTE

- Syntax: `ROUTE [<nick|#channel>]`
- Description: With no arguments, renders the multi-hop shortest-path routing table (destination, next hop, hop distance, and reachability) across known Undertow nodes. Given a `<nick>`, resolves the local or remote hosting node and next-hop path. Given `<#channel>` or `<&channel>`, lists all nodes currently hosting members of that channel.
- Privileges: Oper (`.access = .oper`).
- Parameters: Optional `<nick>` or `<#channel>` target.
- Replies: Server notices containing formatted `route_report` lines.
- Errors: `ERR_NOPRIVILEGES 481`.
- Examples: `ROUTE`, `ROUTE alice`, `ROUTE #root`
- Sources: `src/daemon/modules/oper_security.zig`, `src/daemon/oper_cmd.zig`, `src/proto/route_report.zig`, `src/substrate/undertow/partition_detector.zig`

## NETHEALTH

- Syntax: `NETHEALTH`
- Description: Lists this node and each established peer as alive with RTT and idle time; this is not a witness-quorum death decision. A pair loses the link on ping timeout.
- Privileges: Oper (`.access = .oper`).
- Parameters: None.
- Replies: Server notices containing health report lines.
- Errors: `ERR_NOPRIVILEGES 481`.
- Example: `NETHEALTH`
- Sources: `src/daemon/modules/oper_security.zig`, `src/daemon/server.zig`

## LINKS

- Syntax: `LINKS`
- Description: Lists Undertow mesh peers, not a TS6 spanning tree.
- Privileges: Registered client.
- Parameters: None.
- Replies: `RPL_LINKS 364`, `RPL_ENDOFLINKS 365`.
- Errors: None specific.
- Example: `LINKS`
- Sources: `src/daemon/modules/query_info.zig`, `src/daemon/server.zig`, `src/proto/numeric.zig`

## MAP

- Syntax: `MAP`
- Description: Renders the Undertow mesh topology map.
- Privileges: Registered client.
- Parameters: None.
- Replies: `RPL_MAP 15`, `RPL_MAPEND 17`.
- Errors: None specific.
- Example: `MAP`
- Sources: `src/daemon/modules/query_info.zig`, `src/daemon/server.zig`, `src/proto/numeric.zig`

## UPGRADE

- Syntax: `UPGRADE`, `UPGRADE PLAN`, or, on Windows, `UPGRADE :<absolute-path-to-onyx-server.exe>`
- Description: Helix hot in-place upgrade preserves listeners, clients, and the converged mesh view (including each link's remote-member roster and the cross-mesh oper-grant registry). Mandatory state and candidate capability must validate before adoption. A Linux pre-exec refusal leaves the predecessor serving; after successful exec it no longer exists, and strict-adoption failure can terminate the successor and require recovery. This differs from Windows two-process commit. See the [handoff recovery boundary](../../architecture/04-upgrade-wasm.md). On Linux, the handler seals a memfd arena, probes the configured executable path's exact capability token (falling back to `/proc/self/exe` only when no path was recorded), and re-execs the pinned image with `--supervisor`. On Windows, it launches a native successor from the current executable path or an explicitly staged image, passes authenticated state and socket custody, and commits only after candidate validation. The Windows path requires a config file with explicit `[node].secret_key` and `[cloak].secret`; a staged image must be an absolute local `onyx-server*.exe` path beside the running image. See the [Windows guide](../../guide/windows.md#guarded-windows-helix-upgrade) for the handoff rules and smoke coverage.
- Privileges: Registered command with a `server_restart` oper privilege check inside the handler; other clients receive `ERR_NOPRIVILEGES 481`.
- Parameters: None by default; `PLAN` for a dry run; on Windows, one optional staged executable path.
- `UPGRADE PLAN`: read-only dry run. It inventories every attachment on every reactor and reports how many would keep their live descriptor (carry), lose it but keep a resumable session (resume), or be dropped, plus every continuity blocker in the order `UPGRADE` would refuse. The exec-time capability probe has not run, so the verdict is never `seamless`. Nothing is queued, sealed or carried (`src/daemon/maintenance_plan.zig`).
- Replies: Server notices such as sealed-session count or fail-closed refusal messages.
- Errors: `ERR_NOPRIVILEGES 481`; notices for state, capability, config, seal, plan, or process-launch failures.
- Example: `UPGRADE` or `UPGRADE :C:\onyx\onyx-server-next.exe` on Windows.
- Sources: `src/daemon/modules/upgrade.zig` (`upgrade`), `src/daemon/server.zig` (`handleUpgradeCommand`, `performUpgrade`, `performUpgradeAfterCompatibleTarget`), and `src/daemon/helix/native_windows_runtime.zig` (`Driver.begin`, `Driver.transferAndCommit`).
