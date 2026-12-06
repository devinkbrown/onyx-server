# Release verification, 0.13.0, 2026-12-06

Both production nodes run `0.13.0+3e6fe793a583`, built from commit
`3e6fe793a58379e0c19ae14c1c0b5c1143703443` (`2026-12-06T12:12:56Z`). The
deployed ReleaseSafe binary (`zig build -Doptimize=safe`, Zig `0.17.0`)
has SHA-256
`21ecfddad5c378d193c462c84dbbb0a9503d2af700b4e6a573f3f05d76aa3873` (23,133,672
bytes). Deployment was accepted on **2026-12-06**. The current fleet inventory
is in [production paths](../ops/onyx-server-paths.md).

## Scope

- **Mesh character metadata.** Public metadata-2 keys of a user are
  replicated to every capable peer in the new `USER_METADATA` frame (`0x35`),
  negotiated by the `onyx-xcap-user-metadata-1?` PING extension. A receiving
  node keeps them last-writer-wins by revision, with tombstones, only for users
  in its mesh roster. It serves them to JOIN sync, change notices, `METADATA GET`
  and `METADATA LIST`. A 0.12.0 peer is never sent the frame.
- **METADATA subscriptions survive Helix.** They ride in the `.monitor_list`
  capsule, now version 2 (window 1..2). The 0.12.0 version-1 capsule is still
  adopted, with empty subscriptions.
- **Durable channel properties.** IRCX properties of registered channels
  (such as `bk`) are stored in the account database and restored after a cold
  restart and when the channel is recreated. Secret keys such as `OWNERKEY` are
  never stored. Dropping the registration deletes them.
- **Longer history.** Each target keeps up to 1,024 messages. One
  `CHATHISTORY` reply still returns at most 256 (`CHATHISTORY=256`); older rows
  are reached by paging with `BEFORE`.
- **Fixes.** SCRAM-SHA-256-PLUS channel binding; typing notices are no longer
  stored in history; the stale nick-protection timer; a nick's METADATA is
  cleared on QUIT and on every rename path, so the next holder of the nick never
  inherits it; the JOIN member walk is skipped when no client subscribes.
- **Not active.** The `[filehost]` store and HTTP modules for `.avb`/`.bgb`
  art ship and are tested, but the daemon does not start the listener yet.

## Compatibility limits

- A Helix downgrade from 0.13.0 to 0.12.0 is refused (the predecessor cannot
  decode the version-2 monitor capsule or the larger history ring). Roll back
  with a cold restart.
- Remote metadata relayed through a third node is not re-sent after a link
  heals until its user publishes again. WHOIS profiles have the same limit.

## Verification

| Check | Result |
|---|---|
| Full suite (`zig build test`, Debug) | `12,641` executed, `12,328` passed, `313` skipped, `0` failed, `0` leaked, `0` log errors |
| Formatting | `zig fmt --check` clean |
| Documentation | `python3 -B tools/check_docs.py`: `0` issues |
| Independent review | Fresh reviewer found three defects (orphaned METADATA on attach/shared/replica renames, remote cache crossing a nick swap, O(cache × roster) departure prune); all fixed with regression tests before release |
| Helix rehearsal | `tools/upgrade_smoke.py <live 0.12.0 binary> <0.13.0 binary>`: `ALL CHECKS PASSED` (same PID; plain, TLS and mid-frame WebSocket clients, reclaim token, umode, MONITOR, SILENCE, channel membership carried) |
| Reproducibility | One build only; a second clean build was not compared for this release |

## Deployment and live acceptance

Both nodes kept `onyx-server.0.12.0-ee697062` (SHA-256
`a43968d4efe51083c7a8d0e18c398c43c745b6f280ff1647008316d86b115e1f`) as the
rollback image. The new binary passed `--check-config` (`config OK`) against
each unchanged live config before either reload. Both nodes were upgraded via
Helix alone, **ircx.us first, eshmaki.me second**.

| Evidence | eshmaki.me | ircx.us |
|---|---|---|
| Manager | OpenRC (`sudo -n rc-service onyx-server reload`) | systemd (`sudo -n systemctl reload onyx-server.service`) |
| PID before/after | `26437`, kept | `327306`, kept |
| Presence issuer epoch | `15`, commit generation `101` (no cold advance) | `13`, commit generation `25` (no cold advance) |
| Capsules sealed | `41` | `41` |
| Re-attached clients | `2 TLS, 0 wss` | `2 TLS, 0 wss` |
| MONITOR lists carried | `2` | `2` |
| Running `/proc/<pid>/exe` SHA-256 | `21ecfddad5c3…aa3873` | same |
| kTLS offload | `ACTIVE (txrx)` | `ACTIVE (txrx)` |
| Mesh S2S resume | `mesh S2S established (helix-resume) peer=ircx.us` | `mesh S2S established (helix-resume) peer=eshmaki.me` |
| `links_active` / `peers_up` / `partitioned` | `1 / 1 / 0` (`tcp_active=1`) | `1 / 1 / 0` (`tcp_active=1`) |

eshmaki.me also carried its ACME schedule (`next check in 16308s, 47
completed, last not_due`).

The scripted dual-node health and chat smokes
(`tools/mesh_health_smoke.py`, `tools/mesh_chat_smoke.py`) were not run by the
deploying agent; acceptance above rests on the reload logs and the loopback
metrics of both nodes.
