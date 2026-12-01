# Release verification, 0.12.0, 2026-12-01

Both production nodes run `0.12.0+9c5798b6f322`, built from clean commit
`9c5798b6f3227a25b7dc572b739dedd5f0dbc597` (`2026-12-01T22:35:41Z`). The
accepted ReleaseSafe binary (`zig build -Doptimize=safe`) has SHA-256
`e3c5b108801c354ae3c2519e26797d16b5d592340a287a049f94fffe60a68306` (22,989,160
bytes). Deployment was accepted on **2026-12-01**. The current fleet inventory
is in [production paths](../ops/onyx-server-paths.md).

## Scope and limits

Source release `0.12.0` reduces `src/daemon/server.zig` to `56,843` lines by
extracting command, session, S2S, media, and test modules under
`src/daemon/server/`, adds `validation_cache.zig` and the 5-tier
`rate_budget_governor.zig`, and adds 12 Phase 2 feature/advisor modules:

- IRCX v2 directory, data-policy, clone, access, property, and event advisors
  (`ircx_directory.zig`, `ircx_data_router.zig`, `ircx_clone_manager.zig`,
  `ircx_access_advisor.zig`, `ircx_prop_inspector.zig`, `ircx_event_advisor.zig`),
  plus 6 read-only built-in channel properties (`ACCESSCOUNT`, `ACCESSLEVEL`,
  `SECURITY`, `MODES`, `CLONEFAMILY`, `WHISPERPOLICY`).
- Moderation policy simulation (`POLICY SIMULATE`, `moderation_simulator.zig`),
  cloak posture audit (`PRIVACY AUDIT`, `cloak_audit_cmd.zig`), SFU planners
  (`MEDIA CODECS|PRIORITY|RECOVERY|STAGE|METRICS`, `media_sfu_planner.zig`),
  mesh autopilot/matrix/repair planning (`MESH AUTOPILOT|MATRIX|REPAIR-PLAN`,
  `mesh_autopilot.zig`), and extended config/runtime diagnostics (`CONFIG AUDIT`,
  `DIAG LATENCY|MEMORY|SECURITY|HELIX`, `oper_doctor_suite.zig`).
- Four new Phase 2 Prometheus counters in `server_stats.zig` (`[28]Row`:
  `onyx_rate_budget_throttled_total`, `onyx_media_sfu_plans_total`,
  `onyx_mesh_rehearsals_total`, `onyx_ircx_extended_ops_total`), alongside
  `onyx_completion_other_skipped_total`, `onyx_validation_cache_hits_total`, and
  `onyx_validation_cache_misses_total`.

Security boundaries verified by code audit and live tests: `TACCESS`, `BTPROP`,
and `OPFORCE` remain unwired (`GAP-P11`); `USER` IRCX events, `SACCESS AUDIT`,
`POLICY SIMULATE`, `MESH`, `DIAG`, `CONFIG`, and `IRCX STATS` remain strictly
operator-gated; secret `*KEY` values are never exposed by `PROP` or `IRCX`
inspectors; concealed `+h`/`+s` channels fail closed (`403 ERR_NOSUCHCHANNEL`);
and diagnostic/audit notices scrub via `credential_redaction.redactInto`.

The code and feature verification gates below ran on the final Step 2 code
revision (`c15565fa`); commit `9c5798b6` bumped `.version = "0.12.0"` in
`build.zig.zon` and updated documentation (`zig build check` and documentation
checks passed on `9c5798b6`).

## Source and artifact evidence

| Input | Accepted value |
|---|---|
| Source | `9c5798b6f3227a25b7dc572b739dedd5f0dbc597` (`2026-12-01T22:35:41Z`) |
| Compiler | Zig `0.17.0` |
| Compiler SHA-256 | `7c61539af19fa4082c94848f1c2b57b89e76dc6cfd5bd4c57764c3caf8f82272` |
| Build command / mode | `zig build -Doptimize=safe` (ReleaseSafe, statically linked, stripped) |
| Artifact size | 22,989,160 bytes |
| Artifact SHA-256 | `e3c5b108801c354ae3c2519e26797d16b5d592340a287a049f94fffe60a68306` |

## Test and review evidence

| Gate | Result |
|---|---|
| `zig build test-mod` (Debug, 12 Phase 2 modules + `server_stats` + `validation_cache` + `tests_features` [7/7] + `tests_features_phase2` [4/4] + `privacy_preview`) | `79 passed; 0 skipped; 0 failed; 0 leaked` (79 executed / 91 excluded) |
| `zig build test-mod -Doptimize=safe` (ReleaseSafe, same scope) | `79 passed; 0 skipped; 0 failed; 0 leaked` (79 executed / 91 excluded) |
| `zig build test-ircx --summary all` | `376 passed / 376 total` (`0` skip, `0` fail; `GAP-P11` green, bare `IRCX`/`ISIRCX` `800` intact, all `IRCX phase2` tests pass) |
| `zig build test-media --summary all` | `837 pass, 35 skip (872 total)` (`0` fail) |
| `zig build test-smoke --summary all` | `10/10 steps succeeded, 2510 pass, 41 skip (2551 total)` (`0` fail; `test-server` `1236` pass / `19` skip / `1255` total, `0` leak; `threaded server` / `cloak` / `exploit` `691` pass / `18` skip / `709` total; TLS/crypto `583` pass / `4` skip / `587` total) |
| Structural, formatting, and docs checks | `wc -l src/daemon/server.zig` = `56,843`; `zig fmt --check src/daemon/` exit `0`; `python3 -B tools/check_docs.py` `0` issues; `git diff --check` exit `0` |

## Deployment and live acceptance

Rollback backups of `0.11.8` and `--check-config` (`config OK`) were verified
on both hosts before reloading either daemon. Both nodes were upgraded via
Helix alone, **ircx.us first, eshmaki.me second**, with no cold restart and
unchanged live configs (`[tls] ktls = "txrx"`).

| Evidence | eshmaki.me | ircx.us |
|---|---|---|
| Manager | OpenRC (`sudo -n rc-service onyx-server reload`) | systemd (`sudo -n systemctl reload onyx-server.service`) |
| PID before/after | `26437`, kept | `2980332`, kept |
| Presence issuer epoch | `15`, commit generation `89` (no cold advance) | `12`, commit generation `20` (no cold advance) |
| Capsules sealed | `40` | `41` |
| Re-attached clients | `2 TLS, 0 wss` | `2 TLS, 0 wss` |
| Running `/proc/<pid>/exe` & on-disk SHA-256 | `e3c5b108801c354ae3c2519e26797d16b5d592340a287a049f94fffe60a68306` | same |
| kTLS offload | `kTLS TX+RX offload ACTIVE (txrx)` | `kTLS TX+RX offload ACTIVE (txrx)` |
| Mesh S2S resume | `mesh S2S established (helix-resume) peer=ircx.us` | `mesh S2S established (helix-resume) peer=eshmaki.me` |
| `links_active` / `peers_up` / `partitioned` | `1 / 1 / 0` (`tcp_active=1`) | `1 / 1 / 0` (`tcp_active=1`) |

Local Helix carried the ACME scheduler checkpoint (`next check in 21223s, 38
completed, last not_due`). On `eshmaki.me` loopback `:9130/metrics`, all four
new `0.12.0` counters are live (`onyx_rate_budget_throttled_total 0`,
`onyx_media_sfu_plans_total 0`, `onyx_mesh_rehearsals_total 0`,
`onyx_ircx_extended_ops_total 0`).

Dual-node acceptance smokes passed after both reloads:

- `MESH_SSH_PEER=trev@ircx.us python3 tools/mesh_health_smoke.py http://127.0.0.1:9130/metrics`:
  exit `0` — both nodes `links_active=1.0`, `peers_up=1.0`, `partitioned=0.0`,
  `tcp_active=1.0`, `anon_cloak_rotation=30d`, `account_cloak=on`,
  `registered_tls_errors_total=0`.
- `MESH_SMOKE_A=eshmaki.me:6697 MESH_SMOKE_A_TLS=1 MESH_SMOKE_B=ircx.us:6697 MESH_SMOKE_INSECURE_TLS=0 python3 tools/mesh_chat_smoke.py`:
  exit `0` (`ALL CHECKS PASSED`), bidirectional `A->B` and `B->A` `PRIVMSG`
  delivered across `#root`.

## Rollback custody

Both runtime directories retain `onyx-server.0.11.8-a967ea8d`, SHA-256
`a967ea8d9d882f1b81db6520bd64d46106897a9ae2ad144797a9ba98518491ad`. A rollback
still requires current capability/config checks and the [runbook](../RUNBOOK.md)
custody rules; retaining an old binary does not authorize replaying an older WAL
or skipping live-state guards.
