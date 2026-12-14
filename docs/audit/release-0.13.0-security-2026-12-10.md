# Onyx Server 0.13.0+6c294c199489 Security Release Record

**Product name:** Onyx Server  
**Date:** 2026-12-10  
**Target commit:** `6c294c199489` (`6c294c19`)  
**Source manifest:** `0.13.0` (`build.zig.zon`)  
**Reported `--version` / banner:** `Onyx Server 0.13.0+6c294c199489`  
**Zig toolchain:** `0.17.0` (`/home/kain/.local/lib/zig-x86_64-linux-0.17.0/zig`)

## Artifact

Static `ReleaseSafe` binary built cleanly twice with independent `--cache-dir` and `--prefix` directories:

```sh
/home/kain/.local/lib/zig-x86_64-linux-0.17.0/zig build \
  -Dtarget=x86_64-linux-musl -Dcpu=baseline -Doptimize=safe
```

| Field | Value |
|---|---|
| `file` | `ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, stripped` |
| Size | `22,759,400` bytes (identical across both clean builds) |
| SHA-256 | `80f0bc01ace29ac42198a2565b4a299a435c81bbdd28bb93c9c08dc9e398ffc2` (identical across both clean builds) |

## Pre-Deploy Verification (`6c294c19`)

| Check | Outcome | Notes |
|---|---|---|
| `zig fmt --check src/`, `git diff --check`, `zig build check` | Passed | Clean formatting and build compilation |
| `bash -n packaging/release.sh packaging/verify-release.sh` | Passed | Bash parsed `release.sh` and treated the second path as an argument. |
| `python3 -B tools/test_release_target_metadata.py` | Passed | `12` tests (`OK`) |
| `python3 -B tools/check_docs.py` | Passed | `127` Markdown files, `1,380` local links, `0` issues |
| `zig build ct-check` (`ReleaseFast`) | Passed | `max\|t\| <= 4.36` across all 7 primitives |
| `zig build ct-check -Doptimize=safe` (`ReleaseSafe`) | Passed | `max\|t\| <= 3.99` across all 7 primitives (`RSA-2048 sign` `max\|t\| = 1.57`) |
| `zig build test-config --summary all` | Passed | `590/594` passed (`4` skipped) |
| `zig build test-exploit --summary all` | Passed | `179/179` passed |
| `zig build test-tls-verbose -Doptimize=safe --summary all` | Passed | `1,247` passed, `19` skipped, `0` failed, `0` leaked, `0` log errors |
| `zig build test-mesh-verbose -Doptimize=safe --summary all` | Passed | `1,108` passed, `19` skipped, `0` failed, `0` leaked, `0` log errors |
| `zig build test --summary all` (`Debug`) | Passed | `12,381` passed, `313` skipped, `0` failed (`12,694` executed), `0` leaked, `0` log errors |

## Fleet Rollout

Both production configs remained unchanged (`[tls] ktls="txrx"`, `enable_resumption=true`, `early_data_max_size=0`, `[mesh] require_secured=true`, `require_signed_frames=true`) and passed `--check-config` against the staged `6c294c19` binary prior to restart:

- `eshmaki.me` (`/home/kain/onyx-server-run/onyx-server.local.toml`): SHA-256 `5564e223f7bae99a4d317951c99c70077d971b11ff0d8001602e1e0d6f979080`
- `ircx.us` (`/home/trev/onyx-server-run/onyx-server.local.toml`): SHA-256 `390a8f96f8fe58ef8e4002636849f4bebc032b31b5b8cc14cbd43e2a6759a253`

Both hosts retain the prior `0.13.0+3e6fe793a583` image (`23,133,672` bytes, SHA-256 `21ecfddad5c378d193c462c84dbbb0a9503d2af700b4e6a573f3f05d76aa3873`) as `onyx-server.0.13.0-3e6fe793` for cold rollback.

**Upgrade mechanism:** Cold restart one node at a time (`ircx.us` first via `systemctl restart onyx-server.service` to PID `664416`; `eshmaki.me` second via `rc-service onyx-server restart` to PID `38509`). Cold restart was required because both nodes enable TLS resumption (`enable_resumption = true`), and `0.13.0+6c294c199489` enforces Linux `HXRG` (`tls_replay`) checkpoint presence fail-closed, which `0.13.0+3e6fe793a583` did not emit. Future upgrades from `6c294c199489` onward include `HXRG`.

## Post-Deploy Verification

- Both nodes reported `kTLS TX+RX offload ACTIVE (txrx)`, `PQ-secured S2S enabled (node identity configured)`, and `mesh S2S established (secured)`.
- `MESH_SSH_PEER=trev@ircx.us python3 tools/mesh_health_smoke.py http://127.0.0.1:9130/metrics`:
  - `eshmaki.me`: `links_active=1.0`, `peers_up=1.0`, `partitioned=0.0`, `tcp_active=1.0`, `registered_tls_errors_total=0`, `registered_recv_errors_total=0`, `registered_send_errors_total=0`
  - `ircx.us`: `links_active=1.0`, `peers_up=1.0`, `partitioned=0.0`, `tcp_active=1.0`, `registered_tls_errors_total=0`, `registered_recv_errors_total=0`, `registered_send_errors_total=0`
- `MESH_SMOKE_A=eshmaki.me:6697 MESH_SMOKE_A_TLS=1 MESH_SMOKE_B=ircx.us:6697 MESH_SMOKE_INSECURE_TLS=0 python3 tools/mesh_chat_smoke.py`:
  - Verified-TLS bidirectional `#root` `PRIVMSG` delivery passed (`ALL CHECKS PASSED`).
