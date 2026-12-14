# Onyx Server 0.13.0+a26c4f920ded Release Record

**Product name:** Onyx Server  
**Date:** 2026-12-14  
**Target commit:** `a26c4f920ded96b78bfa44569271062541f53f7b` (`a26c4f920ded`)  
**Source manifest:** `0.13.0` (`build.zig.zon`)  
**Reported `--version` / banner:** `Onyx Server 0.13.0+a26c4f920ded`  
**Zig toolchain:** `0.17.0` (`/home/kain/.local/bin/zig`)

## Artifact

Static `ReleaseSafe` binary built cleanly twice with independent `--cache-dir` and `--prefix` directories:

```sh
zig build -Dtarget=x86_64-linux-musl -Dcpu=baseline -Doptimize=safe
```

| Field | Value |
|---|---|
| `file` | `ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, stripped` |
| Size | `22,942,952` bytes (identical across both clean builds) |
| SHA-256 | `29eddbcf3f0a62dfe73808fb84a9452f862ecd6bc1eef7f9f89839d4f2381a26` (identical across both clean builds) |

## Pre-Deploy Verification (`a26c4f920ded` / verified tree)

| Check | Outcome | Notes |
|---|---|---|
| `zig fmt --check src/`, `git diff --check`, `zig build check` | Passed | Clean formatting and build (`src/daemon/server.zig` `57,767` lines) |
| `python3 -B tools/check_docs.py` | Passed | `128` Markdown files, `1,398` local links, `1,671` text files, `0` issues |
| `zig build test-cli --summary all` | Passed | `95` passed, `0` skipped, `0` failed, `0` leaked |
| `zig build ct-check` (`ReleaseFast`) | Passed | `max\|t\| <= 3.46` across all 7 primitives (gate `< 10.0`) |
| `zig build ct-check -Doptimize=safe` (`ReleaseSafe`) | Passed | `max\|t\| <= 6.44` across all 7 primitives (gate `< 10.0`) |
| `zig build test-exploit --summary all` + unsandboxed `exploit:` filter | Passed | `159/179` sandboxed + `88/88` unsandboxed live (`0` failed, `0` leaked) |
| `zig build test-tls-verbose -Doptimize=safe --summary all` (unsandboxed) | Passed | `1,250` passed, `19` skipped, `0` failed, `0` leaked, `0` log errors |
| `zig build test-mesh-verbose --summary all` (`Debug`, unsandboxed) | Passed | `1,124` passed, `19` skipped, `0` failed, `0` leaked, `0` log errors (`1,143` executed) |

## Key Changes Shipped

- **Neon heavy codebase audit fixes**: Hardened `DROP` atomic credential purge and `.accounts` existence gates (`scramCredentialMatches`, `validateSessionToken`), step-up authentication (`CERTADD`, `WEBAUTHN REGISTER`), backup directory/file permissions and `secureZero`, fail-closed mesh trust/admission roots, Mooring M1 bounds, TLS 1.2 ALPN / replay protections, QUIC snapshot `replay_floor` preservation, EBR domain registration, read-only `World.localNickCount`, off-lock `CONNECT` DNS dial queue, atomic `outbound_webhook_*` metrics, `RENAME` 256-entry `ACCESS` preservation, channel concealment/`+x` auditorium/moderation gates, media signaling checks, and Armor CLI/smoke fixes.
- **Multi-hop topology routing**: Added allocation-free BFS `computeRoutes` and live multi-hop `ROUTE` / `ROUTE <nick>` / `ROUTE <#channel>` reporting.
- **Mooring PQ hybrid trust-root pinning**: Added `[mesh].pq_trust_roots` (`BLAKE3("onyx-mooring-hybrid-root-v1\0" || ed25519_pk || mldsa65_pk)` digests), `[mesh].require_pq_auth` fail-closed pinning checks when classical trust/admission roots exist, `SecuredLink.resumeOuter` classical-link rejection, order-/encoding-independent `ChangedMeshPqTrustRoots` Helix upgrade guard, and `hybrid_pq_root=hybrid:<64-hex>` boot logging.

## Fleet Rollout

Both production configs remained unchanged (`[tls] ktls="txrx"`, `enable_resumption=true`, `[mesh] require_secured=true`, `require_signed_frames=true`) and passed `--check-config` against the candidate `a26c4f920ded` binary prior to swap:

- `eshmaki.me` (`/home/kain/onyx-server-run/onyx-server.local.toml`): SHA-256 `5564e223f7bae99a4d317951c99c70077d971b11ff0d8001602e1e0d6f979080`
- `ircx.us` (`/home/trev/onyx-server-run/onyx-server.local.toml`): SHA-256 `390a8f96f8fe58ef8e4002636849f4bebc032b31b5b8cc14cbd43e2a6759a253`

Both hosts retain the previous `0.13.0+6c294c199489` image (`22,759,400` bytes, SHA-256 `80f0bc01ace29ac42198a2565b4a299a435c81bbdd28bb93c9c08dc9e398ffc2`) as `onyx-server.0.13.0-6c294c19` for rollback.

**Upgrade mechanism:** Zero-drop sequential **Helix (`SIGUSR2`)** reload on both nodes:

1. `ircx.us` (`sudo -n systemctl reload onyx-server.service`): Kept PID `664416`; sealed `42` capsules; preserved `2` TLS clients and `1` secured mesh link (`mesh S2S established (helix-resume) peer=eshmaki.me`); kept issuer epoch `14` (commit gen `28`); `/proc/664416/exe` SHA-256 `29eddbcf...`; logged `kTLS TX+RX offload ACTIVE (txrx)` and `hybrid_pq_root=hybrid:07b6c07d333b2800a2b30e75dd04d45daa7baed566ffba8c963297c56b08cd94`.
2. `eshmaki.me` (`sudo -n rc-service onyx-server reload`): Kept PID `38509`; sealed `45` capsules; preserved `3` TLS clients and `1` secured mesh link (`mesh S2S established (helix-resume) peer=ircx.us`); kept issuer epoch `16` (commit gen `104`); carried ACME renewal schedule (`next check in 6689s, 7 completed, last not_due`); `/proc/38509/exe` SHA-256 `29eddbcf...`; logged `kTLS TX+RX offload ACTIVE (txrx)` and `hybrid_pq_root=hybrid:1b1cec349dc52a5ccc16ad7919a8eacaaa3c89b06223b6f133163c6f0f35a57d`.

## Post-Deploy Verification

- `MESH_SSH_PEER=trev@ircx.us python3 tools/mesh_health_smoke.py http://127.0.0.1:9130/metrics`:
  - `eshmaki.me`: `links_active=1.0`, `peers_up=1.0`, `partitioned=0.0`, `tcp_active=1.0`, `registered_tls_errors_total=0`, `registered_recv_errors_total=0`, `registered_send_errors_total=0`
  - `ircx.us`: `links_active=1.0`, `peers_up=1.0`, `partitioned=0.0`, `tcp_active=1.0`, `registered_tls_errors_total=0`, `registered_recv_errors_total=0`, `registered_send_errors_total=0`
- `MESH_SMOKE_A=eshmaki.me:6697 MESH_SMOKE_A_TLS=1 MESH_SMOKE_B=ircx.us:6697 MESH_SMOKE_INSECURE_TLS=0 python3 tools/mesh_chat_smoke.py`:
  - Verified-TLS bidirectional `#root` `PRIVMSG` delivery passed (`ALL CHECKS PASSED`).
