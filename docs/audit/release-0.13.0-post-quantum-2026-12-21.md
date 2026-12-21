# Onyx Server 0.13.0+8e945617ce8a Post-Quantum Release Record

**Product name:** Onyx Server  
**Date:** 2026-12-21  
**Target commit:** `8e945617ce8a` (full history from `354218a1`: `80de3ce5`, `32f95811`, `f5841199`, `8f5a86b6`, `7a2c753a`, `747686cb`, `48b4f6af`, `3288d937`, `e59efa96`, `8e945617`)  
**Source manifest:** `0.13.0` (`build.zig.zon`)  
**Reported `--version` / banner:** `Onyx Server 0.13.0+8e945617ce8a`  
**Zig toolchain:** `0.17.0` (`/home/kain/.local/bin/zig`)

## Artifact

Static `ReleaseSafe` binary built cleanly twice with independent `--cache-dir` and `--prefix` directories (`.zig-cache/release-2026-12-21/{cache,out}-{a,b}`):

```sh
zig build -Dtarget=x86_64-linux-musl -Dcpu=baseline -Doptimize=safe
```

| Field | Value |
|---|---|
| `file` | `ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, stripped` |
| `onyx-server` size | `23,584,744` bytes (identical across both clean builds) |
| `onyx-server` SHA-256 | `e8542f91d960d3512a75108be08733721d2405fe62a9581d46c3556a8dda9994` (identical across both clean builds) |
| `armor` SHA-256 | `0959b64e79d80e680479c48f0cebe210cc2976b27806477339acc514d5fa1927` (identical across both clean builds) |

## Pre-Deploy Verification (`8e945617ce8a`)

| Check | Outcome | Notes |
|---|---|---|
| `zig fmt --check src/`, `git diff --check`, `zig build check` | Passed | Clean formatting and semantic check |
| `zig build ct-check` (`ReleaseFast`) | Passed | All 8 primitives `max\|t\| <= 2.10` (`ECDH-P384=1.32`, `ECDH-P256=1.44`, `ECDSA-P256 sign=1.50`, `keygen=1.18`, `X25519=1.44`, `Ed25519=1.01`, `X-Wing=2.00`, `RSA-2048=2.10`) |
| `zig build ct-check -Doptimize=safe` (`ReleaseSafe`) | Passed | All 8 primitives `max\|t\| <= 2.16` (`ECDH-P384=1.23`, `ECDH-P256=1.10`, `ECDSA-P256 sign=1.23`, `keygen=1.10`, `X25519=1.34`, `Ed25519=0.62`, `X-Wing=2.16`, `RSA-2048=1.08`) |
| `python3 -B tools/armor_pq_interop.py zig-out/bin/armor` | Passed | All OpenSSL 3.5.9 ML-DSA-44/65/87, hybrid, ECH, DC, and negative checks |
| `python3 -B tools/setup_tls_smoke.py --binary zig-out/bin/onyx-server` | Passed | All 6 checks (`complete: true`, TLSv1.3) |
| `ONYX_INTEROP_STRICT=1 bash tools/openssl_interop.sh` | Passed | `64` passed, `0` failed, `0` skipped (OpenSSL 3.5.9) |
| `zig build test --summary all` (`Debug`, unsandboxed) | Passed | `13,115` discovered, `13,115` executed, `12,798` passed, `317` skipped, `0` failed, `0` leaked, `0` log errors (`12,594` module / `74` exe / `130` CLI) |
| `zig build test -Doptimize=safe --summary all` (`ReleaseSafe`, unsandboxed) | Passed | `13,115` discovered, `13,115` executed, `12,798` passed, `317` skipped, `0` failed, `0` leaked, `0` log errors (`12,594` module / `74` exe / `130` CLI) |
| Independent security & integration audit (`8f5a86b6..e59efa96`) | Resolved | Fixed 1 HIGH (OCSP/DC isolation on `use_pq_cert`), 3 MEDIUM (composite SPKI binding, `mapToServerConfig` `require_hybrid_kex` enforcement, hedged OS-entropy composite signing), and 4 LOW (canonical DER multi-byte lengths, `defer secureZero(&shared)`, DTLS 1.3 CH2 extra-share rejection, `quicGroupFor` helper) in `8e945617` |

Retained full-suite logs:
- Debug: `.zig-cache/full-suite-runs/1797865563049950792-24740-a124e80caf62`
- ReleaseSafe: `.zig-cache/full-suite-runs/1797868562807654697-31092-3609da27454c`

## Key Changes Shipped

- **Custom QUIC issuer signature lists & custody load (`80de3ce5`, `32f95811`, `f5841199`, `8f5a86b6`):** Arbitrary 1..12-scheme QUIC issuer lists verified against all twelve OpenSSL vectors, plus bounded custody service load measurement.
- **Constant-time P-384 ECDH, `SecP384r1MLKEM1024`, and standalone ML-KEM groups (`7a2c753a`):** Added `src/crypto/p384_ct.zig` and `src/crypto/ecdh_p384.zig` verified by `ct-check`, wired `SecP384r1MLKEM1024` (`0x11ed`) and standalone `MLKEM512`/`768`/`1024` (`0x0200..0x0202`) across TLS 1.3, QUIC, CLI, and daemon config. `default_groups` stays `["X25519MLKEM768", "x25519", "secp256r1"]`, and standalone ML-KEM cannot satisfy `require_hybrid_kex = true`.
- **ML-DSA server signing & dual PQ/classical credentials (`747686cb`):** Added `src/crypto/tls_mldsa_sign.zig` (RFC 9881 §6 54-byte seed-only PKCS#8, SPKI binding, pure empty-context hedged signing with self-verification; `src/crypto/ml_dsa.zig` remains verification-only). Wired `[tls] pq_cert_file`, `pq_key_file`, and `prefer_pq_cert` (default `true`) while keeping TLS 1.2 strictly classical-only.
- **RFC 10073 composite ML-DSA (`48b4f6af`):** Added `src/crypto/composite_mldsa.zig` covering all 6 profiles (`0x090a..0x090f`, OIDs `1.3.6.1.5.5.7.6.{39,40,45,46,48,49}`), absent-params enforcement, strict AND-verification, hedged live signing, and SPKI binding (opt-in; `default_signature_schemes` unchanged).
- **PQ HPKE for ECH (`3288d937`):** Extended `src/crypto/hpke.zig`, `src/proto/ech_config.zig`, `src/crypto/ech_seal.zig`, `src/crypto/tls_client.zig`, and `src/crypto/tls_server.zig` with `ML-KEM-768` (`0x0041`), `X-Wing` (`0x647a`), and one-stage `SHAKE256` (`0x0011`) alongside classical `X25519` + `HKDF-SHA256`.
- **DTLS 1.3 PQ hybrid media (`e59efa96`):** Added `X25519MLKEM768` (`0x11ec`) and `SecP256r1MLKEM768` (`0x11eb`) key exchange (plus `X25519`) to `src/proto/dtls13_messages.zig` and `src/proto/dtls13_server.zig`, widened reassembly/flight buffers to `4096` bytes across `dtls13_server.zig` and `src/daemon/media_plane.zig`, and preserved `browser_interop_caveat_held = true` with `[media].dtls13` default-off.
- **Audit hardening (`8e945617`):** Isolated classical OCSP staples and delegated credentials from secondary PQ chains, enforced composite SPKI binding, re-enforced `isHybridGroup` inside `mapToServerConfig`, switched live composite `CertificateVerify` to hedged OS-entropy signing, rejected non-canonical multi-byte DER lengths, tightened `defer secureZero(&shared)` on ECH decap, rejected extra DTLS 1.3 CH2 key shares after group-selecting HRR, and reused `webtransport_listener.quicGroupFor` in config validation.

**Helix snapshot boundary note:** `quic_conn.ServerHandshakeSnapshot.hybrid_keyshare` widened from `1120` to `1665` bytes and `dtls13_server.SessionSnapshot.flight` widened from `2048` to `4096` bytes. Wire group codes remain backward-compatible (`0=x25519`, `1=x25519mlkem768`, `2..6=new`), and idle-listener upgrades from `0.13.0+a26c4f920ded` succeed via Helix; active in-flight QUIC/DTLS 1.3 handshakes are non-downgradeable across the buffer size change.

## Fleet Rollout

Both production configs remained unchanged and passed `--check-config` against candidate `8e945617ce8a` from each service's exact working directory prior to swap:

- `eshmaki.me` (`/home/kain/onyx-server-run/onyx-server.local.toml`): SHA-256 `5564e223f7bae99a4d317951c99c70077d971b11ff0d8001602e1e0d6f979080`
- `ircx.us` (`/home/trev/onyx-server-run/onyx-server.local.toml`): SHA-256 `390a8f96f8fe58ef8e4002636849f4bebc032b31b5b8cc14cbd43e2a6759a253`

Both hosts retain `onyx-server.0.13.0-a26c4f92` (`22,942,952` bytes, SHA-256 `29eddbcf3f0a62dfe73808fb84a9452f862ecd6bc1eef7f9f89839d4f2381a26`) for rollback.

**Upgrade mechanism:** Zero-drop sequential **Helix (`SIGUSR2`)** reload on both nodes:

1. `ircx.us` (`sudo -n systemctl reload onyx-server.service`): Kept PID `664416`; sealed `42` capsules; preserved `2` TLS clients (`kain`, `trev`, `kTLS TX+RX`) and `1` secured mesh link (`mesh S2S established (helix-resume) peer=eshmaki.me`); kept issuer epoch `14` (commit gen `29`), `2` sessions across `2` accounts, `4` replica objects, `2` staged migrations, `0` re-dials; `/proc/664416/exe` SHA-256 `e8542f91d960d3512a75108be08733721d2405fe62a9581d46c3556a8dda9994`.
2. `eshmaki.me` (`sudo -n rc-service onyx-server reload`): Kept PID `38509`; sealed `41` capsules; preserved `2` TLS clients (`klys`, `Ariadne`, `kTLS TX+RX`) and `1` secured mesh link (`mesh S2S established (helix-resume) peer=ircx.us`); kept issuer epoch `16` (commit gen `109`), `4` replica objects, `2` staged migrations, `0` re-dials; carried ACME renewal schedule (`next check in 4420s, 22 completed, last not_due`); `/proc/38509/exe` SHA-256 `e8542f91d960d3512a75108be08733721d2405fe62a9581d46c3556a8dda9994`.

## Post-Deploy Verification

- `MESH_SSH_PEER=trev@ircx.us python3 tools/mesh_health_smoke.py http://127.0.0.1:9130/metrics`:
  - `eshmaki.me`: `links_active=1.0`, `peers_up=1.0`, `partitioned=0.0`, `tcp_active=1.0`, `anon_cloak_rotation=30d`, `account_cloak=on`, `registered_tls_errors_total=0`
  - `ircx.us`: `links_active=1.0`, `peers_up=1.0`, `partitioned=0.0`, `tcp_active=1.0`, `anon_cloak_rotation=30d`, `account_cloak=on`, `registered_tls_errors_total=0`
- `MESH_SMOKE_A=eshmaki.me:6697 MESH_SMOKE_A_TLS=1 MESH_SMOKE_B=ircx.us:6697 MESH_SMOKE_INSECURE_TLS=0 python3 tools/mesh_chat_smoke.py`:
  - Verified-TLS bidirectional `#root` `PRIVMSG` delivery passed (`ALL CHECKS PASSED`).
- Live hybrid TLS probes (`openssl s_client -tls1_3 -groups X25519MLKEM768 -brief`):
  - `eshmaki.me:6697`: `TLSv1.3`, `TLS_CHACHA20_POLY1305_SHA256`, `ecdsa_secp256r1_sha256`, `Verification: OK`, `Negotiated TLS1.3 group: X25519MLKEM768`
  - `ircx.us:6697`: `TLSv1.3`, `TLS_CHACHA20_POLY1305_SHA256`, `rsa_pss_rsae_sha256`, `Verification: OK`, `Negotiated TLS1.3 group: X25519MLKEM768`
