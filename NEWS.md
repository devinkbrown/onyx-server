<!-- SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com> -->
<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->

# Onyx Server — NEWS

Release notes for the Onyx Server daemon. Newest first. Onyx Server is a clean-room,
pure-Zig IRC/IRCX server with a post-quantum CRDT mesh, an in-house TLS 1.3
stack, and guarded session-preserving hot-upgrades on compatible listener sets. Version numbers track
`build.zig.zon`. Dates on deployed lines are the deploy date to the live Onyx nodes.
A source-only line is dated when the manifest changes and says so.

---

## 0.13.0+c0e0f2674953 — 50-wave audit hardening, kTLS removal, PQC CLI, modularization, and ReleaseSafe rollout (2026-12-29)

- **Deployed live (2026-12-29):** Reproducible static `ReleaseSafe`
  (`x86_64-linux-musl`, `-Dcpu=baseline`) binary `0.13.0+c0e0f2674953`
  (SHA-256 `99303a3c9675…`) rolled out sequentially to `ircx.us` and
  `eshmaki.me` with post-deploy mesh health, bidirectional CA-verified TLS
  chat, and `X25519MLKEM768` acceptance. Follow-up commit `60485484` hardened
  `argv[1]` dispatch in `src/main.zig` into an exhaustive `FirstArgKind` enum
  `switch` with unit tests and added a mandatory predecessor → successor
  `tools/upgrade_smoke.py` gate to
  [mesh-metrics-deploy-checklist.md](docs/ops/mesh-metrics-deploy-checklist.md).
  The standalone [ArmorTLS](https://github.com/devinkbrown/ArmorTLS) library
  was synced to `v0.3.0` (`b774310`) from `0.13.0+60485484`.

### Kernel TLS (kTLS) offload removed (security)

- **Linux and FreeBSD kernel TLS offload is gone.** The kernel TLS code has had
  serious vulnerabilities: local privilege escalation (CVE-2026-145930,
  "Dirty Wrap") and a remote denial of service in the kTLS receive path
  (CVE-2026-143188). All record encryption and decryption now runs in Armor,
  in process, on every platform. `src/daemon/ktls.zig`, the FreeBSD
  `TCP_TXTLS_ENABLE`/`TCP_RXTLS_ENABLE` code and every kernel-record branch in
  the TLS adapter, the reactor and the Helix seal and adopt path are deleted.
  The live nodes already run `[tls] ktls = "off"` with the kernel `tls` module
  unloaded and blocked (2026-12-21), so no live connection changes behavior.
- **`[tls] ktls` is accepted only as `"off"`.** `"tx"`, `"txrx"` and any other
  value are now configuration errors, reported by `--check-config`, that say
  kernel TLS support was removed and tell the operator to delete the key.
- **Helix fails closed on offload state.** A `tls_session` checkpoint row that
  carries kernel offload state (offload flags, a kernel TX prefix cursor, or
  kernel control-read, alert-prefix or KeyUpdate-reply state) is rejected by
  decode and validation, so the successor's adopt aborts with a clear reason
  and keeps the predecessor's descriptors. New checkpoints always write zero
  offload state. The wire layout and schema versions are unchanged, so rows
  from earlier non-offloaded sessions still decode. The `tls-session-v4` probe
  capability is unchanged, and the "UPGRADE refused: kTLS TLS 1.2 session"
  rollback guard is gone because that case can no longer occur.
- **Observable changes.** WHOIS `671` no longer appends `[kTLS: ...]`. The
  `onyx_tls_ktls_offloads_total`, `onyx_tls_ktls_active` and
  `onyx_tls_ktls12_active` metrics, the `ktls_tx`/`ktls_rx` keys of the status
  JSON `features` object, the `ktls_rx`/`ktls_tx` connection-log fields and
  diagnostic bundle fields, the `ktls_*` and `tls_kernel_handshake_conflict`
  diagnostic events, the `doctor` `ktls_txrx` check and the `DIAG SECURITY`
  kTLS fields are removed. The mesh WHOIS profile no longer publishes kTLS
  flags; profiles from older peers that carry them still decode and the bits
  are ignored.
- **Verification.** See the release record for the test counts. Removed tests
  were those whose only subject was kernel offload; session, KeyUpdate,
  budget, close_notify and Helix tests for the software path were kept.

---

### 50-wave audit hardening, PQC CLI, modularization, and ReleaseSafe packaging

- **Security, crypto, TLS, mTLS, and post-quantum CLI:**
  - Expanded `ct-check` to 15 constant-time primitives, added constant-time
    composite ECDSA, ACME PQ isolation, fail-closed SPKI checks, secret
    zeroization, mTLS P-384 and multi-cert X.509 client chains, and RFC 9881
    ML-DSA-44/65/87 keygen, inspect, SPKI encoding, CSR signing, and self-signed
    X.509 v3 certificate generation (`armor req -x509 [-days <N>] [-ca]`) via
    the pure-Zig `src/proto/x509_cert.zig` builder.
  - Migrated account passwords to Argon2id A3 with transparent rehash and
    enforced the 4096-iteration RFC 7677 SCRAM floor (including allocation-failure
    sweeps). Added egress SSRF policy, storage key file/rotation, live `REHASH`
    TLS knobs, and hardened `credential_redaction` plus offline
    `--diag-bundle` scrubbing.
- **IRCv3, IRCX, moderation, undo, and operator tooling:**
  - Fixed `CHATHISTORY`, `MARKREAD`, and multiline `BATCH`; added self/DM
    `REDACT` and account-aware `EDIT` with signed S2S relay; added `SACCESS`
    expiry v2, `ACCESS` expiry reminder ledger, Web Push retry, and end-to-end
    `filehost` wiring.
  - Added `.help_long` catalog coverage, conflict-checked `ACCESS UNDO`
    history, startup-only config classification, quiet routine cloak rotation,
    cloak-aware `ACCESS PREVIEW`, setup `[resources]` sizing, offline mesh
    enrollment ticket review, and supervised maintenance checklists.
- **Sessions, mesh, persistence, and Helix:**
  - Preferred live canonical session attachments and leases; added mesh `WARD`
    tombstones, multi-hop relay, partition-heal anti-entropy kick, bucket-scoped
    `M03` digest sync, Lotus `O(1)` indexes and batched durability, opt-in
    `OroStore` exclusive lock and WAL salvage, `SCCH`/`ORST` Helix checkpoints,
    and eager stale `DROP` reap.
  - Scaled deterministic `mesh_recovery_dst` M11 campaigns from 8 to 32 and
    128-node chord-ring topologies, un-quarantined the `MONITOR` >64-watcher
    fanout test, and added adversarial truncation/bit-flip/OOM sweeps for
    `SCCH`, `ORST`, `BGNT`, `THRD`, `SCHD`, `mesh_backpressure`,
    `output_class_budget`, and `workload_quota` (500-tick AIMD storm).
- **Media, WASM, performance, and `server.zig` modularization:**
  - Allocated `WsState` 4 MiB media buffers lazily; hardened QUIC/WebTransport,
    DTLS-SRTP AEAD-GCM, honest `opus`/`vp8` + `fec=none` planning, adaptive
    video pacing, infallible stack-batched `media_abr.removeChannel` under OOM,
    backward clock-jump clamping, and `V11` address-free advisor replies.
  - Added spin-pause backoff, zero-alloc TLS 1.3/1.2 record seal/open, `O(N)`
    fanout dedup, cached hostname validation, live `rate_budget_governor`
    shedding, WASM Cadence framing/pool/DSP/MAC, and modular extractions from
    `src/daemon/server.zig` (`metrics_prom`, `media_record_cmd`, `status_json`,
    `tls_reload`, `names_projection`, `irc_helpers`, `net_helpers`; now
    56,357 lines).
- **Portable platforms, CI, and ReleaseSafe packaging:**
  - Added FreeBSD/macOS `kqueue` parity, FreeBSD `rc.d`, macOS `launchd` plist,
    and `tools/test_bsd_packaging.py`.
  - Added `zig build release-safe`, defaulted release scripts to
    `ONYX_RELEASE_OPTIMIZE=safe` (`fast` opt-in), added multi-arch keyless OIDC
    release workflow and multi-arch `packaging/Dockerfile` with `HEALTHCHECK`,
    and expanded CI with format, toolkit, BSD/macOS packaging, cross-target,
    CLI, and `gap_holds` gates.

---

## 0.13.0+8e945617ce8a — Complete post-quantum cryptography across Armor TLS, QUIC, ECH, and DTLS 1.3 (2026-12-21)

- **Constant-time P-384 ECDH, `SecP384r1MLKEM1024`, and standalone ML-KEM groups:**
  Added `src/crypto/p384_ct.zig` and `src/crypto/ecdh_p384.zig` verified by
  `zig build ct-check`, wired `SecP384r1MLKEM1024` (`0x11ed`) and standalone
  `MLKEM512`/`MLKEM768`/`MLKEM1024` (`0x0200..0x0202`) across TLS 1.3, QUIC,
  CLI, and daemon configuration. `default_groups` remains
  `["X25519MLKEM768", "x25519", "secp256r1"]`, and standalone ML-KEM cannot
  satisfy `require_hybrid_kex = true`.
- **ML-DSA server signing & dual PQ/classical credentials:**
  Added `src/crypto/tls_mldsa_sign.zig` (RFC 9881 §6 54-byte seed-only PKCS#8,
  SPKI match, pure empty-context hedged signing with self-verification;
  `src/crypto/ml_dsa.zig` stays verification-only). Wired `[tls] pq_cert_file`,
  `pq_key_file`, and `prefer_pq_cert` (default `true`) while keeping TLS 1.2
  strictly classical-only.
- **RFC 10073 composite ML-DSA X.509 and TLS signatures:**
  Added `src/crypto/composite_mldsa.zig` covering all 6 profiles
  (`0x090a..0x090f`), absent AlgorithmIdentifier parameters enforcement,
  `CompositeAlgorithmSignatures2025` framing, strict AND-verification, hedged
  live signing, and SPKI binding (opt-in; `default_signature_schemes` unchanged).
- **Post-quantum HPKE for ECH:**
  Extended `src/crypto/hpke.zig`, `ech_config.zig`, `ech_seal.zig`,
  `tls_client.zig`, and `tls_server.zig` with `ML-KEM-768` (`0x0041`), `X-Wing`
  (`0x647a`), and one-stage `SHAKE256` (`0x0011`) alongside classical `X25519` +
  `HKDF-SHA256`.
- **DTLS 1.3 PQ hybrid media key exchange:**
  Added `X25519MLKEM768` (`0x11ec`) and `SecP256r1MLKEM768` (`0x11eb`) (plus
  `X25519`) to `dtls13_messages.zig` and `dtls13_server.zig`, widened
  reassembly/flight caps to `4096` bytes, and kept
  `browser_interop_caveat_held = true` with `[media].dtls13` default-off.
- **Custom QUIC issuer lists, custody load, and audit hardening:**
  Supported 1..12-scheme QUIC issuer signature lists verified against all twelve
  OpenSSL vectors, measured bounded custody service load, and resolved all
  findings from the independent PQ security & integration audit (isolated
  classical OCSP staples and delegated credentials from secondary PQ chains,
  composite SPKI binding, `mapToServerConfig` `require_hybrid_kex` enforcement,
  hedged composite signing, canonical multi-byte DER length checks, ECH shared
  secret wiping, and DTLS 1.3 CH2 extra-share rejection).
- **Compatibility note (ALPN strictness):** On TLS 1.3 and 1.2, a listener
  with ALPN enabled now rejects a client that offers only unrelated protocol
  names with alert 120. Clients that omit ALPN can still connect. Use `irc` for
  implicit IRC TLS and `http/1.1` for a WebSocket upgrade when the listener
  supports those names. Monitor
  `onyx_tls_handshake_failures_total{reason="no_application_protocol"}`. Set
  `strict_alpn = false` under `[tls]` only as a temporary legacy exception.
- **Verification & deployment:** Both full Debug and ReleaseSafe suites passed
  identically (`13,115` discovered, `12,798` passed, `317` skipped, `0` failed,
  `0` leaked, `0` log errors); `ct-check` passed in ReleaseFast
  (`max|t| <= 2.10`) and ReleaseSafe (`max|t| <= 2.16`); strict OpenSSL 3.5.9
  interop (`64/64`), `setup_tls_smoke.py` (`6/6`), and `armor_pq_interop.py`
  all passed. Deployed reproducible static `ReleaseSafe` `0.13.0+8e945617ce8a`
  (`23,584,744` bytes, SHA-256 `e8542f91d960…`) sequentially via zero-drop
  Helix (`ircx.us` PID `664416`, `eshmaki.me` PID `38509` with ACME schedule
  carried). Both nodes verified `TLSv1.3` + `X25519MLKEM768` +
  `Verification: OK` on `:6697`, healthy mesh links, and verified-TLS `#root`
  chat; see the
  [release record](docs/audit/release-0.13.0-post-quantum-2026-12-21.md).

## 0.13.0+a26c4f920ded — Neon security audit, multi-hop ROUTE, and Mooring PQ trust-root pinning (2026-12-14)

- **Mooring PQ hybrid trust-root pinning:**
  - Added `[mesh].pq_trust_roots` (`BLAKE3("onyx-mooring-hybrid-root-v1\0" || ed25519_pk || mldsa65_pk)`
    32-byte digests accepted as 64-char hex, standard base64, or with an optional
    `hybrid:` prefix) alongside `hybrid_pq_root=hybrid:<64-hex>` boot logging.
  - When `[mesh].require_pq_auth = true` and classical pins (`[mesh].trust_roots`
    or `[mesh].admission_roots`) are configured, startup, config validation, and
    `SecuredLink` now fail closed unless `[mesh].pq_trust_roots` is populated,
    preventing rogue ML-DSA-65 substitution under a compromised Ed25519 key.
  - `SecuredLink.resumeOuter` rejects carried classical-only S2S links when PQ
    auth or PQ pinning is required, and live Helix `UPGRADE` enforces
    order-/encoding-independent `ChangedMeshPqTrustRoots` checks (refusing hot
    carry when pinned PQ roots change).
- **Multi-hop topology routing:** added allocation-free BFS `computeRoutes` in
  Undertow `partition_detector` and wired live multi-hop `ROUTE`,
  `ROUTE <nick>`, and `ROUTE <#channel>`.
- **Account, authentication, & storage hardening:**
  - `DROP` now rejects `SUSPENDED`/`FORBIDDEN` accounts, checks
    `preparedWritesPoisoned()`, and atomically deletes all secondary credentials
    (login audit, TOTP, recovery codes, verify keys, SCRAM, session tokens,
    certfps, WebAuthn). `scramCredentialMatches` and `validateSessionToken`
    fail closed when `.accounts/<name>` is absent, while custom/static SASL
    with `account_services` stays compatible.
  - Added strong step-up enforcement on `CERTADD` and `WEBAUTHN REGISTER` /
    `REGISTER-FINISH`, restricted 1-arg `SETPASS` to `.external` +
    `sessionCertVerifiedFor`, verified passwords before checking TOTP TLS policy
    in `ACCOUNT SET`, and checked `accountAuthBlocked` across login/recovery paths.
  - Enforced private POSIX (`0o700`/`0o600`) custody and `secureZero` in
    `backup_set`, and fail-closed `InvalidMeshTrustRoot` /
    `InvalidMeshAdmissionRoot` validation at daemon startup.
- **Protocol, mesh, media, & CLI hardening:**
  - Enforced `ClonePolicy` / `+d` on `CREATE` and auto-clone `JOIN`, `MODE +k`
    key redaction in Event Spine and `CHATHISTORY`, concealment checks before
    `chanBadwordGate` and `PROP` `.member`, `+x` auditorium filtering across
    `WHO`/`WHOX`/`EVENT MEMBER`/`PROP`, `256`-entry `ACCESS` preservation on
    `RENAME`, `CHANSTATS` hidden-channel suppression, `WEBHOOK DELETE` silent
    denial, and `AUDIT PROOF` ID length bounds across plain and JSON paths.
  - Hardened TLS 1.2 ALPN binding / replay guards, Mooring M1 size bounds, QUIC
    Helix `replay_floor` preservation for evicted low packet numbers, off-lock
    `CONNECT` async DNS dial handling, EBR domain registration, read-only
    `World.localNickCount`, atomic `outbound_webhook_*` metrics, media
    signaling (`+m`, hidden `stream_id`, recorder caps/cleanup), and Armor
    CLI / Python smoke checks.
- **Verification & deployment:** `test-mesh-verbose` passed `1,124` (`19` skip,
  `0` fail, `0` leak); `ReleaseSafe` `test-tls-verbose` passed `1,250` (`19` skip,
  `0` fail, `0` leak); `test-exploit` (`159/179` + `88/88` live unsandboxed) and
  `test-cli` (`95/95`) passed; `ct-check` passed in `ReleaseFast` and
  `ReleaseSafe`. Deployed `0.13.0+a26c4f920ded` (reproducible static
  `ReleaseSafe`, SHA-256 `29eddbcf3f0a…`) to both nodes by zero-drop Helix
  (`ircx.us` PID `664416`, `eshmaki.me` PID `38509` with ACME schedule carried);
  see the [release record](docs/audit/release-0.13.0-neon-audit-2026-12-14.md).

## 0.13.0+6c294c199489 — Armor TLS/DTLS hardening, Mooring PQ auth, and Helix replay persistence (2026-12-10)

- **TreeKEM & Double Ratchet:** removed deterministic root-derived rekey
  envelopes, enforced roster/tree-hash/commit validation, staged ratchet
  transitions until AEAD authentication, capped `max_skip`, added ISO/IEC
  7816-4 constant-time block padding, and securely zeroized key material.
- **Mooring & Node Identity:** added per-link ephemeral X-Wing prekeys for full
  forward secrecy, backward-compatible hybrid Ed25519 + ML-DSA-65 node
  authentication (`[mesh].require_pq_auth`), M1 replay/skew checks, and
  handshake secret wiping.
- **Armor TLS/DTLS & Constant-Time Crypto:** constant-time Montgomery/CRT RSA
  operations, kTLS TX/`close_notify` guards, cross-SNI/ALPN resumption binding,
  Linux/Windows Helix `HXRG` `tls_replay_guard` persistence, CRL/OCSP/DTLS
  cookie validation, and DRBG OS-entropy hardening.
- **Key Transparency, Auth, & Storage:** MMR consistency proof verification,
  origin authorization on peer heads, TOTP/TLS step-up on sensitive account
  commands, SASL lockouts, bounded `[sessions].local_token_ttl_seconds`,
  OroStore/Helix XChaCha20-Poly1305 AEAD-at-rest, and HTTP/TOML parser hardening.
- **Verification & deployment:** `zig build test` executed `12,694` (`12,381`
  pass, `313` skip, `0` fail); `ReleaseSafe` TLS (`1,247`) and mesh (`1,108`)
  suites, `test-exploit` (`179/179`), `test-config` (`590/594`), and `ct-check`
  (`ReleaseFast`/`ReleaseSafe`) passed. Deployed `0.13.0+6c294c199489` (static
  `ReleaseSafe`, SHA-256 `80f0bc01ace2…`) sequentially via cold restart (`ircx.us`
  first, `eshmaki.me` second); see the
  [release record](docs/audit/release-0.13.0-security-2026-12-10.md).

## 0.13.0 — Mesh character metadata, durable room properties, and longer history (2026-12-06)

- **Mesh character metadata:** public metadata-2 keys now cross the mesh in the
  `USER_METADATA` frame (`0x35`, negotiated by the `onyx-xcap-user-metadata-1?`
  PING extension). Members on another node receive JOIN sync and change
  notices, and `METADATA GET`/`LIST` answer for remote users. Only public keys
  of users in at least one channel are shared; a 0.12.0 peer simply sees none.
- **METADATA subscriptions survive Helix** in the `.monitor_list` capsule
  version 2. The 0.12.0 version-1 capsule is still adopted.
- **Durable channel properties:** IRCX properties of registered channels
  (for example `bk`) survive a cold restart and channel recreation. Secret keys
  such as `OWNERKEY` are never stored; dropping the registration deletes them.
- **Longer history:** each target keeps up to 1,024 messages; one `CHATHISTORY`
  reply still returns at most 256 (`CHATHISTORY=256`), with older rows reached
  by paging.
- **Fixes:** SCRAM-SHA-256-PLUS channel binding; typing notices are no longer
  stored in history; the stale nick-protection timer; a nick's METADATA is
  cleared on QUIT and every rename path so the next holder never inherits it;
  JOIN skips the member walk when no client holds a METADATA subscription.
- **Not active yet:** the `[filehost]` modules for `.avb`/`.bgb` art are built
  and tested but not started by the daemon.
- **Compatibility:** a Helix downgrade to 0.12.0 is refused; roll back with a
  cold restart.
- Full suite `12,641` executed (`12,328` pass, `313` skip, `0` fail). Deployed
  `0.13.0+3e6fe793a583` (SHA-256 `21ecfddad5c3…`) to both nodes by Helix; see the
  [release record](docs/audit/release-0.13.0-2026-12-06.md).

## 0.12.0 — Modular server extraction, IRCX v2 advisors, SFU/mesh planners, and diagnostics (2026-12-01)

- **Modular extraction and hot-path governance:**
  - Extracted 20+ command, session, S2S, media, and test modules under
    `src/daemon/server/`, reducing `src/daemon/server.zig` to `56,843` lines.
  - Added `src/daemon/server/validation_cache.zig`: fixed 256-slot zero-allocation
    inline memoization cache for channel names, nicknames (`isValidNickCached`),
    and hostnames, verifying exact byte equality before serving a hit.
  - Added `src/daemon/rate_budget_governor.zig`: 5-tier token bucket governor
    (`unregistered`, `registered`, `verified`, `channel_op`, `oper`) and
    hysteresis SendQ shedding watermark classifier (`none` through `critical`).
- **IRCX v2 directory, advisors, and channel governance:**
  - `IRCX` extended subcommands (`CAPS`, `LIMITS`, `STATS`, `DIRECTORY`, `ROOM`,
    `DATA-POLICY`, `TAGS`, `INSPECT`, `CLONES`, `AUDITORIUM`, `BLUEPRINT`) via
    `ircx_directory.zig`, `ircx_data_router.zig`, and `ircx_clone_manager.zig`.
    Bare `IRCX` and `ISIRCX` (`800 RPL_IRCX`) remain unchanged; `IRCX STATS` is
    oper-only (`481`), concealed `+h`/`+s` channels fail closed (`403`), and
    diagnostic lines scrub secrets via `credential_redaction`.
  - `MODEX` extended subcommands (`MODEX CATALOG`, `MODEX <#channel> EXPLAIN`,
    `MODEX [#channel] PRESET <LIST|PREVIEW|APPLY> [name]`) with five presets
    (`open-community`, `auditorium-stage`, `moderated-desk`, `private-vault`,
    `lockdown`).
  - `ACCESS` & `SACCESS` advisors (`ircx_access_advisor.zig`, `permission_explain.zig`):
    added `ACCESS <#channel> <CHECK|RULECHECK|AUDIT|TEMPLATE|EXPORT|EXPLAIN|PREVIEW>`
    and `SACCESS AUDIT` / `ACCESS * AUDIT`.
  - `PROP` inspector & built-ins (`ircx_prop_inspector.zig`): added
    `PROP <#channel|*> SCHEMA [key]`, `PROP <#channel> AUDIT`,
    `PROP <#channel> TEMPLATE <LIST|PREVIEW|APPLY> [name]`, and
    `PROP <#channel> DIFF <#other>`, plus 6 read-only built-in channel
    properties (`ACCESSCOUNT`, `ACCESSLEVEL`, `SECURITY`, `MODES`,
    `CLONEFAMILY`, `WHISPERPOLICY`) guarded against writes/deletes. Secret
    `*KEY` properties and `read.marker/*` keys remain excluded from diff/inspect.
  - `EVENT` advisor (`ircx_event_advisor.zig`): added `EVENT CATALOG`,
    `EVENT PRESET <LIST|PREVIEW|APPLY> [name] [mask]`, and `EVENT SUMMARY`,
    preserving `GAP-P11` (`USER` events and oper presets stay strictly oper-only;
    `TACCESS`, `BTPROP`, and `OPFORCE` remain unwired).
  - `PRESET` (`channel_presets.zig`): added `PRESET <LIST|INSPECT|CREATE|APPLY>`
    with `public`, `private`, `announce`, `stage`, and `members` bundles.
- **Privacy, policy simulation, and operator/self-service diagnostics:**
  - `PRIVACY` (`privacy_preview.zig`, `cloak_audit_cmd.zig`): read-only host
    visibility/linkability preview (`CURRENT`, `OFF`/`DEFAULT`, `PERSONA`,
    `LOGIN`, `HOST`) and cloak posture audit (`PRIVACY AUDIT [#channel|self]`).
  - `POLICY SIMULATE <channel> <nick|mask> <speak|join|nick|tagmsg|media> [text]`
    (`moderation_simulator.zig`): oper-only non-mutating policy dry-run.
  - `CONFIG <PREVIEW|AUDIT>`, `DIAG <BUNDLE|LATENCY|MEMORY|SECURITY|HELIX>`,
    `SESSION <HEALTH|INSPECT>`, and `HELP SEARCH <query>` (`server_doctor_cmd.zig`,
    `oper_doctor_suite.zig`), scrubbing all diagnostic output with
    `credential_redaction` and never exposing raw bearer tokens.
- **Media SFU and mesh advisors:**
  - `MEDIA` quality advisors (`media_quality_advisor.zig`: `SOUNDCHECK`,
    `HEALTH`, `LAYOUT`, `CONTENT`) and SFU planners (`media_sfu_planner.zig`:
    `CODECS`, `PRIORITY`, `RECOVERY`, `STAGE`, `METRICS`).
  - `MESH` rehearsal (`mesh_rehearsal.zig`: `MESH REHEARSE <TOPOLOGY|LOSS|DRAIN|BUDGETS>`)
    and autopilot/repair (`mesh_autopilot.zig`: `MESH <AUTOPILOT|MATRIX|REPAIR-PLAN>`).
- **Metrics (`server_stats.zig`, `[28]Row`):** added `onyx_completion_other_skipped_total`,
  `onyx_validation_cache_hits_total`, `onyx_validation_cache_misses_total`,
  `onyx_rate_budget_throttled_total`, `onyx_media_sfu_plans_total`,
  `onyx_mesh_rehearsals_total`, and `onyx_ircx_extended_ops_total`.
- **Verification & deployment:** Debug and ReleaseSafe `test-mod`
  each passed `79/79` (0 skip, 0 fail, 0 leak); `test-ircx` passed `376/376`;
  `test-media` executed `872` (`837` pass, `35` skip, `0` fail); `test-smoke`
  executed `2551` (`2510` pass, `41` skip, `0` fail). Deployed `0.12.0+9c5798b6f322`
  (ReleaseSafe, SHA-256 `e3c5b108…`) to both production nodes by Helix (`ircx.us`
  first, PID `2980332` and epoch `12` kept; `eshmaki.me` second, PID `26437`,
  epoch `15`, and ACME schedule carried); `mesh_health_smoke.py` and bidirectional
  `mesh_chat_smoke.py` both passed. See the
  [release record](docs/audit/release-0.12.0-2026-12-01.md).

---

## 0.11.8 — Preserve genuine transport errors under kernel TLS (2026-11-25)

- Kernel TLS RX now sends only `EIO` and `EKEYEXPIRED` to the typed control
  reader. A TCP timeout or reset keeps its actual receive error and disconnect
  reason instead of a second read replacing it with `Eof` / TLS record failure.
  Kernel-reported authentication, size and version faults remain fatal TLS errors.
- Regression coverage preserves armed SEND ownership, terminal alerts and one
  QUIT notification; EIO/rekey control handling remains covered. The historical
  TCP timeout cause is still unproven, so this is not a claim of network-timeout
  prevention.
- Includes client-contract revision 4, matching validator/tests, corrected
  SESSION request/response and WebSocket application-message documentation, and
  the proposed Elm client implementation roadmap.
- Full Debug and ReleaseSafe each executed 12,479 cases: 12,166 passed,
  313 skipped, zero failures/leaks/log errors. Independent fresh-cache release
  builds reproduced the binary and all metadata byte-for-byte.
- Deployed remote first, then local, by Helix alone. Both PIDs and issuer epochs
  stayed unchanged. Four held TLS 1.2/1.3 clients kept their exact credentials
  and observed identical message IDs/timestamps with one delivery each. Prior
  exact credentials restored channel participation after reconnect using bounded
  retries for documented temporary-unavailable warnings. See the
  [release record](docs/audit/release-0.11.8-2026-11-25.md).

## 0.11.7 — Linux successors actually restore the carried ACME schedule (2026-11-13)

- **Fix for 0.11.6.** The predecessor sealed the HXAC scheduler checkpoint,
  but on Linux/OpenBSD the successor's restore branch sat in the native-Windows
  companion loop, so the piece was ignored and the worker still started a
  fresh schedule. Found in live acceptance on eshmaki.me: the reload sealed one
  more capsule but logged no carried schedule. Nothing else was affected.
- The restore now runs in the shared host-policy loop. Like every other
  carried piece it is decoded and validated during adopt and published only
  after COMMIT, before the worker starts; an abandoned adopt leaves the worker
  untouched.
- New test drives the real `adoptInheritedSessions` path with an HXAC piece
  in the arena and checks the exact deadline, check count and last outcome.
- Deployed to both nodes by Helix (PIDs kept). On eshmaki.me, with `[acme]`
  enabled, two reloads logged `ACME schedule carried (next check in 42344s …)`
  and then `42297s` 47 s later, with the same check count.

## 0.11.6 — Helix carries the ACME renewal schedule (2026-11-13)

- **A reload no longer resets ACME renewal on Linux/OpenBSD.** 0.11.5 parked
  the renewal worker for Helix but the successor started a brand-new schedule.
  Reloads closer together than the first-check delay kept postponing the
  expiry check, and after a failed issuance every reload retried at once,
  which can run into the CA's failed-validation rate limits.
- The predecessor now seals the parked worker's exact scheduler state (next
  check deadline, completed checks, last outcome) into the Helix arena as an
  HXAC checkpoint, the same frame native Windows already carries. The
  successor restores it before its worker starts. `CLOCK_MONOTONIC` continues
  across exec, so the carried deadline stays exact.
- New Helix state capability `acme-scheduler-v1`. The checkpoint is sent only
  to targets that advertise it, so upgrading from 0.11.5 and rolling back to
  it still work (the target then starts a fresh schedule, as before).
- If the successor's `[acme]` or `[tls]` cert/key paths changed, or ACME is
  disabled there, the carried schedule is dropped and a fresh one starts. A
  malformed checkpoint refuses the handoff like any other carried state.
- The 1-minute first check now applies only to cold boots, where the
  certificate may have entered its renewal window while the daemon was down.

## 0.11.5 — Helix live upgrades work with in-daemon ACME renewal (2026-11-13)

- **Helix no longer refuses on Linux/OpenBSD when `[acme]` is enabled.** The
  renewal worker ran as an unmanaged thread, so the continuity scan reported
  `ACME renewal companion has no exact Helix checkpoint` and every live
  upgrade was refused for as long as ACME was on. The worker's pause clock is
  now bound at boot. Before freezing state, the upgrade parks the worker after
  its current complete operation (any issuance, challenge-listener teardown
  and cert/key writes), so exec can never split a renewal between the chain
  and key writes. The successor starts a fresh worker from config.
- A renewal still running 30 s after the upgrade request refuses that upgrade
  with `ACME renewal in progress; retry shortly` before anything is frozen; a
  failed upgrade resumes the same worker. Windows keeps its carried scheduler
  snapshot.
- A freshly started worker (cold boot or Helix re-exec) checks the certificate
  1 minute after start instead of a full `check_interval` (12 h) later, so
  reloads more frequent than the interval can no longer postpone renewal. A
  check that is not due only reads the local certificate file.
- Tests: the cold-started worker parks, captures, resumes and parks again; the
  continuity gate treats a parkable worker as no blocker and an unmanaged one
  as `acme_companion`.
- Deployed to both nodes: ircx.us by Helix; eshmaki.me by one last cold
  restart (0.11.4 still carried the block), then live Helix reloads with
  `[acme]` enabled kept PID 26437 and re-attached 2 TLS clients, and a held
  TLS 1.3 client answered `PING` after the swap.

## 0.11.4 — kTLS RX no longer drops clients that write right after the handshake (2026-11-13)

- **Hotfix for `[tls] ktls = "txrx"`.** A provided-buffer multishot recv stayed
  armed across the TLS 1.3 Finished boundary. A client that sends its first
  application record immediately behind Finished — WeeChat, `openssl s_client`
  and most IRC clients — had that record pulled into userspace before the
  daemon attached `TLS_RX`. The record was parsed as plaintext and the kernel
  expected a sequence number the wire had already passed, so the connection
  died with EBADMSG (`tls_record_failure` / `RecvFailed`). On production this
  turned away almost every fresh TLS 1.3 client while held connections and
  TLS 1.2 kept working, which looked like users repeatedly delinking.
- TLS connections that may still attach kernel RX now use single-shot recv
  until the attach, and the attach refuses to run while any recv is armed.
  Regression test: `ringlane kTLS-RX-capable TLS conn arms single-shot recv
  until the RX attach`.
- Tests: the TLS-policy test server is constructed in place; the by-value
  `LinuxServer` temporary overflowed the default 8 MiB test-thread stack.
- CI: the release-artifact check matches Zig 0.17's renamed build-mode tag
  (`fast`, formerly `ReleaseFast`); it had failed on every release build since
  the compiler upgrade.
- Deployed to both nodes: ircx.us by Helix reload (PID kept), eshmaki.me by
  cold restart, because in-daemon `[acme]` renewal (enabled there the same day)
  refuses Helix. Immediate-send TLS 1.3 registration passes 3/3 on both nodes;
  mesh health is `links_active=1 partitioned=0`.

## 0.11.3 — Deferred registration renames instead of disconnecting (2026-11-07)

- On deferred registration paths (local guest issuer, challenge) the welcome
  burst is already queued when the nick is claimed, so the 0.11.1/0.11.2
  pre-welcome check cannot run. A nick that turns out to be in use, under nick
  delay, reserved, SACCESS-blocked or registered is now answered with its
  numeric and the client is moved to a free fallback nick (`<nick>-xxxx`) with
  a `NICK` change, instead of the connection being closed. Production uses the
  local guest issuer, so the Onyx web client reconnecting as `guest` still hit
  the disconnect on 0.11.2.

## 0.11.2 — Registration keeps the connection on nick delay and reservation (2026-11-07)

- A nick under nick delay (`437`) or reserved (`432`) is now answered before
  `001`, and the connection stays open for a `NICK` retry, like the in-use
  `433` case in 0.11.1. Before, the client got the welcome burst and then a
  closed socket. The Onyx web client reconnecting as `guest` right after its
  previous `guest` quit hit the nick-delay hold on every attempt.

## 0.11.1 — Helix and registration fixes after the 0.11.0 rollout (2026-11-07)

Fixes for problems seen while rolling out 0.11.0 on the two-node mesh.

- **Registration:** a nick already held anywhere on the mesh now gets `433`
  before `001`, and the connection stays open for a `NICK` retry
  (RFC 2812 §3.1.2). Before, the client got the welcome burst and then a
  closed socket. The Onyx web client always registers as `guest`, so after a
  node cold restart (the previous guest is held for the reconnect grace
  window) every reconnect looped until that identity expired.
- **Helix adoption no longer aborts the whole handoff** on states 0.11.0 can
  legitimately seal:
  - a guest whose presence record was never admitted (id with no metadata);
  - an oper who elevated after registration and still carries the user-class
    flood guard (the successor's oper class is flood-exempt);
  - a demoted oper whose carried TLS backlog exceeds the new class SendQ cap
    (admitted, then bounded by the new cap);
  - a `tls_only` class losing its flood guard/SendQ cap because the class was
    chosen before the TLS engine was rebuilt.
  Every adoption rejection now logs a typed reason, and the predecessor
  applies the same admissibility checks before exec and refuses the UPGRADE
  with connections intact instead of exec'ing into a handoff the successor
  rejects.
- **Guest identity:** guest ids come from durable 256-id blocks in the mesh
  presence issuer space, so neither Helix nor a cold restart can reissue an id
  a peer still holds. Duplicate carried ids are reduced to one holder; carried
  unpublished ids, legacy epoch-1 ids and ids whose record was retired by a
  reissued holder are re-incarnated. Carried published guests continue their
  revision history under a fresh claim, so peers update instead of
  quarantining them; claim changes compare nicks exactly. A refused id
  reservation is logged and exposed as `onyx_guest_presence_unpublished_no_id`
  and `onyx_guest_id_reserve_failures_total`.
- **Helix continuity:** a ping-timeout close whose output was diverted through
  the delivery spool no longer strands the connection (and the
  "remote visible identity" UPGRADE refusal) until TCP fails; the owner
  quiesce also drains transient diverted output into the carried SendQ. The
  refusal names its sub-condition and `onyx_helix_continuity_*` gauges expose
  it.

**Operator notes:** Helix-compatible from 0.11.0 and 0.10.4. Adopted legacy
guests get a new guest id on their first publish (nick-addressed traffic is
unaffected; DMs addressed to the old guest id resolve terminal).

## 0.11.0 — Armor hardening (2026-11-07)

This release works through the Armor security and feature audit
([`docs/audit/armor-2026-11-07.md`](docs/audit/armor-2026-11-07.md)) in
waves 1, 2a, 2b and 2c, and adds a rollback-safe Helix. Finding IDs (A1–A10)
match the audit. It is a source release: production still runs 0.10.4.

**Security fixes**
- **A1, QUIC handshake cap (High).** The QUIC/WebTransport handshake used to
  buffer every in-order CRYPTO byte before authentication, waiting on a
  declared message length of up to 16 MiB. Buffers and declared lengths are now
  capped at 64 KiB and fail with `HandshakeTooLarge`, for the server and for our
  QUIC client. A regression test streams an in-order 16 MiB ClientHello.
- **A2, post-quantum hybrid preferred.** The TCP TLS 1.3 and QUIC servers now
  prefer X25519MLKEM768, then X25519, then P-256, both for the key share they
  select and for the group an HRR requests. Chrome and Firefox now get the PQ
  exchange.
- **A3, RSA-CRT fault check.** `rsa_sign.privateOp` recomputes `s^e mod n`
  after every private operation and fails with `SignatureFault`, with the
  output wiped, on a mismatch. This closes the Bellcore fault attack on RSA
  certificate keys. The CRT intermediates are zeroed.
- **A4, verified news TLS.** The news fetch now verifies against
  `[geo].news_ca_bundle` (default `/etc/ssl/certs/ca-certificates.crt`, bound
  by `news_ca_bundle_max_bytes`, 4 MiB). A missing, oversize or anchor-free
  bundle disables the live fetch with an error. It never falls back to
  insecure. `news_insecure_tls` now defaults to `false` and logs a boot warning
  when set.
- **A5, ECDSA key wipe.** `ecdsa_p256` gains `wipeSecretKey`/`wipeKeyPair`, and
  `armor genpkey -algorithm ec` wipes every copy of the private scalar.
- **A6, HPKE RFC 9180 label (ECH wire change).** DHKEM now uses the RFC 9180
  `"eae_prk"` label, so standard ECH clients interoperate. The ECHConfig
  version stays `0xfe0d`. Payloads sealed by older Onyx builds no longer open,
  and the server falls back to ClientHelloOuter for them.
- **A7, duplicate QUIC transport parameters** are rejected with
  TRANSPORT_PARAMETER_ERROR (RFC 9000 §18.1).
- **A8, QUIC client connection-ID checks.** Our QUIC client authenticates
  `original_destination_connection_id`, `initial_source_connection_id` and
  `retry_source_connection_id` (RFC 9000 §7.3).
- **A9, TLS 1.2 conformance.** Every client `certificate_list` entry is framed
  and bounded, and empty entries are refused. `record_size_limit` above
  2^14+1 is clamped, not refused, because RFC 8449 §4 forbids a server from
  enforcing the upper bound.
- **A10, rename.** `skipServerCertVerifyForTest` is now
  `disableServerCertVerification`. Operator `insecure_skip_verify` reaches it
  in production `http_fetch`.
- **Constant-time P-256.** `zig build ct-check` found a real timing leak in
  ECDSA-P256 signing: LLVM lowered std's masked selects to branches. The new
  `src/crypto/p256_ct.zig` (Montgomery field, complete RCB formulas, masked
  fixed-window table scan) now handles every secret-dependent P-256 operation:
  ECDSA signing and key derivation, ECDH, and DTLS 1.2 ECDHE. Signatures stay
  byte-identical to std's. A secret key outside `[1, n-1]` is refused (std
  accepted `d = 0` and `d = n+1`).
- **Helix nonce guard.** `aead.CounterNonce.resumeFrom` refuses an exhausted
  snapshot or a counter below a monotonic floor.
- **SNI name lifetime.** SNI generations now own their server names. A failed
  second REHASH used to leave SNI selection and `/metrics` reading freed
  memory.

**TLS conformance (BoGo 24 → 207 passing, 3 skipped)**
- The pinned BoringSSL runner (`5ac7567c`) now drives TLS 1.3 server
  resumption and OCSP, HRR expectations, and the 1.2 server. The exact baseline
  in `tools/bogo/expected-baseline.txt` is 207 PASS and 3 SKIP, and the full
  `-test '*'` run has no failures. The `bogo` CI job runs it.
- Fixed TLS 1.3 server defects:
  - CertificateVerify follows the client's `signature_algorithms`.
  - `legacy_version` is ignored once `supported_versions` selects 1.3.
  - PSK structure, binder and mode errors abort instead of falling back.
  - Identities are tried in order.
  - No second compatibility CCS after an HRR.
  - `missing_extension` replaces an HRR when `key_share` or
    `supported_groups` is absent.
  - Stricter ClientHello, ALPN and SNI parsing.
  - Correct `unexpected_message`, `illegal_parameter` and
    `missing_extension` alerts.
- Fixed TLS 1.2 server defects:
  - ServerKeyExchange follows `signature_algorithms`, including ECDSA
    SHA-384/512.
  - An empty `session_id` on full handshakes.
  - The client Finished is reassembled across records.
  - Version negotiation follows RFC 5246 Appendix E.1.
  - Duplicate extensions are refused.
  - The compression and `ec_point_formats` rules.
- An out-of-order first flight is `unexpected_message`.
- ALPN mismatch stays lenient on the daemon listeners (`alpn_mismatch_fatal`
  defaults to false). The BoGo shim opts into the strict RFC 7301 §3.2
  refusal.

**Outbound TLS client**
- **RFC 5280 §6 path building.** Both clients now build a path from the leaf.
  Chains with a trailing cross-signed root, out-of-order bags or an extraneous
  expired certificate verify against a system bundle; they failed with
  `UnknownCa` before. Search is bounded: 16 presented certificates, 10 per
  path, 96 signature checks. Issuer and subject chaining uses RFC 5280 §7.1
  name comparison. OCSP, CRL and CT use the issuer on the validated path.
- **GREASE on by default** (RFC 8701) for `tls_client`. Outbound
  ACME, `http_fetch` and mail clients send GREASE. ECH GREASE is available but
  off for them.
- **close_notify.** The clients send close_notify, and an authenticated
  close_notify from the peer is `EndOfStream`, not an error. `http_fetch`
  refuses a truncated Content-Length, chunked or close-delimited body.

**Server close_notify**
- The daemon sends one best-effort close_notify before closing a drained TLS
  client (QUIT, KILL, ERROR or shutdown): engine-sealed in userspace, or a
  kernel control record under kTLS. It never sends one after a fatal alert or
  a delivery gap, or on mesh links. A peer close_notify is a clean EOF and is
  answered. Once TX is in the kernel, the engines refuse userspace sealing
  (`markTxOffloaded`), so a kernel-owned nonce is never reused.

**ECH and TLS 1.3 engine**
- ECH with HelloRetryRequest (draft-ietf-tls-esni §6.1.5, §7.1.1, §7.2.1):
  HRR confirmation, ClientHelloOuter2 sealed under the retained HPKE context,
  and fail-closed server checks. ECH GREASE for clients.
- ECH `retry_configs` are sent. The new `daemon/tls_ech_load.zig` builds them.
- Production TLS 1.3 record protection, server and client, runs through
  `tls_record` (now including AES-128-GCM). The tamper and overflow corpus
  therefore tests the code that ships.

**QUIC / WebTransport**
- Server HRR with a configurable group order.
- Session tickets and PSK resumption (`[webtransport] resumption`,
  `ticket_lifetime`).
- 0-RTT, **off by default** (`[webtransport] early_data`). A time-bounded
  replay guard rejects early data rather than evicting when full, and every
  listener start, cold or Helix, opens a quiet window.
- Static stateless resets (`stateless_reset_key`, or HKDF of the TLS signing
  key).
- Key update for `TLS_AES_256_GCM_SHA384`.
- Ticket keys are per node, so a foreign node's ticket never resumes.
- Linux WebTransport Helix carries the QUIC ticket keys (checkpoint v3 frame),
  so tickets survive an upgrade. With resumption off it still writes the v2
  frame.

**TLS 1.2**
- RFC 5705 exporter and the RFC 9266 `tls-exporter` binding on EMS sessions.
  SCRAM `-PLUS` now works over TLS 1.2. The binding crosses Helix.
- kTLS TX/RX for TLS 1.2 AEAD suites under `[tls] ktls`, on Linux and FreeBSD.
  Under kernel RX, an alert or renegotiation is demultiplexed.

**ACME**
- Separate persistent account key at `[acme].account_key_path` (default
  `acme-account.key.pem` beside `[tls].key_path`, mode 0600). It is refused if
  readable by group or other, and never replaced. An account key equal to the
  certificate key is refused.
- `[acme].challenge = "http-01" | "dns-01" | "tls-alpn-01"`. dns-01 runs the
  `[acme].dns_hook` program directly, without a shell, with a timeout and with
  cleanup on every exit. tls-alpn-01 (RFC 8737) is served on the TLS listener
  with the challenge certificate only.
- The provisioning step now runs before the challenge POST, which also fixes
  an http-01 race.

**Delegated credentials (RFC 9345)**
- `[tls].delegated_credentials` turns on automatic rotation from the default
  leaf. Every candidate is probe-validated, re-minted when the leaf changes and
  retired only after borrowing handshakes finish. The key stays in memory only;
  `key_out_dir` is refused.
- The engine accepts a credential per SNI certificate
  (`SniCert.delegated_credential`).
- `armor dc mint|inspect|validate`.

**Configuration and operations**
- New `[tls]` keys:
  - `groups`: validated at parse; the QUIC listener uses the subset it
    implements.
  - `alpn`: default `["irc"]`.
  - `cert_compression`, `enforce_cert_signature_algorithms` and
    `ticket_lifetime`.
- New keys in other sections: `[geo].news_ca_bundle` and
  `news_ca_bundle_max_bytes`; `[acme]` `account_key_path`, `challenge` and
  `dns_hook`; `[webtransport]` `resumption`, `early_data`, `ticket_lifetime`
  and `stateless_reset_key`.
- `tls.mooring_max_meshpass_len` and `tls.debug_log` now apply at boot.
  `tls.ratchet_max_skip` and `tls.treekem_max_members` never applied and are
  **refused at load** by name.
- REHASH reloads `[[tls.sni]]` and `[[tls.ech_keys]]` with the default
  certificate in one transaction. ACME renewal reloads only the default
  certificate and keeps the serving SNI/ECH generations.
- TLS metrics on `/metrics`:
  - handshake failures by reason;
  - handshakes by version, suite and group;
  - resumption and 0-RTT;
  - kTLS offloads and active gauges, including `onyx_tls_ktls12_active`;
  - OCSP staple state;
  - certificate and delegated-credential expiry;
  - QUIC resumptions, 0-RTT and stateless resets.
- `src/daemon/server_config.zig`'s `Config` is now an alias of
  `server.Config`. The unbuilt `config_format/model.zig` and `projection.zig`
  are guarded by a test against becoming a second parser.

**News catalogue**
- Every feed was re-probed the way the daemon fetches it. Broken, frozen,
  redirecting and non-TLS-1.3 feeds were replaced, among them ABC, WSJ, The
  Hill and about 30 country feeds.
- CNN is removed (no live HTTPS feed). ESPN is replaced by BBC Sport.
- Every feed must serve UTF-8.
- `tools/news_update.sh` carries the same tables and gains `--check`.

**Helix**
- `tls_session` capsule v4 carries the TLS 1.2 RFC 9266 binding and kTLS
  state. A minimal-version writer stamps every row at the lowest exact schema.
  TLS 1.3 rows and plain TLS 1.2 rows stay v3, and v3 predecessors are adopted.
- **Rollback-safe upgrade.** A current image answers the probe with extra
  `ONYX_HELIX_STATE_CAP=tls-session-v4` and `=quic-wide-key-update-v1` lines
  beside the unchanged base token. When the target lacks them, as 0.10.4 does,
  the predecessor works before exec:
  - It writes v3 rows.
  - It drops TLS 1.2 channel bindings and QUIC ticket keys.
  - It refuses UPGRADE, with connections intact, for a kTLS-offloaded TLS 1.2
    session or a live WebTransport `TLS_AES_256_GCM_SHA384` connection.
- UPGRADE is also refused before exec when the target config sets
  `[tls] enable_tls12 = false` while TLS 1.2 sessions are attached.

**Assurance**
- The upstream Wycheproof corpus (3026 vectors) runs through Armor's own APIs
  for AES-GCM, ChaCha20-Poly1305, X25519, ECDH-P256, ECDSA-P256, RSA PKCS#1
  and PSS, HKDF and Ed25519. No vector disagrees with upstream.
- RFC 9180 HPKE vectors, and KATs for X-Wing, X25519MLKEM768 and ECH.
- Deterministic whole-engine fuzzing of the TLS 1.3 server and client, QUIC
  Initial handling and DTLS. Coverage-guided `zig build fuzz --fuzz` works
  again (LLVM backend).
- An OpenSSL interop lane in both directions and a headless-Chromium smoke,
  with opt-in release gates (`ONYX_RELEASE_CT_CHECK`, `_INTEROP`, `_BOGO`).
  `ct-check` builds for the shipped target.
- `armor` CLI: live `s_client -connect` and `s_server`, `enc` (ARMORENC v1,
  Argon2id), `ech-gen`, and `ocsp -fetch`.

**Operator notes**
- **Upgrade from 0.10.4 is Helix-compatible.** The base probe token is
  unchanged, v3 `tls_session` rows are adopted, and new config fields at their
  defaults leave the companion config digest unchanged.
- **Rollback to 0.10.4:** follow
  [`docs/ops/onyx-server-paths.md`](docs/ops/onyx-server-paths.md#helix-rollback-to-0104).
  Under `ktls = "txrx"`, TLS 1.2 sessions are now kTLS-offloaded, which blocks a
  hot rollback until they close:
  1. Set `ktls = "off"` and UPGRADE to the current image.
  2. Wait for `onyx_tls_ktls12_active` to reach 0.
  3. UPGRADE to 0.10.4.

  Keep `enable_tls12 = true` through every Helix step while TLS 1.2 clients are
  connected.
- Remove `tls.ratchet_max_skip` and `tls.treekem_max_members` from configs
  before upgrading. A successor refuses to load a config that has them.
- Both live configs set `news_insecure_tls = true`. Flip it to `false` once
  `[geo].news_ca_bundle` resolves on each host.
- ACME: the first renewal creates and stores an account key and registers a new
  account. Older releases never stored their throwaway account keys, so no
  keyChange is possible.
- ECH: standard RFC 9180 clients now work. Payloads from pre-0.11.0 Onyx
  builds fall back to ClientHelloOuter.

**Known gaps**
- Server close_notify is sent on Linux only. TLS 1.3 half-close after a peer
  close_notify is not implemented: the server answers and closes.
- tls-alpn-01 has no end-to-end test and no Let's Encrypt staging run.
- The QUIC 0-RTT replay guard is per process. Cross-node replay is impossible
  because ticket keys are per node. QUIC ticket-key carry is Linux WebTransport
  Helix only.
- RFC 4518 name comparison is the reduced ASCII form.
- The Windows chain-policy change is only compile-verified. FreeBSD kTLS for
  TLS 1.2 is only compile- and unit-verified.
- Native Windows and OpenBSD Helix paths assume a target of the same version.
  They are not rollback-guarded.
- Test-only P-256 key generation still uses std. `ecdsa_p256.KeyPair` is
  std's type, so the leaky std path stays callable.
- `tools/news_update.sh --check` is not wired into a gate. ESPN was dropped
  because AWS WAF challenges the daemon's ClientHello fingerprint.
- The TLS 1.2 server's client-auth CertificateVerify accepts only SHA-256
  schemes (`ecdsa_secp256r1_sha256`, `rsa_pkcs1_sha256`).
- The rollback refusal for the WebTransport AES-256 key update has no
  seal-level test.
- Daemon delegated-credential rotation covers the default leaf only. Per-SNI
  credentials exist in the engine but have no config key.
- Live dual-node acceptance and the `news_insecure_tls = false` flip are
  pending. Nothing is deployed yet; production still runs 0.10.4.

---

## 0.10.4 — Presence store carried on every Helix platform (source, 2026-11-07)

- **OpenBSD** native Helix now carries the durable mesh presence store. The
  predecessor sends a duplicate of the store's WAL lease as the existing typed
  `presence_lease` descriptor row, alongside the HXMP checkpoint. The candidate
  stages `HotAuthorityStage` from that descriptor. It activates after COMMIT,
  once it has seen the predecessor exit. The lease stays locked throughout,
  with no epoch advance.
- **Windows** cannot hold a file lock across processes, so its successor hands
  the lease over instead:
  - After COMMIT and predecessor exit it calls the new
    `Authority.openHandover`. That reacquires the existing lease, retrying for
    up to about 3 s while Windows releases the exited process's lock.
  - It accepts only the exact checkpointed state: store id, head digest,
    generations and lease identity. It restores that state without an epoch
    advance and logs `mesh presence authority handed over`.
  - A refused handover falls back to an ordinary cold open, which advances the
    epoch once. If that also fails, the successor refuses to serve.
- **Other platforms:** reload still refuses before exec when a presence store
  is configured.
- **Refusal logging:** a refused Helix seal now names each client that blocked
  it, with fd, nick, transport and reason, for example `client not sealable
  fd=7 nick="half" transport=tcp reason=not registered yet`.

**Verification:**
- **Linux:** the two-exec WebTransport smoke passed with a presence store.
- **Leaf tests:** `openHandover` was tested on Linux. It refuses while the
  predecessor holds the lease and keeps the exact epoch after the predecessor
  exits. A stale cut, the wrong key, context or lease identity are each refused
  without writing the WAL, and the cold fallback still opens afterwards. The
  relation validator covers native lease custody.
- **OpenBSD and Windows:** both compile, but have not yet been tested on live
  OpenBSD or Windows hosts.

## 0.10.3 — Helix carries the mesh presence store (2026-11-06)

Mesh nodes can now take Helix live upgrades. The durable mesh presence store
(`mesh.presence_store_path`, required on every active mesh node) was the last
blocker on Linux.

- **The predecessor** takes an exact hot checkpoint of the presence authority
  at the parked seal cut. It carries the checkpoint, with one duplicate of the
  store's exclusive WAL lease, in the authoritative state-fd manifest. The
  checkpoint rides as a new inner family (`HXMP`) of the existing mesh
  checkpoint capsule, so the handoff manifest format is unchanged.
- **The successor** never cold-opens the store. A cold open would advance the
  issuer epoch. Instead it validates the inherited lease, WAL, head digest and
  generations against the checkpoint, and activates the authority at the
  adoption commit edge.
- **Failure behaviour:** a missing, duplicate, malformed or aliased checkpoint
  aborts adoption. So does a lease that does not match the checkpoint. A
  successor that would serve without its presence authority refuses to start.
- **New log lines:** boot logs `mesh presence authority opened cold (issuer
  epoch N)`. Each live upgrade logs `mesh presence authority adopted hot
  (issuer epoch N, …; no cold epoch advance)`.

OpenBSD and Windows native upgrades still refuse before exec when a presence
store is configured. Nodes on 0.10.2 refuse Helix with a presence store, so
moving to 0.10.3 needs one cold restart; later upgrades can use `reload`.

Verified with `tools/upgrade_smoke.py` and
`tools/linux_helix_webtransport_smoke.py` with `ONYX_SMOKE_PRESENCE=1`:

- a real browser WebTransport stream through two consecutive execs;
- TCP, TLS and mid-frame WSS clients;
- an issuer epoch that stays constant.

Upgrades from 0.10.1 to 0.10.3 without a presence store still pass.

## 0.10.2 — Linux Helix restored (2026-11-06)

Helix live upgrades had not worked on Linux since 0.9.0. Two bugs combined:

- **The successor could not read its handoff.** The daemon marks itself
  non-dumpable at startup to keep keys out of core dumps. After that, Linux
  refuses the process access to its own `/proc/self/environ`, which is where
  the Helix successor looked for its handoff. Every successor therefore
  cold-booted and dropped all clients. With WebTransport configured, it then
  failed to bind the UDP port the predecessor still held, and exited. The
  successor now reads the handoff from the environment passed to `main`.
- **Guests who logged in became un-adoptable.** When a guest bound an account,
  its guest id was cleared but its guest revision fields were not. The next
  Helix refused that client, which aborted the whole adoption. The fields are
  now cleared at account bind, and a successor ignores such stale metadata
  from older predecessors.

- **Configured media blocked every upgrade.** With `[media]` enabled, the
  server always installs a routing binding, and the WebRTC and native media
  continuity checks then treated the bound UDP socket itself as live call
  state. Helix was refused even with no call in progress. A bound socket,
  routing binding and cross-leg sink now count as configuration: the sockets
  are close-on-exec and the successor rebinds them. Queued routed egress, ICE,
  DTLS, SSRC and endpoint state still block, as before. Because the old process
  runs this check, moving off 0.10.1 still needs one cold restart.

**Still blocked in production:** a node with a durable mesh presence store
(`mesh.presence_store_path`, required on every active mesh node) cannot be
carried by Helix yet. A successor refused to boot with it, but the predecessor
did not check first, so `reload` dropped every client and the supervisor
restarted the daemon. Reload now refuses before exec with "durable mesh
presence store (no Helix carry yet)" and the predecessor keeps serving. Use
cold restarts on mesh nodes until the presence store gains a Helix carry.

WebTransport was not the cause; it only made the failure fatal. Smoke tests
(`tools/upgrade_smoke.py`, `tools/linux_helix_webtransport_smoke.py`) now keep
TCP, TLS, mid-frame WSS and a real browser WebTransport stream through two
consecutive Helix execs, including an upgrade from a 0.10.1 predecessor. A
refused client snapshot is now logged with its fd and transport.

---

## 0.10.1 — content filter rename (2026-11-06)

- **Koshi is now the content filter.** The `[filter]` keys are
  `max_patterns` and `max_pattern_len`. The retired `koshi_max_patterns` and
  `koshi_pattern_max_len` are refused at load, with an error naming the
  replacement, instead of being silently ignored. Durable filter patterns keep
  their on-disk record prefix, so patterns saved by earlier releases restore.
- **Live config cleanup.** Both production configs were also using two other
  retired names, `[mesh.sazanami]` and `[bouncer] tegami_*`. The daemon was
  silently ignoring them. They are now `[mesh.ripple]` and `memo_*`, with
  unchanged values that equal the defaults, so behaviour is the same.
- **Features enabled on both nodes:** `[trace] file` (fault dump of the flight
  recorder), `[limits] nick_delay = "60s"` (anti nick-camping), and
  consent-gated `[media]` recording with a private `recording_dir`.

---

## 0.10.0 — roadmap-wave fleet release (2026-11-06)

Both nodes run **`0.10.0+ef2230805c16`**, from clean commit `ef223080`. The
static x86_64-linux-musl artifact was rebuilt independently and is
byte-identical, SHA-256
`b9cee11f55b563ebb226fa0a470584d2772f5a3cfe7b922abd94e17d0cda082f`.
The full Debug gate discovered **12,086** tests: **11,773 passed**, 313 skipped,
none failed, leaked or logged errors. ReleaseSafe `test-session`, `test-helix`
and `test-mesh` passed 3,181 tests, and all 13 leaf lanes passed. Both nodes
were cold-restarted one at a time and re-established the secured mesh
(`links_active=1`, `peers_up=1`, `partitioned=0`). A CA-verified cross-node chat
smoke delivered in both directions. See the
[release record](docs/audit/release-0.10.0-2026-11-06.md).

### Mesh

- **Digest anti-entropy (M03).** Before the periodic state re-burst, peers swap
  per-family digests (`DIGEST_OFFER`/`DIGEST_NEED`/`DIGEST_COMMIT`) and resend
  only the families, and buckets, that differ. It is negotiated per link with
  the `onyx-xcap-digest-reconcile-1` probe; older peers keep the full burst.
- **Adaptive anti-entropy schedule (M02).** Quiet peers back off, busy links
  stretch the interval, and idle mesh cost has a fixed upper bound.
- **Measured route cost (M04).** Next hops are ranked by measured link cost
  with time-based hysteresis (`onyx_route_*` metrics). Cost is not yet gossiped
  past direct neighbours.
- **Bounded backpressure.** MESSAGE_V2 resends to a slow neighbour are paced,
  and relay capacity is split by signed origin so one origin cannot starve
  transit (`onyx_relay_v2_*`).
- **Config compatibility check.** Secured peers exchange a bounded record of
  cloak and ban-relevant config and report mismatches. Secrets travel only as
  HMAC proofs bound to the link.
- **S2S admission hardening (M12).** Handshake tickets are keyed per source
  address, so one source cannot exhaust another's slot. The per-IP throttle
  runs before admission, and S2S handshakes time out after 30 seconds.
- **Exact-once fixes.** The MESSAGE_V2 ACK is ordered after ingress commit,
  which fixes a rare three-node MARKREAD flake. Helix shard placement for
  adopted clients is now round-robin.

### Sessions

- **Credential churn budget (T09).** A reconnect that presents a still-valid
  credential reuses it. Rotations are counted and bounded
  (`onyx_session_credential_*`).
- **Single-attachment revoke.** `SESSION REVOKE group=<id> attachment=<id>`
  removes one physical attachment, on any node, without touching the session's
  other attachments. The revoke fence survives a Helix upgrade (T07).
- **Replica revocation.** A full tombstone table can no longer block a REVOKE.
  Converting a live entry always frees its own slot.
- **OFFER retry reuse.** An interrupted publication on a cohort node can reuse
  the accepted OFFER instead of minting a new revision
  (`onyx_session_offer_retry_*`).

### Operators and moderation

- **`AUDIT CHANGES` / `AUDIT UNDO <change-id>`.** Reverses a recorded ward, shun
  or channel-list (`+b/+e/+I/+Z`) change as a new audited change; history is
  never rewritten. AKILL/GLINE cannot be undone, and the undo ledger is
  node-local.
- **`WARD PREVIEW`.** Shows which live or synthetic subjects a proposed ward
  would hit, without storing or enforcing anything.
- **`ACCESS <#channel> EXPLAIN`.** Explains why JOIN or SPEAK is allowed or
  denied, without revealing details the caller may not see.
- **Existence privacy.** A concealed channel answers every channel command the
  same way a missing channel does.
- **`REHASH DRY`, `UPGRADE PLAN`, `DEBUG BUNDLE`.** Preview which config fields
  are reloadable, which attachments a Helix upgrade would carry, resume or
  drop, and produce one redacted JSON diagnostic bundle.
- **Searchable HELP.** `HELP ?query` searches the live command and capability
  registry. An unavailable command says which support is missing.
- **Credential redaction.** Session tokens and resume credentials are scrubbed
  from logs, the flight recorder, crash artifacts and `DEBUG` output.

### Configuration

- **`[resources]`.** An explicit memory budget for client admission, a shard
  cap and capacity estimates tied to a named benchmark. `--check-config`
  reports what each value actually enforces.
- **`[quota]`.** A per-shard workload governor that reserves capacity for
  session and mesh recovery during reconnect storms.
- **Output-class budgets.** Control, chat, replay and media traffic get nested
  SendQ ceilings, so slow media or replay cannot starve control lines
  (`onyx_output_class_*`).

### Upgrade notes

- The metric `onyx_session_credential_table_evictions_total` was renamed to
  `onyx_session_credential_table_overflow_total`.
- The S2S handshake timeout (30 s) has no TOML key yet.
- Digest sync accepts a hidden-loss window of up to 10 minutes before the
  periodic full repair catches a divergence.
- Helix remains blocked on the production nodes by WebTransport, so this rollout
  used cold restarts. Token resume was not exercised by a dedicated fixture for
  this rollout; a live client reconnected after each restart.

---

## 0.9.0 — accepted fleet release (2026-11-03)

### Latest fleet refresh

Both nodes now run **`0.9.0+5bdd9dc55d99`**, from clean commit
`5bdd9dc55d99527a9195883b392f8a7e93d90a2e`. Its independently rebuilt static
artifact is byte-identical, SHA-256
`2dcc899051a71637116bbe270bf528fdff153b26ef4f68e136458eb56490c6c0`.
The corrected complete Debug gate passed **11,236 tests**, skipped **313**, and
finished in **911.902 seconds**, with all 11,549 names retained and no failures,
leaks or logged errors. Fresh targeted ReleaseSafe checks passed; the reviewed
unchanged production code reuses its original full ReleaseSafe evidence. This
is combined evidence, not a new full ReleaseSafe run of the refresh commit.

Both service-manager cold restarts recovered durable tokens issued beforehand.
Four CA-verified TLS clients passed 13 exact-one channel/DM events, local exact
attachment resume, and peer redirect followed by origin resume. Both nodes
report `links_active=1`, `peers_up=1`, `partitioned=0`; TLS, kTLS, WSS,
WebTransport and public JSON feeds were checked. Generated test accounts were
removed. The same cold-restart and custody limits described below still apply.
Current image paths and hashes live in the [fleet record](docs/ops/onyx-server-paths.md).

### Original production fix release

Both production nodes accepted `0.9.0+c730d9f37b01`, from clean source
`c730d9f37b017a3e4c0a400c19cfa482a5198562`. The static Linux musl artifact
reproduced byte-for-byte with SHA-256
`5735c08b3f537ee27b4d0c22ac7a80e96a6efc5b5122ba666f3d8e6ca3be5e61`.
This is a source/fleet release record, not a new GitHub release tag or asset.
Current operational facts are maintained in [production paths](docs/ops/onyx-server-paths.md).

- **Reusable-session regression fixed.** Threaded mesh webhook delivery now uses
  retained signed MESSAGE_V2 admission and preserves message identity, time and
  origin across delivery. Reserved synthetic sender identity and policy checks
  prevent it from competing with real client nicknames.
- **Transactional retry policy.** Slowmode timestamps commit with accepted
  delivery; failed allocation/admission does not consume a retry window.
- **Shutdown across Helix.** Linux stop requests survive the same-PID exec
  boundary, while offline CLI and interactive setup retain their signal scope.
  Incompatible handoff state is refused before replacing the predecessor.
- **Recording and retained state.** Bounded recording work, strict carry guards,
  receiver buffers and relevant failure paths were checked in the composed
  release. Active recording/media transport state can still prevent Helix.
- **Service kits.** OpenRC supervises the foreground daemon under its configured
  identity; both kits validate the candidate before start/reload and bound stop
  and restart behavior. The corrected systemd sandbox permits the protected
  certificate loader. Host overrides preserve the public feed permissions.
- **Acceptance.** Full Debug and ReleaseSafe production-source gates each
  executed 11,547 cases: 11,234 passed, 313 skipped, no failures/leaks/log errors.
  Four CA-verified TLS clients passed 13 exact-one channel/DM delivery and
  reconnect checks. Durable account tokens issued before the cold restarts
  recovered on both nodes; generated test accounts were removed.

The configured production WebTransport listeners require cold upgrades, one
node at a time. This acceptance does not establish production Helix continuity,
arbitrary-node exact attachment restoration, preservation of old composite
attachment tokens across cold restart, or global empty custody before shutdown.

### Full release testing and documentation follow-up

Test-only commit `2dffe556` adds stable test metadata, validated duration-balanced
shards with exhaustive exact-name inventories, bounded RSA stress concurrency,
and safe discovery of optional GnuTLS tooling. Full native POSIX release
aggregates share the complete module/executable/CLI suite; cached filters avoid
recompiling a root for each selection. Unsupported and cross graphs retain their
reference paths.

The complete Debug `all-checks` comparison improved from **1,327.794 to
944.273 seconds** (22.1 to 15.7 minutes, **28.9% less elapsed time**) on the
shared build host. The new run passed **11,236**, skipped **313**, and preserved
all old names plus two TLS controls. This measures combined changes, not an
isolated scheduler effect; cold ReleaseSafe compilation remains a cost.

A later full-run failure exposed a TLS test observer race: removing the server
connection row did not mean the peer had drained the accepted ciphertext.
The clean-close fixture now deliberately delays peer reads until retirement,
then drains authenticated records through EOF. It retains the exact prefix,
single KeyUpdate reply and suffix ordering checks, and requires bytes read
after retirement. This changes the test helper, not production TLS behavior.

The documentation overhaul replaces conflicting live-version claims with the
canonical deployment record, adds a source-backed feature index and development
workflow, repairs current procedures, and retires obsolete overlapping plans.
Historical evidence and old release results retain their original scope.
See the [verification report](docs/audit/release-and-test-speed-2026-11-03.md),
[testing guide](docs/guide/testing.md), and [documentation hub](docs/README.md).

---

## 0.8.0 (2026-10-17)

Source version in `build.zig.zon`. This is not a fleet deploy, not a GitHub
Release, and not a `v0.8.0` tag. At this historical source milestone, the verified production pair remained
`0.7.0+ae78d490` with SHA-256
`0f110e833bc96bd6540ad7df0a620af869526cf8b4dbc3fd4650aa8ada8ddf1c`.
At that milestone the full `zig build test` suite had not been re-run green;
the accepted 0.9.0 release above supersedes that status.
The last full Debug run had three failures and the last full ReleaseSafe run
had two. Later focused filters passed: far ordinary-nick WHOIS and direct
message, the Helix MARKREAD port case, and the delivery fan-out slice
(89 passed, 0 failed). That is not a full-suite result. Do not read this
note as acceptance.

- **One ordinary-guest presence.** Account-less clients publish mesh-presence
  v2 only (`onyx-mesh-presence-v2`). The origin signature is unchanged across
  hops. Mesh-presence v1 stays in the tree and is not encoded, admitted, or
  forwarded on the live path. There is no second version and no legacy
  nick-relay fallback once a verified guest subject exists.
- **Guest-direct PRIVMSG.** `GUEST_DIRECT` (`0x2D`) carries one ordinary-guest
  direct message to the recipient's next hop. NOTICE does not use it. Unknown
  nicks stay on the existing 401 path. No new handshake capability bit: an
  older peer skips the tag.
- **S2S listener ownership.** Tests that need a stable loopback S2S port hold
  the listening socket and hand the daemon a dup. The successor adopts that
  fd when it still listens. `s2s_port = 0` still means no listener. This is
  not `SO_REUSEPORT` papering over `AddressInUse`.
- **Ringlane.** The production ring is `src/daemon/ringlane.zig`. It probes
  multishot accept and multishot wake-poll, sizes the completion queue to at
  least 256 entries, and requests cooperative task-work. It never requests
  `IORING_SETUP_DEFER_TASKRUN` or `IORING_SETUP_SINGLE_ISSUER`. On Linux the
  daemon installs one provided-buffer group per reactor and arms multishot
  recv against it. Each completion is copied into the connection buffer
  before parse or a Helix snapshot, and the pool slice is replenished.
  Sends are zero-copy except kTLS TX, and the send buffer stays owned until
  the notification completion. Copy recv and copy send remain for kTLS and
  for a kernel that rejects the buffer group. Fixed files are implemented
  and stay off the connection path. `[io].defer_taskrun` is parsed and
  ignored by the ring. `[io].sqpoll` stays opt-in.
  `src/substrate/io/ring.zig` is still not the production backend.
  `buf_ring.registerAll` stays pure bookkeeping.
- **Helix capsules unchanged.** Guest identity is runtime-only. The world
  checkpoint stays version 2. No capsule version moves with this manifest bump.
- **`/INFO`.** The body names Ringlane, multishot recv, and zero-copy send.

## 0.7.0 (2026-09-04)

Source version promoted from the `0.7.0-rc.1` stabilization line. Tracks
`build.zig.zon`. Deployed 2026-09-04 via Helix to `onyx-server.service` on
`eshmaki.me` and `ircx.us` (`docs/ops/release-v0.7.0.md`). Not a GitHub
Release asset or `v0.7.0` tag. The rc.1 notes below are the same contract.
The post-release oper-display and oper-prefix follow-ups are recorded in
[`docs/ops/release-v0.7.0-remote-oper-display.md`](https://github.com/devinkbrown/onyx-server/blob/3fa6e95021601c92d2a2b68869d8fa9f4047d391/docs/ops/release-v0.7.0-remote-oper-display.md)
and [`docs/ops/release-v0.7.0-oper-prefix-ae.md`](https://github.com/devinkbrown/onyx-server/blob/3fa6e95021601c92d2a2b68869d8fa9f4047d391/docs/ops/release-v0.7.0-oper-prefix-ae.md).
The fleet recorded at the September follow-up was `0.7.0+ae78d490` with SHA-256
`0f110e833bc96bd6540ad7df0a620af869526cf8b4dbc3fd4650aa8ada8ddf1c` on both
nodes; the source tree may advance independently of that deployed image.

- **Helix capability bridge.** Advertises current + frozen 0.5.8
  `predecessor_v4` (`sessions-v4`) + `predecessor_v3`. Staged rehearsal of
  real musl `0.5.8+ea249b2` → `0.7.0-rc.1+1e4215a0` passed `UPGRADE` and
  `SIGUSR2` with zero dropped sessions
  (`docs/audit/upgrade-0.5.8-to-0.7.0-rc.1.md`). That record is a throwaway
  loopback rehearsal, not a production service-unit deployment.
- **Armor TLS roadmap complete** against live source (phases 0–5). Fail-closed
  OCSP/CRL/name-constraints/kTLS TX+RX; CT options wired through `http_fetch`.
  DTLS stays cut (media-plane only).
- **`zig build test-dst`** — seed-replayable ≥2-reactor timer-guard model
  (31 sites). This is not live `onTimerTick` on `LinuxServer`.
- **Ownership-safe io_uring flags** `io.defer_taskrun` / `io.sqpoll` parse and
  project onto `server.Config.features`; `RingCore.init` fail-closes on kernel
  reject. `cqe_batch` default stays 256 until an idle P0-1 before/after.
- **P0-1 benches.** Offline `zig build bench` plus live-daemon
  `zig build bench-live` (TLS / shards / `ring_entries`×`cqe_batch`,
  JOIN+PRIVMSG RTT, RSS) — `docs/audit/bench-baseline-0.7.0-rc.1.md`,
  `docs/audit/bench-live-0.7.0-rc.1.md`.
- **Exploit corpus classified** (`docs/research/exploit-suite-blueprint.md` §7).
- Substrate `io/ring.zig` marked an unfinished prototype, not the daemon
  backend.

## 0.5.8 (2026-08-29)

Rolling production line after the 0.5.7 E2EEGROUP cutover — mesh session
durability, encrypted-room history, nicklist correctness, and stale-link recovery
on the live dual-node fleet. No public GitHub Release asset yet; version tracks
`build.zig.zon` and deploy evidence under `docs/ops/release-v0.5.8-*.md`.

- **Guest E2EE capability negotiation.** Unauthenticated guests may negotiate
  `onyx/e2ee` without a reusable session; authenticated clients without an
  attached session still fail closed on that path
  (`docs/ops/release-v0.5.8-guest-e2ee-hotfix.md`).
- **Encrypted room history at wire scale.** Required room ciphertext is enforced
  before formatting; oversized payloads are gated; large replays stream safely;
  CHATHISTORY batches are standards-compliant
  (`docs/ops/release-v0.5.8-encrypted-history-capacity.md`,
  `docs/ops/release-v0.5.8-history-batch-membership.md`).
- **Session and roster durability across mesh resume.** Detached resume is
  atomic; exact session rows revoke cleanly; cross-reactor session drops are
  transacted; roster teardown and exact resume durability fail closed; resumed
  session identities converge; EXTERNAL picks a canonical session across
  N-node mesh
  (`docs/ops/release-v0.5.8-atomic-detached-resume.md`,
  `docs/ops/release-v0.5.8-exact-session-row-revoke.md`,
  `docs/ops/release-v0.5.8-cross-reactor-session-drop.md`,
  `docs/ops/release-v0.5.8-roster-session-finalization.md`,
  `docs/ops/release-v0.5.8-exact-resume-durability.md`,
  `docs/ops/release-v0.5.8-session-roster-convergence.md`,
  `docs/ops/release-v0.5.8-external-canonical-session.md`).
- **Nicklist and STATS correctness.** JOIN nicklist desync closed; `STATS m`
  emits four discrete 212 params; remote `QUIT` preserves userlist semantics
  (`docs/ops/release-v0.5.8-nicklist-stats-m.md`,
  `docs/ops/release-v0.5.8-mesh-quit-events.md`).
- **Stale mesh liveness recovery.** Application-level S2S receipt deadline,
  duplicate-candidate scan, and safe teardown paths recover from asymmetric
  half-open peer state without a full fleet cold restart
  (`docs/ops/release-v0.5.8-stale-mesh-liveness.md`).
- **Nicklist repair and sparse relay safety.** Completed peer snapshots repair
  nicklists; trusted relays survive sparse topology; relay sender homes converge
  in fixtures.
- **OCG2 observe runtime.** Fail-closed OCG2 observation runtime added
  (`docs/ops/release-v0.5.8-ocg2-observe-runtime.md`).
- **IRCX and operator surfaces.** EVENT/PROP/ACCESS/SACCESS/SPROP upgrades;
  stats provider registry and module metadata; module bus with lifecycle driver.

## 0.5.7 (2026-07-28)

Durable E2EE group opaque control (E2EEGROUP v2 authority) on the production
mesh — first activation via coordinated cold cutover, not Helix USR2 on that
wave.

- **E2EEGROUP v2 mesh authority.** Hop custody, ingress receipts, and pending
  exact capacity are enforced fail-closed; Helix carries the
  `e2ee-group-authority-v2` capability token; mixed-fleet peers without the
  extension do not negotiate the current path.
- **Operator barrier and authoring release.** `group_authoring_enabled=false`
  validated as the v2 successor startup barrier; authoring enabled later via
  rolling restart once both nodes were on the new banner.
- **Dual-node production cutover.** Both `0.5.6` predecessors stopped together
  before install; banner `0.5.7+b457c33` on `eshmaki.me` and `ircx.us`.

Live activation evidence:
[`docs/ops/release-v0.5.7-e2ee-group-control.md`](https://github.com/devinkbrown/onyx-server/blob/3fa6e95021601c92d2a2b68869d8fa9f4047d391/docs/ops/release-v0.5.7-e2ee-group-control.md),
[`docs/ops/e2ee-group-authority-v2-activation.md`](docs/ops/e2ee-group-authority-v2-activation.md).

## 0.5.6 (2026-07-19)

Certificate-authenticated IRC clients can now resume one logical session across
the secured mesh without knowing or replaying a session token.

- **SASL EXTERNAL can attach a legacy client to its existing session.** After
  possession of the configured client certificate is verified, an exact
  account-and-requested-nick match resumes the one unambiguous session. Multiple
  candidate tokens, account/nick disagreement, non-EXTERNAL SASL, and missing
  mesh authority all fail closed. WeeChat therefore keeps the nick `kain` and
  restores its channels when connecting through either live node.
- **Every physical attachment remains independently live.** Attachments on both
  nodes share the logical channel/member state while keeping separate sockets.
  Channel messages and direct messages authored on either node are accepted
  once and delivered once to every attachment with byte-identical `time` and
  `msgid` tags.
- **Operator-prefix routing follows authenticated account to display nick.**
  Account-wide grant transitions update every local reactor and only
  residence-verified remote projections. Identical grant refreshes are silent,
  privilege narrowing emits one `-Y`, re-adding override emits one `+Y`, and a
  tombstone de-elevates every attachment. Account literals are never substituted
  for an unresolved display nick.
- **Release tooling and frozen vectors were repaired.** Agent/reviewer filenames
  now match their declared Onyx Server roles, toolkit validation is clean, and
  canonical rename-era fixtures remain explicit where the wire format is frozen.

Live release evidence and rollback identifiers are recorded in
[`docs/ops/deploy-v0.5.6-cert-session-resume.md`](https://github.com/devinkbrown/onyx-server/blob/3fa6e95021601c92d2a2b68869d8fa9f4047d391/docs/ops/deploy-v0.5.6-cert-session-resume.md).

## 0.5.5 (2026-07-18)

Two more Helix-upgrade re-announce artifacts fixed after a full audit of every
RESYNC re-burst surface.

- **The oper `*` (`+Y`) prefix no longer re-announces on a hot-upgrade.** The
  server-wide `oper_grants` registry was not carried across USR2, so the
  post-upgrade opers re-mint saw an empty registry (`had_oper_override = false`)
  → a false transition → `MODE #chan +Y <nick>` on every upgrade (and every ~30 s
  cadence re-mint). The registry — grants, zero-privilege revocation tombstones,
  and the mint-incarnation high-water mark — now rides a new `OGNT`
  `mesh_checkpoint` inner piece, so the re-mint sees the oper already granted and
  emits nothing; a genuine grant still emits `+Y` once and a revoke `-Y` once, and
  a stale re-mint loses to the carried tombstone.
  (`src/daemon/helix/oper_grant_snapshot.zig`, `src/daemon/server.zig`)
- **A spurious `TOPIC` re-announce is deduped.** `sendTopicBurstTo` stamps a fresh
  HLC per burst, so route-table LWW always returned `.changed` and the receiver
  re-applied and re-emitted an *unchanged* topic (`:setter TOPIC #chan :<same>`) on
  every upgrade — and every cadence tick for any topic'd shared channel. The emit
  is now deduped against the carried World topic (text + setter + set-time
  equality); a genuine change (including a re-SET of identical text with a new
  set-time) still applies and emits, and the `+t` defense is untouched.
  (`src/daemon/server.zig`)
- **Every other re-burst surface audited and confirmed already safe** —
  membership/NICK/member-modes, channel mode flags and state, `+b`/`+e`/`+I`/`+q`
  lists, channel and entity PROPs, oper events, wards, clones, and session replicas
  already ride the World/roster/mandatory capsules and dedup. `OGNT` is
  at-most-once (not required-exactly-once), so the first upgrade *from* a
  pre-checkpoint 0.5.4 predecessor still adopts with an empty registry (= pre-fix
  behavior); a downgrade to an old binary hits the unknown discriminator at
  `min_supported = 2` and refuses the whole handoff rather than mis-decoding.

## 0.5.4 (2026-07-17)

Helix hot-upgrade no longer spuriously re-announces a remote member's JOIN.

- **A USR2 hot-upgrade stops emitting a spurious remote-member `JOIN`.** The peer
  link's converged remote-member roster was dropped and refilled by the
  post-upgrade RESYNC; with an empty successor route table the re-burst made every
  re-learned remote member return `.joined` from `applyMembership`, so local
  clients whose view was preserved saw a fresh `:nick JOIN #chan` on every upgrade
  ("trev has joined #root" every deploy) — cosmetic but wrong. The converged roster
  is now carried in the `.s2s_link` capsule (schema v4) and primed into the route
  table *before* the RESYNC, so the re-burst dedups (`applyMembership →
  .unchanged`) for members whose view was preserved; NAMES for remote members is
  also correct immediately after adoption instead of empty until the re-burst
  lands. A genuine re-burst (newer HLC) still wins LWW and a `PART` still removes
  the row. Backward compatible: a pre-v4 capsule decodes to an empty roster
  (RESYNC-only, the old behavior), while a downgrade to a v3-max binary is refused
  fatally rather than mis-decoded. (`src/daemon/helix/s2s_snapshot.zig`,
  `src/daemon/server.zig`)

## 0.5.3 (2026-07-17)

Cross-mesh oper-prefix (`+Y`) churn fix, shipped alongside the now-live durable
exact-once mesh delivery plane.

- **A steady logged-in oper no longer re-broadcasts `+Y` every cadence tick.** A
  live opered session's cross-mesh grant is re-minted on a ~30 s cadence (well
  inside its TTL) so it never lapses on a peer; each re-mint reached the receiving
  node's `applyMeshGrant` as a superseded upsert with identical privileges and
  *unconditionally* re-announced the derived `*` (`+Y`) prefix to every shared
  channel — spamming `MODE #chan +Y <nick>` every tick. The announce is now gated
  on a genuine oper-override transition (captured from `oper_grants.lookup` before
  the upsert): `+Y` is pushed only when the account newly gains override and
  cleared only when it actually had it. NAMES/WHO still render the derived `*` for
  fresh joiners, and the grant-after-join / grant-expired-during-split relink cases
  still transition. (`src/daemon/server.zig`)
- **Durable MESSAGE_V2 exact-once mesh delivery is now active on the mesh.** The
  reusable-session mesh rewrite that landed in this window activates exact-once
  message relay across the secured Undertow mesh: RVL2 per-origin ordered replay
  with per-target cursors, an RVO2 per-hop retransmit-until-ACK outbox, an ADS1
  per-attachment delivery spool, a direct-neighbor custody graph pinned by
  `[mesh].trust_roots`, and a `relay_v2` activation state machine (`compat`/`active`
  mode gated by a staged non-zero epoch + canonical public-key roster). Custody is
  **retransmit-until-ACK durable across a Helix (USR2) upgrade — not crash-durable**:
  a hard `systemctl restart` is safe only from a drained boundary (no un-ACKed
  RVO2 rows, no unretired RVL2 wire); `systemctl reload` (USR2) preserves custody.
  (`docs/design/message-v2-exact-once.md`, `src/daemon/relay_v2_event_log.zig`,
  `relay_v2_outbox.zig`, `relay_v2_replay_guard.zig`, `relay_v2_activation.zig`,
  `src/daemon/attachment_delivery_spool.zig`)

## 0.5.2 (2026-07-13)

Multi-shard zero-drop hot-upgrades.

- **A USR2 hot-upgrade now preserves clients on ALL reactor shards.**
  `performUpgrade` previously sealed only reactor 0's clients + listener, so a
  multi-shard node (e.g. `num_shards=4`) had to cold-restart to deploy (the guard
  refused a USR2 that would drop clients on shards 1..N-1). Now sibling reactors
  are quiesced (parked via a CAS-claimed acq_rel handshake — a shard that can't
  park in 5 s refuses the upgrade rather than dropping anyone), every shard's
  clients are sealed with CLOEXEC cleared on every carried fd, all N per-shard
  SO_REUSEPORT listener fds are carried across execve, and each client is
  re-pinned to its deterministic fd-derived shard on adoption. No capsule format
  change (the shard is derived, not carried). The `num_shards>1` refusal is
  replaced by the quiesce fail-safe. Multi-shard `upgrade_smoke` proves clients on
  every shard survive (with the wss-mid-frame / token / umode / MONITOR / SILENCE
  guarantees intact).
  - *Rollback caveat:* a USR2 rollback from this to a pre-feature binary would
    black-hole the sibling per-shard listeners — roll back with a cold restart.

## 0.5.1 (2026-07-13)

Account-attribution turned ON (secure multi-device coexistence) + an oper-elevation
fix. Deployed to the live nodes.

- **Multi-device coexistence is now live and verified.** Account-attribution
  (Design C) is enabled: a client signs a login-time residence proof, the daemon
  verifies it against the account's replicated key, and a **proven** same-account
  claim now COEXISTS across devices/nodes as the real you — while a forged claim
  from a Byzantine peer takes the conservative UID path. F1 (mesh account-forgery)
  is closed for home/warm (converged) nodes via a non-forgeable, SASL-rooted
  account-key-authority gate on ENTITY_PROP ingest (P1) + store-side account
  blanking of untrusted claims (P2). Requires the onyx client (this release's
  companion) to sign residence proofs. Known bounded residual (deferred): a cold
  node relinking through a Byzantine burst source before converging can be
  poisoned (sticky, low exposure on a trusted mesh) — the fully-sound cold-node
  anchor is future work.
- **Oper elevation survives a session reclaim.** A SASL login that reclaimed a
  detached ghost session was re-granting a zero-privilege oper over the
  freshly-elevated session (→ 481 on the next privileged action / UPGRADE); the
  live grant is now preserved (union of live+restored privileges), no downward
  clobber.

## 0.5.0 (2026-07-13)

Multi-client, session-resume, and hot-upgrade-survivability release. A user can
now be present from more than one client at once, resume a session, and — after
this release — keep browser/onyx (wss) connections alive across a hot-upgrade.
Deployed to the live nodes (eshmaki.me + ircx.us).

### Multi-client & sessions
- **A newer login no longer kills your existing live session.** The mesh
  ghost-reclaim path only retires a connection that is already tearing down
  (`!victim.closing`); a second device anywhere on the mesh now coexists (the
  bouncer model, up to `[sessions] max_per_account`) instead of disconnecting
  the first. (`src/daemon/server.zig` `reclaimGhostSession`)
- **Cross-node DM fan-out.** A DM to a user with sessions on more than one node
  now reaches every device — the origin node relays a locally-resolved DM to the
  mesh instead of delivering only to its local session. Sent-copy mirroring to
  your own other devices is consistent. (`messageOne`, `deliverRelay`)
- **Session reclaim hardening.** The replay-ring nonce is burned only on a truly
  consuming outcome (redirects/denies are idempotent, no stranded capsule);
  local `SESSION RESUME` restores before consuming the ghost (fail-closed on
  decode failure); a CSPRNG-less boot disables reclaim rather than issuing a
  constant token. (`src/proto/session_reclaim_mesh.zig`)

### Hot-upgrade survivability (Helix)
- **The session registry survives USR2 (CRITICAL).** `performUpgrade` now seals
  the `.sessions` capsule and the `.clients` capsule carries each connection's
  reclaim token — before, every hot-upgrade wiped the multi-session/bouncer
  registry and invalidated every stored resume token.
- **wss/browser clients survive a hot-upgrade.** The `.ws_session` capsule now
  carries the WebSocket deframer's partial inbound frame + tx accumulator and
  carries open adapters unconditionally — previously an active browser client was
  mid-frame at the upgrade and got dropped every time ("everyone disconnects on
  upgrade"). (`ws_session` v2)
- **Full capsule-coverage audit.** `.clients` v4 also carries client umodes (a
  dropped `+i` was becoming visible after every upgrade), the partial inbound
  line, and the plaintext SendQ tail; **MONITOR** (`.monitor_list`) and
  **SILENCE** (`.silence_list`) lists are now carried (they were silently lost
  every deploy). Every format change is versioned with a legacy decode arm +
  cross-version test; `tools/upgrade_smoke.py` now asserts wss-mid-frame + TLS +
  bouncer-token + umode/MONITOR/SILENCE survival.
- **USR2 hardening.** Refuse a hot-upgrade on a multi-shard topology (only
  reactor 0's clients seal); bounded `PendingMigrations` (cap + TTL sweep + USR2
  carry); version-tolerant `migration_relay` decode for rolling deploys.

### Mesh operator & trust
- **The network-operator `*` prefix propagates reliably.** `rebroadcastLocalOpers`
  scans all reactors (an oper on a non-zero shard was never re-propagated),
  grants are re-minted inside their TTL, and the grant lookup is case-insensitive
  — fixing an intermittently-missing remote `*`.
- **Account-attribution substrate (Design C), gated OFF.** A per-claim residence
  proof (`IDENTITY RESIDENCE`, `ACCOUNTRESIDENCE` ISUPPORT) verified against the
  replicated account key lays the groundwork to close mesh account-forgery while
  preserving multi-device — but is fail-closed pending a non-forgeable
  account-key authority gate (rooted in SASL) and the onyx signer, so behaviour
  is unchanged (conservative UID path) this release.
- `renameNick` verifies the existing nick entry is homed on the origin node
  before applying a cross-node rename.

## 0.4.0 (deployed 2026-07-13)

Deployed to the live IRCXNet nodes. A security-, TLS-, and anti-abuse-hardening
pass on top of 0.3.0, plus the new standalone `armor` crypto CLI.

### TLS
- **Extended Master Secret (RFC 7627) is now REQUIRED by default** on the
  hardened TLS 1.2 profile, both server and client. A ClientHello that does not
  offer the `extended_master_secret` extension is aborted (`EmsRequired`); there
  is no silent downgrade. `require_extended_master_secret` can be set false only
  for legacy interop, and even then EMS is negotiated and used whenever offered,
  and TLS 1.2 tickets are only resumed for EMS-negotiated sessions.
  (`src/crypto/tls12_server.zig:96`, `src/crypto/tls12_server.zig:581`,
  `src/crypto/tls12_client.zig:89`)
- **TLS 1.3 handshake hardening.** A HelloRetryRequest now pins the cipher suite
  it commits to — the second ClientHello may not change it — and its `key_share`
  must supply exactly the group the server asked for (`src/crypto/tls_server.zig:484`,
  `src/crypto/tls_server.zig:594`). A 0-RTT attempt is bound to a freshness
  window: the server un-obfuscates the client's `obfuscated_ticket_age` against
  the ticket's sealed `ticket_age_add` and refuses `early_data` if it falls
  outside `early_data_age_skew_ms` (default 10 s) in either direction — the
  multi-node age-window replay defense the single-process binder ring cannot
  provide; the handshake still resumes at 1-RTT (`src/crypto/tls_server.zig:186`).
  ECH now emits `retry_configs` in EncryptedExtensions in response to an ECH
  handshake so a client with a stale config can recover (`src/crypto/tls_server.zig:240`).

### Cloaking & privacy
- **Argon2id cloak-key derivation.** The `[cloak] secret` passphrase is now
  stretched through Argon2id (memory-hard, ~64 MiB + iterations per guess) with a
  fixed domain-separation salt, replacing the previous bare `SHA256(secret)`. The
  whole cloak model rests on key secrecy — the IPv4 input space is fully
  enumerable — so a low-entropy operator passphrase must not be offline
  brute-forceable. Derivation stays deterministic, so cloaked hosts remain stable
  across restarts and identical mesh-wide. **Migration:** the first boot after
  upgrade reshuffles every client's cloak ONCE, and pre-upgrade host/subnet
  `WARD` bans on the old SHA256-derived cloaks do NOT carry over
  (`previous_secret` grace covers only future rotations under the new KDF, not the
  SHA256→Argon2id transition). (`src/main.zig:472`)
- **Auth-split epoch anonymous cloaks.** New `[cloak] anon_epoch_secs` knob
  (default `86400` = 24 h). An UNAUTHENTICATED client now gets an OPAQUE cloak
  salted by the current wall-clock epoch (`floor(now/anon_epoch_secs)`), so a
  static-IP anonymous user is neither linkable across epochs nor leaks subnet
  co-membership. Logged-in clients are unaffected — they keep their stable,
  moderatable account/hierarchical cloak. `0` disables rotation (pre-2026-07
  behavior). (`src/daemon/config_format.zig:646`, `src/proto/cloak.zig:187`)

### Anti-abuse
- **Live-ward enforcement.** A newly-added or mesh-propagated `WARD` now acts on
  already-connected clients immediately instead of only refusing their next
  reconnect — a network ban bites during a live raid, not one reconnect later.
  The sweep reuses the same matcher as the registration checkpoint (facets +
  previous-cloak-key fallback); oper sessions and S2S links are exempt.
  (`src/daemon/server.zig:18713`)

### Tooling
- **`armor` — a standalone, openssl-parity crypto CLI.** `zig build` now also
  produces `zig-out/bin/armor`, a pure-Zig toolkit over the same crypto substrate
  the daemon uses. Verbs: `x509`, `genpkey`, `pkey`, `req`, `dgst`, `verify`,
  `rand`, `ciphers`, `asn1parse` (with `s_client`/`s_server`/`enc`/`ocsp`/`crl`
  reserved, exit 3). Scriptable exit codes: `0` ok, `1` failed, `2` usage, `3`
  not implemented. Focused tests: `zig build test-cli`.
  (`src/cli/armor_main.zig:15`, `build.zig:458`)

### Security
- **Hidden-channel roster leak closed.** `NAMES <channel>`, bare `NAMES`, `WHO
  <channel>`, and WHOX (`WHO <channel> %fields`) returned the full member list of
  a secret (`+s`) or private (`+p`) channel to non-members — enabling roster
  enumeration. A non-member non-oper now gets a bare `RPL_ENDOFNAMES 366` /
  `RPL_ENDOFWHO 315`, matching the WHOIS visibility gate. Fail-closed on an
  unknown viewer.
  (`fix(security): NAMES/WHO must not leak a secret/private channel roster`)
- **Suspended/forbidden accounts can no longer authenticate.** `ACCOUNT FORBID`
  and account suspension only blocked the session-token paths; `IDENTIFY`,
  SASL PLAIN, and SASL EXTERNAL (certfp) still let a locked account in, and
  SCRAM-SHA-256/512 + OAUTHBEARER bypassed the check entirely (they verify from
  stored material / an IdP token and never consulted account status). A locked
  account is now rejected at the single SASL-success chokepoint for **every**
  mechanism, with the generic `SASL authentication failed` surface (suspended vs
  forbidden vs bad-credential are indistinguishable — no enumeration).
  (`fix(security): gate SASL success on account status`)
- **AEAD key stack hygiene.** The Mooring secured-mesh record layer left a
  plaintext ChaCha key copy un-zeroed on the stack in `sealRecord`/`openRecord`
  (every post-handshake record); now `secureZero`'d on scope exit like its
  siblings — defense-in-depth against core-dump / co-resident disclosure.
  (`fix(crypto): secure-zero the AEAD key stack copy`)

### Fixed
- **Anti-entropy no longer stalls on busy channels.** A member's causal context
  was expanded into dense per-counter dots capped at 512; on a channel where one
  replica authored >512 membership adds, Merkle anti-entropy and full-state burst
  (handshake + RESYNC-after-USR2) silently failed with `Oversize`, diverging
  freshly-connected / hot-upgraded peers. Member context is now sent as a compact
  version-vector frontier (≤64 entries) via a new, canonically-encoded burst
  record kind — added alongside the unchanged dense form so legacy peers parse
  every currently-working burst. Canonical (sorted) encoding prevents an
  anti-entropy livelock where two replicas at the same state produced different
  bytes and repaired forever.
  (`fix(mesh): compact VV-frontier member context` + `canonicalize compact encoding`)
- **Timed IRCX `ACCESS` entries now actually expire** — temporary bans/access
  grants were effectively permanent. (`fix(ircx): expire timed ACCESS entries`)
- **RTCP feedback behind a report reaches the publisher** — compound RTCP packets
  are now fully parsed. (`fix(media): parse compound RTCP`)
- **Mesh route table** decrements `nick_count` on the rename-collision path,
  fixing a false `RouteTableFull`. (`fix(mesh): decrement nick_count on renameNick`)

### Hardened
- Certificate-Transparency quorum accepts **OCSP-delivered SCTs** as a third
  RFC 6962 source. (`feat(tls): OCSP-delivered SCTs`)
- `EventSeverity` ordering + `atLeast()` are comptime-pinned so a reordering can't
  silently weaken severity gates. (`harden(event-spine): comptime-pin EventSeverity`)

### Docs
- Full reference sweep verified against source: every command reference
  (connection, messaging, queries, channels, accounts-services, oper-moderation,
  informational, IRCX), the numerics table, the IRCv3 capability reference, and
  the mesh / crypto / event-spine architecture docs. Stale prior-project naming
  removed throughout.
- Groundwork for a dedicated adversarial **exploit/attack test harness** —
  protocol fuzzing and abuse-path regression tests aimed at the parser, auth, TLS,
  and admission surfaces (`docs/research/exploit-suite-blueprint.md`).

## 0.3.0 — "Sumi-e onboarding" (2026-07-08)

The Gateway onboarding + interop features and the first Sumi-e (v1.1) server
primitive, on top of the 0.2.0 security base.

### Added
- **Passwordless login (WebAuthn / passkeys).** New `WEBAUTHN` account command:
  register a passkey and sign in with no password. Configured with a new
  `[webauthn]` block (`rp_id`, `origins`); the feature is inert until set.
  (`feat(accounts): WEBAUTHN passkey registration + passwordless login`)
- **Registration attestation verification.** Passkey registration now verifies
  the authenticator attestation statement — `none`, `packed` (self + basic/AttCA
  via the x5c leaf), and `fido-u2f` formats — with fail-closed CBOR parsing.
  Optional hardening flags `[webauthn] require_uv` and `require_attestation`
  (both default **off**, so existing passkey flows are unchanged).
  Note: x5c leaf signatures are verified but not yet anchored to a trusted
  attestation root (tamper-evidence, not hardware provenance).
  (`feat(webauthn): verify registration attestation + optional require_uv`)
- **Named conversations (topics) within a channel.** A calm, opt-in threading
  model that rides existing IRCv3 machinery — no new persistence:
  - Message tag `+onyx/topic=<label>` on channel `PRIVMSG`/`NOTICE` names the
    conversation a message belongs to (label ≤ 50 bytes; no control chars, CR,
    LF, DEL, or comma; invalid labels are stripped fail-closed).
  - Channel registry PROP `onyx_server.topics` — a comma-delimited list (≤ 64 labels,
    ≤ 400 bytes) that auto-grows as topics are used and is op-manageable; it
    persists and mesh-propagates through the signed `CHANNEL_PROP` CRDT store,
    exactly like pins and ephemeral settings.
  - `CHATHISTORY` accepts an optional `+onyx/topic=<label>` tag to replay only
    a single conversation; absent = all messages.
  Untagged messages and non-tag clients are a pure pass-through — byte-identical
  on the wire when the feature is unused.
  (`feat: server-side named conversations (topics) within a channel`)
- **Discord-compatible incoming webhooks.** A Discord-shaped webhook endpoint so
  existing integrations post into a channel with no code changes (Gateway interop).
  (`feat(webhook): Discord-compatible incoming webhook endpoint`)
- **v1.0 "Gateway" packaging.** Reproducible, signed release tooling and a
  self-host quickstart: `packaging/release.sh`, `verify-release.sh`, a Dockerfile,
  and `onyx-server.quickstart.toml` (`docker run` → live chat in ~60s).
  (`feat(packaging): v1.0 Gateway self-host quickstart + reproducible signed release`)

### Notes
- Fully backward-compatible: every new feature is opt-in or byte-identical when
  unused. `zig build test` — 6472/6476 passing (4 pre-existing skips).
- Config: nodes need a `[webauthn]` block for passkeys; topics need no config.

---

## 0.2.0 — "TLS hardening + media" (2026-07-07)

The large body of built-but-undeployed TLS/kTLS and media-plane work, shipped to
both live nodes with zero split-brain.

### Added
- **TLS 1.3 hardening:** downgrade sentinel, path-length checks, OCSP stapling +
  delegated responders, HelloRetryRequest, certificate compression, SNI-based
  cert selection, `record_size_limit`, ticket rotation.
- **kTLS kernel offload:** TX + RX, including **RX-rekey continuity** — survive a
  client `KeyUpdate` mid-stream with zero dropped bytes.
- **Post-quantum:** X25519MLKEM768 hybrid key exchange; SLH-DSA verify generalized
  to all 12 FIPS-205 parameter sets (alongside ML-DSA).
- **Media plane — DTLS-SRTP:** dual-mode DTLS 1.2 + DTLS 1.3 (RFC 9147) terminator
  for the SFU, RFC 8122 fingerprint exchange with fail-closed peer verification,
  SFU forwarding crypto, and mutual DTLS (client-certificate capture). Opt-in,
  default-off.
- Deterministic-simulation fuzz harnesses across the new crypto surface.

---

## Earlier

Pre-0.2.0 milestones (mesh, hot-upgrade, services-as-commands, IRCX/Event Spine,
the in-house TLS stack, the media plane) predate this file; see
`git log` and `docs/` for the full history. Highlights:

- **Mesh:** Undertow overlay (HyParView + Plumtree + witnessed-SWIM), delta-CRDT
  channel state, wall-clock-HLC causality, cross-mesh oper grants + session
  reclaim, zero-drop `USR2` hot-upgrades that carry live TLS + mesh links across
  `execve` (Helix).
- **Services as real commands:** `REGISTER`/`CHANNEL`/`TEGAMI`/`GHOST`/`SESSION`…
  with server notices for direct replies, `FAIL` for errors, and Event Spine
  publication for service state — no NickServ/ChanServ pseudo-clients.
- **IRCX + Event Spine:** `PROP`/`ACCESS`/`EVENT`, typed operator event plane,
  host cloaking, ephemeral rooms, channel stats.
