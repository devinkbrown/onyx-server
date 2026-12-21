# Armor TLS roadmap for the post-quantum transition

21 December 2026 · Engineering plan for Armor and Onyx Server

**First deliverable.** A managed TLS 1.3 client can require hybrid key agreement and a fresh ML-DSA server signature, verify the server against an explicitly trusted CA, then report what actually happened. A managed Onyx listener can independently require hybrid key agreement and accept ML-DSA client proofs. The listener still presents a classical server identity. These two roles need different interoperability peers.

The [readiness review](../audit/armor-post-quantum-2026-12-20.md) establishes the source baseline. The [implementation and validation record](../audit/armor-roadmap-validation.md) maps the current policy, sending limits, peer matrix and local results to the source. Release and fleet acceptance remain separate decisions.

**What works together today.** A new IRC connection can negotiate hybrid TLS 1.3, present an ML-DSA client proof and use the enrolled certificate for SASL EXTERNAL. A browser can use hybrid WSS without receiving a certificate request. A different client can require both ML-DSA server proof and ML-DSA issuer signatures when connecting to an external signer. A resumed connection can demonstrate a fresh hybrid exchange but cannot supply a fresh certificate proof. Choose the corresponding [policy](#11-keep-the-api-understandable) before measuring coverage.

## Decisions for the next release

1. Keep hybrid-first key exchange for public listeners. Enable hybrid-only mode first on managed test clients and isolated listeners. Track the number of successful classical connections before deciding whether to narrow the public list.
2. Make protocol selection predictable. With ALPN enabled, an offered list with no intersection now fails on TLS 1.3 and 1.2. Clients can omit ALPN. Treat `strict_alpn = false` as a time-limited compatibility measure, record the affected clients and test their fixes.
3. Keep peer ML-DSA verification opt-in. Require an actual CertificateVerify for the strict client. A verified client signature is one input to CertFP authorization. Changing a CA policy, changing the handshake signer and changing account enrollment are independent operations.
4. Keep ML-DSA verification separate from signing in Armor 1.x. Run the next-major signing experiment with disposable credentials and a purpose-built executable. Require a separate decision on the provider, custody and release gates before exposing it to applications.
5. Complete the transport and identity tests before extending the list of algorithms. Interoperability, record budgets, policy propagation and recovery have value across every future algorithm.
6. Do not introduce private group identifiers, combined certificate encodings, custom TLS transcript formats, shared mesh/TLS credentials or silent fallback retries that contradict a required policy.

## Status and prioritization

**Landed** means code and local checks exist in this change. **Existing** means source support predates this work. **Next** means engineering and evidence still required. **Watch** means standards, peer demand or a product decision must change first. For all statuses the release gates remain separate.

Costs are estimates for planning. **S** is a bounded configuration, fixture, test or adapter change. **M** touches more than one protocol state or subsystem. **L** needs a new capability, dependency, custody design, platform work or an independent review cycle. No price, deadline or throughput target is implied.

| Order | Outcome | Status | Cost | Exit evidence |
| --- | --- | --- | --- | --- |
| 0 | Independent policy for key exchange, proof and issuer signatures | Landed | S | Group, issuer, proof and default-policy tests, plus external peers |
| 1 | TLS 1.3 standards traceability and record/key lifetime accounting | Local implementation | M–L | [Sender rules and tests](../audit/armor-roadmap-validation.md#sender-record-accounting) with platform acceptance still required |
| 2 | Mixed-chain trust policy and service identity coverage | Native policy landed | M | Alternate paths, issuer-key metadata and mixed proof tests. The [isolated Windows tests](../audit/armor-roadmap-validation.md#isolated-windows-checks) verify acceptance with an exclusive in-memory root, precise name and trust refusals, and rejection by the ordinary user store. Repeat with an installed issuer under the actual service account. |
| 3 | Large-flight and resumption interoperability | First flights measured at a simulated rate, ticket checks in both roles | M | [OpenSSL full and resumed connections](../audit/armor-roadmap-validation.md#full-and-resumed-traffic), [compression under delay](../audit/armor-roadmap-validation.md#measuring-the-first-two-flights) and [624 verified client/server pairs per build mode](../audit/armor-roadmap-validation.md#concurrent-handshake-memory). The [QUIC loss test](../audit/armor-roadmap-validation.md#quic-server-authentication-and-recovery) verifies long chains and application data. [Independent QUIC peers](../audit/armor-roadmap-validation.md#independent-quic-peers-on-loopback) recovered after the first server datagram carrying a Handshake packet was lost. The [IRC loss measurements](../audit/armor-roadmap-validation.md#first-irc-response-under-controlled-loss) use two chain profiles in isolated Linux guests. Routed and mobile network measurements remain open. |
| 4 | ECH, delegated credentials, CT, revocation and issuance lifecycle | Local peer and renewal tests | M–L | [ECH acceptance and rejection](../audit/armor-roadmap-validation.md#encrypted-client-hello), [live local reload](../audit/armor-roadmap-validation.md#ech-reload-on-a-running-daemon), [signed CT updates](../audit/armor-roadmap-validation.md#signed-ct-log-updates), [offline tree checks](../audit/armor-roadmap-validation.md#offline-ct-tree-checks) and [local CA recovery](../audit/armor-roadmap-validation.md#local-ca-rehearsal). Staging issuer, revocation and publication checks remain. |
| 5 | Conditional adoption of additional hybrid and standalone PQ groups | Groups `4587`, `4589`, and standalone ML-KEM (`0x0200..0x0202`) landed | M | [Both TCP roles with OpenSSL and SunJSSE](../audit/armor-roadmap-validation.md#p-256-hybrid-interoperability), constant-time P-384 ECDH (`ct-check`), and TLS/QUIC loopback tests for `SecP384r1MLKEM1024` and standalone ML-KEM. Keep `default_groups` unchanged; standalone ML-KEM cannot satisfy `require_hybrid_kex = true`. |
| 6 | PQ signing for TLS endpoints | ML-DSA server signing (`tls_mldsa_sign.zig`), dual PQ/classical credentials, and opt-in RFC 10073 composite ML-DSA landed | L | [Nine NIST examples](../audit/armor-roadmap-validation.md#isolated-ml-dsa-provider), [direct ML-DSA issuers](../audit/armor-roadmap-validation.md#direct-ml-dsa-issuers), dual-credential OpenSSL 3.5.9 / 4.1.1 / `armor s_client` smoke tests, composite RFC 10073 unit/SPKI/hedged-signing checks, and OCSP/DC isolation on `use_pq_cert`. `src/crypto/ml_dsa.zig` remains verification-only; TLS 1.2 remains classical-only. Managed CA custody and production rollover remain open. |
| 7 | Managed Onyx rollout and verification of all dependent services | Deployed `0.13.0+8e945617ce8a` to both nodes via zero-drop Helix | M–L | [Release record](../audit/release-0.13.0-post-quantum-2026-12-21.md), healthy mesh links, verified-TLS `#root` chat, and live `X25519MLKEM768` on `:6697` on both hosts. |

### What still needs evidence

The [local acceptance record](../audit/armor-roadmap-validation.md#local-acceptance-results)
covers the code in this repository. Use these remaining decisions to scope
a deployment. Passing one row does not establish the others.

| Decision | What can be required now | What would close the remaining work |
| --- | --- | --- |
| Hybrid key exchange | Require X25519MLKEM768 on a managed listener and measure new handshakes separately from inherited connections. | Measure ordinary and exceptional clients on routed and mobile paths. Agree on success, latency and resource budgets before a canary. |
| Server authentication | Armor can require a fresh ML-DSA proof and ML-DSA issuer signatures, and Onyx Server supports opt-in dual PQ/classical server credentials (`pq_cert_file`, `pq_key_file`, `prefer_pq_cert`) via `tls_mldsa_sign.zig` plus opt-in RFC 10073 composite ML-DSA (`composite_mldsa.zig`). Default fleet listeners still sign with classical keys; TLS 1.2 remains classical-only. | Configure and rehearse a managed ML-DSA issuer, revocation, rollover, and process handoff before enabling PQ server identities on public fleet listeners. |
| Privacy and public trust | A client can require ECH through a trusted resolver and enforce a signed CT policy. | Verify actual DNSSEC publication, expiry, overlap and withdrawal. Establish independent CT monitoring, checkpoint retention and authority recovery. |
| Platform and issuer support | The test matrix includes isolated Windows trust checks and a local CA. | Run under the target service account with its installed roots. Rehearse staging issuance, challenge validation, recovery and alerting on the target platforms. |
| Service continuity | Local packages have exercised WebTransport, TLS, certificate rotation and bidirectional upgrades. | Verify compatibility-mode message delivery immediately after JOIN, then confirm migration and rollback across the intended nodes under the [release gates](#before-release). |

The [local comparison](../audit/armor-roadmap-validation.md#first-message-after-two-local-joins)
reproduced the compatibility issue. Each of two samples missed five
of 24 immediate sends. The split between Debug and ReleaseSafe differed
between samples. All 48 sends after both users saw channel membership
arrived. Active MESSAGE_V2 delivered all 96 sends across both samples. Keep
the compatibility case open until immediate delivery succeeds without
broadening channel access or relying on a visibility wait.

### Low-cost sequence

- Start with a checked-in fixture manifest, the two local OpenSSL harnesses, and one reproducible report per change. Generate disposable PKI in the harness. Keep private keys, traffic secrets, packet captures and real user identifiers out of build artifacts.
- Run targeted Zig filters while editing. Use the full TLS and CLI gates for a completed Armor change. Rebuild the expensive server test roots after dependent source changes stabilize.
- Reuse the existing pure-Zig cryptographic provider and the existing certificate path builder. Keep peer implementations in tests. Keep build, runtime and platform decisions separable.
- Add a second implementation to scheduled acceptance before funding more algorithms. A second executable using the same provider is one implementation family.
- Delay default changes with fleet impact until the compatibility report has a named owner and an explicit reversal procedure. The ALPN change deserves its own release note.

## Standards register

Review the register before a release and whenever the toolchain, issuer or target service changes. For each row retain the revision checked, the corresponding source modules, test names, peer versions and any intentional exceptions.

| Area | Authority and status at review | Engineering consequence |
| --- | --- | --- |
| TLS | [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html) supersedes RFC 8446 for TLS 1.3. [BCP 195](https://www.rfc-editor.org/rfc/rfc9325.html) supplies operational recommendations. | Keep TLS 1.3 preferred. Inventory older RFC references against the current behavior. Treat TLS 1.2 as separately measured compatibility. |
| Group construction | [RFC 9954](https://www.rfc-editor.org/rfc/rfc9954.html), [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) and the [IANA TLS registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml) | Keep 4588 as the preferred hybrid. Pin exact key-share lengths, ordering, identifier and secret length per group. |
| Primitive standards | [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | Track publication errata, implementation provenance and independent vectors for ML-KEM, ML-DSA and SLH-DSA. Algorithm coverage alone confers no validated-module status. |
| Certificate signatures | [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) and [RFC 9909](https://www.rfc-editor.org/rfc/rfc9909.html) | Test exact SPKI and signature identifiers, parameters, BIT STRING framing and key sizes. Preserve distinct certificate and TLS proof policy. |
| ML-DSA TLS proof | [TLS ML-DSA draft 06](https://www.ietf.org/archive/id/draft-ietf-tls-mldsa-06.html) and [current status](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/) | Reconfirm final text and IANA recommendations before expanding the opt-in verification profile. |
| Composite signatures | [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) specifies an X.509 profile. [Composite ML-DSA in TLS](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) is a separate draft. | Keep a separate implementation decision for each. Require peer evidence before treating any composite credential as usable in TLS. |
| Identity | [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525.html) and [RFC 5280](https://datatracker.ietf.org/doc/rfc5280/) | Keep service identity, path validation, proof of possession and application authorization distinct in the API and diagnostics. |
| Privacy | [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.html) and [RFC 9848](https://www.rfc-editor.org/rfc/rfc9848.html) | Test current ECH wire behavior and authenticated DNS bootstrap independently. An X25519 HPKE configuration does not acquire PQ properties from the inner TLS group. |
| Size | [RFC 8449](https://datatracker.ietf.org/doc/rfc8449/), [RFC 8879](https://www.rfc-editor.org/rfc/rfc8879.html) | Test directional record limits, compression and certificate reassembly together. Set limits on decompressed output as well as input. |
| QUIC | [RFC 9000 §8.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1) and [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html) | Recheck amplification, CRYPTO stream reassembly, address validation and packet protection separately from TCP. |
| Operations | [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) and [NIST CSWP 39](https://csrc.nist.gov/pubs/cswp/39/considerations-for-achieving-cryptographic-agility/final) | Track where credentials are used, who can replace them and how long the data must remain confidential. Include third-party dependencies and update paths. |

The [UK NCSC migration guidance](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) uses 2028 for discovery and planning, 2031 for priority work and 2035 for completion. Use those dates as external planning references. Set Onyx priorities from data retention, client upgrade lead time, issuer support and the applicable organizational requirements.

## 1. Armor policy and negotiation

### 1.1 Keep the API understandable

A caller should be able to answer four questions before connecting. Which versions can succeed? Which groups can succeed? Which key must prove possession? Which trust anchors and names can authenticate that key?

| Requested behavior | Effective controls in this tree | Expected outcome |
| --- | --- | --- |
| Ordinary Armor TLS 1.3 | Default `Options.groups` and `require_mldsa = false` | Hybrid preferred among compatible available shares. Classical authentication is permitted. |
| Require hybrid exchange | `Options.groups = &tls.hybrid_only_groups` or `-groups X25519MLKEM768` | No classical-only negotiation, including retries. |
| Allow either hybrid on TCP | `Options.groups = &.{ .x25519mlkem768, .secp256r1mlkem768 }` or `-groups X25519MLKEM768:SecP256r1MLKEM768` | Only groups 4588 and 4587 are eligible. To require group 4587, list it alone. |
| Require ML-DSA proof | `Options.require_mldsa = true` or `-require-mldsa` | A fresh X.509 ML-DSA server proof is required. Group selection follows its own policy. |
| Require both | Apply both controls and supply the right anchors, expected name and trusted time. | Both the hybrid group and ML-DSA proof are reported after completion. An issuer may be classical. |
| Optional client proof | `request_client_cert` and `allow_mldsa_client_cert` on a TLS 1.3 server | A client may present a supported classical or ML-DSA X.509 proof or decline. |
| Require ML-DSA issuers | `cert_signature_schemes = &tls.mldsa_schemes` and `enforce_cert_signature_schemes = true`, or `-require-mldsa-issuers` | Require one or more non-anchor certificates and an allowed issuer signature on every selected link. The leaf's handshake proof remains independent. |
| Managed hybrid and ML-DSA profile | Combine the hybrid group, fresh ML-DSA proof and ML-DSA issuer requirements with a managed trust store. | Check all three outcomes. Provisioning the anchor, issuance, revocation and rollback still belong to the operator. |

**Landed.** [`Client.sessionInfo()`](../architecture/crypto.md#tls-client-session-information) exposes completed client negotiations, including the identity backend, proof source, retry, resumption and optional early-data decision. A resumed PSK reports no fresh certificate or signature. The hybrid ECH tests cover both direct and retried delegated credentials.

**Landed.** [`armor s_client -json` and `armor ciphers -json`](../reference/armor-cli.md#json-output) separate one verified session from the local capability list. Both provide schema version 1 with registry IDs and names. The CLI requires a fresh X.509 proof, checks the expected identity and writes no success record on rejection.

**Landed.** [Failure reports](../reference/armor-cli.md#failure-reports) carry a stage and stable diagnostic class on stderr. Exit codes remain authoritative. The peer harness checks forward-compatible readers and distinguishes an unwritable output from a peer refusal.

**Landed for HTTP.** [Request options](../../src/daemon/http_fetch/contracts.zig) carry minimum version, group, proof and issuer requirements through address selection. Strict requests exclude the TLS 1.2 retry. Existing services retain their own settings. Review every service's anchors, clock, retry and certificate policy before changing its defaults.

### 1.2 Group policy and first-flight cost

The existing implementation can send multiple shares. One 1,216-byte hybrid key exchange can move a ClientHello across a packet boundary before SNI, ALPN, ECH and tickets are included. [OpenSSL's group configuration guidance](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/) also distinguishes supported groups from predicted shares. Measure both choices separately.

| Work item | Cost | Acceptance |
| --- | --- | --- |
| G1. Freeze the configured order through HelloRetryRequest | Landed | First and second hellos respect the policy. No disabled group reappears. A retry is single-shot. |
| G2. Compare all shares, hybrid-first single share and hybrid plus X25519 | Local check landed | [Two-peer results](../audit/armor-roadmap-validation.md#first-flight-over-loopback) cover byte counts, records, loopback segments, retries and CLI measurements. Routed packet counts and service latency need separate runs. |
| G3. Test ECH inner and outer policy across direct and retried handshakes | Independent local check | [OpenSSL 4.1.1](../audit/armor-roadmap-validation.md#encrypted-client-hello) accepted both HPKE suites and both proof profiles. A rejected outer handshake carries no private application traffic. |
| G4. Check independent ephemeral key generation across connections | Landed | Tests exercise new connections, a valid retry and ticket reuse with independent connection state. No persistent key-share cache. |
| G5. Review additional RFC 10024 groups | Landed (opt-in TCP & QUIC) | [Fourteen peer checks](../audit/armor-roadmap-validation.md#p-256-hybrid-interoperability) cover group 4587; constant-time P-384 ECDH (`src/crypto/p384_ct.zig`, `src/crypto/ecdh_p384.zig`, `ct-check`) and `SecP384r1MLKEM1024` (4589) are wired across TLS 1.3, QUIC, CLI, and daemon config. |
| G6. Track standalone ML-KEM | Landed (opt-in TCP & QUIC) | `MLKEM512`/`768`/`1024` (`0x0200..0x0202`) are implemented for direct, HRR, and truncation-checked handshakes. Standalone ML-KEM cannot satisfy `require_hybrid_kex = true`. |

Preserve a narrow permission boundary for configuration. Adding a group to the built-in capability set must never widen a saved strict profile. Continue checking duplicate names after alias normalization, unknown entries, empty lists and QUIC compatibility.

**Scope of the second hybrid group.** [RFC 10024 §7.2](https://www.rfc-editor.org/rfc/rfc10024.html#section-7.2) assigns SecP256r1MLKEM768 the value 4587 and marks it `Recommended: N`. The TCP library and CLI offer it explicitly. It uses the existing [P-256 ECDH provider](../../src/crypto/ecdh_p256.zig) and Zig's ML-KEM-768 implementation. The default list and the daemon's startup policy remain unchanged. The two hybrid groups have [different share sizes and component order](../architecture/crypto.md#negotiation-and-trust-policy). Shipping all four TCP shares added 1,255 bytes to the first client flight on the measured profile.

**Group 4589 and standalone ML-KEM (2026-12-21).** Constant-time P-384 ECDH
(`src/crypto/p384_ct.zig`, `src/crypto/ecdh_p384.zig`) is verified under
`zig build ct-check` in both `ReleaseFast` and `ReleaseSafe`. `SecP384r1MLKEM1024`
(`0x11ed`, 1,665-byte shares in both directions, 80-byte combined secret) and
standalone `MLKEM512`/`768`/`1024` (`0x0200..0x0202`) are implemented opt-in on
TLS 1.3, QUIC, CLI, and daemon config without changing `default_groups`.
Standalone ML-KEM is rejected by `isHybridGroup` and cannot satisfy
`require_hybrid_kex = true`.

**PQ HPKE ECH, composite ML-DSA, and DTLS 1.3 hybrid KEX (2026-12-21).**
`src/crypto/hpke.zig` supports `ML-KEM-768` (`0x0041`), `X-Wing` (`0x647a`),
and one-stage `SHAKE256` (`0x0011`) for ECH alongside `X25519` + `HKDF-SHA256`.
`src/crypto/composite_mldsa.zig` implements opt-in RFC 10073 composite ML-DSA
(`0x090a..0x090f`) with strict AND-verification, hedged live signing, and
SPKI binding (`default_signature_schemes` unchanged). DTLS 1.3 media adds
`X25519MLKEM768` (`0x11ec`) and `SecP256r1MLKEM768` (`0x11eb`) key exchange
(plus `X25519`) while keeping `browser_interop_caveat_held = true` and
`[media].dtls13` default-off.

## 2. TLS 1.3 state machine and record protection

Start with [RFC 9846 §§1.2 and 1.4](https://www.rfc-editor.org/rfc/rfc9846.html#section-1.2). Use the [requirements map](../audit/armor-roadmap-validation.md#standards-and-test-map) and [handshake states](../audit/armor-roadmap-validation.md#tls-13-handshake-states) to identify the code, transport, applicable roles and tests. At release, record each exception, reviewer and last passing build. An older test name referring to RFC 8446 can remain if it exercises the current requirement.

### 2.1 Handshake state

| Priority | Work | Pass condition |
| --- | --- | --- |
| P0 | Enumerate state transitions for full, HRR, resumed, ECH, optional client auth and delegated credential flows. | Each accepted terminal state has its prescribed transcript, peer authentication mode and Finished check. Failed or incomplete states expose no success metadata. |
| P0 | Recheck PSK binder and transcript handling across cipher hash selection and HRR. | Original offer, synthetic message hash and second ClientHello bind to one transcript. Every accepted PSK has the selected hash and allowed exchange mode. |
| P0 | Check exact extension location, uniqueness, list lengths and context-specific exceptions. | Plain, encrypted, inner and outer hellos enforce the same policy. Unknown extensible values remain interoperable where permitted. |
| P0 | Cover default ALPN refusal, omission, disabled server ALPN, mixed offers, resumption and WebSocket selection. | Fatal alert 120 for a disjoint enabled offer. No silent application protocol substitution. A legacy override is explicit and visible in configuration. |
| P1 | Map current alerts, including `general_error`, and shutdown behavior in [RFC 9846 §6](https://www.rfc-editor.org/rfc/rfc9846.html#section-6). | Both roles distinguish authenticated close, peer alert, cancellation, truncation and transport EOF. A closed direction cannot resume writes. |
| P1 | Check cancellation, partial record reads, clock transitions and allocator failure at each retained state. | No double free or unbounded retention. The caller can close cleanly without publishing partially initialized state. |
| P1 | Review post-handshake authentication demand separately from initial client authentication. | Only implement with a supported consuming application, explicit negotiation, message ordering and authorization semantics. |
| P2 | Decide on external PSKs and specialized raw-key use cases. | No new default. Document identity provisioning, rotation and revocation first. |

### 2.2 Key lifetime before performance work

[RFC 9846 §5.5](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.5) gives per-key usage limits. For AES-GCM it discusses about 24 million full-sized records under a key. Sequence-number exhaustion is much later. The engineering task is to show that every owner initiates the required update in time or closes safely. The exact budget must follow the suite, transport and current standard.

1. **Inventory the owners.** Trace `tls_record.protectedBatchLayout`, `reserveAppSeq`, userspace seals and opens, post-handshake control records, kTLS TX/RX, queued partial writes and handoff. Record how each advances a counter and when a key generation changes.
2. **Specify the accounting rule.** Account for the records in a batch before committing it. Include control records and space to signal a transition. Track directions independently. Define behavior when a peer declines or delays an update.
3. **Exercise a small synthetic budget.** Inject the budget only in tests. Cover the last allowed batch, space for exactly one update, a pending update followed by more data, a split write, read-side transitions and simultaneous local and peer changes.
4. **Prove ordering.** The old generation protects KeyUpdate. Activate the new generation at the correct record boundary. Consume a requested response once. Check that messages cannot cross a key boundary and that a pending write cannot switch keys halfway through.
5. **Prove offload behavior.** Map when each supported kernel can change a traffic key and report usage. If safe accounting or rekeying is unavailable, exclude the affected offload mode for that policy until it has a supported close or transition path.
6. **Prove continuity.** Rehearse Helix just before and just after an update in both directions. Verify generation, sequence, queued bytes, partial control data and kernel ownership. A successor lacking mandatory state must reject adoption transactionally.
7. **Keep transports separate.** QUIC rotates packet protection keys through its own phases under [RFC 9001 §6](https://www.rfc-editor.org/rfc/rfc9001.html#section-6). TLS 1.2 has no TLS 1.3 KeyUpdate. Give each its own explicit budget and close policy.

**Exit.** Publish a table per suite and per record owner with the selected threshold, remaining margin, counter source, transition semantics and test evidence. A TCP userspace test closes only its own row.

### 2.3 Tickets, resumption and early data

Keep tickets optional. With a hybrid-only listener, a resumed handshake must also negotiate a fresh hybrid contribution. Early data precedes the current key exchange and cannot satisfy that requirement. The current listener profile rejects both TCP and WebTransport early-data settings at parse time.

| Case | Evidence needed |
| --- | --- |
| Full, then resumed with same policy | Report full and resumed groups independently. No fabricated fresh CertificateVerify on ticket authentication. |
| Compatibility ticket followed by stricter KEX | A classical-only offer cannot succeed on the strict endpoint. A successful retry must meet the current group policy. |
| Strict proof client supplied a stored ticket | Reject the combination before the handshake. Do not report cached identity as a fresh proof. |
| Ticket outlives an identity or configuration change | Specify invalidation on SNI, ALPN, trust policy, delegated credential and credential-generation changes. Demonstrate the intended scope with peer tests. |
| No resumption configured | Confirm the caller ignores or discards unwanted tickets without extending connection lifetime or retaining unnecessary secrets. |
| Ticket key rotation | [Eight engine connections](../audit/armor-roadmap-validation.md#ticket-renewal-across-two-key-changes) cover a certificate-only change, current and previous keys, ticket renewal and retirement. Exercise clock uncertainty, expiration, reload and post-handoff ownership separately. |
| Early data allowed on an unrelated service | Require a documented application replay contract and shared-state scope. Exclude registration, authentication, administrative and state-changing actions unless the complete delivery semantics have been proven. |
| Client reconnect and mesh session migration | A TLS ticket never substitutes for an application session credential. Preserve the original connection identity of every attachment. |

## 3. Identity, PKI and post-quantum signatures

### 3.1 Certificate path verification

The native path logic, the platform backend, certificate selection and the TLS proof consume different inputs. Give every test an exact expected decision and an expected reason. When platform policies differ, record the backend and its supported algorithms explicitly.

| Fixture family | Required cases | Exit evidence |
| --- | --- | --- |
| Service identity | DNS SAN, scoped wildcard, A-label handling, IP SAN, literal IP reference, SAN absent and CN-only legacy certificate | Verify the caller's original reference identity under [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525.html). A DNS resolution result cannot silently replace it. |
| Trust anchoring | Explicit store, missing anchor, ambiguous issuer, cross-signed root, alternate trusted path, unrelated extra certificates | Show the selected path and anchor provenance. Include the path actually verified in diagnostics without exposing personal names by default. |
| Constraints | basicConstraints, path length, KeyUsage, EKU for the role, critical extension handling and supported name constraints | An accepted path satisfies every applicable constraint. Unsupported mandatory semantics result in a clear failure. |
| Time | Expired, future, exact boundary, clock missing and clock correction | Distinguish an offline caller choosing a verification instant from a live caller lacking trusted time. Document which live paths require a clock. |
| Issuer signatures | Classical issuer/PQ leaf, PQ issuer/classical leaf, PQ issuer/PQ leaf and mixed intermediates | Check issuer signature policy independently of leaf proof. Validate full AlgorithmIdentifiers where parameters matter. |
| Credential type | X.509 leaf, delegated credential, pinned raw key and resumption | Preserve distinct identity semantics and avoid presenting these as equivalent authentication events. |
| Backends | Native Zig and supported platform trust backends over the same frozen fixtures | Identify differences in trust roots, algorithm support and validation outcomes. Preserve the selected trust policy on backend errors. |

**Landed.** [ValidatedPath](../../src/crypto/x509_verify.zig) records the actual non-anchor signatures from the leaf up and retains the leaf certificate's signature AlgorithmIdentifier. The path builder applies the optional issuer policy while choosing a path. An unsuitable candidate does not preclude a valid alternate path. The trust anchor's own signature is outside the list.

**Landed.** [Client session reports](../architecture/crypto.md#tls-client-session-information)
now identify the peer entries on the accepted path and the selected local
trust anchor by position. The [peer tests](../audit/armor-roadmap-validation.md#which-certificates-the-client-verified)
distinguish duplicated certificates, unused entries and a root sent by
the server from the trust decision made by the client.

**Landed.** [Certificate signature classification](../../src/proto/cert_sig_scheme.zig) checks ML-DSA parameter absence, ECDSA issuer curve and hash, and RSA-PSS parameters and issuer key information. Unclassified signatures fail enforced selection. Retain this behavior for default and SNI chains when extending issuer support.

### 3.2 Verification-only ML-DSA

- Pin ML-DSA-44, -65 and -87 to their own SPKI and TLS scheme. Keep opaque unknown registry values round-trippable in codecs. The verifier must still recognize the exact scheme before accepting a proof.
- Retain ACVP verification vectors, [twelve fixed public proofs](../audit/armor-roadmap-validation.md#fixed-certificateverify-inputs) and the independent TLS interoperability tests. Preserve the exact TLS input construction and empty ML-DSA context.
- Cover both roles across AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305, including both transcript hashes. Test certificate fragmentation, compression, HRR, optional authentication decline and allocator failures.
- Keep the nine client-proof/suite combinations in the Armor harness. The real IRC daemon accepts all three ML-DSA proofs when enabled and denies SASL EXTERNAL without enrollment. [The ML-DSA-65 exercise](../audit/armor-roadmap-validation.md#applications-and-handoff) also covers enrollment, successful login and withdrawal. The [replacement exercise](../audit/armor-roadmap-validation.md#replacing-an-enrolled-certificate-with-two-clients-attached) keeps two clients attached through enrollment and withdrawal, then verifies fresh logins with both credentials. Repeat with fleet policy and separate nodes before adoption.
- Check native and platform-backed path verification with a mixed chain before treating support for one algorithm as full interoperability. Keep a typed reason for unavailable algorithms on a platform.
- Use SLH-DSA for certificate verification only within supported profiles. Require independent evidence for any new TLS signature scheme, handshake size and peer demand.

### 3.3 Future TLS signing decision

The current 1.x boundary in [ml_dsa.zig](../../src/crypto/ml_dsa.zig) and [its tests](../../src/crypto/ml_dsa_kat.zig) deliberately excludes TLS private-key generation and signing. Keep this milestone separate. A successful peer proof is insufficient to enable a local signer.

The first signing experiment has a deliberately narrow contract. Use the Zig standard library with the [NIST FIPS 204 examples](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files) and a disposable direct-issuer PKI. Exercise ML-DSA-44, -65 and -87. Use different keys for the server and client, bind each leaf to its role and compare its SPKI with the derived public key. Permit only the seed form of [RFC 9881 §6](https://www.rfc-editor.org/rfc/rfc9881.html#section-6) for this experiment. Require a single canonical encoding and an exact input length. With a fixed public transcript the test executable needs neither a listener nor an interface for signing arbitrary messages.

The [fixed-input checks](../audit/armor-roadmap-validation.md#fixed-input-signing-with-a-test-ca) cover both roles with OpenSSL and OpenJDK. A separate [loopback server](../../tools/armor_mldsa_server.zig) opts into the next-major provider at compile time. It can serve a single ML-DSA identity or [choose between ML-DSA and Ed25519](#39-one-listener-with-two-identities). The 1.x client verifies the server proof independently of the issuer policy. The Ed25519 and P-256 issuer cases must fail under a strict ML-DSA issuer policy. The [ML-DSA issuer matrix](../audit/armor-roadmap-validation.md#direct-ml-dsa-issuers) exercises the corresponding success case for all nine combinations of proof and issuer.

Resolve these decisions before offering the signing provider to applications.

1. **Authority and custody.** A managed issuer owns issuance and revocation. The service owner controls a generation of leaf material per environment, service and TLS role. Do not allow credentials from Mooring, ACME accounts or ticket protection. Decline encrypted keys unless a configured provider can open them without passing a password on the command line.
2. **Selection and lifetime.** Validate a complete candidate before publication. Pin one generation at certificate selection and hold it through the proof. Bind the request to its role, SNI, leaf, selected scheme and transcript. Recheck validity at signing. Cancel on timeout, closure or revocation, then discard any late completion. Define the queue bound and backpressure behavior before enabling an asynchronous provider.
3. **Recovery.** An ordinary renewal allows existing borrowers to finish. Withdrawal immediately removes that generation from selection. Authorize rollback only to a separately validated, unexpired and unrevoked generation. A handoff must preserve the selected identity of an incomplete handshake or leave that handshake with its owner. Never serialize the signing seed into a session, ticket or process checkpoint.
4. **Acceptance.** Record which implementation issued the certificate, which generated the proof and which verified it. Separate a known-answer check, a fixed-input proof and a complete TLS connection in the evidence. Only the last can exercise negotiated identity selection and traffic after Finished.

| Gate | Required deliverable |
| --- | --- |
| Identity separation | Unique TLS keys per intended authority, purpose and environment. Document operator ownership and independent revocation. |
| Provider | Maintained pure-Zig implementation with specific algorithm versions, independent ACVP key generation and signature generation vectors, supported platform list and a review of secret handling. |
| Key encoding | Standard key and certificate formats. Explicit support matrix for import variants, encrypted key handling, key/leaf matching, secure cleanup and rejection of ambiguous encodings. |
| API | A signer operation bounded by purpose, certificate, scheme and lifetime. Define timeouts, cancellation, concurrency and errors. Keep handshake memory independent from long-term key storage. |
| Certificate choice | Select by SNI, client proof algorithms, issuer algorithms and explicit local preference. Cover simultaneous classical and ML-DSA chains, renewal during an incomplete handshake and no compatible identity. |
| Recovery | Stage, validate, activate, drain old references and roll back a credential generation. No private key bytes in logs, diagnostic bundles or session tokens. |
| Independent acceptance | Two independent peers in each role, negative identity cases, target architectures, process handoff and rollback under a managed CA. |
| Promotion | First isolated private PKI. Public rollout depends on issuer availability, client interoperability and an explicit support decision. Retain separate proof of any required module validation. |

Do not create synthetic certificate formats to bridge missing ecosystem support. Watch [trust anchor identifiers](https://datatracker.ietf.org/doc/draft-ietf-tls-trust-anchor-ids/) and [Merkle Tree Certificates](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/) as independent protocol proposals. Require a stable profile, deployment partner, bounded verification cost and explicit trust-store model before implementation.

### 3.4 Credential rotation during a handshake

The first implementation targets a single owner with a synchronous provider. Configure one trusted issuer, one local TLS role and one expected service name per registry. For client authentication, distinguish the name on the client credential from the SNI of the server receiving the proof. Keep the private input and its expanded working state out of the TLS engine. The selected certificate and its public fingerprint can outlive the selection.

| Operation | Required result |
| --- | --- |
| Stage B while A serves | Check the entire candidate, including the match between its key and leaf. Any error leaves A available. Staging alone never selects B. |
| Activate B | A handshake that pinned A may finish with A until its deadline. New selections use B. Never evict an older generation that still has live borrowers. |
| Roll back to A | Recheck eligibility at the time of rollback. B may drain its existing borrowers. Reject an expired or withdrawn A. |
| Withdraw A | Cancel outstanding permissions for A, erase its key and refuse that certificate on reimport. A new credential must pass the full loading policy. |
| Sign | Check ownership, role, service, selected generation, leaf, scheme and transcript hash type. A permission authorizes at most one proof. Use wall time for certificate validity and monotonic time for the handshake deadline. |
| Close or time out | Release capacity without producing a proof. A late completion cannot become the proof for a subsequent handshake. |

The [rotation exercise](../audit/armor-roadmap-validation.md#credential-rotation-with-outstanding-handshakes) uses distinct credentials A, B and C under the same CA. Both verifiers checked the sequence A, B, A, C with each expected leaf and rejected every proof with the other two leaves. A distinct input for the second A proves that the first proof cannot substitute for it. In a [separate loopback test](../audit/armor-roadmap-validation.md#experimental-ml-dsa-server-handshakes), OpenSSL confirmed which leaf it received after renewal between the two ClientHello messages. An in-memory withdrawal ends with the process. [An issuer decision](#36-revocation-of-local-signing-credentials) can apply to the next process as well.

### 3.5 Client credentials on a new connection

The experimental client has a separate trust decision for each direction. It authenticates the server name and certificate path, checks the server proof and verifies Finished before selecting a local credential. The local service name in the client certificate can differ from the server name. Requiring a client identity is an explicit rule of this test profile. A server that omits CertificateRequest cannot obtain an anonymous connection under this policy.

1. Record the location of the request in the handshake transcript. Read it again after authenticating the server. Validate the framing and reject repeated extension types. Follow [RFC 9846 §4.3](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3) for extension placement and the [exported authenticator exception](https://www.rfc-editor.org/rfc/rfc9261.html#section-8) for the server name.
2. Select the client proof using the requested signature algorithms and the exact public key in the leaf. Check the direct issuer signature against the certificate algorithms, using the proof list only when the certificate list is absent. This follows [RFC 9846 §4.3.3](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.3). In this profile a supplied CA list must contain the DER name of the direct issuer. Nonempty OID filters are outside the profile.
3. Sign the client transcript only after appending Certificate. Verify the signature with the copied leaf before releasing the flight. A rejected request, failed signature or cancelled selection must release its resources without disclosing a partial client flight.
4. At the peer, check the exact client leaf, trust path and application exchange. Keep resumption, post-handshake authentication and delegated credentials outside this first experiment. A TLS client proof alone does not identify an IRC account.

### 3.6 Revocation of local signing credentials

The decision here is whether Armor may use its **own** signing credential. The peer still has to verify the certificate it receives. The two checks have different inputs, clocks and failure handling.

Use a complete, directly signed [X.509 certificate revocation list (CRL)](https://www.rfc-editor.org/rfc/rfc5280.html#section-5) from the same CA that issued the leaf. Configure a trusted minimum [CRL number](https://www.rfc-editor.org/rfc/rfc5280.html#section-5.2.3) separately for that issuer and scope. A signature authenticates an old list just as well as a new one. A process with no retained minimum can accept an older list while its validity window is still open.

| Event | Required behavior |
| --- | --- |
| First load or restart | Verify the issuer name, signing permission, key identifier, signature, scope, validity window and minimum number before making a credential available. Fail if a required list is missing. |
| Normal refresh | Require a strictly higher number. This profile also requires that neither `thisUpdate` nor `nextUpdate` move backwards. Keep unaffected credentials and their existing borrowers. Remove every revoked generation, including staged and draining entries, and cancel its permissions. |
| Invalid refresh | Block signing, cancel outstanding permissions and preserve the last accepted version and any higher trusted minimum. Require a valid update before resuming. |
| Status expires during a handshake | Never authorize a proof from the expired list. The [periodic signer](../audit/armor-roadmap-validation.md#periodic-issuer-updates) can obtain a newer signed list before use. Keep the original selection deadline. |
| Process handoff | Require the successor to establish the same or a newer issuer decision before taking ownership. Do not transfer a signing seed or a live permission in the checkpoint. |

For a managed deployment, the issuer must publish an updated list and the service owner must retain the minimum in a trusted store across process and host changes. Advance it before allowing the successor to serve. Test loss of access to that store, restoration of an older filesystem snapshot and an issuer key change. An operator withdrawing a local fingerprint must separately arrange for a CA revocation if the decision needs to survive restart. Revocation of one serial does not retire every certificate ever issued for the same key.

### 3.7 Direct issuer selection

The experimental provider accepts direct issuers using Ed25519, ECDSA P-256 with SHA-256, or ML-DSA-44, -65 and -87. An ML-DSA leaf and its issuer can use different parameter sets. For ECDSA, the signature on the certificate identifies the hash algorithm. The issuer's public key supplies the curve. The [local issuer check](../../src/crypto/tls_local_issuer.zig) needs both certificates even when the peer already trusts the CA and the TLS Certificate message carries only the leaf.

For an ML-DSA issuing key, enforce [RFC 9881 §§2–5](https://www.rfc-editor.org/rfc/rfc9881.html#section-2) on the key, certificate signature and CRL. Require absent algorithm parameters. A present KeyUsage may contain only signing permissions. The local profile requires certificate signing on the CA and digital signature on the leaf. Verify CRL signing permission before accepting a list.

During a key change, publish the new trust anchor before routing
clients to the new signer. Include the [authority key identifier](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.1)
on each issued leaf. Test both orders of the overlapping trust bundle
and then remove the old anchor in a controlled client group. The
[local rollover checks](../audit/armor-roadmap-validation.md#issuer-rollover-and-client-trust)
cover both orders and each issuer alone with the same subject name.
Keep separate issuer records even when both CAs issue the same serial
number. A new key needs its own trusted minimum.

Keep the issuer in the same registry as the selected leaf. Check the issuer name, CA permissions and signature before matching the certificate algorithm. The server must keep its selection through HelloRetryRequest, certificate emission and signing. The client selects after server authentication and checks the leaf, issuer and scheme again before signing. The peer must independently allow the issuer signature and the ML-DSA proof. Neither choice changes the negotiated key exchange.

### 3.8 Local recovery and the limits of a saved minimum

The experimental peers can retain a [local CRL minimum](../audit/armor-roadmap-validation.md#local-crl-state-across-restarts) on Linux. Use one trusted private directory for one issuing certificate and its complete direct CRL. A client and server that use the same issuer can use the directory in succession. The exclusive lock permits only one owner at a time.

1. Bootstrap once with a trusted minimum. On a normal restart, require a valid state record for that issuer. Supply the CRL again and check its signature and validity against the current clock.
2. Persist any higher trusted minimum before opening the supplied CRL. A live refresh also records that a newer list is required. If the process stops there, the next owner must finish the refresh.
3. On ordinary restart, accept a repeated number only when the authenticated TBSCertList is identical. For a newer number, require both update times to stay the same or advance. Publish the new decision to storage before making a credential available, including when the decision withdraws that credential.
4. Recover a damaged or missing record from an independently trusted minimum and the current issuer list. A CA replacement needs a new trust decision and separate state. Never bootstrap automatically in response to a load error.

**Restoring a machine.** A checksum detects accidental changes. A consistent old backup can still contain an out-of-date issuer decision. Have a trusted supervisor [retain the exact issuer record independently](../audit/armor-roadmap-validation.md#restoring-an-issuer-checkpoint) and supply it before starting a restored peer. Keep the larger of the two minimum numbers, the newest compatible signed-list history and any outstanding requirement for a strictly newer list. The peer still needs a freshly checked signed CRL before it can serve.

For a mixed listener, supply both issuer records together. Validate both against the configured issuing certificates before writing either one. Save both reconciled minima before reading the first candidate list. Keep the independent copies available across failures. A pair of filesystem writes can leave one directory updated if the second write fails.

The [supervisor checkpoint](../audit/armor-roadmap-validation.md#supervisor-checkpoint-retention)
keeps the issuer decision in a second private directory. Capture the
source record after a confirmed exit, including a failed activation.
A failed read can still have raised the required minimum. Reconcile
before replacing any local data. A missing or damaged source must
stop ordinary capture. Recover separately using the newest trusted
record and signed list.

With [live issuer retention](../audit/armor-roadmap-validation.md#live-issuer-retention),
the experimental Linux signer waits for a second process to save each
decision before updating the primary store. This covers the interval
before offline capture. A lost acknowledgement can leave the second
store ahead. Reconcile all available trusted records on restart, even
after a failed activation. Keep pending and revoking decisions in force
until a verified list permits service.

Both local copies can still roll back together. Verify independent storage, authenticated
distribution and coordination between hosts before using this model
with managed credentials. The local trial serializes ownership.

### 3.9 One listener with two identities

The experimental server pairs an ML-DSA-44, -65 or -87 credential with Ed25519 for the same DNS name. The provider receives the validated proof list and the effective certificate signature list separately. The latter defaults to the proof list only when the client omits `signature_algorithms_cert`. This follows [RFC 9846 §4.3.3](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.3) and the [server certificate selection rules](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.1.2).

1. Validate both credentials before listening. Accept only a matching server key and an authenticated leaf under each configured issuer. For Ed25519, require absent algorithm parameters and the seed-only encoding described in [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410.html#section-7).
2. For each new connection, apply the [configured preference](../../tools/armor_mixed_selection.zig) to the identities whose proof and certificate signatures the client accepts. A `require` policy considers exactly one identity. A `prefer` policy can choose the other eligible identity at this step.
3. Pin that registry, generation, proof and issuer for the handshake. A retry, signing failure or withdrawal cannot switch the connection to another credential. Recheck the selected key and proof before transmitting CertificateVerify.
4. Test [both issuer assignments](../audit/armor-roadmap-validation.md#mixed-server-credentials). Use both [classical and ML-DSA issuers](../audit/armor-roadmap-validation.md#direct-ml-dsa-issuers) for the two leaf types. An accepted ML-DSA proof alone says nothing about the issuer's algorithm or the negotiated key exchange.

On Linux the [two-issuer test](../audit/armor-roadmap-validation.md#separate-revocation-histories-on-a-mixed-listener) keeps a separate CRL minimum for each issuing key. [RFC 5280 §5.2.3](https://www.rfc-editor.org/rfc/rfc5280.html#section-5.2.3) defines the numbering sequence per issuer and scope. Require both lists and both private stores together. A revocation update applies only to the selected registry. It must survive restart without changing the other issuer's record.

Keep this option isolated until there is an operator policy for each service name, renewal of both credentials, managed revocation and transfer of responsibility between processes. The regular Armor API and Onyx Server continue to sign with classical keys.

### 3.10 Handoff with an unfinished handshake

Keep the pending handshake in the original process. For the Linux experiment a trusted supervisor owns one loopback TCP listener. A worker can accept one connection after it has loaded both credentials and reopened both issuer records. The supervisor keeps a reference to the socket and can queue the next connection during the transition.

1. Let the predecessor select a proof and issue HelloRetryRequest. It retains both issuer locks and its own signing permission.
2. Start the successor with the same listening socket. Hold its key input until the predecessor exits. A process attempting early ownership of either record must stop.
3. Finish the pending handshake with its original credential or refuse it after revocation. Never copy an accepted connection, live signing permission, seed or traffic key into the successor.
4. Supply the successor's independently provisioned credentials. Reopen and verify both issuer histories and apply the required lists before accepting from the queue. Stop on an invalid listener, unavailable state or older decision. Keep the socket available for a valid candidate.

The [six handoff cases](../audit/armor-roadmap-validation.md#linux-listener-handoff) serialize access to the signing registries. The supervisor must supply the intended descriptor, port, issuer configuration and trusted state locations. Socket shape and port checks alone cannot authenticate the supervisor. Acceptance for a running Onyx service still requires the daemon's own handoff rules, connection continuity checks and an operator recovery procedure.

The [TLS workers with a separate signer](../audit/armor-roadmap-validation.md#one-listening-socket-across-signer-changes)
share a dedicated nonblocking listener. One worker at a time can accept.
A worker that has closed its listener can continue its handshake while
another worker accepts. The tests cover a held retry, established TLS
traffic during two changes, and recovery of a queued client when a
candidate fails. The mixed worker above requires a blocking listener.

### 3.11 Server keys in a separate process

The [next-major loopback peer](../architecture/crypto.md#experimental-ml-dsa-signing-in-a-separate-process)
now handles a finite stream of up to 65,535 admissions to one Linux
signer, with up to eight simultaneous signing permissions. A trusted supervisor
provides a new local socketpair for each admission.
Only the signer receives the private input from the launcher. A failed
refresh, lost signer or expired permission prevents a pending proof.
An established connection can continue after the signer exits.
The [paired checks](../audit/armor-roadmap-validation.md#process-separated-ml-dsa-server-signing)
cover an interruption after selection, recovery with a new worker and a
missing refresh at an unchanged minimum. [Recovery tests](../../tools/armor_custody_recovery.py)
also restore the signer into a new directory and over an older backup.
Both require a trusted supervisor to retain the latest issuer decision
outside the restored storage.

The [periodic update checks](../audit/armor-roadmap-validation.md#periodic-issuer-updates)
cover list replacement while the signer is idle, withdrawal between
ClientHellos and recovery after an interrupted update. The supervisor
must arrange publication of a strictly newer list before each read.
A failed acquisition stops signing until restart. Select an interval
the issuer can sustain and account for an earlier read on first use
or expiry.

The [deadline tests](../audit/armor-roadmap-validation.md#refresh-read-and-shutdown-deadlines)
exercise two independent limits. An optional read deadline covers one
update through EOF. A separate supervisor grace period starts after
the last result and control channel closure. A stalled publisher left
the issuer decision pending through forced termination. Recovery required
a newer signed list. The original queued client completed TLS on the
same listener. Synchronous storage operations can still delay exit.

Before adopting this design for a service, establish the following.

1. Bind each worker to the intended service, issuer and supervisor
   identity under the deployment's access controls. Define how the
   supervisor obtains, replaces and retires private input.
2. Decide whether the signer can trust the TLS process to supply a
   transcript hash. If independent transcript verification is required,
   the current interface is insufficient.
3. Set service budgets for queueing, signing, storage and shutdown.
   The local supervisor has replaced a signer after 65,535 admissions.
   Verify replacement under live traffic and recovery from unavailable
   storage. Keep live authorizations out of checkpoints. Measure
   signing and queue time separately under concurrent load. The
   [grouped retry exercise](../audit/armor-roadmap-validation.md#one-listening-socket-across-signer-changes)
   times the whole exchange after release of a held retry, and the
   [bounded load exercise](../../tools/armor_custody_service_load.py)
   sustains 64 sequential jobs through a 16-job FIFO while keeping eight
   live retries overlapped on one inherited loopback listener.
4. Exercise issuer rollover, revocation and recovery across hosts with
   independently retained minima. Repeat on the service's target
   platforms before considering an Onyx listener integration.

**Acceptance for sustained service.** Keep the one-connection and
[fixed batch](../audit/armor-roadmap-validation.md#concurrent-tls-workers)
cases as controls. The [supervised admission tests](../audit/armor-roadmap-validation.md#supervised-signer-admission)
use disposable keys, loopback workers and local issuer records.

| Event | Local behavior exercised | Further evidence needed |
| --- | --- | --- |
| One slow connection | Hold one retry while nine other handshakes finish. Measure two fresh clients after eight simultaneous selections. Release eight retries together twice on one listener. Sustain 64 jobs across alternating four-worker cohorts through a bounded 16-job FIFO with eight live retries overlapped. | Measure queueing and latency under sustained traffic on target machines. |
| Cancellation or timeout | Close each endpoint, reuse all eight pin slots repeatedly and complete fresh handshakes after expiry. | Verify scheduling and overload decisions in the production supervisor. |
| Issuer update during traffic | Refresh on the timer and before using expired status. Refuse waiting and new clients after revocation or failed acquisition. Recover the latest issuer history on restart. | Exercise issuer rollover and independent checkpoint recovery across hosts. Verify the managed publication schedule. |
| Loss of the primary issuer record | Retain the pending refresh in a separate process before opening the list. Reopen with an older checkpoint and require a current list. Confirm that a revoked leaf stays withdrawn. | Rehearse independent storage loss, recovery and owner replacement on the target systems. |
| Issuer key change | [Keep one listener](../audit/armor-roadmap-validation.md#one-listening-socket-across-signer-changes) while B serves a queued client and A completes or refuses a pinned retry. Keep established connections active through the return to an eligible A credential. | Verify distribution and retirement of managed anchors. Repeat changeover with the service supervisor and independent checkpoint recovery across hosts. |
| Storage delay | Keep refresh off the registry lock. Cancel or expire other slots during a pending update. [Limit a read and force shutdown](../audit/armor-roadmap-validation.md#refresh-read-and-shutdown-deadlines) without losing the pending decision. | Measure blocking storage and recovery on target hosts. Escalate unconfirmed exit without starting a replacement. |
| Supervisor or signer loss | Drain retries after closing admission. Preserve a queued connection when a signer exits before accept. A lost worker cannot return its accepted stream to the queue. | Verify continuity and crash recovery with the actual supervisor and live listener. Define how to retire established connections after a credential withdrawal. |

## 4. Certificate operations, privacy and trust signals

### 4.1 Automated issuance and continuity

**Local implementation.** The server can load a default identity and SNI material, install ECH configuration, rotate delegated credentials in memory and respond to ACME TLS-ALPN-01, HTTP-01 and DNS-01 challenges. The [local CA rehearsal](../audit/armor-roadmap-validation.md#local-ca-rehearsal) records exactly which profiles were exercised. See [configuration details](../reference/config.md).

| Work | Required evidence before adoption |
| --- | --- |
| Issuance | Run staging issuance, renewal, account recovery and key replacement for each supported challenge. Test repeated issuance with the same identity and with a new leaf key. Confirm signed material matches the intended name and purpose. |
| ACME validation | With a live challenge, the temporary cert is selected only for the exact name and ALPN. Client auth, early data, tickets and delegated credentials are absent. Without a challenge, ordinary ALPN rules apply. Test a validator limited to classical groups before moving any endpoint to hybrid-only. |
| Renewal scheduling | The [opt-in scheduler](../reference/config.md#renewal-information) uses [RFC 9773](https://www.rfc-editor.org/rfc/rfc9773.html) windows, per-leaf randomized appointments and bounded polling. Preserve local renewal deadlines. Repeat the [issuer rehearsal](../audit/armor-roadmap-validation.md#ml-dsa-issuance-and-renewal-information) against the staging CA, including time-source loss and simultaneous node restarts. |
| Activation | Build and validate a complete candidate generation before swapping. Old borrowers finish with coherent material. Keep a matching currently valid credential available on every unsuccessful activation. |
| Delegated credentials | Follow [RFC 9345](https://datatracker.ietf.org/doc/rfc9345/). Test leaf authorization, expiry, rotation, credential replacement and recovery after process restart. Keep strict ML-DSA proof incompatible until a matching delegated profile is supported. |
| Revocation | Keep the [caller-specific OCSP, Must-Staple and CRL rules](../audit/armor-roadmap-validation.md#revocation-and-transparency-by-caller) current. Test valid, revoked, stale, unavailable, unauthorized responder and uncertain-time cases. Distinguish an indeterminate status from positive good status. |
| CT | Record pinned log set, source, validity and update ownership. The [TLS and HTTPS clients](../architecture/crypto.md#pinned-ct-v2-timestamps) check independent RFC 6962 and RFC 9162 timestamp policies. [Three-carrier tests](../audit/armor-roadmap-validation.md#ct-v2-timestamp-verification) require distinct pinned logs. [Signed updates](../architecture/crypto.md#signed-ct-log-lists) cover replacement, withdrawal and saved version floors. The [offline monitor](../architecture/crypto.md#offline-log-monitoring) checks inclusion and consistency for a single observed history. Assign authority custody, external checkpoint storage, distribution, monitoring and incident response before operational use. |
| Recovery drills | [Two local daemons](../audit/armor-roadmap-validation.md#certificate-rollback-on-two-local-daemons) retained active IRC connections through a missing key, expired replacement, issuer change, rollback and reapplication. Both roots were already trusted. Verify trust distribution, the external alert destination and live two-node recovery separately. |

**Managed CT rollout.** Provision a list authority independently of the
service it covers. Start with the [offline CLI](../reference/armor-cli.md#verify-a-signed-ct-log-list).
Choose a supervisor to serialize updates and retain the current decision
outside normal machine backups. A failed write suspends the managed
store until reconciliation. Test an authorized withdrawal and a successor
list before requiring CT on outbound traffic. Keep signed heads for each
log and compare new observations against that history. The local
[Linux exercise](../audit/armor-roadmap-validation.md#offline-ct-tree-checks)
covers this sequence for one observer. The [authority replacement
procedure](../audit/armor-roadmap-validation.md#replacing-a-ct-list-authority)
keeps the policy and its expiry fixed through a signing key change.
Operators still need a distribution channel, an independent witness and
an escalation procedure for a missed inclusion deadline or inconsistent
history.

### 4.2 Encrypted Client Hello

ECH protects a different part of the connection from key establishment. [The ECH implementation](../../src/crypto/ech_seal.zig) identifies its HPKE suite independently from the TLS key share. A hybrid TLS connection can still use X25519 HPKE for ECH. Include the privacy mechanism explicitly in any long-term confidentiality claim.

**Local implementation.** The [client driver contract](../architecture/crypto.md#negotiation-and-trust-policy) separates an authenticated rejection from a usable session. A required ECH offer cannot silently send the private name in a normal ClientHello. With `-ech file` the caller refreshes the file and decides whether to reconnect. The [caller-owned ECH helper](../architecture/crypto.md#required-ech-with-an-authenticated-service-binding) consumes an authenticated binding, checks its original service and expiry and permits one fresh connection to the pinned destination after a verified rejection. The application must still authenticate the binding and establish each transport. The [service selector](../architecture/crypto.md#selecting-a-destination-from-dns-service-bindings) accepts authenticated SVCB or HTTPS records, including bounded alias paths, and pins a live endpoint. The [DoT client](../reference/armor-cli.md#discover-ech-through-a-trusted-resolver) obtains a fresh binding from an explicitly trusted validating resolver. It checks AD at every step and permits one pinned retry. The [local exercise](../audit/armor-roadmap-validation.md#ech-discovery-over-a-trusted-resolver) covers delayed expiry, publication changes, credential reload and withdrawal. Real zone signing, DNSSEC validation at the resolver and publication remain operator responsibilities.

**Local rotation.** The [daemon reload test](../audit/armor-roadmap-validation.md#ech-reload-on-a-running-daemon) changes the ECH keys and the public and private certificates while keeping two IRC connections active. With `--with-dot`, a third client obtains its initial configuration from the resolver and stays connected across all four changes. An inconsistent TLS candidate leaves the previous credentials and retry list in service. Check publication lifetime separately before retiring the old key.

1. Map outer/inner construction, compression, padding, GREASE, copied extensions, transcript handling and acceptance confirmation to the final [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.html).
2. Exercise old and new configuration IDs during overlap, a direct handshake, a retry, a declined offer, an optional GREASE offer and a server with no ECH configuration. Confirm ordinary connections receive no retry list.
3. Integrate the authenticated resolver and rehearse publication, expiry and replacement of [DNS service bindings](https://www.rfc-editor.org/rfc/rfc9848.html) across alias and address changes. Preserve the original service identity and bound retry attempts. Never silently expose a protected private name when ECH is required.
4. Cross-test ECH with client group restrictions, custom certificate schemes, strict proof requirements and differing outer and inner ALPN. Record unsupported combinations explicitly, particularly tickets and early data.
5. Audit logging and support bundles for private server names, client certificate subjects, full fingerprints and stable account identifiers. Prefer bounded outcome counters.
6. Track standardized and interoperable PQ HPKE profiles separately. Require end-to-end DNS, key distribution, rotation and peer evidence before enabling any new suite.

## 5. Performance, resource accounting and transport interoperability

### 5.1 Measure the entire connection

The [sample size table](../audit/armor-post-quantum-2026-12-20.md#size-measurements) separates issuer cost from proof cost. For the ML-DSA-65 issuer and leaf, the estimated minimum Certificate and CertificateVerify messages total 8,915 bytes. The corresponding Ed25519 example uses 479 bytes. First measure the actual wire behavior. A smaller DER chain, additional key share and extra round trip can have different effects.

| Dimension | Collect | Compare |
| --- | --- | --- |
| CPU | Handshake CPU time by phase, signing or verification time, allocations, scheduler delay | Classical control, hybrid plus classical proof, hybrid plus PQ proof, full and resumed |
| Memory | Peak retained bytes before authentication, handshake buffers, owned keys, trust material and post-handshake steady state | Single connection and realistic concurrent arrival rates, small and long chains |
| Wire | ClientHello, first server flight, total bytes, records, packets, retries, certificate compression ratio | TCP IPv4/IPv6, ECH on/off, ALPN, status data, one and multiple intermediates |
| Latency | Median, p95 and p99 time to verified handshake and first successful application message | Local, shaped low-bandwidth and high-latency paths, mobile-like packet loss, cold and warm trust stores |
| Reliability | Success, rejection by reason, retries, timeouts, allocation failures, expiry and rotation errors | Client version, transport, platform and configured profile using bounded dimensions |
| Lifecycle | Time to retire superseded credential material, outstanding borrowers and handoff pause | Normal renewal, reload, renewal during HRR, certificate expiry, two sequential upgrades |

Define a repeatable environment first. Pin CPU architecture, OS, Zig mode, peer build, fixture manifest and record limits. Run warmups and repeated trials with a fixed workload, report sample counts, and keep the machine free of unrelated builds during timing. Choose quantitative limits from agreed service objectives and a measured baseline. A passing functional run is insufficient performance evidence.

The [first two flights](../audit/armor-roadmap-validation.md#measuring-the-first-two-flights) now have a reproducible comparison with and without a zlib offer, including delay and a 1 Mbit/s rate. The [daemon baseline](../audit/armor-roadmap-validation.md#daemon-memory-and-first-irc-response) measures verified TLS, IRC registration and first PONG separately from resident memory under concurrent arrival. In a [separate peer test](../audit/armor-roadmap-validation.md#compressed-ml-dsa-server-proofs), all nine single-name ML-DSA comparisons grew by 21 server bytes with compression. Keep the sender's size check. The [controlled-loss trial](../audit/armor-roadmap-validation.md#first-irc-response-under-controlled-loss) measures verified TLS and the first IRC PONG separately from startup. Keep the short and five-certificate chains in the comparison. Repeat on an idle host and on representative service paths before setting latency budgets.

### 5.2 Bounded records and chain handling

- Test negotiated receive limits including 64, an intermediate size and the maximum. Independently vary the size advertised by each direction. Include a handshake header split across records, a certificate split across many records and post-handshake messages sharing a record.
- Exercise TLS 1.3 certificate compression only when negotiated. Keep the present zlib path bounded. Check the declared uncompressed size, actual output, transcript and cleanup on cancellation. Add Brotli or Zstandard only with pure-Zig support and measured benefit on representative chains.
- Measure per-connection memory for pre-authentication input, retained certificate chains, temporary decompression, stored peer keys and queued writes. Use the [size limits by owner](../audit/armor-roadmap-validation.md#certificate-and-handshake-size-limits) to distinguish the message being reassembled from the receive buffer. Demonstrate the interaction between the record-count limit and a legal large credential before adjusting either.
- Report the maximum credential material that completes under each advertised receive limit. Include client-auth flights, compression, status extensions, certificate requests and multiple signatures. Measure memory under constrained allocators. Avoid multiplying default buffers across every idle IRC connection.
- Preserve transcript semantics when sending compressed certificates or using HRR. Check independently verified handshakes on either side of the size at which compression stops paying for its own overhead.

### 5.3 QUIC and WebTransport

QUIC uses the TLS handshake but supplies transport protection, reassembly and key phases itself. Treat the TCP and QUIC evidence as separate rows. A negotiated TLS group in an IRC counter says nothing about a QUIC connection.

| Work | Status | Acceptance |
| --- | --- | --- |
| Q1. Project allowed groups | Landed | An ordered TLS policy maps to the supported QUIC subset. A hybrid-only list maps to one group and an enabled listener with no possible group is refused. |
| Q2. Observe the group independently | Implemented | The listener records full and resumed handshakes separately and skips inherited established connections. Neither path increments the TCP series. |
| Q3. Prove CRYPTO stream continuity | Local checks | The [hybrid client](../audit/armor-roadmap-validation.md#quic-server-authentication-and-recovery) recovers dropped and reordered traffic in both directions. Two chain profiles carried 3,232 and up to 7,708 bytes of certificate DER. Both connections delivered request and response bytes with FIN. |
| Q4. Validate address and byte limits | Local checks | The larger chain used 10,682 of 11,100 permitted bytes before address validation, including dropped output. Check the budget on every send under [RFC 9000 §8.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1). [OpenSSL and curl](../audit/armor-roadmap-validation.md#independent-quic-peers-on-loopback) verified the ML-DSA issuer path through a real loopback listener, including with Retry. |
| Q5. Prove ticket handling and packet key updates | Local checks | The hybrid resumption test checks SHA-384, absence of early data, acknowledgment of the new key phase and byte-exact stream delivery. |
| Q6. Verify a real application | Two local peers | Chromium and [webtransport-go v0.7.0](../audit/armor-roadmap-validation.md#webtransport-client-compatibility) exchanged IRC messages. A newer Go client did not advertise the expected setting. [HTTP/3 checks](../audit/armor-roadmap-validation.md#http3-transfer-progress) cover transfers, multiplexing and Retry. |
| Q7. End a rejected handshake | Local checks | [Peer-observed closes](../audit/armor-roadmap-validation.md#closing-a-rejected-handshake) cover incompatible proof, DNS identity, Must-Staple and connection ID checks. The UDP listener releases rejected connections without counting a successful negotiation. |
| Q8. Authenticate the endpoint separately from its issuer | Local checks | The [independent server](../audit/armor-roadmap-validation.md#quic-endpoint-proof-interoperability) exercised all six client proof choices with both Ed25519 and ML-DSA-65 issuers. An explicit issuer list also accepted ECDSA and RSA-PSS issuers and a two-link ECDSA/ML-DSA path. Wrong names and mismatched issuer policies stopped the handshake before application keys. |
| Q9. Verify certificate status | Local checks | [Stapled OCSP](../audit/armor-roadmap-validation.md#ocsp-for-verified-quic-clients) checks the leaf under the selected issuer, including ML-DSA signatures. The default offer stays unchanged. |
| Q10. Recover delayed, large flights | Local checks | [Direct and Retry measurements](../audit/armor-roadmap-validation.md#delayed-quic-handshake-recovery) cover 90 ms simulated round-trip propagation, rate limits in both directions and loss of the first coalesced server flight. |

**Client trust.** The [verified QUIC client](../architecture/crypto.md#verified-quic-connections) takes explicit CA certificates, a DNS reference name, a verification time and an issuer policy. Choose the proof list separately. A custom issuer list permits its members on any verified link. It can admit fully classical chains. Keep `.mldsa_only` for a requirement that every link below the anchor use ML-DSA. The default proof is Ed25519. The other choices are ECDSA P-256, RSA-PSS-RSAE with SHA-256, and ML-DSA-44, -65 and -87. A strict connection requires a fresh certificate and refuses a supplied session and early data. The default loopback client has no trust anchors or name check. Set `require_hybrid_kex` to restrict the connection to X25519MLKEM768.

Keep the fresh-proof requirement intact when testing ticket renewal. An authenticated resumption profile would need separate rules for binding the previous identity, trust policy and lifetime. Extend the loopback loss cases to measured mobile network conditions. Keep testing the existing listener with a browser and an independent HTTP/3 client.

The [browser WebTransport test](../../tools/quic_interop_browser.sh) can run with
`ONYX_SMOKE_HYBRID_ONLY=1`. It installs a one-group policy on the test
listener and checks stream and datagram echoes. It uses a temporary classical
identity and a loopback bridge. The [daemon handoff check](../audit/armor-roadmap-validation.md#hybrid-webtransport-across-two-linux-upgrades)
measures UDP traffic and distinguishes a live stream from a fresh handshake
across two actual process replacements.

Use the existing [QUIC harness](../../tools/quic_interop.sh) and [browser harness](../../tools/quic_interop_browser.sh) when their peers are available. Ensure the selected harness actually exercises the policy under test. Do not count an unavailable browser or unsupported group as an interop pass.

## 6. Verification plan for Armor

### Coverage by peer and purpose

| Test family | Existing entry point | Next increment |
| --- | --- | --- |
| Combined local peers | [Fixed peer suite](../audit/armor-roadmap-validation.md#local-peer-suite) | Check the JSON status and all thirteen scenarios plus source and binary stability. Keep platform and live-service checks separate. |
| Signed log policy | [List verification, restart and proof fixtures](../audit/armor-roadmap-validation.md#signed-ct-log-updates) | The [Linux authority change](../audit/armor-roadmap-validation.md#replacing-a-ct-list-authority) requires an independently retained record and preserves the last policy. Repeat recovery and pin distribution across hosts. Keep proof collection outside the handshake. |
| Independent primitive vectors | `zig build test-tls` | Record exact provenance, parameter coverage and positive/negative counts separately for each primitive. Include verification in both optimization modes. |
| TLS engine loopback | `zig build test-tls` | Require policy assertions at handshake completion, after HRR, resumed with a fresh group, and under failure or allocation cancellation. |
| First IRC response under loss | [Isolated Linux timing probe](../../tools/armor_daemon_netem.py) | Preserve fixed trial counts. Require packet movement and actual loss evidence, and compare the two profile reports only when versions and settings match. |
| Concurrent engine memory | [Socketless memory probe](../../tools/armor_handshake_memory.zig) | [Short-chain](../audit/armor-roadmap-validation.md#concurrent-handshake-memory) and [long-chain measurements](../audit/armor-roadmap-validation.md#long-certificate-chains) cover one, four and eight live pairs. The [daemon measurement](../../tools/armor_daemon_measure.py) uses the same concurrency levels with [one and five certificates](../audit/armor-roadmap-validation.md#daemon-comparison-with-a-five-certificate-chain). Repeat with representative arrival rates and network conditions. |
| Second TCP hybrid group | `python3 -B tools/armor_p256_hybrid_interop.py zig-out/bin/armor --mldsa-peer` | Check both roles, retries, disjoint offers, verified application traffic and strict peer credentials. Keep the [daemon profile](../guide/tls.md#requiring-hybrid-key-exchange) unchanged. |
| First-flight comparison | `python3 -B tools/armor_flight_measure.py zig-out/bin/armor` | See [the measured cases](../audit/armor-roadmap-validation.md#first-flight-over-loopback). Repeat with the same peer versions and workload before comparing results. |
| Client ticket interoperability | `python3 -B tools/armor_resume_interop.py` | The [OpenSSL check](../audit/armor-roadmap-validation.md#full-and-resumed-traffic) uses a real ticket and in-memory storage. [Engine rotation](../audit/armor-roadmap-validation.md#ticket-renewal-across-two-key-changes) exercises two key changes. Repeat with a production supervisor. |
| CLI behavior | `zig build test-cli` | Stable command help, invalid combinations, DNS checks, trust roots, JSON and text output, exit status and clean shutdown. |
| Post-quantum peer | [OpenSSL](../../tools/armor_pq_interop.py), [Go](../../tools/armor_go_pq_interop.py) and [two-certificate chains](../../tools/armor_pq_compression_interop.py) | Both TCP roles now have [a second TLS peer](../audit/armor-roadmap-validation.md#go-tls-peer). Keep the [record-version regression](../audit/armor-roadmap-validation.md#record-version-on-a-retry) and distinguish offered compression from actual transmission. |
| Experimental ML-DSA signing | [Credential rotation](../../tools/armor_mldsa_rotation_interop.py), [server handshakes](../../tools/armor_mldsa_server_interop.py), [mixed identities](../../tools/armor_mixed_interop.py), [mutual TLS](../../tools/armor_mldsa_client_interop.py), [P-256 issuers](../../tools/armor_mldsa_issuer_interop.py), [ML-DSA issuers and lists](../../tools/armor_pq_issuer_interop.py), [issuer revocation](../../tools/armor_mldsa_crl_interop.py), [local recovery](../../tools/armor_mldsa_state_restart.py), [checkpoint recovery](../../tools/armor_mldsa_recovery_interop.py) and [Linux listener handoff](../../tools/armor_mixed_handoff.py) | Repeat with a managed issuer and a production supervisor that retains the latest issuer decisions across hosts. |
| Separate signing process | [Linux custody exercises](../audit/armor-roadmap-validation.md#process-separated-ml-dsa-server-signing), [supervised admission](../audit/armor-roadmap-validation.md#supervised-signer-admission) and [bounded load](../../tools/armor_custody_service_load.py) | Verify one selection across HRR, [periodic issuer updates](../audit/armor-roadmap-validation.md#periodic-issuer-updates), [issuer rollover](../audit/armor-roadmap-validation.md#issuer-rollover-and-client-trust), cancellation, deadline expiry, 64-job cohort turnover and restart with the retained issuer history. Repeat under a managed supervisor with storage and signing delays. |
| QUIC client proof policy | [Six endpoint schemes and five issuer profiles](../../tools/armor_quic_proof_interop.py) and [all twelve issuer vectors](../../tools/armor_quic_issuers_interop.py) | Check the certificate offer separately from the chosen path. Require a verified stream and refusals when either link of a mixed path loses authorization. |
| OCSP requests and responses | [OpenSSL vectors](../../tools/armor_quic_status_interop.py) and [Armor verification](../../tools/armor_quic_status.zig) | Match the complete request against the reference encoder. Check the issuer name in the leaf, the selected key, the signer identity and authorization, status and expiry. |
| Long chains with asymmetric limits | [Record and allocator measurements](../audit/armor-roadmap-validation.md#asymmetric-tls-record-limits) | Verify both directions across 18 combinations of limit and handshake mode. |
| TLS certificate status | [OpenSSL TCP peer](../../tools/armor_tls_status_interop.py) and [CLI replay](../audit/armor-roadmap-validation.md#ocsp-request-encoding-and-cli-verification) | Check the exact request and delivered staple, validity boundaries, issuer scheme, application bytes and refusal reason. Record when the peer suppresses a mismatched response. |
| Delegated stapling and CRLs | [TCP status matrix](../audit/armor-roadmap-validation.md#delegated-ocsp-and-caller-supplied-revocation-lists) | Check responder identity, authorization, expiry, serial and the exact CRL window. |
| QUIC chain and Retry | [Socketless loss and trust checks](../../tools/armor_quic_pq_interop.py) and [OpenSSL and curl loopback peers](../../tools/armor_quic_pq_peers.py) | Retain exact issuer IDs, three-times accounting, direct and Retry handshakes, and verified application delivery after datagram loss. |
| ECH peer | `python3 -B tools/armor_ech_interop.py zig-out/bin/armor --openssl /path/to/openssl` | [Rotation checks](../audit/armor-roadmap-validation.md#rotating-ech-keys) cover overlap, withdrawal and a new connection with the replacement list. Verify publication lifetime and refresh with an authenticated DNS provider. |
| Required ECH binding | [Client and OpenSSL driver](../audit/armor-roadmap-validation.md#connecting-with-an-authenticated-ech-binding) | Prove that only the verified replacement from this connection can initiate the one permitted fresh attempt to the same endpoint. |
| Authenticated ECH discovery | [DoT peer](../../tools/armor_ech_dot_interop.py) with OpenSSL 4.1.1 | Require direct and retried ECH, service and address freshness, refusal before dialing when resolver evidence is missing and no private-name fallback. |
| ECH and signed CT | [Two-log retry test](../../tools/armor_ech_dot_ct_interop.py) | Require both timestamps again on the second connection. Compare a one-log refusal with the two-log control and check expiry during a delayed handshake. |
| ECH and SNI reload | `python3 -B tools/armor_ech_reload.py --with-dot` after `zig build install` | Check old and new trust roots, conflicting credentials, overlap, key retirement and removal while the original connections remain usable. |
| Client certificate replacement | [Local account and attachment test](../../tools/armor_cert_replace_attach.py) | Verify fresh SASL EXTERNAL outcomes and uninterrupted, exact-once delivery to the two existing clients. |
| Onyx daemon peer | `ONYX_INTEROP_STRICT=1 bash tools/openssl_interop.sh zig-out/bin/onyx-server` | Keep default ALPN refusal and compatibility opt-out distinct. Assert the IRC application result and exact failure reason. |
| Independent conformance | [Pinned BoGo harness](../../tools/bogo.sh) | Reproduce the versioned baseline, classify each skip and record any supported profile changes. Never promote a historical count into new evidence. |
| Browser | [Browser TLS smoke](../../tools/browser_tls_smoke.py) | Verify WSS registration, group and the absence of a CertificateRequest, including after an IRC client-auth configuration change. |
| Release matrix | [Project test guide](../guide/testing.md) | Complete the native suite, release-safe critical paths, repeatable package build and required multi-node checks on the same source state. |

### Minimal matrix for every policy change

Each entry includes the initiating role, explicit trust source, peer version, expected ALPN, expected group, expected signature or absence, resume flag, application outcome and exact reason on failure.

| Case | Expected result |
| --- | --- |
| Default TLS 1.3 peer supporting all groups | Hybrid wins among supplied shares. Record the selected suite separately. |
| Default listener and X25519-only peer | Classical exchange succeeds on the compatibility profile. |
| Required hybrid and X25519-only peer | Group negotiation fails before application data. |
| Required hybrid, no initial share, supported hybrid group | Exactly one permitted retry completes under the same policy. |
| Enabled ALPN and unrelated names | Fatal alert 120 on both TLS versions. Missing ALPN still works. |
| Required ML-DSA proof and classical leaf | Connection fails even with a trusted issuer and hybrid group. |
| Required ML-DSA proof and classical issuer | Accept a valid ML-DSA leaf with verified name and chain under the mixed-issuer profile. |
| Missing trust anchor, wrong service name, expired identity | Reject the connection even if the peer supports the required group and proof. |
| Optional client proof enabled and declined | TLS may complete. No new certificate fingerprint or authenticated account is inferred. |
| Optional client proof presented | Bind exactly the verified leaf. Check account policy independently. |
| Ticket, ECH, HRR, DC or RPK | Accept only combinations supported by the documented profile. Unavailable evidence remains absent. |
| Handshake after key or policy rotation | The new connection obeys current settings. Existing accepted connections retain their original state. |

## 7. Onyx Server integration after the Armor checks

### 7.1 Effective policies by service

| Service | Controls or existing boundary | Next evidence |
| --- | --- | --- |
| Implicit IRC TLS | TLS 1.3 preferred, optional TLS 1.2, hybrid-only startup policy, ALPN `irc`, optional CertFP possession proof | Verify registration, authentication, redaction and ticket rotation with the actual client population. |
| Secure WebSocket | Same TLS group restriction, HTTP/1.1 selection when enabled, no browser certificate request on either TLS version | Browser WSS registration, subprotocol, PING/PONG and negotiated group under both default and hybrid-only profiles. |
| WebTransport | QUIC policy uses the supported group subset. Early data is independently gated. | [Browser IRC on the daemon](../audit/armor-roadmap-validation.md#hybrid-webtransport-across-two-linux-upgrades) held through two upgrades with UDP and metrics checks. Repeat on the intended fleet with independent browser versions. |
| History HTTPS | The [listener transfer test](../audit/armor-roadmap-validation.md#history-https-listener-transfer) verifies unchanged-policy adoption and rejects changes to groups, group order, ALPN handling, certificate and key, or replay-guard presence. | Validate a cross-process handoff on a native Windows host before claiming service continuity. The local test uses one process. Linux has a descriptor import API and no configured history listener upgrade path in the daemon. |
| ACME and TLS-ALPN-01 | Validation identity has a narrowly scoped ALPN and no client-certificate request. | Verify issuance, a scheduled renewal, old challenge withdrawal and a validator's supported groups. |
| Outbound HTTP, ACME, SMTP, feeds, Web Push and revocation | HTTP has per-request minimums. ACME uses TLS 1.3 on both the platform HTTP adapter and the native TLS path. ACME, SMTP and HTTP share a checked verification clock. | Inventory critical destinations, trust stores and required versions. Record successful proof sources separately from application results. |
| STARTTLS and plaintext | Onyx uses separate listeners. A strict TLS policy does not disable plaintext. | Record which listeners are reachable in each deployment. Review explicit operator choices and any external TLS termination independently. |
| Undertow and Mooring | Mesh identity and reusable sessions have their own protocols. | Track mesh key and trust migration independently. Verify exactly-once acceptance and origin preservation through every TLS-related maintenance action. |
| Media and DTLS | Separate protocol, identity pinning and key lifecycle | Plan independent review of DTLS version, SRTP keying, fingerprint distribution and peer support. Exclude these sessions from the TLS adoption denominator. |
| Packages, backups and update trust | Distribution signatures, stored credentials, backup keys and recovery remain separate from network TLS. | Include the toolchain, authenticated update channel, recovery tooling and offline roots in the organizational crypto inventory. |

### 7.2 Configuration choices

Merge snippets into existing settings. They leave certificate paths, listening addresses, authentication, plaintext exposure and service-specific trust to the operator.

**Public compatibility with protocol selection enforced**

```toml
[tls]
enable_tls12 = false
groups = ["X25519MLKEM768", "x25519", "secp256r1"]
strict_alpn = true
early_data_max_size = 0
```

**Managed endpoints requiring fresh hybrid exchange**

```toml
[tls]
require_hybrid_kex = true
enable_tls12 = false
strict_alpn = true
early_data_max_size = 0

[webtransport]
early_data = false
```

Remove a previous multi-group list when selecting this second profile. The optional explicit singleton `groups = ["X25519MLKEM768"]` is also valid. A compatible TLS 1.3 ticket may resume with a fresh hybrid exchange. Require a full handshake when the application needs a fresh certificate proof.

**Optional ML-DSA client proof on IRC**

```toml
[tls]
request_client_cert = true
allow_mldsa_client_cert = true
```

This is an addition to one of the preceding configurations. Enrollment is separate. An unregistered client certificate must not confer an account or administrative role. If a service requires a certificate for every connection, the optional CertFP mode alone cannot implement that contract.

**Managed Armor client**

```sh
armor s_client -connect localhost:4433 -servername localhost -CAfile ca.pem \
  -groups X25519MLKEM768 -require-mldsa -brief
```

Use this combination only with a server capable of signing the live handshake with an ML-DSA X.509 identity. The current Onyx Server is suitable for testing the group restriction alone. The [interop harness](../../tools/armor_pq_interop.py) provides a signing peer for both controls.

### 7.3 Telemetry and operator decisions

The two TCP group series count completed TLS 1.3 handshakes at different stages of the ticket lifecycle. Keep the panels separate as well as combined. The following query gives the fraction of observed TLS 1.3 exchanges that negotiated the hybrid group. Display no data when the denominator is zero. Choose a window with enough traffic and scope the query to the relevant deployment.

```promql
sum(rate({__name__=`"onyx_tls_(resumed_)?handshake_group_total",group="x25519mlkem768"}[30m]))
/
sum(rate({__name__=`"onyx_tls_(resumed_)?handshake_group_total"}[30m]))
```

A high success share can coexist with many rejected clients. Inspect these independent signals in the same interval.

```promql
sum by (reason) (rate(onyx_tls_handshake_failures_total[30m]))
sum by (version) (rate(onyx_tls_handshakes_total[30m]))
sum by (result) (rate(onyx_tls_early_data_total[30m]))
```

Run each line separately. Connect failures to application registration rates and observed latency. Include attempts that never reach Finished in the operational report, outside the successful-handshake denominator.

- A rise in `no_shared_group` during a hybrid-only canary calls for a client compatibility review. Check whether configured legacy clients have a supported update path.
- A rise in `no_application_protocol` calls for inspecting configured protocol lists and client offers. Correct the client or listener. Record any temporary use of `strict_alpn = false` and a removal condition.
- Any completed classical group on a confirmed strict listener requires immediate investigation of the deployed policy and counter scope. Check version, node, process generation and whether the time window spans a rollout before drawing conclusions.
- Any accepted 0-RTT on the strict profile is a stop condition. Separate TCP and QUIC metrics, and distinguish tickets issued before the change.
- A missing signer on resumption is expected. A missing signer following a successful strict full client handshake is a correctness failure.
- Avoid SNI, literal certificate identities, fingerprints, addresses, usernames and ticket IDs in metric labels. Introduce only finite enumerations with explicit unknown values.

For QUIC use `onyx_quic_handshake_group_total` and `onyx_quic_resumed_handshake_group_total` with the fixed `group` values `x25519mlkem768` and `x25519`. Keep their denominator separate from TCP. A restored connection must never count as another handshake.

For authenticated outbound TLS 1.3 use `onyx_tls_outbound_handshakes_total`. The fixed service names are `http`, `acme` and `smtp`. The proof categories match the [session report](../architecture/crypto.md#tls-client-session-information). A proof category identifies how TLS authenticated the peer. It does not identify the signature algorithm or count successful HTTP or SMTP operations. These process counters exclude unverified, failed and TLS 1.2 handshakes.

```promql
sum by (service, proof_source) (rate(onyx_tls_outbound_handshakes_total[30m]))
```

### 7.4 Upgrades and operational continuity

The new settings are startup policy. Re-reading certificate files is a different operation. Validate a prospective configuration with `onyx-server --check-config` and review changes against the active file. Keep the intended profile explicit through upgrades and any downgrade to a binary that predates these keys.

**QUIC handoff condition.** The current Helix snapshot carries the stream's highest sent offset. It cannot express a separate retransmission position or an unsent probe that a timeout has scheduled. Capture returns `RetryPending` for either condition. Keep the current process serving, let the retransmission or probe drain and retry the upgrade. Normal capture preserves the existing format. The [QUIC connection tests](../../src/proto/quic_conn.zig) compare the next packet byte for byte after that drain.

**Upgrading a previous QUIC sender.** Check the predecessor's flow-control accounting during preflight. Builds that charged retransmissions twice can export a connection total above the sum of stream high-water marks even after all traffic is acknowledged. For example, sending eight bytes twice can produce a total of sixteen against a stream offset of eight. Such a snapshot fails validation. Waiting for retransmission to drain cannot repair this discrepancy. Leave that process serving the affected connections until they finish or arrange an authorized maintenance window. Never edit the snapshot, reset its credit or discard an attachment to force an upgrade.

1. Record the existing listener policy, group distribution, ticket behavior, active offload modes and attachment counts without storing secrets. Identify policy changes that affect inherited listener digests.
2. Rehearse an unchanged-policy handoff first. Keep the same physical connections, export state, record owner and sequence, application session tokens, channel membership and delivery order. An adopted session contributes no fresh TLS negotiation.
3. Repeat with an in-flight credential replacement, outbound control record, deferred kTLS transition, pending application bytes and an active WebTransport connection. Identify unsupported handoff states and verify refusal before committing the new process.
4. Compare history HTTPS material, group order, ALPN mode and replay-guard custody at the candidate. Reject missing or inconsistent state. A stricter default can be an intentional change even when the TOML file is unchanged.
5. Exercise a second sequential upgrade and a migration between nodes. Verify each attached client receives each accepted message once, the signed origin remains unchanged and prior local session tokens remain valid according to their envelope rules.
6. Rotate a ticket key and TLS credential in separate exercises. Confirm safe retirement of old references, correct use of current versus previous keys and predictable behavior for reconnecting clients.
7. Measure newly negotiated sessions independently from long-lived inherited traffic. A policy switch does not retroactively rekey existing connections. Plan an orderly retirement window if a deadline requires every connection to have the new property.

## Release and rollback

### Before release

| Gate | Required evidence | Stop condition |
| --- | --- | --- |
| Source identity | Reviewed changes, source revision, compiler and peer versions, relevant feature flags, reproducible build and package provenance | Ambiguous source, unrelated files staged or unreproducible artifact |
| Local correctness | Formatting, diff checks, focused Debug and ReleaseSafe paths, full suite with recorded discovery, execution, skipped tests, leaks and log errors | Any unexpected failure, unexplained coverage loss or skipped required platform |
| Independent peers | Armor CLI, real IRC daemon, browser WSS, WebTransport and a second TLS implementation appropriate to the changed feature | Required group, proof, ALPN, trust or application result absent |
| Performance | Documented baseline and accepted bounds for memory, latency, bandwidth, CPU and handshake success | A resource regression beyond the agreed bound, including during handoff |
| Identity lifecycle | Realistic staging CA issuance, renewal, SNI selection, stale ECH config recovery, revocation outcome, rollback | Credential mismatch, unrecoverable rotation or loss of intended policy |
| Independent review | A fresh reviewer checks policy propagation, handshake state, ownership and compatibility against final code | Unresolved correctness concern |
| Operations | Explicit deployment authorization, per-node preflight, canary and two-node verification using the [mesh checklist](../ops/mesh-metrics-deploy-checklist.md) | Lost attachment, session divergence, duplicate or missing delivery, unsupported handoff or absent rollback path |

### Canary order

1. Reproduce the intended policy locally using disposable keys and non-production clients. Verify the exact error for a mismatched group and ALPN list. Require a successful ordinary IRC registration as the positive control.
2. In staging, establish the baseline with hybrid preferred. Include clients that omit ALPN, clients requiring TLS 1.2, browser WebSockets, clients using CertFP, and outbound services. Test unsupported combinations deliberately and record what the operator sees.
3. Enable mandatory hybrid exchange only for a managed cohort whose clients, update channel and recovery path are known. Confirm that the issuing workflow still renews the serving identity.
4. Enable ML-DSA client proofs separately. Stage enrollment, replacement and withdrawal of one test fingerprint. Verify a client without the certificate cannot obtain that account through CertFP.
5. With explicit authorization, change one node at a time. Preserve the other node as the verified service path. Expand only after the compatibility, resource and delivery evidence meets the release decision.
6. Consider a public hybrid-only default only after counting affected clients and deciding how to support or retire the remaining classical population.

### Reversal procedure

- Keep a known-good signed artifact, the prior configuration and a compatible credential generation under operator control. Confirm the target understands every required protection. An older binary may ignore a new key.
- For an ALPN compatibility problem, correct offered names first. If authorized, temporarily set `strict_alpn = false` without changing trust, exchange or ticket settings. Document the exception and expiry.
- For group incompatibility, determine whether policy permits a classical connection. If it does, restore the approved ordered group list and turn off the hybrid requirement together. If hybrid is mandatory, keep refusal in place and recover the client or its approved endpoint.
- To withdraw client proof support, remove the ML-DSA allowance and apply the relevant account/fingerprint policy. Decide how already authenticated sessions must be treated. Do not infer revocation from a configuration reload.
- Use Helix only when the target can import all mandatory state. On a refused transition keep the current service intact. Follow the approved one-node procedure for any necessary cold maintenance. Never bypass digest or session checks to make a rollback succeed.
- Recheck TLS negotiation, IRC registration, WebSocket and WebTransport behavior, attachment counts, session reusability and mesh delivery after reversal. Retain the decision, measurements and unresolved exceptions.

## Completion criteria

Call an individual profile supported only after it has a defined API, documented configuration, independently verified successes and refusals, bounded resource behavior, operational signals, and a rehearsed recovery path. Report key establishment, endpoint proof, issuer trust and application identity independently.

The immediate milestone is managed hybrid key establishment with independently verified peer signatures. Full post-quantum endpoint authentication also requires a TLS signing implementation, suitable certificate issuance, trust distribution, rollover and compatible clients. The longer program includes every dependent protocol, stored data and recovery system.
