# Armor TLS and post-quantum readiness review

Reviewed on 20 December 2026. The comparison starts at `a0fb65cd`. The implementation and evidence below cover the first two local changes through `26138f14`. The [follow-up validation record](armor-roadmap-validation.md) supersedes the earlier status of issuer policy, record limits, diagnostics, flight measurements and transport tests. It also covers the [fourth TCP group](armor-roadmap-validation.md#p-256-hybrid-interoperability), added after this baseline. This is a local standards, functional correctness and interoperability review. It makes no production, formal assurance, certification or exhaustive defect claim.

**Decision.** Continue offering hybrid key establishment first. Require it on managed endpoints after measuring compatibility. Use ML-DSA peer verification on explicitly configured X.509 paths. Keep server identities classical in this release. The [roadmap](../design/armor-post-quantum-roadmap.md) assigns follow-up work to the Armor library first and daemon integration second.

## What an operator can claim

A TLS connection has several independent properties. A cipher name alone establishes none of the public-key properties below.

| Question | Positive evidence | What remains unknown |
| --- | --- | --- |
| Was the key exchange hybrid? | The completed handshake reports `X25519MLKEM768`. A resumed TCP connection needs a new group observation too. | The certificate signature, issuer trust, account identity and earlier connections. |
| Did the server sign this handshake with ML-DSA? | Armor's strict client completes chain and name checks, verifies the ML-DSA leaf proof, checks Finished and reports the actual scheme. | Whether every issuer used a PQ signature. A PSK-only authentication event supplies no fresh proof. |
| Did a client prove possession of an ML-DSA key? | The TLS 1.3 server requested a certificate and reports a verified ML-DSA scheme after handshake completion. | Who owns the credential. CertFP binds an exact fingerprint to an account separately. |
| Is the certificate path PQ throughout? | Requires a record of each validated signature and a policy for the selected anchor. | The mixed-issuer fixture demonstrates why examining only the leaf key is insufficient. Armor has no new whole-path requirement here. |
| Is the server ready to present its own ML-DSA identity? | No. The TLS signer still accepts Ed25519, ECDSA P-256 and RSA material. | A future signer, CA availability, issuance, recovery, validation and compatibility with deployed clients. |

## Method and scope

The review followed configuration into client and server handshakes, certificate validation into the TLS proof, and the negotiated group into telemetry. It compared the TCP and QUIC paths and checked the separate policies for IRC, WebSocket, ACME and inherited listeners. Current source takes precedence over the [November Armor review](armor-2026-11-07.md). Older test counts belong to their original revisions.

Evidence is divided into source inspection, Zig test execution, and interoperation with an independent implementation on loopback. Tests using a local CA do not establish acceptance by public roots. Linux results do not establish that the Windows or BSD runtime paths work. No production traffic, keys or fleet configuration were required.

## Armor findings and disposition

| ID | Source baseline or question | Change and check | Remaining scope |
| --- | --- | --- | --- |
| A01 | TLS 1.3 already had hybrid-first selection. The client offered a fixed set of groups. | [Shared policy](../../src/crypto/tls.zig) validates one to three distinct groups. [Client](../../src/crypto/tls_client.zig) copies the caller's order. Both CLI roles accept `-groups`. | Measure the cost of first-flight shares before changing default generation. |
| A02 | How does policy survive a retry or ECH? | Supported groups and key shares follow the configured list. The client checks the requested retry group. Tests complete direct and retried ECH with the singleton hybrid offer against a server preferring X25519. | Independent ECH interoperability and authenticated retry-config refresh. |
| A03 | The CLI inferred the group from captured handshake bytes. | The engine reports the group chosen by the final ServerHello after successful completion. The CLI uses that observation and the verified scheme. | Use [schema version 1](../reference/armor-cli.md#json-output) for automated checks. Operational errors still use the CLI exit code and stderr. |
| A04 | The native X.509 verifier supported PQ certificate signatures. The TLS CertificateVerify path supported classical keys. | [TLS adapter](../../src/crypto/tls_mldsa.zig) binds an exact SPKI variant to one IANA scheme. ML-DSA-44, -65 and -87 all interoperate with OpenSSL as server. | Keep opt-in until the TLS specification and multiple peer implementations agree. |
| A05 | A first strict implementation applied an ML-DSA-only offer to both the TLS proof and issuer signatures. | Independent review identified the interaction. A separate `signature_algorithms_cert` list now allows classical and ML-DSA issuers. A caller-supplied list takes precedence. An Ed25519-issued ML-DSA-65 peer completes. | The extension advertises issuer capabilities. It is insufficient as a local path-wide compliance policy. |
| A06 | A proof requirement needs a fresh authenticated handshake. | `require_mldsa` rejects ticket reuse, early data, raw server keys, delegated credentials and the test verification bypass. It requires an authenticated X.509 ML-DSA leaf and a verified signature before Finished. | Normal resumption continues in the ordinary profile. Do not infer the original signer from a resumed session. |
| A07 | The server requested classical client credentials for CertFP. | [Server](../../src/crypto/tls_server.zig) can include ML-DSA in the TLS 1.3 CertificateRequest for X.509. The option requires a request and leaves raw keys classical. Client proof details become visible after the handshake. | A certificate is optional. CA-based mandatory client authentication would require a distinct trust and authorization design. |
| A08 | Key bytes can outlive a handshake reassembly buffer. | Client copies only the validated public key and frees the owned buffer on teardown. Server borrows the key from its retained leaf. Unit checks include allocation failure, wrong scheme and distinct signing contexts. | Extend deterministic allocation tests to every live proof variant and fragmented certificate path. |
| A09 | The CLI could leave PQ identities unnamed. | [X.509 inspection](../../src/cli/x509_cmd.zig) names all three ML-DSA and 12 SLH-DSA public-key sets using the corresponding extractors. Unknown OIDs keep a fallback. | Display does not confer trust. SLH-DSA remains certificate verification only. |
| A10 | The focused TLS gate could omit known-answer modules named for their primitives. | [Build filters](../../build.zig) select hybrid, ML-DSA and SLH-DSA vector modules alongside the TLS state-machine tests. | Track vector provenance and upstream errata independently of the in-process handshakes. |
| A11 | The server's optional certificate signature filter models a limited set of OIDs. | [Classifier](../../src/proto/cert_sig_scheme.zig) still refuses unclassified non-exempt signatures when enforcement is on. | Add parameter-aware issuer classification before advertising general mixed-chain selection for a serving endpoint. |
| A12 | TLS 1.3 has KeyUpdate, sequence accounting and record-size helpers. | [Record code](../../src/crypto/tls_record.zig) and the two engines were included in the source inventory. No usage threshold was changed. | Establish a suite-specific usage budget and evidence for userspace, kTLS and handoff. A sequence wrap check answers a different question. |
| A13 | X.509, delegated credentials, SCT, CRL and OCSP support is broader than any one default. | Record the effective caller settings, including trusted time, root source, revocation policy and pinned CT logs. | Inventory platform backend and native decisions for the same certificate fixtures. Do not infer a mandatory revocation or CT policy from parser availability. |
| A14 | The project keeps TLS signing and mesh identity signing separate. | [Verification module](../../src/crypto/ml_dsa.zig) and [GAP-K5 tests](../../src/crypto/ml_dsa_kat.zig) retain verification-only TLS scope. [Node signing](../../src/crypto/pq_sign.zig) remains a separate use of the Zig library. | Any future TLS signer needs its own key custody, generation vectors, identity matching and independent acceptance. Never reuse a mesh key as a TLS identity. |
| A15 | The text report walked the transcript to infer staple status and could display a later client certificate instead of the server flight. | The [client summary](../architecture/crypto.md#tls-client-session-information) carries the verified staple result, peer entry count and leaf expiry. Text output reads only the first certificate flight. Both report formats require a verified X.509 path and a fresh proof. | Check the same observations on the Windows policy backend. |
| A16 | A live combination of `-ech -dc` accepted ECH but used the leaf key even when the server had a compatible delegated credential. | The client now sends the delegated credential offer in the inner ClientHello and retains it through a retry. The four combinations of ECH and delegation are checked on loopback. See [RFC 9849 §6.1](https://www.rfc-editor.org/rfc/rfc9849.html#section-6.1) and [RFC 9345 §4](https://www.rfc-editor.org/rfc/rfc9345.html#section-4). | The peer decides whether to present a delegated credential. The two endpoints in this combined check both use Armor. |

## Standards and wire evidence

[The TLS 1.3 specification](https://www.rfc-editor.org/rfc/rfc9846.html#section-1.2) replaces RFC 8446 while retaining the TLS 1.3 wire version. Older source comments and test labels still use the earlier numbering. Map behavior section by section before relabeling tests. The [hybrid framework](https://www.rfc-editor.org/rfc/rfc9954.html) and [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) define the current hybrid exchange. The [IANA registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml) records group 4588 (`0x11ec`) as recommended.

| X25519MLKEM768 field | Component order | Bytes |
| --- | --- | ---: |
| Client key exchange | ML-KEM-768 encapsulation key, X25519 share | 1,184 + 32 = 1,216 |
| Server key exchange | ML-KEM-768 ciphertext, X25519 share | 1,088 + 32 = 1,120 |
| Key schedule input | ML-KEM shared secret, X25519 shared secret | 32 + 32 = 64 |

The server encapsulates and the client decapsulates. The group code and framing add bytes outside those values. [The independent vectors](../../src/crypto/x25519mlkem768_kat.zig) cover component order. The loopback checks cover handshake completion and application exchange. Other groups in RFC 10024 have different formats. Never derive a new group's layout by renaming this one.

The peer proof uses pure ML-DSA with the empty ML-DSA context. The TLS role string and transcript digest remain in the normal CertificateVerify input. The TLS scheme codes are `0x0904`, `0x0905` and `0x0906` for 44, 65 and 87 respectively. The [TLS profile checked here](https://www.ietf.org/archive/id/draft-ietf-tls-mldsa-06.html#section-3) is an Internet-Draft in the publication process. The registry's recommended flag is N for these schemes. Recheck publication and final rules before general enablement. The certificate formats have separate specifications for [ML-DSA](https://www.rfc-editor.org/rfc/rfc9881.html) and [SLH-DSA](https://www.rfc-editor.org/rfc/rfc9909.html).

## Size measurements

Generated eight disposable OpenSSL 3.5.9 leaf certificates with the [interop fixture helpers](../../tools/armor_pq_interop.py). These are localhost, one-day server leaves with a DNS SAN, digitalSignature and serverAuth. Issuers used the two algorithm names in the table. Sizes are bytes. DER sizes are observations from this sample. Signing and public-key widths follow the selected scheme. Other names, extensions, serial encodings, intermediate certificates and status data change the result.

| Issuer | Leaf | Public key | Leaf DER | TLS signature | Minimum two handshake messages |
| --- | --- | ---: | ---: | ---: | ---: |
| Ed25519 | Ed25519 | 32 | 394 | 64 | 479 |
| Ed25519 | ML-DSA-44 | 1,312 | 1,684 | 2,420 | 4,125 |
| Ed25519 | ML-DSA-65 | 1,952 | 2,324 | 3,309 | 5,654 |
| Ed25519 | ML-DSA-87 | 2,592 | 2,964 | 4,627 | 7,612 |
| ML-DSA-65 | Ed25519 | 32 | 3,655 | 64 | 3,740 |
| ML-DSA-65 | ML-DSA-44 | 1,312 | 4,945 | 2,420 | 7,386 |
| ML-DSA-65 | ML-DSA-65 | 1,952 | 5,585 | 3,309 | 8,915 |
| ML-DSA-65 | ML-DSA-87 | 2,592 | 6,225 | 4,627 | 10,873 |

The final column is calculated as DER + TLS signature + 21. A single uncompressed TLS 1.3 Certificate with empty context and no per-entry extensions adds 13 bytes including its handshake header. CertificateVerify adds eight including its header. Excluded are record protection, the rest of the flight, TCP, UDP, QUIC and IP. This lower bound applies to the sample credentials. Network throughput requires a separate benchmark.

The immediate engineering consequence is to test fragmented flights, reassembly, memory accounting and packet budgets with real chains before increasing any buffer. A 64-byte record limit and a multi-certificate flight exercise very different paths from a single 16 KiB record. QUIC address validation and amplification limits require separate measurements under [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html).

## Onyx Server integration

| ID | Surface | Behavior in this tree | Operational check |
| --- | --- | --- | --- |
| S01 | [Configuration](../../src/daemon/config_format.zig) and [boot projection](../../src/daemon/config_boot.zig) | `require_hybrid_kex` defaults off. When enabled, omitted groups select only X25519MLKEM768. A conflicting group list, TLS 1.2 or early data on TCP or WebTransport causes a configuration error. | Use `--check-config` and an actual handshake. An accepted configuration cannot show what a peer will negotiate. |
| S02 | IRC and secure WebSocket | TLS 1.3 IRC can request optional ML-DSA proofs. Both WebSocket configs suppress client-certificate requests, even with IRC mTLS enabled. | Confirm the client sends CertificateVerify on IRC only when offered, and a browser still negotiates HTTP/1.1. |
| S03 | ALPN | The earlier default allowed disjoint ALPN lists. Both engines now return fatal `no_application_protocol` by default when ALPN is enabled and the client offers only unrelated protocols. A missing extension still works. | Check the actual alert and absence of IRC registration. An empty server list disables ALPN. An explicit `strict_alpn = false` opts into the older behavior. [RFC 7301 §3.2](https://www.rfc-editor.org/rfc/rfc7301.html#section-3.2) |
| S04 | ALPN migration | Secure WebSocket selects `http/1.1`. IRC defaults to `irc`. An incorrect protocol offer now matters even if the same client used to register successfully. | Monitor the `no_application_protocol` failure class and correct affected client offers. A deliberate opt-out applies to both TLS versions. |
| S05 | [TCP metrics](../../src/daemon/server_stats.zig) | The existing group series still counts full handshakes. A new series counts the fresh group on resumed TLS 1.3 handshakes. | Compare sums within each population. A transferred connection is already established and should contribute no new handshake. |
| S06 | [QUIC listener](../../src/daemon/webtransport_listener.zig) | The boot projection supplies the TLS group list restricted to X25519MLKEM768 and X25519. WebTransport has separate 0-RTT and resumption settings. | A Chromium peer completed hybrid-only stream and datagram echoes on the test listener. Add packet-level measurements and full daemon acceptance. |
| S07 | [ACME validation](../../src/daemon/tls_conn.zig) | A temporary TLS-ALPN-01 identity clears client proof and client-certificate request flags together. The exchange group policy remains in force. | Rehearse with a staging CA before requiring hybrid exchange. Consider DNS-01 if the validator cannot negotiate the required group. See [RFC 8737](https://www.rfc-editor.org/rfc/rfc8737.html). |
| S08 | [History listener](../../src/daemon/history_http.zig) and [Windows handoff](../../src/main.zig) | The new proof flag leaves the v1 digest unchanged for identical existing settings when off. An enabled flag uses a distinct domain. Candidate reconstruction carries the group list and ALPN mode. | An actual policy change, including a stricter ALPN setting, can change the pin. Exercise refusal and recovery on native Windows before hot migration. No digest comparison is waived. |
| S09 | Outbound [HTTP](../../src/daemon/http_fetch/client.zig), ACME, feeds, revocation and Web Push | The new group setting scopes inbound negotiations. Outbound services keep their existing TLS selection, including the HTTP client's separate TLS 1.2 compatibility path. | Introduce per-service minimum profiles before making any claim about those connections. |
| S10 | Helix, Undertow, Mooring and media | Existing connections keep their original traffic state. TLS group policy gives no assurance about application session migration, mesh authentication, stored history, DTLS or SRTP. | Keep independent acceptance records for those protocols. No wire or session-token migration was introduced here. |

## Reproducible local checks

Use the repository Zig version and an OpenSSL build supporting the hybrid group and ML-DSA. All generated credentials used here are disposable fixtures. The external tools are test peers. They introduce no runtime C dependency.

```sh
zig build check install -p .zig-cache/armor-pq-install --summary all
zig build test-tls test-config --summary all
zig build test-cli --summary all
zig build test-tls test-cli -Doptimize=safe --summary all
python3 -B tools/armor_pq_interop.py .zig-cache/armor-pq-install/bin/armor --sizes
TMPDIR="$PWD/.zig-cache" ONYX_INTEROP_STRICT=1 bash tools/openssl_interop.sh .zig-cache/armor-pq-install/bin/onyx-server
TMPDIR="$PWD/.zig-cache" python3 -B tools/browser_tls_smoke.py .zig-cache/armor-pq-install/bin/onyx-server
TMPDIR="$PWD/.zig-cache" ONYX_SMOKE_HYBRID_ONLY=1 python3 -B tools/browser_tls_smoke.py .zig-cache/armor-pq-install/bin/onyx-server
TMPDIR="$PWD/.zig-cache" ONYX_SMOKE_HYBRID_ONLY=1 bash tools/quic_interop_browser.sh
zig build test --summary all
```

The Armor harness generates a private Ed25519 CA and a private ML-DSA-65 CA, then validates the following cases.

- Each of ML-DSA-44, -65 and -87 is used for the server proof under a PQ issuer across all three TLS 1.3 suites. A separate ML-DSA-65 leaf has an Ed25519 issuer. The peer name and root are checked. The same leaves are inspected and verified offline.
- A disjoint group list, a different CA, a different DNS name and an ordinary client without ML-DSA enabled each fail after connection. A strict client refuses a classical server. A positive control uses the same classical server with the ordinary client.
- In the reverse direction OpenSSL verifies the classical server identity, confirms the hybrid exchange and receives the exact application echo. Nine more runs check the three client proof variants against each of the three suites. Waiting for the echo before closing stdin avoids mistaking a local EOF for a failed handshake.
- The separate daemon harness checks negotiated parameters, the TLS 1.2 compatibility leg, tickets, HRR, ALPN, client-proof behavior and IRC registration. Negative policy cases require a specific alert before registration. The explicit ALPN compatibility case must complete with no selected protocol.

## Review and release boundaries

A read-only reviewer raised the mixed-issuer issue in A05 and confirmed the correction. A second reviewer checked policy propagation, metric separation, history pinning and the WebSocket configuration tests. The external client-proof cases cover the additional request for real listener evidence.

The original ALPN mismatch observation is retained here for traceability. A count from the earlier opt-in implementation does not establish default enforcement. Use the results for the final policy below.

No deployment, public CA issuance, live mesh acceptance, native Windows handoff, multi-browser matrix, public QUIC network acceptance, full ReleaseSafe repository run or formal cryptographic validation is implied. See the [release conditions](../design/armor-post-quantum-roadmap.md#release-and-rollback) before promoting a build.

## Verification record for the first implementation

The following counts describe `7ebcaf9d`. The reporting and ECH follow-up has a separate verification record below.

Local Linux x86-64, Zig 0.17.0, OpenSSL 3.5.9 and Chromium 156.0.8078.79. The counts below overlap because the focused filters select cases from the full inventory. They must be read separately.

| Check | Result |
| --- | --- |
| `zig build check`, Debug install and `zig fmt --check src/` | Passed. The two executables were built under the project cache. |
| Debug and ReleaseSafe `test-tls` with the explicit ALPN filter | Each mode had 1,283 passes and 19 skips out of 1,302. |
| Configuration and CLI tests | Debug `test-config` had 599 passes and 4 skips. Debug and ReleaseSafe `test-cli` each had 97 passes with no skips. |
| Focused `test-mod -Doptimize=safe` | 13 selected policy, listener, history and counter tests passed. |
| Local `zig build bogo-shim-test` | 21 passed. The external BoringSSL Go suite was not run. |
| Armor and OpenSSL | Three ML-DSA proof variants × three TLS 1.3 suites × two verification roles all passed. The mixed issuer, classical control, echo, unsupported group, trust, name and signature policy checks also passed. |
| OpenSSL and Onyx Server | 43 passed, zero failed and zero skipped under `ONYX_INTEROP_STRICT=1`. Default ALPN disjoint offers produced alert 120 in both TLS versions. Both WSS versions selected HTTP/1.1 without a client certificate request. The ML-DSA-65 client sent its proof only when the IRC listener allowed it. |
| Configuration executable | Seven disposable `--check-config` inputs matched expectations. Two valid settings passed and five invalid combinations were refused with the expected key. |
| Browser WSS | Default and hybrid-only runs both registered and round-tripped PING/PONG. Both recorded TLS 1.3 with group 4588. The strict run enabled optional IRC client proof requests. |
| Browser WebTransport | The loopback WebTransport test listener required X25519MLKEM768. Chromium established the session and returned both the bidirectional stream and datagram payloads byte for byte. |

The browser checks trust disposable certificate pins. The WebTransport harness uses the library's listener and an echo bridge. These runs do not measure a deployed network or establish public certificate trust.

### Full Debug suite

`zig build test --summary all` exited 0 with all 7 build steps successful. The harness ran all 12,776 discovered cases across the module, executable and CLI test binaries. It reported 12,463 passes, 313 skips, zero failures, zero leaks and zero log errors. The module accounted for 12,292 passes and all skips. The executable passed 74 cases and the CLI passed 97. The three runs took 953.243 s, 24.870 s and 0.867 s respectively with four workers and seed 0.

Two earlier attempts need to be read separately. A worker exited on signal 9 during the kTLS backpressure case. A subsequent run completed with one failure when the mesh compaction test timed out waiting for a child. Both cases passed individually with the same module binary and seed, then passed in the complete run above. The compaction test covered all 556 successor write prefixes. No timeout, assertion or test selection was changed to get that result. The cause of the earlier interruptions remains unconfirmed.

## Follow-up verification for reporting and ECH

A separate read-only review checked [the typed summary](../../src/crypto/tls_client.zig) and [the CLI report](../../src/cli/tls_report.zig). The review asked for direct JSON coverage of ECH and delegated credentials. Running the two options together produced A16. The original full run for this follow-up was stopped when the source changed. Evidence below uses the corrected client for the combined handshake.

| Observation | Evidence |
| --- | --- |
| Which key proved possession? | The [interoperability harness](../../tools/armor_pq_interop.py) uses a disposable Ed25519 leaf and an ECDSA P-256 delegated key. With and without ECH the reported proof switches from `x509` and `ed25519` to `delegated_credential` and `ecdsa_secp256r1_sha256` only when `-dc` is offered to the configured server. All four runs select the hybrid group and `irc`. |
| What about a retry? | `zig build test-mod -Dtest-filter="delegated_credential: loopback" --summary all` selected and passed one case. Its hybrid-only ECH flights require a delegated signature both directly and after one HelloRetryRequest. |
| Can a failed connection look like a valid report? | Wrong CA, wrong DNS name, incompatible group, missing ML-DSA opt-in, a classical proof under strict policy and a disjoint ALPN offer all exit 1 without a JSON record. Tests also check an incomplete handshake and the test-only path verification bypass. |
| Can scripts distinguish binary ALPN from omission? | A text protocol with a quote and newline survives a JSON round trip. Non-UTF-8 bytes `ff00` use `alpn_hex`. With no selection the protocol fields are absent in meaning and represented by `null`. Terminal output escapes non-printable bytes. |
| Is the certificate result fresh? | Full and resumed tests check the group and proof separately. A resumed PSK carries no new certificate metadata or peer signature. The fresh-client CLI offers no ticket import. A compressed-certificate test using the verification bypass retains the compression flag and omits certificate validation metadata. |
| Does the configuration diagnostic identify a repair? | Twelve temporary `--check-config` files exercised two valid profiles and ten expected rejections. The checks include overlapping aliases, typed values, early data with and without WebTransport resumption, group conflicts, TLS 1.2 and the optional ML-DSA request prerequisite. Each rejection kept its key and supplied a matching repair hint. |
| Are independent endpoints compatible? | The OpenSSL client and server matrix passed all 18 ML-DSA role, variant and suite combinations, plus mixed and classical issuer controls. Each successful Armor client case ran in both text and JSON mode. The separate strict daemon harness passed 43 checks with no failures or skips. |

These checks used local temporary credentials. No trust store, live listener, public endpoint or fleet policy was changed.

### Final local test results

| Gate | Passed | Skipped | Failed |
| --- | ---: | ---: | ---: |
| Full Debug suite, `zig build test --summary all` | 12,468 | 313 | 0 |
| `test-tls` in each of Debug and ReleaseSafe | 1,284 | 19 | 0 |
| `test-cli` in each of Debug and ReleaseSafe | 101 | 0 | 0 |
| `test-config` in each of Debug and ReleaseSafe | 600 | 4 | 0 |

The full Debug harness accounted for 12,781 cases across three test roots with no leaks or log errors. The focused results overlap the full suite. The configuration runs covered the final policy and hints. TLS and CLI were rebuilt and rerun in both modes after A16. `zig build check`, Debug installation, formatting and diff checks passed. ReleaseSafe coverage was focused. Production deployment and fleet acceptance remain separate.
