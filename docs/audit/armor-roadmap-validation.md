# Armor TLS implementation and validation record

21 December 2026 · Local engineering evidence for the [Armor roadmap](../design/armor-post-quantum-roadmap.md)

The immediate deployment question is whether a particular connection can meet the operator's requirements. Four observations answer it separately.

| Property | Enforcement | Evidence after Finished |
| --- | --- | --- |
| Fresh hybrid exchange | Restrict the group list to X25519MLKEM768. Keep early data off. | Group 4588 on full and PSK handshakes. A reduced initial share count only changes the first flight. |
| Fresh ML-DSA proof | Require ML-DSA on the client and verify the expected name and chain. | A fresh X.509 CertificateVerify and its exact scheme. Resumption cannot supply that evidence. |
| ML-DSA certificate signatures | Enable the validated-path policy with the three ML-DSA schemes. | At least one non-anchor signature, with a recognized allowed scheme for every link. A directly trusted leaf cannot demonstrate this property. |
| IRC account | Apply the normal CertFP and account rules after TLS. | Application authentication succeeds separately. A supplied certificate, accepted proof or IRC welcome alone establishes no account membership. |

The Onyx listener still signs with a classical identity. A managed client that requires all three TLS properties needs a different test peer with ML-DSA signing support. The [CLI reference](../reference/armor-cli.md) covers the independent controls and the success and error JSON formats.

## Local acceptance results

The Linux x86-64 checks used Zig 0.17.0. Test selections overlap. Do not add the rows together.

| Selection | Passed | Skipped | Failed |
| --- | ---: | ---: | ---: |
| Complete post-quantum suite (`0.13.0+8e945617ce8a`), each of Debug and ReleaseSafe | 12,798 | 317 | 0 |
| `ct-check` (`ReleaseFast` `max\|t\|<=2.10`; `ReleaseSafe` `max\|t\|<=2.16`; incl. `ECDH-P384` `1.32`/`1.23`) | PASS | 0 | 0 |
| `setup_tls_smoke.py` (`0.13.0+8e945617ce8a`) | 6 | 0 | 0 |
| `armor_pq_interop.py` (`0.13.0+8e945617ce8a`, OpenSSL 3.5.9) | PASS | 0 | 0 |
| Strict OpenSSL daemon checks (`0.13.0+8e945617ce8a`, OpenSSL 3.5.9) | 64 | 0 | 0 |
| Full suite with verified path reporting, each of Debug and ReleaseSafe | 12,780 | 317 | 0 |
| TLS, CLI and fail-closed tests with verified path reporting, each of Debug and ReleaseSafe | 1,716 | 19 | 0 |
| Mesh and Helix tests with verified path reporting, each of Debug and ReleaseSafe | 2,610 | 102 | 0 |
| ACME, Windows policy, QUIC and HTTP/3 selection on Linux, each of Debug and ReleaseSafe | 596 | 13 | 0 |
| ACME, Windows policy and QUIC selection in Windows PE, each of Debug and ReleaseSafe | 148 | 0 | 0 |
| Resolver, ECH, HTTP, deadline and CLI diagnostics on Linux, each of Debug and ReleaseSafe | 69 | 7 | 0 |
| Signed CT lists, HTTP, certificate status, ECH and three-node selection on Linux, each of Debug and ReleaseSafe | 183 | 7 | 0 |
| TLS and CLI with ECH discovery, each of Debug and ReleaseSafe | 1,534 | 19 | 0 |
| TLS and CLI with signed CT lists, each of Debug and ReleaseSafe | 1,515 | 19 | 0 |
| [Offline CT tree checks](#offline-ct-tree-checks) with persisted decisions, two OpenSSL versions and four builds | 480 | 0 | 0 |
| [Offline CT tree checks](#offline-ct-tree-checks), two OpenSSL versions and four builds | 368 | 0 | 0 |
| [Signed CT list cases](#signed-ct-log-updates), two OpenSSL versions and four builds | 400 | 0 | 0 |
| CT v2, HTTP, certificate status, ECH and three-node selection on Linux, each of Debug and ReleaseSafe | 162 | 7 | 0 |
| Full suite with ECH discovery, each of Debug and ReleaseSafe | 12,780 | 315 | 0 |
| Full suite with signed CT updates and managed HTTPS, each of Debug and ReleaseSafe | 12,755 | 315 | 0 |
| Full suite with CT v2 and HTTP policy, each of Debug and ReleaseSafe | 12,723 | 315 | 0 |
| Full suite after ACME and QUIC changes, each of Debug and ReleaseSafe | 12,675 | 315 | 0 |
| Full suite with ECH service binding selection, each of Debug and ReleaseSafe | 12,698 | 315 | 0 |
| Earlier full Debug suite, three test binaries | 12,632 | 313 | 0 |
| Earlier full ReleaseSafe suite, three test binaries | 12,632 | 313 | 0 |
| TLS and CLI with CT v2, each of Debug and ReleaseSafe | 1,504 | 19 | 0 |
| [CT v2 fixtures and peer outcomes](#ct-v2-timestamp-verification), two OpenSSL versions and four client builds | 240 | 0 | 0 |
| Separate fail-closed tests, each of Debug and ReleaseSafe | 179 | 0 | 0 |
| Strict OpenSSL daemon checks | 64 | 0 | 0 |
| GnuTLS selection, each of Debug, ReleaseSafe and ReleaseFast | 3 | 0 | 0 |
| Onyx ECH reload, four runs with ten checks each | 40 | 0 | 0 |
| Pinned BoGo selection | 207 | 3 | 0 |
| Media and WebTransport selection, Debug | 844 | 35 | 0 |
| QUIC connection, handshake, trust and listener tests, each of Debug and ReleaseSafe | 167 | 5 | 0 |
| Extended QUIC and HTTP/3 selection with HTTP/3 curl, each of Debug and ReleaseSafe | 372 | 3 | 0 |
| Independent QUIC peers, both builds and both OpenSSL versions | 32 | 0 | 0 |
| QUIC client with quic-go, each of three x86-64 and two emulated ARM64 builds | 48 | 0 | 0 |
| QUIC timing checks for direct and mixed issuers, each of those five builds | 12 | 0 | 0 |
| QUIC, each of Linux Debug and ReleaseSafe | 312 | 3 | 0 |
| QUIC connection, handshake and trust selection, each of Windows PE Debug and ReleaseSafe | 232 | 0 | 0 |
| [All twelve QUIC issuer signature schemes](#all-twelve-quic-issuer-signature-schemes), ten runs across Linux, ARM64 and Windows PE | 12 | 0 | 0 |
| [Bounded custody service load](#one-listening-socket-across-signer-changes), eight runs across Linux and ARM64 | 64 | 0 | 0 |
| [TLS certificate status](#tls-certificate-status-on-loopback), two OpenSSL versions and four client builds | 1,600 | 0 | 0 |
| [CLI status verification](#ocsp-request-encoding-and-cli-verification), each of Debug and ReleaseFast | 128 | 0 | 0 |

With verified path reporting, both full runs accounted for **13,097
tests**. Each passed 12,576 module tests, 74 server tests and 130 CLI
tests. We checked the six binary hashes, worker assignments, log hashes,
test names and outcomes. Both modes agreed. Neither reported leaks or
log errors. The two new TLS cases passed. All 315 previous skips remained,
and the system curl lacked HTTP/3 for two additional listener tests.
[Separate HTTP/3 checks](#http3-transfer-progress) exercised those cases
with two curl builds and retained the GnuTLS reporting failure.

The focused project gates passed 1,406 TLS, 130 CLI and 180 fail-closed
tests per mode, with 19 TLS skips. The separate mesh and Helix gates
passed 1,126 and 1,484 tests, skipping 19 and 83 respectively. Those
gates do not exercise the [immediate JOIN ordering](#first-message-after-two-local-joins)
from the two-process test.

With ECH discovery, both full runs accounted for **13,095 tests**.
In each mode the module passed 12,576 and skipped 315. The server
passed 74 and the CLI passed 130. All 18 new module cases and seven
new CLI cases passed. No failures, leaks or log errors were reported.

The comparison checked 1,323 source and build inputs, six test binaries,
worker assignments and log hashes. Both modes had identical names and
outcomes. All earlier tests were retained, including exactly the same
315 skipped names. A separate TLS and CLI selection passed 1,404 TLS
tests and all 130 CLI cases, with 19 TLS skips per mode.

With signed CT updates and managed HTTPS, Debug and ReleaseSafe each
executed **13,070 tests**. In each mode the module passed 12,558 tests
and skipped 315, the server passed 74 and the CLI passed 123. All 21 new
module tests and 11 new CLI tests passed in both modes. The two runs had
the same names and outcomes, with no failures, leaks or log errors.

The comparison checked 1,318 source and build inputs, all six test
binaries, worker log hashes and every worker assignment. Every test
from the previous CT v2 inventory was retained. The same 315 tests
were skipped. The standalone process, monitor and browser exercises
are separate from these counts.

The earlier full Debug and ReleaseSafe runs with CT v2 each accounted for 13,038 tests. The module passed 12,537 tests, the server passed 74 and the CLI passed 112. Both runs retained every earlier test and added 25 cases to the ECH build. The 315 skips comprised 304 daemon tests, five substrate tests, five crypto tests and one protocol test. The four Windows chain-policy checks and the GnuTLS handshake also ran separately with their prerequisites present. There were no failures, leaks or log errors.

The comparison verified the hashes of 1,314 source and build inputs, the six test binaries and every worker log. It checked the discovered names against each worker assignment and the complete inventory. Debug and ReleaseSafe passed and skipped the same tests by name.

The ACME and QUIC runs each accounted for all 12,990 cases across the module, server and CLI. Both retained all earlier tests and added 45. Four new Windows chain checks ran in Windows PE and skipped on Linux. The HTTP/3 build of curl enabled two previously skipped WebTransport tests on Linux. The module passed 12,489 cases, the server passed 74 and the CLI passed 112 in each mode. Two subsequent runs retained all these cases and passed 23 additional ECH and DNS service binding tests in each build mode. No failures, leaks or log errors were reported.

The earlier runs in both modes accounted for all 12,945 discovered tests, with zero failures, leaks or log errors. In each run the module binary passed 12,446 cases, the executable passed 74 and the CLI passed 112. The hashes of all 1,309 recorded source and build inputs matched before and after both runs. A separate check verified the hashes of the six test binaries and their worker logs, matched each worker to its list of test names and compared the outcomes by name. Both modes passed and skipped the same cases. The 313 skips comprised 306 daemon tests, five substrate tests, one protocol test and the [GnuTLS case](#gnutls-proof-interoperability).

The focused results include 1,392 TLS passes, 19 TLS skips and 112 CLI passes per build mode. The separate fail-closed tests overlap the TLS selection. Browser WSS, ECH reload and two sequential Linux Helix upgrades passed on the working tree. Peer and CLI rows count outcomes matching the expected result, including required refusals. The [Windows upgrade fixture](#isolated-windows-checks) changed after the first Linux run.

An earlier full run exposed a test helper that assumed both default clients had allocated the optional group 4587 key pair. The corrected default test asserts its absence. The four-group test requires both allocations and compares the public shares. Both focused tests and the complete rerun passed.

Several earlier full runs stopped or failed during validation. Disk space was low during the first attempts. The [media routing](../../src/daemon/media_plane.zig) and [native transport](../../src/daemon/native_media_transport.zig) fixtures now wait for completed work before modifying routing, checking collisions or tearing down workers. These changes affect test synchronization only.

The three-node session and MARKREAD test failed once with `TestUnexpectedResult`. Its diagnostic phase covers multiple steps and the recorded stack did not identify the assertion. The same binary then passed three isolated runs. Subsequent full runs, including the run with the QUIC changes, passed the three-node case. The original cause remains unconfirmed.

A later three-node run failed during SASL EXTERNAL registration. The original attachment lease arrived after registration, so the two staged sessions both ranked as detached and the newer token won. The [fixture](../../src/daemon/server/tests_mesh_relay.zig) now waits for the known origin, a trusted staged replica and the live attachment lease together under the World lock. It still checks the exact chosen token and both promotion paths. Five focused repetitions passed in each of Debug and ReleaseSafe. Production selection is unchanged.

In another run the [compaction fixture](../../src/daemon/mesh_presence_authority.zig) exhausted its 200 polls while waiting for a child. It now checks a ten-second monotonic deadline for each child and identifies the mode and byte prefix on timeout. Every successful case still requires the child to die by SIGKILL at the chosen boundary. Cleanup after a timeout cannot satisfy that condition. All 556 successor positions, from zero to the full 555-byte batch, passed in the subsequent full run and in focused Debug and ReleaseSafe runs.

A ReleaseSafe run after midnight UTC on 21 December failed one [anonymous host test](../../src/daemon/server/tests_managed_core.zig). The run reported 12,613 passes, 313 skips, one failure, zero leaks and zero log errors. The test treated the three digits `203` anywhere in a hexadecimal token as disclosure of an IPv4 address. Two earlier full-suite binaries and both combined-suite binaries each reproduced the failure twice on that day. The Debug traces identified the substring assertion. An independent HMAC-SHA256 calculation using the fixed fixture inputs confirmed that epoch 20,808 produces those digits inside its 32-character token. The previous epoch does not. The fixture now pins the clock to the failing day. It compares the full derived hostname with the independent expected value and with the hostname the client actually received. It still checks the address and token format, distinguishes neighboring clients and verifies WARD and both WHOIS views. The production cloak algorithm is unchanged. All 11 cloak continuity tests passed in focused Debug and ReleaseSafe runs.

These results cover local development builds. Compile checks passed on x86-64 for Windows and FreeBSD and on AArch64 for macOS and Linux. Native hardware acceptance, a staging issuer, live fleet acceptance, an independent external security assessment and module validation remain open.

### Isolated Windows checks

The Windows x86-64 tests ran inside disposable Windows PE guests under QEMU/KVM, with no virtual network adapter. The checks used local loopback and isolated test storage. Each row gives one run in **each** of Debug and ReleaseSafe. Several rows include 91 shared tests per selection. The rows overlap and cannot be added.

| Selection | Passed | Skipped |
| --- | ---: | ---: |
| QUIC, X.509, OCSP and ML-DSA | 306 | 0 |
| WebTransport | 94 | 0 |
| HTTP, ACME, OCSP, mail and Web Push | 105 | 0 |
| Helix key custody | 100 | 0 |
| Local resolver, private key ACL and terminal TLS alerts | 95 | 0 |
| CT v2, HTTP, X.509, OCSP and ECH service bindings | 248 | 9 |
| Signed CT policies plus the CT v2, HTTP, X.509, OCSP and ECH selection | 269 | 9 |
| Signed CT CLI selection | 13 | 0 |
| Signed CT, HTTP, X.509, OCSP, ECH and the new resolver | 287 | 9 |
| CLI selection with DoT framing, the resolver options and a stalled socket read | 22 | 0 |
| Windows rollover and upgrade | 100 | 1 |
| OpenSSL-generated OCSP issuer suites | 4 | 0 |

The timed socket case initially returned `ConcurrencyUnavailable` in both
Windows modes. The [connector](../../src/daemon/http_fetch/native_io.zig)
now owns a Winsock reference, closes the socket before cleanup and applies
the remaining time to each transfer. The test sent a query, received a
partial TLS record header and observed the deadline. These selections
exercise the Windows socket and resolver separately. The integrated
OpenSSL ECH and DNS-over-TLS exchange ran on Linux.

The CT and HTTP selection included seven Windows HTTP or resolver tests. All seven ran in both Windows builds. The nine skips target other platforms. Without DNS Client initialization the two builds each reported three localhost failures. Initializing the guest and rerunning the identical executables resolved all three.

Two setup problems surfaced. Localhost resolution first returned `HostNotFound`. Initializing networking with `wpeutil InitializeNetwork` and starting the DNS Client service allowed both builds to pass without changing the hosts file. The [Windows upgrade fixture](../../src/daemon/server/tests_cloak.zig) also reached candidate configuration validation with a placeholder file and no crypto I/O. The updated fixture supplies crypto I/O and a disposable configuration matching the bound listener. The replay-history assertions remain in place. All nine selected Windows operational tests passed. The one skip is Linux maintenance.

The four issuer suites first establish trust with explicit anchors in Armor and then exercise the Windows refusal of the uninstalled private authority.

A separate [native policy fixture](../../src/crypto/windows_chain_policy.zig) ran 12 tests successfully in each build. The pure-Zig path builder first authenticated a fresh P-256 DNS leaf under a root with a distinct subject. A Windows chain engine with an [exclusive in-memory root](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/ns-wincrypt-cert_chain_engine_config) accepted it with the matching hostname. With the same root, a different DNS name reached SSL policy and returned `0x800B010F`. An unrelated root produced exactly `0x20` at chain validation. The public entry point continued to use `CURRENT_USER` and refused the uninstalled issuer. No machine or user root store was modified.

An earlier fixture used an identical subject and issuer on a leaf signed with a different key. The guest reported `0x28` before the name check. Giving the [issued certificate](../../src/proto/x509_selfsign.zig) a distinct subject isolated each outcome. An installed issuer under the intended Windows service account still needs separate acceptance.

### GnuTLS proof interoperability

One Linux skip in the `crypto` namespace required `gnutls-cli`. The [RSA server test](../../src/crypto/tls_server.zig) completed two loopback TLS 1.3 handshakes with GnuTLS 3.8.14, first with its normal priority and then with the proof restricted to RSA-PSS-RSAE-SHA256. The test uses a disposable self-signed RSA-2048 leaf with GnuTLS trust checking disabled. It exercises the live CertificateVerify signature. Separate trust and service-name checks use other peers.

The real handshake and both executable-selection controls passed in all three build modes. To reproduce, put `gnutls-cli` on the test process's `PATH` and run `zig build test-mod -Dtest-filter='gnutls-cli interop:'` in Debug, then with `-Doptimize=safe` and `-Doptimize=fast`. Require three passes with zero skips in each run. The separate runs leave the original full-suite counts unchanged.

### Local Linux package comparison

Two clean builds at `8c8bc313cc01` used separate empty local caches and
prefixes with `zig build package -Doptimize=fast`. The five installed files
matched in content and mode. The daemon reported `0.13.0+8c8bc313cc01`
with SHA-256
`b0bd3c7b5f332575570492937784fa60c898e457c703d5f8e15497f000d16b95`.
The package includes the daemon, reference configuration and service
files. The DoT checks used a separately built ReleaseSafe Armor client.

The packaged daemon passed six setup checks, all 64 strict OpenSSL checks,
ECH reload with a DoT client and ML-DSA client certificate replacement.
Chromium 156 negotiated X25519MLKEM768 for WSS and exchanged IRC traffic.
A separate WebTransport run held the browser stream and TCP clients
through two consecutive Helix upgrades with certificate rotation, strict
hybrid key exchange and durable presence enabled. The first attempt from
a deeply nested source copy exceeded Chromium's Unix socket path limit.
The same package and matching test files passed from the repository root.

Both OpenSSL 3.5.9 and 4.1.1 recovery runs completed ten changes on two
independent local daemons, with 40 fresh connections and four held
clients per run. This checks application, rollback and reapplication of
a certificate. Mesh operation, ticket key rotation and external alert
delivery require separate verification.

Two `zig build package -Doptimize=fast` runs used separate empty local caches and install prefixes, the same machine and a private `0077` umask. Both compiled the daemon and completed all eight build steps. The five installed files matched byte for byte, including the daemon, reference TOML, systemd unit, OpenRC script and OpenRC settings. The daemon and OpenRC script had mode `0700` and the three data files had mode `0600`. The first attempt to capture modes used a `find` option unavailable on this host. A separate check read the mode of each installed file directly.

The working-tree binary identified itself as `0.13.0+c4f2a548dee1-dirty` and had SHA-256 `d29d7da299f21eb3a46606e23506e8549e491ebbc860f3e80e608258ff5f1152`. It passed the 64 strict OpenSSL checks, all ten ECH reload checks and the six setup checks. The setup run verified the same binary digest, IRC registration and PONG, hostname rejection and continued service for the original client. These results cover local builds of a development tree. A release still needs provenance tied to its clean revision and verification on the target hosts.

After the QUIC and OCSP changes, a second comparison used two fresh local caches and prefixes. All five installed files still matched. The two packaged daemons and the separate ReleaseFast install had the same SHA-256 `fac955f0171d69ec6aa2579d8f73167b400e59f209f7af29711b24bdc23ab883`. This local build reported `0.13.0+ef8b1241477f-dirty`. The [longer-chain experiment](#daemon-comparison-with-a-five-certificate-chain) used that build.

The two clean package builds at `a1126ffe9a33` used independent caches
and prefixes. The same five files had identical SHA-256 hashes and modes
in both packages. The daemon reported `0.13.0+a1126ffe9a33` and SHA-256
`8a3f71ec6499dc134ea4ab355ef826742c77ac26dd7d1a19708867db1e49beb4`.
It passed six setup checks, ten ECH reload checks and all 64 strict
OpenSSL checks. Chromium 156 negotiated TLS 1.3 with X25519MLKEM768,
registered over WebSocket and completed a PING/PONG exchange. The tested
revision includes the signed-list library, Armor CLI changes and
outbound HTTPS integration. The package installs the server and its
configuration and service files. The standalone Linux checkpoint and
offline proof tools have separate builds and checks.

A clean checkout at `510dd43a0f42` produced two matching packages after the CT v2 and ECH changes. Separate local caches and prefixes produced the same five file hashes and modes under umask `0077`. The daemon reported `0.13.0+510dd43a0f42` and SHA-256 `70590c740d31abc43857beded8981abd8f3564185051a298b05781753eb923cd`. The packaged daemon passed all six setup checks, ten ECH reload checks, 64 strict OpenSSL checks and Chromium registration with the hybrid-only WebSocket profile. This checks local reproducibility on one host. It does not establish third-party provenance or a signed release.

## Standards and test map

This is a map of the implemented requirements. Each row names the source owner and a reproducible test or harness. The [release gates](../design/armor-post-quantum-roadmap.md#before-release) also require independent review and platform evidence.

| Requirement | Roles and code | Evidence and boundaries |
| --- | --- | --- |
| [RFC 9846 §4.2.4](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.2.4) and [§4.3.8](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.8) | [Client](../../src/crypto/tls_client.zig) and [server](../../src/crypto/tls_server.zig) on TCP | The two `initial shares` tests compare independent shares and complete direct and retried handshakes with and without ECH. The two-peer measurement below checks permitted retries and disjoint groups. |
| [RFC 9846 §4.3.3](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.3) and [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) | [Signature classification](../../src/proto/cert_sig_scheme.zig), [native path builder](../../src/crypto/x509_verify.zig), both TLS 1.3 roles | `validated path metadata`, `TLS certificate scheme selection` and `issuer signature enforcement` tests cover issuer-key binding, alternate paths, explicit trust and evidence retained after Finished. |
| [RFC 9846 §4.3.11](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.11) | TCP client and server PSK processing | `GAP-K8` checks the retry transcript. `suite policy HRR` covers hash choice. `v5 ticket` covers SNI and ALPN. A strict fresh-proof or issuer-policy client declines a stored ticket before connecting. |
| [RFC 9846 §4.5](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5) and [RFC 9345](https://www.rfc-editor.org/rfc/rfc9345.html) | Full handshake, optional client authentication and delegated credentials | [OpenSSL peer matrix](../../tools/armor_pq_interop.py) verifies ML-DSA-44, -65 and -87 as peer proofs for each of the three TLS 1.3 suites in both roles. The ECH and delegated-credential combination has a separate case. |
| [RFC 9849 §§6.1.6–7](https://www.rfc-editor.org/rfc/rfc9849.html#section-6.1.6) | TLS client, CLI, SNI and ECH reload | The client authenticates the public name and checks Finished before exposing any retry list. A rejected offer yields no usable session. Send the final handshake flight and then the engine's `ech_required` alert. The caller controls any new connection. |
| [RFC 9846 §6](https://www.rfc-editor.org/rfc/rfc9846.html#section-6) | [Alert codec](../../src/proto/tls_alert.zig), both TLS 1.3 roles and kernel RX | `user_canceled` is advisory. Only `close_notify` signals authenticated shutdown. Error alerts, including `general_error` and unknown descriptions, remain fatal independent of level. The TLS 1.2 code retains separate rules. |
| [RFC 9846 §4.7.3](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.7.3), [§5.5](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.5) and [RFC 8449](https://www.rfc-editor.org/rfc/rfc8449.html) | TLS record writers, [adapter](../../src/daemon/tls_conn.zig) and [send path](../../src/daemon/server.zig) | `per-key send budget`, `outbound budget`, `TLS TX accounting` and `TLS record limit` cover batch sizing, queue ownership, short writes and allocation failure. See the per-owner rules below. |
| [RFC 9000 §8.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1) and [RFC 9001 §6](https://www.rfc-editor.org/rfc/rfc9001.html#section-6) | [QUIC connections](../../src/proto/quic_conn.zig) and [WebTransport](../../src/daemon/webtransport_listener.zig) | `quic amplification` checks the pre-validation bound, later validation and the token path. QUIC has separate packet numbers, key phases, counters and tests. |

## TLS 1.3 handshake states

The [TCP client](../../src/crypto/tls_client.zig) starts in `idle` and enters `wait_server_hello` after it emits the first flight. The [server](../../src/crypto/tls_server.zig) starts a connection in `wait_client_hello`. The table follows the state names in those engines. In particular, the client's ability to produce the last flight and the server's receipt of that flight are separate events.

| Path | Required steps | What the application can use |
| --- | --- | --- |
| Direct full handshake | ServerHello selects a permitted group and suite. The client consumes EncryptedExtensions, Certificate or negotiated CompressedCertificate, CertificateVerify and Finished in that order. | A successful client can report the selected parameters and the verified peer proof. The driver still owes the final client flight to the transport. |
| HelloRetryRequest | Server enters `wait_second_client_hello`. The retry transcript replaces the first hello with its message hash, then includes the retry and second hello. The client remains in `wait_server_hello` until a real selection. | No application session at the retry. Initial share count does not change the permitted groups. |
| Optional client certificate | A single CertificateRequest can precede the server certificate. The server waits for the client's Certificate. An empty list advances to Finished. A nonempty list requires CertificateVerify first. | A declined certificate supplies no fingerprint. A successful proof still requires account enrollment to use SASL EXTERNAL. |
| Accepted ticket | The server validates the binder. After EncryptedExtensions the client waits for Finished, skipping the fresh certificate and proof states. A strict hybrid profile still requires a new hybrid share. | The proof source is `resumed_psk`. The certificate and peer signature fields are absent. Any early-data result is separate. |
| Delegated credential | The client checks the credential against the authenticated parent and verifies the live proof with the delegated key. | The proof source is `delegated_credential`. An offered credential alone does not establish its use. |
| ECH | An accepted offer uses the inner handshake. On authenticated rejection the cover handshake advances to `ech_rejected` after Finished. Send the final flight and one `ech_required` alert, then close. | Only acceptance gives the application a session for the private name. A caller may copy authenticated retry configurations before it releases the rejected connection. |
| Server completion | In `wait_client_finished` the server verifies Finished and the end of the handshake epoch, advances the transcript and derives the resumption state. | The server may enter `connected` and issue a ticket. A failed verification cannot authenticate a client. |

The client returns no `sessionInfo()` before `handshakeDone()` or after a terminal read error. A completed peer `user_canceled` is advisory. [RFC 9846 §6.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-6.1) requires the sender to follow it with `close_notify`. An EOF alone leaves the peer's shutdown unconfirmed.

### Record version on a retry

The Go peer accepted the initial ClientHello and rejected the second one for all three ML-DSA server identities. Both records carried the compatibility value `0x0301`. [RFC 9846 §5.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.1) reserves that exception for the initial ClientHello. The [record writer](../../src/crypto/tls_client.zig) now starts with `0x0301` and uses `0x0303` for the second ClientHello and plaintext alerts. No handshake body, transcript or negotiated protocol version changed.

The tests inspect the record headers for group selection, a cookie retry, an early-data offer and ECH. The second retry still fails, and the generated plaintext alert starts with `15 03 03`. The [Go campaign](#go-tls-peer) requires the retry to finish with the selected hybrid group, a trusted chain and a fresh proof.

### Early data before and after a retry

The optional socketless TLS client used to send EndOfEarlyData with its initial application records. [RFC 9846 §4.6](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.6) requires the client to wait until it verifies the server Finished and knows the server accepted early data. The client now reserves a record in the early key budget, seals EndOfEarlyData under that key on acceptance, then seals Finished under the handshake key. The two counters advance when the entire output is ready. The receiver accepts these records together or in separate reads.

After a HelloRetryRequest the client omits `early_data` from the second hello and keeps the PSK offer and updated binder. EndOfEarlyData is absent. The server discards leading records already in flight only for a first hello that offered early data. It stops discarding as soon as the second hello starts and charges full wire bytes to its existing 16 KiB rejection limit. See [RFC 9846 §4.3.10](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.10).

The group 4587 test sends one early application byte in a 23-byte record. Both coalesced and split input led to a resumed handshake with no early delivery or consumed replay entry. Fresh application traffic then worked in both directions. The Onyx hybrid-only configuration continues to require early data off.

## Sender record accounting

The [record layer](../../src/crypto/tls_record.zig) applies an operational limit of **16,777,216 records per sending key** for AES-128-GCM and AES-256-GCM. That leaves about 29% below the full-size record figure in [RFC 9846 §5.5](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.5). ChaCha20-Poly1305 uses **4,294,967,296 records** as a local limit. [BCP 195 §4.4](https://www.rfc-editor.org/rfc/rfc9325.html#section-4.4) recommends the same AES-GCM limit for TLS 1.2 as TLS 1.3. These limits govern local sends. Receive sequence bounds and authentication checks remain independent.

| Owner | Counter and margin | Action at the boundary |
| --- | --- | --- |
| TLS 1.3 application data in userspace | Count all fragments of the entire write at the peer's record limit. Reserve one record under the old key. | Seal a KeyUpdate with the old key and the entire new batch with the next key. Commit after output preparation succeeds. Allocation failure leaves the current state available for retry. |
| TLS 1.3 handshake, tickets, control and early data | Count records within each traffic generation. Include pending reply bytes before later application data. | Early keys cannot rotate. Reject an oversized batch before output. A final alert may consume the last slot. |
| TLS 1.2 userspace | Include the encrypted Finished and subsequent application fragments in the same sending sequence. Leave one slot for a final control. | Refuse further application writes at the boundary. A new connection is needed to obtain a fresh key. |
| Linux kernel TX | Initialize from the attached sequence. Charge each submitted byte as a possible record, including any partial completion. Reserve five slots on TLS 1.3 or two on TLS 1.2 for fragmented controls. | Before a conservative estimate blocks a send, reconcile with the verified kernel tuple on the idle socket. Refuse an unverifiable or exhausted submission. A successful TLS 1.3 key installation starts a new generation. |
| Helix and kernel RX | Preserve independent directional sequences, epochs and queued bytes. Read offloaded sequences from the bound socket at capture. | Adopt the actual connection state. A process upgrade alone gives no additional record budget. |

The Linux estimate intentionally overcounts short or blocked sends. It avoids a kernel query for each normal write and never assumes one submission produces one record. Tests start sequences near the production limits or select a small test-only TLS 1.3 budget. No production configuration lowers or raises these limits.

### Send and handoff cases checked during review

1. **Peer shutdown.** Reading a peer close can disable export of fresh kernel parameters before the reciprocal close is sent. Use the already reserved kernel TX allowance for the one closing alert and retire the completed read hold. Tests deliver a real application record first, require a clean peer close and refuse a second reply.
2. **Deferred data.** A software write may cross the rotation threshold while the receiver processes a kernel control. Price the entire queued batch including a single 27-byte encrypted KeyUpdate when needed. Recalculate after a requested reply rotates the key. The send queue and snapshot decoder must agree on the resulting byte count. The test covers failed allocation and retry.
3. **A partially sent reply.** The kernel can have one slot left after accepting four bytes of a five-byte KeyUpdate. Capture and inspect the active epoch independently of the reserve needed to attach a new sender. Restore the exact remaining charge of one byte. The adoption test forces the fifth byte to block on the successor's first activation. Once writable, the successor finishes the reply and resumes reading. A new-key PING/PONG checks both directions.
4. **Advisory alert.** On a complete `user_canceled`, release the read hold and the credit reserved for a possible KeyUpdate response. With no further peer bytes, a new server write must still reach the peer. The regression uses kernel RX with software TX and then kernel TX. It checks PING/PONG once the previous send completes and the server resumes reading.
5. **No further kernel credit.** If a send is denied while the attachment spool owns the delivery lock, mark the affected physical connection for retirement. Retire it after releasing the lock. Tests cover active and idle receive paths, a blocked queue behind an existing send, and deferred activation. The denied connection retires once. The reactor and another connection continue to serve.
6. **Queued ciphertext before shutdown.** Once a software record enters the send queue its sequence has been consumed. Preserve the sealed prefix through an authenticated peer close, including a KeyUpdate in the queue. The peer must decrypt the prefix before receiving a single clean EOF.
7. **Queued plaintext before shutdown.** With kernel encryption, a submitted prefix can still belong to an outstanding send. Wait for that operation to release its storage, then discard the unsubmitted plaintext suffix. The peer receives the accepted prefix, one reciprocal close alert and EOF.

### QUIC packet protection

The [QUIC sender](../../src/proto/quic_conn.zig) uses a separate 1-RTT packet count. [RFC 9001 §6.6](https://www.rfc-editor.org/rfc/rfc9001.html#section-6.6) sets the AES-GCM limit at 8,388,608 encrypted packets per key. The implementation also uses this operational threshold for ChaCha20-Poly1305. This is a local choice for ChaCha20-Poly1305.

Before consuming the final slot for application traffic, rotate the key if the handshake is confirmed and no previous local update awaits confirmation. Otherwise reserve that slot for a close with `AEAD_LIMIT_REACHED`. An exhausted generation produces no further protected packet. Account for a packet as soon as sealing succeeds, including a path probe or a packet withheld after sealing. The `quic conn AEAD limit` tests exercise these boundaries. A separate SHA-384 test captures and restores the connection across an automatic key update. This evidence covers 1-RTT sends. Long-header traffic and connection-wide receive limits have different accounting.

## Fragmented ClientHello

The pinned [BoGo baseline](../../tools/bogo/expected-baseline.txt) initially returned 194 passes, 3 skips and 13 failures. Three representative failures also reproduced on `26138f14`. The common case was a valid ClientHello split over many small TLS records. The former count of 64 records could reject a short, steadily progressing handshake.

The [shared budget](../../src/crypto/tls_handshake_reassembly.zig) caps a reassembled ClientHello at 65,536 bytes including its handshake header. A second limit charges 98,304 wire bytes including every five-byte record header. Each progressing record must carry at least one byte, so at most 16,384 such records fit. Non-progress controls also have a 64-record ceiling and retain any stricter individual rule. The server scans coalesced fragments once before compacting the consumed prefix. The two TLS engines and dual-version dispatch use the same accounting.

The focused selection passed 84 ClientHello tests. Separate boundary checks exercise the exact limit and the next byte or control. With BoringSSL pinned at `5ac7567c234514157a504ff3fbedc0f5eddbf678`, BoGo then passed 207 cases with its original three skips and zero failures. The unchanged skip identities are `SendFallbackSCSV`, `ClientCertificateTypes` and `CheckClientCertificateTypes`. This result applies to the checked-in selection.

The later group changes made a retry with the wrong curve return `IllegalParameter` (alert 47). BoGo observed the alert in `SecondClientHelloWrongCurve-TLS13`, but the [shim configuration](../../tools/bogo/config.json) still expected the older Zig error name. The mapping for `:WRONG_CURVE:` now accepts `IllegalParameter` and `UnsupportedGroup` and drops the generic `BadHandshake`. The rerun matched the same 207 pass and three skip identities. No test was disabled or removed.

## Certificate and handshake size limits

The limits apply at different points in a connection. A declared message body, an incomplete handshake, a receive buffer and a transcript can contain overlapping data. Adding the limits together would give a misleading estimate of per-connection memory.

| Owner | Limit | What it counts |
| --- | ---: | --- |
| [TLS server](../../src/crypto/tls_server.zig) | 96 KiB | Buffered wire input before authentication. This is separate from the reassembled ClientHello. |
| TLS server | 256 KiB | Both the declared client Certificate body and the buffered client flight have this ceiling. The buffer also contains the handshake header and can contain the start of the next message. |
| TLS server | 64 KiB | Declared body for the other client flight messages, including CertificateVerify and Finished. |
| [TLS client](../../src/crypto/tls_client.zig) | 512 KiB | Declared server Certificate or CompressedCertificate body. Reassembly permits one additional 16 KiB plaintext record for coalesced input. |
| TLS client | 64 KiB | Other protected server handshake message bodies during negotiation. |
| [Certificate inflater](../../src/proto/cert_compression.zig) | 64 KiB | Maximum declared output. The inflated byte count must match the declaration exactly. |
| TLS client | 2 MiB | Retained transcript. This is distinct from the size of the certificate message. |

The [record layer](../../src/crypto/tls_record.zig) counts the encrypted inner content type and padding against the negotiated receive limit. At a limit of 64 bytes an unpadded record carries at most 63 content bytes. The `TLS record limit` tests include mutual authentication with that limit in both directions, split ticket and key-update messages, and application data. The [concurrency measurement](#concurrent-handshake-memory) covers the combined heap costs of a short-chain handshake.

### When certificate compression saves bytes

Under [RFC 8879 §4](https://www.rfc-editor.org/rfc/rfc8879.html#section-4), a peer that offers compression can still receive a plain Certificate. Armor now considers the complete encoded Certificate body before running zlib. Bodies larger than 65,536 bytes stay uncompressed. For a smaller body, the compressed payload must save at least nine bytes because the algorithm and two length fields take eight. Both alternatives have a four-byte handshake header.

The writer tests use synthetic payloads to check the boundary separately from X.509 trust. A 65,536-byte body compressed and inflated to the original length. A 65,537-byte body stayed plain. In each case the transcript matched the emitted message. Separate tests check savings of seven, eight and nine bytes and a full compressed handshake with an explicitly trusted Ed25519 certificate. The receiver maps a failed zlib decode or an inflated length outside the allowed bounds to fatal `bad_certificate` (42). The receive ceiling stays unchanged.

### Compression with post-quantum issuers

The [client flag](../reference/armor-cli.md#offer-certificate-compression) exposes the existing zlib decoder. The offer is optional. A successful connection alone says nothing about compression. Check the `certificate_compressed` field after verifying the identity, chain and proof.

The [OpenSSL 4.1.1 test](../../tools/armor_pq_compression_interop.py) uses a leaf and ML-DSA-44 intermediate under a separate ML-DSA-65 root. All connections select X25519MLKEM768 with ALPN `irc`. Each successful report must name both issuer signature schemes in leaf-first order. The matrix covers the three TLS 1.3 suites, direct and retried handshakes and both settings of the client flag.

| Leaf | Sessions | Compressed | Plain |
| --- | ---: | ---: | ---: |
| ML-DSA-44, -65 and -87 with strict proof and issuer policy | 36 | 0 | 36 |
| Ed25519 with strict issuer policy | 12 | 6 | 6 |
| Ed25519 with the server explicitly declining compression | 1 | 0 | 1 |

OpenSSL reported that it could not precompress the ML-DSA leaf chains. The 36 sessions exercised ordinary Certificate handling in that peer profile. The other six compressed sessions demonstrate that the client handles a compressed chain with ML-DSA issuer signatures. The driver also tested wrong roots and incorrect names on the ML-DSA-65 and Ed25519 paths. All four cases failed with their respective trust and identity errors. Each row was checked with native Debug, native ReleaseSafe and emulated AArch64 ReleaseSafe clients. These runs count the same cases in different environments.

A separate check of the compressed Ed25519 chain with ECH accepted both HPKE AEADs directly and after HelloRetryRequest.

### Which certificates the client verified

The [path verifier](../../src/crypto/x509_verify.zig) records the first
position of each distinct peer certificate before searching for a path.
Only the accepted path contributes positions to the [session
summary](../architecture/crypto.md#tls-client-session-information).
The anchor position counts entries in the configured trust store.
These two lists can differ because TLS permits extra certificates after
the leaf and a verifier can choose among cross-signs. See
[RFC 9846 §4.5.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.1)
and [RFC 5280 §6.1.1](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1.1).

In the [OpenSSL fixture](../../tools/armor_pq_compression_interop.py),
the peer sends six entries in this order.

| Position | Input | Result |
| ---: | --- | --- |
| 0 | Ed25519 leaf signed by an ML-DSA-44 intermediate | First path entry |
| 1, 2 | Two copies of an unrelated certificate | Unused |
| 3, 4 | Two copies of the intermediate signed by an ML-DSA-65 root | Position 3 selected |
| 5 | Copy of the issuing root | Only local configuration can establish trust |

Across both trust bundle orders, the client reported `[0, 3]` for the
peer entries and `[2308, 2309]` for the issuer schemes. The root moved
from slot 0 to slot 1 when the local bundle order changed. A bundle
containing only the unrelated root failed with the trust diagnostic
and no success output. The eight successful combinations cover plain
and compressed Certificates, direct and retried handshakes and both
bundle orders. The same checks on ordinary two-entry chains require
`[0, 1]` and local anchor 0.

The four clients were built with Zig 0.17.0 in Debug and ReleaseSafe
for Linux x86-64 and Linux AArch64 under QEMU. OpenSSL 4.1.1 completed
57 successful connections and five required refusals per build,
including the eight additional paths and the untrusted-root control.
The [Go test runner](../../tools/armor_bogo_pq_compression.go) completed
37 per build, checking both the path positions and the anchor, including
when the reported position is zero. The peer processes ran on x86-64.
This gives 228 OpenSSL successes, 20 expected refusals and 148 Go
runner successes. Run the [compression driver](../../tools/armor_pq_compression_interop.py)
with the native Armor executable or a wrapper that starts it under QEMU.
Use the [runner instructions](#compressed-ml-dsa-server-proofs) for the
second implementation.

The focused Zig checks passed 11 cases per native mode. They include a
policy-selected alternate cross-sign, a compressed flight split across
records at a 64-byte receive limit and direct leaf trust. The client had
verified a path before receiving Finished but still returned no public
session report at that point.

### Measuring the first two flights

The optional `--measure` run uses [a loopback relay](../../tools/armor_flight_measure.py) with the same two-certificate fixtures, AES-128-GCM, one initial share and no ECH or retry. The relay can delay the first client and server flights by 40 ms each. The slowest profile also adds the transmission time for the cumulative bytes in each flight at 125,000 bytes per second. It caps each measured flight at 64 KiB and leaves later records unpaced. Every trial must pass the identity, chain, proof and compression checks and take at least the requested delay and transmission time.

One Linux x86-64 ReleaseSafe run against OpenSSL 4.1.1 produced the following results. Each timing is the median of five fresh CLI processes after one warmup, from launch through successful exit. Byte counts include TLS record headers. The full project tests were running concurrently.

| Leaf | Zlib offered | Compressed | Client bytes | Server bytes | Local (ms) | 40 ms per flight (ms) | 40 ms per flight and 1 Mbit/s (ms) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| Ed25519 | No | No | 1,425 | 9,542 | 3.87 | 84.08 | 171.02 |
| Ed25519 | Yes | Yes | 1,432 | 9,003 | 3.88 | 84.09 | 167.00 |
| ML-DSA-65 | No | No | 1,421 | 14,717 | 4.44 | 84.92 | 213.08 |
| ML-DSA-65 | Yes | No | 1,428 | 14,717 | 4.66 | 85.37 | 213.49 |

For the Ed25519 leaf, the server saved 539 bytes and the client spent seven to offer zlib. The net 532 bytes correspond to about 4.26 ms at the simulated rate. The 32 extra DNS names share a suffix. Newly issued chains can compress to different lengths. For the ML-DSA-65 leaf the offer cost seven bytes and the server flight stayed the same size. This simulation omits packet loss, congestion and application traffic. Use an isolated host and a representative network for service latency decisions.

### Compressed ML-DSA server proofs

The [second compression driver](../../tools/armor_bogo_pq_compression.go) imports the Go **test runner** at the [pinned BoringSSL revision](https://github.com/google/boringssl/blob/5ac7567c234514157a504ff3fbedc0f5eddbf678/ssl/test/runner/handshake_server.go). The runner constructs the TLS messages and uses a Go zlib callback to compress the Certificate body. This is a conformance test. It makes no claim about compression support in a released BoringSSL library.

The peer expects a compatibility ChangeCipherSpec before the client's second flight. The [CLI option](../reference/armor-cli.md#tls-13-middlebox-compatibility) sends that record once, before the second ClientHello on a retry or before the encrypted client response on a direct handshake. It follows the no-early-data case of [RFC 9846 Appendix E.4](https://www.rfc-editor.org/rfc/rfc9846.html#appendix-E.4). The TCP test checks the full record `14 03 03 00 01 01` and its position. Without the flag, neither path sends this record. The driver rejects a request for compatibility mode with early data before writing any bytes.

All 37 sessions required a fresh ML-DSA server proof and both expected issuer signatures. The matrix has three leaf schemes, three cipher suites, direct and retried handshakes and two offer settings. In 18 sessions the callback ran once and Armor reported compression. In 18 sessions it never ran and Armor reported a plain Certificate. One additional session offered compression to a peer without the callback and also received a plain Certificate. The peer checked handshake completion and the negotiated parameters. The Armor report had to agree and identify a two-certificate native path. All 37 cases passed in native Debug, native ReleaseSafe and emulated AArch64 ReleaseSafe.

For each of the nine direct pairs the runner used the same chain and cipher suite with and without the zlib offer. A counter sums the bytes the server wrote through handshake completion, before shutdown. It excludes the client's offer and TCP/IP headers. The runner checks that the difference equals the change in the Certificate body, including the eight bytes for the compression algorithm and length fields. The unconfigured server must match the corresponding plain handshake.

In this sample, **compression added 21 bytes** in all nine pairs. Zlib added 13 bytes and the TLS format added eight. These fixtures use a single DNS name. The table shows the native ReleaseSafe run with AES-128-GCM. All columns after the leaf are byte counts.

| Leaf | Plain body | Zlib output | Compressed body | Server TLS bytes, plain | Server TLS bytes, compressed |
| --- | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 | 8,998 | 9,011 | 9,019 | 12,791 | 12,812 |
| ML-DSA-65 | 9,638 | 9,651 | 9,659 | 14,320 | 14,341 |
| ML-DSA-87 | 10,279 | 10,292 | 10,300 | 16,279 | 16,300 |

The test peer deliberately uses the compressed form whenever negotiated. Armor accepts it within the receive limit. The [Armor sender](../../src/crypto/tls_server.zig) would keep the plain form at these sizes. The result depends on the certificates and compressor. The test checks measured differences without requiring a particular saving.

For reproduction use Go 1.27 or newer and the checkout prepared by [the BoGo script](../../tools/bogo.sh). Run from the repository root with the pinned Go dependencies available in the local module cache.

```sh
repo="$PWD"
export GOCACHE="$repo/.zig-cache/armor-go"
mkdir -p "$GOCACHE"
(
  cd "${BOGO_CACHE_DIR:-$repo/.bogo}/boringssl" || exit 1
  test "$(git rev-parse HEAD)" = 5ac7567c234514157a504ff3fbedc0f5eddbf678 || exit 1
  CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local GOPROXY=off go run -mod=readonly \
    "$repo/tools/armor_bogo_pq_compression.go" "$repo/zig-out/bin/armor"
)
```

### Concurrent handshake memory

The [socketless measurement tool](../../tools/armor_handshake_memory.zig) uses a shared, explicitly trusted Ed25519 certificate and a fixed verification time. Each worker creates a new client and server. Both must complete the handshake, agree on the expected group and retry count, negotiate `irc` and exchange application bytes in both directions. The client must report a verified X.509 path and Ed25519 proof.

Each batch runs one profile at one concurrency. For the short certificate, five profiles, two handshake paths, three rounds, and batches of one, four and eight pairs give 390 connections. An empty initial share list forces a retry. GREASE is enabled throughout. Each pair generates two measurement rows, one per role. Its elapsed time and verified count appear on both rows. Count each pair once.

The allocator records requested heap bytes. Peak usage includes temporary handshake and echo buffers. For the retained measurement all workers release those buffers and wait with their connections open. The client and server have separate 8 MiB limits on live requested bytes. The allocator tests check cumulative charges and failed growth at a smaller limit. The run fails if any charge remains after teardown. Neither measure includes allocator overhead, thread stacks, the engine objects themselves or socket buffers.

Debug and ReleaseSafe on Linux x86-64 each completed 390 verified short-chain pairs with zero residual bytes. The ReleaseSafe engine objects occupied 19,520 bytes for a client and 3,712 for a server. The table gives the largest observed heap byte counts for each direct handshake profile. The last column sums both roles while eight pairs remained live. Per-role peaks can occur at different times.

| Client group policy | Client peak | Client retained | Server peak | Server retained | Eight pairs retained |
| --- | ---: | ---: | ---: | ---: | ---: |
| X25519 only | 5,059 | 3,147 | 4,130 | 2,223 | 42,960 |
| X25519MLKEM768 only | 11,192 | 9,374 | 14,362 | 8,738 | 144,896 |
| SecP256r1MLKEM768 only | 25,292 | 9,571 | 14,675 | 8,936 | 148,056 |
| Default three groups | 11,464 | 9,537 | 14,852 | 9,228 | 150,120 |
| Four groups with a group 4587 server | 29,286 | 12,013 | 21,110 | 15,371 | 219,072 |

The probe initially measured 24,901 retained client bytes with only group 4587 enabled. Releasing the optional key pair after the final ServerHello reduced that by 15,330 bytes. The pair remains available during a retry. With the same single-group policy and a retry, the client retained 9,749 bytes and eight pairs together retained 150,784 bytes. These measurements use one short certificate.

#### Long certificate chains

The same allocator and worker checks also cover a nine-certificate Ed25519 chain and a [five-certificate chain with ML-DSA issuers](../../tools/armor_handshake_memory_pq.py). Both use the default group policy, negotiate X25519MLKEM768 and prove possession of an Ed25519 leaf key. Each profile adds 78 connections, with three rounds at one, four and eight concurrent pairs for both direct and retried handshakes. The [ML-DSA wrapper](../../tools/armor_handshake_memory_pq.zig) passes the shared probe only public certificates, its verification time and test settings. Each trust anchor is held separately. The probe checks the selected chain, compares every presented certificate with the handshake transcript and checks the issuer IDs, leaf expiry and application echoes. The five issuer IDs in leaf-first order are `0x0904` followed by four `0x0905` values.

The table shows ReleaseSafe requested heap bytes. The DER column excludes the root. A retry is a TLS HelloRetryRequest after an empty initial share list.

| Presented certificates | DER bytes | Retry | Client peak | Client retained | Server peak | Server retained | Eight pairs retained |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| Nine Ed25519 | 3,256 | No | 25,560 | 23,636 | 32,687 | 14,225 | 302,888 |
| Nine Ed25519 | 3,256 | Yes | 24,256 | 23,657 | 32,477 | 13,916 | 300,584 |
| Five with ML-DSA issuers, OpenSSL 3.5.9 | 24,337 | No | 108,193 | 106,269 | 157,638 | 45,816 | 1,216,680 |
| Same algorithms, OpenSSL 3.5.9 | 24,337 | Yes | 106,889 | 106,290 | 157,428 | 45,507 | 1,214,376 |
| Five with ML-DSA issuers, OpenSSL 4.1.1 | 24,138 | No | 107,597 | 105,673 | 156,443 | 45,518 | 1,209,528 |
| Same algorithms, OpenSSL 4.1.1 | 24,138 | Yes | 106,293 | 105,694 | 156,233 | 45,209 | 1,207,224 |

Each build mode completed 624 pairs, including the 390 short-chain pairs and one long-chain run for each OpenSSL version plus the long Ed25519 chain. All tracked allocations returned to zero. The 24,337-byte credential increased retained memory for eight direct pairs from 150,120 to 1,216,680 bytes. This measures the two TLS engines together. A daemon capacity estimate would also need process memory, socket buffers and arrival rates.

#### Asymmetric TLS record limits

Run `python3 -B tools/armor_handshake_memory_pq.py --record-limits --optimize ReleaseSafe`. The [probe](../../tools/armor_handshake_memory.zig) keeps the 78 original pairs and adds 18 with the five-certificate chain. Each side independently offers 64, 1,024 or 16,385 octets. All nine combinations run directly and with a HelloRetryRequest. Each pair verifies the exact chain, X25519MLKEM768 and the Ed25519 handshake proof, then sends 32,777 application bytes each way.

| Receiver limit | Maximum content bytes | Protected application records received |
| ---: | ---: | ---: |
| 64 | 63 | 521 |
| 1,024 | 1,023 | 33 |
| 16,385 | 16,384 | 3 |

The [RFC 8449 limit](https://www.rfc-editor.org/rfc/rfc8449.html#section-4) includes the inner content type and padding. The probe checks the full inner length using the 16-byte tag size, authenticates every record and compares every fragment to the payload. Counts exclude handshake messages. Debug and ReleaseSafe passed the complete matrix with chains from both OpenSSL versions. Across the additional runs, maximum requested heap was 191,034 bytes at the client and 157,638 at the server. Both returned to zero after teardown. The two TLS engines communicate in memory. These figures include transient record buffers and exclude operating system network buffers.

### Daemon memory and first IRC response

The [Linux measurement tool](../../tools/armor_daemon_measure.py) starts a one-shard Onyx Server on IPv4 loopback with a disposable Ed25519 certificate. One profile permits only X25519. The other requires X25519MLKEM768. Both disable TLS 1.2 and resumption. The same client profile sends direct shares of 32 and 1,216 bytes respectively in a single ClientHello. Each client checks the ServerHello group, TLS 1.3, the private test CA, the name `localhost`, the exact leaf certificate, ALPN `irc` and the absence of resumption. The server must return a welcome for that client's nick and then a PONG with the client's exact marker.

One run starts 40 fresh daemons. Four warm-ups are excluded. The 36 measured batches cover two profiles, three concurrency levels, three rounds and two separate measurements. The 78 timing clients use a common start barrier within each batch. Their clocks start just before connecting. Each records the return of the TLS handshake, IRC 001 and the first matching PONG. Process launch, readiness checks, certificate generation and context construction precede the timer. The client still performs local TLS and application checks during the interval.

The other 78 clients pause for memory measurements. In each batch the coordinator samples the daemon at idle, after all TCP connects, inside all client callbacks for the server Finished, after all clients complete TLS and after all receive PONG. The last four readings use the same idle reference. The client Finished has yet to be sent at the callback barrier. The TLS milestone is a client observation. The PONG milestone also demonstrates that the server processed the application exchange.

The early driver failed to pick up the daemon version printed on standard error and then failed to supply the nickname in the memory run. The corrected tool verifies the ready banner and both listener endpoints before taking its baseline. A cancellation check confirmed that the child was reaped and both listeners closed. The complete Debug run passed 156 client checks and recorded 90 process samples. A separate check recomputed the timing intervals, checked each signed memory change and verified both executable hashes.

The following results use the earlier [ReleaseFast package](#local-linux-package-comparison) on x86-64 Linux 6.18.57 with CPython 3.14.10 and OpenSSL 3.5.9. The compiler and both test suites had finished before the run. The 156 measured connections completed. At eight concurrent clients, the median time from connect to TLS completion was 13.257 ms with hybrid exchange and 10.990 ms with X25519. The first matching PONG took 74.246 ms and 67.068 ms respectively. The gap includes client scheduling and IRC processing. A longer run with representative traffic and network conditions is needed to choose operational thresholds.

The timing columns use milliseconds since the client started connecting. Each cell gives the median, nearest-rank p95 and nearest-rank p99. Each row pools three batches, so observations from the same batch share scheduling and server load. With three or twelve observations, both upper percentiles equal the largest observation. These are local samples, too few to establish a service objective.

| Group | Concurrent clients | Clients timed | TLS | IRC 001 | First PONG |
| --- | ---: | ---: | ---: | ---: | ---: |
| X25519 | 1 | 3 | 3.158 / 3.351 / 3.351 | 45.730 / 45.886 / 45.886 | 46.637 / 46.803 / 46.803 |
| X25519 | 4 | 12 | 5.368 / 6.245 / 6.245 | 51.115 / 52.495 / 52.495 | 54.700 / 59.019 / 59.019 |
| X25519 | 8 | 24 | 10.990 / 11.625 / 11.634 | 58.678 / 60.925 / 61.122 | 67.068 / 68.826 / 68.976 |
| X25519MLKEM768 | 1 | 3 | 3.642 / 3.681 / 3.681 | 46.419 / 47.374 / 47.374 | 47.332 / 48.241 / 48.241 |
| X25519MLKEM768 | 4 | 12 | 5.697 / 6.567 / 6.567 | 51.047 / 51.985 / 51.985 | 55.560 / 57.625 / 57.625 |
| X25519MLKEM768 | 8 | 24 | 13.257 / 13.881 / 14.347 | 62.942 / 66.214 / 66.348 | 74.246 / 77.621 / 77.885 |

The memory columns give the median across three runs in KiB. Idle is the daemon's absolute resident set size. Each subsequent column is the median of three changes from the corresponding idle sample. Linux `VmRSS` is an approximate whole-process count. The raw report also retains `VmHWM`, the lifetime high-water mark. Neither identifies individual handshake allocations or includes kernel socket buffers.

| Group | Concurrent clients | Idle | TCP | Server Finished | TLS complete | PONG |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| X25519 | 1 | 18,684 | 428 | 1,328 | 1,460 | 2,568 |
| X25519 | 4 | 18,684 | 732 | 1,596 | 1,748 | 2,968 |
| X25519 | 8 | 18,684 | 780 | 1,888 | 2,052 | 3,364 |
| X25519MLKEM768 | 1 | 18,680 | 428 | 1,372 | 1,504 | 2,628 |
| X25519MLKEM768 | 4 | 18,676 | 732 | 1,664 | 1,812 | 3,044 |
| X25519MLKEM768 | 8 | 18,676 | 780 | 2,024 | 2,188 | 3,512 |

Reproduce on Linux with a CPython build exposing the TLS message callback and an OpenSSL client that supplies both direct shares. The report includes individual client records, all five memory readings per batch, tool versions and artifact hashes. The scratch directory must exist. No test credentials are needed in advance.

```sh
zig build package -Doptimize=fast --prefix "$PWD/.zig-cache/armor-measure"
python3 -B tools/armor_daemon_measure.py \
  --binary "$PWD/.zig-cache/armor-measure/bin/onyx-server" \
  --openssl "$(command -v openssl)" > .zig-cache/armor-daemon-results.json
```

#### Daemon comparison with a five-certificate chain

The [measurement driver](../../tools/armor_daemon_measure.py) also accepts `--chain long-mldsa65`. Its Ed25519 leaf and four intermediates totalled 24,318 DER bytes. The issuer keys in leaf-first order were ML-DSA-44 followed by three ML-DSA-65 keys. The separate trust anchor also used ML-DSA-65. The short profile presented one 394-byte certificate. Both profiles used Ed25519 for CertificateVerify. The driver compares the certificate bytes in presentation order, the verified path through the root and the actual handshake proof. OpenSSL first verified the complete long chain and then refused it with the leaf issuer missing at depth zero or the highest intermediate missing at depth three.

Both Debug and ReleaseFast completed 40 fresh daemon starts **per chain**. After excluding four warm-up batches, each run produced 78 timing observations, 78 separate clients for memory measurements and 90 RSS readings. The table gives ReleaseFast medians from the same host and CPU set during concurrent builds. Each memory change uses the idle RSS of its own daemon. The timing and memory columns come from different batches.

| Chain | Group | Clients | TLS (ms) | PONG (ms) | RSS change at server Finished (KiB) | RSS change at PONG (KiB) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Short | X25519 | 1 | 2.339 | 45.726 | 1,256 | 2,540 |
| Short | X25519 | 4 | 5.217 | 50.622 | 1,472 | 2,844 |
| Short | X25519 | 8 | 8.812 | 57.513 | 1,760 | 3,204 |
| Short | X25519MLKEM768 | 1 | 3.221 | 45.478 | 1,300 | 2,596 |
| Short | X25519MLKEM768 | 4 | 5.491 | 49.232 | 1,548 | 2,884 |
| Short | X25519MLKEM768 | 8 | 13.165 | 59.150 | 3,716 | 5,128 |
| Long | X25519 | 1 | 5.682 | 48.313 | 1,440 | 2,720 |
| Long | X25519 | 4 | 9.708 | 55.259 | 1,984 | 3,300 |
| Long | X25519 | 8 | 27.527 | 73.948 | 2,596 | 6,024 |
| Long | X25519MLKEM768 | 1 | 5.549 | 48.227 | 1,464 | 2,744 |
| Long | X25519MLKEM768 | 4 | 10.135 | 55.201 | 2,028 | 3,348 |
| Long | X25519MLKEM768 | 8 | 18.962 | 66.365 | 2,792 | 4,172 |

At eight clients using the hybrid group, the long chain added 5.797 ms to median TLS completion and 7.215 ms to median first PONG in this sample. The RSS measurements varied enough that the shorter chain sometimes had the higher median. Repeat with representative arrivals, network conditions and an otherwise idle host before setting a capacity limit.

```sh
python3 -B tools/test_armor_daemon_measure.py
for chain in short long-mldsa65
do
  python3 -B tools/armor_daemon_measure.py --chain "$chain" \
    --binary "$PWD/.zig-cache/armor-measure/bin/onyx-server" \
    --openssl "$(command -v openssl)" > ".zig-cache/armor-daemon-$chain.json"
done
```

#### First IRC response under controlled loss

The [timing probe](../../tools/armor_daemon_netem.py) measures one fresh
X25519MLKEM768 connection at a time. A short chain presents one certificate
and the longer chain presents five. Both use an Ed25519 server proof.
The longer chain includes ML-DSA-65 issuers. The probe checks the served
and verified chains, group, ALPN `irc`, TLS 1.3, lack of resumption, welcome
numeric 001 and the exact PONG for a fresh PING.

Each profile ran in a disposable QEMU/KVM guest with four virtual CPUs,
Linux 6.18.63, iproute2 7.0.0 and only the loopback interface. Each pair
used identical ReleaseSafe daemon and OpenSSL binaries. CPython 3.14.10
used OpenSSL 3.5.9. The guest received no host network adapter. The
[netem scheduler](https://man7.org/linux/man-pages/man8/tc-netem.8.html)
applied 15 ms in each direction. Both profiles used MTU 1500, queue limit
1000 and seed 781. Only the impaired profile requested 1% random loss.

For each guest, preconfigure that loopback profile at boot and run the
following command. Use `clean` for zero loss and `impaired` for 1%. The
probe reads counters and refuses an unexpected profile. It never changes
the scheduler or any network setting.

```sh
python3 -B tools/armor_daemon_netem.py --binary /work/onyx-server \
  --openssl /usr/bin/openssl --scratch-dir /work/.zig-cache \
  --profile "$profile" --trials 100 > "$profile.json"
```

The two chain profiles alternated in pairs, reversing order on every
other pair. Each chain had one excluded warm-up and 100 measured trials
per guest. A second run swapped the guests’ CPU assignments and repeated
the same profiles. There were 800 measured trials across the four guests.
Each trial used a fresh daemon and a fresh client context with
trust already loaded. Timing began immediately before TCP connect. The
TLS column ends when the verifying handshake returned. Additional checks
of certificate bytes and handshake parameters, IRC registration and one
PING exchange contribute to the PONG column. All values are milliseconds.
The three figures in each latency column give the median, p95 and p99 by
linear interpolation.

| Run | Loss | Chain | TCP through verified TLS | TCP through first PONG | Drops | Retransmitted segments |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| 1 | 0% | Short | 63.198 / 64.407 / 64.594 | 196.920 / 198.982 / 199.493 | 0 | 0 |
| 1 | 0% | Long | 156.840 / 159.302 / 159.636 | 290.497 / 293.244 / 293.717 | 0 | 0 |
| 1 | 1% | Short | 63.302 / 64.973 / 369.005 | 197.300 / 366.717 / 502.524 | 12 | 13 |
| 1 | 1% | Long | 157.146 / 287.844 / 1234.944 | 290.965 / 606.651 / 1368.925 | 29 | 30 |
| 2 | 0% | Short | 63.353 / 64.304 / 65.684 | 197.278 / 198.583 / 202.694 | 0 | 0 |
| 2 | 0% | Long | 156.876 / 157.956 / 161.603 | 290.852 / 292.409 / 298.053 | 0 | 0 |
| 2 | 1% | Short | 63.013 / 64.029 / 1161.865 | 196.589 / 366.226 / 1295.322 | 13 | 17 |
| 2 | 1% | Long | 156.441 / 290.151 / 1168.883 | 290.003 / 608.346 / 1302.164 | 30 | 42 |

Both runs recorded 394 and 24,318 bytes of presented DER. With loss,
the long-chain PONG median changed by less than one millisecond in each
run. The p95 rose by 313 ms and 316 ms respectively. The p99 varied
substantially across runs, especially for the short chain. A ten-trial pilot
had no measured drops for one chain. Treat such a sample as inconclusive.
The current probe preserves those observations and returns a nonzero
status. The [unit tests](../../tools/test_armor_daemon_netem.py) cover
counter resets, impossible timings, interruptions and missing loss evidence.

Drops and retransmissions are guest-wide counter changes around each
connection through its PONG. They cannot identify the packet, connection
or TLS phase affected. Counter windows can include earlier teardown.
The guests shared a build host. The chain profiles differ in size, depth
and issuer verification. These observations characterize this experiment
and cannot set a production service objective.

## Independent implementation checks

The [hybrid fixtures](../../src/crypto/x25519mlkem768_kat.zig) use OpenSSL 3.5.9 values for client share, decapsulation and server encapsulation. The [ML-DSA-65 tests](../../src/crypto/ml_dsa_kat.zig) and [ML-DSA-44 and -87 tests](../../src/crypto/ml_dsa_variants_kat.zig) load the checked-in NIST ACVP FIPS 204 signature verification data. Each parameter set has 6 accept and 24 reject cases, for 90 independent verdicts. The [SLH-DSA tests](../../src/crypto/slh_dsa_kat.zig) cover 27 accept and 24 reject cases over 12 parameter sets. The source headers identify the groups and case IDs. These checks establish implementation behavior for the tested vectors. They confer no module validation or local signing capability.

### Fixed CertificateVerify inputs

The [public fixtures](../../tools/fixtures/armor_mldsa_cv/README.md) use one public key per ML-DSA parameter set, two TLS roles and two transcript hashes. The 12 signatures come from OpenSSL 3.5.9. OpenSSL 4.1.1 independently verified all 12 after reconstructing each input from the public transcript. These are two versions of the same implementation family.

The [Zig tests](../../tools/armor_mldsa_cv.zig) exercise the TLS proof adapter. They use the role-specific context in the signed input specified by [RFC 9846 §4.5.2](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.2). The separate ML-DSA context is empty. In Debug and ReleaseSafe the adapter verified all 12 signatures and rejected the wrong role, altered transcript hash, truncated signature and mismatched scheme. These fixtures isolate signature verification. Live peer handshakes test the engines' own transcript construction and certificate selection.

The same public fixture test passed in ReleaseSafe on an AArch64 Linux musl build under QEMU user mode 11.0.5 on Linux x86-64. This checks the cross-compiled code path. Native hardware, operating-system trust stores and deployment performance require separate runs.

```sh
zig test -OReleaseSafe -target aarch64-linux-musl --dep onyx_server \
  -Mroot=tools/armor_mldsa_cv.zig -Monyx_server=src/root.zig \
  --test-cmd qemu-aarch64 --test-cmd-bin
```

### Isolated ML-DSA provider

The [vector runner](../../tools/armor_mldsa_acvp.py) pins six JSON files from [NIST ACVP-Server release 1.1.0.44](https://github.com/usnistgov/ACVP-Server/commit/c719d09ba78c58c8a2083f0967c23fafb2e088bc). It pairs prompts and expected results with the corresponding internal projections. The [standalone Zig tests](../../tools/armor_mldsa_acvp.zig) compare both encoded keys and the signature bytes with the NIST outputs. In the randomized cases the provider receives the published 32-byte randomness so the comparison is reproducible.

| Parameter set | Key generation case | Deterministic signing case | Randomized signing case |
| --- | ---: | ---: | ---: |
| ML-DSA-44 | 1 | 8 | 194 |
| ML-DSA-65 | 26 | 45 | 223 |
| ML-DSA-87 | 51 | 66 | 247 |

These are selected [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) examples for the Zig standard library. They cover the external pure signature interface with an empty context. The [TLS profile](https://www.ietf.org/archive/id/draft-ietf-tls-mldsa-06.html) uses that interface. The typed TLS role is part of the message being signed. This check alone cannot establish TLS interoperability, validate a cryptographic module or authorize use of a private key.

All nine cases passed in Debug and ReleaseSafe on Linux x86-64 and under AArch64 Linux user-mode emulation. The runner rejected a substituted prompt before invoking Zig. The separate `GAP-K5 verify-only` test passed in both native build modes. It checks the 1.x TLS boundary independently of the tools in this section.

The default invocation downloads the pinned public files. For offline reproduction, pass `--source-dir` with a local copy of the pinned `gen-val/json-files` directory. Only the two ML-DSA directories and their `prompt.json`, `expectedResults.json` and `internalProjection.json` files are needed.

```sh
python3 -B tools/armor_mldsa_acvp.py
zig build test-mod -Dtest-filter='GAP-K5 verify-only' --summary all
zig build test-mod -Dtest-filter='GAP-K5 verify-only' -Doptimize=safe --summary all
```

### Fixed-input signing with a test CA

The [fixture signer](../../tools/armor_mldsa_sign.zig) is a standalone executable outside the Armor library, CLI and daemon. Its [credential provider](../../tools/armor_mldsa_credential.zig) accepts a root and a directly issued leaf in DER, checks validity and the issuing signature, then matches the role, DNS name, usage and public key. The [test harness](../../tools/armor_mldsa_sign_interop.py) uses a temporary Ed25519 CA and six distinct ML-DSA credentials. The signer reads only the 54-byte seed form of [RFC 9881 §6](https://www.rfc-editor.org/rfc/rfc9881.html#section-6) from stdin. Encrypted keys, expanded keys and combined encodings are outside this profile. The command signs only the [embedded public transcript](../../tools/fixtures/armor_mldsa_cv/README.md).

The Zig provider uses fresh OS randomness for each signature. Armor verifies the result before the subprocess writes it. The harness reconstructs the signed input separately and verifies the proof with both OpenSSL and [the OpenJDK SUN provider](../../tools/ArmorMldsaVerify.java).

| Signer build | Peer tools | Successful proofs | Rejected inputs |
| --- | --- | ---: | ---: |
| Linux x86-64 Debug | OpenSSL 3.5.9 and OpenJDK 25 | 12 + 2 | 25 |
| Linux x86-64 ReleaseSafe | OpenSSL 4.1.1 and OpenJDK 25 | 12 + 2 | 25 |
| Linux AArch64 ReleaseSafe under QEMU 11.0.5 | OpenSSL 3.5.9 and OpenJDK 25 on the host | 12 + 2 | 25 |

Each run covers three parameter sets, two roles and two transcript hashes. The two additional proofs use a replacement ML-DSA-65 server credential and then the original credential again. Both mismatched key and leaf pairs failed. Other rejections covered a different CA with the same name, unsuitable or missing extended key usage, incorrect DNS identity, expiry, an end entity with certificate-signing usage, and invalid credential encodings. Each failure returned exit status 1 with empty stdout and the exact expected error. The harness requires an explicit success message from each verifier. Its negative controls check that an unrelated file error and an empty response from a verifier cannot pass.

Seven focused tests passed in all three builds after the provider extraction. A separate native ReleaseSafe check used a P-256 direct issuer and a one-day CA certificate. OpenSSL 3.5.9 and OpenJDK 25 verified another 12 fixed proofs. Each proof in this section uses a new process. The synthetic PKI is disposable. Never supply an operator key to these tests.

The provider accepts a SHA-256 or SHA-384 transcript digest and constructs the role-specific [TLS input](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.2) itself. The separate [ML-DSA context](https://www.ietf.org/archive/id/draft-ietf-tls-mldsa-06.html) stays empty. The provider retains the intersection of the leaf and issuer validity periods and checks it at signing time. It wipes the mutable key input on exit from import and erases its owned seed on teardown. These checks cover the application's explicit buffers. They do not establish hardware-backed custody or formal erasure guarantees.

```sh
mkdir -p .zig-cache
for mode in Debug ReleaseSafe; do
  zig test "-O$mode" --dep onyx_server \
    -Mroot=tools/armor_mldsa_sign.zig -Monyx_server=src/root.zig
  zig build-exe "-O$mode" --dep onyx_server \
    -Mroot=tools/armor_mldsa_sign.zig -Monyx_server=src/root.zig \
    -femit-bin=".zig-cache/armor-proof-$mode"
  python3 -B tools/armor_mldsa_sign_interop.py --signer ".zig-cache/armor-proof-$mode"
done
```

### Credential rotation with outstanding handshakes

The [experimental registry](../../tools/armor_mldsa_registry.zig) is synchronous and owned by one caller. It can hold one staged candidate, one active credential and one previous credential. Each credential stays at a stable address when those roles change. Only references move. The caller that selects a leaf receives its own copy of the public DER and a single-use identifier for the proof.

Each registry allows eight concurrent selections and remembers up to 16 withdrawn certificate fingerprints. Staging reserves room to withdraw every resident credential. A full table refuses new candidates. The registry checks certificate validity against wall time and enforces the selection deadline against monotonic time. An expired or cancelled selection cannot sign. Withdrawing a generation invalidates outstanding selections and erases its seed. The table is process-local and applies to the exact certificate. An [issuer revocation list](#revocation-of-local-signing-credentials) can also deny a serial after restart. Retiring every certificate for a key and coordinating a fleet still need an external policy.

The [rotation driver](../../tools/armor_mldsa_rotation_interop.py) issued 18 distinct credentials, using a separate disposable Ed25519 CA for each combination of TLS role and ML-DSA parameter set. It ran [the Zig scenario](../../tools/armor_mldsa_rotation.zig) for all six combinations. Each scenario used SHA-256 of the public fixture for the first proofs from A, B and C. For A after rollback, both programs independently appended the ASCII bytes ` after rollback` to the fixture before hashing it. This distinguishes the second proof from the first even though both use A's key.

| Event | Expected signing credential |
| --- | --- |
| A was selected before B became active. Trying to promote C while A still had a borrower failed. | A |
| The next selection used the active credential. | B |
| The registry rolled back to the retained, valid predecessor. | A |
| C became active and A was withdrawn. An outstanding selection of A failed without changing the output buffer. | C |

OpenSSL and OpenJDK 25 each verified all 24 proofs. Each rejected all 48 pairings with the other two credentials and all 12 swaps of the A proofs across transcripts. The harness requires a specific invalid-signature result from both verifiers. Truncated input, a trailing byte and a mismatched second key each produced a typed failure with no signature output. The runner checks that the first selections from two registries cannot cancel one another. It also injects an allocation failure at each step of registry initialization and candidate staging, checks allocation balance, confirms the active generation survives and retries staging.

The rotation driver passed in Debug and ReleaseSafe on native Linux x86-64 and emulated Linux AArch64 under QEMU. OpenJDK 25 verified every run on the host, alongside OpenSSL 3.5.9 for Debug and 4.1.1 for ReleaseSafe. Each run also checked six revocation scenarios in separate registries. Credential A lost signing permission. B could still sign and C stayed staged. The scenarios interleave operations on one owner. They do not exercise simultaneous mutation from multiple threads.

```sh
zig test -OReleaseSafe --dep onyx_server \
  -Mroot=tools/armor_mldsa_registry.zig -Monyx_server=src/root.zig
zig build-exe -OReleaseSafe --dep onyx_server \
  -Mroot=tools/armor_mldsa_rotation.zig -Monyx_server=src/root.zig \
  -femit-bin=.zig-cache/armor-rotation
python3 -B tools/armor_mldsa_rotation_interop.py --runner .zig-cache/armor-rotation \
  --openssl /path/to/openssl-4.1.1
```

### Experimental ML-DSA server handshakes

The [loopback executable](../../tools/armor_mldsa_server.zig) declares `ArmorTlsV2ServerIdentity` at its Zig root. Only a root with that declaration has the [experimental server initializer](../../src/crypto/tls_server.zig). The regular Armor 1.x configuration, signing keys, CLI and Onyx Server listener retain their existing signing options. The test executable reads disposable seed-only credentials from stdin and binds an ephemeral IPv4 loopback port.

The server selects one ML-DSA leaf for `localhost` during the first ClientHello. Across a HelloRetryRequest it checks the cipher suite, leaf and issuer fingerprints, proof scheme and transcript hash length. Before sending CertificateVerify, the engine verifies the provider's signature with the selected leaf. This matrix uses TLS 1.3, X25519MLKEM768, ALPN `irc` and a direct Ed25519 issuer. A [second matrix](#direct-p-256-issuers) uses ECDSA P-256.

The [peer driver](../../tools/armor_mldsa_server_interop.py) ran each row below with ML-DSA-44, -65 and -87 unless a single scheme is specified. Counts are per run.

| Client and case | Connections | Evidence |
| --- | ---: | --- |
| OpenSSL, steady credential | 18 | All three TLS 1.3 suites, both direct and retried. OpenSSL verified trust and hostname, reported the exact proof scheme, returned the expected leaf DER and received its application data back. |
| OpenSSL, renewal between ClientHellos | 6 | The retried connection finished with A. On the same listener the next connection used B. OpenSSL compared both leaves and verified both echoes. |
| OpenSSL, withdrawal between ClientHellos | 3 | The peer sent the second ClientHello and failed to connect. The server reported `WithdrawnCredential`. This check makes no assertion about the alert received by the peer. |
| Armor 1.x client | 6 | Strict ML-DSA proof verification passed directly and after a retry. JSON reported the separate Ed25519 issuer signature. The client closed without sending application data. |
| Armor 1.x, ML-DSA-65 server | 3 | The wrong server name, no ML-DSA offer and a policy requiring ML-DSA issuers each failed. The test checks both the client's refusal classification and the server's error. The provider maps a name mismatch to `InternalError`. |
| Go 1.27.5 | 3 | The standard library verified the chain and hostname and checked a 22-byte echo. No client credential was requested. Go's local signature field gives no evidence of the server scheme. |

The server ran natively on Linux x86-64 in Debug with OpenSSL 3.5.9 and 4.1.1, and in ReleaseSafe with OpenSSL 3.5.9 and 4.1.1. The Linux AArch64 ReleaseSafe server also passed under QEMU 11.0.5 with OpenSSL 3.5.9 on the host. All clients ran natively. This matrix covers the single-identity mode. The [mixed mode](#mixed-server-credentials) and [CRL restart checks](#local-crl-state-across-restarts) use separate drivers.

Build the regular Armor client using the [reproduction steps](#reproduction) and use only disposable test credentials.

```sh
zig build-exe -OReleaseSafe --dep onyx_server --dep tls_transport \
  -Mroot=tools/armor_mldsa_server.zig -Monyx_server=src/root.zig \
  --dep onyx_server -Mtls_transport=src/cli/tls_transport.zig \
  -femit-bin=.zig-cache/armor-mldsa-server
python3 -B tools/armor_mldsa_server_interop.py \
  --server .zig-cache/armor-mldsa-server --armor zig-out/bin/armor \
  --go /path/to/go --openssl /path/to/openssl
```

### Process-separated ML-DSA server signing

The [worker contract](../architecture/crypto.md#experimental-ml-dsa-signing-in-a-separate-process)
uses separate Linux executables for TLS and signing. A fresh pair serves
one connection. The supervisor generates disposable keys and removes the
private files before starting either worker. It passes the private input
only to the signer. The supervisor and both workers run as the same user.

Four builds used Zig 0.17.0 in Debug and ReleaseSafe on Linux x86-64 and
emulated Linux ARM64. The two ARM64 workers ran under QEMU. All peer
clients ran natively on x86-64. Each build ran against OpenSSL 3.5.9 and
4.1.1. The first three exercises each ran eight times. The lifecycle
script ran once per build with OpenSSL 4.1.1.

| Exercise | Observed across the builds |
| --- | --- |
| [Ed25519 issuer](../../tools/armor_custody_interop.py) | 144 OpenSSL echoes, 48 Armor JSON sessions and 16 other successful connections for revocation controls. Four runs also completed 12 Go 1.27.5 echoes in total. All 32 required refusals and eight cancellations matched the expected outcomes. |
| [ML-DSA issuers](../../tools/armor_custody_strict.py) | 288 direct and retried connections, 120 successful connections during recovery checks and 120 required refusals. |
| [Supervisor checkpoint recovery](../../tools/armor_custody_recovery.py) | 216 verified connections, including 96 reference loads, and 336 required refusals across the three ML-DSA issuers. |
| [Process interruptions](../../tools/armor_custody_lifecycle.py) | All 12 paired checks passed, covering signer loss after selection, delayed end of key input and delayed listener acceptance. |

**Peer observations.** The Ed25519 issuer runs used all three ML-DSA
server schemes, all three TLS 1.3 suites and both handshake paths with
OpenSSL. Each trace checked the exact presented leaf, the server proof
scheme, the expected hello counts and one incoming `close_notify`.
The Armor client required an ML-DSA proof and reported an Ed25519 issuer.
Go verified the chain, the name, X25519MLKEM768 and application traffic.
Its client signature field describes the local credential only.

For ML-DSA issuers, each run covered the nine issuer and proof combinations
with OpenSSL and Armor, directly and with HelloRetryRequest. OpenSSL
checked the exact leaf and wire proof. Armor independently required both
ML-DSA policies and checked the issuer signature identifier. Both clients
required X25519MLKEM768 and negotiated ALPN `irc`.

**Revocation at signing.** A current replacement CRL allowed a pending
handshake to finish. A CRL withdrawing the pinned credential stopped
the next handshake after the second ClientHello. The peer received no
Certificate, CertificateVerify or Finished. The persisted decision matched
a separate load using a different eligible credential. A restart with
the old list and another with the revoked leaf both failed before the
server announced a listener. The replacement leaf succeeded.

A separate missing-file case left the minimum number unchanged.
Reopening the old signed list then failed because a refresh was still
pending. Supplying the next valid list recovered the exact expected
issuer record. An external service would still need to retain this
decision independently of the local filesystem.

**Restoring the signer.** Each recovery run used three disposable
authorities. Per authority, four connections established reference
records and five confirmed the permitted recovery paths. Fourteen
attempts had to fail. An ordinary start in a fresh directory failed
even with the correct checkpoint. Explicit bootstrap with the same
checkpoint preserved it byte for byte before a missing list stopped
startup. The next worker rejected the older list and the revoked leaf.
It accepted the eligible replacement with the current list.

A restored old backup retained the newer checkpoint even after the stale
list failed. A pending refresh survived both a fresh restore and a restart
with an older checkpoint. Only the newer list cleared the requirement.
A different issuer with the same name and algorithm and a record with a
damaged checksum both failed without creating or replacing a record.
The supervisor supplied the checkpoints locally. These tests assume the
supervisor has already authenticated the source and retained the newest
copy.

**Process ownership.** A relay waited for a genuine HelloRetryRequest,
then released it unchanged with either a live signer or a terminated one.
Only the live control completed the echo and authenticated shutdown. A
new pair could reopen the unchanged state and negotiate again in both
cases. In two other comparisons the test paused a worker, queued EOF or a
loopback connection, and resumed it after 50 ms or 10.6 seconds. The
late input never established a CRL record. The late connection ended
with `AcceptTimeout`. The [receipt tests](../../tools/test_armor_custody_interop.py)
reject crashes and incomplete output as evidence of policy enforcement.
All five passed.

Build and run from the repository root on Linux. For Debug, substitute
`-Odebug` for `-Osafe`. For cross builds add `-target aarch64-linux-musl`
before each module declaration and pass `--qemu /path/to/qemu-aarch64` to
each driver. The regular Armor client stays native. Provide `--go` only
to the first driver for the optional Go checks.

```sh
umask 077
ulimit -s unlimited
out=.zig-cache/armor-custody
mkdir -p "$out"
zig build install
zig build-exe -Osafe --dep onyx_server \
  -Mroot=tools/armor_custody_signer.zig -Osafe -Monyx_server=src/root.zig \
  -femit-bin="$out/signer"
zig build-exe -Osafe --dep onyx_server --dep tls_transport \
  -Mroot=tools/armor_custody_server.zig -Osafe -Monyx_server=src/root.zig \
  -Osafe --dep onyx_server -Mtls_transport=src/cli/tls_transport.zig \
  -femit-bin="$out/server"
python3 -B tools/test_armor_custody_interop.py
python3 -B tools/test_armor_custody_listener.py
python3 -B tools/test_armor_custody_drain.py
python3 -B tools/test_armor_custody_checkpoint.py
zig test -Osafe tools/armor_custody_source.zig
zig test -Osafe tools/armor_custody_checkpoint.zig
zig test -Osafe tools/armor_custody_pool.zig
zig test -Osafe tools/armor_custody_witness.zig
zig build-exe -Osafe tools/armor_custody_witness.zig -femit-bin="$out/witness"
zig build-exe -Osafe tools/armor_custody_checkpoint.zig -femit-bin="$out/checkpoint"
run_custody_check() {
  driver=$1
  shift
  OPENSSL_CONF=/dev/null python3 -B "tools/armor_custody_$driver.py" \
    --signer "$out/signer" --server "$out/server" \
    --armor zig-out/bin/armor --openssl /path/to/openssl-4.1.1 "$@"
}
for driver in interop strict recovery lifecycle batch service \
    service_lifecycle service_storage service_periodic service_schedule \
    service_cadence service_rollover service_trust service_handoff \
    service_continuity service_listener service_waves service_timeout service_drain
do
  run_custody_check "$driver" || exit 1
done
run_custody_check service_restart --at-limit
run_custody_check service_checkpoint --checkpoint "$out/checkpoint"
run_custody_check service_witness --witness "$out/witness"
run_custody_check service_witness_faults --witness "$out/witness"
```

Each build passed 11 cases rooted at `tools/armor_custody_source.zig`,
37 at `tools/armor_custody_server.zig`, 17 at `tools/armor_custody_pool.zig`,
31 at `tools/armor_custody_witness.zig` and 32 at
`tools/armor_mldsa_crl_args.zig`. Run `zig test` with the server module
arguments above for the server cases. For CRL handling, use the
signer module arguments with
`-Mroot=tools/armor_mldsa_crl_args.zig`. Omit `-femit-bin` for native tests.
A cross build needs `--test-no-exec`, an output path and an explicit run
of the resulting binary under the emulator.

These tools do not change the deployed daemon or the ordinary Armor 1.x
signing API. They do not establish independent operating-system identities,
managed key storage, concurrent signing throughput or production handoff.

### Concurrent TLS workers

The [batch driver](../../tools/armor_custody_batch.py) uses the same
binaries and arguments as the single-connection checks. Each run covers
three ML-DSA issuers. The four Linux builds each ran against OpenSSL
3.5.9 and 4.1.1. Each build also passed the 54 cases rooted at
`tools/armor_custody_signer.zig` with the signer module arguments above.

| Check | Evidence across eight runs |
| --- | --- |
| Bounded admission | 24 refusals before seed input for repeated descriptors, duplicate handles and nine endpoints. None created an issuer record. |
| Overlapping pins | 24 groups of eight simultaneous selections. Each held a real HelloRetryRequest. Seven retries were released together, with the first connection still waiting. All 192 finished with verified OpenSSL echoes and authenticated shutdown. |
| Shared issuer refresh | 96 attempts stopped when a list revoked the pinned leaf. Another 48 stopped on a missing list. Supplying a valid file after the first failure could not rescue the other waiting slot. No peer received a Certificate, CertificateVerify or Finished in these cases. |
| Cancellation and expiry | 24 cancellations before ClientHello, 24 cancellations after a verified retry and 24 idle selection deadlines. In every group a fourth slot completed a direct connection before the idle slot expired. |
| Durable state | 120 successful single-worker controls or recoveries and 48 required restart refusals. The updated record matched the independent reference for the same issuer. |

The socket waits can overlap. The signer serializes registry updates and
signatures. The first proof can require an issuer refresh. All proofs
wait for that decision within their own leases.

### Supervised signer admission

The 23 drivers in the [signing exercise](#process-separated-ml-dsa-server-signing)
completed 156 runs across four builds. Sixteen drivers used both
OpenSSL versions, including the refresh, shutdown and checkpoint checks.
The two lifecycle drivers, restart, storage and three periodic update
drivers used 4.1.1. Direct issuer, mixed handoff and listener mode checks
contributed eight runs each. Four [rotation runs](#credential-rotation-with-outstanding-handshakes)
brought the total to 184. Checksums matched for the input sources and
binaries before and after the recorded runs. Two earlier ARM64 Debug
admission runs stopped after the first issuer with a harness failure
under concurrent load. Both passed with the same binaries and time
limits when repeated under lighter load. The initial failures did not
identify a specific failed assertion. The table below uses the completed
runs.

The [supervisor](../../tools/armor_custody_service.py) starts the
[experimental Linux signer](../architecture/crypto.md#experimental-ml-dsa-signing-in-a-separate-process)
with `--admit`. It sends a new local channel for each TLS worker. The
signer holds one issuer lock while its pool reuses up to eight threads.
The peer runs on loopback with disposable credentials. A successful
handshake requires both the signer receipt and the peer's own checks.

Each Linux build ran the service driver with OpenSSL 3.5.9 and 4.1.1
against all three ML-DSA issuers. The eight runs covered the following
cases.

| Case | Observed result |
| --- | --- |
| Reuse under load | In each of 24 groups the supervisor held eight real HelloRetryRequests. Seven siblings and two new workers completed while the first retry waited. All 240 handshakes completed. |
| Cancellation | 24 cancellations before selection and 24 after a retry. All 24 following strict Armor connections succeeded. |
| Revocation | 24 initiating workers, 24 waiting workers and 24 new workers failed. The signer persisted the same decision as an independent reference. A restart with the withdrawn credential failed. The replacement succeeded. |
| Missing list | The same three workers per group failed even when the file became available after the first refusal. The pending record prevented restart on the old list. A valid newer list restored service. |

The supervisor timed each new admission through verified TLS completion
and receipt while the first retry waited. Each range covers twelve
samples on this host, with other tests running concurrently. The ARM64
measurements include user-mode QEMU. These are functional checks on
slot reuse. They cannot predict service latency.

| Linux target | Debug | ReleaseSafe |
| --- | --- | --- |
| Native x86-64 | 90–225 ms | 30–46 ms |
| Emulated ARM64 | 645–1,084 ms | 236–324 ms |

**Failure-site diagnostics.** The [service driver](../../tools/armor_custody_service.py)
now reports the innermost driver function and line on unexpected failures
without echoing child output, exception text or private paths. Its
[unit checks](../../tools/test_armor_custody_drain.py) verify that foreign
frames are skipped and private markers are withheld. All eight runs across
Debug and ReleaseSafe, native x86-64 and emulated ARM64, and OpenSSL
3.5.9 and 4.1.1 passed again after that change.

The [lifecycle](../../tools/armor_custody_service_lifecycle.py) and
[restart](../../tools/armor_custody_service_restart.py) drivers ran with
OpenSSL 4.1.1 in all four builds. Per build they verified the following.

- Three invalid admission counts failed before key input. Thirty-two
  consecutive groups each filled all eight registry slots, cancelled
  all eight pins and checked channel closure. A direct connection and
  a retry succeeded at ordinals 257 and 258.
- Seven cancellations and one expired pin freed capacity. The signer
  handled a new connection more than 30 seconds after activation.
  A separate signer with no admissions expired. Both retained their
  original issuer record.
- A held retry completed after the supervisor disconnected. The signer
  reported failure because control was lost. Two further groups of
  three retries drained after the supervisor closed its write side,
  one group spanning a successful list update.
- Terminating the signer with three pins outstanding produced no worker
  receipts and no authentication flight. New supervised connections
  succeeded after the two drains and the interruption. Each recovered
  the expected issuer history.

The restart driver also ran with `--at-limit`. It used all 65,535
admissions in a single signer per build. After 65,533 pin cancellations,
a retry and a direct TLS connection completed on the final two ordinals.
The proof on the retry required the newer signed CRL. A replacement
signer accepted a fresh connection on the resulting issuer record.
A fixed byte fixture checks the signer's public identity encoding for
the initial announcement and both supported transcript hash lengths.

**Delayed storage.** The [storage driver](../../tools/armor_custody_service_storage.py)
ran on all four builds with OpenSSL 4.1.1. A private Linux FIFO held
the reader after the pending issuer decision was durable. Eight other
slots cancelled during that wait, including one admitted after a slot
became free. The largest observed cancellation time, rounded down to
whole milliseconds, was 1 ms. The driver enforces a 1,000 ms test limit.

The supervisor released a second retry roughly four seconds after the
first. The first expired while the second remained live. After the
supervisor supplied the newer list, the second completed and the saved
issuer record matched a separately initialized reference. In another
run the reader received an empty list. Both released retries and a
new worker failed. Restart on the old list failed, then the newer list
restored service.

The single-worker control kept a duplicate of the TLS endpoint so it
could observe the signer closing its side at expiry, independently of the
TLS process timeout. The signer stayed alive until the list arrived and
saved the accepted decision despite the failed connection. A permanently
blocked read can still delay process exit and release of the issuer lock.

### Live issuer retention

The [witness](../../tools/armor_custody_witness.zig) saved public issuer
records while the signer was running. The [recovery driver](../../tools/armor_custody_service_witness.py)
and [interruption driver](../../tools/armor_custody_service_witness_faults.py)
each ran eight times with OpenSSL 3.5.9 and 4.1.1 on native Linux
x86-64 and emulated Linux ARM64, in Debug and ReleaseSafe.

Across 24 issuer trials, the driver checked that both directories were
locked and both held the exact pending record while a periodic refresh
waited for a signed list. It killed the signer, required the witness
to report an unsuccessful stop and moved the primary directory offline.
With only an older checkpoint and list, the replacement refused to start.
A newer signed list allowed a verified echo. A later revocation survived
a refused activation and another restore from an older backup. All 24
eligible replacements served the original queued client.

The second driver relayed the public witness packets for an ML-DSA-65
issuer. Each build and peer combination checked ten outcomes.

| Event | Observed outcome across eight runs |
| --- | --- |
| Duplicate startup receipt | The two records had identical bytes and different sequence numbers. Reusing the first receipt for the second write prevented activation in every run. |
| Normal exchange | All eight held TLS retries completed. The signer and witness confirmed the same final record and exited successfully. |
| Disconnected witness, missing or stale receipt, write failure or timeout | Seven cases per run stopped all 56 retries before server authentication. The driver checked the exact record in each directory, including the cases where only the witness advanced. All replacements completed a verified TLS exchange with the current list. |
| Lost final receipt | All eight workers returned a signed result and completed TLS. The witness exited successfully. Dropping its final reply caused the signer to exit unsuccessfully. Both records survived and each replacement completed a verified exchange. |

The write failures used a temporary change to the test directory mode.
The timeout case withheld a pending receipt under a 1,500 ms read budget.
These checks exercise [local supervision](../architecture/crypto.md#experimental-ml-dsa-signing-in-a-separate-process)
on a functioning filesystem. They leave power loss, remote storage,
independent operating-system identities and simultaneous rollback of
both copies untested.

### Supervisor checkpoint retention

The [checkpoint tool](../../tools/armor_custody_checkpoint.zig) and
[supervised recovery driver](../../tools/armor_custody_service_checkpoint.py)
ran on Linux x86-64 and emulated ARM64, in Debug and ReleaseSafe.
Each of the eight runs used OpenSSL 3.5.9 or 4.1.1 with three separate
ML-DSA issuers. The 24 issuer trials checked the complete 158-byte
record after each change. All signing keys were disposable.

| Event | Observed result |
| --- | --- |
| Failed refresh | A missing file stopped both the original worker and a later one. All 48 workers failed before sending authentication messages. Capture failed while the signer held the lock and succeeded after exit. |
| Restored storage | The pending decision prevented an old list from reopening either a fresh directory or an older backup. A newer signed list allowed all 48 supervised connections to complete a verified echo. |
| Revocation during startup | The signer rejected its retiring credential before activation but retained the newly verified list. A capture from an older source could not lower that decision. |
| Unavailable original directory | After moving the original directory offline, the supervisor read the retained record. The retiring credential failed again. Each eligible replacement served the original queued client on the same listener, for 24 verified echoes. |
| Higher minimum without a list | Failed first startup retained the required number without claiming a verified snapshot. The supervisor combined it with an older verified record. An intermediate signed list failed. All 24 connections using the required list and an eligible credential succeeded. |
| Invalid input | A different issuer, damaged source record, absent source directory and absent retained directory each caused a controlled failure. Valid records stayed unchanged. |

Each build passed 24 Zig cases rooted at the checkpoint tool. Seven
[supervisor checks](../../tools/test_armor_custody_checkpoint.py)
cover argument framing, witness descriptor ownership and cleanup.
They distinguish controlled refusals from crashes,
wrong diagnostics and unexpected activation. In a separate local check,
redirecting the tool's stdout to `/dev/full` made initial capture and
replacement exit unsuccessfully on each build. Reopening recovered
the new record in all eight cases. A failed acknowledgement does not
prove the old state survived.

The [capture procedure](../architecture/crypto.md#experimental-ml-dsa-signing-in-a-separate-process)
requires trusted directories and one supervisor. These tests model an
unavailable source after a successful copy. They do not cover a loss
before capture, rollback of both stores or a second host.

### Refresh read and shutdown deadlines

Each of the four Linux builds ran both drivers with OpenSSL 3.5.9 and
4.1.1. They used a disposable ML-DSA-65 issuer. The [read tests](../../tools/armor_custody_service_timeout.py)
set `--refresh-timeout-ms 1500`. The signer starts the clock before
saving the pending decision. The observer starts later, when it can
read that exact record. Times below are observations rounded down to
whole milliseconds.

| Input | Result across eight runs |
| --- | --- |
| FIFO without a writer | The waiting TLS retry failed after 1,465–1,493 ms. |
| Full signed list in two parts around 750 ms, writer still open | The retry failed after 1,460–1,492 ms. Receiving bytes did not renew the deadline. |
| Idle periodic read with a stalled writer | The last worker cancelled in 0–7 ms. The signer reported a failed update after 1,449–1,527 ms despite the clean cancellation. |
| Timely FIFO delivery with EOF or a regular file | All 16 retries completed with a verified echo and the expected accepted issuer record. |

None of the 16 failed retries sent the server authentication messages.
All 24 timeouts preserved the pending decision, prevented restart on
the old list and recovered with a newer signed list.

The [shutdown tests](../../tools/armor_custody_service_drain.py) kept a
writer open through the last cancellation and control channel closure.
The supervisor allowed two seconds for a successful update. A signed
list supplied 50 ms after closure committed in each run. An empty
update produced an ordinary failed exit and preserved the pending record.

With a 500 ms grace period and no delivery, the supervisor confirmed
termination by SIGKILL and reaped the signer 501–502 ms after observed
control closure in all eight runs. The issuer lock was held before
termination and free afterward. A late write failed with `EPIPE`.
The exact pending record survived. All 16 attempts to restart on the
old list failed, with and without an old checkpoint. Each replacement
used a newer signed list and an eligible credential to complete TLS
with the original client still queued on the retained socket.

Ten [supervisor checks](../../tools/test_armor_custody_drain.py) cover
the exit and receipt rules, including late observations and unconfirmed
termination. These trials model local files and FIFOs. The [deadline
rules](../architecture/crypto.md#experimental-ml-dsa-signing-in-a-separate-process)
do not guarantee timely return from a blocked kernel operation or
authorize replacement before confirmed exit.

### Periodic issuer updates

The [supervised signer](../architecture/crypto.md#experimental-ml-dsa-signing-in-a-separate-process)
accepts `--admit FD COUNT --refresh-interval-ms N` before the usual
scheme and certificate arguments. Supply an initial CRL, an issuer
state directory and `--refresh-crl PATH MIN`. Without the interval
the first proof still triggers just one update. With the interval,
**each read requires a newer complete list**, even when the last
accepted list has time left.

Each of the four Linux builds ran three checks with OpenSSL 4.1.1.

| Driver | Observed behavior |
| --- | --- |
| [Periodic publication](../../tools/armor_custody_service_periodic.py) | With each of the three ML-DSA issuer types, the first proof committed a new list before the three-second timer. An idle update then withdrew a leaf pinned across HelloRetryRequest. Both that retry and a fresh connection failed. An eligible replacement recovered. |
| [Scheduling and shutdown](../../tools/armor_custody_service_schedule.py) | Sixteen invalid configurations failed before key input. Cancelling before the first update left state unchanged. A first proof reused a completed idle update. Four held retries completed across two FIFO reads, first without a deadline and then with 1,500 ms per read. The three-second interval exceeded the read budget. Both runs recovered on restart. |
| [Wall-clock expiry](../../tools/armor_custody_service_cadence.py) | Three signers still held the second list when it expired before the 60-second timer. A held retry and a fresh selection each installed the third list and succeeded. A higher-numbered replacement with the same expired deadline failed. The pending record survived and a current list restored service. |

A second publication test let the timer read an unchanged file. That
signer refused a worker and stayed failed after a newer file had been
available for another full interval. Restart rejected the older list
and accepted the newer one. The interruption check stopped a signer
during its second idle read. Its pending decision survived restart
even with an older checkpoint.

When the last worker cancelled during a read, the control socket closed
before storage resumed. A complete list committed successfully. An
empty read kept the pending decision and caused the process to fail
despite the clean cancellation. Each saved record matched a separately
prepared reference. The tests used disposable credentials and a local
publisher. They do not measure managed CA publication latency.

### Issuer rollover and client trust

Two local checks used ML-DSA-65 leaves and changed the issuing key
without changing the issuer name or algorithm. Each ran with ML-DSA-44,
ML-DSA-65 and ML-DSA-87 issuers, OpenSSL 3.5.9 and 4.1.1, and all four
Linux builds. That gives 24 issuer pairs for each check.

**Traffic during rollover.** The [supervisor](../../tools/armor_custody_service_rollover.py)
started A and B with separate signing processes, socketpairs and issuer
directories. A worker pinned to A waited at HelloRetryRequest. A new B
worker completed an authenticated echo before A resumed. The retry
then completed with A's original leaf. In a separate run, A read a
revoking list at proof time after the retry was released. The held
worker and a new A worker both failed without an authentication flight.
B completed all six fresh echoes across the two runs for each pair.

An eligible alternate under each issuer reopened its own store without
bootstrap. The same B credential and newer list failed when supplied
with A's older issuer record, either as local state or as a checkpoint.
Restoring A from an older backup with its latest checkpoint refused
the stale list and saved the new decision. The current list succeeded
on the next restart without the checkpoint. B's record stayed unchanged.

**Trust distribution.** The [client check](../../tools/armor_custody_service_trust.py)
issued one leaf per CA, with distinct expiry times. Each server faced
four client configurations. Both clients accepted the intended CA
alone and both orders of the combined bundle. They refused the other
CA alone. Across 384 signer receipts, OpenSSL verified 144 direct
echoes and Armor verified 144 retries. In the other 96 attempts the
signer issued a proof and the client rejected the server certificate.

- OpenSSL checked the exact leaf DER even for the 48 refusals. Each
  refusal produced verification error 20 and an outgoing `unknown_ca`
  alert without a client Finished. The worker reported `BadRecord`.
  The specific trust diagnosis comes from the client trace.
- Armor checked the proof scheme, issuer signature, selected path,
  trust anchor index and the expiry of the unique leaf on success.
  Its 48 refusals reported `verification` and `trust`. The JSON
  diagnostic does not expose certificate bytes.

**Why include the authority key identifier.** In an initial ML-DSA-65
trial, OpenSSL 4.1.1 generated a leaf without that extension. With
the other same-name CA first in the bundle, both OpenSSL clients
reported certificate signature failure. Armor selected the second
anchor. The [test CA](../../tools/armor_pq_authority.py) now requests
the [authority key identifier](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.1)
explicitly and compares the issued value with the CA's subject key
identifier. The signature and trust checks still apply.

These workers used separate loopback listeners. The exercise does
not establish continuity on a shared public socket, managed trust
distribution or checkpoint recovery across hosts.

### One listening socket across signer changes

The [supervisor](../../tools/armor_custody_listener.py) retained one
nonblocking Linux TCP listener on loopback. It checked the socket's device
and inode, bound address and port, descriptor flags and file status flags.
Each TLS worker dropped its copy of the listener before reporting
`ACCEPTED`. This let the next worker accept a queued ClientHello while
earlier workers continued to serve their own streams.

The [handoff](../../tools/armor_custody_service_handoff.py) and
[continuity](../../tools/armor_custody_service_continuity.py) drivers
each covered 24 issuer pairs across the four Linux builds and both
OpenSSL versions. The CA algorithms were ML-DSA-44, ML-DSA-65 and
ML-DSA-87. The clients checked the leaf DER, handshake signature,
group, suite, ALPN, retry behavior, application data and closing alert.

| Transition | Result |
| --- | --- |
| B accepts while A waits at HelloRetryRequest | All 24 held retries completed with A's original leaf. A second trial per pair withdrew that leaf before proof. All 24 retries then failed without an authentication flight. B completed 72 queued connections across the two trials. Both issuer records matched independent references. |
| Move from A to B and return to an eligible A leaf | The supervisor reaped each signer after its proof. The original TLS workers stayed alive. Across 48 changes, 72 connections exchanged 144 application messages and closed in reverse order within each group of three. |
| A client waits during the return to A | Each withdrawn ML-DSA-65 leaf and each eligible ML-DSA-44 replacement with a stale list failed activation. After 48 refusals the 24 queued clients succeeded with eligible replacements and the current lists. The original A connection could still exchange data after withdrawal. |
| Count application records | In eight additional trials a strict Armor handshake followed by a close fell short of two required echoes. A fresh OpenSSL connection completed eight ordered echoes in each trial. |

**Eight retries released together.** In each of eight runs, the
[grouped retry driver](../../tools/armor_custody_service_waves.py)
held eight genuine HelloRetryRequests on one listener and released
them as a group. It repeated the exercise with the same signer and
eight new admissions. All 128 connections used ML-DSA-65. Each group
shared a start timestamp immediately before the first release. For each
admission the end was the later of the signed result and the check of
the TLS echo, closing alert and worker exit. The signer exited cleanly
after 16 distinct admissions. The issuer state matched an independently
initialized reference.

| Linux target | Build | Samples | Minimum | Median | Maximum |
| --- | --- | ---: | ---: | ---: | ---: |
| Native x86-64 | Debug | 32 | 78.7 ms | 231.9 ms | 414.1 ms |
| Native x86-64 | ReleaseSafe | 32 | 39.2 ms | 73.8 ms | 137.7 ms |
| Emulated ARM64 | Debug | 32 | 903.4 ms | 2,061.9 ms | 4,248.1 ms |
| Emulated ARM64 | ReleaseSafe | 32 | 126.3 ms | 285.8 ms | 441.7 ms |

These timings include the local relay, concurrent test load, TLS
processing, serialized signing and the supervisor's observation time.
They exclude setup and the wait for all eight retries in each group. They
cannot isolate the cost of a signature or predict service throughput.

**Bounded sustained admission load.** The [load driver](../../tools/armor_custody_service_load.py)
and its [unit checks](../../tools/test_armor_custody_service_load.py) fed
64 sequential ML-DSA-65 jobs through a bounded 16-entry FIFO on one
unchanged inherited loopback listener. Eight real TLS 1.3
HelloRetryRequests stayed pinned while alternating four-worker cohorts
were released, verified, closed and replenished. The driver installs a
`SIGTERM` handler for orderly cleanup of temporary fixtures and child
processes. All eight runs verified 64 distinct signed receipts, 64
verified TLS echoes with clean close and worker exit, eight overlapping
live pins and an unchanged issuer record.

| Linux target | Build | OpenSSL | Signed receipt p50 / p95 / max | Verified echo & exit p50 / p95 / max | Enqueue to complete p50 / p95 / max | Throughput |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Native x86-64 | Debug | 3.5.9 | 56.3 / 100.8 / 124.5 ms | 89.3 / 126.1 / 148.2 ms | 1,622.6 / 1,683.7 / 1,699.4 ms | 12.163 jobs/s |
| Native x86-64 | Debug | 4.1.1 | 59.3 / 111.3 / 153.4 ms | 92.6 / 137.6 / 182.2 ms | 1,652.3 / 1,764.4 / 1,787.3 ms | 11.744 jobs/s |
| Native x86-64 | ReleaseSafe | 3.5.9 | 6.0 / 9.4 / 11.6 ms | 65.9 / 103.6 / 105.9 ms | 663.9 / 770.1 / 771.8 ms | 29.480 jobs/s |
| Native x86-64 | ReleaseSafe | 4.1.1 | 5.6 / 10.0 / 11.1 ms | 64.7 / 101.4 / 103.1 ms | 678.5 / 757.6 / 760.5 ms | 28.617 jobs/s |
| Emulated ARM64 | Debug | 3.5.9 | 551.0 / 881.6 / 1,044.0 ms | 742.9 / 1,046.2 / 1,254.3 ms | 12,201.2 / 12,846.2 / 13,054.3 ms | 1.578 jobs/s |
| Emulated ARM64 | Debug | 4.1.1 | 540.5 / 939.7 / 1,133.9 ms | 728.9 / 1,101.4 / 1,338.5 ms | 12,424.6 / 12,993.6 / 13,138.9 ms | 1.556 jobs/s |
| Emulated ARM64 | ReleaseSafe | 3.5.9 | 48.3 / 73.0 / 98.7 ms | 84.6 / 106.7 / 141.1 ms | 2,392.8 / 2,442.9 / 2,465.3 ms | 8.299 jobs/s |
| Emulated ARM64 | ReleaseSafe | 4.1.1 | 49.2 / 103.4 / 131.9 ms | 82.9 / 130.9 / 171.9 ms | 2,405.4 / 2,462.9 / 2,495.4 ms | 8.181 jobs/s |

Each row summarizes one idle-host local run. The intervals include
worker startup, signer scheduling, TLS, relay overhead and user-mode
QEMU for ARM64; they do not isolate signing cost or claim remote
capacity.

```sh
python3 -B tools/test_armor_custody_service_load.py
python3 -B tools/armor_custody_service_load.py \
  --signer /path/to/signer --server /path/to/server --armor /path/to/armor \
  --openssl /path/to/openssl --jobs 64
```

**Failure before accept.** The [listener recovery driver](../../tools/armor_custody_service_listener.py)
ran on all four builds with both OpenSSL versions. Each run checked
35 argument and socket refusals, including a blocking listener. A public readiness
fixture verified cancellation on invalid socket adoption and on an
empty listener's ten-second deadline. With a real signer, a mismatched
leaf left the queued TLS client available to a matching worker. A
stopped acceptor prevented a second admission until it was killed and
reaped. Its queued client then completed. The driver repeated recovery
after signer loss, both before a client connected and with signer loss
and a pending connection visible together. The issuer record reopened
unchanged.

**Application deadline.** The same driver requested three echoes. After
the first echo, another client completed a retry, echo and authenticated
shutdown. Both signer receipts arrived and the signer exited. The first
client received its second echo at least four seconds after the first
and sent nothing more. In all eight runs the worker reported `Timeout`
between 9.5 and 12 seconds after the first echo. A fresh ten-second
budget on the second record would have exceeded that window. The
client observed EOF without a closing alert. The signer had already
reported success before the application timeout.

The six [supervisor tests](../../tools/test_armor_custody_listener.py)
check receipt boundaries and ownership, a short timeout masked by
slow startup, an unexpected empty packet and a change to a rejected
socket's flags. This exercise cannot recover a stream that an exited
worker already accepted. It leaves key provisioning, independent
checkpoints across hosts, operator policy for established connections
and Onyx Server handoff to separate acceptance.

### Mixed server credentials

The [mixed driver](../../tools/armor_mixed_interop.py) gives the same loopback listener an ML-DSA server credential and an Ed25519 server credential for `localhost`. Each registry holds its leaf and direct issuer. The experimental server accepts `--mixed POLICY ED_CA.der ED_LEAF.der COUNT` after its normal positional arguments. Supply the ML-DSA seed-only PrivateKeyInfo on stdin, then the renewal key if requested, then the 48-byte Ed25519 PrivateKeyInfo. The server validates both identities before opening its socket, including the unused identity under a strict policy.

| Policy | Eligible server proof |
| --- | --- |
| `prefer-pq` | ML-DSA first, then Ed25519 if only the latter has a compatible proof and issuer |
| `prefer-ed` | Ed25519 first, then ML-DSA under the same rule |
| `require-pq` | Only the configured ML-DSA parameter set |
| `require-ed` | Only Ed25519 |

Stable listeners accept 1–16 sequential connections. The renewal test takes two and the withdrawal test one. These two actions apply to an ML-DSA selection at the first ClientHello. The client can still offer both proofs. An error after selection ends that handshake. The [TLS engine](../../src/crypto/tls_server.zig) rechecks the selected proof and the signature on the leaf against the two effective offers.

| Check | Result per run |
| --- | --- |
| OpenSSL, both orders and both preferences | 60 verified echoes with direct and retried connections. ML-DSA-44, -65 and -87 used a P-256 issuer. Ed25519 used an Ed25519 issuer. The driver compared the exact leaf DER, wire proof scheme, hostname, trust decision, group, suite, ALPN and application data. |
| OpenSSL, renewal | Six echoes. For each parameter set the retried connection finished with A and a fresh connection used B. |
| OpenSSL, reversed issuers | Four echoes. With both proofs offered, omitting P-256 excluded the preferred Ed25519 credential. Restoring P-256 allowed it again. |
| OpenSSL, common issuer | Two echoes. The same Ed25519 issuer signed both leaves. The client received ML-DSA-65 after retry and Ed25519 on a fresh connection with only that proof offered. |
| OpenSSL, refusal | 15 refusals. The server distinguished an unavailable proof, an incompatible issuer and a credential withdrawn during a retry. No rejected connection delivered a certificate or proof. |
| Go 1.27.5 and Armor 1.x | Six Go echoes with only the selected CA trusted. Nine verified Armor connections and six refusals for a wrong name or disallowed issuer. |
| Startup | Nine refusals before listen, including a mismatched unused key, invalid key encodings, ambiguous options and out-of-range counts. |

The original experimental provider implements only `select`. As a compatibility check, the server, credential, registry and CRL modules from `6d21f971` were built against the updated engine in Debug. The [single-identity suite](#experimental-ml-dsa-server-handshakes) passed with OpenSSL 3.5.9, Go 1.27.5 and the regular Armor client. This exercises the older callback separately from the new provider's single-identity mode.

The [in-memory retry check](../../tools/armor_mixed_retry.zig) confirmed that a provider keeps the original selection with a replacement offer permitting only Ed25519. A complete retried TLS handshake with ML-DSA-65 and a P-256 issuer served as the control. In separate runs the client changed just the issuer list or just the proof list before generating its second ClientHello. The engine refused each change with its corresponding error and retained the original pin. Neither failure queued a server proof.

Use the server build above and the regular Armor executable. The test uses disposable credentials and never sends them off the local machine.

```sh
zig test --dep onyx_server -Mroot=tools/armor_mixed_selection.zig -Monyx_server=src/root.zig
zig build-exe -OReleaseSafe --dep onyx_server --dep tls_transport \
  -Mroot=tools/armor_mixed_retry.zig -Monyx_server=src/root.zig \
  --dep onyx_server -Mtls_transport=src/cli/tls_transport.zig \
  -femit-bin=.zig-cache/armor-mixed-retry
python3 -B tools/armor_mixed_interop.py \
  --server .zig-cache/armor-mldsa-server --armor zig-out/bin/armor \
  --retry-check .zig-cache/armor-mixed-retry \
  --go /path/to/go --openssl /path/to/openssl
```

### Separate revocation histories on a mixed listener

The [Linux driver](../../tools/armor_mixed_crl_interop.py) uses two issuers. Each issued a credential A with the same serial number as the other issuer's A, and likewise for B. The P-256 issuer of the ML-DSA-65 leaf and the Ed25519 issuer of the Ed25519 leaf used different initial CRL numbers. Every peer offered both proofs.

The prefix on each option identifies the **leaf registry**. To enable this mode supply both `--pq-crl PATH MIN` and `--ed-crl PATH MIN`. Each side requires its own private directory. Use `--pq-bootstrap-crl-state DIR` or `--ed-bootstrap-crl-state DIR` for its first use and `--pq-crl-state DIR` or `--ed-crl-state DIR` on restart. The listener compares decoded issuer keys and opens both stores before installing either list. Each store commits independently. If a later step fails, preserve any minimum already advanced. A restart can reopen one store and bootstrap the other.

| Test | Evidence per run |
| --- | --- |
| Both preferences | Four authenticated echoes on direct and retried handshakes. |
| Revoke the pinned credential | With action `revoke`, count 1 and one of `--pq-refresh-crl PATH MIN` or `--ed-refresh-crl PATH MIN`, each issuer revoked its own A. Both connections reached the second ClientHello and ended without Certificate, CertificateVerify or application data. The other issuer's record remained byte-identical. |
| Restart | An older CRL was refused. The current CRL still denied A. After a separate interrupted refresh, each B completed a retried echo and the recovered record matched the corresponding withdrawal record byte for byte. |
| Incorrect target or unavailable refresh | Both errors stopped the exchange before HelloRetryRequest went on the wire. Only a failed acquisition for the correct target left a pending minimum. |
| Startup | Four incomplete or misplaced configurations and seven store failures were refused. The latter covered shared, swapped, damaged, locked and absent storage plus incorrect file or directory permissions on the unused side. A common issuer key, an invalid secondary key and a missing required refresh also failed before listening. |

With no scoped options the test server uses plain mixed selection. Unscoped CRL flags are rejected in mixed mode. An external policy must require the scoped options on every restart. Management of that policy and recovery from older host snapshots remain open.

Both mixed drivers passed on Linux x86-64 in Debug and ReleaseSafe with OpenSSL 3.5.9, in ReleaseSafe with OpenSSL 4.1.1, and on Linux AArch64 ReleaseSafe under QEMU 11.0.5 with OpenSSL 3.5.9 on the host. In each build, both selection tests and all 15 registry tests passed. The registry count includes seven credential tests. The optional state store is Linux-only.

```sh
python3 -B tools/armor_mixed_crl_interop.py \
  --server .zig-cache/armor-mldsa-server --openssl /path/to/openssl
```

### Linux listener handoff

The [experimental server](../../tools/armor_mldsa_server.zig) accepts `--mixed-listener-fd FD PORT` only for a single connection in mixed `stable` or `revoke` mode. Both issuer stores must already exist. The [descriptor check](../../tools/armor_mixed_listener.zig) requires a blocking IPv4 TCP listening socket on exactly `127.0.0.1` and the specified nonzero port. It sets close-on-exec on the worker's descriptor. The worker cannot fall back to opening a new port. Both revocation decisions and both credentials must pass before it reports readiness.

The [two listener modes](../../tools/armor_custody_listener_modes.py)
require separate sockets. The mixed worker needs a blocking listener.
The [custody worker](../../tools/armor_custody_server.zig) needs a
nonblocking one. To test the boundary, queue a real client on each
listener before handing it to the wrong worker. Require an exact
refusal, no change in listener identity or flags and a verified echo
with authenticated shutdown from the matching worker on the same
descriptor. All 16 combinations passed across the four builds, two
OpenSSL versions and two socket modes. With the binaries from the
signing exercises, run the following on Linux. For ARM64 use an
executable wrapper for the mixed server and pass `--qemu` for the
custody signer and worker.

```sh
run_custody_check listener_modes --mixed-server .zig-cache/armor-mldsa-server
```

The [startup checks](../../tools/armor_mixed_listener_checks.py) queue a connection on a socket owned by the supervisor. Each candidate receives valid replacement credentials and newer lists, so any premature installation would be visible in the two saved records. The driver checks the exact refusal, unchanged records and blocking flags, and the presence of a queued connection. Finally the supervisor accepts the original client, checks its source endpoint and receives a byte from it.

Run the [handoff driver](../../tools/armor_mixed_handoff.py) on Linux with the experimental server built above.

```sh
python3 -B tools/armor_mixed_handoff.py --server .zig-cache/armor-mldsa-server --openssl /path/to/openssl
```

Each run passed 31 startup refusals and six two-process transitions. The [retry fixture](../../tools/armor_mixed_hrr_gate.py) held the first worker's HelloRetryRequest while the next worker inherited the socket and a second client queued. Competitors sharing either issuer directory or both failed with `DirectoryBusy`. The supervisor supplied the successor's own credentials only after the first worker exited.

| Predecessor | Successor | Verified result |
| --- | --- | --- |
| Retain preference for ML-DSA-65 or Ed25519 | Same preference, new credentials | The pending client saw the original certificate. The queued client saw the replacement. |
| Prefer ML-DSA-65 or Ed25519 | Switch to the other preference | The pending handshake kept its original choice. The queued client saw the other algorithm. |
| Revoke the selected ML-DSA-65 or Ed25519 leaf after retry | Use the replacement | The first worker reported `WithdrawnCredential` without sending a certificate or proof. The queued connection survived an intervening stale-list refusal and completed with the successor. |

All four successful predecessor connections and all six successor connections required the exact certificate DER, peer signature, TLS 1.3 suite, hybrid group, ALPN, 32-byte echo and an incoming `close_notify`. A TCP reset occurred during one emulated run. The fixture accepts a reset or broken pipe during relay only when both peers succeed and OpenSSL verifies the server's closing alert. A refusal has no such exception. After each transition, the driver checks both saved issuer decisions and separately refuses each old list and each withdrawn credential with a current sibling.

The latest matrix ran both OpenSSL 3.5.9 and 4.1.1 with Debug and ReleaseSafe on native Linux x86-64 and emulated Linux AArch64. All eight runs also passed checkpoint recovery under both preferences. This covers a trusted local supervisor draining one unfinished handshake and preserving the listening queue. Established sessions and traffic keys stay with their original process. Production Helix continuity requires separate acceptance.

### Experimental ML-DSA client handshakes

The [experimental client](../../tools/armor_mldsa_client.zig) opts into the [client initializer](../../src/crypto/tls_client.zig) with its own root declaration, `ArmorTlsV2ClientIdentity`. This test requires a new mutually authenticated TLS 1.3 connection. The regular client retains its existing options. The two test endpoints have separate names, credentials and trust roots.

| Direction | Credential | What the verifier checks |
| --- | --- | --- |
| Server to Armor | ML-DSA-65 for `localhost`, signed by an ML-DSA-65 CA | The client checks the path, time, name, signature and Finished. This provider accepts only an ML-DSA-65 server proof before it will select a client credential. |
| Armor to server | ML-DSA-44, -65 or -87 for `client.armor.test`, signed by an Ed25519 CA | OpenSSL requires client verification and checks the name. The Go server requires a verified client chain and checks the name and exact leaf. The client issuer is classical in this test. |

The client retains the position of CertificateRequest in the transcript. After authenticating the server it checks the request against the proposed signing scheme, issuer algorithm and CA names. If the certificate algorithm list is absent, the signature algorithm list also constrains the issuer. The provider signs the transcript including the client Certificate message. Armor verifies the result against its own copy of the public leaf before sending the client flight. This profile discards tickets and skips the resumption secret.

The [peer driver](../../tools/armor_mldsa_client_interop.py) ran the following checks on each build. All successful sessions negotiated X25519MLKEM768 and ALPN `irc`. The client required the correct reversal of a 24-byte line after Finished.

| Peer | Cases | Result |
| --- | ---: | --- |
| OpenSSL | 18 | Three client proof schemes, three TLS 1.3 cipher suites and both direct and retried handshakes. The incoming Certificate and CertificateVerify showed the expected DER and exact scheme. |
| [Go 1.27.5](../../tools/armor_go_mldsa_mtls.go) | 6 | Each scheme completed directly and after a retry. Go generated its own ML-DSA server identity and trust root. Its verified-chain and echo results establish client authentication. OpenSSL provides the independent observation of the wire signature scheme. |
| OpenSSL refusals | 4 | No certificate request, a different requested client CA, a list allowing the client proof but excluding its Ed25519 issuer, and a trusted server using ML-DSA-44. Each failed without an outgoing client leaf or CertificateVerify. |

The last two refusals return the same local error. To distinguish them the driver decodes the server proof and the requested signature algorithms, including the issuer fallback. A control feeds a successful exchange into the check for an absent client identity and requires that check to fail.

The driver requests one session ticket from OpenSSL. This client offers neither a PSK nor a [PSK key exchange mode](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.9). OpenSSL 3.5.9 sent one nonempty ticket with a 7,200-second lifetime after client Finished and before reading the application request. OpenSSL 4.1.1 sent none. After the response the client had no ticket to export in either case. These are two separate observations of [ticket handling](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.7.1). Neither run attempted resumption.

The Linux x86-64 client used OpenSSL 3.5.9 in Debug and ReleaseSafe and OpenSSL 4.1.1 in ReleaseSafe. The Linux AArch64 ReleaseSafe client ran under QEMU 11.0.5 against OpenSSL 3.5.9. OpenSSL and Go ran natively on the host. Source and executable hashes matched across the final runs. The checks cover disposable loopback credentials and do not establish interoperability with a managed issuer or the Onyx account service.

The [separate profile checks](../../tools/armor_mldsa_client_profile.zig) used an inert provider in all three builds. Five groups passed. They cover ten invalid initialization choices, changes to verification and legacy credentials, a raw-key offer before or after the initial ClientHello, ticket and early-data refusal, and allocation failures through initialization and startup. The provider counted one cancellation after cleanup and zero selections or signatures in each of these paths. The allocation sweep ends at the first ClientHello. It does not cover the later signing flight.

```sh
zig run -OReleaseSafe --dep onyx_server \
  -Mroot=tools/armor_mldsa_client_profile.zig -Monyx_server=src/root.zig
zig build-exe -OReleaseSafe --dep onyx_server --dep tls_transport \
  -Mroot=tools/armor_mldsa_client.zig -Monyx_server=src/root.zig \
  --dep onyx_server -Mtls_transport=src/cli/tls_transport.zig \
  -femit-bin=.zig-cache/armor-mldsa-client
python3 -B tools/armor_mldsa_client_interop.py \
  --client .zig-cache/armor-mldsa-client --go /path/to/go --openssl /path/to/openssl
```

### Revocation of local signing credentials

The [signer policy](../../tools/armor_mldsa_revocation.zig) checks the local credential against a complete CRL from the direct issuer. The [client and server options](../../tools/armor_mldsa_crl_args.zig) accept `--crl PATH MIN_NUMBER` after the existing positional arguments. The path supplies a DER file of at most 1 MiB. The minimum is a trusted decimal integer. For a retry test, append `--refresh-crl PATH MIN_NUMBER` and use the server action `revoke` or the client's zero-share mode.

The first load attempt enables mandatory checks for the rest of that registry's life. The registry owns the accepted list. It verifies the exact issuer name, the CA's permission to sign CRLs, an authority key identifier matching the CA's subject key identifier, and the list signature. The supported complete v2 lists have exactly two noncritical extensions, the key identifier and a [CRL number](https://www.rfc-editor.org/rfc/rfc5280.html#section-5.2.3) of at most 20 DER content octets. Scoped lists, delta lists and lists with entry extensions are outside this profile.

The validity window includes `thisUpdate` and ends just before `nextUpdate`. A replacement must have a strictly larger number. Neither time may decrease, so even a newly issued list that shortens the next publication deadline blocks signing. On a read, allocation or validation failure the registry retains the previous authenticated list and the highest requested minimum, cancels pending selections and blocks use until a valid update succeeds.

These checks concern local signing authority. A new process needs both the list and a trusted minimum from the operator. The [optional Linux store](#local-crl-state-across-restarts) also retains a higher previously observed minimum. A local withdrawal never writes to the CA's database. Peer verification remains independent.

The [loopback driver](../../tools/armor_mldsa_crl_interop.py) issued separate credentials for the two roles and used [OpenSSL's CA database](https://docs.openssl.org/3.5/man1/openssl-ca/) to publish two lists with consecutive 81-bit numbers. It revoked all six A certificates in the second list. Separate processes received the same credentials again. The table reports one run across ML-DSA-44, -65 and -87.

| Operation | Verified application exchanges | Expected refusals |
| --- | ---: | ---: |
| Use A under the initial list, then B after the update, in both roles | 12 | 0 |
| Refresh during a client retry using unaffected B | 3 | 0 |
| Restart with revoked A or supply the old list below the new minimum | 0 | 12 |
| Revoke A during a retry, before the server signs or the client sends its second hello | 0 | 6 |
| Reject invalid or unavailable status for ML-DSA-65 in both roles | 0 | 20 |

The last row covers an expired list, a future list, a different issuer, a bad signature, a mismatched or absent authority key identifier, a missing list number, a scoped list, a missing file and a CA without CRL signing permission. Each case required its expected error. The client test listened on a loopback socket and checked that no connection arrived. The server failed before announcing a listener.

The rotation driver separately exercised six registries with CRLs. It checked eviction of revoked credentials from active, staged and draining slots, preservation of an unaffected B selection, status expiry at the exact deadline, failure to read a replacement, allocation failure during refresh and recovery. It required the reversed-list control to return `WithdrawnCredential` with no output. The four public A/B/A/C proofs per case still come from the original registry without CRLs. The independent CRL scenarios must pass before the runner releases those proofs.

Both drivers passed four runs each. OpenSSL 3.5.9 ran against Linux x86-64 Debug and ReleaseSafe and an AArch64 ReleaseSafe binary under QEMU 11.0.5. OpenSSL 4.1.1 ran against native ReleaseSafe. OpenJDK 25 verified the rotation proofs on the host. The registry tests passed six cases per build, including the module discovery check. The existing signer and client/server peer matrices passed again with the updated helpers. No production source changed in this step.

Additional local checks covered malformed options, a higher list number with an earlier update time, and the two largest positive CRL numbers that fit in 20 DER octets. The ML-DSA-65 server completed a retried handshake and echo with either an Ed25519 CA or a P-256 CA. The P-256 case initially failed during certificate selection even after the CRL passed. The [issuer check below](#direct-p-256-issuers) explains the correction.

Run the [server](#experimental-ml-dsa-server-handshakes), [client](#experimental-ml-dsa-client-handshakes) and [rotation](#credential-rotation-with-outstanding-handshakes) build commands above, then run the additional peer matrix.

```sh
python3 -B tools/armor_mldsa_crl_interop.py \
  --server .zig-cache/armor-mldsa-server --client .zig-cache/armor-mldsa-client \
  --openssl /path/to/openssl
```

### Direct P-256 issuers

The old one-leaf server path returned `NoCompatibleCertificate` because it had no issuer key to identify the ECDSA curve. The [registry](../../tools/armor_mldsa_registry.zig) now gives each experimental TLS role access to the direct issuer for the selected leaf. The [classifier](../../src/crypto/tls_local_issuer.zig) checks the issuing name, CA permissions and leaf signature, then classifies that signature with the issuer public key. The CA stays local.

The [OpenSSL driver](../../tools/armor_mldsa_issuer_interop.py) issues separate client and server credentials under a disposable P-256 CA. The Armor client still requires a separate ML-DSA-65 server proof and trust root. Both sides evaluate CertificateVerify independently from the algorithm used to issue the leaf, including the [fallback rule for an absent certificate algorithm list](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.3).

| Case | Result per run |
| --- | --- |
| Armor server to OpenSSL | Six application echoes with the exact leaf and proof, one direct and one retried handshake for each of ML-DSA-44, -65 and -87. |
| Armor client to OpenSSL | Six application exchanges with exactly one client certificate, its expected DER and the corresponding ML-DSA proof. |
| Omit either the issuer algorithm or the ML-DSA-65 proof | Four refusals across the two roles. The driver decodes the actual offers in ClientHello or CertificateRequest and checks that the rejected side sent neither a certificate nor a proof. |
| Signed P-256 CRLs | The server accepted the clean list at 2¹⁵⁹ − 2. It rejected the same list below a minimum of 2¹⁵⁹ − 1 and rejected the revoked leaf under the successor. |

The tests used TLS 1.3 with X25519MLKEM768, AES-128-GCM and ALPN `irc`. OpenSSL 3.5.9 ran against native Linux x86-64 Debug and ReleaseSafe and an AArch64 ReleaseSafe binary under QEMU 11.0.5. OpenSSL 4.1.1 ran against native ReleaseSafe. Both experimental roles also passed semantic compilation for Windows and FreeBSD on x86-64 and macOS on AArch64. Those checks did not execute the binaries.

Separate checks used the regular Armor client with each of the three server builds. Per build it verified all six direct and retried connections, reported issuer signature ID `0x0403` and rejected all three leaves under a policy requiring ML-DSA issuer signatures. A unit test also distinguishes name comparison during path building from the client's stricter CertificateRequest rule. A supplied CA list must include the verified issuer certificate's exact subject DER, even if the leaf encodes an equivalent name differently.

Build the experimental client and server as above and run the driver with the same pair of executables.

```sh
python3 -B tools/armor_mldsa_issuer_interop.py \
  --server .zig-cache/armor-mldsa-server --client .zig-cache/armor-mldsa-client \
  --openssl /path/to/openssl
```

### Direct ML-DSA issuers

The [issuer driver](../../tools/armor_pq_issuer_interop.py) uses three [disposable OpenSSL authorities](../../tools/armor_pq_authority.py). Each issues separate server and client certificates for all three ML-DSA parameter sets and signs a complete direct CRL. The experimental peers receive a leaf seed on standard input. They use the local CA certificate to check the leaf and list. The CA private key stays with OpenSSL.

The [credential check](../../tools/armor_mldsa_credential.zig) enforces the signing-only KeyUsage rules for ML-DSA public keys in [RFC 9881 §5](https://www.rfc-editor.org/rfc/rfc9881.html#section-5). The [CRL verifier](../../src/crypto/crl.zig) checks that both algorithm identifiers contain only the ML-DSA OID, with no parameters, before calling the existing verifier. The [local list profile](../../tools/armor_mldsa_revocation.zig) also requires the exact parameter set of the issuing key.

| Check | Result per run |
| --- | --- |
| Direct and retried TLS 1.3 | 18 server echoes and 18 client exchanges with OpenSSL. All nine issuer and proof pairs completed with X25519MLKEM768 and ALPN `irc`. |
| Armor 1.x client | 18 connections with both `-require-mldsa` and `-require-mldsa-issuers`. The JSON identified the proof and the exact single issuer signature independently. |
| Omit a required algorithm | 24 refusals across the six pairs with distinct schemes. Removing either algorithm from the common offer prevented the corresponding peer from sending its certificate or proof. A separate client unit test supplies disjoint proof and certificate lists. |
| Incompatible KeyUsage | 12 refusals before listening or connecting. The server and client rejected key encipherment on the leaf and key agreement on the issuing CA. |
| Signed CRLs | 24 checks across three issuers and both roles. Each rejected a damaged signature, a number below the trusted minimum and a withdrawn leaf. Refresh during a retry also stopped the pending proof. |
| Two issuers on one listener | Eight echoes using an ML-DSA-44 issuer for an ML-DSA-65 leaf and an ML-DSA-87 issuer for an Ed25519 leaf. Removing only the preferred issuer switched the choice. Reusing the same issuing key for both histories failed without modifying either record. |

OpenSSL 3.5.9 and 4.1.1 each ran against native Linux x86-64 and emulated AArch64 peers in Debug and ReleaseSafe. The regular Armor client ran natively in the corresponding build mode. For AArch64 the two experimental executable paths pointed to launchers that invoked QEMU with the corresponding binary and forwarded every argument. Both experimental peers passed semantic compilation for x86-64 Windows and FreeBSD and AArch64 macOS. This covers local issuance, selection and revocation. Production key custody, public CA support and live Onyx signing remain separate decisions.

Use the experimental peer builds above and the regular Armor executable. The command below runs the matrix on Linux with a local OpenSSL install.

```sh
OPENSSL_CONF=/dev/null python3 -B tools/armor_pq_issuer_interop.py \
  --server .zig-cache/armor-mldsa-server --client .zig-cache/armor-mldsa-client \
  --armor zig-out/bin/armor --openssl /path/to/openssl
```

### Local CRL state across restarts

The experimental Linux peers accept one optional state directory after the CRL arguments. Create the directory with mode `0700` under a trusted path and run the peer as its owner. Use `--crl LIST.der MIN_NUMBER --bootstrap-crl-state DIR` only for initial enrollment. On every later start, use `--crl LIST.der MIN_NUMBER --crl-state DIR`. Both forms require the signed list and a trusted minimum. Neither form downloads a list or looks up a trust anchor.

The [state record](../../tools/armor_mldsa_crl_floor.zig) stores the SHA-256 fingerprint of the issuing certificate, a minimum number, the last verified number and time window, a digest of the signed TBSCertList and a flag for unfinished refreshes. The file contains no key, session identifier, leaf certificate or CRL. The [Linux store](../../tools/armor_mldsa_crl_store_linux.zig) holds an [advisory lock](https://man7.org/linux/man-pages/man2/flock.2.html) on the directory. It writes a private file, syncs its contents, publishes it in the same directory and [syncs the directory](https://man7.org/linux/man-pages/man2/fsync.2.html). Use a local filesystem that supports these operations.

If a read, validation or publication fails, the process must stop using that credential. Recover using the latest issuer list and an independent minimum. An unavailable disk cannot guarantee a new minimum was saved. A checksum cannot establish that a restored file is the latest version.

The [restart driver](../../tools/armor_mldsa_state_interop.py) uses disposable Ed25519-issued ML-DSA-65 credentials. Eight retried handshakes exchanged application data, including reuse of the same issuer decision across the two roles and recovery with a newer list after a failed refresh. Both roles saved the new issuer decision when a list withdrew the credential in use. Before any further attempt, the driver compared each saved record byte for byte with a separate installation of that list using an unaffected credential.

The driver also checked a missing record, a second bootstrap, a damaged record, contention, a higher floor followed by a failed read and the persistent requirement for a newer list. The issuer-change test deliberately supplies a missing CRL file. The expected issuer mismatch must therefore come from the saved state before the peer attempts to read the list.

The [P-256 restart test](../../tools/armor_mldsa_state_restart.py) starts at 2¹⁵⁹ − 2. It accepts a second valid ECDSA signature over the same signed data. It rejects a different list with the same number, a higher number with earlier timestamps and an out-of-range minimum. During an update the driver waits until the server opens a private FIFO, checks that another owner cannot acquire the directory and stops the waiting process. The next owner refuses the older list, recovers with 2¹⁵⁹ − 1 and still refuses the original list. The driver also verifies two separate histories with the same number and different contents, and a later number with earlier times. It rejects each incompatible pair in both orders before reading another list. Explicit recovery to an empty store preserves the checkpoint even when the first list is unavailable. Six retried application echoes complete per run. This simulates a process interruption on a functioning filesystem. Loss of power or the filesystem was outside the test.

Both drivers ran with OpenSSL 3.5.9 against native Linux x86-64 Debug and ReleaseSafe and emulated AArch64 ReleaseSafe, and with OpenSSL 4.1.1 against native ReleaseSafe. In each of the three builds, 12 state tests, six storage tests and five option tests passed. The option test root includes the 12 state tests. A separate delayed-read check held back a valid list until it expired. Each server returned `CrlNotCurrent` without publishing that list or opening a listener.

Use the same two experimental binaries as the direct issuer tests. The drivers create disposable authorities and private state directories. Repeat the unit tests with `-OReleaseSafe` for the optimized build.

```sh
zig test tools/armor_mldsa_crl_floor.zig
zig test tools/armor_mldsa_crl_store_linux.zig
zig test --dep onyx_server -Mroot=tools/armor_mldsa_crl_args.zig -Monyx_server=src/root.zig
python3 -B tools/armor_mldsa_state_interop.py \
  --server .zig-cache/armor-mldsa-server --client .zig-cache/armor-mldsa-client \
  --openssl /path/to/openssl
python3 -B tools/armor_mldsa_state_restart.py \
  --server .zig-cache/armor-mldsa-server --openssl /path/to/openssl
```

### Restoring an issuer checkpoint

A Linux supervisor can retain the exact `issuer-crl-state` bytes outside a machine backup. Capture them under exclusive ownership after the prior writer stops, including after a failed refresh. Keep each record with the correct issuer. Supply it as 316 lowercase hexadecimal characters using `--crl-checkpoint HEX` alongside the signed list, trusted minimum and state directory. For a mixed server, use both `--pq-crl-checkpoint HEX` and `--ed-crl-checkpoint HEX`. The arguments contain public revocation metadata. Keep all private key material out of the command line.

The [option parser](../../tools/armor_mldsa_crl_args.zig) requires an existing private store or explicit bootstrap into an empty directory. A checkpoint never repairs a corrupt record in place. The [reconciliation rules](../../tools/armor_mldsa_crl_floor.zig) require the same issuer, identical signed contents and times for equal numbers, and nondecreasing update times for a newer number. A higher minimum survives even without a verified snapshot. Only a later verified number satisfies an unfinished refresh. The signed list supplied on this start must independently pass signature, validity, number and revocation checks.

The [recovery driver](../../tools/armor_mldsa_recovery_interop.py) starts with a working server and a backup of its original state. The issuer revokes the old server and client identities. A separate supervisor retains the updated decision and then encounters a failed refresh without raising the minimum. After restoring the original backup, both roles reject the old signed list. Both persist the pending refresh and refuse an exact repeat of the previously verified list on a restart without the external record. A newer signed list allows the replacement identities to complete retried handshakes and exchange data. Both original credentials remain withdrawn.

The [listener driver](../../tools/armor_mixed_handoff.py) restores two older issuer stores with a client already queued. An incomplete, duplicate, damaged or mismatched pair and either out-of-range caller minimum leave both files unchanged. Both restored decisions survive a missing first CRL. Each issuer independently rejects its old list on a later start. With current lists, the original queued client completes under either credential preference. Each guarded start validates both histories and minimum numbers before committing either baseline. Each issuer file is durable separately. If the second write fails the supervisor must retry with both checkpoints.

Both recovery drivers passed with OpenSSL 3.5.9 on native Linux x86-64 Debug and ReleaseSafe and emulated Linux AArch64 ReleaseSafe, plus OpenSSL 4.1.1 on native ReleaseSafe. For both credential preferences a native Debug trace limited to filesystem operations recorded four file replacements and eight syncs during successful recovery. Each issuer publishes its reconciled baseline once and its newly verified decision once.

The accompanying credential rotation check with OpenSSL 3.5.9 and native ReleaseSafe saw an unexpected Java success marker during parallel execution. The original output was unavailable for diagnosis. A retry using `JAVA_TOOL_OPTIONS` produced a startup notice on standard error, which the invalid-signature check correctly rejected. An isolated run passing `-XX:ActiveProcessorCount=2` directly to Java passed all 24 positive, 48 cross-generation and 12 transcript-swap checks with the original exact output requirements.

The supervisor is the source of trust and freshness for the external record. A checksum alone provides neither. If both copies predate a withdrawal, this mechanism cannot establish that a newer decision exists. A production supervisor would also have to guarantee that its copy survives loss of a host, including failure between a local update and external publication.

```sh
python3 -B tools/armor_mldsa_recovery_interop.py \
  --server .zig-cache/armor-mldsa-server --client .zig-cache/armor-mldsa-client \
  --openssl /path/to/openssl
```

### Go TLS peer

The [standalone Go peer](../../tools/armor_go_pq_peer.go) uses [Go's standard TLS library with ML-DSA support](https://go.dev/doc/go1.27). The driver disables C interop and uses freshly issued certificates on loopback. All ten cases passed with native Debug and ReleaseSafe builds and under AArch64 ReleaseSafe emulation. The native runs with Go 1.27.5 selected AES-128-GCM. Under emulation, Armor as a server selected ChaCha20-Poly1305. The OpenSSL suite matrix separately controls the cipher.

| Armor role | Connections | What succeeded |
| --- | ---: | --- |
| Client | 6 | ML-DSA-44, -65 and -87 server leaves, each under an ML-DSA-65 issuer. One initial share completed directly. Zero initial shares forced HelloRetryRequest and a second ClientHello. Both proof and issuer policies were required. |
| Server | 4 | The Go client verified the Ed25519 server identity. Three clients proved possession of distinct ML-DSA keys and one declined the optional request. Each received the correct echo. |

The peers checked TLS 1.3, X25519MLKEM768, ALPN `irc` and a fresh handshake. The echo server checks client key possession. It grants no client CA trust or account enrollment. The Go server tests end after verifying the handshake.

### Hybrid peer availability

An OpenSSL 3.5.9 client connected separately to OpenSSL 3.5.9 and [SunJSSE in OpenJDK 25](../../tools/ArmorJssePeer.java). Each server was restricted to one [RFC 10024 group](https://www.rfc-editor.org/rfc/rfc10024.html) per run. All six combinations negotiated the requested group with TLS 1.3, verified the private CA and matched the `localhost` identity. This establishes that the test environment has two peer implementations for each group. Armor took no part in these six connections.

| Group | Registry ID | OpenSSL peer | SunJSSE peer |
| --- | ---: | --- | --- |
| X25519MLKEM768 | 4588 | Verified | Verified |
| SecP256r1MLKEM768 | 4587 | Verified | Verified |
| SecP384r1MLKEM1024 | 4589 | Verified | Verified |

### P-256 hybrid interoperability

The [TCP interoperability driver](../../tools/armor_p256_hybrid_interop.py) ran 14 checks with Armor, OpenSSL 3.5.9 and OpenJDK 25.0.5.0.3. The successful runs used a disposable CA and checked the `localhost` identity. The test restricted Armor to SecP256r1MLKEM768 where group 4587 was required.

| Role | Checks | Result |
| --- | ---: | --- |
| Armor client to OpenSSL and SunJSSE | 8 | Each peer completed a direct and a retried handshake. Both refused a client restricted to X25519 or to X25519MLKEM768. |
| Armor server with OpenSSL and SunJSSE clients | 3 | Both clients verified the server, selected ALPN `irc` and received the exact application echo. OpenSSL also completed a retry with two ClientHello and two ServerHello messages. |
| Armor server with a disjoint OpenSSL client | 2 | An X25519-only client and an X25519MLKEM768-only client both failed before any successful application exchange. |
| Armor client to OpenSSL with ML-DSA | 1 | Verified both the ML-DSA-65 CertificateVerify and the signature of the issuing CA under the strict policies. |

The [client](../../src/crypto/tls_client.zig) allocates a separate P-256 and ML-KEM key pair only when group 4587 is enabled. The four-share test also includes a GREASE entry. The [server loopback tests](../../src/crypto/tls_server.zig) check the preference order of both hybrid groups, a retry under ECH and a separate PSK-DHE retry with application traffic. The daemon, QUIC and the saved X25519MLKEM768-only profile retain their prior group choices. Group 4589 remains a peer capability only.

### Encrypted Client Hello

Testing Armor against OpenSSL exposed two interoperability gaps. Armor skipped an AES-128-GCM-only configuration as a client. As a server it could not reconstruct an inner hello when the client referenced outer extensions. [RFC 9849 §5.1](https://www.rfc-editor.org/rfc/rfc9849.html#section-5.1) lets the encoded inner hello omit a contiguous group of extensions present in the outer hello. The server must restore them in the specified order before interpreting the resulting handshake. This matters for the large hybrid key share.

The local run used OpenSSL 4.1.1 and disposable keys. [OpenSSL's ECH command](https://docs.openssl.org/master/man1/openssl-ech/) generated separate configurations for X25519 and HKDF-SHA256 with each supported HPKE AEAD. The [driver](../../tools/armor_ech_interop.py) ran the same 11 cases first with X25519MLKEM768 and then with SecP256r1MLKEM768. It required ALPN `irc` and the selected TLS group on success. All 22 outcomes matched.

| Connecting peer | Cases per group | Observation |
| --- | ---: | --- |
| Armor client | 8 | Both AES-128-GCM and ChaCha20-Poly1305 completed directly and after HelloRetryRequest with either Ed25519 or ML-DSA-65. The ML-DSA runs required both the live proof and the issuer signature. |
| OpenSSL client | 2 | With hybrid only and with X25519 listed before hybrid, the client verified `localhost` and received the exact application echo. Armor reported ECH acceptance and the specified hybrid group. |
| Armor client with a stale configuration | 1 | The server presented a certificate for the public name. Armor returned exit 1 and a single ECH diagnostic with empty stdout. OpenSSL received alert 121. |

These runs used explicitly supplied configurations. DNS publication, automatic refresh and production rollout remain outside this test. Both HPKE suites use classical X25519 even when the inner TLS session selects hybrid exchange.

The focused ECH tests also cover cases that the successful peer handshakes cannot demonstrate. Once the server has decrypted an inner hello, a malformed inner message ends the handshake. An accepted retry must preserve the original random and restored session ID. Nested extension lengths are checked throughout each recognized ECH configuration before the client publishes any replacement list. The test for a malformed nested extension checks that no retry configuration becomes available.

#### Rotating ECH keys

The [OpenSSL 4.1.1 rotation test](../../tools/armor_ech_interop.py) creates three distinct configuration IDs for the same public name. The server has separate certificates for `cover.example.test` and `localhost`. Each accepted connection requires a fresh ML-DSA-65 proof, an ML-DSA-65 issuer, the selected hybrid group and ALPN `irc`. The driver checks the outer ClientHello messages for the cover SNI, the intended ECH ID and the absence of the private DNS name in plaintext.

| Key state | Required result |
| --- | --- |
| Old and new keys on the same listener | Both keys work directly and after a TLS HelloRetryRequest. An unknown ID elicits only the new configuration. |
| Old key withdrawn, new key available | Two separate attempts with the previously accepted old key fail. JSON reports `handshake/ech` and brief mode returns the exact replacement list after authenticating the public name. OpenSSL records alert 121. |
| Caller applies the replacement | The driver decodes the received bytes, verifies them against the expected new configuration and uses them in one fresh process. That connection verifies the private identity and accepts ECH without resumption. |
| Incorrect cover certificate, replacement sent | Both JSON and brief probes retain the original private reference name. OpenSSL's EncryptedExtensions trace contains the exact new list. Armor reports an identity failure, exposes no usable retry list and does not reconnect. |
| Incorrect cover certificate, no replacement sent | OpenSSL's trace confirms it omitted the retry extension. The private-only certificate still cannot authenticate the cover name. |

Both hybrid groups passed the original 11 outcomes and the rotation checks in Debug and ReleaseSafe. Per group and build, OpenSSL sent five replacement lists, two of them on connections whose public identity failed verification. Only a verified rejection can supply a replacement to the caller, as required by [RFC 9849 §6.1.6](https://www.rfc-editor.org/rfc/rfc9849.html#section-6.1.6).

The two accepted HelloRetryRequests per group occur within handshakes. The replacement attempt opens a separate connection under caller control. Restarting a disposable server with a key removed exercises withdrawal. It does not model a DNS TTL or a hot reload.

#### Connecting with an authenticated ECH binding

The [provisioner](../../src/crypto/tls_ech_provision.zig) takes an [authenticated service binding](../architecture/crypto.md#required-ech-with-an-authenticated-service-binding) from the caller. The binding includes the binary ECHConfigList, original hostname and service port, resolved endpoint and absolute expiry. The application is responsible for authenticating this input. The helper requires a usable list, a distinct public name, ordinary X.509 trust and a positive clock. A second list supplied in the TLS options is an error.

A retry has two decisions. After the client has sent Finished and the rejection alert, the provisioner checks the authenticated replacement and the remaining lifetime. When the caller opens the fresh transport it checks time again. A clock rollback or crossing the expiry boundary prevents a second ClientHello. The focused tests cover direct acceptance, recovery, bad binding inputs, failed public-name authentication, clock changes and missing or repeated replacement. The [DNS selector](../architecture/crypto.md#selecting-a-destination-from-dns-service-bindings) adds full-set parsing, service selection, address checks and alias expiry. Debug and ReleaseSafe both passed 121 selected tests on Linux x86-64 and 120 in Windows PE. The latter included nine decoder tests, thirteen selector tests and seven provisioner tests.

The [independent test](../../tools/armor_ech_provision_interop.py) starts an OpenSSL 4.1.1 listener with separate public and private identities, then a second listener without an ECH key. The [Armor driver](../../tools/armor_ech_provision_client.zig) receives a port, trust anchor and an initial list or a framed SVCB RRset. The latter contains an incompatible preferred record and a usable record targeting a different hostname and port. The driver supplies the local mapping for that target. Both the client and the OpenSSL trace must agree on the result.

| Starting list | Required evidence |
| --- | --- |
| Current | One connection with ECH accepted, X25519MLKEM768, ALPN `irc`, an ML-DSA-65 proof and one ML-DSA-65 issuer signature. |
| Stale | One authenticated rejection followed by a fresh connection to the same endpoint. Only the successful second handshake permits application traffic. It must meet the same identity and algorithm requirements as the direct case. |
| Current list, no ECH key | One authenticated cover handshake, alert 121 and `NoRetryConfigs`. No retry, private SNI or application data. |

Both input formats passed in native Linux Debug, ReleaseSafe and ReleaseFast, and in AArch64 Linux ReleaseSafe under QEMU. In each run the first listener accepted three connections, received three client Finished messages and reported one alert 121. The trace contained exactly the private, public and private leaf certificates in that order. The outer hellos carried the current, stale and current IDs in that order. Each exposed only the public SNI. The second handshake's EncryptedExtensions contained the expected replacement bytes. The client received no replacement file. This covers a caller-supplied configuration on loopback. It neither queries DNS nor demonstrates live publication or resolver authentication.

```sh
zig build-exe -OReleaseSafe --dep onyx_server --dep tls_transport \
  -Mroot=tools/armor_ech_provision_client.zig -OReleaseSafe -Monyx_server=src/root.zig \
  --dep onyx_server -OReleaseSafe -Mtls_transport=src/cli/tls_transport.zig \
  -femit-bin=.zig-cache/ech-provision-client
python3 -B tools/armor_ech_provision_interop.py --client .zig-cache/ech-provision-client \
  --openssl /path/to/openssl-4
python3 -B tools/armor_ech_provision_interop.py --client .zig-cache/ech-provision-client \
  --openssl /path/to/openssl-4 --svcb
```

#### ECH discovery over a trusted resolver

The [DoT peer](../../tools/armor_ech_dot_interop.py) supplies disposable
SVCB and HTTPS records over a real TLS 1.3 socket. The resolver signs with
Ed25519. An independent OpenSSL 4.1.1 origin uses ML-DSA-65 for both the
leaf proof and the issuer signature. The client requires X25519MLKEM768
on both connections. The fixture supplies the AD indication itself.
The checks ran on Linux x86-64 and emulated Linux ARM64, each in Debug
and ReleaseSafe. This checks the [stub resolver contract](../architecture/crypto.md#acquiring-ech-settings-over-dns-over-tls)
and leaves DNSSEC chain and denial validation to the configured resolver.

| Scenario | Observed result |
| --- | --- |
| Fragmented DNS frames, AliasMode and a different service target | One resolver connection carried the original service, alias, A and AAAA queries. A complete final answer remained usable when followed by an authenticated close. The origin negotiated ECH and `irc`. |
| Stale ECH publication | The independent origin observed two connections to the selected port. The second handshake used authenticated replacement settings. |
| Republished destination and HTTPS profile | A fresh lookup selected the new port. The HTTPS case used type 65 and negotiated `h2`. Separate allocator tests retain the first result across an IPv4 to IPv6 and alias change. |
| Delayed origin | With the server flight held for 6.5 seconds, a 600-second lifetime passed. A five-second lifetime failed with the `verification` stage and `trust` class. The client emitted no success record. |
| Resolver and record refusals | Wrong resolver identity or CA, missing ALPN, missing AD, wrong owner, alias loop, zero lifetime, malformed records and absent ECH all stopped before reaching the origin. |

```sh
python3 -B tools/armor_ech_dot_interop.py --armor zig-out/bin/armor \
  --openssl /path/to/openssl-4
python3 -B tools/armor_ech_reload.py --with-dot --server zig-out/bin/onyx-server \
  --armor zig-out/bin/armor --openssl /path/to/openssl-4
```

The second command adds a third IRC client to the [reload exercise](#ech-reload-on-a-running-daemon).
It obtains ECH settings over DoT before registration and answers a unique PING
at each transition. Fresh lookups use old and new lists during overlap, after a
failed reload and after retiring the old key. The stale list recovers through a
verified retry at the new generation. Removing all keys produces exactly one
`handshake` diagnostic of class `ech` with empty stdout. The daemon uses Ed25519
for its own proof. The two origin CAs and resolver CA have distinct public keys.
No public zone or fleet trust store was changed.

The [signed CT exercise](../../tools/armor_ech_dot_ct_interop.py) combines
the trusted resolver and mandatory ECH with a pinned ML-DSA-65 authority,
a saved checkpoint and a policy requiring two distinct logs for
`localhost`. Ed25519 and ECDSA logs sign timestamps for the same leaf.
The OpenSSL traces show an empty `transparency_info` offer and the exact
two timestamps in the leaf CertificateEntry for the direct connection
and on both attempts after a stale publication. The first response
contains the expected replacement ECH settings.

A second test routed the two connections on the selected port to separate
local OpenSSL processes without changing the TLS bytes. Both used the
same leaf and ECH key. The first supplied both timestamps and the exact
retry list. The second offered the same leaf with either one of those
timestamps or both. With one, the client returned `handshake/protocol`
and sent no Finished on the second connection. With both, it completed
the handshake and reported ECH acceptance. The diagnostic is generic.
The paired traces establish which policy condition changed. These checks
ran in Debug and ReleaseSafe on Linux x86-64 and emulated Linux ARM64.

```sh
OPENSSL_CONF=/dev/null python3 -B tools/armor_ech_dot_ct_interop.py \
  --armor zig-out/bin/armor --openssl /path/to/openssl-4.1.1
```

An expired policy failed with `input/trust`. Wrong audience, rollback
and withdrawal produced `input/invalid_input`. Neither the resolver nor
the fallback sentinel received a connection. Missing timestamp evidence
produced `handshake/protocol` without a client Finished. A 6.5-second
delay allowed a long-lived policy to succeed. With the same delay, a
policy that expired during the handshake produced `verification/trust`
after the server flight and before client Finished.

#### ECH reload on a running daemon

The [Linux reload test](../../tools/armor_ech_reload.py) starts one disposable Onyx Server on loopback. An authenticated test operator issues four IRC `REHASH` commands. Two Armor clients establish ECH with X25519MLKEM768 and ALPN `irc` before the first change. Both return the expected PONG after each change. The original child remains alive and the socket inodes at the IRC and TLS addresses stay the same.

Each certificate generation has its own disposable Ed25519 CA and separate leaves for `cover.example.test` and `localhost`. Each fresh probe trusts only the CA expected at that point. A successful ECH probe verifies the private name. A rejected offer must authenticate the cover name before the caller can use a retry list.

| Active configuration | Observation on a fresh connection |
| --- | --- |
| ID 31 alone | The old CA authenticates the private identity. |
| IDs 31 and 32 together | Each ID succeeds directly and with HelloRetryRequest. Unknown ID 33 yields the exact list in old-then-new order. |
| New certificates and a mismatched ECH key | The operator receives `BadEchConfig`. The prior CA still verifies both accepted IDs and the merged retry bytes remain unchanged. |
| New certificates and ID 32 alone | A new client verifies the new identity. ID 31 receives only ID 32. One fresh connection uses those received bytes successfully. |
| ECH keys removed | A normal connection still verifies the new cover identity. Required ECH ends with no retry configuration. |

Run `zig build install` and then `python3 -B tools/armor_ech_reload.py`. The four Linux runs used the Debug daemon, Debug or ReleaseSafe Armor clients, and OpenSSL 3.5.9 or 4.1.1 for certificate generation. All ten checks passed per run. In a separate run, sending SIGTERM to the test harness after both clients were established returned status 143 and left its process group empty. This verifies cleanup on that interruption. The normal checks cover the TLS reload transaction. It does not establish rollback of unrelated configuration, DNS publication, handoff to another process or behavior on a production node.

### First flight over loopback

The [manifest](../../tools/armor_flight_cases.json) fixes an Ed25519 identity, AES-128-GCM, four server groups and seven client policies. [The driver](../../tools/armor_flight_measure.py) checks version, proof, group, cipher, retry and fresh authentication after every success. [SunJSSE](../../tools/ArmorJssePeer.java) and OpenSSL run independently. The driver keeps counts and TLS record headers during forwarding and deletes the disposable PKI on exit.

The Linux x86-64 Debug run used Zig 0.17.0, OpenSSL 3.5.9 and OpenJDK 25.0.5.0.3. Each of the 32 compatible cases completed one warmup and three measured handshakes. All 24 disjoint cases refused. The initial client flight occupied one TLS record and one receive-side TCP data segment on this loopback path.

| Allowed groups | Shares sent initially | Initial wire bytes | When a retry was needed |
| --- | --- | ---: | --- |
| Default | All three | 1,509 | None |
| Default | X25519MLKEM768 | 1,404 | X25519 or P-256 peer |
| Default | X25519MLKEM768 and X25519 | 1,440 | P-256 peer |
| X25519MLKEM768 only | X25519MLKEM768 | 1,400 | None |
| X25519MLKEM768 only | Empty | 180 | Every compatible peer |
| Default plus SecP256r1MLKEM768 | All four | 2,764 | None |
| SecP256r1MLKEM768 only | SecP256r1MLKEM768 | 1,433 | None |

The default offer contains X25519MLKEM768, X25519 and P-256. Adding group 4587 costs 1,255 bytes in this first flight. That includes the 1,249-byte share, a four-byte entry header and a two-byte supported group identifier. The smallest hello required an extra round trip and a second, larger hello. TCP offload and coalescing affect the segment counter. These observations do not predict packet counts on a routed network. The driver also reports the CLI process's wall time, CPU and peak RSS. Sampling overlapped builds and includes startup and shutdown. Establish service latency and memory targets separately under controlled load.

### Full and resumed traffic

The [ticket driver](../../tools/armor_resume_interop.py) completed two warmup pairs and ten measured pairs against OpenSSL 3.5.9 on Linux x86-64 with a ReleaseSafe Zig 0.17.0 client. Each pair used a new process, a full handshake and the resulting in-memory ticket. Both connections selected X25519MLKEM768 and returned a body with HTTP 200. Both strict policies separately refused the ticket before connecting.

| Median of ten observations | Full | Resumed |
| --- | ---: | ---: |
| First client flight | 1,418 bytes | 1,711 bytes |
| Handshake bytes written, including first flight | 1,492 | 1,785 |
| Handshake bytes read | 1,928 | 1,344 |
| TCP connect through final handshake write | 1.91 ms | 1.08 ms |
| TCP connect through first HTTP 200 body bytes | 2.26 ms | 1.38 ms |

Resumption increased the initial client flight by 293 bytes and reduced the median incoming handshake by 584 bytes. The [client](../../tools/armor_resume_client.zig) counts socket bytes and subtracts buffered post-handshake input, which was zero in these samples. The monotonic clock starts after client initialization and ticket installation, immediately before opening the socket. The timing excludes those setup costs. The loopback path and concurrent builds limit comparisons. At this sample size the reported nearest-rank p95 and p99 both select the largest sample.

#### Ticket renewal across two key changes

The [socketless rotation test](../../tools/armor_ticket_rotation.zig) runs eight TLS 1.3 connections to one service. Both disposable Ed25519 identities are trusted throughout. The server accepts the current ticket key and at most one previous key. Every connection negotiates X25519MLKEM768 and ALPN `irc`, uses no early data and delivers exact application bytes in both directions.

| Change | Observed authentication |
| --- | --- |
| Initial identity A and ticket key 1 | Three full handshakes verify A and issue three distinct tickets. |
| Change only the credential to B, keep key 1 | One of the tickets resumes. No new certificate or peer signature appears. |
| Serve A with key 2 and retain key 1 | Another ticket resumes and the client receives a replacement. |
| Serve B with key 3 and retain key 2 | The replacement resumes. A fresh control verifies B. The last unused key 1 ticket is offered, declined and followed by a full handshake that verifies B. |

The fixture compares the three decoded ticket identities pairwise and keeps the sessions in memory. The client checks the PSK extension in the initial ClientHello. A full handshake must include the expected leaf DER and a fresh Ed25519 proof. A resumed handshake reports `resumed_psk` and no fresh certificate or signature. In this profile, changing the serving certificate alone does not withdraw outstanding tickets. The fixture uses fixed time and models the key choices in the TLS engine. It does not measure expiry or import live daemon state.

```sh
zig test -OReleaseSafe --dep onyx_server -Mroot=tools/armor_ticket_rotation.zig \
  -Monyx_server=src/root.zig
```

The test passed in Debug and ReleaseSafe on Linux x86-64 and in ReleaseSafe on emulated Linux AArch64. ReleaseSafe semantic compilation succeeded for Windows and FreeBSD on x86-64 and macOS on AArch64.

### Applications and handoff

The [strict daemon harness](../../tools/openssl_interop.sh) passed 64 checks with OpenSSL 3.5.9. There were no skips or failures. The harness drives TLS clients and servers separately. The table also includes browser, upgrade and cross-implementation tests outside that count.

| Check | Observation | Scope |
| --- | --- | --- |
| [Armor client tickets](../../tools/armor_resume_interop.py) | The first TLS 1.3 exchange verified the X.509 path and hostname. A second connection used the in-memory ticket and negotiated group 4588 again. The resumed session reported `resumed_psk` with no certificate or signature. Both returned HTTP 200 with a body. | Local OpenSSL 3.5.9 server. The strict fresh-proof and issuer policies each refused the same ticket before a new connection. |
| TLS 1.3 tickets on the strict IRC listener | OpenSSL completed a new and then a reused session with group 4588, ALPN `irc` and a fresh IRC welcome. The resumed flight had no server CertificateVerify. Offering only X25519 with the ticket failed. | Same disposable listener and credential generation. A fleet ticket rotation is a separate exercise. |
| ML-DSA-65 certificate enrollment | On three fresh hybrid connections, a temporary account first registered, bound its certificate with `CERTADD` and confirmed the exact SHA-256 fingerprint with `CERTLIST`. The next login received account-specific 900 and 903 through SASL EXTERNAL, then removed the binding with `CERTDEL`. The third received 904 and registered as a guest with 001. | The same client certificate and one private account store were used throughout. Removal affects future logins. No claim about terminating an existing authenticated attachment follows from this test. |
| [Setup](../../tools/setup_tls_smoke.py) | The generated private configuration passed validation from a different working directory. The pinned certificate and hostname worked for IRC registration and PING/PONG. A wrong name failed while the first connection kept working. | Local Linux account, temporary directory, loopback listeners, file permissions and hashes checked. |
| Per-request HTTP minimums | A TLS 1.2-only listener saw two TCP connections from the compatibility profile and one from each of the four strict profiles. All four strict requests failed before HTTP. | The counter measures accepted TCP connections without making its own readiness connection. |
| Chromium 156 WSS | Both default and mandatory hybrid profiles registered and completed PING/PONG. The Chromium session log recorded TLS 1.3 and group 4588. | The harness pins a throwaway leaf. The OpenSSL test separately checks for absence of CertificateRequest. |
| Chromium WebTransport | Both profiles echoed a bidirectional stream and a datagram byte for byte. The hybrid-only IRC bridge registered, joined and sent a message to a real local daemon. | The bridge uses one private loopback IRC leg. |
| Native WebTransport continuity | A local browser and TCP peers held the same streams and TLS session token through two Linux Helix upgrades after the on-disk certificate was replaced. The test checked channel deliveries at each step. | One local process with successive generations. This does not establish cross-node acceptance. |
| Multi-shard upgrade | The two local shards sealed seven and six clients. The successor adopted both listeners. TLS PING/PONG, a WSS PING split across the upgrade, the reusable token and channel membership survived. | The predecessor and successor were two development builds from this change. The test used private accounts and ports. |
| QUIC peer | OpenSSL completed four TLS 1.3 handshakes with ALPN `h3`, covering X25519 and X25519MLKEM768, directly and with Retry. | The local test ran with a disposable pinned certificate and verified `localhost`. HTTP response checks used a separate quic-go peer. |

### Replacing an enrolled certificate with two clients attached

The [replacement test](../../tools/armor_cert_replace_attach.py) starts one
private daemon with optional client certificates and ML-DSA client proofs
enabled. Two clients present distinct ML-DSA-65 certificates and attach to
one disposable account through its normal authentication flow. Both verify
a TLS 1.3 session with X25519MLKEM768, the daemon's Ed25519 proof and ALPN
`irc`. The harness checks CertificateRequest and the client CertificateVerify
scheme separately from account enrollment.

1. Enroll A. Attach the client holding B, confirm the shared channel state
   and deliver an independently numbered message to both clients.
2. Enroll B. Both clients must list exactly A and B. Remove A and require
   both lists to contain only B.
3. Use new TLS connections to verify SASL EXTERNAL succeeds with B and
   refuses A. Check both original clients receive every expected numbered
   message exactly once across the changes. Removing a certificate from
   enrollment leaves the established clients attached.

```sh
python3 -B -m unittest discover -s tools -p 'test_armor_daemon_recovery.py'
python3 -B tools/armor_cert_replace_attach.py --server zig-out/bin/onyx-server \
  --openssl /path/to/openssl
```

OpenSSL 3.5.9 and 4.1.1 both generated working credentials. The Python TLS
peer used OpenSSL 3.5.9 in both runs. The daemon fixture retains its original
defaults unless a test explicitly enables ML-DSA client authentication.
This test covers local account state. It does not establish mesh propagation
or change the policy for terminating existing sessions.

### History HTTPS listener transfer

The [standalone listener test](../../tools/armor_history_transfer.zig) exercises IPv4 and IPv6 loopback. It uses the real [history HTTPS listener](../../src/daemon/history_http.zig), a deterministic reader and the outbound HTTP client. The client pins the fixture certificate, verifies `history.test` and requires TLS 1.3 with hybrid exchange. One listener profile permits only X25519MLKEM768. The other offers X25519MLKEM768 followed by X25519. Both advertise HTTP/1.1. Session tickets and early data stay off.

1. A member request returns 200 with exactly one fixture line. An outsider receives 403 with the denial body. Each request must invoke the reader exactly once.
2. Pause the accept worker and capture the listener. Use a fresh duplicate for each refused candidate. Changing the group list to X25519 alone, changing ALPN mismatch handling, replacing the certificate and matching key, or introducing a replay guard must each produce `ConfigMismatch`. Reversing the two-group list also fails. Check that the source is still open and its snapshot is identical. Resume the source and repeat both requests.
3. Pause at a new epoch. Import the unchanged policy into an inactive candidate and prepare its TLS resources. Close the source before starting the candidate. Repeat both requests at the original address and port.

Linux uses a duplicated descriptor and checks that rejected imports close their duplicates. Windows uses the [Windows transfer frame](../../src/daemon/helix/native_windows_history.zig) addressed to the test process and restores the [HXHL certificate generation](../../src/daemon/helix/native_windows_history_material.zig) into a base with no certificate or signing key. Rejected imports must consume the transfer. The material owner remains alive until the adopted listener shuts down.

```sh
zig test --dep onyx_server -Mroot=tools/armor_history_transfer.zig -Monyx_server=src/root.zig
zig test -Osafe --dep onyx_server -Mroot=tools/armor_history_transfer.zig -Osafe -Monyx_server=src/root.zig
```

The standalone test passed in Debug and ReleaseSafe on Linux x86-64 and in isolated Windows PE guests. Each run covered four successful listener transfers, 18 refused imports and 24 HTTPS requests.

These checks cover a listener transfer in one process. The fixture does not start a configured history service in the daemon, transfer an active HTTPS stream or validate a cross-process Windows handoff. The test reader supplies the membership decision. The configured policies require the hybrid exchange. The HTTP adapter does not report negotiated group or ALPN values. This test checks replay-guard presence only.

### Hybrid WebTransport across two Linux upgrades

The [Linux Helix harness](../../tools/linux_helix_webtransport_smoke.py) runs an isolated Onyx Server, a real Chromium WebTransport session, verified TLS clients and a channel observer. For the strict run, Python must offer X25519MLKEM768. The local run used Python linked to OpenSSL 3.5.9. The fixture enables strict ALPN, limits TLS to 1.3 and hybrid key exchange, and disables early data on both transports.

```sh
zig build install
python3 -B tools/test_linux_helix_webtransport_smoke.py -v
ONYX_SMOKE_PRESENCE=1 python3 -B tools/linux_helix_webtransport_smoke.py \
  zig-out/bin/onyx-server --hybrid-only --rotate-certificate
```

The observer receives the browser's message exactly once at each stage. The browser keeps the same session and stream. The authenticated TLS connection keeps its reusable session token. The certificate changes on disk before the first upgrade. Each new TLS probe requires the current leaf, the name `localhost`, TLS 1.3 and ALPN `irc`. The fixture checks the following [group counters](../design/armor-post-quantum-roadmap.md#73-telemetry-and-operator-decisions) independently.

| Observation on the live daemon | Full TCP hybrid handshakes | Full QUIC hybrid handshakes |
| --- | ---: | ---: |
| Two verified TLS clients, before browser startup | 2 | 0 |
| Browser registers, joins and sends a channel message | 2 | 1 |
| Immediately after each exec and after the held stream sends again | 0 | 0 |
| Fresh verified TLS probe on each successor | 1 | 0 |

The counters start over in each process. The fresh TCP handshake forces a visible change in a new metrics snapshot. All other group counters, resumed handshakes and early-data outcomes must remain zero. A loopback UDP relay also requires traffic in both directions for each probe. It records aggregate packet and byte counts without retaining datagrams. Channel delivery proves the application result. These observations cover one local daemon across successive generations. Fleet handoff and cross-node migration require separate acceptance.

Two runs paired the packages at `a1126ffe9a33` and `8c8bc313cc01`.
Each ran first as the original daemon and then, in the other run, as
the successor. In both directions the test rotated the certificate,
executed the successor twice and verified the table above. The original
browser session and stream, held TLS connections, reusable token and
exact message counts survived both transitions. Fresh connections
verified the replacement leaf.

Two more runs used the packaged builds at `510dd43a0f42` and
`a1126ffe9a33`. Each build started once as the original daemon and
once as the successor. Both runs changed the certificate and completed
two Helix execs. The browser session and stream, held TCP clients,
reusable TLS token and exact message deliveries all survived. Fresh
connections used the new certificate, and both transport counters
matched the table. The six harness tests passed.

A further pair of ReleaseSafe runs used the build with renewal advice and the subsequent build with the CT v2 HTTP option. Each started one build and passed the other as the successor, then repeated the exec with the successor. Both directions preserved the browser session, stream, authenticated TCP token and exact channel deliveries through the certificate change and both execs. Each held probe used two datagrams in each direction. Chromium initially failed to start from a deeply nested build directory because its Unix socket path was too long. The identical binaries passed when invoked through the driver in the repository root.

### QUIC server authentication and recovery

The [QUIC client](../../src/proto/quic_conn.zig) can require a fresh server certificate path. Supply a [trust policy](../../src/proto/quic_server_trust.zig) through `ClientConfig.server_trust`. Keep its DNS name, DER trust anchors and any borrowed proof and issuer lists alive and unchanged throughout the handshake. Supply the verification time in Unix seconds for each new connection. A client without this option still checks the Ed25519 proof and Finished but does **not** establish a trusted DNS identity.

| Client setting | Contract |
| --- | --- |
| `issuer_policy = .ed25519_only` | Every verified signature below the trust anchor must be Ed25519. |
| `issuer_policy = .mldsa_only` | Every verified signature below the trust anchor must be ML-DSA-44, -65 or -87. Choose the endpoint proof separately. |
| `issuer_policy = .{ .custom = &.{ .ecdsa_secp256r1_sha256, .mldsa65 } }` | Allow either of these signatures on each verified link. A custom list can contain one to twelve distinct supported schemes. See [configuration and migration](../architecture/crypto.md#verified-quic-connections). |
| `proof_schemes` | Offer one to six distinct schemes in preference order. The default is Ed25519. See the [tested proof and issuer combinations](#quic-endpoint-proof-interoperability). |
| `require_hybrid_kex = true` | At the connection level, restrict the key exchange to X25519MLKEM768. Supplying this setting alone does not enable server trust. |
| All issuer policies | Require a nonempty CA set, a DNS name, and at least one verified link. Refuse a supplied ticket or 0-RTT request. Verify the SAN, leaf time and permitted uses, constraints and issuer path before installing application keys. |
| `conn.verifiedProofId()` | Return the scheme of the server's verified CertificateVerify after establishment under a trust policy. Otherwise return `null`. |
| `conn.verifiedIssuerIds()` | A verified client returns the selected path's signature IDs in leaf-first order after establishment. The anchor's self-signature is excluded. A server, an unfinished connection or a client without a trust policy returns `null`. |

The [QUIC handshake](../../src/proto/quic_handshake.zig) emits the configured proof offer on the first ClientHello and after HelloRetryRequest. The strict client adds SNI and a separate certificate signature list. The server checks both lists for valid framing. On a full handshake, including fallback from a declined ticket, it requires the client to offer the configured Ed25519, P-256 or RSA-PSS proof in extension 13. Extension 50 cannot authorize the proof under [RFC 9846 §4.3.3](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.3). The server has one configured credential. The client enforces its issuer policy when building the path.

Once reassembled handshake data fails verification, the connection returns `HandshakeFailed` and cannot resume processing packets or timers. An authenticated connection ID mismatch records `TRANSPORT_PARAMETER_ERROR` under [RFC 9000 §7.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-7.3). Missing extensions and other handshake failures record local QUIC errors `0x016d` and `0x0128` using the [TLS alert mapping](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.8). An undecryptable datagram alone does not establish a handshake failure.

The [socketless test](../../tools/armor_quic_chain.zig) uses real protected QUIC packets and a virtual clock. It delivers the last Initial fragment first, loses the earlier fragment, and recovers after a probe timeout. It drops the first server datagram, reverses the remaining deliveries and checks the retransmission. Every server send before address validation counts against the [three-times limit](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1), including the dropped datagram. Both endpoints negotiate X25519MLKEM768. After checking the transcript against the original DER, the test delivers a bidirectional request and response with exact bytes and both FINs.

| Presented path, root held separately | DER bytes | Received before validation | Sent before validation | Dropped server bytes |
| --- | ---: | ---: | ---: | ---: |
| Ed25519 leaf and eight Ed25519 intermediates | 3,232 | 3,700 | 6,069 | 1,215 |
| Ed25519 leaf signed by ML-DSA-44 and an intermediate signed by ML-DSA-65, OpenSSL 3.5.9 | 7,708 | 3,700 | 10,682 | 1,215 |
| Same issuer and proof algorithms, OpenSSL 4.1.1 | 7,578 | 3,700 | 10,552 | 1,215 |

The [ML-DSA fixture](../../tools/armor_quic_pq_interop.py) uses disposable certificates and a public test-only Ed25519 seed. OpenSSL verifies the chain independently before the Zig test. The client reports `0x0904` and `0x0905` on the two-link path. Across the two paths the tests reject a different name, an expired leaf, an unrelated CA with the same name, both incompatible issuer policies and an omitted intermediate. Each refusal comes from the client, leaves no application keys or issuer report, and prevents opening a stream. These fixture checks establish the local failure result. The separate tests below check what the peer receives.

Each path passed under its original preset and an explicit issuer list,
with both OpenSSL versions and both Debug and ReleaseSafe on native
Linux x86-64 and emulated Linux ARM64. The two-link test omitted each
required scheme separately and required refusal each time. The
nine-certificate test used four allowed schemes with Ed25519 last.
The [peer suite](../../tools/armor_peer_suite.py) requires all four
distinct exchanges, a dropped datagram and the pre-validation
amplification bound for each. The Ed25519 harness and the focused connection, trust and listener tests passed ReleaseSafe semantic compilation for Windows and FreeBSD on x86-64 and macOS on AArch64. These checks did not execute the tests on those platforms.

#### All twelve QUIC issuer signature schemes

The [vector driver](../../tools/armor_quic_issuers_interop.py) generates
disposable CAs for every supported `signature_algorithms_cert` value and
issues an Ed25519 `quic.test` leaf under each one. Private issuer and
leaf keys stay in a separate temporary directory and are removed before
Zig compiles the [probe](../../tools/armor_quic_issuers.zig). OpenSSL
checks the CA algorithm, curve, constraints and full verification result
for each chain before the native test runs.

| Family | TLS SignatureScheme IDs |
| --- | --- |
| RSA PKCS#1 v1.5 | `0x0401`, `0x0501`, `0x0601` |
| ECDSA | `0x0403` (P-256/SHA-256), `0x0503` (P-384/SHA-384) |
| EdDSA | `0x0807` (Ed25519) |
| RSA-PSS-RSAE | `0x0804`, `0x0805`, `0x0806` |
| ML-DSA | `0x0904`, `0x0905`, `0x0906` |

For every scheme the probe checks that both the scrambled twelve-scheme
offer and the singleton offer pass path verification, report the exact
non-anchor scheme ID and verify the leaf proof with the public test
seed. Removing that scheme to form an eleven-scheme list must fail with
`error.IssuerSignaturePolicy` from the path verifier and
`error.BadHandshake` from `ServerTrust.verify`. Each ClientHello must
emit exactly one extension 13 carrying only `0x0807` and exactly one
extension 50 carrying the exact configured issuer list in order.

All **ten runs** passed 12 of 12 distinct tests with zero skips: Debug
and ReleaseSafe on native Linux x86-64 and emulated Linux ARM64 with
both OpenSSL 3.5.9 and 4.1.1 (eight runs), plus isolated Windows PE
Debug and ReleaseSafe guests with OpenSSL 4.1.1 (two runs). Three
[receipt tests](../../tools/test_armor_quic_issuers_interop.py) check
exact case identity, ordering and single terminal summary enforcement.

```sh
python3 -B tools/test_armor_quic_issuers_interop.py
python3 -B tools/armor_quic_issuers_interop.py \
  --openssl /path/to/openssl --optimize ReleaseSafe
```

#### Closing a rejected handshake

The [strict client](../../src/proto/quic_server_trust.zig) refuses a leaf that requires the `status_request` feature without a verified OCSP response under [RFC 7633 §4.3.3](https://www.rfc-editor.org/rfc/rfc7633.html#section-4.3.3). The close test omits the response. The [OCSP policy](../architecture/crypto.md#verified-quic-connections) also defines when a verified response can satisfy this requirement.

The [connection tests](../../src/proto/quic_conn.zig) decrypt a copy of the close packet with the receiving peer's keys, then deliver the original datagram to that peer. They require a single transport CONNECTION_CLOSE with an empty reason. The test client pads its Initial to at least 1,200 bytes. The server still enforces the address-validation budget and can retry a pending close after an allocation failure. The pre-establishment close path does no further ACK, CRYPTO or application work. A peer that has received the close stays silent at its prior timer deadline.

| Local decision | Packet seen by the peer |
| --- | --- |
| Client rejects an authenticated connection ID mismatch | Handshake packet with `0x08` |
| Client rejects the wrong DNS name or an unsatisfied Must-Staple requirement | Handshake packet with `0x128` |
| Server has no compatible proof before ServerHello | Initial packet with `0x128` |

The [WebTransport listener test](../../src/daemon/webtransport_listener.zig) also uses UDP on IPv4 loopback. An Ed25519-only client offers hybrid exchange to a P-256 server. The client receives the Initial close without installing Handshake or application keys. The listener retains no connection or connection ID entry and records no successful handshake. The listener tries to flush a pending local close once before releasing the connection. It does not reply to a received close. This is a best-effort send at one encryption level. Delivery across loss or a peer's key transition is outside this test. See [RFC 9000 §10.2.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-10.2.3).

The focused connection, handshake, trust and listener selection passed 167 tests in each native build mode. Three skips target Windows. The default curl lacked HTTP/3, so the two skipped curl scenarios ran separately with the HTTP/3 build below.

#### Independent QUIC peers on loopback

The [peer driver](../../tools/armor_quic_pq_peers.py) starts a fresh [WebTransport listener](../../tools/armor_quic_pq_server.zig) on an ephemeral loopback port for each connection. It serves the two-certificate path above. Each peer verifies `quic.test` against the test root. The listener must report one full X25519MLKEM768 handshake, no resumption or early data and exactly one accepted token with Retry or zero without it.

| Peer | Evidence |
| --- | --- |
| OpenSSL 3.5.9 and 4.1.1 `s_client -quic` | The ClientHello offers Ed25519 for the proof and both ML-DSA issuer schemes for certificates. The received DER matches the leaf and intermediate in order, with no root. The server sends a 64-byte Ed25519 CertificateVerify. OpenSSL reports the verified DNS name. |
| curl 8.24.0 with ngtcp2 1.22.1 and OpenSSL 3.5.10 | HTTP/3 only, certificate verification result zero, status 200 and exactly `onyx quic ok` followed by a newline. |

In the loss cases, a loopback UDP relay parses coalesced QUIC v1 packets and discards exactly the first server datagram containing a Handshake packet. The lost datagram also contains an Initial packet. The relay checks later Handshake packets for the same server source connection ID. Direct connections must have no Retry traffic. With Retry, the relay must observe a Retry packet and a client Initial carrying a token. The listener independently checks the count of accepted tokens. Successful recovery still requires the same certificate checks and application result. These observations do not identify a specific retransmission timer or CRYPTO offset.

A separate curl 8.24.0 build with GnuTLS 3.8.14 returned exit code 7
on the strict direct connection. Its effective priority list disabled
all groups and then enabled only classical groups. The listener
required X25519MLKEM768. The combined suite stopped at this row with
that binary. Check the TLS backend and enabled groups when choosing
an HTTP/3 client. The successful strict connections used the OpenSSL build.

Each native build mode passed four baseline and four loss cases with each OpenSSL version, 32 connections in total. The relay dropped 1,213 bytes for OpenSSL or 1,233 bytes for curl. Each contained one Initial followed by a 1,160-byte Handshake packet. All four combinations of client and Retry mode recovered. Curl and the OpenSSL command use different QUIC implementations but share the OpenSSL family for certificate verification. These are local interoperability tests with a classical endpoint proof and ML-DSA issuers.

```sh
zig build test-mod -Dtest-filter=proto.quic_handshake. \
  -Dtest-filter=proto.quic_conn. -Dtest-filter=proto.quic_server_trust. \
  -Dtest-filter=daemon.webtransport_listener. --summary all
python3 -B tools/armor_quic_pq_interop.py --openssl /path/to/openssl --optimize ReleaseSafe
python3 -B tools/armor_quic_pq_peers.py --openssl /path/to/openssl \
  --curl /path/to/curl-with-http3 --optimize ReleaseSafe
```

### QUIC endpoint proof interoperability

The [Linux UDP client](../../tools/armor_quic_proof_client.zig) connects to a [quic-go v0.67.0 server](../../tools/armor_quic_proof_peer.go) on IPv4 loopback. The [driver](../../tools/armor_quic_proof_interop.py) builds the peer offline using Go 1.27.5 and pinned module checksums. The module cache must already contain `github.com/quic-go/quic-go` v0.67.0, `golang.org/x/crypto` v0.60.0, `golang.org/x/net` v0.64.0 and `golang.org/x/sys` v0.50.0. The server creates a new CA and leaf for each case. The client reads the public CA certificate and, for OCSP refusal controls, a known-good signed status response from temporary files. The Go process retains the private keys.

```sh
mkdir -p .zig-cache
zig build-exe -OReleaseSafe --dep onyx_server \
  -Mroot=tools/armor_quic_proof_client.zig -OReleaseSafe \
  -Monyx_server=src/root.zig -femit-bin=.zig-cache/armor-quic-proof-client
python3 -B tools/armor_quic_proof_interop.py \
  --client .zig-cache/armor-quic-proof-client --go "$(command -v go)"
```

Each direct connection offers X25519MLKEM768 alone, ALPN `armor-test` and a single CertificateVerify scheme. The peer checks the offers. The client checks the validated issuer signature from the actual path. In the first twelve cases the issuer signs the leaf directly and the server sends just the leaf. These pairs also require TLS 1.3, QUIC v1, fresh authentication, no early data and a byte-exact request and response on stream 0 with FIN in both directions.

| Offered and verified server proof | TLS ID | Ed25519 issuer | ML-DSA-65 issuer |
| --- | --- | --- | --- |
| Ed25519 | 0x0807 | Pass | Pass |
| ECDSA P-256 with SHA-256 | 0x0403 | Pass | Pass |
| RSA-PSS-RSAE with SHA-256 | 0x0804 | Pass | Pass |
| ML-DSA-44 | 0x0904 | Pass | Pass |
| ML-DSA-65 | 0x0905 | Pass | Pass |
| ML-DSA-87 | 0x0906 | Pass | Pass |

Four more direct connections used these issuer profiles. Each reported the
chosen path in leaf-first order and completed an authenticated exchange.

| Leaf proof | Certificate signatures below the anchor | Evidence |
| --- | --- | --- |
| ML-DSA-65 | ECDSA P-256/SHA-256 | Verified issuer ID `0x0403` |
| ML-DSA-65 | RSA-PSS-RSAE/SHA-256 | Verified issuer ID `0x0804`. The configured root's self-signature used RSA PKCS#1 v1.5 with SHA-384, outside the advertised list. |
| Ed25519 or ML-DSA-65 | ML-DSA-65 on the leaf, ECDSA P-256/SHA-256 on the intermediate | Both reported `0x0905, 0x0403` despite the reverse order in the offer. |

The Go server requires exactly one certificate signature extension in
the ClientHello. Its callback exposes extension IDs and the proof offer.
The Python driver independently compares the public extension 50 bytes
from the client's transcript with the expected vector for each case.
This separates certificate preferences from the issuer IDs on the
validated path. [RFC 9846 §4.3.3](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.3)
describes the two signature extensions and the treatment of trust anchors.

Eight refusal controls used an ML-DSA-65 leaf. The first four changed the
DNS name or issuer policy for the Ed25519 and ML-DSA-65 issuers. Two more
excluded the ECDSA or RSA-PSS issuer. The remaining two omitted each
required scheme in turn from the mixed path. The client required the
complete server flight, rejection under the configured policy and a
successful certificate check under the corrected policy. No usable stream,
application keys, verified proof ID or issuer report could be available.
The server had to observe the expected offer and no completed connection.
A timeout failed the test.

Five more cases required QUIC Retry. An ML-DSA-65 issuer signed leaves
for Ed25519 and all three ML-DSA proofs. The mixed path used an ML-DSA-65
proof. The client checked the Retry source ID against the authenticated
transport parameters. Three loss cases used a direct ML-DSA-65 issuer and
leaf. The [relay](../../tools/armor_quic_pq_peers.py) dropped the first
datagram carrying a server Handshake packet and checked the source ID
in later packets. These runs covered a direct connection and Retry with
and without a valid staple.

Sixteen cases exercised delegated OCSP. The leaf's immediate issuer
authorized the responder, including when that issuer was an intermediate.
A good staple passed under Ed25519, ML-DSA-65 and the mixed chain. One
connection accepted a missing optional staple. For both the direct
ML-DSA-65 issuer and the mixed path, six cases refused a missing required
staple, missing Must-Staple response, revoked status, wrong serial, stale
status or unauthorized responder. Replacing the leaf staple with the good
response had to validate the same path, preserving any intermediate bytes.

All **48 cases per build** passed with native Linux x86-64 Debug,
ReleaseSafe and ReleaseFast clients and emulated Linux ARM64 Debug and
ReleaseSafe clients. Each lost datagram contained an Initial and a
1,121-byte Handshake packet, 1,200 bytes in total. Retry runs with loss
recorded two Retry packets and five or six token-bearing client Initials.
The client processes one Retry even if the server answers both initial
fragments. The direct-only option also passed 41 cases on x86-64 Debug.
Four [receipt tests](../../tools/test_armor_quic_proof_interop.py) check
offer and path order, both omissions, peer extension counts and the
status control.

The [connection tests](../../src/proto/quic_conn.zig) exercise the one-byte to two-byte token length transition, arbitrary peer tokens through 1,024 bytes, packet number continuity and allocation failure before accepting a Retry. The client retains the TLS transcript and resends the same Initial CRYPTO stream with new packet protection. See [RFC 9000 §17.2.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.5) and [RFC 9002 §6.3](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.3).

The client also checks the source address before accepting a Retry. An ignored packet cannot establish the first server address or refresh client activity. After a client address change, the server can validate the new client path while continuing to reply from its own original address. The migration test checks payload delivery in both directions. Its first run mixed up the client and server source addresses on the return trip. The corrected fixture preserves the distinct addresses. See [RFC 9000 §9](https://www.rfc-editor.org/rfc/rfc9000.html#section-9) and [§10.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-10.1).

The proof identifiers and context follow the [TLS ML-DSA specification](https://www.ietf.org/archive/id/draft-ietf-tls-mldsa-06.html). The [trust adapter](../../src/proto/quic_server_trust.zig) requires absent ML-DSA parameters under [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) and explicit NULL parameters for `rsaEncryption` under [RFC 4055 §1.2](https://www.rfc-editor.org/rfc/rfc4055.html#section-1.2). This test exercises peer verification in Armor. The Go process owns the signing keys.

#### Delayed QUIC handshake recovery

The [UDP relay](../../tools/armor_quic_shaped_interop.py) measured a hybrid exchange with ML-DSA-65 proof, an ML-DSA-65 issuer, a delegated OCSP staple and verified stream delivery. Each direction added 45 ms of propagation. The relay serialized UDP payloads at 512 kbit/s toward the server and 1 Mbit/s toward the client. The loss cases dropped the first server datagram containing Handshake data, including its coalesced Initial. The separate loss relay recorded later Handshake packets from the same connection. All queues drained.

Before the fix the direct, delayed loss case reached its 20-second timeout in three runs. Once the server acknowledged the client Initial, the client could have no outstanding CRYPTO data and still need to send more bytes to let the server finish address validation. A probe timeout now sends available CRYPTO or an ack-eliciting PING. It uses Handshake keys when possible, otherwise a padded Initial. If the Handshake ACK and probe do not fit after the Initial, a second datagram carries them together. A Handshake ACK or handshake confirmation ends the client's need to probe with no packets in flight. The [timer](../../src/proto/quic_recovery.zig) uses the latest ack-eliciting send in each eligible space and chooses the earliest resulting deadline, as in [RFC 9002 §6.2](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.2).

The timings below are single observations in milliseconds from the first
client Initial to the verified client command returning. They include
local scheduling and process overhead. The ARM64 clients used QEMU.
The first profile has one verified link. The second adds an ECDSA P-256
signature on the ML-DSA-65 intermediate. Both use the same proof algorithm.
All 60 exchanges succeeded, including 20 with a lost flight.

| Issuer path | Client | Direct | With delay | With delay and loss | Retry | Retry with delay | Retry with delay and loss |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct issuer | x86-64 Debug | 69 | 467 | 870 | 87 | 525 | 893 |
| Direct issuer | x86-64 ReleaseSafe | 7 | 407 | 813 | 8 | 473 | 835 |
| Direct issuer | x86-64 ReleaseFast | 7 | 408 | 815 | 7 | 469 | 832 |
| Direct issuer | ARM64 Debug | 609 | 890 | 1,567 | 633 | 937 | 1,466 |
| Direct issuer | ARM64 ReleaseSafe | 88 | 478 | 932 | 103 | 530 | 921 |
| Mixed | x86-64 Debug | 123 | 521 | 932 | 104 | 580 | 929 |
| Mixed | x86-64 ReleaseSafe | 9 | 428 | 831 | 7 | 493 | 834 |
| Mixed | x86-64 ReleaseFast | 8 | 430 | 833 | 8 | 492 | 836 |
| Mixed | ARM64 Debug | 731 | 990 | 1,670 | 722 | 1,022 | 1,511 |
| Mixed | ARM64 ReleaseSafe | 100 | 503 | 961 | 110 | 553 | 936 |

Use the client built above with the same pinned Go peer dependencies.

```sh
python3 -B tools/test_armor_quic_proof_interop.py
python3 -B tools/test_armor_quic_shaped_interop.py
for issuer in mldsa65 mixed-ecdsa-mldsa65
do
  python3 -B tools/armor_quic_shaped_interop.py \
    --client .zig-cache/armor-quic-proof-client --go "$(command -v go)" \
    --issuer "$issuer" || exit 1
done
```

The earlier QUIC, HTTP/3, WebTransport and listener selection passed 381 tests in each of Debug and ReleaseSafe, with three skips in each. Local regression tests include the five-byte ACK boundary, sparse ACK ranges, allocation failures, repeated timeouts and both endpoints' address-validation states. Variable latency, reordering on live links and native ARM performance still require separate measurements.

### OCSP for verified QUIC clients

A client can [request or require a leaf staple](../architecture/crypto.md#verified-quic-connections). `.disabled` preserves the original ClientHello. `.request` permits absence on an ordinary leaf. `.require` needs a current authenticated response on every leaf. All modes enforce Must-Staple. A solicited response must occur exactly once on the leaf when present. The [Certificate parser](../../src/proto/quic_server_trust.zig) checks the framing of every entry, including certificates outside the selected path.

The [OCSP verifier](../../src/crypto/ocsp.zig) accepts issuer signatures made with ML-DSA-44, -65 and -87 in addition to its classical options. It requires absent ML-DSA signature parameters and the corresponding issuer key. This is independent of the handshake signature. For example, a client can check an ML-DSA-65 server proof and an ML-DSA-44 status signature.

- **Which certificate** is determined by the serial number, the hash of the issuer field encoded in the leaf and the hash of the public key of the issuer chosen by path validation. A name comparison during path building can accept equivalent names with different encodings. The [CertID rule in RFC 6960 §4.1.1](https://www.rfc-editor.org/rfc/rfc6960.html#section-4.1.1) still requires the bytes in the leaf.
- **Who signed the response** is determined by verifying the signature and matching the ResponderID against the signer. The signer can be the issuer or an authorized responder directly certified by that issuer. See [RFC 6960 §4.2.2.3](https://www.rfc-editor.org/rfc/rfc6960.html#section-4.2.2.3).
- **When to accept it** depends on a good status, a valid interval and the caller's verification time. The QUIC check requires `nextUpdate` later than `thisUpdate`, and expires the response at `nextUpdate` plus 60 seconds. Supplying a staple cannot override certificate expiry, name, chain or proof checks.

The [OpenSSL driver](../../tools/armor_quic_status_interop.py) creates a disposable Ed25519 issuer and one issuer for each ML-DSA size. Each signs a Must-Staple ML-DSA-65 leaf. The [Zig checks](../../tools/armor_quic_status.zig) process six signed responses for each issuer. Both a good by-name response and a good by-key response must verify. Responses for a different serial, revoked and unknown verdicts and a missing next update must all fail the policy check. Repeating verification with a clock two hours earlier and later checks the validity window.

```sh
python3 -B tools/armor_quic_status_interop.py --optimize Debug
python3 -B tools/armor_quic_status_interop.py --optimize ReleaseSafe
python3 -B tools/armor_quic_status_interop.py --optimize ReleaseSafe \
  --qemu /path/to/qemu-aarch64
python3 -B tools/armor_quic_status_interop.py --optimize ReleaseSafe \
  --target x86_64-windows --emit-bin .zig-cache/armor-status-windows.exe
```

The Windows command requires a new output path. Run the resulting executable in an isolated Windows environment. The test first verifies each path with an explicitly supplied private CA. It then checks that Windows receives the same leaf and selected issuer and refuses the uninstalled CA under its own policy. This refusal alone cannot identify which Windows policy or algorithm check failed. No system trust store is modified.

#### OCSP request encoding and CLI verification

The original one-entry request was 66 bytes for these certificates. OpenSSL generated 68. The [request encoder](../../src/crypto/ocsp.zig) was missing one sequence around the certificate identifier. The previous test stopped at the algorithm identifier. The corrected test walks all five nested sequences, from OCSPRequest through TBSRequest, requestList, Request and CertID. Each vector also requires byte equality with an independently encoded OpenSSL request, with no nonce. The structure and issuer-name rule come from [RFC 6960 §4.1.1](https://www.rfc-editor.org/rfc/rfc6960.html#section-4.1.1).

Passing `--armor` exercises the built [CLI](../../src/cli/ocsp_cmd.zig). Each of four disposable issuers contributes 32 outcomes. The driver checks the exact HTTP POST and its content type, a single request per fetch, the bytes written on success and the expected error on refusal. It reads the response's actual validity times from OpenSSL. The verification clock advances independently of wall time.

| Check across the four issuers | Accepted | Refused | Boundary observed |
| --- | ---: | ---: | --- |
| HTTP fetch for a particular leaf | 12 | 28 | Accept 299 seconds past nextUpdate, refuse at 300 |
| Offline with the requested serial | 12 | 28 | Accept one second before nextUpdate, refuse at nextUpdate |
| Offline without a serial | 20 | 28 | Accept from thisUpdate inclusive to nextUpdate exclusive |

The 128 outcomes include 40 HTTP requests and 88 offline invocations. A current good response for serial 2b from the correct issuer illustrates why the modes matter. A fetch for leaf 2a reports `NoMatchingResponse`. An offline check for 2a reports `UnknownStatus`. Without a serial filter, the same response passes because every entry is current and good for the issuer. This last operation cannot establish that a given leaf is covered.

```sh
zig build install
python3 -B tools/armor_quic_status_interop.py --optimize Debug \
  --armor "$PWD/zig-out/bin/armor"
```

### TLS certificate status on loopback

The [Zig client](../../tools/armor_tls_status_client.zig) and [OpenSSL driver](../../tools/armor_tls_status_interop.py) make a fresh connection per outcome. Each of the four issuer types signs a P-256 leaf for TLS 1.2 and an ML-DSA-65 leaf for TLS 1.3. All leaves require stapling. The TLS 1.2 profile uses ECDHE-ECDSA with P-256 and extended master secret. TLS 1.3 uses only X25519MLKEM768 and requires an ML-DSA-65 proof. Both use AES-128-GCM and verify the service name, CA and issuer signature scheme.

The trace must show the expected ClientHello status request, leaf DER and handshake sequence. TLS 1.2 acknowledges a staple with an empty ServerHello extension and sends CertificateStatus. TLS 1.3 carries it on the leaf CertificateEntry. See [RFC 6066 §8](https://www.rfc-editor.org/rfc/rfc6066.html#section-8) and [RFC 9846 §4.4.2.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.4.2.1). Success requires client Finished and a decrypted HTTP 200 response. A refusal requires the expected client error with no client Finished. A crash, timeout or unexplained disconnect fails the run.

| Input per issuer and protocol | Required outcome |
| --- | --- |
| Good status with responder identified by name or key hash | Complete TLS and read the response in both cases |
| Revoked | `CertificateRevoked` |
| Unknown, no nextUpdate, wrong serial, verification clock advanced two hours or absent | `BadCertificate` in each case |

OpenSSL 3.5.9 delivered the exact expected responses in native Linux Debug, ReleaseSafe and ReleaseFast and with the ReleaseSafe Linux AArch64 client under QEMU. Each run completed 64 cases, with 16 successful exchanges and 48 expected refusals. The [trace and result tests](../../tools/test_armor_tls_status_interop.py) also passed 26 synthetic cases.

The first OpenSSL 4.1.1 run stopped because the peer omitted the wrong-serial response. The explicit `--expect-serial-filter` profile requires that omission on all eight affected connections. Its ReleaseSafe run also produced 16 successful exchanges and 48 refusals. Eight refusals demonstrate the missing-staple policy a second time. Only the 3.5.9 runs demonstrated rejection of a mismatched serial delivered over TCP.

```sh
python3 -B tools/test_armor_tls_status_interop.py
python3 -B tools/armor_tls_status_interop.py --optimize ReleaseSafe
python3 -B tools/armor_tls_status_interop.py --optimize ReleaseSafe \
  --openssl /path/to/openssl-4.1.1 --expect-serial-filter
```

#### Delegated OCSP and caller-supplied revocation lists

The [TCP harness](../../tools/armor_tls_status_interop.py) has two additional modes. Each covers four issuer profiles and both TLS versions. Every success requires an HTTP 200 response. For every refusal the harness checks the precise client error and verifies that no client Finished reached the server.

| Selection | Successful connections | Expected refusals | Verified behavior |
| --- | ---: | ---: | --- |
| `--delegated-only` | 16 | 32 | A directly issued P-256 responder signs with the [OCSP signing EKU](https://www.rfc-editor.org/rfc/rfc6960.html#section-4.2.2.2). Both name and key-hash identifiers work. Revoked status, missing EKU, absent in-band signer certificate and expired signer fail. |
| `--crl-only` | 56 | 32 | The server sends the exact OpenSSL-verified good staple throughout. A current CRL listing this leaf overrides it under both policies. The strict policy rejects supplied lists before `thisUpdate` and at `nextUpdate`. The optional policy ignores those out-of-window lists. |

The CRL test also accepts a clean list at the start of its window, a list covering a different serial, and a clean list one second before expiry. With no DER supplied, the strict flag alone leaves CRL processing inactive. TLS 1.2 can refuse a CRL at Certificate before processing CertificateStatus. The trace establishes delivery of the staple in that case. The test makes no claim that the client processed the staple after refusing the CRL.

OpenSSL 3.5.9 and 4.1.1 each completed all three profiles with a Linux x86-64 client in Debug, ReleaseSafe and ReleaseFast and a Linux AArch64 client in ReleaseSafe under QEMU. Each combination covered 200 connections. Across the 1,600 connections, 704 succeeded and 896 returned the expected refusal. The original 26 harness checks passed in every build configuration. After adding the CT options the 28-check selection passed and the complete 1,600-connection matrix produced the same results.

### WebTransport client compatibility

The second IRC client used [webtransport-go v0.7.0](https://github.com/quic-go/webtransport-go/blob/v0.7.0/client.go) with quic-go v0.42.0 and Go 1.27.5. The private test used the same [bridge](../../tools/quic_interop_wt_server.zig) as Chromium. Set `ONYX_WT_BRIDGE_PORT` to the daemon's private IRC port and `ONYX_SMOKE_HYBRID_ONLY=1`. Without the port variable the fixture echoes arbitrary bytes, which cannot demonstrate IRC delivery.

The client pinned the fixture's announced leaf hash, verified the IP SAN and required TLS 1.3, `h3` and X25519MLKEM768. Extended CONNECT returned 200. One bidirectional stream carried NICK, USER, JOIN, PRIVMSG and PING. The client observed 001, 366 and the matching PONG. A separate TCP client already in the channel received the expected message from the WebTransport nick.

That result is specific to the negotiated profile. [webtransport-go v0.10.0](https://github.com/quic-go/webtransport-go/blob/v0.10.0/client.go) sent the datagram setting without the WebTransport setting recognized by this listener. Its CONNECT returned 501. The [draft-02 negotiation](https://www.ietf.org/archive/id/draft-ietf-webtrans-http3-02.html#section-3.1) expects the WebTransport setting from both sides. A newer wire profile needs its own settings, stream semantics and peer tests. Removing the current check would leave the peers without a common advertised profile.

### Outbound services and certificate lifecycle

The [live TLS clock](../../src/daemon/tls_clock.zig) converts the platform's checked time to positive Unix seconds. HTTP, ACME and SMTP stop certificate processing if it cannot supply a time. ACME checks the same condition before generating a challenge certificate. The Windows ACME adapter requests TLS 1.3 explicitly so its retry policy matches the native ACME client.

The focused HTTP, ACME, SMTP, OCSP, SCT, ECH configuration, certificate reload, clock and metrics selection ran 120 cases in each of Debug and ReleaseSafe. Each run passed 102 cases with zero leaks, log errors or failures. The 18 skipped cases all target Windows. The x86-64 Windows and FreeBSD daemon compile checks succeeded. The separate [Windows guest runs](#isolated-windows-checks) exercise selected networking, trust and key-handling paths. FreeBSD still needs runtime coverage.

#### Revocation and transparency by caller

The following checks concern fresh X.509 handshakes. An absent optional staple supplies no status. A TLS ticket supplies no new certificate or revocation result.

| Caller | Status and trust controls |
| --- | --- |
| [Armor TLS 1.3](../../src/crypto/tls_client.zig) and [TLS 1.2](../../src/crypto/tls12_client.zig) clients | Both request OCSP and reject a missing response for a [Must-Staple leaf](https://www.rfc-editor.org/rfc/rfc7633.html). For a supplied staple, authenticate the issuer or [authorized responder](https://www.rfc-editor.org/rfc/rfc6960.html#section-4.2.2.2), match the leaf CertID, reject revoked and unknown status, and check freshness with the provided time. Direct issuer verification without a clock cannot establish freshness. |
| Native client with a CRL | Supply the issuer's list and a clock. Both clients reject a listed serial on a verified, current list. With `require_crl = true` an unusable **supplied** list fails verification. The flag alone does not supply a list or start a download. Applications requiring this check must provision the DER. |
| [HTTP requests](../../src/daemon/http_fetch/contracts.zig) | Both TLS versions accept CRL options. Enforcing SCT signatures or requiring a quorum requires verified TLS 1.3 and a caller-provided log set. The [TLS adapter](../../src/daemon/http_fetch/tls_exchange.zig) forwards these settings. The caller owns the log source, rotation and expiry policy. |
| [Armor CLI](../../src/cli/s_client_cmd.zig), [native ACME](../../src/daemon/acme_runner.zig) and [SMTP relay](../../src/daemon/mail_sender/core.zig) | These callers use the TLS client’s staple handling. They do not install a CRL or a CT log set. Only count connections that enabled certificate verification. |
| [Daemon serving certificates](../../src/daemon/ocsp_staple.zig) | The configured refresher checks the response against the serving leaf and issuer before publication. A failed refresh cannot replace an accepted staple with an unverified one. This check covers the service identity, independently of client authentication. |
| [Experimental signing registry](../../tools/armor_mldsa_revocation.zig) | Once activated, mandatory issuer lists gate selection and signing. The [recovery checks](#local-crl-state-across-restarts) cover local state across process restarts. |
| [QUIC client](../../src/proto/quic_server_trust.zig) | The opt-in policy verifies the endpoint proof, name, path, time and issuer algorithms. It can [request or require a current leaf OCSP staple](../architecture/crypto.md#verified-quic-connections). Only one solicited response on the leaf is accepted. A [Must-Staple leaf](#ocsp-for-verified-quic-clients) always needs a verified response. CRLs and CT remain outside this profile. |

The TLS 1.3 client pools valid signed certificate timestamps from the embedded certificate, TLS extension and OCSP response by distinct pinned log. Three copies from one log count once. The signature check and minimum log count are separate settings. This is [CT v1](https://www.rfc-editor.org/rfc/rfc6962.html) coverage. The [v2 policy](#ct-v2-timestamp-verification) verifies a separate quorum. Both policies can be active on the same connection.

#### CT v2 timestamp verification

The [TLS client](../../src/crypto/tls_client.zig) and [outbound HTTP adapter](../../src/daemon/http_fetch/tls_exchange.zig) accept a separate optional `ct_v2_policy`. The [policy and limits](../architecture/crypto.md#pinned-ct-v2-timestamps) cover canonical keys, distinct log identities and the signing interval. Each new client copies its pins. A caller rotating or withdrawing a pin must replace its policy for new clients and decide how to handle existing connections.

The [fixture generator](../../tools/armor_ct_v2_interop.py) builds the [RFC 9162 signature input](https://www.rfc-editor.org/rfc/rfc9162.html#section-8.1.6) in Python independently of the [Zig codec](../../src/proto/ct_v2.zig). OpenSSL generates the disposable keys and signs the inputs. The [standalone verifier](../../tools/armor_ct_v2.zig) accepts a P-256 final certificate timestamp, an Ed25519 precertificate timestamp and a mixed two-log quorum. The five expected refusals cover a repeated log, an incorrect signature, an unpinned log, the same log on two carriers and an invalid configured OID.

For the [TLS checks](../../tools/armor_ct_v2_tls.py), the [carrier builder](../../tools/armor_ct_v2_carriers.py) adds the [inner OCTET STRING](https://www.rfc-editor.org/rfc/rfc9162.html#section-7.1) to the leaf or the matching OCSP SingleResponse. The fixture issuer signs the resulting certificate or response. OpenSSL verifies both before each attempt. The server uses [custom extension data](https://docs.openssl.org/3.5/man3/SSL_CTX_use_serverinfo/) to send the exact leaf CertificateEntry extension when required. Armor verifies the SCTs. The fixture uses private log keys and synthetic log IDs.

| Connection evidence | Required outcome |
| --- | --- |
| A timestamp in the leaf CertificateEntry, embedded in the leaf, or carried by the verified staple, tested separately | Each satisfies a one-log policy |
| Embedded timestamp and empty TLS extension | Accept under [RFC 9162 §6.5](https://www.rfc-editor.org/rfc/rfc9162.html#section-6.5) |
| One distinct pinned log on each of the three carriers | Accept with a threshold of three |
| No evidence, one log for a threshold of two, a repeated log across carriers or the third log missing from the staple | `InsufficientScts` |
| A pinned TLS or OCSP timestamp covers a different TBSCertificate, even with enough other valid logs | `BadSct` |

Each connection uses TLS 1.3 with X25519MLKEM768, an ML-DSA-65 leaf proof and an Ed25519 issuer. The harness compares the server trace to the expected leaf, staple, CT extension and handshake sequence. Success requires client Finished and a protected HTTP 200 response. A refusal requires the exact local error and no client Finished. A transport failure cannot count as a policy refusal. The separate HTTP path calls `http_fetch.getAtAddress` with a loopback address and the original reference name. Its trace also requires the HTTP/1.1 ALPN offer.

Use the following commands from a Git checkout. Set `OPENSSL` to the selected OpenSSL 3.5.x or 4.x executable.

```sh
python3 -B tools/test_armor_tls_status_interop.py
python3 -B tools/armor_ct_v2_interop.py --openssl "$OPENSSL" --optimize ReleaseSafe
python3 -B tools/armor_ct_v2_tls.py --openssl "$OPENSSL" --optimize ReleaseSafe
python3 -B tools/armor_ct_v2_tls.py --openssl "$OPENSSL" --optimize ReleaseSafe --http-fetch
```

The full matrix ran against OpenSSL 3.5.9 and 4.1.1 in Debug, ReleaseSafe and ReleaseFast on Linux x86-64 and ReleaseSafe on Linux AArch64 under QEMU. The 28 Python harness tests passed in each build configuration. All 240 expected outcomes matched.

| Path | Accepted | Refused |
| --- | ---: | ---: |
| Standalone signed input | 24 | 40 |
| TLS client | 40 | 48 |
| HTTP adapter | 40 | 48 |

These results establish local SCT signature and policy behavior. They do not establish inclusion in a public log, consistency of its tree, live pin distribution, or CT verification by OpenSSL.

#### Signed CT log updates

The [update verifier](../../src/crypto/ct_log_list.zig) checks an operator-signed
list before it becomes a source of RFC 9162 log pins. See the
[wire profile and ownership rules](../architecture/crypto.md#signed-ct-log-lists)
and [CLI examples](../reference/armor-cli.md#verify-a-signed-ct-log-list).
The list signature uses ML-DSA. Each log signs its own SCTs with Ed25519
or P-256. Each TLS connection below uses X25519MLKEM768 and an ML-DSA-65
handshake signature with an Ed25519 issuer.

OpenSSL 3.5.9 and 4.1.1 each exercised Debug and ReleaseSafe clients on
Linux x86-64 and Linux AArch64 under QEMU. Each of the eight combinations
ran the following 50 cases, for **400 outcomes**.

| Driver | Checks per combination |
| --- | --- |
| [Signed lists with s_client](../../tools/armor_ct_log_list.py) | Four TLS successes covered all three authority algorithms and two distinct logs. Two TLS refusals covered absent evidence and insufficient quorum. Eight refusals before TCP covered withdrawal, quorum floor, expiry, audience, rollback, changed contents at the same version, wrong authority and trailing whitespace. |
| [Offline decisions](../../tools/armor_ct_list_rotation.py) | Nine decisions per authority covered first provisioning, re-signing, a conflicting version, withdrawal, rollback, replacement, future activation, expiry and the caller's quorum. The driver checked every JSON field, including the independently computed payload hash. |
| [Outbound HTTPS](../../tools/armor_ct_list_fetch.zig) | Three accepted the replacement log. Six rejected a retired log or missing SCT. Each run injected a failed withdrawal commit, retried it, rejected a stale writer, reopened the store over the same in-memory journal and refused a different name before connecting. |

```sh
zig build install -Doptimize=safe
python3 -B tools/armor_ct_log_list.py --armor zig-out/bin/armor --openssl "$OPENSSL"
python3 -B tools/armor_ct_list_rotation.py --armor zig-out/bin/armor \
  --openssl "$OPENSSL" --zig "$(command -v zig)"
```

**Linux process recovery.** The [checkpoint tool](../../tools/armor_ct_checkpoint_linux.zig)
uses the [private directory store](../../tools/armor_mldsa_crl_store_linux.zig).
Use one private directory per authority, reference name and quorum. Only an
explicit `--bootstrap` can create the initial `ct-log-list-state` record.
The tool locks the directory, checks the saved checkpoint and writes
changes through a synced temporary file, atomic publication and a directory
sync. The 145-byte record binds the authority DER hash, name hash, quorum,
version and decoded-payload digest. The checksum detects accidental damage.

```sh
zig test -OReleaseSafe tools/armor_mldsa_crl_store_linux.zig
zig test -OReleaseSafe --dep onyx_server \
  -Mroot=tools/armor_ct_checkpoint_linux.zig -OReleaseSafe -Monyx_server=src/root.zig
zig build-exe -OReleaseSafe --dep onyx_server \
  -Mroot=tools/armor_ct_checkpoint_linux.zig -OReleaseSafe -Monyx_server=src/root.zig \
  -femit-bin=.zig-cache/ct-checkpoint
python3 -B tools/armor_ct_checkpoint_interop.py \
  --client .zig-cache/ct-checkpoint --openssl "$OPENSSL"
```

To update an existing state directory, use the following command. Add
`--bootstrap` only for a new directory with mode 0700 and trusted parents.

```sh
.zig-cache/ct-checkpoint --state "$private_dir" --name irc.example.net \
  --authority list-authority.der --min-logs 2 --list next.jws
```

Save the complete record under exclusive ownership in a trusted location
outside the machine backup. After a restore, pass `--restore-record FILE`
to verify the binding before reconciliation. Alternatively a supervisor
that independently enforces those bindings can supply
`--checkpoint VERSION:SHA256`. Both flags together are rejected.
An external floor can advance the record even when reading the signed list
subsequently fails. Recheck the record after failures. A successful
`withdraw` decision requires suspending use of the old pins. A local
checksum cannot prove freshness or recover a lost external decision.

The [process driver](../../tools/armor_ct_checkpoint_interop.py) passed
for all three authority sizes with both OpenSSL versions on native Linux
in both build modes. It covered independent processes, missing or corrupt
state, locking, directory permissions, binding changes, a higher recovery floor
with a missing list, and incompatible or damaged backups. Each mode passed
eight file-store tests and seven checkpoint tests. A first restore test
caught an exact-length read error. The corrected loader leaves room for
the EOF check and still requires an exact record length.

The shared storage change also passed both existing CRL roles, mixed
credential scopes, process restart and issuer checkpoint recovery. The
first Debug inherited-listener run stopped after 31 startup refusals
because the next loopback listener failed to report readiness. The same
binary subsequently passed four consecutive runs. The cause of the first
failure remains unresolved. ReleaseSafe passed the handoff with OpenSSL 4.1.1.

The [handoff driver](../../tools/armor_mixed_handoff.py) now reports the
case, worker and process status on a readiness failure. It distinguishes
a timeout from an exit, a signal and a log read failure, without exposing
child output or paths. It also checks that the worker is still running
when it announces the listener. The deadline and number of attempts are
unchanged. All eight [diagnostic tests](../../tools/test_armor_mixed_handoff.py)
passed. With these changes both build modes completed the handoff with
OpenSSL 3.5.9 and 4.1.1. Each run included 31 expected startup refusals,
six handoffs and two checkpoint restores.

#### Replacing a CT list authority

Use a new signing key only after the supervisor has authenticated its
public pin independently. Serialize the operation with other policy
updates. Retain the current 145-byte record separately from the old
directory and obtain a new signature over the **same decoded payload**.
Prepare an unused private state directory with mode 0700 and trusted
parents. The [Linux tool](../../tools/armor_ct_checkpoint_linux.zig)
does not need either signing key.

```sh
.zig-cache/ct-checkpoint --bootstrap --state "$fresh" \
  --authority new.der --replace-authority old.der \
  --name irc.example.net --min-logs 2 \
  --restore-record "$retained_record" --list signed-again.jws
```

Require a successful exit, the expected decision and the retained
`VERSION:SHA256`. A `withdraw` decision keeps service suspended. Retain
the new bound record independently. Switch the pin, list and checkpoint
together, then retire the old configuration. A later ordinary update may
change the list or restore a withdrawn policy. If the old payload has
expired, this procedure cannot reauthorize it. A failed or interrupted
commit requires reconciliation before use.

The change requires an exact match on the old authority binding, name
and quorum. It rejects the same signing key, an existing destination
record and any version or payload change at replacement. It does not
automatically recover a lost trusted record, distribute a new pin or
establish when the old supervisor stopped authorizing updates.

```sh
python3 -B tools/armor_ct_authority_rotation.py \
  --client .zig-cache/ct-checkpoint --openssl "$OPENSSL"
python3 -B tools/armor_ct_authority_tls.py \
  --client .zig-cache/ct-checkpoint --armor zig-out/bin/armor --openssl "$OPENSSL"
```

**Local results.** The [offline driver](../../tools/armor_ct_authority_rotation.py)
and [TLS driver](../../tools/armor_ct_authority_tls.py) each ran against
OpenSSL 3.5.9 and 4.1.1 in both Debug and ReleaseSafe, on Linux x86-64 and
emulated Linux AArch64. The changed checkpoint tool also passed all ten
unit tests on each build and the existing process tests with both peers.

| Exercise | Result over eight runs of each driver |
| --- | --- |
| Offline signing key change | 64 changes, split equally between active and withdrawn lists. The authority moved from ML-DSA-44 to 65, 65 to 87, 87 to 44 or 65 to a different 65 key. All 64 restarts kept the decision. All 64 ordinary updates advanced it. |
| Restore after withdrawal | 64 restarts preserved withdrawal after a missing list, half in new directories and half over older active records. Both rejected the earlier active policy. |
| Offline refusals | 392 matched the required exit status, empty stdout and expected error. These include 136 additional cases on the 44 to 65 change, covering policy changes, invalid times, wrong keys, bad records, missing files and occupied destinations. |
| Hybrid TLS after a signing key change | 48 changes across the three ML-DSA sizes, using a different key of the same size each time. Each connection used the checkpoint read back from disk and required two independent logs. 72 handshakes succeeded and 24 refused a single timestamp. |
| Refusals before TCP | 96 attempts stopped before connecting. They covered a signature from the retired key, withdrawal before and after a second key change, and an earlier active policy signed by the current key. |

The TLS peer presented an ML-DSA-65 leaf issued by an Ed25519 CA.
The list authority is independent of both the TLS signer and the log
operators. These checks use private fixtures on one machine. Distribution,
recovery across hosts and monitoring by independent observers remain open.

#### Offline CT tree checks

A timestamp identifies a log's promise to include an entry. To check that
promise, retain the verified leaf, issuer SPKI, single-item SCT list,
log identity and last signed head. Use the exact committed list checkpoint.
An observer must obtain the head and proofs separately. The [offline
command](../../tools/armor_ct_monitor_main.zig) never sends the leaf or
hostname to a log.

```sh
zig test -OReleaseSafe --dep onyx_server -Mroot=tools/armor_ct_monitor.zig \
  -OReleaseSafe -Monyx_server=src/root.zig
zig build-exe -OReleaseSafe --dep onyx_server -Mroot=tools/armor_ct_monitor_main.zig \
  -OReleaseSafe -Monyx_server=src/root.zig -femit-bin=.zig-cache/ct-monitor
python3 -B tools/armor_ct_monitor_interop.py --client .zig-cache/ct-monitor --openssl "$OPENSSL"

.zig-cache/ct-monitor list-authority.der current.jws "$saved_checkpoint" \
  irc.example.net 3600 leaf.der issuer-spki.der single-sct.list \
  current.sth inclusion.proof prior.sth consistency.proof
```

Here `3600` is the allowed age of the current head in seconds. Supply the
last two files together when checking continuity. Omit them only for the
first observation. Use binary RFC 9162 TransItems for each head and proof.
The [verifier](../../tools/armor_ct_monitor.zig) checks the SCT and head
signatures, exact log identity, per-log validity and entry reconstruction.
The [tree verifier](../../tools/armor_ct_tree.zig) checks inclusion in the
current head and consistency with the prior one. A previous tree that
already contained the entry must have a timestamp at least as recent as
that SCT. A later append can have a newer SCT than the previous head.
The command returns size, timestamp in milliseconds and root hash on
success. Save the signed head itself for the next comparison.

The [independent driver](../../tools/armor_ct_monitor_interop.py) generated
P-256 and Ed25519 signatures with OpenSSL and constructed the trees, paths
and wire encodings in Python. It tested trees with one, seven and 17 leaves,
including growth from seven to 17 leaves. Each run checked eight successes
and 38 refusals with exact error checks. These included mismatched log identity,
incorrect timestamps, expired policy, bad signatures and invalid proofs.
Debug and ReleaseSafe on Linux x86-64 and emulated AArch64 each passed with
OpenSSL 3.5.9 and 4.1.1, for 64 accepted and 304 refused cases. The nine
Zig tests passed in both native modes.

On a Linux host, pass the [checkpoint tool](#signed-ct-log-updates) to the
driver to repeat this matrix with actual state changes.

```sh
python3 -B tools/armor_ct_monitor_interop.py --client .zig-cache/ct-monitor \
  --checkpoint-client .zig-cache/ct-checkpoint --openssl "$OPENSSL"
```

The native checkpoint process supplies the version and digest to the monitor,
including when QEMU runs the monitor. For each log scheme the driver checks
the same seven-to-17 tree growth after initial approval, reauthorization
and restart. It requires separate refusals for a conflicting list version,
a newer but uncommitted list, a committed withdrawal and an older version.
An attempted conflict and rollback at the checkpoint tool leave the
saved record byte-identical. Each extended run included the original
46 cases and 14 more, for 112 acceptances and 368 expected refusals
across the same eight combinations.

This procedure checks one observer's history. It requires a previously
verified certificate path, a trusted policy checkpoint and a retained head
for continuity. It does not collect log data, compare observations across
hosts or enforce a publication deadline.

### Certificate rollback on two local daemons

The [recovery driver](../../tools/armor_daemon_recovery.py) starts two independent loopback daemons with separate stores and listener ports. Each requires TLS 1.3 and X25519MLKEM768. Both disposable CA roots are trusted throughout. Generation A is an Ed25519 leaf with an Ed25519 issuer. Generation B replaces the leaf and key and uses an ML-DSA-65 issuer. The serving keys remain classical.

The driver asks one daemon at a time to reload. It checks the operator reply and the active certificate on both daemons after each step.

| Candidate at the target | Required serving generation at the target |
| --- | --- |
| B with a missing private key | Keep A and report `FileNotFound` |
| B with an expired leaf | Keep A and report `Expired` |
| Complete B | Serve B |
| Restore A | Serve A |
| Reapply B | Serve B |

Debug and ReleaseFast each completed all ten operations. After each operation four clients on existing TLS connections received the exact PONG for their marker. Four new clients verified the current leaf and issuer DER, name, TLS version, direct group 4588, IRC ALPN and absence of resumption, then exchanged IRC traffic. Each build completed 40 new connections and 40 checks of held connections.

The packaged build at `a1126ffe9a33` completed all ten operations with
certificates generated by OpenSSL 3.5.9, then repeated them with 4.1.1.
Each run verified 40 fresh connections and 40 PONGs on held connections.
The driver checks the exact tool version and any reported library version.
The original fixture used `-days 0`, which 4.1.1 refused. Both versions
now issue the short-lived leaf with an explicit two-second validity
interval. The driver waits past its final valid second and stops if the
wall clock has not advanced far enough within five seconds. All ten
[recovery harness tests](../../tools/test_armor_daemon_recovery.py) passed.

The reported leaf lifetime converged to 13 days for A and 59 days for B within the allowed one-day tolerance. The test checks the transition across a 30-day threshold. It measures the leaf, independently of the short-lived test CA. It does not deliver an external alert, rotate trust roots or ticket keys, or exercise a live mesh.

```sh
zig build install
python3 -B tools/test_armor_daemon_recovery.py
python3 -B tools/armor_daemon_recovery.py \
  --server zig-out/bin/onyx-server --armor zig-out/bin/armor \
  --openssl "$(command -v openssl)"
```

### Local CA rehearsal

The [ACME client](../../src/daemon/acme_runner.zig) now sends one `User-Agent: onyx-server` field and preserves the URL authority, including an explicit port, in `Host`. TLS verification and DNS still use the host alone. The Windows and Unix transports use the same request builder. These requirements follow [RFC 8555 §6.1](https://www.rfc-editor.org/rfc/rfc8555.html#section-6.1) and [RFC 9112 §3.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2).

The [local test](../../tools/armor_acme_interop.py) used [Pebble 2.10.3](https://github.com/letsencrypt/pebble/blob/v2.10.3/README.md), a private loopback management interface and a test directory URL with a non-default port. The daemon trusted a disposable certificate for the directory. The client used the separate test issuance root to verify the new serving chain for `localhost`. The listener required X25519MLKEM768 and ALPN `irc`.

1. Begin with a two-day self-signed identity and a 30-day renewal threshold. The test CA issues a 45-day certificate. Compare the leaf on disk with the certificate actually served. Verify a fresh session with group 4588 and an X.509 proof. A subsequent offer of `acme-tls/1` must fail once the challenge ends.
2. Restart the daemon with a 60-day threshold. Require a second issuance using the saved account key, a new leaf key and a new certificate. Both private files must remain inaccessible to group and other users.
3. Stop the test CA and restart the daemon again. Require an observed renewal failure, unchanged account and serving files, and a verified handshake with the most recently issued leaf.

The second threshold deliberately keeps the new leaf eligible for renewal. With a three-second test interval, one run observed different serving files at the start of the outage check. The driver now uses a 12-second interval, requires exactly one issuance per successful daemon run and checks the saved bytes immediately after each shutdown. The outage check then compares against that verified state.

TLS-ALPN-01, HTTP-01 and DNS-01 all passed this sequence. Across the six orders the daemon recorded 11 completed outbound TLS 1.3 X.509 handshakes per TLS-ALPN-01 order and 10 per HTTP-01 or DNS-01 order. Those observations belong to this CA and its settings. A different issuer, polling schedule or retry response can change them.

On Linux the first DNS-01 run failed to start the hook. Opening `/dev/null` for both reading and writing conflicted with the daemon's filesystem sandbox. The hook now receives EOF through a closed input pipe. The parent discards stdout in bounded reads, checks a monotonic deadline and reaps the child. No sandbox permissions changed. Tests cover EOF, two MiB of output, an indefinitely writing child, a sleeping child, failure and a missing executable. Each successful DNS order recorded exactly one add and one delete against the local challenge server.

The test uses a working ACME account throughout. Recovery from loss of the account key, public DNS publication and a production issuer's policy remain separate operational tests.

#### ML-DSA issuance and renewal information

The [Pebble driver](../../tools/armor_acme_interop.py) now has two explicit issuer profiles. Each uses one intermediate and no alternate roots. The default ECDSA chain must produce two issuer signature IDs of `0x0403`. With `--issuer mldsa`, Armor must accept the strict ML-DSA issuer policy and report two IDs of `0x0905`. The endpoint CertificateVerify remains ECDSA P-256 with SHA-256 in both cases. The checks run after initial issuance, after leaf and key replacement and while the local CA is unavailable.

Both Debug and ReleaseFast passed all three challenge types under both profiles with Pebble v2.10.3 built using Go 1.27.5. Each build covered 12 orders and six simulated outages. On every replacement the account key remained stable, the served certificate matched the new file and the certificate identifier changed.

With `--check-ari`, the [test helper](../../tools/armor_acme_ari.py) reads the directory and the advertised renewal resource using separate HTTPS GETs to the pinned local API. It accepts no redirects, uses no proxy and never follows a response's explanation URL. It constructs the identifier from the authority key identifier and the encoded serial, preserving the positive INTEGER sign octet when required by [RFC 9773 §4.1](https://www.rfc-editor.org/rfc/rfc9773.html#section-4.1). The first directory GET failed with HTTP 400 because the helper omitted the ACME User-Agent. Both requests now send it.

For every issued leaf, the separate renewalInfo GET returned an ordered suggested window inside the leaf lifetime and a six-hour Retry-After. These are checks of this issuer's responses. The [12 helper tests](../../tools/test_armor_acme_ari.py) include the published identifier example. The original two orders used configured day thresholds.

With `--check-daemon-ari`, the same fixture exercises the [daemon scheduler](../../src/daemon/acme_renewal.zig). Both Debug and ReleaseSafe used each issuer with HTTP-01, DNS-01 and TLS-ALPN-01. In each case the daemon obtained an initial certificate, replaced it under the local expiry policy, then started with a one-day threshold. Pebble issued 45-day leaves. Two checks outside the threshold produced one renewalInfo GET and no issuance. The local management endpoint then supplied a window in the past. On restart the daemon replaced the certificate early, rotated the leaf key, retained the account, served the new leaf and fetched advice for it. The outage check restored the 60-day threshold with advice enabled and verified that the failed local renewal left the active certificate, key and account intact. Each build covered 18 orders and six outages.

The [Zig codec](../../src/proto/acme_ari.zig) retains the serial's required leading zero and rounds timestamps up to keep whole-second choices inside a half-open window. A valid response for an unchanged leaf and window retains its appointment. [Order tests](../../src/daemon/acme_client.zig) check the `replaces` value on creation, finalization and polling, and stop on a conflicting order. The worker rechecks the predecessor before every submission, including a nonce retry, and before writing either file. External writers must still coordinate access to the file pair.

The [Linux handoff fixture](../../tools/armor_acme_helix.py) runs a separate TLS-ALPN-01 issuance and keeps the scheduler active during two sequential Helix upgrades. It requires a fresh worker check after each adoption, one renewalInfo GET across the sequence, unchanged certificate, key and account files, and a fresh verified TLS connection after each upgrade. Both issuers passed in Debug and ReleaseSafe, for eight adoptions in all. The single GET shows that the upgrades preserved the polling deadline. The scheduler tests check the appointment itself. The [checkpoint codec](../../src/daemon/helix/native_windows_acme.zig) keeps the original 58-byte payload when renewal information is off. The enabled payload adds 65 bytes under a separate checksum domain. The decoder requires the exact layout for the configured policy and rejects impossible polling deadlines.

These checks use a disposable loopback CA. Live staging, cross-host scheduling, clock-source outages and managed CA account recovery remain separate exercises. See [renewal configuration](../reference/config.md#renewal-information) for retry behavior and limits.

```sh
python3 -B tools/test_armor_acme_ari.py
python3 -B tools/test_armor_acme_interop.py
python3 -B tools/test_armor_acme_helix.py
for issuer in ecdsa mldsa
do
  python3 -B tools/armor_acme_interop.py zig-out/bin/onyx-server zig-out/bin/armor \
    --pebble "$(command -v pebble)" --challtestsrv "$(command -v pebble-challtestsrv)" \
    --issuer "$issuer" --check-ari --check-daemon-ari
  python3 -B tools/armor_acme_helix.py zig-out/bin/onyx-server zig-out/bin/armor \
    --pebble "$(command -v pebble)" --issuer "$issuer"
done
```

### Local mesh delivery

Two independent Linux daemon processes used loopback addresses, distinct node IDs and verified TLS certificates with a private test CA. Both listeners required hybrid exchange. The [chat probe](../../tools/mesh_chat_smoke.py) used two guest clients and checked distinct server welcomes. The tests checked the secured link log, established links, connected peers and zero partitions on each node. Counters update asynchronously, so wait for both edge nodes to publish the expected counts.

With an explicit active MESSAGE_V2 roster, three successive two-node runs each delivered one message in each direction. A separate three-node line delivered between its edges via the middle node. The link counts were 1, 2 and 1. Only the two edges recorded hybrid TLS handshakes. The mesh connection itself uses Mooring.

The ReleaseSafe mesh suite first failed a separate WARD test while counting a pipelined message. The [fixture](../../src/daemon/server/test_fixtures.zig) now waits for both observers to see the accepted subject's exact messages before sending the administrator's notices. The notices come from another connection and cannot establish delivery order for the subject. The exact counts, refusal and scope checks still run. The corrected mesh suite passed 1,125 tests with 19 skips.

The compatibility profile needs separate attention. With no staged roster the probe sometimes missed the first A-to-B message immediately after both local JOINs. This also occurred on `26138f14` and with plaintext clients. In three additional TLS trials both clients first confirmed the other's membership through JOIN or NAMES. Each trial then delivered exactly one copy to each receiver within the observation window. These later runs leave the original immediate-send result unresolved. No deployment or change to mesh authorization follows from this test.

### First message after two local JOINs

The [two-node probe](../../tools/armor_mesh_join.py) creates a private CA,
two fresh serving certificates, two Linux daemons on loopback and two
guests per trial. The client checks the certificate and IP address. The
listener permits only TLS 1.3 with X25519MLKEM768. Each run checks the
full-handshake counters, distinct welcomes, the secured Mooring link,
peer counts and zero partitions. Each trial uses a fresh channel and
alternates the first sender. The first message follows both self JOIN
confirmations. In the separate visibility control each client also has
to see the other nick in a JOIN or a channel-specific NAMES reply.

| Profile | When the first message was sent | Debug | ReleaseSafe |
| --- | --- | ---: | ---: |
| Active MESSAGE_V2 | Immediately | 12/12 | 12/12 |
| Active MESSAGE_V2 | After mutual visibility | 12/12 | 12/12 |
| Compatibility, no staged roster | Immediately | 11/12 | 8/12 |
| Compatibility, no staged roster | After mutual visibility | 12/12 | 12/12 |

Each cell counts six bidirectional trials. The probe waits up to six
seconds for a matching sender, channel and unique body. It then watches
for another 400 ms to count duplicates. No duplicate was observed.
Both immediate compatibility runs exited unsuccessfully. Four messages
from A and one from B were missing. All five were first sends before
either client had observed the other in that channel. All reverse sends
arrived. A previous four-trial sample missed four of 16 immediate
compatibility messages. Its visibility controls also had a parser issue
with the Onyx founder and owner prefixes. The six-trial results above
use the [corrected parser and tests](../../tools/test_armor_mesh_join.py).

We repeated all eight cells after changing the probe to timestamp
observations and retain earlier receipts on a read error. All seven
offline tests passed. The immediate compatibility case delivered 12/12
in Debug and 7/12 in ReleaseSafe. Three first messages from A and two
from B timed out. All five preceded any observation of the other member.
The other six cells again delivered 12/12 each. Across this second set
of 96 sends, all 96 TLS connections completed with the required hybrid
group. We observed no duplicates. These two bounded samples show intermittent
delivery. They cannot establish a fleet failure rate.

The [compatibility route](../architecture/mesh-s2s.md#legacy-message-compatibility-path)
uses the channel membership known to each link. A local JOIN does not
establish that another node has received that update. Client-visible
ordering alone cannot identify the exact internal decision for a
missing message. The failure remains open. Keep the [activation
requirements](../design/message-v2-exact-once.md#mesh-wide-authoring-barrier)
in place. This test does not authorize changing a fleet's roster or mode.

Run each combination separately, preserving the exit status even if the
next control passes. The receipt lists the sender's observation of the
other user first, followed by the receiver's observation of the sender.

```sh
python3 -B tools/test_armor_mesh_join.py
python3 -B tools/armor_mesh_join.py --server zig-out/bin/onyx-server \
  --profile compat --order immediate --trials 6
```

Repeat with `--order visible` and both orders under `--profile active`.
Use isolated test processes only.

### HTTP/3 transfer progress

The [quic-go example client](https://github.com/quic-go/quic-go/blob/v0.67.0/example/client/main.go) at v0.67.0, built with Go 1.27.5, reproduced a stalled 1 MiB transfer after the server sent a 200 status. The client received the same stream offsets repeatedly. The sender was charging retransmissions against the connection limit. [RFC 9000 §4.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.1) accounts for the data on each stream by its highest offset. [RFC 9002 §6](https://www.rfc-editor.org/rfc/rfc9002.html#section-6) distinguishes a loss timer from a probe timeout.

The corrected sender keeps a separate retransmit position and charges only the extension of a stream's high-water mark. Packet recovery uses actual acknowledgments to decide when a gap exists. The test served each size three times directly and three times with Retry. All six transfers of each size produced the same body digest.

If local output allocation fails after sealing, the [connection](../../src/proto/quic_conn.zig) preserves the caller's previous datagrams and schedules the undelivered stream bytes and FIN for retry. Packet numbers, encryption counts and unique stream credit remain consumed. The [recovery checkpoint](../../src/proto/quic_recovery.zig) restores the prior outstanding packets, congestion credit and timer state. A small registry must defer a later packet before it evicts one staged in the same call. Tests leave one byte of congestion window open and exercise recovery registration, final output growth, a deferred path probe and one- and two-slot registries.

The Helix snapshot format cannot represent the temporary retransmission position or a pending timeout probe. The sender reports `RetryPending` until those obligations drain. A predecessor that already overcharged stream credit has a different problem. Read the [handoff conditions](../design/armor-post-quantum-roadmap.md#74-upgrades-and-operational-continuity) before planning an upgrade.

| Path | Status | Bytes | SHA-256 |
| --- | ---: | ---: | --- |
| `/big?n=262144` | 200 | 262,144 | `826f742c3ff67c06f8829ffaef5fc498374201d9240cc2c1777ccbcfab0f9869` |
| `/big?n=1048576` | 200 | 1,048,576 | `9e5709631525fbf99965dda483e8005ac2457e817d9c8583d67f4e1e9846e958` |

The system curl lacked HTTP/3. An isolated [HTTP/3 build of curl](https://curl.se/docs/http3.html) 8.24.0 with OpenSSL 3.5.10, ngtcp2 1.22.1 and nghttp3 1.15.0 passed both repository scripts. The deep check covered a 256 KiB body digest, a 1 MiB body length, Retry and four responses on one connection. The scripts accept a disposable self-signed certificate. They check the transport and response, without verifying the serving identity.

A separate curl 8.24.0 build with GnuTLS 3.8.14 verified the pinned `localhost` certificate, HTTP/3 status and both body digests directly and through Retry. The GnuTLS builds of curl 8.23.0 and 8.24.0 returned curl error 27 with the scripts' `--write-out` option. The independent check read the HTTP headers and body from files instead. The cause of the reporting failure remains unconfirmed.

The current [loopback response test](../../tools/armor_http3_responses.py)
reads the new fixture's public certificate directly from the parent pipe,
requires certificate and hostname verification and checks HTTP/3 status
lines and exact response files. It uses `--fail-early` to stop at the
first transfer error and omits the reporting option. For
each run it requests `/`, 64 KiB, a missing path, 256 KiB and 1 MiB
in one curl invocation. That checks the responses without assuming
that curl reused a particular connection. Each of the three curl builds
above completed all five responses with and without Retry in both Debug
and ReleaseSafe, for **60 verified responses**.

The default system curl lacked HTTP/3 in the full project run. The two
focused listener tests passed separately with OpenSSL-backed curl in
each mode. The GnuTLS 3.8.14 build of curl 8.24.0 passed the basic request
and failed the multiple-request invocation that used `--write-out` in both
modes. The response test leaves that failure open.

```sh
zig build quic-interop-server
python3 -B tools/armor_http3_responses.py \
  --server zig-out/bin/quic_interop_server --curl /path/to/http3/curl
PATH="/path/to/http3:$PATH" zig build test-mod '-Dtest-filter=interop: curl --http3'
```

The Python driver passes `--local-cert` to the
[fixture](../../tools/quic_interop_server.zig). This restricts binding
to loopback and appends a `CERT=` line to the port announcement. A
regular invocation keeps the old output format.

To repeat the original checks, build `zig build quic-interop-server` and run `zig-out/bin/quic_interop_server` on a private test host. Read its ephemeral `PORT`. Pin the disposable fixture certificate for that process and use `https://localhost:PORT` as the origin. Fetch each path above with the example client, then pass `/`, `/big?n=65536`, `/nonexistent` and `/big?n=131072` together to exercise concurrent requests. Expect three 200 responses and one 404. Restart the fixture with `--retry`, repin its new certificate and repeat. Use only the body bytes for hashing. Keep the last newline in the deterministic body.

### Local peer suite

The [peer runner](../../tools/armor_peer_suite.py) checks thirteen fixed scenarios in order and records whether its source and executable inputs changed. Run from a Git checkout on Linux with `/dev/full` available. The local run used Zig 0.17.0, OpenSSL 3.5.9 and 4.1.1 and HTTP/3 curl 8.24.0 linked to OpenSSL 3.5.10. The signed CT over DoT check uses Python linked to OpenSSL 3.5.9. Supply the tools explicitly. The runner does not download dependencies.

```sh
zig build install
python3 -B tools/test_armor_peer_suite.py -v
python3 -B tools/armor_peer_suite.py \
  --armor "$PWD/zig-out/bin/armor" --zig "$(command -v zig)" \
  --openssl /path/to/openssl-3.5 --openssl4 /path/to/openssl-4.1.1 \
  --curl /path/to/http3-curl > .zig-cache/armor-peer-results.json
```

| Checks | Evidence required |
| --- | --- |
| TLS peers and tickets | Armor as both TLS client and server, full and resumed HTTP with a real ticket, and the eight-connection in-memory rotation test |
| ECH over DoT | Six required result lines cover IRC, authenticated retry, changed destination, HTTPS, the paired lifetime test and refusals. A missing, extra or reordered result fails the row. |
| ECH with two groups | Separate X25519MLKEM768 and SecP256r1MLKEM768 runs with direct and retried handshakes, key overlap, withdrawal and authenticated replacement |
| QUIC | Two native tests cover four exchanges, one with a preset and one with a custom issuer list for each chain. OpenSSL and curl then connect over loopback with and without Retry and a controlled datagram loss. |
| Certificate compression | 36 ML-DSA sessions, 12 Ed25519 sessions, one disabled-compression fallback and eight [path selections](#which-certificates-the-client-verified) across two trust bundle orders. Five trust or identity checks must fail. |
| [CT v2](#ct-v2-timestamp-verification) | Eleven direct client cases with OpenSSL 3.5 and eleven HTTP adapter cases with OpenSSL 4. Each row requires five successes and six precise refusals. |
| [Signed CT lists](#signed-ct-log-updates) | OpenSSL 4 signatures, 27 offline decisions and nine HTTPS handshakes after rotation, with three accepted and six refused. |
| Signed lists with ECH over DoT | The [combined driver](../../tools/armor_ech_dot_ct_interop.py) requires both logs on the retried connection. It checks that bad policy stops before discovery and compares a delayed handshake against a control with sufficient time left. |

Check the exit status and the JSON `status`. A complete success has thirteen passing scenario rows and a passing `inputs.stability` row. A failing scenario stops the sequence. Later scenarios are marked as unexecuted. The runner hashes tracked files under `src/`, the selected drivers and supplied executables. Its private copy and fixtures are temporary. It reports aggregate results without copying raw peer output, transcripts, file paths or credentials into the JSON. The binary hashes let a reader compare inputs across runs. They cannot establish how a prebuilt executable was produced.

With custom QUIC issuer lists, all 13 ReleaseSafe scenarios and the
input stability check passed using curl 8.24.0 with OpenSSL 3.5.10.
A separate comparison checked every reported result, all six executable
hashes and the combined digest of 1,353 source and driver files. All 19
runner tests passed. The native QUIC row requires both preset exchanges
and both custom exchanges, including the recovery and send budget checks.
The [other curl build](#independent-quic-peers-on-loopback) stopped at
the external QUIC row.

The earlier thirteen-scenario ReleaseSafe run passed every scenario and
the input stability check. The previous compression parser rejected the
additional path results. Its replacement checks all four summaries in
order, including the extra trust refusal. The new signed CT row requires
all eight summaries and the dated OpenSSL version. All 18 runner tests
passed. A separate comparison matched each expected result, all six
executable hashes and the combined digest of 1,353 source and driver
files. The [authority replacement](#replacing-a-ct-list-authority) and
[HTTP/3 response](#http3-transfer-progress) exercises run separately.

The twelve-scenario run included the [trusted-resolver exercise](#ech-discovery-over-a-trusted-resolver).
All twelve rows and input stability passed with the ReleaseSafe client.
An independent check reconstructed the declared results, the inventory of
1,352 files, its combined digest and the before and after SHA-256 digests
of all six executables. All 16 runner tests passed. The receipt identifies
inputs on this machine. It supplies no third-party build attestation.

The previous eleven-scenario run and input stability passed with the signed-list driver. The receipt matched independent hashes of 1,345 tracked source and driver inputs and six executables. Both ECH rows included all 19 outcomes and the rotation counts. The signed-list row required nine decisions per authority plus acceptance of a replacement log and refusal of both a retired log and missing evidence. All 15 runner tests passed.

The earlier ten-scenario run passed every scenario and the input stability check. All 14 runner tests passed. An independent comparison with the receipt matched all six executables, all ten sets of results and the digest of 1,338 source and driver inputs. The runner now rejects a checkout missing the tracked source tree or the required CT and HTTP modules before starting a peer.

The original eight-scenario suite first stopped at native QUIC because its isolated copy was missing a Python import. The [runner tests](../../tools/test_armor_peer_suite.py) also caught a mismatch with the dated OpenSSL version line. Three corrected runs started from the beginning and passed all eight scenarios plus the input checks. The corrected anonymous-host fixture was part of the source inventory for the last run. A separate check matched all six executable hashes and the combined digest of the 1,327 source and driver inputs against the final receipt. Both ECH groups recorded all 19 expected outcomes. All 11 runner tests in that revision also passed. The daemon, browser, ECH binding helper, ACME, additional peer implementations and full Zig suites have separate checks.

### Reproduction

Run these commands from the repository root with the pinned Zig compiler, OpenSSL 3.5, a Java 25 JDK, Python, Node and Chromium available. The [Go peer driver](../../tools/armor_go_pq_interop.py) needs Go 1.27 or later. The ECH and certificate compression checks used OpenSSL 4.1.1. These peer tools add no runtime dependency to Armor or the daemon.

```sh
zig build check install --summary all
zig build test-tls test-cli test-exploit --summary all
zig build test-tls test-cli test-exploit -Doptimize=safe --summary all
zig build test-mod -Dtest-filter=daemon.acme_runner -Dtest-filter=daemon.mail_sender \
  -Dtest-filter=daemon.http_fetch -Dtest-filter=daemon.outbound_tls_stats \
  -Dtest-filter=daemon.tls_clock -Dtest-filter=daemon.ocsp_staple \
  -Dtest-filter=verifyScts -Dtest-filter='ECH keys transactionally' \
  -Dtest-filter=proto.ech_config --summary all
python3 -B tools/armor_pq_interop.py zig-out/bin/armor --sizes
python3 -B tools/armor_go_pq_interop.py zig-out/bin/armor --go /path/to/go
python3 -B tools/armor_pq_compression_interop.py zig-out/bin/armor --openssl /path/to/openssl-4 --measure
python3 -B tools/armor_p256_hybrid_interop.py zig-out/bin/armor --mldsa-peer
(cd tools/fixtures/armor_mldsa_cv && sha256sum --check --strict SHA256SUMS)
zig test --dep onyx_server -Mroot=tools/armor_mldsa_cv.zig -Monyx_server=src/root.zig
zig test -OReleaseSafe --dep onyx_server -Mroot=tools/armor_mldsa_cv.zig -Monyx_server=src/root.zig
zig test -OReleaseSafe --dep onyx_server -Mroot=tools/armor_handshake_memory.zig -Monyx_server=src/root.zig
zig run -OReleaseSafe --dep onyx_server -Mroot=tools/armor_handshake_memory.zig -Monyx_server=src/root.zig
python3 -B tools/armor_handshake_memory_pq.py --openssl /path/to/openssl --optimize ReleaseSafe
python3 -B tools/armor_ech_interop.py zig-out/bin/armor --openssl /path/to/openssl-4
python3 -B tools/armor_ech_interop.py zig-out/bin/armor --openssl /path/to/openssl-4 \
  --group SecP256r1MLKEM768
python3 -B tools/armor_resume_interop.py
python3 -B tools/armor_resume_interop.py --samples 10 --warmups 2
python3 -B tools/armor_acme_interop.py zig-out/bin/onyx-server zig-out/bin/armor \
  --pebble /path/to/pebble --challtestsrv /path/to/pebble-challtestsrv
python3 -B tools/armor_flight_measure.py zig-out/bin/armor \
  --repeat 3 --warmup 1 --build-mode debug > .zig-cache/armor-flights.json
python3 -B tools/setup_tls_smoke.py --binary zig-out/bin/onyx-server
TMPDIR="$PWD/.zig-cache" ONYX_INTEROP_STRICT=1 bash tools/openssl_interop.sh zig-out/bin/onyx-server
python3 -B tools/browser_tls_smoke.py zig-out/bin/onyx-server
ONYX_SMOKE_HYBRID_ONLY=1 python3 -B tools/browser_tls_smoke.py zig-out/bin/onyx-server
bash tools/quic_interop.sh
bash tools/quic_interop_deep.sh
bash tools/quic_interop_browser.sh
ONYX_SMOKE_HYBRID_ONLY=1 bash tools/quic_interop_browser.sh
ONYX_SMOKE_HYBRID_ONLY=1 bash tools/quic_interop_irc_browser.sh
python3 -B tools/linux_helix_webtransport_smoke.py zig-out/bin/onyx-server --rotate-certificate
bash tools/bogo.sh
zig build test --summary all
zig build test -Doptimize=safe --summary all
```

Keep fixture credentials, ticket files, transcripts and browser network logs private and ephemeral. The flight JSON contains the manifest and binary hashes, environment, peer versions, sample counts and aggregate measurements. Confirm actual test counts and skip reasons. A harness can exit successfully after skipping a missing peer.
