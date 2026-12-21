# Cryptography and secure-channel architecture

*The cryptography implemented in the current Onyx Server source tree: primitives, TLS, the Mooring AKE, and the signed-object formats that protect mesh traffic.*

This document describes the cryptography that exists in the current Onyx Server
source tree. Every behavioral claim is cited to `src/`.

## Scope and stance

Onyx Server is a clean-room, pure-Zig IRC daemon built from first principles: the daemon,
substrate, and crypto/TLS library are all written from scratch in Zig, and
no prior daemon is derived from as source (see [the project overview](../../README.md)).
The pinned toolchain target is Zig 0.17.0 (`build.zig.zon`, `minimum_zig_version`).

The crypto and TLS paths covered here are Zig modules built from `std.crypto`
and local code. For example, X-Wing builds on `std.crypto.kem.ml_kem.MLKem768`
and `std.crypto.dh.X25519` (`src/crypto/xwing.zig`), TLS server AEADs come from `std.crypto`
(`src/crypto/tls_server.zig`), and MeshPass uses `std.crypto.sign.Ed25519`
(`src/proto/meshpass.zig`).

The deployed client TLS stance is implicit TLS, with no STARTTLS.
`main.zig` configures an implicit TLS port and states "No STARTTLS" explicitly
(`src/main.zig`). `server.Config` repeats the policy:
the TLS listener wraps ordinary IRC clients and is "no STARTTLS"
(`src/daemon/server.zig`). The preferred
listener path is TLS 1.3; when a TLS 1.2 config is present, `TlsConn.initDual`
routes non-1.3 ClientHello traffic into the hardened TLS 1.2 server
(`src/daemon/tls_conn.zig`). The TLS 1.3
server supports X25519, secp256r1, and X25519MLKEM768 key shares,
Ed25519/ECDSA-P256/RSA CertificateVerify keys, and
AES-128-GCM/AES-256-GCM/ChaCha20-Poly1305 suites
(`src/crypto/tls_server.zig`).
The TLS 1.2 fallback is intentionally fail-closed: TLS 1.2 only, null
compression, secp256r1 ECDHE, ECDSA-P256/RSA authentication, and AEAD suites
only; policy rejects RSA key exchange, CBC, RC4, export, NULL, TLS 1.0/1.1,
compression, and renegotiation (`src/crypto/tls12_server.zig`, `src/crypto/tls.zig`). The source above is the authority for what is
implemented.

## TLS client session information

[`Client.sessionInfo()`](../../src/crypto/tls_client.zig) returns a typed summary after the TLS 1.3 state machine reaches the connected state. It returns `null` before then or after a terminal read failure. The ALPN bytes borrow the client. Copy them before releasing it if the report needs to outlive the connection.

| Question | Read | Interpretation |
| --- | --- | --- |
| Which parameters did both sides agree on? | `version`, `cipher`, `group`, `alpn`, `hello_retry_request` | A retry reports the final choice. The group can be hybrid even with a classical signer. |
| What authenticated this handshake? | `proof_source`, `peer_signature` | The proof source is `x509`, `delegated_credential`, `raw_public_key` or `resumed_psk`. A resumed PSK has no fresh peer signature. |
| What did the certificate verifier check? | `certificate`, `certificate_compressed` | Certificate details require a fresh path and name check. The backend is `native` or `native_and_windows`. The count is the number presented on the wire. `ocsp_stapled` records a successful leaf staple check. Time checks depend on the caller's clock. |
| Which signatures validated the path? | `certificate.issuer_signature_ids[0..certificate.issuer_signature_count]` | Leaf first, excluding the anchor's own signature and unrelated certificates. Unknown TLS mappings appear as `null`. Directly trusting a leaf produces an empty list. |
| Which entries did the verifier use? | `certificate.path_entry_indices[0..certificate.issuer_signature_count]`, `certificate.trust_anchor_index` | The path indices and signature IDs correspond one to one. Peer entries use their original zero-based positions. The anchor index refers separately to `Options.trust_anchors`. |
| Which name did ECH authenticate? | `ech_accepted` | `null` means ECH was absent. On acceptance the inner name applies. Rejection yields no session summary. |
| Did a ticket or early data participate? | `resumed`, `early_data_accepted` | Resumption can negotiate a fresh group. An absent early-data offer produces `null`. A rejected offer produces `false`. |

The [path builder](../../src/crypto/x509_verify.zig) keeps the first peer
index for identical DER entries. It copies the indices for the accepted
path only after issuer policy passes. The configured trust anchor remains
a [separate input](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1.1)
even when the peer sends a copy. Direct leaf trust still reports which
anchor matched. Indices describe a single handshake and the exact inputs
to that verification. Reordering a bundle can change an index without
changing the trusted key.

The verified summary retains no certificate or OCSP buffers. The interactive display reads the first certificate flight for subject and issuer names. A later client certificate cannot replace that flight. [`s_client -json`](../reference/armor-cli.md#json-output) requires a fresh X.509 path and live proof and prints no relay data. It reports a bounded failure stage and class on stderr when it can.

### Negotiation and trust policy

`Options.groups` is the complete list of permitted TLS 1.3 exchanges. `initial_share_count` selects how many entries at the start of that list receive shares in the first ClientHello. A value of zero invites a retry. The default sends all shares. Set the list itself to `&tls.hybrid_only_groups` when classical exchange must be excluded.

The [TCP policy](../../src/crypto/tls.zig) separates `implemented_groups` from `default_groups`. The former includes the explicit `.secp256r1mlkem768` option. The latter retains X25519MLKEM768, X25519 and P-256. The existing `hybrid_only_groups` constant still contains only X25519MLKEM768. An application that wants to accept both hybrid groups must list both. The [CLI parser](../../src/cli/tls_transport.zig) recognizes the additional group independently from the [daemon parser](../../src/daemon/config_format.zig).

[RFC 10024 §4](https://www.rfc-editor.org/rfc/rfc10024.html#section-4) specifies distinct layouts. The client and server sizes below exclude the four-byte KeyShareEntry header.

| TCP group | Client share | Server share | Order in the 64-byte shared input |
| --- | ---: | ---: | --- |
| X25519MLKEM768 | 1,216 bytes | 1,120 bytes | ML-KEM-768 followed by X25519 |
| SecP256r1MLKEM768 | 1,249 bytes | 1,153 bytes | P-256 followed by ML-KEM-768 |

`cert_signature_schemes` advertises acceptable issuer signatures. Setting `enforce_cert_signature_schemes` also requires the native path builder to find an allowed nonempty path. It can continue to another trusted issuer when the first path fails policy. The [path result](../../src/crypto/x509_verify.zig) includes the leaf certificate's signature algorithm and parameters. The TLS proof uses the leaf public key separately. An issuer using RSA-PSS needs supported parameters and issuer key type. ECDSA needs a matching issuer curve and hash. ML-DSA identifiers require absent parameters.

For outbound HTTP, [request options](../../src/daemon/http_fetch/contracts.zig) expose `require_tls13`, `require_hybrid_kex`, `require_mldsa` and `require_mldsa_issuers`. Each is independent. Any of them or a required SCT policy, including [CT v2](#pinned-ct-v2-timestamps), excludes plaintext, skipped certificate verification and TLS 1.2 fallback. Address pinning preserves the original reference name. These are caller options, independent of the inbound listener settings.

Live [HTTP](../../src/daemon/http_fetch/tls_exchange.zig), [ACME](../../src/daemon/acme_runner.zig) and [SMTP](../../src/daemon/mail_sender/core.zig) clients require a positive Unix time for peer verification. The ACME client also checks the clock before minting a temporary TLS-ALPN-01 certificate. A successful clock read alone cannot establish that the host is synchronized. [Outbound counters](../../src/daemon/outbound_tls_stats.zig) record the service and proof source after a verified TLS 1.3 handshake. See [TLS metrics](../reference/config.md#tls-metrics) for the labels and their scope.

When the service name must stay private, set `Options.require_ech` and provide an authenticated, usable ECHConfigList. The CLI does this for `-ech` and for the selected configuration in `-ech-dot` mode. A missing or unusable list fails before the driver sends a ClientHello. The default library option permits a normal hello if it cannot construct an ECH offer.

An ECH-aware driver must write every `bytes_to_send` flight returned by `feed`, including the final client Finished. Use `transportHandshakeDone()` to end that loop. If `echRejectionReady()` is true, send the one-shot batch from `takeAlert(error.EchRejected)`, release its storage and close the transport. A caller that needs an authenticated replacement list can copy `echRetryConfigs()` before destroying the client. Never use a cover handshake to send the private request. Only `handshakeDone()` permits application traffic.

### Required ECH with an authenticated service binding

The [ECH provisioner](../../src/crypto/tls_ech_provision.zig) manages one connection attempt and at most one replacement connection. The caller authenticates the binding, selects the service and resolves its destination before constructing `AuthenticatedServiceBinding`. Its type conveys that contract. For an authenticated RRset, the [SVCB selector](#selecting-a-destination-from-dns-service-bindings) handles selection. Neither entry point authenticates DNS, validates the configuration source or opens sockets. Do not populate it from an unauthenticated DNS response.

1. Set the original hostname and service port, the selected IP address and destination port, the binary ECHConfigList and its absolute expiry. Pass the original service port again and the original name in `tls_client.Options`. Use one exact spelling. Supply X.509 trust anchors and leave `Options.ech_config_list` unset. Keep all borrowed storage unchanged until `deinit()`.
2. Connect to `destination()`. Call `start(now)` with trustworthy Unix seconds. Write every byte of each returned output and free its buffer with the same allocator. Call `flushed(now)` only after completing the write. A `.send` result requires another write. For `.no_output`, read the peer's records and call `receive` until the next output is ready.
3. A rejected offer requires the client Finished and then the `ech_required` alert. On `.reconnect_needed`, close that transport and open a fresh one to the same IP address and port. Call `startRetry(now)` with a fresh clock reading. The replacement comes from this connection's authenticated cover handshake. Never move it to a newly resolved endpoint or an unrelated request. See [RFC 9849 §6.1.6](https://www.rfc-editor.org/rfc/rfc9849.html#section-6.1.6).
4. Use `establishedClient()` only after `.connected`. Any failed write, authentication failure, missing replacement, expiry or second rejection ends the operation. Close the transport and release the provisioner. This profile has no cleartext-name fallback or persistent retry cache.

These restrictions reflect the application's privacy requirement. [RFC 9849 §6.1.6](https://www.rfc-editor.org/rfc/rfc9849.html#section-6.1.6) allows a replacement connection to use another address from the original service binding and normally recommends reconnecting without ECH when the authenticated server signals that ECH is disabled. This helper pins one address and stops in the disabled case because disclosing the original name would violate the caller's policy.

See [the account of sending keys and record limits](../audit/armor-roadmap-validation.md#sender-record-accounting) for the application batch, control and Linux kernel rules. QUIC applies its own packet protection policy.

#### Selecting a destination from DNS service bindings

The [SVCB selector](../../src/crypto/tls_ech_svcb.zig) builds the same provisioner from authenticated input. Call `init` with a single ServiceMode RRset or `initChain` with the RRsets for the original owner, up to seven successive aliases and a final service selection. The limit is eight RRsets including the original and final owners. Each entry contains the profile, owner, complete list of uncompressed RDATA values and an absolute expiry. Supply authenticated address records separately. An address hint in an RR cannot supply this evidence.

When using the selector directly, the caller is responsible for obtaining and authenticating the records, following CNAMEs, calculating remaining lifetimes and refreshing expired data. A caller-supplied alias path must link each owner to an actual AliasMode target from the preceding RRset. An AliasMode record takes precedence over ServiceMode records in the same set. A missing link, loop, profile change or expired hop stops selection. A ServiceMode target of `.` refers to the final owner. The original service name remains the reference identity for TLS. See [RFC 9460 §§2–3](https://www.rfc-editor.org/rfc/rfc9460.html#section-2.4).

| Application profile | Original owner | Required protocol overlap |
| --- | --- | --- |
| HTTPS over TCP | Original hostname at port 443, otherwise `_<port>._https.<hostname>` | Explicitly offer `http/1.1` or `h2`. The record includes HTTP/1.1 by default unless it specifies `no-default-alpn`. HTTP/2 needs an explicit advertisement. |
| Local IRC mapping | `_<port>._irc.<hostname>` | Explicit `irc` in the record and the client's offer. This mapping is specific to the application. |

Supply the complete TLS-over-TCP protocol list in `Options.alpn_protocols`. Omit QUIC-only protocols. The selector checks for overlap and preserves the full offer for negotiation, as described in [RFC 9460 §7.1.2](https://www.rfc-editor.org/rfc/rfc9460.html#section-7.1.2) and [RFC 9848 §5.2](https://www.rfc-editor.org/rfc/rfc9848.html#section-5.2). The current client exposes the same ALPN list in both ClientHellos.

The [decoder](../../src/proto/svcb_rdata.zig) checks all records before selection. Limits are 32 records and 65,535 RDATA bytes per RRset, 262,140 bytes per path, 64 parameters per record and 32 address records. The lowest usable priority wins. The supplied random source breaks ties and selects a matching live address. A record needs supported mandatory parameters, a usable ECHConfigList and a nonzero effective port. The binding ends at the earliest expiry among all RRsets and the chosen address. The selection clock also sets the lower bound for starting the handshake. Keep options and selected RDATA immutable and alive until teardown.

#### Acquiring ECH settings over DNS over TLS

The [resolver](../../src/crypto/tls_ech_resolver.zig) feeds the selector directly.
Call `resolve` with the original service, TLS options, a random source and a
`Channel` that already authenticates a validating DNS resolver. The
[CLI implementation](../../src/cli/ech_dot.zig) uses a numeric resolver
endpoint, a distinct name for SNI and certificate verification, and a
dedicated trust bundle. It requires a fresh TLS 1.3 handshake with
X25519MLKEM768 and ALPN `dot`. Requiring that group and ALPN is local policy.
The channel carries serialized queries in [RFC 7858 §3.3](https://www.rfc-editor.org/rfc/rfc7858.html#section-3.3)
frames. A single ten-second deadline covers the connection and all queries.

The resolver operator can see the requested names and controls the DNSSEC
verdict. Only configure a resolver trusted for both roles.
[Section 5.7 of RFC 6840](https://www.rfc-editor.org/rfc/rfc6840.html#section-5.7)
describes requesting the authenticated data bit. [RFC 4035 §4.9.3](https://www.rfc-editor.org/rfc/rfc4035.html#section-4.9.3)
describes when a stub can trust that bit. The
[wire decoder](../../src/proto/dns/ech_answer.zig) requires AD on every reply,
including a successful response with no records for an address family.
Armor does no local DNSSEC signature or denial proof validation.

* Match the transaction ID, question, owner, type and Internet class.
  Reject truncation, checking disabled, errors, unsolicited OPT records
  and trailing data. The channel does not request EDNS. It uses only the
  answer section for selection. A separate A and AAAA lookup supplies
  addresses, even when a service record contains hints.
* Follow up to eight service RRsets and four distinct usable targets.
  The transaction stops at 16 questions, 32 answers per question, 256 total
  resource records per message and 32 candidate addresses. The profile
  rejects CNAME chains and multiple distinct AliasMode targets.
* Start each lifetime before its query and cap it at 24 hours. A failed
  refresh returns no selection. Callers can obtain a new selection by
  starting again at the original service. The returned `Resolution` owns
  the selected ECH bytes and provisioner. Keep the TLS options and trust
  inputs alive until `Resolution.deinit()`.

The [connection driver](../../src/cli/ech_connect.zig) connects only to the
selected numeric destination. Each handshake gets a separate ten-second
deadline. Ordinary flights and session publication require a live binding
and current CT policy. A verified rejection can authorize one new socket
at that same destination after the client writes Finished and the
`ech_required` alert. The driver has no fallback to cleartext DNS, a different
resolver or a ClientHello with the private name in the clear. The CLI
[usage guide](../reference/armor-cli.md#discover-ech-through-a-trusted-resolver)
lists the two service profiles.

### Verified QUIC connections

A QUIC client can set independent requirements for key exchange, handshake proof and certificate signatures. The following [connection configuration](../../src/proto/quic_conn.zig) selects hybrid exchange, a fresh ML-DSA-65 server proof and an ML-DSA certification path. The application supplies the client connection IDs, transport parameters, reference name, trust anchors and current Unix time.

```zig
const config: quic_conn.ClientConfig = .{
    .local_cid = client_id,
    .initial_dcid = initial_destination_id,
    .transport_params = params,
    .alpn_protocols = &.{"h3"},
    .require_hybrid_kex = true,
    .server_trust = .{
        .server_name = dns_name,
        .trust_anchors = roots,
        .now_unix_seconds = now,
        .issuer_policy = .mldsa_only,
        .proof_schemes = &.{.mldsa65},
    },
};
```

Keep the name, anchors, proof list and any custom issuer list alive and unchanged through the handshake. The [trust policy](../../src/proto/quic_server_trust.zig) accepts an ordered list of one to six distinct proof schemes. It defaults to Ed25519 and also supports ECDSA with P-256 and SHA-256, RSA-PSS-RSAE with SHA-256, and ML-DSA-44, -65 and -87. For certificate signatures, choose `.ed25519_only`, `.mldsa_only` or an explicit list. Both ClientHello messages in a handshake with a TLS retry advertise the proof list in extension 13 and the issuer policy in extension 50. See [RFC 9846 §4.3.3](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.3).

For a transition from an ECDSA P-256 root to an ML-DSA-65 intermediate,
replace just the `issuer_policy` field in the example above.

```zig
.issuer_policy = .{ .custom = &.{ .ecdsa_secp256r1_sha256, .mldsa65 } },
```

The list permits each named scheme on **any** verified link below a
configured root. It does not require both algorithms or constrain them
to particular positions. In the [mixed-chain test](../audit/armor-roadmap-validation.md#quic-endpoint-proof-interoperability)
the leaf carries an ML-DSA-65 signature and the intermediate carries an
ECDSA signature. The client advertises `0x0403, 0x0905` and reports
`0x0905, 0x0403` after verification. Use `.mldsa_only` when every
non-anchor link must have an ML-DSA signature. Choose the required
handshake proof independently.

A custom list takes one to twelve distinct `SignatureScheme` values.
Supported certificate signatures include Ed25519, ML-DSA-44, -65 and -87,
ECDSA P-256/SHA-256 and P-384/SHA-384, and RSA PKCS#1 v1.5 or RSA-PSS
with an RSA encryption key and SHA-256, SHA-384 or SHA-512. The verifier
checks the issuing key and signature parameters when building the path.
Empty, duplicate, unsupported and oversized lists fail before the offer.
For callers that switch on `quic_handshake.IssuerPolicy`, the type is
now a tagged union. Handle its `.custom` payload as a borrowed slice.
Existing preset initializers are unchanged.

The trusted profile requires a fresh certificate. It rejects configured resumption and early data, a certificate requiring an unavailable OCSP staple, and a path without a verified non-anchor signature. Omitting `server_trust` preserves the loopback client's Ed25519 signature check without service-name or CA verification. `offer_hybrid` adds a key share. `require_hybrid_kex` restricts the client's offer to X25519MLKEM768 and rules out early data.

Select `server_trust.ocsp_policy` for the leaf certificate. A verified staple must identify the leaf by serial number and both issuer hashes, carry a valid signature, report good status and have a current validity window with an explicit `nextUpdate`. The [status verifier](../../src/crypto/ocsp.zig) allows 60 seconds of clock skew for this profile. Supply the current time for every connection. The client does no network lookups for status.

| Mode | ClientHello | Missing staple | Present staple |
| --- | --- | --- | --- |
| `.disabled` (default) | Omit the status request | Reject a Must-Staple leaf | Reject the unsolicited extension |
| `.request` | Request OCSP | Reject a Must-Staple leaf | Verify the response |
| `.require` | Request OCSP | Reject every leaf without a staple | Verify the response |

The client accepts a single status response on the leaf. It rejects duplicate, malformed and non-leaf status extensions. See [TLS 1.3 certificate status](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.4.2.1), [Must-Staple](https://www.rfc-editor.org/rfc/rfc7633.html) and [OCSP response validation](https://www.rfc-editor.org/rfc/rfc6960.html#section-3.2).

After `isEstablished()`, check the selected ALPN and use `verifiedProofId()` for the peer's actual CertificateVerify signature and `verifiedIssuerIds()` for the chosen path in leaf-first order. Both return `null` without a completed, trusted, full client handshake. The issuer IDs borrow the connection. Under the same completion rules, `verifiedOcspStaple()` returns `true` for a verified staple and `false` for a permitted absence. It returns `null` when there is no trusted handshake result. The [real peer checks](../audit/armor-roadmap-validation.md#quic-endpoint-proof-interoperability) cover independent proof and issuer choices.

Transport Retry and TLS HelloRetryRequest are independent. A QUIC v1 client accepts one valid Retry before it processes a server Initial. It checks the original destination ID in the [Retry integrity calculation](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.8), copies the opaque token, changes the destination ID and Initial keys, and sends the original ClientHello bytes again. The client preserves its own connection ID and packet number sequence. The peer must later authenticate the connection IDs in its TLS transport parameters under [RFC 9000 §7.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-7.3).

The client accepts a token of 1 through 1,024 bytes. This local limit bounds both retained data and the space needed to send a padded Initial. A server requiring a larger token cannot complete that exchange. The separate [Onyx Retry token format](../../src/proto/quic_retry.zig) still issues at most 74 bytes. The server's existing address-validation policy and Helix snapshot format are unchanged.

## Primitive inventory

| Surface | Implemented primitive / format | Source evidence |
| --- | --- | --- |
| X-Wing KEM | ML-KEM-768 + X25519 hybrid KEM; public key is ML-KEM-768 public key plus X25519 public key; ciphertext is ML-KEM-768 ciphertext plus X25519 ephemeral public key; shared secret is SHA3-256 over `ss_M || ss_X || ct_X || pk_X || XWingLabel`. | `src/crypto/xwing.zig` |
| Ed25519 identity and signatures | Mooring node identity and signed prekeys use the local Ed25519 signing key; `SignedPrekey` embeds the node key and Ed25519 signature. | `src/crypto/mooring_handshake.zig` |
| Mooring handshake payload AEAD | Handshake payloads are sealed/opened with ChaCha20-Poly1305. Keys are derived with HKDF-SHA256 over the X-Wing secret and a BLAKE3 salt over label/AAD. | `src/crypto/mooring_handshake.zig` |
| TLS listener AEADs | TLS 1.3 server supports `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, and `TLS_CHACHA20_POLY1305_SHA256`; TLS 1.2 policy allows only ECDHE AEAD suites. | `src/crypto/tls_server.zig`, `src/crypto/tls.zig` |
| Secret(T) | Fixed-size and runtime-length byte-secret wrappers require explicit `expose`/`declassify`, compare without data-dependent early exit, format as redacted, and wipe wrapped bytes. Compile-time checks reject non-byte wrappers or non-mutable storage for wipe. | `src/crypto/secret.zig` |
| HPKE | Base mode DHKEM(X25519, HKDF-SHA256), ML-KEM-768 (`0x0041`), and X-Wing (`0x647a`) with HKDF-SHA256 (`0x0001`) or one-stage SHAKE256 (`0x0011`). ECH supports ChaCha20-Poly1305 and AES-128-GCM across all 12 KEM × KDF × AEAD combinations. | `src/crypto/hpke.zig`, `src/crypto/ech_seal.zig` |
| Constant-time P-384 ECDH | Constant-time P-384 scalar multiplication and ECDH feeding `SecP384r1MLKEM1024` (`0x11ed`); verified by `zig build ct-check` in both `ReleaseFast` and `ReleaseSafe`. | `src/crypto/p384_ct.zig`, `src/crypto/ecdh_p384.zig` |
| ML-DSA TLS server signing | RFC 9881 §6 54-byte seed-only PKCS#8 parser, SPKI binding, pure empty-context hedged signing with OS entropy and self-verification; `src/crypto/ml_dsa.zig` remains verification-only. | `src/crypto/tls_mldsa_sign.zig` |
| Composite ML-DSA (RFC 10073) | All 6 profiles (`0x090a..0x090f`, OIDs `1.3.6.1.5.5.7.6.{39,40,45,46,48,49}`), absent AlgorithmIdentifier params enforced, `CompositeAlgorithmSignatures2025` framing, strict AND-verification, hedged live signing, and SPKI binding (opt-in). | `src/crypto/composite_mldsa.zig` |
| TreeKEM-style group root | MLS-like left-balanced tree; leaves are X25519 member keys and parent/path secrets use HKDF-SHA256. | `src/crypto/treekem.zig` |
| Session reclaim | Canonical length-prefixed fields with trailing HMAC-SHA256 tag. | `src/proto/session_reclaim_mesh.zig` |
| CoilPack | Canonical self-describing binary atoms and a canonical value layer for stable signing. | `src/proto/coilpack.zig`, `src/proto/coilpack_value.zig` |

## Account key transparency

`src/daemon/key_transparency.zig` is the server-side substrate for verifiable
account identity. It defines credential events for CERTFP and WebAuthn/passkey
bind/delete mutations, hashes each event with BLAKE3 under the
`ONYX-KT-EVENT-v1` domain, length-frames account and key identifiers, and
appends the resulting leaf to the existing Merkle Mountain Range substrate
(`src/daemon/key_transparency.zig`).

The daemon's live account-services path attaches a `KeyTransparencyLog`; CERTFP
bind/delete and WebAuthn bind/delete append canonical events under the services
mutation lock (`src/main.zig`, `src/daemon/services.zig`). WebAuthn events hash
the raw COSE public key material, while CERTFP events hash the fingerprint
string. The public `status.json` feed exposes whether key transparency is live,
the current append count, and the current MMR root. Clients and operators can
also query the same log through the `KEYTRANS` server command: `STATUS`/`ROOT`
returns the current root and size, while `PROOF <position>` streams the copied
path and peak hashes needed to verify one inclusion proof
(`src/daemon/server.zig`, `src/daemon/services.zig`,
`src/daemon/key_transparency.zig`).

## E2EE control plane

Onyx Server's daemon does not decrypt client E2EE payloads. The implemented server
surface is a control plane: the `onyx/e2ee` capability allows the client-only
`+onyx/e2ee` message tag, and the channel PROP `encryption-policy` accepts
`off`, `optional`, or `required`. Required rooms reject plaintext `PRIVMSG`
delivery with `FAIL PRIVMSG E2EE_REQUIRED`; `NOTICE` is silently dropped per IRC
NOTICE error rules. The policy value is an ordinary signed channel PROP, so it
persists and converges through the existing channel PROP CRDT.

Public account device keys are advertised with `E2EEKEY`, which stores bounded
`e2ee.device.<device-id>` user PROP records as `<algorithm>:<public-key>` and
fans changes through signed `ENTITY_PROP` replication. This gives clients a
mesh-visible device-key directory without introducing a second key store or a
server-side plaintext path.

### 1.x threat boundary

A retained `ONYXROOM1` envelope from an old epoch stays readable by whoever
held that epoch's key. The daemon does not hold the key. `E2EE.COMMIT`,
`E2EE.WELCOME`, and `E2EE.KEYPACKAGE` payloads stay opaque base64url, and a
required room stores the envelope rather than plaintext. Re-encrypting history
on the server would require the daemon to see the epoch key or the plaintext.
Erasing a former member's copy of an old epoch key is a client choice. 1.x
does not add a server history-rekey mode.

Metadata-min mode, which would hide nicks, sizes, and timing from the server,
is not a daemon mode. `NAMES` still lists members. Authorized search still
returns plaintext the caller can see, and it still drops ciphertext bodies.
Abuse handling still sees the connection. A sealed room is a separate opt-in
that refuses only that room's clear roster. Neither history rekey nor
metadata-min follows from this boundary.

### Sealed room prototype

The server still sees three things for a sealed room. Routing uses the channel
name, and the world membership that delivers a message stays in place. Abuse
handling still names the one nick an operator supplies to `KICK`. Helix keeps
that delivery membership and does not publish it as a clear roster. No new
capsule kind is added.

The server does not emit the member list in the clear. `NAMES`, `WHO`, and
`WHOX` on `membership-visibility=sealed` fail with `MEMBERSHIP_SEALED` and do
not send a roster or an empty end-of-list. Absent and `ordinary` keep today's
lists, so an ordinary channel is unchanged. A value other than those two is
rejected, and a stored value the server does not understand refuses the roster.

## Portable account identity

Ryujin portable identity starts as account-owned Ed25519 assertions. `IDENTITY`
does not generate keys; it verifies that a supplied public key signed Onyx Server's
domain-separated account-binding transcript for `{account, label, public_key}`.
Verified records are stored as account user PROP facts under
`identity.key.<label>` with value `<pubkey-hex>:<signature-hex>`, then announced
through the existing signed `ENTITY_PROP` replication path. The result is a
mesh-visible public identity-key directory for clients and future cross-mesh
admission flows without making server-local account rows the only source of
identity truth.

## ProofMark moderation proofs

`src/daemon/proofmark.zig` defines signed moderation proofs for privileged policy
decisions. The signed transcript is fixed-order and length-prefixed, committing
to actor, target, action code, SHA-256 reason hash, policy version, issue time,
and expiry. The module now also derives a public proof id from the canonical
proof body plus detached Ed25519 signature, so audit output can cite a stable
identifier without exposing the full reason text beyond its hash.

The live oper audit ring stores the proof id plus detached signature, public key,
reason hash, policy version, issue time, and expiry for signed privileged
actions. `LinuxServer.recordOperAudit` mints that evidence when the node has a
mesh signing key, `AUDIT` renders Event Spine `EVENT <oper> AUDIT ...` lines with
`proof=<id>` on signed records, and `AUDIT PROOF <id>` lets an operator inspect
the stored proof material after the server re-verifies the signature and proof
id. `AUDIT JSON` and `AUDIT PROOF JSON <id>` use the same Event Spine line shape
with stable JSON payloads for operator UIs. Moderation Event Spine notices for
signed actions also carry the same `proof=<id>` token, so an operator watching
`EVENT` can jump directly to `AUDIT PROOF`. Current signed daemon actions include
KILL, JUPE, native WARD ADD/DEL, SHUN, UNSHUN, CONNECT, SQUIT, REDACT, IRCX
ACCESS add/delete/clear mutations, and FORCE* channel actions. Nodes without a
mesh key keep unsigned audit and event lines.

## Node identity

`src/daemon/node_identity.zig` derives all live Mooring identity material from
the configured `node.secret_key` and `mesh.realm`. The sovereign seed is a
32-byte Ed25519 seed supplied as 64 hex chars; `fromConfig` rejects other sizes
or invalid hex (`src/daemon/node_identity.zig`). From that seed:

| Derived value | Derivation | Source evidence |
| --- | --- | --- |
| Ed25519 static keypair | `sign.KeyPair.fromSeed(seed)` | `src/daemon/node_identity.zig` |
| X-Wing KEM keypair | KEM seed is BLAKE3 over `"MZ-KEM"` and the Ed25519 seed; X-Wing keypair is deterministic from that seed. | `src/daemon/node_identity.zig` |
| Canonical node id | first 20 bytes of BLAKE3(Ed25519 public key). | `src/daemon/node_identity.zig` |
| Realm id | BLAKE3(realm string), 32 bytes. | `src/daemon/node_identity.zig` |
| Hybrid PQ root digest | `BLAKE3("onyx-mooring-hybrid-root-v1\0" \|\| ed25519_pk \|\| mldsa65_pk)`, 32 bytes (`hybridRootDigest` / `decodeHybridRootDigest`). | `src/daemon/node_identity.zig`, `src/crypto/mooring_handshake.zig` |
| Signed prekey | `SignedPrekey.create` over local signing key, KEM keypair, realm, prekey id, time window, usage, bands, and features. | `src/daemon/node_identity.zig` |

The 20-byte node id is canonical identity. `node_short_id.shortId` derives a
u64 routing handle from it using BLAKE3 with domain label
`MZ-S2S-SHORTID-v1`, reads the first 8 bytes big-endian, and maps a derived zero
to one because zero is an unknown-peer sentinel (`src/crypto/node_short_id.zig`).
`mooring_session.Session` captures both identities on establishment:
`peerNodeId()` returns the authenticated 20-byte id, `peerNodeKey()` returns the
authenticated Ed25519 public key, and `peerShortId()` returns the u64 routing
handle (`src/crypto/mooring_session.zig`).

At boot, a configured `node.secret_key` enables PQ-secured S2S by deriving this
identity; without it, S2S stays plaintext for compatibility
(`src/main.zig`). When a node identity is active at boot, `src/main.zig` logs
`hybrid_pq_root=hybrid:<64-hex>` so operators can copy the exact pin string for
`[mesh].pq_trust_roots`.

## Mooring PQ-hybrid S2S handshake

The Mooring handshake is implemented in `src/crypto/mooring_handshake.zig` and
wrapped by `src/crypto/mooring_session.zig`. The module comment describes it as
a compact Noise-IK-shaped AKE: Ed25519 is the static node identity, X-Wing
transport prekeys provide hybrid KEM entropy, and the initiator node id plus
MeshPass bytes appear only inside encrypted M1
(`src/crypto/mooring_handshake.zig`).

### Wire constants and limits

| Item | Value / behavior | Source |
| --- | --- | --- |
| Magic | `MZTH` | `src/crypto/mooring_handshake.zig` |
| Message types | M1 = 1, M2 = 2 | `src/crypto/mooring_handshake.zig` |
| Protocol version | 1 | `src/crypto/mooring_handshake.zig` |
| M1/M2 payload schemas | `0x3002`, `0x3003` | `src/crypto/mooring_handshake.zig` |
| Signature domains | `tsumugi-prekey-v1`, `tsumugi-m1-v1`, `tsumugi-m2-v1` | `src/crypto/mooring_handshake.zig` |
| MeshPass byte cap | default 4096. `mooring_handshake.applyToml` reads `[tls].mooring_max_meshpass_len` (zero/absent leaves the cap unchanged), but only tests call it; the daemon never applies the key, so it has no effect on a running node. | `src/crypto/mooring_handshake.zig` |

### SignedPrekey

`SignedPrekey` contains the realm, Ed25519 node key, 20-byte node id, prekey id,
X-Wing public key, validity window, usage bits, supported bands/features, and
signature (`src/crypto/mooring_handshake.zig`). Creation computes the node id from the
Ed25519 public key, hashes all prekey fields with BLAKE3 domain
`MZ-TSUMUGI-PREKEY-v1`, and signs that digest in the prekey domain
(`src/crypto/mooring_handshake.zig`).
Verification checks node-id consistency, the validity window, and the Ed25519
signature (`src/crypto/mooring_handshake.zig`).

`secured_s2s_link` adds a TOFU preamble around the AKE: the responder announces
its signed prekey, the initiator verifies signature and validity, optionally
pins the expected remote node id and `[mesh].pq_trust_roots`, and then starts IK
(`src/daemon/secured_s2s_link.zig`). Live prekeys are freshly built with a
24-hour TTL and a five-minute backdate for clock skew
(`src/daemon/server.zig`).

`[mesh].pq_trust_roots` (array of strings, default `[]`) pins 32-byte hybrid root
digests `BLAKE3("onyx-mooring-hybrid-root-v1\0" || ed25519_pk || mldsa65_pk)`,
accepted as 64-character hex, standard base64, or with an optional `"hybrid:"`
prefix (`node_identity.decodeHybridRootDigest`). Configured roots are validated
non-duplicate and fail-closed at parse/server startup and during peer handshake
(`mooring_handshake` / `SecuredLink`). When `[mesh].require_pq_auth` is `true`
and classical identity pins (`[mesh].trust_roots` or `[mesh].admission_roots`)
are configured, `[mesh].pq_trust_roots` is required non-empty
(`error.MissingMeshPqTrustRoots` / `error.PqTrustRootsRequired`), preventing
classical-Ed25519-only trust roots from allowing an attacker to substitute a
rogue ML-DSA-65 key inside `SignedPrekey`.

### M1

The initiator verifies both local and responder prekeys, checks realm, enforces
the MeshPass length cap, then X-Wing encapsulates to the responder's signed
prekey public key (`src/crypto/mooring_handshake.zig`). M1 prefix is header + responder
prekey id + X-Wing ciphertext + nonce; the sealed body length and
ChaCha20-Poly1305 ciphertext/tag follow (`src/crypto/mooring_handshake.zig`).

The encrypted M1 payload contains the initiator node id, initiator Ed25519
public key, initiator signed prekey, requested bands/features, local time,
MeshPass bytes, and an Ed25519 signature over the M1 transcript digest
(`src/crypto/mooring_handshake.zig`). The responder decapsulates, opens M1,
verifies the initiator prekey, realm, node id/key consistency, anti-downgrade
bands/features, and M1 signature (`src/crypto/mooring_handshake.zig`).

Current-state note: `cfg.mesh_pass` is included in encrypted M1. When the
responder has configured MeshPass signer roots, those bytes must decode to a
signed MeshPass token whose signed node public key matches the authenticated M1
node key and whose capabilities include relay role plus the control/sync/irc_app
/mooring frame families. Without signer roots, the responder uses the same
encrypted bytes as the shared-secret fallback gate and returns
`MeshPassMismatch` on mismatch.

### M2

After validating M1, the responder encapsulates to the initiator's signed
prekey, computes an M2 secret from the first shared secret, the second shared
secret, M1, and the M2 prefix, and seals the M2 payload
(`src/crypto/mooring_handshake.zig`). M2 payload contains responder node id,
responder Ed25519 key, accepted bands/features, time, two reserved zero u32
fields, and an Ed25519 signature over M1 + M2 prefix + payload
(`src/crypto/mooring_handshake.zig`).

The initiator decapsulates M2 using its local prekey secret, opens M2, verifies
the responder node id/key, anti-downgrade bands/features, and M2 signature, then
derives `Established` (`src/crypto/mooring_handshake.zig`).

### Established keys

`Established` contains a root key, directional send/receive keys and nonces,
authenticated peer node id, authenticated peer Ed25519 public key, and accepted
bands/features (`src/crypto/mooring_handshake.zig`).
The final handshake secret is BLAKE3 over domain `MZ-TSUMUGI-XWING-IK-v1`,
both X-Wing shared secrets, and the full M1/M2 wires, then HKDF-SHA256 derives:

| Derived field | HKDF label | Role mapping |
| --- | --- | --- |
| root | HKDF extract salt `"MZ root"` over the BLAKE3 handshake secret | same on both peers |
| c2s key | `"c2s aead key gen0"` | initiator send / responder recv |
| s2c key | `"s2c aead key gen0"` | responder send / initiator recv |
| c2s nonce | `"c2s nonce gen0"` | initiator send / responder recv |
| s2c nonce | `"s2c nonce gen0"` | responder send / initiator recv |

Evidence: `src/crypto/mooring_handshake.zig`.

Mooring's established key hygiene is source-backed: `Established.deinit` wipes
the root, send, and receive keys; `deriveEstablished` copies the derived raw
directional keys into `Secret(T)` wrappers and secure-zeroes the raw stack
arrays afterward; post-handshake record seal/open declassify directional keys
into local stack arrays with `defer secureZero(&key)` before using
ChaCha20-Poly1305. Nonces are directional bases plus per-record counters, so
each sealed/opened record uses a unique nonce for that direction
(`src/crypto/mooring_handshake.zig`,
`src/crypto/mooring_session.zig`).

`mooring_session.Session` stores the established state and bridges
`peer_node_id` to `node_short_id.shortId(peer)` for S2S routing
(`src/crypto/mooring_session.zig`).

### Current S2S wiring boundary

`src/daemon/secured_s2s_link.zig` frames only the TOFU prekey preamble, M1, and
M2 with a u32 little-endian length. Once the AKE establishes, trailing and
future bytes enter a Mooring record layer: complete records are AEAD-opened with
the `Established` receive key and per-record counter AAD before plaintext reaches
the inner CRDT `S2sLink`; outbound inner bytes are sealed with the send key,
counter AAD, and a length-prefixed ciphertext+tag record
(`src/daemon/secured_s2s_link.zig`). The inner link still owns semantic
`s2s_frame` parsing, so there is no semantic double-framing: Mooring secures the
byte stream, and `S2sLink` decodes the recovered frame stream.

The server enables secured S2S only when `node_identity` and `crypto_io` are
configured (`src/daemon/server.zig`). Incoming and outgoing peer setup choose
`SecuredLink` when that predicate is true (`src/daemon/server.zig`).

Inside the CRDT peer driver, secured links pass the node Ed25519 signing key into
`S2sPeer`, which advertises `frame_signing` and signs direct-owned state frames.
`mesh.require_signed_frames` defaults true: when this node has a signing key, a
remote peer that does not advertise signing is rejected during handshake, and
unsigned direct-owned state frames are dropped unless the operator explicitly
sets that key false for a mixed rollout. The same peer path now also
capability-gates signed Merkle repair frames (`REPAIR_SUMMARY`,
`REPAIR_REQUEST`, `REPAIR_RESPONSE`) and applies valid repair responses through
the CRDT repair substrate before requesting daemon resync
(`src/proto/s2s_frame.zig`, `src/substrate/undertow/s2s_peer.zig`).

## Armor TLS library and daemon use

Armor is the pure-Zig crypto and TLS surface in `src/crypto` and
`src/proto/tls_*`; the daemon wires it directly for client TLS, ACME HTTPS, and
secured S2S.

Onyx Server owns the shared source. The standalone export requires the
separate `packaging/export-armor.py` helper and a pinned ArmorTLS checkout
for the build files and module entry point. When the helper is available,
the following command copies the shared sources from a committed Onyx
revision and records both commits in `ONYX_SOURCE`.

```sh
python3 packaging/export-armor.py /path/to/ArmorTLS armor-tls.tar \
  --source-ref "$ONYX_REV" --template-ref "$ARMOR_REV"
```

The same substrate backs a standalone `armor` toolkit executable
(`src/cli/armor_main.zig`) built as its own artifact by `build.zig`
(`build.zig`). It exposes 16 live openssl-parity
verbs — `x509`, `genpkey`, `pkey`, `req`, `dgst`, `verify`, `rand`, `ciphers`,
`asn1parse`, `ocsp` (including `-fetch`), `crl`, `s_client`, `s_server`, `enc`,
`ech-gen`, and `dc` — with deterministic scriptable exit codes (`0` ok, `1` failed,
`2` usage, `3` not implemented), and never shells out to OpenSSL: each verb
routes through the Zig crypto modules above (`src/cli/root.zig`,
`src/cli/armor_main.zig`). `stub_cmds.stubs` in `src/cli/stub_cmds.zig` is now
empty, with exit `3` reserved for future unimplemented verbs. See the
[Armor CLI reference](../reference/armor-cli.md)
for supported flags, verification limits and examples. The CLI has its own test
step, `zig build test-cli` (`build.zig`).

### TLS server

| Topic | Current behavior | Source |
| --- | --- | --- |
| Listener type | Separate implicit-TLS client listener; no STARTTLS. | `src/main.zig`, `src/daemon/server.zig` |
| Certificate material | Loads PEM/DER leaf-first chains and Ed25519, ECDSA-P256, or RSA private keys when cert/key paths are set. If enabled without paths, bootstraps a self-signed Ed25519 leaf for TLS 1.3; the hardened TLS 1.2 bootstrap mints an ECDSA-P256 leaf. | `src/daemon/tls_certs.zig` |
| Server state machine | Socketless TLS 1.3 server state machine; `TlsConn` can route a first ClientHello to either TLS 1.3 or the optional hardened TLS 1.2 server. | `src/crypto/tls_server.zig`, `src/daemon/tls_conn.zig` |
| Key exchange | Armor prefers X25519MLKEM768, X25519, then P-256 among available client shares by default (`default_groups`). Opt-in TLS 1.3 and QUIC groups also include `SecP256r1MLKEM768` (`0x11eb`), `SecP384r1MLKEM1024` (`0x11ed`, constant-time P-384 in `p384_ct.zig`/`ecdh_p384.zig`), and standalone `MLKEM512`/`768`/`1024` (`0x0200..0x0202`). Only hybrid groups satisfy `require_hybrid_kex = true` (enforced in both `parseToml` and `mapToServerConfig`). | `src/crypto/tls.zig`, `src/crypto/tls_server.zig`, `src/proto/quic_handshake.zig` |
| HelloRetryRequest | If there is no matching share, the server can request an advertised, permitted group once. The selected suite must stay the same. The second ClientHello must supply exactly one share for the requested group and omit early data. A missing, additional or mismatched share ends the handshake. See [RFC 9846 §4.2.2](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.2.2). | `src/crypto/tls_server.zig` |
| 0-RTT early data | Opt-in via `[tls] early_data_max_size` (default 0 = off); wired through `TlsConn`. Acceptance requires a non-zero current and sealed limit, a binder not seen before, a configured clock, and sealed issue time, age-add, and lifetime. The reported age must fit `early_data_age_skew_ms` (default 10 s; a `tls_server.Config` field, not a TOML key, so operators cannot change it). Missing freshness evidence refuses early data before consuming a replay slot; eligible tickets may still resume at 1-RTT under the separate lifetime policy. Freshness alone does not prevent replay across nodes. HRR forecloses early data entirely. | `src/crypto/tls_server.zig` (`handleClientHello`, `tryAcceptPsk`, `ticketAgeWithinWindow`), `src/crypto/tls_resumption.zig`, `src/daemon/config_format.zig`, `src/main.zig` |
| ECH (Encrypted Client Hello) | The daemon loads ECH keys and the merged retry list at startup and supports reload on supported platforms. Only an offered, declined ECH gets retry configurations. [OpenSSL interoperability](../audit/armor-roadmap-validation.md#encrypted-client-hello) covers direct acceptance, a retry and authenticated rejection under [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.html). | `src/crypto/tls_server.zig`, `src/main.zig`, `src/daemon/server.zig` |
| TLS 1.3 PQ hybrid | X25519MLKEM768 places ML-KEM first in both key shares and in the input to the TLS key schedule. [RFC 10024 §4](https://www.rfc-editor.org/rfc/rfc10024.html#section-4) defines the component order and lengths for each group separately. | `src/crypto/tls_client.zig`, `src/crypto/tls_server.zig` |
| CertificateVerify & dual credentials | Server signs `CertificateVerify` with Ed25519, ECDSA-P256, RSA-PSS, delegated-credential key, ML-DSA (`src/crypto/tls_mldsa_sign.zig`, RFC 9881 §6 54-byte seed-only), or opt-in RFC 10073 composite ML-DSA (`src/crypto/composite_mldsa.zig`, hedged live signing, SPKI-bound). `[tls] pq_cert_file`, `pq_key_file`, and `prefer_pq_cert` (default `true`) configure a secondary PQ chain alongside a classical fallback; `activeOcspStaple()`, `selectedDelegatedCredential()`, and `selectedDelegatedCredentialScheme()` return empty/null when `use_pq_cert` is true so classical staples/DCs never leak onto PQ handshakes. `tls12Config()` stays strictly classical-only. | `src/crypto/tls_server.zig`, `src/crypto/tls_mldsa_sign.zig`, `src/crypto/composite_mldsa.zig` |
| Hardened TLS 1.2 | Optional fallback is TLS 1.2 only, secp256r1 ECDHE, ECDSA-P256/RSA authentication, null compression, and AEAD suites; RSA key exchange, CBC/RC4/export/NULL suites, TLS 1.0/1.1, compression, and renegotiation are outside policy. | `src/crypto/tls12_server.zig`, `src/crypto/tls.zig` |
| TLS 1.2 Extended Master Secret | RFC 7627 EMS is REQUIRED by default on both the TLS 1.2 server and client (`require_extended_master_secret = true`): a ServerHello that fails to echo the (empty) `extended_master_secret` extension aborts with `EmsRequired`, and the master secret derives from the session hash rather than the raw randoms. The policy flag can be relaxed only for legacy interop; even then EMS is still negotiated and used whenever the peer offers it, and resumption tickets carry an `EM12` tag so resumed sessions prove the original handshake was EMS. | `src/crypto/tls12_server.zig`, `src/crypto/tls12_client.zig`, `src/crypto/tls12.zig` |
| mTLS | Optional TLS 1.3 client possession proofs support Ed25519, ECDSA-P256 and RSA-PSS. With `allow_mldsa_client_cert`, an X.509 client can also prove possession using ML-DSA-44/65/87. Clients may decline. Authorization uses CertFP. | `src/crypto/tls_server.zig`, `src/crypto/tls_mldsa.zig` |
| CertFP | After TLS handshake, the daemon computes SHA-256 CertFP from the verified client leaf DER for SASL EXTERNAL. | `src/daemon/tls_conn.zig`, `src/daemon/server.zig` |
| STS | Advertised only when `[sts]` is enabled and a TLS listener is live. | `src/main.zig` |

`src/daemon/tls_conn.zig` is the per-connection adapter that frames records
before feeding the socketless TLS server. It buffers partial records, returns
handshake flight ciphertext, exposes decrypted plaintext after handshake, and
encrypts outbound application bytes (`src/daemon/tls_conn.zig`).
`LinuxServer` creates the TLS listener only when it has a cert chain and signing
key, instantiates `TlsConn` per accepted TLS connection, and routes decrypted
bytes into the normal IRC parser (`src/daemon/server.zig`).

TLS record handling keeps nonce and sequence uniqueness explicit. TLS 1.3
derives each record nonce as `write_iv XOR (0^4 || seq)` and rejects malformed
record headers, wrong outer content types, overflow, bad inner content types,
and surplus/truncated ciphertext before returning plaintext. TLS 1.2 refuses
sequence exhaustion, binds the sequence number into AEAD AAD, takes AES-GCM
explicit nonces from the wire while keeping sequence-bound AAD, and uses
sequence-derived ChaCha20-Poly1305 nonces (`src/crypto/tls_record.zig`, `src/crypto/tls12.zig`).

TLS 1.3 HKDF helpers implement RFC 8446 HKDF-Expand-Label, derive early,
handshake, master, traffic, exporter, and Finished secrets over typed
`Secret(T)` material. The generic AEAD layer exposes fixed-size key/nonce/tag
types, maps auth failure to an explicit error, and provides counter nonces that
refuse to wrap before reuse (`src/crypto/hkdf_tls13.zig`, `src/crypto/aead.zig`).

The [Linux kTLS adapter](../../src/daemon/tls_conn.zig) can export keys for
completed TLS 1.3 and eligible TLS 1.2 AEAD sessions. The [kernel interface](../../src/daemon/ktls.zig)
probes the TLS ULP and encodes the version-specific parameters for AES-128-GCM,
AES-256-GCM or ChaCha20-Poly1305. The transmit and receive paths can have
different owners. A TLS 1.3 KeyUpdate changes the corresponding direction.
An installation failure closes the connection. TLS 1.2 requires a new
connection at the sending limit. See the [record budgets and handoff tests](../audit/armor-roadmap-validation.md#sender-record-accounting).

### X.509, OCSP, SCT, and CRL parsing

Armor's X.509/DER reader is deliberately minimal and fail-closed: it refuses
empty, oversized, over-depth, truncated, trailing, non-canonical, indefinite,
unsupported, or structurally invalid DER before higher layers consume
certificate fields. Extension parsing requires each extension to be a DER
sequence with OID, optional boolean, OCTET STRING value, and no trailing bytes;
AIA OCSP and TLS Feature must-staple are parsed from those strict extension
values (`src/crypto/x509.zig`).

OCSP staples parse and verify fail-closed at the security boundary: a servable
staple must parse as successful, verify directly or through an authorized
delegated responder, match the requested serial with status `good`, carry
`nextUpdate`, and be within freshness bounds. OCSP-delivered SCTs are accepted
as the third CT source by mining the SCT extension from `SingleResponse`
extensions; malformed SCT extension DER returns a typed error rather than
falling through (`src/crypto/ocsp.zig`,
`src/crypto/sct.zig`).

CRL parsing is strict and allocation-free, but the documented default policy is
soft-fail for unreachable or unauthenticated CRL fetches. A definitive revoked
serial from an authenticated, current CRL is fail-closed, and a CRL signature
that does not verify under the issuing CA is discarded and never trusted
(`src/crypto/crl.zig`).

#### Pinned CT v2 timestamps

A TLS 1.3 client or outbound HTTP request can set `ct_v2_policy` to an
[Armor policy](../../src/crypto/sct_v2.zig). The default is `null`. Each
log entry binds the content octets of its OID to one DER SubjectPublicKeyInfo,
one scheme and a signing interval in Unix milliseconds. The caller sets
`min_distinct_logs` between one and the number of pins. The client copies
the pins at initialization. HTTP callers retain the inputs through the request.

| Input | Required behavior |
| --- | --- |
| Log identity | Supply up to 24 distinct OIDs and distinct public keys. Use canonical [Ed25519](https://www.rfc-editor.org/rfc/rfc8410.html#section-3) or [uncompressed P-256](https://www.rfc-editor.org/rfc/rfc5480.html#section-2.2) SPKIs. |
| Certificate | Supply trust anchors, the reference name and a positive verification time. Require a fresh certificate and a verified link to its issuer. Raw public keys, skipped verification and PSK resumption cannot establish that link. |
| Evidence | The client requests [extension 52](https://www.rfc-editor.org/rfc/rfc9162.html#section-6.5) and OCSP. It also reads a precertificate timestamp list embedded in the leaf. An empty TLS response can accompany evidence from the other carriers. |
| Quorum | An unpinned log contributes nothing. Each pinned log contributes at most one vote across all carriers. A bad pinned signature or timestamp fails the connection even after quorum. A configured v1 policy has its own checks and votes. |
| Clock | The signing interval includes `valid_from_ms` and excludes `valid_until_ms`. A timestamp more than five minutes ahead of verification time fails. The interval constrains the SCT timestamp. Operators must separately retire stale trust lists. |

The [wire parser](../../src/proto/ct_v2.zig) accepts at most 32 items and
eight recognized timestamps per nonempty list. It skips other framed item
types without crediting them. The verifier uses the validated issuer's
SPKI and the corresponding final or reconstructed precertificate
TBSCertificate. For OCSP it reads the selected, verified SingleResponse.
`InsufficientScts` indicates a missing quorum. `BadSct` covers invalid
pins, framing or signed evidence.

The HTTP adapter prohibits plaintext, disabled verification and a TLS 1.2
retry under this policy. Invalid log pins fail before dialing. A missing
trust anchor set fails at TLS client initialization, which can follow TCP
connect. An SCT is a signed promise. The [TLS peer tests](../audit/armor-roadmap-validation.md#ct-v2-timestamp-verification)
check those promises. An operator can separately check [log inclusion and consistency](#offline-log-monitoring).

#### Signed CT log lists

The [list verifier](../../src/crypto/ct_log_list.zig) accepts a local Armor
profile. The application provisions the authorized signing key, lower-case
ASCII reference name, minimum quorum and initial version floor over a
trusted channel. A list belongs to that exact name, including when ECH
uses a different public name or the socket connects to a pinned address.
The operator controls publication, delivery, authority rollover and the
clock. There are no built-in log pins or automatic network lookups.

The [envelope](../../src/crypto/ct_list_jws.zig) uses
[RFC 7515 compact serialization](https://www.rfc-editor.org/rfc/rfc7515.html#section-3.1)
and [RFC 9964 ML-DSA](https://www.rfc-editor.org/rfc/rfc9964.html#section-5).
Provide up to 65,536 bytes with three nonempty, unpadded base64url segments
and no trailing newline. The protected header must be exactly
`{"alg":"ML-DSA-65","typ":"armor-ct-v2+jws"}` or the corresponding
`ML-DSA-44` or `ML-DSA-87` spelling. Field order and whitespace are fixed
for this profile. The algorithm must match the separately provisioned
[RFC 9881 DER public key](https://www.rfc-editor.org/rfc/rfc9881.html#section-4).
Pure ML-DSA verifies the encoded header, dot and encoded payload as received,
with an empty context. The log keys used to verify SCTs remain Ed25519 and P-256.

The signed payload is a JSON object of up to 32,768 bytes. Every field in
the table is mandatory. Duplicate and unknown members fail. Times and
versions use integer JSON numbers.

| Field | Meaning |
| --- | --- |
| `aud` | Exact reference name, with no wildcard or trailing dot |
| `version` | Positive 64-bit generation that must meet the trusted floor |
| `not_before`, `expires` | Inclusive start and exclusive end in Unix seconds |
| `min_distinct_logs` | Required distinct logs, at least the caller's floor for an active list |
| `logs` | Up to 24 pins subject to the [ordinary policy checks](#pinned-ct-v2-timestamps) |
| Each pin | `id` and `spki` are unpadded base64url of the OID content octets and complete DER SPKI. Use `scheme` equal to `ed25519` or `ecdsa_secp256r1_sha256`. Set `valid_from_ms` and `valid_until_ms` in Unix milliseconds. |

An empty array and quorum zero together withdraw the policy. Removing a
single log from a replacement list withdraws that log. To overlap keys,
publish both distinct log IDs and keys before retiring the old entry.
A checkpoint pairs the version with SHA-256 of the exact **decoded payload**.
Signing the same bytes again is idempotent. Changing even the payload's
whitespace requires a higher version.

**Publication and lifetime.** The [store](../../src/crypto/ct_log_store.zig)
borrows immutable trust configuration. Give it the last trusted checkpoint
and a callback that atomically compares and persists checkpoints. Use
`null` only at first provisioning. Serialize reloads and policy borrowers.
Each successful reload commits the checkpoint before publishing the new
generation. An invalid update preserves the current generation until expiry.
A failed commit suspends service and retains the new floor in memory.
Reconcile uncertain writes before restarting. Never resume with an older
list after a known withdrawal.

For socketless TLS, obtain `store.policy(reference_name, now)` just before
`Client.init`, which copies the pins. For HTTP, set `ct_v2_store` and retain
exclusive use through the request. Combining it with static `ct_v2_policy`
fails. The [HTTP adapter](../../src/daemon/http_fetch/client.zig) checks
the original name before DNS and connect. It checks freshness again after
connect and before sending application bytes. The store rejects a backwards
clock. A new policy applies to new connections. The caller decides when
to close established connections. See [operating instructions](../reference/armor-cli.md#verify-a-signed-ct-log-list).

**Replacing the list authority.** The [Linux checkpoint tool](../../tools/armor_ct_checkpoint_linux.zig)
can move a current signed policy to a different ML-DSA authority. The
supervisor supplies both public keys and the last trusted record for the
old key, name and quorum. The new key must sign the exact decoded payload,
including its version and validity interval. The store verifies that list
under the new key and checks the retained version and digest before its
first write to the new directory. An authenticated withdrawal stays in
force. Change policy in a later, separately verified update.

Use the [replacement procedure](../audit/armor-roadmap-validation.md#replacing-a-ct-list-authority)
only while the retained policy is valid. The supervisor controls which
directory and key clients use and must retire the old configuration.
The old record does not authorize a new key or establish its own freshness.

#### Offline log monitoring

The [offline monitor](../../tools/armor_ct_monitor.zig) checks one SCT
from an already validated certificate path. It verifies the SCT and
a signed tree head against the same log pin and checks the entry's
[RFC 9162 inclusion proof](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1.3).
With a prior signed head, it also checks
[consistency](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1.4).
The profile uses SHA-256, nonempty trees and empty signed tree head extensions.
The caller supplies the maximum age of the current head. If the entry is in
the earlier prefix, both heads must be at least as recent as its SCT.

Keep each accepted head with its log identity. Comparing successive heads
tests one observed history. Detecting different views across observers,
enforcing a merge deadline and obtaining independent witnesses require
additional monitoring. These offline checks have no effect on TLS acceptance.
The [offline command](../audit/armor-roadmap-validation.md#offline-ct-tree-checks)
requires the exact committed version and payload digest. The TLS CLI treats
its checkpoint as a minimum and can accept a newer valid list. Publish
the accepted list and its checkpoint together under one supervisor.

### TLS client and protocol codecs

`src/crypto/tls_client.zig` is a socketless TLS 1.3 client used by ACME/HTTPS
code. It offers TLS 1.3, SNI, X25519MLKEM768, X25519, and P-256 shares, and
signature algorithms including RSA-PSS, ECDSA P-256/P-384, Ed25519, and
RSA-PKCS1-SHA256 (`src/crypto/tls_client.zig`). The live
ACME runner uses this client for HTTPS and explicitly states that it does not
shell out to external TLS or certificate-management tools (`src/daemon/acme_runner.zig`).

With `Options.require_mldsa`, the TLS 1.3 client verifies an ML-DSA
CertificateVerify using the authenticated X.509 leaf. Issuer signatures are
advertised separately. The default client still uses classical handshake
signatures. See the [Armor readiness review](../audit/armor-post-quantum-2026-12-20.md).

The `src/proto/tls_*` files are pure codecs and helpers around TLS 1.3
structures. Examples:

| Codec | Role | Source |
| --- | --- | --- |
| `tls_extension.zig` | Zero-allocation extension-list envelope codec; contents parsed by sibling modules. | `src/proto/tls_extension.zig` |
| `tls_keyshare.zig` | TLS 1.3 key_share codec. The TCP server chooses among usable shares in configured order. The default order is X25519MLKEM768, X25519, then secp256r1. A missing share for a mutually supported group can require a retry. | `src/proto/tls_keyshare.zig`, `src/crypto/tls_server.zig` |
| `tls_signature_scheme.zig` | SignatureAlgorithms codec including Ed25519, ECDSA P-256/P-384, RSA-PSS, and RSA-PKCS1-SHA256. | `src/proto/tls_signature_scheme.zig` |
| `tls_finished.zig` | TLS 1.3 Finished MAC using HKDF-Expand-Label and HMAC over transcript hash. | `src/proto/tls_finished.zig` |
| `tls_key_update.zig` | KeyUpdate codec plus `"traffic upd"` application-secret ratchet helper. | `src/proto/tls_key_update.zig` |
| `tls_session_ticket.zig` / `tls_psk.zig` | NewSessionTicket and PSK extension codecs. Resumption and 0-RTT ARE now wired into daemon policy — the sealed-ticket format and the freshness/replay checks live in `tls_resumption.zig` and `tls_server.zig`, gated by `[tls] early_data_max_size` (see the "0-RTT early data" row above). | `src/proto/tls_session_ticket.zig`, `src/proto/tls_psk.zig`, `src/crypto/tls_resumption.zig` |

### Experimental ML-DSA signing in a separate process

The [Linux acceptance peer](../../tools/armor_custody_server.zig) opts
into the next-major TLS server hook. The normal Armor 1.x API and Onyx
listener retain their existing signing profiles. Only the test peer binds
a loopback port for this exercise. It accepts one TLS 1.3 connection with
SNI `localhost`, X25519MLKEM768 and ALPN `irc`. It issues no tickets and
allows no early data.

For each connection a trusted launcher creates an unnamed Linux
[`SOCK_SEQPACKET` socketpair](https://man7.org/linux/man-pages/man7/unix.7.html)
and gives each worker one end. The [channel](../../tools/armor_custody_channel.zig)
checks the socket family, type, local and peer addresses, and sets
close-on-exec. It rejects control messages, truncated data and empty
packets. The two workers authenticate the intended public credential by
comparing the scheme and SHA-256 fingerprints of the leaf and direct
issuer against their own inputs. The signer prepares those 66 bytes
once after credential activation. The TLS worker derives them independently.
The signer's registry still checks every selection against the active leaf.
A replacement credential needs a new activation and new fingerprints.
Possession of the endpoint authorizes the local exchange. The fingerprints
alone cannot authenticate a process.

1. The [signer](../../tools/armor_custody_signer.zig) loads its own key,
   checks a signed CRL against the issuer's durable state, and validates
   the credential in the [registry](../../tools/armor_mldsa_registry.zig).
   Only then can the TLS process match the public identity and listen.
2. On ClientHello the TLS process requests one selection for the chosen
   transcript hash. The signer pins the local server role, name, scheme,
   generation and hash type. A HelloRetryRequest keeps that selection.
3. The [local protocol](../../tools/armor_custody_protocol.zig) conveys a
   SHA-256 or SHA-384 transcript hash. If the operator supplied a refresh,
   the signer must install that newer CRL before using the pin. The signer
   builds the [TLS server CertificateVerify input](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.2)
   internally. The separate ML-DSA context is empty under the
   [tested TLS profile](https://www.ietf.org/archive/id/draft-ietf-tls-mldsa-06.html).
4. The TLS engine verifies the returned signature against the selected
   leaf and its own transcript before sending the flight. Losing the
   signer ends the attempt. The worker cannot request a second signature
   or substitute a different key.

**Several TLS workers.** The supervisor can pass a single descriptor
or a comma-separated list of up to eight. It must create a separate
socketpair for each TLS process. The signer rejects repeated numbers
and duplicate handles to the same endpoint before accepting key input.
This Linux experiment uses `statx` to check the device and inode of
each endpoint. The launcher must supply the correct peers.

Each endpoint can authorize at most one handshake. For a batch the
signer starts one thread per endpoint with a 2 MiB stack reservation.
Each gets a distinct owner ID. They share one credential, issuer store
and registry. Waiting for a TLS message and writing a response occur
outside the registry lock. Closing a connection cancels its unused pin.
The signer joins the threads before printing a result per slot in input
order. A failure in one slot makes the process exit unsuccessfully even
when other connections succeeded.

**Supervised admission.** On Linux the same signer also accepts
`--admit CONTROL_FD COUNT` in place of the descriptor list. The supervisor
supplies a trusted, unnamed control socket and an exact decimal count from 1 through 65,535.
The [pool](../../tools/armor_custody_pool.zig) starts up to eight worker
threads before announcing capacity. The control exchange uses one packet
per operation with four-byte big-endian counts and ordinals.

| Packet | Direction | Contents after the four-byte tag |
| --- | --- | --- |
| `AV01` | Signer to supervisor | Count, then one byte for the number of workers |
| `AC01` | Supervisor to signer | Next consecutive ordinal starting at one, with one fresh endpoint via [SCM_RIGHTS](https://man7.org/linux/man-pages/man7/unix.7.html) |
| `AR01` | Signer to supervisor | Ordinal, then one byte for proof sent (1), cancelled (2) or failed (3) |

The [receiver](../../tools/armor_custody_admission.zig) requests
[close-on-exec on receipt](https://man7.org/linux/man-pages/man2/recvmsg.2.html).
It rejects malformed packets, unexpected metadata, and aliases of the
signer's control endpoint or any active signing endpoint. The supervisor
must create new pairs, discard its copies after transfer, track replies
by ordinal and stay within the announced capacity. The signer keeps no
history of retired socket identities. Each admission has its own pin
owner even if Linux reuses a descriptor number.

The signer closes the channel before reporting the result. A successful
report means the signer sent the proof within the lease. The TLS worker
still has to verify the proof and complete the handshake. A worker failure
permits later admissions but makes the final exit unsuccessful. Control
failure stops admission and allows accepted work to finish. A supervisor
that loses contact must account for missing results as unresolved.

**Issuer updates.** By default, `--refresh-crl PATH MIN` requests one
update on the first proof. A supervisor can also schedule recurring
updates by placing `--refresh-interval-ms N` immediately after
`--admit CONTROL_FD COUNT`. This requires a refresh path and minimum.
The interval is a decimal integer from 1 through 4,294,967,295 without
a sign or leading zero. It does not extend the admission timeout.

The [scheduler](../../tools/armor_custody_refresh.zig) starts its first
interval after validating the initial credential. The first proof or
the timer can trigger the first update. If an idle update already
succeeded, the first proof uses that decision. Each successful update
starts a new monotonic interval. In periodic mode, a selection or proof
at or beyond the installed list's [nextUpdate](https://www.rfc-editor.org/rfc/rfc5280.html#section-5.1.2.5)
also requires a new list, even if the interval has time left.

The supervisor must publish a complete signed list at the same path
before each acquisition. Use atomic replacement. Each new list must
advance the CRL number, meet the trusted minimum and preserve or advance
both update times. An unchanged file fails this profile. The signer
does not fetch lists from the network.

One storage thread persists the pending decision, reads and checks the
list and persists the accepted decision before updating the registry.
Cancellations and selections with current status can proceed during
storage waits. All proofs wait for the same decision within their
original deadlines. A failed update blocks further signing until restart.
A valid revocation can withdraw an already pinned leaf. Registry updates
and signing share a lock. A proof already issued cannot be recalled.

**Bounding a refresh read.** The Linux supervisor can request a fresh
read deadline for each update. The signer accepts the following order
before the scheme and certificate arguments.

```text
--admit CONTROL_FD COUNT [--refresh-interval-ms N] [--refresh-timeout-ms MS] [--witness-fd FD]
```

Both refresh settings require `--refresh-crl PATH MIN`. The timeout
accepts decimal milliseconds from 1 through 30,000 without a sign or
leading zero. It applies to one-shot and recurring updates. It leaves
the initial list load and the existing signing deadlines unchanged.

The [timed reader](../../tools/armor_custody_source.zig) accepts a regular
file or a [FIFO](https://man7.org/linux/man-pages/man7/fifo.7.html).
It refuses a symbolic link in the final path component. The budget
starts before persisting the pending issuer decision. The reader checks
the same monotonic deadline through open, reads, EOF and close. A
partial delivery never renews it. On a FIFO, [poll](https://man7.org/linux/man-pages/man2/poll.2.html)
waits for data or a writer hangup. The reader drains any remaining bytes
and requires EOF, even if a complete DER value arrived earlier. Use one
publisher per FIFO and close the writer after each list. At most 1 MiB
of DER can reach verification. A timeout blocks proofs and leaves a
persisted pending decision in force.

This read deadline excludes verification and commit of the accepted
list. Linux [nonblocking mode](https://man7.org/linux/man-pages/man2/open.2.html)
cannot interrupt synchronous file operations. A stalled open, read,
write or sync can delay return. Omitting the option retains the original
reader.

**Draining after the last admission.** An expired pin does not cancel
an issuer transaction. After joining the signing handlers, the signer
stops scheduling updates and withdraws its only credential under the
registry lock. Withdrawal wipes the credential's seed if it was still
active. The signer closes control before joining storage. It retains
the issuer directory lock while the public update drains. A failed
update makes the process fail even if the final worker cancelled cleanly.

The [test supervisor](../../tools/armor_custody_service.py) can call
`finish(drain_timeout_ms=MS)` for a separate grace period of 1 to
30,000 ms. It first requires every expected result and a closed control
channel. An observed on-time exit must match the expected status and
diagnostics. Once grace expires, the supervisor stops its own child and
allows three seconds to confirm termination. A confirmed forced stop,
an exit observed late and an unconfirmed exit are distinct failures.
A second wait cannot recategorize a failed drain. Never start a
replacement while exit is unconfirmed. After reaping, reopen the
retained record and reconcile it with an independent checkpoint.
If the decision is pending, supply a strictly newer signed list.
The [shutdown exercises](../audit/armor-roadmap-validation.md#refresh-read-and-shutdown-deadlines)
cover a held FIFO and local recovery. They cannot guarantee when a
kernel operation or a remote filesystem will return.

The signer requires an issuer state directory and a signed CRL. On
restart use `--crl-state DIR`. For a new private store the supervisor can
explicitly combine `--bootstrap-crl-state DIR` with
[`--crl-checkpoint HEX`](../audit/armor-roadmap-validation.md#restoring-an-issuer-checkpoint).
A checkpoint never authorizes an implicit bootstrap. The signer saves
the reconciled minimum and any pending refresh before opening the CRL.
An older backup alone cannot establish whether a later decision exists.
The supervisor must authenticate and retain the latest issuer record
independently, including when a refresh failed.

**Keeping a second issuer record.** The experimental Linux
[checkpoint tool](../../tools/armor_custody_checkpoint.zig) keeps a
separate copy of the public issuer decision. Provision two distinct
private directories, each mode `0700`. Supply the same trusted issuing
certificate in DER form as for the signer. Serialize the following
operations in the supervisor.

1. Confirm that the signer has exited, even after failed startup or an
   interrupted refresh. Keep the source directory intact.
2. Run `checkpoint --bootstrap ISSUER_DER SOURCE_DIR RETAINED_DIR` only
   to create the first independent record. On later stops run
   `checkpoint ISSUER_DER SOURCE_DIR RETAINED_DIR`. The tool locks both
   directories, checks the issuer, reconciles their histories and
   writes the result only to the retained directory. Never fall back to
   bootstrap after a failed update.
3. Require exit status zero and exactly 158 bytes of binary output.
   A failed write or missing output can leave the destination advanced.
   Stop and reopen both records before retrying. Do not substitute an
   older backup or trust partial output.
4. After restoring signer storage, use
   `checkpoint --read ISSUER_DER RETAINED_DIR` to recover the saved
   decision. Pass the returned bytes to
   `AdmissionControl.start(..., checkpoint=record)` with the current
   signed list. The signer still verifies the list and the credential
   before admitting a worker.

This [recovery exercise](../audit/armor-roadmap-validation.md#supervisor-checkpoint-retention)
uses separate directories owned by one user. Both input records must
come from trusted storage. A checksum cannot establish that a record
is the latest one. Changes since the last completed copy can be lost
if the signer storage disappears before capture. Restoring both stores
from the same old backup also loses that protection.

**Retaining a decision while the signer runs.** The Linux
[witness](../../tools/armor_custody_witness.zig) can save each public
issuer decision before the signer updates its own directory. Use this
mode when losing the primary store before the next offline capture
would also lose a required refresh or revocation.

The supervisor creates a private, unnamed Unix `SOCK_SEQPACKET` pair.
Launch `witness FD ISSUER_DER [--bootstrap] RETAINED_DIR` with one end.
Pass the other to the signer as `--witness-fd FD` after any refresh
options and before the scheme. Close the supervisor's copies. Use a
separate control socket for admission. The witness needs only the
public DER issuer and its own trusted directory. Bootstrap each store
explicitly, only once. An empty retained directory receives its first
record on the first successful write.

Each packet contains a four-byte tag, a big-endian 64-bit sequence
number and the full 158-byte issuer record. The witness opens and locks
its store and sends `WH01` with sequence zero. Before writing, the signer
checks each pair of original histories from the local store, witness
and optional checkpoint. A more recent third record cannot hide a
conflict between the other two. It then reconciles the compatible
histories and applies the requested minimum.

For every transition, starting at sequence one, the signer sends
`WP01`. The witness checks that reconciliation would preserve the
proposed record, saves it, syncs the file and directory, then returns
`WA01` with the same sequence and bytes. The signer requires that reply
before writing locally. This applies both before reading a list and
after verifying it, even when the list withdraws the signing credential.
A failed save or uncertain reply stops further publication in that
session. The two writes are separate. The witness may already be ahead.

Each signer exchange has a five-second limit. Startup and the pending
refresh step also respect any earlier applicable deadline. The read
budget ends before verification. The accepted record has its own
acknowledgement deadline. The signer checks for socket hangup before
activation, selection, signing and proof delivery. A connected idle
socket cannot establish that the other process is making progress.

On a clean stop, after the workers and storage thread finish, the
signer sends `WF01` with the next sequence and last committed record.
Require an exact `WD01` reply and successful exits from both processes.
A lost final reply cannot recall a proof already delivered. Confirm
both exits and reopen the trusted records before restarting. Keep the
witness configured through recovery. Never retry an uncertain stop with
only an older backup.

The [local tests](../audit/armor-roadmap-validation.md#live-issuer-retention)
use one user account. The witness checks continuity of public state.
It relies on the signer for CRL verification and the supervisor for
endpoint ownership. Independent storage, cross-host coordination and
recovery after loss of both stores remain separate requirements.

**Changing the issuing key.** In the [local rollover exercise](../audit/armor-roadmap-validation.md#issuer-rollover-and-client-trust),
the supervisor gives a new signer its own credentials and issuer store.
It sends new workers to that signer while the previous signer retains
its selections. Each signer checks its own revocation list before
signing. Trust distribution is independent. A client with only the
old anchor can reject a new certificate even if the signer reports
success. The two signers do not share pins, keys or checkpoints.

**Keeping one listening socket.** The [custody worker](../../tools/armor_custody_server.zig)
normally opens its own ephemeral loopback port with the default socket
options. On Linux append `--listener FD PORT [--echo-count N]` after
the leaf path to use an existing listener. Use unsigned decimal numbers
without leading zeroes. The descriptor must be above 2, distinct from
the signer channel and already listening on TCP at exactly
`127.0.0.1:PORT`. A failed adoption stops the worker.

Use dedicated listeners for the two experimental tools. The custody
worker needs a **nonblocking** listener so it can poll the signer
and recheck its deadline even after [stale readiness](https://man7.org/linux/man-pages/man2/accept.2.html).
The mixed credential worker's `--mixed-listener-fd` requires a
**blocking** listener. Never alternate these tools on a single
unchanged socket. Duplicates [share file status flags](https://man7.org/linux/man-pages/man2/dup.2.html).
Neither worker changes those flags. Each sets close-on-exec on its
own descriptor. The custody worker accepts a blocking stream with
close-on-exec set.

The [test supervisor](../../tools/armor_custody_listener.py) keeps the
listener open and permits one worker at a time to accept. The worker
first matches the signer's public identity to the configured scheme,
leaf and issuer. It announces `LISTENING 127.0.0.1:PORT` after adoption.
When it accepts one stream, it closes its copy of the listener and
writes `ACCEPTED 127.0.0.1:PORT` before handling TLS. Only the second
receipt or a reaped worker allows another acceptor. If the signer
channel and listener both signal readiness, the worker stops without
accepting. A client still in the queue can reach the next worker.
A stream already accepted by a lost worker cannot be recovered this way.

A worker keeps its accepted connection throughout a
[signer change](../audit/armor-roadmap-validation.md#one-listening-socket-across-signer-changes).
An unfinished handshake needs its original signing permission. Once
authenticated, a connection can exchange application records after
the signer exits. A later revocation blocks new proofs. It does not
disconnect existing clients. No live TLS state moves between workers.

The optional count selects one to eight nonempty application records.
The default of one also permits an authenticated close without data.
For larger counts, an early close or EOF fails with `IncompleteEcho`.
All echoes and the final close share one ten-second application deadline.
The success receipt counts application bytes.

The input, listener wait and TLS handshake have separate ten-second
budgets. The signer limits a pin to ten seconds. Fixed batches have a
30-second process budget. In supervised mode startup and each admitted
connection have separate 30-second budgets. Activation, waiting for the
next admission and sending a report each have a 30-second timeout.
These monotonic checks cannot interrupt a stalled filesystem or preempt
a synchronous cryptographic operation. Certificate validity and
revocation use wall time.

The [acceptance results](../audit/armor-roadmap-validation.md#process-separated-ml-dsa-server-signing)
cover disposable credentials. The launcher generates temporary key files,
unlinks them before starting workers and sends seed-only
[RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html#section-6)
PrivateKeyInfo only to signer stdin. The launcher retains key material in
memory. The signer trusts the TLS worker to supply the actual transcript
hash. A production boundary needs an approved source of key material,
separate access controls and an independently retained issuer decision.
These tests provide no hardware isolation or assurance of complete memory
erasure across processes.

## MeshPass admission and capability envelope

Two similarly named surfaces share the MeshPass name:

1. `mooring_handshake.Config.mesh_pass`: bytes inserted into encrypted M1 with a
   length cap. With configured signer roots these bytes are a signed MeshPass
   admission token; otherwise they are the shared-secret fallback.
2. `src/proto/meshpass.zig`: a signed admission/capability token format.

The `meshpass.zig` token is the actual MeshPass admission/capability envelope.
Its signed payload is a fixed-order CoilPack schema; Ed25519 signs and verifies
the canonical bytes (`src/proto/meshpass.zig`). Fields include node
public key, realm, role bitset, issue/expiry times, allowed frame families,
max fanout, media rights, and revocation epoch (`src/proto/meshpass.zig`). Role/family/right helpers build bitsets from
comptime enum lists (`src/proto/meshpass.zig`).

| Operation | Behavior | Source |
| --- | --- | --- |
| Issue | Validates fields, encodes signed fields into canonical CoilPack, signs with issuer Ed25519 key. | `src/proto/meshpass.zig` |
| Verify | Re-encodes fields, verifies Ed25519 signature, checks realm, revocation epoch, and expiry. | `src/proto/meshpass.zig` |
| Encode token | Writes token schema id, token field bitmap, signed payload bytes, and signature. | `src/proto/meshpass.zig` |
| Decode token | Parses schema/bitmap, extracts signed payload and signature, rejects trailing bytes. | `src/proto/meshpass.zig` |
| Capability checks | Helpers test role, frame family, fanout, and media rights. | `src/proto/meshpass.zig` |

The format is convergent in the sense that the same logical fields encode to
the same canonical bytes, making signatures stable across honest nodes. That
comes from fixed field order and CoilPack canonical equality, not from a
separate consensus protocol (`src/proto/meshpass.zig`,
`src/proto/coilpack.zig`).

## Oper credential signing

`src/proto/oper_cred_share.zig` implements cross-mesh operator authorization
grants. Passwords never cross the mesh; a home node signs an expiring grant
after local authentication, and peers verify the grant using the issuer's
Ed25519 public key (`src/proto/oper_cred_share.zig`). The grant carries account, privilege bits,
oper class, title, issuer node, incarnation, issued time, and expiry time
(`src/proto/oper_cred_share.zig`).

The canonical encoding is fixed-order, length-prefixed, big-endian for numeric
fields, and bounded to 255 bytes per variable-length field
(`src/proto/oper_cred_share.zig`). `sign` appends a 64-byte Ed25519
signature to the canonical signed region; `verify` parses structure first,
then verifies Ed25519 and freshness (`src/proto/oper_cred_share.zig`).

On secured S2S links, inbound grant payloads are verified against
`peerNodeKey()`, the authenticated Ed25519 key learned from Mooring, before they
can confer operator authority (`src/daemon/secured_s2s_link.zig`, `src/daemon/server.zig`).

## Session reclaim sealing

This section describes legacy SRM1 codec mechanics. Current local composite
`srm2l` and signed mesh `srm2m` exact-attachment claims have separate scopes,
destination checks and revocation authority. See [credential domains](../reference/credential-domains.md)
for the complete current live matrix; a replay-ring helper does not make reusable
logical credentials one-shot.

`src/proto/session_reclaim_mesh.zig` implements portable session reclaim tokens
that any mesh node with the shared mesh key can verify
(`src/proto/session_reclaim_mesh.zig`). The token body is magic `SRM\x01`,
three u16-length-prefixed byte strings (`account`, `session_id`,
`origin_node`), three big-endian u64s (`issued_ms`, `expiry_ms`, `nonce`), and a
trailing HMAC-SHA256 tag (`src/proto/session_reclaim_mesh.zig`).

`seal` serializes deterministically and appends HMAC-SHA256 over the body
(`src/proto/session_reclaim_mesh.zig`).
`open` checks minimum size and magic, parses the body, rejects body trailing
garbage, recomputes HMAC-SHA256, compares the tag with
`std.crypto.timing_safe.eql`, and rejects expired tokens
(`src/proto/session_reclaim_mesh.zig`).

Replay protection is caller-owned and bounded: `ReplayRing(capacity)` stores
recent nonces in a fixed-size ring, returns true for repeats, and otherwise
records/evicts (`src/proto/session_reclaim_mesh.zig`).

## Secure channel and group key material

Current source has several secure-channel building blocks. They are distinct
from the live `secured_s2s_link` behavior described above.

### crypto/secure_channel.zig

`secure_channel.zig` composes two surfaces:

| Surface | Behavior | Source |
| --- | --- | --- |
| 1:1 channel | HPKE bootstraps a shared root; a Signal-style double ratchet provides per-frame AEAD. | `src/crypto/secure_channel.zig` |
| Group channel | TreeKEM derives a group root; add/remove/update rekeys. | `src/crypto/secure_channel.zig` |

The module comments state that live wiring onto S2S waits on Mooring identity and
that the module is transport-agnostic (`src/crypto/secure_channel.zig`). Therefore, document it as available crypto
building block material, not as the current S2S stream encryption layer.

The underlying `ratchet.zig` derives root/chain keys with HKDF-SHA256, uses
ChaCha20-Poly1305 per message, binds associated data plus encoded header into
AEAD AAD, and maintains a bounded skipped-key window
(`src/crypto/ratchet.zig`).

### HPKE

HPKE base mode supports `DHKEM(X25519, HKDF-SHA256)` (`0x0020`), `ML-KEM-768`
(`0x0041`), and `X-Wing` (`0x647a`) with `HKDF-SHA256` (`0x0001`) or one-stage
`SHAKE256` (`0x0011`, `LabeledDerive` / `CombineSecrets_OneStage`), paired with
ChaCha20-Poly1305 or AES-128-GCM, sequence number nonces, secret zeroization on
error/wipe, and message limit exhaustion checks (`src/crypto/hpke.zig`).

### Helix snapshot compatibility note (active PQ handshakes)

`quic_conn.ServerHandshakeSnapshot.hybrid_keyshare` widened from `1120` to
`1665` bytes and `dtls13_server.SessionSnapshot.flight` widened from `2048` to
`4096` bytes to carry `SecP384r1MLKEM1024` and DTLS 1.3 hybrid flights.
`quic_conn.zig` snapshot group wire codes remain backward-compatible
(`0=x25519`, `1=x25519mlkem768`, `2..6=new`). Idle-listener Helix reloads
across `0.13.0+a26c4f920ded` and `0.13.0+8e945617ce8a` succeed; active
in-flight QUIC/DTLS 1.3 handshakes are non-downgradeable across the buffer
size change.

### TreeKEM

TreeKEM's `Group` creates members from deterministic X25519 seeds, derives the
root over a left-balanced tree, and emits commits containing roster, per-member
envelopes, and tree hash (`src/crypto/treekem.zig`). Update, add, and
remove all increment the epoch, change membership or member keys, derive a new
root, and produce a commit (`src/crypto/treekem.zig`). Root envelopes are X25519/HKDF masks over the
root secret, and omitted members cannot decrypt a commit that has no envelope
for them (`src/crypto/treekem.zig`).

### proto/mooring.zig frame ratchet

`src/proto/mooring.zig` is a symmetric ratchet for post-kx UNDERTOW frames. It
does not perform X25519, ML-KEM, or identity work; it expects an authenticated
hybrid root secret from a lower layer (`src/proto/mooring.zig`). It splits that root into initiator/responder
send/receive chains with HKDF labels, encrypts frames with ChaCha20-Poly1305,
tracks replay/too-far-ahead state, and emits rekey signals by frame interval,
epoch, or counter exhaustion (`src/proto/mooring.zig`). Its tests verify that AEAD AAD binds frame kind,
generation, counter, and outer header (`src/proto/mooring.zig`).

`frame.zig` reserves Mooring frame types for handshake, handshake response,
ratchet, and group key; the Mooring band is treated as control priority and
does not debit credit (`src/proto/frame.zig`).

## CoilPack canonical signing

CoilPack is Onyx Server's canonical structured-serialization format and is
the deliberate substitute for MessagePack/CBOR: there is no MessagePack
dependency or wire format anywhere in the tree. Anything that needs a
signature-stable structured encoding uses CoilPack's value layer instead,
so the "adopt MessagePack" roadmap item is closed as substituted, not
pending.

CoilPack has two layers:

| Layer | Purpose | Source |
| --- | --- | --- |
| `coilpack.zig` | Low-level atoms: little-endian fixed integers, minimal unsigned LEB128 varints, length-prefixed byte strings, booleans, and the fixed UNDERTOW header. Decoders reject non-minimal varints; canonical equality is byte equality. | `src/proto/coilpack.zig` |
| `coilpack_value.zig` | Structured canonical values: nil, booleans, u64, i64, bytes, UTF-8 strings, arrays, and maps. Encoder sorts map entries by raw key bytes; decoder rejects unsorted or duplicate keys, invalid UTF-8, truncation, trailing bytes, and overlong varints. | `src/proto/coilpack_value.zig` |

The generic signing composition is in `signed_object.zig`, which signs the
canonical `coilpack_value` bytes with Ed25519 and verifies against the embedded
or expected signer (`src/proto/signed_object.zig`). Tests assert that maps with the same logical
contents but different insertion order produce identical canonical bytes and
signatures (`src/proto/signed_object.zig`).

MeshPass is a concrete CoilPack signing consumer: its signed fields are written
in fixed order through `coilpack.Cbb`, and token verification re-encodes those
same signed fields before Ed25519 verification (`src/proto/meshpass.zig`).

## Current gaps and non-claims

| Do not claim | Current source evidence |
| --- | --- |
| Do not claim STARTTLS support. | The daemon's TLS is implicit only; `dispatch.zig` notes STARTTLS is "deliberately never implement[ed]". |
| Do not claim `secure_channel.zig` is live S2S wiring. | Its own header comment says live wiring waits on Mooring and the module is transport-agnostic. |
| Do not claim `Secret(T)` makes all secret-dependent branches impossible by itself. | `Secret(T)` enforces explicit exposure/declassification, redacted formatting, constant-time equality, byte-wrapper checks, and wipes, but exposed/declassified bytes can still be branched on by ordinary code (`src/crypto/secret.zig`). |
| Key-copy hygiene is explicit and local. | Current TLS 1.3 server record AEAD branches defer `secureZero(&key)`; TLS 1.2 record AEAD branches defer `std.crypto.secureZero`. This verifies those source branches, not every compiler temporary or register in the entire stack. Sources: `src/crypto/tls_server.zig`, `src/crypto/tls12.zig`. |
| ECH plus HRR | The in-process TLS test exercises both direct and retry handshakes under a hybrid-only client policy. The final selected group and ECH acceptance must agree at both peers. See `src/crypto/tls_server.zig`. |
| `signature_algorithms_cert` (RFC 8446 §4.2.3) is implemented (opt-in, fail-closed). | Extension type 50 modeled in `tls_extension.zig`. The client emits it opt-in (`Options.cert_signature_schemes`, also automatic for strict ML-DSA proof mode, re-emitted across HRR / in the ECH inner); the server retains it and — gated behind `enforce_cert_signature_algorithms` (OFF by default ⇒ byte-identical when off) — constrains chain-cert signature acceptance to the client's cert list (falling back to `signature_algorithms`), fail-closed on unclassifiable OIDs. Covered by in-repo tests; external BoGo results are governed by the pinned harness baseline and release evidence, not by a timeless hard-coded pass count. | `src/crypto/tls_server.zig`, `src/proto/cert_sig_scheme.zig` |

Additional implemented boundaries:

- **TLS hybrid key exchange.** The server encapsulates ML-KEM-768 and the client decapsulates. Both peers also perform X25519. The combined secret follows [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html).
- **`secured_s2s_link` encrypts CRDT frames:** a Post-AKE AEAD record layer (ChaCha20-Poly1305) seals every byte with the Mooring `Established` `send_key`/`recv_key` and opens with per-record counters.
- **MeshPass enforced by the Mooring responder:** M1 carries admission bytes encrypted. Configured signer roots require a signed token bound to the peer node key and S2S frame-family capabilities; otherwise the responder constant-time-compares the shared-secret fallback.
