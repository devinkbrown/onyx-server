# TLS and STS

*Configure implicit TLS listeners and Strict Transport Security (STS) for a modern-only Onyx Server deployment.*

Onyx Server is modern-only: TLS is implicit on a separate listener, and there is no STARTTLS command path (`src/main.zig`, `src/main.zig`, `src/daemon/dispatch.zig`). A TLS-first deployment enables `[tls]` and usually `[sts]`, while still providing the currently required `[listen].irc` parser key.

## Production TLS card

Short operator checklist for a **single public node** (not mesh). Full ACME field
reference lives in `docs/reference/config.md` and `etc/onyx-server.reference.toml`.

| Step | Requirement |
|---|---|
| 1. DNS | `A`/`AAAA` for the public name (e.g. `irc.example.net`) points at this host. |
| 2. Ports | `6697/tcp` (IRCS) open to clients; for in-daemon ACME HTTP-01, either expose the challenge path on `80` (nginx → `[acme].challenge_port`) or place the node where LE can reach it. |
| 3. Paths | Write durable PEM paths under e.g. `/etc/onyx-server/tls/{cert,key}.pem` owned by the service account (mode `0640` / `0600` on the key). |
| 4. Config | `[tls] enabled = true` + `cert_path`/`key_path`/`dns_name`; `[acme] enabled = true` with `directory_url`, `domain`, `contact`; `[listen] ws_plain = false`; set a real `[network].server_name`. |
| 5. Preflight | `onyx-server --check-config /etc/onyx-server/onyx-server.toml` must print `config OK` before every cold start and every config change. Both packaged kits validate startup and reload; runtime checks still exercise different paths. |
| 6. Supervise and accept | Provision the host's [OpenRC/systemd kit](service-management.md); verify actual TLS/listeners and client participation after start. Helix reload requires an accepted compatible target; cold restart requires the runbook's custody and recovery steps. |

Minimal production sketch (fill host, email, and paths):

```toml
[network]
name = "Onyx"
server_name = "irc.example.net"

[listen]
host = "::"
irc = 6667          # optional plaintext; many operators drop it behind the firewall
ws = 8080
ws_plain = false    # browsers need wss for a public client

[tls]
enabled = true
port = 6697
cert_path = "/etc/onyx-server/tls/cert.pem"
key_path = "/etc/onyx-server/tls/key.pem"
dns_name = "irc.example.net"

[sts]
enabled = true
duration = 2592000
port = 6697

[acme]
enabled = true
directory_url = "https://acme-v02.api.letsencrypt.org/directory"
domain = "irc.example.net"
contact = "mailto:admin@example.net"
# challenge_port = 14402   # loopback HTTP-01; reverse-proxy 80 → this port
```

**Do not** ship the quickstart (`ws_plain = true`, no `[tls]`) as a public deployment.
Self-signed bootstrap (no `cert_path`/`key_path`) is for local eval only — browsers
will not trust it for a production client origin.

Also ship quickstart packaging notes: [`packaging/README.md`](../../packaging/README.md#production-tls-card).

## TLS listener

```toml
[tls]
enabled = true
port = 6697
cert_path = "/etc/onyx-server/tls/cert.pem"
key_path = "/etc/onyx-server/tls/key.pem"
dns_name = "irc.example.net"
request_client_cert = false
enable_tls12 = false
```

Set `enable_tls12 = true` to also accept hardened TLS 1.2 (ECDHE-AEAD) clients on the same listener via version dispatch. It is **off by default** to preserve the TLS 1.3-only posture. With a configured ECDSA-P256 or RSA leaf, the 1.2 leg shares that material. With an Ed25519 default leaf, it bootstraps a separate ECDSA-P256 leaf, so verify which chain the intended TLS 1.2 clients actually receive before public use.

TLS 1.2 **requires the Extended Master Secret by default**. The [server](../../src/crypto/tls12_server.zig) returns `EmsRequired` when the client omits the extension. The [client](../../src/crypto/tls12_client.zig) offers it on every ClientHello and requires the server to echo it. The engine setting has no TOML override. Resumption requires an EMS session. See [RFC 7627](https://www.rfc-editor.org/rfc/rfc7627.html).

With `[tls].enabled = true`, [daemon startup](../../src/main.zig) loads the configured certificate and key or bootstraps a self-signed Ed25519 leaf using `dns_name`. The [TLS listener](../../src/daemon/server.zig) needs both the certificate material and a signing key before it can bind.

Set `request_client_cert = true` when using SASL EXTERNAL. The [TLS listener](../../src/daemon/server.zig) requests a client certificate. The [SASL bridge](../../src/daemon/sasl_bridge.zig) looks up its fingerprint. Follow the [CERTADD enrollment procedure](../reference/commands/accounts-services.md#certadd) and confirm the binding with `CERTLIST`. When replacing a certificate, verify a new login with the replacement before removing the old binding using `CERTDEL`.

Legacy clients such as WeeChat may use that binding for mesh-wide session resume
without implementing the `SESSION RESUME` command. After SASL EXTERNAL succeeds, an
exact account-and-requested-nick match attaches to the canonical logical session for
that identity across any number of secured mesh peers. When several distinct session
tokens still match (for example after a race minted one token per node before
replicas converged), selection is deterministic rather than fail-closed: live local
attachments beat live mesh attachment leases beat detached/portable replicas; within
a tier, newer signon/issued time and higher replica revision win. The first EXTERNAL
login proactively offers signed portable state to secured peers, and a resumed
attachment inherits the shared nick, channels, member modes, and message routing
without emitting another logical JOIN or derived operator-prefix grant. A configured
client certificate alone is insufficient: the connection must complete SASL EXTERNAL
successfully.

For WeeChat, configure every server profile that can reach the node. Profile
names are local identifiers: `ircx` and `ircx.us` are distinct profiles even when
both resolve to the same host.

```text
/set irc.server.ircx.us.addresses ircx.us/6697
/set irc.server.ircx.us.tls on
/set irc.server.ircx.us.tls_cert /path/to/client-cert-and-key.pem
/set irc.server.ircx.us.tls_verify on
/set irc.server.ircx.us.sasl_mechanism external
/set irc.server.ircx.us.sasl_username kain
/set irc.server.ircx.us.nicks kain
/set irc.server.ircx.us.username kain
/set irc.server.ircx.us.autoconnect on
/set irc.server.ircx.us.autoreconnect on
/save
```

On reconnect, WeeChat should log that it sent one client certificate, then show
SASL `900`/`903`, account `kain`, and `SESSION RESUME: certificate-authenticated
session restored` (or `mesh session restored` when the authoritative session was
reopened from the peer). Do not copy the issued session token into client config;
the EXTERNAL path deliberately proves possession again on each transport.

## Kernel TLS offload (removed)

All TLS record encryption and decryption runs in Armor, in process, on every
platform. Linux and FreeBSD kernel TLS (kTLS) offload was removed because the
kernel TLS code has had serious vulnerabilities, including local privilege
escalation (CVE-2026-145930, "Dirty Wrap") and a remote denial of service in
the receive path (CVE-2026-143188). The `[tls] ktls` key is accepted only as
`"off"` so existing configs keep loading; `"tx"` and `"txrx"` are
configuration errors reported by `--check-config`. WHOIS `671` no longer carries
a kTLS suffix and the `onyx_tls_ktls_*` metrics are gone.

TLS 1.3 KeyUpdate changes the receive key when a peer updates its sending
key. A requested reply changes the local sending key after the old records
and the reply have been sent. TLS 1.2 has no KeyUpdate. A new connection
is required when the sender runs out of records. See the [sender
limits](../audit/armor-roadmap-validation.md#sender-record-accounting)
and the [Helix rollback procedure](../ops/onyx-server-paths.md#helix-rollback-to-0104)
before choosing a rollback target. Only images older than the kTLS removal could
carry offloaded TLS 1.2 connections, which a v3-only target cannot adopt.

## Protocol capabilities

Onyx Server ships a clean-room, pure-Zig TLS 1.3 stack, Armor (`src/crypto/tls_client.zig`, `src/crypto/tls_server.zig`). The IRC-over-TLS listener defaults to TLS 1.3 and can explicitly enable the hardened TLS 1.2 leg described above. TLS 1.1/1.0, STARTTLS, renegotiation and record compression are refused.

The hardened TLS 1.2 client and server engines live in standalone modules (`src/crypto/tls12{,_client,_server}.zig`) for interop where TLS 1.3 is unavailable. It is deliberately restricted to ECDHE key exchange with AEAD suites only — ECDHE-ECDSA/RSA with AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305 over secp256r1 — with no CBC, RC4, static-RSA key exchange, compression, or renegotiation. The TLS 1.2 PRF, key schedule, GCM (RFC 5288) and ChaCha20-Poly1305 (RFC 7905) record layer, and Finished message are all implemented and loopback-tested. Server-side ServerKeyExchange signing uses the configured ECDSA-P256 or RSA material; an Ed25519 default needs the separate bootstrapped ECDSA-P256 leg described above.

| Capability | Detail |
|---|---|
| Cipher suites | Armor implements `TLS_AES_128_GCM_SHA256` and both additional suites recommended by [RFC 9846 §9.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-9.1), `TLS_AES_256_GCM_SHA384` and `TLS_CHACHA20_POLY1305_SHA256`. The key schedule supports SHA-256 and SHA-384. |
| Key exchange | The default client offer and server preference are X25519MLKEM768 (0x11ec), X25519 and secp256r1 (P-256). Opt-in TLS 1.3 and QUIC groups also include `SecP256r1MLKEM768` (0x11eb), `SecP384r1MLKEM1024` (0x11ed, constant-time P-384), and standalone `MLKEM512`/`768`/`1024` (0x0200..0x0202). Only hybrid groups satisfy `require_hybrid_kex = true`. |
| Server certificates | Ed25519, ECDSA-P256 or RSA classical signing material, plus opt-in ML-DSA (`pq_cert_file`/`pq_key_file`, RFC 9881 §6 54-byte seed-only) with `prefer_pq_cert = true` and automatic classical fallback (OCSP/DC isolated from the PQ chain; TLS 1.2 remains classical-only). Select a chain and signature scheme compatible with intended clients; successful config parsing alone is insufficient. |
| HelloRetryRequest | The client echoes the cookie, checks the requested group against the original policy, incorporates the synthetic `message_hash` and refuses a second retry. See [RFC 9846 §4.1.4](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.1.4). |
| Post-handshake KeyUpdate | Honored in both directions: the receiving side rotates its traffic keys and replies with its own KeyUpdate when requested. |
| Mutual TLS | TLS 1.3 supports Ed25519, ECDSA-P256/SHA-256 and RSA-PSS-RSAE-SHA256 client proofs. Operators can also allow ML-DSA X.509 client proofs. A matching fingerprint can back SASL EXTERNAL. Account login remains a separate step. |
| Delegated credentials | Clients can offer RFC 9345 credentials. The daemon can mint and rotate short-lived credentials in memory when the serving leaf permits delegation. See [the TLS configuration](../reference/config.md) for renewal and key policy. |

### Requiring hybrid key exchange

Measure client compatibility before enabling this startup policy. Merge the
following fields into an existing TLS configuration with a valid certificate.

```toml
[tls]
require_hybrid_kex = true
enable_tls12 = false
early_data_max_size = 0

[webtransport]
early_data = false
```

Omit `groups` or set `groups = ["X25519MLKEM768"]` in `[tls]`.
A client without that group will fail to connect. This applies to new TLS
handshakes on the IRC and secure WebSocket listeners and to WebTransport
group selection. Existing Helix connections keep their keys. Plaintext
listeners, outbound HTTPS, mesh links and media have separate policies.

The [Armor TCP library and CLI](../reference/armor-cli.md) and daemon config
also support `SecP256r1MLKEM768` (4587), `SecP384r1MLKEM1024` (4589), and
standalone `MLKEM512`/`768`/`1024` when explicitly configured. Only hybrid
groups satisfy `require_hybrid_kex = true`; standalone ML-KEM never does.

For dual PQ/classical server identities on TLS 1.3, configure `pq_cert_file`
and `pq_key_file` (an ML-DSA certificate chain and matching RFC 9881 §6
54-byte seed-only PKCS#8 private key) alongside your classical `cert_path` and
`key_path`. `prefer_pq_cert` defaults to `true`. Classical OCSP staples and
delegated credentials are never attached to the secondary PQ chain, and TLS 1.2
remains strictly classical-only. For optional TLS 1.3 client possession proofs,
set both `request_client_cert = true` and `allow_mldsa_client_cert = true`
in `[tls]`. Browser WebSockets do not request a client certificate on either TLS version.

Before enabling mandatory hybrid exchange, rehearse renewal with your issuer.
The [local CA checks](../audit/armor-roadmap-validation.md#local-ca-rehearsal)
cover three challenge types. An external TLS-ALPN-01 validator also needs
a compatible group on the challenge listener.

### Upgrading clients that advertise ALPN

The default enforces [ALPN overlap](https://www.rfc-editor.org/rfc/rfc7301.html#section-3.2)
when both sides use ALPN. A client that omits ALPN can still connect.
Clients sending only unrelated protocol names will receive alert 120.
Configure `irc` for implicit IRC TLS and `http/1.1` for a WebSocket upgrade
on a listener that advertises those protocols.
Check `onyx_tls_handshake_failures_total{reason="no_application_protocol"}`
during migration. Use `strict_alpn = false` only for explicit legacy compatibility.
See the [Armor migration roadmap](../design/armor-post-quantum-roadmap.md)
for rollout, metrics and rollback.

### Check a candidate and a listener

Run `onyx-server --check-config candidate.toml` before restart. For a policy conflict the error names the rejected key and lists the settings to adjust. For example, WebTransport early data requires resumption. A hybrid-only profile requires early data off even when resumption is enabled.

After starting an isolated listener, verify a fresh connection with the CA and name for that listener.

```sh
armor s_client -connect 127.0.0.1:6697 -servername irc.example.net \
  -CAfile ca.pem -groups X25519MLKEM768 -alpn irc -json
```

Check for exit status 0, `group.id` equal to `4588` and `alpn` equal to `irc`. The `peer_signature` field reports the signing algorithm separately. This command checks the TLS handshake only. Use the [interoperability tests](testing.md) to check IRC registration and message exchange. See the [JSON field reference](../reference/armor-cli.md#json-output).

### TLS 1.3 server handshake checks

- **HelloRetryRequest is single-shot and pinned.** When a ClientHello offers no usable `key_share` but does advertise a supported group, the server sends exactly one HRR requesting that group, choosing by the server preference above. The cipher suite committed in the HRR may not change in the second ClientHello, and that ClientHello's `key_share` must supply exactly the requested group (`src/crypto/tls_server.zig`, `src/crypto/tls_client.zig`).
- **0-RTT freshness window.** The server checks the ticket age for clocked v3 tickets and rejects early data outside its 10-second skew window. Replay handling is also required. Age checks alone cannot ensure exactly-once application delivery across nodes. Keep early data disabled for the hybrid-only profile.
- **ECH configuration refresh.** With ECH keys loaded, the daemon supplies the merged configuration list to the engine. The engine can send it when ECH was offered and declined. Plain handshakes receive no unsolicited retry list.

**Certificate validation (client):** chain-to-trust-anchor signature checks (RSA-PSS/PKCS#1, ECDSA P-256/P-384, Ed25519, ML-DSA and SLH-DSA in the native verifier), SAN dNSName matching, validity-window enforcement when a wall clock is supplied (the live HTTPS and ACME paths pass one), ExtendedKeyUsage `serverAuth` on the leaf, `keyCertSign` plus basicConstraints on path CAs, and X.509 Name Constraints (permitted/excluded dNSName subtrees).

**Revocation and transparency:** clean-room parsers exist for OCSP responses
(`crypto/ocsp.zig`, RFC 6960), X.509 CRLs (`crypto/crl.zig`, RFC 5280), and
Certificate Transparency SCTs (`crypto/sct.zig`, RFC 6962). The `armor ocsp`
and `armor crl` commands now perform fail-closed offline signature/status and
freshness checks when given `-verify -CAfile`; they never fetch HTTP data. The daemon
can fetch/cache a configured server OCSP staple for requesting clients. That is
separate from a general client-certificate revocation policy: a parsed or
CLI-verified response does not prove that arbitrary client handshakes are
revoked. Inspect the actual configured worker and handshake policy before
claiming live revocation enforcement.

## Delegated credential helper

The helper is an offline inspection/validation path. It never starts the daemon,
binds a listener, loads the server's private key, or mints new credentials.

```sh
onyx-server delegated-credential inspect --dc dc.wire
onyx-server delegated-credential validate --dc dc.wire --cert fullchain.pem
onyx-server delegated-credential validate --dc dc.wire --cert fullchain.pem --time 1704067200
```

`--dc` is the raw `DelegatedCredential` extension payload. `inspect` validates
the wire framing and prints `valid_time`, `dc_cert_verify_algorithm`, outer
signature `algorithm`, SPKI length, and signature length. Supplying `--cert`, or
using `validate`, additionally checks the first certificate in the PEM/DER chain:
it must carry RFC 9345 DelegationUsage and digitalSignature KeyUsage, the DC
expiry (`leaf.notBefore + valid_time`) must be live, within the seven-day
remaining-lifetime cap, and before the leaf `notAfter`, and the DC signature must
verify under the leaf SPKI. The supported leaf-signature schemes are Ed25519,
ECDSA P-256/SHA-256, and RSA-PSS-RSAE-SHA256.

## `armor` — the crypto CLI

`zig build` produces a second binary alongside the daemon: `zig-out/bin/armor`, a standalone openssl-parity crypto toolkit backed by the same pure-Zig substrate the daemon uses (`build.zig`, `src/cli/armor_main.zig`). It is convenient for generating and inspecting the certificate material the `[tls]` block consumes without pulling in OpenSSL.

```sh
armor genpkey -algorithm ec -out key.pem                    # ECDSA P-256 private key (file mode 0600)
armor genpkey -algorithm mldsa65 -out pq-key.pem            # RFC 9881 ML-DSA-44/65/87 seed-only PKCS#8 key
armor req -key key.pem -cn irc.example.net -out csr.pem     # PKCS#10 CSR (P-256, Ed25519, or ML-DSA-44/65/87)
armor req -x509 -key key.pem -cn irc.example.net -days 365 -out cert.pem  # self-signed X.509 v3 cert (add -ca for a CA cert)
armor x509 -in cert.pem -text                               # decode/print a certificate
armor x509 -in cert.pem -fingerprint                        # SHA-256 fingerprint + SPKI pin
armor verify -CAfile ca.pem cert.pem                        # verify a chain against a CA bundle
armor ciphers                                               # list supported suites, groups, sig schemes
armor dgst -sha256 file                                     # digest (HMAC key is read from a file, never argv)
armor asn1parse -in cert.der                                # dump a DER structure
armor ocsp -in response.der -inform DER -text               # inspect a stapled OCSP response
armor ocsp -in response.der -inform DER -verify -CAfile ca.pem
armor crl -in revoked.crl -inform DER -verify -CAfile ca.pem
```

The implemented operation set is `x509`, `genpkey`, `pkey`, `req`, `dgst`,
`verify`, `rand`, `ciphers`, `asn1parse`, `ocsp` (including `-fetch`), `crl`
(offline inspection/verification), `s_client`, `s_server`, `enc`, `ech-gen`, and
`dc`. `s_client` completes live TLS 1.3 TCP handshakes with `-CAfile`/OCSP/ECH/DC
verification and stdin/stdout relay; `s_server` provides a standalone TLS 1.3 echo
server for offline rehearsal; `enc` provides Argon2id + AEAD file encryption;
`ech-gen` generates `[[tls.ech_keys]]` material; and `dc` mints/validates RFC
9345 delegated credentials (`stub_cmds.stubs` is empty, with exit `3` reserved for
future unimplemented verbs). Run `armor <cmd> --help` for per-command options.
Exit codes are scriptable: `0` ok, `1` operation failed, `2` usage error, `3` not
implemented (`src/cli/armor_main.zig`). Focused coverage runs under `zig build test-cli`.

## STS

```toml
[sts]
enabled = true
duration = 2592000
port = 6697
preload = false
```

STS is advertised only when `[sts].enabled` is true and a TLS listener is live (`src/main.zig`, `src/main.zig`, `src/main.zig`). The advertised value is built from `duration`, `port`, and `preload` (`src/main.zig`, `src/main.zig`). If STS is enabled without a live TLS listener, the daemon logs that STS is not advertised (`src/main.zig`).

The capability table intentionally omits `sts` until a runtime policy exists, which prevents clients from being told to upgrade to a listener that is not available (`src/daemon/dispatch.zig`).
