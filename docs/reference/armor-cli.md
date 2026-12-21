# Armor command-line toolkit

Use `armor` to inspect certificates, verify a named TLS peer, or run a local echo server. A normal build installs it beside `onyx-server`. Run `armor <command> --help` for the options in your build.

- To see what the local library offers, use `armor ciphers`.
- To check a peer once, use `armor s_client` with `-brief` for text or `-json` for scripts.
- To check application behavior, omit both flags and send data through the interactive relay.

The [dispatcher](../../src/cli/armor_main.zig) and [CLI root](../../src/cli/root.zig) list the available commands. Armor implements a subset of familiar OpenSSL-style commands.

## Commands

| Command | Purpose | Options |
| --- | --- | --- |
| [`x509`](../../src/cli/x509_cmd.zig) | Inspect a certificate, convert PEM and DER, or print SHA-256 certificate and SPKI fingerprints. | `[-in path] [-inform pem\|der] [-text] [-fingerprint] [-noout] [-outform pem\|der] [-out path]` |
| [`genpkey`](../../src/cli/pkey_cmd.zig) | Generate a P-256 or Ed25519 private key. | `-algorithm ec\|ed25519 [-out path]` |
| [`pkey`](../../src/cli/pkey_cmd.zig) | Read a private key and optionally write it out. | `-in path [-noout]` |
| [`req`](../../src/cli/req_cmd.zig) | Create a certificate signing request. | `-key path -cn name [-dns name]... [-out path]` |
| [`dgst`](../../src/cli/dgst_cmd.zig) | Hash a file or compute an HMAC with a key read from a file. SHA-256 is the default. | `[-sha256\|-sha384\|-sha512] [-hmac-key path] [file]` |
| [`verify`](../../src/cli/verify_cmd.zig) | Check the certificate chain against a CA bundle and optionally verify a DNS name. | `-CAfile bundle [-name dns] [-at epoch] [cert]` |
| [`rand`](../../src/cli/rand_cmd.zig) | Write 1 byte to 16 MiB of random data in raw, hex or base64 form. | `[-hex\|-base64] [-out path] num` |
| [`ciphers`](../../src/cli/ciphers_cmd.zig) | List allowed suites, preferred groups and signature offers. Opt-in verification has its own list. | `[-json]` |
| [`asn1parse`](../../src/cli/asn1parse_cmd.zig) | Inspect ASN.1 structures. | `[-in path] [-inform pem\|der] [-label name]` |
| [`ocsp`](../../src/cli/ocsp_cmd.zig) | Read and verify a response offline or fetch one from an OCSP responder. | `[-in path] [-inform pem\|der] [-text] [-noout] [-verify -CAfile bundle] [-serial hex] [-at epoch]` or `-fetch -cert path [-issuer path] [-url url] [-CAfile bundle] [-out path] [-at epoch] [-text]` |
| [`crl`](../../src/cli/crl_cmd.zig) | Inspect or authenticate a CRL and check a certificate serial. | `[-in path] [-inform pem\|der] [-text] [-noout] [-verify -CAfile bundle] [-serial hex] [-at epoch]` |
| [`ct-list`](../../src/cli/ct_list_cmd.zig) | Check a signed CT v2 list and print its decision and checkpoint. | `-name dns -ct-list file -ct-authority der (-bootstrap\|-ct-checkpoint version:digest) [-ct-min-logs n]` |
| [`s_client`](../../src/cli/s_client_cmd.zig) | Verify a TLS 1.3 server and report the session or relay data. | `-connect host:port -CAfile bundle [-servername dns] [-name dns] [-alpn proto] [-groups list] [-initial-shares N] [-require-mldsa] [-require-mldsa-issuers] [-ech file] [-ech-dot ip:port -ech-resolver-name dns -ech-resolver-ca file -ech-service profile] [-dc] [-ct-list file -ct-authority der -ct-checkpoint version:digest [-ct-min-logs n]] [-brief] [-json] [-ign_eof]` |
| [`s_server`](../../src/cli/s_server_cmd.zig) | Start a TLS 1.3 echo server. | `-accept [host:]port -cert path -key path [-groups list] [-request-client-cert] [-allow-mldsa-client-cert] [-alpn proto] [-status_file path] [-ech-config path -ech-key path] [-dc path -dc-key path] [-naccept n]` |
| [`enc`](../../src/cli/enc_cmd.zig) | Encrypt or decrypt an ARMORENC v1 file using Argon2id and authenticated encryption. Supply the passphrase in a file. | `[-e\|-d] -passfile path [-in path] [-out path] [-cipher aead]` |
| [`ech-gen`](../../src/cli/ech_gen_cmd.zig) | Generate an X25519 key and ECHConfigList for the server. | `-public-name dns -config-out path -key-out path` |
| [`dc`](../../src/cli/dc_cmd.zig) | Mint, inspect or validate a delegated credential. | `mint`, `inspect` or `validate` |

## Practical examples

```sh
zig-out/bin/armor ciphers
zig-out/bin/armor rand -hex 32
zig-out/bin/armor dgst -sha256 artifact.bin
zig-out/bin/armor x509 -in fullchain.pem -fingerprint -noout
zig-out/bin/armor verify -CAfile ca-bundle.pem -name irc.example.net leaf.pem
```

Keep generated random bytes and private keys out of logs. `x509 -text` displays the certificate. Use `verify` with a trust anchor and an expected name to check the chain and identity.

## Verify certificate status

Use the serving leaf and the issuer that signed it. For a leaf-first chain file, `-fetch` takes the next certificate as the issuer unless you supply `-issuer`. These examples use separate files.

```sh
armor ocsp -fetch -cert leaf.pem -issuer issuer.pem \
  -url https://ocsp.example.net/ -CAfile responder-roots.pem -out status.der
armor ocsp -in status.der -inform der -noout -verify \
  -CAfile issuer.pem -serial 2a
```

The two uses of `-CAfile` have different meanings. During a fetch it supplies the roots for the responder's HTTPS connection. For offline verification it supplies the issuing certificates that can authenticate the signed status. Replace `2a` with the leaf's hexadecimal serial number. Without `-verify`, viewing a saved response with `-text` only decodes it.

The fetch command constructs the [OCSP CertID](https://www.rfc-editor.org/rfc/rfc6960.html#section-4.1.1) from the leaf's encoded issuer name and serial, and the issuer's public key. Offline serial verification has only the issuer certificate and uses its encoded subject name. If the two names compare equal but their DER encodings differ, use the leaf-aware fetch check. Without `-serial`, offline verification requires every entry in the response to be good and current under the issuer. It cannot confirm coverage for a specific leaf. Offline verification rejects a response at `nextUpdate`. The fetcher allows 300 seconds of clock skew, rejecting the response at `nextUpdate` plus 300 seconds. See the [exact CLI checks](../audit/armor-roadmap-validation.md#ocsp-request-encoding-and-cli-verification).

A successful fetch requires a current good status for the requested certificate and an authenticated issuer or authorized delegated responder. Only then does the command save the response. A failed refresh can leave an older file in place. Check the command's exit status before using the file.

## Check a live TLS peer

For a TLS listener on loopback, pass the DNS identity that appears in the certificate. `-servername` controls both SNI and name verification. If supplied, `-name` overrides both. The default is the host in `-connect`.

```sh
armor s_client -connect 127.0.0.1:6697 -servername irc.example.net \
  -CAfile ca.pem -groups X25519MLKEM768 -alpn irc -json
```

Onyx Server can complete this handshake with a classical certificate. Check `alpn` explicitly if the application requires `irc`. The peer may omit ALPN. When both endpoints use ALPN and have no protocol in common, the default Armor server refuses the handshake.

With no output flag, `s_client` displays the verified session and relays stdin. On EOF it sends `close_notify`, half-closes the TCP connection and reads until the peer closes. Use `-ign_eof` to continue waiting without a half-close. The JSON mode skips the relay and rejects `-ign_eof`. Combining `-brief` with `-json` still produces JSON.

### Verify a signed CT log list

Use this opt-in policy when you have a trusted CT list authority and
a peer that provides [CT v2 timestamps](../architecture/crypto.md#pinned-ct-v2-timestamps).
Provision the authority's DER SubjectPublicKeyInfo separately from the
[compact signed file](../architecture/crypto.md#signed-ct-log-lists).
The file must contain the JWS alone, without a final newline.

At first provisioning, verify the initial version through a trusted
source. Use `-bootstrap` **only** when there is no prior policy. For
later updates, supply the last checkpoint retained for the same
authority, name and minimum quorum.

```sh
armor ct-list -name irc.example.net -ct-list initial.jws \
  -ct-authority list-authority.der -ct-min-logs 2 -bootstrap

armor ct-list -name irc.example.net -ct-list next.jws \
  -ct-authority list-authority.der -ct-min-logs 2 \
  -ct-checkpoint "$previous_checkpoint"
```

A successful command prints one JSON object. It includes `decision`,
`checkpoint`, `logs`, `min_distinct_logs` and `expires` in Unix seconds.
The checkpoint contains a decimal version, a colon and 64 hexadecimal
digits for SHA-256 of the decoded payload. Compare and durably save the
checkpoint before publishing the new policy. **Both decisions exit 0.**
On `withdraw`, save the new floor and stop using the old pins. Only
`accept` authorizes use of the list. A verification failure emits no
decision. Never retry with `-bootstrap` after a failure.

To open a connection after acceptance, use the saved checkpoint and
the corresponding signed file.

```sh
armor s_client -connect 127.0.0.1:6697 -servername irc.example.net \
  -CAfile ca.pem -groups X25519MLKEM768 -alpn irc -json \
  -ct-list next.jws -ct-authority list-authority.der \
  -ct-checkpoint "$saved_checkpoint" -ct-min-logs 2
```

The three CT inputs are required together. The optional floor is 1–24
and defaults to 1. A signed list with a lower active quorum is refused.
The audience must match the effective verification name. `s_client`
rechecks validity after the handshake and never updates persistent state.
A newer signed version may satisfy an older checkpoint, so keep the file
and its checkpoint together and protect them from rollback. See the
[Linux recovery tool](../audit/armor-roadmap-validation.md#signed-ct-log-updates)
for a working persistence example.

### Offer certificate compression

Add `-cert-compression` to offer zlib for the server's TLS 1.3 Certificate message under [RFC 8879](https://www.rfc-editor.org/rfc/rfc8879.html). This is off by default. It can reduce certificate traffic when a long chain has repeated fields. The peer can still send the ordinary chain. Check `certificate_compressed` in the verified session to see which it sent.

```sh
armor s_client -connect 127.0.0.1:6697 -servername irc.example.net \
  -CAfile ca.pem -groups X25519MLKEM768 -cert-compression -json
```

The decompressed Certificate body must fit the [64 KiB limit](../audit/armor-roadmap-validation.md#certificate-and-handshake-size-limits). The normal name, trust and signature checks still apply. The option leaves TLS application records uncompressed.

### TLS 1.3 middlebox compatibility

Use `-middlebox-compat` when a peer or network path expects the compatibility ChangeCipherSpec record described in [RFC 9846 Appendix E.4](https://www.rfc-editor.org/rfc/rfc9846.html#appendix-E.4). The client sends this six-byte record once before its second flight. That flight starts with a second ClientHello after a retry, or with the encrypted client response on a direct handshake. This option is off by default and works independently of `-cert-compression`. It leaves the negotiated version, cipher and signed transcript unchanged. The CLI does not offer early data.

### JSON output

Both `s_client -json` and `ciphers -json` emit one compact line with `schema_version` set to `1`. Check the exit status before reading stdout. A connection, negotiation, ECH or verification failure leaves stdout empty in `s_client -json`. Diagnostics go to stderr. The session record omits the host, certificate names, raw keys, tickets and application data. The selected ALPN is included.

The following fields are an excerpt from a successful check, formatted for readability.

```json
{
  "schema_version": 1,
  "protocol": "TLSv1.3",
  "cipher": {"id": 4865, "name": "TLS_AES_128_GCM_SHA256"},
  "group": {"id": 4588, "name": "X25519MLKEM768"},
  "peer_signature": {"id": 2055, "name": "ed25519"},
  "proof_source": "x509",
  "alpn": "irc"
}
```

| Session field | Interpretation |
| --- | --- |
| `cipher`, `group`, `peer_signature` | Each has a decimal TLS registry `id` and a `name`. Only `group` describes key exchange. The signature is the live CertificateVerify scheme. |
| `proof_source` | `x509` means the leaf key signed the handshake. `delegated_credential` means the peer used a validated delegated key. |
| `certificate` | `presented_count` counts peer entries. `leaf_not_after_unix` is the leaf expiry in Unix seconds. `ocsp_stapled` records a verified response for the leaf. `backend` identifies the path verifier. |
| `certificate.issuer_signature_ids` | TLS scheme IDs for the validated path, leaf first. The anchor's own signature is excluded. An empty array indicates direct trust of the leaf. A `null` entry means the signature has no recognized TLS mapping. |
| `certificate.path_entry_indices` | Zero-based positions in the peer's list for the selected path. Each position matches the corresponding entry of `issuer_signature_ids`. Duplicate certificates use their first position. Direct leaf trust returns `[]`. |
| `certificate.trust_anchor_index` | Zero-based position in the decoded `-CAfile` bundle, including for direct leaf trust. Counts only certificate blocks the [loader](../../src/daemon/ca_bundle.zig) successfully decoded, in file order. |
| `alpn`, `alpn_hex` | A UTF-8 protocol name appears in `alpn`. A binary name that fails UTF-8 validation appears as lowercase hex in `alpn_hex`. Both are `null` when the peer selected no protocol. |
| `certificate_compressed`, `hello_retry_request` | Whether the connection used certificate compression or a retry, respectively. |
| `ech_accepted` | `true` for accepted ECH, `null` when ECH was absent. A rejected offer never yields a session. In `-ech-dot` mode, an authenticated rejection can permit one retry. |
| `resumed`, `early_data_accepted` | This command performs a fresh authenticated handshake. These values are `false` and `null`. [Library callers](../architecture/crypto.md#tls-client-session-information) can also observe resumed sessions. |

For example, if `path_entry_indices` is `[0, 3]`, the verifier used the
first and fourth entries the server sent. If `trust_anchor_index` is
`1`, the path ended at the second decoded local anchor. Keep the
corresponding bundle and server configuration when comparing runs.
Positions can change after rotation. Do not use them for key pinning.

`armor ciphers -json` lists `tls13_suites`, `tls12_suites`, `tls13_groups`, `default_signature_schemes` and `mldsa_verification_schemes`. Each entry has the same `id` and `name` fields as the session. The default signature offer includes schemes for certificate issuers. The ML-DSA list describes opt-in verification. Neither list identifies the server's signing key.

### Failure reports

With `s_client -json`, a failed verification can produce the following single stderr line and exit status 1.

```json
{"schema_version":1,"status":"error","stage":"verification","class":"identity"}
```

| Stage | Interpretation |
| --- | --- |
| `configuration`, `input` | Invalid arguments, missing files or unusable input. Usage errors exit with status 2. |
| `connect` | Connection setup failed. In `-ech-dot` mode this stage includes TLS setup for the resolver. |
| `handshake` | A peer alert gives `peer_refusal`. A protocol or transport failure has its own class. |
| `verification` | Check name matching for `identity`, the certificate path and validity for `trust`, and local requirements for `policy`. |
| `report` | An `output` failure means the destination did not accept the report. Discard any partial stdout. |

The v1 classes are `invalid_input`, `resource`, `transport`, `peer_refusal`, `protocol`, `trust`, `identity`, `policy`, `ech`, `output` and `internal`. Consumers should ignore additional fields, require a supported schema version and treat unknown error values as failures. Keep the process exit status authoritative if stderr itself cannot be written.

### ECH and delegated credentials

Use `-ech file` to require Encrypted Client Hello and `-dc` to offer delegated credentials. They can be combined. A server may choose its ordinary leaf key even when delegation is offered. Inspect `proof_source` for the outcome.

```sh
armor s_client -connect 127.0.0.1:4433 -servername localhost \
  -CAfile ca.pem -ech ech.bin -dc -groups X25519MLKEM768 -json
```

With a matching ECH configuration and a compatible delegated credential, expect `ech_accepted` to be `true` and `proof_source` to be `delegated_credential`. The peer signature identifies the delegated key's scheme. Keep ECH client configuration files separate from the server's private key.

The file for `-ech` is a binary ECHConfigList. Obtain it through a trusted channel. The client selects the first compatible configuration in list order. For X25519 with HKDF-SHA256 it accepts either ChaCha20-Poly1305 or AES-128-GCM and prefers ChaCha20-Poly1305 within a configuration that offers both. This encryption protects the inner ClientHello. The `group` and `cipher` fields describe the resulting TLS connection.

In file mode, if the server declines ECH and the client authenticates the public name and Finished, the client sends `ech_required` and closes. In JSON mode this yields exit 1, empty stdout and a `handshake` error of class `ech` on stderr. Refresh the configuration from the trusted source before trying again. The CLI never reconnects automatically with the private name exposed.

Use the [ECH interoperability test](../../tools/armor_ech_interop.py) with an ECH-capable OpenSSL 4 build to verify both roles. The test creates disposable credentials, checks direct and retried hybrid handshakes and requires the cover server to receive alert 121 for a stale configuration.

```sh
python3 -B tools/armor_ech_interop.py zig-out/bin/armor --openssl /path/to/openssl
```

#### Discover ECH through a trusted resolver

To obtain a fresh ECH configuration at connection time, specify a validating
DNS-over-TLS resolver and its trust bundle. The following example uses a
documentation address. Replace it with the address of a resolver you trust
to validate the service records and its address answers.

```sh
armor s_client -connect chat.example:6697 -CAfile origin-ca.pem \
  -ech-dot 192.0.2.53:853 -ech-resolver-name resolver.example \
  -ech-resolver-ca resolver-ca.pem -ech-service irc -alpn irc \
  -groups X25519MLKEM768 -json
```

Supply all four resolver options together and set `-alpn` for the service.
Use a literal IPv4 address or a bracketed IPv6 address with a nonzero port
for `-ech-dot`. Pass a PEM certificate bundle file to `-ech-resolver-ca`.
Give both `-ech-resolver-name` and `-connect` DNS names without a trailing
dot. The name in `-connect` is the private TLS identity even when DNS
selects another endpoint. Omit `-ech`, `-name` and `-servername`. On
Windows use `-json` or `-brief` because interactive stdin relay is unavailable.

| Service | First query | Permitted `-alpn` |
| --- | --- | --- |
| `-ech-service irc` | SVCB for `_6697._irc.chat.example` in this example. This is an Onyx service convention. | `irc` |
| `-ech-service https` | HTTPS for the DNS name on port 443, or `_<port>._https.<name>` on another port. | `h2`, `http/1.1` or a comma-separated list of both |

The resolver must support TLS 1.3, X25519MLKEM768 and ALPN `dot`. It sees
the private DNS name. Armor checks its certificate and requires its DNSSEC
authenticated data indication on every answer. The client delegates DNSSEC
validation to that resolver. A response without the AD bit, a CNAME answer,
an expired binding or missing ECH settings stops the operation. See the
[lookup limits](../architecture/crypto.md#acquiring-ech-settings-over-dns-over-tls).

Origin controls such as `-groups`, `-require-mldsa`, `-require-mldsa-issuers`,
`-dc` and the CT options apply to the service. They do not configure the
resolver's signing identity. An authenticated ECH rejection with usable
replacement settings permits one retry to the same address and port.
The JSON result describes only the verified origin session. A failure
produces no success JSON. Each invocation starts with a fresh lookup.

## Hybrid key exchange and ML-DSA

Both TLS commands accept an ordered, colon-separated `-groups` list from
`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM512`,
`MLKEM768`, `MLKEM1024`, `X25519`, and `P-256`. The default is
`X25519MLKEM768:X25519:secp256r1`.
The `tls13_groups` field in `armor ciphers -json` lists that default offer.
The group printed by `s_client` comes from the completed handshake, including
after a retry.

| TCP command option | Permitted exchange |
| --- | --- |
| `-groups X25519MLKEM768` | X25519 and ML-KEM-768, group 4588 |
| `-groups SecP256r1MLKEM768` | P-256 and ML-KEM-768, group 4587 |
| `-groups SecP384r1MLKEM1024` | Constant-time P-384 and ML-KEM-1024, group 4589 |
| `-groups MLKEM768` | Standalone ML-KEM-768, group 514 (`MLKEM512`=512, `MLKEM1024`=515) |
| `-groups X25519MLKEM768:SecP256r1MLKEM768` | Either ML-KEM-768 hybrid group |
| `-groups P-256` | Classical P-256 alone |

`armor s_server` also accepts RFC 9881 §6 54-byte seed-only ML-DSA private
keys alongside classical Ed25519, P-256, and RSA keys. Note that standalone
ML-KEM groups do not satisfy the daemon's `require_hybrid_kex = true`.

Use `-initial-shares N` to send shares for the first N configured groups.
The default sends all. Zero requests a retry and the upper bound is the group
count. Four requires four explicit groups. The full list remains eligible for negotiation. With the default list,
`-initial-shares 1` can still negotiate X25519 on retry. For mandatory
hybrid exchange use `-groups X25519MLKEM768`.

```sh
armor s_client -connect 127.0.0.1:4433 -servername localhost -CAfile ca.pem \
  -groups X25519MLKEM768 -require-mldsa -brief
```

This example needs a peer that **signs** with ML-DSA-44, -65 or -87.
`-require-mldsa` requires an X.509 leaf and a live ML-DSA CertificateVerify.
It excludes delegated credentials. An issuer may still sign that leaf with a
classical algorithm. The normal trust anchor, DNS identity and time checks apply.

To require ML-DSA signatures on **every non-anchor certificate** as well,
add `-require-mldsa-issuers`. This requires at least one issuer signature.
A directly trusted leaf cannot satisfy it. The flag also works on its own
when a classical leaf key has a verified ML-DSA issuer. A peer that has no
matching chain can refuse during negotiation. If it sends a different chain,
Armor checks the path locally and refuses a policy mismatch.

```sh
armor s_server -accept 127.0.0.1:4433 -cert server.pem -key server.key \
  -groups X25519MLKEM768 -request-client-cert -allow-mldsa-client-cert
```

This second example serves a **classical** Ed25519, P-256 or RSA identity.
It can verify a client's ML-DSA possession proof. A client may decline the
request. The echo server has no client CA or account authorization policy.
The two commands illustrate different roles. Use the
[OpenSSL interop harness](../../tools/armor_pq_interop.py) for working pairs.
`armor x509 -text` names ML-DSA and SLH-DSA public keys. Certificate
inspection alone establishes neither trust nor support for TLS signing.

## Exit status and verification

| Status | Meaning |
|---|---|
| `0` | The requested operation completed. Only commands that perform verification establish a verification result. |
| `1` | Operational, parsing, cryptographic or verification failure. |
| `2` | Invalid/missing command usage. |
| `3` | Explicit unsupported stub. |

Use `zig build test-cli` for focused toolkit verification and the complete
[full-suite gate](../guide/testing.md) for shipping. Crypto library tests,
external TLS interoperability and daemon listener acceptance each have separate
scopes. See
[the crypto architecture](../architecture/crypto.md).
