# Armor command-line toolkit

`armor` is the standalone pure-Zig cryptographic toolkit built beside
`onyx-server`; these are host CLI commands, not IRC verbs. The executable is
installed by the ordinary build graph. Source dispatch and exit behavior:
[armor_main.zig](../../src/cli/armor_main.zig), [CLI root](../../src/cli/root.zig),
and [build.zig](../../build.zig). `armor <command> --help` is the exact per-command
usage for the built revision.

## Command status and supported operations

| Command | Current syntax and behavior | Source |
|---|---|---|
| `x509` | `[-in path] [-inform pem|der] [-text] [-fingerprint] [-noout] [-outform pem|der] [-out path]`; inspect/re-encode a certificate and render SHA-256/SPKI fingerprints. | [x509_cmd.zig](../../src/cli/x509_cmd.zig) |
| `genpkey` | `-algorithm ec|ed25519 [-out path]`; generate a supported private key. | [pkey_cmd.zig](../../src/cli/pkey_cmd.zig) |
| `pkey` | `-in path [-noout]`; parse/render the supported private-key representation. | [pkey_cmd.zig](../../src/cli/pkey_cmd.zig) |
| `req` | `-key path -cn name [-dns name]... [-out path]`; generate the implemented certificate request. | [req_cmd.zig](../../src/cli/req_cmd.zig) |
| `dgst` | `[-sha256|-sha384|-sha512] [-hmac-key path] [file]`; digest defaults to SHA-256; HMAC reads its key from a file. | [dgst_cmd.zig](../../src/cli/dgst_cmd.zig) |
| `verify` | `-CAfile bundle [-name dns] [cert]`; verify the supported certificate-chain/hostname policy against explicit anchors. | [verify_cmd.zig](../../src/cli/verify_cmd.zig) |
| `rand` | `[-hex|-base64] [-out path] num`; emit 1..16 MiB of OS-seeded DRBG output. Default output is raw bytes. | [rand_cmd.zig](../../src/cli/rand_cmd.zig) |
| `ciphers` | No arguments; list toolkit cipher information. | [ciphers_cmd.zig](../../src/cli/ciphers_cmd.zig) |
| `asn1parse` | `[-in path] [-inform pem|der] [-label name]`; bounded ASN.1 inspection. | [asn1parse_cmd.zig](../../src/cli/asn1parse_cmd.zig) |
| `ocsp` | `[-in path] [-inform pem|der] [-text] [-noout] [-verify -CAfile bundle] [-serial hex] [-at epoch]` or `-fetch -cert path -issuer path [-url url] [-CAfile bundle] [-out path]`; inspect/verify a stapled response offline or fetch one online from an OCSP responder. | [ocsp_cmd.zig](../../src/cli/ocsp_cmd.zig) |
| `crl` | `[-in path] [-inform pem|der] [-text] [-noout] [-verify -CAfile bundle] [-serial hex] [-at epoch]`; inspect or authenticate a CRL and assess a serial under its freshness policy. | [crl_cmd.zig](../../src/cli/crl_cmd.zig) |
| `s_client` | `-connect host:port -CAfile bundle [-servername dns] [-name dns] [-alpn proto] [-groups list] [-require-mldsa] [-ech file] [-dc] [-brief]` connects over TLS 1.3, checks the peer and prints the negotiated session. | [s_client_cmd.zig](../../src/cli/s_client_cmd.zig) |
| `s_server` | `-accept [host:]port -cert path -key path [-groups list] [-request-client-cert] [-allow-mldsa-client-cert] [-alpn proto] [-status_file path] [-ech-config path -ech-key path] [-dc path -dc-key path]` runs a TLS 1.3 echo server. | [s_server_cmd.zig](../../src/cli/s_server_cmd.zig) |
| `enc` | `[-d] -passfile path [-in path] [-out path]`; authenticated passphrase file encryption/decryption (`ARMORENC` v1 using Argon2id + ChaCha20-Poly1305 / AES-256-GCM; passphrase from file, never argv). | [enc_cmd.zig](../../src/cli/enc_cmd.zig) |
| `ech-gen` | Generate an X25519 ECH keypair and `ECHConfigList` for `[[tls.ech_keys]]`. | [ech_gen_cmd.zig](../../src/cli/ech_gen_cmd.zig) |
| `dc` | Mint, inspect, or validate RFC 9345 delegated credentials for `s_server` or daemon use. | [dc_cmd.zig](../../src/cli/dc_cmd.zig) |

This is an implemented subset of familiar OpenSSL-style verbs (16 live verbs in
[armor_main.zig](../../src/cli/armor_main.zig)), not full argument or algorithm
parity with OpenSSL. All listed verbs are wired; `stub_cmds.stubs` in
[stub_cmds.zig](../../src/cli/stub_cmds.zig) is empty, and exit `3` remains
reserved for any future unimplemented verb.

## Practical examples

```sh
zig-out/bin/armor ciphers
zig-out/bin/armor rand -hex 32
zig-out/bin/armor dgst -sha256 artifact.bin
zig-out/bin/armor x509 -in fullchain.pem -fingerprint -noout
zig-out/bin/armor verify -CAfile ca-bundle.pem -name irc.example.net leaf.pem
```

The sample random command writes secret bytes to stdout; choose private file
handling when using generated material operationally. Never paste a generated
private key or credential into diagnostics. Certificate inspection and successful
parsing are not trust validation: `x509 -text` does not replace `verify` with
explicit anchors and the expected DNS identity.

Use `s_client`/`s_server` for standalone TLS 1.3 CLI checks alongside the
project's daemon TLS smoke harness when validating a production listener. On
stdin EOF the normal `s_client` relay sends `close_notify` before the TCP
half-close. The `-ign_eof` option waits for the peer. The `crl` command works offline.

## Hybrid key exchange and ML-DSA

Both TLS commands accept an ordered, colon-separated `-groups` list with one
to three distinct names. The default is `X25519MLKEM768:X25519:secp256r1`.
A single hybrid name excludes classical fallback. The group printed by
`s_client` comes from the completed handshake, including after a retry.

```sh
armor s_client -connect 127.0.0.1:4433 -servername localhost -CAfile ca.pem \
  -groups X25519MLKEM768 -require-mldsa -brief
```

This example needs a peer that **signs** with ML-DSA-44, -65 or -87.
`-require-mldsa` requires an X.509 leaf and a live ML-DSA CertificateVerify.
It excludes delegated credentials. An issuer may still sign that leaf with a
classical algorithm. The normal trust anchor, DNS identity and time checks apply.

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
| `0` | Command completed. Check the verb's requested mode: successful parse/print is different from requested trust verification. |
| `1` | Operational, parsing, cryptographic or verification failure. |
| `2` | Invalid/missing command usage. |
| `3` | Explicit unsupported stub. |

Use `zig build test-cli` for focused toolkit verification and the complete
[full-suite gate](../guide/testing.md) for shipping. Crypto library tests,
external TLS interoperability and daemon listener acceptance each have separate
scopes; CLI tests do not automatically certify every standards profile. See
[the crypto architecture](../architecture/crypto.md).
