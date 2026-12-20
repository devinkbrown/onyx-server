# OpenSSL ML-DSA TLS CertificateVerify public fixtures

OpenSSL: `OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)`.

This directory contains three public DER SubjectPublicKeyInfo values, twelve raw ML-DSA signatures, and one fixed public transcript. OpenSSL generated and verified each signature before deleting its disposable private key. Private keys and seeds are not present here.

The transcript bytes are the ASCII contents of `transcript.bin` with no trailing newline. The value is `Onyx Server Armor ML-DSA CertificateVerify public fixture v1`. Each signature covers the TLS 1.3 CertificateVerify input defined by [RFC 9846 §4.5.2](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.2). The input contains these fields.

- 64 bytes of `0x20`
- `TLS 1.3, client CertificateVerify` or `TLS 1.3, server CertificateVerify`
- one zero byte
- SHA-256 or SHA-384 of `transcript.bin`

OpenSSL used pure ML-DSA with an explicitly empty context (`-pkeyopt context-string:`) and `pkeyutl -sign -rawin`. The command has no `-digest` option. OpenSSL reports ML-DSA prehash mode as unsupported. The TLS transcript digest is already part of the raw CertificateVerify input.

`provenance.json` records the exact key-generation, public-key export, signing and verification command templates and the full OpenSSL version. `$PRIVATE` names the disposable private directory and `$FIXTURES` names this directory. `SHA256SUMS` covers the transcript, public keys, signatures, provenance and this README.
