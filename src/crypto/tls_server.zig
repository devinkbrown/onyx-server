// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Socketless TLS 1.3 server handshake state machine for the inbound IRC-over-TLS
//! listener. The daemon feeds raw bytes from the socket via `feed()` and writes
//! back the returned flight; once `handshakeDone()` is true it streams
//! application data through `encrypt()` / `decrypt()`.
//!
//! TLS 1.3 with X25519MLKEM768 / SecP256r1MLKEM768, X25519 or P-256 key exchange, an
//! Ed25519, ECDSA-P256, or RSA leaf certificate (CertificateVerify signed with
//! the matching TLS 1.3 scheme), and AES-128/256-GCM or ChaCha20-Poly1305.
//! Interop is pinned by loopback tests against the in-repo standards client
//! `tls_client.Client`. HelloRetryRequest (RFC 8446 §4.1.4) is supported: when a
//! ClientHello offers no key_share the server can use but does advertise a group
//! it supports, the server sends a single HRR requesting that group and folds the
//! `message_hash` synthetic (§4.4.1) into the transcript before the retry.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const zig_compat = @import("zig_compat.zig");
const tls_handshake_reassembly = @import("tls_handshake_reassembly.zig");

const kx = @import("kx.zig");
const ecdh_p256 = @import("ecdh_p256.zig");
const ecdh_p384 = @import("ecdh_p384.zig");
const hkdf = @import("hkdf_tls13.zig");
// Encrypted Client Hello (ECH, roadmap 5.1) — server acceptance. `hpke` opens the
// sealed ClientHelloInner; `ech` (ech_seal) rebuilds the HPKE `info` and computes
// the §7.2 acceptance confirmation; `ech_config` parses the server's own
// config-supplied ECHConfig(s). The client half wires the same trio (tls_client);
// reuse — do not reimplement.
const hpke = @import("hpke.zig");
const ech = @import("ech_seal.zig");
const ech_config = @import("../proto/ech_config.zig");
const X25519 = std.crypto.dh.X25519;
const tls_resumption = @import("tls_resumption.zig");
const ecdsa_p256 = @import("ecdsa_p256.zig");
const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const rsa_sign = @import("rsa_sign.zig");
const rsa_verify = @import("rsa_verify.zig");
const Sha256 = hkdf.Sha256;
const Sha384 = hkdf.Sha384;
/// Largest transcript-hash / traffic-secret length handled (SHA-384).
const max_hash_len = Sha384.hash_len;
/// ML-DSA-87 has the largest standardized signature supported by tls_mldsa.
const max_mldsa_signature_len = 4627;

/// Fail-closed caps on a client-flight handshake message's declared u24 body
/// length (hardening against buffering a hostile ~16 MiB declared length
/// before ever validating it — see `processClientFlightMessage`). Finished is
/// tens of bytes and CertificateVerify's signature is itself u16-bounded
/// (~64 KiB total), so both fit comfortably under `max_client_flight_small_len`;
/// a client Certificate carries a full chain, which needs the larger, still
/// firmly bounded `max_client_flight_cert_len` (matches the on-disk
/// multi-cert PEM bound in `daemon/tls_certs.zig`'s `max_file_bytes`).
const max_client_flight_small_len: usize = 64 * 1024;
pub const max_client_flight_cert_len: usize = 256 * 1024;
const max_pre_auth_recv_buf_bytes: usize = 96 * 1024;
const max_empty_early_records: usize = 8;

/// Fixed ceiling on bytes discarded by `skipRejectedEarlyRecords` (a rejected
/// 0-RTT offer's early data, silently dropped per RFC 8446 §4.2.10).
/// Deliberately independent of any connection's own `accepted_early_data_limit`
/// / `config.max_early_data_size` — both can be legitimately zero while still
/// needing to tolerate a real client's early-data flight — sized generously
/// above any real 0-RTT payload while still bounding a hostile peer's
/// discard channel to a small, fixed amount.
const max_rejected_early_data_bytes: u64 = 16 * 1024;

/// Fail-closed cap on how many handshake messages one post-handshake record may
/// coalesce. RFC 8446 §5.1 permits several messages per record, but a peer has
/// no legitimate reason to pack more than a couple: each KeyUpdate costs six
/// HKDF-Expand-Label derivations (three to rotate our read secret, three more
/// for the reply's write rotation) plus an AEAD-sealed reply record. A
/// KeyUpdate is five bytes on the wire, so an uncapped loop lets one maximal
/// 2^14-byte record buy ~3.2k rotations and ~85 KiB of queued egress — a ~5x
/// bandwidth amplification and an unbounded CPU multiplier from a single
/// record. Capping the count keeps the work one record can purchase bounded;
/// a peer wanting more rotations must pay a full record for each.
const max_post_handshake_msgs_per_record: usize = 8;

/// RFC 8446 §4.6.1: "Servers MUST NOT use any value greater than 604800
/// seconds (7 days)." Applied to both the advertised NewSessionTicket lifetime
/// and the acceptance window so an over-long operator config cannot keep a
/// stolen ticket (and its PSK) alive past the spec bound.
const max_ticket_lifetime_seconds: u32 = 604_800;

fn effectiveTicketLifetimeSeconds(configured: u32) u32 {
    return @min(configured, max_ticket_lifetime_seconds);
}

const HashAlg = enum { sha256, sha384 };
const tls_record = @import("tls_record.zig");
const tls_alert = @import("../proto/tls_alert.zig");
const tls_keyshare = @import("../proto/tls_keyshare.zig");
const supported_groups = @import("../proto/supported_groups.zig");
const cert_compression = @import("../proto/cert_compression.zig");
const sni = @import("../proto/sni.zig");
const tls_extension = @import("../proto/tls_extension.zig");
const tls_supported_versions = @import("../proto/tls_supported_versions.zig");
const tls_signature_scheme = @import("../proto/tls_signature_scheme.zig");
const x509_verify = @import("x509_verify.zig");
const tls_finished = @import("../proto/tls_finished.zig");
const tls_alpn = @import("../proto/tls_alpn.zig");
const tls_psk = @import("../proto/tls_psk.zig");
const tls_grease = @import("../proto/tls_grease.zig");
const tls_session_ticket = @import("../proto/tls_session_ticket.zig");
const delegated_credential = @import("../proto/delegated_credential.zig");
const x509 = @import("x509.zig");
const tls_local_issuer = @import("tls_local_issuer.zig");

const Ed25519 = std.crypto.sign.Ed25519;
const Aes128Gcm = std.crypto.aead.aes_gcm.Aes128Gcm;
const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const MlKem512 = std.crypto.kem.ml_kem.MLKem512;
const MlKem768 = std.crypto.kem.ml_kem.MLKem768;
const MlKem1024 = std.crypto.kem.ml_kem.MLKem1024;

// ── RFC 10024 ML-KEM hybrid & draft-ietf-tls-mlkem wire sizes ──────────────
const mlkem512_ek_len = MlKem512.PublicKey.encoded_length; // 800
const mlkem512_ct_len = MlKem512.ciphertext_length; // 768
const mlkem_ek_len = MlKem768.PublicKey.encoded_length; // 1184 — client encapsulation key
const mlkem_ct_len = MlKem768.ciphertext_length; // 1088 — server ciphertext
const mlkem1024_ek_len = MlKem1024.PublicKey.encoded_length; // 1568
const mlkem1024_ct_len = MlKem1024.ciphertext_length; // 1568
const x25519_pub_len = kx.X25519Kx.public_len; // 32
const hybrid_client_share_len = mlkem_ek_len + x25519_pub_len; // 1216
const hybrid_server_share_len = mlkem_ct_len + x25519_pub_len; // 1120
const p256_hybrid_client_share_len = ecdh_p256.public_length + mlkem_ek_len; // 1249
const p256_hybrid_server_share_len = ecdh_p256.public_length + mlkem_ct_len; // 1153
const p384_hybrid_client_share_len = ecdh_p384.public_length + mlkem1024_ek_len; // 1665
const p384_hybrid_server_share_len = ecdh_p384.public_length + mlkem1024_ct_len; // 1665
const max_hybrid_server_share_len = p384_hybrid_server_share_len;

/// The RFC 8879 CompressedCertificate body adds eight bytes to the compressed
/// payload: algorithm (u16), uncompressed length (u24), and vector length (u24).
/// Use compression only when the complete serialized handshake body fits the
/// receive bomb cap and the wire message is strictly smaller.
fn shouldCompressCertificate(body_len: usize, compressed_len: usize) bool {
    return body_len <= cert_compression.max_uncompressed_len and
        compressed_len != 0 and
        compressed_len < (body_len -| 8);
}

/// The two RFC 9849 HPKE AEADs supported by this build. A union keeps the
/// retained HRR context tied to the suite named by ClientHelloOuter1.
const EchReceiverContext = union(enum) {
    chacha20_poly1305: hpke.ChaCha20Poly1305.Context,
    aes128_gcm: hpke.Aes128Gcm.Context,
    any: hpke.AnyContext,

    fn open(self: *EchReceiverContext, allocator: Allocator, aad: []const u8, payload: []const u8) (Allocator.Error || hpke.Error)!hpke.Plaintext {
        return switch (self.*) {
            .chacha20_poly1305 => |*ctx| ctx.open(allocator, aad, payload),
            .aes128_gcm => |*ctx| ctx.open(allocator, aad, payload),
            .any => |*ctx| ctx.open(allocator, aad, payload),
        };
    }

    fn wipe(self: *EchReceiverContext) void {
        switch (self.*) {
            .chacha20_poly1305 => |*ctx| ctx.wipe(),
            .aes128_gcm => |*ctx| ctx.wipe(),
            .any => |*ctx| ctx.wipe(),
        }
    }
};

/// Result of the TLS 1.3 (EC)DHE / hybrid / ML-KEM key exchange: 32 bytes
/// for classical or standalone ML-KEM, 64 bytes for ML-KEM-768 hybrids, or
/// 80 bytes for SecP384r1MLKEM1024.
const KexShared = struct { buf: [80]u8 = undefined, len: usize = 0 };

/// Outcome of parsing a ClientHello: either we hold a usable (EC)DHE secret and
/// build the server flight, or the client offered no key_share we can use and we
/// must send a HelloRetryRequest asking it to retry with `retry` (RFC 8446 §4.1.4).
const ClientHelloOutcome = union(enum) {
    proceed: KexShared,
    retry: tls_keyshare.NamedGroup,
};

/// RFC 8446 §4.1.3: the special ServerHello.random marking a message as a
/// HelloRetryRequest — SHA-256 of the ASCII string "HelloRetryRequest".
const hello_retry_request_random = [_]u8{
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
    0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
    0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
};

pub const Error = error{
    BadState,
    BadRecord,
    RecordAuthenticationFailed,
    TlsAlert,
    /// A local cryptographic provider or system entropy failure.
    InternalError,
    BadHandshake,
    UnsupportedGroup,
    UnsupportedCipherSuite,
    ProtocolVersion,
    MissingExtension,
    FinishedMismatch,
    NoCertificate,
    NoSigningKey,
    LeafKeyMismatch,
    /// RFC 8446 §4.2.3 / §4.4.2.2 (opt-in `enforce_cert_signature_algorithms`):
    /// the configured chain's certificate signatures use an algorithm the client
    /// did not advertise, and no conforming chain is available ⇒ handshake_failure.
    NoCompatibleCertificate,
    /// RFC 9345: a configured `delegated_credential` did not parse, or its
    /// leaf-signature `algorithm` does not correspond to the default leaf key.
    BadDelegatedCredential,
    /// A configured `ech_keys` entry is malformed, advertises an unsupported HPKE
    /// suite, or its private key does not match the ECHConfig public key. Raised
    /// only at `init` (fail-fast) — a bad ECH extension on the wire never errors.
    BadEchConfig,
    /// draft-ietf-tls-esni §7.1.1: ECH was accepted on ClientHello1 and a
    /// HelloRetryRequest sent, but ClientHelloOuter2's `encrypted_client_hello`
    /// changed `config_id` or `cipher_suite`, carried a non-empty `enc`, or
    /// was not an outer ECH extension; or the decrypted ClientHelloInner2
    /// changed the random. Fatal `illegal_parameter`.
    EchHrrMismatch,
    /// draft-ietf-tls-esni §7.1.1: ClientHelloOuter2's ECH payload did not open
    /// under the HPKE context retained from ClientHello1 (sequence number 1).
    /// Fatal `decrypt_error`. (A missing ECH extension in ClientHelloOuter2 is
    /// `MissingExtension` / `missing_extension`.)
    EchDecryptError,
    /// `Config.groups` is empty, names a group this engine cannot negotiate, or
    /// lists a group twice. Raised only at `init` (see `validateGroups`).
    BadGroupConfig,
    /// A handshake message arrived that is not permitted in the current state,
    /// or handshake bytes followed a message that ends a key epoch (RFC 8446
    /// §5.1, RFC 5246 §7.4). Fatal `unexpected_message`.
    UnexpectedMessage,
    /// A syntactically valid field carries a value the protocol forbids, e.g. a
    /// TLS 1.3 compression list other than `[0]` (RFC 8446 §4.1.2), a
    /// `pre_shared_key` that is not the last extension or whose identity and
    /// binder counts differ (§4.2.11). Fatal `illegal_parameter`.
    IllegalParameter,
    /// RFC 8446 §4.2.3 / §4.4.3 (RFC 5246 §7.4.1.4.1 for TLS 1.2): none of the
    /// client's `signature_algorithms` can be produced with the certificate's
    /// key. Fatal `handshake_failure`.
    NoCommonSignatureAlgorithms,
    /// RFC 7301 §3.2: the server has ALPN configured, the client offered ALPN,
    /// and the lists share no protocol. Fatal `no_application_protocol`.
    NoApplicationProtocol,
    /// RFC 8446 §4.2.11: the binder for the selected PSK identity has the wrong
    /// length or does not verify. Fatal `decrypt_error`.
    PskBinderMismatch,
} || Allocator.Error || tls_record.Error || hkdf.Error ||
    tls_extension.Error || tls_alpn.Error || tls_keyshare.Error || tls_supported_versions.Error ||
    tls_signature_scheme.Error || tls_psk.Error || tls_session_ticket.EncodeError ||
    tls_resumption.Error || cert_compression.Error;

/// Process-wide 0-RTT binder ring used when `Config.replay_guard` is null.
/// A second copy of an accepted early-data flight is refused in this process
/// even if the caller installed no guard. Missing freshness evidence refuses
/// early data before this ring is consulted. 1-RTT resumption does not consult it.
var builtin_0rtt_replay: tls_resumption.ReplayGuard = .{};

pub const Config = struct {
    /// Negotiated maximum authenticated TLSInnerPlaintext, including type and padding.
    receive_record_size_limit: u16 = tls_record.record_size_limit_max,
    /// DER certificates, leaf first. The leaf SPKI must match the configured
    /// signing key used for CertificateVerify.
    cert_chain: []const []const u8,
    /// Ed25519 key pair whose public key is the leaf certificate's SPKI; signs
    /// CertificateVerify with the `ed25519` scheme. This remains optional only
    /// so ECDSA-only configs can omit it; existing `.signing_key = kp` callers
    /// still coerce to `?Ed25519.KeyPair`.
    signing_key: ?Ed25519.KeyPair = null,
    /// ECDSA-P256 key pair whose public key is the leaf certificate's SPKI;
    /// signs CertificateVerify with `ecdsa_secp256r1_sha256`. When set, this
    /// takes precedence over `signing_key`.
    ecdsa_p256_signing_key: ?ecdsa_p256.KeyPair = null,
    /// RSA private key whose public key is the leaf certificate's SPKI; signs
    /// CertificateVerify with the first of `rsa_pss_rsae_sha256/384/512` the
    /// client's signature_algorithms offers (RFC 8446 §4.4.3). When set, this
    /// takes precedence over the Ed25519 and ECDSA signing keys.
    rsa_signing_key: ?rsa_sign.PrivateKey = null,
    /// ML-DSA-44/65/87 seed-only signing key whose public key is the leaf
    /// certificate's RFC 9881 SPKI.
    mldsa_signing_key: ?tls_mldsa_sign.SigningKey = null,
    /// RFC 10073 composite ML-DSA signing key whose public key matches the leaf
    /// certificate's composite SPKI.
    composite_signing_key: ?composite_mldsa.SigningKey = null,
    /// Optional secondary post-quantum ML-DSA certificate chain and signing key
    /// paired with a classical default credential. Selected per ClientHello1
    /// according to `signature_algorithms` and `prefer_pq_cert`, and pinned
    /// across HRR.
    pq_cert_chain: []const []const u8 = &.{},
    pq_signing_key: ?tls_mldsa_sign.SigningKey = null,
    prefer_pq_cert: bool = true,
    /// ALPN protocols the server is willing to select, in preference order.
    /// Empty disables ALPN negotiation.
    alpn_protocols: []const []const u8 = &.{},
    /// RFC 7301 §3.2 requires no_application_protocol when both sides
    /// enable ALPN but their lists are disjoint. A client omitting ALPN may
    /// still connect. Set false only for explicit legacy compatibility.
    alpn_mismatch_fatal: bool = true,
    /// Mutual TLS: when true the server sends a CertificateRequest and verifies
    /// the client's Certificate + CertificateVerify. CertFP pins by fingerprint,
    /// so any presented X.509 leaf or negotiated raw SPKI is accepted once its
    /// possession proof verifies — there is no CA-chain requirement. A client
    /// that declines (empty Certificate) still completes; `clientCertDer()` stays
    /// null. Default false is fully backward-compatible (no CertificateRequest).
    request_client_cert: bool = false,
    /// Also accept ML-DSA X.509 client possession proofs in CertificateRequest.
    /// Client certificates remain optional. The application owns CertFP trust.
    allow_mldsa_client_cert: bool = false,
    /// Enable one post-handshake NewSessionTicket after the client Finished.
    /// The default is false so existing full handshakes remain byte-for-byte
    /// unchanged unless the caller opts into resumption.
    enable_session_tickets: bool = false,
    /// RFC 8879: when true, and a client offers `compress_certificate` with an
    /// algorithm we can produce (zlib), the Certificate message is sent as a
    /// zlib-compressed `CompressedCertificate` — but only when that actually
    /// shrinks it. Default false ⇒ the handshake stays byte-for-byte identical
    /// until opted in, and even then only clients that advertised support (and
    /// therefore can decode it) ever receive the compressed form.
    enable_cert_compression: bool = false,
    /// RFC 8446 §4.2.3 / §4.4.2.2: when true, the server refuses to present an
    /// X.509 chain whose (non-self-signed) certificate signatures use an
    /// algorithm the client did not advertise, aborting with `handshake_failure`.
    /// The effective set is the client's `signature_algorithms_cert` if present,
    /// else its `signature_algorithms` (the compliant fallback). Self-signed /
    /// trust-anchor certificates are exempt (§4.2.3 — their signatures are never
    /// validated). Default false ⇒ this check never runs, the wire is
    /// byte-identical, and the existing `signature_algorithms` (CertificateVerify)
    /// enforcement is untouched. This is stricter than the RFC's SHOULD-send-anyway
    /// fallback (§4.4.2.2) by deliberate operator opt-in: Onyx Server presents one chain
    /// per name, so refusing a chain the client declared it cannot validate is the
    /// safe choice for a server that opts into strict certificate-algorithm policy.
    enforce_cert_signature_algorithms: bool = false,
    /// Optional reusable ticket key. When omitted, `Server.init` generates a
    /// fresh per-server key; callers can retrieve it with `ticketKey()`.
    ticket_key: ?tls_resumption.TicketKey = null,
    /// Optional PREVIOUS ticket key retained across a rotation. New tickets are
    /// always sealed with `ticket_key`; on open, a ticket that fails under the
    /// current key is retried under this one, so rotating the key (set
    /// `previous_ticket_key` = the old `ticket_key`, install a new `ticket_key`)
    /// does not drop tickets still in flight. Mirrors cloak `previous_secret`.
    previous_ticket_key: ?tls_resumption.TicketKey = null,
    /// A DER-encoded OCSPResponse to staple in the leaf CertificateEntry when the
    /// client offers status_request (RFC 6066 / RFC 8446 §4.4.2.1). Empty = no
    /// staple (the CertificateEntry stays byte-identical to the unstapled wire).
    ocsp_staple: []const u8 = &.{},
    /// Lifetime advertised in NewSessionTicket.
    ticket_lifetime_seconds: u32 = 86_400,
    /// Maximum TLS 1.3 early data bytes advertised in NewSessionTicket and
    /// sealed into the local ticket. Zero disables 0-RTT acceptance.
    max_early_data_size: u32 = 0,
    /// Current wall-clock time (Unix seconds), supplied by the caller (this pure
    /// engine takes no clock). When set, it stamps issued NewSessionTickets and
    /// enforces the ticket lifetime on resumption (expired/future tickets are
    /// rejected, falling back to a full handshake). When null, 1-RTT retains
    /// its compatibility policy without lifetime enforcement, but 0-RTT is
    /// always refused because freshness cannot be established.
    now_unix_seconds: ?i64 = null,
    /// Shared 0-RTT anti-replay guard. When set, accepted early data is gated on
    /// this guard (a replayed PSK binder still resumes via 1-RTT). The caller
    /// owns it. When null, the process-wide binder ring records the same way.
    replay_guard: ?*tls_resumption.ReplayGuard = null,
    /// RFC 8446 §8.2–8.3 0-RTT freshness-window tolerance, in milliseconds. On a
    /// 0-RTT attempt the server un-obfuscates the client's `obfuscated_ticket_age`
    /// with the ticket's sealed `ticket_age_add` and compares it against its own
    /// measured elapsed time since the ticket was issued; if the two differ by
    /// more than this many ms in EITHER direction, early_data is refused (the
    /// handshake still resumes at 1-RTT). This is the multi-node age-window replay
    /// defense the single-process binder ring cannot provide. The check runs only
    /// when a clock (`now_unix_seconds`) is set and the ticket carries its issue
    /// time, age_add, and sealed lifetime. Missing evidence refuses 0-RTT;
    /// 1-RTT keeps the separate lifetime policy. The default 10 s absorbs skew
    /// and RTT.
    early_data_age_skew_ms: u32 = 10_000,
    /// SNI-based additional certificates (RFC 6066). When a ClientHello's
    /// `server_name` matches an entry, the server presents that entry's chain and
    /// signs CertificateVerify with its key (and staples its OCSP response)
    /// instead of the default top-level cert. First match wins; an absent or
    /// unmatched SNI falls back to the default cert. Empty ⇒ SNI is not consulted
    /// and the handshake is byte-identical to before.
    sni_certs: []const SniCert = &.{},
    /// RFC 7250: when true, and a client offers `server_certificate_type`
    /// including RawPublicKey, the server negotiates RawPublicKey — it echoes the
    /// selection in EncryptedExtensions and sends a Certificate message whose one
    /// CertificateEntry `cert_data` is the active leaf's bare SubjectPublicKeyInfo
    /// (no chain, no CA path). CertificateVerify is still signed with the same
    /// leaf key, so a client that has pinned/TOFU'd the key verifies possession.
    /// A client that does not offer the extension (or this flag off) gets the
    /// classic X.509 chain, byte-identical to before. When mutual TLS is enabled,
    /// this also lets the server select RawPublicKey for the CLIENT certificate
    /// via CertificateRequest's `client_certificate_type` extension, but only
    /// when the client offered it. Default false ⇒ neither extension is
    /// negotiated.
    enable_raw_public_key: bool = false,
    /// RFC 9345 delegated credential: a pre-minted DC the server presents to a
    /// client that offers the `delegated_credential` extension AND accepts the
    /// DC's `dc_cert_verify_algorithm`. The DC is bound to the DEFAULT
    /// `cert_chain[0]` leaf key (which must carry the DelegationUsage extension);
    /// it is NOT presented for an SNI-selected certificate (an SNI entry carries
    /// its own optional `SniCert.delegated_credential`). When presented, the
    /// leaf CertificateEntry carries the DC and CertificateVerify is signed with
    /// the DC's private key (not the leaf key). Null (default) ⇒ the handshake is
    /// byte-identical to a non-DC server; even when set, a client that does not
    /// offer the extension (or does not accept the DC's scheme) sees the normal
    /// leaf-key path. DC issuance/rotation is a deployment concern (a follow-up
    /// tool mints `wire` + `private_key`); this engine consumes a ready DC.
    delegated_credential: ?DelegatedCredential = null,
    /// Encrypted Client Hello (ECH, draft-ietf-tls-esni, roadmap 5.1). The ECH
    /// private key(s) matching the ECHConfig(s) the deployment publishes out of
    /// band (config file / DNS HTTPS RR — this engine never fetches). When a
    /// ClientHello carries an `encrypted_client_hello` extension whose config_id
    /// and HPKE suite match an entry here, the server HPKE-opens the sealed
    /// ClientHelloInner, continues the handshake against it (the real SNI), and
    /// stamps the §7.2 acceptance confirmation into ServerHello.random. Empty (the
    /// default) ⇒ ECH is not accepted and the wire is byte-identical to before:
    /// any ECH extension is ignored and the handshake proceeds with the
    /// ClientHelloOuter (public_name), fail-safe. Validated at `init`.
    ech_keys: []const EchKey = &.{},
    /// draft-ietf-tls-esni §7.1 `retry_configs`: the current published
    /// ECHConfigList to hand a client whose ECH we could not decrypt, so it can
    /// recover from a stale config on its next connection. Delivered in
    /// EncryptedExtensions (authenticated by the public_name certificate) whenever
    /// ECH keys are configured AND this handshake did not accept ECH. When empty
    /// (the default) NO retry_configs is emitted, so a server with `ech_keys` but
    /// no explicit retry list stays byte-identical to the pre-feature wire. Set it
    /// to the same ECHConfigList published in DNS (typically one `ech_keys` entry's
    /// `.config`). BORROWED; must outlive the `Server`.
    ech_retry_config_list: []const u8 = &.{},
    /// TLS 1.3 key-exchange groups this server will negotiate, most preferred
    /// first (RFC 8446 §4.2.7). Used for BOTH the key_share choice (the first
    /// listed group the client sent a share for wins) and the group a
    /// HelloRetryRequest asks for (the first listed group the client named in
    /// supported_groups). Only `x25519mlkem768`, `secp256r1mlkem768`, `x25519`
    /// and `secp256r1` are implemented; `init` rejects an empty list, any other group, and
    /// duplicates (`error.BadGroupConfig`). See `validateGroups`. BORROWED;
    /// must outlive the `Server`.
    groups: []const supported_groups.NamedGroup = &default_groups,
};

// Keep the existing server API for config loaders and embedders.
const tls_mldsa = @import("tls_mldsa.zig");
const tls_mldsa_sign = @import("tls_mldsa_sign.zig");
const composite_mldsa = @import("composite_mldsa.zig");
const tls_policy = @import("tls.zig");
const armor_tls_v2_enabled = @hasDecl(@import("root"), "ArmorTlsV2ServerIdentity");
const ArmorTlsV2ServerIdentity = if (armor_tls_v2_enabled)
    @import("root").ArmorTlsV2ServerIdentity
else
    void;
const armor_tls_v2_has_select_offered = if (armor_tls_v2_enabled)
    @hasDecl(ArmorTlsV2ServerIdentity, "selectOffered")
else
    false;
const V2PublicKey = union(enum) {
    mldsa: tls_mldsa.KeyView,
    ed25519: Ed25519.PublicKey,

    fn verify(self: V2PublicKey, scheme: tls_signature_scheme.SignatureScheme, input: []const u8, signature: []const u8) error{ UnsupportedSignatureScheme, BadSignature }!void {
        switch (self) {
            .mldsa => |key| try key.verify(scheme, input, signature),
            .ed25519 => |key| {
                if (scheme != .ed25519) return error.UnsupportedSignatureScheme;
                if (signature.len != Ed25519.Signature.encoded_length) return error.BadSignature;
                var bytes: [Ed25519.Signature.encoded_length]u8 = undefined;
                @memcpy(&bytes, signature[0..Ed25519.Signature.encoded_length]);
                Ed25519.Signature.fromBytes(bytes).verify(input, key) catch return error.BadSignature;
            },
        }
    }
};
const V2Selection = struct {
    chain: []const []const u8,
    scheme: tls_signature_scheme.SignatureScheme,
    key: V2PublicKey,
    cert_sha256: [32]u8,
    issuer_sha256: [32]u8,
    issuer_signature_scheme: tls_signature_scheme.SignatureScheme,
};
pub const default_groups = tls_policy.default_groups;
pub const validateGroups = tls_policy.validateGroups;
pub const groupFromName = tls_policy.groupFromName;

/// A pre-minted RFC 9345 delegated credential the server may present. All parts
/// are produced offline: the caller signs `wire` with the DEFAULT leaf key and
/// holds `private_key`. The server never re-signs the DC — it copies `wire` into
/// the leaf CertificateEntry and signs only its own CertificateVerify (with
/// `private_key`). Both `wire` and `private_key` are BORROWED (caller-owned),
/// with the same lifetime contract as `Config.cert_chain` / `Config.signing_key`:
/// they must outlive the `Server`. `Server.init` validates that `wire` parses and
/// that its `dc_cert_verify_algorithm` matches `private_key`'s kind.
pub const DelegatedCredential = struct {
    /// The full `DelegatedCredential` wire structure (RFC 9345 §4): the
    /// Credential (valid_time ‖ dc_cert_verify_algorithm ‖ SPKI) followed by the
    /// leaf-signature `algorithm` and the leaf-key signature. Copied verbatim
    /// into the leaf CertificateEntry's extensions when presented.
    wire: []const u8,
    /// The DC's private key — signs CertificateVerify with the scheme named by
    /// the DC's `dc_cert_verify_algorithm` instead of the leaf key. Its kind
    /// MUST match that scheme (checked at init); its public key MUST be the SPKI
    /// embedded in `wire` (the caller's responsibility — a mismatch merely makes
    /// the client reject CertificateVerify, exactly as a wrong leaf key would).
    private_key: SigningKey,
};

/// One server-side ECH key: the published ECHConfig plus its HPKE recipient
/// private key (see `Config.ech_keys`). Both fields are BORROWED and must outlive
/// the `Server`; `private_key` is secret material whose zeroization the caller
/// owns.
pub const EchKey = struct {
    /// A single-entry `ECHConfigList` (2-byte length prefix + one version-`0xfe0d`
    /// `ECHConfig`) — the exact bytes advertised to clients. HPKE's `info` folds
    /// the serialized `ECHConfig` in verbatim, so this must be the canonical
    /// published form, not a re-encoded copy.
    config: []const u8,
    /// HPKE (X25519) recipient private key, 32 bytes, whose public key equals the
    /// `public_key` in `config`. Verified at `init`.
    private_key: [hpke.secret_key_len]u8 = @splat(0),
    /// Optional extended private key slice for PQ KEMs (e.g. 64-byte ML-KEM-768
    /// seed for `0x0041`, or 32-byte X-Wing seed for `0x647a`). When null,
    /// `private_key` is used. Borrowed; caller owns zeroization.
    private_key_ext: ?[]const u8 = null,

    pub fn privateKeySlice(self: *const EchKey) []const u8 {
        return self.private_key_ext orelse &self.private_key;
    }
};

/// One SNI-selectable certificate (see `Config.sni_certs`). The signing-key
/// precedence mirrors the top-level Config: rsa › ecdsa_p256 › ed25519.
pub const SniCert = struct {
    /// Host names this entry answers to, matched case-insensitively. A leading
    /// `*.` wildcard matches exactly one left-most label (RFC 6125 §6.4.3).
    /// An empty list never matches.
    server_names: []const []const u8,
    /// DER certificates, leaf first (same shape as `Config.cert_chain`).
    cert_chain: []const []const u8,
    signing_key: ?Ed25519.KeyPair = null,
    ecdsa_p256_signing_key: ?ecdsa_p256.KeyPair = null,
    rsa_signing_key: ?rsa_sign.PrivateKey = null,
    mldsa_signing_key: ?tls_mldsa_sign.SigningKey = null,
    /// Optional DER OCSPResponse to staple for this cert (like `Config.ocsp_staple`).
    ocsp_staple: []const u8 = &.{},
    /// Optional RFC 9345 delegated credential bound to THIS entry's
    /// `cert_chain[0]` leaf key (same contract as `Config.delegated_credential`,
    /// validated at init against this entry's signing key). Presented only when
    /// this entry is the SNI-selected certificate and the client's
    /// `delegated_credential` extension accepts its scheme. Null (default) ⇒
    /// this entry never presents a DC (the pre-existing behaviour).
    delegated_credential: ?DelegatedCredential = null,
};

pub const SigningKey = union(enum) {
    ed25519: Ed25519.KeyPair,
    ecdsa_p256: ecdsa_p256.KeyPair,
    rsa: rsa_sign.PrivateKey,
    mldsa: tls_mldsa_sign.SigningKey,
    composite: composite_mldsa.SigningKey,
};

pub const FeedResult = union(enum) {
    need_more,
    bytes_to_send: []u8,
};

/// TLS Alert level (RFC 8446 §6). TLS 1.3 treats every alert this daemon sends as
/// fatal (a `warning` alert other than close_notify is not used).
pub const AlertLevel = enum(u8) { warning = 1, fatal = 2 };

/// The subset of RFC 8446 §6 AlertDescription codes this server maps handshake
/// errors to. Non-exhaustive: only the codes we actually emit are named.
pub const AlertDescription = enum(u8) {
    close_notify = 0,
    unexpected_message = 10,
    bad_record_mac = 20,
    record_overflow = 22,
    illegal_parameter = 47,
    handshake_failure = 40,
    decode_error = 50,
    decrypt_error = 51,
    protocol_version = 70,
    internal_error = 80,
    inappropriate_fallback = 86,
    missing_extension = 109,
    no_application_protocol = 120,
    _,
};

/// Map a handshake-processing error to the fatal alert a peer should receive
/// (RFC 8446 §6), or null when no alert should be sent (`OutOfMemory` — we can't
/// allocate a record anyway). Accepts `anyerror` so the daemon can pass the
/// merged `TlsConn` error set without coupling to it.
pub fn alertDescriptionForError(err: anyerror) ?AlertDescription {
    return switch (err) {
        error.OutOfMemory, error.TlsAlert => null,
        error.ProtocolVersion => .protocol_version,
        error.RecordAuthenticationFailed, error.AeadAuthFailed => .bad_record_mac,
        error.RecordOverflow, error.CiphertextTooLong => .record_overflow,
        error.InvalidRecordSizeLimit => .illegal_parameter,
        error.MissingExtension => .missing_extension,
        error.UnsupportedGroup, error.UnsupportedCipherSuite => .handshake_failure,
        // RFC 8446 §4.2.3: opt-in cert-chain algorithm policy refused the chain.
        error.NoCompatibleCertificate => .handshake_failure,
        // RFC 7627: the hardened 1.2 profile refuses a non-EMS handshake.
        error.EmsRequired => .handshake_failure,
        // RFC 7507: TLS_FALLBACK_SCSV offered below our highest version.
        error.InappropriateFallback => .inappropriate_fallback,
        error.FinishedMismatch => .decrypt_error, // (post-ServerHello ⇒ sent encrypted, see takeAlert)
        // draft-ietf-tls-esni §7.1.1: ECH after HelloRetryRequest.
        error.EchHrrMismatch => .illegal_parameter,
        error.EchDecryptError => .decrypt_error,
        // draft-ietf-tls-esni §6.1: an inconsistent ECH acceptance signal.
        error.EchInconsistent => .illegal_parameter,
        // RFC 8446 §5.1 / RFC 5246 §7.4: message not allowed in this state.
        error.UnexpectedMessage => .unexpected_message,
        error.IllegalParameter => .illegal_parameter,
        // RFC 8446 §4.4.3 / RFC 5246 §7.4.1.4.1: no usable signature scheme.
        error.NoCommonSignatureAlgorithms => .handshake_failure,
        // RFC 7301 §3.2.
        error.NoApplicationProtocol => .no_application_protocol,
        // RFC 8446 §4.2.11: the selected PSK's binder did not validate.
        error.PskBinderMismatch => .decrypt_error,
        error.NoCertificate, error.NoSigningKey, error.LeafKeyMismatch => .internal_error,
        error.InternalError => .internal_error,
        // Malformed handshake bytes or a wrong first-record content type: the peer
        // sent something we couldn't decode.
        error.BadHandshake, error.BadRecord, error.BadRecordHeader => .decode_error,
        // Any other parse/negotiation failure: a generic fatal handshake_failure.
        else => .handshake_failure,
    };
}

/// RFC 8446 §4.2.3: return true iff every non-self-signed certificate in `chain`
/// is signed with an algorithm named by the `effective` SignatureSchemeList body
/// (the client's `signature_algorithms_cert`, or `signature_algorithms` as the
/// compliant fallback). Self-signed / trust-anchor certificates are exempt (their
/// signatures are never validated). A certificate whose signatureAlgorithm this
/// stack cannot classify as a TLS SignatureScheme is treated as NON-conforming
/// (fail-closed: never admit a chain signed with an algorithm we cannot name).
fn certChainConformsToSchemes(chain: []const []const u8, effective: []const u8) bool {
    for (chain, 0..) |der, i| {
        const issuer = if (i + 1 < chain.len) chain[i + 1] else null;
        const signature = x509_verify.classifyCertificateSignature(der, issuer) catch return false;
        if (signature.scheme) |scheme| {
            if (tls_signature_scheme.offers(effective, tls_signature_scheme.SignatureScheme.fromInt(scheme))) continue;
        }
        // A rollover certificate can have equal issuer and subject names
        // without being self-signed. Verify the exemption before using it.
        x509_verify.verifySelfSigned(der) catch return false;
    }
    return true;
}

/// Encode a fatal-alert PLAINTEXT record (content_type 21) for `err`, or null
/// when no alert should be sent. Plaintext is correct only before the ServerHello
/// (no handshake keys yet); post-ServerHello alerts must be encrypted (see
/// `Server.takeAlert`). Caller owns the returned buffer.
pub fn alertRecordForError(allocator: Allocator, err: anyerror) ?[]u8 {
    const desc = alertDescriptionForError(err) orelse return null;
    const body = [_]u8{ @backingInt(AlertLevel.fatal), @backingInt(desc) };
    return writePlainRecord(allocator, .alert, &body) catch null;
}

/// Encode a fatal-alert ENCRYPTED record for `err` (RFC 8446 §6), or null when
/// no alert should be sent. The alert travels as a TLSInnerPlaintext with inner
/// content_type `alert` (21) sealed under `keys`/`seq`, so the record's OUTER
/// content_type on the wire is application_data (23). Correct only AFTER the
/// ServerHello, when handshake/application keys exist. The caller MUST pass the
/// connection's currently-active server write keys + the next-unused write seq
/// for its state and must not reuse `seq` afterward (see `Server.takeAlert`).
/// Caller owns the returned buffer.
fn alertRecordEncrypted(
    allocator: Allocator,
    err: anyerror,
    suite: CipherSuite,
    keys: *const TrafficKeys,
    seq: u64,
) ?[]u8 {
    const desc = alertDescriptionForError(err) orelse return null;
    const body = [_]u8{ @backingInt(AlertLevel.fatal), @backingInt(desc) };
    return sealRecordAlloc(allocator, suite, keys, seq, .alert, &body) catch null;
}

const CipherSuite = enum(u16) {
    tls_aes_128_gcm_sha256 = 0x1301,
    tls_aes_256_gcm_sha384 = 0x1302,
    tls_chacha20_poly1305_sha256 = 0x1303,

    fn fromWire(v: u16) Error!CipherSuite {
        return switch (v) {
            0x1301 => .tls_aes_128_gcm_sha256,
            0x1302 => .tls_aes_256_gcm_sha384,
            0x1303 => .tls_chacha20_poly1305_sha256,
            else => error.UnsupportedCipherSuite,
        };
    }

    fn keyLen(self: CipherSuite) usize {
        return switch (self) {
            .tls_aes_128_gcm_sha256 => Aes128Gcm.key_length,
            .tls_aes_256_gcm_sha384 => Aes256Gcm.key_length,
            .tls_chacha20_poly1305_sha256 => ChaCha20Poly1305.key_length,
        };
    }

    fn tagLen(self: CipherSuite) usize {
        return switch (self) {
            .tls_aes_128_gcm_sha256 => Aes128Gcm.tag_length,
            .tls_aes_256_gcm_sha384 => Aes256Gcm.tag_length,
            .tls_chacha20_poly1305_sha256 => ChaCha20Poly1305.tag_length,
        };
    }

    fn hashAlg(self: CipherSuite) HashAlg {
        return switch (self) {
            .tls_aes_256_gcm_sha384 => .sha384,
            else => .sha256,
        };
    }

    fn hashLen(self: CipherSuite) usize {
        return switch (self.hashAlg()) {
            .sha256 => Sha256.hash_len,
            .sha384 => Sha384.hash_len,
        };
    }

    /// IANA registry name of the suite (static string, e.g.
    /// "TLS_AES_128_GCM_SHA256") — surfaced to users in WHOIS 671.
    fn name(self: CipherSuite) []const u8 {
        return switch (self) {
            .tls_aes_128_gcm_sha256 => "TLS_AES_128_GCM_SHA256",
            .tls_aes_256_gcm_sha384 => "TLS_AES_256_GCM_SHA384",
            .tls_chacha20_poly1305_sha256 => "TLS_CHACHA20_POLY1305_SHA256",
        };
    }
};

const State = enum {
    idle,
    wait_client_hello,
    // After a HelloRetryRequest: await the client's second ClientHello, which
    // must carry a key_share for the group we requested (RFC 8446 §4.1.4).
    wait_second_client_hello,
    // mTLS: the client's final flight is Certificate -> CertificateVerify ->
    // Finished. Without mTLS the server jumps straight to wait_client_finished.
    wait_client_cert,
    wait_client_cert_verify,
    wait_client_finished,
    connected,
};

const TrafficKeys = struct {
    key: [ChaCha20Poly1305.key_length]u8 = @splat(0),
    iv: tls_record.Nonce96 = @splat(0),

    fn wipe(self: *TrafficKeys) void {
        secureZero(&self.key);
        secureZero(&self.iv);
    }
};

pub const Server = struct {
    allocator: Allocator,
    config: Config,
    state: State = .idle,
    ticket_key: tls_resumption.TicketKey,

    x25519_pair: kx.X25519Kx.KeyPair,
    p256_pair: ecdh_p256.KeyPair,
    p384_pair: ?ecdh_p384.KeyPair = null,
    /// Group selected from the client's key_share, by `Config.groups` order
    /// (default: X25519MLKEM768, then X25519, then secp256r1).
    selected_group: tls_keyshare.NamedGroup = .x25519,
    /// Hybrid reply share scratch space for either RFC 10024 group. X25519MLKEM768
    /// uses the first 1120 bytes (ML-KEM ciphertext || X25519 point); the
    /// opt-in SecP256r1MLKEM768 group uses all 1153 bytes (P-256 point || ML-KEM
    /// ciphertext). Only one group is selected per handshake.
    hybrid_keyshare: [max_hybrid_server_share_len]u8 = undefined,
    /// HelloRetryRequest state (RFC 8446 §4.1.4). `hrr_sent` guards against
    /// issuing more than one HRR and selects the `message_hash` transcript path;
    /// `hrr_group` is the group we asked the client to retry with — the second
    /// ClientHello's key_share must supply exactly that group; `hrr_suite` is the
    /// suite committed in the HRR, which ClientHello2 must not change.
    hrr_sent: bool = false,
    hrr_group: tls_keyshare.NamedGroup = .x25519,
    hrr_suite: ?CipherSuite = null,
    selected_suite: ?CipherSuite = null,
    selected_alpn: ?[]const u8 = null,
    /// Hot-restored ALPN owns its lifetime independently of successor config.
    owned_selected_alpn: ?[]u8 = null,
    resumed: bool = false,
    early_data_offered: bool = false,
    early_data_accepted: bool = false,
    early_data_done: bool = false,
    accepted_early_data_limit: u32 = 0,
    /// Cumulative wire bytes discarded as rejected-0-RTT early data across the
    /// whole connection (both the one-shot skip right after ClientHello1 and
    /// the per-record catch-and-discard in the post-flight drain loop share
    /// this one running total) — a persistent field, not a per-`feed()`-call
    /// local, so a client that dribbles bytes across many small `feed()`
    /// invocations cannot bypass `max_rejected_early_data_bytes` by simply
    /// splitting the flood across more reads.
    rejected_early_data_skipped: u64 = 0,
    /// PSK binder of the accepted resumption (for the 0-RTT anti-replay check).
    accepted_binder: [tls_resumption.max_binder_len]u8 = undefined,
    accepted_binder_len: usize = 0,
    /// RFC 8446 §4.2.11: zero-based index of the accepted PSK identity, echoed
    /// as the ServerHello `pre_shared_key.selected_identity`.
    selected_psk_identity: u16 = 0,
    /// RFC 8446 §4.4.3: the CertificateVerify SignatureScheme chosen from the
    /// client's signature_algorithms for the leaf key (0 until selected).
    cert_verify_scheme: u16 = 0,
    /// The last alert received from the peer (RFC 8446 §6), recorded before the
    /// engine fails with `TlsAlert` so a caller can tell an orderly
    /// close_notify (§6.1) from an error alert.
    peer_alert: ?tls_alert.Alert = null,
    /// Set once `closeNotify` has emitted our close_notify (RFC 8446 §6.1).
    close_notify_sent: bool = false,
    /// RFC 8446 §8.2–8.3: false when the accepted PSK's reported
    /// `obfuscated_ticket_age` fell OUTSIDE the freshness window. It only gates
    /// early_data (a stale-age resumption still completes at 1-RTT). Defaults
    /// false: only a configured clock and a ticket with sealed freshness
    /// evidence can permit early data.
    accepted_age_within_window: bool = false,
    empty_early_records_seen: usize = 0,
    legacy_session_id: [32]u8 = @splat(0),
    session_id_len: usize = 0,

    transcript: std.ArrayList(u8) = .empty,
    recv_buf: std.ArrayList(u8) = .empty,
    client_hello_reassembly: tls_handshake_reassembly.Reassembly = .{},
    client_hello_budget: tls_handshake_reassembly.ClientHelloBudget = .{},
    /// Count of unencrypted change_cipher_spec records this peer has sent, over
    /// the whole connection. RFC 8446 lets a TLS 1.3 peer interleave these for
    /// middlebox compatibility and has us drop them, which — unbounded — is a
    /// channel an unauthenticated peer can use to hold a pre-handshake
    /// connection alive forever without ever advancing the state machine. See
    /// `tls_record.max_change_cipher_spec_records`.
    ccs_records_seen: usize = 0,

    /// Post-handshake records the server must send back (a KeyUpdate reply when
    /// the client requested one). Drained by the caller via `takePendingSend`.
    post_handshake_send: std.ArrayList(u8) = .empty,
    post_handshake_recv: [5]u8 = @splat(0),
    post_handshake_recv_len: u3 = 0,
    read_failed: bool = false,
    alert_taken: bool = false,
    /// Decrypted accepted 0-RTT application bytes. Ownership transfers through
    /// `takeEarlyData`; bytes are accumulated before the handshake completes.
    early_data_buf: std.ArrayList(u8) = .empty,

    /// mTLS: whether a CertificateRequest is sent + the client flight verified.
    request_client_cert: bool = false,
    /// Decrypted client-flight handshake bytes accumulated across records, so a
    /// Certificate/CertificateVerify/Finished split over records reassembles.
    client_flight: std.ArrayList(u8) = .empty,
    /// Verified client identity bytes (owned): X.509 leaf DER by default, or a
    /// bare SPKI when RFC 7250 client RawPublicKey was negotiated. Null when no
    /// cert was presented or the possession proof failed. SHA-256 of this is the
    /// SASL EXTERNAL CertFP.
    client_cert_der: ?[]u8 = null,
    /// Public key parsed from the presented leaf (for CertificateVerify).
    client_leaf_key: ?ClientLeafKey = null,

    // Stored at the maximum hash length (SHA-384); only the first
    // `selected_suite.hashAlg()` digest bytes are live for a given connection.
    early_secret: [max_hash_len]u8 = @splat(0),
    accepted_psk: [max_hash_len]u8 = @splat(0),
    accepted_psk_len: usize = 0,
    handshake_secret: [max_hash_len]u8 = @splat(0),
    master_secret: [max_hash_len]u8 = @splat(0),
    exporter_master_secret: [max_hash_len]u8 = @splat(0),
    exporter_master_secret_ready: bool = false,
    resumption_master_secret: [max_hash_len]u8 = @splat(0),
    client_hs_secret: [max_hash_len]u8 = @splat(0),
    server_hs_secret: [max_hash_len]u8 = @splat(0),
    client_app_secret: [max_hash_len]u8 = @splat(0),
    server_app_secret: [max_hash_len]u8 = @splat(0),
    client_hs_keys: TrafficKeys = .{},
    server_hs_keys: TrafficKeys = .{},
    client_early_keys: TrafficKeys = .{},
    client_app_keys: TrafficKeys = .{},
    server_app_keys: TrafficKeys = .{},

    hs_read_seq: u64 = 0,
    hs_write_seq: u64 = 0,
    early_read_seq: u64 = 0,
    app_read_seq: u64 = 0,
    app_write_seq: u64 = 0,
    /// Test-only override for exercising complete transitions on short streams.
    test_write_limit: if (builtin.is_test) ?u64 else void = if (builtin.is_test) null else {},
    app_write_generation: u64 = 0,
    app_write_active: ?u64 = null,
    /// RFC 8449 record_size_limit advertised by the peer: the max TLSInnerPlaintext
    /// length it will accept. Default 2^14+1 = "no restriction beyond the protocol
    /// max". Outbound application records are fragmented to honor it.
    peer_record_size_limit: usize = tls_record.max_plaintext_len + 1,
    /// RFC 8449 §4: the client offered `record_size_limit` in its ClientHello.
    /// The server MUST NOT send its own `record_size_limit` in EncryptedExtensions
    /// unless the client offered one (RFC 8446 §4.2: no unsolicited extension
    /// responses). Re-derived per ClientHello so a HelloRetryRequest's second
    /// ClientHello is authoritative. Emitting it unconditionally made strict
    /// clients (BoringSSL/Chrome) abort the handshake as an unexpected extension.
    record_size_limit_offered: bool = false,
    receive_record_size_limit: u16 = tls_record.record_size_limit_max,
    /// Initial flight committed before a coalesced early-data failure. Retain
    /// its exact wire until terminal output takes custody or peer abort disposes it.
    failed_flight: ?[]u8 = null,
    /// The client offered the status_request extension (wants an OCSP staple).
    /// When true AND `config.ocsp_staple` is non-empty, the leaf CertificateEntry
    /// carries the staple.
    client_requested_ocsp: bool = false,
    /// RFC 8879: the compression algorithm negotiated from the client's
    /// `compress_certificate` extension (only ever `.zlib`, and only when
    /// `config.enable_cert_compression`). Null ⇒ send a plain Certificate.
    /// Re-derived per ClientHello (so a HelloRetryRequest re-reads it).
    cert_compression: ?cert_compression.Algorithm = null,
    /// RFC 7250: RawPublicKey was negotiated for the server certificate — the
    /// client offered `server_certificate_type` including RawPublicKey and
    /// `config.enable_raw_public_key` is set. When true (and not a resumption),
    /// EncryptedExtensions echoes the selection and `writeCertificate` sends a
    /// bare SubjectPublicKeyInfo instead of the X.509 chain. Re-derived per
    /// ClientHello (a HelloRetryRequest re-reads the offer). False ⇒ X.509.
    server_cert_type_rpk: bool = false,
    /// RFC 7250: RawPublicKey was negotiated for the client certificate. Reached
    /// only when mTLS is enabled, raw public keys are configured, and the
    /// ClientHello offered `client_certificate_type` including RawPublicKey. The
    /// client's Certificate then carries one bare SPKI instead of an X.509 leaf.
    client_cert_type_rpk: bool = false,
    /// Index into `config.sni_certs` selected by the ClientHello's server_name,
    /// or null for the default top-level cert. Pinned on ClientHello1 and NOT
    /// re-derived on ClientHello2 (a HelloRetryRequest must not change the cert).
    sni_cert: ?usize = null,
    /// True when the dual PQ/classical credential selected `config.pq_cert_chain`
    /// on ClientHello1. Pinned across HRR.
    use_pq_cert: bool = false,
    /// SHA-256 of the SNI host_name advertised in ClientHello1 (null ⇒ no
    /// server_name was present). RFC 8446 §4.1.2 excludes SNI from the fields a
    /// client may change across a HelloRetryRequest, so ClientHello2 must carry
    /// the identical host_name; a mismatch is rejected (it would otherwise swap
    /// the presented cert out from under the pinned `sni_cert`).
    ch1_sni_digest: ?[32]u8 = null,
    /// RFC 9345: the configured DC's `dc_cert_verify_algorithm`, cached at init
    /// when `config.delegated_credential` is set (else null). Compared against
    /// the client's `delegated_credential` scheme list to decide presentation.
    dc_scheme: ?u16 = null,
    /// RFC 9345: set when the current ClientHello's `delegated_credential`
    /// extension accepts the configured DC's scheme. Re-derived per ClientHello.
    /// Presentation additionally requires that no SNI cert was selected (the DC
    /// is bound to the default leaf key).
    client_accepts_dc: bool = false,
    /// Owned copy of the current ClientHello's `signature_algorithms` body (RFC
    /// 8446 §4.2.3), or null. Re-captured per ClientHello; used only when
    /// `Config.enforce_cert_signature_algorithms` is set. Freed on `deinit`.
    client_sig_algs: ?[]u8 = null,
    /// Owned copy of the current ClientHello's `signature_algorithms_cert` body,
    /// or null when the client did not send it (⇒ `signature_algorithms` governs
    /// certificates too, §4.2.3). Re-captured per ClientHello; freed on `deinit`.
    client_sig_algs_cert: ?[]u8 = null,

    /// Next-major-only signing identity. Armor 1.x builds use `void` here, so
    /// they contain neither a callable initializer nor a signer pointer.
    v2_identity: if (armor_tls_v2_enabled) ?*ArmorTlsV2ServerIdentity else void = if (armor_tls_v2_enabled) null else {},
    /// Pinned next-major identity metadata across the optional HRR round trip.
    v2_hash_len: if (armor_tls_v2_enabled) usize else void = if (armor_tls_v2_enabled) 0 else {},
    v2_pinned_leaf_sha256: if (armor_tls_v2_enabled) [32]u8 else void = if (armor_tls_v2_enabled) @splat(0) else {},
    v2_pinned_issuer_sha256: if (armor_tls_v2_enabled) [32]u8 else void = if (armor_tls_v2_enabled) @splat(0) else {},
    v2_pinned_issuer_scheme: if (armor_tls_v2_enabled) ?tls_signature_scheme.SignatureScheme else void = if (armor_tls_v2_enabled) null else {},

    // --- Encrypted Client Hello (ECH) acceptance state (roadmap 5.1) ---
    /// True once `maybeOpenEch` has successfully opened a ClientHelloInner and the
    /// handshake is proceeding over it. Drives the ServerHello.random acceptance
    /// stamp (§7.2). Stays false when ECH is off / absent / unopenable ⇒ the wire
    /// is byte-identical to a non-ECH handshake.
    ech_accepted: bool = false,
    /// True once the ClientHello actually carried an OUTER `encrypted_client_hello`
    /// extension (whether or not we could open it). draft-ietf-tls-esni §7.1
    /// permits retry_configs in EncryptedExtensions only in RESPONSE to an ECH
    /// offer; sending it to a peer that never offered ECH is an unsolicited
    /// extension a compliant client MUST abort on (RFC 8446 §4.2). Latched in
    /// `maybeOpenEch` from `locateOuterEch`, independent of open success.
    ech_offered: bool = false,
    /// ClientHelloInner.random — the acceptance confirmation's HKDF IKM. Valid
    /// only when `ech_accepted`. Public transcript material (it rides inside the
    /// reconstructed inner ClientHello), zeroed on deinit for hygiene.
    ech_inner_random: [32]u8 = @splat(0),
    /// draft-ietf-tls-esni §7.1.1: the HPKE receiver context that opened
    /// ClientHelloInner1, retained (sequence number now 1) so a ClientHelloOuter2
    /// after our HelloRetryRequest is opened as the second message of the SAME
    /// context. Set only while `ech_accepted` and a second ClientHello may still
    /// come; wiped once the ServerHello is built.
    ech_ctx: ?EchReceiverContext = null,
    /// ClientHelloOuter1's ECH `config_id` / `cipher_suite`, which
    /// ClientHelloOuter2 must repeat (§7.1.1). Valid only when `ech_accepted`.
    ech_config_id: u8 = 0,
    ech_kdf_id: u16 = 0,
    ech_aead_id: u16 = 0,

    pub fn init(allocator: Allocator, config: Config) Error!Server {
        const no_identity: if (armor_tls_v2_enabled) ?*ArmorTlsV2ServerIdentity else void = if (armor_tls_v2_enabled) null else {};
        return initImpl(allocator, config, no_identity);
    }

    fn initImpl(
        allocator: Allocator,
        config: Config,
        v2_identity: if (armor_tls_v2_enabled) ?*ArmorTlsV2ServerIdentity else void,
    ) Error!Server {
        if (config.receive_record_size_limit < tls_record.record_size_limit_min or config.receive_record_size_limit > tls_record.record_size_limit_max) return error.InvalidRecordSizeLimit;
        const next_major = if (armor_tls_v2_enabled) v2_identity != null else false;
        if (next_major) {
            if (config.cert_chain.len != 0 or
                config.signing_key != null or
                config.ecdsa_p256_signing_key != null or
                config.rsa_signing_key != null or
                config.mldsa_signing_key != null or
                config.composite_signing_key != null or
                config.pq_cert_chain.len != 0 or
                config.pq_signing_key != null or
                config.sni_certs.len != 0 or
                config.delegated_credential != null or
                config.enable_raw_public_key or
                config.ocsp_staple.len != 0 or
                config.ech_keys.len != 0 or
                config.ech_retry_config_list.len != 0 or
                config.request_client_cert or
                config.allow_mldsa_client_cert or
                config.enable_session_tickets or
                config.ticket_key != null or
                config.previous_ticket_key != null or
                config.max_early_data_size != 0 or
                config.now_unix_seconds != null or
                config.replay_guard != null or
                !config.enforce_cert_signature_algorithms)
            {
                return error.BadState;
            }
        } else if (config.cert_chain.len == 0) {
            return error.NoCertificate;
        }
        try validateGroups(config.groups);
        if (config.allow_mldsa_client_cert and !config.request_client_cert) return error.BadState;
        var dc_scheme: ?u16 = null;
        if (!next_major) {
            const default_key = activeSigningKey(config) orelse return error.NoSigningKey;
            // Fail fast when the configured signing key's type can't match the leaf it
            // must sign for — otherwise every handshake produces a CertificateVerify
            // the client rejects (mismatched key vs presented leaf). A boot-time error
            // is far clearer than a silent per-handshake failure.
            if (!leafKeyKindMatches(config.cert_chain[0], default_key)) return error.LeafKeyMismatch;
            if (config.pq_cert_chain.len != 0 or config.pq_signing_key != null) {
                if (config.pq_cert_chain.len == 0) return error.NoCertificate;
                const pq_key = config.pq_signing_key orelse return error.NoSigningKey;
                if (!leafKeyKindMatches(config.pq_cert_chain[0], .{ .mldsa = pq_key })) return error.LeafKeyMismatch;
            }
            // Every SNI cert must be independently presentable (chain + a signing key
            // whose type matches its leaf's public key).
            for (config.sni_certs) |entry| {
                if (entry.cert_chain.len == 0) return error.NoCertificate;
                const entry_key = sniEntrySigningKey(entry) orelse return error.NoSigningKey;
                if (!leafKeyKindMatches(entry.cert_chain[0], entry_key)) return error.LeafKeyMismatch;
            }
            // RFC 9345: validate a configured delegated credential up front
            // (invariant (e): reject bad config BEFORE any handshake wires it).
            // The DC's wire must parse; its private key kind must match
            // `dc_cert_verify_algorithm`; and its leaf-signature algorithm must
            // correspond to the DEFAULT leaf key.
            if (config.delegated_credential) |dc| {
                dc_scheme = try validateDelegatedCredential(dc, default_key);
            }
            // The same checks for each SNI entry's own DC, against that entry's key
            // (the only key that could have signed a DC bound to its leaf).
            for (config.sni_certs) |entry| {
                const dc = entry.delegated_credential orelse continue;
                _ = try validateDelegatedCredential(dc, sniEntrySigningKey(entry).?);
            }
        }
        // ECH (roadmap 5.1): every configured key must parse to one supported
        // ECHConfig whose public key the private key recovers to (fail-fast so a
        // misconfigured ECH deployment errors at boot, not silently per-handshake).
        for (config.ech_keys) |key| {
            const cfg = parseEchKeyConfig(key.config) orelse return error.BadEchConfig;
            const expected_pk_len = hpke.kemPublicKeyLen(cfg.kem_id) orelse return error.BadEchConfig;
            if (cfg.public_key.len != expected_pk_len) return error.BadEchConfig;
            if (ech.selectCipherSuite(cfg) == null) return error.BadEchConfig;
            var derived_buf: [hpke.max_public_key_len]u8 = undefined;
            const derived_pub = hpke.derivePublicKeyAny(cfg.kem_id, key.privateKeySlice(), &derived_buf) catch return error.BadEchConfig;
            if (!std.mem.eql(u8, derived_pub, cfg.public_key)) return error.BadEchConfig;
        }
        var seed: [kx.X25519Kx.seed_len]u8 = undefined;
        try osEntropy(&seed);
        defer secureZero(&seed);
        var ticket_key: tls_resumption.TicketKey = undefined;
        if (config.ticket_key) |key| {
            ticket_key = key;
        } else {
            try osEntropy(&ticket_key);
        }
        return .{
            .allocator = allocator,
            .config = config,
            .receive_record_size_limit = config.receive_record_size_limit,
            .ticket_key = ticket_key,
            .state = .wait_client_hello,
            .request_client_cert = config.request_client_cert,
            .dc_scheme = dc_scheme,
            .v2_identity = if (armor_tls_v2_enabled) v2_identity else {},
            .x25519_pair = kx.X25519Kx.generateDeterministic(seed) catch return error.InternalError,
            .p256_pair = ecdh_p256.generate() catch return error.InternalError,
            .p384_pair = if (std.mem.indexOfScalar(supported_groups.NamedGroup, config.groups, .secp384r1mlkem1024) != null)
                ecdh_p384.generate() catch return error.InternalError
            else
                null,
        };
    }

    pub fn deinit(self: *Server) void {
        std.debug.assert(self.app_write_active == null);
        self.cancelV2Identity();
        if (self.owned_selected_alpn) |bytes| self.allocator.free(bytes);
        if (self.failed_flight) |flight| self.allocator.free(flight);
        self.x25519_pair.wipe();
        secureZero(&self.p256_pair.secret);
        if (self.p384_pair) |*pair| secureZero(&pair.secret);
        secureZero(&self.hybrid_keyshare);
        secureZero(&self.ticket_key);
        secureZero(&self.early_secret);
        secureZero(&self.accepted_psk);
        secureZero(&self.handshake_secret);
        secureZero(&self.master_secret);
        secureZero(&self.exporter_master_secret);
        secureZero(&self.resumption_master_secret);
        secureZero(&self.client_hs_secret);
        secureZero(&self.server_hs_secret);
        secureZero(&self.client_app_secret);
        secureZero(&self.server_app_secret);
        secureZero(&self.ech_inner_random);
        if (self.ech_ctx) |*ctx| ctx.wipe();
        self.client_hs_keys.wipe();
        self.server_hs_keys.wipe();
        self.client_early_keys.wipe();
        self.client_app_keys.wipe();
        self.server_app_keys.wipe();
        self.transcript.deinit(self.allocator);
        self.recv_buf.deinit(self.allocator);
        self.client_hello_reassembly.deinit(self.allocator);
        self.early_data_buf.deinit(self.allocator);
        self.client_flight.deinit(self.allocator);
        self.post_handshake_send.deinit(self.allocator);
        if (self.client_cert_der) |der| self.allocator.free(der);
        if (self.client_sig_algs) |s| self.allocator.free(s);
        if (self.client_sig_algs_cert) |s| self.allocator.free(s);
        self.* = undefined;
    }

    fn cancelV2Identity(self: *Server) void {
        if (comptime armor_tls_v2_enabled) {
            if (self.v2_identity) |provider| provider.cancel();
        }
    }

    pub fn handshakeDone(self: *const Server) bool {
        return self.state == .connected and !self.read_failed;
    }

    /// A fatal TLS alert (RFC 8446 §6) to send for the handshake error `err`
    /// BEFORE closing, so the peer learns why instead of seeing a bare reset.
    ///
    /// The record encoding depends on where the state machine is:
    ///   * `wait_client_hello` / `wait_second_client_hello` — before any
    ///     ServerHello, so no keys exist ⇒ a PLAINTEXT alert (content_type 21).
    ///   * `wait_client_cert` / `wait_client_cert_verify` / `wait_client_finished`
    ///     — the server has already sent its Finished under the handshake keys and
    ///     switched its write to the APPLICATION traffic keys (0.5-RTT semantics,
    ///     RFC 8446 §A.1). An alert here MUST be sealed under
    ///     `server_app_keys`/`app_write_seq` (outer content_type 23); a FinishedMismatch
    ///     (wait_client_finished) or a bad client Certificate/CertificateVerify
    ///     (wait_client_cert/_verify) surface in exactly these states. The write
    ///     seq is bumped so the nonce is never reused.
    ///   * `idle` (never fed) / `connected` (post-handshake; a record-layer fault
    ///     there is out of this path's scope) ⇒ null, caller closes bare.
    ///
    /// Caller owns the returned buffer.
    pub fn takeAlert(self: *Server, err: anyerror) ?[]u8 {
        if (self.alert_taken or self.app_write_active != null) return null;
        _ = alertDescriptionForError(err) orelse return null;
        self.alert_taken = true;
        self.read_failed = true;
        const encrypted = switch (self.state) {
            .wait_client_hello, .wait_second_client_hello => false,
            .wait_client_cert, .wait_client_cert_verify, .wait_client_finished, .connected => true,
            .idle => return null,
        };
        const seq = if (encrypted) self.reserveControlSeq() catch return null else 0;
        const record = if (encrypted)
            alertRecordEncrypted(self.allocator, err, self.selected_suite orelse return null, &self.server_app_keys, seq) orelse return null
        else
            alertRecordForError(self.allocator, err) orelse return null;
        defer self.allocator.free(record);
        const prefix = self.failed_flight orelse &.{};
        const prefix_len = std.math.add(usize, prefix.len, self.post_handshake_send.items.len) catch return null;
        const total = std.math.add(usize, prefix_len, record.len) catch return null;
        const owned = self.allocator.alloc(u8, total) catch return null;
        @memcpy(owned[0..prefix.len], prefix);
        @memcpy(owned[prefix.len..][0..self.post_handshake_send.items.len], self.post_handshake_send.items);
        @memcpy(owned[prefix_len..], record);
        self.discardPendingOutput();
        if (encrypted) self.app_write_seq = seq + 1;
        return owned;
    }

    fn discardPendingOutput(self: *Server) void {
        if (self.failed_flight) |flight| self.allocator.free(flight);
        self.failed_flight = null;
        self.post_handshake_send.clearRetainingCapacity();
    }

    /// RFC 8446 section 7.5 TLS exporter. Valid only after the handshake
    /// reaches connected state.
    pub fn exportKeyingMaterial(self: *const Server, label: []const u8, context: []const u8, out: []u8) Error!void {
        if (self.read_failed or self.state != .connected) return error.BadState;
        if (!self.exporter_master_secret_ready) return error.BadState;
        switch (self.hashAlg()) {
            .sha256 => try self.exportKeyingMaterialT(Sha256, label, context, out),
            .sha384 => try self.exportKeyingMaterialT(Sha384, label, context, out),
        }
    }

    /// RFC 9266 tls-exporter channel binding for SCRAM-SHA-*-PLUS.
    pub fn channelBindingTlsExporter(self: *const Server, out: *[32]u8) Error!void {
        try self.exportKeyingMaterial("EXPORTER-Channel-Binding", "", out[0..]);
    }

    /// The verified client identity bytes (mTLS), or null. This is X.509 leaf DER
    /// unless RFC 7250 client RawPublicKey was negotiated, in which case it is the
    /// bare SPKI. SHA-256 of this is the SASL EXTERNAL CertFP.
    pub fn clientCertDer(self: *const Server) ?[]const u8 {
        if (!self.handshakeDone()) return null;
        return self.client_cert_der;
    }

    /// A client proof is meaningful only after CertificateVerify and Finished.
    /// A declined certificate or a PSK resumption has no fresh proof.
    pub fn clientSignatureScheme(self: *const Server) ?tls_signature_scheme.SignatureScheme {
        if (!self.handshakeDone()) return null;
        return switch (self.client_leaf_key orelse return null) {
            .ed25519 => .ed25519,
            .ecdsa_p256 => .ecdsa_secp256r1_sha256,
            .ecdsa_p384 => .ecdsa_secp384r1_sha384,
            .rsa => .rsa_pss_rsae_sha256,
            .mldsa => |view| view.scheme,
        };
    }

    pub fn selectedAlpn(self: *const Server) ?[]const u8 {
        return self.selected_alpn;
    }

    /// IANA name of the negotiated cipher suite ("TLS_AES_128_GCM_SHA256"),
    /// or null before the ServerHello selects one. The returned string is
    /// static — safe to retain for the connection's lifetime.
    pub fn cipherName(self: *const Server) ?[]const u8 {
        const suite = self.selected_suite orelse return null;
        return suite.name();
    }

    /// Return the per-server ticket key so a replacement `Server` can accept
    /// tickets issued by this instance.
    pub fn ticketKey(self: *const Server) tls_resumption.TicketKey {
        return self.ticket_key;
    }

    pub const KeyDirection = enum { rx, tx };

    /// A turn-local rekey candidate. No engine state changes until commit().
    pub const PreparedTrafficKey = struct {
        owner: *Server,
        direction: KeyDirection,
        original_secret: [max_hash_len]u8,
        original_seq: u64,
        secret: [max_hash_len]u8,
        keys: TrafficKeys,
        suite: CipherSuite,

        pub fn deinit(self: *PreparedTrafficKey) void {
            secureZero(&self.original_secret);
            secureZero(&self.secret);
            self.keys.wipe();
        }
        pub fn commit(self: *PreparedTrafficKey) void {
            const owner = self.owner;
            const secret = if (self.direction == .rx) &owner.client_app_secret else &owner.server_app_secret;
            const seq = if (self.direction == .rx) &owner.app_read_seq else &owner.app_write_seq;
            std.debug.assert(owner.state == .connected and !owner.read_failed and owner.app_write_active == null and
                std.mem.eql(u8, secret, &self.original_secret) and seq.* == self.original_seq);
            secret.* = self.secret;
            if (self.direction == .rx) owner.client_app_keys = self.keys else owner.server_app_keys = self.keys;
            seq.* = 0;
            if (self.direction == .rx) {
                owner.post_handshake_recv_len = 0;
                @memset(&owner.post_handshake_recv, 0);
            }
        }
    };

    pub fn prepareKeyRotation(self: *Server, direction: KeyDirection) Error!PreparedTrafficKey {
        if (self.read_failed or self.app_write_active != null or self.state != .connected) return error.BadState;
        const suite = self.selected_suite orelse return error.BadState;
        const secret = if (direction == .rx) self.client_app_secret else self.server_app_secret;
        const seq = if (direction == .rx) self.app_read_seq else self.app_write_seq;
        if (direction == .tx) _ = try self.reserveControlSeq();
        var prepared: PreparedTrafficKey = .{ .owner = self, .direction = direction, .original_secret = secret, .original_seq = seq, .secret = secret, .keys = if (direction == .rx) self.client_app_keys else self.server_app_keys, .suite = suite };
        errdefer prepared.deinit();
        try self.applyKeyUpdate(&prepared.secret, &prepared.keys);
        return prepared;
    }

    pub const PreparedKeyUpdateReply = struct {
        key: PreparedTrafficKey,
        allocator: Allocator,
        ciphertext: ?[]u8,

        pub fn deinit(self: *PreparedKeyUpdateReply) void {
            if (self.ciphertext) |owned| self.allocator.free(owned);
            self.key.deinit();
        }
        pub fn bytes(self: *const PreparedKeyUpdateReply) []const u8 {
            return self.ciphertext.?;
        }
        pub fn commit(self: *PreparedKeyUpdateReply) void {
            self.key.commit();
        }
        pub fn takeBytes(self: *PreparedKeyUpdateReply) []u8 {
            const owned = self.ciphertext.?;
            self.ciphertext = null;
            return owned;
        }
    };

    /// Prepare full software reply custody before a requested KeyUpdate is
    /// admitted. Aborting this candidate leaves the TX epoch untouched.
    pub fn prepareKeyUpdateReply(self: *Server) Error!PreparedKeyUpdateReply {
        var key = try self.prepareKeyRotation(.tx);
        errdefer key.deinit();
        const suite = self.selected_suite orelse return error.BadState;
        const ciphertext = try sealRecordAlloc(self.allocator, suite, &self.server_app_keys, key.original_seq, .handshake, &.{ 24, 0, 0, 1, 0 });
        return .{ .key = key, .allocator = self.allocator, .ciphertext = ciphertext };
    }

    /// Authenticate a control completion WITHOUT admission, sequence movement,
    /// key rotation or reply sealing. Exact wire remains adapter-owned on hold.
    pub fn requestedKeyUpdate(self: *const Server, record: []const u8) Error!bool {
        if (self.read_failed or self.app_write_active != null or self.state != .connected) return error.BadState;
        const suite = self.selected_suite orelse return error.BadState;
        const seq = try tls_record.reserveAppSeq(self.app_read_seq);
        const opened = try openRecordAlloc(self.allocator, suite, &self.client_app_keys, seq, record);
        defer self.allocator.free(opened.content);
        if (self.record_size_limit_offered and opened.inner_len > self.receive_record_size_limit) return error.RecordOverflow;
        if (opened.content_type != .handshake) return false;
        const total = @as(usize, self.post_handshake_recv_len) + opened.content.len;
        if (total > 5 or opened.content.len == 0) return error.BadHandshake;
        var candidate: [5]u8 = @splat(0);
        @memcpy(candidate[0..self.post_handshake_recv_len], self.post_handshake_recv[0..self.post_handshake_recv_len]);
        @memcpy(candidate[self.post_handshake_recv_len..][0..opened.content.len], opened.content);
        const header = [_]u8{ 24, 0, 0, 1 };
        if (!std.mem.eql(u8, candidate[0..@min(total, 4)], header[0..@min(total, 4)])) return error.BadHandshake;
        if (total < 5) return false;
        if (candidate[4] > 1) return error.BadHandshake;
        return candidate[4] == 1;
    }

    /// True when the current handshake accepted a PSK ticket and used the
    /// abbreviated TLS 1.3 resumption flight.
    pub fn acceptedSessionTicket(self: *const Server) bool {
        return self.resumed;
    }

    /// True when this handshake accepted the client's TLS 1.3 0-RTT offer.
    pub fn earlyDataAccepted(self: *const Server) bool {
        return self.early_data_accepted;
    }

    /// Take ownership of accepted 0-RTT application bytes accumulated before
    /// EndOfEarlyData. Returns null when no accepted early data is buffered.
    pub fn takeEarlyData(self: *Server) Error!?[]u8 {
        if (self.early_data_buf.items.len == 0) return null;
        return try self.early_data_buf.toOwnedSlice(self.allocator);
    }

    pub fn feed(self: *Server, received: []const u8) Error!FeedResult {
        if (self.read_failed or self.app_write_active != null) return error.BadState;
        return self.feedCandidate(received) catch |err| {
            self.read_failed = true;
            self.cancelV2Identity();
            if (err == error.TlsAlert) self.discardPendingOutput();
            return err;
        };
    }

    fn feedCandidate(self: *Server, received: []const u8) Error!FeedResult {
        if (self.state == .idle or self.state == .connected) return error.BadState;
        if (self.state == .wait_client_hello or self.state == .wait_second_client_hello) {
            const total = std.math.add(usize, self.recv_buf.items.len, received.len) catch return error.BadRecord;
            if (total > max_pre_auth_recv_buf_bytes) return error.BadRecord;
        }
        try self.recv_buf.appendSlice(self.allocator, received);

        if (self.state == .wait_client_hello) {
            const msg = (try self.nextClientHello()) orelse return .need_more;
            // ECH (roadmap 5.1): try to open a sealed ClientHelloInner. On success
            // `inner` owns the reconstructed inner ClientHello (real SNI) and
            // `self.ech_accepted` is set; on absence/failure it is null and the
            // handshake proceeds over the ClientHelloOuter unchanged (fail-safe).
            // The whole rest of the flight — transcript, negotiation, ServerHello —
            // then runs over the inner, matching the client's transcript switch.
            const inner = try self.maybeOpenEch(msg.body);
            defer if (inner) |b| self.allocator.free(b);
            const ch_raw = if (inner) |b| b else msg.raw;
            const ch_body = if (inner) |b| b[4..] else msg.body;
            try self.appendTranscript(ch_raw);
            const reply = try self.buildServerFlight(ch_body, ch_raw);
            // Coalesced early-data validation can fail after the initial TX
            // flight committed. Retain that exact prefix for terminal custody;
            // successful returns transfer it directly to the caller.
            errdefer self.failed_flight = reply;
            self.client_hello_reassembly.consume(msg.raw.len);
            if (self.hrr_sent) {
                // We emitted a HelloRetryRequest; await ClientHello2. 0-RTT is
                // impossible after HRR, so no early-data handling here.
                self.client_hello_budget.reset();
                self.state = .wait_second_client_hello;
                return .{ .bytes_to_send = reply };
            }
            self.state = if (self.request_client_cert and !self.resumed) .wait_client_cert else .wait_client_finished;
            if (self.early_data_accepted) {
                try self.processAcceptedEarlyRecords();
            } else if (self.early_data_offered) {
                try self.skipRejectedEarlyRecords();
            }
            // mTLS expects Certificate -> CertificateVerify -> Finished; otherwise
            // just the client Finished.
            return .{ .bytes_to_send = reply };
        }

        if (self.state == .wait_second_client_hello) {
            const msg = (try self.nextClientHello()) orelse return .need_more;
            // draft-ietf-tls-esni §7.1.1: when ClientHello1's inner was accepted,
            // ClientHelloOuter2 MUST carry an ECH payload that opens under the
            // retained HPKE context; the handshake continues over
            // ClientHelloInner2. When ECH was not accepted on ClientHello1, any
            // ECH in ClientHello2 is ignored and the outer is processed.
            const inner = if (self.ech_accepted) try self.openSecondEch(msg.body) else null;
            defer if (inner) |b| self.allocator.free(b);
            const ch_raw = if (inner) |b| b else msg.raw;
            const ch_body = if (inner) |b| b[4..] else msg.body;
            // ClientHello2 folds in after the message_hash synthetic + HRR that
            // buildHelloRetryRequest already wrote to the transcript.
            try self.appendTranscript(ch_raw);
            const reply = try self.buildServerFlight(ch_body, ch_raw);
            self.client_hello_reassembly.consume(msg.raw.len);
            self.state = if (self.request_client_cert and !self.resumed) .wait_client_cert else .wait_client_finished;
            return .{ .bytes_to_send = reply };
        }

        // Post-flight: drain every complete record currently buffered — the
        // client's closing flight (Certificate/CertificateVerify/Finished under
        // mTLS, or just Finished) may arrive across one or several records.
        // Decrypt each, accumulate the inner handshake bytes, and drive the
        // message sub-state machine until Finished completes the handshake.
        const suite = self.selected_suite orelse return error.BadState;
        while (self.state != .connected) {
            if (self.early_data_accepted and !self.early_data_done) {
                const before = self.recv_buf.items.len;
                try self.processAcceptedEarlyRecords();
                if (!self.early_data_done) {
                    if (self.recv_buf.items.len == before) break;
                    continue;
                }
            }
            const rec = try completePlainRecord(self.recv_buf.items) orelse break;
            if (rec.content_type == .change_cipher_spec) {
                try self.acceptCompatCcs(rec.fragment);
                consumePrefix(&self.recv_buf, rec.wire_len);
                continue;
            }
            if (rec.content_type != .application_data) return error.BadRecord;
            const opened = openRecordAlloc(self.allocator, suite, &self.client_hs_keys, self.hs_read_seq, self.recv_buf.items[0..rec.wire_len]) catch |err| {
                if (self.early_data_offered and !self.early_data_accepted and err == error.RecordAuthenticationFailed) {
                    // A record that fails to decrypt under the handshake
                    // traffic key while a 0-RTT offer was rejected is treated
                    // as rejected early data arriving late (RFC 8446 §4.2.10)
                    // and discarded — but unboundedly so is exactly the F3
                    // DoS this connection-lifetime counter closes (shared with
                    // `skipRejectedEarlyRecords`'s one-shot call).
                    self.rejected_early_data_skipped += rec.wire_len;
                    if (self.rejected_early_data_skipped > max_rejected_early_data_bytes) return error.BadRecord;
                    consumePrefix(&self.recv_buf, rec.wire_len);
                    continue;
                }
                return err;
            };
            self.hs_read_seq += 1;
            defer self.allocator.free(opened.content);
            if (self.record_size_limit_offered and opened.inner_len > self.receive_record_size_limit) return error.RecordOverflow;
            consumePrefix(&self.recv_buf, rec.wire_len);
            if (opened.content_type == .alert) {
                const alert = tls_alert.parse(opened.content) catch return error.BadRecord;
                self.peer_alert = alert;
                if (alert.tls13Disposition() == .user_canceled) continue;
                return error.TlsAlert;
            }
            if (opened.content_type != .handshake) return error.BadRecord;
            // RFC 8446 §5.1: zero-length handshake fragments MUST NOT be sent;
            // receiving one is fatal rather than an ignorable no-op.
            if (opened.content.len == 0) return error.BadHandshake;
            try self.client_flight.appendSlice(self.allocator, opened.content);
            // Defense in depth alongside the per-message-type cap in
            // `processClientFlightMessage`: never let the reassembly buffer
            // itself grow past the largest bound any single message is
            // allowed (F2) — catches an oversized declared length before it
            // is even fully visible as a header, and guards any future
            // change to the per-type check above.
            if (self.client_flight.items.len > max_client_flight_cert_len) return error.BadHandshake;
            while (try self.processClientFlightMessage()) {}
        }
        return .need_more;
    }

    /// Collect exactly one ClientHello handshake message across plaintext TLS
    /// records. Caller consumes the returned message after all transcript and
    /// negotiation work has succeeded.
    fn nextClientHello(self: *Server) Error!?HandshakeMsg {
        var scanned: usize = 0;
        while (true) {
            if (self.client_hello_reassembly.completeLen()) |message_len| {
                // RFC 8446 §5.1: handshake messages MUST NOT span a key change,
                // and the ServerHello flight changes keys, so bytes after the
                // ClientHello in its records are unexpected_message (BoGo
                // Partial*WithClientHello / PartialSecondClientHelloAfterFirst).
                if (self.client_hello_reassembly.bytes.items.len != message_len) return error.UnexpectedMessage;
                var off: usize = 0;
                const msg = try parseHandshake(self.client_hello_reassembly.bytes.items, &off);
                if (off != message_len) return error.BadHandshake;
                // RFC 8446 §4: only a ClientHello is valid here.
                if (msg.typ != .client_hello) return error.UnexpectedMessage;
                consumePrefix(&self.recv_buf, scanned);
                return msg;
            }

            const rec = (try completePlainRecord(self.recv_buf.items[scanned..])) orelse {
                consumePrefix(&self.recv_buf, scanned);
                return null;
            };
            if (rec.content_type == .change_cipher_spec) {
                try self.acceptCompatCcs(rec.fragment);
                self.client_hello_budget.accountControl(rec.wire_len) catch return error.BadRecord;
                scanned += rec.wire_len;
                continue;
            }
            if (rec.content_type == .alert) {
                const alert = tls_alert.parse(rec.fragment) catch return error.BadRecord;
                self.peer_alert = alert;
                if (alert.tls13Disposition() == .user_canceled) {
                    self.client_hello_budget.accountControl(rec.wire_len) catch return error.BadRecord;
                    scanned += rec.wire_len;
                    continue;
                }
                return error.TlsAlert;
            }
            // RFC 9846 §4.3.10: after a ClientHello1 that offered early_data,
            // rejected 0-RTT records can already be in flight when the server
            // answers with HRR. Ignore only those leading outer application_data
            // records while waiting for ClientHello2, before any CH2 handshake
            // bytes have been reassembled. The same persistent wire-byte ceiling
            // used for ordinary rejected early data bounds this discard path.
            if (rec.content_type == .application_data and
                self.state == .wait_second_client_hello and
                self.early_data_offered and
                self.client_hello_reassembly.bytes.items.len == 0)
            {
                self.rejected_early_data_skipped = std.math.add(
                    u64,
                    self.rejected_early_data_skipped,
                    rec.wire_len,
                ) catch return error.BadRecord;
                if (self.rejected_early_data_skipped > max_rejected_early_data_bytes) return error.BadRecord;
                scanned += rec.wire_len;
                continue;
            }
            if (rec.content_type != .handshake) return error.BadRecord;
            try self.client_hello_budget.appendFragment(self.allocator, &self.client_hello_reassembly, rec.fragment);
            scanned += rec.wire_len;
        }
    }

    /// Parse and consume one complete handshake message from the accumulated
    /// client flight, advancing the sub-state. Returns false when no complete
    /// message remains (await more bytes).
    ///
    /// The wire format lets a handshake message declare a u24 (~16 MiB) body
    /// length in its 4-byte header, and `parseHandshakeMaybe` only returns
    /// once that many bytes have actually arrived — so before checking that,
    /// peek the (already-visible) header and reject a declared length above a
    /// bound appropriate to what this sub-state expects. That fails closed on
    /// the very first record carrying the header, rather than after buffering
    /// up to ~16 MiB of a hostile client's declared-but-never-delivered
    /// Finished/CertificateVerify/Certificate.
    fn processClientFlightMessage(self: *Server) Error!bool {
        if (peekHandshakeBodyLen(self.client_flight.items, 0)) |declared| {
            const cap: usize = if (self.state == .wait_client_cert)
                max_client_flight_cert_len
            else
                max_client_flight_small_len;
            if (declared > cap) return error.BadHandshake;
        }
        var off: usize = 0;
        const msg = parseHandshakeMaybe(self.client_flight.items, &off) orelse return false;
        switch (self.state) {
            .wait_client_cert => {
                if (msg.typ != .certificate) return error.UnexpectedMessage;
                try self.parseClientCertificate(msg.body);
                try self.appendTranscript(msg.raw);
                // A presented leaf must prove possession via CertificateVerify; an
                // empty Certificate (declined) goes straight to Finished.
                self.state = if (self.client_leaf_key != null) .wait_client_cert_verify else .wait_client_finished;
            },
            .wait_client_cert_verify => {
                if (msg.typ != .certificate_verify) return error.UnexpectedMessage;
                try self.verifyClientCertificateVerify(msg.body);
                try self.appendTranscript(msg.raw);
                self.state = .wait_client_finished;
            },
            .wait_client_finished => {
                // RFC 8446 §4.4.4 / §5.1: only Finished is valid here, and no
                // handshake data may follow it in the same epoch (it ends the
                // client's handshake key epoch) ⇒ unexpected_message.
                if (msg.typ != .finished or off != self.client_flight.items.len) return error.UnexpectedMessage;
                if (!self.finishedVerify(&self.client_hs_secret, msg.body)) return error.FinishedMismatch;
                try self.appendTranscript(msg.raw);
                try self.deriveResumptionMasterSecret();
                self.state = .connected;
                if (self.config.enable_session_tickets) try self.queueNewSessionTicket();
            },
            else => return error.BadState,
        }
        consumePrefix(&self.client_flight, off);
        return self.state != .connected;
    }

    /// Capture the presented client leaf. In the classic mTLS path this is a DER
    /// X.509 certificate; when RFC 7250 client RawPublicKey was negotiated it is
    /// the bare SPKI bytes. The daemon's CertFP binding hashes whichever
    /// possession-proven client identity was negotiated; an empty list = declined.
    fn parseClientCertificate(self: *Server, body: []const u8) Error!void {
        var c = Cursor.init(body);
        const request_context = try c.take(try c.readU8());
        if (request_context.len != 0) return error.BadHandshake;
        const list = try c.take(try c.readU24());
        if (c.remaining() != 0) return error.BadHandshake;
        var certs = Cursor.init(list);
        if (certs.remaining() == 0) return; // declined
        const cert_data = try certs.take(try certs.readU24());
        _ = try certs.take(try certs.readU16()); // per-cert extensions (ignored)
        var chain_count: usize = 1;
        while (certs.remaining() > 0) {
            // RFC 7250 §3: RawPublicKey carries exactly one SubjectPublicKeyInfo.
            if (self.client_cert_type_rpk) return error.BadHandshake;
            if (chain_count >= 8) return error.BadHandshake;
            const extra_der = try certs.take(try certs.readU24());
            if (extra_der.len == 0) return error.BadHandshake;
            _ = try certs.take(try certs.readU16()); // per-cert extensions (ignored)
            _ = x509.parse(extra_der) catch return error.BadHandshake;
            chain_count += 1;
        }
        const leaf = try self.allocator.dupe(u8, cert_data);
        errdefer self.allocator.free(leaf);
        self.client_leaf_key = if (self.client_cert_type_rpk)
            try clientKeyFromSpki(leaf)
        else
            try clientKeyFromCert(leaf, self.config.allow_mldsa_client_cert);
        self.client_cert_der = leaf;
    }

    /// Verify the client's CertificateVerify over the transcript with the client
    /// context, using the advertised scheme matching the presented leaf key.
    /// A failed possession proof clears the captured cert so no untrusted
    /// fingerprint is exposed.
    fn verifyClientCertificateVerify(self: *Server, body: []const u8) Error!void {
        if (body.len < 4) return error.BadHandshake;
        const scheme = std.mem.readInt(u16, body[0..2], .big);
        const sig_len = std.mem.readInt(u16, body[2..4], .big);
        if (body.len != 4 + @as(usize, sig_len)) return error.BadHandshake;
        const sig = body[4..];
        const key = self.client_leaf_key orelse return error.BadHandshake;
        var th: [max_hash_len]u8 = undefined;
        const th_len = self.transcriptHash(&th);
        var in_buf: [cert_verify_input_max]u8 = undefined;
        const input = buildCertVerifyInput(&in_buf, client_certificate_verify_context, th[0..th_len]);
        switch (key) {
            .mldsa => |view| {
                if (!self.config.allow_mldsa_client_cert or self.client_cert_type_rpk) return self.failClientCert();
                view.verify(tls_signature_scheme.SignatureScheme.fromInt(scheme), input, sig) catch return self.failClientCert();
            },
            .ed25519 => |pk| {
                if (scheme != @backingInt(tls_signature_scheme.SignatureScheme.ed25519)) return self.failClientCert();
                if (sig.len != Ed25519.Signature.encoded_length) return self.failClientCert();
                var sig_bytes: [Ed25519.Signature.encoded_length]u8 = undefined;
                @memcpy(&sig_bytes, sig[0..Ed25519.Signature.encoded_length]);
                Ed25519.Signature.fromBytes(sig_bytes).verify(input, pk) catch return self.failClientCert();
            },
            .ecdsa_p256 => |pk| {
                if (scheme != @backingInt(tls_signature_scheme.SignatureScheme.ecdsa_secp256r1_sha256)) return self.failClientCert();
                const decoded = ecdsa_p256.signatureFromDer(sig) catch return self.failClientCert();
                if (!ecdsa_p256.verify(decoded, input, pk)) return self.failClientCert();
            },
            .ecdsa_p384 => |pk| {
                if (scheme != @backingInt(tls_signature_scheme.SignatureScheme.ecdsa_secp384r1_sha384)) return self.failClientCert();
                const decoded = EcdsaP384.Signature.fromDer(sig) catch return self.failClientCert();
                decoded.verify(input, pk) catch return self.failClientCert();
            },
            .rsa => |pk| {
                // TLS 1.3 client CertificateVerify with an RSA key is always
                // RSASSA-PSS (rsae); salt length equals the hash length.
                if (scheme != @backingInt(tls_signature_scheme.SignatureScheme.rsa_pss_rsae_sha256)) return self.failClientCert();
                var msg_hash: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
                std.crypto.hash.sha2.Sha256.hash(input, &msg_hash, .{});
                if (!rsa_verify.verifyPss(pk, .sha256, &msg_hash, sig, msg_hash.len)) return self.failClientCert();
            },
        }
    }

    fn failClientCert(self: *Server) Error {
        if (self.client_cert_der) |der| self.allocator.free(der);
        self.client_cert_der = null;
        self.client_leaf_key = null;
        return error.BadHandshake;
    }

    fn writeLimit(self: *const Server, suite: CipherSuite) Error!u64 {
        if (builtin.is_test) if (self.test_write_limit) |limit| return limit;
        return tls_record.tls13RecordLimit(@backingInt(suite));
    }

    fn reserveControlSeq(self: *const Server) Error!u64 {
        const suite = self.selected_suite orelse return error.BadState;
        try tls_record.checkRecordBudget(self.app_write_seq, 1, try self.writeLimit(suite), 0);
        return self.app_write_seq;
    }

    /// An exclusive TX-only preparation. The owner must stay in place and the
    /// handle must not be copied or survive an owner turn/Helix capture. Ciphertext
    /// is owned by this handle until taken after commit. Commit is valid only
    /// after the caller has reserved custody for the complete bytes() slice.
    pub const PreparedAppWrite = struct {
        owner: *Server,
        allocator: Allocator,
        generation: u64,
        original_seq: u64,
        next_seq: u64,
        suite: CipherSuite,
        peer_limit: usize,
        rotation: ?*PreparedKeyUpdateReply = null,
        ciphertext: ?[]u8,
        done: bool = false,

        pub fn bytes(self: *const PreparedAppWrite) []const u8 {
            return self.ciphertext orelse &.{};
        }

        pub fn canCommit(self: *const PreparedAppWrite) bool {
            return !self.done and self.owner.app_write_active == self.generation and
                self.owner.state == .connected and self.owner.app_write_seq == self.original_seq and
                self.owner.selected_suite == self.suite and self.owner.peer_record_size_limit == self.peer_limit;
        }

        pub fn commit(self: *PreparedAppWrite) void {
            std.debug.assert(self.canCommit());
            self.owner.app_write_active = null;
            if (self.rotation) |rotation| rotation.commit();
            self.destroyRotation();
            self.owner.app_write_seq = self.next_seq;
            self.done = true;
        }

        pub fn takeBytes(self: *PreparedAppWrite) []u8 {
            std.debug.assert(self.done);
            const owned = self.ciphertext orelse unreachable;
            self.ciphertext = null;
            return owned;
        }

        fn destroyRotation(self: *PreparedAppWrite) void {
            if (self.rotation) |rotation| {
                rotation.deinit();
                self.allocator.destroy(rotation);
                self.rotation = null;
            }
        }

        pub fn abort(self: *PreparedAppWrite) void {
            self.destroyRotation();
            if (!self.done and self.owner.app_write_active == self.generation) {
                self.owner.app_write_active = null;
            }
            self.done = true;
            if (self.ciphertext) |owned| self.allocator.free(owned);
            self.ciphertext = null;
        }

        pub fn deinit(self: *PreparedAppWrite) void {
            self.abort();
        }
    };

    /// Stage a complete batch using local sequence numbers. Each input keeps its
    /// record boundary, then fragments further at the negotiated peer limit.
    /// Empty inputs emit an empty application record; an empty batch emits none.
    /// Allocation/sequence exhaustion leaves the live TX epoch unchanged.
    pub fn prepareAppWrite(self: *Server, chunks: []const []const u8) Error!PreparedAppWrite {
        if (self.read_failed) return error.BadState;
        // RFC 8446 §6.1: nothing may be written after our close_notify.
        if (self.close_notify_sent) return error.BadState;
        if (self.state != .connected or self.app_write_active != null) return error.BadState;
        if (self.app_write_generation == std.math.maxInt(u64)) return error.BadState;
        const suite = self.selected_suite orelse return error.BadState;
        const limit = tls_record.recordContentLimit(self.peer_record_size_limit);
        var records: u64 = 0;
        for (chunks) |chunk| {
            const count: u64 = if (chunk.len == 0) 1 else @intCast(1 + (chunk.len - 1) / limit);
            records = std.math.add(u64, records, count) catch return error.SequenceExhausted;
        }
        const rotate = try tls_record.needsKeyUpdate(self.app_write_seq, records, try self.writeLimit(suite));
        const rotation: ?*PreparedKeyUpdateReply = if (rotate) blk: {
            // The old key seals the transition. Its candidate successor stays
            // private to the batch until the caller owns every ciphertext byte.
            const pending = try self.allocator.create(PreparedKeyUpdateReply);
            errdefer self.allocator.destroy(pending);
            pending.* = try self.prepareKeyUpdateReply();
            break :blk pending;
        } else null;
        errdefer if (rotation) |pending| {
            pending.deinit();
            self.allocator.destroy(pending);
        };
        var seq = if (rotate) @as(u64, 0) else self.app_write_seq;
        const keys = if (rotation) |pending| &pending.key.keys else &self.server_app_keys;
        const ciphertext = if (!rotate and chunks.len == 1 and chunks[0].len <= limit) blk: {
            const reserved = try tls_record.reserveAppSeq(seq);
            const out = try sealRecordAlloc(self.allocator, suite, &self.server_app_keys, reserved, .application_data, chunks[0]);
            seq += 1;
            break :blk out;
        } else blk: {
            var buf: std.ArrayList(u8) = .empty;
            errdefer buf.deinit(self.allocator);
            if (rotation) |pending| try buf.appendSlice(self.allocator, pending.bytes());
            for (chunks) |chunk| {
                var off: usize = 0;
                while (true) {
                    const n = @min(limit, chunk.len - off);
                    const reserved = try tls_record.reserveAppSeq(seq);
                    const record = try sealRecordAlloc(self.allocator, suite, keys, reserved, .application_data, chunk[off..][0..n]);
                    defer self.allocator.free(record);
                    try buf.appendSlice(self.allocator, record);
                    seq += 1;
                    off += n;
                    if (off == chunk.len) break;
                }
            }
            break :blk try buf.toOwnedSlice(self.allocator);
        };
        self.app_write_generation += 1;
        self.app_write_active = self.app_write_generation;
        return .{
            .owner = self,
            .allocator = self.allocator,
            .generation = self.app_write_generation,
            .original_seq = self.app_write_seq,
            .next_seq = seq,
            .suite = suite,
            .peer_limit = self.peer_record_size_limit,
            .rotation = rotation,
            .ciphertext = ciphertext,
        };
    }

    pub fn encrypt(self: *Server, appdata: []const u8) Error![]u8 {
        var prepared = try self.prepareAppWrite(&.{appdata});
        defer prepared.deinit();
        prepared.commit();
        return prepared.takeBytes();
    }

    /// Seal application chunks directly into `out` (zero steady-state heap
    /// allocation once `out` has capacity). Delegates to `prepareAppWrite` only
    /// on the rare automatic KeyUpdate boundary so rotation stays single-path.
    pub fn encryptAppInto(
        self: *Server,
        chunks: []const []const u8,
        out: *std.ArrayList(u8),
        out_allocator: std.mem.Allocator,
    ) Error!void {
        if (self.read_failed or self.close_notify_sent or self.state != .connected or self.app_write_active != null)
            return error.BadState;
        if (self.app_write_generation == std.math.maxInt(u64)) return error.BadState;
        const suite = self.selected_suite orelse return error.BadState;
        const limit = tls_record.recordContentLimit(self.peer_record_size_limit);
        const tag_len = suite.tagLen();
        var records: u64 = 0;
        var total_wire: usize = 0;
        for (chunks) |chunk| {
            const count: usize = if (chunk.len == 0) 1 else 1 + (chunk.len - 1) / limit;
            records = std.math.add(u64, records, @intCast(count)) catch return error.SequenceExhausted;
            const per_rec_overhead = tls_record.record_header_len + 1 + tag_len;
            const overhead = std.math.mul(usize, count, per_rec_overhead) catch return error.RecordOverflow;
            total_wire = std.math.add(usize, total_wire, chunk.len) catch return error.RecordOverflow;
            total_wire = std.math.add(usize, total_wire, overhead) catch return error.RecordOverflow;
        }
        const rotate = try tls_record.needsKeyUpdate(self.app_write_seq, records, try self.writeLimit(suite));
        if (rotate) {
            var prepared = try self.prepareAppWrite(chunks);
            defer prepared.deinit();
            try out.appendSlice(out_allocator, prepared.bytes());
            prepared.commit();
            return;
        }
        // Validate sequence headroom before touching `out`.
        var check_seq = self.app_write_seq;
        for (0..@intCast(records)) |_| check_seq = (try tls_record.reserveAppSeq(check_seq)) + 1;

        try out.ensureUnusedCapacity(out_allocator, total_wire);
        const saved_len = out.items.len;
        const dest = out.allocatedSlice()[saved_len .. saved_len + total_wire];
        var seq = self.app_write_seq;
        var written: usize = 0;
        for (chunks) |chunk| {
            var off: usize = 0;
            while (true) {
                const n = @min(limit, chunk.len - off);
                const reserved = try tls_record.reserveAppSeq(seq);
                const sealed = try sealRecordInto(suite, &self.server_app_keys, reserved, .application_data, chunk[off..][0..n], dest[written..]);
                written += sealed.len;
                seq += 1;
                off += n;
                if (off == chunk.len) break;
            }
        }
        std.debug.assert(written == total_wire);
        out.items.len = saved_len + written;
        self.app_write_seq = seq;
    }

    /// Zero-steady-state-allocation counterpart to `decryptWithControlPolicy`.
    /// Appends decrypted application plaintext directly into `out`; returns
    /// `false` on a held KeyUpdate request without advancing `app_read_seq`.
    pub fn decryptWithControlPolicyInto(
        self: *Server,
        record: []const u8,
        policy: ControlPolicy,
        out: *std.ArrayList(u8),
        out_allocator: std.mem.Allocator,
    ) Error!bool {
        if (self.read_failed or self.app_write_active != null or self.state != .connected) return error.BadState;
        const saved_len = out.items.len;
        return self.decryptCandidateInto(record, policy, out, out_allocator) catch |err| {
            out.items.len = saved_len;
            if (err != error.OutOfMemory) self.read_failed = true;
            if (err == error.TlsAlert) self.discardPendingOutput();
            return err;
        };
    }

    fn decryptCandidateInto(
        self: *Server,
        record: []const u8,
        policy: ControlPolicy,
        out: *std.ArrayList(u8),
        out_allocator: std.mem.Allocator,
    ) Error!bool {
        const suite = self.selected_suite orelse return error.BadState;
        const seq = try tls_record.reserveAppSeq(self.app_read_seq);
        var inner_scratch: [tls_record.max_ciphertext_len]u8 = undefined;
        const opened = try openRecordInto(suite, &self.client_app_keys, seq, record, &inner_scratch);
        defer secureZero(inner_scratch[0..opened.inner_len]);
        if (self.record_size_limit_offered and opened.inner_len > self.receive_record_size_limit) return error.RecordOverflow;
        if (self.post_handshake_recv_len != 0 and opened.content_type != .handshake and opened.content_type != .alert) return error.BadHandshake;
        if (opened.content_type == .alert) {
            const alert = tls_alert.parse(opened.content) catch return error.BadRecord;
            self.peer_alert = alert;
            switch (alert.tls13Disposition()) {
                .user_canceled => {
                    self.app_read_seq = seq + 1;
                    return true;
                },
                .close_notify, .fatal => return error.TlsAlert,
            }
        }
        if (opened.content_type == .handshake) {
            const total = @as(usize, self.post_handshake_recv_len) + opened.content.len;
            if (opened.content.len == 0 or total > 5) return error.BadHandshake;
            var candidate: [5]u8 = @splat(0);
            @memcpy(candidate[0..self.post_handshake_recv_len], self.post_handshake_recv[0..self.post_handshake_recv_len]);
            @memcpy(candidate[self.post_handshake_recv_len..][0..opened.content.len], opened.content);
            const header = [_]u8{ 24, 0, 0, 1 };
            if (!std.mem.eql(u8, candidate[0..@min(total, 4)], header[0..@min(total, 4)]) or (total == 5 and candidate[4] > 1)) return error.BadHandshake;
            if (total == 5 and candidate[4] == 1 and policy == .hold_requested) return false;
            try self.handlePostHandshake(opened.content, seq + 1);
            return true;
        }
        if (opened.content_type != .application_data) return error.BadRecord;
        try out.appendSlice(out_allocator, opened.content);
        self.app_read_seq = seq + 1;
        return true;
    }

    pub const ControlPolicy = enum { software_reply, hold_requested };
    pub const Decrypted = union(enum) { plaintext: []u8, held_request };

    pub fn decrypt(self: *Server, record: []const u8) Error![]u8 {
        return switch (try self.decryptWithControlPolicy(record, .software_reply)) {
            .plaintext => |owned| owned,
            .held_request => unreachable,
        };
    }

    /// One authentication per incoming record. A held request returns without
    /// admission.
    pub fn decryptWithControlPolicy(self: *Server, record: []const u8, policy: ControlPolicy) Error!Decrypted {
        if (self.read_failed or self.app_write_active != null or self.state != .connected) return error.BadState;
        return self.decryptCandidate(record, policy) catch |err| {
            if (err != error.OutOfMemory) self.read_failed = true;
            if (err == error.TlsAlert) self.discardPendingOutput();
            return err;
        };
    }

    fn decryptCandidate(self: *Server, record: []const u8, policy: ControlPolicy) Error!Decrypted {
        const suite = self.selected_suite orelse return error.BadState;
        const seq = try tls_record.reserveAppSeq(self.app_read_seq);
        const opened = try openRecordAlloc(self.allocator, suite, &self.client_app_keys, seq, record);
        errdefer self.allocator.free(opened.content);
        if (self.record_size_limit_offered and opened.inner_len > self.receive_record_size_limit) return error.RecordOverflow;
        if (self.post_handshake_recv_len != 0 and opened.content_type != .handshake and opened.content_type != .alert) return error.BadHandshake;
        if (opened.content_type == .alert) {
            const alert = tls_alert.parse(opened.content) catch return error.BadRecord;
            self.peer_alert = alert;
            switch (alert.tls13Disposition()) {
                .user_canceled => {
                    const empty = try self.allocator.alloc(u8, 0);
                    self.allocator.free(opened.content);
                    self.app_read_seq = seq + 1;
                    return .{ .plaintext = empty };
                },
                .close_notify, .fatal => return error.TlsAlert,
            }
        }
        if (opened.content_type == .handshake) {
            const total = @as(usize, self.post_handshake_recv_len) + opened.content.len;
            if (opened.content.len == 0 or total > 5) return error.BadHandshake;
            var candidate: [5]u8 = @splat(0);
            @memcpy(candidate[0..self.post_handshake_recv_len], self.post_handshake_recv[0..self.post_handshake_recv_len]);
            @memcpy(candidate[self.post_handshake_recv_len..][0..opened.content.len], opened.content);
            const header = [_]u8{ 24, 0, 0, 1 };
            if (!std.mem.eql(u8, candidate[0..@min(total, 4)], header[0..@min(total, 4)]) or (total == 5 and candidate[4] > 1)) return error.BadHandshake;
            if (total == 5 and candidate[4] == 1 and policy == .hold_requested) {
                self.allocator.free(opened.content);
                return .held_request;
            }
            const empty = try self.allocator.alloc(u8, 0);
            errdefer self.allocator.free(empty);
            try self.handlePostHandshake(opened.content, seq + 1);
            self.allocator.free(opened.content);
            return .{ .plaintext = empty };
        }
        if (opened.content_type != .application_data) return error.BadRecord;
        self.app_read_seq = seq + 1;
        return .{ .plaintext = opened.content };
    }

    pub fn takePendingSend(self: *Server) Error!?[]u8 {
        if (self.failed_flight) |flight| {
            if (self.post_handshake_send.items.len == 0) {
                self.failed_flight = null;
                return flight;
            }
            const total = std.math.add(usize, flight.len, self.post_handshake_send.items.len) catch return error.BadRecord;
            const owned = try self.allocator.alloc(u8, total);
            @memcpy(owned[0..flight.len], flight);
            @memcpy(owned[flight.len..], self.post_handshake_send.items);
            self.discardPendingOutput();
            return owned;
        }
        if (self.post_handshake_send.items.len == 0) return null;
        return try self.post_handshake_send.toOwnedSlice(self.allocator);
    }

    /// Initiate a KeyUpdate towards the client: returns the record to send (caller
    /// owns) and rotates the server→client application keys. When `request_peer`
    /// is true the client is asked to update its keys in return.
    pub fn initiateKeyUpdate(self: *Server, request_peer: bool) Error![]u8 {
        if (self.app_write_active != null or self.close_notify_sent) return error.BadState;
        if (self.state != .connected) return error.BadState;
        const request: KeyUpdateRequest = if (request_peer) .requested else .not_requested;
        return self.buildKeyUpdateRecord(request);
    }

    /// Everything a successor process needs to keep decrypting/encrypting an
    /// ESTABLISHED TLS 1.3 connection: the negotiated suite, both application
    /// traffic secrets (so post-resume KeyUpdates still derive correctly), and
    /// the live record sequence numbers. Handshake-phase state (transcript,
    /// ephemeral key shares, handshake secrets) is deliberately NOT carried —
    /// it is dead once the handshake completes.
    pub const ResumeState = struct {
        suite: u16,
        client_app_secret: [max_hash_len]u8,
        server_app_secret: [max_hash_len]u8,
        exporter_master_secret: [max_hash_len]u8,
        exporter_master_secret_ready: bool,
        app_read_seq: u64,
        app_write_seq: u64,
        peer_record_size_limit_raw: u16,
        local_receive_policy: u16,
        record_size_limit_negotiated: bool,
        selected_alpn: []const u8,
        ku_prefix_len: u3,
        ku_prefix: [4]u8,
    };

    /// Canonical connected state. No configuration or key heuristic fills a
    /// missing field; exhausted counters remain an explicit legal state.
    pub fn validateResumeState(st: ResumeState) Error!void {
        const suite = try CipherSuite.fromWire(st.suite);
        if (!st.exporter_master_secret_ready or st.peer_record_size_limit_raw < 64 or
            st.local_receive_policy < 64 or st.local_receive_policy > tls_record.record_size_limit_max or
            st.selected_alpn.len > 255 or st.ku_prefix_len > 4) return error.BadState;
        if (!st.record_size_limit_negotiated and st.peer_record_size_limit_raw != tls_record.record_size_limit_max) return error.BadState;
        const hlen = suite.hashLen();
        for (st.client_app_secret[hlen..]) |byte| if (byte != 0) return error.BadState;
        for (st.server_app_secret[hlen..]) |byte| if (byte != 0) return error.BadState;
        for (st.exporter_master_secret[hlen..]) |byte| if (byte != 0) return error.BadState;
        const header = [_]u8{ 24, 0, 0, 1 };
        if (!std.mem.eql(u8, st.ku_prefix[0..st.ku_prefix_len], header[0..st.ku_prefix_len])) return error.BadState;
        for (st.ku_prefix[st.ku_prefix_len..]) |byte| if (byte != 0) return error.BadState;
    }

    /// Paired capture retains the original pending ciphertext without consuming
    /// it. The adapter must include this view in its prepared output inventory.
    pub const Capture = struct { state: ResumeState, pending_send: []const u8 };

    pub fn captureWithPending(self: *const Server) Error!Capture {
        if (self.failed_flight != null or self.read_failed or self.app_write_active != null or self.state != .connected) return error.BadState;
        const suite = self.selected_suite orelse return error.BadState;
        var prefix: [4]u8 = @splat(0);
        @memcpy(prefix[0..self.post_handshake_recv_len], self.post_handshake_recv[0..self.post_handshake_recv_len]);
        const st: ResumeState = .{
            .suite = @backingInt(suite),
            .client_app_secret = self.client_app_secret,
            .server_app_secret = self.server_app_secret,
            .exporter_master_secret = self.exporter_master_secret,
            .exporter_master_secret_ready = self.exporter_master_secret_ready,
            .app_read_seq = self.app_read_seq,
            .app_write_seq = self.app_write_seq,
            .peer_record_size_limit_raw = @intCast(self.peer_record_size_limit),
            .local_receive_policy = self.receive_record_size_limit,
            .record_size_limit_negotiated = self.record_size_limit_offered,
            .selected_alpn = self.selected_alpn orelse &.{},
            .ku_prefix_len = self.post_handshake_recv_len,
            .ku_prefix = prefix,
        };
        try validateResumeState(st);
        return .{ .state = st, .pending_send = self.post_handshake_send.items };
    }

    pub fn exportResume(self: *const Server) Error!ResumeState {
        const captured = try self.captureWithPending();
        if (captured.pending_send.len != 0) return error.BadState;
        return captured.state;
    }

    /// Restore policy for this connection from authenticated state. The supplied
    /// config controls only new handshakes and cannot reinterpret an old record.
    pub fn resumeConnected(allocator: Allocator, config: Config, st: ResumeState) Error!Server {
        try validateResumeState(st);
        var self = try Server.init(allocator, config);
        errdefer self.deinit();
        if (st.selected_alpn.len != 0) {
            self.owned_selected_alpn = try allocator.dupe(u8, st.selected_alpn);
            self.selected_alpn = self.owned_selected_alpn;
        }
        const suite = try CipherSuite.fromWire(st.suite);
        self.selected_suite = suite;
        self.client_app_secret = st.client_app_secret;
        self.server_app_secret = st.server_app_secret;
        self.exporter_master_secret = st.exporter_master_secret;
        self.exporter_master_secret_ready = st.exporter_master_secret_ready;
        try deriveTrafficKeys(suite, self.client_app_secret[0..suite.hashLen()], &self.client_app_keys);
        try deriveTrafficKeys(suite, self.server_app_secret[0..suite.hashLen()], &self.server_app_keys);
        self.app_read_seq = st.app_read_seq;
        self.app_write_seq = st.app_write_seq;
        self.peer_record_size_limit = st.peer_record_size_limit_raw;
        self.receive_record_size_limit = st.local_receive_policy;
        self.record_size_limit_offered = st.record_size_limit_negotiated;
        @memcpy(self.post_handshake_recv[0..4], &st.ku_prefix);
        self.post_handshake_recv_len = st.ku_prefix_len;
        self.state = .connected;
        return self;
    }

    /// A single bounded KU may span records, but its completion is the last
    /// byte of its record. Stage reply custody before either key epoch changes.
    fn handlePostHandshake(self: *Server, fragment: []const u8, next_seq: u64) Error!void {
        if (fragment.len == 0) return error.BadHandshake;
        const total = @as(usize, self.post_handshake_recv_len) + fragment.len;
        if (total > 5) return error.BadHandshake;
        var candidate: [5]u8 = @splat(0);
        @memcpy(candidate[0..self.post_handshake_recv_len], self.post_handshake_recv[0..self.post_handshake_recv_len]);
        @memcpy(candidate[self.post_handshake_recv_len..][0..fragment.len], fragment);
        if (candidate[0] != @backingInt(HandshakeType.key_update)) return error.BadHandshake;
        const header = [_]u8{ 24, 0, 0, 1 };
        if (!std.mem.eql(u8, candidate[0..@min(total, 4)], header[0..@min(total, 4)])) return error.BadHandshake;
        if (total < 5) {
            self.post_handshake_recv = candidate;
            self.post_handshake_recv_len = @intCast(total);
            self.app_read_seq = next_seq;
            return;
        }
        if (candidate[4] > 1) return error.BadHandshake;
        var rx_secret = self.client_app_secret;
        defer secureZero(&rx_secret);
        var rx_keys = self.client_app_keys;
        defer rx_keys.wipe();
        var tx_secret = self.server_app_secret;
        defer secureZero(&tx_secret);
        var tx_keys = self.server_app_keys;
        defer tx_keys.wipe();
        try self.applyKeyUpdate(&rx_secret, &rx_keys);
        var reply: ?[]u8 = null;
        defer if (reply) |owned| self.allocator.free(owned);
        if (candidate[4] == @backingInt(KeyUpdateRequest.requested)) {
            const suite = self.selected_suite orelse return error.BadState;
            const seq = try self.reserveControlSeq();
            const reply_hs = [_]u8{ @backingInt(HandshakeType.key_update), 0, 0, 1, 0 };
            reply = try sealRecordAlloc(self.allocator, suite, &self.server_app_keys, seq, .handshake, &reply_hs);
            try self.applyKeyUpdate(&tx_secret, &tx_keys);
            try self.post_handshake_send.ensureUnusedCapacity(self.allocator, reply.?.len);
        }
        // Allocation-free acceptance, including retained response and epochs.
        if (reply) |owned| {
            self.post_handshake_send.appendSliceAssumeCapacity(owned);
            self.server_app_secret = tx_secret;
            self.server_app_keys = tx_keys;
            self.app_write_seq = 0;
        }
        self.client_app_secret = rx_secret;
        self.client_app_keys = rx_keys;
        self.app_read_seq = 0;
        self.post_handshake_recv_len = 0;
        @memset(&self.post_handshake_recv, 0);
    }

    /// Build one KeyUpdate record sealed under the *current* server send keys,
    /// then rotate the server→client application keys so subsequent records use
    /// the new keys.
    fn buildKeyUpdateRecord(self: *Server, request: KeyUpdateRequest) Error![]u8 {
        if (self.read_failed) return error.BadState;
        const suite = self.selected_suite orelse return error.BadState;
        const hs = [_]u8{ @backingInt(HandshakeType.key_update), 0, 0, 1, @backingInt(request) };
        const seq = try self.reserveControlSeq();
        const record = try sealRecordAlloc(self.allocator, suite, &self.server_app_keys, seq, .handshake, &hs);
        errdefer self.allocator.free(record);
        var secret = self.server_app_secret;
        defer secureZero(&secret);
        var keys = self.server_app_keys;
        defer keys.wipe();
        try self.applyKeyUpdate(&secret, &keys);
        self.server_app_secret = secret;
        self.server_app_keys = keys;
        self.app_write_seq = 0;
        return record;
    }

    /// In-place KeyUpdate of one traffic secret and its derived keys.
    fn applyKeyUpdate(self: *Server, secret: *[max_hash_len]u8, keys: *TrafficKeys) Error!void {
        const suite = self.selected_suite orelse return error.BadState;
        switch (self.hashAlg()) {
            .sha256 => try applyKeyUpdateT(Sha256, suite, secret, keys),
            .sha384 => try applyKeyUpdateT(Sha384, suite, secret, keys),
        }
    }

    fn buildServerFlight(self: *Server, client_hello_body: []const u8, client_hello_raw: []const u8) Error![]u8 {
        var shared = switch (try self.processClientHello(client_hello_body, client_hello_raw)) {
            // With ECH accepted the HRR carries the §7.2.1 confirmation and the
            // retained HPKE context opens ClientHelloOuter2 (draft-ietf-tls-esni
            // §7.1.1); see `buildHelloRetryRequest` / `openSecondEch`.
            .retry => |group| return try self.buildHelloRetryRequest(group),
            .proceed => |s| s,
        };
        defer secureZero(&shared.buf);
        // No further ClientHello can follow: retire the ECH HPKE context.
        if (self.ech_ctx) |*ctx| {
            ctx.wipe();
            self.ech_ctx = null;
        }

        // ServerHello (plaintext handshake record).
        var sh_hs: std.ArrayList(u8) = .empty;
        defer sh_hs.deinit(self.allocator);
        try self.writeServerHello(&sh_hs);
        try self.appendTranscript(sh_hs.items);

        // Handshake keys are derived over CH + SH. The (EC)DHE secret is 32 bytes
        // for a classical group or 64 for either RFC 10024 ML-KEM-768 hybrid.
        try self.deriveHandshakeKeys(shared.buf[0..shared.len]);

        // The transcript owns one contiguous message flight. RFC 8449 applies
        // the peer's limit to every protected fragment, including handshake.
        var flight: std.ArrayList(u8) = .empty;
        defer flight.deinit(self.allocator);
        try self.writeEncryptedExtensions(&flight);
        if (!self.resumed) {
            if (self.request_client_cert) try self.writeCertificateRequest(&flight);
            try self.writeCertificate(&flight);
            try self.writeCertificateVerify(&flight);
        }
        try self.writeServerFinished(&flight);

        // Application keys are derived over CH..server Finished (matches client).
        try self.deriveApplicationKeys();

        const suite = self.selected_suite.?;
        const sh_record = try writePlainRecord(self.allocator, .handshake, sh_hs.items);
        defer self.allocator.free(sh_record);
        // RFC 8446 Appendix D.4: "The server sends a dummy change_cipher_spec
        // record immediately after its first handshake message. This may
        // either be after a ServerHello or a HelloRetryRequest." Exactly once:
        // after a HelloRetryRequest (which already carried it) the ServerHello
        // is NOT followed by a second CCS — a peer that expects only one (Go /
        // BoGo SendHelloRetryRequest-*) otherwise fails to decrypt the flight.
        const ccs_full = [_]u8{ @backingInt(tls_record.ContentType.change_cipher_spec), 0x03, 0x03, 0x00, 0x01, 0x01 };
        const ccs: []const u8 = if (self.hrr_sent) &.{} else &ccs_full;
        const encrypted = try sealRecordBatchAlloc(self.allocator, suite, &self.server_hs_keys, self.hs_write_seq, .handshake, flight.items, self.peer_record_size_limit);
        defer self.allocator.free(encrypted.bytes);
        const out = try self.allocator.alloc(u8, sh_record.len + ccs.len + encrypted.bytes.len);
        @memcpy(out[0..sh_record.len], sh_record);
        @memcpy(out[sh_record.len..][0..ccs.len], ccs);
        @memcpy(out[sh_record.len + ccs.len ..], encrypted.bytes);
        self.hs_write_seq = encrypted.next_seq;
        return out;
    }

    /// Build a HelloRetryRequest flight (RFC 8446 §4.1.4): a ServerHello carrying
    /// the magic random and a key_share naming the group the client must retry
    /// with. Per §4.4.1 the transcript's ClientHello1 is first replaced by the
    /// synthetic `message_hash` (handshake type 254), then the HRR is folded in.
    /// Returns the plaintext HRR record followed by a compatibility
    /// ChangeCipherSpec (caller owns).
    fn buildHelloRetryRequest(self: *Server, group: tls_keyshare.NamedGroup) Error![]u8 {
        self.selected_group = group;
        self.hrr_group = group;
        self.hrr_suite = self.selected_suite;
        self.hrr_sent = true;

        // At this point the transcript holds exactly ClientHello1, so
        // transcriptHash() yields Hash(CH1). Replace it with the message_hash:
        // 0xFE || uint24(Hash.length) || Hash(ClientHello1).
        var ch1_hash: [max_hash_len]u8 = undefined;
        const hlen = self.transcriptHash(&ch1_hash);
        self.transcript.clearRetainingCapacity();
        try self.transcript.append(self.allocator, 0xFE);
        try appendU24(self.allocator, &self.transcript, hlen);
        try self.transcript.appendSlice(self.allocator, ch1_hash[0..hlen]);

        var hrr_hs: std.ArrayList(u8) = .empty;
        defer hrr_hs.deinit(self.allocator);
        try self.writeHelloRetryRequest(&hrr_hs, group);
        // draft-ietf-tls-esni §7.2.1: with ClientHelloInner1 accepted, the HRR's
        // `encrypted_client_hello` extension (written last, as 8 zero bytes)
        // carries
        //   HKDF-Expand-Label(HKDF-Extract(0, ClientHelloInner1.random),
        //                     "hrr ech accept confirmation",
        //                     Transcript-Hash(ClientHelloInner1, HelloRetryRequestECHConf), 8)
        // where the transcript applies RFC 8446 §4.4.1's message_hash rule — so
        // it is exactly `self.transcript` (message_hash of the inner) followed
        // by this HRR with the confirmation still zero.
        if (self.ech_accepted) {
            if (hrr_hs.items.len < ech.confirmation_len) return error.BadHandshake;
            const conf_off = hrr_hs.items.len - ech.confirmation_len;
            var conf: std.ArrayList(u8) = .empty;
            defer conf.deinit(self.allocator);
            try conf.appendSlice(self.allocator, self.transcript.items);
            try conf.appendSlice(self.allocator, hrr_hs.items);
            var signal: [ech.confirmation_len]u8 = undefined;
            switch (self.hashAlg()) {
                inline else => |alg| {
                    const KS = if (alg == .sha256) Sha256 else Sha384;
                    const th = KS.transcriptHash(conf.items);
                    ech.acceptConfirmation(KS, &self.ech_inner_random, &th, .hello_retry_request, &signal) catch return error.BadHandshake;
                },
            }
            @memcpy(hrr_hs.items[conf_off..], &signal);
        }
        try self.appendTranscript(hrr_hs.items);

        const hrr_record = try writePlainRecord(self.allocator, .handshake, hrr_hs.items);
        defer self.allocator.free(hrr_record);
        const ccs = [_]u8{ @backingInt(tls_record.ContentType.change_cipher_spec), 0x03, 0x03, 0x00, 0x01, 0x01 };
        var out = try self.allocator.alloc(u8, hrr_record.len + ccs.len);
        @memcpy(out[0..hrr_record.len], hrr_record);
        @memcpy(out[hrr_record.len..], &ccs);
        return out;
    }

    /// Encode the HelloRetryRequest handshake message: a ServerHello whose random
    /// is the magic HRR value, echoing the legacy_session_id, with only the
    /// supported_versions (TLS 1.3) and a HRR key_share (the bare 2-byte group,
    /// RFC 8446 §4.2.8) extensions.
    fn writeHelloRetryRequest(self: *Server, out: *std.ArrayList(u8), group: tls_keyshare.NamedGroup) Error!void {
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(self.allocator);

        try appendU16(self.allocator, &body, tls_record.legacy_record_version);
        try body.appendSlice(self.allocator, &hello_retry_request_random);
        try body.append(self.allocator, @intCast(self.session_id_len));
        try body.appendSlice(self.allocator, self.legacy_session_id[0..self.session_id_len]);
        try appendU16(self.allocator, &body, @backingInt(self.selected_suite.?));
        try body.append(self.allocator, 0); // null compression

        var ext_storage: [64]u8 = undefined;
        var ext_builder = try tls_extension.Builder.begin(&ext_storage);
        var ver_buf: [2]u8 = undefined;
        try ext_builder.addTyped(.supported_versions, try tls_supported_versions.buildServer(&ver_buf, tls_supported_versions.tls13));
        var ks_buf: [2]u8 = undefined;
        std.mem.writeInt(u16, &ks_buf, group.toInt(), .big);
        try ext_builder.addTyped(.key_share, &ks_buf);
        // draft-ietf-tls-esni §7.2.1: an accepted ECH is confirmed in the HRR.
        // Placed LAST and zeroed here; `buildHelloRetryRequest` stamps the
        // confirmation into the final 8 bytes of the message.
        const zero_conf: [ech.confirmation_len]u8 = @splat(0);
        if (self.ech_accepted) try ext_builder.add(ech.extension_type, &zero_conf);
        try body.appendSlice(self.allocator, try ext_builder.finish());

        try writeHandshake(self.allocator, out, .server_hello, body.items);
    }

    // -----------------------------------------------------------------------
    // Encrypted Client Hello (ECH) — server acceptance, roadmap 5.1.
    //
    // draft-ietf-tls-esni §7. On a ClientHelloOuter carrying an openable
    // `encrypted_client_hello` (outer variant), the server HPKE-opens the sealed
    // EncodedClientHelloInner, reconstructs the ClientHelloInner (restoring the
    // outer's legacy_session_id and stripping the §6.1.3 zero padding), and runs
    // the whole rest of the handshake over that inner. Acceptance is signaled by
    // stamping the §7.2 confirmation into ServerHello.random[24..32].
    //
    // FAIL-SAFE on ClientHello1: no-ECH, ECH off (no keys), an unknown
    // config_id, a GREASE ECH extension (§6.2, indistinguishable from an unknown
    // config), a malformed outer offer, or an AEAD open failure yields null —
    // the caller proceeds with ClientHelloOuter (public_name). Once the payload
    // authenticates, malformed inner framing or semantics are fatal. OOM always
    // propagates.
    //
    // HelloRetryRequest (§7.1.1): an accepted inner that needs an HRR gets one
    // carrying the "hrr ech accept confirmation"; ClientHelloOuter2 must then
    // carry an ECH payload sealed under the SAME HPKE context (empty `enc`,
    // same config_id and cipher_suite), and its failure to do so is FATAL
    // (`openSecondEch`). ECH-over-PSK remains deferred.
    // -----------------------------------------------------------------------

    /// Attempt ECH acceptance for a ClientHelloOuter body. On success returns the
    /// owned, reconstructed ClientHelloInner handshake *message* (with header) and
    /// latches `ech_accepted` + `ech_inner_random`, retaining the HPKE context
    /// for a possible ClientHelloOuter2. Returns null when no key opens the
    /// payload; after an authenticated open, reconstruction errors are fatal.
    fn maybeOpenEch(self: *Server, outer_body: []const u8) Error!?[]u8 {
        if (self.config.ech_keys.len == 0) return null; // ECH off ⇒ byte-identical
        const found = locateOuterEch(outer_body) orelse return null;
        // The client offered ECH (found an OUTER ech extension) — record it even if
        // we cannot open it below, so retry_configs is sent ONLY in response to an
        // offer (draft §7.1), never unsolicited to a plain client.
        self.ech_offered = true;
        if (!hpke.kdfSupported(found.kdf_id) or !hpke.aeadSupported(found.aead_id)) return null;

        // ClientHelloOuterAAD (draft §5.2): the ClientHelloOuter body with the ECH
        // payload zeroed in place. The Onyx Server client authenticates over the
        // header-less ClientHello body (see tls_client.buildOuterEchBody), so the
        // server reconstructs the same base and zeroes only the payload region.
        const aad = try self.allocator.dupe(u8, outer_body);
        defer self.allocator.free(aad);
        @memset(aad[found.payload_off .. found.payload_off + found.payload.len], 0);

        // Trial-open every key whose config_id + HPKE suite match. On a config_id
        // collision each candidate is tried; the AEAD tag is the real gate. The
        // number of candidates is public (config_id is cleartext), so this loop
        // does not branch on any secret.
        for (self.config.ech_keys) |key| {
            const cfg = parseEchKeyConfig(key.config) orelse continue;
            if (cfg.config_id != found.config_id) continue;
            const expected_pk_len = hpke.kemPublicKeyLen(cfg.kem_id) orelse continue;
            const expected_enc_len = hpke.kemEncLen(cfg.kem_id) orelse continue;
            if (found.enc.len != expected_enc_len) continue;
            if (cfg.public_key.len != expected_pk_len) continue;
            if (!cfg.supportsSuite(found.kdf_id, found.aead_id)) continue;

            const info = try ech.buildInfo(self.allocator, cfg);
            defer self.allocator.free(info);
            // RFC 9180 §5.1 SetupBaseR, then Open as message 0. Keep a copy of
            // this exact suite context only on success so ClientHelloOuter2
            // opens as message 1 after HRR.
            var shared = hpke.decapAny(cfg.kem_id, found.enc, key.privateKeySlice()) catch continue;
            defer secureZero(&shared);
            var ctx: EchReceiverContext = if (cfg.kem_id == ech.kem_id and found.kdf_id == ech.kdf_id)
                if (found.aead_id == ech.aead_id_aes128_gcm)
                    .{ .aes128_gcm = hpke.Aes128Gcm.Context.setupBaseR(shared, info) }
                else
                    .{ .chacha20_poly1305 = hpke.ChaCha20Poly1305.Context.setupBaseR(shared, info) }
            else
                .{ .any = hpke.AnyContext.setupBaseR(cfg.kem_id, found.kdf_id, found.aead_id, shared, info) catch continue };
            defer ctx.wipe();
            const opened = ctx.open(self.allocator, aad, found.payload) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => continue, // AuthenticationFailed ⇒ try the next key
            };
            defer opened.deinit(self.allocator);
            // Authentication commits the offer to this key. Once open succeeds,
            // malformed authenticated framing or semantics are fatal and must
            // not fall back to ClientHelloOuter.
            const inner = try self.reconstructInnerHello(opened.bytes, outer_body, false);
            if (self.ech_ctx) |*old| old.wipe();
            self.ech_ctx = ctx;
            self.ech_config_id = found.config_id;
            self.ech_kdf_id = found.kdf_id;
            self.ech_aead_id = found.aead_id;
            return inner;
        }
        return null;
    }

    /// draft-ietf-tls-esni §7.1.1: open ClientHelloOuter2 after we accepted
    /// ClientHelloInner1 and sent a HelloRetryRequest. Unlike ClientHello1 this
    /// is FAIL-CLOSED: the client committed to ECH, so a missing extension is
    /// `MissingExtension` (missing_extension), a changed config_id /
    /// cipher_suite, a non-empty `enc`, a malformed extension or an inner whose
    /// random differs from ClientHelloInner1's is `EchHrrMismatch`
    /// (illegal_parameter), and a payload that does not open as the second
    /// message of the retained HPKE context is `EchDecryptError`
    /// (decrypt_error). Returns the owned ClientHelloInner2 message.
    fn openSecondEch(self: *Server, outer_body: []const u8) Error![]u8 {
        const ctx = if (self.ech_ctx) |*c| c else return error.BadState;
        if (!clientHelloHasExtension(outer_body, ech.extension_type)) return error.MissingExtension;
        const found = locateOuterEch(outer_body) orelse return error.EchHrrMismatch;
        if (found.config_id != self.ech_config_id or
            found.kdf_id != self.ech_kdf_id or
            found.aead_id != self.ech_aead_id or
            found.enc.len != 0) return error.EchHrrMismatch;

        // ClientHelloOuterAAD over the second outer (§5.2).
        const aad = try self.allocator.dupe(u8, outer_body);
        defer self.allocator.free(aad);
        @memset(aad[found.payload_off .. found.payload_off + found.payload.len], 0);
        const opened = ctx.open(self.allocator, aad, found.payload) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.EchDecryptError,
        };
        defer opened.deinit(self.allocator);
        return self.reconstructInnerHello(opened.bytes, outer_body, true) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.EchHrrMismatch,
        };
    }

    /// Rebuild the ClientHelloInner handshake message from a decrypted
    /// EncodedClientHelloInner: restore the ClientHelloOuter's legacy_session_id
    /// (the inner is sealed with an empty one, draft §5.1) and drop the §6.1.3 zero
    /// padding. The result is byte-identical to the ClientHelloInner the client
    /// retained for its own confirmation. For ClientHelloInner1 (`second` false)
    /// latches `ech_inner_random` and `ech_accepted` only once the message is
    /// fully built (no fallible op after). For ClientHelloInner2 (`second` true)
    /// the random must equal ClientHelloInner1's (RFC 8446 §4.1.2: a retried
    /// ClientHello keeps its random).
    fn reconstructInnerHello(self: *Server, encoded: []const u8, outer_body: []const u8, second: bool) Error![]u8 {
        const inner = try parseClientHelloView(encoded, true);
        if (inner.legacy_version != tls_supported_versions.tls12 or inner.session_id.len != 0) return error.IllegalParameter;
        if (second and !std.mem.eql(u8, inner.random, &self.ech_inner_random)) return error.IllegalParameter;
        // §6.1.3: every byte after the ClientHello structure is required to be
        // zero padding. Once authenticated, bad padding is a protocol error.
        for (encoded[inner.client_hello_len..]) |b| if (b != 0) return error.IllegalParameter;

        const outer = try parseClientHelloView(outer_body, false);
        if (second and !std.mem.eql(u8, outer.session_id, self.legacy_session_id[0..self.session_id_len])) return error.IllegalParameter;
        const extension_len = try rebuildEchInnerExtensions(inner.extensions, outer.extensions, null);
        const fixed_len = 2 + inner.random.len + 1 + outer.session_id.len + 2 + inner.cipher_suites.len + 1 + inner.compression_methods.len + 2;
        const body_len = std.math.add(usize, fixed_len, extension_len) catch return error.BadHandshake;
        if (body_len > outer_body.len or body_len > 0x00ff_ffff) return error.IllegalParameter;

        const msg_len = std.math.add(usize, 4, body_len) catch return error.BadHandshake;
        const owned = try self.allocator.alloc(u8, msg_len);
        errdefer self.allocator.free(owned);
        owned[0] = @backingInt(HandshakeType.client_hello);
        std.mem.writeInt(u24, owned[1..4], @intCast(body_len), .big);
        var pos: usize = 4;
        std.mem.writeInt(u16, owned[pos..][0..2], inner.legacy_version, .big);
        pos += 2;
        @memcpy(owned[pos..][0..inner.random.len], inner.random);
        pos += inner.random.len;
        owned[pos] = @intCast(outer.session_id.len);
        pos += 1;
        @memcpy(owned[pos..][0..outer.session_id.len], outer.session_id);
        pos += outer.session_id.len;
        std.mem.writeInt(u16, owned[pos..][0..2], @intCast(inner.cipher_suites.len), .big);
        pos += 2;
        @memcpy(owned[pos..][0..inner.cipher_suites.len], inner.cipher_suites);
        pos += inner.cipher_suites.len;
        owned[pos] = @intCast(inner.compression_methods.len);
        pos += 1;
        @memcpy(owned[pos..][0..inner.compression_methods.len], inner.compression_methods);
        pos += inner.compression_methods.len;
        std.mem.writeInt(u16, owned[pos..][0..2], @intCast(extension_len), .big);
        pos += 2;
        const rebuilt_exts = owned[pos .. pos + extension_len];
        const written_len = try rebuildEchInnerExtensions(inner.extensions, outer.extensions, rebuilt_exts);
        if (written_len != extension_len) return error.BadHandshake;
        try validateReconstructedEchInner(inner.legacy_version, rebuilt_exts);

        // Latch only after the last fallible operation. On ClientHello1, a
        // failed reconstruction leaves acceptance uncommitted and propagates
        // the authenticated framing/semantic error to the caller.
        if (!second) {
            @memcpy(&self.ech_inner_random, inner.random);
            self.ech_accepted = true;
        }
        return owned;
    }

    fn processClientHello(self: *Server, body: []const u8, raw: []const u8) Error!ClientHelloOutcome {
        var c = Cursor.init(body);
        // RFC 8446 §4.2.1: with supported_versions present the server MUST NOT
        // use legacy_version for negotiation. It is checked after the extension
        // block, only against the TLS 1.x floor (see below).
        const legacy_version = try c.readU16();
        _ = try c.take(32); // client random (unused by the server key schedule)
        const sid = try c.take(try c.readU8());
        if (sid.len > self.legacy_session_id.len) return error.BadHandshake;
        @memcpy(self.legacy_session_id[0..sid.len], sid);
        self.session_id_len = sid.len;

        const suites_block = try c.take(try c.readU16());
        const comp = try c.take(try c.readU8());
        const ext_block = try c.take(try c.readU16());
        // RFC 8446 §4.1.2: the extensions block ends the ClientHello; anything
        // after it is a decode error, never silently ignored.
        if (c.remaining() != 0) return error.BadHandshake;
        // RFC 8446 §4.1.2: "For every TLS 1.3 ClientHello, this vector MUST
        // contain exactly one byte, set to zero ... If a TLS 1.3 ClientHello is
        // received with any other value in this field, the server MUST abort the
        // handshake with an "illegal_parameter" alert."
        if (comp.len != 1 or comp[0] != 0) return error.IllegalParameter;
        const full_suite = pickSuite(suites_block) orelse return error.UnsupportedCipherSuite;
        try validateHrrSuiteCommitment(self.hrr_sent, self.hrr_suite, full_suite);

        var offered_tls13 = false;
        var offered_key_share = false; // §9.2 key_share/supported_groups pairing
        var offered_psk_modes = false; // §4.2.9: required alongside pre_shared_key
        var offered_alpn = false; // RFC 7301 §3.2: refusal only when offered
        var x25519_share: ?[]const u8 = null;
        var p256_share: ?[]const u8 = null;
        var hybrid_share: ?[]const u8 = null; // X25519MLKEM768 (post-quantum)
        var p256_hybrid_share: ?[]const u8 = null; // SecP256r1MLKEM768 (post-quantum)
        var p384_hybrid_share: ?[]const u8 = null; // SecP384r1MLKEM1024 (post-quantum)
        var mlkem512_share: ?[]const u8 = null; // MLKEM512
        var mlkem768_share: ?[]const u8 = null; // MLKEM768
        var mlkem1024_share: ?[]const u8 = null; // MLKEM1024
        var key_share_data: ?[]const u8 = null;
        var offered_groups: ?[]const u8 = null; // supported_groups body (for HRR)
        var offered_cert_compression: ?cert_compression.Algorithm = null; // RFC 8879
        var offered_rpk = false; // RFC 7250: client will accept a RawPublicKey server cert
        var offered_client_rpk = false; // RFC 7250: client can present a RawPublicKey cert
        var psk_modes_ok = false;
        var psk_ext: ?[]const u8 = null;
        var offered_early_data = false;
        var offered_record_size_limit = false; // RFC 8449: echo only when offered
        var dc_offer: ?[]const u8 = null; // RFC 9345: client's delegated_credential SignatureSchemeList
        // Re-capture the sig-alg lists fresh per ClientHello (so a CH2 that drops
        // an extension is reflected, not left stale from CH1).
        if (self.client_sig_algs) |old| {
            self.allocator.free(old);
            self.client_sig_algs = null;
        }
        if (self.client_sig_algs_cert) |old| {
            self.allocator.free(old);
            self.client_sig_algs_cert = null;
        }
        // RFC 8446 §4.2: "There MUST NOT be more than one extension of the
        // same type in a given extension block." `ext_type` is the raw wire
        // u16, so a full 65536-bit set (one bit per possible value, 8 KiB on
        // the stack for this one ClientHello parse) makes membership exact —
        // no false collisions between distinct types. A conforming peer never
        // repeats a type; one that does is fail-closed rejected before any of
        // its extension handling below runs.
        // ALPN is re-selected from each ClientHello (§4.1.2 forbids a CH2 change).
        self.selected_alpn = null;
        var seen_ext_types = std.bit_set.StaticBitSet(std.math.maxInt(u16) + 1).empty;
        var it = tls_extension.Iterator.init(ext_block);
        while (try it.next()) |ext| {
            if (seen_ext_types.isSet(ext.ext_type)) return error.BadHandshake;
            seen_ext_types.set(ext.ext_type);
            switch (ext.typed()) {
                .supported_versions => {
                    if (tls_supported_versions.clientOffers(ext.data, tls_supported_versions.tls13)) offered_tls13 = true;
                },
                .supported_groups => offered_groups = ext.data,
                .key_share => {
                    offered_key_share = true;
                    key_share_data = ext.data;
                },
                .alpn => {
                    offered_alpn = true;
                    try self.maybeSelectAlpn(ext.data);
                },
                .server_name => try validateServerNameExtension(ext.data),
                .status_request => self.client_requested_ocsp = true,
                .compress_certificate => if (self.config.enable_cert_compression) {
                    // RFC 8879: remember the first algorithm we can produce (zlib).
                    offered_cert_compression = cert_compression.pickSupported(ext.data);
                },
                .server_certificate_type => if (self.config.enable_raw_public_key) {
                    // RFC 7250: the client offers a `CertificateType types<1..2^8-1>`
                    // list it will accept for the SERVER certificate. Negotiate
                    // RawPublicKey iff the client listed it. A malformed list is a
                    // protocol violation (like record_size_limit) and is fatal — but
                    // only ever parsed when the server is configured for RPK, so a
                    // default (RPK-off) server never rejects on this.
                    var types_buf: [std.math.maxInt(u8)]tls_extension.CertificateType = undefined;
                    const types = tls_extension.parseCertTypeList(ext.data, &types_buf) catch
                        return error.BadHandshake;
                    for (types) |t| if (t == .raw_public_key) {
                        offered_rpk = true;
                    };
                },
                .client_certificate_type => if (self.request_client_cert and self.config.enable_raw_public_key) {
                    // RFC 7250: the client offers the certificate types it can
                    // present if we later send CertificateRequest. Select RPK
                    // only for opt-in mTLS; default servers ignore the extension.
                    var types_buf: [std.math.maxInt(u8)]tls_extension.CertificateType = undefined;
                    const types = tls_extension.parseCertTypeList(ext.data, &types_buf) catch
                        return error.BadHandshake;
                    for (types) |t| if (t == .raw_public_key) {
                        offered_client_rpk = true;
                    };
                },
                .record_size_limit => {
                    if (offered_record_size_limit) return error.InvalidRecordSizeLimit;
                    // RFC 8449: 2-byte value in [64, 2^14+1]; else illegal_parameter.
                    if (ext.data.len != 2) return error.InvalidRecordSizeLimit;
                    const limit = std.mem.readInt(u16, ext.data[0..2], .big);
                    if (limit < tls_record.record_size_limit_min) return error.InvalidRecordSizeLimit;
                    self.peer_record_size_limit = limit;
                    offered_record_size_limit = true;
                },
                .signature_algorithms => {
                    // Captured only for the opt-in signature_algorithms_cert chain
                    // check; the CertificateVerify scheme selection is unchanged.
                    // Free-if-present guards against a duplicate extension leaking.
                    if (self.client_sig_algs) |old| self.allocator.free(old);
                    self.client_sig_algs = try self.allocator.dupe(u8, ext.data);
                },
                .signature_algorithms_cert => {
                    // The vector grammar applies independently of our optional
                    // policy for selecting the local certificate chain.
                    const schemes = tls_signature_scheme.parse(ext.data) catch return error.BadHandshake;
                    if (schemes.remaining() == 0) return error.BadHandshake;
                    if (self.config.enforce_cert_signature_algorithms)
                        self.client_sig_algs_cert = try self.allocator.dupe(u8, ext.data);
                },
                .psk_key_exchange_modes => {
                    offered_psk_modes = true;
                    psk_modes_ok = pskModesAllowDhe(ext.data);
                },
                .delegated_credential => {
                    // RFC 9345: the body is a SignatureSchemeList of the schemes the
                    // client will accept as a DC's dc_cert_verify_algorithm. It is
                    // matched against the DC of the certificate SNI selects, which
                    // is only known after this loop (see below).
                    dc_offer = ext.data;
                },
                .early_data => {
                    if (ext.data.len != 0) return error.BadHandshake;
                    offered_early_data = true;
                },
                .pre_shared_key => {
                    // RFC 8446 §4.2.11: "servers MUST check that it is the last
                    // extension and otherwise fail the handshake with an
                    // "illegal_parameter" alert."
                    if (it.remaining() != 0) return error.IllegalParameter;
                    psk_ext = ext.data;
                },
                else => {},
            }
        }

        if (!offered_tls13) return error.ProtocolVersion;
        // RFC 8446 §4.1.2 / §4.2.1: legacy_version is not used for negotiation
        // once supported_versions selects TLS 1.3, and RFC 8446 Appendix D
        // tolerates any value at or above TLS 1.0 there (BoGo
        // VersionTolerance-TLS13 / IgnoreLegacyVersion-TLS13). Below TLS 1.0
        // (SSL 3.0 or garbage) is refused.
        if (legacy_version < 0x0301) return error.ProtocolVersion;
        // RFC 8446 §9.2: a ClientHello "If containing a "supported_groups"
        // extension, it MUST also contain a "key_share" extension, and vice
        // versa", and without "pre_shared_key" it MUST contain
        // "supported_groups"; otherwise abort with "missing_extension".
        if (offered_key_share != (offered_groups != null)) return error.MissingExtension;
        if (psk_ext == null and offered_groups == null) return error.MissingExtension;
        if (offered_groups) |groups_data| {
            // RFC 9846 requires a supported_groups list without duplicates and
            // requires ClientHello key shares to be a same-order subsequence of
            // that list. A share for an unadvertised group, duplicate share, or
            // out-of-order share is therefore illegal_parameter. GREASE remains
            // valid when it appears in both lists, and is ignored for selection.
            // The extension-type bitmap is no longer needed after the extension
            // loop. Reuse its fixed 8 KiB storage instead of adding a second
            // full-registry bitmap to this parser's stack frame.
            seen_ext_types = .empty;
            var group_iter = supported_groups.parse(groups_data) catch return error.BadHandshake;
            if (group_iter.remaining() == 0) return error.BadHandshake;
            while (group_iter.nextRaw()) |raw_group| {
                if (seen_ext_types.isSet(raw_group)) return error.IllegalParameter;
                seen_ext_types.set(raw_group);
            }

            const key_data = key_share_data orelse return error.MissingExtension;
            var shares = tls_keyshare.parseClientShares(key_data) catch return error.BadHandshake;
            var ordered_groups = supported_groups.parse(groups_data) catch return error.BadHandshake;
            var share_count: usize = 0;
            var only_share_group: ?u16 = null;
            while (shares.next() catch return error.BadHandshake) |entry| {
                share_count += 1;
                only_share_group = entry.group.toInt();
                var advertised_in_order = false;
                while (ordered_groups.nextRaw()) |raw_group| {
                    if (raw_group == entry.group.toInt()) {
                        advertised_in_order = true;
                        break;
                    }
                }
                if (!advertised_in_order) return error.IllegalParameter;

                // A known group's KeyShareEntry must use its exact fixed wire
                // size. In particular, never treat a malformed hybrid share as
                // an absent offer and silently continue with another group.
                if (entry.group == .x25519) {
                    if (entry.key_exchange.len != kx.X25519Kx.public_len) return error.IllegalParameter;
                    x25519_share = entry.key_exchange;
                } else if (entry.group == .secp256r1) {
                    if (entry.key_exchange.len != ecdh_p256.public_length) return error.IllegalParameter;
                    p256_share = entry.key_exchange;
                } else if (entry.group == .x25519mlkem768) {
                    if (entry.key_exchange.len != hybrid_client_share_len) return error.IllegalParameter;
                    hybrid_share = entry.key_exchange;
                } else if (entry.group == .secp256r1mlkem768) {
                    if (entry.key_exchange.len != p256_hybrid_client_share_len) return error.IllegalParameter;
                    p256_hybrid_share = entry.key_exchange;
                } else if (entry.group == .secp384r1mlkem1024) {
                    if (entry.key_exchange.len != p384_hybrid_client_share_len) return error.IllegalParameter;
                    p384_hybrid_share = entry.key_exchange;
                } else if (entry.group == .mlkem512) {
                    if (entry.key_exchange.len != mlkem512_ek_len) return error.IllegalParameter;
                    mlkem512_share = entry.key_exchange;
                } else if (entry.group == .mlkem768) {
                    if (entry.key_exchange.len != mlkem_ek_len) return error.IllegalParameter;
                    mlkem768_share = entry.key_exchange;
                } else if (entry.group == .mlkem1024) {
                    if (entry.key_exchange.len != mlkem1024_ek_len) return error.IllegalParameter;
                    mlkem1024_share = entry.key_exchange;
                }
            }
            // RFC 9846: after a HelloRetryRequest, ClientHello2 contains one
            // key_share entry, and it names exactly the group requested.
            if (self.hrr_sent and
                (share_count != 1 or only_share_group.? != self.hrr_group.toInt()))
            {
                return error.IllegalParameter;
            }
        }
        // RFC 8446 §4.2.9: "If clients offer "pre_shared_key" without a
        // "psk_key_exchange_modes" extension, servers MUST abort the handshake."
        if (comptime armor_tls_v2_enabled) {
            if (self.v2_identity != null and (psk_ext != null or offered_early_data))
                return error.IllegalParameter;
        }
        if (psk_ext != null and !offered_psk_modes) return error.MissingExtension;
        // RFC 7301 §3.2: with ALPN configured and offered but no protocol in
        // common, the server SHALL send a fatal "no_application_protocol" alert.
        // A client that offers no ALPN at all still proceeds (plain IRC clients).
        if (offered_alpn and self.selected_alpn == null and
            self.config.alpn_protocols.len != 0 and self.config.alpn_mismatch_fatal)
        {
            return error.NoApplicationProtocol;
        }
        self.selected_suite = full_suite;
        self.cert_compression = offered_cert_compression;
        self.server_cert_type_rpk = offered_rpk;
        self.client_cert_type_rpk = offered_client_rpk;
        // SNI (RFC 6066): pin the cert on ClientHello1. On ClientHello2 the SNI
        // MUST be unchanged (RFC 8446 §4.1.2 — it is not among the fields a client
        // may alter across a HelloRetryRequest), so verify CH2's host_name digest
        // matches CH1's and keep the pinned `sni_cert`; a mismatch is a protocol
        // violation (and a would-be cert-selection swap) and is fatal.
        const sni_name = sni.extractOptional(raw);
        if (self.hrr_sent) {
            if (!sniDigestEql(self.ch1_sni_digest, sniDigest(sni_name))) return error.BadHandshake;
        } else {
            self.ch1_sni_digest = sniDigest(sni_name);
            self.sni_cert = self.selectSniCert(sni_name);
            self.use_pq_cert = self.selectPqCert();
        }
        if (comptime armor_tls_v2_enabled) {
            if (self.v2_identity != null)
                try self.selectV2Identity(sni_name, full_suite.hashLen(), self.hrr_sent);
        }
        // RFC 9345: re-derived fresh per ClientHello (so ClientHello2 re-reads it)
        // against the DC bound to the selected certificate. Present it only if
        // the client accepts its scheme; a malformed list `offers` nothing
        // (fail-closed). No DC for that cert => a no-op (byte-identical).
        self.client_accepts_dc = false;
        if (dc_offer) |offer| {
            if (self.selectedDelegatedCredentialScheme()) |scheme| {
                self.client_accepts_dc = tls_signature_scheme.offers(offer, tls_signature_scheme.SignatureScheme.fromInt(scheme));
            }
        }
        self.resumed = false;
        self.record_size_limit_offered = offered_record_size_limit;
        self.early_data_offered = offered_early_data;
        self.early_data_accepted = false;
        self.early_data_done = !offered_early_data;
        self.accepted_early_data_limit = 0;
        self.accepted_psk_len = 0;
        self.accepted_age_within_window = false;

        // HelloRetryRequest (RFC 8446 §4.1.4): if the client offered no key_share
        // we can use but DID advertise a group we support, ask it to retry with
        // that group rather than failing. Decided BEFORE PSK/0-RTT so we never
        // accept early data on a hello we are about to bounce, and only once per
        // connection — a second hello still lacking a usable share is fatal below.
        // RFC 8446 §4.2.7/§4.2.8: the server picks the key-exchange group by ITS
        // preference (`Config.groups`, validated at init) among the groups for
        // which the client sent a usable share. Shares for groups the operator
        // did not enable, unknown groups, and RFC 8701 GREASE entries are
        // ignored, never selected.
        var chosen: ?tls_keyshare.NamedGroup = null;
        for (self.config.groups) |g| {
            const present = switch (g) {
                .x25519 => x25519_share != null,
                .secp256r1 => p256_share != null,
                .x25519mlkem768 => hybrid_share != null,
                .secp256r1mlkem768 => p256_hybrid_share != null,
                .secp384r1mlkem1024 => p384_hybrid_share != null,
                .mlkem512 => mlkem512_share != null,
                .mlkem768 => mlkem768_share != null,
                .mlkem1024 => mlkem1024_share != null,
                else => false,
            };
            if (present) {
                chosen = tls_keyshare.NamedGroup.fromInt(g.toInt());
                break;
            }
        }
        if (chosen == null and !self.hrr_sent) {
            if (offered_groups) |groups| {
                // §4.1.4: HRR names the most preferred configured group the
                // client advertised in supported_groups (GREASE never matches).
                if (supported_groups.selectPreferred(groups, self.config.groups)) |g| {
                    return ClientHelloOutcome{ .retry = tls_keyshare.NamedGroup.fromInt(g.toInt()) };
                }
            }
        }

        // On ClientHello2, RFC 9846 §4.3.10 and RFC 8446 §4.1.2 require exactly
        // one KeyShareEntry naming the group requested by HRR. The extension
        // parser above has already rejected a wrong group or any extra entry.
        if (self.hrr_sent) {
            // §4.1.2: the client MUST remove early_data in ClientHello2 — 0-RTT is
            // not permitted after a HelloRetryRequest. Reject a peer that kept it.
            if (offered_early_data) return error.BadHandshake;
            const retry_present = switch (self.hrr_group) {
                .x25519 => x25519_share != null,
                .secp256r1 => p256_share != null,
                .x25519mlkem768 => hybrid_share != null,
                .secp256r1mlkem768 => p256_hybrid_share != null,
                .secp384r1mlkem1024 => p384_hybrid_share != null,
                .mlkem512 => mlkem512_share != null,
                .mlkem768 => mlkem768_share != null,
                .mlkem1024 => mlkem1024_share != null,
                else => return error.BadHandshake,
            };
            if (!retry_present) return error.BadHandshake;
            chosen = self.hrr_group;
        }

        if (psk_ext) |ext| {
            // RFC 8446 §4.2.11: the extension is validated structurally (and its
            // identity/binder counts compared) whether or not psk_dhe_ke allows
            // this server to use it.
            if (try self.tryAcceptPsk(suites_block, raw, ext, psk_modes_ok)) |suite| {
                self.selected_suite = suite;
                self.resumed = true;
                // Accept 0-RTT only when the limit is non-zero AND this PSK
                // binder has not been seen before (anti-replay) AND the
                // reported ticket age is inside the §8.2–8.3 freshness window
                // (`accepted_age_within_window`, set in tryAcceptPsk). Any of
                // these failing still resumes via 1-RTT; only early data is
                // refused. The replay check runs LAST (after the window) so a
                // stale-age attempt does not consume a binder-ring slot.
                if (offered_early_data and
                    self.receive_record_size_limit == tls_record.record_size_limit_max and
                    self.accepted_early_data_limit > 0 and
                    self.accepted_age_within_window)
                {
                    const guard = self.config.replay_guard orelse &builtin_0rtt_replay;
                    const skew_ms: u64 = self.config.early_data_age_skew_ms;
                    const replay_ttl_s: u32 = @intCast(@min(@as(u64, max_ticket_lifetime_seconds), (@divTrunc(skew_ms + 999, 1000) * 2) + 1));
                    const replay_ok = if (self.config.now_unix_seconds) |now_s|
                        guard.checkAndRecordAt(
                            self.accepted_binder[0..self.accepted_binder_len],
                            now_s,
                            replay_ttl_s,
                        )
                    else
                        guard.checkAndRecord(self.accepted_binder[0..self.accepted_binder_len]);
                    if (replay_ok) {
                        self.early_data_accepted = true;
                        self.early_data_done = false;
                        try self.deriveClientEarlyTrafficKeys();
                    }
                }
            }
        }
        if (!self.early_data_accepted) self.early_data_done = true;

        // Key exchange over the group chosen above by `Config.groups` order (the
        // default prefers the X25519MLKEM768 hybrid for post-quantum
        // confidentiality against harvest-now-decrypt-later, then X25519, then
        // secp256r1).
        const group = chosen orelse return error.UnsupportedGroup;
        // RFC 8446 §4.4.3: pick the CertificateVerify scheme from the client's
        // signature_algorithms BEFORE any ServerHello, so a client whose list
        // this key cannot satisfy gets a plaintext handshake_failure.
        if (!self.resumed) {
            if (comptime armor_tls_v2_enabled) {
                if (self.v2_identity == null) try self.selectCertVerifyScheme();
            } else {
                try self.selectCertVerifyScheme();
            }
        }
        switch (group) {
            .x25519mlkem768 => {
                const peer = hybrid_share.?;
                // X25519MLKEM768 (0x11ec): client share = ml-kem_ek(1184) || x25519_pk(32).
                self.selected_group = .x25519mlkem768;

                // X25519 ECDH against the classical half of the client share.
                var x_peer: kx.PublicKey = undefined;
                @memcpy(&x_peer, peer[mlkem_ek_len .. mlkem_ek_len + x25519_pub_len]);
                var x_secret = kx.X25519Kx.sharedSecret(&self.x25519_pair.secret_key, x_peer) catch return error.BadHandshake;
                defer x_secret.wipe();

                // ML-KEM-768 encapsulate against the PQ half, with fresh entropy.
                var ek: [mlkem_ek_len]u8 = undefined;
                @memcpy(&ek, peer[0..mlkem_ek_len]);
                const mlkem_pk = MlKem768.PublicKey.fromBytes(&ek) catch return error.BadHandshake;
                var seed: [MlKem768.encaps_seed_length]u8 = undefined;
                try osEntropy(&seed);
                var enc = mlkem_pk.encapsDeterministic(&seed);
                secureZero(&seed);
                defer secureZero(&enc.shared_secret);

                // Server share (emitted in ServerHello): ml-kem_ct(1088) || x25519_pk(32).
                @memcpy(self.hybrid_keyshare[0..mlkem_ct_len], &enc.ciphertext);
                @memcpy(self.hybrid_keyshare[mlkem_ct_len..hybrid_server_share_len], &self.x25519_pair.public_key);

                // Combined (EC)DHE secret fed to the key schedule: ml-kem_ss || x25519_ss.
                var out = KexShared{ .len = 64 };
                @memcpy(out.buf[0..32], &enc.shared_secret);
                var x_ss = x_secret.declassify();
                defer secureZero(&x_ss);
                @memcpy(out.buf[32..64], &x_ss);
                return ClientHelloOutcome{ .proceed = out };
            },
            .secp256r1mlkem768 => {
                const peer = p256_hybrid_share.?;
                self.selected_group = .secp256r1mlkem768;

                // RFC 10024 client order is SEC1 P-256 point || ML-KEM-768
                // encapsulation key. Both selected components are validated
                // before any ServerHello share is committed.
                var ecdh_ss = ecdh_p256.sharedSecret(
                    self.p256_pair.secret,
                    peer[0..ecdh_p256.public_length].*,
                ) catch |err| switch (err) {
                    error.InvalidPublicKey, error.IdentityElement => return error.IllegalParameter,
                    else => return error.InternalError,
                };
                defer secureZero(&ecdh_ss);

                var ek: [mlkem_ek_len]u8 = undefined;
                @memcpy(&ek, peer[ecdh_p256.public_length..]);
                const mlkem_pk = MlKem768.PublicKey.fromBytes(&ek) catch return error.IllegalParameter;
                var seed: [MlKem768.encaps_seed_length]u8 = undefined;
                defer secureZero(&seed);
                try osEntropy(&seed);
                var enc = mlkem_pk.encapsDeterministic(&seed);
                defer secureZero(&enc.shared_secret);

                // The server share reverses only the KEM role: its P-256 point
                // comes first, followed by the fresh ML-KEM ciphertext.
                @memcpy(self.hybrid_keyshare[0..ecdh_p256.public_length], &self.p256_pair.public_sec1);
                @memcpy(self.hybrid_keyshare[ecdh_p256.public_length..p256_hybrid_server_share_len], &enc.ciphertext);

                var out = KexShared{ .len = 64 };
                @memcpy(out.buf[0..32], &ecdh_ss);
                @memcpy(out.buf[32..64], &enc.shared_secret);
                return ClientHelloOutcome{ .proceed = out };
            },
            .secp384r1mlkem1024 => {
                const peer = p384_hybrid_share.?;
                self.selected_group = .secp384r1mlkem1024;
                if (self.p384_pair == null) {
                    self.p384_pair = ecdh_p384.generate() catch return error.InternalError;
                }
                const p384_pair = &self.p384_pair.?;

                var ecdh_ss = ecdh_p384.sharedSecret(
                    p384_pair.secret,
                    peer[0..ecdh_p384.public_length].*,
                ) catch |err| switch (err) {
                    error.InvalidPublicKey, error.IdentityElement => return error.IllegalParameter,
                    else => return error.InternalError,
                };
                defer secureZero(&ecdh_ss);

                var ek: [mlkem1024_ek_len]u8 = undefined;
                @memcpy(&ek, peer[ecdh_p384.public_length..]);
                const mlkem_pk = MlKem1024.PublicKey.fromBytes(&ek) catch return error.IllegalParameter;
                var seed: [MlKem1024.encaps_seed_length]u8 = undefined;
                defer secureZero(&seed);
                try osEntropy(&seed);
                var enc = mlkem_pk.encapsDeterministic(&seed);
                defer secureZero(&enc.shared_secret);

                @memcpy(self.hybrid_keyshare[0..ecdh_p384.public_length], &p384_pair.public_sec1);
                @memcpy(self.hybrid_keyshare[ecdh_p384.public_length..p384_hybrid_server_share_len], &enc.ciphertext);

                var out = KexShared{ .len = 80 };
                @memcpy(out.buf[0..ecdh_p384.scalar_length], &ecdh_ss);
                @memcpy(out.buf[ecdh_p384.scalar_length..80], &enc.shared_secret);
                return ClientHelloOutcome{ .proceed = out };
            },
            .mlkem512 => {
                const peer = mlkem512_share.?;
                self.selected_group = .mlkem512;
                return ClientHelloOutcome{ .proceed = try self.encapsMlKem(MlKem512, peer) };
            },
            .mlkem768 => {
                const peer = mlkem768_share.?;
                self.selected_group = .mlkem768;
                return ClientHelloOutcome{ .proceed = try self.encapsMlKem(MlKem768, peer) };
            },
            .mlkem1024 => {
                const peer = mlkem1024_share.?;
                self.selected_group = .mlkem1024;
                return ClientHelloOutcome{ .proceed = try self.encapsMlKem(MlKem1024, peer) };
            },
            .x25519 => {
                const peer = x25519_share.?;
                self.selected_group = .x25519;
                var peer_pub: kx.PublicKey = undefined;
                @memcpy(&peer_pub, peer);
                var secret = kx.X25519Kx.sharedSecret(&self.x25519_pair.secret_key, peer_pub) catch return error.BadHandshake;
                defer secret.wipe();
                var out = KexShared{ .len = 32 };
                var ss = secret.declassify();
                defer secureZero(&ss);
                @memcpy(out.buf[0..32], &ss);
                return ClientHelloOutcome{ .proceed = out };
            },
            .secp256r1 => {
                const peer = p256_share.?;
                self.selected_group = .secp256r1;
                var ss = ecdh_p256.sharedSecret(self.p256_pair.secret, peer[0..ecdh_p256.public_length].*) catch return error.BadHandshake;
                defer secureZero(&ss);
                var out = KexShared{ .len = 32 };
                @memcpy(out.buf[0..32], &ss);
                return ClientHelloOutcome{ .proceed = out };
            },
            else => return error.UnsupportedGroup,
        }
    }

    /// RFC 8446 §4.2.11 server-side PSK selection.
    ///
    /// The `pre_shared_key` body is validated structurally first, whether or not
    /// it will be used: a malformed body or an empty identity/binder list is a
    /// decode error, and differing identity and binder counts are
    /// `illegal_parameter`. When `psk_dhe_ok` (the client's
    /// psk_key_exchange_modes allows psk_dhe_ke, §4.2.9) the identities are tried
    /// in order and the FIRST one this server can use (a ticket that opens under
    /// the current or previous key, names an offered cipher suite with a matching
    /// hash and, once a clock is configured, is inside its lifetime) is selected.
    /// "Prior to accepting PSK key establishment, the server MUST validate the
    /// corresponding binder value ... If this value is not present or does not
    /// validate, the server MUST abort the handshake": a wrong-length or invalid
    /// binder for the selected identity is fatal `decrypt_error`, never a silent
    /// fall back to a full handshake. Identities this server cannot use are
    /// skipped (their binders are not inspected) and, if none is usable, the
    /// handshake proceeds without a PSK.
    fn tryAcceptPsk(self: *Server, suites_block: []const u8, client_hello_raw: []const u8, psk_ext: []const u8, psk_dhe_ok: bool) Error!?CipherSuite {
        const parsed = tls_psk.parseClientPsk(psk_ext) catch return error.BadHandshake;
        var identity_count: usize = 0;
        var binder_count: usize = 0;
        {
            var ids = parsed.identities;
            while (ids.next() catch return error.BadHandshake) |_| identity_count += 1;
            var binders = parsed.binders;
            while (binders.next() catch return error.BadHandshake) |_| binder_count += 1;
        }
        // identities<7..2^16-1> and binders<33..2^16-1> are never empty.
        if (identity_count == 0 or binder_count == 0) return error.BadHandshake;
        if (identity_count != binder_count) return error.IllegalParameter;
        if (!psk_dhe_ok) return null;

        var ids = parsed.identities;
        var binders = parsed.binders;
        // identities<7..2^16-1> holds at most 9362 entries, so a u16 index (the
        // ServerHello selected_identity width) never overflows.
        var index: u16 = 0;
        while (ids.next() catch return error.BadHandshake) |identity| : (index += 1) {
            const binder = (binders.next() catch return error.BadHandshake) orelse return error.IllegalParameter;
            self.accepted_age_within_window = false;
            const opened = tls_resumption.openTicketWithRotation(self.allocator, self.ticket_key, self.config.previous_ticket_key, identity.identity) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => continue,
            };
            defer {
                std.crypto.secureZero(u8, opened.plain);
                self.allocator.free(opened.plain);
            }
            const suite = CipherSuite.fromWire(opened.opened.suite) catch continue;
            if (self.hrr_sent) {
                const committed = self.hrr_suite orelse return error.BadHandshake;
                if (suite != committed) continue;
            }
            if (!clientOfferedSuite(suites_block, suite)) continue;
            if (opened.opened.psk.len != suite.hashLen()) continue;
            if (opened.opened.has_binding) {
                const cur_alpn = self.selected_alpn orelse &.{};
                if (!std.mem.eql(u8, cur_alpn, opened.opened.alpn)) continue;
                const ticket_sni: ?[32]u8 = if (opened.opened.has_sni) opened.opened.sni_digest else null;
                if (!sniDigestEql(self.ch1_sni_digest, ticket_sni)) continue;
            }

            // Ticket-lifetime enforcement once a clock is configured. A missing
            // issue time, or a ticket that does not carry the lifetime advertised
            // at mint, cannot be shown to be inside that window, so it does not
            // resume. Lengthening this node's config does not extend a ticket.
            if (self.config.now_unix_seconds) |now_s| {
                const issued_s = @divTrunc(opened.opened.issued_unix_ms, 1000);
                const sealed_lifetime = opened.opened.ticket_lifetime orelse continue;
                if (issued_s == 0) continue;
                if (now_s < issued_s) continue;
                const window = @min(sealed_lifetime, max_ticket_lifetime_seconds);
                if (now_s - issued_s > @as(i64, window)) continue;
                // RFC 8446 §8.2–8.3 0-RTT freshness window. Un-obfuscate the client's
                // reported age with the ticket's sealed age_add and compare it to the
                // server's own measured elapsed time. Runs only for a v3 ticket
                // (age_add present) with a real issue time; a mismatch beyond the skew
                // window refuses early_data (still resumes 1-RTT). Gated separately
                // from the lifetime check because it only affects 0-RTT, not resumption.
                self.accepted_age_within_window = self.ticketAgeWithinWindow(
                    opened.opened,
                    identity.obfuscated_ticket_age,
                    now_s,
                );
            }

            // This identity is selected: its binder MUST validate (§4.2.11).
            if (binder.len != suite.hashLen()) return error.PskBinderMismatch;
            const binder_list_offset = tls_psk.binderListOffset(psk_ext) catch return error.BadHandshake;
            const psk_body_offset = findPskExtensionBodyOffset(client_hello_raw) catch return error.BadHandshake;
            const truncated_len = psk_body_offset + binder_list_offset;
            if (truncated_len > client_hello_raw.len) return error.BadHandshake;
            if (!self.verifyPskBinder(suite, opened.opened.psk, client_hello_raw, client_hello_raw[0..truncated_len], binder)) {
                return error.PskBinderMismatch;
            }

            @memcpy(self.accepted_psk[0..opened.opened.psk.len], opened.opened.psk);
            self.accepted_psk_len = opened.opened.psk.len;
            // Zero config refuses early data for every ticket. A non-zero config
            // accepts only up to the smaller of this node's limit and the limit
            // sealed when the ticket was minted. RFC 8446 §4.2.10: early data is
            // only ever keyed to the FIRST identity and MUST match ALPN and SNI.
            const ticket_sni: ?[32]u8 = if (opened.opened.has_sni) opened.opened.sni_digest else null;
            const early_binding_ok = opened.opened.has_binding and
                std.mem.eql(u8, self.selected_alpn orelse &.{}, opened.opened.alpn) and
                sniDigestEql(self.ch1_sni_digest, ticket_sni);
            self.accepted_early_data_limit = if (index == 0 and early_binding_ok)
                @min(opened.opened.max_early_data_size, self.config.max_early_data_size)
            else
                0;
            @memcpy(self.accepted_binder[0..binder.len], binder);
            self.accepted_binder_len = binder.len;
            self.selected_psk_identity = index;
            return suite;
        }
        self.accepted_age_within_window = false;
        return null;
    }

    /// RFC 8446 §8.2–8.3: decide whether a 0-RTT attempt's reported ticket age is
    /// fresh. `reported_age_ms = (obfuscated_ticket_age − ticket_age_add) mod 2^32`
    /// (the client's own elapsed-since-receipt estimate); the server's own
    /// estimate is `now − issue_time`. If the two differ by more than
    /// `early_data_age_skew_ms` in either direction the attempt is not fresh and
    /// early_data must be refused. All arithmetic on public wire values (not
    /// secret), so ordinary branching is fine.
    ///
    /// Missing sealed freshness evidence refuses 0-RTT. Legacy tickets may
    /// still use 1-RTT according to the separate lifetime policy.
    fn ticketAgeWithinWindow(
        self: *Server,
        opened: tls_resumption.OpenedTicket,
        obfuscated_ticket_age: u32,
        now_s: i64,
    ) bool {
        const age_add = opened.ticket_age_add orelse return false;
        if (opened.issued_unix_ms == 0 or opened.ticket_lifetime == null) return false;
        // Client-reported elapsed time since it received the ticket (wraps mod 2^32).
        const reported_age_ms: u32 = obfuscated_ticket_age -% age_add;
        // Server-measured elapsed time since issuance, in ms. now_s ≥ issued (the
        // lifetime check above already rejected a future ticket) so this is ≥ 0.
        const issued_ms = opened.issued_unix_ms;
        const now_ms: i64 = now_s * 1000;
        const server_age_ms: i64 = now_ms - issued_ms;
        if (server_age_ms < 0) return false; // defensive: future ticket ⇒ not fresh
        // |reported − server| ≤ skew. Compute in i64 to avoid unsigned underflow.
        const diff: i64 = @as(i64, reported_age_ms) - server_age_ms;
        const abs_diff: i64 = if (diff < 0) -diff else diff;
        return abs_diff <= @as(i64, self.config.early_data_age_skew_ms);
    }

    fn verifyPskBinder(self: *Server, suite: CipherSuite, psk: []const u8, client_hello_raw: []const u8, truncated_client_hello: []const u8, binder: []const u8) bool {
        // `feed` appends the full ClientHello before this runs. The binder covers
        // the transcript up to, but not including, that hello, then the truncated
        // hello. After HelloRetryRequest the prefix is message_hash(CH1) || HRR.
        const items = self.transcript.items;
        if (client_hello_raw.len > items.len) return false;
        const prefix_end = items.len - client_hello_raw.len;
        if (!std.mem.eql(u8, items[prefix_end..], client_hello_raw)) return false;
        const prefix = items[0..prefix_end];
        return switch (suite.hashAlg()) {
            .sha256 => self.verifyPskBinderT(Sha256, psk, prefix, truncated_client_hello, binder),
            .sha384 => self.verifyPskBinderT(Sha384, psk, prefix, truncated_client_hello, binder),
        };
    }

    fn verifyPskBinderT(self: *Server, comptime KS: type, psk: []const u8, prefix: []const u8, truncated_client_hello: []const u8, binder: []const u8) bool {
        if (psk.len != KS.hash_len or binder.len != KS.hash_len) return false;
        var early = KS.earlySecret(psk);
        defer early.wipe();
        var binder_key = KS.deriveSecret(&early, "res binder", &KS.emptyTranscriptHash()) catch return false;
        defer binder_key.wipe();
        const th = if (prefix.len == 0) KS.transcriptHash(truncated_client_hello) else blk: {
            var joined: std.ArrayList(u8) = .empty;
            defer joined.deinit(self.allocator);
            joined.appendSlice(self.allocator, prefix) catch return false;
            joined.appendSlice(self.allocator, truncated_client_hello) catch return false;
            break :blk KS.transcriptHash(joined.items);
        };
        const expected = tls_finished.For(KS).verifyData(binder_key.declassify(), th);
        return switch (KS.hash_len) {
            Sha256.hash_len => std.crypto.timing_safe.eql([Sha256.hash_len]u8, expected, binder[0..Sha256.hash_len].*),
            Sha384.hash_len => std.crypto.timing_safe.eql([Sha384.hash_len]u8, expected, binder[0..Sha384.hash_len].*),
            else => false,
        };
    }

    /// RFC 7301 §3.1: validate the client's ProtocolNameList ("Empty strings
    /// MUST NOT be included and byte strings MUST NOT be truncated"; the list
    /// itself is `<2..2^16-1>`), then select the first client-offered protocol
    /// the server supports. A malformed list is a decode error whether or not
    /// ALPN is configured.
    fn maybeSelectAlpn(self: *Server, data: []const u8) Error!void {
        try validateAlpnExtension(data);
        if (self.config.alpn_protocols.len == 0) return;
        var names = tls_alpn.Iterator.fromBlock(data) catch return error.BadHandshake;
        while (names.next() catch return error.BadHandshake) |offered| {
            for (self.config.alpn_protocols) |pref| {
                if (std.mem.eql(u8, pref, offered)) {
                    self.selected_alpn = pref;
                    return;
                }
            }
        }
    }

    fn encapsMlKem(self: *Server, comptime Kem: type, peer: []const u8) Error!KexShared {
        var ek: [Kem.PublicKey.encoded_length]u8 = undefined;
        @memcpy(&ek, peer);
        const pk = Kem.PublicKey.fromBytes(&ek) catch return error.IllegalParameter;
        var seed: [Kem.encaps_seed_length]u8 = undefined;
        defer secureZero(&seed);
        try osEntropy(&seed);
        var enc = pk.encapsDeterministic(&seed);
        defer secureZero(&enc.shared_secret);
        @memcpy(self.hybrid_keyshare[0..Kem.ciphertext_length], &enc.ciphertext);
        var out = KexShared{ .len = 32 };
        @memcpy(out.buf[0..32], &enc.shared_secret);
        return out;
    }

    fn writeServerHello(self: *Server, out: *std.ArrayList(u8)) Error!void {
        if (self.hrr_sent) {
            const committed = self.hrr_suite orelse return error.BadHandshake;
            if (self.selected_suite != committed) return error.BadHandshake;
        }
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(self.allocator);

        // ECH acceptance (draft-ietf-tls-esni §7.2) is signaled in the
        // ServerHello whenever the handshake runs over a ClientHelloInner —
        // including after a HelloRetryRequest, where `self.transcript` then
        // holds message_hash(ClientHelloInner1) ‖ HRR ‖ ClientHelloInner2 and the
        // client expects the confirmation over exactly that (§7.2, §6.1.5).
        const signal_ech = self.ech_accepted;

        try appendU16(self.allocator, &body, tls_record.legacy_record_version);
        var random: [32]u8 = undefined;
        try osEntropy(&random);
        // The confirmation signal occupies random[24..32]. Build the
        // ServerHelloECHConf form now (those 8 bytes zeroed); `stampEchConfirmation`
        // overwrites them once the message is assembled. When ECH is not signaled
        // the full random is used ⇒ the wire is byte-identical to a non-ECH
        // handshake.
        if (signal_ech) @memset(random[24..32], 0);
        try body.appendSlice(self.allocator, &random);
        secureZero(&random);

        try body.append(self.allocator, @intCast(self.session_id_len));
        try body.appendSlice(self.allocator, self.legacy_session_id[0..self.session_id_len]);

        try appendU16(self.allocator, &body, @backingInt(self.selected_suite.?));
        try body.append(self.allocator, 0); // null compression

        // Sized for the larger SecP256r1MLKEM768 server share (1153 bytes) plus
        // supported_versions and (on resumption) pre_shared_key extensions.
        var ext_storage: [max_hybrid_server_share_len + 256]u8 = undefined;
        var ext_builder = try tls_extension.Builder.begin(&ext_storage);
        var ver_buf: [2]u8 = undefined;
        try ext_builder.addTyped(.supported_versions, try tls_supported_versions.buildServer(&ver_buf, tls_supported_versions.tls13));
        var ks_buf: [max_hybrid_server_share_len + 8]u8 = undefined;
        const ks = switch (self.selected_group) {
            .secp256r1 => try tls_keyshare.buildServerShare(&ks_buf, .{ .group = .secp256r1, .key_exchange = &self.p256_pair.public_sec1 }),
            .secp256r1mlkem768 => try tls_keyshare.buildServerShare(&ks_buf, .{
                .group = .secp256r1mlkem768,
                .key_exchange = self.hybrid_keyshare[0..p256_hybrid_server_share_len],
            }),
            .secp384r1mlkem1024 => try tls_keyshare.buildServerShare(&ks_buf, .{
                .group = .secp384r1mlkem1024,
                .key_exchange = self.hybrid_keyshare[0..p384_hybrid_server_share_len],
            }),
            .mlkem512 => try tls_keyshare.buildServerShare(&ks_buf, .{
                .group = .mlkem512,
                .key_exchange = self.hybrid_keyshare[0..mlkem512_ct_len],
            }),
            .mlkem768 => try tls_keyshare.buildServerShare(&ks_buf, .{
                .group = .mlkem768,
                .key_exchange = self.hybrid_keyshare[0..mlkem_ct_len],
            }),
            .mlkem1024 => try tls_keyshare.buildServerShare(&ks_buf, .{
                .group = .mlkem1024,
                .key_exchange = self.hybrid_keyshare[0..mlkem1024_ct_len],
            }),
            .x25519mlkem768 => try tls_keyshare.buildServerShare(&ks_buf, .{
                .group = .x25519mlkem768,
                .key_exchange = self.hybrid_keyshare[0..hybrid_server_share_len],
            }),
            else => try tls_keyshare.buildServerShare(&ks_buf, .{ .group = .x25519, .key_exchange = &self.x25519_pair.public_key }),
        };
        try ext_builder.addTyped(.key_share, ks);
        if (self.resumed) {
            var psk_buf: [2]u8 = undefined;
            try ext_builder.addTyped(.pre_shared_key, try tls_psk.buildServerPsk(&psk_buf, self.selected_psk_identity));
        }
        try body.appendSlice(self.allocator, try ext_builder.finish());

        try writeHandshake(self.allocator, out, .server_hello, body.items);
        // With ECH accepted, replace random[24..32] with the
        // §7.2 confirmation.
        if (signal_ech) try self.stampEchConfirmation(out);
    }

    /// Stamp the ECH acceptance confirmation into ServerHello.random[24..32]
    /// (draft-ietf-tls-esni §7.2). `sh_out` holds exactly the freshly built
    /// ServerHello whose random[24..32] is currently zero (the ServerHelloECHConf
    /// form). The 8-byte signal is HKDF-derived over
    /// Transcript-Hash(ClientHelloInner ‖ ServerHelloECHConf) — `self.transcript`
    /// holds the reconstructed ClientHelloInner at this point — and overwrites
    /// those bytes. The caller then folds the stamped ServerHello into the
    /// transcript, exactly as the client does on acceptance.
    fn stampEchConfirmation(self: *Server, sh_out: *std.ArrayList(u8)) Error!void {
        // ServerHello = header(4)+legacy_version(2)+random(32)+…; random[24..32] is
        // at message offset 30..38.
        if (sh_out.items.len < 38) return error.BadHandshake;
        var conf: std.ArrayList(u8) = .empty;
        defer conf.deinit(self.allocator);
        try conf.appendSlice(self.allocator, self.transcript.items);
        try conf.appendSlice(self.allocator, sh_out.items);

        var signal: [ech.confirmation_len]u8 = undefined;
        switch (self.hashAlg()) {
            .sha256 => {
                const th = Sha256.transcriptHash(conf.items);
                ech.acceptConfirmation(Sha256, &self.ech_inner_random, &th, .server_hello, &signal) catch return error.BadHandshake;
            },
            .sha384 => {
                const th = Sha384.transcriptHash(conf.items);
                ech.acceptConfirmation(Sha384, &self.ech_inner_random, &th, .server_hello, &signal) catch return error.BadHandshake;
            },
        }
        @memcpy(sh_out.items[30..38], &signal);
    }

    fn writeEncryptedExtensions(self: *Server, out: *std.ArrayList(u8)) Error!void {
        // Heap-size the extensions buffer: the fixed EE set fits in 256 bytes, but
        // an optional ECH retry_configs list (§7.1) can be arbitrarily large, so
        // the buffer grows with it (+ the extension header + slack).
        const ext_cap: usize = 256 + self.config.ech_retry_config_list.len + tls_extension.header_len;
        const ext_storage = try self.allocator.alloc(u8, ext_cap);
        defer self.allocator.free(ext_storage);
        var ext_builder = try tls_extension.Builder.begin(ext_storage);
        if (self.selected_alpn) |proto| {
            var alpn_buf: [260]u8 = undefined;
            var alpn_builder = try tls_alpn.Builder.begin(&alpn_buf);
            try alpn_builder.add(proto);
            try ext_builder.addTyped(.alpn, try alpn_builder.finish());
        }
        // RFC 7250: echo the negotiated server_certificate_type (single selected
        // value) only when we will actually present a RawPublicKey Certificate —
        // never on a resumption (no Certificate is sent then).
        if (self.server_cert_type_rpk and !self.resumed) {
            try ext_builder.addTyped(
                .server_certificate_type,
                &[_]u8{tls_extension.CertificateType.raw_public_key.toInt()},
            );
        }
        if (self.early_data_accepted) try ext_builder.addTyped(.early_data, "");
        // draft-ietf-tls-esni §7.1: when the client OFFERED ECH but we did NOT
        // accept it (stale config_id or an open failure — fail-safe to the
        // ClientHelloOuter), hand back retry_configs so the client can refresh its
        // config next time. Gated on `ech_offered` so a plain, non-ECH client
        // never receives this unsolicited extension (which it MUST abort on, RFC
        // 8446 §4.2). Authenticated by the public_name cert we present. Empty list
        // ⇒ nothing emitted (byte-identical).
        if (self.ech_offered and !self.ech_accepted and self.config.ech_retry_config_list.len != 0) {
            try ext_builder.add(ech.extension_type, self.config.ech_retry_config_list);
        }
        // RFC 8449 §4: advertise the copied local TLSInnerPlaintext policy,
        // including type and padding, but ONLY as a response to the
        // client's own `record_size_limit` offer. RFC 8446 §4.2 forbids sending
        // an extension the peer did not solicit, and strict clients (BoringSSL/
        // Chrome, which does not offer it in its WebSocket ClientHello) abort the
        // handshake on the unsolicited extension. Enforcement of the PEER's limit
        // happens on our send path (see `encrypt`) regardless of whether we echo.
        if (self.record_size_limit_offered) {
            var rsl_buf: [2]u8 = undefined;
            std.mem.writeInt(u16, &rsl_buf, self.receive_record_size_limit, .big);
            try ext_builder.addTyped(.record_size_limit, &rsl_buf);
        }
        try self.emit(out, .encrypted_extensions, try ext_builder.finish());
    }

    /// Signature schemes the server can actually verify on a client
    /// CertificateVerify — exactly what the CertificateRequest advertises.
    const client_cert_schemes = [_]tls_signature_scheme.SignatureScheme{
        .ed25519,
        .ecdsa_secp256r1_sha256,
        .ecdsa_secp384r1_sha384,
        // RSA-PSS (rsae) — TLS 1.3 forbids PKCS#1 v1.5 for CertificateVerify, so
        // only the PSS variant is offered. Lets RSA-2048 client certs (e.g. an
        // ACME-issued leaf reused as a certfp client cert) bind via CERTADD.
        .rsa_pss_rsae_sha256,
    };

    /// CertificateRequest (mTLS, RFC 8446 §4.3.2): empty request context + a
    /// signature_algorithms extension (the only mandatory one in TLS 1.3)
    /// listing the schemes we verify client certs with. When RFC 7250 client RPK
    /// was negotiated from ClientHello, also selects `client_certificate_type =
    /// RawPublicKey` so the client sends a bare SPKI in its Certificate.
    ///
    /// NOTE: `tls_extension.Builder.finish()` already returns the extensions
    /// vector *including* its leading 2-byte total-length prefix (it is appended
    /// as-is in ServerHello/EncryptedExtensions too). Do not prepend another
    /// u16 length here — doing so doubled the prefix and made real clients
    /// reject the handshake with "Invalid TLS extensions length field".
    fn writeCertificateRequest(self: *Server, out: *std.ArrayList(u8)) Error!void {
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(self.allocator);
        try body.append(self.allocator, 0); // certificate_request_context: empty

        const with_mldsa = client_cert_schemes ++ tls_policy.mldsa_schemes;
        const offered: []const tls_signature_scheme.SignatureScheme = if (self.config.allow_mldsa_client_cert and !self.client_cert_type_rpk)
            &with_mldsa
        else
            &client_cert_schemes;
        var sigs_buf: [2 + 2 * with_mldsa.len]u8 = undefined;
        const sigs = try tls_signature_scheme.build(&sigs_buf, offered);
        var ext_storage: [64]u8 = undefined;
        var ext_builder = try tls_extension.Builder.begin(&ext_storage);
        try ext_builder.addTyped(.signature_algorithms, sigs);
        if (self.client_cert_type_rpk) {
            try ext_builder.addTyped(
                .client_certificate_type,
                &[_]u8{tls_extension.CertificateType.raw_public_key.toInt()},
            );
        }
        try body.appendSlice(self.allocator, try ext_builder.finish());
        try self.emit(out, .certificate_request, body.items);
    }

    /// Append a handshake message to the encrypted flight AND to the running
    /// transcript (every message after ServerHello must be folded in before the
    /// CertificateVerify signature and Finished MAC are computed).
    fn emit(self: *Server, out: *std.ArrayList(u8), typ: HandshakeType, body: []const u8) Error!void {
        const start = out.items.len;
        try writeHandshake(self.allocator, out, typ, body);
        try self.appendTranscript(out.items[start..]);
    }

    /// Choose the `config.sni_certs` index whose `server_names` matches the
    /// advertised SNI host_name (RFC 6066), or null for the default cert. `name`
    /// is the extracted host_name (null when the ClientHello carried no SNI).
    fn selectSniCert(self: *const Server, name: ?[]const u8) ?usize {
        if (self.config.sni_certs.len == 0) return null;
        const host = name orelse return null;
        for (self.config.sni_certs, 0..) |entry, i| {
            if (serverNameMatches(entry.server_names, host)) return i;
        }
        return null;
    }

    /// Select the optional secondary ML-DSA credential when no SNI cert
    /// matched. Pinned on ClientHello1 so HRR never swaps leaf credentials.
    fn selectPqCert(self: *const Server) bool {
        if (self.sni_cert != null) return false;
        if (self.config.pq_cert_chain.len == 0) return false;
        const pq_key = self.config.pq_signing_key orelse return false;
        const offered = checkedClientSignatureAlgorithms(self.client_sig_algs) catch return false;
        const effective = self.client_sig_algs_cert orelse self.client_sig_algs;
        const pq_sig_ok = tls_signature_scheme.offers(offered, pq_key.scheme);
        const pq_chain_ok = !self.config.enforce_cert_signature_algorithms or
            effective == null or
            certChainConformsToSchemes(self.config.pq_cert_chain, effective.?);
        const pq_ok = pq_sig_ok and pq_chain_ok;
        if (!pq_ok) return false;
        if (self.config.prefer_pq_cert) return true;
        const classical_key = activeSigningKey(self.config) orelse return true;
        const classical_sig_ok = keySatisfiesOffers(classical_key, offered);
        const classical_chain_ok = !self.config.enforce_cert_signature_algorithms or
            effective == null or
            certChainConformsToSchemes(self.config.cert_chain, effective.?);
        return !(classical_sig_ok and classical_chain_ok);
    }

    fn keySatisfiesOffers(key: SigningKey, offered: []const u8) bool {
        return switch (key) {
            .ed25519 => tls_signature_scheme.offers(offered, .ed25519),
            .ecdsa_p256 => tls_signature_scheme.offers(offered, .ecdsa_secp256r1_sha256),
            .rsa => |rsa| for ([_]u16{ scheme_rsa_pss_rsae_sha256, scheme_rsa_pss_rsae_sha384, scheme_rsa_pss_rsae_sha512 }) |want| {
                if (tls_signature_scheme.offers(offered, tls_signature_scheme.SignatureScheme.fromInt(want)) and rsaPssFits(rsa, rsaPssHash(want).?)) break true;
            } else false,
            .mldsa => |mldsa| tls_signature_scheme.offers(offered, mldsa.scheme),
            .composite => |comp| tls_signature_scheme.offers(offered, tls_signature_scheme.SignatureScheme.fromInt(comp.profile.toTlsScheme())),
        };
    }

    /// The cert chain to present for this handshake (SNI-selected, PQ, or default).
    fn activeCertChain(self: *const Server) []const []const u8 {
        if (comptime armor_tls_v2_enabled) {
            if (self.v2_identity) |provider| return provider.chain();
        }
        if (self.sni_cert) |i| return self.config.sni_certs[i].cert_chain;
        if (self.use_pq_cert and self.config.pq_cert_chain.len != 0) return self.config.pq_cert_chain;
        return self.config.cert_chain;
    }

    /// Select and pin the next-major ML-DSA identity on ClientHello1, then
    /// validate the same name, suite hash, scheme and certificate after HRR.
    /// The provider owns the pin; the server keeps a SHA-256 fingerprint so it
    /// can detect a provider changing bytes in place on CH2 or before signing.
    fn selectV2Identity(self: *Server, name: ?[]const u8, hash_len: usize, retry: bool) Error!void {
        if (comptime armor_tls_v2_enabled) {
            const provider = self.v2_identity orelse return error.BadState;
            const offers = try checkedV2OfferLists(self.client_sig_algs, self.client_sig_algs_cert);
            if (comptime armor_tls_v2_has_select_offered) {
                provider.selectOffered(name orelse "", hash_len, retry, offers.proofs, offers.certs) catch |err| {
                    return switch (@as(anyerror, err)) {
                        error.NoCommonSignatureAlgorithms => error.NoCommonSignatureAlgorithms,
                        error.NoCompatibleCertificate => error.NoCompatibleCertificate,
                        else => error.InternalError,
                    };
                };
            } else {
                provider.select(name orelse "", hash_len, retry) catch return error.InternalError;
            }
            const selected = try self.inspectV2Identity(retry);
            try requireV2ProofScheme(offers.proofs, selected.scheme);
            try self.enforceV2IssuerScheme(selected.issuer_signature_scheme);

            if (retry) {
                if (self.v2_hash_len != hash_len) return error.InternalError;
            } else {
                self.v2_hash_len = hash_len;
                self.v2_pinned_leaf_sha256 = selected.cert_sha256;
                self.v2_pinned_issuer_sha256 = selected.issuer_sha256;
                self.v2_pinned_issuer_scheme = selected.issuer_signature_scheme;
                self.cert_verify_scheme = selected.scheme.toInt();
            }
        } else return error.BadState;
    }

    /// Read and validate one provider selection. `check_pin` is false only on
    /// ClientHello1, before the server stores the fingerprint and scheme.
    fn inspectV2Identity(self: *const Server, check_pin: bool) Error!V2Selection {
        if (comptime armor_tls_v2_enabled) {
            const provider = self.v2_identity orelse return error.BadState;
            const scheme = provider.scheme();
            const chain = provider.chain();
            if (chain.len != 1 or chain[0].len == 0) return error.NoCertificate;
            const issuer_der = provider.directIssuer();
            if (issuer_der.len == 0) return error.InternalError;
            const leaf = x509.parse(chain[0]) catch return error.InternalError;
            if (scheme == .ed25519 and !armor_tls_v2_has_select_offered) return error.InternalError;
            const key = try v2PublicKeyFromSpki(leaf.spki_der, scheme);
            const cert_sha256 = leaf.certSha256();
            var issuer_sha256: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(issuer_der, &issuer_sha256, .{});
            const issuer_signature_scheme = if (check_pin) blk: {
                const selected_suite = self.selected_suite orelse return error.InternalError;
                if (self.v2_hash_len != selected_suite.hashLen() or
                    !std.mem.eql(u8, &self.v2_pinned_issuer_sha256, &issuer_sha256))
                {
                    return error.InternalError;
                }
                break :blk self.v2_pinned_issuer_scheme orelse return error.InternalError;
            } else tls_local_issuer.classify(chain[0], issuer_der) catch return error.InternalError;
            if (check_pin and
                (!std.mem.eql(u8, &self.v2_pinned_leaf_sha256, &cert_sha256) or
                    scheme.toInt() != self.cert_verify_scheme))
            {
                return error.InternalError;
            }
            return .{
                .chain = chain,
                .scheme = scheme,
                .key = key,
                .cert_sha256 = cert_sha256,
                .issuer_sha256 = issuer_sha256,
                .issuer_signature_scheme = issuer_signature_scheme,
            };
        } else return error.BadState;
    }

    /// The v2 issuer is not sent on the wire, so classify its verified direct
    /// signature once at selection and bind that result to the pinned issuer DER.
    /// `signature_algorithms_cert` governs this link when present; otherwise the
    /// client's mandatory proof list is the RFC fallback.
    fn enforceV2IssuerScheme(self: *const Server, scheme: tls_signature_scheme.SignatureScheme) Error!void {
        const effective = self.client_sig_algs_cert orelse self.client_sig_algs orelse return error.MissingExtension;
        try requireV2IssuerScheme(effective, scheme);
    }

    /// RFC 8446 §4.2.3 / §4.4.2.2: when opted in, refuse to present an X.509 chain
    /// whose (non-self-signed) certificate signatures use an algorithm the client
    /// did not advertise. The effective set is the client's
    /// `signature_algorithms_cert` if present, else its `signature_algorithms`
    /// (the compliant fallback). Self-signed / trust-anchor certificates are
    /// exempt (their signatures are never validated). A chain certificate whose
    /// signatureAlgorithm this stack cannot classify as a TLS SignatureScheme is
    /// treated as non-conforming (fail-closed). Off by default ⇒ never runs.
    fn enforceCertChainSigAlgs(self: *Server) Error!void {
        return self.enforceCertChainSigAlgsFor(self.activeCertChain());
    }

    fn enforceCertChainSigAlgsFor(self: *Server, chain: []const []const u8) Error!void {
        if (!self.config.enforce_cert_signature_algorithms) return;
        // signature_algorithms is mandatory in a TLS 1.3 ClientHello, so `effective`
        // is normally the cert list or the sig_algs list (§4.2.3 fallback); a client
        // that somehow sent neither cannot constrain us — nothing to enforce.
        const effective = self.client_sig_algs_cert orelse self.client_sig_algs orelse return;
        if (!certChainConformsToSchemes(chain, effective)) {
            return error.NoCompatibleCertificate;
        }
    }

    /// The OCSP staple to attach for this handshake (SNI-selected or default).
    /// Never attach the classical default staple to the secondary PQ chain.
    fn activeOcspStaple(self: *const Server) []const u8 {
        if (self.sni_cert) |i| return self.config.sni_certs[i].ocsp_staple;
        if (self.use_pq_cert) return &.{};
        return self.config.ocsp_staple;
    }

    /// The signing key matching the presented leaf (SNI-selected, PQ, or default).
    fn activeSigningKeyResolved(self: *const Server) ?SigningKey {
        if (self.sni_cert) |i| return sniEntrySigningKey(self.config.sni_certs[i]);
        if (self.use_pq_cert) {
            if (self.config.pq_signing_key) |key| return .{ .mldsa = key };
        }
        return activeSigningKey(self.config);
    }

    /// RFC 9345: the DC configured for the selected certificate — the SNI entry's
    /// own `delegated_credential` when an SNI cert was selected, else the
    /// default `Config.delegated_credential`. Never the default DC for an SNI
    /// cert or the secondary PQ chain: a DC is bound to one leaf key and must
    /// not ride another leaf.
    fn selectedDelegatedCredential(self: *const Server) ?DelegatedCredential {
        if (self.sni_cert) |i| return self.config.sni_certs[i].delegated_credential;
        if (self.use_pq_cert) return null;
        return self.config.delegated_credential;
    }

    /// The `dc_cert_verify_algorithm` of `selectedDelegatedCredential`, or null.
    /// The wire was validated at init, so a parse failure here cannot happen;
    /// it still maps to null (no DC) rather than presenting anything.
    fn selectedDelegatedCredentialScheme(self: *const Server) ?u16 {
        if (self.use_pq_cert) return null;
        if (self.sni_cert == null) return self.dc_scheme;
        const dc = self.selectedDelegatedCredential() orelse return null;
        const parsed = delegated_credential.parse(dc.wire) catch return null;
        return parsed.dc_cert_verify_algorithm;
    }

    /// RFC 9345: the delegated credential to present this handshake, or null.
    /// Presented only when (1) a DC is configured for the selected certificate
    /// (the default cert's, or the SNI entry's own), and (2) the client's
    /// `delegated_credential` extension accepted its scheme. The default DC is
    /// bound to the default `cert_chain[0]` leaf key, so it never rides an
    /// SNI-swapped certificate. `writeCertificate` (attaches
    /// the DC) and `writeCertificateVerify` (signs with the DC key) call this and,
    /// because no state changes between them, agree. When it returns null the wire
    /// is byte-identical to a non-DC server.
    fn activeDelegatedCredential(self: *const Server) ?DelegatedCredential {
        // RFC 7250 wins when both are co-enabled: a RawPublicKey Certificate
        // carries the bare leaf SPKI (no DC extension) and EncryptedExtensions
        // has already committed to `server_certificate_type = raw_public_key`, so
        // CertificateVerify MUST sign with the leaf key the client will verify
        // against — never the DC key. Without this guard, a client offering both
        // RPK and delegated_credential gets an RPK cert but a DC-key CertVerify,
        // and the (fail-closed) signature check aborts the handshake.
        if (self.server_cert_type_rpk) return null;
        if (!self.client_accepts_dc) return null;
        return self.selectedDelegatedCredential();
    }

    fn writeCertificate(self: *Server, out: *std.ArrayList(u8)) Error!void {
        var v2_selection: ?V2Selection = null;
        if (comptime armor_tls_v2_enabled) {
            if (self.v2_identity != null) v2_selection = try self.inspectV2Identity(true);
        }
        // RFC 7250: when RawPublicKey was negotiated, present a bare SPKI instead
        // of the X.509 chain. Split out so the classic path below stays exactly as
        // it was (byte-identical when RPK is off / not negotiated). RPK carries no
        // certificate signatures, so signature_algorithms_cert does not apply.
        if (self.server_cert_type_rpk) return self.writeRawPublicKeyCertificate(out);

        const chain = if (v2_selection) |selection| selection.chain else self.activeCertChain();
        if (v2_selection) |selection| {
            const offered = try checkedClientSignatureAlgorithms(self.client_sig_algs);
            try requireV2ProofScheme(offered, selection.scheme);
            try self.enforceV2IssuerScheme(selection.issuer_signature_scheme);
        } else {
            // RFC 8446 §4.2.3: opt-in refusal to present a chain the client
            // declared it cannot validate (no-op / byte-identical unless
            // enforcement is enabled).
            try self.enforceCertChainSigAlgsFor(chain);
        }

        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(self.allocator);
        try body.append(self.allocator, 0); // certificate_request_context = empty

        const staple = self.activeOcspStaple();
        const do_staple = self.client_requested_ocsp and staple.len != 0;
        const present_dc = self.activeDelegatedCredential();
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(self.allocator);
        for (chain, 0..) |der, i| {
            try appendU24(self.allocator, &list, der.len);
            try list.appendSlice(self.allocator, der);
            if (i == 0 and (do_staple or present_dc != null)) {
                // Leaf CertificateEntry extensions (RFC 8446 §4.4.2): a
                // status_request OCSP staple and/or an RFC 9345 delegated
                // credential. Both are opt-in; when neither applies the entry's
                // extensions stay empty (byte-identical). Order is not significant
                // to the peer (it scans by ext_type), so we keep status_request
                // first to match the pre-DC encoding.
                var ext: std.ArrayList(u8) = .empty;
                defer ext.deinit(self.allocator);
                if (do_staple) {
                    // status_request (RFC 8446 §4.4.2.1): ext_type(5) ‖ ext_len ‖
                    // CertificateStatus, where CertificateStatus =
                    // status_type(1=ocsp) ‖ u24 len ‖ OCSPResponse.
                    try appendU16(self.allocator, &ext, @backingInt(tls_extension.ExtensionType.status_request));
                    try appendU16(self.allocator, &ext, @intCast(1 + 3 + staple.len));
                    try ext.append(self.allocator, 1); // status_type = ocsp
                    try appendU24(self.allocator, &ext, staple.len);
                    try ext.appendSlice(self.allocator, staple);
                }
                if (present_dc) |dc| {
                    // delegated_credential (RFC 9345 §3): ext_type(34) ‖ ext_len ‖
                    // DelegatedCredential. `dc.wire` is the ready structure (leaf
                    // key already signed it); we only frame it.
                    try appendU16(self.allocator, &ext, delegated_credential.extension_type);
                    try appendU16(self.allocator, &ext, @intCast(dc.wire.len));
                    try ext.appendSlice(self.allocator, dc.wire);
                }
                try appendU16(self.allocator, &list, @intCast(ext.items.len));
                try list.appendSlice(self.allocator, ext.items);
            } else {
                try appendU16(self.allocator, &list, 0); // per-cert extensions = empty
            }
        }
        try appendU24(self.allocator, &body, list.items.len);
        try body.appendSlice(self.allocator, list.items);

        // RFC 8879: when the client negotiated zlib compression, send the
        // Certificate body as a CompressedCertificate — but only if it actually
        // shrinks (a tiny Ed25519/ECDSA chain can deflate larger). `emit` folds
        // whichever message we send into the transcript, so the peer hashes the
        // exact type-25 (or type-11) bytes it receives (RFC 8879 §5).
        if (self.cert_compression == cert_compression.Algorithm.zlib and
            body.items.len <= cert_compression.max_uncompressed_len)
        {
            const compressed = try cert_compression.deflateZlib(self.allocator, body.items);
            defer self.allocator.free(compressed);
            if (shouldCompressCertificate(body.items.len, compressed.len)) {
                var cc: std.ArrayList(u8) = .empty;
                defer cc.deinit(self.allocator);
                try appendU16(self.allocator, &cc, cert_compression.Algorithm.zlib.toInt());
                try appendU24(self.allocator, &cc, body.items.len); // uncompressed_length
                try appendU24(self.allocator, &cc, compressed.len); // compressed vector length
                try cc.appendSlice(self.allocator, compressed);
                try self.emit(out, .compressed_certificate, cc.items);
                return;
            }
        }
        try self.emit(out, .certificate, body.items);
    }

    /// RFC 7250 §3 + RFC 8446 §4.4.2: a Certificate message carrying a bare
    /// SubjectPublicKeyInfo in place of an X.509 chain — one CertificateEntry
    /// whose `cert_data` is the active leaf's SPKI, with no chain, no per-cert
    /// extensions, and no OCSP staple (there is no chain to staple). Reached only
    /// when RawPublicKey was negotiated (`server_cert_type_rpk`); the client
    /// verifies CertificateVerify against this SPKI's key. The SPKI is the full
    /// `SubjectPublicKeyInfo` SEQUENCE from the leaf certificate — the same bytes
    /// hashed for CertFP — so the signing key (unchanged) matches it.
    fn writeRawPublicKeyCertificate(self: *Server, out: *std.ArrayList(u8)) Error!void {
        const leaf = self.activeCertChain()[0];
        const spki = (x509.parse(leaf) catch return error.NoCertificate).spki_der;
        if (spki.len == 0) return error.NoCertificate;

        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(self.allocator);
        try body.append(self.allocator, 0); // certificate_request_context = empty

        // certificate_list<0..2^24-1>: exactly one entry, whose cert_data is the
        // SPKI and whose per-cert extensions are empty.
        // entry = cert_data_len(u24) ‖ SPKI ‖ ext_len(u16)=0.
        const entry_len: usize = 3 + spki.len + 2;
        try appendU24(self.allocator, &body, entry_len);
        try appendU24(self.allocator, &body, spki.len);
        try body.appendSlice(self.allocator, spki);
        try appendU16(self.allocator, &body, 0); // per-cert extensions = empty

        try self.emit(out, .certificate, body.items);
    }

    fn writeCertificateVerify(self: *Server, out: *std.ArrayList(u8)) Error!void {
        var th: [max_hash_len]u8 = undefined;
        const th_len = self.transcriptHash(&th);
        var in_buf: [cert_verify_input_max]u8 = undefined;
        const input = buildCertVerifyInput(&in_buf, certificate_verify_context, th[0..th_len]);

        if (comptime armor_tls_v2_enabled) {
            if (self.v2_identity) |provider| {
                const selected = try self.inspectV2Identity(true);
                const scheme = selected.scheme;
                const offered = try checkedClientSignatureAlgorithms(self.client_sig_algs);
                try requireV2ProofScheme(offered, scheme);
                try self.enforceV2IssuerScheme(selected.issuer_signature_scheme);

                // The external provider receives only the transcript hash. It
                // builds the TLS CertificateVerify context internally; verify
                // its proof here against the exact input already built above.
                var sig_buf: [max_mldsa_signature_len]u8 = undefined;
                const sig_len = provider.sign(th[0..th_len], &sig_buf) catch return error.InternalError;
                if (sig_len > sig_buf.len) return error.InternalError;
                const signature = sig_buf[0..sig_len];
                selected.key.verify(scheme, input, signature) catch return error.InternalError;

                var body: std.ArrayList(u8) = .empty;
                defer body.deinit(self.allocator);
                try appendU16(self.allocator, &body, scheme.toInt());
                try appendU16(self.allocator, &body, @intCast(signature.len));
                try body.appendSlice(self.allocator, signature);
                try self.emit(out, .certificate_verify, body.items);
                return;
            }
        }

        // RFC 9345 §4: when a delegated credential is presented, sign
        // CertificateVerify with the DC's private key (its
        // dc_cert_verify_algorithm scheme, guaranteed to match the key kind at
        // init) instead of the leaf key — the client verifies this under the DC
        // public key it just validated. Otherwise use the leaf certificate's key.
        const signing_key = if (self.activeDelegatedCredential()) |dc|
            dc.private_key
        else
            self.activeSigningKeyResolved() orelse return error.NoSigningKey;

        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(self.allocator);
        switch (signing_key) {
            .ed25519 => |key| {
                const sig = (key.sign(input, null) catch return error.BadHandshake).toBytes();
                try appendU16(self.allocator, &body, @backingInt(tls_signature_scheme.SignatureScheme.ed25519));
                try appendU16(self.allocator, &body, @intCast(sig.len));
                try body.appendSlice(self.allocator, &sig);
            },
            .ecdsa_p256 => |key| {
                var noise: [ecdsa_p256.noise_length]u8 = undefined;
                try osEntropy(&noise);
                defer secureZero(&noise);
                const sig = ecdsa_p256.signHedged(input, key, noise) catch return error.BadHandshake;
                var der_buf: [ecdsa_p256.Signature.der_encoded_length_max]u8 = undefined;
                const der = ecdsa_p256.signatureToDer(sig, &der_buf) catch return error.BadHandshake;
                try appendU16(self.allocator, &body, @backingInt(tls_signature_scheme.SignatureScheme.ecdsa_secp256r1_sha256));
                try appendU16(self.allocator, &body, @intCast(der.len));
                try body.appendSlice(self.allocator, der);
            },
            .rsa => |key| {
                // RFC 8446 §4.2.3: rsa_pss_rsae_* with salt length = hash length.
                // A delegated credential keeps its fixed sha256 scheme (RFC 9345).
                const scheme: u16 = if (self.activeDelegatedCredential() != null)
                    scheme_rsa_pss_rsae_sha256
                else
                    self.cert_verify_scheme;
                const alg = rsaPssHash(scheme) orelse return error.NoCommonSignatureAlgorithms;
                var digest_buf: [64]u8 = undefined;
                const digest = digest_buf[0..alg.digestLen()];
                switch (alg) {
                    .sha256 => std.crypto.hash.sha2.Sha256.hash(input, digest[0..32], .{}),
                    .sha384 => std.crypto.hash.sha2.Sha384.hash(input, digest[0..48], .{}),
                    .sha512 => std.crypto.hash.sha2.Sha512.hash(input, digest[0..64], .{}),
                }
                var salt_buf: [64]u8 = undefined;
                const salt = salt_buf[0..alg.digestLen()];
                try osEntropy(salt);
                defer secureZero(&salt_buf);
                var sig_buf: [512]u8 = undefined;
                const sig = rsa_sign.signPss(key, alg, digest, salt, &sig_buf) catch return error.BadHandshake;
                try appendU16(self.allocator, &body, scheme);
                try appendU16(self.allocator, &body, @intCast(sig.len));
                try body.appendSlice(self.allocator, sig);
            },
            .mldsa => |key| {
                var sig_buf: [tls_mldsa_sign.max_signature_len]u8 = undefined;
                const sig_len = key.signCertificateVerify(input, &sig_buf) catch return error.InternalError;
                try appendU16(self.allocator, &body, key.scheme.toInt());
                try appendU16(self.allocator, &body, @intCast(sig_len));
                try body.appendSlice(self.allocator, sig_buf[0..sig_len]);
            },
            .composite => |key| {
                var sig_buf: [composite_mldsa.max_signature_len]u8 = undefined;
                const sig_len = key.sign(input, "", &sig_buf) catch return error.InternalError;
                try appendU16(self.allocator, &body, key.profile.toTlsScheme());
                try appendU16(self.allocator, &body, @intCast(sig_len));
                try body.appendSlice(self.allocator, sig_buf[0..sig_len]);
            },
        }
        try self.emit(out, .certificate_verify, body.items);
    }

    /// RFC 8446 §4.2.3 / §4.4.3: choose the CertificateVerify SignatureScheme.
    /// "If a server is authenticating via a certificate and the client has not
    /// sent a "signature_algorithms" extension, then the server MUST abort the
    /// handshake with a "missing_extension" alert"; the server's signature MUST
    /// use a scheme the client offered and that the leaf key can produce,
    /// otherwise the handshake fails with `handshake_failure`. Candidates are
    /// tried in this server's preference order (Ed25519 → ed25519; P-256 →
    /// ecdsa_secp256r1_sha256; RSA → rsa_pss_rsae_sha256/384/512 where the
    /// modulus is large enough for salt = hash length, RFC 8017 §9.1.1). The
    /// rsa_pkcs1_* codepoints are never used: §4.2.3 forbids them in TLS 1.3
    /// handshake signatures. A delegated credential (RFC 9345) signs with its
    /// own `dc_cert_verify_algorithm`, already accepted via the client's
    /// delegated_credential extension, so it skips this selection.
    fn selectCertVerifyScheme(self: *Server) Error!void {
        self.cert_verify_scheme = 0;
        const offered = try checkedClientSignatureAlgorithms(self.client_sig_algs);
        if (self.activeDelegatedCredential() != null) return;
        const key = self.activeSigningKeyResolved() orelse return error.NoSigningKey;
        const mldsa_candidate: [1]u16 = if (key == .mldsa) .{key.mldsa.scheme.toInt()} else if (key == .composite) .{key.composite.profile.toTlsScheme()} else .{0};
        const candidates: []const u16 = switch (key) {
            .ed25519 => &.{scheme_ed25519},
            .ecdsa_p256 => &.{scheme_ecdsa_secp256r1_sha256},
            .rsa => &.{ scheme_rsa_pss_rsae_sha256, scheme_rsa_pss_rsae_sha384, scheme_rsa_pss_rsae_sha512 },
            .mldsa, .composite => &mldsa_candidate,
        };
        for (candidates) |want| {
            if (!tls_signature_scheme.offers(offered, tls_signature_scheme.SignatureScheme.fromInt(want))) continue;
            switch (key) {
                .rsa => |rsa| if (!rsaPssFits(rsa, rsaPssHash(want).?)) continue,
                else => {},
            }
            self.cert_verify_scheme = want;
            return;
        }
        return error.NoCommonSignatureAlgorithms;
    }

    /// Encode an orderly-shutdown `close_notify` alert (RFC 8446 §6.1: "Each
    /// party MUST send a "close_notify" alert before closing its write side of
    /// the connection, unless it has already sent some error alert"). Valid only
    /// once the handshake completed; the record is sealed under the current
    /// server application traffic key at the next write sequence, and no further
    /// application data may be written afterwards. Caller owns the bytes.
    pub fn closeNotify(self: *Server) Error![]u8 {
        if (self.state != .connected or self.app_write_active != null or self.close_notify_sent) return error.BadState;
        const suite = self.selected_suite orelse return error.BadState;
        const seq = try self.reserveControlSeq();
        const body = [_]u8{ @backingInt(AlertLevel.warning), @backingInt(AlertDescription.close_notify) };
        const record = try sealRecordAlloc(self.allocator, suite, &self.server_app_keys, seq, .alert, &body);
        self.app_write_seq = seq + 1;
        self.close_notify_sent = true;
        return record;
    }

    fn writeServerFinished(self: *Server, out: *std.ArrayList(u8)) Error!void {
        var vd_buf: [max_hash_len]u8 = undefined;
        const vd_len = self.finishedVerifyData(&self.server_hs_secret, &vd_buf);
        try self.emit(out, .finished, vd_buf[0..vd_len]);
    }

    fn hashAlg(self: *const Server) HashAlg {
        const suite = self.selected_suite orelse return .sha256;
        return suite.hashAlg();
    }

    /// Transcript-Hash of the handshake so far into `out`; returns its length.
    fn transcriptHash(self: *const Server, out: *[max_hash_len]u8) usize {
        switch (self.hashAlg()) {
            .sha256 => {
                const d = Sha256.transcriptHash(self.transcript.items);
                @memcpy(out[0..d.len], &d);
                return d.len;
            },
            .sha384 => {
                const d = Sha384.transcriptHash(self.transcript.items);
                @memcpy(out[0..d.len], &d);
                return d.len;
            },
        }
    }

    fn finishedVerify(self: *const Server, base_key: *const [max_hash_len]u8, received: []const u8) bool {
        var th: [max_hash_len]u8 = undefined;
        _ = self.transcriptHash(&th);
        return switch (self.hashAlg()) {
            .sha256 => tls_finished.Sha256F.verify(base_key[0..Sha256.hash_len].*, th[0..Sha256.hash_len].*, received),
            .sha384 => tls_finished.Sha384F.verify(base_key[0..Sha384.hash_len].*, th[0..Sha384.hash_len].*, received),
        };
    }

    fn finishedVerifyData(self: *const Server, base_key: *const [max_hash_len]u8, out: *[max_hash_len]u8) usize {
        var th: [max_hash_len]u8 = undefined;
        _ = self.transcriptHash(&th);
        switch (self.hashAlg()) {
            .sha256 => {
                const v = tls_finished.Sha256F.verifyData(base_key[0..Sha256.hash_len].*, th[0..Sha256.hash_len].*);
                @memcpy(out[0..v.len], &v);
                return v.len;
            },
            .sha384 => {
                const v = tls_finished.Sha384F.verifyData(base_key[0..Sha384.hash_len].*, th[0..Sha384.hash_len].*);
                @memcpy(out[0..v.len], &v);
                return v.len;
            },
        }
    }

    fn deriveHandshakeKeys(self: *Server, shared_secret: []const u8) Error!void {
        switch (self.hashAlg()) {
            .sha256 => try self.deriveHandshakeKeysT(Sha256, shared_secret),
            .sha384 => try self.deriveHandshakeKeysT(Sha384, shared_secret),
        }
    }

    fn deriveClientEarlyTrafficKeys(self: *Server) Error!void {
        switch (self.hashAlg()) {
            .sha256 => try self.deriveClientEarlyTrafficKeysT(Sha256),
            .sha384 => try self.deriveClientEarlyTrafficKeysT(Sha384),
        }
    }

    fn deriveClientEarlyTrafficKeysT(self: *Server, comptime KS: type) Error!void {
        if (self.accepted_psk_len != KS.hash_len) return error.BadHandshake;
        var early = KS.earlySecret(self.accepted_psk[0..self.accepted_psk_len]);
        defer early.wipe();
        const th = KS.transcriptHash(self.transcript.items);
        var traffic = try KS.deriveSecret(&early, "c e traffic", &th);
        defer traffic.wipe();
        var traffic_bytes = traffic.declassify();
        defer secureZero(&traffic_bytes);
        try deriveTrafficKeys(self.selected_suite.?, &traffic_bytes, &self.client_early_keys);
        self.early_read_seq = 0;
    }

    fn deriveHandshakeKeysT(self: *Server, comptime KS: type, shared_secret: []const u8) Error!void {
        const psk = if (self.resumed) blk: {
            if (self.accepted_psk_len != KS.hash_len) return error.BadHandshake;
            break :blk self.accepted_psk[0..self.accepted_psk_len];
        } else "";
        var early = KS.earlySecret(psk);
        defer early.wipe();
        self.early_secret[0..KS.hash_len].* = early.declassify();

        var handshake = try KS.handshakeSecret(&early, shared_secret);
        defer handshake.wipe();
        self.handshake_secret[0..KS.hash_len].* = handshake.declassify();

        const th = KS.transcriptHash(self.transcript.items);
        var traffic = try KS.handshakeTrafficSecrets(&handshake, &th);
        defer traffic.wipe();
        self.client_hs_secret[0..KS.hash_len].* = traffic.client.declassify();
        self.server_hs_secret[0..KS.hash_len].* = traffic.server.declassify();

        var master = try KS.masterSecret(&handshake);
        defer master.wipe();
        self.master_secret[0..KS.hash_len].* = master.declassify();

        const suite = self.selected_suite.?;
        try deriveTrafficKeys(suite, self.client_hs_secret[0..KS.hash_len], &self.client_hs_keys);
        try deriveTrafficKeys(suite, self.server_hs_secret[0..KS.hash_len], &self.server_hs_keys);
        self.hs_read_seq = 0;
        self.hs_write_seq = 0;
    }

    fn deriveApplicationKeys(self: *Server) Error!void {
        switch (self.hashAlg()) {
            .sha256 => try self.deriveApplicationKeysT(Sha256),
            .sha384 => try self.deriveApplicationKeysT(Sha384),
        }
    }

    fn deriveApplicationKeysT(self: *Server, comptime KS: type) Error!void {
        var sk: [KS.hash_len]u8 = undefined;
        defer secureZero(&sk);
        @memcpy(&sk, self.master_secret[0..KS.hash_len]);
        var master = KS.SecretBytes.init(sk);
        defer master.wipe();
        const th = KS.transcriptHash(self.transcript.items);
        var exporter_master = try KS.exporterMasterSecret(&master, &th);
        defer exporter_master.wipe();
        self.exporter_master_secret[0..KS.hash_len].* = exporter_master.declassify();
        self.exporter_master_secret_ready = true;
        var traffic = try KS.applicationTrafficSecrets(&master, &th);
        defer traffic.wipe();
        self.client_app_secret[0..KS.hash_len].* = traffic.client.declassify();
        self.server_app_secret[0..KS.hash_len].* = traffic.server.declassify();
        const suite = self.selected_suite.?;
        try deriveTrafficKeys(suite, self.client_app_secret[0..KS.hash_len], &self.client_app_keys);
        try deriveTrafficKeys(suite, self.server_app_secret[0..KS.hash_len], &self.server_app_keys);
        self.app_read_seq = 0;
        self.app_write_seq = 0;
    }

    fn deriveResumptionMasterSecret(self: *Server) Error!void {
        switch (self.hashAlg()) {
            .sha256 => try self.deriveResumptionMasterSecretT(Sha256),
            .sha384 => try self.deriveResumptionMasterSecretT(Sha384),
        }
    }

    fn deriveResumptionMasterSecretT(self: *Server, comptime KS: type) Error!void {
        var sk: [KS.hash_len]u8 = undefined;
        defer secureZero(&sk);
        @memcpy(&sk, self.master_secret[0..KS.hash_len]);
        var master = KS.SecretBytes.init(sk);
        defer master.wipe();
        const th = KS.transcriptHash(self.transcript.items);
        var rms = try KS.deriveSecret(&master, "res master", &th);
        defer rms.wipe();
        self.resumption_master_secret[0..KS.hash_len].* = rms.declassify();
    }

    fn exportKeyingMaterialT(self: *const Server, comptime KS: type, label: []const u8, context: []const u8, out: []u8) Error!void {
        var sk: [KS.hash_len]u8 = undefined;
        defer secureZero(&sk);
        @memcpy(&sk, self.exporter_master_secret[0..KS.hash_len]);
        var exporter_master = KS.SecretBytes.init(sk);
        defer exporter_master.wipe();
        try KS.exportKeyingMaterial(&exporter_master, label, context, out);
    }

    /// Build the NewSessionTicket extensions block (RFC 8446 §4.6.1).
    ///
    /// The `early_data` extension (a 4-byte `max_early_data_size`) advertises
    /// that this ticket MAY be used for 0-RTT. It is emitted ONLY when 0-RTT is
    /// actually enabled; with `max_early_data_size == 0` the ticket carries an
    /// EMPTY extensions block. Emitting a stray 4-byte `early_data` here even
    /// when 0-RTT was disabled made strict clients (BoringSSL/Chrome) abort the
    /// handshake as an unexpected/unsolicited extension (SSL_R_UNEXPECTED_
    /// EXTENSION), while lenient stacks (OpenSSL, GnuTLS, undici) silently
    /// ignored it — the exact bug that broke the browser `wss://` listener.
    ///
    /// `storage` backs the returned slice (a view into it); the block includes
    /// its own leading 2-byte total-length prefix, as `Builder.finish` returns.
    fn buildTicketExtensions(storage: *[16]u8, max_early_data_size: u32) Error![]const u8 {
        var builder = try tls_extension.Builder.begin(storage);
        if (max_early_data_size > 0) {
            var early_ext: [4]u8 = undefined;
            std.mem.writeInt(u32, &early_ext, max_early_data_size, .big);
            try builder.addTyped(.early_data, &early_ext);
        }
        return builder.finish();
    }

    fn queueNewSessionTicket(self: *Server) Error!void {
        const suite = self.selected_suite orelse return error.BadState;
        var ticket_nonce: [tls_resumption.ticket_nonce_len]u8 = undefined;
        try osEntropy(&ticket_nonce);
        var age_add_bytes: [4]u8 = undefined;
        try osEntropy(&age_add_bytes);
        const ticket_age_add = std.mem.readInt(u32, &age_add_bytes, .big);
        var aead_nonce: [ChaCha20Poly1305.nonce_length]u8 = undefined;
        try osEntropy(&aead_nonce);

        var psk: [max_hash_len]u8 = undefined;
        const psk_len = switch (self.hashAlg()) {
            .sha256 => try self.deriveTicketPskT(Sha256, &ticket_nonce, &psk),
            .sha384 => try self.deriveTicketPskT(Sha384, &ticket_nonce, &psk),
        };
        defer secureZero(psk[0..psk_len]);

        const lifetime = effectiveTicketLifetimeSeconds(self.config.ticket_lifetime_seconds);
        // The frozen sealed-ticket format has no prior local receive bound.
        // Restrict early grants to the default-policy lineage; custom sessions
        // still mint valid 1-RTT tickets without an early-data grant.
        const early_limit: u32 = if (self.receive_record_size_limit == tls_record.record_size_limit_max) self.config.max_early_data_size else 0;
        const sealed = try tls_resumption.sealTicketBound(
            self.allocator,
            self.ticket_key,
            aead_nonce,
            @backingInt(suite),
            psk[0..psk_len],
            &ticket_nonce,
            if (self.config.now_unix_seconds) |s| s * 1000 else 0,
            early_limit,
            // Seal the SAME ticket_age_add the NewSessionTicket advertises so any
            // node holding the ticket key can later un-obfuscate the client's
            // reported obfuscated_ticket_age for the §8.2–8.3 freshness window.
            ticket_age_add,
            lifetime,
            self.selected_alpn orelse &.{},
            self.ch1_sni_digest,
        );
        defer self.allocator.free(sealed);

        var ticket_ext_storage: [16]u8 = undefined;
        const ticket_extensions = try buildTicketExtensions(&ticket_ext_storage, early_limit);

        var ticket_body_buf: [512]u8 = undefined;
        const ticket_body = try tls_session_ticket.encode(&ticket_body_buf, .{
            .ticket_lifetime = lifetime,
            .ticket_age_add = ticket_age_add,
            .ticket_nonce = &ticket_nonce,
            .ticket = sealed,
            .extensions = ticket_extensions[2..],
        });

        var hs: std.ArrayList(u8) = .empty;
        defer hs.deinit(self.allocator);
        try writeHandshake(self.allocator, &hs, .new_session_ticket, ticket_body);
        const layout = try tls_record.protectedBatchLayout(hs.items.len, self.peer_record_size_limit, suite.tagLen(), 0);
        try tls_record.checkRecordBudget(self.app_write_seq, @intCast(layout.records), try self.writeLimit(suite), 1);
        const encrypted = try sealRecordBatchAlloc(self.allocator, suite, &self.server_app_keys, self.app_write_seq, .handshake, hs.items, self.peer_record_size_limit);
        defer self.allocator.free(encrypted.bytes);
        try self.post_handshake_send.ensureUnusedCapacity(self.allocator, encrypted.bytes.len);
        self.post_handshake_send.appendSliceAssumeCapacity(encrypted.bytes);
        self.app_write_seq = encrypted.next_seq;
    }

    fn deriveTicketPskT(self: *Server, comptime KS: type, ticket_nonce: []const u8, out: *[max_hash_len]u8) Error!usize {
        var sk: [KS.hash_len]u8 = undefined;
        defer secureZero(&sk);
        @memcpy(&sk, self.resumption_master_secret[0..KS.hash_len]);
        var rms = KS.SecretBytes.init(sk);
        defer rms.wipe();
        try KS.hkdfExpandLabel(&rms, "resumption", ticket_nonce, out[0..KS.hash_len]);
        return KS.hash_len;
    }

    fn appendTranscript(self: *Server, bytes: []const u8) Error!void {
        try self.transcript.appendSlice(self.allocator, bytes);
    }

    /// Validate one middlebox-compatibility change_cipher_spec record before the
    /// caller drops it. RFC 8446 §5 permits exactly the single byte 0x01 and
    /// requires an abort on any other value; the per-connection count cap turns
    /// the "drop and continue" branches into a bounded allowance rather than an
    /// indefinite keep-alive an unauthenticated peer controls.
    fn acceptCompatCcs(self: *Server, fragment: []const u8) Error!void {
        if (!tls_record.isLegalCompatCcs(fragment)) return error.BadRecord;
        self.ccs_records_seen += 1;
        if (self.ccs_records_seen > tls_record.max_change_cipher_spec_records) return error.BadRecord;
    }

    fn processAcceptedEarlyRecords(self: *Server) Error!void {
        const suite = self.selected_suite orelse return error.BadState;
        while (!self.early_data_done) {
            const rec = try completePlainRecord(self.recv_buf.items) orelse return;
            if (rec.content_type == .change_cipher_spec) {
                try self.acceptCompatCcs(rec.fragment);
                consumePrefix(&self.recv_buf, rec.wire_len);
                continue;
            }
            if (rec.content_type != .application_data) return error.BadRecord;
            const opened = try openRecordAlloc(self.allocator, suite, &self.client_early_keys, self.early_read_seq, self.recv_buf.items[0..rec.wire_len]);
            self.early_read_seq += 1;
            defer self.allocator.free(opened.content);
            consumePrefix(&self.recv_buf, rec.wire_len);
            switch (opened.content_type) {
                .application_data => {
                    if (opened.content.len == 0) {
                        self.empty_early_records_seen += 1;
                        if (self.empty_early_records_seen > max_empty_early_records) return error.BadRecord;
                    }
                    if (opened.content.len > self.accepted_early_data_limit or
                        self.early_data_buf.items.len > self.accepted_early_data_limit - opened.content.len)
                    {
                        return error.BadRecord;
                    }
                    try self.early_data_buf.appendSlice(self.allocator, opened.content);
                },
                .handshake => {
                    var off: usize = 0;
                    const msg = try parseHandshake(opened.content, &off);
                    if (off != opened.content.len or msg.typ != .end_of_early_data or msg.body.len != 0) {
                        return error.BadHandshake;
                    }
                    // RFC 8446 §4.4.1: EndOfEarlyData sits after the server Finished
                    // and before the client Finished. The server Finished is already
                    // in the transcript; the client Finished has not arrived.
                    try self.appendTranscript(msg.raw);
                    self.early_data_done = true;
                },
                else => return error.BadRecord,
            }
        }
    }

    /// RFC 8446 §4.2.10: early data sent under a 0-RTT offer the server
    /// rejected is discarded, never decrypted (the server never derived the
    /// early traffic keys for it). Without a bound, a client can keep
    /// streaming records tagged `application_data` indefinitely and the
    /// server will silently drop every one of them forever, on a connection
    /// that never advances past this state — an unbounded discard channel.
    /// (A second, later discard channel for the same rejected-early-data case
    /// exists in the post-flight drain loop below, for records that arrive
    /// after this one-shot call already returned; both share
    /// `self.rejected_early_data_skipped` so the total is bounded regardless
    /// of which path the bytes flow through.)
    ///
    /// The cap is a fixed, generous ceiling rather than this connection's own
    /// `accepted_early_data_limit` or `config.max_early_data_size`: the reject
    /// path is reached precisely BECAUSE this server does not trust (or does
    /// not currently grant) whatever early-data budget is in play, and both of
    /// those can legitimately be zero for an honestly-behaving client — e.g.
    /// a resumed session whose sealed ticket was minted with 0-RTT disabled,
    /// where the client still attempts (a now-stale) early data. Rejecting
    /// that outright would abort a handshake RFC 8446 says should complete via
    /// 1-RTT. `max_rejected_early_data_bytes` is independent of any such
    /// per-ticket/per-config value, sized comfortably above any real 0-RTT
    /// payload while still bounding a hostile peer's discard channel.
    fn skipRejectedEarlyRecords(self: *Server) Error!void {
        while (try completePlainRecord(self.recv_buf.items)) |rec| {
            if (rec.content_type == .change_cipher_spec) {
                try self.acceptCompatCcs(rec.fragment);
                consumePrefix(&self.recv_buf, rec.wire_len);
                continue;
            }
            if (rec.content_type != .application_data) return;
            self.rejected_early_data_skipped += rec.wire_len;
            if (self.rejected_early_data_skipped > max_rejected_early_data_bytes) return error.BadRecord;
            consumePrefix(&self.recv_buf, rec.wire_len);
        }
    }
};

/// The next-major server entry point exists only in a root that explicitly
/// provides the isolated Armor v2 signing identity. Ordinary server callers
/// and the shipped Armor 1.x root retain only the original `Server.init`.
pub const Next = if (armor_tls_v2_enabled) struct {
    pub fn init(
        allocator: Allocator,
        config: Config,
        provider: *ArmorTlsV2ServerIdentity,
    ) Error!Server {
        return Server.initImpl(allocator, config, provider);
    }
} else struct {};

test "Armor 1.x TLS server has no next-major initializer without a v2 root provider" {
    try std.testing.expectEqual(armor_tls_v2_enabled, @hasDecl(Next, "init"));
    if (!armor_tls_v2_enabled)
        try std.testing.expect(@TypeOf(@as(Server, undefined).v2_identity) == void);
}

const scheme_ed25519: u16 = 0x0807;
const scheme_ecdsa_secp256r1_sha256: u16 = 0x0403;
const scheme_rsa_pss_rsae_sha256: u16 = 0x0804;
const scheme_rsa_pss_rsae_sha384: u16 = 0x0805;
const scheme_rsa_pss_rsae_sha512: u16 = 0x0806;

fn validateHrrSuiteCommitment(hrr_sent: bool, committed: ?CipherSuite, selected: CipherSuite) Error!void {
    if (!hrr_sent) return;
    const hrr_suite = committed orelse return error.BadHandshake;
    if (hrr_suite != selected) return error.BadHandshake;
}

/// Keep the RFC 8446 malformed/empty-list failure separate from a syntactically
/// valid list that simply does not offer the selected signing scheme.
fn checkedClientSignatureAlgorithms(block: ?[]const u8) Error![]const u8 {
    const offered = block orelse return error.MissingExtension;
    const parsed = tls_signature_scheme.parse(offered) catch return error.BadHandshake;
    if (parsed.remaining() == 0) return error.BadHandshake;
    return offered;
}

const V2OfferLists = struct {
    proofs: []const u8,
    certs: []const u8,
};

/// Next-major identity selection receives two independently framed offers:
/// `proofs` governs CertificateVerify, while `certs` governs the direct issuer
/// certificate and falls back to `proofs` only when the client omitted the
/// optional signature_algorithms_cert extension.
fn checkedV2OfferLists(proofs_block: ?[]const u8, certs_block: ?[]const u8) Error!V2OfferLists {
    const proofs = try checkedClientSignatureAlgorithms(proofs_block);
    const certs = try checkedClientSignatureAlgorithms(certs_block orelse proofs);
    return .{ .proofs = proofs, .certs = certs };
}

/// Armor v2's ML-DSA proof is independent of the signature scheme on its
/// direct issuer certificate. Check the proof offer separately wherever the
/// local certificate is selected or emitted.
fn requireV2ProofScheme(offered: []const u8, scheme: tls_signature_scheme.SignatureScheme) Error!void {
    if (!tls_signature_scheme.offers(offered, scheme)) return error.NoCommonSignatureAlgorithms;
}

/// The next-major issuer is not carried on the wire, but the server must only
/// select it when the client's certificate signature offer permits its scheme.
fn requireV2IssuerScheme(offered: []const u8, scheme: tls_signature_scheme.SignatureScheme) Error!void {
    if (!tls_signature_scheme.offers(offered, scheme)) return error.NoCompatibleCertificate;
}

test "TLS signature_algorithms rejects an empty vector before scheme compatibility" {
    const empty = [_]u8{ 0, 0 };
    try std.testing.expectError(error.BadHandshake, checkedClientSignatureAlgorithms(&empty));

    var storage: [8]u8 = undefined;
    const offered = try tls_signature_scheme.build(&storage, &.{.ed25519});
    const checked = try checkedClientSignatureAlgorithms(offered);
    try std.testing.expect(tls_signature_scheme.offers(checked, .ed25519));
    try std.testing.expect(!tls_signature_scheme.offers(checked, .mldsa65));
}

test "mixed v2: proof and certificate offers are framed and enforced independently" {
    var proofs_buf: [8]u8 = undefined;
    var certs_buf: [8]u8 = undefined;
    const proofs = try tls_signature_scheme.build(&proofs_buf, &.{ .ed25519, .mldsa65 });
    const certs = try tls_signature_scheme.build(&certs_buf, &.{.ecdsa_secp256r1_sha256});
    const offers = try checkedV2OfferLists(proofs, certs);
    try std.testing.expectEqualSlices(u8, proofs, offers.proofs);
    try std.testing.expectEqualSlices(u8, certs, offers.certs);
    try requireV2ProofScheme(offers.proofs, .ed25519);
    try requireV2IssuerScheme(offers.certs, .ecdsa_secp256r1_sha256);
    try std.testing.expectError(error.NoCommonSignatureAlgorithms, requireV2ProofScheme(offers.proofs, .ecdsa_secp256r1_sha256));
    try std.testing.expectError(error.NoCompatibleCertificate, requireV2IssuerScheme(offers.certs, .mldsa65));

    const fallback = try checkedV2OfferLists(proofs, null);
    try std.testing.expectEqualSlices(u8, proofs, fallback.certs);
    const malformed = [_]u8{ 0, 3, 0, 1, 2 };
    try std.testing.expectError(error.BadHandshake, checkedV2OfferLists(proofs, &malformed));
    const empty = [_]u8{ 0, 0 };
    try std.testing.expectError(error.BadHandshake, checkedV2OfferLists(proofs, &empty));
}

test "TLS HRR suite commitment rejects hash and same-hash suite changes" {
    const sha256_suite = CipherSuite.tls_aes_128_gcm_sha256;
    try validateHrrSuiteCommitment(true, sha256_suite, sha256_suite);
    try std.testing.expectError(
        error.BadHandshake,
        validateHrrSuiteCommitment(true, sha256_suite, .tls_aes_256_gcm_sha384),
    );
    try std.testing.expectError(
        error.BadHandshake,
        validateHrrSuiteCommitment(true, sha256_suite, .tls_chacha20_poly1305_sha256),
    );
    try validateHrrSuiteCommitment(false, null, .tls_aes_256_gcm_sha384);
}

/// The hash of an `rsa_pss_rsae_*` SignatureScheme (RFC 8446 §4.2.3), or null.
fn rsaPssHash(scheme: u16) ?rsa_verify.HashAlg {
    return switch (scheme) {
        scheme_rsa_pss_rsae_sha256 => .sha256,
        scheme_rsa_pss_rsae_sha384 => .sha384,
        scheme_rsa_pss_rsae_sha512 => .sha512,
        else => null,
    };
}

/// RFC 8017 §9.1.1 step 3: EMSA-PSS needs emLen >= hLen + sLen + 2, with TLS
/// 1.3's salt length sLen = hLen (RFC 8446 §4.2.3) and
/// emLen = ceil((modBits - 1) / 8). False for a key too small for `alg`
/// (e.g. RSA-1024 with SHA-512), so selection never picks a scheme that cannot
/// be signed (BoGo RSA-PSS-Large).
pub fn rsaPssFits(key: rsa_sign.PrivateKey, alg: rsa_verify.HashAlg) bool {
    var n = key.n;
    while (n.len != 0 and n[0] == 0) n = n[1..];
    if (n.len == 0) return false;
    const mod_bits = (n.len - 1) * 8 + (8 - @as(usize, @clz(n[0])));
    const em_len = (mod_bits - 1 + 7) / 8;
    return em_len >= 2 * alg.digestLen() + 2;
}

/// RFC 7301 §3.1: `ProtocolName protocol_name_list<2..2^16-1>` of
/// `opaque ProtocolName<1..2^8-1>`. "Empty strings MUST NOT be included and
/// byte strings MUST NOT be truncated." Shared by the TLS 1.2 engine.
pub fn validateAlpnExtension(data: []const u8) error{BadHandshake}!void {
    if (data.len < 2) return error.BadHandshake;
    const list_len = std.mem.readInt(u16, data[0..2], .big);
    if (list_len == 0 or list_len != data.len - 2) return error.BadHandshake;
    var names = tls_alpn.Iterator.fromBlock(data) catch return error.BadHandshake;
    while (names.next() catch return error.BadHandshake) |_| {}
}

/// RFC 6066 §3: `ServerName server_name_list<1..2^16-1>`, each entry a
/// `NameType name_type` followed by (for host_name, type 0) an
/// `opaque HostName<1..2^16-1>`. The list must fill the extension exactly —
/// trailing data is a decode error (BoGo ExtensionTrailingData-ServerName) —
/// and "The ServerNameList MUST NOT contain more than one name of the same
/// name_type". An unknown name_type cannot be skipped (its body length is not
/// self-describing), so it is also refused. Shared by the TLS 1.2 engine.
pub fn validateServerNameExtension(data: []const u8) error{BadHandshake}!void {
    if (data.len < 2) return error.BadHandshake;
    const list_len = std.mem.readInt(u16, data[0..2], .big);
    if (list_len == 0 or list_len != data.len - 2) return error.BadHandshake;
    var rest = data[2..];
    var saw_host_name = false;
    while (rest.len != 0) {
        if (rest.len < 3) return error.BadHandshake;
        if (rest[0] != 0) return error.BadHandshake; // only host_name(0) is defined
        if (saw_host_name) return error.BadHandshake;
        saw_host_name = true;
        const name_len = std.mem.readInt(u16, rest[1..3], .big);
        if (name_len == 0 or rest.len - 3 < name_len) return error.BadHandshake;
        rest = rest[3 + @as(usize, name_len) ..];
    }
}

fn activeSigningKey(config: Config) ?SigningKey {
    if (config.composite_signing_key) |key| return .{ .composite = key };
    if (config.mldsa_signing_key) |key| return .{ .mldsa = key };
    if (config.rsa_signing_key) |key| return .{ .rsa = key };
    if (config.ecdsa_p256_signing_key) |key| return .{ .ecdsa_p256 = key };
    if (config.signing_key) |key| return .{ .ed25519 = key };
    return null;
}

/// RFC 9345 config validation (invariant (e): reject bad config BEFORE any
/// handshake wires it). Returns the DC's `dc_cert_verify_algorithm`.
fn validateDelegatedCredential(dc: DelegatedCredential, leaf_key: SigningKey) Error!u16 {
    // The DC rides a u16-length CertificateEntry extension; the codec's SPKI
    // vector is a u24, so cap here rather than let `writeCertificate`'s
    // `@intCast(dc.wire.len)` truncate (ReleaseFast) / panic (safe modes).
    if (dc.wire.len > std.math.maxInt(u16)) return error.BadDelegatedCredential;
    const parsed = delegated_credential.parse(dc.wire) catch return error.BadDelegatedCredential;
    if (!signingKeyMatchesScheme(dc.private_key, parsed.dc_cert_verify_algorithm)) {
        return error.LeafKeyMismatch;
    }
    if (!signingKeyMatchesScheme(leaf_key, parsed.algorithm)) {
        return error.BadDelegatedCredential;
    }
    return parsed.dc_cert_verify_algorithm;
}

/// The signing key an `SniCert` entry would present, with the same
/// rsa › ecdsa › ed25519 precedence as `activeSigningKeyResolved`.
fn sniEntrySigningKey(entry: SniCert) ?SigningKey {
    if (entry.mldsa_signing_key) |key| return .{ .mldsa = key };
    if (entry.rsa_signing_key) |key| return .{ .rsa = key };
    if (entry.ecdsa_p256_signing_key) |key| return .{ .ecdsa_p256 = key };
    if (entry.signing_key) |key| return .{ .ed25519 = key };
    return null;
}

/// Whether `leaf_der`'s subjectPublicKey algorithm and exact public key match
/// `key` (the key that will produce this leaf's CertificateVerify). Fails
/// closed on malformed certificates or unsupported SPKIs.
fn leafKeyKindMatches(leaf_der: []const u8, key: SigningKey) bool {
    const spki_der = if (x509.Certificate.parse(leaf_der)) |cert|
        cert.spki_der
    else |err| switch (err) {
        // RFC 8737 tls-alpn-01 leaves carry the critical acmeIdentifier
        // extension; still parse the TBS header strictly and match exact SPKI.
        error.UnsupportedCriticalExtension => x509.extractSpkiDerForOwnLeaf(leaf_der) catch return false,
        else => return false,
    };
    switch (key) {
        .mldsa => |mldsa| return mldsa.matchesLeafSpki(spki_der),
        .composite => |comp| return comp.matchesLeafSpki(spki_der),
        else => {},
    }
    const pk = x509.extractPublicKey(spki_der) catch return false;
    return switch (key) {
        .rsa => |rsa_key| switch (pk) {
            .rsa => |rpk| std.mem.eql(u8, trimLeadingZeros(rpk.modulus), trimLeadingZeros(rsa_key.n)) and
                std.mem.eql(u8, trimLeadingZeros(rpk.exponent), trimLeadingZeros(rsa_key.e)),
            else => false,
        },
        .ecdsa_p256 => |ec_key| switch (pk) {
            .ecdsa_p256 => |sec1| sec1.len == 65 and std.crypto.timing_safe.eql([65]u8, sec1[0..65].*, ec_key.public_key.toUncompressedSec1()),
            else => false,
        },
        .ed25519 => |ed_key| switch (pk) {
            .ed25519 => |raw| raw.len == 32 and std.crypto.timing_safe.eql([32]u8, raw[0..32].*, ed_key.public_key.toBytes()),
            else => false,
        },
        .mldsa, .composite => unreachable,
    };
}

fn trimLeadingZeros(bytes: []const u8) []const u8 {
    var i: usize = 0;
    while (i < bytes.len and bytes[i] == 0) i += 1;
    return bytes[i..];
}

/// RFC 9345: whether `key` produces exactly the TLS 1.3 handshake-signature
/// `scheme` (a raw wire code). Each `SigningKey` kind signs CertificateVerify
/// with one scheme (see `writeCertificateVerify`), so a DC's
/// `dc_cert_verify_algorithm` (and its leaf-signature `algorithm`) must match the
/// corresponding key kind. Total over the union — adding a key kind forces this.
fn signingKeyMatchesScheme(key: SigningKey, scheme: u16) bool {
    const want: tls_signature_scheme.SignatureScheme = switch (key) {
        .ed25519 => .ed25519,
        .ecdsa_p256 => .ecdsa_secp256r1_sha256,
        .rsa => .rsa_pss_rsae_sha256,
        .mldsa => |mldsa| mldsa.scheme,
        .composite => |comp| tls_signature_scheme.SignatureScheme.fromInt(comp.profile.toTlsScheme()),
    };
    return want.toInt() == scheme;
}

/// True when `sni` matches any of `patterns` (case-insensitive). A `*.` prefix
/// wildcard-matches exactly one left-most label (RFC 6125 §6.4.3): `*.a.com`
/// matches `x.a.com` but neither `a.com` nor `x.y.a.com`.
fn serverNameMatches(patterns: []const []const u8, host: []const u8) bool {
    for (patterns) |pat| {
        if (pat.len == 0) continue;
        if (std.ascii.eqlIgnoreCase(pat, host)) return true;
        if (pat.len > 2 and pat[0] == '*' and pat[1] == '.') {
            const suffix = pat[1..]; // ".a.com"
            if (host.len <= suffix.len) continue;
            const host_suffix = host[host.len - suffix.len ..];
            const label = host[0 .. host.len - suffix.len];
            if (std.ascii.eqlIgnoreCase(host_suffix, suffix) and
                label.len != 0 and std.mem.indexOfScalar(u8, label, '.') == null)
            {
                return true;
            }
        }
    }
    return false;
}

/// SHA-256 of an advertised SNI host_name, or null when no server_name was
/// present. Used to pin ClientHello1's SNI so a HelloRetryRequest's second
/// ClientHello can be checked byte-exact (RFC 8446 §4.1.2) without retaining the
/// variable-length name. The digest is over non-secret data (no timing concern).
fn sniDigest(name: ?[]const u8) ?[32]u8 {
    const host = name orelse return null;
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(host, &out, .{});
    return out;
}

/// Whether two optional SNI digests match: both absent, or both present and
/// byte-equal. RFC 8446 §4.1.2 requires ClientHello2's SNI to be identical to
/// ClientHello1's (case included), so an exact compare is the intended check.
fn sniDigestEql(a: ?[32]u8, b: ?[32]u8) bool {
    const da = a orelse return b == null;
    const db = b orelse return false;
    return std.mem.eql(u8, &da, &db);
}

// --- record + handshake helpers (mirror tls_client.zig; kept local so the
//     proven client stays untouched) -------------------------------------

const HandshakeType = enum(u8) {
    client_hello = 1,
    server_hello = 2,
    new_session_ticket = 4,
    end_of_early_data = 5,
    encrypted_extensions = 8,
    certificate_request = 13,
    certificate = 11,
    compressed_certificate = 25, // RFC 8879
    certificate_verify = 15,
    finished = 20,
    key_update = 24,
    _,
};

const KeyUpdateRequest = enum(u8) {
    not_requested = 0,
    requested = 1,
};

const HandshakeMsg = struct { typ: HandshakeType, body: []const u8, raw: []const u8 };

const PlainRecord = struct { content_type: tls_record.ContentType, fragment: []const u8, wire_len: usize };
const OpenedRecord = struct { content_type: tls_record.ContentType, content: []u8, inner_len: usize };

const certificate_verify_context = "TLS 1.3, server CertificateVerify";
const client_certificate_verify_context = "TLS 1.3, client CertificateVerify";
const cert_verify_input_max = 64 + client_certificate_verify_context.len + 1 + max_hash_len;

/// CertificateVerify signed content (RFC 8446 §4.4.3): 64 0x20 bytes, the
/// context string, a 0x00 separator, then the transcript hash (32 or 48 bytes).
/// Written into `out`; returns the used prefix.
fn buildCertVerifyInput(out: *[cert_verify_input_max]u8, context: []const u8, transcript_hash: []const u8) []const u8 {
    @memset(out[0..64], 0x20);
    @memcpy(out[64..][0..context.len], context);
    out[64 + context.len] = 0;
    const tail = 64 + context.len + 1;
    @memcpy(out[tail..][0..transcript_hash.len], transcript_hash);
    return out[0 .. tail + transcript_hash.len];
}

/// Client leaf public key kinds we can verify a client CertificateVerify with
/// (must stay in sync with `Server.client_cert_schemes`).
const ClientLeafKey = union(enum) {
    // Like RSA, this view borrows the owned client_cert_der until deinit.
    mldsa: tls_mldsa.KeyView,
    ed25519: Ed25519.PublicKey,
    ecdsa_p256: ecdsa_p256.PublicKey,
    ecdsa_p384: EcdsaP384.PublicKey,
    // `n`/`e` borrow the leaf DER, which the caller keeps owned in
    // `client_cert_der` for the connection's lifetime — valid through the
    // CertificateVerify check that immediately follows.
    rsa: rsa_verify.PublicKey,
};

const oid_ed25519_spki = [_]u8{ 0x2B, 0x65, 0x70 }; // 1.3.101.112
const oid_ec_public_key_spki = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 }; // 1.2.840.10045.2.1
const oid_prime256v1_spki = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 }; // 1.2.840.10045.3.1.7
const oid_secp384r1_spki = [_]u8{ 0x2B, 0x81, 0x04, 0x00, 0x22 }; // 1.3.132.0.34
const oid_rsa_encryption_spki = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 }; // 1.2.840.113549.1.1.1
const ed25519_spki_prefix = [_]u8{ 0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00 };

/// Extract a supported public key from DER SubjectPublicKeyInfo. Used for both
/// X.509 client cert leaves and RFC 7250 raw-client-public-key certificates.
fn clientKeyFromSpki(spki_der: []const u8) Error!ClientLeafKey {
    var outer = x509.DerReader.init(spki_der);
    const spki_seq = outer.readExpected(x509.Tag.sequence) catch return error.BadHandshake;
    outer.expectEmpty() catch return error.BadHandshake;
    // SPKI value = SEQUENCE { AlgorithmIdentifier, BIT STRING { 0x00 ++ key } }.
    var spki = outer.child(spki_seq) catch return error.BadHandshake;
    const alg_seq = spki.readExpected(x509.Tag.sequence) catch return error.BadHandshake;
    const key_bits = spki.readExpected(x509.Tag.bit_string) catch return error.BadHandshake;
    spki.expectEmpty() catch return error.BadHandshake;
    if (key_bits.value.len == 0 or key_bits.value[0] != 0) return error.BadHandshake;
    const key_bytes = key_bits.value[1..];

    var alg = spki.child(alg_seq) catch return error.BadHandshake;
    const alg_oid = alg.readExpected(x509.Tag.oid) catch return error.BadHandshake;
    if (std.mem.eql(u8, alg_oid.value, &oid_ed25519_spki)) {
        if (key_bytes.len != Ed25519.PublicKey.encoded_length) return error.BadHandshake;
        var raw: [Ed25519.PublicKey.encoded_length]u8 = undefined;
        @memcpy(&raw, key_bytes);
        const pk = Ed25519.PublicKey.fromBytes(raw) catch return error.BadHandshake;
        return .{ .ed25519 = pk };
    }
    if (std.mem.eql(u8, alg_oid.value, &oid_ec_public_key_spki)) {
        const curve = alg.readExpected(x509.Tag.oid) catch return error.BadHandshake;
        if (std.mem.eql(u8, curve.value, &oid_prime256v1_spki)) {
            const pk = ecdsa_p256.parsePublicKeySec1(key_bytes) catch return error.BadHandshake;
            return .{ .ecdsa_p256 = pk };
        }
        if (std.mem.eql(u8, curve.value, &oid_secp384r1_spki)) {
            const pk = EcdsaP384.PublicKey.fromSec1(key_bytes) catch return error.BadHandshake;
            return .{ .ecdsa_p384 = pk };
        }
        return error.BadHandshake;
    }
    if (std.mem.eql(u8, alg_oid.value, &oid_rsa_encryption_spki)) {
        // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }.
        var r = x509.DerReader.init(key_bytes);
        const rsa_seq = r.readExpected(x509.Tag.sequence) catch return error.BadHandshake;
        r.expectEmpty() catch return error.BadHandshake;
        var body = r.child(rsa_seq) catch return error.BadHandshake;
        const n_tlv = body.readExpected(x509.Tag.integer) catch return error.BadHandshake;
        const e_tlv = body.readExpected(x509.Tag.integer) catch return error.BadHandshake;
        body.expectEmpty() catch return error.BadHandshake;
        const n = rsaUnsignedInt(n_tlv) orelse return error.BadHandshake;
        const e = rsaUnsignedInt(e_tlv) orelse return error.BadHandshake;
        if (n.len > rsa_verify.max_bytes) return error.BadHandshake;
        return .{ .rsa = .{ .n = n, .e = e } };
    }
    return error.BadHandshake;
}

/// Bind the provider's declared proof scheme to the exact leaf SPKI. Ed25519
/// is accepted only through the opt-in selectOffered provider path and only in
/// its canonical RFC 8410 form with absent AlgorithmIdentifier parameters.
fn v2PublicKeyFromSpki(spki_der: []const u8, scheme: tls_signature_scheme.SignatureScheme) Error!V2PublicKey {
    switch (scheme) {
        .mldsa44, .mldsa65, .mldsa87 => {
            const key = tls_mldsa.parseSpki(spki_der) catch return error.InternalError;
            if (key.scheme != scheme) return error.InternalError;
            return .{ .mldsa = key };
        },
        .ed25519 => {
            if (spki_der.len != ed25519_spki_prefix.len + Ed25519.PublicKey.encoded_length or
                !std.mem.eql(u8, spki_der[0..ed25519_spki_prefix.len], &ed25519_spki_prefix))
            {
                return error.InternalError;
            }
            const key = clientKeyFromSpki(spki_der) catch return error.InternalError;
            return switch (key) {
                .ed25519 => |public_key| .{ .ed25519 = public_key },
                else => error.InternalError,
            };
        },
        else => return error.InternalError,
    }
}

test "mixed v2: Ed25519 leaf binding verifies the TLS CertificateVerify proof" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0xA7)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "mixed-v2.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0xA7, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"mixed-v2.test"},
        .is_ca = true,
    });
    const leaf = try x509.parse(der);
    const key = try v2PublicKeyFromSpki(leaf.spki_der, .ed25519);

    const transcript_hash: [std.crypto.hash.sha2.Sha256.digest_length]u8 = @splat(0x5c);
    var input_buf: [cert_verify_input_max]u8 = undefined;
    const input = buildCertVerifyInput(&input_buf, certificate_verify_context, &transcript_hash);
    const signature = (try kp.sign(input, null)).toBytes();
    try key.verify(.ed25519, input, &signature);
    try std.testing.expectError(error.UnsupportedSignatureScheme, key.verify(.mldsa65, input, &signature));

    var wrong_signature = signature;
    wrong_signature[0] ^= 1;
    try std.testing.expectError(error.BadSignature, key.verify(.ed25519, input, &wrong_signature));
    const wrong_key = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0xA8)));
    const wrong_key_signature = (try wrong_key.sign(input, null)).toBytes();
    try std.testing.expectError(error.BadSignature, key.verify(.ed25519, input, &wrong_key_signature));
}

test "mixed v2: Ed25519 leaf requires canonical absent-parameter SPKI" {
    const key = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0xA9)));
    var with_null_parameters: [46]u8 = undefined;
    const prefix = [_]u8{ 0x30, 0x2C, 0x30, 0x07, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x05, 0x00, 0x03, 0x21, 0x00 };
    @memcpy(with_null_parameters[0..prefix.len], &prefix);
    @memcpy(with_null_parameters[prefix.len..], &key.public_key.bytes);
    try std.testing.expectError(error.InternalError, v2PublicKeyFromSpki(&with_null_parameters, .ed25519));
    try std.testing.expectError(error.InternalError, v2PublicKeyFromSpki(&key.public_key.bytes, .mldsa65));
}

/// ML-DSA is limited to explicitly enabled X.509 client proofs. The raw
/// public key path and default CertificateRequest stay classical.
fn clientKeyFromCert(der: []const u8, allow_mldsa: bool) Error!ClientLeafKey {
    const cert = x509.parse(der) catch return error.BadHandshake;
    if (allow_mldsa) {
        if (tls_mldsa.parseSpki(cert.spki_der)) |view| {
            return .{ .mldsa = view };
        } else |err| if (err != error.UnsupportedKey) return error.BadHandshake;
    }
    return clientKeyFromSpki(cert.spki_der);
}

/// A DER INTEGER's content as an unsigned big-endian magnitude: rejects a set
/// sign bit and strips the single leading 0x00 byte DER requires when the
/// magnitude's MSB is set. Returns null on a malformed/empty/negative integer.
fn rsaUnsignedInt(tlv: x509.Tlv) ?[]const u8 {
    if (tlv.value.len == 0) return null;
    if ((tlv.value[0] & 0x80) != 0) return null; // negative
    // Reject non-canonical DER: a leading 0x00 is only legal when the next byte's
    // MSB is set (otherwise the padding is redundant). Matches x509.unsignedInteger.
    if (tlv.value.len > 1 and tlv.value[0] == 0 and (tlv.value[1] & 0x80) == 0) return null;
    var v = tlv.value;
    if (v.len > 1 and v[0] == 0) v = v[1..];
    if (v.len == 0) return null;
    return v;
}

// --- Encrypted Client Hello (ECH) server-side parse helpers (roadmap 5.1) ---

/// Parsed fields of an outer `encrypted_client_hello` extension body
/// (ech_seal.writeOuterExtBody). `enc`/`payload` alias the ClientHelloOuter body.
const OuterEch = struct {
    config_id: u8,
    kdf_id: u16,
    aead_id: u16,
    enc: []const u8,
    /// AEAD ciphertext = the sealed EncodedClientHelloInner.
    payload: []const u8,
    /// Byte offset of `payload` within the ClientHelloOuter *body* — the region
    /// zeroed to reconstruct the ClientHelloOuterAAD.
    payload_off: usize,
};

/// Parse a single-entry ECHConfigList (an `EchKey.config`) into its one
/// version-`0xfe0d` `ech_config.Config`. Returns null unless the blob is exactly
/// one supported entry (so `config_id` ↔ `private_key` stays unambiguous). The
/// returned Config borrows `list_bytes`, which the caller keeps alive.
fn parseEchKeyConfig(list_bytes: []const u8) ?ech_config.Config {
    var list = ech_config.List.init(list_bytes) catch return null;
    const entry = (list.next() catch return null) orelse return null;
    if (entry.version != ech_config.version_draft13) return null;
    const cfg = ech_config.parse(entry) catch return null;
    if ((list.next() catch return null) != null) return null; // more than one entry
    return cfg;
}

/// Locate and parse the outer `encrypted_client_hello` extension in a ClientHello
/// body. Returns null if absent or structurally invalid — a malformed ECH
/// extension is never fatal; the caller falls back to a normal handshake.
fn locateOuterEch(outer_body: []const u8) ?OuterEch {
    // Walk the ClientHello body to the extensions block.
    var c = Cursor.init(outer_body);
    _ = c.readU16() catch return null; // legacy_version
    _ = c.take(32) catch return null; // random
    _ = c.take(c.readU8() catch return null) catch return null; // session_id
    _ = c.take(c.readU16() catch return null) catch return null; // cipher_suites
    _ = c.take(c.readU8() catch return null) catch return null; // compression
    if (c.remaining() == 0) return null; // no extensions ⇒ no ECH
    const ext_block = c.take(c.readU16() catch return null) catch return null;

    // `ext_block` is the concatenated extension entries (prefix already stripped),
    // so iterate directly — as processClientHello does — rather than via
    // `tls_extension.find`, which expects the length-prefixed block.
    var it = tls_extension.Iterator.init(ext_block);
    const data = while (it.next() catch return null) |xt| {
        if (xt.ext_type == ech.extension_type) break xt.data;
    } else return null; // no ECH extension present
    // `data` aliases `outer_body`; parse the outer ECHClientHello structure.
    var e = Cursor.init(data);
    const typ = e.readU8() catch return null;
    if (typ != @backingInt(ech.ClientHelloType.outer)) return null; // inner marker ⇒ not an outer ECH
    const kdf_id = e.readU16() catch return null;
    const aead_id = e.readU16() catch return null;
    const config_id = e.readU8() catch return null;
    const enc = e.take(e.readU16() catch return null) catch return null;
    const payload = e.take(e.readU16() catch return null) catch return null;
    if (payload.len == 0) return null; // payload<1..2^16-1>
    if (e.remaining() != 0) return null; // trailing bytes inside the ECH extension
    // `payload` and `outer_body` alias one contiguous buffer, so pointer
    // subtraction yields payload's offset within the body.
    const payload_off = @intFromPtr(payload.ptr) - @intFromPtr(outer_body.ptr);
    return .{
        .config_id = config_id,
        .kdf_id = kdf_id,
        .aead_id = aead_id,
        .enc = enc,
        .payload = payload,
        .payload_off = payload_off,
    };
}

/// Whether a ClientHello body carries an extension of `ext_type` (structural
/// walk only; a malformed body carries nothing).
fn clientHelloHasExtension(body: []const u8, ext_type: u16) bool {
    var c = Cursor.init(body);
    _ = c.readU16() catch return false; // legacy_version
    _ = c.take(32) catch return false; // random
    _ = c.take(c.readU8() catch return false) catch return false; // session_id
    _ = c.take(c.readU16() catch return false) catch return false; // cipher_suites
    _ = c.take(c.readU8() catch return false) catch return false; // compression
    const ext_block = c.take(c.readU16() catch return false) catch return false;
    var it = tls_extension.Iterator.init(ext_block);
    while (it.next() catch return false) |xt| {
        if (xt.ext_type == ext_type) return true;
    }
    return false;
}

/// Strict borrowed view over the fields needed to rebuild a ClientHello. The
/// `client_hello_len` offset separates the encoded ClientHello from its ECH
/// zero padding. Outer callers disallow any trailing bytes; encoded-inner
/// callers inspect them as padding.
const ClientHelloView = struct {
    legacy_version: u16,
    random: []const u8,
    session_id: []const u8,
    cipher_suites: []const u8,
    compression_methods: []const u8,
    extensions: []const u8,
    client_hello_len: usize,
};

fn parseClientHelloView(body: []const u8, allow_trailing: bool) Error!ClientHelloView {
    var c = Cursor.init(body);
    const legacy_version = try c.readU16();
    const random = try c.take(32);
    const sid = try c.take(try c.readU8());
    if (sid.len > 32) return error.BadHandshake; // legacy_session_id<0..32>
    const cipher_suites = try c.take(try c.readU16());
    const compression_methods = try c.take(try c.readU8());
    const extensions = try c.take(try c.readU16());
    const client_hello_len = c.pos;
    if (!allow_trailing and c.remaining() != 0) return error.BadHandshake;
    return .{
        .legacy_version = legacy_version,
        .random = random,
        .session_id = sid,
        .cipher_suites = cipher_suites,
        .compression_methods = compression_methods,
        .extensions = extensions,
        .client_hello_len = client_hello_len,
    };
}

/// Expand the optional ech_outer_extensions marker by copying matching outer
/// extension wire spans in the same relative order. Appendix A's monotonically
/// advancing outer iterator makes reference resolution linear. At most 127
/// borrowed spans are retained for one marker, as bounded by its u8 vector.
const ech_outer_extensions_extension_type: u16 = 0xfd00;

fn rebuildEchInnerExtensions(encoded_exts: []const u8, outer_exts: []const u8, out: ?[]u8) Error!usize {
    var outer_check = tls_extension.Iterator.init(outer_exts);
    var outer_ech_count: usize = 0;
    while (outer_check.next() catch return error.BadHandshake) |ext| {
        if (ext.ext_type == ech_outer_extensions_extension_type) return error.IllegalParameter;
        if (ext.ext_type == ech.extension_type) {
            outer_ech_count += 1;
            if (ext.data.len == 0 or ext.data[0] != @backingInt(ech.ClientHelloType.outer)) return error.IllegalParameter;
        }
    }
    if (outer_ech_count != 1) return error.IllegalParameter;

    var seen = std.bit_set.StaticBitSet(std.math.maxInt(u16) + 1).empty;
    var outer_it = tls_extension.Iterator.init(outer_exts);
    var encoded_it = tls_extension.Iterator.init(encoded_exts);
    var output_len: usize = 0;
    var output_pos: usize = 0;
    var marker_seen = false;
    var inner_ech_seen = false;

    while (true) {
        const start = encoded_it.pos;
        const maybe_ext = encoded_it.next() catch return error.BadHandshake;
        const ext = maybe_ext orelse break;
        const end = encoded_it.pos;
        if (ext.ext_type == ech_outer_extensions_extension_type) {
            if (marker_seen) return error.IllegalParameter;
            marker_seen = true;
            if (ext.data.len == 0) return error.BadHandshake;
            const reference_bytes: usize = ext.data[0];
            if (reference_bytes < 2 or reference_bytes > 254 or reference_bytes % 2 != 0 or ext.data.len != reference_bytes + 1) return error.BadHandshake;
            const reference_count = reference_bytes / 2;
            var spans: [127][]const u8 = undefined;
            var span_count: usize = 0;
            for (0..reference_count) |i| {
                const at = 1 + i * 2;
                const reference_type = std.mem.readInt(u16, ext.data[at..][0..2], .big);
                if (reference_type == ech.extension_type or reference_type == ech_outer_extensions_extension_type) return error.IllegalParameter;
                if (seen.isSet(reference_type)) return error.IllegalParameter;
                seen.set(reference_type);

                var matched: ?[]const u8 = null;
                while (true) {
                    const outer_start = outer_it.pos;
                    const candidate = (outer_it.next() catch return error.BadHandshake) orelse break;
                    if (candidate.ext_type == reference_type) {
                        matched = outer_exts[outer_start..outer_it.pos];
                        break;
                    }
                }
                const span = matched orelse return error.IllegalParameter;
                spans[span_count] = span;
                span_count += 1;
                output_len = std.math.add(usize, output_len, span.len) catch return error.BadHandshake;
                if (output_len > std.math.maxInt(u16)) return error.BadHandshake;
            }
            if (out) |dst| for (spans[0..span_count]) |span| {
                @memcpy(dst[output_pos..][0..span.len], span);
                output_pos += span.len;
            };
            continue;
        }

        if (seen.isSet(ext.ext_type)) return error.IllegalParameter;
        seen.set(ext.ext_type);
        if (ext.ext_type == ech.extension_type) {
            if (inner_ech_seen or ext.data.len != 1 or ext.data[0] != @backingInt(ech.ClientHelloType.inner)) return error.IllegalParameter;
            inner_ech_seen = true;
        }
        const span = encoded_exts[start..end];
        output_len = std.math.add(usize, output_len, span.len) catch return error.BadHandshake;
        if (output_len > std.math.maxInt(u16)) return error.BadHandshake;
        if (out) |dst| {
            @memcpy(dst[output_pos..][0..span.len], span);
            output_pos += span.len;
        }
    }

    if (!inner_ech_seen) return error.IllegalParameter;
    if (out) |dst| if (output_pos != dst.len) return error.BadHandshake;
    return output_len;
}

fn validateReconstructedEchInner(legacy_version: u16, ext_block: []const u8) Error!void {
    if (legacy_version != tls_supported_versions.tls12) return error.IllegalParameter;
    var has_tls13_or_later = false;
    var has_supported_versions = false;
    var has_inner_marker = false;
    var it = tls_extension.Iterator.init(ext_block);
    while (it.next() catch return error.BadHandshake) |ext| {
        if (ext.ext_type == ech.extension_type) {
            if (has_inner_marker or ext.data.len != 1 or ext.data[0] != @backingInt(ech.ClientHelloType.inner)) return error.IllegalParameter;
            has_inner_marker = true;
        } else if (ext.ext_type == @backingInt(tls_extension.ExtensionType.supported_versions)) {
            has_supported_versions = true;
            var versions = tls_supported_versions.parseClient(ext.data) catch return error.BadHandshake;
            while (versions.next()) |version| {
                if (version <= tls_supported_versions.tls12) return error.IllegalParameter;
                if (version == tls_supported_versions.tls13 or (version > tls_supported_versions.tls13 and !tls_grease.isGrease(version))) {
                    has_tls13_or_later = true;
                }
            }
        }
    }
    if (!has_inner_marker or !has_supported_versions or !has_tls13_or_later) return error.IllegalParameter;
}

// The pinned Zig public flag misses the stage2 C/Darwin software fallback.
const compiled_aes_accelerated = std.crypto.core.aes.has_hardware_support and
    !(builtin.cpu.arch == .aarch64 and builtin.zig_backend == .stage2_c and builtin.os.tag.isDarwin());

fn pickSuite(block: []const u8) ?CipherSuite {
    return pickSuiteWithPolicy(block, !compiled_aes_accelerated);
}

fn pickSuiteWithPolicy(block: []const u8, prefer_chacha: bool) ?CipherSuite {
    if (block.len % 2 != 0) return null;
    var has_aes128 = false;
    var has_aes256 = false;
    var has_chacha = false;
    var i: usize = 0;
    while (i + 1 < block.len) : (i += 2) {
        const v = std.mem.readInt(u16, block[i..][0..2], .big);
        if (v == @backingInt(CipherSuite.tls_aes_128_gcm_sha256)) has_aes128 = true;
        if (v == @backingInt(CipherSuite.tls_aes_256_gcm_sha384)) has_aes256 = true;
        if (v == @backingInt(CipherSuite.tls_chacha20_poly1305_sha256)) has_chacha = true;
    }
    if (prefer_chacha and has_chacha) return .tls_chacha20_poly1305_sha256;
    if (has_aes128) return .tls_aes_128_gcm_sha256;
    if (has_aes256) return .tls_aes_256_gcm_sha384;
    if (has_chacha) return .tls_chacha20_poly1305_sha256;
    return null;
}

fn clientOfferedSuite(block: []const u8, suite: CipherSuite) bool {
    if (block.len % 2 != 0) return false;
    var i: usize = 0;
    const wire: u16 = @backingInt(suite);
    while (i + 1 < block.len) : (i += 2) {
        if (std.mem.readInt(u16, block[i..][0..2], .big) == wire) return true;
    }
    return false;
}

fn pskModesAllowDhe(data: []const u8) bool {
    if (data.len < 1) return false;
    const len = data[0];
    if (data.len != 1 + @as(usize, len)) return false;
    for (data[1..]) |mode| {
        if (mode == 1) return true; // psk_dhe_ke
    }
    return false;
}

fn findPskExtensionBodyOffset(client_hello_raw: []const u8) Error!usize {
    if (client_hello_raw.len < 4 or client_hello_raw[0] != @backingInt(HandshakeType.client_hello)) {
        return error.BadHandshake;
    }
    const body_len = (@as(usize, client_hello_raw[1]) << 16) |
        (@as(usize, client_hello_raw[2]) << 8) |
        client_hello_raw[3];
    if (client_hello_raw.len != 4 + body_len) return error.BadHandshake;

    var c = Cursor.init(client_hello_raw[4..]);
    _ = try c.take(2);
    _ = try c.take(32);
    _ = try c.take(try c.readU8());
    _ = try c.take(try c.readU16());
    _ = try c.take(try c.readU8());
    const ext_len = try c.readU16();
    const ext_body_start = 4 + c.pos;
    const ext_body = try c.take(ext_len);
    if (c.remaining() != 0) return error.BadHandshake;

    var pos: usize = 0;
    while (pos < ext_body.len) {
        if (ext_body.len - pos < tls_extension.header_len) return error.BadHandshake;
        const typ = std.mem.readInt(u16, ext_body[pos..][0..2], .big);
        const len = std.mem.readInt(u16, ext_body[pos + 2 ..][0..2], .big);
        const data_start = pos + tls_extension.header_len;
        if (ext_body.len - data_start < len) return error.BadHandshake;
        if (typ == @backingInt(tls_extension.ExtensionType.pre_shared_key)) {
            return ext_body_start + data_start;
        }
        pos = data_start + len;
    }
    return error.MissingExtension;
}

fn osEntropy(buf: []u8) Error!void {
    // Central CSPRNG root covers every target (Linux, OpenBSD, Windows, macOS).
    @import("random.zig").fillOsEntropy(buf) catch return error.InternalError;
}

fn secureZero(buf: []u8) void {
    std.crypto.secureZero(u8, buf);
}

fn writePlainRecord(allocator: Allocator, typ: tls_record.ContentType, fragment: []const u8) Error![]u8 {
    if (fragment.len > tls_record.max_plaintext_len) return error.BadRecord;
    var out = try allocator.alloc(u8, tls_record.record_header_len + fragment.len);
    errdefer allocator.free(out);
    out[0] = @backingInt(typ);
    std.mem.writeInt(u16, out[1..3], 0x0303, .big);
    std.mem.writeInt(u16, out[3..5], @intCast(fragment.len), .big);
    @memcpy(out[5..], fragment);
    return out;
}

/// Frame one complete plaintext record out of `buf`.
///
/// Returns null ONLY when more bytes are genuinely needed. A structurally
/// invalid header is an error, never a null — conflating "invalid" with
/// "incomplete" leaves the offending bytes in the caller's receive buffer
/// forever, so a peer streaming records with an unknown outer content type
/// grows `recv_buf` without bound while the connection neither advances nor
/// fails. That is reachable before any authentication, so it is enforced at the
/// first moment the 5-byte header is readable:
///
///   * RFC 8446 §5: an unexpected record type MUST terminate the connection.
///   * RFC 8446 §5.2: TLSCiphertext.length MUST NOT exceed 2^14+256. The wire
///     field is a u16, so without this an attacker can declare 0xFFFF and make
///     us hold ~64 KiB per connection for a record we are guaranteed to reject.
fn completePlainRecord(buf: []const u8) Error!?PlainRecord {
    if (buf.len < tls_record.record_header_len) return null;
    const typ = tls_record.ContentType.fromWire(buf[0]) orelse return error.BadRecord;
    const len = std.mem.readInt(u16, buf[3..5], .big);
    if (len > tls_record.max_ciphertext_len) return error.RecordOverflow;
    const total = tls_record.record_header_len + @as(usize, len);
    if (buf.len < total) return null;
    return .{ .content_type = typ, .fragment = buf[5..total], .wire_len = total };
}

const SealedBatch = struct { bytes: []u8, next_seq: u64 };

/// Protect all fragments with local nonce state. No caller state is changed on
/// allocation/seal failure, including failure on a later fragment.
fn sealRecordBatchAlloc(allocator: Allocator, suite: CipherSuite, keys: *const TrafficKeys, first_seq: u64, typ: tls_record.ContentType, plaintext: []const u8, peer_limit: usize) Error!SealedBatch {
    const layout = try tls_record.protectedBatchLayout(plaintext.len, peer_limit, suite.tagLen(), first_seq);
    try tls_record.checkRecordBudget(first_seq, @intCast(layout.records), try tls_record.tls13RecordLimit(@backingInt(suite)), 0);
    const out = try allocator.alloc(u8, layout.wire_len);
    errdefer allocator.free(out);
    const limit = tls_record.recordContentLimit(peer_limit);
    var offset: usize = 0;
    var written: usize = 0;
    for (0..layout.records) |index| {
        const n = @min(limit, plaintext.len - offset);
        const record = try sealRecordAlloc(allocator, suite, keys, first_seq + @as(u64, @intCast(index)), typ, plaintext[offset..][0..n]);
        defer allocator.free(record);
        @memcpy(out[written..][0..record.len], record);
        offset += n;
        written += record.len;
    }
    std.debug.assert(written == out.len and offset == plaintext.len);
    return .{ .bytes = out, .next_seq = layout.next_seq };
}

/// The `tls_record` AEAD backing each TLS 1.3 suite. Every protected record
/// this server seals or opens goes through `tls_record.sealEncodedRecord` /
/// `tls_record.openParsedRecord` with this algorithm — the same code the
/// record-layer exploit corpus and RFC 8448 known-answer tests drive.
fn recordAeadAlg(comptime suite: CipherSuite) tls_record.AeadAlg {
    return switch (suite) {
        .tls_aes_128_gcm_sha256 => .aes128_gcm,
        .tls_aes_256_gcm_sha384 => .aes256_gcm,
        .tls_chacha20_poly1305_sha256 => .chacha20_poly1305,
    };
}

fn sealRecordAlloc(allocator: Allocator, suite: CipherSuite, keys: *const TrafficKeys, seq: u64, typ: tls_record.ContentType, plaintext: []const u8) Error![]u8 {
    const inner = try allocator.alloc(u8, plaintext.len + 1);
    defer {
        secureZero(inner);
        allocator.free(inner);
    }
    const encoded = try tls_record.encodeInnerPlaintext(typ, plaintext, 0, inner);
    const encrypted_len = encoded.len + suite.tagLen();
    const out = try allocator.alloc(u8, tls_record.record_header_len + encrypted_len);
    errdefer allocator.free(out);
    switch (suite) {
        inline else => |s| {
            const alg = comptime recordAeadAlg(s);
            const A = tls_record.Aead(alg);
            var cipher = A.init(keys.key[0..A.key_length].*);
            defer cipher.deinit();
            const sealed = try tls_record.sealEncodedRecord(alg, &cipher, keys.iv, seq, encoded, out);
            std.debug.assert(sealed.len == out.len);
        },
    }
    return out;
}

fn sealRecordInto(suite: CipherSuite, keys: *const TrafficKeys, seq: u64, typ: tls_record.ContentType, plaintext: []const u8, out: []u8) Error![]u8 {
    if (plaintext.len > tls_record.max_plaintext_len) return error.RecordOverflow;
    var inner: [tls_record.max_plaintext_len + 1]u8 = undefined;
    defer secureZero(inner[0 .. plaintext.len + 1]);
    const encoded = try tls_record.encodeInnerPlaintext(typ, plaintext, 0, &inner);
    switch (suite) {
        inline else => |s| {
            const alg = comptime recordAeadAlg(s);
            const A = tls_record.Aead(alg);
            var cipher = A.init(keys.key[0..A.key_length].*);
            defer cipher.deinit();
            return try tls_record.sealEncodedRecord(alg, &cipher, keys.iv, seq, encoded, out);
        },
    }
}

fn openRecordInto(suite: CipherSuite, keys: *const TrafficKeys, seq: u64, record: []const u8, inner_out: []u8) Error!OpenedRecord {
    const parsed = try tls_record.parseCiphertext(record);
    if (parsed.encrypted_record.len < suite.tagLen()) return error.RecordAuthenticationFailed;
    const clen = parsed.encrypted_record.len - suite.tagLen();
    if (clen > inner_out.len) return error.RecordOverflow;
    errdefer secureZero(inner_out[0..clen]);
    const opened = switch (suite) {
        inline else => |s| blk: {
            const alg = comptime recordAeadAlg(s);
            const A = tls_record.Aead(alg);
            var cipher = A.init(keys.key[0..A.key_length].*);
            defer cipher.deinit();
            break :blk tls_record.openParsedRecord(alg, &cipher, keys.iv, seq, parsed, inner_out[0..clen]) catch |err| return switch (err) {
                error.AuthFailed => error.RecordAuthenticationFailed,
                else => err,
            };
        },
    };
    return .{ .content_type = opened.content_type, .content = opened.content, .inner_len = clen };
}

fn openRecordAlloc(allocator: Allocator, suite: CipherSuite, keys: *const TrafficKeys, seq: u64, record: []const u8) Error!OpenedRecord {
    const parsed = try tls_record.parseCiphertext(record);
    if (parsed.encrypted_record.len < suite.tagLen()) return error.RecordAuthenticationFailed;
    const clen = parsed.encrypted_record.len - suite.tagLen();
    const inner = try allocator.alloc(u8, clen);
    errdefer {
        secureZero(inner);
        allocator.free(inner);
    }
    const opened = switch (suite) {
        inline else => |s| blk: {
            const alg = comptime recordAeadAlg(s);
            const A = tls_record.Aead(alg);
            var cipher = A.init(keys.key[0..A.key_length].*);
            defer cipher.deinit();
            break :blk tls_record.openParsedRecord(alg, &cipher, keys.iv, seq, parsed, inner) catch |err| return switch (err) {
                error.AuthFailed => error.RecordAuthenticationFailed,
                else => err,
            };
        },
    };
    const content = try allocator.dupe(u8, opened.content);
    secureZero(inner);
    allocator.free(inner);
    return .{ .content_type = opened.content_type, .content = content, .inner_len = clen };
}

/// Independent reference for one protected TLS 1.3 record, written straight
/// against std.crypto (RFC 8446 section 5.2/5.3) without any `tls_record`
/// sealing code, so the production path is checked against a second encoding.
fn referenceSealForTest(comptime Impl: type, key: [Impl.key_length]u8, iv: tls_record.Nonce96, seq: u64, typ: tls_record.ContentType, plaintext: []const u8, out: []u8) []u8 {
    const inner_len = plaintext.len + 1;
    const total = 5 + inner_len + Impl.tag_length;
    out[0] = 23;
    out[1] = 0x03;
    out[2] = 0x03;
    std.mem.writeInt(u16, out[3..5], @intCast(inner_len + Impl.tag_length), .big);
    var inner: [64]u8 = undefined;
    @memcpy(inner[0..plaintext.len], plaintext);
    inner[plaintext.len] = @backingInt(typ);
    var nonce = iv;
    var seq_be: [8]u8 = undefined;
    std.mem.writeInt(u64, &seq_be, seq, .big);
    for (nonce[4..], seq_be) |*n, b| n.* ^= b;
    var tag: [Impl.tag_length]u8 = undefined;
    Impl.encrypt(out[5..][0..inner_len], &tag, inner[0..inner_len], out[0..5], nonce, key);
    @memcpy(out[5 + inner_len ..][0..Impl.tag_length], &tag);
    return out[0..total];
}

test "record path: tls_server seal equals tls_record.sealRecord and an independent encoding for all three suites" {
    const alloc = std.testing.allocator;
    const iv = hexToBytes("0f0e0d0c0b0a090807060504");
    const plaintexts = [_][]const u8{ "", "x", "PRIVMSG #onyx :record layer parity" };
    const types = [_]tls_record.ContentType{ .application_data, .handshake, .alert };
    const seqs = [_]u64{ 0, 1, 0x0102030405060708, std.math.maxInt(u64) - 1 };
    inline for (.{ CipherSuite.tls_aes_128_gcm_sha256, CipherSuite.tls_aes_256_gcm_sha384, CipherSuite.tls_chacha20_poly1305_sha256 }) |suite| {
        const alg = comptime recordAeadAlg(suite);
        const A = tls_record.Aead(alg);
        const Impl = switch (suite) {
            .tls_aes_128_gcm_sha256 => Aes128Gcm,
            .tls_aes_256_gcm_sha384 => Aes256Gcm,
            .tls_chacha20_poly1305_sha256 => ChaCha20Poly1305,
        };
        var keys: TrafficKeys = .{};
        for (&keys.key, 0..) |*b, i| b.* = @intCast(0xA0 ^ i);
        keys.iv = iv;
        defer keys.wipe();
        try std.testing.expectEqual(A.key_length, suite.keyLen());
        try std.testing.expectEqual(A.tag_length, suite.tagLen());

        var cipher = A.init(keys.key[0..A.key_length].*);
        defer cipher.deinit();
        for (plaintexts) |pt| for (types) |typ| for (seqs) |seq| {
            const server_rec = try sealRecordAlloc(alloc, suite, &keys, seq, typ, pt);
            defer alloc.free(server_rec);

            var inner: [64]u8 = undefined;
            var lib_buf: [128]u8 = undefined;
            const lib_rec = try tls_record.sealRecord(alg, &cipher, keys.iv, seq, typ, pt, 0, &inner, &lib_buf);
            try std.testing.expectEqualSlices(u8, lib_rec, server_rec);

            var ref_buf: [128]u8 = undefined;
            const ref_rec = referenceSealForTest(Impl, keys.key[0..Impl.key_length].*, keys.iv, seq, typ, pt, &ref_buf);
            try std.testing.expectEqualSlices(u8, ref_rec, server_rec);

            const opened = try openRecordAlloc(alloc, suite, &keys, seq, server_rec);
            defer alloc.free(opened.content);
            try std.testing.expectEqual(typ, opened.content_type);
            try std.testing.expectEqualSlices(u8, pt, opened.content);
            try std.testing.expectEqual(pt.len + 1, opened.inner_len);
        };
    }
}

test "record path: tls_server seal/open reproduce RFC 8448 AES-128-GCM records byte for byte" {
    const alloc = std.testing.allocator;
    for (tls_record.rfc8448_records) |v| {
        var keys: TrafficKeys = .{};
        defer keys.wipe();
        @memcpy(keys.key[0..v.key.len], &v.key);
        keys.iv = v.iv;
        const sealed = try sealRecordAlloc(alloc, .tls_aes_128_gcm_sha256, &keys, v.seq, v.content_type, v.payload);
        defer alloc.free(sealed);
        try std.testing.expectEqualSlices(u8, v.record, sealed);
        const opened = try openRecordAlloc(alloc, .tls_aes_128_gcm_sha256, &keys, v.seq, v.record);
        defer alloc.free(opened.content);
        try std.testing.expectEqual(v.content_type, opened.content_type);
        try std.testing.expectEqualSlices(u8, v.payload, opened.content);
    }

    // End to end on live code: the RFC 8448 client application traffic secret
    // through `deriveTrafficKeys`, then `sealRecordAlloc`, yields the RFC record.
    var keys: TrafficKeys = .{};
    defer keys.wipe();
    const client_ap_secret = hexToBytes("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5");
    try deriveTrafficKeys(.tls_aes_128_gcm_sha256, &client_ap_secret, &keys);
    const v = tls_record.rfc8448_records[1];
    try std.testing.expectEqualSlices(u8, &v.key, keys.key[0..16]);
    try std.testing.expectEqualSlices(u8, &v.iv, &keys.iv);
    const sealed = try sealRecordAlloc(alloc, .tls_aes_128_gcm_sha256, &keys, v.seq, v.content_type, v.payload);
    defer alloc.free(sealed);
    try std.testing.expectEqualSlices(u8, v.record, sealed);
}

test "record path: tls_server open maps forgery, wrong seq and short records to RecordAuthenticationFailed" {
    const alloc = std.testing.allocator;
    inline for (.{ CipherSuite.tls_aes_128_gcm_sha256, CipherSuite.tls_aes_256_gcm_sha384, CipherSuite.tls_chacha20_poly1305_sha256 }) |suite| {
        var keys: TrafficKeys = .{};
        defer keys.wipe();
        @memset(&keys.key, 0x33);
        keys.iv = @splat(0x44);
        const rec = try sealRecordAlloc(alloc, suite, &keys, 9, .application_data, "fail closed");
        defer alloc.free(rec);

        try std.testing.expectError(error.RecordAuthenticationFailed, openRecordAlloc(alloc, suite, &keys, 10, rec));
        rec[rec.len - 1] ^= 0x80;
        try std.testing.expectError(error.RecordAuthenticationFailed, openRecordAlloc(alloc, suite, &keys, 9, rec));
        rec[rec.len - 1] ^= 0x80;
        rec[tls_record.record_header_len] ^= 0x01;
        try std.testing.expectError(error.RecordAuthenticationFailed, openRecordAlloc(alloc, suite, &keys, 9, rec));
        rec[tls_record.record_header_len] ^= 0x01;

        // Shorter than the tag: refused before any allocation or AEAD call.
        var short: [5 + 15]u8 = @splat(0);
        short[0..5].* = tls_record.makeAdditionalData(15);
        var failing = std.testing.FailingAllocator.init(alloc, .{ .fail_index = 0 });
        try std.testing.expectError(error.RecordAuthenticationFailed, openRecordAlloc(failing.allocator(), suite, &keys, 9, &short));

        // change_cipher_spec is never a protected inner type: refused at seal.
        try std.testing.expectError(error.InvalidContentType, sealRecordAlloc(alloc, suite, &keys, 9, .change_cipher_spec, &.{1}));
    }
}

fn deriveTrafficKeys(suite: CipherSuite, secret_bytes: []const u8, out: *TrafficKeys) Error!void {
    switch (suite.hashAlg()) {
        .sha256 => try deriveTrafficKeysT(Sha256, suite, secret_bytes, out),
        .sha384 => try deriveTrafficKeysT(Sha384, suite, secret_bytes, out),
    }
}

fn deriveTrafficKeysT(comptime KS: type, suite: CipherSuite, secret_bytes: []const u8, out: *TrafficKeys) Error!void {
    if (secret_bytes.len < KS.hash_len) return error.BadState;
    var sk: [KS.hash_len]u8 = undefined;
    @memcpy(&sk, secret_bytes[0..KS.hash_len]);
    var secret = KS.SecretBytes.init(sk);
    defer secret.wipe();
    out.wipe();
    try KS.hkdfExpandLabel(&secret, "key", "", out.key[0..suite.keyLen()]);
    try KS.hkdfExpandLabel(&secret, "iv", "", &out.iv);
}

/// In-place KeyUpdate of a traffic secret stored in a `[max_hash_len]u8` field.
fn applyKeyUpdateT(comptime KS: type, suite: CipherSuite, secret: *[max_hash_len]u8, keys: *TrafficKeys) Error!void {
    var sk: [KS.hash_len]u8 = undefined;
    @memcpy(&sk, secret[0..KS.hash_len]);
    var cur = KS.SecretBytes.init(sk);
    defer cur.wipe();
    var next: [KS.hash_len]u8 = undefined;
    try KS.hkdfExpandLabel(&cur, "traffic upd", "", &next);
    @memcpy(secret[0..KS.hash_len], &next);
    secureZero(&next);
    try deriveTrafficKeys(suite, secret[0..KS.hash_len], keys);
}

fn writeHandshake(allocator: Allocator, out: *std.ArrayList(u8), typ: HandshakeType, body: []const u8) Error!void {
    if (body.len > 0x00ff_ffff) return error.BadHandshake;
    try out.append(allocator, @backingInt(typ));
    try appendU24(allocator, out, body.len);
    try out.appendSlice(allocator, body);
}

fn parseHandshake(input: []const u8, offset: *usize) Error!HandshakeMsg {
    if (input.len - offset.* < 4) return error.BadHandshake;
    const start = offset.*;
    const typ: HandshakeType = @fromBackingInt(@intCast(input[start]));
    const len = (@as(usize, input[start + 1]) << 16) | (@as(usize, input[start + 2]) << 8) | input[start + 3];
    const body_start = start + 4;
    const body_end = body_start + len;
    if (body_end > input.len) return error.BadHandshake;
    offset.* = body_end;
    return .{ .typ = typ, .body = input[body_start..body_end], .raw = input[start..body_end] };
}

fn appendU16(allocator: Allocator, out: *std.ArrayList(u8), value: u16) Allocator.Error!void {
    try out.append(allocator, @intCast(value >> 8));
    try out.append(allocator, @intCast(value & 0xff));
}

fn appendU24(allocator: Allocator, out: *std.ArrayList(u8), value: usize) Error!void {
    if (value > 0x00ff_ffff) return error.BadHandshake;
    try out.append(allocator, @intCast((value >> 16) & 0xff));
    try out.append(allocator, @intCast((value >> 8) & 0xff));
    try out.append(allocator, @intCast(value & 0xff));
}

fn consumePrefix(list: *std.ArrayList(u8), n: usize) void {
    const remain = list.items.len - n;
    std.mem.copyForwards(u8, list.items[0..remain], list.items[n..]);
    list.shrinkRetainingCapacity(remain);
}

const Cursor = struct {
    buf: []const u8,
    pos: usize = 0,

    fn init(buf: []const u8) Cursor {
        return .{ .buf = buf };
    }

    fn remaining(self: Cursor) usize {
        return self.buf.len - self.pos;
    }

    fn take(self: *Cursor, n: usize) Error![]const u8 {
        if (self.remaining() < n) return error.BadHandshake;
        const out = self.buf[self.pos .. self.pos + n];
        self.pos += n;
        return out;
    }

    fn readU8(self: *Cursor) Error!u8 {
        return (try self.take(1))[0];
    }

    fn readU16(self: *Cursor) Error!u16 {
        return std.mem.readInt(u16, (try self.take(2))[0..2], .big);
    }

    fn readU24(self: *Cursor) Error!usize {
        const b = try self.take(3);
        return (@as(usize, b[0]) << 16) | (@as(usize, b[1]) << 8) | b[2];
    }
};

/// Read a handshake message's declared u24 body length from its 4-byte header
/// once at least that header is buffered — without requiring the (possibly
/// not-yet-arrived) body itself. Returns null when even the header isn't
/// fully buffered yet. Lets a caller reject an oversized declared length
/// before waiting for it to be fully received (see
/// `processClientFlightMessage`'s F2 hardening).
fn peekHandshakeBodyLen(input: []const u8, offset: usize) ?usize {
    if (input.len - offset < 4) return null;
    const hdr = input[offset..];
    return (@as(usize, hdr[1]) << 16) | (@as(usize, hdr[2]) << 8) | hdr[3];
}

/// Like parseHandshake but returns null (instead of erroring) when fewer than a
/// full handshake message is buffered yet — used to drain the client flight.
fn parseHandshakeMaybe(input: []const u8, offset: *usize) ?HandshakeMsg {
    const len = peekHandshakeBodyLen(input, offset.*) orelse return null;
    if (input.len - offset.* < 4 + len) return null;
    return parseHandshake(input, offset) catch null;
}

fn hexToBytes(comptime hex: []const u8) [hex.len / 2]u8 {
    var out: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

const rsa_test_n = hexToBytes("a0bd1304a87f0a69b8ef18eaa1da15522c221b1e9b1efaee23bea1faa7eaaefe1e09eba390ec9334aea9457530d40c6a6b89c039865e98dd9d7491ea57288debf370f796fe05904a589027272fc9bd803fcf9d228c5552da7ff4f2a25c1606b3a4794f4ffa5bd94ab2150026dbcd31c4f4a5755d449a7aaf41861ff069fa455563cb22de14114aff8085fc3d3c07bc929d761f6449c1a13975738c9876319599f88bd3676230802d76b7292ad0759dad8fc70ee18fded69e32216a7f52833f1138caa7f90307c236500c3aa1a6cd082097fc3e28609b8d33514f16d6687bed504aee82775a41e4b125eba9ca544dc375c29c19d20f10900301eea8e68be3b3d7");
const rsa_test_e = hexToBytes("010001");
const rsa_test_d = hexToBytes("12036e6cb0b76002de1b49770e01632f4ccbdbaf2fe2266be6ac97f97fb4f0bc80c04adc8f42bbf284fa6a52ca50913da1e4939abec0be2fe3d3eb0050993662716b410bf656c84754aa7f00c8bdba93735340805d2ab8b8cceb35ffd50310e833eff65ff7a630714b08c876125eea0b710153e84a6667865978fefe51da1ec7d7cfc1afb96c4223b187b49cb6305be1a2eccbb8d07ed016bc257908bec7daf322658bda2dc4abd3671ffa6919da8b86ecbefa2658c3c01bacee5c9cff02f1cbac3f05feb2d68c61ef9a5427f73edb1949f776350bd63475c3cb78c5605b094d5043756e894bf538e811903212b6990a75153e261a36630657f8b91dfdadf45d");
const rsa_test_p = hexToBytes("e03b0d999233d320ae90bb8fa28ba36ad8c0bedeea9bc1218f65f1aac329e0c921a6aaf62a56719c6bd01c33ff119a657005eb500c33aa52e6d2fb6a55723f6fc2076fb8d30df12801dca523515992cad6ad628d180947e846fa3a3a3046c84c25266faf9079f44022bd4b5600d98a8ee4cbda9fddf01e9efb5d7eb62f7edb5d");
const rsa_test_q = hexToBytes("b7832256daec3eb9c325d1cdd4b3e2036723d02daa96e029518640c40d87bde9df147bd8488031df85caa449ec42735cbfd1125f843027352d396e7e9024b76335a98148a553d31872f32275582897d1e8f2b1460f1a3bd0375fe8a884f2372e716d51a4b71043c9730d74a7263476362d502496c19f6a45a615517b4a7f4cc3");
const rsa_test_dp = hexToBytes("1a1be62e7e8e9843d2efb95735370b3532bde6bbb017a8ba4ea731279007fd4b8e2688fb96dc6fe825c99aaf174126782f3e113345e87229ab04e00f769991f762615949ed114f86380948153fb0ad5dfef73b65706a0c3c689f544e5836b5b5e01184a9ada9f59dce2dba6aee386660d31545849de40abcba4a1da9fb07cb65");
const rsa_test_dq = hexToBytes("90779aabf7b2adfabda763507fd790e10eec41b201aebf0fa80f61a335e79bd9a675d0bd46ee2cd503d5b09a457556ae388f95c03e274e666d90ddeca2fb54a7b49219a620092a90ffc56a66289de44f2aed0c23d435d9caa41d4be286aecc4432a555f5aeec0e016422bea7ebcab71915791724db8eed31a17afce76b9165d3");
const rsa_test_qinv = hexToBytes("c4cae178938b60717e4d0484c144c548b275f87dd2723cfe1b6a5ba68305b154d1c86c894716bd9d5b4f974f51ad98942fa26005188896931a73206b778b946f96c6443f67bbb1861ce8a2e9d438befdb6cb1b7f413edc5b155b436660320f3cd26b0f65a9f586f957257b81e7c410856150abf4bb8f691beabecf7e428a2f8c");

fn rsaTestPrivateKey() rsa_sign.PrivateKey {
    return .{
        .n = &rsa_test_n,
        .e = &rsa_test_e,
        .d = &rsa_test_d,
        .p = &rsa_test_p,
        .q = &rsa_test_q,
        .dp = &rsa_test_dp,
        .dq = &rsa_test_dq,
        .qinv = &rsa_test_qinv,
    };
}

test "loopback: tls_client completes a handshake against tls_server + app data both ways" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x37)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x12, 0x34 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    var premature_binding: [32]u8 = undefined;
    try std.testing.expectError(error.BadState, server.channelBindingTlsExporter(&premature_binding));
    try std.testing.expectError(error.BadState, client.channelBindingTlsExporter(&premature_binding));

    // No suite negotiated before the ClientHello is processed.
    try std.testing.expectEqual(@as(?[]const u8, null), server.cipherName());

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);

    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expect(client.handshakeDone());

    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());

    // The negotiated default suite matches the build's AES acceleration.
    const expected_suite: CipherSuite = if (compiled_aes_accelerated) .tls_aes_128_gcm_sha256 else .tls_chacha20_poly1305_sha256;
    try std.testing.expectEqual(expected_suite, server.selected_suite.?);

    // The negotiated suite renders as its exact IANA name for WHOIS 671.
    const negotiated = server.cipherName() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(if (compiled_aes_accelerated) "TLS_AES_128_GCM_SHA256" else "TLS_CHACHA20_POLY1305_SHA256", negotiated);

    var client_binding: [32]u8 = undefined;
    var server_binding: [32]u8 = undefined;
    try client.channelBindingTlsExporter(&client_binding);
    try server.channelBindingTlsExporter(&server_binding);
    try std.testing.expectEqualSlices(u8, &client_binding, &server_binding);

    var different_label: [32]u8 = undefined;
    try client.exportKeyingMaterial("onyx-test-exporter", "", different_label[0..]);
    try std.testing.expect(!std.mem.eql(u8, &client_binding, &different_label));

    var different_context: [32]u8 = undefined;
    try client.exportKeyingMaterial("EXPORTER-Channel-Binding", "context", different_context[0..]);
    try std.testing.expect(!std.mem.eql(u8, &client_binding, &different_context));

    // Server -> client application data.
    const s2c = try server.encrypt("hello client");
    defer alloc.free(s2c);
    const got_c = try client.decrypt(s2c);
    defer alloc.free(got_c);
    try std.testing.expectEqualStrings("hello client", got_c);

    // Client -> server application data.
    const c2s = try client.encrypt("hello server");
    defer alloc.free(c2s);
    const got_s = try server.decrypt(c2s);
    defer alloc.free(got_s);
    try std.testing.expectEqualStrings("hello server", got_s);
}

// --- Encrypted Client Hello (ECH) server acceptance tests (roadmap 5.1) ---

/// Build a single-entry `ECHConfigList` (an `EchKey.config`) around an HPKE
/// (X25519) public key, advertising the one HPKE suite this stack opens under.
fn buildEchConfigList(buf: []u8, config_id: u8, pk: []const u8, public_name: []const u8, max_name_len: u8) []const u8 {
    return buildEchConfigListForAead(buf, config_id, pk, public_name, max_name_len, ech.aead_id);
}

fn buildEchConfigListForAead(buf: []u8, config_id: u8, pk: []const u8, public_name: []const u8, max_name_len: u8, aead_id: u16) []const u8 {
    var contents: [512]u8 = undefined;
    var n: usize = 0;
    contents[n] = config_id;
    n += 1;
    std.mem.writeInt(u16, contents[n..][0..2], ech.kem_id, .big);
    n += 2;
    std.mem.writeInt(u16, contents[n..][0..2], @intCast(pk.len), .big);
    n += 2;
    @memcpy(contents[n..][0..pk.len], pk);
    n += pk.len;
    std.mem.writeInt(u16, contents[n..][0..2], 4, .big); // cipher_suites length
    n += 2;
    std.mem.writeInt(u16, contents[n..][0..2], ech.kdf_id, .big);
    n += 2;
    std.mem.writeInt(u16, contents[n..][0..2], aead_id, .big);
    n += 2;
    contents[n] = max_name_len;
    n += 1;
    contents[n] = @intCast(public_name.len);
    n += 1;
    @memcpy(contents[n..][0..public_name.len], public_name);
    n += public_name.len;
    std.mem.writeInt(u16, contents[n..][0..2], 0, .big); // extensions length 0
    n += 2;

    var entry: [560]u8 = undefined;
    var m: usize = 0;
    std.mem.writeInt(u16, entry[m..][0..2], ech_config.version_draft13, .big);
    m += 2;
    std.mem.writeInt(u16, entry[m..][0..2], @intCast(n), .big);
    m += 2;
    @memcpy(entry[m..][0..n], contents[0..n]);
    m += n;

    std.mem.writeInt(u16, buf[0..2], @intCast(m), .big);
    @memcpy(buf[2..][0..m], entry[0..m]);
    return buf[0 .. 2 + m];
}

/// Extend a valid ECHConfig with a correctly sized nested extension vector
/// containing one valid mandatory extension followed by a truncated entry.
/// This specifically checks that config parsing does not stop after seeing a
/// mandatory extension before validating the remainder of retry_configs.
fn malformedNestedEchConfigListForTest(alloc: Allocator, config_list: []const u8) ![]u8 {
    var list = try ech_config.List.init(config_list);
    const entry = (try list.next()) orelse return error.TestUnexpectedResult;
    if ((try list.next()) != null) return error.TestUnexpectedResult;
    const cfg = try ech_config.parse(entry);
    if (cfg.extensions.len != 0) return error.TestUnexpectedResult;
    const ext_len_offset = @intFromPtr(cfg.extensions.ptr) - @intFromPtr(config_list.ptr) - 2;

    const malformed = try alloc.alloc(u8, config_list.len + 5);
    errdefer alloc.free(malformed);
    @memcpy(malformed[0..config_list.len], config_list);
    std.mem.writeInt(u16, malformed[0..2], @intCast(config_list.len + 3), .big);
    std.mem.writeInt(u16, malformed[4..6], @intCast(entry.contents.len + 5), .big);
    std.mem.writeInt(u16, malformed[ext_len_offset..][0..2], 5, .big);
    const invalid_extensions = [_]u8{ 0x80, 0x01, 0x00, 0x00, 0xff };
    @memcpy(malformed[config_list.len..], &invalid_extensions);
    return malformed;
}

test "loopback: ECH — server opens the ClientHelloInner and both derive off the inner (roadmap 5.1)" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x51)));
    var cert_buf: [1024]u8 = undefined;
    // The leaf answers to the real inner name; cover.example is present so the
    // handshake would also validate on an ECH *rejection* (see the fallback test).
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x51, 0x01 },
        .key_pair = kp,
        .dns_names = &.{ "irc.test", "cover.example" },
        .is_ca = true,
    });

    // Server HPKE (X25519) recipient keypair + its published ECHConfigList.
    const hpke_kp = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x24)));
    var list_buf: [600]u8 = undefined;
    const ech_list = buildEchConfigList(&list_buf, 7, &hpke_kp.public_key, "cover.example", 64);
    const ech_keys = [_]EchKey{.{ .config = ech_list, .private_key = hpke_kp.secret_key }};

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp, .ech_keys = &ech_keys });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .receive_record_size_limit = 64,
        .trust_anchors = &.{der},
        .ech_config_list = ech_list,
    });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    // `start()` latches the ECH decision, so the offer is observable here.
    try std.testing.expect(client.echOffered());
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    // The server opened the sealed inner and is proceeding over it.
    try std.testing.expect(server.ech_accepted);

    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expect(client.handshakeDone());
    // The client's §7.2 acceptance-confirmation check passed.
    try std.testing.expectEqual(@as(?bool, true), client.echAccepted());

    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());
    try std.testing.expectEqual(@as(usize, 64), server.peer_record_size_limit);
    try std.testing.expect(client.record_size_limit_negotiated);

    // Application data flows over the keys derived from the inner transcript.
    const s2c = try server.encrypt("hello ech client");
    defer alloc.free(s2c);
    const got_c = try client.decrypt(s2c);
    defer alloc.free(got_c);
    try std.testing.expectEqualStrings("hello ech client", got_c);

    const c2s = try client.encrypt("hello ech server");
    defer alloc.free(c2s);
    const got_s = try server.decrypt(c2s);
    defer alloc.free(got_s);
    try std.testing.expectEqualStrings("hello ech server", got_s);
}

test "loopback: AES-128-GCM ECH direct and HRR use the offered suite and same context" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var fx: EchHrrFixture = .{};
    try fx.init(0x6a);
    const chacha_cfg = parseEchKeyConfig(fx.ech_list) orelse return error.TestUnexpectedResult;
    var aes_list_buf: [600]u8 = undefined;
    const aes_list = buildEchConfigListForAead(&aes_list_buf, chacha_cfg.config_id, chacha_cfg.public_key, chacha_cfg.public_name, chacha_cfg.maximum_name_length, ech.aead_id_aes128_gcm);
    const aes_keys = [_]EchKey{.{ .config = aes_list, .private_key = fx.ech_keys[0].private_key }};

    for ([_]bool{ false, true }) |retry| {
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .ech_keys = &aes_keys });
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{
            .server_name = "irc.test",
            .trust_anchors = &.{fx.der},
            .ech_config_list = aes_list,
            .require_ech = true,
        });
        defer client.deinit();
        if (retry) client.offerNoSharesForTest();

        const ch1 = try client.start();
        defer alloc.free(ch1);
        const ch1_ech = try recordOuterEch(ch1);
        try std.testing.expectEqual(ech.aead_id_aes128_gcm, ch1_ech.aead_id);
        const first_flight = switch (try server.feed(ch1)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(first_flight);
        try std.testing.expect(server.ech_accepted);
        if (retry) {
            try std.testing.expect(server.hrr_sent);
            switch (server.ech_ctx orelse return error.TestUnexpectedResult) {
                .aes128_gcm => {},
                else => return error.TestUnexpectedResult,
            }
            const ch2 = switch (try client.feed(first_flight)) {
                .bytes_to_send => |b| b,
                .need_more => return error.TestUnexpectedResult,
            };
            defer alloc.free(ch2);
            const ch2_ech = try recordOuterEch(ch2);
            try std.testing.expectEqual(ech.aead_id_aes128_gcm, ch2_ech.aead_id);
            try std.testing.expectEqual(@as(usize, 0), ch2_ech.enc.len);
            try std.testing.expectEqual(ch1_ech.config_id, ch2_ech.config_id);
            const sflight = switch (try server.feed(ch2)) {
                .bytes_to_send => |b| b,
                .need_more => return error.TestUnexpectedResult,
            };
            defer alloc.free(sflight);
            const cfin = switch (try client.feed(sflight)) {
                .bytes_to_send => |b| b,
                .need_more => return error.TestUnexpectedResult,
            };
            defer alloc.free(cfin);
            _ = try server.feed(cfin);
            try std.testing.expect(server.handshakeDone());
            try std.testing.expectEqual(@as(?bool, true), client.echAccepted());
        } else {
            try std.testing.expect(!server.hrr_sent);
            const cfin = switch (try client.feed(first_flight)) {
                .bytes_to_send => |b| b,
                .need_more => return error.TestUnexpectedResult,
            };
            defer alloc.free(cfin);
            _ = try server.feed(cfin);
            try std.testing.expect(server.handshakeDone());
            try std.testing.expectEqual(@as(?bool, true), client.echAccepted());
        }
    }
}

test "ECH outer-extension compression restores supported_versions and nonadjacent key_share byte-exact on CH1 and CH2" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var fx: EchHrrFixture = .{};
    try fx.init(0x6b);
    const cfg = parseEchKeyConfig(fx.ech_list) orelse return error.TestUnexpectedResult;
    const key = fx.ech_keys[0];

    var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .ech_keys = &fx.ech_keys });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .trust_anchors = &.{fx.der},
        .ech_config_list = fx.ech_list,
    });
    defer client.deinit();
    client.offerNoSharesForTest();

    const ch1 = try client.start();
    defer alloc.free(ch1);
    const ch1_ech = try recordOuterEch(ch1);
    var base_enc: hpke.Enc = undefined;
    @memcpy(&base_enc, ch1_ech.enc);
    const encoded1 = try openEchRecordForTest(alloc, ch1, cfg, key.private_key, base_enc, 0);
    defer alloc.free(encoded1);
    const refs = [_]u16{
        @backingInt(tls_extension.ExtensionType.supported_versions),
        @backingInt(tls_extension.ExtensionType.key_share),
    };
    const compressed1 = try compressEchInnerForTest(alloc, encoded1, &refs);
    defer alloc.free(compressed1);
    const compressed_ch1 = try sealEchRecordForTest(alloc, ch1, cfg, key.private_key, base_enc, ch1_ech.enc, 0, compressed1);
    defer alloc.free(compressed_ch1);
    const outer1 = try testClientHelloBody(compressed_ch1);
    const expected1 = try expectedDecompressedInnerForTest(alloc, compressed1, outer1);
    defer alloc.free(expected1);
    var preview = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
    defer preview.deinit();
    const restored1 = try preview.reconstructInnerHello(compressed1, outer1, false);
    defer alloc.free(restored1);
    try std.testing.expectEqualSlices(u8, expected1, restored1);

    const hrr = switch (try server.feed(compressed_ch1)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(hrr);
    try std.testing.expect(server.ech_accepted and server.hrr_sent);

    // This test intentionally changed ClientHelloInner1 from the client's
    // transcript, so its HRR acceptance check rejects and it builds the normal
    // outer retry. The server still requires a correctly sealed ClientHello2.
    const base_ch2 = switch (try client.feed(hrr)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(base_ch2);
    const ch2_ech = try recordOuterEch(base_ch2);
    try std.testing.expectEqual(@as(usize, 0), ch2_ech.enc.len);
    const encoded2 = try openEchRecordForTest(alloc, base_ch2, cfg, key.private_key, base_enc, 1);
    defer alloc.free(encoded2);
    const compressed2 = try compressEchInnerForTest(alloc, encoded2, &refs);
    defer alloc.free(compressed2);
    const compressed_ch2 = try sealEchRecordForTest(alloc, base_ch2, cfg, key.private_key, base_enc, &.{}, 1, compressed2);
    defer alloc.free(compressed_ch2);
    const outer2 = try testClientHelloBody(compressed_ch2);
    const expected2 = try expectedDecompressedInnerForTest(alloc, compressed2, outer2);
    defer alloc.free(expected2);
    const restored2 = try server.reconstructInnerHello(compressed2, outer2, true);
    defer alloc.free(restored2);
    try std.testing.expectEqualSlices(u8, expected2, restored2);

    const server_flight = switch (try server.feed(compressed_ch2)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(server_flight);
    try std.testing.expect(server.ech_accepted);
    try std.testing.expect(server.ech_ctx == null);
}

test "ECH outer_extensions rejects missing, reordered, repeated, forbidden and duplicate output references" {
    const alloc = std.testing.allocator;
    const sv_data = [_]u8{ 2, 3, 4 };
    const groups_data = [_]u8{ 0, 2, 0, 29 };
    const key_share_data = [_]u8{ 0, 0 };
    const outer_items = [_]tls_extension.Extension{
        .{ .ext_type = @backingInt(tls_extension.ExtensionType.supported_versions), .data = &sv_data },
        .{ .ext_type = @backingInt(tls_extension.ExtensionType.supported_groups), .data = &groups_data },
        .{ .ext_type = @backingInt(tls_extension.ExtensionType.key_share), .data = &key_share_data },
        .{ .ext_type = ech.extension_type, .data = &.{@backingInt(ech.ClientHelloType.outer)} },
    };
    const outer = try buildExtensionListForTest(alloc, &outer_items);
    defer alloc.free(outer);

    const valid_refs = [_]u16{
        @backingInt(tls_extension.ExtensionType.supported_versions),
        @backingInt(tls_extension.ExtensionType.key_share),
    };
    const valid = try buildReferenceEncodedExtensionsForTest(alloc, &valid_refs, null);
    defer alloc.free(valid);
    const expected_len = try rebuildEchInnerExtensions(valid, outer, null);
    const expanded = try alloc.alloc(u8, expected_len);
    defer alloc.free(expanded);
    const expanded_len = try rebuildEchInnerExtensions(valid, outer, expanded);
    try std.testing.expect(expanded_len > 0);
    try std.testing.expectEqual(expanded_len, (try rebuildEchInnerExtensions(valid, outer, null)));

    const missing = [_]u16{0x1234};
    const missing_block = try buildReferenceEncodedExtensionsForTest(alloc, &missing, null);
    defer alloc.free(missing_block);
    try std.testing.expectError(error.IllegalParameter, rebuildEchInnerExtensions(missing_block, outer, null));

    const reordered = [_]u16{
        @backingInt(tls_extension.ExtensionType.key_share),
        @backingInt(tls_extension.ExtensionType.supported_versions),
    };
    const reordered_block = try buildReferenceEncodedExtensionsForTest(alloc, &reordered, null);
    defer alloc.free(reordered_block);
    try std.testing.expectError(error.IllegalParameter, rebuildEchInnerExtensions(reordered_block, outer, null));

    const repeated = [_]u16{
        @backingInt(tls_extension.ExtensionType.supported_versions),
        @backingInt(tls_extension.ExtensionType.supported_versions),
    };
    const repeated_block = try buildReferenceEncodedExtensionsForTest(alloc, &repeated, null);
    defer alloc.free(repeated_block);
    try std.testing.expectError(error.IllegalParameter, rebuildEchInnerExtensions(repeated_block, outer, null));

    for ([_]u16{ ech.extension_type, ech_outer_extensions_extension_type }) |forbidden| {
        const forbidden_refs = [_]u16{forbidden};
        const forbidden_block = try buildReferenceEncodedExtensionsForTest(alloc, &forbidden_refs, null);
        defer alloc.free(forbidden_block);
        try std.testing.expectError(error.IllegalParameter, rebuildEchInnerExtensions(forbidden_block, outer, null));
    }

    const duplicate = [_]tls_extension.Extension{
        .{ .ext_type = @backingInt(tls_extension.ExtensionType.supported_versions), .data = &sv_data },
    };
    const duplicate_block = try buildReferenceEncodedExtensionsForTest(alloc, valid_refs[0..1], &duplicate);
    defer alloc.free(duplicate_block);
    try std.testing.expectError(error.IllegalParameter, rebuildEchInnerExtensions(duplicate_block, outer, null));

    const bad_vector_data = [_]u8{ 3, 0, 43, 0 };
    const bad_vector_items = [_]tls_extension.Extension{
        .{ .ext_type = ech_outer_extensions_extension_type, .data = &bad_vector_data },
        .{ .ext_type = ech.extension_type, .data = &.{@backingInt(ech.ClientHelloType.inner)} },
    };
    const bad_vector = try buildExtensionListForTest(alloc, &bad_vector_items);
    defer alloc.free(bad_vector);
    try std.testing.expectError(error.BadHandshake, rebuildEchInnerExtensions(bad_vector, outer, null));

    const outer_with_marker_items = [_]tls_extension.Extension{
        .{ .ext_type = ech_outer_extensions_extension_type, .data = &.{} },
        .{ .ext_type = ech.extension_type, .data = &.{@backingInt(ech.ClientHelloType.outer)} },
    };
    const outer_with_marker = try buildExtensionListForTest(alloc, &outer_with_marker_items);
    defer alloc.free(outer_with_marker);
    try std.testing.expectError(error.IllegalParameter, rebuildEchInnerExtensions(valid, outer_with_marker, null));
}

test "ECH inner supported_versions accepts TLS 1.3 plus GREASE and rejects missing or TLS 1.2 offers" {
    const alloc = std.testing.allocator;
    const ech_inner = [_]u8{@backingInt(ech.ClientHelloType.inner)};
    const grease_and_tls13 = [_]u8{ 4, 0x0a, 0x0a, 3, 4 };
    const valid_items = [_]tls_extension.Extension{
        .{ .ext_type = ech.extension_type, .data = &ech_inner },
        .{ .ext_type = @backingInt(tls_extension.ExtensionType.supported_versions), .data = &grease_and_tls13 },
    };
    const valid = try buildExtensionListForTest(alloc, &valid_items);
    defer alloc.free(valid);
    try validateReconstructedEchInner(tls_supported_versions.tls12, valid);

    const tls12_and_tls13 = [_]u8{ 4, 3, 3, 3, 4 };
    const old_version_items = [_]tls_extension.Extension{
        .{ .ext_type = ech.extension_type, .data = &ech_inner },
        .{ .ext_type = @backingInt(tls_extension.ExtensionType.supported_versions), .data = &tls12_and_tls13 },
    };
    const old_version = try buildExtensionListForTest(alloc, &old_version_items);
    defer alloc.free(old_version);
    try std.testing.expectError(error.IllegalParameter, validateReconstructedEchInner(tls_supported_versions.tls12, old_version));

    const missing_items = [_]tls_extension.Extension{.{ .ext_type = ech.extension_type, .data = &ech_inner }};
    const missing = try buildExtensionListForTest(alloc, &missing_items);
    defer alloc.free(missing);
    try std.testing.expectError(error.IllegalParameter, validateReconstructedEchInner(tls_supported_versions.tls12, missing));

    const wrong_marker = [_]tls_extension.Extension{
        .{ .ext_type = ech.extension_type, .data = &.{@backingInt(ech.ClientHelloType.outer)} },
        .{ .ext_type = @backingInt(tls_extension.ExtensionType.supported_versions), .data = &grease_and_tls13 },
    };
    const wrong = try buildExtensionListForTest(alloc, &wrong_marker);
    defer alloc.free(wrong);
    try std.testing.expectError(error.IllegalParameter, validateReconstructedEchInner(tls_supported_versions.tls12, wrong));

    const malformed_versions = [_]tls_extension.Extension{
        .{ .ext_type = ech.extension_type, .data = &ech_inner },
        .{ .ext_type = @backingInt(tls_extension.ExtensionType.supported_versions), .data = &.{ 3, 3, 4, 3 } },
    };
    const malformed = try buildExtensionListForTest(alloc, &malformed_versions);
    defer alloc.free(malformed);
    try std.testing.expectError(error.BadHandshake, validateReconstructedEchInner(tls_supported_versions.tls12, malformed));
}

fn buildReferenceEncodedExtensionsForTest(alloc: Allocator, references: []const u16, direct: ?[]const tls_extension.Extension) ![]u8 {
    if (references.len == 0 or references.len > 127) return error.TestUnexpectedResult;
    var marker: [255]u8 = undefined;
    marker[0] = @intCast(references.len * 2);
    for (references, 0..) |reference, i| std.mem.writeInt(u16, marker[1 + 2 * i ..][0..2], reference, .big);
    var items: [129]tls_extension.Extension = undefined;
    items[0] = .{ .ext_type = ech_outer_extensions_extension_type, .data = marker[0 .. 1 + marker[0]] };
    var n: usize = 1;
    if (direct) |extensions| for (extensions) |ext| {
        items[n] = ext;
        n += 1;
    };
    items[n] = .{ .ext_type = ech.extension_type, .data = &.{@backingInt(ech.ClientHelloType.inner)} };
    n += 1;
    return buildExtensionListForTest(alloc, items[0..n]);
}

test "ECH inner marker, TLS version, padding and reconstruction allocation failures are transactional" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var fx: EchHrrFixture = .{};
    try fx.init(0x6c);
    const cfg = parseEchKeyConfig(fx.ech_list) orelse return error.TestUnexpectedResult;
    const key = fx.ech_keys[0];
    var client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .trust_anchors = &.{fx.der},
        .ech_config_list = fx.ech_list,
    });
    defer client.deinit();
    const ch = try client.start();
    defer alloc.free(ch);
    const found = try recordOuterEch(ch);
    var enc: hpke.Enc = undefined;
    @memcpy(&enc, found.enc);
    const encoded = try openEchRecordForTest(alloc, ch, cfg, key.private_key, enc, 0);
    defer alloc.free(encoded);
    const outer = try testClientHelloBody(ch);
    const view = try parseClientHelloView(encoded, true);
    try std.testing.expect(view.client_hello_len < encoded.len);

    var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
    defer server.deinit();
    const bad_padding = try alloc.dupe(u8, encoded);
    defer alloc.free(bad_padding);
    bad_padding[bad_padding.len - 1] = 1;
    try std.testing.expectError(error.IllegalParameter, server.reconstructInnerHello(bad_padding, outer, false));

    const bad_marker = try rewriteEncodedExtForTest(alloc, encoded, ech.extension_type, &.{@backingInt(ech.ClientHelloType.outer)});
    defer alloc.free(bad_marker);
    try std.testing.expectError(error.IllegalParameter, server.reconstructInnerHello(bad_marker, outer, false));

    const no_versions = try rewriteEncodedExtForTest(alloc, encoded, @backingInt(tls_extension.ExtensionType.supported_versions), null);
    defer alloc.free(no_versions);
    try std.testing.expectError(error.IllegalParameter, server.reconstructInnerHello(no_versions, outer, false));

    const tls12_and_tls13 = [_]u8{ 4, 3, 3, 3, 4 };
    const bad_versions = try rewriteEncodedExtForTest(alloc, encoded, @backingInt(tls_extension.ExtensionType.supported_versions), &tls12_and_tls13);
    defer alloc.free(bad_versions);
    try std.testing.expectError(error.IllegalParameter, server.reconstructInnerHello(bad_versions, outer, false));

    const truncated = try alloc.dupe(u8, encoded);
    defer alloc.free(truncated);
    const ext_len_offset = 2 + view.random.len + 1 + view.session_id.len + 2 + view.cipher_suites.len + 1 + view.compression_methods.len;
    std.mem.writeInt(u16, truncated[ext_len_offset..][0..2], @intCast(view.extensions.len + 1), .big);
    try std.testing.expectError(error.BadHandshake, server.reconstructInnerHello(truncated, outer, false));

    const outer_trailing = try alloc.alloc(u8, outer.len + 1);
    defer alloc.free(outer_trailing);
    @memcpy(outer_trailing[0..outer.len], outer);
    outer_trailing[outer.len] = 0;
    try std.testing.expectError(error.BadHandshake, server.reconstructInnerHello(encoded, outer_trailing, false));
    try std.testing.expect(!server.ech_accepted);
    try std.testing.expectEqual(@as([32]u8, @splat(0)), server.ech_inner_random);

    var fault = std.testing.FailingAllocator.init(alloc, .{ .fail_index = 0 });
    server.allocator = fault.allocator();
    try std.testing.expectError(error.OutOfMemory, server.reconstructInnerHello(encoded, outer, false));
    server.allocator = alloc;
    try std.testing.expect(!server.ech_accepted);
    try std.testing.expectEqual(@as([32]u8, @splat(0)), server.ech_inner_random);

    const restored = try server.reconstructInnerHello(encoded, outer, false);
    defer alloc.free(restored);
    try std.testing.expect(server.ech_accepted);
    const expected = try expectedDecompressedInnerForTest(alloc, encoded, outer);
    defer alloc.free(expected);
    try std.testing.expectEqualSlices(u8, expected, restored);
}

test "authenticated malformed ECH inner fails with illegal_parameter and never falls back to the outer" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var fx: EchHrrFixture = .{};
    try fx.init(0x6d);
    const cfg = parseEchKeyConfig(fx.ech_list) orelse return error.TestUnexpectedResult;
    const key = fx.ech_keys[0];
    var client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .trust_anchors = &.{fx.der},
        .ech_config_list = fx.ech_list,
    });
    defer client.deinit();
    const ch = try client.start();
    defer alloc.free(ch);
    const ech_offer = try recordOuterEch(ch);
    var enc: hpke.Enc = undefined;
    @memcpy(&enc, ech_offer.enc);
    const encoded = try openEchRecordForTest(alloc, ch, cfg, key.private_key, enc, 0);
    defer alloc.free(encoded);
    const bad_padding = try alloc.dupe(u8, encoded);
    defer alloc.free(bad_padding);
    bad_padding[bad_padding.len - 1] = 1;
    const authenticated_bad = try sealEchRecordForTest(alloc, ch, cfg, key.private_key, enc, ech_offer.enc, 0, bad_padding);
    defer alloc.free(authenticated_bad);

    var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .ech_keys = &fx.ech_keys });
    defer server.deinit();
    try std.testing.expectError(error.IllegalParameter, server.feed(authenticated_bad));
    try std.testing.expect(server.ech_offered);
    try std.testing.expect(!server.ech_accepted);
    try std.testing.expect(server.ech_ctx == null);
    try std.testing.expect(!server.handshakeDone());
    const alert = server.takeAlert(error.IllegalParameter) orelse return error.TestUnexpectedResult;
    defer alloc.free(alert);
    try std.testing.expectEqualSlices(u8, &.{ 21, 3, 3, 0, 2, 2, 47 }, alert);
}

test "ECH HRR changed authenticated ClientHelloInner2 random is EchHrrMismatch" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var fx: EchHrrFixture = .{};
    try fx.init(0x6e);
    const cfg = parseEchKeyConfig(fx.ech_list) orelse return error.TestUnexpectedResult;
    const key = fx.ech_keys[0];
    var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .ech_keys = &fx.ech_keys });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .trust_anchors = &.{fx.der},
        .ech_config_list = fx.ech_list,
    });
    defer client.deinit();
    client.offerNoSharesForTest();
    const ch1 = try client.start();
    defer alloc.free(ch1);
    const ch1_ech = try recordOuterEch(ch1);
    var base_enc: hpke.Enc = undefined;
    @memcpy(&base_enc, ch1_ech.enc);
    const hrr = switch (try server.feed(ch1)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(hrr);
    try std.testing.expect(server.ech_accepted and server.hrr_sent);

    const base_ch2 = switch (try client.feed(hrr)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(base_ch2);
    const ch2_ech = try recordOuterEch(base_ch2);
    try std.testing.expectEqual(@as(usize, 0), ch2_ech.enc.len);
    const encoded2 = try openEchRecordForTest(alloc, base_ch2, cfg, key.private_key, base_enc, 1);
    defer alloc.free(encoded2);
    const changed = try alloc.dupe(u8, encoded2);
    defer alloc.free(changed);
    changed[2] ^= 1; // random begins after legacy_version
    const authenticated_changed = try sealEchRecordForTest(alloc, base_ch2, cfg, key.private_key, base_enc, &.{}, 1, changed);
    defer alloc.free(authenticated_changed);

    try std.testing.expectError(error.EchHrrMismatch, server.feed(authenticated_changed));
    try std.testing.expect(server.ech_accepted);
    const alert = server.takeAlert(error.EchHrrMismatch) orelse return error.TestUnexpectedResult;
    defer alloc.free(alert);
    try std.testing.expectEqualSlices(u8, &.{ 21, 3, 3, 0, 2, 2, 47 }, alert);

    // The outer legacy_session_id is authenticated by AAD but also copied into
    // the reconstructed inner. ClientHello2 must retain ClientHello1's value;
    // reject a changed outer SID before processClientHello can overwrite it.
    {
        var sid_server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .ech_keys = &fx.ech_keys });
        defer sid_server.deinit();
        var sid_client = try tls_client.Client.init(alloc, .{
            .server_name = "irc.test",
            .trust_anchors = &.{fx.der},
            .ech_config_list = fx.ech_list,
        });
        defer sid_client.deinit();
        sid_client.offerNoSharesForTest();
        const sid_ch1 = try sid_client.start();
        defer alloc.free(sid_ch1);
        const sid_ch1_ech = try recordOuterEch(sid_ch1);
        var sid_base_enc: hpke.Enc = undefined;
        @memcpy(&sid_base_enc, sid_ch1_ech.enc);
        const sid_hrr = switch (try sid_server.feed(sid_ch1)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(sid_hrr);
        const sid_ch2 = switch (try sid_client.feed(sid_hrr)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(sid_ch2);
        const sid_ch2_ech = try recordOuterEch(sid_ch2);
        const sid_encoded2 = try openEchRecordForTest(alloc, sid_ch2, cfg, key.private_key, sid_base_enc, 1);
        defer alloc.free(sid_encoded2);

        const changed_sid_record = try alloc.dupe(u8, sid_ch2);
        defer alloc.free(changed_sid_record);
        const sid_outer = try testClientHelloBody(changed_sid_record);
        const sid_view = try parseClientHelloView(sid_outer, false);
        try std.testing.expect(sid_view.session_id.len > 0);
        const sid_offset = @intFromPtr(sid_view.session_id.ptr) - @intFromPtr(sid_outer.ptr);
        const record_sid_offset = tls_record.record_header_len + 4 + sid_offset;
        changed_sid_record[record_sid_offset] ^= 1;
        const outer_before = sid_server.legacy_session_id;
        const sid_len_before = sid_server.session_id_len;

        const authenticated_changed_sid = try sealEchRecordForTest(
            alloc,
            changed_sid_record,
            cfg,
            key.private_key,
            sid_base_enc,
            &.{},
            1,
            sid_encoded2,
        );
        defer alloc.free(authenticated_changed_sid);
        try std.testing.expectEqual(@as(usize, 0), sid_ch2_ech.enc.len);
        try std.testing.expectError(error.EchHrrMismatch, sid_server.feed(authenticated_changed_sid));
        try std.testing.expectEqual(sid_len_before, sid_server.session_id_len);
        try std.testing.expectEqualSlices(u8, &outer_before, &sid_server.legacy_session_id);
        const sid_alert = sid_server.takeAlert(error.EchHrrMismatch) orelse return error.TestUnexpectedResult;
        defer alloc.free(sid_alert);
        try std.testing.expectEqualSlices(u8, &.{ 21, 3, 3, 0, 2, 2, 47 }, sid_alert);
    }
}

test "loopback: a no-ECH ClientHello against an ECH-configured server takes the normal path" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x52)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x52, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    const hpke_kp = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x25)));
    var list_buf: [600]u8 = undefined;
    const ech_list = buildEchConfigList(&list_buf, 7, &hpke_kp.public_key, "cover.example", 64);
    const ech_keys = [_]EchKey{.{ .config = ech_list, .private_key = hpke_kp.secret_key }};

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp, .ech_keys = &ech_keys });
    defer server.deinit();
    // Client offers NO ECH ⇒ a plain ClientHello. The server must ignore its ECH
    // keys entirely and complete an ordinary handshake (byte-identical behavior).
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    try std.testing.expect(!client.echOffered());
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    try std.testing.expect(!server.ech_accepted);

    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expect(client.handshakeDone());
    try std.testing.expectEqual(@as(?bool, null), client.echAccepted());

    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());

    const s2c = try server.encrypt("plain");
    defer alloc.free(s2c);
    const got_c = try client.decrypt(s2c);
    defer alloc.free(got_c);
    try std.testing.expectEqualStrings("plain", got_c);
}

test "GAP-K6 enforce_cert_signature_algorithms stays off until an operator sets it" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x6c)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{0x6c},
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer server.deinit();
    try std.testing.expect(!server.config.enforce_cert_signature_algorithms);
    var schemes_buf: [8]u8 = undefined;
    const schemes = try tls_signature_scheme.build(&schemes_buf, &.{.ed25519});
    server.client_sig_algs = try alloc.dupe(u8, schemes);
    server.config.cert_chain = &.{"not-a-certificate"};
    try server.enforceCertChainSigAlgs();
    server.config.enforce_cert_signature_algorithms = true;
    try std.testing.expectError(error.NoCompatibleCertificate, server.enforceCertChainSigAlgs());
}

test "GAP-K6 a server without a presented credential mints nothing" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x6d)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{0x6d},
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer server.deinit();
    try std.testing.expect(server.config.delegated_credential == null);
    try std.testing.expect(server.dc_scheme == null);
    try std.testing.expect(server.activeDelegatedCredential() == null);
    try std.testing.expectError(error.Truncated, delegated_credential.parse(&.{}));
}

/// Find the HelloRetryRequest's `encrypted_client_hello` extension data in a
/// server HRR flight (plaintext record + CCS), or null when absent.
fn hrrEchExtension(flight: []const u8) !?[]const u8 {
    const rec = (try completePlainRecord(flight)) orelse return error.TestUnexpectedResult;
    var off: usize = 0;
    const msg = try parseHandshake(rec.fragment, &off);
    var c = Cursor.init(msg.body);
    _ = try c.readU16();
    const random = try c.take(32);
    try std.testing.expectEqualSlices(u8, &hello_retry_request_random, random);
    _ = try c.take(try c.readU8());
    _ = try c.readU16();
    _ = try c.readU8();
    var it = tls_extension.Iterator.init(try c.take(try c.readU16()));
    while (try it.next()) |ext| if (ext.ext_type == ech.extension_type) return ext.data;
    return null;
}

/// The outer ECH extension of a ClientHello record.
fn recordOuterEch(record: []const u8) !OuterEch {
    const rec = (try completePlainRecord(record)) orelse return error.TestUnexpectedResult;
    var off: usize = 0;
    const msg = try parseHandshake(rec.fragment, &off);
    return locateOuterEch(msg.body) orelse error.TestUnexpectedResult;
}

/// Rebuild a ClientHello record with its LAST extension (the ECH extension in
/// the Onyx client's ClientHelloOuter) replaced by `new_data`, or removed when
/// `new_data` is null. Lengths are re-derived.
fn rebuildLastExtension(alloc: Allocator, record: []const u8, new_data: ?[]const u8) ![]u8 {
    const rec = (try completePlainRecord(record)) orelse return error.TestUnexpectedResult;
    var off: usize = 0;
    const msg = try parseHandshake(rec.fragment, &off);
    var c = Cursor.init(msg.body);
    _ = try c.take(2 + 32);
    _ = try c.take(try c.readU8());
    _ = try c.take(try c.readU16());
    _ = try c.take(try c.readU8());
    const ext_len_pos = c.pos;
    const ext_block = try c.take(try c.readU16());
    var it = tls_extension.Iterator.init(ext_block);
    var last_start: usize = 0;
    var last_type: u16 = 0;
    while (try it.next()) |ext| {
        last_start = @intFromPtr(ext.data.ptr) - tls_extension.header_len - @intFromPtr(msg.body.ptr);
        last_type = ext.ext_type;
    }
    try std.testing.expectEqual(ech.extension_type, last_type);

    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(alloc);
    try body.appendSlice(alloc, msg.body[0..last_start]);
    if (new_data) |d| {
        try appendU16(alloc, &body, ech.extension_type);
        try appendU16(alloc, &body, @intCast(d.len));
        try body.appendSlice(alloc, d);
    }
    std.mem.writeInt(u16, body.items[ext_len_pos..][0..2], @intCast(body.items.len - ext_len_pos - 2), .big);
    var hs: std.ArrayList(u8) = .empty;
    defer hs.deinit(alloc);
    try writeHandshake(alloc, &hs, .client_hello, body.items);
    return writePlainRecord(alloc, .handshake, hs.items);
}

fn testClientHelloBody(record: []const u8) ![]const u8 {
    const rec = (try completePlainRecord(record)) orelse return error.TestUnexpectedResult;
    var off: usize = 0;
    const msg = try parseHandshake(rec.fragment, &off);
    try std.testing.expectEqual(HandshakeType.client_hello, msg.typ);
    return msg.body;
}

fn openEchRecordForTest(
    alloc: Allocator,
    record: []const u8,
    cfg: ech_config.Config,
    private_key: hpke.SecretKey,
    base_enc: hpke.Enc,
    sequence: u128,
) ![]u8 {
    const body = try testClientHelloBody(record);
    const found = locateOuterEch(body) orelse return error.TestUnexpectedResult;
    var aad = try alloc.dupe(u8, body);
    defer alloc.free(aad);
    @memset(aad[found.payload_off .. found.payload_off + found.payload.len], 0);
    const info = try ech.buildInfo(alloc, cfg);
    defer alloc.free(info);
    var shared = try hpke.decap(base_enc, private_key);
    defer secureZero(&shared);
    if (found.aead_id != ech.aead_id) return error.TestUnexpectedResult;
    var ctx = hpke.ChaCha20Poly1305.Context.setupBaseR(shared, info);
    defer ctx.wipe();
    ctx.seq = sequence;
    const opened = try ctx.open(alloc, aad, found.payload);
    return opened.bytes;
}

fn sealEchRecordForTest(
    alloc: Allocator,
    template_record: []const u8,
    cfg: ech_config.Config,
    private_key: hpke.SecretKey,
    base_enc: hpke.Enc,
    outer_enc: []const u8,
    sequence: u128,
    encoded_inner: []const u8,
) ![]u8 {
    const template_ech = try recordOuterEch(template_record);
    if (template_ech.aead_id != ech.aead_id) return error.TestUnexpectedResult;
    const payload_len = encoded_inner.len + ech.tag_len;
    const zeros = try alloc.alloc(u8, payload_len);
    defer alloc.free(zeros);
    @memset(zeros, 0);

    const ext_len = ech.outerExtBodyLen(outer_enc.len, payload_len);
    const ext_data = try alloc.alloc(u8, ext_len);
    defer alloc.free(ext_data);
    _ = try ech.writeOuterExtBodyForSuite(ext_data, template_ech.config_id, outer_enc, zeros, ech.aead_id);
    const aad_record = try rebuildLastExtension(alloc, template_record, ext_data);
    defer alloc.free(aad_record);
    const aad = try testClientHelloBody(aad_record);
    const info = try ech.buildInfo(alloc, cfg);
    defer alloc.free(info);
    var shared = try hpke.decap(base_enc, private_key);
    defer secureZero(&shared);
    var ctx = hpke.ChaCha20Poly1305.Context.setupBaseS(shared, info);
    defer ctx.wipe();
    ctx.seq = sequence;
    const sealed = try ctx.seal(alloc, aad, encoded_inner);
    defer sealed.deinit(alloc);

    const final_ext_data = try alloc.alloc(u8, ext_len);
    defer alloc.free(final_ext_data);
    _ = try ech.writeOuterExtBodyForSuite(final_ext_data, template_ech.config_id, outer_enc, sealed.bytes, ech.aead_id);
    return rebuildLastExtension(alloc, aad_record, final_ext_data);
}

fn compressEchInnerForTest(alloc: Allocator, encoded: []const u8, references: []const u16) ![]u8 {
    if (references.len == 0 or references.len > 127) return error.TestUnexpectedResult;
    const inner = try parseClientHelloView(encoded, true);
    var found: [127]bool = @splat(false);
    var marker: [255]u8 = undefined;
    marker[0] = @intCast(references.len * 2);
    for (references, 0..) |reference, i| std.mem.writeInt(u16, marker[1 + 2 * i ..][0..2], reference, .big);

    const ext_capacity = inner.extensions.len + 8 + marker[0];
    const ext_buf = try alloc.alloc(u8, ext_capacity);
    defer alloc.free(ext_buf);
    var builder = try tls_extension.Builder.begin(ext_buf);
    var marker_added = false;
    var it = tls_extension.Iterator.init(inner.extensions);
    while (try it.next()) |ext| {
        var matched_index: ?usize = null;
        for (references, 0..) |reference, i| if (reference == ext.ext_type) {
            matched_index = i;
            break;
        };
        if (matched_index) |i| {
            found[i] = true;
            if (!marker_added) {
                try builder.add(ech_outer_extensions_extension_type, marker[0 .. 1 + marker[0]]);
                marker_added = true;
            }
            continue;
        }
        try builder.add(ext.ext_type, ext.data);
    }
    for (references, 0..) |_, i| if (!found[i]) return error.TestUnexpectedResult;
    const ext_block = try builder.finish();

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(alloc);
    try appendU16(alloc, &out, inner.legacy_version);
    try out.appendSlice(alloc, inner.random);
    try out.append(alloc, @intCast(inner.session_id.len));
    try out.appendSlice(alloc, inner.session_id);
    try appendU16(alloc, &out, @intCast(inner.cipher_suites.len));
    try out.appendSlice(alloc, inner.cipher_suites);
    try out.append(alloc, @intCast(inner.compression_methods.len));
    try out.appendSlice(alloc, inner.compression_methods);
    try appendU16(alloc, &out, std.mem.readInt(u16, ext_block[0..2], .big));
    try out.appendSlice(alloc, ext_block[2..]);
    return out.toOwnedSlice(alloc);
}

fn expectedDecompressedInnerForTest(alloc: Allocator, encoded: []const u8, outer_body: []const u8) ![]u8 {
    const inner = try parseClientHelloView(encoded, true);
    const outer = try parseClientHelloView(outer_body, false);
    const ext_capacity = inner.extensions.len + outer.extensions.len + 8;
    const ext_buf = try alloc.alloc(u8, ext_capacity);
    defer alloc.free(ext_buf);
    var builder = try tls_extension.Builder.begin(ext_buf);
    var it = tls_extension.Iterator.init(inner.extensions);
    while (try it.next()) |ext| {
        if (ext.ext_type != ech_outer_extensions_extension_type) {
            try builder.add(ext.ext_type, ext.data);
            continue;
        }
        if (ext.data.len == 0) return error.TestUnexpectedResult;
        const n: usize = ext.data[0];
        var offset: usize = 1;
        while (offset < ext.data.len and offset < n + 1) : (offset += 2) {
            const reference = std.mem.readInt(u16, ext.data[offset..][0..2], .big);
            var outer_it = tls_extension.Iterator.init(outer.extensions);
            const found = while (try outer_it.next()) |candidate| {
                if (candidate.ext_type == reference) break candidate;
            } else return error.TestUnexpectedResult;
            try builder.add(found.ext_type, found.data);
        }
    }
    const ext_block = try builder.finish();

    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(alloc);
    try appendU16(alloc, &body, inner.legacy_version);
    try body.appendSlice(alloc, inner.random);
    try body.append(alloc, @intCast(outer.session_id.len));
    try body.appendSlice(alloc, outer.session_id);
    try appendU16(alloc, &body, @intCast(inner.cipher_suites.len));
    try body.appendSlice(alloc, inner.cipher_suites);
    try body.append(alloc, @intCast(inner.compression_methods.len));
    try body.appendSlice(alloc, inner.compression_methods);
    try body.appendSlice(alloc, ext_block);
    var msg: std.ArrayList(u8) = .empty;
    defer msg.deinit(alloc);
    try writeHandshake(alloc, &msg, .client_hello, body.items);
    return msg.toOwnedSlice(alloc);
}

fn buildExtensionListForTest(alloc: Allocator, extensions: []const tls_extension.Extension) ![]u8 {
    var capacity: usize = 2;
    for (extensions) |ext| capacity += tls_extension.header_len + ext.data.len;
    const buf = try alloc.alloc(u8, capacity);
    defer alloc.free(buf);
    var builder = try tls_extension.Builder.begin(buf);
    for (extensions) |ext| try builder.add(ext.ext_type, ext.data);
    const block = try builder.finish();
    return alloc.dupe(u8, block[2..]);
}

fn encodeInnerBodyForTest(alloc: Allocator, encoded: []const u8, extensions: []const u8, padding: []const u8) ![]u8 {
    const inner = try parseClientHelloView(encoded, true);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(alloc);
    try appendU16(alloc, &out, inner.legacy_version);
    try out.appendSlice(alloc, inner.random);
    try out.append(alloc, @intCast(inner.session_id.len));
    try out.appendSlice(alloc, inner.session_id);
    try appendU16(alloc, &out, @intCast(inner.cipher_suites.len));
    try out.appendSlice(alloc, inner.cipher_suites);
    try out.append(alloc, @intCast(inner.compression_methods.len));
    try out.appendSlice(alloc, inner.compression_methods);
    try appendU16(alloc, &out, @intCast(extensions.len));
    try out.appendSlice(alloc, extensions);
    try out.appendSlice(alloc, padding);
    return out.toOwnedSlice(alloc);
}

fn rewriteEncodedExtForTest(alloc: Allocator, encoded: []const u8, target: u16, replacement: ?[]const u8) ![]u8 {
    const inner = try parseClientHelloView(encoded, true);
    const capacity = inner.extensions.len + (if (replacement) |data| data.len else 0) + 8;
    const ext_buf = try alloc.alloc(u8, capacity);
    defer alloc.free(ext_buf);
    var builder = try tls_extension.Builder.begin(ext_buf);
    var replaced = false;
    var it = tls_extension.Iterator.init(inner.extensions);
    while (try it.next()) |ext| {
        if (ext.ext_type == target) {
            if (replaced) return error.TestUnexpectedResult;
            replaced = true;
            if (replacement) |data| try builder.add(target, data);
        } else {
            try builder.add(ext.ext_type, ext.data);
        }
    }
    if (!replaced) return error.TestUnexpectedResult;
    const ext_block = try builder.finish();
    return encodeInnerBodyForTest(alloc, encoded, ext_block[2..], encoded[inner.client_hello_len..]);
}

const EchHrrFixture = struct {
    cert_buf: [1024]u8 = undefined,
    list_buf: [600]u8 = undefined,
    der: []const u8 = &.{},
    kp: Ed25519.KeyPair = undefined,
    ech_list: []const u8 = &.{},
    ech_keys: [1]EchKey = undefined,

    fn init(self: *EchHrrFixture, seed: u8) !void {
        const x509_selfsign = @import("../proto/x509_selfsign.zig");
        self.kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(seed)));
        self.der = try x509_selfsign.buildSelfSigned(&self.cert_buf, .{
            .common_name = "irc.test",
            .not_before = 1_704_067_200,
            .not_after = 4_102_444_800,
            .serial = &.{ seed, 0x01 },
            .key_pair = self.kp,
            .dns_names = &.{ "irc.test", "cover.example" },
            .is_ca = true,
        });
        const hpke_kp = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(seed ^ 0x5a)));
        self.ech_list = buildEchConfigList(&self.list_buf, 7, &hpke_kp.public_key, "cover.example", 64);
        self.ech_keys = .{.{ .config = self.ech_list, .private_key = hpke_kp.secret_key }};
    }
};

/// Run an ECH-accepting server and an ECH client (withholding key shares) up to
/// ClientHello2: returns the client's ClientHelloOuter2 record (caller frees).
fn echHrrToSecondHello(server: *Server, client: anytype) ![]u8 {
    const alloc = std.testing.allocator;
    client.offerNoSharesForTest();
    const ch1 = try client.start();
    defer alloc.free(ch1);
    const hrr = switch (try server.feed(ch1)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(hrr);
    try std.testing.expect(server.hrr_sent);
    return switch (try client.feed(hrr)) {
        .bytes_to_send => |b| b,
        .need_more => error.TestUnexpectedResult,
    };
}

test "GAP-K6 ECH×HRR: an accepted inner needing a HelloRetryRequest completes over ClientHelloInner2 (draft-ietf-tls-esni §7.1.1)" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var fx: EchHrrFixture = .{};
    try fx.init(0x54);

    var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .ech_keys = &fx.ech_keys });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .trust_anchors = &.{fx.der},
        .ech_config_list = fx.ech_list,
    });
    defer client.deinit();
    // The ECH ClientHelloInner advertises groups but withholds every key_share, so
    // the server — after opening the inner — must send a HelloRetryRequest.
    client.offerNoSharesForTest();

    const ch1 = try client.start();
    defer alloc.free(ch1);
    try std.testing.expect(client.echOffered());
    const ch1_ech = try recordOuterEch(ch1);
    try std.testing.expectEqual(@as(usize, hpke.enc_len), ch1_ech.enc.len);

    const hrr = switch (try server.feed(ch1)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(hrr);
    // The server accepted the inner and answered with an HRR that confirms it.
    try std.testing.expect(server.ech_accepted);
    try std.testing.expect(server.hrr_sent);
    try std.testing.expect(server.ech_ctx != null);
    const conf = (try hrrEchExtension(hrr)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, ech.confirmation_len), conf.len);
    try std.testing.expect(!std.mem.allEqual(u8, conf, 0));

    const ch2 = switch (try client.feed(hrr)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(ch2);
    try std.testing.expectEqual(@as(?bool, true), client.ech_hrr_accepted);
    // ClientHelloOuter2: same config_id and suite, EMPTY enc (§5, §6.1.5).
    const ch2_ech = try recordOuterEch(ch2);
    try std.testing.expectEqual(@as(usize, 0), ch2_ech.enc.len);
    try std.testing.expectEqual(ch1_ech.config_id, ch2_ech.config_id);
    try std.testing.expectEqual(ch1_ech.aead_id, ch2_ech.aead_id);

    const sflight = switch (try server.feed(ch2)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    try std.testing.expect(server.ech_ctx == null); // context retired at ServerHello
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone() and client.handshakeDone());
    try std.testing.expectEqual(@as(?bool, true), client.echAccepted());
    try std.testing.expect(client.echRetryConfigs() == null);

    const up = try client.encrypt("PRIVMSG #ech :inner after hrr");
    defer alloc.free(up);
    const got = try server.decrypt(up);
    defer alloc.free(got);
    try std.testing.expectEqualStrings("PRIVMSG #ech :inner after hrr", got);
}

test "GAP-K6 ECH×HRR: an HRR without an ECH confirmation makes the client continue on ClientHelloOuter2" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var fx: EchHrrFixture = .{};
    try fx.init(0x55);

    // The server has NO ech_keys, so it processes ClientHelloOuter1 (public_name
    // = cover.example) and its HelloRetryRequest carries no ECH confirmation.
    var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .trust_anchors = &.{fx.der},
        .ech_config_list = fx.ech_list,
    });
    defer client.deinit();
    client.offerNoSharesForTest();

    const ch1 = try client.start();
    defer alloc.free(ch1);
    try std.testing.expect(client.echOffered());
    const hrr = switch (try server.feed(ch1)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(hrr);
    try std.testing.expect(server.hrr_sent);
    try std.testing.expect(!server.ech_accepted);
    try std.testing.expect((try hrrEchExtension(hrr)) == null);

    // ECH rejected at HRR (§7.2.1): the client still regenerates an outer with
    // an ECH extension (empty enc), and its transcript follows the outer.
    const ch2 = switch (try client.feed(hrr)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(ch2);
    try std.testing.expectEqual(@as(?bool, false), client.ech_hrr_accepted);
    try std.testing.expectEqual(@as(usize, 0), (try recordOuterEch(ch2)).enc.len);

    const sflight = switch (try server.feed(ch2)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try expectRejectedEchCompletion(&server, &client, cfin);
    // Rejected: the client authenticated the cover name, not the inner one.
    try std.testing.expectEqual(@as(?bool, false), client.echAccepted());
}

fn expectRejectedEchCompletion(server: *Server, client: anytype, client_finished: []const u8) !void {
    try std.testing.expect(client.transportHandshakeDone());
    try std.testing.expect(client.echRejectionReady());
    try std.testing.expect(!client.handshakeDone());
    try std.testing.expect(client.sessionInfo() == null);
    const retry_before_alert = client.echRetryConfigs();

    switch (try server.feed(client_finished)) {
        .need_more => {},
        .bytes_to_send => return error.TestUnexpectedResult,
    }
    try std.testing.expect(server.handshakeDone());

    const alert = client.takeAlert(error.EchRejected) orelse return error.TestUnexpectedResult;
    defer std.testing.allocator.free(alert);
    try std.testing.expectError(error.TlsAlert, server.decrypt(alert));
    try std.testing.expectEqual(tls_alert.AlertDescription.ech_required, server.peer_alert.?.description);
    try std.testing.expect((client.echRetryConfigs() != null) == (retry_before_alert != null));
    if (retry_before_alert) |retry| try std.testing.expectEqualSlices(u8, retry, client.echRetryConfigs().?);
    try std.testing.expect(client.takeSessionTicket() == null);
    try std.testing.expectError(error.BadState, client.encrypt("must not be sent"));
    try std.testing.expectError(error.BadState, client.closeNotify());
    try std.testing.expect(client.takeAlert(error.EchRejected) == null);
}

test "ECH×HRR: ECH rejected on ClientHello1 stays rejected; ClientHello2's ECH is ignored and retry_configs delivered" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var fx: EchHrrFixture = .{};
    try fx.init(0x57);
    // The client holds a config under a different HPKE key (stale), so the
    // server cannot open ClientHello1's inner.
    const stale_kp = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x3e)));
    var stale_buf: [600]u8 = undefined;
    const stale_list = buildEchConfigList(&stale_buf, 7, &stale_kp.public_key, "cover.example", 64);

    var server = try Server.init(alloc, .{
        .cert_chain = &.{fx.der},
        .signing_key = fx.kp,
        .ech_keys = &fx.ech_keys,
        .ech_retry_config_list = fx.ech_list,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{fx.der}, .ech_config_list = stale_list });
    defer client.deinit();
    const ch2 = try echHrrToSecondHello(&server, &client);
    defer alloc.free(ch2);
    try std.testing.expect(!server.ech_accepted);
    try std.testing.expect(server.ech_ctx == null);
    try std.testing.expectEqual(@as(?bool, false), client.ech_hrr_accepted);
    const sflight = switch (try server.feed(ch2)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    try std.testing.expect(!server.ech_accepted);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try expectRejectedEchCompletion(&server, &client, cfin);
    try std.testing.expectEqual(@as(?bool, false), client.echAccepted());
    try std.testing.expectEqualSlices(u8, fx.ech_list, client.echRetryConfigs().?);
}

test "ECH×HRR malformed ClientHelloOuter2: missing ECH, non-empty enc, changed config_id, tampered payload fail closed" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var fx: EchHrrFixture = .{};
    try fx.init(0x58);

    const Case = enum { missing, nonempty_enc, config_id, aead_id, tampered, not_outer };
    for ([_]Case{ .missing, .nonempty_enc, .config_id, .aead_id, .tampered, .not_outer }) |case| {
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .ech_keys = &fx.ech_keys });
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{fx.der}, .ech_config_list = fx.ech_list });
        defer client.deinit();
        const ch2 = try echHrrToSecondHello(&server, &client);
        defer alloc.free(ch2);
        try std.testing.expect(server.ech_accepted);

        const found = try recordOuterEch(ch2);
        // Reconstruct the ECH extension data from its parsed fields.
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(alloc);
        const mutated: ?[]const u8 = switch (case) {
            .missing => null,
            .nonempty_enc, .config_id, .aead_id, .tampered, .not_outer => blk: {
                try data.append(alloc, if (case == .not_outer) 1 else 0);
                try appendU16(alloc, &data, found.kdf_id);
                try appendU16(alloc, &data, if (case == .aead_id) ech.aead_id_aes128_gcm else found.aead_id);
                try data.append(alloc, if (case == .config_id) found.config_id +% 1 else found.config_id);
                const fake_enc: [hpke.enc_len]u8 = @splat(0x42);
                const enc: []const u8 = if (case == .nonempty_enc) &fake_enc else found.enc;
                try appendU16(alloc, &data, @intCast(enc.len));
                try data.appendSlice(alloc, enc);
                try appendU16(alloc, &data, @intCast(found.payload.len));
                const p_start = data.items.len;
                try data.appendSlice(alloc, found.payload);
                if (case == .tampered) data.items[p_start] ^= 0x01;
                break :blk data.items;
            },
        };
        const bad = try rebuildLastExtension(alloc, ch2, mutated);
        defer alloc.free(bad);
        const want: anyerror = switch (case) {
            .missing => error.MissingExtension,
            .tampered => error.EchDecryptError,
            .nonempty_enc, .config_id, .aead_id, .not_outer => error.EchHrrMismatch,
        };
        try std.testing.expectError(want, server.feed(bad));
        try std.testing.expect(!server.handshakeDone());
        // The fatal alert is the draft's: missing_extension / decrypt_error /
        // illegal_parameter, sent in plaintext (no ServerHello yet).
        const alert = server.takeAlert(want) orelse return error.TestUnexpectedResult;
        defer alloc.free(alert);
        const desc: AlertDescription = switch (case) {
            .missing => .missing_extension,
            .tampered => .decrypt_error,
            else => .illegal_parameter,
        };
        try std.testing.expectEqualSlices(u8, &.{ 21, 3, 3, 0, 2, 2, @backingInt(desc) }, alert);
    }

    // Control: re-encoding the unmodified fields reproduces ClientHelloOuter2
    // byte for byte, and the server accepts it.
    var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .ech_keys = &fx.ech_keys });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{fx.der}, .ech_config_list = fx.ech_list });
    defer client.deinit();
    const ch2 = try echHrrToSecondHello(&server, &client);
    defer alloc.free(ch2);
    const found = try recordOuterEch(ch2);
    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(alloc);
    try data.append(alloc, 0);
    try appendU16(alloc, &data, found.kdf_id);
    try appendU16(alloc, &data, found.aead_id);
    try data.append(alloc, found.config_id);
    try appendU16(alloc, &data, 0);
    try appendU16(alloc, &data, @intCast(found.payload.len));
    try data.appendSlice(alloc, found.payload);
    const same = try rebuildLastExtension(alloc, ch2, data.items);
    defer alloc.free(same);
    // (Record headers differ only in legacy_record_version: 0x0301 vs 0x0303.)
    try std.testing.expectEqualSlices(u8, ch2[3..], same[3..]);
    const flight = switch (try server.feed(same)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    alloc.free(flight);
}

test "ECH×HRR client: a forged HRR confirmation, or a ServerHello contradicting an accepted HRR, fails the handshake" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var fx: EchHrrFixture = .{};
    try fx.init(0x59);

    // 1. Forged HRR confirmation: the client treats ECH as rejected and follows
    //    the outer transcript while the server follows the inner, so the
    //    handshake cannot complete.
    {
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .ech_keys = &fx.ech_keys });
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{fx.der}, .ech_config_list = fx.ech_list });
        defer client.deinit();
        client.offerNoSharesForTest();
        const ch1 = try client.start();
        defer alloc.free(ch1);
        const hrr = switch (try server.feed(ch1)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(hrr);
        // The confirmation is the last 8 bytes of the HRR record (before the CCS).
        const rec = (try completePlainRecord(hrr)).?;
        hrr[rec.wire_len - 1] ^= 0x01;
        const ch2 = switch (try client.feed(hrr)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(ch2);
        try std.testing.expectEqual(@as(?bool, false), client.ech_hrr_accepted);
        const sflight = switch (try server.feed(ch2)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(sflight);
        if (client.feed(sflight)) |res| {
            if (res == .bytes_to_send) alloc.free(res.bytes_to_send);
            return error.TestUnexpectedResult;
        } else |_| {}
        try std.testing.expect(!client.handshakeDone());
    }

    // 2. HRR accepted ECH but the ServerHello's confirmation does not match:
    //    an inconsistent negotiation, fatal (§6.1.5).
    {
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .ech_keys = &fx.ech_keys });
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{fx.der}, .ech_config_list = fx.ech_list });
        defer client.deinit();
        const ch2 = try echHrrToSecondHello(&server, &client);
        defer alloc.free(ch2);
        try std.testing.expectEqual(@as(?bool, true), client.ech_hrr_accepted);
        const sflight = switch (try server.feed(ch2)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(sflight);
        // ServerHello.random[24..32] sits at record(5)+header(4)+version(2)+24.
        sflight[5 + 4 + 2 + 24] ^= 0x80;
        try std.testing.expectError(error.EchInconsistent, client.feed(sflight));
    }
}

test "ECH×HRR: an ECH-configured server HelloRetryRequests a plain client normally" {
    // A server WITH ech_keys must still HelloRetryRequest a plain, non-ECH client
    // normally — the ECH confirmation and ClientHelloOuter2 checks are scoped to
    // an *accepted* inner (`ech_accepted`), so an ordinary HRR-and-recover
    // handshake is unaffected.
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x56)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x56, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    const hpke_kp = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x28)));
    var list_buf: [600]u8 = undefined;
    const ech_list = buildEchConfigList(&list_buf, 7, &hpke_kp.public_key, "cover.example", 64);
    const ech_keys = [_]EchKey{.{ .config = ech_list, .private_key = hpke_kp.secret_key }};

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp, .ech_keys = &ech_keys });
    defer server.deinit();
    // Plain client (no ECH) that withholds shares ⇒ ordinary HelloRetryRequest.
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();
    client.offerNoSharesForTest();

    const ch1 = try client.start();
    defer alloc.free(ch1);
    try std.testing.expect(!client.echOffered());
    const hrr = switch (try server.feed(ch1)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(hrr);
    try std.testing.expect(server.hrr_sent);
    try std.testing.expect(!server.ech_accepted);

    const ch2 = switch (try client.feed(hrr)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(ch2);
    const sflight = switch (try server.feed(ch2)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expect(client.handshakeDone());
    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());
}

test "loopback: ECH rejection authenticates cover then sends ech_required before application data" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x53)));
    var cert_buf: [1024]u8 = undefined;
    // SAN carries cover.example so that, on the ECH rejection this test forces, the
    // client's authentication of the public_name still validates the leaf.
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x53, 0x01 },
        .key_pair = kp,
        .dns_names = &.{ "irc.test", "cover.example" },
        .is_ca = true,
    });

    // The client offers ECH under config_id 7 (public key #1); the server holds a
    // valid key for config_id 9 (public key #2). No config_id matches, so the
    // server cannot open the inner and MUST fall back to the outer without aborting.
    const client_hpke = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x26)));
    var client_list_buf: [600]u8 = undefined;
    const client_list = buildEchConfigList(&client_list_buf, 7, &client_hpke.public_key, "cover.example", 64);

    const server_hpke = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x27)));
    var server_list_buf: [600]u8 = undefined;
    const server_list = buildEchConfigList(&server_list_buf, 9, &server_hpke.public_key, "cover.example", 64);
    const ech_keys = [_]EchKey{.{ .config = server_list, .private_key = server_hpke.secret_key }};

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp, .ech_keys = &ech_keys });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .trust_anchors = &.{der},
        .ech_config_list = client_list,
    });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    try std.testing.expect(client.echOffered());
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    // Fell back: the server did NOT accept ECH and stamped no confirmation.
    try std.testing.expect(!server.ech_accepted);

    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expect(client.transportHandshakeDone());
    try std.testing.expect(!client.handshakeDone());
    // The client observed the rejection and authenticated the public_name instead.
    try std.testing.expectEqual(@as(?bool, false), client.echAccepted());
    try expectRejectedEchCompletion(&server, &client, cfin);
}

test "loopback: ECH rejection delivers retry_configs the client captures (draft §7.1)" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x5A)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x5A, 0x01 },
        .key_pair = kp,
        .dns_names = &.{ "irc.test", "cover.example" },
        .is_ca = true,
    });

    // Client offers ECH under config_id 7; server holds config_id 9 → ECH cannot
    // be opened, so the server falls back AND (with a retry list configured)
    // advertises retry_configs in EncryptedExtensions.
    const client_hpke = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x2A)));
    var client_list_buf: [600]u8 = undefined;
    const client_list = buildEchConfigList(&client_list_buf, 7, &client_hpke.public_key, "cover.example", 64);

    const server_hpke = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x2B)));
    var server_list_buf: [600]u8 = undefined;
    const server_list = buildEchConfigList(&server_list_buf, 9, &server_hpke.public_key, "cover.example", 64);
    const ech_keys = [_]EchKey{.{ .config = server_list, .private_key = server_hpke.secret_key }};

    var server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .ech_keys = &ech_keys,
        .ech_retry_config_list = server_list, // publish the current config as retry
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .trust_anchors = &.{der},
        .ech_config_list = client_list,
    });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    try std.testing.expect(!server.ech_accepted);

    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expect(client.transportHandshakeDone());
    try std.testing.expect(!client.handshakeDone());
    try std.testing.expectEqual(@as(?bool, false), client.echAccepted());
    // The client captured the retry_configs the server advertised, byte-for-byte.
    const retry = client.echRetryConfigs() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, server_list, retry);

    try expectRejectedEchCompletion(&server, &client, cfin);
}

test "loopback: malformed nested ECH retry extension aborts a real ECH rejection without publication" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var fx: EchHrrFixture = .{};
    try fx.init(0x5d);
    const malformed_retry = try malformedNestedEchConfigListForTest(alloc, fx.ech_list);
    defer alloc.free(malformed_retry);

    const client_hpke = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x5e)));
    var client_list_buf: [600]u8 = undefined;
    const client_list = buildEchConfigList(&client_list_buf, 9, &client_hpke.public_key, "cover.example", 64);

    var server = try Server.init(alloc, .{
        .cert_chain = &.{fx.der},
        .signing_key = fx.kp,
        .ech_keys = &fx.ech_keys,
        .ech_retry_config_list = malformed_retry,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .trust_anchors = &.{fx.der},
        .ech_config_list = client_list,
    });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const flight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(flight);
    try std.testing.expect(!server.ech_accepted);
    try std.testing.expectError(error.DecodeError, client.feed(flight));
    try std.testing.expect(client.echRetryConfigs() == null);
}

test "loopback: a non-ECH client against a retry-configured server is not treated as an ECH offer" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x5C)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x5C, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    const hpke_kp = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x2D)));
    var list_buf: [600]u8 = undefined;
    const ech_list = buildEchConfigList(&list_buf, 7, &hpke_kp.public_key, "cover.example", 64);
    const ech_keys = [_]EchKey{.{ .config = ech_list, .private_key = hpke_kp.secret_key }};

    // Server has ECH keys AND a retry list, but the client offers NO ECH. The
    // server MUST NOT set ech_offered and MUST NOT emit an unsolicited
    // retry_configs (which a compliant peer would abort on, RFC 8446 §4.2).
    var server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .ech_keys = &ech_keys,
        .ech_retry_config_list = ech_list,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    try std.testing.expect(!client.echOffered());
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    // The load-bearing gate: no ECH offer was seen, so retry_configs is suppressed.
    try std.testing.expect(!server.ech_offered);
    try std.testing.expect(!server.ech_accepted);

    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expect(client.handshakeDone());
    // A non-ECH client never captures a retry list.
    try std.testing.expectEqual(@as(?[]const u8, null), client.echRetryConfigs());
    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());
}

test "loopback: an accepted ECH handshake exposes no retry_configs" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x5B)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x5B, 0x01 },
        .key_pair = kp,
        .dns_names = &.{ "irc.test", "cover.example" },
        .is_ca = true,
    });

    const hpke_kp = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x2C)));
    var list_buf: [600]u8 = undefined;
    const ech_list = buildEchConfigList(&list_buf, 7, &hpke_kp.public_key, "cover.example", 64);
    const ech_keys = [_]EchKey{.{ .config = ech_list, .private_key = hpke_kp.secret_key }};

    var server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .ech_keys = &ech_keys,
        .ech_retry_config_list = ech_list,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .trust_anchors = &.{der},
        .ech_config_list = ech_list,
    });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    try std.testing.expect(server.ech_accepted);

    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expectEqual(@as(?bool, true), client.echAccepted());
    // ECH accepted ⇒ no retry needed, and the server emits none.
    try std.testing.expectEqual(@as(?[]const u8, null), client.echRetryConfigs());
    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());
}

test "init rejects an ech_keys entry whose private key mismatches the ECHConfig" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x54)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x54, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    const hpke_kp = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x28)));
    var list_buf: [600]u8 = undefined;
    const ech_list = buildEchConfigList(&list_buf, 7, &hpke_kp.public_key, "cover.example", 64);

    // A private key from a DIFFERENT seed does not recover to the config public key.
    const wrong = try hpke.KeyPair.generateDeterministic(@as([32]u8, @splat(0x99)));
    const bad_keys = [_]EchKey{.{ .config = ech_list, .private_key = wrong.secret_key }};
    try std.testing.expectError(
        error.BadEchConfig,
        Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp, .ech_keys = &bad_keys }),
    );

    // A truncated ECHConfigList is also rejected at init.
    const truncated = [_]EchKey{.{ .config = ech_list[0..3], .private_key = hpke_kp.secret_key }};
    try std.testing.expectError(
        error.BadEchConfig,
        Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp, .ech_keys = &truncated }),
    );
}

test "locateOuterEch parses an outer ECH extension and rejects absent/truncated ones" {
    // A minimal ClientHello body carrying exactly `exts` as its extensions block.
    const buildBody = struct {
        fn f(buf: []u8, exts: []const u8) []const u8 {
            var n: usize = 0;
            std.mem.writeInt(u16, buf[n..][0..2], 0x0303, .big);
            n += 2; // legacy_version
            @memset(buf[n..][0..32], 0xAB);
            n += 32; // random
            buf[n] = 0;
            n += 1; // session_id length 0
            std.mem.writeInt(u16, buf[n..][0..2], 2, .big);
            n += 2; // cipher_suites length
            std.mem.writeInt(u16, buf[n..][0..2], 0x1301, .big);
            n += 2; // one suite
            buf[n] = 1;
            n += 1; // compression length
            buf[n] = 0;
            n += 1; // null compression
            std.mem.writeInt(u16, buf[n..][0..2], @intCast(exts.len), .big);
            n += 2; // extensions length
            @memcpy(buf[n..][0..exts.len], exts);
            n += exts.len;
            return buf[0..n];
        }
    }.f;

    // No extensions ⇒ no ECH.
    var body_buf: [512]u8 = undefined;
    try std.testing.expect(locateOuterEch(buildBody(&body_buf, &.{})) == null);

    // A well-formed outer ECH extension is located, with the payload offset exact.
    const enc: [32]u8 = @splat(0xEE);
    const payload: [40]u8 = @splat(0xCC);
    var ech_body_buf: [200]u8 = undefined;
    const ech_body = try ech.writeOuterExtBody(ech_body_buf[0..ech.outerExtBodyLen(32, 40)], 7, &enc, &payload);
    var ext_buf: [256]u8 = undefined;
    std.mem.writeInt(u16, ext_buf[0..2], ech.extension_type, .big);
    std.mem.writeInt(u16, ext_buf[2..4], @intCast(ech_body.len), .big);
    @memcpy(ext_buf[4..][0..ech_body.len], ech_body);
    const good_exts = ext_buf[0 .. 4 + ech_body.len];

    var good_body_buf: [512]u8 = undefined;
    const good_body = buildBody(&good_body_buf, good_exts);
    const found = locateOuterEch(good_body) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u8, 7), found.config_id);
    try std.testing.expectEqual(ech.kdf_id, found.kdf_id);
    try std.testing.expectEqual(ech.aead_id, found.aead_id);
    try std.testing.expectEqual(@as(usize, 32), found.enc.len);
    try std.testing.expectEqual(@as(usize, 40), found.payload.len);
    // The reported offset points at the payload bytes within the body.
    try std.testing.expectEqualSlices(u8, &payload, good_body[found.payload_off .. found.payload_off + 40]);

    // A truncated ECH extension (declares more enc than present) ⇒ null, no crash.
    var bad_ext_buf: [64]u8 = undefined;
    var bn: usize = 0;
    std.mem.writeInt(u16, bad_ext_buf[bn..][0..2], ech.extension_type, .big);
    bn += 2;
    std.mem.writeInt(u16, bad_ext_buf[bn..][0..2], 8, .big);
    bn += 2; // ext data length 8
    bad_ext_buf[bn] = 0;
    bn += 1; // type = outer
    std.mem.writeInt(u16, bad_ext_buf[bn..][0..2], ech.kdf_id, .big);
    bn += 2;
    std.mem.writeInt(u16, bad_ext_buf[bn..][0..2], ech.aead_id, .big);
    bn += 2;
    bad_ext_buf[bn] = 7;
    bn += 1; // config_id, then the body ends — enc/payload vectors missing
    var bad_body_buf: [512]u8 = undefined;
    try std.testing.expect(locateOuterEch(buildBody(&bad_body_buf, bad_ext_buf[0..bn])) == null);
}

test "loopback: record_size_limit negotiated + fragments outbound records (RFC 8449)" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x5d)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x5d, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    _ = try server.feed(cfin);
    try std.testing.expect(client.handshakeDone() and server.handshakeDone());

    // Both advertised the maximum, so each stored the "no restriction" default.
    try std.testing.expectEqual(@as(usize, tls_record.max_plaintext_len + 1), server.peer_record_size_limit);
    try std.testing.expectEqual(@as(usize, tls_record.max_plaintext_len + 1), client.peer_record_size_limit);

    // Simulate a peer that advertised a small limit (100) → content limit 99.
    // A 250-byte payload must fragment into ceil(250/99) = 3 records, and the
    // client must decrypt each and reassemble the original bytes exactly.
    server.peer_record_size_limit = 100;
    var payload: [250]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i);
    const wire = try server.encrypt(&payload);
    defer alloc.free(wire);

    var reassembled: std.ArrayList(u8) = .empty;
    defer reassembled.deinit(alloc);
    var records: usize = 0;
    var off: usize = 0;
    while (off < wire.len) {
        try std.testing.expect(wire.len - off >= 5);
        const rec_len = std.mem.readInt(u16, wire[off + 3 ..][0..2], .big);
        // TLSInnerPlaintext = content + 1 content-type byte; ciphertext adds the
        // AEAD tag. So each record's inner plaintext stays within the 100 limit.
        const rec = wire[off .. off + 5 + rec_len];
        const pt = try client.decrypt(rec);
        defer alloc.free(pt);
        try reassembled.appendSlice(alloc, pt);
        records += 1;
        off += 5 + rec_len;
    }
    try std.testing.expectEqual(off, wire.len);
    try std.testing.expectEqual(@as(usize, 3), records);
    try std.testing.expectEqualSlices(u8, &payload, reassembled.items);
}

test "loopback: X25519MLKEM768 post-quantum hybrid handshake (client offer + server encaps)" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x6a)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x6a, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();
    client.offerOnlyHybridForTest(); // force the server to select x25519mlkem768

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expect(client.handshakeDone());
    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());

    // The server negotiated the PQ hybrid group (0x11ec).
    try std.testing.expectEqual(@as(u16, 0x11ec), @backingInt(server.selected_group));

    // A completed Finished + a data round-trip proves both sides derived the SAME
    // 64-byte combined secret (ml-kem_ss || x25519_ss, the raw IETF concat) — if
    // the client had used the wrong combiner the transcript MACs would not match.
    const s2c = try server.encrypt("pq hello client");
    defer alloc.free(s2c);
    const got_c = try client.decrypt(s2c);
    defer alloc.free(got_c);
    try std.testing.expectEqualStrings("pq hello client", got_c);

    const c2s = try client.encrypt("pq hello server");
    defer alloc.free(c2s);
    const got_s = try server.decrypt(c2s);
    defer alloc.free(got_s);
    try std.testing.expectEqualStrings("pq hello server", got_s);
}

test "OCSP staple: leaf CertificateEntry carries status_request when client asked + staple set" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x7b)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x7b, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    // The staple bytes are opaque here — this test checks the WIRE FRAMING the
    // server produces (the client's parse + OCSP verification are tested
    // separately). Real deployments configure a validly-signed OCSPResponse.
    const staple = "\x30\x05\x0a\x01\x00\x02\x00"; // arbitrary DER-ish blob

    const helper = struct {
        fn leafExtLen(server: *Server, a: std.mem.Allocator) !struct { ext_len: usize, msg: []u8 } {
            var out: std.ArrayList(u8) = .empty;
            try server.writeCertificate(&out);
            const m = try out.toOwnedSlice(a);
            // handshake: type(1)+len(3); body: ctx_len(1)+ctx; cert_list_len(3);
            // first entry: cert_len(3)+der + ext_len(2).
            var p: usize = 4;
            p += 1 + m[p]; // certificate_request_context
            p += 3; // certificate_list length
            const der_len = (@as(usize, m[p]) << 16) | (@as(usize, m[p + 1]) << 8) | m[p + 2];
            p += 3 + der_len;
            const ext_len = (@as(usize, m[p]) << 8) | m[p + 1];
            return .{ .ext_len = ext_len, .msg = m };
        }
    };

    // Configured staple + client asked → the leaf carries a status_request ext.
    {
        var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp, .ocsp_staple = staple });
        defer server.deinit();
        server.client_requested_ocsp = true;
        const r = try helper.leafExtLen(&server, alloc);
        defer alloc.free(r.msg);
        try std.testing.expect(r.ext_len > 0);
        // Locate the extension: type(5), len, then CertificateStatus.
        var p: usize = 4;
        p += 1 + r.msg[p];
        p += 3;
        const der_len = (@as(usize, r.msg[p]) << 16) | (@as(usize, r.msg[p + 1]) << 8) | r.msg[p + 2];
        p += 3 + der_len + 2; // skip cert + ext_len field
        const ext_type = (@as(u16, r.msg[p]) << 8) | r.msg[p + 1];
        try std.testing.expectEqual(@as(u16, 5), ext_type); // status_request
        const data = r.msg[p + 4 ..][0 .. (@as(usize, r.msg[p + 2]) << 8) | r.msg[p + 3]];
        try std.testing.expectEqual(@as(u8, 1), data[0]); // status_type = ocsp
        const resp_len = (@as(usize, data[1]) << 16) | (@as(usize, data[2]) << 8) | data[3];
        try std.testing.expectEqualSlices(u8, staple, data[4 .. 4 + resp_len]);
    }

    // No staple configured → the leaf extensions stay empty (byte-identical wire).
    {
        var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
        defer server.deinit();
        server.client_requested_ocsp = true; // asked, but nothing to staple
        const r = try helper.leafExtLen(&server, alloc);
        defer alloc.free(r.msg);
        try std.testing.expectEqual(@as(usize, 0), r.ext_len);
    }

    // Staple set but client did NOT ask → no staple (gated).
    {
        var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp, .ocsp_staple = staple });
        defer server.deinit();
        const r = try helper.leafExtLen(&server, alloc);
        defer alloc.free(r.msg);
        try std.testing.expectEqual(@as(usize, 0), r.ext_len);
    }
}

// ---------------------------------------------------------------------------
// RFC 9345 Delegated Credentials (server-side presentation).
// ---------------------------------------------------------------------------

/// SubjectPublicKeyInfo prefix for a P-256 key (SEQUENCE { AlgId {ecPublicKey,
/// prime256v1}, BIT STRING { 0x00 || <65-byte SEC1 point> } }); the 65 SEC1
/// bytes follow. Mirrors the client's DC test SPKI builder.
const dc_test_p256_spki_prefix = [_]u8{
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
    0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
};

fn dcTestP256Spki(out: *[dc_test_p256_spki_prefix.len + ecdsa_p256.sec1_uncompressed_length]u8, kp: ecdsa_p256.KeyPair) []const u8 {
    @memcpy(out[0..dc_test_p256_spki_prefix.len], &dc_test_p256_spki_prefix);
    const sec1 = kp.public_key.toUncompressedSec1();
    @memcpy(out[dc_test_p256_spki_prefix.len..], &sec1);
    return out[0..];
}

/// The leaf key that signs a test DC (RFC 9345 §4.1.3). Its kind fixes the DC's
/// outer `algorithm`.
const DcTestLeafKey = union(enum) {
    ed25519: Ed25519.KeyPair,
    ecdsa_p256: ecdsa_p256.KeyPair,
};

/// Mint a `DelegatedCredential` wire structure into `out`: the leaf key signs the
/// RFC 9345 §4.1.3 message over `leaf_der` + the credential, and the result is
/// serialized. `dc_scheme` is the credential's `dc_cert_verify_algorithm`.
fn dcTestMintWire(
    out: []u8,
    leaf_der: []const u8,
    dc_spki: []const u8,
    valid_time: u32,
    dc_scheme: tls_signature_scheme.SignatureScheme,
    leaf_key: DcTestLeafKey,
) ![]const u8 {
    const outer_algo: u16 = switch (leaf_key) {
        .ed25519 => tls_signature_scheme.SignatureScheme.ed25519.toInt(),
        .ecdsa_p256 => tls_signature_scheme.SignatureScheme.ecdsa_secp256r1_sha256.toInt(),
    };
    const cred: delegated_credential.Credential = .{
        .valid_time = valid_time,
        .dc_cert_verify_algorithm = dc_scheme.toInt(),
        .spki = dc_spki,
    };
    var portion_buf: [256]u8 = undefined;
    const portion = try delegated_credential.writeSignedPortion(&portion_buf, cred, outer_algo);
    var msg_buf: [2048]u8 = undefined;
    const msg = try delegated_credential.writeSignedMessage(&msg_buf, leaf_der, portion);
    switch (leaf_key) {
        .ed25519 => |kp| {
            const sig = (try kp.sign(msg, null)).toBytes();
            return delegated_credential.serialize(out, cred, outer_algo, &sig);
        },
        .ecdsa_p256 => |kp| {
            const sig = try ecdsa_p256.sign(msg, kp);
            var der_buf: [ecdsa_p256.Signature.der_encoded_length_max]u8 = undefined;
            const der = try ecdsa_p256.signatureToDer(sig, &der_buf);
            return delegated_credential.serialize(out, cred, outer_algo, der);
        },
    }
}

/// Emit `writeCertificate` for `server` and return the leaf CertificateEntry's
/// raw extension block (caller frees `.msg`).
fn dcTestLeafExtBlock(server: *Server, a: std.mem.Allocator) !struct { block: []const u8, msg: []u8 } {
    var out: std.ArrayList(u8) = .empty;
    try server.writeCertificate(&out);
    const m = try out.toOwnedSlice(a);
    // handshake header type(1)+len(3); body: ctx_len(1)+ctx; cert_list_len(3);
    // first entry: cert_len(3)+der + ext_len(2)+ext.
    var p: usize = 4;
    p += 1 + m[p]; // certificate_request_context
    p += 3; // certificate_list length
    const der_len = (@as(usize, m[p]) << 16) | (@as(usize, m[p + 1]) << 8) | m[p + 2];
    p += 3 + der_len;
    const ext_len = (@as(usize, m[p]) << 8) | m[p + 1];
    p += 2;
    return .{ .block = m[p .. p + ext_len], .msg = m };
}

/// Find the delegated_credential extension's data in a leaf extension block, or
/// null if absent.
fn dcTestFindExt(block: []const u8) ?[]const u8 {
    var it = tls_extension.Iterator.init(block);
    while (it.next() catch return null) |ext| {
        if (ext.ext_type == delegated_credential.extension_type) return ext.data;
    }
    return null;
}

test "delegated_credential: loopback — server presents a DC and the client completes under the DC key" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const not_before: i64 = 1_704_067_200; // 2024-01-01
    const now: i64 = not_before + 3600; // inside the leaf + DC windows
    const leaf_kp = ecdsa_p256.KeyPair.generate(std.testing.io);
    var leaf_buf: [1024]u8 = undefined;
    const leaf_der = try x509_selfsign.buildSelfSignedEcdsaP256(&leaf_buf, .{
        .common_name = "dc-leaf.example",
        .not_before = not_before,
        .not_after = not_before + 365 * 24 * 60 * 60,
        .serial = &.{ 0x9a, 0x01 },
        .key_pair = leaf_kp,
        .dns_names = &.{"dc-leaf.example"},
        .delegation_usage = true,
        .key_usage_digital_signature = true,
    });

    // A separate DC key (P-256) — CertificateVerify is signed with THIS, not the leaf.
    const dc_kp = ecdsa_p256.KeyPair.generate(std.testing.io);
    var spki_buf: [dc_test_p256_spki_prefix.len + ecdsa_p256.sec1_uncompressed_length]u8 = undefined;
    const dc_spki = dcTestP256Spki(&spki_buf, dc_kp);
    var dc_wire_buf: [512]u8 = undefined;
    const dc_wire = try dcTestMintWire(&dc_wire_buf, leaf_der, dc_spki, 86_400, .ecdsa_secp256r1_sha256, .{ .ecdsa_p256 = leaf_kp });

    // Case 1: a DC-offering client. The server presents the DC; the client
    // verifies it (leaf-key signature + DelegationUsage + window) and verifies
    // CertificateVerify under the DC key. A completed handshake is the proof —
    // signing CertVerify with the leaf key would have been rejected.
    {
        var server = try Server.init(alloc, .{
            .cert_chain = &.{leaf_der},
            .ecdsa_p256_signing_key = leaf_kp,
            .delegated_credential = .{ .wire = dc_wire, .private_key = .{ .ecdsa_p256 = dc_kp } },
        });
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{
            .server_name = "dc-leaf.example",
            .trust_anchors = &.{leaf_der},
            .now_unix_seconds = now,
        });
        defer client.deinit();
        client.offerDelegatedCredentials();

        const ch = try client.start();
        defer alloc.free(ch);
        const sflight = switch (try server.feed(ch)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(sflight);
        const cfin = switch (try client.feed(sflight)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(cfin);
        try std.testing.expect(client.handshakeDone());
        _ = try server.feed(cfin);
        try std.testing.expect(server.handshakeDone());

        // The client bound CertificateVerify to the DC key (not the leaf key).
        try std.testing.expect(client.dc_verified_key != null);
        const session = client.sessionInfo() orelse return error.TestUnexpectedResult;
        try std.testing.expect(session.proof_source == .delegated_credential);
        try std.testing.expect(session.peer_signature == .ecdsa_secp256r1_sha256);
        try std.testing.expectEqual(
            @as(?u16, tls_signature_scheme.SignatureScheme.ecdsa_secp256r1_sha256.toInt()),
            client.dc_expected_scheme,
        );

        const s2c = try server.encrypt("dc ok");
        defer alloc.free(s2c);
        const got = try client.decrypt(s2c);
        defer alloc.free(got);
        try std.testing.expectEqualStrings("dc ok", got);
    }

    // The same opt-in must reach the inner server with and without a retry.
    var ech_fixture = EchHrrFixture{};
    try ech_fixture.init(0x3d);
    for ([_]bool{ false, true }) |retry| {
        var server = try Server.init(alloc, .{
            .cert_chain = &.{leaf_der},
            .ecdsa_p256_signing_key = leaf_kp,
            .delegated_credential = .{ .wire = dc_wire, .private_key = .{ .ecdsa_p256 = dc_kp } },
            .ech_keys = &ech_fixture.ech_keys,
        });
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{
            .server_name = "dc-leaf.example",
            .trust_anchors = &.{leaf_der},
            .now_unix_seconds = now,
            .ech_config_list = ech_fixture.ech_list,
            .groups = &tls_policy.hybrid_only_groups,
        });
        defer client.deinit();
        client.offerDelegatedCredentials();
        if (retry) client.offerNoSharesForTest();
        try std.testing.expectEqual(@as(usize, if (retry) 2 else 1), try groupTestDrive(&server, &client));
        const session = client.sessionInfo() orelse return error.TestUnexpectedResult;
        try std.testing.expect(session.ech_accepted == true and session.hello_retry_request == retry);
        try std.testing.expect(session.proof_source == .delegated_credential);
        try std.testing.expect(session.group == .x25519mlkem768 and session.certificate != null);
    }

    // Case 2: the SAME DC-configured server, but a client that does NOT offer the
    // extension. The server must fall back to the leaf key — a completed handshake
    // (client verifying CertVerify under the leaf key) proves no DC was presented.
    {
        var server = try Server.init(alloc, .{
            .cert_chain = &.{leaf_der},
            .ecdsa_p256_signing_key = leaf_kp,
            .delegated_credential = .{ .wire = dc_wire, .private_key = .{ .ecdsa_p256 = dc_kp } },
        });
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{
            .server_name = "dc-leaf.example",
            .trust_anchors = &.{leaf_der},
            .now_unix_seconds = now,
        });
        defer client.deinit();

        const ch = try client.start();
        defer alloc.free(ch);
        const sflight = switch (try server.feed(ch)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(sflight);
        const cfin = switch (try client.feed(sflight)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(cfin);
        try std.testing.expect(client.handshakeDone());
        _ = try server.feed(cfin);
        try std.testing.expect(server.handshakeDone());
        try std.testing.expect(client.dc_verified_key == null); // leaf-key path
    }
}

test "delegated_credential: presented only when accepted; byte-identical when off; DC key signs CertVerify" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    // Ed25519 leaf (deterministic CertVerify) with a P-256 DC key — so the leaf
    // scheme (ed25519, 0x0807) and the DC scheme (ecdsa, 0x0403) differ visibly.
    const leaf_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0xc9)));
    var leaf_buf: [1024]u8 = undefined;
    const leaf_der = try x509_selfsign.buildSelfSigned(&leaf_buf, .{
        .common_name = "dc-leaf.example",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0xc9, 0x01 },
        .key_pair = leaf_kp,
        .dns_names = &.{"dc-leaf.example"},
    });
    const dc_kp = ecdsa_p256.KeyPair.generate(std.testing.io);
    var spki_buf: [dc_test_p256_spki_prefix.len + ecdsa_p256.sec1_uncompressed_length]u8 = undefined;
    const dc_spki = dcTestP256Spki(&spki_buf, dc_kp);
    var dc_wire_buf: [512]u8 = undefined;
    const dc_wire = try dcTestMintWire(&dc_wire_buf, leaf_der, dc_spki, 86_400, .ecdsa_secp256r1_sha256, .{ .ed25519 = leaf_kp });

    const dc_cfg: Config = .{
        .cert_chain = &.{leaf_der},
        .signing_key = leaf_kp,
        .delegated_credential = .{ .wire = dc_wire, .private_key = .{ .ecdsa_p256 = dc_kp } },
    };

    // Presented: the client accepted our DC scheme. The leaf entry carries a
    // delegated_credential extension whose data is exactly dc_wire, and
    // CertificateVerify uses the DC scheme (ecdsa_secp256r1_sha256).
    {
        var server = try Server.init(alloc, dc_cfg);
        defer server.deinit();
        server.client_accepts_dc = true;
        const r = try dcTestLeafExtBlock(&server, alloc);
        defer alloc.free(r.msg);
        const ext_data = dcTestFindExt(r.block) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualSlices(u8, dc_wire, ext_data);

        var cv: std.ArrayList(u8) = .empty;
        try server.writeCertificateVerify(&cv);
        const cv_msg = try cv.toOwnedSlice(alloc);
        defer alloc.free(cv_msg);
        const scheme = (@as(u16, cv_msg[4]) << 8) | cv_msg[5];
        try std.testing.expectEqual(tls_signature_scheme.SignatureScheme.ecdsa_secp256r1_sha256.toInt(), scheme);
    }

    // Off (client did not accept): the DC-configured server's Certificate and
    // CertificateVerify are BYTE-IDENTICAL to a server with no DC configured.
    {
        var s_dc = try Server.init(alloc, dc_cfg);
        defer s_dc.deinit();
        s_dc.client_accepts_dc = false;
        var s_plain = try Server.init(alloc, .{ .cert_chain = &.{leaf_der}, .signing_key = leaf_kp });
        defer s_plain.deinit();

        var cert_dc: std.ArrayList(u8) = .empty;
        try s_dc.writeCertificate(&cert_dc);
        const cert_dc_m = try cert_dc.toOwnedSlice(alloc);
        defer alloc.free(cert_dc_m);
        var cert_plain: std.ArrayList(u8) = .empty;
        try s_plain.writeCertificate(&cert_plain);
        const cert_plain_m = try cert_plain.toOwnedSlice(alloc);
        defer alloc.free(cert_plain_m);
        try std.testing.expectEqualSlices(u8, cert_plain_m, cert_dc_m);

        // Identical Certificate bytes ⇒ identical folded transcript ⇒ (Ed25519 is
        // deterministic) identical CertificateVerify.
        var cv_dc: std.ArrayList(u8) = .empty;
        try s_dc.writeCertificateVerify(&cv_dc);
        const cv_dc_m = try cv_dc.toOwnedSlice(alloc);
        defer alloc.free(cv_dc_m);
        var cv_plain: std.ArrayList(u8) = .empty;
        try s_plain.writeCertificateVerify(&cv_plain);
        const cv_plain_m = try cv_plain.toOwnedSlice(alloc);
        defer alloc.free(cv_plain_m);
        try std.testing.expectEqualSlices(u8, cv_plain_m, cv_dc_m);
    }
}

test "delegated_credential: not presented for an SNI-selected certificate" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const default_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x1a)));
    var default_buf: [1024]u8 = undefined;
    const default_der = try x509_selfsign.buildSelfSigned(&default_buf, .{
        .common_name = "dc-leaf.example",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x1a, 0x01 },
        .key_pair = default_kp,
        .dns_names = &.{"dc-leaf.example"},
    });
    const sni_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x1b)));
    var sni_buf: [1024]u8 = undefined;
    const sni_der = try x509_selfsign.buildSelfSigned(&sni_buf, .{
        .common_name = "alt.example",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x1b, 0x01 },
        .key_pair = sni_kp,
        .dns_names = &.{"alt.example"},
    });
    const dc_kp = ecdsa_p256.KeyPair.generate(std.testing.io);
    var spki_buf: [dc_test_p256_spki_prefix.len + ecdsa_p256.sec1_uncompressed_length]u8 = undefined;
    const dc_spki = dcTestP256Spki(&spki_buf, dc_kp);
    var dc_wire_buf: [512]u8 = undefined;
    // DC bound to the DEFAULT leaf (Ed25519).
    const dc_wire = try dcTestMintWire(&dc_wire_buf, default_der, dc_spki, 86_400, .ecdsa_secp256r1_sha256, .{ .ed25519 = default_kp });

    var server = try Server.init(alloc, .{
        .cert_chain = &.{default_der},
        .signing_key = default_kp,
        .sni_certs = &.{.{ .server_names = &.{"alt.example"}, .cert_chain = &.{sni_der}, .signing_key = sni_kp }},
        .delegated_credential = .{ .wire = dc_wire, .private_key = .{ .ecdsa_p256 = dc_kp } },
    });
    defer server.deinit();
    // Client accepted the DC scheme, but SNI selected the alternate cert: the DC
    // is bound to the default leaf key, so it MUST NOT be presented.
    server.client_accepts_dc = true;
    server.sni_cert = 0;
    const r = try dcTestLeafExtBlock(&server, alloc);
    defer alloc.free(r.msg);
    try std.testing.expectEqual(@as(?[]const u8, null), dcTestFindExt(r.block));

    // And CertificateVerify uses the SNI cert's (Ed25519) key, not the DC key.
    var cv: std.ArrayList(u8) = .empty;
    try server.writeCertificateVerify(&cv);
    const cv_msg = try cv.toOwnedSlice(alloc);
    defer alloc.free(cv_msg);
    const scheme = (@as(u16, cv_msg[4]) << 8) | cv_msg[5];
    try std.testing.expectEqual(tls_signature_scheme.SignatureScheme.ed25519.toInt(), scheme);
}

test "delegated_credential: an SNI certificate presents its OWN DC (RFC 9345) and the client completes under it" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const not_before: i64 = 1_704_067_200;
    const now: i64 = not_before + 3600;
    // Default cert: Ed25519, no DC.
    const default_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x3a)));
    var default_buf: [1024]u8 = undefined;
    const default_der = try x509_selfsign.buildSelfSigned(&default_buf, .{
        .common_name = "default.example",
        .not_before = not_before,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x3a, 0x01 },
        .key_pair = default_kp,
        .dns_names = &.{"default.example"},
    });
    // SNI cert: P-256 with DelegationUsage, and a DC bound to it.
    const sni_kp = ecdsa_p256.KeyPair.generate(std.testing.io);
    var sni_buf: [1024]u8 = undefined;
    const sni_der = try x509_selfsign.buildSelfSignedEcdsaP256(&sni_buf, .{
        .common_name = "alt.example",
        .not_before = not_before,
        .not_after = not_before + 365 * 24 * 60 * 60,
        .serial = &.{ 0x3b, 0x01 },
        .key_pair = sni_kp,
        .dns_names = &.{"alt.example"},
        .delegation_usage = true,
        .key_usage_digital_signature = true,
    });
    const dc_kp = ecdsa_p256.KeyPair.generate(std.testing.io);
    var spki_buf: [dc_test_p256_spki_prefix.len + ecdsa_p256.sec1_uncompressed_length]u8 = undefined;
    const dc_spki = dcTestP256Spki(&spki_buf, dc_kp);
    var dc_wire_buf: [512]u8 = undefined;
    const dc_wire = try dcTestMintWire(&dc_wire_buf, sni_der, dc_spki, 86_400, .ecdsa_secp256r1_sha256, .{ .ecdsa_p256 = sni_kp });

    const cfg: Config = .{
        .cert_chain = &.{default_der},
        .signing_key = default_kp,
        .sni_certs = &.{.{
            .server_names = &.{"alt.example"},
            .cert_chain = &.{sni_der},
            .ecdsa_p256_signing_key = sni_kp,
            .delegated_credential = .{ .wire = dc_wire, .private_key = .{ .ecdsa_p256 = dc_kp } },
        }},
    };

    // SNI = alt.example with a DC-offering client: the entry's DC is presented
    // and CertificateVerify is signed by the DC key. Before per-SNI DC support
    // the DC was never presented for an SNI cert (`dc_verified_key` null).
    {
        var server = try Server.init(alloc, cfg);
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{
            .server_name = "alt.example",
            .trust_anchors = &.{sni_der},
            .now_unix_seconds = now,
        });
        defer client.deinit();
        client.offerDelegatedCredentials();
        const ch = try client.start();
        defer alloc.free(ch);
        const sflight = switch (try server.feed(ch)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(sflight);
        try std.testing.expectEqual(@as(?usize, 0), server.sni_cert);
        try std.testing.expect(server.client_accepts_dc);
        const cfin = switch (try client.feed(sflight)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(cfin);
        try std.testing.expect(client.handshakeDone());
        try std.testing.expect(client.dc_verified_key != null);
        _ = try server.feed(cfin);
        try std.testing.expect(server.handshakeDone());
    }

    // SNI = default.example: the default cert has no DC, and the SNI entry's DC
    // must not ride the default leaf.
    {
        var server = try Server.init(alloc, cfg);
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{
            .server_name = "default.example",
            .trust_anchors = &.{default_der},
            .now_unix_seconds = now,
        });
        defer client.deinit();
        client.offerDelegatedCredentials();
        const ch = try client.start();
        defer alloc.free(ch);
        const sflight = switch (try server.feed(ch)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(sflight);
        try std.testing.expectEqual(@as(?usize, null), server.sni_cert);
        try std.testing.expect(!server.client_accepts_dc);
        try std.testing.expect(server.activeDelegatedCredential() == null);
        const cfin = switch (try client.feed(sflight)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(cfin);
        try std.testing.expect(client.handshakeDone());
        try std.testing.expect(client.dc_verified_key == null);
    }

    // Init validates an SNI entry's DC against THAT entry's key: an outer
    // algorithm (ecdsa) the Ed25519-keyed entry cannot have produced is refused.
    try std.testing.expectError(error.BadDelegatedCredential, Server.init(alloc, .{
        .cert_chain = &.{default_der},
        .signing_key = default_kp,
        .sni_certs = &.{.{
            .server_names = &.{"alt.example"},
            .cert_chain = &.{default_der},
            .signing_key = default_kp,
            .delegated_credential = .{ .wire = dc_wire, .private_key = .{ .ecdsa_p256 = dc_kp } },
        }},
    }));
    // ...and a malformed SNI DC wire is refused.
    try std.testing.expectError(error.BadDelegatedCredential, Server.init(alloc, .{
        .cert_chain = &.{default_der},
        .signing_key = default_kp,
        .sni_certs = &.{.{
            .server_names = &.{"alt.example"},
            .cert_chain = &.{sni_der},
            .ecdsa_p256_signing_key = sni_kp,
            .delegated_credential = .{ .wire = dc_wire[0 .. dc_wire.len - 3], .private_key = .{ .ecdsa_p256 = dc_kp } },
        }},
    }));
}

test "delegated_credential: init rejects a malformed or mismatched DC config" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const leaf_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x2c)));
    var leaf_buf: [1024]u8 = undefined;
    const leaf_der = try x509_selfsign.buildSelfSigned(&leaf_buf, .{
        .common_name = "dc-leaf.example",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x2c, 0x01 },
        .key_pair = leaf_kp,
        .dns_names = &.{"dc-leaf.example"},
    });
    const dc_kp = ecdsa_p256.KeyPair.generate(std.testing.io);
    var spki_buf: [dc_test_p256_spki_prefix.len + ecdsa_p256.sec1_uncompressed_length]u8 = undefined;
    const dc_spki = dcTestP256Spki(&spki_buf, dc_kp);
    var dc_wire_buf: [512]u8 = undefined;
    // Valid DC bound to the Ed25519 leaf, dc_cert_verify_algorithm = ecdsa.
    const dc_wire = try dcTestMintWire(&dc_wire_buf, leaf_der, dc_spki, 86_400, .ecdsa_secp256r1_sha256, .{ .ed25519 = leaf_kp });

    // Malformed wire ⇒ BadDelegatedCredential.
    try std.testing.expectError(error.BadDelegatedCredential, Server.init(alloc, .{
        .cert_chain = &.{leaf_der},
        .signing_key = leaf_kp,
        .delegated_credential = .{ .wire = dc_wire[0 .. dc_wire.len - 3], .private_key = .{ .ecdsa_p256 = dc_kp } },
    }));

    // Private key kind (ed25519) disagrees with dc_cert_verify_algorithm (ecdsa)
    // ⇒ LeafKeyMismatch: CertificateVerify would name a scheme the key can't sign.
    try std.testing.expectError(error.LeafKeyMismatch, Server.init(alloc, .{
        .cert_chain = &.{leaf_der},
        .signing_key = leaf_kp,
        .delegated_credential = .{ .wire = dc_wire, .private_key = .{ .ed25519 = leaf_kp } },
    }));

    // Default leaf key (ecdsa) can't have produced a DC whose outer algorithm is
    // ed25519 ⇒ BadDelegatedCredential. Mint a DC signed by an ecdsa leaf but feed
    // an ecdsa-keyed server whose leaf is that ecdsa cert, then swap default to a
    // different (ed) leaf so the outer algorithm no longer matches.
    const ec_leaf_kp = ecdsa_p256.KeyPair.generate(std.testing.io);
    var ec_leaf_buf: [1024]u8 = undefined;
    const ec_leaf_der = try x509_selfsign.buildSelfSignedEcdsaP256(&ec_leaf_buf, .{
        .common_name = "dc-leaf.example",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x2c, 0x02 },
        .key_pair = ec_leaf_kp,
        .dns_names = &.{"dc-leaf.example"},
        .delegation_usage = true,
        .key_usage_digital_signature = true,
    });
    var ec_dc_wire_buf: [512]u8 = undefined;
    // DC signed by the ECDSA leaf (outer algorithm = ecdsa), dc scheme = ecdsa.
    const ec_dc_wire = try dcTestMintWire(&ec_dc_wire_buf, ec_leaf_der, dc_spki, 86_400, .ecdsa_secp256r1_sha256, .{ .ecdsa_p256 = ec_leaf_kp });
    // Configure the server with an ED25519 default leaf but this ecdsa-signed DC:
    // parsed.algorithm (ecdsa) does not match the default key (ed25519).
    try std.testing.expectError(error.BadDelegatedCredential, Server.init(alloc, .{
        .cert_chain = &.{leaf_der},
        .signing_key = leaf_kp,
        .delegated_credential = .{ .wire = ec_dc_wire, .private_key = .{ .ecdsa_p256 = dc_kp } },
    }));
}

test "loopback: exportResume/resumeConnected carries a live session across Server instances" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x44)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x44, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());

    var client_binding: [32]u8 = undefined;
    var server_binding: [32]u8 = undefined;
    try client.channelBindingTlsExporter(&client_binding);
    try server.channelBindingTlsExporter(&server_binding);
    try std.testing.expectEqualSlices(u8, &client_binding, &server_binding);

    // Advance both sequence directions before the export so the carried seqs
    // are non-zero (the interesting case for a mid-life upgrade).
    const pre_s2c = try server.encrypt("pre-upgrade s2c");
    defer alloc.free(pre_s2c);
    const pre_got = try client.decrypt(pre_s2c);
    defer alloc.free(pre_got);
    const pre_c2s = try client.encrypt("pre-upgrade c2s");
    defer alloc.free(pre_c2s);
    const pre_got_s = try server.decrypt(pre_c2s);
    defer alloc.free(pre_got_s);

    // Export is rejected before connect (fresh server) and works when live.
    var fresh = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer fresh.deinit();
    try std.testing.expectError(error.BadState, fresh.exportResume());
    const st = try server.exportResume();
    try std.testing.expectEqual(@as(u64, 1), st.app_read_seq);
    try std.testing.expectEqual(@as(u64, 1), st.app_write_seq);

    // The successor instance continues the SAME record stream both ways.
    var successor = try Server.resumeConnected(alloc, .{ .cert_chain = &.{der}, .signing_key = kp }, st);
    defer successor.deinit();
    try std.testing.expect(successor.handshakeDone());
    var successor_binding: [32]u8 = undefined;
    try successor.channelBindingTlsExporter(&successor_binding);
    try std.testing.expectEqualSlices(u8, &client_binding, &successor_binding);

    const c2s = try client.encrypt("post-upgrade c2s");
    defer alloc.free(c2s);
    const got_s = try successor.decrypt(c2s);
    defer alloc.free(got_s);
    try std.testing.expectEqualStrings("post-upgrade c2s", got_s);

    const s2c = try successor.encrypt("post-upgrade s2c");
    defer alloc.free(s2c);
    const got_c = try client.decrypt(s2c);
    defer alloc.free(got_c);
    try std.testing.expectEqualStrings("post-upgrade s2c", got_c);

    // A KeyUpdate initiated by the resumed successor still works: the carried
    // application secrets (not just the derived keys) survived the handoff.
    const ku = try successor.initiateKeyUpdate(false);
    defer alloc.free(ku);
    try std.testing.expectEqual(tls_client.AppRead.control, try client.decryptApp(ku));
    const rotated = try successor.encrypt("after keyupdate");
    defer alloc.free(rotated);
    const got_rot = try client.decrypt(rotated);
    defer alloc.free(got_rot);
    try std.testing.expectEqualStrings("after keyupdate", got_rot);
}

test "loopback: TLS 1.3 PSK-DHE session resumption and binder tamper abort" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x91)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x91, 0x13 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .enable_session_tickets = true,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expect(client.handshakeDone());
    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());

    const ticket_key = server.ticketKey();
    const ticket_record = (try server.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(ticket_record);
    try std.testing.expectEqual(tls_client.AppRead.control, try client.decryptApp(ticket_record));
    const stored = client.takeSessionTicket() orelse return error.TestUnexpectedResult;
    defer alloc.free(stored);

    var resumed_server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .ticket_key = ticket_key,
    });
    defer resumed_server.deinit();
    var resumed_client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer resumed_client.deinit();
    try resumed_client.setSessionTicket(stored, 0);

    const rch = try resumed_client.start();
    defer alloc.free(rch);
    const rsflight = switch (try resumed_server.feed(rch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(rsflight);
    try std.testing.expect(resumed_server.acceptedSessionTicket());
    const rcfin = switch (try resumed_client.feed(rsflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(rcfin);
    try std.testing.expect(resumed_client.handshakeDone());
    try std.testing.expect(resumed_client.leaf_key == null);
    _ = try resumed_server.feed(rcfin);
    try std.testing.expect(resumed_server.handshakeDone());
    try std.testing.expectEqual(supported_groups.NamedGroup.x25519mlkem768, resumed_client.negotiatedGroup().?);
    try std.testing.expectEqual(resumed_server.selected_group.toInt(), resumed_client.negotiatedGroup().?.toInt());
    try std.testing.expect(resumed_client.peerSignatureScheme() == null);

    const s2c = try resumed_server.encrypt("resumed down");
    defer alloc.free(s2c);
    const got_c = try resumed_client.decrypt(s2c);
    defer alloc.free(got_c);
    try std.testing.expectEqualStrings("resumed down", got_c);
    const c2s = try resumed_client.encrypt("resumed up");
    defer alloc.free(c2s);
    const got_s = try resumed_server.decrypt(c2s);
    defer alloc.free(got_s);
    try std.testing.expectEqualStrings("resumed up", got_s);

    var tamper_server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .ticket_key = ticket_key,
    });
    defer tamper_server.deinit();
    var tamper_client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer tamper_client.deinit();
    try tamper_client.setSessionTicket(stored, 0);

    const tch_orig = try tamper_client.start();
    defer alloc.free(tch_orig);
    const tch = try alloc.dupe(u8, tch_orig);
    defer alloc.free(tch);
    tch[tch.len - 1] ^= 0x01; // pre_shared_key is last; this flips a binder byte.
    // RFC 8446 §4.2.11: "If this value is not present or does not validate,
    // the server MUST abort the handshake" — decrypt_error. This test used to
    // assert a silent fall back to a full handshake, the behaviour BoGo
    // Resume-Server-InvalidPSKBinder flagged as non-conformant.
    try std.testing.expectError(error.PskBinderMismatch, tamper_server.feed(tch));
    try std.testing.expect(!tamper_server.acceptedSessionTicket());
    try std.testing.expect(!tamper_server.handshakeDone());
    const alert = tamper_server.takeAlert(error.PskBinderMismatch).?;
    defer alloc.free(alert);
    try std.testing.expectEqualSlices(u8, &.{ 21, 3, 3, 0, 2, 2, 51 }, alert);
}

test "loopback: TLS 1.3 PSK-DHE resumption accepts 0-RTT early data" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0xA0)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0xA0, 0x13 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    const now: i64 = 1_704_067_200;
    var server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .enable_session_tickets = true,
        .max_early_data_size = 4096,
        .now_unix_seconds = now,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());

    const ticket_key = server.ticketKey();
    const ticket_record = (try server.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(ticket_record);
    try std.testing.expectEqual(tls_client.AppRead.control, try client.decryptApp(ticket_record));
    const stored = client.takeSessionTicket() orelse return error.TestUnexpectedResult;
    defer alloc.free(stored);

    for ([_]bool{ false, true }) |split_client_finish| {
        var guard = tls_resumption.ReplayGuard{};
        var resumed_server = try Server.init(alloc, .{
            .cert_chain = &.{der},
            .signing_key = kp,
            .ticket_key = ticket_key,
            .max_early_data_size = 4096,
            .now_unix_seconds = now,
            .replay_guard = &guard,
        });
        defer resumed_server.deinit();
        var resumed_client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
        defer resumed_client.deinit();
        try resumed_client.setSessionTicket(stored, 0);
        try resumed_client.setEarlyData("GET /early");

        const rch = try resumed_client.start();
        defer alloc.free(rch);
        const ch1_record = (try completePlainRecord(rch)) orelse return error.TestUnexpectedResult;
        const early_wire = rch[ch1_record.wire_len..];
        const early_record = (try completePlainRecord(early_wire)) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(early_wire.len, early_record.wire_len);
        try std.testing.expectEqual(tls_record.ContentType.application_data, early_record.content_type);

        const rsflight = switch (try resumed_server.feed(rch)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(rsflight);
        try std.testing.expect(resumed_server.acceptedSessionTicket());
        try std.testing.expect(resumed_server.earlyDataAccepted());
        const early = (try resumed_server.takeEarlyData()) orelse return error.TestUnexpectedResult;
        defer alloc.free(early);
        try std.testing.expectEqualStrings("GET /early", early);

        const rcfin = switch (try resumed_client.feed(rsflight)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(rcfin);
        try std.testing.expectEqual(@as(?bool, true), resumed_client.earlyDataAccepted());
        try std.testing.expect(resumed_client.handshakeDone());
        const eoed_record = (try completePlainRecord(rcfin)) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(tls_record.ContentType.application_data, eoed_record.content_type);
        const client_finished = rcfin[eoed_record.wire_len..];
        const finished_record = (try completePlainRecord(client_finished)) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(tls_record.ContentType.application_data, finished_record.content_type);
        try std.testing.expectEqual(client_finished.len, finished_record.wire_len);
        if (split_client_finish) {
            _ = try resumed_server.feed(rcfin[0..eoed_record.wire_len]);
            try std.testing.expect(resumed_server.early_data_done);
            _ = try resumed_server.feed(client_finished);
        } else {
            _ = try resumed_server.feed(rcfin);
        }
        try std.testing.expect(resumed_server.handshakeDone());

        const s2c = try resumed_server.encrypt("early down");
        defer alloc.free(s2c);
        const got_c = try resumed_client.decrypt(s2c);
        defer alloc.free(got_c);
        try std.testing.expectEqualStrings("early down", got_c);
        const c2s = try resumed_client.encrypt("early up");
        defer alloc.free(c2s);
        const got_s = try resumed_server.decrypt(c2s);
        defer alloc.free(got_s);
        try std.testing.expectEqualStrings("early up", got_s);
    }
}

test "loopback: an expired resumption ticket is rejected (lifetime enforced)" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0xB1)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0xB1, 0x13 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    const t0: i64 = 1_700_000_000;

    var server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .enable_session_tickets = true,
        .ticket_lifetime_seconds = 100,
        .now_unix_seconds = t0, // stamps the ticket's issue time
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    _ = try server.feed(cfin);
    const ticket_key = server.ticketKey();
    const ticket_record = (try server.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(ticket_record);
    _ = try client.decryptApp(ticket_record);
    const stored = client.takeSessionTicket() orelse return error.TestUnexpectedResult;
    defer alloc.free(stored);

    // Resume past the 100s lifetime: the server must refuse the PSK and run a
    // full handshake (no resumption).
    var resumed_server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .ticket_key = ticket_key,
        .ticket_lifetime_seconds = 100,
        .now_unix_seconds = t0 + 101,
    });
    defer resumed_server.deinit();
    var resumed_client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer resumed_client.deinit();
    try resumed_client.setSessionTicket(stored, 0);

    const rch = try resumed_client.start();
    defer alloc.free(rch);
    const rsflight = switch (try resumed_server.feed(rch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(rsflight);
    try std.testing.expect(!resumed_server.acceptedSessionTicket());
}

/// Issue one ticket against a server configured with `configured_lifetime`, then
/// try to resume it `resume_after_s` later against a server holding the same
/// ticket key and the same (over-long) config. Returns the lifetime the server
/// actually advertised and whether the late resumption was accepted.
fn ticketLifetimePolicyProbe(
    configured_lifetime: u32,
    resume_after_s: i64,
) !struct { advertised: u32, resumed: bool } {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0xB2)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0xB2, 0x14 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    const t0: i64 = 1_700_000_000;

    var server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .enable_session_tickets = true,
        .ticket_lifetime_seconds = configured_lifetime,
        .now_unix_seconds = t0,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    _ = try server.feed(cfin);
    const ticket_key = server.ticketKey();
    const ticket_record = (try server.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(ticket_record);
    _ = try client.decryptApp(ticket_record);
    const stored = client.takeSessionTicket() orelse return error.TestUnexpectedResult;
    defer alloc.free(stored);

    // The stored blob carries the lifetime the server put on the wire.
    const advertised = (try tls_resumption.decodeStoredSession(stored)).ticket_lifetime;

    var resumed_server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .ticket_key = ticket_key,
        .ticket_lifetime_seconds = configured_lifetime,
        .now_unix_seconds = t0 + resume_after_s,
    });
    defer resumed_server.deinit();
    var resumed_client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer resumed_client.deinit();
    try resumed_client.setSessionTicket(stored, 0);

    const rch = try resumed_client.start();
    defer alloc.free(rch);
    const rsflight = switch (try resumed_server.feed(rch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(rsflight);
    return .{ .advertised = advertised, .resumed = resumed_server.acceptedSessionTicket() };
}

test "exploit: an over-long ticket_lifetime cannot breach the RFC 8446 4.6.1 ceiling" {
    // RFC 8446 §4.6.1: "Servers MUST NOT use any value greater than 604800
    // seconds (7 days)." An operator config of 30 days must be clamped on BOTH
    // halves — the advertised lifetime and the acceptance window — or a stolen
    // ticket stays resumable (and the PSK stays live) far past the spec bound.
    const thirty_days: u32 = 30 * 24 * 3600;
    const seven_days: i64 = 604_800;

    // Just past the ceiling: unclamped, 604801 < 2592000 would still resume.
    const late = try ticketLifetimePolicyProbe(thirty_days, seven_days + 1);
    try std.testing.expectEqual(@as(u32, 604_800), late.advertised);
    try std.testing.expect(!late.resumed);

    // Inside the ceiling the ticket must still work — the clamp bounds the
    // window, it does not break resumption.
    const early = try ticketLifetimePolicyProbe(thirty_days, seven_days - 1000);
    try std.testing.expectEqual(@as(u32, 604_800), early.advertised);
    try std.testing.expect(early.resumed);
}

fn gapK17Resumed(mint_lifetime: u32, mint_now: ?i64, accept_lifetime: u32, accept_now: i64) !bool {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x17)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "k17.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{0x17},
        .key_pair = kp,
        .dns_names = &.{"k17.test"},
        .is_ca = true,
    });
    var server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .enable_session_tickets = true,
        .ticket_lifetime_seconds = mint_lifetime,
        .now_unix_seconds = mint_now,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "k17.test", .trust_anchors = &.{der} });
    defer client.deinit();
    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    _ = try server.feed(cfin);
    const ticket_key = server.ticketKey();
    const ticket_record = (try server.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(ticket_record);
    try std.testing.expectEqual(tls_client.AppRead.control, try client.decryptApp(ticket_record));
    const stored = client.takeSessionTicket() orelse return error.TestUnexpectedResult;
    defer alloc.free(stored);

    var resumed_server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .ticket_key = ticket_key,
        .ticket_lifetime_seconds = accept_lifetime,
        .now_unix_seconds = accept_now,
    });
    defer resumed_server.deinit();
    var resumed_client = try tls_client.Client.init(alloc, .{ .server_name = "k17.test", .trust_anchors = &.{der} });
    defer resumed_client.deinit();
    // Age 0 keeps the client offer inside the advertised lifetime. The server
    // judges expiry from the sealed issue time, not from this hint.
    try resumed_client.setSessionTicket(stored, 0);
    const rch = try resumed_client.start();
    defer alloc.free(rch);
    const flight = switch (try resumed_server.feed(rch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(flight);
    return resumed_server.acceptedSessionTicket();
}

test "GAP-K17 a ticket dies with the lifetime sealed at mint" {
    const t0: i64 = 1_700_000_000;
    // A shorter config must not expire a ticket still inside the sealed window.
    try std.testing.expect(try gapK17Resumed(100, t0, 50, t0 + 60));
    // The advertised lifetime itself is still inside.
    try std.testing.expect(try gapK17Resumed(100, t0, 100, t0 + 100));
    // A longer config, on this node or a peer with the same ticket key, does
    // not keep the PSK alive past the lifetime sealed at mint.
    try std.testing.expect(try gapK17Resumed(100, t0, 100_000, t0 + 50));
    try std.testing.expect(!try gapK17Resumed(100, t0, 100_000, t0 + 101));
    // No issue time was sealed. A clock at accept rejects the ticket.
    try std.testing.expect(!try gapK17Resumed(100, null, 100_000, t0 + 1));
    std.debug.print("GAP-K17 branch=a ticket dies with the lifetime sealed at mint\n", .{});
}

/// Shared harness for the RFC 8446 §8.2–8.3 freshness-window tests: issue a
/// 0-RTT-capable ticket at `issue_now_s`, then resume against a server whose
/// clock is `resume_now_s`, with the client reporting `client_age_ms` elapsed.
/// Returns whether the resuming server accepted early data (it always resumes at
/// 1-RTT; only 0-RTT is gated). `skew_ms` sets the server's tolerance.
fn runFreshnessWindowCase(
    alloc: std.mem.Allocator,
    issue_now_s: i64,
    resume_now_s: i64,
    client_age_ms: u64,
    skew_ms: u32,
) !bool {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0xD5)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0xD5, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .enable_session_tickets = true,
        .max_early_data_size = 4096,
        .now_unix_seconds = issue_now_s,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    _ = try server.feed(cfin);
    const ticket_key = server.ticketKey();
    const ticket_record = (try server.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(ticket_record);
    _ = try client.decryptApp(ticket_record);
    const stored = client.takeSessionTicket() orelse return error.TestUnexpectedResult;
    defer alloc.free(stored);

    var resumed_client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer resumed_client.deinit();
    try resumed_client.setSessionTicket(stored, client_age_ms);
    try resumed_client.setEarlyData("hello 0-RTT");
    const rch = try resumed_client.start();
    defer alloc.free(rch);

    var resume_server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .ticket_key = ticket_key,
        .max_early_data_size = 4096,
        .now_unix_seconds = resume_now_s,
        .ticket_lifetime_seconds = 86_400,
        .early_data_age_skew_ms = skew_ms,
    });
    defer resume_server.deinit();
    const flight = switch (try resume_server.feed(rch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(flight);
    // Every case must still RESUME (PSK accepted) — only 0-RTT is gated.
    try std.testing.expect(resume_server.acceptedSessionTicket());
    return resume_server.earlyDataAccepted();
}

test "0-RTT freshness window: in-window age is accepted" {
    const alloc = std.testing.allocator;
    const t0: i64 = 1_704_067_200;
    // Ticket issued at t0; resumed 5 s later; client reports 5 s elapsed → diff 0.
    try std.testing.expect(try runFreshnessWindowCase(alloc, t0, t0 + 5, 5_000, 10_000));
}

test "0-RTT freshness window: a reported age far below the measured elapsed is refused" {
    const alloc = std.testing.allocator;
    const t0: i64 = 1_704_067_200;
    // Server measures 100 s elapsed; the client claims only 5 s (clock skew /
    // captured-and-held replay). diff 95 s ≫ 10 s window → early data refused.
    try std.testing.expect(!try runFreshnessWindowCase(alloc, t0, t0 + 100, 5_000, 10_000));
}

test "0-RTT freshness window: a reported age far above the measured elapsed is refused" {
    const alloc = std.testing.allocator;
    const t0: i64 = 1_704_067_200;
    // Server measures 5 s elapsed; the client claims 100 s. diff 95 s → refused.
    try std.testing.expect(!try runFreshnessWindowCase(alloc, t0, t0 + 5, 100_000, 10_000));
}

test "0-RTT freshness window: exactly at the skew boundary is accepted, one ms past is refused" {
    const alloc = std.testing.allocator;
    const t0: i64 = 1_704_067_200;
    // Server measures 5000 ms; client claims 15000 ms → diff exactly 10000 = skew.
    try std.testing.expect(try runFreshnessWindowCase(alloc, t0, t0 + 5, 15_000, 10_000));
    // One ms further out → refused.
    try std.testing.expect(!try runFreshnessWindowCase(alloc, t0, t0 + 5, 15_001, 10_000));
}

test "0-RTT freshness window: no server clock refuses early data and completes 1-RTT" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0xD6)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0xD6, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .enable_session_tickets = true,
        .now_unix_seconds = 1_704_067_200,
        .max_early_data_size = 4096,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();
    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    _ = try server.feed(cfin);
    const ticket_key = server.ticketKey();
    const ticket_record = (try server.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(ticket_record);
    _ = try client.decryptApp(ticket_record);
    const stored = client.takeSessionTicket() orelse return error.TestUnexpectedResult;
    defer alloc.free(stored);

    var resumed_client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer resumed_client.deinit();
    // A valid ticket age cannot establish freshness without a server clock.
    try resumed_client.setSessionTicket(stored, 0);
    try resumed_client.setEarlyData("hello");
    const rch = try resumed_client.start();
    defer alloc.free(rch);
    var guard = tls_resumption.ReplayGuard{};
    var resume_server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .ticket_key = ticket_key,
        .replay_guard = &guard,
        .max_early_data_size = 4096,
    });
    defer resume_server.deinit();
    const flight = switch (try resume_server.feed(rch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(flight);
    try std.testing.expect(resume_server.acceptedSessionTicket());
    try std.testing.expect(!resume_server.earlyDataAccepted());
    try std.testing.expect((try resume_server.takeEarlyData()) == null);
    try std.testing.expectEqual(@as(usize, 0), guard.next);
    const rfin = switch (try resumed_client.feed(flight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(rfin);
    try std.testing.expectEqual(@as(?bool, false), resumed_client.earlyDataAccepted());
    _ = try resume_server.feed(rfin);
    try std.testing.expect(resumed_client.handshakeDone());
    try std.testing.expect(resume_server.handshakeDone());
    const app = try resumed_client.encrypt("1-RTT fallback");
    defer alloc.free(app);
    const got = try resume_server.decrypt(app);
    defer alloc.free(got);
    try std.testing.expectEqualStrings("1-RTT fallback", got);

    // Restore freshness proof and retry the exact rejected bytes with the same
    // guard: rejection must not burn the binder identity.
    var retry_server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .ticket_key = ticket_key,
        .max_early_data_size = 4096,
        .now_unix_seconds = 1_704_067_200,
        .replay_guard = &guard,
    });
    defer retry_server.deinit();
    const retry_flight = switch (try retry_server.feed(rch)) {
        .bytes_to_send => |bytes| bytes,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(retry_flight);
    try std.testing.expect(retry_server.acceptedSessionTicket());
    try std.testing.expect(retry_server.earlyDataAccepted());
    const retry_early = (try retry_server.takeEarlyData()) orelse return error.TestUnexpectedResult;
    defer alloc.free(retry_early);
    try std.testing.expectEqualStrings("hello", retry_early);
    try std.testing.expectEqual(@as(usize, 1), guard.next);
}

test "loopback: a replayed 0-RTT ClientHello is resumed but its early data refused" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0xC2)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0xC2, 0x13 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .now_unix_seconds = 1_704_067_200,
        .enable_session_tickets = true,
        .max_early_data_size = 4096,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    _ = try server.feed(cfin);
    const ticket_key = server.ticketKey();
    const ticket_record = (try server.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(ticket_record);
    _ = try client.decryptApp(ticket_record);
    const stored = client.takeSessionTicket() orelse return error.TestUnexpectedResult;
    defer alloc.free(stored);

    var resumed_client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer resumed_client.deinit();
    try resumed_client.setSessionTicket(stored, 0);
    try resumed_client.setEarlyData("REPLAY ME");
    const rch = try resumed_client.start(); // the exact bytes an attacker would replay
    defer alloc.free(rch);

    var guard = tls_resumption.ReplayGuard{};

    // First delivery: 0-RTT accepted.
    var server_a = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .now_unix_seconds = 1_704_067_200,
        .ticket_key = ticket_key,
        .max_early_data_size = 4096,
        .replay_guard = &guard,
    });
    defer server_a.deinit();
    const a_flight = switch (try server_a.feed(rch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(a_flight);
    try std.testing.expect(server_a.acceptedSessionTicket());
    try std.testing.expect(server_a.earlyDataAccepted());

    // Replay of the identical ClientHello to a second server sharing the guard:
    // still resumes (1-RTT) but the early data is refused.
    var server_b = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .now_unix_seconds = 1_704_067_200,
        .ticket_key = ticket_key,
        .max_early_data_size = 4096,
        .replay_guard = &guard,
    });
    defer server_b.deinit();
    const b_flight = switch (try server_b.feed(rch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(b_flight);
    try std.testing.expect(server_b.acceptedSessionTicket());
    try std.testing.expect(!server_b.earlyDataAccepted());
}

test "loopback: rejected 0-RTT early data beyond the fixed discard ceiling fails closed (F3)" {
    // Same replay-refusal shape as the test above, but the early-data payload
    // (still within the ticket's own 20000-byte grant, so `server_a` accepts
    // it cleanly — proving the payload itself is legitimate) is bigger than
    // `max_rejected_early_data_bytes`. Reused against a second server sharing
    // the replay guard, the SAME bytes are rejected-early-data there, and
    // without a bound the server would silently discard all of it; with the
    // bound it must fail closed instead.
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0xF3)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0xF3, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .now_unix_seconds = 1_704_067_200,
        .enable_session_tickets = true,
        .max_early_data_size = 20_000,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    _ = try server.feed(cfin);
    const ticket_key = server.ticketKey();
    const ticket_record = (try server.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(ticket_record);
    _ = try client.decryptApp(ticket_record);
    const stored = client.takeSessionTicket() orelse return error.TestUnexpectedResult;
    defer alloc.free(stored);

    var resumed_client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer resumed_client.deinit();
    try resumed_client.setSessionTicket(stored, 0);
    // A full 16 KiB (2^14) plaintext record — the wire format's own per-record
    // ceiling, so this is the largest single early-data record a client can
    // ever send — sealed into ~16406 wire bytes (record header + AEAD tag +
    // inner content-type byte). Within the ticket's 20000-byte grant (so the
    // client accepts it and `server_a` will too), but over the fixed 16 KiB
    // rejected-early-data ceiling once it is instead discarded.
    const big_early_data: [16 * 1024]u8 = @splat('A');
    try resumed_client.setEarlyData(&big_early_data);
    const rch = try resumed_client.start();
    defer alloc.free(rch);

    var guard = tls_resumption.ReplayGuard{};

    // First delivery: 0-RTT accepted — proves the payload is otherwise valid.
    var server_a = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .now_unix_seconds = 1_704_067_200,
        .ticket_key = ticket_key,
        .max_early_data_size = 20_000,
        .replay_guard = &guard,
    });
    defer server_a.deinit();
    const a_flight = switch (try server_a.feed(rch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(a_flight);
    try std.testing.expect(server_a.acceptedSessionTicket());
    try std.testing.expect(server_a.earlyDataAccepted());

    // Replay to a second server sharing the guard: early data is refused
    // (binder already seen), so the ~16 KiB early-data record is discarded
    // via the rejected-early-data path instead — over the fixed ceiling, so
    // this must fail closed rather than silently drop it all.
    var server_b = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .now_unix_seconds = 1_704_067_200,
        .ticket_key = ticket_key,
        .max_early_data_size = 20_000,
        .replay_guard = &guard,
    });
    defer server_b.deinit();
    try std.testing.expectError(error.BadRecord, server_b.feed(rch));
}

test "loopback: TLS 1.3 PSK-DHE resumption rejects 0-RTT when sealed ticket limit is zero" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0xA1)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0xA1, 0x13 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .now_unix_seconds = 1_704_067_200,
        .enable_session_tickets = true,
        .max_early_data_size = 0,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());

    const ticket_key = server.ticketKey();
    const ticket_record = (try server.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(ticket_record);
    try std.testing.expectEqual(tls_client.AppRead.control, try client.decryptApp(ticket_record));
    const stored = client.takeSessionTicket() orelse return error.TestUnexpectedResult;
    defer alloc.free(stored);

    const decoded = try tls_resumption.decodeStoredSession(stored);
    const forged = try tls_resumption.encodeStoredSession(alloc, .{
        .peer_record_size_limit = 16385,
        .suite = decoded.suite,
        .ticket_lifetime = decoded.ticket_lifetime,
        .ticket_age_add = decoded.ticket_age_add,
        .ticket = decoded.ticket,
        .psk = decoded.psk,
        .max_early_data_size = 4096,
    });
    defer alloc.free(forged);

    var resumed_server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .now_unix_seconds = 1_704_067_200,
        .ticket_key = ticket_key,
        .max_early_data_size = 4096,
    });
    defer resumed_server.deinit();
    var resumed_client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer resumed_client.deinit();
    try resumed_client.setSessionTicket(forged, 0);
    try resumed_client.setEarlyData("GET /early");

    const rch = try resumed_client.start();
    defer alloc.free(rch);
    const rsflight = switch (try resumed_server.feed(rch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(rsflight);
    try std.testing.expect(resumed_server.acceptedSessionTicket());
    try std.testing.expect(!resumed_server.earlyDataAccepted());
    try std.testing.expect((try resumed_server.takeEarlyData()) == null);

    const rcfin = switch (try resumed_client.feed(rsflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(rcfin);
    try std.testing.expectEqual(@as(?bool, false), resumed_client.earlyDataAccepted());
    try std.testing.expect(resumed_client.handshakeDone());
    _ = try resumed_server.feed(rcfin);
    try std.testing.expect(resumed_server.handshakeDone());
}

fn gapK18Early(ticket_key: tls_resumption.TicketKey, der: []const u8, kp: Ed25519.KeyPair, stored: []const u8, accept_limit: u32, early: []const u8) !struct { resumed: bool, accepted: bool, bytes: ?[]u8 } {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var guard = tls_resumption.ReplayGuard{};
    var server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .now_unix_seconds = 1_704_067_200,
        .ticket_key = ticket_key,
        .max_early_data_size = accept_limit,
        .replay_guard = &guard,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "k18.test", .trust_anchors = &.{der} });
    defer client.deinit();
    try client.setSessionTicket(stored, 0);
    try client.setEarlyData(early);
    const flight = try client.start();
    defer alloc.free(flight);
    const reply = switch (try server.feed(flight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(reply);
    return .{
        .resumed = server.acceptedSessionTicket(),
        .accepted = server.earlyDataAccepted(),
        .bytes = try server.takeEarlyData(),
    };
}

test "GAP-K18 turning 0-RTT off binds tickets already sealed with a limit" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x18)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "k18.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{0x18},
        .key_pair = kp,
        .dns_names = &.{"k18.test"},
        .is_ca = true,
    });
    var server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .now_unix_seconds = 1_704_067_200,
        .enable_session_tickets = true,
        .max_early_data_size = 64,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "k18.test", .trust_anchors = &.{der} });
    defer client.deinit();
    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    _ = try server.feed(cfin);
    const ticket_key = server.ticketKey();
    const ticket_record = (try server.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(ticket_record);
    try std.testing.expectEqual(tls_client.AppRead.control, try client.decryptApp(ticket_record));
    const stored = client.takeSessionTicket() orelse return error.TestUnexpectedResult;
    defer alloc.free(stored);
    try std.testing.expectEqual(@as(u32, 64), (try tls_resumption.decodeStoredSession(stored)).max_early_data_size);

    const off = try gapK18Early(ticket_key, der, kp, stored, 0, "0123456789");
    defer if (off.bytes) |b| alloc.free(b);
    try std.testing.expect(off.resumed);
    try std.testing.expect(!off.accepted);
    try std.testing.expect(off.bytes == null);

    const capped = try gapK18Early(ticket_key, der, kp, stored, 16, "0123456789");
    defer if (capped.bytes) |b| alloc.free(b);
    try std.testing.expect(capped.resumed);
    try std.testing.expect(capped.accepted);
    try std.testing.expectEqualStrings("0123456789", capped.bytes.?);

    const wide = try gapK18Early(ticket_key, der, kp, stored, 1000, "0123456789");
    defer if (wide.bytes) |b| alloc.free(b);
    try std.testing.expect(wide.resumed);
    try std.testing.expect(wide.accepted);
    try std.testing.expectEqualStrings("0123456789", wide.bytes.?);

    var over_guard = tls_resumption.ReplayGuard{};
    var over_server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .now_unix_seconds = 1_704_067_200,
        .ticket_key = ticket_key,
        .max_early_data_size = 16,
        .replay_guard = &over_guard,
    });
    defer over_server.deinit();
    var over_client = try tls_client.Client.init(alloc, .{ .server_name = "k18.test", .trust_anchors = &.{der} });
    defer over_client.deinit();
    try over_client.setSessionTicket(stored, 0);
    try over_client.setEarlyData("0123456789abcdefghij");
    const over_flight = try over_client.start();
    defer alloc.free(over_flight);
    try std.testing.expectError(error.BadRecord, over_server.feed(over_flight));

    std.debug.print("GAP-K18 branch=turning 0-RTT off binds tickets already sealed with a limit\n", .{});
}

test "buildTicketExtensions omits early_data when 0-RTT disabled (BoringSSL regression)" {
    // 0-RTT disabled (max_early_data_size == 0): the extensions block MUST be
    // empty — just the 2-byte total-length prefix of 0x0000, no early_data. A
    // stray 4-byte early_data here is what strict clients (BoringSSL/Chrome)
    // reject as an unexpected extension, breaking the browser wss:// listener.
    var buf0: [16]u8 = undefined;
    const ext0 = try Server.buildTicketExtensions(&buf0, 0);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x00, 0x00 }, ext0);
    {
        var it = tls_extension.Iterator.init(ext0[2..]);
        try std.testing.expect((try it.next()) == null);
    }

    // 0-RTT enabled: exactly one early_data extension carrying the u32 limit.
    var buf1: [16]u8 = undefined;
    const ext1 = try Server.buildTicketExtensions(&buf1, 4096);
    var it1 = tls_extension.Iterator.init(ext1[2..]);
    const first = (try it1.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expect(first.typed() == .early_data);
    try std.testing.expectEqual(@as(usize, 4), first.data.len);
    try std.testing.expectEqual(@as(u32, 4096), std.mem.readInt(u32, first.data[0..4], .big));
    try std.testing.expect((try it1.next()) == null);
}

test "EncryptedExtensions omit record_size_limit + early_data when client offered neither (BoringSSL regression)" {
    // Chrome/BoringSSL's WebSocket ClientHello offers neither early_data nor
    // record_size_limit. RFC 8446 §4.2 forbids the server from sending an
    // extension the client did not solicit, and RFC 8449 §4 forbids an
    // unsolicited record_size_limit. Emitting either made BoringSSL abort the
    // handshake (SSL_R_UNEXPECTED_EXTENSION). This drives writeEncryptedExtensions
    // directly and asserts the PLAINTEXT EncryptedExtensions carries an EMPTY
    // extensions vector — no early_data (42), no record_size_limit (28).
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x6B)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x6B, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer server.deinit();

    // Simulate the browser ClientHello: no ALPN, no RawPublicKey, no 0-RTT, and
    // — the load-bearing part — no record_size_limit offer.
    server.selected_alpn = null;
    server.server_cert_type_rpk = false;
    server.resumed = false;
    server.early_data_accepted = false;
    server.record_size_limit_offered = false;

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(alloc);
    try server.writeEncryptedExtensions(&out);

    // out = [msg_type:1][len:3][ext_vec_len:2][extensions…].
    try std.testing.expect(out.items.len >= 6);
    try std.testing.expectEqual(@as(u8, @backingInt(HandshakeType.encrypted_extensions)), out.items[0]);
    const ext_len = std.mem.readInt(u16, out.items[4..6], .big);
    try std.testing.expectEqual(@as(u16, 0), ext_len);
    var it = tls_extension.Iterator.init(out.items[6..]);
    try std.testing.expect((try it.next()) == null);

    // Positive control: a client that DID offer record_size_limit gets it echoed
    // (and still no early_data on a fresh handshake).
    server.transcript.clearRetainingCapacity();
    server.record_size_limit_offered = true;
    var out2: std.ArrayList(u8) = .empty;
    defer out2.deinit(alloc);
    try server.writeEncryptedExtensions(&out2);
    try std.testing.expect(out2.items.len >= 6);
    const ext_len2 = std.mem.readInt(u16, out2.items[4..6], .big);
    try std.testing.expect(ext_len2 > 0);
    var it2 = tls_extension.Iterator.init(out2.items[6..]);
    var saw_rsl = false;
    while (try it2.next()) |ext| {
        if (ext.typed() == .record_size_limit) saw_rsl = true;
        try std.testing.expect(ext.typed() != .early_data);
    }
    try std.testing.expect(saw_rsl);
}

test "loopback: fresh (non-0-RTT) handshake with tickets on but 0-RTT off issues an early_data-free ticket" {
    // Regression guard for the browser wss:// bug: a fresh ClientHello (no PSK,
    // no early_data) against a server with session tickets enabled but 0-RTT
    // disabled (max_early_data_size == 0) must (a) never emit `early_data` in
    // EncryptedExtensions and (b) issue a NewSessionTicket that carries no
    // early_data extension. Both are asserted below; the handshake completing
    // proves the wire stayed well-formed for our own (lenient) client, and the
    // helper test above pins the exact bytes a strict client would reject.
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x5E)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x5E, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .enable_session_tickets = true,
        .max_early_data_size = 0,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());
    // A fresh (non-resumption) handshake never accepts 0-RTT, so the server
    // must not have emitted `early_data` in EncryptedExtensions.
    try std.testing.expect(!server.earlyDataAccepted());

    // Deliver the NewSessionTicket and confirm the client parsed it with a zero
    // early-data limit (a nonzero limit would mean a stray early_data leaked).
    const ticket_record = (try server.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(ticket_record);
    try std.testing.expectEqual(tls_client.AppRead.control, try client.decryptApp(ticket_record));
    const stored = client.takeSessionTicket() orelse return error.TestUnexpectedResult;
    defer alloc.free(stored);
    const decoded = try tls_resumption.decodeStoredSession(stored);
    try std.testing.expectEqual(@as(u32, 0), decoded.max_early_data_size);
}

test "loopback: tls_client completes a handshake against tls_server with ECDSA-P256 leaf" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = ecdsa_p256.KeyPair.generate(std.testing.io);
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSignedEcdsaP256(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x26, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .ecdsa_p256_signing_key = kp });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);

    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expect(client.handshakeDone());

    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());

    const s2c = try server.encrypt("ecdsa hello client");
    defer alloc.free(s2c);
    const got_c = try client.decrypt(s2c);
    defer alloc.free(got_c);
    try std.testing.expectEqualStrings("ecdsa hello client", got_c);

    const c2s = try client.encrypt("ecdsa hello server");
    defer alloc.free(c2s);
    const got_s = try server.decrypt(c2s);
    defer alloc.free(got_s);
    try std.testing.expectEqualStrings("ecdsa hello server", got_s);
}

test "loopback: tls_client completes a handshake against tls_server with RSA leaf" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const rsa_key = rsaTestPrivateKey();
    var cert_buf: [2048]u8 = undefined;
    const der = try x509_selfsign.buildSelfSignedRsa(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x52, 0x13 },
        .public_modulus = rsa_key.n,
        .public_exponent = rsa_key.e,
        .private_key = rsa_key,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .rsa_signing_key = rsa_key });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);

    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expect(client.handshakeDone());

    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());

    const s2c = try server.encrypt("rsa hello client");
    defer alloc.free(s2c);
    const got_c = try client.decrypt(s2c);
    defer alloc.free(got_c);
    try std.testing.expectEqualStrings("rsa hello client", got_c);

    const c2s = try client.encrypt("rsa hello server");
    defer alloc.free(c2s);
    const got_s = try server.decrypt(c2s);
    defer alloc.free(got_s);
    try std.testing.expectEqualStrings("rsa hello server", got_s);
}

test "loopback: handshake completes over TLS_AES_256_GCM_SHA384 (SHA-384 schedule)" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x84)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x12, 0x34 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();
    client.offerOnlyAes256ForTest();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expect(client.handshakeDone());
    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());

    var client_binding: [32]u8 = undefined;
    var server_binding: [32]u8 = undefined;
    try client.channelBindingTlsExporter(&client_binding);
    try server.channelBindingTlsExporter(&server_binding);
    try std.testing.expectEqualSlices(u8, &client_binding, &server_binding);

    // App data both ways under AES-256-GCM with the SHA-384 transcript/MAC.
    const s2c = try server.encrypt("aes256 down");
    defer alloc.free(s2c);
    const got_c = try client.decrypt(s2c);
    defer alloc.free(got_c);
    try std.testing.expectEqualStrings("aes256 down", got_c);
    const c2s = try client.encrypt("aes256 up");
    defer alloc.free(c2s);
    const got_s = try server.decrypt(c2s);
    defer alloc.free(got_s);
    try std.testing.expectEqualStrings("aes256 up", got_s);

    // A KeyUpdate must rekey correctly under the SHA-384 schedule too.
    const ku = try server.initiateKeyUpdate(false);
    defer alloc.free(ku);
    const consumed = try client.decrypt(ku);
    defer alloc.free(consumed);
    const s2c2 = try server.encrypt("aes256 rekeyed");
    defer alloc.free(s2c2);
    const got_c2 = try client.decrypt(s2c2);
    defer alloc.free(got_c2);
    try std.testing.expectEqualStrings("aes256 rekeyed", got_c2);
}

test "loopback: handshake completes over secp256r1 key exchange" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x63)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x12, 0x34 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();
    client.offerOnlyP256ForTest();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    try std.testing.expectEqual(tls_keyshare.NamedGroup.secp256r1, server.selected_group);

    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expect(client.handshakeDone());
    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());

    const s2c = try server.encrypt("p256 ok");
    defer alloc.free(s2c);
    const got = try client.decrypt(s2c);
    defer alloc.free(got);
    try std.testing.expectEqualStrings("p256 ok", got);
}

/// True when `flight` begins with a plaintext handshake record carrying a
/// ServerHello whose random is the HelloRetryRequest magic value (RFC 8446).
fn firstHandshakeIsHelloRetryRequest(flight: []const u8) bool {
    const rec = (completePlainRecord(flight) catch return false) orelse return false;
    if (rec.content_type != .handshake) return false;
    var off: usize = 0;
    const msg = parseHandshake(rec.fragment, &off) catch return false;
    if (msg.typ != .server_hello or msg.body.len < 34) return false;
    return std.mem.eql(u8, msg.body[2..34], &hello_retry_request_random);
}

const SplitHandshakeRecords = struct {
    first: []u8,
    second: []u8,

    fn deinit(self: SplitHandshakeRecords, allocator: Allocator) void {
        allocator.free(self.first);
        allocator.free(self.second);
    }
};

fn splitFirstHandshakeRecord(allocator: Allocator, wire: []const u8, split_at: usize) Error!SplitHandshakeRecords {
    const rec = try completePlainRecord(wire) orelse return error.BadRecord;
    if (rec.content_type != .handshake or split_at == 0 or split_at >= rec.fragment.len) return error.BadRecord;
    const first = try writePlainRecord(allocator, .handshake, rec.fragment[0..split_at]);
    errdefer allocator.free(first);
    return .{
        .first = first,
        .second = try writePlainRecord(allocator, .handshake, rec.fragment[split_at..]),
    };
}

test "loopback: fragmented ClientHello, ClientHello2, ServerHello, and HelloRetryRequest" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x71)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x12, 0x34 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .receive_record_size_limit = 64, .trust_anchors = &.{der} });
    defer client.deinit();
    // Advertise all groups but send an empty key_share, so the server must HRR.
    client.offerNoSharesForTest();

    // ClientHello1 (no shares) → server answers with a HelloRetryRequest.
    const ch1 = try client.start();
    defer alloc.free(ch1);
    const ch1_parts = try splitFirstHandshakeRecord(alloc, ch1, 2);
    defer ch1_parts.deinit(alloc);
    switch (try server.feed(ch1_parts.first)) {
        .need_more => {},
        .bytes_to_send => |bytes| {
            alloc.free(bytes);
            return error.TestUnexpectedResult;
        },
    }
    const hrr = switch (try server.feed(ch1_parts.second)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(hrr);
    try std.testing.expect(firstHandshakeIsHelloRetryRequest(hrr));
    try std.testing.expect(server.hrr_sent);
    // HRR requests the post-quantum hybrid first (server preference).
    try std.testing.expectEqual(tls_keyshare.NamedGroup.x25519mlkem768, server.hrr_group);
    try std.testing.expectEqual(State.wait_second_client_hello, server.state);

    // Client consumes the HRR and emits ClientHello2 with the hybrid share.
    const hrr_parts = try splitFirstHandshakeRecord(alloc, hrr, 3);
    defer hrr_parts.deinit(alloc);
    switch (try client.feed(hrr_parts.first)) {
        .need_more => {},
        .bytes_to_send => |bytes| {
            alloc.free(bytes);
            return error.TestUnexpectedResult;
        },
    }
    const ch2 = switch (try client.feed(hrr_parts.second)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(ch2);

    // ClientHello2 → the real server flight; the exchange binds to the hybrid.
    const ch2_parts = try splitFirstHandshakeRecord(alloc, ch2, 4);
    defer ch2_parts.deinit(alloc);
    switch (try server.feed(ch2_parts.first)) {
        .need_more => {},
        .bytes_to_send => |bytes| {
            alloc.free(bytes);
            return error.TestUnexpectedResult;
        },
    }
    const sflight = switch (try server.feed(ch2_parts.second)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    try std.testing.expectEqual(tls_keyshare.NamedGroup.x25519mlkem768, server.selected_group);

    const sh_parts = try splitFirstHandshakeRecord(alloc, sflight, 6);
    defer sh_parts.deinit(alloc);
    switch (try client.feed(sh_parts.first)) {
        .need_more => {},
        .bytes_to_send => |bytes| {
            alloc.free(bytes);
            return error.TestUnexpectedResult;
        },
    }
    var sh_tail: std.ArrayList(u8) = .empty;
    defer sh_tail.deinit(alloc);
    const sh_record = try completePlainRecord(sflight) orelse return error.TestUnexpectedResult;
    try sh_tail.appendSlice(alloc, sh_parts.second);
    try sh_tail.appendSlice(alloc, sflight[sh_record.wire_len..]);
    const cfin = switch (try client.feed(sh_tail.items)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expect(client.handshakeDone());
    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());
    try std.testing.expectEqual(@as(usize, 64), server.peer_record_size_limit);
    try std.testing.expect(client.record_size_limit_negotiated);

    // Application data flows both ways over the post-HRR keys.
    const s2c = try server.encrypt("hrr ok");
    defer alloc.free(s2c);
    const got = try client.decrypt(s2c);
    defer alloc.free(got);
    try std.testing.expectEqualStrings("hrr ok", got);

    const c2s = try client.encrypt("client after retry");
    defer alloc.free(c2s);
    const got2 = try server.decrypt(c2s);
    defer alloc.free(got2);
    try std.testing.expectEqualStrings("client after retry", got2);
}

test "server rejects a ClientHello2 whose SNI differs from ClientHello1 (RFC 8446 §4.1.2)" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x73)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x12, 0x35 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();
    client.offerNoSharesForTest(); // force a HelloRetryRequest so CH2 exists

    const ch1 = try client.start();
    defer alloc.free(ch1);
    const hrr = switch (try server.feed(ch1)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(hrr);
    try std.testing.expect(server.hrr_sent);
    try std.testing.expect(server.ch1_sni_digest != null); // CH1's SNI was pinned.

    const ch2 = switch (try client.feed(hrr)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(ch2);

    // Tamper: rewrite the (plaintext) SNI host_name in ClientHello2 so it no
    // longer matches ClientHello1's. A conformant client sends a byte-identical
    // SNI; a confusion attacker might swap it to coax a different cert. The server
    // must reject at CH2 parse — "irc.test" appears only in the SNI here.
    const at = std.mem.indexOf(u8, ch2, "irc.test") orelse return error.TestUnexpectedResult;
    const tampered = try alloc.dupe(u8, ch2);
    defer alloc.free(tampered);
    tampered[at] = 'X'; // "Xrc.test" ⇒ different digest ⇒ rejection

    try std.testing.expectError(error.BadHandshake, server.feed(tampered));
}

test "client-flight message with an oversized declared length is rejected without buffering it all (F2)" {
    // A handshake message's 4-byte header can declare a u24 (~16 MiB) body
    // length; without the F2 cap, the server would wait for that many bytes
    // to arrive before validating anything. This feeds ONLY the 4-byte
    // header (declaring the wire format's absolute max, 0x00FFFFFF) with NO
    // body bytes following — if the server needed the full declared length
    // buffered, this would return `.need_more`, not an error. Getting
    // `error.BadHandshake` back proves the reject fires off the header alone.
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const allocator = std.testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0xF2)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{0xF2},
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
    });
    var server = try Server.init(allocator, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer server.deinit();
    server.state = .wait_client_finished;
    server.selected_suite = .tls_aes_128_gcm_sha256;
    server.client_hs_keys.key[0..Aes128Gcm.key_length].* = @as([Aes128Gcm.key_length]u8, @splat(0x5A));
    server.client_hs_keys.iv = @as([12]u8, @splat(0xA5));

    // Just the header: type=Finished, declared length = 0x00FFFFFF (the u24
    // wire-format max). No body bytes at all.
    const oversized_header = [_]u8{ @backingInt(HandshakeType.finished), 0xFF, 0xFF, 0xFF };
    const rec = try sealRecordAlloc(allocator, .tls_aes_128_gcm_sha256, &server.client_hs_keys, 0, .handshake, &oversized_header);
    defer allocator.free(rec);

    try std.testing.expectError(error.BadHandshake, server.feed(rec));
}

test "processClientHello rejects a ClientHello with a duplicate extension type (RFC 8446 §4.2)" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x44)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x44, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer server.deinit();

    // A minimal ClientHello body: legacy_version, random, empty session_id, one
    // cipher suite, null compression, then a caller-supplied extensions block —
    // just enough structure to reach the extension-iteration loop.
    const buildBody = struct {
        fn f(buf: []u8, exts: []const u8) []const u8 {
            var n: usize = 0;
            std.mem.writeInt(u16, buf[n..][0..2], tls_record.legacy_record_version, .big);
            n += 2;
            @memset(buf[n..][0..32], 0xAB);
            n += 32; // random
            buf[n] = 0;
            n += 1; // session_id length 0
            std.mem.writeInt(u16, buf[n..][0..2], 2, .big);
            n += 2; // cipher_suites length
            std.mem.writeInt(u16, buf[n..][0..2], @backingInt(CipherSuite.tls_aes_128_gcm_sha256), .big);
            n += 2;
            buf[n] = 1;
            n += 1; // compression length
            buf[n] = 0;
            n += 1; // null compression
            std.mem.writeInt(u16, buf[n..][0..2], @intCast(exts.len), .big);
            n += 2; // extensions length
            @memcpy(buf[n..][0..exts.len], exts);
            n += exts.len;
            return buf[0..n];
        }
    }.f;

    // A single `supported_versions` extension (type 43) offering TLS 1.3 —
    // trivially well-formed, so only a SECOND copy of it can be rejected.
    const one_ext = [_]u8{ 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04 };
    var dup_exts: [one_ext.len * 2]u8 = undefined;
    @memcpy(dup_exts[0..one_ext.len], &one_ext);
    @memcpy(dup_exts[one_ext.len..], &one_ext);

    var body_buf: [128]u8 = undefined;
    const body = buildBody(&body_buf, &dup_exts);
    try std.testing.expectError(error.BadHandshake, server.processClientHello(body, body));
}

test "sniDigest / sniDigestEql: presence and byte-exact equality" {
    try std.testing.expect(sniDigestEql(null, null));
    try std.testing.expect(!sniDigestEql(sniDigest("a.test"), null));
    try std.testing.expect(!sniDigestEql(null, sniDigest("a.test")));
    try std.testing.expect(sniDigestEql(sniDigest("a.test"), sniDigest("a.test")));
    try std.testing.expect(!sniDigestEql(sniDigest("a.test"), sniDigest("b.test")));
    // Case-sensitive on purpose: §4.1.2 requires a byte-identical ClientHello2,
    // so a case-flipped SNI is a (rejected) change, not a match.
    try std.testing.expect(!sniDigestEql(sniDigest("A.test"), sniDigest("a.test")));
}

test "init rejects a signing key whose type mismatches the leaf public key" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    // An Ed25519 leaf paired (wrongly) with an ECDSA-P256 signing key: every
    // CertificateVerify would be produced by a key that doesn't match the
    // presented leaf, so the server must refuse the config at init.
    const ed_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x51)));
    var buf: [1024]u8 = undefined;
    const ed_leaf = try x509_selfsign.buildSelfSigned(&buf, .{
        .common_name = "leaf.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{0x01},
        .key_pair = ed_kp,
        .dns_names = &.{"leaf.test"},
    });
    const ecdsa_kp = ecdsa_p256.KeyPair.generate(std.testing.io);
    try std.testing.expectError(error.LeafKeyMismatch, Server.init(alloc, .{
        .cert_chain = &.{ed_leaf},
        .ecdsa_p256_signing_key = ecdsa_kp,
    }));

    // The matching pairing (Ed25519 leaf + Ed25519 key) initializes fine.
    var ok = try Server.init(alloc, .{ .cert_chain = &.{ed_leaf}, .signing_key = ed_kp });
    ok.deinit();
}

test "alertDescriptionForError maps handshake errors to RFC 8446 §6 codes" {
    try std.testing.expectEqual(AlertDescription.protocol_version, alertDescriptionForError(error.ProtocolVersion).?);
    try std.testing.expectEqual(AlertDescription.missing_extension, alertDescriptionForError(error.MissingExtension).?);
    try std.testing.expectEqual(AlertDescription.handshake_failure, alertDescriptionForError(error.UnsupportedCipherSuite).?);
    try std.testing.expectEqual(AlertDescription.decode_error, alertDescriptionForError(error.BadHandshake).?);
    try std.testing.expectEqual(AlertDescription.internal_error, alertDescriptionForError(error.NoCertificate).?);
    try std.testing.expectEqual(AlertDescription.internal_error, alertDescriptionForError(error.InternalError).?);
    // OutOfMemory ⇒ no alert (can't allocate a record anyway).
    try std.testing.expect(alertDescriptionForError(error.OutOfMemory) == null);
    // Any unmapped error ⇒ a generic fatal handshake_failure.
    try std.testing.expectEqual(AlertDescription.handshake_failure, alertDescriptionForError(error.SomethingUnmapped).?);
}

test "takeAlert emits a fatal plaintext alert only before the ServerHello" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x61)));
    var buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&buf, .{
        .common_name = "alert.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{0x01},
        .key_pair = kp,
        .dns_names = &.{"alert.test"},
    });
    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer server.deinit();

    // Fresh server (state = wait_client_hello): a well-formed plaintext alert.
    const rec = server.takeAlert(error.ProtocolVersion) orelse return error.TestUnexpectedResult;
    defer alloc.free(rec);
    // [content_type=21][0x03 0x03][len=0x0002][level=fatal(2)][desc=protocol_version(70)]
    try std.testing.expectEqual(@as(usize, 7), rec.len);
    try std.testing.expectEqual(@as(u8, 21), rec[0]); // ContentType.alert
    try std.testing.expectEqual(@as(u16, 2), std.mem.readInt(u16, rec[3..5], .big)); // fragment length
    try std.testing.expectEqual(@as(u8, @backingInt(AlertLevel.fatal)), rec[5]);
    try std.testing.expectEqual(@as(u8, @backingInt(AlertDescription.protocol_version)), rec[6]);

    // OutOfMemory ⇒ no alert even before ServerHello.
    try std.testing.expect(server.takeAlert(error.OutOfMemory) == null);

    // A plaintext alert would be wrong past the ClientHello wait (keys exist).
    // `connected` is a completed handshake (a record-layer fault there is out of
    // this path's scope) ⇒ null (bare close). The post-ServerHello *handshake*
    // states emit an ENCRYPTED alert instead — see the next test.
    server.state = .connected;
    try std.testing.expect(server.takeAlert(error.BadHandshake) == null);
}

test "takeAlert seals an ENCRYPTED fatal alert for post-ServerHello handshake errors" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x53)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{0x07},
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    // ── Case 1: FinishedMismatch while awaiting the client Finished ──────────
    // Drive a real handshake up to (not through) the client Finished: after the
    // server emits its flight it is in `wait_client_finished` with the server
    // application write keys derived and `app_write_seq == 0`.
    {
        var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
        defer client.deinit();

        const ch = try client.start();
        defer alloc.free(ch);
        const sflight = switch (try server.feed(ch)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        alloc.free(sflight);
        // The server has sent its Finished and switched its write to the app keys.
        try std.testing.expectEqual(State.wait_client_finished, server.state);
        try std.testing.expectEqual(@as(u64, 0), server.app_write_seq);

        const suite = server.selected_suite orelse return error.TestUnexpectedResult;
        const rec = server.takeAlert(error.FinishedMismatch) orelse return error.TestUnexpectedResult;
        defer alloc.free(rec);
        // The nonce/seq is consumed so it can never be reused.
        try std.testing.expectEqual(@as(u64, 1), server.app_write_seq);
        // On the wire a TLS 1.3 encrypted record has outer content_type 23.
        try std.testing.expectEqual(@as(u8, @backingInt(tls_record.ContentType.application_data)), rec[0]);
        // It decrypts under the server application write keys at the seq used (0),
        // to an inner alert(21) carrying [fatal(2)][decrypt_error(51)].
        const opened = try openRecordAlloc(alloc, suite, &server.server_app_keys, 0, rec);
        defer alloc.free(opened.content);
        try std.testing.expectEqual(tls_record.ContentType.alert, opened.content_type);
        try std.testing.expectEqualSlices(u8, &.{
            @backingInt(AlertLevel.fatal),
            @backingInt(AlertDescription.decrypt_error),
        }, opened.content);
    }

    // ── Case 2: bad client Certificate while awaiting it (mTLS) ──────────────
    // With request_client_cert the server jumps to `wait_client_cert` right after
    // its flight; the write keys are the same application keys (seq 0).
    {
        var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp, .request_client_cert = true });
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
        defer client.deinit();

        const ch = try client.start();
        defer alloc.free(ch);
        const sflight = switch (try server.feed(ch)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        alloc.free(sflight);
        try std.testing.expectEqual(State.wait_client_cert, server.state);

        const suite = server.selected_suite orelse return error.TestUnexpectedResult;
        const rec = server.takeAlert(error.BadHandshake) orelse return error.TestUnexpectedResult;
        defer alloc.free(rec);
        try std.testing.expectEqual(@as(u8, @backingInt(tls_record.ContentType.application_data)), rec[0]);
        const opened = try openRecordAlloc(alloc, suite, &server.server_app_keys, 0, rec);
        defer alloc.free(opened.content);
        try std.testing.expectEqual(tls_record.ContentType.alert, opened.content_type);
        try std.testing.expectEqualSlices(u8, &.{
            @backingInt(AlertLevel.fatal),
            @backingInt(AlertDescription.decode_error),
        }, opened.content);
    }
}

test "TLS 1.3 post-handshake: server rejects non-KU messages, empty and invalid lengths (fail-closed)" {
    const allocator = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fixture = try exploitServerFixture(&cert_buf, 0x72);
    const invalid = [_][]const u8{ &.{ @backingInt(HandshakeType.new_session_ticket), 0, 0, 0 }, "", &.{ @backingInt(HandshakeType.key_update), 0, 0, 2 } };
    for (invalid) |fragment| {
        var server = try Server.init(allocator, .{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp });
        defer server.deinit();
        server.state = .connected;
        server.selected_suite = .tls_aes_128_gcm_sha256;
        const rec = try sealRecordAlloc(allocator, .tls_aes_128_gcm_sha256, &server.client_app_keys, 0, .handshake, fragment);
        defer allocator.free(rec);
        try std.testing.expectError(error.BadHandshake, server.decrypt(rec));
        try std.testing.expectError(error.BadState, server.decrypt(rec));
    }
    var healthy = try Server.init(allocator, .{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp });
    defer healthy.deinit();
    healthy.state = .connected;
    healthy.selected_suite = .tls_aes_128_gcm_sha256;
    const ku = [_]u8{ @backingInt(HandshakeType.key_update), 0, 0, 1, 0 };
    const rec = try sealRecordAlloc(allocator, .tls_aes_128_gcm_sha256, &healthy.client_app_keys, 0, .handshake, &ku);
    defer allocator.free(rec);
    const plain = try healthy.decrypt(rec);
    defer allocator.free(plain);
    try std.testing.expectEqual(@as(usize, 0), plain.len);
}

test "exploit: TLS 1.3 post-handshake coalesced KeyUpdate flood in one record is rejected" {
    // Hostile-input regression. A KeyUpdate is five bytes on the wire, so a
    // single maximal record can coalesce thousands of them; each one costs six
    // HKDF-Expand-Label derivations and, when update_requested, an AEAD-sealed
    // reply appended to our egress queue. Uncapped that is a CPU multiplier and
    // a ~5x bandwidth amplifier bought with one record. The per-record cap must
    // reject a key transition followed by another old-key message.
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const allocator = std.testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x72)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "flood.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{0x03},
        .key_pair = kp,
        .dns_names = &.{"flood.test"},
    });

    // Build one fragment holding `n` back-to-back KeyUpdate(update_requested)
    // messages — the amplifying variant, since each one also queues a reply.
    const Fragment = struct {
        fn build(a: Allocator, n: usize) !std.ArrayList(u8) {
            var buf: std.ArrayList(u8) = .empty;
            errdefer buf.deinit(a);
            for (0..n) |_| {
                try writeHandshake(a, &buf, .key_update, &[_]u8{@backingInt(KeyUpdateRequest.requested)});
            }
            return buf;
        }
    };

    const connected = struct {
        fn open(a: Allocator, cert: []const u8, key: Ed25519.KeyPair) !Server {
            var s = try Server.init(a, .{ .cert_chain = &.{cert}, .signing_key = key });
            errdefer s.deinit();
            s.state = .connected;
            s.selected_suite = .tls_aes_128_gcm_sha256;
            s.client_app_keys.key[0..Aes128Gcm.key_length].* = @as([Aes128Gcm.key_length]u8, @splat(0x5A));
            s.client_app_keys.iv = @as([12]u8, @splat(0xA5));
            return s;
        }
    };

    // One over the cap is fatal — the flood never reaches the rotation loop's
    // tail, and the connection aborts rather than servicing it.
    {
        var server = try connected.open(allocator, der, kp);
        defer server.deinit();
        var frag = try Fragment.build(allocator, max_post_handshake_msgs_per_record + 1);
        defer frag.deinit(allocator);
        const rec = try sealRecordAlloc(allocator, .tls_aes_128_gcm_sha256, &server.client_app_keys, 0, .handshake, frag.items);
        defer allocator.free(rec);
        try std.testing.expectError(error.BadHandshake, server.decrypt(rec));
    }

    // Eight valid successive key epochs preserve progress and every reply.
    {
        var server = try connected.open(allocator, der, kp);
        defer server.deinit();
        for (0..max_post_handshake_msgs_per_record) |_| {
            var frag = try Fragment.build(allocator, 1);
            defer frag.deinit(allocator);
            const rec = try sealRecordAlloc(allocator, .tls_aes_128_gcm_sha256, &server.client_app_keys, server.app_read_seq, .handshake, frag.items);
            defer allocator.free(rec);
            const out = try server.decrypt(rec);
            defer allocator.free(out);
            try std.testing.expectEqual(@as(usize, 0), out.len);
            try std.testing.expectEqual(@as(u64, 0), server.app_read_seq);
        }
        try std.testing.expect(server.post_handshake_send.items.len > 0);
    }
}

test "loopback: RFC 8879 cert compression — server sends CompressedCertificate, client inflates" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x88)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x12, 0x34 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    // Duplicate certs make the Certificate body highly compressible (the repeats
    // deflate to back-references), so the server's "only compress if it shrinks"
    // guard reliably takes the compressed path.
    var server = try Server.init(alloc, .{
        .cert_chain = &.{ der, der, der },
        .signing_key = kp,
        .enable_cert_compression = true,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();
    // Opt into RFC 8879 compression and skip chain-to-anchor validation so the
    // duplicated self-signed chain passes.
    client.offerCertCompression();
    client.disableServerCertVerification();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    try std.testing.expect(server.cert_compression == cert_compression.Algorithm.zlib);

    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expect(client.handshakeDone());
    try std.testing.expect(client.received_compressed_cert);
    const session = client.sessionInfo() orelse return error.TestUnexpectedResult;
    try std.testing.expect(session.certificate_compressed);
    try std.testing.expect(session.certificate == null); // This fixture skips path verification.
    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());

    const s2c = try server.encrypt("compressed cert ok");
    defer alloc.free(s2c);
    const got = try client.decrypt(s2c);
    defer alloc.free(got);
    try std.testing.expectEqualStrings("compressed cert ok", got);
}

test "RFC 8879 compression threshold accounts for the eight-byte wrapper" {
    // The savings in compressed payload must exceed the algorithm and two u24
    // length fields. A 7-byte or 8-byte payload win is not a wire win; 9 bytes is.
    try std.testing.expect(!shouldCompressCertificate(100, 93)); // saves 7
    try std.testing.expect(!shouldCompressCertificate(100, 92)); // saves 8
    try std.testing.expect(shouldCompressCertificate(100, 91)); // saves 9
    try std.testing.expect(!shouldCompressCertificate(100, 0));
    try std.testing.expect(!shouldCompressCertificate(cert_compression.max_uncompressed_len + 1, 1));
}

test "RFC 8879 writer caps the complete Certificate body and transcripts emitted wire bytes" {
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert_buf, 0x9d);
    const der_lengths = [_]usize{
        cert_compression.max_uncompressed_len - 9, // one-entry framing makes body exactly 65536
        cert_compression.max_uncompressed_len - 8, // complete body is 65537
    };
    for (der_lengths, 0..) |der_len, index| {
        const der = try alloc.alloc(u8, der_len);
        defer alloc.free(der);
        @memset(der, 0x5a);
        const chain = [_][]const u8{der};
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
        defer server.deinit();
        server.config.cert_chain = &chain;
        server.cert_compression = .zlib;

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(alloc);
        try server.writeCertificate(&out);
        var offset: usize = 0;
        const msg = try parseHandshake(out.items, &offset);
        try std.testing.expectEqual(out.items.len, offset);
        try std.testing.expectEqualSlices(u8, out.items, server.transcript.items);
        if (index == 0) {
            try std.testing.expectEqual(HandshakeType.compressed_certificate, msg.typ);
            var c = Cursor.init(msg.body);
            try std.testing.expectEqual(cert_compression.Algorithm.zlib.toInt(), try c.readU16());
            try std.testing.expectEqual(@as(usize, cert_compression.max_uncompressed_len), try c.readU24());
            const compressed_len = try c.readU24();
            const compressed = try c.take(compressed_len);
            try std.testing.expectEqual(@as(usize, 0), c.remaining());
            try std.testing.expect(compressed.len > 0);
            const inflated = try cert_compression.inflateZlib(alloc, compressed, cert_compression.max_uncompressed_len);
            defer alloc.free(inflated);
            try std.testing.expectEqual(@as(usize, cert_compression.max_uncompressed_len), inflated.len);
        } else {
            try std.testing.expectEqual(HandshakeType.certificate, msg.typ);
            try std.testing.expectEqual(cert_compression.max_uncompressed_len + 1, msg.body.len);
        }
    }
}

test "loopback: RFC 8879 compression verifies an ordinary certificate chain" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert_buf, 0x9e);
    var server = try Server.init(alloc, .{
        .cert_chain = &.{fx.der},
        .signing_key = fx.kp,
        .enable_cert_compression = true,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .trust_anchors = &.{fx.der},
        .grease = false,
    });
    defer client.deinit();
    client.offerCertCompression();
    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expect(client.received_compressed_cert);
    const verified = client.sessionInfo() orelse return error.TestUnexpectedResult;
    try std.testing.expect(verified.certificate != null);
    try std.testing.expect(verified.certificate_compressed);
    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone() and client.handshakeDone());
}

/// Drive a full RFC 7250 loopback (both sides Onyx Server): the client offers
/// RawPublicKey, the server (with `enable_raw_public_key`) presents a bare SPKI,
/// and application data round-trips both ways. `cfg` supplies the server's leaf
/// chain + signing key. Returns nothing — a green run IS the proof that the
/// client parsed a bare SubjectPublicKeyInfo (no chain, no trust anchors) and
/// verified the server CertificateVerify against that key.
fn runRawPublicKeyLoopback(alloc: std.mem.Allocator, cfg: Config) !void {
    const tls_client = @import("tls_client.zig");
    try std.testing.expect(cfg.enable_raw_public_key);
    var server = try Server.init(alloc, cfg);
    defer server.deinit();
    // A raw key has no chain, so no trust anchors are consulted (RFC 7250 is
    // TOFU/pinning) — pass an empty set. The completed handshake + a
    // CertificateVerify over the presented SPKI's key IS the possession proof.
    var client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .trust_anchors = &.{},
        .offer_raw_public_key = true,
    });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    // Server negotiated RawPublicKey (client offered it + server configured).
    if (!server.server_cert_type_rpk) return error.TestUnexpectedResult;

    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    if (!client.handshakeDone()) return error.TestUnexpectedResult;
    // The client accepted a bare SPKI and recorded the negotiated selection.
    if (client.server_cert_type != .raw_public_key) return error.TestUnexpectedResult;
    _ = try server.feed(cfin);
    if (!server.handshakeDone()) return error.TestUnexpectedResult;

    const s2c = try server.encrypt("raw key ok");
    defer alloc.free(s2c);
    const got = try client.decrypt(s2c);
    defer alloc.free(got);
    try std.testing.expectEqualStrings("raw key ok", got);

    const c2s = try client.encrypt("client hi");
    defer alloc.free(c2s);
    const got2 = try server.decrypt(c2s);
    defer alloc.free(got2);
    try std.testing.expectEqualStrings("client hi", got2);
}

test "loopback: RFC 7250 raw public key — server presents a bare SPKI, client accepts (Ed25519)" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x3a)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x3a, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    try runRawPublicKeyLoopback(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .enable_raw_public_key = true,
    });
}

test "loopback: RFC 7250 raw public key — ECDSA-P256 leaf SPKI matches the ECDSA signing key" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = ecdsa_p256.KeyPair.generate(std.testing.io);
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSignedEcdsaP256(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x3b, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    try runRawPublicKeyLoopback(alloc, .{
        .cert_chain = &.{der},
        .ecdsa_p256_signing_key = kp,
        .enable_raw_public_key = true,
    });
}

test "loopback: RFC 7250 raw public key — RSA-2048 leaf SPKI, CertificateVerify is RSA-PSS" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const rsa_key = rsaTestPrivateKey();
    var cert_buf: [2048]u8 = undefined;
    const der = try x509_selfsign.buildSelfSignedRsa(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x3e, 0x01 },
        .public_modulus = rsa_key.n,
        .public_exponent = rsa_key.e,
        .private_key = rsa_key,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    try runRawPublicKeyLoopback(alloc, .{
        .cert_chain = &.{der},
        .rsa_signing_key = rsa_key,
        .enable_raw_public_key = true,
    });
}

test "RFC 7250 default-off: EncryptedExtensions + X.509 Certificate stay byte-identical" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x3c)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x3c, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    const emit = struct {
        fn ee(server: *Server, a: std.mem.Allocator) ![]u8 {
            var out: std.ArrayList(u8) = .empty;
            try server.writeEncryptedExtensions(&out);
            return out.toOwnedSlice(a);
        }
        fn cert(server: *Server, a: std.mem.Allocator) ![]u8 {
            var out: std.ArrayList(u8) = .empty;
            try server.writeCertificate(&out);
            return out.toOwnedSlice(a);
        }
    };

    // Reference: the feature does not exist for this server.
    var ref = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer ref.deinit();
    // Feature compiled ON but NOT negotiated (client offered nothing, or offered
    // no RawPublicKey ⇒ server_cert_type_rpk stays false). Must be byte-identical.
    var feat = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp, .enable_raw_public_key = true });
    defer feat.deinit();
    try std.testing.expect(!feat.server_cert_type_rpk);

    const ref_ee = try emit.ee(&ref, alloc);
    defer alloc.free(ref_ee);
    const feat_ee = try emit.ee(&feat, alloc);
    defer alloc.free(feat_ee);
    try std.testing.expectEqualSlices(u8, ref_ee, feat_ee);

    const ref_cert = try emit.cert(&ref, alloc);
    defer alloc.free(ref_cert);
    const feat_cert = try emit.cert(&feat, alloc);
    defer alloc.free(feat_cert);
    try std.testing.expectEqualSlices(u8, ref_cert, feat_cert);

    // And the X.509 Certificate still carries the full leaf DER (not a bare SPKI):
    // handshake type(1)+len(3), ctx_len(1)=0, cert_list_len(3), cert_len(3)+DER.
    var p: usize = 4 + 1 + 3;
    const cert_len = (@as(usize, feat_cert[p]) << 16) | (@as(usize, feat_cert[p + 1]) << 8) | feat_cert[p + 2];
    p += 3;
    try std.testing.expectEqualSlices(u8, der, feat_cert[p .. p + cert_len]);

    // No server_certificate_type (type 20) extension appears in EncryptedExtensions.
    try std.testing.expect(!eeHasExtension(feat_ee, tls_extension.ExtensionType.server_certificate_type.toInt()));
}

test "RFC 7250 negotiated: EncryptedExtensions echoes server_certificate_type and the Certificate is a bare SPKI" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x3d)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x3d, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    const expected_spki = (try x509.parse(der)).spki_der;

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp, .enable_raw_public_key = true });
    defer server.deinit();
    server.server_cert_type_rpk = true; // as processClientHello would set on a RawPublicKey offer

    // EncryptedExtensions carries exactly one server_certificate_type extension
    // whose single-byte body is RawPublicKey(2).
    var ee: std.ArrayList(u8) = .empty;
    try server.writeEncryptedExtensions(&ee);
    const ee_bytes = try ee.toOwnedSlice(alloc);
    defer alloc.free(ee_bytes);
    // handshake type(1)+len(3), then extensions vector (u16 len prefix + body).
    const ext_body = ee_bytes[4 + 2 ..];
    var it = tls_extension.Iterator.init(ext_body);
    var saw: ?[]const u8 = null;
    while (try it.next()) |ext| {
        if (ext.typed() == .server_certificate_type) saw = ext.data;
    }
    try std.testing.expect(saw != null);
    try std.testing.expectEqual(tls_extension.CertificateType.raw_public_key, try tls_extension.parseSelectedCertType(saw.?));

    // The Certificate message is a single CertificateEntry whose cert_data is the
    // leaf's bare SPKI, with empty per-cert extensions and nothing after it.
    var cert: std.ArrayList(u8) = .empty;
    try server.writeCertificate(&cert);
    const m = try cert.toOwnedSlice(alloc);
    defer alloc.free(m);
    var p: usize = 4; // skip handshake type(1)+len(3)
    try std.testing.expectEqual(@as(u8, 0), m[p]); // certificate_request_context = empty
    p += 1;
    const list_len = (@as(usize, m[p]) << 16) | (@as(usize, m[p + 1]) << 8) | m[p + 2];
    p += 3;
    try std.testing.expectEqual(m.len - p, list_len); // list spans the rest exactly
    const spki_len = (@as(usize, m[p]) << 16) | (@as(usize, m[p + 1]) << 8) | m[p + 2];
    p += 3;
    try std.testing.expectEqualSlices(u8, expected_spki, m[p .. p + spki_len]);
    p += spki_len;
    const ext_len = (@as(usize, m[p]) << 8) | m[p + 1];
    try std.testing.expectEqual(@as(usize, 0), ext_len); // no per-cert extensions
    try std.testing.expectEqual(m.len, p + 2); // exactly one entry, nothing after
}

/// Scan an EncryptedExtensions handshake message (`ee_bytes`, type(1)+len(3) then
/// the u16-prefixed extensions vector) for an extension of `ext_type`.
fn eeHasExtension(ee_bytes: []const u8, ext_type: u16) bool {
    if (ee_bytes.len < 6) return false;
    var it = tls_extension.Iterator.init(ee_bytes[4 + 2 ..]);
    while (it.next() catch return false) |ext| {
        if (ext.ext_type == ext_type) return true;
    }
    return false;
}

test "RFC 7250 × RFC 9345: co-enabled RPK wins, DC is suppressed, handshake completes under the leaf key" {
    // Composition regression: a server with BOTH enable_raw_public_key AND a
    // delegated_credential, facing a client that offers BOTH extensions. RPK is
    // committed on the wire (EncryptedExtensions echoes server_certificate_type),
    // so the Certificate is a bare leaf SPKI and CertificateVerify MUST sign with
    // the leaf key — never the DC key. A completed handshake proves it; before the
    // `activeDelegatedCredential` RPK guard, the server sent an RPK cert but a
    // DC-key CertVerify and the (fail-closed) client rejected it.
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const not_before: i64 = 1_704_067_200; // 2024-01-01
    const now: i64 = not_before + 3600;
    const leaf_kp = ecdsa_p256.KeyPair.generate(std.testing.io);
    var leaf_buf: [1024]u8 = undefined;
    const leaf_der = try x509_selfsign.buildSelfSignedEcdsaP256(&leaf_buf, .{
        .common_name = "rpk-dc.example",
        .not_before = not_before,
        .not_after = not_before + 365 * 24 * 60 * 60,
        .serial = &.{ 0x7d, 0x01 },
        .key_pair = leaf_kp,
        .dns_names = &.{"rpk-dc.example"},
        .delegation_usage = true,
        .key_usage_digital_signature = true,
    });

    // A distinct DC key — if the server wrongly signed CertVerify with THIS while
    // presenting an RPK (leaf-key) cert, the client would reject the signature.
    const dc_kp = ecdsa_p256.KeyPair.generate(std.testing.io);
    var spki_buf: [dc_test_p256_spki_prefix.len + ecdsa_p256.sec1_uncompressed_length]u8 = undefined;
    const dc_spki = dcTestP256Spki(&spki_buf, dc_kp);
    var dc_wire_buf: [512]u8 = undefined;
    const dc_wire = try dcTestMintWire(&dc_wire_buf, leaf_der, dc_spki, 86_400, .ecdsa_secp256r1_sha256, .{ .ecdsa_p256 = leaf_kp });

    var server = try Server.init(alloc, .{
        .cert_chain = &.{leaf_der},
        .ecdsa_p256_signing_key = leaf_kp,
        .enable_raw_public_key = true,
        .delegated_credential = .{ .wire = dc_wire, .private_key = .{ .ecdsa_p256 = dc_kp } },
    });
    defer server.deinit();

    // RPK has no chain, so no trust anchors (TOFU). The client offers BOTH.
    var client = try tls_client.Client.init(alloc, .{
        .server_name = "rpk-dc.example",
        .trust_anchors = &.{},
        .offer_raw_public_key = true,
        .now_unix_seconds = now,
    });
    defer client.deinit();
    client.offerDelegatedCredentials();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    // RPK won the negotiation on the server side.
    try std.testing.expect(server.server_cert_type_rpk);

    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expect(client.handshakeDone());
    // The client negotiated RawPublicKey and — crucially — no DC was presented,
    // so it never armed the DC-key path (CertVerify verified under the leaf key).
    try std.testing.expectEqual(tls_extension.CertificateType.raw_public_key, client.server_cert_type);
    try std.testing.expect(client.dc_verified_key == null);
    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());

    const s2c = try server.encrypt("rpk over dc");
    defer alloc.free(s2c);
    const got = try client.decrypt(s2c);
    defer alloc.free(got);
    try std.testing.expectEqualStrings("rpk over dc", got);
}

test "serverNameMatches: exact, case-insensitive, and single-label wildcard" {
    try std.testing.expect(serverNameMatches(&.{"a.test"}, "a.test"));
    try std.testing.expect(serverNameMatches(&.{"A.TEST"}, "a.test")); // case-insensitive
    try std.testing.expect(serverNameMatches(&.{ "x.test", "a.test" }, "a.test")); // later entry
    try std.testing.expect(!serverNameMatches(&.{"a.test"}, "b.test"));
    try std.testing.expect(!serverNameMatches(&.{}, "a.test")); // empty list never matches
    try std.testing.expect(!serverNameMatches(&.{""}, "a.test")); // empty pattern skipped
    // "*." matches exactly one left-most label.
    try std.testing.expect(serverNameMatches(&.{"*.a.com"}, "x.a.com"));
    try std.testing.expect(!serverNameMatches(&.{"*.a.com"}, "a.com")); // no label
    try std.testing.expect(!serverNameMatches(&.{"*.a.com"}, "x.y.a.com")); // two labels
    try std.testing.expect(!serverNameMatches(&.{"*.a.com"}, "xa.com")); // suffix boundary
}

/// Drive a full loopback handshake with the SNI-capable `cfg`, verify the leaf
/// against `server_name`/`trust`, round-trip app data, and return which
/// `sni_certs` index the server selected (null = default cert).
fn runSniHandshakeSelectedIndex(
    alloc: std.mem.Allocator,
    cfg: Config,
    server_name: []const u8,
    trust: []const []const u8,
) !?usize {
    const tls_client = @import("tls_client.zig");
    var server = try Server.init(alloc, cfg);
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = server_name, .trust_anchors = trust });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    if (!client.handshakeDone()) return error.TestUnexpectedResult;
    _ = try server.feed(cfin);
    if (!server.handshakeDone()) return error.TestUnexpectedResult;

    const s2c = try server.encrypt("sni ok");
    defer alloc.free(s2c);
    const got = try client.decrypt(s2c);
    defer alloc.free(got);
    try std.testing.expectEqualStrings("sni ok", got);
    return server.sni_cert;
}

test "GAP-K6 loopback: SNI selects the matching certificate among multiple" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp0 = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x90)));
    const kpA = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x91)));
    const kpB = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x92)));

    var buf0: [1024]u8 = undefined;
    var bufA: [1024]u8 = undefined;
    var bufB: [1024]u8 = undefined;
    const der0 = try x509_selfsign.buildSelfSigned(&buf0, .{ .common_name = "irc.test", .not_before = 1_704_067_200, .not_after = 4_102_444_800, .serial = &.{0x01}, .key_pair = kp0, .dns_names = &.{"irc.test"}, .is_ca = true });
    const derA = try x509_selfsign.buildSelfSigned(&bufA, .{ .common_name = "a.test", .not_before = 1_704_067_200, .not_after = 4_102_444_800, .serial = &.{0x02}, .key_pair = kpA, .dns_names = &.{"a.test"}, .is_ca = true });
    const derB = try x509_selfsign.buildSelfSigned(&bufB, .{ .common_name = "b.test", .not_before = 1_704_067_200, .not_after = 4_102_444_800, .serial = &.{0x03}, .key_pair = kpB, .dns_names = &.{"b.test"}, .is_ca = true });

    const sni_certs = [_]SniCert{
        .{ .server_names = &.{"a.test"}, .cert_chain = &.{derA}, .signing_key = kpA },
        .{ .server_names = &.{"b.test"}, .cert_chain = &.{derB}, .signing_key = kpB },
    };
    const cfg = Config{ .cert_chain = &.{der0}, .signing_key = kp0, .sni_certs = &sni_certs };

    // Each handshake only completes if the server presented the cert valid for the
    // client's server_name (SAN + trust anchor), so a green handshake *is* the
    // proof of correct selection; the returned index corroborates it.
    try std.testing.expectEqual(@as(?usize, 0), try runSniHandshakeSelectedIndex(alloc, cfg, "a.test", &.{derA}));
    try std.testing.expectEqual(@as(?usize, 1), try runSniHandshakeSelectedIndex(alloc, cfg, "b.test", &.{derB}));
    // Unmatched SNI falls back to the default cert.
    try std.testing.expectEqual(@as(?usize, null), try runSniHandshakeSelectedIndex(alloc, cfg, "irc.test", &.{der0}));
}

test "loopback: client rejects an expired server certificate when a clock is supplied" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x44)));
    var cert_buf: [1024]u8 = undefined;
    // Validity window entirely in 2024.
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200, // 2024-01-01
        .not_after = 1_706_745_600, // 2024-02-01
        .serial = &.{ 0x12, 0x34 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer server.deinit();
    // Client clock is in 2033 — well past not_after.
    var client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .trust_anchors = &.{der},
        .now_unix_seconds = 2_000_000_000,
    });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    try std.testing.expectError(error.Expired, client.feed(sflight));
}

test "loopback: post-handshake KeyUpdate rotates keys both directions" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x51)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x12, 0x34 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());

    // Server initiates a KeyUpdate and asks the client to update in return.
    const ku = try server.initiateKeyUpdate(true);
    defer alloc.free(ku);
    const consumed = try client.decrypt(ku); // rotates server->client recv keys
    defer alloc.free(consumed);
    try std.testing.expectEqual(@as(usize, 0), consumed.len);

    // Server->client data now flows under the rotated server send keys.
    const s2c = try server.encrypt("after server rekey");
    defer alloc.free(s2c);
    const got_c = try client.decrypt(s2c);
    defer alloc.free(got_c);
    try std.testing.expectEqualStrings("after server rekey", got_c);

    // The client queued its own KeyUpdate reply (because update was requested).
    const reply = (try client.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(reply);
    const consumed_s = try server.decrypt(reply); // rotates client->server recv keys
    defer alloc.free(consumed_s);
    try std.testing.expectEqual(@as(usize, 0), consumed_s.len);

    // Client->server data now flows under the rotated client send keys.
    const c2s = try client.encrypt("after client rekey");
    defer alloc.free(c2s);
    const got_s = try server.decrypt(c2s);
    defer alloc.free(got_s);
    try std.testing.expectEqualStrings("after client rekey", got_s);
}

test "mTLS: server requests + verifies a client cert and exposes its leaf DER" {
    try authenticatedMtlsRecordLimitProof(tls_record.record_size_limit_max, false);
}

test "TLS record limit: actual authenticated mTLS negotiates64 in both directions" {
    try authenticatedMtlsRecordLimitProof(64, false);
}

fn authenticatedMtlsRecordLimitProof(receive_limit: u16, wrong_key: bool) !void {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const sign = @import("sign.zig");
    const alloc = std.testing.allocator;

    // One seed yields both the std-Ed25519 cert key and the sign.KeyPair the
    // client signs CertificateVerify with — same public key, so the server's
    // SPKI-extracted key verifies the possession proof.
    const s_seed = @as([Ed25519.KeyPair.seed_length]u8, @splat(0x33));
    const c_seed = @as([Ed25519.KeyPair.seed_length]u8, @splat(0x44));
    const server_kp = try Ed25519.KeyPair.generateDeterministic(s_seed);
    const client_kp = try Ed25519.KeyPair.generateDeterministic(c_seed);
    const client_sign = try sign.KeyPair.fromSeed(c_seed);

    var server_cert_buf: [1024]u8 = undefined;
    const server_der = try x509_selfsign.buildSelfSigned(&server_cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x33, 0x01 },
        .key_pair = server_kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    var client_cert_buf: [1024]u8 = undefined;
    const client_der = try x509_selfsign.buildSelfSigned(&client_cert_buf, .{
        .common_name = "client.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x44, 0x01 },
        .key_pair = client_kp,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{server_der}, .signing_key = server_kp, .request_client_cert = true, .receive_record_size_limit = receive_limit });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{server_der}, .receive_record_size_limit = receive_limit });
    defer client.deinit();
    client.setClientCertForTest(client_der, if (wrong_key) try sign.KeyPair.fromSeed(@as([32]u8, @splat(0x45))) else client_sign);

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cflight = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cflight);
    try std.testing.expectEqual(@as(usize, receive_limit), client.peer_record_size_limit);
    try std.testing.expect(client.record_size_limit_negotiated);
    try expectProtectedRecordLimit(sflight, server.selected_suite.?.tagLen(), receive_limit);
    try expectProtectedRecordLimit(cflight, server.selected_suite.?.tagLen(), receive_limit);
    try std.testing.expect(client.handshakeDone());

    if (wrong_key) {
        try std.testing.expectError(error.BadHandshake, server.feed(cflight));
        try std.testing.expect(!server.handshakeDone());
        try std.testing.expect(server.clientCertDer() == null);
        return;
    }
    _ = try server.feed(cflight);
    try std.testing.expect(server.handshakeDone());

    // The verified client leaf is exactly what was presented (CertFP source).
    const presented = server.clientCertDer() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, client_der, presented);
}

test "mTLS: RFC 7250 client raw public key completes and exposes SPKI identity" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const sign = @import("sign.zig");
    const alloc = std.testing.allocator;

    const s_seed = @as([Ed25519.KeyPair.seed_length]u8, @splat(0x34));
    const c_seed = @as([Ed25519.KeyPair.seed_length]u8, @splat(0x45));
    const server_kp = try Ed25519.KeyPair.generateDeterministic(s_seed);
    const client_kp = try Ed25519.KeyPair.generateDeterministic(c_seed);
    const client_sign = try sign.KeyPair.fromSeed(c_seed);

    var server_cert_buf: [1024]u8 = undefined;
    const server_der = try x509_selfsign.buildSelfSigned(&server_cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x34, 0x01 },
        .key_pair = server_kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    var client_cert_buf: [1024]u8 = undefined;
    const client_der = try x509_selfsign.buildSelfSigned(&client_cert_buf, .{
        .common_name = "client.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x45, 0x01 },
        .key_pair = client_kp,
    });
    const client_spki = (try x509.parse(client_der)).spki_der;

    var server = try Server.init(alloc, .{
        .cert_chain = &.{server_der},
        .signing_key = server_kp,
        .request_client_cert = true,
        .enable_raw_public_key = true,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{server_der} });
    defer client.deinit();
    client.setClientRawPublicKeyForTest(client_spki, client_sign);

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cflight = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cflight);
    try std.testing.expect(client.handshakeDone());

    _ = try server.feed(cflight);
    try std.testing.expect(server.handshakeDone());
    try std.testing.expect(server.client_cert_type_rpk);

    const presented = server.clientCertDer() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, client_spki, presented);
}

test "mTLS: RFC 7250 client raw public key rejects X.509 certificate bytes" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const server_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x35)));
    const client_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x46)));

    var server_cert_buf: [1024]u8 = undefined;
    const server_der = try x509_selfsign.buildSelfSigned(&server_cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x35, 0x01 },
        .key_pair = server_kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    var client_cert_buf: [1024]u8 = undefined;
    const client_der = try x509_selfsign.buildSelfSigned(&client_cert_buf, .{
        .common_name = "client.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x46, 0x01 },
        .key_pair = client_kp,
    });

    var server = try Server.init(alloc, .{
        .cert_chain = &.{server_der},
        .signing_key = server_kp,
        .request_client_cert = true,
        .enable_raw_public_key = true,
    });
    defer server.deinit();
    server.client_cert_type_rpk = true;

    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(alloc);
    try body.append(alloc, 0); // certificate_request_context
    const entry_len = 3 + client_der.len + 2;
    try appendU24(alloc, &body, entry_len);
    try appendU24(alloc, &body, client_der.len);
    try body.appendSlice(alloc, client_der);
    try appendU16(alloc, &body, 0);

    try std.testing.expectError(error.BadHandshake, server.parseClientCertificate(body.items));
    try std.testing.expect(server.clientCertDer() == null);
}

test "mTLS: a declining client still completes with no client cert" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x55)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x55, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp, .request_client_cert = true });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();
    client.declineClientCertForTest(); // responds to CertificateRequest with an empty Certificate

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cflight = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cflight);
    _ = try server.feed(cflight);
    try std.testing.expect(server.handshakeDone());
    try std.testing.expect(server.clientCertDer() == null);
}

test "mTLS: CertificateRequest wire encoding is exact (RFC 8446 §4.3.2)" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x66)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x66, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp, .request_client_cert = true });
    defer server.deinit();

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(alloc);
    try server.writeCertificateRequest(&out);

    // certificate_request(13), u24 body length 17, then:
    //   0x00                empty certificate_request_context
    //   0x00 0x0e           extensions vector total length (14)
    //   0x00 0x0d 0x00 0x0a signature_algorithms(13), extension_data length 10
    //   0x00 0x08           supported_signature_algorithms list length (8)
    //   0x08 0x07           ed25519
    //   0x04 0x03           ecdsa_secp256r1_sha256
    //   0x05 0x03           ecdsa_secp384r1_sha384
    //   0x08 0x04           rsa_pss_rsae_sha256
    // Every length prefix must be internally consistent — a doubled extensions
    // length here is exactly what broke gnutls/openssl mTLS clients.
    const expected = [_]u8{
        0x0d, 0x00, 0x00, 0x11,
        0x00, 0x00, 0x0e, 0x00,
        0x0d, 0x00, 0x0a, 0x00,
        0x08, 0x08, 0x07, 0x04,
        0x03, 0x05, 0x03, 0x08,
        0x04,
    };
    try std.testing.expectEqualSlices(u8, &expected, out.items);
    try std.testing.expectError(error.BadState, Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .allow_mldsa_client_cert = true,
    }));
    server.config.allow_mldsa_client_cert = true;
    out.clearRetainingCapacity();
    try server.writeCertificateRequest(&out);
    const with_mldsa = [_]u8{
        0x0d, 0, 0, 0x17, 0, 0, 0x14, 0, 0x0d, 0, 0x10, 0, 0x0e,
        8,    7, 4, 3,    5, 3, 8,    4, 9,    5, 9,    4, 9,
        6,
    };
    try std.testing.expectEqualSlices(u8, &with_mldsa, out.items);
    try std.testing.expect(server.clientSignatureScheme() == null);
}

test "Wave 29: mTLS accepts P-384 client cert and multi-cert client chain, rejects malformed trailing chain" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;

    const server_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x29)));
    var server_cert_buf: [1024]u8 = undefined;
    const server_der = try x509_selfsign.buildSelfSigned(&server_cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x29, 0x01 },
        .key_pair = server_kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    const p384_kp = try EcdsaP384.KeyPair.generateDeterministic(@as([EcdsaP384.KeyPair.seed_length]u8, @splat(0x38)));
    var p384_cert_buf: [1024]u8 = undefined;
    const p384_der = try x509_selfsign.buildSelfSignedEcdsaP384(&p384_cert_buf, .{
        .common_name = "client-p384.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x29, 0x02 },
        .key_pair = p384_kp,
    });
    const ca_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x2a)));
    var ca_cert_buf: [1024]u8 = undefined;
    const ca_der = try x509_selfsign.buildSelfSigned(&ca_cert_buf, .{
        .common_name = "ca.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x29, 0x03 },
        .key_pair = ca_kp,
        .is_ca = true,
    });

    // 1. P-384 leaf parses cleanly and verifies valid CertificateVerify, rejecting tampered/wrong-scheme proofs.
    const leaf_key = try clientKeyFromCert(p384_der, false);
    try std.testing.expect(leaf_key == .ecdsa_p384);
    var srv_ok = try Server.init(alloc, .{ .cert_chain = &.{server_der}, .signing_key = server_kp, .request_client_cert = true });
    defer srv_ok.deinit();
    srv_ok.selected_suite = .tls_aes_256_gcm_sha384;
    try srv_ok.appendTranscript("wave29-transcript");

    var chain_body: std.ArrayList(u8) = .empty;
    defer chain_body.deinit(alloc);
    try chain_body.append(alloc, 0);
    const two_entry_len = (3 + p384_der.len + 2) + (3 + ca_der.len + 2);
    try appendU24(alloc, &chain_body, two_entry_len);
    try appendU24(alloc, &chain_body, p384_der.len);
    try chain_body.appendSlice(alloc, p384_der);
    try appendU16(alloc, &chain_body, 0);
    try appendU24(alloc, &chain_body, ca_der.len);
    try chain_body.appendSlice(alloc, ca_der);
    try appendU16(alloc, &chain_body, 0);

    try srv_ok.parseClientCertificate(chain_body.items);
    try std.testing.expectEqualSlices(u8, p384_der, srv_ok.client_cert_der.?);
    try std.testing.expect(srv_ok.clientCertDer() == null); // hidden until handshakeDone()

    var th: [max_hash_len]u8 = undefined;
    const th_len = srv_ok.transcriptHash(&th);
    var in_buf: [cert_verify_input_max]u8 = undefined;
    const input = buildCertVerifyInput(&in_buf, client_certificate_verify_context, th[0..th_len]);
    const sig = try p384_kp.sign(input, null);
    var sig_der_buf: [EcdsaP384.Signature.der_encoded_length_max]u8 = undefined;
    const sig_der = sig.toDer(&sig_der_buf);

    var cv_body: std.ArrayList(u8) = .empty;
    defer cv_body.deinit(alloc);
    try appendU16(alloc, &cv_body, @backingInt(tls_signature_scheme.SignatureScheme.ecdsa_secp384r1_sha384));
    try appendU16(alloc, &cv_body, @intCast(sig_der.len));
    try cv_body.appendSlice(alloc, sig_der);
    try srv_ok.verifyClientCertificateVerify(cv_body.items);
    try std.testing.expectEqualSlices(u8, p384_der, srv_ok.client_cert_der.?);

    // Wrong scheme fails and clears client_cert_der.
    std.mem.writeInt(u16, cv_body.items[0..2], @backingInt(tls_signature_scheme.SignatureScheme.ecdsa_secp256r1_sha256), .big);
    try std.testing.expectError(error.BadHandshake, srv_ok.verifyClientCertificateVerify(cv_body.items));
    try std.testing.expect(srv_ok.client_cert_der == null);

    // Tampered signature fails and clears client_cert_der.
    try srv_ok.parseClientCertificate(chain_body.items);
    std.mem.writeInt(u16, cv_body.items[0..2], @backingInt(tls_signature_scheme.SignatureScheme.ecdsa_secp384r1_sha384), .big);
    cv_body.items[cv_body.items.len - 1] ^= 0xff;
    try std.testing.expectError(error.BadHandshake, srv_ok.verifyClientCertificateVerify(cv_body.items));
    try std.testing.expect(srv_ok.client_cert_der == null);

    // 2. Malformed trailing cert DER is rejected.
    var bad_tail: std.ArrayList(u8) = .empty;
    defer bad_tail.deinit(alloc);
    try bad_tail.append(alloc, 0);
    const bad_entry_len = (3 + p384_der.len + 2) + (3 + 4 + 2);
    try appendU24(alloc, &bad_tail, bad_entry_len);
    try appendU24(alloc, &bad_tail, p384_der.len);
    try bad_tail.appendSlice(alloc, p384_der);
    try appendU16(alloc, &bad_tail, 0);
    try appendU24(alloc, &bad_tail, 4);
    try bad_tail.appendSlice(alloc, &.{ 0xde, 0xad, 0xbe, 0xef });
    try appendU16(alloc, &bad_tail, 0);
    try std.testing.expectError(error.BadHandshake, srv_ok.parseClientCertificate(bad_tail.items));

    // 3. Truncated trailing entry and trailing garbage outside list are rejected.
    try std.testing.expectError(error.BadHandshake, srv_ok.parseClientCertificate(chain_body.items[0 .. chain_body.items.len - 5]));
    var trailing: std.ArrayList(u8) = .empty;
    defer trailing.deinit(alloc);
    try trailing.appendSlice(alloc, chain_body.items);
    try trailing.append(alloc, 0);
    try std.testing.expectError(error.BadHandshake, srv_ok.parseClientCertificate(trailing.items));

    // 4. More than 8 certificates in a client chain is rejected.
    var big_chain: std.ArrayList(u8) = .empty;
    defer big_chain.deinit(alloc);
    try big_chain.append(alloc, 0);
    const nine_len = 9 * (3 + ca_der.len + 2);
    try appendU24(alloc, &big_chain, nine_len);
    for (0..9) |_| {
        try appendU24(alloc, &big_chain, ca_der.len);
        try big_chain.appendSlice(alloc, ca_der);
        try appendU16(alloc, &big_chain, 0);
    }
    try std.testing.expectError(error.BadHandshake, srv_ok.parseClientCertificate(big_chain.items));

    // 5. Two entries under RawPublicKey mode are rejected (RFC 7250 §3).
    srv_ok.client_cert_type_rpk = true;
    try std.testing.expectError(error.BadHandshake, srv_ok.parseClientCertificate(chain_body.items));
}

test "clientKeyFromCert parses an RSA-2048 leaf SPKI into modulus/exponent" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const rsa_key = rsaTestPrivateKey();
    var cert_buf: [2048]u8 = undefined;
    const der = try x509_selfsign.buildSelfSignedRsa(&cert_buf, .{
        .common_name = "client.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x10, 0x01 },
        .public_modulus = rsa_key.n,
        .public_exponent = rsa_key.e,
        .private_key = rsa_key,
        .dns_names = &.{"client.test"},
        .is_ca = false,
    });
    const key = try clientKeyFromCert(der, false);
    try std.testing.expect(key == .rsa);
    // n/e must round-trip the DER INTEGER encoding exactly (the leading 0x00 DER
    // adds for a set MSB is stripped back off by rsaUnsignedInt).
    try std.testing.expectEqualSlices(u8, rsa_key.n, key.rsa.n);
    try std.testing.expectEqualSlices(u8, rsa_key.e, key.rsa.e);
}

test "mTLS: ECDSA P-256 client cert completes and exposes leaf + CertFP" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const certfp = @import("../proto/certfp.zig");
    const alloc = std.testing.allocator;

    const server_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x77)));
    const client_kp = ecdsa_p256.KeyPair.generate(std.testing.io);

    var server_cert_buf: [1024]u8 = undefined;
    const server_der = try x509_selfsign.buildSelfSigned(&server_cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x77, 0x01 },
        .key_pair = server_kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    var client_cert_buf: [1024]u8 = undefined;
    const client_der = try x509_selfsign.buildSelfSignedEcdsaP256(&client_cert_buf, .{
        .common_name = "client.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x77, 0x02 },
        .key_pair = client_kp,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{server_der}, .signing_key = server_kp, .request_client_cert = true });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{server_der} });
    defer client.deinit();
    client.setClientCertEcdsaP256ForTest(client_der, client_kp);

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cflight = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cflight);
    try std.testing.expect(client.handshakeDone());

    _ = try server.feed(cflight);
    try std.testing.expect(server.handshakeDone());

    // The verified client leaf is exactly what was presented, and its CertFP
    // (lowercase-hex SHA-256 of the DER leaf) is what SASL EXTERNAL matches.
    const presented = server.clientCertDer() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, client_der, presented);
    var fp: certfp.Fingerprint = undefined;
    certfp.computeHex(presented, &fp);
    var expected_fp: certfp.Fingerprint = undefined;
    certfp.computeHex(client_der, &expected_fp);
    try std.testing.expectEqualSlices(u8, &expected_fp, &fp);

    // Application data flows both ways on the mutually-authenticated channel.
    const c2s = try client.encrypt("AUTHENTICATE EXTERNAL\r\n");
    defer alloc.free(c2s);
    const got = try server.decrypt(c2s);
    defer alloc.free(got);
    try std.testing.expectEqualStrings("AUTHENTICATE EXTERNAL\r\n", got);
}

test "mTLS: RSA client cert completes and exposes leaf + CertFP" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const certfp = @import("../proto/certfp.zig");
    const alloc = std.testing.allocator;

    const server_kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x78)));
    const client_rsa = rsaTestPrivateKey();

    var server_cert_buf: [1024]u8 = undefined;
    const server_der = try x509_selfsign.buildSelfSigned(&server_cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x78, 0x01 },
        .key_pair = server_kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    var client_cert_buf: [2048]u8 = undefined;
    const client_der = try x509_selfsign.buildSelfSignedRsa(&client_cert_buf, .{
        .common_name = "client.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x78, 0x02 },
        .public_modulus = client_rsa.n,
        .public_exponent = client_rsa.e,
        .private_key = client_rsa,
        .dns_names = &.{"client.test"},
        .is_ca = false,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{server_der}, .signing_key = server_kp, .request_client_cert = true });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{server_der} });
    defer client.deinit();
    client.setClientCertRsaForTest(client_der, client_rsa);

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cflight = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cflight);
    try std.testing.expect(client.handshakeDone());

    _ = try server.feed(cflight);
    try std.testing.expect(server.handshakeDone());

    const presented = server.clientCertDer() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, client_der, presented);
    var fp: certfp.Fingerprint = undefined;
    certfp.computeHex(presented, &fp);
    var expected_fp: certfp.Fingerprint = undefined;
    certfp.computeHex(client_der, &expected_fp);
    try std.testing.expectEqualSlices(u8, &expected_fp, &fp);

    const c2s = try client.encrypt("AUTHENTICATE EXTERNAL\r\n");
    defer alloc.free(c2s);
    const got = try server.decrypt(c2s);
    defer alloc.free(got);
    try std.testing.expectEqualStrings("AUTHENTICATE EXTERNAL\r\n", got);
}

test {
    std.testing.refAllDecls(@This());
    std.testing.refAllDecls(tls_local_issuer);
}

// Real-client interop: drive a gnutls-cli TLS 1.3 handshake against the
// in-repo server with an RSA-2048 leaf over a loopback socket.
//
// gnutls is the strictest mainstream verifier of the RSA-PSS
// CertificateVerify (nettle enforces salt_len == hash_len and the exact EM
// layout; openssl's verify is lenient about salt length). This is exactly the
// client class that exposed the production ReleaseFast mulAddWord
// inline-asm earlyclobber bug (see rsa_verify.zig): optimized builds emitted
// garbage RSA signatures and gnutls failed the handshake with
// "Public key signature verification has failed" while Debug tests stayed
// green. Run the suite with `-Doptimize=ReleaseFast` to exercise that
// historical failure mode end to end.
//
// Returns true when the handshake completed on both ends; errors with
// SkipZigTest when gnutls-cli (or socket plumbing) is unavailable so the
// suite stays green in minimal environments.
fn gnutlsRsaLeafHandshake(priority: ?[]const u8, verbose: bool) !bool {
    return gnutlsRsaLeafHandshakeWithPath(std.testing.io, std.testing.environ.getPosix("PATH") orelse std.Io.Threaded.default_PATH, priority, verbose);
}

// Test-only optional-tool lookup. Match the pinned process backend's PATH
// default/tokenization, but discover absence before spawn: that backend can
// leak a child and its stdio pipes when exec reports ENOENT after fork.
fn openOptionalInteropExecutable(io: std.Io, search_path: []const u8, name: []const u8) !std.Io.File {
    var paths = std.mem.tokenizeScalar(u8, search_path, ':');
    var path_buf: [std.posix.PATH_MAX]u8 = undefined;
    while (paths.next()) |path| {
        const candidate = std.fmt.bufPrint(&path_buf, "{s}/{s}", .{ path, name }) catch continue;
        // O_PATH pins metadata without blocking on a FIFO or opening a device.
        const file = std.Io.Dir.cwd().openFile(io, candidate, .{ .path_only = true }) catch continue;
        var retained = false;
        defer if (!retained) file.close(io);
        const stat = file.stat(io) catch continue;
        if (stat.kind != .file) continue;
        // Check the retained inode rather than the replaceable PATH entry.
        // This helper and the real-client interop are Linux-only tests.
        var fd_path_buf: [64]u8 = undefined;
        const fd_path = try std.fmt.bufPrint(&fd_path_buf, "/proc/self/fd/{d}", .{file.handle});
        std.Io.Dir.cwd().access(io, fd_path, .{ .execute = true }) catch continue;
        retained = true;
        return file;
    }
    return error.SkipZigTest;
}

fn gnutlsRsaLeafHandshakeWithPath(io: std.Io, search_path: []const u8, priority: ?[]const u8, verbose: bool) !bool {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const linux = std.os.linux;
    const posix = std.posix;
    const alloc = std.testing.allocator;
    // Do this before certificate generation, sockets, or process allocation.
    const executable = try openOptionalInteropExecutable(io, search_path, "gnutls-cli");
    defer executable.close(io);

    const rsa_key = rsaTestPrivateKey();
    var cert_buf: [2048]u8 = undefined;
    const der = try x509_selfsign.buildSelfSignedRsa(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x52, 0x13 },
        .public_modulus = rsa_key.n,
        .public_exponent = rsa_key.e,
        .private_key = rsa_key,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .rsa_signing_key = rsa_key });
    defer server.deinit();

    // Listening socket on 127.0.0.1:ephemeral.
    const lfd_rc = linux.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, linux.IPPROTO.TCP);
    if (posix.errno(lfd_rc) != .SUCCESS) return error.SkipZigTest;
    const lfd: linux.fd_t = @intCast(lfd_rc);
    defer _ = linux.close(lfd);
    var addr = posix.sockaddr.in{
        .port = 0,
        .addr = @bitCast([4]u8{ 127, 0, 0, 1 }),
    };
    if (posix.errno(linux.bind(lfd, @ptrCast(&addr), @sizeOf(posix.sockaddr.in))) != .SUCCESS) return error.SkipZigTest;
    if (posix.errno(linux.listen(lfd, 1)) != .SUCCESS) return error.SkipZigTest;
    var got_addr: posix.sockaddr.in = undefined;
    var got_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);
    if (posix.errno(linux.getsockname(lfd, @ptrCast(&got_addr), &got_len)) != .SUCCESS) return error.SkipZigTest;
    const port = std.mem.bigToNative(u16, got_addr.port);

    var port_buf: [8]u8 = undefined;
    const port_str = std.fmt.bufPrint(&port_buf, "{d}", .{port}) catch unreachable;

    var argv_buf: [8][]const u8 = undefined;
    var argc: usize = 0;
    argv_buf[argc] = "gnutls-cli";
    argc += 1;
    argv_buf[argc] = "--insecure";
    argc += 1;
    if (priority) |p| {
        argv_buf[argc] = "--priority";
        argc += 1;
        argv_buf[argc] = p;
        argc += 1;
    }
    argv_buf[argc] = "-p";
    argc += 1;
    argv_buf[argc] = port_str;
    argc += 1;
    argv_buf[argc] = "127.0.0.1";
    argc += 1;

    var child = std.process.spawn(io, .{
        // Pin the checked executable across unlink/rename of its PATH entry.
        // Other pre-exec failures remain subject to the pinned std backend;
        // this is not a general process-spawn repair or child-reaping shim.
        .exe = .{ .file = executable },
        .argv = argv_buf[0..argc],
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
    }) catch {
        // Optional client unavailable: skip silently. A stray stderr
        // line here would make `zig build test` print a spurious "failed command"
        // (see daemon/dlog.zig); the skip is already surfaced by the test runner.
        return error.SkipZigTest;
    };

    // Hang-proofing: every blocking socket/pipe operation below is gated on a
    // poll() with a deadline so a wedged client can never hang the suite.
    if (!pollReadable(lfd, 15_000)) {
        child.kill(io);
        return error.SkipZigTest;
    }
    const cfd_rc = linux.accept4(lfd, null, null, 0);
    if (posix.errno(cfd_rc) != .SUCCESS) {
        child.kill(io);
        return error.SkipZigTest;
    }
    const cfd: linux.fd_t = @intCast(cfd_rc);
    defer _ = linux.close(cfd);

    var buf: [16384]u8 = undefined;
    var rounds: usize = 0;
    while (rounds < 64) : (rounds += 1) {
        if (!pollReadable(cfd, 10_000)) break;
        const n_rc = linux.read(cfd, &buf, buf.len);
        if (posix.errno(n_rc) != .SUCCESS) break;
        const n: usize = @intCast(n_rc);
        if (n == 0) break;
        const res = server.feed(buf[0..n]) catch |err| {
            if (verbose) std.debug.print("gnutls interop: server.feed error {t}\n", .{err});
            break;
        };
        switch (res) {
            .bytes_to_send => |out| {
                defer alloc.free(out);
                var off: usize = 0;
                while (off < out.len) {
                    const w_rc = linux.write(cfd, out.ptr + off, out.len - off);
                    if (posix.errno(w_rc) != .SUCCESS) break;
                    off += @intCast(w_rc);
                }
            },
            .need_more => {},
        }
        if (server.handshakeDone()) break;
    }
    const done = server.handshakeDone();
    _ = linux.shutdown(cfd, linux.SHUT.RDWR);

    // Read child output BEFORE wait (wait closes the pipe files).
    var out_buf: [16384]u8 = undefined;
    const out_len = drainFd(if (child.stdout) |f| f.handle else null, &out_buf);
    var err_buf: [16384]u8 = undefined;
    const err_len = drainFd(if (child.stderr) |f| f.handle else null, &err_buf);
    const term = child.wait(io) catch return error.SkipZigTest;

    // Success = both sides finished the handshake. gnutls-cli's exit code is
    // deliberately not part of the criterion: tearing the TCP stream down
    // without a close_notify makes it exit 1 ("non-properly terminated") even
    // after a fully successful handshake.
    const ok = done and std.mem.indexOf(u8, out_buf[0..out_len], "Handshake was completed") != null;
    if (verbose or !ok) {
        std.debug.print(
            "gnutls interop: handshakeDone={} term={any}\n--- gnutls stdout ---\n{s}\n--- gnutls stderr ---\n{s}\n",
            .{ done, term, out_buf[0..out_len], err_buf[0..err_len] },
        );
    }
    return ok;
}

/// poll() `fd` for readability with a millisecond deadline; false on timeout
/// or poll error. Keeps the gnutls interop test free of unbounded blocking.
fn pollReadable(fd: std.os.linux.fd_t, timeout_ms: i32) bool {
    const linux = std.os.linux;
    var fds = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
    const rc = linux.poll(&fds, 1, timeout_ms);
    if (std.posix.errno(rc) != .SUCCESS) return false;
    return rc == 1 and (fds[0].revents & (linux.POLL.IN | linux.POLL.HUP)) != 0;
}

/// Read everything currently available from `fd` (bounded by `buf` and a poll
/// deadline per read); returns the number of bytes captured.
fn drainFd(fd_opt: ?std.os.linux.fd_t, buf: []u8) usize {
    const linux = std.os.linux;
    const fd = fd_opt orelse return 0;
    var len: usize = 0;
    while (len < buf.len) {
        if (!pollReadable(fd, 10_000)) break;
        const rc = linux.read(fd, buf[len..].ptr, buf.len - len);
        if (std.posix.errno(rc) != .SUCCESS) break;
        const n: usize = @intCast(rc);
        if (n == 0) break;
        len += n;
    }
    return len;
}

const InteropSpawnWitness = struct {
    threadlocal var calls: usize = 0;
    threadlocal var unpinned_opens: usize = 0;

    fn open(userdata: ?*anyopaque, dir: std.Io.Dir, path: []const u8, options: std.Io.Dir.OpenFileOptions) std.Io.File.OpenError!std.Io.File {
        // Bound the FIFO negative control even if the helper regresses: never
        // delegate a potentially blocking open, and fail the witness assertion.
        if (!options.path_only) {
            unpinned_opens += 1;
            return error.Unexpected;
        }
        return std.testing.io.vtable.dirOpenFile(userdata, dir, path, options);
    }

    fn spawn(_: ?*anyopaque, _: std.process.SpawnOptions) std.process.SpawnError!std.process.Child {
        calls += 1;
        return error.Unexpected;
    }
};

test "gnutls-cli interop: unavailable executable skips before spawning" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.posix.PATH_MAX]u8 = undefined;
    const path = path_buf[0..try tmp.dir.realPath(io, &path_buf)];
    var vtable = io.vtable.*;
    vtable.processSpawn = InteropSpawnWitness.spawn;
    vtable.dirOpenFile = InteropSpawnWitness.open;
    const witnessed_io: std.Io = .{ .userdata = io.userdata, .vtable = &vtable };
    InteropSpawnWitness.calls = 0;
    InteropSpawnWitness.unpinned_opens = 0;
    try std.testing.expectError(error.SkipZigTest, gnutlsRsaLeafHandshakeWithPath(witnessed_io, path, null, false));
    // A present non-executable file and a directory must also be rejected
    // before the backend can allocate pipes or fork a child.
    {
        const file = try tmp.dir.createFile(io, "gnutls-cli", .{});
        defer file.close(io);
        try file.setPermissions(io, .fromMode(0o600));
    }
    try std.testing.expectError(error.SkipZigTest, gnutlsRsaLeafHandshakeWithPath(witnessed_io, path, null, false));
    try tmp.dir.deleteFile(io, "gnutls-cli");
    try tmp.dir.createDir(io, "gnutls-cli", .default_dir);
    try std.testing.expectError(error.SkipZigTest, gnutlsRsaLeafHandshakeWithPath(witnessed_io, path, null, false));
    try tmp.dir.deleteDir(io, "gnutls-cli");
    const linux = std.os.linux;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mknodat(tmp.dir.handle, "gnutls-cli", linux.S.IFIFO | 0o600, 0)));
    try std.testing.expectError(error.SkipZigTest, gnutlsRsaLeafHandshakeWithPath(witnessed_io, path, null, false));
    // Empty PATH components are ignored by the pinned backend, not '.' searches.
    try std.testing.expectError(error.SkipZigTest, gnutlsRsaLeafHandshakeWithPath(witnessed_io, "::", null, false));
    try std.testing.expectEqual(@as(usize, 0), InteropSpawnWitness.calls);
    try std.testing.expectEqual(@as(usize, 0), InteropSpawnWitness.unpinned_opens);
}

test "gnutls-cli interop: checked executable remains pinned after PATH entry removal" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = std.testing.io;
    // Use a real native executable with a bounded successful exit. No shell
    // interpreter or optional GnuTLS installation is needed for this control.
    const native = try openOptionalInteropExecutable(io, std.Io.Threaded.default_PATH, "true");
    defer native.close(io);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var native_path_buf: [64]u8 = undefined;
    const native_path = try std.fmt.bufPrint(&native_path_buf, "/proc/self/fd/{d}", .{native.handle});
    try tmp.dir.symLink(io, native_path, "gnutls-cli", .{});
    var path_buf: [std.posix.PATH_MAX]u8 = undefined;
    const path = path_buf[0..try tmp.dir.realPath(io, &path_buf)];
    const executable = try openOptionalInteropExecutable(io, path, "gnutls-cli");
    defer executable.close(io);
    try tmp.dir.deleteFile(io, "gnutls-cli");
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "gnutls-cli", .{}));
    var child = try std.process.spawn(io, .{
        .exe = .{ .file = executable },
        // Some hosts implement true as a multicall binary selected by argv[0].
        .argv = &.{"true"},
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    errdefer child.kill(io);
    const term = try child.wait(io);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, term);
}

test "gnutls-cli interop: RSA-2048 leaf TLS 1.3 handshake (CertificateVerify accepted)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    // Default priority covers the common path; the PSS-only signature policy
    // forces gnutls to require rsa_pss_rsae_sha256 for the CertificateVerify.
    try std.testing.expect(try gnutlsRsaLeafHandshake(null, false));
    try std.testing.expect(try gnutlsRsaLeafHandshake("NORMAL:-SIGN-ALL:+SIGN-RSA-PSS-RSAE-SHA256", false));
}

// ---------------------------------------------------------------------------
// Adversarial corpus (`zig build test-exploit`).
//
// The TLS server is the first code an unauthenticated network peer reaches, so
// every hostile framing shape it can be fed gets a pinned fail-closed test here.
// ---------------------------------------------------------------------------

/// Minimal self-signed leaf + key for driving a real `Server` in the tests
/// below. `cert_buf` must outlive the returned DER.
fn exploitServerFixture(cert_buf: []u8, seed: u8) !struct { der: []const u8, kp: Ed25519.KeyPair } {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(seed)));
    const der = try x509_selfsign.buildSelfSigned(cert_buf, .{
        .common_name = "exploit.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{0x11},
        .key_pair = kp,
        .dns_names = &.{"exploit.test"},
    });
    return .{ .der = der, .kp = kp };
}

/// Hand-frame one plaintext record: [type][0x0303][len16][body].
fn exploitPlainRecord(out: []u8, typ: u8, body: []const u8) []const u8 {
    out[0] = typ;
    std.mem.writeInt(u16, out[1..3], 0x0303, .big);
    std.mem.writeInt(u16, out[3..5], @intCast(body.len), .big);
    @memcpy(out[5..][0..body.len], body);
    return out[0 .. 5 + body.len];
}

test "exploit: an unknown record content type is rejected instead of buffered forever" {
    // `completePlainRecord` used to return null for an unrecognized outer content
    // type, which `feed` cannot distinguish from "incomplete record". Nothing was
    // consumed, so a peer streaming type-0xFF records grew `recv_buf` without
    // bound while the connection neither advanced nor failed — an unauthenticated
    // pre-handshake memory-exhaustion channel. RFC 8446 §5 requires terminating.
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try exploitServerFixture(&cert_buf, 0x40);

    for ([_]u8{ 0, 1, 19, 24, 99, 0xFF }) |bad_type| {
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
        defer server.deinit();
        var rec_buf: [64]u8 = undefined;
        const rec = exploitPlainRecord(&rec_buf, bad_type, "payload");
        try std.testing.expectError(error.BadRecord, server.feed(rec));
        // The offending bytes are still buffered — the framer errors before it
        // consumes them. What makes that safe is that the error is fatal and the
        // caller drops the connection, not that the buffer was drained; the bug
        // was returning a *retryable* null, which let the peer keep appending.
        try std.testing.expect(!server.handshakeDone());
    }
}

test "exploit: a record declaring more than 2^14+256 is rejected at the framing layer" {
    // The wire length field is a u16, so a peer can declare 0xFFFF. RFC 8446 §5.2
    // caps TLSCiphertext.length at 2^14+256; without the cap we would hold ~64 KiB
    // per connection waiting to complete a record we are guaranteed to reject.
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try exploitServerFixture(&cert_buf, 0x41);
    var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
    defer server.deinit();

    // Only the 5-byte header is sent; the oversize declaration alone must fail.
    const header = [_]u8{ 22, 0x03, 0x03, 0xFF, 0xFF };
    try std.testing.expectError(error.RecordOverflow, server.feed(&header));
}

test "exploit: a change_cipher_spec flood cannot hold a pre-handshake connection open" {
    // RFC 8446 middlebox-compatibility CCS records are dropped by the receiver.
    // Unbounded, that is a keep-alive channel an unauthenticated peer controls:
    // the state machine stays alive, never advances, and never errors.
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try exploitServerFixture(&cert_buf, 0x42);
    var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
    defer server.deinit();

    var rec_buf: [16]u8 = undefined;
    const ccs = exploitPlainRecord(&rec_buf, 20, &.{0x01});

    // Up to the cap each CCS is absorbed and we simply want more bytes.
    var sent: usize = 0;
    while (sent < tls_record.max_change_cipher_spec_records) : (sent += 1) {
        try std.testing.expectEqual(FeedResult.need_more, try server.feed(ccs));
    }
    // One past the cap fails closed.
    try std.testing.expectError(error.BadRecord, server.feed(ccs));
}

test "exploit: a change_cipher_spec with an illegal body is rejected" {
    // RFC 8446 §5: the only droppable CCS is the single byte 0x01. Any other
    // value MUST abort. Without the check a CCS is a free, arbitrary-length
    // channel the receiver parses and discards without ever inspecting it.
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try exploitServerFixture(&cert_buf, 0x43);

    var big_body: [512]u8 = @splat(0x01);
    const cases: []const []const u8 = &.{
        &.{}, // empty
        &.{0x00}, // wrong value
        &.{0x02},
        &.{0xFF},
        &.{ 0x01, 0x01 }, // right value, wrong length
        &big_body, // bulk payload smuggled in a droppable record
    };
    for (cases) |body| {
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
        defer server.deinit();
        var rec_buf: [1024]u8 = undefined;
        const rec = exploitPlainRecord(&rec_buf, 20, body);
        try std.testing.expectError(error.BadRecord, server.feed(rec));
    }
}

test "exploit: a legitimate CCS-prefixed handshake still completes (no regression)" {
    // The hardening above must not break middlebox-compatibility mode, which is
    // the whole reason these records are tolerated at all.
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try exploitServerFixture(&cert_buf, 0x44);
    var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
    defer server.deinit();
    const tls_client = @import("tls_client.zig");
    var client = try tls_client.Client.init(alloc, .{ .server_name = "exploit.test", .trust_anchors = &.{fx.der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);

    // One CCS ahead of the ClientHello, exactly as a compatibility-mode peer sends.
    var rec_buf: [16]u8 = undefined;
    const ccs = exploitPlainRecord(&rec_buf, 20, &.{0x01});
    var wire = try alloc.alloc(u8, ccs.len + ch.len);
    defer alloc.free(wire);
    @memcpy(wire[0..ccs.len], ccs);
    @memcpy(wire[ccs.len..], ch);

    const flight = switch (try server.feed(wire)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(flight);
    try std.testing.expect(flight.len > 0);
}

test "exploit: a truncated ClientHello never completes and never traps" {
    // Every prefix of a real ClientHello must leave the server asking for more
    // bytes (or failing closed) — never reading past the buffer, never asserting.
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try exploitServerFixture(&cert_buf, 0x45);
    const tls_client = @import("tls_client.zig");
    var client = try tls_client.Client.init(alloc, .{ .server_name = "exploit.test", .trust_anchors = &.{fx.der} });
    defer client.deinit();
    const ch = try client.start();
    defer alloc.free(ch);

    var cut: usize = 1;
    while (cut < ch.len) : (cut += 7) {
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
        defer server.deinit();
        // No prefix of a well-formed ClientHello may error: the outer type is 22
        // and the declared length is under the cap, so every cut is a genuine
        // partial read. Swallowing an error here would hide exactly the
        // regression the framing change could introduce.
        const res = try server.feed(ch[0..cut]);
        try std.testing.expectEqual(FeedResult.need_more, res);
    }
}

test "exploit: a plaintext handshake record where an encrypted one is required is rejected" {
    // After the server flight the client's remaining messages are protected. A
    // peer replaying an UNENCRYPTED handshake record at that point must not be
    // routed into the handshake parser, or the Finished check could be bypassed.
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try exploitServerFixture(&cert_buf, 0x46);
    var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
    defer server.deinit();
    const tls_client = @import("tls_client.zig");
    var client = try tls_client.Client.init(alloc, .{ .server_name = "exploit.test", .trust_anchors = &.{fx.der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const flight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    alloc.free(flight);
    try std.testing.expectEqual(State.wait_client_finished, server.state);

    // A bare plaintext handshake record carrying a forged Finished.
    var rec_buf: [64]u8 = undefined;
    const forged = [_]u8{ 20, 0, 0, 4, 0xAA, 0xBB, 0xCC, 0xDD }; // Finished, 4-byte body
    const rec = exploitPlainRecord(&rec_buf, 22, &forged);
    try std.testing.expectError(error.BadRecord, server.feed(rec));
    try std.testing.expect(!server.handshakeDone());
}

fn gapK10CheckEarlyAdmission(
    alloc: std.mem.Allocator,
    der: []const u8,
    kp: Ed25519.KeyPair,
    ticket_key: tls_resumption.TicketKey,
    stored: []const u8,
    early: []const u8,
    now: ?i64,
    expect_resumed: bool,
    expect_first_early: bool,
    explicit_guard: bool,
) !void {
    const tls_client = @import("tls_client.zig");
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();
    try client.setSessionTicket(stored, 0);
    try client.setEarlyData(early);
    const flight = try client.start();
    defer alloc.free(flight);

    var guard = tls_resumption.ReplayGuard{};
    var first = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .ticket_key = ticket_key,
        .max_early_data_size = 4096,
        .now_unix_seconds = now,
        .replay_guard = if (explicit_guard) &guard else null,
    });
    defer first.deinit();
    const first_out = switch (try first.feed(flight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(first_out);
    try std.testing.expectEqual(expect_resumed, first.acceptedSessionTicket());
    try std.testing.expectEqual(expect_first_early, first.earlyDataAccepted());
    const early_bytes = try first.takeEarlyData();
    defer if (early_bytes) |bytes| alloc.free(bytes);
    if (expect_first_early) {
        try std.testing.expectEqualStrings(early, early_bytes.?);
    } else {
        try std.testing.expect(early_bytes == null);
        try std.testing.expectEqual(@as(usize, 0), guard.next);
    }

    var second = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .ticket_key = ticket_key,
        .max_early_data_size = 4096,
        .now_unix_seconds = now,
        .replay_guard = if (explicit_guard) &guard else null,
    });
    defer second.deinit();
    const second_out = switch (try second.feed(flight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(second_out);
    try std.testing.expectEqual(expect_resumed, second.acceptedSessionTicket());
    try std.testing.expect(!second.earlyDataAccepted());
    try std.testing.expect((try second.takeEarlyData()) == null);
    if (!expect_first_early) try std.testing.expectEqual(@as(usize, 0), guard.next);

    const fin = switch (try client.feed(second_out)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(fin);
    try std.testing.expectEqual(@as(?bool, false), client.earlyDataAccepted());
    try std.testing.expect(client.handshakeDone());
    _ = try second.feed(fin);
    try std.testing.expect(second.handshakeDone());
    const app = try client.encrypt("safe fallback");
    defer alloc.free(app);
    const got = try second.decrypt(app);
    defer alloc.free(got);
    try std.testing.expectEqualStrings("safe fallback", got);
}

test "GAP-K10 a second 0-RTT flight is rejected without a ReplayGuard" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x7a)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x7a, 0x10 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });

    // No clock and no ReplayGuard. The minted ticket's issue time is 0.
    var server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .enable_session_tickets = true,
        .max_early_data_size = 4096,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();
    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    _ = try server.feed(cfin);
    const ticket_key = server.ticketKey();
    const ticket_record = (try server.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(ticket_record);
    try std.testing.expectEqual(tls_client.AppRead.control, try client.decryptApp(ticket_record));
    const stored = client.takeSessionTicket() orelse return error.TestUnexpectedResult;
    defer alloc.free(stored);

    // Missing issue time refuses early data even with an explicit replay guard.
    // Configuring a clock also rejects PSK per the sealed-lifetime policy.
    try gapK10CheckEarlyAdmission(alloc, der, kp, ticket_key, stored, "GET /early", null, true, false, true);
    try gapK10CheckEarlyAdmission(alloc, der, kp, ticket_key, stored, "GET /early", 1_704_067_200, false, false, true);

    // Legacy ticket: missing age_add and sealed lifetime cannot authorize 0-RTT.
    // An explicit guard must not turn missing freshness proof into acceptance.
    const decoded = try tls_resumption.decodeStoredSession(stored);
    const nonce: [ChaCha20Poly1305.nonce_length]u8 = @splat(0x7a);
    const v2 = try tls_resumption.sealLegacyV2(alloc, ticket_key, nonce, decoded.suite, decoded.psk, "n", 1_704_067_200_000, 4096);
    defer alloc.free(v2);
    const legacy = try tls_resumption.encodeStoredSession(alloc, .{
        .peer_record_size_limit = 16385,
        .suite = decoded.suite,
        .ticket_lifetime = decoded.ticket_lifetime,
        .ticket_age_add = 0,
        .ticket = v2,
        .psk = decoded.psk,
        .max_early_data_size = 4096,
    });
    defer alloc.free(legacy);
    try gapK10CheckEarlyAdmission(alloc, der, kp, ticket_key, legacy, "GET /legacy", null, true, false, true);
    try gapK10CheckEarlyAdmission(alloc, der, kp, ticket_key, legacy, "GET /legacy", 1_704_067_200, false, false, true);

    // Mint a ticket carrying every required freshness field.
    const now: i64 = 1_700_000_000;
    var timed = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .enable_session_tickets = true,
        .max_early_data_size = 4096,
        .now_unix_seconds = now,
    });
    defer timed.deinit();
    var timed_client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer timed_client.deinit();
    const tch = try timed_client.start();
    defer alloc.free(tch);
    const tflight = switch (try timed.feed(tch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(tflight);
    const tfin = switch (try timed_client.feed(tflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(tfin);
    _ = try timed.feed(tfin);
    const timed_key = timed.ticketKey();
    const timed_record = (try timed.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(timed_record);
    try std.testing.expectEqual(tls_client.AppRead.control, try timed_client.decryptApp(timed_record));
    const timed_stored = timed_client.takeSessionTicket() orelse return error.TestUnexpectedResult;
    defer alloc.free(timed_stored);

    // A valid timed ticket is accepted once by the built-in process guard,
    // then the byte-identical replay completes safely at 1-RTT.
    try gapK10CheckEarlyAdmission(alloc, der, kp, timed_key, timed_stored, "GET /timed", now, true, true, false);
    // With no clock, even that valid ticket and an explicit guard refuse early data.
    try gapK10CheckEarlyAdmission(alloc, der, kp, timed_key, timed_stored, "GET /untimed", null, true, false, true);

    // An unexpired ticket still completes an ordinary 1-RTT resumption.
    var resume_server = try Server.init(alloc, .{
        .cert_chain = &.{der},
        .signing_key = kp,
        .ticket_key = timed_key,
        .now_unix_seconds = now + 30,
    });
    defer resume_server.deinit();
    var resume_client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer resume_client.deinit();
    try resume_client.setSessionTicket(timed_stored, 30_000);
    const rch = try resume_client.start();
    defer alloc.free(rch);
    const rflight = switch (try resume_server.feed(rch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(rflight);
    try std.testing.expect(resume_server.acceptedSessionTicket());
    try std.testing.expect(!resume_server.earlyDataAccepted());
    const rfin = switch (try resume_client.feed(rflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(rfin);
    _ = try resume_server.feed(rfin);
    try std.testing.expect(resume_server.handshakeDone());
    try std.testing.expect(resume_client.handshakeDone());

    std.debug.print("GAP-K10 branch=a second 0-RTT flight is rejected without a ReplayGuard\n", .{});
}

test "GAP-K13 an application record after the last sequence fails closed" {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x13)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x13, 0x13 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der} });
    defer client.deinit();

    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    _ = try server.feed(cfin);
    try std.testing.expect(server.handshakeDone());
    try std.testing.expect(client.handshakeDone());

    const last = std.math.maxInt(u64);
    const s2c = try server.encrypt("nonce-zero");
    defer alloc.free(s2c);
    const got_c = try client.decrypt(s2c);
    defer alloc.free(got_c);
    try std.testing.expectEqualStrings("nonce-zero", got_c);

    const c2s = try client.encrypt("nonce-zero-c");
    defer alloc.free(c2s);
    const got_s = try server.decrypt(c2s);
    defer alloc.free(got_s);
    try std.testing.expectEqualStrings("nonce-zero-c", got_s);

    server.app_write_seq = last;
    try std.testing.expectError(error.SequenceExhausted, server.encrypt("wrap"));
    try std.testing.expectEqual(last, server.app_write_seq);
    try std.testing.expectError(error.SequenceExhausted, server.encrypt("wrap"));

    client.app_write_seq = last;
    try std.testing.expectError(error.SequenceExhausted, client.encrypt("wrap"));
    try std.testing.expectEqual(last, client.app_write_seq);

    client.app_read_seq = last;
    try std.testing.expectError(error.SequenceExhausted, client.decrypt(s2c));
    try std.testing.expectEqual(last, client.app_read_seq);

    server.app_read_seq = last;
    try std.testing.expectError(error.SequenceExhausted, server.decrypt(c2s));
    try std.testing.expectEqual(last, server.app_read_seq);

    std.debug.print("GAP-K13 branch=an application record after the last sequence fails closed\n", .{});
}

fn negotiatedMinimumRecordLimitProof(ticket_only: bool, aes256: bool) !void {
    const tls_client = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x6d)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x6d, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp, .enable_session_tickets = true });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der}, .receive_record_size_limit = 64 });
    defer client.deinit();
    if (aes256) client.offerOnlyAes256ForTest();
    const ch = try client.start();
    defer alloc.free(ch);
    const flight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(flight);
    try std.testing.expectEqual(@as(usize, 64), server.peer_record_size_limit);
    try std.testing.expect(server.record_size_limit_offered);
    if (!ticket_only) try expectProtectedRecordLimit(flight, server.selected_suite.?.tagLen(), 64);
    const fin = switch (try client.feed(flight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(fin);
    _ = try server.feed(fin);
    try std.testing.expect(server.handshakeDone() and client.handshakeDone());
    const tickets = (try server.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(tickets);
    try expectProtectedRecordLimit(tickets, server.selected_suite.?.tagLen(), 64);
    var off: usize = 0;
    var records: usize = 0;
    while (off < tickets.len) {
        const n = 5 + @as(usize, std.mem.readInt(u16, tickets[off..][3..5], .big));
        try std.testing.expectEqual(tls_client.AppRead.control, try client.decryptApp(tickets[off..][0..n]));
        off += n;
        records += 1;
    }
    try std.testing.expect(records > 1);
    const stored = client.takeSessionTicket() orelse return error.TestUnexpectedResult;
    defer alloc.free(stored);
    _ = try tls_resumption.decodeStoredSession(stored);
    var resumed_server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp, .enable_session_tickets = true, .ticket_key = server.ticketKey() });
    defer resumed_server.deinit();
    var resumed_client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{der}, .receive_record_size_limit = 64 });
    defer resumed_client.deinit();
    if (aes256) resumed_client.offerOnlyAes256ForTest();
    try resumed_client.setSessionTicket(stored, 0);
    const resumed_ch = try resumed_client.start();
    defer alloc.free(resumed_ch);
    const resumed_flight = switch (try resumed_server.feed(resumed_ch)) {
        .bytes_to_send => |wire| wire,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(resumed_flight);
    try expectProtectedRecordLimit(resumed_flight, resumed_server.selected_suite.?.tagLen(), 64);
    const resumed_fin = switch (try resumed_client.feed(resumed_flight)) {
        .bytes_to_send => |wire| wire,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(resumed_fin);
    _ = try resumed_server.feed(resumed_fin);
    try std.testing.expect(resumed_server.resumed and resumed_server.handshakeDone() and resumed_client.handshakeDone());
    const payload: [250]u8 = @splat(0x41);
    const wire = try server.encrypt(&payload);
    defer alloc.free(wire);
    try expectProtectedRecordLimit(wire, server.selected_suite.?.tagLen(), 64);
    var gathered: std.ArrayList(u8) = .empty;
    defer gathered.deinit(alloc);
    off = 0;
    while (off < wire.len) {
        const n = 5 + @as(usize, std.mem.readInt(u16, wire[off..][3..5], .big));
        const opened = try client.decrypt(wire[off..][0..n]);
        defer alloc.free(opened);
        try gathered.appendSlice(alloc, opened);
        off += n;
    }
    try std.testing.expectEqualSlices(u8, &payload, gathered.items);
}

fn expectProtectedRecordLimit(wire: []const u8, tag_len: usize, limit: usize) !void {
    var off: usize = 0;
    var protected: usize = 0;
    while (off < wire.len) {
        try std.testing.expect(wire.len - off >= 5);
        const n: usize = std.mem.readInt(u16, wire[off..][3..5], .big);
        try std.testing.expect(wire.len - off >= 5 + n);
        if (wire[off] == @backingInt(tls_record.ContentType.application_data)) {
            try std.testing.expect(n > tag_len);
            if (n - tag_len > limit) std.debug.print("TLS record limit causal wire inner={d} limit={d}\n", .{ n - tag_len, limit });
            try std.testing.expect(n - tag_len <= limit);
            protected += 1;
        }
        off += 5 + n;
    }
    try std.testing.expect(protected > 0);
}

test "TLS record limit: negotiated64 protected server handshake and application records" {
    for ([_]bool{ false, true }) |aes256| try negotiatedMinimumRecordLimitProof(false, aes256);
}

test "TLS record limit: negotiated64 NewSessionTicket reassembles across protected records" {
    for ([_]bool{ false, true }) |aes256| try negotiatedMinimumRecordLimitProof(true, aes256);
}

fn recordLimitConnectedServer(a: Allocator, config: Config) !Server {
    var server = try Server.init(a, config);
    errdefer server.deinit();
    server.state = .connected;
    server.selected_suite = .tls_aes_128_gcm_sha256;
    // Explicit synthetic connected fixture; canonical inactive SHA256 tails
    // and exporter readiness must match the current mandatory resume schema.
    server.client_app_secret = @splat(0);
    server.server_app_secret = @splat(0);
    @memset(server.client_app_secret[0..32], 0x5a);
    @memset(server.server_app_secret[0..32], 0xa5);
    server.exporter_master_secret = @splat(0);
    server.exporter_master_secret_ready = true;
    try deriveTrafficKeys(.tls_aes_128_gcm_sha256, server.client_app_secret[0..32], &server.client_app_keys);
    try deriveTrafficKeys(.tls_aes_128_gcm_sha256, server.server_app_secret[0..32], &server.server_app_keys);
    return server;
}

test "TLS 1.3 server consumes user_canceled once and keeps the application read epoch" {
    const a = std.testing.allocator;
    var cert: [1024]u8 = undefined;
    const fixture = try exploitServerFixture(&cert, 0x73);
    var server = try recordLimitConnectedServer(a, .{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp });
    defer server.deinit();

    const cancel_body = [_]u8{ 2, @backingInt(tls_alert.AlertDescription.user_canceled) };
    const cancel = try sealRecordAlloc(a, .tls_aes_128_gcm_sha256, &server.client_app_keys, 0, .alert, &cancel_body);
    defer a.free(cancel);
    const control = try server.decrypt(cancel);
    defer a.free(control);
    try std.testing.expectEqual(@as(usize, 0), control.len);
    try std.testing.expect(!server.read_failed);
    try std.testing.expectEqual(@as(u64, 1), server.app_read_seq);
    try std.testing.expectEqual(tls_alert.AlertDescription.user_canceled, server.peer_alert.?.description);

    const app = try sealRecordAlloc(a, .tls_aes_128_gcm_sha256, &server.client_app_keys, 1, .application_data, "after cancel");
    defer a.free(app);
    const opened = try server.decrypt(app);
    defer a.free(opened);
    try std.testing.expectEqualStrings("after cancel", opened);
    try std.testing.expectEqual(@as(u64, 2), server.app_read_seq);
    try std.testing.expect(!server.read_failed);
}

test "TLS record limit: server fragmented KU preserves epoch and carries exact incomplete hot prefix" {
    const a = std.testing.allocator;
    var cert: [1024]u8 = undefined;
    const fixture = try exploitServerFixture(&cert, 0x73);
    const ku = [_]u8{ @backingInt(HandshakeType.key_update), 0, 0, 1, 1 };
    for (1..ku.len) |split| {
        var server = try recordLimitConnectedServer(a, .{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp });
        defer server.deinit();
        const old_rx = server.client_app_keys;
        const old_tx = server.server_app_keys;
        const prefix = try sealRecordAlloc(a, .tls_aes_128_gcm_sha256, &old_rx, 0, .handshake, ku[0..split]);
        defer a.free(prefix);
        const tail = try sealRecordAlloc(a, .tls_aes_128_gcm_sha256, &old_rx, 1, .handshake, ku[split..]);
        defer a.free(tail);
        const empty = try server.decrypt(prefix);
        defer a.free(empty);
        try std.testing.expectEqual(@as(u64, 1), server.app_read_seq);
        try std.testing.expectEqualDeep(old_rx, server.client_app_keys);
        const partial = try server.exportResume();
        try std.testing.expectEqual(@as(u3, @intCast(split)), partial.ku_prefix_len);
        try std.testing.expectEqualSlices(u8, ku[0..split], partial.ku_prefix[0..split]);
        const done = try server.decrypt(tail);
        defer a.free(done);
        try std.testing.expectEqual(@as(u64, 0), server.app_read_seq);
        try std.testing.expectEqual(@as(u64, 0), server.app_write_seq);
        try std.testing.expect(server.post_handshake_send.items.len > 0);
        try std.testing.expectError(error.BadState, server.exportResume());
        const reply = (try server.takePendingSend()).?;
        defer a.free(reply);
        const opened = try openRecordAlloc(a, .tls_aes_128_gcm_sha256, &old_tx, 0, reply);
        defer a.free(opened.content);
        try std.testing.expectEqualSlices(u8, &.{ @backingInt(HandshakeType.key_update), 0, 0, 1, 0 }, opened.content);
        _ = try server.exportResume();
        const app = try sealRecordAlloc(a, .tls_aes_128_gcm_sha256, &server.client_app_keys, 0, .application_data, "new key");
        defer a.free(app);
        const got = try server.decrypt(app);
        defer a.free(got);
        try std.testing.expectEqualStrings("new key", got);
    }
}

test "TLS record limit: server KU final-fragment OOM preserves prefix and exact reply retry" {
    const a = std.testing.allocator;
    var cert: [1024]u8 = undefined;
    const fixture = try exploitServerFixture(&cert, 0x74);
    var failures: usize = 0;
    for (0..32) |index| {
        var server = try recordLimitConnectedServer(a, .{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp });
        defer server.deinit();
        const old_rx = server.client_app_keys;
        const old_tx = server.server_app_keys;
        const prefix = try sealRecordAlloc(a, .tls_aes_128_gcm_sha256, &old_rx, 0, .handshake, &.{ @backingInt(HandshakeType.key_update), 0, 0, 1 });
        defer a.free(prefix);
        const tail = try sealRecordAlloc(a, .tls_aes_128_gcm_sha256, &old_rx, 1, .handshake, &.{1});
        defer a.free(tail);
        const empty = try server.decrypt(prefix);
        defer a.free(empty);
        var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = index });
        server.allocator = fault.allocator();
        defer server.allocator = a;
        const done = server.decrypt(tail) catch |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            failures += 1;
            try std.testing.expect(!server.read_failed);
            try std.testing.expectEqual(@as(u64, 1), server.app_read_seq);
            try std.testing.expectEqual(@as(u64, 0), server.app_write_seq);
            try std.testing.expectEqualDeep(old_rx, server.client_app_keys);
            try std.testing.expectEqualDeep(old_tx, server.server_app_keys);
            try std.testing.expectEqual(@as(u3, 4), server.post_handshake_recv_len);
            try std.testing.expectEqual(@as(usize, 0), server.post_handshake_send.items.len);
            server.allocator = a;
            const retry = try server.decrypt(tail);
            defer a.free(retry);
            const reply = (try server.takePendingSend()).?;
            defer a.free(reply);
            const expected = try sealRecordAlloc(a, .tls_aes_128_gcm_sha256, &old_tx, 0, .handshake, &.{ @backingInt(HandshakeType.key_update), 0, 0, 1, 0 });
            defer a.free(expected);
            try std.testing.expectEqualSlices(u8, expected, reply);
            continue;
        };
        a.free(done);
        try std.testing.expect(failures >= 3);
        return;
    }
    return error.TestUnexpectedResult;
}

test "TLS record limit: raw future peer limit is retained and effective TX record size is checked" {
    const a = std.testing.allocator;
    var cert: [1024]u8 = undefined;
    const fixture = try exploitServerFixture(&cert, 0x75);
    for ([_]u16{ 64, 16384, 16385, 65535 }) |limit| {
        var server = try recordLimitConnectedServer(a, .{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp });
        defer server.deinit();
        const tls_client = @import("tls_client.zig");
        var client = try tls_client.Client.init(a, .{ .server_name = "flood.test", .trust_anchors = &.{} });
        defer client.deinit();
        const hello = try client.start();
        defer a.free(hello);
        const at = std.mem.indexOf(u8, hello, &.{ 0, 28, 0, 2, 0x40, 1 }) orelse return error.TestUnexpectedResult;
        std.mem.writeInt(u16, hello[at + 4 ..][0..2], limit, .big);
        _ = try server.processClientHello(hello[9..], hello[5..]);
        try std.testing.expectEqual(@as(usize, limit), server.peer_record_size_limit);
        const payload: [17000]u8 = @splat(0x62);
        const wire = try server.encrypt(&payload);
        defer a.free(wire);
        try expectProtectedRecordLimit(wire, 16, @min(@as(usize, limit), 16385));
    }
}

test "TLS record limit: connected server emits fatal22 in application epoch once" {
    const a = std.testing.allocator;
    var cert: [1024]u8 = undefined;
    const fixture = try exploitServerFixture(&cert, 0x76);
    var server = try recordLimitConnectedServer(a, .{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp });
    defer server.deinit();
    server.app_write_seq = 7;
    const keys = server.server_app_keys;
    const wire = server.takeAlert(error.RecordOverflow).?;
    defer a.free(wire);
    const opened = try openRecordAlloc(a, .tls_aes_128_gcm_sha256, &keys, 7, wire);
    defer a.free(opened.content);
    try std.testing.expectEqual(tls_record.ContentType.alert, opened.content_type);
    try std.testing.expectEqualSlices(u8, &.{ 2, 22 }, opened.content);
    try std.testing.expectEqual(@as(u64, 8), server.app_write_seq);
    try std.testing.expect(server.takeAlert(error.RecordOverflow) == null);
    try std.testing.expectError(error.BadState, server.encrypt("late"));
}

test "TLS record limit: server authenticated tag failure emits fatal20 and retains nonce" {
    const a = std.testing.allocator;
    var cert: [1024]u8 = undefined;
    const fixture = try exploitServerFixture(&cert, 0x77);
    var server = try recordLimitConnectedServer(a, .{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp });
    defer server.deinit();
    const wire = try sealRecordAlloc(a, .tls_aes_128_gcm_sha256, &server.client_app_keys, 0, .application_data, "protected");
    defer a.free(wire);
    wire[wire.len - 1] ^= 1;
    try std.testing.expectError(error.RecordAuthenticationFailed, server.decrypt(wire));
    try std.testing.expectEqual(@as(u64, 0), server.app_read_seq);
    const alert = server.takeAlert(error.RecordAuthenticationFailed).?;
    defer a.free(alert);
    const opened = try openRecordAlloc(a, .tls_aes_128_gcm_sha256, &server.server_app_keys, 0, alert);
    defer a.free(opened.content);
    try std.testing.expectEqualSlices(u8, &.{ 2, 20 }, opened.content);
}

test "TLS record limit: peer fatal closes connected server without response" {
    const a = std.testing.allocator;
    var cert: [1024]u8 = undefined;
    const fixture = try exploitServerFixture(&cert, 0x78);
    var server = try recordLimitConnectedServer(a, .{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp });
    defer server.deinit();
    const wire = try sealRecordAlloc(a, .tls_aes_128_gcm_sha256, &server.client_app_keys, 0, .alert, &.{ 2, 20 });
    defer a.free(wire);
    const tx_before = server.app_write_seq;
    try std.testing.expectError(error.TlsAlert, server.decrypt(wire));
    try std.testing.expect(!server.handshakeDone());
    try std.testing.expect(server.takeAlert(error.TlsAlert) == null);
    try std.testing.expectEqual(tx_before, server.app_write_seq);
    try std.testing.expectError(error.BadState, server.encrypt("late"));
}

test "TLS record limit: peer fatal closes server in actual handshake epoch without response" {
    const tls_client = @import("tls_client.zig");
    const a = std.testing.allocator;
    var cert: [1024]u8 = undefined;
    const fixture = try exploitServerFixture(&cert, 0x79);
    var server = try Server.init(a, .{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp });
    defer server.deinit();
    var client = try tls_client.Client.init(a, .{ .server_name = "irc.test", .trust_anchors = &.{fixture.der} });
    defer client.deinit();
    const hello = try client.start();
    defer a.free(hello);
    const flight = switch (try server.feed(hello)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer a.free(flight);
    try std.testing.expectEqual(State.wait_client_finished, server.state);
    const wire = try sealRecordAlloc(a, server.selected_suite.?, &server.client_hs_keys, 0, .alert, &.{ 2, 20 });
    defer a.free(wire);
    const tx_before = server.hs_write_seq;
    try std.testing.expectError(error.TlsAlert, server.feed(wire));
    try std.testing.expect(server.read_failed);
    try std.testing.expect(server.takeAlert(error.TlsAlert) == null);
    try std.testing.expectEqual(tx_before, server.hs_write_seq);
}

test "TLS record limit: peer fatal interrupts partial server KU without response" {
    const a = std.testing.allocator;
    var cert: [1024]u8 = undefined;
    const fixture = try exploitServerFixture(&cert, 0x7a);
    var server = try recordLimitConnectedServer(a, .{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp });
    defer server.deinit();
    const prefix = try sealRecordAlloc(a, .tls_aes_128_gcm_sha256, &server.client_app_keys, 0, .handshake, &.{ 24, 0, 0 });
    defer a.free(prefix);
    const empty = try server.decrypt(prefix);
    a.free(empty);
    try std.testing.expectEqual(@as(u3, 3), server.post_handshake_recv_len);
    const fatal = try sealRecordAlloc(a, .tls_aes_128_gcm_sha256, &server.client_app_keys, 1, .alert, &.{ 2, 20 });
    defer a.free(fatal);
    try std.testing.expectError(error.TlsAlert, server.decrypt(fatal));
    try std.testing.expect(server.takeAlert(error.TlsAlert) == null);
    try std.testing.expectEqual(@as(u64, 0), server.app_write_seq);
}

test "TLS record limit: engine retains initial flight after coalesced rejected early-data failure" {
    const tls_client = @import("tls_client.zig");
    const a = std.testing.allocator;
    var cert: [1024]u8 = undefined;
    const fixture = try exploitServerFixture(&cert, 0x7b);
    var server = try Server.init(a, .{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp });
    defer server.deinit();
    var client = try tls_client.Client.init(a, .{ .server_name = "irc.test", .trust_anchors = &.{fixture.der} });
    defer client.deinit();
    const stored = try tls_resumption.encodeStoredSession(a, .{ .peer_record_size_limit = 16385, .suite = 0x1301, .ticket_lifetime = 3600, .ticket_age_add = 0, .ticket = "unknown ticket", .psk = &(@as([32]u8, @splat(0x59))), .max_early_data_size = 1 });
    defer a.free(stored);
    try client.setSessionTicket(stored, 0);
    try client.setEarlyData("x");
    const hello = try client.start();
    defer a.free(hello);
    const length = max_rejected_early_data_bytes + tls_record.record_header_len;
    var input: std.ArrayList(u8) = .empty;
    defer input.deinit(a);
    try input.appendSlice(a, hello);
    var discarded: usize = 0;
    while (discarded <= length) {
        const record = [_]u8{ 23, 3, 3, 0, 0 };
        try input.appendSlice(a, &record);
        discarded += record.len;
    }
    try std.testing.expectError(error.BadRecord, server.feed(input.items));
    try std.testing.expect(server.hs_write_seq != 0);
    const terminal = server.takeAlert(error.BadRecord).?;
    defer a.free(terminal);
    // ServerHello and the committed encrypted flight must precede the fatal.
    try std.testing.expectEqual(@as(u8, 22), terminal[0]);
    const sh_len = (try completePlainRecord(terminal)).?.wire_len;
    const ccs_len = (try completePlainRecord(terminal[sh_len..])).?.wire_len;
    var at = sh_len + ccs_len;
    var sequence: u64 = 0;
    while (at < terminal.len) {
        const len = (try completePlainRecord(terminal[at..])).?.wire_len;
        const keys = if (sequence < server.hs_write_seq) &server.server_hs_keys else &server.server_app_keys;
        const seq = if (sequence < server.hs_write_seq) sequence else 0;
        const opened = try openRecordAlloc(a, server.selected_suite.?, keys, seq, terminal[at..][0..len]);
        defer a.free(opened.content);
        if (at + len == terminal.len) {
            try std.testing.expectEqual(tls_record.ContentType.alert, opened.content_type);
            try std.testing.expectEqualSlices(u8, &.{ 2, 50 }, opened.content);
        } else try std.testing.expectEqual(tls_record.ContentType.handshake, opened.content_type);
        at += len;
        sequence += 1;
    }
}

test "TLS record limit: actual mTLS64 rejects wrong CertificateVerify key" {
    try authenticatedMtlsRecordLimitProof(64, true);
}

test "TLS record limit: local receive policy checks padding and carries exact hot policy" {
    const a = std.testing.allocator;
    var cert: [1024]u8 = undefined;
    const fixture = try exploitServerFixture(&cert, 0x7c);
    const config = Config{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp, .receive_record_size_limit = 64 };
    var server = try recordLimitConnectedServer(a, config);
    defer server.deinit();
    server.record_size_limit_offered = true;
    const low_policy = try server.exportResume();
    try std.testing.expectEqual(@as(u16, 64), low_policy.local_receive_policy);
    var ordinary = try recordLimitConnectedServer(a, .{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp });
    defer ordinary.deinit();
    const snapshot = try ordinary.exportResume();
    var resumed = try Server.resumeConnected(a, config, snapshot);
    defer resumed.deinit();
    try std.testing.expectEqual(@as(u16, 16385), resumed.receive_record_size_limit);
    const suite = server.selected_suite.?;
    var inner_buf: [65]u8 = undefined;
    const inner = try tls_record.encodeInnerPlaintext(.application_data, "x", 63, &inner_buf);
    const wire = try a.alloc(u8, 5 + inner.len + Aes128Gcm.tag_length);
    defer a.free(wire);
    const aad = tls_record.makeAdditionalData(@intCast(inner.len + Aes128Gcm.tag_length));
    @memcpy(wire[0..5], &aad);
    var tag: [Aes128Gcm.tag_length]u8 = undefined;
    Aes128Gcm.encrypt(wire[5..][0..inner.len], &tag, inner, &aad, tls_record.deriveNonce(server.client_app_keys.iv, 0), server.client_app_keys.key[0..Aes128Gcm.key_length].*);
    @memcpy(wire[5 + inner.len ..], &tag);
    try std.testing.expectError(error.RecordOverflow, server.decrypt(wire));
    const alert = server.takeAlert(error.RecordOverflow).?;
    defer a.free(alert);
    const opened = try openRecordAlloc(a, suite, &server.server_app_keys, 0, alert);
    defer a.free(opened.content);
    try std.testing.expectEqualSlices(u8, &.{ 2, 22 }, opened.content);
}

fn localPolicyTicketProof(minted_limit: u16, resumed_limit: u16) !void {
    const tls_client = @import("tls_client.zig");
    const a = std.testing.allocator;
    var cert: [1024]u8 = undefined;
    const fixture = try exploitServerFixture(&cert, 0x7d);
    const ticket_key: tls_resumption.TicketKey = @splat(0x6c);
    const config = Config{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp, .receive_record_size_limit = minted_limit, .enable_session_tickets = true, .ticket_key = ticket_key, .now_unix_seconds = 1_735_689_600, .max_early_data_size = 1024 };
    var server = try Server.init(a, config);
    defer server.deinit();
    var client = try tls_client.Client.init(a, .{ .server_name = "exploit.test", .trust_anchors = &.{fixture.der} });
    defer client.deinit();
    const hello = try client.start();
    defer a.free(hello);
    const flight = switch (try server.feed(hello)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer a.free(flight);
    const finished = switch (try client.feed(flight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer a.free(finished);
    _ = try server.feed(finished);
    const tickets = (try server.takePendingSend()).?;
    defer a.free(tickets);
    _ = try client.decryptApp(tickets);
    const stored = client.takeSessionTicket().?;
    defer a.free(stored);
    const saved = try tls_resumption.decodeStoredSession(stored);
    try std.testing.expectEqual(minted_limit, saved.peer_record_size_limit);
    const expected_grant: u32 = if (minted_limit == tls_record.record_size_limit_max) 1024 else 0;
    try std.testing.expectEqual(expected_grant, saved.max_early_data_size);
    const opened_ticket = try tls_resumption.openTicket(a, ticket_key, saved.ticket);
    defer a.free(opened_ticket.plain);
    try std.testing.expectEqual(expected_grant, opened_ticket.opened.max_early_data_size);
    var resume_config = config;
    resume_config.receive_record_size_limit = resumed_limit;
    resume_config.enable_session_tickets = false;
    var guard = tls_resumption.ReplayGuard{};
    resume_config.replay_guard = &guard;
    var successor = try Server.init(a, resume_config);
    defer successor.deinit();
    var resume_client = try tls_client.Client.init(a, .{ .server_name = "exploit.test", .trust_anchors = &.{fixture.der} });
    defer resume_client.deinit();
    try resume_client.setSessionTicket(stored, 0);
    if (expected_grant != 0) try resume_client.setEarlyData("prior-policy early");
    const resumed_hello = try resume_client.start();
    defer a.free(resumed_hello);
    const resumed_flight = switch (try successor.feed(resumed_hello)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer a.free(resumed_flight);
    try std.testing.expect(successor.acceptedSessionTicket());
    const accepted = minted_limit == tls_record.record_size_limit_max and resumed_limit == tls_record.record_size_limit_max;
    try std.testing.expectEqual(accepted, successor.earlyDataAccepted());
    if (try successor.takeEarlyData()) |early| {
        defer a.free(early);
        try std.testing.expect(accepted);
        try std.testing.expectEqualStrings("prior-policy early", early);
    } else try std.testing.expect(!accepted);
    const resumed_finished = switch (try resume_client.feed(resumed_flight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer a.free(resumed_finished);
    _ = try successor.feed(resumed_finished);
    try std.testing.expect(successor.handshakeDone() and resume_client.handshakeDone());
    try std.testing.expectEqual(@as(usize, resumed_limit), resume_client.peer_record_size_limit);
}

test "TLS record limit: local ticket policy low to default remains 1RTT only" {
    try localPolicyTicketProof(64, 16385);
}

test "TLS record limit: local ticket policy default to low rejects early but resumes" {
    try localPolicyTicketProof(16385, 64);
}

test "TLS record limit: local ticket policy default to default retains early data" {
    try localPolicyTicketProof(16385, 16385);
}

/// A scripted peer constructs a valid signed transcript using the same crypto
/// primitives, but chooses record boundaries independently. It can decline
/// the extension or violate it while EE is fragmented; production never uses
/// these deliberately noncompliant record boundaries.
fn scriptedEncryptedExtensionsProof(echo: bool, oversized: bool) !void {
    const tls_client = @import("tls_client.zig");
    const a = std.testing.allocator;
    var cert: [1024]u8 = undefined;
    const fixture = try exploitServerFixture(&cert, 0x7e);
    const alpn: [90]u8 = @splat('a');
    var server = try Server.init(a, .{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp, .alpn_protocols = &.{&alpn} });
    defer server.deinit();
    var client = try tls_client.Client.init(a, .{ .server_name = "exploit.test", .trust_anchors = &.{fixture.der}, .receive_record_size_limit = 64, .alpn_protocols = &.{&alpn} });
    defer client.deinit();
    const hello = try client.start();
    defer a.free(hello);
    const rec = (try completePlainRecord(hello)).?;
    var offset: usize = 0;
    const msg = try parseHandshake(rec.fragment, &offset);
    try std.testing.expectEqual(msg.raw.len, offset);
    try server.appendTranscript(msg.raw);
    const shared = switch (try server.processClientHello(msg.body, msg.raw)) {
        .proceed => |s| s,
        .retry => return error.TestUnexpectedResult,
    };
    try std.testing.expect(server.record_size_limit_offered);
    var sh: std.ArrayList(u8) = .empty;
    defer sh.deinit(a);
    try server.writeServerHello(&sh);
    try server.appendTranscript(sh.items);
    try server.deriveHandshakeKeys(shared.buf[0..shared.len]);
    server.record_size_limit_offered = echo;
    var messages: std.ArrayList(u8) = .empty;
    defer messages.deinit(a);
    try server.writeEncryptedExtensions(&messages);
    const ee_len = messages.items.len;
    try std.testing.expect(ee_len > 100);
    try server.writeCertificate(&messages);
    try server.writeCertificateVerify(&messages);
    try server.writeServerFinished(&messages);
    try server.deriveApplicationKeys();
    const plain_sh = try writePlainRecord(a, .handshake, sh.items);
    defer a.free(plain_sh);
    const limit: usize = if (!echo) 16385 else if (oversized) 100 else 64;
    const encrypted = try sealRecordBatchAlloc(a, server.selected_suite.?, &server.server_hs_keys, 0, .handshake, messages.items, limit);
    defer a.free(encrypted.bytes);
    const ccs = [_]u8{ 20, 3, 3, 0, 1, 1 };
    const flight = try std.mem.concat(a, u8, &.{ plain_sh, &ccs, encrypted.bytes });
    defer a.free(flight);
    server.hs_write_seq = encrypted.next_seq;
    server.state = .wait_client_finished;
    if (echo and oversized) {
        // Record one authenticates 100 inner bytes, but EE is incomplete until
        // record two. Its later valid echo must reject the prior oversized part.
        try std.testing.expectError(error.RecordOverflow, client.feed(flight));
        try std.testing.expect(client.record_size_limit_negotiated);
        try std.testing.expectEqual(@as(usize, 100), client.pre_extensions_max_inner_len);
        return;
    }
    const finished = switch (try client.feed(flight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer a.free(finished);
    _ = try server.feed(finished);
    try std.testing.expect(client.handshakeDone() and server.handshakeDone());
    try std.testing.expectEqual(echo, client.record_size_limit_negotiated);
    try std.testing.expectEqualSlices(u8, &alpn, client.selected_alpn.?);
}

test "TLS record limit: full authenticated no-echo flight uses protocol receive bound" {
    try scriptedEncryptedExtensionsProof(false, false);
}

test "TLS record limit: fragmented EE echo retroactively rejects oversized authenticated prefix" {
    try scriptedEncryptedExtensionsProof(true, true);
    try scriptedEncryptedExtensionsProof(true, false);
}

test "TLS record limit: full authenticated future-high offer preserves raw limit and refuses old hot" {
    const tls_client = @import("tls_client.zig");
    const a = std.testing.allocator;
    var cert: [1024]u8 = undefined;
    const fixture = try exploitServerFixture(&cert, 0x7f);
    for ([_]u16{ 64, 65535 }) |raw| {
        var server = try Server.init(a, .{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp });
        defer server.deinit();
        var client = try tls_client.Client.init(a, .{ .server_name = "exploit.test", .trust_anchors = &.{fixture.der} });
        defer client.deinit();
        // The high offer models a future peer. Set it before ClientHello bytes
        // and transcript exist; the server still performs the complete handshake.
        client.receive_record_size_limit = raw;
        const hello = try client.start();
        defer a.free(hello);
        const flight = switch (try server.feed(hello)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer a.free(flight);
        const finished = switch (try client.feed(flight)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer a.free(finished);
        _ = try server.feed(finished);
        try std.testing.expect(client.handshakeDone() and server.handshakeDone());
        try std.testing.expectEqual(@as(usize, raw), server.peer_record_size_limit);
        const resumed_policy = try server.exportResume();
        try std.testing.expectEqual(raw, resumed_policy.peer_record_size_limit_raw);
        const payload: [17000]u8 = @splat(0x6f);
        const wire = try server.encrypt(&payload);
        defer a.free(wire);
        try expectProtectedRecordLimit(wire, server.selected_suite.?.tagLen(), @min(@as(usize, raw), 16385));
        var gathered: std.ArrayList(u8) = .empty;
        defer gathered.deinit(a);
        var at: usize = 0;
        while (at < wire.len) {
            const len = (try completePlainRecord(wire[at..])).?.wire_len;
            const opened = try client.decrypt(wire[at..][0..len]);
            defer a.free(opened);
            try gathered.appendSlice(a, opened);
            at += len;
        }
        try std.testing.expectEqualSlices(u8, &payload, gathered.items);
    }
}

test "TLS record limit: malformed protected alert cannot suppress fatal decoding error" {
    const a = std.testing.allocator;
    var cert: [1024]u8 = undefined;
    const fixture = try exploitServerFixture(&cert, 0x80);
    var server = try recordLimitConnectedServer(a, .{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp });
    defer server.deinit();
    const wire = try sealRecordAlloc(a, server.selected_suite.?, &server.client_app_keys, 0, .alert, &.{ 3, 20 });
    defer a.free(wire);
    try std.testing.expectError(error.BadRecord, server.decrypt(wire));
    const fatal = server.takeAlert(error.BadRecord).?;
    defer a.free(fatal);
    const opened = try openRecordAlloc(a, server.selected_suite.?, &server.server_app_keys, 0, fatal);
    defer a.free(opened.content);
    try std.testing.expectEqualSlices(u8, &.{ 2, 50 }, opened.content);
}

test "suite policy HRR ticket suite commitment fixture" {
    const client_mod = @import("tls_client.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const a = std.testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x72)));
    var cert_buf: [1024]u8 = undefined;
    const cert = try x509_selfsign.buildSelfSigned(&cert_buf, .{ .common_name = "irc.test", .not_before = 1_704_067_200, .not_after = 4_102_444_800, .serial = &.{ 0x72, 0x01 }, .key_pair = kp, .dns_names = &.{"irc.test"}, .is_ca = true });
    const ticket_key: tls_resumption.TicketKey = @splat(0x42);
    const psk256: [32]u8 = @splat(0x31);
    const psk384: [48]u8 = @splat(0x32);
    const offered = [_]u8{ 0x13, 0x01, 0x13, 0x03 };
    const chosen = pickSuite(&offered).?;
    const different: CipherSuite = if (chosen == .tls_aes_128_gcm_sha256) .tls_chacha20_poly1305_sha256 else .tls_aes_128_gcm_sha256;
    // Directly exercise the final guard before ServerHello serialization.
    {
        var guarded = try Server.init(a, .{ .cert_chain = &.{cert}, .signing_key = kp, .ticket_key = ticket_key });
        defer guarded.deinit();
        guarded.hrr_sent = true;
        guarded.selected_suite = chosen;
        var output: std.ArrayList(u8) = .empty;
        defer output.deinit(a);
        try std.testing.expectError(error.BadHandshake, guarded.writeServerHello(&output));
        try std.testing.expectEqual(@as(usize, 0), output.items.len);
        guarded.hrr_suite = different;
        try std.testing.expectError(error.BadHandshake, guarded.writeServerHello(&output));
        try std.testing.expectEqual(@as(usize, 0), output.items.len);
    }
    for ([_]enum { matching, different, sha384, no_hrr, missing }{ .matching, .different, .sha384, .no_hrr, .missing }) |mode| {
        const ticket_suite = switch (mode) {
            .matching, .missing => chosen,
            .different, .no_hrr => different,
            .sha384 => .tls_aes_256_gcm_sha384,
        };
        const psk: []const u8 = if (mode == .sha384) &psk384 else &psk256;
        const ticket = try tls_resumption.sealTicketBound(a, ticket_key, @splat(0x20), @backingInt(ticket_suite), psk, "n", 1000, 0, 0, 3600, &.{}, sniDigest("irc.test"));
        defer a.free(ticket);
        const stored = try tls_resumption.encodeStoredSession(a, .{ .peer_record_size_limit = 16385, .suite = @backingInt(ticket_suite), .ticket_lifetime = 3600, .ticket_age_add = 0, .ticket = ticket, .psk = psk });
        defer a.free(stored);
        var server = try Server.init(a, .{ .cert_chain = &.{cert}, .signing_key = kp, .ticket_key = ticket_key });
        defer server.deinit();
        var client = try client_mod.Client.init(a, .{ .server_name = "irc.test", .trust_anchors = &.{cert} });
        defer client.deinit();
        try client.setSessionTicket(stored, 0);
        if (mode != .no_hrr) client.offerNoSharesForTest();
        const ch1 = try client.start();
        defer a.free(ch1);
        const first = switch (try server.feed(ch1)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer a.free(first);
        const flight = if (mode == .no_hrr) try a.dupe(u8, first) else blk: {
            try std.testing.expectEqual(chosen, server.hrr_suite.?);
            const ch2 = switch (try client.feed(first)) {
                .bytes_to_send => |b| b,
                .need_more => return error.TestUnexpectedResult,
            };
            defer a.free(ch2);
            if (mode == .missing) {
                server.hrr_suite = null;
                try std.testing.expectError(error.BadHandshake, server.feed(ch2));
                try std.testing.expect(!server.resumed);
                try std.testing.expectEqual(@as(usize, 0), server.accepted_psk_len);
                continue;
            }
            break :blk switch (try server.feed(ch2)) {
                .bytes_to_send => |b| b,
                .need_more => return error.TestUnexpectedResult,
            };
        };
        defer a.free(flight);
        const record = (try completePlainRecord(flight)) orelse return error.TestUnexpectedResult;
        var offset: usize = 0;
        const hello = try parseHandshake(record.fragment, &offset);
        try std.testing.expectEqual(HandshakeType.server_hello, hello.typ);
        var cursor = Cursor.init(hello.body);
        _ = try cursor.readU16();
        _ = try cursor.take(32);
        _ = try cursor.take(try cursor.readU8());
        const expected_suite = if (mode == .no_hrr) ticket_suite else chosen;
        try std.testing.expectEqual(@backingInt(expected_suite), try cursor.readU16());
        _ = try cursor.readU8();
        const extensions = try cursor.take(try cursor.readU16());
        var extensions_it = tls_extension.Iterator.init(extensions);
        var selected_psk = false;
        while (try extensions_it.next()) |extension| if (extension.typed() == .pre_shared_key) {
            selected_psk = true;
        };
        const same = mode == .matching or mode == .no_hrr;
        try std.testing.expectEqual(same, selected_psk);
        try std.testing.expectEqual(same, server.resumed);
        try std.testing.expectEqual(expected_suite, server.selected_suite.?);
        if (!same) try std.testing.expectEqual(@as(usize, 0), server.accepted_psk_len);
        try std.testing.expect(!server.early_data_accepted);
        const fin = switch (try client.feed(flight)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer a.free(fin);
        _ = try server.feed(fin);
        try std.testing.expect(server.handshakeDone() and client.handshakeDone());
        const sw = server.app_write_seq;
        const sr = server.app_read_seq;
        const cw = client.app_write_seq;
        const cr = client.app_read_seq;
        const down = try server.encrypt("suite policy server message");
        defer a.free(down);
        try std.testing.expectEqual(sw + 1, server.app_write_seq);
        const received_down = try client.decrypt(down);
        defer a.free(received_down);
        try std.testing.expectEqualStrings("suite policy server message", received_down);
        try std.testing.expectEqual(cr + 1, client.app_read_seq);
        const up = try client.encrypt("suite policy client message");
        defer a.free(up);
        try std.testing.expectEqual(cw + 1, client.app_write_seq);
        const received_up = try server.decrypt(up);
        defer a.free(received_up);
        try std.testing.expectEqualStrings("suite policy client message", received_up);
        try std.testing.expectEqual(sr + 1, server.app_read_seq);
    }
}

test "suite policy offered subsets and malformed lists" {
    for (0..8) |mask| {
        var wire: [10]u8 = undefined;
        var n: usize = 0;
        // Deliberately reverse server preference and include an unknown suite.
        for ([_]u16{ 0x13ff, 0x1303, 0x1302, 0x1301 }, 0..) |code, index| {
            if (index != 0 and mask & (@as(usize, 1) << @intCast(index - 1)) == 0) continue;
            std.mem.writeInt(u16, wire[n..][0..2], code, .big);
            n += 2;
        }
        const chacha = mask & 1 != 0;
        const aes256 = mask & 2 != 0;
        const aes128 = mask & 4 != 0;
        const accelerated: ?CipherSuite = if (aes128) .tls_aes_128_gcm_sha256 else if (aes256) .tls_aes_256_gcm_sha384 else if (chacha) .tls_chacha20_poly1305_sha256 else null;
        const software: ?CipherSuite = if (chacha) .tls_chacha20_poly1305_sha256 else if (aes128) .tls_aes_128_gcm_sha256 else if (aes256) .tls_aes_256_gcm_sha384 else null;
        try std.testing.expectEqual(accelerated, pickSuiteWithPolicy(wire[0..n], false));
        try std.testing.expectEqual(software, pickSuiteWithPolicy(wire[0..n], true));
        try std.testing.expectEqual(if (compiled_aes_accelerated) accelerated else software, pickSuite(wire[0..n]));
    }
    try std.testing.expectEqual(@as(?CipherSuite, null), pickSuiteWithPolicy(&.{0x13}, true));
    try std.testing.expectEqual(@as(?CipherSuite, null), pickSuiteWithPolicy(&.{}, false));
    const duplicates = [_]u8{ 0x13, 0x03, 0x13, 0x01, 0x13, 0x03, 0x13, 0x01 };
    try std.testing.expectEqual(CipherSuite.tls_chacha20_poly1305_sha256, pickSuiteWithPolicy(&duplicates, true).?);
    try std.testing.expectEqual(CipherSuite.tls_aes_128_gcm_sha256, pickSuiteWithPolicy(&duplicates, false).?);
}

test "group preference: a client offering hybrid and X25519 shares negotiates X25519MLKEM768" {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const alloc = std.testing.allocator;
    const tls_client = @import("tls_client.zig");
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(0x5c)));
    var cert_buf: [1024]u8 = undefined;
    const der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ 0x5c, 0x01 },
        .key_pair = kp,
        .dns_names = &.{"irc.test"},
        .is_ca = true,
    });
    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp, .enable_raw_public_key = true });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{}, .offer_raw_public_key = true });
    defer client.deinit();
    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    try std.testing.expectEqual(tls_keyshare.NamedGroup.x25519mlkem768, server.selected_group);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    try std.testing.expect(client.handshakeDone());
}

fn groupTestCert(cert_buf: []u8, seed: u8) !struct { der: []const u8, kp: Ed25519.KeyPair } {
    const x509_selfsign = @import("../proto/x509_selfsign.zig");
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([Ed25519.KeyPair.seed_length]u8, @splat(seed)));
    const der = try x509_selfsign.buildSelfSigned(cert_buf, .{
        .common_name = "irc.test",
        .not_before = 1_704_067_200,
        .not_after = 4_102_444_800,
        .serial = &.{ seed, 0x01 },
        .key_pair = kp,
        .dns_names = &.{ "irc.test", "cover.example" },
        .is_ca = true,
    });
    return .{ .der = der, .kp = kp };
}

/// Drive a client/server pair to completion, returning the number of
/// ClientHellos the server consumed (2 when it sent a HelloRetryRequest).
fn groupTestDrive(server: *Server, client: anytype) !usize {
    const alloc = std.testing.allocator;
    const ch1 = try client.start();
    defer alloc.free(ch1);
    const first = switch (try server.feed(ch1)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(first);
    var hellos: usize = 1;
    var flight_owned: ?[]u8 = null;
    defer if (flight_owned) |f| alloc.free(f);
    var flight: []const u8 = first;
    if (server.hrr_sent) {
        const ch2 = switch (try client.feed(first)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(ch2);
        hellos = 2;
        flight_owned = switch (try server.feed(ch2)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        flight = flight_owned.?;
    }
    const fin = switch (try client.feed(flight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(fin);
    _ = try server.feed(fin);
    if (!server.handshakeDone() or !client.handshakeDone()) return error.TestUnexpectedResult;
    return hellos;
}

fn clientHelloExtensionDataForTest(record_bytes: []u8, wanted: u16) anyerror![]u8 {
    const record = (try completePlainRecord(record_bytes)) orelse return error.TestUnexpectedResult;
    var offset: usize = 0;
    const hello = try parseHandshake(record.fragment, &offset);
    if (hello.typ != .client_hello) return error.TestUnexpectedResult;
    var c = Cursor.init(hello.body);
    _ = try c.readU16();
    _ = try c.take(32);
    _ = try c.take(try c.readU8());
    _ = try c.take(try c.readU16());
    _ = try c.take(try c.readU8());
    var extensions = tls_extension.Iterator.init(try c.take(try c.readU16()));
    while (try extensions.next()) |ext| {
        if (ext.ext_type == wanted) return @constCast(ext.data);
    }
    return error.TestUnexpectedResult;
}

fn clientHelloKeyShareForTest(record_bytes: []u8, wanted: u16) anyerror![]u8 {
    const data = try clientHelloExtensionDataForTest(record_bytes, @backingInt(tls_extension.ExtensionType.key_share));
    var shares = try tls_keyshare.parseClientShares(data);
    while (try shares.next()) |entry| {
        if (entry.group.toInt() == wanted) return @constCast(entry.key_exchange);
    }
    return error.TestUnexpectedResult;
}

fn rewriteClientHelloKeyShareGroupForTest(record_bytes: []u8, from: u16, to: u16) anyerror!void {
    const data = try clientHelloExtensionDataForTest(record_bytes, @backingInt(tls_extension.ExtensionType.key_share));
    var shares = try tls_keyshare.parseClientShares(data);
    while (try shares.next()) |entry| {
        if (entry.group.toInt() != from) continue;
        const key_start = @intFromPtr(entry.key_exchange.ptr) - @intFromPtr(data.ptr);
        if (key_start < tls_keyshare.entry_header_len) return error.TestUnexpectedResult;
        std.mem.writeInt(u16, data[key_start - tls_keyshare.entry_header_len ..][0..2], to, .big);
        return;
    }
    return error.TestUnexpectedResult;
}

test "group config: validateGroups / init reject empty, unsupported and duplicate lists" {
    try validateGroups(&default_groups);
    try validateGroups(&.{.secp256r1});
    try validateGroups(&.{ .x25519, .x25519mlkem768 });
    try std.testing.expectError(error.BadGroupConfig, validateGroups(&.{}));
    try std.testing.expectError(error.BadGroupConfig, validateGroups(&.{ .x25519, .secp384r1 }));
    try std.testing.expectError(error.BadGroupConfig, validateGroups(&.{ .x25519, .ffdhe2048 }));
    try std.testing.expectError(error.BadGroupConfig, validateGroups(&.{supported_groups.NamedGroup.fromInt(0x0a0a)}));
    try std.testing.expectError(error.BadGroupConfig, validateGroups(&.{ .x25519, .secp256r1, .x25519 }));

    var cert_buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert_buf, 0x91);
    try std.testing.expectError(error.BadGroupConfig, Server.init(std.testing.allocator, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .groups = &.{} }));
    try std.testing.expectError(error.BadGroupConfig, Server.init(std.testing.allocator, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .groups = &.{ .secp256r1, .secp256r1 } }));
    try std.testing.expectError(error.BadGroupConfig, Server.init(std.testing.allocator, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .groups = &.{.x448} }));
    var ok = try Server.init(std.testing.allocator, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
    defer ok.deinit();
    try std.testing.expectEqualSlices(supported_groups.NamedGroup, &.{ .x25519mlkem768, .x25519, .secp256r1 }, ok.config.groups);

    try std.testing.expectEqual(supported_groups.NamedGroup.x25519mlkem768, groupFromName("X25519MLKEM768").?);
    try std.testing.expectEqual(supported_groups.NamedGroup.x25519, groupFromName("x25519").?);
    try std.testing.expectEqual(supported_groups.NamedGroup.secp256r1, groupFromName("P-256").?);
    try std.testing.expectEqual(supported_groups.NamedGroup.secp256r1, groupFromName("secp256r1").?);
    try std.testing.expect(groupFromName("secp384r1") == null);
    try std.testing.expect(groupFromName("") == null);
}

test "group config: the configured order picks the key_share among a full client offer" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert_buf, 0x92);
    const cases = [_]struct { groups: []const supported_groups.NamedGroup, want: tls_keyshare.NamedGroup }{
        .{ .groups = &default_groups, .want = .x25519mlkem768 },
        .{ .groups = &.{ .x25519, .x25519mlkem768, .secp256r1 }, .want = .x25519 },
        .{ .groups = &.{ .secp256r1, .x25519 }, .want = .secp256r1 },
        // Only P-256 enabled: the client's hybrid and X25519 shares are ignored.
        .{ .groups = &.{.secp256r1}, .want = .secp256r1 },
        .{ .groups = &.{.x25519}, .want = .x25519 },
    };
    for (cases) |case| {
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .groups = case.groups });
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{fx.der} });
        defer client.deinit();
        try std.testing.expectEqual(@as(usize, 1), try groupTestDrive(&server, &client));
        try std.testing.expectEqual(case.want, server.selected_group);
        try std.testing.expectEqual(case.want.toInt(), client.negotiatedGroup().?.toInt());
    }
}

test "loopback: SecP256r1MLKEM768 is opt-in, ordered with X25519MLKEM768, and carries application data" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert_buf, 0x98);
    const cases = [_]struct {
        server_groups: []const supported_groups.NamedGroup,
        client_groups: []const supported_groups.NamedGroup,
        want: tls_keyshare.NamedGroup,
    }{
        .{
            .server_groups = &.{.secp256r1mlkem768},
            .client_groups = &.{.secp256r1mlkem768},
            .want = .secp256r1mlkem768,
        },
        .{
            .server_groups = &.{ .secp256r1mlkem768, .x25519mlkem768 },
            .client_groups = &.{ .x25519mlkem768, .secp256r1mlkem768 },
            .want = .secp256r1mlkem768,
        },
        .{
            .server_groups = &.{ .x25519mlkem768, .secp256r1mlkem768 },
            .client_groups = &.{ .secp256r1mlkem768, .x25519mlkem768 },
            .want = .x25519mlkem768,
        },
    };
    // The published default remains the existing three groups. The P-256 hybrid
    // is accepted only when an operator explicitly includes it in a policy.
    try std.testing.expectEqualSlices(
        supported_groups.NamedGroup,
        &.{ .x25519mlkem768, .x25519, .secp256r1 },
        &default_groups,
    );
    try validateGroups(&.{.secp256r1mlkem768});

    for (cases) |case| {
        var server = try Server.init(alloc, .{
            .cert_chain = &.{fx.der},
            .signing_key = fx.kp,
            .groups = case.server_groups,
        });
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{
            .server_name = "irc.test",
            .trust_anchors = &.{fx.der},
            .groups = case.client_groups,
        });
        defer client.deinit();
        try std.testing.expectEqual(@as(usize, 1), try groupTestDrive(&server, &client));
        try std.testing.expectEqual(case.want, server.selected_group);
        try std.testing.expectEqual(case.want.toInt(), client.negotiatedGroup().?.toInt());

        const down = try server.encrypt("p256 hybrid server message");
        defer alloc.free(down);
        const down_plain = try client.decrypt(down);
        defer alloc.free(down_plain);
        try std.testing.expectEqualStrings("p256 hybrid server message", down_plain);
        const up = try client.encrypt("p256 hybrid client message");
        defer alloc.free(up);
        const up_plain = try server.decrypt(up);
        defer alloc.free(up_plain);
        try std.testing.expectEqualStrings("p256 hybrid client message", up_plain);
    }

    // The strict hybrid-only policy still accepts only X25519MLKEM768; enabling
    // P-256 in the general registry does not widen this explicit profile.
    var only_x_server = try Server.init(alloc, .{
        .cert_chain = &.{fx.der},
        .signing_key = fx.kp,
        .groups = &tls_policy.hybrid_only_groups,
    });
    defer only_x_server.deinit();
    var p256_client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .trust_anchors = &.{fx.der},
        .groups = &.{.secp256r1mlkem768},
    });
    defer p256_client.deinit();
    const p256_hello = try p256_client.start();
    defer alloc.free(p256_hello);
    try std.testing.expectError(error.UnsupportedGroup, only_x_server.feed(p256_hello));
}

test "G5 server rejects malformed selected P-256 hybrid shares with illegal_parameter" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert_buf, 0x99);
    const Malformation = enum { bad_sec1_prefix, noncanonical_mlkem_key };
    for ([_]Malformation{ .bad_sec1_prefix, .noncanonical_mlkem_key }) |malformation| {
        var server = try Server.init(alloc, .{
            .cert_chain = &.{fx.der},
            .signing_key = fx.kp,
            .groups = &.{.secp256r1mlkem768},
        });
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{
            .server_name = "irc.test",
            .trust_anchors = &.{fx.der},
            .groups = &.{.secp256r1mlkem768},
            .grease = false,
        });
        defer client.deinit();
        const ch = try client.start();
        defer alloc.free(ch);
        const share = try clientHelloKeyShareForTest(ch, 0x11eb);
        switch (malformation) {
            .bad_sec1_prefix => share[0] = 0,
            .noncanonical_mlkem_key => @memset(share[ecdh_p256.public_length..], 0xff),
        }
        try std.testing.expectError(error.IllegalParameter, server.feed(ch));
        const alert = server.takeAlert(error.IllegalParameter) orelse return error.TestUnexpectedResult;
        defer alloc.free(alert);
        try std.testing.expectEqualSlices(u8, &.{ 21, 3, 3, 0, 2, 2, 47 }, alert);
    }
}

test "G5 server rejects duplicate, unadvertised and out-of-order groups and extra CH2 shares" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert_buf, 0x9a);
    const groups = [_]supported_groups.NamedGroup{ .secp256r1mlkem768, .x25519 };
    const Mutation = enum { duplicate_supported_group, unadvertised_key_share, out_of_order_key_shares };
    for ([_]Mutation{ .duplicate_supported_group, .unadvertised_key_share, .out_of_order_key_shares }) |mutation| {
        var server = try Server.init(alloc, .{
            .cert_chain = &.{fx.der},
            .signing_key = fx.kp,
            .groups = &groups,
        });
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{
            .server_name = "irc.test",
            .trust_anchors = &.{fx.der},
            .groups = &groups,
            .grease = false,
        });
        defer client.deinit();
        const ch = try client.start();
        defer alloc.free(ch);
        switch (mutation) {
            .duplicate_supported_group => {
                const data = try clientHelloExtensionDataForTest(ch, @backingInt(tls_extension.ExtensionType.supported_groups));
                std.mem.writeInt(u16, data[4..6], groups[0].toInt(), .big);
            },
            .unadvertised_key_share => try rewriteClientHelloKeyShareGroupForTest(ch, groups[1].toInt(), 0x11ee),
            .out_of_order_key_shares => {
                const data = try clientHelloExtensionDataForTest(ch, @backingInt(tls_extension.ExtensionType.supported_groups));
                std.mem.writeInt(u16, data[2..4], groups[1].toInt(), .big);
                std.mem.writeInt(u16, data[4..6], groups[0].toInt(), .big);
            },
        }
        try std.testing.expectError(error.IllegalParameter, server.feed(ch));
    }

    // ClientHello2 after HRR is constrained to one entry naming the requested
    // group. Feed a valid two-share hello into the CH2 parser to prove the extra
    // entry is rejected before key exchange.
    var server = try Server.init(alloc, .{
        .cert_chain = &.{fx.der},
        .signing_key = fx.kp,
        .groups = &groups,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .trust_anchors = &.{fx.der},
        .groups = &groups,
        .grease = false,
    });
    defer client.deinit();
    const ch = try client.start();
    defer alloc.free(ch);
    const record = (try completePlainRecord(ch)) orelse return error.TestUnexpectedResult;
    var offset: usize = 0;
    const hello = try parseHandshake(record.fragment, &offset);
    server.hrr_sent = true;
    server.hrr_group = .secp256r1mlkem768;
    server.hrr_suite = .tls_aes_128_gcm_sha256;
    server.ch1_sni_digest = sniDigest(sni.extractOptional(hello.raw));
    try std.testing.expectError(error.IllegalParameter, server.processClientHello(hello.body, hello.raw));

    // BoGo SecondClientHelloWrongCurve-TLS13: a single ClientHello2 share for
    // the wrong group gets illegal_parameter (alert 47), not silent fallback.
    var wrong_server = try Server.init(alloc, .{
        .cert_chain = &.{fx.der},
        .signing_key = fx.kp,
        .groups = &.{.secp256r1mlkem768},
    });
    defer wrong_server.deinit();
    var wrong_client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .trust_anchors = &.{fx.der},
        .groups = &.{.x25519},
        .grease = false,
    });
    defer wrong_client.deinit();
    const wrong_ch = try wrong_client.start();
    defer alloc.free(wrong_ch);
    const wrong_record = (try completePlainRecord(wrong_ch)) orelse return error.TestUnexpectedResult;
    var wrong_offset: usize = 0;
    const wrong_hello = try parseHandshake(wrong_record.fragment, &wrong_offset);
    wrong_server.hrr_sent = true;
    wrong_server.hrr_group = .secp256r1mlkem768;
    wrong_server.hrr_suite = .tls_aes_128_gcm_sha256;
    wrong_server.ch1_sni_digest = sniDigest(sni.extractOptional(wrong_hello.raw));
    try std.testing.expectError(error.IllegalParameter, wrong_server.feed(wrong_ch));
    const wrong_alert = wrong_server.takeAlert(error.IllegalParameter) orelse return error.TestUnexpectedResult;
    defer alloc.free(wrong_alert);
    try std.testing.expectEqualSlices(u8, &.{ 21, 3, 3, 0, 2, 2, 47 }, wrong_alert);
}

test "PQ groups SecP384r1MLKEM1024 and MLKEM512/768/1024 complete direct, HRR, and reject wrong sizes" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert_buf, 0xa3);
    const cases = [_]struct {
        group: supported_groups.NamedGroup,
        ks_group: tls_keyshare.NamedGroup,
        bad_len: usize,
    }{
        .{ .group = .secp384r1mlkem1024, .ks_group = .secp384r1mlkem1024, .bad_len = p384_hybrid_client_share_len - 1 },
        .{ .group = .mlkem512, .ks_group = .mlkem512, .bad_len = mlkem512_ek_len - 1 },
        .{ .group = .mlkem768, .ks_group = .mlkem768, .bad_len = mlkem_ek_len - 1 },
        .{ .group = .mlkem1024, .ks_group = .mlkem1024, .bad_len = mlkem1024_ek_len - 1 },
    };
    for (cases) |tc| {
        const groups = [_]supported_groups.NamedGroup{tc.group};
        // Direct handshake + application data.
        {
            var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .groups = &groups });
            defer server.deinit();
            var client = try tls_client.Client.init(alloc, .{
                .server_name = "irc.test",
                .trust_anchors = &.{fx.der},
                .groups = &groups,
                .grease = false,
            });
            defer client.deinit();
            try std.testing.expectEqual(@as(usize, 1), try groupTestDrive(&server, &client));
            try std.testing.expect(!server.hrr_sent);
            try std.testing.expectEqual(tc.ks_group, server.selected_group);
            try std.testing.expectEqual(tc.group, client.negotiatedGroup().?);
            const ct = try server.encrypt("pq-direct");
            defer alloc.free(ct);
            const pt = try client.decrypt(ct);
            defer alloc.free(pt);
            try std.testing.expectEqualStrings("pq-direct", pt);
        }
        // HRR handshake.
        {
            var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .groups = &groups });
            defer server.deinit();
            var client = try tls_client.Client.init(alloc, .{
                .server_name = "irc.test",
                .trust_anchors = &.{fx.der},
                .groups = &groups,
                .grease = false,
            });
            defer client.deinit();
            client.offerNoSharesForTest();
            try std.testing.expectEqual(@as(usize, 2), try groupTestDrive(&server, &client));
            try std.testing.expect(server.hrr_sent);
            try std.testing.expectEqual(tc.ks_group, server.selected_group);
            try std.testing.expectEqual(tc.group, client.negotiatedGroup().?);
        }
        // Truncated client share rejected with IllegalParameter.
        {
            var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .groups = &groups });
            defer server.deinit();
            const bad_share = try alloc.alloc(u8, tc.bad_len);
            defer alloc.free(bad_share);
            @memset(bad_share, 0x11);
            var ext_buf: [2048]u8 = undefined;
            var eb = try tls_extension.Builder.begin(&ext_buf);
            var ver_buf: [4]u8 = undefined;
            try eb.addTyped(.supported_versions, try tls_supported_versions.buildClient(&ver_buf, &.{tls_supported_versions.tls13}));
            var sg_buf: [4]u8 = undefined;
            try eb.addTyped(.supported_groups, try supported_groups.build(&sg_buf, &groups));
            var sig_buf: [4]u8 = undefined;
            try eb.addTyped(.signature_algorithms, try tls_signature_scheme.build(&sig_buf, &.{.ed25519}));
            var ks_buf: [1800]u8 = undefined;
            try eb.addTyped(.key_share, try tls_keyshare.buildClientShares(&ks_buf, &.{.{ .group = tc.ks_group, .key_exchange = bad_share }}));
            var ch_body: std.ArrayList(u8) = .empty;
            defer ch_body.deinit(alloc);
            try appendU16(alloc, &ch_body, 0x0303);
            try ch_body.appendNTimes(alloc, 0x22, 32);
            try ch_body.append(alloc, 0);
            try appendU16(alloc, &ch_body, 2);
            try appendU16(alloc, &ch_body, 0x1301);
            try ch_body.append(alloc, 1);
            try ch_body.append(alloc, 0);
            try ch_body.appendSlice(alloc, try eb.finish());
            var ch_msg: std.ArrayList(u8) = .empty;
            defer ch_msg.deinit(alloc);
            try writeHandshake(alloc, &ch_msg, .client_hello, ch_body.items);
            const rec = try writePlainRecord(alloc, .handshake, ch_msg.items);
            defer alloc.free(rec);
            try std.testing.expectError(error.IllegalParameter, server.feed(rec));
        }
    }
}

test "G5 SecP256r1MLKEM768 completes ECH plus HRR and carries application data" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var fx: EchHrrFixture = .{};
    try fx.init(0x9b);
    var server = try Server.init(alloc, .{
        .cert_chain = &.{fx.der},
        .signing_key = fx.kp,
        .ech_keys = &fx.ech_keys,
        .groups = &.{.secp256r1mlkem768},
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .trust_anchors = &.{fx.der},
        .ech_config_list = fx.ech_list,
        .groups = &.{.secp256r1mlkem768},
    });
    defer client.deinit();
    client.offerNoSharesForTest();
    try std.testing.expectEqual(@as(usize, 2), try groupTestDrive(&server, &client));
    try std.testing.expect(server.ech_accepted and server.hrr_sent);
    try std.testing.expectEqual(tls_keyshare.NamedGroup.secp256r1mlkem768, server.selected_group);
    try std.testing.expectEqual(@as(?bool, true), client.echAccepted());

    const down = try server.encrypt("ECH HRR P-256 hybrid downlink");
    defer alloc.free(down);
    const down_plain = try client.decrypt(down);
    defer alloc.free(down_plain);
    try std.testing.expectEqualStrings("ECH HRR P-256 hybrid downlink", down_plain);
    const up = try client.encrypt("ECH HRR P-256 hybrid uplink");
    defer alloc.free(up);
    const up_plain = try server.decrypt(up);
    defer alloc.free(up_plain);
    try std.testing.expectEqualStrings("ECH HRR P-256 hybrid uplink", up_plain);
}

test "G5 SecP256r1MLKEM768 PSK-DHE resumption completes after HRR with application data" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert_buf, 0x9c);
    const groups = [_]supported_groups.NamedGroup{.secp256r1mlkem768};
    var first_server = try Server.init(alloc, .{
        .cert_chain = &.{fx.der},
        .signing_key = fx.kp,
        .groups = &groups,
        .enable_session_tickets = true,
        .now_unix_seconds = 1_704_067_200,
        .max_early_data_size = 1,
    });
    defer first_server.deinit();
    var first_client = try tls_client.Client.init(alloc, .{
        .server_name = "irc.test",
        .trust_anchors = &.{fx.der},
        .groups = &groups,
    });
    defer first_client.deinit();
    try std.testing.expectEqual(@as(usize, 1), try groupTestDrive(&first_server, &first_client));
    const ticket_key = first_server.ticketKey();
    const ticket_record = (try first_server.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(ticket_record);
    _ = try first_client.decryptApp(ticket_record);
    const stored_ticket = first_client.takeSessionTicket() orelse return error.TestUnexpectedResult;
    defer alloc.free(stored_ticket);

    for ([_]bool{ false, true }) |fragmented| {
        var guard = tls_resumption.ReplayGuard{};
        var resumed_server = try Server.init(alloc, .{
            .cert_chain = &.{fx.der},
            .signing_key = fx.kp,
            .groups = &groups,
            .ticket_key = ticket_key,
            .now_unix_seconds = 1_704_067_200,
            .max_early_data_size = 1,
            .replay_guard = &guard,
        });
        defer resumed_server.deinit();
        var resumed_client = try tls_client.Client.init(alloc, .{
            .server_name = "irc.test",
            .trust_anchors = &.{fx.der},
            .groups = &groups,
        });
        defer resumed_client.deinit();
        try resumed_client.setSessionTicket(stored_ticket, 0);
        try resumed_client.setEarlyData("x");
        resumed_client.offerNoSharesForTest();
        const ch1 = try resumed_client.start();
        defer alloc.free(ch1);
        const first_record = (try completePlainRecord(ch1)) orelse return error.TestUnexpectedResult;
        const rejected_wire = ch1[first_record.wire_len..];
        // One application byte is carried in a 23-byte TLSCiphertext record
        // (5-byte header, 1-byte inner content type, and 16-byte AES-GCM tag).
        // EndOfEarlyData is sent only after server Finished accepts 0-RTT.
        try std.testing.expectEqual(@as(usize, 23), rejected_wire.len);

        const hrr = switch (try resumed_server.feed(if (fragmented) ch1[0..first_record.wire_len] else ch1)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(hrr);
        if (fragmented) {
            const split = @max(@as(usize, 1), rejected_wire.len / 2);
            try std.testing.expectEqual(.need_more, std.meta.activeTag(try resumed_server.feed(rejected_wire[0..split])));
            try std.testing.expectEqual(.need_more, std.meta.activeTag(try resumed_server.feed(rejected_wire[split..])));
        }

        const ch2 = switch (try resumed_client.feed(hrr)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(ch2);
        const flight = switch (try resumed_server.feed(ch2)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(flight);
        try std.testing.expectEqual(rejected_wire.len, @as(usize, @intCast(resumed_server.rejected_early_data_skipped)));
        try std.testing.expect(resumed_server.acceptedSessionTicket());
        try std.testing.expect(resumed_server.resumed);
        try std.testing.expectEqual(tls_keyshare.NamedGroup.secp256r1mlkem768, resumed_server.selected_group);
        try std.testing.expect(!resumed_server.earlyDataAccepted());
        try std.testing.expectEqual(@as(?bool, false), resumed_client.earlyDataAccepted());
        try std.testing.expect((try resumed_server.takeEarlyData()) == null);
        try std.testing.expectEqual(@as(usize, 0), guard.next);

        const cfin = switch (try resumed_client.feed(flight)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(cfin);
        try std.testing.expect(resumed_client.psk_accepted);
        _ = try resumed_server.feed(cfin);
        try std.testing.expect(resumed_client.handshakeDone() and resumed_server.handshakeDone());

        const down = try resumed_server.encrypt("PSK-DHE HRR P-256 hybrid downlink");
        defer alloc.free(down);
        const down_plain = try resumed_client.decrypt(down);
        defer alloc.free(down_plain);
        try std.testing.expectEqualStrings("PSK-DHE HRR P-256 hybrid downlink", down_plain);
        const up = try resumed_client.encrypt("PSK-DHE HRR P-256 hybrid uplink");
        defer alloc.free(up);
        const up_plain = try resumed_server.decrypt(up);
        defer alloc.free(up_plain);
        try std.testing.expectEqualStrings("PSK-DHE HRR P-256 hybrid uplink", up_plain);
    }
}

test "group config: HelloRetryRequest asks for the first configured group the client advertised" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert_buf, 0x93);
    const cases = [_]struct { groups: []const supported_groups.NamedGroup, want: tls_keyshare.NamedGroup }{
        .{ .groups = &default_groups, .want = .x25519mlkem768 },
        .{ .groups = &.{ .secp256r1, .x25519 }, .want = .secp256r1 },
        .{ .groups = &.{ .x25519, .secp256r1 }, .want = .x25519 },
    };
    for (cases) |case| {
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .groups = case.groups });
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{fx.der} });
        defer client.deinit();
        client.offerNoSharesForTest();
        try std.testing.expectEqual(@as(usize, 2), try groupTestDrive(&server, &client));
        try std.testing.expectEqual(case.want, server.hrr_group);
        try std.testing.expectEqual(case.want, server.selected_group);
        try std.testing.expectEqual(case.want.toInt(), client.negotiatedGroup().?.toInt());
    }
}

test "initial shares permit a single retry for an advertised group with and without ECH" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var fx: EchHrrFixture = .{};
    try fx.init(0x95);
    for ([_]bool{ false, true }) |use_ech| {
        for ([_]usize{ 1, 2 }) |count| {
            var server = try Server.init(alloc, .{
                .cert_chain = &.{fx.der},
                .signing_key = fx.kp,
                .ech_keys = &fx.ech_keys,
                .groups = &.{.x25519},
            });
            defer server.deinit();
            var client = try tls_client.Client.init(alloc, .{
                .server_name = "irc.test",
                .trust_anchors = &.{fx.der},
                .ech_config_list = if (use_ech) fx.ech_list else null,
                .initial_share_count = count,
            });
            defer client.deinit();
            const retry = count == 1;
            try std.testing.expectEqual(@as(usize, if (retry) 2 else 1), try groupTestDrive(&server, &client));
            const session = client.sessionInfo() orelse return error.TestUnexpectedResult;
            try std.testing.expectEqual(@as(?bool, if (use_ech) true else null), session.ech_accepted);
            try std.testing.expectEqual(retry, session.hello_retry_request);
            try std.testing.expectEqual(supported_groups.NamedGroup.x25519, session.group);
        }
    }
}

test "TLS hybrid-only policy survives ECH and HRR without classical fallback" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var fx: EchHrrFixture = .{};
    try fx.init(0x55);
    for ([_]bool{ false, true }) |retry| {
        var server = try Server.init(alloc, .{
            .cert_chain = &.{fx.der},
            .signing_key = fx.kp,
            .ech_keys = &fx.ech_keys,
            .groups = &.{ .x25519, .x25519mlkem768 },
        });
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{
            .server_name = "irc.test",
            .trust_anchors = &.{fx.der},
            .ech_config_list = fx.ech_list,
            .groups = &tls_policy.hybrid_only_groups,
            .initial_share_count = if (retry) 0 else null,
        });
        defer client.deinit();
        try std.testing.expectEqual(@as(usize, if (retry) 2 else 1), try groupTestDrive(&server, &client));
        try std.testing.expect(server.ech_accepted and client.echAccepted().?);
        const session = client.sessionInfo() orelse return error.TestUnexpectedResult;
        try std.testing.expect(session.ech_accepted == true and session.hello_retry_request == retry);
        try std.testing.expect(session.group == .x25519mlkem768 and session.certificate != null);
        try std.testing.expectEqual(supported_groups.NamedGroup.x25519mlkem768, client.negotiatedGroup().?);
        try std.testing.expectEqual(tls_keyshare.NamedGroup.x25519mlkem768, server.selected_group);
        try std.testing.expectEqual(tls_signature_scheme.SignatureScheme.ed25519, client.peerSignatureScheme().?);
    }
}

test "TLS hybrid-only server refuses a classical-only client" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert_buf, 0x96);
    var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .groups = &tls_policy.hybrid_only_groups });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{fx.der}, .groups = &.{ .x25519, .secp256r1 } });
    defer client.deinit();
    try std.testing.expectError(error.UnsupportedGroup, groupTestDrive(&server, &client));
    try std.testing.expect(!server.handshakeDone() and !server.hrr_sent);
    try std.testing.expect(client.negotiatedGroup() == null and client.peerSignatureScheme() == null);
}

test "group config: a client offering only disabled groups is refused with UnsupportedGroup" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert_buf, 0x94);
    var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .groups = &.{ .x25519, .secp256r1 } });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{fx.der} });
    defer client.deinit();
    client.offerOnlyHybridForTest(); // supported_groups and key_share: X25519MLKEM768 only
    const ch = try client.start();
    defer alloc.free(ch);
    try std.testing.expectError(error.UnsupportedGroup, server.feed(ch));
    try std.testing.expect(!server.hrr_sent);
}

// ── RFC 8701 GREASE: the server ignores every reserved value ────────────────

const GreaseHelloOptions = struct {
    /// Cipher suites, GREASE first (Chrome order).
    suites: []const u16 = &.{ 0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xcca9, 0x009c, 0x002f, 0x0035 },
    groups: []const u16 = &.{ 0x5a5a, 0x11ec, 0x001d, 0x0017, 0x0018 },
    versions: []const u16 = &.{ 0x7a7a, 0x0304, 0x0303 },
    /// Include the real hybrid and X25519 shares after the GREASE share.
    real_shares: bool = true,
    /// Include a GREASE `encrypted_client_hello` (draft-ietf-tls-esni §6.2).
    grease_ech: bool = true,
};

/// A Chrome-shaped TLS 1.3 ClientHello record (2025-era field order) with RFC
/// 8701 GREASE in cipher_suites, supported_groups, key_share (1-byte entry),
/// signature_algorithms, supported_versions, ALPN, psk_key_exchange_modes, and
/// two GREASE extensions (empty first, 1-byte last), plus a GREASE ECH.
fn greaseChromeHello(alloc: Allocator, opts: GreaseHelloOptions, hybrid: *const kx.HybridKx.KeyPair, x_pub: []const u8) ![]u8 {
    var exts: std.ArrayList(u8) = .empty;
    defer exts.deinit(alloc);
    const addExt = struct {
        fn f(a: Allocator, list: *std.ArrayList(u8), typ: u16, data: []const u8) !void {
            try appendU16(a, list, typ);
            try appendU16(a, list, @intCast(data.len));
            try list.appendSlice(a, data);
        }
    }.f;
    var scratch: std.ArrayList(u8) = .empty;
    defer scratch.deinit(alloc);

    try addExt(alloc, &exts, 0x8a8a, ""); // GREASE, empty
    try addExt(alloc, &exts, 0, "\x00\x0b\x00\x00\x08irc.test"); // server_name
    try addExt(alloc, &exts, 23, ""); // extended_master_secret
    try addExt(alloc, &exts, 0xff01, &.{0}); // renegotiation_info
    scratch.clearRetainingCapacity();
    try appendU16(alloc, &scratch, @intCast(opts.groups.len * 2));
    for (opts.groups) |g| try appendU16(alloc, &scratch, g);
    try addExt(alloc, &exts, 10, scratch.items);
    try addExt(alloc, &exts, 11, &.{ 1, 0 }); // ec_point_formats
    try addExt(alloc, &exts, 35, ""); // session_ticket
    try addExt(alloc, &exts, 16, "\x00\x0f\x02\x0a\x0a\x02h2\x08http/1.1"); // ALPN: GREASE, h2, http/1.1
    try addExt(alloc, &exts, 5, &.{ 1, 0, 0, 0, 0 }); // status_request
    // Chrome's signature_algorithms plus ed25519 (as Firefox sends): the GREASE
    // fixture servers use an Ed25519 leaf, and RFC 8446 §4.4.3 now requires the
    // CertificateVerify scheme to be one the client offered.
    try addExt(alloc, &exts, 13, &.{ 0x00, 0x14, 0x6a, 0x6a, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x08, 0x07 });
    try addExt(alloc, &exts, 18, ""); // signed_certificate_timestamp
    scratch.clearRetainingCapacity();
    try appendU16(alloc, &scratch, 0); // patched below
    try appendU16(alloc, &scratch, opts.groups[0]);
    try appendU16(alloc, &scratch, 1);
    try scratch.append(alloc, 0); // 1-byte GREASE key share
    if (opts.real_shares) {
        const share = hybrid.publicShare();
        try appendU16(alloc, &scratch, 0x11ec);
        try appendU16(alloc, &scratch, @intCast(share.mlkem_public_key.len + share.x25519_public_key.len));
        try scratch.appendSlice(alloc, &share.mlkem_public_key);
        try scratch.appendSlice(alloc, &share.x25519_public_key);
        try appendU16(alloc, &scratch, 0x001d);
        try appendU16(alloc, &scratch, @intCast(x_pub.len));
        try scratch.appendSlice(alloc, x_pub);
    }
    std.mem.writeInt(u16, scratch.items[0..2], @intCast(scratch.items.len - 2), .big);
    try addExt(alloc, &exts, 51, scratch.items);
    try addExt(alloc, &exts, 45, &.{ 2, 0x4a, 0x01 }); // psk_key_exchange_modes: GREASE mode, psk_dhe_ke
    scratch.clearRetainingCapacity();
    try scratch.append(alloc, @intCast(opts.versions.len * 2));
    for (opts.versions) |v| try appendU16(alloc, &scratch, v);
    try addExt(alloc, &exts, 43, scratch.items);
    try addExt(alloc, &exts, 27, &.{ 2, 0, 2 }); // compress_certificate: brotli
    try addExt(alloc, &exts, 0x44cd, &.{ 0, 3, 2, 'h', '2' }); // application_settings
    if (opts.grease_ech) {
        // ECHClientHello outer: HKDF-SHA256 / AES-128-GCM, random config_id,
        // 32-byte enc and a 144+16-byte payload, as Chrome's GREASE ECH.
        scratch.clearRetainingCapacity();
        try scratch.append(alloc, 0);
        try appendU16(alloc, &scratch, 0x0001);
        try appendU16(alloc, &scratch, 0x0001);
        try scratch.append(alloc, 0xb7);
        try appendU16(alloc, &scratch, 32);
        try scratch.appendNTimes(alloc, 0x9c, 32);
        try appendU16(alloc, &scratch, 160);
        try scratch.appendNTimes(alloc, 0x3d, 160);
        try addExt(alloc, &exts, ech.extension_type, scratch.items);
    }
    try addExt(alloc, &exts, 0x9a9a, &.{0}); // GREASE, 1 byte

    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(alloc);
    try appendU16(alloc, &body, 0x0303);
    try body.appendNTimes(alloc, 0x11, 32);
    try body.append(alloc, 32);
    try body.appendNTimes(alloc, 0x22, 32);
    try appendU16(alloc, &body, @intCast(opts.suites.len * 2));
    for (opts.suites) |s| try appendU16(alloc, &body, s);
    try body.appendSlice(alloc, &.{ 1, 0 });
    try appendU16(alloc, &body, @intCast(exts.items.len));
    try body.appendSlice(alloc, exts.items);
    var hs: std.ArrayList(u8) = .empty;
    defer hs.deinit(alloc);
    try writeHandshake(alloc, &hs, .client_hello, body.items);
    return writePlainRecord(alloc, .handshake, hs.items);
}

const ParsedServerHello = struct { suite: u16, group: u16, version: u16, hrr: bool, grease_seen: bool };

fn parseServerHelloForTest(flight: []const u8) !ParsedServerHello {
    const rec = (try completePlainRecord(flight)) orelse return error.TestUnexpectedResult;
    var off: usize = 0;
    const msg = try parseHandshake(rec.fragment, &off);
    try std.testing.expectEqual(HandshakeType.server_hello, msg.typ);
    var c = Cursor.init(msg.body);
    _ = try c.readU16();
    const random = try c.take(32);
    _ = try c.take(try c.readU8());
    var out: ParsedServerHello = .{ .suite = try c.readU16(), .group = 0, .version = 0, .hrr = std.mem.eql(u8, random, &hello_retry_request_random), .grease_seen = false };
    _ = try c.readU8();
    var it = tls_extension.Iterator.init(try c.take(try c.readU16()));
    while (try it.next()) |ext| {
        if (tls_grease.isGrease(ext.ext_type)) out.grease_seen = true;
        switch (ext.typed()) {
            .supported_versions => out.version = std.mem.readInt(u16, ext.data[0..2], .big),
            .key_share => out.group = std.mem.readInt(u16, ext.data[0..2], .big),
            else => {},
        }
    }
    return out;
}

test "GREASE (RFC 8701 §3.2): a Chrome-shaped GREASE-laden ClientHello negotiates only real values" {
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert_buf, 0x95);
    var hy_seed: [kx.HybridKx.seed_len]u8 = @splat(0x61);
    var hybrid = try kx.HybridKx.generateDeterministic(hy_seed);
    defer hybrid.wipe();
    @memset(&hy_seed, 0);
    var x_pair = try kx.X25519Kx.generateDeterministic(@splat(0x62));
    defer x_pair.wipe();

    const cases = [_]struct { groups: []const supported_groups.NamedGroup, want: u16 }{
        .{ .groups = &default_groups, .want = 0x11ec },
        .{ .groups = &.{ .x25519, .x25519mlkem768 }, .want = 0x001d },
    };
    for (cases) |case| {
        var server = try Server.init(alloc, .{
            .cert_chain = &.{fx.der},
            .signing_key = fx.kp,
            .alpn_protocols = &.{ "h2", "http/1.1" },
            .groups = case.groups,
        });
        defer server.deinit();
        const ch = try greaseChromeHello(alloc, .{}, &hybrid, &x_pair.public_key);
        defer alloc.free(ch);
        const flight = switch (try server.feed(ch)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(flight);
        const sh = try parseServerHelloForTest(flight);
        try std.testing.expect(!sh.hrr);
        try std.testing.expect(!sh.grease_seen);
        try std.testing.expect(!tls_grease.isGrease(sh.suite));
        try std.testing.expect(sh.suite == 0x1301 or sh.suite == 0x1302 or sh.suite == 0x1303);
        try std.testing.expectEqual(case.want, sh.group);
        try std.testing.expectEqual(@as(u16, 0x0304), sh.version);
        try std.testing.expectEqualStrings("h2", server.selectedAlpn().?);
        // The GREASE ECH is an offer we cannot open: ignored, never accepted.
        try std.testing.expect(!server.ech_accepted);
    }
}

test "GREASE: a GREASE-only key_share draws a HelloRetryRequest for a real group, never the GREASE one" {
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert_buf, 0x96);
    var hybrid = try kx.HybridKx.generateDeterministic(@splat(0x63));
    defer hybrid.wipe();
    var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
    defer server.deinit();
    const ch = try greaseChromeHello(alloc, .{ .real_shares = false, .groups = &.{ 0x5a5a, 0x001d } }, &hybrid, &.{});
    defer alloc.free(ch);
    const flight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(flight);
    const hrr = try parseServerHelloForTest(flight);
    try std.testing.expect(hrr.hrr);
    try std.testing.expectEqual(@as(u16, 0x001d), hrr.group);
    try std.testing.expect(!hrr.grease_seen);
}

test "GREASE: a ClientHello offering only GREASE suites, versions or groups is refused" {
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert_buf, 0x97);
    var hybrid = try kx.HybridKx.generateDeterministic(@splat(0x64));
    defer hybrid.wipe();
    var x_pair = try kx.X25519Kx.generateDeterministic(@splat(0x65));
    defer x_pair.wipe();
    const cases = [_]struct { opts: GreaseHelloOptions, want: anyerror }{
        .{ .opts = .{ .suites = &.{ 0x2a2a, 0x3a3a } }, .want = error.UnsupportedCipherSuite },
        .{ .opts = .{ .versions = &.{ 0x7a7a, 0x0303 } }, .want = error.ProtocolVersion },
        .{ .opts = .{ .real_shares = false, .groups = &.{0x5a5a} }, .want = error.UnsupportedGroup },
    };
    for (cases) |case| {
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
        defer server.deinit();
        const ch = try greaseChromeHello(alloc, case.opts, &hybrid, &x_pair.public_key);
        defer alloc.free(ch);
        try std.testing.expectError(case.want, server.feed(ch));
        try std.testing.expect(!server.hrr_sent);
    }
}

test "GREASE loopback: a GREASE-sending client completes with ALPN against the server" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert_buf, 0x98);
    for ([_]bool{ false, true }) |hrr| {
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .alpn_protocols = &.{"irc"} });
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{fx.der}, .alpn_protocols = &.{"irc"}, .grease = true });
        defer client.deinit();
        try std.testing.expect(client.grease != null);
        if (hrr) client.offerNoSharesForTest();
        try std.testing.expectEqual(@as(usize, if (hrr) 2 else 1), try groupTestDrive(&server, &client));
        try std.testing.expectEqualStrings("irc", server.selectedAlpn().?);
        try std.testing.expectEqualStrings("irc", client.selected_alpn.?);
    }
}

test "ECH GREASE (draft-ietf-tls-esni §6.2): the server treats it as an undecryptable offer and the client ignores retry_configs" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var fx: EchHrrFixture = .{};
    try fx.init(0x5b);
    // (server with ECH keys + retry list, server without ECH) × (HRR or not)
    for ([_]bool{ true, false }) |with_keys| for ([_]bool{ false, true }) |hrr| {
        var server = try Server.init(alloc, .{
            .cert_chain = &.{fx.der},
            .signing_key = fx.kp,
            .ech_keys = if (with_keys) &fx.ech_keys else &.{},
            .ech_retry_config_list = if (with_keys) fx.ech_list else &.{},
        });
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{fx.der}, .ech_grease = true });
        defer client.deinit();
        if (hrr) client.offerNoSharesForTest();
        try std.testing.expectEqual(@as(usize, if (hrr) 2 else 1), try groupTestDrive(&server, &client));
        try std.testing.expect(!client.echOffered());
        try std.testing.expect(client.ech_grease_ext != null);
        try std.testing.expect(!server.ech_accepted);
        try std.testing.expectEqual(with_keys, server.ech_offered);
        // §6.2: the client MUST NOT save retry_configs received after GREASE.
        try std.testing.expect(client.echRetryConfigs() == null);
    };
}

test "ECH GREASE: syntactically broken retry_configs abort the GREASE-ECH client (draft-ietf-tls-esni §6.2)" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var fx: EchHrrFixture = .{};
    try fx.init(0x5c);
    const malformed_retry = try malformedNestedEchConfigListForTest(alloc, fx.ech_list);
    defer alloc.free(malformed_retry);
    var server = try Server.init(alloc, .{
        .cert_chain = &.{fx.der},
        .signing_key = fx.kp,
        .ech_keys = &fx.ech_keys,
        .ech_retry_config_list = malformed_retry,
    });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "irc.test", .trust_anchors = &.{fx.der}, .ech_grease = true });
    defer client.deinit();
    const ch = try client.start();
    defer alloc.free(ch);
    const flight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(flight);
    try std.testing.expectError(error.DecodeError, client.feed(flight));
    try std.testing.expect(client.echRetryConfigs() == null);
}

// ---- Armor wave 3 conformance (BoGo-found defects) ----

const ConfPsk = struct {
    /// (identity bytes) per entry; `real` marks the one whose binder is computed.
    identities: []const []const u8,
    /// Binder lengths per entry (placeholders are zero bytes).
    binder_lens: []const u8,
    /// Index whose binder is computed over the truncated ClientHello with `psk`.
    compute: ?usize = null,
    psk: []const u8 = &.{},
    /// Flip one bit in the computed binder (an invalid binder).
    corrupt: bool = false,
};

const ConfHello = struct {
    legacy_version: u16 = 0x0303,
    suites: []const u16 = &.{0x1301},
    compression: []const u8 = &.{0},
    sig_algs: ?[]const u16 = &.{ 0x0807, 0x0403, 0x0804 },
    cert_schemes: ?[]const u8 = null,
    groups: bool = true,
    key_share: bool = true,
    key_share_trailing: bool = false,
    alpn: ?[]const u8 = null,
    sni: ?[]const u8 = null,
    psk_modes: ?[]const u8 = null,
    psk: ?ConfPsk = null,
    psk_not_last: bool = false,
    trailing: []const u8 = &.{},
};

/// A hand-built TLS 1.3 ClientHello record for conformance tests. The
/// pre_shared_key extension (when present) is last unless `psk_not_last`, and a
/// requested binder is computed exactly as RFC 8446 §4.2.11.2 specifies over the
/// ClientHello truncated before the binders list.
fn confHello(alloc: Allocator, opts: ConfHello) ![]u8 {
    var exts: std.ArrayList(u8) = .empty;
    defer exts.deinit(alloc);
    const add = struct {
        fn f(a: Allocator, list: *std.ArrayList(u8), typ: u16, data: []const u8) !void {
            try appendU16(a, list, typ);
            try appendU16(a, list, @intCast(data.len));
            try list.appendSlice(a, data);
        }
    }.f;
    var scratch: std.ArrayList(u8) = .empty;
    defer scratch.deinit(alloc);

    try add(alloc, &exts, 43, &.{ 2, 0x03, 0x04 });
    if (opts.groups) try add(alloc, &exts, 10, &.{ 0, 2, 0x00, 0x1d });
    if (opts.key_share) {
        const pk = X25519.recoverPublicKey(@splat(0x42));
        scratch.clearRetainingCapacity();
        try appendU16(alloc, &scratch, if (opts.key_share_trailing) 37 else 36);
        try appendU16(alloc, &scratch, 0x001d);
        try appendU16(alloc, &scratch, 32);
        try scratch.appendSlice(alloc, &pk);
        if (opts.key_share_trailing) try scratch.append(alloc, 0);
        try add(alloc, &exts, 51, scratch.items);
    }
    if (opts.sig_algs) |list| {
        scratch.clearRetainingCapacity();
        try appendU16(alloc, &scratch, @intCast(list.len * 2));
        for (list) |v| try appendU16(alloc, &scratch, v);
        try add(alloc, &exts, 13, scratch.items);
    }
    if (opts.cert_schemes) |data| try add(alloc, &exts, 50, data);
    if (opts.alpn) |data| try add(alloc, &exts, 16, data);
    if (opts.sni) |data| try add(alloc, &exts, 0, data);
    if (opts.psk_modes) |data| try add(alloc, &exts, 45, data);
    var binders_total: usize = 0;
    if (opts.psk) |psk| {
        scratch.clearRetainingCapacity();
        var ids_len: usize = 0;
        for (psk.identities) |id| ids_len += 2 + id.len + 4;
        try appendU16(alloc, &scratch, @intCast(ids_len));
        for (psk.identities) |id| {
            try appendU16(alloc, &scratch, @intCast(id.len));
            try scratch.appendSlice(alloc, id);
            try scratch.appendSlice(alloc, &.{ 0, 0, 0, 0 });
        }
        var b_len: usize = 0;
        for (psk.binder_lens) |l| b_len += 1 + l;
        try appendU16(alloc, &scratch, @intCast(b_len));
        for (psk.binder_lens) |l| {
            try scratch.append(alloc, l);
            try scratch.appendNTimes(alloc, 0, l);
        }
        binders_total = 2 + b_len;
        try add(alloc, &exts, 41, scratch.items);
        if (opts.psk_not_last) try add(alloc, &exts, 21, ""); // padding after PSK
    }

    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(alloc);
    try appendU16(alloc, &body, opts.legacy_version);
    try body.appendNTimes(alloc, 0x11, 32);
    try body.append(alloc, 32);
    try body.appendNTimes(alloc, 0x22, 32);
    try appendU16(alloc, &body, @intCast(opts.suites.len * 2));
    for (opts.suites) |s| try appendU16(alloc, &body, s);
    try body.append(alloc, @intCast(opts.compression.len));
    try body.appendSlice(alloc, opts.compression);
    try appendU16(alloc, &body, @intCast(exts.items.len));
    try body.appendSlice(alloc, exts.items);
    try body.appendSlice(alloc, opts.trailing);
    var hs: std.ArrayList(u8) = .empty;
    defer hs.deinit(alloc);
    try writeHandshake(alloc, &hs, .client_hello, body.items);

    if (opts.psk) |psk| if (psk.compute) |index| {
        std.debug.assert(!opts.psk_not_last and opts.trailing.len == 0);
        const list_start = hs.items.len - binders_total;
        var slot = list_start + 2;
        for (psk.binder_lens[0..index]) |l| slot += 1 + l;
        slot += 1;
        const truncated = hs.items[0..list_start];
        var early = Sha256.earlySecret(psk.psk);
        defer early.wipe();
        var binder_key = try Sha256.deriveSecret(&early, "res binder", &Sha256.emptyTranscriptHash());
        defer binder_key.wipe();
        var binder = tls_finished.For(Sha256).verifyData(binder_key.declassify(), Sha256.transcriptHash(truncated));
        if (psk.corrupt) binder[0] ^= 1;
        const want_len = psk.binder_lens[index];
        @memcpy(hs.items[slot..][0..want_len], binder[0..want_len]);
    };
    return writePlainRecord(alloc, .handshake, hs.items);
}

fn confFeedOk(server: *Server, rec: []const u8) !void {
    const out = switch (try server.feed(rec)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    server.allocator.free(out);
}

test "conformance (RFC 8446 §4.4.3 / §4.2.3): CertificateVerify uses a scheme from the client's signature_algorithms" {
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try exploitServerFixture(&cert_buf, 0x61);
    {
        // Ed25519 leaf: only ed25519 can be produced.
        const Case = struct { sigs: ?[]const u16, want: anyerror!u16 };
        const cases = [_]Case{
            .{ .sigs = &.{ 0x0403, 0x0807 }, .want = 0x0807 },
            .{ .sigs = &.{ 0x0403, 0x0804 }, .want = error.NoCommonSignatureAlgorithms },
            .{ .sigs = null, .want = error.MissingExtension },
            .{ .sigs = &.{}, .want = error.BadHandshake },
        };
        for (cases) |case| {
            var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
            defer server.deinit();
            const ch = try confHello(alloc, .{ .sig_algs = case.sigs });
            defer alloc.free(ch);
            if (case.want) |want| {
                try confFeedOk(&server, ch);
                try std.testing.expectEqual(want, server.cert_verify_scheme);
            } else |want_err| {
                try std.testing.expectError(want_err, server.feed(ch));
            }
        }
    }
    {
        // RSA leaf: rsa_pss_rsae_sha256/384/512 in server order, never PKCS#1.
        const x509_selfsign = @import("../proto/x509_selfsign.zig");
        const rsa_key = rsaTestPrivateKey();
        var rsa_buf: [2048]u8 = undefined;
        const der = try x509_selfsign.buildSelfSignedRsa(&rsa_buf, .{
            .common_name = "irc.test",
            .not_before = 1_704_067_200,
            .not_after = 4_102_444_800,
            .serial = &.{ 0x52, 0x61 },
            .public_modulus = rsa_key.n,
            .public_exponent = rsa_key.e,
            .private_key = rsa_key,
            .dns_names = &.{"irc.test"},
            .is_ca = true,
        });
        const Case = struct { sigs: []const u16, want: anyerror!u16 };
        const cases = [_]Case{
            .{ .sigs = &.{0x0805}, .want = 0x0805 },
            .{ .sigs = &.{0x0806}, .want = 0x0806 },
            .{ .sigs = &.{ 0x0806, 0x0804 }, .want = 0x0804 },
            .{ .sigs = &.{ 0x0401, 0x0501 }, .want = error.NoCommonSignatureAlgorithms },
        };
        for (cases) |case| {
            var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .rsa_signing_key = rsa_key });
            defer server.deinit();
            const ch = try confHello(alloc, .{ .sig_algs = case.sigs });
            defer alloc.free(ch);
            if (case.want) |want| {
                try confFeedOk(&server, ch);
                try std.testing.expectEqual(want, server.cert_verify_scheme);
            } else |want_err| {
                try std.testing.expectError(want_err, server.feed(ch));
                const alert = server.takeAlert(want_err).?;
                defer alloc.free(alert);
                // Plaintext (pre-ServerHello) handshake_failure.
                try std.testing.expectEqualSlices(u8, &.{ 21, 3, 3, 0, 2, 2, 40 }, alert);
            }
        }
    }
}

test "conformance (RFC 8017 §9.1.1): rsa_pss is only selected when the modulus fits salt = hash length" {
    var n1024: [128]u8 = @splat(0xff);
    var n2048: [256]u8 = @splat(0xff);
    n1024[0] = 0xc3;
    n2048[0] = 0x80;
    const k1024 = rsa_sign.PrivateKey{ .n = &n1024, .e = &.{ 1, 0, 1 }, .d = &.{1} };
    const k2048 = rsa_sign.PrivateKey{ .n = &n2048, .e = &.{ 1, 0, 1 }, .d = &.{1} };
    try std.testing.expect(rsaPssFits(k1024, .sha256));
    try std.testing.expect(rsaPssFits(k1024, .sha384));
    // emLen 128 < 2*64 + 2: RSA-1024 cannot carry PSS-SHA512 (BoGo RSA-PSS-Large).
    try std.testing.expect(!rsaPssFits(k1024, .sha512));
    try std.testing.expect(rsaPssFits(k2048, .sha512));
}

test "conformance (RFC 8446 §4.1.2 / §4.2.1): legacy_version, compression and trailing-byte rules" {
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try exploitServerFixture(&cert_buf, 0x62);
    const Case = struct { opts: ConfHello, want: ?anyerror };
    const cases = [_]Case{
        .{ .opts = .{ .legacy_version = 0x1234 }, .want = null }, // IgnoreLegacyVersion-TLS13
        .{ .opts = .{ .legacy_version = 0x0400 }, .want = null }, // VersionTolerance-TLS13
        .{ .opts = .{ .legacy_version = 0x0301 }, .want = null },
        .{ .opts = .{ .legacy_version = 0x0300 }, .want = error.ProtocolVersion },
        .{ .opts = .{ .compression = &.{ 1, 0 } }, .want = error.IllegalParameter }, // ExtraCompressionMethods-TLS13
        .{ .opts = .{ .compression = &.{1} }, .want = error.IllegalParameter }, // NoNullCompression-TLS13
        .{ .opts = .{ .trailing = &.{0} }, .want = error.BadHandshake }, // TrailingMessageData-TLS13-ClientHello
    };
    for (cases) |case| {
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
        defer server.deinit();
        const ch = try confHello(alloc, case.opts);
        defer alloc.free(ch);
        if (case.want) |want| {
            try std.testing.expectError(want, server.feed(ch));
        } else try confFeedOk(&server, ch);
    }
}

test "conformance (RFC 8446 §9.2 / §4.2.8): key_share and supported_groups pairing and strict key_share parsing" {
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try exploitServerFixture(&cert_buf, 0x63);
    const Case = struct { opts: ConfHello, want: anyerror };
    const cases = [_]Case{
        // supported_groups without key_share: missing_extension, not a HelloRetryRequest.
        .{ .opts = .{ .key_share = false }, .want = error.MissingExtension },
        // key_share without supported_groups.
        .{ .opts = .{ .groups = false }, .want = error.MissingExtension },
        // A trailing byte inside KeyShareClientHello.
        .{ .opts = .{ .key_share_trailing = true }, .want = error.BadHandshake },
    };
    for (cases) |case| {
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
        defer server.deinit();
        const ch = try confHello(alloc, case.opts);
        defer alloc.free(ch);
        try std.testing.expectError(case.want, server.feed(ch));
    }
    var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
    defer server.deinit();
    const missing = try confHello(alloc, .{ .key_share = false });
    defer alloc.free(missing);
    try std.testing.expectError(error.MissingExtension, server.feed(missing));
    const alert = server.takeAlert(error.MissingExtension).?;
    defer alloc.free(alert);
    try std.testing.expectEqualSlices(u8, &.{ 21, 3, 3, 0, 2, 2, 109 }, alert);
}

test "conformance (RFC 7301 §3.1-3.2 / RFC 6066 §3): ALPN refusal, empty names and SNI trailing data" {
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try exploitServerFixture(&cert_buf, 0x64);
    const alpn_h2 = "\x00\x03\x02h2";
    const alpn_h2_irc = "\x00\x07\x02h2\x03irc";
    const alpn_empty = "\x00\x04\x00\x02h2";
    const sni_ok = "\x00\x06\x00\x00\x03a.b";
    const sni_trailing = "\x00\x06\x00\x00\x03a.b\xff";
    const Case = struct { opts: ConfHello, alpn: []const []const u8 = &.{"irc"}, fatal: bool = true, want: anyerror!?[]const u8 };
    const cases = [_]Case{
        .{ .opts = .{ .alpn = alpn_h2 }, .want = error.NoApplicationProtocol },
        .{ .opts = .{ .alpn = alpn_h2 }, .fatal = false, .want = null },
        .{ .opts = .{}, .want = null }, // a plain IRC client offers no ALPN
        .{ .opts = .{ .alpn = alpn_h2_irc }, .want = "irc" },
        .{ .opts = .{ .alpn = alpn_h2 }, .alpn = &.{}, .want = null }, // ALPN not configured
        .{ .opts = .{ .alpn = alpn_empty }, .want = error.BadHandshake },
        .{ .opts = .{ .alpn = alpn_empty }, .alpn = &.{}, .want = error.BadHandshake },
        .{ .opts = .{ .sni = sni_ok }, .want = null },
        .{ .opts = .{ .sni = sni_trailing }, .want = error.BadHandshake },
    };
    for (cases) |case| {
        var server = try Server.init(alloc, .{
            .cert_chain = &.{fx.der},
            .signing_key = fx.kp,
            .alpn_protocols = case.alpn,
            .alpn_mismatch_fatal = case.fatal,
        });
        defer server.deinit();
        const ch = try confHello(alloc, case.opts);
        defer alloc.free(ch);
        if (case.want) |want| {
            try confFeedOk(&server, ch);
            if (want) |name| {
                try std.testing.expectEqualStrings(name, server.selectedAlpn().?);
            } else try std.testing.expect(server.selectedAlpn() == null);
        } else |want_err| {
            try std.testing.expectError(want_err, server.feed(ch));
            if (want_err == error.NoApplicationProtocol) {
                const alert = server.takeAlert(want_err).?;
                defer alloc.free(alert);
                try std.testing.expectEqualSlices(u8, &.{ 21, 3, 3, 0, 2, 2, 120 }, alert);
            }
        }
    }
}

/// Mint a real TLS 1.3 ticket with `tls_client` and return its ticket key and
/// the client's serialized stored session (caller frees).
fn confMintTicket(alloc: Allocator, der: []const u8, kp: Ed25519.KeyPair) !struct { key: tls_resumption.TicketKey, stored: []u8 } {
    const tls_client = @import("tls_client.zig");
    var server = try Server.init(alloc, .{ .cert_chain = &.{der}, .signing_key = kp, .enable_session_tickets = true });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "exploit.test", .trust_anchors = &.{der} });
    defer client.deinit();
    const ch = try client.start();
    defer alloc.free(ch);
    const sflight = switch (try server.feed(ch)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sflight);
    const cfin = switch (try client.feed(sflight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cfin);
    _ = try server.feed(cfin);
    const ticket_record = (try server.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(ticket_record);
    try std.testing.expectEqual(tls_client.AppRead.control, try client.decryptApp(ticket_record));
    const stored = client.takeSessionTicket() orelse return error.TestUnexpectedResult;
    return .{ .key = server.ticketKey(), .stored = stored };
}

test "conformance (RFC 8446 §4.2.11 / §4.2.9): PSK identity selection, binder validation and structure" {
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try exploitServerFixture(&cert_buf, 0x65);
    const minted = try confMintTicket(alloc, fx.der, fx.kp);
    defer alloc.free(minted.stored);
    const session = try tls_resumption.decodeStoredSession(minted.stored);
    // The SHA-256 binder helper needs a SHA-256 suite (AES-128-GCM or ChaCha20).
    try std.testing.expect(session.suite == 0x1301 or session.suite == 0x1303);
    const suites = [_]u16{session.suite};
    const modes = "\x01\x01"; // psk_dhe_ke
    const sni_exploit = "\x00\x0f\x00\x00\x0cexploit.test";

    const Expect = union(enum) { resumed: u16, full, err: anyerror };
    const Case = struct { opts: ConfHello, want: Expect };
    const cases = [_]Case{
        // One valid identity resumes at index 0.
        .{ .opts = .{ .suites = &suites, .sni = sni_exploit, .psk_modes = modes, .psk = .{ .identities = &.{session.ticket}, .binder_lens = &.{32}, .compute = 0, .psk = session.psk } }, .want = .{ .resumed = 0 } },
        // An unusable identity first is skipped; the second one is selected
        // (BoGo ExtraPSKIdentity-TLS13; before: never resumed with >1 identity).
        .{ .opts = .{ .suites = &suites, .sni = sni_exploit, .psk_modes = modes, .psk = .{ .identities = &.{ "not-a-ticket", session.ticket }, .binder_lens = &.{ 32, 32 }, .compute = 1, .psk = session.psk } }, .want = .{ .resumed = 1 } },
        // An invalid binder for the selected identity aborts (before: silent
        // full handshake). BoGo Resume-Server-InvalidPSKBinder.
        .{ .opts = .{ .suites = &suites, .sni = sni_exploit, .psk_modes = modes, .psk = .{ .identities = &.{session.ticket}, .binder_lens = &.{32}, .compute = 0, .psk = session.psk, .corrupt = true } }, .want = .{ .err = error.PskBinderMismatch } },
        // A wrong-length binder aborts. BoGo Resume-Server-BinderWrongLength.
        .{ .opts = .{ .suites = &suites, .sni = sni_exploit, .psk_modes = modes, .psk = .{ .identities = &.{session.ticket}, .binder_lens = &.{31}, .compute = 0, .psk = session.psk } }, .want = .{ .err = error.PskBinderMismatch } },
        // Identity/binder count mismatch: illegal_parameter.
        .{ .opts = .{ .suites = &suites, .sni = sni_exploit, .psk_modes = modes, .psk = .{ .identities = &.{ session.ticket, session.ticket }, .binder_lens = &.{32} } }, .want = .{ .err = error.IllegalParameter } },
        .{ .opts = .{ .suites = &suites, .sni = sni_exploit, .psk_modes = modes, .psk = .{ .identities = &.{session.ticket}, .binder_lens = &.{ 32, 32 } } }, .want = .{ .err = error.IllegalParameter } },
        // An empty binders list is a decode error.
        .{ .opts = .{ .suites = &suites, .sni = sni_exploit, .psk_modes = modes, .psk = .{ .identities = &.{session.ticket}, .binder_lens = &.{} } }, .want = .{ .err = error.BadHandshake } },
        // pre_shared_key without psk_key_exchange_modes: §4.2.9 MUST abort.
        .{ .opts = .{ .suites = &suites, .sni = sni_exploit, .psk = .{ .identities = &.{session.ticket}, .binder_lens = &.{32}, .compute = 0, .psk = session.psk } }, .want = .{ .err = error.MissingExtension } },
        // psk_ke only (no psk_dhe_ke): the PSK is ignored, full handshake.
        .{ .opts = .{ .suites = &suites, .sni = sni_exploit, .psk_modes = "\x01\x00", .psk = .{ .identities = &.{session.ticket}, .binder_lens = &.{32}, .compute = 0, .psk = session.psk } }, .want = .full },
        // pre_shared_key not last: illegal_parameter (was decode_error).
        .{ .opts = .{ .suites = &suites, .sni = sni_exploit, .psk_modes = modes, .psk_not_last = true, .psk = .{ .identities = &.{session.ticket}, .binder_lens = &.{32} } }, .want = .{ .err = error.IllegalParameter } },
    };
    for (cases) |case| {
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .ticket_key = minted.key });
        defer server.deinit();
        const ch = try confHello(alloc, case.opts);
        defer alloc.free(ch);
        switch (case.want) {
            .err => |want| try std.testing.expectError(want, server.feed(ch)),
            .full => {
                try confFeedOk(&server, ch);
                try std.testing.expect(!server.acceptedSessionTicket());
            },
            .resumed => |index| {
                const flight = switch (try server.feed(ch)) {
                    .bytes_to_send => |b| b,
                    .need_more => return error.TestUnexpectedResult,
                };
                defer alloc.free(flight);
                try std.testing.expect(server.acceptedSessionTicket());
                try std.testing.expectEqual(index, server.selected_psk_identity);
                // ServerHello pre_shared_key(41) echoes selected_identity.
                var want_ext: [6]u8 = .{ 0x00, 0x29, 0x00, 0x02, 0, 0 };
                std.mem.writeInt(u16, want_ext[4..6], index, .big);
                const rec = (try completePlainRecord(flight)).?;
                try std.testing.expect(std.mem.indexOf(u8, rec.fragment, &want_ext) != null);
            },
        }
    }
    // The new failures map to the RFC 8446 §6.2 alerts BoGo expects.
    try std.testing.expectEqual(AlertDescription.decrypt_error, alertDescriptionForError(error.PskBinderMismatch).?);
    try std.testing.expectEqual(AlertDescription.illegal_parameter, alertDescriptionForError(error.IllegalParameter).?);
    try std.testing.expectEqual(AlertDescription.unexpected_message, alertDescriptionForError(error.UnexpectedMessage).?);
    try std.testing.expectEqual(AlertDescription.illegal_parameter, alertDescriptionForError(error.EchInconsistent).?);
}

test "conformance (RFC 8446 §5.1 / §4): bytes after the ClientHello and a wrong first message are unexpected_message" {
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try exploitServerFixture(&cert_buf, 0x66);
    {
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
        defer server.deinit();
        const ch = try confHello(alloc, .{});
        defer alloc.free(ch);
        // Re-frame the ClientHello with one extra handshake byte in its record.
        const frag = ch[5..];
        const joined = try alloc.alloc(u8, 5 + frag.len + 1);
        defer alloc.free(joined);
        joined[0] = 22;
        joined[1] = 3;
        joined[2] = 3;
        std.mem.writeInt(u16, joined[3..5], @intCast(frag.len + 1), .big);
        @memcpy(joined[5..][0..frag.len], frag);
        joined[5 + frag.len] = 20;
        try std.testing.expectError(error.UnexpectedMessage, server.feed(joined));
    }
    {
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
        defer server.deinit();
        const not_hello = [_]u8{ 22, 3, 3, 0, 8, 20, 0, 0, 4, 1, 2, 3, 4 };
        try std.testing.expectError(error.UnexpectedMessage, server.feed(&not_hello));
        const alert = server.takeAlert(error.UnexpectedMessage).?;
        defer alloc.free(alert);
        try std.testing.expectEqualSlices(u8, &.{ 21, 3, 3, 0, 2, 2, 10 }, alert);
    }
}

test "conformance (RFC 8446 Appendix D.4): the server sends one compatibility CCS, after the HelloRetryRequest only" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try exploitServerFixture(&cert_buf, 0x67);
    var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "exploit.test", .trust_anchors = &.{fx.der} });
    defer client.deinit();
    client.offerNoSharesForTest();
    const ch1 = try client.start();
    defer alloc.free(ch1);
    const hrr = switch (try server.feed(ch1)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(hrr);
    try std.testing.expect(server.hrr_sent);
    const hrr_rec = (try completePlainRecord(hrr)).?;
    try std.testing.expectEqual(tls_record.ContentType.change_cipher_spec, (try completePlainRecord(hrr[hrr_rec.wire_len..])).?.content_type);
    const ch2 = switch (try client.feed(hrr)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(ch2);
    const flight = switch (try server.feed(ch2)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(flight);
    // ServerHello, then directly the encrypted flight — no second CCS
    // (BoGo SendHelloRetryRequest-TLS13 failed "bad record MAC" before).
    const sh = (try completePlainRecord(flight)).?;
    try std.testing.expectEqual(tls_record.ContentType.handshake, sh.content_type);
    try std.testing.expectEqual(tls_record.ContentType.application_data, (try completePlainRecord(flight[sh.wire_len..])).?.content_type);
    const fin = switch (try client.feed(flight)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(fin);
    _ = try server.feed(fin);
    try std.testing.expect(server.handshakeDone());
}

test "conformance (RFC 8446 §6.1): closeNotify emits one encrypted close_notify; peer alerts are recorded" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try exploitServerFixture(&cert_buf, 0x68);
    {
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
        defer server.deinit();
        var client = try tls_client.Client.init(alloc, .{ .server_name = "exploit.test", .trust_anchors = &.{fx.der} });
        defer client.deinit();
        try std.testing.expectError(error.BadState, server.closeNotify());
        const ch = try client.start();
        defer alloc.free(ch);
        const sflight = switch (try server.feed(ch)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(sflight);
        const cfin = switch (try client.feed(sflight)) {
            .bytes_to_send => |b| b,
            .need_more => return error.TestUnexpectedResult,
        };
        defer alloc.free(cfin);
        _ = try server.feed(cfin);
        try std.testing.expect(server.handshakeDone());
        const record = try server.closeNotify();
        defer alloc.free(record);
        // RFC 8446 §6.1: close_notify is a clean EOF for the client (this test
        // previously encoded the old error.TlsAlert behaviour).
        try std.testing.expectError(error.EndOfStream, client.decryptApp(record));
        try std.testing.expectEqual(tls_alert.AlertDescription.close_notify, client.last_alert.?.description);
        try std.testing.expectError(error.BadState, server.closeNotify());
        try std.testing.expectError(error.BadState, server.encrypt("after close"));
    }
    {
        // A plaintext close_notify before the ClientHello is recorded.
        var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
        defer server.deinit();
        const alert = [_]u8{ 21, 3, 3, 0, 2, 1, 0 };
        try std.testing.expectError(error.TlsAlert, server.feed(&alert));
        try std.testing.expectEqual(tls_alert.AlertDescription.close_notify, server.peer_alert.?.description);
    }
}

test "conformance: ALPN mismatch sends fatal no_application_protocol by default" {
    const cfg: Config = .{ .cert_chain = &.{} };
    try std.testing.expect(cfg.alpn_mismatch_fatal);
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try exploitServerFixture(&cert_buf, 0x69);
    var server = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .alpn_protocols = &.{"irc"} });
    defer server.deinit();
    const alpn_h2 = "\x00\x03\x02h2";
    const ch = try confHello(alloc, .{ .alpn = alpn_h2 });
    defer alloc.free(ch);
    try std.testing.expectError(error.NoApplicationProtocol, server.feed(ch));
    const alert = server.takeAlert(error.NoApplicationProtocol) orelse return error.TestUnexpectedResult;
    defer alloc.free(alert);
    try std.testing.expectEqualSlices(u8, &.{ 21, 3, 3, 0, 2, 2, 120 }, alert);
}

test "security: pre-auth ClientHello bounds advisory controls and >64 KiB bodies" {
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try exploitServerFixture(&cert_buf, 0x6b);
    var s1 = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
    defer s1.deinit();
    const user_canceled = [_]u8{
        @backingInt(tls_record.ContentType.alert), 0x03,                                                  0x01, 0x00, 0x02,
        @backingInt(tls_alert.AlertLevel.warning), @backingInt(tls_alert.AlertDescription.user_canceled),
    };
    for (0..tls_handshake_reassembly.max_client_hello_control_records) |_| {
        try std.testing.expectEqual(FeedResult.need_more, try s1.feed(&user_canceled));
    }
    try std.testing.expectError(error.BadRecord, s1.feed(&user_canceled));

    var s2 = try Server.init(alloc, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
    defer s2.deinit();
    const big_header = [_]u8{ 0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x01, 0x00, 0x00 };
    try std.testing.expectError(error.BadHandshake, s2.feed(&big_header));
}

test "security: TLS 1.3 accepts a valid ClientHello split into one-byte records" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fixture = try exploitServerFixture(&cert_buf, 0x7b);
    var server = try Server.init(alloc, .{ .cert_chain = &.{fixture.der}, .signing_key = fixture.kp });
    defer server.deinit();
    var client = try tls_client.Client.init(alloc, .{ .server_name = "exploit.test", .trust_anchors = &.{fixture.der} });
    defer client.deinit();
    const hello = try client.start();
    defer alloc.free(hello);
    const initial = (try completePlainRecord(hello)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(tls_record.ContentType.handshake, initial.content_type);

    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(alloc);
    for (initial.fragment) |byte| try wire.appendSlice(alloc, &.{ 0x16, 0x03, 0x01, 0x00, 0x01, byte });
    const flight = switch (try server.feed(wire.items)) {
        .bytes_to_send => |bytes| bytes,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(flight);
    try std.testing.expect(server.state == .wait_client_finished or server.state == .wait_client_cert);
}

test "security: v5 ticket rejects cross-ALPN and cross-SNI resumption" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try exploitServerFixture(&cert_buf, 0x6c);
    const ticket_key: tls_resumption.TicketKey = @splat(0x55);

    var server1 = try Server.init(alloc, .{
        .cert_chain = &.{fx.der},
        .signing_key = fx.kp,
        .alpn_protocols = &.{"irc"},
        .enable_session_tickets = true,
        .ticket_key = ticket_key,
    });
    defer server1.deinit();
    var c1 = try tls_client.Client.init(alloc, .{
        .server_name = "exploit.test",
        .trust_anchors = &.{fx.der},
        .alpn_protocols = &.{"irc"},
    });
    defer c1.deinit();
    const ch1 = try c1.start();
    defer alloc.free(ch1);
    const sf1 = switch (try server1.feed(ch1)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sf1);
    const cf1 = switch (try c1.feed(sf1)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(cf1);
    _ = try server1.feed(cf1);
    const ticket_rec = (try server1.takePendingSend()) orelse return error.TestUnexpectedResult;
    defer alloc.free(ticket_rec);
    try std.testing.expectEqual(tls_client.AppRead.control, try c1.decryptApp(ticket_rec));
    const stored = c1.takeSessionTicket() orelse return error.TestUnexpectedResult;
    defer alloc.free(stored);

    // Resumption with a mismatched ALPN falls back to a full handshake (resumed = false).
    var server2 = try Server.init(alloc, .{
        .cert_chain = &.{fx.der},
        .signing_key = fx.kp,
        .alpn_protocols = &.{"http/1.1"},
        .enable_session_tickets = true,
        .ticket_key = ticket_key,
    });
    defer server2.deinit();
    var c2 = try tls_client.Client.init(alloc, .{
        .server_name = "exploit.test",
        .trust_anchors = &.{fx.der},
        .alpn_protocols = &.{"http/1.1"},
    });
    defer c2.deinit();
    try c2.setSessionTicket(stored, 0);
    const ch2 = try c2.start();
    defer alloc.free(ch2);
    const sf2 = switch (try server2.feed(ch2)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sf2);
    try std.testing.expect(!server2.resumed);

    // Resumption with a mismatched SNI falls back to a full handshake (resumed = false).
    var server3 = try Server.init(alloc, .{
        .cert_chain = &.{fx.der},
        .signing_key = fx.kp,
        .alpn_protocols = &.{"irc"},
        .enable_session_tickets = true,
        .ticket_key = ticket_key,
    });
    defer server3.deinit();
    var c3 = try tls_client.Client.init(alloc, .{
        .server_name = "other.test",
        .trust_anchors = &.{fx.der},
        .alpn_protocols = &.{"irc"},
    });
    defer c3.deinit();
    try c3.setSessionTicket(stored, 0);
    const ch3 = try c3.start();
    defer alloc.free(ch3);
    const sf3 = switch (try server3.feed(ch3)) {
        .bytes_to_send => |b| b,
        .need_more => return error.TestUnexpectedResult,
    };
    defer alloc.free(sf3);
    try std.testing.expect(!server3.resumed);
}

/// Each control message decrypts to an empty application slice. Check the
/// record cuts as well as the concatenated payload across each transition.
fn expectBudgetFlight(peer: anytype, wire: []const u8, fragments: []const []const u8) !void {
    var pos: usize = 0;
    for (fragments) |fragment| {
        try std.testing.expect(wire.len - pos >= 5);
        const n: usize = std.mem.readInt(u16, wire[pos..][3..5], .big);
        try std.testing.expect(5 + n <= wire.len - pos);
        const clear = try peer.decrypt(wire[pos..][0 .. 5 + n]);
        defer std.testing.allocator.free(clear);
        try std.testing.expectEqualSlices(u8, fragment, clear);
        pos += 5 + n;
    }
    try std.testing.expectEqual(wire.len, pos);
}

test "per-key send budget rotates both TLS 1.3 directions atomically across handoff" {
    const Client = @import("tls_client.zig").Client;
    const a = std.testing.allocator;
    var cert: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert, 0x9a);
    const config = Config{ .cert_chain = &.{fx.der}, .signing_key = fx.kp, .receive_record_size_limit = 64 };
    for ([_]CipherSuite{ .tls_aes_128_gcm_sha256, .tls_aes_256_gcm_sha384, .tls_chacha20_poly1305_sha256 }) |suite| {
        var first = try Server.init(a, config);
        defer first.deinit();
        var client = try Client.init(a, .{
            .server_name = "irc.test",
            .trust_anchors = &.{fx.der},
            .receive_record_size_limit = 64,
        });
        defer client.deinit();
        switch (suite) {
            .tls_aes_128_gcm_sha256 => Client.TestSuiteOffer.aes128(&client),
            .tls_aes_256_gcm_sha384 => client.offerOnlyAes256ForTest(),
            .tls_chacha20_poly1305_sha256 => client.force_chacha_only_for_test = true,
        }
        _ = try groupTestDrive(&first, &client);
        try std.testing.expectEqual(suite, first.selected_suite.?);
        const block: [126]u8 = @splat('x');
        first.test_write_limit = 4;
        client.test_write_limit = 4;
        const too_big: [190]u8 = @splat('y');
        try std.testing.expectError(error.SequenceExhausted, first.encrypt(&too_big));
        try std.testing.expectError(error.SequenceExhausted, client.encrypt(&too_big));
        const outgoing = try first.encrypt(&block);
        defer a.free(outgoing);
        try expectBudgetFlight(&client, outgoing, &.{ block[0..63], block[63..] });
        const incoming = try client.encrypt(&block);
        defer a.free(incoming);
        try expectBudgetFlight(&first, incoming, &.{ block[0..63], block[63..] });
        const last = try first.encrypt("a");
        defer a.free(last);
        try expectBudgetFlight(&client, last, &.{"a"});
        try std.testing.expectEqual(3, first.app_write_seq);
        const before = try first.exportResume();
        var second = try Server.resumeConnected(a, config, before);
        defer second.deinit();
        second.test_write_limit = 4;
        var staged = try second.prepareAppWrite(&.{ "b", "c" });
        defer staged.deinit();
        try std.testing.expectEqual(27 + 23 + 23, staged.bytes().len);
        try std.testing.expectError(error.BadState, second.exportResume());
        try std.testing.expectError(error.BadState, second.initiateKeyUpdate(false));
        staged.abort();
        try std.testing.expectEqual(3, second.app_write_seq);
        try std.testing.expect(std.mem.eql(u8, &before.server_app_secret, &second.server_app_secret));
        var committed = try second.prepareAppWrite(&.{ "b", "c" });
        defer committed.deinit();
        committed.commit();
        const next = committed.takeBytes();
        defer a.free(next);
        try std.testing.expectEqual(2, second.app_write_seq);
        try expectBudgetFlight(&client, next, &.{ "", "b", "c" });
        const after = try second.exportResume();
        var third = try Server.resumeConnected(a, config, after);
        defer third.deinit();
        third.test_write_limit = 4;
        // Two records are left but this split write must leave one for a
        // transition. Both fragments use the new key, after a single update.
        const reply = try client.encrypt(&block);
        defer a.free(reply);
        try expectBudgetFlight(&third, reply, &.{ "", block[0..63], block[63..] });
        try std.testing.expectEqual(2, third.app_read_seq);
        const final = try third.encrypt("d");
        defer a.free(final);
        try expectBudgetFlight(&client, final, &.{"d"});
        const close = try third.closeNotify();
        defer a.free(close);
        try std.testing.expectEqual(4, third.app_write_seq);
        try std.testing.expectError(error.EndOfStream, client.decryptApp(close));
        try std.testing.expectError(error.BadState, third.encrypt("late"));
    }
}

test "per-key send budget retries each allocation and orders peer reply before data" {
    const Client = @import("tls_client.zig").Client;
    const a = std.testing.allocator;
    var cert: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert, 0x9b);
    var server = try Server.init(a, .{ .cert_chain = &.{fx.der}, .signing_key = fx.kp });
    defer server.deinit();
    var client = try Client.init(a, .{ .server_name = "irc.test", .trust_anchors = &.{fx.der} });
    defer client.deinit();
    _ = try groupTestDrive(&server, &client);
    server.test_write_limit = 2;
    client.test_write_limit = 2;
    const first = try server.encrypt("first");
    defer a.free(first);
    try expectBudgetFlight(&client, first, &.{"first"});
    const ack = try client.encrypt("ack");
    defer a.free(ack);
    try expectBudgetFlight(&server, ack, &.{"ack"});
    inline for (.{ .{ &server, &client }, .{ &client, &server } }) |pair| {
        const sender = pair[0];
        const receiver = pair[1];
        const secret = if (@TypeOf(sender) == *Server) &sender.server_app_secret else &sender.client_app_secret;
        const old_secret = secret.*;
        for (0..64) |index| {
            var fault = std.testing.FailingAllocator.init(a, .{ .fail_index = index });
            sender.allocator = fault.allocator();
            defer sender.allocator = a;
            const wire = sender.encrypt("second") catch |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                if (@TypeOf(sender) == *Server) try std.testing.expect(sender.app_write_active == null);
                try std.testing.expectEqual(1, sender.app_write_seq);
                try std.testing.expect(std.mem.eql(u8, &old_secret, secret));
                try std.testing.expectEqual(0, sender.post_handshake_send.items.len);
                continue;
            };
            defer fault.allocator().free(wire);
            try std.testing.expect(index > 0);
            try expectBudgetFlight(receiver, wire, &.{ "", "second" });
            break;
        } else return error.TestUnexpectedResult;
    }
    const request = try server.initiateKeyUpdate(true);
    defer a.free(request);
    try expectBudgetFlight(&client, request, &.{""});
    try std.testing.expectEqual(27, client.post_handshake_send.items.len);
    try std.testing.expectEqual(0, client.app_write_seq);
    const with_response = try client.encrypt("after request");
    defer a.free(with_response);
    try expectBudgetFlight(&server, with_response, &.{ "", "after request" });
    try std.testing.expect(try client.takePendingSend() == null);
    try std.testing.expectEqual(1, server.app_read_seq);
    const close = try client.closeNotify();
    defer a.free(close);
    try std.testing.expectEqual(2, client.app_write_seq);
    try std.testing.expectError(error.TlsAlert, server.decrypt(close));
}

test "PQ ECH completes direct, HRR, and rejects corrupt payload for X-Wing+SHAKE256 and ML-KEM-768" {
    const tls_client = @import("tls_client.zig");
    const alloc = std.testing.allocator;
    var cert_buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&cert_buf, 0xb7);
    const cases = [_]struct {
        kem_id: u16,
        kdf_id: u16,
        aead_id: u16,
        config_id: u8,
        enc_len: usize,
    }{
        .{ .kem_id = hpke.kem_id_xwing, .kdf_id = hpke.kdf_id_shake256, .aead_id = hpke.aead_id_chacha20_poly1305, .config_id = 0x51, .enc_len = 1120 },
        .{ .kem_id = hpke.kem_id_mlkem768, .kdf_id = hpke.kdf_id_hkdf_sha256, .aead_id = hpke.aead_id_aes128_gcm, .config_id = 0x52, .enc_len = 1088 },
    };
    for (cases) |tc| {
        var sk_buf: [hpke.max_secret_key_len]u8 = @splat(tc.config_id);
        defer secureZero(&sk_buf);
        const sk = sk_buf[0..hpke.kemSecretKeyLen(tc.kem_id).?];
        var pk_buf: [hpke.max_public_key_len]u8 = undefined;
        const pk = try hpke.derivePublicKeyAny(tc.kem_id, sk, &pk_buf);

        // Build single-entry ECHConfigList for (kem_id, kdf_id, aead_id).
        var contents: [2048]u8 = undefined;
        var n: usize = 0;
        contents[n] = tc.config_id;
        n += 1;
        std.mem.writeInt(u16, contents[n..][0..2], tc.kem_id, .big);
        n += 2;
        std.mem.writeInt(u16, contents[n..][0..2], @intCast(pk.len), .big);
        n += 2;
        @memcpy(contents[n..][0..pk.len], pk);
        n += pk.len;
        std.mem.writeInt(u16, contents[n..][0..2], 4, .big);
        n += 2;
        std.mem.writeInt(u16, contents[n..][0..2], tc.kdf_id, .big);
        n += 2;
        std.mem.writeInt(u16, contents[n..][0..2], tc.aead_id, .big);
        n += 2;
        contents[n] = 32; // maximum_name_length
        n += 1;
        const pub_name = "cover.armor.test";
        contents[n] = @intCast(pub_name.len);
        n += 1;
        @memcpy(contents[n..][0..pub_name.len], pub_name);
        n += pub_name.len;
        std.mem.writeInt(u16, contents[n..][0..2], 0, .big);
        n += 2;

        var list_buf: [2056]u8 = undefined;
        const entry_len = 4 + n;
        std.mem.writeInt(u16, list_buf[0..2], @intCast(entry_len), .big);
        std.mem.writeInt(u16, list_buf[2..4], ech_config.version_draft13, .big);
        std.mem.writeInt(u16, list_buf[4..6], @intCast(n), .big);
        @memcpy(list_buf[6..][0..n], contents[0..n]);
        const ech_list = list_buf[0 .. 2 + entry_len];

        const ech_keys = [_]EchKey{.{ .config = ech_list, .private_key_ext = sk }};

        // Direct handshake + HRR handshake.
        for ([_]bool{ false, true }) |force_hrr| {
            var server = try Server.init(alloc, .{
                .cert_chain = &.{fx.der},
                .signing_key = fx.kp,
                .ech_keys = &ech_keys,
                .ech_retry_config_list = ech_list,
                .groups = &.{.x25519mlkem768},
            });
            defer server.deinit();
            var client = try tls_client.Client.init(alloc, .{
                .server_name = "irc.test",
                .trust_anchors = &.{fx.der},
                .ech_config_list = ech_list,
                .groups = &.{.x25519mlkem768},
            });
            defer client.deinit();
            if (force_hrr) client.offerNoSharesForTest();
            const flights = try groupTestDrive(&server, &client);
            try std.testing.expectEqual(@as(usize, if (force_hrr) 2 else 1), flights);
            try std.testing.expect(server.ech_accepted);
            try std.testing.expectEqual(@as(?bool, true), client.echAccepted());
            try std.testing.expectEqual(tc.kdf_id, server.ech_kdf_id);
            try std.testing.expectEqual(tc.aead_id, server.ech_aead_id);
        }

        // Corrupt ECH payload falls back to rejection + retry_configs.
        {
            var server = try Server.init(alloc, .{
                .cert_chain = &.{fx.der},
                .signing_key = fx.kp,
                .ech_keys = &ech_keys,
                .ech_retry_config_list = ech_list,
                .groups = &.{.x25519mlkem768},
            });
            defer server.deinit();
            var client = try tls_client.Client.init(alloc, .{
                .server_name = "irc.test",
                .trust_anchors = &.{fx.der},
                .ech_config_list = ech_list,
                .groups = &.{.x25519mlkem768},
            });
            defer client.deinit();
            const ch1 = try client.start();
            defer alloc.free(ch1);
            const found = try recordOuterEch(ch1);
            try std.testing.expectEqual(tc.enc_len, found.enc.len);
            ch1[ch1.len - 1] ^= 0xff;
            const sflight = switch (try server.feed(ch1)) {
                .bytes_to_send => |b| b,
                .need_more => return error.TestUnexpectedResult,
            };
            defer alloc.free(sflight);
            try std.testing.expect(!server.ech_accepted);
            try std.testing.expect(server.ech_offered);
        }
    }
}

test "TLS certificate scheme list framing applies with and without chain enforcement" {
    const a = std.testing.allocator;
    var buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&buf, 0x97);
    for ([_]bool{ false, true }) |enforce| {
        for ([_][]const u8{ &.{ 0, 0 }, &.{ 0, 1, 8 }, &.{ 0, 2, 8, 7, 0 }, &.{ 0, 4, 0xfa, 0xfa, 8, 7 } }, 0..) |body, index| {
            var server = try Server.init(a, .{
                .cert_chain = &.{fx.der},
                .signing_key = fx.kp,
                .enforce_cert_signature_algorithms = enforce,
            });
            defer server.deinit();
            const ch = try confHello(a, .{ .cert_schemes = body });
            defer a.free(ch);
            if (index == 3) {
                try confFeedOk(&server, ch);
                try std.testing.expectEqual(@as(u16, 0x0807), server.cert_verify_scheme);
            } else {
                try std.testing.expectError(error.BadHandshake, server.feed(ch));
                try std.testing.expect(!server.handshakeDone());
            }
        }
    }
}

test "dual PQ/classical credential never leaks classical OCSP staple or DC onto PQ chain" {
    const a = std.testing.allocator;
    var buf: [1024]u8 = undefined;
    const fx = try groupTestCert(&buf, 0x98);
    var server = try Server.init(a, .{
        .cert_chain = &.{fx.der},
        .signing_key = fx.kp,
        .ocsp_staple = "classical-ocsp",
    });
    defer server.deinit();
    server.dc_scheme = 0x0807;
    try std.testing.expectEqualStrings("classical-ocsp", server.activeOcspStaple());
    try std.testing.expectEqual(@as(?u16, 0x0807), server.selectedDelegatedCredentialScheme());
    server.use_pq_cert = true;
    try std.testing.expectEqual(@as(usize, 0), server.activeOcspStaple().len);
    try std.testing.expect(server.selectedDelegatedCredential() == null);
    try std.testing.expect(server.selectedDelegatedCredentialScheme() == null);
}
