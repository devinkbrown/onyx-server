# Source-module ownership

The live import graph determines ownership. Several entry files now delegate to
same-named directories; others still own their definitions despite adjacent
extraction candidates. The existence of a directory or a matching struct does
not establish that runtime callers use it. Command registry modules are a
separate system described in [the module system](MODULE-SYSTEM.md).

| Entry | Implementation boundaries | Ownership rule |
| --- | --- | --- |
| `src/daemon/server.zig` | Live daemon configuration, lifecycle, reactor loop, transaction boundaries, and `TestSupport` facade (56,843 lines) | Integrator is the sole writer. Do not assume a nearby candidate configuration file replaces the live `Config` definition. Submodules under `src/daemon/server/` remain private to `server.zig` (do not create `src/daemon/server/root.zig`). |
| `src/daemon/server/irc_line.zig` | Pure IRC line parser (`MAXPARA`, `MAX_LINE_BODY`, `LineView`, `parseLine`) | Stateful tag/prefix/param bounds stay canonical with `ParsedLine = irc_line.LineView`. |
| `src/daemon/server/portable.zig` | Portable non-Linux reactor (`PortableServer`, `PortableConn`, `PortableChan`) | Parity loop for non-Linux/OpenBSD/Windows targets; selected via `Server`. |
| `src/daemon/server/stats_publish.zig` | Periodic web-stats, `chanstats` JSON, and status JSON publishing (`maybeWriteStats`, `tallyRegisteredLocalClients`) | Invoked from timer maintenance under `world.lockWrite`; best-effort atomic file writes. |
| `src/daemon/server/validation_cache.zig` | Bounded inline memoization cache for hot identifier validation (`isValidChannelName`, `isValidNick`, `isValidHostname`) (T05) | Fixed 256-slot zero-allocation cache keyed by category + exact bytes so collisions never misclassify. |
| `src/daemon/server/account_auth_cmd.zig` | `IDENTITY`, `KEYTRANS`, `WEBAUTHN`, `SET`, `GHOST`, `RECOVER`, `RELEASE`, and `CHANNEL` handlers | Retains login throttling, FIDO2 attestation/assertion checks, and channel ownership transfers. |
| `src/daemon/server/account_services_cmd.zig` | Account lifecycle, authentication, recovery, and client-certificate handlers (`REGISTER` through `CERTDEL`) | Preserves PBKDF2/SCRAM/TOTP gates, recovery-code spending, and account cloak updates. |
| `src/daemon/server/audit_cmd.zig` | `AUDIT` / `AUDIT PROOF` / `AUDIT CHANGES` / `AUDIT UNDO` handlers and `recordModerationAudit` | Keeps ProofMark verification, two-person mesh ward checks, and atomic undo ledger commits. |
| `src/daemon/server/channel_core_cmd.zig` | Channel creation (`CREATE`), `JOIN`/`PART`, `NAMES`, `MODE`/`UMODE`, and `KICK` handlers | Retains join gates, channel concealment, rank checks, and mode/limit propagation. |
| `src/daemon/server/channel_util_cmd.zig` | `INVITE`, `KILL`, `WHOWAS`, `KNOCK`, `RENAME`, `MONITOR`, `MARKREAD`, `PINS`, `SILENCE`, `MEMO`, `WEBPUSH`, `ACTIVITY` | Preserves cross-node kill relay, monitor transitions, and durable memo/webpush storage. |
| `src/daemon/server/e2ee_cmd.zig` | `E2EEGROUP` and `E2EEKEY` command handlers and operator quiesce barrier (`E2EEGROUP ON/OFF/STATUS`) | Retains ADS1 delivery custody and signed OGC1/E2EE origin admission order. |
| `src/daemon/server/event_cmd.zig` | `EVENT`, `OBSERVE`, media lifecycle E2EE validation, and channel/member/user event dispatch | Preserves Event Spine categories, ADS1 recipient reservation, OGC1/E2EE checks, and `GAP-P11` `USER` oper gating via `ircx_event_advisor.zig`. |
| `src/daemon/server/fantasy_cmd.zig` | Channel fantasy bot (`!weather`, `!forecast`, `!news`, `!localnews`, `!setweather`) and `GEOIP`/`geoTag` | Preserves CRLF control-byte guard on `fantasyReply` before broadcast and mesh relay. |
| `src/daemon/server/info_query_cmd.zig` | `LUSERS`, `MOTD`, `TIME`, `ADMIN`, `VERSION`, `CHANSTATS`, `INFO`, `DIRECTORY`, `USERS`, `LINKS`, `MAP` | Preserves ISUPPORT line chunking, peer description lookup, and read-only snapshot reporting. |
| `src/daemon/server/ircx_cmd.zig` | `MODEX`, `SACCESS`, `ACCESS`, `PROP`, `CREATE`, `METADATA`, `WHISPER`, `ISIRCX`, `AUTH`, and IRCX message helpers | Preserves exact-once relay v2 admission, channel concealment, property signing/clocks, and read-only guards for `ircx_prop_inspector.zig` built-ins. |
| `src/daemon/server/media_prepared_types.zig` | Prepared WebRTC/media output, negotiation, advertisement, and browser join state transitions | Preserves bounded media-WS/native state preparation before commit. |
| `src/daemon/server/media_signaling_cmd.zig` | Voice/video SFU signaling, WebRTC SDP/transport provisioning, ABR, stats/roster, and datagram relay handlers | Keeps DTLS-SRTP fingerprint binding fail-closed and caller-targeted transport replies isolated. |
| `src/daemon/server/messaging_cmd.zig` | `TAGMSG`, activity/typing/reactions, `PRIVMSG`/`NOTICE`/multiline, `TOPIC`, `QUIT`, and mask/auditorium helpers | Preserves exact-once MESSAGE_V2 publication, slowmode/LAG ordering, and auditorium visibility filtering. |
| `src/daemon/server/misc_user_cmd.zig` | `CHATHISTORY`, `UNFURL`, `APPEAL`, `OPERMOTD`, `AUTOJOIN`, `GROUP`, `VERIFY`, `TOTP`, `RECOVERYCODES`, `WELCOME` | Retains CHATHISTORY replay bounds, SASL 2FA/status gates, and SSRF-safe preview fetching. |
| `src/daemon/server/oper_control_cmd.zig` | `RESV`, `JUPE`, `FORCEACTION`, `CLEAR`, `DEFER`, `TEMPMODE`, `SEEN`, `CLONES`, `POLICY`, `FILTER`, `PRIVS` | Preserves operator privilege gating, atomic policy rollback, `POLICY SIMULATE`, and media retirement boundaries. |
| `src/daemon/server/query_who_cmd.zig` | `ISON`, `USERHOST`, `WHO`/`WHOX`, `PRESET`, `LIST`, `LISTX`, and `WHOIS` handlers | Preserves concealed-channel hiding, ELIST/LISTX bounds, and signed guest-presence WHOIS lookup. |
| `src/daemon/server/remote_whois_sync.zig` | Remote WHOIS synchronization and cross-node identity presentation helpers | Preserves signed origin identity fields across multi-hop mesh queries. |
| `src/daemon/server/s2s_oper_cmd.zig` | Operator server, ward/K-line/D-line/X-line, trace, debug, testline, testmask, and squit handlers | Retains ProofMark audit recording, `oper_spy` gating, and flight-recorder redaction. |
| `src/daemon/server/s2s_relay_cmd.zig` | S2S Relay V2 admission, outbox retry scheduling, peer ack/confirm handling, and mesh digest sync | Preserves byte-identical signed-origin forwarding and outbox backpressure bounds. |
| `src/daemon/server/session_lifecycle_cmd.zig` | Reusable session drop, resume, reclaim, migration, group readiness, and replica convergence handlers | Enforces exact attachment fencing, `session_drop_tx` custody, and `SESSION HEALTH|INSPECT` delegation. |
| `src/daemon/server/session_replica_sync.zig` | Reusable session v2 replica replay, channel projection, drain, and migration snapshot restore | Keeps replica convergence, tombstone handling, and migration boundaries atomic. |
| `src/daemon/server/user_presence_cmd.zig` | User presence, redaction/editing, nick/away/oper authority, holds, and login helpers | Enforces `isValidNickCached`, SASL/account elevation rules, and edit/redact custody. |
| `src/daemon/server/webhook_cmd.zig` | Incoming/outbound webhooks (`WEBHOOK`, `OUTHOOK`), `BOTGRANT`, and signed HTTPS delivery | Preserves resolved-address pinning, SSRF IP checks, and durable trust anchors. |
| `src/daemon/server/test_fixtures.zig` | Shared server integration test harnesses, fixtures, and TLS/cloak/retirement helpers | Imported only under `builtin.is_test`; never linked into production binaries. |
| `src/daemon/server/tests_*.zig` | Topical server test modules (`tests_features.zig`, `tests_features_phase2.zig`, `tests_audit_undo.zig`, `tests_e2ee.zig`, `tests_managed_core.zig`, `tests_cloak.zig`, `tests_ircx_chat.zig`, `tests_mesh_relay.zig`, `tests_media.zig`, `tests_helix.zig`, `tests_core_protocol.zig`, `tests_upgrade_mesh.zig`) | Imported via `server.zig` `comptime { if (builtin.is_test) ... }` using `server.TestSupport`; keep test names byte-identical. |
| `src/daemon/config_format.zig` | Defines the actual live `Config`, defaults, resolver/error contracts, `parseToml` and tests | This is the canonical TOML authority. The unimported 14-file `config_format/` duplicate island was removed after an inbound-import and build-root audit; its three useful orphan parsing tests now run here. Edit this owner directly rather than recreating a second schema or projection. |
| `src/daemon/server_config.zig` | Boot-authority helpers (`DurableDeviceBoot`, …) and `Config` | `Config` is an alias of `server.Config` (`pub const Config = @import("server.zig").Config`), not a copy. A test pins type identity. Add runtime config fields to `server.Config` only. |
| `src/proto/dns.zig` | Wire/name validation, response interpretation, query deadlines and transport, configuration, result cache, confirmation | Results own their names and addresses; every socket and retry remains inside its absolute deadline. See [DNS](dns.md). |
| `src/proto/lotus.zig` | Retained-message store, canonical types, checkpoint codec, and history/exact-once tests | Keep wire definitions canonical and preserve protocol identities. |
| `src/proto/ircx_prop_store.zig` | Property contracts, storage operations, and codecs | Retain property authorization and canonical encoding at their existing boundaries. |
| `src/daemon/store.zig` | Storage owner, records, WAL/snapshot codecs, platform file custody, and focused tests | Prepare fallible state before durable writes; publish prepared mutations without allocation. |
| `src/daemon/services.zig` | Live Services owner and account, credential, channel, session, device and operator implementation | Current entry still owns its definitions; the same-named extraction directory is not imported by it. Preserve the original lock and publication order. |
| `src/daemon/relay_v2_event_log.zig` | Event-log owner, rows, checkpoint codec, and tests | Keep canonical event bytes and accepted custody together; decoding must not partially publish. |
| `src/daemon/attachment_delivery_spool.zig` | Live spool owner, record model, policy, strict checkpoint codec and tests | The entry owns its current definitions. Prepared batches/transfers must remain with the same spool and no-fail commit boundary. |
| `src/daemon/mail_sender.zig` | One mail worker, message assembly, relay resolution, socket/TLS exchange, snapshots, and retained failure-journal checks | Accepted jobs and ambiguous failure receipts stay with the worker; private journal identity and publication order remain unchanged. |
| `src/daemon/http_fetch.zig` | Request policy, URL parsing, TLS exchange, DNS resolution, native sockets, and Windows resolver ABI | Preserve resolved-address pinning, TLS identity, native callback lifetime, and owned socket cleanup. |
| `src/daemon/vhost_cmd.zig` | `VHOST` command dispatch and Guise persona subcommands; delegates `PREVIEW` to `privacy_preview.zig` | `LinuxServer.handleVhost` is the thunk; preserves Guise and durable vhost ownership in `server.zig`. |
| `src/daemon/privacy_preview.zig` | Read-only `PRIVACY` / `VHOST PREVIEW` visibility, linkability, and rotation-cadence evaluator (P07) | Never mutates state, queries account existence, or reveals moderation internals (`+b/+e/+I/+Z`, ACCESS, SACCESS, AKICK, WARD). |
| `src/daemon/cloak_audit_cmd.zig` | `PRIVACY AUDIT [#channel|self]` cloak posture and domain-separation evaluator | Dispatched from `LinuxServer.handlePrivacy`; fails closed (`403`) on concealed `+s`/`+p`/`+h` channels and scrubs via `credential_redaction`. |
| `src/daemon/channel_presets.zig` | Transparent `PRESET` catalog and `LIST`/`INSPECT`/`CREATE`/`APPLY` handlers (Q03) | Delegates channel creation, mode checks, `history-policy`, and Q01 concealment to `handleCreate`/`handleMode`/`handleProp`. |
| `src/daemon/media_abr_controller.zig` | Stateful per-receiver simulcast hysteresis, upgrade dwell, and keyframe/report rate governor (C03/C07) | Keeps transient ABR state separate from Helix-serialized `media_room.Quality`. |
| `src/daemon/media_quality_advisor.zig` | `MEDIA SOUNDCHECK`, `MEDIA HEALTH`, `MEDIA LAYOUT`, and `MEDIA CONTENT` evaluators and handlers (V01/V05/V06/V11/C04/C06/C07) | Invoked from `media_cmd.zig` under membership/concealment gates; combines `media_room.Quality` and `media_abr_controller.ReceiverState`. |
| `src/daemon/media_sfu_planner.zig` | `MEDIA CODECS`, `MEDIA PRIORITY`, `MEDIA RECOVERY`, `MEDIA STAGE`, and `MEDIA METRICS` planners and handlers | Invoked from `media_cmd.zig`; increments `onyx_media_sfu_plans_total` and keeps SFU control transcode-free. |
| `src/daemon/mesh_rehearsal.zig` | `MESH REHEARSE` non-mutating topology audit, loss/partition simulation, drain readiness, and budget checks (M01/M05/M10/M12) | Oper-gated via `MESH`; never mutates active S2S links, sockets, or Helix state. |
| `src/daemon/mesh_autopilot.zig` | `MESH AUTOPILOT`, `MESH MATRIX`, and `MESH REPAIR-PLAN` non-destructive mesh advisors | Oper-gated via `handleMesh`; increments `onyx_mesh_rehearsals_total` without altering links or Helix state. |
| `src/crypto/p384_ct.zig` | Constant-time NIST P-384 field arithmetic and scalar multiplication (`ct-check`-verified) | No secret-dependent branches or table lookups; ephemeral intermediates zeroed on return. |
| `src/crypto/ecdh_p384.zig` | Constant-time P-384 ECDH wrapper feeding `SecP384r1MLKEM1024` (`0x11ed`) | Validates canonical non-zero scalars and uncompressed non-identity SEC1 points. |
| `src/crypto/tls_mldsa_sign.zig` | RFC 9881 §6 54-byte seed-only ML-DSA PKCS#8 parser and hedged empty-context TLS `CertificateVerify` signer | Keeps `src/crypto/ml_dsa.zig` verification-only (`GAP-K5`); self-verifies before output copy and wipes key material. |
| `src/crypto/composite_mldsa.zig` | RFC 10073 composite ML-DSA X.509 & TLS signatures (6 profiles `0x090a..0x090f`) | Enforces absent AlgorithmIdentifier params, canonical DER lengths, strict AND-verification, hedged live signing, and SPKI binding. |
| `src/daemon/server_doctor_cmd.zig` | `CONFIG PREVIEW`, `DIAG BUNDLE`, `SESSION HEALTH/INSPECT`, and `HELP SEARCH` topic helpers (Q02/Q07/Q08/Q09/T07/T08) | Delegates `CONFIG AUDIT` and `DIAG LATENCY/MEMORY/SECURITY/HELIX` to `oper_doctor_suite.zig`; scrubs with `credential_redaction` and never exposes bearer tokens. |
| `src/daemon/oper_doctor_suite.zig` | `DIAG LATENCY`, `DIAG MEMORY`, `DIAG SECURITY`, `DIAG HELIX`, and `CONFIG AUDIT` graders and handlers | Invoked from `server_doctor_cmd.zig`; scrubs all output lines with `credential_redaction.redactInto`. |
| `src/daemon/moderation_simulator.zig` | `POLICY SIMULATE` read-only moderation impact simulator across `speak`/`join`/`nick`/`tagmsg`/`media` | Oper-gated via `oper_control_cmd.handlePolicy`; never mutates channel, ward, or session state. |
| `src/daemon/rate_budget_governor.zig` | 5-tier token bucket rate governor and hysteresis SendQ shedding watermark classifier | Fixed-capacity zero-allocation table; bumps `onyx_rate_budget_throttled_total` on throttled admissions. |
| `src/daemon/ircx_directory.zig` | Extended `IRCX` (`CAPS`/`LIMITS`/`STATS`/`DIRECTORY`/`ROOM`) and `MODEX` (`CATALOG`/`EXPLAIN`/`PRESET`) handlers | Preserves bare `IRCX`/`ISIRCX` `800`; enforces oper gate on `STATS`, `403` on concealed channels, and bumps `onyx_ircx_extended_ops_total`. |
| `src/daemon/ircx_data_router.zig` | `IRCX DATA-POLICY`, `IRCX TAGS`, and `IRCX INSPECT` tag classifier and unified channel inspector | Enforces `SYS`/`ADM` local-only rules, chanop/oper gate on `INSPECT`, zero `*KEY` leaks, and `credential_redaction`. |
| `src/daemon/ircx_clone_manager.zig` | `IRCX CLONES`, `IRCX AUDITORIUM`, and `IRCX BLUEPRINT` evaluators and handlers | Enforces concealed-channel `403`, sealed-roster checks, and deterministic clone slot planning. |
| `src/daemon/ircx_access_advisor.zig` | `ACCESS CHECK/RULECHECK/AUDIT/TEMPLATE/EXPORT` and `SACCESS AUDIT` / `ACCESS * AUDIT` advisors | Preserves `SACCESS` `service_admin` gate, owner gate on `TEMPLATE APPLY`, ProofMark auditing, and `credential_redaction`. |
| `src/daemon/ircx_prop_inspector.zig` | `PROP SCHEMA/AUDIT/TEMPLATE/DIFF` handlers and 6 read-only built-in props (`ACCESSCOUNT`, `ACCESSLEVEL`, `SECURITY`, `MODES`, `CLONEFAMILY`, `WHISPERPOLICY`) | Enforces write/delete guards on read-only built-ins and excludes `*KEY` / `read.marker/*` from schema/audit/diff output. |
| `src/daemon/ircx_event_advisor.zig` | `EVENT CATALOG`, `EVENT PRESET`, and `EVENT SUMMARY` advisor helpers | Invoked from `event_cmd.zig`; preserves `GAP-P11` (`USER` events and oper presets fail closed with `481` for non-opers). |

## Choosing a home for a change

Use a leaf when the change concerns its existing responsibility. Keep ownership,
transaction boundaries, locks, and callback identity on the canonical owner. A
large function is not a reason to copy an owner into a generic context or move
its mutable state into a second object. For Services domains, an address-only
view of the required fields makes borrowing explicit while retaining the original
lock and publication order.

A type used by several leaves has one definition and aliases at its entry point.
Do not duplicate a struct merely because its fields currently match: Zig type
identity and callback signatures are part of the contract. Keep platform ABI
containers lazy where unsupported targets cannot analyze their declarations.

Sibling visibility is an implementation boundary. Keep additional helper names
off the facade unless callers need a supported API. Keep private owner methods
private; small white-box tests can remain beside them. Larger groups of tests
live in topical test modules and are explicitly imported by the facade's test
block. Production modules must not depend on test fixtures.

## Reviewing a split

Compare public names, canonical type layouts/defaults, function bodies, checkpoint
bytes, and ownership order before and after extraction. Check the local import
graph for new cycles rather than assuming that adding directories removes the
repository's existing dependency cycles. Preserve all named tests and confirm
their discovery through the project harness.

Use module-prefix test filters, such as `daemon.services`, instead of requiring
`.test.` immediately after the old facade name: moved tests acquire additional
namespace components. Run the gate selector on every changed path, including new
leaves. Anonymous facade registration blocks can increase the count; missing
named tests cannot be explained away by a higher total.

These boundaries cover the listed families. The remaining large server and
protocol files still require separate ownership and extraction work; this map
is not a claim that the entire repository has been decomposed.
