# Source-module ownership

The live import graph determines ownership. Several entry files now delegate to
same-named directories; others still own their definitions despite adjacent
extraction candidates. The existence of a directory or a matching struct does
not establish that runtime callers use it. Command registry modules are a
separate system described in [the module system](MODULE-SYSTEM.md).

| Entry | Implementation boundaries | Ownership rule |
| --- | --- | --- |
| `src/daemon/server.zig` | Live daemon configuration, lifecycle, reactor loop, transaction boundaries, and `TestSupport` facade | Integrator is the sole writer. Do not assume a nearby candidate configuration file replaces the live `Config` definition. Submodules under `src/daemon/server/` remain private to `server.zig` (do not create `src/daemon/server/root.zig`). |
| `src/daemon/server/irc_line.zig` | Pure IRC line parser (`MAXPARA`, `MAX_LINE_BODY`, `LineView`, `parseLine`) | Stateful tag/prefix/param bounds stay canonical with `ParsedLine = irc_line.LineView`. |
| `src/daemon/server/portable.zig` | Portable non-Linux reactor (`PortableServer`, `PortableConn`, `PortableChan`) | Parity loop for non-Linux/OpenBSD/Windows targets; selected via `Server`. |
| `src/daemon/server/stats_publish.zig` | Periodic web-stats, `chanstats` JSON, and status JSON publishing (`maybeWriteStats`, `tallyRegisteredLocalClients`) | Invoked from timer maintenance under `world.lockWrite`; best-effort atomic file writes. |
| `src/daemon/server/validation_cache.zig` | Bounded inline memoization cache for hot identifier validation (`isValidChannelName`, `isValidNick`, `isValidHostname`) (T05) | Fixed 256-slot zero-allocation cache keyed by category + exact bytes so collisions never misclassify. |
| `src/daemon/server/fantasy_cmd.zig` | Channel fantasy bot (`!weather`, `!forecast`, `!news`, `!localnews`, `!setweather`) and `GEOIP`/`geoTag` | Preserves CRLF control-byte guard on `fantasyReply` before broadcast and mesh relay. |
| `src/daemon/server/audit_cmd.zig` | `AUDIT` / `AUDIT PROOF` / `AUDIT CHANGES` / `AUDIT UNDO` handlers and `recordModerationAudit` | Keeps ProofMark verification, two-person mesh ward checks, and atomic undo ledger commits. |
| `src/daemon/server/e2ee_cmd.zig` | `E2EEGROUP` and `E2EEKEY` command handlers and operator quiesce barrier (`E2EEGROUP ON/OFF/STATUS`) | Retains ADS1 delivery custody and signed OGC1/E2EE origin admission order. |
| `src/daemon/server/webhook_cmd.zig` | Incoming/outbound webhooks (`WEBHOOK`, `OUTHOOK`), `BOTGRANT`, and signed HTTPS delivery | Preserves resolved-address pinning, SSRF IP checks, and durable trust anchors. |
| `src/daemon/server/account_auth_cmd.zig` | `IDENTITY`, `KEYTRANS`, `WEBAUTHN`, `SET`, `GHOST`, `RECOVER`, `RELEASE`, and `CHANNEL` handlers | Retains login throttling, FIDO2 attestation/assertion checks, and channel ownership transfers. |
| `src/daemon/server/misc_user_cmd.zig` | `CHATHISTORY`, `UNFURL`, `APPEAL`, `OPERMOTD`, `AUTOJOIN`, `GROUP`, `VERIFY`, `TOTP`, `RECOVERYCODES`, `WELCOME` | Retains CHATHISTORY replay bounds, SASL 2FA/status gates, and SSRF-safe preview fetching. |
| `src/daemon/server/event_cmd.zig` | `EVENT`, `OBSERVE`, media lifecycle E2EE validation, and channel/member/user event dispatch | Preserves Event Spine categories, ADS1 recipient reservation, and OGC1/E2EE checks. |
| `src/daemon/server/oper_control_cmd.zig` | `RESV`, `JUPE`, `FORCEACTION`, `CLEAR`, `DEFER`, `TEMPMODE`, `SEEN`, `CLONES`, `POLICY`, `FILTER`, `PRIVS` | Preserves operator privilege gating, atomic policy rollback, and media retirement boundaries. |
| `src/daemon/server/ircx_cmd.zig` | `MODEX`, `SACCESS`, `ACCESS`, `PROP`, `CREATE`, `METADATA`, `WHISPER`, `ISIRCX`, `AUTH`, and IRCX message helpers | Preserves exact-once relay v2 admission, channel concealment, and property signing/clocks. |
| `src/daemon/server/channel_util_cmd.zig` | `INVITE`, `KILL`, `WHOWAS`, `KNOCK`, `RENAME`, `MONITOR`, `MARKREAD`, `PINS`, `SILENCE`, `MEMO`, `WEBPUSH`, `ACTIVITY` | Preserves cross-node kill relay, monitor transitions, and durable memo/webpush storage. |
| `src/daemon/server/info_query_cmd.zig` | `LUSERS`, `MOTD`, `TIME`, `ADMIN`, `VERSION`, `CHANSTATS`, `INFO`, `DIRECTORY`, `USERS`, `LINKS`, `MAP` | Preserves ISUPPORT line chunking, peer description lookup, and read-only snapshot reporting. |
| `src/daemon/server/tests_*.zig` | Topical server test modules (`tests_features.zig`, `tests_audit_undo.zig`, `tests_e2ee.zig`, `tests_managed_core.zig`, `tests_cloak.zig`, `tests_ircx_chat.zig`, `tests_mesh_relay.zig`, `tests_media.zig`, `tests_helix.zig`) | Imported via `server.zig` `comptime { if (builtin.is_test) ... }` using `server.TestSupport`; keep test names byte-identical. |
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
| `src/daemon/channel_presets.zig` | Transparent `PRESET` catalog and `LIST`/`INSPECT`/`CREATE`/`APPLY` handlers (Q03) | Delegates channel creation, mode checks, `history-policy`, and Q01 concealment to `handleCreate`/`handleMode`/`handleProp`. |
| `src/daemon/media_abr_controller.zig` | Stateful per-receiver simulcast hysteresis, upgrade dwell, and keyframe/report rate governor (C03/C07) | Keeps transient ABR state separate from Helix-serialized `media_room.Quality`. |
| `src/daemon/media_quality_advisor.zig` | `MEDIA SOUNDCHECK`, `MEDIA HEALTH`, `MEDIA LAYOUT`, and `MEDIA CONTENT` evaluators and handlers (V01/V05/V06/V11/C04/C06/C07) | Invoked from `media_cmd.zig` under membership/concealment gates; combines `media_room.Quality` and `media_abr_controller.ReceiverState`. |
| `src/daemon/mesh_rehearsal.zig` | `MESH REHEARSE` non-mutating topology audit, loss/partition simulation, drain readiness, and budget checks (M01/M05/M10/M12) | Oper-gated via `MESH`; never mutates active S2S links, sockets, or Helix state. |
| `src/daemon/server_doctor_cmd.zig` | `CONFIG PREVIEW`, `DIAG BUNDLE`, `SESSION HEALTH/INSPECT`, and `HELP SEARCH` topic helpers (Q02/Q07/Q08/Q09/T07/T08) | Scrubs all diagnostic lines with `credential_redaction`; `SESSION HEALTH/INSPECT` never exposes raw bearer tokens. |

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
