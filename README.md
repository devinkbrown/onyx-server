# Onyx Server

Onyx Server is a pure-Zig IRC/IRCX mesh daemon. It includes its own TLS stack,
account services, persistent history, browser WebSocket transport, and media
plane. **Onyx** is the network/client brand. The daemon uses native Undertow
state replication over secured Mooring links rather than a tree S2S protocol.
The production daemon has no C interop or external database dependency.

[Quickstart](docs/guide/00-quickstart.md) · [Feature reference](docs/reference/features.md) ·
[Documentation](docs/README.md) · [Development](docs/development.md) ·
[News](NEWS.md) · [Security](SECURITY.md) · [AGPL-3.0-or-later](LICENSE)

## Build and try it

The accepted Linux release was built with **Zig 0.17.0**. Compiler identity,
platform differences and build targets are documented in the
[build guide](docs/guide/build.md). Use the pinned compiler described there;
development compiler snapshots are not interchangeable.

```sh
git clone https://github.com/devinkbrown/onyx-server.git
cd onyx-server
zig build
./zig-out/bin/onyx-server --check-config packaging/onyx-server.quickstart.toml
./zig-out/bin/onyx-server packaging/onyx-server.quickstart.toml
```

The evaluation configuration listens on plaintext IRC `:6667` and WebSocket
`:8080`. Relative account state uses the working directory; the automatically
generated node key is stored beside the selected configuration file. Use a dedicated
writable directory for persistent deployments. Configure certificates and TLS
before public use; follow the [quickstart](docs/guide/00-quickstart.md) and
[TLS guide](docs/guide/tls.md). For containers, release bundles, Alpine packages
and verification, see [packaging](packaging/README.md).

## Features and their boundaries

| Surface | Behavior | Detailed documentation |
|---|---|---|
| IRC and IRCX | Registration, channels, modes, access lists, properties, events, monitoring, moderation and operator commands. | [Command index](docs/reference/commands/_index.md), [IRCX](docs/reference/ircx/README.md) |
| Capabilities and history | IRCv3 negotiation, message IDs/timestamps, history and conversation tags. Advertised capabilities depend on runtime configuration. | [Capabilities](docs/reference/protocol/caps.md), [messaging](docs/reference/commands/messaging.md) |
| Accounts and reusable sessions | Account authentication, SCRAM, certificate authentication, durable account tokens, exact attachment credentials and mesh session policy. These credential types have different recovery guarantees. | [Services](docs/reference/commands/accounts-services.md), [credential domains](docs/reference/credential-domains.md) |
| Mesh and event delivery | Hybrid post-quantum secured links, signed-origin events, retained replay authority, retry and duplicate/equivocation handling. Cold-restart custody has explicit limits. | [Mesh](docs/guide/mesh.md), [MESSAGE_V2 contract](docs/design/message-v2-exact-once.md) |
| TLS and cryptography | Armor TLS 1.3, hardened TLS 1.2, certificate tooling and configured kTLS offload; supported paths vary by platform and certificate policy. | [TLS](docs/guide/tls.md), [cryptography](docs/architecture/crypto.md) |
| Browser and media | WebSocket, WebTransport, native media and WebRTC/SFU components, codecs and authenticated media paths. Active transport state can block upgrades. | [Media architecture](docs/architecture/03-media.md), [media commands](docs/reference/commands/media.md) |
| Operations | Connection classes, bounded queues, anti-abuse policy, cloaking, metrics, status feeds, backups, diagnostics, setup plans and service kits. | [Configuration](docs/reference/config.md), [operators](docs/guide/operators.md), [runbook](docs/RUNBOOK.md) |
| Helix upgrades | Guarded, transactional handoff where the platform, candidate and active listener/session state are compatible. Refusal preserves the predecessor. | [Upgrade guide](docs/guide/upgrade.md), [architecture](docs/architecture/04-upgrade-wasm.md) |

The [complete feature index](docs/reference/features.md) connects the public
surfaces to configuration, commands, source ownership and verification. A
compiled primitive, a proposal, and an accepted deployed feature are separate
claims; historical roadmaps do not establish support.

Client developers can follow the [Onyx Elm client roadmap](docs/design/onyx-elm-client-roadmap.md)
for the proposed architecture, feature priorities, protocol integration and
acceptance tests.

## Current release status

The source manifest is **0.12.0**, deployed to both production nodes by Helix
on **2026-12-01** (`0.12.0+9c5798b6f322`, SHA-256 `e3c5b108…`). It expands the
modular `src/daemon/server/` extraction (bringing `src/daemon/server.zig` to
**56,843** lines), adds the bounded `validation_cache` and 5-tier
`rate_budget_governor`, and introduces IRCX v2 directory/inspector/advisor
commands (`IRCX CAPS|LIMITS|STATS|DIRECTORY|ROOM|DATA-POLICY|TAGS|INSPECT|CLONES|AUDITORIUM|BLUEPRINT`,
plus extended `MODEX`, `ACCESS`, `SACCESS`, `PROP`, `EVENT` subcommands and 6
read-only built-in channel properties), `PRESET`, `PRIVACY` / `PRIVACY AUDIT`,
`POLICY SIMULATE`, `MEDIA` SFU planners and quality advisors, `MESH REHEARSE`
and `MESH AUTOPILOT|MATRIX|REPAIR-PLAN`, `CONFIG PREVIEW|AUDIT`,
`DIAG BUNDLE|LATENCY|MEMORY|SECURITY|HELIX`, `SESSION HEALTH|INSPECT`,
`HELP SEARCH`, and 7 additional Prometheus counters in `server_stats.zig`
(`[28]Row`).

Exact running revisions and hashes, service paths, acceptance scope and
rollback facts live in [production status](docs/ops/onyx-server-paths.md) and the
[0.12.0 release record](docs/audit/release-0.12.0-2026-12-01.md) (superseding
the [0.11.8 release record](docs/audit/release-0.11.8-2026-11-25.md)).

Production nodes use Helix live reloads. Since 0.10.3 the durable mesh
presence store is carried across Helix (see NEWS 0.10.3). A node with
in-daemon `[acme]` renewal enabled (eshmaki.me) is live-upgraded too: the
renewal worker is parked at a safe boundary before exec and its schedule is
carried to the successor (0.11.7). The 0.9.0
acceptance verified saved durable account-token recovery after both restarts;
0.11.8 separately verified stable exact attachment credentials across both live
reloads, then restored prior exact credentials and channel participation after
reconnect. These live-upgrade checks do not claim preservation of old exact
attachment credentials across a cold boundary.

The latest published GitHub asset release, checked **2026-11-06**, is still
[v0.5.6](https://github.com/devinkbrown/onyx-server/releases/tag/v0.5.6).
The source version, running image and published release tag are independent.
See [NEWS](NEWS.md) for the accepted release and later test-only changes.

## Development and testing

```sh
zig build check                          # semantic check
zig build test-mod -Dtest-filter=ACCESS  # compile a focused selection
zig build test-cached -- --test-filter="reusable session"
zig build all-checks --summary all       # full deterministic Debug release gate
zig build test -Doptimize=safe --summary all
```

On supported native POSIX hosts, unfiltered full gates cover all three test
roots with bounded parallel workers. Cached lanes reuse a root binary for
runtime selections; documentation-only commits no longer invalidate test
version metadata. Windows and cross targets retain their documented graphs.

The complete 0.11.8 Debug and ReleaseSafe gates each executed **12,479 tests:
12,166 passed, 313 skipped, zero failures, leaks or log errors**. Cold ReleaseSafe
compilation remains expensive. Exact provenance and limits are in the
[0.11.8 release record](docs/audit/release-0.11.8-2026-11-25.md); earlier test-speed
measurements are in the [2026-11-03 report](docs/audit/release-and-test-speed-2026-11-03.md).

Start with [development](docs/development.md), then use the detailed
[testing guide](docs/guide/testing.md), [source map](docs/architecture/source-modules.md),
and [contribution process](CONTRIBUTING.md). Documentation changes are checked
with `python3 -B tools/check_docs.py`; [maintenance rules](docs/MAINTENANCE.md)
explain how current references and historical evidence stay distinct.
