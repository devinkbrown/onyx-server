# Operators

*Configure operator privileges, connection classes, flood control, and network-wide event subscriptions.*

Onyx Server operators are SASL-only. `OPER` never accepts a password; it returns an error instructing the user to authenticate by SASL (`src/daemon/server.zig`). After successful SASL, an account matching `[[opers]]` is elevated automatically (`src/daemon/server.zig`).

## Connection classes

A connection class is a named bundle of per-connection resource, admission, and flood policy, assigned to a client at registration by matching the connection's source IP, TLS status, SASL authentication, operator status, and ident/host. The first matching class in the constructed registry wins. TOML named tables are stored in a hash map, so file order is not a precedence guarantee; use disjoint criteria and inspect `STATS Y`. A criterion-less custom class never auto-matches; unmatched clients fall back to the built-in `user` class. S2S links select the built-in `server` class directly (`src/daemon/conn_class.zig`).

### Match criteria

| Criterion | Meaning | Examples |
|---|---|---|
| `match` | Array of source IP/CIDR (IPv4 and IPv6) | `["10.0.0.0/8", "2001:db8::/32", "192.168.1.5"]` |
| `match_tls` | Match only implicit-TLS connections | `true` |
| `match_account` | Match only SASL-authenticated connections | `true` |
| `match_oper` | Match only opered-up connections | `true` |
| `match_ident` | Glob pattern on the connection's ident/username | `"admin*"` |
| `match_host` | Glob pattern on the connection's hostname | `"*.example.com"` |

All specified criteria must match for the class to apply. See `docs/reference/config.md` `[class.<name>]` for the complete configuration table.

### Policy knobs

Per-class policy fields override their `[limits]` global counterparts. A `0` value means "inherit the global limit" unless noted otherwise.

| Policy | Meaning | Default |
|---|---|---|
| `sendq` | Outbound SendQ ceiling in bytes | `1M` (`8M` for server class) |
| `recvq` | Inbound line ceiling in bytes; `0` = physical line buffer | `0` |
| `max_clients` | Max live connections in this class; `0` = unlimited | `0` |
| `max_per_ip` | Max concurrent connections per IP in this class; `0` = unlimited | `0` |
| `max_channels` | Max channels a member may join; `0` = inherit global `chanlimit` | `0` |
| `max_targets` | Max PRIVMSG/NOTICE targets; `0` = inherit global `maxtargets` | `0` |
| `monitor` | Max MONITOR entries; `0` = inherit global `monitorlimit` | `0` |
| `silence` | Max SILENCE masks; `0` = inherit global `silencelimit` | `0` |
| `ping_interval` | Per-class PING keepalive interval; `0` = inherit global | `0` |
| `ping_timeout` | Per-class grace after PING before disconnect; `0` = inherit global | `0` |
| `register_timeout` | Per-class registration handshake timeout; `0` = inherit global | `0` |
| `flood_lines` | Max inbound lines per `flood_window`; `0` = no flood limit | `0` |
| `flood_window` | Window for `flood_lines`; `0` = default `10s` when only `flood_lines` is set | `0` |
| `require_tls` | Refuse admission unless connection is TLS | `false` |
| `require_sasl` | Refuse admission unless SASL-authenticated | `false` |
| `flood_exempt` | Exempt from flood/throttle enforcement | `false` |
| `nick_delay_exempt` | Exempt from nick-delay holds; member may take a held nick immediately | `false` |

### Example

```toml
[class.user]
# Built-in: the catchall for regular clients
sendq = "1M"
recvq = "8K"
max_per_ip = 5
max_channels = 50

[class.server]
# Built-in: every S2S mesh link
sendq = "8M"
recvq = "1M"

[class.trusted]
# Custom: local/corporate VPN clients
match = ["10.0.0.0/8", "::1"]
match_tls = true
sendq = "16M"
max_per_ip = 0
flood_exempt = true

[class.restricted_net]
# Custom: throttled public wifi
match = ["203.0.113.0/24"]
flood_lines = 10
flood_window = "10s"
require_tls = true
```

### Inspecting classes live

```text
/STATS Y
```

Numeric **218 RPL_STATSYLINE** reports one line per registered connection class with its full policy, match summary, and live member count (`src/daemon/server.zig`). Output includes the class name, policy fields (sendq, recvq, max_clients, max_per_ip, max_channels, max_targets, monitor, silence, timeouts, flood settings), match facets (match criteria, TLS-only, account-only, oper-only), CIDR count, and current member count (`src/daemon/server.zig`).

### SendQ and RecvQ

**SendQ (outbound):** each connection maintains an ~8 KiB inline send buffer plus a heap overflow, bounded by the per-class `sendq` ceiling. The buffer is io_uring zero-copy safe — the armed send buffer is never moved or freed during flight. Exceeding the ceiling drops appended data with an "output too small" error (`src/daemon/conn_class.zig`).

**RecvQ (inbound):** pending unterminated lines accumulate in an inline line buffer and spill to a heap overflow once they outgrow it, bounded by the per-class `recvq` ceiling. A `recvq` of `0` inherits the daemon's physical line-buffer default. An ordinary line exceeding the ceiling emits numeric `417 ERR_INPUTTOOLONG` and is discarded through its next LF while the connection remains open. During a TLS control barrier, an overlong accepted plaintext line instead fails the generation because it cannot be safely resynchronized. An unfinished overflow/discard state also prevents Helix from losing partial input.

## Nick delay

Nick delay is an anti-camping protection: when a registered account's nick is released (by the owner disconnecting or sending `QUIT`), the daemon holds that nick against reuse for a configured window (`src/daemon/nick_delay.zig`).

### Configuration

```toml
[limits]
nick_delay = "30s"  # omit this key for the disabled default
```

Set `[limits].nick_delay` to a duration string (`"30s"`, `"1m"`, and so on) to enable it. Omit the key to retain the disabled default; explicit `"0"` and `"0s"` are rejected (`src/daemon/config_format.zig`).

### Behavior

- A nick is held **only when its owner exits** (disconnect or `QUIT`). Voluntary `NICK` changes do not apply nick delay.
- During the hold window:
  - The **owning account** (if the releaser was SASL-authenticated) may reclaim the nick immediately.
  - A reconnect from the **releasing connection's own IP address** reclaims the nick (a client recovering from a dropped socket). Loopback and configured trusted-proxy addresses never qualify, and the address is process-local: a hold restored through a Helix upgrade or created by `RECOVER` keeps the account-only rule.
  - **Server operators** (any opered connection) bypass the hold entirely.
  - Connections flagged `nick_delay_exempt` in their class bypass the hold.
  - **Everyone else** is refused with numeric **437 ERR_UNAVAILRESOURCE**: `"Nick is held (nick delay); try again shortly"` (`src/daemon/server.zig`).
- Once the window expires, the nick is free for anyone to claim.

### Per-class exemption

A connection class can exempt its members from nick-delay holds via the `nick_delay_exempt` policy flag (`src/daemon/nick_delay.zig`):

```toml
[class.services]
match = ["10.0.0.5"]
nick_delay_exempt = true
```

Members of this class may take a held nick without waiting, just like operators.

### Live status

`INFO` reports nick-delay status when enabled:

```text
/INFO
```

Look for a line such as `"Nick delay: 30000ms hold on release - 5 nick(s) currently held"` (`src/daemon/server.zig`).

## Per-class flood control

Each connection class drives a single runtime flood guard (`src/daemon/flood_guard.zig`) from its `flood_lines`/`flood_window` budget. The guard is more than a line counter: keep-alives (`PING`/`PONG`) are free, `PRIVMSG`/`NOTICE`/`JOIN` are weighted, a distinct-PRIVMSG-target spread check counters spray-spam, and sustained over-budget traffic accrues decaying excess strikes toward an `ERROR :Excess Flood` disconnect. It retunes live on `REHASH`.

### Configuration

```toml
[class.restricted_net]
match = ["203.0.113.0/24"]
flood_lines   = 10     # Command-rate budget per flood_window
flood_window  = "10s"  # Enforcement window (default if only flood_lines set)
flood_excess  = 0      # Excess strikes before disconnect (0 = auto: max(20, 2*flood_lines))
flood_targets = 0      # Distinct PRIVMSG targets/window before spread throttle (0 = auto: max(8, flood_lines))

[class.exempt_vip]
flood_lines = 0       # No flood limit
flood_exempt = true   # Exempt from throttle/flood entirely
```

### Behavior

- **`flood_lines`**: Command-rate budget (weighted token bucket) per `flood_window`. `0` = no limit.
- **`flood_window`**: Duration for the budget. If only `flood_lines` is set, the window defaults to `10s`.
- **`flood_excess`**: Excess strikes tolerated before disconnect; `0` = auto (`max(20, 2×flood_lines)`). Each over-budget command adds a strike; strikes decay ~1/s, so a brief burst recovers but a sustained flood is cut with `ERROR :Excess Flood`. Throttled lines are still processed (no silently dropped user input) — only the excess threshold disconnects.
- **`flood_targets`**: Distinct PRIVMSG targets a client may spray per `flood_window` before the spread-spam throttle adds excess; `0` = auto (`max(8, flood_lines)`).
- **`flood_exempt`**: When true, the class entirely bypasses the flood guard and throttle enforcement.
- **S2S server links** are always exempt (the `server` class carries mesh traffic which may burst immediately after connection).
- Only registered connections are subject to flood control; the registration handshake itself is not throttled by these limits.

## Network raid guard

Beyond the per-channel `+j` join-throttle mode, `[limits].raid_joins` and `raid_window` apply a **default** join-throttle to every channel that has no explicit `+j`. When more than `raid_joins` clients join such a channel within `raid_window`, further joins are denied (`ERR_THROTTLE`) and a one-shot `FLOOD` raid alert is published to subscribed operators on the Event Spine. An explicit `+j` always overrides the default; operators and invited users bypass it; `raid_joins = 0` disables it.

```toml
[limits]
raid_joins  = 20     # default join-throttle for channels without +j (0 = disabled)
raid_window = "10s"
```

Operators can also plant **spam-trap honeypots** with `SPAMTRAP ADD NICK <nick>` / `SPAMTRAP ADD CHAN <#channel>`: a non-oper that contacts a trap trips a `FLOOD` alert and is flagged for `WARD` follow-up. See [commands/oper-moderation.md](../reference/commands/oper-moderation.md).

### Live-ward enforcement

A `WARD` (network ban) now bites **already-connected** clients, not just the next reconnect. When a ward is added locally by the `WARD` command or arrives propagated from another mesh node, the daemon sweeps every live, registered, non-oper session and applies the first matching ward's action immediately (`src/daemon/server.zig`):

- `refuse` / `expel` → the client is closed with `Closing Link: <name> (Banned: <reason>)`.
- `quarantine` → the session is restricted in place (no `JOIN`, no `PRIVMSG`/`NOTICE`), no teardown.
- `require_auth` → authenticated subjects pass; everyone else is expelled.

Operator sessions and S2S links are exempt. The sweep reuses the registration checkpoint's matcher exactly — the same facets and the same previous-cloak-key fallback — so a live raid is cut off the moment the ban lands rather than one reconnect later.

## Host cloaking

By default every client's real IP is hidden behind an HMAC [cloak](../reference/host-cloaking.md), configured under `[cloak]`. Two changes first introduced in 0.4.0 (and retained in the current source) affect operators.

### Argon2id key derivation (migration note)

The `[cloak] secret` passphrase is stretched through **Argon2id** (memory-hard) with a fixed domain-separation salt to derive the cloak key, replacing the previous bare `SHA256(secret)` (`src/main.zig`). Because the IPv4 input space is fully enumerable, the model rests on key secrecy, and a low-entropy operator passphrase must not be offline brute-forceable. Derivation is deterministic, so cloaked hosts stay stable across restarts and identical mesh-wide.

**Historical SHA256-to-Argon2id migration:** this boundary applies only to an
image still using the older KDF. It changes generated cloak keys and requires
a separate policy audit for old host/subnet masks. `[cloak].previous_secret`
rotates secrets under the current KDF; it does not recreate the historical
SHA256-derived key. Ordinary upgrades between current compatible images do
not repeat that old migration. Preserve explicit host/persona provenance and
follow the [current cloaking reference](../reference/host-cloaking.md).

### Anonymous-cloak rotation (`anon_epoch_secs`)

```toml
[cloak]
anon_epoch_secs = 1209600   # default 14 days; 0 disables rotation
```

When non-zero, an **unauthenticated** client receives a v4 opaque cloak whose HMAC binds the canonical address, epoch, cadence, and network suffix. Public epoch/cadence labels support historical policy matching without disclosing subnet or country. The epoch is `floor(now/anon_epoch_secs)`, aligned mesh-wide to the Unix epoch. Valid range is `0`–`31536000` seconds. Existing explicit daily settings are not changed by the new default.

**Operator impact:** new v4 masks retain their original epoch/cadence for matching against a trusted same-address subject across rotations. Channel lists, ACCESS, SACCESS, AKICK, and WARD use that bounded context. Keys, suffix, account/persona scope, nick/ident restrictions, and remote secured-roster availability still matter. Arbitrary old unlabeled opaque masks require a migration audit; they cannot supply historical provenance. Account bans follow authenticated accounts across different IPs; address rules follow addresses. See [host-cloaking details and limits](../reference/host-cloaking.md). Set `anon_epoch_secs = 0` to disable anonymous rotation.

## Server links and peer inspection

### Per-link statistics

```text
/STATS l
```

Numeric **211 RPL_STATSLLINE** reports one line per established S2S peer link with `sendq_cap` (the `server` class SendQ ceiling), queued bytes currently pending, and link uptime (`src/daemon/server.zig`). Use this to monitor mesh health and detect SendQ backlog on remote links.

### Mesh health commands

Operators with `mesh_admin` privilege can inspect and manage the mesh:

| Command | Purpose |
|---|---|
| `MESH` or `NETSTAT` | Direct S2S peer/link health, reachability, partition summary (`src/daemon/server.zig`). |
| `ROUTE` | Current routing table: this node plus established one-hop peers (`src/daemon/server.zig`). |
| `NETHEALTH` | Lists this node and each established peer as alive with RTT and idle time; this is not a witness-quorum death decision. A pair loses the link on ping timeout (`src/daemon/server.zig`). |
| `CONNECT <host> <port>` | Open outbound S2S to a peer (`src/daemon/server.zig`). |
| `SQUIT <server>` | Tear down an S2S link by server name (`src/daemon/server.zig`). |

### Upgrade and mesh convergence

A [Helix](../reference/glossary.md) in-place upgrade (`UPGRADE`) now carries the
converged mesh view — each link's remote-member roster and the server-wide
cross-mesh oper-grant registry — so reconverging after an upgrade no longer churns
local clients with spurious remote `JOIN`, `+Y`, or `TOPIC` lines; earlier builds
re-announced them on every upgrade. The resume log reports `primed N carried oper
grant(s)` (`src/daemon/server.zig`). This custody state is preserved across
a hot-upgrade **only**: it rides the in-memory Helix capsule, not a disk WAL, so a
cold restart under either supervisor or power loss drops it. Follow the
[runbook custody contract](../RUNBOOK.md#cold-restart); an acknowledged prefix
and quiet counters do not prove all future producer obligations are drained. See [Helix upgrade](upgrade.md#custody-plane-durability)
and the [mesh guide](mesh.md#message_v2-bridge-and-activation).

## Network-wide operator events

Operator-facing events are delivered over the **Event Spine**: an event raised on
any node is fanned out to every mesh node and rendered with the **originating**
server name, so operators see the whole network from a single node. Two opt-in
subscription models ride it:

- **Category feed** — `EVENT ADD <category>` (e.g. `CONNECT`, `DISCONNECT`,
  `FLOOD`, `KILL`, `SERVER_LINK`, `OPER_ACTION`) subscribes to a snomask-style
  stream. User connects/disconnects/nick changes and the raid/flood/oper-action
  alerts all publish here, so subscribing on one node surfaces matching events
  network-wide (carried as the signed `OPER_EVENT` S2S frame). `EVENT LIST` shows
  your subscriptions; `EVENT DEL <category>` unsubscribes.
- **Targeted OBSERVE feed** — `EVENT OBSERVE <mask> [actions…]` installs a standing
  `nick!user@host` glob filter (optionally narrowed to `connect`/`quit`/`nick`/
  `oper`). A matching subject's lifecycle is pushed as
  `:<origin-server> EVENT <you> OBSERVE <action> <nick>!<user>@<host> acct=…`,
  carrying the subject's **real, uncloaked** host (operator-trust). OBSERVE matches
  subjects on **every** mesh node (signed `OBSERVE_EVENT` frame); `EVENT OBSERVE
  LIST` shows the active filter and `EVENT OBSERVE OFF` clears it.

`EVENT BROADCAST :<text>` sends a one-shot network-wide oper announcement (this is
the WALLOPS path — there is no `+w` user mode). See
[reference/commands/ircx.md](../reference/commands/ircx.md) for full `EVENT` syntax.

## Account binding

```toml
[sasl]
account_db = "/var/lib/onyx-server/accounts.wal"

[[opers]]
account = "alice"
class = "netadmin"
title = "Network Guardian"
```

`account_db` opens an OroStore account backend and wires PLAIN, SCRAM-SHA-256, and EXTERNAL into the live server (`src/main.zig`). `[[opers]].account` is required and must be non-empty (`src/daemon/config_format.zig`). `class` names an operator group, and `title` is optional WHOIS/operator display text (`src/daemon/config_format.zig`).

## Privilege classes

Define privilege bundles with `[[oper_groups]]`:

```toml
[[oper_groups]]
name = "observer"
privileges = ["audit_read", "event_subscribe"]

[[oper_groups]]
name = "netadmin"
inherits = "observer"
privileges = ["server_rehash", "server_restart", "mesh_admin", "client_kill"]
```

Privilege strings must match the `oper.Privilege` enum names exactly (`src/daemon/oper.zig`):

| Privilege | Meaning in source |
|---|---|
| `server_rehash` | REHASH and config reload authority. |
| `server_restart` | RESTART authority. |
| `server_shutdown` | DIE/shutdown authority. |
| `client_moderate` | WARD/SHUN/quarantine-style client controls. |
| `channel_moderate` | FORCE/CLEAR/channel takeover class controls. |
| `client_kill` | KILL authority. |
| `mesh_admin` | CONNECT/SQUIT and mesh routing control. |
| `service_admin` | Services administration. |
| `server_admin` | Network administrator tier. |
| `oper_grant` | Grant/revoke operator status. |
| `oper_spy` | Private/audit visibility such as real host/IP. |
| `event_subscribe` | Event Spine subscription authority. |
| `audit_read` | Audit read authority. |
| `oper_override` | Force/SA-style override authority. |
| `limit_exempt` | Bypass all per-class connection caps (clone limits by IP/account/host). |

Unknown privilege strings are ignored during config-boot conversion (`src/daemon/config_boot.zig`). If an operator class is missing, or its effective privileges are empty, boot skips that operator binding (`src/daemon/config_boot.zig`). Use explicit, non-empty groups.

Group inheritance is bounded to 32 parent links (`src/daemon/operator_groups.zig`). Effective privileges are the union of the group and its ancestors (`src/daemon/operator_groups.zig`).

## Reload behavior

`REHASH` re-reads the boot configuration path; `REHASH DRY` reports the proposed
supported changes without committing them. The implementation in
`src/daemon/oper_cmd.zig` validates identity and startup-only restrictions,
stages the new registry/limits before publication, and retains the previous
generation on preparation failure. Operator bindings recompute their class's
inherited privileges; an unknown/empty class or empty effective privileges
skips the binding rather than granting full authority. Changing a binding does
not itself replace already-held session privileges.

Supported reload work includes connection classes/limits, operator bindings,
WASM policy and certificate refresh. A failed certificate refresh retains the
serving generation and reports its outcome. `[oper.ocg2]` activation/authority
settings remain restart-only. REHASH does not request a new daemon image;
validated supervisor `reload` sends USR2 for Helix, with different compatibility
and state-preservation requirements. See [service management](service-management.md)
and [Helix](upgrade.md).

Setup's media/network previews report configured intent and unknown reachability;
use the [setup guide](setup.md#configuration-and-network-assessment) for their
full scope before treating a preview as voice/video acceptance.

Source of truth: `src/daemon/conn_class.zig`, `src/daemon/config_format.zig`, `src/daemon/server.zig`, `src/daemon/modules/oper_security.zig` and the [command reference](../reference/commands/_index.md). Current installed fleet facts live in [production paths](../ops/onyx-server-paths.md); platform-specific tests retain their recorded scope.
