# IRCX commands

*IRCX discovery, typed messaging, properties, access lists, events, named modes, and extended listing.*

The IRCX module registers the discovery, typed-messaging, property, access, event, mode, and list commands (`src/daemon/modules/ircx.zig`). `CREATE` lives in [channels.md](channels.md#create).

## IRCX

- Syntax: `IRCX` or `IRCX <CAPS|LIMITS|STATS|DIRECTORY|ROOM|DATA-POLICY|TAGS|INSPECT|CLONES|AUDITORIUM|BLUEPRINT> [args...]`
- Description: With no parameters, enables IRCX mode on the session and reports IRCX support (also works before registration). With a subcommand, dispatches Onyx IRCX v2 discovery and inspection (`ircx_directory.zig`, `ircx_data_router.zig`, `ircx_clone_manager.zig`) and increments `onyx_ircx_extended_ops_total`: `CAPS` reports the full IRCX v2 matrix; `LIMITS` reports configured protocol/channel caps; `STATS` reports live oper-only IRCX counters; `DIRECTORY [lang=<tag>] [min=<n>] [cloneable] [auditorium] [e2ee] [substring]` lists up to 64 visible channels; `ROOM <#channel>` and `DATA-POLICY <#channel>` summarize room/policy posture; `TAGS [tag]` explains `DATA`/`REQUEST`/`REPLY` tag classes; `INSPECT <#channel>` emits a chanop/oper unified mode/access/prop/policy audit; `CLONES [#channel]` lists `+d`/`+E` clone trees and next-slot plans; `AUDITORIUM <#channel>` shows rank-filtered `+x`/`+w` visibility; `BLUEPRINT <LIST|PREVIEW> [name]` inspects curated channel templates (`lounge`, `auditorium`, `support`, `e2ee-vault`, `clone-pool`). Concealed `+s`/`+p`/`+h` channels fail closed with `ERR_NOSUCHCHANNEL 403`, secret `*KEY` values are never disclosed, and emitted lines are scrubbed via `credential_redaction`.
- Privileges: Registered or pre-registration client for bare `IRCX`; registered client for extended subcommands; `IRCX STATS` requires oper (`481`); `IRCX INSPECT` requires channel operator or oper (`482`).
- Parameters: None for mode opt-in, or extended subcommand and arguments.
- Replies: `RPL_IRCX 800` for bare `IRCX`; server notices for extended subcommands.
- Errors: `ERR_NEEDMOREPARAMS 461`, `ERR_NOSUCHCHANNEL 403`, `ERR_CHANOPRIVSNEEDED 482`, `ERR_NOPRIVILEGES 481`, `ERR_BADVALUE 906`, `ERR_BADCOMMAND`.
- Example: `IRCX` or `IRCX ROOM #zig`
- Sources: `src/daemon/modules/ircx.zig`, `src/daemon/ircx_directory.zig`, `src/daemon/ircx_data_router.zig`, `src/daemon/ircx_clone_manager.zig`, `src/daemon/server.zig`

## ISIRCX

- Syntax: `ISIRCX`
- Description: Queries IRCX support without changing the session's IRCX enabled state. It also works before registration.
- Privileges: Registered client or pre-registration client.
- Parameters: None.
- Replies: `RPL_IRCX 800`.
- Errors: None specific.
- Example: `ISIRCX`
- Sources: `src/daemon/server.zig`, `src/daemon/modules/ircx.zig`, `src/daemon/server.zig`

## AUTH

- Syntax: `AUTH <package> [mechanism/payload]` (repeat with the package-specific SASL exchange)
- Description: IRCX's SASL-backed authentication transport. The package name selects the same configured mechanisms exposed by IRCv3 SASL. On a TLS connection that list can include `PLAIN` and `SCRAM`. On a plaintext connection those password mechanisms are omitted from numeric 800 and from `CAP LS`, and `AUTH` or `AUTHENTICATE` for them fails. `EXTERNAL`, `OAUTHBEARER`, and `SESSION-TOKEN` are not password mechanisms. `IDENTIFY`, `RESETPASS`, and TOTP enrollment are unchanged. Use IRCv3 `AUTHENTICATE` when the client does not need IRCX framing. ANON, GateKeeper, and GateKeeperPassport answer with numeric 912 and stay outside the SASL mechanism list.
- Privileges: IRCX-enabled client; registration/account effects follow the selected SASL mechanism.
- Replies: `RPL_IRCXAUTH` challenge/success/failure lines and the normal account numerics on completion.
- Errors: Package parsing, SASL, TLS, and account lockout errors from the shared router; malformed exchanges fail closed.
- Example: `AUTH PLAIN AGFsaWNlAGNvcnJlY3QtaG9yc2U=`
- Sources: `src/daemon/modules/ircx.zig`, `src/daemon/server.zig` (`handleIrcxAuth`), `src/proto/ircx.zig`, `src/proto/sasl_mechrouter.zig`

## DATA

- Syntax: `DATA <target> <tag> :<message>`
- Description: Sends an IRCX typed message to a nick or channel. Tags must match `[A-Za-z][A-Za-z0-9.]{0,14}`. `SYS`/`ADM` prefixes require oper; `OWN`/`HST` require channel operator/host authority or oper. A remote SYS or ADM tag stays closed for every sender, including an operator account. A client line is prefixed `nick!user@host`, including a reserved tag sent by an operator or a channel operator. A line this server authors uses the bare server name, which contains no `!`, and that line is not relayed as a client prefix.
- Privileges: Registered client, with reserved tag restrictions.
- Parameters: Target nick/channel, tag, message.
- Replies: Relayed `DATA` line to target(s). A server-authored line is `:{server} DATA <target> <tag> :<message>`.
- Errors: `ERR_NEEDMOREPARAMS 461`, `ERR_BADTAG 904`, `ERR_NOACCESS 913`, `ERR_NOTONCHANNEL 442`, `ERR_NOSUCHNICK 401`.
- Example: `DATA #zig app.status :green`
- Sources: `src/daemon/modules/ircx.zig` (`DATA`), `src/daemon/server.zig` (`handleData`, `deliverServerOriginData`)

## REQUEST

- Syntax: `REQUEST <target> <tag> :<message>`
- Description: Same handler and validation as `DATA`, but preserves the command verb in the relayed line. The prefix stays `nick!user@host`.
- Privileges: Same as `DATA`.
- Parameters: Same as `DATA`.
- Replies: Relayed `REQUEST` line.
- Errors: Same as `DATA`.
- Example: `REQUEST alice app.ping :hello`
- Sources: `src/daemon/modules/ircx.zig`, `src/daemon/server.zig`

## REPLY

- Syntax: `REPLY <target> <tag> :<message>`
- Description: Same handler and validation as `DATA`, but preserves the command verb in the relayed line. The prefix stays `nick!user@host`.
- Privileges: Same as `DATA`.
- Parameters: Same as `DATA`.
- Replies: Relayed `REPLY` line.
- Errors: Same as `DATA`.
- Example: `REPLY alice app.ping :pong`
- Sources: `src/daemon/modules/ircx.zig`, `src/daemon/server.zig`

## WHISPER

- Syntax: `WHISPER <#channel> <nick[,nick...]> :<text>`
- Description: Sends a channel-scoped private message to listed recipients only if sender and recipients are on the channel and, when the channel is `+x`, the sender is allowed to see that member. A local member the sender cannot see gets the same `441` as a nick that is not on the channel, and the text is not delivered. A remote nick the sender cannot see gets the same `401` as a nick the roster does not list. Channel `+w` nowhisper blocks every whisper, including from an operator.
- Privileges: Registered channel member.
- Parameters: Channel, recipient list, text.
- Replies: `WHISPER` lines to valid recipients.
- Errors: `ERR_NEEDMOREPARAMS 461`, `ERR_NOSUCHCHANNEL 403`, `ERR_NOTONCHANNEL 442`, `ERR_NOWHISPER 923`, `ERR_NOSUCHNICK 401`, `ERR_USERNOTINCHANNEL 441`.
- Example: `WHISPER #zig alice,bob :private aside`
- Sources: `src/daemon/modules/ircx.zig`, `src/daemon/server.zig`

## PROP

- Syntax: `PROP <entity> [<key[,key...]> [:<value>]]` | `PROP <#channel|*> SCHEMA [key]` | `PROP <#channel> AUDIT` | `PROP <#channel> TEMPLATE <LIST|PREVIEW|APPLY> [name]` | `PROP <#channel> DIFF <#other>`
- Description: IRCX property list/get/set/delete plus schema, audit, template, and diff inspection (`ircx_prop_inspector.zig`). One parameter lists all; two gets keys; three sets a value, and an empty trailing value deletes. Built-in channel properties such as `NAME`, `OID`, `CREATION`, `MEMBERCOUNT`, `MEMBERLIMIT`, and write-through `MEMBERKEY`/`MEMBERLIMIT`, plus 6 read-only inspector built-ins (`ACCESSCOUNT`, `ACCESSLEVEL`, `SECURITY`, `MODES`, `CLONEFAMILY`, `WHISPERPOLICY`), reflect live channel state; writes or deletes against read-only built-ins are rejected. `LAG` is `0`, `1`, or `2` seconds between one member's channel messages, including voice, channel operators, and network operators. A longer `SLOWMODE` still wins for senders that `SLOWMODE` covers; voice and network operators stay exempt from `SLOWMODE` only. `ONJOIN` is delivered only to the joining client as a `PRIVMSG` whose sender is the channel name. `ONPART` is delivered only to the parting client as a `NOTICE` from that same sender. The stored characters `\` and `n` start another line. A stored control byte is not delivered. Policy properties including `history-policy`, AI consent flags (`no-ai`, `local-only`, `server-ai-ok`), and `encryption-policy` persist through the ordinary signed PROP store; `encryption-policy=required` rejects plaintext channel messages unless they carry the negotiated `+onyx/e2ee` client tag. `SCHEMA`/`AUDIT`/`TEMPLATE`/`DIFF` scrub outputs with `credential_redaction`, fail closed on concealed channels (`403`), and never expose secret `*KEY` values or `read.marker/*` keys.
- Privileges: Registered client; writes and `TEMPLATE APPLY` require channel operator/owner, user self-ownership, or oper.
- Parameters: Entity, optional key list, optional value, or inspector subcommand (`SCHEMA`, `AUDIT`, `TEMPLATE`, `DIFF`).
- Replies: `RPL_PROPLIST 818`, `RPL_PROPEND 819`; mode broadcasts for linked built-ins; server notices for `SCHEMA`/`AUDIT`/`TEMPLATE`/`DIFF`.
- Errors: `ERR_NEEDMOREPARAMS 461`, `ERR_NOSUCHCHANNEL 403`, `ERR_NOACCESS 913`, `ERR_BADVALUE 906`.
- Example: `PROP #zig MEMBERCOUNT` or `PROP #zig SCHEMA SECURITY`
- Sources: `src/daemon/modules/ircx.zig`, `src/daemon/server/ircx_cmd.zig`, `src/daemon/ircx_prop_inspector.zig`, `src/daemon/server.zig`

## ACCESS

- Syntax: `ACCESS <#channel> <ADD|DELETE|LIST|CLEAR> [level [mask [timeout] [:reason]]]` | `ACCESS <#channel> <CHECK|RULECHECK> <nick|mask>` | `ACCESS <#channel> AUDIT` | `ACCESS <#channel> TEMPLATE <LIST|PREVIEW|APPLY> [name]` | `ACCESS <#channel> EXPORT` | `ACCESS <#channel> EXPLAIN [nick|* [JOIN|SPEAK]]` | `ACCESS <#channel> PREVIEW <level> <mask> [timeout] <subject...>` | `ACCESS * AUDIT`
- Description: IRCX per-channel access list for `FOUNDER`, `OWNER`, `HOST`, `VOICE`, `DENY`, and `GRANT` levels. `ADD` accepts an optional numeric timeout before the optional reason; the timeout is stored and rendered in list entries. Management requires channel authority or oper. Successful add/delete/clear and `TEMPLATE APPLY` mutations are recorded in the ProofMark audit ring and published on the operator Event Spine with `proof=<id>` when the daemon has a signing identity. Extended advisor subcommands (`ircx_access_advisor.zig`) provide non-mutating rule matching (`CHECK`/`RULECHECK`), conflict/wildcard/expiry auditing (`AUDIT`, `ACCESS * AUDIT` for `SACCESS`), curated rule templates (`TEMPLATE`: `open-community`, `staff-moderated`, `auditorium-stage`, `private-team`, `lockdown-readonly`), redacted rule export (`EXPORT`), and join/speak permission explanation (`EXPLAIN`, `PREVIEW`).
- Privileges: Registered client with channel management access, or oper (`TEMPLATE APPLY` requires owner/oper; `ACCESS * AUDIT` requires oper `service_admin`).
- Parameters: Channel, subcommand, optional level/mask/template/subject selector, optional timeout, optional reason.
- Replies: `RPL_ACCESSADD 801`, `RPL_ACCESSDELETE 802`, `RPL_ACCESSSTART 803`, `RPL_ACCESSENTRY 804`, `RPL_ACCESSEND 805`; server notices for advisor subcommands.
- Errors: `ERR_NEEDMOREPARAMS 461`, `ERR_NOSUCHCHANNEL 403`, `ERR_CHANOPRIVSNEEDED 482`, `ERR_NOPRIVILEGES 481`.
- Example: `ACCESS #zig ADD HOST *!*@trusted.example 0 :trusted`
- Sources: `src/daemon/modules/ircx.zig`, `src/proto/ircx_access_store.zig`, `src/daemon/server/ircx_cmd.zig`, `src/daemon/ircx_access_advisor.zig`, `src/daemon/server.zig`

## EVENT

- Syntax: `EVENT <ADD|DEL|LIST|BROADCAST|OBSERVE|SEVERITY|REPLAY|STATS|CATALOG|PRESET|SUMMARY> ...`
- Description: Event Spine control. `ADD`/`DEL` manage the caller's IRCX or oper event
  category mask, `LIST` renders subscriptions, `BROADCAST` sends an oper
  announcement, `OBSERVE` manages standing operator observation filters, and
  `SEVERITY`/`REPLAY`/`STATS` tune or inspect the operator feed. `CATALOG`,
  `PRESET <LIST|PREVIEW|APPLY> [name] [mask]`, and `SUMMARY` (`ircx_event_advisor.zig`)
  expose discoverable IRCX event types (`CHANNEL`, `MEMBER`, `MEDIA`, oper-only `USER`)
  and subscription presets (`channel-watch`, `media-watch`, oper-only `oper-security`,
  `oper-mesh`, `oper-full`). `GAP-P11` stays strictly enforced: `USER` events and oper
  presets return `481 ERR_NOPRIVILEGES` for non-opers. A standing
  `OBSERVE` mask matches lifecycle records (connect, quit, nick, oper-up)
  network-wide: an event raised on any mesh node fans out to every node,
  rendered with the originating server name, so an operator sees matching
  subjects regardless of which node they are on. `EVENT REPLAY JSON` streams
  structured history records and `EVENT STATS JSON` returns a stable counters
  object plus an `operator_surfaces` capability map for operator UIs. WALLOPS
  functionality rides `EVENT BROADCAST`; it is not a `+w` user-mode path.
- Privileges: `CHANNEL`/`MEMBER`/`MEDIA` subscriptions, `CATALOG`, `SUMMARY`, and client presets (`channel-watch`, `media-watch`) are available to registered IRCX clients; `USER`, Event Spine categories, `BROADCAST`, `OBSERVE`, `SEVERITY`, `REPLAY`, `STATS`, and oper presets require oper.
- Parameters: Subcommand; categories, preset, or observe arguments as needed.
- Replies: Raw `EVENT LIST` lines, raw Event Spine observe/broadcast `EVENT` lines, and server notices.
- Errors: `ERR_NOPRIVILEGES 481`, `ERR_NEEDMOREPARAMS 461`.
- Example: `EVENT BROADCAST :network maintenance`
- Sources: `src/daemon/modules/ircx.zig`, `src/daemon/server/event_cmd.zig`, `src/daemon/ircx_event_advisor.zig`, `src/daemon/server.zig`

## MODEX

- Syntax: `MODEX <#channel> [named-mode changes...]` | `MODEX CATALOG` | `MODEX <#channel> EXPLAIN` | `MODEX [#channel] PRESET <LIST|PREVIEW|APPLY> [name]`
- Description: IRCX named-mode front-end. With no changes, lists active named modes. With changes, translates names to mode letters and delegates to the normal `MODE` engine. Extended subcommands (`ircx_directory.zig`) list the full named-mode catalog (`CATALOG`), explain every active flag on a visible channel (`EXPLAIN`), and list/preview/apply five mode presets (`PRESET`: `open-community`, `auditorium-stage`, `moderated-desk`, `private-vault`, `lockdown`).
- Privileges: Registered client; actual mutations and `PRESET APPLY` inherit `MODE` / channel-operator gates.
- Parameters: Channel and optional named mode changes, or `CATALOG`/`EXPLAIN`/`PRESET`.
- Replies: `RPL_MODEXLIST 826`, `RPL_MODEXEND 827`, normal `MODE` replies/broadcasts, or server notices for `CATALOG`/`EXPLAIN`/`PRESET`.
- Errors: `ERR_NEEDMOREPARAMS 461`, `ERR_NOSUCHCHANNEL 403`, `ERR_NOTONCHANNEL 442`, `ERR_CHANOPRIVSNEEDED 482`, plus delegated `MODE` errors.
- Example: `MODEX #zig +AUTHONLY` or `MODEX #zig EXPLAIN`
- Sources: `src/daemon/modules/ircx.zig`, `src/daemon/server/ircx_cmd.zig`, `src/daemon/ircx_directory.zig`, `src/daemon/server.zig`

## LISTX

- Syntax: `LISTX [filter [limit]]`
- Description: IRCX extended channel list. Secret and hidden channels are skipped. Filters use live channel metadata including creation time, topic time, subject/language properties, member count, and registered state; member-count filters and `C`/`T` age filters accept strict `>`/`<` and inclusive `>=`/`<=`. A trailing whole-number limit caps how many `812` entries are returned; `0` and a missing limit use the server cap of 1024. Hitting either cap while another match remains emits `RPL_LISTXTRUNC 816`. The handler lists the mesh-wide union of local and remote-only channels and emits `RPL_LISTXPICS 813` after an entry when the channel has a non-empty `PICS` property. A remote-only channel's 812 entry carries the topic the peer published.
- Privileges: Registered client.
- Parameters: Optional comma-separated filter, then an optional query limit.
- Replies: IRCX list start/entry/PICS/truncation/end numerics `811`, `812`, `813`, `816`, `817`.
- Errors: `ERR_NEEDMOREPARAMS 461` for invalid filters.
- Example: `LISTX >=10,C<=3600000`
- Sources: `src/daemon/modules/ircx.zig`, `src/proto/listx.zig`, `src/daemon/server.zig`
