# Onyx Server production paths

**Product name: Onyx Server.** There is no production service named after legacy codenames.

This is the canonical current-topology document. It was refreshed from the
running processes, `/proc/<pid>/exe`, executable hashes, and loopback metrics
on **2026-12-29**. eshmaki.me is Alpine and supervises the daemon with OpenRC.
ircx.us supervises it with systemd. Re-run the commands below after any
deployment; release notes preserve the exact historical inputs and are not
substitutes for this table.

<a id="current-fleet"></a>

| | eshmaki.me | ircx.us |
|--|------------|---------|
| **Service** | OpenRC `/etc/init.d/onyx-server` | systemd `onyx-server.service` |
| **Binary** | `/home/kain/onyx-server-run/onyx-server` | `/home/trev/onyx-server-run/onyx-server` |
| **Config** | `/home/kain/onyx-server-run/onyx-server.local.toml` | `/home/trev/onyx-server-run/onyx-server.local.toml` |
| **WorkingDirectory** | `/home/kain/onyx-server-run/service-state` (`0700`) | `/home/trev/onyx-server-run` |
| **Metrics** | `http://127.0.0.1:9130/metrics` | same (loopback) |
| **TLS IRC** | `:6697` | `:6697` |
| **WSS** | `:8080` | `:8080` |
| **WebTransport** | UDP `:4433` | UDP `:4433` |
| **Operational log** | `/home/kain/onyx-server-run/onyx-server.log` (`0600`) | journal for `onyx-server.service` |

## Verified fleet baseline (2026-12-29, 0.13.0+c0e0f2674953)

Both nodes run `0.13.0+c0e0f2674953` from commit `c0e0f2674953` (50-wave audit
series plus the `bot_mode.zig` fixup `3ff5cfce` and the Helix `--supervisor`
dispatch fix `c0e0f267`). The static `ReleaseSafe` (`x86_64-linux-musl`,
`-Dcpu=baseline`) build with Zig `0.17.0` is `23,968,616` bytes; its SHA-256
matches both the on-disk and running executable on each node:
`99303a3c9675db02cf9b4ec1ebb6f1ce155f4ec6b72b408cc330ce33ccef9211`.

Verification before rollout: `zig fmt --check src/ build.zig`, docs (`8/8` +
`0` issues), release metadata (`13/13`), BSD/macOS packaging (`4/4`),
`validate_toolkit.py`, 5-target `check` + `wasm`, `ReleaseSafe` binary marker
check, `ct-check` in `ReleaseFast` (`max|t| <= 2.57`) and `ReleaseSafe`
(`max|t| <= 8.33`, 14 primitives `<= 2.89`), `all-checks` (`13,164` executed:
`12,855` passed, `308` skipped, `1` stale `bot_mode.zig` import test fixed in
`3ff5cfce`, `0` leaked, `0` log errors, fuzz `101/101`, BoGo shim `21/21`),
`bot_mode` (`1/1`), `test-exe` (`79/79`), `gap_holds` (`3/3`), `ReleaseSafe`
`test-smoke` (`2,672/2,705`, `33` skipped), `test-cli` (`133/133`),
`test-exploit` (`179/179`), and `tools/upgrade_smoke.py` directly on the
`ReleaseSafe` binary (`ALL CHECKS PASSED`, same PID, plain/TLS/WSS mid-frame,
multi-shard, reclaim token, MONITOR, SILENCE).

Both live configs were unchanged (`eshmaki.me` SHA-256 `da530c33...`,
`ircx.us` SHA-256 `cd04d97e...`) and passed candidate `--check-config` from
each service's working directory.

Rollout ran sequentially, one node at a time:
- **`ircx.us` (first):** during initial rollout from `62db0609-dirty` to
  `3ff5cfce`, the old binary sealed `42` capsules and re-exec'd `3ff5cfce`,
  which rejected `--supervisor` (missing `else` after `--diag-bundle`, fixed
  in `c0e0f267`); systemd restarted cleanly onto `3ff5cfce` (PID `2032879`,
  issuer epoch `16`). The subsequent reload from `3ff5cfce` to
  `c0e0f2674953` completed as a zero-drop Helix reload keeping PID `2032879`
  (`44` capsules, `2` TLS clients `kain`/`trev` adopted, `mesh presence
  authority adopted hot` at issuer epoch `16`/commit gen `35`, `mesh S2S
  established (helix-resume)`).
- **`eshmaki.me` (second):** reload from `62db0609-dirty` sealed `45`
  capsules (`3` TLS clients, `1` mesh link), which the strict validator on
  `c0e0f2674953` refused with `InvalidSaccess` (pre-Wave-10 SACCESS format);
  OpenRC `supervise-daemon` started `0.13.0+c0e0f2674953` cleanly (PID
  `5191`, issuer epoch `18`, ACME scheduler enabled, WebTransport UDP `:4433`,
  `mesh S2S established (secured) peer=ircx.us`).

Both-node acceptance passed: `tools/mesh_health_smoke.py` reported
`links_active=1.0`, `peers_up=1.0`, `partitioned=0.0`, `tcp_active=1.0`,
`registered_tls_errors_total=0` (and zero recv/send/pre-reg errors) on both
hosts; verified-TLS `tools/mesh_chat_smoke.py` delivered bidirectional
`#root` messages (`ALL CHECKS PASSED`); and live
`openssl s_client -tls1_3 -groups X25519MLKEM768` reported
`Negotiated TLS1.3 group: X25519MLKEM768` and `Verification: OK` on `:6697`
on both hosts.

Both hosts retain `onyx-server.0.13.0-62db0609-dirty` (`23,596,520` bytes,
SHA-256 `e7c27403873733f6bc7328e0620916aee7c42ab76b88a922852935eb7fcfad95`)
as the previous rollback image.

## Prior fleet baseline (2026-12-21, 0.13.0+8e945617ce8a)

Both nodes run `0.13.0+8e945617ce8a` from commit `8e945617ce8a`. The static
`ReleaseSafe` (`x86_64-linux-musl`, `-Dcpu=baseline`) build with Zig `0.17.0`
is `23,584,744` bytes (reproducible across two isolated clean builds); its
SHA-256 matches the running executable on each node:
`e8542f91d960d3512a75108be08733721d2405fe62a9581d46c3556a8dda9994`.

Both full Debug and ReleaseSafe test suites passed identically: `13,115`
discovered, `13,115` executed, `12,798` passed, `317` skipped, `0` failed,
`0` leaked, `0` log errors, alongside `ct-check` in both `ReleaseFast`
(`max|t| <= 2.10`) and `ReleaseSafe` (`max|t| <= 2.16`), strict OpenSSL 3.5.9
interop (`64/64`), `setup_tls_smoke.py` (`6/6`), and `armor_pq_interop.py`.
Both live configs were unchanged and passed candidate `--check-config` from
each service's working directory.

Both nodes upgraded sequentially via zero-drop Helix reload (`SIGUSR2`):
`ircx.us` reloaded first keeping PID `664416` (`42` capsules, issuer epoch
`14`, commit gen `29`, `2` TLS clients re-attached with `kTLS TX+RX` at rollout,
`mesh S2S established (helix-resume)`; subsequently switched to
`[tls] ktls = "off"` with the kernel `tls` module unloaded on 2026-12-21 — see
the 2026-12-22 update below), and `eshmaki.me` reloaded second keeping PID
`38509` (`41` capsules, issuer epoch `16`, commit gen `109`, `2` TLS clients
re-attached with `kTLS TX+RX` at rollout, ACME schedule carried,
`mesh S2S established (helix-resume)`; subsequently switched to
`[tls] ktls = "off"` on 2026-12-21). Both nodes report one secured mesh
link, one peer up, zero partitions, and zero registered TLS errors
(`tools/mesh_health_smoke.py` and verified-TLS `tools/mesh_chat_smoke.py`
passed), and live `openssl s_client -tls1_3 -groups X25519MLKEM768` verified
`TLSv1.3` + `X25519MLKEM768` + `Verification: OK` on `:6697` on both hosts.

Both hosts retain `onyx-server.0.13.0-a26c4f92` (`22,942,952` bytes, SHA-256
`29eddbcf3f0a62dfe73808fb84a9452f862ecd6bc1eef7f9f89839d4f2381a26`) as the
previous rollback image. Details are in the
[0.13.0+8e945617ce8a post-quantum release record](../audit/release-0.13.0-post-quantum-2026-12-21.md).

## Prior fleet baseline (2026-12-14, 0.13.0+a26c4f920ded)

Both nodes run `0.13.0+a26c4f920ded` from commit `a26c4f920ded`. The static
`ReleaseSafe` (`x86_64-linux-musl`, `-Dcpu=baseline`) build with Zig `0.17.0`
is `22,942,952` bytes (reproducible across two isolated clean builds); its
SHA-256 matches the running executable on each node:
`29eddbcf3f0a62dfe73808fb84a9452f862ecd6bc1eef7f9f89839d4f2381a26`.

The full unsandboxed `test-mesh-verbose` suite passed `1,124` cases with `19`
skipped (`1,143` executed), alongside `ReleaseSafe` `test-tls-verbose`
(`1,250` passed), `test-exploit` (`159/179` + `88/88` live unsandboxed),
`test-cli` (`95` passed), and `ct-check` in both `ReleaseFast` and
`ReleaseSafe`. Both live configs were unchanged and passed the candidate
`--check-config`.

Both nodes upgraded sequentially via zero-drop Helix reload (`SIGUSR2`):
`ircx.us` reloaded first keeping PID `664416` (`42` capsules, issuer epoch
`14`, `2` TLS clients re-attached, `mesh S2S established (helix-resume)`), and
`eshmaki.me` reloaded second keeping PID `38509` (`45` capsules, issuer epoch
`16`, `3` TLS clients re-attached, ACME schedule carried,
`mesh S2S established (helix-resume)`). Both nodes run `kTLS TX+RX offload ACTIVE (txrx)`
and report one secured mesh link, one peer up, and zero partitions
(`tools/mesh_health_smoke.py` and verified-TLS `tools/mesh_chat_smoke.py` both
passed).

Both hosts retain `onyx-server.0.13.0-6c294c19` (`22,759,400` bytes, SHA-256
`80f0bc01ace29ac42198a2565b4a299a435c81bbdd28bb93c9c08dc9e398ffc2`) as the
previous rollback image. Details are in the
[0.13.0+a26c4f920ded release record](../audit/release-0.13.0-neon-audit-2026-12-14.md).

## Prior fleet baseline (2026-12-10, 0.13.0+6c294c199489)

Both nodes run `0.13.0+6c294c199489` from commit `6c294c199489`. The static
`ReleaseSafe` (`x86_64-linux-musl`, `-Dcpu=baseline`) build with Zig `0.17.0`
is `22,759,400` bytes (reproducible across two isolated clean builds); its
SHA-256 matches the running executable on each node:
`80f0bc01ace29ac42198a2565b4a299a435c81bbdd28bb93c9c08dc9e398ffc2`.

The full Debug suite passed `12,381` cases with `313` configured skips
(`12,694` executed), alongside passing `ReleaseSafe` `test-tls-verbose`
(`1,247` passed), `ReleaseSafe` `test-mesh-verbose` (`1,108` passed),
`test-exploit` (`179` passed), and `ct-check` in both `ReleaseFast` and
`ReleaseSafe`. Both live configs were unchanged and passed the candidate
`--check-config`.

Because `0.13.0+6c294c199489` enforces Linux `HXRG` (`tls_replay`) checkpoint
presence fail-closed when `enable_resumption = true` (which `0.13.0+3e6fe793a583`
did not emit), both nodes upgraded sequentially via cold restart rather than
Helix: `ircx.us` restarted first (PID `664416`, issuer epoch `14`) and
`eshmaki.me` restarted second (PID `38509`, issuer epoch `16`). Both nodes run
`kTLS TX+RX offload ACTIVE (txrx)` and report one secured mesh link, one peer
up, and zero partitions (`tools/mesh_health_smoke.py` and verified-TLS
`tools/mesh_chat_smoke.py` both passed).

Both hosts retain `onyx-server.0.13.0-3e6fe793` (`23,133,672` bytes, SHA-256
`21ecfddad5c378d193c462c84dbbb0a9503d2af700b4e6a573f3f05d76aa3873`) as the
previous rollback image. Details are in the
[0.13.0+6c294c19 security release record](../audit/release-0.13.0-security-2026-12-10.md).

## Prior fleet baseline (2026-12-06, 0.13.0+3e6fe793a583)

Both nodes ran `0.13.0+3e6fe793a583` from commit `3e6fe793a583`. The
ReleaseSafe build with Zig `0.17.0` is 23,133,672 bytes; its SHA-256 matches
the running executable on each node:
`21ecfddad5c378d193c462c84dbbb0a9503d2af700b4e6a573f3f05d76aa3873`.

The full Debug suite passed 12,328 cases with 313 configured skips (12,641
executed). A Helix rehearsal from the live 0.12.0 binary to this build passed
every carried-state check before either node was touched.

ircx.us reloaded first and kept PID `327306`; eshmaki.me reloaded second and
kept PID `26437`. Each carried two TLS clients and its mesh link
(`helix-resume`), with no cold presence epoch advance; eshmaki.me also carried
its ACME schedule. Both live configs were unchanged and passed the candidate
`--check-config`. Both nodes report one secured mesh link, one peer up and zero
partitions.

Both hosts retain `onyx-server.0.12.0-ee697062` (SHA-256
`a43968d4efe5…`) as the previous image. A Helix downgrade to it is refused;
roll back with a cold restart through the node's service manager. Details are
in the [0.13.0 release record](../audit/release-0.13.0-2026-12-06.md).

## Previous fleet baseline (2026-12-04, canonical password attachment)

Both nodes ran `0.12.0+ee6970622719`. Two clean ReleaseSafe builds with Zig
`0.17.0` produced the same 23,049,832-byte executable. The installed and running
images on both nodes have SHA-256
`a43968d4efe51083c7a8d0e18c398c43c745b6f280ff1647008316d86b115e1f`.

The full Debug suite passed 12,260 cases with 313 configured skips. All four
focused password-attachment cases passed in ReleaseSafe. The source-bound
Chromium suites passed exact and legacy session recovery. The exact suite
also confirmed that a browser can join the canonical session across nodes,
see its existing rooms, send a message, and close while the other client
stays connected. A room observer recorded zero duplicate identity events.

The first rollout paused when eshmaki.me refused to seal its mandatory live
state. During rollback, ircx.us restarted through systemd. On the successful
retry, eshmaki.me used Helix with its original PID `26437`, carrying three
TLS connections, one WebSocket connection, and its mesh link. The forward
reload on ircx.us retained its new PID `327306`. Both configurations kept
their hashes and passed the candidate validation. Both nodes reported one
secured mesh link, one peer up, and zero partitions.

Held, CA-verified TLS clients exchanged events with identical message IDs and
timestamps across the final peer reload. The signed-in client kept its local
credential and used it to resume after disconnect. A separate production
fixture confirmed direct password attachment to an existing canonical session
on the other node. The new attachment inherited the existing private test room
and delivered chat once. Both observers recorded zero duplicate presence
events. The temporary accounts were removed after acceptance.

Both hosts retain `onyx-server.before-account-attach.23b0b698d942` as the
previous image. Follow the [Helix rollback and custody runbook](../RUNBOOK.md#rollback)
before using it.

## Earlier fleet baseline (2026-12-04, session recovery and community reporting)

Both nodes ran `0.12.0+23b0b698d942` from commit
`23b0b698d942`. Two clean ReleaseSafe builds with Zig `0.17.0` produced
the same 23,024,616-byte executable. Its SHA-256 matched the installed file
and the running executable on each node:
`9b0e9ebec1b2dd0648fb59b63c0f94a6af85fc012d358ce99c5b8375f5e90a50`.

The full Debug suite passed 12,254 cases with 313 configured skips. All six
community reporting cases also passed in ReleaseSafe. An isolated Chromium
WSS client submitted a report, received its stored receipt, and verified
read and resolution by the designated reviewer.

ircx.us reloaded first and retained PID `2980332`. eshmaki.me reloaded
second and retained PID `26437`. Both nodes passed the candidate configuration
check. The live config files retained their hashes. Both nodes reported one
secured mesh link, one peer up, zero partitions, and zero registered TLS
errors after the rollout. The public status and room index returned valid
JSON.

Two CA-verified TLS connections stayed open through both reloads. In each
direction the test room messages arrived exactly once with identical
message IDs and timestamps. The signed-in attachment kept its session
credential. A fresh password sign-in restored it after disconnect and
received another cross-node message. The fixture account was removed.

Both hosts retain `onyx-server.0.12.0-9c5798b6` for rollback. The opt-in
report queue can be enabled once a staffed reviewer account and private
storage directory are configured on each node.

## Verified fleet baseline (2026-12-01, 0.12.0)

| Evidence | eshmaki.me | ircx.us |
|---|---|---|
| Running image | `0.12.0+9c5798b6f322` | `0.12.0+9c5798b6f322` |
| Running and on-disk executable SHA-256 | `e3c5b108801c354ae3c2519e26797d16b5d592340a287a049f94fffe60a68306` | same |
| Restart | Helix with `[acme]` enabled, PID 26437 kept | Helix first, PID 2980332 kept |
| Presence issuer epoch | 15 (commit gen 89), kept | 12 (commit gen 20), kept |
| `links_active` / `peers_up` / `partitioned` | `1 / 1 / 0` (`tcp_active=1`) | `1 / 1 / 0` (`tcp_active=1`) |

Both live configs were unchanged (`[tls] ktls = "txrx"`, `anon_cloak_rotation=30d`,
`account_cloak=on`) and passed `--check-config` (`config OK`) before reload.
Node 1 (`ircx.us`) reloaded first via `sudo -n systemctl reload onyx-server.service`
(`41` capsules sealed, `kTLS TX+RX offload ACTIVE (txrx)`, `2 TLS, 0 wss` re-attached);
Node 2 (`eshmaki.me`) reloaded second via `sudo -n rc-service onyx-server reload`
(`40` capsules sealed, `ACME schedule carried (next check in 21223s, 38 completed,
last not_due)`, `kTLS TX+RX offload ACTIVE (txrx)`, `2 TLS, 0 wss` re-attached).
Both re-established `mesh S2S established (helix-resume)`, loopback `:9130/metrics`
exposes all 4 new `0.12.0` counters, and both `tools/mesh_health_smoke.py`
(`registered_tls_errors_total=0`) and bidirectional `tools/mesh_chat_smoke.py`
(`#root`, `ALL CHECKS PASSED`) exited `0`.

Rollback binaries on both nodes: `onyx-server.0.11.8-a967ea8d` (SHA-256
`a967ea8d9d882f1b81db6520bd64d46106897a9ae2ad144797a9ba98518491ad`).
The [0.12.0 release record](../audit/release-0.12.0-2026-12-01.md) pins source,
compiler, verification counts, artifact metadata, and live acceptance.

## Previous baseline (2026-11-25, 0.11.8)

| Evidence | eshmaki.me | ircx.us |
|---|---|---|
| Running image | `0.11.8+75b20aaa9986` | `0.11.8+75b20aaa9986` |
| Running and on-disk executable SHA-256 | `a967ea8d9d882f1b81db6520bd64d46106897a9ae2ad144797a9ba98518491ad` | same |
| Restart | Helix with `[acme]` enabled, PID 26437 kept | Helix first, PID 2980332 kept |
| Presence issuer epoch | 15, kept | 12, kept |
| `links_active` / `peers_up` / `partitioned` | `1 / 1 / 0` | `1 / 1 / 0` |

Both configs were unchanged during this release rollout, including `[tls] ktls = "txrx"`.
The subsequent [30-day cloak policy change](#anonymous-cloak-rotation-2026-11-25)
changed only the anonymous rotation interval. Local Helix
carried the ACME schedule (`next check in 15474s, 24 completed, last not_due`).
Four CA-verified TLS 1.2/1.3 clients stayed on their original physical sockets
through both reloads with stable exact local credentials and identical
message IDs/timestamps, exactly once at every recipient. A separate reconnect
check restored each closed attachment's own prior exact credential and channel
participation without JOIN, honoring documented temporary-unavailable retries.
Fresh TLS 1.2/1.3 registration/PONG, both-node mesh health and the public status
JSON also passed; fixture accounts were removed.

Rollback binaries on both nodes: `onyx-server.0.11.7-517c17bf` (SHA-256
`517c17bf0ea67066748a11d3921ad0610d144457a440499aee4977b9c00a4a77`).
Config backups: `onyx-server.local.toml.bak-pre-0.11.8-20261125`.
The [0.11.8 release record](../audit/release-0.11.8-2026-11-25.md) pins source,
compiler, complete test counts, independent artifact reproduction and limits.

## Anonymous cloak rotation (2026-11-25)

Both nodes now explicitly set `[cloak] anon_epoch_secs = 2592000` (30 days),
replacing their previous `86400` (24 hours). The product default remains 14 days;
this is the fleet's configured override. Cloak secrets, account cloaking and all
other config values are unchanged. The same accepted 0.11.8 binary was reloaded
by Helix, remote first, preserving both PIDs and issuer epochs.

Public-source TLS 1.2/1.3 guest probes verified the running cadence on both nodes
through the public cloak label `c278d00` (2592000 in hexadecimal). Eight held
guest/account clients survived both reloads; account cloaks and exact local
credentials stayed stable. Guest cloaks changed at most once for the new policy,
then remained stable through maintenance ticks and same-address reconnects.
Both mesh health checks passed, and temporary fixture accounts were removed.

Rotation uses shared UTC epochs rather than an interval starting at login or
configuration time. The next boundary is **2026-12-03 at 00:00 UTC**, then every
30 days. This controls the displayed anonymous hostname, not the real IP address.
Config backups on both nodes:
`onyx-server.local.toml.bak-pre-cloak30d-20261125T005704Z`.

## Previous baseline (2026-11-13, 0.11.7)

| Evidence | eshmaki.me | ircx.us |
|---|---|---|
| Running image | `0.11.7+1de9c39c19bf` | `0.11.7+1de9c39c19bf` |
| Executable SHA-256 | `517c17bf0ea67066748a11d3921ad0610d144457a440499aee4977b9c00a4a77` | same |
| Restart | Helix with `[acme]` enabled, PID 26437 kept | Helix, PID 2980332 kept |
| `links_active` / `peers_up` / `partitioned` | `1 / 1 / 0` | `1 / 1 / 0` |

0.11.6/0.11.7 carry the in-daemon ACME renewal schedule across Helix (HXAC
checkpoint, Helix state capability `acme-scheduler-v1`). 0.11.6 sealed the
checkpoint but its Linux successor ignored it; 0.11.7 restores it. Live
acceptance on eshmaki.me: 0.11.6 -> 0.11.7 logged `ACME schedule carried
(next check in 42344s, 1 completed, last not_due)`, and a 0.11.7 -> 0.11.7
reload 47 s later logged `next check in 42297s` with the same count, so the
deadline is carried exactly, not reset. Both reloads kept PID 26437 and
re-attached 2 TLS clients. Immediate-send TLS 1.3 registration and the mesh
health smoke pass on both nodes; ports 443 and 6697 serve the leaf valid until
2027-02-11. Rollback binaries: `onyx-server.0.11.5-e9fe8ae5` on both nodes
(and `onyx-server.0.11.6-0e1b2ce9`).

## Previous baseline (2026-11-13, 0.11.5)

| Evidence | eshmaki.me | ircx.us |
|---|---|---|
| Running image | `0.11.5+d984ce0c0728` | `0.11.5+d984ce0c0728` |
| Executable SHA-256 | `e9fe8ae5da37d0341558279810252323415aca2422a7c860f9853320cf374d6f` | same |
| Restart | cold (OpenRC, last time 0.11.4's ACME block applied), then Helix reloads with `[acme]` enabled, PID 26437 kept | Helix, PID 2980332 kept |
| `links_active` / `peers_up` / `partitioned` | `1 / 1 / 0` | `1 / 1 / 0` |

0.11.5 lets Helix run while in-daemon `[acme]` renewal is enabled: the upgrade
parks the renewal worker at a complete-operation boundary before exec. Live
acceptance on eshmaki.me (ACME enabled): a Helix reload kept PID 26437 and
re-attached 2 TLS clients, and a held TLS 1.3 client answered `PING` after the
swap. The successor's first ACME check ran 1 minute after start
(`acme renewal not due … leaf expires in 89d`). One earlier attempt was refused
by the existing guard for a TLS connection still mid-handshake, not by ACME.
ircx.us went first by Helix (ExecReload needs `sudo -n systemctl reload`).
Immediate-send TLS 1.3 registration and the mesh health smoke pass on both
nodes. Rollback binaries: `onyx-server.0.11.4-3cdd8e1f` on both nodes.

## Previous baseline (2026-11-13, 0.11.4)

| Evidence | eshmaki.me | ircx.us |
|---|---|---|
| Running image | `0.11.4+5c6650b9d135` | `0.11.4+5c6650b9d135` |
| Executable SHA-256 | `3cdd8e1fa80859579f894860ba3ec61045e8643ff8d6988323c96fd05ce685cf` | same |
| Restart | cold (OpenRC), PID 8796, presence epoch 14 | Helix, PID 2980332 kept |
| `links_active` / `peers_up` / `partitioned` | `1 / 1 / 0` | `1 / 1 / 0` |

0.11.4 is a hotfix for `ktls = "txrx"`: a provided-buffer multishot recv armed
across the TLS 1.3 Finished boundary pre-consumed the client's first
application record before `TLS_RX` attached, so every client that wrote right
after the handshake (WeeChat, `openssl s_client`) died with EBADMSG
(`tls_record_failure`). Kernel-RX-capable TLS conns now stay on single-shot
recv until the attach. Built with `packaging/release.sh` (Zig 0.17.0,
`7c61539a…`). Acceptance: immediate-send TLS 1.3 registration 3/3 and TLS 1.2
on both nodes, mesh health smoke OK. ircx.us went first by Helix. eshmaki.me
refused Helix with `ACME renewal companion has no exact Helix checkpoint`
(in-daemon `[acme]` was enabled there on 2026-11-13 and blocks every Linux
Helix while enabled), so it was cold-restarted. Rollback binaries:
`onyx-server.0.11.3-877fe313` on both nodes.

## Previous baseline (2026-11-07, 0.11.3)

| Evidence | eshmaki.me | ircx.us |
|---|---|---|
| Service state | OpenRC `started` | systemd `active` |
| Running image | `0.11.3+44574d95513b` | `0.11.3+44574d95513b` |
| Executable SHA-256 | `877fe313b470416b27031680846ba4af70039fb796bb31503dda70251aa57e02` | same |
| Process ID at acceptance | `27078` | `2980332` |
| `links_active` / `peers_up` / `partitioned` | `1 / 1 / 0` | `1 / 1 / 0` |
| `[geo] news_insecure_tls` | `false` | `false` |

0.11.1, 0.11.2 and 0.11.3 each went live on both nodes by Helix reload alone
(ircx.us first), with held TLS 1.3 and TLS 1.2 probes surviving every swap and
both PIDs kept. Each release rebuilt byte-for-byte. 0.11.3 was deployed on the
operator's request after the focused registration tests; the full suite last
passed on `08c155a8` (12,159 passed) before the 0.11.2/0.11.3 registration
changes. Acceptance after 0.11.3: mesh health and cross-node TLS chat pass; a
second `guest` gets `433` and keeps its connection; a `guest` reconnecting
inside the nick-delay window gets `437` and is renamed to `guest-xxxx`; the
Onyx web client stays connected; `onyx_guest_presence_unpublished_no_id` and
`onyx_helix_continuity_remote_visible_blocked` read 0 on both nodes. Config
backups from the news flip: `onyx-server.local.toml.bak-pre-news-verify-20261107`
on both nodes.

## Previous baseline (2026-11-07, 0.11.0)

| Evidence | eshmaki.me | ircx.us |
|---|---|---|
| Service state | OpenRC `started` | systemd `active` |
| Running image | `0.11.0+130b02bbebe7` | `0.11.0+130b02bbebe7` |
| Executable SHA-256 | `3431379f28a7b8618a4563a03baec6eab538403e098685600e77ef2f1d6ebe0e` | same |
| Process ID at acceptance | `21843` | `2980332` |
| `tcp_active` | `1` | `1` |
| `links_active` / `peers_up` | `1 / 1` | `1 / 1` |
| `partitioned` | `0` | `0` |

0.11.0 (`130b02bb`, Armor hardening) was built from a clean worktree and
`packaging/verify-release.sh` rebuilt it byte-for-byte. Both live configs
passed `--check-config` with the new binary before the swap.

- **ircx.us:** Helix reload from 0.10.4. PID 2980332 and issuer epoch 12 were
  kept; 4 TLS clients re-attached (held TLS 1.3 and TLS 1.2 probes answered
  PING afterwards) and the mesh link resumed (`helix-resume`).
- **eshmaki.me:** the 0.10.4 predecessor refused Helix four times over about
  ten minutes with "remote visible identity and physical notification
  frontiers has live process-owned state with no exact Helix checkpoint"
  (`scanUpgradeContinuityBlockersLocked`: a local QUIT capture, pending remote
  host records/departures, or uncheckpointed attachment-delivery output that
  did not drain). Every refusal was before exec and kept all connections. It
  was then cold-restarted onto 0.11.0 through OpenRC (3 client connections
  dropped; presence authority opened cold at epoch 12). A same-image Helix
  reload on 0.11.0 afterwards kept PID 21843 and epoch 12 and re-attached
  3 TLS + 1 WSS clients, with held TLS 1.3 and TLS 1.2 probes surviving.

Mesh health and the CA-verified cross-node TLS chat smoke passed after both
swaps. The 0.10.4 binary is kept as `onyx-server.0.10.4-b9fcf90d`; for a hot
rollback follow [Helix rollback to 0.10.4](#helix-rollback-to-0104).

0.10.4 (`e202c6cf`) went live by Helix reload alone, with no cold restart.
Both nodes kept their PID (9223 and 2980332), and the issuer epochs stayed at
11 and 12. Each node held a TLS client across the reload. The mesh health and
cross-node chat smokes passed afterwards. The release rebuilt byte-for-byte.
The 0.10.3 binary is kept as `onyx-server.0.10.3-fda55aaa`.

0.10.3 (`04beb65d`) carries the durable mesh presence store across Helix.
Both nodes were cold-restarted onto it, eshmaki.me first, because 0.10.2
refuses Helix with a presence store. Then a live `reload` ran on each node with
a held TLS client:

- **eshmaki.me:** PID 9223 was kept and the issuer epoch stayed at 11.
- **ircx.us:** PID 2980332 was kept and the issuer epoch stayed at 12. The
  first attempt refused safely with "not every registered client could be
  sealed", a transient I/O-in-flight state. The retry adopted every client,
  including real users.

On both nodes the held client answered PING after the reload, and the log
showed `mesh presence authority adopted hot (…; no cold epoch advance)`. The
mesh health and CA-verified cross-node chat smokes passed afterwards. The
release rebuilt byte-for-byte with `packaging/verify-release.sh`. The 0.10.2
binary is kept as `onyx-server.0.10.2-6ad83624`.

0.10.2 (`6ad83624`) restores Linux Helix handoff and adoption and makes reload
refuse before exec while the durable mesh presence store is configured. Both
nodes were cold-restarted onto it. A live `reload` on each then refused with
`durable mesh presence store (no Helix carry yet)`, kept the same PID, and a
held TLS client answered PING afterwards. The 0.10.1 binary is kept as
`onyx-server.0.10.1-0200fe47`.

0.10.1 (`0200fe47`) followed the same procedure the same day. It renames the
Koshi content filter keys to `[filter] max_patterns` / `max_pattern_len` and
refuses the retired names. Both live configs were updated with it. The same
rollout renamed the silently ignored `[mesh.sazanami]` and `[bouncer] tegami_*`
sections to `[mesh.ripple]` and `memo_*`, and enabled `[trace] file`,
`[limits] nick_delay = "60s"` and consent-gated `[media]` recording. Pre-change
configs are kept as `onyx-server.local.toml.bak-0.10.0-20261106` and
`.bak-0.10.0-koshi`, and the 0.10.0 binary as `onyx-server.0.10.0-ef223080`.
Both nodes passed `--check-config`, the mesh health smoke and the cross-node
chat smoke after their cold restarts.

The artifact is built from clean source `ef223080` (static ReleaseFast
x86_64-linux-musl) and `packaging/verify-release.sh` rebuilt it byte-for-byte.
Both nodes passed `--check-config` with the new binary before a cold restart,
one node at a time (eshmaki.me first). Each restart re-established
`mesh S2S established (secured)`, and a CA-verified cross-node chat smoke
(`tools/mesh_chat_smoke.py`, guest, `#root`) delivered PRIVMSG in both directions.
The previous `0.9.0+5bdd9dc55d99` binary is kept beside each live binary as
`onyx-server.0.9.0-5bdd9dc5` for rollback. A live client reconnected after the
restart; token resume was not exercised by a dedicated fixture for this rollout.
Helix was then blocked by the durable mesh presence store (carried since 0.10.3).

The 2026-11-03 `0.9.0` acceptance (durable token recovery across cold restart,
four-client exact-event checks) is in the
[release and testing audit](../audit/release-and-test-speed-2026-11-03.md).

The original `c730d9f3` rollout's first peer candidate start disabled TLS: systemd's separate
`RestrictSUIDSGID` filter rejected `openat2` with `ENOSYS`. The peer was restored
before diagnosis. An isolated A/B probe and all seven native service checks
verified the corrected unit before retry. Its remaining sandbox is retained;
see [service management](../guide/service-management.md).

## Refresh and day-2 operations

The baseline above is a dated acceptance snapshot. PIDs are observational,
not stable service identifiers. Before operating a node, resolve its current
service child identity and inspect `/proc/<pid>/exe`, process start time,
working directory, supervisor and executable SHA-256. Recheck identity before
signaling or replacing a path; a stale PID file or a matching process name
alone does not prove ownership. Confirm the on-disk candidate and running
executable separately, because atomic replacement can leave an older image
running. Keep config contents, environment values and keys private.

The commands below are operator actions; the restart examples require the
[release runbook](../RUNBOOK.md) custody, rollback and recovery preconditions.
Do not run both restarts together.

```bash
# Status
rc-service onyx-server status          # eshmaki, OpenRC
systemctl status onyx-server           # ircx.us, systemd

# Cold fallback only after the runbook preconditions; TCP clients drop.
sudo rc-service onyx-server restart    # eshmaki
sudo systemctl restart onyx-server     # ircx.us

# Config check without restart; run as the daemon user (kain locally).
/home/kain/onyx-server-run/onyx-server --check-config /home/kain/onyx-server-run/onyx-server.local.toml

# Restore drill. Reads latest.json, checks included and excluded families,
# reopens the account snapshot as <scratch-dir>/restored.wal, then exits.
# It does not boot, bind, or send mail. <backup-dir> is a [backup] dir.
onyx-server --restore-drill <backup-dir> --into <scratch-dir>

# Peer config check (run over SSH)
ssh trev@ircx.us /home/trev/onyx-server-run/onyx-server --check-config /home/trev/onyx-server-run/onyx-server.local.toml

# Dual-node mesh
MESH_SSH_PEER=trev@ircx.us python3 tools/mesh_health_smoke.py http://127.0.0.1:9130/metrics

# Logs
tail -n 100 /home/kain/onyx-server-run/onyx-server.log
ssh trev@ircx.us 'sudo -n journalctl -u onyx-server.service --since "30 minutes ago" --no-pager'

```

Use the [mesh deployment acceptance checklist](mesh-metrics-deploy-checklist.md)
for the client and recovery checks after a rollout.

## Helix rollback to 0.10.4

`0.10.4` (`e202c6cf`) adopts `.tls_session` rows at schema v3 only. Later
images write v4 for any TLS 1.2 row that carries the RFC 9266 channel binding,
uses TLS 1.2 kTLS offload, or holds TLS 1.2 control state. Before this guard,
a Helix UPGRADE back to `0.10.4` passed the capability probe and executed the
old image. The old successor then rejected the handoff ("noncanonical
TLS-session capsule") and dropped every client on the node.

Update 2026-12-22: kernel TLS offload was removed (kernel TLS CVEs). Both live
nodes have run `[tls] ktls = "off"` with the kernel `tls` module unloaded and
blocked since 2026-12-21, so no live connection is offloaded. An image built
from this change never writes offload state, so the kTLS refusal and steps 1
and 2 below apply only while the running image still predates the removal. A
Helix checkpoint that still carries offload state fails the successor's adopt
closed. The text below is kept as the record of the earlier behavior.

The predecessor now reads the target's rolling state capabilities from its
probe answer. A current image prints extra lines after the unchanged base
token. `0.10.4` prints neither line:

- `ONYX_HELIX_STATE_CAP=tls-session-v4`
- `ONYX_HELIX_STATE_CAP=quic-wide-key-update-v1`

When the target lacks them, the predecessor does this before exec:

- TLS 1.3 rows and plain TLS 1.2 rows are written as exact v3.
- A bound but not offloaded TLS 1.2 row drops only its channel binding and is
  written as v3. `0.10.4` never offers SCRAM `-PLUS` on TLS 1.2, so the
  successor loses nothing it could use. The log counts these rows.
- (Images before the kTLS removal only.) A kTLS-offloaded TLS 1.2 row has no v3 form. UPGRADE is refused with
  `UPGRADE refused: target binary cannot adopt N kTLS TLS 1.2 session(s)
  (tls-session-v4) ...`. Every connection stays up and nothing is executed.
- WebTransport: QUIC session-ticket keys are dropped, so the checkpoint is
  the v2 frame. Tickets issued before the swap fall back to a full handshake.
  A live `TLS_AES_256_GCM_SHA384` WebTransport connection refuses UPGRADE
  (`quic-wide-key-update-v1`) and stays connected.

Hot rollback procedure (one node at a time; steps 1 and 2 are needed only
while the running image still predates the kTLS removal):

1. Set `[tls] ktls = "off"`. Then Helix UPGRADE to the **current** image.
   The successor reads the new config. Existing connections are carried, and
   offloaded rows keep their offload. New TLS 1.2 sessions are no longer
   offloaded.
   Do **not** set `enable_tls12 = false` for this step. A successor with TLS
   1.2 disabled has no TLS 1.2 config, so it cannot resume any carried TLS 1.2
   row. This build's predecessor reads the target config before exec and
   refuses such an UPGRADE ("target config sets [tls] enable_tls12 = false
   but N TLS 1.2 session(s) are attached"), keeping every connection. A
   `0.10.4` predecessor has no such check: its successor would reject the whole
   handoff and drop every client on the node. Keep `enable_tls12 = true` through every
   Helix step while TLS 1.2 clients are connected.
2. Wait until `onyx_tls_ktls12_active` on `:9130/metrics` reaches `0`. You can
   also ask the remaining TLS 1.2 clients to reconnect, or disconnect them.
3. Point the service binary at `0.10.4` and Helix UPGRADE. A refusal leaves
   the node serving. Read the NOTICE or log line, fix the cause, and retry.
4. If you cannot wait, cold-restart onto `0.10.4`. Clients reconnect.

TLS 1.3 rows are rollback-safe either way.

## Log retention (eshmaki)

OpenRC `onyx-logrotate` is started and enabled in the default runlevel. It checks
only the Onyx log every 300 seconds, rotates daily or when it reaches 32 MiB,
and keeps seven archives with compression. Its config is
`/etc/logrotate.d/onyx-server`; the loop is
`/usr/local/sbin/onyx-logrotate-loop`. `copytruncate` preserves the daemon's open
descriptor, though concurrent writes in its copy/truncate window can be lost.
Connection diagnostics are also rate-limited; this is an operational log, not
a lossless message or security audit trail.

The local OpenRC service's future startup output is routed by
`/etc/conf.d/onyx-server`. Runtime stderr uses `[logging].stderr_file`; remote
stderr continues to the persistent systemd journal.

## Client

- Live SPA root: `/home/kain/onyx/out` (nginx)  
- Deploy only via `/home/kain/onyx/deploy.sh` (builds to `dist/`, syncs to `out/`)  

Source of truth for the 2026-11-06 baseline: accepted daemon source `ef223080`,
service kit `6131c4de`, and the reproducible release manifest built from that commit.
The 2026-11-03 `0.9.0` acceptance is recorded by the [release audit](../audit/release-and-test-speed-2026-11-03.md).
Superseded deployment records are available in Git history; the table above
is the accepted fleet baseline.
