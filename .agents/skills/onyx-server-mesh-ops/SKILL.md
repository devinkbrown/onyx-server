---
name: onyx-server-mesh-ops
description: >
  Dual-node Onyx Server mesh operations: metrics semantics, health/chat smokes,
  diagnose links_active vs tcp_active, and post-deploy acceptance. Use when
  verifying mesh, deploying S2S changes, or debugging HandshakeTooLarge /
  partition / AKE failures.
---

# Mesh ops (dual-node)

## Healthy mesh (acceptance bar)
Both nodes simultaneously:
- `onyx_s2s_links_active >= 1`
- peers_up / membership shows peer
- `onyx_s2s_partitioned == 0` (or equivalent partition gauge 0)
- `onyx_s2s_tcp_active >= 1` (TCP may equal links when established)
- Journal: `mesh S2S established (secured) peer=<other>`

## Commands

Use the [mesh acceptance checklist](../../../docs/ops/mesh-metrics-deploy-checklist.md)
for both-node metrics and the verified-TLS chat probe.

## Diagnose
| Symptom | Likely cause | Next |
|---------|--------------|------|
| tcp=0 links=0 | peer down, firewall, dial not started | journal auto-connect; unit active |
| tcp>0 links=0 | AKE/Mooring handshake fail, trust root skew, domain label | journal `HandshakeTooLarge` / verify fail; dual-verify crypto domains |
| links flip-flop | version skew, resource limit, reconnect storm | both binary revs; rate of establish lines |
| health green, chat fail | SASL required / guest blocked / channel ACL | chat smoke exit 2 vs 1 |

## Deploy slice for mesh-touching binaries

Use `onyx-server-release-deploy` and the [current fleet record](../../../docs/ops/onyx-server-paths.md#current-fleet).
After each node returns, wait for the secured handshake and run the checklist
before proceeding.

## Do not
- Treat `tcp_active` as "mesh is up" without `links_active`
- Rebrand wire crypto domain strings
- Print SASL secrets in logs or agent output
- Deploy without user authorization (`onyx-server-release-deploy` / deploy agent)
