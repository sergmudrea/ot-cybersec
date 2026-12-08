# 00 — Threat Model: Reference Adversaries

This playbook defends an OT/ICS environment against a class of modern,
AI-assisted offensive frameworks. Rather than chase any single tool, we
abstract five reference adversaries into **capability classes**. Defenses
are mapped to capabilities, so they hold even as the specific tooling mutates.

> Reference projects are named only to anchor the capability model. Defense is
> built against *what an adversary can do*, never against a file hash or a name.

## Reference adversaries → capability classes

| Ref. adversary | What it is | Core capabilities to defend against |
|---|---|---|
| **Swarm-A** (C2, WS-fronted) | WebSocket C2 on :443 behind a fronting proxy serving a benign cover site | Covert C2 over legitimate TLS; domain/SNI fronting; encrypted config; SOCKS5 pivot; cross-platform agent; self-destruct |
| **Swarm-B** (stealth C2) | Same family, hardened stealth + genetic-algorithm tuning | All of Swarm-A + payload/behaviour mutation to evade signatures |
| **Hive** (dead-drop C2) | Orchestrator + LLM units + in-client agents, C2 via "dead drops" | C2 over GitHub Gist / DNS TXT / messenger bots; fileless in-memory agents; asynchronous low-and-slow tasking |
| **Triad** (self-evolving) | Closed-loop Black/Red/Blue agents mutating against a fitness function | Signature-evading mutation; autonomous iteration against defences |
| **Artefact** (autonomous agent) | Hybrid AI making autonomous decisions | Autonomous action without human gate; opaque decision-making |
| **Mesh-RF** (BLE cluster) | Adaptive BLE cluster/mesh with fragmentation & C2 | Out-of-band radio C2 that bypasses wired segmentation/egress; device-to-device mesh relay; fragmented tasking |

## Consolidated capability classes (CC)

Everything above collapses into six classes. The rest of the playbook defends each.

- **CC-1 — Covert C2 over legitimate channels.** HTTPS/WSS on 443 behind
  fronting; DNS TXT; Gist/paste sites; messenger-bot APIs. Traffic *looks* allowed.
- **CC-2 — Fileless / in-memory, self-destructing agents.** Minimal disk
  footprint, cross-platform, remove themselves on command.
- **CC-3 — Internal pivoting / lateral movement.** SOCKS5 and tunnels to reach
  deeper zones from one foothold.
- **CC-4 — Signature-evading mutation.** GA/evolution changes bytes and
  behaviour between runs; static IoCs rot immediately.
- **CC-5 — Autonomous decision-making.** Agent acts without a human in the loop;
  speed and opacity exceed human review.
- **CC-6 — AI/LLM-driven orchestration.** External model endpoints generate
  tasking, payloads, and reports.
- **CC-7 — Out-of-band RF / BLE covert channel & mesh.** C2, exfil, or a relay
  fabric over a radio (BLE advertising/GATT, BLE mesh, Wi-Fi-Direct, LoRa,
  cellular) that never touches the wire — so IP segmentation (L1) and egress
  control (L2) are blind to it. Beaten by physical/host/spectrum-monitoring/program
  (L0/L3/L4/L7), not by the IP layers. See
  [`threat-rf-ble.md`](threat-rf-ble.md).

## Defender's advantage in OT/ICS

Against all six classes, OT is **structurally easier to defend than IT**, and the
playbook leans on this:

1. **Determinism.** Industrial processes talk fixed protocols between fixed
   peers at fixed rates. Anything novel is, by definition, suspicious — this
   beats mutation (CC-4) outright.
2. **No legitimate need for internet egress.** A PLC/HMI/engineering station has
   no business reaching Telegram, Gist, or an LLM API. Default-deny egress
   collapses CC-1 and CC-6.
3. **Fixed software inventory.** Engineering stations run a known, small set of
   binaries. Application allowlisting starves CC-2.
4. **Hard trust boundaries exist by design.** The Purdue model gives us natural
   zones and conduits (IEC 62443) to stop CC-3.

## How to read the layers

Layers are ordered from the strongest, bluntest control (physical isolation)
upward to detection and governance. **Lower layers do more work.** If a capability
is already killed at Layer 0–2, treat higher-layer detections as verification and
defence-in-depth, not as the primary control.

See [`threat-defense-matrix.md`](threat-defense-matrix.md) for the capability →
layer mapping.
