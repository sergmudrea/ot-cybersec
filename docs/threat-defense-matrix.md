# Threat → Defense Matrix

Capability classes (rows) vs. layers that counter them (columns). **●** = primary
control (kills/severely degrades), **○** = supporting/defence-in-depth.

| Capability class | L0 Isolation | L1 Segmentation | L2 Egress/C2 | L3 Host | L4 Behaviour | L5 Agent gov | L6 Monitor/IR | L7 Program |
|---|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|
| **CC-1** Covert C2 (WSS/DNS/Gist/bot) | ● | ○ | ● | ○ | ○ | | ○ | ○ |
| **CC-2** Fileless / self-destruct agent | ○ | | | ● | ○ | | ● | ○ |
| **CC-3** Pivot / lateral (SOCKS5) | ● | ● | ○ | ○ | ● | | ○ | ○ |
| **CC-4** Signature-evading mutation | ○ | ○ | ● | ● | ● | | ○ | ● |
| **CC-5** Autonomous action | ● | ○ | | ○ | | ● | ○ | ● |
| **CC-6** LLM orchestration | ● | ○ | ● | | | ● | ○ | ● |
| **CC-7** RF/BLE covert channel & mesh | ● | | | ● | ● | ○ | ○ | ● |

CC-7 (RF/BLE) is the out-of-band case: note the **empty L1 and L2 cells** — wired
segmentation and egress control are blind to radio. It is met by physical (L0), host
radio hardening (L3), spectrum monitoring (L4), and program/TSCM (L7). See
[`threat-rf-ble.md`](threat-rf-ble.md).

L7 (Governance/People/Program) is a **sustaining** axis: it rarely blocks a single
packet, but it owns, funds, measures and continuously improves every column — and is
a primary control against mutation (CC-4, met by an evolving program) and against
ungoverned autonomy/AI (CC-5/CC-6, met by policy).

## Per-adversary quick read

| Adversary | Primary kill layers | One-line defense thesis |
|---|---|---|
| **Swarm-A** (WSS-fronted C2) | L2 (egress/proxy/JA3) + L0/L1 | No reachable internet socket from OT → C2 dies regardless of fronting. |
| **Swarm-B** (stealth + GA mutation) | L2 + L4 + L3 | Mutation can't beat destination-deny (L2), positive allowlisting (L3), or spec-based protocol baseline (L4). |
| **Hive** (dead-drop + LLM) | L2 (DNS/Gist/bot/LLM block) + L0 | Dead drops need Gist/DNS/bots/LLM egress — all blocked/absent from OT. |
| **Triad** (self-evolving) | L0–L2 + L4 | Can't climb a fitness gradient against controls it can't reach or measure; every attempt logged. |
| **Artefact** (autonomous agent) | L5 + L0/L1 | Irreversible-action gate + least authority + physical key-switch leave autonomy nothing to seize. |

## Reading guidance

- **Spend budget low.** Most of this threat class dies at L0–L2. Treat L4–L6 as
  verification and catch-what-leaked, not as the primary wall.
- **Positive over negative.** Allowlists (good-only) beat blocklists against CC-4
  mutation everywhere they're feasible.
- **Determinism is the weapon.** Every control above is stronger in OT than IT
  because the environment's "normal" is small, fixed, and enumerable.
