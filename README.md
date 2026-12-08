# ot-cybersec — OT/ICS Defense-in-Depth Playbook

A layered defensive playbook for industrial (OT/ICS) environments, built against a
class of modern **AI-assisted offensive frameworks**: decentralised C2 "swarms"
(WebSocket-fronted and dead-drop variants), self-evolving attack/defense loops, and
autonomous AI agents.

The method is simple and deliberate: **don't chase tools, defeat capabilities.**
Offensive tooling mutates; the capabilities it needs (reach the operator, execute
on a host, pivot, evade signatures, act autonomously) do not. Defenses are mapped
to capability classes and ordered from the bluntest, strongest control upward.

> Scope: **defensive**. This repo contains threat modeling, architecture guidance,
> hardening checklists, and detection logic. It contains no offensive tooling.

## The layer model (lower layers do more work)

| Layer | Control | Primary job |
|---|---|---|
| **L0** | [Physical isolation / air-gap](docs/layer-0-physical-isolation.md) | Remove the path. Pull the cable; data diode; media discipline. |
| **L1** | [Network segmentation](docs/layer-1-network-segmentation.md) | Purdue + IEC 62443 zones & conduits; stop lateral movement. |
| **L2** | [Egress control & C2 denial](docs/layer-2-egress-c2-denial.md) | Default-deny outbound; defeat TLS fronting, DNS/dead-drop C2. |
| **L3** | [Host hardening & allowlisting](docs/layer-3-host-hardening.md) | Default-deny execution; starve fileless/self-destruct agents. |
| **L4** | [Behavioral detection](docs/layer-4-behavioral-detection.md) | Spec-based protocol baselining; beat mutation with "normal". |
| **L5** | [Autonomous-agent governance](docs/layer-5-autonomous-agent-governance.md) | Human gate on irreversible actions; least authority; audit. |
| **L6** | [Monitoring, IR & resilience](docs/layer-6-monitoring-ir-resilience.md) | Off-host evidence; OT-safe response; recover & exercise. |

Start reading: [Threat model](docs/00-threat-model.md) →
[Threat→Defense matrix](docs/threat-defense-matrix.md) → layers in order.

## Capability classes defended

- **CC-1** Covert C2 over legitimate channels (WSS/443 fronting, DNS TXT, Gist/paste, messenger bots)
- **CC-2** Fileless / in-memory, self-destructing agents
- **CC-3** Internal pivoting / lateral movement (SOCKS5, tunnels)
- **CC-4** Signature-evading mutation (genetic/self-evolving)
- **CC-5** Autonomous decision-making without a human gate
- **CC-6** AI/LLM-driven orchestration

## Repository layout

```
docs/            Threat model, the seven layers, and the threat→defense matrix
detections/      Starter detection logic to tune to your own baseline
  sigma/           Host/identity rules (persistence, LOLBins, pivot listeners)
  suricata/        Egress/C2 heuristics (rare SNI, DNS TXT volume, beacon)
  zeek/            Notes for OT protocol baselining & beacon scoring
checklists/      Level-0 air-gap verification; IEC 62443 zones & conduits
```

## How to use this

1. Read the threat model and matrix so the "why" is clear.
2. Work the layers bottom-up. Most of this threat class dies at **L0–L2**.
3. Treat `detections/` as **starting points to tune**, not drop-in blocklists —
   in OT the real detector is your enumerated "normal."
4. Run the checklists as audits and wire the drift-checks into change control.

## Core theses

- **Determinism is the weapon.** OT's "normal" is small, fixed, and enumerable —
  which makes allowlisting and anomaly detection far stronger here than in IT.
- **Positive over negative.** Allowlists (good-only) beat blocklists against
  mutation everywhere they're feasible.
- **Spend budget low.** A capability killed at L0–L2 makes higher layers
  verification and defence-in-depth, not the primary wall.

## Standards touchpoints

IEC 62443 (zones/conduits, security levels), NIS2, Purdue reference model,
MITRE ATT&CK for ICS. Map controls here to your applicable obligations.

## License

MIT — see [LICENSE](LICENSE). Guidance provided as-is; adapt to your own risk
assessment and safety requirements. Defensive use only.
