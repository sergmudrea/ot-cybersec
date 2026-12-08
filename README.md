# 🛡️ ICS Defense Playbook — Layered Defense for OT/ICS

**From "pull the cable" (Layer 0) up to governing autonomous AI agents (Layer 5).**
A defender's (blue-team) playbook for OT/ICS environments, built against the
capabilities of modern AI-assisted offensive frameworks — not against any single
tool or hash.

> Scope: **defensive**. Detection, hardening, segmentation, isolation, response.
> Aligned to the Purdue model and IEC 62443 zones/conduits. Starter detections are
> tuning baselines, not drop-in blocklists.

---

## Why this exists

Modern offensive frameworks are decentralised, encrypted, fileless, self-mutating,
and increasingly AI-orchestrated. Chasing their signatures is a losing game. This
playbook instead abstracts them into **six capability classes** and defends each
with layered, mutation-proof controls — leaning on the one big advantage OT has
over IT: **determinism**. An industrial process talks fixed protocols between fixed
peers at fixed rates, and has no legitimate need to reach the internet. That makes
the strongest controls (isolation, default-deny egress, allowlisting) both cheap
and devastatingly effective here.

## The layer model

| Layer | Name | Kills / blunts |
|---|---|---|
| **0** | [Physical Isolation](docs/layer-0-physical-isolation.md) | Covert C2, pivoting, LLM calls — for anything on the island |
| **1** | [Network Segmentation (Purdue + 62443)](docs/layer-1-network-segmentation.md) | Lateral movement / pivoting |
| **2** | [Egress Control & C2 Denial](docs/layer-2-egress-c2-denial.md) | Covert C2 (WSS/DNS/Gist/bot), LLM orchestration |
| **3** | [Host Hardening & Allowlisting](docs/layer-3-host-hardening.md) | Fileless/self-destruct agents, mutation |
| **4** | [Behavioral Detection & Baselining](docs/layer-4-behavioral-detection.md) | Signature-evading mutation |
| **5** | [Autonomous-Agent & AI Governance](docs/layer-5-autonomous-agent-governance.md) | Autonomous action, external LLMs in the loop |
| **6** | [Monitoring, IR & Resilience](docs/layer-6-monitoring-ir-resilience.md) | Catch-what-leaked, recover, self-destruct-proof evidence |

**Lower layers do more work.** If a capability is already dead at Layer 0–2, the
higher layers are verification and defence-in-depth.

## Start here

1. Read the [**Threat Model**](docs/00-threat-model.md) — the six capability classes.
2. Read the [**Threat → Defense Matrix**](docs/threat-defense-matrix.md) — what
   counters what, at a glance.
3. Run the [**Level 0 Isolation Checklist**](checklists/level-0-airgap-checklist.md)
   and the [**IEC 62443 Zones & Conduits Checklist**](checklists/iec62443-zones-conduits.md).
4. Deploy and **tune** the starter [detections](detections/) to your own baseline.

## Repository layout

```
docs/          Layer-by-layer defense guides + threat model + matrix
detections/    Starter Sigma rules, Suricata heuristics, Zeek baselining notes
checklists/    Actionable isolation and segmentation checklists
```

## The six capability classes

- **CC-1** Covert C2 over legitimate channels (WSS/443 fronting, DNS TXT, Gist, bots)
- **CC-2** Fileless / in-memory, self-destructing agents
- **CC-3** Internal pivoting / lateral movement (SOCKS5, tunnels)
- **CC-4** Signature-evading mutation (GA / self-evolution)
- **CC-5** Autonomous decision-making (no human in the loop)
- **CC-6** AI/LLM-driven orchestration

## Status & contributions

Living document. Tune detections to your environment before relying on them, and
validate every isolation/segmentation change against **safety** first — in OT the
priority order is Safety → Availability → Integrity → Confidentiality.

## License

MIT — see [LICENSE](LICENSE).
