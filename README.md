# ot-cybersec — OT/ICS Defense-in-Depth Playbook

[![CI](https://github.com/sergmudrea/ot-cybersec/actions/workflows/ci.yml/badge.svg)](https://github.com/sergmudrea/ot-cybersec/actions/workflows/ci.yml)

*Русская версия: [README.ru.md](README.ru.md)*

A layered **defensive** playbook for industrial (OT/ICS) environments, built against
a class of modern **AI-assisted offensive frameworks**: decentralised C2 "swarms"
(WebSocket-fronted and dead-drop variants), self-evolving attack/defense loops, and
autonomous AI agents.

The method is deliberate: **don't chase tools, defeat capabilities.** Offensive
tooling mutates; the capabilities it needs (reach the operator, execute on a host,
pivot, evade signatures, act autonomously) do not. Defenses map to capability
classes and are ordered from the bluntest, strongest control upward.

> Scope: **defensive only.** Threat modeling, architecture guidance, hardening
> checklists, detection logic, governance policy, and IR runbooks. No offensive tooling.

## Capability classes defended

- **CC-1** Covert C2 over legitimate channels (WSS/443 fronting, DNS TXT, Gist/paste, messenger bots)
- **CC-2** Fileless / in-memory, self-destructing agents
- **CC-3** Internal pivoting / lateral movement (SOCKS5, tunnels)
- **CC-4** Signature-evading mutation (genetic / self-evolving)
- **CC-5** Autonomous decision-making without a human gate
- **CC-6** AI/LLM-driven orchestration
- **CC-7** Out-of-band RF / BLE covert channel & mesh (bypasses wired L1/L2)

## The layer model (lower layers do more work)

| Layer | Control | Primary job |
|---|---|---|
| **L0** | [Physical isolation / air-gap](docs/layer-0-physical-isolation.md) | Remove the path. Cable, data diode, media discipline. |
| **L1** | [Network segmentation](docs/layer-1-network-segmentation.md) | Purdue + IEC 62443 zones & conduits; stop lateral movement. |
| **L2** | [Egress control & C2 denial](docs/layer-2-egress-c2-denial.md) | Default-deny outbound; defeat TLS fronting, DNS/dead-drop C2. |
| **L3** | [Host hardening & allowlisting](docs/layer-3-host-hardening.md) | Default-deny execution; starve fileless/self-destruct agents. |
| **L4** | [Behavioral detection](docs/layer-4-behavioral-detection.md) | Spec-based protocol baselining; beat mutation with "normal". |
| **L5** | [Autonomous-agent governance](docs/layer-5-autonomous-agent-governance.md) | Human gate on irreversible actions; least authority; audit. |
| **L6** | [Monitoring, IR & resilience](docs/layer-6-monitoring-ir-resilience.md) | Off-host evidence; OT-safe response; recover & exercise. |
| **L7** | [Governance, people & program](docs/layer-7-governance-people-program.md) | *Sustaining layer:* CSMS/62443, NIS2, people & culture, supply chain, threat intel, purple teaming. |

Start: [Threat model](docs/00-threat-model.md) →
[Threat→Defense matrix](docs/threat-defense-matrix.md) → layers in order.

## What's in the repo (full contents)

### `docs/` — the playbook
- [`00-threat-model.md`](docs/00-threat-model.md) — the five reference adversaries → six capability classes; the OT defender's structural advantage.
- [`layer-0-physical-isolation.md`](docs/layer-0-physical-isolation.md) → [`layer-7-governance-people-program.md`](docs/layer-7-governance-people-program.md) — the eight layers (L0–L6 technical controls; L7 the sustaining program layer).
- [`threat-defense-matrix.md`](docs/threat-defense-matrix.md) — capability × layer matrix + per-adversary kill-layer read.
- [`attack-ics-mapping.md`](docs/attack-ics-mapping.md) — controls & detections mapped to MITRE ATT&CK for ICS techniques.
- [`threat-rf-ble.md`](docs/threat-rf-ble.md) — CC-7: out-of-band RF/BLE covert channel & mesh — the wireless blind spot that wired segmentation/egress miss.
- [`ir-playbooks/`](docs/ir-playbooks/) — six OT-safe incident-response runbooks:
  - [IR-01 Fronted C2 from an EWS](docs/ir-playbooks/ir-01-fronted-c2-from-ews.md) (CC-1)
  - [IR-02 DNS-TXT dead-drop C2](docs/ir-playbooks/ir-02-dns-txt-deaddrop.md) (CC-1)
  - [IR-03 Conduit pivot / lateral movement](docs/ir-playbooks/ir-03-conduit-pivot.md) (CC-3)
  - [IR-04 Fileless, self-destructing agent](docs/ir-playbooks/ir-04-fileless-selfdestruct-agent.md) (CC-2)
  - [IR-05 Autonomous / unauthorized process action](docs/ir-playbooks/ir-05-autonomous-action-attempt.md) (CC-5)
  - [IR-06 RF / BLE covert channel & mesh](docs/ir-playbooks/ir-06-rf-ble-covert-channel.md) (CC-7)

### `detections/` — starter detection logic (tune to your baseline)
- `sigma/` — host/identity rules: [new persistence](detections/sigma/new_persistence_frozen_host.yml), [LOLBin exec](detections/sigma/lolbin_exec_on_hmi.yml), [pivot listener/egress](detections/sigma/new_outbound_listener_socks_pivot.yml).
- `suricata/` — [egress/C2 heuristics](detections/suricata/egress-c2-heuristics.rules): rare/no SNI, DNS-TXT volume, dead-drop categories, long-flow beacon.
- `rf/` — [RF/BLE monitoring](detections/rf/README.md): spectrum-sensor baselining for CC-7 (new radio, beacon advertising, GATT bursts, mesh, fragmentation); feeds the pipeline as `type:"ble"` events.
- `zeek/` — [baselining notes](detections/zeek/README.md) + runnable `scripts/`:
  - [`modbus-baseline.zeek`](detections/zeek/scripts/modbus-baseline.zeek) — peer+function allowlist, write/program flags (core Zeek).
  - [`s7comm-monitor.zeek`](detections/zeek/scripts/s7comm-monitor.zeek) — S7 CPU stop/start, block download, non-EWS source (needs `icsnpp-s7comm`).
  - [`opcua-monitor.zeek`](detections/zeek/scripts/opcua-monitor.zeek) — SecurityMode=None, Write/Call, peer baseline (needs `icsnpp-opcua-binary`).
  - [`beacon-scoring.zeek`](detections/zeek/scripts/beacon-scoring.zeek) — encrypted-safe C2 beacon detection from conn.log (core Zeek).

### `policies/` — Layer-5 governance artifacts
- [`agent-authority-policy.example.yaml`](policies/agent-authority-policy.example.yaml) — least-authority agent roles, human gates on irreversible actions, external-model containment.
- [`decision-audit-log.schema.json`](policies/decision-audit-log.schema.json) — tamper-evident, append-only per-action audit record.

### `checklists/`
- [`level-0-airgap-checklist.md`](checklists/level-0-airgap-checklist.md) — isolation/air-gap verification audit.
- [`iec62443-zones-conduits.md`](checklists/iec62443-zones-conduits.md) — zones & conduits design checklist.
- [`rf-ble-hygiene-checklist.md`](checklists/rf-ble-hygiene-checklist.md) — wireless/radio hygiene & monitoring (CC-7).

### `ai-defender/` — the AI defender ("the reflector")
Automation layer for L4/L6, governed by L5. It does detect→correlate→triage, drafts
the incident + recommended response, and runs a learning loop — a human approves and
oversees. The pieces interact and improve:

```
telemetry → pipeline (triage) → advisor (assess) → approval queue → HUMAN
                                                        │             │
        tuning (human-approved) ← learn ← decisions ◄──┘             ▼
                                                     escalation (email) if unanswered & rising
```

- [`docs/ai-defender.md`](docs/ai-defender.md) — architecture: phased autonomy, hybrid local/external model with a fail-closed data-class gate, the pipeline, the interaction/learning loop, enrichment via search, email escalation, and the AI's own threat model (telemetry is data, not instructions).
- [`skills/advisor/`](ai-defender/skills/advisor/SKILL.md) — Phase 1 advisor (alert-only; recommends, executes nothing).
- [`skills/binary-triage/`](ai-defender/skills/binary-triage/SKILL.md) — capture + reverse-engineer a suspicious binary; verdict for a human.
- [`skills/enrichment/`](ai-defender/skills/enrichment/SKILL.md) — external threat-intel / web search on **sanitized indicators only**.
- [`skills/auto-containment/`](ai-defender/skills/auto-containment/SKILL.md) — Phase 2 roadmap (bounded IDMZ containment).
- [`config/`](ai-defender/config/model-backend.example.yaml) — model backend + pipeline (enrichment, escalation, learning); [`schemas/`](ai-defender/schemas/approval-queue-item.schema.json) — approval item, [escalation notice](ai-defender/schemas/escalation-notice.schema.json), [tuning proposal](ai-defender/schemas/tuning-proposal.schema.json).
- [`prototype/`](ai-defender/prototype/README.md) — runnable **Rust** loop: `triage` / `escalate` / `learn`. Learning never self-applies (human-approved); escalation emails the admin but never acts on OT.
- [`deploy/`](ai-defender/deploy/) + [`docs/deployment.md`](docs/deployment.md) — bring-up runbook (one machine → farm), connecting a local model, escalation via systemd.

### `onepager/` — client-facing executive brief
- [`onepager/index.html`](onepager/index.html) — self-contained, print-to-PDF one-pager summarising the threat, the eight layers, and what OtSec delivers. Served at `/onepager/` on GitHub Pages.

### root
- [`init-repo.sh`](init-repo.sh) — local git init + push helper.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — scope (defensive only), conventions, CI, PR process.
- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — lint gates (YAML, JSON Schema, Sigma, links) + informational Suricata/Zeek checks.
- [`_config.yml`](_config.yml) — GitHub Pages (Jekyll) config.

## How to use this

1. Read the threat model and matrix so the "why" is clear.
2. Work the layers bottom-up. Most of this threat class dies at **L0–L2**.
3. Treat `detections/` as **starting points to tune** — in OT the real detector is
   your enumerated "normal." Run the Zeek scripts with `learning=T` on a clean
   capture, freeze the allowlists, then set `learning=F`.
4. Run the `checklists/` as audits; wire their drift-checks into change control.
5. Keep the `ir-playbooks/` printable and exercised (tabletop + safe drills).

## Core theses

- **Determinism is the weapon.** OT's "normal" is small, fixed, and enumerable —
  allowlisting and anomaly detection are far stronger here than in IT.
- **Positive over negative.** Allowlists (good-only) beat blocklists against mutation.
- **Spend budget low.** A capability killed at L0–L2 makes higher layers
  verification and defence-in-depth, not the primary wall.
- **Safety leads response.** OT priority is Safety → Availability → Integrity →
  Confidentiality. Contain at the conduit, capture memory before reboot.

## Standards touchpoints

IEC 62443 (zones/conduits, security levels), NIS2, Purdue reference model,
MITRE ATT&CK for ICS. Map controls here to your applicable obligations; the
technique mapping is in [`docs/attack-ics-mapping.md`](docs/attack-ics-mapping.md).

## Documentation site (GitHub Pages)

Live at **https://sergmudrea.github.io/ot-cybersec/** — a **bilingual (EN/RU)** landing
([`index.html`](index.html)) with a language switch, linking the English and Russian
playbooks and the executive one-pager (also EN/RU, at `…/onepager/`). The docs render
via Jekyll ([`_config.yml`](_config.yml)). Enabled from **Settings → Pages → Deploy
from a branch → `main` / `/ (root)`**; it rebuilds on every push to `main`.

## Contributing

Defensive contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). CI
(YAML/JSON/Sigma/link gates) must pass; offensive tooling is out of scope.

## License

MIT — see [LICENSE](LICENSE). Guidance provided as-is; adapt to your own risk
assessment and safety requirements. **Defensive use only.**
