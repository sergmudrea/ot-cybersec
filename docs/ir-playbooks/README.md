# L6 — Incident Response Playbooks

OT-safe runbooks, one per reference scenario. All of them obey the OT priority
order **Safety → Availability → Integrity → Confidentiality** and the rule:
**contain at the conduit, not by yanking a live controller.** Capture volatile
evidence *before* any reboot (beats self-destruct/fileless).

| # | Playbook | Primary capability | Reference adversary |
|---|---|---|---|
| 01 | [Fronted C2 from an engineering station](ir-01-fronted-c2-from-ews.md) | CC-1 | Swarm-A/B |
| 02 | [DNS-TXT dead-drop C2](ir-02-dns-txt-deaddrop.md) | CC-1 | Hive |
| 03 | [Conduit pivot / lateral movement](ir-03-conduit-pivot.md) | CC-3 | Swarm-A/B |
| 04 | [Fileless, self-destructing agent](ir-04-fileless-selfdestruct-agent.md) | CC-2 | Hive / Swarm |
| 05 | [Autonomous / unauthorized process action](ir-05-autonomous-action-attempt.md) | CC-5 | Artefact / Triad |
| 06 | [RF / BLE covert channel & mesh](ir-06-rf-ble-covert-channel.md) | CC-7 | Mesh-RF (BLE cluster) |

Each follows the same spine: **Detect → Triage → Contain (OT-safe) → Preserve →
Eradicate → Recover → Learn**, with the specifics that matter for that capability.

> Pre-condition for all: the controls in Layers 0–5 are in place. These runbooks
> assume you are reacting to something that reached a monitored boundary.
