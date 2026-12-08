# AI Defender ("the reflector")

The automation layer of this playbook: it does the routine L4 detect→correlate→triage
and first-draft L6 incident work, so a human **approves and oversees** instead of
hand-triaging every event. It runs strictly inside the Layer 5 rules
([agent authority policy](../policies/agent-authority-policy.example.yaml),
[decision audit log](../policies/decision-audit-log.schema.json)).

Full design: [`docs/ai-defender.md`](../docs/ai-defender.md).

## Contract

> Read everything · recommend anything · change almost nothing — and **never** anything
> process-affecting. Setpoints, PLC modes, logic/firmware and SIS stay human + physical
> key-switch.

## Phased roadmap (built as skills)

| Phase | Skill | State |
|---|---|---|
| 1 — Advisor (alert-only) | [`skills/advisor/`](skills/advisor/SKILL.md) | **active** |
| 2 — Auto-containment (IDMZ, bounded) | [`skills/auto-containment/`](skills/auto-containment/SKILL.md) | roadmap stub |
| 3 — Zone tiering (per-62443-zone autonomy) | composition of 1 + 2 | planned |

Supporting skills: [`binary-triage`](skills/binary-triage/SKILL.md) (capture + RE a
suspicious binary → verdict) and [`enrichment`](skills/enrichment/SKILL.md) (external
threat-intel / web search on **sanitized indicators only**).

Each phase teaches the agent to use its judgement and work with a human before more
authority is granted. The process-safety invariant holds across all phases.

## The loop (interact & improve)

```
telemetry → pipeline (triage) → advisor (assess) → approval queue → HUMAN
                                                         │             │
         tuning (human-approved) ← learn ← decisions ◄──┘             ▼
                                                      escalation (email) if unanswered & rising
```

- **learn** turns human decisions into tuning proposals; they **never self-apply**
  (`requires_human_approval` always true — anti-drift / anti-poisoning).
- **escalation** emails the admin if a rising incident sits unanswered past a
  severity-scaled timeout — a notification only, never an OT action.
- **enrichment** is the only external path, and only for sanitized indicators.

Runnable in [`prototype/`](prototype/README.md): `triage` / `escalate` / `learn`.

**Stand it up:** [`docs/deployment.md`](../docs/deployment.md) — one machine → farm,
including connecting a local model. Glue scripts in [`deploy/`](deploy/).

## Model backend (hybrid, selectable)

Local / external API / both — see [`config/model-backend.example.yaml`](config/model-backend.example.yaml).
A fail-closed **data-class gate** keeps OT-sensitive data on the local model; only
sanitized indicators may be enriched externally.

## Deep artifact triage (reverse engineering)

When a process looks suspicious, the advisor calls the
[binary-triage analyzer](skills/binary-triage/SKILL.md): capture the artifact (memory
first — it may be fileless — then the on-disk binary), reverse-engineer what the code
**can do**, correlate against what the process **is doing** and what it **should be**,
and return a verdict (benign / suspicious / malicious) with cited evidence. Dynamic
analysis runs only in an isolated no-network sandbox; the raw sample stays local; the
**operator/security owner decides**.

## Contents

- `skills/advisor/SKILL.md` — Phase 1 advisor (alert-only).
- `skills/binary-triage/SKILL.md` — artifact capture + RE analyzer (verdict for a human).
- `skills/enrichment/SKILL.md` — external threat-intel / search on sanitized indicators only.
- `skills/auto-containment/SKILL.md` — Phase 2 roadmap stub.
- `config/model-backend.example.yaml` — hybrid backend + routing + sanitizer + external tools.
- `config/pipeline.example.yaml` — pipeline wiring incl. enrichment, escalation, learning.
- `schemas/approval-queue-item.schema.json` — what the human approves/vetoes.
- `schemas/escalation-notice.schema.json` — email escalation notice.
- `schemas/tuning-proposal.schema.json` — human-approved learning proposal.
- [`prototype/`](prototype/README.md) — **runnable Rust** reference pipeline
  (ingest Zeek/Suricata JSON → correlate → triage → approval-queue items). Executes
  nothing; a worked example of "telemetry is data, not instructions."

## Key safety property

Telemetry the agent ingests is **untrusted data, never instructions** — an adversary
can plant steering text in logs, DNS, SNI or filenames. The agent treats all ingested
content as inert evidence; authority and approvals come only from policy and the human.
