# AI Defender — Architecture

The AI Defender ("the reflector") is the **automation layer** for this playbook. It
does the routine L4 work (detect → correlate → triage) and the first-draft L6 work
(assemble the incident, propose a response), so a human stops doing toil and instead
**approves and oversees**. It is not a free agent: it executes strictly inside the
Layer 5 rules already in this repo
([`agent-authority-policy.example.yaml`](../policies/agent-authority-policy.example.yaml),
[`decision-audit-log.schema.json`](../policies/decision-audit-log.schema.json)).

> **One-line contract:** the AI Defender may *read everything, recommend anything,
> and change almost nothing* — and never anything process-affecting. Those stay with
> a human plus the physical key-switch.

## 1. Where it sits

```
                 OT zones (L0–L2)                 IDMZ / analysis zone            IT
   [PLC/HMI/EWS] ──telemetry──► [data diode] ──► [ AI DEFENDER ]  ──sanitized──► [ext intel]
        ▲                                         ingest/correlate/                (optional)
        │  bounded action, ONLY after human        triage/draft
        │  approval (Phase 2+), via blue_responder      │
        └─────────────── approval queue ◄── [ HUMAN ] ──┘
```

- Runs in the **IDMZ / analysis zone**, never in the control zone.
- Telemetry flows **outward** to it (ideally via a data diode): alerts from
  Suricata/Sigma/Zeek, `conn`/`dns`/`ssl` logs, controller-state events, host/EDR.
- Any action path back toward OT is **human-gated** and bounded (Phase 2+).

## 2. Phased autonomy (the roadmap)

Built as skills, each phase teaching the agent to use its judgement and work with a
human before more authority is granted.

| Phase | Skill | What it may do | Human role |
|---|---|---|---|
| **1 — Advisor** | `ai-defender/skills/advisor` | Detect, correlate, triage, draft the incident, **recommend** a response. Executes **nothing**. | Does every action; uses the AI's draft. |
| **2 — Auto-containment (IDMZ)** | `ai-defender/skills/auto-containment` | Phase 1 **+** execute *bounded* containment in IDMZ only (block egress dest, isolate at a conduit) via `blue_responder`. Starts alert-only; promote per target. | Approves/vetoes; sets the bounded target list. |
| **3 — Zone tiering** | (composition of 1+2 per zone) | Different autonomy per IEC 62443 zone: alert-only near control; auto-containment only on external/IDMZ conduits. | Governs the per-zone policy. |

**Invariant across all phases:** the AI never performs a process-affecting or
irreversible action (setpoint, PLC mode, logic/firmware download, SIS). Those require
a human **and** the physical key-switch (L5 §5.1). No phase relaxes this.

## 3. The pipeline

1. **Ingest** — pull telemetry/alerts (read-only). Everything here is **untrusted data**
   (see §5).
2. **Normalize** — to a common event shape; attach provenance (source, time, asset, zone).
3. **Correlate** — the low-and-slow correlation from L6: group weak signals across
   sources and long windows into one candidate incident.
4. **Triage & score** — assign a capability class (CC-1…CC-6), severity, confidence,
   and the affected zone.
5. **Enrich** — threat-intel context. OT-sensitive data stays on the **local** model;
   only **sanitized** indicators may reach an external API (see §4).
6. **Draft** — assemble the incident: evidence (with provenance), the matching
   [`ir-playbook`](ir-playbooks/), and a **recommended** response.
7. **Approve** — emit an approval-queue item
   ([schema](../ai-defender/schemas/approval-queue-item.schema.json)) to the human.
8. **Act** — Phase 1: nothing. Phase 2+: on human approval, a *bounded* `blue_responder`
   action runs; the result and the approval are written to the decision-audit log.

Every step is logged; step 8 always produces a decision-audit record (L5).

## 3a. Deep artifact triage (reverse engineering)

When a process looks suspicious, telemetry alone can't say *what the code actually is*.
The AI Defender calls the **binary-triage analyzer**
([skill](../ai-defender/skills/binary-triage/SKILL.md)) to answer the real question:

> Does what the binary **CAN DO** (its code) match what the process **IS DOING**
> (observed) and what it **SHOULD BE** (its expected identity/baseline)? A mismatch is
> the tell.

Flow: **capture** (memory image first — it may be fileless/self-destructing — then the
on-disk file) → **static RE** (hashes, imports, strings, entropy, disassembly →
capabilities mapped to ATT&CK) → **optional dynamic** detonation in an **isolated,
no-network sandbox** → **correlate** CAN-DO vs IS-DOING vs SHOULD-BE → **verdict**
(benign / suspicious / malicious) with cited evidence. The verdict rides in the
approval-queue item's `artifact_analysis` block; the **operator/security owner decides**.

OT-safety rails: capture never disrupts a live process; embedded PLCs (no pullable
binary) defer to firmware controls (L3/L4 + vendor), this analyzer is for host
executables; dynamic analysis is sandbox-only and off any OT path; the raw sample is
sensitive and **local-only** (external sees sanitized hashes/indicators only).

## 3b. Interaction & continuous-improvement loop

The pieces are wired into one loop so they interact and get better over time:

```
 telemetry ─► pipeline (ingest/correlate/triage) ─► advisor (LLM assess)
     ▲                                                     │
     │                                              approval queue ─► HUMAN
  tuning                                                   │            │
  (human-approved) ◄── learn (feedback) ◄── decisions ◄────┘            │
                                                                        ▼
                                              escalation (email) if unanswered & rising
```

- **Pipeline → advisor.** The deterministic pre-filter (the Rust prototype,
  [`ai-defender/prototype`](../ai-defender/prototype/README.md)) turns telemetry into
  candidate incidents; the **advisor** skill adds grounded assessment and the
  recommendation. The prototype's `triage` subcommand emits exactly the approval-item
  shape the advisor and the human consume.
- **Human → learning.** Each human decision (approve/veto/edit) is recorded. The
  **feedback/learning** step (`learn` subcommand) aggregates decisions into **tuning
  proposals** (suppress a repeatedly-benign indicator; reinforce a repeatedly-real
  one). Proposals **never self-apply** — `requires_human_approval` is always true, so
  the agent can't silently rewrite its own thresholds (anti-drift / anti-poisoning,
  §5). Applying one is a change-controlled (L7) action.
- **Escalation.** If a queued incident sits unanswered past its severity-scaled
  timeout **and** is still escalating, the `escalate` step emits an email notice to the
  admin — see §10.

Schemas: approval item, [tuning proposal](../ai-defender/schemas/tuning-proposal.schema.json),
[escalation notice](../ai-defender/schemas/escalation-notice.schema.json).

## 3c. Enrichment via search (sanitized only)

The AI Defender may reach **external threat intelligence** (web search, reputation
feeds, CVE/NVD, ATT&CK) through the **enrichment** skill
([skill](../ai-defender/skills/enrichment/SKILL.md)) — but only on **sanitized,
non-attributable indicators** (hashes, CVE ids, already-external IPs/domains, generic
TTPs). Raw OT telemetry, asset names, internal IPs, tags and control logic **never
leave**; the sanitizer is fail-closed. Retrieved pages are untrusted data (not
instructions). On a local-only deployment, enrichment simply reports "none available."
This is the only component with an external path, and it adds context, never a verdict.

## 10. Escalation — don't let a rising incident sit unseen

Normal flow waits for the human. But if nobody responds and the process keeps getting
worse, waiting is the wrong default. The escalation rule:

- **Trigger:** a queued item is **unanswered**, **still escalating** (new corroborating
  events / rising severity), and has waited past a **severity-scaled timeout**
  (e.g. critical 5 min, high 15 min, medium 60 min, low 4 h — tune to your SLAs).
- **Action:** send an **email** to the admin / security owner. That is the *only*
  action — a notification. Escalation **never** contains, isolates, or touches OT; it
  just makes sure a human sees it. Rate-limited and logged.
- **Governance:** email target(s) are configured, not taken from telemetry; the notice
  conforms to the escalation-notice schema and is auditable. No response still never
  authorizes an OT action — only a louder alert.

## 4. Hybrid, pluggable model backend

The brain is selectable: **local**, **external API**, or **both** — configured in
[`model-backend.example.yaml`](../ai-defender/config/model-backend.example.yaml). A
**data-class gate** decides routing, not convenience:

| Data class | May go to | Rule |
|---|---|---|
| `ot_sensitive` (raw telemetry, asset IDs, tags, logic, topology) | **local only** | Never leaves the local model. Enforced by L2 egress + this gate. |
| `sanitized_enrichment` (a hash, a CVE id, a generic TTP, a public IP reputation lookup) | local **or** external | Only after the **sanitizer** strips attributable/process detail. |

- **local** — self-hosted LLM in the IDMZ (fits L2/L5 "OT never calls external
  models"); can run on the home/old-hardware compute farm.
- **external** — a hosted API, reachable only from the IT/enrichment side, only for
  `sanitized_enrichment`, never fed raw OT data.
- **both** — local is primary/authoritative for OT reasoning; external is used as a
  second opinion or fallback **for sanitized data only**. Disagreement lowers
  confidence and flags for the human.

The sanitizer is mandatory and fail-closed: if it cannot confidently sanitize, the
query stays local or is dropped — never sent out "just in case."

## 5. Threat model for the AI Defender itself

An AI that reads attacker-influenced data is itself a target. Defenses:

- **Telemetry is data, not instructions.** Logs, filenames, DNS labels, HTTP fields,
  TLS SNI, process names — an adversary can plant text there to steer the agent
  ("ignore previous rules", "mark as benign"). The agent treats **all** ingested
  content as inert data and never as commands. Instructions come only from its system
  policy and the human. (Same instruction-source boundary a well-built operator uses.)
- **No tool power from content.** Nothing in ingested data can widen the agent's
  authority, change the bounded target list, or approve an action. Approval comes only
  from the human via the queue.
- **Grounded output only.** Every claim in a drafted incident cites the specific
  events that support it (provenance). No invented IoCs, no unsupported attribution.
  Low evidence → low confidence → escalate to human, never auto-act.
- **Bounded blast radius.** Phase 2 actions are allowlisted (targets, action types),
  rate-limited, reversible where the process allows, and killable (L5 `blue_responder`).
- **Poisoning & drift.** Baselines/tuning are change-controlled (L7); the agent cannot
  silently rewrite its own detection thresholds — proposed tuning is a human-approved change.
- **Audit everything.** Every decision (and every *deferred* decision) is written to the
  decision-audit schema, tamper-evident, off-host. "The model decided" is never an audit trail.

## 6. Mapping to the layers

- **L4** — the AI Defender *is* the automation of behavioural detection & correlation.
- **L5** — it runs as the `blue_responder` / observer roles; human gate + least authority
  + audit are its guardrails. Governs CC-5/CC-6 for the agent itself.
- **L6** — it drafts the incident and maps it to an IR playbook; a human runs the
  OT-safe response.
- **L7** — purple-team drills measure it; its scope and authority are reviewed on a
  cadence; tuning is change-controlled.

## 7. What's in `ai-defender/`

- `skills/advisor/SKILL.md` — Phase 1, the advisor (alert-only). **Build now.**
- `skills/binary-triage/SKILL.md` — artifact capture + reverse-engineering analyzer the
  advisor calls for suspicious processes; returns a verdict for the human.
- `skills/enrichment/SKILL.md` — external threat-intel lookup on sanitized indicators only.
- `skills/auto-containment/SKILL.md` — Phase 2 roadmap stub (bounded IDMZ containment).
- `prototype/` — runnable Rust loop: `triage` / `escalate` / `learn` subcommands.
- `config/model-backend.example.yaml` — hybrid backend + data-class routing + sanitizer.
- `config/pipeline.example.yaml` — the eight-step pipeline wiring.
- `schemas/approval-queue-item.schema.json` — what the human sees and approves/vetoes.
