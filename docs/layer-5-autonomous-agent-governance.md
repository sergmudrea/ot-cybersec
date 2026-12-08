# Layer 5 — Autonomous-Agent & AI Governance

> **Principle:** the danger of Artefact/Triad/Hive-LLM is not "consciousness" — it
> is **autonomous action faster and more opaque than human review**, and
> **external models in the decision loop**. Govern authority and auditability, not
> vibes.

Kills/blunts: **CC-5** (autonomous action) and **CC-6** (LLM orchestration),
whether the agent is an adversary's or one you deploy yourself.

> Concrete artifacts for this layer:
> [`policies/agent-authority-policy.example.yaml`](../policies/agent-authority-policy.example.yaml)
> (least-authority roles + human gates) and
> [`policies/decision-audit-log.schema.json`](../policies/decision-audit-log.schema.json)
> (tamper-evident per-action audit record).

## 5.1 Human-in-the-loop on irreversible/physical actions

- Any action that changes the physical process — setpoint writes, PLC logic
  downloads, mode changes, safety-system interaction — requires a human
  authorization step. No autonomous agent, yours or theirs, gets a standing grant.
- Use the controller key-switch / physical RUN-REMOTE policy as the hard gate
  (ties to Layer 3.5): software alone can't flip to PROGRAM.
- Two-person rule for high-consequence changes.

## 5.2 Least authority for any agent/service account

- Scope every automation/service account to exactly its function; no plant-wide
  write rights, no cross-zone reach (enforced by Layer 1 conduits).
- Short-lived, auditable credentials; no shared secrets; no interactive logon for
  service accounts (alert if one appears — Layer 4).

## 5.3 Make every decision auditable (defeats opacity)

- Append-only, off-host, tamper-evident log of every action an agent initiates:
  who/what/when/why, inputs and outputs. If you run an agent framework with a
  message bus, route **all** decisions through it into the immutable log.
- Decisions must be explainable after the fact; "the model decided" is not an
  audit trail. Record the prompt/inputs and the resulting action.

## 5.4 Keep external models out of the OT loop

- OT assets never call external LLM/API endpoints (enforced at Layer 2). Any AI
  assistance for operators runs in IT/IDMZ with reviewed, bounded outputs — it
  advises humans, it does not actuate.
- Treat model endpoints as untrusted input sources: validate/clamp any
  model-produced value before it could reach a controller (it shouldn't reach one
  at all without 5.1).

## 5.5 Governing *your own* blue-team automation

If you deploy defensive automation (auto-isolation, auto-block), the same rules
apply so your tools can't be turned against you:
- Bounded action set, allowlisted targets, rate limits, and a kill-switch.
- Dry-run/alert-only mode by default in OT; promote to auto-action only per zone
  after proven precision.
- Every automated response is logged and reversible where the process allows.

## 5.6 Why this stops the reference adversaries

- **Artefact** autonomy can't produce a physical effect: the irreversible action
  gate (5.1) and least authority (5.2) mean an agent has nothing plant-affecting to
  seize, and the key-switch is physical.
- **Triad's** self-evolving loop has no fitness gradient to climb inside your plant
  — it can't iterate against controls it can't reach or measure (Layers 0–2), and
  every attempt is logged (5.3).
- **Hive LLM units** are severed from OT egress (Layer 2); their orchestration
  can't task anything inside the process zones.
