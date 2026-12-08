---
name: ot-ai-defender-auto-containment
description: >-
  Phase 2 of the OT/ICS AI Defender (ROADMAP STUB — not yet active). Extends the
  advisor with bounded, reversible containment in the IDMZ only (block an egress
  destination, isolate at a conduit) via the L5 blue_responder role, after human
  approval and starting alert-only. Never touches the physical process. Activate
  only after the advisor is proven and the bounded target list is set.
---

# OT AI Defender — Auto-containment (Phase 2) — ROADMAP STUB

> **Status: not active.** This file specifies the *next* phase so the design is
> explicit. Do not grant execution authority until the advisor (Phase 1) is proven in
> practice and the human has set the bounded target list. Until then, behave exactly
> like the advisor: recommend, don't act.

## What Phase 2 adds over the advisor

Everything the advisor does, **plus** the ability to execute a *bounded* containment
action after a human approves it — within the `blue_responder` role in
[`policies/agent-authority-policy.example.yaml`](../../../policies/agent-authority-policy.example.yaml).

Permitted actions (IDMZ only):
- `block_egress_destination` — add a destination to the egress blocklist.
- `isolate_at_conduit` — cut a specific conduit / peer path.

## Hard constraints (inherited + added)

- **IDMZ scope only.** Never a control- or safety-zone action. Never
  process-affecting (setpoint/mode/logic/firmware/SIS) — those stay human+key-switch.
- **Bounded targets.** Only destinations/conduits on the human-set allowlist. A target
  not on the list → recommend only, never act.
- **Alert-only first.** Each new target starts in alert-only; the human promotes it to
  auto-action per target after it proves precise. Promotion is a change-controlled (L7) decision.
- **Rate-limited + reversible + killable.** Respect `rate_limit_per_hour`; prefer the
  least-destructive action; everything reversible where the process allows; a human
  kill-switch halts all auto-action instantly.
- **Human approval per action** remains required in Phase 2 (the autonomy is "the agent
  *can* execute the bounded action", not "without approval"). Full unattended auto-action
  is a later, per-zone decision (Phase 3), never for anything near control/safety.
- **Telemetry is still untrusted data.** Nothing in ingested content can add a target,
  approve an action, or widen authority. (Same rule as the advisor.)

## Every action → audit

Each executed action writes a record to
[`decision-audit-log.schema.json`](../../../policies/decision-audit-log.schema.json):
who approved, what, where, why, inputs, outcome, reversible?. No record → the action is
considered failed and is rolled back.

## Phase 3 (preview): zone tiering

Compose advisor + auto-containment with **different autonomy per IEC 62443 zone**:
alert-only nearest the process; bounded auto-containment only on external/IDMZ
conduits. The per-zone policy is governed at L7.
