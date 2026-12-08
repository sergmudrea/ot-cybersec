# Layer 7 — Governance, People & Program (the sustaining layer)

> **Principle:** L0–L6 are controls; they decay without an organization that funds,
> owns, measures, and improves them. L7 is a different axis — not a thicker wall but
> the program that keeps every wall standing as people, plant, and adversaries change.

Sustains: **all layers.** Directly governs **CC-5** (who may act) and **CC-6**
(whether AI is allowed near OT) at the policy level.

Why it belongs in the stack: a self-evolving adversary (CC-4) iterates continuously.
A static defense built once and left alone loses to it on a long enough timeline. L7
makes defense a *process*, not an artifact.

## 7.1 Security program & governance (IEC 62443-2-1 CSMS)

- Stand up a **Cyber Security Management System** for OT: documented scope, policies,
  risk-assessment methodology, and a risk register tied to zones (L1).
- **Named ownership.** Every zone, conduit, control, and detection has an owner and a
  review cadence. "Everyone's responsibility" means no one's.
- **Risk lifecycle:** identify → assess → treat → monitor → review, on a schedule, not
  only after an incident. Feed L6 incident learnings back into L0–L5 controls.
- **Management review.** Leadership sees OT-risk metrics and signs off on residual risk
  — accountability lives with people who control budget.

## 7.2 Regulatory & standards obligations

- Map obligations explicitly: **NIS2** (risk measures, incident reporting timelines,
  management accountability where applicable), **IEC 62443** (-2-1 program, -2-4 for
  service providers, -3-3 system SLs, -4-1/-4-2 for product suppliers), sector rules.
- Keep an evidence trail: policies, SL-T vs achieved SL, audit results, training
  records, incident reports. Compliance is a byproduct of a real program, not the goal.

## 7.3 People & culture

- **Role-based training:** operators, engineers, and IT each get OT-relevant security
  training (not generic phishing decks). Engineers learn why the key-switch and change
  control matter; operators learn to report the odd HMI behaviour.
- **Operator–security partnership.** Security supports safety, never overrides it. The
  people who run the process are first-line detection and the final authority in an
  OT-safe response (L6). Build the relationship before the incident.
- **Insider & third-party risk** handled as risk, not suspicion: least privilege (L5),
  joiners/movers/leavers process, vendor access discipline (L1).
- **Just culture** for reporting: near-misses and "I clicked something" surface early
  only if reporting is safe.

## 7.4 Supply chain & third-party risk

- **Procurement security:** require IEC 62443-4-1 secure-development practices and
  -4-2 component security levels from vendors; make it a purchasing criterion.
- **SBOM & attestation** for devices and software; track components against known-vuln
  feeds. Ties to firmware-change detection (L4) and signed firmware (L3).
- **Service-provider governance (62443-2-4):** integrators and remote-maintenance
  vendors meet your security requirements contractually; audit it.

## 7.5 Threat intelligence (ICS-specific)

- Subscribe to OT/ICS sources: CISA ICS advisories, sector ISAC/ISAO, vendor PSIRTs,
  OT-focused intel. Translate advisories into concrete actions: new detections (L4),
  patch/mitigation decisions (L3), egress IoCs (L2).
- Track the adversary *capability* trend, not just IoCs — mutation (CC-4) makes IoCs
  perishable; the behaviours in the threat model age far more slowly.

## 7.6 Continuous improvement — exercise your own defenses

- **Purple-teaming / assumed-breach drills** against the scenarios in
  [`ir-playbooks/`](ir-playbooks/): run the fronted-C2, dead-drop, pivot,
  fileless, and autonomous-action cases in a safe (test/mirror) environment and
  measure the real controls.
- **Metrics that matter:** time-to-detect, time-to-contain, % egress default-deny
  coverage, % hosts under allowlisting, conduit-allowlist drift, evidence captured
  before wipe, detection tuning debt. Trend them; act on the trend.
- **Audit & red-team cadence** (e.g. annual third-party OT assessment per IEC 62443),
  with findings feeding the risk register and a tracked remediation plan.
- **Govern your own AI/automation** (L5) as a standing program item: inventory every
  agent, review its authority and audit log, re-approve its scope periodically.

## 7.7 Why this closes the whole stack

- A **self-evolving adversary** is beaten only by a defender that also evolves. L7 is
  the loop: intel → drill → measure → fix → re-baseline.
- Every technical control above has an owner, a review date, and a budget line here,
  so L0–L6 don't quietly rot into a compliance screenshot.
- The hardest OT decisions — when to isolate, when to fail a process safe, whether to
  let AI near control — are ultimately **people and governance** decisions. L7 is where
  they're made deliberately, in advance, instead of under fire.
