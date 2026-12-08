# AI Defender — pipeline prototype (Rust)

A small, dependency-light **reference prototype** of the Phase-1 pipeline:

```
ingest (Zeek/Suricata JSON-lines) → correlate → triage → approval-queue items (JSON)
```

It is the **deterministic pre-filter** that feeds the LLM advisor skill. It executes
**nothing** — it reads telemetry and emits candidate incidents for a human to approve.
It is a worked example of the design's core safety property: **ingested telemetry is
treated as data, never as instructions** (it even flags planted prompt-injection, with
separator-obfuscation normalized, and never obeys it).

## Build & run

```bash
cd ai-defender/prototype
cargo build

# 1) triage telemetry -> approval-queue items
./target/debug/ot-defender triage samples/suricata-eve.jsonl samples/zeek-notice.jsonl
#   (RF/BLE out-of-band example — classified CC-7)
./target/debug/ot-defender triage samples/ble-scan.jsonl
#   (beacon-fragmentation covert channel — CC-7 escalated to critical on the trigger)
./target/debug/ot-defender triage samples/ble-beacon-fragments.jsonl
#   (any air medium: Wi-Fi/IR/BT; a delta beyond the "hello" baseline -> carve + RE)
./target/debug/ot-defender triage samples/rf-multimedium.jsonl

# 2) escalate: email the admin when a rising incident sits unanswered
./target/debug/ot-defender escalate samples/queue.sample.json

# 3) learn: turn human decisions into (human-approved) tuning proposals
./target/debug/ot-defender learn samples/decisions.sample.json
```

The three subcommands are the loop: **triage → (human decides) → learn**, with
**escalate** as the sidecar that nudges a human when a rising incident is unanswered.
Each prints JSON on stdout and a one-line summary on stderr. Output shapes:
[approval item](../schemas/approval-queue-item.schema.json),
[escalation notice](../schemas/escalation-notice.schema.json),
[tuning proposal](../schemas/tuning-proposal.schema.json).

## What it does

- **ingest** (`src/ingest.rs`) — parses Suricata `eve.json` (`alert`/`dns`/`tls`),
  Zeek `notice`/`conn`, and **RF/BLE scan** (`type:"ble"`) JSON lines into a common
  `Event`. Bad lines are warned and skipped.
- **correlate** (`src/correlate.rs`) — groups events into candidate incidents by
  `asset → dest` (a real deployment also windows by time/campaign).
- **triage** (`src/triage.rs`) — classifies each group to a capability class
  (CC-1…CC-6) with safety-weighted severity and confidence, maps the matching
  `docs/ir-playbooks/*` runbook, proposes OT-safe actions (each tagged
  reversible / process_affecting / automatable_in_phase2), and flags prompt-injection.
- **escalate** (`src/escalation.rs`) — for a queue of unanswered items, emits an
  email notice for any that are still escalating and past their severity-scaled
  timeout. Notification only — never an OT action.
- **learn** (`src/feedback.rs`) — aggregates human decisions into tuning proposals
  (suppress / reinforce), each `requires_human_approval: true` (never self-applied).
- **emit** (`src/main.rs`) — subcommand dispatch; serializes JSON output.

## Scope & limits (deliberately a prototype)

- Classification is keyword/heuristic, not the LLM — it is the scaffold the advisor
  sits on top of. Real triage adds the model's reasoning and richer correlation.
- No beacon math here (it reads the Zeek `Likely_Beacon` notice); the Zeek script
  `detections/zeek/scripts/beacon-scoring.zeek` does the timing analysis upstream.
- Zone is `unknown` unless your telemetry carries it; wire your asset→zone map in.
- Process-affecting actions are always tagged `process_affecting: true` and never
  `automatable_in_phase2` — they stay human + key-switch (L5).

## Next steps

- Feed the emitted items to the advisor skill (LLM) for grounded assessment.
- Add a JSON-Schema self-check against `../schemas/approval-queue-item.schema.json`.
- Add an output sink to the human approval queue / SIEM.
