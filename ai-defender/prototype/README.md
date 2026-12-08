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
./target/debug/ot-defender samples/suricata-eve.jsonl samples/zeek-notice.jsonl
```

Output: a JSON array of approval-queue items (shape:
[`../schemas/approval-queue-item.schema.json`](../schemas/approval-queue-item.schema.json))
on stdout; a one-line summary on stderr.

## What it does

- **ingest** (`src/ingest.rs`) — parses Suricata `eve.json` (`alert`/`dns`/`tls`) and
  Zeek `notice`/`conn` JSON lines into a common `Event`. Bad lines are warned and skipped.
- **correlate** (`src/correlate.rs`) — groups events into candidate incidents by
  `asset → dest` (a real deployment also windows by time/campaign).
- **triage** (`src/triage.rs`) — classifies each group to a capability class
  (CC-1…CC-6) with safety-weighted severity and confidence, maps the matching
  `docs/ir-playbooks/*` runbook, proposes OT-safe actions (each tagged
  reversible / process_affecting / automatable_in_phase2), and flags prompt-injection.
- **emit** (`src/main.rs`) — serializes the approval-queue items.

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
