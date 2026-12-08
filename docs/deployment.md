# Deployment — standing up the AI Defender

How to bring the AI Defender loop up: first on **one machine** (fastest path to a
working end-to-end), then scaled across a **compute farm**. The "brain" (a local model
— the piece not yet connected) is wired in at step 4.

> **Safety first.** Run this in a **lab or against a traffic mirror**, never on a
> production OT network, and read-only. The defender ingests telemetry and recommends;
> it must have **no path that lets it act on control or safety systems**. Keep it in
> the IDMZ/analysis zone. See [layer 0](layer-0-physical-isolation.md) /
> [layer 5](layer-5-autonomous-agent-governance.md).

## 0. Topology (where each piece lives)

```
 OT (mirror/tap, read-only)        IDMZ / analysis zone                 IT
   Zeek + Suricata sensor  ──►  orchestrator + queue + local model  ──►  (optional)
     (detections/)               (prototype: triage/learn/escalate)      ext. enrichment
                                        │                                 (sanitized only)
                                   operator workstation (approve/veto)
```

- **Sensor** — runs Zeek + Suricata on a span/tap, emits JSON telemetry.
- **Orchestrator + queue** — runs the pipeline (`ot-defender`), holds the approval
  queue, runs escalation on a timer.
- **Local model node(s)** — the advisor/binary-triage brain (Ollama/vLLM/llama.cpp).
- **Operator workstation** — a human approves/vetoes; records decisions.

On one machine, all four roles are the same box. On the farm, they split out (§5).

## 1. Prerequisites

- Linux host(s). For the model node: more RAM/CPU (or a GPU) is better; old mini-PCs
  run small **quantized** models slowly but fine for low event volume + human-in-loop.
- `git`, `rust` (1.80+), `jq`, `curl`.
- Optional now, needed for real telemetry: `zeek`, `suricata`.
- A local model runtime — **Ollama** is the simplest to start.

## 2. Get the repo and build the pipeline

**One command** (does steps 1–4: checks deps, builds, runs triage, and runs the
advisor glue if a local model is present):

```bash
git clone https://github.com/sergmudrea/ot-cybersec.git
bash ot-cybersec/ai-defender/deploy/bootstrap-single-box.sh
```

It installs nothing and touches no OT device; re-run it safely. On a box with no
local model yet it still builds and triages, and tells you to pull one.

On a **Windows** workstation, either run the above inside **WSL** / a Linux VM, or use
the native PowerShell bootstrap (builds `ot-defender.exe` with your local Rust):

```powershell
powershell -ExecutionPolicy Bypass -File ai-defender\deploy\bootstrap-windows.ps1
```

Or do it by hand:

```bash
git clone https://github.com/sergmudrea/ot-cybersec.git
cd ot-cybersec/ai-defender/prototype
cargo build            # produces target/debug/ot-defender
```

Smoke test on the shipped samples:

```bash
./target/debug/ot-defender triage samples/suricata-eve.jsonl samples/zeek-notice.jsonl
```

You should get approval-queue items as JSON.

## 3. Feed it real telemetry (optional for the first run)

Point Zeek/Suricata at a mirror and emit JSON logs:

- Suricata: enable `eve.json` output; load `detections/suricata/egress-c2-heuristics.rules`
  (set your `$OT_NET`, `$DNS_SERVERS`).
- Zeek: load the scripts in `detections/zeek/scripts/` (tune the allowlists with
  `learning=T`, then freeze). JSON logging on.

Then run `triage` against those `.json`/`.jsonl` files instead of the samples. The
pipeline treats every field as **data, never instructions** (it flags planted
prompt-injection).

## 4. Connect the brain (the missing piece) — local model

```bash
# Install Ollama (see ollama.com), then pull a small model:
ollama pull llama3.1:8b          # or any local model you trust; quantized is fine

# Glue: deterministic triage -> local advisor model
cd ot-cybersec/ai-defender
OT_ADVISOR_MODEL=llama3.1:8b ./deploy/run-advisor-ollama.sh \
    prototype/samples/suricata-eve.jsonl prototype/samples/zeek-notice.jsonl
```

`run-advisor-ollama.sh` sends `skills/advisor/SKILL.md` as the system prompt and the
triage output as the user message, to a **local** Ollama — no external egress. The
model returns the assessed approval-queue items. **A human still approves.**

Config: `config/model-backend.example.yaml` is where you set `mode: local|external|both`
and the local endpoint. Keep `ot_sensitive` routed `local` only.

## 5. The human loop + learning

1. Write the assessed items into your approval queue (a file, a SIEM case, a ticket).
2. The operator approves/vetoes. Record each decision as a row:
   `{item_id, capability_class, indicator, decision}` (see
   `prototype/samples/decisions.sample.json`).
3. Periodically turn decisions into tuning proposals:
   ```bash
   ./prototype/target/debug/ot-defender learn decisions.json
   ```
   Proposals **never self-apply** — a human approves each change (change-controlled, L7).

## 6. Escalation by email

If a rising incident sits unanswered past its severity timeout, email the admin.

```bash
# one-off
OT_QUEUE=/var/lib/ot-defender/queue.json OT_SECOPS_EMAIL=you@example.com \
  ./deploy/send-escalations.sh
```

- `send-escalations.sh` runs `ot-defender escalate` and pipes each notice to your MTA
  (configure `msmtp`/`sendmail` separately — the script only hands it the message).
- Run it every minute via the systemd units in `deploy/systemd/`:
  ```bash
  sudo cp deploy/systemd/ot-defender-escalate.* /etc/systemd/system/
  sudo systemctl enable --now ot-defender-escalate.timer
  ```
- Escalation **never** authorizes an OT action — only a louder alert.

## 7. Enrichment via search (optional, sanitized only)

External threat-intel is allowed **only** for sanitized indicators (hashes, CVE ids,
already-external IPs/domains, generic TTPs) — see `skills/enrichment/SKILL.md` and the
`external` block of `config/model-backend.example.yaml`. On a local-only deployment,
leave it off; the system reports "no external enrichment available."

## 8. Scale to the farm

Split the roles across nodes (fits the old-hardware farm + a stronger model node):

| Node | Runs | Notes |
|---|---|---|
| Sensor | Zeek + Suricata | On the span/tap; JSON out to the orchestrator. Ideally one-way (data diode) toward analysis. |
| Orchestrator | `ot-defender` (triage/learn/escalate), the queue, the escalation timer | Low resource; the coordination hub. |
| Model node(s) | Ollama/vLLM | Put the **advisor** (small model) on a modest node; **binary-triage** RE reasoning wants your strongest node (most RAM/VRAM). |
| Operator | approval UI / SIEM | Where a human approves. |

- Point `run-advisor-ollama.sh` at the model node: `OLLAMA_URL=http://model-node:11434`.
- In `model-backend.example.yaml`, set `local.endpoint` to the model node; keep OT data
  local-only; enable `external` only on the IT side for sanitized enrichment.
- Your orchestrator/farm scheduler (the "old-hardware-farm" bus) can place the advisor
  vs binary-triage jobs by node capability. Keep the whole farm **inside the IDMZ**,
  with no route from OT zones to any external model (enforced at L2).

## 9. Hardening the defender itself

- No external egress from OT zones to any model/API (L2). Only the IT-side enrichment
  path may reach out, and only with sanitized indicators.
- Treat all ingested telemetry as data, never instructions (built in).
- Ship the decision-audit log off-host, append-only (`policies/decision-audit-log.schema.json`).
- Run services as a low-privilege user; the defender has **no credentials** that can
  change control/safety systems.

## 10. Bring-up checklist

- [ ] Running in a lab / on a mirror, read-only, inside the IDMZ.
- [ ] `cargo build` OK; `triage` works on samples.
- [ ] (optional) Zeek/Suricata emitting JSON from the tap.
- [ ] Local model pulled; `run-advisor-ollama.sh` returns assessed items.
- [ ] Approval queue + decision recording in place; `learn` produces proposals.
- [ ] Escalation timer enabled; test email delivered via your MTA.
- [ ] No path from the defender to control/safety systems; audit log shipping off-host.
