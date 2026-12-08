# Contributing to ot-cybersec

Thanks for improving this playbook. A few rules keep it coherent and safe.

## Scope — defensive only

This repository is **strictly defensive**. Contributions are welcome that help
*detect, prevent, contain, or recover from* the capability classes in
[`docs/00-threat-model.md`](docs/00-threat-model.md).

**Not accepted:** offensive tooling, exploit code, working C2/implant code, payload
builders, or operational attack instructions. Describe adversary *capabilities* at
the level needed to defend — never provide a working offensive artifact. PRs that
cross this line will be closed.

## What good contributions look like

- **Detections** that are tunable to a baseline, documented, and mapped to a
  capability class (CC-1…CC-6) and, ideally, an ATT&CK for ICS technique
  (see [`docs/attack-ics-mapping.md`](docs/attack-ics-mapping.md)).
- **Hardening / architecture** guidance tied to a layer (L0–L6) and, where relevant,
  IEC 62443 / NIS2.
- **IR runbooks** that keep the OT priority order (Safety → Availability → Integrity
  → Confidentiality) and the "contain at the conduit, memory before reboot" rule.
- **Fixes**: clarity, accuracy, broken links, tuning guidance.

## Structure & conventions

- Docs: Markdown in `docs/`. Keep lines readable; prefer tables for mappings.
- Sigma: one rule per file in `detections/sigma/`, `.yml`. Include `title`, `id`
  (unique UUID), `status`, `description`, `logsource`, `detection` (with
  `condition`), `falsepositives`, `level`, and `tags` (ATT&CK).
- Suricata: `detections/suricata/*.rules`. Use site variables (`$OT_NET`,
  `$DNS_SERVERS`, …), local `sid` ≥ 9000000, and a `msg` prefixed `OT-CYBERSEC`.
- Zeek: `detections/zeek/scripts/*.zeek`. Ship an allowlist-learning mode
  (`learning=T`) and sane `redef` defaults. Note any ICSNPP package dependency.
- Policies: `policies/`. YAML examples end in `.example.yaml`; schemas are valid
  JSON Schema.
- Every new detection: add it to `docs/attack-ics-mapping.md` and link it from the
  relevant layer doc and the READMEs.

## Tuning ethos

Detections ship as **starting points**, not drop-in blocklists. Prefer positive
allowlisting (define *normal*, alert on the rest) over blocklists — it is
mutation-proof and fits OT determinism. Say in the file how to tune it.

## CI (must pass)

Open a PR to `main`. CI runs on every PR and push:

- **yamllint** on Sigma rules and policy YAML (hard gate).
- **JSON Schema** validity for files in `policies/*.json` (hard gate).
- **Sigma structural lint** — required fields present, unique ids (hard gate).
- **Docs link check** — relative links in Markdown resolve (hard gate).
- **Suricata** `-T` rule test and **Zeek** `-a` parse — informational
  (environment-dependent; shown but not blocking).

Run locally before pushing:

```bash
pip install yamllint
yamllint -c .yamllint detections/sigma policies
python .github/scripts/sigma_lint.py detections/sigma
python .github/scripts/check_links.py
```

## PR process

- Keep PRs focused; one topic per PR.
- Explain what capability class / layer / technique the change serves.
- Maintainer merges into `main` once CI passes.

## License

By contributing you agree your contributions are licensed under the repository's
[MIT License](LICENSE).
