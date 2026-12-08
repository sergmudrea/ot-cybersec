# IR-01 — Fronted C2 from an Engineering Station (CC-1, Swarm-A/B)

**Scenario.** An engineering workstation (EWS) or HMI is beaconing out to the
internet over TLS/443, hidden behind a fronting proxy serving a benign cover site
(WebSocket C2). First signals typically: unknown JA3/JA4 leaving the IDMZ, a
long-lived low-volume 443 flow, or a beacon-score alert.

## Detect
- Triggers: `beacon-scoring.zeek` (Likely_Beacon), Suricata `sid:9000001/6/7`
  (OT egress / no-SNI / long flow), proxy "unknown JA3" / SNI-mismatch.
- Confirm in SIEM: which asset, which destination(s), since when, periodicity.

## Triage (decide scope fast)
- Is the source an OT asset that should have **zero** internet egress? If yes,
  this is already a policy breach → treat as confirmed C2.
- Correlate: new process/listener on the host (Sigma `new_outbound_listener…`),
  new persistence, off-hours logon. One correlated incident, not four alerts.
- Identify every internal peer the host has touched since first beacon (pivot risk → IR-03).

## Contain (OT-safe, in order)
1. **Cut egress first at the IDMZ** — block the destination(s) and deny the host's
   outbound at the conduit. This kills the C2 channel even if the agent keeps running.
2. **Isolate the host at its conduit**, not by pulling it mid-process if it drives
   live control. If it's a standalone EWS, network-isolate it fully.
3. Do **not** reboot yet (see Preserve).

## Preserve (before any reboot/reimage)
- Capture volatile memory of the host (RAM image) — the agent may be fileless.
- Snapshot full packet capture of the C2 flow; export proxy/DNS/conn logs and the
  JA3/JA4, SNI, destination IPs/domains as IoCs.
- Export host EDR timeline, process tree, new persistence artifacts.

## Eradicate
- Reimage the EWS from the golden image (do not "clean" in place).
- Rotate all credentials/keys the host held or could reach; revoke any tokens.
- Add destination IoCs to egress blocklists; keep the egress allowlist as the real control.

## Recover
- Restore from known-good; verify application/firmware integrity before reconnect.
- Reconnect only after the conduit allowlist and host hardening (L2/L3) are confirmed.

## Learn
- Why did an OT host reach the internet at all? Close the egress gap (L2) — that's
  the root cause, not the specific domain.
- Tune `beacon-scoring.zeek` with the observed interval; add the JA3/JA4 to watchlists.
- Tabletop: would a *different* fronting domain have been caught? If only the
  domain was blocking it, fix the default-deny posture.
