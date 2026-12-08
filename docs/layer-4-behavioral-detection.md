# Layer 4 — Behavioral Detection & Process Baselining

> **Principle:** you cannot sign what mutates. So stop asking "is this a known bad
> file?" and start asking "is this normal for *this* process?" In OT, "normal" is
> narrow and stable — which makes anomaly detection unusually powerful here.

Kills/blunts: **CC-4** (mutation) — the whole point — plus residual CC-1/CC-3 that
slipped lower layers.

## 4.1 Why behaviour beats signatures in OT

Triad/Swarm-B mutate bytes and tactics to evade static IoCs. But they cannot mutate
*the plant's physics or protocol grammar*. An HMI that has polled the same PLC with
the same Modbus function codes every day for a year is a tight baseline; a new
function code, a new peer, or a write where there were only reads is an anomaly no
matter how the payload is obfuscated.

## 4.2 Passive OT network monitoring (no agents, no disruption)

- Deploy passive taps/SPAN at conduits (Layer 1 chokepoints) into an OT-aware IDS
  (e.g. Zeek + ICS protocol parsers, or an OT NDR).
- Build a **protocol baseline**: which peers, which protocols (Modbus, S7comm,
  DNP3, EtherNet/IP, OPC UA, Profinet), which function codes, what cadence.
- Alert on deviations:
  - New device / new MAC / new peer pair on a conduit.
  - Unexpected protocol or function code (e.g. engineering writes from an HMI).
  - Scanning / sweep patterns (recon before a pivot).
  - Cadence change: polling rate shifts, off-hours activity, new periodicity.

## 4.3 Controller-state and process integrity

- Monitor PLC mode changes (RUN→PROGRAM/REMOTE), logic downloads, and firmware
  changes — these are rare, high-signal events.
- Watch for setpoint/tag writes outside safe envelopes; cross-check sensor values
  against physics (a flow that can't rise that fast = spoofing or manipulation).

## 4.4 Host & identity behaviour (bridges to Layer 3/6)

- New listening socket, new outbound destination, new parent→child process chain,
  new service/scheduled task on a frozen host.
- Authentication anomalies: new source for RDP/SSH into OT, off-hours admin logons,
  service-account interactive logon, impossible-travel from the IDMZ jump host.
- Beaconing analytics on NetFlow/conn logs (periodicity, byte-ratio, session
  longevity) — catches encrypted C2 without decryption.

## 4.5 Analytics approach

- Prefer **allowlist/specification-based** detection (define *good*, alert on
  everything else) over blocklists — it's mutation-proof and fits OT determinism.
- Layer statistical anomaly detection on top for the gray areas; tune aggressively
  because OT false-positive tolerance is low and baselines are tight.
- Correlate network + host + identity in the SIEM (Layer 6) so a single weak signal
  (odd JA3 + new socket + off-hours logon) becomes one high-confidence incident.

## 4.6 Example detections

Runnable Zeek scripts for OT protocols ship in
[`../detections/zeek/scripts/`](../detections/zeek/scripts) (Modbus baseline,
S7comm CPU/program monitoring, OPC UA security/write monitoring, C2 beacon scoring).

Other starter content in [`../detections/`](../detections):
- `detections/sigma/` — host/identity Sigma rules (new persistence, LOLBin exec,
  suspicious listener, DNS-tunneling indicators).
- `detections/suricata/` — egress/C2 heuristics (rare-SNI, DNS TXT volume, beacon).
- `detections/zeek/` — notes for protocol baselining and conn-log beacon scoring.

> These are **starting points to tune to your baseline**, not drop-in blocklists.
> In OT the real detector is your own enumerated "normal."
