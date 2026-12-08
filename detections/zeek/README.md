# Zeek notes — OT protocol baselining & beacon scoring

Zeek is the workhorse for Layer 4 (behavioural detection) because it gives you
protocol-aware, agentless visibility at the Layer 1 conduits. This folder is notes,
not drop-in scripts — the real detector is *your* enumerated baseline.

## 1. Deploy at conduits
- Tap/SPAN each conduit (IDMZ boundary, cell/area uplinks) into Zeek.
- Enable ICS protocol analyzers available to you: Modbus, DNP3, BACnet, and
  community packages for S7comm, EtherNet/IP/CIP, OPC UA, Profinet.

## 2. Build the allowlist (specification-based detection)
From a clean capture window, enumerate normal and alert on anything outside it:
- **Peer matrix:** which `id.orig_h` talks to which `id.resp_h` on which port.
  Anything new on a conduit = alert (covers CC-3 pivot, rogue device).
- **Protocol/function allowlist:** e.g. an HMI issues Modbus read codes (0x03/0x04)
  to its PLCs only. A write (0x06/0x10) or a programming function from an
  unexpected source is high-signal (process manipulation / unauthorized logic).
- **Cadence:** record normal polling interval per peer pair; alert on rate shifts,
  off-hours traffic, or new periodicity.

## 3. Controller-state events
Flag from the protocol logs: PLC mode change (RUN↔PROGRAM/REMOTE), logic/program
download, firmware operations. These are rare and map directly to the most
dangerous actions — wire them straight to the SIEM as high severity.

## 4. Beacon scoring from conn.log (CC-1, encrypted-safe)
You don't need payloads to catch C2 rhythm. Over a long window, per
`id.orig_h`+`id.resp_h`:
- Compute inter-arrival intervals; low variance (even with jitter) → beacon.
- Score long-lived, low-byte sessions (WSS keep-alive) and fixed-size periodic
  bursts. Alert on high score to rare/newly-seen destinations.
- Cross-feed with the Suricata rare-SNI / long-flow alerts for correlation in L6.

## 4a. Ready-to-tune scripts (`scripts/`)

Starter Zeek scripts implementing the above. **Tune the allowlists to your plant**
(run with `learning=T` on a clean capture, freeze the tables, set `learning=F`).

| Script | Covers | Dependency |
|---|---|---|
| `scripts/modbus-baseline.zeek` | Peer + function allowlist; flags writes/program fns | core Zeek (none) |
| `scripts/s7comm-monitor.zeek` | S7 CPU stop/start, block download, non-EWS source | `zkg install icsnpp-s7comm` |
| `scripts/opcua-monitor.zeek` | SecurityMode=None, Write/Call, peer baseline | `zkg install icsnpp-opcua-binary` |
| `scripts/beacon-scoring.zeek` | C2 beacon detection from conn.log (encrypted-safe) | core Zeek (none) |

The S7comm/OPC UA scripts carry example event bindings — wire them to the exact
event names your installed ICSNPP package version exposes.

## 5. Feed Layer 6
Ship `conn`, `dns`, `ssl`/`tls`, `x509`, and the ICS protocol logs to the SIEM.
Correlate (odd JA3/SNI + new peer + new host socket + off-hours logon) into single
incidents — that is what catches Hive's low-and-slow dead-drop tasking.
