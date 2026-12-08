# Zeek — Protocol Baselining & Beacon Scoring (Layer 4)

Zeek is the workhorse for OT behavioural detection because it gives you
protocol-aware logs at the conduit chokepoints, with no agents on fragile devices.

## What to deploy
- Zeek at each conduit SPAN/tap (see Layer 1).
- ICS protocol analyzers where available for your stack: Modbus, DNP3, S7comm,
  EtherNet/IP/CIP, BACnet, OPC UA, Profinet. (Use Zeek's built-ins + community
  packages such as the ICSNPP suite.)

## Specification-based baseline (mutation-proof, CC-4)
Build an allowlist of *normal* from a clean capture, then alert on the delta:
- **Peer map:** which `id.orig_h` talks to which `id.resp_h` on which service.
  Alert on any new pair on a conduit (`conn.log`).
- **Protocol/function allowlist:** e.g. HMI→PLC uses only read function codes.
  Alert on writes, PROGRAM-mode, or firmware/logic transfer from non-EWS origins.
- **Cadence:** learn polling intervals; alert on rate change or off-hours activity.

## Beacon scoring (catches encrypted C2 without decryption, CC-1)
From `conn.log`, score per `id.orig_h`→`id.resp_h`:
- **Periodicity:** low variance of inter-connection deltas (with/without jitter).
- **Session longevity:** long-lived, low-byte sessions (WSS keep-alive).
- **Byte ratio:** stable small up/down bursts; exfil skews the ratio.
Flag destinations that are rare across the whole environment (first-seen scoring).

## Suggested pipeline
1. Zeek logs → SIEM (Layer 6).
2. Scheduled analytics job computes beacon score + first-seen over long windows
   (counters low-and-slow Hive tasking).
3. Correlate with host (Sigma) and identity signals for one high-confidence incident.

> Tune everything to *your* enumerated normal. In OT the baseline is small and
> stable — that is exactly why this beats mutation.
