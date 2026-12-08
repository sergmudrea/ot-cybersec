# IR-06 — Out-of-band RF / BLE Covert Channel & Mesh (CC-7)

**Scenario.** A radio channel is carrying C2/exfil past the wired controls: an unknown
BLE device advertising in an OT cell, GATT write bursts to a custom characteristic,
or several nodes forming a mesh and relaying fragmented payloads. Segmentation (L1) and
egress (L2) are blind to it — the signal comes from the RF/host and program layers.

## Detect
- Triggers: RF/BLE sensor baseline — new BLE address/vendor prefix in an OT zone,
  fixed-interval advertising (beacon), GATT write bursts, mesh formation, fragmented
  manufacturer data; EDR "Bluetooth radio enabled / pairing" on an OT host.
- Confirm: which cell/zone, which address(es), advertising cadence, RSSI (inside?).

## Triage
- Does any device in this zone have a **sanctioned** radio? In OT, usually none → treat
  an unknown radio as covert C2/mesh until proven otherwise.
- Is a known OT host the **bridge** (its BT stack is on)? That host is in scope.
- Count nodes / shared vendor prefix → mesh vs single emitter. Rising node count =
  escalating.

## Contain (OT-safe — containment is physical)
1. **Disable the radio on the bridging host** (turn off/blocklist the BT/BLE stack on
   the HMI/EWS). This cuts the channel without touching the process.
2. **Locate the emitter** by direction-finding / RSSI walk; if it's a rogue peripheral,
   power it down or RF-shield it. Do **not** rip a live field device out mid-process —
   engage engineering to move the process to a safe state first if a field device is
   implicated.
3. For a mesh, containing one relay may not be enough — identify all nodes before acting
   so it can't re-route.

## Preserve
- Capture the RF sensor logs (addresses, advertising data, GATT writes, timestamps,
  RSSI); if a host was the bridge, capture its memory + BT stack/pairing records before
  reboot (fileless tradecraft still applies).
- Photograph/bag any physical rogue device for forensics (chain of custody).

## Eradicate
- Reimage the bridging host; disable its radio by policy; remove discovered pairings.
- Remove/replace rogue peripherals; verify field devices against a known-good hardware
  inventory (supply-chain implant check).
- Rotate any credentials/keys that could have crossed the channel.

## Recover
- Restore known-good; confirm radios are off by policy; re-verify the RF baseline is
  quiet before returning the cell to production.

## Learn
- Root cause is usually "radios were present and unmonitored in an OT zone." Fix the
  **RF policy** (L7) and **host radio hardening** (L3) — not just this one device.
- Stand up / extend RF monitoring (L4) for the affected cell; add the observed
  advertising/mesh pattern to the baseline alerts.
- Schedule periodic **TSCM** sweeps; add radio checks to the
  [air-gap checklist](../../checklists/level-0-airgap-checklist.md) and the
  [RF/BLE hygiene checklist](../../checklists/rf-ble-hygiene-checklist.md).
