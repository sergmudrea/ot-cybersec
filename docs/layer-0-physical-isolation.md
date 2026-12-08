# Layer 0 — Physical Isolation (the baseline)

> **Principle:** the cheapest, most reliable defeat of a C2 framework is that the
> target cannot reach the operator. Start here. Everything above is for the
> connections you *cannot* remove.

Kills outright: **CC-1, CC-3, CC-6** (for anything that stays inside L0).
Blunts: CC-2, CC-5 (agent may run but cannot phone home or act beyond the island).

## 0.1 "Pull the cable" — when and how

Air-gap or hard-isolate when any of these is true:
- Safety-critical process control (SIS, protection relays, burner management).
- Legacy devices that cannot be patched or monitored.
- During active incident response — isolate first, investigate second.

Isolation is a **spectrum**, not a binary. Pick the strongest level the process tolerates:

1. **True air-gap** — no physical or wireless path off the island. Data moves by
   reviewed, scanned removable media only (see 0.3).
2. **Unidirectional gateway (data diode)** — hardware-enforced one-way flow,
   OT → historian/IT. No command path back exists physically, so C2 (CC-1) has no
   return channel even if an agent runs.
3. **Firewalled enclave with default-deny** — if some bidirectional link is
   unavoidable, see Layer 1–2.

## 0.2 Kill the paths people forget

A "disconnected" network that still has any of these is **not** isolated:
- Engineering laptops that roam between OT and the internet/home.
- Vendor remote-access boxes (cellular/4G modems, TeamViewer, "temporary" VPNs).
- Wi-Fi/Bluetooth on HMIs, controllers, or field devices. **An air-gap of the cable
  is not an air-gap of the spectrum** — a radio (BLE/mesh) bypasses it entirely. See
  [`threat-rf-ble.md`](threat-rf-ble.md) (CC-7) and the
  [RF/BLE hygiene checklist](../checklists/rf-ble-hygiene-checklist.md).
- Dual-homed hosts bridging OT and IT.
- Cloud historians, "smart" sensors, or licensing call-homes.

**Checklist:** [`../checklists/level-0-airgap-checklist.md`](../checklists/level-0-airgap-checklist.md)

## 0.3 Removable media discipline

The air-gap's weak point is the USB stick (Stuxnet's vector). Controls:
- Dedicated, one-way scanning kiosk; media scanned on entry, never reused across zones.
- Hardware USB data-blockers / port control; disable autorun; allowlist device IDs.
- Physically lock or epoxy unused ports on critical devices.

## 0.4 Why this stops the reference adversaries

- **Swarm-A/B, Hive** need an egress path for C2 (WSS/443, DNS, Gist, bots).
  Remove the path → the agent is inert. A data diode leaves *no return channel at all*.
- **Artefact / Triad** autonomy and mutation are irrelevant if the host is on an
  island with nothing to reach and nothing that can reach it.

## 0.5 Residual risk at L0

Isolation does not defeat: insider/physical access, supply-chain implants, and
media-borne payloads. Those are carried by Layers 3–4. Isolation **buys you
determinism** — the island's normal is small and knowable, which makes the
behavioural detection in Layer 4 extremely sensitive.
