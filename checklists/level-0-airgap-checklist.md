# Level 0 — Isolation / Air-Gap Verification Checklist

Use before declaring a zone "isolated", and as a periodic audit. A single
unchecked item can void the whole air-gap. Mark each: ✅ pass / ⚠️ risk / ❌ fail.

## A. Physical & wireless paths
- [ ] No cable path from the isolated zone to IT or the internet (traced, not assumed).
- [ ] Wi-Fi disabled/removed on all HMIs, EWS, controllers, field devices.
- [ ] Bluetooth / Zigbee / LoRa / proprietary radio disabled where not required.
- [ ] No cellular/4G/5G modems on cell or field equipment.
- [ ] Unused switch ports disabled; port security / 802.1X on live ports.

## B. Hidden bridges
- [ ] No dual-homed hosts bridging OT and IT/internet.
- [ ] Engineering laptops do not roam between OT and internet/home (dedicated, locked-down).
- [ ] No "temporary" VPNs, TeamViewer/AnyDesk, or vendor remote boxes live.
- [ ] No cloud historian / licensing / telemetry call-home from inside the zone.
- [ ] Virtualization hosts: no NIC/bridge shared between OT and other networks.

## C. Data crossing the boundary
- [ ] If one-way flow is needed, a hardware data diode enforces it (OT → out only).
- [ ] No sanctioned inbound command path exists physically.
- [ ] Removable media: one-way scanning kiosk; media not reused across zones.
- [ ] USB port control: allowlist device IDs; autorun disabled; unused ports blocked/epoxied.
- [ ] USB data-blockers on charge-only needs.

## D. Inventory & drift
- [ ] Complete asset inventory for the zone (every device that can run code or route).
- [ ] Baseline network map; periodic re-scan (passive) detects new/unknown devices.
- [ ] Change control: any new connection requires a ticket and re-runs this checklist.

## E. Residual-risk acknowledgement
- [ ] Insider/physical access controls in place (door, cabinet locks, CCTV).
- [ ] Supply-chain: firmware/media provenance verified before entry.
- [ ] Incident plan assumes a media-borne or insider breach despite the air-gap.

> If any ❌ remains in A–C, the zone is **connected**, not air-gapped. Treat it
> under Layers 1–2 and fix the path.
