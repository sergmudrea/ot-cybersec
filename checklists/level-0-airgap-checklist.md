# Level 0 — Isolation Checklist

Work top to bottom. A "disconnected" network with any unchecked item below is
**not** isolated.

## Physical / path audit
- [ ] No OT asset has a direct route to the internet (verified by egress test, not by diagram).
- [ ] No dual-homed hosts bridging OT and IT (check every NIC on EWS/HMI/historian).
- [ ] No engineering laptop roams between OT and internet/home without reimage.
- [ ] No vendor cellular/4G modem, TeamViewer, AnyDesk, or "temporary" VPN live on any cell.
- [ ] Wi-Fi and Bluetooth disabled on HMIs, controllers, field devices.
- [ ] No cloud historian / smart-sensor / licensing call-home from OT zones.
- [ ] Wireless survey done — no rogue AP or unexpected radio inside the OT perimeter.

## Strongest tolerable isolation level chosen
- [ ] Safety-critical segments: true air-gap **or** unidirectional gateway (data diode).
- [ ] Historian/IT feed uses a diode (OT→IT one-way) where a feed is required.
- [ ] Any unavoidable bidirectional link terminates in the IDMZ (never cell-direct).

## Removable media
- [ ] Scanning kiosk at the boundary; all media scanned on entry.
- [ ] USB device-ID allowlisting / data-blockers on critical hosts; autorun disabled.
- [ ] Unused physical ports locked/disabled on controllers and HMIs.
- [ ] Media not reused across zones.

## Verification
- [ ] Egress test from a representative OT host to internet (Telegram/Gist/DNS/LLM) → **all blocked/unreachable**.
- [ ] Attempt to open :443 WSS from an EWS to an external host → **fails**.
- [ ] Documented, dated, signed off. Re-tested after any change.
