# RF / BLE Hygiene Checklist (CC-7)

Closes the wireless blind spot that wired segmentation and egress control miss. Mark
each: ✅ pass / ⚠️ risk / ❌ fail. Pairs with the
[air-gap checklist](level-0-airgap-checklist.md).

## A. Radio inventory & policy
- [ ] Documented policy: **no radios in OT zones** unless explicitly justified and approved.
- [ ] Inventory of every radio-capable asset (HMIs, EWS, field devices, gateways, laptops):
      BT/BLE, Wi-Fi, Wi-Fi-Direct, Zigbee/Zwave, LoRa, cellular.
- [ ] Each sanctioned radio has an owner, a reason, and a review date.

## B. Disable what isn't needed (L0/L3)
- [ ] BT/BLE disabled in firmware/OS on HMIs, EWS, SCADA, historian.
- [ ] Wi-Fi/Bluetooth physically removed or disabled on controllers/field devices.
- [ ] No cellular/4G/5G modems on cell or field equipment.
- [ ] Engineering laptops: BT stack off by policy; pairing blocked; HID allowlisted.
- [ ] EDR/MDM alerts when a radio is enabled or a device pairs on an OT host.

## C. Physical / spectrum
- [ ] RF shielding considered for the most critical cells (SIS, protection).
- [ ] Periodic **TSCM** sweep of critical areas for rogue emitters/implants.
- [ ] Physical access controls limit who can place a device in range.

## D. Monitoring (L4)
- [ ] RF/BLE sensor (BLE adapter or SDR) covering each sensitive cell.
- [ ] Baseline of known radios captured; **new** address/vendor prefix alerts on.
- [ ] Alerts for: periodic advertising (beacon rhythm), GATT write bursts, mesh
      formation (multiple same-prefix nodes), fragmented manufacturer data, in-facility RSSI.
- [ ] Scan events fed to the AI Defender (`type:"ble"` → CC-7) and into the SIEM.

## E. Supply chain (L7)
- [ ] Procurement forbids undocumented radios; require attestation that field devices
      have no hidden BLE/cellular.
- [ ] New/returned devices checked against a known-good hardware inventory before install.

## F. Response readiness
- [ ] [IR-06](../docs/ir-playbooks/ir-06-rf-ble-covert-channel.md) printed and exercised.
- [ ] Direction-finding capability (RSSI walk / DF) available to locate an emitter.

> If B has any ❌ in an OT zone, assume the spectrum is an open door regardless of how
> well the wired network is segmented.
