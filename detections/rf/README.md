# RF / BLE monitoring (L4, CC-7)

Wired sensors (Zeek/Suricata) never see a radio. To cover CC-7 you need a **spectrum
sensor** per sensitive cell and a baseline of what radios are normal (in OT, ideally
none).

## Method: baseline-and-diff across all air media
Cover every carrier, not just BLE: classic BT (EIR), Wi-Fi (probe/beacon vendor IEs),
IR (IrDA discovery), LoRa, plain radio. For each medium: baseline the standard
discovery/"hello" frame, diff every inbound frame against it, **carve the delta** (bytes
beyond the template) and hand it to **binary-triage (RE)** to see what the frame wants
beyond saying hello. A frame that matches the baseline is informational; a delta is the
signal. Emit events as `type:"rf"` with a `medium` and a `delta` field (`type:"ble"` is
an alias).

## Sensor
- A BLE-capable adapter (`hcitool`/`bluetoothctl`/BlueZ `btmon`, or a cross-platform BLE
  scanner) for BLE; an SDR (HackRF/RTL-SDR) for wider spectrum (Wi-Fi-Direct, LoRa,
  cellular presence).
- Place one per cell you care about; log passively. **Scanning is receive-only** — it
  listens, it does not transmit or connect.

## Baseline then alert (specification-based, like the OT protocol baselining)
Capture a clean window, enumerate the known radios, then alert on anything outside it:

- **New device** — a BLE address or vendor (OUI) prefix not in the baseline, in an OT zone.
- **Periodic advertising** — fixed-interval advertising is a beacon by another name
  (same logic as `beacon-scoring.zeek`, on the BLE link layer).
- **GATT write bursts** — writes to custom/undocumented characteristics = a tasking/exfil pipe.
- **Mesh formation** — several nodes sharing a vendor prefix, appearing/relaying together.
- **Fragmentation** — manufacturer-data that reassembles across many advertisements.
- **In-facility RSSI** — signal strong enough to be inside the perimeter.

### Beacon-fragmentation channel (the key pattern)
Presence beacons ("I'm here") should be **static** per device. The covert channel hides
a changing fragment in each one and reassembles on the receiver. Detect it by:

- **Mutating payload across identical beacons** — same address/type, but the
  manufacturer-specific / vendor-IE bytes change every interval. A legitimate beacon's
  payload does not drift; a drifting one is a fragment stream.
- **Long fragment sequence** — one source emitting many presence beacons with changing
  payloads (the pipeline flags staged fragment-accumulation at ≥3).
- **A "trigger" frame** — a final beacon that differs in shape/flags (the assembled
  payload's run command) → escalate to critical.
- **Static-field entropy** — high entropy in fields that are normally fixed.

Host-side companion check (L3): on receivers, alert on any process that subscribes to
**raw advertising reports** (raw HCI / scan callbacks) and keeps per-source state — that
is the reassembly handler the attack needs. No handler, no reassembly.

## Feed the pipeline
Emit each finding as a JSON-lines record the AI Defender ingests (`type:"ble"`); it
classifies them **CC-7** and drafts [IR-06](../../docs/ir-playbooks/ir-06-rf-ble-covert-channel.md).
Shape (see `ai-defender/prototype/samples/ble-scan.jsonl`):

```json
{"type":"ble","ts":"...","scanner":"rf-sensor-cell2","addr":"C4:7C:8D:AA:BB:01",
 "name":"","rssi":-52,"adv_interval_ms":300,"event":"adv|gatt_write|mesh","note":"..."}
```

Run it:

```bash
ot-defender triage ble-scan.jsonl
```

## Notes
- This is **defensive, receive-only** monitoring and baselining — not RF transmission,
  jamming, or connecting to devices.
- Containment of a detected emitter is **physical** (locate, disable the host radio,
  shield/remove the device) — see IR-06. The monitor only detects and recommends.
