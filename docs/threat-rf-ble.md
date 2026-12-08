# CC-7 — Out-of-band RF / BLE covert channel & mesh

## The gap this closes

Layers 1–2 (segmentation, egress control) and most of the detections in this playbook
assume the adversary moves over **IP on the wire**. A **radio** channel does not touch
that wire. A BLE (or Wi-Fi-Direct, LoRa, cellular) link between devices — or a
device-to-device **mesh/cluster** that relays and **fragments** a payload across many
small advertisements — can carry C2 and exfil **straight past** a perfectly segmented,
default-deny-egress network. An air-gap of the *cable* is not an air-gap of the
*spectrum*.

Reference adversary: a BLE "adaptive cluster networking engine with fragmentation &
C2" — nodes that advertise, form a mesh, reassemble fragmented tasking, and relay it
hop-to-hop. We defend the **capability**, not that tool.

## Capability class

**CC-7 — Out-of-band / RF covert channel & mesh.** Any non-wired carrier used for C2,
exfil, or a relay fabric: BLE advertising/GATT, BLE mesh, Wi-Fi-Direct, classic BT,
LoRa, or a rogue cellular modem. Hallmarks: periodic advertising (a beacon by another
name), fragmentation/reassembly across small frames, device-to-device relay (mesh),
and custom GATT characteristics used as a tasking/exfil pipe.

Why it's dangerous in OT specifically: field devices, HMIs, and engineering laptops
often **ship with radios enabled**, and the OT team rarely monitors spectrum — so the
channel is both present and unwatched.

## Where it dies (and where it doesn't)

| Layer | Against CC-7 |
|---|---|
| **L0 Physical** | **Primary.** Disable/remove radios on OT assets; RF shielding of critical cells; physical sweeps. An air-gap must include the spectrum. |
| L1 Segmentation | **Blind** — RF doesn't cross a conduit. (Zone discipline still limits which hosts *have* radios.) |
| L2 Egress | **Blind** — RF never hits the egress proxy/DNS. This is the key teaching point: your best IP control doesn't see it. |
| **L3 Host** | **Primary.** Disable the BT/BLE stack on HMIs/EWS; block pairing; allowlist HID; EDR alerts on a radio being enabled. |
| **L4 Detection** | **Primary.** An **RF/BLE monitoring sensor** baselines known radios and alerts on new devices, periodic advertising, GATT write bursts, mesh formation, and fragmentation. Feeds the pipeline (`type:"ble"` events → CC-7). |
| L5 Governance | Agent never acts on a radio physically — it recommends; a human locates/kills it. |
| L6 IR | [`ir-playbooks/ir-06-rf-ble-covert-channel.md`](ir-playbooks/ir-06-rf-ble-covert-channel.md). |
| **L7 Program** | **Primary.** RF policy (no radios in OT zones unless justified), procurement (no hidden radios), periodic **TSCM** sweeps, supply-chain attestation. |

The shape of the lesson: CC-7 is beaten by **physical + host + spectrum-monitoring +
program** — exactly the layers that don't rely on seeing IP. If your whole program is
IP-centric, this is your blind spot.

## Detection approach (L4)

You need a radio sensor (a BLE-capable adapter or SDR) per sensitive cell. Baseline the
**known** radios (there should be few or none in OT), then alert on:

- a **new** BLE address / vendor prefix in an OT zone;
- **periodic advertising** at a fixed interval (beacon rhythm) — same idea as IP beacon
  scoring, on the BLE link layer;
- **GATT write bursts** to custom/undocumented characteristics (tasking/exfil pipe);
- **mesh formation** — several nodes sharing a vendor prefix / relaying;
- **fragmented** manufacturer-data that reassembles across advertisements;
- RSSI indicating the emitter is **inside** the facility.

See [`../detections/rf/README.md`](../detections/rf/README.md). Scan events feed the AI
Defender as `type:"ble"` records; the pipeline classifies them CC-7.

## The beacon-fragmentation covert channel

The hardest variant doesn't open an obvious connection at all. Every device
periodically broadcasts a **discovery / presence beacon** ("I'm here") — BLE
advertising, classic-BT EIR, Wi-Fi probe/beacon vendor IEs, even IR discovery. Those
frames have spare/vendor fields. The technique:

1. A tiny **fragment** is tucked into each presence beacon's spare bytes.
2. On the receiving host, a **malicious handler** keeps the leftover bytes it "doesn't
   know what to do with" and **accumulates** them, beacon after beacon.
3. Fragment by fragment a full payload is reassembled; a **final beacon** carries a
   **"run" trigger** that starts it.

No session, no egress, low-and-slow, spread across normal-looking "hello" traffic.

**Where it actually breaks — the receiver.** In a correct stack, unknown advertising
bytes are **discarded**. The attack *requires a cooperating handler* on the receiver
that persists and reassembles fragments. So defense is three independent cuts, any one
of which kills it:

- **Carrier (L0):** no radio → no beacons to ride. Disable/remove radios in OT zones.
- **Handler (L3):** no process may subscribe to raw advertising reports and accumulate
  state. Application allowlisting + EDR alert on anything reading raw HCI/advertising
  data. The handler is itself a fileless agent (CC-2) that needs the radio (CC-7) —
  kill it like any unauthorized executable.
- **Pattern (L4):** a presence beacon whose **payload changes across otherwise-identical
  advertisements** is the tell — plus a source emitting a long fragment sequence and a
  final trigger. The pipeline flags staged fragment-accumulation and raises a trigger
  beacon to **critical** (`type:"ble"` events; see the prototype sample
  `ble-beacon-fragments.jsonl`).

The reassembly happens on the receiver, so this is also why L3 host hardening matters
as much as spectrum monitoring: even if you miss the RF, a host with no handler and no
unauthorized execution has nothing to assemble or run.

## All air media: baseline-and-diff → carve → reverse-engineer

The beacon trick is one instance of a general method, and a well-built version is
**adaptive** across carriers: BLE, classic BT (EIR), Wi-Fi (probe/beacon vendor IEs),
IR (IrDA discovery), LoRa, plain radio. They all broadcast a standard "who's there / I'm
here". So the defensive method is general too:

1. **Monitor all inbound over-the-air frames** per medium (one sensor type per carrier).
2. **Baseline the standard discovery frame** for each medium — the normal "hello" has a
   known shape.
3. **Diff every inbound frame against that baseline.** A frame matching the template is a
   normal hello (informational). A frame carrying **bytes beyond the template** is the
   signal.
4. **Carve the delta** — the extra bytes beyond the standard broadcast — and treat it as
   a **suspect artifact**.
5. **Reverse-engineer the delta** with the [binary-triage](../ai-defender/skills/binary-triage/SKILL.md)
   analyzer: what does this frame want *beyond* saying hello? Capabilities, a trigger, a
   fragment index. Verdict → human.

The pipeline implements the first four as a deterministic pre-filter: RF sensor events
(`type:"rf"`, any `medium`; `type:"ble"` is an alias) are classified **CC-7**; a
`delta` beyond the baseline is flagged with a recommended "carve → binary-triage"
action; staged fragment-accumulation and a trigger escalate to critical; a clean
baseline hello is informational. See `ai-defender/prototype/samples/rf-multimedium.jsonl`.

**Adaptive both ways.** The attacker adapts the carrier and encoding; the defender
adapts the per-medium baselines and thresholds through the human-approved learning loop
(L7 / `learn`) — never self-applied, so the baselines can't be poisoned into silence.

## Containment is physical (and OT-safe)

You can't "block a packet" here. Contain by: disabling the radio on the bridging host,
RF-shielding or powering down the rogue peripheral, and **physically locating** the
emitter (direction-finding / RSSI walk) — never by ripping a live field device out
mid-process. Safety still leads (L6).
