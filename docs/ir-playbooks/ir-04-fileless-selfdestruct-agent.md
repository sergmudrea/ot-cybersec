# IR-04 — Fileless, Self-Destructing Agent (CC-2, Hive / Swarm)

**Scenario.** An in-memory agent runs on a host with minimal disk footprint and a
self-destruct command that wipes it on demand. Signals: LOLBin/script-host exec on
an HMI, injection/hollowing alerts, a new service/task, or an EDR memory alert —
possibly with little or no file on disk.

## Detect
- Triggers: Sigma `lolbin_exec_on_hmi`, `new_persistence_frozen_host`, EDR
  injection/unsigned-in-memory-module alerts, AMSI/script-block logs.
- Confirm: which host, what executed, parent→child chain, any network egress
  (cross-link IR-01/02).

## Triage — **speed matters: evidence is volatile**
- Assume the agent can self-destruct at any moment. Prioritize **evidence capture
  over tidy containment** — but never at the cost of process safety.
- Determine if it has acted on the process (writes/mode changes → escalate to IR-05)
  or only established presence.

## Contain (OT-safe) + Preserve — do these tightly together
1. **Capture volatile memory FIRST** (RAM image) while the host is still live — this
   is the whole game against self-destruct and fileless tradecraft. Do not reboot.
2. Then **network-isolate at the conduit** to stop tasking/egress. Cutting the
   network may trigger self-destruct, which is why memory capture comes first.
3. Collect: process tree, loaded modules, injected regions, new persistence
   (service/task/WMI/cron/systemd), and the off-host logs already shipped (these
   survive the wipe — Layer 6's core value here).

## Eradicate
- Reimage from golden image — do not attempt in-place cleaning of a fileless agent.
- Reflash verified firmware if a controller/embedded device is implicated.
- Rotate all reachable credentials/keys; remove discovered persistence across hosts.

## Recover
- Restore known-good; verify integrity; reconnect behind L3 hardening
  (application allowlisting, memory integrity) so a re-dropped variant can't execute.

## Learn
- Root cause is usually execution allowed where it shouldn't be. Confirm
  **application allowlisting (default-deny execution)** on the host class — that, not
  a signature, is what stops the next (mutated) variant.
- Verify off-host logging captured enough despite the wipe; if gaps, raise log
  shipping coverage/rate.
- Add observed LOLBin/parent-child patterns to detections; tabletop a self-destruct
  mid-response to drill the "memory first" reflex.
