# IR-05 — Autonomous / Unauthorized Process Action (CC-5, Artefact / Triad)

**Scenario.** An agent attempts a process-affecting action without a human gate:
an unexpected setpoint write, a PLC mode change (RUN→PROGRAM), a logic/firmware
download, or a method Call — potentially driven by an autonomous or self-evolving
system. **This is the highest-consequence class: it can affect physical safety.**

## Detect
- Triggers: `modbus-baseline.zeek` Unauthorized_Write; `s7comm-monitor.zeek`
  S7_CPU_Control / S7_Program_Transfer / S7_Unauthorized_Source;
  `opcua-monitor.zeek` OPCUA_Unauthorized_Write; controller-state monitor (mode
  change); process values outside safe envelope / failing a physics cross-check.
- A missing or bypassed entry in the agent decision-audit log is itself a signal.

## Triage — **safety first, immediately**
- Engage process/control engineering and operations **now**. Determine the physical
  state and trajectory of the process, not just the IT indicators.
- Establish: what action, on which controller/tag, from which source, did it take
  effect, and is the process currently within safe limits?
- Was the human gate (Layer 5) and controller key-switch supposed to prevent this?
  If it happened anyway, treat the gate as compromised/bypassed.

## Contain (SAFETY-led, OT-safe)
1. **Move the affected process to a safe state** per the plant's engineering
   procedure — operators/engineers lead this, security supports. Never take a
   safety or control action on your own judgment.
2. Revert unauthorized changes under engineering control: restore the known-good
   PLC logic/setpoints from the configuration repository; set the controller
   key-switch to a mode that blocks remote logic changes.
3. Isolate the source of the action at its conduit; revoke the credentials/role it
   used. Freeze the implicated agent/automation (kill-switch, Layer 5).

## Preserve
- Export the decision-audit log chain (who/what/why/inputs/outputs) — this is the
  core artifact for an autonomous-action incident.
- Capture controller change history (logic/firmware/mode events), the triggering
  network traffic, and RAM of the source host.
- Snapshot current vs known-good controller logic for diff.

## Eradicate
- Restore verified logic/firmware/config to every affected controller under
  engineering sign-off.
- Revoke/rebuild the offending agent's authority; if an external model was in the
  loop, confirm it is severed from OT (Layer 5 `external_models.reachable_from_ot: false`).
- Reimage the source host; rotate credentials.

## Recover
- Return to production only after engineering verifies process integrity against
  physics and the human gate + key-switch policy are re-proven.

## Learn
- Root cause: an agent had a path to a process-affecting action without a hard
  human/physical gate. Re-check
  [agent-authority-policy](../../policies/agent-authority-policy.example.yaml):
  irreversible actions must require human approval + key-switch, and least authority
  must leave no standing write path.
- Confirm every automated action is now logged to the audit schema; add the observed
  action pattern to Layer 4 controller-state detections.
- Drill this scenario specifically — it is the one where speed and a wrong security
  reflex can create a safety event.
