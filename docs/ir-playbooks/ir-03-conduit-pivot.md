# IR-03 — Conduit Pivot / Lateral Movement (CC-3, Swarm-A/B)

**Scenario.** A foothold tries to reach deeper zones — SOCKS5/tunnel pivoting,
scanning, or unexpected protocols/peers appearing on a conduit. The goal is to go
from one compromised host to the control or safety zone.

## Detect
- Triggers: Zeek conduit alerts (new peer pair, unexpected protocol/function —
  `modbus-baseline.zeek` Unexpected_Peer, `s7comm`/`opcua` peer notices), Sigma
  `new_outbound_listener_socks_pivot` (new listener/outbound), IDS scan patterns.
- Confirm: source host, attempted destinations/zones, protocols used.

## Triage
- Map the attempted reach against the 62443 conduit allowlist — anything off-list
  is the incident. Determine how far it got (did any flow succeed?).
- Identify the entry foothold (likely an EWS/HMI — cross-link IR-01/IR-04).
- Flag whether any **control or safety zone** was targeted → raise severity.

## Contain (OT-safe)
1. **Tighten/close the conduit** the pivot is using — default-deny already should
   have blocked it; confirm and remove any stale allow entry being abused.
2. Isolate the source host at its conduit. Do **not** disconnect targeted
   controllers mid-process; instead block the pivot path to them.
3. If a control/safety zone flow succeeded, engage process engineering to move the
   affected process to a safe state per plant procedure before any device action.

## Preserve
- RAM image + EDR timeline of the source host; capture the new listener/socket.
- Conduit packet captures showing the pivot attempts; export conn logs and the
  peer/protocol anomalies as evidence.
- Record which credentials were used/attempted for lateral auth.

## Eradicate
- Reimage source host; rotate every credential it held and any it reached
  (assume lateral cred theft); remove cached creds; reset affected service accounts.
- Re-verify micro-segmentation: the HMI should reach only its own PLCs.

## Recover
- Restore known-good hosts; verify controller logic/firmware integrity in any zone
  the pivot touched before returning to production.
- Reconnect only behind confirmed conduit allowlists and micro-segmentation.

## Learn
- Root cause is segmentation drift or a flat L2 segment. Re-run the
  [zones & conduits checklist](../../checklists/iec62443-zones-conduits.md).
- Add the observed scan/pivot pattern to Zeek baselining; test the default-deny by
  replaying a disallowed flow and confirming drop + alert.
