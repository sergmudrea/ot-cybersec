# IEC 62443 Zones & Conduits — Design Checklist

A practical pass for building segmentation (Layer 1) that actually stops pivoting.
Aligns to IEC 62443-3-2 (risk assessment / zoning) and -3-3 (system requirements).

## 1. Define zones (62443-3-2)
- [ ] Group assets into zones by shared security requirements and consequence of
      compromise (e.g. Safety zone, Line-N control zone, Supervisory zone, IDMZ).
- [ ] Safety-instrumented systems (SIS) in their **own** zone, strongest isolation.
- [ ] Document each zone's assets, data flows, and trust level.

## 2. Assign Security Levels
- [ ] Set a target SL (SL-T, 1–4) per zone from the risk assessment.
- [ ] Record the capability SL of deployed controls; close gaps to reach SL-T.

## 3. Define conduits (the only inter-zone paths)
- [ ] Every inter-zone flow goes through an explicit conduit — no ad-hoc links.
- [ ] Each conduit has an enumerated allowlist: source, destination, protocol,
      port, direction. Default-deny everything else.
- [ ] No direct L3 (OT) ↔ L4/L5 (IT) flow — all brokered in the IDMZ (L3.5).
- [ ] Management plane (RDP/SSH/WinRM) into OT only from an IDMZ jump host.

## 4. IDMZ (L3.5) brokering
- [ ] Historian replicated to IT via IDMZ, not exposed directly.
- [ ] Patch/AV/update content staged in IDMZ, pulled by OT — OT never reaches internet.
- [ ] Jump host: hardened, MFA, session-recorded, just-in-time access, no split tunnel.

## 5. Micro-segmentation inside the cell/area
- [ ] HMIs reach only their own PLCs, not the whole plant (kills broad SOCKS5 pivot).
- [ ] Flat L2 broadcast domains broken up; east-west default-deny between cells.

## 6. Make conduits observable
- [ ] Mirror each conduit to Layer 4 sensors (Zeek/IDS).
- [ ] Alert on any protocol/peer not on the conduit allowlist (high fidelity).

## 7. Remote & vendor access
- [ ] Off by default; per-ticket, time-boxed, MFA, recorded, auto-revoked.
- [ ] No persistent vendor site-to-site tunnels; terminate in IDMZ only.

## 8. Verify & maintain
- [ ] Test the default-deny (attempt a disallowed flow; confirm drop + alert).
- [ ] Change control re-validates conduits on any topology change.
- [ ] Periodic review of SL-T vs achieved SL and of conduit allowlists for drift.
