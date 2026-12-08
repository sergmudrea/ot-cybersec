# Layer 1 — Network Segmentation (Purdue + IEC 62443 zones & conduits)

> **Principle:** one foothold must not become the whole plant. Segmentation turns
> a breach into a contained incident and starves lateral movement.

Kills/blunts: **CC-3** (pivoting) primarily; constrains CC-1 reach and gives
Layer 4 clean choke points to watch.

## 1.1 The Purdue reference, in practice

| Level | Zone | Examples |
|---|---|---|
| L4/L5 | Enterprise / IT | ERP, email, internet |
| L3.5 | **IDMZ** | Historian replica, patch/AV staging, jump hosts, broker |
| L3 | Site operations | SCADA servers, engineering workstations |
| L2 | Area supervisory | HMIs, local historians |
| L1 | Control | PLCs, RTUs, controllers |
| L0 | Process | Sensors, actuators |

The **IDMZ (L3.5)** is the non-negotiable brokering layer between IT and OT.
*No direct L3↔L4 flow.* Everything terminates and is re-originated in the IDMZ.

## 1.2 Zones & conduits (IEC 62443-3-2/3-3)

- **Zone:** group of assets sharing security requirements (e.g. "Line 2 control").
- **Conduit:** the *only* sanctioned communication path between zones, with an
  explicit, enumerated allowlist of protocols, ports, directions, and endpoints.
- Assign each zone a target **Security Level (SL-T)**; verify achieved SL.

Design rules:
- **Default-deny between zones.** A conduit lists exactly which peers may talk
  which protocol in which direction. Everything else is dropped and logged.
- **Micro-segment the cell/area.** An HMI needs to reach its own PLCs, not every
  PLC in the plant. Flat L2 networks are what let a SOCKS5 pivot (CC-3) roam.
- **No management plane across zones.** RDP/SSH/WinRM into OT comes only from a
  hardened jump host in the IDMZ, never direct from IT.

## 1.3 Chokepoints for detection

Every conduit is a tap point. Mirror conduit traffic to the Layer 4 sensors
(Zeek/IDS). Because conduit traffic is enumerable, *any* unexpected protocol or
peer on a conduit is a high-fidelity alert — not noise.

## 1.4 Remote vendor access (the usual breach path)

- Terminate all vendor access in the IDMZ jump host — never a modem on the cell.
- Just-in-time: access is off by default, enabled per ticket, time-boxed, MFA,
  session-recorded, and revoked automatically.
- No split-tunnel; no persistent site-to-site tunnels to vendor networks.

## 1.5 Why this stops the reference adversaries

- **SOCKS5 pivot (Swarm-A/B):** a foothold in one micro-segment can only reach its
  enumerated peers. The pivot hits default-deny at the first conduit and lights up
  Layer 4.
- **Hive worker bees** calling home still must cross a conduit to reach egress;
  Layer 2 denies the egress, Layer 1 ensures they can't island-hop to find another.
- Segmentation converts CC-4 mutation into a non-issue at the conduit: we filter on
  *allowed peer+protocol*, which mutation can't fake.

See [`../checklists/iec62443-zones-conduits.md`](../checklists/iec62443-zones-conduits.md).
