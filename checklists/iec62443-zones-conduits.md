# IEC 62443 Zones & Conduits — Working Checklist

A practical pass for segmenting an OT environment and hardening the conduits that
the reference adversaries would pivot and beacon through.

## 1. Inventory & grouping
- [ ] Complete asset inventory (make/model/firmware/role/protocols) per cell.
- [ ] Group assets into **zones** by shared security requirement and function.
- [ ] Identify every existing communication path (observed, not assumed).

## 2. Define conduits
- [ ] For each inter-zone path, declare a **conduit** with an explicit allowlist:
      source, destination, protocol, port, direction, cadence.
- [ ] Default-deny everything not on a conduit allowlist; log drops.
- [ ] No L3↔L4 direct flow — all brokered through the **IDMZ (L3.5)**.

## 3. Security levels
- [ ] Assign SL-Target per zone (SL1–SL4) from a risk assessment.
- [ ] Verify achieved SL against SL-T; record gaps and remediation.

## 4. Micro-segmentation
- [ ] HMIs reach only their own cell's controllers, not plant-wide.
- [ ] Management plane (RDP/SSH/WinRM) only via IDMZ jump host; never IT-direct.
- [ ] East-west traffic within a zone minimised and monitored.

## 5. Remote access
- [ ] Vendor access terminates at IDMZ jump host (MFA, JIT, time-boxed, recorded).
- [ ] No split-tunnel; no standing site-to-site tunnels to vendor networks.

## 6. Monitoring hooks (feeds Layer 4/6)
- [ ] SPAN/tap at every conduit mirrored to OT IDS/NDR.
- [ ] Alert on any unenumerated peer/protocol/function-code on a conduit.
- [ ] Conduit firewall + DNS + proxy logs shipped to the SIEM.

## 7. Review
- [ ] Zones/conduits documented and version-controlled.
- [ ] Re-reviewed on every network change and at a fixed cadence.
