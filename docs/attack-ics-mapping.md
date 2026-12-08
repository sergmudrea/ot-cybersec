# MITRE ATT&CK for ICS — Control & Detection Mapping

Maps this playbook's capability classes, defensive controls, and detections to
[MITRE ATT&CK for ICS](https://attack.mitre.org/matrices/ics/) techniques. Use it
to show coverage, find gaps, and speak the same language as assessors and SOCs.

> Technique IDs are from ATT&CK for ICS. Verify against the current ATT&CK version
> for your reporting period — IDs and scope evolve.

## 1. Capability class → ATT&CK for ICS techniques

| Capability class | Representative ATT&CK for ICS techniques |
|---|---|
| **CC-1** Covert C2 over legit channels | T0885 Commonly Used Port · T0884 Connection Proxy · T0869 Standard Application Layer Protocol |
| **CC-2** Fileless / self-destruct agent | T0872 Indicator Removal on Host · T0871 Execution through API · T0873 Project File Infection |
| **CC-3** Pivot / lateral movement | T0866 Exploitation of Remote Services · T0859 Valid Accounts · T0812 Default Credentials · T0886 Remote Services |
| **CC-4** Signature-evading mutation | T0851 Rootkit · T0872 Indicator Removal on Host (evasion posture; mutation is a property, not a single technique) |
| **CC-5** Autonomous process action | T0831 Manipulation of Control · T0836 Modify Parameter · T0821 Modify Controller Tasking · T0858 Change Operating Mode · T0843 Program Download |
| **CC-6** LLM orchestration | (enabler for the above; no ICS technique of its own — governed at L5 and cut at L2) |
| **CC-7** RF/BLE covert channel & mesh | T0860 Wireless Compromise · T0887 Wireless Sniffing (out-of-band carrier; bypasses IP controls) |

## 2. ATT&CK for ICS tactic → defending layers

| ICS Tactic | Techniques (examples) | Layers that counter |
|---|---|---|
| Initial Access | T0886 Remote Services · T0822 External Remote Services · T0847 Replication via Removable Media | L0 (media), L1 (vendor access/IDMZ), L2 |
| Execution | T0871 Execution through API · T0807 Command-Line Interface · T0853 Scripting | L3 (allowlisting, LOLBin block) |
| Persistence | T0889 Modify Program · T0839 Module Firmware | L3, L4 (controller-state), L6 (off-host logs) |
| Privilege Esc. / Evasion | T0890 Exploitation for Priv Esc · T0851 Rootkit · T0872 Indicator Removal | L3, L4, L6 |
| Discovery | T0842 Network Sniffing · T0846 Remote System Discovery | L1 (segmentation), L4 (scan detection) |
| Lateral Movement | T0866 Exploitation of Remote Services · T0859 Valid Accounts | L1 (conduits), L3 (no cred reuse), L4 |
| Command and Control | T0885 Commonly Used Port · T0884 Connection Proxy · T0869 Std App Layer Protocol | **L0, L2** (primary), L4 (beacon) |
| Inhibit Response Function | T0881 Service Stop · T0857 System Firmware · T0838 Modify Alarm Settings | L3, L4, L5, L6 |
| Impair Process Control | T0836 Modify Parameter · T0831 Manipulation of Control · T0855 Unauthorized Command Message | **L5** (human gate), L4, L1 |
| Impact | T0828 Loss of Productivity · T0826 Loss of Availability · T0880 Loss of Safety | L0, L5, L6 (resilience/IR) |

## 3. Detection → technique coverage

| Detection artifact | Techniques detected |
|---|---|
| `detections/suricata/egress-c2-heuristics.rules` | T0885, T0884, T0869 (C2 egress, proxy/fronting, DNS channel) |
| `detections/zeek/scripts/beacon-scoring.zeek` | T0885, T0884 (periodic C2 beacon, encrypted-safe) |
| `detections/zeek/scripts/modbus-baseline.zeek` | T0855 Unauthorized Command Message · T0836 Modify Parameter · T0846 Remote System Discovery |
| `detections/zeek/scripts/s7comm-monitor.zeek` | T0858 Change Operating Mode · T0843 Program Download · T0821 Modify Controller Tasking |
| `detections/zeek/scripts/opcua-monitor.zeek` | T0855 Unauthorized Command Message · T0836 Modify Parameter (Write/Call); insecure session = MITM enabler |
| `detections/sigma/new_persistence_frozen_host.yml` | T0889 Modify Program (host persistence) |
| `detections/sigma/lolbin_exec_on_hmi.yml` | T0807 Command-Line Interface · T0853 Scripting · T0871 Execution through API |
| `detections/sigma/new_outbound_listener_socks_pivot.yml` | T0884 Connection Proxy · T0866 Exploitation of Remote Services (pivot) |
| controller-state monitoring (L4 doc / Zeek) | T0858, T0843, T0821, T0839 Module Firmware |
| RF/BLE monitoring (`detections/rf/`) | T0860 Wireless Compromise · T0887 Wireless Sniffing |

## 4. Control → technique mitigation (coverage summary)

| Control (layer) | Mitigates (examples) |
|---|---|
| Physical isolation / data diode (L0) | T0822, T0847, and all C2 (no path) |
| Zones & conduits (L1) | T0866, T0886, T0842, T0846 |
| Default-deny egress + proxy/SNI/JA3 (L2) | T0885, T0884, T0869 |
| App allowlisting + memory integrity (L3) | T0807, T0853, T0871, T0851 |
| Spec-based protocol baselining (L4) | T0855, T0836, T0858, T0843, T0821 |
| Human gate + key-switch + least authority (L5) | T0831, T0836, T0821, T0858, T0881 |
| Off-host logging + OT-safe IR + resilience (L6) | T0872, T0826, T0880 (detect/recover) |

## 5. Known gaps to track

- **Field-bus / L0-process attacks** below the monitored conduits (analog spoofing,
  direct I/O) — add process-value physics cross-checks (L4) and sensor redundancy.
- **Supply-chain / firmware implants** (T0839, T0857) — covered partially by signed
  firmware (L3) and firmware-change detection (L4); add vendor SBOM/attestation.
- **Mutation (CC-4)** maps to no single technique — coverage is the *approach*
  (positive allowlisting, behaviour) rather than a rule; verify by drill, not by ID.
