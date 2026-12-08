# Layer 6 — Monitoring, Incident Response & Resilience

> **Principle:** assume something eventually gets in. Make sure you see it, can act
> without making the process unsafe, and can recover. Self-destruct (CC-2) and
> mutation (CC-4) both lose against durable, off-host evidence and rehearsed response.

## 6.1 Centralised, tamper-evident logging

- Stream logs off every host **in real time** to an OT-segment collector →
  SIEM/log store (append-only, access-controlled). Local wipe then loses nothing.
- Sources: host/EDR, Windows Security + Sysmon, Linux auditd, network IDS/NDR,
  conduit firewalls, proxy, DNS, authentication, controller-state monitor.
- Time-sync everything (NTP from an internal source) so correlation is sound.

## 6.2 Correlation that catches low-and-slow

Hive's asynchronous dead-drop tasking is deliberately slow and quiet. Correlate
weak signals across sources and over long windows:
- odd JA3/SNI leaving IDMZ **+** new outbound destination **+** new host socket
  **+** off-hours logon → one incident, not four shrugs.
- Long-window beacon scoring on conn logs; rare-domain + TXT-entropy from DNS.

## 6.3 OT-aware incident response

Priority order in OT is **Safety → Availability → Integrity → Confidentiality** —
the reverse of IT. Response must never make the process unsafe.

Per-scenario runbooks live in [`ir-playbooks/`](ir-playbooks/) (fronted C2,
DNS dead-drop, conduit pivot, fileless/self-destruct agent, autonomous action).

Playbook (summarised; expand per site):
1. **Detect & triage** — confirm scope from the SIEM; identify affected zones.
2. **Contain** — isolate at the conduit (Layer 1), not by yanking a controller
   mid-process. Use the IDMZ choke to cut egress first (kills C2 even if the agent
   lives). Fail processes to a safe state per engineering guidance.
3. **Preserve evidence** — capture volatile memory *before* reboot (beats
   self-destruct/fileless); snapshot network captures; export relevant logs.
4. **Eradicate** — reimage from golden image; reflash verified firmware; rotate
   all creds/keys that were in scope.
5. **Recover** — restore from known-good backups/configs; verify process integrity
   against physics before returning to production.
6. **Learn** — update baselines (Layer 4), conduits (Layer 1), allowlists (Layer 3).

## 6.4 Resilience & recovery

- Offline, versioned, integrity-checked backups of PLC logic, HMI projects,
  firmware, and configs. Test restores.
- Maintain a known-good configuration repository (golden images, signed firmware).
- Manual/fallback operating procedures so the plant can run safely if control
  systems must be taken down.

## 6.5 Exercise it

- Tabletop and (where safe) live drills against these exact scenarios: fronted C2
  from an EWS, DNS-TXT dead-drop, pivot attempt across a conduit, self-destructing
  agent, autonomous-action attempt.
- Measure: time-to-detect, time-to-contain, evidence captured before wipe.
- Threat-hunt proactively on the SIEM between drills using the Layer 4 hypotheses.

## 6.6 Why this closes the loop

- **Self-destruct (CC-2)** erases local disk, but memory capture + off-host logs
  already hold the evidence.
- **Mutation (CC-4)** changes future variants, but the correlated behavioural
  incident and captured artefacts let you update specs faster than it iterates.
- **Low-and-slow Hive tasking** is exactly what long-window correlation is for.
