# Layer 3 — Host Hardening & Application Allowlisting

> **Principle:** a fileless, self-destructing, cross-platform agent needs to
> *execute* and *persist*. On a host whose software inventory is fixed and
> enforced, there is nothing new allowed to run.

Kills/blunts: **CC-2** (fileless/in-memory agents) and **CC-5** (autonomous action
on the host). Supports CC-3 by denying the tools pivoting needs.

## 3.1 Application allowlisting (default-deny execution)

OT endpoints (HMI, EWS, SCADA, historian) run a **known, small** set of software.
Enforce it:

- Allowlist by publisher cert + path + hash (WDAC/AppLocker on Windows; fapolicyd
  or an OT-grade allowlisting agent on Linux). **Default-deny** everything else.
- Block script hosts and LOLBins not needed by the HMI role: PowerShell,
  wscript/cscript, mshta, regsvr32, bitsadmin, certutil, curl/wget where unused.
- Deny execution from user-writable/temp paths and removable media.

A cross-platform agent that isn't on the allowlist simply doesn't start — its
mutation (CC-4) is moot because allowlisting is positive ("only these"), not
negative ("not these bad ones").

## 3.2 Starving fileless / in-memory tradecraft

- Enable memory-integrity / exploit mitigations (HVCI, CFG, DEP/ASLR, CET where
  available); credential isolation (Credential Guard, LSASS protection).
- Constrained Language Mode + script-block & module logging for any PowerShell
  that must exist; log AMSI events.
- Behaviour-based EDR tuned for injection, hollowing, unsigned in-memory modules,
  and LSASS access — not just file signatures.
- Disable macros by policy; block Office child-process spawning.

## 3.3 Killing persistence and self-destruct's cover

Self-destruct (CC-2) erases the binary but not its *traces*. Make traces durable:
- Ship logs off-host in real time (see Layer 6) so wiping local disk loses nothing.
- Monitor autoruns/services/scheduled-tasks/WMI subscriptions/cron/systemd units;
  alert on any new persistence on a frozen host.
- File-integrity monitoring on system and application directories.

## 3.4 Deny the pivot's toolkit (CC-3 support)

- Host firewall: deny inbound/outbound not required by role (no ad-hoc listeners,
  no SOCKS). Alert on new listening sockets — a SOCKS5 pivot opens one.
- Disable unused remote-management services; no local admin reuse across hosts
  (unique LAPS-style credentials); strip cached creds.

## 3.5 Immutability where possible

- Read-only / golden-image HMIs and EWS; reboot-to-clean.
- Signed firmware and configuration for PLCs/controllers; enforce controller
  key-switch in RUN/REMOTE policy so logic changes require physical action.
- Verify firmware/signature on update; alert on unsigned or downgraded firmware.

## 3.6 Why this stops the reference adversaries

- **Swarm agents / Hive bees** can't execute (allowlist), can't stay resident
  (EDR + memory integrity), and their self-destruct can't erase off-host logs.
- **Triad mutation** is defeated by positive allowlisting — a never-before-seen
  variant is still "not on the list."
- **Artefact** autonomy on-host is bounded by least privilege: the account/role it
  would run under can't perform plant-affecting actions without crossing Layer 1/5.
