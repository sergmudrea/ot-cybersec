# IR-02 — DNS-TXT Dead-Drop C2 (CC-1, Hive)

**Scenario.** An implant tasks/exfils over DNS — high-entropy labels and/or large
or frequent TXT responses — using DNS as a covert control plane because 53 is often
left open. Deliberately low-and-slow.

## Detect
- Triggers: Suricata `sid:9000002` (query to non-approved resolver), `sid:9000003`
  (high-volume TXT), DNS analytics (entropy, NXDOMAIN rate, rare/newly-seen domain).
- Confirm: which asset, which domain(s)/resolver, query cadence and data volume.

## Triage
- Does any OT asset have a legitimate reason to resolve externally? Usually no →
  confirmed covert channel.
- Estimate data moved (sum of TXT bytes) to gauge exfil vs tasking.
- Correlate with host signals (new process, persistence) and with long-window
  beacon periodicity — dead-drops are slow, so widen the window (hours/days).

## Contain (OT-safe)
1. Force all OT DNS through the **internal resolver only**; block direct 53/DoH/DoT
   egress at the IDMZ. This severs the channel without touching the control process.
2. Sinkhole the implicated domain(s) and any newly-registered sibling domains.
3. Isolate the host at its conduit; preserve before reboot.

## Preserve
- RAM image of the host (fileless-capable implant).
- Export DNS logs: full query/response history for the host, the domains, the
  resolver path. Record domains, name servers, TXT payloads as IoCs.
- Packet capture of ongoing DNS if still live.

## Eradicate
- Reimage host; rotate reachable credentials/keys.
- Add domains/name servers to sinkhole + blocklist; confirm internal-resolver-only
  policy is enforced plant-wide.

## Recover
- Restore known-good; verify integrity; reconnect behind enforced DNS policy.

## Learn
- Root cause is usually "OT could talk DNS to the world." Fix the resolver policy
  (L2) — blocking one domain is not the fix.
- Add/raise DNS entropy + TXT-volume analytics; lower thresholds given OT's low
  legitimate DNS baseline.
- Hunt historically: were there earlier low-and-slow queries that scored below
  threshold? Re-baseline.
