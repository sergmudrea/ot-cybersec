# Layer 2 — Egress Control & C2 Denial

> **Principle:** C2 frameworks live or die on reaching the operator. In OT, almost
> nothing has a legitimate reason to initiate outbound internet traffic. Make
> egress the smallest, most-watched door in the building.

Kills/blunts: **CC-1** (covert C2) and **CC-6** (LLM orchestration) directly.

## 2.1 Default-deny egress (the single highest-ROI control)

- All outbound traffic from OT zones is **denied by default**. Allow only
  enumerated flows (e.g. historian → specific IDMZ broker over a specific port).
- No OT asset reaches the internet directly. Any required cloud/update flow is
  brokered through the IDMZ with its own allowlist and inspection.
- Block categorically from OT: pastebins, Gist/raw.githubusercontent, messenger
  APIs (Telegram/Discord/Slack), public DNS resolvers, LLM/API endpoints,
  dynamic-DNS, newly-registered domains.

This one control neutralises **Swarm-A/B** (WSS/443 C2), **Hive** dead-drops
(Gist/DNS/bots), and **Artefact/Hive** LLM calls — regardless of how they mutate,
because they have nowhere to connect.

## 2.2 Defeating TLS/SNI fronting

Swarm C2 hides behind a benign cover site on :443. Counter it without decrypting
everything:

- **Egress only through an authenticated forward proxy** for the few flows allowed
  out of the IDMZ. No proxy = no 443 to the internet. A fronted WSS tunnel cannot
  traverse a proxy that only permits enumerated CONNECT hosts.
- **SNI/host allowlisting** at the proxy; log and alert on SNI/Host mismatch and on
  ESNI/ECH attempts (legitimate OT has none).
- **TLS fingerprinting (JA3/JA4, JARM).** Agent TLS stacks fingerprint differently
  from sanctioned clients. Alert on unknown JA3/JA4 leaving the IDMZ.
- **Selective TLS inspection** at the IDMZ boundary for brokered flows; pin
  expected certs for known endpoints.

## 2.3 DNS as a control plane

Hive can tunnel tasking/exfil in DNS TXT. DNS is also your best low-cost sensor.

- OT uses **internal resolvers only**; block direct :53/DoH/DoT to the internet.
- Alert on: high-entropy labels, long/abnormal TXT responses, high NXDOMAIN rate,
  high query volume to one domain, rare/newly-seen domains, DNS to non-approved
  resolvers.
- Sinkhole known-bad and newly-registered domains.

## 2.4 Beacon detection (works even when payload is encrypted)

C2 check-ins are periodic. You don't need to read the payload to catch the rhythm:
- Flag regular-interval connections (with/without jitter) to a single destination.
- Flag long-lived low-volume sessions (WSS keep-alive) and fixed-size periodic bursts.
- Baseline bytes-up/down ratios per asset; exfil skews the ratio.

## 2.5 Why this stops the reference adversaries

| Capability | Egress control that kills it |
|---|---|
| CC-1 WSS/443 fronted C2 | Default-deny + proxy-only egress + SNI allowlist + JA3/JA4 |
| CC-1 DNS TXT dead-drop | Internal resolver only + TXT entropy/volume alerts |
| CC-1 Gist/bot dead-drop | Category block of paste/messenger/raw-git from OT |
| CC-4 mutation | Irrelevant — control is on *destination reachability*, not payload bytes |
| CC-6 LLM orchestration | LLM/API endpoints unreachable from OT |

> Mutation (CC-4) cannot mutate its way around "you may not open a socket to the
> internet." That is why Layer 2 is where most of this threat class actually dies.
