#!/usr/bin/env bash
# send-escalations.sh — run the escalation check and email any notices.
#
# Reads the live approval-queue state (queue.json), computes which rising, unanswered
# incidents are past their severity-scaled timeout, and emails each one. This is a
# NOTIFICATION only — it never acts on OT. Wire your own SMTP via `msmtp`/`sendmail`
# (configure that separately; this script only pipes the message to it).
#
# Requires: the built `ot-defender` binary, jq, and a working `sendmail`-compatible MTA
# (e.g. msmtp). Intended to run on a timer (see systemd/ examples).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="${OT_DEFENDER_BIN:-$HERE/../prototype/target/debug/ot-defender}"
QUEUE="${OT_QUEUE:-/var/lib/ot-defender/queue.json}"
FALLBACK_EMAIL="${OT_SECOPS_EMAIL:-secops@example.com}"
MAILER="${OT_MAILER:-sendmail}"   # e.g. msmtp -t

NOTICES="$("$BIN" escalate "$QUEUE" --email "$FALLBACK_EMAIL")"

echo "$NOTICES" | jq -c '.[]' | while read -r n; do
  to="$(echo "$n"   | jq -r '.to')"
  item="$(echo "$n" | jq -r '.item_id')"
  sev="$(echo "$n"  | jq -r '.severity')"
  reason="$(echo "$n" | jq -r '.reason')"
  {
    echo "To: $to"
    echo "Subject: [OT-DEFENDER] Unanswered ${sev} incident ${item}"
    echo "Content-Type: text/plain; charset=utf-8"
    echo
    echo "$reason"
    echo
    echo "This is an escalation NOTICE only. No OT action has been or will be taken"
    echo "automatically. Please review ${item} in the approval queue."
  } | $MAILER
  echo "escalated $item -> $to" >&2
done
