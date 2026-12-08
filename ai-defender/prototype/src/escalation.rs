//! Escalation: if the human hasn't responded to a queued incident within a
//! severity-scaled timeout AND the incident is still escalating, notify them by
//! email. This is a NOTIFICATION only — it never acts on OT, never contains, never
//! changes anything. It just makes sure a rising situation doesn't sit unseen.

use serde::{Deserialize, Serialize};

/// One queued incident's operational state (separate from the full approval item).
#[derive(Deserialize, Debug)]
pub struct QueueEntry {
    pub item_id: String,
    pub severity: String,
    pub created_ts: f64, // epoch seconds when the item was queued
    pub responded: bool, // has a human decided yet?
    pub escalating: bool, // are new corroborating events still arriving / severity rising?
    #[serde(default)]
    pub admin_email: Option<String>,
}

#[derive(Serialize, Debug)]
pub struct EscalationNotice {
    pub item_id: String,
    pub action: String, // always "email" — a notification, never an OT action
    pub to: String,
    pub severity: String,
    pub waited_seconds: i64,
    pub reason: String,
}

/// Severity-scaled wait before escalating (seconds). Tune to your SLAs.
fn timeout_secs(severity: &str) -> f64 {
    match severity {
        "critical" => 300.0,  // 5 min
        "high" => 900.0,      // 15 min
        "medium" => 3600.0,   // 60 min
        _ => 14400.0,         // low: 4 h
    }
}

/// Decide which queued items need an email escalation at time `now`.
/// Rule: not yet responded to, still escalating, and waited past the timeout.
pub fn decide(entries: &[QueueEntry], now: f64, default_email: &str) -> Vec<EscalationNotice> {
    let mut out = Vec::new();
    for e in entries {
        if e.responded || !e.escalating {
            continue;
        }
        let waited = now - e.created_ts;
        if waited >= timeout_secs(&e.severity) {
            let to = e.admin_email.clone().unwrap_or_else(|| default_email.to_string());
            out.push(EscalationNotice {
                item_id: e.item_id.clone(),
                action: "email".into(),
                to,
                severity: e.severity.clone(),
                waited_seconds: waited as i64,
                reason: format!(
                    "No operator response after {:.0}s on a {} incident that is still escalating",
                    waited, e.severity
                ),
            });
        }
    }
    out
}
