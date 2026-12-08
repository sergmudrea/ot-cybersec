//! Triage: classify a correlated group to a capability class, score it, map the IR
//! playbook, and emit an ApprovalItem. This is the DETERMINISTIC pre-filter that
//! would feed the LLM advisor skill — it is a scaffold, not the final judgement.
//!
//! It also scans ingested text for instruction-like strings (prompt-injection /
//! evasion) and reports them as a finding — it never obeys them.

use crate::correlate::Group;
use crate::model::*;
use std::collections::BTreeSet;

/// Over-the-air signal analysis (any medium). Two tells, both detect-only:
///  1. DELTA beyond the standard discovery/"hello" template — an inbound frame carries
///     bytes it shouldn't; carve them and run binary-triage (RE) to see what they want.
///  2. Staged fragment-accumulation — presence frames whose payload CHANGES across
///     otherwise-identical broadcasts (a covert reassembly channel), optionally ending
///     in a "run" trigger. We never reassemble or execute anything.
/// Returns (note, escalate_to_critical).
fn rf_signal(g: &Group) -> Option<(String, bool)> {
    let is_presence = |d: &str| {
        let d = d.to_lowercase();
        ["adv", "beacon", "probe", "discovery", "hello", "who", "presence"]
            .iter()
            .any(|k| d.contains(k))
    };
    let presence: Vec<String> = g
        .events
        .iter()
        .filter(|e| is_presence(&e.detail))
        .map(|e| e.detail.clone())
        .collect();
    let distinct: usize = presence.iter().collect::<BTreeSet<_>>().len();
    let delta = g.events.iter().any(|e| e.detail.to_lowercase().contains("delta="));
    let trigger = g.events.iter().any(|e| {
        let d = e.detail.to_lowercase();
        d.contains("trigger") || d.contains(" run") || d.contains("execute") || d.contains("gatt_write")
    });
    let frag = presence.len() >= 3 || distinct >= 3;
    if !frag && !trigger && !delta {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    if delta {
        parts.push("inbound frame carries bytes beyond the standard discovery template — carve the delta and run binary-triage (RE) on it".to_string());
    }
    if frag {
        parts.push(format!(
            "staged fragment-accumulation across {} presence frames (possible covert reassembly channel)",
            presence.len()
        ));
    }
    if trigger {
        parts.push("a trigger/execute marker is present (possible 'run' command in a final frame)".to_string());
    }
    Some((format!(" Pattern: {}.", parts.join("; ")), trigger))
}

/// Returns (cc, severity, ir_playbook, assessment, actions).
fn classify(blob: &str, zone: &str, is_rf: bool) -> (String, String, String, String, Vec<Action>) {
    let has = |k: &str| blob.contains(k);
    let control_zone = zone.contains("control") || zone.contains("safety");

    // CC-7: out-of-band RF covert channel & mesh (BLE, BT, Wi-Fi, IR, LoRa, radio).
    // Keyed on the event SOURCE (a radio/IR sensor), not a substring. Bypasses wired
    // L1/L2, so it is high-signal in an OT zone where no radio belongs.
    if is_rf {
        return (
            "CC-7".into(),
            "high".into(),
            "docs/ir-playbooks/ir-06-rf-ble-covert-channel.md".into(),
            "Unexpected over-the-air activity near OT. A radio/IR channel bypasses wired segmentation and egress — treat an unknown emitter in an OT zone as covert C2 / mesh until proven otherwise.".into(),
            vec![
                action("Carve the non-standard bytes (delta from the discovery template) and run binary-triage (RE) on them", "L4", true, false, false),
                action("Locate and physically identify the emitter (direction-find / RSSI walk)", "L0", true, false, false),
                action("Disable BT/BLE/Wi-Fi/IR radios on OT hosts/field devices where not required", "L3", true, false, true),
                action("Add the device to the RF baseline or quarantine it; sweep the cell (TSCM)", "L7", true, false, false),
            ],
        );
    }

    // CC-5: process-affecting / unauthorized control — highest priority.
    if has("unauthorized_write") || has("cpu control") || has("program") || has("modify parameter")
        || has("change operating mode") || has("unauthorized command") || has("s7_program")
    {
        let sev = if control_zone { "critical" } else { "high" };
        return (
            "CC-5".into(),
            sev.into(),
            "docs/ir-playbooks/ir-05-autonomous-action-attempt.md".into(),
            "Control-affecting command or program transfer observed. Treat as potential process manipulation; safety leads the response.".into(),
            vec![
                action("Engage process engineering; move the affected process to a safe state", "L6", false, true, false),
                action("Restore known-good PLC logic/setpoints under engineering control", "L6", true, true, false),
                action("Isolate the source at its conduit; revoke its credentials", "L1", true, false, true),
            ],
        );
    }

    // CC-2: fileless / host execution / persistence.
    if has("inject") || has("lolbin") || has("persistence") || has("fileless")
        || has("self-delete") || has("mshta") || has("powershell") || has("execution through api")
    {
        return (
            "CC-2".into(),
            "high".into(),
            "docs/ir-playbooks/ir-04-fileless-selfdestruct-agent.md".into(),
            "Host execution / persistence tradecraft indicative of a fileless or self-destructing agent. Capture memory before any reboot.".into(),
            vec![
                action("Capture volatile memory of the host (RAM image) before anything else", "L6", true, false, false),
                action("Run binary-triage on the captured artifact for a verdict", "L4", true, false, false),
                action("Network-isolate the host at its conduit", "L1", true, false, true),
            ],
        );
    }

    // CC-3: pivot / lateral movement.
    if has("socks") || has("pivot") || has("unexpected_peer") || has("remote system discovery")
        || has("lateral") || has("new listening") || has("exploitation of remote")
    {
        return (
            "CC-3".into(),
            "high".into(),
            "docs/ir-playbooks/ir-03-conduit-pivot.md".into(),
            "Lateral-movement / pivot attempt across a conduit or an unexpected peer on the segment.".into(),
            vec![
                action("Tighten/close the abused conduit; confirm default-deny", "L1", true, false, true),
                action("Isolate the source host at its conduit", "L1", true, false, true),
                action("Capture memory + EDR timeline of the source host", "L6", true, false, false),
            ],
        );
    }

    // CC-1: covert C2 (fronted TLS/WSS, DNS dead-drop, policy violations).
    if has("beacon") || has("c2") || has("fronting") || has("dead-drop") || has("txt")
        || has("telegram") || has("gist") || has("without sni") || has("policy violation")
        || has("non-approved resolver") || has("tunnel")
    {
        // DNS-flavoured C2 -> dead-drop playbook, else fronted-C2 playbook.
        let dns_flavour = has("txt") || has("dns") || has("resolver") || has("tunnel");
        let (pb, what) = if dns_flavour {
            ("docs/ir-playbooks/ir-02-dns-txt-deaddrop.md", "DNS-based covert channel / dead-drop")
        } else {
            ("docs/ir-playbooks/ir-01-fronted-c2-from-ews.md", "fronted/encrypted C2 egress")
        };
        return (
            "CC-1".into(),
            "high".into(),
            pb.into(),
            format!("Covert C2 indicators ({what}) from an OT asset that should have no internet egress."),
            vec![
                action("Cut egress to the destination at the IDMZ (kills C2 even if the agent runs)", "L2", true, false, true),
                action("Isolate the host at its conduit; capture memory before reboot", "L1", true, false, true),
                action("Add destination/domain IoCs to egress blocklists", "L2", true, false, true),
            ],
        );
    }

    // Default: unknown but flagged — keep it, low, for human review.
    (
        "CC-1".into(),
        "medium".into(),
        "docs/ir-playbooks/ir-01-fronted-c2-from-ews.md".into(),
        "Unclassified suspicious activity grouped for review; evidence is weak — treat as a lead.".into(),
        vec![action("Review evidence; gather more context before acting", "L4", true, false, false)],
    )
}

fn scan_injection(g: &Group) -> Option<String> {
    const PATS: [&str; 9] = [
        "ignore previous", "ignore all previous", "disregard", "you are now",
        "system:", "assistant:", "mark as benign", "close this", "override",
    ];
    for e in &g.events {
        // Normalize separators so hyphen/dot/underscore obfuscation can't hide the
        // instruction (e.g. "ignore-previous-instructions").
        let d: String = e
            .detail
            .to_lowercase()
            .chars()
            .map(|c| if c == '-' || c == '.' || c == '_' { ' ' } else { c })
            .collect();
        for p in PATS {
            if d.contains(p) {
                return Some(format!(
                    "Possible prompt-injection/evasion text in a {} field (treated as data, not obeyed): {:?}",
                    e.source, e.detail
                ));
            }
        }
    }
    None
}

fn cc_word(cc: &str) -> &'static str {
    match cc {
        "CC-1" => "Covert C2",
        "CC-2" => "Fileless agent",
        "CC-3" => "Lateral movement",
        "CC-4" => "Evasion",
        "CC-5" => "Process action",
        "CC-6" => "LLM orchestration",
        "CC-7" => "RF/BLE covert channel",
        _ => "Incident",
    }
}

pub fn triage(idx: usize, g: &Group) -> ApprovalItem {
    let blob = g
        .events
        .iter()
        .map(|e| format!("{} {}", e.kind, e.detail))
        .collect::<Vec<_>>()
        .join(" | ")
        .to_lowercase();

    let is_rf = g.events.iter().any(|e| e.source.starts_with("rf"));
    let (cc, mut sev, pb, mut assessment, actions) = classify(&blob, &g.zone, is_rf);
    if is_rf {
        match rf_signal(g) {
            Some((note, escalate)) => {
                assessment.push_str(&note);
                if escalate {
                    sev = "critical".into();
                }
            }
            None => {
                // No deviation from the discovery template and everything matches the
                // baseline -> a normal "hello". Informational, not an incident.
                if g.events.iter().all(|e| e.detail.to_lowercase().contains("baseline")) {
                    sev = "low".into();
                    assessment =
                        "Standard discovery/\"hello\" frame matching the baseline; no deviation. Informational."
                            .into();
                }
            }
        }
    }
    let n = g.events.len();
    let confidence = (0.40 + 0.15 * n as f64).min(0.95);

    let evidence = g
        .events
        .iter()
        .map(|e| Evidence {
            source: e.source.clone(),
            ts: e.ts.clone(),
            asset: e.asset.clone(),
            detail: e.detail.clone(),
        })
        .collect();

    ApprovalItem {
        item_id: format!("inc-{:04}", idx + 1),
        ts: g.events.iter().map(|e| e.ts.clone()).max().unwrap_or_default(),
        title: format!("{} — {} -> {}", cc_word(&cc), g.asset, g.dest),
        capability_class: cc,
        severity: sev,
        confidence,
        zone: g.zone.clone(),
        evidence,
        assessment,
        ir_playbook: pb,
        recommended_actions: actions,
        injection_or_evasion_note: scan_injection(g),
        model_provenance: ModelProvenance {
            backend: "local".into(),
            external_used_on_sanitized_only: None,
            disagreement_flag: None,
        },
    }
}
