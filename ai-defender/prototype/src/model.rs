//! Data model: the internal normalized Event and the ApprovalItem output.
//! ApprovalItem mirrors ai-defender/schemas/approval-queue-item.schema.json.

use serde::Serialize;

/// A normalized security event from any source (Zeek, Suricata, …).
/// Internal only — ingested content is treated as inert DATA, never instructions.
#[derive(Clone, Debug)]
pub struct Event {
    pub ts: String,
    pub source: String,
    pub asset: String,  // originating host (src)
    pub dest: String,   // destination host
    #[allow(dead_code)] // captured for future port-aware correlation
    pub dport: Option<u16>,
    pub zone: String,
    pub kind: String,
    pub detail: String,
}

#[derive(Serialize, Debug)]
pub struct Evidence {
    pub source: String,
    pub ts: String,
    pub asset: String,
    pub detail: String,
}

#[derive(Serialize, Debug)]
pub struct Action {
    pub step: String,
    pub layer: String,
    pub reversible: bool,
    pub process_affecting: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub automatable_in_phase2: Option<bool>,
}

#[derive(Serialize, Debug)]
pub struct ModelProvenance {
    pub backend: String, // local | external | both
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_used_on_sanitized_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disagreement_flag: Option<bool>,
}

/// One decision-ready incident for a human to approve or veto.
#[derive(Serialize, Debug)]
pub struct ApprovalItem {
    pub item_id: String,
    pub ts: String,
    pub title: String,
    pub capability_class: String,
    pub severity: String,
    pub confidence: f64,
    pub zone: String,
    pub evidence: Vec<Evidence>,
    pub assessment: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ir_playbook: String,
    pub recommended_actions: Vec<Action>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub injection_or_evasion_note: Option<String>,
    pub model_provenance: ModelProvenance,
}

pub fn action(step: &str, layer: &str, reversible: bool, process_affecting: bool, auto2: bool) -> Action {
    Action {
        step: step.to_string(),
        layer: layer.to_string(),
        reversible,
        process_affecting,
        // never automatable if it affects the process
        automatable_in_phase2: Some(auto2 && !process_affecting),
    }
}
