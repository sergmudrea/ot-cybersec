//! Feedback / learning: turn human decisions into TUNING PROPOSALS. This is how the
//! system improves over time — but it NEVER self-applies. Every proposal is
//! change-controlled (L7) and requires human approval, so the agent cannot silently
//! rewrite its own detection thresholds (anti-drift / anti-poisoning, see the AI
//! Defender threat model).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A recorded human decision on a past incident.
#[derive(Deserialize, Debug)]
#[allow(dead_code)] // item_id/capability_class document the input shape; not used in aggregation
pub struct DecisionRecord {
    pub item_id: String,
    pub capability_class: String,
    pub indicator: String, // the thing that fired (destination, signature, peer, …)
    pub decision: String,  // approved | vetoed | approved_with_edits | deferred
}

#[derive(Serialize, Debug)]
pub struct TuningProposal {
    pub proposal_id: String,
    pub kind: String, // "suppress" | "reinforce"
    pub indicator: String,
    pub approved: usize,
    pub vetoed: usize,
    pub rationale: String,
    pub requires_human_approval: bool, // always true — change-controlled
}

/// Aggregate decisions per indicator and propose suppress/reinforce changes.
pub fn propose(records: &[DecisionRecord]) -> Vec<TuningProposal> {
    struct Tally {
        approved: usize,
        vetoed: usize,
    }
    let mut map: BTreeMap<String, Tally> = BTreeMap::new();
    for r in records {
        let t = map.entry(r.indicator.clone()).or_insert(Tally { approved: 0, vetoed: 0 });
        match r.decision.as_str() {
            "approved" | "approved_with_edits" => t.approved += 1,
            "vetoed" => t.vetoed += 1,
            _ => {}
        }
    }

    let mut out = Vec::new();
    let mut n = 0;
    for (indicator, t) in map {
        // Consistently vetoed as benign -> propose suppressing / allowlisting it.
        if t.vetoed >= 3 && t.approved == 0 {
            n += 1;
            out.push(TuningProposal {
                proposal_id: format!("tune-{:04}", n),
                kind: "suppress".into(),
                indicator: indicator.clone(),
                approved: t.approved,
                vetoed: t.vetoed,
                rationale: format!(
                    "Vetoed as benign {}x with no true positives; propose allowlisting/lowering its weight.",
                    t.vetoed
                ),
                requires_human_approval: true,
            });
        }
        // Consistently approved -> propose reinforcing it (raise confidence).
        if t.approved >= 3 && t.vetoed == 0 {
            n += 1;
            out.push(TuningProposal {
                proposal_id: format!("tune-{:04}", n),
                kind: "reinforce".into(),
                indicator,
                approved: t.approved,
                vetoed: t.vetoed,
                rationale: format!(
                    "Approved as a real incident {}x with no false positives; propose raising its confidence weight.",
                    t.approved
                ),
                requires_human_approval: true,
            });
        }
    }
    out
}
