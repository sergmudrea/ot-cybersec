//! ot-defender — reference prototype of the AI Defender pipeline (Phase 1 pre-filter).
//!
//! ingest (Zeek/Suricata JSON-lines) -> correlate -> triage -> emit approval-queue
//! items (JSON) for a human to approve. Deterministic; executes NOTHING. It is the
//! scaffold that feeds the LLM advisor skill, and a worked example of the design:
//! ingested telemetry is treated as DATA, never as instructions.
//!
//! Usage:
//!   ot-defender <events.jsonl> [more.jsonl ...]
//! Output: a JSON array of approval-queue items on stdout.

mod correlate;
mod ingest;
mod model;
mod triage;

use std::env;
use std::process;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: ot-defender <events.jsonl> [more.jsonl ...]");
        eprintln!("reads Zeek/Suricata JSON-lines telemetry, emits approval-queue items as JSON");
        process::exit(2);
    }

    let mut events = Vec::new();
    for path in &args {
        match ingest::load(path) {
            Ok(mut e) => events.append(&mut e),
            Err(err) => eprintln!("warn: {}: {}", path, err),
        }
    }

    if events.is_empty() {
        eprintln!("no events parsed from {} file(s)", args.len());
        process::exit(1);
    }

    let groups = correlate::correlate(&events);
    let items: Vec<model::ApprovalItem> = groups
        .iter()
        .enumerate()
        .map(|(i, g)| triage::triage(i, g))
        .collect();

    eprintln!(
        "parsed {} events -> {} candidate incident(s)",
        events.len(),
        items.len()
    );
    println!("{}", serde_json::to_string_pretty(&items).unwrap());
}
