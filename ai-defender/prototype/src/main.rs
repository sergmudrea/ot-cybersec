//! ot-defender — reference prototype of the AI Defender loop (Phase 1).
//!
//! Subcommands wire the pieces together so they interact and improve:
//!   triage   <events.jsonl ...>   ingest → correlate → triage → approval-queue items
//!   escalate <queue.json> [--now <epoch>] [--email <addr>]
//!                                 email the admin when a rising incident sits unanswered
//!   learn    <decisions.json>     turn human decisions into (human-approved) tuning proposals
//!
//! Everything is deterministic and executes NOTHING on OT. Ingested telemetry is
//! treated as DATA, never as instructions.

mod correlate;
mod escalation;
mod feedback;
mod ingest;
mod model;
mod triage;

use std::env;
use std::fs;
use std::process;

fn main() {
    let mut args = env::args().skip(1);
    let cmd = args.next().unwrap_or_default();
    let rest: Vec<String> = args.collect();
    match cmd.as_str() {
        "triage" => cmd_triage(&rest),
        "escalate" => cmd_escalate(&rest),
        "learn" => cmd_learn(&rest),
        _ => {
            eprintln!("usage: ot-defender <triage|escalate|learn> ...");
            eprintln!("  triage   <events.jsonl ...>              -> approval-queue items (JSON)");
            eprintln!("  escalate <queue.json> [--now N] [--email a@b]  -> email escalations (JSON)");
            eprintln!("  learn    <decisions.json>                -> tuning proposals (JSON)");
            process::exit(2);
        }
    }
}

fn cmd_triage(files: &[String]) {
    if files.is_empty() {
        eprintln!("triage: need at least one events file");
        process::exit(2);
    }
    let mut events = Vec::new();
    for path in files {
        match ingest::load(path) {
            Ok(mut e) => events.append(&mut e),
            Err(err) => eprintln!("warn: {}: {}", path, err),
        }
    }
    if events.is_empty() {
        eprintln!("no events parsed");
        process::exit(1);
    }
    let groups = correlate::correlate(&events);
    let items: Vec<model::ApprovalItem> =
        groups.iter().enumerate().map(|(i, g)| triage::triage(i, g)).collect();
    eprintln!("parsed {} events -> {} candidate incident(s)", events.len(), items.len());
    println!("{}", serde_json::to_string_pretty(&items).unwrap());
}

fn cmd_escalate(args: &[String]) {
    let mut path = None;
    let mut now: Option<f64> = None;
    let mut email = "secops@example.com".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--now" => {
                i += 1;
                now = args.get(i).and_then(|s| s.parse().ok());
            }
            "--email" => {
                i += 1;
                if let Some(e) = args.get(i) {
                    email = e.clone();
                }
            }
            p => path = Some(p.to_string()),
        }
        i += 1;
    }
    let path = match path {
        Some(p) => p,
        None => {
            eprintln!("escalate: need a queue.json file");
            process::exit(2);
        }
    };
    let text = fs::read_to_string(&path).unwrap_or_else(|e| {
        eprintln!("escalate: {}: {}", path, e);
        process::exit(1);
    });
    let entries: Vec<escalation::QueueEntry> = serde_json::from_str(&text).unwrap_or_else(|e| {
        eprintln!("escalate: bad json: {}", e);
        process::exit(1);
    });
    // Default "now" = latest created_ts in the file, so samples are deterministic.
    let now = now.unwrap_or_else(|| {
        entries.iter().map(|e| e.created_ts).fold(0.0_f64, f64::max)
    });
    let notices = escalation::decide(&entries, now, &email);
    eprintln!("{} queued -> {} escalation(s)", entries.len(), notices.len());
    println!("{}", serde_json::to_string_pretty(&notices).unwrap());
}

fn cmd_learn(args: &[String]) {
    let path = match args.first() {
        Some(p) => p,
        None => {
            eprintln!("learn: need a decisions.json file");
            process::exit(2);
        }
    };
    let text = fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("learn: {}: {}", path, e);
        process::exit(1);
    });
    let records: Vec<feedback::DecisionRecord> = serde_json::from_str(&text).unwrap_or_else(|e| {
        eprintln!("learn: bad json: {}", e);
        process::exit(1);
    });
    let proposals = feedback::propose(&records);
    eprintln!(
        "{} decisions -> {} tuning proposal(s) (all require human approval)",
        records.len(),
        proposals.len()
    );
    println!("{}", serde_json::to_string_pretty(&proposals).unwrap());
}
