//! Ingest: parse JSON-lines telemetry (Suricata eve, Zeek notice/conn) into Events.
//! Every value read here is UNTRUSTED DATA. We never evaluate it as an instruction;
//! we only copy strings into evidence fields. (Rust gives us no eval to misuse.)

use crate::model::Event;
use serde_json::Value;
use std::fs;

fn s(v: &Value, key: &str) -> String {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

/// Timestamp that may be a string (ISO) or a number (epoch seconds).
fn ts(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn normalize(v: &Value) -> Option<Event> {
    // --- RF / over-the-air scan events (out-of-band, CC-7) ---
    // Any air medium: BLE, classic BT, Wi-Fi, IR, LoRa, radio. Defeats wired
    // segmentation/egress, so we ingest a radio/IR sensor's scan log. `type:"ble"` is
    // kept as an alias of `type:"rf"` with medium=ble. A `delta` field carries the
    // bytes an inbound frame has BEYOND the standard discovery/"hello" template.
    let t = v.get("type").and_then(|x| x.as_str());
    if t == Some("rf") || t == Some("ble") {
        let medium = if t == Some("ble") {
            "ble".to_string()
        } else {
            let m = s(v, "medium");
            if m.is_empty() { "rf".into() } else { m }
        };
        let rssi = v.get("rssi").and_then(|x| x.as_i64()).unwrap_or(0);
        let adv = v.get("adv_interval_ms").and_then(|x| x.as_i64()).unwrap_or(0);
        let baseline = v.get("baseline").and_then(|x| x.as_bool()).unwrap_or(false);
        let delta = s(v, "delta");
        let addr = { let a = s(v, "addr"); if a.is_empty() { s(v, "id") } else { a } };
        let tail = if !delta.is_empty() {
            format!("delta={}", delta)        // bytes beyond the standard "hello"
        } else if baseline {
            format!("baseline-hello {}", s(v, "note"))
        } else {
            s(v, "note")
        };
        return Some(Event {
            ts: ts(v, "ts"),
            source: format!("rf:{}", medium),
            asset: {
                let sc = s(v, "scanner");
                if sc.is_empty() { "rf-sensor".into() } else { sc }
            },
            dest: addr,
            dport: None,
            zone: "unknown".into(),
            kind: "rf".into(),
            detail: format!(
                "RF[{}] {} name={} rssi={} adv={}ms {}",
                medium,
                s(v, "event"),
                s(v, "name"),
                rssi,
                adv,
                tail
            ),
        });
    }

    // --- Suricata eve.json ---
    if let Some(et) = v.get("event_type").and_then(|x| x.as_str()) {
        let (kind, detail) = match et {
            "alert" => (
                "alert",
                v.pointer("/alert/signature").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            ),
            "dns" => (
                "dns",
                format!(
                    "dns {} {}",
                    v.pointer("/dns/rrtype").and_then(|x| x.as_str()).unwrap_or(""),
                    v.pointer("/dns/rrname").and_then(|x| x.as_str()).unwrap_or("")
                ),
            ),
            "tls" => (
                "tls",
                format!("sni={}", v.pointer("/tls/sni").and_then(|x| x.as_str()).unwrap_or("(none)")),
            ),
            other => (other, String::new()),
        };
        return Some(Event {
            ts: ts(v, "timestamp"),
            source: "suricata".into(),
            asset: s(v, "src_ip"),
            dest: s(v, "dest_ip"),
            dport: v.get("dest_port").and_then(|x| x.as_u64()).map(|n| n as u16),
            zone: "unknown".into(),
            kind: kind.into(),
            detail,
        });
    }

    // --- Zeek notice.log (JSON) ---
    if let Some(note) = v.get("note").and_then(|x| x.as_str()) {
        return Some(Event {
            ts: ts(v, "ts"),
            source: "zeek:notice".into(),
            asset: s(v, "src"),
            dest: s(v, "dst"),
            dport: v.get("p").and_then(|x| x.as_u64()).map(|n| n as u16),
            zone: "unknown".into(),
            kind: "notice".into(),
            detail: format!("{}: {}", note, s(v, "msg")),
        });
    }

    // --- Zeek conn.log (JSON) — keys contain dots ---
    if v.get("id.orig_h").is_some() {
        let dur = v.get("duration").and_then(|x| x.as_f64()).unwrap_or(0.0);
        return Some(Event {
            ts: ts(v, "ts"),
            source: "zeek:conn".into(),
            asset: s(v, "id.orig_h"),
            dest: s(v, "id.resp_h"),
            dport: v.get("id.resp_p").and_then(|x| x.as_u64()).map(|n| n as u16),
            zone: "unknown".into(),
            kind: "conn".into(),
            detail: format!("conn duration={:.0}s", dur),
        });
    }

    None
}

/// Load one JSON-lines file into a vector of normalized events.
pub fn load(path: &str) -> Result<Vec<Event>, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(line) {
            Ok(v) => {
                if let Some(ev) = normalize(&v) {
                    out.push(ev);
                }
            }
            Err(e) => eprintln!("warn: {}:{}: bad json: {}", path, i + 1, e),
        }
    }
    Ok(out)
}
