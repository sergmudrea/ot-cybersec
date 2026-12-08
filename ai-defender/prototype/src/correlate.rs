//! Correlate: group weak signals into candidate incidents by (asset -> dest).
//! A real deployment also windows by time and campaign; this prototype groups by
//! peer pair, which is enough to demonstrate the pipeline.

use crate::model::Event;
use std::collections::BTreeMap;

pub struct Group {
    pub asset: String,
    pub dest: String,
    pub zone: String,
    pub events: Vec<Event>,
}

pub fn correlate(events: &[Event]) -> Vec<Group> {
    let mut map: BTreeMap<String, Group> = BTreeMap::new();
    for e in events {
        let key = format!("{}=>{}", e.asset, e.dest);
        map.entry(key)
            .or_insert_with(|| Group {
                asset: e.asset.clone(),
                dest: e.dest.clone(),
                zone: e.zone.clone(),
                events: Vec::new(),
            })
            .events
            .push(e.clone());
    }
    map.into_values().collect()
}
