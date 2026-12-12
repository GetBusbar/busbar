// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The resolved rate cards' identity (rc1's `RateCardFields` comparison, by which a configuration change opens a new
//! rate history entry): each plane's rate card (lane, unit, exact nano-unit rate) and fees (per request, per session),
//! written canonically, so two configurations whose rate cards rc1 calls equal give equal bytes, whatever their text's
//! formatting or key order. The engine's rate history compares and digests them.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use busbar_plugin_sdk::yaml::prelude::*;

use crate::Settled;

impl Settled {
    /// The canonical bytes of the rate cards the planes `terms` (their root terms) resolve: a JSON object keyed by term,
    /// each `{"fees":{"per_request":N,"per_session":N},"rate_card":{<lane>:{<unit>:<nanos>}}}`, every map ordered.
    pub fn rate_card_bytes(&self, terms: &[&str]) -> Vec<u8> {
        let doc = crate::load::document(&self.source.0).unwrap_or(Value::Null);
        let planes: BTreeMap<&str, ()> = terms.iter().map(|term| (*term, ())).collect();
        let mut out = String::from("{");
        for (n, term) in planes.keys().enumerate() {
            let rate_card = self.rate_card(term, false);
            let per_session = doc
                .get(term)
                .and_then(|block| block.get("fees"))
                .and_then(|fees| fees.get("per_session"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let _ = write!(
                out,
                r#"{}{}:{{"fees":{{"per_request":{},"per_session":{per_session}}},"rate_card":{{"#,
                if n == 0 { "" } else { "," },
                quoted(term),
                rate_card.fee_minor,
            );
            let lanes: BTreeMap<&str, BTreeMap<&str, u128>> = rate_card
                .lanes
                .iter()
                .map(|(lane, rates)| {
                    let units = rates.iter().map(|(unit, rate)| (unit.as_str(), *rate));
                    (lane.as_str(), units.collect())
                })
                .collect();
            for (m, (lane, units)) in lanes.iter().enumerate() {
                let _ = write!(out, "{}{}:{{", if m == 0 { "" } else { "," }, quoted(lane));
                for (u, (unit, rate)) in units.iter().enumerate() {
                    let _ = write!(
                        out,
                        "{}{}:{rate}",
                        if u == 0 { "" } else { "," },
                        quoted(unit)
                    );
                }
                out.push('}');
            }
            out.push_str("}}");
        }
        out.push('}');
        out.into_bytes()
    }
}

/// `text` as a JSON string.
fn quoted(text: &str) -> String {
    let mut out = String::new();
    crate::load::json(&Value::Text(text.to_owned()), &mut out);
    out
}
