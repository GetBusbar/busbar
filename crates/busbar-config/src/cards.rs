// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The resolved rate cards' identity (rc1's `RateCardFields` comparison, by which a configuration change opens a new
//! rate history entry): each plane's rate card (lane, unit, exact nano-unit rate) and fees (per request, per session),
//! written canonically, so two configurations whose rate cards rc1 calls equal give equal bytes, whatever their text's
//! formatting or key order. The engine's rate history compares and digests them.

use std::{collections::BTreeMap, fmt::Write as _};

use busbar_plugin_sdk::yaml::prelude::*;

use crate::{RateCard, Settled};

impl Settled {
    /// The canonical bytes of the rate cards the planes `terms` (their root terms) resolve: a JSON object keyed by term,
    /// each `{"fees":{"per_request":N,"per_session":N},"rate_card":{<lane>:{<unit>:<nanos>}}}`, every map ordered.
    pub fn rate_card_bytes(&self, terms: &[&str]) -> Vec<u8> {
        let owned: Vec<(&str, RateCard)> = terms
            .iter()
            .map(|&t| (t, self.rate_card(t, false)))
            .collect();
        let refs: Vec<(&str, &RateCard)> = owned.iter().map(|(t, c)| (*t, c)).collect();
        Self::serialize_rate_cards(&refs)
    }

    /// Canonical bytes of already-resolved plane rate cards `(term, sheet)` (preserving each plane's legacy flag and declarations).
    pub fn serialize_rate_cards(cards: &[(&str, &RateCard)]) -> Vec<u8> {
        let mut by_term: BTreeMap<&str, &RateCard> = BTreeMap::new();
        for &(term, sheet) in cards {
            by_term.insert(term, sheet);
        }
        let mut out = String::from("{");
        for (n, (term, sheet)) in by_term.iter().enumerate() {
            let sep = if n == 0 { "" } else { "," };
            let invalid = if sheet.invalid_fees
                || sheet.fee_minor > i64::MAX as u128
                || sheet.session_fee_minor > i64::MAX as u128
            {
                r#""invalid_fees":true,"#
            } else {
                ""
            };
            let _ = write!(
                out,
                r#"{sep}{}:{{{invalid}"fees":{{"per_request":{},"per_session":{}}},"rate_card":{{"#,
                quoted(term),
                sheet.fee_minor,
                sheet.session_fee_minor,
            );
            let mut lanes: BTreeMap<&str, BTreeMap<&str, u128>> = BTreeMap::new();
            for (l, r) in &sheet.lanes {
                let units = r.iter().map(|(u, v)| (u.as_str(), *v)).collect();
                lanes.insert(l, units);
            }
            for (m, (lane, units)) in lanes.iter().enumerate() {
                let s = if m == 0 { "" } else { "," };
                let _ = write!(out, "{s}{}:{{", quoted(lane));
                for (u, (unit, rate)) in units.iter().enumerate() {
                    let s = if u == 0 { "" } else { "," };
                    let _ = write!(out, "{s}{}:{rate}", quoted(unit));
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
