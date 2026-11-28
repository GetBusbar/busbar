// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ONE PRICING TABLE (owner pricing scheme): the root `pricing:` key, `subject: {thing: rate}`.
//!
//! A price is `rate(subject, thing)`. The subject is built by core from facts it holds, never from plugin text:
//! `<kind>/<instance>[/<lane>]` (only planes have lanes: the member core routed to). Only trailing wildcards are
//! allowed: `<kind>/*` (every instance of a kind), `plane/<term>/*` (every lane of one plane) and `plane/*`
//! (every plane). The most specific entry that matches a subject wins, as a WHOLE entry (its things are never
//! merged with a wildcard's), so each price comes from exactly one line. A thing no matching entry prices is
//! recorded, never billed.
//!
//! The table is lowered at resolve onto the key core already prices, `(lane, thing)`: a non-plane subject onto
//! its measurement lane (`measurement_lane(kind, instance)`, the lane its LEDGER rows post under), a plane
//! subject onto its plane lane (`<term>\x1f<lane>`). A plane's own `<term>.rate_card` is a permanent alias of
//! `plane/<term>/<lane>`; naming the same subject both ways is refused. A plane's fees stay `<term>.fees`.
//! Rates are the rate card's: abstract micro-units per ONE unit of the thing, read exactly (`UnitRate`).

use std::collections::BTreeMap;

use busbar_kernel_ledger::cost::{UnitRate, WILDCARD};
use serde::{Deserialize, Serialize};

use super::{PlaneRateCards, PluginRateCards, RateEntryCfg};

/// The root `pricing:` table as written: subject -> thing -> rate.
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
#[serde(transparent)]
pub struct PricingCfg(pub BTreeMap<String, BTreeMap<String, UnitRate>>);

impl PricingCfg {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'de> Deserialize<'de> for PricingCfg {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Table;
        impl<'de> serde::de::Visitor<'de> for Table {
            type Value = PricingCfg;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a pricing table: `<kind>/<instance>[/<lane>]: {<thing>: <rate>}`")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<PricingCfg, A::Error> {
                let mut table = BTreeMap::new();
                while let Some(subject) = map.next_key::<String>()? {
                    let rates = map.next_value::<super::sections::UnitsByClass>()?.0;
                    if table.insert(subject.clone(), rates).is_some() {
                        return Err(<A::Error as serde::de::Error>::custom(format!(
                            "pricing.{subject}: written twice"
                        )));
                    }
                }
                Ok(PricingCfg(table))
            }
        }
        d.deserialize_map(Table)
    }
}

/// One subject, as matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Subject<'a> {
    /// `plane/<term>/<lane>` (`lane` may be the wildcard), or `plane/*` (`term` and `lane` the wildcard).
    Plane { term: &'a str, lane: &'a str },
    /// `<kind>/<instance>` (`instance` may be the wildcard), every kind but the plane.
    Kind { kind: &'a str, instance: &'a str },
}

/// A configured name in a subject: non-empty, no control character, no `/`, and `*` only as the whole name.
fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && !name.chars().any(char::is_control)
        && (name == WILDCARD || !name.contains('*'))
}

fn subject(text: &str) -> Result<Subject<'_>, String> {
    let parts: Vec<&str> = text.split('/').collect();
    let refused = |why: &str| format!("pricing.{text}: {why}");
    let kind = parts[0];
    if !busbar_contract::plugin::Kind::ALL
        .iter()
        .any(|k| k.to_string() == kind)
    {
        return Err(refused(
            "the subject is `<kind>/<instance>[/<lane>]`, the kind one of auth, hook, store, secret, export, \
             transport or plane",
        ));
    }
    if parts.iter().skip(1).any(|part| !name_ok(part)) {
        return Err(refused(
            "every part of a subject is a configured name (no control character, `*` only as the whole \
             trailing part)",
        ));
    }
    match (kind, parts.as_slice()) {
        ("plane", [_, "*"]) => Ok(Subject::Plane {
            term: WILDCARD,
            lane: WILDCARD,
        }),
        ("plane", [_, term, lane]) if *term != WILDCARD => Ok(Subject::Plane {
            term: *term,
            lane: *lane,
        }),
        ("plane", [_, _]) => Err(refused(
            "a plane subject names its lane (`plane/<term>/<lane>` or `plane/<term>/*`); a plane's fees are \
             `<term>.fees`",
        )),
        ("plane", _) => Err(refused(
            "a plane subject is `plane/<term>/<lane>`, `plane/<term>/*` or `plane/*`; only a trailing part may be \
             `*`",
        )),
        (_, [_, instance]) => Ok(Subject::Kind {
            kind,
            instance: *instance,
        }),
        _ => Err(refused(
            "a non-plane subject is `<kind>/<instance>` or `<kind>/*`: only planes have lanes",
        )),
    }
}

/// Lower the table onto the rate card's lanes: the planes' cards (the plane `rate_card:` alias merged in, the
/// same subject written both ways refused) and the measurement lanes, each refusal naming its subject.
///
/// # Errors
/// Every refused subject, one line each.
pub fn lower(
    pricing: &PricingCfg,
    plane_cards: &PlaneRateCards,
) -> Result<(PlaneRateCards, PluginRateCards), Vec<String>> {
    let mut planes = plane_cards.clone();
    let mut measured = PluginRateCards::new();
    let mut errors = Vec::new();
    for (text, rates) in &pricing.0 {
        if let Some(thing) = rates
            .keys()
            .find(|thing| !busbar_contract::measurement::valid_name(thing.as_bytes()))
        {
            errors.push(format!(
                "pricing.{text}.{thing}: a thing is a ledger thing name `[a-z0-9_.:]{{1,64}}`"
            ));
            continue;
        }
        match subject(text) {
            Err(why) => errors.push(why),
            Ok(Subject::Plane { term, lane }) => {
                if plane_cards
                    .get(term)
                    .is_some_and(|rates| rates.contains_key(lane))
                {
                    errors.push(format!(
                        "pricing.{text}: plane `{term}` lane `{lane}` is also priced by `{term}.rate_card`; \
                         price a subject in one place"
                    ));
                    continue;
                }
                planes.entry(term.to_owned()).or_default().insert(
                    lane.to_owned(),
                    RateEntryCfg {
                        units: rates.clone(),
                    },
                );
            }
            Ok(Subject::Kind { kind, instance }) => {
                measured
                    .entry(kind.to_owned())
                    .or_default()
                    .insert(instance.to_owned(), rates.clone());
            }
        }
    }
    if errors.is_empty() {
        Ok((planes, measured))
    } else {
        Err(errors)
    }
}
