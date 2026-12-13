// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The money words core reads from the document (RC3-DESIGN design-M4): a plane block's `rate_card` and `fees`
//! (lifted off the block before the plane opens; 1.5.5's root `rate_card` and `per_request_fee` for the legacy
//! plane), and the `groups:` limits Admit holds a key's group and its ancestors to.

use busbar_plugin_sdk::yaml::prelude::*;

use crate::load::{document, Settled};

/// A plane's rate card: each lane's (member's) per-unit rate of each usage class, in nano-units of the cost unit
/// (the rate card's micro-unit figure times 1,000), and the flat fee per billable request in minor units.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RateCard {
    pub lanes: Vec<(String, Vec<(String, u128)>)>,
    pub fee_minor: u128,
    pub session_fee_minor: u128,
}

impl RateCard {
    /// The rates of `member`'s lane, when the rate card prices it.
    pub fn lane(&self, member: &str) -> Option<&[(String, u128)]> {
        self.lanes
            .iter()
            .find(|(name, _)| name == member)
            .map(|(_, rates)| rates.as_slice())
    }
}

/// What a limit counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Metric {
    /// Requests admitted in the window (counted at admission).
    Requests,
    /// Usage units ledgered in the window.
    Tokens,
    /// Spend in the window, in minor units (settled spend; no hold without `expected_units`).
    Budget,
    /// Requests in flight at once.
    Concurrent,
    /// Plane-declared ledger unit or sum (`D_LEDGER` / `D_LEDGER_SUM`) counted in the window.
    Unit,
}

impl Metric {
    /// The metric's word.
    pub fn word(self) -> &'static str {
        match self {
            Metric::Requests => "requests",
            Metric::Tokens => "tokens",
            Metric::Budget => "budget",
            Metric::Concurrent => "concurrent",
            Metric::Unit => "unit",
        }
    }

    /// The metric a limit's word names.
    pub fn of(word: &str) -> Option<Metric> {
        [
            Metric::Requests,
            Metric::Tokens,
            Metric::Budget,
            Metric::Concurrent,
        ]
        .into_iter()
        .find(|metric| metric.word() == word)
    }
}

/// One limit of a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limit {
    pub metric: Metric,
    /// Declared unit or sum name when `metric == Metric::Unit` (e.g. `unit_points`).
    pub unit: Option<String>,
    pub amount: u128,
    /// The window's word (`minute`, `hour`, `day`, `month`, `total`); `None` for `concurrent`.
    pub per: Option<String>,
    /// The window's length in seconds; `None` for `total` and `concurrent` (never rolls).
    pub per_s: Option<u64>,
    /// `on_exhaustion: finish`: let an already-admitted live session finish instead of cutting mid-stream.
    pub finish_on_exhaustion: bool,
}

impl Limit {
    /// A limit of `amount` on `metric` per the window `per` (`concurrent` has none).
    pub fn new(metric: Metric, amount: u64, per: Option<&str>) -> Self {
        let per = per.filter(|_| metric != Metric::Concurrent);
        Self {
            metric,
            unit: None,
            amount: u128::from(amount),
            per: per.map(str::to_owned),
            per_s: per.and_then(window),
            finish_on_exhaustion: false,
        }
    }

    /// A limit of `amount` on a plane-declared ledger unit or sum `name` per the window `per`.
    pub fn on_unit(name: &str, amount: u64, per: Option<&str>) -> Self {
        Self {
            metric: Metric::Unit,
            unit: Some(name.to_owned()),
            amount: u128::from(amount),
            per: per.map(str::to_owned),
            per_s: per.and_then(window),
            finish_on_exhaustion: false,
        }
    }

    /// The word this limit is known by (its unit/sum name for [`Metric::Unit`], else its metric word).
    pub fn word(&self) -> &str {
        self.unit.as_deref().unwrap_or_else(|| self.metric.word())
    }

    /// A limit from rc1's explicit `LimitView` text (`{"metric", "amount", "per"}`, as the admin API states it).
    pub fn of_view(view: &str) -> Option<Self> {
        let value = document(view).ok()?;
        let word = value.get("metric")?.as_str()?;
        let amount = value.get("amount")?.as_u64()?;
        let per = value.get("per").and_then(Value::as_str);
        match Metric::of(word) {
            Some(metric) => Some(Self::new(metric, amount, per)),
            None if !word.is_empty() => Some(Self::on_unit(word, amount, per)),
            None => None,
        }
    }
}

/// One `groups:` entry: its name, its parent and its limits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub parent: Option<String>,
    pub limits: Vec<Limit>,
}

/// A rate as nano-units: an integer, a decimal or decimal text; `None` when negative or not a number.
fn nanos(value: &Value) -> Option<u128> {
    if let Some(n) = value.as_u64() {
        return Some(u128::from(n) * 1000);
    }
    let f = value
        .as_f64()
        .or_else(|| value.as_str().and_then(|s| s.trim().parse::<f64>().ok()))?;
    let rounded = (f * 1000.0).round();
    (rounded.is_finite() && (0.0..u128::MAX as f64).contains(&rounded)).then_some(rounded as u128)
}

/// The window length of `per`, in seconds (`total`: none).
fn window(per: &str) -> Option<u64> {
    match per {
        "minute" => Some(60),
        "hour" => Some(3600),
        "day" => Some(86_400),
        "month" => Some(30 * 86_400),
        _ => None,
    }
}

impl Settled {
    /// The rate card and fees of the plane whose root term is `term` (reading legacy root `rate_card` when `legacy`).
    pub fn rate_card(&self, term: &str, legacy: bool) -> RateCard {
        read_rate_card(&self.source.0, term, legacy)
    }

    /// The per-call unit estimates (`expected_units: { <class>: <count> }`) of the plane whose root term is `term`.
    pub fn expected_units(&self, term: &str) -> Vec<(String, u64)> {
        let Ok(doc) = document(&self.source.0) else {
            return Vec::new();
        };
        doc.get(term)
            .and_then(|b| b.get("expected_units"))
            .and_then(Value::as_mapping)
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| Some((k.as_str()?.to_owned(), v.as_u64()?)))
            .collect()
    }

    /// The `groups:` entries, in config order, each with the limits it states.
    pub fn limit_groups(&self) -> Vec<Group> {
        limit_groups(&self.source.0)
    }

    /// `audit.seal_every`: the notary's stamp cadence in milliseconds, 1 to 1000 (rc1's default, 1).
    pub fn seal_every(&self) -> u64 {
        let Ok(doc) = document(&self.source.0) else {
            return 1;
        };
        let every = doc.get("audit").and_then(|audit| audit.get("seal_every"));
        every
            .and_then(Value::as_u64)
            .map_or(1, |ms| ms.clamp(1, 1000))
    }

    /// The `groups:` entries stating `enabled: false` (frozen: every request through one is refused).
    pub fn frozen_groups(&self) -> Vec<String> {
        let Ok(doc) = document(&self.source.0) else {
            return Vec::new();
        };
        let groups = doc.get("groups").and_then(Value::as_mapping);
        groups
            .into_iter()
            .flatten()
            .filter(|(_, entry)| entry.get("enabled").and_then(Value::as_bool) == Some(false))
            .filter_map(|(name, _)| name.as_str().map(str::to_owned))
            .collect()
    }
}

/// What a linked plane declares for its rate card ([`Settled::judge_rate_cards`]): its ledger things, whether it carries
/// 1.5.5's rate sheet, the words its members are called by and the noun one is called by.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Priced {
    pub term: String,
    pub things: Vec<String>,
    pub sums: Vec<String>,
    pub legacy: bool,
    pub member: String,
    pub members: String,
    pub subject: String,
}

impl Priced {
    /// A plane image's [`Priced`] (none for an image that is no plane): rc1's `stated_words` (the `noun.member`
    /// slot, else the member label and its plural with `s`, else core's `member`/`members`) and its subject noun
    /// (its first walk kind, else its root term).
    pub fn of(declared: &busbar_host::image::Declared) -> Option<Self> {
        let term = declared.term.clone()?;
        let stated = |slot: &str| {
            let label = declared.labels.iter().find(|(named, _)| named == slot);
            label.map(|(_, word)| word.clone())
        };
        let (member, members) = match stated("noun.member").or_else(|| stated("member_label")) {
            Some(member) => {
                let members = stated("noun.members").unwrap_or_else(|| format!("{member}s"));
                (member, members)
            }
            None => ("member".to_owned(), "members".to_owned()),
        };
        Some(Self {
            subject: declared
                .kinds
                .first()
                .cloned()
                .unwrap_or_else(|| term.clone()),
            term,
            things: declared.things.clone(),
            sums: declared.sums.clone(),
            legacy: declared.legacy,
            member,
            members,
        })
    }
}

/// [`Settled::rate_card`] of the document `text`.
fn read_rate_card(text: &str, term: &str, legacy: bool) -> RateCard {
    let Ok(doc) = document(text) else {
        return RateCard::default();
    };
    let block = doc.get(term);
    let root = legacy.then_some(&doc);
    let rates = block
        .and_then(|b| b.get("rate_card"))
        .or_else(|| root.and_then(|d| d.get("rate_card")));
    let mut rate_card = RateCard::default();
    for (lane, entry) in rates.and_then(Value::as_mapping).into_iter().flatten() {
        let Some(lane) = lane.as_str() else {
            continue;
        };
        let units = entry.get("units").unwrap_or(entry);
        let mut rates: Vec<(String, u128)> = units
            .as_mapping()
            .into_iter()
            .flatten()
            .filter_map(|(class, rate)| {
                let class = class.as_str()?;
                Some((
                    class.strip_suffix("_utok").unwrap_or(class).to_owned(),
                    nanos(rate)?,
                ))
            })
            .collect();
        if entry.get("units").is_none() {
            lift_1_5_5(&mut rates);
        }
        rate_card.lanes.push((lane.to_owned(), rates));
    }
    let fee = block
        .and_then(|b| b.get("fees"))
        .and_then(|fees| fees.get("per_request"))
        .or_else(|| root.and_then(|d| d.get("per_request_fee")));
    rate_card.fee_minor = fee.and_then(Value::as_u64).map_or(0, u128::from);
    rate_card.session_fee_minor = block
        .and_then(|b| b.get("fees"))
        .and_then(|fees| fees.get("per_session"))
        .and_then(Value::as_u64)
        .map_or(0, u128::from);
    rate_card
}

/// A 1.5.5 lane (`<class>_utok` per token, no `units:`) as 1.5.5 billed it: every cache write it does not price at
/// its input rate (`cache_write` and its TTL partitions).
fn lift_1_5_5(rates: &mut Vec<(String, u128)>) {
    let Some(input) = rates
        .iter()
        .find(|(class, _)| class == "input")
        .map(|(_, rate)| *rate)
    else {
        return;
    };
    for class in ["cache_write", "cache_write_30m", "cache_write_12h"] {
        if !rates.iter().any(|(stated, _)| stated == class) {
            rates.push((class.to_owned(), input));
        }
    }
}

/// [`Settled::limit_groups`] of the document `text`.
fn limit_groups(text: &str) -> Vec<Group> {
    let Ok(doc) = document(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let groups = doc.get("groups").and_then(Value::as_mapping);
    for (name, entry) in groups.into_iter().flatten() {
        let Some(name) = name.as_str() else {
            continue;
        };
        let mut group = Group {
            name: name.to_owned(),
            parent: entry
                .get("parent")
                .and_then(Value::as_str)
                .map(str::to_owned),
            limits: Vec::new(),
        };
        let limits = entry.get("limits").and_then(Value::as_sequence);
        for limit in limits.into_iter().flatten() {
            let per = limit.get("per").and_then(Value::as_str);
            let finish = limit.get("on_exhaustion").and_then(Value::as_str) == Some("finish");
            if let (Some(of), Some(amount)) = (
                limit.get("of").and_then(Value::as_str),
                limit.get("budget").and_then(Value::as_u64),
            ) {
                if !of.is_empty() {
                    let mut entry = Limit::new(Metric::Budget, amount, per);
                    entry.unit = Some(of.to_owned());
                    entry.finish_on_exhaustion = finish;
                    group.limits.push(entry);
                    continue;
                }
            }
            let stated = [
                Metric::Requests,
                Metric::Tokens,
                Metric::Budget,
                Metric::Concurrent,
            ]
            .into_iter()
            .find_map(|metric| Some((metric, limit.get(metric.word())?.as_u64()?)));
            if let Some((metric, amount)) = stated {
                let mut entry = Limit::new(metric, amount, per);
                entry.finish_on_exhaustion = finish;
                group.limits.push(entry);
            } else if let (Some(of), Some(amount)) = (
                limit.get("of").and_then(Value::as_str),
                limit.get("amount").and_then(Value::as_u64),
            ) {
                let mut made = match Metric::of(of) {
                    Some(metric) => Some(Limit::new(metric, amount, per)),
                    None if !of.is_empty() => Some(Limit::on_unit(of, amount, per)),
                    None => None,
                };
                if let Some(entry) = made.as_mut() {
                    entry.finish_on_exhaustion = finish;
                    group.limits.push(entry.clone());
                }
            } else if let Some(map) = limit.as_mapping() {
                const META: [&str; 10] = [
                    "per",
                    "action",
                    "on_exceeded",
                    "on_exhaustion",
                    "reserve",
                    "of",
                    "amount",
                    "hard",
                    "soft",
                    "burst",
                ];
                if let Some((unit, amount)) = map.iter().find_map(|(k, v)| {
                    let k = k.as_str()?;
                    (!META.contains(&k)).then_some((k, v.as_u64()?))
                }) {
                    let mut entry = Limit::on_unit(unit, amount, per);
                    entry.finish_on_exhaustion = finish;
                    group.limits.push(entry);
                }
            }
        }
        out.push(group);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_card_prices_each_lane_in_nano_units_and_states_its_fee() {
        let card = read_rate_card(
            "pools:\n  rate_card:\n    m: { units: { input: 2000, output: 0.5 } }\n  fees: { per_request: 1 }\n",
            "pools",
            true,
        );
        assert_eq!(
            card.lane("m"),
            Some(&[("input".to_owned(), 2_000_000), ("output".to_owned(), 500)][..])
        );
        assert_eq!(card.fee_minor, 1);
        assert_eq!(card.lane("other"), None);
    }

    #[test]
    fn a_group_states_its_parent_and_limits() {
        let groups = limit_groups(
            "groups:\n  a:\n    limits:\n      - { budget: 2, per: day }\n      - { concurrent: 1 }\n  b:\n    parent: a\n",
        );
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].limits[0].metric, Metric::Budget);
        assert_eq!(groups[0].limits[0].per_s, Some(86_400));
        assert_eq!(groups[0].limits[1].per, None);
        assert_eq!(groups[1].parent.as_deref(), Some("a"));
    }

    #[test]
    fn huge_float_rate_does_not_saturate_to_u128_max() {
        let v: Value = busbar_plugin_sdk::yaml::from_str("1e100").expect("yaml");
        assert_eq!(nanos(&v), None);
    }
}
