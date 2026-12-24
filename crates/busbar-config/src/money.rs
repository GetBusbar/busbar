// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Rate cards, per-request/session fees, and group rate/budget/concurrency limit parsing.

use crate::load::{document, DocExt as _, Settled};
use busbar_plugin_sdk::yaml::prelude::*;

/// A plane's rate card: each lane's (member's) per-unit rate of each usage class, in nano-units of the cost unit
/// (the rate card's micro-unit figure times 1,000), and the flat fee per billable request in minor units.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RateCard {
    pub lanes: Vec<(String, Vec<(String, u128)>)>,
    pub fee_minor: u128,
    pub session_fee_minor: u128,
    pub invalid_fees: bool,
}

impl RateCard {
    /// The rates of `member`'s lane, when the rate card prices it (falling back to wildcard `*`).
    pub fn lane(&self, member: &str) -> Option<&[(String, u128)]> {
        self.lanes
            .iter()
            .find(|(name, _)| name == member)
            .or_else(|| self.lanes.iter().find(|(name, _)| name == "*"))
            .map(|(_, rates)| rates.as_slice())
    }
}

/// Maximum group inheritance chain depth (inclusive of the leaf group). Shared between config validation and ledger enforcement.
pub const MAX_GROUP_DEPTH: usize = 32;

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

const METRICS: [(Metric, &str); 5] = [
    (Metric::Requests, "requests"),
    (Metric::Tokens, "tokens"),
    (Metric::Budget, "budget"),
    (Metric::Concurrent, "concurrent"),
    (Metric::Unit, "unit"),
];

impl Metric {
    /// The metric's word.
    pub fn word(self) -> &'static str {
        METRICS[self as usize].1
    }

    /// The metric a limit's word names.
    pub fn of(word: &str) -> Option<Metric> {
        METRICS[..4]
            .iter()
            .find(|(_, w)| *w == word)
            .map(|(m, _)| *m)
    }
}

/// A limit's rolling window (`minute`, `hour`, `day`, `month`) or lifetime (`total`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Per {
    Minute,
    Hour,
    Day,
    Month,
    Total,
}

const PER_TABLE: [(Per, &str, Option<u64>); 5] = [
    (Per::Minute, "minute", Some(60)),
    (Per::Hour, "hour", Some(3600)),
    (Per::Day, "day", Some(86_400)),
    (Per::Month, "month", Some(30 * 86_400)),
    (Per::Total, "total", None),
];

impl Per {
    /// Parses a `per` word; rejects typos or unknown windows.
    pub fn parse(word: &str) -> Option<Self> {
        PER_TABLE
            .iter()
            .find(|(_, w, _)| *w == word)
            .map(|(p, _, _)| *p)
    }
    impl_one! {
        pub fn word(self) -> &'static str { PER_TABLE[self as usize].1 }
        /// Window length in seconds (`total`: none).
        pub fn seconds(self) -> Option<u64> { PER_TABLE[self as usize].2 }
    }
}

/// One limit of a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limit {
    pub metric: Metric,
    /// Declared unit or sum name when `metric == Metric::Unit` (e.g. `unit_points`).
    pub unit: Option<String>,
    pub amount: u128,
    /// The window (`minute`, `hour`, `day`, `month`, `total`); `None` for `concurrent` or omitted.
    pub per: Option<Per>,
    /// The window's length in seconds; `None` for `total` and `concurrent` (never rolls).
    pub per_s: Option<u64>,
    /// `on_exhaustion: finish`: let an already-admitted live session finish instead of cutting mid-stream.
    pub finish_on_exhaustion: bool,
    /// Optional member-set scope (`member_set` or its legacy alias): accounts and enforces only that set's traffic.
    pub member_set: Option<String>,
}

impl Limit {
    /// A limit of `amount` on `metric` per the window `per` (`concurrent` has none).
    pub fn new(metric: Metric, amount: u64, per: Option<Per>) -> Self {
        let per = per.filter(|_| metric != Metric::Concurrent);
        Self {
            metric,
            unit: None,
            amount: u128::from(amount),
            per,
            per_s: per.and_then(Per::seconds),
            finish_on_exhaustion: false,
            member_set: None,
        }
    }

    /// A limit of `amount` on a plane-declared ledger unit or sum `name` per the window `per`.
    pub fn on_unit(name: &str, amount: u64, per: Option<Per>) -> Self {
        Self {
            unit: Some(name.to_owned()),
            ..Self::new(Metric::Unit, amount, per)
        }
    }

    /// The word this limit is known by (its unit/sum name for [`Metric::Unit`], else its metric word).
    pub fn word(&self) -> &str {
        self.unit.as_deref().unwrap_or_else(|| self.metric.word())
    }

    /// Parses a limit from admin API JSON (`{"metric", "amount", "per", ...}`).
    pub fn of_view(view: &str) -> Option<Self> {
        let v = document(view).ok()?;
        let bad = |of: &Value| !of.is_null() && of.as_str().is_none_or(str::is_empty);
        if v.get("of").is_some_and(bad) {
            return None;
        }
        let mut lim = limit_for(
            v.get("metric")?.as_str()?,
            v.str_of("of"),
            v.get("amount")?.as_u64()?,
            parse_per_field(&v)?,
        )?;
        lim.finish_on_exhaustion = v.str_of("on_exhaustion") == Some("finish");
        lim.member_set = parse_scope_field(&v).ok()?;
        limit_refusals(&v, lim.metric).is_empty().then_some(lim)
    }
}

impl_one! {
    fn parse_scope_field(v: &Value) -> Result<Option<String>, String> { let alias = crate::frozen_customer_text::METRIC_LABEL_GROUP; let read = |k: &str| match v.get(k).filter(|x| !x.is_null()) { None => Ok(None), Some(x) => x.as_str().filter(|s| !s.is_empty()).map(Some).ok_or_else(|| format!("`member_set`/`{alias}` must be a non-empty string")) }; match (read("member_set")?, read(alias)?) { (Some(a), Some(b)) if a != b => Err(format!("`member_set` and `{alias}` conflict")), (a, b) => Ok(a.or(b).map(str::to_owned)) } }
    pub(crate) fn judge_group_sets(doc: &Value, known_sets: &[&str], out: &mut Vec<String>) { for (name, entry) in doc.map_of("groups").into_iter().flatten() { let Some(name) = name.as_str() else { continue }; let child = entry.get("child_default").and_then(|c| c.seq_of("limits")); for limit in entry.seq_of("limits").into_iter().flatten().chain(child.into_iter().flatten()) { if let Ok(Some(ref set)) = parse_scope_field(limit) { if !known_sets.contains(&set.as_str()) { let msg = format!("groups.{name}.limits: unknown member_set `{set}`"); if !out.contains(&msg) { out.push(msg); } } } } } }
    pub(crate) fn judge_groups(doc: &Value, out: &mut Vec<String>) { let bad = |v: &Value| !v.is_null() && v.as_str().and_then(Per::parse).is_none(); let Some(groups) = doc.map_of("groups") else { if doc.get("groups").is_some_and(|v| !v.is_null()) { out.push("groups: expected a mapping".to_owned()); } return; }; let check_limits = |label: &str, val: Option<&Value>, out: &mut Vec<String>| { let Some(v) = val.filter(|v| !v.is_null()) else { return; }; let Some(seq) = v.as_sequence() else { out.push(format!("{label}: expected a sequence")); return; }; for limit in seq { let Some(map) = limit.as_mapping() else { out.push(format!("{label}: each limit must be a mapping")); continue; }; out.extend(limit.get("per").is_some_and(bad).then(|| format!("{label}: invalid `per` (expected minute, hour, day, month, or total)"))); out.extend(parse_scope_field(limit).err().map(|why| format!("{label}: {why}"))); if limit.get("of").is_some_and(|v| !v.is_null() && v.as_str().filter(|s| !s.is_empty()).is_none()) { out.push(format!("{label}: `of` must be a non-empty string")); } let (mut metric_count, mut bad_amt) = (0usize, false); for (k, val) in map { let Some(w) = k.as_str() else { continue }; let is_builtin_or_amt = METRICS[..4].iter().any(|&(_, mw)| mw == w) || w == "amount"; let is_metric = if is_builtin_or_amt { !val.is_null() } else { !limit_meta(w) }; if is_metric { metric_count += 1; if val.as_u64().is_none() { bad_amt = true; } } } if metric_count == 0 { out.push(format!("{label}: entry names no metric")); } else if metric_count > 1 { out.push(format!("{label}: an entry names more than one metric; write one entry per limit")); }; if limit.get("amount").is_some_and(|v| !v.is_null()) && limit.str_of("of").filter(|s| !s.is_empty()).is_none() { out.push(format!("{label}: `amount` requires a non-empty `of`")); }; if bad_amt { out.push(format!("{label}: limit amount must be a non-negative integer")); }; if let Some(made) = limit_of(limit, None) { out.extend(limit_refusals(limit, made.metric).into_iter().map(|why| format!("{label}: {why}"))); } } }; for (name, entry) in groups { let Some(name) = name.as_str() else { out.push("groups: a group name must be text; quote numeric names".to_owned()); continue }; if !entry.is_null() && !entry.is_mapping() { out.push(format!("groups.{name}: expected a mapping")); continue; }; if entry.get("enabled").is_some_and(|v| !v.is_null() && v.as_bool().is_none()) { out.push(format!("groups.{name}: invalid `enabled` (expected boolean)")); }; if let Some(pv) = entry.get("parent").filter(|v| !v.is_null()) { if let Some(first_parent) = pv.as_str().filter(|s| !s.is_empty()) { let (mut cur, mut seen) = (Some(first_parent), vec![name]); while let Some(p) = cur { if seen.contains(&p) { out.push(format!("groups.{name}: parent cycle through `{p}`")); break; } let Some((_, p_entry)) = groups.iter().find(|(k, _)| k.as_str() == Some(p)) else { out.push(format!("groups.{name}: parent `{p}` does not exist")); break; }; seen.push(p); if seen.len() > MAX_GROUP_DEPTH { out.push(format!("groups.{name}: parent chain exceeds maximum depth of {MAX_GROUP_DEPTH}")); break; } cur = p_entry.str_of("parent").filter(|s| !s.is_empty()); } } else { out.push(format!("groups.{name}: invalid `parent` (expected non-empty string)")); } } check_limits(&format!("groups.{name}.limits"), entry.get("limits"), out); if let Some(cd) = entry.get("child_default").filter(|v| !v.is_null()) { if !cd.is_mapping() { out.push(format!("groups.{name}.child_default: expected a mapping")); } else { check_limits(&format!("groups.{name}.child_default.limits"), cd.get("limits"), out); } } } }
}

fn parse_per_field(v: &Value) -> Option<Option<Per>> {
    match v.get("per").filter(|v| !v.is_null()) {
        Some(v) => Per::parse(v.as_str()?).map(Some),
        None => Some(None),
    }
}

/// Why `limit`, which counts `metric`, is refused for its window or its exhaustion words.
fn limit_refusals(limit: &Value, metric: Metric) -> Vec<&'static str> {
    let stated = |key: &str| limit.get(key).filter(|v| !v.is_null());
    let mut out = Vec::new();
    match (metric, stated("per")) {
        (Metric::Concurrent, Some(_)) => {
            out.push("`concurrent` counts requests in flight and takes no `per`");
        }
        (Metric::Concurrent, None) | (_, Some(_)) => {}
        (_, None) => out.push(
            "a limit other than `concurrent` needs `per` (minute, hour, day, month, or total)",
        ),
    }
    if stated("window").is_some() {
        out.push("`window` is not a limit key; write the window as `per`");
    }
    if limit
        .get("on_exhaustion")
        .is_some_and(|v| metric != Metric::Budget || v.as_str() != Some("finish"))
    {
        out.push("`on_exhaustion` takes only `finish`, and only on a `budget` limit");
    }
    let on_exhaust = stated("on_exhaust").map(|v| v.as_str().unwrap_or_default());
    match on_exhaust {
        None | Some("block" | "downgrade") => {}
        Some("finish") => {
            out.push("`on_exhaust` takes no `finish`; write `on_exhaustion: finish`");
        }
        Some(_) => out.push("`on_exhaust` takes only `block`"),
    }
    if on_exhaust == Some("downgrade") || stated("downgrade_to").is_some() {
        out.push(
            "`on_exhaust: downgrade` and `downgrade_to` are not available in this release; remove them (a budget \
             that runs dry refuses the request)",
        );
    }
    out
}

/// The first reason a limit in the config file's form is refused for its window or its exhaustion words.
pub fn limit_refusal(limit: &Value) -> Option<&'static str> {
    let metric = limit_of(limit, None)?.metric;
    limit_refusals(limit, metric).first().copied()
}

fn limit_for(word: &str, of: Option<&str>, amount: u64, per: Option<Per>) -> Option<Limit> {
    let by_word = |w: &str| {
        Metric::of(w)
            .map(|m| Limit::new(m, amount, per))
            .or_else(|| (!w.is_empty()).then(|| Limit::on_unit(w, amount, per)))
    };
    match (word, of) {
        ("budget", Some("usd" | "cost")) | ("amount", Some("usd" | "cost")) => {
            Some(Limit::new(Metric::Budget, amount, per))
        }
        ("budget", Some("requests")) => Some(Limit::new(Metric::Requests, amount, per)),
        ("budget", Some(of)) => Some(Limit {
            unit: Some(of.to_owned()),
            ..Limit::new(Metric::Budget, amount, per)
        }),
        ("amount", Some(of)) => by_word(of),
        ("amount", None) => None,
        _ => by_word(word),
    }
}

/// One `groups:` entry: its name, its parent and its limits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub parent: Option<String>,
    pub limits: Vec<Limit>,
}

impl_one! {
    /// Exact decimal micro-unit rate as whole nano-units (`<= u64::MAX`); `None` when negative, malformed, oversized, imprecise bare float, or finer than 1 nano-unit.
    pub(crate) fn nanos(value: &Value) -> Option<u64> { if let Some(n) = value.as_u64() { return n.checked_mul(1000); } let owned; let text = match value.as_str() { Some(s) => s.trim(), None => { owned = value.as_f64().filter(|f| f.is_finite() && *f >= 0.0 && *f < 1_000_000_000.0)?.to_string(); owned.as_str() } }; let (mantissa, exp) = match text.split_once(['e', 'E']) { Some((m, e)) => (m, e.parse::<i32>().ok()?), None => (text, 0) }; if mantissa.starts_with('-') { return None; } let (whole, frac) = mantissa.split_once('.').unwrap_or((mantissa, "")); if whole.is_empty() || !whole.bytes().chain(frac.bytes()).all(|b| b.is_ascii_digit()) { return None; } let joined = format!("{whole}{frac}"); let digits = joined.trim_start_matches('0'); if digits.is_empty() { return Some(0); } let shift = i64::from(exp) + 3 - i64::try_from(frac.len()).ok()?; let digits = if shift < 0 { let keep = digits.len().checked_sub(usize::try_from(-shift).ok()?)?; if !digits.get(keep..)?.bytes().all(|b| b == b'0') { return None; } digits.get(..keep)? } else { digits }; let mut v: u64 = if digits.is_empty() { 0 } else { digits.parse().ok()? }; for _ in 0..shift.max(0) { v = v.checked_mul(10)?; } Some(v) }
    /// Non-negative minor-unit fee within the historical `i64` range (`0..=i64::MAX`).
    pub(crate) fn valid_fee(value: &Value) -> Option<u64> { value.as_i64().and_then(|n| u64::try_from(n).ok()) }
    /// Finite non-negative expected unit count rounded up to a whole `u64` for admission holds (exact for integers and decimal strings; rejects imprecise bare floats).
    pub(crate) fn expected_count(value: &Value) -> Option<u64> { if let Some(n) = value.as_u64() { return Some(n); } else if let Some(text) = value.as_str().map(str::trim) { let (mantissa, exp) = match text.split_once(['e', 'E']) { Some((m, e)) => (m, e.parse::<i32>().ok()?), None => (text, 0) }; if mantissa.starts_with('-') { return None; } let (whole, frac) = mantissa.split_once('.').unwrap_or((mantissa, "")); if whole.is_empty() || !whole.bytes().chain(frac.bytes()).all(|b| b.is_ascii_digit()) { return None; } let joined = format!("{whole}{frac}"); let digits = joined.trim_start_matches('0'); if digits.is_empty() { return Some(0); } let shift = i64::from(exp) - i64::try_from(frac.len()).ok()?; if shift < 0 { let drop = usize::try_from(-shift).ok()?; if drop >= digits.len() { return Some(1); } let keep = digits.len() - drop; let int_part = digits.get(..keep)?.parse::<u64>().ok()?; return if digits.get(keep..)?.bytes().any(|b| b != b'0') { int_part.checked_add(1) } else { Some(int_part) }; } let mut v: u64 = digits.parse().ok()?; for _ in 0..shift { v = v.checked_mul(10)?; } return Some(v); } let f = value.as_f64().filter(|f| f.is_finite() && *f >= 0.0 && *f < 1_000_000_000.0)?; if f == 0.0 { return Some(0); } Some(f.ceil() as u64) }
}

impl Settled {
    /// The rate card and fees of the plane whose root term is `term` (reading legacy root `rate_card` when `legacy`).
    pub fn rate_card(&self, term: &str, legacy: bool) -> RateCard {
        self.rate_card_with_declared(term, legacy, &[])
    }

    /// Like [`Settled::rate_card`], freezing omitted `declared` plane classes at `0` for 1.5.5 legacy lanes while keeping invalid authored rates and omitted 1.6.0 classes unpriced.
    pub fn rate_card_with_declared(&self, term: &str, legacy: bool, declared: &[&str]) -> RateCard {
        rate_card_of(&self.document(), term, legacy, declared)
    }

    /// Whether the plane `term` explicitly configures a `rate_card` or `fees` block (or legacy root pricing).
    pub fn has_pricing(&self, term: &str, legacy: bool) -> bool {
        let doc = self.document();
        let block = doc.get(term);
        block.and_then(|b| b.get("rate_card")).is_some()
            || block.and_then(|b| b.get("fees")).is_some()
            || (legacy && (doc.get("rate_card").is_some() || doc.get("per_request_fee").is_some()))
    }

    /// The per-call unit estimates (`expected_units: { <class>: <count> }`) of the plane whose root term is `term`.
    pub fn expected_units(&self, term: &str) -> Vec<(String, u64)> {
        self.document()
            .path(term, "expected_units")
            .and_then(Value::as_mapping)
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| Some((k.as_str()?.to_owned(), expected_count(v)?)))
            .collect()
    }

    /// The `groups:` entries, in config order, each with the limits it states.
    pub fn limit_groups(&self) -> Vec<Group> {
        limit_groups_of(&self.document())
    }

    /// `audit.seal_every`: notary stamp cadence in milliseconds (1..=1000, default 1; the load refuses any other).
    pub fn seal_every(&self) -> u64 {
        let stated = self.document().at_u64("audit", "seal_every");
        stated.filter(|ms| (1..=1000).contains(ms)).unwrap_or(1)
    }

    /// The `groups:` entries stating `enabled: false` (frozen: every request through one is refused).
    pub fn frozen_groups(&self) -> Vec<String> {
        frozen_groups_of(&self.document())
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
    /// Extracts [`Priced`] rate-card metadata from a plane image's [`Declared`] fields.
    pub fn of(declared: &busbar_host::image::Declared) -> Option<Self> {
        let term = declared.term.clone()?;
        let stated = |s: &str| {
            declared
                .labels
                .iter()
                .find(|(n, _)| n == s)
                .map(|(_, w)| w.clone())
        };
        let (member, members) = match stated("noun.member").or_else(|| stated("member_label")) {
            Some(m) => {
                let ms = stated("noun.members").unwrap_or_else(|| format!("{m}s"));
                (m, ms)
            }
            None => ("member".to_owned(), "members".to_owned()),
        };
        let subject = declared
            .kinds
            .first()
            .cloned()
            .unwrap_or_else(|| term.clone());
        Some(Self {
            subject,
            term,
            things: declared.things.clone(),
            sums: declared.sums.clone(),
            legacy: declared.legacy,
            member,
            members,
        })
    }
}

impl_one! {
    /// [`Settled::rate_card_with_declared`] of the document `doc`.
    fn rate_card_of(doc: &Value, term: &str, legacy: bool, declared: &[&str]) -> RateCard { let (block, root) = (doc.get(term), legacy.then_some(doc)); let rates = block.and_then(|b| b.get("rate_card")).or_else(|| root.and_then(|d| d.get("rate_card"))); let mut rate_card = RateCard::default(); for (lane, entry) in rates.and_then(Value::as_mapping).into_iter().flatten() { let Some(lane) = lane.as_str() else { continue }; let (units, is_legacy) = match entry.get("units") { Some(u) => { let clean = entry.as_mapping().is_some_and(|m| m.iter().all(|(k, _)| k.as_str() == Some("units"))); (clean.then_some(u), false) } None => { let ok_legacy = legacy && entry.as_mapping().is_some_and(|m| !m.is_empty() && m.iter().all(|(k, _)| k.as_str().and_then(|s| s.strip_suffix("_utok")).is_some_and(|base| !base.is_empty() && (declared.is_empty() || declared.contains(&base))))); (ok_legacy.then_some(entry), ok_legacy) } }; let Some(pairs) = units.and_then(Value::as_mapping) else { rate_card.lanes.push((lane.to_owned(), Vec::new())); continue; }; let mut authored = Vec::new(); let mut rates: Vec<(String, u128)> = pairs.iter().filter_map(|(c, r)| { let name = c.as_str().and_then(|s| if is_legacy { s.strip_suffix("_utok") } else { Some(s) })?; if authored.contains(&name) { return None; } authored.push(name); Some((name.to_owned(), u128::from(nanos(r)?))) }).collect(); if is_legacy { lift_1_5_5(&mut rates, &authored); for &class in declared { if !matches!(class, "per_request" | "per_session") && !authored.contains(&class) && !rates.iter().any(|(c, _)| c == class) { rates.push((class.to_owned(), 0)); } } } rate_card.lanes.push((lane.to_owned(), rates)); } let fees = block.and_then(|b| b.get("fees")); let fee = fees.and_then(|f| f.get("per_request")).or_else(|| root.and_then(|d| d.get("per_request_fee"))); let sess = fees.and_then(|f| f.get("per_session")); let mut bad_fee = fees.is_some_and(|f| f.as_mapping().is_none_or(|m| m.iter().any(|(k, _)| !matches!(k.as_str(), Some("per_request" | "per_session"))))); let mut take = |v: Option<&Value>| match v { None => 0, Some(v) => valid_fee(v).map_or_else(|| { bad_fee = true; 0 }, u128::from) }; rate_card.fee_minor = take(fee); rate_card.session_fee_minor = take(sess); rate_card.invalid_fees = bad_fee; rate_card }
}

/// A 1.5.5 lane (`<class>_utok` per token, no `units:`) as 1.5.5 billed it: zero or absent `cache_write`
/// inherits `input`, and zero or absent TTL partitions inherit the effective `cache_write` rate, without
/// overwriting explicitly authored invalid entries.
fn lift_1_5_5(rates: &mut Vec<(String, u128)>, authored: &[&str]) {
    let input = rates.iter().find(|(c, _)| c == "input").map(|(_, r)| *r);
    if let Some(inp) = input {
        if let Some((_, cw)) = rates.iter_mut().find(|(c, _)| c == "cache_write") {
            if *cw == 0 {
                *cw = inp;
            }
        } else if !authored.contains(&"cache_write") {
            rates.push(("cache_write".to_owned(), inp));
        }
    }
    let eff_cw = rates
        .iter()
        .find(|(c, _)| c == "cache_write")
        .map(|(_, r)| *r)
        .or(input);
    if let Some(cw) = eff_cw {
        for class in ["cache_write_30m", "cache_write_12h"] {
            if let Some((_, r)) = rates.iter_mut().find(|(c, _)| c == class) {
                if *r == 0 {
                    *r = cw;
                }
            } else if !authored.contains(&class) {
                rates.push((class.to_owned(), cw));
            }
        }
    }
}

/// [`Settled::frozen_groups`] of the config document `text`.
pub fn parse_frozen_groups(text: &str) -> Vec<String> {
    document(text).map_or_else(|_| Vec::new(), |doc| frozen_groups_of(&doc))
}

fn frozen_groups_of(doc: &Value) -> Vec<String> {
    doc.map_of("groups")
        .into_iter()
        .flatten()
        .filter(|(_, entry)| entry.bool_of("enabled") == Some(false))
        .filter_map(|(name, _)| name.as_str().map(str::to_owned))
        .collect()
}

/// The `groups.*.limits` keys [`parse_limit_groups`] reads as a limit's shape, never as a unit name.
const LIMIT_META: &str = "per action on_exceeded on_exhaust on_exhaustion on_session_exhaust downgrade_to member_set reserve of amount hard soft burst mode window currency";

fn limit_meta(key: &str) -> bool {
    key == crate::frozen_customer_text::METRIC_LABEL_GROUP
        || LIMIT_META.split(' ').any(|w| w == key)
}

/// Whether [`parse_limit_groups`] reads `key` itself (a metric word or [`LIMIT_META`]); any other key names a unit.
pub fn limit_word(key: &str) -> bool {
    Metric::of(key).is_some() || limit_meta(key)
}

/// The limit one `limits` entry of the config file states: its metric (or unit) and amount, per `per`.
fn limit_of(limit: &Value, per: Option<Per>) -> Option<Limit> {
    let of = limit.str_of("of").filter(|s| !s.is_empty());
    if let (Some(of), Some(amt)) = (of, limit.u64_of("budget")) {
        return limit_for("budget", Some(of), amt, per);
    }
    let builtin = METRICS[..4]
        .iter()
        .find_map(|&(m, w)| Some((m, limit.get(w)?.as_u64()?)));
    if let Some((m, amt)) = builtin {
        return Some(Limit::new(m, amt, per));
    }
    if let (Some(of), Some(amt)) = (of, limit.u64_of("amount")) {
        return limit_for("amount", Some(of), amt, per);
    }
    limit.as_mapping()?.iter().find_map(|(k, v)| {
        let k = k.as_str()?;
        (!limit_meta(k)).then_some(Limit::on_unit(k, v.as_u64()?, per))
    })
}

/// [`Settled::limit_groups`] of the config document `text`.
pub fn parse_limit_groups(text: &str) -> Vec<Group> {
    document(text).map_or_else(|_| Vec::new(), |doc| limit_groups_of(&doc))
}

fn limit_groups_of(doc: &Value) -> Vec<Group> {
    let mut out = Vec::new();
    for (name, entry) in doc.map_of("groups").into_iter().flatten() {
        let Some(name) = name.as_str() else { continue };
        let mut group = Group {
            name: name.to_owned(),
            parent: entry.str_of("parent").map(str::to_owned),
            limits: Vec::new(),
        };
        for limit in entry.seq_of("limits").into_iter().flatten() {
            let Some(per) = parse_per_field(limit) else {
                continue;
            };
            let Ok(member_set) = parse_scope_field(limit) else {
                continue;
            };
            if let Some(mut entry) = limit_of(limit, per) {
                entry.finish_on_exhaustion = limit.str_of("on_exhaustion") == Some("finish");
                entry.member_set = member_set;
                group.limits.push(entry);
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
        let card = rate_card_of(
            &document("pools:\n  rate_card:\n    m: { units: { input: 2000, output: 0.5 } }\n  fees: { per_request: 1 }\n")
                .expect("yaml"),
            "pools",
            true,
            &[],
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
        let groups = parse_limit_groups(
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

    #[test]
    fn invalid_per_is_rejected_by_config_load_of_view_and_limit_groups() {
        for bad in ["week", "daily", "Day", "YEAR", ""] {
            assert!(Per::parse(bad).is_none(), "should reject `{bad}`");
            let view = format!(r#"{{"metric":"requests","amount":10,"per":"{bad}"}}"#);
            assert!(
                Limit::of_view(&view).is_none(),
                "of_view should reject `{bad}`"
            );
            let yaml = format!(
                "config_version: \"1.6.0\"\nstore: {{ module: memory }}\nauth: {{ chain: [anonymous] }}\ngroups:\n  g:\n    limits:\n      - {{ requests: 10, per: \"{bad}\" }}\n"
            );
            let doc = document(&yaml).expect("yaml");
            let mut refusals = Vec::new();
            judge_groups(&doc, &mut refusals);
            assert!(!refusals.is_empty(), "judge_groups should reject `{bad}`");
            let settled = crate::load::read(&yaml).expect("parse yaml");
            assert!(
                settled.refusals.iter().any(|r| r.contains("invalid `per`")),
                "config read should refuse `{bad}`: {:?}",
                settled.refusals
            );
            let parsed = parse_limit_groups(&yaml);
            assert!(
                parsed[0].limits.is_empty(),
                "limit_groups must not admit `{bad}`"
            );
        }
        // Non-string per is also rejected.
        assert!(Limit::of_view(r#"{"metric":"requests","amount":10,"per":60}"#).is_none());
        let doc_num = document("groups:\n  g:\n    child_default:\n      limits:\n        - { requests: 5, per: 60 }\n").expect("yaml");
        let mut refusals = Vec::new();
        judge_groups(&doc_num, &mut refusals);
        assert!(!refusals.is_empty());

        for good in ["minute", "hour", "day", "month", "total"] {
            assert!(Per::parse(good).is_some(), "should accept `{good}`");
            let view = format!(r#"{{"metric":"requests","amount":10,"per":"{good}"}}"#);
            let lim = Limit::of_view(&view).expect("valid of_view");
            assert_eq!(lim.per.map(Per::word), Some(good));
            let yaml =
                format!("groups:\n  g:\n    limits:\n      - {{ requests: 10, per: {good} }}\n");
            let doc = document(&yaml).expect("yaml");
            let mut ok_refusals = Vec::new();
            judge_groups(&doc, &mut ok_refusals);
            assert!(
                ok_refusals.is_empty(),
                "judge_groups should accept `{good}`"
            );
            assert_eq!(parse_limit_groups(&yaml)[0].limits.len(), 1);
        }
    }

    #[test]
    fn of_usd_cost_and_requests_map_to_money_budget_and_requests() {
        let yaml = "\
groups:
  acme:
    limits:
      - { budget: 1000, of: usd, per: month }
      - { budget: 500, of: cost, per: day, on_exhaustion: finish }
      - { of: cost, amount: 250, per: day }
      - { of: usd, amount: 125, per: hour }
      - { of: requests, amount: 60, per: minute }
      - { budget: 30, of: requests, per: minute }
      - { budget: 400, of: points, per: day, on_exhaustion: finish }
";
        let groups = parse_limit_groups(yaml);
        assert_eq!(groups.len(), 1);
        let lims = &groups[0].limits;
        assert_eq!(lims.len(), 7);
        assert_eq!(lims[0], Limit::new(Metric::Budget, 1000, Some(Per::Month)));
        assert_eq!(lims[0].unit, None);
        assert_eq!(
            lims[1],
            Limit {
                finish_on_exhaustion: true,
                ..Limit::new(Metric::Budget, 500, Some(Per::Day))
            }
        );
        assert_eq!(lims[2], Limit::new(Metric::Budget, 250, Some(Per::Day)));
        assert_eq!(lims[3], Limit::new(Metric::Budget, 125, Some(Per::Hour)));
        assert_eq!(lims[4], Limit::new(Metric::Requests, 60, Some(Per::Minute)));
        assert_eq!(lims[5], Limit::new(Metric::Requests, 30, Some(Per::Minute)));
        assert_eq!(lims[6].metric, Metric::Budget);
        assert_eq!(lims[6].unit.as_deref(), Some("points"));
        assert!(lims[6].finish_on_exhaustion);
    }

    #[test]
    fn of_view_preserves_of_and_on_exhaustion() {
        let unit_budget = Limit::of_view(
            r#"{"metric":"budget","of":"points","amount":1000,"per":"day","on_exhaustion":"finish"}"#,
        )
        .expect("unit budget view");
        assert_eq!(unit_budget.metric, Metric::Budget);
        assert_eq!(unit_budget.unit.as_deref(), Some("points"));
        assert_eq!(unit_budget.amount, 1000);
        assert_eq!(unit_budget.per, Some(Per::Day));
        assert!(unit_budget.finish_on_exhaustion);

        let usd = Limit::of_view(r#"{"metric":"budget","of":"usd","amount":500,"per":"month"}"#)
            .expect("usd budget view");
        assert_eq!(usd, Limit::new(Metric::Budget, 500, Some(Per::Month)));

        let cost = Limit::of_view(r#"{"metric":"amount","of":"cost","amount":200,"per":"day"}"#)
            .expect("cost view");
        assert_eq!(cost, Limit::new(Metric::Budget, 200, Some(Per::Day)));
        assert_eq!(
            Limit::of_view(r#"{"metric":"cost","amount":200,"per":"day"}"#),
            Some(Limit::on_unit("cost", 200, Some(Per::Day)))
        );
        assert!(Limit::of_view(r#"{"metric":"amount","amount":10}"#).is_none());
    }

    #[test]
    fn member_set_and_pool_normalize_validate_and_reject_conflicts() {
        let yaml = "\
pools:
  fast:
    members: [{ model: m1 }]
groups:
  g:
    limits:
      - { budget: 100, per: day, pool: fast }
      - { requests: 10, per: minute, member_set: fast }
      - { tokens: 500, per: hour, pool: fast, member_set: fast }
";
        let doc = document(yaml).expect("yaml");
        let mut refusals = Vec::new();
        judge_groups(&doc, &mut refusals);
        judge_group_sets(&doc, &["fast"], &mut refusals);
        assert!(
            refusals.is_empty(),
            "valid pool/member_set refused: {refusals:?}"
        );
        let groups = parse_limit_groups(yaml);
        assert_eq!(groups[0].limits.len(), 3);
        for l in &groups[0].limits {
            assert_eq!(l.member_set.as_deref(), Some("fast"));
        }
        let v_pool = Limit::of_view(r#"{"metric":"budget","amount":50,"per":"day","pool":"fast"}"#)
            .expect("pool view");
        let v_set =
            Limit::of_view(r#"{"metric":"budget","amount":50,"per":"day","member_set":"fast"}"#)
                .expect("member_set view");
        assert_eq!(v_pool.member_set.as_deref(), Some("fast"));
        assert_eq!(v_pool, v_set);
        assert!(
            Limit::of_view(r#"{"metric":"budget","amount":50,"pool":"a","member_set":"b"}"#)
                .is_none()
        );

        for bad in [
            "pools:\n  fast: { members: [{ model: m1 }] }\ngroups:\n  g:\n    limits:\n      - { budget: 10, pool: fast, member_set: other }\n",
            "groups:\n  g:\n    limits:\n      - { budget: 10, pool: \"\" }\n",
        ] {
            let d = document(bad).expect("bad yaml");
            let mut r = Vec::new();
            judge_groups(&d, &mut r);
            assert!(!r.is_empty(), "must refuse invalid scope: {bad}");
        }
        let d_unk = document(
            "groups:\n  g:\n    limits:\n      - { budget: 10, member_set: unknown_pool }\n",
        )
        .expect("unk");
        let mut r_unk = Vec::new();
        judge_group_sets(&d_unk, &["fast"], &mut r_unk);
        assert!(
            !r_unk.is_empty(),
            "resolved set check must refuse unknown_pool"
        );
        let mut r_empty = Vec::new();
        judge_group_sets(&d_unk, &[], &mut r_empty);
        assert!(
            !r_empty.is_empty(),
            "empty resolved sets must refuse member_set"
        );
    }

    #[test]
    fn judge_groups_rejects_malformed_limits_multi_metrics_missing_parents_depth_and_enabled() {
        // Malformed limits: non-sequence, non-mapping item, missing metric, amount without of.
        for bad in [
            "groups:\n  g:\n    limits: { requests: 10 }\n",
            "groups:\n  g:\n    limits:\n      - not_a_mapping\n",
            "groups:\n  g:\n    limits:\n      - { per: day }\n",
            "groups:\n  g:\n    limits:\n      - { amount: 100, per: day }\n",
            "groups:\n  g:\n    child_default:\n      limits: { requests: 5 }\n",
            "groups:\n  g:\n    child_default: bad\n",
        ] {
            let d = document(bad).expect("yaml");
            let mut r = Vec::new();
            judge_groups(&d, &mut r);
            assert!(!r.is_empty(), "must refuse malformed limits: {bad}");
        }

        // Multiple metrics including declared units and amount.
        for bad in [
            "groups:\n  g:\n    limits:\n      - { requests: 10, unit_points: 20, per: day }\n",
            "groups:\n  g:\n    limits:\n      - { unit_a: 10, unit_b: 20, per: day }\n",
            "groups:\n  g:\n    limits:\n      - { requests: 10, amount: 20, of: tokens, per: day }\n",
            "groups:\n  g:\n    limits:\n      - { budget: 10, amount: 20, of: usd, per: day }\n",
        ] {
            let d = document(bad).expect("yaml");
            let mut r = Vec::new();
            judge_groups(&d, &mut r);
            assert!(!r.is_empty(), "must refuse multiple metrics: {bad}");
        }

        // Missing parent and non-string parent.
        for bad in [
            "groups:\n  child:\n    parent: nonexistent\n",
            "groups:\n  child:\n    parent: 123\n",
            "groups:\n  child:\n    parent: \"\"\n",
        ] {
            let d = document(bad).expect("yaml");
            let mut r = Vec::new();
            judge_groups(&d, &mut r);
            assert!(!r.is_empty(), "must refuse invalid/missing parent: {bad}");
        }

        // Invalid enabled values (e.g. quoted "false", integer 0).
        for bad in [
            "groups:\n  g:\n    enabled: \"false\"\n",
            "groups:\n  g:\n    enabled: 0\n",
        ] {
            let d = document(bad).expect("yaml");
            let mut r = Vec::new();
            judge_groups(&d, &mut r);
            assert!(!r.is_empty(), "must refuse non-boolean enabled: {bad}");
        }
        // Valid boolean enabled must pass.
        for good in [
            "groups:\n  g:\n    enabled: false\n",
            "groups:\n  g:\n    enabled: true\n",
        ] {
            let d = document(good).expect("yaml");
            let mut r = Vec::new();
            judge_groups(&d, &mut r);
            assert!(r.is_empty(), "must accept boolean enabled: {r:?}");
        }

        // Depth: 32 levels (g0..g31) must pass; 33 levels (g0..g32) must be refused.
        let make_chain = |n: usize| {
            let mut s = String::from("groups:\n  g0: {}\n");
            for i in 1..n {
                s.push_str(&format!("  g{i}:\n    parent: g{}\n", i - 1));
            }
            s
        };
        let d32 = document(&make_chain(32)).expect("yaml 32");
        let mut r32 = Vec::new();
        judge_groups(&d32, &mut r32);
        assert!(r32.is_empty(), "32-level hierarchy must pass: {r32:?}");

        let d33 = document(&make_chain(33)).expect("yaml 33");
        let mut r33 = Vec::new();
        judge_groups(&d33, &mut r33);
        assert!(
            r33.iter().any(|m| m.contains("maximum depth")),
            "33-level hierarchy must be refused: {r33:?}"
        );
    }

    #[test]
    fn fix1_a_view_whose_of_is_not_text_is_no_limit() {
        for bad in ["5", "\"\"", "{}", "[\"points\"]", "true"] {
            let view = format!(r#"{{"metric":"budget","of":{bad},"amount":10,"per":"day"}}"#);
            assert_eq!(Limit::of_view(&view), None, "{view}");
        }
        assert_eq!(
            Limit::of_view(r#"{"metric":"budget","of":null,"amount":10,"per":"day"}"#),
            Some(Limit::new(Metric::Budget, 10, Some(Per::Day)))
        );
    }

    #[test]
    fn fix1_a_group_that_would_be_skipped_is_refused() {
        let judge = |text: &str| {
            let mut out = Vec::new();
            judge_groups(&document(text).expect("yaml"), &mut out);
            out
        };
        for bad in [
            "groups:\n  42:\n    limits:\n      - { requests: 1, per: day }\n",
            "groups: [a]\n",
            "groups: a\n",
        ] {
            assert!(!judge(bad).is_empty(), "must refuse: {bad}");
        }
        for fine in [
            "groups:\n",
            "groups:\n  \"42\":\n    limits:\n      - { requests: 1, per: day }\n",
        ] {
            assert!(judge(fine).is_empty(), "must accept: {fine}");
        }
    }
}
