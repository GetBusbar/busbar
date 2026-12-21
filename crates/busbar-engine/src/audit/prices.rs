// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The rate-card price history (rc1's `busbar.prices1`: `cost/history.rs`, `persistence/prices.rs` and
//! `prices/runtime.rs`), byte for byte: the fleet-shared, dated history of the rate cards the configuration resolved,
//! so money is priced at the rate sheet it was earned under.
//!
//! Rows in namespace `busbar.prices1`: `E ‖ key` the entry (JSON: `v`, `from`, `until`, `appended_at`, `author`,
//! `actor`, `base`, `writer`, `set`, `rate_card` (rc1's `StoredRateCard`), `correction`), `S ‖ key` its status (JSON:
//! `version`, `digest` (SHA-256 of the entry's bytes), `own`, `phase`, `activation`), `H` the newest key, and
//! `V ‖ key ‖ voider` a void. A key is `t_ms (BE8) ‖ boot random (8) ‖ counter (BE4)`; an entry's id is the first 12
//! bytes of its key's SHA-256, and a metering row names it as `busbar.rate_card.entry.v1:<24 hex>`.
//!
//! An entry this build writes is complete when written (`own: false`, `phase: active`, rc1's form of an entry no
//! activation follows): the opening entry when the history is empty (the booting rate sheet, effective from 0), a
//! change whenever the configuration resolves different rate cards, an amend over a closed window, a void. Reading
//! resolves as rc1's history does: at an instant, the newest live entry covering it; an amend covering the instance
//! overrides the era an earlier entry opened; of several openings the oldest wins.

use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::fmt::Write as _;
use std::sync::Arc;

use busbar_config::RateCard;
use busbar_plugin_sdk::json::{self, JsonContainerTrait as _, JsonValueTrait as _};

use super::body::hex;
use super::quote;
use crate::store::{CoreStore, Outcome};

const PRICES: [u8; 16] = *b"busbar.prices1\0\0";
pub(super) const VERSION_PREFIX: &str = "busbar.rate_card.entry.v1:";
/// Nano-units per configured micro-unit (rc1's `UnitRate` wire form: whole micro-units as an integer).
const NANOS_PER_MICRO: u128 = 1_000;

/// Why an entry exists (rc1's `EntryAuthor`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Author {
    Opening,
    Change,
    /// The amend's reason, SHA-256 hex.
    Amend(String),
    /// Copied from a node's journal by rc1's first-boot migration: `{node, node_seq, opening, reason}`.
    Migrated(String),
}

/// One stored entry (rc1's `StoredEntry`), its rate sheet as stored and as the cards it prices by plane.
#[derive(Clone, Debug)]
pub(super) struct Entry {
    pub(super) key: [u8; 20],
    pub(super) id: String,
    pub(super) from: u64,
    pub(super) until: Option<u64>,
    pub(super) appended_at: u64,
    pub(super) author: Author,
    pub(super) actor: String,
    pub(super) base: Option<[u8; 20]>,
    pub(super) writer: u64,
    pub(super) set: Vec<String>,
    pub(super) sheet: Vec<u8>,
    pub(super) cards: BTreeMap<String, RateCard>,
    pub(super) voided: bool,
    /// Its entry and status rows as stored (empty for one not written yet): what a guard on it names.
    stored: (Vec<u8>, Vec<u8>),
}

// An entry key's id as metering rows name it (rc1's `EntryId`): the first 12 bytes of its SHA-256, hex.
impl_one! {
    pub(super) fn id(key: &[u8; 20]) -> String { hex(busbar_crypto::sha256(key).get(..12).unwrap_or_default()) }
    pub(super) fn parse_key(text: &str) -> Option<[u8; 20]> { unhex(text) }
}

impl Entry {
    impl_one! { pub(super) fn flat_fee(&self) -> Option<u128> { Stored::parse(&self.sheet).and_then(|s| u128::try_from(s.fee).ok()) } }
}

fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let mut out = [0; N];
    if text.len() != 2 * N {
        return None;
    }
    for (at, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * at..2 * at + 2)?, 16).ok()?;
    }
    Some(out)
}

/// A configured rate in rc1's `UnitRate` wire form: whole micro-units as an integer, else `"w.fff"` with trailing
/// zeroes trimmed.
fn unit_rate(nanos: u128) -> String {
    let (whole, frac) = (nanos / NANOS_PER_MICRO, nanos % NANOS_PER_MICRO);
    if frac == 0 {
        return whole.to_string();
    }
    format!(
        r#""{}""#,
        format!("{whole}.{frac:03}").trim_end_matches('0')
    )
}

fn read_rate(value: &json::Value) -> Option<u128> {
    if let Some(whole) = value.as_u64() {
        return u128::from(whole).checked_mul(NANOS_PER_MICRO);
    }
    let (whole, frac) = value
        .as_str()?
        .split_once('.')
        .unwrap_or((value.as_str()?, ""));
    if frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let frac: u128 = format!("{frac:0<3}").parse().ok()?;
    whole
        .parse::<u128>()
        .ok()?
        .checked_mul(NANOS_PER_MICRO)?
        .checked_add(frac)
}

type PendingRecovery = ([u8; 20], Vec<u8>, Vec<u8>, u64);

/// Each lane's units and their nano-unit rates.
type Lanes = BTreeMap<String, BTreeMap<String, u128>>;

/// A plane's sheet in a [`Stored`]: its lanes, and its fees (per request, per session).
type PlaneSheet = (Option<Lanes>, Option<(i64, i64)>);

/// rc1's `StoredRateCard` (`config/rate_card.rs`): the flat sheet, the flat request fee, and per plane its lanes and its
/// fees (per request, per session). One shape read and written by every use: the resolver, pricing, the history
/// page and a correction's overlay.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Stored {
    flat: Option<Lanes>,
    fee: i64,
    planes: BTreeMap<String, PlaneSheet>,
}

fn lanes_of(value: &json::Value) -> Option<Lanes> {
    let mut lanes = Lanes::new();
    for (lane, entry) in value.as_object()?.iter() {
        let _ = entry.as_object()?;
        let units = entry.get("units").map_or(Some(BTreeMap::new()), |units| {
            units
                .as_object()?
                .iter()
                .map(|(u, r)| Some((u.to_owned(), read_rate(r)?)))
                .collect()
        })?;
        lanes.insert(lane.to_owned(), units);
    }
    Some(lanes)
}

impl Stored {
    /// rc1's `StoredRateCard` read back (`None`: it does not read).
    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        let doc = json::parse_value(bytes).ok()?;
        let _ = doc.as_object()?;
        let flat = match doc.get("rate_card").filter(|f| !f.is_null()) {
            Some(v) => Some(lanes_of(v)?),
            None => None,
        };
        let mut planes = BTreeMap::new();
        if let Some(found) = doc.get("planes").filter(|v| !v.is_null()) {
            for (plane, at) in found.as_object()?.iter() {
                let _ = at.as_object()?;
                let lanes = match at.get("rate_card").filter(|v| !v.is_null()) {
                    Some(v) => Some(lanes_of(v)?),
                    None => None,
                };
                let fee = |f: &json::Value, k: &str| match f.get(k).filter(|v| !v.is_null()) {
                    None => Some(0i64),
                    Some(v) => v.as_u64().and_then(|n| i64::try_from(n).ok()),
                };
                let fees = match at.get("fees").filter(|v| !v.is_null()) {
                    Some(f) => {
                        let _ = f.as_object()?;
                        Some((fee(f, "per_request")?, fee(f, "per_session")?))
                    }
                    None => None,
                };
                planes.insert(plane.to_owned(), (lanes, fees));
            }
        }
        let fee = match doc.get("per_request_fee").filter(|v| !v.is_null()) {
            None => 0i64,
            Some(v) => v.as_u64().and_then(|n| i64::try_from(n).ok())?,
        };
        Some(Self { flat, fee, planes })
    }

    /// rc1's `StoredRateCard` bytes: `rate_card`, `per_request_fee`, `planes` (each its `rate_card` and `fees` when
    /// present), every map ordered, a rate in `UnitRate`'s wire form.
    pub(super) fn bytes(&self) -> Vec<u8> {
        let lanes = |out: &mut String, lanes: &Lanes| {
            out.push('{');
            for (n, (lane, units)) in lanes.iter().enumerate() {
                let _ = write!(out, "{}{}:{{", if n == 0 { "" } else { "," }, quote(lane));
                if !units.is_empty() {
                    let body = units
                        .iter()
                        .map(|(u, r)| format!("{}:{}", quote(u), unit_rate(*r)))
                        .collect::<Vec<_>>()
                        .join(",");
                    let _ = write!(out, r#""units":{{{body}}}"#);
                }
                out.push('}');
            }
            out.push('}');
        };
        let mut out = String::from(r#"{"rate_card":"#);
        match &self.flat {
            Some(flat) => lanes(&mut out, flat),
            None => out.push_str("null"),
        }
        let _ = write!(out, r#","per_request_fee":{},"planes":{{"#, self.fee);
        for (n, (plane, (sheet, fees))) in self.planes.iter().enumerate() {
            let _ = write!(out, "{}{}:{{", if n == 0 { "" } else { "," }, quote(plane));
            if let Some(sheet) = sheet {
                out.push_str(r#""rate_card":"#);
                lanes(&mut out, sheet);
            }
            if let Some((per_request, per_session)) = fees {
                let comma = if sheet.is_some() { "," } else { "" };
                let _ = write!(
                    out,
                    r#"{comma}"fees":{{"per_request":{per_request},"per_session":{per_session}}}"#
                );
            }
            out.push('}');
        }
        out.push_str("}}");
        out.into_bytes()
    }
}

/// rc1's `StoredRateCard` bytes of the cards `resolved` names (`Settled::rate_card_bytes`: per plane term its fees and
/// its lanes' nano-unit rates), each plane by its instance: no flat sheet, a flat fee of 0.
pub(super) fn stored_sheet(resolved: &[u8]) -> Option<Vec<u8>> {
    let doc = json::parse_value(resolved).ok()?;
    let mut stored = Stored::default();
    for (term, sheet) in doc.as_object()?.iter() {
        if sheet.get("invalid_fees").and_then(json::Value::as_bool) == Some(true) {
            return None;
        }
        let mut lanes = Lanes::new();
        for (lane, units) in sheet
            .get("rate_card")
            .and_then(json::Value::as_object)
            .iter()
            .flat_map(|l| l.iter())
        {
            let rates = units
                .as_object()?
                .iter()
                .map(|(u, r)| Some((u.to_owned(), u128::from(r.as_u64()?))));
            lanes.insert(lane.to_owned(), rates.collect::<Option<_>>()?);
        }
        let has_fees = sheet.get("fees").is_some_and(|f| !f.is_null());
        let fees = if let Some(f) = sheet.get("fees").filter(|f| !f.is_null()) {
            let obj = f.as_object()?;
            let fee = |name: &str| match obj.get(&name) {
                None => Some(0i64),
                Some(v) => v.as_i64().filter(|&n| n >= 0),
            };
            (fee("per_request")?, fee("per_session")?)
        } else {
            (0, 0)
        };
        let sheet = (!lanes.is_empty()).then_some(lanes);
        let fees = (fees != (0, 0) || (sheet.is_none() && has_fees)).then_some(fees);
        if sheet.is_some() || fees.is_some() {
            stored
                .planes
                .insert(super::instance_of(term).to_owned(), (sheet, fees));
        }
    }
    Some(stored.bytes())
}

impl_one! {
    fn decode_cards(stored: &[u8]) -> Option<BTreeMap<String, RateCard>> { let parsed = Stored::parse(stored)?; let mut cards = BTreeMap::new(); if let Some(flat) = parsed.flat { let lanes = flat.into_iter().map(|(l, u)| (l, u.into_iter().collect())).collect(); cards.insert(String::new(), RateCard { lanes, fee_minor: u128::try_from(parsed.fee).ok()?, session_fee_minor: 0, invalid_fees: false }); } for (plane, (lanes, fees)) in parsed.planes { let lanes = lanes.unwrap_or_default().into_iter().map(|(l, u)| (l, u.into_iter().collect())).collect(); let (fee, session_fee) = fees.unwrap_or((0, 0)); cards.insert(plane, RateCard { lanes, fee_minor: u128::try_from(fee).ok()?, session_fee_minor: u128::try_from(session_fee).ok()?, invalid_fees: false }); } Some(cards) }
    #[cfg(test)]
    pub(super) fn sheet_of(stored: &[u8], plane: &str) -> Option<RateCard> { decode_cards(stored).and_then(|mut c| c.remove(plane).or_else(|| c.remove(""))) }
}

impl Entry {
    /// The entry row's bytes (rc1's `StoredEntry::value`: `v` 1, members in its order, absent options null).
    pub(super) fn value(&self) -> Vec<u8> {
        let author = match &self.author {
            Author::Opening => r#"{"kind":"opening"}"#.to_owned(),
            Author::Change => r#"{"kind":"change"}"#.to_owned(),
            Author::Amend(reason) => format!(r#"{{"kind":"amend","reason":{}}}"#, quote(reason)),
            Author::Migrated(raw) => raw.clone(),
        };
        let number = |n: Option<u64>| n.map_or_else(|| "null".to_owned(), |n| n.to_string());
        let base = self
            .base
            .map_or_else(|| "null".to_owned(), |base| quote(&hex(&base)));
        let set: Vec<String> = self.set.iter().map(|field| quote(field)).collect();
        format!(
            r#"{{"v":1,"from":{},"until":{},"appended_at":{},"author":{author},"actor":{},"base":{base},"writer":{},"set":[{}],"rate_card":{},"correction":null}}"#,
            self.from,
            number(self.until),
            self.appended_at,
            quote(&self.actor),
            self.writer,
            set.join(","),
            String::from_utf8_lossy(&self.sheet),
        )
        .into_bytes()
    }

    impl_one! {
        /// An entry read back with its status: `Ok(None)` only for legitimately inactive entries (`prepared`/`activating`/`aborted`), `Err` for any corrupt active entry or corrupt status row.
        fn read(key: [u8; 20], value: &[u8], status: &[u8]) -> Result<Option<Self>, String> { let bad = |why: &str| format!("corrupt rate-card history entry {}: {why}", hex(&key)); let state = json::parse_value(status).map_err(|_| bad("malformed status JSON"))?; let phase = state.get("phase").and_then(json::Value::as_str).ok_or_else(|| bad("missing status phase"))?; if matches!(phase, "prepared" | "activating" | "aborted" | "rolled_back") { return Ok(None); } else if phase != "active" { return Err(bad("unknown status phase")); } let digest: Vec<u8> = state.get("digest").and_then(json::Value::as_array).ok_or_else(|| bad("missing status digest"))?.iter().map(|b| b.as_u64().and_then(|n| u8::try_from(n).ok())).collect::<Option<_>>().ok_or_else(|| bad("invalid status digest"))?; if digest != busbar_crypto::sha256(value) { return Err(bad("status digest mismatch")); } let doc = json::parse_value(value).map_err(|_| bad("malformed entry JSON"))?; if !matches!(doc.get("v").and_then(json::Value::as_u64), Some(1 | 2)) { return Err(bad("unsupported entry version")); } let activation = match state.get("activation") { None => None, Some(a) if a.is_null() => None, Some(a) => Some(a.get("effective_from").and_then(json::Value::as_u64).ok_or_else(|| bad("invalid activation"))?) }; let author = doc.get("author").ok_or_else(|| bad("missing author"))?; let author = match author.get("kind").and_then(json::Value::as_str) { Some("opening") => Author::Opening, Some("change") => Author::Change, Some("amend") => Author::Amend(author.get("reason").and_then(json::Value::as_str).ok_or_else(|| bad("missing amend reason"))?.to_owned()), Some("migrated") => Author::Migrated(json::to_string(author).map_err(|_| bad("migrated author"))?), _ => return Err(bad("unknown author kind")) }; let req_u64 = |k| doc.get(k).and_then(json::Value::as_u64).ok_or_else(|| bad(k)); let req_str = |k| doc.get(k).and_then(json::Value::as_str).map(str::to_owned).ok_or_else(|| bad(k)); let from = match activation { Some(f) => f, None => req_u64("from")? }; let until = match doc.get("until") { None => None, Some(v) if v.is_null() => None, Some(v) => Some(v.as_u64().ok_or_else(|| bad("invalid until"))?) }; if until.is_some_and(|u| u <= from) { return Err(bad("until <= from")); } let base = match doc.get("base") { None => None, Some(v) if v.is_null() => None, Some(v) => Some(v.as_str().and_then(unhex::<20>).ok_or_else(|| bad("invalid base"))?) }; let raw_sheet = json::to_vec(doc.get("rate_card").ok_or_else(|| bad("missing rate_card"))?).map_err(|_| bad("rate_card encode"))?; let sheet = Stored::parse(&raw_sheet).ok_or_else(|| bad("corrupt rate_card"))?.bytes(); let cards = decode_cards(&sheet).ok_or_else(|| bad("corrupt rate_card"))?; Ok(Some(Self { key, id: id(&key), from, until, appended_at: req_u64("appended_at")?, author, actor: req_str("actor")?, base, writer: req_u64("writer")?, set: Vec::new(), sheet, cards, voided: false, stored: (value.to_vec(), status.to_vec()) })) }
        pub(super) fn rate_sheet(&self, plane: &str) -> Option<&RateCard> { self.cards.get(plane).or_else(|| self.cards.get("")) }
        fn opening(&self) -> bool { self.author == Author::Opening || matches!(&self.author, Author::Migrated(raw) if raw.contains(r#""opening":true"#)) }
        fn amend(&self) -> bool { matches!(self.author, Author::Amend(_)) || matches!(&self.author, Author::Migrated(raw) if raw.contains(r#""reason":""#)) }
        fn covers(&self, at: u64) -> bool { !self.voided && at >= self.from && self.until.is_none_or(|until| at < until) }
    }
}

impl_one! { fn status(value: &[u8]) -> Vec<u8> { status_of(value, false, "active", None) } }

/// An entry's status row in `phase` (rc1's `Status`): `own` for an entry its writer activates itself, with its
/// activation once authorized.
fn status_of(value: &[u8], own: bool, phase: &str, activation: Option<u64>) -> Vec<u8> {
    let digest: Vec<String> = busbar_crypto::sha256(value)
        .iter()
        .map(u8::to_string)
        .collect();
    let activation = activation.map_or_else(
        || "null".to_owned(),
        |from| format!(r#"{{"effective_from":{from}}}"#),
    );
    format!(
        r#"{{"version":1,"digest":[{}],"own":{own},"phase":"{phase}","activation":{activation}}}"#,
        digest.join(",")
    )
    .into_bytes()
}

/// The history as read (rc1's resolved `History`): its entries in key order, voids applied, every opening but the
/// oldest voided.
#[derive(Clone, Debug, Default)]
pub(super) struct Book {
    pub(super) entries: Vec<Arc<Entry>>,
    /// O(1) index from 24-hex entry id to `entries` position.
    by_id: HashMap<String, usize>,
    /// Global disjoint sorted active-amendment intervals `(from, until, max_amend_idx)` built in O(A log A) (M9 + M20).
    amend_spans: Vec<(u64, Option<u64>, usize)>,
    /// The scan generation the history was read at (rc1 reports it with every page).
    pub(super) generation: Option<u64>,
}

impl Book {
    impl_one! {
        fn reindex(&mut self) { self.by_id.clear(); self.amend_spans.clear(); for (i, e) in self.entries.iter().enumerate() { self.by_id.insert(e.id.clone(), i); } let mut evs: Vec<(u64, bool, usize)> = Vec::new(); for (i, e) in self.entries.iter().enumerate() { if !e.voided && e.amend() && e.until.is_none_or(|u| e.from < u) { evs.push((e.from, true, i)); if let Some(u) = e.until { evs.push((u, false, i)); } } } if evs.is_empty() { return; } evs.sort_unstable_by_key(|&(t, _, _)| t); let (mut active, mut heap, mut prev_t, mut prev_w, mut k) = (vec![false; self.entries.len()], BinaryHeap::new(), 0u64, None::<usize>, 0usize); while k < evs.len() { let t = evs[k].0; if let Some(w) = prev_w.filter(|_| t > prev_t) { if self.amend_spans.last().is_some_and(|l| l.1 == Some(prev_t) && l.2 == w) { if let Some(l) = self.amend_spans.last_mut() { l.1 = Some(t); } } else { self.amend_spans.push((prev_t, Some(t), w)); } } while k < evs.len() && evs[k].0 == t { let (_, on, ai) = evs[k]; active[ai] = on; if on { heap.push(ai); } k += 1; } while heap.peek().is_some_and(|&top| !active[top]) { heap.pop(); } prev_w = heap.peek().copied(); prev_t = t; } if let Some(w) = prev_w { if self.amend_spans.last().is_some_and(|l| l.1 == Some(prev_t) && l.2 == w) { if let Some(l) = self.amend_spans.last_mut() { l.1 = None; } } else { self.amend_spans.push((prev_t, None, w)); } } }
        pub(super) fn load(rows: &[(Vec<u8>, Vec<u8>)]) -> Result<Self, String> { let corrupt = || "corrupt rate-card history row".to_owned(); let (mut e_rows, mut s_rows, mut v_rows) = (Vec::new(), HashMap::<[u8; 20], &[u8]>::new(), Vec::new()); for (at, value) in rows { match at.first() { Some(&b'E') => { let key: [u8; 20] = at.get(1..).and_then(|k| k.try_into().ok()).ok_or_else(corrupt)?; e_rows.push((key, value.as_slice())); } Some(&b'S') => { let key: [u8; 20] = at.get(1..).and_then(|k| k.try_into().ok()).ok_or_else(corrupt)?; s_rows.insert(key, value.as_slice()); } Some(&b'V') => { let key: [u8; 20] = at.get(1..21).and_then(|k| k.try_into().ok()).ok_or_else(corrupt)?; v_rows.push((key, value.as_slice())); } _ => {} } } let mut entries: Vec<Entry> = Vec::new(); let mut seen_e = std::collections::HashSet::with_capacity(e_rows.len()); for (key, value) in e_rows { let status = s_rows.get(&key).copied().ok_or_else(corrupt)?; seen_e.insert(key); if let Some(entry) = Entry::read(key, value, status)? { entries.push(entry); } } for (key, status) in s_rows { if !seen_e.contains(&key) { let state = json::parse_value(status).map_err(|_| corrupt())?; if state.get("phase").and_then(json::Value::as_str) == Some("active") { return Err(corrupt()); } } } entries.sort_by_key(|e| e.key); if let Some(winner) = entries.iter().position(Entry::opening) { entries.iter_mut().skip(winner + 1).filter(|e| e.opening()).for_each(|e| e.voided = true); } let key_idx: HashMap<[u8; 20], usize> = entries.iter().enumerate().map(|(i, e)| (e.key, i)).collect(); for (key, value) in v_rows { let rec = json::parse_value(value).map_err(|_| corrupt())?; let voided = rec.get("voided").and_then(json::Value::as_str).and_then(unhex::<20>); if voided != Some(key) { return Err(corrupt()); } let idx = *key_idx.get(&key).ok_or_else(corrupt)?; entries[idx].voided = true; } let mut book = Self { entries: entries.into_iter().map(Arc::new).collect(), ..Self::default() }; book.reindex(); Ok(book) }
        pub(super) fn has_version(&self, version: &str) -> bool { version.strip_prefix(VERSION_PREFIX).is_some_and(|w| self.by_id.contains_key(w)) }
        pub(super) fn resolve_entry(&self, version: &str, wall: u64) -> Option<&Entry> { let wanted = version.strip_prefix(VERSION_PREFIX)?; let orig_i = *self.by_id.get(wanted)?; let original = self.entries.get(orig_i)?; let pos = self.amend_spans.partition_point(|&(from, _, _)| from <= wall); let chosen = pos.checked_sub(1).and_then(|k| self.amend_spans.get(k)).filter(|&&(_, until, ai)| until.is_none_or(|u| wall < u) && ai > orig_i).and_then(|&(_, _, ai)| self.entries.get(ai)).unwrap_or(original); Some(chosen.as_ref()) }
        pub(super) fn resolve_ref(&self, version: &str, wall: u64, plane: &str) -> Option<(Option<&RateCard>, [u8; 20])> { self.resolve_entry(version, wall).map(|chosen| (chosen.rate_sheet(plane), chosen.key)) }
        pub(super) fn at_boundary(&self, as_of: [u8; 20]) -> Option<Self> { self.entries.iter().any(|e| e.key == as_of).then(|| { let mut b = Self { entries: self.entries.iter().filter(|e| e.key <= as_of).cloned().collect(), by_id: HashMap::new(), amend_spans: Vec::new(), generation: self.generation }; b.reindex(); b }) }
        fn head(&self) -> Option<[u8; 20]> { self.entries.last().map(|entry| entry.key) }
        fn sole(&self, from: u64, until: u64) -> Option<&Entry> { let base = self.at(from)?; let reaches = base.until.is_none_or(|end| until <= end); let outranked = self.entries.iter().any(|e| e.key > base.key && !e.voided && e.covers_any(from, until)); (reaches && !outranked).then_some(base) }
        pub(super) fn at_arc(&self, at: u64) -> Option<&Arc<Entry>> { self.entries.iter().rev().find(|entry| entry.covers(at)) }
        pub(super) fn at(&self, at: u64) -> Option<&Entry> { self.at_arc(at).map(Arc::as_ref) }
        #[cfg(test)]
        pub(super) fn era(&self, at: u64) -> Option<(u64, String)> { self.at(at).map(|entry| (entry.from, format!("{VERSION_PREFIX}{}", id(&entry.key)))) }
        pub(super) fn has_key(&self, key: [u8; 20]) -> bool { self.by_id.contains_key(&id(&key)) }
        pub(super) fn resolve_at_ref(&self, wall: u64, plane: &str) -> Option<(Option<&RateCard>, [u8; 20])> { self.at(wall).map(|chosen| (chosen.rate_sheet(plane), chosen.key)) }
        #[cfg(test)]
        pub(super) fn sheet(&self, version: &str, wall: u64, plane: &str) -> Option<RateCard> { self.resolve_ref(version, wall, plane).and_then(|(s, _)| s.cloned()) }
    }

    /// The spans each entry is the one in force over (rc1's `in_force`): every boundary of a live entry, each run of
    /// one owner closed at the next boundary another owns.
    fn spans(&self) -> Vec<([u8; 20], u64, Option<u64>)> {
        let mut bounds = vec![0];
        for entry in self.entries.iter().filter(|e| !e.voided) {
            bounds.push(entry.from);
            bounds.extend(entry.until);
        }
        bounds.sort();
        bounds.dedup();
        let (mut out, mut run) = (Vec::new(), None::<([u8; 20], u64)>);
        for from in bounds {
            let owner = self.at(from).map(|entry| entry.key);
            if run.is_some_and(|(key, _)| Some(key) == owner) {
                continue;
            }
            if let Some((key, start)) = run.take() {
                out.push((key, start, Some(from)));
            }
            run = owner.map(|key| (key, from));
        }
        out.extend(run.map(|(key, start)| (key, start, None)));
        out
    }

    /// One page of the history as rc1's `GET /ledger/rate-history` prints it (`RateHistoryPage`): the entries after
    /// key `after` (hex) in key order, at most `limit`, the next page's cursor, and the read's `generation`.
    pub(super) fn page(
        &self,
        after: Option<&str>,
        limit: usize,
        generation: Option<u64>,
    ) -> String {
        let spans = self.spans();
        let listed: Vec<&Entry> = self
            .entries
            .iter()
            .map(Arc::as_ref)
            .filter(|e| after.is_none_or(|after| hex(&e.key).as_str() > after))
            .take(limit.saturating_add(1))
            .collect();
        let more = listed.len() > limit;
        let listed = listed.get(..limit.min(listed.len())).unwrap_or_default();
        let mut out = String::from(r#"{"items":["#);
        for (n, entry) in listed.iter().enumerate() {
            let in_force = spans.iter().filter(|(key, _, _)| *key == entry.key);
            row(
                &mut out,
                n,
                entry,
                in_force.map(|(_, from, until)| (*from, *until)),
            );
        }
        let next = listed
            .last()
            .filter(|_| more)
            .map(|last| quote(&cursor(&hex(&last.key))));
        let generation = generation.map_or_else(|| "null".to_owned(), |g| format!(r#""{g}""#));
        let _ = write!(
            out,
            r#"],"next_cursor":{},"generation":{generation}}}"#,
            next.as_deref().unwrap_or("null")
        );
        out
    }
}

// The keyset cursor rc1's admin mints for the history (`k1.ledger-rate-history..<hex of the last key's hex>`).
impl_one! {
    pub(super) fn cursor(last: &str) -> String { format!("k1.ledger-rate-history..{}", hex(last.as_bytes())) }
    pub(super) fn after(cursor: &str) -> Option<String> { let enc = cursor.strip_prefix("k1.ledger-rate-history..")?; let bytes = busbar_plugin_sdk::codec::hex_decode(enc.as_bytes())?; String::from_utf8(bytes.as_slice().to_vec()).ok().filter(|key| unhex::<20>(key).is_some()) }
}

/// One history row (rc1's `RateHistoryEntry`), from the entry as stored.
fn row(
    out: &mut String,
    n: usize,
    entry: &Entry,
    in_force: impl Iterator<Item = (u64, Option<u64>)>,
) {
    let doc = json::parse_value(&entry.stored.0).unwrap_or_default();
    let authored = doc
        .get("from")
        .and_then(json::Value::as_u64)
        .unwrap_or(entry.from);
    let until = |out: &mut String, name: &str, u: Option<u64>| {
        if let Some(u) = u {
            let _ = write!(out, r#","{name}":{u}"#);
        }
    };
    let author = doc.get("author");
    let a_str = |k: &str| author.and_then(|a| a.get(k)).and_then(json::Value::as_str);
    let (reason, kind) = (a_str("reason"), a_str("kind").unwrap_or("change"));
    let _ = write!(
        out,
        r#"{}{{"key":"{}","entry_id":"{}","effective_from_ms":{}"#,
        if n == 0 { "" } else { "," },
        hex(&entry.key),
        id(&entry.key),
        entry.from
    );
    until(out, "effective_until_ms", entry.until);
    let _ = write!(out, r#","authored_from_ms":{authored},"in_force":["#);
    for (m, (from, end)) in in_force.enumerate() {
        let _ = write!(
            out,
            r#"{}{{"from_ms":{from}"#,
            if m == 0 { "" } else { "," }
        );
        until(out, "until_ms", end);
        out.push('}');
    }
    let _ = write!(
        out,
        r#"],"voided":{},"written_as":"{}","author":"{kind}","actor":{},"writer_node":"{:016x}","appended_at_ms":{}"#,
        entry.voided,
        if reason.is_some() {
            "correction"
        } else {
            "configuration"
        },
        quote(&entry.actor),
        entry.writer,
        entry.appended_at,
    );
    if let Some(base) = entry.base {
        let _ = write!(out, r#","base_key":"{}""#, hex(&base));
    }
    let set: Vec<String> = doc
        .get("set")
        .and_then(json::Value::as_array)
        .into_iter()
        .flat_map(|s| s.iter().filter_map(json::Value::as_str).map(quote))
        .collect();
    let _ = write!(out, r#","set_fields":[{}]"#, set.join(","));
    if let Some(reason) = reason {
        let _ = write!(out, r#","correction":{{"from_ms":{authored}"#);
        until(out, "until_ms", entry.until);
        let _ = write!(out, r#","reason_sha256":{}}}"#, quote(reason));
    }
    if kind == "migrated" {
        let num = |k: &str| {
            author
                .and_then(|a| a.get(k))
                .and_then(json::Value::as_u64)
                .unwrap_or(0)
        };
        let opening = author
            .and_then(|a| a.get("opening"))
            .and_then(json::Value::as_bool)
            .unwrap_or(false);
        let _ = write!(
            out,
            r#","migrated_from":{{"node":"{:016x}","node_seq":"{}","opening":{opening}}}"#,
            num("node"),
            num("node_seq")
        );
    }
    if let Some(envelope) = doc.get("correction").and_then(json::Value::as_str) {
        let _ = write!(out, r#","envelope":{}"#, quote(envelope));
    }
    out.push_str(r#","rate_card":"#);
    sheet_row(out, &entry.sheet);
    out.push('}');
}

/// A stored rate sheet as rc1's history row prints it (`RateHistoryRateCard`).
fn sheet_row(out: &mut String, stored: &[u8]) {
    let sheet = Stored::parse(stored).unwrap_or_default();
    let _ = write!(
        out,
        r#"{{"per_request_fee_minor":"{}","cards":["#,
        sheet.fee
    );
    let flat = sheet.flat.iter().map(|lanes| (None, lanes));
    let planes = sheet
        .planes
        .iter()
        .filter_map(|(plane, (lanes, _))| Some((Some(plane), lanes.as_ref()?)));
    for (n, (plane, lanes)) in flat.chain(planes).enumerate() {
        let name = plane.map_or_else(|| "null".to_owned(), |p| quote(p));
        let _ = write!(
            out,
            r#"{}{{"plane":{name},"lanes":["#,
            if n == 0 { "" } else { "," }
        );
        for (m, (lane, units)) in lanes.iter().enumerate() {
            let composed = plane.map_or_else(|| lane.clone(), |p| format!("{p}\u{1f}{lane}"));
            let comma = if m == 0 { "" } else { "," };
            let _ = write!(
                out,
                r#"{comma}{{"lane":{},"rate_card_lane":{},"rates":["#,
                quote(lane),
                quote(&composed)
            );
            for (u, (class, nanos)) in units.iter().enumerate() {
                let micro = unit_rate(*nanos);
                let _ = write!(
                    out,
                    r#"{}{{"class":{},"micro_per_unit":"{}","nanos_per_unit":"{nanos}"}}"#,
                    if u == 0 { "" } else { "," },
                    quote(class),
                    micro.trim_matches('"')
                );
            }
            out.push_str("]}");
        }
        out.push_str("]}");
    }
    out.push_str(r#"],"plane_fees":["#);
    let fees = sheet
        .planes
        .iter()
        .filter_map(|(plane, (_, fees))| Some((plane, (*fees)?)));
    for (n, (plane, (per_request, per_session))) in fees.enumerate() {
        let _ = write!(
            out,
            r#"{}{{"plane":{},"per_request_minor":"{per_request}","per_session_minor":"{per_session}"}}"#,
            if n == 0 { "" } else { "," },
            quote(plane)
        );
    }
    out.push_str(r#"],"measurements":[]}"#);
}

/// Every `busbar.prices1` row, every page; probes Store generation via single-row `H` scan before full scan (M20 + M24).
pub(super) async fn read_cached(
    store: &CoreStore,
    prev: Option<&Arc<Book>>,
) -> Result<Arc<Book>, String> {
    if let Some(existing) = prev.filter(|b| b.generation.is_some()) {
        let probe = store
            .scan_raw(PRICES, b"H", None)
            .await
            .map_err(|e| format!("the rate-card history: the store answered {e:?}"))?;
        if Some(probe.generation) == existing.generation {
            return Ok(Arc::clone(existing));
        }
    }
    let page = store
        .scan_all_raw(PRICES, &[])
        .await
        .map_err(|e| format!("the rate-card history: the store answered {e:?}"))?;
    if let Some(existing) = prev.filter(|b| b.generation == Some(page.generation)) {
        return Ok(Arc::clone(existing));
    }
    let rows: Vec<_> = page
        .rows
        .into_iter()
        .map(|(key, value)| (key, value.as_slice().to_vec()))
        .collect();
    let mut book = Book::load(&rows)?;
    book.generation = Some(page.generation);
    Ok(Arc::new(book))
}

/// Every `busbar.prices1` row, every page.
pub(super) async fn read(store: &CoreStore) -> Result<Book, String> {
    read_cached(store, None).await.map(|b| (*b).clone())
}

/// A fresh entry key (rc1's `next_key`): after every key held, with this boot's random and a counter.
pub(super) fn next_key(book: &Book, boot: [u8; 8], counter: u32, now_ms: u64) -> [u8; 20] {
    let at = book.head().map_or(now_ms, |head| {
        let last = u64::from_be_bytes(
            head.get(..8)
                .and_then(|t| t.try_into().ok())
                .unwrap_or([0; 8]),
        );
        now_ms.max(last.saturating_add(1))
    });
    let mut key = [0; 20];
    key[..8].copy_from_slice(&at.to_be_bytes());
    key[8..16].copy_from_slice(&boot);
    key[16..].copy_from_slice(&counter.to_be_bytes());
    key
}

/// The entry a configuration that resolved rate sheet `sheet` (rc1's `StoredRateCard` bytes) adds: the opening entry
/// on an empty history, a change when the sheet in force differs, nothing when it is the same.
pub(super) fn change(
    book: &Book,
    sheet: &[u8],
    key: [u8; 20],
    node: u64,
    actor: &str,
    now_ms: u64,
) -> Option<Entry> {
    let previous = book.at(now_ms);
    if previous.is_some_and(|entry| entry.sheet == sheet) {
        return None;
    }
    let opening = book.entries.is_empty();
    Some(Entry {
        key,
        id: id(&key),
        from: if opening { 0 } else { now_ms },
        until: None,
        appended_at: now_ms,
        author: if opening {
            Author::Opening
        } else {
            Author::Change
        },
        actor: actor.to_owned(),
        base: previous.map(|entry| entry.key),
        writer: node,
        set: previous
            .map(|entry| differing(&entry.sheet, sheet))
            .unwrap_or_default(),
        cards: decode_cards(sheet).unwrap_or_default(),
        sheet: sheet.to_vec(),
        voided: false,
        stored: (Vec::new(), Vec::new()),
    })
}

/// One operator correction of the price history (rc1's `Correction`, `POST /ledger/amend-rate-history`): the window
/// `[from_ms, until_ms)` (UTC day boundaries), the reason, the request fee it sets (the flat one, or `plane`'s), and
/// the cells it prices: `(lane, class, nano-units per unit)`, a lane `<plane>\u{1f}<lane>` or a flat sheet's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Correction {
    pub from_ms: u64,
    pub until_ms: u64,
    pub reason: String,
    pub per_request_fee: Option<i64>,
    pub plane: Option<String>,
    pub cells: Vec<(String, String, u64)>,
}

/// An applied correction (rc1's answer): its history position, when it was appended and its reason's SHA-256.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Amended {
    pub seq: u64,
    pub amended_at_ms: u64,
    pub reason_sha256_hex: String,
}

/// The rates `cell` names in a stored sheet: its plane's or the flat sheet's lane.
fn lane_mut<'c>(sheet: &'c mut Stored, lane: &str) -> Option<&'c mut BTreeMap<String, u128>> {
    match lane.split_once('\u{1f}') {
        Some((plane, lane)) => sheet.planes.get_mut(plane)?.0.as_mut()?.get_mut(lane),
        None => sheet.flat.as_mut()?.get_mut(lane),
    }
}

/// The amend entry of correction `c` (rc1's `amend_by` and its `AmendRefused` rules, in order): a history, a window on
/// UTC day boundaries, a fee the sheet over it holds (the flat one, or the named plane's), a rate sheet in force at its
/// start, every cell a unit its lane prices, not applied already; then the cells and the fee laid over the base's
/// stored sheet. A stale base is the append's to find.
pub(super) fn correct(
    book: &Book,
    declared: &dyn Fn(&str, &str) -> bool,
    c: &Correction,
    writer: ([u8; 20], u64, &str, u64),
) -> Result<Entry, &'static str> {
    const DAY_MS: u64 = 86_400_000;
    if book.entries.iter().all(|e| e.voided) {
        return Err("no_history");
    }
    if !c.from_ms.is_multiple_of(DAY_MS)
        || !c.until_ms.is_multiple_of(DAY_MS)
        || c.until_ms <= c.from_ms
    {
        return Err("not_day_boundary");
    }
    let sole = book
        .sole(c.from_ms, c.until_ms)
        .and_then(|base| Stored::parse(&base.sheet));
    if let (Some(_), Some(base)) = (c.per_request_fee, &sole) {
        match &c.plane {
            None if base.flat.is_none() => return Err("no_flat_fee"),
            Some(plane) if !base.planes.contains_key(plane) => return Err("no_plane"),
            _ => {}
        }
    }
    let base = book.at(c.from_ms).ok_or("no_sole_price_table")?;
    let mut sheet = Stored::parse(&base.sheet).ok_or("no_sole_price_table")?;
    if let Some(mut sole) = sole {
        if c.cells.iter().any(|(lane, class, _)| {
            // rc1: a class the sheet prices on the lane, or a class or sum the lane's plane declares.
            let plane = lane.split_once('\u{1f}').map_or("", |(plane, _)| plane);
            !lane_mut(&mut sole, lane).is_some_and(|units| units.contains_key(class))
                && !declared(plane, class)
        }) {
            return Err("unknown_unit");
        }
    }
    let reason = hex(&busbar_crypto::sha256(c.reason.as_bytes()));
    let fee_of = |sheet: &Stored| match &c.plane {
        None => Some(sheet.fee),
        Some(plane) => sheet
            .planes
            .get(plane)
            .and_then(|(_, fees)| fees.map(|(per_request, _)| per_request)),
    };
    let applied = book.entries.iter().any(|e| {
        let Some(mut held) = Stored::parse(&e.sheet) else {
            return false;
        };
        e.author == Author::Amend(reason.clone())
            && (e.from, e.until) == (c.from_ms, Some(c.until_ms))
            && c.per_request_fee
                .is_none_or(|fee| fee_of(&held) == Some(fee))
            && c.cells.iter().all(|(lane, class, nanos)| {
                lane_mut(&mut held, lane).and_then(|units| units.get(class).copied())
                    == Some(u128::from(*nanos))
            })
    });
    if applied {
        return Err("already_applied");
    }
    for (lane, class, nanos) in &c.cells {
        let (units, lane_key) = match lane.split_once('\u{1f}') {
            Some((plane, l)) => (
                sheet
                    .planes
                    .entry(plane.to_owned())
                    .or_default()
                    .0
                    .get_or_insert_with(Lanes::new),
                l,
            ),
            None => (sheet.flat.get_or_insert_with(Lanes::new), lane.as_str()),
        };
        units
            .entry(lane_key.to_owned())
            .or_default()
            .insert(class.clone(), u128::from(*nanos));
    }
    if let Some(fee) = c.per_request_fee.map(|fee| fee.max(0)) {
        match &c.plane {
            None => sheet.fee = fee,
            Some(plane) => {
                let fees = &mut sheet.planes.entry(plane.clone()).or_default().1;
                *fees = Some((fee, fees.map_or(0, |(_, per_session)| per_session)));
            }
        }
    }
    amend(
        book,
        (c.from_ms, c.until_ms),
        sheet.bytes(),
        &c.reason,
        writer,
    )
    .map_err(|_| "stale_base")
}

// A staged entry the history moved under, rebased onto the entry now in force at its start (its key kept).
impl_one! {
    pub(super) fn rebase(entry: &mut Entry, book: &Book) { let base = book.at(entry.from).filter(|b| b.key != entry.key); entry.set = base.map(|b| differing(&b.sheet, &entry.sheet)).unwrap_or_default(); entry.base = base.map(|b| b.key); if entry.base.is_some() && entry.author == Author::Opening { entry.author = Author::Change; } }
}

/// The fields two stored rate cards differ in (rc1's `differing_fields`): per plane its `rate_card` and its `fees`.
fn differing(old: &[u8], new: &[u8]) -> Vec<String> {
    let (Some(old), Some(new)) = (Stored::parse(old), Stored::parse(new)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if old.flat != new.flat {
        out.push("rate_card".to_owned());
    }
    if old.fee != new.fee {
        out.push("per_request_fee".to_owned());
    }
    let names: std::collections::BTreeSet<&String> =
        old.planes.keys().chain(new.planes.keys()).collect();
    for plane in names {
        let (a, b) = (old.planes.get(plane), new.planes.get(plane));
        if a.and_then(|p| p.0.as_ref()) != b.and_then(|p| p.0.as_ref()) {
            out.push(format!("planes.{plane}.rate_card"));
        }
        if a.and_then(|p| p.1) != b.and_then(|p| p.1) {
            out.push(format!("planes.{plane}.fees"));
        }
    }
    out
}

/// The amend over `[from, until)` (ms) with rate sheet `sheet` and the SHA-256 of `reason` (rc1's `amend`): its base
/// must be the one live entry over the whole window (rc1's `sole_entry_over`), else the amend is stale.
pub(super) fn amend(
    book: &Book,
    window: (u64, u64),
    sheet: Vec<u8>,
    reason: &str,
    (key, node, actor, now_ms): ([u8; 20], u64, &str, u64),
) -> Result<Entry, &'static str> {
    let (from, until) = window;
    if until <= from || json::parse_value(&sheet).is_err() {
        return Err("invalid_amendment");
    }
    let base = book.sole(from, until).ok_or("stale_amendment")?;
    Ok(Entry {
        key,
        id: id(&key),
        from,
        until: Some(until),
        appended_at: now_ms,
        author: Author::Amend(hex(&busbar_crypto::sha256(reason.as_bytes()))),
        actor: actor.to_owned(),
        base: Some(base.key),
        writer: node,
        set: Vec::new(),
        cards: decode_cards(&sheet).unwrap_or_default(),
        sheet,
        voided: false,
        stored: (Vec::new(), Vec::new()),
    })
}

impl Entry {
    impl_one! { fn covers_any(&self, from: u64, until: u64) -> bool { self.from < until && self.until.is_none_or(|end| from < end) } }
}

/// Commits `entry` (rc1's `prepare` of an entry complete when written): its entry and status rows, absent before,
/// and the head when it is the newest, guarded by the head as `book` read it and the base's rows. `Ok(false)`: the
/// history moved; read it again.
pub(super) async fn append(store: &CoreStore, book: &Book, entry: &Entry) -> Result<bool, String> {
    let value = entry.value();
    prepare(store, book, entry, &status(&value), true).await
}

/// [`append`] with status `state`, moving the head when `head` (an entry complete when written).
async fn prepare(
    store: &CoreStore,
    book: &Book,
    entry: &Entry,
    state: &[u8],
    head: bool,
) -> Result<bool, String> {
    let value = entry.value();
    let row = |tag: u8, key: &[u8; 20]| [[tag].as_slice(), key].concat();
    let current = book.head().map(|key| key.to_vec());
    let mut guards = vec![
        (PRICES, row(b'E', &entry.key), None),
        (PRICES, row(b'S', &entry.key), None),
        (PRICES, b"H".to_vec(), current.as_deref()),
    ];
    if let Some(base) = entry
        .base
        .and_then(|key| book.entries.iter().find(|e| e.key == key))
    {
        guards.push((PRICES, row(b'E', &base.key), Some(base.stored.0.as_slice())));
        guards.push((PRICES, row(b'S', &base.key), Some(base.stored.1.as_slice())));
    }
    let mut writes = vec![
        (PRICES, row(b'E', &entry.key), Some(value.as_slice())),
        (PRICES, row(b'S', &entry.key), Some(state)),
    ];
    if head && book.head().is_none_or(|head| entry.key > head) {
        writes.push((PRICES, b"H".to_vec(), Some(&entry.key[..])));
    }
    let outcome = store.commit_raw(&guards, &writes).await;
    let outcome =
        outcome.map_err(|e| format!("the rate-card history: the store answered {e:?}"))?;
    Ok(outcome == Outcome::Applied)
}

impl_one! {
/// Recovers unfinished own-flow rate-card activations already authorized (`own == true && phase == "activating"`)
/// in `store` before serving; leaves unauthorized `prepared`, non-own, or terminal entries untouched (H5).
pub(super) async fn recover_unfinished(store: &CoreStore) -> Result<(), String> { let page = store .scan_all_raw(PRICES, &[]) .await .map_err(|e| format!("the rate-card history: the store answered {e:?}"))?; let rows: Vec<_> = page.rows.into_iter().map(|(k, v)| (k, v.as_slice().to_vec())).collect(); let mut pending: Vec<PendingRecovery> = Vec::new(); for (at, status) in rows.iter().filter(|(at, _)| at.first() == Some(&b'S')) { let state = json::parse_value(status).map_err(|_| "corrupt rate-card status row".to_owned())?; let own = state.get("own").and_then(json::Value::as_bool).unwrap_or(false);
        let phase = state.get("phase").and_then(json::Value::as_str).ok_or_else(|| "corrupt rate-card status phase".to_owned())?; if !own || phase != "activating" { continue; } let key: [u8; 20] = at.get(1..).and_then(|k| k.try_into().ok()).ok_or_else(|| "corrupt rate-card status key".to_owned())?; let value = rows.iter().find(|(k, _)| k.first() == Some(&b'E') && k.get(1..21) == Some(&key[..])).map(|(_, v)| v.clone()).ok_or_else(|| format!("unfinished rate-card entry {} missing E row", hex(&key)))?;
        let digest: Vec<u8> = state.get("digest").and_then(json::Value::as_array).ok_or_else(|| "corrupt unfinished status digest".to_owned())?.iter().map(|b| b.as_u64().and_then(|n| u8::try_from(n).ok())).collect::<Option<_>>().ok_or_else(|| "corrupt unfinished status digest".to_owned())?; if digest != busbar_crypto::sha256(&value) { return Err(format!("unfinished rate-card entry {} digest mismatch", hex(&key))); } let from = state.get("activation").and_then(|a| a.get("effective_from")).and_then(json::Value::as_u64).ok_or_else(|| format!("activating rate-card entry {} missing activation.effective_from", hex(&key)))?;
        pending.push((key, value, status.clone(), from)); } pending.sort_by_key(|(k, _, _, _)| *k); for (key, value, exact_status, from) in pending { finish_activate_raw(store, key, &value, from, Some(&exact_status)).await?; } Ok(()) }
    fn status_phase_checked(raw: &[u8], value: &[u8]) -> Result<(bool, String), String> { let st = json::parse_value(raw).map_err(|_| "corrupt rate-card status".to_owned())?; let own = st.get("own").and_then(json::Value::as_bool).ok_or_else(|| "corrupt rate-card status own".to_owned())?; let phase = st.get("phase").and_then(json::Value::as_str).ok_or_else(|| "corrupt rate-card status phase".to_owned())?.to_owned(); let digest: Vec<u8> = st.get("digest").and_then(json::Value::as_array).ok_or_else(|| "corrupt rate-card status digest".to_owned())?.iter().map(|b| b.as_u64().and_then(|n| u8::try_from(n).ok())).collect::<Option<_>>().ok_or_else(|| "corrupt rate-card status digest".to_owned())?; if digest != busbar_crypto::sha256(value) { return Err("rate-card status digest mismatch".to_owned()); } Ok((own, phase)) }
async fn finish_activate_raw(store: &CoreStore, key: [u8; 20], value: &[u8], from: u64, recovery_exact: Option<&[u8]>) -> Result<(), String> { let (e, s) = ([b"E".as_slice(), &key].concat(), [b"S".as_slice(), &key].concat()); let read = || { let at = [(PRICES, s.as_slice()), (PRICES, b"H".as_slice())]; async move { let rows = store.read_raw(&at).await.map_err(|e| format!("the rate-card history: {e:?}"))?; let mut rows = rows.into_iter().map(|r| r.map(|r| r.as_slice().to_vec())); Ok::<_, String>((rows.next().flatten(), rows.next().flatten())) } }; let (mut held, mut head) = read().await?; if let Some(exact) = recovery_exact {
        if held.as_deref() != Some(exact) { return match held.as_deref() { Some(cur) => match status_phase_checked(cur, value)? { (true, p) if matches!(p.as_str(), "active" | "aborted" | "rolled_back") => Ok(()), _ => Err(format!("the rate-card entry {} changed disposition before recovery", hex(&key))), }, None => Ok(()), }; } } let steps: &[(&str, bool)] = if recovery_exact.is_some() { &[("active", true)] } else { &[("activating", false), ("active", true)] }; for &(phase, moves) in steps { let next = status_of(value, true, phase, Some(from)); let Some(cur) = held.as_deref() else {
            return Err(format!("the rate-card entry {} missing predecessor status", hex(&key))); }; let (own, cur_phase) = status_phase_checked(cur, value)?; if !own { return Err(format!("the rate-card entry {} is not own-flow", hex(&key))); }
        if cur_phase == "active" { return Ok(()); }
        if matches!(cur_phase.as_str(), "aborted" | "rolled_back") { return if recovery_exact.is_some() { Ok(()) } else { Err(format!("the rate-card entry {} is {cur_phase}", hex(&key))) }; } let expected_prev = if phase == "activating" { "prepared" } else { "activating" }; if cur_phase == phase { continue; }
        if cur_phase != expected_prev { return Err(format!("the rate-card entry {} unexpected phase {cur_phase}", hex(&key))); } let mut guards = vec![(PRICES, e.clone(), Some(value)), (PRICES, s.clone(), Some(cur))]; let mut writes = vec![(PRICES, s.clone(), Some(next.as_slice()))]; if moves { guards.push((PRICES, b"H".to_vec(), head.as_deref())); if head.as_deref().is_none_or(|h| key.as_slice() > h) { writes.push((PRICES, b"H".to_vec(), Some(&key[..]))); } } let outcome = store.commit_raw(&guards, &writes).await.map_err(|e| format!("the rate-card history: {e:?}"))?; if outcome == Outcome::Conflict { (held, head) = read().await?;
            if let Some(now_s) = held.as_deref() { let (o2, p2) = status_phase_checked(now_s, value)?; if o2 && p2 == "active" { return Ok(()); }
                if o2 && recovery_exact.is_some() && matches!(p2.as_str(), "aborted" | "rolled_back") { return Ok(()); }
                if now_s == next.as_slice() { continue; } } return Err(format!("the rate-card entry {} moved under its activation", hex(&key))); } held = Some(next); } Ok(()) } pub(super) async fn activate( store: &CoreStore, book: &Book, entry: &Entry, ) -> Result<bool, String> { let value = entry.value(); let s = [b"S".as_slice(), &entry.key].concat(); let rows = store.read_raw(&[(PRICES, s.as_slice())]).await.map_err(|e| format!("the rate-card history: {e:?}"))?; if rows.into_iter().next().flatten().is_none() { let prepared = status_of(&value, true, "prepared", None); if !prepare(store, book, entry, &prepared, false).await? {
            return Ok(false); } } finish_activate_raw(store, entry.key, &value, entry.from, None).await?; Ok(true) }
}

#[cfg(test)]
#[path = "prices_tests.rs"]
mod tests;
