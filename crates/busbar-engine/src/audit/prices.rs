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

use std::collections::BTreeMap;
use std::fmt::Write as _;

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
    pub(super) from: u64,
    pub(super) until: Option<u64>,
    pub(super) appended_at: u64,
    pub(super) author: Author,
    pub(super) actor: String,
    pub(super) base: Option<[u8; 20]>,
    pub(super) writer: u64,
    pub(super) set: Vec<String>,
    pub(super) sheet: Vec<u8>,
    pub(super) voided: bool,
    /// Its entry and status rows as stored (empty for one not written yet): what a guard on it names.
    stored: (Vec<u8>, Vec<u8>),
}

/// An entry key's id as metering rows name it (rc1's `EntryId`): the first 12 bytes of its SHA-256, hex.
pub(super) fn id(key: &[u8; 20]) -> String {
    hex(busbar_crypto::sha256(key).get(..12).unwrap_or_default())
}

/// An entry key spelled in hex.
#[cfg(test)]
pub(super) fn parse_key(text: &str) -> Option<[u8; 20]> {
    unhex(text)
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
        let flat = doc
            .get("rate_card")
            .filter(|flat| !flat.is_null())
            .map(lanes_of)
            .map_or(Some(None), |l| l.map(Some))?;
        let mut planes = BTreeMap::new();
        if let Some(found) = doc.get("planes").and_then(json::Value::as_object) {
            for (plane, at) in found.iter() {
                let lanes = at
                    .get("rate_card")
                    .map(lanes_of)
                    .map_or(Some(None), |l| l.map(Some))?;
                let fee = |fees: &json::Value, name: &str| {
                    fees.get(name).map_or(Some(0), json::Value::as_i64)
                };
                let fees = match at.get("fees") {
                    Some(fees) => Some((fee(fees, "per_request")?, fee(fees, "per_session")?)),
                    None => None,
                };
                planes.insert(plane.to_owned(), (lanes, fees));
            }
        }
        let fee = doc
            .get("per_request_fee")
            .map_or(Some(0), json::Value::as_i64)?;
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
                    out.push_str(r#""units":{"#);
                    for (m, (unit, rate)) in units.iter().enumerate() {
                        let _ = write!(
                            out,
                            "{}{}:{}",
                            if m == 0 { "" } else { "," },
                            quote(unit),
                            unit_rate(*rate)
                        );
                    }
                    out.push('}');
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
        let fee = |name: &str| {
            sheet
                .get("fees")
                .and_then(|f| f.get(name))
                .and_then(json::Value::as_i64)
                .unwrap_or(0)
        };
        let fees = (fee("per_request"), fee("per_session"));
        let sheet = (!lanes.is_empty()).then_some(lanes);
        let fees = (fees != (0, 0)).then_some(fees);
        if sheet.is_some() || fees.is_some() {
            stored
                .planes
                .insert(super::instance_of(term).to_owned(), (sheet, fees));
        }
    }
    Some(stored.bytes())
}

/// The sheet of plane instance `plane` a stored rate sheet prices by (`None`: it names no such plane).
pub(super) fn sheet_of(stored: &[u8], plane: &str) -> Option<RateCard> {
    let (lanes, fees) = Stored::parse(stored)?.planes.remove(plane)?;
    let lanes = lanes
        .unwrap_or_default()
        .into_iter()
        .map(|(lane, units)| (lane, units.into_iter().collect()));
    let (fee, session_fee) = fees.unwrap_or((0, 0));
    Some(RateCard {
        lanes: lanes.collect(),
        fee_minor: u128::try_from(fee).unwrap_or(0),
        session_fee_minor: u128::try_from(session_fee).unwrap_or(0),
    })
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

    /// An entry read back with its status: `None` unless both read, the status names this entry's bytes, and the
    /// entry is active (rc1 reads only active entries into the history).
    fn read(key: [u8; 20], value: &[u8], status: &[u8]) -> Option<Self> {
        let doc = json::parse_value(value).ok()?;
        let state = json::parse_value(status).ok()?;
        let digest: Vec<u8> = state
            .get("digest")?
            .as_array()?
            .iter()
            .map(|byte| byte.as_u64().and_then(|byte| u8::try_from(byte).ok()))
            .collect::<Option<_>>()?;
        let active = state.get("phase")?.as_str()? == "active";
        let activation = state
            .get("activation")
            .and_then(|a| a.get("effective_from"))
            .and_then(json::Value::as_u64);
        if !active
            || digest != busbar_crypto::sha256(value)
            || !matches!(doc.get("v")?.as_u64()?, 1 | 2)
        {
            return None;
        }
        let author = doc.get("author")?;
        let author = match author.get("kind")?.as_str()? {
            "opening" => Author::Opening,
            "change" => Author::Change,
            "amend" => Author::Amend(author.get("reason")?.as_str()?.to_owned()),
            "migrated" => Author::Migrated(json::to_string(author).ok()?),
            _ => return None,
        };
        let text = |name| {
            doc.get(name)
                .and_then(json::Value::as_str)
                .map(str::to_owned)
        };
        let raw_sheet = json::to_vec(doc.get("rate_card")?).ok()?;
        let sheet = Stored::parse(&raw_sheet).map_or(raw_sheet, |s| s.bytes());
        let entry = Self {
            key,
            from: activation.or_else(|| doc.get("from")?.as_u64())?,
            until: doc.get("until").and_then(json::Value::as_u64),
            appended_at: doc.get("appended_at")?.as_u64()?,
            author,
            actor: text("actor")?,
            base: text("base").and_then(|base| unhex(&base)),
            writer: doc.get("writer")?.as_u64()?,
            set: Vec::new(),
            sheet,
            voided: false,
            stored: (value.to_vec(), status.to_vec()),
        };
        (entry.until.is_none_or(|until| until > entry.from)).then_some(entry)
    }

    fn opening(&self) -> bool {
        self.author == Author::Opening
            || matches!(&self.author, Author::Migrated(raw) if raw.contains(r#""opening":true"#))
    }

    fn amend(&self) -> bool {
        matches!(self.author, Author::Amend(_))
            || matches!(&self.author, Author::Migrated(raw) if raw.contains(r#""reason":""#))
    }

    fn covers(&self, at: u64) -> bool {
        !self.voided && at >= self.from && self.until.is_none_or(|until| at < until)
    }
}

/// An entry's status row (rc1's `Status` of an entry complete when written).
fn status(value: &[u8]) -> Vec<u8> {
    status_of(value, false, "active", None)
}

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
    pub(super) entries: Vec<Entry>,
    /// The scan generation the history was read at (rc1 reports it with every page).
    pub(super) generation: Option<u64>,
}

impl Book {
    /// Every `busbar.prices1` row `(key, value)` read into the history. `Err`: a row that does not read.
    pub(super) fn load(rows: &[(Vec<u8>, Vec<u8>)]) -> Result<Self, String> {
        let corrupt = || "a rate-card history row does not read".to_owned();
        let find = |tag: u8, key: &[u8]| {
            rows.iter()
                .find(|(at, _)| at.first() == Some(&tag) && at.get(1..21) == Some(key))
                .map(|(_, value)| value.as_slice())
        };
        let mut book = Self::default();
        for (at, value) in rows.iter().filter(|(at, _)| at.first() == Some(&b'E')) {
            let key: [u8; 20] = at
                .get(1..)
                .and_then(|key| key.try_into().ok())
                .ok_or_else(corrupt)?;
            let status = find(b'S', &key).ok_or_else(corrupt)?;
            // An entry not active yet (another writer's preparation) is not in the history.
            if let Some(entry) = Entry::read(key, value, status) {
                book.entries.push(entry);
            }
        }
        book.entries.sort_by_key(|entry| entry.key);
        if let Some(winner) = book.entries.iter().position(Entry::opening) {
            for entry in book
                .entries
                .iter_mut()
                .skip(winner + 1)
                .filter(|e| e.opening())
            {
                entry.voided = true;
            }
        }
        for (at, value) in rows.iter().filter(|(at, _)| at.first() == Some(&b'V')) {
            let record = json::parse_value(value).map_err(|_| corrupt())?;
            let voided = record
                .get("voided")
                .and_then(json::Value::as_str)
                .and_then(unhex::<20>);
            let target = book
                .entries
                .iter_mut()
                .find(|e| Some(e.key) == voided && at.get(1..21) == Some(&e.key[..]));
            target.ok_or_else(corrupt)?.voided = true;
        }
        Ok(book)
    }

    fn head(&self) -> Option<[u8; 20]> {
        self.entries.last().map(|entry| entry.key)
    }

    /// The one entry in force over the whole of `[from, until)` (rc1's `sole_entry_over`): the one in force at `from`,
    /// reaching `until`, with no newer live entry over any of the window.
    fn sole(&self, from: u64, until: u64) -> Option<&Entry> {
        let base = self.at(from)?;
        let reaches = base.until.is_none_or(|end| until <= end);
        let outranked = self
            .entries
            .iter()
            .any(|e| e.key > base.key && !e.voided && e.covers_any(from, until));
        (reaches && !outranked).then_some(base)
    }

    /// The newest live entry covering instant `at` (ms; rc1's `entry_at`).
    fn at(&self, at: u64) -> Option<&Entry> {
        self.entries.iter().rev().find(|entry| entry.covers(at))
    }

    /// The era in force at `at` (ms): its effective start and the version a metering row names it by.
    pub(super) fn era(&self, at: u64) -> Option<(u64, String)> {
        self.at(at)
            .map(|entry| (entry.from, format!("{VERSION_PREFIX}{}", id(&entry.key))))
    }

    /// The sheet of plane `plane` a metering row of era `version` is priced by at `wall` (ms; rc1's
    /// `rate_card_for_raw_era`): the era's entry, or a newer amend covering `wall`. `None`: an era this history does
    /// not hold (priced at the sheet in force).
    pub(super) fn sheet(&self, version: &str, wall: u64, plane: &str) -> Option<RateCard> {
        let wanted = version.strip_prefix(VERSION_PREFIX)?;
        let original = self.entries.iter().find(|entry| id(&entry.key) == wanted)?;
        let amended = self
            .entries
            .iter()
            .rev()
            .find(|e| e.amend() && e.covers(wall) && e.key > original.key);
        sheet_of(&amended.unwrap_or(original).sheet, plane)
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
            .filter(|e| after.is_none_or(|after| hex(&e.key).as_str() > after))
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

/// The keyset cursor rc1's admin mints for the history (`k1.ledger-rate-history..<hex of the last key's hex>`).
pub(super) fn cursor(last: &str) -> String {
    format!("k1.ledger-rate-history..{}", hex(last.as_bytes()))
}

/// The last key (hex) a cursor names; `None` for a cursor of another list or not one at all.
pub(super) fn after(cursor: &str) -> Option<String> {
    let encoded = cursor.strip_prefix("k1.ledger-rate-history..")?;
    let bytes: Vec<u8> = (0..encoded.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(encoded.get(at..at + 2)?, 16).ok())
        .collect::<Option<_>>()?;
    String::from_utf8(bytes)
        .ok()
        .filter(|key| unhex::<20>(key).is_some())
}

/// One history row (rc1's `RateHistoryEntry`), from the entry as stored.
fn row(
    out: &mut String,
    n: usize,
    entry: &Entry,
    in_force: impl Iterator<Item = (u64, Option<u64>)>,
) {
    let doc = json::parse_value(&entry.stored.0).unwrap_or_default();
    let text = |name: &str| {
        doc.get(name)
            .and_then(json::Value::as_str)
            .map(str::to_owned)
    };
    let authored = doc
        .get("from")
        .and_then(json::Value::as_u64)
        .unwrap_or(entry.from);
    let until = |out: &mut String, name: &str, until: Option<u64>| {
        if let Some(until) = until {
            let _ = write!(out, r#","{name}":{until}"#);
        }
    };
    let author = doc.get("author");
    let reason = author
        .and_then(|a| a.get("reason"))
        .and_then(json::Value::as_str);
    let kind = author
        .and_then(|a| a.get("kind"))
        .and_then(json::Value::as_str)
        .unwrap_or("change");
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
        .map(|set| {
            set.iter()
                .filter_map(json::Value::as_str)
                .map(quote)
                .collect()
        })
        .unwrap_or_default();
    let _ = write!(out, r#","set_fields":[{}]"#, set.join(","));
    if let Some(reason) = reason {
        let _ = write!(out, r#","correction":{{"from_ms":{authored}"#);
        until(out, "until_ms", entry.until);
        let _ = write!(out, r#","reason_sha256":{}}}"#, quote(reason));
    }
    if kind == "migrated" {
        let number = |name: &str| {
            author
                .and_then(|a| a.get(name))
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
            number("node"),
            number("node_seq")
        );
    }
    if let Some(envelope) = text("correction") {
        let _ = write!(out, r#","envelope":{}"#, quote(&envelope));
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

/// Every `busbar.prices1` row, every page.
pub(super) async fn read(store: &CoreStore) -> Result<Book, String> {
    let (mut rows, mut after) = (Vec::new(), None::<Vec<u8>>);
    let mut generation = None;
    loop {
        let page = store
            .scan_raw(PRICES, &[], after.as_deref())
            .await
            .map_err(|e| format!("the rate-card history: the store answered {e:?}"))?;
        generation = generation.or(Some(page.generation));
        rows.extend(
            page.rows
                .into_iter()
                .map(|(key, value)| (key, value.as_slice().to_vec())),
        );
        match page.next {
            Some(next) => after = Some(next),
            None => {
                let mut book = Book::load(&rows)?;
                book.generation = generation;
                return Ok(book);
            }
        }
    }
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
        // rc1's `cells_onto`: the lane, and its plane's sheet, made when the base names neither.
        let units = match lane.split_once('\u{1f}') {
            Some((plane, _)) => sheet
                .planes
                .entry(plane.to_owned())
                .or_default()
                .0
                .get_or_insert_with(Lanes::new),
            None => sheet.flat.get_or_insert_with(Lanes::new),
        };
        let lane = lane
            .split_once('\u{1f}')
            .map_or(lane.as_str(), |(_, lane)| lane);
        units
            .entry(lane.to_owned())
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

/// A staged entry the history moved under, rebased onto the entry now in force at its start (its key kept).
pub(super) fn rebase(entry: &mut Entry, book: &Book) {
    let base = book.at(entry.from).filter(|base| base.key != entry.key);
    entry.set = base
        .map(|base| differing(&base.sheet, &entry.sheet))
        .unwrap_or_default();
    entry.base = base.map(|base| base.key);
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
        from,
        until: Some(until),
        appended_at: now_ms,
        author: Author::Amend(hex(&busbar_crypto::sha256(reason.as_bytes()))),
        actor: actor.to_owned(),
        base: Some(base.key),
        writer: node,
        set: Vec::new(),
        sheet,
        voided: false,
        stored: (Vec::new(), Vec::new()),
    })
}

impl Entry {
    fn covers_any(&self, from: u64, until: u64) -> bool {
        self.from < until && self.until.is_none_or(|end| from < end)
    }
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

/// rc1's own flow for a rate sheet this node resolved (prepare, authorize activation, activate): the entry prepared
/// (status `own`, `prepared`) under the head and base as read, its activation authorized from `entry.from`
/// (`activating`), then active with the head moved to it. Each step is one commit guarded by the rows the step before
/// wrote; a step already taken (an earlier send that applied unseen) is read back and skipped. `Ok(false)`: the
/// history moved before the entry was prepared.
pub(super) async fn activate(
    store: &CoreStore,
    book: &Book,
    entry: &Entry,
) -> Result<bool, String> {
    let value = entry.value();
    let (e, s) = (
        [b"E".as_slice(), &entry.key].concat(),
        [b"S".as_slice(), &entry.key].concat(),
    );
    let read = || {
        let at = [(PRICES, s.as_slice()), (PRICES, b"H".as_slice())];
        async move {
            let rows = store
                .read_raw(&at)
                .await
                .map_err(|e| format!("the rate-card history: {e:?}"))?;
            let mut rows = rows
                .into_iter()
                .map(|row| row.map(|row| row.as_slice().to_vec()));
            Ok::<_, String>((rows.next().flatten(), rows.next().flatten()))
        }
    };
    let (mut held, mut head) = read().await?;
    if held.is_none() {
        let prepared = status_of(&value, true, "prepared", None);
        if !prepare(store, book, entry, &prepared, false).await? {
            return Ok(false);
        }
        held = Some(prepared);
    }
    for (phase, moves) in [("activating", false), ("active", true)] {
        let next = status_of(&value, true, phase, Some(entry.from));
        if held.as_deref() == Some(next.as_slice())
            || (phase == "activating"
                && held.as_deref().is_some_and(|h| {
                    h.ends_with(br#""phase":"active","activation":{"effective_from":"#.as_slice())
                        || h.windows(16).any(|w| w == br#""phase":"active""#)
                }))
        {
            continue;
        }
        let mut guards = vec![
            (PRICES, e.clone(), Some(value.as_slice())),
            (PRICES, s.clone(), held.as_deref()),
        ];
        let mut writes = vec![(PRICES, s.clone(), Some(next.as_slice()))];
        if moves {
            guards.push((PRICES, b"H".to_vec(), head.as_deref()));
            if head
                .as_deref()
                .is_none_or(|head| entry.key.as_slice() > head)
            {
                writes.push((PRICES, b"H".to_vec(), Some(&entry.key[..])));
            }
        }
        let outcome = store
            .commit_raw(&guards, &writes)
            .await
            .map_err(|e| format!("the rate-card history: {e:?}"))?;
        if outcome == Outcome::Conflict {
            (held, head) = read().await?;
            if held.as_deref() != Some(next.as_slice()) {
                return Err(format!(
                    "the rate-card entry {} moved under its activation",
                    hex(&entry.key)
                ));
            }
        }
        held = Some(next);
    }
    Ok(true)
}

#[cfg(test)]
#[path = "prices_tests.rs"]
mod tests;
