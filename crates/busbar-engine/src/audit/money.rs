// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Money custody (rc1's M10 money writer, `governance/batch/commit.rs`, and its per-node metering cells,
//! `governance/persistence/node_cells.rs`), byte for byte.
//!
//! Every finished unit of a key leaves money: its metering cells (rc1's `MeterCell`: the UTC day, the key, the
//! metered lane and provider, the price era, the key's group at use, the pricing version, and a counter: requests
//! `R`, fees `B`, or a class's micro-units `U<class>`). Each tick the node's writer folds the cells moved since the
//! last into its OWN rows (a blind `Put` of its running total per cell; no other node writes them) and advances its
//! money watermark `W` in the same commit, guarded by `Exact(previous W)`. Exactly once: an uncertain answer re-sends
//! the identical retained attempt; a decided conflict reads `W` back (this batch's target: applied; unchanged: sent
//! once more, then refused for good). A process is a fresh node: its `W` is taken at sequence 0 under `Absent`, so
//! no node id ever has two writers and a restart never resends. Boot reads every node's committed rows
//! ([`hydrate`]); a reader sums the nodes per cell and prices at read from the rate card in force.
//!
//! Rows: namespace `partition(busbar.nodemtr1, day BE8)`, key `framed(N, [busbar.nodemtr1, day, key, lane, provider,
//! priced_from_ms, group, version, counter, node])`, value `0x01 ‖ scale (0 or 6) ‖ total (i128 BE)`; the day index
//! `framed(P, [day])` = `0x01 ‖ day` in `busbar.nodemtr1`; the watermark `framed(W, [node])` in `busbar.moneywm1` =
//! `0x01 ‖ node ‖ seq ‖ digest`. A key part is a u32 BE length and its bytes.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use busbar_plugin_sdk::json::{self, JsonContainerTrait as _, JsonValueTrait as _};
use busbar_plugin_sdk::secure::SecureVec;

use super::{End, Sealed, ADMIN};
use crate::store::{partition, Attempt, CoreStore, Outcome, StoreError};

const METERING: [u8; 16] = *b"busbar.nodemtr1\0";
const USAGE: [u8; 16] = *b"busbar.nodeuse1\0";
const WATERMARK: [u8; 16] = *b"busbar.moneywm1\0";
/// rc1's `PLANE_LANE_SEP`: a metered lane is `<plane instance>\u{1f}<member>`.
const LANE_SEP: char = '\u{1f}';
const DAY_S: u64 = 86_400;
/// The unit a plane request fee is counted in on its fee lane (rc1's `per_request`), in micro-units.
pub(super) const FEE_UNIT: &str = "per_request";
/// The unit a plane session fee is counted in on its fee lane (`per_session`), in micro-units.
pub(super) const SESSION_FEE_UNIT: &str = "per_session";
/// Sends of the fresh-node take before the open gives up.
const TAKE_ATTEMPTS: usize = 8;
/// The most cells one batch carries at first (each a row of the commit), under the store's request bound; a batch
/// refused twice for its size is halved.
const CHUNK_ROWS: usize = 256;

impl_one! {
    pub(super) fn framed(tag: u8, parts: &[&[u8]]) -> Vec<u8> { let mut key = vec![tag]; for part in parts { key.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes()); key.extend_from_slice(part); } key }
    fn text(bytes: &[u8]) -> Option<String> { std::str::from_utf8(bytes).ok().map(str::to_owned) }
    fn number(bytes: &[u8]) -> Option<u64> { Some(u64::from_be_bytes(bytes.try_into().ok()?)) }
    pub(super) fn encode_total(counter: &Counter, total: i128) -> Vec<u8> { [[1, counter.scale()].as_slice(), &total.to_be_bytes()].concat() }
    fn fees(count: u32) -> i128 { i128::from(count) * 1_000_000 }
    fn whole(at: &json::Value, name: &str) -> Option<i128> { at.get(name).map_or(Some(0), |n| n.as_u64().map(i128::from)) }
    pub(super) fn expired(window: u64, before: u64) -> bool { window != 0 && window < before }
    fn components(key: &[u8], tag: u8) -> Option<Vec<&[u8]>> { let mut rest = key.strip_prefix(&[tag])?; let mut parts = Vec::new(); while !rest.is_empty() { let len = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize; parts.push(rest.get(4..4 + len)?); rest = rest.get(4 + len..)?; } Some(parts) }
}

/// What one row counts (rc1's `Counter`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Counter {
    /// Requests (whole, scale 0).
    Requests,
    /// Billable requests, the fee's base (whole, scale 0).
    Billable,
    /// One class's micro-units (scale 6).
    Unit(String),
}

impl Counter {
    impl_one! {
        fn bytes(&self) -> Vec<u8> { match self { Self::Requests => b"R".to_vec(), Self::Billable => b"B".to_vec(), Self::Unit(name) => [b"U", name.as_bytes()].concat() } }
        fn parse(bytes: &[u8]) -> Option<Self> { match bytes { b"R" => Some(Self::Requests), b"B" => Some(Self::Billable), [b'U', name @ ..] if !name.is_empty() => Some(Self::Unit(std::str::from_utf8(name).ok()?.to_owned())), _ => None } }
        fn scale(&self) -> u8 { 6 * u8::from(matches!(self, Self::Unit(_))) }
    }
}

/// One metering cell (rc1's `MeterCell`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Cell {
    pub(super) day: u64,
    pub(super) key_id: String,
    pub(super) lane: String,
    pub(super) provider: String,
    pub(super) priced_from_ms: u64,
    pub(super) group: String,
    pub(super) version: String,
    pub(super) counter: Counter,
}

impl Cell {
    /// Node `node`'s row key of this cell.
    pub(super) fn key(&self, node: u64) -> Vec<u8> {
        let (day, from) = (self.day.to_be_bytes(), self.priced_from_ms.to_be_bytes());
        let (key, lane, provider) = (
            self.key_id.as_bytes(),
            self.lane.as_bytes(),
            self.provider.as_bytes(),
        );
        let (group, version) = (self.group.as_bytes(), self.version.as_bytes());
        let (counter, node) = (self.counter.bytes(), node.to_be_bytes());
        framed(
            b'N',
            &[
                &METERING, &day, key, lane, provider, &from, group, version, &counter, &node,
            ],
        )
    }

    /// A row key read back: `None` unless it is canonical, names a key, and a node other than zero.
    pub(super) fn parse(key: &[u8]) -> Option<(Self, u64)> {
        let parts = components(key, b'N')?;
        let [family, day, key_id, lane, provider, from, group, version, counter, node] = parts[..]
        else {
            return None;
        };
        let cell = Self {
            day: number(day)?,
            key_id: text(key_id)?,
            lane: text(lane)?,
            provider: text(provider)?,
            priced_from_ms: number(from)?,
            group: text(group)?,
            version: text(version)?,
            counter: Counter::parse(counter)?,
        };
        let node = number(node).filter(|node| *node != 0)?;
        let canonical =
            family == METERING.as_slice() && !cell.key_id.is_empty() && cell.key(node) == key;
        canonical.then_some((cell, node))
    }

    impl_one! {
        pub(super) fn member(&self) -> (&str, &str, &str) { match self.lane.split_once(LANE_SEP) { Some((instance, member)) => (instance, member, &self.provider), None => (&self.provider, &self.lane, "") } }
    }
}

impl_one! {
    pub(super) fn decode_total(counter: &Counter, bytes: &[u8]) -> Option<i128> { let [1, scale, rest @ ..] = bytes else { return None; }; (*scale == counter.scale()).then(|| rest.try_into().ok().map(i128::from_be_bytes)).flatten() }
    fn index_key(day: u64) -> Vec<u8> { framed(b'P', &[&day.to_be_bytes()]) }
    fn index_value(day: u64) -> Vec<u8> { [[1].as_slice(), &day.to_be_bytes()].concat() }
}

/// A node's money watermark (rc1's `Watermark`): how many batches it committed, and the last one's digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Watermark {
    pub(super) seq: u64,
    pub(super) digest: [u8; 32],
}

impl Watermark {
    impl_one! {
        pub(super) fn encode(self, node: u64) -> Vec<u8> { [[1].as_slice(), &node.to_be_bytes(), &self.seq.to_be_bytes(), &self.digest].concat() }
        pub(super) fn decode(node: u64, bytes: &[u8]) -> Option<Self> { let number = |at: usize| Some(u64::from_be_bytes(bytes.get(at..at + 8)?.try_into().ok()?)); (bytes.len() == 49 && bytes.first() == Some(&1) && number(1)? == node).then_some(Self { seq: number(9)?, digest: bytes.get(17..49)?.try_into().ok()? }) }
    }
}

impl_one! {
    fn watermark_key(node: u64) -> Vec<u8> { framed(b'W', &[&node.to_be_bytes()]) }
    fn refused_unbilled(unit: &super::Unit) -> bool { matches!(unit.end, End::Refused(_)) && unit.attempts == 0 }
    fn unit_lane_provider(unit: &super::Unit) -> (String, String) { let m = unit.member.as_deref().unwrap_or_default(); match unit.provider.as_deref().filter(|p| !p.is_empty()) { Some(p) => (format!("{}{LANE_SEP}{m}", unit.instance), p.to_owned()), None => (m.to_owned(), unit.instance.as_ref().to_owned()) } }
    /// Metering cells for a single-billed durable run's `RunUsage` classes (no extra `Requests` count or fee).
    pub(super) fn run_cells_of(unit: &super::Unit, classes: &[(Cow<'static, str>, u64)]) -> Vec<(Cell, i128)> { let Some(key_id) = unit.key.as_deref().filter(|_| unit.instance != ADMIN) else { return Vec::new(); }; let (lane, provider) = unit_lane_provider(unit); classes.iter().filter(|(_, m)| *m > 0).map(|(c, m)| (make_cell(unit, key_id, &lane, &provider, Counter::Unit(c.as_ref().to_owned())), i128::from(*m))).collect() }
    /// Budget usage cells for a single-billed durable run's `RunUsage` classes (no extra `Requests` count or fee).
    pub(super) fn run_uses_of(unit: &super::Unit, classes: &[(Cow<'static, str>, u64)], buckets: &[(String, u64)]) -> Vec<(Use, i128)> { let mut cells = Vec::new(); if unit.instance != ADMIN && unit.money { push_class_uses(&mut cells, unit, classes, buckets, None); } cells }
}

fn make_cell(
    unit: &super::Unit,
    key_id: &str,
    lane: &str,
    provider: &str,
    counter: Counter,
) -> Cell {
    let seconds = unit.arrived_ms / 1000;
    Cell {
        day: seconds - seconds % DAY_S,
        key_id: key_id.to_owned(),
        lane: lane.to_owned(),
        provider: provider.to_owned(),
        priced_from_ms: 0,
        group: unit.group.clone().unwrap_or_default(),
        version: String::new(),
        counter,
    }
}

/// The cells a sealed unit moves (rc1's metering tail): one request, its fees, and each class's micro-units, on the
/// key's row of the unit's day, lane and provider. A unit that moves no money, a refused unit, an admin unit and a unit
/// of no key move none.
pub(super) fn cells_of(sealed: &Sealed) -> Vec<(Cell, i128)> {
    let unit = &sealed.unit;
    let Some(key_id) = unit.key.as_deref().filter(|_| {
        (unit.money || unit.counted) && unit.instance != ADMIN && !refused_unbilled(unit)
    }) else {
        return Vec::new();
    };
    let (lane, provider) = unit_lane_provider(unit);
    let mut cells = vec![(
        make_cell(unit, key_id, &lane, &provider, Counter::Requests),
        1,
    )];
    if !unit.money {
        return cells;
    }
    let sess = unit.session_fees.min(sealed.fee_count);
    let req = sealed.fee_count.saturating_sub(sess);
    for (name, n) in [(FEE_UNIT, req), (SESSION_FEE_UNIT, sess)] {
        if n > 0 {
            let fee = Counter::Unit(name.to_owned());
            cells.push((make_cell(unit, key_id, "", &unit.instance, fee), fees(n)));
        }
    }
    for (class, micros) in unit.classes.iter().filter(|(_, m)| *m > 0) {
        let counter = Counter::Unit(class.as_ref().to_owned());
        cells.push((
            make_cell(unit, key_id, &lane, &provider, counter),
            i128::from(*micros),
        ));
    }
    cells
}

impl_one! {
    pub(crate) fn bucket_id(name: &str, per: &str, scope: Option<(&str, &str)>) -> String { format!("group:{name}@{per}{}", scope.map_or_else(String::new, |(k, v)| format!("#{k}:{v}"))) }
}

/// One usage cell (rc1's `UsageCell`): a budget bucket's window, its lane (empty for the bucket-level request and
/// fee counters), its counter and its era (the undated cohort is empty).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Use {
    pub(super) bucket: String,
    pub(super) window: u64,
    pub(super) lane: String,
    pub(super) counter: Counter,
    pub(super) era: String,
}

impl Use {
    pub(super) fn key(&self, node: u64) -> Vec<u8> {
        let (window, counter, node) = (
            self.window.to_be_bytes(),
            self.counter.bytes(),
            node.to_be_bytes(),
        );
        let (bucket, lane, era) = (
            self.bucket.as_bytes(),
            self.lane.as_bytes(),
            self.era.as_bytes(),
        );
        framed(b'N', &[&USAGE, bucket, &window, lane, &counter, era, &node])
    }

    /// A row key read back: `None` unless canonical and valid as rc1 validates it (a bucket; request counters
    /// bucket-level and undated; fee counters bucket-level) and of a node other than zero.
    pub(super) fn parse(key: &[u8]) -> Option<(Self, u64)> {
        let parts = components(key, b'N')?;
        let [family, bucket, window, lane, counter, era, node] = parts[..] else {
            return None;
        };
        let cell = Self {
            bucket: text(bucket)?,
            window: number(window)?,
            lane: text(lane)?,
            counter: Counter::parse(counter)?,
            era: text(era)?,
        };
        let valid = !cell.bucket.is_empty()
            && match cell.counter {
                Counter::Requests => cell.lane.is_empty() && cell.era.is_empty(),
                Counter::Billable => cell.lane.is_empty(),
                Counter::Unit(_) => true,
            };
        let node = number(node).filter(|node| *node != 0)?;
        (family == USAGE.as_slice() && valid && cell.key(node) == key).then_some((cell, node))
    }

    impl_one! { pub(super) fn member(&self) -> (&str, &str) { self.lane.split_once(LANE_SEP).unwrap_or(("", "")) } }
}

/// One row the writer keeps: a metering or a usage cell.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Row {
    Meter(Cell),
    Use(Use),
}

impl Row {
    impl_one! {
        fn counter(&self) -> &Counter { match self { Self::Meter(cell) => &cell.counter, Self::Use(cell) => &cell.counter } }
        fn family(&self) -> ([u8; 16], u64) { match self { Self::Meter(cell) => (METERING, cell.day), Self::Use(cell) => (USAGE, cell.window) } }
        fn namespace(&self) -> [u8; 16] { let (family, time) = self.family(); partition(&family, &[&time.to_be_bytes()]) }
    }

    fn key(&self, node: u64) -> Vec<u8> {
        match self {
            Self::Meter(cell) => cell.key(node),
            Self::Use(cell) => cell.key(node),
        }
    }
}

fn push_class_uses(
    cells: &mut Vec<(Use, i128)>,
    unit: &super::Unit,
    classes: &[(Cow<'static, str>, u64)],
    buckets: &[(String, u64)],
    fee_count: Option<u32>,
) {
    let lane = format!(
        "{}{LANE_SEP}{}",
        unit.instance,
        unit.member.as_deref().unwrap_or_default()
    );
    for (bucket, window) in buckets {
        let cell = |lane: &str, counter| Use {
            bucket: bucket.clone(),
            window: *window,
            lane: lane.to_owned(),
            counter,
            era: String::new(),
        };
        if let Some(fc) = fee_count {
            cells.push((cell("", Counter::Requests), 1));
            let sess = unit.session_fees.min(fc);
            let req = fc.saturating_sub(sess);
            if req > 0 || sess > 0 {
                let fee_lane = format!("{}{LANE_SEP}", unit.instance);
                for (name, n) in [(FEE_UNIT, req), (SESSION_FEE_UNIT, sess)] {
                    if n > 0 {
                        cells.push((cell(&fee_lane, Counter::Unit(name.to_owned())), fees(n)));
                    }
                }
            }
        }
        for (class, micros) in classes.iter().filter(|(_, m)| unit.money && *m > 0) {
            cells.push((
                cell(&lane, Counter::Unit(class.as_ref().to_owned())),
                i128::from(*micros),
            ));
        }
    }
}

/// The usage cells a sealed unit moves in each budget bucket of `buckets`.
pub(super) fn uses_of(sealed: &Sealed, buckets: &[(String, u64)]) -> Vec<(Use, i128)> {
    let mut cells = Vec::new();
    if !refused_unbilled(&sealed.unit) && sealed.unit.instance != ADMIN {
        push_class_uses(
            &mut cells,
            &sealed.unit,
            &sealed.unit.classes,
            buckets,
            Some(sealed.fee_count),
        );
    }
    cells
}

/// Every node's rows `(key, value)` summed per cell (rc1's reader: nodes first, each total read once). `Err`: a row
/// that does not read, or a sum past the exact range.
#[cfg(test)]
pub(super) fn sum_rows(rows: &[(Vec<u8>, Vec<u8>)]) -> Result<BTreeMap<Cell, i128>, String> {
    sum(rows, Cell::parse, |cell| &cell.counter, 0)
}

fn sum<K: Ord>(
    rows: &[(Vec<u8>, Vec<u8>)],
    parse: fn(&[u8]) -> Option<(K, u64)>,
    counter: fn(&K) -> &Counter,
    own: u64,
) -> Result<BTreeMap<K, i128>, String> {
    let mut sums: BTreeMap<K, i128> = BTreeMap::new();
    for (key, value) in rows {
        let corrupt = || "a per-node ledger row does not read".to_owned();
        let (cell, node) = parse(key).ok_or_else(corrupt)?;
        if node == own {
            continue;
        }
        let total = decode_total(counter(&cell), value).ok_or_else(corrupt)?;
        let slot = sums.entry(cell).or_default();
        *slot = slot
            .checked_add(total)
            .ok_or("a metering total leaves the exact count range")?;
    }
    Ok(sums)
}

/// MONEY'S LATCH (rc1's `MoneyLatch`), from atomics only: money unsaved since the oldest stamp, and no batch committed
/// since the later of that stamp and the last commit for longer than the stall limit, stalls it (BUSBAR-2060, once per
/// stall); requests that would create money are refused until a batch commits. Off on a node with no store.
#[derive(Debug, Default)]
pub(super) struct Latch {
    live: AtomicBool,
    unsaved: AtomicU64,
    limit: AtomicU64,
    committed: AtomicU64,
    held: AtomicU64,
    stalled: AtomicBool,
}

impl Latch {
    pub(super) fn open(&self, now: u64, limit: u64) {
        self.limit.store(limit, Ordering::Release);
        self.committed.store(now, Ordering::Release);
        self.live.store(true, Ordering::Release);
    }

    impl_one! {
        /// The request path's oldest unsaved stamp (0: none).
        pub(super) fn unsaved(&self) -> u64 { self.unsaved.load(Ordering::Acquire) }
        /// THE WRITER takes the request path's unsaved money: its stamp moves to the writer's.
        pub(super) fn take(&self) { self.holding(self.unsaved.swap(0, Ordering::AcqRel)); }
        pub(super) fn live(&self) -> bool { self.live.load(Ordering::Acquire) }
        /// A batch committed at `now` while `carry` remains: advances progress without clearing `held` or `stalled`.
        pub(super) fn progress(&self, now: u64) { self.committed.fetch_max(now, Ordering::AcqRel); }
        /// THE REQUEST PATH sealed money at `now` (ms), unless an older unsaved stamp stands.
        pub(super) fn stamp(&self, now: u64) { let _ = self.unsaved.compare_exchange(0, now.max(1), Ordering::AcqRel, Ordering::Acquire); }
        /// THE CHECK at admission, reading `now` only when `unsaved > 0` or writer `held > 0`.
        pub(super) fn stalled_with(&self, unsaved: u64, now: impl FnOnce() -> u64) -> bool { if !self.live() { return false; } let since = match (unsaved, self.held.load(Ordering::Acquire)) { (0, 0) => return self.stalled.load(Ordering::Acquire), (0, h) => h, (u, 0) => u, (u, h) => u.min(h) }; if self.stalled.load(Ordering::Acquire) { return true; } let from = since.max(self.committed.load(Ordering::Acquire)); if now().saturating_sub(from) > self.limit.load(Ordering::Acquire) && !self.stalled.swap(true, Ordering::AcqRel) { crate::pipeline::warn("BUSBAR-2060: no money batch has committed for longer than the stall limit while money is unsaved; requests that would create money are refused"); } self.stalled.load(Ordering::Acquire) }
        /// THE CHECK at admission, reading the wall clock only when unsaved or writer-held money exists.
        pub(super) fn is_stalled(&self) -> bool { self.stalled_with(self.unsaved(), super::now_ms) }
    }

    /// THE WRITER took cells unsaved since `since` (ms; 0: none), unless an older stamp stands.
    pub(super) fn holding(&self, since: u64) {
        if since != 0 {
            let _ = self
                .held
                .compare_exchange(0, since, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    /// A batch committed at `now`: the writer holds nothing unsaved, and the stall clears.
    pub(super) fn committed(&self, now: u64) {
        self.held.store(0, Ordering::Release);
        self.committed.fetch_max(now, Ordering::AcqRel);
        if self.stalled.swap(false, Ordering::AcqRel) {
            crate::pipeline::warn(
                "money batches commit again; money-bearing requests are admitted",
            );
        }
    }

    #[cfg(test)]
    pub(super) fn stalled(&self, unsaved: u64, now: u64) -> bool {
        self.stalled_with(unsaved, || now)
    }
}

impl_one! {
    /// rc1's `stall_limit`: no committed money batch for max(2 s, 3 × the tick) while money is unsaved stalls the latch.
    pub(super) fn stall_limit(tick_ms: u64) -> u64 { tick_ms.saturating_mul(3).max(2_000) }
    fn store_error(e: StoreError) -> String { format!("the money store answered {e:?}") }
}

/// Every row in `namespace` whose key starts with `prefix`, every page.
async fn scan(
    store: &CoreStore,
    namespace: [u8; 16],
    prefix: &[u8],
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
    let page = store
        .scan_all_raw(namespace, prefix)
        .await
        .map_err(store_error)?;
    Ok(page
        .rows
        .into_iter()
        .map(|(key, value)| (key, value.as_slice().to_vec()))
        .collect())
}

/// The frozen shared rows of a store from before rc1's switch (`busbar.meter.v1`, `busbar.usage.v1`): a JSON record
/// `{"version": 1, "record": …}` per (day, metering identity) or (bucket, window), read as the base every node's rows
/// add to; nothing writes them after the switch.
const SHARED_METERING: [u8; 16] = *b"busbar.meter.v1\0";
const SHARED_USAGE: [u8; 16] = *b"busbar.usage.v1\0";
/// rc1's `USAGE_WINDOW_HORIZON_SECS`: a shared usage window older than this is pruned (the lifetime window 0 never).
pub(super) const HORIZON_S: u64 = 31 * DAY_S;

/// A shared row's record, `None` unless it is `{"version":1,"record":{…}}`.
fn record(value: &[u8]) -> Option<json::Value> {
    let doc = json::parse_value(value).ok()?;
    (doc.get("version")?.as_u64()? == 1).then(|| doc.get("record").cloned())?
}

/// A record's count map at its `scale` (absent: whole units) as micro-units, rc1's `normalize_scale6`.
fn units(at: &json::Value) -> Option<Vec<(String, i128)>> {
    let scale = at.get("scale").map_or(Some(0), json::Value::as_u64)?;
    let factor = match scale {
        0 => 1_000_000,
        6 => 1,
        _ => return None,
    };
    let Some(map) = at.get("usage_units") else {
        return Some(Vec::new());
    };
    map.as_object()?
        .iter()
        .map(|(class, n)| {
            Some((
                class.to_owned(),
                i128::from(n.as_i64()?).checked_mul(factor)?,
            ))
        })
        .collect()
}

/// One frozen shared metering row (rc1's `MeteringRow`, key `framed(M, [busbar.meter.v1, day, key, lane, provider,
/// priced_from_ms, group, version(, selected role)])`) as the metering cells it holds; a selected role\'s row adds to
/// its identity. `None`: it does not read.
pub(super) fn shared_meter(key: &[u8], value: &[u8]) -> Option<Vec<(Cell, i128)>> {
    let parts = components(key, b'M')?;
    let [family, day, key_id, lane, provider, from, group, version, ..] = parts[..] else {
        return None;
    };
    let row = record(value)?;
    let cell = |counter| {
        Some(Cell {
            day: number(day)?,
            key_id: text(key_id)?,
            lane: text(lane)?,
            provider: text(provider)?,
            priced_from_ms: number(from)?,
            group: text(group)?,
            version: text(version)?,
            counter,
        })
    };
    let named = row.get("key_id").and_then(json::Value::as_str) == Some(text(key_id)?.as_str());
    if family != SHARED_METERING.as_slice() || !named || !matches!(parts.len(), 8 | 12) {
        return None;
    }
    let mut cells = vec![
        (cell(Counter::Requests)?, whole(&row, "requests")?),
        (cell(Counter::Billable)?, whole(&row, "billable_requests")?),
    ];
    for (class, n) in units(&row)? {
        cells.push((cell(Counter::Unit(class))?, n));
    }
    Some(cells.into_iter().filter(|(_, n)| *n != 0).collect())
}

/// One frozen shared usage row (rc1's `UsageLedger`, key `framed(U, [busbar.usage.v1, bucket, window])`) as the
/// budget cells it holds: its requests and fee base at the bucket, each lane's units. `None`: it does not read.
pub(super) fn shared_use(key: &[u8], value: &[u8]) -> Option<Vec<(Use, i128)>> {
    let parts = components(key, b'U')?;
    let [family, bucket, window] = parts[..] else {
        return None;
    };
    let (bucket, window) = (
        std::str::from_utf8(bucket).ok()?,
        u64::from_be_bytes(window.try_into().ok()?),
    );
    let row = record(value)?;
    if family != SHARED_USAGE.as_slice() || bucket.is_empty() {
        return None;
    }
    let cell = |lane: &str, counter| Use {
        bucket: bucket.to_owned(),
        window,
        lane: lane.to_owned(),
        counter,
        era: String::new(),
    };
    let mut cells = vec![
        (cell("", Counter::Requests), whole(&row, "requests")?),
        (
            cell("", Counter::Billable),
            whole(&row, "billable_requests")?,
        ),
    ];
    for lane in row.get("lanes")?.as_array()?.iter() {
        let name = lane.get("lane")?.as_str()?;
        for (class, n) in units(lane)? {
            cells.push((cell(name, Counter::Unit(class)), n));
        }
    }
    Some(cells.into_iter().filter(|(_, n)| *n != 0).collect())
}

/// rc1's hourly retention sweep (`purge_usage_windows`): every frozen shared usage row of a window past the horizon
/// at `now` (seconds) deleted, each guarded by the bytes read (a concurrent change leaves it for the next sweep). The
/// index rows stay, as rc1 keeps them. Answers how many rows went.
pub(super) async fn prune_shared(store: &CoreStore, now: u64) -> Result<u64, String> {
    let before = now.saturating_sub(HORIZON_S);
    let mut gone = 0;
    for (key, value) in scan(store, SHARED_USAGE, b"P").await? {
        let Some(window) = index_time(&key, &value).filter(|window| expired(*window, before))
        else {
            continue;
        };
        let namespace = partition(&SHARED_USAGE, &[&window.to_be_bytes()]);
        let rows = scan(store, namespace, &framed(b'U', &[&SHARED_USAGE])).await?;
        let rows: Vec<_> = rows
            .into_iter()
            .filter(|(key, value)| {
                shared_use(key, value)
                    .is_some_and(|cells| cells.iter().all(|(c, _)| c.window == window))
            })
            .collect();
        if rows.is_empty() {
            continue;
        }
        let guards = rows
            .iter()
            .map(|(key, value)| (namespace, key.clone(), Some(value.as_slice())))
            .collect::<Vec<_>>();
        let deletes = rows
            .iter()
            .map(|(key, _)| (namespace, key.clone(), None))
            .collect::<Vec<_>>();
        if store
            .commit_raw(&guards, &deletes)
            .await
            .map_err(store_error)?
            == Outcome::Applied
        {
            gone += u64::try_from(rows.len()).unwrap_or(u64::MAX);
        }
    }
    Ok(gone)
}

/// A partition index row's time (`framed(P, [time])` = `0x01 ‖ time`).
fn index_time(key: &[u8], value: &[u8]) -> Option<u64> {
    let time = u64::from_be_bytes((*components(key, b'P')?.first()?).try_into().ok()?);
    (value == index_value(time)).then_some(time)
}

/// One family's committed rows of every node: every partition its index names (`times`: only those), every page.
async fn family(
    store: &CoreStore,
    family: [u8; 16],
    tag: u8,
    times: &[u64],
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
    let mut rows = Vec::new();
    for (key, value) in scan(store, family, b"P").await? {
        let time = index_time(&key, &value).ok_or("a ledger partition index row does not read")?;
        if times.contains(&time) {
            let prefix = framed(tag, &[&family]);
            rows.extend(scan(store, partition(&family, &[&time.to_be_bytes()]), &prefix).await?);
        }
    }
    Ok(rows)
}

/// Totals as a reader takes them: a total below zero reads as 0 and is reported (BUSBAR-8037, rc1's one clamp).
fn clamped<K: Ord>(sums: BTreeMap<K, i128>) -> BTreeMap<K, u128> {
    sums.into_iter()
        .map(|(cell, total)| {
            if total < 0 {
                crate::pipeline::warn(&format!(
                    "BUSBAR-8037: a ledger total (every node's rows) is below zero by {}; it reads as 0",
                    total.unsigned_abs()
                ));
            }
            (cell, u128::try_from(total).unwrap_or(0))
        })
        .collect()
}

pub(super) async fn hydrate_day(
    store: &CoreStore,
    day: u64,
    own: u64,
) -> Result<BTreeMap<Cell, u128>, String> {
    let corrupt = || "a shared ledger row does not read".to_owned();
    let mut meters = sum(
        &family(store, METERING, b'N', &[day]).await?,
        Cell::parse,
        |cell| &cell.counter,
        own,
    )?;
    for (key, value) in family(store, SHARED_METERING, b'M', &[day]).await? {
        add(&mut meters, shared_meter(&key, &value).ok_or_else(corrupt)?)?;
    }
    Ok(clamped(meters))
}

/// BOOT'S READ (rc1's readers, one read at boot): the metering of day `day` and the budget cells of the windows
/// `windows` (those current at boot; a key's lifetime window is 0), each the frozen shared base plus every node's rows,
/// summed per cell. Rows of node `own` are left out: this node's own cells are the reader's from memory (rc1's
/// readers: every other node's committed rows plus this node's own and held totals); the money task reads again every few
/// seconds, as rc1's readers read the store per call and per tick, so a sibling's commits are seen. A row that does not read refuses the boot.
pub(super) async fn hydrate(
    store: &CoreStore,
    (day, windows): (u64, &[u64]),
    own: u64,
) -> Result<(BTreeMap<Cell, u128>, BTreeMap<Use, u128>), String> {
    let corrupt = || "a shared ledger row does not read".to_owned();
    let meters = hydrate_day(store, day, own).await?;
    let mut uses = sum(
        &family(store, USAGE, b'N', windows).await?,
        Use::parse,
        |cell| &cell.counter,
        own,
    )?;
    for (key, value) in family(store, SHARED_USAGE, b'U', windows).await? {
        add(&mut uses, shared_use(&key, &value).ok_or_else(corrupt)?)?;
    }
    Ok((meters, clamped(uses)))
}

fn add<K: Ord>(sums: &mut BTreeMap<K, i128>, cells: Vec<(K, i128)>) -> Result<(), String> {
    for (cell, n) in cells {
        let slot = sums.entry(cell).or_default();
        *slot = slot
            .checked_add(n)
            .ok_or("a ledger total leaves the exact count range")?;
    }
    Ok(())
}

/// The batch a tick holds until it is decided: its retained attempt, its cells' changes and new totals, and the
/// watermark it sets.
struct Held<'s> {
    attempt: Attempt<'s>,
    deltas: BTreeMap<Row, i128>,
    totals: BTreeMap<Row, i128>,
    next: Watermark,
}

/// What one tick did.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Tick {
    /// Nothing to commit.
    Idle,
    /// Every batch committed.
    Committed,
    /// Money is held for the next tick (uncertain, busy, refused for size, or sent once more).
    Held,
    /// The writer is stopped for good: nothing more is written by this process.
    Terminal,
}

/// THE MONEY WRITER of one node (rc1's `MoneyWriter`): its own committed totals and watermark, the batch it holds,
/// the changes it took but has not batched yet, and how many rows a batch may carry.
pub(super) struct Writer<'s> {
    store: &'s CoreStore,
    node: u64,
    own: BTreeMap<Row, i128>,
    mark: Watermark,
    held: Option<Held<'s>>,
    carry: BTreeMap<Row, i128>,
    rows: usize,
    refusals: u32,
    unexplained: u32,
    terminal: bool,
    dropped_unbilled: bool,
    probe: bool,
    evicted_meter_cutoff: u64,
    evicted_use_max: u64,
    adopted_meter: Vec<(Cell, u128)>,
}

/// What one send of the held batch came to.
enum Sent {
    Applied,
    /// Uncertain, or the store was busy: the same attempt again.
    Again,
    /// A decided refusal: `W` read back says what it was.
    Refused {
        capacity: bool,
    },
}

impl<'s> Writer<'s> {
    /// THE FRESH-NODE TAKE: node `node`'s watermark at sequence 0, under `Absent`, with a digest unique to this open.
    /// A refused take reads `W` back: this open's own mark (an earlier send applied) is taken; any other refuses (a
    /// node id is never written by two processes).
    pub(super) async fn open(store: &'s CoreStore, node: u64) -> Result<Self, String> {
        if node == 0 {
            return Err("node 0 keeps no money".to_owned());
        }
        let nonce = busbar_crypto::random::<16>()
            .map_err(|_| "no entropy for the money take".to_owned())?;
        let digest = busbar_crypto::sha256(
            &[
                b"busbar.money.take\0".as_slice(),
                &node.to_be_bytes(),
                &nonce,
            ]
            .concat(),
        );
        let mark = Watermark { seq: 0, digest };
        let key = watermark_key(node);
        let put = vec![(
            WATERMARK,
            key.clone(),
            Some(SecureVec::from(mark.encode(node))),
        )];
        let attempt = store
            .commit_attempt_raw(vec![(WATERMARK, key, None)], put)
            .map_err(store_error)?;
        let writer = Self {
            store,
            node,
            own: BTreeMap::new(),
            mark,
            held: None,
            carry: BTreeMap::new(),
            rows: CHUNK_ROWS,
            refusals: 0,
            unexplained: 0,
            terminal: false,
            dropped_unbilled: false,
            probe: false,
            evicted_meter_cutoff: 0,
            evicted_use_max: 0,
            adopted_meter: Vec::new(),
        };
        for _ in 0..TAKE_ATTEMPTS {
            match store.redrive(&attempt).await {
                Ok(Outcome::Applied) => return Ok(writer),
                Ok(Outcome::Conflict) => {
                    return match writer.stored().await {
                        Ok(Some(stored)) if stored == mark => Ok(writer),
                        _ => Err(format!(
                        "node_{node:016x} already has a money watermark: it is not a fresh node"
                    )),
                    }
                }
                Err(StoreError::Unavailable(_) | StoreError::Busy) => {}
                Err(other) => return Err(store_error(other)),
            }
        }
        Err("the money watermark's take was never decided".to_owned())
    }

    /// This node's watermark as the store keeps it now (`Err`: not read).
    async fn stored(&self) -> Result<Option<Watermark>, ()> {
        let key = watermark_key(self.node);
        let mut rows = self
            .store
            .read_raw(&[(WATERMARK, key.as_slice())])
            .await
            .map_err(drop)?;
        Ok(rows
            .pop()
            .flatten()
            .and_then(|row| Watermark::decode(self.node, row.as_slice())))
    }

    /// The batch of the first [`Writer::rows`] changes carried (the rest stay): this node's new totals of every cell
    /// they move (blind `Put`s), the index row of a partition it has no row in yet, and the next watermark, guarded by
    /// `Exact(this watermark)`. `Ok(None)`: the store has no slot free now.
    fn batch(&mut self) -> Result<Option<Held<'s>>, String> {
        let deltas: BTreeMap<Row, i128> = {
            let at = self.carry.keys().nth(self.rows).cloned();
            match at {
                Some(at) => {
                    let rest = self.carry.split_off(&at);
                    std::mem::replace(&mut self.carry, rest)
                }
                None => std::mem::take(&mut self.carry),
            }
        };
        let (mut totals, mut writes) = (BTreeMap::new(), Vec::new());
        let mut digest = busbar_crypto::Sha256::new();
        for (cell, delta) in &deltas {
            let total = self.own.get(cell).copied().unwrap_or(0).checked_add(*delta);
            let total = total.ok_or("a ledger total leaves the exact count range")?;
            let (key, value) = (cell.key(self.node), encode_total(cell.counter(), total));
            digest.update(&key);
            digest.update(&value);
            // A partition this node has no row in yet gets its index row (identical bytes from every node).
            let (family, time) = cell.family();
            if !self
                .own
                .keys()
                .chain(totals.keys())
                .any(|known: &Row| known.family() == (family, time))
            {
                writes.push((
                    family,
                    index_key(time),
                    Some(SecureVec::from(index_value(time))),
                ));
            }
            writes.push((cell.namespace(), key, Some(SecureVec::from(value))));
            totals.insert(cell.clone(), total);
        }
        digest.update(&self.mark.digest);
        let next = Watermark {
            seq: self.mark.seq + 1,
            digest: digest.finish(),
        };
        let key = watermark_key(self.node);
        writes.push((
            WATERMARK,
            key.clone(),
            Some(SecureVec::from(next.encode(self.node))),
        ));
        let guard = vec![(
            WATERMARK,
            key,
            Some(SecureVec::from(self.mark.encode(self.node))),
        )];
        match self.store.commit_attempt_raw(guard, writes) {
            Ok(attempt) => Ok(Some(Held {
                attempt,
                deltas,
                totals,
                next,
            })),
            Err(StoreError::Busy) => {
                self.keep(deltas);
                Ok(None)
            }
            Err(other) => {
                self.keep(deltas);
                Err(store_error(other))
            }
        }
    }

    /// Changes not committed go back to the carry, ahead of nothing (a cell's changes add).
    fn keep(&mut self, deltas: BTreeMap<Row, i128>) {
        for (cell, delta) in deltas {
            let slot = self.carry.entry(cell).or_default();
            *slot = slot.saturating_add(delta);
        }
    }

    /// Rehydrates evicted own-node rows in `self.carry` before `self.batch()` computes cumulative replacements.
    async fn rehydrate_evicted(&mut self) -> Result<(), ()> {
        let missing: Vec<Row> = self
            .carry
            .keys()
            .take(self.rows)
            .filter(|r| {
                !self.own.contains_key(*r)
                    && match r {
                        Row::Meter(c) => c.day < self.evicted_meter_cutoff,
                        Row::Use(u) => u.window != 0 && u.window <= self.evicted_use_max,
                    }
            })
            .cloned()
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        let enc: Vec<([u8; 16], Vec<u8>)> = missing
            .iter()
            .map(|r| (r.namespace(), r.key(self.node)))
            .collect();
        let reqs: Vec<([u8; 16], &[u8])> = enc.iter().map(|(ns, k)| (*ns, k.as_slice())).collect();
        let found = self.store.read_raw(&reqs).await.map_err(drop)?;
        if found.len() != missing.len() {
            return Err(());
        }
        for (row, val) in missing.into_iter().zip(found) {
            if let Some(bytes) = val {
                let total = decode_total(row.counter(), bytes.as_slice()).ok_or(())?;
                self.own.insert(row, total);
            }
        }
        Ok(())
    }

    /// One tick: the cells `take` hands over joined to the carry, then batches of at most [`Writer::rows`] cells, each
    /// guarded by the watermark the one before it set, until none is left or one is not decided. Exactly once: an
    /// uncertain answer keeps the identical attempt; a refusal reads `W` back.
    pub(super) async fn tick(&mut self, take: impl FnOnce() -> BTreeMap<Row, i128>) -> Tick {
        if self.terminal {
            return Tick::Terminal;
        }
        self.keep(
            take()
                .into_iter()
                .filter(|(_, delta)| *delta != 0)
                .collect(),
        );
        let mut committed = false;
        loop {
            if self.held.is_none() {
                if self.carry.is_empty() && !self.probe {
                    return if committed {
                        Tick::Committed
                    } else {
                        Tick::Idle
                    };
                }
                if self.rehydrate_evicted().await.is_err() {
                    return Tick::Held;
                }
                match self.batch() {
                    Ok(Some(held)) => self.held = Some(held),
                    Ok(None) => return Tick::Held,
                    Err(why) => return self.stop(&why),
                }
            }
            match self.send().await {
                Sent::Applied => {
                    self.adopt();
                    self.probe = false;
                    committed = true;
                }
                Sent::Again => return Tick::Held,
                Sent::Refused { capacity } => return self.refused(capacity).await,
            }
        }
    }

    async fn send(&self) -> Sent {
        let Some(held) = self.held.as_ref() else {
            return Sent::Again;
        };
        match self.store.redrive(&held.attempt).await {
            Ok(Outcome::Applied) => Sent::Applied,
            Ok(Outcome::Conflict) => Sent::Refused { capacity: false },
            Err(StoreError::Refused(_)) => Sent::Refused { capacity: true },
            Err(_) => Sent::Again,
        }
    }

    /// A refused batch: `W` read back. This batch's target: it applied. Unchanged: nothing applied, so its cells go
    /// back to the carry: a capacity refusal halves the batch after two (one cell refused twice is coded and dropped,
    /// rc1's refusal of an item too large alone); a conflict nothing explains is sent once more, then stops the writer.
    /// `W` anywhere else (another writer): stopped for good.
    async fn refused(&mut self, capacity: bool) -> Tick {
        let Ok(stored) = self.stored().await else {
            return Tick::Held;
        };
        let Some(held) = self.held.take() else {
            return Tick::Idle;
        };
        if stored == Some(held.next) {
            self.held = Some(held);
            self.adopt();
            return Tick::Committed;
        }
        if stored != Some(self.mark) {
            self.held = Some(held);
            return self.stop("the money watermark moved under this node's writer");
        }
        let (deltas, attempt) = (held.deltas, held.attempt);
        drop(attempt);
        if capacity {
            self.refusals += 1;
            if self.refusals >= 2 {
                self.refusals = 0;
                if deltas.len() == 1 {
                    for (cell, delta) in &deltas {
                        crate::pipeline::warn(&format!(
                            "BUSBAR-8036: node_{:016x}'s money cell {cell:?} (delta {delta}) is refused alone by the \
                             store and is unbilled",
                            self.node
                        ));
                    }
                    self.dropped_unbilled = true;
                    self.probe = true;
                    return Tick::Held;
                }
                self.rows = (deltas.len() / 2).max(1);
            }
        } else {
            self.unexplained += 1;
            if self.unexplained >= 2 {
                self.keep(deltas);
                return self.stop("a batch was refused twice with the money watermark unchanged");
            }
        }
        self.keep(deltas);
        Tick::Held
    }

    fn adopt(&mut self) {
        if let Some(held) = self.held.take() {
            for (row, delta) in &held.deltas {
                if let Row::Meter(c) = row {
                    if *delta > 0 {
                        self.adopted_meter.push((c.clone(), delta.unsigned_abs()));
                    }
                }
            }
            self.own.extend(held.totals);
            self.mark = held.next;
            (self.unexplained, self.refusals) = (0, 0);
        }
    }

    impl_one! {
        pub(super) fn drain_adopted_meter(&mut self) -> Vec<(Cell, u128)> { std::mem::take(&mut self.adopted_meter) }
        pub(super) fn is_terminal(&self) -> bool { self.terminal }
        pub(super) fn has_unbilled(&self) -> bool { self.dropped_unbilled }
        pub(super) fn has_pending(&self) -> bool { self.held.is_some() || !self.carry.is_empty() || self.probe }
        pub(super) fn has_pending_meter_before(&self, cutoff: u64) -> bool { self.held.iter().flat_map(|h| h.deltas.keys()).chain(self.carry.keys()).any(|r| matches!(r, Row::Meter(c) if c.day < cutoff)) }
    }

    /// Drops committed historical day partitions (`day < cutoff`) and inactive budget windows from
    /// `self.own`, returning the minimum day `< today` still held or carried (or `today`).
    pub(super) fn evict_inactive(&mut self, today: u64, active_windows: &[u64]) -> u64 {
        let held = self.held.iter().flat_map(|h| h.deltas.keys());
        let mut cutoff = today;
        for row in self.carry.keys().chain(held) {
            if let Row::Meter(c) = row {
                cutoff = cutoff.min(c.day);
            }
        }
        let live_win = |win: u64| {
            win == 0
                || active_windows.contains(&win)
                || self
                    .carry
                    .keys()
                    .chain(self.held.iter().flat_map(|h| h.deltas.keys()))
                    .any(|r| matches!(r, Row::Use(u) if u.window == win))
        };
        let mut max_evicted_win = 0u64;
        self.own.retain(|row, _| match row {
            Row::Meter(c) => c.day >= cutoff,
            Row::Use(u) => {
                let keep = live_win(u.window);
                if !keep {
                    max_evicted_win = max_evicted_win.max(u.window);
                }
                keep
            }
        });
        self.evicted_meter_cutoff = self.evicted_meter_cutoff.max(cutoff);
        self.evicted_use_max = self.evicted_use_max.max(max_evicted_win);
        cutoff
    }

    /// Stopped for good: every cell the writer holds or carries is coded once with its change (BUSBAR-8036) so the
    /// bill can be corrected, and kept.
    fn stop(&mut self, why: &str) -> Tick {
        self.terminal = true;
        crate::pipeline::warn(&format!(
            "BUSBAR-8036: node_{:016x}'s money writer stopped ({why})",
            self.node
        ));
        self.unbilled();
        Tick::Terminal
    }

    /// Every cell held or carried, with its change, coded once (BUSBAR-8036): at a stop, and at shutdown when the last
    /// ticks did not commit.
    pub(super) fn unbilled(&self) {
        let held = self.held.iter().flat_map(|held| &held.deltas);
        for (cell, delta) in held.chain(&self.carry) {
            crate::pipeline::warn(&format!(
                "BUSBAR-8036: node_{:016x}'s money cell {cell:?} (delta {delta}) is unbilled",
                self.node
            ));
        }
    }
}

#[cfg(test)]
#[path = "money_tests.rs"]
mod tests;
