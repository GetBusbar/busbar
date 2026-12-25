// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Per-node metering and budget usage custody (`busbar.nodemtr1`, `busbar.nodeuse1`, `busbar.moneywm1`).
//!
//! Each node writes only its own cumulative cell rows (blind `Put`) alongside its watermark `W` guarded by
//! `Exact(prev W)` for exactly-once commits. Keys: `framed(N, [busbar.nodemtr1, day, key, lane, provider,
//! priced_from_ms, group, version, counter, node])`, value `0x01 ‖ scale (0|6) ‖ total (i128 BE)`; day index
//! `framed(P, [day]) = 0x01 ‖ day`; budget rows (`busbar.nodeuse1`) are keyed by bucket and window instead;
//! watermark `framed(W, [node]) = 0x01 ‖ node ‖ seq ‖ digest`.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use busbar_plugin_sdk::json;
use busbar_plugin_sdk::secure::SecureVec;

use super::{End, Sealed, ADMIN};
use crate::store::{partition, Attempt, CoreStore, Outcome, StoreError};

const METERING: [u8; 16] = *b"busbar.nodemtr1\0";
const USAGE: [u8; 16] = *b"busbar.nodeuse1\0";
const WATERMARK: [u8; 16] = *b"busbar.moneywm1\0";
const LANE_SEP: char = '\u{1f}';
const DAY_S: u64 = 86_400;
pub(super) const FEE_UNIT: &str = "per_request";
pub(super) const SESSION_FEE_UNIT: &str = "per_session";
const TAKE_ATTEMPTS: usize = 8;
const CHUNK_ROWS: usize = 256;
/// The store rolled back because its database is full: never a statement about one cell.
const CAPACITY: u32 = busbar_plugin_sdk::fail::refused::R_BUDGET;
/// The commits a store must apply between refusals of one lone cell before that cell is unwritable.
const PROOFS: u32 = 2;
/// The expired windows one retention pass empties, so a backlog never holds the money loop past its stall limit.
const PRUNE_WINDOWS: usize = 16;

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

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Counter {
    Requests,
    Billable,
    Unit(String),
}

impl Counter {
    impl_one! {
        fn bytes(&self) -> Vec<u8> { match self { Self::Requests => b"R".to_vec(), Self::Billable => b"B".to_vec(), Self::Unit(name) => [b"U", name.as_bytes()].concat() } }
        fn parse(bytes: &[u8]) -> Option<Self> { match bytes { b"R" => Some(Self::Requests), b"B" => Some(Self::Billable), [b'U', name @ ..] if !name.is_empty() => Some(Self::Unit(std::str::from_utf8(name).ok()?.to_owned())), _ => None } }
        fn scale(&self) -> u8 { 6 * u8::from(matches!(self, Self::Unit(_))) }
    }
}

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
    pub(super) fn run_cells_of(unit: &super::Unit, classes: &[(Cow<'static, str>, u64)]) -> Vec<(Cell, i128)> { let Some(key_id) = unit.key.as_deref().filter(|_| unit.instance != ADMIN) else { return Vec::new(); }; let (lane, provider) = unit_lane_provider(unit); classes.iter().filter(|(_, m)| *m > 0).map(|(c, m)| (make_cell(unit, key_id, &lane, &provider, Counter::Unit(c.as_ref().to_owned())), i128::from(*m))).collect() }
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

impl_one! {
    pub(crate) fn bucket_id(name: &str, per: &str, scope: Option<(&str, &str)>) -> String { format!("group:{name}@{per}{}", scope.map_or_else(String::new, |(k, v)| format!("#{k}:{v}"))) }
}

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

impl_one! {
    #[derive(Clone, Copy)] enum CounterRef<'a> { Requests, Unit(&'a str) }
    impl CounterRef<'_> { fn matches(self, c: &Counter) -> bool { match (self, c) { (Self::Requests, Counter::Requests) => true, (Self::Unit(a), Counter::Unit(b)) => a == b, _ => false } } fn into_owned(self) -> Counter { match self { Self::Requests => Counter::Requests, Self::Unit(u) => Counter::Unit(u.to_owned()) } } }
    fn lane_eq(lane: &str, inst: &str, member: &str, sep: bool) -> bool { if sep { lane.len() == inst.len() + 1 + member.len() && lane.starts_with(inst) && lane.as_bytes().get(inst.len()) == Some(&(LANE_SEP as u8)) && lane.ends_with(member) } else { lane == member } }
    fn lane_owned(inst: &str, member: &str, sep: bool) -> String { if sep { let mut s = String::with_capacity(inst.len() + 1 + member.len()); s.push_str(inst); s.push(LANE_SEP); s.push_str(member); s } else { member.to_owned() } }
    /// Reusable per-batch metering/usage aggregator: coalesces identical `(Cell/Use)` keys across a batch with zero per-unit allocations.
    #[derive(Debug, Default)] pub(super) struct MeterBatch { pub(super) meters: Vec<(Cell, i128)>, pub(super) uses: Vec<(Use, i128, u128)>, pub(super) first_ms: Option<u64> }
    impl MeterBatch {
        pub(super) const FLUSH_AT: usize = 64;
        pub(super) fn should_flush(&self) -> bool { self.meters.len() >= Self::FLUSH_AT || self.uses.len() >= Self::FLUSH_AT }
        fn add_meter(&mut self, day: u64, key_id: &str, (inst, m, sep): (&str, &str, bool), prov: &str, (from_ms, ver, group): (u64, &str, &str), counter: CounterRef<'_>, delta: i128) { if let Some((_, acc)) = self.meters.iter_mut().find(|(c, _)| c.day == day && c.priced_from_ms == from_ms && counter.matches(&c.counter) && c.key_id == key_id && c.provider == prov && c.group == group && c.version == ver && lane_eq(&c.lane, inst, m, sep)) { *acc = acc.saturating_add(delta); return; } self.meters.push((Cell { day, key_id: key_id.to_owned(), lane: lane_owned(inst, m, sep), provider: prov.to_owned(), priced_from_ms: from_ms, group: group.to_owned(), version: ver.to_owned(), counter: counter.into_owned() }, delta)); }
        fn add_use(&mut self, bucket: &str, window: u64, (inst, m, sep): (&str, &str, bool), counter: CounterRef<'_>, era: &str, delta: i128, count_use: bool) { if let Some((_, sd, ld)) = self.uses.iter_mut().find(|(u, _, _)| u.window == window && counter.matches(&u.counter) && u.bucket == bucket && u.era == era && lane_eq(&u.lane, inst, m, sep)) { *sd = sd.saturating_add(delta); if count_use { *ld = ld.saturating_add(delta.unsigned_abs()); } return; } self.uses.push((Use { bucket: bucket.to_owned(), window, lane: lane_owned(inst, m, sep), counter: counter.into_owned(), era: era.to_owned() }, delta, if count_use { delta.unsigned_abs() } else { 0 })); }
        pub(super) fn add_unit(&mut self, sealed: &Sealed, buckets: &[(String, u64)], (from_ms, ver, era_at): (u64, &str, &str), linked_ms: u64, count_use: bool) { let unit = &sealed.unit; if unit.instance == ADMIN || refused_unbilled(unit) { return; } let m = unit.member.as_deref().unwrap_or_default(); let sess = unit.session_fees.min(sealed.fee_count); let req = sealed.fee_count.saturating_sub(sess); if let Some(key_id) = unit.key.as_deref().filter(|_| unit.money || unit.counted) { self.first_ms.get_or_insert(linked_ms); let seconds = unit.arrived_ms / 1000; let day = seconds - seconds % DAY_S; let (sep, prov) = match unit.provider.as_deref().filter(|p| !p.is_empty()) { Some(p) => (true, p), None => (false, unit.instance.as_ref()) }; let group = unit.group.as_deref().unwrap_or_default(); let lane = (unit.instance.as_ref(), m, sep); self.add_meter(day, key_id, lane, prov, (from_ms, ver, group), CounterRef::Requests, 1); if unit.money { if req > 0 { self.add_meter(day, key_id, ("", "", false), unit.instance.as_ref(), (from_ms, ver, group), CounterRef::Unit(FEE_UNIT), fees(req)); }; if sess > 0 { self.add_meter(day, key_id, ("", "", false), unit.instance.as_ref(), (from_ms, ver, group), CounterRef::Unit(SESSION_FEE_UNIT), fees(sess)); } for (class, micros) in unit.classes.iter().filter(|(_, n)| *n > 0) { self.add_meter(day, key_id, lane, prov, (from_ms, ver, group), CounterRef::Unit(class.as_ref()), i128::from(*micros)); } } }; if !buckets.is_empty() { self.first_ms.get_or_insert(linked_ms); for (bucket, window) in buckets { self.add_use(bucket, *window, ("", "", false), CounterRef::Requests, "", 1, count_use); if req > 0 { self.add_use(bucket, *window, (unit.instance.as_ref(), "", true), CounterRef::Unit(FEE_UNIT), era_at, fees(req), count_use); }; if sess > 0 { self.add_use(bucket, *window, (unit.instance.as_ref(), "", true), CounterRef::Unit(SESSION_FEE_UNIT), era_at, fees(sess), count_use); }; if unit.money { for (class, micros) in unit.classes.iter().filter(|(_, n)| *n > 0) { self.add_use(bucket, *window, (unit.instance.as_ref(), m, true), CounterRef::Unit(class.as_ref()), era_at, i128::from(*micros), count_use); } } } } }
    }
}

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
    // Every per-node key ends in its framed node: this node's own rows are skipped before they are parsed.
    let mine = framed(b'N', &[&own.to_be_bytes()]);
    for (key, value) in rows {
        if own != 0 && key.ends_with(&mine[1..]) {
            continue;
        }
        let corrupt = || "a per-node ledger row does not read".to_owned();
        let (cell, _) = parse(key).ok_or_else(corrupt)?;
        let total = decode_total(counter(&cell), value).ok_or_else(corrupt)?;
        let slot = sums.entry(cell).or_default();
        *slot = slot
            .checked_add(total)
            .ok_or("a metering total leaves the exact count range")?;
    }
    Ok(sums)
}

// Atomic fail-closed stall latch, stamped on the monotonic clock (`mono_ms`): refuses billable admissions if unsaved money goes uncommitted past stall_limit.
#[derive(Debug, Default)]
pub(super) struct Latch {
    live: AtomicBool,
    unsaved: AtomicU64,
    limit: AtomicU64,
    committed: AtomicU64,
    commit_seq: AtomicU64,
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
        pub(super) fn unsaved(&self) -> u64 { self.unsaved.load(Ordering::Acquire) }
        pub(super) fn take(&self) { self.holding(self.unsaved.swap(0, Ordering::AcqRel)); }
        pub(super) fn live(&self) -> bool { self.live.load(Ordering::Acquire) }
        // Advances commit timestamp while carry remains without clearing `held` or `stalled`.
        pub(super) fn progress(&self, now: u64) { self.committed.fetch_max(now, Ordering::AcqRel); }
        pub(super) fn stamp(&self, now: u64) { let _ = self.unsaved.compare_exchange(0, now.max(1), Ordering::AcqRel, Ordering::Acquire); }
        // Reads `now` only when unsaved or writer-held money exists.
        pub(super) fn stalled_with(&self, unsaved: u64, now: impl FnOnce() -> u64) -> bool { if !self.live() { return false; } let seq = self.commit_seq.load(Ordering::Acquire); let since = match (unsaved, self.held.load(Ordering::Acquire)) { (0, 0) => return self.stalled.load(Ordering::Acquire), (0, h) => h, (u, 0) => u, (u, h) => u.min(h) }; if self.stalled.load(Ordering::Acquire) { return true; } let from = since.max(self.committed.load(Ordering::Acquire)); if now().saturating_sub(from) > self.limit.load(Ordering::Acquire) && self.commit_seq.load(Ordering::Acquire) == seq { let was = self.stalled.swap(true, Ordering::SeqCst); if self.commit_seq.load(Ordering::SeqCst) != seq { self.stalled.store(false, Ordering::Release); return false; } else if !was { crate::pipeline::warn("BUSBAR-2060: no money batch has committed for longer than the stall limit while money is unsaved; requests that would create money are refused"); } } self.stalled.load(Ordering::Acquire) }
        pub(super) fn is_stalled(&self) -> bool { self.stalled_with(self.unsaved(), mono_ms) }
    }

    pub(super) fn holding(&self, since: u64) {
        if since != 0 {
            let _ = self
                .held
                .compare_exchange(0, since, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    pub(super) fn committed(&self, now: u64) {
        self.held.store(0, Ordering::Release);
        self.committed.fetch_max(now, Ordering::AcqRel);
        self.commit_seq.fetch_add(1, Ordering::SeqCst);
        if self.stalled.swap(false, Ordering::SeqCst) {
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
    pub(super) fn stall_limit(tick_ms: u64) -> u64 { tick_ms.saturating_mul(3).max(2_000) }
    /// Milliseconds on the process's monotonic clock: every latch stamp is on it, so a wall-clock step neither hides nor fakes a stall.
    pub(super) fn mono_ms() -> u64 { u64::try_from(busbar_plugin_sdk::host_side::mono_epoch().elapsed().as_millis()).unwrap_or(u64::MAX) }
    fn store_error(e: StoreError) -> String { format!("the money store answered {e:?}") }
}

async fn scan(
    store: &CoreStore,
    namespace: [u8; 16],
    prefix: &[u8],
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
    let (mut rows, mut after) = (Vec::new(), None::<Vec<u8>>);
    loop {
        let page = store
            .scan_raw(namespace, prefix, after.as_deref())
            .await
            .map_err(store_error)?;
        rows.extend(
            page.rows
                .into_iter()
                .map(|(key, value)| (key, value.as_slice().to_vec())),
        );
        match page.next {
            Some(next) => after = Some(next),
            None => return Ok(rows),
        }
    }
}

// Read-only legacy shared rows (`busbar.meter.v1`, `busbar.usage.v1`) folded as the base under per-node rows.
const SHARED_METERING: [u8; 16] = *b"busbar.meter.v1\0";
const SHARED_USAGE: [u8; 16] = *b"busbar.usage.v1\0";
pub(super) const HORIZON_S: u64 = 31 * DAY_S;

fn record(value: &[u8]) -> Option<json::Value> {
    let doc = json::parse_value(value).ok()?;
    (doc.get("version")?.as_u64()? == 1).then(|| doc.get("record").cloned())?
}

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

// Deletes frozen shared usage rows older than `HORIZON_S` (never lifetime window 0), guarded by observed bytes; index rows stay.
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
        gone += u64::try_from(delete(store, namespace, &rows).await?).unwrap_or(u64::MAX);
    }
    Ok(gone)
}

// Deletes `rows` of `namespace` in bounded commits, each guarded by the bytes read; how many went.
async fn delete(
    store: &CoreStore,
    namespace: [u8; 16],
    rows: &[(Vec<u8>, Vec<u8>)],
) -> Result<usize, String> {
    let mut gone = 0;
    for chunk in rows.chunks(CHUNK_ROWS) {
        let guards = chunk
            .iter()
            .map(|(key, value)| (namespace, key.clone(), Some(value.as_slice())))
            .collect::<Vec<_>>();
        let deletes = chunk
            .iter()
            .map(|(key, _)| (namespace, key.clone(), None))
            .collect::<Vec<_>>();
        let done = store.commit_raw(&guards, &deletes).await;
        if done.map_err(store_error)? == Outcome::Applied {
            gone += chunk.len();
        }
    }
    Ok(gone)
}

// Deletes every node's budget rows of windows older than `HORIZON_S` (never lifetime window 0), then each window's
// index row. One pass takes the oldest `PRUNE_WINDOWS`; `true` when more may wait. Metering rows stay: they are the
// usage record, and its retention is the operator's.
pub(super) async fn prune_nodes(store: &CoreStore, now: u64) -> Result<bool, String> {
    let before = now.saturating_sub(HORIZON_S);
    // Index keys sort by time, so the oldest windows are on the first page.
    let page = store.scan_raw(USAGE, b"P", None).await;
    let page = page.map_err(store_error)?;
    let old = page
        .rows
        .iter()
        .filter_map(|(key, value)| index_time(key, value.as_slice()))
        .filter(|window| expired(*window, before))
        .take(PRUNE_WINDOWS);
    let mut emptied = 0;
    for window in old {
        let namespace = partition(&USAGE, &[&window.to_be_bytes()]);
        let rows = scan(store, namespace, &framed(b'N', &[&USAGE])).await?;
        let ours = |key: &[u8]| Use::parse(key).is_some_and(|(cell, _)| cell.window == window);
        if rows.iter().all(|(key, _)| ours(key))
            && delete(store, namespace, &rows).await? == rows.len()
        {
            delete(store, USAGE, &[(index_key(window), index_value(window))]).await?;
            emptied += 1;
        }
    }
    Ok(emptied == PRUNE_WINDOWS)
}

fn index_time(key: &[u8], value: &[u8]) -> Option<u64> {
    let parts = components(key, b'P')?;
    let [raw] = parts.as_slice() else {
        return None;
    };
    let time = u64::from_be_bytes((*raw).try_into().ok()?);
    (key == index_key(time) && value == index_value(time)).then_some(time)
}

async fn family(
    store: &CoreStore,
    family: [u8; 16],
    tag: u8,
    times: &[u64],
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
    // The wanted partitions are named by their times: no index is read, however many windows it holds.
    let (mut rows, prefix) = (Vec::new(), framed(tag, &[&family]));
    for time in times.iter().collect::<BTreeSet<_>>() {
        rows.extend(scan(store, partition(&family, &[&time.to_be_bytes()]), &prefix).await?);
    }
    Ok(rows)
}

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

// Sums frozen shared rows plus sibling nodes' committed rows (excluding `own`, which is tracked in memory).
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

struct Held<'s> {
    attempt: Attempt<'s>,
    deltas: BTreeMap<Row, i128>,
    totals: BTreeMap<Row, i128>,
    next: Watermark,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Tick {
    Idle,
    Committed,
    Held,
    Terminal,
}

pub(super) struct Writer<'s> {
    store: &'s CoreStore,
    node: u64,
    own: BTreeMap<Row, i128>,
    // The partitions whose index row this process wrote, so a batch never looks for one among its rows.
    indexed: BTreeSet<([u8; 16], u64)>,
    mark: Watermark,
    held: Option<Held<'s>>,
    carry: BTreeMap<Row, i128>,
    rows: usize,
    refusals: u32,
    unexplained: u32,
    terminal: bool,
    dropped_unbilled: bool,
    // The next commit is a bare watermark: whether the store commits at all, apart from any cell.
    probe: bool,
    // A cell refused alone, and the commits applied since; it waits behind every other cell.
    suspect: Option<(Row, u32)>,
    // Whether the store took money since the last cell it was let off.
    billed: bool,
    evicted_meter_cutoff: u64,
    evicted_use_max: u64,
    adopted_meter: Vec<(Cell, u128)>,
}

enum Sent {
    Applied,
    Again,
    // The refusal code, or `None` for `Outcome::Conflict`.
    Refused(Option<u32>),
}

impl<'s> Writer<'s> {
    // Claims `node`'s watermark at seq 0 under `Absent` so no two processes can ever share a node id.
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
            indexed: BTreeSet::new(),
            mark,
            held: None,
            carry: BTreeMap::new(),
            rows: CHUNK_ROWS,
            refusals: 0,
            unexplained: 0,
            terminal: false,
            dropped_unbilled: false,
            probe: false,
            suspect: None,
            billed: false,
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

    fn batch(&mut self) -> Result<Option<Held<'s>>, String> {
        let aside = match &self.suspect {
            Some((row, _)) if self.carry.len() > 1 => self.carry.remove_entry(row),
            _ => None,
        };
        let deltas: BTreeMap<Row, i128> = if self.probe {
            BTreeMap::new()
        } else {
            let at = self.carry.keys().nth(self.rows).cloned();
            match at {
                Some(at) => {
                    let rest = self.carry.split_off(&at);
                    std::mem::replace(&mut self.carry, rest)
                }
                None => std::mem::take(&mut self.carry),
            }
        };
        self.carry.extend(aside);
        let (mut totals, mut writes) = (BTreeMap::new(), Vec::new());
        let mut fresh = BTreeSet::new();
        let mut digest = busbar_crypto::Sha256::new();
        for (cell, delta) in &deltas {
            let total = self.own.get(cell).copied().unwrap_or(0).checked_add(*delta);
            let Some(total) = total else {
                let _ = self.keep(deltas);
                return Err("a ledger total leaves the exact count range".to_owned());
            };
            let (key, value) = (cell.key(self.node), encode_total(cell.counter(), total));
            digest.update(&key);
            digest.update(&value);
            // A partition this node has no row in yet gets its index row (identical bytes from every node).
            let (family, time) = cell.family();
            if !self.indexed.contains(&(family, time)) && fresh.insert((family, time)) {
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
                self.keep(deltas)?;
                Ok(None)
            }
            Err(other) => {
                let _ = self.keep(deltas);
                Err(store_error(other))
            }
        }
    }

    // Carries every delta that fits; one that does not is named here, since `stop` names only what is carried.
    fn keep(&mut self, deltas: BTreeMap<Row, i128>) -> Result<(), &'static str> {
        let mut kept = Ok(());
        for (cell, delta) in deltas {
            let carried = self.carry.get(&cell).copied().unwrap_or(0);
            if let Some(sum) = carried.checked_add(delta) {
                self.carry.insert(cell, sum);
            } else {
                self.name_unbilled(&cell, delta);
                kept = Err("a pending ledger delta leaves the exact count range");
            }
        }
        kept
    }

    // Rehydrates evicted own-node rows before `batch()` computes cumulative replacements.
    async fn rehydrate_evicted(&mut self) -> Result<(), ()> {
        let missing: Vec<Row> = self
            .carry
            .keys()
            // One more than a batch: the suspect among them is passed over.
            .take(self.rows.saturating_add(1))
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
                self.indexed.insert(row.family());
                self.own.insert(row, total);
            }
        }
        Ok(())
    }

    pub(super) async fn tick(&mut self, take: impl FnOnce() -> BTreeMap<Row, i128>) -> Tick {
        if self.terminal {
            return Tick::Terminal;
        }
        if let Err(why) = self.keep(
            take()
                .into_iter()
                .filter(|(_, delta)| *delta != 0)
                .collect(),
        ) {
            return self.stop(why);
        }
        // Whether money applied in this tick, and whether anything did (a bare watermark bills nothing).
        let (mut committed, mut applied) = (false, false);
        // Money that applied before a deferral is progress: the tick reports it, and the rest waits for the next one.
        let deferred = |committed: bool| {
            if committed {
                Tick::Committed
            } else {
                Tick::Held
            }
        };
        loop {
            if self.held.is_none() {
                if self.carry.is_empty() && !self.probe {
                    return if applied { Tick::Committed } else { Tick::Idle };
                }
                if self.rehydrate_evicted().await.is_err() {
                    return deferred(committed);
                }
                match self.batch() {
                    Ok(Some(held)) => self.held = Some(held),
                    Ok(None) => return deferred(committed),
                    Err(why) => return self.stop(&why),
                }
            }
            match self.send().await {
                Sent::Applied => {
                    committed |= self.adopt();
                    applied = true;
                }
                Sent::Again => return deferred(committed),
                Sent::Refused(code) => {
                    return match self.refused(code).await {
                        Tick::Held => deferred(committed),
                        tick => tick,
                    }
                }
            }
        }
    }

    async fn send(&self) -> Sent {
        let Some(held) = self.held.as_ref() else {
            return Sent::Again;
        };
        match self.store.redrive(&held.attempt).await {
            Ok(Outcome::Applied) => Sent::Applied,
            Ok(Outcome::Conflict) => Sent::Refused(None),
            Err(StoreError::Refused(code)) => Sent::Refused(Some(code)),
            Err(_) => Sent::Again,
        }
    }

    // Reconciles a refused commit via stored `W`: the target applied, an unchanged mark retries (a refusal halves the
    // batch), another writer's mark terminates.
    async fn refused(&mut self, code: Option<u32>) -> Tick {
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
        if let Some(code) = code {
            if deltas.is_empty() {
                // The store refuses even a bare watermark: no cell is to blame. With nothing else to send it is sent
                // again, since only a commit clears the stall latch.
                (self.probe, self.suspect, self.refusals) = (self.carry.is_empty(), None, 0);
                return Tick::Held;
            }
            self.refusals += 1;
            if self.refusals >= 2 {
                self.refusals = 0;
                if deltas.len() > 1 {
                    self.rows = deltas.len() / 2;
                } else if code != CAPACITY && self.unwritable(&deltas) {
                    return Tick::Held;
                }
            }
        } else {
            self.unexplained += 1;
            if self.unexplained >= 2 {
                let _ = self.keep(deltas);
                return self.stop("a batch was refused twice with the money watermark unchanged");
            }
        }
        if let Err(why) = self.keep(deltas) {
            return self.stop(why);
        }
        Tick::Held
    }

    // Whether the lone cell of `deltas` is proven unwritable: the store applied `PROOFS` commits between refusals of
    // this one cell, and took other money since the last cell dropped (a store that takes only the watermark refuses
    // money, not a cell). Such a cell is named and dropped; until then it stays carried and a bare watermark is sent
    // next. A store at capacity proves nothing about a cell and never gets here.
    fn unwritable(&mut self, deltas: &BTreeMap<Row, i128>) -> bool {
        let Some((cell, delta)) = deltas.first_key_value() else {
            return false;
        };
        self.probe = true;
        let proofs = match &self.suspect {
            Some((suspect, proofs)) if suspect == cell => *proofs,
            _ => 0,
        };
        if proofs < PROOFS || !self.billed {
            self.suspect = Some((cell.clone(), proofs));
            return false;
        }
        crate::pipeline::warn(&format!(
            "BUSBAR-8036: node_{:016x}'s money cell {cell:?} (delta {delta}) is refused alone by a store that \
             commits others, and is unbilled",
            self.node
        ));
        (self.suspect, self.dropped_unbilled, self.billed) = (None, true, false);
        true
    }

    // Takes the applied batch into this node's totals; whether it billed any money.
    fn adopt(&mut self) -> bool {
        let Some(held) = self.held.take() else {
            return false;
        };
        let billed = !held.deltas.is_empty();
        for (row, delta) in &held.deltas {
            if let Row::Meter(c) = row {
                if *delta > 0 {
                    self.adopted_meter.push((c.clone(), delta.unsigned_abs()));
                }
            }
        }
        if matches!(&self.suspect, Some((cell, _)) if held.totals.contains_key(cell)) {
            self.suspect = None;
        } else if let Some((_, proofs)) = self.suspect.as_mut() {
            *proofs = proofs.saturating_add(1);
        }
        if billed {
            // Batches grow back once the store takes them.
            self.rows = self.rows.saturating_mul(2).min(CHUNK_ROWS);
            self.billed = true;
        }
        self.indexed.extend(held.totals.keys().map(Row::family));
        self.own.extend(held.totals);
        self.mark = held.next;
        (self.unexplained, self.refusals, self.probe) = (0, 0, false);
        billed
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
        self.indexed.retain(|(family, time)| match *family {
            METERING => *time >= cutoff,
            _ => live_win(*time),
        });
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

    fn stop(&mut self, why: &str) -> Tick {
        self.terminal = true;
        crate::pipeline::warn(&format!(
            "BUSBAR-8036: node_{:016x}'s money writer stopped ({why})",
            self.node
        ));
        self.unbilled();
        Tick::Terminal
    }

    pub(super) fn unbilled(&self) {
        let held = self.held.iter().flat_map(|held| &held.deltas);
        for (cell, delta) in held.chain(&self.carry) {
            self.name_unbilled(cell, *delta);
        }
    }

    impl_one! {
        fn name_unbilled(&self, cell: &Row, delta: i128) { crate::pipeline::warn(&format!("BUSBAR-8036: node_{:016x}'s money cell {cell:?} (delta {delta}) is unbilled", self.node)); }
    }
}

#[cfg(test)]
#[path = "money_tests.rs"]
mod tests;
