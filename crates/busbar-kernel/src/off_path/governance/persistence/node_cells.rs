// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PER-NODE LEDGER CELLS (M10 money cold path, the designer's binding change). Dark: nothing in
//! production calls this module until the SW commit.
//!
//! Today's usage cell is one row per (bucket, window) shared by every node and written with a
//! predicate on the bytes the writer observed, so two nodes on one bucket conflict on every flush.
//! Here every node owns its OWN rows: a row holds that node's running exact total for one cell, it
//! is written by its node alone, and it is written as a blind `Put` of the absolute total. No row
//! carries a predicate another node can make false, and a re-driven identical candidate rewrites
//! the same bytes (idempotent). Readers sum the rows of every node.
//!
//! KEY GRAMMAR (`keys::framed`: a tag byte, then each part as a 4-byte big-endian length and its
//! bytes, so a framed prefix of whole parts never matches a longer sibling part):
//! - usage row: namespace `partition(NODE_USAGE, window_be8)`, key
//!   `N | NODE_USAGE | bucket | window_be8 | lane | counter | era | node_be8`
//! - metering row: namespace `partition(NODE_METERING, day_be8)`, key
//!   `N | NODE_METERING | day_be8 | key_id | lane | provider | priced_from_ms_be8 |
//!    key_group_at_use | pricing_version | counter | node_be8` (no role part: selected-session money
//!   is deleted, rule a)
//! - partition index (prune discovery, as the shared ledger's): namespace `NODE_USAGE` or
//!   `NODE_METERING`, key `P | time_be8`, value `0x01 | time_be8`. Identical bytes from every node.
//! - `counter` is `R` (admitted requests), `B` (billable requests) or `U` followed by the unit name.
//! - `era` is the cohort's stored tag (`cohort_tag`); the empty text is the undated legacy-zero
//!   cohort. Every row is ONE era: the plain (aggregate) view is the sum over eras, never a row.
//! - `node` is the journal node id (`StoreJournal::new(store, node: u64)`, never zero), last, so
//!   the rows of one cell from every node are adjacent and one prefix scan over
//!   `N | NODE_USAGE | bucket | window_be8` returns every node's rows of that bucket-window.
//!
//! VALUE: `0x01 | scale(1) | total_i128_be16` (18 bytes). The scale is 0 for request counters
//! (whole requests) and 6 for unit counters (exact micro-units, `Count` mantissas). Totals are
//! SIGNED (money doctor decision 1): a refund or a held session's signed remainder is a negative
//! delta in this node's own row (a CORRECTION is never a usage row: it is its own sibling row
//! family, ruled; step C2), so ONE node's row may be negative, and so may the sum of every
//! node's rows; only a reader's TOTAL (the frozen shared base plus that sum, plus any later addend)
//! never is, checked once in [`checked_total`] after every addend is summed. A sum that leaves
//! i128 is an error, never a wrap or a clamp.
use std::collections::{BTreeMap, BTreeSet};

use busbar_contract::{
    count::COUNT_SCALE,
    persistence::{
        Address, Candidate, Decision, ExpectedValue, Failure, Mutation, NamespaceId, Predicate,
        PreparedCandidate, CANDIDATE_VERSION,
    },
    records::{correction, LaneTokens, RecordStoreError, RecordStoreResult, UsageLedger},
    Secret,
};

use crate::persistence::{commit::SubmitResult, facade::CoreStore, keys, partition};

/// Per-node usage rows. Distinct from the shared `busbar.usage.v1` cells.
pub const NODE_USAGE: NamespaceId = NamespaceId(*b"busbar.nodeuse1\0");
/// Per-node metering rows. Distinct from the shared `busbar.meter.v1` rows.
pub const NODE_METERING: NamespaceId = NamespaceId(*b"busbar.nodemtr1\0");

const ROW: u8 = b'N';
const INDEX: u8 = b'P';
const VALUE_VERSION: u8 = 1;
const UNIT_SCALE: u8 = 6;
const _: () = assert!(COUNT_SCALE == UNIT_SCALE as u32);

fn corrupt() -> RecordStoreError {
    RecordStoreError::fixed("corrupt or unsupported per-node ledger row")
}
fn overflow() -> RecordStoreError {
    RecordStoreError::fixed("per-node ledger count leaves the exact count range")
}

/// What one row counts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Counter {
    /// Admitted requests (whole, scale 0).
    Requests,
    /// Billable requests (whole, scale 0).
    BillableRequests,
    /// One named unit (exact micro-units, scale 6).
    Unit(String),
}
impl Counter {
    fn scale(&self) -> u8 {
        match self {
            Self::Unit(_) => UNIT_SCALE,
            Self::Requests | Self::BillableRequests => 0,
        }
    }
    fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Requests => vec![b'R'],
            Self::BillableRequests => vec![b'B'],
            Self::Unit(name) => {
                let mut bytes = Vec::with_capacity(name.len() + 1);
                bytes.push(b'U');
                bytes.extend_from_slice(name.as_bytes());
                bytes
            }
        }
    }
    fn parse(bytes: &[u8]) -> Option<Self> {
        match bytes {
            [b'R'] => Some(Self::Requests),
            [b'B'] => Some(Self::BillableRequests),
            [b'U', name @ ..] if !name.is_empty() => text(name).map(Self::Unit),
            _ => None,
        }
    }
}

fn text(bytes: &[u8]) -> Option<String> {
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}
fn be_u64(bytes: &[u8]) -> Option<u64> {
    <[u8; 8]>::try_from(bytes).ok().map(u64::from_be_bytes)
}

/// A cell identity whose rows are kept per node. Implemented by the usage and the metering cell.
pub trait NodeCell: Ord + Clone {
    /// The family namespace: the partition index lives here, rows in its time partitions.
    const FAMILY: NamespaceId;
    /// The partition time: the usage window, or the metering UTC day.
    fn time(&self) -> u64;
    fn counter(&self) -> &Counter;
    /// The key parts between the family and the node id.
    fn parts(&self) -> Vec<Vec<u8>>;
    fn from_parts(parts: &[&[u8]]) -> Option<Self>;
    fn validate(&self) -> RecordStoreResult<()>;
}

/// One usage cell: (bucket, window, lane, counter, era).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UsageCell {
    pub bucket: String,
    pub window: u64,
    /// The empty lane carries the bucket-level request counters.
    pub lane: String,
    pub counter: Counter,
    /// The cohort tag (`cohort_tag`); empty is the undated legacy-zero cohort.
    pub era: String,
}
impl NodeCell for UsageCell {
    const FAMILY: NamespaceId = NODE_USAGE;
    fn time(&self) -> u64 {
        self.window
    }
    fn counter(&self) -> &Counter {
        &self.counter
    }
    fn parts(&self) -> Vec<Vec<u8>> {
        vec![
            self.bucket.as_bytes().to_vec(),
            self.window.to_be_bytes().to_vec(),
            self.lane.as_bytes().to_vec(),
            self.counter.bytes(),
            self.era.as_bytes().to_vec(),
        ]
    }
    fn from_parts(parts: &[&[u8]]) -> Option<Self> {
        let [bucket, window, lane, counter, era] = parts else {
            return None;
        };
        Some(Self {
            bucket: text(bucket)?,
            window: be_u64(window)?,
            lane: text(lane)?,
            counter: Counter::parse(counter)?,
            era: text(era)?,
        })
    }
    fn validate(&self) -> RecordStoreResult<()> {
        if self.bucket.is_empty() {
            return Err(RecordStoreError::fixed(
                "per-node usage cell names no bucket",
            ));
        }
        if correction::reserved_bucket(&self.bucket) {
            return Err(RecordStoreError::fixed(
                "reserved adjustment rows require atomic usage correction",
            ));
        }
        match &self.counter {
            // Admissions are bucket-level and undated; the fee base is bucket-level, dated by
            // the cohort each request was admitted under.
            Counter::Requests if !self.lane.is_empty() || !self.era.is_empty() => Err(
                RecordStoreError::fixed("per-node request counters are bucket-level and undated"),
            ),
            Counter::BillableRequests if !self.lane.is_empty() => Err(RecordStoreError::fixed(
                "per-node fee counters are bucket-level",
            )),
            Counter::Unit(name) if name.is_empty() => {
                Err(RecordStoreError::fixed("per-node usage unit has no name"))
            }
            _ => Ok(()),
        }
    }
}

/// One metering cell: the shared metering row's identity plus its counter.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MeterCell {
    /// The UTC-day bucket.
    pub day: u64,
    pub key_id: String,
    pub lane: String,
    pub provider: String,
    pub priced_from_ms: u64,
    pub key_group_at_use: String,
    pub pricing_version: String,
    pub counter: Counter,
}
impl NodeCell for MeterCell {
    const FAMILY: NamespaceId = NODE_METERING;
    fn time(&self) -> u64 {
        self.day
    }
    fn counter(&self) -> &Counter {
        &self.counter
    }
    fn parts(&self) -> Vec<Vec<u8>> {
        vec![
            self.day.to_be_bytes().to_vec(),
            self.key_id.as_bytes().to_vec(),
            self.lane.as_bytes().to_vec(),
            self.provider.as_bytes().to_vec(),
            self.priced_from_ms.to_be_bytes().to_vec(),
            self.key_group_at_use.as_bytes().to_vec(),
            self.pricing_version.as_bytes().to_vec(),
            self.counter.bytes(),
        ]
    }
    fn from_parts(parts: &[&[u8]]) -> Option<Self> {
        let [day, key_id, lane, provider, priced_from_ms, group, pricing_version, counter] = parts
        else {
            return None;
        };
        Some(Self {
            day: be_u64(day)?,
            key_id: text(key_id)?,
            lane: text(lane)?,
            provider: text(provider)?,
            priced_from_ms: be_u64(priced_from_ms)?,
            key_group_at_use: text(group)?,
            pricing_version: text(pricing_version)?,
            counter: Counter::parse(counter)?,
        })
    }
    fn validate(&self) -> RecordStoreResult<()> {
        if self.key_id.is_empty() {
            return Err(RecordStoreError::fixed(
                "per-node metering cell names no key",
            ));
        }
        match &self.counter {
            Counter::Unit(name) if name.is_empty() => Err(RecordStoreError::fixed(
                "per-node metering unit has no name",
            )),
            _ => Ok(()),
        }
    }
}

fn time_namespace(family: NamespaceId, time: u64) -> NamespaceId {
    partition::namespace(family, &[&time.to_be_bytes()])
}
fn cell_key<K: NodeCell>(cell: &K, node: u64) -> RecordStoreResult<Vec<u8>> {
    let family = K::FAMILY.0;
    let owned = cell.parts();
    let node_bytes = node.to_be_bytes();
    let mut parts: Vec<&[u8]> = Vec::with_capacity(owned.len() + 2);
    parts.push(&family);
    parts.extend(owned.iter().map(Vec::as_slice));
    parts.push(&node_bytes);
    keys::framed(ROW, &parts).map_err(|_| corrupt())
}
fn cell_address<K: NodeCell>(cell: &K, node: u64) -> RecordStoreResult<Address> {
    Ok(Address {
        namespace: time_namespace(K::FAMILY, cell.time()).0,
        key: cell_key(cell, node)?,
    })
}
/// Decode a row key; `None` unless it is canonical, valid and names a real node.
fn parse_key<K: NodeCell>(key: &[u8]) -> Option<(K, u64)> {
    let parts = keys::components(key, ROW).ok()?;
    let (family, rest) = parts.split_first()?;
    let expected = K::FAMILY.0;
    if *family != expected.as_slice() {
        return None;
    }
    let (node, cell) = rest.split_last()?;
    let node = be_u64(node)?;
    if node == 0 {
        return None;
    }
    let cell = K::from_parts(cell)?;
    cell.validate().ok()?;
    (cell_key(&cell, node).ok()? == key).then_some((cell, node))
}
fn index_address(family: NamespaceId, time: u64) -> RecordStoreResult<Address> {
    Ok(Address {
        namespace: family.0,
        key: keys::framed(INDEX, &[&time.to_be_bytes()]).map_err(|_| corrupt())?,
    })
}
fn index_bytes(time: u64) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(9);
    bytes.push(1);
    bytes.extend_from_slice(&time.to_be_bytes());
    bytes
}
fn index_time(at: &Address, value: &[u8], family: NamespaceId) -> RecordStoreResult<u64> {
    let parts = keys::components(&at.key, INDEX).map_err(|_| corrupt())?;
    let [time] = parts.as_slice() else {
        return Err(corrupt());
    };
    let time = be_u64(time).ok_or_else(corrupt)?;
    if at.namespace != family.0 || value != index_bytes(time).as_slice() {
        return Err(corrupt());
    }
    Ok(time)
}

fn encode_total(counter: &Counter, total: i128) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(18);
    bytes.push(VALUE_VERSION);
    bytes.push(counter.scale());
    bytes.extend_from_slice(&total.to_be_bytes());
    bytes
}
fn decode_total(counter: &Counter, bytes: &[u8]) -> RecordStoreResult<i128> {
    let [VALUE_VERSION, scale, rest @ ..] = bytes else {
        return Err(corrupt());
    };
    let total = <[u8; 16]>::try_from(rest)
        .map(i128::from_be_bytes)
        .map_err(|_| corrupt())?;
    // Signed (money doctor decision 1): a refund or a session remainder may take a node's own row
    // below zero (corrections are their own row family). Readers sum every node first.
    if *scale != counter.scale() {
        return Err(corrupt());
    }
    Ok(total)
}

/// The rows one node's tick writes, and that node's new own totals for the cells it changed.
/// The caller replaces its own totals with `totals` once the candidate holding `mutations` is
/// Applied (never before: an uncertain candidate is re-driven with these exact mutations).
pub struct NodeCellWrite<K> {
    pub mutations: Vec<Mutation>,
    pub totals: BTreeMap<K, i128>,
}

/// PURE: the blind `Put`s of `node`'s new absolute totals for every cell `deltas` changes.
/// `deltas` is the tick's exact per-cell change (a cell may repeat; repeats add); `previous` is
/// this node's own committed totals. No predicate is produced: a node writes only its own rows,
/// and the only guard of the candidate (the journal head and owner) is not this module's. A
/// partition index `Put` (identical bytes on every node) is added for a time `previous` has no
/// cell in. Zero net change writes nothing. Errors: node zero, an invalid cell, a total that
/// leaves i128. A node's own total may go below zero (signed rows: only the fleet sum may not).
pub fn node_cell_puts<'a, K: NodeCell + 'a>(
    node: u64,
    deltas: impl IntoIterator<Item = (&'a K, i128)>,
    previous: &BTreeMap<K, i128>,
) -> RecordStoreResult<NodeCellWrite<K>> {
    if node == 0 {
        return Err(RecordStoreError::fixed(
            "per-node ledger rows need a journal node id (never zero)",
        ));
    }
    let mut net: BTreeMap<K, i128> = BTreeMap::new();
    for (cell, delta) in deltas {
        cell.validate()?;
        let slot = net.entry(cell.clone()).or_default();
        *slot = slot.checked_add(delta).ok_or_else(overflow)?;
    }
    let known: BTreeSet<u64> = previous.keys().map(NodeCell::time).collect();
    let mut fresh = BTreeSet::new();
    let mut mutations = Vec::new();
    let mut totals = BTreeMap::new();
    for (cell, delta) in net {
        if delta == 0 {
            continue;
        }
        let total = previous
            .get(&cell)
            .copied()
            .unwrap_or(0)
            .checked_add(delta)
            .ok_or_else(overflow)?;
        if !known.contains(&cell.time()) {
            fresh.insert(cell.time());
        }
        mutations.push(Mutation::Put {
            address: cell_address(&cell, node)?,
            value: Secret::new(encode_total(cell.counter(), total)),
        });
        totals.insert(cell, total);
    }
    for time in fresh {
        mutations.push(Mutation::Put {
            address: index_address(K::FAMILY, time)?,
            value: Secret::new(index_bytes(time)),
        });
    }
    Ok(NodeCellWrite { mutations, totals })
}

/// The detail of a negative ledger total's BUSBAR-8037 report ([`negative_total_report`]).
pub const NEGATIVE_TOTAL: &str =
    "a ledger total (frozen base plus every node's rows) is below zero";

/// The BUSBAR-8037 (`LEDGER_TOTAL_READ_BELOW_ZERO`, ledger-total-read-below-zero) report text of
/// a segment total that read below zero by `deficit`. A report, never a refusal (ruling
/// M10-REFUND-AFTER-CORRECTION). Its emitters: the cold tick, once per repair it lands (a usage
/// segment), and the metering reader, on every read of a metering total below zero (no metering
/// correction family). BUSBAR-8033 is retired on dev (no emitter there) and never reused.
pub fn negative_total_report(deficit: i128) -> String {
    crate::diagnostics::coded(
        &crate::diagnostics::LEDGER_TOTAL_READ_BELOW_ZERO,
        format_args!("{NEGATIVE_TOTAL} by {deficit}"),
    )
}

/// A reader's total of one cell ([`checked_total`]): never below zero. `deficit` is how far its
/// addends summed below zero (0 when they did not): the amount a signed repair row must add.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Total {
    pub value: i128,
    pub deficit: i128,
}

/// THE ONE READER FUNCTION of a ledger total. A reader's total of one cell (per bucket, window,
/// lane, unit and era; per metering identity and counter) is the sum of its ADDENDS: the frozen
/// shared base, the signed sum of every node's rows ([`NodeRows::node_sums`]), and any later
/// addend of its own kind (correction rows). An addend may be negative. A sum below zero is NOT
/// refused (ruling M10-REFUND-AFTER-CORRECTION): it reads as 0 with the deficit returned, so boot
/// hydrate opens and the cold tick can repair it. A sum that leaves i128 is an error, never a wrap
/// or a clamp.
pub fn checked_total(addends: &[i128]) -> RecordStoreResult<Total> {
    let mut total = 0i128;
    for addend in addends {
        total = total.checked_add(*addend).ok_or_else(overflow)?;
    }
    if total < 0 {
        let deficit = total.checked_neg().ok_or_else(overflow)?;
        return Ok(Total { value: 0, deficit });
    }
    Ok(Total {
        value: total,
        deficit: 0,
    })
}

/// Every node's row of every cell one read covers: cell -> node -> that node's total.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRows<K> {
    rows: BTreeMap<K, BTreeMap<u64, i128>>,
}
impl<K: NodeCell> NodeRows<K> {
    /// The fleet total per cell when every node's rows are its ONLY addend (no frozen base): the
    /// sum over every node, read by [`checked_total`]: one node's row may be negative (signed
    /// rows); a total below zero reads as 0 (its deficit in [`Self::deficits`]). A reader with a
    /// frozen base takes [`Self::node_sums`] instead.
    pub fn sum(&self) -> RecordStoreResult<BTreeMap<K, i128>> {
        self.node_sums()?
            .into_iter()
            .map(|(cell, sum)| Ok((cell, checked_total(&[sum])?.value)))
            .collect()
    }
    /// The cells whose [`Self::sum`] read below zero, with each deficit (> 0).
    pub fn deficits(&self) -> RecordStoreResult<BTreeMap<K, i128>> {
        let mut out = BTreeMap::new();
        for (cell, sum) in self.node_sums()? {
            let total = checked_total(&[sum])?;
            if total.deficit != 0 {
                out.insert(cell, total.deficit);
            }
        }
        Ok(out)
    }
    /// The signed sum per cell over every node: ONE addend of a reader's total, unchecked for
    /// sign (it may be negative); the total is checked once all its addends are known
    /// ([`checked_total`]).
    pub fn node_sums(&self) -> RecordStoreResult<BTreeMap<K, i128>> {
        self.sum_where(|_| true)
    }
    /// Every other node's spend per cell (the per-tick cold read for soft budgets). A partial sum:
    /// it may be negative when this node's own row is above the fleet total.
    pub fn others(&self, node: u64) -> RecordStoreResult<BTreeMap<K, i128>> {
        self.sum_where(|row| row != node)
    }
    /// This node's own committed totals.
    pub fn own(&self, node: u64) -> BTreeMap<K, i128> {
        self.rows
            .iter()
            .filter_map(|(cell, nodes)| nodes.get(&node).map(|total| (cell.clone(), *total)))
            .collect()
    }
    /// The nodes that hold at least one row.
    pub fn nodes(&self) -> BTreeSet<u64> {
        self.rows
            .values()
            .flat_map(|nodes| nodes.keys().copied())
            .collect()
    }
    fn sum_where(&self, keep: impl Fn(u64) -> bool) -> RecordStoreResult<BTreeMap<K, i128>> {
        let mut sums = BTreeMap::new();
        for (cell, nodes) in &self.rows {
            let mut sum = 0i128;
            let mut any = false;
            for (node, total) in nodes {
                if keep(*node) {
                    sum = sum.checked_add(*total).ok_or_else(overflow)?;
                    any = true;
                }
            }
            if any {
                sums.insert(cell.clone(), sum);
            }
        }
        Ok(sums)
    }
}

/// One coherent collection of a prefix (the store pages it), retried on a stale generation.
async fn scan_rows(
    store: &CoreStore,
    namespace: NamespaceId,
    prefix: Vec<u8>,
) -> RecordStoreResult<Vec<(Address, Secret<Vec<u8>>)>> {
    let retries = store.limits().conflict_retries;
    let mut attempt = 0;
    loop {
        match store.scan(namespace, prefix.clone(), None).await {
            Ok(collection) => return Ok(collection.rows),
            Err(Failure::StaleScan) if attempt < retries => attempt += 1,
            Err(failure) => {
                return Err(RecordStoreError::from(format!(
                    "per-node ledger scan: {failure:?}"
                )))
            }
        }
    }
}

async fn read_rows<K: NodeCell>(
    store: &CoreStore,
    time: u64,
    prefix: Vec<u8>,
    belongs: impl Fn(&K) -> bool,
) -> RecordStoreResult<NodeRows<K>> {
    let namespace = time_namespace(K::FAMILY, time);
    let rows = scan_rows(store, namespace, prefix).await?;
    let seal = crate::seal::lend();
    let mut read = NodeRows {
        rows: BTreeMap::new(),
    };
    for (at, value) in rows {
        let (cell, node) = parse_key::<K>(&at.key).ok_or_else(corrupt)?;
        if at.namespace != namespace.0 || cell.time() != time || !belongs(&cell) {
            return Err(corrupt());
        }
        let total = decode_total(cell.counter(), value.expose(&seal))?;
        if read
            .rows
            .entry(cell)
            .or_default()
            .insert(node, total)
            .is_some()
        {
            return Err(corrupt());
        }
    }
    Ok(read)
}

/// Every node's usage rows of one bucket-window, in one bounded prefix scan (paged by the
/// store's scan limits). Sum with [`NodeRows::sum`]; split with `own` / `others`.
pub async fn read_bucket(
    store: &CoreStore,
    bucket: &str,
    window: u64,
) -> RecordStoreResult<NodeRows<UsageCell>> {
    let prefix = keys::framed(
        ROW,
        &[&NODE_USAGE.0, bucket.as_bytes(), &window.to_be_bytes()],
    )
    .map_err(|_| corrupt())?;
    read_rows(store, window, prefix, |cell: &UsageCell| {
        cell.bucket == bucket && cell.window == window
    })
    .await
}

/// Every node's metering rows of one UTC day.
pub async fn read_metering(store: &CoreStore, day: u64) -> RecordStoreResult<NodeRows<MeterCell>> {
    let prefix =
        keys::framed(ROW, &[&NODE_METERING.0, &day.to_be_bytes()]).map_err(|_| corrupt())?;
    read_rows(store, day, prefix, |cell: &MeterCell| cell.day == day).await
}

/// The shared-cell shape of one bucket-window's summed totals (boot hydrate reads `UsageLedger`).
/// `era: None` is the plain (aggregate) row: every era summed. `Some(tag)` is that era alone
/// (`Some("")` the undated cohort). `totals` must come from one bucket-window; units are scale 6.
pub fn usage_ledger(
    totals: &BTreeMap<UsageCell, i128>,
    era: Option<&str>,
) -> RecordStoreResult<UsageLedger> {
    let mut ledger = UsageLedger::default();
    let mut lanes: BTreeMap<&str, LaneTokens> = BTreeMap::new();
    let mut scope: Option<(&str, u64)> = None;
    for (cell, total) in totals {
        let here = (cell.bucket.as_str(), cell.window);
        if *scope.get_or_insert(here) != here {
            return Err(RecordStoreError::fixed(
                "a ledger view covers one bucket-window",
            ));
        }
        if era.is_some_and(|era| cell.era != era) {
            continue;
        }
        match &cell.counter {
            Counter::Requests => {
                ledger.requests = add_whole(ledger.requests, *total)?;
            }
            Counter::BillableRequests => {
                ledger.billable_requests = add_whole(ledger.billable_requests, *total)?;
            }
            Counter::Unit(unit) => {
                let slot = lanes
                    .entry(cell.lane.as_str())
                    .or_insert_with(|| LaneTokens {
                        scale: COUNT_SCALE,
                        lane: cell.lane.clone(),
                        usage_units: BTreeMap::new(),
                    })
                    .usage_units
                    .entry(unit.clone())
                    .or_default();
                *slot = slot.checked_add(*total).ok_or_else(overflow)?;
            }
        }
    }
    ledger.lanes = lanes.into_values().collect();
    Ok(ledger)
}

fn add_whole(sum: u64, total: i128) -> RecordStoreResult<u64> {
    u64::try_from(total)
        .ok()
        .and_then(|total| sum.checked_add(total))
        .ok_or_else(overflow)
}

/// The usage horizon rule on node rows: the lifetime window zero is never pruned; any other
/// window strictly before `before` is (the caller passes `now - USAGE_WINDOW_HORIZON_SECS`).
pub fn expired(window: u64, before: u64) -> bool {
    window != 0 && window < before
}

/// Delete every node's usage rows of every expired window (see [`expired`]). Not wired: the SW
/// commit calls it beside the shared prune. Each deleted row is guarded by its observed bytes;
/// a concurrent write retries. Partition index rows are kept, as the shared ledger keeps its own.
/// Metering rows are not pruned here: the shared metering prune is unwired too.
pub async fn prune_node_usage_before(store: &CoreStore, before: u64) -> RecordStoreResult<u64> {
    let retries = store.limits().conflict_retries;
    let mut attempt = 0;
    loop {
        match prune_attempt(store, before).await? {
            Some(count) => return Ok(count),
            None if attempt < retries => attempt += 1,
            None => {
                return Err(RecordStoreError::fixed(
                    "per-node usage prune: condition conflict",
                ))
            }
        }
    }
}

async fn prune_attempt(store: &CoreStore, before: u64) -> RecordStoreResult<Option<u64>> {
    let mut predicates = Vec::new();
    let mut mutations = Vec::new();
    let row_prefix = keys::framed(ROW, &[&NODE_USAGE.0]).map_err(|_| corrupt())?;
    for (index, value) in scan_rows(store, NODE_USAGE, vec![INDEX]).await? {
        let time = {
            let seal = crate::seal::lend();
            index_time(&index, value.expose(&seal), NODE_USAGE)?
        };
        if !expired(time, before) {
            continue;
        }
        let namespace = time_namespace(NODE_USAGE, time);
        for (at, value) in scan_rows(store, namespace, row_prefix.clone()).await? {
            let (cell, _) = parse_key::<UsageCell>(&at.key).ok_or_else(corrupt)?;
            if at.namespace != namespace.0 {
                return Err(corrupt());
            }
            {
                let seal = crate::seal::lend();
                decode_total(cell.counter(), value.expose(&seal))?;
            }
            // A partition hash can be shared: only this window's rows go.
            if cell.window != time {
                continue;
            }
            predicates.push(Predicate {
                address: at.clone(),
                expected: ExpectedValue::Exact(value),
            });
            mutations.push(Mutation::Delete(at));
        }
    }
    if mutations.is_empty() {
        return Ok(Some(0));
    }
    let count = u64::try_from(mutations.len()).map_err(|_| overflow())?;
    Ok(commit(store, predicates, mutations).await?.then_some(count))
}

/// Submit one candidate. `Ok(true)` Applied, `Ok(false)` a definite condition conflict.
async fn commit(
    store: &CoreStore,
    predicates: Vec<Predicate>,
    mutations: Vec<Mutation>,
) -> RecordStoreResult<bool> {
    let id = store
        .next_id()
        .map_err(|e| RecordStoreError::from(format!("per-node ledger access: {e:?}")))?;
    let candidate = PreparedCandidate::new(Candidate {
        id,
        codec: CANDIDATE_VERSION,
        predicates,
        mutations,
        time: None,
        result: Secret::new(vec![0]),
    })
    .map_err(|_| corrupt())?;
    let submission = store
        .submit(candidate)
        .await
        .map_err(|e| RecordStoreError::from(format!("per-node ledger access: {e:?}")))?;
    match submission.result {
        SubmitResult::Decided(decision) => match decision.as_ref() {
            Decision::Applied(_) => Ok(true),
            Decision::ConditionConflict => Ok(false),
            _ => Err(RecordStoreError::fixed("per-node ledger commit refused")),
        },
        SubmitResult::NoEffect(Failure::StaleScan) => Ok(false),
        SubmitResult::NoEffect(failure) => Err(RecordStoreError::from(format!(
            "per-node ledger commit: {failure:?}"
        ))),
        SubmitResult::Uncertain | SubmitResult::Reconcile | SubmitResult::Busy => {
            Err(RecordStoreError::from(format!(
                "per-node ledger outcome unresolved; retained operation {}",
                hex::encode(submission.id.0)
            )))
        }
    }
}

// RAW ROW ACCESS FOR COMPACTION (M10 step CMP, `governance::batch::compact`). Additive: the writer
// and the readers above are unchanged. A ROW FAMILY is a namespace whose rows use this module's key
// grammar and value with that family's id in place of `K::FAMILY`: the per-node usage rows
// (`NODE_USAGE`), the metering rows (`NODE_METERING`), and any sibling kind with the same key
// layout (the correction rows of step C2). Its partition index lives in the family namespace.

/// One stored row exactly as read: the address and bytes a compaction candidate guards, decoded.
pub struct StoredRow<K> {
    pub(crate) address: Address,
    pub(crate) value: Secret<Vec<u8>>,
    pub(crate) cell: K,
    pub(crate) node: u64,
    pub(crate) total: i128,
}

fn family_key<K: NodeCell>(family: NamespaceId, cell: &K, node: u64) -> RecordStoreResult<Vec<u8>> {
    let owned = cell.parts();
    let node_bytes = node.to_be_bytes();
    let mut parts: Vec<&[u8]> = Vec::with_capacity(owned.len() + 2);
    parts.push(&family.0);
    parts.extend(owned.iter().map(Vec::as_slice));
    parts.push(&node_bytes);
    keys::framed(ROW, &parts).map_err(|_| corrupt())
}

/// [`parse_key`] for a row of `family`.
fn parse_family_key<K: NodeCell>(family: NamespaceId, key: &[u8]) -> Option<(K, u64)> {
    let parts = keys::components(key, ROW).ok()?;
    let (first, rest) = parts.split_first()?;
    if *first != family.0.as_slice() {
        return None;
    }
    let (node, cell) = rest.split_last()?;
    let node = be_u64(node)?;
    if node == 0 {
        return None;
    }
    let cell = K::from_parts(cell)?;
    cell.validate().ok()?;
    (family_key(family, &cell, node).ok()? == key).then_some((cell, node))
}

/// Every partition time that ever held a row of `family` (its partition index).
pub async fn family_times(store: &CoreStore, family: NamespaceId) -> RecordStoreResult<Vec<u64>> {
    let mut times = Vec::new();
    for (index, value) in scan_rows(store, family, vec![INDEX]).await? {
        let seal = crate::seal::lend();
        times.push(index_time(&index, value.expose(&seal), family)?);
    }
    Ok(times)
}

/// Every node's row of every cell of `family` at partition time `time`, in ONE generation-pinned
/// scan, in key order (cell, then node ascending). Rows of another time that share the partition
/// hash are skipped; any row that does not decode is an error.
pub async fn family_rows<K: NodeCell>(
    store: &CoreStore,
    family: NamespaceId,
    time: u64,
) -> RecordStoreResult<Vec<StoredRow<K>>> {
    let namespace = time_namespace(family, time);
    let prefix = keys::framed(ROW, &[&family.0]).map_err(|_| corrupt())?;
    let mut rows = Vec::new();
    for (address, value) in scan_rows(store, namespace, prefix).await? {
        let (cell, node) = parse_family_key::<K>(family, &address.key).ok_or_else(corrupt)?;
        if address.namespace != namespace.0 {
            return Err(corrupt());
        }
        if cell.time() != time {
            continue;
        }
        let total = {
            let seal = crate::seal::lend();
            decode_total(cell.counter(), value.expose(&seal))?
        };
        rows.push(StoredRow {
            address,
            value,
            cell,
            node,
            total,
        });
    }
    Ok(rows)
}

/// Every node's row of one bucket-window of a usage-layout `family` (the per-node usage rows, the
/// correction rows of step C2), in ONE generation-pinned prefix scan of
/// `N | family | bucket | window_be8`, in key order (cell, then node ascending).
pub async fn family_bucket_rows(
    store: &CoreStore,
    family: NamespaceId,
    bucket: &str,
    window: u64,
) -> RecordStoreResult<Vec<StoredRow<UsageCell>>> {
    let namespace = time_namespace(family, window);
    let prefix = keys::framed(ROW, &[&family.0, bucket.as_bytes(), &window.to_be_bytes()])
        .map_err(|_| corrupt())?;
    let mut rows = Vec::new();
    for (address, value) in scan_rows(store, namespace, prefix).await? {
        let (cell, node) =
            parse_family_key::<UsageCell>(family, &address.key).ok_or_else(corrupt)?;
        if address.namespace != namespace.0 || cell.bucket != bucket || cell.window != window {
            return Err(corrupt());
        }
        let total = {
            let seal = crate::seal::lend();
            decode_total(cell.counter(), value.expose(&seal))?
        };
        rows.push(StoredRow {
            address,
            value,
            cell,
            node,
            total,
        });
    }
    Ok(rows)
}

/// The Put of `node`'s row of `cell` in `family` at the signed `total` (this module's value bytes).
pub fn family_put<K: NodeCell>(
    family: NamespaceId,
    cell: &K,
    node: u64,
    total: i128,
) -> RecordStoreResult<Mutation> {
    if node == 0 {
        return Err(RecordStoreError::fixed(
            "per-node ledger rows need a journal node id (never zero)",
        ));
    }
    cell.validate()?;
    Ok(Mutation::Put {
        address: Address {
            namespace: time_namespace(family, cell.time()).0,
            key: family_key(family, cell, node)?,
        },
        value: Secret::new(encode_total(cell.counter(), total)),
    })
}

/// The partition index Put of `time` in `family` (identical bytes from every writer).
pub fn family_index_put(family: NamespaceId, time: u64) -> RecordStoreResult<Mutation> {
    Ok(Mutation::Put {
        address: index_address(family, time)?,
        value: Secret::new(index_bytes(time)),
    })
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "node_cells_tests.rs"]
mod tests;
