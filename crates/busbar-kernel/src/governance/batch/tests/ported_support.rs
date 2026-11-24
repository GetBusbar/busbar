// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SUPPORT FOR THE PORTED MONEY ASSERTIONS (M10 DEL, port first). The custody suites that D1-D5
//! delete (MONEY-COLD-PATH-DELETION section 4) carry money assertions the cold path must keep. They
//! are ported here against the batch API that survives the deletion: the tail ([`MoneyTail`]), the
//! pure fold ([`fold`]), the per-node rows (`node_cells`) and the seam's capture. Nothing here
//! names the custody book, recovery, fee-debt flights or metering flights, so these files outlive
//! D1-D5 unchanged.
//!
//! [`Node`] is one node's cold-path writer as the plan states it (MONEY-COLD-PATH-BUILD section 3,
//! designer's per-node change): fold the sealed range's tails, put the node's OWN absolute totals
//! (blind `Put`s, no cross-node predicate) and its head, in ONE candidate guarded only by the
//! node's own head; on a lost acknowledgement the identical rows are re-driven and the head is
//! read (equal to the target: applied). A restart is a FRESH node id. Every assertion reads the
//! Store, never the writer's memory. Made-up units: widgets and gadgets.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

use busbar_contract::caps::OriginKind;
use busbar_contract::count::Count;
use busbar_contract::measurement::UnitCount;
use busbar_contract::measurement::{UNITS_REPORTED, UNITS_REPORTED_MICROS};
use busbar_contract::persistence::{
    Address, BackendInfo, Call, Candidate, ClockObservation, CommitKey, DatasetId, Decision,
    ExpectedValue, Failure, Mutation, NamespaceId, Page, PersistenceBackend, Predicate,
    PreparedCandidate, Read, ReadResult, Scan, CANDIDATE_VERSION,
};
use busbar_contract::records::RecordStoreResult;
use busbar_contract::{Secret, UnitKey};
use busbar_kernel_ledger::cost::{EntryId, RawRateEra};

use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::batch::seam::Built;
use crate::governance::batch::{fold, CellKey, MeterDelta, MoneyTail, Segment, TailEvent};
use crate::governance::{cohort_tag, metering_bucket, BudgetEra, FeeCharge, GovState};
use crate::governance::{MeterIdentity, VirtualKey};
use crate::off_path::governance::persistence::node_cells::{
    node_cell_puts, read_bucket, read_metering, Counter, MeterCell, UsageCell,
};
use crate::persistence::commit::SubmitResult;
use crate::persistence::facade::{CoreStore, PendingId, Submission};
use crate::plane_driver::{EndPost, FeeRefund, PlaneMoney, UnitEnd, UnitMoney};
use crate::registry::Generation;
use crate::teller::{Ended, UnitCtx};

pub(super) const NOW: u64 = 1_700_000_000;
pub(super) const WINDOW: u64 = 86_400 * 19_675;
pub(super) const BUCKET: &str = "group:widgets@day";
pub(super) const LANE: &str = "widget-lane";
pub(super) const GROUP: &str = "widgets";
pub(super) const POOL: &str = "widget-pool";
pub(super) const KEY: &str = "vk_widgets";
/// The node's own head row (the journal head's stand-in): written by its node alone.
const HEAD: NamespaceId = NamespaceId(*b"test.del.head.v1");

/// A dated cohort tag (a legacy rate era).
pub(super) fn era_a() -> Option<String> {
    Some(cohort_tag(BudgetEra::at(RawRateEra::legacy(5), NOW)))
}

/// Another dated cohort tag (a rate-card entry era).
pub(super) fn era_b() -> Option<String> {
    Some(cohort_tag(BudgetEra::at(
        RawRateEra::entry(7, EntryId([3; 12])),
        NOW,
    )))
}

pub(super) fn cell(bucket: &str, segment: Segment) -> CellKey {
    CellKey {
        bucket: bucket.into(),
        window: WINDOW,
        segment,
    }
}

pub(super) fn unit(lane: &str, unit: &str, era: Option<String>) -> Segment {
    Segment::Unit {
        lane: lane.into(),
        unit: unit.into(),
        era,
    }
}

pub(super) fn micros(text: &str) -> i128 {
    Count::parse(text).expect("an exact count").micros()
}

pub(super) fn tail_of(cells: &[(CellKey, i128)]) -> MoneyTail {
    let mut tail = MoneyTail::new();
    for (key, delta) in cells {
        tail.add_cell(key.clone(), *delta).expect("a valid cell");
    }
    tail
}

/// A metering identity of `key_id` today (no pricing role: the legacy row).
pub(super) fn meter_identity(key_id: &str, priced_from_ms: u64) -> MeterIdentity {
    meter_identity_at(key_id, metering_bucket(NOW), priced_from_ms, &version_of(1))
}

/// The metering version a rate-card entry prices under (the fee evidence the row key keeps).
pub(super) fn version_of(entry: u8) -> String {
    EntryId([entry; 12]).metering_version()
}

/// A metering identity of `key_id` on `day`, priced under `version` (no selected role: rule a).
pub(super) fn meter_identity_at(
    key_id: &str,
    day: u64,
    priced_from_ms: u64,
    version: &str,
) -> MeterIdentity {
    MeterIdentity {
        common: (
            key_id.into(),
            day,
            LANE.into(),
            "widget-works".into(),
            priced_from_ms,
            GROUP.into(),
            version.into(),
        ),
        role: None,
    }
}

pub(super) fn meter_delta(requests: u64, widgets: &str) -> MeterDelta {
    let mut usage_units = BTreeMap::new();
    if !widgets.is_empty() {
        usage_units.insert("widgets".into(), Count::parse(widgets).expect("exact"));
    }
    MeterDelta {
        pricing: None,
        requests,
        usage_units,
    }
}

/// PN's adapter (ledger-M10-PN): a batch cell as the node's usage cell.
pub(super) fn usage_cell(key: &CellKey) -> UsageCell {
    let (lane, counter, era) = match &key.segment {
        Segment::Requests => (String::new(), Counter::Requests, None),
        Segment::Fee { era } => (String::new(), Counter::BillableRequests, era.clone()),
        Segment::Unit { lane, unit, era } => {
            (lane.clone(), Counter::Unit(unit.clone()), era.clone())
        }
    };
    UsageCell {
        bucket: key.bucket.clone(),
        window: key.window,
        lane,
        counter,
        era: era.unwrap_or_default(),
    }
}

/// A batch metering row as the node's metering cells: one per counter (requests, each class).
/// The fee evidence a row keeps is its key's pricing version (CORRECT-NOW-MONEY 4.3); a
/// `pricing` role is a selected accounting role, deleted by rule (a): never written.
pub(super) fn meter_cells(identity: &MeterIdentity, delta: &MeterDelta) -> Vec<(MeterCell, i128)> {
    assert!(
        delta.pricing.is_none(),
        "a selected accounting role (rule a: deleted) reached the money batch"
    );
    let common = &identity.common;
    let at = |counter: Counter| MeterCell {
        day: common.1,
        key_id: common.0.clone(),
        lane: common.2.clone(),
        provider: common.3.clone(),
        priced_from_ms: common.4,
        key_group_at_use: common.5.clone(),
        pricing_version: common.6.clone(),
        counter,
    };
    let mut cells = Vec::new();
    if delta.requests != 0 {
        cells.push((at(Counter::Requests), i128::from(delta.requests)));
    }
    for (class, n) in &delta.usage_units {
        if !n.is_zero() {
            cells.push((at(Counter::Unit(class.clone())), n.micros()));
        }
    }
    cells
}

/// What the Store holds for one bucket in [`WINDOW`], summed across every node.
pub(super) async fn stored(store: &CoreStore, bucket: &str) -> BTreeMap<UsageCell, i128> {
    stored_at(store, bucket, WINDOW).await
}

/// What the Store holds for one bucket-window, summed across every node.
pub(super) async fn stored_at(
    store: &CoreStore,
    bucket: &str,
    window: u64,
) -> BTreeMap<UsageCell, i128> {
    read_bucket(store, bucket, window)
        .await
        .expect("the store reads the bucket's node rows")
        .sum()
        .expect("the rows sum")
}

/// What the Store holds for today's metering day, summed across every node.
pub(super) async fn stored_meters(store: &CoreStore) -> BTreeMap<MeterCell, i128> {
    stored_meters_on(store, metering_bucket(NOW)).await
}

/// What the Store holds for one metering day, summed across every node.
pub(super) async fn stored_meters_on(store: &CoreStore, day: u64) -> BTreeMap<MeterCell, i128> {
    read_metering(store, day)
        .await
        .expect("the store reads the day's node rows")
        .sum()
        .expect("the rows sum")
}

/// The usage cells a batch of `tails` must leave in the Store, folded once.
pub(super) fn expected(tails: &[MoneyTail]) -> BTreeMap<UsageCell, i128> {
    let batch = fold(tails.iter()).expect("the tails fold");
    let mut out = BTreeMap::new();
    for (key, net) in batch.cells() {
        *out.entry(usage_cell(key)).or_default() += net;
    }
    out.retain(|_, n| *n != 0);
    out
}

/// The cells of one bucket only.
pub(super) fn of_bucket(
    cells: &BTreeMap<UsageCell, i128>,
    bucket: &str,
) -> BTreeMap<UsageCell, i128> {
    cells
        .iter()
        .filter(|(cell, _)| cell.bucket == bucket)
        .map(|(cell, n)| (cell.clone(), *n))
        .collect()
}

/// How one flush ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Flushed {
    /// Applied, acknowledged.
    Applied,
    /// Applied, but the acknowledgement was lost: the writer adopted nothing.
    AckLost,
    /// The head predicate failed and the head read showed another value: nothing adopted.
    Conflict,
    /// The head predicate failed, and the head read equals this batch's target: applied.
    AppliedByHeadRead,
    /// The store refused before anything was sent (down): the tails are carried.
    Down,
    /// Sent, no answer: the store keeps the attempt; the next flush resends it, identical.
    Unknown,
}

/// One candidate as the writer built it: the rows, the head target, the totals it adopts.
pub(super) struct Prepared {
    pub(super) candidate: PreparedCandidate,
    usage: BTreeMap<UsageCell, i128>,
    meters: BTreeMap<MeterCell, i128>,
    next: u64,
}

/// ONE NODE'S COLD-PATH WRITER over a real primitive Store.
pub(super) struct Node {
    store: Arc<CoreStore>,
    pub(super) node: u64,
    /// Own committed totals, adopted only after an applied batch.
    usage: BTreeMap<UsageCell, i128>,
    meters: BTreeMap<MeterCell, i128>,
    head: Option<u64>,
    /// Tails pulled by a flush that sent nothing (refused before sending, or a definite
    /// conflict): driven again with the next pass.
    carried: Vec<MoneyTail>,
    /// The tails of a batch sent with no answer: re-driven first and alone (the retained rule).
    uncertain: Option<(Vec<MoneyTail>, Option<PendingId>)>,
    /// Tails that arrived while an unknown batch was being re-driven.
    waiting: Vec<MoneyTail>,
    pub(super) down: bool,
    pub(super) lose_next_ack: bool,
}

impl Node {
    /// A FRESH node (a new process is a new journal node: never the old id).
    pub(super) fn fresh(store: &Arc<CoreStore>, node: u64) -> Self {
        Self {
            store: Arc::clone(store),
            node,
            usage: BTreeMap::new(),
            meters: BTreeMap::new(),
            head: None,
            carried: Vec::new(),
            uncertain: None,
            waiting: Vec::new(),
            down: false,
            lose_next_ack: false,
        }
    }

    fn head_address(&self) -> Address {
        Address {
            namespace: HEAD.0,
            key: self.node.to_be_bytes().to_vec(),
        }
    }

    /// The node's head as the Store holds it.
    pub(super) async fn stored_head(&self) -> Option<u64> {
        let collection = self
            .store
            .scan(HEAD, self.node.to_be_bytes().to_vec(), None)
            .await
            .expect("the head reads");
        let seal = crate::seal::lend();
        let address = self.head_address();
        collection
            .rows
            .into_iter()
            .find(|(at, _)| *at == address)
            .map(|(_, value)| {
                let bytes =
                    <[u8; 8]>::try_from(&value.expose(&seal)[..]).expect("an eight-byte head");
                u64::from_be_bytes(bytes)
            })
    }

    /// PURE but for the attempt id: the candidate of `tails` over this node's own totals.
    pub(super) fn prepare(&self, tails: &[MoneyTail]) -> RecordStoreResult<Prepared> {
        let batch = fold(tails.iter()).expect("the tails fold");
        let usage: Vec<(UsageCell, i128)> = batch
            .cells()
            .map(|(key, net)| (usage_cell(key), net))
            .collect();
        let meters: Vec<(MeterCell, i128)> = batch
            .meters()
            .flat_map(|(identity, delta)| meter_cells(identity, delta))
            .collect();
        let usage_write = node_cell_puts(
            self.node,
            usage.iter().map(|(cell, n)| (cell, *n)),
            &self.usage,
        )?;
        let meter_write = node_cell_puts(
            self.node,
            meters.iter().map(|(cell, n)| (cell, *n)),
            &self.meters,
        )?;
        let next = self.head.unwrap_or(0) + 1;
        let mut mutations = usage_write.mutations;
        mutations.extend(meter_write.mutations);
        mutations.push(Mutation::Put {
            address: self.head_address(),
            value: Secret::new(next.to_be_bytes().to_vec()),
        });
        let candidate = PreparedCandidate::new(Candidate {
            id: self.store.next_id().expect("the writer stamps"),
            codec: CANDIDATE_VERSION,
            predicates: vec![Predicate {
                address: self.head_address(),
                expected: self.head.map_or(ExpectedValue::Absent, |head| {
                    ExpectedValue::Exact(Secret::new(head.to_be_bytes().to_vec()))
                }),
            }],
            mutations,
            time: None,
            result: Secret::new(Vec::new()),
        })
        .expect("a valid candidate");
        Ok(Prepared {
            candidate,
            usage: usage_write.totals,
            meters: meter_write.totals,
            next,
        })
    }

    /// Submit one prepared candidate: Some(true) applied, Some(false) a definite conflict, None
    /// anything else.
    pub(super) async fn submit(&self, prepared: &Prepared) -> Option<bool> {
        match self.send(prepared).await {
            Sent::Applied => Some(true),
            Sent::Conflict => Some(false),
            Sent::Uncertain(_) | Sent::Other => None,
        }
    }

    /// One send of a fresh candidate.
    async fn send(&self, prepared: &Prepared) -> Sent {
        match self.store.submit_traced(prepared.candidate.clone()).await {
            Ok((submission, _)) => sent(submission),
            Err(_) => Sent::Other,
        }
    }

    /// THE RETAINED-ATTEMPT RULE: an uncertain send is re-driven as the IDENTICAL attempt (same
    /// id, same bytes) through the store's retained work, never re-planned.
    async fn resend(&self, id: PendingId) -> Sent {
        match self.store.retry(id).await {
            Ok(submission) => sent(submission),
            Err(_) => Sent::Other,
        }
    }

    fn adopt(&mut self, prepared: Prepared) {
        self.usage.extend(prepared.usage);
        self.meters.extend(prepared.meters);
        self.head = Some(prepared.next);
    }

    /// ONE FLUSH. A batch whose outcome is unknown (sent, no answer) is re-driven FIRST and ALONE:
    /// the store's retained attempt when the store kept one (the identical candidate), else the
    /// identical rows under a new attempt (same tails over the same own totals, so the same head
    /// target); fresh tails wait for the next pass, so a head read equal to the target proves
    /// exactly the rows adopted. Otherwise: the tails carried by a refusal before sending, the
    /// waiting tails, then `tails`, folded into own rows and head in one candidate. A refusal to
    /// build the rows (e.g. a negative own total) is returned as the error, the tails carried.
    pub(super) async fn flush(&mut self, tails: &[MoneyTail]) -> RecordStoreResult<Flushed> {
        if let Some((retry, retained)) = self.uncertain.take() {
            self.waiting.extend(tails.iter().cloned());
            if self.down {
                self.uncertain = Some((retry, retained));
                return Ok(Flushed::Down);
            }
            let prepared = match self.prepare(&retry) {
                Ok(prepared) => prepared,
                Err(error) => {
                    self.uncertain = Some((retry, retained));
                    return Err(error);
                }
            };
            let answer = match retained {
                Some(id) => self.resend(id).await,
                None => self.send(&prepared).await,
            };
            let read =
                matches!(answer, Sent::Conflict) && self.stored_head().await == Some(prepared.next);
            return Ok(match answer {
                Sent::Applied => {
                    self.adopt(prepared);
                    Flushed::Applied
                }
                Sent::Conflict if read => {
                    // The H read on conflict: our target means our batch is the one applied.
                    self.adopt(prepared);
                    Flushed::AppliedByHeadRead
                }
                Sent::Conflict => {
                    self.uncertain = Some((retry, retained));
                    Flushed::Conflict
                }
                Sent::Uncertain(id) => {
                    self.uncertain = Some((retry, Some(id)));
                    Flushed::Unknown
                }
                Sent::Other => {
                    self.uncertain = Some((retry, retained));
                    Flushed::Down
                }
            });
        }
        let mut pulled = std::mem::take(&mut self.carried);
        pulled.append(&mut self.waiting);
        pulled.extend(tails.iter().cloned());
        if pulled.is_empty() {
            return Ok(Flushed::Applied);
        }
        if self.down {
            self.carried = pulled;
            return Ok(Flushed::Down);
        }
        let prepared = match self.prepare(&pulled) {
            Ok(prepared) => prepared,
            Err(error) => {
                self.carried = pulled;
                return Err(error);
            }
        };
        match self.send(&prepared).await {
            Sent::Applied if self.lose_next_ack => {
                // Committed, but the writer never learns it: the outcome is unknown.
                self.lose_next_ack = false;
                self.uncertain = Some((pulled, None));
                Ok(Flushed::AckLost)
            }
            Sent::Applied => {
                self.adopt(prepared);
                Ok(Flushed::Applied)
            }
            Sent::Conflict => {
                // A definite conflict applied nothing: the tails are carried.
                self.carried = pulled;
                Ok(Flushed::Conflict)
            }
            Sent::Uncertain(id) => {
                self.uncertain = Some((pulled, Some(id)));
                Ok(Flushed::Unknown)
            }
            Sent::Other => {
                self.uncertain = Some((pulled, None));
                Ok(Flushed::Down)
            }
        }
    }

    /// The tails this node still holds (carried, waiting, or in a batch of unknown outcome).
    pub(super) fn carried(&self) -> usize {
        self.carried.len()
            + self.waiting.len()
            + self.uncertain.as_ref().map_or(0, |(tails, _)| tails.len())
    }
}

/// What one send answered.
enum Sent {
    Applied,
    Conflict,
    /// The store kept the attempt for an exact resend.
    Uncertain(PendingId),
    Other,
}

fn sent(submission: Submission) -> Sent {
    match submission.result {
        SubmitResult::Decided(decision) => match *decision {
            Decision::Applied(_) => Sent::Applied,
            Decision::ConditionConflict => Sent::Conflict,
            _ => Sent::Other,
        },
        SubmitResult::Uncertain => Sent::Uncertain(submission.id),
        _ => Sent::Other,
    }
}

// ---- A STORE THAT LOSES REPLIES: only the node's money candidates (they write its head). ----

/// One scripted answer to a money candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reply {
    /// The candidate applies; its answer is lost (`Failure::Unknown`).
    Lost,
    /// Nothing applies; the answer is `Failure::Unknown`.
    Unknown,
}

/// The script and what was sent.
#[derive(Default)]
pub(super) struct Faults {
    replies: Mutex<VecDeque<Reply>>,
    /// Each money candidate sent: its attempt id and its exact fingerprint, in order.
    pub(super) sends: Mutex<Vec<String>>,
}

impl Faults {
    /// Script the next answers.
    pub(super) fn script(&self, replies: impl IntoIterator<Item = Reply>) {
        self.replies.lock().unwrap().extend(replies);
    }
}

struct FaultBackend {
    inner: Arc<dyn PersistenceBackend>,
    faults: Arc<Faults>,
}

impl PersistenceBackend for FaultBackend {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        self.inner.read(request)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        self.inner.scan(request)
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.inner.clock(dataset)
    }
    fn max_commit_bytes(&self) -> Option<usize> {
        self.inner.max_commit_bytes()
    }
    fn commit(&self, prepared: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
        Box::pin(async move {
            let money = prepared.candidate().mutations.iter().any(|mutation| {
                matches!(mutation, Mutation::Put { address, .. } if address.namespace == HEAD.0)
            });
            if !money {
                return self.inner.commit(prepared, key).await;
            }
            self.faults.sends.lock().unwrap().push(format!(
                "{:?} {:?}",
                prepared.candidate().id,
                prepared.fingerprint()
            ));
            let reply = self.faults.replies.lock().unwrap().pop_front();
            match reply {
                Some(Reply::Unknown) => Err(Failure::Unknown),
                Some(Reply::Lost) => {
                    self.inner.commit(prepared, key).await?;
                    Err(Failure::Unknown)
                }
                None => self.inner.commit(prepared, key).await,
            }
        })
    }
}

/// A fresh store whose money candidates answer as `faults` scripts (the rest pass through).
pub(super) async fn fault_store() -> (Arc<CoreStore>, Arc<Faults>) {
    let faults = Arc::new(Faults::default());
    let backend = Arc::new(FaultBackend {
        inner: crate::real_store::native_backend().await,
        faults: Arc::clone(&faults),
    });
    (crate::real_store::core_over(backend).await, faults)
}

// ---- THE SEAM RIG: today's appliers with the dark seam's capture on (as seam_tests). ----

fn per_day(amount: u64) -> Vec<LimitCfg> {
    vec![LimitCfg {
        selected: None,
        of: None,
        metric: LimitMetric::Requests,
        amount,
        per: Some(LimitWindow::Day),
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }]
}

/// A key in a group pooled under a parent group: three buckets on the chain, each daily.
fn cost() -> Arc<CostBasis> {
    let groups = BTreeMap::from([
        (
            POOL.to_string(),
            GroupCfg {
                parent: None,
                enabled: true,
                limits: per_day(1_000_000),
                ..Default::default()
            },
        ),
        (
            GROUP.to_string(),
            GroupCfg {
                parent: Some(POOL.into()),
                enabled: true,
                limits: per_day(1_000_000),
                ..Default::default()
            },
        ),
    ]);
    Arc::new(CostBasis::resolve_parts(None, 0, &groups))
}

fn key(id: &str) -> Arc<VirtualKey> {
    Arc::new(VirtualKey {
        id: id.into(),
        generation_hash: format!("h:{id}"),
        name: id.into(),
        enabled: true,
        group: Some(GROUP.into()),
        revision: 1,
        ..Default::default()
    })
}

struct Quiet;
impl EndPost for Quiet {
    fn post(&self, _: &UnitCtx, _: Ended) {}
}

pub(super) struct Rig {
    pub(super) g: Arc<GovState>,
    pub(super) money: PlaneMoney,
    pub(super) cost: Arc<CostBasis>,
    pub(super) key: Arc<VirtualKey>,
    pub(super) store: Arc<CoreStore>,
}

pub(super) async fn rig() -> Rig {
    let store = crate::real_store::core().await;
    let g = Arc::new(
        GovState::new_with_core(Arc::clone(&store), None, None)
            .await
            .expect("native Store constructs"),
    );
    let money = PlaneMoney::new(g.clone(), Arc::new(Quiet));
    Rig {
        g,
        money,
        cost: cost(),
        key: key(KEY),
        store,
    }
}

impl Rig {
    /// Another key in the same group.
    pub(super) fn other_key(&self, id: &str) -> Arc<VirtualKey> {
        key(id)
    }
}

pub(super) fn ctx(unit: u64) -> UnitCtx {
    UnitCtx {
        call: busbar_contract::caps::CallId::UNBOUND,
        key: UnitKey::new(unit),
        origin: OriginKind::Client,
        session: None,
        generation: Generation::FIRST,
        admin_listener: false,
        kernel_verb_only: false,
    }
}

/// Admit unit `unit` through today's admission and open it on the plane driver, on `lane`
/// (`""`: a unit that ends before any member binds its lane).
pub(super) fn admit(r: &Rig, unit: u64, lane: &str) -> FeeCharge {
    let grant = r.g.try_admit(&r.cost, &r.key, "", NOW).expect("admitted");
    let charge = grant.charge().clone();
    r.money.open_admitted(
        UnitKey::new(unit),
        UnitMoney {
            key: r.key.clone(),
            cost: r.cost.clone(),
            member_set: String::new(),
            lane: lane.into(),
            classes: Arc::from(vec![
                "widgets".to_string(),
                "gadgets".to_string(),
                busbar_contract::plane::PER_REQUEST.to_string(),
            ]),
            arrived: NOW,
            fee: FeeRefund::CallerStatus,
            charge: Default::default(),
        },
        Arc::new(grant),
    );
    charge
}

/// A report of `amount` micro-units of class `class` (0 widgets, 1 gadgets).
pub(super) fn reported_micros(class: u32, amount: u64) -> UnitCount {
    UnitCount {
        class,
        source: UNITS_REPORTED_MICROS,
        amount,
    }
}

/// A report of `amount` whole units of class `class`.
pub(super) fn reported(class: u32, amount: u64) -> UnitCount {
    UnitCount {
        class,
        source: UNITS_REPORTED,
        amount,
    }
}

pub(super) fn end(caller_status: u32, refused_unspent: bool) -> UnitEnd {
    UnitEnd {
        caller_status,
        cut: false,
        refused_unspent,
    }
}

/// The cells (bucket, the window the charge landed on) a charge reached.
pub(super) fn buckets_of(charge: &FeeCharge) -> BTreeSet<(String, u64)> {
    charge
        .cells
        .iter()
        .map(|(bucket, window)| (String::from(bucket.as_str()), *window))
        .collect()
}

/// The money of `event` in `built`: its tails merged into one (the seam builds one tail per
/// unit end today; a grouped seam may build several, B2c). Every tail must be of `event`.
pub(super) fn only(built: Vec<Built>, event: TailEvent) -> MoneyTail {
    assert!(!built.is_empty(), "no tail of {event:?}");
    let mut money = MoneyTail::new();
    for Built { event: seen, tail } in built {
        assert_eq!(seen, event, "a tail of another event");
        let tail = tail.expect("the tail was built");
        for (key, delta) in tail.cells() {
            money
                .add_cell(key.clone(), *delta)
                .expect("the unit's cells sum");
        }
        for (identity, delta) in tail.meters() {
            money
                .add_meter(identity.clone(), delta.clone())
                .expect("the unit's metering rows sum");
        }
    }
    money
}

/// Every cell a tail (or a fold) moves on a lane with no name: the poisoned row of UPG-H2.
pub(super) fn laneless(cells: &BTreeMap<UsageCell, i128>) -> Vec<UsageCell> {
    cells
        .keys()
        .filter(|cell| matches!(cell.counter, Counter::Unit(_)) && cell.lane.is_empty())
        .cloned()
        .collect()
}
