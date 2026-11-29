// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 COLD PATH, THE TICK'S FLEET GRANT RENEWAL IS EXACTLY ONCE (ruling 4: an uncertain outcome
//! re-drives the IDENTICAL candidate). A renewal whose store answer is lost, never comes, races
//! another tick, or is overtaken by a writer takeover grants its credit ONCE: the fleet cap record
//! and this node's lease hold the same grant, never a second one planned on a record that already
//! holds the first. The proof is what the STORE answered ([`Faulty`] records each crossing and the
//! namespace's generation: a slot replay applies nothing), not an in-process flag.
//!
//! The store is the real in-tree memory backend (fences, slot-row replay, generations) behind a
//! fault wrapper that hits only commits writing the fleet cap namespace, so writer registration,
//! budget flushes and takeover pass untouched. Fixtures count gadgets on a made-up plane.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_contract::persistence::{
    BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision, Failure, Mutation,
    NamespaceId, Page, PersistenceBackend, PreparedCandidate, Read, ReadResult, Scan,
};

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::units::{install_unit_sums, UnitSum};
use crate::governance::{VirtualKey, PLANE_LANE_SEP};
use crate::persistence::facade::CoreStore;
use crate::real_store::memory_backend::MemoryBackend;

/// The fleet cap records' namespace (`persistence::fleet_caps`), restated: the wrapper arms it.
const FLEET: NamespaceId = NamespaceId(*b"busbar.fleetcaps");
/// The plane that declares the fixture sum: unique to these cases.
const PLANE: &str = "bfleet-renewal-retry";
/// Gadgets only.
const GADGETS: &str = "bfleet_retry_gadget_points";
const CAP: u64 = 20;
const NOW: u64 = 1_700_000_000;

// --- The fault wrapper over the real in-tree store ---------------------------------------------

/// What the wrapper does to the next commit that writes a fleet cap record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// The store applies; its reply is lost (`Unknown`).
    ApplyLoseReply,
    /// The store applies; the reply never comes.
    ApplyNeverAnswer,
    /// The send waits (in flight, unanswered) until `release`, then reaches the store.
    Hold,
    /// The send dies before the store (`Unknown`): the store never sees it.
    LoseBeforeWrite,
}

/// What the STORE PORT answered at one crossing (not what the facade made of it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    /// The send never reached the store ([`Fault::LoseBeforeWrite`]).
    NotReached,
    Applied,
    Conflict,
    Fenced,
    Stale,
    OpIdConflict,
    TimeGuard,
    Failed,
}
impl Seen {
    fn of(answer: &Result<Decision, Failure>) -> Self {
        match answer {
            Ok(Decision::Applied(_)) => Self::Applied,
            Ok(Decision::ConditionConflict) => Self::Conflict,
            Ok(Decision::Fenced) => Self::Fenced,
            Ok(Decision::Stale) => Self::Stale,
            Ok(Decision::OpIdConflict) => Self::OpIdConflict,
            Ok(Decision::TimeGuardFailed { .. }) => Self::TimeGuard,
            Err(_) => Self::Failed,
        }
    }
}

/// The attempt one fleet cap commit carried: a re-drive of the IDENTICAL candidate carries the
/// same operation id, the same commit key (writer slot and sequence) and the same bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Carried {
    operation: [u8; 16],
    key: (u32, u64),
    fingerprint: [u8; 32],
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The real in-tree memory store behind faults that hit only commits writing a fleet cap record.
struct Faulty {
    inner: Arc<MemoryBackend>,
    armed: Mutex<Vec<Fault>>,
    /// The store port's answer to every commit that wrote a fleet cap record, in order.
    crossed: Mutex<Vec<Seen>>,
    /// The attempt each of those commits carried: its operation id, commit key and candidate
    /// fingerprint, in the same order.
    attempts: Mutex<Vec<Carried>>,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}
impl Faulty {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(MemoryBackend::default()),
            armed: Mutex::new(Vec::new()),
            crossed: Mutex::new(Vec::new()),
            attempts: Mutex::new(Vec::new()),
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        })
    }
    fn arm(&self, fault: Fault) {
        lock(&self.armed).push(fault);
    }
    /// The store port's answers to every commit that wrote a fleet cap record, in order.
    fn crossings(&self) -> Vec<Seen> {
        lock(&self.crossed).clone()
    }
    /// The attempt every fleet cap commit carried, in crossing order.
    fn attempts(&self) -> Vec<Carried> {
        lock(&self.attempts).clone()
    }
    /// How many commits have mutated the fleet namespace (the store's own generation count): a
    /// replay that applied nothing leaves it where it was.
    fn generation(&self) -> u64 {
        lock(&self.inner.state)
            .generations
            .get(&FLEET.0)
            .copied()
            .unwrap_or(0)
    }
}

fn writes_fleet(prepared: &PreparedCandidate) -> bool {
    prepared
        .candidate()
        .mutations
        .iter()
        .any(|mutation| match mutation {
            Mutation::Put { address, .. } => address.namespace == FLEET.0,
            Mutation::Delete(address) => address.namespace == FLEET.0,
            Mutation::DeleteRange { namespace, .. } => *namespace == FLEET,
        })
}

impl PersistenceBackend for Faulty {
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
    fn commit(&self, prepared: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
        Box::pin(async move {
            let fleet = writes_fleet(&prepared);
            let fault = if fleet {
                let mut armed = lock(&self.armed);
                (!armed.is_empty()).then(|| armed.remove(0))
            } else {
                None
            };
            let carried = Carried {
                operation: prepared.candidate().id.operation,
                key: key.wire(),
                fingerprint: prepared.fingerprint(),
            };
            if fault == Some(Fault::LoseBeforeWrite) {
                lock(&self.crossed).push(Seen::NotReached);
                lock(&self.attempts).push(carried);
                return Err(Failure::Unknown);
            }
            if fault == Some(Fault::Hold) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            let answer = self.inner.commit(prepared, key).await;
            if fleet {
                lock(&self.crossed).push(Seen::of(&answer));
                lock(&self.attempts).push(carried);
            }
            match fault {
                Some(Fault::ApplyLoseReply) => Err(Failure::Unknown),
                Some(Fault::ApplyNeverAnswer) => {
                    std::future::pending::<Result<Decision, Failure>>().await
                }
                _ => answer,
            }
        })
    }
}

/// One process start over the shared store: a freshly registered writer with its first start
/// published, so a second writer can register over the same store at once.
async fn started_over(faulty: &Arc<Faulty>) -> Arc<CoreStore> {
    let backend: Arc<dyn PersistenceBackend> = faulty.clone();
    let core = crate::real_store::core_over(backend).await;
    if let Some(proof) = core.first_start() {
        proof
            .freeze(Vec::new())
            .await
            .expect("freeze an empty plan");
        proof.publish().await.expect("publish the first start");
    }
    core
}

/// WRITER TAKEOVER, in process: `successor` closes `predecessor`'s writer row for good in one
/// commit it stamps itself (production's `persistence::fences::writer` transition to the closed
/// row, which deletes the predecessor's epoch rows and slot records). From then on every candidate
/// the predecessor stamps fails its fence: the store answers `Fenced`.
async fn take_over(
    successor: &CoreStore,
    predecessor: crate::persistence::facade::WriterAuthority,
) {
    use busbar_contract::persistence::control;
    let observed = successor
        .backend()
        .read(Arc::new(Read {
            dataset: successor.info().dataset,
            addresses: vec![crate::persistence::startup::writer_address(
                predecessor.writer,
            )],
            time: None,
        }))
        .await
        .expect("read the predecessor's writer row");
    let ReadResult::Values { mut values, .. } = observed else {
        panic!("the writer-row read answered no values");
    };
    let row = values
        .pop()
        .flatten()
        .expect("the predecessor has a writer row");
    let old = control::Writer::decode(row.expose(&crate::seal::lend()))
        .expect("the predecessor's writer row decodes");
    let closed = control::Writer {
        retired_through: u64::MAX,
        admitted_through: u64::MAX,
    };
    let id = successor.next_id().expect("the successor stamps");
    let fence = crate::persistence::fences::writer(id, predecessor.writer, Some(old), closed)
        .expect("the takeover candidate");
    let submission = successor
        .submit(fence)
        .await
        .expect("the takeover is admitted");
    match submission.result {
        crate::persistence::commit::SubmitResult::Decided(decision)
            if matches!(*decision, Decision::Applied(_)) => {}
        other => panic!("the takeover did not apply: {other:?}"),
    }
}

// --- Fixtures -----------------------------------------------------------------------------------

fn install_fixture() {
    install_unit_sums(vec![UnitSum {
        name: GADGETS.into(),
        plane: PLANE.into(),
        fallback: false,
        classes: vec![Box::<str>::from("gadgets")].into(),
    }])
    .expect("the fixture sum installs");
}

fn lane() -> String {
    let mut lane = String::from(PLANE);
    lane.push(PLANE_LANE_SEP);
    lane.push_str("line-1");
    lane
}

/// Group `fleet` capping `CAP` gadgets a day.
fn rates() -> CostBasis {
    let mut groups = BTreeMap::new();
    groups.insert(
        String::from("fleet"),
        GroupCfg {
            parent: None,
            enabled: true,
            limits: vec![LimitCfg {
                of: None,
                metric: LimitMetric::Unit(GADGETS),
                amount: CAP,
                per: Some(LimitWindow::Day),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..Default::default()
        },
    );
    CostBasis::resolve_parts(None, 0, &groups)
}

fn key(id: &str) -> VirtualKey {
    VirtualKey {
        id: String::from(id),
        generation_hash: String::from("h:") + id,
        name: String::from(id),
        allowed_scopes: None,
        enabled: true,
        created_at: 0,
        group: Some(String::from("fleet")),
        labels: BTreeMap::new(),
        expires_at: None,
        deleted_at: None,
        revision: 1,
        ..Default::default()
    }
}

async fn node(store: &Arc<CoreStore>) -> GovState {
    let node = GovState::new_with_core(store.clone(), None, None)
        .await
        .expect("native Store constructs");
    node.enable_fleet_caps();
    node
}

fn bucket() -> String {
    crate::cost::group_bucket_id("fleet", "day", None)
}

/// One unit of work on `node` settling one gadget, as the cold path makes it: the lease opened in
/// memory (no store call), admission spending only credit the node holds.
fn work_held(node: &GovState, cm: &CostBasis, key: &VirtualKey) -> bool {
    node.open_fleet_leases(cm, key, NOW);
    if node.try_admit(cm, key, "", NOW).is_err() {
        return false;
    }
    let mut one = BTreeMap::new();
    one.insert(String::from("gadgets"), 1_u64);
    node.record_usage(cm, key, "", &lane(), &one, NOW);
    true
}

/// The tick's grant renewal on `node`; its answer is not what these cases judge.
async fn tick(node: &GovState, cm: &CostBasis) {
    let _ = node.renew_fleet_grants(cm, NOW).await;
}

/// The credit (gadget micro-units) THIS node's lease holds: what admission may spend.
fn held_micros(node: &GovState) -> u128 {
    node.fleet
        .leases()
        .get(&bucket())
        .and_then(|lease| {
            let at = lease.named.iter().position(|&(name, _)| name == GADGETS)?;
            lease.granted.units.get(at).copied()
        })
        .unwrap_or(0)
}

/// The credit (gadget micro-units) the fleet cap record says the fleet was granted.
async fn record_micros(store: &Arc<CoreStore>) -> u128 {
    crate::persistence::fleet_caps::FleetCapStore::new(store.clone())
        .granted_unit(&bucket(), budget_window("day", NOW), GADGETS)
        .await
        .expect("the fleet record reads")
        .unwrap_or(0)
}

fn unit_micros() -> u128 {
    u128::try_from(whole_count(1).micros()).unwrap()
}

// --- (1) the store applies, its reply is lost ---------------------------------------------------

/// The renewal applies at the store and its reply is lost. The next tick re-drives the IDENTICAL
/// candidate (same writer, slot and sequence), which the store answers from its slot row: the
/// node adopts the grant once. Exactly one grant is in the record and in memory, and the second
/// crossing applied nothing (the namespace's generation did not move). RED on B5 5552d0d3b1: the
/// next tick re-decides from the record that already holds the first grant and grants AGAIN.
#[tokio::test]
async fn a_renewal_whose_reply_is_lost_is_adopted_once_by_the_next_tick() {
    install_fixture();
    let faulty = Faulty::new();
    let store = started_over(&faulty).await;
    let a = node(&store).await;
    let cm = rates();
    let k = key("vk_bfleet_retry_lost_reply");
    a.open_fleet_leases(&cm, &k, NOW);

    faulty.arm(Fault::ApplyLoseReply);
    tick(&a, &cm).await;
    assert_eq!(faulty.crossings(), [Seen::Applied], "the store granted");
    let landed = record_micros(&store).await;
    assert!(landed > 0, "the grant is in the record");
    assert_eq!(held_micros(&a), 0, "in doubt: nothing is adopted yet");

    tick(&a, &cm).await;
    assert_eq!(
        record_micros(&store).await,
        landed,
        "the next tick resolves the uncertain grant; it never grants it a second time"
    );
    assert_eq!(
        held_micros(&a),
        landed,
        "the node adopts the grant that landed, exactly once"
    );
    assert_eq!(
        faulty.crossings(),
        [Seen::Applied, Seen::Applied],
        "the identical candidate was re-driven and answered from the store's slot row"
    );
    assert_eq!(faulty.generation(), 1, "the replay applied nothing");

    // Settled: the node spends and renews normally from here, and memory keeps matching the
    // record.
    for _ in 0..3 {
        work_held(&a, &cm, &k);
        tick(&a, &cm).await;
    }
    assert_eq!(held_micros(&a), record_micros(&store).await);
}

// --- (2) the store never answers, then recovers -------------------------------------------------

/// The renewal's send never answers (the tick gives up on it); the store had applied it. The next
/// tick re-drives it: one grant, adopted once. Then the same with a send that never reached the
/// store at all: the re-drive is its first evaluation, and it applies once.
#[tokio::test]
async fn a_renewal_the_store_never_answers_is_adopted_once_when_the_store_recovers() {
    install_fixture();
    let faulty = Faulty::new();
    let store = started_over(&faulty).await;
    let a = node(&store).await;
    let cm = rates();
    let k = key("vk_bfleet_retry_never_answers");
    // FLEET-FIRST-LEASE: a fleet of CAP live nodes, so the first ask's per-node share is one unit:
    // the adopted grant is spent by one unit of work, and the next tick has a renewal to send.
    a.fleet
        .roster_for_test(usize::try_from(CAP).expect("CAP fits a usize"));
    a.open_fleet_leases(&cm, &k, NOW);

    faulty.arm(Fault::ApplyNeverAnswer);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), a.renew_fleet_grants(&cm, NOW))
            .await
            .is_err(),
        "the store never answers: the tick gives up"
    );
    assert_eq!(faulty.crossings(), [Seen::Applied], "the store granted");
    let landed = record_micros(&store).await;
    assert!(landed > 0);
    assert_eq!(held_micros(&a), 0);

    tick(&a, &cm).await;
    assert_eq!(
        record_micros(&store).await,
        landed,
        "the recovered store holds the one grant"
    );
    assert_eq!(held_micros(&a), landed, "adopted exactly once");
    assert_eq!(faulty.generation(), 1, "the re-drive applied nothing new");

    // A send that never reached the store: the tick gives up while it waits in flight.
    assert!(work_held(&a, &cm, &k), "the adopted grant is spent");
    faulty.arm(Fault::Hold);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), a.renew_fleet_grants(&cm, NOW))
            .await
            .is_err(),
        "the send waits unanswered: the tick gives up"
    );
    let before = record_micros(&store).await;
    assert_eq!(before, landed, "the abandoned send never reached the store");
    tick(&a, &cm).await;
    let after = record_micros(&store).await;
    assert!(after > before, "the re-drive grants");
    assert_eq!(
        held_micros(&a),
        after,
        "the record and the node hold the same grants: none stranded, none twice"
    );
    assert_eq!(faulty.generation(), 2, "exactly one more grant applied");
}

// --- (3) two ticks race the same renewal --------------------------------------------------------

/// A second tick starts while the first tick's renewal is in flight. The two are SERIALIZED by
/// the one claim lock (`FleetCaps::claiming`, held by a renewal from its first lease read through
/// the adoption of its answers): the second waits on it, sending and reading nothing, while the
/// first's send is parked unanswered. Released, the first adopts its answer once; the second then
/// runs on the adopted lease and plans nothing new for the same window. One crossing, one grant,
/// in the record and in memory.
#[tokio::test]
async fn two_ticks_racing_serialize_on_the_claim_lock_and_grant_it_once() {
    install_fixture();
    let faulty = Faulty::new();
    let store = started_over(&faulty).await;
    let a = node(&store).await;
    let cm = rates();
    let k = key("vk_bfleet_retry_race");
    a.open_fleet_leases(&cm, &k, NOW);

    faulty.arm(Fault::Hold);
    let first = a.renew_fleet_grants(&cm, NOW);
    let second = async {
        faulty.entered.notified().await;
        // The first tick's send is parked in flight, under the claim lock.
        assert!(
            a.fleet.claiming.try_lock().is_err(),
            "the first tick holds the claim lock across its parked send"
        );
        let mut raced = std::pin::pin!(a.renew_fleet_grants(&cm, NOW));
        assert!(
            futures::FutureExt::now_or_never(raced.as_mut()).is_none(),
            "the second tick waits on the claim lock while the first renewal is in flight"
        );
        assert!(
            faulty.crossings().is_empty(),
            "nothing crossed while the first send is parked: the waiting tick sent nothing"
        );
        faulty.release.notify_one();
        raced.await
    };
    let (first, second) = tokio::join!(first, second);
    assert!(first.is_ok(), "the first tick settles: {first:?}");
    assert!(
        second.is_ok(),
        "the second tick settles after it: {second:?}"
    );
    let granted = record_micros(&store).await;
    assert!(granted > 0);
    assert_eq!(
        faulty.crossings(),
        [Seen::Applied],
        "one renewal crossed: the serialized tick sent nothing of its own"
    );
    assert_eq!(faulty.generation(), 1, "exactly one grant applied");
    assert_eq!(held_micros(&a), granted, "one grant, adopted once");

    tick(&a, &cm).await;
    assert_eq!(
        held_micros(&a),
        record_micros(&store).await,
        "later ticks keep memory and record equal"
    );
}

// --- (4) a takeover between the send and the re-drive -------------------------------------------

/// The renewal applies and its reply is lost; then another process takes this node's writer over
/// (its slot records are deleted, its epoch closed). The re-drive is FENCED: the node stops and
/// adopts nothing, and it never plans a new renewal either (every later candidate of a fenced
/// writer is refused). The grant that landed is in the record once, held by no live node: it is
/// stranded until the window ends (under-admission, never past the cap).
#[tokio::test]
async fn a_takeover_before_the_redrive_stops_the_renewal_and_adopts_nothing() {
    install_fixture();
    let faulty = Faulty::new();
    let store = started_over(&faulty).await;
    let a = node(&store).await;
    let cm = rates();
    let k = key("vk_bfleet_retry_takeover");
    a.open_fleet_leases(&cm, &k, NOW);

    faulty.arm(Fault::ApplyLoseReply);
    tick(&a, &cm).await;
    let landed = record_micros(&store).await;
    assert!(landed > 0);

    let successor = started_over(&faulty).await;
    take_over(
        &successor,
        store.authority().expect("the writer's authority"),
    )
    .await;

    tick(&a, &cm).await;
    tick(&a, &cm).await;
    assert_eq!(held_micros(&a), 0, "a fenced writer adopts nothing");
    assert_eq!(record_micros(&store).await, landed, "the grant landed once");
    assert_eq!(
        faulty.crossings(),
        [Seen::Applied, Seen::Fenced],
        "the identical candidate was re-driven once and fenced; nothing new was planned after it"
    );
    assert!(
        !work_held(&a, &cm, &k),
        "the fenced node holds no credit to admit on"
    );
}

// --- (5) RACE: admissions spend while the renewal is re-driven ----------------------------------

/// Admissions spend this node's credit on other threads while the tick re-drives an uncertain
/// renewal (held in flight at the store, then answered) and keeps renewing afterwards. No grant is
/// ever counted twice: at the end the node holds exactly what the record granted, every admission
/// was covered by credit the record granted, and the node never admitted past the cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admissions_racing_a_redriven_renewal_never_see_credit_twice() {
    install_fixture();
    let faulty = Faulty::new();
    let store = started_over(&faulty).await;
    let a = Arc::new(node(&store).await);
    let cm = Arc::new(rates());
    let k = key("vk_bfleet_retry_admissions");
    a.open_fleet_leases(&cm, &k, NOW);

    faulty.arm(Fault::ApplyLoseReply);
    tick(&a, &cm).await;
    assert!(record_micros(&store).await > 0, "the store granted");
    assert_eq!(held_micros(&a), 0, "in doubt");

    let stop = Arc::new(AtomicBool::new(false));
    let admitted = Arc::new(AtomicU64::new(0));
    // The spenders race the TICK, not each other: a gadget settles after its admission, so two
    // admissions on one node in flight together may both pass on one unit of credit (the
    // settle-only overshoot every count cap has). One unit of work at a time keeps that out of
    // what this case judges.
    let serial = Arc::new(Mutex::new(()));
    let mut spenders = Vec::new();
    for _ in 0..3 {
        let (a, cm, k) = (a.clone(), cm.clone(), k.clone());
        let (stop, admitted, serial) = (stop.clone(), admitted.clone(), serial.clone());
        spenders.push(tokio::task::spawn_blocking(move || {
            while !stop.load(AtomicOrdering::Acquire) {
                let worked = {
                    let _one = lock(&serial);
                    work_held(&a, &cm, &k)
                };
                if worked {
                    admitted.fetch_add(1, AtomicOrdering::AcqRel);
                }
                std::thread::sleep(Duration::from_micros(200));
            }
        }));
    }

    // The re-drive is held in flight at the store while the spenders run, then answered.
    faulty.arm(Fault::Hold);
    let release = async {
        faulty.entered.notified().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        faulty.release.notify_one();
    };
    let (_, ()) = tokio::join!(a.renew_fleet_grants(&cm, NOW), release);
    // The node keeps renewing while the spenders spend.
    for _ in 0..4 * CAP {
        tick(&a, &cm).await;
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    stop.store(true, AtomicOrdering::Release);
    for spender in spenders {
        spender.await.expect("a spender finishes");
    }

    let admitted = u128::from(admitted.load(AtomicOrdering::Acquire));
    let record = record_micros(&store).await;
    assert_eq!(
        held_micros(&a),
        record,
        "the node holds exactly what the record granted: no grant adopted twice, none planned \
         twice"
    );
    assert!(
        admitted.saturating_sub(1) * unit_micros() < record,
        "every admission was covered by credit the record granted: {admitted} admitted on \
         {record} micros"
    );
    assert!(
        admitted <= u128::from(CAP),
        "the node admitted {admitted} units of work past a cap of {CAP}"
    );
    assert!(
        record <= u128::from(CAP) * unit_micros(),
        "never past the cap"
    );
}

// --- (6) ported from money/B5b dc2716d678: in doubt for many ticks ------------------------------

/// PORTED from money/B5b dc2716d678 (`fleet_cap_named_units_cases.rs`, its fourth case), assertions
/// unchanged; only the fixture is this file's (its cap, its gadgets, its wrapper, `work_held`
/// without a time argument). The store applies a renewal and never answers: the tick is cancelled.
/// Then every send dies before the store for many ticks: each tick re-drives the ONE retained
/// attempt (same operation id, commit key and bytes), plans nothing new, adopts nothing, and the
/// node refuses work it holds no credit for. When the store answers again, its slot-row replay is
/// adopted once, and the cap is spent exactly.
#[tokio::test]
async fn a_store_in_doubt_for_many_ticks_plans_nothing_new_and_never_over_admits() {
    install_fixture();
    let cm = rates();
    let faulty = Faulty::new();
    let store = started_over(&faulty).await;
    let a = node(&store).await;
    let k = key("vk_bfleet_b5b_stalled");
    // FLEET-FIRST-LEASE: a fleet of CAP live nodes, so the first ask's per-node share is one unit:
    // after one unit of work on it the next tick has a renewal to send.
    a.fleet
        .roster_for_test(usize::try_from(CAP).expect("CAP fits a usize"));
    a.open_fleet_leases(&cm, &k, NOW);
    tick(&a, &cm).await;
    assert!(work_held(&a, &cm, &k), "one unit of work on a clean grant");
    let before = held_micros(&a);

    // The store applies the next renewal and never answers: the tick is cancelled.
    faulty.arm(Fault::ApplyNeverAnswer);
    let cancelled =
        tokio::time::timeout(Duration::from_millis(200), a.renew_fleet_grants(&cm, NOW)).await;
    assert!(cancelled.is_err(), "the tick never got its answer");
    let recorded = record_micros(&store).await;
    assert!(recorded > before, "the store applied the renewal");
    assert_eq!(faulty.generation(), 2);

    // Then every send dies before the store, for many ticks: well past any stall limit.
    const STALLED: usize = 24;
    for _ in 0..STALLED {
        faulty.arm(Fault::LoseBeforeWrite);
    }
    for _ in 0..STALLED {
        assert!(
            !work_held(&a, &cm, &k),
            "in doubt, the node spends only what it holds, and it has spent it: refused"
        );
        tick(&a, &cm).await;
    }
    let crossings = faulty.crossings();
    let attempts = faulty.attempts();
    assert_eq!(crossings.len(), 2 + STALLED);
    for (seen, carried) in crossings[2..].iter().zip(&attempts[2..]) {
        assert_eq!(*seen, Seen::NotReached);
        assert_eq!(
            *carried, attempts[1],
            "every tick re-drives the one retained attempt; no new renewal is planned"
        );
    }
    assert_eq!(faulty.generation(), 2);
    assert_eq!(record_micros(&store).await, recorded);
    assert_eq!(held_micros(&a), before, "nothing adopted while in doubt");

    // The store answers again: the replay is adopted once, and the cap is spent exactly.
    tick(&a, &cm).await;
    assert_eq!(faulty.crossings().len(), 3 + STALLED);
    assert_eq!(faulty.generation(), 2, "the replay applied nothing again");
    assert_eq!(held_micros(&a), recorded);
    let mut admitted = 1;
    for _ in 0..4 * CAP {
        tick(&a, &cm).await;
        if work_held(&a, &cm, &k) {
            admitted += 1;
        }
        assert_eq!(held_micros(&a), record_micros(&store).await);
    }
    assert_eq!(admitted, CAP);
}

// --- (R10-LEASE2) an idle return whose outcome is unknown ---------------------------------------

/// Group `fleet` capping `cap` requests a day.
fn requests_rates(cap: u64) -> CostBasis {
    let mut groups = BTreeMap::new();
    groups.insert(
        String::from("fleet"),
        GroupCfg {
            parent: None,
            enabled: true,
            limits: vec![LimitCfg {
                of: None,
                metric: LimitMetric::Requests,
                amount: cap,
                per: Some(LimitWindow::Day),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..Default::default()
        },
    );
    CostBasis::resolve_parts(None, 0, &groups)
}

/// The requests credit this node's lease holds.
fn held_requests(node: &GovState) -> u64 {
    node.fleet
        .leases()
        .get(&bucket())
        .map_or(0, |lease| lease.granted.requests)
}

/// Admissions on `node` until the first refusal, bounded by `most` (the lease opened in memory).
fn admit_until_refused(node: &GovState, cm: &CostBasis, key: &VirtualKey, most: u64) -> u64 {
    let mut admitted = 0;
    while admitted < most {
        node.open_fleet_leases(cm, key, NOW);
        if node.try_admit(cm, key, "", NOW).is_err() {
            break;
        }
        admitted += 1;
    }
    admitted
}

/// R10-LEASE2, 1A's BLOCKER 1: node A's idle return APPLIES at the store and its reply is lost
/// (the facade answers in doubt). Credit that may already be off the fleet record is never put
/// back on A's lease: A keeps only the one admission the return left it, and the two nodes'
/// admissions never pass the cap. RED before the fix: any failed return re-credited the lease, so
/// A held its whole share again while the record no longer counted it, and B was granted the same
/// room (the fleet over-admits by A's share less one). (`Fault::ApplyNeverAnswer` hangs the tick
/// itself, whose cancellation never re-credits; the lost reply is the answer that reached the
/// re-credit.)
#[tokio::test]
async fn an_idle_return_in_doubt_is_never_credited_back() {
    const ROOM: u64 = 20;
    let faulty = Faulty::new();
    let (sa, sb) = (started_over(&faulty).await, started_over(&faulty).await);
    let (a, b) = (node(&sa).await, node(&sb).await);
    a.fleet.roster_for_test(2);
    b.fleet.roster_for_test(2);
    let cm = requests_rates(ROOM);
    let (ka, kb) = (key("vk_bfleet_idle_doubt_a"), key("vk_bfleet_idle_doubt_b"));

    tick(&a, &cm).await;
    tick(&b, &cm).await;
    let share = held_requests(&a);
    assert_eq!(share, ROOM / 2, "A's first lease holds its share");
    assert_eq!(
        faulty.crossings().len(),
        2,
        "each node's first claim committed"
    );

    // A idles R ticks; its idle return is the next fleet commit, and its reply is lost.
    faulty.arm(Fault::ApplyLoseReply);
    for _ in 0..crate::governance::batch::ColdReadPolicy::default().refresh_ticks {
        tick(&a, &cm).await;
    }
    assert_eq!(
        faulty.crossings(),
        [Seen::Applied, Seen::Applied, Seen::Applied],
        "the idle return applied at the store"
    );
    assert_eq!(
        held_requests(&a),
        1,
        "a return that may have applied is never credited back: A keeps one admission"
    );

    let mut admitted = admit_until_refused(&a, &cm, &ka, ROOM);
    for _ in 0..6 {
        tick(&b, &cm).await;
        admitted += admit_until_refused(&b, &cm, &kb, ROOM);
    }
    assert!(
        admitted <= ROOM,
        "the two nodes never admit past the cap ({admitted} of {ROOM})"
    );
}
