// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RUN-ONCE-WIRE (ruling (f)): a run is billed exactly once on the host as production assembles it.
//! The pieces are the production ones, composed as `min3_boot` composes a generation and a seat:
//! the node's money book bound to MW's real writer over one store; the run sink the assembly
//! decides ([`super::run_usage_sink`], as `Shared::new`) installed on the generation's `StoreWork`
//! and on the seat's `KernelIntents` beside the real `DurableDecider`; recovery made ready by
//! [`crate::root::min3_boot::recovery_ready`]; the run work attached as at publication. Only the
//! plane is a test's: it states WORK_OPEN with a lifetime (an Interactions-shaped create) and then
//! RUN_USAGE for the run, as busbar-plane-llm's Interactions does. The payer stands for what the
//! request's admission decides (`AdmittedRequest::run_payer`).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_contract::caps::{CallId, OriginKind};
use busbar_contract::kinds::codes::KindCode;
use busbar_contract::records::VirtualKey;
use busbar_contract::services::Caller;
use busbar_contract::Count;
use busbar_kernel::channels::signals::SignalRegistry;
use busbar_kernel::channels::SessionSignals;
use busbar_kernel::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use busbar_kernel::cost::CostBasis;
use busbar_kernel::governance::batch::final_flush::commit::MoneyWriter;
use busbar_kernel::governance::batch::final_flush::FlushPass;
use busbar_kernel::governance::batch::run_tail::{
    self, RunBinding, RunId, RunMark, RunReceipt, RunStats, RunTail, UnreadReason,
};
use busbar_kernel::governance::batch::{bucket_totals, metering_totals};
use busbar_kernel::governance::{budget_window, metering_bucket, GovState};
use busbar_kernel::host_services::{
    InvocationContext, KernelServices, NativeInvocationAdmission, Nest, NestDone, NestRoute,
    ServingGeneration,
};
use busbar_kernel::host_units::UnitRecord;
use busbar_kernel::host_work::{parse_reference, RecoveryBinding, WorkBounds};
use busbar_kernel::persistence::facade::CoreStore;
use busbar_kernel::plane_driver::port::Unit;
use busbar_kernel::plane_driver::port_admission::{AdmittedUnit, Pending};
use busbar_kernel::plane_driver::port_intents::{
    DurableDecider, DurableWork, IntentHost, KernelIntents, Namespace, Resolver, RunCaller,
    RunOpen, RunStated, RunStatement, WorkIntent, WorkOutcome,
};
use busbar_kernel::plane_driver::port_money::PortMoney;
use busbar_kernel::plane_driver::port_serve::{run_session, Drive};
use busbar_kernel::plane_driver::port_session::{Calls, Effects, UsageItem};
use busbar_kernel::plane_driver::port_work::{Binder, StoreWork};
use busbar_kernel::plane_driver::request_admission::{RequestAllocation, RequestRoutes};
use busbar_kernel::plane_driver::{CoreAudit, EndPost, FeeRefund, PlaneMoney};
use busbar_kernel::plugin_records::StoreRecords;
use busbar_kernel::push::StorePushQueue;
use busbar_kernel::refusal::CoreRefusals;
use busbar_kernel::registry::Generation;
use busbar_kernel::teller::{Ended, UnitCtx};
use busbar_kernel_ledger::cost::{EntryId, RawRateEra, ENTRY_ID_LEN};
use busbar_plugin_abi::fail::refused::R_UNSUPPORTED;
use busbar_plugin_abi::plane::{WorkAns, P_WORK, SRC_REPORTED, WORK_FIND, WORK_LIVE, WORK_OPEN};
use busbar_plugin_abi::records::{tag, Records, Reply, Writer};
use busbar_ports::plane::{PlaneIn, PlaneOut, TargetIn};
use busbar_ports::PortError;

use super::{run_usage_sink, TailBook};
use crate::root::store_double::NativeFaults;

const INSTANCE: &str = "widgets";
const BUCKET: &str = "group:widgets@day";
const LANE: &str = "widgets/runs";
const MEMBER: &str = "alice";
/// The class a run's final states, and how many: ONE statement's money is this count, exactly.
const CLASS: &str = "widgets";
const STATED: u64 = 3;
/// The pricing entry of the rate card in force ([`Priced`]).
const ENTRY: EntryId = EntryId([7; ENTRY_ID_LEN]);

/// The rate card in force: an era with its entry identity (a priced run, rule 6).
struct Priced;

impl busbar_kernel::rate_apply::RateEpoch for Priced {
    fn era_at(&self, _at_ms: u64) -> RawRateEra {
        RawRateEra::entry(0, ENTRY)
    }

    fn effective_from_at(&self, _at_ms: u64) -> u64 {
        0
    }
}

static PRICED: Priced = Priced;

fn priced() {
    let rows = busbar_kernel::preflight::root_rows();
    busbar_kernel::preflight::publish_root_rows(busbar_kernel::preflight::RootInstall {
        rate_epoch: Some(&PRICED),
        ..rows
    });
}

/// Every subject's recovery binding (standing granted).
fn standing() -> Arc<Binder> {
    Arc::new(
        |subject: &str, _now_s: u64| -> Result<RecoveryBinding, &'static str> {
            Ok(RecoveryBinding {
                principal: subject.to_owned(),
                generation: "g1".into(),
                created_at: 7,
                expires_at: None,
            })
        },
    )
}

/// Alice's identity records (a verified subject).
fn alice() -> Vec<u8> {
    let mut identity = Reply::new();
    identity
        .put_text(tag::ID_SUBJECT, MEMBER)
        .expect("a subject identity");
    identity.as_bytes().to_vec()
}

/// What the create's admission decides as its payer (ruling (b)): the admitted chain's bucket with its
/// window kind, the lane, the member and its group, the metering provider.
fn payer() -> RunBinding {
    RunBinding::new(vec![BUCKET.into()], LANE, MEMBER)
        .and_then(|binding| binding.billed("widgets", INSTANCE, vec!["day".into()]))
        .expect("a payer")
}

/// A money book bound to MW's real writer as node `node_id`, over `core`.
async fn bound_book(core: &Arc<CoreStore>, node_id: u64) -> Arc<TailBook> {
    let latch = super::new_latch();
    let writer = MoneyWriter::open(Arc::clone(core), node_id, Arc::clone(&latch))
        .await
        .expect("a fresh money node");
    let book = Arc::new(TailBook::default());
    book.bind(writer, latch).expect("bound once");
    book
}

/// One generation and one seat of the instance `widgets`, composed as `min3_boot` composes them.
struct Host {
    book: Arc<TailBook>,
    work: Arc<StoreWork>,
    intents: KernelIntents<StoreRecords>,
}

async fn host(core: &Arc<CoreStore>, book: Arc<TailBook>) -> Host {
    host_bounded(core, book, WorkBounds::DEFAULT).await
}

/// [`host`] whose instances hold at most `bounds` (`max_live`: the live-run bound).
async fn host_bounded(core: &Arc<CoreStore>, book: Arc<TailBook>, bounds: WorkBounds) -> Host {
    // `Shared::new`: the generation's custody, with the run sink the assembly decides.
    let runs = run_usage_sink(&book);
    let work = Arc::new(
        StoreWork::new(
            Arc::clone(core),
            standing(),
            Arc::new(busbar_kernel::store::now_ms),
        )
        .with_bounds(bounds)
        .with_runs(Arc::clone(&runs)),
    );
    // The recovery scheduler runs (`min3_candidate`): ready only where the sink bills runs.
    crate::root::min3_boot::recovery_ready(&work, true);
    // Publication (`attach_run_work`), where the node carries money.
    if book.attached() {
        let gov = GovState::new_with_core(Arc::clone(core), None, None)
            .await
            .expect("governance over the store");
        book.publish_runs(Arc::clone(&work), Arc::new(gov));
    }
    // The seat (`open_seat`): the production decider over the generation's custody, the same sink.
    let intents = KernelIntents::new(
        Arc::new(StoreRecords::new(Arc::clone(core))),
        Arc::new(StorePushQueue::new(
            Arc::clone(core),
            Arc::new(busbar_kernel::retry::Policy::default()),
        )),
        SignalRegistry::new() as Arc<dyn SessionSignals>,
        Namespace {
            plugin: "plane-widgets".into(),
            name: INSTANCE.into(),
            instance: 7,
            slot: 0,
        },
    )
    .with_work(Arc::new(DurableDecider::new(
        Arc::clone(&work) as Arc<dyn DurableWork>,
        Box::new(|target: &str| target.starts_with("/runs/")),
    )))
    .with_run_usage(runs);
    Host {
        book,
        work,
        intents,
    }
}

impl Host {
    /// The plane's create: WORK_OPEN of `/runs/1` stating a lifetime, while the node's money ticks.
    async fn create(&self, identity: &[u8]) -> WorkOutcome<'static> {
        let intent = WorkIntent {
            op: WORK_OPEN,
            target: Some("/runs/1"),
            reference: None,
            identity,
        };
        let open = RunOpen {
            lifetime_s: 3_600,
            payer: payer(),
            deadline: Some(std::time::Instant::now() + Duration::from_secs(10)),
        };
        let create = self.intents.open_run(&intent, open);
        let ticks = async {
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(25)).await;
                self.tick().await;
            }
        };
        let (outcome, ()) = tokio::join!(create, ticks);
        WorkOutcome {
            status: outcome.status,
            state: outcome.state,
            reference: Cow::Owned(outcome.reference.into_owned()),
            target: Cow::Owned(outcome.target.into_owned()),
        }
    }

    /// The plane's RUN_USAGE for `run`: [`STATED`] [`CLASS`], stated by the creator.
    async fn state(&self, run: &str, identity: &[u8]) -> RunStated {
        let rows = [UsageItem {
            class: CLASS.into(),
            amount: STATED,
            scale: 0,
            source: SRC_REPORTED,
        }];
        let statement = RunStatement {
            run,
            evidence: [9; 32],
            rows: &rows,
            caller: RunCaller::Principal(identity),
        };
        self.intents.run_usage(&statement).await
    }

    /// One money tick of the node (a bound book commits; an unbound one has nothing to do).
    async fn tick(&self) {
        let pass = self.book.commit().await;
        assert!(matches!(pass, FlushPass::Applied), "{pass:?}");
    }

    /// Ticks until `done` holds of the run book's counters (the binding read beside the tick takes a tick to
    /// answer), at most 40.
    async fn ticks_until(&self, done: impl Fn(&RunStats) -> bool) -> RunStats {
        for _ in 0..40 {
            self.tick().await;
            let stats = self.stats().await;
            if done(&stats) {
                return stats;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        self.stats().await
    }

    async fn stats(&self) -> RunStats {
        self.book
            .bound
            .get()
            .expect("bound")
            .writer
            .lock()
            .await
            .runs
            .stats()
    }
}

/// THE ONE READER: the run's receipt row as the store holds it (`None`: no receipt).
async fn receipt(core: &Arc<CoreStore>, run: &str) -> Option<RunReceipt> {
    let reference = parse_reference(run.as_bytes()).expect("a work reference");
    let run = RunId::new(INSTANCE, reference).expect("a run id");
    let probe = run_tail::RunEntry::Close(RunTail::closed(run, UnreadReason::Expired, [0; 32], 0));
    let seen = run_tail::read_runs(core, &[probe])
        .await
        .expect("the run rows read");
    seen.into_iter()
        .next()
        .flatten()
        .map(|bytes| RunReceipt::decode(&bytes).expect("a canonical receipt"))
}

/// A stored count, exact, in micro-units (as `differential_tick_bill_tests` reads it).
fn exact(raw: i128, scale: u32) -> i128 {
    Count::from_stored(raw, scale)
        .expect("a stored count decodes")
        .micros()
}

/// THE ONE READER on the money (ruling (f), designer 1A on RUN-ONCE-WIRE): what `payer` holds, read as
/// `differential_tick_bill_tests` reads a bill, through `bucket_totals` (every bucket of the payer's chain,
/// in its window at the statement) and `metering_totals` (the statement's UTC day). The final was stated
/// between `stated_s.0` and `stated_s.1` (wall seconds; a window or day that turned between them is read
/// too, so the sum is exact). It must be exactly ONE statement's money, [`STATED`] [`CLASS`], never twice
/// and never none:
/// - every chain bucket: the plain row's binding lane and the dated row's cohort lane of it each hold it;
/// - the member's metering row on the binding's lane, provider and group, at the rate card's pricing
///   version ([`ENTRY`], priced from 0), holds it, no selected-session pricing;
/// - `alone`: nothing but the run was ever charged on this store, so every other count reads 0 (no
///   request, no fee base, no other class, no other metering row).
async fn assert_one_statement(
    core: &Arc<CoreStore>,
    payer: &RunBinding,
    stated_s: (u64, u64),
    alone: bool,
) {
    let one = Count::from_integer(i128::from(STATED))
        .expect("a count")
        .micros();
    assert!(!payer.chain().is_empty(), "a payer names its buckets");
    for (bucket, period) in payer.chain().iter().zip(payer.periods()) {
        let windows: BTreeSet<u64> = [stated_s.0, stated_s.1]
            .into_iter()
            .map(|at| budget_window(period, at))
            .collect();
        let (mut plain, mut dated, mut whole) = (0i128, 0i128, 0u64);
        for window in windows {
            let totals = bucket_totals(core, bucket, window)
                .await
                .expect("the bucket-window reads");
            assert!(
                totals.deficits.is_empty(),
                "{bucket}@{window} reads no total below zero: {:?}",
                totals.deficits
            );
            whole += totals.plain.requests + totals.plain.billable_requests;
            for lane in &totals.plain.lanes {
                for (unit, raw) in &lane.usage_units {
                    let n = exact(*raw, lane.scale);
                    if n == 0 {
                        continue;
                    }
                    if unit == CLASS {
                        assert_eq!(
                            lane.lane,
                            payer.lane(),
                            "{bucket}@{window}: the run's usage is on its binding's lane only"
                        );
                        plain += n;
                    } else {
                        assert!(
                            !alone,
                            "{bucket}@{window}: no other class is charged ({}/{unit} = {n})",
                            lane.lane
                        );
                    }
                }
            }
            for lane in &totals.dated.lanes {
                for (unit, raw) in &lane.usage_units {
                    let n = exact(*raw, lane.scale);
                    if n == 0 {
                        continue;
                    }
                    if unit == CLASS {
                        assert!(
                            lane.lane != payer.lane() && lane.lane.ends_with(payer.lane()),
                            "{bucket}@{window}: the run's dated usage is on a cohort lane of its binding's lane, \
                             not {}",
                            lane.lane
                        );
                        dated += n;
                    } else {
                        assert!(
                            !alone,
                            "{bucket}@{window}: no other dated class is charged ({}/{unit} = {n})",
                            lane.lane
                        );
                    }
                }
            }
        }
        assert_eq!(
            plain, one,
            "{bucket}: the budget cell holds ONE statement's {CLASS} (micro-units)"
        );
        assert_eq!(
            dated, one,
            "{bucket}: the dated cohort holds ONE statement's {CLASS} (micro-units)"
        );
        if alone {
            assert_eq!(whole, 0, "{bucket}: a run's final moves no request");
        }
    }
    let days: BTreeSet<u64> = [stated_s.0, stated_s.1]
        .into_iter()
        .map(metering_bucket)
        .collect();
    let version = ENTRY.metering_version();
    let mut metered = 0i128;
    for day in days {
        let rows = metering_totals(core, day)
            .await
            .expect("the day's metering reads");
        for row in rows {
            let n: i128 = row
                .usage_units
                .iter()
                .filter(|(unit, _)| unit.as_str() == CLASS)
                .map(|(_, raw)| exact(*raw, row.scale))
                .sum();
            if alone {
                assert!(
                    n != 0
                        && row.requests == 0
                        && row.billable_requests == 0
                        && row.usage_units.len() == 1,
                    "the run's metering row is the only one, with no request: {row:?}"
                );
            }
            if n == 0 {
                continue;
            }
            assert_eq!(
                (
                    row.key_id.as_str(),
                    row.lane.as_str(),
                    row.provider.as_str(),
                    row.key_group_at_use.as_str(),
                    row.pricing_version.as_str(),
                    row.priced_from_ms,
                    row.pricing.is_none(),
                ),
                (
                    payer.member(),
                    payer.lane(),
                    payer.provider(),
                    payer.group(),
                    version.as_str(),
                    0,
                    true,
                ),
                "the run's usage is metered under its payer at the rate card's version: {row:?}"
            );
            metered += n;
        }
    }
    assert_eq!(
        metered, one,
        "the metering row holds ONE statement's {CLASS} (micro-units)"
    );
}

/// RED (f) 1: a production-assembled host bills one Interactions-shaped run exactly once: WORK_OPEN (the run
/// opened, its binding pushed with its live charge, recorded before the create answers), RUN_USAGE (one push),
/// a tick, then the one reader finds ONE billed receipt, and reads ONE statement's money on the payer (the budget
/// cell and the metering row, exact).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_production_host_bills_one_run_exactly_once() {
    priced();
    let faults = NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let host = host(&core, bound_book(&core, 9_501).await).await;
    let identity = alice();
    let created = host.create(&identity).await;
    assert_eq!(
        created.status, 0,
        "the create is recorded (binding and work row) and answers its reference"
    );
    let run = created.reference.into_owned();
    let stated = busbar_kernel::store::now();
    assert_eq!(
        host.state(&run, &identity).await,
        RunStated::Stated,
        "the creator's final is taken by the run sink"
    );
    let stats = host.ticks_until(|stats| stats.billed == 1).await;
    assert_eq!(stats.billed, 1, "the run is billed by the tick: {stats:?}");
    assert_eq!(stats.refused + stats.unbound, 0, "{stats:?}");
    let held = receipt(&core, &run).await.expect("the run's receipt");
    assert_eq!(held.mark, RunMark::Billed, "one billed receipt");
    assert_one_statement(&core, &payer(), (stated, busbar_kernel::store::now()), true).await;
}

/// RED (f) 2: the plane states the same final again after its reply was lost: still ONE bill (the receipt
/// decides: already applied); the one reader reads ONE statement's money, not two.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restated_final_after_a_lost_reply_bills_once() {
    priced();
    let faults = NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let host = host(&core, bound_book(&core, 9_502).await).await;
    let identity = alice();
    let created = host.create(&identity).await;
    assert_eq!(created.status, 0, "the create is recorded");
    let run = created.reference.into_owned();
    let stated = busbar_kernel::store::now();
    assert_eq!(host.state(&run, &identity).await, RunStated::Stated);
    let first = host.ticks_until(|stats| stats.billed == 1).await;
    assert_eq!(first.billed, 1, "{first:?}");
    // The reply was lost: the plane states the final again.
    assert_eq!(host.state(&run, &identity).await, RunStated::Stated);
    let again = host.ticks_until(|stats| stats.already_applied >= 1).await;
    assert_eq!(
        again.billed, 1,
        "the restated final bills nothing: {again:?}"
    );
    assert_eq!(again.already_applied, 1, "it met its receipt: {again:?}");
    assert_eq!(
        receipt(&core, &run).await.map(|held| held.mark),
        Some(RunMark::Billed)
    );
    assert_one_statement(&core, &payer(), (stated, busbar_kernel::store::now()), true).await;
}

/// RED (f) 3: the node crashes after the tick that committed the run's binding (and its work row); the final
/// is stated after the restart, to a new process over the same store: ONE bill, its binding read back; the one
/// reader reads ONE statement's money.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_final_stated_after_a_crash_past_the_binding_bills_once() {
    priced();
    let faults = NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let identity = alice();
    let run = {
        let before = host(&core, bound_book(&core, 9_503).await).await;
        let created = before.create(&identity).await;
        assert_eq!(created.status, 0, "the create is recorded");
        created.reference.into_owned()
        // The process ends here: its book, its custody and its seat are gone.
    };
    let after = host(&core, bound_book(&core, 9_504).await).await;
    let stated = busbar_kernel::store::now();
    assert_eq!(
        after.state(&run, &identity).await,
        RunStated::Stated,
        "the restarted node takes the creator's final"
    );
    let stats = after.ticks_until(|stats| stats.billed == 1).await;
    assert_eq!(
        stats.billed, 1,
        "billed once to the binding read back: {stats:?}"
    );
    assert_eq!(stats.unbound + stats.refused, 0, "{stats:?}");
    assert_eq!(
        receipt(&core, &run).await.map(|held| held.mark),
        Some(RunMark::Billed)
    );
    assert_one_statement(&core, &payer(), (stated, busbar_kernel::store::now()), true).await;
}

/// RED (f) 4 (ruling (a), (e)): a node whose money book is not bound assembles the refusing sink: recovery
/// stays not ready, so WORK_OPEN answers `R_UNSUPPORTED` and nothing is dispatched (no run row is ever
/// written); its RUN_USAGE is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_no_sink_work_open_is_unsupported_and_nothing_is_dispatched() {
    let faults = NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let host = host(&core, Arc::new(TailBook::default())).await;
    let identity = alice();
    let created = host.create(&identity).await;
    assert_eq!(
        created.status, R_UNSUPPORTED,
        "no run sink: the run's create is refused fail-closed"
    );
    let open = WorkIntent {
        op: WORK_OPEN,
        target: Some("/runs/2"),
        reference: None,
        identity: &identity,
    };
    let plain = host.intents.work(&open).await;
    assert_eq!(
        plain.status, R_UNSUPPORTED,
        "recovery is not ready: no WORK is opened at all"
    );
    let flush = host.work.flush_runs(&|_: &str, _: &[u8; 16]| true).await;
    assert_eq!(flush.written, 0, "no run row exists to dispatch on");
    assert_eq!(
        host.state("AAAAAAAAAAAAAAAAAAAAAA", &identity).await,
        RunStated::Refused
    );
}

// ---------------------------------------------------------------------------------------------------------------
// THE PRODUCTION REQUEST PATH (designer 1A on ruling (f)): the run is opened by a plane's WORK_OPEN answered
// through the production `Resolver::works` arm of a request whose money a REAL pending admission admitted, so its
// payer is `AdmittedRequest::run_payer`'s (never one built by the test). The session is the production one
// (`port_serve::run_session` over the `Pending`): the WORK_OPEN is a write, held by the admission screen until the
// unit's money is admitted, then resolved with the admission in hand. A run the production path refuses
// (`R_UNSUPPORTED`: no admission, no chain, no payer) goes red here.

/// The admitted key and its group: the group carries one daily requests limit, so the admission charges a chain.
const KEY: &str = "vk_runs";
const GROUP: &str = "widgets";
/// The create's unit.
const UNIT: u64 = 9_505;

struct NoChildren;
impl NestRoute for NoChildren {
    fn nest(&self, _: InvocationContext, _: Nest, _: NestDone) {
        panic!("a run's create nests no child")
    }
}

/// The unit's end posts nowhere: the run's money is what the one reader reads.
struct Quiet;
impl EndPost for Quiet {
    fn post(&self, _: &UnitCtx, _: Ended) {}
}

/// One request of the instance as the native path holds it before its session: registered under the key, its
/// walk not resolved, its money not asked. Its monetary callback is the listener's ordinary commit (`port_mount`):
/// the real admission of the real `PlaneMoney` over a real `GovState`, its rollback, its unit.
struct Request {
    pending: Pending,
    _lease: NativeInvocationAdmission,
}

async fn pending_request(core: &Arc<CoreStore>) -> Request {
    let services = Arc::new(KernelServices::new());
    let caller = Caller::for_test(Arc::from(INSTANCE), KindCode::Plane);
    let lease = services
        .admit_native_invocation(&caller)
        .expect("the plane's invocations are admitted");
    let key = Arc::new(VirtualKey {
        id: KEY.into(),
        generation_hash: format!("h:{KEY}"),
        name: KEY.into(),
        enabled: true,
        group: Some(GROUP.into()),
        revision: 1,
        ..Default::default()
    });
    assert!(services.units().pre_admitted_for(
        UNIT,
        &caller,
        UnitRecord {
            principal: Some(key),
            depth: 0,
            delegate: None,
        }
    ));
    let context = InvocationContext::new(
        Arc::new(ServingGeneration::new(services, Arc::new(NoChildren))),
        caller,
        UNIT,
    )
    .expect("the request's invocation");
    let groups = BTreeMap::from([(
        GROUP.to_string(),
        GroupCfg {
            enabled: true,
            limits: vec![LimitCfg {
                of: None,
                metric: LimitMetric::Requests,
                amount: 1_000,
                per: Some(LimitWindow::Day),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..Default::default()
        },
    )]);
    let allocation = RequestAllocation::new(
        context,
        Arc::new(CostBasis::resolve_parts(None, 0, &groups)),
        busbar_kernel::store::now(),
    )
    .expect("the request is allocated");
    let gov = Arc::new(
        GovState::new_with_core(Arc::clone(core), None, None)
            .await
            .expect("governance over the store"),
    );
    let money = Arc::new(PlaneMoney::new(gov, Arc::new(Quiet)));
    let classes: Arc<[String]> = Arc::from(vec![CLASS.to_string()]);
    let pending = Pending::new(
        allocation,
        Arc::new(RequestRoutes::new(INSTANCE, None, None, None).expect("the seat's routes")),
        None,
        move |receipt| {
            let request = money
                .admit_existing(
                    receipt
                        .begin()
                        .expect("the walk's receipt begins its commit"),
                    Arc::clone(&classes),
                    FeeRefund::CallerStatus,
                )
                .expect("the request's money is admitted");
            let rollback = money
                .admission_rollback(&request)
                .expect("the admission's rollback is armed");
            let unit = Unit {
                ctx: UnitCtx {
                    call: CallId::UNBOUND,
                    key: request.unit(),
                    origin: OriginKind::Client,
                    session: None,
                    generation: Generation::FIRST,
                    admin_listener: false,
                    kernel_verb_only: false,
                },
                money: PortMoney::new(money.clone(), classes, Arc::new(CoreAudit)),
                journal: None,
            };
            Ok(AdmittedUnit::ordinary(request, unit, rollback).expect("the unit is admitted"))
        },
    );
    Request {
        pending,
        _lease: lease,
    }
}

/// The session's effects on the native path: its pending admission and its invocation.
struct Admitting<'a> {
    pending: &'a Pending,
}

impl Effects for Admitting<'_> {
    fn admission(&self) -> Option<&Pending> {
        Some(self.pending)
    }
    fn invocation(&self) -> Option<&InvocationContext> {
        Some(self.pending.context())
    }
    fn emit(&self, _: u64, _: &[u8]) {}
}

/// The plane's create (Interactions-shaped): its request answer is a WORK_OPEN of `/runs/1` stating a lifetime;
/// core's WORK_ANS is kept (its status and the run's reference) and answered 202. `forwards`: answered with a
/// FORWARD instead (the paid create's walk), which core never drives to the far end here (no member walk).
#[derive(Default)]
struct Creates {
    answered: Mutex<Option<(u32, String)>>,
    forwards: bool,
    /// The plane fails its answer to the WORK_ANS (a session core ends before any walk, nothing dialled).
    fails: bool,
}

impl Creates {
    /// What core answered the WORK_OPEN: (status, the run's reference).
    fn answered(&self) -> (u32, String) {
        self.answered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .expect("core answered the WORK_OPEN")
    }
}

impl Calls for Creates {
    type Session = ();

    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        sink(PlaneOut::Work {
            check: 1,
            op: WORK_OPEN,
            target: Some("/runs/1"),
            reference: None,
            lifetime_s: Some(3_600),
        });
        Ok(())
    }

    fn piece(
        &self,
        _: &mut (),
        _: u32,
        _: u32,
        flags: u32,
        bytes: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        if flags != P_WORK {
            return Ok(());
        }
        let (answer, tail) = Records::new(bytes)
            .next()
            .expect("one WORK_ANS")
            .expect("a well-formed record")
            .pod_tail::<WorkAns>()
            .expect("a WORK_ANS");
        let reference = Records::new(tail)
            .filter_map(Result::ok)
            .find(|rec| rec.tag == busbar_plugin_abi::plane::tag::WK_REF)
            .and_then(|rec| rec.text().ok().map(str::to_owned))
            .unwrap_or_default();
        let status = answer.status;
        *self
            .answered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((status, reference));
        if self.fails {
            return Err(PortError::Failed {
                code: busbar_plugin_abi::fail::failed::F_INTERNAL,
                text: "the plane failed after its run was opened".into(),
                retry_after_s: None,
                backend_status: None,
                error: None,
            });
        }
        if self.forwards {
            sink(PlaneOut::Forward { stream: false });
        } else {
            sink(PlaneOut::Respond { status: 202 });
            sink(PlaneOut::End);
        }
        Ok(())
    }

    fn rewrite(
        &self,
        _: &mut (),
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        unreachable!("a run's create rewrites nothing")
    }

    fn end(&self, _: (), _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        Ok(())
    }

    fn probe(&self, _: &TargetIn<'_>, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        unreachable!("a run's create probes nothing")
    }

    fn render(
        &self,
        _: &PlaneIn<'_>,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        unreachable!("a run's create renders nothing")
    }

    fn upstream(
        &self,
        _: &mut (),
        _: &TargetIn<'_>,
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        unreachable!("a run's create forwards nothing")
    }
}

/// RED (f) 5 (designer 1A on ruling (f)): a run opened through the PRODUCTION request path, its payer decided
/// by the request's real admission: the plane's WORK_OPEN stating a lifetime is answered by `Resolver::works`
/// with the run opened (never `R_UNSUPPORTED`), its binding the admission's `run_payer`; then RUN_USAGE, a tick,
/// and the one reader reads ONE statement's money on that payer's buckets and metering row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_opened_through_a_real_admission_bills_one_statement_to_its_admitted_payer() {
    priced();
    let faults = NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let host = host(&core, bound_book(&core, 9_505).await).await;
    let identity = alice();
    let admitted = pending_request(&core).await;
    let plane = Creates::default();
    let resolver = Resolver::new(&host.intents, None)
        .with_principal(MEMBER, &identity)
        .with_admission(Some(&admitted.pending))
        .with_deadline(Some(std::time::Instant::now() + Duration::from_secs(10)));
    let refusals = CoreRefusals::new();
    let effects = Admitting {
        pending: &admitted.pending,
    };
    let request = PlaneIn {
        route: 1,
        flags: 0,
        auth: 1,
        method: "POST",
        path: "/runs",
        query: "",
        headers: &[],
        identity: &[],
        request_id: UNIT,
        carrier: 0,
        work: "",
        ticket_record: &[],
    };
    let drive: Drive<'_> = Drive {
        resolver: &resolver,
        members: None,
        send: None,
        protocol: "",
        refusals: &refusals,
        effects: &effects,
        books: &admitted.pending,
        carrier: None,
    };
    // The create waits (its deadline) for its binding and its work row: the node's money ticks meanwhile.
    let session = run_session(&plane, &request, b"", drive);
    let ticks = async {
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            host.tick().await;
        }
    };
    let (ran, ()) = tokio::join!(session, ticks);
    assert!(
        ran.is_ok(),
        "the create's session ends answered: {:?}",
        ran.err()
    );
    let (status, run) = plane.answered();
    assert_eq!(
        status, 0,
        "a run opened on an admitted request is opened, never refused (R_UNSUPPORTED is {R_UNSUPPORTED})"
    );
    assert!(!run.is_empty(), "the create answers its run's reference");
    let payer = admitted
        .pending
        .admitted()
        .expect("the request's money was admitted")
        .request
        .run_payer()
        .expect("the admission decides the run's payer");
    assert_eq!(
        (payer.member(), payer.group()),
        (KEY, GROUP),
        "whoever opened the run pays: the admitted key and its group"
    );
    let stated = busbar_kernel::store::now();
    assert_eq!(
        host.state(&run, &identity).await,
        RunStated::Stated,
        "the creator's final is taken by the run sink"
    );
    let stats = host.ticks_until(|stats| stats.billed == 1).await;
    assert_eq!(stats.billed, 1, "the run is billed by the tick: {stats:?}");
    assert_eq!(stats.refused + stats.unbound, 0, "{stats:?}");
    assert_eq!(
        receipt(&core, &run).await.map(|held| held.mark),
        Some(RunMark::Billed)
    );
    // The create's own admission (its request) may sit on the same cell: only the run's money is compared.
    assert_one_statement(&core, &payer, (stated, busbar_kernel::store::now()), false).await;
}

/// RED GEMLEAK (engine-green 07:05): a run whose create never reached the far end is closed at once, with no
/// usage. The create's WORK_OPEN is admitted through the production request path (as (f) 5: the run opened, its
/// binding the admission's payer, its work row written), then its walk is never dialled: the plane FORWARDs and
/// core drives no member (as a walk every member of which is declined unsent, or a FORWARD core refuses). Nothing
/// was dispatched, so nothing can ever finish at the provider: the run must not stay live to its ceiling holding
/// its live-run slot, its binding and a recovery poll. By the next money ticks it is closed ONCE (its receipt
/// written, no money moved) and its work no longer live.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_whose_create_never_reached_the_far_end_is_closed_with_no_usage_by_the_next_ticks() {
    never_dialled_run_is_closed_unsent(
        Creates {
            forwards: true,
            ..Creates::default()
        },
        9_506,
    )
    .await;
}

/// RED GEMLEAK (doctor read): a session CORE ENDS before any dial (here its plane fails its answer to the
/// WORK_ANS: no FORWARD walked, nothing dialled) closes the run it opened exactly as an unserved walk does:
/// "not served" is every end but a served one, and nothing reached the far end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_whose_session_core_ended_before_any_dial_is_closed_unsent() {
    never_dialled_run_is_closed_unsent(
        Creates {
            fails: true,
            ..Creates::default()
        },
        9_507,
    )
    .await;
}

/// The create `plane` states is admitted on the production path (max_live 1, money node `node`); its session
/// then ends with nothing dialled. By the next ticks its run is closed unread (unsent), its work no longer live,
/// nothing refused, and a later create is admitted.
async fn never_dialled_run_is_closed_unsent(plane: Creates, node: u64) {
    priced();
    let faults = NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults.clone()).await;
    // ONE live run per instance: a run held to its ceiling refuses every later create.
    let one_live = WorkBounds {
        max_live: 1,
        ..WorkBounds::DEFAULT
    };
    let host = host_bounded(&core, bound_book(&core, node).await, one_live).await;
    let identity = alice();
    let admitted = pending_request(&core).await;
    let resolver = Resolver::new(&host.intents, None)
        .with_principal(MEMBER, &identity)
        .with_admission(Some(&admitted.pending))
        .with_deadline(Some(std::time::Instant::now() + Duration::from_secs(10)));
    let refusals = CoreRefusals::new();
    let effects = Admitting {
        pending: &admitted.pending,
    };
    let request = PlaneIn {
        route: 1,
        flags: 0,
        auth: 1,
        method: "POST",
        path: "/runs",
        query: "",
        headers: &[],
        identity: &[],
        request_id: UNIT,
        carrier: 0,
        work: "",
        ticket_record: &[],
    };
    let drive: Drive<'_> = Drive {
        resolver: &resolver,
        members: None,
        send: None,
        protocol: "",
        refusals: &refusals,
        effects: &effects,
        books: &admitted.pending,
        carrier: None,
    };
    let session = run_session(&plane, &request, b"", drive);
    let ticks = async {
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            host.tick().await;
        }
    };
    let (ran, ()) = tokio::join!(session, ticks);
    assert!(
        ran.is_err(),
        "the session ends unserved: the far end is never dialled"
    );
    let (status, run) = plane.answered();
    assert_eq!(
        status, 0,
        "the create's WORK_OPEN was admitted: its run is opened (R_UNSUPPORTED is {R_UNSUPPORTED})"
    );
    assert!(
        !run.is_empty(),
        "the create was answered its run's reference"
    );
    let find = WorkIntent {
        op: WORK_FIND,
        target: None,
        reference: Some(&run),
        identity: &identity,
    };
    let mut closed = None;
    let mut live = true;
    for _ in 0..40 {
        host.tick().await;
        closed = receipt(&core, &run).await;
        let found = host.intents.work(&find).await;
        live = found.status == 0 && found.state == WORK_LIVE;
        if closed.is_some() && !live {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        closed.is_some(),
        "a run never dispatched is closed once by the next money ticks (its receipt written), not left live to its \
         ceiling"
    );
    assert!(
        !live,
        "a run never dispatched releases its work (settled): its live-run slot and recovery poll are not held to \
         its ceiling"
    );
    assert_eq!(
        closed.map(|held| held.mark),
        Some(RunMark::Unread(UnreadReason::Unsent)),
        "a run never dispatched is closed unread, reason unsent (never billed, never expired)"
    );
    let stats = host.stats().await;
    assert_eq!(
        stats.refused + stats.unbound + stats.late + stats.unwritable,
        0,
        "the close is taken, never refused: {stats:?}"
    );
    // Its live-run slot is released: at max_live 1, the next create is admitted (never R_RATE_LIMITED).
    let next = host.create(&identity).await;
    assert_eq!(
        (next.status, next.state),
        (0, WORK_LIVE),
        "a later create at max_live is admitted once the unsent run is closed"
    );
}
