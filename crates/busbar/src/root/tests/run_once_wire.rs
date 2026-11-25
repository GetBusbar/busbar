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
use std::sync::Arc;
use std::time::Duration;

use busbar_kernel::channels::signals::SignalRegistry;
use busbar_kernel::channels::SessionSignals;
use busbar_kernel::governance::batch::final_flush::commit::MoneyWriter;
use busbar_kernel::governance::batch::final_flush::FlushPass;
use busbar_kernel::governance::batch::run_tail::{
    self, RunBinding, RunId, RunMark, RunReceipt, RunStats, RunTail, UnreadReason,
};
use busbar_kernel::governance::GovState;
use busbar_kernel::host_work::{parse_reference, RecoveryBinding};
use busbar_kernel::persistence::facade::CoreStore;
use busbar_kernel::plane_driver::port_intents::{
    DurableDecider, DurableWork, IntentHost, KernelIntents, Namespace, RunCaller, RunOpen,
    RunStated, RunStatement, WorkIntent, WorkOutcome,
};
use busbar_kernel::plane_driver::port_session::UsageItem;
use busbar_kernel::plane_driver::port_work::{Binder, StoreWork};
use busbar_kernel::plugin_records::StoreRecords;
use busbar_kernel::push::StorePushQueue;
use busbar_kernel_ledger::cost::{EntryId, RawRateEra, ENTRY_ID_LEN};
use busbar_plugin_abi::fail::refused::R_UNSUPPORTED;
use busbar_plugin_abi::plane::{SRC_REPORTED, WORK_OPEN};
use busbar_plugin_abi::records::{tag, Reply, Writer};

use super::{run_usage_sink, TailBook};
use crate::root::store_double::NativeFaults;

const INSTANCE: &str = "widgets";
const BUCKET: &str = "group:widgets@day";
const LANE: &str = "widgets/runs";
const MEMBER: &str = "alice";

/// The rate card in force: an era with its entry identity (a priced run, rule 6).
struct Priced;

impl busbar_kernel::rate_apply::RateEpoch for Priced {
    fn era_at(&self, _at_ms: u64) -> RawRateEra {
        RawRateEra::entry(0, EntryId([7; ENTRY_ID_LEN]))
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
    // `Shared::new`: the generation's custody, with the run sink the assembly decides.
    let runs = run_usage_sink(&book);
    let work = Arc::new(
        StoreWork::new(
            Arc::clone(core),
            standing(),
            Arc::new(busbar_kernel::store::now_ms),
        )
        .with_runs(Arc::clone(&runs)),
    );
    // The recovery scheduler runs (`min3_candidate`): ready only where the sink bills runs.
    crate::root::min3_boot::recovery_ready(&work, true);
    // Publication (`attach_run_work`), where the node carries money.
    if book.attached() {
        let gov = GovState::new_with_core(Arc::clone(core), None, None)
            .await
            .expect("governance over the store");
        book.attach_runs(Arc::clone(&work), Arc::new(gov));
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

    /// The plane's RUN_USAGE for `run`: 3 widgets, stated by the creator.
    async fn state(&self, run: &str, identity: &[u8]) -> RunStated {
        let rows = [UsageItem {
            class: "widgets".into(),
            amount: 3,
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

/// RED (f) 1: a production-assembled host bills one Interactions-shaped run exactly once: WORK_OPEN (the run
/// opened, its binding pushed with its live charge, recorded before the create answers), RUN_USAGE (one push),
/// a tick, then the one reader finds ONE billed receipt.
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
}

/// RED (f) 2: the plane states the same final again after its reply was lost: still ONE bill (the receipt
/// decides: already applied).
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
}

/// RED (f) 3: the node crashes after the tick that committed the run's binding (and its work row); the final
/// is stated after the restart, to a new process over the same store: ONE bill, its binding read back.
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
    let plain = host
        .intents
        .work(&WorkIntent {
            op: WORK_OPEN,
            target: Some("/runs/2"),
            reference: None,
            identity: &identity,
        })
        .await;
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
