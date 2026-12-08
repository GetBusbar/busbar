// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The shutdown drain over the real native Store: `finish` (SHUTDOWN-HANG F4) joins every owner
//! of a write before it retires the writer, never retires one it could not drain, and returns
//! the exit code instead of exiting. Ported from the deleted `tail`/`tail_after_flusher` tests:
//! every behaviour they asserted that still exists is asserted here through `finish`.

use super::*;
use busbar_contract::persistence::{
    BackendInfo, Call, ClockObservation, DatasetId, Decision, Mutation, Page, PersistenceBackend,
    PreparedCandidate, Read, ReadResult, Scan,
};
use busbar_contract::records::VirtualKey;
use busbar_kernel::persistence::{
    boot_identity::BootIdentity,
    facade::{CoreStore, Limits},
    journal::runtime::{BufferBudget, RuntimeError},
    startup::{Progress, Startup},
};
use busbar_kernel_wal::{Entry, RecordClass};
use std::sync::Mutex;
use tokio::sync::{Notify, Semaphore};

const WAIT: Duration = Duration::from_secs(5);
/// A budget no step of these tests comes near: every phase ends on its own work.
const ROOMY: Duration = Duration::from_secs(30);

async fn fixture_with_running_cut(clock: Arc<DrainClock>) -> (Fixture, Arc<FlushGate>) {
    use crate::root::durability::{
        audit_services::AuditServices,
        tests::{audit_inputs, audit_pass, token},
        Durability,
    };
    use busbar_kernel::persistence::journal::{CUT_BATCH, RETAIN_TAIL};
    use busbar_kernel_audit::{AuditSigningKey, BootstrapSigner, LiveSigner, Notary};
    let mut fixture = Fixture::with_ephemeral(8192, true).await;
    let (live, boot) = AuditSigningKey::from_seed(&[0x75; 32])
        .into_grants(LiveSigner::SameAsBootstrap)
        .unwrap();
    let (feed, start) = {
        let held = fixture.book.durability.lock().unwrap();
        (held.head.clone(), held.notary_start())
    };
    let (audit, _) = AuditServices::spawn(
        Notary::new(live),
        BootstrapSigner::new(boot),
        fixture.seen.journal.node(),
        fixture.seen.journal.clone(),
        feed,
        start,
    )
    .unwrap();
    let audit = Arc::new(audit);
    let gate = Arc::new(FlushGate::default());
    *fixture.seen.backend.cut.lock().unwrap() = Some(gate.clone());
    audit.start_notary(1, clock, None, Arc::clone(&fixture.book.durability));
    fixture.book.audit = Some(audit);
    for unit in 1..=(RETAIN_TAIL + 3 * CUT_BATCH) {
        Durability::seal_unit(
            &fixture.book.durability,
            audit_inputs(unit),
            audit_pass(),
            &token(),
        )
        .await
        .unwrap();
    }
    gate.entered().await;
    assert!(
        fixture.book.audit.as_ref().unwrap().cut_retained(),
        "an in-flight cut is reported retained before its first Store answer"
    );
    (fixture, gate)
}

/// SF-6 test 30(e): exact cut settlement participates in the real shutdown/retirement path.
#[tokio::test]
async fn retained_cut_at_shutdown_returns_75_and_keeps_the_writer_admitted() {
    let clock = DrainClock::new(Duration::from_millis(500));
    let (fixture, gate) = fixture_with_running_cut(clock.clone()).await;
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (post, seen) = fixture.post(false, None, &shutdown_tx, None);
    let drain = seen.drain(clock.clone());
    clock.arm(tokio::time::Instant::now() + clock.budget());
    let code = tokio::time::timeout(WAIT, finish(post, &drain))
        .await
        .unwrap();
    assert_eq!(
        code, 75,
        "an undecided cut refuses writer retirement without a spend failure"
    );
    assert!(drain.detached() > 0);
    seen.still_admitted().await;
    gate.release();
}

#[tokio::test]
async fn a_cut_settled_during_shutdown_allows_exit_zero() {
    let clock = DrainClock::new(ROOMY);
    let (fixture, gate) = fixture_with_running_cut(clock.clone()).await;
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (post, seen) = fixture.post(false, None, &shutdown_tx, None);
    let drain = seen.drain(clock.clone());
    clock.arm(tokio::time::Instant::now() + clock.budget());
    let mut finishing = std::pin::pin!(finish(post, &drain));
    still_running(finishing.as_mut()).await;
    gate.release();
    assert_eq!(tokio::time::timeout(WAIT, finishing).await.unwrap(), 0);
    assert_eq!(drain.detached(), 0);
}

pub(super) struct FlushGate {
    entered: Notify,
    released: Semaphore,
}
impl Default for FlushGate {
    fn default() -> Self {
        Self {
            entered: Notify::new(),
            released: Semaphore::new(0),
        }
    }
}
impl FlushGate {
    async fn wait(&self) {
        self.entered.notify_one();
        self.released.acquire().await.unwrap().forget();
    }
    pub(super) fn release(&self) {
        self.released.add_permits(1);
    }
    pub(super) async fn entered(&self) {
        tokio::time::timeout(WAIT, self.entered.notified())
            .await
            .expect("actual native commit reached the gate");
    }
}

/// Faults intercept the real product's primitive commit. Key/ledger/journal
/// encoding, guarded mutation planning, and retained attempts stay in CoreStore.
pub(super) struct FlushBackend {
    inner: Arc<dyn PersistenceBackend>,
    ephemeral: bool,
    cut: Mutex<Option<Arc<FlushGate>>>,
    pub(super) journal: Mutex<Option<Arc<FlushGate>>>,
    /// A unit checkpoint selection or delete (`busbar.unitcp.v1` rows).
    pub(super) unitcp: Mutex<Option<Arc<FlushGate>>>,
    /// A usage recovery selection (`busbar.recover1` rows).
    pub(super) recovery: Mutex<Option<Arc<FlushGate>>>,
    /// Every other commit (the lease release, retirement, identity rows).
    pub(super) other: Mutex<Option<Arc<FlushGate>>>,
}
impl PersistenceBackend for FlushBackend {
    fn info(&self) -> BackendInfo {
        let mut info = self.inner.info();
        if self.ephemeral {
            info.durability = busbar_contract::persistence::Durability::Ephemeral;
        }
        info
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
    fn commit(
        &self,
        candidate: PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        Box::pin(async move {
            let is = |prefix: &[u8]| {
                candidate.candidate().mutations.iter().any(|mutation| {
                matches!(mutation, Mutation::Put {address,..} if address.key.starts_with(prefix))
            })
            };
            let journal = is(b"busbar.journal4\0");
            let unitcp = candidate.candidate().mutations.iter().any(|mutation| {
                matches!(mutation, Mutation::Put { address, .. } | Mutation::Delete(address)
                    if address.key.starts_with(b"busbar.unitcp.v1"))
            });
            let recovery = is(b"busbar.recover1\0");
            let cut = candidate.candidate().mutations.iter().any(|mutation| {
                matches!(mutation, Mutation::Put { address, .. }
                    if address.key.starts_with(b"busbar.journal4\0") && address.key.get(24) == Some(&b'B'))
            });
            let gate = if cut {
                self.cut.lock().unwrap().take()
            } else if unitcp {
                self.unitcp.lock().unwrap().take()
            } else if recovery {
                self.recovery.lock().unwrap().take()
            } else if journal {
                self.journal.lock().unwrap().take()
            } else {
                self.other.lock().unwrap().take()
            };
            if let Some(gate) = gate {
                gate.wait().await;
            }
            self.inner.commit(candidate, key).await
        })
    }
}

/// What a test reads after `finish` has taken the fixture's book and Store admission.
pub(super) struct Observed {
    pub(super) backend: Arc<FlushBackend>,
    pub(super) core: Arc<CoreStore>,
    pub(super) journal: Arc<RuntimeJournal>,
    pub(super) gov: Arc<GovState>,
    pub(super) budget: BufferBudget,
    /// This fixture's own node: the process node is shared by every test of the binary.
    pub(super) node: Arc<crate::root::plane_node::Node>,
}
impl Observed {
    /// The drain of this fixture's node, as `run` builds the process drain.
    pub(super) fn drain(&self, clock: Arc<DrainClock>) -> ShutdownDrain {
        ShutdownDrain::on_node(clock, Arc::clone(&self.node))
    }
    /// The writer was not retired: the native authority still admits a write.
    pub(super) async fn still_admitted(&self) {
        self.core
            .identity()
            .put_key(&VirtualKey {
                id: format!(
                    "writer-remains-admitted-{}",
                    busbar_kernel::door::op_id().counter()
                ),
                enabled: true,
                ..Default::default()
            })
            .await
            .expect("native authority remains admitted for exact reconciliation");
    }
}

pub(super) struct Fixture {
    pub(super) seen: Observed,
    startup: Startup,
    book: crate::root::durability::NodeBook,
}
impl Fixture {
    pub(super) async fn new(capacity: usize) -> Self {
        Self::with_ephemeral(capacity, false).await
    }
    async fn with_ephemeral(capacity: usize, ephemeral: bool) -> Self {
        // Boot installs the native admin audit owner before serving (`hydrate_all`); without it the
        // drain's own `node.drain` row could never resolve and no fixture could retire its writer.
        busbar_kernel::audit::auditlog::ensure_global_audit_stream_registered().await;
        let backend = Arc::new(FlushBackend {
            inner: crate::root::real_store::native_backend().await,
            ephemeral,
            cut: Mutex::new(None),
            journal: Mutex::new(None),
            unitcp: Mutex::new(None),
            recovery: Mutex::new(None),
            other: Mutex::new(None),
        });
        let mut startup = Startup::new(
            backend.clone(),
            Limits {
                pending_operations: 1024,
                conflict_retries: 8,
                scan_items: 128,
                scan_bytes: 1024 * 1024,
            },
            true,
        )
        .unwrap();
        loop {
            match startup.advance().await.expect("native Store startup") {
                Progress::Advanced => {}
                Progress::Admitted => break,
                other => panic!("native startup did not admit: {other:?}"),
            }
        }
        let core = startup.store().unwrap();
        let identity = Arc::new(BootIdentity::new(core.clone()).unwrap());
        let taken = identity
            .take_node(&format!(
                "shutdown-{}",
                busbar_kernel::door::op_id().counter()
            ))
            .await
            .unwrap();
        let budget = BufferBudget {
            records: capacity,
            bytes: 16 * 1024 * 1024,
        };
        let runtime = RuntimeJournal::open(core.clone(), taken.id, budget)
            .await
            .unwrap();
        let mut book = crate::root::durability::node_book(runtime, budget)
            .await
            .unwrap();
        book.node_lease = taken.lease.map(Arc::new);
        let gov = Arc::new(
            GovState::new_with_core(core.clone(), None, None)
                .await
                .unwrap(),
        );
        Self {
            seen: Observed {
                backend,
                core,
                journal: book.runtime_journal.clone(),
                gov,
                budget,
                node: Arc::new(crate::root::plane_node::Node::new()),
            },
            startup,
            book,
        }
    }
    pub(super) fn stage(&self, count: usize) {
        let entries: Vec<_> = (0..count)
            .map(|_| Entry::new(RecordClass::Load, vec![7; 24]))
            .collect();
        self.seen.journal.stage_run(&entries).unwrap();
    }
    /// The serve phase's leftovers as `finish` takes them from boot: no listener and no thread,
    /// this fixture's book and Store admission, its governance when `governed`, and the money
    /// driver `flusher`. `lines` stands in for a line server whose input ended.
    pub(super) fn post(
        self,
        governed: bool,
        flusher: Option<JoinHandle<()>>,
        _shutdown_tx: &tokio::sync::broadcast::Sender<()>,
        lines: Option<i32>,
    ) -> (PostServe<'static>, Observed) {
        let Fixture {
            seen,
            startup,
            book,
        } = self;
        let export_observers = crate::root::export_observer::ExportObservers::new();
        let post = PostServe {
            admin: None,
            lines: lines
                .map(|code| Box::pin(async move { code }) as Pin<Box<dyn Future<Output = i32>>>),
            threads: Vec::new(),
            work_recovery: tokio::spawn(async {}),
            generation_workers: crate::root::min3_candidate::Workers::idle(),
            exports: crate::root::exports::ports::Exports::new(Vec::new())
                .expect("no configured exports"),
            export_captures: Arc::default(),
            export_observer_retry: ExportRetry::start(Arc::clone(&export_observers)),
            export_observers,
            control_drain: Box::pin(async { true }),
            core_flusher: tokio::spawn(async {}),
            node_lease: None,
            flusher,
            governance: governed.then(|| seen.gov.clone()),
            late: Services::idle(),
            book: Some(book),
            startup,
            predecessor: None,
        };
        (post, seen)
    }
}

/// `finish` has not returned while `gate` holds its write: still pending 50 ms later.
pub(super) async fn still_running<F: Future<Output = i32>>(finishing: Pin<&mut F>) {
    assert!(
        tokio::time::timeout(Duration::from_millis(50), finishing)
            .await
            .is_err(),
        "the drain joins the owner of the held write"
    );
}

/// Drives `finish` until `gate` is entered; `finish` returning first is a failure.
pub(super) async fn until_entered<F: Future<Output = i32>>(
    mut finishing: Pin<&mut F>,
    gate: &FlushGate,
) {
    tokio::select! {
        biased;
        code = finishing.as_mut() => panic!("finish returned {code} before the held write"),
        () = gate.entered() => {}
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_drain_flushes_the_journal_lane_before_it_retires() {
    let fixture = Fixture::new(16).await;
    fixture.stage(4);
    let gate = Arc::new(FlushGate::default());
    *fixture.seen.backend.journal.lock().unwrap() = Some(gate.clone());
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (post, seen) = fixture.post(false, None, &shutdown_tx, None);
    let drain = seen.drain(DrainClock::new(ROOMY));
    coordinate_test(&drain, &shutdown_tx);
    let mut finishing = std::pin::pin!(finish(post, &drain));
    until_entered(finishing.as_mut(), &gate).await;
    still_running(finishing.as_mut()).await;
    assert_eq!(seen.journal.pending_records(), 4);
    assert!(seen
        .journal
        .read_records(seen.budget)
        .await
        .unwrap()
        .is_empty());
    gate.release();
    let code = tokio::time::timeout(WAIT, finishing)
        .await
        .expect("the drain returns once the journal write lands");
    assert_eq!(code, 0, "a drained writer retires");
    assert_eq!(seen.journal.pending_records(), 0);
    assert_eq!(
        seen.journal.read_records(seen.budget).await.unwrap().len(),
        4
    );
    assert_eq!(drain.detached(), 0, "nothing was cut");
}

/// A line a request handed to its core just before shutdown, with no flusher tick after it, is
/// staged by [5] while staging is still open and committed by the journal's final flush.
#[tokio::test(flavor = "current_thread")]
async fn a_line_handed_to_a_core_just_before_shutdown_is_committed() {
    let fixture = Fixture::new(16).await;
    let node = Arc::clone(&fixture.seen.node);
    node.bind_book(Arc::clone(&fixture.book.durability));
    let core = node.core_audit();
    let ticket = core
        .records()
        .append(crate::root::durability::tests::audit_inputs(1));
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (post, seen) = fixture.post(false, None, &shutdown_tx, None);
    let drain = seen.drain(DrainClock::new(ROOMY));
    coordinate_test(&drain, &shutdown_tx);
    let code = tokio::time::timeout(WAIT, finish(post, &drain))
        .await
        .expect("the drain returns");
    assert_eq!(code, 0, "a drained writer retires");
    assert!(
        core.records().is_committed(ticket),
        "the core's last line was committed before staging closed"
    );
    assert_eq!(core.records().held(), 0);
    assert_eq!(
        seen.journal.read_records(seen.budget).await.unwrap().len(),
        1
    );
}

#[tokio::test(flavor = "current_thread")]
async fn the_drain_hands_the_store_every_accepted_original_at_capacity() {
    let fixture = Fixture::new(4).await;
    fixture.stage(4);
    assert!(matches!(
        fixture
            .seen
            .journal
            .stage_run(&[Entry::new(RecordClass::Load, Vec::new())]),
        Err(RuntimeError::Budget)
    ));
    // A rejected reservation is not an acknowledged hidden buffer. All four
    // originals accepted by the native owner must reach their selected head.
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (post, seen) = fixture.post(false, None, &shutdown_tx, None);
    let drain = seen.drain(DrainClock::new(ROOMY));
    coordinate_test(&drain, &shutdown_tx);
    let code = tokio::time::timeout(WAIT, finish(post, &drain))
        .await
        .expect("all accepted originals drain");
    assert_eq!(code, 0);
    assert_eq!(
        seen.journal.read_records(seen.budget).await.unwrap().len(),
        4
    );
    assert_eq!(seen.journal.pending_records(), 0);
}

/// [2] THE MONEY DRIVER'S JOIN (THE SWITCH: the driver writes no money; it settles ticket
/// operations and hands fleet leases back, and money rides the final batch). A driver that
/// panics is reported: the writer is not retired, never 1, and the journal still drains.
#[tokio::test(flavor = "current_thread")]
async fn a_panicking_money_driver_prevents_retirement_and_the_journal_still_drains() {
    let fixture = Fixture::new(16).await;
    fixture.stage(1);
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let clock = DrainClock::new(Duration::from_secs(4));
    let mut stopping = shutdown_tx.subscribe();
    let flusher: JoinHandle<()> = tokio::spawn(async move {
        let _ = stopping.recv().await;
        panic!("planted panic in the money driver");
    });
    let (post, seen) = fixture.post(true, Some(flusher), &shutdown_tx, None);
    let drain = seen.drain(clock);
    coordinate_test(&drain, &shutdown_tx);
    let code = tokio::time::timeout(Duration::from_secs(10), finish(post, &drain))
        .await
        .expect("the drain ends by its own cuts");
    assert!(
        code == 70 || code == 75,
        "a failed driver cannot yield retirement proof; never 1: {code}"
    );
    assert_eq!(seen.journal.pending_records(), 0);
    assert_eq!(
        seen.journal.read_records(seen.budget).await.unwrap().len(),
        1
    );
    seen.still_admitted().await;
}

/// [2] before [5]: the drain joins the money driver before it closes journal staging, whether
/// the drain began with a signal or with the line server's input ending (its code 0).
async fn the_money_driver_is_joined_before_journal_retirement(signal_first: bool) {
    let fixture = Fixture::new(16).await;
    let gate = Arc::new(FlushGate::default());
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let clock = DrainClock::new(ROOMY);
    let mut stopping = shutdown_tx.subscribe();
    let held = Arc::clone(&gate);
    // The driver's last pass, held until released: it runs from the first broadcast.
    let flusher: JoinHandle<()> = tokio::spawn(async move {
        let _ = stopping.recv().await;
        held.wait().await;
    });
    let lines = (!signal_first).then_some(0);
    let (post, seen) = fixture.post(true, Some(flusher), &shutdown_tx, lines);
    if signal_first {
        shutdown_tx.send(()).unwrap();
        gate.entered().await;
    }
    let drain = seen.drain(clock);
    coordinate_test(&drain, &shutdown_tx);
    let mut finishing = std::pin::pin!(finish(post, &drain));
    if !signal_first {
        until_entered(finishing.as_mut(), &gate).await;
    }
    still_running(finishing.as_mut()).await;
    assert!(
        seen.journal.refuses_money().is_none(),
        "staging stays open while the money driver runs"
    );
    gate.release();
    let code = tokio::time::timeout(WAIT, finishing)
        .await
        .expect("the money driver joined and the final queues drained");
    assert_eq!(code, 0, "the drained writer retires");
    assert!(
        seen.journal.refuses_money().is_some(),
        "the final drain closes staging"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_signal_joins_the_money_driver_before_retiring_journal() {
    the_money_driver_is_joined_before_journal_retirement(true).await;
}
#[tokio::test(flavor = "current_thread")]
async fn line_eof_joins_the_money_driver_before_retiring_journal() {
    the_money_driver_is_joined_before_journal_retirement(false).await;
}

/// Real shutdown coordinator for native settlement tests, without a process-global refresher.
pub(super) fn coordinate_test(
    drain: &ShutdownDrain,
    listeners: &tokio::sync::broadcast::Sender<()>,
) {
    let (workers, safety) = tokio::sync::watch::channel(false);
    drain.start_deregister_with(
        Duration::ZERO,
        Arc::new(busbar_kernel::endpoints::ProbeState::new(None)),
        ShutdownSignals {
            safety,
            support: workers.clone(),
            workers,
            listeners: listeners.clone(),
        },
        || {},
    );
}

/// PROGRESS_EVERY is 1 s: once the clock is armed the drain writes one progress line per second,
/// none a millisecond before the first second is out and one at it.
#[tokio::test(start_paused = true)]
async fn progress_every_is_exactly_its_published_value() {
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl Lines {
        fn progress_lines(&self) -> usize {
            String::from_utf8_lossy(&self.0.lock().unwrap())
                .matches("shutdown drain: phase=")
                .count()
        }
    }
    assert_eq!(PROGRESS_EVERY, Duration::from_secs(1));
    let lines = Lines::default();
    let writer = lines.clone();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let drain = ShutdownDrain::new(DrainClock::new(ROOMY));
    drain.start_progress();
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
    assert_eq!(lines.progress_lines(), 0, "no line when the drain starts");
    tokio::time::advance(Duration::from_millis(999)).await;
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        lines.progress_lines(),
        0,
        "no line 1 ms before the first second"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
    assert_eq!(lines.progress_lines(), 1, "a line at exactly 1 s");
    tokio::time::advance(Duration::from_millis(999)).await;
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        lines.progress_lines(),
        1,
        "the next line is a full second later"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
    assert_eq!(lines.progress_lines(), 2);
}
