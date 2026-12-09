// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SEALING-FIX r20 §3.6.2 (MR-5): the predecessor sealer's own rules that need no second process.

use std::sync::Arc;

use busbar_kernel_audit::{BreakReason, TailItem, WalkOutcome};

use super::{run, SealerDone};
use crate::root::durability::tests::{audit_inputs, audit_pass, token, NativeFixture};

/// A changed fence mark must not discard a predecessor for the lifetime of the process.
/// Missing/listed marks require a fresh walk; an open mark from a sibling seal reuses the
/// already signed normal outcome (§3.6.2, decision193).
#[test]
fn lost_seal_comparisons_restart_when_the_fence_mark_changed_meaning() {
    use super::{after_lost_seal, LostSeal};
    use busbar_kernel::persistence::boot_identity::{FenceMark, SealState};
    let mut state = SealState::default();
    assert_eq!(after_lost_seal(7, &state, true), LostSeal::Restart);
    state.mark = Some(FenceMark {
        lease_expires_ms: 1,
        sealed: vec![7],
    });
    assert_eq!(after_lost_seal(7, &state, true), LostSeal::Restart);
    state.mark = Some(FenceMark {
        lease_expires_ms: 1,
        sealed: vec![8],
    });
    assert_eq!(after_lost_seal(7, &state, true), LostSeal::RetrySigned);
    assert_eq!(after_lost_seal(7, &state, false), LostSeal::Restart);
    state.row = Some(busbar_contract::secure::SecureVec::from(vec![1]));
    assert_eq!(after_lost_seal(7, &state, true), LostSeal::ExistingRow);
}

/// A walk that keeps more lines than its budget without an anchor stops with a `budget` break over
/// exactly the walked range, never a restart page.
#[tokio::test]
async fn a_walk_over_budget_is_a_budget_break_over_the_walked_range() {
    let fixture = NativeFixture::new(71).await;
    let mut book = fixture.book().await;
    for unit in 1..=5u64 {
        book.stage_line(audit_inputs(unit), audit_pass(), &token())
            .unwrap();
    }
    let items: Vec<TailItem> = book
        .audit_records()
        .iter()
        .enumerate()
        .map(|(i, record)| TailItem::Line {
            record: Box::new(record.clone()),
            node_seq: 100 + i as u64,
        })
        .collect();
    let key = busbar_kernel_audit::AuditVerifyingKey::from_hex(
        &busbar_kernel_audit::AuditSigningKey::from_seed(&[0x63; 32]).public_key_hex(),
    )
    .unwrap();
    let cx = busbar_kernel_audit::WalkContext {
        node: 71,
        host: "host",
        key: &key,
        complete: false,
    };
    let mut walk = busbar_kernel_audit::restart::BackwardWalk::default();
    for item in items[1..].iter().rev() {
        assert_eq!(walk.push(item, &cx), WalkOutcome::NeedMore);
    }
    let WalkOutcome::Break(at) = walk.budget_break() else {
        panic!("a budget break");
    };
    assert_eq!(at.reason, BreakReason::Budget);
    assert_eq!((at.last_good, at.unsealed_from, at.unsealed_to), (1, 2, 5));
    assert_eq!((at.journal_from, at.journal_to), (101, 104));
    book.journal.flush().await.unwrap();
}

/// With no deployment key or Bootstrap handle (a keyless book) the task seals nothing and runs
/// only SHUTDOWN-HANG F5; a stop flag already set ends it before F5.
#[tokio::test]
async fn a_keyless_task_seals_nothing_and_stops_at_the_flag() {
    let fixture = NativeFixture::new(72).await;
    let fence = busbar_kernel::persistence::boot_identity::PredecessorFence::new(
        Arc::clone(&fixture.core),
        "predecessor-test-host",
    )
    .unwrap();
    let (stop_tx, stop) = tokio::sync::watch::channel(false);
    stop_tx.send(true).unwrap();
    let done = run(fence, None, None, stop).await;
    assert_eq!(done, SealerDone::default());
}

/// A real signature is insufficient when a store writer transplants a live page into a
/// predecessor row or relabels its unsigned outer sealer (SEALING-FIX §3.6.2, #364).
#[tokio::test]
async fn a_present_seal_row_binds_its_outcome_kind_and_sealer() {
    use super::{PredecessorInputs, Sealer};
    use crate::root::durability::signer;
    use busbar_kernel::persistence::boot_identity::{PredecessorFence, SealOutcome, SealRow};
    use busbar_kernel_audit::{
        stamp_body, AuditSigningKey, AuditVerifyingKey, BootstrapSigner, Fingerprint, LiveSigner,
        Notary, Stamp, StampKind,
    };
    use std::sync::Mutex;
    use std::time::Instant;

    let fixture = NativeFixture::new(73).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    let seed = [0x62; 32];
    let key_hex = AuditSigningKey::from_seed(&seed).public_key_hex();
    let key = AuditVerifyingKey::from_hex(&key_hex).unwrap();
    let (live, boot) = AuditSigningKey::from_seed(&seed)
        .into_grants(LiveSigner::SameAsBootstrap)
        .unwrap();
    let live = Notary::new(live);
    let boot = BootstrapSigner::new(boot);
    let page = Stamp {
        node: 11,
        from: 1,
        to: 2,
        fingerprint: Fingerprint([0x31; 32]),
        kind: StampKind::AfterRestart,
        sealer: 12,
        host: "seal-row-test".into(),
        every: 1,
        stamped_ms: 100,
        down_from_ms: 90,
        down_to_ms: 100,
        crypto: String::new(),
        sig_alg: String::new(),
        key_id: String::new(),
        key_cert: 0,
        signature: Vec::new(),
    };
    let restart = boot.sign_restart_page(page.clone()).unwrap();
    let mut live_page = page;
    live_page.kind = StampKind::Live;
    live_page.sealer = live_page.node;
    live_page.down_from_ms = 0;
    live_page.down_to_ms = 0;
    let live_page = live.sign_stamp(live_page).unwrap();
    let handles = signer::spawn(live, boot).unwrap();
    let (_stop_tx, stop) = tokio::sync::watch::channel(false);
    let mut sealer = Sealer {
        fence: PredecessorFence::new(Arc::clone(&fixture.core), "seal-row-test").unwrap(),
        inputs: PredecessorInputs {
            own: 12,
            taken_at_ms: 100,
            key_hex,
        },
        key,
        host: "seal-row-test".into(),
        handle: handles.boot,
        book: Some(Arc::clone(&book)),
        stop,
        alerted: Default::default(),
        done: Default::default(),
        listed_ms: 100,
        listed_at: Instant::now(),
    };
    for (row, accepted) in [
        (
            SealRow {
                sealer: 12,
                outcome: SealOutcome::Stamp(stamp_body(&restart).unwrap()),
            },
            true,
        ),
        (
            SealRow {
                sealer: 99,
                outcome: SealOutcome::Stamp(stamp_body(&restart).unwrap()),
            },
            false,
        ),
        (
            SealRow {
                sealer: 11,
                outcome: SealOutcome::Stamp(stamp_body(&live_page).unwrap()),
            },
            false,
        ),
    ] {
        book.lock().unwrap().restart_findings.clear();
        sealer.check_row(11, &row.bytes());
        assert_eq!(
            book.lock().unwrap().restart_findings.is_empty(),
            accepted,
            "{row:?}"
        );
    }
}

/// The assignment can name an older writer than the journal owner. Both must be fenced,
/// and the journal owner/head must be reread after the second fence before signing (§3.6.2).
#[tokio::test]
async fn a_successor_rereads_the_journal_after_fencing_a_different_owner() {
    use super::{PredecessorInputs, Sealer};
    use crate::root::durability::tests::BUDGET;
    use crate::root::durability::{signer, Durability};
    use busbar_contract::persistence::{Candidate, Decision, Mutation, PreparedCandidate};
    use busbar_kernel::persistence::{
        boot_identity::{BootIdentity, PredecessorFence, SealOutcome, SealRow},
        journal::RuntimeJournal,
    };
    use busbar_kernel_audit::{
        stamp_body, stamp_from_journal_body, AuditSigningKey, AuditVerifyingKey, BootstrapSigner,
        Fingerprint, LiveSigner, Notary, Stamp, StampKind,
    };
    use busbar_kernel_wal::{Entry, RecordClass};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    };
    use std::time::Instant;
    let (backend, advance_clock) = crate::root::real_store::clocked_native_backend();
    let faults = crate::root::store_double::NativeFaults::over(backend);
    let core_a = crate::root::real_store::started(faults.clone()).await;
    let identity_a = Arc::new(BootIdentity::new(core_a.clone()).unwrap());
    let node_a = identity_a.take_node("owner-reread").await.unwrap();
    let authority_a = core_a.authority().unwrap();
    let journal = RuntimeJournal::open(core_a.clone(), node_a.id, BUDGET)
        .await
        .unwrap();
    let fixture = NativeFixture {
        faults: faults.clone(),
        core: core_a,
        journal: journal.clone(),
    };
    let book = Arc::new(Mutex::new(fixture.book().await));
    let seed = [0x64; 32];
    let key_hex = AuditSigningKey::from_seed(&seed).public_key_hex();
    let key = AuditVerifyingKey::from_hex(&key_hex).unwrap();
    let (live, boot) = AuditSigningKey::from_seed(&seed)
        .into_grants(LiveSigner::SameAsBootstrap)
        .unwrap();
    let live = Notary::new(live);
    let boot = BootstrapSigner::new(boot);
    let line = Durability::seal_unit(&book, audit_inputs(1), audit_pass(), &token())
        .await
        .unwrap();
    let page = live
        .sign_stamp(Stamp {
            node: node_a.id,
            from: 1,
            to: 1,
            fingerprint: Fingerprint::from_hex(&line.hash).unwrap(),
            kind: StampKind::Live,
            sealer: node_a.id,
            host: "owner-reread".into(),
            every: 1,
            stamped_ms: line.chained_ms,
            down_from_ms: 0,
            down_to_ms: 0,
            crypto: String::new(),
            sig_alg: String::new(),
            key_id: String::new(),
            key_cert: 0,
            signature: vec![],
        })
        .unwrap();
    let run = journal
        .stage_run(&[Entry::new(
            RecordClass::Transaction,
            stamp_body(&page).unwrap(),
        )])
        .unwrap();
    journal.confirm(&run).await.unwrap();
    Durability::seal_unit(&book, audit_inputs(2), audit_pass(), &token())
        .await
        .unwrap();
    journal.flush().await.unwrap();

    // A second admitted writer owns the journal; the original host assignment is unchanged.
    let core_c = crate::root::real_store::started(faults.clone()).await;
    Arc::new(BootIdentity::new(core_c.clone()).unwrap())
        .take_node("owner-other")
        .await
        .unwrap();
    let authority_c = core_c.authority().unwrap();
    let (mut id, address) = faults
        .requests
        .lock()
        .unwrap()
        .iter()
        .find_map(|request| {
            request.candidate().mutations.iter().find_map(|mutation| {
                let Mutation::Put { address, .. } = mutation else {
                    return None;
                };
                (address.key.get(24) == Some(&b'O')
                    && address.key.get(16..24) == Some(node_a.id.to_be_bytes().as_slice()))
                .then(|| (request.candidate().id, address.clone()))
            })
        })
        .unwrap();
    id.writer_epoch = authority_c.writer_epoch;
    id.writer = authority_c.writer;
    id.execution_epoch = authority_c.execution_epoch;
    id.operation = busbar_kernel::door::op_id().0;
    let owner = [
        b"BBJOWN01".as_slice(),
        &authority_c.writer_epoch.to_le_bytes(),
        &authority_c.writer,
    ]
    .concat();
    let changed = PreparedCandidate::new(Candidate {
        id,
        codec: 1,
        predicates: vec![],
        mutations: vec![Mutation::Put {
            address,
            value: busbar_contract::Secret::new(owner),
        }],
        time: None,
        result: busbar_contract::Secret::default(),
    })
    .unwrap();
    // Slot 0 is the facade's own lease, already past sequence 1 (`Stale`); the top slot is unleased.
    let commit_key = busbar_contract::persistence::CommitKey::slotted(
        busbar_contract::persistence::MAX_SLOTS - 1,
        1,
        &busbar_contract::caps::SlotSeal::acquire_for_tests(),
    )
    .unwrap();
    assert!(matches!(
        faults.actual.commit(changed, commit_key).await.unwrap(),
        Decision::Applied(_)
    ));
    advance_clock(30);

    let core_b = crate::root::real_store::started(faults.clone()).await;
    let node_b = Arc::new(BootIdentity::new(core_b.clone()).unwrap())
        .take_node("owner-reread")
        .await
        .unwrap();
    assert_ne!(node_a.id, node_b.id);
    let fence = PredecessorFence::new(core_b, "owner-reread").unwrap();
    let reads = Arc::new(AtomicUsize::new(0));
    let observed = reads.clone();
    let old_node = node_a.id;
    *faults.on_read.lock().unwrap() = Some(Arc::new(move |request| {
        if request.addresses.iter().any(|address| {
            address.key.get(24) == Some(&b'O')
                && address.key.get(16..24) == Some(old_node.to_be_bytes().as_slice())
        }) {
            observed.fetch_add(1, Ordering::SeqCst);
        }
        Box::pin(async { Ok(()) })
    }));
    let handles = signer::spawn(live, boot).unwrap();
    let (_stop_tx, stop) = tokio::sync::watch::channel(false);
    let mut sealer = Sealer {
        fence: fence.clone(),
        inputs: PredecessorInputs {
            own: node_b.id,
            taken_at_ms: node_b.taken_at_ms,
            key_hex,
        },
        key,
        host: "owner-reread".into(),
        handle: handles.boot,
        book: None,
        stop,
        alerted: Default::default(),
        done: Default::default(),
        listed_ms: 0,
        listed_at: Instant::now(),
    };
    sealer.seal_all().await;
    assert!(
        reads.load(Ordering::SeqCst) >= 2,
        "a changed owner must be reread after its fence"
    );
    let state = fence
        .seal_state(node_a.id, authority_a.writer_epoch, authority_a.writer)
        .await
        .unwrap();
    let row = SealRow::parse(state.row.as_deref().expect("the predecessor was sealed")).unwrap();
    let SealOutcome::Stamp(body) = row.outcome else {
        panic!("clean crash tail must receive a restart stamp")
    };
    let stamp = stamp_from_journal_body(&body).unwrap().unwrap();
    assert_eq!((stamp.from, stamp.to, stamp.sealer), (2, 2, node_b.id));
    stamp.verify(&sealer.key).unwrap();
}

/// Every line logged on this thread while it is the default subscriber, as the fmt layer prints
/// them.
#[derive(Clone, Default)]
struct Logged(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Logged {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logged {
    fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync {
        let writer = self.clone();
        tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish()
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// A sealer for predecessors on `host` of `fixture`'s Store, sealing as node 12, its findings in
/// `book`.
fn sealer_on(
    fixture: &NativeFixture,
    book: Arc<std::sync::Mutex<crate::root::durability::Durability>>,
    host: &str,
    seed: [u8; 32],
) -> (super::Sealer, tokio::sync::watch::Sender<bool>) {
    use super::{PredecessorInputs, Sealer};
    use crate::root::durability::signer;
    use busbar_kernel::persistence::boot_identity::PredecessorFence;
    use busbar_kernel_audit::{
        AuditSigningKey, AuditVerifyingKey, BootstrapSigner, LiveSigner, Notary,
    };
    let key_hex = AuditSigningKey::from_seed(&seed).public_key_hex();
    let key = AuditVerifyingKey::from_hex(&key_hex).unwrap();
    let (live, boot) = AuditSigningKey::from_seed(&seed)
        .into_grants(LiveSigner::SameAsBootstrap)
        .unwrap();
    let handles = signer::spawn(Notary::new(live), BootstrapSigner::new(boot)).unwrap();
    let (stop_tx, stop) = tokio::sync::watch::channel(false);
    let sealer = Sealer {
        fence: PredecessorFence::new(Arc::clone(&fixture.core), host).unwrap(),
        inputs: PredecessorInputs {
            own: 12,
            taken_at_ms: 100,
            key_hex,
        },
        key,
        host: host.into(),
        handle: handles.boot,
        book: Some(book),
        stop,
        alerted: Default::default(),
        done: Default::default(),
        listed_ms: 100,
        listed_at: std::time::Instant::now(),
    };
    (sealer, stop_tx)
}

/// BUSBAR-2056 (`reason=seal_row_invalid`): a present seal row that does not decode is never
/// trusted; the refusal is logged with the code and recorded as a finding.
#[tokio::test]
async fn err_busbar_2056_an_invalid_seal_row_is_refused_with_the_code() {
    let fixture = NativeFixture::new(74).await;
    let book = Arc::new(std::sync::Mutex::new(fixture.book().await));
    let (mut sealer, _stop) = sealer_on(&fixture, Arc::clone(&book), "seal-row-code", [0x65; 32]);
    let logged = Logged::default();
    {
        let _default = tracing::subscriber::set_default(logged.subscriber());
        tracing::callsite::rebuild_interest_cache();
        sealer.check_row(11, b"not a seal row");
    }
    let text = logged.text();
    let banner = busbar_kernel::diagnostics::AUDIT_PREDECESSOR_REFUSED
        .banner()
        .to_string();
    let line = text
        .lines()
        .find(|line| line.contains(&banner))
        .unwrap_or_else(|| panic!("the refusal carries {banner}: {text}"));
    assert!(line.contains("node=11"), "{line}");
    assert!(line.contains("seal_row_invalid"), "{line}");
    assert!(book
        .lock()
        .unwrap()
        .restart_findings
        .iter()
        .any(|finding| finding.contains("audit predecessor 11 not sealed (seal_row_invalid)")));
}

/// BUSBAR-2057: a predecessor step with no answer within the one-second alert limit is logged
/// with the code, once per predecessor until it is sealed; the step itself is never cancelled.
#[tokio::test]
async fn err_busbar_2057_a_step_without_an_answer_logs_the_code_once() {
    let fixture = NativeFixture::new(75).await;
    let book = Arc::new(std::sync::Mutex::new(fixture.book().await));
    let (mut sealer, _stop) = sealer_on(&fixture, book, "seal-alert-code", [0x66; 32]);
    let logged = Logged::default();
    let banner = busbar_kernel::diagnostics::AUDIT_PREDECESSOR_SEAL_FAILED
        .banner()
        .to_string();
    {
        let _default = tracing::subscriber::set_default(logged.subscriber());
        tracing::callsite::rebuild_interest_cache();
        let slow = async {
            tokio::time::sleep(std::time::Duration::from_millis(1_600)).await;
            7_u8
        };
        assert_eq!(
            sealer.alerting(11, "seal", slow).await,
            7,
            "the step runs to its own answer"
        );
        let again = async {
            tokio::time::sleep(std::time::Duration::from_millis(1_600)).await;
            8_u8
        };
        assert_eq!(sealer.alerting(11, "seal", again).await, 8);
    }
    let text = logged.text();
    let lines: Vec<&str> = text.lines().filter(|line| line.contains(&banner)).collect();
    assert_eq!(lines.len(), 1, "one alert per predecessor: {text}");
    assert!(lines[0].contains("node=11"), "{}", lines[0]);
    assert!(lines[0].contains("seal"), "{}", lines[0]);
    assert!(lines[0].contains("no_answer"), "{}", lines[0]);
}

/// LIM-STEP_ALERT (`STEP_ALERT` = 1 s): a sealer step (a fence, seal or store read) that has not
/// answered within one second is alerted (`AUDIT_PREDECESSOR_SEAL_FAILED`, the node entered in
/// the alerted set) and is still awaited to its own answer; a step that answers inside the second
/// is never alerted. Paused tokio clock: the steps answer 1 ms before and 1 ms after the second.
#[tokio::test(start_paused = true)]
async fn a_step_unanswered_for_one_second_is_alerted_and_still_awaited() {
    use super::{PredecessorInputs, Sealer};
    use crate::root::durability::signer;
    use busbar_kernel::persistence::boot_identity::PredecessorFence;
    use busbar_kernel_audit::{
        AuditSigningKey, AuditVerifyingKey, BootstrapSigner, LiveSigner, Notary,
    };
    use std::time::Duration;

    let fixture = NativeFixture::new(74).await;
    let seed = [0x65; 32];
    let key_hex = AuditSigningKey::from_seed(&seed).public_key_hex();
    let key = AuditVerifyingKey::from_hex(&key_hex).unwrap();
    let (live, boot) = AuditSigningKey::from_seed(&seed)
        .into_grants(LiveSigner::SameAsBootstrap)
        .unwrap();
    let handles = signer::spawn(Notary::new(live), BootstrapSigner::new(boot)).unwrap();
    let (_stop_tx, stop) = tokio::sync::watch::channel(false);
    let mut sealer = Sealer {
        fence: PredecessorFence::new(Arc::clone(&fixture.core), "step-alert-test").unwrap(),
        inputs: PredecessorInputs {
            own: 12,
            taken_at_ms: 100,
            key_hex,
        },
        key,
        host: "step-alert-test".into(),
        handle: handles.boot,
        book: None,
        stop,
        alerted: Default::default(),
        done: Default::default(),
        listed_ms: 100,
        listed_at: std::time::Instant::now(),
    };
    // The clock starts paused (start_paused): a clock paused mid-test sits off the time driver's millisecond grid, so
    // every deadline rounds up one tick and a sleep of N ms reads N + 1 (tokio TimeSource::deadline_to_tick).
    let second = Duration::from_secs(1);
    let tick = Duration::from_millis(1);

    let started = tokio::time::Instant::now();
    let answer = sealer
        .alerting(11, "fence", async {
            tokio::time::sleep(second - tick).await;
            "early"
        })
        .await;
    assert_eq!(answer, "early");
    assert_eq!(started.elapsed(), second - tick);
    assert!(
        sealer.alerted.is_empty(),
        "a step that answered 1 ms inside the second was alerted: {:?}",
        sealer.alerted
    );

    let started = tokio::time::Instant::now();
    let answer = sealer
        .alerting(11, "fence", async {
            tokio::time::sleep(second + tick).await;
            "late"
        })
        .await;
    assert_eq!(
        answer, "late",
        "an alerted step is still awaited to its own answer, never cancelled"
    );
    assert_eq!(started.elapsed(), second + tick);
    assert!(
        sealer.alerted.contains(&11),
        "a step that had not answered at 1 s was not alerted: {:?}",
        sealer.alerted
    );
}

/// LIM-WALK_RECORDS_MAX (`WALK_RECORDS_MAX` = 1_048_576 WAL records, the budget the sealer's
/// walk is run with): a predecessor's tail is walked backwards in batches of `BATCH` until its
/// start or its record budget. Over one journal of `BATCH + 1` records that hold no audit line: a
/// budget of `BATCH + 1` (the whole journal) walks to its start and finds nothing unstamped; a
/// budget of `BATCH`, one record short, stops after exactly `BATCH` records with a `budget`
/// break. The budget is counted in WAL records, not audit lines.
#[tokio::test]
async fn a_walk_reads_up_to_its_record_budget_and_breaks_one_record_past_it() {
    use super::{PredecessorInputs, Sealer, BATCH};
    use crate::root::durability::signer;
    use busbar_kernel::persistence::boot_identity::PredecessorFence;
    use busbar_kernel_audit::{
        AuditSigningKey, AuditVerifyingKey, BootstrapSigner, LiveSigner, Notary,
    };
    use busbar_kernel_wal::{Entry, RecordClass};

    let fixture = NativeFixture::new(75).await;
    let node = fixture.journal.node();
    for record in 0..=BATCH {
        let run = fixture
            .journal
            .stage_run(&[Entry::new(
                RecordClass::Access,
                record.to_be_bytes().to_vec(),
            )])
            .unwrap();
        fixture.journal.confirm(&run).await.unwrap();
    }
    fixture.journal.flush().await.unwrap();
    let seed = [0x66; 32];
    let key_hex = AuditSigningKey::from_seed(&seed).public_key_hex();
    let key = AuditVerifyingKey::from_hex(&key_hex).unwrap();
    let (live, boot) = AuditSigningKey::from_seed(&seed)
        .into_grants(LiveSigner::SameAsBootstrap)
        .unwrap();
    let handles = signer::spawn(Notary::new(live), BootstrapSigner::new(boot)).unwrap();
    let (_stop_tx, stop) = tokio::sync::watch::channel(false);
    let fence = PredecessorFence::new(Arc::clone(&fixture.core), "walk-budget-test").unwrap();
    let mut sealer = Sealer {
        fence: Arc::clone(&fence),
        inputs: PredecessorInputs {
            own: node + 1,
            taken_at_ms: 100,
            key_hex,
        },
        key,
        host: "walk-budget-test".into(),
        handle: handles.boot,
        book: None,
        stop,
        alerted: Default::default(),
        done: Default::default(),
        listed_ms: 100,
        listed_at: std::time::Instant::now(),
    };
    let view = fence
        .journal_tail(node)
        .await
        .unwrap()
        .expect("the journal holds records");
    assert_eq!(view.count, BATCH + 1, "the journal holds BATCH + 1 records");

    let Ok(whole) = sealer.walk(node, &view, BATCH + 1).await else {
        panic!("a walk within its budget completes");
    };
    assert_eq!(
        whole,
        WalkOutcome::Nothing {
            through: 0,
            through_node_seq: 0
        },
        "a budget of the whole journal walks to its start"
    );

    let Ok(short) = sealer.walk(node, &view, BATCH).await else {
        panic!("a walk past its budget ends with an outcome");
    };
    match short {
        WalkOutcome::Break(at) => assert_eq!(at.reason, BreakReason::Budget),
        other => panic!("a journal one record past the budget is a budget break, not {other:?}"),
    }
}

mod limit_bounds {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use crate::root::durability::predecessor::{PredecessorInputs, Sealer, FIRST_BACKOFF};
    use crate::root::durability::signer::{self, SignFailure};
    use crate::root::durability::tests::NativeFixture;
    use busbar_kernel::persistence::boot_identity::PredecessorFence;
    use busbar_kernel_audit::{
        AuditSigningKey, AuditVerifyingKey, BootstrapSigner, LiveSigner, Notary,
    };

    /// FIRST_BACKOFF is 50 ms (paused clock): a failed predecessor sign waits exactly 50 ms
    /// first, then 100, 200, 400 and 800 ms, and every later wait is the 1 s cap.
    #[tokio::test(start_paused = true)]
    async fn first_backoff_fires_at_its_published_value() {
        assert_eq!(FIRST_BACKOFF, Duration::from_millis(50));
        let fixture = NativeFixture::new(74).await;
        let book = Arc::new(Mutex::new(fixture.book().await));
        let seed = [0x65; 32];
        let key_hex = AuditSigningKey::from_seed(&seed).public_key_hex();
        let key = AuditVerifyingKey::from_hex(&key_hex).unwrap();
        let (live, boot) = AuditSigningKey::from_seed(&seed)
            .into_grants(LiveSigner::SameAsBootstrap)
            .unwrap();
        let handles = signer::spawn(Notary::new(live), BootstrapSigner::new(boot)).unwrap();
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);
        let mut sealer = Sealer {
            fence: PredecessorFence::new(Arc::clone(&fixture.core), "first-backoff-test").unwrap(),
            inputs: PredecessorInputs {
                own: 12,
                taken_at_ms: 100,
                key_hex,
            },
            key,
            host: "first-backoff-test".into(),
            handle: handles.boot,
            book: Some(Arc::clone(&book)),
            stop,
            alerted: Default::default(),
            done: Default::default(),
            listed_ms: 100,
            listed_at: Instant::now(),
        };
        // The clock starts paused (start_paused): a clock paused mid-test sits off the time driver's millisecond grid, so
        // every deadline rounds up one tick and a sleep of N ms reads N + 1 (tokio TimeSource::deadline_to_tick).
        let mut backoff = FIRST_BACKOFF;
        for (waited, next) in [
            (50, 100),
            (100, 200),
            (200, 400),
            (400, 800),
            (800, 1000),
            (1000, 1000),
        ] {
            let started = tokio::time::Instant::now();
            let Ok(after) = sealer.sign_failed(11, SignFailure::Busy, backoff).await else {
                panic!("a busy signer is retried, not given up on");
            };
            let took = started.elapsed();
            assert!(
                (Duration::from_millis(waited)..Duration::from_millis(waited + 1)).contains(&took),
                "waited {took:?}, not {waited} ms"
            );
            assert_eq!(after, Duration::from_millis(next));
            backoff = after;
        }
    }
}

// ---- PD-LIM2TA: the predecessor sealer's sign retry backoff cap (MAX_BACKOFF) ----

/// A sealer over a fresh native fixture and a live Bootstrap signer. The stop sender and the
/// fixture are returned so neither is dropped while the sealer naps.
async fn lim_sealer(
    node: u64,
) -> (
    NativeFixture,
    tokio::sync::watch::Sender<bool>,
    super::Sealer,
) {
    use super::{PredecessorInputs, Sealer};
    use crate::root::durability::signer;
    use busbar_kernel::persistence::boot_identity::PredecessorFence;
    use busbar_kernel_audit::{
        AuditSigningKey, AuditVerifyingKey, BootstrapSigner, LiveSigner, Notary,
    };
    let fixture = NativeFixture::new(node).await;
    let seed = [0x65; 32];
    let key_hex = AuditSigningKey::from_seed(&seed).public_key_hex();
    let key = AuditVerifyingKey::from_hex(&key_hex).unwrap();
    let (live, boot) = AuditSigningKey::from_seed(&seed)
        .into_grants(LiveSigner::SameAsBootstrap)
        .unwrap();
    let handles = signer::spawn(Notary::new(live), BootstrapSigner::new(boot)).unwrap();
    let (stop_tx, stop) = tokio::sync::watch::channel(false);
    let sealer = Sealer {
        fence: PredecessorFence::new(Arc::clone(&fixture.core), "lim-backoff").unwrap(),
        inputs: PredecessorInputs {
            own: 12,
            taken_at_ms: 100,
            key_hex,
        },
        key,
        host: "lim-backoff".into(),
        handle: handles.boot,
        book: None,
        stop,
        alerted: Default::default(),
        done: Default::default(),
        listed_ms: 100,
        listed_at: std::time::Instant::now(),
    };
    (fixture, stop_tx, sealer)
}

/// The backoff after one more failed sign, from `backoff`.
async fn lim_next_backoff(
    sealer: &mut super::Sealer,
    backoff: std::time::Duration,
) -> std::time::Duration {
    let failure = super::SignFailure::Refused("lim".into());
    match sealer.sign_failed(11, failure, backoff).await {
        Ok(next) => next,
        Err(_) => panic!("a refused sign is retried, never a stop"),
    }
}

#[tokio::test]
async fn lim_max_backoff_predecessor_at_limit_accepted() {
    let (_fixture, _stop_tx, mut sealer) = lim_sealer(74).await;
    assert_eq!(
        lim_next_backoff(&mut sealer, super::MAX_BACKOFF / 2).await,
        super::MAX_BACKOFF,
        "doubling up to exactly MAX_BACKOFF is kept"
    );
}

#[tokio::test]
async fn lim_max_backoff_predecessor_over_limit_refused() {
    let (_fixture, _stop_tx, mut sealer) = lim_sealer(75).await;
    assert_eq!(
        lim_next_backoff(&mut sealer, super::MAX_BACKOFF).await,
        super::MAX_BACKOFF,
        "a backoff that would double past MAX_BACKOFF is held at it"
    );
}

/// BUSBAR-2056: a crashed predecessor this process refuses to seal logs one ERROR diagnostic with
/// the refusal's reason, and leaves a restart finding naming the node and the cause. A process
/// with no host name refuses every predecessor (`host_unknown`).
#[tokio::test]
async fn a_crashed_predecessor_that_is_refused_logs_busbar_2056() {
    use super::{PredecessorInputs, Sealer};
    use crate::root::durability::signer;
    use busbar_kernel::persistence::boot_identity::PredecessorFence;
    use busbar_kernel_audit::{
        AuditSigningKey, AuditVerifyingKey, BootstrapSigner, LiveSigner, Notary,
    };
    use std::sync::Mutex;
    use std::time::Instant;

    let fixture = NativeFixture::new(74).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    let seed = [0x63; 32];
    let key_hex = AuditSigningKey::from_seed(&seed).public_key_hex();
    let key = AuditVerifyingKey::from_hex(&key_hex).unwrap();
    let (live, boot) = AuditSigningKey::from_seed(&seed)
        .into_grants(LiveSigner::SameAsBootstrap)
        .unwrap();
    let handles = signer::spawn(Notary::new(live), BootstrapSigner::new(boot)).unwrap();
    let (_stop_tx, stop) = tokio::sync::watch::channel(false);
    let mut sealer = Sealer {
        fence: PredecessorFence::new(Arc::clone(&fixture.core), "").unwrap(),
        inputs: PredecessorInputs {
            own: 12,
            taken_at_ms: 100,
            key_hex,
        },
        key,
        host: String::new(),
        handle: handles.boot,
        book: Some(Arc::clone(&book)),
        stop,
        alerted: Default::default(),
        done: Default::default(),
        listed_ms: 100,
        listed_at: Instant::now(),
    };
    let (guard, captured) = crate::root::test_plugins::capture_logs();
    sealer.seal_all().await;
    sealer.refuse(11, "unreadable_journal", "the journal would not read");
    drop(guard);
    let logged = crate::root::test_plugins::captured_text(&captured);
    let lines: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("BUSBAR-2056"))
        .collect();
    assert_eq!(lines.len(), 2, "one BUSBAR-2056 line per refusal: {logged}");
    assert!(
        lines[0].contains("reason=\"host_unknown\""),
        "no host name: {}",
        lines[0]
    );
    assert!(lines[1].contains("node=11"), "{}", lines[1]);
    assert!(
        lines[1].contains("reason=\"unreadable_journal\""),
        "{}",
        lines[1]
    );
    assert!(
        lines[1].contains("the journal would not read"),
        "{}",
        lines[1]
    );
    assert!(lines.iter().all(|line| line.contains("ERROR")), "{logged}");
    assert_eq!(sealer.done.skipped, 1, "the refused predecessor is skipped");
    assert!(
        book.lock()
            .unwrap()
            .restart_findings
            .iter()
            .any(|finding| finding.contains("audit predecessor 11 not sealed (unreadable_journal)")),
        "{:?}",
        book.lock().unwrap().restart_findings
    );
}
