// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SEALING-FIX r20 §9 tests 3, 33 and §5.3 layer 1: the notary stamps pages over linked lines,
//! parks when idle and wakes on the next line; the request path moves its record and signs
//! nothing; the book holds no signing capability.

use busbar_contract::json::JsonValueTrait as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_kernel_audit::{
    stamp_from_journal_body, AuditSigningKey, AuditVerifyingKey, BootstrapSigner, Fingerprint,
    LiveSigner, Notary as NotaryCap, Stamp, StampKind,
};

use crate::root::durability::notary::{NotaryConfig, NotaryTask};
use crate::root::durability::tests::{audit_inputs, audit_pass, token, NativeFixture};
use crate::root::durability::{signer, Durability};

const SEED: [u8; 32] = [0x5f; 32];

#[tokio::test]
async fn generated_delegated_key_stamps_only_after_boot_certificate_confirmation() {
    use crate::root::durability::boot_jobs::BootPreparation;
    use crate::root::durability::notary::{spawn_with_boot, NotaryRuntime};
    use busbar_contract::crypto::{verify, DelegatedSigner, Signer};
    let fixture = NativeFixture::new(41).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    let delegated = DelegatedSigner::generate().unwrap();
    let public = delegated.public_key().clone();
    let (notary, bootstrap) = AuditSigningKey::from_seed(&SEED)
        .into_grants(LiveSigner::Delegated(Box::new(delegated)))
        .unwrap();
    let signers = signer::spawn(NotaryCap::new(notary), BootstrapSigner::new(bootstrap)).unwrap();
    let (journal, feed, start) = {
        let held = book.lock().unwrap();
        (held.journal.clone(), held.head.clone(), held.notary_start())
    };
    let node = journal.node();
    let task = spawn_with_boot(
        NotaryConfig {
            node,
            host: "delegated-test-host".into(),
            every_ms: 1,
            key_cert: 0,
        },
        start,
        journal.clone(),
        feed,
        signers.live,
        NotaryRuntime {
            floor_hints: None,
            drain_clock: None,
            boot: Some(BootPreparation::new(
                signers.boot,
                book.clone(),
                Vec::new(),
                Some(public.clone()),
            )),
        },
    );
    stamped_through(&task, 1).await;
    seal_n(&book, 2, 2).await;
    stamped_through(&task, 3).await;
    let end = task.stop().await.unwrap();
    assert!(end.halted.is_none());
    let rows = journal
        .read_records(busbar_kernel::persistence::journal::BufferBudget {
            records: 100,
            bytes: 64 * 1024,
        })
        .await
        .unwrap();
    let certs: Vec<_> = rows
        .iter()
        .filter_map(|row| {
            busbar_kernel_audit::notary_key::notary_key_from_journal_body(&row.body)
                .unwrap()
                .map(|cert| (row.node_seq, cert))
        })
        .collect();
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0].1.certificate.key_id, public.key_id.as_ref());
    let mut page_count = 0;
    for row in rows {
        if let Some(page) = stamp_from_journal_body(&row.body).unwrap() {
            assert!(row.node_seq > certs[0].0);
            assert_eq!(page.key_cert, certs[0].0);
            assert_eq!(page.key_id, public.key_id.as_ref());
            verify(&public, &page.preimage(), &page.signature).unwrap();
            page_count += 1;
        }
    }
    assert!(page_count > 0);
}

fn verifying_key() -> AuditVerifyingKey {
    AuditVerifyingKey::from_hex(&AuditSigningKey::from_seed(&SEED).public_key_hex()).unwrap()
}

/// A book over a fresh journal, and a running notary over it (`seal_every` = `every_ms`).
async fn notarised(every_ms: u64) -> (NativeFixture, Arc<Mutex<Durability>>, NotaryTask) {
    let fixture = NativeFixture::new(41).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    let task = notary_over(&book, every_ms);
    (fixture, book, task)
}

/// A running notary over `book` (`seal_every` = `every_ms`).
fn notary_over(book: &Arc<Mutex<Durability>>, every_ms: u64) -> NotaryTask {
    notary_over_clock(book, every_ms, None)
}

fn notary_over_clock(
    book: &Arc<Mutex<Durability>>,
    every_ms: u64,
    clock: Option<Arc<busbar_kernel::governance::drain::DrainClock>>,
) -> NotaryTask {
    notary_over_signer(book, every_ms, clock, LiveSigner::SameAsBootstrap)
}

fn notary_over_signer(
    book: &Arc<Mutex<Durability>>,
    every_ms: u64,
    clock: Option<Arc<busbar_kernel::governance::drain::DrainClock>>,
    live: LiveSigner,
) -> NotaryTask {
    let start = book.lock().unwrap().notary_start();
    notary_over_signer_from(book, start, every_ms, clock, live)
}

/// [`notary_over_signer`] from an explicit `start`: a test that seals lines before the notary runs
/// takes its start first, so those lines are still unstamped when the notary begins.
fn notary_over_signer_from(
    book: &Arc<Mutex<Durability>>,
    start: crate::root::durability::notary::NotaryStart,
    every_ms: u64,
    clock: Option<Arc<busbar_kernel::governance::drain::DrainClock>>,
    live: LiveSigner,
) -> NotaryTask {
    let (notary, bootstrap) = AuditSigningKey::from_seed(&SEED).into_grants(live).unwrap();
    let signers = signer::spawn(NotaryCap::new(notary), BootstrapSigner::new(bootstrap)).unwrap();
    let (journal, feed) = {
        let held = book.lock().unwrap();
        (held.journal.clone(), Arc::clone(&held.head))
    };
    crate::root::durability::notary::spawn_with_floor(
        NotaryConfig {
            node: journal.node(),
            host: "notary-test-host".into(),
            every_ms,
            key_cert: 0,
        },
        start,
        journal,
        feed,
        signers.live,
        None,
        clock,
    )
}

async fn seal_n(book: &Arc<Mutex<Durability>>, from: u64, n: u64) {
    for unit in from..from + n {
        Durability::seal_unit(book, audit_inputs(unit), audit_pass(), &token())
            .await
            .unwrap();
    }
}

async fn stamped_through(task: &NotaryTask, at_least: u64) -> u64 {
    for _ in 0..500 {
        let through = task
            .progress()
            .stamped_through
            .load(std::sync::atomic::Ordering::Relaxed);
        if through >= at_least {
            return through;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the notary did not stamp through line {at_least} within 5 s");
}

async fn stamps(book: &Arc<Mutex<Durability>>) -> Vec<Stamp> {
    let journal = book.lock().unwrap().journal.clone();
    journal.flush().await.unwrap();
    journal
        .read_records(busbar_kernel::persistence::journal::BufferBudget {
            records: 65_536,
            bytes: 64 * 1024 * 1024,
        })
        .await
        .unwrap()
        .iter()
        .filter_map(|record| stamp_from_journal_body(&record.body).unwrap())
        .collect()
}

/// Test 3, `page_stamp_covers_lines`: every line is covered by exactly one `live` page, pages are
/// contiguous and never overlap, each verifies under the bound key, and the last page's
/// fingerprint is line `to`'s hash.
#[tokio::test]
async fn page_stamp_covers_lines() {
    let (_fixture, book, task) = notarised(1).await;
    seal_n(&book, 1, 40).await;
    assert_eq!(stamped_through(&task, 40).await, 40);
    let end = task.stop().await.unwrap();
    assert_eq!(end.committed_through, 40);
    assert!(end.halted.is_none(), "{:?}", end.halted);
    let pages = stamps(&book).await;
    assert!(!pages.is_empty(), "at least one page was stamped");
    let key = verifying_key();
    let mut next = 1;
    for page in &pages {
        assert_eq!(page.kind, StampKind::Live);
        assert_eq!(
            page.from, next,
            "pages are contiguous and never overlap (G10)"
        );
        assert!(page.to >= page.from);
        assert_eq!(
            page.key_cert, 0,
            "the Bootstrap key signs with no certificate"
        );
        assert_eq!(page.every, 1);
        page.verify(&key)
            .expect("each page verifies under the bound key");
        next = page.to + 1;
    }
    assert_eq!(next, 41, "the pages cover lines 1..=40 exactly");
    let held = book.lock().unwrap();
    let last = held.audit_records().last().unwrap();
    assert_eq!(last.seq, 40);
    assert_eq!(
        Fingerprint::from_hex(&last.hash),
        Some(pages.last().unwrap().fingerprint),
        "the last page vouches for line 40's fingerprint"
    );
    let walk: Vec<_> = held
        .audit_records()
        .iter()
        .filter(|line| line.seq >= pages.last().unwrap().from)
        .cloned()
        .collect();
    pages
        .last()
        .unwrap()
        .covers(&walk)
        .expect("the page covers its walk");
}

/// An idle notary parks (no new pages without new lines) and the next line wakes it.
#[tokio::test]
async fn idle_notary_parks_and_wakes_on_the_next_line() {
    let (_fixture, book, task) = notarised(1).await;
    seal_n(&book, 1, 3).await;
    stamped_through(&task, 3).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    let before = stamps(&book).await.len();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        stamps(&book).await.len(),
        before,
        "nothing new, nothing stamped"
    );
    seal_n(&book, 4, 1).await;
    assert_eq!(stamped_through(&task, 4).await, 4, "the next line wakes it");
    let end = task.stop().await.unwrap();
    assert_eq!(end.committed_through, 4);
}

/// Test 33, `stage_line_moves_the_record`: the request path returns the line's hint (its chain
/// seq, the WAL `node_seq` of its run's record, its fingerprint), and the ring holds the record by
/// move; a v8 line carries no signature.
#[tokio::test]
async fn stage_line_moves_the_record() {
    let fixture = NativeFixture::new(42).await;
    let mut book = fixture.book().await;
    for unit in 1..=2_048u64 {
        let (line, run) = book
            .stage_line(audit_inputs(unit), audit_pass(), &token())
            .unwrap();
        assert_eq!(line.chain_seq, unit);
        assert_eq!(line.node_seq, run.records()[0].node_seq);
        let last = book.audit_records().last().unwrap();
        assert_eq!(last.seq, unit);
        assert_eq!(Fingerprint::from_hex(&last.hash), Some(line.fp));
        assert!(last.signature.is_none() && last.key_id.is_none());
        assert_eq!(
            book.head.head().seq,
            unit,
            "the head feed follows the chain"
        );
        assert_eq!(book.head.head().node_seq, line.node_seq);
    }
    assert_eq!(
        book.audit_records().len(),
        crate::root::durability::AUDIT_RING
    );
    book.journal.flush().await.unwrap();
}

/// §5.3 layer 1: the book's fields are all signer-free types. A new field fails this destructure
/// until it is listed, and listing a signing capability fails `NoSigner`.
#[test]
fn the_book_holds_no_signing_capability() {
    trait NoSigner {}
    impl NoSigner for busbar_kernel_wal::JournalRecord {}
    impl NoSigner for u64 {}
    impl NoSigner for bool {}
    impl NoSigner for String {}
    impl NoSigner for busbar_kernel::persistence::journal::runtime::RuntimeJournal {}
    impl NoSigner for busbar_kernel::persistence::journal::BufferBudget {}
    impl NoSigner for busbar_kernel_audit::AuditChain {}
    impl NoSigner for crate::root::durability::AuditRing {}
    impl NoSigner for crate::root::durability::audit_page::PageIndex {}
    impl NoSigner for crate::root::durability::HeadFeed {}
    impl NoSigner for busbar_kernel::governance::GovState {}
    impl<T: NoSigner> NoSigner for Arc<T> {}
    impl<T: NoSigner> NoSigner for std::sync::Weak<T> {}
    impl<T: NoSigner> NoSigner for Option<T> {}
    impl<T: NoSigner> NoSigner for Vec<T> {}
    fn no_signer<T: NoSigner>(_: &T) {}
    // A compile-time field audit: naming it keeps it compiled, with no dead-code escape (BP06).
    const _: fn(&Durability) = audit;
    fn audit(book: &Durability) {
        let Durability {
            journal,
            record,
            audit_ring,
            audit_findings,
            incarnation,
            restart_findings,
            voided_claims,
            amendments_through,
            history_budget,
            page_index,
            resumed,
            head,
            boot_records,
        } = book;
        no_signer(journal);
        no_signer(record);
        no_signer(audit_ring);
        no_signer(audit_findings);
        no_signer(incarnation);
        no_signer(restart_findings);
        no_signer(voided_claims);
        no_signer(amendments_through);
        no_signer(history_budget);
        no_signer(page_index);
        no_signer(resumed);
        no_signer(head);
        no_signer(boot_records);
    }
}

/// Journal rows held past the base once the notary's cut has caught up (polled for up to 5 s):
/// head − base, every row at or below the base being deleted by the cut that moved it.
async fn rows_past_base(
    journal: &busbar_kernel::persistence::journal::RuntimeJournal,
    bound: u64,
) -> u64 {
    let mut held = u64::MAX;
    for _ in 0..500 {
        let head = journal.ordinal_of(journal.next_seq().saturating_sub(1));
        held = head.saturating_sub(journal.base_count());
        if held <= bound {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    held
}

/// Test 30 (a), root part, `ephemeral_journal_is_bounded_after_n_requests` (SEALING-FIX §3.9):
/// N units sealed through `seal_unit` and confirmed, with the notary running (`seal_every: 1`) on
/// a store that reports `Durability::Ephemeral`. At N/2 and N the journal holds at most
/// `RETAIN_TAIL + 2 × CUT_BATCH` rows past a base that has moved, and the notary's stop reports
/// the cut settled. RSS is not asserted (receipts, §3.9 "Receipts").
#[tokio::test]
async fn ephemeral_journal_is_bounded_after_n_requests() {
    use busbar_kernel::persistence::journal::{RuntimeJournal, CUT_BATCH, RETAIN_TAIL};
    const N: u64 = 200_000;
    let budget = crate::root::durability::tests::BUDGET;
    let backend =
        crate::root::real_store::EphemeralInfo(crate::root::real_store::native_backend().await);
    let core = crate::root::real_store::core_over(Arc::new(backend)).await;
    let journal = RuntimeJournal::open(core, 43, budget).await.unwrap();
    assert!(journal.is_cut_capable());
    let book = Arc::new(Mutex::new(
        crate::root::durability::build_on_store(
            &crate::root::durability::DurabilityConfig::default(),
            43,
            journal.clone(),
            None,
            budget,
        )
        .await
        .unwrap(),
    ));
    let task = notary_over(&book, 1);
    let mut sealed = 0;
    for sample in [N / 2, N] {
        seal_n(&book, sealed + 1, sample - sealed).await;
        sealed = sample;
        stamped_through(&task, sample).await;
        let bound = RETAIN_TAIL + 2 * CUT_BATCH;
        let held = rows_past_base(&journal, bound).await;
        assert!(
            held <= bound,
            "{held} journal rows held past the base after {sample} units"
        );
        assert!(journal.base_count() > 0, "the base moved");
        assert!(journal.base_tail().is_some_and(|tail| tail.chain_seq > 0));
        let chain = book.lock().unwrap().chain_at();
        assert!(
            chain.read().await.unwrap().is_ok(),
            "the retained WAL is verified from its base, never as a new genesis"
        );
        let plan = book
            .lock()
            .unwrap()
            .prepare_audit_page(1, sample, None)
            .unwrap();
        let page: busbar_contract::json::Value =
            busbar_contract::json::parse(&plan.finish().await.unwrap()).unwrap();
        let base_seq = page["truncated_below_base"]["base_seq"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!(base_seq > 0);
        assert_eq!(page["returned_from"], (base_seq + 1).to_string());
        assert_eq!(page["gaps"][0]["from"], "1");
        assert_eq!(page["gaps"][0]["to"], base_seq.to_string());
        assert_eq!(page["complete"], false);
        assert_eq!(page["incomplete"], true);
    }
    let end = task.stop().await.unwrap();
    assert!(end.halted.is_none(), "{:?}", end.halted);
}

/// §3.9: stamp work continues during request drain, but the first broadcast admits no new cut.
#[tokio::test]
async fn first_shutdown_broadcast_stops_new_cuts_before_notary_stop() {
    use busbar_kernel::persistence::journal::{RuntimeJournal, CUT_BATCH, RETAIN_TAIL};
    let budget = crate::root::durability::tests::BUDGET;
    let backend =
        crate::root::real_store::EphemeralInfo(crate::root::real_store::native_backend().await);
    let core = crate::root::real_store::core_over(Arc::new(backend)).await;
    let journal = RuntimeJournal::open(core, 44, budget).await.unwrap();
    let book = Arc::new(Mutex::new(
        crate::root::durability::build_on_store(
            &crate::root::durability::DurabilityConfig::default(),
            44,
            journal.clone(),
            None,
            budget,
        )
        .await
        .unwrap(),
    ));
    let clock = busbar_kernel::governance::drain::DrainClock::new(Duration::from_secs(20));
    let task = notary_over_clock(&book, 1, Some(clock.clone()));
    clock.arm(tokio::time::Instant::now() + clock.budget());
    let count = RETAIN_TAIL + 3 * CUT_BATCH;
    seal_n(&book, 1, count).await;
    stamped_through(&task, count).await;
    assert_eq!(
        journal.base_count(),
        0,
        "stamp confirmation after the first broadcast cannot start a cut"
    );
    task.stop().await.unwrap();
    assert_eq!(
        journal.base_count(),
        0,
        "stop settles existing work but starts no new cut"
    );
}

/// A real signer with a forced 5 ms KMS round trip, on the detached signer thread.
struct SlowNotary {
    inner: busbar_contract::crypto::LocalSigner,
    signs: Arc<std::sync::atomic::AtomicU64>,
    paused: Arc<std::sync::atomic::AtomicBool>,
}
impl busbar_contract::crypto::Signer for SlowNotary {
    fn public_key(&self) -> &busbar_contract::crypto::PublicKey {
        busbar_contract::crypto::Signer::public_key(&self.inner)
    }
    fn sign(
        &self,
        msg: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), busbar_contract::crypto::SignError> {
        std::thread::sleep(Duration::from_millis(5));
        while self.paused.load(std::sync::atomic::Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(1));
        }
        self.signs
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        busbar_contract::crypto::Signer::sign(&self.inner, msg, out)
    }
}

/// Release even when a fixture assertion unwinds, so no detached test signer remains blocked.
struct SigningPause(Arc<std::sync::atomic::AtomicBool>);
impl Drop for SigningPause {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// Test 30(g): non-audit originals make the WAL advance much faster than the audit chain.
/// The live cut must follow the stamp's WAL position, without passing its audit target.
#[tokio::test]
async fn interleaved_non_audit_rows_do_not_stop_the_retention_floor() {
    use busbar_kernel::persistence::journal::{RuntimeJournal, CUT_BATCH, RETAIN_TAIL};
    use busbar_kernel_wal::{Entry, RecordClass};
    let budget = crate::root::durability::tests::BUDGET;
    let backend =
        crate::root::real_store::EphemeralInfo(crate::root::real_store::native_backend().await);
    let core = crate::root::real_store::core_over(Arc::new(backend)).await;
    let journal = RuntimeJournal::open(core, 45, budget).await.unwrap();
    let book = Arc::new(Mutex::new(
        crate::root::durability::build_on_store(
            &crate::root::durability::DurabilityConfig::default(),
            45,
            journal.clone(),
            None,
            budget,
        )
        .await
        .unwrap(),
    ));
    let signs = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let pause = SigningPause(Arc::new(std::sync::atomic::AtomicBool::new(false)));
    let task = notary_over_signer(
        &book,
        1,
        None,
        LiveSigner::Delegated(Box::new(SlowNotary {
            inner: busbar_contract::crypto::LocalSigner::from_seed(&SEED).unwrap(),
            signs: signs.clone(),
            paused: pause.0.clone(),
        })),
    );
    let count = 3 * RETAIN_TAIL;
    let mut observed_unstamped = false;
    for unit in 1..=count {
        let other = journal
            .stage_run(&[
                Entry::new(RecordClass::Checkpoint, vec![1]),
                Entry::new(RecordClass::Checkpoint, vec![2]),
                Entry::new(RecordClass::Reconciliation, vec![3]),
            ])
            .unwrap();
        journal.confirm(&other).await.unwrap();
        drop(other);
        if unit % (CUT_BATCH / 4) == 0 {
            pause.0.store(true, std::sync::atomic::Ordering::Release);
        }
        seal_n(&book, unit, 1).await;
        if unit % (CUT_BATCH / 4) == 0 {
            let records = journal
                .read_records(busbar_kernel::persistence::journal::BufferBudget {
                    records: 65_536,
                    bytes: 64 * 1024 * 1024,
                })
                .await
                .unwrap();
            let readable: std::collections::BTreeSet<_> = records
                .iter()
                .filter(|record| record.class == RecordClass::Transaction)
                .filter_map(|record| {
                    busbar_kernel_audit::from_journal_body(
                        &record.body,
                        &busbar_kernel::Registration::meter_class,
                    )
                    .unwrap()
                })
                .map(|audit| audit.seq)
                .collect();
            // Read the confirmed frontier after the snapshot: a page confirmed during the read
            // may legitimately permit a later cut; every line still unstamped must be present.
            let stamped = task
                .progress()
                .stamped_through
                .load(std::sync::atomic::Ordering::Acquire);
            for sequence in stamped + 1..=unit {
                observed_unstamped = true;
                assert!(
                    readable.contains(&sequence),
                    "unstamped line {sequence} remains readable"
                );
            }
        }
        pause.0.store(false, std::sync::atomic::Ordering::Release);
        if unit > count / 3 && unit % (CUT_BATCH / 4) == 0 {
            stamped_through(&task, unit).await;
            let bound = RETAIN_TAIL + 2 * CUT_BATCH;
            assert!(
                rows_past_base(&journal, bound).await <= bound,
                "retention stays bounded even after WAL and chain seq drift apart"
            );
            if let Some(base) = journal.base_tail() {
                assert!(
                    base.chain_seq
                        <= task
                            .progress()
                            .stamped_through
                            .load(std::sync::atomic::Ordering::Relaxed),
                    "no cut passes the newest durable stamp's audit target"
                );
            }
        }
    }
    assert!(
        observed_unstamped,
        "the delayed signer leaves a measurable unstamped tail"
    );
    stamped_through(&task, count).await;
    let base = journal.base_tail().unwrap();
    assert!(base.node_seq - base.chain_seq >= 3 * RETAIN_TAIL);
    assert!(
        base.node_seq
            <= task
                .progress()
                .stamped_node_seq
                .load(std::sync::atomic::Ordering::Acquire)
    );
    assert!(signs.load(std::sync::atomic::Ordering::Acquire) > 1);

    task.stop().await.unwrap();
}

/// BUSBAR-2050 on a healthy idle node (e2e_no_phone_home air_gap, CI 40800/40804; realtime and
/// a2a e2e logs too): a tick that lands while a page's sign is outstanding must not restart the
/// unstamped-tail clock for lines that page already covers. With a 5 ms sign and 1 ms ticks
/// several ticks always land in that window. Once the page is stamped no line is unstamped, so
/// the stall gauge the 1 s watch reads is 0 and stays 0 while no new line arrives.
#[tokio::test]
async fn a_tick_during_a_sign_leaves_no_unstamped_tail_once_its_page_is_stamped() {
    let fixture = NativeFixture::new(41).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    let signs = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let pause = SigningPause(Arc::new(std::sync::atomic::AtomicBool::new(false)));
    let task = notary_over_signer(
        &book,
        1,
        None,
        LiveSigner::Delegated(Box::new(SlowNotary {
            inner: busbar_contract::crypto::LocalSigner::from_seed(&SEED).unwrap(),
            signs: signs.clone(),
            paused: pause.0.clone(),
        })),
    );
    seal_n(&book, 1, 1).await;
    assert_eq!(stamped_through(&task, 1).await, 1);
    assert_eq!(signs.load(std::sync::atomic::Ordering::Acquire), 1);
    // The tick that saw the page applied published the gauge with it; idle, nothing moves it.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let oldest = task
        .progress()
        .oldest_unstamped_ms
        .load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        oldest, 0,
        "line 1 is stamped and no line follows it, yet the stall clock counts from {oldest} ms: \
         the watch would raise BUSBAR-2050 on an idle node one second later"
    );
    task.stop().await.unwrap();
}

/// PT2 NOTARY-TAIL (reviewer 1B, 25 Nov): the unstamped-tail clock starts at the FIRST unpaged
/// line, not the newest one the notary happens to see. Two lines are published before the notary
/// task first runs (a current-thread runtime: the spawned task is not polled until this test
/// awaits), as on a burst between two ticks. The stall gauge the 1 s watch reads must carry the
/// first line's `linked_ms`; the newest line's under-states the tail's age by the burst's span,
/// so BUSBAR-2050 would fire that much late. The signer is paused, so no page is stamped and the
/// gauge holds still while it is read.
#[tokio::test]
async fn a_burst_reports_the_first_unpaged_lines_age_not_the_newest() {
    use busbar_kernel::persistence::journal::head_cell::Head;
    let fixture = NativeFixture::new(41).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    let pause = SigningPause(Arc::new(std::sync::atomic::AtomicBool::new(true)));
    let task = notary_over_signer(
        &book,
        1,
        None,
        LiveSigner::Delegated(Box::new(SlowNotary {
            inner: busbar_contract::crypto::LocalSigner::from_seed(&SEED).unwrap(),
            signs: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            paused: pause.0.clone(),
        })),
    );
    let feed = Arc::clone(&book.lock().unwrap().head);
    let newest_ms = busbar_kernel::store::now_ms();
    let first_ms = newest_ms - 4_000;
    // The burst: no await between the two, so the notary's first tick sees line 2 as the head.
    feed.publish(&Head {
        seq: 1,
        node_seq: 1,
        fp: [1; 32],
        wall_ms: first_ms,
    });
    feed.publish(&Head {
        seq: 2,
        node_seq: 2,
        fp: [2; 32],
        wall_ms: newest_ms,
    });
    let mut oldest = 0;
    for _ in 0..500 {
        oldest = task
            .progress()
            .oldest_unstamped_ms
            .load(std::sync::atomic::Ordering::Relaxed);
        if oldest != 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        oldest, first_ms,
        "lines 1 and 2 are unstamped and line 1 was linked at {first_ms} ms, yet the stall clock \
         counts from {oldest} ms (line 2 = {newest_ms}): the tail's age is under-stated and \
         BUSBAR-2050 fires late"
    );
    drop(pause);
    let _ = task.stop().await;
}

/// PT1 NOTARY-TAIL e1 (2A-sec ruling, 25 Nov; the bug since 1f9ff2a53b): on an unbound chain a
/// sign that passes its deadline is retried from the same page, and that page must still sign its
/// own line's fingerprint. Line 1's sign is held past `SIGN_DEADLINE` (the signer is paused), line
/// 2 is published, then the signer is released: the retried page ends at line 1, so its stamp
/// must name line 1's fingerprint, not the newer head's (else a signed stamp binds `to` = 1 to
/// line 2's hash and never covers its own walk). Executor: tokio current-thread (`#[tokio::test]`),
/// real time, the sign on the detached signer thread.
#[tokio::test]
async fn an_unbound_sign_retried_after_its_deadline_signs_its_own_lines_fingerprint() {
    let fixture = NativeFixture::new(41).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    let pause = SigningPause(Arc::new(std::sync::atomic::AtomicBool::new(true)));
    let task = notary_over_signer(
        &book,
        1,
        None,
        LiveSigner::Delegated(Box::new(SlowNotary {
            inner: busbar_contract::crypto::LocalSigner::from_seed(&SEED).unwrap(),
            signs: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            paused: pause.0.clone(),
        })),
    );
    seal_n(&book, 1, 1).await;
    // Line 1's page is submitted and held; its deadline passes and the page waits for a retry.
    tokio::time::sleep(signer::SIGN_DEADLINE + Duration::from_millis(300)).await;
    seal_n(&book, 2, 1).await;
    drop(pause);
    assert_eq!(stamped_through(&task, 2).await, 2);
    let end = task.stop().await.unwrap();
    assert!(end.halted.is_none(), "{:?}", end.halted);
    let pages = stamps(&book).await;
    let first = pages.first().expect("the retried page was stamped");
    assert_eq!(
        (first.from, first.to),
        (1, 1),
        "the retried page is line 1's"
    );
    let held = book.lock().unwrap();
    let line_1 = held
        .audit_records()
        .iter()
        .find(|line| line.seq == 1)
        .cloned()
        .unwrap();
    assert_eq!(
        Some(first.fingerprint),
        Fingerprint::from_hex(&line_1.hash),
        "the retried page's stamp names to = 1 but must sign line 1's own fingerprint, not the \
         head's at the retry"
    );
    first
        .covers(std::slice::from_ref(&line_1))
        .expect("the retried page covers its own walk");
}

/// Test 6, `clean_shutdown_stamps_final_page` (notary half, §3.6.3 step 3): lines left unstamped at
/// stop get one `final` page from `committed_through + 1` to the head, made by the notary task
/// itself on the notary signer thread, staged before the journal's final flush; pages stay
/// contiguous and never overlap. A notary stopped with nothing unstamped makes no final page.
#[tokio::test]
async fn clean_stop_stamps_a_final_page() {
    let fixture = NativeFixture::new(43).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    seal_n(&book, 1, 12).await;
    let (notary, bootstrap) = AuditSigningKey::from_seed(&SEED)
        .into_grants(LiveSigner::SameAsBootstrap)
        .unwrap();
    let signers = signer::spawn(NotaryCap::new(notary), BootstrapSigner::new(bootstrap)).unwrap();
    let (journal, feed) = {
        let held = book.lock().unwrap();
        (held.journal.clone(), Arc::clone(&held.head))
    };
    // Spawned and stopped before its first poll (current-thread runtime): no live page is ever
    // signed, so the whole tail is the final page.
    let task = crate::root::durability::notary::spawn_with_floor(
        NotaryConfig {
            node: journal.node(),
            host: "notary-test-host".into(),
            every_ms: 1,
            key_cert: 0,
        },
        crate::root::durability::notary::NotaryStart::default(),
        journal,
        feed,
        signers.live,
        None,
        None,
    );
    let end = task.stop().await.unwrap();
    assert_eq!(end.final_staged, Some(true));
    assert_eq!(end.committed_through, 12);
    let pages = stamps(&book).await;
    assert_eq!(pages.len(), 1, "{pages:?}");
    let last = &pages[0];
    assert_eq!(last.kind, StampKind::Final);
    assert_eq!((last.from, last.to), (1, 12));
    last.verify(&verifying_key())
        .expect("the final page verifies under the bound key");
    {
        let held = book.lock().unwrap();
        assert_eq!(
            Fingerprint::from_hex(&held.audit_records().last().unwrap().hash),
            Some(last.fingerprint)
        );
    }

    // Nothing unstamped: no final page.
    let (_fixture, quiet, task) = notarised(1).await;
    seal_n(&quiet, 1, 3).await;
    stamped_through(&task, 3).await;
    let end = task.stop().await.unwrap();
    assert_eq!(end.final_staged, None);
    assert_eq!(end.committed_through, 3);
    assert!(stamps(&quiet)
        .await
        .iter()
        .all(|page| page.kind == StampKind::Live));
}

#[tokio::test]
async fn final_page_is_not_staged_after_the_seal_cut() {
    let fixture = NativeFixture::new(43).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    seal_n(&book, 1, 3).await;
    let (notary, bootstrap) = AuditSigningKey::from_seed(&SEED)
        .into_grants(LiveSigner::SameAsBootstrap)
        .unwrap();
    let (journal, feed) = {
        let held = book.lock().unwrap();
        (held.journal.clone(), Arc::clone(&held.head))
    };
    let (services, _checkpoint) = crate::root::durability::audit_services::AuditServices::spawn(
        NotaryCap::new(notary),
        BootstrapSigner::new(bootstrap),
        journal.node(),
        journal,
        feed,
        Default::default(),
    )
    .unwrap();
    let clock = busbar_kernel::governance::drain::DrainClock::new(Duration::from_secs(20));
    clock.arm(tokio::time::Instant::now());
    assert!(services.start_notary(1, clock, None, Arc::clone(&book)));
    let end = services.take_notary().unwrap().stop().await.unwrap();
    assert_eq!(end.final_staged, Some(false));
    assert!(
        stamps(&book).await.is_empty(),
        "a detached notary cannot stage a page after C3"
    );
}

#[tokio::test]
async fn certificate_only_prefix_is_the_retained_audit_tail() {
    use busbar_contract::crypto::{LocalSigner, Signer};
    use busbar_kernel::persistence::journal::{
        CutProgress, RuntimeJournal, CUT_BATCH, RETAIN_TAIL,
    };
    use busbar_kernel_wal::{Entry, RecordClass};
    let budget = crate::root::durability::tests::BUDGET;
    let backend =
        crate::root::real_store::EphemeralInfo(crate::root::real_store::native_backend().await);
    let core = crate::root::real_store::core_over(Arc::new(backend)).await;
    let journal = RuntimeJournal::open(core, 49, budget).await.unwrap();
    let mut book = crate::root::durability::build_on_store(
        &crate::root::durability::DurabilityConfig::default(),
        49,
        journal.clone(),
        None,
        budget,
    )
    .await
    .unwrap();
    let (notary, bootstrap) = AuditSigningKey::from_seed(&SEED)
        .into_grants(LiveSigner::SameAsBootstrap)
        .unwrap();
    let signers = signer::spawn(NotaryCap::new(notary), BootstrapSigner::new(bootstrap)).unwrap();
    let key = LocalSigner::from_seed(&[0x73; 32]).unwrap();
    let certificate = signers
        .boot
        .submit_certificate(49, 1, Fingerprint::ZERO, key.public_key().clone())
        .await
        .unwrap();
    let prepared =
        busbar_kernel_audit::AuditChain::prepare_notary_key(49, 1, Fingerprint::ZERO, certificate);
    let (record, run) = book
        .stage_notary_key(prepared, &audit_pass(), &token())
        .unwrap();
    journal.confirm(&run).await.unwrap();
    let certificate_seq = run.records()[0].node_seq;
    drop(run);
    for _ in 0..(RETAIN_TAIL + 2 * CUT_BATCH) {
        let run = journal
            .stage_run(&[Entry::new(RecordClass::Load, vec![1])])
            .unwrap();
        journal.confirm(&run).await.unwrap();
    }
    let mut cut = journal.cutter().unwrap();
    assert!(matches!(
        cut.truncate_through(u64::MAX).await,
        CutProgress::Cut { .. }
    ));
    let tail = journal.base_tail().unwrap();
    assert_eq!(tail.chain_seq, record.seq);
    assert_eq!(tail.node_seq, certificate_seq);
    assert_eq!(tail.fp, record.fingerprint.0);
}

/// A delegated live signer that marks when a sign reaches it, then holds that sign while `held`
/// is set, on the detached notary signer thread.
struct HeldNotary {
    inner: busbar_contract::crypto::LocalSigner,
    reached: Arc<std::sync::atomic::AtomicBool>,
    held: Arc<std::sync::atomic::AtomicBool>,
}
impl busbar_contract::crypto::Signer for HeldNotary {
    fn public_key(&self) -> &busbar_contract::crypto::PublicKey {
        busbar_contract::crypto::Signer::public_key(&self.inner)
    }
    fn sign(
        &self,
        msg: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), busbar_contract::crypto::SignError> {
        self.reached
            .store(true, std::sync::atomic::Ordering::Release);
        while self.held.load(std::sync::atomic::Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(1));
        }
        busbar_contract::crypto::Signer::sign(&self.inner, msg, out)
    }
}

/// LIM-SIGN_DEADLINE (`SIGN_DEADLINE` = 2 s): a live page submitted to a signer that does not
/// answer is failed at its deadline, 2 s after its submission, and not before. The notary
/// (1 ms ticks) submits line 1's page at its first tick on a paused tokio clock; the sign is held
/// on the notary signer thread. The notary's consecutive sign-failure count is still 0 at 1.999 s
/// and is counted by 2.002 s.
#[tokio::test(start_paused = true)]
async fn a_live_sign_unanswered_is_failed_at_two_seconds_and_not_before() {
    let fixture = NativeFixture::new(41).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    // The notary starts from the head before line 1 is sealed, so line 1 is still unstamped when it
    // runs: a start taken after the seal counts line 1 as stamped and the notary never submits it.
    let start = book.lock().unwrap().notary_start();
    seal_n(&book, 1, 1).await;
    let reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let held = SigningPause(Arc::new(std::sync::atomic::AtomicBool::new(true)));
    // The clock starts paused (start_paused): a clock paused mid-test sits off the time driver's millisecond grid, so
    // every deadline rounds up one tick and a sleep of N ms reads N + 1 (tokio TimeSource::deadline_to_tick).
    let submitted = tokio::time::Instant::now();
    let task = notary_over_signer_from(
        &book,
        start,
        1,
        None,
        LiveSigner::Delegated(Box::new(HeldNotary {
            inner: busbar_contract::crypto::LocalSigner::from_seed(&SEED).unwrap(),
            reached: reached.clone(),
            held: held.0.clone(),
        })),
    );
    let tick = Duration::from_millis(1);
    // The notary's first tick runs before the paused clock moves: it submits line 1's page then.
    tokio::time::sleep(tick).await;
    let waited = std::time::Instant::now();
    while !reached.load(std::sync::atomic::Ordering::Acquire) {
        assert!(
            waited.elapsed() < Duration::from_secs(10),
            "the notary's first tick submitted no page"
        );
        std::thread::sleep(tick);
    }
    let failures = || {
        task.progress()
            .sign_failures
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    let two_seconds = Duration::from_secs(2);
    tokio::time::sleep_until(submitted + two_seconds - tick).await;
    assert_eq!(
        failures(),
        0,
        "the held sign was failed before its 2 s deadline"
    );
    tokio::time::sleep_until(submitted + two_seconds + tick * 2).await;
    assert!(
        failures() >= 1,
        "the held sign was not failed at its 2 s deadline"
    );
    drop(held);
    let _ = task.stop().await;
}

/// A signer whose every signature fails, as a KMS that is down.
struct FailingNotary {
    inner: busbar_contract::crypto::LocalSigner,
    attempts: Arc<std::sync::atomic::AtomicU64>,
}
impl busbar_contract::crypto::Signer for FailingNotary {
    fn public_key(&self) -> &busbar_contract::crypto::PublicKey {
        busbar_contract::crypto::Signer::public_key(&self.inner)
    }
    fn sign(
        &self,
        _msg: &[u8],
        _out: &mut Vec<u8>,
    ) -> Result<(), busbar_contract::crypto::SignError> {
        self.attempts
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        Err(busbar_contract::crypto::SignError::Unavailable(
            "the key service is down".into(),
        ))
    }
}

/// BUSBAR-2049 reason `signer`: after three consecutive failed signatures the notary logs one
/// ERROR diagnostic naming the reason and the first unstamped line, and does not repeat it while
/// the signer keeps failing.
#[tokio::test]
async fn a_signer_that_keeps_failing_logs_busbar_2049_reason_signer() {
    let (guard, captured) = crate::root::test_plugins::capture_logs();
    let fixture = NativeFixture::new(41).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    let attempts = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let task = notary_over_signer(
        &book,
        1,
        None,
        LiveSigner::Delegated(Box::new(FailingNotary {
            inner: busbar_contract::crypto::LocalSigner::from_seed(&SEED).unwrap(),
            attempts: attempts.clone(),
        })),
    );
    seal_n(&book, 1, 1).await;
    let mut logged = String::new();
    for _ in 0..500 {
        logged = crate::root::test_plugins::captured_text(&captured);
        if logged.contains("BUSBAR-2049") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // More failures after the alert: it is raised once, not per failure.
    let at_alert = attempts.load(std::sync::atomic::Ordering::Acquire);
    for _ in 0..500 {
        if attempts.load(std::sync::atomic::Ordering::Acquire) >= at_alert + 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let after = crate::root::test_plugins::captured_text(&captured);
    let _ = tokio::time::timeout(Duration::from_secs(5), task.stop()).await;
    drop(guard);
    assert!(
        at_alert >= 3,
        "the alert waits for three consecutive failures, saw {at_alert}"
    );
    let line = logged
        .lines()
        .find(|line| line.contains("BUSBAR-2049"))
        .unwrap_or_else(|| panic!("no BUSBAR-2049 line: {logged}"));
    assert!(line.contains("ERROR"), "{line}");
    assert!(line.contains("reason=\"signer\""), "{line}");
    assert!(line.contains("unstamped_from=1"), "{line}");
    assert_eq!(
        after
            .lines()
            .filter(|line| line.contains("BUSBAR-2049") && line.contains("reason=\"signer\""))
            .count(),
        1,
        "the alert is raised once while the signer keeps failing: {after}"
    );
}

/// docs/configuration.md `audit.seal_every`: the notary-stall alert (BUSBAR-2050) "fires when no
/// stamp has been written for ten intervals, at least one second". The threshold the 1 s watch
/// compares the oldest unstamped line's age against is `seal_every` x 10 with a 1000 ms floor
/// (`seal_every` itself is held to 1..=1000 ms).
#[tokio::test]
async fn the_stall_threshold_is_ten_seal_intervals_with_a_one_second_floor() {
    for (seal_every_ms, stall_after_ms) in [
        (1, 1_000),
        (50, 1_000),
        (100, 1_000),
        (101, 1_010),
        (250, 2_500),
        (1_000, 10_000),
    ] {
        let (_fixture, _book, task) = notarised(seal_every_ms).await;
        assert_eq!(
            task.stall_after_ms(),
            stall_after_ms,
            "seal_every {seal_every_ms} ms"
        );
        task.stop().await.unwrap();
    }
}

/// docs/configuration.md (audit.seal_every): the notary-stall alert (`AUDIT_NOTARY_STALLED`, BUSBAR-2050) is raised
/// by the audit watch once when the oldest unstamped line is older than the stall threshold (ten seal intervals, at
/// least one second: the notary's `stall_after_ms`), and cleared once when stamping catches up. Nothing unstamped is
/// never a stall.
#[test]
fn the_stall_alert_raises_once_past_the_threshold_and_clears_once_within_it() {
    use crate::root::durability::audit_services::stall_transition;
    let threshold = 1_000;
    // Nothing unstamped: no stall, and a standing stall clears.
    assert_eq!(stall_transition(0, 50_000, threshold, false), None);
    assert_eq!(stall_transition(0, 50_000, threshold, true), Some(false));
    // Exactly at the threshold: no alert; one millisecond past it: raised.
    assert_eq!(stall_transition(10_000, 11_000, threshold, false), None);
    assert_eq!(
        stall_transition(10_000, 11_001, threshold, false),
        Some(true)
    );
    // Still past it while already stalled: raised only once.
    assert_eq!(stall_transition(10_000, 20_000, threshold, true), None);
    // Stamped again (the oldest unstamped line is recent): cleared once, then quiet.
    assert_eq!(
        stall_transition(19_500, 20_000, threshold, true),
        Some(false)
    );
    assert_eq!(stall_transition(19_500, 20_000, threshold, false), None);
    // A wall clock behind the line never reads as a stall.
    assert_eq!(stall_transition(30_000, 20_000, threshold, false), None);
}
