// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::root::durability::audit::{tests::inputs, FrozenNativeAudit};
use crate::root::durability::tests::{audit_pass, token, NativeFixture, BUDGET};
use crate::root::durability::Durability;
use busbar_contract::storage::{StorageAccount, StorageDenied, StorageSource};
use busbar_kernel_audit::{AuditSigningKey, LiveSigner, Notary};
use busbar_kernel_wal::{Entry, RecordClass};
use std::sync::atomic::AtomicUsize;

#[derive(Default)]
struct Account(AtomicUsize);
impl StorageAccount for Account {
    fn try_reserve(&self, bytes: usize) -> Result<(), StorageDenied> {
        self.0.fetch_add(bytes, Ordering::AcqRel);
        Ok(())
    }
    fn release(&self, bytes: usize) {
        self.0.fetch_sub(bytes, Ordering::AcqRel);
    }
}

fn signing() -> (Notary, AuditVerifyingKey) {
    let key = AuditSigningKey::from_seed(&[41; 32]);
    let public = AuditVerifyingKey::from_hex(&key.public_key_hex()).unwrap();
    let (grant, _) = key.into_grants(LiveSigner::SameAsBootstrap).unwrap();
    (Notary::new(grant), public)
}

fn signed(notary: &Notary, target: &OriginalPageTarget) -> Stamp {
    notary
        .sign_stamp(Stamp {
            node: 7,
            from: target.from,
            to: target.to.seq,
            fingerprint: Fingerprint(target.to.fp),
            kind: StampKind::Live,
            sealer: 7,
            host: "receipt-test".into(),
            every: 10,
            stamped_ms: 123_000,
            down_from_ms: 0,
            down_to_ms: 0,
            crypto: String::new(),
            sig_alg: String::new(),
            key_id: String::new(),
            key_cert: 0,
            signature: Vec::new(),
        })
        .unwrap()
}

#[tokio::test]
async fn original_receipt_requires_exact_signed_run_applied_and_retains_credit() {
    let fixture = NativeFixture::new(7).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    let feed = book.lock().unwrap().head.clone();
    let (notary, public) = signing();
    feed.bind_original(fixture.journal.clone(), public).unwrap();
    let frozen = FrozenNativeAudit::new(inputs(1), &book);
    let mut slot = None;
    Durability::stage_native(&book, &frozen, &audit_pass(), &token(), &mut slot).unwrap();
    let original = slot.unwrap();
    let target = feed.original.page(1, feed.head()).unwrap();
    assert!(target.covers(&original));
    let stamp = signed(&notary, &target);
    assert!(feed.original.verify(&target, &stamp));
    let foreign_key = AuditSigningKey::from_seed(&[42; 32]);
    let (foreign_grant, _) = foreign_key
        .into_grants(LiveSigner::SameAsBootstrap)
        .unwrap();
    let foreign_stamp = Notary::new(foreign_grant)
        .sign_stamp(stamp.clone())
        .unwrap();
    assert!(!feed.original.verify(&target, &foreign_stamp));
    let mut final_page = stamp.clone();
    final_page.kind = StampKind::Final;
    let final_page = notary.sign_stamp(final_page).unwrap();
    assert!(!feed.original.verify(&target, &final_page));
    let mut delegated = stamp.clone();
    delegated.key_cert = 1;
    let delegated = notary.sign_stamp(delegated).unwrap();
    assert!(!feed.original.verify(&target, &delegated));
    let restart_key = AuditSigningKey::from_seed(&[41; 32]);
    let (_, restart_grant) = restart_key
        .into_grants(LiveSigner::SameAsBootstrap)
        .unwrap();
    let mut restarted = stamp.clone();
    restarted.kind = StampKind::AfterRestart;
    let restarted = busbar_kernel_audit::BootstrapSigner::new(restart_grant)
        .sign_restart_page(restarted)
        .unwrap();
    assert!(!feed.original.verify(&target, &restarted));
    feed.original.configure(&stamp).unwrap();
    let account = Arc::new(Account::default());
    let bytes = feed.original.bytes().unwrap();
    let mut credit = StorageSource::new(account.clone())
        .try_reserve(bytes)
        .unwrap();
    // The book's own boot commits came before; the stamp run's publication is counted from here.
    let before = fixture.faults.requests.lock().unwrap().len();
    let run = fixture
        .journal
        .stage_run(&[Entry::new(
            RecordClass::Transaction,
            busbar_kernel_audit::stamp_body(&stamp).unwrap(),
        )])
        .unwrap();
    credit = feed
        .original
        .applied(target.clone(), run.clone(), credit)
        .err()
        .unwrap();
    assert_eq!(account.0.load(Ordering::Acquire), bytes);
    fixture.faults.lose_acks.store(true, Ordering::Release);
    assert!(fixture.journal.confirm(&run).await.is_err());
    credit = feed
        .original
        .applied(target.clone(), run.clone(), credit)
        .err()
        .unwrap();
    fixture.faults.lose_acks.store(false, Ordering::Release);
    fixture.journal.confirm(&run).await.unwrap();
    let receipt = feed
        .original
        .applied(target, run.clone(), credit)
        .ok()
        .unwrap();
    let line = receipt.bind(&original).unwrap();
    assert!(line.confirms(&original));
    assert_eq!(account.0.load(Ordering::Acquire), bytes);
    let other = NativeFixture::new(7).await;
    let foreign = Arc::new(Mutex::new(other.book().await));
    let frozen = FrozenNativeAudit::new(inputs(1), &foreign);
    let mut slot = None;
    Durability::stage_native(&foreign, &frozen, &audit_pass(), &token(), &mut slot).unwrap();
    assert!(receipt.bind(&slot.unwrap()).is_none());
    let mut altered = original.clone();
    altered.line.fp = Fingerprint::ZERO;
    assert!(receipt.bind(&altered).is_none());
    assert!(!line.confirms(&altered));
    drop(receipt);
    assert_eq!(account.0.load(Ordering::Acquire), bytes);
    drop(line);
    assert_eq!(account.0.load(Ordering::Acquire), 0);
    {
        let held = fixture.faults.requests.lock().unwrap();
        let requests = &held[before..];
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].candidate().id, requests[1].candidate().id);
        assert_eq!(requests[0].fingerprint(), requests[1].fingerprint());
    }
    let reopened = RuntimeJournal::open(fixture.core.clone(), 7, BUDGET)
        .await
        .unwrap();
    let stored = reopened.read_records(BUDGET).await.unwrap();
    assert_eq!(stored.len(), 2);
    assert_eq!(
        stored[1],
        busbar_kernel_wal::JournalRecord::decode(&run.records()[0].body).unwrap()
    );
    assert_eq!(
        reopened.is_confirmed(&run),
        Err(busbar_kernel::persistence::journal::runtime::RuntimeError::Authority),
        "persisted bytes do not reconstruct the previous live owner's capability"
    );
}

#[tokio::test]
async fn original_baseline_excludes_old_lines_and_recovery_publication_invalidates() {
    let fixture = NativeFixture::new(7).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    let first = FrozenNativeAudit::new(inputs(1), &book);
    let mut old = None;
    Durability::stage_native(&book, &first, &audit_pass(), &token(), &mut old).unwrap();
    old.as_ref().unwrap().confirm_journal().await.unwrap();
    let feed = book.lock().unwrap().head.clone();
    let (_, public) = signing();
    feed.bind_original(fixture.journal.clone(), public).unwrap();
    assert!(feed.original.page(1, feed.head()).is_none());
    let second = FrozenNativeAudit::new(inputs(2), &book);
    let mut current = None;
    Durability::stage_native(&book, &second, &audit_pass(), &token(), &mut current).unwrap();
    let page = feed.original.page(2, feed.head()).unwrap();
    assert!(!page.covers(old.as_ref().unwrap()));
    assert!(page.covers(current.as_ref().unwrap()));
    feed.publish_max(&feed.head());
    assert!(feed.original.page(2, feed.head()).is_none());
    assert!(feed.original.ready().is_none());
    let third = FrozenNativeAudit::new(inputs(3), &book);
    let mut refused = None;
    assert!(
        Durability::stage_native(&book, &third, &audit_pass(), &token(), &mut refused).is_err()
    );
    assert!(refused.is_none());
}

#[test]
fn original_scan_rejects_changed_horizon_and_nonprogress() {
    let first = OriginalPageCursor {
        last: Some(64),
        upper: 130,
    };
    assert!(first.advances(None, None));
    assert!(!first.advances(Some(first), Some(130)));
    assert!(first.preserves(Some(first), Some(130)));
    assert!(!OriginalPageCursor {
        last: Some(65),
        upper: 131
    }
    .advances(Some(first), Some(130)));
    assert!(!OriginalPageCursor {
        last: Some(131),
        upper: 130
    }
    .advances(Some(first), Some(130)));
    let page = super::super::Page {
        endpoint: busbar_kernel::persistence::journal::head_cell::Head {
            seq: 2,
            node_seq: 2,
            ..Default::default()
        },
        first_ms: None,
        original: None,
        upper: Some(130),
    };
    let retry = super::super::Funding::retry(page, None);
    assert_eq!(retry.page.upper, Some(130));
    assert_eq!(retry.cursor, Some(OriginalPageCursor::start(130)));
}

#[tokio::test]
async fn running_notary_keeps_actual_signed_run_through_unknown_ack_and_delivery_slices() {
    use crate::root::durability::{notary, signer};
    use crate::root::plane_node::retained_fixture::Retained;
    use std::time::Duration;

    let fixture = NativeFixture::new(7).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    let feed = book.lock().unwrap().head.clone();
    let key = AuditSigningKey::from_seed(&[41; 32]);
    let public = AuditVerifyingKey::from_hex(&key.public_key_hex()).unwrap();
    let (grant, bootstrap) = key.into_grants(LiveSigner::SameAsBootstrap).unwrap();
    let cap = Notary::new(grant);
    feed.bind_original(fixture.journal.clone(), public).unwrap();
    let start = book.lock().unwrap().notary_start();
    let mut entries = Vec::new();
    for unit in 1..=2 {
        let frozen = FrozenNativeAudit::new(inputs(unit), &book);
        let mut slot = None;
        Durability::stage_native(&book, &frozen, &audit_pass(), &token(), &mut slot).unwrap();
        entries.push(slot.unwrap());
    }
    let target = feed.original.page(1, feed.head()).unwrap();
    assert!(target.covers(&entries[0]));
    assert!(target.covers(&entries[1]));
    feed.original.configure(&signed(&cap, &target)).unwrap();
    let account = Arc::new(Account::default());
    let bytes = feed.original.bytes().unwrap();
    let source = StorageSource::new(account.clone());
    // The real table: the first original, 63 unstaged entries, then the second original. The
    // slices walk the chain order of staged lines (PERF-1 A), not the table, so the unstaged
    // entries cost them nothing. The table's own backing is charged to a separate account, so
    // `account` counts the two retention credits and nothing else.
    let retained = Retained::new(StorageSource::new(Arc::new(Account::default())));
    retained.original(1, entries[0].clone(), source.try_reserve(bytes).unwrap());
    for unstaged in 2..=64 {
        retained.unstaged(unstaged);
    }
    retained.original(65, entries[1].clone(), source.try_reserve(bytes).unwrap());
    feed.register_original_receiver(Arc::downgrade(&retained.book))
        .unwrap();
    assert!(feed.original_ready().is_none(), "notary has not started");
    let signers = signer::spawn(cap, busbar_kernel_audit::BootstrapSigner::new(bootstrap)).unwrap();
    fixture.faults.clear_observations();
    fixture.faults.lose_acks.store(true, Ordering::Release);
    let task = notary::spawn_with_floor(
        notary::NotaryConfig {
            node: 7,
            host: "receipt-test".into(),
            every_ms: 10,
            key_cert: 0,
        },
        start,
        fixture.journal.clone(),
        feed.clone(),
        signers.live,
        None,
        None,
    );
    assert_eq!(feed.original_ready().unwrap().retention_bytes(), bytes);
    tokio::time::timeout(Duration::from_secs(5), async {
        while fixture.faults.applied() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    // The acknowledgement is unknown: nothing is delivered and no credit is released.
    assert!(retained.receipt(1).is_none());
    assert!(retained.receipt(65).is_none());
    assert_eq!(account.0.load(Ordering::Acquire), 2 * bytes);
    fixture.faults.lose_acks.store(false, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(5), async {
        while retained.receipt(1).is_none() || retained.receipt(65).is_none() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    let first = retained.receipt(1).unwrap();
    let second = retained.receipt(65).unwrap();
    assert!(first.confirms(&entries[0]));
    assert!(second.confirms(&entries[1]));
    assert!(
        Arc::ptr_eq(&first.page.backing.run, &second.page.backing.run),
        "both delivery slices carried the one signed run"
    );
    // The page was funded once, from the first original it covers.
    assert!(!retained.holds_credit(1));
    assert!(retained.holds_credit(65));
    let end = task.stop().await.unwrap();
    assert!(end.halted.is_none());
    assert_eq!(end.stamped_through, 2);
    let sent = fixture.faults.requests.lock().unwrap().clone();
    assert!(sent.len() >= 2);
    assert!(sent
        .iter()
        .all(|request| request.candidate().id == sent[0].candidate().id
            && request.fingerprint() == sent[0].fingerprint()));
    drop((first, second));
    drop(retained);
    assert_eq!(account.0.load(Ordering::Acquire), 0);
    drop((signers.boot, signers.sealer, signers.checkpoint));
    tokio::time::timeout(Duration::from_secs(5), async {
        while !signers.threads.live_finished() || !signers.threads.bootstrap_finished() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn original_bootstrap_binding_rejects_foreign_owners_and_starts_after_recovery() {
    use crate::root::durability::audit_services::AuditServices;
    use busbar_kernel_audit::BootstrapSigner;
    use std::time::Duration;

    let fixture = NativeFixture::new(7).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    let feed = book.lock().unwrap().head.clone();
    let key = AuditSigningKey::from_seed(&[41; 32]);
    let public = AuditVerifyingKey::from_hex(&key.public_key_hex()).unwrap();
    let (live, boot) = key.into_grants(LiveSigner::SameAsBootstrap).unwrap();
    let (services, checkpoint) = AuditServices::spawn(
        Notary::new(live),
        BootstrapSigner::new(boot),
        7,
        fixture.journal.clone(),
        feed.clone(),
        book.lock().unwrap().notary_start(),
    )
    .unwrap();
    // The services existed before recovery's final canonical publication.
    Durability::seal_unit(&book, inputs(1), audit_pass(), &token())
        .await
        .unwrap();
    let foreign = NativeFixture::new(7).await;
    let foreign_book = foreign.book().await;
    assert!(services
        .bind_original_bootstrap(&foreign_book, public.clone())
        .is_err());
    let wrong = AuditSigningKey::from_seed(&[42; 32]);
    let wrong = AuditVerifyingKey::from_hex(&wrong.public_key_hex()).unwrap();
    assert!(services
        .bind_original_bootstrap(&book.lock().unwrap(), wrong)
        .is_err());
    services
        .bind_original_bootstrap(&book.lock().unwrap(), public.clone())
        .unwrap();
    assert!(services
        .bind_original_bootstrap(&book.lock().unwrap(), public)
        .is_err());
    assert!(feed.original.page(1, feed.head()).is_none());
    let clock = busbar_kernel::governance::drain::DrainClock::new(Duration::from_secs(5));
    assert!(services.start_notary(10, clock.clone(), None, Arc::clone(&book)));
    // Give the active binding a distinguishable reservation. A second template with the
    // same host normally encodes to the same byte count and would hide an overwrite.
    let reserved = feed.original.bytes().unwrap() + 1;
    feed.original
        .state
        .lock()
        .unwrap()
        .binding
        .as_mut()
        .unwrap()
        .retention_bytes = Some(reserved);
    assert!(!services.start_notary(10, clock, None, Arc::clone(&book)));
    assert_eq!(feed.original.bytes(), Some(reserved));
    assert!(
        feed.original_ready().is_none(),
        "no Node receiver was registered"
    );
    let end = services.take_notary().unwrap().stop().await.unwrap();
    assert_eq!(end.committed_through, 1);
    assert_eq!(end.stamped_through, 1);
    assert_eq!(end.final_staged, None);
    assert_eq!(fixture.journal.read_records(BUDGET).await.unwrap().len(), 1);
    drop(checkpoint);
}

/// PRODUCTION'S DELEGATED LIVE KEY (delegated audit certificate v2): the original chain binds to
/// the verified Bootstrap key's certified live key, witnesses the certificate line as a chain line
/// (native entries stay admitted), and delivers receipts for pages signed under the certified key
/// naming the confirmed certificate's WAL position. Operation, Store confirmation and the signed
/// page all run through the real journal and signer threads.
#[tokio::test]
async fn a_delegated_live_key_keeps_original_receipts_through_its_certificate() {
    use crate::root::durability::audit_services::AuditServices;
    use crate::root::plane_node::retained_fixture::Retained;
    use busbar_contract::crypto::{DelegatedSigner, Signer};
    use busbar_kernel_audit::BootstrapSigner;
    use std::time::Duration;

    let fixture = NativeFixture::new(7).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    let feed = book.lock().unwrap().head.clone();
    let key = AuditSigningKey::from_seed(&[41; 32]);
    let bootstrap_public = AuditVerifyingKey::from_hex(&key.public_key_hex()).unwrap();
    let delegated = DelegatedSigner::generate().unwrap();
    let live_public = delegated.public_key().clone();
    let (live, boot) = key
        .into_grants(LiveSigner::Delegated(Box::new(delegated)))
        .unwrap();
    let (services, checkpoint) = AuditServices::spawn(
        Notary::new(live),
        BootstrapSigner::new(boot),
        7,
        fixture.journal.clone(),
        feed.clone(),
        book.lock().unwrap().notary_start(),
    )
    .unwrap();
    let foreign = AuditSigningKey::from_seed(&[42; 32]);
    let foreign = AuditVerifyingKey::from_hex(&foreign.public_key_hex()).unwrap();
    assert!(services
        .bind_original_bootstrap(&book.lock().unwrap(), foreign)
        .is_err());
    services
        .bind_original_bootstrap(&book.lock().unwrap(), bootstrap_public)
        .expect("the verified Bootstrap key binds the original chain to its certified live key");
    let account = Arc::new(Account::default());
    let source = StorageSource::new(account.clone());
    let retained = Retained::new(StorageSource::new(Arc::new(Account::default())));
    feed.register_original_receiver(Arc::downgrade(&retained.book))
        .unwrap();
    let clock = busbar_kernel::governance::drain::DrainClock::new(Duration::from_secs(5));
    assert!(services.start_notary(1, clock, None, Arc::clone(&book)));
    // The certificate is the first chain line of this boot.
    tokio::time::timeout(Duration::from_secs(10), async {
        while feed.head().seq < 1 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the boot certifies its live key");
    let frozen = FrozenNativeAudit::new(inputs(1), &book);
    let mut slot = None;
    Durability::stage_native(&book, &frozen, &audit_pass(), &token(), &mut slot)
        .expect("the certificate line keeps the original chain continuous");
    let entry = slot.unwrap();
    assert_eq!(entry.line.chain_seq, 2);
    let ready = feed
        .original_ready()
        .expect("native entries stay admitted after the certificate");
    retained.original(
        1,
        entry.clone(),
        source.try_reserve(ready.retention_bytes()).unwrap(),
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        while retained.receipt(1).is_none() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("a page under the certified key confirms the original line");
    assert!(retained.receipt(1).unwrap().confirms(&entry));
    let end = services.take_notary().unwrap().stop().await.unwrap();
    assert!(end.halted.is_none(), "{:?}", end.halted);
    let rows = fixture.journal.read_records(BUDGET).await.unwrap();
    let certs: Vec<_> = rows
        .iter()
        .filter_map(|row| {
            busbar_kernel_audit::notary_key::notary_key_from_journal_body(&row.body)
                .unwrap()
                .map(|cert| (row.node_seq, cert))
        })
        .collect();
    assert_eq!(certs.len(), 1, "one certificate per boot");
    let (cert_at, cert) = &certs[0];
    assert_eq!(cert.certificate.key_id, live_public.key_id.as_ref());
    let mut pages = 0;
    for row in &rows {
        if let Some(page) = busbar_kernel_audit::stamp_from_journal_body(&row.body).unwrap() {
            assert!(row.node_seq > *cert_at);
            assert_eq!(page.key_cert, *cert_at);
            assert_eq!(page.key_id, live_public.key_id.as_ref());
            busbar_contract::crypto::verify(&live_public, &page.preimage(), &page.signature)
                .unwrap();
            pages += 1;
        }
    }
    assert!(pages > 0);
    drop(checkpoint);
}

/// PERF-1: a page is funded and delivered from the first original no earlier page receipted, not
/// from the table's lowest key. Before, every page rescanned every retained entry in 64-entry
/// slices (one slice a notary tick), so a page cost the whole table: as entries waited for their
/// receipt the table grew, pages slowed, stamping fell behind (BUSBAR-2050), entries holding their
/// request's admission never retired and the gateway answered 503 at concurrency 1.
#[tokio::test]
async fn a_new_page_is_funded_without_rescanning_receipted_originals() {
    use crate::root::plane_node::retained_fixture::Retained;
    use crate::root::plane_node::{deliver_original_page, fund_original_page};

    // More than two scan slices of originals, all receipted by the first page.
    const OLD: u64 = 130;
    let fixture = NativeFixture::new(7).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    let feed = book.lock().unwrap().head.clone();
    let (notary, public) = signing();
    feed.bind_original(fixture.journal.clone(), public).unwrap();
    let mut staged = Vec::new();
    for unit in 1..=OLD {
        let frozen = FrozenNativeAudit::new(inputs(unit), &book);
        let mut slot = None;
        Durability::stage_native(&book, &frozen, &audit_pass(), &token(), &mut slot).unwrap();
        staged.push(slot.unwrap());
    }
    let first = feed.original.page(1, feed.head()).unwrap();
    feed.original.configure(&signed(&notary, &first)).unwrap();
    let bytes = feed.original.bytes().unwrap();
    let source = StorageSource::new(Arc::new(Account::default()));
    let retained = Retained::new(StorageSource::new(Arc::new(Account::default())));
    for (key, original) in (1..=OLD).zip(staged) {
        retained.original(key, original, source.try_reserve(bytes).unwrap());
    }

    // Page 1, as the notary drives it: fund, sign, stage, confirm, deliver in slices.
    let mut cursor = None;
    let (credit, upper) = loop {
        match fund_original_page(&retained.book, &first, bytes, cursor) {
            PageFunding::Reserved(credit, upper) => break (credit, upper),
            PageFunding::Pending(next) => cursor = Some(next),
            PageFunding::Empty(_) | PageFunding::Refused(_) => panic!("page 1 is funded"),
        }
    };
    let stamp = signed(&notary, &first);
    let run = fixture
        .journal
        .stage_run(&[Entry::new(
            RecordClass::Transaction,
            busbar_kernel_audit::stamp_body(&stamp).unwrap(),
        )])
        .unwrap();
    fixture.journal.confirm(&run).await.unwrap();
    let Ok(receipt) = feed.original.applied(first, run, credit) else {
        panic!("page 1's stamp is applied");
    };
    let mut cursor = Some(OriginalPageCursor::start(upper));
    loop {
        match deliver_original_page(&retained.book, &receipt, cursor) {
            PageDelivery::Complete => break,
            PageDelivery::Pending(next) => cursor = Some(next),
            PageDelivery::Refused => panic!("page 1 is delivered"),
        }
    }
    assert!((1..=OLD).all(|key| retained.receipt(key).is_some()));

    // Page 2 covers one new original, after every receipted one.
    let frozen = FrozenNativeAudit::new(inputs(OLD + 1), &book);
    let mut slot = None;
    Durability::stage_native(&book, &frozen, &audit_pass(), &token(), &mut slot).unwrap();
    let newest = slot.unwrap();
    retained.original(OLD + 1, newest.clone(), source.try_reserve(bytes).unwrap());
    let second = feed
        .original
        .page(receipt.backing.target.to.seq + 1, feed.head())
        .unwrap();
    assert!(second.covers(&newest));
    assert!(
        matches!(
            fund_original_page(&retained.book, &second, bytes, None),
            PageFunding::Reserved(..)
        ),
        "the first funding slice of page 2 reaches its original: it does not rescan the {OLD} \
         originals page 1 receipted"
    );
}

/// One page as the notary drives it over `retained`: funded in slices, signed, its stamp staged
/// and confirmed, then delivered in slices. The page's receipt.
async fn notarise(
    fixture: &NativeFixture,
    notary: &Notary,
    feed: &crate::root::durability::notary::HeadFeed,
    retained: &crate::root::plane_node::retained_fixture::Retained,
    target: OriginalPageTarget,
    bytes: usize,
) -> OriginalPageReceipt {
    use crate::root::plane_node::{deliver_original_page, fund_original_page};
    let mut cursor = None;
    let (credit, upper) = loop {
        match fund_original_page(&retained.book, &target, bytes, cursor) {
            PageFunding::Reserved(credit, upper) => break (credit, upper),
            PageFunding::Pending(next) => {
                assert!(next.advances(cursor, None), "a funding slice progresses");
                cursor = Some(next);
            }
            PageFunding::Empty(_) | PageFunding::Refused(_) => panic!("the page is funded"),
        }
    };
    let stamp = signed(notary, &target);
    let run = fixture
        .journal
        .stage_run(&[Entry::new(
            RecordClass::Transaction,
            busbar_kernel_audit::stamp_body(&stamp).unwrap(),
        )])
        .unwrap();
    fixture.journal.confirm(&run).await.unwrap();
    let Ok(receipt) = feed.original.applied(target, run, credit) else {
        panic!("the page's stamp is applied");
    };
    let mut cursor = Some(OriginalPageCursor::start(upper));
    loop {
        match deliver_original_page(&retained.book, &receipt, cursor) {
            PageDelivery::Complete => break,
            PageDelivery::Pending(next) => {
                assert!(
                    next.advances(cursor, Some(upper)),
                    "a delivery slice progresses"
                );
                cursor = Some(next);
            }
            PageDelivery::Refused => panic!("the page is delivered"),
        }
    }
    receipt
}

/// PERF-1 A (T-A1): a page costs the lines it covers, not the book retained below them. 4,096
/// originals wait in the book holding page 1's receipts (their other joins pending) and ONE live
/// unit, never staged, holds the lowest key (a stream, a held duplex session). Page 2 covers 8
/// new originals: funding and delivering it examines at most those 8 and one 64-entry slice.
/// Scanning in key order from the book's lowest key (or from a receipt floor the live unit holds
/// down) examined the whole retained table for every page.
#[tokio::test]
async fn a_page_examines_its_own_lines_not_the_retained_book() {
    use crate::root::plane_node::retained_fixture::Retained;

    const HELD: u64 = 4_096;
    const NEW: u64 = 8;
    let fixture = NativeFixture::new(7).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    let feed = book.lock().unwrap().head.clone();
    let (notary, public) = signing();
    feed.bind_original(fixture.journal.clone(), public).unwrap();
    let stage = |unit: u64| {
        let frozen = FrozenNativeAudit::new(inputs(unit), &book);
        let mut slot = None;
        Durability::stage_native(&book, &frozen, &audit_pass(), &token(), &mut slot).unwrap();
        slot.unwrap()
    };
    let held: Vec<_> = (1..=HELD).map(&stage).collect();
    let first = feed.original.page(1, feed.head()).unwrap();
    feed.original.configure(&signed(&notary, &first)).unwrap();
    let bytes = feed.original.bytes().unwrap();
    let source = StorageSource::new(Arc::new(Account::default()));
    let retained = Retained::new(StorageSource::new(Arc::new(Account::default())));
    // The live unit at the lowest key: it holds no line and so never a receipt.
    retained.unstaged(1);
    for (key, original) in (2..).zip(held) {
        retained.original(key, original, source.try_reserve(bytes).unwrap());
    }
    let receipt = notarise(&fixture, &notary, &feed, &retained, first, bytes).await;
    assert!((2..=HELD + 1).all(|key| retained.receipt(key).is_some()));
    assert!(retained.receipt(1).is_none());

    for unit in HELD + 1..=HELD + NEW {
        let line = stage(unit);
        retained.original(unit + 1, line, source.try_reserve(bytes).unwrap());
    }
    let second = feed
        .original
        .page(receipt.backing.target.to.seq + 1, feed.head())
        .unwrap();
    let before = retained.examined();
    let _second = notarise(&fixture, &notary, &feed, &retained, second, bytes).await;
    let examined = retained.examined() - before;
    assert!(
        (HELD + 2..=HELD + NEW + 1).all(|key| retained.receipt(key).is_some()),
        "page 2 receipts its {NEW} originals"
    );
    assert!(
        examined <= NEW + 64,
        "page 2 examined {examined} retained entries to fund and deliver its {NEW} lines (bound \
         {}): the {HELD} originals page 1 receipted were rescanned",
        NEW + 64
    );
}

/// THE GOLDEN'S WORKLOAD (HOT-1 condition 3, MONEY-PIPELINE-RULING test 14): four fixed units, one
/// core, in arrival order. Their `mono` readings are ascending (`inputs` sets `mono` = unit).
const GOLDEN_UNITS: std::ops::RangeInclusive<u64> = 1..=4;

/// A chain as the golden pins it. Every byte of every line is the writer's, except the one reading
/// no test can fix: the link clock (`chained_ms`, the wall read under the book's lock), which is
/// pinned to the line's own arrival (`wall` x 1000, the kernel's own `Audit::seal` date), and what
/// follows from it (position, predecessor and hash, recomputed link by link; the test-build
/// per-line signature, which production lines never carry). The boot incarnation is checked
/// against the book that sealed the line, then pinned to 0. Before pinning, the real chain must
/// already verify link by link and every real hash must recompute from its own fields.
fn pinned_chain(
    records: &[busbar_kernel_audit::AuditRecord],
    incarnation: u64,
) -> Vec<busbar_kernel_audit::AuditRecord> {
    use busbar_kernel_audit::AuditChain;
    AuditChain::verify_chain(records).expect("the writer's own chain verifies link by link");
    let mut previous = String::new();
    records
        .iter()
        .enumerate()
        .map(|(at, record)| {
            assert_eq!(
                AuditChain::digest_of(record),
                record.hash,
                "a real hash recomputes"
            );
            assert_eq!(
                record.what.incarnation, incarnation,
                "the line names the incarnation of the book that sealed it"
            );
            let mut line = record.clone();
            line.what.incarnation = 0;
            line.chained_ms = line.wall.saturating_mul(1_000);
            line.seq = at as u64 + 1;
            line.prev_hash.clone_from(&previous);
            line.signature = None;
            line.key_id = None;
            line.hash = AuditChain::digest_of(&line);
            previous.clone_from(&line.hash);
            line
        })
        .collect()
}

/// The pinned chain's bytes: every line's journal body (what the store holds), then the range
/// body the audit API serves for the whole chain.
fn chain_bytes(pinned: &[busbar_kernel_audit::AuditRecord]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for line in pinned {
        bytes.extend(busbar_kernel_audit::journal_body(line).expect("the line encodes"));
    }
    let to = pinned.last().map_or(0, |line| line.seq);
    bytes.extend(busbar_kernel_audit::expose::range_body(pinned, 1, to).into_bytes());
    bytes
}

/// The pinned chain's one notary page: a live stamp over the whole chain to its tip, signed by the
/// fixed test key, as the journal holds it.
fn page_bytes(notary: &Notary, pinned: &[busbar_kernel_audit::AuditRecord]) -> Vec<u8> {
    let tip = pinned.last().expect("the golden seals lines");
    let stamp = notary
        .sign_stamp(Stamp {
            node: 7,
            from: 1,
            to: tip.seq,
            fingerprint: Fingerprint::from_hex(&tip.hash).expect("a hex fingerprint"),
            kind: StampKind::Live,
            sealer: 7,
            host: "golden".into(),
            every: 10,
            stamped_ms: tip.chained_ms,
            down_from_ms: 0,
            down_to_ms: 0,
            crypto: String::new(),
            sig_alg: String::new(),
            key_id: String::new(),
            key_cert: 0,
            signature: Vec::new(),
        })
        .unwrap();
    busbar_kernel_audit::stamp_body(&stamp).unwrap()
}

/// The real page the notary would take over a writer's whole chain: from line 1 to the head the
/// writer published, its fingerprint the tip line's. Its stamp verifies against the original chain.
fn assert_real_page(
    feed: &crate::root::durability::notary::HeadFeed,
    notary: &Notary,
    records: &[busbar_kernel_audit::AuditRecord],
) -> OriginalPageTarget {
    let tip = records.last().expect("the writer sealed lines");
    let target = feed
        .original
        .page(1, feed.head())
        .expect("a page over the writer's chain");
    assert_eq!(
        (target.first_seq(), target.to_seq()),
        (1, tip.seq),
        "the page covers the whole chain"
    );
    assert_eq!(
        Some(target.head().fp),
        Fingerprint::from_hex(&tip.hash).map(|fp| fp.0),
        "the page signs the tip line's fingerprint"
    );
    assert!(feed.original.verify(&target, &signed(notary, &target)));
    target
}

/// HOT-1 #1 (SEAL-OUTBOX) condition 3, MONEY-PIPELINE-RULING test 14, AUDIT: the bytes of the
/// chain and of its notary page, for a fixed single-core workload, are the same whichever writer
/// seals it: the native unit's (FrozenNativeAudit::prepare + stage_native, what `stage_terminal`
/// runs on the worker today), the per-line writer (`Durability::seal_unit`), and the kernel's
/// clock-free reference chain (`Audit::seal`). Moving the seal off the worker must keep all three
/// equal. The pinned bytes' digests are printed as `SEAL-OUTBOX-GOLDEN` for the committed golden.
#[tokio::test]
async fn the_chain_and_notary_pages_are_byte_identical_to_the_per_line_writer() {
    use busbar_kernel_audit::{Audit, AuditChain};
    let (notary, public) = signing();

    // The native writer, as the worker's seal runs it.
    let native = NativeFixture::new(7).await;
    let native_book = Arc::new(Mutex::new(native.book().await));
    let native_feed = native_book.lock().unwrap().head.clone();
    native_feed
        .bind_original(native.journal.clone(), public.clone())
        .unwrap();
    let mut staged = Vec::new();
    for unit in GOLDEN_UNITS {
        let (frozen, ()) = FrozenNativeAudit::prepare((), &native_book, &audit_pass(), |_: &()| {
            Ok::<_, std::convert::Infallible>(inputs(unit))
        })
        .unwrap();
        let mut slot = None;
        Durability::stage_native(&native_book, &frozen, &audit_pass(), &token(), &mut slot)
            .unwrap();
        let line = slot.unwrap();
        line.confirm_journal().await.unwrap();
        staged.push(line);
    }
    let (native_records, native_incarnation) = {
        let held = native_book.lock().unwrap();
        (held.audit_records().to_vec(), held.incarnation)
    };
    let native_page = assert_real_page(&native_feed, &notary, &native_records);
    assert!(
        staged.iter().all(|line| native_page.covers(line)),
        "the page covers every staged native line"
    );

    // The per-line writer.
    let per_line = NativeFixture::new(7).await;
    let per_line_book = Arc::new(Mutex::new(per_line.book().await));
    let per_line_feed = per_line_book.lock().unwrap().head.clone();
    per_line_feed
        .bind_original(per_line.journal.clone(), public)
        .unwrap();
    for unit in GOLDEN_UNITS {
        Durability::seal_unit(&per_line_book, inputs(unit), audit_pass(), &token())
            .await
            .unwrap();
    }
    let (per_line_records, per_line_incarnation) = {
        let held = per_line_book.lock().unwrap();
        (held.audit_records().to_vec(), held.incarnation)
    };
    assert_real_page(&per_line_feed, &notary, &per_line_records);

    // The kernel's reference chain: no clock, no book.
    let mut reference = AuditChain::new().sealing_as(7);
    let reference: Vec<_> = GOLDEN_UNITS
        .map(|unit| reference.seal(inputs(unit), &audit_pass()))
        .collect();

    let units = |records: &[busbar_kernel_audit::AuditRecord]| {
        records
            .iter()
            .map(|record| record.what.unit_key.get())
            .collect::<Vec<_>>()
    };
    assert_eq!(units(&native_records), GOLDEN_UNITS.collect::<Vec<_>>());
    assert_eq!(units(&per_line_records), GOLDEN_UNITS.collect::<Vec<_>>());

    let native_pinned = pinned_chain(&native_records, native_incarnation);
    let per_line_pinned = pinned_chain(&per_line_records, per_line_incarnation);
    let reference_pinned = pinned_chain(&reference, 0);
    assert_eq!(
        native_pinned, per_line_pinned,
        "the native writer seals the per-line writer's lines"
    );
    assert_eq!(
        per_line_pinned, reference_pinned,
        "the per-line writer seals the reference chain's lines"
    );
    let chain = chain_bytes(&native_pinned);
    assert_eq!(
        chain,
        chain_bytes(&per_line_pinned),
        "chain bytes identical"
    );
    assert_eq!(
        chain,
        chain_bytes(&reference_pinned),
        "chain bytes identical"
    );
    let page = page_bytes(&notary, &native_pinned);
    assert_eq!(
        page,
        page_bytes(&notary, &per_line_pinned),
        "page bytes identical"
    );
    assert_eq!(
        page,
        page_bytes(&notary, &reference_pinned),
        "page bytes identical"
    );
    println!(
        "SEAL-OUTBOX-GOLDEN chain_sha256={} page_sha256={}",
        busbar_kernel_audit::digest::sha256_hex(&chain),
        busbar_kernel_audit::digest::sha256_hex(&page)
    );
}

/// HOT-1 #1 condition 3, AUDIT, two cores: the golden's units handed to TWO cores' outboxes, in
/// two different interleavings, and sealed by the node's flush (the cold side's one stager): the
/// chain is the same set, each unit once, in one deterministic order (the node's monotonic order,
/// each core's own order kept), and its bytes and page are the single-core golden's.
#[tokio::test]
async fn a_two_core_workload_seals_the_golden_chain_in_one_deterministic_order() {
    use busbar_kernel_audit::{Audit, AuditChain};
    let (notary, public) = signing();
    let mut reference = AuditChain::new().sealing_as(7);
    let reference: Vec<_> = GOLDEN_UNITS
        .map(|unit| reference.seal(inputs(unit), &audit_pass()))
        .collect();
    let golden = pinned_chain(&reference, 0);

    // (core, unit) in the order each run appends: core 0 holds units 1 and 3, core 1 units 2 and 4.
    let interleavings: [[(usize, u64); 4]; 2] = [
        [(1, 2), (0, 1), (1, 4), (0, 3)],
        [(0, 1), (0, 3), (1, 2), (1, 4)],
    ];
    let mut runs = Vec::new();
    for appends in interleavings {
        let fixture = NativeFixture::new(7).await;
        let book = Arc::new(Mutex::new(fixture.book().await));
        let feed = book.lock().unwrap().head.clone();
        feed.bind_original(fixture.journal.clone(), public.clone())
            .unwrap();
        let node = Arc::new(crate::root::plane_node::Node::new());
        node.bind_book(Arc::clone(&book));
        let cores = [node.core_audit(), node.core_audit()];
        let tickets: Vec<_> = appends
            .iter()
            .map(|(core, unit)| cores[*core].records().append(inputs(*unit)))
            .collect();
        node.flush_cores().await.expect("the flush commits");
        for ((core, _), ticket) in appends.iter().zip(&tickets) {
            assert!(cores[*core].records().is_committed(*ticket));
        }
        let (records, incarnation) = {
            let held = book.lock().unwrap();
            (held.audit_records().to_vec(), held.incarnation)
        };
        assert_eq!(
            records
                .iter()
                .map(|record| record.what.unit_key.get())
                .collect::<Vec<_>>(),
            GOLDEN_UNITS.collect::<Vec<_>>(),
            "every unit once, in the node's monotonic order"
        );
        assert_real_page(&feed, &notary, &records);
        runs.push(pinned_chain(&records, incarnation));
    }
    assert_eq!(
        runs[0], runs[1],
        "the order does not depend on the interleaving"
    );
    assert_eq!(runs[0], golden, "two cores seal the single-core golden");
    assert_eq!(chain_bytes(&runs[0]), chain_bytes(&golden));
    assert_eq!(page_bytes(&notary, &runs[0]), page_bytes(&notary, &golden));
}
