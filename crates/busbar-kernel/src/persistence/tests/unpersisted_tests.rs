// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The process-scoped table a store-less boot runs core on (UD-09): it admits core's own startup
//! exactly as a store does, declares itself ephemeral, and is a new, empty dataset in every process.

use super::Unpersisted;
use crate::persistence::{
    facade::Limits,
    startup::{Progress, Startup},
};
use busbar_contract::persistence::{Durability, PersistenceBackend};
use std::sync::Arc;

fn limits() -> Limits {
    Limits {
        pending_operations: 16,
        conflict_retries: 4,
        scan_items: 64,
        scan_bytes: 64 * 1024,
    }
}

#[tokio::test]
async fn core_startup_admits_over_the_process_table_and_it_says_it_keeps_nothing() {
    let table = Unpersisted::open().expect("the process table opens");
    assert_eq!(table.info().durability, Durability::Ephemeral);
    let backend: Arc<dyn PersistenceBackend> = table;
    let mut startup = Startup::new(backend, limits(), true).expect("startup over the table");
    let mut admitted = false;
    for _ in 0..16 {
        if startup.advance().await.expect("startup advances") == Progress::Admitted {
            admitted = true;
            break;
        }
    }
    assert!(
        admitted,
        "core's startup is admitted over the process table"
    );
    let store = startup.store().expect("the admitted core store");
    assert_eq!(store.info().durability, Durability::Ephemeral);
}

#[test]
fn every_process_table_is_its_own_dataset() {
    let one = Unpersisted::open().expect("one table").info();
    let two = Unpersisted::open().expect("another table").info();
    assert_ne!(
        one.dataset, two.dataset,
        "nothing carries between processes"
    );
    assert_ne!(one.dataset.0, [0; 16]);
}

/// SEC-REVIEW-P2: a seat verify with no trust book approves every configured member. A store-less node
/// never runs one: its trust decision record binds to the process table as it binds to a store
/// (`boot::hydrate_all`), so the node's planes get a book, and a registration whose plane declares trust
/// keys is refused until the operator approves what was sighted, exactly as on a node with a store.
#[tokio::test]
async fn a_store_less_node_refuses_a_never_sighted_or_unapproved_member_at_its_seat_verify() {
    use crate::plane_driver::verify_step::{SeatVerify, Unverified};
    use crate::trust::book::{Distrust, TrustBook};
    use crate::trust::plane_book::{CoreTrustBook, TrustAudit};
    use crate::trust::reverify::Policy;
    use crate::trust::section::{DeclaredPin, TrustEntry};

    let backend: Arc<dyn PersistenceBackend> = Unpersisted::open().expect("the process table");
    let mut startup = Startup::new(backend, limits(), true).expect("startup over the table");
    while startup.advance().await.expect("startup advances") != Progress::Admitted {}
    let core = startup.store().expect("the admitted core store");
    assert_eq!(
        core.info().durability,
        busbar_contract::persistence::Durability::Ephemeral,
        "the node runs on its process table, which keeps nothing past the process"
    );

    let record = Arc::new(crate::trust::demotion::DemotionRecord::new());
    record
        .set_store(core)
        .expect("the trust decision record binds to the process table");
    assert!(
        record.bound(),
        "a store-less node keeps its trust decisions for the process"
    );
    let trust = CoreTrustBook::new(
        Arc::new(TrustBook::default()),
        record,
        Arc::new(TrustAudit::tracing()),
        crate::store::now_ms,
    );
    let entry = TrustEntry {
        pin: Some(DeclaredPin {
            mechanism: "fingerprint".into(),
            root: false,
            peer_key: false,
            key: None,
            fingerprint: Some("sha256:declared".into()),
        }),
        policy: Policy {
            ttl_ms: 0,
            recovery_backoff_ms: 0,
        },
        approved: Default::default(),
    };
    let instance: Arc<str> = Arc::from("alpha");
    trust
        .judge()
        .admit(&instance, [("up".to_owned(), entry)], []);

    let verify = SeatVerify::new(Some(Arc::clone(trust.judge())), "alpha");
    // With no book this member would be approved by config (`Origin::Config`): the book decides.
    let never_sighted = verify.member("up", 0);
    assert!(
        matches!(never_sighted, Err(Unverified::Distrusted(ref why)) if *why != Distrust::Unknown),
        "a never-sighted, unapproved registration is refused by the book on a store-less node: \
         {never_sighted:?}"
    );
    let _ = trust.judge().sight("alpha", "up", "sha256:seen", 1);
    let sighted = verify.member("up", 0);
    assert!(
        matches!(sighted, Err(Unverified::Distrusted(_))),
        "a sighted but unapproved registration is still refused on a store-less node: {sighted:?}"
    );
    assert!(
        SeatVerify::new(None, "alpha").member("up", 0).is_ok(),
        "the hole SEC-REVIEW-P2 names: with no book a configured member is approved, which a \
         store-less node never runs (it binds its record above, and refuses to serve without one)"
    );
}

#[tokio::test]
async fn a_matching_row_that_cannot_fit_is_not_end_of_scan() {
    use busbar_contract::persistence::{Address, Failure, NamespaceId, Scan};
    use busbar_contract::Secret;
    let table = Unpersisted::open().unwrap();
    let namespace = NamespaceId([7; 16]);
    let address = |key: &[u8]| Address {
        namespace: namespace.0,
        key: key.to_vec(),
    };
    table
        .lock()
        .rows
        .insert(address(b"a"), Secret::new(vec![1]));
    table
        .lock()
        .rows
        .insert(address(b"b"), Secret::new(vec![2; 8]));
    let scan = |after, max_bytes| {
        Arc::new(Scan {
            dataset: table.info().dataset,
            namespace,
            prefix: vec![],
            after,
            generation: None,
            allow_change: false,
            max_items: 2,
            max_bytes,
        })
    };
    let first = table.scan(scan(None, 2)).await.unwrap();
    assert_eq!(first.next.as_deref(), Some(&b"a"[..]));
    assert!(matches!(
        table.scan(scan(first.next.clone(), 2)).await,
        Err(Failure::Refused)
    ));
    let second = table.scan(scan(first.next, 9)).await.unwrap();
    assert_eq!(second.rows.len(), 1);
    assert!(second.next.is_none());
}
