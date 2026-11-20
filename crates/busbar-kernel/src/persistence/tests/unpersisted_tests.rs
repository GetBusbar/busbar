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
