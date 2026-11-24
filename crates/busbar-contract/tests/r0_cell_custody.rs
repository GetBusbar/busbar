// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! R0 row appends must wipe an earlier allocation that held credential cells.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use busbar_contract::canary_scan::WipeProof;
use busbar_contract::persistence::cells::{self, table, Cell};
use busbar_contract::secure::SecureVec;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[test]
fn appending_to_a_credential_row_wipes_the_allocation_it_leaves() {
    let proof = WipeProof::new();
    let staging = proof.payload();
    let mut row = vec![table::CREDENTIAL];
    cells::encode(&[Cell::Blob(&staging)], &mut row);
    let original = row.as_ptr();
    let extra = [7; 4093];
    assert!(extra.len() > row.capacity());

    cells::encode(&[Cell::Blob(&extra)], &mut row);
    assert_ne!(row.as_ptr(), original);
    assert_eq!(row[0], table::CREDENTIAL);
    assert_eq!(
        cells::decode(&row[1..]).unwrap(),
        [Cell::Blob(&staging), Cell::Blob(&extra)]
    );

    drop(staging);
    drop(SecureVec::from(row));
    proof.assert_absent("R0 credential cell after append and final owner drop");
}
