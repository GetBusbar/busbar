// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SWITCH boot step (D1): a pre-release custody scan that cannot complete refuses the boot,
//! coded; it is never read as "none found".

use busbar_contract::kinds::StoreError;
use busbar_kernel::governance::persistence::custody_leftover::CustodyLeftover;

use super::refuse_leftover_custody;

/// A store whose generation moves on every page answers StaleScan after the scan's bounded
/// retries (B5D: `StoreError::Rejected("custody scan: StaleScan")`): the boot is refused.
#[test]
fn a_store_that_changes_generation_on_every_page_refuses_the_boot() {
    let refused =
        refuse_leftover_custody(Err(StoreError::Rejected("custody scan: StaleScan".into())))
            .expect_err("a scan that could not complete never passes as none found");
    assert!(refused.contains("could not complete"), "{refused}");
    assert!(refused.contains("StaleScan"), "{refused}");
    for unavailable in [StoreError::Unavailable, StoreError::Timeout] {
        assert!(refuse_leftover_custody(Err(unavailable)).is_err());
    }
}

#[test]
fn leftover_custody_refuses_with_busbar_9029_and_none_found_passes() {
    assert_eq!(refuse_leftover_custody(Ok(None)), Ok(()));
    let refused = refuse_leftover_custody(Ok(Some(CustodyLeftover {
        namespace: "busbar.unitcp.v1",
        count: 2,
        more: false,
        first_key: Vec::new(),
    })))
    .expect_err("custody refuses");
    assert!(refused.contains("BUSBAR-9029"), "{refused}");
}
