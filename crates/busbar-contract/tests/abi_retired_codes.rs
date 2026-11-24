// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::abi::host::service::{may_pend, op, SERVICES};

#[test]
fn retired_host_service_slots_cannot_pend() {
    for slot in 13..=16 {
        assert!(!may_pend(slot), "retired slot {slot}");
    }
    assert!(may_pend(op::TRUST_SIGHT));
    assert!(may_pend(op::RECORDS_SECRET));
    assert!(!may_pend(op::TRUST_DUE));
    assert!(!may_pend(op::RANDOM_FILL));
    assert!(!may_pend(SERVICES));
}
