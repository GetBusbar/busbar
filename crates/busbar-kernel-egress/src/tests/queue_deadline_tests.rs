// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use std::sync::Arc;

#[test]
fn a_permit_waking_at_the_deadline_is_returned_before_breaker_admission() {
    let member = DestinationId::new(1);
    let capacity = MemberPermits::new([(member, Arc::new(tokio::sync::Semaphore::new(1)))]);
    let deadline = Deadline::at(50);
    for now in [49, 50, 51] {
        let permit = capacity
            .try_acquire(member)
            .expect("previous slot released");
        let wake = Wake {
            value: Some((member, permit)),
            at: Reading {
                wall_ns: 0,
                mono_ns: now,
            },
        };
        let won = timely_permit(wake, deadline);
        assert_eq!(won.is_some(), now < 50);
        drop(won);
    }
}
