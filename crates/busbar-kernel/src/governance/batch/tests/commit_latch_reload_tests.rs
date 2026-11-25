// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! FX-B2 (designer full read 23:15, area 2 CHANGE): a reload that SHORTENS the flush interval
//! must not false-trip the money latch. Money unsaved under the old, longer interval was waiting
//! for a tick on that interval; the old (longer) stall limit holds until the next committed batch,
//! and the new one applies from it.

use std::time::Duration;

use tokio::time::Instant;

use super::MoneyLatch;
use crate::config::limits::{BuildScope, LimitsResolved};

/// The configuration a test builds on this thread, with flush interval `ms`: the latch reads the
/// one published interval (`config::limits::flush_interval`), which a building scope overrides on
/// its own thread, as a config apply does.
fn interval(ms: u64) -> BuildScope {
    BuildScope::enter(&LimitsResolved {
        usage_flush_interval_ms: ms,
        ..LimitsResolved::default()
    })
}

#[test]
fn a_reload_that_shortens_the_interval_keeps_the_longer_limit_until_the_next_commit() {
    let start = Instant::now();
    let five_seconds = interval(5_000);
    let latch = MoneyLatch::new(10, start);
    assert_eq!(latch.limit(), Duration::from_secs(15), "3 x 5 s");
    // Money is unsaved from 1 s; the reload then shortens the interval to 100 ms (limit 2 s).
    latch.unsaved(start + Duration::from_secs(1));
    drop(five_seconds);
    let _reloaded = interval(100);
    assert!(
        !latch.observe(start + Duration::from_secs(4)),
        "3 s unsaved under a 15 s limit is no stall: the shorter limit waits for the next commit"
    );
    assert_eq!(
        latch.limit(),
        Duration::from_secs(15),
        "the old, longer limit holds until the next committed batch"
    );
    // The next batch commits: the new limit applies from it.
    latch.writer_holds(start + Duration::from_secs(5));
    latch.committed(start + Duration::from_secs(5));
    assert_eq!(
        latch.limit(),
        Duration::from_secs(2),
        "max(2 s, 3 x 100 ms)"
    );
    latch.unsaved(start + Duration::from_secs(5));
    assert!(!latch.observe(start + Duration::from_millis(6_900)));
    assert!(
        latch.observe(start + Duration::from_millis(7_100)),
        "past the new limit after the commit: stalled"
    );
}
