// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CUT_SETTLE_RETRY: at stop, an unresolved journal cut is re-driven after a 50 ms wait.

use super::*;
use std::time::Duration;

#[tokio::test(start_paused = true)]
async fn cut_settle_retry_waits_50_ms_and_not_a_millisecond_less() {
    assert_eq!(CUT_SETTLE_RETRY, Duration::from_millis(50));
    let pause = tokio::spawn(cut_settle_pause());
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_millis(49)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert!(!pause.is_finished(), "49 ms in, the pause is still running");
    tokio::time::advance(Duration::from_millis(1)).await;
    pause.await.expect("the pause ends at 50 ms");
}
