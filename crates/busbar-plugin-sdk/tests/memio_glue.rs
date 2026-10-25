// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The hyper glue busbar-transport-http and busbar-transport-grpc each keep a copy of (contracts doc,
//! "hyper glue"): the serializer's end mapped onto `memio::Ended` (both `Labels::end` sinks, transport-http
//! hub.rs and transport-grpc engine.rs at origin/dev) and the race of a future against a hyper sleep
//! (transport-grpc engine.rs `within`; transport-http client.rs's `within` is the same race plus its own
//! liveness check). Goldens: the plugins' own match arms and race order.
#![cfg(feature = "memio")]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_plugin_sdk::memio::{Ended, MemIo, within};
use hyper::rt::Timer as _;
use hyper::serialization::End;

#[test]
fn the_serializers_end_is_the_labels_end() {
    assert_eq!(Ended::from(End::Flush), Ended::Flush);
    assert_eq!(Ended::from(End::Shutdown), Ended::Shutdown);
    assert_eq!(Ended::from(End::Failed(8)), Ended::Failed(8));
    assert_eq!(Ended::from(End::Failed(0)), Ended::Failed(0));
}

/// Run `fut` raced against a sleep of `wait` on a fresh conn: the result after `run` at 0 and then at
/// `later_ns`.
fn raced<F>(wait: Duration, fut: F, later_ns: u64) -> (Option<Option<u32>>, Option<Option<u32>>)
where
    F: std::future::Future<Output = u32> + Send + 'static,
{
    let mut io = MemIo::new();
    let timer = io.timer();
    let seen = Arc::new(Mutex::new(None));
    let put = seen.clone();
    io.spawn(async move {
        let mut sleep = timer.sleep(wait);
        let got = within(&mut sleep, fut).await;
        *put.lock().unwrap() = Some(got);
    });
    io.run(0, 16);
    let first = *seen.lock().unwrap();
    io.run(later_ns, 16);
    let second = *seen.lock().unwrap();
    (first, second)
}

#[test]
fn a_ready_future_wins_and_a_passed_sleep_ends_the_wait() {
    assert_eq!(
        raced(Duration::from_millis(5), async { 7 }, 0),
        (Some(Some(7)), Some(Some(7)))
    );
    assert_eq!(
        raced(Duration::from_millis(5), std::future::pending(), 10_000_000),
        (None, Some(None))
    );
    // Both ready at once: the future is polled first, as both plugins do.
    assert_eq!(
        raced(Duration::ZERO, async { 9 }, 0),
        (Some(Some(9)), Some(Some(9)))
    );
}
