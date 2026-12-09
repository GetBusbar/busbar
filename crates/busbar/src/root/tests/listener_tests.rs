// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The listener pieces that outlive the retired hyper/framed listener: accept backoff and the
//! per-worker connection balancer the native supervisor shares.

#[test]
fn accept_backoff_spins_only_on_per_connection_transients() {
    use std::io::{Error, ErrorKind};
    let mut b = super::AcceptBackoff::new();

    assert_eq!(
        b.next_delay(&Error::from(ErrorKind::ConnectionAborted)),
        None,
        "a per-connection transient must retry immediately"
    );
    assert_eq!(b.next_delay(&Error::from(ErrorKind::Interrupted)), None);

    let emfile = Error::from_raw_os_error(24);
    let first = b.next_delay(&emfile).expect("exhaustion must back off");
    assert_eq!(first, super::AcceptBackoff::FIRST);
    let second = b.next_delay(&emfile).expect("still failing");
    assert!(
        second > first,
        "the backoff must GROW: {first:?} -> {second:?}"
    );
    for _ in 0..20 {
        let d = b.next_delay(&emfile).expect("still failing");
        assert!(d <= super::AcceptBackoff::CAP, "capped at CAP, got {d:?}");
    }
    assert_eq!(b.next_delay(&emfile), Some(super::AcceptBackoff::CAP));

    b.reset();
    assert_eq!(b.next_delay(&emfile), Some(super::AcceptBackoff::FIRST));

    let _ = b.next_delay(&emfile);
    assert_eq!(
        b.next_delay(&Error::from(ErrorKind::ConnectionAborted)),
        None
    );
    assert_eq!(b.next_delay(&emfile), Some(super::AcceptBackoff::FIRST));
}

/// The socket accept path (non-unix, and tests) hands each admitted socket up with TCP_NODELAY set, as
/// 1.5.5 set it on every accepted connection.
#[tokio::test]
async fn an_admitted_stream_has_nodelay_set() {
    use busbar_core_connector::listen::Admits as _;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut admits = super::SocketAdmits::new(listener);
    let _client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let a = admits.admit().await;
    assert!(
        a.stream.nodelay().expect("TCP_NODELAY reads"),
        "the admitted socket is handed up with TCP_NODELAY set"
    );
}

async fn socket_pair(
    listener: &tokio::net::TcpListener,
) -> (
    tokio::net::TcpStream,
    tokio::net::TcpStream,
    std::net::SocketAddr,
) {
    let addr = listener.local_addr().unwrap();
    let client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (server, peer) = listener.accept().await.unwrap();
    (client, server, peer)
}

fn admitted(
    s: tokio::net::TcpStream,
    peer: std::net::SocketAddr,
) -> busbar_core_connector::listen::Admitted {
    busbar_core_connector::listen::Admitted {
        accepted_at: std::time::Instant::now(),
        stream: s.into_std().unwrap(),
        peer,
        hold: None,
    }
}

#[cfg(unix)]
#[tokio::test]
async fn handoff_skips_the_stopped_worker_and_preserves_accept_time() {
    use busbar_core_connector::listen::{AcceptLimits, Listening};
    let mut workers = super::ConnBalancer::build(3);
    let mut healthy = workers.pop().unwrap();
    let mut stopped = workers.pop().unwrap();
    let local = workers.pop().unwrap();
    let guards = [local.place_local(), local.place_local()];
    let listener = Listening::bind_stream("127.0.0.1:0", AcceptLimits::default()).unwrap();
    let stop = listener.stopper().unwrap();
    stopped.watch_listener(stop.clone());
    stop.stop();
    let incoming = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_client, socket, peer) = socket_pair(&incoming).await;
    let socket = admitted(socket, peer);
    let accepted_at = socket.accepted_at;
    assert!(local.try_hand_off(socket).is_none());
    assert_eq!(healthy.rx.try_recv().unwrap().accepted_at, accepted_at);
    assert!(stopped.rx.try_recv().is_err());
    drop((guards, healthy.adopt()));
}

#[tokio::test]
async fn balancer_hands_off_only_past_margin_and_counts_exactly() {
    let mut handles = super::ConnBalancer::build(3);
    let b2 = handles.pop().unwrap();
    let b1 = handles.pop().unwrap();
    let b0 = handles.pop().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();

    let (_c1, s1, p1) = socket_pair(&listener).await;
    let kept = b0.try_hand_off(admitted(s1, p1));
    assert!(kept.is_some(), "at equal load the connection stays local");
    let g1 = b0.place_local();

    let (_c2, s2, p2) = socket_pair(&listener).await;
    assert!(b0.try_hand_off(admitted(s2, p2)).is_some());
    let g2 = b0.place_local();

    let (_c3, s3, p3) = socket_pair(&listener).await;
    assert!(
        b0.try_hand_off(admitted(s3, p3)).is_none(),
        "at min+2 the connection must be handed to the least-loaded worker"
    );
    let others: u32 = [&b1, &b2]
        .iter()
        .map(|b| b.counts[b.me].0.load(std::sync::atomic::Ordering::Relaxed))
        .sum();
    assert_eq!(others, 1, "exactly one target counted the handoff");

    let target = if b1.counts[b1.me]
        .0
        .load(std::sync::atomic::Ordering::Relaxed)
        == 1
    {
        &b1
    } else {
        &b2
    };
    let g3 = target.adopt();
    drop(g3);
    drop(g2);
    drop(g1);
    let total: u32 = b0
        .counts
        .iter()
        .map(|c| c.0.load(std::sync::atomic::Ordering::Relaxed))
        .sum();
    assert_eq!(
        total, 0,
        "all guards dropped — every count must return to zero"
    );

    let mut local_guards = Vec::new();
    for _ in 0..2 {
        let (_c, s, p) = socket_pair(&listener).await;
        assert!(b0.try_hand_off(admitted(s, p)).is_some());
        local_guards.push(b0.place_local());
    }

    let mut fillers = Vec::new();
    loop {
        let (_c, s, p) = socket_pair(&listener).await;
        fillers.push(_c);
        match b0.txs[1].try_send(admitted(s, p)) {
            Ok(()) => continue,
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => break,
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                panic!("worker 1's channel must remain open for the full-channel fallback")
            }
        }
    }

    b2.counts[b2.me]
        .0
        .store(100, std::sync::atomic::Ordering::Relaxed);
    let before = b1.counts[b1.me]
        .0
        .load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        b0.counts[b0.me]
            .0
            .load(std::sync::atomic::Ordering::Relaxed),
        before + super::REBALANCE_MARGIN,
        "the local guards must keep the handoff threshold reached"
    );
    let (_c, s, p) = socket_pair(&listener).await;
    let kept = b0.try_hand_off(admitted(s, p));
    assert!(
        kept.is_some(),
        "a full target channel must fall back to serving locally, never dropping the connection"
    );
    assert_eq!(
        b1.counts[b1.me]
            .0
            .load(std::sync::atomic::Ordering::Relaxed),
        before,
        "the failed handoff must roll its increment back"
    );
    drop(local_guards);
    assert_eq!(
        b0.counts[b0.me]
            .0
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "releasing the local connections restores this worker's count"
    );
    drop(b1);
}

#[test]
fn recv_side_from_std_failure_releases_the_sender_increment() {
    let mut handles = super::ConnBalancer::build(2);
    let recv = handles.pop().unwrap();
    let _sender = handles.pop().unwrap();
    use std::sync::atomic::Ordering;

    let baseline = recv.counts[recv.me].0.load(Ordering::Relaxed);

    recv.counts[recv.me].0.fetch_add(1, Ordering::Relaxed);
    assert_eq!(recv.counts[recv.me].0.load(Ordering::Relaxed), baseline + 1);

    {
        let _guard = recv.adopt();
    }

    assert_eq!(
        recv.counts[recv.me].0.load(Ordering::Relaxed),
        baseline,
        "a from_std-failure continue must release the sender's increment, not strand it"
    );
}

/// A listener that subscribes to the shutdown broadcast after it was sent has missed the edge; it still stops
/// within the drain grace because `recv_shutdown` also watches the worker's shutdown LEVEL. Without that level
/// the late subscriber waits out the whole grace, so the level is what ends it.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_listener_subscribed_after_the_shutdown_broadcast_observes_the_level() {
    let grace = busbar_kernel::detached::DETACHED_DRAIN_GRACE;
    let (broadcast, _earlier) = tokio::sync::broadcast::channel::<()>(1);
    broadcast
        .send(())
        .expect("the earlier receiver holds the broadcast open");

    let missed = tokio::time::timeout(grace, crate::recv_shutdown(broadcast.subscribe())).await;
    assert!(
        missed.is_err(),
        "with no worker shutdown level, a receiver subscribed after the broadcast sees nothing"
    );

    let (shutdown, stopped) = tokio::sync::watch::channel(false);
    busbar_kernel::detached::set_worker_shutdown(stopped);
    shutdown
        .send(true)
        .expect("the worker's shutdown receiver is held");
    tokio::time::timeout(grace, crate::recv_shutdown(broadcast.subscribe()))
        .await
        .expect("a late listener cannot miss the process shutdown");
}

/// BUSBAR-9002: an accept loop failing persistently (descriptor exhaustion) backs off and logs one
/// WARN diagnostic per backed-off failure, with the error and the published first delay (5 ms); a
/// per-connection transient logs none and does not sleep.
#[tokio::test(start_paused = true)]
async fn a_tls_accept_loop_failing_persistently_backs_off_and_warns_busbar_9002() {
    use std::io::{Error, ErrorKind};
    let (guard, captured) = crate::root::test_plugins::capture_logs();
    let mut backoff = super::AcceptBackoff::new();
    let slept = tokio::time::Instant::now();
    backoff
        .absorb("tls", &Error::from(ErrorKind::ConnectionAborted))
        .await;
    assert_eq!(
        slept.elapsed(),
        std::time::Duration::ZERO,
        "a per-connection transient retries at once"
    );
    backoff.absorb("tls", &Error::from_raw_os_error(24)).await;
    assert_eq!(
        slept.elapsed(),
        super::AcceptBackoff::FIRST,
        "the first persistent failure sleeps the first delay"
    );
    drop(guard);
    let logged = crate::root::test_plugins::captured_text(&captured);
    assert_eq!(
        logged.matches("BUSBAR-9002").count(),
        1,
        "exactly one BUSBAR-9002 line: {logged}"
    );
    assert!(logged.contains("WARN"), "{logged}");
    assert!(logged.contains("backoff_ms=5"), "{logged}");
}

const SECOND_NS: u64 = 1_000_000_000;

/// BODY_THROUGHPUT_GRACE is 10 s: a body is not judged against the throughput floor until it has
/// been read for more than 10 s, so with no byte at all a read of exactly 10 s still stands and one
/// a nanosecond past 10 s trips the floor.
#[test]
fn body_throughput_grace_fires_at_its_published_value() {
    assert_eq!(
        super::BODY_THROUGHPUT_GRACE,
        std::time::Duration::from_secs(10)
    );
    assert!(super::check_body_bounds(0, 9 * SECOND_NS, 0).is_none());
    assert!(super::check_body_bounds(0, 10 * SECOND_NS, 0).is_none());
    assert!(matches!(
        super::check_body_bounds(0, 10 * SECOND_NS + 1, 0),
        Some(super::BodyBoundExceeded::Throughput)
    ));
    assert!(matches!(
        super::check_body_bounds(0, 11 * SECOND_NS, 0),
        Some(super::BodyBoundExceeded::Throughput)
    ));
}

/// MIN_BODY_THROUGHPUT_BYTES_PER_SEC is 1024: after the grace a body must have delivered 1024
/// bytes for every whole second read; exactly that is accepted, one byte fewer is refused, and the
/// total read deadline is the translate-body cap over 1024 bytes per second.
#[test]
fn min_body_throughput_bytes_per_sec_admits_n_and_refuses_n_plus_one() {
    assert_eq!(super::MIN_BODY_THROUGHPUT_BYTES_PER_SEC, 1024);
    let elapsed = 20 * SECOND_NS;
    assert!(super::check_body_bounds(0, elapsed, 20 * 1024).is_none());
    assert!(super::check_body_bounds(0, elapsed, 20 * 1024 + 1).is_none());
    assert!(matches!(
        super::check_body_bounds(0, elapsed, 20 * 1024 - 1),
        Some(super::BodyBoundExceeded::Throughput)
    ));
    assert_eq!(
        super::total_body_deadline(),
        std::time::Duration::from_secs(
            busbar_kernel_egress::upstream::max_translate_body_bytes() as u64 / 1024
        )
    );
}

mod limit_bounds {
    use std::io::Error;
    use std::time::Duration;

    use super::super::AcceptBackoff;

    /// The accept backoff's FIRST delay (the core connector's `AcceptBackoff::FIRST`) is 5 ms: the
    /// first exhaustion waits exactly 5 ms, the next one 10 ms, and a reset starts at 5 ms again.
    #[test]
    fn first_listener_fires_at_its_published_value() {
        assert_eq!(AcceptBackoff::FIRST, Duration::from_millis(5));
        let emfile = Error::from_raw_os_error(24);
        let mut b = AcceptBackoff::new();
        assert_eq!(b.next_delay(&emfile), Some(Duration::from_millis(5)));
        assert_eq!(b.next_delay(&emfile), Some(Duration::from_millis(10)));
        b.reset();
        assert_eq!(b.next_delay(&emfile), Some(Duration::from_millis(5)));
    }

    /// The accept backoff's CAP (the core connector's `AcceptBackoff::CAP`) is 250 ms: the
    /// doubling delays 5..160 ms stay under it, the next (320 ms uncapped) is exactly 250 ms, and
    /// every later one stays 250 ms.
    #[test]
    fn cap_listener_admits_n_and_refuses_n_plus_one() {
        assert_eq!(AcceptBackoff::CAP, Duration::from_millis(250));
        let emfile = Error::from_raw_os_error(24);
        let mut b = AcceptBackoff::new();
        for ms in [5, 10, 20, 40, 80, 160] {
            assert_eq!(b.next_delay(&emfile), Some(Duration::from_millis(ms)));
        }
        for _ in 0..5 {
            assert_eq!(b.next_delay(&emfile), Some(Duration::from_millis(250)));
        }
    }
}
