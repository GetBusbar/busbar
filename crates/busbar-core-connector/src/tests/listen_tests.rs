// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host's stream listener against REAL clients on real sockets: an admitted socket is handed up
//! as it arrived, the cap closes the one past it, a dropped listener stops accepting, and accept
//! errors back off as 1.5.5's did.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream as Client;

use super::*;
use crate::support::worker;

fn stream(limits: AcceptLimits) -> Listening {
    Listening::bind_stream("127.0.0.1:0", limits).expect("binds")
}

/// 1.5.5's accept backoff: an aborted or interrupted accept retries at once; anything else backs
#[test]
fn accept_errors_back_off_as_1_5_5s_did() {
    worker().block_on(async {
        let mut l = stream(AcceptLimits::default());
        let emfile = std::io::Error::from_raw_os_error(libc::EMFILE);
        let aborted = std::io::Error::from(std::io::ErrorKind::ConnectionAborted);
        assert_eq!(l.next_delay(&aborted), None);
        let delays: Vec<_> = (0..8).map(|_| l.next_delay(&emfile).unwrap()).collect();
        assert_eq!(delays[0], Duration::from_millis(5));
        assert_eq!(delays[1], Duration::from_millis(10));
        assert_eq!(*delays.last().unwrap(), Duration::from_millis(250));
        assert_eq!(l.next_delay(&aborted), None);
        assert_eq!(l.next_delay(&emfile), Some(Duration::from_millis(5)));
    });
}

/// A STREAM listener (the root's own binds) hands each admitted socket up as it arrived, bytes
/// unread, and closes the one past its cap at once.
#[test]
fn a_stream_listener_hands_up_the_socket_as_it_arrived_under_the_cap() {
    worker().block_on(async {
        let mut l = stream(AcceptLimits {
            max_conns: 1,
            ..AcceptLimits::default()
        });
        let addr = l.local_addr();
        let mut c = Client::connect(addr).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        let a = l.admit().await;
        assert_eq!(a.peer.ip(), addr.ip());
        assert_eq!(l.live(), 1, "the kernel holds the slot while it serves");
        let mut s = tokio::net::TcpStream::from_std(a.stream).unwrap();
        let mut got = [0_u8; 16];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(
            &got, b"GET / HTTP/1.1\r\n",
            "the bytes as the client sent them"
        );

        let mut past = Client::connect(addr).await.unwrap();
        let polled = tokio::time::timeout(Duration::from_millis(300), l.admit()).await;
        assert!(polled.is_err(), "the one past the cap is never admitted");
        let mut buf = [0_u8; 4];
        let n = tokio::time::timeout(Duration::from_secs(2), past.read(&mut buf))
            .await
            .expect("closed at once")
            .unwrap_or(0);
        assert_eq!(n, 0);
        drop(a.hold);
        assert_eq!(l.live(), 0, "the slot frees with the served connection");
    });
}

/// PERF-3: a listener whose settings name no cap is bounded by the process's open-files limit, not
/// a fixed number (1.6.0 had 1,024; 1.5.5 had no cap and held 10,000 idle keep-alive connections).
/// Each admitted connection may hold one upstream socket while it is proxied, so the cap is half of
/// what the soft `RLIMIT_NOFILE` leaves once the descriptors open at boot are counted.
#[cfg(unix)]
#[test]
fn an_unset_cap_is_derived_from_the_open_files_limit() {
    let cap = default_max_conns();
    assert_eq!(AcceptLimits::default().max_conns, cap);
    let Some(soft) = rustix::process::getrlimit(rustix::process::Resource::Nofile).current else {
        assert_eq!(cap, usize::MAX, "no open-files limit: no derived cap");
        return;
    };
    let soft = usize::try_from(soft).unwrap_or(usize::MAX);
    assert!(
        (1..=soft / 2).contains(&cap),
        "cap {cap} is at most half of the soft open-files limit {soft}"
    );
    assert!(
        cap >= soft / 4,
        "cap {cap} leaves out only the descriptors open at boot (soft limit {soft})"
    );
}

/// Counted refusals, through the meter a [`ConnCount`] is made with.
static METERED: AtomicUsize = AtomicUsize::new(0);

fn meter() {
    METERED.fetch_add(1, Ordering::Relaxed);
}

/// The per-core listeners of one bind hold ONE cap between them (one [`ConnCount`]), and each
/// connection refused past it is counted and metered, not closed in silence.
#[test]
fn listeners_sharing_a_count_hold_one_cap_and_count_each_refusal() {
    worker().block_on(async {
        let count = Arc::new(ConnCount::new(meter));
        let limits = AcceptLimits {
            max_conns: 1,
            ..AcceptLimits::default()
        };
        let mut first =
            Listening::bind_stream_counted("127.0.0.1:0", limits, Arc::clone(&count)).unwrap();
        let mut second =
            Listening::bind_stream_counted("127.0.0.1:0", limits, Arc::clone(&count)).unwrap();
        let _held = Client::connect(first.local_addr()).await.unwrap();
        let a = first.admit().await;
        assert_eq!(count.live(), 1);
        assert_eq!(
            second.live(),
            1,
            "the second listener sees the first's slot"
        );

        let mut past = Client::connect(second.local_addr()).await.unwrap();
        let polled = tokio::time::timeout(Duration::from_millis(300), second.admit()).await;
        assert!(
            polled.is_err(),
            "the bind's cap is held across its listeners"
        );
        let mut buf = [0_u8; 4];
        let n = tokio::time::timeout(Duration::from_secs(2), past.read(&mut buf))
            .await
            .expect("closed at once")
            .unwrap_or(0);
        assert_eq!(n, 0);
        assert_eq!(count.refused(), 1, "the refusal is counted");
        assert_eq!(METERED.load(Ordering::Relaxed), 1, "and metered");
        drop(a.hold);
        assert_eq!(count.live(), 0, "the slot frees with the served connection");
    });
}

/// An admitted socket is handed up with TCP_NODELAY set, as 1.5.5 set it on every accepted connection,
/// plain and TLS (`tls.rs`, "TCP_NODELAY parity with axum::serve"): an answer that leaves in more than
/// one segment is never held behind the peer's delayed ACK (40 ms on Linux).
#[test]
fn an_admitted_stream_has_nodelay_set() {
    worker().block_on(async {
        let mut l = stream(AcceptLimits::default());
        let _client = Client::connect(l.local_addr()).await.unwrap();
        let a = l.admit().await;
        assert!(
            a.stream.nodelay().expect("TCP_NODELAY reads"),
            "the admitted socket is handed up with TCP_NODELAY set"
        );
    });
}

/// A dropped listener stops accepting at once.
#[test]
fn a_dropped_listener_stops_accepting_at_once() {
    worker().block_on(async {
        let l = stream(AcceptLimits::default());
        let addr = l.local_addr();
        let live = Client::connect(addr).await;
        assert!(live.is_ok(), "a live listener accepts");
        drop(live);
        drop(l);
        let after = Client::connect(addr).await;
        assert!(
            after.is_err(),
            "a dropped listener's address accepts nothing: {after:?}"
        );
    });
}

/// A dropped listener refuses at once even while its stop is still held (the root keeps every data core's stop for
/// the whole process: the core watch and the connection balancer). The stop's second descriptor of the socket is
/// closed with the listener, so the port leaves LISTEN: a new connection is refused, never queued unaccepted in a
/// backlog nobody drains (a drained node's data port black-holing callers until the process exits). The held stop
/// reads the dropped listener as out of service, and a stop or resume on it is a no-op.
#[test]
fn a_dropped_listener_refuses_while_its_stop_is_held() {
    worker().block_on(async {
        let l = stream(AcceptLimits::default());
        let addr = l.local_addr();
        let stop = l.stopper().expect("the stop is retained");
        drop(l);
        let after = tokio::time::timeout(Duration::from_secs(2), Client::connect(addr)).await;
        assert!(
            matches!(after, Ok(Err(_))),
            "a dropped listener's address refuses at once while its stop is held: {after:?}"
        );
        assert!(
            stop.is_stopped(),
            "a held stop reads its dropped listener as out of service"
        );
        stop.stop();
        stop.resume();
        let again = tokio::time::timeout(Duration::from_secs(2), Client::connect(addr)).await;
        assert!(
            matches!(again, Ok(Err(_))),
            "a stop or resume on a dropped listener opens nothing: {again:?}"
        );
    });
}

/// A connection queued on a listener that never accepted it is reset when the listener is dropped, even while its
/// stop is held: its caller learns at once, instead of waiting in a dead backlog for its own timeout.
#[cfg(target_os = "linux")]
#[test]
fn a_dropped_listener_resets_its_queue_while_its_stop_is_held() {
    use std::io::Read;
    worker().block_on(async {
        let l = stream(AcceptLimits::default());
        let addr = l.local_addr();
        let stop = l.stopper().expect("the stop is retained");
        let mut queued = std::net::TcpStream::connect(addr).expect("queued on the live listener");
        drop(l);
        queued
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let read = queued.read(&mut [0_u8; 1]);
        assert!(
            matches!(&read, Ok(0))
                || matches!(&read, Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset),
            "a connection queued on a dropped listener is reset, not left hanging: {read:?}"
        );
        drop(stop);
    });
}

/// The whole accept-backoff sequence, at the resolution tokio's timer sleeps (whole milliseconds,
/// rounded up): 5 ms doubling to the 250 ms cap, no jitter, no retry limit.
#[test]
fn the_accept_backoff_sequence_is_5ms_doubling_to_a_250ms_cap() {
    worker().block_on(async {
        let mut l = stream(AcceptLimits::default());
        let emfile = std::io::Error::from_raw_os_error(libc::EMFILE);
        let tick_ms = |d: Duration| d.as_nanos().div_ceil(1_000_000);
        let delays: Vec<_> = (0..64)
            .map(|_| tick_ms(l.next_delay(&emfile).unwrap()))
            .collect();
        let mut want = vec![5, 10, 20, 40, 80, 160];
        want.resize(64, 250);
        assert_eq!(delays, want);
    });
}

/// PROBE of the kernel the stop relies on (prints its readings; run with `--no-capture`): a `SO_REUSEPORT` listener
/// that never accepts keeps its share of new connections; shut down, it leaves the group, and the connections
/// already queued on it are reset unless `net.ipv4.tcp_migrate_req` is 1 (then the kernel moves them to another
/// listener of the group).
#[cfg(target_os = "linux")]
#[test]
fn probe_a_shut_reuseport_listener_leaves_the_group_and_resets_its_queue() {
    use std::io::Read;
    let listen = |port: u16| {
        let l = crate::socket::listen(&format!("127.0.0.1:{port}")).unwrap();
        l.set_nonblocking(true).unwrap();
        l
    };
    let drain = |l: &std::net::TcpListener| std::iter::from_fn(|| l.accept().ok()).count();
    let hung = listen(0);
    let port = hung.local_addr().unwrap().port();
    let live = listen(port);
    let migrate = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_migrate_req")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    let queued: Vec<_> = (0..64)
        .map(|_| std::net::TcpStream::connect(("127.0.0.1", port)).unwrap())
        .collect();
    std::thread::sleep(Duration::from_millis(50));
    let live_before = drain(&live);
    let on_hung = queued.len() - live_before;
    assert!(
        on_hung > 0,
        "a listener that never accepts still gets its share"
    );
    socket2::SockRef::from(&hung)
        .shutdown(std::net::Shutdown::Both)
        .unwrap();
    let after: Vec<_> = (0..64)
        .map(|_| std::net::TcpStream::connect(("127.0.0.1", port)).unwrap())
        .collect();
    std::thread::sleep(Duration::from_millis(50));
    let live_after = drain(&live);
    let reset = queued
        .iter()
        .filter(|c| {
            // A queued client the live listener drained was closed (EOF); one reset by the shut queue is RST.
            let mut c: &std::net::TcpStream = c;
            c.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
            matches!(c.read(&mut [0u8; 1]), Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset)
        })
        .count();
    println!(
        "probe: tcp_migrate_req={migrate} queued on the idle listener={on_hung}/64; after shutdown: new to the \
         live listener={live_after}/{} (migrated from the shut queue included), queued clients reset={reset}",
        after.len()
    );
    assert!(
        live_after >= after.len(),
        "every new connection reaches the listener still in the group"
    );
    if !migrate {
        assert!(
            reset >= on_hung,
            "without tcp_migrate_req the shut listener's queue is reset"
        );
    }
}

/// A resumed listener rejoins its `SO_REUSEPORT` group: stopped, every connection goes to the other listener;
/// resumed (its worker free again), it binds a new socket on its own worker and new connections reach it again.
#[cfg(target_os = "linux")]
#[test]
fn a_resumed_listener_rejoins_its_reuseport_group() {
    worker().block_on(async {
        let mut first = Listening::bind_stream("127.0.0.1:0", AcceptLimits::default()).unwrap();
        let port = first.local_addr().port();
        let mut second =
            Listening::bind_stream(&format!("127.0.0.1:{port}"), AcceptLimits::default()).unwrap();
        let stop = first.stopper().unwrap();
        stop.stop();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(first.poll_accept_stream(&mut cx).is_pending());
        std::thread::spawn(move || stop.resume()).join().unwrap();
        // The resumed listener's own task binds its new socket at its next poll.
        assert!(first.poll_accept_stream(&mut cx).is_pending());
        let clients: Vec<_> = (0..64)
            .map(|_| std::net::TcpStream::connect(("127.0.0.1", port)).unwrap())
            .collect();
        let (mut to_first, mut to_second) = (0, 0);
        for _ in 0..clients.len() {
            tokio::select! {
                _ = first.admit() => to_first += 1,
                _ = second.admit() => to_second += 1,
                () = tokio::time::sleep(Duration::from_secs(2)) => break,
            }
        }
        assert_eq!(
            to_first + to_second,
            clients.len(),
            "every connection is admitted"
        );
        assert!(
            to_first > 0,
            "the resumed listener takes its share again ({to_first} of 64)"
        );
    });
}

#[cfg(target_os = "linux")]
#[test]
fn a_new_stop_supersedes_a_resume_the_worker_has_not_taken() {
    worker().block_on(async {
        let mut listener = Listening::bind_stream("127.0.0.1:0", AcceptLimits::default()).unwrap();
        let stop = listener.stopper().unwrap();
        let mut cx = Context::from_waker(std::task::Waker::noop());

        stop.stop();
        stop.resume();
        stop.stop();
        assert!(listener.poll_accept_stream(&mut cx).is_pending());
        assert!(
            stop.is_stopped(),
            "the queued resume predates the latest stop"
        );

        stop.resume();
        assert!(listener.poll_accept_stream(&mut cx).is_pending());
        assert!(!stop.is_stopped(), "a new resume rejoins the listener");
    });
}

/// A stopped stream listener leaves its `SO_REUSEPORT` group: with two listeners on one port and the first stopped
/// from another thread (as the core watch stops a hung core's door), every new connection reaches the second.
#[cfg(target_os = "linux")]
#[test]
fn a_stopped_listener_leaves_its_reuseport_group() {
    worker().block_on(async {
        let mut first = Listening::bind_stream("127.0.0.1:0", AcceptLimits::default()).unwrap();
        let port = first.local_addr().port();
        let mut second =
            Listening::bind_stream(&format!("127.0.0.1:{port}"), AcceptLimits::default()).unwrap();
        let stop = first.stopper().unwrap();
        std::thread::spawn(move || stop.stop()).join().unwrap();
        let clients: Vec<_> = (0..32)
            .map(|_| std::net::TcpStream::connect(("127.0.0.1", port)).unwrap())
            .collect();
        for n in 0..clients.len() {
            assert!(
                tokio::time::timeout(Duration::from_secs(2), second.admit())
                    .await
                    .is_ok(),
                "connection {n} of {} did not reach the listener still in the group",
                clients.len()
            );
        }
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(
            first.poll_accept_stream(&mut cx).is_pending(),
            "a stopped listener admits nothing"
        );
    });
}

/// The published accept-backoff cap is 250 ms: twenty fd-exhaustion errors (EMFILE, os error 24) in a
/// row never wait longer than 250 ms, the doubling that would pass it (160 ms to 320 ms) is held at
/// exactly 250 ms, and every delay after it is exactly 250 ms.
#[test]
fn accept_backoff_cap_is_250_ms() {
    assert_eq!(AcceptBackoff::CAP, Duration::from_millis(250));
    let mut backoff = AcceptBackoff::default();
    let emfile = std::io::Error::from_raw_os_error(24);
    let delays: Vec<Duration> = (0..20)
        .map(|_| {
            backoff
                .next_delay(&emfile)
                .expect("fd exhaustion backs off")
        })
        .collect();
    assert!(
        delays.iter().all(|d| *d <= Duration::from_millis(250)),
        "no delay passes 250 ms: {delays:?}"
    );
    assert!(
        delays[5] < Duration::from_millis(250),
        "the sixth delay is still under the cap: {delays:?}"
    );
    assert_eq!(
        delays[6],
        Duration::from_millis(250),
        "the doubling past 250 ms is held at 250 ms"
    );
    assert_eq!(delays[19], Duration::from_millis(250));
}

/// The published default TLS handshake bound is 10 s when the settings name none: the listener's
/// default limits carry exactly ten seconds (not 9 s, not 11 s).
#[test]
fn default_handshake_timeout_is_ten_seconds_when_settings_name_none() {
    assert_eq!(DEFAULT_HANDSHAKE_TIMEOUT, Duration::from_secs(10));
    let limits = AcceptLimits::default();
    assert_eq!(limits.handshake_timeout, Duration::from_secs(10));
    assert!(limits.handshake_timeout > Duration::from_secs(9));
    assert!(limits.handshake_timeout < Duration::from_secs(11));
}

/// BUSBAR-9002 (its published page): on unix each data-plane worker runs its own accept loop, and
/// one whose accept fails persistently (fd exhaustion, EMFILE) says so once per backoff before it
/// sleeps. An aborted accept retries at once and says nothing.
#[test]
fn a_persistent_accept_failure_is_said_as_busbar_9002_once_per_backoff() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tracing::{field, span, Event, Metadata, Subscriber};

    struct Count(Arc<AtomicUsize>);
    impl Subscriber for Count {
        fn enabled(&self, metadata: &Metadata<'_>) -> bool {
            metadata.is_event() && metadata.fields().field("diag").is_some()
        }
        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }
        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}
        fn event(&self, event: &Event<'_>) {
            struct Visit<'a>(&'a AtomicUsize);
            impl field::Visit for Visit<'_> {
                fn record_debug(&mut self, field: &field::Field, value: &dyn std::fmt::Debug) {
                    if field.name() == "diag" && format!("{value:?}") == "BUSBAR-9002" {
                        self.0.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            event.record(&mut Visit(&self.0));
        }
    }

    let said = Arc::new(AtomicUsize::new(0));
    let read = Arc::clone(&said);
    tracing::subscriber::with_default(Count(said), || {
        worker().block_on(async {
            let mut l = stream(AcceptLimits::default());
            let emfile = std::io::Error::from_raw_os_error(libc::EMFILE);
            let aborted = std::io::Error::from(std::io::ErrorKind::ConnectionAborted);
            assert_eq!(l.next_delay(&aborted), None);
            assert_eq!(
                read.load(Ordering::Relaxed),
                0,
                "an aborted accept retries at once, unsaid"
            );
            assert!(l.next_delay(&emfile).is_some());
            assert!(l.next_delay(&emfile).is_some());
            assert_eq!(
                read.load(Ordering::Relaxed),
                2,
                "each backoff of a persistent accept failure is said as BUSBAR-9002"
            );
        });
    });
}

/// LIM-CAP at its published boundary (docs/configuration.md, "Connection cap": "the listener backs
/// off before it accepts again (5 ms, doubling to 250 ms; ...)"), on a real listener: every
/// connection arriving past its cap is closed and counted, and the backoff before each next accept
/// doubles from 5 ms and is held AT 250 ms, never above it, however many arrive. The root listener's
/// `CAP` (crates/busbar/src/root/listener.rs) is this same constant.
#[test]
fn a_listener_past_its_cap_backs_off_up_to_and_held_at_the_250_ms_cap() {
    use std::sync::Mutex;
    use tracing::{field, span, Event, Metadata, Subscriber};

    struct Backoffs(Arc<Mutex<Vec<u64>>>);
    impl Subscriber for Backoffs {
        fn enabled(&self, metadata: &Metadata<'_>) -> bool {
            metadata.is_event() && metadata.fields().field("backoff_ms").is_some()
        }
        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }
        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}
        fn event(&self, event: &Event<'_>) {
            struct Visit<'a>(&'a Mutex<Vec<u64>>);
            impl field::Visit for Visit<'_> {
                fn record_u64(&mut self, field: &field::Field, value: u64) {
                    if field.name() == "backoff_ms" {
                        self.0.lock().unwrap().push(value);
                    }
                }
                fn record_debug(&mut self, _: &field::Field, _: &dyn std::fmt::Debug) {}
            }
            event.record(&mut Visit(&self.0));
        }
    }

    const PAST: usize = 9;
    let said = Arc::new(Mutex::new(Vec::new()));
    let read = Arc::clone(&said);
    tracing::subscriber::with_default(Backoffs(said), || {
        worker().block_on(async {
            // Its own meter: `METERED` is another test's exact count.
            fn unmetered() {}
            let count = Arc::new(ConnCount::new(unmetered));
            // A cap of 0: every arrival is past it.
            let mut l = Listening::bind_stream_counted(
                "127.0.0.1:0",
                AcceptLimits {
                    max_conns: 0,
                    ..AcceptLimits::default()
                },
                Arc::clone(&count),
            )
            .unwrap();
            let addr = l.local_addr();
            let mut clients = Vec::new();
            for _ in 0..PAST {
                clients.push(Client::connect(addr).await.unwrap());
            }
            // 5 + 10 + 20 + 40 + 80 + 160 + 250 + 250 ms of backoff precede the ninth refusal.
            let polled = tokio::time::timeout(Duration::from_secs(3), l.admit()).await;
            assert!(polled.is_err(), "nothing past the cap is ever admitted");
            assert_eq!(
                count.refused(),
                PAST as u64,
                "each arrival refused and counted"
            );
            assert_eq!(count.live(), 0);
            for mut past in clients {
                let mut buf = [0_u8; 4];
                let n = tokio::time::timeout(Duration::from_secs(2), past.read(&mut buf))
                    .await
                    .expect("closed")
                    .unwrap_or(0);
                assert_eq!(n, 0, "closed without a byte");
            }
        });
    });
    let delays = read.lock().unwrap().clone();
    assert_eq!(delays.len(), PAST, "one backoff per refusal: {delays:?}");
    assert_eq!(delays[0], 5, "the first backoff is 5 ms: {delays:?}");
    assert!(
        delays[..6].windows(2).all(|w| w[1] > w[0]),
        "it doubles below the cap: {delays:?}"
    );
    assert!(delays[5] < 250, "160 ms is still under the cap: {delays:?}");
    let cap = u64::try_from(AcceptBackoff::CAP.as_millis()).unwrap();
    assert_eq!(cap, 250);
    assert!(
        delays[6..].iter().all(|d| *d == cap),
        "held at exactly the cap once reached: {delays:?}"
    );
    assert!(
        delays.iter().all(|d| *d <= cap),
        "never above the cap: {delays:?}"
    );
}

/// The published backoff values match the constants: docs/configuration.md states
/// "(5 ms, doubling to 250 ms" and the code holds `AcceptBackoff::FIRST` and `AcceptBackoff::CAP`.
#[test]
fn the_documented_accept_backoff_matches_first_and_cap() {
    let doc = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/configuration.md"),
    )
    .expect("docs/configuration.md reads");
    let stated = format!(
        "({} ms, doubling to {} ms",
        AcceptBackoff::FIRST.as_millis(),
        AcceptBackoff::CAP.as_millis()
    );
    assert_eq!(stated, "(5 ms, doubling to 250 ms");
    assert!(
        doc.contains(&stated),
        "docs/configuration.md states the accept backoff as {stated:?}"
    );
}
