// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The answer side of a connection ([`crate::carriers::Respond`]).

use super::*;

/// An answer that is never upgraded: only the required methods.
#[derive(Default)]
struct Plain {
    cut: bool,
}

impl Respond for Plain {
    fn emit(&mut self, _pieces: u32, _arg: u32, _parts: &[&[u8]]) -> Result<(), String> {
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn cut(&mut self) {
        self.cut = true;
    }
}

#[test]
fn an_answer_with_no_message_session_is_never_upgraded_and_its_caller_is_gone() {
    let mut plain = Plain::default();
    assert!(!plain.upgrade());
    let runtime = crate::rt::current_thread().expect("a runtime");
    assert_eq!(runtime.block_on(plain.message()), Msg::Gone);
    plain.close(busbar_plugin_sdk::transport::CR_DRAIN);
    assert!(plain.cut, "core's close of a plain answer cuts it");
}

#[test]
fn inbox_recycle_drops_body_capacity_for_idle_connections() {
    let mut inbox = Inbox::default();
    let req = Request {
        body: vec![0u8; 4096],
        ..Request::default()
    };
    inbox.recycle(req);
    let retained = inbox.spare.as_ref().map_or(0, |r| r.body.capacity());
    assert_eq!(
        retained, 0,
        "recycled spare Request must not retain uncharged body allocation across idle connections"
    );
}

#[test]
fn slowloris_head_deadline_fires_promptly_on_silent_socket() {
    let rt = crate::rt::current_thread().expect("rt");
    rt.block_on(async {
        let (mut server, _client) = tokio::io::duplex(64);
        let mut buf = [0u8; 64];
        let mut sleep = new_timer();
        let start = tokio::time::Instant::now();
        let head_due = Some(start + Duration::from_millis(40));
        let step = read_or_wake(&mut server, &mut buf, None, head_due, &mut sleep).await;
        assert!(
            matches!(step, ReadStep::Deadline),
            "silent socket must trip head deadline"
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "head deadline must fire promptly"
        );

        // Transport wake later than deadline still fires Deadline first.
        let later_wake = Some(vt::mono().saturating_add(5_000_000_000));
        let step2 = read_or_wake(
            &mut server,
            &mut buf,
            later_wake,
            Some(tokio::time::Instant::now() + Duration::from_millis(30)),
            &mut sleep,
        )
        .await;
        assert!(
            matches!(step2, ReadStep::Deadline),
            "earlier head deadline must win over later transport wake"
        );

        // Transport wake earlier than deadline fires Wake without swallowing Deadline.
        let early_wake = Some(vt::mono().saturating_add(20_000_000));
        let step3 = read_or_wake(
            &mut server,
            &mut buf,
            early_wake,
            Some(tokio::time::Instant::now() + Duration::from_secs(5)),
            &mut sleep,
        )
        .await;
        assert!(
            matches!(step3, ReadStep::Wake),
            "earlier transport wake must fire Wake"
        );
    });
}

#[test]
fn h2_idle_deadline_arms_only_when_idle_and_is_not_extended_by_control_frames() {
    let rt = crate::rt::current_thread().expect("rt");
    rt.block_on(async {
        let mut inbox = Inbox::default();
        let read_timeout = Duration::from_millis(40);
        let now = tokio::time::Instant::now();
        let mut idle_due = None;

        // While head_due is active, idle_due stays None and head_due is returned.
        let mut head_due = Some(now + Duration::from_secs(5));
        assert_eq!(
            h2_next_deadline(head_due, &mut idle_due, 0, &inbox, read_timeout),
            head_due
        );
        assert!(idle_due.is_none());

        // clear_head_due consumes saw_head once so keep-alive re-armed deadlines aren't cleared by stale state.
        inbox.saw_head = true;
        inbox.clear_head_due(&mut head_due);
        assert!(head_due.is_none());
        let rearmed = Some(now + Duration::from_secs(5));
        head_due = rearmed;
        inbox.clear_head_due(&mut head_due);
        assert_eq!(
            head_due, rearmed,
            "stale saw_head must not clear a re-armed keep-alive head deadline"
        );

        // With an active task, idle_due stays None.
        assert!(h2_next_deadline(None, &mut idle_due, 1, &inbox, read_timeout).is_none());
        assert!(idle_due.is_none());

        // With no active tasks and no open/done requests, idle_due arms once.
        let first = h2_next_deadline(None, &mut idle_due, 0, &inbox, read_timeout)
            .expect("idle timer armed");
        tokio::time::sleep(Duration::from_millis(10)).await;
        // Repeated polls (e.g. after control frames) must NOT extend idle_due.
        let second = h2_next_deadline(None, &mut idle_due, 0, &inbox, read_timeout)
            .expect("idle timer stays armed");
        assert_eq!(
            first, second,
            "control frames must not extend h2 idle timer"
        );

        // Stalled silent socket expires at idle_due promptly.
        let (mut server, _client) = tokio::io::duplex(64);
        let mut buf = [0u8; 64];
        let mut sleep = new_timer();
        let step = read_or_wake(&mut server, &mut buf, None, Some(second), &mut sleep).await;
        assert!(
            matches!(step, ReadStep::Deadline),
            "idle h2 connection must close promptly on deadline"
        );
    });
}

#[test]
fn body_read_floor_rejects_slow_trickle_and_releases_budget() {
    let budget: &'static BodyBudget = Box::leak(Box::new(BodyBudget::new(64 * 1024)));
    let mut inbox = Inbox {
        budget: Some(budget),
        body_floor_grace: Some(Duration::from_secs(10)),
        body_min_bps: Some(1024),
        ..Inbox::default()
    };
    let t0 = Instant::now();
    inbox.take_at(
        Event::Head {
            stream: 1,
            end: false,
            head: Records::new(&[]),
        },
        t0,
    );
    assert!(inbox.saw_head);
    // Within grace period, small chunk is allowed.
    inbox.take_at(
        Event::Body {
            stream: 1,
            flags: 0,
            bytes: &[b'x'; 512],
        },
        t0 + Duration::from_secs(5),
    );
    assert!(!inbox.body_timed_out);
    assert_eq!(budget.used(), 512);
    // The floor's own deadline (the grace, 512 bytes being less than it buys), far before the next piece is overdue.
    let floor = t0 + Duration::from_secs(10) + Duration::from_millis(1);
    let due = inbox.next_body_deadline(Duration::from_secs(3600));
    assert_eq!(due, Some(tokio::time::Instant::from_std(floor)));

    // At 12 s total elapsed, required bytes >= 12 * 1024 = 12288, but only 612 received -> fail!
    inbox.take_at(
        Event::Body {
            stream: 1,
            flags: 0,
            bytes: &[b'y'; 100],
        },
        t0 + Duration::from_secs(12),
    );
    assert!(
        inbox.body_timed_out,
        "trickle below 1 KiB/s after grace must trip body_timed_out"
    );
    assert_eq!(
        budget.used(),
        0,
        "timed-out body must release its charged budget bytes"
    );
    assert_eq!(inbox.open_body_bytes, 0);

    // Fast body at >= 1 KiB/s succeeds cleanly.
    let mut fast = Inbox {
        budget: Some(budget),
        body_floor_grace: Some(Duration::from_secs(10)),
        body_min_bps: Some(1024),
        ..Inbox::default()
    };
    fast.take_at(
        Event::Head {
            stream: 2,
            end: false,
            head: Records::new(&[]),
        },
        t0,
    );
    let chunk = vec![b'z'; 16 * 1024];
    fast.take_at(
        Event::Body {
            stream: 2,
            flags: 0,
            bytes: &chunk,
        },
        t0 + Duration::from_secs(12),
    );
    fast.take_at(Event::End(2), t0 + Duration::from_secs(12));
    assert!(!fast.body_timed_out);
    assert_eq!(budget.used(), 16 * 1024);
    drop(fast);
    assert_eq!(budget.used(), 0);
}

#[test]
fn process_body_budget_marks_exhaustion_distinct_from_413_and_releases_on_all_paths() {
    let budget: &'static BodyBudget = Box::leak(Box::new(BodyBudget::new(4096)));
    let mut a = Inbox {
        budget: Some(budget),
        max_body: 16 * 1024,
        ..Inbox::default()
    };
    let mut b = Inbox {
        budget: Some(budget),
        max_body: 16 * 1024,
        ..Inbox::default()
    };

    // Connection A buffers 3072 bytes.
    a.take(Event::Head {
        stream: 1,
        end: false,
        head: Records::new(&[]),
    });
    a.take(Event::Body {
        stream: 1,
        flags: 0,
        bytes: &[b'a'; 3072],
    });
    assert_eq!(budget.used(), 3072);

    // Connection B buffers 512 bytes (3584 total), then 1024 more exceeds 4096 cap -> budget_exhausted!
    b.take(Event::Head {
        stream: 1,
        end: false,
        head: Records::new(&[]),
    });
    b.take(Event::Body {
        stream: 1,
        flags: 0,
        bytes: &[b'b'; 512],
    });
    assert_eq!(budget.used(), 3584);
    b.take(Event::Body {
        stream: 1,
        flags: 0,
        bytes: &[b'b'; 1024],
    });
    // B's prior 512 bytes must be released immediately on exhaustion.
    assert_eq!(budget.used(), 3072);
    b.take(Event::End(1));
    let req_b = b.done.pop_front().expect("B request finished");
    assert!(
        req_b.budget_exhausted,
        "global budget exhaustion must set budget_exhausted (503)"
    );
    assert!(
        !req_b.over,
        "global budget exhaustion must stay distinct from per-request max_body (413)"
    );
    assert!(req_b.body.is_empty());

    // Complete A, serve + release_held + recycle -> releases A's 3072 bytes cleanly.
    a.take(Event::End(1));
    assert_eq!(budget.used(), 3072);
    let req_a = a.done.pop_front().expect("A request finished");
    assert!(!req_a.budget_exhausted && !req_a.over);
    a.release_held(req_a.body.len());
    a.recycle(req_a);
    assert_eq!(budget.used(), 0, "recycle must release budget charge");

    // Reset releases both open and done requests.
    a.take(Event::Head {
        stream: 2,
        end: false,
        head: Records::new(&[]),
    });
    a.take(Event::Body {
        stream: 2,
        flags: 0,
        bytes: &[b'c'; 1000],
    });
    a.take(Event::Head {
        stream: 3,
        end: false,
        head: Records::new(&[]),
    });
    a.take(Event::Body {
        stream: 3,
        flags: 0,
        bytes: &[b'd'; 1200],
    });
    a.take(Event::End(3));
    assert_eq!(budget.used(), 2200);
    a.take(Event::Reset(2, false));
    assert_eq!(budget.used(), 1200, "Reset on open stream must release");
    a.take(Event::Reset(3, false));
    assert_eq!(budget.used(), 0, "Reset on done stream must release");

    // Drain (done.clear()) and Drop of Inbox release without leak or underflow.
    a.take(Event::Head {
        stream: 4,
        end: false,
        head: Records::new(&[]),
    });
    a.take(Event::Body {
        stream: 4,
        flags: 0,
        bytes: &[b'e'; 900],
    });
    a.take(Event::End(4));
    assert_eq!(budget.used(), 900);
    a.done.clear();
    assert_eq!(budget.used(), 0, "drain clear must release via RAII Drop");

    a.take(Event::Head {
        stream: 5,
        end: false,
        head: Records::new(&[]),
    });
    a.take(Event::Body {
        stream: 5,
        flags: 0,
        bytes: &[b'f'; 700],
    });
    assert_eq!(budget.used(), 700);
    drop(a);
    assert_eq!(budget.used(), 0, "Inbox Drop must release open bodies");

    // Extra release never underflows.
    budget.release(9999);
    assert_eq!(budget.used(), 0);

    // Reserve holds back bytes for reserve=0 listeners (e.g. admin).
    assert!(budget.try_charge(3000, 1096));
    assert!(
        !budget.try_charge(1, 1096),
        "data listener cannot consume admin reserve"
    );
    assert!(
        budget.try_charge(1096, 0),
        "reserve=0 listener can use reserved slice"
    );
    budget.release(4096);
    assert_eq!(budget.used(), 0);
}

#[test]
fn input_buf_faults_on_two_consecutive_zero_taken_and_caps_at_1mib() {
    // Two consecutive TAKEN == 0 on non-empty input must fault.
    let mut input = InputBuf::default();
    feed_chunks(&mut input, b"partial", |_| Ok(0)).expect("first TAKEN 0 buffers");
    assert_eq!(input.buf.as_slice(), b"partial");
    let err = feed_chunks(&mut input, b"more", |_| Ok(0))
        .expect_err("second consecutive TAKEN 0 must fault");
    assert!(
        err.contains("TAKEN 0 twice"),
        "unexpected error message: {err}"
    );
    assert!(input.is_empty(), "fault clears unconsumed buffer");

    // Progress (taken > 0) resets the consecutive zero-taken counter.
    let mut ok = InputBuf::default();
    feed_chunks(&mut ok, b"ab", |_| Ok(0)).expect("first 0 ok");
    let mut took = 0usize;
    feed_chunks(&mut ok, b"cd", |s| {
        if took == 0 {
            took += 2;
            Ok(2)
        } else {
            assert_eq!(s, b"cd");
            Ok(0)
        }
    })
    .expect("progress resets zero_taken before next 0");
    assert_eq!(ok.buf.as_slice(), b"cd");

    // Exceeding INPUT_CAP (1 MiB) faults on staging and on initial tail.
    let mut capped = InputBuf::default();
    let big = vec![b'k'; INPUT_CAP];
    feed_chunks(&mut capped, &big, |_| Ok(0)).expect("exact 1 MiB fits");
    let cap_err = feed_chunks(&mut capped, b"x", |_| Ok(1)).expect_err("1 MiB + 1 byte must fault");
    assert!(cap_err.contains("1 MiB"), "unexpected error: {cap_err}");
    assert!(capped.is_empty());

    let mut huge_first = InputBuf::default();
    let over = vec![b'm'; INPUT_CAP + 1];
    let over_err = feed_chunks(&mut huge_first, &over, |_| Ok(0))
        .expect_err("initial tail > 1 MiB must fault");
    assert!(over_err.contains("1 MiB"), "unexpected error: {over_err}");
}

#[test]
fn cleartext_alpn_only_maps_h2c_and_clears_tls_alpn_tokens() {
    assert_eq!(cleartext_alpn("h2c"), "h2");
    assert_eq!(cleartext_alpn("h2"), "");
    assert_eq!(cleartext_alpn(""), "");
}

/// The next request of `inbox`, its body `mib` MiB sent one at a time.
fn fill(inbox: &mut Inbox, mib: usize) -> WipedRequest {
    let chunk = vec![b'a'; 1024 * 1024];
    inbox.take(Event::Head {
        stream: 1,
        end: false,
        head: Records::new(&[]),
    });
    for _ in 0..mib {
        inbox.take(Event::Body {
            stream: 1,
            flags: 0,
            bytes: &chunk,
        });
    }
    inbox.take(Event::End(1));
    inbox.done.pop_front().expect("request read")
}

#[test]
fn one_source_holds_at_most_64_mib_of_buffered_bodies_across_connections() {
    let budget: &'static BodyBudget = Box::leak(Box::new(BodyBudget::new(1 << 30)));
    let from = |ip: &str| Inbox {
        budget: Some(budget),
        peer: Some(ip.parse().expect("ip")),
        ..Inbox::default()
    };
    let (mut a, mut b, mut c) = (from("192.0.2.71"), from("192.0.2.71"), from("192.0.2.71"));
    let first = fill(&mut a, 32);
    let second = fill(&mut b, 32);
    assert!(!first.budget_exhausted && !second.budget_exhausted);
    assert!(
        fill(&mut c, 1).budget_exhausted,
        "a 65th MiB from one source is refused"
    );
    assert!(
        !fill(&mut from("192.0.2.72"), 1).budget_exhausted,
        "another source is not"
    );
    drop(first);
    assert!(
        !fill(&mut c, 1).budget_exhausted,
        "a released body frees its source's share"
    );
}

#[test]
fn one_source_holds_as_much_as_the_largest_body_it_may_send() {
    let budget: &'static BodyBudget = Box::leak(Box::new(BodyBudget::new(1 << 30)));
    let inbox = || Inbox {
        max_body: 100 << 20,
        budget: Some(budget),
        peer: Some("192.0.2.73".parse().expect("ip")),
        ..Inbox::default()
    };
    let whole = fill(&mut inbox(), 80);
    assert!(!whole.budget_exhausted, "a body its cap allows is taken");
    assert_eq!(whole.body.len(), 80 << 20);
    assert!(
        fill(&mut inbox(), 30).budget_exhausted,
        "two of them past that cap are not"
    );
}

#[test]
fn what_other_workers_keep_for_a_source_does_not_refuse_the_largest_body_it_may_send() {
    let budget: &'static BodyBudget = Box::leak(Box::new(BodyBudget::new(1 << 30)));
    let inbox = || Inbox {
        max_body: 100 << 20,
        budget: Some(budget),
        peer: Some("192.0.2.74".parse().expect("ip")),
        ..Inbox::default()
    };
    let (kept, done) = (std::sync::Barrier::new(4), std::sync::Barrier::new(4));
    let whole = std::thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(|| {
                let mut small = inbox();
                small.take(Event::Head {
                    stream: 1,
                    end: false,
                    head: Records::new(&[]),
                });
                small.take(Event::Body {
                    stream: 1,
                    flags: 0,
                    bytes: b"one small body",
                });
                drop(small);
                kept.wait();
                done.wait();
            });
        }
        kept.wait();
        let whole = fill(&mut inbox(), 100);
        done.wait();
        (whole.budget_exhausted, whole.body.len())
    });
    assert_eq!(whole, (false, 100 << 20), "a body its cap allows is taken");
}

#[test]
fn a_body_source_is_an_ipv4_address_or_an_ipv6_slash_64() {
    let key = |ip: &str| peer_key(ip.parse().expect("ip"));
    assert_eq!(key("2001:db8::1"), key("2001:db8::ffff:1"));
    assert_ne!(key("2001:db8::1"), key("2001:db8:0:1::1"));
    assert_eq!(key("::ffff:192.0.2.1"), key("192.0.2.1"));
    assert_ne!(key("192.0.2.1"), key("192.0.2.2"));
}

#[test]
fn collect_worker_ready_fails_when_any_worker_errors_or_drops() {
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send(Ok(())).expect("send ok");
    tx.send(Err("bind failed".to_owned())).expect("send err");
    let err = collect_worker_ready(2, &rx).expect_err("worker error must fail serve");
    assert!(err.contains("bind failed"), "{err}");

    let (tx2, rx2) = std::sync::mpsc::channel();
    let tx2_ok = tx2.clone();
    let tx2_silent = tx2;
    tx2_ok.send(Ok(())).expect("send ok");
    drop(tx2_ok);
    drop(tx2_silent);
    assert!(collect_worker_ready(2, &rx2).is_err());

    let (tx3, rx3) = std::sync::mpsc::channel();
    tx3.send(Ok(())).expect("send ok");
    tx3.send(Ok(())).expect("send ok");
    assert!(collect_worker_ready(2, &rx3).is_ok());
}

#[test]
fn background_waits_for_runtime_readiness_and_runs_task() {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    let (polled, (tx, rx)) = (
        Arc::new(AtomicBool::new(false)),
        std::sync::mpsc::sync_channel(1),
    );
    let polled_chk = Arc::clone(&polled);
    let running = background("test-bg-ready", move || {
        vec![Box::pin(async move {
            polled_chk.store(
                tokio::runtime::Handle::try_current().is_ok(),
                Ordering::Release,
            );
            tokio::task::yield_now().await;
            let _ = tx.send(true);
        })]
    })
    .expect("background carrier must signal runtime readiness");
    assert!(polled.load(Ordering::Acquire), "spawned local task must be registered and polled on worker LocalSet before background() returns");
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(true));
    running.stop();
}

#[test]
fn background_reports_error_when_task_panics_on_first_poll() {
    let err = background("test-bg-panic", || {
        vec![Box::pin(async {
            panic!("boom on first poll");
        })]
    })
    .expect_err("first-poll panic must fail startup instead of hanging");
    assert!(err.text.contains("failed before startup"), "{err}");
}

#[test]
fn admin_reserve_succeeds_when_all_workers_hold_full_leases_and_caps_small_bodies() {
    const WORKERS: usize = 8;
    let budget: &'static BodyBudget = Box::leak(Box::new(BodyBudget::new(BODY_BUDGET_BYTES)));
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), &'static str>>();
    let release = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let mut handles = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        let tx = ready_tx.clone();
        let rel = Arc::clone(&release);
        handles.push(std::thread::spawn(move || {
            struct PanicNotify(Option<std::sync::mpsc::Sender<Result<(), &'static str>>>);
            impl Drop for PanicNotify {
                fn drop(&mut self) {
                    if let Some(tx) = self.0.take() {
                        let _ = tx.send(Err("worker panicked before readiness"));
                    }
                }
            }
            let mut guard = PanicNotify(Some(tx));
            let mut inbox = Inbox {
                budget: Some(budget),
                budget_reserve: BODY_BUDGET_ADMIN_RESERVE,
                ..Inbox::default()
            };
            let small = vec![b'w'; 4096];
            inbox.take(Event::Head {
                stream: 1,
                end: false,
                head: Records::new(&[]),
            });
            inbox.take(Event::Body {
                stream: 1,
                flags: 0,
                bytes: &small,
            });
            inbox.take(Event::End(1));
            let req = inbox.done.pop_front().expect("worker request");
            assert!(!req.budget_exhausted);
            inbox.release_held(req.body.len());
            inbox.recycle(req);
            // Worker now holds a full 1 MiB idle lease carved out of the 224 MiB non-admin pool.
            if let Some(tx) = guard.0.take() {
                let _ = tx.send(Ok(()));
            }
            let mut done = rel.0.lock().unwrap_or_else(|e| e.into_inner());
            while !*done {
                done = rel.1.wait(done).unwrap_or_else(|e| e.into_inner());
            }
        }));
    }
    drop(ready_tx);
    struct WorkerCleanup {
        release: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
        handles: Vec<std::thread::JoinHandle<()>>,
    }
    impl Drop for WorkerCleanup {
        fn drop(&mut self) {
            *self.release.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
            self.release.1.notify_all();
            for handle in self.handles.drain(..) {
                let _ = handle.join();
            }
        }
    }
    let mut cleanup = WorkerCleanup {
        release: Arc::clone(&release),
        handles,
    };
    for _ in 0..WORKERS {
        match ready_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(())) => {}
            Ok(Err(why)) => panic!("worker failed before readiness: {why}"),
            Err(e) => panic!("timed out waiting for worker readiness: {e}"),
        }
    }
    let total_leased = WORKERS * WORKER_LEASE_BYTES;
    assert_eq!(
        budget.used(),
        total_leased,
        "leased worker bytes must count as used against the 224 MiB non-admin pool"
    );

    // Fill the remainder of the 224 MiB non-admin pool completely.
    let non_admin_pool = BODY_BUDGET_BYTES - BODY_BUDGET_ADMIN_RESERVE;
    let filler = non_admin_pool - total_leased;
    assert!(
        budget.try_charge(filler, BODY_BUDGET_ADMIN_RESERVE),
        "remaining non-admin pool must be chargeable"
    );
    assert_eq!(budget.used(), non_admin_pool);

    // A fresh non-admin worker must be rejected even for <= 64 KiB bodies (and 1-byte bodies).
    std::thread::spawn(move || {
        for size in [4096usize, 1] {
            let mut inbox = Inbox {
                budget: Some(budget),
                budget_reserve: BODY_BUDGET_ADMIN_RESERVE,
                ..Inbox::default()
            };
            let body = vec![b'n'; size];
            inbox.take(Event::Head {
                stream: 1,
                end: false,
                head: Records::new(&[]),
            });
            inbox.take(Event::Body {
                stream: 1,
                flags: 0,
                bytes: &body,
            });
            inbox.take(Event::End(1));
            let req = inbox.done.pop_front().expect("non-admin request");
            assert!(
                req.budget_exhausted,
                "non-admin {size}-byte body must never bypass the 224 MiB cap"
            );
        }
    })
    .join()
    .expect("non-admin probe thread");

    // Admin listener (reserve=0) must still have the exact 32 MiB admin reserve even when all
    // workers hold full 1 MiB leases and the rest of the 224 MiB non-admin pool is full.
    let mut admin = Inbox {
        budget: Some(budget),
        budget_reserve: 0,
        max_body: BODY_BUDGET_ADMIN_RESERVE,
        ..Inbox::default()
    };
    admin.take(Event::Head {
        stream: 1,
        end: false,
        head: Records::new(&[]),
    });
    let one_mib = vec![b'a'; 1024 * 1024];
    let small_chunk = vec![b'a'; 64 * 1024];
    for _ in 0..31 {
        admin.take(Event::Body {
            stream: 1,
            flags: 0,
            bytes: &one_mib,
        });
    }
    for _ in 0..16 {
        admin.take(Event::Body {
            stream: 1,
            flags: 0,
            bytes: &small_chunk,
        });
    }
    admin.take(Event::End(1));
    let admin_req = admin.done.pop_front().expect("admin request");
    assert!(
        !admin_req.budget_exhausted && !admin_req.over,
        "admin request must succeed with the full 32 MiB reserve"
    );
    assert_eq!(admin_req.body.len(), BODY_BUDGET_ADMIN_RESERVE);
    assert_eq!(budget.used(), BODY_BUDGET_BYTES);

    // Global 256 MiB cap is exact even for <= 64 KiB admin bodies.
    let mut extra_admin = Inbox {
        budget: Some(budget),
        budget_reserve: 0,
        ..Inbox::default()
    };
    let tiny = vec![b't'; 1024];
    extra_admin.take(Event::Head {
        stream: 1,
        end: false,
        head: Records::new(&[]),
    });
    extra_admin.take(Event::Body {
        stream: 1,
        flags: 0,
        bytes: &tiny,
    });
    extra_admin.take(Event::End(1));
    let extra_req = extra_admin.done.pop_front().expect("extra admin request");
    assert!(
        extra_req.budget_exhausted,
        "global 256 MiB cap must reject even <= 64 KiB bodies when full"
    );

    drop(admin_req);
    assert_eq!(budget.used(), non_admin_pool);
    budget.release(filler);
    assert_eq!(budget.used(), total_leased);

    *cleanup.release.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
    cleanup.release.1.notify_all();
    for handle in cleanup.handles.drain(..) {
        handle.join().expect("worker join");
    }
    assert_eq!(
        budget.used(),
        0,
        "worker exit must return all leased bytes to the global pool"
    );
}

#[test]
fn worker_handoff_exits_cleanly_when_sender_dropped_before_join() {
    struct NoopExchange;
    impl Exchange for NoopExchange {
        async fn serve<R: Respond>(&self, _: &Request, _: &mut R) {}
    }
    let (tx, rx) = tokio::sync::mpsc::channel::<Accepted>(4);
    let (stop_tx, stop_rx) = watch::channel(false);
    let listeners_open = Arc::new(AtomicUsize::new(1));
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let ex = Arc::new(NoopExchange);
    let lo = Arc::clone(&listeners_open);
    let handle = std::thread::spawn(move || {
        worker_handoff(rx, ex, stop_rx, lo, ready_tx);
    });
    assert!(ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker ready")
        .is_ok());
    // Dropping handoff sender before abort join prevents startup rollback deadlock.
    drop(tx);
    let _ = stop_tx.send(true);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = handle.join();
        let _ = done_tx.send(());
    });
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker_handoff must exit promptly once sender is dropped and stop is signaled");
    assert_eq!(listeners_open.load(Ordering::Acquire), 0);
}

#[test]
fn worker_lease_returns_to_global_pool_on_idle() {
    let budget: &'static BodyBudget = Box::leak(Box::new(BodyBudget::new(BODY_BUDGET_BYTES)));
    std::thread::spawn(move || {
        let (active, drained) = (Rc::new(Cell::new(1usize)), Rc::new(Notify::new()));
        let guard = ConnGuard { active, drained };
        let mut inbox = Inbox {
            budget: Some(budget),
            budget_reserve: BODY_BUDGET_ADMIN_RESERVE,
            ..Inbox::default()
        };
        let small = vec![b'k'; 4096];
        inbox.take(Event::Head {
            stream: 1,
            end: false,
            head: Records::new(&[]),
        });
        inbox.take(Event::Body {
            stream: 1,
            flags: 0,
            bytes: &small,
        });
        inbox.take(Event::End(1));
        let req = inbox.done.pop_front().expect("request");
        assert!(!req.budget_exhausted);
        inbox.release_held(req.body.len());
        inbox.recycle(req);
        assert_eq!(budget.used(), WORKER_LEASE_BYTES);

        // Last active connection closing returns the worker's 1 MiB lease immediately.
        drop(guard);
        assert_eq!(
            budget.used(),
            0,
            "idle worker (0 active connections) must return leased bytes immediately"
        );
    })
    .join()
    .expect("idle worker test thread");
    assert_eq!(budget.used(), 0);
}

#[test]
fn peer_64mib_cap_enforced_for_small_bodies_across_connections() {
    let budget: &'static BodyBudget = Box::leak(Box::new(BodyBudget::new(1 << 30)));
    let from = |ip: &str| Inbox {
        budget: Some(budget),
        peer: Some(ip.parse().expect("ip")),
        ..Inbox::default()
    };
    let send = |inbox: &mut Inbox, chunks: &[&[u8]]| {
        inbox.take(Event::Head {
            stream: 1,
            end: false,
            head: Records::new(&[]),
        });
        for chunk in chunks {
            inbox.take(Event::Body {
                stream: 1,
                flags: 0,
                bytes: chunk,
            });
        }
        inbox.take(Event::End(1));
        inbox.done.pop_front().expect("request read")
    };
    let one_mib = vec![b'p'; 1024 * 1024];
    let k16 = vec![b's'; 16 * 1024];
    let k4 = vec![b't'; 4096];

    let (mut a, mut b, mut c, mut d) = (
        from("198.51.100.42"),
        from("198.51.100.42"),
        from("198.51.100.42"),
        from("198.51.100.42"),
    );
    let chunks_32m: Vec<&[u8]> = vec![one_mib.as_slice(); 32];
    let req_a = send(&mut a, &chunks_32m);
    let mut chunks_32m_minus_16k: Vec<&[u8]> = vec![one_mib.as_slice(); 31];
    chunks_32m_minus_16k.extend(std::iter::repeat_n(k16.as_slice(), 63));
    let req_b = send(&mut b, &chunks_32m_minus_16k);
    assert!(!req_a.budget_exhausted && !req_b.budget_exhausted);

    // Exact 64 MiB reached with a 16 KiB (<= 64 KiB) body.
    let req_c = send(&mut c, &[k16.as_slice()]);
    assert!(!req_c.budget_exhausted);

    // Any further <= 64 KiB (or 1-byte) body from the same peer must be refused.
    assert!(
        send(&mut d, &[k4.as_slice()]).budget_exhausted,
        "4 KiB body must not bypass 64 MiB peer cap"
    );
    assert!(
        send(&mut d, &[b"z".as_slice()]).budget_exhausted,
        "1-byte body must not bypass 64 MiB peer cap"
    );

    // Another peer succeeds and reuses its cached peer counter across keep-alive recycle.
    let mut other = from("198.51.100.43");
    let first_other = send(&mut other, &[k4.as_slice()]);
    assert!(!first_other.budget_exhausted);
    other.release_held(first_other.body.len());
    other.recycle(first_other);
    let second_other = send(&mut other, &[k4.as_slice()]);
    assert!(!second_other.budget_exhausted);
    drop(second_other);

    // Dropping prior bodies releases peer counter cleanly.
    drop((req_a, req_b, req_c));
    assert!(
        !send(&mut d, &[k4.as_slice()]).budget_exhausted,
        "released peer bytes must allow subsequent <= 64 KiB bodies"
    );
}

#[test]
fn peer_fallback_bucket_enforces_exact_64mib_cap() {
    let slot = peer_fallback(peer_key("2001:db8:feed:beef::1".parse().expect("ip")));
    let counter = PeerCounter::Bucket(slot);
    for _ in 0..1024 {
        assert!(counter.try_charge(64 * 1024, PEER_BODY_MAX));
    }
    assert!(
        !counter.try_charge(1, PEER_BODY_MAX),
        "fallback bucket must enforce exact 64 MiB cap"
    );
    counter.release(PEER_BODY_MAX);
    assert!(counter.try_charge(4096, PEER_BODY_MAX));
    counter.release(4096);
    assert_eq!(slot.bytes.load(Ordering::Acquire), 0);
}

#[test]
fn body_pool_reuses_wiped_buffers_bounds_retention_and_clears_on_worker_idle() {
    let budget: &'static BodyBudget = Box::leak(Box::new(BodyBudget::new(BODY_BUDGET_BYTES)));
    std::thread::spawn(move || {
        let (active, drained) = (Rc::new(Cell::new(1usize)), Rc::new(Notify::new()));
        let guard = ConnGuard { active, drained };
        let mut inbox = Inbox {
            budget: Some(budget),
            budget_reserve: BODY_BUDGET_ADMIN_RESERVE,
            ..Inbox::default()
        };
        let payload = vec![0x5Au8; 4096];
        inbox.take(Event::Head {
            stream: 1,
            end: false,
            head: Records::new(&[]),
        });
        inbox.take(Event::Body {
            stream: 1,
            flags: 0,
            bytes: &payload,
        });
        inbox.take(Event::End(1));
        let req1 = inbox.done.pop_front().expect("req1");
        let ptr1 = req1.body.as_ptr().addr();
        let cap1 = req1.body.capacity();
        inbox.release_held(req1.body.len());
        inbox.recycle(req1);

        assert_eq!(
            inbox.spare.as_ref().map_or(0, |r| r.body.capacity()),
            0,
            "idle spare Request retains zero body capacity"
        );
        let (pooled_count, pooled_bytes) = BODY_STASH.with(|c| {
            let p = c.borrow();
            (p.bufs.len(), p.bytes)
        });
        assert_eq!(pooled_count, 1);
        assert_eq!(pooled_bytes, cap1);

        // Next request on this worker reuses the wiped pooled allocation.
        inbox.take(Event::Head {
            stream: 2,
            end: false,
            head: Records::new(&[]),
        });
        inbox.take(Event::Body {
            stream: 2,
            flags: 0,
            bytes: &payload,
        });
        inbox.take(Event::End(2));
        let req2 = inbox.done.pop_front().expect("req2");
        assert_eq!(
            req2.body.as_ptr().addr(),
            ptr1,
            "worker body pool must reuse wiped buffer without reallocating"
        );
        inbox.release_held(req2.body.len());
        inbox.recycle(req2);

        // Oversized (> 16 KiB) body buffer is wiped and dropped rather than retained in the pool.
        let big = vec![0xA5u8; BODY_STASH_BUF_MAX * 2];
        return_body_buf(big);
        assert_eq!(
            BODY_STASH.with(|c| c.borrow().bufs.len()),
            1,
            "oversized body buffer must not be pooled"
        );

        // The last close keeps the pool for the next connection; the idle reaper drains it.
        drop(guard);
        assert_eq!(
            BODY_STASH.with(|c| c.borrow().bufs.len()),
            1,
            "a brief lull must not strip the worker's body pool"
        );
        release_worker_idle();
        let (idle_count, idle_bytes) = BODY_STASH.with(|c| {
            let p = c.borrow();
            (p.bufs.len(), p.bytes)
        });
        assert_eq!((idle_count, idle_bytes), (0, 0));
    })
    .join()
    .expect("body pool test thread");
}

#[test]
fn read_pool_bounds_4_and_64_kib_buffers_and_wipes_used_prefix() {
    std::thread::spawn(|| {
        for len in [64 * 1024, 64 * 1024, 64 * 1024, 16 * 1024] {
            return_read_buf(vec![0x77u8; len], len);
        }
        assert_eq!(
            READ_STASH.with(|c| c.borrow().iter().map(Vec::len).collect::<Vec<_>>()),
            [64 * 1024, 64 * 1024],
            "two 64 KiB buffers are pooled; a third and an odd size are dropped"
        );
        assert!(READ_STASH.with(|c| c.borrow().iter().flatten().all(|&b| b == 0)));

        let mut std_buf = take_read_buf();
        assert_eq!(std_buf.len(), UPSTREAM_READ);
        std_buf[..128].fill(0xFE);
        let addr = std_buf.as_ptr().addr();
        return_read_buf(std::mem::take(&mut std_buf.0), 128);
        assert_eq!(READ_STASH.with(|c| c.borrow().len()), 3);

        let reused = take_read_buf();
        assert_eq!(reused.as_ptr().addr(), addr, "reuses 4 KiB read buffer");
        assert!(
            reused.iter().all(|&b| b == 0),
            "used prefix must be wiped before reuse"
        );
    })
    .join()
    .expect("read pool test thread");
}

#[test]
fn upstream_cache_bounds_cap_and_empty_buckets_skips_put_probe_and_amortizes_sweep() {
    struct Probe {
        alive: bool,
        checks: Arc<AtomicUsize>,
    }
    fn probe_live(p: &mut Probe) -> bool {
        p.checks.fetch_add(1, Ordering::AcqRel);
        p.alive
    }

    let checks = Arc::new(AtomicUsize::new(0));
    let mut cache = UpstreamCache::new(probe_live);
    let key = (1, "api.test", 443, 0, crate::egress::Reach::Public);

    // put() never invokes live/wire_open probe.
    cache.put(
        key,
        Probe {
            alive: true,
            checks: Arc::clone(&checks),
        },
    );
    assert_eq!(
        checks.load(Ordering::Acquire),
        0,
        "put() must not run wire_open liveness probe"
    );

    // take() runs checkout liveness and retains the empty bucket.
    assert!(cache.take(key).is_some());
    assert_eq!(cache.total, 0);
    assert_eq!(cache.empty_buckets, 1);
    assert_eq!(cache.buckets.len(), 1);

    // Rapid repeated put/take within < 1s amortizes sweep (no extra sweep probes).
    let before = checks.load(Ordering::Acquire);
    for _ in 0..8 {
        cache.put(
            key,
            Probe {
                alive: true,
                checks: Arc::clone(&checks),
            },
        );
        assert!(cache.take(key).is_some());
    }
    assert_eq!(
        checks.load(Ordering::Acquire) - before,
        8,
        "only checkout liveness (1/take) runs within 1s sweep window"
    );

    // Empty buckets are bounded to CACHE_EMPTY_MAX across many distinct hosts.
    for i in 0..(CACHE_EMPTY_MAX * 2) {
        let host = format!("host-{i}.test");
        let k = (1, host.as_str(), 443, 0, crate::egress::Reach::Public);
        cache.put(
            k,
            Probe {
                alive: true,
                checks: Arc::clone(&checks),
            },
        );
        assert!(cache.take(k).is_some());
    }
    assert!(
        cache.empty_buckets <= CACHE_EMPTY_MAX,
        "empty_buckets={} exceeded CACHE_EMPTY_MAX",
        cache.empty_buckets
    );

    // Filling past CACHE_MAX over several keys evicts the oldest sockets.
    let hosts = ["a.test", "b.test", "c.test", "d.test"];
    let key_of = |n: usize| (1, hosts[n % 4], 443, 0, crate::egress::Reach::Public);
    for n in 0..(CACHE_MAX + 5) {
        cache.put(
            key_of(n),
            Probe {
                alive: true,
                checks: Arc::clone(&checks),
            },
        );
    }
    assert_eq!(cache.total, CACHE_MAX);
}

#[test]
fn prepared_security_stamps_preserving_tls_hsts_precedence_and_large_head_fallback() {
    use busbar_plugin_sdk::records::Writer as _;

    let policy = SecurityHeaders {
        hsts: Some(Arc::from("max-age=31536000; includeSubDomains")),
        nosniff: true,
    };
    let prepared = PreparedSecurity::new(&policy);
    let mut head = Reply::new();
    head.put_pod(g::H_STATUS, &U32Rec { value: 200, _r: 0 })
        .expect("status");

    let extract = |raw: &[u8]| -> Vec<(String, Vec<u8>)> {
        Records::new(raw)
            .flatten()
            .filter_map(|r| {
                (r.tag == g::PAIR)
                    .then(|| r.pair().ok().map(|(k, v)| (k.to_owned(), v.to_vec())))
                    .flatten()
            })
            .collect()
    };

    // Cleartext: nosniff only, no HSTS.
    with_stamped_head(
        &prepared,
        false,
        t::E_HEAD | t::E_BODY | t::E_END,
        &[head.as_bytes(), b"ok", &[]],
        |parts| {
            assert_eq!(parts.len(), 3);
            assert_eq!(parts[1], b"ok");
            assert_eq!(
                extract(parts[0]),
                vec![("x-content-type-options".to_owned(), b"nosniff".to_vec())]
            );
        },
    );

    // TLS: HSTS then nosniff, and re-stamping preserves existing header precedence.
    let tls_stamped = with_stamped_head(&prepared, true, t::E_HEAD, &[head.as_bytes()], |parts| {
        parts[0].to_vec()
    });
    assert_eq!(
        extract(&tls_stamped),
        vec![
            (
                "strict-transport-security".to_owned(),
                b"max-age=31536000; includeSubDomains".to_vec()
            ),
            ("x-content-type-options".to_owned(), b"nosniff".to_vec()),
        ]
    );
    with_stamped_head(&prepared, true, t::E_HEAD, &[&tls_stamped], |parts| {
        assert_eq!(
            parts[0].as_ptr(),
            tls_stamped.as_ptr(),
            "already-present headers must not be duplicated or copied"
        );
    });

    // Large head (> 1024 B) exercises heap fallback cleanly.
    let mut big = Reply::new();
    big.put_pod(g::H_STATUS, &U32Rec { value: 200, _r: 0 })
        .and_then(|()| big.put_pair(g::PAIR, "x-pad", &[b'p'; 1200]))
        .expect("large head");
    with_stamped_head(&prepared, true, t::E_HEAD, &[big.as_bytes()], |parts| {
        let pairs = extract(parts[0]);
        assert_eq!(pairs.len(), 3);
        assert_eq!(pairs[1].0, "strict-transport-security");
        assert_eq!(pairs[2].0, "x-content-type-options");
    });
}

#[test]
fn try_write_now_fast_path_preserves_pending_flush_under_timeout() {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct PendingFlushOnce {
        written: Vec<u8>,
        flushes: usize,
    }

    impl AsyncWrite for PendingFlushOnce {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.flushes += 1;
            if self.flushes == 1 {
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    crate::rt::current_thread().expect("rt").block_on(async {
        let mut sink = PendingFlushOnce {
            written: Vec::new(),
            flushes: 0,
        };
        let mut out = b"hello".to_vec();
        write_batch(&mut sink, &mut out, Duration::from_secs(1))
            .await
            .expect("write_batch completes pending flush");
        assert!(out.is_empty());
        assert_eq!(sink.written, b"hello");
        assert_eq!(
            sink.flushes, 2,
            "pending flush in try_write_now must complete via write_pending"
        );
    });
}

#[test]
fn evict_expired_reclaims_stale_upstream_cache_and_tightens_stash_caps() {
    let mut cache = UpstreamCache::new(|alive: &mut bool| *alive);
    let key = (1, "idle.test", 443, 0, crate::egress::Reach::Public);
    cache.put(key, true);
    cache.put(key, true);
    cache.put(key, false);
    if let Some((_, list)) = cache.buckets.front_mut() {
        if let Some(first) = list.front_mut() {
            first.1 = Instant::now() - CACHE_IDLE_TTL - Duration::from_secs(1);
        }
    }
    cache.evict_expired(Instant::now());
    assert_eq!(
        cache.total, 1,
        "expired and dead entries are evicted while live fresh entry stays"
    );

    std::thread::spawn(|| {
        let (pool, filling) = (
            busbar_plugin_sdk::host_side::BufQueues::global(),
            vec![1u8; 100 * 1024],
        );
        let burst: Vec<_> = (0..20)
            .map(|_| pool.acquire_with(1 << 20, &filling))
            .map(|buf| buf.unwrap_or_else(|_| panic!("a filled buffer")))
            .collect();
        let held = burst.iter().map(|buf| buf.capacity()).sum::<usize>();
        assert!(
            held > busbar_plugin_sdk::host_side::out_bufs::SHARED_RETENTION_CAP,
            "the burst is more than the pool may keep"
        );
        drop(burst);
        busbar_plugin_sdk::host_side::BufQueues::flush_local();
        assert!(
            busbar_plugin_sdk::host_side::BufQueues::global().retained_bytes()
                <= busbar_plugin_sdk::host_side::out_bufs::SHARED_RETENTION_CAP
        );
    })
    .join()
    .expect("flush_local thread");
}

mod conn_tls_recorder {
    use std::sync::{Mutex, PoisonError};

    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, U32Rec, Writer as _};
    use busbar_plugin_sdk::transport::{self as t, tag, ConnInfo};
    use busbar_plugin_sdk::types::{Bytes, Slice};
    use busbar_plugin_sdk::Transport;

    pub(super) static SEEN: Mutex<Vec<(u32, u32, String)>> = Mutex::new(Vec::new());

    pub(super) struct Recorder;

    impl Open for Recorder {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }

        fn check(_h: &'static Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.methods(t::M_BEGIN | t::M_INGEST | t::M_EMIT | t::M_OFFER)
                .facts(t::FB_SERVER | t::FB_CLIENT)
                .schema(r#"{"type":"object"}"#);
        }
    }

    impl Transport for Recorder {
        type Session = ();

        fn begin(&self, _h: &Host, conn: &ConnInfo<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
            SEEN.lock().unwrap_or_else(PoisonError::into_inner).push((
                conn.role,
                conn.flags,
                conn.alpn.get().to_owned(),
            ));
            out.put_pod(
                tag::SESSION,
                &t::SessionRec {
                    flags: 0,
                    stream_window: 0,
                    conn_window: 0,
                    _r: 0,
                },
            )?;
            Ok(())
        }

        fn ingest(
            &self,
            _h: &Host,
            _s: &mut (),
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let taken = u32::try_from(bytes.get().len()).unwrap_or(u32::MAX);
            out.put_pod(
                tag::TAKEN,
                &U32Rec {
                    value: taken,
                    _r: 0,
                },
            )?;
            Ok(())
        }

        fn emit(
            &self,
            _h: &Host,
            _s: &mut (),
            _stream: u64,
            _pieces: u32,
            _arg: u32,
            _credit: u64,
            _parts: Slice<'_, Bytes<'_>>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            out.put_text(tag::UPGRADE, "ws")?;
            Ok(())
        }

        fn offer(&self, _h: &Host, _role: u32, _out: &mut Out<'_>) -> Result<(), Fail> {
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Transport, Recorder, name: "conn-tls-recorder");
}

#[test]
fn carriers_set_conn_tls_on_serve_upgrade_and_upstream_dial() {
    use busbar_crypto::testing::cert;

    const CONN_TLS_BIT: u32 = 8;

    struct NoopExchange;
    impl Exchange for NoopExchange {
        async fn serve<R: Respond>(&self, _request: &Request, _out: &mut R) {}
    }

    let image = crate::admit(
        crate::Linked {
            alias: "conn-tls-recorder",
            plugin: &conn_tls_recorder::PLUGIN,
        },
        0,
    )
    .expect("admit recorder");
    let tr = Arc::new(Transport::open(&image, "conn-tls-recorder").expect("open recorder"));

    let mut ca_params = cert::CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = cert::IsCa::Ca(cert::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        cert::KeyUsagePurpose::KeyCertSign,
        cert::KeyUsagePurpose::CrlSign,
    ];
    let ca_key = cert::KeyPair::generate_for(&cert::PKCS_ECDSA_P384_SHA384).expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let ca_pem = ca_cert.pem();
    let ca_issuer = cert::Issuer::new(ca_params, ca_key);

    let mut leaf_params =
        cert::CertificateParams::new(vec!["localhost".to_owned()]).expect("leaf params");
    leaf_params.is_ca = cert::IsCa::ExplicitNoCa;
    leaf_params.key_usages = vec![cert::KeyUsagePurpose::DigitalSignature];
    let leaf_key = cert::KeyPair::generate().expect("leaf key");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_issuer)
        .expect("leaf cert");
    let leaf_pem = leaf_cert.pem();
    let leaf_key_pem = leaf_key.serialize_pem();

    let server_cfg = crate::tls::server(&crate::tls::Material {
        cert: ("test-cert", &leaf_pem),
        key: ("test-key", &leaf_key_pem),
        client_ca: None,
        optional: false,
    })
    .expect("server tls config");
    let acceptor = TlsAcceptor::from(server_cfg);
    let client_tls = crate::tls::Client::new(&crate::tls::Trust {
        roots: crate::tls::Roots::None,
        anchors: vec![ca_pem],
        ..crate::tls::Trust::default()
    })
    .expect("client tls config");

    let take_seen = || {
        std::mem::take(
            &mut *conn_tls_recorder::SEEN
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    };
    let _ = take_seen();

    let peer: SocketAddr = "127.0.0.1:41234".parse().expect("peer addr");
    let security = PreparedSecurity::default();
    let limits = ConnLimits::default();
    let rt = crate::rt::current_thread().expect("runtime");

    // 1. serve_conn: TLS with empty ALPN sets CONN_TLS; cleartext leaves it clear.
    for (is_tls, want_flags) in [(true, CONN_TLS_BIT), (false, 0)] {
        let _ = take_seen();
        let (server, client) = tokio::io::duplex(64);
        drop(client);
        let meta = ServeConnMeta {
            peer,
            peer_cert: None,
            local: "127.0.0.1:443",
            alpn: "",
            is_tls,
            security: &security,
            limits: &limits,
            head_start: Instant::now(),
        };
        rt.block_on(serve_conn(
            ConnStream::Duplex(server),
            meta,
            (Arc::clone(&tr), Arc::from([])),
            Arc::new(NoopExchange),
            LocalStop::new(),
        ));
        assert_eq!(
            take_seen(),
            vec![(ROLE_SERVER, want_flags, String::new())],
            "serve_conn(is_tls={is_tls})"
        );
    }

    // 2. Answer::emit upgrade handoff preserves CONN_TLS alongside CONN_UPGRADED.
    let mut switching = Reply::new();
    switching
        .put_pod(g::H_STATUS, &U32Rec { value: 101, _r: 0 })
        .expect("101 status");
    let upgrades = vec![("ws".to_owned(), Arc::clone(&tr))];
    for (tls, want_flags) in [
        (true, t::CONN_UPGRADED | CONN_TLS_BIT),
        (false, t::CONN_UPGRADED),
    ] {
        let mut out = Vec::new();
        let (mut session, _) = Session::begin(
            &tr,
            &Conn {
                role: ROLE_SERVER,
                ..Conn::default()
            },
            &mut out,
            &mut |_| {},
        )
        .expect("initial session");
        let _ = take_seen();
        let (tcp, _client) = tokio::io::duplex(64);
        let mut tcp = ConnStream::Duplex(tcp);
        let stopped = LocalStop::new();
        let mut sleep = {
            let _enter = rt.enter();
            new_timer()
        };
        let mut answer = Answer {
            tcp: &mut tcp,
            write_timeout: Some(Duration::from_secs(1)),
            batch_started: None,
            session: &mut session,
            stream: 1,
            out: &mut out,
            close: false,
            wake: None,
            upgrades: &upgrades,
            req_head: &[],
            peer: "127.0.0.1:41234",
            local: "127.0.0.1:443",
            alpn: "",
            tls,
            security: &security,
            stopped: &stopped,
            sleep: &mut sleep,
            upgraded: false,
            ws: None,
        };
        answer
            .emit(t::E_HEAD, 0, &[switching.as_bytes()])
            .expect("upgrade emit");
        assert!(answer.upgraded);
        assert_eq!(
            take_seen(),
            vec![(ROLE_SERVER, want_flags, String::new())],
            "Answer::emit upgrade(tls={tls})"
        );
    }

    // 3. Upstream::over sets CONN_TLS for TLS (even with empty ALPN) and clears it for cleartext h2c.
    rt.block_on(async {
        let _ = take_seen();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tls");
        let addr = listener.local_addr().expect("addr tls");
        let srv_tls = tokio::spawn(async move {
            let (srv, _) = listener.accept().await.expect("accept tls");
            acceptor.accept(srv).await.expect("tls server handshake")
        });
        let cli = TcpStream::connect(addr).await.expect("connect tls");
        let _up_tls = Upstream::over(&tr, "localhost", cli, Some(&client_tls), None)
            .await
            .expect("tls upstream dial");
        let _ = srv_tls.await.expect("tls server join");
        assert_eq!(
            take_seen(),
            vec![(ROLE_CLIENT, CONN_TLS_BIT, String::new())],
            "Upstream::over TLS with empty ALPN must set CONN_TLS"
        );

        let listener_h2c = TcpListener::bind("127.0.0.1:0").await.expect("bind h2c");
        let addr_h2c = listener_h2c.local_addr().expect("addr h2c");
        let srv_h2c = tokio::spawn(async move { listener_h2c.accept().await.expect("accept h2c") });
        let cli_h2c = TcpStream::connect(addr_h2c).await.expect("connect h2c");
        let _up_h2c = Upstream::over(&tr, "localhost", cli_h2c, None, Some("h2c"))
            .await
            .expect("h2c upstream dial");
        let _ = srv_h2c.await.expect("h2c server join");
        assert_eq!(
            take_seen(),
            vec![(ROLE_CLIENT, 0, "h2".to_owned())],
            "Upstream::over cleartext h2c must not set CONN_TLS"
        );
    });
}

#[test]
fn local_stop_never_loses_wakeup_and_read_or_wake_enforces_deadline() {
    let rt = crate::rt::current_thread().expect("runtime");
    tokio::task::LocalSet::new().block_on(&rt, async {
        // Trigger before wait must return immediately (no lost wakeup).
        let stop = LocalStop::new();
        stop.trigger();
        assert!(stop.is_stopped());
        assert!(
            tokio::time::timeout(Duration::from_millis(50), stop.wait())
                .await
                .is_ok(),
            "LocalStop::wait must return immediately when already triggered"
        );

        // Trigger after wait starts must wake immediately.
        let stop2 = LocalStop::new();
        let s2 = stop2.clone();
        let waiter = tokio::task::spawn_local(async move {
            s2.wait().await;
        });
        tokio::task::yield_now().await;
        stop2.trigger();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), waiter)
                .await
                .is_ok(),
            "LocalStop::wait must wake when triggered"
        );

        // read_or_wake must fire Deadline when target is already elapsed even if stream is always ready.
        let (mut srv, mut cli) = tokio::io::duplex(64);
        tokio::io::AsyncWriteExt::write_all(&mut cli, b"always-ready")
            .await
            .expect("write");
        let mut chunk = [0u8; 64];
        let mut sleep = new_timer();
        let past = tokio::time::Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(tokio::time::Instant::now);
        // The deadline is first held against this thread's cached clock, which may be older than it.
        busbar_plugin_sdk::host_side::refresh_mono_ns();
        let step = read_or_wake(&mut srv, &mut chunk, None, Some(past), &mut sleep).await;
        assert!(
            matches!(step, ReadStep::Deadline),
            "read_or_wake must enforce deadline before non-blocking try_read"
        );
    });
}

#[test]
fn with_stamped_head_fallback_stamps_nosniff_and_hsts_on_refusals() {
    use busbar_plugin_sdk::records::{tag as g, Fixed, Records, U32Rec, Writer as _};
    let mut raw = [0u8; 256];
    let mut w = Fixed::new(&mut raw);
    w.put_pod(g::H_STATUS, &U32Rec { value: 403, _r: 0 })
        .expect("status");
    w.put_pair(g::PAIR, "content-type", b"application/json")
        .expect("ct");
    let head = w.as_bytes();
    let sec = PreparedSecurity::new(&SecurityHeaders {
        hsts: Some(Arc::from("max-age=31536000; includeSubDomains")),
        nosniff: true,
    });
    let mut captured = Vec::new();
    with_stamped_head(&sec, true, t::E_HEAD, &[head], |parts| {
        captured = parts[0].to_vec();
        Ok::<(), String>(())
    })
    .expect("stamp");
    let pairs: Vec<(String, String)> = Records::new(&captured)
        .flatten()
        .filter_map(|r| r.pair().ok())
        .map(|(k, v)| {
            (
                k.to_ascii_lowercase(),
                String::from_utf8_lossy(v).into_owned(),
            )
        })
        .collect();
    assert!(pairs
        .iter()
        .any(|(k, v)| k == "x-content-type-options" && v == "nosniff"));
    assert!(pairs
        .iter()
        .any(|(k, v)| k == "strict-transport-security" && v.contains("max-age=31536000")));
}

#[test]
fn jemalloc_and_upstream_out_keep_cap_avoid_hot_concurrency_thrash() {
    let cfg_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.cargo/config.toml");
    let cfg = std::fs::read_to_string(&cfg_path).expect("read workspace .cargo/config.toml");
    let mut checked = 0usize;
    for line in cfg.lines() {
        if line.contains("JEMALLOC_SYS_WITH_MALLOC_CONF") && line.contains("narenas:") {
            checked += 1;
            assert!(line.contains("narenas:2"), "expected narenas:2 in: {line}");
            assert!(
                line.contains("dirty_decay_ms:1000"),
                "expected dirty_decay_ms:1000 in: {line}"
            );
            assert!(
                line.contains("muzzy_decay_ms:1000"),
                "expected muzzy_decay_ms:1000 in: {line}"
            );
            assert!(
                line.contains("tcache_max:8192"),
                "expected tcache_max:8192 in: {line}"
            );
            assert!(
                !line.contains("muzzy_decay_ms:0"),
                "muzzy_decay_ms:0 causes steady-state madvise TLB shootdowns: {line}"
            );
            assert!(
                !line.contains("tcache_max:2048"),
                "tcache_max:2048 pushes 2-4 KiB buffers onto arena locks: {line}"
            );
            assert!(
                !line.contains("tcache_nslots"),
                "jemalloc 5.4.0 ignores tcache_nslots_*: {line}"
            );
            assert!(
                line.contains("tcache_ncached_max:5120-8192:4"),
                "idle threads must pin at most 4 blocks per 5 to 8 KiB class: {line}"
            );
        }
    }
    assert_eq!(
        checked, 5,
        "expected all 5 JEMALLOC_SYS_WITH_MALLOC_CONF rows"
    );

    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let (mut up, _peer) = scripted_upstream().await;
        for (kib, kept) in [(8, true), (64, false)] {
            up.out = WipedVec(Vec::with_capacity(kib * 1024));
            up.shrink_idle();
            let held = up.out.capacity() >= kib * 1024;
            assert_eq!(held, kept, "an idle {kib} KiB output buffer");
        }
    });
}

#[test]
fn the_image_caps_the_glibc_arenas_aws_lc_allocates_from() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Dockerfile");
    let dockerfile = std::fs::read_to_string(path).expect("read Dockerfile");
    assert!(dockerfile.lines().any(|l| l == "ENV MALLOC_ARENA_MAX=2"));
}

mod read_growth {
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, U32Rec, Writer as _};
    use busbar_plugin_sdk::transport::{self as t, tag, ConnInfo};
    use busbar_plugin_sdk::types::{Bytes, Slice};
    use busbar_plugin_sdk::Transport;

    /// A client transport whose answer ends at the read whose last byte is `$`.
    pub(super) struct Framer;

    impl Open for Framer {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.methods(t::M_BEGIN | t::M_INGEST | t::M_EMIT | t::M_OFFER)
                .facts(t::FB_CLIENT)
                .schema(r#"{"type":"object"}"#);
        }
    }

    impl Transport for Framer {
        type Session = ();

        fn begin(&self, _h: &Host, _conn: &ConnInfo<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
            let session = t::SessionRec {
                flags: 0,
                stream_window: 0,
                conn_window: 0,
                _r: 0,
            };
            out.put_pod(tag::SESSION, &session)?;
            Ok(())
        }

        fn ingest(
            &self,
            _h: &Host,
            _s: &mut (),
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let value = u32::try_from(bytes.get().len()).unwrap_or(u32::MAX);
            out.put_pod(tag::TAKEN, &U32Rec { value, _r: 0 })?;
            if bytes.get().last() == Some(&b'$') {
                out.put_pod(tag::STREAM_END, &t::StreamFlow { stream: 1 })?;
            }
            Ok(())
        }

        fn emit(
            &self,
            _h: &Host,
            _s: &mut (),
            _stream: u64,
            _pieces: u32,
            _arg: u32,
            _credit: u64,
            _parts: Slice<'_, Bytes<'_>>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            out.put_pod(tag::STREAM_OPENED, &t::StreamFlow { stream: 1 })?;
            let part = t::WirePart {
                stream: 1,
                class: t::WIRE_CONTROL,
                _r: 0,
            };
            out.put_pod_tail(tag::WIRE_PART, &part, b"go\n")?;
            let end = t::WireEnd {
                stream: 1,
                how: t::END_FLUSH,
                arg: t::END_NO_BODY,
            };
            out.put_pod(tag::WIRE_END, &end)?;
            Ok(())
        }

        fn offer(&self, _h: &Host, _role: u32, _out: &mut Out<'_>) -> Result<(), Fail> {
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Transport, Framer, name: "read-growth");
}

#[test]
fn a_full_final_read_never_grows_the_buffer_and_a_grown_one_is_pooled() {
    let linked = crate::Linked {
        alias: "read-growth",
        plugin: &read_growth::PLUGIN,
    };
    let image = crate::admit(linked, 0).expect("admit");
    let tr = Transport::open(&image, "read-growth").expect("open");
    let rt = crate::rt::current_thread().expect("runtime");
    for (answer, chunk, pooled) in [
        (UPSTREAM_READ, UPSTREAM_READ, vec![]),
        (UPSTREAM_READ * 2, 64 * 1024, vec![UPSTREAM_READ, 64 * 1024]),
    ] {
        READ_STASH.with(|c| c.borrow_mut().clear());
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let cli = TcpStream::connect(addr).await.expect("connect");
            let (mut srv, _) = listener.accept().await.expect("accept");
            let mut up = Upstream::over(&tr, "localhost", cli, None, None)
                .await
                .expect("dial");
            up.send(b"", &[]).await.expect("send");
            let mut bytes = vec![b'x'; answer];
            bytes[answer - 1] = b'$';
            tokio::io::AsyncWriteExt::write_all(&mut srv, &bytes)
                .await
                .expect("answer");
            // The whole answer waits in the socket, so every read fills the buffer it is given.
            let UpstreamWire::Plain(tcp) = &up.tcp else {
                panic!("a plain upstream");
            };
            while tcp.peek(&mut bytes).await.expect("peek") < answer {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            while up.read(&mut |_| {}).await.expect("read") {}
            assert_eq!(up.chunk.len(), chunk, "after a {answer} byte answer");
            up.shrink_idle();
        });
        let mut held = READ_STASH.with(|c| c.borrow().iter().map(Vec::len).collect::<Vec<_>>());
        held.sort();
        assert_eq!(held, pooled, "pooled after a {answer} byte answer");
        assert!(READ_STASH.with(|c| c.borrow().iter().flatten().all(|&b| b == 0)));
    }
}

#[test]
fn append_wiped_and_shift_wiped_use_protected_copy_across_growth_and_short_writes() {
    let mut buf = Vec::new();
    let cred = b"Authorization: Bearer canary-secret-0123456789abcdef\r\n";
    busbar_plugin_sdk::secure::reset_copied_bytes();
    append_wiped(&mut buf, cred);
    let more = vec![b'B'; 4096];
    append_wiped(&mut buf, &more);
    assert!(
        busbar_plugin_sdk::secure::copied_bytes() >= cred.len() * 2 + more.len(),
        "append_wiped must use secure::copy_bytes for both append and growth"
    );
    assert_eq!(&buf[..cred.len()], cred);

    busbar_plugin_sdk::secure::reset_copied_bytes();
    shift_wiped(&mut buf, 0);
    assert_eq!(buf.len(), cred.len() + more.len());
    shift_wiped(&mut buf, 1);
    assert_eq!(&buf[..cred.len() - 1], &cred[1..]);
    shift_wiped(&mut buf, 16);
    assert_eq!(&buf[..cred.len() - 17], &cred[17..]);
    assert!(
        busbar_plugin_sdk::secure::copied_bytes() >= more.len() * 2,
        "shift_wiped must move bytes via secure::shift_front"
    );
    let rem = buf.len();
    shift_wiped(&mut buf, rem);
    assert!(buf.is_empty());
}

#[test]
fn stamped_head_and_vectored_write_protect_credentials() {
    use busbar_plugin_sdk::records::{tag as g, Reply, Writer};
    let sec = SecurityHeaders::default();
    let prep = PreparedSecurity::new(&sec);
    let cookie = b"sid=secret-cookie-canary-9876543210";

    for extra_len in [0usize, 1200usize] {
        let mut r = Reply::new();
        r.put_pair(g::PAIR, "set-cookie", cookie).expect("cookie");
        if extra_len > 0 {
            r.put_pair(g::PAIR, "x-pad", &vec![b'p'; extra_len])
                .expect("pad");
        }
        let head = r.as_bytes();
        let parts = [head, b"body"];

        busbar_plugin_sdk::secure::reset_copied_bytes();
        let stamped_len = with_stamped_head(&prep, true, t::E_HEAD | t::E_BODY, &parts, |eff| {
            assert_eq!(eff.len(), 2);
            assert!(eff[0].len() > head.len());
            assert_eq!(eff[1], b"body");
            eff[0].len()
        });
        assert!(stamped_len > head.len());
        assert!(
            busbar_plugin_sdk::secure::copied_bytes() >= head.len(),
            "with_stamped_head (extra={extra_len}) must copy via secure::copy_bytes"
        );

        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            with_stamped_head(&prep, true, t::E_HEAD, &[head], |_| panic!("boom"));
        }));
        assert!(panicked.is_err());
    }

    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let cli = TcpStream::connect(addr).await.expect("connect");
        let (mut srv, _) = listener.accept().await.expect("accept");
        // Payload alone is coalesced on the stack up to 4096 bytes; anything else is a vectored write.
        for all_payload in [false, true] {
            for total in [4095usize, 4096, 4097] {
                let hdr = b"GET / HTTP/1.1\r\nAuthorization: Bearer topsecret\r\n\r\n";
                let body = vec![b'x'; total - hdr.len()];
                let iov = [std::io::IoSlice::new(hdr), std::io::IoSlice::new(&body)];
                let public = if all_payload { u8::MAX } else { 0 };
                let n = try_write_vectored_plain(&cli, &iov, public).expect("writev");
                assert_eq!(n, total);
                let mut got = vec![0u8; total];
                tokio::io::AsyncReadExt::read_exact(&mut srv, &mut got)
                    .await
                    .expect("read");
                assert_eq!(&got[..hdr.len()], hdr);
                assert_eq!(&got[hdr.len()..], body.as_slice());
            }
        }
    });
}

#[test]
fn serve_named_sets_admin_thread_name() {
    let linked = crate::Linked {
        alias: "read-growth",
        plugin: &read_growth::PLUGIN,
    };
    let image = crate::admit(linked, 0).expect("admit");
    let tr = Arc::new(Transport::open(&image, "read-growth").expect("open"));
    let listener = bind("127.0.0.1:0", tr, 1, None).expect("bind");
    let running =
        serve_named(vec![listener], Arc::new(Scripted), "busbar-admin").expect("serve_named");
    assert_eq!(running.threads.len(), 1);
    assert_eq!(running.threads[0].thread().name(), Some("busbar-admin-0"));
    running.stop();
}

#[test]
fn write_to_marks_wrote_only_after_bytes_are_accepted() {
    use std::io::{Error, ErrorKind};

    struct MockWriter {
        steps: VecDeque<std::io::Result<usize>>,
        flush_err: bool,
    }
    impl AsyncWrite for MockWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let next = self.steps.pop_front().unwrap_or(Ok(buf.len()));
            Poll::Ready(next)
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            if self.flush_err {
                Poll::Ready(Err(Error::from(ErrorKind::ConnectionReset)))
            } else {
                Poll::Ready(Ok(()))
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let rt = crate::rt::current_thread().expect("rt");
    rt.block_on(async {
        let mut w = MockWriter {
            steps: VecDeque::from([Err(Error::from(ErrorKind::BrokenPipe))]),
            flush_err: false,
        };
        let mut out = b"POST / HTTP/1.1\r\n\r\n".to_vec();
        let (mut req_at, mut wrote) = (Some(0), false);
        assert!(write_to(&mut w, &mut out, Some((&mut req_at, &mut wrote)))
            .await
            .is_err());
        assert!(!wrote, "err before write leaves wrote=false");
        assert_eq!(req_at, Some(0));
        assert_eq!(out, b"POST / HTTP/1.1\r\n\r\n");

        let mut w = MockWriter {
            steps: VecDeque::from([Ok(0)]),
            flush_err: false,
        };
        let mut out = b"abc".to_vec();
        let (mut req_at, mut wrote) = (Some(0), false);
        assert!(write_to(&mut w, &mut out, Some((&mut req_at, &mut wrote)))
            .await
            .is_err());
        assert!(!wrote, "Ok(0) must leave wrote=false");
        assert_eq!(req_at, Some(0));
        assert_eq!(out, b"abc");

        let mut w = MockWriter {
            steps: VecDeque::from([Ok(3), Err(Error::from(ErrorKind::BrokenPipe))]),
            flush_err: false,
        };
        let mut out = b"abcdef".to_vec();
        let (mut req_at, mut wrote) = (Some(0), false);
        assert!(write_to(&mut w, &mut out, Some((&mut req_at, &mut wrote)))
            .await
            .is_err());
        assert!(wrote, "partial write must set wrote=true");
        assert_eq!(req_at, None);
        assert_eq!(out, b"def");

        let mut w = MockWriter {
            steps: VecDeque::from([Ok(4)]),
            flush_err: true,
        };
        let mut out = b"ping".to_vec();
        let (mut req_at, mut wrote) = (Some(0), false);
        assert!(write_to(&mut w, &mut out, Some((&mut req_at, &mut wrote)))
            .await
            .is_err());
        assert!(wrote, "flush error must set wrote=true");
        assert!(out.is_empty());

        // Control-only (stream 0) bytes never mark request transmission.
        let mut w = MockWriter {
            steps: VecDeque::from([Ok(6)]),
            flush_err: false,
        };
        let mut out = b"PING\r\n".to_vec();
        let (mut req_at, mut wrote) = (None, false);
        assert!(write_to(&mut w, &mut out, Some((&mut req_at, &mut wrote)))
            .await
            .is_ok());
        assert!(!wrote, "control-only write leaves wrote=false");
        assert!(out.is_empty());

        // Partial write inside stream-0 control prefix leaves wrote=false and shifts req_at.
        let mut w = MockWriter {
            steps: VecDeque::from([Ok(3), Err(Error::from(ErrorKind::BrokenPipe))]),
            flush_err: false,
        };
        let mut out = b"CTRLPOST".to_vec();
        let (mut req_at, mut wrote) = (Some(4), false);
        assert!(write_to(&mut w, &mut out, Some((&mut req_at, &mut wrote)))
            .await
            .is_err());
        assert!(!wrote, "control prefix write leaves wrote=false");
        assert_eq!(req_at, Some(1));
        assert_eq!(out, b"LPOST");

        // Write crossing past stream-0 control prefix into request stream marks wrote=true.
        let mut w = MockWriter {
            steps: VecDeque::from([Ok(5), Err(Error::from(ErrorKind::BrokenPipe))]),
            flush_err: false,
        };
        let mut out = b"CTRLPOST".to_vec();
        let (mut req_at, mut wrote) = (Some(4), false);
        assert!(write_to(&mut w, &mut out, Some((&mut req_at, &mut wrote)))
            .await
            .is_err());
        assert!(wrote, "write into request stream sets wrote=true");
        assert_eq!(req_at, None);
        assert_eq!(out, b"OST");

        // Non-blocking try_write_now_to also tracks request-stream transmission across control prefix.
        let mut w = MockWriter {
            steps: VecDeque::from([Ok(4), Err(Error::from(ErrorKind::BrokenPipe))]),
            flush_err: false,
        };
        let mut out = b"CTRLPOST".to_vec();
        let (mut req_at, mut wrote) = (Some(4), false);
        assert!(
            try_write_now_to(&mut w, &mut out, Some((&mut req_at, &mut wrote)))
                .expect("ready")
                .is_err()
        );
        assert!(
            !wrote,
            "exact control-only non-blocking write leaves wrote=false"
        );
        assert_eq!(req_at, Some(0));
        assert_eq!(out, b"POST");

        let mut w = MockWriter {
            steps: VecDeque::from([Ok(5)]),
            flush_err: false,
        };
        let mut out = b"CTRLPOST".to_vec();
        let (mut req_at, mut wrote) = (Some(4), false);
        let _ = try_write_now_to(&mut w, &mut out, Some((&mut req_at, &mut wrote)));
        assert!(
            wrote,
            "non-blocking write past control prefix sets wrote=true"
        );
        assert_eq!(req_at, None);
    });
}

/// Answers a scripted request by its body: `panic` unwinds, `hold` keeps the answer's end back in the transport, and
/// `full` keeps its stream full, then sends `after`. Any other body is answered at once.
struct Scripted;

impl Exchange for Scripted {
    async fn serve<R: Respond>(&self, request: &Request, out: &mut R) {
        let mut head = Reply::new();
        head.put_pod(g::H_STATUS, &U32Rec { value: 200, _r: 0 })
            .expect("a head");
        let head = head.as_bytes();
        let body = request.body.as_slice();
        assert_ne!(body, b"panic", "the handler panics on request");
        if matches!(body, b"hold" | b"full") {
            let _ = out.emit(t::E_HEAD | t::E_BODY, 0, &[head, body]);
            if out.flush().await.is_ok() && body == b"full" {
                let _ = out.emit(t::E_BODY, 0, &[b"after"]);
            }
            let _ = out.emit(t::E_END, 0, &[&[]]);
        } else {
            let _ = out.emit(t::E_HEAD | t::E_END, 0, &[head, &[]]);
        }
    }
}

/// The peer's end of a scripted connection, and what it has read.
struct Peer {
    wire: tokio::io::DuplexStream,
    seen: Vec<u8>,
}

impl Peer {
    async fn send(&mut self, script: &str) {
        self.wire
            .write_all(script.as_bytes())
            .await
            .expect("the connection takes the script");
    }

    /// Reads until `mark` was seen: false once the connection ended, or `within_ms` passed, without it.
    async fn sees_in(&mut self, mark: &str, within_ms: u64) -> bool {
        let due = tokio::time::Instant::now() + Duration::from_millis(within_ms);
        loop {
            if String::from_utf8_lossy(&self.seen).contains(mark) {
                return true;
            }
            let mut chunk = [0u8; 512];
            match tokio::time::timeout_at(due, self.wire.read(&mut chunk)).await {
                Ok(Ok(n)) if n > 0 => self.seen.extend_from_slice(&chunk[..n]),
                _ => return false,
            }
        }
    }

    async fn sees(&mut self, mark: &str) -> bool {
        self.sees_in(mark, 5_000).await
    }
}

/// Serves a request until its caller is gone, and then notes that it finished what it began.
#[derive(Default)]
struct Lingers<const DROPPED: bool> {
    begun: Notify,
    finished: std::sync::atomic::AtomicBool,
}

impl<const DROPPED: bool> Exchange for Lingers<DROPPED> {
    const DROPPED_WITH_CALLER: bool = DROPPED;

    async fn serve<R: Respond>(&self, _request: &Request, out: &mut R) {
        self.begun.notify_one();
        while !out.is_gone() {
            pause(1).await;
        }
        self.finished.store(true, Ordering::Release);
    }
}

/// One connection that [`Scripted`] answers: see [`scripted_by`].
fn scripted<T, F: Future<Output = T>>(
    alpn: &str,
    limits: &ConnLimits,
    stop: &LocalStop,
    client: impl FnOnce(Peer) -> F,
) -> T {
    scripted_by(Arc::new(Scripted), alpn, limits, stop, client)
}

/// One scripted connection (`alpn` `h2`: a multiplexed one) that `exchange` answers, served over a duplex while
/// `client` drives its peer.
fn scripted_by<E: Exchange, T, F: Future<Output = T>>(
    exchange: Arc<E>,
    alpn: &str,
    limits: &ConnLimits,
    stop: &LocalStop,
    client: impl FnOnce(Peer) -> F,
) -> T {
    let transport = Arc::new(crate::script_tests::opened("scripted"));
    let security = PreparedSecurity::default();
    let rt = crate::rt::current_thread().expect("runtime");
    tokio::task::LocalSet::new().block_on(&rt, async {
        let (near, far) = tokio::io::duplex(64 * 1024);
        let meta = ServeConnMeta {
            peer: "127.0.0.1:41234".parse().expect("peer addr"),
            peer_cert: None,
            local: "127.0.0.1:443",
            alpn,
            is_tls: false,
            security: &security,
            limits,
            head_start: Instant::now(),
        };
        let served = serve_conn(
            ConnStream::Duplex(near),
            meta,
            (transport, Arc::from([])),
            exchange,
            stop.clone(),
        );
        let peer = Peer {
            wire: far,
            seen: Vec::new(),
        };
        let both = async { tokio::join!(client(peer), served).0 };
        within(Duration::from_secs(30), both)
            .await
            .expect("the connection ends once its peer is gone")
    })
}

fn quick(read_ms: u64) -> ConnLimits {
    ConnLimits {
        read_timeout: Duration::from_millis(read_ms),
        ..ConnLimits::default()
    }
}

async fn pause(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

/// Whether [`Lingers`] finished a multiplexed request whose caller reset it.
fn finishes_after_a_reset<const DROPPED: bool>() -> bool {
    let exchange = Arc::new(Lingers::<DROPPED>::default());
    let (limits, stop, begun) = (ConnLimits::default(), LocalStop::new(), &exchange.begun);
    let served = Arc::clone(&exchange);
    scripted_by(served, "h2", &limits, &stop, |mut peer| async move {
        peer.send("H1\nE1\n").await;
        begun.notified().await;
        peer.send("R1\n").await;
    });
    exchange.finished.load(Ordering::Acquire)
}

#[test]
fn a_reset_http2_request_is_dropped_unless_its_exchange_finishes_what_it_began() {
    assert!(!finishes_after_a_reset::<true>(), "nobody waits for it");
    assert!(finishes_after_a_reset::<false>(), "it was cut half way");
}

#[test]
fn a_drain_answers_the_request_whose_body_is_still_arriving() {
    for alpn in ["h2", ""] {
        let stop = LocalStop::new();
        let answered = scripted(alpn, &ConnLimits::default(), &stop, |mut peer| {
            let stop = stop.clone();
            async move {
                peer.send("H1\nB1 the first half\n").await;
                pause(50).await;
                stop.trigger();
                pause(50).await;
                let _ = peer.wire.write_all(b"B1 the rest\nE1\n").await;
                peer.sees("end 1").await
            }
        });
        assert!(answered, "alpn {alpn:?}: the upload was dropped by a drain");
    }
}

#[test]
fn a_drain_closes_an_idle_http1_connection_over_what_its_peer_still_sends() {
    let stop = LocalStop::new();
    let taken = scripted("", &ConnLimits::default(), &stop, |mut peer| {
        let stop = stop.clone();
        async move {
            peer.send("H1\nE1\n").await;
            assert!(peer.sees("end 1").await);
            stop.trigger();
            pause(50).await;
            peer.wire.write_all(b"H3\n").await.is_ok()
        }
    });
    assert!(taken, "the socket was dropped over its peer's bytes");
}

#[test]
fn a_timer_a_session_asked_for_earlier_outlives_a_read_that_asks_for_none() {
    let limits = ConnLimits::default();
    let ran = scripted("", &limits, &LocalStop::new(), |mut peer| async move {
        peer.send("QP9\nA0\n").await;
        pause(10).await;
        peer.send("P1\n").await;
        assert!(peer.sees("echo P1").await);
        peer.sees_in("echo P9", 2_000).await
    });
    assert!(ran, "the timer runs when it was asked for");
}

#[test]
fn a_late_http2_upload_ends_its_own_stream_alone() {
    let (reset, answered) = scripted(
        "h2",
        &quick(100),
        &LocalStop::new(),
        |mut peer| async move {
            peer.send("H1\nH3\nB3 hold\nE3\n").await;
            let reset = peer.sees("reset 1").await;
            let _ = peer.wire.write_all(b"W3\n").await;
            (reset, peer.sees("end 3").await)
        },
    );
    assert!(reset, "the late upload's stream is reset");
    assert!(answered, "another stream's answer is finished");
}

#[test]
fn an_http2_answer_still_being_delivered_is_neither_idle_nor_drained() {
    for drain in [false, true] {
        let stop = LocalStop::new();
        let whole = scripted("h2", &quick(100), &stop, |mut peer| {
            let stop = stop.clone();
            async move {
                peer.send("H1\nB1 hold\nE1\n").await;
                assert!(peer.sees("head 1 200").await);
                if drain {
                    stop.trigger();
                }
                pause(400).await;
                let _ = peer.wire.write_all(b"W1\n").await;
                peer.sees("end 1").await
            }
        });
        assert!(whole, "drain {drain}: the answer was cut");
    }
}

#[test]
fn an_answer_waits_while_its_http2_stream_is_full() {
    let limits = ConnLimits::default();
    let (early, after) = scripted("h2", &limits, &LocalStop::new(), |mut peer| async move {
        peer.send("H1\nB1 full\nE1\n").await;
        assert!(peer.sees("head 1 200").await);
        let early = peer.sees_in("body 1 after", 200).await;
        peer.send("W1\n").await;
        (early, peer.sees("body 1 after").await)
    });
    assert!(!early, "nothing is framed on a stream that takes no more");
    assert!(after, "the answer goes on once the stream is writable");
}

#[test]
fn an_http2_stream_kept_full_past_the_write_timeout_is_reset() {
    let limits = ConnLimits {
        write_timeout: Duration::from_millis(100),
        ..ConnLimits::default()
    };
    let reset = scripted("h2", &limits, &LocalStop::new(), |mut peer| async move {
        peer.send("H1\nB1 full\nE1\n").await;
        peer.sees(&format!("reset 1 {}", t::RESET_STALLED)).await
    });
    assert!(reset, "a peer that does not read loses its stream");
}

#[test]
fn an_http2_handler_that_panics_resets_its_stream() {
    let limits = ConnLimits::default();
    let reset = scripted("h2", &limits, &LocalStop::new(), |mut peer| async move {
        peer.send("H1\nB1 panic\nE1\n").await;
        peer.sees("reset 1").await
    });
    assert!(reset, "its caller is told at once");
}

#[test]
fn a_late_http1_body_is_answered_408() {
    let refused = scripted("", &quick(100), &LocalStop::new(), |mut peer| async move {
        peer.send("H1\nB1 a first piece\n").await;
        peer.sees("head 1 408").await
    });
    assert!(refused, "the caller learns why its connection ends");
}

#[test]
fn small_bodies_of_one_connection_do_not_make_the_next_one_too_large() {
    let mut inbox = Inbox {
        max_body: 1024,
        ..Inbox::default()
    };
    for stream in [1, 3, 5] {
        inbox.take(Event::Head {
            stream,
            end: false,
            head: Records::new(&[]),
        });
        inbox.take(Event::Body {
            stream,
            flags: 0,
            bytes: &[b'x'; 512],
        });
        inbox.take(Event::End(stream));
    }
    assert_eq!(inbox.done.len(), 3);
    for request in &inbox.done {
        assert!(!request.over, "each body is under the per-request cap");
        assert!(!request.budget_exhausted, "and the connection has room");
    }
}

/// A scripted client session over a loopback socket, and its peer's end.
async fn scripted_upstream() -> (Upstream, TcpStream) {
    scripted_upstream_as(None).await
}

/// [`scripted_upstream`] on the explicit wire protocol `proto` (`h2c`: a multiplexed session).
async fn scripted_upstream_as(proto: Option<&str>) -> (Upstream, TcpStream) {
    let transport = crate::script_tests::opened("scripted-upstream");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let socket = TcpStream::connect(addr).await.expect("connect");
    let (peer, _) = listener.accept().await.expect("accept");
    let up = Upstream::over(&transport, "localhost", socket, None, proto)
        .await
        .expect("a session");
    (up, peer)
}

#[test]
fn an_upstream_that_keeps_reading_is_not_cut_however_long_the_write_takes() {
    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let (mut up, mut peer) = scripted_upstream().await;
        up.out = WipedVec(vec![0; 32 * 1024 * 1024]);
        let reads = async {
            let mut chunk = vec![0u8; 512 * 1024];
            while peer.read(&mut chunk).await.is_ok_and(|n| n > 0) {
                pause(5).await;
            }
        };
        let sent = tokio::select! {
            sent = up.flush_within(Duration::from_millis(150)) => sent,
            () = reads => panic!("the upstream closed early"),
        };
        assert_eq!(sent, Ok(()), "it took bytes all along");
    });
}

#[test]
fn a_large_request_leaves_no_large_buffer_behind_once_it_is_sent() {
    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let (mut up, mut peer) = scripted_upstream().await;
        up.out = WipedVec(vec![0; 1 << 20]);
        let reads = async {
            let mut chunk = vec![0u8; 64 * 1024];
            while peer.read(&mut chunk).await.is_ok_and(|n| n > 0) {}
        };
        let sent = tokio::select! {
            sent = up.flush_within(Duration::from_secs(5)) => sent,
            () = reads => panic!("the upstream closed early"),
        };
        assert_eq!(sent, Ok(()));
        let held = up.out.capacity();
        assert!(held <= READ_LARGE, "{held} bytes held for the answer");
    });
}

#[test]
fn only_another_name_issuer_or_key_makes_a_far_end_untrusted() {
    let rt = crate::rt::current_thread().expect("runtime");
    let dialled = |known: bool, expired: bool, pins: &[[u8; 32]]| {
        let (mut trust, acceptor) = crate::script_tests::tls_far_end(known, expired);
        trust.pins = pins.to_vec();
        let client = crate::tls::Client::new(&trust).expect("a client");
        let transport = crate::script_tests::opened("scripted-tls");
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("address");
            let socket = TcpStream::connect(addr).await.expect("connect");
            let far = async {
                let (peer, _) = listener.accept().await.expect("accept");
                let _ = acceptor.accept(peer).await;
            };
            let dial = Upstream::over(&transport, "localhost", socket, Some(&client), None);
            tokio::join!(dial, far).0.map(drop)
        })
    };
    let valid = dialled(true, false, &[]);
    assert!(valid.is_ok(), "{valid:?}");
    let moved = dialled(true, false, &[[0; 32]]);
    assert!(matches!(moved, Err(DialError::Untrusted(_))), "{moved:?}");
    let unknown = dialled(false, false, &[]);
    assert!(
        matches!(unknown, Err(DialError::Untrusted(_))),
        "{unknown:?}"
    );
    let expired = dialled(true, true, &[]);
    assert!(
        matches!(expired, Err(DialError::Unreachable(_))),
        "{expired:?}"
    );
}

#[test]
fn a_cancelled_upstream_flush_keeps_its_clock() {
    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let (mut up, _peer) = scripted_upstream().await;
        up.out = WipedVec(vec![0; 64 * 1024 * 1024]);
        let mut cut = None;
        for _ in 0..40 {
            let flush = up.flush_within(Duration::from_millis(300));
            cut = within(Duration::from_millis(50), flush).await;
            if cut.is_some() {
                break;
            }
        }
        assert_eq!(cut, Some(Err("upstream write timed out".to_owned())));
        assert!(up.closed);
    });
}

#[test]
fn what_an_upstream_said_is_not_lost_to_the_write_that_fails_after_it() {
    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let (mut up, mut peer) = scripted_upstream().await;
        // The ping's answer cannot be written.
        let UpstreamWire::Plain(tcp) = &up.tcp else {
            panic!("a plain socket");
        };
        socket2::SockRef::from(tcp)
            .shutdown(std::net::Shutdown::Write)
            .expect("shut the write side");
        peer.write_all(b"B1 the last words\nP0\n")
            .await
            .expect("write");
        let (more, events) = up.read_events().await.expect("the events come first");
        assert!(more, "the failure is still to be told");
        assert!(
            matches!(&events[..], [UpEvent::Body { bytes, .. }] if bytes.as_slice() == b"the last words"),
            "{events:?}"
        );
        assert!(up.read_events().await.is_err(), "then the failure");
    });
}

#[test]
fn a_request_its_socket_would_not_take_is_not_said_to_be_refused() {
    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let (mut up, _peer) = scripted_upstream().await;
        let UpstreamWire::Plain(tcp) = &up.tcp else {
            panic!("a plain socket");
        };
        socket2::SockRef::from(tcp)
            .shutdown(std::net::Shutdown::Write)
            .expect("shut the write side");
        assert!(up.try_send_now(b"", b"").is_err());
        assert!(!up.wrote_any());
        assert!(!up.refused(), "its bytes were offered to the socket");
    });
}

#[test]
fn a_timer_asked_for_earlier_outlives_a_read_that_asks_for_none() {
    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let (mut up, mut peer) = scripted_upstream().await;
        up.send(b"", b"").await.expect("the request is sent");
        let due = busbar_plugin_sdk::host_side::refresh_mono_ns() + 3_600_000_000_000;
        up.wake = Some(due);
        peer.write_all(b"B1 x\n").await.expect("write");
        assert_eq!(up.read(&mut |_| {}).await, Ok(true));
        assert_eq!(up.wake, Some(due), "it is asked for once");
    });
}

/// Writes to `up`'s plain socket until it takes no more.
async fn choke(up: &Upstream) {
    let UpstreamWire::Plain(tcp) = &up.tcp else {
        panic!("a plain socket");
    };
    let idle = Duration::from_millis(50);
    while within(idle, tcp.writable()).await.is_some() {
        let _ = tcp.try_write(&[0; 4096]);
    }
}

#[test]
fn what_a_cancelled_read_left_is_told_with_whether_more_follows() {
    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let (mut up, mut peer) = scripted_upstream_as(Some("h2c")).await;
        up.send(b"", b"").await.expect("the request is sent");
        choke(&up).await;
        // The peer takes no new streams, and the ping's answer cannot be written yet.
        up.closed = true;
        peer.write_all(b"H1\nP0\n").await.expect("write");
        let cut = within(Duration::from_millis(50), up.read_events()).await;
        assert!(cut.is_none(), "{cut:?}");
        let (more, events) = up.read_events().await.expect("the events it had read");
        assert!(
            matches!(events[..], [UpEvent::Head { end: false, .. }]),
            "{events:?}"
        );
        assert!(more, "its answer has not ended");
    });
}

#[test]
fn a_full_upstream_stream_holds_the_next_message_until_it_is_writable() {
    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let (mut up, mut peer) = scripted_upstream_as(Some("h2c")).await;
        up.send(b"", b"").await.expect("the request is sent");
        assert!(!up.paused());
        up.send_body(0, b"full").await.expect("a message is taken");
        assert!(up.paused(), "its stream takes no more");
        peer.write_all(b"W1\n").await.expect("write");
        let (more, events) = up.read_events().await.expect("a read");
        assert!(more && events.is_empty(), "{events:?}");
        assert!(!up.paused(), "its stream takes more again");
    });
}

#[test]
fn a_full_upstream_stream_holds_messages_only_so_long() {
    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let (mut up, _peer) = scripted_upstream_as(Some("h2c")).await;
        up.send(b"", b"").await.expect("the request is sent");
        up.send_body(0, b"full").await.expect("a message is taken");
        let soon = tokio::time::Instant::now() + Duration::from_millis(20);
        up.cold.as_mut().expect("its pause").full = Some(soon);
        let read = within(Duration::from_secs(5), up.read_events()).await;
        let (more, events) = read.expect("the pause ends the read").expect("a read");
        assert!(more && events.is_empty(), "{events:?}");
        assert!(!up.paused());
    });
}

/// The write buffer one large message grew is let go once an upgraded session has written it; any other answer's is
/// kept for its connection.
#[test]
fn an_upgraded_session_keeps_no_large_empty_write_buffer() {
    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let transport = crate::script_tests::opened("upgraded-out");
        let (security, stopped) = (PreparedSecurity::default(), LocalStop::new());
        for upgraded in [true, false] {
            let mut out = Vec::with_capacity(1 << 20);
            let conn = Conn {
                role: ROLE_SERVER,
                ..Conn::default()
            };
            let (mut session, _) =
                Session::begin(&transport, &conn, &mut out, &mut |_| {}).expect("a session");
            let (wire, _client) = tokio::io::duplex(64);
            let (mut tcp, mut sleep) = (ConnStream::Duplex(wire), new_timer());
            let mut answer = Answer {
                tcp: &mut tcp,
                write_timeout: Some(Duration::from_secs(1)),
                batch_started: None,
                session: &mut session,
                stream: 1,
                out: &mut out,
                close: false,
                wake: None,
                upgrades: &[],
                req_head: &[],
                peer: "127.0.0.1:41234",
                local: "127.0.0.1:443",
                alpn: "",
                tls: false,
                security: &security,
                stopped: &stopped,
                sleep: &mut sleep,
                upgraded,
                ws: None,
            };
            assert_eq!(answer.flush().await, Ok(()), "nothing to write");
            assert_eq!(out.capacity() > READ_LARGE, !upgraded);
        }
    });
}

#[test]
fn a_second_listener_on_a_live_address_is_refused() {
    let first = socket("127.0.0.1:0".parse().expect("address")).expect("a free port");
    let second = socket(first.local_addr().expect("its address"));
    let refused = second.map(drop).map_err(|why| why.kind());
    assert_eq!(refused, Err(std::io::ErrorKind::AddrInUse));
}

/// Held by the test that changes the process-wide blocked hosts, and by those whose cached connections it would end.
static BLOCKED_HOSTS: Mutex<()> = Mutex::new(());

#[test]
fn a_pooled_upstream_is_not_reused_once_the_blocked_hosts_change() {
    let _held = BLOCKED_HOSTS.lock().unwrap_or_else(PoisonError::into_inner);
    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let (mut up, _peer) = scripted_upstream().await;
        up.ended = true;
        assert!(up.idle_alive(), "a clean connection is reused");
        crate::needs::set_blocked_metadata_hosts(vec!["203.0.113.77".into()]);
        assert!(
            !up.idle_alive(),
            "its address was judged under another list"
        );
        crate::needs::set_blocked_metadata_hosts(Vec::new());
    });
}

#[test]
fn an_http2_answer_nobody_takes_ends_its_connection_at_the_write_timeout() {
    let limits = ConnLimits {
        write_timeout: Duration::from_millis(200),
        ..quick(50)
    };
    let took = scripted("h2", &limits, &LocalStop::new(), |mut peer| async move {
        peer.send("H1\nB1 hold\nE1\n").await;
        let began = Instant::now();
        assert!(!peer.sees("end 1").await, "its window never comes");
        began.elapsed()
    });
    assert!(took >= Duration::from_millis(100), "{took:?}: not as idle");
    assert!(took < Duration::from_secs(4), "{took:?}: not held for good");
}

#[test]
fn a_protocol_preface_cut_into_pieces_is_put_back_together() {
    let limits = ConnLimits::default();
    for (pieces, line) in [
        (&["P", "OST 1\nH1\nE1\n"][..], "echo POST 1\n"),
        (
            &["PRI * HT", "TP/2.0\r\n\r\nS", "M\r\n\r\nH1\nE1\n"][..],
            "echo PRI * HTTP/2.0\n",
        ),
    ] {
        let stop = LocalStop::new();
        let whole = scripted("", &limits, &stop, |mut peer| async move {
            for piece in pieces {
                peer.send(piece).await;
                pause(20).await;
            }
            peer.sees(line).await && peer.sees("end 1").await
        });
        assert!(whole, "{pieces:?}");
    }
}

#[test]
fn one_connection_past_what_a_source_may_hold_is_told_to_retry() {
    let mut inbox = Inbox::default();
    let megabyte = vec![b'x'; 1024 * 1024];
    let send = |inbox: &mut Inbox, stream| {
        inbox.take(Event::Head {
            stream,
            end: false,
            head: Records::new(&[]),
        });
        inbox.take(Event::Body {
            stream,
            flags: 0,
            bytes: &megabyte,
        });
    };
    let room = PEER_BODY_MAX / megabyte.len();
    for stream in 0..room as u64 {
        send(&mut inbox, stream);
        inbox.take(Event::End(stream));
    }
    send(&mut inbox, 1_001);
    inbox.take(Event::End(1_001));
    let refused = inbox.done.pop_back().expect("read to its end");
    assert!(refused.budget_exhausted && !refused.over, "503, never 413");
    // A reset of a request that waits, and of one still arriving, gives its room back.
    inbox.take(Event::Reset(0, false));
    send(&mut inbox, 1_003);
    inbox.take(Event::Reset(1_003, false));
    send(&mut inbox, 1_005);
    inbox.take(Event::End(1_005));
    let taken = inbox.done.pop_back().expect("read to its end");
    assert!(!taken.budget_exhausted, "the reset gave its bytes back");
}

#[test]
fn a_body_is_not_late_for_the_time_nothing_was_read() {
    let mut inbox = Inbox::default();
    let began = Instant::now();
    let long_ago = began - Duration::from_secs(60);
    for stream in [1, 3] {
        inbox.take_at(
            Event::Head {
                stream,
                end: false,
                head: Records::new(&[]),
            },
            long_ago,
        );
    }
    inbox.pause(Duration::from_secs(60));
    inbox.expire(READ_TIMEOUT_DEFAULT);
    assert!(inbox.expired.is_empty(), "the pause is not the peer's");
    inbox.open[0].last_body = long_ago;
    inbox.expire(READ_TIMEOUT_DEFAULT);
    assert_eq!(inbox.expired, [1], "each body is judged on its own");
    assert_eq!(inbox.open.len(), 1);
}

#[test]
fn a_close_reads_what_the_peer_still_sends_so_the_answer_arrives() {
    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let mut peer = TcpStream::connect(addr).await.expect("connect");
        let (mut near, _) = listener.accept().await.expect("accept");
        peer.write_all(&[b'x'; 4096]).await.expect("unread input");
        near.write_all(b"refused").await.expect("the answer");
        let close = async {
            hang_up(&mut near, Duration::from_secs(10)).await;
            drop(near);
        };
        let reads = async {
            peer.write_all(&[b'x'; 4096]).await.expect("more input");
            let mut got = Vec::new();
            peer.read_to_end(&mut got).await.expect("a clean close");
            drop(peer);
            got
        };
        let ((), got) = tokio::join!(close, reads);
        assert_eq!(got, b"refused");
    });
}

#[test]
fn a_connection_closed_past_the_cap_is_counted() {
    let transport = Arc::new(crate::script_tests::opened("scripted-gate"));
    let mut listener = bind("127.0.0.1:0", transport, 1, None).expect("bind");
    listener.gate = Arc::new(Gate {
        live: AtomicUsize::new(0),
        max: 1,
    });
    let addr = listener.addr();
    let running = serve_named(vec![listener], Arc::new(Scripted), "gate").expect("serve");
    let before = listener_cap_refusals();
    let held = std::net::TcpStream::connect(addr).expect("the first");
    let mut refused = std::net::TcpStream::connect(addr).expect("the second");
    let due = Some(Duration::from_secs(10));
    refused.set_read_timeout(due).expect("a read timeout");
    let read = std::io::Read::read(&mut refused, &mut [0u8; 8]);
    let reset = std::io::ErrorKind::ConnectionReset;
    assert!(read.map_or_else(|e| e.kind() == reset, |n| n == 0));
    assert_eq!(listener_cap_refusals(), before + 1);
    drop(held);
    running.stop();
}

#[test]
fn idle_reaper_releases_buffers_returned_by_cached_upstreams_in_one_pass() {
    let _held = BLOCKED_HOSTS.lock().unwrap_or_else(PoisonError::into_inner);
    let transport = crate::instance::test_stub::opened("idle-buffer-reclamation");
    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        release_worker_idle();
        let (mut up, _peer) = tests::stub_upstream(&transport).await;
        up.ended = true;
        clear_wiped(&mut up.out);
        up.chunk = WipedVec(vec![42; UPSTREAM_READ]);
        up.chunk_hwm = UPSTREAM_READ;
        let key = cache_ref(
            &transport,
            "localhost",
            80,
            None,
            crate::egress::Reach::Public,
        );
        assert!(up.reusable());
        UPSTREAM_CACHE.with(|cache| cache.borrow_mut().put(key, up));

        release_worker_idle();

        let retained = READ_STASH.with(|stash| stash.borrow().len());
        let mut up = UPSTREAM_CACHE
            .with(|cache| cache.borrow_mut().take(key))
            .expect("idle buffer reclamation preserves a live keep-alive socket");
        assert!(up.reusable());
        assert!(up.chunk.is_empty());
        assert!(Upstream::wire_open(&mut up.tcp));
        assert_eq!(
            retained, 0,
            "the same idle pass must empty returned read buffers"
        );
    });
}

/// A warm connection stays where it is between its exchanges: only the handle to it goes into the cache and out again.
#[test]
fn a_cached_upstream_is_handed_out_from_where_it_was_dialled() {
    let _held = BLOCKED_HOSTS.lock().unwrap_or_else(PoisonError::into_inner);
    let transport = crate::instance::test_stub::opened("boxed-upstream");
    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let (mut up, _peer) = tests::stub_upstream(&transport).await;
        let (at, public) = (std::ptr::from_ref(&*up), crate::egress::Reach::Public);
        for exchange in 0..3 {
            up.ended = true;
            clear_wiped(&mut up.out);
            up.release_judged(&transport, "warm.test", 80, None, public);
            up = Upstream::take_cached(&transport, "warm.test", 80, None, public)
                .expect("a live connection");
            assert_eq!(std::ptr::from_ref(&*up), at, "after exchange {exchange}");
        }
        // One that did not end its exchange is not kept, box or not.
        up.ended = false;
        up.release_judged(&transport, "warm.test", 80, None, public);
        assert!(Upstream::take_cached(&transport, "warm.test", 80, None, public).is_none());
    });
}

#[test]
fn ws_message_wipes_on_drop_and_undelivered_queue() {
    let mut ws = WsState::default();
    take_ws_event(
        Event::Body {
            stream: 0,
            flags: t::MSG_TEXT | t::MSG_FIN,
            bytes: b"ws-secret-1",
        },
        &mut ws.msg_queue,
        &mut ws.ws_closed,
        &mut ws.ws_gone,
    );
    take_ws_event(
        Event::Body {
            stream: 0,
            flags: t::MSG_BINARY | t::MSG_FIN,
            bytes: b"ws-secret-2",
        },
        &mut ws.msg_queue,
        &mut ws.ws_closed,
        &mut ws.ws_gone,
    );
    assert_eq!(ws.msg_queue.len(), 2);

    // Popping and dropping a single message (error / veto path) must wipe its payload.
    let first = ws.msg_queue.pop_front().expect("first queued ws message");
    let before_one = busbar_plugin_sdk::secure::wipe_counts().1;
    drop(first);
    assert_eq!(
        busbar_plugin_sdk::secure::wipe_counts().1 - before_one,
        1,
        "dropping a single Msg::Message must wipe its payload"
    );

    // Dropping undelivered remaining queue entries (cancelled / closed path) must wipe each one.
    let remaining = std::mem::take(&mut ws.msg_queue);
    let before_queue = busbar_plugin_sdk::secure::wipe_counts().1;
    drop(remaining);
    assert_eq!(
        busbar_plugin_sdk::secure::wipe_counts().1 - before_queue,
        1,
        "dropping undelivered WsState.msg_queue entries must wipe each payload"
    );
}

#[test]
fn up_event_head_body_trailers_wipe_on_drop_and_pending_error() {
    let mut head_reply = Reply::new();
    head_reply
        .put_pod(g::H_STATUS, &U32Rec { value: 200, _r: 0 })
        .expect("status");
    let mut trailer_reply = Reply::new();
    trailer_reply
        .put_pair(g::PAIR, "x-trailer", b"trailer-secret")
        .expect("trailer");

    let mut cold = UpCold::default();
    up_events(
        Event::Head {
            stream: 1,
            end: false,
            head: Records::new(head_reply.as_bytes()),
        },
        &mut cold.pending_events,
    );
    up_events(
        Event::Body {
            stream: 1,
            flags: 0,
            bytes: b"upstream-body-secret",
        },
        &mut cold.pending_events,
    );
    up_events(
        Event::Trailers {
            stream: 1,
            pairs: Records::new(trailer_reply.as_bytes()),
        },
        &mut cold.pending_events,
    );
    up_events(
        Event::Whole {
            stream: 1,
            end: true,
            head: Records::new(head_reply.as_bytes()),
            body: b"upstream-whole-secret",
        },
        &mut cold.pending_events,
    );
    assert_eq!(cold.pending_events.len(), 6);

    let before = busbar_plugin_sdk::secure::wipe_counts().1;
    drop(cold);
    assert_eq!(
        busbar_plugin_sdk::secure::wipe_counts().1 - before,
        5,
        "dropping undelivered UpCold.pending_events must wipe Head, Body, Trailers, and Whole payloads"
    );
}

/// Reads `peer` until `mark` was seen, or two seconds passed without it.
async fn peer_sees(peer: &mut TcpStream, mark: &str) -> bool {
    let mut seen = Vec::new();
    let due = tokio::time::Instant::now() + Duration::from_secs(2);
    while !String::from_utf8_lossy(&seen).contains(mark) {
        let mut chunk = [0u8; 256];
        match tokio::time::timeout_at(due, peer.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => seen.extend_from_slice(&chunk[..n]),
            _ => return false,
        }
    }
    true
}

#[test]
fn body_the_timer_hands_over_gives_its_credit_back() {
    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let (mut up, mut peer) = scripted_upstream_as(Some("h2c")).await;
        up.send(b"", b"").await.expect("the request is sent");
        peer.write_all(b"H1\nB1 four\nQB1 seven b\nQB1 five!\nT0\n")
            .await
            .expect("write");
        let mut got = Vec::new();
        while got.len() < 16 {
            let more = up
                .read(&mut |event| {
                    if let Event::Body { bytes, .. } = event {
                        got.extend_from_slice(bytes);
                    }
                })
                .await
                .expect("a read");
            assert!(more, "the answer has not ended");
        }
        assert_eq!(got, b"fourseven bfive!");
        assert!(peer_sees(&mut peer, "credit 1 5").await, "the last piece");
    });
}

#[test]
fn what_the_transport_still_holds_when_the_upstream_closes_is_handed_over() {
    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let (mut up, mut peer) = scripted_upstream_as(Some("h2c")).await;
        up.send(b"", b"").await.expect("the request is sent");
        peer.write_all(b"H1\nQB1 one\nQB1 two\nQE1\n")
            .await
            .expect("write");
        peer.shutdown().await.expect("the peer closes its side");
        let (mut got, mut ended) = (Vec::new(), false);
        let mut on = |event: Event<'_>| match event {
            Event::Body { bytes, .. } => got.extend_from_slice(bytes),
            Event::End(1) => ended = true,
            _ => {}
        };
        while up.read(&mut on).await.expect("a read") {}
        assert_eq!(got, b"onetwo", "body held back past the close is not lost");
        assert!(ended, "nor is the end that makes the answer whole");
        assert!(!up.reusable(), "the connection is over");
    });
}

#[test]
fn credit_of_interleaved_streams_is_summed_per_stream_in_the_order_they_came() {
    let mut inbox = Inbox::default();
    for (stream, bytes) in [
        (1, &b"four"[..]),
        (3, b"six by"),
        (1, b"five!"),
        (5, b""),
        (3, b"1"),
    ] {
        inbox.take(Event::Body {
            stream,
            flags: 0,
            bytes,
        });
    }
    assert_eq!(inbox.credits, [(1, 9), (3, 7)]);
}

#[test]
fn a_transport_that_never_stops_asking_for_its_timer_cannot_hold_a_closed_upstream() {
    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let (mut up, mut peer) = scripted_upstream_as(Some("h2c")).await;
        up.send(b"", b"").await.expect("the request is sent");
        let frames = "QB1 x\n".repeat(4 * EOF_TIMERS);
        peer.write_all(frames.as_bytes()).await.expect("write");
        peer.shutdown().await.expect("the peer closes its side");
        let mut late = 0;
        let mut count = |e: Event<'_>| late += usize::from(matches!(e, Event::Body { .. }));
        while up.read(&mut count).await.unwrap_or(false) {}
        assert!(up.closed);
        assert!(
            (1..=EOF_TIMERS).contains(&late),
            "the drain ends at its bound, not with the script: {late}"
        );
    });
}

#[test]
fn each_full_http2_stream_goes_on_with_its_own_window() {
    let limits = ConnLimits::default();
    let (third, early, first) = scripted("h2", &limits, &LocalStop::new(), |mut peer| async move {
        peer.send("H1\nB1 full\nE1\nH3\nB3 full\nE3\n").await;
        assert!(peer.sees("head 1 200").await && peer.sees("head 3 200").await);
        peer.send("W3\n").await;
        let third = peer.sees("body 3 after").await && peer.sees("end 3").await;
        let early = peer.sees_in("body 1 after", 100).await;
        peer.send("W1\n").await;
        (third, early, peer.sees("end 1").await)
    });
    assert!(third, "the stream with a window goes on");
    assert!(!early, "the other still waits for its own");
    assert!(first, "and goes on once it has it");
}

#[test]
fn a_reset_http2_stream_leaves_the_others_waiting_for_their_own_window() {
    let limits = ConnLimits::default();
    let whole = scripted("h2", &limits, &LocalStop::new(), |mut peer| async move {
        peer.send("H1\nB1 full\nE1\nH3\nB3 full\nE3\n").await;
        assert!(peer.sees("head 1 200").await && peer.sees("head 3 200").await);
        peer.send("R1\n").await;
        assert!(!peer.sees_in("body 3 after", 100).await);
        peer.send("W3\n").await;
        peer.sees("end 3").await
    });
    assert!(whole, "a reset wakes nobody else and loses nobody");
}

/// Each slice is copied as it is classed: a payload beside a head costs no byte-wise copy, the head always does, and a
/// slice past the mask is never taken for public.
#[test]
fn a_joined_write_copies_byte_wise_only_the_slices_not_classed_payload() {
    let rt = crate::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let cli = TcpStream::connect(addr).await.expect("connect");
        let (mut srv, _) = listener.accept().await.expect("accept");
        let (head, body) = ([b'h'; 96], [b'b'; 800]);
        for (public, secret) in [(0b10, head.len()), (0b01, body.len()), (0b11, 0), (0, 896)] {
            busbar_plugin_sdk::secure::reset_copied_bytes();
            let iov = [std::io::IoSlice::new(&head), std::io::IoSlice::new(&body)];
            let n = try_write_vectored_plain(&cli, &iov, public).expect("writev");
            assert_eq!(
                (n, busbar_plugin_sdk::secure::copied_bytes()),
                (896, secret)
            );
            let mut got = vec![0u8; n];
            tokio::io::AsyncReadExt::read_exact(&mut srv, &mut got)
                .await
                .expect("read");
            assert!(got.starts_with(&head) && got.ends_with(&body));
        }
        let ninth: Vec<_> = (0..9).map(|_| std::io::IoSlice::new(&head)).collect();
        busbar_plugin_sdk::secure::reset_copied_bytes();
        let n = try_write_vectored_plain(&cli, &ninth, u8::MAX).expect("writev");
        assert_eq!(
            (n, busbar_plugin_sdk::secure::copied_bytes()),
            (864, head.len())
        );
    });
}

/// A peer that sends before it reads: what it sends is taken while the answers it leaves unread wait, up to a bound.
#[test]
fn an_http2_connection_reads_on_while_its_peer_takes_nothing() {
    let pings = format!("P0 {}\n", "x".repeat(60)).repeat(4 * 1024);
    let limits = ConnLimits::default();
    let (taken, whole) = scripted("h2", &limits, &LocalStop::new(), |mut peer| async move {
        let sent = async {
            peer.wire.write_all(pings.as_bytes()).await.is_ok()
                && peer.wire.write_all(b"H1\nE1\n").await.is_ok()
        };
        let taken = within(Duration::from_secs(3), sent).await == Some(true);
        let (mut last, mut chunk) = (Vec::new(), vec![0u8; 16 * 1024]);
        while taken && !last.ends_with(b"end 1\n") {
            match within(Duration::from_secs(5), peer.wire.read(&mut chunk)).await {
                Some(Ok(n)) if n > 0 => last.extend_from_slice(&chunk[..n]),
                _ => break,
            }
        }
        (taken, last.ends_with(b"end 1\n"))
    });
    assert!(taken, "the unread answers stopped the connection's reads");
    assert!(whole, "and nothing was lost of them");

    let flood = "P0\n".repeat(1024 * 1024);
    let bounded = scripted("h2", &limits, &LocalStop::new(), |mut peer| async move {
        let sent = peer.wire.write_all(flood.as_bytes());
        within(Duration::from_millis(500), sent).await.is_none()
    });
    assert!(bounded, "what a peer leaves unread is held up to a bound");
}
