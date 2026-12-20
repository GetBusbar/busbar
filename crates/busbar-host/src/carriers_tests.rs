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
    assert!(
        inbox.next_body_deadline(READ_TIMEOUT_DEFAULT).is_some(),
        "open body must arm a floor deadline"
    );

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
    a.take(Event::Reset(2));
    assert_eq!(budget.used(), 1200, "Reset on open stream must release");
    a.take(Event::Reset(3));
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

/// 87-dos H1: one source (an IPv4 address, an IPv6 /64) holds at most 64 MiB of buffered request bodies across all
/// its connections, so anonymous chunked POSTs never take the shared body budget from every other caller.
#[test]
fn one_source_holds_at_most_64_mib_of_buffered_bodies_across_connections() {
    let budget: &'static BodyBudget = Box::leak(Box::new(BodyBudget::new(1 << 30)));
    let chunk = vec![b'a'; 1024 * 1024];
    let from = |ip: &str| Inbox {
        budget: Some(budget),
        peer: Some(ip.parse().expect("ip")),
        ..Inbox::default()
    };
    let fill = |inbox: &mut Inbox, mib: usize| {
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

/// 87-dos H1: a source is an IPv4 address (an IPv4-mapped IPv6 one included) or an IPv6 address's /64.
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
    let leased_ready = Arc::new(std::sync::Barrier::new(WORKERS + 1));
    let release_workers = Arc::new(std::sync::Barrier::new(WORKERS + 1));
    let mut handles = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        let ready = Arc::clone(&leased_ready);
        let done = Arc::clone(&release_workers);
        handles.push(std::thread::spawn(move || {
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
            ready.wait();
            done.wait();
        }));
    }
    leased_ready.wait();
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

    release_workers.wait();
    for handle in handles {
        handle.join().expect("worker join");
    }
    assert_eq!(
        budget.used(),
        0,
        "worker exit must return all leased bytes to the global pool"
    );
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
        assert!(counter.try_charge(64 * 1024));
    }
    assert!(
        !counter.try_charge(1),
        "fallback bucket must enforce exact 64 MiB cap"
    );
    counter.release(PEER_BODY_MAX);
    assert!(counter.try_charge(4096));
    counter.release(4096);
    assert_eq!(slot.bytes.load(Ordering::Acquire), 0);
}
