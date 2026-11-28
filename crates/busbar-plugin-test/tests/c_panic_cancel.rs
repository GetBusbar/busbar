// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-PANIC-CANCEL (ABI-MIN3-INTERFACE §14): A future's and a session's `Drop` panicking during cancel and close:
//! FAULT (counted on the instance's breaker:
//! a panic fails only its call, PLUGIN-FAULT-POLICY v3), no abort.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

use core::task::Poll;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use busbar_plugin_loader::instance::Registry;
use busbar_plugin_sdk::host_side::caller::CallStack;
use busbar_ports::export::{Delivered, ExportPort};
use busbar_ports::CallCx;

use crate::c_cancel_inflight::{counting_waker, poll_once, rig, spec, YieldNeeds};

#[test]
#[ignore = "blocked on #271, the close half only: a chain's cancel (ChainGuard::cancel) and a session's (busbar-ffi CancelScope, driver::session_cancel) run watched as their slot and report FAULT (a_panicking_chain_cancel_is_watched_and_fails_only_its_call, a_panicking_session_cancel_is_watched_and_fails_only_its_call below); `Drop for Instance` (close) runs under entry::guard but its Status is still discarded (busbar-ffi host.rs `let _ = close(..)`), so a close that panics is audited nowhere. The no-abort half runs as a_panicking_drop_in_cancel_or_close_does_not_abort"]
fn drop_panic_in_cancel_or_close_faults_and_quarantines() {
    todo!("owner: W1-L2 (C-PANIC-CANCEL)")
}

/// An export image whose `deliver` holds a [`Fuse`] across one FETCH (a NEED step): dropped before the chain
/// finished, the fuse's `Drop` panics, inside the plugin's `cancel` entry. With config `{"close": "panic"}` the
/// plugin value's own `Drop` panics, inside its `close` entry. No `unsafe`: the glue is `plugin!`'s output.
mod fixture {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Mutex, PoisonError};

    use busbar_plugin_sdk::fail::refused::R_CONFIG;
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::need::{self, Fetch};
    use busbar_plugin_sdk::need::{egress, ChainBytes, TrustHandle};
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag as record, Records, Reply, Writer};
    use busbar_plugin_sdk::Export;

    /// Fuses dropped armed (each panicked).
    pub(super) static FUSES_BLOWN: AtomicU32 = AtomicU32::new(0);
    /// Plugin values dropped whose `Drop` panicked.
    pub(super) static CLOSE_PANICS: AtomicU32 = AtomicU32::new(0);
    /// `release` calls the rig saw.
    pub static RELEASED: AtomicU32 = AtomicU32::new(0);

    #[derive(Debug, PartialEq, Eq)]
    pub enum Event {
        Cancel {
            expected: Option<u32>,
            observed: Option<u32>,
            watched: bool,
        },
        Release,
    }

    static EVENTS: Mutex<Vec<Event>> = Mutex::new(Vec::new());

    pub(super) fn take_events() -> Vec<Event> {
        std::mem::take(&mut *EVENTS.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn released() {
        EVENTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Event::Release);
        RELEASED.fetch_add(1, Ordering::SeqCst);
    }

    struct Fuse {
        armed: bool,
        slot: Option<u32>,
        panics: bool,
    }

    impl Drop for Fuse {
        fn drop(&mut self) {
            if self.armed {
                use busbar_plugin_sdk::host_side::watch;
                let watched = std::cell::Cell::new(false);
                watch::scan(
                    |slot, entry| {
                        if Some(slot) == self.slot && entry == watch::ENTRY_CANCEL {
                            watched.set(true);
                        }
                        (u32::MAX, 0)
                    },
                    |_, _, _, _| {},
                );
                EVENTS
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(Event::Cancel {
                        expected: self.slot,
                        observed: watch::current_slot(),
                        watched: watched.get(),
                    });
                if self.panics {
                    FUSES_BLOWN.fetch_add(1, Ordering::SeqCst);
                    panic!("C-PANIC-CANCEL: a chain future's Drop panics during cancel");
                }
            }
        }
    }

    pub struct Fused {
        close_panics: bool,
    }

    impl Drop for Fused {
        fn drop(&mut self) {
            if self.close_panics {
                CLOSE_PANICS.fetch_add(1, Ordering::SeqCst);
                panic!("C-PANIC-CANCEL: the plugin value's Drop panics during close");
            }
        }
    }

    fn close_panics(config: &[u8]) -> Result<bool, Fail> {
        busbar_contract::json::parse::<HashMap<String, String>>(config)
            .map(|map| map.get("close").is_some_and(|v| v == "panic"))
            .map_err(|_| Fail::refused_because(R_CONFIG, "config must be an object"))
    }

    impl Open for Fused {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            let close_panics = config.with(close_panics)?;
            let cancel_open = config
                .with(|bytes| {
                    busbar_contract::json::parse::<HashMap<String, String>>(bytes)
                        .map(|map| map.get("open").is_some_and(|v| v == "cancel-panic"))
                })
                .map_err(|_| Fail::refused_because(R_CONFIG, "config must be an object"))?;
            if cancel_open {
                let mut fuse = Fuse {
                    armed: true,
                    slot: busbar_plugin_sdk::host_side::watch::current_slot(),
                    panics: true,
                };
                let req = Fetch {
                    method: "GET",
                    url: "https://sink.test/open",
                    headers: &[],
                    body: &[],
                    max_body: 64,
                    trust: TrustHandle::NONE,
                    cert: None,
                    egress: egress::OPEN_WEB,
                };
                let _ = need::fetch(&req).await;
                fuse.armed = false;
            }
            Ok(Fused { close_panics })
        }

        fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            close_panics(config).map(|_| ())
        }

        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#);
            d.methods(busbar_plugin_sdk::export::M_DELIVER);
            d.item(
                busbar_plugin_sdk::export::tag::D_STREAMS,
                &[busbar_plugin_sdk::export::STREAM_LOGS as u8],
            );
        }
    }

    impl Export for Fused {
        async fn deliver(
            &self,
            _h: &'static Host,
            _stream: u32,
            _delivery: u64,
            attempt: u32,
            _lines: u32,
            batch: ChainBytes,
        ) -> Result<Reply, Fail> {
            let mut fuse = Fuse {
                armed: true,
                slot: busbar_plugin_sdk::host_side::watch::current_slot(),
                panics: attempt != 2,
            };
            let req = Fetch {
                method: "POST",
                url: "https://sink.test/batch",
                headers: &[],
                body: &[],
                max_body: 64,
                trust: TrustHandle::NONE,
                cert: None,
                egress: egress::OPEN_WEB,
            };
            let _ = need::fetch(&req).await;
            fuse.armed = false;
            let accepted = batch.with(|bytes| {
                Records::new(bytes)
                    .filter(|rec| matches!(rec, Ok(rec) if rec.tag == record::TEXT))
                    .count() as u64
            });
            let mut reply = Reply::new();
            reply
                .put_pod(
                    busbar_plugin_sdk::export::tag::ACK,
                    &busbar_plugin_sdk::export::Ack { accepted },
                )
                .map_err(Fail::from)?;
            Ok(reply)
        }
    }

    busbar_plugin_sdk::plugin!(Export, Fused, name: "fixture-panic-cancel");
}

/// The fixture's counters are process-wide.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn cx() -> CallCx {
    CallCx {
        deadline: Instant::now() + Duration::from_secs(30),
        request_id: 1,
        stack: CallStack::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    }
}

/// Opens instance `name` with `config`; the fixture's `open` makes no NEED, so the first poll is Ready.
fn open(
    registry: &Registry,
    needs: &Arc<YieldNeeds>,
    identity: &str,
    name: &str,
    config: &[u8],
) -> Arc<dyn ExportPort> {
    let (waker, _) = counting_waker();
    let spec = spec(identity, name, config);
    let mut fut = registry.open_export(
        &spec,
        needs,
        &busbar_plugin_test::suites::harness::no_refs(),
    );
    match poll_once(&mut fut, &waker) {
        Poll::Ready(Ok(port)) => port,
        Poll::Ready(Err(e)) => panic!("{name}: the open answered {e:?}"),
        Poll::Pending => panic!("{name}: an open without NEED must be Ready in its first poll"),
    }
}

#[test]
fn a_panicking_drop_in_cancel_or_close_does_not_abort() {
    let _serial = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let (registry, needs, identity) = rig(fixture::PLUGIN.plugin(), fixture::released);
    let (waker, _) = counting_waker();
    let lines: [&[u8]; 1] = [b"one line"];
    let base = (
        fixture::FUSES_BLOWN.load(Ordering::SeqCst),
        fixture::CLOSE_PANICS.load(Ordering::SeqCst),
        fixture::RELEASED.load(Ordering::SeqCst),
    );

    // Cancel: the deliver chain parks on its FETCH; dropping the port future cancels it, and the plugin future's
    // Drop panics inside the plugin's `cancel` entry. The process goes on.
    let port = open(&registry, &needs, &identity, "fuse", b"{}");
    let mut fut = port.deliver(cx(), busbar_plugin_sdk::export::STREAM_LOGS, 1, 1, &lines);
    assert!(
        poll_once(&mut fut, &waker).is_pending(),
        "the deliver chain must park on its FETCH"
    );
    drop(fut);
    assert_eq!(
        fixture::FUSES_BLOWN.load(Ordering::SeqCst) - base.0,
        1,
        "the cancel dropped the parked future once, and its Drop panicked"
    );
    assert_eq!(
        fixture::RELEASED.load(Ordering::SeqCst) - base.2,
        1,
        "the cancelled chain is released once after its panicking cancel"
    );

    // Close: the plugin value's Drop panics inside the plugin's `close` entry. The process goes on.
    let closer = open(
        &registry,
        &needs,
        &identity,
        "closer",
        br#"{"close":"panic"}"#,
    );
    drop(closer);
    assert_eq!(
        fixture::CLOSE_PANICS.load(Ordering::SeqCst) - base.1,
        1,
        "the close dropped the plugin value once, and its Drop panicked"
    );
    drop(port);

    // No abort: the same image opens a fresh instance and serves a whole deliver chain.
    let fresh = open(&registry, &needs, &identity, "fresh", b"{}");
    let mut fut = fresh.deliver(cx(), busbar_plugin_sdk::export::STREAM_LOGS, 2, 1, &lines);
    assert!(
        poll_once(&mut fut, &waker).is_pending(),
        "the fresh chain parks on its FETCH"
    );
    match poll_once(&mut fut, &waker) {
        Poll::Ready(Ok(Delivered::Acked { accepted, .. })) => assert_eq!(accepted, 1),
        Poll::Ready(Ok(other)) => panic!("the fresh deliver answered {other:?}"),
        Poll::Ready(Err(e)) => panic!("the fresh deliver failed: {e:?}"),
        Poll::Pending => panic!("the fresh deliver must finish after its one NEED"),
    }
    drop(fut);
    assert_eq!(
        fixture::FUSES_BLOWN.load(Ordering::SeqCst) - base.0,
        1,
        "a finished chain's fuse is disarmed"
    );
}

fn assert_guarded_cancel_before_release() {
    let events = fixture::take_events();
    assert_eq!(
        events.len(),
        2,
        "one cancellation, then one Needs release: {events:?}"
    );
    match &events[0] {
        fixture::Event::Cancel {
            expected,
            observed,
            watched,
        } => {
            assert!(expected.is_some(), "the started chain had an entry owner");
            assert_eq!(
                observed, expected,
                "cancellation retains the chain's caller slot"
            );
            assert!(
                *watched,
                "the scanner sees ENTRY_CANCEL for the original slot"
            );
        }
        other => panic!("cancel must precede release: {other:?}"),
    }
    assert_eq!(events[1], fixture::Event::Release);
    assert_eq!(
        busbar_plugin_sdk::host_side::watch::current_slot(),
        None,
        "entry owner restored after cancel"
    );
}

fn assert_one_cancel_fault(capture: &crate::min3_store::Capture, name: &str, image_owned: bool) {
    let events = capture.with_message("plugin_fault: a plugin entry broke the interface contract");
    assert_eq!(
        events.len(),
        1,
        "cancellation reports exactly one fault: {events:?}"
    );
    assert_eq!(events[0].field("instance"), Some(name));
    assert_eq!(
        events[0].field("image_owned"),
        Some(if image_owned { "true" } else { "false" })
    );
    assert_eq!(events[0].field("reason"), Some("Panic"));
}

/// The C-CANCEL-MIGRATE arm uses the real native OPEN chain; migration is owned by OPEN.
pub(crate) fn assert_open_cancel_fault() {
    let _serial = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let (registry, needs, identity) = rig(fixture::PLUGIN.plugin(), fixture::released);
    let healthy = open(
        &registry,
        &needs,
        &identity,
        "healthy-during-open-cancel",
        b"{}",
    );
    let capture = crate::min3_store::Capture::default();
    let _capture = capture.install();
    fixture::take_events();
    let (waker, _) = counting_waker();
    let spec = spec(
        &identity,
        "cancel-open-fault",
        br#"{"open":"cancel-panic"}"#,
    );
    let mut future = registry.open_export(
        &spec,
        &needs,
        &busbar_plugin_test::suites::harness::no_refs(),
    );
    assert!(
        poll_once(&mut future, &waker).is_pending(),
        "OPEN parked at its real FETCH"
    );
    drop(future);
    assert_guarded_cancel_before_release();
    assert_one_cancel_fault(&capture, "cancel-open-fault", true);

    let lines: [&[u8]; 1] = [b"healthy"];
    let mut served = healthy.deliver(cx(), busbar_plugin_sdk::export::STREAM_LOGS, 1, 1, &lines);
    assert!(poll_once(&mut served, &waker).is_pending());
    assert!(
        matches!(
            poll_once(&mut served, &waker),
            Poll::Ready(Ok(Delivered::Acked { accepted: 1, .. }))
        ),
        "an image-owned cancellation fault quarantines no existing instance"
    );
}

#[test]
fn a_panicking_chain_cancel_is_watched_and_fails_only_its_call() {
    let _serial = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let (registry, needs, identity) = rig(fixture::PLUGIN.plugin(), fixture::released);
    let port = open(&registry, &needs, &identity, "cancel-instance-fault", b"{}");
    let capture = crate::min3_store::Capture::default();
    let _capture = capture.install();
    fixture::take_events();
    let (waker, _) = counting_waker();
    let lines: [&[u8]; 1] = [b"one line"];
    let mut future = port.deliver(cx(), busbar_plugin_sdk::export::STREAM_LOGS, 1, 1, &lines);
    assert!(poll_once(&mut future, &waker).is_pending());
    drop(future);
    assert_guarded_cancel_before_release();
    assert_one_cancel_fault(&capture, "cancel-instance-fault", false);
    // PLUGIN-FAULT-POLICY v3: the panic fails only the cancelled call. The instance's breaker counts it (one of
    // the three in a row that would open it) and the instance keeps serving: its next call enters the plugin.
    let mut next = port.deliver(cx(), busbar_plugin_sdk::export::STREAM_LOGS, 2, 1, &lines);
    assert!(
        poll_once(&mut next, &waker).is_pending(),
        "one faulted cancel leaves the instance serving: its next call enters the plugin and parks on its FETCH"
    );
    assert!(
        fixture::take_events().is_empty(),
        "the faulted cancel ran once: the next call's entry creates no second cancellation"
    );
    match poll_once(&mut next, &waker) {
        Poll::Ready(Ok(Delivered::Acked { accepted, .. })) => assert_eq!(accepted, 1),
        other => panic!("the next deliver must be served after its one NEED, got {other:?}"),
    }
    drop(next);
    assert!(
        !fixture::take_events()
            .iter()
            .any(|event| matches!(event, fixture::Event::Cancel { .. })),
        "a served call is not cancelled: still no second cancellation"
    );
}

/// Occupy the entire real output-loan stack, then cancel an independently parked chain.
/// Cancellation has no output, so it must retain and restore the enclosing entry at this boundary.
fn nested_output_entries(depth: usize, call: impl FnOnce()) {
    if depth == 0 {
        call();
        return;
    }
    let mut output = busbar_plugin_sdk::host_side::out_bufs::BufQueues::global().acquire(4096);
    busbar_plugin_sdk::host_side::entry::guard(0x00FF_FFFE, 7, &mut output, |_| {
        nested_output_entries(depth - 1, call);
    })
    .expect("the declared ACTIVE depth fits");
}

#[test]
fn cancel_at_full_output_depth_restores_the_enclosing_watch_on_success_and_fault() {
    use busbar_plugin_sdk::host_side::watch;
    let _serial = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let (registry, needs, identity) = rig(fixture::PLUGIN.plugin(), fixture::released);
    let (waker, _) = counting_waker();
    let lines: [&[u8]; 1] = [b"nested cancellation"];
    for (attempt, name) in [(2, "nested-cancel-ok"), (1, "nested-cancel-panic")] {
        let port = open(&registry, &needs, &identity, name, b"{}");
        fixture::take_events();
        let mut future = port.deliver(
            cx(),
            busbar_plugin_sdk::export::STREAM_LOGS,
            1,
            attempt,
            &lines,
        );
        assert!(poll_once(&mut future, &waker).is_pending());
        nested_output_entries(busbar_plugin_sdk::ffi::host::DEPTH, || {
            drop(future);
            assert_eq!(
                watch::current_slot(),
                Some(0x00FF_FFFE),
                "cancel restores the enclosing owner"
            );
            let restored = std::cell::Cell::new(false);
            watch::scan(
                |slot, entry| {
                    if slot == 0x00FF_FFFE && entry == 7 {
                        restored.set(true);
                    }
                    (u32::MAX, 0)
                },
                |_, _, _, _| {},
            );
            assert!(
                restored.get(),
                "cancel restores the enclosing watch at full depth"
            );
        });
        assert_guarded_cancel_before_release();
    }
}

/// A client transport whose session's `Drop` records the entry scope it runs in (the owner slot and whether the
/// watchdog scanner sees `ENTRY_CANCEL` for it) and then panics, inside the plugin's `cancel` entry: a session
/// handle dropped without `end` is cancelled. No `unsafe`: the glue is `plugin!`'s output.
mod session_fixture {
    use std::sync::{Mutex, PoisonError};

    use busbar_plugin_sdk::fail::{failed, refused, Fail};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::host_side::watch;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, Writer};
    use busbar_plugin_sdk::transport::{self as tp, tag, ConnInfo};
    use busbar_plugin_sdk::types::{Bytes, Slice};
    use busbar_plugin_sdk::Transport;
    use busbar_ports::transport::ConnIn;

    /// (the slot `begin` ran as, the slot the cancel ran as, whether ENTRY_CANCEL was watched for it).
    pub(super) type Seen = (Option<u32>, Option<u32>, bool);
    static SEEN: Mutex<Vec<Seen>> = Mutex::new(Vec::new());

    pub(super) fn take() -> Vec<Seen> {
        std::mem::take(&mut *SEEN.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub struct Dial;

    pub struct Fused {
        slot: Option<u32>,
    }

    impl Drop for Fused {
        fn drop(&mut self) {
            let watched = std::cell::Cell::new(false);
            watch::scan(
                |slot, entry| {
                    if Some(slot) == self.slot && entry == watch::ENTRY_CANCEL {
                        watched.set(true);
                    }
                    (u32::MAX, 0)
                },
                |_, _, _, _| {},
            );
            SEEN.lock().unwrap_or_else(PoisonError::into_inner).push((
                self.slot,
                watch::current_slot(),
                watched.get(),
            ));
            panic!("C-PANIC-CANCEL: a session's Drop panics during cancel");
        }
    }

    impl Open for Dial {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Dial)
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.methods(tp::M_BEGIN | tp::M_INGEST | tp::M_EMIT | tp::M_OFFER)
                .facts(tp::FB_CLIENT)
                .schema(r#"{"type":"object"}"#);
        }
    }

    impl Transport for Dial {
        type Session = Fused;

        fn begin(&self, _h: &Host, conn: &ConnInfo<'_>, out: &mut Out<'_>) -> Result<Fused, Fail> {
            if conn.role != tp::ROLE_CLIENT {
                return Err(Fail::refused(refused::R_UNSUPPORTED));
            }
            out.put_pod(
                tag::SESSION,
                &tp::SessionRec {
                    flags: 0,
                    stream_window: 0,
                    conn_window: 0,
                    _r: 0,
                },
            )
            .map_err(|_| Fail::failed(failed::F_LIMIT))?;
            Ok(Fused {
                slot: watch::current_slot(),
            })
        }

        fn ingest(
            &self,
            _h: &Host,
            _s: &mut Fused,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            // Row 18: the fixture consumes every byte it is given.
            let taken = u32::try_from(bytes.get().len()).unwrap_or(u32::MAX);
            out.put_pod(
                busbar_plugin_sdk::transport::tag::TAKEN,
                &busbar_plugin_sdk::records::U32Rec {
                    value: taken,
                    _r: 0,
                },
            )
            .map_err(|_| Fail::failed(failed::F_LIMIT))
        }

        fn emit(
            &self,
            _h: &Host,
            _s: &mut Fused,
            _stream: u64,
            _pieces: u32,
            _arg: u32,
            _credit: u64,
            _parts: Slice<'_, Bytes<'_>>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }

        fn offer(&self, _h: &Host, role: u32, out: &mut Out<'_>) -> Result<(), Fail> {
            match role {
                tp::ROLE_CLIENT => out
                    .put_text(tag::ALPN, "http/1.1")
                    .map_err(|_| Fail::failed(failed::F_LIMIT)),
                tp::ROLE_SERVER => Ok(()),
                _ => Err(Fail::refused(refused::R_UNSUPPORTED)),
            }
        }
    }

    busbar_plugin_sdk::plugin!(Transport, Dial, name: "fixture-panic-session-cancel");

    /// A client connection to dial.
    pub(super) fn conn() -> ConnIn<'static> {
        ConnIn {
            role: tp::ROLE_CLIENT,
            flags: 0,
            alpn: "http/1.1",
            sni: "provider.example",
            peer: "198.51.100.7:443",
            local: "192.0.2.2:50001",
            tls_peer_cert: &[],
            leftover: &[],
            head: &[],
            local_fingerprint: "",
            mono_ns: 1,
        }
    }
}

/// GetBusbar/busbar#271, the session arm: a session handle dropped without `end` is cancelled inline as its
/// instance's slot under the watchdog word `ENTRY_CANCEL` (as a chain's cancel is), and a FAULT its `cancel`
/// answers (the session's `Drop` panicked) is the instance's: one `plugin_fault` audit, counted on its breaker
/// (PLUGIN-FAULT-POLICY v3: a panic fails only its call), so its next `begin` is admitted. The owner is restored
/// afterwards.
#[test]
fn a_panicking_session_cancel_is_watched_and_fails_only_its_call() {
    use busbar_plugin_sdk::host_side::watch;
    use busbar_plugin_test::suites::harness::Harness;
    use busbar_plugin_test::FakeNeeds;
    use busbar_ports::transport::TransportOut;

    let _serial = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let harness = Harness::admit(session_fixture::PLUGIN.plugin(), FakeNeeds::default())
        .unwrap_or_else(|r| panic!("admit the session fixture: {r:?}"));
    let port = harness
        .open_transport("session-cancel-fault", b"{}")
        .unwrap_or_else(|e| panic!("open session-cancel-fault: {e:?}"));
    let capture = crate::min3_store::Capture::default();
    let _capture = capture.install();
    session_fixture::take();

    let session = port
        .begin(&session_fixture::conn(), &mut |_o: TransportOut<'_>| {})
        .unwrap_or_else(|e| panic!("begin: {e:?}"));
    drop(session);

    let seen = session_fixture::take();
    assert_eq!(seen.len(), 1, "one cancel dropped the session: {seen:?}");
    let (expected, observed, watched) = seen[0];
    assert!(expected.is_some(), "begin ran as the instance's slot");
    assert_eq!(
        observed, expected,
        "the session's cancel runs as its instance's slot"
    );
    assert!(
        watched,
        "the scanner sees ENTRY_CANCEL for the instance's slot"
    );
    assert_eq!(
        watch::current_slot(),
        None,
        "entry owner restored after the cancel"
    );
    assert_one_cancel_fault(&capture, "session-cancel-fault", false);
    // PLUGIN-FAULT-POLICY v3: the panic fails only the cancelled session; the instance keeps serving.
    let next = port
        .begin(&session_fixture::conn(), &mut |_o: TransportOut<'_>| {})
        .unwrap_or_else(|e| {
            panic!(
                "one faulted cancel leaves the instance serving: its next begin is admitted: {e:?}"
            )
        });
    assert!(
        session_fixture::take().is_empty(),
        "the faulted session was cancelled once: the admitted begin creates no second cancellation"
    );
    drop(next);
    assert_eq!(
        session_fixture::take().len(),
        1,
        "each session is cancelled exactly once: the new session by its own drop, never the faulted one again"
    );
}
