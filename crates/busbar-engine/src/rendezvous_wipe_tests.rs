// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Wipe-on-drop custody of what a held media call queues, and how the call ends when its transport, its plane or its
//! node gives up.

use super::*;

#[test]
fn dtls_pending_app_and_polled_app_data_wipe_on_drop_reject_and_undelivered() {
    let mut rejected = dtls_peer_verification_tests::handshake(false);
    let polled = rejected.gateway.send_app(b"second-pending-secret");
    assert_eq!(rejected.gateway.pending_app.len(), 2);
    assert!(polled.rejected);
    drop(polled);
    let _ = rejected.gateway.pending_keying.take();
    let before_pending = busbar_plugin_sdk::secure::wipe_counts().1;
    drop(rejected.gateway);
    assert_eq!(
        busbar_plugin_sdk::secure::wipe_counts().1 - before_pending,
        2,
        "dropping rejected DtlsState must wipe every queued pending_app entry"
    );

    let mut matching = dtls_peer_verification_tests::handshake(true);
    let polled = matching.gateway.poll();
    assert!(!polled.rejected && matching.gateway.connected);
    dtls_peer_verification_tests::feed(&mut matching.far, &polled.packets);
    let mut far_polled = matching.far.poll();
    assert_eq!(far_polled.app_data.len(), 1);
    let _ = far_polled.keying.take();
    let before_app = busbar_plugin_sdk::secure::wipe_counts().1;
    drop(far_polled);
    assert_eq!(
        busbar_plugin_sdk::secure::wipe_counts().1 - before_app,
        1,
        "dropping undelivered DtlsPolled.app_data must wipe its payload"
    );
}

#[test]
fn action_and_second_allocation_secured_send_to_wipe_on_drop() {
    let mut hs = dtls_peer_verification_tests::handshake(false);
    let _ = hs.gateway.pending_keying.take();
    let action = Action::SendTo {
        path: 1,
        secured: true,
        bytes: b"secured-sendto-secret".as_slice().into(),
    };
    let Action::SendTo { bytes, .. } = action else {
        unreachable!();
    };
    let _ = hs.gateway.send_app(&bytes);
    assert_eq!(hs.gateway.pending_app.len(), 2);

    let before_first = busbar_plugin_sdk::secure::wipe_counts().1;
    drop(bytes);
    assert_eq!(
        busbar_plugin_sdk::secure::wipe_counts().1 - before_first,
        1,
        "dropping secured Action::SendTo payload must wipe the first allocation"
    );

    let before_second = busbar_plugin_sdk::secure::wipe_counts().1;
    drop(hs.gateway);
    assert_eq!(
        busbar_plugin_sdk::secure::wipe_counts().1 - before_second,
        2,
        "dropping DtlsState must wipe the second allocation queued from secured Action::SendTo"
    );

    let undelivered = vec![
        Action::SendTo {
            path: 1,
            secured: false,
            bytes: b"plain-sendto-secret".as_slice().into(),
        },
        Action::StreamHead {
            stream: 7,
            raw_pairs: b"head-secret".as_slice().into(),
        },
        Action::StreamBody {
            stream: 7,
            flags: t::MSG_BINARY | t::MSG_FIN,
            bytes: b"body-secret".as_slice().into(),
        },
    ];
    let before_actions = busbar_plugin_sdk::secure::wipe_counts().1;
    drop(undelivered);
    assert_eq!(
        busbar_plugin_sdk::secure::wipe_counts().1 - before_actions,
        3,
        "dropping undelivered Action payloads must wipe each allocation"
    );
}

#[test]
fn leg_event_and_second_allocation_wipe_on_filtered_closed_and_error() {
    let head_action = Action::StreamHead {
        stream: 3,
        raw_pairs: b"stream-head-secret".as_slice().into(),
    };
    let body_action = Action::StreamBody {
        stream: 3,
        flags: t::MSG_BINARY | t::MSG_FIN,
        bytes: b"stream-body-secret".as_slice().into(),
    };
    let (head_ev, msg_ev) = match (head_action, body_action) {
        (
            Action::StreamHead {
                stream: hs,
                raw_pairs,
            },
            Action::StreamBody {
                stream: bs,
                flags,
                bytes: body,
            },
        ) => {
            let mut hbytes = Vec::with_capacity(8 + raw_pairs.len());
            hbytes.extend_from_slice(&hs.to_le_bytes());
            hbytes.extend_from_slice(&raw_pairs);
            let mut mbytes = Vec::with_capacity(8 + body.len());
            mbytes.extend_from_slice(&bs.to_le_bytes());
            mbytes.extend_from_slice(&body);
            let before_src = busbar_plugin_sdk::secure::wipe_counts().1;
            drop(raw_pairs);
            drop(body);
            assert_eq!(
                busbar_plugin_sdk::secure::wipe_counts().1 - before_src,
                2,
                "Action::StreamHead and Action::StreamBody first allocations must wipe on drop"
            );
            (
                LegEvent::Head {
                    exchange: 1,
                    from: p::FROM_CLIENT,
                    bytes: hbytes.into(),
                },
                LegEvent::Msg {
                    exchange: 1,
                    from: p::FROM_CLIENT,
                    flags,
                    bytes: mbytes.into(),
                },
            )
        }
        _ => unreachable!(),
    };
    let end_ev = LegEvent::End {
        exchange: 1,
        from: p::FROM_CLIENT,
        bytes: 3u64.to_le_bytes().as_slice().into(),
    };
    let err_ev = LegEvent::Msg {
        exchange: 1,
        from: p::FROM_CLIENT,
        flags: p::P_BINARY,
        bytes: b"error-path-piece".as_slice().into(),
    };

    // Filtered (!forwarded) drop of LegEvent::Msg second allocation.
    let before_filtered = busbar_plugin_sdk::secure::wipe_counts().1;
    drop(msg_ev);
    assert_eq!(
        busbar_plugin_sdk::secure::wipe_counts().1 - before_filtered,
        1,
        "filtered LegEvent::Msg second allocation must wipe on drop"
    );

    // Closed-session / undelivered drop of LegEvent::Head and LegEvent::End.
    let before_closed = busbar_plugin_sdk::secure::wipe_counts().1;
    drop(head_ev);
    drop(end_ev);
    assert_eq!(
        busbar_plugin_sdk::secure::wipe_counts().1 - before_closed,
        2,
        "undelivered LegEvent::Head and LegEvent::End must wipe on drop"
    );

    // Error path after into_piece().
    let piece = err_ev.into_piece().expect("msg converts to piece");
    let before_err = busbar_plugin_sdk::secure::wipe_counts().1;
    drop(piece);
    assert_eq!(
        busbar_plugin_sdk::secure::wipe_counts().1 - before_err,
        1,
        "LegEvent::into_piece payload must wipe on error drop"
    );
}

#[test]
fn held_turn_ex_msgs_wipe_on_veto_error_and_undelivered() {
    let mut turn = HeldTurn::default();
    turn.ex_msgs
        .push((1, 10, p::MSG_TEXT, b"vetoed-msg".as_slice().into()));
    turn.ex_msgs
        .push((1, 11, p::MSG_TEXT, b"undelivered-msg-1".as_slice().into()));
    turn.ex_msgs
        .push((1, 12, p::MSG_BINARY, b"undelivered-msg-2".as_slice().into()));

    let before = busbar_plugin_sdk::secure::wipe_counts().1;
    let mut drained = turn.ex_msgs.drain(..);
    if let Some((_, _, _, vetoed)) = drained.next() {
        drop(vetoed);
    }
    drop(drained);
    assert_eq!(
        busbar_plugin_sdk::secure::wipe_counts().1 - before,
        3,
        "vetoed and remaining undelivered HeldTurn.ex_msgs must all wipe on drop"
    );
}

#[test]
fn held_record_writes_are_wiped_on_drop() {
    let mut turn = HeldTurn::default();
    let (key, value) = (b"key".as_slice(), b"value".as_slice());
    turn.writes
        .push(HeldWrite::Store(0, key.into(), value.into(), 60));
    turn.writes.push(HeldWrite::Delete(0, key.into()));
    turn.writes.push(HeldWrite::Commit(0, value.into()));
    let before = busbar_plugin_sdk::secure::wipe_counts().1;
    turn.clear_effects();
    assert_eq!(
        busbar_plugin_sdk::secure::wipe_counts().1 - before,
        4,
        "a dropped record write must wipe its key, its value and its operations"
    );
}

/// A run an answer has stated is owed however the call goes on: a later answer that is refused drops its own effects only.
#[test]
fn a_run_already_stated_outlives_a_refused_answer() {
    let mut turn = HeldTurn::default();
    let usage = vec![("input".into(), 2)];
    turn.pending_runs.push(("run-1".to_owned(), usage));
    turn.signals.push((0, b"key".to_vec()));
    turn.clear_effects();
    assert_eq!((turn.pending_runs.len(), turn.signals.len()), (1, 0));
}

#[test]
fn a_remote_description_is_wiped_on_drop() {
    let mut turn = HeldTurn::default();
    turn.rv_remotes
        .push((1, b"a=ice-pwd:secret".as_slice().into()));
    let before = busbar_plugin_sdk::secure::wipe_counts().1;
    turn.rv_remotes.clear();
    let wiped = busbar_plugin_sdk::secure::wipe_counts().1 - before;
    assert_eq!(wiped, 1, "a description carries the far end's password");
}

#[test]
fn a_dtls_polls_scratch_is_wiped_on_drop() {
    let cert = dtls_self_signed().expect("a DTLS certificate");
    let passive = DtlsState::new(&cert, t::DTLS_SERVER, t::FP_SHA256, vec![0; 32]);
    let mut passive = passive.expect("a passive DTLS state");
    let before = busbar_plugin_sdk::secure::wipe_counts().1;
    drop(passive.poll());
    assert!(
        busbar_plugin_sdk::secure::wipe_counts().1 > before,
        "decrypted records pass through the scratch"
    );
}

/// A datagram transport that faults in the entry its session's offer names, answers `refuse` with a refusal, `label` with
/// a stream of a 1 KiB label and `wakes` with 1,025 wakes, notes what it is given to send, and declares neither `D_FLUSH`
/// nor `D_PACED`.
mod far_transport {
    use busbar_plugin_sdk::fail::{refused, Fail};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag as g, Out, Records, Reply, U32Rec, Writer as _};
    use busbar_plugin_sdk::transport::{self as t, tag, ConnInfo};
    use busbar_plugin_sdk::types::{Bytes, Slice};
    use busbar_plugin_sdk::Transport;

    /// Every body the legs of this process were given to send.
    pub static SAID: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

    pub struct Far;

    impl Open for Far {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.methods(t::M_BEGIN | t::M_EMIT | t::M_TIMER | t::M_DATAGRAM | t::M_EVENT)
                .facts(t::FB_DATAGRAM)
                .schema(r#"{"type":"object"}"#);
        }
    }

    impl Transport for Far {
        type Session = String;

        fn begin(
            &self,
            _h: &Host,
            _conn: &ConnInfo<'_>,
            out: &mut Out<'_>,
        ) -> Result<String, Fail> {
            let session = t::SessionRec {
                flags: 0,
                stream_window: 0,
                conn_window: 0,
                _r: 0,
            };
            out.put_pod(tag::SESSION, &session)?;
            Ok(String::new())
        }

        fn emit(
            &self,
            _h: &Host,
            _s: &mut String,
            _stream: u64,
            pieces: u32,
            _arg: u32,
            _credit: u64,
            parts: Slice<'_, Bytes<'_>>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            if pieces & (t::E_FLUSH | t::E_PACED) != 0 {
                return Err(Fail::refused_because(refused::R_INVALID, "never declared"));
            }
            let said = parts.get().iter().map(|part| part.get().to_vec());
            crate::lock_of(&SAID).extend(said);
            Ok(())
        }

        fn timer(&self, _h: &Host, s: &mut String, out: &mut Out<'_>) -> Result<(), Fail> {
            assert_ne!(s.as_str(), "timer", "the fixture faults in its timer");
            out.put_pod(tag::TAKEN, &U32Rec { value: 0, _r: 0 })?;
            Ok(())
        }

        fn datagram(
            &self,
            _h: &Host,
            s: &mut String,
            _path: u32,
            _flags: u32,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            assert_ne!(s.as_str(), "datagram", "the fixture faults on a datagram");
            match bytes.get() {
                b"refuse" => return Err(Fail::refused_because(refused::R_INVALID, "no media")),
                b"label" => {
                    let mut pairs = Reply::new();
                    pairs.put_pair(g::PAIR, "label", &[b'x'; 1024])?;
                    let head = t::StreamHead {
                        stream: 1,
                        flags: 0,
                        _r: 0,
                    };
                    out.put_pod_tail(tag::STREAM_HEAD, &head, pairs.as_bytes())?;
                }
                b"wakes" => {
                    for _ in 0..1025 {
                        out.put_pod(tag::WAKE_AT, &t::WakeAt { mono_ns: u64::MAX })?;
                    }
                }
                _ => {}
            }
            Ok(())
        }

        fn event(
            &self,
            _h: &Host,
            s: &mut String,
            ev: u32,
            arg: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            if ev == t::EV_RENDEZVOUS {
                let offer = Records::new(arg.get()).flatten().next();
                offer
                    .and_then(|rec| rec.text().ok())
                    .unwrap_or_default()
                    .clone_into(s);
                out.put_text(tag::RENDEZVOUS, "answer")?;
            } else if ev == t::EV_PATH {
                assert_ne!(s.as_str(), "path", "the fixture faults on a path");
            }
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Transport, Far, name: "engine-far-transport");
}

/// A plane that faults on a head, in its `end` when its request says `faulty end`, answers its ending with that very
/// record as the last message of the call, and notes the errors it is told.
mod held_plane {
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plane::{self as p, tag as pt, PlaneReq, Target};
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, Writer as _};
    use busbar_plugin_sdk::types::Bytes;
    use busbar_plugin_sdk::Plane;

    /// Every `P_ERROR` the sessions of this process were told.
    pub static TOLD: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

    pub struct HeldPlane;

    impl Open for HeldPlane {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.methods(p::M_REQUEST | p::M_UPSTREAM | p::M_PIECE | p::M_END)
                .schema(r#"{"type":"object"}"#)
                .item_text(pt::D_ROOT_TERM, "held")
                .item(pt::D_ENDING, b"");
        }
    }

    impl Plane for HeldPlane {
        /// Whether its `end` faults.
        type Session = bool;

        fn request(
            &self,
            _h: &Host,
            _req: &PlaneReq<'_>,
            body: Bytes<'_>,
            _out: &mut Out<'_>,
        ) -> Result<bool, Fail> {
            Ok(body.get() == b"faulty end")
        }

        fn upstream(
            &self,
            _h: &Host,
            _s: &mut bool,
            _target: &Target<'_>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }

        fn piece(
            &self,
            _h: &Host,
            _s: &mut bool,
            _from: u32,
            _exchange: u32,
            flags: u32,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            assert_ne!(flags, p::P_HEAD, "the fixture faults on a head");
            if flags == p::P_ERROR {
                crate::lock_of(&TOLD).push(bytes.get().to_vec());
            }
            if flags == p::P_ENDING {
                let goodbye = p::ExMsg {
                    exchange: 1,
                    flags: p::MSG_BINARY,
                    stream: 1,
                };
                out.put_pod_tail(pt::EX_MSG, &goodbye, bytes.get())?;
            }
            Ok(())
        }

        fn end(&self, _h: &Host, faulty: bool, _out: &mut Out<'_>) -> Result<(), Fail> {
            assert!(!faulty, "the fixture faults in its end");
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Plane, HeldPlane, name: "engine-held-plane");
}

fn far() -> Arc<Transport> {
    let linked = busbar_host::Linked {
        alias: "engine-far-transport",
        plugin: &far_transport::PLUGIN,
    };
    let image = busbar_host::admit(linked, 0).expect("the transport is admitted");
    Arc::new(Transport::open(&image, "far").expect("the transport opens"))
}

/// The caller's leg of a call on `transport`, which faults in the entry `offer` names.
async fn far_leg(transport: &Transport, offer: &str) -> DatagramLeg {
    let listen = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let reach = media_reach(listen, false);
    let accepted = DatagramLeg::accept(transport, 1, listen, reach, offer).await;
    accepted.expect("an accepted leg").0
}

/// Hands `leg` one datagram of a loopback far end.
async fn hear(leg: &mut DatagramLeg, bytes: &[u8]) {
    let mut buf = vec![0u8; 2048];
    buf[..bytes.len()].copy_from_slice(bytes);
    let from = SocketAddr::from(([127, 0, 0, 1], 40_000));
    leg.on_arrived((bytes.len(), from), &mut buf, &mut Vec::new())
        .await;
}

/// The held plane and one session of it, opened by a request of `body`.
fn held_session(body: &[u8]) -> (Arc<Plane>, PlaneSession) {
    let linked = busbar_host::Linked {
        alias: "engine-held-plane",
        plugin: &held_plane::PLUGIN,
    };
    let image = busbar_host::admit(linked, 0).expect("the plane is admitted");
    let accept = busbar_host::egress::Accept::default();
    let plane = Plane::open(&image, "held", b"{}", None, accept).expect("the plane opens");
    let req = p::PlaneReq {
        route: 0,
        flags: 0,
        auth: 0,
        _r: 0,
        method: Str::new("POST"),
        path: Str::new("/call"),
        query: Str::EMPTY,
        headers: busbar_plugin_sdk::types::Slice::EMPTY,
        identity: Bytes::EMPTY,
        request_id: 1,
        carrier: 0,
        work: Str::EMPTY,
        ticket_record: Bytes::EMPTY,
    };
    let mut buf = Plane::buffer();
    let (session, _) = plane.request(&mut buf, &req, body).expect("a request");
    (plane, session.expect("a session"))
}

/// Caps that let one association in.
fn one_association() -> DatagramCaps {
    DatagramCaps {
        global: Arc::new(tokio::sync::Semaphore::new(1)),
        per_door: 1,
        doors: Mutex::new(BTreeMap::new()),
    }
}

/// A held call on `caller_leg`, recorded in `ledger`.
fn held_call(
    (plane, session): (Arc<Plane>, PlaneSession),
    transport: &Arc<Transport>,
    caller_leg: DatagramLeg,
    ledger: &Arc<Ledger>,
) -> HeldCall {
    HeldCall {
        serving: HeldServing {
            snapshot: Snapshot::default(),
            plane,
            transport: Arc::clone(transport),
            datagram: Arc::clone(transport),
            records: crate::records::Records::default(),
            signals: Arc::default(),
            works: Arc::default(),
            trust: Arc::default(),
            hooks: None,
            minters: Vec::new(),
        },
        route: Route::default(),
        grants: Grants::default(),
        ledger: Arc::clone(ledger),
        group: None,
        subject: None,
        unit: Unit::default(),
        hold: None,
        since: Instant::now(),
        session,
        caller_leg,
        admitted_member: None,
        wake_at: None,
        forward_pending: false,
        forward_member: None,
        finish: false,
        standing: None,
        permits: one_association().try_acquire(1).expect("a permit"),
    }
}

#[test]
fn a_transport_that_faults_ends_its_leg() {
    for entry in ["datagram", "timer", "path"] {
        let transport = far();
        busbar_host::carriers::complete(async {
            let mut leg = far_leg(&transport, entry).await;
            if entry == "timer" {
                leg.wake_at = Some(0);
                assert!(leg.on_timer(&mut Vec::new()).await.is_err());
            } else {
                hear(&mut leg, b"media").await;
            }
            assert!(leg.closed, "a fault in `{entry}`");
            assert_eq!(leg.cut, Some("transport_error"), "a fault in `{entry}`");
        })
        .expect("a runtime");
    }
}

/// The fault that ends a leg is logged, though an earlier refusal of its transport was.
#[test]
fn a_fault_is_said_whatever_was_said_before_it() {
    let transport = far();
    busbar_host::carriers::complete(async {
        let mut leg = far_leg(&transport, "datagram").await;
        leg.warned = true;
        let from = SocketAddr::from(([127, 0, 0, 1], 40_000));
        let fault = leg.on_udp(from, b"media", &mut Vec::new()).await;
        assert!(fault.is_err() && !leg.warned, "{fault:?}");
    })
    .expect("a runtime");
}

#[test]
fn a_call_names_the_far_end_that_hung_up() {
    let transport = far();
    busbar_host::carriers::complete(async {
        let mut caller = far_leg(&transport, "").await;
        assert_eq!(gone_word(&caller), "upstream_gone");
        caller.closed = true;
        assert_eq!(gone_word(&caller), "client_gone");
    })
    .expect("a runtime");
}

#[test]
fn a_leg_sends_no_piece_its_transport_never_declared() {
    let transport = far();
    busbar_host::carriers::complete(async {
        let mut leg = far_leg(&transport, "").await;
        for (flags, bytes) in [
            (p::MSG_FLUSH, &b""[..]),
            (p::MSG_BINARY | p::MSG_PACED, &b"media"[..]),
        ] {
            let sent = leg.emit_msg(1, flags, bytes, &mut Vec::new()).await;
            assert_eq!(sent, Ok(()), "flags {flags}");
        }
    })
    .expect("a runtime");
}

#[test]
fn a_leg_keeps_the_labels_of_64_streams_at_most() {
    let transport = far();
    busbar_host::carriers::complete(async {
        let mut leg = far_leg(&transport, "").await;
        for _ in 0..100 {
            hear(&mut leg, b"label").await;
        }
        let kept: usize = leg.streams.iter().map(|s| s.word.len()).sum();
        assert_eq!((leg.streams.len(), kept), (100, 64 * 1024));
    })
    .expect("a runtime");
}

#[test]
fn a_piece_the_plane_faults_on_is_an_error_of_the_call() {
    let (plane, mut session) = held_session(b"");
    let (mut turn, mut unit) = (HeldTurn::default(), Unit::default());
    for (closed, fails) in [(true, false), (false, true)] {
        turn.session_closed = closed;
        let told = emit_up_piece(
            &plane,
            &mut session,
            1,
            p::P_HEAD,
            b"",
            &mut turn,
            &mut unit,
        );
        assert_eq!(told.is_err(), fails, "a closed session is told nothing");
    }
}

#[test]
fn a_denied_call_sends_its_planes_goodbye_before_its_leg_closes() {
    let (transport, held) = (far(), held_session(b""));
    let ledger = Arc::new(Ledger::default());
    busbar_host::carriers::complete(async {
        let leg = far_leg(&transport, "").await;
        let mut call = held_call(held, &transport, leg, &ledger);
        call.forward_pending = true;
        call.forward_member = Some("never admitted".to_owned());
        drive_held_call(call).await;
    })
    .expect("a runtime");
    let mut goodbye = vec![0u8; 16];
    goodbye[..4].copy_from_slice(&p::END_REVOKED.to_le_bytes());
    let said = crate::lock_of(&far_transport::SAID).clone();
    assert!(said.contains(&goodbye), "{said:?}");
}

#[test]
fn a_call_whose_plane_faults_in_its_end_is_recorded_as_failed() {
    let (transport, held) = (far(), held_session(b"faulty end"));
    let ledger = Arc::new(Ledger::default());
    busbar_host::carriers::complete(async {
        let mut leg = far_leg(&transport, "").await;
        leg.closed = true;
        drive_held_call(held_call(held, &transport, leg, &ledger)).await;
    })
    .expect("a runtime");
    let page = ledger.records("").expect("a page");
    assert!(page.contains(r#""outcome":"failed""#), "{page}");
}

#[test]
fn a_call_a_stopping_node_cut_is_recorded_as_failed() {
    let mut unit = Unit::default();
    finalize_held_end(&mut unit, &mut None, ("draining", true));
    assert_eq!(unit.end, End::Failed);
}

#[test]
fn a_call_ends_by_why_its_leg_was_cut() {
    for (why, end) in [
        ("transport_error", End::Failed),
        ("liveness", End::Failed),
        ("upstream_gone", End::Completed),
        ("client_gone", End::Completed),
    ] {
        let mut unit = Unit::default();
        finalize_held_end(&mut unit, &mut None, (why, true));
        assert_eq!(unit.end, end, "{why}");
    }
}

#[test]
fn a_held_ending_names_why_the_call_ended() {
    let vetoed = End::Refused("hook_veto");
    for (reason, end, want) in [
        (
            "budget",
            End::Completed,
            (t::CR_REVOKED, p::END_BUDGET_EXHAUSTED),
        ),
        ("revoked", End::Completed, (t::CR_REVOKED, p::END_REVOKED)),
        ("denied", End::Completed, (t::CR_REVOKED, p::END_REVOKED)),
        ("draining", End::Completed, (t::CR_DRAIN, p::END_DRAINING)),
        ("deadline", End::Completed, (t::CR_TIMEOUT, p::END_DEADLINE)),
        ("completed", vetoed, (t::CR_REVOKED, p::END_POLICY_BLOCKED)),
        ("completed", End::Completed, (t::CR_NORMAL, 0)),
    ] {
        assert_eq!(held_ending(reason, end), want, "{reason}");
    }
}

/// A stopping node's live call says goodbye with the time it has left, and is recorded before the wait for it ends. The
/// node takes no call after that. The test drains its own caps, not the process's, which other tests take calls from.
#[test]
fn a_stopping_node_waits_until_its_live_call_is_recorded() {
    let (transport, held) = (far(), held_session(b""));
    let ledger = Arc::new(Ledger::default());
    let caps = one_association();
    let permits = caps.try_acquire(1);
    let sealed = Arc::clone(&ledger);
    let live = std::thread::spawn(move || {
        busbar_host::carriers::complete(async {
            let leg = far_leg(&transport, "").await;
            let mut call = held_call(held, &transport, leg, &sealed);
            call.permits = permits.expect("a free association");
            drive_held_call(call).await;
        })
    });
    drain(&caps.global, 1);
    let page = ledger.records("").expect("a page");
    assert!(page.contains(r#""outcome":"failed""#), "{page}");
    let mut goodbye = vec![0u8; 16];
    goodbye[..4].copy_from_slice(&p::END_DRAINING.to_le_bytes());
    goodbye[8..].copy_from_slice(&3_000u64.to_le_bytes());
    let said = crate::lock_of(&far_transport::SAID).clone();
    assert!(said.contains(&goodbye), "{said:?}");
    assert!(caps.try_acquire(2).is_none(), "no call after the drain");
    live.join().expect("the call's thread").expect("a runtime");
}

/// A leg nobody read while the call waited for an upstream's answer is not held to have been silent for that time.
#[test]
fn a_wait_for_an_upstream_is_no_silence_of_the_legs() {
    let transport = far();
    busbar_host::carriers::complete(async {
        let (mut caller_leg, mut provider_leg) = (far_leg(&transport, "").await, None);
        let past = Instant::now().checked_sub(Duration::from_secs(31));
        let bound = past.expect("a clock older than the silence");
        caller_leg.bound_silence.on_bind(bound);
        assert!(caller_leg.bound_silence.expired(Instant::now()));
        let mut st = DrainState {
            caller_leg: &mut caller_leg,
            provider_leg: &mut provider_leg,
            pending_dial: &mut None,
            active_member: &mut None,
            wake_at: &mut None,
            forward_pending: &mut false,
            forward_member: &mut None,
            finish: &mut false,
            standing: &mut None,
            permits: &one_association().try_acquire(1).expect("a permit"),
            life_end: Instant::now(),
        };
        heard_meanwhile(&mut st);
        assert!(!caller_leg.bound_silence.expired(Instant::now()));
    })
    .expect("a runtime");
}

/// A far end that stops answering ends the association: its timer is not left due for ever.
#[test]
fn an_unanswered_handshake_is_given_up() {
    let cert = dtls_self_signed().expect("a DTLS certificate");
    let active = DtlsState::new(&cert, t::DTLS_CLIENT, t::FP_SHA256, vec![0; 32]);
    let mut active = active.expect("an active DTLS state");
    assert!(!active.poll().packets.is_empty(), "its first flight left");
    let start = Instant::now();
    let given_up = (1..=60).any(|s| active.step(start + Duration::from_secs(s), &[]).rejected);
    assert!(given_up, "nothing answered for 60 s");
}

/// A record that comes long after the last timer is judged at its own time: the handshake it opens has its full time.
#[test]
fn a_late_hello_starts_its_handshake_when_it_arrives() {
    let cert = dtls_self_signed().expect("a DTLS certificate");
    let state =
        |role| DtlsState::new(&cert, role, t::FP_SHA256, vec![0; 32]).expect("a DTLS association");
    let (mut far, mut gateway) = (state(t::DTLS_CLIENT), state(t::DTLS_SERVER));
    let late = Instant::now() + Duration::from_secs(45);
    for packet in &far.poll().packets {
        assert!(!gateway.step(late, packet).rejected);
    }
    assert!(gateway.next_timeout.is_some_and(|at| at > late));
}

#[test]
fn a_leg_whose_transport_refuses_stays_open_and_says_so() {
    let transport = far();
    busbar_host::carriers::complete(async {
        for (bytes, warned) in [
            (&b"refuse"[..], true),
            (&b"wakes"[..], true),
            (&b"media"[..], false),
        ] {
            let mut leg = far_leg(&transport, "").await;
            hear(&mut leg, bytes).await;
            assert_eq!((leg.warned, leg.closed), (warned, false), "{bytes:?}");
        }
    })
    .expect("a runtime");
}

/// A transport set aside for another session's fault serves this one again soon: the leg stays, and its due timer is asked
/// again.
#[test]
fn a_leg_outlives_the_fault_of_another_session() {
    let transport = far();
    busbar_host::carriers::complete(async {
        let mut other = far_leg(&transport, "datagram").await;
        let mut leg = far_leg(&transport, "").await;
        hear(&mut other, b"media").await;
        assert!(other.closed, "its own fault ends it");
        leg.wake_at = Some(0);
        assert!(leg.on_timer(&mut Vec::new()).await.is_err());
        assert!(!leg.closed && leg.wake_at.is_some_and(|at| at > 0));
    })
    .expect("a runtime");
}

/// A handshake states its media keys once: a path whose transport is set aside for another session's fault keeps them, and
/// states them again soon.
#[test]
fn a_path_keeps_its_media_keys_until_its_transport_can_take_them() {
    let transport = far();
    let mut secured = dtls_peer_verification_tests::handshake(true);
    drop(secured.gateway.poll());
    let addr = SocketAddr::from(([127, 0, 0, 1], 40_000));
    busbar_host::carriers::complete(async {
        let mut other = far_leg(&transport, "datagram").await;
        let mut leg = far_leg(&transport, "").await;
        let path = leg.add_path(addr, 0).expect("a path");
        leg.paths[0].dtls = Some(secured.gateway);
        hear(&mut other, b"media").await;
        assert!(other.closed, "its own fault ends it");
        let polled = DtlsPolled {
            keying: Some((1, b"keys".as_slice().into())),
            ..DtlsPolled::default()
        };
        let stated = leg.drain_dtls_polled(path, addr, polled).await;
        assert_eq!(stated.map(|actions| actions.len()), Ok(0));
        let kept = leg.paths[0].dtls.as_mut().expect("the association");
        let soon = Instant::now() + Duration::from_secs(5);
        assert!(kept.next_timeout.is_some_and(|at| at < soon));
        let again = kept.poll().keying.expect("the keys once more");
        assert_eq!((again.0, &again.1[..]), (1, &b"keys"[..]));
    })
    .expect("a runtime");
}

/// Why an upstream was not reached names its address: that is for the log, and the plane is told less.
#[test]
fn a_plane_is_not_told_the_address_its_upstream_was_not_reached_at() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = closed.local_addr().expect("address").port();
    drop(closed);
    let member = Member {
        name: "far".into(),
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port,
        authority: "upstream.example".into(),
        is_loopback: Some(true),
        accepts_plaintext: true,
        ..Member::default()
    };
    let up = UpEx {
        id: 1,
        method: Some("POST".to_owned()),
        path: Some("/".to_owned()),
        outbound: p::OUTBOUND_NONE,
        ..UpEx::default()
    };
    let (transport, held) = (far(), held_session(b""));
    let ledger = Arc::new(Ledger::default());
    busbar_host::carriers::complete(async {
        let leg = far_leg(&transport, "").await;
        let mut call = held_call(held, &transport, leg, &ledger);
        let (session, unit) = (&mut call.session, &mut call.unit);
        let mut st = DrainState {
            caller_leg: &mut call.caller_leg,
            provider_leg: &mut None,
            pending_dial: &mut None,
            active_member: &mut None,
            wake_at: &mut None,
            forward_pending: &mut false,
            forward_member: &mut None,
            finish: &mut false,
            standing: &mut None,
            permits: &call.permits,
            life_end: Instant::now() + Duration::from_secs(20),
        };
        let mut turn = HeldTurn::default();
        let dialled = dial_http_up(
            &call.serving,
            &member,
            &up,
            session,
            unit,
            &mut turn,
            &mut st,
        );
        assert_eq!(dialled.await, Ok(()));
    })
    .expect("a runtime");
    let mut want = Reply::new();
    let no_route = busbar_plugin_sdk::fail::refused::R_NO_ROUTE;
    let text = "the upstream could not be reached";
    assert!(encode_refusal(&mut want, 502, no_route, text).is_ok());
    let told = crate::lock_of(&held_plane::TOLD).clone();
    let told: Vec<_> = told.iter().map(|m| String::from_utf8_lossy(m)).collect();
    let want = String::from_utf8_lossy(want.as_bytes());
    assert!(told.contains(&want), "{told:?}");
}

#[test]
fn a_plane_is_told_the_code_of_what_refused_its_exchange() {
    let (plane, mut session) = held_session(b"");
    let (mut turn, mut unit) = (HeldTurn::default(), Unit::default());
    let (what, text) = ((403, refused::R_POLICY), "an exchange the policy refused");
    let told = emit_up_err(&plane, &mut session, 1, what, text, &mut turn, &mut unit);
    assert_eq!(told, Ok(()));
    let mut want = Reply::new();
    assert!(encode_refusal(&mut want, what.0, what.1, text).is_ok());
    let told = crate::lock_of(&held_plane::TOLD).clone();
    assert!(told.iter().any(|m| m == want.as_bytes()));
}

/// A held call's far end that is not trusted is counted like any other dial's, under the pool the call names.
#[test]
fn a_dial_refused_as_untrusted_is_counted_under_its_pool() {
    let why = "invalid peer certificate: UnknownIssuer".to_owned();
    let why = busbar_host::carriers::DialError::Untrusted(why);
    let told = note_dial(Some("fleet"), "dialled-untrusted", &why);
    let not_trusted = (
        403,
        refused::R_NOT_TRUSTED,
        "the counterparty is not trusted",
    );
    assert_eq!(told, not_trusted);
    let families = crate::metrics::registry().default_families();
    let family = families
        .iter()
        .find(|f| f.name == "busbar_upstream_untrusted_total")
        .expect("the refusal is counted");
    let counted = family.samples.iter().any(|s| {
        let has = |label: &str, value: &str| s.labels.iter().any(|(l, v)| l == label && v == value);
        has("lane", "dialled-untrusted") && has("pool", "fleet")
    });
    assert!(counted, "{:?}", family.samples);
}

/// While the plane is set aside for a fault, what a far end says is lost, a timer waits, and an answer of core's fails the
/// call.
#[test]
fn a_piece_for_a_plane_set_aside_is_lost_or_waits_unless_it_is_cores_answer() {
    let (plane, mut session) = held_session(b"");
    let (mut turn, mut unit) = (HeldTurn::default(), Unit::default());
    let mut feed = |turn: &mut HeldTurn, from, flags| {
        turn.feed(&plane, (&mut session, &mut unit), (from, 0, flags), b"")
    };
    assert_eq!(feed(&mut turn, p::FROM_CORE, p::P_TIMER), Ok(()));
    assert!(turn.wake_at.is_none(), "the plane took its timer");
    assert!(feed(&mut turn, p::FROM_CLIENT, p::P_HEAD).is_err());

    assert_eq!(feed(&mut turn, p::FROM_CLIENT, p::P_BINARY), Ok(()));
    assert_eq!(feed(&mut turn, p::FROM_UPSTREAM, p::P_END), Ok(()));
    assert!(turn.wake_at.is_none());
    assert_eq!(feed(&mut turn, p::FROM_CORE, p::P_TIMER), Ok(()));
    assert!(turn.wake_at.is_some(), "it is asked again");
    let told = feed(&mut turn, p::FROM_CORE, p::P_STORE_FAILED);
    assert_eq!(told, Err("piece: Quarantined".to_owned()));
}
