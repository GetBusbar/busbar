// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Wipe-on-drop custody tests for datagram DTLS queues, actions, leg events, and held messages.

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
