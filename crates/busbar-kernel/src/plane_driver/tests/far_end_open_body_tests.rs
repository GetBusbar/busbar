// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AN OPEN REQUEST BODY AT THE FAR END, AS ITS RECORDS (A1 design 4.3, 4.4). The connection table's double states
//! S_MULTIPLEX (`Table::multiplexes`) as an HTTP/2 session does. An exchange whose `upstream` answer stated UP_OPEN
//! opens with `OpenDesc::open_body`: the head states no body length and the opening goes out without E_END. The
//! writes before the head (the answer's queued messages) are more of the body, bounded by what the request body
//! limit leaves; the writes after it are more of the body; only an orderly close (UP_END) writes its end (the empty
//! ending write, E_END); a cut or a failing head shuts it unended (the connector resets its stream). A session that
//! does not multiplex refuses it: `UnsentOpenRefused`. A body-hash outbound style is refused (`UnsentAuthFailed`); a
//! header style passes and is handed no body hash.

use super::*;

fn open_request(opening: &[u8]) -> OutboundRequest {
    OutboundRequest {
        body: opening.to_vec(),
        open_body: true,
        ..request()
    }
}

fn more(bytes: &[u8]) -> OutboundRequest {
    OutboundRequest {
        body: bytes.to_vec(),
        ..request()
    }
}

/// One member at `a.test` answering `script`, over a session that multiplexes.
fn multiplexing(script: Script) -> Rig {
    let r = rig(&[("a.test", script)], OnExhausted::Status503, None);
    r.table.multiplexes.store(true, Ordering::SeqCst);
    r
}

fn written(r: &Rig) -> Vec<(u64, Vec<u8>, bool)> {
    r.table.written.lock().unwrap().clone()
}

/// What `write` handed the connection table as the end of the body: an empty ending write (E_END).
fn ends(r: &Rig) -> usize {
    written(r).iter().filter(|(_, b, _)| b.is_empty()).count()
}

#[tokio::test]
async fn an_open_body_opens_without_its_end_and_its_writes_before_and_after_the_head_are_more_of_it(
) {
    let r = multiplexing(Script::Answer(200, None, vec![b"ok"]));
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, open_request(b"opening")).await);
    {
        let opened = r.table.opened.lock().unwrap();
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].2, b"opening", "the opening rides the open");
        assert!(
            opened[0]
                .1
                .iter()
                .all(|(n, _)| !n.eq_ignore_ascii_case("content-length")),
            "the head states no body length: {:?}",
            opened[0].1
        );
    }
    assert_eq!(
        *r.table.open_bodies.lock().unwrap(),
        [true],
        "the open states its body open (no H_BODY_LEN, no E_END on the opening)"
    );
    assert!(written(&r).is_empty(), "the opening is not ended");

    assert!(
        far.write(&t, more(b"queued")).await,
        "the upstream answer's queued message goes out before the head"
    );
    assert_eq!(written(&r), [(1, b"queued".to_vec(), true)]);

    let head = far.next(&t).await.expect("the answer's head");
    assert_eq!(head.status, Some((200, 1)));
    assert!(
        far.write(&t, more(b"later")).await,
        "after the head a write is more of the body (E_BODY)"
    );
    assert_eq!(ends(&r), 0, "no write so far ended the body");
    assert!(far.next(&t).await.expect("response completion").last);
    assert!(far.write(&t, more(b"after response")).await);

    assert!(
        far.close(&t, true).await,
        "an orderly close (UP_END) writes the body's end"
    );
    assert_eq!(
        written(&r),
        [
            (1, b"queued".to_vec(), true),
            (1, b"later".to_vec(), true),
            (1, b"after response".to_vec(), true),
            (1, Vec::new(), true),
        ],
        "in plane order, then E_END once"
    );
    assert!(
        !far.write(&t, more(b"after")).await,
        "nothing is written after the body's end"
    );
    assert!(!far.close(&t, true).await, "the end is written once");
    assert_eq!(ends(&r), 1);
    assert_eq!(
        r.table.opened.lock().unwrap().len(),
        1,
        "never a second open"
    );
}

#[tokio::test]
async fn a_cut_shuts_an_open_body_without_its_end() {
    let r = multiplexing(Script::Answer(200, None, vec![b"ok"]));
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, open_request(b"opening")).await);
    let head = far.next(&t).await.expect("the answer's head");
    assert_eq!(head.status, Some((200, 1)));
    assert!(far.write(&t, more(b"one")).await);
    assert_eq!(r.table.closed.load(Ordering::SeqCst), 0);
    assert!(
        !far.close(&t, false).await,
        "a cut (UP_CUT, FINISH without UP_END, an error) writes nothing"
    );
    assert_eq!(
        r.table.closed.load(Ordering::SeqCst),
        1,
        "cut closes the active connector immediately"
    );
    assert!(
        !far.write(&t, more(b"two")).await,
        "a cut body takes no more writes"
    );
    assert!(
        !far.close(&t, true).await,
        "and a later orderly close does not end it either"
    );
    assert_eq!(
        written(&r),
        [(1, b"one".to_vec(), true)],
        "no E_END: the connector resets the unended stream"
    );
}

#[tokio::test]
async fn a_failing_head_shuts_an_open_body_without_its_end() {
    let r = multiplexing(Script::Headed(500, None, b"x-far: 1\r\n"));
    let t = token();
    let far = r.egress.unit(UnitRoute {
        once: true,
        ..route()
    });
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, open_request(b"opening")).await);
    let _head = far.next(&t).await.expect("the failing answer's head");
    assert!(
        !far.write(&t, more(b"more")).await,
        "a failing head shuts the open body"
    );
    assert!(!far.close(&t, true).await, "it is never ended");
    assert!(
        written(&r).is_empty(),
        "no E_BODY, no E_END: {:?}",
        written(&r)
    );
}

#[tokio::test]
async fn an_open_body_past_the_request_body_limit_is_not_sent() {
    let max = crate::config::limits::default_request_body_max_bytes();
    let r = multiplexing(Script::Answer(200, None, vec![b"ok"]));
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(
        !far.send(&t, open_request(&vec![b'x'; max + 1])).await,
        "an opening past the request body limit is not sent"
    );
    assert_eq!(far.unsent(&t), Some(RefusalCode::UnsentOpenRefused));
    assert!(
        r.table.opened.lock().unwrap().is_empty(),
        "nothing is dialled"
    );
}

#[tokio::test]
async fn the_writes_before_an_open_bodys_head_are_bounded_by_what_the_limit_leaves() {
    let max = crate::config::limits::default_request_body_max_bytes();
    let r = multiplexing(Script::Answer(200, None, vec![b"ok"]));
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, open_request(&vec![b'x'; max - 4])).await);
    assert!(
        far.write(&t, more(b"four")).await,
        "a queued write up to the limit goes out before the head"
    );
    assert!(
        !far.write(&t, more(b"5")).await,
        "a queued write past what the limit leaves does not"
    );
    let head = far.next(&t).await.expect("the answer's head");
    assert_eq!(head.status, Some((200, 1)));
    assert!(
        far.write(&t, more(b"after the head")).await,
        "after the head the body is a stream: the limit bounded only the writes before it"
    );
    assert_eq!(
        written(&r)
            .into_iter()
            .map(|(_, b, _)| b)
            .collect::<Vec<_>>(),
        [b"four".to_vec(), b"after the head".to_vec()]
    );
}

#[tokio::test]
async fn an_open_body_on_a_session_that_does_not_multiplex_is_unsent_open_refused() {
    let r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, open_request(b"opening")).await);
    let p = far.next(&t).await.expect("a piece");
    assert!(p.fail_over, "the walk moves on: {p:?}");
    assert_eq!(far.unsent(&t), Some(RefusalCode::UnsentOpenRefused));
    assert_eq!(ends(&r), 0);

    // The same exchange with its body whole is carried by that session as today.
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let p = far.next(&t).await.expect("a piece");
    assert!(!p.fail_over, "{p:?}");
    assert_eq!(p.status, Some((200, 1)));
    assert_eq!(*r.table.open_bodies.lock().unwrap(), [true, false]);
}

#[tokio::test]
async fn a_lazy_nonmultiplex_refusal_on_a_queued_write_or_end_is_unsent() {
    for close in [false, true] {
        let r = rig(
            &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
            OnExhausted::Status503,
            None,
        );
        let t = token();
        let far = r.egress.unit(route());
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        assert!(far.send(&t, open_request(b"opening")).await);
        if close {
            assert!(!far.close(&t, true).await);
        } else {
            assert!(!far.write(&t, more(b"queued")).await);
        }
        assert_eq!(far.unsent(&t), Some(RefusalCode::UnsentOpenRefused));
        assert_eq!(ends(&r), 0);
    }
}

/// Member m0 bound to a native per-request style over `port`, the table secured.
fn native_member(r: &mut Rig, port: &Arc<crate::auth_bindings::native_tests::NativePort>) {
    use crate::auth_bindings::native::{NativeRouteBindings, SelectedCredential};
    use crate::auth_bindings::native_tests::native_binding;
    let binding = native_binding(
        Arc::clone(port),
        busbar_plugin_sdk::auth::STYLE_PER_REQUEST,
        1,
    );
    r.egress
        .routes
        .get_mut(&DestinationId::new(1))
        .unwrap()
        .auth = Some(AuthBinding::Native(
        NativeRouteBindings::new([(
            POOL.into(),
            "m0".into(),
            DestinationId::new(1),
            SelectedCredential::Required(binding),
        )])
        .unwrap(),
    ));
    r.table.secured.store(true, Ordering::SeqCst);
}

#[tokio::test]
async fn a_body_hash_style_on_an_open_body_is_unsent_auth_failed() {
    use crate::auth_bindings::native_tests::NativePort;
    let mut r = multiplexing(Script::Answer(200, None, vec![b"ok"]));
    let port = Arc::new(NativePort::default());
    native_member(&mut r, &port);
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(
        !far.send(&t, open_request(b"opening")).await,
        "core never signs over part of a body"
    );
    assert_eq!(far.unsent(&t), Some(RefusalCode::UnsentAuthFailed));
    assert_eq!(
        port.calls.load(Ordering::SeqCst),
        0,
        "the style is never asked"
    );
    assert!(
        r.table.opened.lock().unwrap().is_empty(),
        "nothing is dialled"
    );
}

#[tokio::test]
async fn a_header_style_on_an_open_body_passes_and_is_handed_no_body_hash() {
    use crate::auth_bindings::native_tests::NativePort;
    let mut r = multiplexing(Script::Answer(200, None, vec![b"ok"]));
    let port = Arc::new(NativePort::bearer());
    native_member(&mut r, &port);
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, open_request(b"opening")).await);
    assert_eq!(port.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        *port.body_hashes.lock().unwrap(),
        [None],
        "no O_BODY_SHA256 for an open body"
    );
    assert_eq!(r.table.opened.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_queued_open_body_write_resumes_until_every_byte_is_accepted() {
    let r = multiplexing(Script::Answer(200, None, vec![b"ok"]));
    r.table.write_chunk.store(3, Ordering::SeqCst);
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, open_request(b"opening")).await);
    assert!(far.write(&t, more(b"queued")).await);
    assert_eq!(
        written(&r),
        [(1, b"que".to_vec(), true), (1, b"ued".to_vec(), true)]
    );
    assert_eq!(far.next(&t).await.unwrap().status, Some((200, 1)));
}

#[tokio::test]
async fn a_deferred_open_refusal_cannot_erase_an_earlier_sent_attempt() {
    let r = rig(
        &[
            ("a.test", Script::Answer(503, None, vec![b"busy"])),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        OnExhausted::Status503,
        None,
    );
    r.table.multiplexes.store(true, Ordering::SeqCst);
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { name, .. } if name == "m0"));
    assert!(far.send(&t, open_request(b"opening")).await);
    assert!(far.next(&t).await.unwrap().fail_over);
    r.table.multiplexes.store(false, Ordering::SeqCst);
    assert!(matches!(far.member(&t, 2).await, Pick::Member { name, .. } if name == "m1"));
    assert!(far.send(&t, open_request(b"opening")).await);
    assert!(far.next(&t).await.unwrap().fail_over);
    assert_eq!(
        far.unsent(&t),
        None,
        "the first attempt sent bytes on this walk"
    );
}

/// LIM-WRITE_PAUSE_MAX_MS: a write the connection cannot take yet is asked again after a pause
/// that starts at 1 ms and doubles up to WRITE_PAUSE_MAX_MS (64 ms), then stays there: 64 ms is
/// reached and never exceeded (the doubling that would give 128 ms is held at 64 ms).
#[tokio::test(start_paused = true)]
async fn a_pending_write_is_asked_again_after_pauses_that_double_up_to_write_pause_max_ms() {
    let r = multiplexing(Script::Answer(200, None, vec![b"ok"]));
    let t = token();
    let far = r.egress.unit(route());
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, open_request(b"opening")).await);
    r.table.write_at.lock().unwrap().clear();
    r.table.write_pending.store(9, Ordering::SeqCst);
    assert!(far.write(&t, more(b"queued")).await);
    let at = r.table.write_at.lock().unwrap().clone();
    let pauses: Vec<u128> = at
        .windows(2)
        .map(|pair| pair[1].duration_since(pair[0]).as_millis())
        .collect();
    assert_eq!(pauses, [1, 2, 4, 8, 16, 32, 64, 64, 64]);
    assert_eq!(written(&r), [(1, b"queued".to_vec(), true)]);
    assert_eq!(far.next(&t).await.unwrap().status, Some((200, 1)));
}
