// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::auth_bindings::native::{
    NativeBinding, NativeBindingSpec, NativeRouteBindings, SelectedCredential, SelectedRouteKey,
};
use crate::custody::{CredCache, CredPolicy};
use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::{
    auth::{STYLE_FRAME, STYLE_PER_REQUEST},
    host_side::caller::BoxFut,
};
use busbar_ports::{
    auth::{
        AuthIn, AuthPort, FrameIn, FrameOut, LoginAnswer, LoginIn, OutboundAnswer, ServeIn,
        ServeOut, UpstreamIn, Verify,
    },
    CallCx, PortError,
};

#[derive(Debug, PartialEq, Eq)]
struct Framed {
    chain: Vec<u8>,
    payload: Vec<u8>,
    last: bool,
}

#[derive(Default)]
struct FramePort {
    mints: AtomicU64,
    frames: Mutex<Vec<Framed>>,
    refuse: std::sync::atomic::AtomicBool,
    stall: std::sync::atomic::AtomicBool,
    hashes: Mutex<Vec<Option<[u8; 32]>>>,
}

fn unsupported<'a, T: Send + 'a>() -> BoxFut<'a, Result<T, PortError>> {
    Box::pin(async {
        Err(PortError::Call(
            busbar_plugin_sdk::fail::CallError::NotDeclared,
        ))
    })
}

impl AuthPort for FramePort {
    fn facts(&self) -> u64 {
        busbar_plugin_sdk::auth::FB_NEEDS_BODY_HASH
    }
    fn cred_headers(&self) -> &[Box<str>] {
        &[]
    }
    fn issued_kind(&self) -> Option<&str> {
        None
    }
    fn verify<'a>(&'a self, _: CallCx, _: &AuthIn<'_>, _: Option<&[u8]>) -> Verify<'a> {
        Verify::Done(Err(PortError::Call(
            busbar_plugin_sdk::fail::CallError::NotDeclared,
        )))
    }
    fn login<'a>(
        &'a self,
        _: CallCx,
        _: LoginIn<'a>,
    ) -> BoxFut<'a, Result<LoginAnswer, PortError>> {
        unsupported()
    }
    fn refresh<'a>(&'a self, _: CallCx) -> BoxFut<'a, Result<Option<u32>, PortError>> {
        unsupported()
    }
    fn serve<'a>(
        &'a self,
        _: CallCx,
        _: &'a ServeIn<'a>,
    ) -> BoxFut<'a, Result<ServeOut, PortError>> {
        unsupported()
    }
    fn outbound<'a>(
        &'a self,
        _: CallCx,
        req: &'a UpstreamIn<'a>,
    ) -> BoxFut<'a, Result<OutboundAnswer, PortError>> {
        Box::pin(async move {
            assert!(req.framed);
            self.hashes.lock().unwrap().push(req.body_sha256);
            let seed = self.mints.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(OutboundAnswer {
                headers: Vec::new(),
                query: Vec::new(),
                cache_s: 0,
                grant_update: None,
                chain_seed: Some(SecureVec::from(seed.to_le_bytes().as_slice())),
            })
        })
    }
    fn frame<'a>(
        &'a self,
        _: CallCx,
        req: &'a FrameIn<'a>,
    ) -> BoxFut<'a, Result<FrameOut, PortError>> {
        Box::pin(async move {
            self.frames.lock().unwrap().push(Framed {
                chain: req.chain.to_vec(),
                payload: req.payload.to_vec(),
                last: req.last,
            });
            if self.stall.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            if self.refuse.load(Ordering::SeqCst) {
                return Err(PortError::Refused {
                    code: busbar_plugin_sdk::fail::refused::R_POLICY,
                    text: "frame refused".into(),
                    error: None,
                });
            }
            let mut next = req.chain.to_vec();
            next.push(u8::from(req.last));
            let mut out = next.clone();
            out.extend_from_slice(req.payload);
            Ok(FrameOut {
                out,
                chain_next: SecureVec::from(next),
            })
        })
    }
}

fn bind(rig: &mut Rig, port: &Arc<FramePort>) {
    rig.table.multiplexes.store(true, Ordering::SeqCst);
    let cache = Arc::new(CredCache::new(
        CredPolicy::DEFAULT,
        |_, _| crate::retry::Retry::Stop,
        |_, _| {},
    ));
    for (destination, route) in &mut rig.egress.routes {
        let name = format!("m{}", destination.get() - 1);
        let binding = NativeBinding::new(
            NativeBindingSpec {
                key: SelectedRouteKey {
                    plane: "plane".into(),
                    member_set: "p".into(),
                    member: name.clone().into(),
                },
                destination: *destination,
                upstream: "provider".into(),
                auth_instance: 21,
                credential_namespace: destination.get(),
                style_flags: STYLE_FRAME | STYLE_PER_REQUEST,
                source: crate::auth_bindings::caller_source::UpstreamCredentialSource::Operator,
                cache_max_s: None,
            },
            port.clone(),
            Arc::clone(&cache),
        )
        .unwrap();
        route.auth = Some(AuthBinding::Native(
            NativeRouteBindings::new([(
                "p".into(),
                name.into(),
                *destination,
                SelectedCredential::Required(Arc::new(binding)),
            )])
            .unwrap(),
        ));
    }
}

/// Every message `rig` sends is signed first, and the signing never answers (`stalls`) or is refused.
pub(super) fn signing_fails(rig: &mut Rig, stalls: bool) {
    let port = Arc::new(FramePort::default());
    port.stall.store(stalls, Ordering::SeqCst);
    port.refuse.store(true, Ordering::SeqCst);
    bind(rig, &port);
}

fn opening(body: &[u8]) -> OutboundRequest {
    OutboundRequest {
        open_body: true,
        body: body.to_vec(),
        ..request()
    }
}

#[tokio::test]
async fn frame_auth_opening_messages_and_terminator_are_chained_in_order() {
    let mut r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"reply"]))],
        OnExhausted::Status503,
        None,
    );
    let port = Arc::new(FramePort::default());
    bind(&mut r, &port);
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(far.send(&t, opening(b"opening")).await);
    assert_eq!(
        port.frames.lock().unwrap().len(),
        1,
        "the opening is framed before open"
    );
    let seed = 1_u64.to_le_bytes().to_vec();
    let mut first = seed.clone();
    first.push(0);
    let mut wire = first.clone();
    wire.extend_from_slice(b"opening");
    assert_eq!(r.table.opened.lock().unwrap()[0].2, wire);
    assert_eq!(
        *port.hashes.lock().unwrap(),
        vec![None],
        "held bodies have no whole-body digest"
    );
    assert!(far.next(&t).await.is_some());
    assert!(
        far.write(
            &t,
            OutboundRequest {
                body: Vec::new(),
                text: true,
                ..request()
            }
        )
        .await
    );
    assert!(far.close(&t, true).await);
    let mut second = first.clone();
    second.push(0);
    assert_eq!(
        *port.frames.lock().unwrap(),
        vec![
            Framed {
                chain: seed,
                payload: b"opening".to_vec(),
                last: false
            },
            Framed {
                chain: first,
                payload: Vec::new(),
                last: false
            },
            Framed {
                chain: second.clone(),
                payload: Vec::new(),
                last: true
            },
        ]
    );
    let mut last = second.clone();
    last.push(1);
    assert_eq!(
        *r.table.written.lock().unwrap(),
        vec![(1, second, true), (1, last, true), (1, Vec::new(), true)]
    );
    assert_eq!(*r.table.texts.lock().unwrap(), vec![false, false, false]);
    assert!(!far.write(&t, opening(b"after-end")).await);
}

#[tokio::test]
async fn frame_auth_empty_opening_skips_frame_but_empty_message_does_not() {
    let mut r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"reply"]))],
        OnExhausted::Status503,
        None,
    );
    let port = Arc::new(FramePort::default());
    bind(&mut r, &port);
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(far.send(&t, opening(b"")).await);
    assert!(port.frames.lock().unwrap().is_empty());
    assert!(far.next(&t).await.is_some());
    assert!(far.write(&t, opening(b"")).await);
    assert_eq!(port.frames.lock().unwrap().len(), 1);
    assert!(!port.frames.lock().unwrap()[0].last);
    drop(far);
    assert_eq!(
        port.frames.lock().unwrap().len(),
        1,
        "dropping a session never signs a terminator"
    );
    assert_eq!(r.table.closed.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn frame_auth_refusal_cuts_without_an_end_or_another_frame() {
    let mut r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"reply"]))],
        OnExhausted::Status503,
        None,
    );
    let port = Arc::new(FramePort::default());
    bind(&mut r, &port);
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(far.send(&t, opening(b"")).await);
    assert!(far.next(&t).await.is_some());
    port.refuse.store(true, Ordering::SeqCst);
    assert!(!far.write(&t, opening(b"refused")).await);
    assert_eq!(r.table.closed.load(Ordering::SeqCst), 1);
    assert!(r.table.written.lock().unwrap().is_empty());
    assert!(!far.close(&t, true).await);
    assert!(!far.write(&t, opening(b"later")).await);
    assert_eq!(port.frames.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn frame_auth_whole_body_is_refused_before_outbound() {
    let mut r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"reply"]))],
        OnExhausted::Status503,
        None,
    );
    let port = Arc::new(FramePort::default());
    bind(&mut r, &port);
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(!far.send(&t, request()).await);
    assert_eq!(far.unsent(&t), Some(RefusalCode::UnsentAuthFailed));
    assert_eq!(port.mints.load(Ordering::SeqCst), 0);
    assert!(r.table.opened.lock().unwrap().is_empty());
}

#[tokio::test]
async fn frame_auth_failover_reseeds_the_opening() {
    let mut r = rig(
        &[
            ("a.test", Script::Answer(503, None, vec![b"down"])),
            ("b.test", Script::Answer(200, None, vec![b"ok"])),
        ],
        OnExhausted::Status503,
        None,
    );
    let port = Arc::new(FramePort::default());
    bind(&mut r, &port);
    let t = token();
    let far = r.egress.unit(route());
    for attempt in 1..=2 {
        assert!(matches!(far.member(&t, attempt).await, Pick::Member { .. }));
        assert!(far.send(&t, opening(b"opening")).await);
        let _ = drain(&far, &t).await;
    }
    let frames = port.frames.lock().unwrap();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].chain, 1_u64.to_le_bytes());
    assert_eq!(frames[1].chain, 2_u64.to_le_bytes());
    assert!(frames.iter().all(|f| !f.last && f.payload == b"opening"));
}

#[tokio::test]
async fn frame_auth_terminator_timeout_resets_instead_of_ending() {
    let mut r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"reply"]))],
        OnExhausted::Status503,
        Some(10),
    );
    r.egress.stream_ceiling_secs = 1;
    let port = Arc::new(FramePort::default());
    bind(&mut r, &port);
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(far.send(&t, opening(b"")).await);
    assert!(far.next(&t).await.is_some());
    port.stall.store(true, Ordering::SeqCst);
    assert!(
        !tokio::time::timeout(Duration::from_secs(3), far.close(&t, true))
            .await
            .expect("terminator bounded by the write deadline")
    );
    assert_eq!(r.table.closed.load(Ordering::SeqCst), 1);
    assert!(r.table.written.lock().unwrap().is_empty());
    let frames = port.frames.lock().unwrap();
    assert_eq!(frames.len(), 1);
    assert!(frames[0].last);
    assert_eq!(frames[0].chain, 1_u64.to_le_bytes());
}

#[tokio::test]
async fn frame_auth_terminator_refusal_resets_without_transport_end() {
    let mut r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"reply"]))],
        OnExhausted::Status503,
        None,
    );
    let port = Arc::new(FramePort::default());
    bind(&mut r, &port);
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(far.send(&t, opening(b"")).await);
    assert!(far.next(&t).await.is_some());
    port.refuse.store(true, Ordering::SeqCst);
    assert!(!far.close(&t, true).await);
    assert_eq!(r.table.closed.load(Ordering::SeqCst), 1);
    assert!(r.table.written.lock().unwrap().is_empty());
    assert!(port.frames.lock().unwrap()[0].last);
}

#[tokio::test]
async fn frame_auth_websocket_text_becomes_binary_and_terminates_before_close() {
    use busbar_contract::json::JsonContainerTrait as _;
    let mut r = rig(
        &[("a.test", Script::Answer(101, None, vec![b"reply"]))],
        OnExhausted::Status503,
        None,
    );
    let section = busbar_contract::json::json!({"m0": {"url": "https://a.test/v1/"}});
    let upstreams = crate::upstreams::ConfiguredUpstreams::from_config(
        section.as_object().unwrap(),
        &std::collections::BTreeMap::new(),
        &crate::plugin_config::upstream_anchor,
    )
    .unwrap();
    let composed = crate::plane_driver::port_egress::SeatMemberSet::of(POOL, &upstreams).unwrap();
    r.egress.routes.insert(
        DestinationId::new(1),
        composed.routes.into_values().next().unwrap(),
    );
    let port = Arc::new(FramePort::default());
    bind(&mut r, &port);
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(
        far.send(
            &t,
            OutboundRequest {
                need: RIDE_MESSAGES,
                verb: b"GET".to_vec(),
                body: Vec::new(),
                ..request()
            }
        )
        .await
    );
    assert!(far.next(&t).await.is_some());
    assert!(
        far.write(
            &t,
            OutboundRequest {
                text: true,
                body: b"text".to_vec(),
                ..request()
            }
        )
        .await
    );
    assert!(far.close(&t, true).await);
    assert_eq!(*r.table.texts.lock().unwrap(), vec![false, false, false]);
    let frames = port.frames.lock().unwrap();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].payload, b"text");
    assert!(!frames[0].last);
    assert!(frames[1].last);
    let written = r.table.written.lock().unwrap();
    assert!(!written[1].1.is_empty());
    assert!(written[2].1.is_empty());
}

#[tokio::test]
async fn frame_auth_queued_opening_messages_are_sent_before_the_head() {
    use crate::plane_driver::port_egress::{EgressWalk, MemberTarget};
    use crate::plane_driver::port_session::UpExchange;
    use crate::plane_driver::port_upstream::{Members, UpSend, Wants};
    use busbar_plugin_sdk::plane::{MSG_FIN, MSG_TEXT};
    let mut r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"reply"]))],
        OnExhausted::Status503,
        None,
    );
    let port = Arc::new(FramePort::default());
    bind(&mut r, &port);
    let t = token();
    let make =
        |_: &Wants, _: Option<&crate::plane_driver::request_admission::RequestMemberSetReceipt>| {
            r.egress.unit(route())
        };
    let targets = |_: &str, _: &str| Some(MemberTarget::bare());
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "plane");
    let walk = EgressWalk::new(&make, &t, &targets, &verify);
    let member = walk.members().next(&Wants::default()).await.unwrap();
    let mut sender = walk.sender();
    let opened = sender
        .open(
            &member,
            UpExchange {
                method: Some("POST".into()),
                path: Some("/chat".into()),
                open: true,
                body: b"opening".to_vec(),
                msgs: vec![
                    (MSG_TEXT, b"que".to_vec()),
                    (MSG_TEXT | MSG_FIN, b"ued".to_vec()),
                    (MSG_TEXT | MSG_FIN, Vec::new()),
                ],
                ..UpExchange::default()
            },
        )
        .await;
    assert!(opened.is_ok());
    let frames = port.frames.lock().unwrap();
    assert_eq!(
        frames.len(),
        3,
        "opening and queued messages are framed before open returns its head"
    );
    assert_eq!(frames[0].payload, b"opening");
    assert_eq!(frames[1].payload, b"queued");
    assert_eq!(frames[2].payload, b"");
    assert!(frames.iter().all(|frame| !frame.last));
    assert_eq!(*r.table.texts.lock().unwrap(), vec![false, false]);
}

#[tokio::test]
async fn frame_auth_cancelling_a_frame_cuts_the_attempt() {
    let mut r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"reply"]))],
        OnExhausted::Status503,
        None,
    );
    let port = Arc::new(FramePort::default());
    bind(&mut r, &port);
    let t = token();
    let far = r.egress.unit(route());
    let _ = far.member(&t, 1).await;
    assert!(far.send(&t, opening(b"")).await);
    assert!(far.next(&t).await.is_some());
    port.stall.store(true, Ordering::SeqCst);
    assert!(
        tokio::time::timeout(Duration::from_millis(1), far.write(&t, opening(b"pending")))
            .await
            .is_err()
    );
    assert_eq!(r.table.closed.load(Ordering::SeqCst), 1);
    assert_eq!(port.frames.lock().unwrap().len(), 1);
    assert!(!port.frames.lock().unwrap()[0].last);
    assert!(!far.close(&t, true).await);
    assert!(r.table.written.lock().unwrap().is_empty());
}
