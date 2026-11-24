// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A QUEUED PUSH CANNOT RE-TARGET ITS OWN DELIVERY: the push a plane queued (`port.rs` tick -> the queue ->
//! `ConnectorPushSink` -> this root fetch -> the process connector) is held to the rule every opener is held to.
//! The host writes the authority from the judged target; a `host` field in the push's own records is refused
//! before the target is judged or dialled, never sent beside it.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::services::codes::DEST_INTERNAL;
use busbar_core_connector::native_dial::NativeCarrier;
use busbar_core_connector::{Connector, DialJudge, Judged, Verdict};
use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
use busbar_kernel::push::ConnectorPushSink;
use busbar_plugin_abi::fail::refused::R_DENIED;
use busbar_plugin_abi::host_side::caller::{CallStack, Caller, InstanceLimits};
use busbar_plugin_abi::plane::tag as plane;
use busbar_plugin_abi::records::{tag, Reply, Writer};
use busbar_plugin_abi::types::KindCode;
use busbar_ports::plane::core_carrier::HTTP as CARRIER_HTTP;
use busbar_ports::transport::{
    ConnIn, EmitParts, TransportEvent, TransportOut, TransportPort, TransportSession,
};
use busbar_ports::PortError;

use super::ConnectorPlaneFetch;

/// A transport that never begins a session: nothing here gets past the judgement.
struct Unbegun;

fn unbegun() -> PortError {
    PortError::Refused {
        code: 0,
        text: Box::from("no session is begun in these tests"),
        error: None,
    }
}

impl TransportPort for Unbegun {
    fn alpn(&self, _: u32) -> &[Box<str>] {
        &[]
    }
    fn defaults(&self, _: u32) -> &[(Box<str>, Box<str>)] {
        &[]
    }
    fn protocols(&self) -> &[Box<str>] {
        &[]
    }
    fn listener_slots(&self) -> &[Box<str>] {
        &[]
    }
    fn facts(&self) -> u64 {
        busbar_plugin_abi::transport::FB_CLIENT
    }
    fn begin(
        &self,
        _: &ConnIn<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<TransportSession, PortError> {
        Err(unbegun())
    }
    fn ingest(
        &self,
        _: &mut TransportSession,
        _: &[u8],
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(unbegun())
    }
    fn emit(
        &self,
        _: &mut TransportSession,
        _: u64,
        _: u32,
        _: u32,
        _: u64,
        _: EmitParts<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(unbegun())
    }
    fn timer(
        &self,
        _: &mut TransportSession,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(unbegun())
    }
    fn datagram(
        &self,
        _: &mut TransportSession,
        _: u32,
        _: bool,
        _: &[u8],
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(unbegun())
    }
    fn event(
        &self,
        _: &mut TransportSession,
        _: TransportEvent<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(unbegun())
    }
}

/// Every authority the judge was asked about.
type Asked = Arc<Mutex<Vec<String>>>;

/// The root's fetch over a connector of its own that carries `https` natively over [`Unbegun`] and whose judge
/// writes down every authority it is asked and refuses it (no far end is ever dialled).
fn fetch_over_a_recording_judge() -> (Arc<ConnectorPlaneFetch>, Asked) {
    let asked: Asked = Arc::default();
    let judged = Arc::clone(&asked);
    let judge = move |dest: &str, _: u32, _: Judged| -> Option<Result<SocketAddr, Verdict>> {
        judged.lock().expect("asked").push(dest.to_owned());
        Some(Err(DEST_INTERNAL))
    };
    let connector = Connector::serving(
        Arc::new(judge) as Arc<dyn DialJudge>,
        None,
        Arc::new(|_, _| {}),
    );
    connector
        .carry_natively(
            vec![NativeCarrier {
                instance: Arc::from("unbegun"),
                port: Arc::new(Unbegun),
                carrier: CARRIER_HTTP,
                stall_ms: None,
                messages: false,
                owned_head: Arc::from([]),
            }],
            ProcessAdmission::new(0).connection_storage(AdmissionClass::Data),
        )
        .expect("the hand-over");
    let fetch = Arc::new(ConnectorPlaneFetch {
        owner: crate::root::connector::ROOT_OWNER,
        connector: Arc::new(connector),
        pinned: Mutex::new(HashMap::new()),
    });
    (fetch, asked)
}

/// The live instance a queued push is delivered under.
fn plane_caller() -> Caller<'static> {
    Caller {
        plugin: "p",
        kind: KindCode::Plane,
        name: "configured",
        instance: 77,
        slot: 0,
        chain: 1,
        deadline: Instant::now() + Duration::from_secs(10),
        stack: CallStack::default(),
        out_of_process: false,
        mono_ns: 0,
        limits: InstanceLimits::default(),
    }
}

/// One queued push's records, as a plane's tick queues them: its method, its callback, `fields`, its body.
fn queued_push(fields: &[(&str, &[u8])]) -> Reply {
    let mut recs = Reply::new();
    recs.put_text(tag::H_METHOD, "POST").unwrap();
    recs.put_text(plane::PUSH_URL, "https://callback.example/event")
        .unwrap();
    for (name, value) in fields {
        recs.put_pair(tag::PAIR, name, value).unwrap();
    }
    recs.put(plane::BODY, b"event").unwrap();
    recs
}

/// A queued push carrying its own `host` field, in any spelling, is REFUSED (never retried, never rewritten to the
/// callback's host and sent): the connector refuses it before the callback is judged, so nothing is dialled, and
/// counts it. The same push without it is judged at its callback (this fixture's judge then refuses every target).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_push_carrying_a_host_field_is_refused_before_its_callback_is_judged() {
    let (fetch, asked) = fetch_over_a_recording_judge();
    let sink = ConnectorPushSink::new(Arc::new(Arc::clone(&fetch).plane_fetch()));
    let who = plane_caller();
    for host in ["host", "Host", "HOST", " host"] {
        let recs = queued_push(&[
            ("content-type", b"application/json".as_slice()),
            (host, b"internal.example".as_slice()),
        ]);
        let delivered = sink.deliver(&who, recs.as_bytes()).await;
        assert!(
            matches!(delivered, Err(PortError::Refused { code: R_DENIED, .. })),
            "the push's own {host:?} field is a final refusal: {delivered:?}"
        );
    }
    assert_eq!(
        *asked.lock().expect("asked"),
        Vec::<String>::new(),
        "a push naming its own host reaches no judgement and dials nothing"
    );
    assert_eq!(
        fetch.connector.retargets_refused(),
        4,
        "each refused push is counted"
    );

    let plain = queued_push(&[("content-type", b"application/json".as_slice())]);
    assert!(sink.deliver(&who, plain.as_bytes()).await.is_err());
    assert_eq!(
        asked.lock().expect("asked").len(),
        1,
        "the same push without its host field is judged at its callback"
    );
}
