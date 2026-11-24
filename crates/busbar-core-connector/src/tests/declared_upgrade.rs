// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A DECLARED UPGRADE (ARCH-E12, BOUNDARY CC-43): core drives a message-framing upstream from what its
//! transport DECLARES (`D_MESSAGES`, `D_OWNED_HEAD`), never from a carrier number or a protocol's own words. The
//! stub transport here frames a protocol no engine source names (`x-proto`), on the plain HTTP carrier: whatever
//! core does differently for it, it does because of the declaration alone.

use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
use busbar_ports::transport::{
    ConnIn, EmitParts, TransportEvent, TransportOut, TransportPort, TransportSession,
};
use busbar_ports::PortError;

use super::{locate, NativeCarrier, NativeConnection, NativeDial, NativeHead};

/// A transport no session is begun on: these tests read core's own decisions before any framer call.
struct Declared;

fn refused() -> PortError {
    PortError::Refused {
        code: 0,
        text: Box::from("no session is begun in this test"),
        error: None,
    }
}

impl TransportPort for Declared {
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
        Err(refused())
    }
    fn ingest(
        &self,
        _: &mut TransportSession,
        _: &[u8],
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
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
        Err(refused())
    }
    fn timer(
        &self,
        _: &mut TransportSession,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn datagram(
        &self,
        _: &mut TransportSession,
        _: u32,
        _: bool,
        _: &[u8],
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn event(
        &self,
        _: &mut TransportSession,
        _: TransportEvent<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
}

/// The lines the `x-proto` transport declares it writes itself (`D_OWNED_HEAD`).
const OWNED: [&str; 3] = ["upgrade", "connection", "x-proto-key"];

/// A carrier of the plain HTTP number whose transport declares message framing and [`OWNED`].
fn declared() -> NativeCarrier {
    NativeCarrier {
        instance: Arc::from("x-proto"),
        port: Arc::new(Declared),
        carrier: busbar_ports::plane::core_carrier::HTTP,
        stall_ms: None,
        messages: true,
        owned_head: Arc::from(OWNED.map(Box::from)),
    }
}

/// A dial of a far end that is never answered: the decisions read here are made before any byte moves.
fn dial(carrier: NativeCarrier, listener: &TcpListener) -> NativeConnection {
    let addr = listener.local_addr().expect("its address");
    NativeConnection::dial(
        carrier,
        NativeDial {
            located: locate(&format!("http://{addr}/")).expect("a dialled scheme"),
            addr,
            also: Vec::new(),
            tls: None,
            anchors: None,
            open_timeout: Duration::from_secs(10),
            storage: ProcessAdmission::new(1).connection_storage(AdmissionClass::Data),
            tunnel: None,
        },
    )
    .expect("the connect begins")
}

/// The opening head a plane stated: the transport's own lines among the plane's.
fn opening() -> NativeHead {
    let line = |name: &str, value: &[u8]| (name.to_owned(), value.to_vec());
    NativeHead {
        method: b"GET".to_vec(),
        target: b"/session".to_vec(),
        fields: vec![
            line("Upgrade", b"x-proto"),
            line("Connection", b"Upgrade"),
            line("X-Proto-Key", b"chosen-by-the-plane"),
            line("x-proto-protocol", b"realtime"),
            line("x-plane-line", b"kept"),
        ],
        body_len: None,
        budget: None,
        sealed_in_clear: false,
    }
}

fn holds(records: &[u8], word: &[u8]) -> bool {
    records.windows(word.len()).any(|at| at == word)
}

/// The head core hands the transport carries none of the lines the transport declares it owns (in any case),
/// and every other line as the plane stated it. No protocol word decides this: only the declaration.
#[tokio::test(flavor = "current_thread")]
async fn a_declared_owned_line_never_reaches_the_framer_and_every_other_line_does() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a far end");
    let mut conn = dial(declared(), &listener);
    let mut head = opening();
    let records = conn
        .seal_and_encode(&mut head, None, true)
        .expect("the head encodes");
    let records = records.as_slice();
    for owned in ["Upgrade", "Connection", "X-Proto-Key"] {
        assert!(
            !holds(records, owned.as_bytes()),
            "`{owned}` is the transport's own line: core never sends a plane's"
        );
    }
    assert!(!holds(records, b"chosen-by-the-plane"));
    for kept in [
        &b"x-proto-protocol"[..],
        b"realtime",
        b"x-plane-line",
        b"kept",
    ] {
        assert!(
            holds(records, kept),
            "{}: not the transport's",
            String::from_utf8_lossy(kept)
        );
    }
}

/// A carrier whose transport declares no owned line and frames a byte stream: the same head goes whole.
#[tokio::test(flavor = "current_thread")]
async fn a_transport_that_declares_nothing_has_the_plane_head_whole() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a far end");
    let plain = NativeCarrier {
        messages: false,
        owned_head: Arc::from([]),
        ..declared()
    };
    let mut conn = dial(plain, &listener);
    let mut head = opening();
    let records = conn
        .seal_and_encode(&mut head, None, true)
        .expect("the head encodes");
    for line in ["Upgrade", "Connection", "X-Proto-Key", "x-plane-line"] {
        assert!(holds(records.as_slice(), line.as_bytes()), "{line}");
    }
}

/// A message-framing transport's connection is never kept for another exchange, whatever carrier number it
/// rides: the declaration, not the number, says so.
#[tokio::test(flavor = "current_thread")]
async fn a_message_framing_connection_is_never_reusable() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a far end");
    let mut conn = dial(declared(), &listener);
    // Isolate reuse from connection establishment using the existing scripted session.
    conn.phase = super::Phase::Open;
    conn.open_deadline = None;
    conn.framed_by(|_, _| {}).expect("an idle session");

    conn.carrier.messages = false;
    assert!(conn.reusable(), "the idle byte-stream control is reusable");

    conn.carrier.messages = true;
    assert!(conn.frames_messages(), "the declaration is what core reads");
    assert!(!conn.reusable());
}
