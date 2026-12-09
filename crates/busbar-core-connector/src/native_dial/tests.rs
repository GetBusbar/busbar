// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The native dial's pure parts: the scheme table, the head an answer is handed up as, and core's own reading
//! of an answer's status. The dial itself is proved end to end through the default distribution's linked http
//! image (`dist/default/tests/default_distribution_serves_from_min3_images.rs`).

use super::*;
use busbar_kernel::config_validate::schemes::SchemeRefused;
use busbar_plugin_sdk::records::{Records, U32Rec};
use busbar_ports::plane::core_carrier::{
    FRAMED_DUPLEX as CARRIER_FRAMED_DUPLEX, FRAMED_MESSAGES as CARRIER_FRAMED_MESSAGES,
    HTTP as CARRIER_HTTP,
};

#[test]
fn every_row_of_the_scheme_table_and_its_default_port() {
    let cases = [
        (
            "http://api.example/v1",
            "api.example:80",
            None,
            false,
            CARRIER_HTTP,
        ),
        (
            "https://api.example/v1",
            "api.example:443",
            Some("api.example"),
            true,
            CARRIER_HTTP,
        ),
        (
            "HTTPS://api.example:8443",
            "api.example:8443",
            Some("api.example"),
            true,
            CARRIER_HTTP,
        ),
        (
            "ws://rt.example/x",
            "rt.example:80",
            None,
            false,
            CARRIER_FRAMED_DUPLEX,
        ),
        (
            "wss://rt.example/x",
            "rt.example:443",
            Some("rt.example"),
            true,
            CARRIER_FRAMED_DUPLEX,
        ),
        (
            "http://127.0.0.1:9000?q",
            "127.0.0.1:9000",
            None,
            false,
            CARRIER_HTTP,
        ),
        (
            "https://[::1]:8443/p",
            "[::1]:8443",
            Some("::1"),
            true,
            CARRIER_HTTP,
        ),
        (
            "https://[::1]",
            "[::1]:443",
            Some("::1"),
            true,
            CARRIER_HTTP,
        ),
    ];
    for (target, authority, name, secure, carrier) in cases {
        let located = locate(target).unwrap_or_else(|why| panic!("{target}: {why}"));
        assert_eq!(located.authority.as_str(), authority, "{target}");
        assert_eq!(located.name(), name, "{target}");
        assert_eq!(located.secure, secure, "{target}");
        assert_eq!(located.carrier, carrier, "{target}");
    }
}

#[test]
fn framed_messages_keep_the_http_destination_and_require_a_compatible_scheme() {
    let target = "https://api.example:8443/a2a.v1.A2AService/GetTask";
    let default = locate(target).unwrap();
    let framed = locate_on(target, CARRIER_FRAMED_MESSAGES).unwrap();
    assert_eq!(default.carrier, CARRIER_HTTP);
    assert_eq!(framed.carrier, CARRIER_FRAMED_MESSAGES);
    assert_eq!(framed.authority, default.authority);
    assert_eq!(framed.name(), default.name());
    assert_eq!(framed.secure, default.secure);
    assert!(matches!(
        locate_on("wss://api.example:8443/", CARRIER_FRAMED_MESSAGES),
        Err(LocateRefused::Scheme(
            SchemeRefused::CarrierNotAllowed { .. }
        ))
    ));
}

#[test]
fn a_scheme_core_does_not_dial_and_a_malformed_authority_are_refused() {
    for target in [
        "sse://api.example",
        "grpc://api.example",
        "tcp://10.0.0.1:5432",
        "stdio://prog",
        "webrtc://x",
        "api.example/v1",
        "https://",
        "https://user:pw@api.example",
        "https://api.example:0",
        "https://api.example:70000",
        "https://[::1",
        "https://[::1]x",
    ] {
        assert!(locate(target).is_err(), "{target} must be refused");
    }
}

/// A host is at most a DNS name's 253 bytes (255 with a trailing dot and room for an IPv6
/// literal's brackets): the longest is located whole, with its port; one byte more names no host
/// any resolver can find, and is refused before anything is held for it.
#[test]
fn a_host_longer_than_any_dns_name_is_refused_and_the_longest_is_located_whole() {
    let label = "a".repeat(63);
    let longest = format!("{label}.{label}.{label}.{label}");
    assert_eq!(longest.len(), 255);
    let target = format!("https://{longest}:65535/v1");
    let located = locate(&target).unwrap_or_else(|why| panic!("{target}: {why}"));
    assert_eq!(located.authority.as_str(), format!("{longest}:65535"));
    assert_eq!(located.name(), Some(longest.as_str()));
    let over = format!("https://{longest}x/v1");
    assert!(locate(&over).is_err(), "a 256-byte host must be refused");
    let ipv6 = "https://[fe80:0000:0000:0000:0000:0000:0000:0001%25eth0]:8443/";
    assert_eq!(
        locate(ipv6).unwrap().authority.as_str(),
        "[fe80:0000:0000:0000:0000:0000:0000:0001%25eth0]:8443"
    );
}

/// The published host bound is 255 bytes: `locate` of a 255-byte host (with the largest port) is
/// located whole, a 256-byte host is refused with the host-length words, before anything is held.
#[test]
fn host_max_locates_255_bytes_and_refuses_256() {
    assert_eq!(HOST_MAX, 255);
    let label = "b".repeat(63);
    let at_bound = format!("{label}.{label}.{label}.{label}");
    assert_eq!(at_bound.len(), 255);
    let located = locate(&format!("https://{at_bound}:65535/"))
        .unwrap_or_else(|why| panic!("a 255-byte host is located: {why}"));
    assert_eq!(located.authority.as_str(), format!("{at_bound}:65535"));
    let past = format!("{at_bound}b");
    assert_eq!(past.len(), 256);
    assert_eq!(
        locate(&format!("https://{past}:65535/")).map(|_| ()),
        Err(LocateRefused::Target(
            "the destination's host is longer than any DNS name"
        )),
        "a 256-byte host is refused"
    );
}

/// The published authority bound is 261 bytes (a 255-byte host, `:` and a five-digit port): a
/// 255-byte host with port 65535 fills it exactly, a 256-byte host is refused before the buffer is
/// written, and written-out text of 261 bytes is held while 262 is not.
#[test]
fn authority_max_holds_a_255_byte_host_with_its_port() {
    assert_eq!(AUTHORITY_MAX, 261);
    let host = "c".repeat(255);
    let held = Authority::of(&host, 65_535).expect("a 255-byte host with its port is held");
    assert_eq!(held.len(), 261);
    assert_eq!(held.as_str(), format!("{host}:65535"));
    assert!(
        Authority::of(&"c".repeat(256), 1).is_none(),
        "a 256-byte host is refused"
    );
    let text = format!("{host}:65535");
    assert_eq!(
        Authority::of_text(&text).map(|a| a.len()),
        Some(261),
        "261 bytes of written-out authority are held"
    );
    assert!(
        Authority::of_text(&format!("{text}5")).is_none(),
        "262 bytes are not"
    );
}

fn records(write: impl FnOnce(&mut Fixed<'_>)) -> Vec<u8> {
    let mut bytes = vec![0_u8; 4096];
    let len = {
        let mut writer = Fixed::new(&mut bytes);
        write(&mut writer);
        writer.len()
    };
    bytes.truncate(len);
    bytes
}

#[test]
fn an_answer_head_is_one_field_block_with_its_status_and_no_hop_by_hop_field() {
    let head = records(|w| {
        w.put_pod(tag::H_STATUS, &U32Rec { value: 429, _r: 0 })
            .unwrap();
        w.put_pair(tag::PAIR, "content-type", b"application/json")
            .unwrap();
        w.put_pair(tag::PAIR, "Connection", b"keep-alive, x-private")
            .unwrap();
        w.put_pair(tag::PAIR, "x-private", b"hop").unwrap();
        w.put_pair(tag::PAIR, "transfer-encoding", b"chunked")
            .unwrap();
        w.put_pair(tag::PAIR, "content-length", b"17").unwrap();
        w.put_pair(tag::PAIR, "retry-after", b"7").unwrap();
    });
    let Inbound::Head {
        status,
        declared_len,
        block,
    } = head_of(&head, false).expect("a head")
    else {
        panic!("not a head");
    };
    assert_eq!(status, Some(429));
    assert_eq!(declared_len, Some(17));
    assert_eq!(
        block.as_slice(),
        b"content-type: application/json\r\ncontent-length: 17\r\nretry-after: 7\r\n"
    );
    assert_eq!(retry_after(block.as_slice()), Some(7));
    assert!(
        head_of(&head, true).is_err(),
        "a second head on one stream is refused"
    );
}

#[test]
fn core_reads_an_answer_status_by_the_table_the_old_transport_stated() {
    assert_eq!(class_of(200), WireStatusClass::Success);
    assert_eq!(class_of(404), WireStatusClass::CallerFault);
    assert_eq!(class_of(503), WireStatusClass::FarEndFault);
    assert_eq!(class_of(101), WireStatusClass::Other);
    assert_eq!(fault_of(200), None);
    assert_eq!(fault_of(400), Some(WireFault::Caller));
    assert_eq!(fault_of(401), Some(WireFault::Hard));
    assert_eq!(fault_of(403), Some(WireFault::Hard));
    assert_eq!(fault_of(408), Some(WireFault::Transient));
    assert_eq!(fault_of(429), Some(WireFault::RateLimit));
    assert_eq!(fault_of(499), Some(WireFault::Caller));
    assert_eq!(fault_of(500), Some(WireFault::Transient));
    assert_eq!(fault_of(599), Some(WireFault::Transient));
}

/// C31 (docs/security.md:288-290): a far end's redirect is a failure of that far end, so the walk never
/// relays it to the caller as the answer and never dials its target. Read as the caller's (no fault
/// stated), the answer and its `location` went to the plane as they came.
#[test]
fn a_redirect_is_the_far_ends_failure_never_the_callers() {
    for status in [300, 301, 302, 303, 304, 307, 308, 399] {
        assert_eq!(
            fault_of(status),
            Some(WireFault::Transient),
            "{status} is the far end's failure"
        );
        assert_eq!(
            class_of(status),
            WireStatusClass::Other,
            "{status} is no success, so it is never billed as one"
        );
    }
    assert_eq!(fault_of(200), None, "the bands around it are unchanged");
    assert_eq!(fault_of(400), Some(WireFault::Caller));
}

/// One stream's reader: every waiting piece taken into a buffer of `room` bytes, each with the kind the
/// stream states for it once it is taken.
fn taken(one: &mut Stream, room: usize) -> Vec<(Vec<u8>, bool, Option<bool>)> {
    let mut buf = vec![0_u8; room];
    let mut pieces = Vec::new();
    while let Some(piece) = take_from(one, &mut buf, false, None) {
        let piece = piece.expect("a piece");
        assert_eq!(piece.kind, PieceKind::Body);
        pieces.push((buf[..piece.len].to_vec(), piece.end, one.last_text));
    }
    pieces
}

#[test]
fn a_text_message_of_a_websocket_upstream_is_read_as_text_and_a_binary_one_as_binary() {
    let mut one = Stream::new(1);
    one.push_body(true, wire::MSG_TEXT | wire::MSG_FIN, b"hello");
    one.push_body(true, wire::MSG_BINARY | wire::MSG_FIN, &[0, 255]);
    assert_eq!(
        one.last_text, None,
        "nothing is stated before a piece is read"
    );
    assert_eq!(
        taken(&mut one, 64),
        [
            (b"hello".to_vec(), true, Some(true)),
            (vec![0, 255], true, Some(false)),
        ]
    );
}

#[test]
fn a_fragmented_text_message_keeps_its_kind_on_every_piece() {
    let mut one = Stream::new(1);
    // As the transport hands a long message up: the kind on every fragment, the end on the last.
    one.push_body(true, wire::MSG_TEXT, b"ab");
    one.push_body(true, wire::MSG_TEXT, b"cd");
    one.push_body(true, wire::MSG_TEXT | wire::MSG_FIN, b"e");
    // A fragment that states no kind belongs to the message that is open: it is never read as another kind.
    one.push_body(true, wire::MSG_TEXT, b"f");
    one.push_body(true, wire::MSG_FIN, b"g");
    // The next message is its own.
    one.push_body(true, wire::MSG_BINARY | wire::MSG_FIN, b"h");
    assert_eq!(
        taken(&mut one, 64),
        [
            (b"ab".to_vec(), false, Some(true)),
            (b"cd".to_vec(), false, Some(true)),
            (b"e".to_vec(), true, Some(true)),
            (b"f".to_vec(), false, Some(true)),
            (b"g".to_vec(), true, Some(true)),
            (b"h".to_vec(), true, Some(false)),
        ]
    );
}

#[test]
fn a_piece_read_in_parts_keeps_its_kind_and_ends_its_message_only_with_its_last_part() {
    let mut one = Stream::new(1);
    one.push_body(true, wire::MSG_TEXT | wire::MSG_FIN, b"abcde");
    assert_eq!(
        taken(&mut one, 2),
        [
            (b"ab".to_vec(), false, Some(true)),
            (b"cd".to_vec(), false, Some(true)),
            (b"e".to_vec(), true, Some(true)),
        ]
    );
}

#[test]
fn a_piece_that_states_no_kind_outside_a_message_is_not_read_as_text() {
    let mut one = Stream::new(1);
    one.push_body(true, wire::MSG_FIN, b"x");
    assert_eq!(taken(&mut one, 8), [(b"x".to_vec(), true, None)]);
}

#[test]
fn an_atomic_field_block_moves_to_the_host_with_body_reads_still_chunked() {
    let mut stream = Stream::new(1);
    let expected = b"x-label: sample\r\n".repeat(1100);
    for headers in [true, false] {
        let block = SecureVec::from(expected.clone());
        let address = block.as_slice().as_ptr();
        stream.inbox.push_back(if headers {
            Inbound::Head {
                status: Some(200),
                declared_len: None,
                block,
            }
        } else {
            Inbound::Trailers(block)
        });
        let mut body = [0; 16 * 1024];
        let mut fields = SecureVec::new();
        let piece = take_from(&mut stream, &mut body, false, Some(&mut fields))
            .unwrap()
            .unwrap();
        assert_eq!(piece.kind, PieceKind::Fields);
        assert_eq!(piece.len, expected.len());
        assert_eq!(fields.as_slice(), expected.as_slice());
        assert_eq!(fields.as_slice().as_ptr(), address);
    }
    stream.push_body(false, 0, b"sample");
    assert_eq!(taken(&mut stream, 3).len(), 2);
}

#[test]
fn a_byte_stream_states_no_kind_whatever_its_flags_say() {
    let mut one = Stream::new(1);
    one.push_body(false, 0, b"body");
    one.push_body(false, wire::MSG_TEXT, b"more");
    assert_eq!(
        taken(&mut one, 64),
        [
            (b"body".to_vec(), true, None),
            (b"more".to_vec(), true, None)
        ]
    );
}

#[test]
fn the_code_a_stream_was_reset_with_is_kept_for_its_reader() {
    for code in [1001_u32, 4000, 1006] {
        let mut one = Stream::new(1);
        one.push_body(true, wire::MSG_TEXT | wire::MSG_FIN, b"last");
        one.inbox.push_back(Inbound::Reset(code));
        let mut buf = [0_u8; 16];
        assert!(take_from(&mut one, &mut buf, false, None)
            .expect("the message")
            .is_ok());
        assert_eq!(one.close_code, None, "no code before the reset is read");
        assert!(take_from(&mut one, &mut buf, false, None)
            .expect("the reset")
            .is_err());
        assert_eq!(one.close_code, Some(code));
        assert!(one.over);
    }
    // An orderly end states no code.
    let mut one = Stream::new(1);
    one.inbox.push_back(Inbound::End);
    let piece = take_from(&mut one, &mut [0_u8; 4], false, None)
        .expect("the end")
        .expect("a piece");
    assert_eq!(piece.kind, PieceKind::Completion);
    assert_eq!(one.close_code, None);
}

/// THE NATIVE EXCHANGE (P095-32): what a message upstream's stream hands its reader. (The rest of the batch is in
/// `tests/native_conns_tests.rs` and, through the linked http image, `dist/default/tests/native_dial_answers.rs`.)
mod native_exchange {
    use super::*;

    /// A message upstream's EMPTY messages, binary and text, each the whole of its message, reach the reader as body
    /// pieces of their kind that end their message; none of them ends the exchange: it completes only on the
    /// stream's end, after every message before it.
    #[test]
    fn a_dialled_exchange_relays_empty_messages_and_completes_only_on_the_end_flag() {
        let mut one = Stream::new(1);
        one.push_body(true, wire::MSG_BINARY | wire::MSG_FIN, b"");
        one.push_body(true, wire::MSG_TEXT | wire::MSG_FIN, b"");
        one.push_body(true, wire::MSG_BINARY | wire::MSG_FIN, b"x");
        let mut buf = [0_u8; 64];
        let mut seen = Vec::new();
        while let Some(piece) = take_from(&mut one, &mut buf, false, None) {
            let piece = piece.expect("a piece");
            seen.push((
                piece.kind,
                buf[..piece.len].to_vec(),
                piece.end,
                one.last_text,
            ));
        }
        assert_eq!(
            seen,
            [
                (PieceKind::Body, Vec::new(), true, Some(false)),
                (PieceKind::Body, Vec::new(), true, Some(true)),
                (PieceKind::Body, b"x".to_vec(), true, Some(false)),
            ],
            "two empty messages and one byte, each a whole message of its kind"
        );
        assert!(!one.over, "no message, empty or not, ends the exchange");
        one.inbox.push_back(Inbound::End);
        let end = take_from(&mut one, &mut buf, false, None)
            .expect("the end")
            .expect("a piece");
        assert_eq!(
            (end.kind, end.len),
            (PieceKind::Completion, 0),
            "the exchange completes on the stream's end"
        );
        assert!(one.over);
        assert!(
            take_from(&mut one, &mut buf, false, None).is_none(),
            "nothing after it"
        );
    }
}

/// THE DIAL DRIVEN (P095-34): a real socket to a far end in a thread of the test, the connection's own
/// deadlines, its TLS end, and its clock, with a framer whose answers the test states (`TransportConn::lean`)
/// put in place of the session `begin` makes.
mod driven {
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::task::Waker;

    use busbar_contract::crypto::testing::rcgen;
    use busbar_ports::transport::{EmitParts, TransportEvent, TransportOut, TransportSession};
    use busbar_ports::PortError;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    use super::*;
    use crate::clock::reads;
    use crate::framed_stream::session::Call;
    use crate::outbound::records::{END_FLUSH, END_NO_BODY};

    /// How long any one step of these tests may take before it is a hang.
    const HANG: Duration = Duration::from_secs(10);

    /// How late a far end's TLS completes after its connect or tunnel, well inside a dial's one open bound.
    const LATE: Duration = Duration::from_secs(1);

    /// The request head the framer writes.
    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\n\r\n";

    /// A transport port whose session the test puts in place itself: it offers the protocols `offers` names
    /// per role (`[ROLE_SERVER, ROLE_CLIENT]`; none by default), adds no field, and is never asked to begin.
    #[derive(Default)]
    struct Stated {
        offers: [Vec<Box<str>>; 2],
    }

    fn refused() -> PortError {
        PortError::Refused {
            code: 0,
            text: Box::from("the test states the session itself"),
            error: None,
        }
    }

    impl TransportPort for Stated {
        fn alpn(&self, role: u32) -> &[Box<str>] {
            match role {
                wire::ROLE_SERVER => &self.offers[0],
                wire::ROLE_CLIENT => &self.offers[1],
                _ => &[],
            }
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
            wire::FB_CLIENT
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

    fn storage() -> StorageSource {
        use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
        ProcessAdmission::new(1).connection_storage(AdmissionClass::Data)
    }

    /// The dial of `target` at `addr` (the proxy's, with a tunnel).
    fn dial(
        target: &str,
        addr: SocketAddr,
        tls: Option<Arc<rustls::ClientConfig>>,
        open_timeout: Duration,
        tunnel: Option<Tunnel>,
    ) -> NativeConnection {
        dial_through(Stated::default(), target, addr, tls, open_timeout, tunnel)
    }

    /// [`dial`] through the transport `port`.
    fn dial_through(
        port: Stated,
        target: &str,
        addr: SocketAddr,
        tls: Option<Arc<rustls::ClientConfig>>,
        open_timeout: Duration,
        tunnel: Option<Tunnel>,
    ) -> NativeConnection {
        NativeConnection::dial(
            NativeCarrier {
                instance: Arc::from("stated"),
                port: Arc::new(port),
                carrier: busbar_ports::plane::core_carrier::HTTP,
                stall_ms: None,
                messages: false,
                owned_head: Arc::from([]),
            },
            NativeDial {
                located: locate(target).expect("a dialled scheme"),
                addr,
                also: Vec::new(),
                tls,
                anchors: None,
                open_timeout,
                storage: storage(),
                tunnel,
            },
        )
        .expect("the connect begins")
    }

    /// The test's framer in place of the session `begin` makes, its statement acted on as `begin_session`
    /// acts on `begin`'s.
    fn framed(conn: &mut NativeConnection, answer: crate::need::net::Framer) {
        conn.session = Some(TransportConn::lean(answer, false, Instant::now()));
        conn.apply_last().expect("the session's statement");
    }

    fn head() -> NativeHead {
        NativeHead {
            method: b"GET".to_vec(),
            target: b"/".to_vec(),
            fields: Vec::new(),
            body_len: None,
            budget: None,
            sealed_in_clear: false,
        }
    }

    /// A one-stream framer: a head opens stream 1 and is written as [`REQUEST`], the request's end is
    /// flushed, every byte the far end sends is the answer's body, and the far end's end of stream ends the
    /// answer (as a close-delimited HTTP/1.1 body ends: the framer cannot tell a cut from an end).
    fn answer_by_close(call: Call<'_>, sink: &mut dyn FnMut(TransportOut<'_>)) {
        match call {
            Call::Emit {
                stream: 0, piece, ..
            } if piece & wire::E_HEAD != 0 => {
                sink(TransportOut::StreamOpened(1));
                sink(TransportOut::WirePart {
                    stream: 1,
                    payload: false,
                    bytes: REQUEST,
                });
            }
            Call::Emit { stream, piece, .. } if piece & wire::E_END != 0 => {
                sink(TransportOut::WireEnd {
                    stream,
                    how: END_FLUSH,
                    arg: END_NO_BODY,
                });
            }
            Call::Ingest([]) => sink(TransportOut::StreamEnd(1)),
            Call::Ingest(bytes) => sink(TransportOut::StreamBody {
                stream: 1,
                flags: 0,
                bytes,
            }),
            Call::Emit { .. } | Call::Timer => {}
        }
    }

    /// Every call [`counting`] answered.
    static CROSSINGS: AtomicU64 = AtomicU64::new(0);

    /// [`answer_by_close`], each call counted in [`CROSSINGS`].
    fn counting(call: Call<'_>, sink: &mut dyn FnMut(TransportOut<'_>)) {
        CROSSINGS.fetch_add(1, Ordering::SeqCst);
        answer_by_close(call, sink);
    }

    /// How long after the head [`waking`] asks to be woken.
    const WAKE_AFTER: Duration = Duration::from_millis(300);

    /// Every `timer` [`waking`] was called with.
    static TIMERS: AtomicU64 = AtomicU64::new(0);

    /// [`answer_by_close`], except that the head also arms the framer's timer [`WAKE_AFTER`] on (WAKE_AT,
    /// stated on the host's `mono` as a framer reads it), and the timer resets stream 1.
    fn waking(call: Call<'_>, sink: &mut dyn FnMut(TransportOut<'_>)) {
        match call {
            Call::Emit {
                stream: 0, piece, ..
            } if piece & wire::E_HEAD != 0 => {
                answer_by_close(call, sink);
                let after = u64::try_from(WAKE_AFTER.as_nanos()).expect("nanoseconds");
                sink(TransportOut::WakeAt(
                    busbar_plugin_sdk::host_side::host_vt::vt::mono() + after,
                ));
            }
            Call::Timer => {
                TIMERS.fetch_add(1, Ordering::SeqCst);
                sink(TransportOut::StreamReset {
                    stream: 1,
                    code: 1,
                    not_processed: false,
                });
            }
            other => answer_by_close(other, sink),
        }
    }

    /// `drive` polled until it is ready, within [`HANG`].
    async fn until<T>(drive: impl FnMut(&mut Context<'_>) -> Poll<T>) -> T {
        tokio::time::timeout(HANG, std::future::poll_fn(drive))
            .await
            .expect("the connection answers, never waited on forever")
    }

    /// Every drive of a connection the test made, and the clock readings they took: in all, and the most
    /// any one drive took. The drives run on the test's one thread, where the readings are counted.
    #[derive(Debug, Default)]
    struct Drives {
        drives: u64,
        reads: u64,
        most: u64,
    }

    impl Drives {
        /// One poll of `drive`, its readings counted.
        fn one<T>(&mut self, drive: impl FnOnce() -> T) -> T {
            let _ = reads::take();
            let polled = drive();
            let read = reads::take();
            self.drives += 1;
            self.reads += read;
            self.most = self.most.max(read);
            polled
        }

        /// `drive` polled until it is ready, within [`HANG`], each poll counted.
        async fn until<T>(&mut self, mut drive: impl FnMut(&mut Context<'_>) -> Poll<T>) -> T {
            tokio::time::timeout(HANG, std::future::poll_fn(|cx| self.one(|| drive(cx))))
                .await
                .expect("the connection answers, never waited on forever")
        }
    }

    /// The far end's request head, read to its blank line and no further.
    fn read_head(from: &mut impl std::io::Read) -> Vec<u8> {
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            from.read_exact(&mut byte).expect("the request head");
            head.push(byte[0]);
        }
        head
    }

    /// A plaintext far end: it reads the request, then hands its socket to `then`.
    fn plain_far_end(
        then: impl FnOnce(std::net::TcpStream) + Send + 'static,
    ) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a far end");
        let addr = listener.local_addr().expect("its address");
        listener
            .set_nonblocking(true)
            .expect("poll the far-end listener");
        let far = std::thread::spawn(move || {
            let deadline = Instant::now() + HANG;
            let mut tcp = loop {
                match listener.accept() {
                    Ok((tcp, _)) => break tcp,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "the dial did not arrive");
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("the dial: {error}"),
                }
            };
            tcp.set_nonblocking(false)
                .expect("read the accepted socket");
            // Check exactly the expected head, leaving any body bytes for the callback.
            for (index, &expected) in REQUEST.iter().enumerate() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                assert!(
                    !remaining.is_zero(),
                    "the request head stalled at byte {index}"
                );
                tcp.set_read_timeout(Some(remaining))
                    .expect("bound the request head read");
                let mut byte = [0];
                tcp.read_exact(&mut byte).expect("the request head");
                assert_eq!(byte[0], expected, "request head byte {index}");
            }
            tcp.set_read_timeout(None)
                .expect("restore the callback's blocking read");
            then(tcp);
        });
        (addr, far)
    }

    /// Holds `tcp` open, silent, until the engine closes it.
    fn hold(mut tcp: std::net::TcpStream) {
        let mut rest = [0_u8; 256];
        while matches!(tcp.read(&mut rest), Ok(1..)) {}
    }

    /// A root and a `localhost` leaf it signed: what the far end serves and what the dial trusts.
    struct Pki {
        root: Vec<u8>,
        leaf: Vec<u8>,
        key: Vec<u8>,
    }

    fn pki() -> Pki {
        pki_for("localhost")
    }

    /// A root and a leaf it signed that names `host` alone.
    fn pki_for(host: &str) -> Pki {
        let root_key = rcgen::KeyPair::generate().expect("a root key");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("root params");
        params.distinguished_name.push(
            rcgen::DnType::CommonName,
            "native dial test root".to_owned(),
        );
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root = params.self_signed(&root_key).expect("the root");
        let issuer = rcgen::Issuer::from_params(&params, &root_key);
        let key = rcgen::KeyPair::generate().expect("a leaf key");
        let leaf = rcgen::CertificateParams::new(vec![host.to_owned()])
            .expect("leaf params")
            .signed_by(&key, &issuer)
            .expect("the leaf");
        Pki {
            root: root.der().to_vec(),
            leaf: leaf.der().to_vec(),
            key: key.serialize_der(),
        }
    }

    impl Pki {
        fn server(&self) -> Arc<rustls::ServerConfig> {
            let chain = vec![CertificateDer::from(self.leaf.clone())];
            let key = PrivateKeyDer::try_from(self.key.clone()).expect("the leaf's key");
            busbar_contract::crypto::tls::server_config(|builder| {
                builder.with_no_client_auth().with_single_cert(chain, key)
            })
            .expect("a server config")
        }

        fn client(&self) -> Arc<rustls::ClientConfig> {
            let trust = busbar_contract::transport::trust::EgressTrust {
                extra_anchors: vec![self.root.clone()],
                ..Default::default()
            };
            Arc::new(crate::tls::client::build_client_config(&trust).expect("a client config"))
        }
    }

    /// The TLS far end's last act after the body: its close_notify, or a bare end of the carrier.
    fn send_close_notify(tls: &mut rustls::ServerConnection, tcp: &mut std::net::TcpStream) {
        tls.send_close_notify();
        while tls.wants_write() {
            tls.write_tls(tcp).expect("the alert is written");
        }
        tcp.flush().expect("flushed");
    }

    /// The next piece of `stream`.
    async fn piece(
        conn: &mut NativeConnection,
        stream: u64,
        buf: &mut [u8],
    ) -> Result<Piece, NativeFailure> {
        until(|cx| conn.poll_read(cx, stream, buf)).await
    }

    /// The head sent on `conn`, opened and flushed; its stream.
    async fn sent(conn: &mut NativeConnection) -> u64 {
        let mut head = Some(head());
        until(|cx| conn.poll_send_head(cx, &mut head, false))
            .await
            .expect("the head goes")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_eof_requires_close_notify_and_fresh_retains_the_failure() {
        for clean in [true, false] {
            let pki = pki();
            let listener = TcpListener::bind("127.0.0.1:0").expect("a far end");
            let addr = listener.local_addr().expect("its address");
            let config = pki.server();
            let far = std::thread::spawn(move || {
                let (mut tcp, _) = listener.accept().expect("the dial");
                let mut tls = rustls::ServerConnection::new(config).expect("a session");
                {
                    let mut secure = rustls::Stream::new(&mut tls, &mut tcp);
                    assert_eq!(read_head(&mut secure), REQUEST);
                    secure.write_all(b"body").expect("the body");
                    secure.flush().expect("flushed");
                }
                if clean {
                    send_close_notify(&mut tls, &mut tcp);
                }
                // The carrier ends here, with or without the far end's close_notify before it.
            });
            let mut conn = dial(
                &format!("https://localhost:{}/", addr.port()),
                addr,
                Some(pki.client()),
                HANG,
                None,
            );
            until(|cx| conn.poll_flushed(cx))
                .await
                .expect("the handshake ends");
            framed(&mut conn, answer_by_close);
            let stream = sent(&mut conn).await;
            let mut buf = [0_u8; 64];
            let body = piece(&mut conn, stream, &mut buf)
                .await
                .expect("the body arrives");
            assert_eq!(
                (body.kind, &buf[..body.len]),
                (PieceKind::Body, &b"body"[..])
            );
            far.join().expect("the far end");
            let ended = piece(&mut conn, stream, &mut buf).await;
            if clean {
                let ended = ended.expect("an end the far end authenticated is the answer's end");
                assert_eq!(ended.kind, PieceKind::Completion);
                assert_eq!(conn.cause(), None);
            } else {
                let failure =
                    ended.expect_err("a carrier's end with no close_notify fails the exchange");
                assert_eq!(failure.cause.stage, stage::SECURITY, "{failure}");
                assert!(failure.cause.text.contains("close_notify"), "{failure}");
                assert!(!failure.cause.outbound, "the far end's, not a local fault");
                assert_eq!(
                    conn.cause(),
                    Some(&failure.cause),
                    "the connection keeps the failure"
                );
                assert_eq!(
                    piece(&mut conn, stream, &mut buf).await.map(|_| ()),
                    Err(failure),
                    "and answers it again"
                );
            }
            assert!(!conn.live(), "{clean}: the far end is gone");
            assert!(!conn.reusable(), "{clean}: the connection is never lent");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_close_notify_ignores_later_carrier_bytes_without_spinning() {
        let pki = pki();
        let listener = TcpListener::bind("127.0.0.1:0").expect("a far end");
        let addr = listener.local_addr().expect("its address");
        let config = pki.server();
        let (tail, trailing) = mpsc::channel::<()>();
        let (wrote, written) = mpsc::channel::<()>();
        let far = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("the dial");
            let mut tls = rustls::ServerConnection::new(config).expect("a session");
            {
                let mut secure = rustls::Stream::new(&mut tls, &mut tcp);
                assert_eq!(read_head(&mut secure), REQUEST);
                secure.write_all(b"body").expect("the body");
                secure.flush().expect("flushed");
            }
            send_close_notify(&mut tls, &mut tcp);
            trailing.recv().expect("the test asks for the tail");
            tcp.write_all(b"bytes after authenticated TLS close")
                .expect("the tail");
            wrote.send(()).expect("the test waits");
            hold(tcp);
        });
        let mut conn = dial(
            &format!("https://localhost:{}/", addr.port()),
            addr,
            Some(pki.client()),
            HANG,
            None,
        );
        until(|cx| conn.poll_flushed(cx))
            .await
            .expect("the handshake ends");
        framed(&mut conn, answer_by_close);
        let stream = sent(&mut conn).await;
        let mut buf = [0_u8; 64];
        let body = piece(&mut conn, stream, &mut buf)
            .await
            .expect("the body arrives");
        assert_eq!(&buf[..body.len], b"body");
        let ended = piece(&mut conn, stream, &mut buf)
            .await
            .expect("the close_notify is the far end's authenticated end");
        assert_eq!(ended.kind, PieceKind::Completion);
        assert!(!conn.live(), "the far end said it is done");
        tail.send(()).expect("the far end is waiting");
        written
            .recv_timeout(HANG)
            .expect("the tail is on the carrier");
        // The tail is on the socket: one drive of the connection, on a thread of its own so that a spin is a
        // timeout here and not a hung test, returns, and reads none of it as data.
        let (back, driven) = mpsc::channel();
        std::thread::spawn(move || {
            let ready = conn.poll_ready(&mut Context::from_waker(Waker::noop()), stream);
            let _ = back.send((ready, conn));
        });
        let (ready, mut conn) = driven
            .recv_timeout(HANG)
            .expect("one drive returns: the bytes after close_notify do not spin it");
        assert!(ready, "the connection's end is ready to be read");
        assert!(
            !conn.has_piece(stream),
            "no byte after the close_notify is data"
        );
        assert_eq!(conn.cause(), None, "the tail fails nothing");
        assert!(!conn.reusable());
        conn.reset(stream);
        drop(conn);
        far.join().expect("the far end");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_buffered_tls_finished_cannot_erase_an_expired_overall_bound() {
        const OPEN: Duration = Duration::from_secs(2);
        for late in [false, true] {
            let pki = pki();
            let listener = TcpListener::bind("127.0.0.1:0").expect("a far end");
            let addr = listener.local_addr().expect("its address");
            let config = pki.server();
            let (seen, observed) = mpsc::channel::<()>();
            let (release, released) = mpsc::channel::<()>();
            let (wrote, written) = mpsc::channel::<()>();
            let far = std::thread::spawn(move || {
                let (mut tcp, _) = listener.accept().expect("the dial");
                let mut tls = rustls::ServerConnection::new(config).expect("a session");
                let mut bytes = vec![0_u8; 4096];
                while !tls.wants_write() {
                    let n = tcp.read(&mut bytes).expect("the client's hello");
                    assert!(n > 0, "the client closed before its hello");
                    let mut received = &bytes[..n];
                    while !received.is_empty() {
                        tls.read_tls(&mut received).expect("read");
                        tls.process_new_packets().expect("the hello");
                    }
                }
                assert_eq!(
                    tls.protocol_version(),
                    Some(rustls::ProtocolVersion::TLSv1_3),
                    "the server's first flight carries its Finished"
                );
                let mut flight = Vec::new();
                while tls.wants_write() {
                    tls.write_tls(&mut flight).expect("the flight");
                }
                seen.send(()).expect("the test waits");
                released.recv().expect("the test releases the flight");
                tcp.write_all(&flight).expect("the flight is written");
                wrote.send(()).expect("the test waits");
                hold(tcp);
            });
            let start = Instant::now();
            let mut conn = dial(
                &format!("https://localhost:{}/", addr.port()),
                addr,
                Some(pki.client()),
                OPEN,
                None,
            );
            // Driven until the far end holds the hello and its answer is made, but not sent.
            let noop = &mut Context::from_waker(Waker::noop());
            loop {
                assert!(
                    conn.poll_flushed(noop).is_pending(),
                    "the server's flight is still held"
                );
                if observed.recv_timeout(Duration::from_millis(5)).is_ok() {
                    break;
                }
                assert!(
                    start.elapsed() < HANG,
                    "the hello never reached the far end"
                );
            }
            release.send(()).expect("the far end waits");
            written
                .recv_timeout(HANG)
                .expect("the flight is on the socket");
            if late {
                tokio::time::sleep_until(tokio::time::Instant::from_std(
                    start + OPEN + Duration::from_millis(100),
                ))
                .await;
            }
            let answered = until(|cx| conn.poll_flushed(cx)).await;
            if late {
                let failure = answered.expect_err("the flight read after the bound opens nothing");
                assert_eq!(failure.cause.stage, stage::DEADLINE, "{failure}");
                assert_eq!(conn.cause().map(|cause| cause.stage), Some(stage::DEADLINE));
                assert_ne!(
                    conn.phase,
                    Phase::Open,
                    "the handshake's end did not open it"
                );
            } else {
                answered.expect("the flight inside the bound opens the connection");
                assert_eq!(conn.phase, Phase::Open);
                assert_eq!(conn.cause(), None);
                assert!(
                    conn.open_deadline.is_none(),
                    "cleared at the finished handshake"
                );
            }
            assert!(
                conn.session.is_none(),
                "no framing before the handshake ends"
            );
            drop(conn);
            far.join().expect("the far end");
        }
    }

    /// The operator's plaintext proxy on `proxy`: the dial's CONNECT goes there, to `target`.
    fn tunnel(proxy: SocketAddr, target: SocketAddr) -> Tunnel {
        Tunnel::to_address(
            Arc::new(crate::proxy_route::ProxyHop::new(
                proxy.ip().to_string(),
                proxy.port(),
                None,
            )),
            target,
            None,
        )
    }

    /// A target nothing may reach: listening, never accepted from.
    fn untouched() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a target");
        listener.set_nonblocking(true).expect("non-blocking");
        let addr = listener.local_addr().expect("its address");
        (listener, addr)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_after_connect_keeps_the_remaining_long_overall_budget() {
        const OPEN: Duration = Duration::from_secs(4);
        let pki = pki();
        let listener = TcpListener::bind("127.0.0.1:0").expect("the proxy");
        let proxy = listener.local_addr().expect("its address");
        let (_target_listener, target) = untouched();
        let config = pki.server();
        let far = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("the dial");
            let connect = read_head(&mut tcp);
            assert!(
                connect.starts_with(b"CONNECT "),
                "the tunnel is asked first"
            );
            tcp.write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                .expect("the tunnel");
            // The target's TLS completes late, but well inside the dial's one open bound.
            std::thread::sleep(LATE);
            let mut tls = rustls::ServerConnection::new(config).expect("a session");
            {
                let mut secure = rustls::Stream::new(&mut tls, &mut tcp);
                assert_eq!(read_head(&mut secure), REQUEST);
                secure.write_all(b"after-connect").expect("the body");
                secure.flush().expect("flushed");
            }
            send_close_notify(&mut tls, &mut tcp);
        });
        let start = Instant::now();
        let mut conn = dial(
            &format!("https://localhost:{}/", target.port()),
            proxy,
            Some(pki.client()),
            OPEN,
            Some(tunnel(proxy, target)),
        );
        assert!(
            conn.open_deadline.is_some(),
            "the open deadline is armed at the dial"
        );
        let noop = &mut Context::from_waker(Waker::noop());
        while conn.phase != Phase::Handshaking {
            assert!(
                conn.poll_flushed(noop).is_pending(),
                "nothing opens before the tunnel"
            );
            assert!(
                start.elapsed() < LATE,
                "the proxy answered the CONNECT at once"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            conn.open_deadline.is_some(),
            "the open tunnel does not clear the dial's one bound"
        );
        until(|cx| conn.poll_flushed(cx))
            .await
            .expect("TLS finished late keeps the remaining budget");
        assert!(start.elapsed() >= LATE, "the target's TLS was late");
        assert!(
            conn.open_deadline.is_none(),
            "cleared at the finished handshake"
        );
        framed(&mut conn, answer_by_close);
        let stream = sent(&mut conn).await;
        let mut buf = [0_u8; 64];
        let body = piece(&mut conn, stream, &mut buf)
            .await
            .expect("the body arrives");
        assert_eq!(&buf[..body.len], b"after-connect");
        let ended = piece(&mut conn, stream, &mut buf)
            .await
            .expect("the answer ends");
        assert_eq!(ended.kind, PieceKind::Completion);
        assert_eq!(conn.cause(), None);
        far.join().expect("the far end");
    }

    /// The proxy's answer that opens the tunnel is the last thing the far end sends until it hears
    /// the target's ClientHello: the drive that reads that answer writes the ClientHello itself, for
    /// no later readiness will come to wake another drive.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_drive_that_opens_the_tunnel_writes_the_client_hello() {
        let pki = pki();
        let listener = TcpListener::bind("127.0.0.1:0").expect("the proxy");
        let proxy = listener.local_addr().expect("its address");
        let (_target_listener, target) = untouched();
        let config = pki.server();
        let far = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("the dial");
            tcp.set_read_timeout(Some(Duration::from_secs(5)))
                .expect("a read bound");
            let connect = read_head(&mut tcp);
            assert!(
                connect.starts_with(b"CONNECT "),
                "the tunnel is asked first"
            );
            tcp.write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                .expect("the tunnel");
            let mut tls = rustls::ServerConnection::new(config).expect("a session");
            tls.complete_io(&mut tcp)
                .expect("the dial's ClientHello arrives with nothing more sent to it")
        });
        let start = Instant::now();
        let mut conn = dial(
            &format!("https://localhost:{}/", target.port()),
            proxy,
            Some(pki.client()),
            Duration::from_secs(4),
            Some(tunnel(proxy, target)),
        );
        let noop = &mut Context::from_waker(Waker::noop());
        while conn.phase != Phase::Handshaking {
            assert!(
                conn.poll_flushed(noop).is_pending(),
                "nothing opens before the tunnel"
            );
            assert!(
                start.elapsed() < Duration::from_secs(2),
                "the proxy answered the CONNECT at once"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            conn.out.is_empty(),
            "the ClientHello queued when the tunnel opened went to the socket in that same drive \
             ({} bytes left queued)",
            conn.out.len()
        );
        until(|cx| conn.poll_flushed(cx))
            .await
            .expect("the target's handshake ends inside the tunnel");
        assert_eq!(conn.cause(), None);
        far.join().expect("the far end");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unanswered_connect_still_has_its_own_bound() {
        const OPEN: Duration = Duration::from_secs(1);
        let pki = pki();
        let listener = TcpListener::bind("127.0.0.1:0").expect("the proxy");
        let proxy = listener.local_addr().expect("its address");
        let (target_listener, target) = untouched();
        let far = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("the dial");
            let connect = read_head(&mut tcp);
            assert!(connect.starts_with(b"CONNECT "), "the tunnel is asked");
            // Never answered.
            hold(tcp);
        });
        let start = Instant::now();
        let mut conn = dial(
            &format!("https://localhost:{}/", target.port()),
            proxy,
            Some(pki.client()),
            OPEN,
            Some(tunnel(proxy, target)),
        );
        let failure = until(|cx| conn.poll_flushed(cx))
            .await
            .expect_err("an unanswered CONNECT fails the dial");
        assert!(start.elapsed() >= OPEN, "not before the open deadline");
        assert_eq!(failure.cause.stage, stage::PROXY, "{failure}");
        assert!(failure.cause.text.contains("open deadline"), "{failure}");
        assert_eq!(conn.cause().map(|cause| cause.stage), Some(stage::PROXY));
        assert!(conn.session.is_none(), "no framing began");
        assert!(
            target_listener.accept().is_err(),
            "nothing reached the target"
        );
        drop(conn);
        far.join().expect("the far end");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_buffered_connect_reply_cannot_erase_an_expired_stage_bound() {
        const OPEN: Duration = Duration::from_secs(1);
        let pki = pki();
        let listener = TcpListener::bind("127.0.0.1:0").expect("the proxy");
        let proxy = listener.local_addr().expect("its address");
        let (target_listener, target) = untouched();
        let (seen, observed) = mpsc::channel::<()>();
        let (release, released) = mpsc::channel::<()>();
        let (wrote, written) = mpsc::channel::<()>();
        let far = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("the dial");
            let connect = read_head(&mut tcp);
            assert!(connect.starts_with(b"CONNECT "), "the tunnel is asked");
            seen.send(()).expect("the test waits");
            released.recv().expect("the test releases the answer");
            tcp.write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                .expect("the tunnel's answer");
            wrote.send(()).expect("the test waits");
            hold(tcp);
        });
        let start = Instant::now();
        let mut conn = dial(
            &format!("https://localhost:{}/", target.port()),
            proxy,
            Some(pki.client()),
            OPEN,
            Some(tunnel(proxy, target)),
        );
        let noop = &mut Context::from_waker(Waker::noop());
        loop {
            assert!(
                conn.poll_flushed(noop).is_pending(),
                "the proxy's 200 is still held"
            );
            if observed.recv_timeout(Duration::from_millis(5)).is_ok() {
                break;
            }
            assert!(
                start.elapsed() < OPEN,
                "the CONNECT reached the proxy at once"
            );
        }
        release.send(()).expect("the proxy waits");
        written
            .recv_timeout(HANG)
            .expect("the 200 is on the socket");
        tokio::time::sleep_until(tokio::time::Instant::from_std(
            start + OPEN + Duration::from_millis(100),
        ))
        .await;
        let failure = until(|cx| conn.poll_flushed(cx))
            .await
            .expect_err("a 200 read after the bound opens no tunnel");
        assert_eq!(failure.cause.stage, stage::PROXY, "{failure}");
        assert!(failure.cause.text.contains("open deadline"), "{failure}");
        assert_ne!(
            conn.phase,
            Phase::Handshaking,
            "the buffered 200 moved nothing"
        );
        assert!(conn.session.is_none(), "no framing began");
        assert!(
            target_listener.accept().is_err(),
            "nothing reached the target"
        );
        drop(conn);
        far.join().expect("the far end");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn drive_reads_clock_once() {
        let (addr, far) = plain_far_end(|mut tcp| {
            tcp.write_all(b"first").expect("the answer");
            hold(tcp);
        });
        let _ = reads::take();
        let mut conn = dial(&format!("http://{addr}/"), addr, None, HANG, None);
        assert_eq!(reads::take(), 1, "the dial is one operation: one reading");
        let mut drives = Drives::default();
        drives
            .until(|cx| conn.poll_flushed(cx))
            .await
            .expect("the connect lands");
        assert!(
            drives.reads > 0,
            "the race was read against the clock: {drives:?}"
        );
        framed(&mut conn, answer_by_close);
        let mut head = Some(head());
        let stream = drives
            .until(|cx| conn.poll_send_head(cx, &mut head, false))
            .await
            .expect("the head goes");
        let mut buf = [0_u8; 64];
        let body = drives
            .until(|cx| conn.poll_read(cx, stream, &mut buf))
            .await
            .expect("the answer arrives");
        assert_eq!(&buf[..body.len], b"first");
        assert!(drives.drives > 2, "the exchange was driven: {drives:?}");
        assert_eq!(
            drives.most, 1,
            "every drive of the exchange read the clock at most once: {drives:?}"
        );
        let calm = drives.one(|| conn.poll_ready(&mut Context::from_waker(Waker::noop()), stream));
        assert!(!calm, "nothing more has arrived");
        conn.reset(stream);
        drop(conn);
        far.join().expect("the far end");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn every_crossing_of_one_operation_states_one_reading_and_a_later_operation_a_later_one()
    {
        let (addr, far) = plain_far_end(|mut tcp| {
            tcp.write_all(b"answer").expect("the answer");
            hold(tcp);
        });
        let mut conn = dial(&format!("http://{addr}/"), addr, None, HANG, None);
        until(|cx| conn.poll_flushed(cx))
            .await
            .expect("the connect lands");
        framed(&mut conn, counting);
        let noop = &mut Context::from_waker(Waker::noop());
        let mut head = Some(head());
        let crossed = CROSSINGS.load(Ordering::SeqCst);
        let _ = reads::take();
        let Poll::Ready(Ok(stream)) = conn.poll_send_head(noop, &mut head, false) else {
            panic!("an open connection sends its head in one drive");
        };
        let read = reads::take();
        let crossed = CROSSINGS.load(Ordering::SeqCst) - crossed;
        assert!(
            crossed >= 2,
            "the head and its end crossed in the one drive: {crossed}"
        );
        assert_eq!(read, 1, "{crossed} crossings of one drive, one reading");
        let first = conn.session.as_ref().expect("the session").stated_now();
        std::thread::sleep(Duration::from_millis(2));
        let mut drives = Drives::default();
        let mut buf = [0_u8; 64];
        let body = drives
            .until(|cx| conn.poll_read(cx, stream, &mut buf))
            .await
            .expect("the answer arrives");
        assert_eq!(&buf[..body.len], b"answer");
        assert_eq!(drives.most, 1, "each later drive, one reading: {drives:?}");
        let later = conn.session.as_ref().expect("the session").stated_now();
        assert!(
            later > first,
            "the later operation (the ingest) states a later reading than the first"
        );
        conn.reset(stream);
        drop(conn);
        far.join().expect("the far end");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deadline_armed_mid_drive_still_fires() {
        let (addr, far) = plain_far_end(hold);
        let mut conn = dial(&format!("http://{addr}/"), addr, None, HANG, None);
        until(|cx| conn.poll_flushed(cx))
            .await
            .expect("the connect lands");
        framed(&mut conn, waking);
        let timers = TIMERS.load(Ordering::SeqCst);
        let start = Instant::now();
        // The framer's timer is armed inside the drive that sends the head.
        let stream = sent(&mut conn).await;
        assert!(conn.wake.is_some(), "the drive armed the framer's timer");
        let mut buf = [0_u8; 64];
        let fired = piece(&mut conn, stream, &mut buf)
            .await
            .expect_err("the timer fires and the framer resets the stream");
        let took = start.elapsed();
        assert!(fired.cause.text.contains("reset"), "{fired}");
        assert!(took >= WAKE_AFTER, "not before its time: {took:?}");
        assert!(took < HANG / 2, "at its time, not never: {took:?}");
        assert!(
            TIMERS.load(Ordering::SeqCst) > timers,
            "the timer reached the framer as `timer`"
        );
        conn.reset(stream);
        drop(conn);
        far.join().expect("the far end");
    }

    /// What [`cutting`] writes for core's E_RESET of stream 1: the far end's sign that the stream was reset.
    const RESET: &[u8] = b"RST_STREAM 1";

    /// [`answer_by_close`], except that core's E_RESET of stream 1 is written as [`RESET`] (connection
    /// bytes, as a multiplexing framer writes a stream's reset).
    fn cutting(call: Call<'_>, sink: &mut dyn FnMut(TransportOut<'_>)) {
        match call {
            Call::Emit {
                stream: 1, piece, ..
            } if piece & wire::E_RESET != 0 => sink(TransportOut::WirePart {
                stream: 0,
                payload: false,
                bytes: RESET,
            }),
            other => answer_by_close(other, sink),
        }
    }

    /// B8-CUT (e2e_open_body_hmac::marked_caller_message_resets_without_a_terminator_or_end_stream): an
    /// open request body cut on a shared connection (the plane's UP_CUT: `close_messages` ->
    /// `cut_attempt` -> the connector's close -> `Exchange::release` -> `Shared::leave(stream, true,
    /// true)`) is the last stream on it, so no other exchange drives the connection after it. The reset
    /// its framer answered still reaches the far end there and then: left in the socket queue it is never
    /// sent, and the far end waits on a stream core has let go.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cut_open_body_that_leaves_a_shared_connection_last_reaches_the_far_end() {
        let (told, heard) = mpsc::channel();
        let (addr, far) = plain_far_end(move |mut tcp| {
            tcp.set_read_timeout(Some(HANG))
                .expect("bound the far end's read");
            let mut reset = vec![0_u8; RESET.len()];
            let read = tcp.read_exact(&mut reset).map(|()| reset);
            told.send(read.ok()).expect("the test hears the far end");
            hold(tcp);
        });
        let mut conn = dial(&format!("http://{addr}/"), addr, None, HANG, None);
        until(|cx| conn.poll_flushed(cx))
            .await
            .expect("the connect lands");
        framed(&mut conn, cutting);
        // An open body: the head goes and its body follows; the body is never ended.
        let mut head = Some(head());
        let stream = until(|cx| conn.poll_send_head(cx, &mut head, true))
            .await
            .expect("the head goes");
        until(|cx| conn.poll_flushed(cx))
            .await
            .expect("the head is on the socket");
        let shared = crate::conns::native_conns::shared::Shared::new(conn);
        shared.leave(stream, true, true);
        let read = heard
            .recv_timeout(HANG + Duration::from_secs(1))
            .expect("the far end read");
        assert_eq!(
            read.as_deref(),
            Some(RESET),
            "the cut stream's reset reached the far end with no other exchange left to drive the connection"
        );
        drop(shared);
        far.join().expect("the far end");
    }

    /// The head of a 204 with no field left: H_STATUS only.
    fn no_content_head() -> &'static [u8] {
        static HEAD: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        HEAD.get_or_init(|| {
            records(|w| {
                w.put_pod(tag::H_STATUS, &U32Rec { value: 204, _r: 0 })
                    .expect("the status record");
            })
        })
    }

    /// [`answer_by_close`], except that the far end's first bytes are a whole answer that also ends the
    /// session, as the http image answers a `204` that says `connection: close`: STREAM_HEAD under
    /// SH_END_STREAM, NO_NEW_STREAMS, then CLOSE, in one answer. Nothing may be called on the session after it.
    fn closing_after_its_answer(call: Call<'_>, sink: &mut dyn FnMut(TransportOut<'_>)) {
        match call {
            Call::Ingest(bytes) if !bytes.is_empty() => {
                sink(TransportOut::StreamHead {
                    stream: 1,
                    end_stream: true,
                    head: Records::new(no_content_head()),
                });
                sink(TransportOut::NoNewStreams);
                sink(TransportOut::Close { abort: false });
            }
            other => answer_by_close(other, sink),
        }
    }

    /// P095-32 (A:95, the product fault under it): a session that ends with its answer (CLOSE) is called no
    /// more, so the far end's end of the connection, read after it, is not handed to it: the answer the CLOSE
    /// came with is read whole (its one empty Fields piece with the status, then its completion), never failed
    /// as a call on a session that is over.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_answer_whose_session_closes_with_it_is_read_whole_past_the_far_ends_close() {
        let (addr, far) = plain_far_end(|mut tcp| {
            tcp.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .expect("the answer");
            tcp.flush().expect("flushed");
            // The far end closes at once: its end follows the answer on the carrier.
        });
        let mut conn = dial(&format!("http://{addr}/"), addr, None, HANG, None);
        until(|cx| conn.poll_flushed(cx))
            .await
            .expect("the connect lands");
        framed(&mut conn, closing_after_its_answer);
        let stream = sent(&mut conn).await;
        // The answer and the far end's end are both on the carrier before the first read.
        far.join().expect("the far end");
        let mut buf = [0_u8; 64];
        let head = piece(&mut conn, stream, &mut buf)
            .await
            .expect("the head the session closed with is read");
        assert_eq!(
            (head.kind, head.status_code, head.len),
            (PieceKind::Fields, Some(204), 0),
            "one empty Fields piece with its status"
        );
        let end = piece(&mut conn, stream, &mut buf)
            .await
            .expect("the answer completes");
        assert_eq!(end.kind, PieceKind::Completion);
        assert_eq!(conn.cause(), None, "nothing failed");
        assert!(!conn.live(), "a closed session carries no other exchange");
        assert!(!conn.reusable(), "and is never lent");
    }

    /// The usage message [`closing_with_a_code`]'s far end sends before its close.
    const USAGE: &[u8] = b"usage";

    /// [`answer_by_close`] on a message wire, except that the far end's first bytes are its last message
    /// ([`USAGE`]) and its close frame, whose code they spell: 1000 ends the stream, any other code resets it,
    /// and the session is over with it (CLOSE), so it takes no message after it.
    fn closing_with_a_code(call: Call<'_>, sink: &mut dyn FnMut(TransportOut<'_>)) {
        match call {
            Call::Ingest(bytes) if !bytes.is_empty() => {
                let text = std::str::from_utf8(bytes).expect("a code in digits");
                let code: u32 = text.parse().expect("a close code");
                sink(TransportOut::StreamBody {
                    stream: 1,
                    flags: wire::MSG_TEXT | wire::MSG_FIN,
                    bytes: USAGE,
                });
                sink(if code == 1000 {
                    TransportOut::StreamEnd(1)
                } else {
                    TransportOut::StreamReset {
                        stream: 1,
                        code,
                        not_processed: false,
                    }
                });
                sink(TransportOut::Close { abort: false });
            }
            other => answer_by_close(other, sink),
        }
    }

    /// A message core sends after the far end's end.
    const LATE_BYTES: &[u8] = b"late";

    /// [`closing_with_a_code`], as a message transport that answers the far end's close with its own close frame,
    /// and writes the messages core sends.
    fn answering_the_close(call: Call<'_>, sink: &mut dyn FnMut(TransportOut<'_>)) {
        match call {
            Call::Emit { stream, piece, .. } if piece & wire::E_BODY != 0 => {
                sink(TransportOut::WirePart {
                    stream,
                    payload: true,
                    bytes: LATE_BYTES,
                });
            }
            Call::Ingest(bytes) if !bytes.is_empty() => {
                sink(TransportOut::WirePart {
                    stream: 0,
                    payload: false,
                    bytes: b"close",
                });
                closing_with_a_code(call, sink);
            }
            other => closing_with_a_code(other, sink),
        }
    }

    /// A message transport whose far end ends its stream with its first bytes and closes nothing.
    fn ending_and_not_closing(call: Call<'_>, sink: &mut dyn FnMut(TransportOut<'_>)) {
        match call {
            Call::Ingest([]) => {}
            Call::Ingest(_) => sink(TransportOut::StreamEnd(1)),
            other => answering_the_close(other, sink),
        }
    }

    /// A message connection to the far end at `addr`, framed by `framer`, its opening sent; its stream.
    async fn message_session(
        addr: SocketAddr,
        framer: crate::need::net::Framer,
    ) -> (NativeConnection, u64) {
        let mut conn = dial(&format!("http://{addr}/"), addr, None, HANG, None);
        until(|cx| conn.poll_flushed(cx))
            .await
            .expect("the connect lands");
        conn.carrier.messages = true;
        framed(&mut conn, framer);
        let mut head = Some(head());
        let stream = until(|cx| conn.poll_send_head(cx, &mut head, true))
            .await
            .expect("the head goes");
        (conn, stream)
    }

    /// Drives `conn` until what the far end sent on `stream` waits for its reader.
    async fn in_hand(conn: &mut NativeConnection, stream: u64) {
        until(|cx| {
            conn.drive();
            conn.progress(cx).expect("the far end's last bytes");
            if conn.has_piece(stream) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }

    /// The reader is handed the far end's last message ([`USAGE`]), then its close with `code`.
    async fn last_words(conn: &mut NativeConnection, stream: u64, code: u32) {
        let mut buf = [0_u8; 64];
        let usage = piece(conn, stream, &mut buf)
            .await
            .expect("the far end's last message");
        assert_eq!(
            (usage.kind, &buf[..usage.len]),
            (PieceKind::Body, USAGE),
            "{code}: the message before the close is read"
        );
        let close = piece(conn, stream, &mut buf).await;
        if code == 1000 {
            let end = close.expect("an orderly end");
            assert_eq!(end.kind, PieceKind::Completion);
        } else {
            assert!(close.is_err(), "{code}: the stream was reset");
            assert_eq!(conn.close_code(stream), Some(code), "with its own code");
        }
    }

    /// C-45: a message sent once the far end's close is in hand is taken and goes nowhere. It never fails the
    /// connection, which would lose what the far end sent before its close (its last usage) and the code it
    /// closed with: the reader is handed the message, then the close itself.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_message_sent_after_the_far_ends_close_loses_neither_its_last_message_nor_its_code() {
        for code in [1000_u32, 1008, 4000] {
            let (addr, far) = plain_far_end(move |mut tcp| {
                tcp.write_all(code.to_string().as_bytes())
                    .expect("the last message and the close");
                tcp.flush().expect("flushed");
            });
            let (mut conn, stream) = message_session(addr, closing_with_a_code).await;
            // The far end's close is read by a drive before the send's own.
            in_hand(&mut conn, stream).await;
            far.join().expect("the far end");

            let flags = wire::MSG_TEXT | wire::MSG_FIN;
            let taken = until(|cx| conn.poll_send_message(cx, stream, LATE_BYTES, flags)).await;
            assert_eq!(
                taken.ok(),
                Some(LATE_BYTES.len()),
                "{code}: the late message is taken"
            );
            last_words(&mut conn, stream, code).await;
        }

        // A far end that ended its stream and did not close takes messages still: none is dropped.
        let (addr, far) = plain_far_end(|mut tcp| {
            tcp.write_all(b"end").expect("the stream's end");
            tcp.set_read_timeout(Some(HANG)).expect("a bounded read");
            let mut late = [0_u8; LATE_BYTES.len()];
            tcp.read_exact(&mut late).expect("the late message");
            assert_eq!(late, LATE_BYTES);
        });
        let (mut conn, stream) = message_session(addr, ending_and_not_closing).await;
        in_hand(&mut conn, stream).await;
        let flags = wire::MSG_TEXT | wire::MSG_FIN;
        let taken = until(|cx| conn.poll_send_message(cx, stream, LATE_BYTES, flags)).await;
        assert_eq!(taken.ok(), Some(LATE_BYTES.len()));
        until(|cx| conn.poll_flushed(cx)).await.expect("it is sent");
        far.join().expect("the far end read it");
    }

    /// The bytes of a long answer's messages, in an order a lost or moved piece breaks: more than two reads of
    /// the socket ([`READ_CHUNK`]).
    fn long_answer() -> Vec<u8> {
        (b'a'..=b'w').cycle().take(2 * READ_CHUNK + 7_000).collect()
    }

    /// What a message transport frames of `bytes`: a leading `?` is a ping it answers with a pong, what follows is
    /// a message, and `#` with a code after it is the close, answered with its own close frame.
    fn frame_messages(bytes: &[u8], sink: &mut dyn FnMut(TransportOut<'_>)) {
        let mut reply = |bytes: &[u8]| {
            sink(TransportOut::WirePart {
                stream: 0,
                payload: false,
                bytes,
            });
        };
        let bytes = match bytes.strip_prefix(b"?") {
            Some(rest) => {
                reply(b"pong");
                rest
            }
            None => bytes,
        };
        let close = bytes.iter().position(|byte| *byte == b'#');
        if close.is_some() {
            reply(b"close");
        }
        let message = &bytes[..close.unwrap_or(bytes.len())];
        if !message.is_empty() {
            sink(TransportOut::StreamBody {
                stream: 1,
                flags: wire::MSG_TEXT | wire::MSG_FIN,
                bytes: message,
            });
        }
        if let Some(close) = close {
            let code = std::str::from_utf8(&bytes[close + 1..]).expect("a code in digits");
            sink(match code.parse().expect("a close code") {
                1000 => TransportOut::StreamEnd(1),
                code => TransportOut::StreamReset {
                    stream: 1,
                    code,
                    not_processed: false,
                },
            });
            sink(TransportOut::Close { abort: false });
        }
    }

    /// A message transport that frames all it is handed at once ([`frame_messages`]).
    fn framing_at_once(call: Call<'_>, sink: &mut dyn FnMut(TransportOut<'_>)) {
        match call {
            Call::Ingest(bytes) if !bytes.is_empty() => frame_messages(bytes, sink),
            other => answering_the_close(other, sink),
        }
    }

    /// What [`framing_in_turns`] was handed and has not framed yet.
    static UNFRAMED: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());

    /// What [`framing_in_turns_secured`] was handed and has not framed yet.
    static UNFRAMED_SECURED: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());

    /// [`framing_at_once`], except that it frames at most 8 KiB a turn and asks to be woken at once for the rest
    /// (WAKE_AT now), as a transport with a high-water mark does: its close can wait in it, off the socket.
    fn framing_in_turns(call: Call<'_>, sink: &mut dyn FnMut(TransportOut<'_>)) {
        frame_in_turns(&UNFRAMED, call, sink);
    }

    /// [`framing_in_turns`] with held bytes of its own, for a test that runs beside the others.
    fn framing_in_turns_secured(call: Call<'_>, sink: &mut dyn FnMut(TransportOut<'_>)) {
        frame_in_turns(&UNFRAMED_SECURED, call, sink);
    }

    fn frame_in_turns(
        held: &std::sync::Mutex<Vec<u8>>,
        call: Call<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) {
        let mut held = held.lock().expect("the unframed bytes");
        match call {
            Call::Ingest(bytes) => held.extend_from_slice(bytes),
            Call::Timer => {
                let close = held.iter().position(|byte| *byte == b'#');
                let turn = match close {
                    Some(close) if close <= 8_192 => held.len(),
                    _ => held.len().min(8_192),
                };
                let turn: Vec<u8> = held.drain(..turn).collect();
                frame_messages(&turn, sink);
            }
            other => answering_the_close(other, sink),
        }
        if !held.is_empty() {
            let now = busbar_plugin_sdk::host_side::host_vt::vt::mono();
            sink(TransportOut::WakeAt(now));
        }
    }

    /// Waits, driving nothing, until `there` holds of `conn`'s socket.
    async fn socket_is(conn: &NativeConnection, there: impl Fn(&socket2::Socket) -> bool) {
        let wait = async {
            while !there(&conn.sock.socket()) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(HANG, wait).await.expect("it arrives");
    }

    /// A message connection whose far end sends `first`, which waits for its reader unread, then `rest`, then
    /// resets. Nothing drives the connection from `first` until `rest` and the reset are both in its socket. With
    /// `sending` a message is queued then. Answers the next drive, whose write fails.
    async fn reset_behind(
        framer: crate::need::net::Framer,
        first: &'static [u8],
        rest: Vec<u8>,
        sending: bool,
    ) -> (NativeConnection, u64, Result<(), NativeFailure>) {
        let (go, told) = mpsc::channel::<()>();
        let len = rest.len();
        let (addr, far) = plain_far_end(move |mut tcp| {
            tcp.write_all(first).expect("the first message");
            told.recv_timeout(HANG).expect("the first message is read");
            tcp.write_all(&rest).expect("the rest");
            told.recv_timeout(HANG).expect("the rest has arrived");
            // Dropped with no linger: the connection is reset, not ended.
            socket2::SockRef::from(&tcp)
                .set_linger(Some(Duration::ZERO))
                .expect("a reset at the close");
        });
        let (mut conn, stream) = message_session(addr, framer).await;
        if first.is_empty() {
            until(|cx| conn.poll_flushed(cx))
                .await
                .expect("the head is on the socket");
        } else {
            in_hand(&mut conn, stream).await;
        }
        go.send(()).expect("the far end waits");
        socket_is(&conn, |socket| {
            let mut seen = vec![std::mem::MaybeUninit::uninit(); len + 1];
            len == 0 || socket.peek(&mut seen).is_ok_and(|n| n == len)
        })
        .await;
        go.send(()).expect("the far end waits");
        far.join().expect("the far end");
        socket_is(&conn, |socket| socket.peer_addr().is_err()).await;
        if sending {
            conn.drive();
            conn.wire.emitting_body(stream, LATE_BYTES.len() as u64);
            let flags = wire::MSG_TEXT | wire::MSG_FIN;
            conn.emit(stream, wire::E_BODY, flags, LATE_BYTES)
                .expect("the message is queued");
        }
        let driven = until(|cx| {
            conn.drive();
            match conn.progress(cx) {
                Err(failure) => Poll::Ready(Err(failure)),
                Ok(_) if conn.has_piece(stream) => Poll::Ready(Ok(())),
                Ok(_) => Poll::Pending,
            }
        })
        .await;
        (conn, stream, driven)
    }

    /// Every message waiting on `stream`, in order, is `sent`, and its close follows with `code`.
    async fn whole(conn: &mut NativeConnection, stream: u64, sent: &[u8], code: u32) {
        let mut buf = vec![0_u8; READ_CHUNK];
        let mut read = Vec::new();
        let close = loop {
            match piece(conn, stream, &mut buf).await {
                Ok(part) if part.kind == PieceKind::Body => {
                    read.extend_from_slice(&buf[..part.len]);
                }
                close => break close,
            }
        };
        assert!(read == sent, "{code}: {} of {}", read.len(), sent.len());
        if code == 1000 {
            let end = close.expect("an orderly end");
            assert_eq!(end.kind, PieceKind::Completion);
        } else {
            assert!(close.is_err(), "{code}: the stream was reset");
            assert_eq!(conn.close_code(stream), Some(code), "with its own code");
        }
    }

    /// C-45: the far end sent a long answer and its close, then reset the connection. A message core was sending
    /// cannot be written, while the answer's first message still waits for its reader. All the far end sent before
    /// the reset stands: its messages in order, then its close with its own code. With no close there the write's
    /// failure is the connection's, as it always was.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_message_write_loses_nothing_the_far_end_sent_before_its_reset() {
        for code in [1000_u32, 1008, 4000] {
            let rest = [long_answer(), format!("#{code}").into_bytes()].concat();
            let (mut conn, stream, driven) =
                reset_behind(framing_at_once, b"first", rest, true).await;
            driven.expect("the close is in hand: the write failed nothing");
            let sent = [b"first".to_vec(), long_answer()].concat();
            whole(&mut conn, stream, &sent, code).await;
        }
        let (conn, stream, driven) =
            reset_behind(framing_at_once, b"first", long_answer(), true).await;
        assert!(driven.is_err(), "no close: the connection failed");
        assert!(conn.cause().is_some(), "and says why");
        assert_eq!(conn.close_code(stream), None);
    }

    /// C-45: the same where the write that fails is the transport's own: the pong it owes the far end, with most of
    /// the answer still in the socket, or the close frame it answers the close with.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_pong_or_close_reply_loses_nothing_the_far_end_sent_before_its_reset() {
        for code in [1000_u32, 1008, 4000] {
            for (ping, sent) in [("?", long_answer()), ("", USAGE.to_vec())] {
                let close = format!("#{code}");
                let rest = [ping.as_bytes(), &sent, close.as_bytes()].concat();
                let (mut conn, stream, driven) =
                    reset_behind(framing_at_once, b"", rest, false).await;
                driven.expect("the close is in hand: the write failed nothing");
                whole(&mut conn, stream, &sent, code).await;
            }
        }
    }

    /// C-45: the same for a transport that frames what it was handed in turns: the close may be off the socket and
    /// still unframed when a write fails, or when a read meets the reset itself, so the turns it asked for are
    /// given first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_socket_waits_for_a_close_the_transport_has_not_framed_yet() {
        for code in [1000_u32, 1008, 4000] {
            for (first, sending) in [(&b"first"[..], true), (&b""[..], false)] {
                let rest = [long_answer(), format!("#{code}").into_bytes()].concat();
                let (mut conn, stream, driven) =
                    reset_behind(framing_in_turns, first, rest, sending).await;
                driven.expect("the close is in hand: the socket failed nothing");
                let sent = [first.to_vec(), long_answer()].concat();
                whole(&mut conn, stream, &sent, code).await;
            }
        }
    }

    /// C-45: the engine ends the session while the far end's close waits unread behind its last message. The
    /// transport refuses any call once the session is over, so the end is not sent: the stream's close is taken and
    /// never fails the connection, which would lose the message and the code the far end closed with.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_engines_close_after_the_far_ends_close_loses_neither_its_last_message_nor_its_code(
    ) {
        for code in [1000_u32, 1008, 4000] {
            let (addr, far) = plain_far_end(move |mut tcp| {
                tcp.write_all(code.to_string().as_bytes())
                    .expect("the last message and the close");
                tcp.flush().expect("flushed");
            });
            let (mut conn, stream) = message_session(addr, closing_with_a_code).await;
            in_hand(&mut conn, stream).await;
            far.join().expect("the far end");

            let closed = until(|cx| conn.poll_close_stream(cx, stream)).await;
            assert!(closed.is_ok(), "{code}: the engine's close is taken");
            last_words(&mut conn, stream, code).await;
        }
    }

    /// C-45: a secured carrier that ends with no close_notify is cut, but the transport holds the far end's last
    /// messages and its close beyond its queue limit, unframed: the cut is not the connection's failure while the
    /// turns the transport asked for would frame the close. The reader is handed every message, then the close.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cut_carrier_waits_for_a_close_the_transport_has_not_framed_yet() {
        for code in [1000_u32, 1008, 4000] {
            let pki = pki();
            let listener = TcpListener::bind("127.0.0.1:0").expect("a far end");
            let addr = listener.local_addr().expect("its address");
            let config = pki.server();
            let rest = [long_answer(), format!("#{code}").into_bytes()].concat();
            let far = std::thread::spawn(move || {
                let (mut tcp, _) = listener.accept().expect("the dial");
                tcp.set_read_timeout(Some(HANG)).expect("a bounded read");
                let mut tls = rustls::ServerConnection::new(config).expect("a session");
                let mut secure = rustls::Stream::new(&mut tls, &mut tcp);
                secure.write_all(&rest).expect("the answer and its close");
                secure.flush().expect("flushed");
                // Its reader's request is read, so the carrier ends cleanly: with no close_notify.
                let mut head = [0_u8; 4096];
                let n = secure.read(&mut head).expect("the request");
                assert!(n > 0, "the client closed before its request");
            });
            let mut conn = dial(
                &format!("https://localhost:{}/", addr.port()),
                addr,
                Some(pki.client()),
                HANG,
                None,
            );
            until(|cx| conn.poll_flushed(cx))
                .await
                .expect("the handshake ends");
            conn.carrier.messages = true;
            framed(&mut conn, framing_in_turns_secured);
            let mut head = Some(head());
            let stream = until(|cx| conn.poll_send_head(cx, &mut head, true))
                .await
                .expect("the head goes");
            whole(&mut conn, stream, &long_answer(), code).await;
            far.join().expect("the far end");
        }
    }

    /// Every E_HEAD records run [`heading`] was handed, in order.
    static HEADS: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

    /// [`answer_by_close`], each E_HEAD's records kept in [`HEADS`].
    fn heading(call: Call<'_>, sink: &mut dyn FnMut(TransportOut<'_>)) {
        if let Call::Emit { piece, parts, .. } = call {
            if piece & wire::E_HEAD != 0 {
                let head = parts.head.unwrap_or_default().to_vec();
                HEADS.lock().expect("the heads").push(head);
            }
        }
        answer_by_close(call, sink);
    }

    /// The tags of `head`'s records and the value of each U64 one (`H_BUDGET_NS`, `H_BODY_LEN`).
    fn tags_of(head: &[u8]) -> Vec<(u16, Option<u64>)> {
        let mut out = Vec::new();
        let mut recs = Records::new(head);
        while let Some(rec) = recs.next_rec() {
            let rec = rec.expect("a well-formed head");
            let value = matches!(rec.tag, tag::H_BUDGET_NS | tag::H_BODY_LEN)
                .then(|| rec.pod::<U64Rec>().expect("a U64 record").value);
            out.push((rec.tag, value));
        }
        out
    }

    /// The E_HEAD of one dialled exchange of `head`, as the framer received it.
    async fn the_head_framed(sent: NativeHead, body_follows: bool) -> Vec<u8> {
        let (addr, far) = plain_far_end(hold);
        let mut conn = dial(&format!("http://{addr}/"), addr, None, HANG, None);
        let mut drives = Drives::default();
        drives
            .until(|cx| conn.poll_flushed(cx))
            .await
            .expect("the connect lands");
        framed(&mut conn, heading);
        HEADS.lock().expect("the heads").clear();
        let mut head = Some(sent);
        let stream = drives
            .until(|cx| conn.poll_send_head(cx, &mut head, body_follows))
            .await
            .expect("the head goes");
        let framed = HEADS
            .lock()
            .expect("the heads")
            .pop()
            .expect("the framer was handed the head");
        conn.reset(stream);
        drop(conn);
        far.join().expect("the far end");
        framed
    }

    /// C-GRPC-DEADLINE (round 22, IF §3 H_BUDGET_NS, §8.7 `emit`), the core arm: a client E_HEAD of a
    /// request with a deadline and a fixed body ends in core's H_BUDGET_NS, then H_BODY_LEN, the budget
    /// being what remains of the request's deadline when the head goes (never above it, at least 1 ns) and
    /// the length the body's; a request with no deadline and a streamed body states neither record. The
    /// timeout header the framer derives from it is the transport plugin's P arm.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_client_head_ends_in_the_budget_then_the_body_length() {
        let within = Duration::from_secs(5);
        let spent = Duration::from_millis(300);
        let mut budgeted = head();
        budgeted.budget = Some(Instant::now() + within);
        budgeted.body_len = Some(4);
        // Time passes between the request's start and its head: the head states what is left.
        tokio::time::sleep(spent).await;
        let tags = tags_of(&the_head_framed(budgeted, true).await);
        let n = tags.len();
        assert!(n >= 2, "{tags:?}");
        assert_eq!(
            (tags[n - 2].0, tags[n - 1].0),
            (tag::H_BUDGET_NS, tag::H_BODY_LEN),
            "core's two records end the head, the budget first: {tags:?}"
        );
        let budget = tags[n - 2].1.expect("a budget");
        assert!(
            (1..=u64::try_from((within - spent).as_nanos()).expect("ns")).contains(&budget),
            "the budget is what remains of the deadline as the head goes, never above it: {budget} ns"
        );
        assert_eq!(tags[n - 1].1, Some(4), "the fixed body's length");

        let plain = tags_of(&the_head_framed(head(), false).await);
        assert!(
            plain
                .iter()
                .all(|(tag, _)| !matches!(*tag, tag::H_BUDGET_NS | tag::H_BODY_LEN)),
            "no deadline and no fixed body: neither record: {plain:?}"
        );
    }

    /// The names as an offer.
    fn offer(names: &[&str]) -> Vec<Box<str>> {
        names.iter().map(|name| Box::from(*name)).collect()
    }

    /// C-ALPN (L9 + C1, the core arm): a TLS dial offers exactly the transport instance's ROLE_CLIENT
    /// protocols, never its ROLE_SERVER ones, which differ here (an offer of no protocol the far end
    /// accepts). So an `http1_only` instance (client offer `http/1.1`) never negotiates h2 with a far end
    /// that prefers it, `prior_knowledge` (`h2`) agrees h2 and the default (`h2, http/1.1`) agrees the far
    /// end's choice; the far end and the connection agree the same protocol. Which offer each
    /// transport-http setting answers is that image's arm (its repo); the adapter caches each declared
    /// side's offer once (`adapters::transport::tests::alpn_is_cached_per_declared_side`, plugin-loader).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dial_offers_its_client_role_alpn_and_never_its_server_one() {
        for (client, accepted, agreed) in [
            (&["http/1.1"][..], &["h2", "http/1.1"][..], "http/1.1"),
            (&["h2"][..], &["h2", "http/1.1"][..], "h2"),
            (&["h2", "http/1.1"][..], &["h2", "http/1.1"][..], "h2"),
            (&["h2", "http/1.1"][..], &["http/1.1"][..], "http/1.1"),
        ] {
            let pki = pki();
            let listener = TcpListener::bind("127.0.0.1:0").expect("a far end");
            let addr = listener.local_addr().expect("its address");
            let mut config = (*pki.server()).clone();
            config.alpn_protocols = accepted.iter().map(|id| id.as_bytes().to_vec()).collect();
            let config = Arc::new(config);
            let far = std::thread::spawn(move || {
                let (mut tcp, _) = listener.accept().expect("the dial");
                let mut tls = rustls::ServerConnection::new(config).expect("a session");
                while tls.is_handshaking() {
                    tls.complete_io(&mut tcp).expect("the handshake");
                }
                let chosen = tls.alpn_protocol().map(<[u8]>::to_vec);
                let mut rest = [0_u8; 256];
                while matches!(tcp.read(&mut rest), Ok(1..)) {}
                chosen
            });
            let port = Stated {
                offers: [offer(&["not-offered-by-a-client"]), offer(client)],
            };
            let mut conn = dial_through(
                port,
                &format!("https://localhost:{}/", addr.port()),
                addr,
                Some(pki.client()),
                HANG,
                None,
            );
            until(|cx| conn.poll_flushed(cx))
                .await
                .unwrap_or_else(|failure| panic!("{client:?}: the handshake ends: {failure}"));
            assert_eq!(
                conn.agreed_alpn(),
                Some(agreed.as_bytes()),
                "{client:?} against {accepted:?}"
            );
            drop(conn);
            assert_eq!(
                far.join().expect("the far end").as_deref(),
                Some(agreed.as_bytes()),
                "{client:?}: the far end agreed what the connection did"
            );
        }
    }

    /// The same over TLS (CIMD-TLS-FETCH, the issuer's client metadata document fetch): the far end's
    /// whole answer and its close_notify arrive in one read, so the session's CLOSE and the far end's
    /// authenticated end are met in one feed. The session that closed with its answer is not handed
    /// that end; the answer is read whole, never failed as "a call after the session was over".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tls_answer_whose_session_closes_with_it_is_read_whole_past_its_close_notify() {
        let pki = pki();
        let listener = TcpListener::bind("127.0.0.1:0").expect("a far end");
        let addr = listener.local_addr().expect("its address");
        let config = pki.server();
        let far = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("the dial");
            let mut tls = rustls::ServerConnection::new(config).expect("a session");
            {
                let mut secure = rustls::Stream::new(&mut tls, &mut tcp);
                assert_eq!(read_head(&mut secure), REQUEST);
            }
            // The answer and the close_notify are queued together and written as one run.
            tls.writer()
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .expect("the answer");
            tls.send_close_notify();
            let mut run = Vec::new();
            while tls.wants_write() {
                tls.write_tls(&mut run).expect("the records");
            }
            tcp.write_all(&run)
                .expect("the answer and its close_notify");
            tcp.flush().expect("flushed");
        });
        let mut conn = dial(
            &format!("https://localhost:{}/", addr.port()),
            addr,
            Some(pki.client()),
            HANG,
            None,
        );
        until(|cx| conn.poll_flushed(cx))
            .await
            .expect("the handshake ends");
        framed(&mut conn, closing_after_its_answer);
        let stream = sent(&mut conn).await;
        // The answer, its close_notify and the carrier's end are all on the socket before the first read.
        far.join().expect("the far end");
        let mut buf = [0_u8; 64];
        let head = piece(&mut conn, stream, &mut buf)
            .await
            .expect("the head the session closed with is read");
        assert_eq!(
            (head.kind, head.status_code, head.len),
            (PieceKind::Fields, Some(204), 0),
            "one empty Fields piece with its status"
        );
        let end = piece(&mut conn, stream, &mut buf)
            .await
            .expect("the answer completes");
        assert_eq!(end.kind, PieceKind::Completion);
        assert_eq!(conn.cause(), None, "nothing failed");
        assert!(!conn.live(), "a closed session carries no other exchange");
        assert!(!conn.reusable(), "and is never lent");
    }

    /// A TLS far end serving `pki`'s leaf: it runs the handshake (to its end or to the dial's alert), then
    /// holds the socket open until the engine lets go of it, so the dial's own refusal, never the carrier's
    /// end, is what fails it.
    fn handshaking_far_end(pki: &Pki) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a far end");
        let addr = listener.local_addr().expect("its address");
        let config = pki.server();
        let far = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("the dial");
            let mut tls = rustls::ServerConnection::new(config).expect("a session");
            let _ = tls.complete_io(&mut tcp);
            hold(tcp);
        });
        (addr, far)
    }

    /// OWNER RULING 6, the not-trusted class: a far end whose key moved from the destination's pin is
    /// refused at the handshake, before any request byte, as NOT TRUSTED (`PinMismatch`), never as an
    /// ordinary connection-security failure, so the walk refuses the unit 403 and charges no breaker.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_far_end_whose_key_moved_from_its_pin_is_refused_as_not_trusted() {
        let pki = pki();
        // The pin is of another key: the one the destination was approved with, before it moved.
        let approved = pki_for("localhost");
        let pin = crate::tls::client::peer_key_pin(&approved.leaf).expect("the approved key's pin");
        let anchors = busbar_contract::transport::trust::Anchors {
            key_pin: Some(pin),
            ..Default::default()
        };
        let sealed = crate::tls::client::seal(None, &anchors).expect("the pin seals");
        let (addr, far) = handshaking_far_end(&pki);
        let target = format!("https://localhost:{}/", addr.port());
        let mut conn = NativeConnection::dial(
            NativeCarrier {
                instance: Arc::from("stated"),
                port: Arc::new(Stated::default()),
                carrier: CARRIER_HTTP,
                stall_ms: None,
                messages: false,
                owned_head: Arc::from([]),
            },
            NativeDial {
                located: locate(&target).expect("a dialled scheme"),
                addr,
                also: Vec::new(),
                tls: Some(pki.client()),
                anchors: Some(Arc::new(sealed)),
                open_timeout: HANG,
                storage: storage(),
                tunnel: None,
            },
        )
        .expect("the connect begins");
        let failure = until(|cx| conn.poll_flushed(cx))
            .await
            .expect_err("a key off its pin is refused");
        assert_eq!(failure.cause.stage, stage::SECURITY, "{failure}");
        assert_eq!(
            failure.cause.untrusted,
            Some(busbar_contract::conn::Untrusted::PinMismatch),
            "a moved key is not trusted, not a transient failure: {failure}"
        );
        assert!(failure.cause.text.contains("pinned key"), "{failure}");
        assert!(!failure.cause.outbound, "the far end's, not a local fault");
        assert_eq!(
            conn.cause(),
            Some(&failure.cause),
            "the connection keeps it"
        );
        drop(conn);
        far.join().expect("the far end");
    }

    /// OWNER RULING 6, the not-trusted class: a far end whose certificate does not name the host it was
    /// dialled at (it chains to a root the dial trusts) is refused at the handshake as NOT TRUSTED
    /// (`NameMismatch`), never as an ordinary connection-security failure.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_far_end_whose_certificate_does_not_name_the_host_is_refused_as_not_trusted() {
        let pki = pki_for("elsewhere.example");
        let (addr, far) = handshaking_far_end(&pki);
        let mut conn = dial(
            &format!("https://localhost:{}/", addr.port()),
            addr,
            Some(pki.client()),
            HANG,
            None,
        );
        let failure = until(|cx| conn.poll_flushed(cx))
            .await
            .expect_err("a certificate naming another host is refused");
        assert_eq!(failure.cause.stage, stage::SECURITY, "{failure}");
        assert_eq!(
            failure.cause.untrusted,
            Some(busbar_contract::conn::Untrusted::NameMismatch),
            "a certificate for another host is not trusted, not a transient failure: {failure}"
        );
        assert!(!failure.cause.outbound, "the far end's, not a local fault");
        assert_eq!(
            conn.cause(),
            Some(&failure.cause),
            "the connection keeps it"
        );
        drop(conn);
        far.join().expect("the far end");
    }

    /// PM-DECIDES-1124 (6), unknown-issuer TLS is "not trusted" (doctor-authorised rewrite of
    /// `an_unknown_issuer_is_an_ordinary_security_failure_not_the_not_trusted_class`, which pinned the
    /// opposite: `untrusted == None`). A far end whose certificate chains to no root the dial trusts is
    /// refused at the handshake, before any request byte, as NOT TRUSTED under its own trigger
    /// `unknown_issuer`: a TLS-intercepting proxy with its own CA shows exactly so.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unknown_issuer_is_refused_as_not_trusted() {
        let served = pki();
        let trusted = pki();
        let (addr, far) = handshaking_far_end(&served);
        let mut conn = dial(
            &format!("https://localhost:{}/", addr.port()),
            addr,
            Some(trusted.client()),
            HANG,
            None,
        );
        let failure = until(|cx| conn.poll_flushed(cx))
            .await
            .expect_err("a certificate from an untrusted root is refused");
        assert_eq!(failure.cause.stage, stage::SECURITY, "{failure}");
        assert_eq!(
            failure
                .cause
                .untrusted
                .map(busbar_contract::conn::Untrusted::word),
            Some("unknown_issuer"),
            "an unknown issuer is not trusted, never a transient failure: {failure}"
        );
        assert!(!failure.cause.outbound, "the far end's, not a local fault");
        drop(conn);
        far.join().expect("the far end");
    }

    /// The interception case on a PINNED destination: the pinned verifier checks the chain before the pin,
    /// so a proxy presenting its own CA's certificate is refused `unknown_issuer`, not trusted, before the
    /// pin is ever read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pinned_destination_answered_by_another_ca_is_refused_not_trusted_unknown_issuer() {
        let interceptor = pki();
        let approved = pki();
        let pin = crate::tls::client::peer_key_pin(&approved.leaf).expect("the approved key's pin");
        let anchors = busbar_contract::transport::trust::Anchors {
            key_pin: Some(pin),
            ..Default::default()
        };
        let sealed = crate::tls::client::seal(None, &anchors).expect("the pin seals");
        let (addr, far) = handshaking_far_end(&interceptor);
        let target = format!("https://localhost:{}/", addr.port());
        let mut conn = NativeConnection::dial(
            NativeCarrier {
                instance: Arc::from("stated"),
                port: Arc::new(Stated::default()),
                carrier: CARRIER_HTTP,
                stall_ms: None,
                messages: false,
                owned_head: Arc::from([]),
            },
            NativeDial {
                located: locate(&target).expect("a dialled scheme"),
                addr,
                also: Vec::new(),
                tls: Some(approved.client()),
                anchors: Some(Arc::new(sealed)),
                open_timeout: HANG,
                storage: storage(),
                tunnel: None,
            },
        )
        .expect("the connect begins");
        let failure = until(|cx| conn.poll_flushed(cx))
            .await
            .expect_err("another CA's certificate is refused");
        assert_eq!(failure.cause.stage, stage::SECURITY, "{failure}");
        assert_eq!(
            failure
                .cause
                .untrusted
                .map(busbar_contract::conn::Untrusted::word),
            Some("unknown_issuer"),
            "an interceptor's CA on a pinned destination is not trusted: {failure}"
        );
        drop(conn);
        far.join().expect("the far end");
    }

    /// A chain only partly known: the far end's leaf is signed by an intermediate the dial does not hold
    /// and the far end does not send (its root is trusted). No path to a trusted root exists, so it is an
    /// unknown issuer: not trusted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_chain_whose_intermediate_is_unknown_is_refused_not_trusted_unknown_issuer() {
        let root_key = rcgen::KeyPair::generate().expect("a root key");
        let mut root_params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("root params");
        root_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "partial chain root".to_owned());
        root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root = root_params.self_signed(&root_key).expect("the root");
        let root_issuer = rcgen::Issuer::from_params(&root_params, &root_key);
        let mid_key = rcgen::KeyPair::generate().expect("an intermediate key");
        let mut mid_params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("intermediate params");
        mid_params.distinguished_name.push(
            rcgen::DnType::CommonName,
            "partial chain intermediate".to_owned(),
        );
        mid_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let _mid = mid_params
            .signed_by(&mid_key, &root_issuer)
            .expect("the intermediate");
        let mid_issuer = rcgen::Issuer::from_params(&mid_params, &mid_key);
        let key = rcgen::KeyPair::generate().expect("a leaf key");
        let leaf = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .expect("leaf params")
            .signed_by(&key, &mid_issuer)
            .expect("the leaf");
        // The far end sends its leaf alone; the dial trusts the root alone.
        let served = Pki {
            root: root.der().to_vec(),
            leaf: leaf.der().to_vec(),
            key: key.serialize_der(),
        };
        let (addr, far) = handshaking_far_end(&served);
        let mut conn = dial(
            &format!("https://localhost:{}/", addr.port()),
            addr,
            Some(served.client()),
            HANG,
            None,
        );
        let failure = until(|cx| conn.poll_flushed(cx))
            .await
            .expect_err("a chain with an unknown intermediate is refused");
        assert_eq!(failure.cause.stage, stage::SECURITY, "{failure}");
        assert_eq!(
            failure
                .cause
                .untrusted
                .map(busbar_contract::conn::Untrusted::word),
            Some("unknown_issuer"),
            "{failure}"
        );
        drop(conn);
        far.join().expect("the far end");
    }

    /// PD-LIM1 helper: a TLS dial held to `open` whose far end takes the connect and never answers, driven on
    /// the paused clock: pending `spent + (open - spent - 1 ms)` after the dial, failed at its deadline 2 ms later.
    async fn open_bound_fires_at(open: Duration, spent: Duration) {
        crate::conns::native_dial::USE_TOKIO_DIAL_CLOCK
            .scope((), async {
                let pki = pki();
                let (listener, addr) = untouched();
                let mut conn = dial(
                    &format!("https://localhost:{}/", addr.port()),
                    addr,
                    Some(pki.client()),
                    open,
                    None,
                );
                let mut cx = Context::from_waker(Waker::noop());
                for _ in 0..16 {
                    assert!(conn.poll_flushed(&mut cx).is_pending());
                    tokio::task::yield_now().await;
                }
                if !spent.is_zero() {
                    tokio::time::advance(spent).await;
                    assert!(
                        conn.poll_flushed(&mut cx).is_pending(),
                        "a TLS late by {spent:?} is still inside the open bound"
                    );
                }
                tokio::time::advance(open - spent - Duration::from_millis(1)).await;
                assert!(
                    conn.poll_flushed(&mut cx).is_pending(),
                    "not before the open bound"
                );
                tokio::time::advance(Duration::from_millis(2)).await;
                let Poll::Ready(Err(failure)) = conn.poll_flushed(&mut cx) else {
                    panic!("the open bound ends the unanswered dial");
                };
                assert_eq!(failure.cause.stage, stage::DEADLINE);
                drop(listener);
            })
            .await;
    }

    /// PD-LIM1: HANG (10 s) is the open bound these tests dial with, the dial's default
    /// (`DEFAULT_OPEN_TIMEOUT`): a dial held to it fires at it, not 1 ms before.
    #[tokio::test(start_paused = true)]
    async fn hang_tests_fires_at_its_published_value() {
        assert_eq!(HANG, Duration::from_secs(10));
        assert_eq!(HANG, crate::conns::DEFAULT_OPEN_TIMEOUT);
        open_bound_fires_at(HANG, Duration::ZERO).await;
    }

    /// PD-LIM1: a TLS LATE (1 s) after the connect keeps only what remains of the dial's one open bound: the
    /// bound is not renewed at the late handshake, so a 4 s dial still fires at 4 s from the dial.
    #[tokio::test(start_paused = true)]
    async fn late_holds_at_its_boundary() {
        assert_eq!(LATE, Duration::from_secs(1));
        open_bound_fires_at(Duration::from_secs(4), LATE).await;
    }
}
