// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE NATIVE EXCHANGE'S ANSWER SIDE THROUGH THE LINKED HTTP IMAGE (P095-32): what the reader of a native exchange is
//! handed as the far end's answer arrives, the connector handed the default distribution's own http transport image
//! as its HTTP carrier (`Connector::carry_natively`, as the root does at boot). Each test is one loopback far end that
//! reads a request's head and then writes its answer in the parts, and at the times, the test states.
//!
//! - a head with no field left after the hop-by-hop drop still reads one empty Fields piece, before its body;
//! - a request's bound ends where its answer begins: an answer begun inside it is read to its end past it;
//! - a request whose bound is the largest `timeout_ms` (`u64::MAX`) reads its answer whole.
//!
//! The other rows of the batch need no answering session: `crates/busbar-core-connector/src/tests/native_conns_tests.rs`
//! and `crates/busbar-core-connector/src/native_dial/tests.rs` (`native_exchange`).

#![cfg(unix)]

mod native_exchange {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;

    use busbar_contract::abi::host::conn::connector::{
        DIRECTION_OUTBOUND, EGRESS_DEFAULT, KEEP_NAMED,
    };
    use busbar_contract::abi::mechanism::rendering::{ReadBlob, ReadNeed};
    use busbar_contract::conn::{
        ConnError, Conns, DeclaredConns, InstanceId, NeedId, OpenDesc, PieceKind, PollConns,
    };
    use busbar_contract::storage::{StorageAccount, StorageDenied, StorageSource};
    use busbar_core_connector::native_dial::NativeCarrier;
    use busbar_core_connector::{Connector, Judged, Verdict};
    use busbar_plugin_abi::plane::CARRIER_HTTP;
    use busbar_plugin_test::fake_needs::FakeNeeds;
    use busbar_plugin_test::suites::harness::Harness;

    const OWNER: InstanceId = InstanceId(11);
    const NEED: NeedId = NeedId(1);

    /// The bound of the request whose answer begins inside it.
    const BOUND_MS: u64 = 500;
    /// Well past [`BOUND_MS`].
    const PAST_THE_BOUND: Duration = Duration::from_millis(4 * BOUND_MS);

    /// A storage account that admits every reservation.
    struct Admitted;

    impl StorageAccount for Admitted {
        fn try_reserve(&self, _: usize) -> Result<(), StorageDenied> {
            Ok(())
        }
        fn release(&self, _: usize) {}
    }

    /// The process's one runtime, installed as the connector's reactor once.
    fn runtime() -> &'static tokio::runtime::Runtime {
        static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
        RUNTIME.get_or_init(|| {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("a runtime");
            busbar_core_connector::io::install_process_reactor(runtime.handle().clone());
            runtime
        })
    }

    fn loopback(target: &str, _: u32, _: Judged) -> Option<Result<SocketAddr, Verdict>> {
        Some(
            target
                .parse::<SocketAddr>()
                .ok()
                .filter(|address| address.ip().is_loopback())
                .ok_or(busbar_contract::abi::host::service::DEST_UNRESOLVABLE),
        )
    }

    fn need() -> ReadNeed {
        ReadNeed {
            direction: DIRECTION_OUTBOUND,
            egress_class: EGRESS_DEFAULT,
            transport: "http".into(),
            auth: String::new(),
            target_from: String::new(),
            trust_from: String::new(),
            details: ReadBlob {
                fmt: 0,
                flags: 0,
                bytes: Vec::new(),
            },
            timeout_ms: 0,
            keep_mode: KEEP_NAMED,
            keep_response_headers: Vec::new(),
            deny_response_headers: Vec::new(),
        }
    }

    /// A loopback far end: for every connection, the request's head is read, then each part of `answer` is written
    /// after its wait, then the connection is closed.
    fn far_end(answer: &[(Duration, &[u8])]) -> SocketAddr {
        let answer: Arc<Vec<(Duration, Vec<u8>)>> = Arc::new(
            answer
                .iter()
                .map(|(after, bytes)| (*after, bytes.to_vec()))
                .collect(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let addr = listener.local_addr().expect("its address");
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let answer = Arc::clone(&answer);
                std::thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
                    let mut head = Vec::new();
                    let mut byte = [0_u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        match stream.read(&mut byte) {
                            Ok(1) => head.push(byte[0]),
                            _ => return,
                        }
                    }
                    for (after, bytes) in answer.iter() {
                        std::thread::sleep(*after);
                        if stream
                            .write_all(bytes)
                            .and_then(|()| stream.flush())
                            .is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        addr
    }

    /// The connector the root builds, handed the linked http image as its HTTP carrier, with `OWNER`'s http need.
    struct Fixture {
        connector: Connector,
        _harness: Harness,
    }

    fn fixture() -> Fixture {
        runtime();
        let harness = Harness::admit_linked(&busbar_transport_http::PLUGIN, FakeNeeds::new())
            .expect("the linked http image admits");
        let port = harness
            .open_transport("busbar-transport-http", b"{}")
            .expect("the linked http image opens");
        let connector = Connector::serving(Arc::new(loopback), None, Arc::new(|_, _| {}));
        connector
            .carry_natively(
                vec![NativeCarrier {
                    instance: Arc::from("busbar-transport-http"),
                    messages: port.messages(),
                    owned_head: Arc::from(port.owned_head()),
                    port,
                    carrier: CARRIER_HTTP,
                    stall_ms: None,
                }],
                StorageSource::new(Arc::new(Admitted) as Arc<dyn StorageAccount>),
            )
            .expect("the boot hand-over");
        DeclaredConns::declare(&connector, OWNER, NEED, &need(), None, None)
            .expect("http is declared natively");
        Fixture {
            connector,
            _harness: harness,
        }
    }

    /// One piece as its reader was handed it: its kind, its status code, its bytes.
    type Handed = (PieceKind, Option<u32>, Vec<u8>);

    impl Fixture {
        /// A GET of `/v1` at `addr` bounded by `timeout_ms`, read piece by piece until the exchange completes or a
        /// read fails, then closed: every piece handed, and how the reading ended.
        fn exchange(
            &self,
            addr: SocketAddr,
            timeout_ms: u64,
        ) -> (Vec<Handed>, Result<(), ConnError>) {
            let target = format!("http://{addr}/v1");
            runtime().block_on(async {
                let conn = self
                    .connector
                    .open(
                        OWNER,
                        NEED,
                        &OpenDesc {
                            target: &target,
                            method: b"GET",
                            head_target: b"/v1",
                            timeout_ms,
                            plaintext_accepted: true,
                            ..OpenDesc::default()
                        },
                    )
                    .expect("the open");
                let mut buf = vec![0_u8; 64 * 1024];
                let mut handed = Vec::new();
                let ended = loop {
                    let piece = tokio::time::timeout(
                        Duration::from_secs(20),
                        std::future::poll_fn(|cx| {
                            self.connector.poll_read(OWNER, conn, cx, &mut buf)
                        }),
                    )
                    .await
                    .expect("a piece or an error within 20 s");
                    match piece {
                        Err(error) => {
                            // With a failing test's output: why the exchange failed, as the table states it.
                            let cause = PollConns::failure_cause(&self.connector, OWNER, conn);
                            eprintln!("the read failed ({error:?}): {cause:?}");
                            break Err(error);
                        }
                        Ok(piece) => {
                            handed.push((piece.kind, piece.status_code, buf[..piece.len].to_vec()));
                            if piece.kind == PieceKind::Completion {
                                break Ok(());
                            }
                        }
                    }
                };
                self.connector.close(OWNER, conn).expect("the close");
                (handed, ended)
            })
        }
    }

    /// The bytes of every body piece, in order.
    fn body(handed: &[Handed]) -> Vec<u8> {
        handed
            .iter()
            .filter(|(kind, _, _)| *kind == PieceKind::Body)
            .flat_map(|(_, _, bytes)| bytes.iter().copied())
            .collect()
    }

    fn fields(handed: &[Handed]) -> usize {
        handed
            .iter()
            .filter(|(kind, _, _)| *kind == PieceKind::Fields)
            .count()
    }

    #[test]
    fn native_exchange_probe_scratch() {
        let fixture = fixture();
        let cases: [&[u8]; 6] = [
            b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nx-kept: 1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok",
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
        ];
        let mut seen = Vec::new();
        for case in cases {
            let far = far_end(&[(Duration::ZERO, case)]);
            let (handed, ended) = fixture.exchange(far, 20_000);
            seen.push(format!(
                "{:?} => {ended:?} {handed:?}",
                String::from_utf8_lossy(case)
            ));
        }
        panic!("PROBE\n{}", seen.join("\n"));
    }

    /// An answer's head whose every field is hop-by-hop (dropped before the head is handed up) is still handed up:
    /// one Fields piece, empty, carrying the status, before any body piece; never a second one.
    #[test]
    fn an_empty_head_yields_one_empty_fields_piece() {
        let fixture = fixture();
        let no_content = far_end(&[(
            Duration::ZERO,
            b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".as_slice(),
        )]);
        let (handed, ended) = fixture.exchange(no_content, 20_000);
        assert_eq!(ended, Ok(()), "{handed:?}");
        assert_eq!(
            handed.first(),
            Some(&(PieceKind::Fields, Some(204), Vec::new())),
            "{handed:?}"
        );
        assert_eq!(fields(&handed), 1, "{handed:?}");
        assert!(body(&handed).is_empty(), "{handed:?}");
        assert_eq!(
            handed.last().map(|(kind, _, _)| *kind),
            Some(PieceKind::Completion)
        );

        let chunked = far_end(&[(
            Duration::ZERO,
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"
                .as_slice(),
        )]);
        let (handed, ended) = fixture.exchange(chunked, 20_000);
        assert_eq!(ended, Ok(()), "{handed:?}");
        assert_eq!(
            handed.first(),
            Some(&(PieceKind::Fields, Some(200), Vec::new())),
            "the empty head comes first, before its body: {handed:?}"
        );
        assert_eq!(fields(&handed), 1, "{handed:?}");
        assert_eq!(body(&handed), b"ok");
        assert_eq!(
            handed.last().map(|(kind, _, _)| *kind),
            Some(PieceKind::Completion)
        );
    }

    /// A request's bound covers the time to the far end's first piece and is spent there: an answer whose head and
    /// first bytes arrive inside the bound and whose rest arrives well past it is read to its end. The control: the
    /// same bound with no piece inside it is answered `Timeout`.
    #[test]
    fn a_request_bound_is_spent_once_the_answer_begins() {
        let fixture = fixture();
        let begun = far_end(&[
            (
                Duration::ZERO,
                b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nhead".as_slice(),
            ),
            (PAST_THE_BOUND, b"tail".as_slice()),
        ]);
        let (handed, ended) = fixture.exchange(begun, BOUND_MS);
        assert_eq!(
            ended,
            Ok(()),
            "an answer begun inside the bound is not cut by it: {handed:?}"
        );
        assert_eq!(
            handed.first().map(|(_, status, _)| *status),
            Some(Some(200))
        );
        assert_eq!(body(&handed), b"headtail");

        let late = far_end(&[(
            PAST_THE_BOUND,
            b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nheadtail".as_slice(),
        )]);
        let (handed, ended) = fixture.exchange(late, BOUND_MS);
        assert_eq!(
            ended,
            Err(ConnError::Timeout),
            "an answer that has not begun by the bound is timed out: {handed:?}"
        );
        assert!(handed.is_empty(), "{handed:?}");
    }

    /// A request whose bound is the largest `timeout_ms` (and the one below it) opens and reads its answer whole: the
    /// bound neither panics nor passes at once.
    #[test]
    fn a_request_with_the_largest_timeout_reads_its_answer() {
        let fixture = fixture();
        let far = far_end(&[
            (
                Duration::ZERO,
                b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nhead".as_slice(),
            ),
            (Duration::from_millis(50), b"tail".as_slice()),
        ]);
        for timeout_ms in [u64::MAX, u64::MAX - 1] {
            let (handed, ended) = fixture.exchange(far, timeout_ms);
            assert_eq!(ended, Ok(()), "{timeout_ms}: {handed:?}");
            assert_eq!(
                handed.first().map(|(_, status, _)| *status),
                Some(Some(200))
            );
            assert_eq!(body(&handed), b"headtail", "{timeout_ms}");
        }
    }
}
