// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

fn request() -> RequestLease {
    ProcessAdmission::new(0)
        .try_enter(AdmissionClass::Data)
        .unwrap()
}

fn owned_input() -> OwnedInput {
    request().adopt_input(Vec::new()).unwrap()
}

#[test]
fn the_credential_variable_is_spelled_from_the_plane_and_the_carrier() {
    assert_eq!(
        env_credential("tool-door", "pipe"),
        "BUSBAR_TOOL_DOOR_PIPE_CREDENTIAL"
    );
    assert_eq!(env_credential("x", "y"), "BUSBAR_X_Y_CREDENTIAL");
    // B-N11: an identity-named instance still spells a name a shell can export.
    assert_eq!(
        env_credential("busbar-plane-a.v2", "stdio"),
        "BUSBAR_BUSBAR_PLANE_A_V2_STDIO_CREDENTIAL"
    );
}

#[tokio::test]
async fn a_line_past_the_bound_is_dropped_with_its_tail() {
    let input: &[u8] = b"aaaaaaaaaaaabb\nok\n";
    let mut reader = tokio::io::BufReader::with_capacity(4, input);
    let mut over = owned_input();
    let read = read_line(&mut reader, &mut over, 8)
        .await
        .expect("the over-long line reads");
    assert_eq!(read, 15, "the whole over-long line is consumed");
    assert!(
        trim(over.as_ref()).is_empty(),
        "nothing of the over-long line is kept: {:?}",
        String::from_utf8_lossy(over.as_ref())
    );
    let mut next = owned_input();
    read_line(&mut reader, &mut next, 8)
        .await
        .expect("the next line reads");
    assert_eq!(
        trim(next.as_ref()),
        b"ok",
        "the session goes on at the next line"
    );
}

#[tokio::test]
async fn a_full_payload_has_the_same_bound_with_lf_crlf_or_eof() {
    for input in [&b"abcd\n"[..], &b"abcd\r\n"[..], &b"abcd"[..]] {
        for capacity in 1..=input.len() {
            let mut reader = tokio::io::BufReader::with_capacity(capacity, input);
            let mut bytes = owned_input();
            assert_eq!(
                read_line(&mut reader, &mut bytes, 4).await.unwrap(),
                input.len()
            );
            assert_eq!(
                trim(bytes.as_ref()),
                b"abcd",
                "capacity={capacity}, input={input:?}"
            );
        }
    }
    for input in [&b"abcde\nnext\n"[..], &b"abcde\r\nnext\n"[..]] {
        let mut reader = tokio::io::BufReader::with_capacity(1, input);
        let mut bytes = owned_input();
        read_line(&mut reader, &mut bytes, 4).await.unwrap();
        assert!(bytes.is_empty());
        read_line(&mut reader, &mut bytes, 4).await.unwrap();
        assert_eq!(trim(bytes.as_ref()), b"next");
    }
}

#[test]
fn an_output_line_is_allocated_at_its_final_size_with_one_terminator() {
    let line = output_line(b"answer");
    assert_eq!(line, b"answer\n");
    assert_eq!(line.capacity(), b"answer\n".len());
    assert_eq!(output_line(b"answer\n"), b"answer\n");
}

fn caller_over<R: AsyncRead + Unpin + Send>(reader: R) -> LineCaller<R> {
    LineCaller {
        lines: AsyncMutex::new(tokio::io::BufReader::new(reader)),
        max_line: 1024,
        out: mpsc::channel(LINE_OUTPUT_QUEUE_CAPACITY).0,
        failure: Arc::new(IoFailure::default()),
        input_over: tokio_util::sync::CancellationToken::new(),
    }
}

#[tokio::test]
async fn the_shutdown_signal_ends_the_read_with_no_line() {
    let (_held, reader) = tokio::io::duplex(64);
    let caller = caller_over(reader);
    let stop = std::pin::pin!(std::future::ready(()));
    assert!(next_line(&caller, request(), stop).await.is_none());
}

#[tokio::test]
async fn with_no_signal_the_next_line_is_read() {
    let caller = caller_over(&b"one\n"[..]);
    let stop = std::pin::pin!(std::future::pending::<()>());
    assert_eq!(
        next_line(&caller, request(), stop).await.unwrap().as_ref(),
        b"one"
    );
}

#[tokio::test(start_paused = true)]
async fn a_unit_in_flight_when_the_serve_stops_finishes_and_answers() {
    let answered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut units = tokio::task::JoinSet::new();
    let flag = Arc::clone(&answered);
    units.spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    let deadline = tokio::time::Instant::now() + busbar_kernel::detached::DETACHED_DRAIN_GRACE;
    let ended = drain_units(&mut units, deadline, &IoFailure::default()).await;
    assert_eq!(ended, 0, "no unit is ended inside the grace");
    assert!(answered.load(std::sync::atomic::Ordering::SeqCst));
}

#[tokio::test(start_paused = true)]
async fn a_unit_still_running_past_the_drain_grace_is_ended() {
    let mut units = tokio::task::JoinSet::new();
    units.spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    });
    let deadline = tokio::time::Instant::now() + busbar_kernel::detached::DETACHED_DRAIN_GRACE;
    let ended = drain_units(&mut units, deadline, &IoFailure::default()).await;
    assert_eq!(ended, 1, "the unit past the grace is ended");
    assert!(units.is_empty());
}

const TEST_CARRIER: &str = "test-line-carrier";
const QUEUED_LINE: &[u8] = b"queued";
const OUTPUT_ERROR: &str = "test output failure";

/// Every line's buffers (the input read, the answer written) are freed by the time the session
/// ends: the second session's bytes return to where they started. The first session warms the
/// runtime's own storage so only the session's allocations are compared.
#[cfg(not(target_env = "msvc"))]
#[tokio::test(flavor = "current_thread")]
async fn a_line_session_returns_every_line_buffer_when_it_ends() {
    async fn session() -> i32 {
        run_io(
            TEST_CARRIER,
            &b"one\ntwo\n\nthree\nfour\nfive\nsix\nseven\neight\n"[..],
            tokio::io::sink(),
            ProcessAdmission::new(0),
            std::future::pending::<()>(),
            |caller| {
                (
                    move |line: OwnedInput| {
                        let caller = Arc::clone(&caller);
                        async move {
                            assert!(caller.write(line.as_ref().to_vec()).await);
                        }
                    },
                    || {},
                )
            },
        )
        .await
    }
    assert_eq!(session().await, 0);
    let region = stats_alloc::Region::new(&crate::GLOBAL);
    assert_eq!(session().await, 0);
    let change = region.change();
    // `StatsAlloc::realloc` already books its size change into `bytes_allocated` or
    // `bytes_deallocated`; `bytes_reallocated` is that same net change again, so adding it
    // would count every grown buffer twice.
    let held = change.bytes_allocated as isize - change.bytes_deallocated as isize;
    assert!(change.allocations > 0, "the session allocated its lines");
    assert_eq!(
        held, 0,
        "bytes still held once the line session ended: {change:?}"
    );
}

async fn shutdown_result(serve: impl std::future::Future<Output = i32>) -> i32 {
    tokio::time::timeout(busbar_kernel::detached::DETACHED_DRAIN_GRACE * 2, serve)
        .await
        .expect("the line serve must return after its shutdown grace")
}

#[derive(Clone, Copy)]
enum IoOutcome {
    Ready,
    Pending,
    Error,
    Panic,
}

#[derive(Default)]
struct OutputProbe {
    bytes: std::sync::Mutex<Vec<u8>>,
    write_polled: std::sync::atomic::AtomicBool,
    dropped: std::sync::atomic::AtomicBool,
}

struct ProbeWriter {
    probe: Arc<OutputProbe>,
    write: IoOutcome,
    flush: IoOutcome,
    delay: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl ProbeWriter {
    fn new(probe: &Arc<OutputProbe>, write: IoOutcome, flush: IoOutcome) -> Self {
        Self {
            probe: Arc::clone(probe),
            write,
            flush,
            delay: None,
        }
    }
}

impl Drop for ProbeWriter {
    fn drop(&mut self) {
        self.probe
            .dropped
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl AsyncWrite for ProbeWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::future::Future as _;
        use std::task::Poll;
        self.probe
            .write_polled
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(delay) = self.delay.as_mut() {
            if delay.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
        }
        match self.write {
            IoOutcome::Ready => {
                let count = bytes.len().min(1);
                self.probe
                    .bytes
                    .lock()
                    .unwrap()
                    .extend_from_slice(&bytes[..count]);
                Poll::Ready(Ok(count))
            }
            IoOutcome::Pending => Poll::Pending,
            IoOutcome::Error => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                OUTPUT_ERROR,
            ))),
            IoOutcome::Panic => panic!("{OUTPUT_ERROR}"),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        match self.flush {
            IoOutcome::Ready => Poll::Ready(Ok(())),
            IoOutcome::Pending => Poll::Pending,
            IoOutcome::Error => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                OUTPUT_ERROR,
            ))),
            IoOutcome::Panic => panic!("{OUTPUT_ERROR}"),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.poll_flush(cx)
    }
}

#[tokio::test(start_paused = true)]
async fn eof_and_stop_retire_a_writer_stuck_in_write_or_flush() {
    for at_eof in [true, false] {
        for (write, flush) in [
            (IoOutcome::Pending, IoOutcome::Ready),
            (IoOutcome::Ready, IoOutcome::Pending),
        ] {
            let probe = Arc::new(OutputProbe::default());
            let writer = ProbeWriter::new(&probe, write, flush);
            let (held, reader) = tokio::io::duplex(1);
            let mut held = Some(held);
            if at_eof {
                drop(held.take());
            }
            let stop = async move {
                if at_eof {
                    std::future::pending::<()>().await;
                }
            };
            let mut closed = false;
            let close_flag = &mut closed;
            let mut failure = None;
            let observed_failure = &mut failure;
            let started = tokio::time::Instant::now();
            let code = shutdown_result(run_io(
                TEST_CARRIER,
                reader,
                writer,
                ProcessAdmission::new(0),
                stop,
                move |caller| {
                    *observed_failure = Some(Arc::clone(&caller.failure));
                    caller
                        .out
                        .try_send(output_line(QUEUED_LINE).into())
                        .unwrap();
                    (
                        |_| std::future::ready(()),
                        move || {
                            *close_flag = true;
                        },
                    )
                },
            ))
            .await;
            assert_ne!(code, 0);
            assert_eq!(
                started.elapsed(),
                busbar_kernel::detached::DETACHED_DRAIN_GRACE
            );
            assert!(closed, "the carrier is closed before returning to the root");
            assert!(probe.write_polled.load(std::sync::atomic::Ordering::SeqCst));
            assert!(probe.dropped.load(std::sync::atomic::Ordering::SeqCst));
            let failure = failure.unwrap();
            let recorded = failure.0.lock().unwrap();
            let (direction, error) = recorded.as_ref().unwrap();
            assert_eq!(*direction, "output");
            assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn queued_lines_and_a_units_answer_drain_whole_and_in_order() {
    let probe = Arc::new(OutputProbe::default());
    let mut writer = ProbeWriter::new(&probe, IoOutcome::Ready, IoOutcome::Ready);
    let delay = busbar_kernel::detached::DETACHED_DRAIN_GRACE / 2;
    writer.delay = Some(Box::pin(tokio::time::sleep(delay)));
    let started = tokio::time::Instant::now();
    let code = shutdown_result(run_io(
        TEST_CARRIER,
        &b"answer\n"[..],
        writer,
        ProcessAdmission::new(0),
        std::future::pending::<()>(),
        |caller| {
            caller.out.try_send(output_line(b"first").into()).unwrap();
            caller
                .out
                .try_send(output_line(b"second\n").into())
                .unwrap();
            (
                move |line: OwnedInput| {
                    let caller = Arc::clone(&caller);
                    async move {
                        assert!(caller.write(line.as_ref().to_vec()).await);
                    }
                },
                || {},
            )
        },
    ))
    .await;
    assert_eq!(code, 0);
    assert_eq!(started.elapsed(), delay);
    assert_eq!(*probe.bytes.lock().unwrap(), b"first\nsecond\nanswer\n");
    assert!(probe.dropped.load(std::sync::atomic::Ordering::SeqCst));
}

/// An output line is one line: a line feed or a carriage return inside a plane's bytes is refused (nothing is
/// written and the session goes on), one trailing line feed is the line's own end, and the next good line goes out
/// alone.
#[tokio::test(start_paused = true)]
async fn an_output_line_holding_a_line_break_is_refused_and_the_next_goes_out_alone() {
    let probe = Arc::new(OutputProbe::default());
    let writer = ProbeWriter::new(&probe, IoOutcome::Ready, IoOutcome::Ready);
    let code = shutdown_result(run_io(
        TEST_CARRIER,
        &b"go\n"[..],
        writer,
        ProcessAdmission::new(0),
        std::future::pending::<()>(),
        |caller| {
            (
                move |_line: OwnedInput| {
                    let caller = Arc::clone(&caller);
                    async move {
                        for refused in [
                            b"two\nlines".as_slice(),
                            b"two\n\n",
                            b"a\rreturn",
                            b"a return\r",
                            b"a return\r\n",
                        ] {
                            assert!(
                                !caller.write(refused.to_vec()).await,
                                "{refused:?} is not one line"
                            );
                            assert!(!caller.emit(refused), "{refused:?} is not one line");
                        }
                        assert!(caller.write(b"{\"id\":1}".to_vec()).await);
                        assert!(caller.emit(b"ends\n"));
                    }
                },
                || {},
            )
        },
    ))
    .await;
    assert_eq!(code, 0, "a refused line does not end the session");
    assert_eq!(*probe.bytes.lock().unwrap(), b"{\"id\":1}\nends\n");
}

#[tokio::test(start_paused = true)]
async fn units_and_output_share_one_shutdown_deadline() {
    let probe = Arc::new(OutputProbe::default());
    let writer = ProbeWriter::new(&probe, IoOutcome::Pending, IoOutcome::Ready);
    let answered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&answered);
    let started = tokio::time::Instant::now();
    let code = shutdown_result(run_io(
        TEST_CARRIER,
        &b"answer\n"[..],
        writer,
        ProcessAdmission::new(0),
        std::future::pending::<()>(),
        |caller| {
            (
                move |line: OwnedInput| {
                    let caller = Arc::clone(&caller);
                    let flag = Arc::clone(&flag);
                    async move {
                        tokio::time::sleep(busbar_kernel::detached::DETACHED_DRAIN_GRACE / 2).await;
                        assert!(caller.write(line.as_ref().to_vec()).await);
                        flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                },
                || {},
            )
        },
    ))
    .await;
    assert_ne!(code, 0);
    assert_eq!(
        started.elapsed(),
        busbar_kernel::detached::DETACHED_DRAIN_GRACE
    );
    assert!(answered.load(std::sync::atomic::Ordering::SeqCst));
    assert!(probe.write_polled.load(std::sync::atomic::Ordering::SeqCst));
    assert!(probe.dropped.load(std::sync::atomic::Ordering::SeqCst));
}

#[tokio::test(start_paused = true)]
async fn writer_errors_and_panics_end_the_serve_without_repolling_a_finished_join() {
    for at_eof in [true, false] {
        for (write, flush, expected) in [
            (
                IoOutcome::Error,
                IoOutcome::Ready,
                std::io::ErrorKind::BrokenPipe,
            ),
            (
                IoOutcome::Panic,
                IoOutcome::Ready,
                std::io::ErrorKind::Other,
            ),
            (
                IoOutcome::Ready,
                IoOutcome::Error,
                std::io::ErrorKind::BrokenPipe,
            ),
            (
                IoOutcome::Ready,
                IoOutcome::Panic,
                std::io::ErrorKind::Other,
            ),
        ] {
            let probe = Arc::new(OutputProbe::default());
            let writer = ProbeWriter::new(&probe, write, flush);
            let (held, reader) = tokio::io::duplex(1);
            let mut held = Some(held);
            if at_eof {
                drop(held.take());
            }
            let mut failure = None;
            let started = tokio::time::Instant::now();
            let code = shutdown_result(run_io(
                TEST_CARRIER,
                reader,
                writer,
                ProcessAdmission::new(0),
                std::future::pending::<()>(),
                |caller| {
                    failure = Some(Arc::clone(&caller.failure));
                    caller
                        .out
                        .try_send(output_line(QUEUED_LINE).into())
                        .unwrap();
                    (|_| std::future::ready(()), || {})
                },
            ))
            .await;
            assert_ne!(code, 0);
            assert_eq!(started.elapsed(), std::time::Duration::ZERO);
            let failure = failure.unwrap();
            let recorded = failure.0.lock().unwrap();
            let (direction, error) = recorded.as_ref().unwrap();
            assert_eq!(*direction, "output");
            assert_eq!(error.kind(), expected);
            assert!(probe.dropped.load(std::sync::atomic::Ordering::SeqCst));
        }
    }
}

struct FailedReader;

impl AsyncRead for FailedReader {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::ErrorKind::PermissionDenied.into()))
    }
}

#[tokio::test(start_paused = true)]
async fn an_existing_input_error_survives_the_output_drain_timeout() {
    let probe = Arc::new(OutputProbe::default());
    let writer = ProbeWriter::new(&probe, IoOutcome::Pending, IoOutcome::Ready);
    let mut failure = None;
    let code = shutdown_result(run_io(
        TEST_CARRIER,
        FailedReader,
        writer,
        ProcessAdmission::new(0),
        std::future::pending::<()>(),
        |caller| {
            failure = Some(Arc::clone(&caller.failure));
            caller
                .out
                .try_send(output_line(QUEUED_LINE).into())
                .unwrap();
            (|_| std::future::ready(()), || {})
        },
    ))
    .await;
    assert_ne!(code, 0);
    let failure = failure.unwrap();
    let recorded = failure.0.lock().unwrap();
    let (direction, error) = recorded.as_ref().unwrap();
    assert_eq!(*direction, "input");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(probe.dropped.load(std::sync::atomic::Ordering::SeqCst));
}

/// IF §12.23 rule 1: the line carrier binds the one ROUTE_LINE route across the served plane instances; none = no
/// line serving, two or more = refused at start naming both configured instance names.
#[test]
fn the_one_line_plane_is_bound_and_two_are_refused_naming_both() {
    assert_eq!(one_line_plane(&[]), Ok(None));
    assert_eq!(
        one_line_plane(&[("plane-b", false), ("plane-a", true)]),
        Ok(Some(1))
    );
    assert_eq!(one_line_plane(&[("plane-b", false)]), Ok(None));
    let refusal = one_line_plane(&[("plane-a", true), ("plane-b", false), ("plane-a-2", true)])
        .expect_err("two line planes are ambiguous");
    assert!(refusal.contains("`plane-a`"), "{refusal}");
    assert!(refusal.contains("`plane-a-2`"), "{refusal}");
    assert!(refusal.contains("first line"), "{refusal}");
}

#[tokio::test(start_paused = true)]
async fn a_blocked_output_backpressures_answer_futures() {
    let probe = Arc::new(OutputProbe::default());
    let writer = ProbeWriter::new(&probe, IoOutcome::Pending, IoOutcome::Ready);
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let (completed, mut completions) = mpsc::channel(32);
    let input = b"x\n".repeat(32);
    let service = tokio::spawn(async move {
        run_io(
            TEST_CARRIER,
            std::io::Cursor::new(input),
            writer,
            ProcessAdmission::new(0),
            async {
                let _ = stopped.await;
            },
            |caller| {
                (
                    move |line: OwnedInput| {
                        let caller = Arc::clone(&caller);
                        let completed = completed.clone();
                        async move {
                            if caller.write(line.as_ref().to_vec()).await {
                                let _ = completed.send(()).await;
                            }
                        }
                    },
                    || {},
                )
            },
        )
        .await
    });
    // One line can sit in the writer and sixteen in the bounded queue. The next
    // answer must remain pending while stdout cannot make progress.
    let mut completed = 0;
    let overflow = tokio::time::timeout(std::time::Duration::from_millis(1), async {
        for _ in 0..LINE_OUTPUT_QUEUE_CAPACITY + 2 {
            completions.recv().await.expect("answer completion");
            completed += 1;
        }
    })
    .await;
    let _ = stop.send(());
    let code = service.await.unwrap();
    assert_ne!(code, 0, "the blocked writer cannot report a clean drain");
    assert_eq!(
        completed,
        LINE_OUTPUT_QUEUE_CAPACITY + 1,
        "the writer and the bounded queue both accepted answers"
    );
    assert!(overflow.is_err(), "the next answer waits for capacity");
}

#[tokio::test]
async fn synchronous_output_overflow_is_observable_and_wakes_the_reader() {
    let mut caller = caller_over(&b""[..]);
    let (out, _held_receiver) = mpsc::channel(1);
    caller.out = out;
    assert!(caller.emit(b"first"));
    assert!(!caller.emit(b"second"));
    // Failure is recorded before waiting, so this proves the notification persists.
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        caller.failure.1.notified(),
    )
    .await
    .unwrap();
    let failure = caller.failure.0.lock().unwrap();
    assert_eq!(
        failure.as_ref().unwrap().1.kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test(start_paused = true)]
async fn inbound_capacity_blocks_the_next_line_until_a_unit_finishes() {
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let (started, mut starts) = mpsc::channel(3);
    let permits = Arc::new(tokio::sync::Semaphore::new(0));
    let release = Arc::clone(&permits);
    let probe = Arc::new(OutputProbe::default());
    let writer = ProbeWriter::new(&probe, IoOutcome::Ready, IoOutcome::Ready);
    let service = tokio::spawn(async move {
        run_io_with_limits(
            TEST_CARRIER,
            &b"one\ntwo\nthree\n"[..],
            writer,
            async {
                let _ = stopped.await;
            },
            move |_| {
                (
                    move |line: OwnedInput| {
                        let started = started.clone();
                        let permits = Arc::clone(&permits);
                        async move {
                            started.send(line.as_ref().to_vec()).await.unwrap();
                            permits.acquire().await.unwrap().forget();
                        }
                    },
                    || {},
                )
            },
            1024,
            ProcessAdmission::new(2),
        )
        .await
    });
    assert_eq!(starts.recv().await.unwrap(), b"one");
    assert_eq!(starts.recv().await.unwrap(), b"two");
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(1), starts.recv())
            .await
            .is_err()
    );
    release.add_permits(1);
    assert_eq!(starts.recv().await.unwrap(), b"three");
    release.add_permits(2);
    let _ = stop.send(());
    assert_eq!(service.await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn stop_wakes_an_input_loop_waiting_for_capacity() {
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let (started, mut starts) = mpsc::channel(1);
    let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let close_flag = Arc::clone(&closed);
    let service = tokio::spawn(async move {
        run_io_with_limits(
            TEST_CARRIER,
            &b"one\ntwo\n"[..],
            tokio::io::sink(),
            async {
                let _ = stopped.await;
            },
            move |_| {
                (
                    move |_| {
                        let started = started.clone();
                        async move {
                            started.send(()).await.unwrap();
                            std::future::pending::<()>().await;
                        }
                    },
                    move || {
                        close_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    },
                )
            },
            1024,
            ProcessAdmission::new(1),
        )
        .await
    });
    starts.recv().await.unwrap();
    stop.send(()).unwrap();
    tokio::time::timeout(busbar_kernel::detached::DETACHED_DRAIN_GRACE * 2, service)
        .await
        .expect("stop must not wait for an inbound permit")
        .unwrap();
    assert!(closed.load(std::sync::atomic::Ordering::SeqCst));
}

#[tokio::test]
async fn callback_overflow_ends_the_line_session_with_failure() {
    let code = run_io_with_limits(
        TEST_CARRIER,
        &b""[..],
        tokio::io::sink(),
        std::future::pending::<()>(),
        |caller| {
            for _ in 0..LINE_OUTPUT_QUEUE_CAPACITY {
                assert!(caller.emit(b"notification"));
            }
            assert!(!caller.emit(b"overflow"));
            (|_| std::future::ready(()), || {})
        },
        1024,
        ProcessAdmission::new(2),
    )
    .await;
    assert_ne!(code, 0);
}

#[tokio::test]
async fn closing_output_wakes_an_async_sender_blocked_on_capacity() {
    let mut caller = caller_over(&b""[..]);
    let (out, receiver) = mpsc::channel(1);
    caller.out = out;
    assert!(caller.write(b"first".to_vec()).await);
    let (waiting, blocked) = tokio::sync::oneshot::channel();
    let sender = tokio::spawn(async move {
        let pending = caller.write(b"second".to_vec());
        tokio::pin!(pending);
        let mut waiting = Some(waiting);
        std::future::poll_fn(|cx| {
            let state = std::future::Future::poll(pending.as_mut(), cx);
            if state.is_pending() {
                if let Some(waiting) = waiting.take() {
                    waiting.send(()).unwrap();
                }
            }
            state
        })
        .await
    });
    let timeout = std::time::Duration::from_secs(1);
    tokio::time::timeout(timeout, blocked)
        .await
        .expect("the sender waits for capacity")
        .expect("the sender reported a pending write");
    drop(receiver);
    assert!(!tokio::time::timeout(timeout, sender)
        .await
        .expect("closing the receiver wakes the blocked sender")
        .unwrap());
}

#[tokio::test]
async fn an_explicit_zero_inbound_limit_keeps_concurrency_unlimited() {
    let (started, mut starts) = mpsc::channel(2);
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let permits = Arc::clone(&release);
    let service = tokio::spawn(async move {
        run_io_with_limits(
            TEST_CARRIER,
            &b"one\ntwo\n"[..],
            tokio::io::sink(),
            std::future::pending::<()>(),
            move |_| {
                (
                    move |_| {
                        let started = started.clone();
                        let permits = Arc::clone(&permits);
                        async move {
                            started.send(()).await.unwrap();
                            permits.acquire().await.unwrap().forget();
                        }
                    },
                    || {},
                )
            },
            1024,
            ProcessAdmission::new(0),
        )
        .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        starts.recv().await.unwrap();
        starts.recv().await.unwrap();
    })
    .await
    .expect("both units start before either finishes");
    release.add_permits(2);
    assert_eq!(service.await.unwrap(), 0);
}

#[tokio::test]
async fn network_retirement_wakes_stdio_without_a_local_unit_completion() {
    let budget = ProcessAdmission::new(1);
    let network = budget.try_enter(AdmissionClass::Data).unwrap();
    let operator = budget.try_enter(AdmissionClass::Operator).unwrap();
    let service_budget = Arc::clone(&budget);
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let (started, mut starts) = mpsc::channel(1);
    let service = tokio::spawn(async move {
        run_io_with_limits(
            TEST_CARRIER,
            &b"one\n"[..],
            tokio::io::sink(),
            async {
                let _ = stopped.await;
            },
            move |_| {
                (
                    move |line| {
                        let started = started.clone();
                        async move {
                            started.send(line).await.unwrap();
                        }
                    },
                    || {},
                )
            },
            1024,
            service_budget,
        )
        .await
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(10), starts.recv())
            .await
            .is_err()
    );
    drop(network);
    let line = tokio::time::timeout(std::time::Duration::from_secs(1), starts.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(line.as_ref(), b"one");
    stop.send(()).unwrap();
    assert_eq!(service.await.unwrap(), 0);
    assert!(
        budget.try_enter(AdmissionClass::Data).is_err(),
        "retained input outlives the answer task"
    );
    drop(line);
    assert!(budget.try_enter(AdmissionClass::Data).is_ok());
    drop(operator);
}

#[tokio::test]
async fn cancelling_a_partial_actual_line_returns_its_payload_credit() {
    let budget = ProcessAdmission::new(2);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let (mut input, reader) = tokio::io::duplex(32);
    let caller = caller_over(reader);
    let mut read = Box::pin(caller.read_input(request.clone()));
    input.write_all(b"abc").await.unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(10), &mut read)
            .await
            .is_err()
    );
    let remaining = request.try_reserve(224 * 1024 * 1024 - 3).unwrap();
    assert!(
        request.try_reserve(1).is_err(),
        "partial payload is already charged"
    );
    drop(read);
    let returned = request
        .try_reserve(3)
        .expect("cancellation retires the actual partial buffer");
    drop(returned);
    drop(remaining);
}

#[tokio::test]
async fn stopping_stdio_waiting_on_network_capacity_has_no_local_task_dependency() {
    let budget = ProcessAdmission::new(1);
    let network = budget.try_enter(AdmissionClass::Data).unwrap();
    let service_budget = Arc::clone(&budget);
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let service = tokio::spawn(async move {
        run_io_with_limits(
            TEST_CARRIER,
            &b"unread\n"[..],
            tokio::io::sink(),
            async {
                let _ = stopped.await;
            },
            |_| {
                (
                    |_| async {
                        panic!("capacity does not admit a line");
                    },
                    || {},
                )
            },
            1024,
            service_budget,
        )
        .await
    });
    tokio::task::yield_now().await;
    stop.send(()).unwrap();
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(1), service)
            .await
            .unwrap()
            .unwrap(),
        0
    );
    drop(network);
    assert!(budget.try_enter(AdmissionClass::Data).is_ok());
}

#[tokio::test]
async fn one_slot_stdio_admits_its_one_line_and_holds_no_waiter_after_it() {
    // PM ruling D-ADMIT: a limit of one admits exactly one Data line on the stdio read loop (the
    // Operator reserve sits above it, CAPACITY-SHED-b), and the slot is free again once the
    // session ends.
    let budget = ProcessAdmission::new(1);
    let answered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&answered);
    let code = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        run_io_with_limits(
            TEST_CARRIER,
            &b"unread\n"[..],
            tokio::io::sink(),
            std::future::pending::<()>(),
            move |_| {
                (
                    move |_| {
                        let counted = Arc::clone(&counted);
                        async move {
                            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                    },
                    || {},
                )
            },
            1024,
            Arc::clone(&budget),
        ),
    )
    .await
    .unwrap();
    assert_eq!(code, 0);
    assert_eq!(answered.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(budget.try_enter(AdmissionClass::Data).is_ok());
    assert!(budget.try_enter(AdmissionClass::Operator).is_ok());
}

#[tokio::test]
async fn a_unit_completion_does_not_discard_an_actual_partial_line() {
    let budget = ProcessAdmission::new(3);
    let (mut input, reader) = tokio::io::duplex(64);
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let (started, mut starts) = mpsc::channel(2);
    let release = Arc::new(tokio::sync::Notify::new());
    let release_first = Arc::clone(&release);
    let service = tokio::spawn(async move {
        run_io_with_limits(
            TEST_CARRIER,
            reader,
            tokio::io::sink(),
            async {
                let _ = stopped.await;
            },
            move |_| {
                (
                    move |line: OwnedInput| {
                        let started = started.clone();
                        let release_first = Arc::clone(&release_first);
                        async move {
                            let first = line.as_ref() == b"first";
                            started.send(line.as_ref().to_vec()).await.unwrap();
                            if first {
                                release_first.notified().await;
                            }
                        }
                    },
                    || {},
                )
            },
            1024,
            budget,
        )
        .await
    });
    input.write_all(b"first\npart").await.unwrap();
    assert_eq!(starts.recv().await.unwrap(), b"first");
    // Ensure the second read is pending with a nonempty buffer before the first unit ends.
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(10), starts.recv())
            .await
            .is_err()
    );
    release.notify_one();
    tokio::task::yield_now().await;
    input.write_all(b"ial\n").await.unwrap();
    assert_eq!(starts.recv().await.unwrap(), b"partial");
    stop.send(()).unwrap();
    assert_eq!(service.await.unwrap(), 0);
}

#[tokio::test]
async fn output_failure_cancels_a_global_waiter_without_local_units() {
    let budget = ProcessAdmission::new(1);
    let network = budget.try_enter(AdmissionClass::Data).unwrap();
    let probe = Arc::new(OutputProbe::default());
    let writer = ProbeWriter::new(&probe, IoOutcome::Error, IoOutcome::Ready);
    let code = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        run_io_with_limits(
            TEST_CARRIER,
            &b"unread\n"[..],
            writer,
            std::future::pending::<()>(),
            |caller| {
                caller
                    .out
                    .try_send(output_line(QUEUED_LINE).into())
                    .unwrap();
                (
                    |_| async {
                        panic!("a network-owned slot does not admit stdio");
                    },
                    || {},
                )
            },
            1024,
            Arc::clone(&budget),
        ),
    )
    .await
    .unwrap();
    assert_ne!(code, 0);
    assert!(probe.dropped.load(std::sync::atomic::Ordering::SeqCst));
    assert!(budget.try_enter(AdmissionClass::Data).is_err());
    drop(network);
    assert!(
        budget.try_enter(AdmissionClass::Data).is_ok(),
        "the cancelled waiter retained no permit"
    );
}

#[tokio::test]
async fn a_panicked_line_returns_failure_after_input_ends() {
    let code = run_io(
        TEST_CARRIER,
        &b"one\n"[..],
        tokio::io::sink(),
        ProcessAdmission::new(0),
        std::future::pending::<()>(),
        |_| {
            (
                |_: OwnedInput| async { panic!("fixture worker panic") },
                || {},
            )
        },
    )
    .await;
    assert_eq!(code, 1);
}

/// R12-NARROW (reviewer 1, RULED 06:27 (3)): a line is charged only the fee units its plane
/// declares, never a zero-priced leg of one it does not, as a mounted route is (75b52e72ec). A
/// plane declaring `per_request` alone among its usage classes, priced `per_request` 3 and no
/// session fee: its line's admission records the `per_request` leg and no `per_session` leg.
#[tokio::test]
async fn a_line_of_a_plane_declaring_only_per_request_is_charged_no_per_session_leg() {
    use busbar_kernel::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
    use busbar_kernel_ledger::cost::{plane_fee_lane, PlaneFees, PER_REQUEST, PER_SESSION};
    use std::collections::BTreeMap;

    let groups = BTreeMap::from([(
        "g".to_string(),
        GroupCfg {
            limits: vec![LimitCfg {
                of: None,
                metric: LimitMetric::Budget,
                amount: 1_000,
                per: Some(LimitWindow::Total),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..GroupCfg::default()
        },
    )]);
    let cost = busbar_kernel::cost::CostBasis::resolve_parts(None, 0, &groups).with_plane_fees(
        &BTreeMap::from([(
            "tools".to_string(),
            PlaneFees {
                per_request: 3,
                per_session: 0,
            },
        )]),
    );
    let gov = busbar_kernel::governance::GovState::new_with_core(
        crate::root::real_store::core().await,
        None,
        None,
    )
    .await
    .unwrap();
    let key = busbar_contract::records::VirtualKey {
        id: "k".into(),
        enabled: true,
        group: Some("g".into()),
        ..Default::default()
    };
    let lane = busbar_kernel::plane_driver::port::PortSeat::instance_lane("tools");
    // The plane's declared fee units (its driver's, decided as it binds): per_request alone.
    let declared = busbar_kernel::auth::route_record::FeeUnits::REQUEST;

    let _grant = admit_line_on(&gov, &cost, &key, lane.as_str(), declared)
        .await
        .expect("the line is admitted");

    let rows = gov
        .bucket_lane_tokens_async(
            "group:g@total",
            busbar_kernel::governance::WINDOW_TOTAL,
            busbar_kernel::store::now(),
        )
        .await
        .unwrap();
    let fee_lane = plane_fee_lane("tools");
    let fee_row = rows
        .iter()
        .find(|(at, _)| *at == fee_lane)
        .map(|(_, units)| units)
        .expect("the plane's fee lane");
    assert_eq!(
        fee_row.get(PER_REQUEST),
        Some(&busbar_contract::count::Count::ONE),
        "the per_request leg is recorded"
    );
    assert!(
        !fee_row.contains_key(PER_SESSION),
        "no per_session leg on a plane that declares none: {fee_row:?}"
    );
}

/// LINE_OUTPUT_QUEUE_CAPACITY is 16: with a reader that never drains the output, exactly 16 answer
/// lines queue and the 17th is refused, which ends the line session with a failure.
#[tokio::test]
async fn line_output_queue_capacity_holds_16_lines() {
    assert_eq!(LINE_OUTPUT_QUEUE_CAPACITY, 16);
    let code = run_io_with_limits(
        TEST_CARRIER,
        &b""[..],
        tokio::io::sink(),
        std::future::pending::<()>(),
        |caller| {
            for line in 0..16 {
                assert!(
                    caller.emit(b"notification"),
                    "line {} of 16 queues",
                    line + 1
                );
            }
            assert!(!caller.emit(b"seventeenth"), "the 17th line is refused");
            (|_| std::future::ready(()), || {})
        },
        1024,
        ProcessAdmission::new(2),
    )
    .await;
    assert_ne!(code, 0, "the refused line ends the session as a failure");
}
