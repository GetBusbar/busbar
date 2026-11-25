// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

use busbar_kernel::channels::frame::{stays_one_message, Framing};
use busbar_kernel::limits::process_admission::{
    AdmissionClass, OwnedInput, ProcessAdmission, RequestLease,
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex as AsyncMutex};

#[cfg(test)]
pub(crate) use crate::root::off_path::serve_lines::env_credential;
#[cfg(test)]
use crate::root::off_path::serve_lines::one_line_plane;
pub(crate) use crate::root::off_path::serve_lines::serve_lines;
#[cfg(test)]
pub(crate) use crate::root::off_path::serve_lines::session;

/// The label a MIN-3 line session is bound and logged under: the process's own stdin/stdout (IF §12.23).
pub(crate) const PORT_LINE_CARRIER: &str = "stdio";

pub(crate) struct LineCaller<R> {
    lines: AsyncMutex<tokio::io::BufReader<R>>,
    max_line: usize,
    out: mpsc::Sender<bytes::Bytes>,
    failure: Arc<IoFailure>,
    /// Cancelled once core stops reading (EOF, a read or write failure, shutdown): a line already
    /// answered whose session is still held (a subscription's watcher) then has nothing left that
    /// the caller reads, and ends at once instead of at the drain's deadline.
    input_over: tokio_util::sync::CancellationToken,
}

/// Complete output lines awaiting the writer; individual body sizing is separate.
const LINE_OUTPUT_QUEUE_CAPACITY: usize = 16;

/// `bytes`, already judged [`one_line`], as one newline-terminated output line: allocated here at its final
/// size, moved to the writer, and freed by the writer once it is written.
fn output_line(bytes: &[u8]) -> Vec<u8> {
    let terminator: &[u8] = if bytes.ends_with(b"\n") { b"" } else { b"\n" };
    let mut line = Vec::with_capacity(bytes.len() + terminator.len());
    line.extend_from_slice(bytes);
    line.extend_from_slice(terminator);
    line
}

#[derive(Default)]
struct IoFailure(
    std::sync::Mutex<Option<(&'static str, std::io::Error)>>,
    tokio::sync::Notify,
);

impl IoFailure {
    fn record(&self, direction: &'static str, error: std::io::Error) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert((direction, error));
        // A permit persists even when the input loop has not started waiting yet.
        self.1.notify_one();
    }

    fn report(&self) -> bool {
        let failure = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((direction, error)) = failure.as_ref() {
            eprintln!("busbar: line {direction} failed: {error}");
            true
        } else {
            false
        }
    }
}

impl<R> LineCaller<R> {
    /// A plane's answer `line`, judged [`one_line`], moved to the writer as one output line; waits
    /// while the writer's queue is full. `false` = refused (not one line) or the writer is gone.
    async fn write(&self, line: impl Into<bytes::Bytes>) -> bool {
        let line = line.into();
        if !one_line(&line) {
            return false;
        }
        self.out.send(line).await.is_ok()
    }

    /// A refused line (not one line) is not written and does not end the session.
    fn emit(&self, bytes: &[u8]) -> bool {
        if !one_line(bytes) {
            return false;
        }
        match self.out.try_send(output_line(bytes).into()) {
            Ok(()) => true,
            Err(error) => {
                let kind = match error {
                    mpsc::error::TrySendError::Full(_) => std::io::ErrorKind::WouldBlock,
                    mpsc::error::TrySendError::Closed(_) => std::io::ErrorKind::BrokenPipe,
                };
                self.failure.record(
                    "output",
                    std::io::Error::new(kind, "line output queue unavailable"),
                );
                false
            }
        }
    }
}

/// Whether a plane's `bytes` go out as one line of standard output: one trailing `\n` is the line's own end; any
/// other `\n`, or any `\r` (a universal-newline reader ends a line on a lone `\r`), would make the caller read more
/// than one line. A refused line is counted and logged.
fn one_line(bytes: &[u8]) -> bool {
    let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if stays_one_message(Framing::Ndjson, body) {
        return true;
    }
    metrics::counter!(busbar_kernel::snapshot::LINE_BREAK_REFUSED_TOTAL).increment(1);
    tracing::warn!(
        len = bytes.len(),
        "an output line holding a line break was refused"
    );
    false
}

impl<R: AsyncRead + Unpin + Send> LineCaller<R> {
    async fn read_input(&self, request: RequestLease) -> Option<OwnedInput> {
        let mut reader = self.lines.lock().await;
        // The line's own buffer: it grows as the line is read and moves to the plane with the line.
        // A blank line reuses it for the next read.
        let mut buf = request.adopt_input(Vec::new()).ok()?;
        loop {
            buf.clear();
            match read_line(&mut *reader, &mut buf, self.max_line).await {
                Ok(0) => return None,
                Err(error) => {
                    self.failure.record("input", error);
                    return None;
                }
                Ok(_) => {}
            }
            let line = trim(buf.as_ref()).len();
            if line != 0 {
                buf.truncate(line);
                return Some(buf);
            }
        }
    }
}

/// IF §12.23 over the plane port: the one `ROUTE_LINE` plane's lines go to `PortSeat::answer_line` with the
/// carrier id in `PlaneReq.carrier`; on EOF, a write failure or shutdown core stops reading, ends the in-flight
/// lines, closes the writer, and then calls `admin(ADMIN_CARRIER_END)` once.
pub(crate) async fn serve_port_lines<R, W, S>(
    seat: busbar_kernel::plane_driver::port::PortSeat,
    app: Arc<busbar_kernel::state::AppHandle>,
    reader: R,
    writer: W,
    admission: Arc<ProcessAdmission>,
    stop: S,
) -> i32
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
    S: std::future::Future<Output = ()>,
{
    // The session opens once, off the request path: its credential, admission and line caller.
    let line_caller = match crate::root::off_path::serve_lines::open_port_line_session(
        &app,
        seat.instance.as_str(),
        seat.audience.as_deref(),
        &admission,
    )
    .await
    {
        Ok(line_caller) => line_caller,
        Err(code) => return code,
    };
    let driver = Arc::clone(&seat.driver);
    let opened: Arc<std::sync::OnceLock<std::num::NonZeroU64>> = Arc::default();
    let opened_here = Arc::clone(&opened);
    let open_driver = Arc::clone(&driver);
    let answer_seat = seat.clone();
    // The fee units this plane declares, resolved once for the session: every line is charged
    // those alone (reviewer 1, RULED 06:27 (3)), never re-derived per line.
    let declared =
        busbar_kernel::plane_driver::port_billing::declared_fee_units(&seat.driver.usage_classes());
    let limits_app = Arc::clone(&app);
    let code = run_io(
        PORT_LINE_CARRIER,
        reader,
        writer,
        admission,
        stop,
        move |caller| {
            let sink = Arc::clone(&caller);
            // The carrier session shares the line caller's one principal name.
            let carrier = open_driver.open_carrier(
                &line_caller.caller().principal,
                Arc::new(move |bytes: &[u8]| sink.emit(bytes)),
            );
            let _ = opened_here.set(carrier);
            let requests = std::sync::atomic::AtomicU64::new(1);
            let answer = move |line: OwnedInput| {
                let request_id = requests.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let seat = answer_seat.clone();
                let caller = Arc::clone(&caller);
                let line_caller = line_caller.clone();
                let app = Arc::clone(&limits_app);
                async move {
                    // Every line is one request of its caller: it counts against the caller's group
                    // limits as a data request does, and a blocked line is refused, served nothing.
                    let identity = line_caller.caller();
                    let _grant =
                        match admit_line_limits(&app, identity, seat.lane.as_str(), declared).await {
                            Ok(grant) => {
                                tracing::debug!(
                                    request_id,
                                    lane = seat.lane.as_str(),
                                    governed = grant.is_some(),
                                    bytes = line.as_ref().len(),
                                    "stdio line admitted"
                                );
                                grant
                            }
                            Err(refusal) => {
                                tracing::warn!(
                                    request_id,
                                    lane = seat.lane.as_str(),
                                    bytes = line.as_ref().len(),
                                    "stdio line refused by its group limit"
                                );
                                match Box::pin(seat.refuse_owned_line(
                                    carrier, request_id, line, identity, refusal,
                                ))
                                .await
                                {
                                    Ok(body) if !body.is_empty() => {
                                        let _ = caller.write(body).await;
                                    }
                                    Ok(_) => {}
                                    Err(refused) => {
                                        tracing::warn!(
                                            request_id,
                                            reason = line_failure_kind(&refused),
                                            "a refused line got no answer from its plane"
                                        )
                                    }
                                }
                                return;
                            }
                        };
                    // The answer line goes out at its END; a held session (a subscription's watcher) goes on here
                    // until it ends, or until the input is over once its line is answered.
                    let answered_at = tokio::sync::Notify::new();
                    let answered_at = &answered_at;
                    let writer = &caller;
                    let answered = move |body: bytes::Bytes| async move {
                        if !body.is_empty() {
                            let _ = writer.write(body).await;
                        }
                        answered_at.notify_one();
                    };
                    let held_past_input = async {
                        answered_at.notified().await;
                        caller.input_over.cancelled().await;
                    };
                    let session = seat.answer_admitted_line(
                        carrier,
                        request_id,
                        line,
                        &line_caller,
                        answered,
                    );
                    tokio::select! {
                        biased;
                        result = session => match result {
                            Ok(body) if !body.is_empty() => {
                                let _ = caller.write(body).await;
                            }
                            Ok(_) => {}
                            Err(refused) => {
                                tracing::warn!(request_id, reason = line_failure_kind(&refused), "a line got no answer from its plane")
                            }
                        },
                        () = held_past_input => {}
                    }
                }
            };
            (answer, move || open_driver.close_carrier(carrier))
        },
    )
    .await;
    if let Some(carrier) = opened.get() {
        driver.carrier_ended(*carrier).await;
    }
    code
}

fn line_failure_kind(error: &busbar_kernel::plane_driver::port::LineRefused) -> &'static str {
    use busbar_kernel::plane_driver::port::LineRefused;
    match error {
        LineRefused::NoLineRoute => "no_line_route",
        LineRefused::Capacity => "capacity",
        LineRefused::Session(_) => "session",
        LineRefused::Cancelled => "cancelled",
    }
}

async fn run_io<R, W, S, Open, Answer, Unit, Close>(
    carrier: &str,
    reader: R,
    writer: W,
    admission: Arc<ProcessAdmission>,
    stop: S,
    open: Open,
) -> i32
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
    S: std::future::Future<Output = ()>,
    Open: FnOnce(Arc<LineCaller<R>>) -> (Answer, Close),
    Answer: Fn(OwnedInput) -> Unit,
    Unit: std::future::Future<Output = ()> + Send + 'static,
    Close: FnOnce(),
{
    let limits = busbar_kernel::config::limits::installed();
    let max_line = limits.as_ref().map_or_else(
        busbar_kernel::config::limits::default_request_body_max_bytes,
        |l| l.request_body_max_bytes,
    );
    run_io_with_limits(carrier, reader, writer, stop, open, max_line, admission).await
}

async fn run_io_with_limits<R, W, S, Open, Answer, Unit, Close>(
    carrier: &str,
    reader: R,
    writer: W,
    stop: S,
    open: Open,
    max_line: usize,
    admission: Arc<ProcessAdmission>,
) -> i32
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
    S: std::future::Future<Output = ()>,
    Open: FnOnce(Arc<LineCaller<R>>) -> (Answer, Close),
    Answer: Fn(OwnedInput) -> Unit,
    Unit: std::future::Future<Output = ()> + Send + 'static,
    Close: FnOnce(),
{
    let (out, mut lines_out) = mpsc::channel::<bytes::Bytes>(LINE_OUTPUT_QUEUE_CAPACITY);
    let failure = Arc::new(IoFailure::default());
    let write_failure = Arc::clone(&failure);
    let mut output = std::pin::pin!(async move {
        let mut writer = writer;
        // Each line is freed here, once it has been written.
        while let Some(line) = lines_out.recv().await {
            if let Err(error) = async {
                writer.write_all(&line).await?;
                if !line.ends_with(b"\n") {
                    writer.write_all(b"\n").await?;
                }
                writer.flush().await
            }
            .await
            {
                write_failure.record("output", error);
                return;
            }
        }
        if let Err(error) = writer.flush().await {
            write_failure.record("output", error);
        }
    });
    // Poll output in the session itself. After a held unit consumes the drain grace,
    // closing the last sender must let an idle writer observe EOF immediately,
    // without waiting for another task to be scheduled past the shared deadline.
    let mut written = std::pin::pin!(std::future::poll_fn(|cx| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            std::future::Future::poll(output.as_mut(), cx)
        })) {
            Ok(polled) => polled,
            Err(_) => {
                failure.record("output", std::io::Error::other("line writer panicked"));
                std::task::Poll::Ready(())
            }
        }
    }));
    let caller = Arc::new(LineCaller {
        lines: AsyncMutex::new(tokio::io::BufReader::new(reader)),
        max_line,
        out,
        failure: Arc::clone(&failure),
        input_over: tokio_util::sync::CancellationToken::new(),
    });
    let (answer, close) = open(Arc::clone(&caller));
    let mut units = tokio::task::JoinSet::new();
    let mut stop = std::pin::pin!(stop);
    let mut writer_ended = false;
    loop {
        let request = tokio::select! {
            biased;
            () = &mut stop => break,
            () = failure.1.notified() => break,
            () = &mut written => {
                writer_ended = true;
                break;
            }
            request = supervise(&mut units, &failure, admission.enter(AdmissionClass::Data)) => match request {
                Ok(request) => request,
                Err(_) => {
                    failure.record("input", std::io::Error::new(std::io::ErrorKind::WouldBlock, "the gateway is at input capacity"));
                    break;
                }
            },
        };
        let line = tokio::select! {
            biased;
            () = failure.1.notified() => break,
            () = &mut written => {
                writer_ended = true;
                break;
            }
            line = supervise(&mut units, &failure, next_line(&*caller, request, stop.as_mut())) => line,
        };
        let Some(line) = line else { break };
        let request = line.request().clone();
        let answer = answer(line);
        units.spawn(async move {
            let _request = request;
            answer.await;
        });
    }
    // Reading has stopped: an answered line's held session ends now; an unanswered line has the grace.
    caller.input_over.cancel();

    let deadline = crate::root::off_path::serve_lines::drain_deadline();
    let drained = if writer_ended {
        None
    } else {
        tokio::select! {
            () = &mut written => {
                writer_ended = true;
                None
            }
            ended = drain_units(&mut units, deadline, &failure) => Some(ended),
        }
    };
    let ended = if let Some(ended) = drained {
        ended
    } else {
        let ended = units.len();
        units.abort_all();
        while let Some(result) = units.join_next().await {
            record_unit(result, &failure);
        }
        ended
    };
    if ended > 0 {
        tracing::warn!(
            ended,
            writer_ended,
            "{carrier} serve: remaining units were ended"
        );
    }
    close();
    drop(answer);
    drop(caller);
    if !writer_ended
        && tokio::time::timeout_at(deadline, &mut written)
            .await
            .is_err()
    {
        failure.record(
            "output",
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "output did not drain within the shutdown grace",
            ),
        );
    }
    i32::from(failure.report())
}

async fn next_line<R, S>(
    caller: &LineCaller<R>,
    request: RequestLease,
    stop: std::pin::Pin<&mut S>,
) -> Option<OwnedInput>
where
    R: AsyncRead + Unpin + Send,
    S: std::future::Future<Output = ()>,
{
    tokio::select! {
        biased;
        () = stop => None,
        line = caller.read_input(request) => line,
    }
}

fn record_unit(result: Result<(), tokio::task::JoinError>, failure: &IoFailure) {
    if result.is_err_and(|error| error.is_panic()) {
        failure.record("worker", std::io::Error::other("a line worker panicked"));
    }
}

async fn supervise<F: std::future::Future>(
    units: &mut tokio::task::JoinSet<()>,
    failure: &IoFailure,
    operation: F,
) -> F::Output {
    // A completion does not cancel a partially consumed line or reset the admission wait.
    let mut operation = std::pin::pin!(operation);
    loop {
        tokio::select! {
            biased;
            Some(result) = units.join_next(), if !units.is_empty() => record_unit(result, failure),
            result = &mut operation => return result,
        }
    }
}

async fn drain_units(
    units: &mut tokio::task::JoinSet<()>,
    deadline: tokio::time::Instant,
    failure: &IoFailure,
) -> usize {
    let finished = tokio::time::timeout_at(deadline, async {
        while let Some(result) = units.join_next().await {
            record_unit(result, failure);
        }
    })
    .await;
    if finished.is_ok() {
        return 0;
    }
    let ended = units.len();
    units.abort_all();
    while let Some(result) = units.join_next().await {
        record_unit(result, failure);
    }
    ended
}

async fn read_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    buf: &mut OwnedInput,
    max: usize,
) -> std::io::Result<usize> {
    let mut total = 0usize;
    let mut over = false;
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            if over {
                buf.clear();
            }
            return Ok(total);
        }
        let (take, done) = match chunk.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        if !over && take <= max.saturating_add(2).saturating_sub(buf.len()) {
            buf.try_extend_from_slice(&chunk[..take]).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "the gateway is at input capacity",
                )
            })?;
            let fits = if done {
                trim(buf.as_ref()).len() <= max
            } else {
                buf.len() <= max
                    || (buf.len() == max.saturating_add(1) && buf.as_ref().ends_with(b"\r"))
            };
            if !fits {
                over = true;
                buf.clear();
            }
        } else {
            over = true;
            buf.clear();
        }
        reader.consume(take);
        total += take;
        if done {
            return Ok(total);
        }
    }
}

fn trim(line: &[u8]) -> &[u8] {
    let mut end = line.len();
    while end > 0 && matches!(line[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    &line[..end]
}

#[cfg(test)]
#[path = "tests/serve_lines.rs"]
mod tests;

/// One line's governed admission (a line is one request of its caller, as a data request is): the
/// line caller's admitted key charged against its group's limits (request and token windows,
/// concurrency, budget) on the seat's own lane, as a unit of the seat is admitted
/// (`PortBilling::open`). `Ok(None)`: no key (an anonymous or role-less caller, judged by its
/// route's admission) or no governance (no limits configured). The grant is held while the line is
/// served, so a concurrency slot is freed when it ends; a blocked line is the refusal the native
/// listener answers a blocked data request with, rendered by the plane's line route.
///
/// BUDGET-FLEET-CAP: on a store several nodes may share (any store that is not
/// `Durability::Ephemeral`), admission also requires this node's fleet credit on every capped
/// bucket of the key (`FleetCaps::check`); with no lease it refuses as over the limit with nothing
/// charged. So the credit is topped up first, as every other admission does
/// (`RequestAllocation::prepare_fleet_caps`), for the same lane and clock reading the admission
/// charges, and the claim lock is held through the admission, so two lines in flight cannot both
/// count on the same credit. A failed or exhausted top-up can only refuse the line (logged by the
/// fleet cap, refused here in rate-limit words), never admit one past the fleet's cap. Each line
/// is charged once, by `admit_declared`, for the fee units its plane declares (resolved once per
/// session: no zero-priced leg of one it does not); the top-up charges nothing and claims only
/// when this node's lease is short, exactly as the HTTP and native data admissions do.
async fn admit_line_limits(
    app: &busbar_kernel::state::AppHandle,
    from: &busbar_kernel::plane_driver::port::LineCaller,
    lane: &str,
    declared: busbar_kernel::auth::route_record::FeeUnits,
) -> Result<Option<busbar_kernel::governance::AdmitGrant>, busbar_kernel::refusal::ClientRefusal> {
    let Some(key) = from.admitted.as_deref() else {
        return Ok(None);
    };
    let current = app.load();
    let Some(gov) = current.governance.as_ref() else {
        return Ok(None);
    };
    admit_line_on(gov, &current.cost, key, lane, declared)
        .await
        .map(Some)
}

/// [`admit_line_limits`] on the generation's governance `gov` and cost table `cost`: the fleet
/// credit topped up, then the line charged once, for the fee units its plane declares
/// (`declared`) alone.
async fn admit_line_on(
    gov: &busbar_kernel::governance::GovState,
    cost: &busbar_kernel::cost::CostBasis,
    key: &busbar_contract::records::VirtualKey,
    lane: &str,
    declared: busbar_kernel::auth::route_record::FeeUnits,
) -> Result<busbar_kernel::governance::AdmitGrant, busbar_kernel::refusal::ClientRefusal> {
    let now = busbar_kernel::store::now();
    let claiming = gov.prepare_fleet_admission(cost, key, lane, now).await;
    let admitted = busbar_kernel::plane_driver::port_billing::admit_declared(
        gov, cost, key, lane, now, declared,
    );
    drop(claiming);
    admitted.map_err(|blocked| crate::root::port_mount::blocked_client(&blocked).0)
}
