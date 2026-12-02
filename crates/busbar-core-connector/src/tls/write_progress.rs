// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Preserve crypto-owned write evidence across every outer TLS poll result.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use busbar_contract::crypto::tls::write_progress::{
    self as crypto, WriteProgress, WriteTrackingFault, WriteTrackingLimits,
};
use busbar_contract::response_delivery::{CarrierFault, CarrierProgress, CarrierProgressReader};
use busbar_contract::storage::StorageCredit;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::io_compat::IoCompat;

/// Field order covers cancellation: destroy the future and all TLS backing before its credit.
pub(super) struct FundedHandshake<F> {
    future: Option<F>,
    credit: Option<StorageCredit>,
}

pub(super) struct FundedStream<I> {
    stream: I,
    credit: StorageCredit,
}

impl<I> FundedStream<I> {
    pub(super) fn stream(&self) -> &I {
        &self.stream
    }
    #[cfg(test)]
    pub(super) fn stream_mut(&mut self) -> &mut I {
        &mut self.stream
    }
}

pub(super) fn handshake<F>(
    credit: StorageCredit,
    create: impl FnOnce() -> F,
) -> FundedHandshake<F> {
    let mut owner = FundedHandshake {
        future: None,
        credit: Some(credit),
    };
    owner.future = Some(create());
    owner
}

impl<F, I> Future for FundedHandshake<F>
where
    F: Future<Output = io::Result<I>> + Unpin,
{
    type Output = io::Result<FundedStream<I>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(future) = self.future.as_mut() else {
            return Poll::Ready(Err(io::Error::other(
                "TLS handshake polled after completion",
            )));
        };
        let outcome = match Pin::new(future).poll(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(outcome) => outcome,
        };
        // The future can retain partial state even after an error; retire it before the refund.
        drop(self.future.take());
        let Some(credit) = self.credit.take() else {
            return Poll::Ready(Err(io::Error::other("TLS handshake lost storage custody")));
        };
        Poll::Ready(outcome.map(|stream| FundedStream { stream, credit }))
    }
}

struct Snapshot(Mutex<CarrierProgress>);

impl CarrierProgressReader for Snapshot {
    fn snapshot(&self) -> CarrierProgress {
        match self.0.lock() {
            Ok(value) => *value,
            Err(poisoned) => {
                let mut value = poisoned.into_inner();
                value.fault.get_or_insert(CarrierFault::Integrity);
                *value
            }
        }
    }
}

fn progress(value: WriteProgress) -> CarrierProgress {
    CarrierProgress {
        accepted_plaintext: value.accepted_plaintext,
        written_plaintext: value.written_plaintext,
        complete_records_plaintext: value.complete_records_plaintext,
        fault: value.fault.map(|fault| match fault {
            WriteTrackingFault::Limit => CarrierFault::Limit,
            WriteTrackingFault::Integrity => CarrierFault::Integrity,
            WriteTrackingFault::WriteZero => CarrierFault::WriteZero,
            WriteTrackingFault::Encryption => CarrierFault::Encryption,
            WriteTrackingFault::Unsupported => CarrierFault::Unsupported,
            WriteTrackingFault::Io => CarrierFault::Io,
        }),
    }
}

/// Exclusive TLS writer. Neither its mutable session nor its raw carrier can escape.
///
/// Output is funded per phase. The plan's fixed part funds record descriptors and chunk slots for
/// life, including their reconstruction after an idle release. Its output part (ciphertext and
/// serialization ceilings) is held
/// from before every call into the session until the session provably holds none of it again
/// ([`crypto::output_retired`]), so an idle session holds only what it uses. The session allocates
/// only inside those calls and never past the plan's limits, so it never allocates unfunded; a call
/// the storage cannot fund is refused before the session runs.
pub(super) struct TrackedTls<IO> {
    stream: tokio_rustls::TlsStream<IO>,
    observation: Arc<Snapshot>,
    // After the stream: the output backing is gone before its funding returns.
    output: Option<StorageCredit>,
    output_bytes: usize,
    // Declared last so TLS record and handshake backing is gone before capacity returns.
    _credit: StorageCredit,
}

impl TrackedTls<IoCompat<crate::raw_progress::TcpCarrier>> {
    /// Observe buffered plaintext before waiting on the carrier; the handshake may have read
    /// the first application record too. Neither check consumes the session's input.
    pub(super) async fn readable(&mut self) -> io::Result<()> {
        let buffered = match &mut self.stream {
            tokio_rustls::TlsStream::Client(stream) => {
                stream.get_mut().1.reader().into_first_chunk().map(|_| ())
            }
            tokio_rustls::TlsStream::Server(stream) => {
                stream.get_mut().1.reader().into_first_chunk().map(|_| ())
            }
        };
        match buffered {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                self.stream.get_ref().0.get_ref().get_ref().readable().await
            }
            result => result,
        }
    }
}

impl<IO> TrackedTls<IO> {
    pub(super) fn new(
        funded: FundedStream<impl Into<tokio_rustls::TlsStream<IO>>>,
        plan: crypto::OutputStoragePlan,
    ) -> io::Result<(Self, Arc<dyn CarrierProgressReader>)> {
        let mut funded = FundedStream {
            stream: funded.stream.into(),
            credit: funded.credit,
        };
        let output_bytes = crypto::output_backing_bytes(&plan)
            .ok_or_else(|| io::Error::other("TLS output plan exceeds the address space"))?;
        let output = funded
            .credit
            .split(output_bytes)
            .map_err(io::Error::other)?;
        let limits = WriteTrackingLimits {
            max_pending_records: plan.limits().pending_records.get(),
        };
        match &mut funded.stream {
            tokio_rustls::TlsStream::Client(client) => crypto::enable(client.get_mut().1, limits),
            tokio_rustls::TlsStream::Server(server) => crypto::enable(server.get_mut().1, limits),
        }
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let initial = crypto::snapshot(funded.stream.get_ref().1)
            .ok_or_else(|| io::Error::other("TLS write tracking did not enable"))?;
        let observation = Arc::new(Snapshot(Mutex::new(progress(initial))));
        let reader: Arc<dyn CarrierProgressReader> = observation.clone();
        let mut tracked = Self {
            stream: funded.stream,
            observation,
            output: Some(output),
            output_bytes,
            _credit: funded.credit,
        };
        // A completed handshake is a resting point: its flight is flushed and the session waits
        // for its peer. Return the output part now, as a read waiting for the peer would, so a
        // connection that is handshaken and then left idle (or waited on for its first record
        // without a read into the session) holds only the fixed part, not the whole plan.
        tracked.settle();
        Ok((tracked, reader))
    }

    /// Hold the plan's output part before a call into the session; refused, the call is not made.
    fn fund(&mut self) -> io::Result<()> {
        if self.output.is_none() {
            let credit = self
                ._credit
                .source()
                .try_reserve(self.output_bytes)
                .map_err(io::Error::other)?;
            self.output = Some(credit);
        }
        Ok(())
    }

    /// After a call: return the output part once the session holds none of its backing.
    fn settle(&mut self) {
        if self.output.is_none() {
            return;
        }
        let retired = match &mut self.stream {
            tokio_rustls::TlsStream::Client(client) => crypto::output_retired(client.get_mut().1),
            tokio_rustls::TlsStream::Server(server) => crypto::output_retired(server.get_mut().1),
        };
        if retired {
            self.output = None;
        }
    }

    fn publish(&self) {
        let mut stored = match self.observation.0.lock() {
            Ok(value) => value,
            Err(poisoned) => {
                let mut value = poisoned.into_inner();
                value.fault.get_or_insert(CarrierFault::Integrity);
                value
            }
        };
        if let Some(current) = crypto::snapshot(self.stream.get_ref().1) {
            let mut current = progress(current);
            current.fault = stored.fault.or(current.fault);
            *stored = current;
        } else {
            stored.fault.get_or_insert(CarrierFault::Integrity);
        }
    }
}

impl<IO> Drop for TrackedTls<IO> {
    fn drop(&mut self) {
        self.publish();
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> TrackedTls<IO> {
    /// One funded call into the session. `rest` says the caller has reached a resting point (a
    /// read waiting for the peer, a completed flush or shutdown): only then is the output part
    /// offered back, so a busy connection is not refunded and charged again between its writes.
    fn funded<T>(
        &mut self,
        call: impl FnOnce(Pin<&mut tokio_rustls::TlsStream<IO>>) -> Poll<io::Result<T>>,
        rest: impl FnOnce(&Poll<io::Result<T>>) -> bool,
    ) -> Poll<io::Result<T>> {
        if let Err(error) = self.fund() {
            return Poll::Ready(Err(error));
        }
        let result = call(Pin::new(&mut self.stream));
        if rest(&result) {
            self.settle();
        }
        self.publish();
        result
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for TrackedTls<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.funded(
            |mut stream| {
                let read = stream.as_mut().poll_read(cx, buf);
                answer_read(stream, cx, read)
            },
            Poll::is_pending,
        )
    }
}

/// Send what the session queued while reading. rustls answers some records itself: a TLS 1.2
/// renegotiation request with a no_renegotiation warning (RFC 5246 section 7.2.2), and a broken
/// record with its fatal alert (RFC 8446 section 6.2). tokio-rustls's read path never writes the
/// warning and makes only one best-effort write of the alert, so the answer waited for a write
/// that a connection waiting for its peer never makes, and the peer waited for the answer. A
/// TLS 1.3 KeyUpdate(update_requested) is answered only at the next write (RFC 8446 section
/// 4.6.3), so it is moved to the send queue first.
/// The read's own result wins: data already read is returned even if this flush fails (the next
/// write reports the failure), and a read error is returned as it was. A read still waiting for
/// its peer returns a failed flush, because the connection cannot answer any more.
fn answer_read<IO: AsyncRead + AsyncWrite + Unpin>(
    mut stream: Pin<&mut tokio_rustls::TlsStream<IO>>,
    cx: &mut Context<'_>,
    read: Poll<io::Result<()>>,
) -> Poll<io::Result<()>> {
    // A KeyUpdate answer waits for the next write; a server waiting for its peer makes none.
    match stream.as_mut().get_mut() {
        tokio_rustls::TlsStream::Client(client) => {
            crypto::queue_key_update_answer(client.get_mut().1)
        }
        tokio_rustls::TlsStream::Server(server) => {
            crypto::queue_key_update_answer(server.get_mut().1)
        }
    }
    if !(*stream).get_ref().1.wants_write() {
        return read;
    }
    let sent = match stream.as_mut().get_mut() {
        tokio_rustls::TlsStream::Client(client) => {
            let (io, session) = client.get_mut();
            send_queued(io, &mut **session, cx)
        }
        tokio_rustls::TlsStream::Server(server) => {
            let (io, session) = server.get_mut();
            send_queued(io, &mut **session, cx)
        }
    };
    match (read, sent) {
        (Poll::Pending, Poll::Ready(Err(error))) => Poll::Ready(Err(error)),
        (read, _) => read,
    }
}

/// Write the session's queued records straight to the carrier until none is left. tokio-rustls's
/// flush first flushes the session's plaintext writer, which refuses once the session has failed,
/// so the rest of a fatal alert its read wrote in part never left.
fn send_queued<IO: AsyncWrite + Unpin, D>(
    io: &mut IO,
    session: &mut rustls::ConnectionCommon<D>,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    let mut carrier = PollWriter { io, cx };
    while session.wants_write() {
        match session.write_tls(&mut carrier) {
            Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
            Err(error) => return Poll::Ready(Err(error)),
        }
    }
    Pin::new(&mut *carrier.io).poll_flush(carrier.cx)
}

/// A carrier write in a poll: `Pending` is `WouldBlock` to rustls's `write_tls`.
struct PollWriter<'a, 'c, IO> {
    io: &'a mut IO,
    cx: &'a mut Context<'c>,
}

impl<IO: AsyncWrite + Unpin> io::Write for PollWriter<'_, '_, IO> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write(self.cx, bytes) {
            Poll::Ready(written) => written,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match Pin::new(&mut *self.io).poll_flush(self.cx) {
            Poll::Ready(flushed) => flushed,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TrackedTls<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.funded(|stream| stream.poll_write(cx, bytes), |_| false)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.funded(|stream| stream.poll_write_vectored(cx, slices), |_| false)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.funded(|stream| stream.poll_flush(cx), Poll::is_ready)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.funded(|stream| stream.poll_shutdown(cx), Poll::is_ready)
    }
}
