// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! [`IoCompat`]: tokio's I/O traits over a `futures` stream and the reverse, keeping a vectored
//! write whole.
//!
//! A connection's stream crosses between the two trait families at each layer of its chain (the
//! carrier is tokio's, the transport contract's byte stream and the secured stream are `futures`',
//! a session and rustls drive tokio's). `tokio_util::compat::Compat` forwards a vectored write as
//! the default of each trait does: only its first non-empty slice. A session gives a turn's answer
//! as one vectored write, so through that adapter a small answer's head and body left in two socket
//! writes (SPEED-KEEPALIVE). This adapter forwards `poll_write_vectored` in both directions and is
//! otherwise what `Compat` is: reads fill the caller's buffer, close is shutdown.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{ready, Context, Poll};

/// `inner`'s I/O traits seen through the other family's (see the module documentation).
#[derive(Debug)]
pub struct IoCompat<T> {
    inner: T,
}

impl<T> IoCompat<T> {
    /// Adapt `inner`.
    #[must_use]
    pub fn new(inner: T) -> Self {
        Self { inner }
    }

    /// The adapted stream.
    #[must_use]
    pub fn get_ref(&self) -> &T {
        &self.inner
    }

    /// The adapted stream, mutably.
    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    /// Take the adapted stream back.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: tokio::io::AsyncRead + Unpin> futures::io::AsyncRead for IoCompat<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut filled = tokio::io::ReadBuf::new(bytes);
        ready!(tokio::io::AsyncRead::poll_read(
            Pin::new(&mut self.get_mut().inner),
            cx,
            &mut filled
        ))?;
        Poll::Ready(Ok(filled.filled().len()))
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> futures::io::AsyncWrite for IoCompat<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.get_mut().inner), cx, bytes)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write_vectored(Pin::new(&mut self.get_mut().inner), cx, slices)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.get_mut().inner), cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.get_mut().inner), cx)
    }
}

impl<T: futures::io::AsyncRead + Unpin> tokio::io::AsyncRead for IoCompat<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let unfilled = buffer.initialize_unfilled();
        let n = ready!(futures::io::AsyncRead::poll_read(
            Pin::new(&mut self.get_mut().inner),
            cx,
            unfilled
        ))?;
        buffer.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl<T: futures::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for IoCompat<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        futures::io::AsyncWrite::poll_write(Pin::new(&mut self.get_mut().inner), cx, bytes)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        futures::io::AsyncWrite::poll_write_vectored(
            Pin::new(&mut self.get_mut().inner),
            cx,
            slices,
        )
    }

    /// `futures`' trait cannot say whether its stream writes vectors whole; every stream this
    /// adapter carries in the engine does (the chain above), and a caller that would otherwise copy
    /// its slices into one buffer first gains nothing from doing so here.
    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        futures::io::AsyncWrite::poll_flush(Pin::new(&mut self.get_mut().inner), cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        futures::io::AsyncWrite::poll_close(Pin::new(&mut self.get_mut().inner), cx)
    }
}

#[cfg(test)]
#[path = "tests/io_compat_tests.rs"]
mod tests;
