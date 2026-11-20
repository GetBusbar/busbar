// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll};

use super::IoCompat;

/// A stream of either family that takes every write whole and records each call's slices.
#[derive(Default)]
struct Recorder {
    calls: Vec<Vec<Vec<u8>>>,
}

impl Recorder {
    fn take(&mut self, slices: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        self.calls
            .push(slices.iter().map(|slice| slice.to_vec()).collect());
        Poll::Ready(Ok(slices.iter().map(|slice| slice.len()).sum()))
    }
}

impl tokio::io::AsyncWrite for Recorder {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        self.get_mut().take(&[IoSlice::new(b)])
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().take(slices)
    }
    fn is_write_vectored(&self) -> bool {
        true
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The `futures` twin of [`Recorder`].
#[derive(Default)]
struct FuturesRecorder(Recorder);

impl futures::io::AsyncWrite for FuturesRecorder {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        self.get_mut().0.take(&[IoSlice::new(b)])
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().0.take(slices)
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

const HEAD: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n";

fn whole() -> Vec<Vec<u8>> {
    vec![HEAD.to_vec(), b"ok".to_vec()]
}

#[tokio::test]
async fn a_tokio_stream_seen_as_futures_takes_a_vectored_write_whole() {
    use futures::io::AsyncWriteExt;
    let mut io = IoCompat::new(Recorder::default());
    let took = io
        .write_vectored(&[IoSlice::new(HEAD), IoSlice::new(b"ok")])
        .await
        .expect("write");
    assert_eq!(took, HEAD.len() + 2);
    assert_eq!(
        io.into_inner().calls,
        vec![whole()],
        "one call, both slices"
    );
}

#[tokio::test]
async fn a_futures_stream_seen_as_tokio_takes_a_vectored_write_whole() {
    use tokio::io::AsyncWriteExt;
    let mut io = IoCompat::new(FuturesRecorder::default());
    assert!(tokio::io::AsyncWrite::is_write_vectored(&io));
    let took = io
        .write_vectored(&[IoSlice::new(HEAD), IoSlice::new(b"ok")])
        .await
        .expect("write");
    assert_eq!(took, HEAD.len() + 2);
    assert_eq!(
        io.into_inner().0.calls,
        vec![whole()],
        "one call, both slices"
    );
}

#[tokio::test]
async fn reads_cross_both_ways_as_compat_reads_them() {
    // tokio stream read through futures' trait.
    let mut tokio_side = IoCompat::new(&b"hello"[..]);
    let mut bytes = [0; 8];
    let n = futures::io::AsyncReadExt::read(&mut tokio_side, &mut bytes)
        .await
        .expect("read");
    assert_eq!(&bytes[..n], b"hello");
    // futures stream read through tokio's trait, round trip included.
    let mut round = IoCompat::new(IoCompat::new(&b"world"[..]));
    let mut text = String::new();
    tokio::io::AsyncReadExt::read_to_string(&mut round, &mut text)
        .await
        .expect("read");
    assert_eq!(text, "world");
}
