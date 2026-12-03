// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `busbar-core-connector::tls` — the core-side connection-security seam, folded in

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::sync::Arc;

pub mod client;
pub mod store;
mod write_progress;

#[cfg(test)]
mod write_progress_tests;

#[cfg(test)]
mod funding_tests;

#[cfg(test)]
mod early_data_tests;

#[cfg(test)]
mod linger_tests;

use crate::io_compat::IoCompat;
use busbar_contract::transport::wire::{ConnectionIo, ConnectionSecurity, SecuredIo, SecuredIoFut};
use busbar_kernel::config::secret::SecretResolver;
use busbar_kernel::config::sections::TlsCfg;
use busbar_kernel::config::SecretRef;
use rustls::ServerConfig;

/// BUSBAR'S CLIENT IDENTITY for one destination, from its two secret references: the PEM chain
/// and the PEM private key, parsed once.
pub fn client_identity(
    resolver: &dyn busbar_contract::secret::SecretResolve,
    cert: &SecretRef,
    key: &SecretRef,
) -> Result<busbar_contract::transport::trust::ClientIdentity, String> {
    crate::off_path::tls::client_identity(resolver, cert, key)
}

/// The ALPN ids a TLS listener offers, in its order of preference. The listener's hyper builder
pub(crate) const ALPN_OFFER: [&[u8]; 2] = [ALPN_H2, b"http/1.1"];

/// The ALPN id of HTTP/2 over TLS (RFC 9113 §3.3).
const ALPN_H2: &[u8] = b"h2";

/// The HTTP/2 client connection preface (RFC 9113 §3.4).
const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// A connection whose ALPN is `h2` is KNOWN to be HTTP/2, so RFC 9113 §3.4 governs its first bytes
async fn expect_h2_preface<S: futures::io::AsyncRead + Unpin>(io: &mut S) -> std::io::Result<()> {
    let mut got = [0u8; 24];
    let mut n = 0;
    while n < got.len() {
        let read = futures::io::AsyncReadExt::read(io, &mut got[n..]).await?;
        n += read;
        if read == 0 || got[..n] != H2_PREFACE[..n] {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "an ALPN h2 connection did not open with the HTTP/2 connection preface \
                 (RFC 9113 §3.4); connection closed",
            ));
        }
    }
    Ok(())
}

/// An ALPN-h2 stream whose preface [`expect_h2_preface`] has read: reads hand the preface back
struct Preface<S> {
    io: S,
    replayed: usize,
}

impl<S: futures::io::AsyncRead + Unpin> futures::io::AsyncRead for Preface<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let rest = &H2_PREFACE[self.replayed..];
        if rest.is_empty() {
            return std::pin::Pin::new(&mut self.io).poll_read(cx, buf);
        }
        let n = rest.len().min(buf.len());
        buf[..n].copy_from_slice(&rest[..n]);
        self.replayed += n;
        std::task::Poll::Ready(Ok(n))
    }
}

impl<S: futures::io::AsyncWrite + Unpin> futures::io::AsyncWrite for Preface<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_close(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_close(cx)
    }
}

/// The stream a connection's security hands to its session, over the raw carrier `C`: the carrier
/// itself when served in plaintext, or a TLS session over it. A closed set, so every read and write
/// dispatches by `match`, never through a vtable.
pub struct Secured<C>(Layer<C>);

/// A TLS session as its connection reads and writes it.
type Tracked<C> = IoCompat<write_progress::TrackedTls<IoCompat<C>>>;

enum Layer<C> {
    Plain(C),
    Tls(Box<Tracked<C>>),
    /// ALPN h2: the preface [`expect_h2_preface`] read is handed back first.
    H2(Box<Preface<Tracked<C>>>),
}

/// The connection-security wrap a listener applies to each accepted carrier `C`.
pub type Security<C> = dyn ConnectionSecurity<C, Secured<C>>;

impl<C> Secured<C> {
    /// A connection served in plaintext: its carrier, with no security layer.
    pub fn plain(io: ConnectionIo<C>) -> SecuredIo<Self> {
        SecuredIo::anonymous(ConnectionIo {
            io: Self(Layer::Plain(io.io)),
            progress: io.progress,
            storage: io.storage,
        })
    }

    /// A TLS session over the carrier, as either side completed it.
    fn tls(io: Tracked<C>) -> Self {
        Self(Layer::Tls(Box::new(io)))
    }
}

impl<C> futures::io::AsyncRead for Secured<C>
where
    C: futures::io::AsyncRead + futures::io::AsyncWrite + Unpin,
{
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut self.get_mut().0 {
            Layer::Plain(io) => futures::io::AsyncRead::poll_read(std::pin::Pin::new(io), cx, buf),
            Layer::Tls(io) => {
                futures::io::AsyncRead::poll_read(std::pin::Pin::new(&mut **io), cx, buf)
            }
            Layer::H2(io) => {
                futures::io::AsyncRead::poll_read(std::pin::Pin::new(&mut **io), cx, buf)
            }
        }
    }
}

impl Secured<crate::raw_progress::TcpCarrier> {
    /// Wait for input without reading it out of the secured stream. Already buffered TLS
    /// plaintext and an h2 preface awaiting replay are ready even when the socket is silent.
    pub async fn readable(&mut self) -> std::io::Result<()> {
        match &mut self.0 {
            Layer::Plain(io) => io.get_ref().readable().await,
            Layer::Tls(io) => io.get_mut().readable().await,
            Layer::H2(io) => {
                if io.replayed < H2_PREFACE.len() {
                    Ok(())
                } else {
                    io.io.get_mut().readable().await
                }
            }
        }
    }
}

impl<C> futures::io::AsyncWrite for Secured<C>
where
    C: futures::io::AsyncRead + futures::io::AsyncWrite + Unpin,
{
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut self.get_mut().0 {
            Layer::Plain(io) => {
                futures::io::AsyncWrite::poll_write(std::pin::Pin::new(io), cx, buf)
            }
            Layer::Tls(io) => {
                futures::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut **io), cx, buf)
            }
            Layer::H2(io) => {
                futures::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut **io), cx, buf)
            }
        }
    }
    /// Passed on whole: the trait's default writes only the first slice.
    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut self.get_mut().0 {
            Layer::Plain(io) => {
                futures::io::AsyncWrite::poll_write_vectored(std::pin::Pin::new(io), cx, bufs)
            }
            Layer::Tls(io) => futures::io::AsyncWrite::poll_write_vectored(
                std::pin::Pin::new(&mut **io),
                cx,
                bufs,
            ),
            Layer::H2(io) => futures::io::AsyncWrite::poll_write_vectored(
                std::pin::Pin::new(&mut **io),
                cx,
                bufs,
            ),
        }
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut self.get_mut().0 {
            Layer::Plain(io) => futures::io::AsyncWrite::poll_flush(std::pin::Pin::new(io), cx),
            Layer::Tls(io) => {
                futures::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut **io), cx)
            }
            Layer::H2(io) => futures::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut **io), cx),
        }
    }
    fn poll_close(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut self.get_mut().0 {
            Layer::Plain(io) => futures::io::AsyncWrite::poll_close(std::pin::Pin::new(io), cx),
            Layer::Tls(io) => {
                futures::io::AsyncWrite::poll_close(std::pin::Pin::new(&mut **io), cx)
            }
            Layer::H2(io) => futures::io::AsyncWrite::poll_close(std::pin::Pin::new(&mut **io), cx),
        }
    }
}

/// Construct the rustls [`ServerConfig`] from the operator's [`TlsCfg`], through the crypto
/// backend (`busbar_contract::crypto::tls`), which approves it; returned frozen.
pub fn build_server_config(
    tls: &TlsCfg,
    resolver: &SecretResolver,
) -> Result<Arc<ServerConfig>, String> {
    crate::off_path::tls::build_server_config(tls, resolver)
}

/// The TLS connection-security wrap: runs the rustls server handshake built by
pub struct Tls {
    config: Arc<ServerConfig>,
}

impl Tls {
    /// Wrap an already-built server config for the [`ConnectionSecurity`] seam.
    #[must_use]
    pub fn new(config: Arc<ServerConfig>) -> Self {
        Self { config }
    }
}

impl<C> ConnectionSecurity<C, Secured<C>> for Tls
where
    C: futures::io::AsyncRead + futures::io::AsyncWrite + Send + Unpin + 'static,
{
    fn wrap<'a>(&'a self, io: ConnectionIo<C>) -> SecuredIoFut<'a, Secured<C>> {
        Box::pin(async move {
            let plan = busbar_contract::crypto::tls::write_progress::server_plan(&self.config)
                .map_err(std::io::Error::other)?;
            let credit = io
                .storage
                .try_reserve(plan.requested_bytes())
                .map_err(std::io::Error::other)?;
            let storage = io.storage;
            let tokio_io = IoCompat::new(io.io);
            let acceptor = tokio_rustls::TlsAcceptor::from(self.config.clone());
            let accepting = std::pin::pin!(async {
                match acceptor.accept(tokio_io).into_fallible().await {
                    Ok(stream) => Ok(stream),
                    Err((error, carrier)) => {
                        linger(carrier).await;
                        Err(error)
                    }
                }
            });
            let funded = write_progress::handshake(credit, || accepting).await?;
            let session = funded.stream().get_ref().1;
            let tls_handshake = Some(
                busbar_contract::transport::wire::HandshakeInfo::capture(
                    &storage,
                    session.alpn_protocol(),
                    session.server_name(),
                )
                .map_err(std::io::Error::other)?,
            );
            // The leaf rustls verified, copied once into storage charged before the copy.
            let peer_certificate = busbar_contract::transport::wire::PeerCertificate::capture(
                &storage,
                session
                    .peer_certificates()
                    .and_then(|chain| chain.first())
                    .map_or(&[][..], |leaf| leaf.as_ref()),
            )
            .map_err(std::io::Error::other)?;
            let known_h2 = session.alpn_protocol() == Some(ALPN_H2);
            let (tls_stream, progress) = write_progress::TrackedTls::new(funded, plan)?;
            let mut io = IoCompat::new(tls_stream);
            if !known_h2 {
                return Ok(SecuredIo {
                    io: Secured::tls(io),
                    peer_certificate,
                    progress,
                    storage,
                    tls_handshake,
                });
            }
            expect_h2_preface(&mut io).await?;
            Ok(SecuredIo {
                io: Secured(Layer::H2(Box::new(Preface { io, replayed: 0 }))),
                peer_certificate,
                progress,
                storage,
                tls_handshake,
            })
        })
    }
}

/// A failed server handshake's close. The alert tokio-rustls wrote is followed by a FIN, and the
/// peer's remaining bytes are read through a fixed transfer buffer and discarded until the peer
/// closes its side. Dropping a socket with bytes unread answers them with a TCP reset, which can
/// reach a peer still sending before it reads the alert (TLSfuzzer test-tls13-finished,
/// transport-http p77417). Nothing read is kept. The listener runs the whole accept under its
/// handshake deadline, so the drain ends there at the latest, and the connection keeps its
/// connection permit and count until it ends.
async fn linger<C>(mut carrier: C)
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    if carrier.shutdown().await.is_ok() {
        let _discarded: std::io::Result<u64> =
            tokio::io::copy(&mut carrier, &mut tokio::io::sink()).await;
    }
}

/// Why [`prepare`] refused to bring a binding up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailClosed {
    /// The binding has no `tls:` config. TLS is the default of this seam: it never hands out a
    /// plaintext wrap. A root listener serves in the clear only through its own gate's explicit,
    /// audited acceptance (`listen_insecure_transport` / `admin_listen_insecure_transport`,
    /// `busbar_kernel::config::listener_acceptance`), which never reaches this seam.
    NoTls {
        /// The label the caller passed to [`prepare`].
        label: String,
    },
    /// The binding's `tls:` config demands TLS but the transport it would be served over has not
    /// declared a wrappable byte stream. Serving it in
    /// plaintext instead would be exactly the silent downgrade this seam exists to rule out.
    IncapableTransport {
        /// The label (listener address, or similar) the caller passed to [`prepare`], for the
        /// error message a boot failure prints.
        label: String,
    },
    /// The TLS material could not be resolved through the secret kind or did not parse into a
    /// usable certificate/key (missing cert, bad PEM, mismatched cert/key pair, ...).
    MaterialUnavailable {
        /// The label the caller passed to [`prepare`].
        label: String,
        /// [`build_server_config`]'s own error, naming the secret SOURCE, never its bytes.
        reason: String,
    },
}

impl std::fmt::Display for FailClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FailClosed::NoTls { label } => write!(
                f,
                "'{label}' has no TLS config: connection security defaults to TLS, so it is not \
                 served in plaintext; add `tls:` (cert and key), or accept plaintext explicitly on \
                 the listener with its `insecure_transport` acceptance and a reason"
            ),
            FailClosed::IncapableTransport { label } => write!(
                f,
                "TLS is configured for '{label}' but its transport cannot terminate TLS \
                 (WRAPPABLE_BYTE_STREAM = false); refusing to serve it in plaintext"
            ),
            FailClosed::MaterialUnavailable { label, reason } => {
                write!(f, "TLS configuration error for '{label}': {reason}")
            }
        }
    }
}

impl std::error::Error for FailClosed {}

/// Reconcile one binding's operator config against its transport's capability and build the opaque
/// connection-security wrap. A binding with no `tls:` config is refused ([`FailClosed::NoTls`]):
/// the seam only ever builds a TLS wrap.
pub fn prepare<C>(
    label: &str,
    tls_cfg: Option<&TlsCfg>,
    resolver: &SecretResolver,
    transport_capable: bool,
) -> Result<Arc<Security<C>>, FailClosed>
where
    C: futures::io::AsyncRead + futures::io::AsyncWrite + Send + Unpin + 'static,
{
    let tls = crate::off_path::tls::prepare(label, tls_cfg, resolver, transport_capable)?;
    Ok(Arc::new(tls))
}

/// Prepare a listener using the selected transport supplier's server ALPN offer.
/// The supplied order and an empty offer are preserved exactly.
pub fn prepare_for_alpn<C>(
    label: &str,
    tls_cfg: Option<&TlsCfg>,
    resolver: &SecretResolver,
    transport_capable: bool,
    alpn: &[&[u8]],
) -> Result<Arc<Security<C>>, FailClosed>
where
    C: futures::io::AsyncRead + futures::io::AsyncWrite + Send + Unpin + 'static,
{
    let tls =
        crate::off_path::tls::prepare_for_alpn(label, tls_cfg, resolver, transport_capable, alpn)?;
    Ok(Arc::new(tls))
}

#[cfg(test)]
mod tests;
