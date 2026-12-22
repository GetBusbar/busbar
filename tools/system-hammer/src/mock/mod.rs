// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! In-process mock upstreams: one hyper server (HTTP/1.1 and h2c on the same port, plus a TLS
//! listener) on its own tokio runtime, answering every far end a busbar scenario dials, routed by
//! method and path.
//!
//! The far ends are data: `far-ends.yaml` names each one's request counter, the scenario variables
//! it states and its routes ([`far_end`]). Beside them the mock serves the shaped answers of
//! [`shaped`] (whole, streamed, with a function call), `/__echo` (a trivial echo, the driver's
//! self-test) and `/__hammer/stats` (per-far-end request counters).
//!
//! There is no artificial delay unless [`MockConfig::delay_us`] or
//! [`MockConfig::chunk_interval_us`] says so. Every body is prepared at start except the
//! JSON-RPC id, a route's running count and the stats snapshot, which are spliced or serialized
//! per request.

pub mod directory;
pub mod far_end;
pub mod shaped;

use bytes::Bytes;
use far_end::FarEnds;
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::Value;
use shaped::Shaped;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

/// What the mocks answer with.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct MockConfig {
    /// Extra answer-text bytes in every shaped answer.
    pub reply_pad: usize,
    /// Content deltas per streamed shaped answer.
    pub stream_chunks: usize,
    /// Pause before every streamed frame after the first, microseconds.
    pub chunk_interval_us: u64,
    /// Pause before every answer, microseconds.
    pub delay_us: u64,
    /// Fixed GET routes that serve the public keys minted for this scenario.
    pub jwks: std::collections::BTreeMap<String, String>,
}

impl Default for MockConfig {
    fn default() -> Self {
        Self {
            reply_pad: 0,
            stream_chunks: 8,
            chunk_interval_us: 0,
            delay_us: 0,
            jwks: Default::default(),
        }
    }
}

/// The counter of `/__echo`, after the far ends' own.
const ECHO: &str = "echo";
/// The counter of a request no far end answers.
const OTHER: &str = "other";

/// Per-far-end request counters: one slot per far end of the table, then [`ECHO`], then [`OTHER`].
#[derive(Default)]
pub struct Stats {
    names: Vec<String>,
    counts: Vec<AtomicU64>,
    /// The last request no far end answered (method and path), for diagnosis.
    unknown: std::sync::Mutex<Option<String>>,
    /// Failed `accept()` calls (EMFILE, ENFILE, ...), each followed by a short backoff.
    accept_errors: AtomicU64,
}

impl Stats {
    fn new(far_ends: &[String]) -> Self {
        let mut names = far_ends.to_vec();
        names.push(ECHO.into());
        names.push(OTHER.into());
        Self {
            counts: names.iter().map(|_| AtomicU64::new(0)).collect(),
            names,
            ..Self::default()
        }
    }
    fn hit(&self, slot: usize) {
        if let Some(c) = self.counts.get(slot) {
            c.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn echo(&self) -> usize {
        self.names.len().saturating_sub(2)
    }
    fn other(&self) -> usize {
        self.names.len().saturating_sub(1)
    }
    pub fn snapshot(&self) -> Value {
        let mut m = serde_json::Map::new();
        for (name, count) in self.names.iter().zip(&self.counts) {
            m.insert(name.clone(), Value::from(count.load(Ordering::Relaxed)));
        }
        m.insert(
            "accept_errors".to_owned(),
            Value::from(self.accept_errors.load(Ordering::Relaxed)),
        );
        if let Some(u) = self.unknown.lock().unwrap().clone() {
            m.insert("unknown_last".to_owned(), Value::from(u));
        }
        Value::from(m)
    }
}

const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// Pass an accepted connection through; on error (EMFILE, ENFILE, ...) count it and back off
/// instead of spinning straight back into `accept()`.
async fn accepted<T>(r: std::io::Result<T>, stats: &Stats) -> Option<T> {
    if r.is_err() {
        stats.accept_errors.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(ACCEPT_BACKOFF).await;
    }
    r.ok()
}

struct State {
    cfg: MockConfig,
    /// The shaped far end's counter slot and its prepared answers.
    shaped: Option<(usize, Shaped)>,
    far_ends: FarEnds,
    stats: Arc<Stats>,
}

/// A running mock server.
pub struct Mock {
    pub addr: SocketAddr,
    /// The same far ends over TLS (a fresh self-signed cert for 127.0.0.1 and localhost).
    pub tls_addr: SocketAddr,
    /// `sha256/<base64>` of the TLS certificate's SubjectPublicKeyInfo (a `cert_spki` pin).
    pub spki_pin: String,
    /// The certificate, PEM (a `ca_cert_pem` trust root).
    pub cert_pem: String,
    /// A second TLS listener serving the same far ends with a leaf signed by a real CA, so a dial
    /// that must verify (a plugin's FETCH) can trust it through `outbound.tls.trust_anchors`.
    pub tls_ca_addr: SocketAddr,
    /// The CA's certificate, PEM (an `outbound.tls.trust_anchors` entry).
    pub ca_root_pem: String,
    /// A CONNECT proxy (`HTTPS_PROXY`): every tunnel it is asked for, whatever host it names, ends
    /// at the CA-rooted TLS listener, whose leaf also names the fixed vendor hosts ([`VENDOR_HOSTS`]).
    /// The one proxy every vendor-host scenario shares.
    pub proxy_addr: SocketAddr,
    pub stats: Arc<Stats>,
    /// The scenario variables the far ends state (`far-ends.yaml`), the signing key's included.
    pub vars: Vec<(String, String)>,
    _rt: tokio::runtime::Runtime,
}

impl Mock {
    /// Start on 127.0.0.1 (an ephemeral port) with `threads` runtime threads.
    pub fn start(cfg: MockConfig, threads: usize) -> std::io::Result<Mock> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(threads.max(1))
            .thread_name("hammer-mock")
            .enable_all()
            .build()?;
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        std_listener.set_nonblocking(true)?;
        let addr = std_listener.local_addr()?;
        let tls_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        tls_listener.set_nonblocking(true)?;
        let tls_addr = tls_listener.local_addr()?;
        let tls_ca_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        tls_ca_listener.set_nonblocking(true)?;
        let tls_ca_addr = tls_ca_listener.local_addr()?;
        let proxy_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        proxy_listener.set_nonblocking(true)?;
        let proxy_addr = proxy_listener.local_addr()?;
        let directory_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        directory_listener.set_nonblocking(true)?;
        let directory_addr = directory_listener.local_addr()?;
        // Each prepared body names the listener that serves it, port included.
        let mut far_ends =
            FarEnds::load([&format!("http://{addr}"), &format!("https://{tls_addr}")])
                .map_err(std::io::Error::other)?;
        far_ends
            .set_jwks(&cfg.jwks)
            .map_err(std::io::Error::other)?;
        let stats = Arc::new(Stats::new(&far_ends.names));
        let mut vars = far_ends.vars.clone();
        vars.push(("DIRECTORY_ADDR".into(), directory_addr.to_string()));
        let directory_slot = far_ends
            .names
            .iter()
            .position(|n| n == "directory")
            .ok_or_else(|| std::io::Error::other("far-ends.yaml: no `directory` far end"))?;
        let shaped = match far_ends.shaped.take() {
            Some((slot, spec)) => Some((
                slot,
                Shaped::build(spec, cfg.reply_pad, cfg.stream_chunks)
                    .map_err(std::io::Error::other)?,
            )),
            None => None,
        };
        let state = Arc::new(State {
            shaped,
            far_ends,
            cfg,
            stats: Arc::clone(&stats),
        });
        let (acceptor, spki_pin, cert_pem) = tls_acceptor()?;
        let ca = ca_issued()?;
        let ca_root_pem = ca.ca_pem;
        let st_tls = Arc::clone(&state);
        let st_ca = Arc::clone(&state);
        let directory_stats = Arc::clone(&stats);
        rt.spawn(async move {
            let listener = tokio::net::TcpListener::from_std(std_listener).expect("listener");
            loop {
                let Some((stream, _)) = accepted(listener.accept().await, &state.stats).await
                else {
                    continue;
                };
                let _ = stream.set_nodelay(true);
                tokio::spawn(serve(Arc::clone(&state), stream, false));
            }
        });
        rt.spawn(serve_tls(tls_listener, acceptor, st_tls));
        rt.spawn(serve_tls(tls_ca_listener, ca.acceptor, st_ca));
        rt.spawn(serve_proxy(proxy_listener, tls_ca_addr, Arc::clone(&stats)));
        rt.spawn(async move {
            let listener = tokio::net::TcpListener::from_std(directory_listener).expect("listener");
            let dir = Arc::new(directory::Directory::corp());
            loop {
                let Some((stream, _)) = accepted(listener.accept().await, &directory_stats).await
                else {
                    continue;
                };
                let _ = stream.set_nodelay(true);
                tokio::spawn(directory::connection(
                    stream,
                    Arc::clone(&dir),
                    Arc::clone(&directory_stats),
                    directory_slot,
                ));
            }
        });
        Ok(Mock {
            addr,
            tls_addr,
            spki_pin,
            cert_pem,
            tls_ca_addr,
            ca_root_pem,
            proxy_addr,
            stats,
            vars,
            _rt: rt,
        })
    }

    pub fn base(&self) -> String {
        format!("http://{}", self.addr)
    }
}

/// Accept TLS connections on `listener` with `acceptor` and serve each with the TLS bodies.
async fn serve_tls(
    listener: std::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    st: Arc<State>,
) {
    let listener = tokio::net::TcpListener::from_std(listener).expect("listener");
    loop {
        let Some((stream, _)) = accepted(listener.accept().await, &st.stats).await else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let (acceptor, st) = (acceptor.clone(), Arc::clone(&st));
        tokio::spawn(async move {
            if let Ok(tls) = acceptor.accept(stream).await {
                serve(st, tls, true).await;
            }
        });
    }
}

/// The fixed hosts the vendor plugins dial (two directory auth plugins and a cloud secret plugin). The CA-issued leaf names
/// each, so a plugin FETCH that a CONNECT proxy ends at the CA-rooted listener verifies the name it dialled.
const VENDOR_HOSTS: [&str; 8] = [
    "secretmanager.googleapis.com",
    "login.microsoftonline.com",
    "graph.microsoft.com",
    "accounts.google.com",
    "oauth2.googleapis.com",
    "www.googleapis.com",
    "admin.googleapis.com",
    "cloudidentity.googleapis.com",
];

/// A CONNECT proxy: each tunnel it is asked for, whatever `host:port` it names, is spliced to `target`
/// (the CA-rooted TLS listener). The operator egress proxy is how a fixed vendor host reaches the mock.
async fn serve_proxy(listener: std::net::TcpListener, target: SocketAddr, stats: Arc<Stats>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::from_std(listener).expect("listener");
    loop {
        let Some((mut client, _)) = accepted(listener.accept().await, &stats).await else {
            continue;
        };
        tokio::spawn(async move {
            let mut head = Vec::new();
            let mut byte = [0_u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if head.len() > 8192 || client.read_exact(&mut byte).await.is_err() {
                    return;
                }
                head.push(byte[0]);
            }
            if !head.starts_with(b"CONNECT ") {
                let _ = client
                    .write_all(b"HTTP/1.1 405 Method Not Allowed\r\ncontent-length: 0\r\n\r\n")
                    .await;
                return;
            }
            let Ok(mut far) = tokio::net::TcpStream::connect(target).await else {
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n")
                    .await;
                return;
            };
            if client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
            let _ = tokio::io::copy_bidirectional(&mut client, &mut far).await;
        });
    }
}

async fn serve<IO>(st: Arc<State>, io: IO, tls: bool)
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let svc = hyper::service::service_fn(move |req| {
        let st = Arc::clone(&st);
        async move { Ok::<_, Infallible>(handle(&st, req, tls).await) }
    });
    let mut b = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    b.http2()
        .initial_stream_window_size(4 << 20)
        .initial_connection_window_size(16 << 20)
        .max_concurrent_streams(4096);
    let _ = b.serve_connection(TokioIo::new(io), svc).await;
}

mod der_cert {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    use base64::Engine as _;

    /// ecdsa-with-SHA256 (OID 1.2.840.10045.4.3.2), parameters absent.
    const SIG_ALG: [u8; 12] = [
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
    ];
    /// AlgorithmIdentifier for id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7).
    const P256_SPKI_ALG: [u8; 21] = [
        0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ];

    pub(super) fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let len = body.len();
        let mut out = Vec::with_capacity(4 + len);
        out.push(tag);
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let bytes = len.to_be_bytes();
            let first = bytes
                .iter()
                .position(|&b| b != 0)
                .unwrap_or(bytes.len() - 1);
            let slice = &bytes[first..];
            out.push(0x80 | (slice.len() as u8));
            out.extend_from_slice(slice);
        }
        out.extend_from_slice(body);
        out
    }

    pub(super) fn parts_tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let total: usize = parts.iter().map(|p| p.len()).sum();
        let mut body = Vec::with_capacity(total);
        for p in parts {
            body.extend_from_slice(p);
        }
        tlv(tag, &body)
    }

    fn bit_string(unused_bits: u8, data: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(1 + data.len());
        body.push(unused_bits);
        body.extend_from_slice(data);
        tlv(0x03, &body)
    }

    pub(super) fn p256_spki(point: &[u8]) -> Vec<u8> {
        parts_tlv(0x30, &[&P256_SPKI_ALG, &bit_string(0, point)])
    }

    fn cn_name(cn: &str) -> Vec<u8> {
        let atv = parts_tlv(
            0x30,
            &[&[0x06, 0x03, 0x55, 0x04, 0x03], &tlv(0x0c, cn.as_bytes())],
        );
        tlv(0x30, &tlv(0x31, &atv))
    }

    fn serial_der(point: &[u8]) -> Vec<u8> {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, point);
        let mut serial = [0_u8; 20];
        serial.copy_from_slice(&d.as_ref()[..20]);
        serial[0] = (serial[0] & 0x7e) | 0x01;
        tlv(0x02, &serial)
    }

    fn ext(oid_body: &[u8], critical: bool, val_der: &[u8]) -> Vec<u8> {
        let oid = tlv(0x06, oid_body);
        let oct = tlv(0x04, val_der);
        if critical {
            parts_tlv(0x30, &[&oid, &[0x01, 0x01, 0xff], &oct])
        } else {
            parts_tlv(0x30, &[&oid, &oct])
        }
    }

    pub(super) fn ext_basic_constraints(ca: bool) -> Vec<u8> {
        let val: &[u8] = if ca {
            &[0x30, 0x03, 0x01, 0x01, 0xff]
        } else {
            &[0x30, 0x00]
        };
        ext(&[0x55, 0x1d, 0x13], true, val)
    }

    pub(super) fn ext_key_usage_ca() -> Vec<u8> {
        ext(&[0x55, 0x1d, 0x0f], true, &[0x03, 0x02, 0x01, 0x06])
    }

    pub(super) fn ext_key_usage_leaf() -> Vec<u8> {
        ext(&[0x55, 0x1d, 0x0f], true, &[0x03, 0x02, 0x07, 0x80])
    }

    pub(super) fn ext_san(names: &[&str]) -> Vec<u8> {
        let mut encoded = Vec::new();
        for name in names {
            if let Ok(ip) = name.parse::<std::net::IpAddr>() {
                match ip {
                    std::net::IpAddr::V4(v) => encoded.extend_from_slice(&tlv(0x87, &v.octets())),
                    std::net::IpAddr::V6(v) => encoded.extend_from_slice(&tlv(0x87, &v.octets())),
                }
            } else {
                encoded.extend_from_slice(&tlv(0x82, name.as_bytes()));
            }
        }
        ext(&[0x55, 0x1d, 0x11], false, &tlv(0x30, &encoded))
    }

    pub(super) fn generate_p256() -> std::io::Result<(Vec<u8>, EcdsaKeyPair)> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(std::io::Error::other)?;
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
            .map_err(std::io::Error::other)?;
        Ok((pkcs8.as_ref().to_vec(), kp))
    }

    pub(super) fn sign_cert(
        issuer_kp: &EcdsaKeyPair,
        issuer_cn: &str,
        subject_cn: &str,
        subject_point: &[u8],
        exts: &[Vec<u8>],
    ) -> std::io::Result<Vec<u8>> {
        let version_v3 = [0xa0_u8, 0x03, 0x02, 0x01, 0x02];
        let serial = serial_der(subject_point);
        let issuer = cn_name(issuer_cn);
        let validity = parts_tlv(
            0x30,
            &[&tlv(0x17, b"200101000000Z"), &tlv(0x17, b"491231235959Z")],
        );
        let subject = cn_name(subject_cn);
        let spki = p256_spki(subject_point);
        let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
        let exts_tlv = tlv(0xa3, &parts_tlv(0x30, &ext_refs));
        let tbs = parts_tlv(
            0x30,
            &[
                &version_v3,
                &serial,
                &SIG_ALG,
                &issuer,
                &validity,
                &subject,
                &spki,
                &exts_tlv,
            ],
        );
        let sig = issuer_kp
            .sign(&SystemRandom::new(), &tbs)
            .map_err(std::io::Error::other)?;
        Ok(parts_tlv(
            0x30,
            &[&tbs, &SIG_ALG, &bit_string(0, sig.as_ref())],
        ))
    }

    pub(super) fn pem_certificate(der: &[u8]) -> String {
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out
    }
}

/// A CA-issued LEAF certificate (`basicConstraints` critical `CA:FALSE`) for 127.0.0.1/localhost
/// signed by a fresh `CA:TRUE` root, its leaf SPKI pin, and the root CA PEM.
fn tls_acceptor() -> std::io::Result<(tokio_rustls::TlsAcceptor, String, String)> {
    use aws_lc_rs::signature::KeyPair as _;
    use base64::Engine as _;
    let (_, ca_kp) = der_cert::generate_p256()?;
    let ca_exts = [
        der_cert::ext_basic_constraints(true),
        der_cert::ext_key_usage_ca(),
    ];
    let ca_der = der_cert::sign_cert(
        &ca_kp,
        "hammer mock pin root",
        "hammer mock pin root",
        ca_kp.public_key().as_ref(),
        &ca_exts,
    )?;
    let (pkcs8_der, kp) = der_cert::generate_p256()?;
    let point = kp.public_key().as_ref();
    let exts = [
        der_cert::ext_basic_constraints(false),
        der_cert::ext_key_usage_leaf(),
        der_cert::ext_san(&["127.0.0.1", "localhost"]),
    ];
    let cert_der = der_cert::sign_cert(
        &ca_kp,
        "hammer mock pin root",
        "hammer mock leaf",
        point,
        &exts,
    )?;
    let spki = der_cert::p256_spki(point);
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &spki);
    let pin = format!(
        "sha256/{}",
        base64::engine::general_purpose::STANDARD.encode(digest.as_ref())
    );
    let pem = der_cert::pem_certificate(&ca_der);
    let cert = rustls::pki_types::CertificateDer::from(cert_der);
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(pkcs8_der.into());
    let acceptor = server_acceptor(vec![cert], key)?;
    Ok((acceptor, pin, pem))
}

/// A TLS acceptor presenting `chain` (leaf first) with `key`, offering h2 and http/1.1.
fn server_acceptor(
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> std::io::Result<tokio_rustls::TlsAcceptor> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(std::io::Error::other)?
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .map_err(std::io::Error::other)?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))
}

/// What the CA-rooted TLS listener is made of: a real CA (`CA:TRUE`, `keyCertSign`) and a leaf it
/// signed for localhost and 127.0.0.1. The engine refuses a leaf as an `outbound.tls.trust_anchors`
/// entry, so a plugin dial (the webhook sink, which reaches only a name over verified https) can trust
/// this mock only through the CA.
struct CaIssued {
    acceptor: tokio_rustls::TlsAcceptor,
    /// The CA certificate, PEM (an `outbound.tls.trust_anchors` entry).
    ca_pem: String,
    /// Test only: the CA and leaf DER, to verify the chain without a socket.
    #[cfg(test)]
    ca_der: rustls::pki_types::CertificateDer<'static>,
    #[cfg(test)]
    leaf_der: rustls::pki_types::CertificateDer<'static>,
}

fn ca_issued() -> std::io::Result<CaIssued> {
    use aws_lc_rs::signature::KeyPair as _;
    let (_, ca_kp) = der_cert::generate_p256()?;
    let ca_exts = [
        der_cert::ext_basic_constraints(true),
        der_cert::ext_key_usage_ca(),
    ];
    let ca_der = der_cert::sign_cert(
        &ca_kp,
        "hammer mock root",
        "hammer mock root",
        ca_kp.public_key().as_ref(),
        &ca_exts,
    )?;
    let (leaf_pkcs8, leaf_kp) = der_cert::generate_p256()?;
    let mut names = vec!["localhost", "127.0.0.1"];
    names.extend_from_slice(&VENDOR_HOSTS);
    let leaf_exts = [
        der_cert::ext_basic_constraints(false),
        der_cert::ext_key_usage_leaf(),
        der_cert::ext_san(&names),
    ];
    let leaf_der = der_cert::sign_cert(
        &ca_kp,
        "hammer mock root",
        "hammer mock leaf",
        leaf_kp.public_key().as_ref(),
        &leaf_exts,
    )?;
    let ca_pem = der_cert::pem_certificate(&ca_der);
    let leaf_cert = rustls::pki_types::CertificateDer::from(leaf_der);
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_pkcs8.into());
    #[cfg(test)]
    let (ca_cert_der, leaf_cert_der) = (
        rustls::pki_types::CertificateDer::from(ca_der),
        leaf_cert.clone(),
    );
    #[cfg(not(test))]
    let _ = ca_der;
    let acceptor = server_acceptor(vec![leaf_cert], key)?;
    Ok(CaIssued {
        acceptor,
        ca_pem,
        #[cfg(test)]
        ca_der: ca_cert_der,
        #[cfg(test)]
        leaf_der: leaf_cert_der,
    })
}

/// A mock response body: whole, or a sequence of frames with an optional pause between them.
pub enum MockBody {
    Whole(Option<Bytes>),
    Frames {
        frames: Vec<Bytes>,
        next: usize,
        interval: Duration,
        sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    },
}

impl Body for MockBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match self.get_mut() {
            MockBody::Whole(b) => Poll::Ready(b.take().map(|b| Ok(Frame::data(b)))),
            MockBody::Frames {
                frames,
                next,
                interval,
                sleep,
            } => {
                if *next >= frames.len() {
                    return Poll::Ready(None);
                }
                if *next > 0 && !interval.is_zero() {
                    let s = sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep(*interval)));
                    if s.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                    *sleep = None;
                }
                let f = frames[*next].clone();
                *next += 1;
                Poll::Ready(Some(Ok(Frame::data(f))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            MockBody::Whole(b) => b.is_none(),
            MockBody::Frames { frames, next, .. } => *next >= frames.len(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            MockBody::Whole(Some(b)) => SizeHint::with_exact(b.len() as u64),
            MockBody::Whole(None) => SizeHint::with_exact(0),
            MockBody::Frames { .. } => SizeHint::default(),
        }
    }
}

use std::future::Future as _;

fn reply(status: u16, ctype: HeaderValue, body: Bytes) -> Response<MockBody> {
    let mut r = Response::new(MockBody::Whole(Some(body)));
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    r.headers_mut().insert(http::header::CONTENT_TYPE, ctype);
    r
}

fn json() -> HeaderValue {
    HeaderValue::from_static("application/json")
}

/// The stats snapshot only: it is dynamic and excluded from the hit counters.
fn json_reply(v: &Value) -> Response<MockBody> {
    reply(200, json(), Bytes::from(v.to_string()))
}

/// Answer `req`; `tls` says which listener it arrived on.
async fn handle(st: &State, req: Request<Incoming>, tls: bool) -> Response<MockBody> {
    let method = req.method().clone();
    let mut path = req.uri().path().to_string();
    if path.contains('%') {
        // A client may percent-encode a `:` in the path.
        path = path.replace("%3A", ":").replace("%3a", ":");
    }
    let query = req.uri().query().unwrap_or("").to_string();
    let body = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => Bytes::new(),
    };
    if st.cfg.delay_us > 0 && !path.starts_with("/__") {
        tokio::time::sleep(Duration::from_micros(st.cfg.delay_us)).await;
    }

    if path == "/__echo" {
        st.stats.hit(st.stats.echo());
        return reply(
            200,
            HeaderValue::from_static("text/plain"),
            Bytes::from_static(b"ok"),
        );
    }
    if path == "/__hammer/stats" {
        return json_reply(&st.stats.snapshot());
    }

    if let Some((b, path_stream, slot, sh)) = st
        .shaped
        .as_ref()
        .and_then(|(slot, sh)| sh.of_path(&path).map(|(b, s)| (b, s, *slot, sh)))
    {
        st.stats.hit(slot);
        let stream = path_stream || sh.wants_stream(&query, &body);
        if stream {
            let mut r = Response::new(MockBody::Frames {
                frames: b.stream.clone(),
                next: 0,
                interval: Duration::from_micros(st.cfg.chunk_interval_us),
                sleep: None,
            });
            r.headers_mut().insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static(b.stream_ctype),
            );
            r.headers_mut().insert(
                http::header::CACHE_CONTROL,
                HeaderValue::from_static("no-cache"),
            );
            return r;
        }
        let whole = if sh.wants_function_call(&query, &body) {
            b.function_call.clone()
        } else {
            b.whole.clone()
        };
        return reply(200, json(), whole);
    }

    if let Some(route) = st.far_ends.find(&method, &path, &body) {
        st.stats.hit(route.counter);
        let a = route.answer(&body, tls);
        return reply(a.status, a.content_type, a.body);
    }
    st.stats.hit(st.stats.other());
    *st.stats.unknown.lock().unwrap() = Some(format!("{method} {path}?{query}"));
    reply(
        404,
        json(),
        Bytes::from(format!(
            "{{\"error\":\"hammer mock: no far end at {method} {path}\"}}"
        )),
    )
}

/// The `input_tokens` of the `/v1/systemone` body in `far-ends.yaml`; a test pins the two together.
#[cfg(test)]
const IN_TOK_DEC: i64 = 4;

/// The `ping` description in the plane endpoint's listing-method result of `far-ends.yaml`; a test pins the
/// two together.
#[cfg(test)]
const MCP_PING_DESCRIPTION: &str = "Returns the label it was given.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn far_end_bodies_are_not_built_per_request() {
        let src = include_str!("mod.rs");
        let h = &src[src.find("async fn handle(").unwrap()..src.find("const IN_TOK_DEC").unwrap()];
        assert!(
            !h.contains("json!("),
            "handle() builds a JSON value per request"
        );
        let src = include_str!("far_end.rs");
        let a = &src[src.find("pub fn answer(").unwrap()..src.find("pub fn rpc_body(").unwrap()];
        assert!(
            !a.contains("json!("),
            "Route::answer() builds a JSON value per request"
        );
    }

    fn parse(b: &[u8]) -> serde_json::Value {
        serde_json::from_slice(b).expect("valid JSON")
    }

    const BASES: [&str; far_end::LISTENERS] = ["http://127.0.0.1:9", "https://127.0.0.1:9"];

    fn far_ends() -> FarEnds {
        FarEnds::load(BASES).expect("far-ends.yaml loads")
    }

    fn route<'a>(fe: &'a FarEnds, method: &str, path: &str) -> &'a far_end::Route {
        let m = http::Method::from_bytes(method.as_bytes()).unwrap();
        fe.find(&m, path, b"")
            .unwrap_or_else(|| panic!("a far end answers {method} {path}"))
    }

    /// The JSON-RPC answer of the far end at `POST path` to `method` with `id`, or `None` when it
    /// answers 202 with no body (a notification).
    fn rpc(fe: &FarEnds, path: &str, method: &str, id: &Value) -> Option<Bytes> {
        let req = if id.is_null() {
            format!(r#"{{"jsonrpc":"2.0","method":"{method}"}}"#)
        } else {
            format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}"}}"#)
        };
        let a = route(fe, "POST", path).answer(req.as_bytes(), false);
        if a.status == 202 {
            assert!(a.body.is_empty());
            return None;
        }
        assert_eq!(a.status, 200);
        Some(a.body)
    }

    #[test]
    fn mcp_bodies_echo_the_id_around_valid_results() {
        let fe = far_ends();
        let mcp_body = |m: &str, id: &Value| rpc(&fe, "/mcp", m, id);
        let id = serde_json::json!(7);
        let v = parse(&mcp_body("tools/call", &id).unwrap());
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], 7);
        assert_eq!(v["result"]["content"][0]["text"], "ping: hammer");
        assert_eq!(v["result"]["isError"], false);

        let id = serde_json::json!("req-\"q\"");
        let v = parse(&mcp_body("tools/list", &id).unwrap());
        assert_eq!(v["id"], "req-\"q\"");
        let tool = &v["result"]["tools"][0];
        assert_eq!(tool["name"], "ping");
        assert_eq!(tool["description"], super::MCP_PING_DESCRIPTION);
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);

        let v = parse(&mcp_body("initialize", &serde_json::json!(1)).unwrap());
        assert_eq!(v["result"]["serverInfo"]["name"], "hammer-mcp");
        let v = parse(&mcp_body("ping", &serde_json::json!(2)).unwrap());
        assert_eq!(v["result"], serde_json::json!({}));
        let v = parse(&mcp_body("other", &serde_json::json!(3)).unwrap());
        assert_eq!(v["result"], serde_json::json!({}));
        assert!(mcp_body("notifications/initialized", &Value::default()).is_none());
    }

    #[test]
    fn a2a_body_echoes_the_id() {
        let fe = far_ends();
        let id = serde_json::json!("a-1");
        let body = rpc(&fe, "/a2a", "message/send", &id).unwrap();
        let v = parse(&body);
        assert_eq!(v["id"], "a-1");
        assert_eq!(
            v["result"]["task"]["status"]["state"],
            "TASK_STATE_COMPLETED"
        );
        assert_eq!(
            v["result"]["task"]["artifacts"][0]["parts"][0]["text"],
            "ping"
        );
        // The root path is the same far end: byte for byte the same answer.
        assert_eq!(rpc(&fe, "/", "message/send", &id).unwrap(), body);
    }

    #[test]
    fn token_body_carries_the_mint_counter() {
        let fe = far_ends();
        let r = route(&fe, "POST", "/token");
        let v = parse(&r.nth(42).unwrap());
        assert_eq!(v["access_token"], "hammer-minted-42");
        assert_eq!(v["token_type"], "Bearer");
        assert_eq!(v["expires_in"], 3600);
        assert_eq!(
            parse(&r.answer(b"", false).body)["access_token"],
            "hammer-minted-1"
        );
        assert_eq!(
            parse(&r.answer(b"", true).body)["access_token"],
            "hammer-minted-2"
        );
    }

    #[test]
    fn constant_bodies_are_valid_json() {
        let fe = far_ends();
        for (method, path) in [
            ("GET", "/jwks"),
            ("GET", "/v1/secret/data/x"),
            ("GET", "/v1/kv/x"),
            ("GET", "/v1/sys/health"),
            ("POST", "/webhook"),
            ("POST", "/sidecar"),
            ("POST", "/v1/systemone"),
            ("POST", "/api/evaluate"),
            ("POST", "/v1/realtime/client_secrets"),
            ("POST", "/login/oauth/access_token"),
            ("GET", "/user"),
            ("GET", "/user/orgs"),
            ("GET", "/.well-known/agent-card.json"),
            ("GET", "/.well-known/agent.json"),
        ] {
            let a = route(&fe, method, path).answer(b"", false);
            assert_eq!(a.status, 200, "{method} {path}");
            assert_eq!(a.content_type, "application/json", "{method} {path}");
            parse(&a.body);
        }
        assert_eq!(
            parse(&route(&fe, "POST", "/v1/systemone").answer(b"", false).body)["usage"]
                ["input_tokens"],
            super::IN_TOK_DEC
        );
        assert_eq!(
            parse(
                &route(&fe, "GET", "/.well-known/openid-configuration")
                    .answer(b"", false)
                    .body
            )["jwks_uri"],
            "http://127.0.0.1:9/jwks"
        );
        assert_eq!(
            parse(
                &route(&fe, "GET", "/.well-known/openid-configuration")
                    .answer(b"", true)
                    .body
            )["jwks_uri"],
            "https://127.0.0.1:9/jwks"
        );
        for path in ["/v1/traces", "/v1/metrics", "/v1/logs"] {
            let a = route(&fe, "POST", path).answer(b"", false);
            assert_eq!((a.status, a.body.len()), (200, 0), "{path}");
            assert_eq!(a.content_type, "application/x-protobuf", "{path}");
        }
    }

    /// The scenario variables the far ends state reach a scenario: the signing key and the pinned
    /// schema hash.
    #[test]
    fn the_far_ends_state_their_scenario_variables() {
        let fe = far_ends();
        let get = |k: &str| fe.vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        assert_eq!(get(far_end::SIGNER_KEY_VAR), Some(far_end::signer_key()));
        assert_eq!(
            get("MCP_SCHEMA_HASH").as_deref(),
            Some("7939d1408e8fc1ac98025ed864c53703091d173e733b1d5c6156f14732da75b0")
        );
    }

    /// The IdP publishes the one RS256 key the pre-signed tokens of `busbar-auth-oidc`'s
    /// conformance cases verify under, and the GitHub far end answers the login's user and orgs.
    #[test]
    fn the_idp_publishes_the_oidc_conformance_key_and_github_answers_a_login() {
        let fe = far_ends();
        let jwks = parse(&route(&fe, "GET", "/jwks").answer(b"", false).body);
        assert!(!jwks["keys"][0].is_null());
        assert_eq!(jwks["keys"][0]["kid"], "k1");
        assert_eq!(jwks["keys"][0]["alg"], "RS256");
        assert_eq!(jwks["keys"][0]["e"], "AQAB");
        let user = parse(&route(&fe, "GET", "/user").answer(b"", false).body);
        assert_eq!(user["id"], 583_231);
        let orgs = parse(&route(&fe, "GET", "/user/orgs").answer(b"", false).body);
        assert_eq!(orgs[0]["id"], 4242);
        let token = parse(
            &route(&fe, "POST", "/login/oauth/access_token")
                .answer(b"", false)
                .body,
        );
        assert_eq!(token["token_type"], "bearer");
    }

    /// The CA-rooted listener's leaf verifies against the CA certificate alone, for the names a
    /// plugin dials (`localhost`, `127.0.0.1`), the CA is a real CA (the engine refuses a leaf as a
    /// trust anchor), and the leaf is not itself accepted as a root for another chain.
    #[test]
    fn the_ca_issued_leaf_chains_to_its_ca_for_the_names_a_plugin_dials() {
        use rustls::client::danger::ServerCertVerifier as _;
        use rustls::pki_types::{ServerName, UnixTime};
        let issued = ca_issued().unwrap();
        assert!(issued.ca_pem.contains("BEGIN CERTIFICATE"));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(issued.ca_der.clone()).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .unwrap();
        for name in ["localhost", "127.0.0.1"] {
            let name = ServerName::try_from(name).unwrap();
            verifier
                .verify_server_cert(&issued.leaf_der, &[], &name, &[], UnixTime::now())
                .unwrap_or_else(|e| panic!("{name:?}: {e}"));
        }
        let other = ServerName::try_from("elsewhere.example").unwrap();
        assert!(verifier
            .verify_server_cert(&issued.leaf_der, &[], &other, &[], UnixTime::now())
            .is_err());
    }

    /// The CONNECT proxy tunnels to the CA-rooted listener whatever host it is asked for, and the
    /// leaf there verifies for every fixed vendor host ([`VENDOR_HOSTS`]) a plugin dials through it.
    #[test]
    fn the_connect_proxy_reaches_the_ca_rooted_listener_for_a_vendor_host() {
        use rustls::client::danger::ServerCertVerifier as _;
        use rustls::pki_types::{ServerName, UnixTime};
        use std::io::{Read as _, Write as _};
        let m = Mock::start(MockConfig::default(), 1).unwrap();
        let mut c = std::net::TcpStream::connect(m.proxy_addr).unwrap();
        c.write_all(
            b"CONNECT secretmanager.googleapis.com:443 HTTP/1.1\r\nhost: secretmanager.googleapis.com:443\r\n\r\n",
        )
        .unwrap();
        let mut got = [0u8; 39];
        c.read_exact(&mut got).unwrap();
        assert_eq!(&got[..], b"HTTP/1.1 200 Connection established\r\n\r\n");
        let mut p = std::net::TcpStream::connect(m.proxy_addr).unwrap();
        p.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        let mut refused = String::new();
        p.read_to_string(&mut refused).unwrap();
        assert!(refused.starts_with("HTTP/1.1 405"), "{refused}");

        let issued = ca_issued().unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(issued.ca_der.clone()).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .unwrap();
        for name in VENDOR_HOSTS {
            let name = ServerName::try_from(name).unwrap();
            verifier
                .verify_server_cert(&issued.leaf_der, &[], &name, &[], UnixTime::now())
                .unwrap_or_else(|e| panic!("{name:?}: {e}"));
        }
    }

    /// The CA-rooted listener serves the same far ends as the others.
    #[test]
    fn the_ca_rooted_listener_is_bound_beside_the_others() {
        let m = Mock::start(MockConfig::default(), 1).unwrap();
        assert_ne!(m.tls_ca_addr, m.tls_addr);
        assert_ne!(m.tls_ca_addr, m.addr);
        assert!(m.ca_root_pem.starts_with("-----BEGIN CERTIFICATE-----"));
    }

    /// The OIDC discovery document names the listener that served it, port included, so a
    /// client following `jwks_uri` / `token_endpoint` reaches this mock and not port 80.
    #[test]
    fn the_oidc_discovery_document_names_the_mock_s_own_listener() {
        let m = Mock::start(MockConfig::default(), 1).unwrap();
        let r = crate::gateway::call(m.addr, "GET", "/.well-known/openid-configuration", &[], b"")
            .unwrap();
        assert_eq!(r.status, 200);
        let text = r.text();
        let base = m.base();
        for want in [
            format!("\"issuer\":\"{base}\""),
            format!("\"jwks_uri\":\"{base}/jwks\""),
            format!("\"token_endpoint\":\"{base}/token\""),
        ] {
            assert!(text.contains(&want), "{want} in {text}");
        }
    }

    #[tokio::test]
    async fn accept_error_is_counted_and_backs_off() {
        let stats = Stats::default();
        let t = std::time::Instant::now();
        for _ in 0..2 {
            // EMFILE
            assert!(
                accepted::<()>(Err(std::io::Error::from_raw_os_error(24)), &stats)
                    .await
                    .is_none()
            );
        }
        assert!(
            t.elapsed() >= ACCEPT_BACKOFF * 2,
            "accept error must back off, not spin"
        );
        assert_eq!(stats.snapshot()["accept_errors"], 2);
    }

    #[test]
    fn system_hammer_manifest_and_lock_hold_no_rcgen_or_yasna() {
        let manifest = include_str!("../../Cargo.toml");
        let lock = include_str!("../../Cargo.lock");
        for banned in [
            "rcgen",
            "yasna",
            "x509-parser",
            "der-parser",
            "asn1-rs",
            "pem",
        ] {
            assert!(
                !manifest.lines().any(|l| {
                    let t = l.trim_start();
                    !t.starts_with('#') && t.starts_with(&format!("{banned} "))
                }),
                "tools/system-hammer/Cargo.toml still names `{banned}`"
            );
            assert!(
                !lock.contains(&format!("name = \"{banned}\"")),
                "tools/system-hammer/Cargo.lock still locks `{banned}`"
            );
        }
    }

    /// Every accept loop of the mock counts its failures: none handles `accept()` by hand.
    #[test]
    fn fix1_every_accept_loop_counts_its_errors() {
        let prod = include_str!("mod.rs").split("mod tests {").next().unwrap();
        let accepts = prod.matches("listener.accept().await").count();
        let counted = prod.matches("accepted(listener.accept().await").count();
        assert!(accepts > 0);
        assert_eq!(accepts, counted);
    }
}
