// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE LIVE FETCH TARGET (busbar-plugin-conformance `needs.fetch_live`): a FETCH whose URL is on one of the case's
//! origins (a CI service leg's loopback port) leaves the test host for the real server over an explicit loopback
//! HTTP/1.1 exchange (no redirect followed, no credential added, no retry, one deadline for the whole exchange).
//! Every other FETCH of the case stays scripted, and a URL is live or scripted, never both.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use busbar_contract::crypto::tls;
use busbar_host::tls::{Client as HostTlsClient, Roots as HostRoots, Trust as HostTrust};
use busbar_plugin_sdk::host_side::caller::{Accept, Caller};
use busbar_plugin_sdk::host_side::needs::{FetchNeed, NeedErr, NeedOut};
use busbar_plugin_sdk::need::egress;
use busbar_plugin_sdk::records::tag as g;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_BODY_DEFAULT: usize = 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const ORIGIN_RULE: &str =
    "a live origin is http:// or https://, a loopback IP literal and its port, and nothing else";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Origin {
    https: bool,
    addr: SocketAddr,
}

fn scheme(url: &str) -> Option<(bool, &str)> {
    if let Some(rest) = url.strip_prefix("https://") {
        return Some((true, rest));
    }
    url.strip_prefix("http://").map(|rest| (false, rest))
}

fn origin(text: &str) -> Result<Origin, String> {
    let (https, rest) = scheme(text).ok_or_else(|| ORIGIN_RULE.to_owned())?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    let addr: SocketAddr = authority.parse().map_err(|_| ORIGIN_RULE.to_owned())?;
    if !addr.ip().is_loopback() || addr.port() == 0 {
        return Err(ORIGIN_RULE.to_owned());
    }
    Ok(Origin { https, addr })
}

fn origin_of(url: &str) -> Option<Origin> {
    let (https, rest) = scheme(url)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let addr: SocketAddr = authority.parse().ok()?;
    Some(Origin { https, addr })
}

fn target_of(url: &str) -> Result<(&str, String), NeedErr> {
    let (_, rest) = scheme(url).ok_or(NeedErr::Invalid)?;
    let no_frag = rest.split('#').next().unwrap_or(rest);
    let (authority, path_and_query) = match no_frag.find(['/', '?']) {
        Some(idx) => {
            let (auth, tail) = no_frag.split_at(idx);
            let target = if tail.starts_with('/') {
                tail.to_owned()
            } else {
                format!("/{tail}")
            };
            (auth, target)
        }
        None => (no_frag, "/".to_owned()),
    };
    if authority.bytes().any(|b| b == b'\r' || b == b'\n')
        || path_and_query.bytes().any(|b| b == b'\r' || b == b'\n')
    {
        return Err(NeedErr::Invalid);
    }
    Ok((authority, path_and_query))
}

#[derive(Debug)]
struct WaivedVerifier;

impl ServerCertVerifier for WaivedVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        tls::verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        tls::verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        tls::signature_algorithms().supported_schemes()
    }
}

type Anchors = HashMap<u64, Vec<(u32, String)>>;

/// The live FETCH target of one case: its origins and the PEM anchors bound per instance.
pub struct LiveFetch {
    origins: Vec<Origin>,
    anchors: Mutex<Anchors>,
}

impl LiveFetch {
    /// The target for `origins` (each `http(s)://<loopback IP literal>:<port>`, stated once).
    ///
    /// # Errors
    /// No origin, an origin stated twice, or one that is not a loopback IP literal with its port.
    pub fn new(origins: &[String]) -> Result<Self, String> {
        if origins.is_empty() {
            return Err("at least one live origin".to_owned());
        }
        let mut parsed: Vec<Origin> = Vec::with_capacity(origins.len());
        for text in origins {
            let one = origin(text)?;
            if parsed.contains(&one) {
                return Err("a live origin is stated once".to_owned());
            }
            parsed.push(one);
        }
        Ok(Self {
            origins: parsed,
            anchors: Mutex::default(),
        })
    }

    /// Whether a FETCH of `url` goes live: its scheme and address are one of the origins.
    #[must_use]
    pub fn carries(&self, url: &str) -> bool {
        origin_of(url).is_some_and(|one| self.origins.contains(&one))
    }

    fn lock(&self) -> MutexGuard<'_, Anchors> {
        self.anchors.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Bind `instance`'s trust anchors: `(pointer, handle, PEM)` for every `$trust` handle.
    pub(crate) fn bind(&self, instance: u64, pems: &[(String, u32, String)]) -> Result<(), String> {
        let mut bound = Vec::with_capacity(pems.len());
        for (pointer, handle, pem) in pems {
            let certs: Vec<CertificateDer<'static>> =
                CertificateDer::pem_slice_iter(pem.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| pointer.clone())?;
            if certs.is_empty() {
                return Err(pointer.clone());
            }
            bound.push((*handle, pem.clone()));
        }
        self.lock().insert(instance, bound);
        Ok(())
    }

    /// `instance` is unbound: its anchors go.
    pub(crate) fn unbind(&self, instance: u64) {
        self.lock().remove(&instance);
    }

    fn anchor(&self, instance: u64, handle: u32) -> Option<String> {
        self.lock()
            .get(&instance)?
            .iter()
            .find(|(bound, _)| *bound == handle)
            .map(|(_, pem)| pem.clone())
    }

    /// One live FETCH, its answer written to `res`.
    pub(crate) async fn fetch(
        &self,
        cx: &Caller<'_>,
        n: FetchNeed<'_>,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let target = origin_of(n.url)
            .filter(|one| self.origins.contains(one))
            .ok_or(NeedErr::Denied)?;
        if !target.https && (cx.limits.accept.0 & Accept::PLAINTEXT) == 0 {
            return Err(NeedErr::Denied);
        }
        let waive_tls = target.https && (cx.limits.accept.0 & Accept::UNVERIFIED_TLS) != 0;
        let class = n.egress;
        if class > egress::LOOPBACK_ALLOWED {
            return Err(NeedErr::Denied);
        }
        if class == egress::OPEN_WEB && (!target.https || n.trust != 0) {
            return Err(NeedErr::Denied);
        }
        if n.cert.is_some_and(|cert| cert != 0) {
            return Err(if target.https {
                NeedErr::Invalid
            } else {
                NeedErr::Denied
            });
        }
        let trust_pem = match n.trust {
            0 => None,
            handle => Some(self.anchor(cx.instance, handle).ok_or(NeedErr::Invalid)?),
        };
        let mut timeout = IO_TIMEOUT.min(cx.deadline.saturating_duration_since(Instant::now()));
        if cx.limits.timeout_ms != 0 {
            timeout = timeout.min(Duration::from_millis(u64::from(cx.limits.timeout_ms)));
        }
        if timeout.is_zero() {
            return Err(NeedErr::Timeout);
        }
        let max_body = if n.max_body == 0 {
            MAX_BODY_DEFAULT
        } else {
            usize::try_from(n.max_body)
                .unwrap_or(MAX_BODY_DEFAULT)
                .min(MAX_BODY_DEFAULT)
        };
        let req_bytes = build_request(&n)?;
        let is_head = n.method.eq_ignore_ascii_case("HEAD");
        let fut = async {
            let tcp = TcpStream::connect(target.addr)
                .await
                .map_err(|_| NeedErr::Unavailable)?;
            if target.https {
                let cfg = if waive_tls {
                    tls::client_config(|builder| {
                        Ok(builder
                            .dangerous()
                            .with_custom_certificate_verifier(Arc::new(WaivedVerifier))
                            .with_no_client_auth())
                    })
                    .map_err(|_| NeedErr::Tls)?
                } else {
                    let trust = match trust_pem {
                        Some(pem) => HostTrust {
                            roots: HostRoots::None,
                            anchors: vec![pem],
                            pins: Vec::new(),
                            pin_only: false,
                            client_identity: None,
                        },
                        None => HostTrust::default(),
                    };
                    HostTlsClient::new(&trust)
                        .map_err(|_| NeedErr::Tls)?
                        .client_config()
                };
                let connector = TlsConnector::from(cfg);
                let server = ServerName::from(target.addr.ip());
                let mut stream = connector
                    .connect(server, tcp)
                    .await
                    .map_err(|_| NeedErr::Tls)?;
                exchange(
                    &mut stream,
                    &req_bytes,
                    is_head,
                    n.status_only,
                    max_body,
                    res,
                )
                .await
            } else {
                let mut stream = tcp;
                exchange(
                    &mut stream,
                    &req_bytes,
                    is_head,
                    n.status_only,
                    max_body,
                    res,
                )
                .await
            }
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| NeedErr::Timeout)?
    }
}

fn has_crlf(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| b == b'\r' || b == b'\n')
}

fn build_request(n: &FetchNeed<'_>) -> Result<Vec<u8>, NeedErr> {
    if n.method.is_empty() || has_crlf(n.method.as_bytes()) {
        return Err(NeedErr::Invalid);
    }
    let (authority, path) = target_of(n.url)?;
    let mut out = Vec::with_capacity(256 + n.body.len());
    out.extend_from_slice(n.method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(authority.as_bytes());
    out.extend_from_slice(b"\r\nConnection: close\r\n");
    for rec in n.headers.flatten().filter(|rec| rec.tag == g::PAIR) {
        let (k, v) = rec.pair().map_err(|_| NeedErr::Invalid)?;
        if k.is_empty() || has_crlf(k.as_bytes()) || has_crlf(v) {
            return Err(NeedErr::Invalid);
        }
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("transfer-encoding")
            || k.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
    if !n.body.is_empty() {
        out.extend_from_slice(format!("Content-Length: {}\r\n", n.body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(n.body);
    Ok(out)
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    req: &[u8],
    is_head: bool,
    status_only: bool,
    max_body: usize,
    res: &mut NeedOut<'_>,
) -> Result<(), NeedErr> {
    stream
        .write_all(req)
        .await
        .map_err(|_| NeedErr::Unavailable)?;
    stream.flush().await.map_err(|_| NeedErr::Unavailable)?;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let (status, pairs, chunked, content_length) = loop {
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if buf.len() >= MAX_HEADER_BYTES {
                return Err(NeedErr::Limit);
            }
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|_| NeedErr::Unavailable)?;
            if n == 0 {
                return Err(NeedErr::Closed);
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        let mut headers = [httparse::EMPTY_HEADER; 128];
        let mut parsed = httparse::Response::new(&mut headers);
        match parsed.parse(&buf[..head_end]) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => return Err(NeedErr::Invalid),
        }
        let code = parsed.code.ok_or(NeedErr::Invalid)?;
        let mut out_headers: Vec<(String, Vec<u8>)> = Vec::with_capacity(parsed.headers.len());
        let mut last_te: Option<String> = None;
        let mut content_len: Option<usize> = None;
        for h in parsed.headers.iter() {
            let name = h.name.to_ascii_lowercase();
            if name == "transfer-encoding" {
                let raw = std::str::from_utf8(h.value).map_err(|_| NeedErr::Invalid)?;
                for coding in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    last_te = Some(coding.to_ascii_lowercase());
                }
            } else if name == "content-length" {
                let parsed_len = std::str::from_utf8(h.value)
                    .ok()
                    .and_then(|s| s.trim().parse::<usize>().ok())
                    .ok_or(NeedErr::Invalid)?;
                if content_len.is_some_and(|prev| prev != parsed_len) {
                    return Err(NeedErr::Invalid);
                }
                content_len = Some(parsed_len);
            }
            out_headers.push((name, h.value.to_vec()));
        }
        let is_chunked = last_te.as_deref() == Some("chunked");
        buf.drain(..head_end);
        // Skip 1xx interim responses (other than 101 Switching Protocols).
        if (100..200).contains(&code) && code != 101 {
            continue;
        }
        break (code, out_headers, is_chunked, content_len);
    };
    res.set(u64::from(status), 0);
    for (name, value) in &pairs {
        res.pair1(name, value)?;
    }
    if status_only || is_head || status == 204 || status == 304 || (100..200).contains(&status) {
        res.put0(&[])?;
        return Ok(());
    }
    let body = if chunked {
        read_chunked(stream, &mut buf, max_body).await?
    } else if let Some(len) = content_length {
        if len > max_body {
            return Err(NeedErr::Limit);
        }
        while buf.len() < len {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|_| NeedErr::Unavailable)?;
            if n == 0 {
                return Err(NeedErr::Closed);
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        buf.truncate(len);
        buf
    } else {
        while buf.len() <= max_body {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|_| NeedErr::Unavailable)?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        if buf.len() > max_body {
            return Err(NeedErr::Limit);
        }
        buf
    };
    res.put0(&body)?;
    Ok(())
}

async fn read_chunked<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    max_body: usize,
) -> Result<Vec<u8>, NeedErr> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let crlf = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() >= MAX_HEADER_BYTES {
                return Err(NeedErr::Limit);
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|_| NeedErr::Unavailable)?;
            if n == 0 {
                return Err(NeedErr::Closed);
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let line = std::str::from_utf8(&buf[..crlf]).map_err(|_| NeedErr::Invalid)?;
        let hex_part = line.split(';').next().unwrap_or(line).trim();
        let size = usize::from_str_radix(hex_part, 16).map_err(|_| NeedErr::Invalid)?;
        buf.drain(..crlf + 2);
        if size == 0 {
            // Consume optional trailer header lines and the terminating empty CRLF line.
            let mut trailer_bytes = 0usize;
            loop {
                let t_crlf = loop {
                    if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                        break pos;
                    }
                    if trailer_bytes.saturating_add(buf.len()) >= MAX_HEADER_BYTES {
                        return Err(NeedErr::Limit);
                    }
                    let n = stream
                        .read(&mut tmp)
                        .await
                        .map_err(|_| NeedErr::Unavailable)?;
                    if n == 0 {
                        return Err(NeedErr::Closed);
                    }
                    buf.extend_from_slice(&tmp[..n]);
                };
                buf.drain(..t_crlf + 2);
                if t_crlf == 0 {
                    break;
                }
                trailer_bytes = trailer_bytes.saturating_add(t_crlf + 2);
                if trailer_bytes > MAX_HEADER_BYTES {
                    return Err(NeedErr::Limit);
                }
            }
            break;
        }
        if out.len().saturating_add(size) > max_body {
            return Err(NeedErr::Limit);
        }
        while buf.len() < size + 2 {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|_| NeedErr::Unavailable)?;
            if n == 0 {
                return Err(NeedErr::Closed);
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[size..size + 2] != b"\r\n" {
            return Err(NeedErr::Invalid);
        }
        out.extend_from_slice(&buf[..size]);
        buf.drain(..size + 2);
    }
    Ok(out)
}
