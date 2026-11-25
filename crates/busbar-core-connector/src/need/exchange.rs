// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE FETCH (IF 13): one connection, dialled for this request and dropped with it.
//!
//! CC-44: once the root has handed the network owner its admitted client transports
//! (`ConnectorIo::carry`), the request is framed by the transport its URL's scheme resolves to in
//! the process's scheme table (`carried`); a scheme no handed-over transport carries is refused
//! (`Unavailable`) before any judgement or dial. Until then (the transports open after the secrets
//! and stores that may fetch at boot) a hyper client connection carries it (the phase-1 bridge).
//! Every rule below holds on both paths, applied by core in front of the transport.
//!
//! The judge is asked once for the connection this FETCH dials (an [`Admission`], so a pooled
//! connection is never judged again and a client that reuse sets its own still judges every dial it
//! makes). The request goes out as the plugin stated it; the exchange adds no `Authorization`, no
//! cookie, no proxy and no credential of any kind, follows no redirect (a 3xx is the answer),
//! retries nothing, and holds the response to the header and body caps and to the one deadline
//! the whole exchange shares.
//!
//! The status, then the body (data0), then the headers as PAIR records (data1) go to a [`Reply`]
//! (`NeedOut` in production), so a body never sits in a buffer of its own.
//!
//! A FETCH the plugin flagged "status only" (core 2.0) is the same exchange up to the response head:
//! the same judgement of its one connection, the same proxy, trust, certificate, header cap and
//! deadline. It then answers the status and the headers and reads NO body: the body cap is not
//! applied to bytes nobody keeps, and the connection is dropped with the exchange, as every FETCH
//! connection is, so nothing of the body is waited for.

use busbar_plugin_abi::host_side::needs::{NeedErr, NeedOut};
use busbar_plugin_abi::records::Records;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body as _, Bytes};
use hyper::client::conn::{http1, http2};
use hyper::header::{HeaderName, HeaderValue};
use hyper_util::rt::TokioIo;

use super::net::{ConnectorIo, Stream};
use super::{Admission, FetchReq, TlsPlan};

/// Where a FETCH answer goes.
pub trait Reply: Send {
    /// The HTTP status.
    fn status(&mut self, status: u16);
    /// The next bytes of the body.
    ///
    /// # Errors
    /// `Limit` when the answer's room is full.
    fn body(&mut self, bytes: &[u8]) -> Result<(), NeedErr>;
    /// One response header (after the whole body).
    ///
    /// # Errors
    /// `Limit` when the answer's room is full.
    fn header(&mut self, name: &str, value: &[u8]) -> Result<(), NeedErr>;
}

impl Reply for NeedOut<'_> {
    fn status(&mut self, status: u16) {
        self.set(u64::from(status), 0);
    }

    fn body(&mut self, bytes: &[u8]) -> Result<(), NeedErr> {
        self.put0(bytes)
    }

    fn header(&mut self, name: &str, value: &[u8]) -> Result<(), NeedErr> {
        self.pair1(name, value)
    }
}

/// Aborts the task driving a connection when the exchange ends, however it ends.
struct Driver(tokio::task::JoinHandle<()>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The request headers the plugin stated. Core owns `Host` and `Content-Length` (they are written
/// from the URL and the body, whatever the plugin said); the connection-management headers are the
/// client's alone, so a plugin that states one is refused.
fn request_headers(stated: Records<'_>) -> Result<Vec<(HeaderName, HeaderValue)>, NeedErr> {
    let mut out = Vec::new();
    for rec in stated {
        let (name, value) = rec.and_then(|r| r.pair()).map_err(|_| NeedErr::Invalid)?;
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| NeedErr::Invalid)?;
        match name.as_str() {
            "host" | "content-length" => continue,
            "connection" | "transfer-encoding" | "upgrade" | "te" | "keep-alive"
            | "proxy-connection" | "trailer" => return Err(NeedErr::Invalid),
            _ => {}
        }
        out.push((
            name,
            HeaderValue::from_bytes(value).map_err(|_| NeedErr::Invalid)?,
        ));
    }
    Ok(out)
}

fn hyper_err(e: &hyper::Error) -> NeedErr {
    if e.is_closed() || e.is_incomplete_message() || e.is_canceled() {
        NeedErr::Closed
    } else {
        NeedErr::Unavailable
    }
}

#[derive(Clone)]
struct RuntimeExecutor(tokio::runtime::Handle);
impl<F> hyper::rt::Executor<F> for RuntimeExecutor
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, future: F) {
        self.0.spawn(future);
    }
}

/// Send `request` on `stream` as HTTP/1.1 or HTTP/2 and return the response head and body with the
/// guard that keeps the connection driven.
async fn send(
    runtime: &tokio::runtime::Handle,
    stream: Stream,
    h2: bool,
    request: http::Request<Full<Bytes>>,
) -> Result<(http::response::Parts, hyper::body::Incoming, Driver), NeedErr> {
    let io = TokioIo::new(stream);
    if h2 {
        let (mut sender, conn) = http2::handshake(RuntimeExecutor(runtime.clone()), io)
            .await
            .map_err(|e| hyper_err(&e))?;
        let driver = Driver(runtime.spawn(async move {
            let _ = conn.await;
        }));
        let (parts, body) = sender
            .send_request(request)
            .await
            .map_err(|e| hyper_err(&e))?
            .into_parts();
        Ok((parts, body, driver))
    } else {
        let (mut sender, conn) = http1::handshake(io).await.map_err(|e| hyper_err(&e))?;
        let driver = Driver(runtime.spawn(async move {
            let _ = conn.await;
        }));
        let (parts, body) = sender
            .send_request(request)
            .await
            .map_err(|e| hyper_err(&e))?
            .into_parts();
        Ok((parts, body, driver))
    }
}

/// One FETCH, within `req.timeout` in all.
///
/// # Errors
/// `Invalid` for a request that is not one (URL, method, headers, credentials in the URL);
/// whatever the judge refuses; `Tls`, `Unavailable`, `Closed` for the exchange; `Limit` for a
/// response over the header or body cap; `Timeout` when the deadline passes.
pub(super) async fn fetch<P: Reply>(
    io: &ConnectorIo,
    req: FetchReq<'_>,
    admission: &dyn Admission,
    reply: &mut P,
) -> Result<(), NeedErr> {
    let timeout = req.timeout;
    crate::io::timeout_on(io.runtime(), timeout, exchange(io, req, admission, reply))
        .await
        .map_err(|_| NeedErr::Timeout)?
}

/// The `Host` header of an HTTP/1 exchange: the URL's authority as one header value.
fn host_value(authority: &str) -> Result<HeaderValue, NeedErr> {
    HeaderValue::from_str(authority).map_err(|_| NeedErr::Invalid)
}

async fn exchange<P: Reply>(
    io: &ConnectorIo,
    req: FetchReq<'_>,
    admission: &dyn Admission,
    reply: &mut P,
) -> Result<(), NeedErr> {
    // PLUGIN-URL-CREDENTIAL, the second lock: no userinfo and no '@' after the authority would end, whatever
    // the WHATWG reading of the URL makes of it.
    if busbar_contract::net::dest_holds_userinfo(req.need.url) {
        return Err(NeedErr::Invalid);
    }
    let url = super::judge::parse_fetch_url(req.need.url)?;
    let https = match url.scheme() {
        "https" => true,
        "http" => false,
        _ => return Err(NeedErr::Invalid),
    };
    // No ambient credentials: a URL's userinfo is a credential the plugin did not state as one.
    if !url.username().is_empty() || url.password().is_some() {
        return Err(NeedErr::Invalid);
    }
    let shown = url.host_str().ok_or(NeedErr::Invalid)?;
    let host = shown
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(shown);
    let port = url.port_or_known_default().ok_or(NeedErr::Invalid)?;
    let authority = match url.port() {
        Some(p) => format!("{shown}:{p}"),
        None => shown.to_owned(),
    };
    let method =
        http::Method::from_bytes(req.need.method.as_bytes()).map_err(|_| NeedErr::Invalid)?;
    let headers = request_headers(req.need.headers)?;
    let mut target = url.path().to_owned();
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query);
    }

    // CC-44: once the root handed this owner its transports, the FETCH rides the admitted client transport its
    // URL's scheme resolves to, and only that (below, `carried`). Until then (the transports open after the
    // secrets and stores that may fetch at boot) it is carried here.
    if let Some(found) = io.carried_for(req.need.url, https) {
        let (carrier, held, scheme) = found?;
        let to = Target {
            host,
            port,
            https,
            scheme,
            method,
            target,
            headers,
        };
        return carried(io, carrier, held, to, req, admission, reply).await;
    }

    // The one judgement of this exchange's one connection, before a byte is sent.
    let connect_budget = req
        .timeout
        .min(super::dial_policy(req.class).connect_timeout);
    let (stream, h2) = crate::io::timeout_on(io.runtime(), connect_budget, async {
        let route = admission.dial(host, port, https).await?;
        let net = io
            .connect_route(req.instance, &authority, &route, None, req.timeout)
            .await?;
        let pair = if https {
            let plan = TlsPlan {
                sni: host,
                alpn: "",
                trust: req.trust.clone(),
                cert: req.cert.clone(),
                waive: req.waive,
            };
            let offered = [b"h2".to_vec(), b"http/1.1".to_vec()];
            let dialled = io.secure(net, &plan, &offered, req.timeout).await?;
            let h2 = &*dialled.alpn == "h2";
            (dialled.conn, h2)
        } else {
            (Stream::Plain(net), false)
        };

        Ok::<_, NeedErr>(pair)
    })
    .await
    .map_err(|_| NeedErr::Timeout)??;

    let scheme = if https { "https" } else { "http" };
    let uri = if h2 {
        format!("{scheme}://{authority}{target}")
    } else {
        target
    };
    let mut request = http::Request::new(Full::new(Bytes::copy_from_slice(req.need.body)));
    *request.method_mut() = method;
    *request.uri_mut() = uri.parse().map_err(|_| NeedErr::Invalid)?;
    let wire = request.headers_mut();
    for (name, value) in headers {
        wire.append(name, value);
    }
    if !h2 {
        wire.insert(http::header::HOST, host_value(&authority)?);
    }

    let (parts, mut body, _driver) = send(io.runtime(), stream, h2, request).await?;

    let held = parts.headers.iter().fold(0usize, |n, (name, value)| {
        n.saturating_add(name.as_str().len())
            .saturating_add(value.as_bytes().len())
    });
    if held > req.max_headers as usize {
        return Err(NeedErr::Limit);
    }
    if req.need.status_only {
        // The answer is judged by its status alone. Nothing of the body is read: not to cap it, not to
        // drain it. The body handle and the connection's driver are dropped when this returns, which
        // closes the one connection this exchange dialled.
        drop(body);
        reply.status(parts.status.as_u16());
        for (name, value) in &parts.headers {
            reply.header(name.as_str(), value.as_bytes())?;
        }
        return Ok(());
    }
    if body.size_hint().lower() > req.max_body {
        return Err(NeedErr::Limit);
    }
    reply.status(parts.status.as_u16());
    let mut seen = 0u64;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| hyper_err(&e))?;
        if let Ok(data) = frame.into_data() {
            seen = seen.saturating_add(data.len() as u64);
            if seen > req.max_body {
                return Err(NeedErr::Limit);
            }
            reply.body(&data)?;
        }
    }
    for (name, value) in &parts.headers {
        reply.header(name.as_str(), value.as_bytes())?;
    }
    Ok(())
}

// ---- THE FETCH THROUGH ITS TRANSPORT (CC-44) ----------------------------------------------------------------
//
// Core keeps every FETCH rule and the transport only frames: the URL, the method and the stated headers are read
// and refused by `exchange` above, before anything here; the one connection is judged by the `Admission` before
// it is dialled (the judge's denylist and the operator's proxy choice are in that judgement); core makes the
// connection, its TLS with the instance's trust anchor, its client certificate, the operator's trust policy
// (pins included) and the caller's waiver, exactly as for a FETCH carried by core; the request goes out as the
// plugin stated it, with nothing of core's added and no default line of the transport's that names a credential;
// a 3xx is the answer; nothing is retried or kept; the header and body caps are core's, and the whole exchange
// runs under `fetch`'s one deadline.

/// What `exchange` read and judged of the request, handed to [`carried`].
struct Target<'u> {
    /// The URL's host, without brackets.
    host: &'u str,
    /// The URL's port, or its scheme's.
    port: u16,
    /// The URL is `https`.
    https: bool,
    /// The scheme's row in the process's scheme table.
    scheme: busbar_kernel::config_validate::schemes::DialScheme,
    method: http::Method,
    /// The path and query.
    target: String,
    /// The plugin's stated headers, as `request_headers` admitted them.
    headers: Vec<(HeaderName, HeaderValue)>,
}

/// A default client line of a transport that would add a credential to a FETCH the plugin did not state.
fn names_a_credential(name: &str) -> bool {
    ["authorization", "proxy-authorization", "cookie"]
        .iter()
        .any(|credential| name.eq_ignore_ascii_case(credential))
}

/// A carried exchange's failure as the plugin is told it: a fixed status, no text (I2).
fn carried_err(failure: &crate::native_dial::NativeFailure) -> NeedErr {
    use crate::native_dial::stage;
    match failure.cause.stage {
        stage::SECURITY => NeedErr::Tls,
        stage::DEADLINE => NeedErr::Timeout,
        _ => NeedErr::Unavailable,
    }
}

/// The far end's head as a carried exchange hands it up (`name: value\r\n` per field), as (name, value) pairs.
fn answer_fields(block: &[u8]) -> Result<Vec<(&str, &[u8])>, NeedErr> {
    let mut out = Vec::new();
    let mut rest = block;
    while !rest.is_empty() {
        let end = rest
            .windows(2)
            .position(|two| two == b"\r\n")
            .ok_or(NeedErr::Unavailable)?;
        let line = &rest[..end];
        rest = &rest[end + 2..];
        let at = line
            .windows(2)
            .position(|two| two == b": ")
            .ok_or(NeedErr::Unavailable)?;
        let name = std::str::from_utf8(&line[..at]).map_err(|_| NeedErr::Unavailable)?;
        out.push((name, &line[at + 2..]));
    }
    Ok(out)
}

/// One FETCH framed by the admitted client transport `carrier` its scheme resolved to.
async fn carried<P: Reply>(
    io: &ConnectorIo,
    carrier: &crate::native_dial::NativeCarrier,
    held: &super::net::Carried,
    to: Target<'_>,
    req: FetchReq<'_>,
    admission: &dyn Admission,
    reply: &mut P,
) -> Result<(), NeedErr> {
    use crate::native_dial::{Located, NativeConnection, NativeDial, NativeHead, Tunnel};
    use busbar_contract::conn::PieceKind;
    use busbar_contract::secure::SecureVec;
    use std::future::poll_fn;
    use std::task::Poll;

    // No added credential: the transport's own default client lines go on every head it frames.
    let defaults = carrier
        .port
        .defaults(busbar_plugin_abi::transport::ROLE_CLIENT);
    if defaults.iter().any(|(name, _)| names_a_credential(name)) {
        return Err(NeedErr::Denied);
    }
    // Core's own field names (the sealed-value metadata) are never a plugin's to state.
    let mut fields = Vec::with_capacity(to.headers.len());
    for (name, value) in to.headers {
        let bytes = name.as_str().as_bytes();
        if busbar_contract::conn::is_sealed_fields_field(bytes)
            || busbar_contract::conn::is_sealed_query_field(bytes)
        {
            return Err(NeedErr::Invalid);
        }
        fields.push((name.as_str().to_owned(), value.as_bytes().to_vec()));
    }
    let authority = if to.host.contains(':') {
        format!("[{}]:{}", to.host, to.port)
    } else {
        format!("{}:{}", to.host, to.port)
    };

    // The one judgement of this exchange's one connection, before a byte is sent.
    let connect_budget = req
        .timeout
        .min(super::dial_policy(req.class).connect_timeout);
    let route = crate::io::timeout_on(
        io.runtime(),
        connect_budget,
        admission.dial(to.host, to.port, to.https),
    )
    .await
    .map_err(|_| NeedErr::Timeout)??;
    let mut addrs = route.addrs.into_iter();
    let addr = addrs.next().ok_or(NeedErr::Invalid)?;
    // Through the operator's proxy the addresses are the proxy's; the CONNECT names the judged target.
    let tunnel = route.tunnel.map(
        |tunnel| match tunnel.target.parse::<std::net::SocketAddr>() {
            Ok(at) => Tunnel::to_address(tunnel.hop, at, None),
            Err(_) => Tunnel::to_name(tunnel.hop, tunnel.target, None),
        },
    );
    let tls = if to.https {
        let plan = TlsPlan {
            sni: to.host,
            alpn: "",
            trust: req.trust.clone(),
            cert: req.cert.clone(),
            waive: req.waive,
        };
        let offered: Vec<Vec<u8>> = carrier
            .port
            .alpn(busbar_plugin_abi::transport::ROLE_CLIENT)
            .iter()
            .map(|id| id.as_bytes().to_vec())
            .collect();
        Some(io.configs().get(&authority, &plan, &offered)?)
    } else {
        None
    };
    let located = Located {
        // The SNI name (`to.host`) is read back from the authority (`Located::name`).
        authority: crate::native_dial::Authority::of_text(&authority).ok_or(NeedErr::Invalid)?,
        secure: to.https,
        carrier: carrier.carrier,
        scheme: to.scheme,
    };
    let refused = |failure: &crate::native_dial::NativeFailure| {
        let err = carried_err(failure);
        if err == NeedErr::Tls {
            io.tls_refused(&authority, req.instance);
        }
        err
    };
    let mut conn = NativeConnection::dial(
        carrier.clone(),
        NativeDial {
            located,
            addr,
            also: addrs.collect(),
            tls,
            anchors: None,
            open_timeout: connect_budget,
            storage: held.storage.clone(),
            tunnel,
        },
    )
    // Judged by the need network's own trust store and the need's own anchor (the plan above): a refused
    // handshake's BUSBAR-5047 record names them.
    .map(|conn| {
        conn.judged_by(crate::egress_audit::Judge::Need(
            std::sync::Arc::clone(io.configs().trust()),
            req.trust.as_ref().map(|anchor| anchor.sha256),
        ))
    })
    .map_err(|failure| refused(&failure))?;
    #[cfg(test)]
    if let Some(framer) = held.framer {
        conn.framed_by(framer)
            .map_err(|failure| refused(&failure))?;
    }

    let body = req.need.body;
    let body_follows = !body.is_empty();
    let mut head = Some(NativeHead {
        method: to.method.as_str().as_bytes().to_vec(),
        target: to.target.into_bytes(),
        fields,
        body_len: body_follows.then_some(body.len() as u64),
        budget: None,
        sealed_in_clear: false,
    });
    let stream = poll_fn(|cx| conn.poll_send_head(cx, &mut head, body_follows))
        .await
        .map_err(|failure| refused(&failure))?;
    drop(head);
    let mut sent = 0;
    while sent < body.len() {
        let rest = &body[sent..];
        let took = poll_fn(|cx| conn.poll_send_body(cx, stream, rest, true))
            .await
            .map_err(|failure| refused(&failure))?;
        sent += took;
    }

    // The head, taken whole, then held to the header cap.
    poll_fn(|cx| {
        if conn.poll_ready(cx, stream) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    let mut block = SecureVec::zeroed(conn.waiting_head_len(stream).unwrap_or(0));
    let head = poll_fn(|cx| conn.poll_read(cx, stream, &mut block[..]))
        .await
        .map_err(|failure| refused(&failure))?;
    if head.kind != PieceKind::Fields {
        return Err(NeedErr::Unavailable);
    }
    let status = head
        .status_code
        .and_then(|code| u16::try_from(code).ok())
        .ok_or(NeedErr::Unavailable)?;
    let pairs = answer_fields(&block[..head.len])?;
    let kept = pairs.iter().fold(0usize, |n, (name, value)| {
        n.saturating_add(name.len()).saturating_add(value.len())
    });
    if kept > req.max_headers as usize {
        return Err(NeedErr::Limit);
    }
    if req.need.status_only {
        // The answer is judged by its status alone: nothing of the body is read, and the connection is dropped
        // with this exchange, as every FETCH connection is.
        reply.status(status);
        for (name, value) in &pairs {
            reply.header(name, value)?;
        }
        return Ok(());
    }
    if head.declared_len.is_some_and(|len| len > req.max_body) {
        return Err(NeedErr::Limit);
    }
    reply.status(status);
    let mut chunk = SecureVec::zeroed(crate::native_dial::READ_CHUNK);
    let mut seen = 0u64;
    loop {
        let piece = poll_fn(|cx| conn.poll_read(cx, stream, &mut chunk[..]))
            .await
            .map_err(|failure| refused(&failure))?;
        match piece.kind {
            PieceKind::Body => {
                seen = seen.saturating_add(piece.len as u64);
                if seen > req.max_body {
                    return Err(NeedErr::Limit);
                }
                reply.body(&chunk[..piece.len])?;
            }
            // The far end's trailers are no part of a FETCH answer.
            PieceKind::Fields => {}
            PieceKind::Completion => break,
            PieceKind::HookReply => return Err(NeedErr::Unavailable),
        }
    }
    conn.finish(stream);
    for (name, value) in &pairs {
        reply.header(name, value)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/need_exchange_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/fetch_carried.rs"]
mod carried_tests;
