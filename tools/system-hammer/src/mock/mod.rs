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

pub mod far_end;
pub mod ldap;
pub mod shaped;

use bytes::Bytes;
use far_end::FarEnds;
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper_util::rt::{TokioExecutor, TokioIo};
use shaped::Shaped;
use sonic_rs::Value;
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
}

impl Default for MockConfig {
    fn default() -> Self {
        Self {
            reply_pad: 0,
            stream_chunks: 8,
            chunk_interval_us: 0,
            delay_us: 0,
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
        let mut m = sonic_rs::Object::new();
        for (name, count) in self.names.iter().zip(&self.counts) {
            m.insert(name, count.load(Ordering::Relaxed));
        }
        m.insert("accept_errors", self.accept_errors.load(Ordering::Relaxed));
        if let Some(u) = self.unknown.lock().unwrap().clone() {
            m.insert("unknown_last", u.as_str());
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
    /// The LDAP directory (`ldap`), plain TCP on 127.0.0.1: the directory auth plugins dial it.
    pub ldap_addr: SocketAddr,
    /// `sha256/<base64>` of the TLS certificate's SubjectPublicKeyInfo (a `cert_spki` pin).
    pub spki_pin: String,
    /// The certificate, PEM (a `ca_cert_pem` trust root).
    pub cert_pem: String,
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
        let ldap_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        ldap_listener.set_nonblocking(true)?;
        let ldap_addr = ldap_listener.local_addr()?;
        // Each prepared body names the listener that serves it, port included.
        let mut far_ends =
            FarEnds::load([&format!("http://{addr}"), &format!("https://{tls_addr}")])
                .map_err(std::io::Error::other)?;
        let stats = Arc::new(Stats::new(&far_ends.names));
        let mut vars = far_ends.vars.clone();
        vars.push(("LDAP_ADDR".into(), ldap_addr.to_string()));
        vars.push(("LDAP_URL".into(), format!("ldap://{ldap_addr}")));
        let ldap_slot = far_ends
            .names
            .iter()
            .position(|n| n == "ldap")
            .ok_or_else(|| std::io::Error::other("far-ends.yaml: no `ldap` far end"))?;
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
        let st_tls = Arc::clone(&state);
        let ldap_stats = Arc::clone(&stats);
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
        rt.spawn(async move {
            let listener = tokio::net::TcpListener::from_std(tls_listener).expect("listener");
            loop {
                let Some((stream, _)) = accepted(listener.accept().await, &st_tls.stats).await
                else {
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let (acceptor, st) = (acceptor.clone(), Arc::clone(&st_tls));
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(stream).await {
                        serve(st, tls, true).await;
                    }
                });
            }
        });
        rt.spawn(async move {
            let listener = tokio::net::TcpListener::from_std(ldap_listener).expect("listener");
            let dir = Arc::new(ldap::Directory::corp());
            loop {
                let Some((stream, _)) = accepted(listener.accept().await, &ldap_stats).await else {
                    continue;
                };
                let _ = stream.set_nodelay(true);
                tokio::spawn(ldap::connection(
                    stream,
                    Arc::clone(&dir),
                    Arc::clone(&ldap_stats),
                    ldap_slot,
                ));
            }
        });
        Ok(Mock {
            addr,
            tls_addr,
            ldap_addr,
            spki_pin,
            cert_pem,
            stats,
            vars,
            _rt: rt,
        })
    }

    pub fn base(&self) -> String {
        format!("http://{}", self.addr)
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

/// A self-signed LEAF certificate (`basicConstraints` critical `CA:FALSE`) for
/// 127.0.0.1/localhost, its SPKI pin and its PEM. A scenario pins it with `cert_spki` AND names
/// the PEM as the member's own root (`tls.ca_cert_pem`): the pin is checked on top of the chain,
/// never instead of it, and a `CA:TRUE` certificate served as the leaf is refused.
fn tls_acceptor() -> std::io::Result<(tokio_rustls::TlsAcceptor, String, String)> {
    use base64::Engine as _;
    use rcgen::PublicKeyData as _;
    let signing_key = rcgen::KeyPair::generate().map_err(std::io::Error::other)?;
    let mut params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".into()])
            .map_err(std::io::Error::other)?;
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    let cert = params
        .self_signed(&signing_key)
        .map_err(std::io::Error::other)?;
    let ck = rcgen::CertifiedKey { cert, signing_key };
    let spki = ck.signing_key.subject_public_key_info();
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &spki);
    let pin = format!(
        "sha256/{}",
        base64::engine::general_purpose::STANDARD.encode(digest.as_ref())
    );
    let pem = ck.cert.pem();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(std::io::Error::other)?
    .with_no_client_auth()
    .with_single_cert(vec![ck.cert.der().clone()], key)
    .map_err(std::io::Error::other)?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok((tokio_rustls::TlsAcceptor::from(Arc::new(cfg)), pin, pem))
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

    if let Some(route) = st.far_ends.find(&method, &path) {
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
    use sonic_rs::JsonValueTrait as _;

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

    fn parse(b: &[u8]) -> sonic_rs::Value {
        sonic_rs::from_slice(b).expect("valid JSON")
    }

    const BASES: [&str; far_end::LISTENERS] = ["http://127.0.0.1:9", "https://127.0.0.1:9"];

    fn far_ends() -> FarEnds {
        FarEnds::load(BASES).expect("far-ends.yaml loads")
    }

    fn route<'a>(fe: &'a FarEnds, method: &str, path: &str) -> &'a far_end::Route {
        let m = http::Method::from_bytes(method.as_bytes()).unwrap();
        fe.find(&m, path)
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
        let id = sonic_rs::json!(7);
        let v = parse(&mcp_body("tools/call", &id).unwrap());
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], 7);
        assert_eq!(v["result"]["content"][0]["text"], "ping: hammer");
        assert_eq!(v["result"]["isError"], false);

        let id = sonic_rs::json!("req-\"q\"");
        let v = parse(&mcp_body("tools/list", &id).unwrap());
        assert_eq!(v["id"], "req-\"q\"");
        let tool = &v["result"]["tools"][0];
        assert_eq!(tool["name"], "ping");
        assert_eq!(tool["description"], super::MCP_PING_DESCRIPTION);
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);

        let v = parse(&mcp_body("initialize", &sonic_rs::json!(1)).unwrap());
        assert_eq!(v["result"]["serverInfo"]["name"], "hammer-mcp");
        let v = parse(&mcp_body("ping", &sonic_rs::json!(2)).unwrap());
        assert_eq!(v["result"], sonic_rs::json!({}));
        let v = parse(&mcp_body("other", &sonic_rs::json!(3)).unwrap());
        assert_eq!(v["result"], sonic_rs::json!({}));
        assert!(mcp_body("notifications/initialized", &Value::default()).is_none());
    }

    #[test]
    fn a2a_body_echoes_the_id() {
        let fe = far_ends();
        let id = sonic_rs::json!("a-1");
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
}
