// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// shared by several test binaries; each uses a subset
#![allow(dead_code, unused_imports)]

//! Support for the end-to-end listener tests (`tests/e2e_*.rs`): the real binary booted on a
//! written deployment, scripted far ends on loopback sockets, and what a caller and an operator
//! can read back. Nothing here reaches into the engine: every fact a test asserts crossed a socket.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::json::{json, Value};

use crate::common;

/// The cross-dialect translation matrix (DESIGN-REFINE §24.3): the far ends, the runner and the six
/// checks every plane's table is held to (`tests/e2e_xdialect.rs`).
pub mod xdialect;

/// The MCP plane's cross-revision table (card XD-6-RUN): four caller revisions by five upstream
/// forms by five operations, and the refused rows (`tests/e2e_xdialect.rs`, `e2e_xdialect_mcp`).
pub mod xdialect_mcp;

/// A real in-process WebRTC caller and provider peer on loopback (`tests/e2e_realtime_ticket.rs`;
/// proven against each other in `tests/e2e_harness_caller.rs`).
pub mod caller;
pub use caller::{provider_answer, wait_until, Caller, ProviderPeer};

/// The operator's token on every node these tests boot.
pub const ADMIN_TOKEN: &str = "e2e-listener-admin";

/// The SHA-256 of [`ADMIN_TOKEN`] (64 lower-case hex): the 1.6 operator credential is the admin-tokens plugin's
/// `settings: {sha256}` (BUSBAR-3115), never the token itself.
const ADMIN_TOKEN_SHA256: &str = "fedf2a2125e6a9e22b46439590e96f5d7cfc26d513b398d62102f5bf510f1f66";

/// How long a test waits for something the node does after its answer (a record sealed, a far
/// end told). Only a broken node reaches it.
pub const WAIT: Duration = Duration::from_secs(20);

/// The body cap every node here configures (`limits.request_body_max_bytes`).
pub const BODY_CAP: usize = 1024 * 1024;

/// The one answer an unverified caller is given, whatever it asked for.
pub const UNVERIFIED_BODY: &[u8] =
    br#"{"error":{"code":"authentication_required","message":"authentication required"}}"#;

/// The statuses admission answers. A request that was admitted is answered none of them.
pub const ADMISSION_STATUSES: [u16; 5] = [401, 403, 404, 405, 413];

/// The variables a runner names the dropped-in images by (`busbar-ci-checks test-libs` rows). A
/// distribution that links the image needs none; one that does not is given the image here.
pub const WEBHOOK_SIGNATURE_IMAGE: &str = "BUSBAR_TEST_AUTH_WEBHOOK_SIGNATURE_CDYLIB";
pub const WEBREQUEST_HOOK_IMAGE: &str = "BUSBAR_TEST_HOOK_WEBREQUEST_CDYLIB";

/// One OpenAI chat request for the pool `e2e`.
pub const CHAT: &[u8] = br#"{"model":"e2e","messages":[{"role":"user","content":"hi"}]}"#;

/// An OpenAI chat completion reporting this usage.
pub fn chat_answer(prompt_tokens: u64, completion_tokens: u64) -> Value {
    json!({
        "id": "chatcmpl-e2e", "object": "chat.completion", "created": 1, "model": "test-model",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens,
                  "total_tokens": prompt_tokens + completion_tokens}
    })
}

/// A far end that answers every request with one scripted JSON answer and keeps what it was sent.
pub struct Scripted {
    pub port: u16,
    answer: Arc<Mutex<(u16, String)>>,
    #[allow(clippy::type_complexity)] // shape of a one-off test fixture; a named type adds nothing
    received: Arc<Mutex<Vec<(String, Vec<u8>)>>>,
}

impl Scripted {
    pub fn start(status: u16, body: &Value) -> Scripted {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a scripted far end");
        let port = listener.local_addr().expect("its address").port();
        let answer = Arc::new(Mutex::new((status, body.to_string())));
        let received = Arc::new(Mutex::new(Vec::new()));
        let (answers, requests) = (Arc::clone(&answer), Arc::clone(&received));
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (answers, requests) = (Arc::clone(&answers), Arc::clone(&requests));
                std::thread::spawn(move || {
                    let mut conn = conn;
                    let Some(request) = common::upstream::read_request(&mut conn) else {
                        return;
                    };
                    requests.lock().expect("the requests").push(request);
                    let (status, body) = answers.lock().expect("the answer").clone();
                    common::upstream::respond(&mut conn, status, &body);
                });
            }
        });
        Scripted {
            port,
            answer,
            received,
        }
    }

    /// What every later request is answered with.
    pub fn set(&self, status: u16, body: &Value) {
        *self.answer.lock().expect("the answer") = (status, body.to_string());
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    /// How many POSTs arrived whose request line names `path_part` (a probe is not a POST).
    pub fn posts(&self, path_part: &str) -> usize {
        self.received
            .lock()
            .expect("the requests")
            .iter()
            .filter(|(head, _)| {
                let line = head.lines().next().unwrap_or("");
                line.starts_with("POST ") && line.contains(path_part)
            })
            .count()
    }

    /// The bodies of every POST whose request line names `path_part`, in arrival order.
    pub fn post_bodies(&self, path_part: &str) -> Vec<Vec<u8>> {
        self.received
            .lock()
            .expect("the requests")
            .iter()
            .filter(|(head, _)| {
                let line = head.lines().next().unwrap_or("");
                line.starts_with("POST ") && line.contains(path_part)
            })
            .map(|(_, body)| body.clone())
            .collect()
    }

    /// The request heads (request line and headers) of every POST whose request line names
    /// `path_part`, in arrival order.
    pub fn post_heads(&self, path_part: &str) -> Vec<String> {
        self.received
            .lock()
            .expect("the requests")
            .iter()
            .filter(|(head, _)| {
                let line = head.lines().next().unwrap_or("");
                line.starts_with("POST ") && line.contains(path_part)
            })
            .map(|(head, _)| head.clone())
            .collect()
    }
}

/// A loopback port nothing listens on: a dial to it is refused.
pub fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a port to close");
    listener.local_addr().expect("its address").port()
}

/// What one request was answered with.
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    /// Names in lower case, in the order sent.
    pub headers: Vec<(String, String)>,
    /// The body with any chunked framing removed.
    pub body: Vec<u8>,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json(&self) -> Value {
        busbar_contract::json::parse_value(&self.body)
            .unwrap_or_else(|_| panic!("the answer is JSON: {} {}", self.status, self.text()))
    }

    /// Whether admission let the request through: none of the statuses admission answers.
    pub fn admitted(&self) -> bool {
        !ADMISSION_STATUSES.contains(&self.status)
    }

    /// Whether this is the one unverified answer, byte for byte.
    pub fn is_the_unverified_answer(&self) -> bool {
        self.status == 401
            && self.body == UNVERIFIED_BODY
            && self.header("content-type") == Some("application/json")
    }

    /// The header names sent, sorted, without the clock's.
    pub fn header_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .headers
            .iter()
            .map(|(name, _)| name.as_str())
            .filter(|name| *name != "date")
            .collect();
        names.sort();
        names
    }

    /// A whole HTTP/1.1 answer as read to the end of its connection.
    pub fn parse(raw: &[u8]) -> Reply {
        let split = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap_or_else(|| {
                panic!(
                    "the node sent no complete answer head: {:?}",
                    String::from_utf8_lossy(raw)
                )
            });
        let head = String::from_utf8_lossy(&raw[..split]).into_owned();
        let mut lines = head.lines();
        let status = lines
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .unwrap_or_else(|| panic!("the answer has a status line: {head}"));
        let headers: Vec<(String, String)> = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
            .collect();
        let chunked = headers.iter().any(|(name, value)| {
            name == "transfer-encoding" && value.eq_ignore_ascii_case("chunked")
        });
        let rest = &raw[split + 4..];
        let body = if chunked {
            dechunk(rest).unwrap_or_else(|why| panic!("a chunked answer is whole: {why}"))
        } else {
            rest.to_vec()
        };
        Reply {
            status,
            headers,
            body,
        }
    }
}

/// The bytes of a chunked body that ran to its final chunk.
pub fn dechunk(mut wire: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut body = Vec::new();
    loop {
        let end = wire
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or("a chunk size line is missing")?;
        let size = wire[..end]
            .split(|byte| *byte == b';')
            .next()
            .unwrap_or(&[]);
        let size = std::str::from_utf8(size)
            .ok()
            .and_then(|text| usize::from_str_radix(text.trim(), 16).ok())
            .ok_or("a chunk size is not hexadecimal")?;
        wire = &wire[end + 2..];
        if size == 0 {
            return Ok(body);
        }
        let chunk = wire.get(..size).ok_or("a chunk is cut short")?;
        body.extend_from_slice(chunk);
        wire = wire
            .get(size..)
            .and_then(|rest| rest.strip_prefix(b"\r\n"))
            .ok_or("a chunk does not end in CRLF")?;
    }
}

/// `Authorization: Bearer <token>`'s value.
pub fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

/// Whether the wire holds an entire self-delimited HTTP answer. An unframed answer
/// still needs EOF; a framed answer does not borrow the peer's connection lifetime.
pub fn http_answer_complete(raw: &[u8]) -> bool {
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let Ok(head) = std::str::from_utf8(&raw[..split]) else {
        return false;
    };
    let field = |name: &str| {
        head.lines()
            .skip(1)
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim())
    };
    let mut body = &raw[split + 4..];
    if field("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        loop {
            let Some(end) = body.windows(2).position(|w| w == b"\r\n") else {
                return false;
            };
            let size = body[..end].split(|b| *b == b';').next().unwrap_or(&[]);
            let Some(size) = std::str::from_utf8(size)
                .ok()
                .and_then(|s| usize::from_str_radix(s.trim(), 16).ok())
            else {
                return false;
            };
            body = &body[end + 2..];
            if size == 0 {
                // The empty trailer section or all trailers and their final blank line.
                return body.starts_with(b"\r\n") || body.windows(4).any(|w| w == b"\r\n\r\n");
            }
            let Some(rest) = body.get(size..).and_then(|r| r.strip_prefix(b"\r\n")) else {
                return false;
            };
            body = rest;
        }
    }
    field("content-length")
        .and_then(|s| s.parse::<usize>().ok())
        .is_some_and(|length| body.len() >= length)
}

/// Kept-alive connections to the nodes this process drives, by port ([`Node::kept_alive`] and the
/// XDIALECT harness's [`xdialect::http_call`]). A fresh `Connection: close` socket per request left
/// one TIME_WAIT pair per request on the host; a table of hundreds of rows, several runs each, beside
/// its siblings ran a macOS host's loopback out of them and connects to the nodes timed out at once
/// (pipeline 52811 macos-root 217255, "connect to the node: Operation timed out").
static KEPT: Mutex<std::collections::BTreeMap<u16, Vec<TcpStream>>> =
    Mutex::new(std::collections::BTreeMap::new());

/// Close and forget the kept connections to `port` (its node is gone).
pub fn forget_kept(port: u16) {
    KEPT.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&port);
}

/// Whether `raw` (an answer to `method`) is whole on a connection that stays open: framed by its
/// length or its chunks, or an answer that carries no body (`HEAD`, 1xx, 204, 304). An unframed
/// answer is whole only at the connection's end.
fn kept_answer_whole(method: &str, raw: &[u8]) -> bool {
    if http_answer_complete(raw) {
        return true;
    }
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let status = std::str::from_utf8(&raw[..split])
        .ok()
        .and_then(|head| head.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok());
    method == "HEAD" || status.is_some_and(|s| (100..200).contains(&s) || s == 204 || s == 304)
}

/// Whether the answer's head says the node closes the connection after it.
fn answer_closes(raw: &[u8]) -> bool {
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return true;
    };
    String::from_utf8_lossy(&raw[..split])
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .any(|(name, value)| {
            name.trim().eq_ignore_ascii_case("connection")
                && value.trim().eq_ignore_ascii_case("close")
        })
}

/// One HTTP/1.1 request (`head`, its blank line included, and `body`) to `port` on a kept-alive
/// connection: the answer's bytes, read to the end of the answer, or to EOF or `wait` (a cut answer is
/// returned as it stands). A connection whose answer was whole and that the node keeps goes back to the
/// pool. A pooled connection the node closed meanwhile (nothing written, or no byte read) is replaced
/// once by a fresh one; a fresh connection's failure is the answer.
pub fn kept_exchange(
    port: u16,
    method: &str,
    head: &str,
    body: &[u8],
    wait: Duration,
) -> std::io::Result<Vec<u8>> {
    let mut pooled = KEPT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_mut(&port)
        .and_then(Vec::pop);
    loop {
        let reused = pooled.is_some();
        let mut stream = match pooled.take() {
            Some(stream) => stream,
            None => TcpStream::connect(("127.0.0.1", port))?,
        };
        let _ = stream.set_read_timeout(Some(wait));
        if let Err(error) = stream.write_all(head.as_bytes()) {
            if reused {
                continue;
            }
            return Err(error);
        }
        // A node that answers on the head may close before the body is taken: that is its answer.
        let _ = stream.write_all(body);
        let _ = stream.flush();
        let mut raw = Vec::new();
        let mut chunk = [0; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
            }
            if kept_answer_whole(method, &raw) {
                break;
            }
        }
        if raw.is_empty() && reused {
            continue;
        }
        if kept_answer_whole(method, &raw) && !answer_closes(&raw) {
            KEPT.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entry(port)
                .or_default()
                .push(stream);
        }
        return Ok(raw);
    }
}

/// One HTTP/1.1 request on its own connection, read to the end of the answer.
pub fn send(port: u16, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to the node");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("a read timeout");
    let mut head =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if method != "GET" || !body.is_empty() {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).expect("send the head");
    // A node that answers on the head may close before the body is taken: that is its answer.
    let _ = stream.write_all(body);
    let _ = stream.flush();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    Reply::parse(&raw)
}

/// One HTTP/1.1 request on a kept-alive connection ([`kept_exchange`]), reusing one socket per
/// port so high-volume probe loops do not exhaust loopback ephemeral ports in TIME_WAIT.
pub fn send_kept(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Reply {
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if method != "GET" || !body.is_empty() {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    let raw = kept_exchange(port, method, &head, body, Duration::from_secs(30))
        .expect("connect to the node");
    Reply::parse(&raw)
}

/// A JSON POST carrying this bearer on a kept-alive connection ([`send_kept`]).
pub fn post_json_kept(port: u16, path: &str, token: &str, body: &[u8]) -> Reply {
    let authorization = bearer(token);
    send_kept(
        port,
        "POST",
        path,
        &[
            ("Authorization", authorization.as_str()),
            ("Content-Type", "application/json"),
        ],
        body,
    )
}

/// A JSON POST carrying this bearer.
pub fn post_json(port: u16, path: &str, token: &str, body: &[u8]) -> Reply {
    let authorization = bearer(token);
    send(
        port,
        "POST",
        path,
        &[
            ("Authorization", authorization.as_str()),
            ("Content-Type", "application/json"),
        ],
        body,
    )
}

/// A deployment being written: the fixed part every node here shares, and what one test adds.
pub struct Deployment {
    dir: PathBuf,
    pub data: u16,
    pub admin: u16,
    pub upstream_request_timeout_secs: Option<u64>,
    providers: Vec<(String, String, String)>,
    /// Providers that take no credential (`api_key: none`), by name.
    keyless: Vec<String>,
    /// Providers reached only by a non-llm plane (decisions): `error_map` is the llm plane's key,
    /// and no reached image owns it for these, so it is not written.
    non_llm: Vec<String>,
    /// Keys written under a provider's `providers.<name>` entry in config.yaml beside its credential (the
    /// operator's own keys, e.g. its `insecure_transport`), by name, as YAML lines indented under the entry.
    provider_keys: Vec<(String, String)>,
    identities: String,
    sections: String,
    env: Vec<(String, String)>,
    staged: bool,
    /// The data chain's members as flow YAML (`[keys]` unless a test names another).
    chain: String,
    /// Whether to configure the core credential signing key (enabled by default).
    signing_key: bool,
    /// The admin chain's members as flow YAML (`[admin-tokens]` unless a test names another).
    admin_auth: String,
    /// The `public_url` written instead of the loopback `http://` default (an `https` origin a
    /// plane publishes callbacks under, while the listener itself stays plaintext loopback).
    public_url_override: Option<String>,
    /// `auth.role_bindings` written as block YAML (two-space indented under `role_bindings:`).
    role_bindings: String,
    /// `store:` as flow YAML: the in-memory Store unless [`Deployment::durable_store`] names the
    /// application Store.
    store: String,
    /// The data listener's `tls:` (its certificate and key files) written instead of its loopback
    /// plaintext acceptance ([`Deployment::data_tls`]).
    data_tls: Option<(PathBuf, PathBuf)>,
}

impl Deployment {
    pub fn new(tag: &str) -> Deployment {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "busbar-e2e-{tag}-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_nanos()),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("the deployment's directory");
        Deployment {
            dir,
            data: common::boot::free_port(),
            admin: common::boot::free_port(),
            upstream_request_timeout_secs: None,
            providers: Vec::new(),
            keyless: Vec::new(),
            non_llm: Vec::new(),
            provider_keys: Vec::new(),
            identities: String::new(),
            sections: String::new(),
            env: Vec::new(),
            staged: false,
            chain: "[keys]".to_owned(),
            signing_key: true,
            admin_auth: "[admin-tokens]".to_owned(),
            public_url_override: None,
            role_bindings: String::new(),
            store: "{module: memory}".to_owned(),
            data_tls: None,
        }
    }

    /// The address callers reach the data listener at, as the deployment publishes it.
    pub fn public_url(&self) -> String {
        self.public_url_override
            .clone()
            .unwrap_or_else(|| format!("http://127.0.0.1:{}", self.data))
    }

    /// Serve the data listener over TLS with this certificate and key (PEM), written as its `tls:`
    /// in place of the loopback plaintext acceptance (the two contradict each other), and publish
    /// `https://127.0.0.1:<data>` unless a test names another `public_url`. The readiness wait then
    /// reads the listening lines alone: a plaintext `/healthz` is not served by a TLS listener.
    pub fn data_tls(mut self, cert_pem: &str, key_pem: &str) -> Deployment {
        let cert = self.dir.join("data-cert.pem");
        let key = self.dir.join("data-key.pem");
        std::fs::write(&cert, cert_pem).expect("write the data listener's certificate");
        std::fs::write(&key, key_pem).expect("write the data listener's key");
        self.data_tls = Some((cert, key));
        if self.public_url_override.is_none() {
            self.public_url_override = Some(format!("https://127.0.0.1:{}", self.data));
        }
        self
    }

    /// Publish this `public_url` (a bare origin) instead of the loopback `http://` default.
    pub fn public_url_override(mut self, url: &str) -> Deployment {
        self.public_url_override = Some(url.to_owned());
        self
    }

    /// A provider of this protocol at this base URL, keyed by the `MOCK_KEY` secret.
    pub fn provider(mut self, name: &str, protocol: &str, base_url: &str) -> Deployment {
        self.providers
            .push((name.to_owned(), protocol.to_owned(), base_url.to_owned()));
        self
    }

    /// A provider of this protocol at this base URL that only the decisions plane reaches: the
    /// catalog entry carries no llm-plane `error_map`.
    pub fn decisions_provider(self, name: &str, protocol: &str, base_url: &str) -> Deployment {
        self.non_llm_provider(name, protocol, base_url)
    }

    /// A provider of this protocol at this base URL that only a plane other than llm reaches (its
    /// members are that plane's own): the catalog entry carries no llm-plane `error_map`, which no
    /// image reaching it owns.
    pub fn non_llm_provider(mut self, name: &str, protocol: &str, base_url: &str) -> Deployment {
        self.non_llm.push(name.to_owned());
        self.provider(name, protocol, base_url)
    }

    /// A provider that takes no credential and that only a plane other than llm reaches: a
    /// loopback plaintext upstream with no llm-plane `error_map` (no image reaching it owns one).
    pub fn non_llm_keyless_provider(
        mut self,
        name: &str,
        protocol: &str,
        base_url: &str,
    ) -> Deployment {
        self.keyless.push(name.to_owned());
        self.non_llm_provider(name, protocol, base_url)
    }

    /// A provider of this protocol at this base URL that takes no credential (`api_key: none`):
    /// a loopback plaintext upstream, as the live engine of the kit runs one. A credential is never
    /// presented over plaintext, so a keyed provider there is not dialled.
    pub fn keyless_provider(mut self, name: &str, protocol: &str, base_url: &str) -> Deployment {
        self.keyless.push(name.to_owned());
        self.provider(name, protocol, base_url)
    }

    /// A provider that takes no credential, as [`Deployment::keyless_provider`], that only a plane
    /// other than llm reaches, as [`Deployment::non_llm_provider`].
    pub fn keyless_non_llm_provider(
        mut self,
        name: &str,
        protocol: &str,
        base_url: &str,
    ) -> Deployment {
        self.non_llm.push(name.to_owned());
        self.keyless_provider(name, protocol, base_url)
    }

    /// One more key of provider `name`'s `providers.<name>` entry in config.yaml, as one flow-YAML line
    /// (`insecure_transport: { accept: plaintext, reason: "..." }`): what the operator's document states for it.
    pub fn provider_key(mut self, name: &str, line: &str) -> Deployment {
        self.provider_keys.push((name.to_owned(), line.to_owned()));
        self
    }

    /// One more `identity-providers` entry: its name and its definition as flow YAML.
    pub fn identity(mut self, name: &str, definition: &str) -> Deployment {
        self.identities
            .push_str(&format!("  {name}: {definition}\n"));
        self
    }

    /// The data chain's members, as flow YAML (`[anonymous]`, `[keys, anonymous]`, ...).
    pub fn chain(mut self, members: &str) -> Deployment {
        self.chain = members.to_owned();
        self
    }

    /// Omit `auth.signing_key` for deployments that do not use core-issued credentials.
    /// The data chain must not name `keys`; without custody, the core issuer stays dormant.
    pub fn without_signing_key(mut self) -> Deployment {
        self.signing_key = false;
        self
    }

    /// The admin chain's members, as flow YAML (`[admin-tokens, keys]`, ...).
    pub fn admin_auth(mut self, members: &str) -> Deployment {
        self.admin_auth = members.to_owned();
        self
    }

    /// The application Store (the sqlite row, `BUSBAR_TEST_SQLITE_CDYLIB`) in place of the
    /// in-memory one, its file in this deployment's directory: the keys minted and the unit
    /// records sealed by one process are served again after [`Node::reboot`]. The in-memory Store
    /// is Ephemeral (its journal and keys end with the process), so a test that reads across a
    /// restart names this. An unset image fails here naming its variable: never a skip.
    pub fn durable_store(mut self) -> Deployment {
        let library = common::plugins::application_store_library();
        let module = common::plugins::native_image(&library).name;
        self.store = format!(
            "{{ module: \"{module}\", settings: {{ db_path: \"{}\" }} }}",
            self.dir.join("application.sqlite").display()
        );
        self.staged_image("store", common::plugins::STORE_IMAGE.variable)
    }

    /// Top-level YAML appended as written (`{data_port}` and `{admin_port}` are filled in).
    pub fn section(mut self, yaml: &str) -> Deployment {
        self.sections.push_str(
            &yaml
                .replace("{data_port}", &self.data.to_string())
                .replace("{admin_port}", &self.admin.to_string()),
        );
        if !self.sections.ends_with('\n') {
            self.sections.push('\n');
        }
        self
    }

    /// An `auth.role_bindings` entry for the identity provider `provider`: every role of it is
    /// bound to `binding` (flow YAML, e.g. `{ allowed_streams: ["*"] }`).
    pub fn role_binding(mut self, provider: &str, binding: &str) -> Deployment {
        self.role_bindings
            .push_str(&format!("    {provider}:\n      \"*\": {binding}\n"));
        self
    }

    pub fn env(mut self, name: &str, value: &str) -> Deployment {
        self.env.push((name.to_owned(), value.to_owned()));
        self
    }

    /// The image `variable` names, dropped in as a signed archive under the fixture publisher.
    /// An absent variable is a provisioning failure; this fixture requires the real image.
    pub fn staged_image(self, kind: &str, variable: &str) -> Deployment {
        self.staged_under(kind, variable, false)
    }

    /// The image `variable` names, dropped in as the release's own: published by Busbar under a
    /// real release seal rooted at the key this harness node takes as its first-party release
    /// key (a bare manifest signature is refused for a first-party artifact). What only a
    /// first-party image is granted (the host recorder of `/metrics`) is then granted to it.
    pub fn staged_release_image(self, kind: &str, variable: &str) -> Deployment {
        self.staged_under(kind, variable, true)
    }

    fn staged_under(mut self, kind: &str, variable: &str, release: bool) -> Deployment {
        crate::common::needs_dropped_in_plugins(variable);
        let path = std::env::var_os(variable).unwrap_or_else(|| {
            panic!("{variable} is unset: stage the actual {kind} plugin with test-libs (TEST_LIBS_BUNDLE=1 for the bundle/root suite)")
        });
        let library = PathBuf::from(path);
        assert!(
            library.is_absolute() && library.is_file(),
            "{variable} names an existing absolute image: {}",
            library.display()
        );
        let plugins = self.dir.join("plugins");
        std::fs::create_dir_all(&plugins).expect("the plugins directory");
        let publisher = if release {
            busbar_plugin_loader::sign::FIRST_PARTY_PUBLISHER
        } else {
            common::plugins::FIXTURE_PUBLISHER
        };
        let manifest = common::plugins::native_manifest(kind, &library, publisher);
        let name = manifest.name.clone();
        let image = std::fs::read(&library).expect("the image reads");
        let key = common::credentials::harness_release_key();
        let archive = if release {
            common::plugins::package(
                &busbar_plugin_loader::sign::seal_test_artifact(&key, manifest, &image),
                &image,
            )
        } else {
            common::plugins::signed(&key, manifest, &image)
        };
        std::fs::write(plugins.join(format!("{name}.tar.gz")), archive)
            .expect("stage the signed archive");
        self.staged = true;
        self
    }

    /// Write the deployment, start the real binary on it and wait until both listeners serve.
    pub fn boot(self) -> Node {
        let config = self.write();
        let data_tls = self.data_tls.is_some();
        let log = self.dir.join("node.log");
        let out = std::fs::File::create(&log).expect("the node's log");
        let mut command = self.command(&config);
        command
            .stdout(out.try_clone().expect("the node's log, twice"))
            .stderr(out);
        let mut node = Node {
            child: command.spawn().expect("spawn busbar"),
            dir: self.dir,
            data: self.data,
            admin: self.admin,
            log,
            command,
            kept: false,
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = node.child.try_wait().expect("try_wait") {
                panic!("busbar exited before serving ({status:?})");
            }
            if common::boot::log_shows_data_and_admin_listening(&node.log())
                && (data_tls || common::boot::healthz_answers(node.data))
            {
                return node;
            }
            assert!(Instant::now() < deadline, "busbar never served");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Write the deployment and judge it with `--validate` on the real binary, as [`Deployment::boot`]
    /// would start it: whether it passed, and everything it printed.
    pub fn validate(self) -> (bool, String) {
        let config = self.write();
        let out = self
            .command(&config)
            .arg("--validate")
            .output()
            .expect("run --validate");
        let _ = std::fs::remove_dir_all(&self.dir);
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    }

    /// Write the deployment and start the real binary on it, as [`Deployment::boot`] would, for a boot
    /// it must refuse: its exit status and everything it printed. Panics if it ever serves both
    /// listeners, or neither exits nor serves within the boot deadline.
    pub fn refused(self) -> (std::process::ExitStatus, String) {
        let config = self.write();
        let log = self.dir.join("node.log");
        let out = std::fs::File::create(&log).expect("the node's log");
        let mut command = self.command(&config);
        command
            .stdout(out.try_clone().expect("the node's log, twice"))
            .stderr(out);
        let mut child = common::boot::Reap(command.spawn().expect("spawn busbar"));
        let printed = || std::fs::read_to_string(&log).unwrap_or_default();
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait().expect("try_wait") {
                break status;
            }
            assert!(
                !common::boot::log_shows_data_and_admin_listening(&printed()),
                "busbar served a deployment it must refuse:\n{}",
                printed()
            );
            assert!(
                Instant::now() < deadline,
                "busbar neither refused nor served:\n{}",
                printed()
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        let printed = printed();
        let _ = std::fs::remove_dir_all(&self.dir);
        (status, printed)
    }

    /// The real binary on this deployment's `config`, with the environment it runs in.
    fn command(&self, config: &std::path::Path) -> Command {
        let mut command = Command::new(common::boot::exe());
        command
            .env("BUSBAR_CONFIG", config)
            .env_remove("BUSBAR_PROVIDERS")
            .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
            .env("MOCK_KEY", "k")
            // `info`: the readiness wait reads the two `busbar listening` lines, logged at info.
            .env("RUST_LOG", "info")
            .stdin(Stdio::null());
        if self.staged {
            command.env(
                common::credentials::HARNESS_FIRST_PARTY_KEY_ENV,
                common::credentials::harness_release_key_hex(),
            );
        }
        for (name, value) in &self.env {
            command.env(name, value);
        }
        command
    }

    /// Write the deployment's `providers.yaml` and `config.yaml`; the path of `config.yaml`.
    fn write(&self) -> PathBuf {
        let signing = if self.signing_key {
            format!(
                "  signing_key: {{ file: \"{}\" }}\n",
                common::chat_spend::signing_key(&self.dir).display()
            )
        } else {
            String::new()
        };
        let mut catalog = String::new();
        let mut keyed = String::new();
        for (name, protocol, base_url) in &self.providers {
            // `error_map` is required on a resolved llm-plane entry (the llm plane's
            // D_PROVIDER_SCHEMA); the shipped catalog supplies it for its own providers, a written
            // entry states it. A provider only a non-llm plane reaches has no image owning it.
            let error_map = if self.non_llm.contains(name) {
                ""
            } else {
                "  error_map: {}\n"
            };
            catalog.push_str(&format!(
                "{name}:\n  protocol: {protocol}\n  base_url: \"{base_url}\"\n{error_map}"
            ));
            if self.keyless.contains(name) {
                keyed.push_str(&format!(
                    "  {name}:\n    api_key: none\n    allow_private: true\n"
                ));
            } else {
                // The decisions plane declares no default egress style: a keyed provider it alone
                // reaches states one.
                let auth = if self.non_llm.contains(name) {
                    "    auth: bearer\n"
                } else {
                    ""
                };
                keyed.push_str(&format!(
                    "  {name}:\n    api_key: {{ env: MOCK_KEY }}\n    allow_private: true\n{auth}"
                ));
            }
            for (_, line) in self.provider_keys.iter().filter(|(of, _)| of == name) {
                keyed.push_str(&format!("    {line}\n"));
            }
        }
        if catalog.is_empty() {
            catalog.push_str("{}\n");
        }
        let providers = if keyed.is_empty() {
            "providers: {}\n".to_owned()
        } else {
            format!("providers:\n{keyed}")
        };
        std::fs::write(self.dir.join("providers.yaml"), catalog).expect("write providers.yaml");
        let plugins = if self.staged {
            format!(
                "plugins: {}\n",
                common::plugins::trusted_config_document(&self.dir.join("plugins"))
            )
        } else {
            String::new()
        };
        let config = self.dir.join("config.yaml");
        std::fs::write(
            &config,
            format!(
                r#"config_version: 1
listen: "127.0.0.1:{data}"
admin_listen: "127.0.0.1:{admin}"
{data_wire}admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_require_mtls: false
store: {store}
public_url: "{public_url}"
limits:
  request_body_max_bytes: {BODY_CAP}
{upstream_timeout}{plugins}identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{ADMIN_TOKEN_SHA256}" }}
{identities}auth:
  chain: {chain}
{signing}  admin_auth: {admin_auth}
{role_bindings}{providers}{sections}"#,
                data = self.data,
                admin = self.admin,
                data_wire = match &self.data_tls {
                    None => "listen_insecure_transport: { accept: [plaintext], reason: \"loopback test node\" }\n".to_owned(),
                    Some((cert, key)) => format!(
                        "tls:\n  cert: {{ file: \"{}\" }}\n  key: {{ file: \"{}\" }}\n",
                        cert.display(),
                        key.display()
                    ),
                },
                upstream_timeout = self
                    .upstream_request_timeout_secs
                    .map_or_else(String::new, |secs| format!(
                        "  upstream_request_timeout_secs: {secs}\n"
                    )),
                store = self.store,
                public_url = self.public_url(),
                identities = self.identities,
                signing = signing,
                sections = self.sections,
                chain = self.chain,
                admin_auth = self.admin_auth,
                role_bindings = if self.role_bindings.is_empty() {
                    String::new()
                } else {
                    format!("  role_bindings:\n{}", self.role_bindings)
                },
            ),
        )
        .expect("write config.yaml");
        config
    }
}

/// A key the operator minted: its `/keys` id and the token a caller presents.
#[derive(Debug, Clone)]
pub struct Key {
    pub id: String,
    pub token: String,
}

/// A booted node. Dropping it stops the process; a failing test prints the node's log.
pub struct Node {
    child: std::process::Child,
    dir: PathBuf,
    pub data: u16,
    pub admin: u16,
    log: PathBuf,
    /// How the process was started: [`Node::reboot`] starts it again the same way.
    command: Command,
    /// The operator's requests ride kept-alive connections ([`Node::kept_alive`], [`kept_exchange`]).
    kept: bool,
}

impl Drop for Node {
    fn drop(&mut self) {
        forget_kept(self.data);
        forget_kept(self.admin);
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!("--- the node's log:\n{}", self.log());
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Node {
    /// This node's operator requests ride kept-alive connections ([`kept_exchange`]), as the XDIALECT
    /// harness drives a node through thousands of them.
    #[must_use]
    pub fn kept_alive(mut self) -> Node {
        self.kept = true;
        self
    }

    /// The node's process id (its `/proc/<pid>` readings: resident memory).
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Send the process SIGTERM, as a supervisor's graceful stop does (the `kill` utility).
    pub fn terminate(&self) {
        let sent = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .expect("run kill");
        assert!(sent.success(), "SIGTERM was delivered: {sent:?}");
    }

    /// The process's exit status once it has exited, waited for up to `within`; `None` when it
    /// is still running then.
    pub fn exited_within(&mut self, within: Duration) -> Option<std::process::ExitStatus> {
        let deadline = Instant::now() + within;
        loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Start the node again on the same directory, store and ports, once its process has exited (a
    /// test reads after a restart what the stopped process left settled). Returns once both
    /// listeners answer.
    pub fn reboot(&mut self) {
        assert!(
            self.child.try_wait().expect("try_wait").is_some(),
            "a node is rebooted only after its process exited"
        );
        self.child = self.command.spawn().expect("spawn busbar again");
        let deadline = Instant::now() + Duration::from_secs(60);
        while !(common::boot::healthz_answers(self.data)
            && common::boot::healthz_answers(self.admin))
        {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                panic!("busbar exited before serving again ({status:?})");
            }
            assert!(Instant::now() < deadline, "busbar never served again");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The `config.yaml` this node booted from: a test rewrites it before a `/config/reload`.
    pub fn config_path(&self) -> PathBuf {
        self.dir.join("config.yaml")
    }

    /// One operator request on the admin listener.
    pub fn operator(&self, method: &str, path: &str, body: Option<&Value>) -> Reply {
        self.operator_as(ADMIN_TOKEN, method, path, body)
    }

    /// One admin request on the admin listener presenting `token`: the operator's, or an admin
    /// key's (each admin key is its own principal, with its own mutation budget).
    pub fn operator_as(
        &self,
        token: &str,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Reply {
        let body = body.map(Value::to_string).unwrap_or_default();
        let authorization = bearer(token);
        let headers = [
            ("Authorization", authorization.as_str()),
            ("Content-Type", "application/json"),
        ];
        if !self.kept {
            return send(self.admin, method, path, &headers, body.as_bytes());
        }
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n",
            self.admin
        );
        for (name, value) in headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        if method != "GET" || !body.is_empty() {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("\r\n");
        let raw = kept_exchange(
            self.admin,
            method,
            &head,
            body.as_bytes(),
            Duration::from_secs(30),
        )
        .expect("connect to the node");
        Reply::parse(&raw)
    }

    /// Mint a key from this request body (`name`, and any of `group`, `audience`, grants).
    pub fn mint(&self, spec: &Value) -> Key {
        let reply = self.operator("POST", "/api/v1/admin/keys", Some(spec));
        assert!(
            reply.status < 300,
            "the operator mints a key: {} {}",
            reply.status,
            reply.text()
        );
        let minted = reply.json();
        let field = |name: &str| {
            minted[name]
                .as_str()
                .unwrap_or_else(|| panic!("a minted key states its `{name}`: {minted}"))
                .to_owned()
        };
        Key {
            id: field("id"),
            token: field("token"),
        }
    }

    /// The sealed unit records of one key, oldest first, as `/records` serves them now.
    pub fn records_of(&self, key: &Key) -> Vec<Value> {
        let reply = self.operator(
            "GET",
            &format!("/api/v1/admin/records?key={}&limit=1000", key.id),
            None,
        );
        assert_eq!(reply.status, 200, "the records read: {}", reply.text());
        reply.json()["items"]
            .as_array()
            .unwrap_or_else(|| panic!("a records page has items: {}", reply.text()))
            .iter()
            .cloned()
            .collect()
    }

    /// The key's records once it has at least `count` of them: a unit's record is sealed after
    /// its answer ends, so a test waits for it. A unit that never settles fails here.
    pub fn settled(&self, key: &Key, count: usize) -> Vec<Value> {
        let deadline = Instant::now() + WAIT;
        loop {
            let records = self.records_of(key);
            if records.len() >= count {
                return records;
            }
            assert!(
                Instant::now() < deadline,
                "{count} unit(s) of key {} never settled; sealed so far: {records:?}",
                key.id
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The key's first sealed record that `is` holds for, waited for as [`Node::settled`] waits.
    pub fn settled_where(&self, key: &Key, is: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            let records = self.records_of(key);
            if let Some(found) = records.iter().find(|record| is(record)) {
                return found.clone();
            }
            assert!(
                Instant::now() < deadline,
                "the unit of key {} never settled; sealed so far: {records:?}",
                key.id
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The `delivery` group of a unit record: its state, its reason, its count of body bytes.
pub fn delivery(record: &Value) -> (String, Option<String>, u64) {
    let group = &record["delivery"];
    (
        group["state"]
            .as_str()
            .unwrap_or_else(|| panic!("a unit record states its delivery: {record}"))
            .to_owned(),
        group["reason"].as_str().map(str::to_owned),
        group["body_bytes"]
            .as_u64()
            .unwrap_or_else(|| panic!("a delivery states its body bytes: {record}")),
    )
}

/// The LLM deployment the HTTP tests share: one OpenAI provider at `upstream`, the model
/// `test-model`, the pool `e2e` over it, and (with `gate`) one gate hook on every pool whose
/// decisions the far end at `gate` makes.
pub fn llm(tag: &str, upstream: &Scripted, gate: Option<&Scripted>) -> Deployment {
    llm_with(tag, upstream, gate, "")
}

/// [`llm`] with `block` (more keys of the llm plane's `pools:` block, indented two spaces) written
/// inside that one block.
pub fn llm_with(
    tag: &str,
    upstream: &Scripted,
    gate: Option<&Scripted>,
    block: &str,
) -> Deployment {
    let deployment = Deployment::new(tag).keyless_provider("mock", "openai", &upstream.url(""));
    let models = "pools:\n  models:\n    test-model:\n      provider: mock\n  \
         insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }\n";
    match gate {
        None => deployment.section(&format!(
            "{models}  e2e:\n    members:\n      - {{ model: test-model }}\n{block}"
        )),
        Some(gate) => deployment
            .staged_image("hook", WEBREQUEST_HOOK_IMAGE)
            .section(&gate_hook(gate))
            .section(&format!(
                "{models}  hooks: [gate]\n  e2e:\n    members:\n      - {{ model: test-model }}\n\
                 {block}"
            )),
    }
}

/// The `hooks:` definition of the gate `gate`, decided by the far end at `target`. A gate that
/// cannot be asked refuses (`on_error: reject`), so an unasked gate never passes for an allow. Its
/// reject message is shown to the caller (`expose_message: true`), so a test can tell the gate's own
/// refusal from any other policy refusal.
pub fn gate_hook(target: &Scripted) -> String {
    gate_hook_granted(target, "    prompt: ro\n")
}

/// [`gate_hook`] granted no prompt (`prompt:` left at its default `no`): the gate of a route that
/// carries no conversation, such as the realtime ticket mint. The streaming plane projects no
/// content, and a gate granted the prompt where none is projected cannot be asked: core answers
/// it as a failed required gate (503), never as the gate's own decision.
pub fn unprompted_gate_hook(target: &Scripted) -> String {
    gate_hook_granted(target, "")
}

/// The gate `gate` at `target` with `grants` (whole lines, indented four spaces).
fn gate_hook_granted(target: &Scripted, grants: &str) -> String {
    format!(
        "hooks:\n  gate:\n    module: webrequest\n    kind: gate\n{grants}    \
         timeout_ms: 2000\n    on_error: reject\n    expose_message: true\n    \
         settings: {{ url: \"{}\" }}\n    \
         insecure_transport: {{ accept: plaintext, reason: \"loopback test gate\" }}\n",
        target.url("/decide")
    )
}

/// A gate's answer that has no opinion.
pub fn abstain() -> Value {
    json!({ "abstain": true })
}

/// A gate's refusal with this status and message.
pub fn reject(status: u16, message: &str) -> Value {
    json!({ "reject": { "status": status, "message": message } })
}

/// The streaming plane's own word for an OpenAI Realtime far end (its D_PROVIDER_PROTOCOL). `openai` is the
/// llm plane's word: an entry belongs to the plane declaring its protocol, so a streams member on an
/// `openai` provider is refused (A3 F2).
pub const REALTIME_PROTOCOL: &str = "openai_realtime";

/// The streaming plane's one OpenAI Realtime provider `rt` at `base_url`, which only that plane
/// reaches: the model `test-model` its sessions dial is the plane's own member, written in its
/// section by [`realtime_section`].
pub fn realtime(deployment: Deployment, base_url: &str) -> Deployment {
    deployment.non_llm_provider("rt", REALTIME_PROTOCOL, base_url)
}

/// The `providers.yaml` catalog entry of [`realtime`]'s provider `rt` at `base_url`, and its
/// `providers:` lines in config.yaml, for a test that writes its own documents: the entry carries no
/// llm-plane `error_map` (no image reaching it owns that key), and the keyed entry states its egress
/// style as a provider only a non-llm plane reaches does.
pub fn realtime_entries(base_url: &str) -> (String, &'static str) {
    (
        format!("rt:\n  protocol: {REALTIME_PROTOCOL}\n  base_url: \"{base_url}\"\n"),
        "  rt:\n    api_key: { env: MOCK_KEY }\n    auth: bearer\n    allow_private: true\n",
    )
}

/// The streaming plane's section the realtime tests share; `extra` is appended inside it. A plane
/// section is written under the plane's root term (`streams`, its D_ROOT_TERM; the config
/// recognizer keys a section by the term the plane states). Its members are `members`, each on the
/// provider `rt` of [`realtime`]: a plane's members are the entries at its declared member path
/// (plane-streaming states `/models/*`), read by core with its member grammar and served on that
/// plane alone (ROOT-TERM-CUT G4). The sessions dial the first member: a session's model is one of
/// the plane's own members (PV-7), never a model of another plane's block. A model name is one lane
/// across planes, so a node whose llm block configures `test-model` on another provider names
/// other members here.
/// No `media:`: the browser media listener is core route config in 1.6 (`routes.<id>.media`); in
/// the plane section it is the 1.5 shape the plane converts on open, which a 1.6 document refuses.
pub fn streams_section(members: &[&str], extra: &str) -> String {
    let session = members
        .first()
        .expect("a streams section names its session's member");
    let mut section = "streams:\n  models:\n".to_owned();
    for member in members {
        section.push_str(&format!("    {member}:\n      provider: rt\n"));
    }
    section.push_str(&format!(
        "  session:\n    model: {session}\n  context_window_tokens: 16384\n{extra}"
    ));
    section
}

/// [`streams_section`] with the plane's one member, `test-model` on the provider `rt` of
/// [`realtime`], so a session dials only a model its own section names.
pub fn realtime_section(extra: &str) -> String {
    streams_section(&["test-model"], extra)
}

/// The secret a realtime provider scripted with [`realtime_mint_answer`] mints: the one the
/// redeemed call presents on the provider leg, never handed to a caller.
pub const PROVIDER_SECRET: &str = "ek_e2e_provider_secret";

/// A realtime provider's answer to a GA client-secret mint (`POST /v1/realtime/client_secrets`),
/// as the streaming plane reads one: its own secret as the top-level `value`, an expiry ten
/// minutes from now, and the native session it made (an `id` and an `object`, no nested
/// `client_secret`). The plane mints there for real once the caller's grant is judged, keeps the
/// session and the expiry, and seals the secret in core's ticket.
pub fn realtime_mint_answer() -> Value {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    json!({
        "value": PROVIDER_SECRET,
        "expires_at": now + 600,
        "session": {
            "id": "sess_e2e",
            "object": "realtime.session",
            "type": "realtime",
            "model": "test-model"
        }
    })
}

/// The streaming plane's one Gemini Live provider `gm` at `base_url`, which only that plane
/// reaches; the model `test-gemini` the Gemini door's sessions dial is the plane's own member,
/// written in its section by [`gemini_section`].
pub fn gemini_live(deployment: Deployment, base_url: &str) -> Deployment {
    deployment.non_llm_provider("gm", "gemini_live", base_url)
}

/// The streaming plane's section for the Gemini Live door: its one member, `test-gemini` on the
/// provider `gm` of [`gemini_live`], is the session's model; `extra` is appended inside it.
pub fn gemini_section(extra: &str) -> String {
    format!(
        "streams:\n  models:\n    test-gemini:\n      provider: gm\n  session:\n    model: \
         test-gemini\n  context_window_tokens: 16384\n{extra}"
    )
}

// ---------------------------------------------------------------------------------------------
// The callers the cross-dialect runner lends from the single-pair tests: the WebSocket caller of
// `e2e_realtime_session.rs`, the gRPC caller of `e2e_a2a_grpc_trailers.rs` and the SigV4 signer
// of `sigv4_both_ways.rs`, each taking what those tests fix as arguments.
// ---------------------------------------------------------------------------------------------

/// A caller's WebSocket session on the data listener.
pub type WsSession = tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;

/// Open a WebSocket on the node's data listener at `target` with these headers. `Err(status)` is
/// the HTTP answer given instead of a 101; `Err(0)` an upgrade answered by neither within [`WAIT`].
pub async fn ws_open(
    port: u16,
    target: &str,
    headers: &[(String, String)],
) -> Result<WsSession, u16> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
    use tokio_tungstenite::tungstenite::http::{HeaderName, HeaderValue};
    let Ok(tcp) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else {
        return Err(0);
    };
    let Ok(mut request) = format!("ws://127.0.0.1:{port}{target}").into_client_request() else {
        return Err(0);
    };
    for (name, value) in headers {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            request.headers_mut().insert(name, value);
        }
    }
    match tokio::time::timeout(WAIT, tokio_tungstenite::client_async(request, tcp)).await {
        Ok(Ok((session, _))) => Ok(session),
        Ok(Err(tokio_tungstenite::tungstenite::Error::Http(answer))) => {
            Err(answer.status().as_u16())
        }
        Ok(Err(_)) | Err(_) => Err(0),
    }
}

/// What a gRPC call came back as.
#[derive(Debug, Clone, Default)]
pub struct GrpcAnswer {
    pub http_status: u16,
    pub content_type: Option<String>,
    /// `grpc-status` from the head (a trailers-only answer) or the closing trailers.
    pub grpc_status: Option<String>,
    /// `grpc-message` as sent (percent-encoded), from the same place as `grpc_status`.
    pub grpc_message: Option<String>,
    /// `grpc-status-details-bin` as sent (the base64 of a `google.rpc.Status`), from the same
    /// place as `grpc_status`.
    pub grpc_details: Option<String>,
    /// The answer's DATA bytes, length-prefixed messages as sent.
    pub body: Vec<u8>,
    /// Whether the answer closed in trailers (or was trailers-only).
    pub trailers: bool,
}

/// One gRPC call on the data listener: `path` (`/<service>/<method>`), these headers, then each
/// of `messages` (already length-prefixed) as DATA, the request ending with its last frame.
pub async fn grpc_call(
    port: u16,
    path: &str,
    headers: &[(String, String)],
    messages: &[Vec<u8>],
) -> Result<GrpcAnswer, String> {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|error| format!("connect: {error}"))?;
    let (client, connection) = h2::client::handshake(tcp)
        .await
        .map_err(|error| format!("the HTTP/2 handshake: {error}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut client = client.ready().await.map_err(|error| error.to_string())?;
    let mut request = http::Request::builder()
        .method("POST")
        .uri(format!("http://127.0.0.1:{port}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    for (name, value) in headers {
        request = request.header(name.as_str(), value.as_str());
    }
    let request = request
        .body(())
        .map_err(|error| format!("the request head: {error}"))?;
    let (response, mut stream) = client
        .send_request(request, messages.is_empty())
        .map_err(|error| format!("open the call: {error}"))?;
    for (at, message) in messages.iter().enumerate() {
        stream
            .send_data(
                bytes::Bytes::from(message.clone()),
                at + 1 == messages.len(),
            )
            .map_err(|error| format!("send message {at}: {error}"))?;
    }
    let response = tokio::time::timeout(WAIT, response)
        .await
        .map_err(|_| format!("no answer within {WAIT:?}"))?
        .map_err(|error| format!("the connection was cut before an answer: {error}"))?;
    let header = |map: &http::HeaderMap, name: &str| {
        map.get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let mut answer = GrpcAnswer {
        http_status: response.status().as_u16(),
        content_type: header(response.headers(), "content-type"),
        grpc_status: header(response.headers(), "grpc-status"),
        grpc_message: header(response.headers(), "grpc-message"),
        grpc_details: header(response.headers(), "grpc-status-details-bin"),
        body: Vec::new(),
        trailers: false,
    };
    answer.trailers = answer.grpc_status.is_some();
    let mut body = response.into_body();
    while let Some(data) = tokio::time::timeout(WAIT, body.data())
        .await
        .map_err(|_| format!("the answer's body stopped within {WAIT:?}"))?
    {
        let data = data.map_err(|error| format!("the answer's body was cut: {error}"))?;
        answer.body.extend_from_slice(&data);
        body.flow_control()
            .release_capacity(data.len())
            .map_err(|error| format!("release the answer's window: {error}"))?;
    }
    let trailers = tokio::time::timeout(WAIT, body.trailers())
        .await
        .map_err(|_| format!("the answer's trailers stopped within {WAIT:?}"))?
        .map_err(|error| format!("the answer's trailers were cut: {error}"))?;
    if let Some(trailers) = trailers {
        answer.trailers = true;
        if let Some(status) = header(&trailers, "grpc-status") {
            answer.grpc_status = Some(status);
            answer.grpc_message = header(&trailers, "grpc-message");
            answer.grpc_details = header(&trailers, "grpc-status-details-bin");
        }
    }
    Ok(answer)
}

/// Who signs a SigV4 request, and for which region and service.
#[derive(Debug, Clone)]
pub struct SigV4 {
    pub akid: String,
    pub secret: String,
    pub region: String,
    pub service: String,
}

/// The headers of a SigV4-signed request (AWS Signature Version 4; `x-amz-content-sha256` signed):
/// `authorization`, `x-amz-date` and `x-amz-content-sha256`, for `method host path?query body`
/// signed at `epoch` seconds.
pub fn sigv4_headers(
    signer: &SigV4,
    method: &str,
    host: &str,
    path: &str,
    query: &str,
    body: &[u8],
    epoch: u64,
) -> Vec<(String, String)> {
    let SigV4 {
        akid,
        secret,
        region,
        service,
    } = signer;
    let (amzdate, datestamp) = amz_time(epoch);
    let payload_hash = hex::encode(busbar_contract::crypto::sha256(body));
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (aws_encode(name, false), aws_encode(value, false))
        })
        .collect();
    pairs.sort();
    let canonical_query = pairs
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("&");
    let canonical_request = format!(
        "{method}\n{}\n{canonical_query}\nhost:{host}\nx-amz-content-sha256:{payload_hash}\n\
         x-amz-date:{amzdate}\n\n{signed_headers}\n{payload_hash}",
        aws_encode(path, true)
    );
    let scope = format!("{datestamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amzdate}\n{scope}\n{}",
        hex::encode(busbar_contract::crypto::sha256(
            canonical_request.as_bytes()
        ))
    );
    let hmac = |key: &[u8], msg: &[u8]| {
        busbar_contract::crypto::hmac_sha256(key, msg)
            .expect("HMAC-SHA256")
            .to_vec()
    };
    let k_date = hmac(format!("AWS4{secret}").as_bytes(), datestamp.as_bytes());
    let k_region = hmac(&k_date, region.as_bytes());
    let k_service = hmac(&k_region, service.as_bytes());
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex::encode(hmac(&k_signing, string_to_sign.as_bytes()));
    vec![
        (
            "authorization".to_owned(),
            format!(
                "AWS4-HMAC-SHA256 Credential={akid}/{scope}, SignedHeaders={signed_headers}, \
                 Signature={signature}"
            ),
        ),
        ("x-amz-date".to_owned(), amzdate),
        ("x-amz-content-sha256".to_owned(), payload_hash),
    ]
}

/// SigV4's URI encoding: every byte but the unreserved set, and `/` in a path.
fn aws_encode(text: &str, path: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for &b in text.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b'/' if path => out.push('/'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// `(YYYYMMDDTHHMMSSZ, YYYYMMDD)` of an epoch second (the civil-from-days algorithm).
fn amz_time(epoch: u64) -> (String, String) {
    let days = (epoch / 86_400) as i64;
    let sod = epoch % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let date = format!("{y:04}{m:02}{d:02}");
    let stamp = format!(
        "{date}T{:02}{:02}{:02}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    );
    (stamp, date)
}

/// Mint a key that also carries a SigV4 credential (`issue: ["sigv4"]`): the key, then its
/// access key id and secret access key. `grant` is the key's grant field and its items (key
/// access is deny by default).
pub fn mint_aws(
    node: &Node,
    name: &str,
    grant: (&str, Value),
) -> Result<(Key, String, String), String> {
    mint_aws_as(node, ADMIN_TOKEN, name, grant)
}

/// [`mint_aws`], minted by the admin principal `token` presents.
pub fn mint_aws_as(
    node: &Node,
    token: &str,
    name: &str,
    grant: (&str, Value),
) -> Result<(Key, String, String), String> {
    let mut spec = json!({ "name": name, "issue": ["sigv4"] });
    spec[grant.0] = grant.1;
    let reply = node.operator_as(token, "POST", "/api/v1/admin/keys", Some(&spec));
    if reply.status >= 300 {
        return Err(format!("the operator mints an AWS key: {}", reply.status));
    }
    let minted = busbar_contract::json::parse_value(&reply.body)
        .map_err(|_| "the mint answered non-JSON".to_owned())?;
    let field = |name: &str| {
        minted[name]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("the mint states no `{name}`"))
    };
    // The credential a mint naming `issue` answers: `issued: [{kind, public_id, secret}]`, once.
    let issued = |name: &str| {
        let entry = &minted["issued"][0];
        if entry["kind"] != "sigv4" {
            return Err(format!("the mint issues no sigv4 credential: {minted}"));
        }
        entry[name]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("the issued credential states no `{name}`"))
    };
    Ok((
        Key {
            id: field("id")?,
            token: field("token")?,
        },
        issued("public_id")?,
        issued("secret")?,
    ))
}

/// The most key mints one minting principal is given: under the 60 a minute the admin API spends
/// per principal (`ratelimit::MutationClass::Crud`), so a principal's whole share never waits.
pub const MINTS_PER_PRINCIPAL: usize = 55;

/// The most minting principals one node is given: each is one mint of the operator's own (its
/// static token's 60 a minute), which also connects and approves agents at boot.
pub const MAX_MINTING_PRINCIPALS: usize = 40;

/// The admin principals a run of about `mints` key mints is spread over, as their tokens: one
/// admin key per [`MINTS_PER_PRINCIPAL`] mints, each holding only `post_keys` (the least grant that
/// mints a key). Each admin key is its own principal with its own mutation budget, as
/// `docs/admin-api.md` recommends one principal per automation; the operator's budget and the
/// guard itself are untouched. The node's admin chain must admit keys (`[admin-tokens, keys]`).
pub fn minting_principals(node: &Node, tag: &str, mints: usize) -> Vec<String> {
    let count = mints
        .div_ceil(MINTS_PER_PRINCIPAL)
        .clamp(1, MAX_MINTING_PRINCIPALS);
    (0..count)
        .map(|n| {
            node.mint(&json!({
                "name": format!("{tag}-minter-{n}"),
                "admin": { "scope": "full", "verbs": ["post_keys"] },
            }))
            .token
        })
        .collect()
}
