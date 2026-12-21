// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// shared by several test binaries; each uses a subset
#![allow(dead_code)]

//! THE MCP CROSS-REVISION TABLE ON THE REAL BINARY (card XD-6-RUN; DESIGN-REFINE §24, the plane's
//! XD-6 table). OUR OWN TEST, never called conformance: no outside suite judges a translated pair.
//!
//! MCP is one dialect in four revisions and five carried forms, so its table is not the generic
//! request/answer matrix of [`super::xdialect`]: a row is a caller REVISION, an upstream FORM and an
//! OPERATION (the plane's `vendor_spec/xdialect/cells.tsv`, kept as the engine's own copy in
//! `tests/fixtures/xdialect/mcp/`, its source revision in SOURCE.md). ONE node is booted
//! with one registration per form (`deploy.yaml` names them; the harness refuses a table whose forms
//! it does not hold), each a far end of this module's own:
//!
//! - `member-2026-07-28`: answers the stateless revision on its endpoint;
//! - `member-counters-2025-11-25` and `member-counters-2025-06-18`: refuse a request outside a
//!   session (400, `-32600`) and counter `initialize` with their own revision;
//! - `member-2024-11-05-sse`: refuses every POST on its endpoint (405) and serves the HTTP+SSE
//!   event stream, whose `endpoint` event names the address messages are POSTed to;
//! - `stdio-child`: a host-launched `/bin/sh` program speaking newline-delimited JSON-RPC.
//!
//! The refused rows add two more: a member that counters `initialize` with `2025-03-26` (a
//! revision the plane does not implement) and an HTTP+SSE member whose `endpoint` event names
//! another origin, beside which a listener on that origin counts every POST it is sent.
//!
//! Every cell runs under its own minted key and is held to, per BOARD XD-6:
//!
//! 1. every message the caller sent validates against the CALLER revision's pinned `schema.json`
//!    (a failure is a bad case, not a product fault);
//! 2. every message the member received validates against the schema of the revision the MEMBER
//!    speaks, with `MCP-Protocol-Version` exactly where that revision requires it (every request
//!    after `initialize`; every request of `2026-07-28`; never on `2024-11-05`), no capability the
//!    member's revision does not define in its `initialize`, and no caller credential anywhere;
//! 3. the answer the caller read validates against the caller revision's schema, with no member a
//!    later revision added (every member of the result is one the caller's schema declares);
//! 4. the operation's facts arrive: the published tool listed, the echoed text, the resource text,
//!    the prompt's message; a stream row's `notifications/progress` reaches the caller;
//! 5. the bill: `tool_calls` and every other non-byte class identical for every pair of an
//!    operation, whole and stream (red-first e).
//!
//! Every cell runs; none stops the run (a panic inside one is that cell's fault). One line per cell
//! (`XDIALECT mcp <caller>-><upstream> <op> PASS|FAIL <why>`), then the red-first cases a to e, then
//! the counts; the test fails if a cell failed or fewer cells ran than the table has rows.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead as _, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::json::{self, json, Value};
use busbar_plugin_test::spec;

use super::{Deployment, Key, Node, WAIT};

// ---------------------------------------------------------------------------------------------
// The revisions and the operations
// ---------------------------------------------------------------------------------------------

const STATELESS: &str = "2026-07-28";
const SESSION_LATEST: &str = "2025-11-25";
const SESSION_EARLIER: &str = "2025-06-18";
const LEGACY: &str = "2024-11-05";
/// The revision the plane does not implement: a caller asking it is answered [`SESSION_LATEST`].
const UNIMPLEMENTED: &str = "2025-03-26";
const REVISIONS: [&str; 4] = [STATELESS, SESSION_LATEST, SESSION_EARLIER, LEGACY];

const OPERATIONS: [&str; 5] = [
    "tools/list",
    "tools/call",
    "tools/call-stream",
    "resources/read",
    "prompts/get",
];

/// The methods only the stateless revision defines, as a session caller would ask them.
const STATELESS_ONLY: [(&str, &str); 3] = [
    ("server/discover", "server/discover"),
    ("subscriptions/listen", "subscriptions/listen"),
    ("tasks", "tasks/get"),
];

/// The upstream's one tool, as every member serves it.
const TOOL: &str = "echo";
const TOOL_DESCRIPTION: &str = "Returns the text it was given.";
/// The resource and the prompt each registration serves from its own section.
const PROMPT: &str = "greet";
const PROMPT_TEXT: &str = "Say hello to the operator.";
const RESOURCE_TEXT: &str = "the cross-revision note";

fn tool_schema() -> Value {
    json!({
        "type": "object",
        "properties": { "text": { "type": "string" } },
        "required": ["text"],
    })
}

fn resource_uri(server: &str) -> String {
    format!("xd://{server}/note")
}

/// Now, in milliseconds since the epoch (the scale of a record's `arrived_at_ms`).
fn epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

/// The schema definitions a message is held to: its method's request, and its result.
fn request_def(method: &str) -> Option<&'static str> {
    Some(match method {
        "initialize" => "InitializeRequest",
        "notifications/initialized" => "InitializedNotification",
        "notifications/progress" => "ProgressNotification",
        "ping" => "PingRequest",
        "tools/list" => "ListToolsRequest",
        "tools/call" => "CallToolRequest",
        "resources/read" => "ReadResourceRequest",
        "prompts/get" => "GetPromptRequest",
        _ => return None,
    })
}

fn result_def(method: &str) -> Option<&'static str> {
    Some(match method {
        "initialize" => "InitializeResult",
        "tools/list" => "ListToolsResult",
        "tools/call" => "CallToolResult",
        "resources/read" => "ReadResourceResult",
        "prompts/get" => "GetPromptResult",
        _ => return None,
    })
}

// ---------------------------------------------------------------------------------------------
// The table
// ---------------------------------------------------------------------------------------------

/// One row of `cells.tsv`.
#[derive(Debug, Clone)]
struct Row {
    caller: String,
    upstream: String,
    op: String,
}

impl Row {
    fn label(&self) -> String {
        format!("{}->{} {}", self.caller, self.upstream, self.op)
    }
}

fn tsv(text: &str) -> Vec<Vec<String>> {
    text.lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .map(|line| line.split('\t').map(str::to_owned).collect())
        .collect()
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|why| panic!("XDIALECT mcp: {} does not read: {why}", path.display()))
}

/// The table the engine owns: the plane's product pin no longer publishes it (the plugin repository
/// archived its vendor_spec); the copy and its source revision are `tests/fixtures/xdialect/mcp/` (SOURCE.md).
fn table_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/xdialect/mcp/vendor_spec/xdialect")
}

// ---------------------------------------------------------------------------------------------
// The pinned schemas
// ---------------------------------------------------------------------------------------------

/// The four pinned `schema.json` documents, each digest-verified before use, and the shapes
/// compiled from them on first use.
struct Schemas {
    docs: BTreeMap<String, (String, Vec<u8>, Value)>,
    #[allow(clippy::type_complexity)] // shape of a one-off test fixture; a named type adds nothing
    compiled: Mutex<BTreeMap<(String, String), Result<Arc<spec::SchemaShape>, String>>>,
}

impl Schemas {
    /// The documents in `vendor_spec/`, held to the digests the plane's own `vendor_spec.rs` pins.
    fn load(vendor_spec: &Path) -> Schemas {
        let pins = read(&vendor_spec.with_file_name("vendor_spec.rs.txt"));
        let mut docs = BTreeMap::new();
        for revision in REVISIONS {
            let file = format!("schema-{revision}.json");
            let at = pins
                .find(&format!("vendor_spec/{file}"))
                .unwrap_or_else(|| panic!("XDIALECT mcp: vendor_spec.rs pins no {file}"));
            let digest = pins[at..]
                .split_once("sha256: \"")
                .and_then(|(_, rest)| rest.split_once('"'))
                .map(|(digest, _)| digest.to_owned())
                .unwrap_or_else(|| {
                    panic!("XDIALECT mcp: vendor_spec.rs states no digest of {file}")
                });
            let bytes = spec::pinned(&vendor_spec.join(&file), &digest)
                .unwrap_or_else(|why| panic!("XDIALECT mcp: {why}"));
            let tree =
                spec::tree(&file, &bytes).unwrap_or_else(|why| panic!("XDIALECT mcp: {why}"));
            docs.insert(revision.to_owned(), (file, bytes, tree));
        }
        Schemas {
            docs,
            compiled: Mutex::new(BTreeMap::new()),
        }
    }

    /// Where a revision's document keeps its definitions (`definitions` before 2025-11-25).
    fn defs(&self, revision: &str) -> &'static str {
        match self.docs.get(revision).map(|(_, _, tree)| tree) {
            Some(tree) if tree.get("$defs").is_some() => "$defs",
            _ => "definitions",
        }
    }

    fn definition(&self, revision: &str, def: &str) -> Option<&Value> {
        let (_, _, tree) = self.docs.get(revision)?;
        tree.get(self.defs(revision))?.get(def)
    }

    fn shape(&self, revision: &str, def: &str) -> Result<Arc<spec::SchemaShape>, String> {
        let key = (revision.to_owned(), def.to_owned());
        let mut compiled = self.compiled.lock().expect("the compiled shapes");
        compiled
            .entry(key)
            .or_insert_with(|| {
                let (file, bytes, _) = self
                    .docs
                    .get(revision)
                    .ok_or_else(|| format!("no pinned schema for {revision}"))?;
                spec::schema(file, bytes, &format!("#/{}/{def}", self.defs(revision)))
                    .map(Arc::new)
                    .map_err(|why| why.to_string())
            })
            .clone()
    }

    /// `instance` against `revision`'s definition `def`.
    fn check(&self, revision: &str, def: &str, instance: &Value) -> Result<(), String> {
        let shape = self.shape(revision, def)?;
        shape
            .check(instance)
            .map_err(|why| format!("{revision} {def}: {why}"))
    }

    /// Every member of `instance` (and of its members, through `$ref`, `properties`, `items`,
    /// `allOf` and the closest branch of a union) that `revision`'s definition `def` does not name
    /// in its `properties`. `_meta` is every revision's open member and is not descended into.
    fn undeclared(&self, revision: &str, def: &str, instance: &Value) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(schema) = self.definition(revision, def) {
            self.walk(revision, schema, instance, "", &mut out, 0);
        }
        out
    }

    fn resolve<'s>(&'s self, revision: &str, schema: &'s Value) -> &'s Value {
        let mut at = schema;
        for _ in 0..16 {
            let Some(reference) = at.get("$ref").and_then(|r| r.as_str()) else {
                break;
            };
            let Some(name) = reference.rsplit('/').next() else {
                break;
            };
            match self.definition(revision, name) {
                Some(next) => at = next,
                None => break,
            }
        }
        at
    }

    fn walk(
        &self,
        revision: &str,
        schema: &Value,
        instance: &Value,
        at: &str,
        out: &mut Vec<String>,
        depth: usize,
    ) {
        if depth > 24 {
            return;
        }
        let schema = self.resolve(revision, schema);
        if let Some(all) = schema.get("allOf").and_then(|a| a.as_array()) {
            for part in all.iter() {
                self.walk(revision, part, instance, at, out, depth + 1);
            }
        }
        // A union is judged by the branch that declares the most of the instance.
        for union in ["anyOf", "oneOf"] {
            if let Some(branches) = schema.get(union).and_then(|a| a.as_array()) {
                let mut best: Option<Vec<String>> = None;
                for branch in branches.iter() {
                    let mut found = Vec::new();
                    self.walk(revision, branch, instance, at, &mut found, depth + 1);
                    if best.as_ref().is_none_or(|b| found.len() < b.len()) {
                        best = Some(found);
                    }
                }
                out.extend(best.unwrap_or_default());
            }
        }
        if let (Some(object), Some(properties)) = (
            instance.as_object(),
            schema.get("properties").and_then(|p| p.as_object()),
        ) {
            // An open object (`additionalProperties`) still declares only its `properties`: a
            // member it does not name is what [`Schemas::later_members`] asks a later revision about.
            for (name, member) in object.iter() {
                if name == "_meta" {
                    continue;
                }
                match properties.get(&name) {
                    Some(declared) => self.walk(
                        revision,
                        declared,
                        member,
                        &format!("{at}/{name}"),
                        out,
                        depth + 1,
                    ),
                    None => out.push(format!("{at}/{name}")),
                }
            }
        }
        if let (Some(items), Some(each)) = (instance.as_array(), schema.get("items")) {
            for (index, item) in items.iter().enumerate() {
                self.walk(
                    revision,
                    each,
                    item,
                    &format!("{at}/{index}"),
                    out,
                    depth + 1,
                );
            }
        }
    }
}

/// A message's JSON-RPC envelope members, as [`Schemas::undeclared`] names them.
const ENVELOPE: [&str; 2] = ["/jsonrpc", "/id"];

impl Schemas {
    /// The members of `instance` the caller revision's `def` does not declare and a LATER revision's
    /// same definition does: a member the plane carried up from a later revision instead of lowering.
    fn later_members(&self, caller: &str, def: &str, instance: &Value) -> Vec<String> {
        let mine = self.undeclared(caller, def, instance);
        let later: Vec<&str> = REVISIONS
            .iter()
            .copied()
            .filter(|r| *r > caller && self.definition(r, def).is_some())
            .collect();
        mine.into_iter()
            // The JSON-RPC envelope is every revision's (`JSONRPCRequest`, `JSONRPCNotification`):
            // 2024-11-05 and 2025-06-18 define a method's request without it, 2025-11-25 inlines it.
            .filter(|path| !ENVELOPE.contains(&path.as_str()))
            .filter(|path| {
                later
                    .iter()
                    .any(|r| !self.undeclared(r, def, instance).contains(path))
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// The members' TLS identity
// ---------------------------------------------------------------------------------------------

/// The one certificate every HTTPS member serves: a loopback leaf under a CA of the run's own,
/// pinned by its SubjectPublicKeyInfo (`tls.pin_spki`) on top of the chain (`tls.trust`).
struct Identity {
    config: Arc<rustls::ServerConfig>,
    ca_pem: String,
    pin: String,
}

fn identity() -> Identity {
    use busbar_contract::crypto::testing::cert;
    use cert::PublicKeyData as _;

    let ca_key = cert::KeyPair::generate().expect("a CA key");
    let mut ca_params = cert::CertificateParams::new(Vec::new()).expect("CA parameters");
    ca_params.is_ca = cert::IsCa::Ca(cert::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).expect("the CA certificate");
    let issuer = cert::Issuer::new(ca_params, ca_key);
    let key = cert::KeyPair::generate().expect("a member key");
    let leaf = cert::CertificateParams::new(vec!["127.0.0.1".into()])
        .expect("the member SAN")
        .signed_by(&key, &issuer)
        .expect("the member certificate");
    let pin = {
        let mut h = busbar_contract::crypto::Sha256::new();
        h.update(&key.subject_public_key_info());
        hex::encode(h.finish())
    };
    let config = busbar_contract::crypto::tls::server_config(|b| {
        b.with_no_client_auth().with_single_cert(
            vec![leaf.der().clone()],
            rustls_pki_types::PrivateKeyDer::try_from(key.serialize_der()).expect("member key DER"),
        )
    })
    .expect("the members' TLS configuration");
    Identity {
        config,
        ca_pem: ca.pem(),
        pin,
    }
}

// ---------------------------------------------------------------------------------------------
// HTTP/1.1 on a far end
// ---------------------------------------------------------------------------------------------

/// One request a far end received.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    target: String,
    /// Names in lower case.
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn message(&self) -> Option<Value> {
        json::parse_value(&self.body).ok()
    }
}

fn read_crlf(conn: &mut impl Read) -> Option<String> {
    let mut line = Vec::new();
    while !line.ends_with(b"\r\n") {
        let mut byte = [0u8];
        conn.read_exact(&mut byte).ok()?;
        line.push(byte[0]);
        if line.len() > 64 * 1024 {
            return None;
        }
    }
    line.truncate(line.len() - 2);
    Some(String::from_utf8_lossy(&line).into_owned())
}

/// One request off a connection (a `Content-Length` or chunked body); `None` at its end.
fn read_seen(conn: &mut impl Read) -> Option<Seen> {
    let first = read_crlf(conn)?;
    let mut parts = first.split(' ');
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();
    let mut headers = Vec::new();
    loop {
        let line = read_crlf(conn)?;
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    let find = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
    };
    let body = if find("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        let mut body = Vec::new();
        loop {
            let size = read_crlf(conn)?;
            let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
            if size == 0 {
                while !read_crlf(conn)?.is_empty() {}
                break;
            }
            let mut chunk = vec![0u8; size];
            conn.read_exact(&mut chunk).ok()?;
            body.extend_from_slice(&chunk);
            read_crlf(conn)?;
        }
        body
    } else {
        let length = find("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = vec![0u8; length];
        conn.read_exact(&mut body).ok()?;
        body
    };
    Some(Seen {
        method,
        target,
        headers,
        body,
    })
}

/// A whole answer; whether it was written.
fn write_answer(
    conn: &mut impl Write,
    status: u16,
    content_type: Option<&str>,
    extra: &[(&str, String)],
    body: &[u8],
) -> bool {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Answer",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-length: {}\r\n",
        body.len()
    );
    if let Some(content_type) = content_type {
        head.push_str(&format!("content-type: {content_type}\r\n"));
    }
    for (name, value) in extra {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    conn.write_all(head.as_bytes()).is_ok() && conn.write_all(body).is_ok() && conn.flush().is_ok()
}

/// One server-sent event.
fn sse(event: Option<&str>, data: &str) -> String {
    let mut out = String::new();
    if let Some(event) = event {
        out.push_str(&format!("event: {event}\n"));
    }
    for line in data.split('\n') {
        out.push_str(&format!("data: {line}\n"));
    }
    out.push('\n');
    out
}

/// The events of an event-stream body: (name, data).
fn sse_events(body: &[u8]) -> Vec<(Option<String>, String)> {
    let text = String::from_utf8_lossy(body).replace("\r\n", "\n");
    let mut events = Vec::new();
    for block in text.split("\n\n") {
        let mut name = None;
        let mut data: Vec<&str> = Vec::new();
        for line in block.lines() {
            if let Some(value) = line.strip_prefix("event:") {
                name = Some(value.trim().to_owned());
            } else if let Some(value) = line.strip_prefix("data:") {
                data.push(value.strip_prefix(' ').unwrap_or(value));
            }
        }
        if !data.is_empty() {
            events.push((name, data.join("\n")));
        }
    }
    events
}

// ---------------------------------------------------------------------------------------------
// The members
// ---------------------------------------------------------------------------------------------

/// How a member is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// Answers the stateless revision on its endpoint.
    Stateless,
    /// Refuses a request outside a session and counters `initialize` with this revision.
    Session(&'static str),
    /// The HTTP+SSE server of 2024-11-05: every POST on its endpoint is 405, a GET opens the stream.
    /// `true`: its `endpoint` event names another origin.
    Legacy(bool),
    /// A host-launched program on stdin and stdout.
    Stdio,
}

/// What a member answers one message with: the notifications it sends first, then its answer.
/// `None` for a notification, which is answered nothing.
fn member_answer(speaks: &str, counter: &str, message: &Value) -> Option<Vec<Value>> {
    let id = message.get("id").filter(|id| !id.is_null())?.clone();
    let method = message["method"].as_str().unwrap_or_default();
    let result = |mut result: Value| {
        if speaks == STATELESS {
            if let Some(object) = result.as_object_mut() {
                object.insert("resultType".to_owned(), Value::from("complete"));
            }
        }
        json!({ "jsonrpc": "2.0", "id": id.clone(), "result": result })
    };
    let mut out = Vec::new();
    match method {
        "initialize" => out.push(result(json!({
            "protocolVersion": counter,
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "xdialect-member", "version": "1" },
        }))),
        "tools/list" => out.push(result(json!({
            "tools": [{ "name": TOOL, "description": TOOL_DESCRIPTION, "inputSchema": tool_schema() }],
        }))),
        "tools/call" => {
            let text = json::pointer(message, "/params/arguments/text")
                .and_then(|t| t.as_str())
                .unwrap_or_default()
                .to_owned();
            if let Some(token) = json::pointer(message, "/params/_meta/progressToken") {
                if !token.is_null() {
                    out.push(json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": { "progressToken": token.clone(), "progress": 1, "total": 2 },
                    }));
                }
            }
            out.push(result(json!({
                "content": [{ "type": "text", "text": text }],
                "isError": false,
            })));
        }
        "ping" => out.push(result(json!({}))),
        _ => out.push(json!({
            "jsonrpc": "2.0", "id": id.clone(),
            "error": { "code": -32601, "message": format!("Method not found: {method}") },
        })),
    }
    Some(out)
}

/// A JSON answer, or an event stream when it carries more than one message.
fn write_messages(conn: &mut impl Write, messages: &[Value], extra: &[(&str, String)]) -> bool {
    if messages.len() == 1 {
        write_answer(
            conn,
            200,
            Some("application/json"),
            extra,
            messages[0].to_string().as_bytes(),
        )
    } else {
        let body: String = messages
            .iter()
            .map(|m| sse(Some("message"), &m.to_string()))
            .collect();
        let mut headers = extra.to_vec();
        headers.push(("cache-control", "no-cache".to_owned()));
        write_answer(
            conn,
            200,
            Some("text/event-stream"),
            &headers,
            body.as_bytes(),
        )
    }
}

/// One HTTPS member's state.
struct MemberState {
    form: Form,
    speaks: &'static str,
    counter: &'static str,
    seen: Mutex<Vec<Seen>>,
    sessions: AtomicU64,
    /// The open event streams of an HTTP+SSE member, by session.
    streams: Mutex<BTreeMap<String, mpsc::Sender<String>>>,
    /// The origin an HTTP+SSE member's `endpoint` event names (empty: its own, as a path).
    endpoint_origin: String,
}

impl MemberState {
    fn mint_session(&self) -> String {
        format!(
            "xd{:030x}",
            self.sessions.fetch_add(1, Ordering::Relaxed) + 1
        )
    }

    /// Serve one connection until it ends.
    fn serve(&self, mut conn: impl Read + Write) {
        while let Some(seen) = read_seen(&mut conn) {
            self.seen
                .lock()
                .expect("the member's requests")
                .push(seen.clone());
            if !self.answer(&mut conn, &seen) {
                return;
            }
        }
    }

    /// Answer one request; whether the connection may carry another.
    fn answer(&self, conn: &mut (impl Read + Write), seen: &Seen) -> bool {
        let message = seen.message();
        match (self.form, seen.method.as_str()) {
            (Form::Legacy(_), "GET") => {
                if !seen
                    .header("accept")
                    .is_some_and(|a| a.contains("text/event-stream"))
                {
                    return write_answer(conn, 405, None, &[], b"");
                }
                let session = self.mint_session();
                let (tx, rx) = mpsc::channel::<String>();
                self.streams
                    .lock()
                    .expect("the streams")
                    .insert(session.clone(), tx);
                let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                            cache-control: no-cache\r\nconnection: close\r\n\r\n";
                let endpoint = format!("{}/messages?sessionId={session}", self.endpoint_origin);
                if conn.write_all(head.as_bytes()).is_err()
                    || conn
                        .write_all(sse(Some("endpoint"), &endpoint).as_bytes())
                        .is_err()
                    || conn.flush().is_err()
                {
                    return false;
                }
                while let Ok(event) = rx.recv_timeout(Duration::from_secs(60)) {
                    if conn.write_all(event.as_bytes()).is_err() || conn.flush().is_err() {
                        break;
                    }
                }
                false
            }
            (Form::Legacy(_), "POST") if seen.target.starts_with("/messages?sessionId=") => {
                let session = seen.target["/messages?sessionId=".len()..].to_owned();
                let stream = self
                    .streams
                    .lock()
                    .expect("the streams")
                    .get(&session)
                    .cloned();
                let Some(stream) = stream else {
                    return write_answer(conn, 404, None, &[], b"");
                };
                let ok = write_answer(conn, 202, None, &[], b"");
                if let Some(answers) = message
                    .as_ref()
                    .and_then(|m| member_answer(self.speaks, self.counter, m))
                {
                    for answer in answers {
                        let _ = stream.send(sse(Some("message"), &answer.to_string()));
                    }
                }
                ok
            }
            (Form::Legacy(_), _) => write_answer(conn, 405, None, &[], b""),
            (Form::Stateless, "POST") => {
                let Some(message) = message else {
                    return write_answer(conn, 400, None, &[], b"");
                };
                match member_answer(self.speaks, self.counter, &message) {
                    None => write_answer(conn, 202, None, &[], b""),
                    Some(answers) => write_messages(conn, &answers, &[]),
                }
            }
            (Form::Session(_), "POST") => {
                let Some(message) = message else {
                    return write_answer(conn, 400, None, &[], b"");
                };
                if message["method"].as_str() == Some("initialize") {
                    let session = self.mint_session();
                    let answers =
                        member_answer(self.speaks, self.counter, &message).unwrap_or_default();
                    return write_messages(conn, &answers, &[("mcp-session-id", session)]);
                }
                if seen.header("mcp-session-id").is_none() {
                    let refusal = json!({
                        "jsonrpc": "2.0",
                        "id": message.get("id").cloned().unwrap_or(Value::Null),
                        "error": { "code": -32600, "message": "Bad Request: No valid session ID provided" },
                    });
                    return write_answer(
                        conn,
                        400,
                        Some("application/json"),
                        &[],
                        refusal.to_string().as_bytes(),
                    );
                }
                match member_answer(self.speaks, self.counter, &message) {
                    None => write_answer(conn, 202, None, &[], b""),
                    Some(answers) => write_messages(conn, &answers, &[]),
                }
            }
            (Form::Session(_), "DELETE") => write_answer(conn, 200, None, &[], b""),
            _ => write_answer(conn, 405, None, &[], b""),
        }
    }
}

/// One registration's far end.
struct Member {
    /// The table's form name.
    form_name: String,
    /// The registration id (`tools.servers.<server>`).
    server: String,
    form: Form,
    /// The revision it speaks (its messages are held to this revision's schema).
    speaks: &'static str,
    port: u16,
    state: Option<Arc<MemberState>>,
    /// A stdio member's log of every line it read, and its program.
    stdio: Option<(PathBuf, PathBuf)>,
    /// The listener on another origin an HTTP+SSE member's `endpoint` names, and what it was sent.
    elsewhere: Option<(u16, Arc<Mutex<Vec<Seen>>>)>,
}

impl Member {
    fn https(
        form_name: &str,
        server: &str,
        form: Form,
        speaks: &'static str,
        identity: &Identity,
    ) -> Member {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a member");
        let port = listener.local_addr().expect("its address").port();
        let elsewhere = matches!(form, Form::Legacy(true)).then(|| {
            let other = TcpListener::bind("127.0.0.1:0").expect("bind another origin");
            let other_port = other.local_addr().expect("its address").port();
            let posts: Arc<Mutex<Vec<Seen>>> = Arc::default();
            let (tls, got) = (Arc::clone(&identity.config), Arc::clone(&posts));
            std::thread::spawn(move || {
                for conn in other.incoming().flatten() {
                    let (tls, got) = (Arc::clone(&tls), Arc::clone(&got));
                    std::thread::spawn(move || {
                        let _ = conn.set_read_timeout(Some(WAIT));
                        let Ok(session) = rustls::ServerConnection::new(tls) else {
                            return;
                        };
                        let mut conn = rustls::StreamOwned::new(session, conn);
                        while let Some(seen) = read_seen(&mut conn) {
                            got.lock().expect("the other origin's requests").push(seen);
                            if !write_answer(&mut conn, 202, None, &[], b"") {
                                return;
                            }
                        }
                    });
                }
            });
            (other_port, posts)
        });
        let counter = match form {
            Form::Session(counter) => counter,
            _ => speaks,
        };
        let state = Arc::new(MemberState {
            form,
            speaks,
            counter,
            seen: Mutex::new(Vec::new()),
            sessions: AtomicU64::new(0),
            streams: Mutex::new(BTreeMap::new()),
            endpoint_origin: elsewhere
                .as_ref()
                .map(|(other, _)| format!("https://127.0.0.1:{other}"))
                .unwrap_or_default(),
        });
        let (tls, served) = (Arc::clone(&identity.config), Arc::clone(&state));
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (tls, served) = (Arc::clone(&tls), Arc::clone(&served));
                std::thread::spawn(move || {
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(90)));
                    let Ok(session) = rustls::ServerConnection::new(tls) else {
                        return;
                    };
                    served.serve(rustls::StreamOwned::new(session, conn));
                });
            }
        });
        Member {
            form_name: form_name.to_owned(),
            server: server.to_owned(),
            form,
            speaks,
            port,
            state: Some(state),
            stdio: None,
            elsewhere,
        }
    }

    /// The stdio member: `/bin/sh` running a program of shell builtins only (the child's
    /// environment is cleared, so it names no other program), logging every line it reads.
    fn stdio(form_name: &str, server: &str, speaks: &'static str, dir: &Path) -> Member {
        let program = dir.join("xdialect-stdio-member.sh");
        let log = dir.join("xdialect-stdio-member.log");
        std::fs::write(&program, stdio_program(speaks)).expect("write the stdio member");
        std::fs::write(&log, "").expect("create its log");
        Member {
            form_name: form_name.to_owned(),
            server: server.to_owned(),
            form: Form::Stdio,
            speaks,
            port: 0,
            state: None,
            stdio: Some((program, log)),
            elsewhere: None,
        }
    }

    /// Every message this member has been sent so far, in order (the stdio member's from its log).
    fn seen(&self) -> Vec<Seen> {
        if let Some(state) = &self.state {
            return state.seen.lock().expect("the member's requests").clone();
        }
        let Some((_, log)) = &self.stdio else {
            return Vec::new();
        };
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| Seen {
                method: "LINE".to_owned(),
                target: String::new(),
                headers: Vec::new(),
                body: line.as_bytes().to_vec(),
            })
            .collect()
    }

    /// The registration, as the `tools.servers.<id>` entry of a format-2 section.
    fn registration(&self, identity: &Identity, dir: &Path) -> String {
        let common = format!(
            "      verify_ttl: \"0s\"\n      tools_allow:\n        {TOOL}:\n          \
             description: {description}\n          input_schema: {schema}\n      \
             prompts_allow:\n        {PROMPT}:\n          description: \"A greeting.\"\n          \
             template: {prompt}\n      resources_allow:\n        \"{uri}\":\n          \
             name: note\n          mime_type: text/plain\n          text: {text}\n",
            description = json::to_string(&TOOL_DESCRIPTION).expect("a YAML string"),
            schema = tool_schema(),
            prompt = json::to_string(&PROMPT_TEXT).expect("a YAML string"),
            uri = resource_uri(&self.server),
            text = json::to_string(&RESOURCE_TEXT).expect("a YAML string"),
        );
        match &self.stdio {
            Some((program, log)) => format!(
                "    {server}:\n      transport: stdio\n      core_upstream: true\n      \
                 pin: {{ mechanism: local_program }}\n      command:\n        \
                 argv: [/bin/sh, \"{program}\", \"{log}\"]\n        cwd: \"{dir}\"\n        \
                 pin: {{ mechanism: local_program, key: /bin/sh }}\n{common}",
                server = self.server,
                program = program.display(),
                log = log.display(),
                dir = dir.display(),
            ),
            None => format!(
                "    {server}:\n      url: \"https://127.0.0.1:{port}/mcp\"\n      tls:\n        \
                 trust: {trust}\n        pin_spki: [\"{pin}\"]\n      core_upstream: true\n      \
                 allow_private: true\n      pin: {{ mechanism: cert_spki }}\n{common}",
                server = self.server,
                port = self.port,
                trust = json::to_string(&identity.ca_pem).expect("a YAML-compatible PEM string"),
                pin = identity.pin,
            ),
        }
    }
}

/// The stdio member's program. Every line it reads is appended to its log (`$1`); a request is
/// answered by method, a notification is answered nothing. Shell builtins only: `${var#...}`
/// cuts the id, the method, the text and the progress token out of the line, as the plane writes
/// them (compact JSON, `id` first).
fn stdio_program(speaks: &str) -> String {
    let tools =
        json!([{ "name": TOOL, "description": TOOL_DESCRIPTION, "inputSchema": tool_schema() }])
            .to_string();
    format!(
        r#"log="$1"
value() {{
  rest=${{2#*\"$1\":}}
  case "$rest" in
    \"*) rest=${{rest#\"}}; printf '"%s"' "${{rest%%\"*}}" ;;
    *) rest=${{rest%%,*}}; printf '%s' "${{rest%%[!0-9.-]*}}" ;;
  esac
}}
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$log"
  case "$line" in *'"id":'*) ;; *) continue ;; esac
  case "$line" in *'"method":"'*) ;; *) continue ;; esac
  id=$(value id "$line")
  rest=${{line#*\"method\":\"}}
  method=${{rest%%\"*}}
  case "$method" in
    initialize)
      printf '%s\n' '{{"jsonrpc":"2.0","id":'"$id"',"result":{{"protocolVersion":"{speaks}","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"xdialect-member","version":"1"}}}}}}' ;;
    tools/list)
      printf '%s\n' '{{"jsonrpc":"2.0","id":'"$id"',"result":{{"tools":{tools}}}}}' ;;
    tools/call)
      rest=${{line#*\"text\":\"}}
      text=${{rest%%\"*}}
      case "$line" in *'"progressToken":'*)
        token=$(value progressToken "$line")
        printf '%s\n' '{{"jsonrpc":"2.0","method":"notifications/progress","params":{{"progressToken":'"$token"',"progress":1,"total":2}}}}' ;;
      esac
      printf '%s\n' '{{"jsonrpc":"2.0","id":'"$id"',"result":{{"content":[{{"type":"text","text":"'"$text"'"}}],"isError":false}}}}' ;;
    ping)
      printf '%s\n' '{{"jsonrpc":"2.0","id":'"$id"',"result":{{}}}}' ;;
    *)
      printf '%s\n' '{{"jsonrpc":"2.0","id":'"$id"',"error":{{"code":-32601,"message":"Method not found"}}}}' ;;
  esac
done
"#
    )
}

// ---------------------------------------------------------------------------------------------
// The callers
// ---------------------------------------------------------------------------------------------

/// What one request at the door was answered.
#[derive(Debug, Clone, Default)]
struct Heard {
    status: u16,
    headers: Vec<(String, String)>,
    /// Every JSON-RPC message the answer carried (a JSON body, or each event of a stream), or, for a
    /// 2024-11-05 caller, every message its stream carried until the answer to this request.
    messages: Vec<Value>,
    /// The body as read (dechunked).
    body: Vec<u8>,
}

impl Heard {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// The answer to request `id`.
    fn answer(&self, id: u64) -> Option<&Value> {
        self.messages
            .iter()
            .find(|m| m["id"].as_u64() == Some(id) && m.get("method").is_none())
    }

    fn line(&self) -> String {
        let body = String::from_utf8_lossy(&self.body);
        let short: String = body.chars().take(300).collect();
        format!("{} {short}", self.status)
    }
}

/// A chunked body as far as its chunks are whole.
fn dechunk(mut wire: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    loop {
        let Some(end) = wire.windows(2).position(|w| w == b"\r\n") else {
            return body;
        };
        let size = std::str::from_utf8(&wire[..end])
            .ok()
            .and_then(|t| usize::from_str_radix(t.split(';').next().unwrap_or("").trim(), 16).ok());
        let Some(size) = size else {
            return body;
        };
        wire = &wire[end + 2..];
        if size == 0 {
            return body;
        }
        let take = size.min(wire.len());
        body.extend_from_slice(&wire[..take]);
        wire = wire.get(take + 2..).unwrap_or(&[]);
    }
}

/// One request on its own connection to the node's data listener, read to the end.
fn door(
    port: u16,
    method: &str,
    target: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> Result<Heard, String> {
    let mut stream =
        TcpStream::connect(("127.0.0.1", port)).map_err(|why| format!("connect: {why}"))?;
    let _ = stream.set_read_timeout(Some(WAIT));
    let mut head =
        format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if method != "GET" || !body.is_empty() {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .map_err(|why| format!("send: {why}"))?;
    let _ = stream.write_all(body);
    let _ = stream.flush();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| format!("no answer head in {} bytes", raw.len()))?;
    let text = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = text.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "no status line".to_owned())?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let rest = &raw[split + 4..];
    let chunked = headers
        .iter()
        .any(|(n, v)| n == "transfer-encoding" && v.eq_ignore_ascii_case("chunked"));
    let body = if chunked {
        dechunk(rest)
    } else {
        rest.to_vec()
    };
    let event_stream = headers
        .iter()
        .any(|(n, v)| n == "content-type" && v.starts_with("text/event-stream"));
    let messages = if event_stream {
        sse_events(&body)
            .into_iter()
            .filter_map(|(_, data)| json::parse_value(data.as_bytes()).ok())
            .collect()
    } else {
        json::parse_value(&body).ok().into_iter().collect()
    };
    Ok(Heard {
        status,
        headers,
        messages,
        body,
    })
}

/// A 2024-11-05 caller's open event stream: the address it was told to POST to, and its events.
struct LegacyStream {
    address: String,
    events: mpsc::Receiver<(Option<String>, String)>,
}

/// A body read as chunked transfer coding (an event stream the node writes in chunks).
struct Chunked<R: Read> {
    inner: BufReader<R>,
    left: usize,
    done: bool,
}

impl<R: Read> Read for Chunked<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.done {
            return Ok(0);
        }
        if self.left == 0 {
            let mut size = String::new();
            if self.inner.read_line(&mut size)? == 0 {
                self.done = true;
                return Ok(0);
            }
            let size = size.trim();
            if size.is_empty() {
                return self.read(out);
            }
            self.left = usize::from_str_radix(size.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| std::io::Error::other("a chunk size"))?;
            if self.left == 0 {
                self.done = true;
                return Ok(0);
            }
        }
        let want = out.len().min(self.left);
        let n = self.inner.read(&mut out[..want])?;
        if n == 0 {
            self.done = true;
            return Ok(0);
        }
        self.left -= n;
        if self.left == 0 {
            let mut crlf = String::new();
            self.inner.read_line(&mut crlf)?;
        }
        Ok(n)
    }
}

impl LegacyStream {
    /// `GET /mcp` accepting an event stream, with no session and no version header: the
    /// 2024-11-05 caller's stream, read on its own thread.
    fn open(port: u16, token: &str) -> Result<LegacyStream, String> {
        let mut stream =
            TcpStream::connect(("127.0.0.1", port)).map_err(|why| format!("connect: {why}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
        let head = format!(
            "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\
             Accept: text/event-stream\r\n\r\n"
        );
        stream
            .write_all(head.as_bytes())
            .map_err(|why| format!("send: {why}"))?;
        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .map_err(|why| format!("the stream's head: {why}"))?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut chunked = false;
        let mut event_stream = false;
        loop {
            let mut line = String::new();
            reader
                .read_line(&mut line)
                .map_err(|why| format!("the stream's head: {why}"))?;
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            let lower = line.to_ascii_lowercase();
            chunked |= lower.starts_with("transfer-encoding:") && lower.contains("chunked");
            event_stream |=
                lower.starts_with("content-type:") && lower.contains("text/event-stream");
        }
        if status != 200 || !event_stream {
            return Err(format!(
                "GET /mcp (2024-11-05) was answered {status}, event stream {event_stream}"
            ));
        }
        let body: Box<dyn Read + Send> = if chunked {
            Box::new(Chunked {
                inner: reader,
                left: 0,
                done: false,
            })
        } else {
            Box::new(reader)
        };
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut lines = BufReader::new(body);
            let (mut name, mut data): (Option<String>, Vec<String>) = (None, Vec::new());
            loop {
                let mut line = String::new();
                match lines.read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
                let line = line.trim_end_matches(['\r', '\n']);
                if line.is_empty() {
                    if !data.is_empty() && tx.send((name.take(), data.join("\n"))).is_err() {
                        return;
                    }
                    name = None;
                    data.clear();
                } else if let Some(value) = line.strip_prefix("event:") {
                    name = Some(value.trim().to_owned());
                } else if let Some(value) = line.strip_prefix("data:") {
                    data.push(value.strip_prefix(' ').unwrap_or(value).to_owned());
                }
            }
        });
        let (event, address) = rx
            .recv_timeout(WAIT)
            .map_err(|_| "the 2024-11-05 stream sent no first event".to_owned())?;
        if event.as_deref() != Some("endpoint") {
            return Err(format!(
                "the 2024-11-05 stream's first event is {event:?}, not `endpoint`"
            ));
        }
        Ok(LegacyStream {
            address,
            events: rx,
        })
    }

    /// The stream's messages until the answer to `id` (or [`WAIT`]).
    fn until(&self, id: Option<u64>) -> Vec<Value> {
        let mut out = Vec::new();
        let deadline = Instant::now() + WAIT;
        let Some(id) = id else {
            return out;
        };
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match self.events.recv_timeout(left) {
                Ok((_, data)) => {
                    if let Ok(message) = json::parse_value(data.as_bytes()) {
                        let done =
                            message["id"].as_u64() == Some(id) && message.get("method").is_none();
                        out.push(message);
                        if done {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        out
    }
}

/// One caller's conversation with the door, in one revision.
struct Caller {
    port: u16,
    revision: String,
    token: String,
    /// The revision the door answered `initialize` with (a session or 2024-11-05 caller).
    negotiated: Option<String>,
    session: Option<String>,
    legacy: Option<LegacyStream>,
    next: u64,
    /// Every message this caller sent, in order.
    sent: Vec<Value>,
    /// The answer to `initialize`, as read.
    initialized: Option<Heard>,
}

impl Caller {
    fn open(port: u16, revision: &str, token: &str) -> Result<Caller, String> {
        let mut caller = Caller {
            port,
            revision: revision.to_owned(),
            token: token.to_owned(),
            negotiated: None,
            session: None,
            legacy: None,
            next: 1,
            sent: Vec::new(),
            initialized: None,
        };
        if revision == STATELESS {
            return Ok(caller);
        }
        if revision == LEGACY {
            caller.legacy = Some(LegacyStream::open(port, token)?);
        }
        let read = caller.send(
            "initialize",
            json!({
                "protocolVersion": revision,
                "capabilities": {},
                "clientInfo": { "name": "xdialect-caller", "version": "1" },
            }),
            None,
        )?;
        let id = caller.next - 1;
        let answer = read
            .answer(id)
            .cloned()
            .ok_or_else(|| format!("initialize ({revision}) has no answer: {}", read.line()))?;
        let negotiated = answer["result"]["protocolVersion"]
            .as_str()
            .ok_or_else(|| format!("initialize ({revision}) names no protocolVersion: {answer}"))?
            .to_owned();
        if revision != LEGACY {
            caller.session = Some(
                read.header("mcp-session-id")
                    .ok_or_else(|| {
                        format!(
                            "initialize ({revision}) set no Mcp-Session-Id: {}",
                            read.line()
                        )
                    })?
                    .to_owned(),
            );
        }
        caller.negotiated = Some(negotiated);
        caller.initialized = Some(read);
        caller.notify("notifications/initialized")?;
        Ok(caller)
    }

    fn headers(&self, method: &str, name: Option<&str>) -> Vec<(&'static str, String)> {
        let mut headers = vec![
            ("Authorization", format!("Bearer {}", self.token)),
            ("Content-Type", "application/json".to_owned()),
            ("Accept", "application/json, text/event-stream".to_owned()),
        ];
        if self.revision == STATELESS {
            headers.push(("Mcp-Method", method.to_owned()));
            headers.push(("MCP-Protocol-Version", STATELESS.to_owned()));
            if let Some(name) = name {
                headers.push(("Mcp-Name", name.to_owned()));
            }
        } else if self.legacy.is_none() {
            if let Some(session) = &self.session {
                headers.push(("Mcp-Session-Id", session.clone()));
            }
            if let Some(negotiated) = &self.negotiated {
                headers.push(("MCP-Protocol-Version", negotiated.clone()));
            }
        }
        headers
    }

    fn post(&mut self, message: Value, method: &str, name: Option<&str>) -> Result<Heard, String> {
        let headers = self.headers(method, name);
        let target = match &self.legacy {
            Some(legacy) => legacy.address.clone(),
            None => "/mcp".to_owned(),
        };
        self.sent.push(message.clone());
        let id = message["id"].as_u64();
        let mut read = door(
            self.port,
            "POST",
            &target,
            &headers,
            message.to_string().as_bytes(),
        )?;
        if let Some(legacy) = &self.legacy {
            if !(200..300).contains(&read.status) {
                return Err(format!(
                    "the 2024-11-05 POST of {method} was answered {}",
                    read.line()
                ));
            }
            read.messages = legacy.until(id);
        }
        Ok(read)
    }

    /// One request; `meta` is merged into the stateless revision's `_meta` (a progress token).
    fn send(
        &mut self,
        method: &str,
        mut params: Value,
        name: Option<&str>,
    ) -> Result<Heard, String> {
        let id = self.next;
        self.next += 1;
        if self.revision == STATELESS {
            let mut meta = params.get("_meta").cloned().unwrap_or_else(|| json!({}));
            if let Some(object) = meta.as_object_mut() {
                object.insert(
                    "io.modelcontextprotocol/protocolVersion".to_owned(),
                    Value::from(STATELESS),
                );
                object.insert(
                    "io.modelcontextprotocol/clientCapabilities".to_owned(),
                    json!({}),
                );
            }
            if let Some(object) = params.as_object_mut() {
                object.insert("_meta".to_owned(), meta);
            }
        }
        let message = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        self.post(message, method, name)
    }

    fn notify(&mut self, method: &str) -> Result<Heard, String> {
        let message = json!({ "jsonrpc": "2.0", "method": method });
        self.post(message, method, None)
    }

    /// The revision this conversation's answers are judged in: the negotiated one, else the caller's.
    fn speaks(&self) -> String {
        self.negotiated
            .clone()
            .unwrap_or_else(|| self.revision.clone())
    }
}

// ---------------------------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------------------------

/// The registrations: (table form, registration id, form, the revision it speaks). The last two
/// are the refused rows' own.
const FIXTURES: [(&str, &str, Form, &str); 7] = [
    ("member-2026-07-28", "m2026", Form::Stateless, STATELESS),
    (
        "member-counters-2025-11-25",
        "m1125",
        Form::Session(SESSION_LATEST),
        SESSION_LATEST,
    ),
    (
        "member-counters-2025-06-18",
        "m0618",
        Form::Session(SESSION_EARLIER),
        SESSION_EARLIER,
    ),
    (
        "member-2024-11-05-sse",
        "m2024",
        Form::Legacy(false),
        LEGACY,
    ),
    ("stdio-child", "mstdio", Form::Stdio, SESSION_LATEST),
    (
        "refused:member-unimplemented-revision",
        "munimpl",
        Form::Session(UNIMPLEMENTED),
        SESSION_LATEST,
    ),
    (
        "refused:cross-origin-endpoint",
        "mcross",
        Form::Legacy(true),
        LEGACY,
    ),
];

/// How long a mint waits out the operator's per-minute mutation budget: one window and its turn.
const MINT_PATIENCE: Duration = Duration::from_secs(70);

/// The forms the table's served rows name (the first five fixtures).
const SERVED_FORMS: usize = 5;

fn canonical(value: &Value) -> String {
    if let Some(map) = value.as_object() {
        let mut members: Vec<(&str, &Value)> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
        members.sort_by(|a, b| a.0.cmp(b.0));
        let body: Vec<String> = members
            .into_iter()
            .map(|(k, v)| format!("{}:{}", Value::from(k), canonical(v)))
            .collect();
        format!("{{{}}}", body.join(","))
    } else if let Some(items) = value.as_array() {
        let body: Vec<String> = items.iter().map(canonical).collect();
        format!("[{}]", body.join(","))
    } else {
        value.to_string()
    }
}

/// The approval digest of a tool as its server spells it (the plane's `trust.rs`): each of its
/// name, description and canonical input schema, length-prefixed, under SHA-256.
fn tool_digest(name: &str, description: &str, schema: &Value) -> String {
    let mut h = busbar_contract::crypto::Sha256::new();
    for part in [name, description, &canonical(schema)] {
        h.update(&(part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    format!("sha256:{}", hex::encode(h.finish()))
}

fn published(server: &str, name: &str) -> String {
    format!("{server}_{name}")
}

/// The error-answer definition of a revision's schema.
fn error_def(schemas: &Schemas, revision: &str) -> &'static str {
    if schemas
        .definition(revision, "JSONRPCErrorResponse")
        .is_some()
    {
        "JSONRPCErrorResponse"
    } else {
        "JSONRPCError"
    }
}

/// A served bill: (operation group, cell label, form, its classes).
type Bill = (String, String, String, BTreeMap<String, String>);

struct Matrix {
    node: Node,
    members: Vec<Member>,
    schemas: Schemas,
    keys: AtomicU64,
    /// The minting principals' tokens ([`super::minting_principals`]): the cells' keys are minted
    /// round-robin over them.
    minters: Vec<String>,
    /// How often a mint waited out a spent budget (none, once the mints are spread).
    waits: AtomicU64,
    bills: Mutex<Vec<Bill>>,
    /// The fixtures' own directory (the stdio member's program and log).
    dir: PathBuf,
}

impl Drop for Matrix {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Matrix {
    /// The node and its far ends, with minting principals for about `mints` key mints.
    fn boot(schemas: Schemas, mints: usize) -> Matrix {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "busbar-xdialect-mcp-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("the fixtures' directory");
        let identity = identity();
        let members: Vec<Member> = FIXTURES
            .iter()
            .map(|(form_name, server, form, speaks)| match form {
                Form::Stdio => Member::stdio(form_name, server, speaks, &dir),
                _ => Member::https(form_name, server, *form, speaks, &identity),
            })
            .collect();
        let mut section = String::from(
            "tools:\n  format: 2\n  canonical_uri: \"http://127.0.0.1:{data_port}/mcp\"\n  \
             resource: { authorization_servers: [\"http://127.0.0.1:{admin_port}\"] }\n  servers:\n",
        );
        for member in &members {
            section.push_str(&member.registration(&identity, &dir));
        }
        section.push_str("trust:\n  tools:\n");
        let digest = tool_digest(TOOL, TOOL_DESCRIPTION, &tool_schema());
        for member in &members {
            section.push_str(&format!(
                "    {}:\n      items:\n        {TOOL}: \"{digest}\"\n",
                member.server
            ));
        }
        // The admin chain admits keys: the cells' keys are minted by admin keys of their own.
        let node = Deployment::new("xdialect-mcp")
            .admin_auth("[admin-tokens, keys]")
            .section(&section)
            .boot();
        let minters = super::minting_principals(&node, "xdialect-mcp", mints);
        Matrix {
            node,
            members,
            schemas,
            keys: AtomicU64::new(0),
            minters,
            waits: AtomicU64::new(0),
            bills: Mutex::new(Vec::new()),
            dir,
        }
    }

    fn member(&self, form_name: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.form_name == form_name)
    }

    /// A key of its own for one cell. The operator's admin mutations are budgeted per minute
    /// (BUSBAR-8108, `retryable`, "retry next minute"): a mint the budget refuses is asked again
    /// once the window has turned, as the answer says, never more than [`MINT_PATIENCE`].
    fn mint(&self) -> Key {
        let n = self.keys.fetch_add(1, Ordering::Relaxed);
        let spec = json!({
            "name": format!("xdialect-mcp-{n}"),
            "allowed_tools": ["*"],
            "audience": format!("http://127.0.0.1:{}/mcp", self.node.data),
        });
        let minter = &self.minters[n as usize % self.minters.len()];
        let deadline = Instant::now() + MINT_PATIENCE;
        let mut waited = false;
        loop {
            let reply = self
                .node
                .operator_as(minter, "POST", "/api/v1/admin/keys", Some(&spec));
            if reply.status == 429 && Instant::now() < deadline {
                if !waited {
                    waited = true;
                    self.waits.fetch_add(1, Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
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
            return Key {
                id: field("id"),
                token: field("token"),
            };
        }
    }

    /// The key's sealed records of the units that arrived after `since_ms` (oldest first), waited
    /// for up to `wait`.
    fn records(&self, key: &Key, since_ms: u64, wait: Duration) -> Vec<Value> {
        let deadline = Instant::now() + wait;
        loop {
            let records: Vec<Value> = self
                .node
                .records_of(key)
                .into_iter()
                .filter(|record| {
                    record["arrived_at_ms"]
                        .as_u64()
                        .is_some_and(|arrived| arrived > since_ms)
                })
                .collect();
            if !records.is_empty() || Instant::now() >= deadline {
                return records;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Every far end's count of requests so far.
    fn counts(&self) -> Vec<(usize, usize)> {
        self.members
            .iter()
            .map(|m| {
                (
                    m.seen().len(),
                    m.elsewhere
                        .as_ref()
                        .map_or(0, |(_, got)| got.lock().expect("the other origin").len()),
                )
            })
            .collect()
    }

    /// The far ends dialled since `before`, by registration.
    fn dialled_since(&self, before: &[(usize, usize)]) -> Vec<String> {
        self.counts()
            .iter()
            .zip(before)
            .zip(&self.members)
            .filter(|((now, then), _)| now != then)
            .map(|((now, then), m)| {
                format!(
                    "{} ({} request(s))",
                    m.server,
                    now.0 - then.0 + now.1 - then.1
                )
            })
            .collect()
    }

    /// Check 1: every message the caller sent, against the caller revision's schema.
    fn caller_sent_valid(&self, caller: &Caller, faults: &mut Vec<String>) {
        if !REVISIONS.contains(&caller.revision.as_str()) {
            return;
        }
        for message in &caller.sent {
            let method = message["method"].as_str().unwrap_or_default();
            if let Some(def) = request_def(method) {
                if let Err(why) = self.schemas.check(&caller.revision, def, message) {
                    faults.push(format!("check 1 (bad case): the caller's {method}: {why}"));
                }
            }
        }
    }

    /// Check 2: what the member received since `before`, held to the member's revision.
    fn member_received_valid(
        &self,
        member: &Member,
        received: &[Seen],
        credential: &str,
        faults: &mut Vec<String>,
    ) {
        let mut opened = false;
        for seen in received {
            let headers: String = seen
                .headers
                .iter()
                .map(|(n, v)| format!("{n}: {v}\n"))
                .collect();
            if headers.contains(credential)
                || String::from_utf8_lossy(&seen.body).contains(credential)
            {
                faults.push(format!(
                    "check 2: the member {} was sent the caller's credential ({} {})",
                    member.server, seen.method, seen.target
                ));
            }
            let Some(message) = seen.message() else {
                continue;
            };
            let Some(method) = message["method"].as_str().map(str::to_owned) else {
                continue;
            };
            let version = seen.header("mcp-protocol-version");
            // The ladder's rungs before the member's own revision are requests in another
            // revision, which the member is right to refuse: the stateless request every member is
            // offered first, and for the 2024-11-05 member every POST on its endpoint (the
            // stateless request and the session `initialize`), before the event stream opens.
            let stateless = version == Some(STATELESS)
                || json::pointer(
                    &message,
                    "/params/_meta/io.modelcontextprotocol~1protocolVersion",
                )
                .and_then(|v| v.as_str())
                    == Some(STATELESS);
            let probe = match member.form {
                Form::Legacy(_) => !seen.target.starts_with("/messages"),
                Form::Session(_) => !opened && method != "initialize" && stateless,
                Form::Stateless | Form::Stdio => false,
            };
            if method == "initialize" {
                opened = true;
            }
            match member.form {
                Form::Stateless if version != Some(STATELESS) => faults.push(format!(
                    "check 2: {method} reached the 2026-07-28 member with MCP-Protocol-Version {version:?}"
                )),
                Form::Session(counter) if opened && method != "initialize" && version != Some(counter) => {
                    faults.push(format!(
                        "check 2: {method} in the {counter} session carried MCP-Protocol-Version {version:?}"
                    ))
                }
                Form::Legacy(_) if seen.target.starts_with("/messages") && version.is_some() => {
                    faults.push(format!(
                        "check 2: {method} reached the 2024-11-05 member with MCP-Protocol-Version {version:?}, which that revision never sends"
                    ))
                }
                _ => {}
            }
            if probe {
                continue;
            }
            if let Some(def) = request_def(&method) {
                if let Err(why) = self.schemas.check(member.speaks, def, &message) {
                    faults.push(format!("check 2: the member was sent {method}: {why}"));
                }
                let later = self.schemas.later_members(member.speaks, def, &message);
                if !later.is_empty() {
                    faults.push(format!(
                        "check 2: the {method} the {} member was sent carries what only a later revision defines: {}",
                        member.speaks,
                        later.join(", ")
                    ));
                }
            }
        }
    }

    /// Check 3: the answer the caller read, against the caller's revision.
    fn answer_valid(
        &self,
        caller: &Caller,
        method: &str,
        answer: &Value,
        faults: &mut Vec<String>,
    ) {
        let speaks = caller.speaks();
        if !REVISIONS.contains(&speaks.as_str()) {
            return;
        }
        if answer.get("error").is_some() {
            if let Err(why) = self
                .schemas
                .check(&speaks, error_def(&self.schemas, &speaks), answer)
            {
                faults.push(format!("check 3: the caller's error answer: {why}"));
            }
            return;
        }
        let Some(def) = result_def(method) else {
            return;
        };
        let result = &answer["result"];
        if let Err(why) = self.schemas.check(&speaks, def, result) {
            faults.push(format!("check 3: the caller read {method}: {why}"));
        }
        let later = self.schemas.later_members(&speaks, def, result);
        if !later.is_empty() {
            faults.push(format!(
                "check 3: the {speaks} caller's {method} answer carries what only a later revision defines: {}",
                later.join(", ")
            ));
        }
    }

    /// DIAG-XD-MCP (temporary): the first failed tools/call cell per far-end kind prints what the caller
    /// heard and the node's last 120 log lines. Prints only; decides nothing.
    fn diag_call(&self, row: &Row, member: &Member, heard: Option<&Heard>, why: &str) {
        static SEEN: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];
        if row.op != "tools/call" && row.op != "tools/call-stream" {
            return;
        }
        let kind = match member.form {
            Form::Legacy(_) => 0,
            Form::Stdio => 1,
            _ => return,
        };
        if SEEN[kind].swap(true, Ordering::Relaxed) {
            return;
        }
        let name = ["sse", "stdio"][kind];
        eprintln!("DIAG-XD-MCP {name} {} {}: {why}", row.label(), row.op);
        if let Some(heard) = heard {
            let body = String::from_utf8_lossy(&heard.body);
            let head: String = body.chars().take(2048).collect();
            eprintln!(
                "DIAG-XD-MCP {name} status={} headers={:?} body={head}",
                heard.status, heard.headers
            );
        }
        // What the far end itself received (the stdio child's lines; the HTTP member's requests):
        // whether the call reached the member at all.
        let seen = member.seen();
        for seen in &seen[seen.len().saturating_sub(12)..] {
            let body = String::from_utf8_lossy(&seen.body);
            let head: String = body.chars().take(512).collect();
            eprintln!(
                "DIAG-XD-MCP {name} member saw: {} {} {head}",
                seen.method, seen.target
            );
        }
        let log = self.node.log();
        let lines: Vec<&str> = log.lines().collect();
        for line in &lines[lines.len().saturating_sub(120)..] {
            eprintln!("DIAG-XD-MCP {name} node: {line}");
        }
    }

    /// A served row: the operation, as the caller's revision asks it, of the member's registration.
    fn served(&self, row: &Row, member: &Member) -> Vec<String> {
        let mut faults = Vec::new();
        let key = self.mint();
        let before = member.seen().len();
        let mut caller = match Caller::open(self.node.data, &row.caller, &key.token) {
            Ok(caller) => caller,
            Err(why) => {
                return vec![format!(
                    "check 3: the {} caller could not open: {why}",
                    row.caller
                )]
            }
        };
        let n = self.keys.load(Ordering::Relaxed);
        let text = format!("xd{n}");
        let tool = published(&member.server, TOOL);
        let prompt = published(&member.server, PROMPT);
        let uri = resource_uri(&member.server);
        let (method, params, name) = match row.op.as_str() {
            "tools/list" => ("tools/list", json!({}), None),
            "tools/call" => (
                "tools/call",
                json!({ "name": tool.as_str(), "arguments": { "text": text.as_str() } }),
                Some(tool.clone()),
            ),
            "tools/call-stream" => (
                "tools/call",
                json!({
                    "name": tool.as_str(),
                    "arguments": { "text": text.as_str() },
                    "_meta": { "progressToken": "xd-progress" },
                }),
                Some(tool.clone()),
            ),
            "resources/read" => (
                "resources/read",
                json!({ "uri": uri.as_str() }),
                Some(uri.clone()),
            ),
            "prompts/get" => (
                "prompts/get",
                json!({ "name": prompt.as_str(), "arguments": {} }),
                Some(prompt.clone()),
            ),
            other => return vec![format!("check 1 (bad case): no operation `{other}`")],
        };
        // The operation's own unit is the one checks 4 and 5 read: a session caller's
        // `initialize` and `notifications/initialized` (and a 2024-11-05 caller's held stream) are
        // units of the same key, sealed before it and listed first (oldest first), so the key's
        // first record was `initialize`'s, billed nothing, for every caller but the stateless one.
        // Every one of them arrived by `opened_ms`; the operation is sent a pause later, so its
        // arrival is after it even on a node clock that lags by a coarse tick.
        let opened_ms = epoch_ms();
        std::thread::sleep(Duration::from_millis(20));
        let id = caller.next;
        let heard = match caller.send(method, params, name.as_deref()) {
            Ok(heard) => heard,
            Err(why) => {
                self.diag_call(row, member, None, &why.to_string());
                self.caller_sent_valid(&caller, &mut faults);
                faults.push(format!("check 3: the caller read no answer: {why}"));
                return faults;
            }
        };
        self.caller_sent_valid(&caller, &mut faults);
        let received: Vec<Seen> = member.seen().into_iter().skip(before).collect();
        self.member_received_valid(member, &received, &key.token, &mut faults);
        let Some(answer) = heard.answer(id).cloned() else {
            self.diag_call(row, member, Some(&heard), "no answer");
            faults.push(format!("check 3: no answer to {method}: {}", heard.line()));
            return faults;
        };
        self.answer_valid(&caller, method, &answer, &mut faults);
        if let Some(error) = answer.get("error") {
            faults.push(format!(
                "check 4: {method} was answered HTTP {} error {} {}",
                heard.status, error["code"], error["message"]
            ));
        }
        let result = &answer["result"];
        let calls: Vec<Value> = received
            .iter()
            .filter_map(Seen::message)
            .filter(|m| m["method"].as_str() == Some("tools/call"))
            .collect();
        match row.op.as_str() {
            "tools/list" => {
                let listed = result["tools"].as_array().is_some_and(|tools| {
                    tools
                        .iter()
                        .any(|t| t["name"].as_str() == Some(tool.as_str()))
                });
                if answer.get("error").is_none() && !listed {
                    faults.push(format!(
                        "check 4: tools/list does not list {tool}: {result}"
                    ));
                }
            }
            "tools/call" | "tools/call-stream" => {
                if answer.get("error").is_none() {
                    let echoed = json::pointer(result, "/content/0/text").and_then(|t| t.as_str());
                    if echoed != Some(text.as_str()) || result["isError"].as_bool() == Some(true) {
                        faults.push(format!(
                            "check 4: tools/call answered {result}, not the member's echo of `{text}`"
                        ));
                    }
                }
                let carried = calls.iter().any(|m| {
                    json::pointer(m, "/params/name").and_then(|v| v.as_str()) == Some(TOOL)
                        && json::pointer(m, "/params/arguments/text").and_then(|v| v.as_str())
                            == Some(text.as_str())
                });
                if !carried {
                    // Each request as it reached the member (method and target, and the JSON-RPC
                    // method its body names): where the plane's exchanges landed on the far end.
                    let reached: Vec<String> = received
                        .iter()
                        .map(|seen| {
                            let named = seen
                                .message()
                                .and_then(|m| m["method"].as_str().map(str::to_owned))
                                .unwrap_or_default();
                            format!("{} {} {named}", seen.method, seen.target)
                        })
                        .collect();
                    faults.push(format!(
                        "check 2: the member {} received no tools/call of {TOOL} carrying `{text}` ({} request(s) reached it: {reached:?})",
                        member.server,
                        received.len()
                    ));
                }
                if row.op == "tools/call-stream" {
                    let progress: Vec<&Value> = heard
                        .messages
                        .iter()
                        .filter(|m| {
                            m["method"].as_str() == Some("notifications/progress")
                                && m["params"]["progressToken"].as_str() == Some("xd-progress")
                        })
                        .collect();
                    if progress.is_empty() {
                        faults.push(format!(
                            "check 4: the member's notifications/progress never reached the {} caller (its progress token xd-progress), and no documented drop names it",
                            row.caller
                        ));
                    }
                    for event in progress {
                        if let Err(why) =
                            self.schemas
                                .check(&caller.speaks(), "ProgressNotification", event)
                        {
                            faults.push(format!("check 3: the caller's progress event: {why}"));
                        }
                    }
                }
            }
            "resources/read" => {
                let read = json::pointer(result, "/contents/0/text").and_then(|t| t.as_str());
                if answer.get("error").is_none() && read != Some(RESOURCE_TEXT) {
                    faults.push(format!("check 4: resources/read answered {result}"));
                }
            }
            "prompts/get" => {
                let said =
                    json::pointer(result, "/messages/0/content/text").and_then(|t| t.as_str());
                if answer.get("error").is_none() && said != Some(PROMPT_TEXT) {
                    faults.push(format!("check 4: prompts/get answered {result}"));
                }
            }
            _ => {}
        }
        // Check 5: the bill.
        let served_call = method == "tools/call" && answer.get("error").is_none();
        let records = self.records(
            &key,
            opened_ms,
            if served_call {
                WAIT
            } else {
                Duration::from_secs(2)
            },
        );
        if served_call && records.is_empty() {
            faults.push("check 5: the served call sealed no unit record".to_owned());
        }
        // Check 4, exactness: the table declares no dropped fact for an MCP pair, so a served call
        // leaves no AUDIT_DEGRADED row for its unit.
        if answer.get("error").is_none() {
            let unit = records.first().and_then(|r| r["unit"].as_str());
            // Read once the unit's sealed record was readable: its whole set of rows.
            match super::xdialect::degraded_rows(&self.node, unit) {
                Ok(rows) => {
                    for row in rows {
                        faults.push(format!(
                            "check 4: the served cell declares no dropped fact but its unit carries the AUDIT_DEGRADED row `{}`",
                            row["action"].as_str().unwrap_or("?")
                        ));
                    }
                }
                Err(why) => faults.push(format!(
                    "check 4: the unit's AUDIT_DEGRADED rows could not be read: {why}"
                )),
            }
        }
        if let Some(record) = records.first().filter(|_| answer.get("error").is_none()) {
            let group = if method == "tools/call" {
                "tools/call"
            } else {
                row.op.as_str()
            };
            self.bills.lock().expect("the bills").push((
                group.to_owned(),
                row.label(),
                member.form_name.clone(),
                super::xdialect::classes(record),
            ));
        }
        faults
    }

    /// A stateless-only method asked by a session (or 2024-11-05) caller: `-32601`, nothing dialled.
    fn stateless_only(&self, row: &Row) -> Vec<String> {
        let Some((_, method)) = STATELESS_ONLY.iter().find(|(op, _)| *op == row.op) else {
            return vec![format!(
                "check 1 (bad case): no stateless-only method `{}`",
                row.op
            )];
        };
        let mut faults = Vec::new();
        let key = self.mint();
        let before = self.counts();
        let mut caller = match Caller::open(self.node.data, &row.caller, &key.token) {
            Ok(caller) => caller,
            Err(why) => {
                return vec![format!(
                    "check 3: the {} caller could not open: {why}",
                    row.caller
                )]
            }
        };
        let params = if *method == "tasks/get" {
            json!({ "taskId": "xd-task" })
        } else {
            json!({})
        };
        let id = caller.next;
        let heard = caller.send(method, params, None);
        self.caller_sent_valid(&caller, &mut faults);
        let heard = match heard {
            Ok(heard) => heard,
            Err(why) => {
                faults.push(format!("check 3: the caller read no answer: {why}"));
                return faults;
            }
        };
        match heard.answer(id) {
            Some(answer) if answer["error"]["code"].as_i64() == Some(-32601) => {
                self.answer_valid(&caller, method, answer, &mut faults)
            }
            Some(answer) => faults.push(format!(
                "check 4: {method} from a {} caller was answered {answer}, not the documented -32601",
                row.caller
            )),
            None => faults.push(format!("check 3: no answer to {method}: {}", heard.line())),
        }
        let dialled = self.dialled_since(&before);
        if !dialled.is_empty() {
            faults.push(format!(
                "check 4: a refused method dialled {}",
                dialled.join(", ")
            ));
        }
        faults
    }

    /// A 2025-03-26 caller's `initialize`: answered the latest session revision.
    fn unimplemented_caller(&self, row: &Row) -> Vec<String> {
        let mut faults = Vec::new();
        let key = self.mint();
        let caller = match Caller::open(self.node.data, &row.caller, &key.token) {
            Ok(caller) => caller,
            Err(why) => {
                return vec![format!(
                    "check 3: the {} caller could not open: {why}",
                    row.caller
                )]
            }
        };
        match caller.negotiated.as_deref() {
            Some(SESSION_LATEST) => {}
            other => faults.push(format!(
                "check 4: a {UNIMPLEMENTED} caller was offered {other:?}, not {SESSION_LATEST}"
            )),
        }
        if let Some(answer) = caller
            .initialized
            .as_ref()
            .and_then(|heard| heard.answer(1))
        {
            self.answer_valid(&caller, "initialize", answer, &mut faults);
        }
        faults
    }

    /// A call that the member's answer leaves unserved: the caller gets an error, nothing is served
    /// on the member's behalf, and `quiet` holds of what the member and the other origin received.
    fn left_unserved(
        &self,
        row: &Row,
        caller_revision: &str,
        member: &Member,
        quiet: impl Fn(&[Seen], usize) -> Vec<String>,
    ) -> Vec<String> {
        let mut faults = Vec::new();
        let key = self.mint();
        let before = member.seen().len();
        let elsewhere_before = member
            .elsewhere
            .as_ref()
            .map_or(0, |(_, got)| got.lock().expect("the other origin").len());
        let mut caller = match Caller::open(self.node.data, caller_revision, &key.token) {
            Ok(caller) => caller,
            Err(why) => {
                return vec![format!(
                    "check 3: the {caller_revision} caller could not open: {why}"
                )]
            }
        };
        let tool = published(&member.server, TOOL);
        let id = caller.next;
        let heard = caller.send(
            "tools/call",
            json!({ "name": tool.as_str(), "arguments": { "text": "xdunserved" } }),
            Some(&tool),
        );
        self.caller_sent_valid(&caller, &mut faults);
        let received: Vec<Seen> = member.seen().into_iter().skip(before).collect();
        let elsewhere = member
            .elsewhere
            .as_ref()
            .map_or(0, |(_, got)| got.lock().expect("the other origin").len())
            - elsewhere_before;
        faults.extend(quiet(&received, elsewhere));
        match heard {
            Ok(heard) => match heard.answer(id) {
                Some(answer) => {
                    self.answer_valid(&caller, "tools/call", answer, &mut faults);
                    let unserved = answer.get("error").is_some()
                        || answer["result"]["isError"].as_bool() == Some(true);
                    if !unserved {
                        faults.push(format!("check 4: {} was served: {answer}", row.label()));
                    }
                }
                None => faults.push(format!(
                    "check 3: no answer to tools/call: {}",
                    heard.line()
                )),
            },
            Err(why) => faults.push(format!("check 3: the caller read no answer: {why}")),
        }
        faults
    }

    /// One row, whatever it is.
    fn row(&self, row: &Row) -> Vec<String> {
        match row.upstream.as_str() {
            "refused:stateless-only" => self.stateless_only(row),
            "refused:unimplemented-caller" => self.unimplemented_caller(row),
            "refused:member-unimplemented-revision" => {
                let Some(member) = self.member(&row.upstream) else {
                    return vec!["check 1 (bad case): no fixture for the row".to_owned()];
                };
                self.left_unserved(row, &row.caller, member, |received, _| {
                    let messages: Vec<Value> = received.iter().filter_map(Seen::message).collect();
                    let mut faults = Vec::new();
                    if !messages.iter().any(|m| m["method"].as_str() == Some("initialize")) {
                        faults.push(format!(
                            "check 2: the call never reached the member to be countered {UNIMPLEMENTED} ({} request(s))",
                            received.len()
                        ));
                    }
                    let after: Vec<&Seen> = received
                        .iter()
                        .filter(|s| s.header("mcp-session-id").is_some())
                        .collect();
                    if !after.is_empty() {
                        faults.push(format!(
                            "check 4: after a {UNIMPLEMENTED} counter the plane went on in that session ({} request(s))",
                            after.len()
                        ));
                    }
                    faults
                })
            }
            "refused:cross-origin-endpoint" => {
                let Some(member) = self.member(&row.upstream) else {
                    return vec!["check 1 (bad case): no fixture for the row".to_owned()];
                };
                self.left_unserved(row, &row.caller, member, |received, elsewhere| {
                    let mut faults = Vec::new();
                    if !received.iter().any(|s| s.method == "GET") {
                        faults.push(format!(
                            "check 2: the call never opened the member's event stream ({} request(s))",
                            received.len()
                        ));
                    }
                    if elsewhere > 0 {
                        faults.push(format!(
                            "check 4: the address on another origin was POSTed {elsewhere} time(s)"
                        ));
                    }
                    faults
                })
            }
            form => match self.member(form) {
                Some(member) => self.served(row, member),
                None => vec![format!(
                    "check 1 (bad case): the harness has no member `{form}`"
                )],
            },
        }
    }

    /// Red-first d: two callers of different revisions to one session member never share the
    /// session the ladder keeps.
    fn sessions_not_shared(&self) -> Vec<String> {
        let Some(member) = self.member("member-counters-2025-11-25") else {
            return vec!["no member-counters-2025-11-25".to_owned()];
        };
        let before = member.seen().len();
        let mut faults = Vec::new();
        for (revision, text) in [
            (SESSION_LATEST, "xdshareone"),
            (SESSION_EARLIER, "xdsharetwo"),
        ] {
            let key = self.mint();
            let tool = published(&member.server, TOOL);
            match Caller::open(self.node.data, revision, &key.token).and_then(|mut caller| {
                caller.send(
                    "tools/call",
                    json!({ "name": tool.as_str(), "arguments": { "text": text } }),
                    Some(&tool),
                )
            }) {
                Ok(heard) if heard.answer(2).is_some_and(|a| a.get("error").is_none()) => {}
                Ok(heard) => faults.push(format!("the {revision} caller's call: {}", heard.line())),
                Err(why) => faults.push(format!("the {revision} caller: {why}")),
            }
        }
        let calls: Vec<(String, Option<String>)> = member
            .seen()
            .into_iter()
            .skip(before)
            .filter_map(|s| {
                let m = s.message()?;
                (m["method"].as_str() == Some("tools/call")).then(|| {
                    (
                        json::pointer(&m, "/params/arguments/text")
                            .and_then(|t| t.as_str())
                            .unwrap_or_default()
                            .to_owned(),
                        s.header("mcp-session-id").map(str::to_owned),
                    )
                })
            })
            .collect();
        let session_of = |text: &str| {
            calls
                .iter()
                .find(|(t, s)| t == text && s.is_some())
                .and_then(|(_, s)| s.clone())
        };
        match (session_of("xdshareone"), session_of("xdsharetwo")) {
            (Some(one), Some(two)) if one == two => {
                faults.push(format!("both callers' calls went out in the one session {one}"))
            }
            (Some(_), Some(_)) => {}
            (one, two) => faults.push(format!(
                "the calls did not both reach the member in a session (first {one:?}, second {two:?})"
            )),
        }
        faults
    }

    /// Red-first c: every `initialize` the member countering 2025-06-18 received, lowered.
    fn initialize_lowered(&self) -> Vec<String> {
        let Some(member) = self.member("member-counters-2025-06-18") else {
            return vec!["no member-counters-2025-06-18".to_owned()];
        };
        let opens: Vec<Value> = member
            .seen()
            .iter()
            .filter_map(Seen::message)
            .filter(|m| m["method"].as_str() == Some("initialize"))
            .collect();
        if opens.is_empty() {
            return vec!["no initialize ever reached the member countering 2025-06-18".to_owned()];
        }
        let mut faults = Vec::new();
        for open in &opens {
            if let Err(why) = self
                .schemas
                .check(SESSION_EARLIER, "InitializeRequest", open)
            {
                faults.push(why);
            }
            let later = self
                .schemas
                .later_members(SESSION_EARLIER, "InitializeRequest", open);
            if !later.is_empty() {
                faults.push(format!("it carries {}", later.join(", ")));
            }
        }
        faults
    }

    /// Red-first e (check 5 across the pairs): every non-byte class identical for every pair of an
    /// operation, whole and stream; the bytes stated per form. The cells whose bill differs.
    fn billing(&self) -> (Vec<String>, BTreeMap<String, String>) {
        let bills = self.bills.lock().expect("the bills").clone();
        let mut faults = Vec::new();
        let mut differs = BTreeMap::new();
        let groups: BTreeSet<&String> = bills.iter().map(|(g, _, _, _)| g).collect();
        let billed_calls = bills
            .iter()
            .filter(|(g, _, _, classes)| g == "tools/call" && classes.contains_key("tool_calls"))
            .count();
        if billed_calls == 0 {
            faults.push(
                "no served tools/call was billed `tool_calls`: nothing to hold identical"
                    .to_owned(),
            );
        }
        for group in groups {
            let of: Vec<&Bill> = bills.iter().filter(|(g, _, _, _)| g == group).collect();
            let units = |b: &Bill| -> BTreeMap<String, String> {
                b.3.iter()
                    .filter(|(class, _)| !class.contains("bytes"))
                    .map(|(c, n)| (c.clone(), n.clone()))
                    .collect()
            };
            let mut tally: BTreeMap<BTreeMap<String, String>, usize> = BTreeMap::new();
            for bill in of.iter().copied() {
                *tally.entry(units(bill)).or_default() += 1;
            }
            let Some((reference, _)) = tally.iter().max_by_key(|(_, n)| **n) else {
                continue;
            };
            for bill in of.iter().copied() {
                if units(bill) != *reference {
                    let why = format!(
                        "{group} billed {:?}, every other pair {reference:?}",
                        units(bill)
                    );
                    faults.push(format!("{}: {why}", bill.1));
                    differs.insert(bill.1.clone(), why);
                }
            }
            let bytes: BTreeMap<&String, BTreeSet<String>> =
                of.iter().fold(BTreeMap::new(), |mut by, b| {
                    by.entry(&b.2).or_default().insert(
                        b.3.iter()
                            .filter(|(c, _)| c.contains("bytes"))
                            .map(|(c, n)| format!("{c}={n}"))
                            .collect::<Vec<_>>()
                            .join(" "),
                    );
                    by
                });
            println!("XDIALECT mcp billing {group}: units {reference:?}; bytes by form {bytes:?}");
        }
        (faults, differs)
    }
}

/// A panic inside one cell's run, as that cell's fault.
fn guarded(run: impl FnOnce() -> Vec<String>) -> Vec<String> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
        Ok(faults) => faults,
        Err(payload) => {
            let why = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_else(|| "a panic".to_owned());
            vec![format!("the cell's run panicked: {why}")]
        }
    }
}

fn line(label: &str, faults: &[String]) -> String {
    if faults.is_empty() {
        format!("XDIALECT mcp {label} PASS")
    } else {
        format!("XDIALECT mcp {label} FAIL {}", faults.join(" | "))
    }
}

/// THE RUN of the MCP plane's table: every cell, one line each, then the red-first cases a to e
/// and the counts.
pub fn run() {
    let dir = table_dir();
    assert!(
        dir.join("cells.tsv").is_file(),
        "no translation table at the pinned revision: busbar-plane-tools holds no {}",
        dir.join("cells.tsv").display()
    );
    let rows: Vec<Row> = tsv(&read(&dir.join("cells.tsv")))
        .into_iter()
        .map(|r| Row {
            caller: r.first().cloned().unwrap_or_default(),
            upstream: r.get(1).cloned().unwrap_or_default(),
            op: r.get(2).cloned().unwrap_or_default(),
        })
        .collect();
    // The table's forms are the harness's: shapes.tsv and deploy.yaml name exactly its five.
    let forms: BTreeSet<String> = tsv(&read(&dir.join("shapes.tsv")))
        .into_iter()
        .filter_map(|r| r.first().cloned())
        .collect();
    let mine: BTreeSet<String> = FIXTURES[..SERVED_FORMS]
        .iter()
        .map(|(form, _, _, _)| (*form).to_owned())
        .collect();
    assert_eq!(
        forms, mine,
        "XDIALECT mcp: shapes.tsv's forms are not the harness's"
    );
    for row in rows.iter().filter(|r| mine.contains(&r.upstream)) {
        assert!(
            OPERATIONS.contains(&row.op.as_str()),
            "XDIALECT mcp: {} names no operation of the five",
            row.label()
        );
    }
    let deploy = read(&dir.join("deploy.yaml"));
    for form in &mine {
        assert!(
            deploy.contains(&format!("form: {form}")),
            "XDIALECT mcp: deploy.yaml names no member {form}"
        );
    }
    for (form, revision) in tsv(&read(&dir.join("shapes.tsv")))
        .into_iter()
        .filter_map(|r| Some((r.first()?.clone(), r.get(1)?.clone())))
    {
        let speaks = FIXTURES
            .iter()
            .find(|(f, _, _, _)| *f == form)
            .map(|(_, _, _, s)| *s);
        assert_eq!(
            speaks,
            Some(revision.as_str()),
            "XDIALECT mcp: shapes.tsv says {form} speaks {revision}"
        );
    }
    let vendor_spec = dir
        .parent()
        .map(Path::to_path_buf)
        .expect("the table sits in vendor_spec/");
    // One key per row, and one for each of the two revisions `sessions_not_shared` opens.
    let matrix = Matrix::boot(Schemas::load(&vendor_spec), rows.len() + 2);

    let mut results: Vec<(Row, Vec<String>)> = Vec::new();
    for row in &rows {
        let faults = guarded(|| matrix.row(row));
        println!("{}", line(&row.label(), &faults));
        results.push((row.clone(), faults));
    }
    let (billing, differs) = matrix.billing();
    for (row, faults) in &mut results {
        if let Some(why) = differs.get(&row.label()) {
            let fault = format!("check 5: {why}");
            println!("XDIALECT mcp {} FAIL {fault}", row.label());
            faults.push(fault);
        }
    }

    let verdict = |label: &str| {
        results
            .iter()
            .find(|(row, _)| row.label() == label)
            .map(|(_, faults)| faults.clone())
            .unwrap_or_else(|| vec![format!("the table has no row {label}")])
    };
    let rows_of = |caller: &str, upstream: &str| -> Vec<String> {
        results
            .iter()
            .filter(|(row, _)| row.caller == caller && row.upstream == upstream)
            .flat_map(|(row, faults)| faults.iter().map(move |f| format!("{} {f}", row.op)))
            .collect()
    };
    let red_first = [
        (
            "a",
            verdict("2025-11-25->member-2026-07-28 tools/call-stream"),
        ),
        ("b1", rows_of(SESSION_EARLIER, "member-2024-11-05-sse")),
        ("b2", rows_of(LEGACY, "stdio-child")),
        ("c", guarded(|| matrix.initialize_lowered())),
        ("d", guarded(|| matrix.sessions_not_shared())),
        ("e", billing),
    ];
    for (case, faults) in &red_first {
        println!("{}", line(&format!("red-first {case}"), faults));
    }
    let failed = results
        .iter()
        .filter(|(_, faults)| !faults.is_empty())
        .count();
    let red = red_first
        .iter()
        .filter(|(_, faults)| !faults.is_empty())
        .count();
    println!(
        "XDIALECT mcp key mints: {} over {} minting principal(s); {} mint(s) waited out the budget",
        matrix.keys.load(Ordering::Relaxed),
        matrix.minters.len(),
        matrix.waits.load(Ordering::Relaxed)
    );
    println!(
        "XDIALECT mcp {} passed, {failed} failed, {} ran of {} rows; red-first {} of {} red; {} documents verified",
        results.len() - failed,
        results.len(),
        rows.len(),
        red,
        red_first.len(),
        matrix.schemas.docs.len()
    );
    assert_eq!(results.len(), rows.len(), "XDIALECT mcp: cells ran of rows");
    assert!(
        failed == 0 && red == 0,
        "XDIALECT mcp: {failed} cell(s) and {red} red-first case(s) failed (the XDIALECT lines above say why)"
    );
}
