// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE LIVE AUDIT AND RECORDS STREAMS (owner rule 41, card ADMIN-LIVE-STREAMS), through the real
//! binary: `GET /api/v1/admin/audit/stream` and `GET /api/v1/admin/records/stream` are
//! `text/event-stream` answers the admin document lists (PS-4 case 5); each serves exactly what its
//! read serves, in order, and a reader that reconnects with `Last-Event-ID` misses nothing and
//! repeats nothing; each is admitted by exactly the credentials its read admits (401 with no
//! credential, 403 for a principal its read refuses), never more.
//!
//! The slow-reader bound (at most one page queued, then `close` with `slow_reader`) is held by the
//! records tests of `crates/busbar` (`root::units_admin::records_tests::live_stream`), where the
//! clock can be stepped past the stall without waiting it out.
//!
//! Every fact asserted here crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::e2e_support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use busbar_contract::json::{json, Value};
use e2e_support::{bearer, send, Deployment, Key, Node, Reply, ADMIN_TOKEN, WAIT};

const AUDIT: &str = "/api/v1/admin/audit";
const RECORDS: &str = "/api/v1/admin/records";
const AUDIT_STREAM: &str = "/api/v1/admin/audit/stream";
const RECORDS_STREAM: &str = "/api/v1/admin/records/stream";

/// One server-sent event: its `id`, its name and its data.
#[derive(Debug, Clone)]
struct Event {
    id: Option<String>,
    name: String,
    data: Value,
}

/// An open stream: the connection, and what has arrived but is not yet an event.
struct Stream {
    conn: TcpStream,
    /// Bytes of the chunked body not yet decoded.
    wire: Vec<u8>,
    /// Decoded body text not yet split into events.
    text: String,
    chunked: bool,
}

/// What opening a stream was answered: a refusal (the whole answer), or the open stream.
enum Opened {
    Refused(Reply),
    Streaming(Stream),
}

impl Opened {
    fn status(&self) -> u16 {
        match self {
            Opened::Refused(reply) => reply.status,
            Opened::Streaming(_) => 200,
        }
    }

    fn streaming(self, what: &str) -> Stream {
        match self {
            Opened::Streaming(stream) => stream,
            Opened::Refused(reply) => panic!(
                "{what}: the stream was refused {}: {}",
                reply.status,
                reply.text()
            ),
        }
    }
}

/// Open `path` as an event stream on the admin listener, with this credential and this
/// `Last-Event-ID`.
fn open(node: &Node, path: &str, token: Option<&str>, last_event_id: Option<&str>) -> Opened {
    let port = node.admin;
    let mut conn = TcpStream::connect(("127.0.0.1", port)).expect("connect to the admin listener");
    conn.set_read_timeout(Some(Duration::from_millis(200)))
        .expect("a read timeout");
    let mut head = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nAccept: text/event-stream\r\n"
    );
    if let Some(token) = token {
        head.push_str(&format!("Authorization: {}\r\n", bearer(token)));
    }
    if let Some(id) = last_event_id {
        head.push_str(&format!("Last-Event-ID: {id}\r\n"));
    }
    head.push_str("\r\n");
    conn.write_all(head.as_bytes()).expect("send the head");
    let deadline = Instant::now() + WAIT;
    let mut raw = Vec::new();
    let end_of_head = loop {
        if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        assert!(Instant::now() < deadline, "{path}: no answer head arrived");
        let mut buf = [0u8; 8192];
        match conn.read(&mut buf) {
            Ok(0) => break raw.len(),
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(e) if is_timeout(&e) => {}
            Err(e) => panic!("{path}: reading the head failed: {e}"),
        }
    };
    let head_text = String::from_utf8_lossy(&raw[..end_of_head]).to_ascii_lowercase();
    let status: u16 = head_text
        .split_whitespace()
        .nth(1)
        .and_then(|status| status.parse().ok())
        .unwrap_or_else(|| panic!("{path}: no status line in {head_text:?}"));
    if status != 200 {
        // A refusal is a whole answer: read it to the end.
        conn.set_read_timeout(Some(Duration::from_secs(30)))
            .expect("a read timeout");
        let _ = conn.read_to_end(&mut raw);
        return Opened::Refused(Reply::parse(&raw));
    }
    assert!(
        head_text.contains("content-type: text/event-stream"),
        "{path}: a stream is answered as an event stream: {head_text}"
    );
    Opened::Streaming(Stream {
        conn,
        wire: raw[end_of_head..].to_vec(),
        text: String::new(),
        chunked: head_text.contains("transfer-encoding: chunked"),
    })
}

fn is_timeout(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

impl Stream {
    /// Decode what has arrived of the body into `text`.
    fn decode(&mut self) {
        if !self.chunked {
            self.text
                .push_str(&String::from_utf8_lossy(&std::mem::take(&mut self.wire)));
            return;
        }
        loop {
            let Some(line) = self.wire.windows(2).position(|w| w == b"\r\n") else {
                return;
            };
            let size = String::from_utf8_lossy(&self.wire[..line]);
            let size = size.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size, 16).expect("a chunk size is hex");
            if self.wire.len() < line + 2 + size + 2 {
                return;
            }
            let data = self.wire[line + 2..line + 2 + size].to_vec();
            self.wire.drain(..line + 2 + size + 2);
            self.text.push_str(&String::from_utf8_lossy(&data));
            if size == 0 {
                return;
            }
        }
    }

    /// The next event (comment blocks skipped), waiting at most [`WAIT`] for it.
    fn next(&mut self, what: &str) -> Event {
        let deadline = Instant::now() + WAIT;
        loop {
            self.decode();
            while let Some(end) = self.text.find("\n\n") {
                let block: String = self.text.drain(..end + 2).collect();
                let (mut id, mut name, mut data) = (None, None, None);
                for line in block.lines() {
                    if let Some(value) = line.strip_prefix("id: ") {
                        id = Some(value.to_owned());
                    } else if let Some(value) = line.strip_prefix("event: ") {
                        name = Some(value.to_owned());
                    } else if let Some(value) = line.strip_prefix("data: ") {
                        data = Some(
                            busbar_contract::json::parse_value(value.as_bytes())
                                .unwrap_or_else(|_| panic!("{what}: data is JSON: {value}")),
                        );
                    }
                }
                if let (Some(name), Some(data)) = (name, data) {
                    return Event { id, name, data };
                }
            }
            assert!(
                Instant::now() < deadline,
                "{what}: no event arrived within {WAIT:?}; pending: {:?}",
                self.text
            );
            let mut buf = [0u8; 16384];
            match self.conn.read(&mut buf) {
                Ok(0) => panic!("{what}: the stream ended; pending: {:?}", self.text),
                Ok(n) => self.wire.extend_from_slice(&buf[..n]),
                Err(e) if is_timeout(&e) => {}
                Err(e) => panic!("{what}: reading the stream failed: {e}"),
            }
        }
    }

    /// The next `count` events named `name`; any other event before them fails the test.
    fn take(&mut self, name: &str, count: usize, what: &str) -> Vec<Event> {
        (0..count)
            .map(|_| {
                let event = self.next(what);
                assert_eq!(event.name, name, "{what}: an unexpected event {event:?}");
                event
            })
            .collect()
    }
}

fn admin_json(node: &Node, path: &str) -> Value {
    let reply = node.operator("GET", path, None);
    assert_eq!(reply.status, 200, "GET {path}: {}", reply.text());
    reply.json()
}

fn items(page: &Value) -> Vec<Value> {
    page["items"]
        .as_array()
        .unwrap_or_else(|| panic!("a page has items: {page}"))
        .iter()
        .cloned()
        .collect()
}

fn seq(value: &Value) -> u64 {
    match value["seq"].as_u64() {
        Some(seq) => seq,
        None => value["seq"]
            .as_str()
            .and_then(|seq| seq.parse().ok())
            .unwrap_or_else(|| panic!("a row states its seq: {value}")),
    }
}

/// Seal a few admin units (each mint is one), so both chains have rows to stream.
fn mint_keys(node: &Node, names: &[&str]) -> Vec<Key> {
    names
        .iter()
        .map(|name| node.mint(&json!({ "name": *name })))
        .collect()
}

/// PS-4 case 5: the admin document lists the audit and the records event streams the relay
/// pulls.
#[test]
fn case5_openapi_lists_the_audit_and_records_event_streams() {
    let node = Deployment::new("live-openapi").boot();
    let document = admin_json(&node, "/api/v1/admin/openapi.json");
    let paths = document["paths"]
        .as_object()
        .unwrap_or_else(|| panic!("the admin document lists its paths: {document}"));
    let streams = |base: &str| -> Vec<String> {
        paths
            .iter()
            .filter(|(path, _)| *path == base || path.starts_with(&format!("{base}/")))
            .filter(|(_, item)| {
                item["get"]["responses"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .any(|(_, answer)| answer["content"].get("text/event-stream").is_some())
            })
            .map(|(path, _)| path.to_string())
            .collect()
    };
    let audit = streams(AUDIT);
    let records = streams(RECORDS);
    assert!(
        !audit.is_empty() && !records.is_empty(),
        "the relay pulls the engine's `/audit` and `/records` event streams, yet the admin \
         document lists audit streams {audit:?} and records streams {records:?}"
    );
    assert_eq!(audit, vec![AUDIT_STREAM.to_owned()]);
    assert_eq!(records, vec![RECORDS_STREAM.to_owned()]);
}

/// The records stream serves exactly what `GET /records` serves, in chain order, each event's id
/// the cursor after its record; a reader that reconnects with the id of an earlier event gets the
/// very next record and every one sealed while it was away, with no gap and no repeat.
#[test]
fn the_records_stream_serves_the_records_read_and_resumes_from_last_event_id_missing_nothing() {
    let node = Deployment::new("live-records").boot();
    mint_keys(&node, &["r1", "r2", "r3"]);
    let page = admin_json(&node, &format!("{RECORDS}?limit=1000"));
    let read = items(&page);
    assert!(read.len() >= 3, "the mints sealed records: {page}");

    let mut stream = open(&node, RECORDS_STREAM, Some(ADMIN_TOKEN), None).streaming("records");
    let served = stream.take("record", read.len(), "the records stream");
    for (event, record) in served.iter().zip(&read) {
        assert_eq!(
            seq(&event.data),
            seq(record),
            "the stream serves the read's records in order"
        );
        assert_eq!(
            event.data["hash"], record["hash"],
            "the same sealed record: {event:?} vs {record}"
        );
    }
    assert_eq!(
        served.last().and_then(|event| event.id.as_deref()),
        page["next_cursor"].as_str(),
        "the last event's id is the cursor `GET /records` resumes from"
    );
    drop(stream);

    // Away: more units are sealed.
    mint_keys(&node, &["r4", "r5"]);
    let away = items(&admin_json(&node, &format!("{RECORDS}?limit=1000")));
    let newest = away.last().map(seq).expect("the chain holds records");
    let resume_after = &served[1];
    let mut stream = open(
        &node,
        RECORDS_STREAM,
        Some(ADMIN_TOKEN),
        resume_after.id.as_deref(),
    )
    .streaming("resumed records");
    let mut resumed: Vec<Event> = Vec::new();
    let mut expected = seq(&resume_after.data) + 1;
    while expected <= newest {
        let event = stream.next("the resumed records stream");
        assert_eq!(event.name, "record", "an unexpected event {event:?}");
        assert_eq!(
            seq(&event.data),
            expected,
            "the resumed stream misses nothing and repeats nothing: {resumed:?}"
        );
        expected += 1;
        resumed.push(event);
    }
    assert!(
        resumed.len() >= read.len() - 2 + 2,
        "the reconnect served the rest of the first read and the two sealed while away"
    );
    let now = items(&admin_json(&node, &format!("{RECORDS}?limit=1000")));
    for event in &resumed {
        let sealed = now
            .iter()
            .find(|record| seq(record) == seq(&event.data))
            .unwrap_or_else(|| panic!("an event the read does not hold: {event:?}"));
        assert_eq!(event.data["hash"], sealed["hash"]);
    }
}

/// The audit stream serves exactly the rows `GET /audit` serves of this node's chain, ascending,
/// with the read's filters; a reader that reconnects with the id of an earlier event gets the
/// next row and every row appended while it was away.
#[test]
fn the_audit_stream_serves_the_audit_read_and_resumes_from_last_event_id_missing_nothing() {
    let node = Deployment::new("live-audit").boot();
    mint_keys(&node, &["a1", "a2", "a3"]);
    let rows = items(&admin_json(
        &node,
        &format!("{AUDIT}?order=asc&action=key&limit=1000"),
    ));
    assert_eq!(rows.len(), 3, "one key.create row per mint: {rows:?}");

    let filtered = format!("{AUDIT_STREAM}?action=key");
    let mut stream = open(&node, &filtered, Some(ADMIN_TOKEN), None).streaming("audit");
    let served = stream.take("audit", 3, "the audit stream");
    for (event, row) in served.iter().zip(&rows) {
        assert_eq!(
            seq(&event.data),
            seq(row),
            "the stream serves the read's rows in order"
        );
        assert_eq!(
            event.data["hash"], row["hash"],
            "the same row: {event:?} vs {row}"
        );
        assert_eq!(event.data["action"], "key.create");
        assert!(event.id.is_some(), "every row's event names its position");
    }
    drop(stream);

    mint_keys(&node, &["a4"]);
    let rows = items(&admin_json(
        &node,
        &format!("{AUDIT}?order=asc&action=key&limit=1000"),
    ));
    assert_eq!(rows.len(), 4, "{rows:?}");
    let mut stream = open(&node, &filtered, Some(ADMIN_TOKEN), served[0].id.as_deref())
        .streaming("resumed audit");
    let resumed = stream.take("audit", 3, "the resumed audit stream");
    let got: Vec<u64> = resumed.iter().map(|event| seq(&event.data)).collect();
    let want: Vec<u64> = rows[1..].iter().map(seq).collect();
    assert_eq!(
        got, want,
        "after the first row: the next two, then the one appended while away"
    );

    let refused = open(
        &node,
        AUDIT_STREAM,
        Some(ADMIN_TOKEN),
        Some("not-a-position"),
    );
    let Opened::Refused(reply) = refused else {
        panic!("a malformed Last-Event-ID is refused");
    };
    assert_eq!(reply.status, 400, "{}", reply.text());
}

/// Each stream is admitted by exactly the credentials its read admits: no credential and a wrong
/// one are refused 401 with the Bearer challenge, a principal granted only the other read is
/// refused 403, and every credential gets from the stream the status it gets from the read.
#[test]
fn each_stream_admits_exactly_the_credentials_its_read_admits() {
    let node = Deployment::new("live-auth")
        .admin_auth("[admin-tokens, keys]")
        .boot();
    let grant = |name: &str, verbs: &[&str]| {
        node.mint(&json!({ "name": name, "admin": { "scope": "read-only", "verbs": verbs } }))
            .token
    };
    let records_only = grant("records-reader", &["get_records"]);
    let audit_only = grant("audit-reader", &["get_audit"]);
    let unrelated = grant("info-reader", &["get_info"]);

    for (read, stream) in [(AUDIT, AUDIT_STREAM), (RECORDS, RECORDS_STREAM)] {
        let anonymous = open(&node, stream, None, None);
        let Opened::Refused(reply) = anonymous else {
            panic!("{stream} with no credential was served");
        };
        assert_eq!(
            reply.status,
            401,
            "{stream} with no credential: {}",
            reply.text()
        );
        assert_eq!(reply.header("www-authenticate"), Some("Bearer"));
        let read_reply = send(node.admin, "GET", read, &[], b"");
        assert_eq!(read_reply.status, 401, "{read} with no credential");

        let wrong = open(&node, stream, Some("not-a-credential"), None);
        assert_eq!(wrong.status(), 401, "{stream} with a wrong credential");

        for (who, token, expected) in [
            ("operator", ADMIN_TOKEN, 200),
            (
                "records-reader",
                records_only.as_str(),
                if stream == RECORDS_STREAM { 200 } else { 403 },
            ),
            (
                "audit-reader",
                audit_only.as_str(),
                if stream == AUDIT_STREAM { 200 } else { 403 },
            ),
            ("info-reader", unrelated.as_str(), 403),
        ] {
            let authorization = bearer(token);
            let read_status = send(
                node.admin,
                "GET",
                read,
                &[("Authorization", authorization.as_str())],
                b"",
            )
            .status;
            let opened = open(&node, stream, Some(token), None);
            let status = opened.status();
            assert_eq!(status, expected, "{who} on {stream}");
            assert_eq!(
                status, read_status,
                "{who}: the stream answers what its read {read} answers"
            );
            if let Opened::Refused(reply) = opened {
                assert_eq!(
                    reply.json()["error"]["code"].as_str(),
                    Some("forbidden"),
                    "{who} on {stream}: {}",
                    reply.text()
                );
            }
        }
    }
}

/// Designer 2A 15:10 B3 / row 3: the admin listener's own transport takes the longest cursor the
/// audit read mints. A cursor at `HEADER_CURSOR_MAX` (11.5 KiB: the `KEY_MAX` key in its `k2` wrapper)
/// in `X-Busbar-Cursor`, with the credential beside it, must reach the read over HTTP/1.1 and over
/// HTTP/2 (hyper's header list is 16 KiB by default, each field counted as name + value + 32). The
/// value is not a cursor this node minted, so the read's own answer is the proof the listener passed
/// it: a 400 `malformed_cursor` from the read, never a transport refusal (431, a reset, no answer).
const CURSOR_AT_CAP: usize = 11 * 1024 + 512;

fn cursor_at_cap() -> String {
    // Every byte is URL-safe base64 text, as a minted cursor's is.
    let mut value = String::from("k2.");
    while value.len() < CURSOR_AT_CAP {
        value.push('A');
    }
    value
}

fn assert_the_read_answered_malformed_cursor(over: &str, status: u16, body: &str) {
    assert_eq!(
        status, 400,
        "{over}: a cursor at the cap reaches the read (its own 400), not a transport refusal: {body}"
    );
    assert!(
        body.contains("malformed_cursor"),
        "{over}: the read's own refusal code: {body}"
    );
}

#[test]
fn a_cursor_at_the_cap_in_the_header_passes_the_admin_listener_over_http1() {
    let node = Deployment::new("cursor-h1").boot();
    let cursor = cursor_at_cap();
    let reply = send(
        node.admin,
        "GET",
        &format!("{AUDIT}?limit=1"),
        &[
            ("Authorization", &bearer(ADMIN_TOKEN)),
            ("X-Busbar-Cursor", &cursor),
        ],
        b"",
    );
    assert_the_read_answered_malformed_cursor("HTTP/1.1", reply.status, &reply.text());
}

#[test]
fn a_cursor_at_the_cap_in_the_header_passes_the_admin_listener_over_http2() {
    let node = Deployment::new("cursor-h2").boot();
    let cursor = cursor_at_cap();
    let port = node.admin;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let (status, body) = runtime.block_on(async move {
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect to the admin listener");
        let (sender, connection) = h2::client::handshake(tcp)
            .await
            .expect("an HTTP/2 handshake with the admin listener (prior knowledge)");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = http::Request::builder()
            .method("GET")
            .uri(format!("http://127.0.0.1:{port}{AUDIT}?limit=1"))
            .header("authorization", bearer(ADMIN_TOKEN))
            .header("x-busbar-cursor", cursor)
            .body(())
            .expect("a request");
        let mut sender = sender.ready().await.expect("the connection is ready");
        let (response, _) = sender
            .send_request(request, true)
            .expect("the cursor field fits the listener's advertised header list");
        let response = response.await.expect("an answer on the stream");
        let status = response.status().as_u16();
        let mut body = response.into_body();
        let mut text = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.expect("the body");
            let _ = body.flow_control().release_capacity(chunk.len());
            text.extend_from_slice(&chunk);
        }
        (status, String::from_utf8_lossy(&text).into_owned())
    });
    assert_the_read_answered_malformed_cursor("HTTP/2", status, &body);
}

/// A key PATCH reads an omitted member as "unchanged", so no member may state a default (a client
/// that fills `null` in would unbind the group and clear the expiry and the labels).
#[test]
fn fix1_openapi_key_patch_states_no_defaults() {
    let doc: serde_json::Value =
        serde_json::from_slice(include_bytes!("../openapi.json")).expect("the document is JSON");
    let members = &doc["components"]["schemas"]["UpdateKeyReq"]["properties"];
    for field in ["enabled", "expires_at", "group", "labels"] {
        assert!(members[field].is_object(), "`{field}` is documented");
        assert!(
            members[field].get("default").is_none(),
            "an omitted `{field}` leaves the key unchanged: {}",
            members[field]
        );
    }
    assert_eq!(members["enabled"]["type"], "boolean");
}

/// The descriptions and request schemas say what the engine serves and admits.
#[test]
fn fix1_openapi_schemas_and_texts_match_the_wire() {
    let doc: serde_json::Value =
        serde_json::from_slice(include_bytes!("../openapi.json")).expect("the document is JSON");
    let schemas = &doc["components"]["schemas"];
    let ops: Vec<&serde_json::Value> = doc["paths"]
        .as_object()
        .expect("paths")
        .values()
        .flat_map(|item| item.as_object().expect("a path item").values())
        .collect();
    let op = |id: &str| {
        ops.iter()
            .copied()
            .find(|op| op["operationId"] == id)
            .unwrap_or_else(|| panic!("no operation {id}"))
    };
    let says = |text: &serde_json::Value, what: &str| {
        text.as_str()
            .unwrap_or_else(|| panic!("a text that can say {what:?}"))
            .contains(what)
    };

    let marks = &doc["info"]["x-busbar-marks"]["money"];
    assert!(says(marks, "UnitRecord.spend_micros"), "{marks}");
    let hash = &schemas["AuditEntry"]["properties"]["hash"]["description"];
    assert!(says(hash, "`chain` is not covered by `hash`"), "{hash}");
    let usage = &schemas["GroupUsageView"]["description"];
    assert!(!says(usage, "CURRENT rate card"), "{usage}");

    for id in ["GetAuditStream", "GetRecordsStream"] {
        let resume = op(id)["parameters"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|param| param["name"] == "Last-Event-ID")
            .unwrap_or_else(|| panic!("{id} takes Last-Event-ID"));
        assert!(
            says(&resume["description"], "400 `malformed_cursor`"),
            "{id}: {resume}"
        );
    }

    let filter = op("GetKindsKindInstancesIdViewsView")["parameters"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|param| param["name"] == "filter")
        .expect("a view read takes `filter`");
    assert_eq!(filter["schema"]["type"], "array", "`filter` is repeatable");
    assert_eq!(filter["explode"], true, "`filter` is repeated, not joined");

    let group = &op("PostGroups")["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(group["additionalProperties"], false, "{group}");
    let settings =
        &op("PatchHooksNameSettings")["requestBody"]["content"]["application/json"]["schema"];
    assert!(
        settings.get("additionalProperties").is_none(),
        "a closed object with no members of its own admits no body: {settings}"
    );
    let branches = settings["oneOf"].as_array().expect("two request modes");
    assert_eq!(branches.len(), 2);
    for branch in branches {
        assert_eq!(branch["additionalProperties"], false, "{branch}");
    }

    let rotate = &op("PostKeysIdRotate")["responses"]["400"]["description"];
    assert!(!says(rotate, "expires_in"), "a rotate takes no expiry: {rotate}");
}

/// Every operation documents the refusals, the preconditions and the replay answers it serves.
#[test]
fn fix1_openapi_operations_document_their_refusals() {
    let doc: serde_json::Value =
        serde_json::from_slice(include_bytes!("../openapi.json")).expect("the document is JSON");
    let ops: Vec<&serde_json::Value> = doc["paths"]
        .as_object()
        .expect("paths")
        .values()
        .flat_map(|item| item.as_object().expect("a path item").values())
        .collect();
    // Each defect is collected, so one run names every operation that is wrong.
    let mut wrong: Vec<String> = Vec::new();
    let mut seen = 0;
    for op in ops {
        let Some(id) = op["operationId"].as_str() else {
            continue;
        };
        let answers = &op["responses"];
        let text = |status: &str| answers[status]["description"].as_str().unwrap_or("");
        let param = |name: &str| {
            op["parameters"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|param| param["name"] == name)
        };

        if answers["401"].is_object() && answers["403"].is_null() && id != "GetWhoami" {
            wrong.push(format!("{id}: no 403"));
        }
        if ["still in flight", "rate class is exhausted"]
            .iter()
            .any(|clause| text("403").contains(clause))
        {
            wrong.push(format!("{id}: the 403 states a 409 or a 429"));
        }
        let if_match = param("If-Match");
        let refuses = format!("{} {}", text("400"), text("409"));
        if if_match.is_none() && refuses.contains("stale `If-Match`") {
            wrong.push(format!("{id}: refuses an `If-Match` it does not declare"));
        }
        let conditional = if_match
            .and_then(|param| param["description"].as_str())
            .is_some_and(|text| text.contains("require_if_match"));
        if conditional && answers["428"].is_null() {
            wrong.push(format!("{id}: no 428"));
        }
        if param("Idempotency-Key").is_some_and(|param| param["schema"]["maxLength"] != 128) {
            wrong.push(format!("{id}: an unbounded Idempotency-Key"));
        }
        let replays = [
            "PutAdminAuth",
            "PostConfigApply",
            "PostConfigReload",
            "PostGroups",
            "PostHooks",
            "PutHooksNameAttachmentsTarget",
            "DeleteOverlaySection",
            "PostCommitUpgrade",
            "PostLedgerAmendRateHistory",
            "PostKeys",
            "PostKeysIdRotate",
            "PostTrustApprove",
            "PostTrustRevoke",
            "PostTermNameApprove",
        ];
        if replays.contains(&id) {
            seen += 1;
            if !text("409").contains("`idempotency_mismatch`")
                || !text("409").contains("`idempotency_in_flight`")
                || answers["409"]["headers"]["Retry-After"].is_null()
            {
                wrong.push(format!("{id}: the 409 omits the replay refusals"));
            }
        }
        let tagged = [
            "GetConfigTree",
            "PatchKeysId",
            "PutHooksNameAttachmentsTarget",
            "DeleteHooksNameAttachmentsTarget",
        ];
        if tagged.contains(&id) {
            seen += 1;
            if answers["200"]["headers"]["ETag"].is_null() {
                wrong.push(format!("{id}: the 200 omits its ETag"));
            }
        }
        if id == "PostChainBreak" {
            seen += 1;
            if !text("409").contains("`state_conflict`") {
                wrong.push(format!("{id}: the 409 every break is answered is absent"));
            }
        }
    }
    assert_eq!(seen, 19, "every operation named above is in the document");
    assert!(wrong.is_empty(), "{wrong:#?}");
}
