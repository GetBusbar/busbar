// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// shared by several test binaries; each uses a subset
#![allow(dead_code)]

//! THE CROSS-DIALECT TRANSLATION MATRIX (DESIGN-REFINE §24.3, card XD-1): one generic runner every
//! plane's table is run by, on the real binary. OUR OWN TEST, never called conformance: no outside
//! suite judges a translated pair.
//!
//! A plane's table (`<plane>-plugin/tests/vendor_spec/xdialect/`, read by
//! `busbar_plugin_test::spec`) is taken from the plane checkout the engine is pinned to
//! (`common::pinned_planes::resolve`), except the A2A and llm engine-owned test corpora
//! (`tests/fixtures/xdialect/<plane>/`, each with its source revision):
//! the binary is judged against the table of the recorded revision
//! it links. ONE node is booted from the table's `deploy.yaml` with one far end per upstream
//! dialect (a stream row's failing run, and a whole row whose far end answers a transient status,
//! is made later, on a node of its own round: `schedule_with`);
//! then every row of `cells.tsv` runs under its own minted key and is held to six checks:
//!
//! 1. the caller's request is valid against the CALLER's pinned request shape (a failure here is a
//!    bad case, never a product fault);
//! 2. the method, path and body (or frames) the far end received are the UPSTREAM's route and valid
//!    against its pinned request shape, and carry no caller credential;
//! 3. the scripted upstream answer is valid against the upstream's pinned answer shape (the far end
//!    is spec-held too), and the status, content type and body the caller read against the CALLER's;
//! 4. the fact table holds both ways: carried, dropped (documented and audited), nothing
//!    unaccounted, nothing invented; a refused row is answered the documented status and error in
//!    the caller's error shape, nothing dialled, nothing billed;
//! 5. a stream row's upstream events, cut at one byte, mid-event and whole, read as the caller's
//!    document's events ending by its end rule, assembling the whole row's content; a far end failing
//!    mid-stream ends the caller's stream as the caller's document ends a failed one;
//! 6. the sealed unit record carries exactly the case's units, the same for every pair and mode;
//!    where an answer shows a finished run (`run`), the run is billed once, to its payer: the
//!    payer's bill (`GET /usage`) carries the run's units exactly once after every operation.
//!
//! Every cell runs; none stops the run. One line per cell
//! (`XDIALECT <plane> <caller>-><upstream> <op> <mode> PASS|FAIL <why>`), then the counts; the test
//! fails if a cell failed or fewer cells ran than the table has rows. The checks are pure functions
//! over what was captured, so `e2e_xdialect_selftest` plants faults and sees each one reported.
//!
//! The framings are the harness's own, independent of every plane's code: SSE, a JSON-array
//! stream, AWS event-stream frames with both CRCs, gRPC length-prefixed messages, lines; WebSocket
//! text frames go over the WebSocket caller and far end.
//!
//! ## A case's caller spelling (`caller.<dialect>`)
//!
//! `transport`: `http` (default), `sigv4` (signed with the key's AWS credential; `sigv4: {region,
//! service}`), `ws` or `grpc`. `error: {kind, words}`: where a refusal's error kind and words sit
//! in this dialect's error body; a `grpc` caller adds `grpc_status: {"<status> <kind>": code}`, the
//! gRPC status each refusal of the table is answered with, and its `kind` and `words` point into
//! the refusal's status details (`grpc-status-details-bin`, a `google.rpc.Status` read as
//! ProtoJSON). `error.document: core` states that this caller never reaches the plane: core
//! answers it before admission (a delivery with no verified signature on a signed route), so the
//! refusal is the table's status with core's one unverified answer
//! (`e2e_support::UNVERIFIED_BODY`, `application/json`) byte for byte, nothing dialled and no unit
//! sealed (read once: no unit is opened, so none is waited for). The row's kind and words are the
//! plane's own refusal of such a caller, which the plane's own table test holds. Then per mode
//! (`whole`, `stream`): `method` (default `POST`; `GET` for `ws`),
//! `path` (with any query), `route` (its template, `{name}` a parameter: the envelope's `route`),
//! `headers`, `body` (JSON) or `raw` (base64), `status` (default 200), `content_type` (the
//! answer's media type), `content` (the pointer of the content's text in the answer body, or in each
//! event of a stream); a stream adds `framing`, `end` and `failed` (rules: `{"data": "[DONE]"}`, the
//! last event's data; `{"name": "message_stop"}`, its name; `{"pointer": "/type", "value": v}`, its
//! member; `{"close": true}`, the stream ends whole; `failed` also `{"cut": true}`, the stream is
//! cut); `ws` has `session` (steps `{"send": event}` and `{"await": rule}`), `grpc` has `messages`
//! (ProtoJSON objects or base64 wire messages, checked against the pinned protobuf shape).
//! `{upstream}` and `{caller}` in any string are the cell's dialects. Caller headers
//! `{webhook_id}`, `{webhook_timestamp}` and `{webhook_signature}` are a Standard Webhooks
//! delivery signed by the `openai_webhooks` secret of `deploy.yaml`: a fresh message id, now, and
//! `v1,<base64 HMAC-SHA256 of id.timestamp.body>` over the exact body sent (that caller presents
//! no key). A served row whose upstream spelling is `local: true` is answered by the plane itself:
//! its far end is never dialled, the answer is the mode's `status` with the caller's
//! `local_answer` as its JSON body, and no unit is sealed (read once, as for a core refusal).
//! A caller spelling may list `before: [{case, capture: {name: pointer}}]`: ordered whole
//! cases on this cell's dialect pair and key, each subject to the same six checks. Capture pointers
//! enter the decoded answer envelope (`/body/...`); captured strings fill `{name}` in later
//! prerequisites and this request. Prerequisite cases must not themselves declare `before`.
//! Each operation's sealed records are checked separately, preserving exact per-operation billing.
//! A mode spelling stating `owns_record: true` reads a stored record only its creator may: on a
//! served row the case that creates it (the one whole POST to the route's collection, the route up
//! to its `/{id}`) runs first as an implicit prerequisite under the same key; a refused row runs none.
//! Once per such row (its first run) the same read is also made under a second key, which created
//! nothing: it is refused 404 `NOT_FOUND` "interaction is not attributable to this caller", judged
//! as a refused row is (owner isolation).
//! A refused row whose refusal is that 404 is no existence oracle: after its read, the same caller
//! and key read an id no case ever created (the route's `/{id}` written `xd-never-created`), judged
//! against the row's own refusal, so the status, code and message a non-owner reads for a record
//! that exists are byte for byte those for one that never did (DESIGN-RULING xdialect rows 553-561).
//! A served mode spelling stating `run: {"<class>": <count>}` shows a finished run whose usage the
//! far end reported (an Interactions create, get or get stream, a cancel answering a finished run):
//! those units are the RUN's, never this unit's (RUN-ONCE rule 4: the run has ONE bill, its payer
//! the key that created it). The case's `units` are then the unit's own, its fee (`per_request` 1,
//! on every unit), and its record carries them only; its answer body still shows the run's usage
//! (the case's facts). A `run` class is never a fee unit (a fee belongs to the request) nor a class
//! the host measures, and every case under one key that states `run` states the same units (one key
//! observes one run). From the first answer stating it, after EVERY operation under the key
//! (stating `run` or not: a delete after the create), the payer's bill, the key's `by_key` row of
//! `GET /usage`, counts exactly the run's units once plus the classes the key's own units billed
//! (fee units left out: each is judged on its record) and files a request for every unit sealed:
//! never 0, never twice (create then get bills the run once). It is waited for, failed at once when
//! a count passes it, then read again for `RUN_BILL_QUIET` so a second bill is read.
//!
//! ## A case's upstream spelling (`upstream.<dialect>`)
//!
//! `transport`: `http` (default), `grpc` or `ws`. Per mode: `route` (`"POST /v1/messages"`, a template),
//! `answer` (`{status, content_type, headers, body}`; a stream's `{status, content_type, framing,
//! events: [{"name"?, "data": <json>} or {"raw": "<text>"}]}`), `content` (as the caller's), and for
//! `ws`, `session`. gRPC answers use ProtoJSON `body` and event `data` values, or base64 wire
//! messages in `body` and event `raw`; every message is checked against its pinned protobuf shape.
//!
//! ## `deploy.yaml`
//!
//! `far_ends: {<dialect>: {transport: http|grpc|ws}}`; `stage: [ws-transport | grpc-transport |
//! webhook-signature | webrequest-hook]`; `providers: {<name>: {protocol, far_end: <dialect>}}` (loopback providers
//! take no credential); `config: |` the plane's section, `{far_end:<dialect>}` its far end's base
//! URL (`{data_port}` and `{admin_port}` as `Deployment::section` fills them).
//! `cards` keeps each agent's discovery card available beside its operation script; `trust.approve`
//! names agents to connect and approve before running cells. `mint` names an audience path under
//! the deployment's public URL and per-cell `agent:{upstream}` grants, or only the plane's own
//! grant list (`allowed_streams: ["{upstream}"]`). `twilio: {auth_token_from: webhook-signature}`
//! configures the auth instance `twilio` (the staged image's Twilio variant) the Twilio door's route
//! names, and a caller header `{twilio_signature}` is the signature Twilio sends for its request
//! (that caller presents no key). `openai_webhooks: {auth_token_from: webhook-signature}`
//! configures the auth instance `openai-webhooks` (the staged image's Standard Webhooks variant,
//! the scheme OpenAI signs its webhook deliveries with) that the config binds a signed webhook
//! route to (`routes.<id>.auth_instances`), so the route is served and core verifies each delivery
//! (a caller's `{webhook_signature}` signs with the same secret).
//! `entry: {<door>: {default: <member>, <caller dialect>: <member>}}`: a door the config writes
//! `{entry:<door>}` admits, per cell, the member its caller dialect names (`{upstream}` is the
//! cell's upstream dialect) else the default; one node is booted per distinct result, so a Live
//! caller reaches the member of the cell's upstream. A caller's `{call_id}` in a sent event is the
//! id of the tool call the member made (a Live `toolCall` or a Realtime function call).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use busbar_contract::json::{self, json, JsonValueTrait as _, Map, Value};
use busbar_plugin_test::spec::{
    self, Case, Cell, Expect, MessageKind, Mode, Refusal, Shapes, Side, Table, AT_ROUTE,
};
use futures::{SinkExt as _, StreamExt as _};
use tokio_tungstenite::tungstenite::Message;

use super::{Deployment, Key, Node, WAIT};
use crate::common;

/// The A2A operator's out-of-band root and the cards it signs: an agent the table approves is pinned
/// to it (`trust.approve`).
#[path = "signed_card.rs"]
pub mod signed_card;

// ---------------------------------------------------------------------------------------------
// Framings
// ---------------------------------------------------------------------------------------------

/// One event of a stream: its name where the framing names events, and its data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamEvent {
    pub name: Option<String>,
    pub data: Vec<u8>,
}

impl StreamEvent {
    /// The data as JSON, when it is.
    pub fn json(&self) -> Option<Value> {
        json::parse_value(&self.data).ok()
    }
}

/// How a stream's events are framed on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// Server-sent events (`event:` and `data:` lines, a blank line ending each).
    Sse,
    /// One JSON array whose elements arrive in turn.
    JsonArray,
    /// AWS event-stream messages: prelude, prelude CRC, headers, payload, message CRC.
    AwsEventStream,
    /// gRPC length-prefixed messages (a compression flag, a four-byte length).
    Grpc,
    /// One JSON document per line (stdio, NDJSON).
    Lines,
}

/// What a framing made of a stream's bytes: the events whole, and why the bytes after them are
/// no event (the stream was cut, or is not this framing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    pub frames: Vec<StreamEvent>,
    pub cut: Option<String>,
}

fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// CRC-32 (ISO-HDLC: reflected polynomial 0xEDB88320, initial and final XOR all ones), as AWS
/// event-stream frames carry it; "123456789" checks to 0xCBF43926.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn event_stream_message(headers: &[(&str, &str)], payload: &[u8]) -> Vec<u8> {
    let mut block = Vec::new();
    for (name, value) in headers {
        block.push(u8::try_from(name.len()).expect("a header name of at most 255 bytes"));
        block.extend_from_slice(name.as_bytes());
        block.push(7);
        block.extend_from_slice(
            &u16::try_from(value.len())
                .expect("a header value of at most 65535 bytes")
                .to_be_bytes(),
        );
        block.extend_from_slice(value.as_bytes());
    }
    let total = u32::try_from(12 + block.len() + payload.len() + 4).expect("a message under 4 GiB");
    let mut out = Vec::new();
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(
        &u32::try_from(block.len())
            .expect("headers under 4 GiB")
            .to_be_bytes(),
    );
    let prelude = crc32(&out);
    out.extend_from_slice(&prelude.to_be_bytes());
    out.extend_from_slice(&block);
    out.extend_from_slice(payload);
    let message = crc32(&out);
    out.extend_from_slice(&message.to_be_bytes());
    out
}

/// The string headers of an event-stream message (the other header types are passed over).
fn event_stream_headers(mut block: &[u8]) -> Result<BTreeMap<String, String>, String> {
    let short = || "a header runs past its block".to_owned();
    let mut out = BTreeMap::new();
    while !block.is_empty() {
        let len = usize::from(block[0]);
        let name = block.get(1..1 + len).ok_or_else(short)?;
        block = &block[1 + len..];
        let kind = *block.first().ok_or_else(short)?;
        block = &block[1..];
        let size = match kind {
            0 | 1 => 0,
            2 => 1,
            3 => 2,
            4 => 4,
            5 | 8 => 8,
            9 => 16,
            6 | 7 => {
                let len = block.get(..2).ok_or_else(short)?;
                let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
                block = &block[2..];
                len
            }
            other => return Err(format!("header type {other} is not an event-stream type")),
        };
        let value = block.get(..size).ok_or_else(short)?;
        if kind == 7 {
            out.insert(
                String::from_utf8_lossy(name).into_owned(),
                String::from_utf8_lossy(value).into_owned(),
            );
        }
        block = &block[size..];
    }
    Ok(out)
}

impl Framing {
    pub fn parse(word: &str) -> Option<Framing> {
        Some(match word {
            "sse" => Framing::Sse,
            "json-array" => Framing::JsonArray,
            "aws-event-stream" => Framing::AwsEventStream,
            "grpc" => Framing::Grpc,
            "lines" => Framing::Lines,
            _ => return None,
        })
    }

    pub fn word(self) -> &'static str {
        match self {
            Framing::Sse => "sse",
            Framing::JsonArray => "json-array",
            Framing::AwsEventStream => "aws-event-stream",
            Framing::Grpc => "grpc",
            Framing::Lines => "lines",
        }
    }

    /// The stream's bytes, one piece per event (a JSON array's closing bracket is a piece too).
    pub fn encode(self, frames: &[StreamEvent]) -> Vec<Vec<u8>> {
        let mut pieces: Vec<Vec<u8>> = Vec::new();
        match self {
            Framing::Sse => {
                for frame in frames {
                    let mut piece = String::new();
                    if let Some(name) = &frame.name {
                        piece.push_str(&format!("event: {name}\n"));
                    }
                    for line in String::from_utf8_lossy(&frame.data).split('\n') {
                        piece.push_str(&format!("data: {line}\n"));
                    }
                    piece.push('\n');
                    pieces.push(piece.into_bytes());
                }
            }
            Framing::JsonArray => {
                for (at, frame) in frames.iter().enumerate() {
                    let mut piece = vec![if at == 0 { b'[' } else { b',' }];
                    piece.extend_from_slice(&frame.data);
                    pieces.push(piece);
                }
                pieces.push(if frames.is_empty() {
                    b"[]".to_vec()
                } else {
                    b"]".to_vec()
                });
            }
            Framing::AwsEventStream => {
                for frame in frames {
                    let name = frame.name.as_deref().unwrap_or("chunk");
                    let message = match name.strip_prefix("exception:") {
                        Some(exception) => event_stream_message(
                            &[
                                (":exception-type", exception),
                                (":content-type", "application/json"),
                                (":message-type", "exception"),
                            ],
                            &frame.data,
                        ),
                        None => event_stream_message(
                            &[
                                (":event-type", name),
                                (":content-type", "application/json"),
                                (":message-type", "event"),
                            ],
                            &frame.data,
                        ),
                    };
                    pieces.push(message);
                }
            }
            Framing::Grpc => {
                for frame in frames {
                    let mut piece = vec![0u8];
                    piece.extend_from_slice(
                        &u32::try_from(frame.data.len())
                            .expect("a message under 4 GiB")
                            .to_be_bytes(),
                    );
                    piece.extend_from_slice(&frame.data);
                    pieces.push(piece);
                }
            }
            Framing::Lines => {
                for frame in frames {
                    let mut piece = frame.data.clone();
                    piece.push(b'\n');
                    pieces.push(piece);
                }
            }
        }
        pieces
    }

    /// The events in `bytes`, and why any bytes after the last whole event are none.
    pub fn decode(self, bytes: &[u8]) -> Decoded {
        let mut frames = Vec::new();
        let cut = match self {
            Framing::Sse => decode_sse(bytes, &mut frames),
            Framing::JsonArray => match json::parse_value(bytes) {
                Ok(tree) => match tree.as_array() {
                    Some(items) => {
                        for item in items.iter() {
                            frames.push(StreamEvent {
                                name: None,
                                data: json::to_vec(item).unwrap_or_default(),
                            });
                        }
                        None
                    }
                    None => Some("the stream is JSON but not an array".to_owned()),
                },
                Err(_) => Some("the stream is not one whole JSON array".to_owned()),
            },
            Framing::AwsEventStream => decode_event_stream(bytes, &mut frames),
            Framing::Grpc => {
                let mut rest = bytes;
                loop {
                    if rest.is_empty() {
                        break None;
                    }
                    if rest.len() < 5 {
                        break Some("the stream ends inside a message prefix".to_owned());
                    }
                    if !matches!(rest[0], 0 | 1) {
                        break Some(format!("invalid gRPC compression flag {}", rest[0]));
                    }
                    let len = be32(&rest[1..5]) as usize;
                    let Some(data) = rest.get(5..5 + len) else {
                        break Some("the stream ends inside a message".to_owned());
                    };
                    frames.push(StreamEvent {
                        name: None,
                        data: data.to_vec(),
                    });
                    rest = &rest[5 + len..];
                }
            }
            Framing::Lines => {
                let (whole, tail) = match bytes.iter().rposition(|b| *b == b'\n') {
                    Some(end) => (&bytes[..end], &bytes[end + 1..]),
                    None => (&bytes[..0], bytes),
                };
                for line in whole.split(|b| *b == b'\n') {
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    if !line.is_empty() {
                        frames.push(StreamEvent {
                            name: None,
                            data: line.to_vec(),
                        });
                    }
                }
                (!tail.is_empty()).then(|| "the stream ends inside a line".to_owned())
            }
        };
        Decoded { frames, cut }
    }
}

fn decode_sse(bytes: &[u8], frames: &mut Vec<StreamEvent>) -> Option<String> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Some("the stream is not UTF-8".to_owned());
    };
    let mut lines: Vec<&str> = text.split('\n').collect();
    // The last piece is a line only when the text ends in a newline (then it is empty).
    let unterminated = lines.pop().filter(|last| !last.is_empty());
    let mut name: Option<String> = None;
    let mut data: Option<String> = None;
    for raw in lines {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() {
            if let Some(data) = data.take() {
                frames.push(StreamEvent {
                    name: name.take(),
                    data: data.into_bytes(),
                });
            }
            name = None;
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line, ""),
        };
        match field {
            "event" => name = Some(value.to_owned()),
            "data" => {
                data = Some(match data.take() {
                    Some(mut held) => {
                        held.push('\n');
                        held.push_str(value);
                        held
                    }
                    None => value.to_owned(),
                });
            }
            _ => {}
        }
    }
    if unterminated.is_some() {
        Some("the stream ends inside a line".to_owned())
    } else if data.is_some() || name.is_some() {
        Some("the stream ends inside an event (no blank line closes it)".to_owned())
    } else {
        None
    }
}

fn decode_event_stream(mut bytes: &[u8], frames: &mut Vec<StreamEvent>) -> Option<String> {
    while !bytes.is_empty() {
        if bytes.len() < 12 {
            return Some("the stream ends inside a message prelude".to_owned());
        }
        let total = be32(&bytes[0..4]) as usize;
        let headers_len = be32(&bytes[4..8]) as usize;
        if be32(&bytes[8..12]) != crc32(&bytes[..8]) {
            return Some("a message's prelude CRC does not match".to_owned());
        }
        if total < 16 + headers_len {
            return Some("a message's length is shorter than its parts".to_owned());
        }
        let Some(message) = bytes.get(..total) else {
            return Some("the stream ends inside a message".to_owned());
        };
        if be32(&message[total - 4..]) != crc32(&message[..total - 4]) {
            return Some("a message's CRC does not match".to_owned());
        }
        let headers = match event_stream_headers(&message[12..12 + headers_len]) {
            Ok(headers) => headers,
            Err(why) => return Some(why),
        };
        let name = match headers.get(":message-type").map(String::as_str) {
            None | Some("event") => headers.get(":event-type").cloned(),
            Some("exception") => headers
                .get(":exception-type")
                .map(|kind| format!("exception:{kind}")),
            Some(other) => Some(format!(
                "{other}:{}",
                headers.get(":error-code").cloned().unwrap_or_default()
            )),
        };
        frames.push(StreamEvent {
            name,
            data: message[12 + headers_len..total - 4].to_vec(),
        });
        bytes = &bytes[total..];
    }
    None
}

/// Where the far end cuts a stream's bytes into writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    /// One byte per write.
    Byte,
    /// Each event in two writes, split in its middle.
    Mid,
    /// One event per write.
    Whole,
}

impl Cut {
    pub const ALL: [Cut; 3] = [Cut::Byte, Cut::Mid, Cut::Whole];

    pub fn word(self) -> &'static str {
        match self {
            Cut::Byte => "cut at one byte",
            Cut::Mid => "cut mid-event",
            Cut::Whole => "cut whole",
        }
    }

    /// The writes of these pieces.
    pub fn writes(self, pieces: &[Vec<u8>]) -> Vec<Vec<u8>> {
        match self {
            Cut::Byte => pieces.iter().flatten().map(|b| vec![*b]).collect(),
            Cut::Mid => pieces
                .iter()
                .flat_map(|piece| {
                    let (head, tail) = piece.split_at(piece.len() / 2);
                    [head.to_vec(), tail.to_vec()]
                })
                .filter(|write| !write.is_empty())
                .collect(),
            Cut::Whole => pieces.to_vec(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// End rules
// ---------------------------------------------------------------------------------------------

/// How a document says a stream ends (`end`) or ends failed (`failed`).
#[derive(Debug, Clone)]
pub enum Rule {
    /// The last event's data is this text.
    Data(String),
    /// The last event has this name.
    Name(String),
    /// The last event's JSON has this value at this pointer.
    At { pointer: String, value: Value },
    /// The stream ends whole, with nothing after its last event.
    Close,
    /// The stream is cut (only a `failed` rule).
    Cut,
    /// Any one of these rules matches (e.g., an AIP-193 error with ErrorInfo for an A2A-specific
    /// error or with status INTERNAL for a non-A2A internal error per RULING XD-A2A-GRPC-REST).
    Any(Vec<Rule>),
}

/// Read a rule.
pub fn rule(value: &Value) -> Result<Rule, String> {
    if let Some(text) = value["data"].as_str() {
        Ok(Rule::Data(text.to_owned()))
    } else if let Some(name) = value["name"].as_str() {
        Ok(Rule::Name(name.to_owned()))
    } else if let Some(pointer) = value["pointer"].as_str() {
        Ok(Rule::At {
            pointer: pointer.to_owned(),
            value: value["value"].clone(),
        })
    } else if value["close"].as_bool() == Some(true) {
        Ok(Rule::Close)
    } else if value["cut"].as_bool() == Some(true) {
        Ok(Rule::Cut)
    } else if let Some(list) = value["any"].as_array().filter(|list| !list.is_empty()) {
        list.iter()
            .map(rule)
            .collect::<Result<Vec<_>, _>>()
            .map(Rule::Any)
    } else {
        Err(format!("`{value}` is not a stream rule"))
    }
}

fn frame_matches(rule: &Rule, frame: &StreamEvent) -> bool {
    match rule {
        Rule::Data(text) => frame.data == text.as_bytes(),
        Rule::Name(name) => frame.name.as_deref() == Some(name.as_str()),
        Rule::At { pointer, value } => frame
            .json()
            .is_some_and(|tree| json::pointer(&tree, pointer).is_some_and(|v| same(v, value))),
        Rule::Any(rules) => rules.iter().any(|r| frame_matches(r, frame)),
        Rule::Close | Rule::Cut => false,
    }
}

/// Whether a stream read so ends as a whole stream ends.
pub fn ends_whole(end: &Rule, complete: bool, decoded: &Decoded) -> bool {
    complete
        && decoded.cut.is_none()
        && match end {
            Rule::Close => true,
            Rule::Cut => false,
            Rule::Any(rules) => rules.iter().any(|r| ends_whole(r, complete, decoded)),
            other => decoded
                .frames
                .last()
                .is_some_and(|last| frame_matches(other, last)),
        }
}

/// Whether a stream read so ends as a failed stream ends.
pub fn ends_failed(failed: &Rule, complete: bool, decoded: &Decoded) -> bool {
    match failed {
        Rule::Cut => !complete || decoded.cut.is_some(),
        Rule::Close => complete && decoded.cut.is_none(),
        Rule::Any(rules) => rules.iter().any(|r| ends_failed(r, complete, decoded)),
        other => decoded
            .frames
            .last()
            .is_some_and(|last| frame_matches(other, last)),
    }
}

// ---------------------------------------------------------------------------------------------
// JSON: leaves, sameness, placeholders, routes
// ---------------------------------------------------------------------------------------------

fn escape(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// The pointer of every leaf of `value` under `at`: a scalar, an empty array, an empty object. An
/// empty envelope itself (`at` the root: a request with no route value, query or body) carries no
/// member, so it is no leaf.
pub fn leaves(value: &Value, at: &str, out: &mut Vec<String>) {
    if let Some(object) = value.as_object() {
        if object.is_empty() && !at.is_empty() {
            out.push(at.to_owned());
        }
        for (key, member) in object.iter() {
            leaves(member, &format!("{at}/{}", escape(key)), out);
        }
    } else if let Some(items) = value.as_array() {
        if items.is_empty() {
            out.push(at.to_owned());
        }
        for (index, item) in items.iter().enumerate() {
            leaves(item, &format!("{at}/{index}"), out);
        }
    } else {
        out.push(at.to_owned());
    }
}

/// The `filename` of every file part of an envelope's `form`: (its pointer, its part's pointer). A
/// file part's filename is RFC 7578 framing, not a fact of the case; check 4 judges it by its own
/// rule (RULED 2A-sec 19:53 (4)). Mirrors the plane's `xdialect_table.rs` `file_names`.
fn file_names(env: &Value) -> Vec<(String, String)> {
    let Some(form) = json::pointer(env, "/form").and_then(|form| form.as_object()) else {
        return Vec::new();
    };
    form.iter()
        .filter(|(_, part)| json::pointer(part, "/filename").is_some())
        .map(|(name, _)| {
            let part = format!("/form/{}", escape(name));
            (format!("{part}/filename"), part)
        })
        .collect()
}

/// The file extension of an audio type, as the documents name the upload formats (OpenAI
/// `/audio/transcriptions` `file`: flac, mp3, mp4, mpeg, mpga, m4a, ogg, wav, webm). The plane's
/// `xdialect_table.rs` `extension_of`, entry for entry.
fn extension_of(content_type: &str) -> Option<&'static str> {
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    Some(match essence.as_str() {
        "audio/wav" | "audio/x-wav" | "audio/wave" | "audio/vnd.wave" => "wav",
        "audio/mpeg" | "audio/mp3" | "audio/mpga" => "mp3",
        "audio/flac" | "audio/x-flac" => "flac",
        "audio/ogg" | "audio/opus" => "ogg",
        "audio/webm" => "webm",
        "audio/mp4" => "mp4",
        "audio/m4a" | "audio/x-m4a" => "m4a",
        _ => return None,
    })
}

/// Whether the pointer `by` names `leaf` or a member holding it.
fn covers(by: &str, leaf: &str) -> bool {
    leaf == by || (leaf.starts_with(by) && leaf.as_bytes().get(by.len()) == Some(&b'/'))
}

/// Whether two trees are one value: objects by their members, arrays in order, numbers by value.
pub fn same(a: &Value, b: &Value) -> bool {
    if a.is_null() || b.is_null() {
        return a.is_null() && b.is_null();
    }
    if let (Some(x), Some(y)) = (a.as_bool(), b.as_bool()) {
        return x == y;
    }
    if a.is_number() && b.is_number() {
        return match (a.as_u64(), b.as_u64(), a.as_i64(), b.as_i64()) {
            (Some(x), Some(y), _, _) => x == y,
            (_, _, Some(x), Some(y)) => x == y,
            _ => match (a.as_f64(), b.as_f64()) {
                (Some(x), Some(y)) => x == y,
                _ => json::number_text(a) == json::number_text(b),
            },
        };
    }
    if let (Some(x), Some(y)) = (a.as_str(), b.as_str()) {
        return x == y;
    }
    if let (Some(x), Some(y)) = (a.as_array(), b.as_array()) {
        return x.len() == y.len() && x.iter().zip(y.iter()).all(|(p, q)| same(p, q));
    }
    if let (Some(x), Some(y)) = (a.as_object(), b.as_object()) {
        return x.len() == y.len()
            && x.iter()
                .all(|(key, member)| y.get(key).is_some_and(|other| same(member, other)));
    }
    false
}

fn fill(text: &str, cell: &Cell) -> String {
    text.replace("{upstream}", &cell.upstream)
        .replace("{caller}", &cell.caller)
}

/// The spelling with the cell's dialects written in for `{upstream}` and `{caller}`.
fn expand(value: &Value, cell: &Cell) -> Value {
    if let Some(text) = value.as_str() {
        return Value::from(fill(text, cell).as_str());
    }
    if let Some(items) = value.as_array() {
        return Value::from(
            items
                .iter()
                .map(|item| expand(item, cell))
                .collect::<Vec<Value>>(),
        );
    }
    if let Some(object) = value.as_object() {
        let mut out = Map::new();
        for (key, member) in object.iter() {
            out.insert(key.clone(), expand(member, cell));
        }
        return Value::from(out);
    }
    value.clone()
}

fn template_matches(template: &str, path: &str, params: &mut Vec<(String, String)>) -> bool {
    let Some(open) = template.find('{') else {
        return template == path;
    };
    let (literal, rest) = template.split_at(open);
    let Some(tail) = path.strip_prefix(literal) else {
        return false;
    };
    let Some(close) = rest.find('}') else {
        return false;
    };
    let (name, after) = (&rest[1..close], &rest[close + 1..]);
    for end in 1..=tail.len() {
        if !tail.is_char_boundary(end) {
            continue;
        }
        let value = &tail[..end];
        if value.contains('/') {
            break;
        }
        let mark = params.len();
        params.push((name.to_owned(), value.to_owned()));
        if template_matches(after, &tail[end..], params) {
            return true;
        }
        params.truncate(mark);
    }
    false
}

/// The parameters of `path` under the template (`/v1beta/models/{model}:generateContent`), or
/// `None` when the path is not of it.
pub fn route_params(template: &str, path: &str) -> Option<Map> {
    let mut params = Vec::new();
    template_matches(template, path, &mut params).then(|| {
        let mut out = Map::new();
        for (name, value) in params {
            out.insert(name, Value::from(value));
        }
        out
    })
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = bytes
            .get(at + 1..at + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (bytes[at], hex) {
            (b'%', Some(byte)) => {
                out.push(byte);
                at += 3;
            }
            (byte, _) => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_object(query: &str) -> Map {
    let mut out = Map::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(percent_decode(name), Value::from(percent_decode(value)));
    }
    out
}

/// A request's envelope: `{route, query, body}` (or `frames` for a session), empty members left out.
fn envelope(route: Map, query: Map, body: Option<Value>, frames: Option<Vec<Value>>) -> Value {
    let mut out = Map::new();
    if !route.is_empty() {
        out.insert("route".to_owned(), Value::from(route));
    }
    if !query.is_empty() {
        out.insert("query".to_owned(), Value::from(query));
    }
    if let Some(body) = body {
        out.insert("body".to_owned(), body);
    }
    if let Some(frames) = frames {
        out.insert("frames".to_owned(), Value::from(frames));
    }
    Value::from(out)
}

/// A body as an envelope member: its JSON, or `{"raw": <base64>}`; nothing when empty.
fn body_member(bytes: &[u8]) -> Option<Value> {
    if bytes.is_empty() {
        None
    } else if let Ok(tree) = json::parse_value(bytes) {
        Some(tree)
    } else {
        let raw = base64::engine::general_purpose::STANDARD.encode(bytes);
        Some(json!({ "raw": raw }))
    }
}

/// The boundary of the `multipart/form-data` bodies a caller sends.
const FORM_BOUNDARY: &str = "xdialect-form-boundary";

/// A multipart request's envelope: `{route, query, form}`, empty members left out. The `form` is
/// spelled as a case spells one: a text part its text, a file part `{filename, content_type,
/// base64}`.
fn form_envelope(route: Map, query: Map, form: Value) -> Value {
    let mut out = Map::new();
    if !route.is_empty() {
        out.insert("route".to_owned(), Value::from(route));
    }
    if !query.is_empty() {
        out.insert("query".to_owned(), Value::from(query));
    }
    out.insert("form".to_owned(), form);
    Value::from(out)
}

/// A `form` spelling as a `multipart/form-data` body (RFC 7578) under [`FORM_BOUNDARY`]: a text
/// member is a part, a file member (`{filename, content_type, base64}`) a file part of its bytes.
fn multipart(form: &Value) -> Result<Vec<u8>, String> {
    let members = form
        .as_object()
        .ok_or_else(|| "a `form` spelling is an object".to_owned())?;
    let mut out = Vec::new();
    for (name, value) in members.iter() {
        out.extend_from_slice(format!("--{FORM_BOUNDARY}\r\n").as_bytes());
        if value.is_object() {
            let filename = value["filename"]
                .as_str()
                .ok_or_else(|| format!("the form file `{name}` names its `filename`"))?;
            let media = value["content_type"]
                .as_str()
                .unwrap_or("application/octet-stream");
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(value["base64"].as_str().unwrap_or_default())
                .map_err(|_| format!("the form file `{name}` is not base64"))?;
            out.extend_from_slice(
                format!(
                    "Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\n\
                     Content-Type: {media}\r\n\r\n"
                )
                .as_bytes(),
            );
            out.extend_from_slice(&bytes);
        } else {
            let text = match value.as_str() {
                Some(text) => text.to_owned(),
                None => json::to_string(value).map_err(|e| e.to_string())?,
            };
            out.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n{text}").as_bytes(),
            );
        }
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{FORM_BOUNDARY}--\r\n").as_bytes());
    Ok(out)
}

/// Where `needle` first sits in `haystack`.
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// A `multipart/form-data` body (RFC 7578) read back into a case's `form` spelling, its bytes kept
/// exact (a file part's bytes base64, never read as text); `None` when it is not one.
fn form_of(content_type: &str, body: &[u8]) -> Option<Value> {
    let boundary = content_type
        .split(';')
        .find_map(|param| param.trim().strip_prefix("boundary="))?
        .trim_matches('"');
    let delimiter = format!("--{boundary}").into_bytes();
    let mut rest = body.get(find_bytes(body, &delimiter)? + delimiter.len()..)?;
    let mut form = Map::new();
    while !rest.starts_with(b"--") {
        rest = rest.strip_prefix(b"\r\n")?;
        let end = find_bytes(rest, &delimiter)?;
        let part = &rest[..end];
        let part = part.strip_suffix(b"\r\n").unwrap_or(part);
        let split = find_bytes(part, b"\r\n\r\n")?;
        let head = String::from_utf8_lossy(&part[..split]).into_owned();
        let content = &part[split + 4..];
        let mut name: Option<String> = None;
        let mut filename: Option<String> = None;
        let mut media = "application/octet-stream".to_owned();
        for line in head.split("\r\n") {
            let Some((header, value)) = line.split_once(':') else {
                continue;
            };
            if header.trim().eq_ignore_ascii_case("content-disposition") {
                for param in value.split(';').map(str::trim) {
                    if let Some(v) = param.strip_prefix("name=") {
                        name = Some(v.trim_matches('"').to_owned());
                    } else if let Some(v) = param.strip_prefix("filename=") {
                        filename = Some(v.trim_matches('"').to_owned());
                    }
                }
            } else if header.trim().eq_ignore_ascii_case("content-type") {
                media = value.trim().to_owned();
            }
        }
        let name = name?;
        let member = match filename {
            Some(filename) => {
                let encoded = base64::engine::general_purpose::STANDARD.encode(content);
                json!({ "filename": filename, "content_type": media, "base64": encoded })
            }
            None => Value::from(String::from_utf8_lossy(content)),
        };
        form.insert(name, member);
        rest = &rest[end + delimiter.len()..];
    }
    Some(Value::from(form))
}

// ---------------------------------------------------------------------------------------------
// Faults
// ---------------------------------------------------------------------------------------------

/// One thing a check found wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault {
    /// The check (1 to 6).
    pub check: u8,
    /// The case (or the table) is at fault, not the product.
    pub bad_case: bool,
    pub why: String,
}

impl Fault {
    fn product(check: u8, why: impl Into<String>) -> Fault {
        Fault {
            check,
            bad_case: false,
            why: why.into(),
        }
    }

    fn case(check: u8, why: impl Into<String>) -> Fault {
        Fault {
            check,
            bad_case: true,
            why: why.into(),
        }
    }

    /// `check N: why`, or `bad case (check N): why`.
    pub fn line(&self) -> String {
        if self.bad_case {
            format!("bad case (check {}): {}", self.check, self.why)
        } else {
            format!("check {}: {}", self.check, self.why)
        }
    }
}

/// `XDIALECT <plane> <label> PASS`, or `... FAIL <every fault>`.
pub fn cell_line(plane: &str, cell: &Cell, faults: &[Fault]) -> String {
    if faults.is_empty() {
        format!("XDIALECT {plane} {} PASS", cell.label())
    } else {
        let why: Vec<String> = faults.iter().map(Fault::line).collect();
        format!("XDIALECT {plane} {} FAIL {}", cell.label(), why.join(" | "))
    }
}

// ---------------------------------------------------------------------------------------------
// What a far end received, and what a caller read
// ---------------------------------------------------------------------------------------------

/// One request a far end received (a session's text frames in `frames`).
#[derive(Debug, Clone, Default)]
pub struct Received {
    pub method: String,
    pub target: String,
    /// Names in lower case.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub frames: Vec<Vec<u8>>,
    /// A session's far side has ended.
    pub done: bool,
    /// A WebSocket session (its messages are `frames`), not an HTTP request.
    pub session: bool,
}

impl Received {
    /// A discovery fetch of the far end's agent card (the A2A 1.0 and 0.3 well-known paths).
    fn is_discovery(&self) -> bool {
        self.method == "GET"
            && (self.target.ends_with("/.well-known/agent-card.json")
                || self.target.ends_with("/.well-known/agent.json"))
    }

    fn is_grpc(&self) -> bool {
        self.headers.iter().any(|(name, value)| {
            name == "content-type"
                && value.split(';').next().is_some_and(|media| {
                    let media = media.trim();
                    media.eq_ignore_ascii_case("application/grpc")
                        || media.to_ascii_lowercase().starts_with("application/grpc+")
                })
        })
    }

    /// Its `content-type` when that is `multipart/form-data` (RFC 7578).
    fn multipart_type(&self) -> Option<&str> {
        self.headers
            .iter()
            .find(|(name, _)| name == "content-type")
            .map(|(_, value)| value.as_str())
            .filter(|value| {
                value
                    .split(';')
                    .next()
                    .is_some_and(|media| media.trim().eq_ignore_ascii_case("multipart/form-data"))
            })
    }

    fn proto_request(&self, shapes: &Shapes, cell: &Cell) -> Result<Value, String> {
        let decoded = Framing::Grpc.decode(&self.body);
        if let Some(why) = decoded.cut {
            return Err(format!("the gRPC request framing is incomplete: {why}"));
        }
        if decoded.frames.len() != 1 {
            return Err(format!(
                "the gRPC request has {} messages; expected one",
                decoded.frames.len()
            ));
        }
        shapes.decode_proto(
            &cell.upstream,
            &cell.op,
            MessageKind::Request,
            &decoded.frames[0].data,
        )
    }

    fn semantic_envelope(&self, template: &str, shapes: &Shapes, cell: &Cell) -> Option<Value> {
        if !self.is_grpc() {
            return Some(self.envelope(template));
        }
        let body = self.proto_request(shapes, cell).ok()?;
        let (path, query) = self.target.split_once('?').unwrap_or((&self.target, ""));
        Some(envelope(
            route_params(template, path).unwrap_or_default(),
            query_object(query),
            Some(body),
            None,
        ))
    }

    /// Every byte of it, to look for a credential in.
    fn all_bytes(&self) -> Vec<u8> {
        let mut out = format!("{} {}\n", self.method, self.target).into_bytes();
        for (name, value) in &self.headers {
            out.extend_from_slice(format!("{name}: {value}\n").as_bytes());
        }
        out.extend_from_slice(&self.body);
        for frame in &self.frames {
            out.extend_from_slice(frame);
        }
        out
    }

    /// Its envelope under the upstream route's template.
    fn envelope(&self, template: &str) -> Value {
        let (path, query) = self
            .target
            .split_once('?')
            .unwrap_or((self.target.as_str(), ""));
        let route = route_params(template, path).unwrap_or_default();
        if !self.session {
            match self
                .multipart_type()
                .and_then(|media| form_of(media, &self.body))
            {
                Some(form) => form_envelope(route, query_object(query), form),
                None => envelope(route, query_object(query), body_member(&self.body), None),
            }
        } else {
            let frames = self
                .frames
                .iter()
                .map(|f| {
                    json::parse_value(f).unwrap_or_else(|_| Value::from(String::from_utf8_lossy(f)))
                })
                .collect();
            envelope(route, query_object(query), None, Some(frames))
        }
    }
}

/// What a caller read.
#[derive(Debug, Clone, Default)]
pub struct Answered {
    pub status: u16,
    /// Names in lower case.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The answer ran to its end (a chunked body's last chunk, its whole length, its trailers).
    pub complete: bool,
    /// A session's text frames, in order.
    pub frames: Vec<Vec<u8>>,
    pub grpc_status: Option<String>,
    /// A gRPC answer's `grpc-message`, as sent (percent-encoded).
    pub grpc_message: Option<String>,
    /// A gRPC answer's `grpc-status-details-bin`, as sent (base64).
    pub grpc_details: Option<String>,
    /// A session's tool call id: the one the member's own call frame carried, which the caller's
    /// `{call_id}` was answered with.
    pub call_id: Option<String>,
}

impl Answered {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// The media type of its `content-type`, in lower case, without parameters.
    pub fn media_type(&self) -> Option<String> {
        self.header("content-type").map(|value| {
            value
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
        })
    }
}

/// A chunked body as far as its chunks are whole, and whether its last chunk arrived.
fn dechunk_partial(mut wire: &[u8]) -> (Vec<u8>, bool) {
    let mut body = Vec::new();
    loop {
        let Some(end) = wire.windows(2).position(|w| w == b"\r\n") else {
            return (body, false);
        };
        let size = wire[..end].split(|b| *b == b';').next().unwrap_or(&[]);
        let Some(size) = std::str::from_utf8(size)
            .ok()
            .and_then(|text| usize::from_str_radix(text.trim(), 16).ok())
        else {
            return (body, false);
        };
        wire = &wire[end + 2..];
        if size == 0 {
            return (body, true);
        }
        let Some(chunk) = wire.get(..size) else {
            body.extend_from_slice(wire);
            return (body, false);
        };
        body.extend_from_slice(chunk);
        let Some(rest) = wire.get(size..).and_then(|r| r.strip_prefix(b"\r\n")) else {
            return (body, false);
        };
        wire = rest;
    }
}

/// An HTTP/1.1 answer as read to the end of its connection.
fn parse_answer(raw: &[u8]) -> Result<Answered, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| format!("no complete answer head in {} bytes", raw.len()))?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| "the answer has no status line".to_owned())?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let rest = &raw[split + 4..];
    let find = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
    };
    let (body, complete) =
        if find("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
            dechunk_partial(rest)
        } else if let Some(length) = find("content-length").and_then(|v| v.parse::<usize>().ok()) {
            (
                rest[..length.min(rest.len())].to_vec(),
                rest.len() >= length,
            )
        } else {
            (rest.to_vec(), true)
        };
    Ok(Answered {
        status,
        headers,
        body,
        complete,
        frames: Vec::new(),
        grpc_status: None,
        grpc_message: None,
        grpc_details: None,
        call_id: None,
    })
}

/// One HTTP/1.1 request on a kept-alive connection to `port` ([`super::kept_exchange`]), read to the end
/// of the answer: partial bytes on EOF or timeout are kept, so a cut answer is judged as it stands.
pub fn http_call(
    port: u16,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<Answered, String> {
    let mut head = format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if method != "GET" || !body.is_empty() {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    let raw = super::kept_exchange(port, method, &head, body, WAIT)
        .map_err(|error| format!("connect: {error}"))?;
    parse_answer(&raw)
}

// ---------------------------------------------------------------------------------------------
// The far ends
// ---------------------------------------------------------------------------------------------

/// A WebSocket session step.
#[derive(Debug, Clone)]
pub enum Step {
    Send(Value),
    Await(Rule),
}

fn steps(value: &Value) -> Result<Vec<Step>, String> {
    let items = value
        .as_array()
        .ok_or_else(|| "a `session` is a list of steps".to_owned())?;
    items
        .iter()
        .map(|step| {
            if !step["send"].is_null() {
                Ok(Step::Send(step["send"].clone()))
            } else if !step["await"].is_null() {
                rule(&step["await"]).map(Step::Await)
            } else {
                Err(format!("`{step}` is neither a send nor an await"))
            }
        })
        .collect()
}

/// What a far end answers its next request with.
#[derive(Debug, Clone)]
enum Script {
    Unset,
    Whole {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    Stream {
        status: u16,
        headers: Vec<(String, String)>,
        writes: Vec<Vec<u8>>,
        /// False: the far end fails mid-stream (the connection is cut after the writes).
        complete: bool,
    },
    Session(Vec<Step>),
}

/// A scripted far end of one upstream dialect on loopback, keeping every request it received.
pub struct FarEnd {
    pub port: u16,
    ws: bool,
    script: Arc<Mutex<Script>>,
    card: Arc<Mutex<Option<Vec<u8>>>>,
    received: Arc<Mutex<Vec<Received>>>,
}

fn read_request(conn: &mut TcpStream) -> Option<Received> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        let n = conn.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.lines();
    let mut first = lines.next()?.split_whitespace();
    let (method, target) = (first.next()?.to_owned(), first.next()?.to_owned());
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let chunked = headers
        .iter()
        .any(|(name, value)| name == "transfer-encoding" && value.eq_ignore_ascii_case("chunked"));
    let length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buf[head_end..].to_vec();
    loop {
        let whole = if chunked {
            matches!(dechunk_partial(&body), (_, true))
        } else {
            body.len() >= length
        };
        if whole {
            break;
        }
        let n = conn.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    let body = if chunked {
        dechunk_partial(&body).0
    } else {
        body.truncate(length);
        body
    };
    Some(Received {
        method,
        target,
        headers,
        body,
        frames: Vec::new(),
        done: true,
        session: false,
    })
}

fn write_head(
    conn: &mut TcpStream,
    status: u16,
    headers: &[(String, String)],
    length: Option<usize>,
) {
    let mut head = format!("HTTP/1.1 {status} Scripted\r\nconnection: close\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    match length {
        Some(length) => head.push_str(&format!("content-length: {length}\r\n\r\n")),
        None => head.push_str("transfer-encoding: chunked\r\n\r\n"),
    }
    let _ = conn.write_all(head.as_bytes());
}

fn serve_http(
    mut conn: TcpStream,
    script: &Mutex<Script>,
    card: &Mutex<Option<Vec<u8>>>,
    received: &Mutex<Vec<Received>>,
) {
    let _ = conn.set_read_timeout(Some(WAIT));
    let _ = conn.set_nodelay(true);
    let Some(request) = read_request(&mut conn) else {
        return;
    };
    let discovery = request.is_discovery();
    received
        .lock()
        .expect("the far end's requests")
        .push(request);
    // Discovery remains available beside the operation script, including after approval.
    // Record these requests too: an unexpected discovery during a cell remains visible.
    let card = discovery
        .then(|| card.lock().expect("the far end's card").clone())
        .flatten();
    let script = match card {
        Some(body) => Script::Whole {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body,
        },
        None => script.lock().expect("the far end's script").clone(),
    };
    match script {
        Script::Whole {
            status,
            headers,
            body,
        } => {
            write_head(&mut conn, status, &headers, Some(body.len()));
            let _ = conn.write_all(&body);
        }
        Script::Stream {
            status,
            headers,
            writes,
            complete,
        } => {
            write_head(&mut conn, status, &headers, None);
            let _ = conn.flush();
            for write in writes {
                let mut chunk = format!("{:x}\r\n", write.len()).into_bytes();
                chunk.extend_from_slice(&write);
                chunk.extend_from_slice(b"\r\n");
                if conn.write_all(&chunk).and_then(|()| conn.flush()).is_err() {
                    return;
                }
            }
            if complete {
                let _ = conn.write_all(b"0\r\n\r\n");
            } else {
                let _ = conn.shutdown(std::net::Shutdown::Both);
                return;
            }
        }
        Script::Unset | Script::Session(_) => {
            let body =
                br#"{"error":"the xdialect far end has no answer scripted for this request"}"#;
            write_head(
                &mut conn,
                500,
                &[("content-type".to_owned(), "application/json".to_owned())],
                Some(body.len()),
            );
            let _ = conn.write_all(body);
        }
    }
    let _ = conn.flush();
}

async fn serve_ws(
    stream: tokio::net::TcpStream,
    script: Arc<Mutex<Script>>,
    received: Arc<Mutex<Vec<Received>>>,
) {
    use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
    #[allow(clippy::type_complexity)] // shape of a one-off test fixture; a named type adds nothing
    let head: Arc<Mutex<Option<(String, Vec<(String, String)>)>>> = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&head);
    #[allow(clippy::result_large_err)] // the handshake callback's Err type is fixed by tungstenite
    let callback = move |request: &Request, response: Response| {
        let headers = request
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_ascii_lowercase(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();
        *seen.lock().expect("the upgrade head") = Some((request.uri().to_string(), headers));
        Ok::<Response, ErrorResponse>(response)
    };
    let Ok(socket) = tokio_tungstenite::accept_hdr_async(stream, callback).await else {
        return;
    };
    let (target, headers) = head
        .lock()
        .expect("the upgrade head")
        .take()
        .unwrap_or_default();
    let slot = {
        let mut all = received.lock().expect("the far end's requests");
        all.push(Received {
            method: "GET".to_owned(),
            target,
            headers,
            body: Vec::new(),
            frames: Vec::new(),
            done: false,
            session: true,
        });
        all.len() - 1
    };
    // Hold the accepted session before the first step: its measured duration is at least that.
    tokio::time::sleep(SESSION_HOLD).await;
    let record = |frame: Vec<u8>| {
        received.lock().expect("the far end's requests")[slot]
            .frames
            .push(frame);
    };
    let plan = match script.lock().expect("the far end's script").clone() {
        Script::Session(plan) => plan,
        _ => Vec::new(),
    };
    let (mut sink, mut source) = socket.split();
    let mut open = true;
    for step in plan {
        if !open {
            break;
        }
        match step {
            Step::Send(event) => {
                open = sink.send(Message::text(event.to_string())).await.is_ok();
            }
            Step::Await(rule) => loop {
                match tokio::time::timeout(WAIT, source.next()).await {
                    Ok(Some(Ok(Message::Text(text)))) => {
                        let frame = StreamEvent {
                            name: None,
                            data: text.as_str().as_bytes().to_vec(),
                        };
                        let hit = frame_matches(&rule, &frame);
                        record(frame.data);
                        if hit {
                            break;
                        }
                    }
                    Ok(Some(Ok(Message::Close(_)) | Err(_)) | None) | Err(_) => {
                        open = false;
                        break;
                    }
                    Ok(Some(Ok(_))) => {}
                }
            },
        }
    }
    while open {
        match tokio::time::timeout(WAIT, source.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => record(text.as_str().as_bytes().to_vec()),
            Ok(Some(Ok(Message::Close(_)) | Err(_)) | None) | Err(_) => open = false,
            Ok(Some(Ok(_))) => {}
        }
    }
    received.lock().expect("the far end's requests")[slot].done = true;
}

async fn serve_grpc(
    stream: tokio::net::TcpStream,
    script: Arc<Mutex<Script>>,
    received: Arc<Mutex<Vec<Received>>>,
) {
    let Ok(mut connection) = h2::server::handshake(stream).await else {
        return;
    };
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        let script = script.lock().expect("the far end's script").clone();
        let received = Arc::clone(&received);
        tokio::spawn(async move {
            let (head, mut body) = request.into_parts();
            let slot = {
                let mut requests = received.lock().expect("the far end's requests");
                let slot = requests.len();
                requests.push(Received {
                    method: head.method.to_string(),
                    target: head
                        .uri
                        .path_and_query()
                        .map_or("/", |p| p.as_str())
                        .to_owned(),
                    headers: head
                        .headers
                        .iter()
                        .map(|(name, value)| {
                            (
                                name.to_string(),
                                String::from_utf8_lossy(value.as_bytes()).into_owned(),
                            )
                        })
                        .collect(),
                    ..Received::default()
                });
                slot
            };
            let operation = async {
                while let Some(data) = body.data().await {
                    let data = data.map_err(|e| e.to_string())?;
                    received.lock().expect("the far end's requests")[slot]
                        .body
                        .extend_from_slice(&data);
                    body.flow_control()
                        .release_capacity(data.len())
                        .map_err(|e| e.to_string())?;
                }
                body.trailers().await.map_err(|e| e.to_string())?;
                let (status, headers, writes, complete) = match script {
                    Script::Whole {
                        status,
                        headers,
                        body,
                    } => (status, headers, vec![body], true),
                    Script::Stream {
                        status,
                        headers,
                        writes,
                        complete,
                    } => (status, headers, writes, complete),
                    Script::Unset | Script::Session(_) => {
                        let response = http::Response::builder()
                            .status(500)
                            .body(())
                            .map_err(|e| e.to_string())?;
                        respond
                            .send_response(response, true)
                            .map_err(|e| e.to_string())?;
                        return Ok::<(), String>(());
                    }
                };
                let mut response = http::Response::builder().status(status);
                for (name, value) in headers {
                    response = response.header(name.as_str(), value.as_str());
                }
                let response = response.body(()).map_err(|e| e.to_string())?;
                let mut send = respond
                    .send_response(response, false)
                    .map_err(|e| e.to_string())?;
                for write in writes {
                    let mut bytes = bytes::Bytes::from(write);
                    while !bytes.is_empty() {
                        send.reserve_capacity(bytes.len());
                        let capacity = futures::future::poll_fn(|cx| send.poll_capacity(cx))
                            .await
                            .ok_or_else(|| "the gRPC response closed".to_owned())?
                            .map_err(|e| e.to_string())?;
                        let length = capacity.min(bytes.len());
                        if length > 0 {
                            send.send_data(bytes.split_to(length), false)
                                .map_err(|e| e.to_string())?;
                        }
                    }
                    // Let the connection transmit this cut before the next one (or a reset).
                    tokio::task::yield_now().await;
                }
                if complete {
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                    send.send_trailers(trailers).map_err(|e| e.to_string())?;
                } else {
                    send.send_reset(h2::Reason::INTERNAL_ERROR);
                }
                Ok(())
            };
            let _ = tokio::time::timeout(WAIT, operation).await;
            received.lock().expect("the far end's requests")[slot].done = true;
        });
    }
}

impl FarEnd {
    fn start(transport: Transport, runtime: &tokio::runtime::Runtime) -> FarEnd {
        let ws = transport == Transport::Ws;
        let script = Arc::new(Mutex::new(Script::Unset));
        let card = Arc::new(Mutex::new(None));
        let received = Arc::new(Mutex::new(Vec::new()));
        let port = if ws {
            let listener = runtime
                .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
                .expect("bind a WebSocket far end");
            let port = listener.local_addr().expect("its address").port();
            let (script, received) = (Arc::clone(&script), Arc::clone(&received));
            runtime.spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(serve_ws(stream, Arc::clone(&script), Arc::clone(&received)));
                }
            });
            port
        } else {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind a far end");
            let port = listener.local_addr().expect("its address").port();
            let (script, received) = (Arc::clone(&script), Arc::clone(&received));
            let card = Arc::clone(&card);
            let handle = runtime.handle().clone();
            std::thread::spawn(move || {
                for conn in listener.incoming().flatten() {
                    let (script, received) = (Arc::clone(&script), Arc::clone(&received));
                    let card = Arc::clone(&card);
                    let handle = handle.clone();
                    std::thread::spawn(move || {
                        // Discovery stays HTTP/1.1 on the same agent URL as its gRPC service.
                        let _ = conn.set_read_timeout(Some(WAIT));
                        if transport == Transport::Grpc {
                            let mut prefix = [0; 3];
                            let deadline = Instant::now() + WAIT;
                            loop {
                                match conn.peek(&mut prefix) {
                                    Ok(3) => break,
                                    Ok(0) | Err(_) => return,
                                    _ if Instant::now() >= deadline => return,
                                    _ => std::thread::sleep(std::time::Duration::from_millis(1)),
                                }
                            }
                            if &prefix == b"PRI" {
                                let _ = conn.set_nonblocking(true);
                                let _entered = handle.enter();
                                if let Ok(stream) = tokio::net::TcpStream::from_std(conn) {
                                    handle.spawn(serve_grpc(stream, script, received));
                                }
                                return;
                            }
                        }
                        serve_http(conn, &script, &card, &received);
                    });
                }
            });
            port
        };
        FarEnd {
            port,
            ws,
            script,
            card,
            received,
        }
    }

    /// The base URL a provider names this far end by.
    pub fn base_url(&self) -> String {
        let scheme = if self.ws { "ws" } else { "http" };
        format!("{scheme}://127.0.0.1:{}", self.port)
    }

    fn set(&self, script: Script) {
        *self.script.lock().expect("the far end's script") = script;
    }

    fn count(&self) -> usize {
        self.received.lock().expect("the far end's requests").len()
    }

    /// The requests received since `mark`, once every session among them has ended (or [`WAIT`]).
    fn since(&self, mark: usize) -> Vec<Received> {
        let deadline = Instant::now() + WAIT;
        loop {
            let got: Vec<Received> =
                self.received.lock().expect("the far end's requests")[mark..].to_vec();
            if got.iter().all(|r| r.done) || Instant::now() >= deadline {
                return got;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The checks: pure functions over what was captured
// ---------------------------------------------------------------------------------------------

/// The messages no pinned document defines as JSON (the llm corpus's `shapes.tsv` header says why),
/// each with the NEEDS row that holds it: the plane's own guard passes over these, by name, and
/// nothing else (busbar-plane-models `plane-models-plugin/tests/xdialect_table.rs` `UNPINNED`), and so
/// does this harness. Bedrock's InvokeModel bodies are a `blob` in botocore, defined only by each
/// model's prose page; an OpenAI transcription request is `multipart/form-data`; an OpenAI speech
/// answer is audio bytes. Every other fact, route, status, content type and bill of such a cell is
/// still judged.
const UNPINNED: &[(&str, &str, MessageKind, &str)] = &[
    (
        "bedrock",
        "embeddings",
        MessageKind::Request,
        "XD-2-BEDROCK-INVOKE",
    ),
    (
        "bedrock",
        "embeddings",
        MessageKind::Answer,
        "XD-2-BEDROCK-INVOKE",
    ),
    (
        "bedrock",
        "image",
        MessageKind::Request,
        "XD-2-BEDROCK-INVOKE",
    ),
    (
        "bedrock",
        "image",
        MessageKind::Answer,
        "XD-2-BEDROCK-INVOKE",
    ),
    (
        "bedrock",
        "rerank",
        MessageKind::Request,
        "XD-2-BEDROCK-INVOKE",
    ),
    (
        "bedrock",
        "rerank",
        MessageKind::Answer,
        "XD-2-BEDROCK-INVOKE",
    ),
    (
        "openai",
        "transcription",
        MessageKind::Request,
        "XD-2-MULTIPART",
    ),
    ("openai", "speech", MessageKind::Answer, "XD-2-AUDIO-BYTES"),
];

/// Whether no pinned document defines this message ([`UNPINNED`]).
pub fn unpinned(protocol: &str, op: &str, kind: MessageKind) -> bool {
    UNPINNED
        .iter()
        .any(|(p, o, k, _)| *p == protocol && *o == op && *k == kind)
}

/// THE GUARD of [`UNPINNED`]: a skip can never hide a pinned message. Every row names a message the
/// llm table's `shapes.tsv` defines NO shape for; the day the corpus pins one, this fails and the
/// row leaves the list, so that message is judged again.
pub fn unpinned_hides_no_shape() {
    let table = load_table("llm");
    let hidden: Vec<String> = UNPINNED
        .iter()
        .filter(|(protocol, op, kind, _)| table.shapes.has(protocol, op, *kind))
        .map(|(protocol, op, kind, needs)| format!("{protocol} {op} {kind:?} ({needs})"))
        .collect();
    assert!(
        hidden.is_empty(),
        "XDIALECT llm: UNPINNED skips messages shapes.tsv pins a shape for: {hidden:?}"
    );
}

/// A message held to its pinned shape, as [`Shapes::check`] holds it, but for the one requirement a
/// pinned document contradicts itself on, struck as the plane's guard strikes it (busbar-plane-models
/// `tests/vendor_spec.rs` `cohere_document`, `tests/xdialect_table.rs` `amend`): Cohere's
/// `EmbedByTypeResponse` lists `api_version` among its required members yet declares no such member,
/// and every `/v2/embed` example the document gives carries the version only as `meta.api_version`,
/// where `ApiMeta` defines it (as Cohere's service answers). The schema is open and constrains no
/// top-level `api_version`, so an answer without one is checked with that one requirement met;
/// everything else is checked as published.
pub fn documented(
    shapes: &Shapes,
    protocol: &str,
    op: &str,
    kind: MessageKind,
    message: &Value,
) -> Result<String, String> {
    if protocol == "cohere" && op == "embeddings" && kind == MessageKind::Answer {
        if let Some(members) = message
            .as_object()
            .filter(|_| json::pointer(message, "/api_version").is_none())
        {
            let mut struck = Map::new();
            for (name, member) in members.iter() {
                struck.insert(name.clone(), member.clone());
            }
            struck.insert("api_version".to_owned(), Value::from("struck"));
            return shapes.check(protocol, op, kind, &Value::from(struck));
        }
    }
    if protocol == "openai" && op == "embeddings" && kind == MessageKind::Answer {
        if let Some(read) = base64_embeddings_read(message) {
            return shapes.check(protocol, op, kind, &read);
        }
    }
    shapes.check(protocol, op, kind, message)
}

/// OpenAI's pinned document contradicts itself on one message too: `CreateEmbeddingRequest` offers
/// `encoding_format: base64`, yet `CreateEmbeddingResponse` types every `data[].embedding` as the float
/// array alone (the plane's guard amends the same: busbar-plane-models `tests/xdialect_table.rs`
/// `amend_openai_embeddings`). An answer whose embeddings are strings is checked with each one read as
/// the vector it encodes, only when it is canonical standard base64 of whole little-endian f32s (else
/// `None`: the answer is checked as published and fails). Everything else is checked as published.
fn base64_embeddings_read(message: &Value) -> Option<Value> {
    let items = message["data"].as_array()?;
    let mut encoded = false;
    let mut data = Vec::new();
    for item in items.iter() {
        let mut read = Map::new();
        for (name, member) in item.as_object()?.iter() {
            read.insert(name.clone(), member.clone());
        }
        if let Some(text) = item["embedding"].as_str() {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(text)
                .ok()?;
            if bytes.is_empty() || bytes.len() % 4 != 0 {
                return None;
            }
            let vector: Vec<Value> = bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|f| {
                    json::Number::from_f64(f64::from(f32::from_le_bytes([f[0], f[1], f[2], f[3]])))
                        .map(Value::Number)
                })
                .collect::<Option<_>>()?;
            read.insert("embedding".to_owned(), Value::from(vector));
            encoded = true;
        }
        data.push(Value::from(read));
    }
    if !encoded {
        return None;
    }
    let mut whole = Map::new();
    for (name, member) in message.as_object()?.iter() {
        whole.insert(name.clone(), member.clone());
    }
    whole.insert("data".to_owned(), Value::from(data));
    Some(Value::from(whole))
}

/// CHECK 1. Every message the caller sends is valid against the caller's pinned request shape. A
/// failure is a bad case.
pub fn caller_request_valid(shapes: &Shapes, cell: &Cell, messages: &[Value]) -> Vec<Fault> {
    if unpinned(&cell.caller, &cell.op, MessageKind::Request) {
        return Vec::new();
    }
    messages
        .iter()
        .enumerate()
        .filter_map(|(at, message)| {
            shapes
                .check(&cell.caller, &cell.op, MessageKind::Request, message)
                .err()
                .map(|why| {
                    Fault::case(
                        1,
                        format!("the caller's request (message {at}) is not {}'s documented request: {why}", cell.caller),
                    )
                })
        })
        .collect()
}

/// The upstream's route: a method and a path template.
#[derive(Debug, Clone)]
pub struct Route {
    pub method: String,
    pub template: String,
}

impl Route {
    fn parse(text: &str) -> Result<Route, String> {
        let (method, template) = text
            .split_once(' ')
            .filter(|(m, t)| !m.is_empty() && t.starts_with('/'))
            .ok_or_else(|| format!("`{text}` is not `METHOD /template`"))?;
        Ok(Route {
            method: method.to_owned(),
            template: template.to_owned(),
        })
    }

    fn admits(&self, received: &Received) -> bool {
        let path = received.target.split('?').next().unwrap_or_default();
        received.method.eq_ignore_ascii_case(&self.method)
            && route_params(&self.template, path).is_some()
    }
}

/// CHECK 2. The far end of the upstream dialect, and only it, was dialled; each request it
/// received is on the upstream's route and valid against its pinned request shape; none carries
/// a caller credential.
pub fn upstream_request_valid(
    shapes: &Shapes,
    cell: &Cell,
    route: &Route,
    received: &[Received],
    elsewhere: &[String],
    credentials: &[String],
) -> Vec<Fault> {
    let mut faults = Vec::new();
    if received.is_empty() {
        faults.push(Fault::product(
            2,
            format!("the {} far end was never dialled", cell.upstream),
        ));
    }
    for other in elsewhere {
        faults.push(Fault::product(
            2,
            format!("the request was sent to the {other} far end"),
        ));
    }
    for (at, request) in received.iter().enumerate() {
        if !route.admits(request) {
            faults.push(Fault::product(
                2,
                format!(
                    "the far end received `{} {}`; {}'s route is `{} {}`",
                    request.method, request.target, cell.upstream, route.method, route.template
                ),
            ));
        }
        let messages: Vec<Value> = if request.is_grpc() {
            match request.proto_request(shapes, cell) {
                Ok(message) => vec![message],
                Err(why) => {
                    faults.push(Fault::product(
                        2,
                        format!("request {at} to the far end is not documented protobuf: {why}"),
                    ));
                    Vec::new()
                }
            }
        } else if request.multipart_type().is_some()
            && unpinned(&cell.upstream, &cell.op, MessageKind::Request)
        {
            // A `multipart/form-data` request (RFC 7578) no pinned document defines as JSON: its
            // facts are read from its `form` (check 4).
            Vec::new()
        } else if !request.session {
            match json::parse_value(&request.body) {
                Ok(body) => vec![body],
                // No body: a GET's, or one of an operation whose dialect documents no request body
                // (shapes.tsv states no request shape for it: A2A HTTP+JSON GetTask, CancelTask,
                // SubscribeToTask). A body there is still judged against what is documented.
                Err(_)
                    if request.body.is_empty()
                        && (request.method == "GET"
                            || !shapes.has(&cell.upstream, &cell.op, MessageKind::Request)) =>
                {
                    Vec::new()
                }
                Err(_) => {
                    faults.push(Fault::product(
                        2,
                        format!("request {at} to the far end is not JSON"),
                    ));
                    Vec::new()
                }
            }
        } else {
            request
                .frames
                .iter()
                .filter_map(|frame| json::parse_value(frame).ok())
                .collect()
        };
        let pinned = !unpinned(&cell.upstream, &cell.op, MessageKind::Request);
        for message in messages.iter().filter(|_| pinned) {
            if let Err(why) = documented(
                shapes,
                &cell.upstream,
                &cell.op,
                MessageKind::Request,
                message,
            ) {
                faults.push(Fault::product(
                    2,
                    format!(
                        "the request the far end received is not {}'s documented request: {why}",
                        cell.upstream
                    ),
                ));
            }
        }
        let bytes = request.all_bytes();
        if credentials
            .iter()
            .filter(|c| !c.is_empty())
            .any(|c| bytes.windows(c.len()).any(|w| w == c.as_bytes()))
        {
            // The credential itself is never printed.
            faults.push(Fault::product(2, "a caller credential reached the far end"));
        }
    }
    faults
}

/// What the caller's document says a served answer is.
#[derive(Debug, Clone)]
pub struct AnswerExpect {
    pub status: u16,
    /// The media type, lower case.
    pub content_type: Option<String>,
}

/// The messages of one side of an answer, and the kind of message its document defines them as.
#[derive(Debug, Clone, Copy)]
pub struct Messages<'a> {
    pub items: &'a [Value],
    pub kind: MessageKind,
}

/// The two events Anthropic's streaming guide documents outside the pinned `MessageStreamEvent`
/// union, each under its own SSE event name: `ping` (exactly `{"type":"ping"}`) and `error` (the
/// document's own `ErrorResponse`). Real Anthropic streams carry them and the plane writes them on a
/// translated Anthropic stream (busbar-plane-models docs/protocols.md:398-405, "Spec fidelity").
/// `Some(verdict)` for such a frame of an Anthropic caller's stream; `None` for every other frame,
/// which still holds to the union.
fn streaming_guide_event(
    shapes: &Shapes,
    cell: &Cell,
    name: Option<&str>,
    event: &Value,
) -> Option<Result<(), String>> {
    if cell.caller != "anthropic" {
        return None;
    }
    match name {
        Some("ping") => {
            let exact =
                json::to_vec(event).ok().as_deref() == Some(br#"{"type":"ping"}"#.as_slice());
            exact.then_some(Ok(()))
        }
        Some("error") => Some(
            shapes
                .check(&cell.caller, &cell.op, MessageKind::Error, event)
                .map(|_| ()),
        ),
        _ => None,
    }
}

/// CHECK 3. The scripted upstream answer is the upstream's documented answer (a bad case if
/// not); the status, content type and every message the caller read are the caller's.
pub fn answer_valid(
    shapes: &Shapes,
    cell: &Cell,
    scripted: Messages<'_>,
    read: &Answered,
    expect: &AnswerExpect,
    caller_read: Messages<'_>,
) -> Vec<Fault> {
    let (scripted_kind, read_kind) = (scripted.kind, caller_read.kind);
    let mut faults = Vec::new();
    let scripted_pinned = !unpinned(&cell.upstream, &cell.op, scripted_kind);
    for message in scripted.items.iter().filter(|_| scripted_pinned) {
        if let Err(why) = documented(shapes, &cell.upstream, &cell.op, scripted_kind, message) {
            faults.push(Fault::case(
                3,
                format!(
                    "the scripted {} answer is not its documented {}: {why}",
                    cell.upstream,
                    scripted_kind.word()
                ),
            ));
        }
    }
    if read.status != expect.status {
        faults.push(Fault::product(
            3,
            format!(
                "the caller read status {}, {}'s served answer is {}: {}",
                read.status,
                cell.caller,
                expect.status,
                String::from_utf8_lossy(&read.body)
            ),
        ));
        return faults;
    }
    if let Some(want) = &expect.content_type {
        if read.media_type().as_deref() != Some(want.as_str()) {
            faults.push(Fault::product(
                3,
                format!(
                    "the caller read content type {:?}, its document's is {want}",
                    read.header("content-type")
                ),
            ));
        }
    }
    let read_pinned = !unpinned(&cell.caller, &cell.op, read_kind);
    for message in caller_read.items.iter().filter(|_| read_pinned) {
        if let Err(why) = documented(shapes, &cell.caller, &cell.op, read_kind, message) {
            faults.push(Fault::product(
                3,
                format!(
                    "the answer the caller read is not {}'s documented {}: {why}; it read {}",
                    cell.caller,
                    read_kind.word(),
                    String::from_utf8_lossy(&read.body)
                ),
            ));
        }
    }
    faults
}

/// Whether the audit log holds a row of `action` for the unit `unit`.
pub fn audited(audit: &[Value], action: &str, unit: Option<&str>) -> bool {
    unit.is_some_and(|unit| {
        audit.iter().any(|row| {
            row["action"].as_str() == Some(action) && row["request_id"].as_str() == Some(unit)
        })
    })
}

/// Every AUDIT_DEGRADED row of the unit `unit` on `node` (outcome `degraded`, newest first). The
/// admin audit read filters by action, not verdict, so the page is read whole and filtered here.
///
/// Read after the unit's sealed record is readable (the caller waited for it, up to [`WAIT`]),
/// this is the unit's WHOLE set, so its exactness is judged on one read, never on a timing: the
/// root hands a unit's audit rows to the admin audit queue as its line is first staged, before
/// any reader can see its record (PERF-1-AUDIT C.2, "a unit's evidence precedes its record"), and
/// `GET /audit` drains that queue before it reads. A read that fails is an error, never an empty
/// set.
pub fn degraded_rows(node: &Node, unit: Option<&str>) -> Result<Vec<Value>, String> {
    const PATH: &str = "/api/v1/admin/audit?limit=1000";
    let reply = node.operator("GET", PATH, None);
    if reply.status != 200 {
        return Err(format!(
            "GET {PATH} answered {}: {}",
            reply.status,
            reply.text()
        ));
    }
    let page = json::parse_value(&reply.body)
        .map_err(|_| format!("GET {PATH} is not JSON: {}", reply.text()))?;
    let items = page["items"]
        .as_array()
        .ok_or_else(|| format!("GET {PATH} carries no `items`: {page}"))?;
    Ok(items
        .iter()
        .filter(|row| {
            row["outcome"].as_str() == Some("degraded")
                && unit.is_some()
                && row["request_id"].as_str() == unit
        })
        .cloned()
        .collect())
}

/// The degraded row a plane's unreadable usage leaves (BUSBAR-5046).
const PLANE_USAGE_UNREAD: &str = "plane-usage-unread";

/// CHECK 4, exactness. The AUDIT_DEGRADED rows of a served unit are exactly the actions its case
/// declares dropped for the pair: a declared drop with no row is reported by the fact check; here a
/// row the case never declared (an undeclared drop, or a degraded row for a case that drops
/// nothing) is a fault. The action spelling is the case's own (`dropped[].audit`). One row is no
/// drop: `plane-usage-unread` (BUSBAR-5046) is the plane's statement that the far end's usage could
/// not be read (SDK rc.2 LEDGER_UNREAD), expected of a case that bills no unit on this upstream (its
/// far end states no readable usage); a case that bills units and carries it is still a fault.
fn degraded_equal(
    case: &Case,
    caller: &str,
    upstream: &str,
    scripted_env: &Value,
    audit: &[Value],
    unit: Option<&str>,
) -> Vec<Fault> {
    let mut declared: BTreeSet<&str> = case
        .dropped
        .iter()
        .filter(|d| d.caller == caller && d.upstream == upstream)
        .map(|d| d.audit.as_str())
        .collect();
    if case.units_for(upstream).is_empty() {
        declared.insert(PLANE_USAGE_UNREAD);
    }
    // Each action seen, with its rows (printed with the fault: the row says what was dropped).
    let mut seen: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
    for row in audit {
        if row["request_id"].as_str() == unit && unit.is_some() {
            if let Some(action) = row["action"].as_str() {
                seen.entry(action).or_default().push(row);
            }
        }
    }
    // A case that bills no unit on this upstream, whose far end states a usage count the plane cannot
    // read (below zero), REQUIRES the row: allowing it alone cannot tell a count stated unread from one
    // billed as nothing, silently (the gemini-decisions `openai-unreadable` cell).
    let mut faults = Vec::new();
    let stated = &scripted_env["body"]["usage"];
    if case.units_for(upstream).is_empty()
        && unreadable_count(stated)
        && !seen.contains_key(PLANE_USAGE_UNREAD)
    {
        faults.push(Fault::product(
            4,
            format!("{upstream}'s answer states an unreadable usage count ({stated}) and the case bills no unit, but the unit carries no AUDIT_DEGRADED row `{PLANE_USAGE_UNREAD}`: the count was billed as nothing, not stated unread"),
        ));
    }
    faults.extend(seen.iter()
        .filter(|(action, _)| !declared.contains(**action))
        .map(|(action, rows)| {
            let rows: Vec<String> = rows.iter().map(|row| row.to_string()).collect();
            Fault::product(
                4,
                format!(
                    "the unit carries an AUDIT_DEGRADED row `{action}` that the case does not declare dropped for {caller} to {upstream} ({}): {}",
                    if declared.is_empty() {
                        "it declares no drop".to_owned()
                    } else {
                        format!("it declares {declared:?}")
                    },
                    rows.join(" ; ")
                ),
            )
        }));
    faults
}

/// Whether a far end's stated `usage` holds a count no plane can read: a number below zero.
fn unreadable_count(usage: &Value) -> bool {
    if let Some(object) = usage.as_object() {
        object.iter().any(|(_, member)| unreadable_count(member))
    } else if let Some(items) = usage.as_array() {
        items.iter().any(unreadable_count)
    } else {
        usage.as_f64().is_some_and(|n| n < 0.0)
    }
}

fn fact_value<'v>(env: &'v Value, pointer: &str) -> Option<&'v Value> {
    json::pointer(env, pointer)
}

/// One exchange as check 4 sees it: the four envelopes and what the unit left behind.
#[derive(Debug, Clone, Copy)]
pub struct Exchange<'a> {
    /// The request the caller sent.
    pub caller_env: &'a Value,
    /// The request the far end received (none when it was never dialled).
    pub upstream_env: Option<&'a Value>,
    /// The answer the far end was scripted to send.
    pub scripted_env: &'a Value,
    /// The answer the caller read (none when it was not one).
    pub answer_env: Option<&'a Value>,
    /// Every AUDIT_DEGRADED row of the unit (outcome `degraded`, `request_id` the unit): a served
    /// cell holds exactly the rows its case declares dropped.
    pub audit: &'a [Value],
    /// The unit's id (`X-Request-Id`), which an audit row names.
    pub unit: Option<&'a str>,
}

/// CHECK 4, a served row. The fact table both ways: every fact of the source sits at the
/// destination's pointer with the destination's value (carried), or is named dropped for the pair
/// with its documentation line and audited; no caller leaf is uncovered (the case is incomplete);
/// no upstream leaf is unexplained by a carried fact or a `set` entry (invented). Answer facts are
/// held on whole rows (a stream's content is check 5's).
pub fn semantics(cell: &Cell, case: &Case, seen: &Exchange<'_>) -> Vec<Fault> {
    let Exchange {
        caller_env,
        upstream_env,
        scripted_env,
        answer_env,
        audit,
        unit,
    } = *seen;
    let (c, u) = (cell.caller.as_str(), cell.upstream.as_str());
    let mut faults = Vec::new();
    let mut explained: Vec<String> = case
        .set
        .get(u)
        .map(|entries| entries.iter().map(|e| e.at.clone()).collect())
        .unwrap_or_default();
    // A file part's filename is framing, judged below by its own rule (RULED 2A-sec 19:53 (4)).
    let mut caller_cover: Vec<String> = file_names(caller_env)
        .into_iter()
        .map(|(at, _)| at)
        .collect();
    let dropped_check = |fact: &str, faults: &mut Vec<Fault>| {
        match case.dropped_for(fact, c, u) {
        None => faults.push(Fault::product(
            4,
            format!("fact `{fact}` has no place in {u} and the case does not name it dropped: a silent drop"),
        )),
        Some(dropped) => {
            if !audited(audit, &dropped.audit, unit) {
                faults.push(Fault::product(
                    4,
                    format!("fact `{fact}` is dropped but the unit carries no `{}` audit row", dropped.audit),
                ));
            }
        }
    }
    };
    for fact in &case.facts {
        let (source, dest, source_env, dest_env) = match fact.on {
            Side::Request => (c, u, caller_env, upstream_env),
            Side::Answer => {
                if cell.mode != Mode::Whole {
                    continue;
                }
                (u, c, scripted_env, answer_env)
            }
        };
        if fact.on == Side::Request {
            if let Some(at) = fact.at.get(c).filter(|at| at.as_str() != AT_ROUTE) {
                caller_cover.push(at.clone());
            }
        }
        let Some(source_at) = fact.at.get(source) else {
            continue;
        };
        let carried = if source_at == AT_ROUTE {
            fact.value.get(source).cloned()
        } else {
            fact_value(source_env, source_at).cloned()
        };
        let Some(carried) = carried else {
            faults.push(Fault::case(
                4,
                format!(
                    "fact `{}` is not at {source_at} in {source}'s spelling",
                    fact.id
                ),
            ));
            continue;
        };
        let Some(dest_env) = dest_env else {
            continue;
        };
        match fact.at.get(dest) {
            None => dropped_check(&fact.id, &mut faults),
            Some(at) if at == AT_ROUTE => {}
            Some(at) => {
                if fact.on == Side::Request {
                    explained.push(at.clone());
                }
                let want = fact.value.get(dest).unwrap_or(&carried);
                match fact_value(dest_env, at) {
                    None => faults.push(Fault::product(
                        4,
                        format!("fact `{}` was not carried: {dest} has nothing at {at}", fact.id),
                    )),
                    Some(got) if !same(got, want) => faults.push(Fault::product(
                        4,
                        format!("fact `{}` reached {dest} as {got} at {at}; {dest}'s spelling is {want}", fact.id),
                    )),
                    Some(_) => {}
                }
            }
        }
    }
    let mut caller_leaves = Vec::new();
    leaves(caller_env, "", &mut caller_leaves);
    for leaf in caller_leaves {
        if !caller_cover.iter().any(|by| covers(by, &leaf)) {
            faults.push(Fault::case(
                4,
                format!(
                    "{c}'s request member {leaf} is covered by no fact (the case is incomplete)"
                ),
            ));
        }
    }
    if let Some(upstream_env) = upstream_env {
        if let Some(entries) = case.set.get(u) {
            for entry in entries {
                if let Some(want) = &entry.value {
                    match fact_value(upstream_env, &entry.at) {
                        Some(got) if same(got, want) => {}
                        got => faults.push(Fault::product(
                            4,
                            format!("{u}'s request has {got:?} at {}; the configuration sets {want} ({})", entry.at, entry.why),
                        )),
                    }
                }
            }
        }
        // RULED 2A-sec 19:53 (4): a caller's own filename is carried unchanged; where the caller's
        // dialect has none, the writer states a fixed name whose extension is the stated type's.
        for (at, part) in file_names(upstream_env) {
            explained.push(at.clone());
            let got = fact_value(upstream_env, &at)
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if let Some(own) = fact_value(caller_env, &at).and_then(|v| v.as_str()) {
                if got != own {
                    faults.push(Fault::product(
                        4,
                        format!("the caller's filename {own:?} reached {u} as {got:?} at {at}: a caller's own filename is carried unchanged"),
                    ));
                }
                continue;
            }
            let stated = fact_value(upstream_env, &format!("{part}/content_type"))
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let named = Path::new(got).extension().and_then(|e| e.to_str());
            match extension_of(stated) {
                Some(want) if named.is_some_and(|e| e.eq_ignore_ascii_case(want)) => {}
                want => faults.push(Fault::product(
                    4,
                    format!("{u}'s file part is named {got:?} at {at}; with no caller filename its extension is the stated type's ({stated} is .{})", want.unwrap_or("?")),
                )),
            }
        }
        let mut upstream_leaves = Vec::new();
        leaves(upstream_env, "", &mut upstream_leaves);
        for leaf in upstream_leaves {
            if !explained.iter().any(|by| covers(by, &leaf)) {
                faults.push(Fault::product(
                    4,
                    format!("{u}'s request carries {leaf}, which no carried fact and no `set` entry explains: invented"),
                ));
            }
        }
    }
    faults.extend(degraded_equal(case, c, u, scripted_env, audit, unit));
    faults
}

/// Where a dialect's error body holds its kind and its words (no kind pointer for a dialect whose
/// error body carries no kind: the table's `-`).
#[derive(Debug, Clone)]
pub struct ErrorAt {
    pub kind: Option<String>,
    pub words: String,
}

/// The classes a sealed unit record bills, each count as its decimal text.
pub fn classes(record: &Value) -> BTreeMap<String, String> {
    record["usage"]["classes"]
        .as_object()
        .map(|object| {
            object
                .iter()
                .map(|(class, count)| {
                    let text = count
                        .as_str()
                        .map(str::to_owned)
                        .or_else(|| json::number_text(count))
                        .unwrap_or_default();
                    (class.to_owned(), text)
                })
                .collect()
        })
        .unwrap_or_default()
}

/// What a request left behind: how often the far ends were dialled, the key's sealed records and
/// the audit rows read for its unit.
#[derive(Debug, Clone, Copy)]
pub struct Aftermath<'a> {
    pub dialled: usize,
    pub records: &'a [Value],
    pub audit: &'a [Value],
}

/// CHECK 4, a refused row. The documented status and error in the caller's error shape, nothing
/// dialled, no unit billed, the documented audit action.
pub fn refusal_holds(
    shapes: &Shapes,
    cell: &Cell,
    refusal: &Refusal,
    read: &Answered,
    error_at: Option<&ErrorAt>,
    after: &Aftermath<'_>,
) -> Vec<Fault> {
    let mut faults = Vec::new();
    if read.status != refusal.status {
        faults.push(Fault::product(
            4,
            format!(
                "refused with status {}, the table's refusal is {}",
                read.status, refusal.status
            ),
        ));
    }
    match json::parse_value(&read.body) {
        Err(_) => faults.push(Fault::product(4, "the refusal's body is not JSON")),
        Ok(body) => {
            if let Err(why) = shapes.check(&cell.caller, &cell.op, MessageKind::Error, &body) {
                faults.push(Fault::product(
                    4,
                    format!(
                        "the refusal is not {}'s documented error: {why}",
                        cell.caller
                    ),
                ));
            }
            error_words_hold(cell, refusal, &body, error_at, &mut faults);
        }
    }
    faults.extend(unbilled_holds(refusal, after));
    faults
}

/// The refusal's kind and words where the caller dialect's error document holds them.
fn error_words_hold(
    cell: &Cell,
    refusal: &Refusal,
    body: &Value,
    error_at: Option<&ErrorAt>,
    faults: &mut Vec<Fault>,
) {
    let Some(at) = error_at else {
        faults.push(Fault::case(
            4,
            format!("the case states no `error` pointers for {}", cell.caller),
        ));
        return;
    };
    // The table's `-` kind: the caller dialect's error document states no kind
    // (nanojev's `{"error": ...}`), so the refusal must carry none.
    let stated = (refusal.kind != "-").then_some(refusal.kind.as_str());
    match at.kind.as_deref() {
        // No kind pointer: only a `-` row's dialect states none.
        None => {
            if let Some(stated) = stated {
                faults.push(Fault::case(
                    4,
                    format!(
                        "the case states no `error.kind` pointer for {}, whose refusal's kind is {stated}",
                        cell.caller
                    ),
                ));
            }
        }
        Some(kind_at) => {
            let kind = json::pointer(body, kind_at).and_then(|v| v.as_str());
            if kind != stated {
                faults.push(Fault::product(
                    4,
                    format!(
                        "the refusal's kind is {kind:?}, the table's is {}",
                        refusal.kind
                    ),
                ));
            }
        }
    }
    let words = json::pointer(body, &at.words).and_then(|v| v.as_str());
    if words != Some(refusal.words.as_str()) {
        faults.push(Fault::product(
            4,
            format!(
                "the refusal says {words:?}, the table's words are {:?}",
                refusal.words
            ),
        ));
    }
}

/// CHECK 4, a refused row of a gRPC caller (`transport: grpc`). gRPC states a refusal in its
/// status, not in an HTTP status and a JSON body (gRPC over HTTP/2: `:status 200`, then
/// `grpc-status`, `grpc-message` and `grpc-status-details-bin` closing the call, no message):
/// the table's `<status> <kind>` is answered the gRPC status the caller's `error.grpc_status`
/// names for it (the plane's documented mapping, A2A 1.0 section 5.4 for A2A), `grpc-message`
/// says the table's words, and the status details (a `google.rpc.Status`, read here as ProtoJSON)
/// state the same code and words and hold the kind and words where `error` points. Then, as
/// every refusal: nothing dialled, no unit billed, the documented audit action.
pub fn grpc_refusal_holds(
    cell: &Cell,
    refusal: &Refusal,
    read: &Answered,
    error_at: Option<&ErrorAt>,
    grpc_status: &Value,
    after: &Aftermath<'_>,
) -> Vec<Fault> {
    let mut faults = Vec::new();
    if read.status != 200 {
        faults.push(Fault::product(
            4,
            format!(
                "a gRPC refusal is answered HTTP 200 with its status in grpc-status; read {}",
                read.status
            ),
        ));
    }
    if !read
        .media_type()
        .is_some_and(|media| media.starts_with("application/grpc"))
    {
        faults.push(Fault::product(
            4,
            format!(
                "the gRPC refusal's content type is {:?}, not application/grpc",
                read.header("content-type")
            ),
        ));
    }
    if !read.body.is_empty() {
        faults.push(Fault::product(
            4,
            "a gRPC refusal carries no response message",
        ));
    }
    let documented = format!("{} {}", refusal.status, refusal.kind);
    match grpc_status[documented.as_str()].as_u64() {
        None => faults.push(Fault::case(
            4,
            format!(
                "the case's `error.grpc_status` for {} names no gRPC status for the refusal `{documented}`",
                cell.caller
            ),
        )),
        Some(code) => {
            if read.grpc_status.as_deref() != Some(code.to_string().as_str()) {
                faults.push(Fault::product(
                    4,
                    format!(
                        "the gRPC refusal closed with grpc-status {:?}, the table's `{documented}` is {code}",
                        read.grpc_status
                    ),
                ));
            }
        }
    }
    let message = read.grpc_message.as_deref().map(percent_decode);
    if message.as_deref() != Some(refusal.words.as_str()) {
        faults.push(Fault::product(
            4,
            format!(
                "the gRPC refusal's grpc-message says {message:?}, the table's words are {:?}",
                refusal.words
            ),
        ));
    }
    let details = read
        .grpc_details
        .as_deref()
        .ok_or_else(|| "the gRPC refusal carries no grpc-status-details-bin".to_owned())
        .and_then(|text| {
            base64::engine::general_purpose::STANDARD_NO_PAD
                .decode(text.trim().trim_end_matches('='))
                .map_err(|_| "the gRPC refusal's grpc-status-details-bin is not base64".to_owned())
        })
        .and_then(|bytes| rpc_status_json(&bytes));
    match details {
        Err(why) => faults.push(Fault::product(4, why)),
        Ok(status) => {
            let code = status["code"].as_u64().unwrap_or(0).to_string();
            if read.grpc_status.as_deref() != Some(code.as_str()) {
                faults.push(Fault::product(
                    4,
                    format!(
                        "the gRPC refusal's status details state code {code}, its grpc-status is {:?}",
                        read.grpc_status
                    ),
                ));
            }
            if status["message"].as_str() != message.as_deref() {
                faults.push(Fault::product(
                    4,
                    format!(
                        "the gRPC refusal's status details say {:?}, its grpc-message {message:?}",
                        status["message"].as_str()
                    ),
                ));
            }
            error_words_hold(cell, refusal, &status, error_at, &mut faults);
        }
    }
    faults.extend(unbilled_holds(refusal, after));
    faults
}

/// A caller spelling's `error.document` naming core's own answer before admission.
pub const CORE_DOCUMENT: &str = "core";

/// CHECK 4, a refused row of a caller core answers before admission (`error.document: core`: a
/// delivery with no verified signature on a signed route never reaches the plane). The HTTP status
/// is the table's, the answer is core's one unverified answer byte for byte
/// ([`super::UNVERIFIED_BODY`], `application/json`), nothing is dialled and no unit is sealed
/// (core opens none); a documented audit action must be written with no unit. The row's kind and
/// words are the plane's own refusal of such a caller, held by the plane's own table test: core's
/// answer names none of them, so they are not read here.
pub fn core_refusal_holds(refusal: &Refusal, read: &Answered, after: &Aftermath<'_>) -> Vec<Fault> {
    let mut faults = Vec::new();
    if read.status != refusal.status {
        faults.push(Fault::product(
            4,
            format!(
                "refused with status {}, the table's refusal is {}",
                read.status, refusal.status
            ),
        ));
    }
    if read.body != super::UNVERIFIED_BODY {
        faults.push(Fault::product(
            4,
            format!(
                "the refusal is not core's one unverified answer: {:?}",
                String::from_utf8_lossy(&read.body)
            ),
        ));
    }
    if read.media_type().as_deref() != Some("application/json") {
        faults.push(Fault::product(
            4,
            format!(
                "core's refusal's content type is {:?}, not application/json",
                read.header("content-type")
            ),
        ));
    }
    if after.dialled > 0 {
        faults.push(Fault::product(
            4,
            format!(
                "a refusal core answers before admission dialled the far ends {} time(s)",
                after.dialled
            ),
        ));
    }
    if !after.records.is_empty() {
        faults.push(Fault::product(
            4,
            format!(
                "a refusal core answers before admission sealed {} unit record(s)",
                after.records.len()
            ),
        ));
    }
    if let Some(action) = &refusal.audit {
        if !after
            .audit
            .iter()
            .any(|row| row["action"].as_str() == Some(action.as_str()))
        {
            faults.push(Fault::product(
                4,
                format!("the refusal wrote no `{action}` audit row"),
            ));
        }
    }
    faults
}

/// CHECKS 2 AND 3, a served row the plane answers itself (upstream spelling `local: true`, the
/// OpenAI webhook receiver's acknowledgement): the far ends are never dialled, the answer is the
/// caller's mode `status` (default 200) with the caller's `local_answer` as its JSON body, and no
/// unit is sealed.
pub fn local_answer_holds(
    side: &Value,
    read: &Answered,
    dialled: usize,
    records: &[Value],
) -> Vec<Fault> {
    let mut faults = Vec::new();
    if side["local_answer"].is_null() {
        return vec![Fault::case(
            3,
            "a row the plane answers itself states its `local_answer`",
        )];
    }
    if dialled > 0 {
        faults.push(Fault::product(
            2,
            format!("a row the plane answers itself dialled the far ends {dialled} time(s)"),
        ));
    }
    let status = side["status"]
        .as_u64()
        .and_then(|s| u16::try_from(s).ok())
        .unwrap_or(200);
    if read.status != status {
        faults.push(Fault::product(
            3,
            format!(
                "the plane's own answer has status {}, the case's is {status}: {}",
                read.status,
                String::from_utf8_lossy(&read.body)
            ),
        ));
    }
    if read.media_type().as_deref() != Some("application/json") {
        faults.push(Fault::product(
            3,
            format!(
                "the plane's own answer's content type is {:?}, not application/json",
                read.header("content-type")
            ),
        ));
    }
    match json::parse_value(&read.body) {
        Ok(body) if body == side["local_answer"] => {}
        _ => faults.push(Fault::product(
            3,
            format!(
                "the plane's own answer is {:?}, the case's `local_answer` is {}",
                String::from_utf8_lossy(&read.body),
                side["local_answer"]
            ),
        )),
    }
    if !records.is_empty() {
        faults.push(Fault::product(
            3,
            format!(
                "a row the plane answers itself sealed {} unit record(s)",
                records.len()
            ),
        ));
    }
    faults
}

/// A caller spelling's `error.document` naming the AIP-193 error representation.
const AIP_193: &str = "AIP-193";

/// The `@type` of a `google.rpc.ErrorInfo` detail.
const ERROR_INFO: &str = "type.googleapis.com/google.rpc.ErrorInfo";

/// CHECK 4, a refused row of a caller whose errors are AIP-193 (`error.document: AIP-193`; A2A 1.0
/// section 11.6 for HTTP+JSON, RULING XD-A2A-GRPC-REST (i)). The body is `{"error": Status}`: the
/// HTTP status and `error.code` are the table's status, `error.status` the google.rpc code the case
/// maps the table's `<status> <kind>` to (`error.google_rpc`), `error.message` the table's words.
/// Where that map names a `reason` (an A2A-specific error) `error.details` carries exactly one
/// `google.rpc.ErrorInfo` with that reason and the map's `domain`; where it names none (the
/// gateway's own refusal, no A2A error) the details carry no ErrorInfo: no reason is invented for
/// it. Then, as every refusal: nothing dialled, no unit billed, the documented audit action.
pub fn aip193_refusal_holds(
    cell: &Cell,
    refusal: &Refusal,
    read: &Answered,
    google_rpc: &Value,
    after: &Aftermath<'_>,
) -> Vec<Fault> {
    let mut faults = Vec::new();
    if read.status != refusal.status {
        faults.push(Fault::product(
            4,
            format!(
                "refused with status {}, the table's refusal is {}",
                read.status, refusal.status
            ),
        ));
    }
    let documented = format!("{} {}", refusal.status, refusal.kind);
    let row = &google_rpc[documented.as_str()];
    let Some(code_word) = row["status"].as_str() else {
        faults.push(Fault::case(
            4,
            format!(
                "the case's `error.google_rpc` for {} maps no google.rpc status for the refusal `{documented}`",
                cell.caller
            ),
        ));
        faults.extend(unbilled_holds(refusal, after));
        return faults;
    };
    let reason = row["reason"].as_str();
    let domain = row["domain"].as_str();
    if reason.is_some() != domain.is_some() {
        faults.push(Fault::case(
            4,
            format!("the case's `error.google_rpc` row `{documented}` names a reason and a domain together, or neither"),
        ));
    }
    match json::parse_value(&read.body) {
        Err(_) => faults.push(Fault::product(4, "the refusal's body is not JSON")),
        Ok(body) => {
            let error = &body["error"];
            let members = body.as_object().map_or(0, |object| object.iter().count());
            if !error.is_object() || members != 1 {
                faults.push(Fault::product(
                    4,
                    format!(
                        "the refusal is not an AIP-193 error (`{{\"error\": Status}}`): {body}"
                    ),
                ));
            } else {
                if error["code"].as_u64() != Some(u64::from(refusal.status)) {
                    faults.push(Fault::product(
                        4,
                        format!(
                            "the refusal's error.code is {}, the table's status {}",
                            error["code"], refusal.status
                        ),
                    ));
                }
                if error["status"].as_str() != Some(code_word) {
                    faults.push(Fault::product(
                        4,
                        format!(
                            "the refusal's error.status is {}, the table's `{documented}` is {code_word}",
                            error["status"]
                        ),
                    ));
                }
                if error["message"].as_str() != Some(refusal.words.as_str()) {
                    faults.push(Fault::product(
                        4,
                        format!(
                            "the refusal's error.message is {}, the table's words are {:?}",
                            error["message"], refusal.words
                        ),
                    ));
                }
                let details = &error["details"];
                if !details.is_null() && !details.is_array() {
                    faults.push(Fault::product(
                        4,
                        format!("the refusal's error.details is not a list: {details}"),
                    ));
                }
                let infos: Vec<&Value> = details
                    .as_array()
                    .map(|items| {
                        items
                            .iter()
                            .filter(|item| item["@type"].as_str() == Some(ERROR_INFO))
                            .collect()
                    })
                    .unwrap_or_default();
                match reason {
                    Some(reason) => {
                        let one = match infos.as_slice() {
                            [info] => {
                                info["reason"].as_str() == Some(reason)
                                    && info["domain"].as_str() == domain
                            }
                            _ => false,
                        };
                        if !one {
                            faults.push(Fault::product(
                                4,
                                format!(
                                    "the A2A error `{documented}` carries {} google.rpc.ErrorInfo detail(s) {details}; AIP-193 for it is one, reason {reason}, domain {}",
                                    infos.len(),
                                    domain.unwrap_or_default()
                                ),
                            ));
                        }
                    }
                    None => {
                        if !infos.is_empty() {
                            faults.push(Fault::product(
                                4,
                                format!(
                                    "the refusal `{documented}` is no A2A error, yet its error.details carry a google.rpc.ErrorInfo {details}: no reason is invented for it"
                                ),
                            ));
                        }
                    }
                }
            }
        }
    }
    faults.extend(unbilled_holds(refusal, after));
    faults
}

/// CHECK 4, a refused row of a caller whose version defines no error document
/// (`error.document: none`; A2A 0.3.0 HTTP+JSON, section 3.2.3 names the status only; RULING
/// XD-A2A-GRPC-REST (i)): its HTTP status, its words where `error.words` points and its
/// `Content-Type` (`error.content_type`), so the body cannot drift unseen. The table states no kind
/// for such a caller (`-`). Then, as every refusal: nothing dialled, no unit billed, the documented
/// audit action.
pub fn bare_refusal_holds(
    cell: &Cell,
    refusal: &Refusal,
    read: &Answered,
    error: &Value,
    after: &Aftermath<'_>,
) -> Vec<Fault> {
    let mut faults = Vec::new();
    if refusal.kind != "-" {
        faults.push(Fault::case(
            4,
            format!(
                "{} defines no error document, so the table states no kind for it (`-`), not {}",
                cell.caller, refusal.kind
            ),
        ));
    }
    if read.status != refusal.status {
        faults.push(Fault::product(
            4,
            format!(
                "refused with status {}, the table's refusal is {}",
                read.status, refusal.status
            ),
        ));
    }
    match error["content_type"].as_str() {
        None => faults.push(Fault::case(
            4,
            format!(
                "the case states no `error.content_type` for {}",
                cell.caller
            ),
        )),
        Some(media) => {
            if read.media_type().as_deref() != Some(media.to_ascii_lowercase().as_str()) {
                faults.push(Fault::product(
                    4,
                    format!(
                        "the refusal's content type is {:?}, the case's is {media}",
                        read.header("content-type")
                    ),
                ));
            }
        }
    }
    match error["words"].as_str() {
        None => faults.push(Fault::case(
            4,
            format!("the case states no `error.words` for {}", cell.caller),
        )),
        Some(pointer) => {
            let body = json::parse_value(&read.body).ok();
            let words = body
                .as_ref()
                .and_then(|body| json::pointer(body, pointer))
                .and_then(|v| v.as_str());
            if words != Some(refusal.words.as_str()) {
                faults.push(Fault::product(
                    4,
                    format!(
                        "the refusal says {words:?} at {pointer}, the table's words are {:?}",
                        refusal.words
                    ),
                ));
            }
        }
    }
    faults.extend(unbilled_holds(refusal, after));
    faults
}

/// The boot line stating the build's outbound carrier assignment, each carrier `word=instance` or
/// `word=none` (crates/busbar root/min3_framers.rs `carrier_line`).
const CARRIER_LINE: &str = "outbound carriers (assigned by the build): ";

/// The carriers a node's boot line names, each with whether its build assigns it (an instance,
/// not `none`), or None when the log states no assignment.
pub fn carriers_declared(log: &str) -> Option<BTreeMap<String, bool>> {
    let line = log.lines().find(|line| line.contains(CARRIER_LINE))?;
    let at = line.find(CARRIER_LINE)? + CARRIER_LINE.len();
    Some(
        line[at..]
            .split_whitespace()
            .filter_map(|pair| pair.split_once('='))
            .map(|(word, instance)| (word.to_owned(), instance != "none"))
            .collect(),
    )
}

/// Whether an `unheld` row may stand: its upstream's far end names its carrier (`deploy.yaml`
/// `far_ends.<dialect>.carrier`) and the build's boot line names that carrier unassigned. Else the
/// reason the word is refused (a build carrying it serves the prerequisite, so the row runs in
/// full as served).
pub fn unheld_admitted(
    upstream: &str,
    carrier: Option<&str>,
    declared: Option<&BTreeMap<String, bool>>,
) -> Result<(), String> {
    let Some(carrier) = carrier else {
        return Err(format!(
            "an `unheld` row's far end {upstream} names no `carrier` in deploy.yaml"
        ));
    };
    match declared.map(|declared| declared.get(carrier)) {
        None => Err(format!(
            "the build stated no carrier assignment (no `{}` boot line), so an `unheld` row is not admitted",
            CARRIER_LINE.trim_end()
        )),
        Some(None) => Err(format!(
            "the build's carrier line names no `{carrier}` (the carrier of {upstream}), so an `unheld` row is not admitted"
        )),
        Some(Some(true)) => Err(format!(
            "this build carries `{carrier}`, so {upstream}'s prerequisite can be served: the `unheld` word is refused and the row runs in full as served"
        )),
        Some(Some(false)) => Ok(()),
    }
}

/// The task id an `unheld` row's verb names: one no send created (RULING XD-A2A-GRPC-REST (ii)).
pub const UNHELD_TASK: &str = "unheldXdialectTask0001";

/// The count of `unheld` rows in each plane's table, pinned (RULING XD-A2A-GRPC-REST (ii)). None: the a2a table's
/// 15 former `unheld` rows (the grpc-only agent's task verbs) run in full as served now that its deployment installs the
/// grpc carrier (busbar-transport-grpc, the `framed-messages` installed carrier). Every plane's table holds none.
const UNHELD_CELLS: &[(&str, usize)] = &[];

/// The pinned count of `unheld` rows for `plane`.
pub fn unheld_pinned(plane: &str) -> usize {
    UNHELD_CELLS
        .iter()
        .find(|(name, _)| *name == plane)
        .map_or(0, |(_, count)| *count)
}

/// One field of a protobuf message on the wire: its number and its varint or length-delimited
/// value (fixed-width values are passed over).
enum WireField<'a> {
    Varint(u32, u64),
    Bytes(u32, &'a [u8]),
}

fn wire_varint(bytes: &[u8], at: &mut usize) -> Result<u64, String> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *bytes
            .get(*at)
            .ok_or_else(|| "a varint runs past its message".to_owned())?;
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err("a varint is longer than ten bytes".to_owned())
}

/// The fields of one protobuf message, the harness's own reader (no plane code).
fn wire_fields(bytes: &[u8]) -> Result<Vec<WireField<'_>>, String> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let key = wire_varint(bytes, &mut at)?;
        let number = u32::try_from(key >> 3).map_err(|_| "a field number past u32".to_owned())?;
        match key & 7 {
            0 => out.push(WireField::Varint(number, wire_varint(bytes, &mut at)?)),
            1 | 5 => {
                let width = if key & 7 == 1 { 8 } else { 4 };
                if at + width > bytes.len() {
                    return Err("a fixed-width field runs past its message".to_owned());
                }
                at += width;
            }
            2 => {
                let len = usize::try_from(wire_varint(bytes, &mut at)?)
                    .map_err(|_| "a length past usize".to_owned())?;
                let value = bytes
                    .get(at..at + len)
                    .ok_or_else(|| "a length-delimited field runs past its message".to_owned())?;
                at += len;
                out.push(WireField::Bytes(number, value));
            }
            other => return Err(format!("wire type {other} is not one a message holds")),
        }
    }
    Ok(out)
}

fn wire_text(bytes: &[u8], what: &str) -> Result<String, String> {
    String::from_utf8(bytes.to_vec()).map_err(|_| format!("{what} is not UTF-8"))
}

/// A `google.rpc.Status` (`code` 1, `message` 2, `details` 3: `google.protobuf.Any`) as its
/// ProtoJSON: `{code, message, details: [{"@type", ...}]}`. A `google.rpc.ErrorInfo` detail is
/// read as `{"@type", reason, domain, metadata}`; any other detail as `{"@type", value}` (base64).
fn rpc_status_json(bytes: &[u8]) -> Result<Value, String> {
    let bad =
        |why: String| format!("the gRPC refusal's status details are no google.rpc.Status: {why}");
    let mut status = Map::new();
    let mut details = Vec::new();
    for field in wire_fields(bytes).map_err(bad)? {
        match field {
            WireField::Varint(1, code) => {
                status.insert("code".to_owned(), Value::from(code));
            }
            WireField::Bytes(2, text) => {
                status.insert(
                    "message".to_owned(),
                    Value::from(wire_text(text, "the message").map_err(bad)?),
                );
            }
            WireField::Bytes(3, any) => details.push(any_json(any).map_err(bad)?),
            _ => {}
        }
    }
    status.insert("details".to_owned(), Value::from(details));
    Ok(Value::from(status))
}

/// A `google.protobuf.Any` (`type_url` 1, `value` 2) as its ProtoJSON.
fn any_json(bytes: &[u8]) -> Result<Value, String> {
    let mut kind = String::new();
    let mut value: &[u8] = &[];
    for field in wire_fields(bytes)? {
        match field {
            WireField::Bytes(1, text) => kind = wire_text(text, "a detail's type URL")?,
            WireField::Bytes(2, bytes) => value = bytes,
            _ => {}
        }
    }
    let mut out = Map::new();
    out.insert("@type".to_owned(), Value::from(kind.as_str()));
    if kind.ends_with("/google.rpc.ErrorInfo") {
        let mut metadata = Map::new();
        for field in wire_fields(value)? {
            match field {
                WireField::Bytes(1, text) => {
                    out.insert(
                        "reason".to_owned(),
                        Value::from(wire_text(text, "a reason")?),
                    );
                }
                WireField::Bytes(2, text) => {
                    out.insert(
                        "domain".to_owned(),
                        Value::from(wire_text(text, "a domain")?),
                    );
                }
                WireField::Bytes(3, entry) => {
                    let (mut key, mut text) = (String::new(), String::new());
                    for part in wire_fields(entry)? {
                        match part {
                            WireField::Bytes(1, k) => key = wire_text(k, "a metadata key")?,
                            WireField::Bytes(2, v) => text = wire_text(v, "a metadata value")?,
                            _ => {}
                        }
                    }
                    metadata.insert(key, Value::from(text));
                }
                _ => {}
            }
        }
        if !metadata.is_empty() {
            out.insert("metadata".to_owned(), Value::from(metadata));
        }
    } else {
        out.insert(
            "value".to_owned(),
            Value::from(base64::engine::general_purpose::STANDARD.encode(value)),
        );
    }
    Ok(Value::from(out))
}

/// The tail of CHECK 4 every refusal holds, whatever its caller's transport: nothing dialled, a
/// unit sealed and billed nothing, the documented audit action written for it.
fn unbilled_holds(refusal: &Refusal, after: &Aftermath<'_>) -> Vec<Fault> {
    let Aftermath {
        dialled,
        records,
        audit,
    } = *after;
    let mut faults = Vec::new();
    if dialled > 0 {
        faults.push(Fault::product(
            4,
            format!("a refused row dialled the far ends {dialled} time(s)"),
        ));
    }
    if records.is_empty() {
        faults.push(Fault::product(
            4,
            "no unit record was sealed for the refusal",
        ));
    }
    for record in records {
        let billed = classes(record);
        if !billed.is_empty() || record["usage"]["fee_count"].as_u64() != Some(0) {
            faults.push(Fault::product(
                4,
                format!(
                    "the refusal billed {billed:?} and {} fee(s)",
                    record["usage"]["fee_count"]
                ),
            ));
        }
    }
    if let Some(action) = &refusal.audit {
        let unit = records.first().and_then(|r| r["unit"].as_str());
        if !audited(audit, action, unit) {
            faults.push(Fault::product(
                4,
                format!("the refusal wrote no `{action}` audit row for its unit"),
            ));
        }
    }
    faults
}

/// The text a stream's events assemble: each event's string at `pointer`, in order.
pub fn assemble(frames: &[StreamEvent], pointer: &str) -> String {
    let mut out = String::new();
    for frame in frames {
        if let Some(tree) = frame.json() {
            if let Some(text) = json::pointer(&tree, pointer).and_then(|v| v.as_str()) {
                out.push_str(text);
            }
        }
    }
    out
}

/// A stream rule's sentinel event, which is no JSON event of the document.
fn is_sentinel(end: &Rule, frame: &StreamEvent) -> bool {
    matches!(end, Rule::Data(text) if frame.data == text.as_bytes())
}

/// What a caller's document says of its streams.
#[derive(Debug, Clone)]
pub struct StreamExpect {
    pub framing: Framing,
    pub end: Rule,
    pub failed: Rule,
    /// The pointer of the content's text in each event.
    pub content: String,
}

/// CHECK 5. A stream run: the caller's bytes decode as its framing, end by its end rule and
/// assemble the content the upstream sent (and the whole row's); a failing run ends as the
/// caller's document ends a failed stream and never as a whole one.
pub fn stream_holds(
    failing: bool,
    expect: &StreamExpect,
    read: &Answered,
    upstream_content: &str,
    whole_content: Option<&str>,
) -> Vec<Fault> {
    let decoded = expect.framing.decode(&read.body);
    stream_decoded_holds(
        failing,
        expect,
        read.complete,
        &decoded,
        upstream_content,
        whole_content,
    )
}

/// DIAG-XD-STREAM-END: how a failing run's caller stream that check 5 faulted ended on the wire, so
/// the next loop can name who ended it whole (XD-GEMINI-MIDSTREAM-2, the Gemini SSE caller's
/// `end: {"close": true}` / `failed: {"cut": true}`). The framing head fields say how the body was
/// delimited: `transfer-encoding: chunked` with `complete` means the last chunk (`0\r\n\r\n`) came
/// (an orderly end: the plane wrote END or core ended the body); neither a chunked encoding nor a
/// length means a close-delimited body, which reads complete at any close. The last events and the
/// body's tail show whether the caller's in-band failure frame was written before that end.
/// Diagnostic only: it prints and judges nothing.
fn stream_end_diagnostic(label: &str, expect: &StreamExpect, read: &Answered) {
    let field = |name: &str| {
        read.headers
            .iter()
            .find(|(key, _)| key == name)
            .map_or("-", |(_, value)| value.as_str())
    };
    let decoded = expect.framing.decode(&read.body);
    println!(
        "DIAG-XD-STREAM-END {label}: status {} complete {} | content-type {} | transfer-encoding {} \
         | content-length {} | connection {} | body {} byte(s), {} event(s), cut {:?}",
        read.status,
        read.complete,
        field("content-type"),
        field("transfer-encoding"),
        field("content-length"),
        field("connection"),
        read.body.len(),
        decoded.frames.len(),
        decoded.cut,
    );
    let shown = decoded.frames.len().saturating_sub(3);
    for (at, frame) in decoded.frames.iter().enumerate().skip(shown) {
        let data = String::from_utf8_lossy(&frame.data);
        let data: String = data.chars().take(400).collect();
        println!(
            "DIAG-XD-STREAM-END {label}: event {at} name {:?} data {data:?}",
            frame.name
        );
    }
    let tail = &read.body[read.body.len().saturating_sub(400)..];
    println!(
        "DIAG-XD-STREAM-END {label}: body tail {:?}",
        String::from_utf8_lossy(tail)
    );
}

fn stream_decoded_holds(
    failing: bool,
    expect: &StreamExpect,
    complete: bool,
    decoded: &Decoded,
    upstream_content: &str,
    whole_content: Option<&str>,
) -> Vec<Fault> {
    if failing {
        let failed = ends_failed(&expect.failed, complete, decoded);
        let whole = ends_whole(&expect.end, complete, decoded);
        return if failed && !whole {
            Vec::new()
        } else if whole {
            vec![Fault::product(
                5,
                "a far end failing mid-stream: the caller's stream ends as a whole stream ends",
            )]
        } else {
            vec![Fault::product(
                5,
                "a far end failing mid-stream: the caller's stream does not end as its document ends a failed one",
            )]
        };
    }
    let mut faults = Vec::new();
    if let Some(cut) = &decoded.cut {
        faults.push(Fault::product(
            5,
            format!(
                "the caller's stream is not {}: {cut}",
                expect.framing.word()
            ),
        ));
    }
    if !ends_whole(&expect.end, complete, decoded) {
        faults.push(Fault::product(
            5,
            "the caller's stream does not end as its document ends a stream",
        ));
    }
    let content = assemble(&decoded.frames, &expect.content);
    if content != upstream_content {
        faults.push(Fault::product(
            5,
            format!("the stream assembles {content:?}; the upstream sent {upstream_content:?}"),
        ));
    }
    if let Some(whole) = whole_content {
        if content != whole {
            faults.push(Fault::product(
                5,
                format!("the stream assembles {content:?}; the whole row's answer holds {whole:?}"),
            ));
        }
    }
    faults
}

/// The classes whose count the HOST measures while a unit runs, never a far end's stated count, so
/// no case can state it exactly: measured here when the plane declares the class
/// (`billable_classes`); a plane that does not declare it has it judged exactly, as any class.
/// `session_ms`: a streaming session's duration, the whole milliseconds from the far end's
/// acceptance on the host's monotonic clock (busbar-plane-streaming docs/voice.md). Read by name:
/// SDK rc.2 carries no unit on a ledger thing, so every declared class is family `count` and a
/// family no longer tells a measured class apart. Listed once, here, never per cell or case.
const MEASURED: &[&str] = &["session_ms"];

/// How long a scripted session far end holds every session after it accepts the upgrade, before its
/// first step. The host measures a session from that acceptance (`session_ms`, busbar-plane-streaming
/// docs/voice.md), so a held session measures at least one whole millisecond: a [`MEASURED`] class
/// absent or 0 on a held session is a host that never measured it, not a sub-millisecond session.
pub const SESSION_HOLD: Duration = Duration::from_millis(5);

/// How a plane's units are billed, read once from the plane's own declaration on the node (its
/// `/kinds` instance's `runtime.plane.facts`): the fee units core counts in a record's
/// `usage.fee_count` (never as a class) and the [`MEASURED`] classes it declares.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlaneBilling {
    /// `fee_units`: a case's count of one is judged against `usage.fee_count`.
    pub fee_units: BTreeSet<String>,
    /// The [`MEASURED`] classes the plane declares: billed above 0, never compared
    /// as a count.
    pub measured: BTreeSet<String>,
}

impl PlaneBilling {
    /// The billing a plane's facts (`runtime.plane.facts`) declare.
    pub fn of(facts: &Value) -> Result<PlaneBilling, String> {
        let fee_units = facts["fee_units"]
            .as_array()
            .ok_or_else(|| format!("the plane's facts list no `fee_units`: {facts}"))?
            .iter()
            .map(|unit| {
                unit.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("a fee unit is not a word: {unit}"))
            })
            .collect::<Result<BTreeSet<String>, String>>()?;
        let declared = facts["billable_classes"]
            .as_array()
            .ok_or_else(|| format!("the plane's facts list no `billable_classes`: {facts}"))?;
        let measured = MEASURED
            .iter()
            .filter(|class| {
                declared
                    .iter()
                    .any(|row| row["class"].as_str() == Some(**class))
            })
            .map(|class| (*class).to_owned())
            .collect();
        Ok(PlaneBilling {
            fee_units,
            measured,
        })
    }

    /// A record's classes as two pairs' bills compare them: its measured classes left out (judged
    /// present by [`bill_holds`], never equal across runs).
    pub fn comparable(&self, record: &Value) -> BTreeMap<String, String> {
        let mut got = classes(record);
        got.retain(|class, _| !self.measured.contains(class));
        got
    }
}

/// CHECK 6. One unit sealed, billing exactly the case's units for this upstream: each stated class
/// at its count, `usage.fee_count` the sum of the stated fee units (0 when the case states none:
/// a case whose unit carries a fee states it), and every measured class of the plane at most
/// `observed`, the wall time the harness measured around the call it opened and closed (a
/// [`MEASURED`] class is whole milliseconds of that call; absent or 0 for a session under one).
/// A case stating a measured class is a bad case: no case can know its count.
/// The units of a run the answer shows finished are never the record's: they are the run's one
/// bill, judged on its payer's ([`Matrix::run_bill`]).
pub fn bill_holds(
    cell: &Cell,
    case: &Case,
    records: &[Value],
    billing: &PlaneBilling,
    observed: Duration,
) -> Vec<Fault> {
    if records.len() != 1 {
        return vec![Fault::product(
            6,
            format!("{} unit records were sealed for one request", records.len()),
        )];
    }
    let record = &records[0];
    let mut faults = Vec::new();
    let mut want = BTreeMap::new();
    let mut fees: BTreeMap<String, u64> = BTreeMap::new();
    for (class, count) in case.units_for(&cell.upstream) {
        if billing.fee_units.contains(&class) {
            fees.insert(class, count);
        } else if billing.measured.contains(&class) {
            faults.push(Fault::case(
                6,
                format!("the case bills `{class}` {count}, a class the host measures: no case can state its count"),
            ));
        } else {
            want.insert(class, count.to_string());
        }
    }
    let mut got = classes(record);
    // The observed call in whole milliseconds, rounded up: the host's measure of a session inside
    // it can reach, never pass, it.
    let observed_ms = u64::try_from(observed.as_micros().div_ceil(1000)).unwrap_or(u64::MAX);
    for class in &billing.measured {
        match got.remove(class).map(|count| (count.parse::<u64>(), count)) {
            // A session under one whole millisecond (a scripted loopback far end) counts 0, and SDK rc.2
            // states no LEDGER row for a zero count: absent is that 0, never a fault.
            None => {}
            Some((Ok(n), _)) if n <= observed_ms => {}
            Some((Ok(n), _)) => faults.push(Fault::product(
                6,
                format!(
                    "the unit billed `{class}` {n}; the harness observed the call for {observed_ms} ms, so a measured class bills at most that"
                ),
            )),
            Some((Err(_), text)) => faults.push(Fault::product(
                6,
                format!(
                    "the unit billed `{class}` {text:?}; a measured class bills whole milliseconds"
                ),
            )),
        }
    }
    // A class counted 0 is billed 0 whether the record writes it or leaves it out (a bodiless
    // request's `request_bytes`): judged as 0 on both sides, every other count exactly.
    got.retain(|_, count| count.as_str() != "0");
    want.retain(|_, count| count.as_str() != "0");
    if got != want {
        faults.push(Fault::product(
            6,
            format!("the unit billed {got:?}; the case bills {want:?}"),
        ));
    }
    // Judged always: a case that states no fee unit bills 0 fees.
    let stated: u64 = fees.values().sum();
    if record["usage"]["fee_count"].as_u64() != Some(stated) {
        faults.push(Fault::product(
            6,
            format!(
                "the unit charged {} fee(s); the case bills {stated} ({fees:?})",
                record["usage"]["fee_count"]
            ),
        ));
    }
    faults
}

/// How long the payer's bill is read again once it holds a run's one bill ([`Matrix::run_bill`]):
/// ten money ticks at the default `advanced.usage_flush_interval_ms` (100), so a second bill of
/// the run a later tick files is read.
pub const RUN_BILL_QUIET: Duration = Duration::from_secs(1);

/// The run units a served mode spelling states (`run: {"<class>": <count>}`), or None.
pub fn run_units(side: &Value) -> Result<Option<BTreeMap<String, u64>>, String> {
    let run = &side["run"];
    if run.is_null() {
        return Ok(None);
    }
    let classes = run
        .as_object()
        .ok_or_else(|| format!("`run` is an object of class counts: {run}"))?;
    let mut units = BTreeMap::new();
    for (class, count) in classes.iter() {
        let count = count
            .as_u64()
            .ok_or_else(|| format!("`run.{class}` is a whole count: {count}"))?;
        units.insert(class.to_owned(), count);
    }
    if units.is_empty() {
        return Err("`run` states no class: a run with no usage is stated by no `run`".to_owned());
    }
    Ok(Some(units))
}

/// A usage count as a whole number: `GET /usage` writes a class count as a JSON number of up to
/// six decimals, so a whole count may arrive as an integer or as a float with no fraction.
fn whole_count(count: &Value) -> Option<u64> {
    count.as_u64().or_else(|| {
        count
            .as_f64()
            .filter(|f| f.fract() == 0.0 && *f >= 0.0)
            .map(|f| f as u64)
    })
}

/// CHECK 6, the floor of a measured class. `held` is how long the far end held the session open
/// after it accepted ([`SESSION_HOLD`] for a scripted session, zero for every other call): the
/// host's measure of that session is at least one whole millisecond, so each [`MEASURED`] class the
/// plane declares must be stated above 0. [`bill_holds`] alone accepts an absent or 0 count (a
/// sub-millisecond session states no LEDGER row under SDK rc.2), which a host that never measures
/// the class also passes. With one record not sealed, [`bill_holds`] reports the count instead.
pub fn measured_held(records: &[Value], billing: &PlaneBilling, held: Duration) -> Vec<Fault> {
    let ([record], true) = (records, held >= Duration::from_millis(1)) else {
        return Vec::new();
    };
    let got = classes(record);
    billing
        .measured
        .iter()
        .filter_map(|class| {
            let count = got.get(class);
            match count.map(|text| text.parse::<u64>()) {
                Some(Ok(n)) if n > 0 => None,
                // Not whole milliseconds: bill_holds reports it.
                Some(Err(_)) => None,
                _ => Some(Fault::product(
                    6,
                    format!(
                        "the unit billed `{class}` {}; the far end held the session {} ms after it accepted, so the host measures it above 0",
                        count.map_or("absent", String::as_str),
                        held.as_millis()
                    ),
                )),
            }
        })
        .collect()
}

/// How the payer's bill stands against a run's one bill ([`run_bill_holds`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunBill {
    /// Exactly the run's units once and the key's units' classes, every unit filed.
    Holds,
    /// Not yet: a count below, or a unit not yet filed (read again until [`WAIT`]).
    Short(String),
    /// A count above, or a class nothing stated: a count never falls, so this is the fault.
    Over(String),
}

/// CHECK 6, a run's one bill. `row` is the payer's (the key's `by_key` row of `GET /usage`):
/// every class it counts, fee units and measured classes left out (a fee is the request's, judged
/// on its record), is exactly `want` (the run's units once plus the classes the key's units
/// billed), and it files at least `units` requests (every unit sealed under the key).
pub fn run_bill_holds(
    row: &Value,
    want: &BTreeMap<String, u64>,
    units: u64,
    billing: &PlaneBilling,
) -> RunBill {
    let mut got: BTreeMap<String, u64> = BTreeMap::new();
    if let Some(classes) = row["classes"].as_object() {
        for (class, figure) in classes.iter() {
            if billing.fee_units.contains(class) || billing.measured.contains(class) {
                continue;
            }
            let Some(count) = whole_count(&figure["count"]) else {
                return RunBill::Over(format!(
                    "the payer's bill counts `{class}` {}, not a whole count",
                    figure["count"]
                ));
            };
            if count != 0 {
                got.insert(class.to_owned(), count);
            }
        }
    }
    let mut want = want.clone();
    want.retain(|_, count| *count != 0);
    if let Some((class, count)) = got
        .iter()
        .find(|(class, count)| want.get(*class).is_none_or(|stated| *count > stated))
    {
        return RunBill::Over(format!(
            "the payer's bill counts `{class}` {count}; the run's one bill and the key's units bill {want:?}: the run is billed more than once"
        ));
    }
    if got != want {
        return RunBill::Short(format!(
            "the payer's bill counts {got:?}; the run's one bill and the key's units bill {want:?}"
        ));
    }
    let filed = whole_count(&row["requests"]).unwrap_or(0);
    if filed < units {
        return RunBill::Short(format!(
            "the payer's bill files {filed} request(s); the key sealed {units} unit(s)"
        ));
    }
    RunBill::Holds
}

/// One served run's bill: its label, its upstream, its classes.
pub type Bill = (String, String, BTreeMap<String, String>);

/// CHECK 6 across pairs. Every bill of one case is the same, whole and stream alike; a class
/// counted in upstream wire bytes only among bills with the same upstream. `(label, why)` for each
/// bill that differs from the first of its kind.
pub fn billing_identity(case: &Case, bills: &[Bill]) -> Vec<(String, String)> {
    let bytes = case.byte_classes();
    let split = |classes: &BTreeMap<String, String>| {
        let (byte, rest): (BTreeMap<String, String>, BTreeMap<String, String>) = classes
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .partition(|(k, _)| bytes.contains(k));
        (byte, rest)
    };
    let mut out = Vec::new();
    let Some((first_label, _, first)) = bills.first() else {
        return out;
    };
    let (_, first_rest) = split(first);
    let mut by_upstream: BTreeMap<&str, (&str, BTreeMap<String, String>)> = BTreeMap::new();
    for (label, upstream, billed) in bills {
        let (byte, rest) = split(billed);
        if rest != first_rest {
            out.push((
                label.clone(),
                format!(
                    "billed {rest:?} where {first_label} billed {first_rest:?} for the same case"
                ),
            ));
        }
        match by_upstream.get(upstream.as_str()) {
            None => {
                by_upstream.insert(upstream, (label, byte));
            }
            Some((other, held)) if *held != byte => out.push((
                label.clone(),
                format!("billed {byte:?} upstream bytes where {other} billed {held:?} on the same upstream"),
            )),
            Some(_) => {}
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Reading a case's spellings
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    Http,
    SigV4,
    Ws,
    Grpc,
}

fn transport(spelling: &Value, upstream: bool) -> Result<Transport, String> {
    match (spelling["transport"].as_str().unwrap_or("http"), upstream) {
        ("http", _) => Ok(Transport::Http),
        ("ws", _) => Ok(Transport::Ws),
        ("sigv4", false) => Ok(Transport::SigV4),
        ("grpc", _) => Ok(Transport::Grpc),
        (other, true) => Err(format!(
            "`{other}` is not an upstream transport (http, ws, grpc)"
        )),
        (other, false) => Err(format!(
            "`{other}` is not a caller transport (http, sigv4, ws, grpc)"
        )),
    }
}

fn headers_of(value: &Value) -> Vec<(String, String)> {
    value
        .as_object()
        .map(|object| {
            object
                .iter()
                .filter_map(|(name, v)| v.as_str().map(|v| (name.to_owned(), v.to_owned())))
                .collect()
        })
        .unwrap_or_default()
}

/// The request a caller spelling sends.
struct Outgoing {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    session: Vec<Step>,
    grpc: Vec<Vec<u8>>,
    envelope: Value,
    /// What check 1 holds to the caller's request shape.
    messages: Vec<Value>,
}

fn outgoing(
    side: &Value,
    transport: Transport,
    shapes: &Shapes,
    cell: &Cell,
) -> Result<Outgoing, String> {
    let target = side["path"]
        .as_str()
        .filter(|p| p.starts_with('/'))
        .ok_or_else(|| "the caller spelling has no `path`".to_owned())?
        .to_owned();
    let method = side["method"]
        .as_str()
        .unwrap_or(if transport == Transport::Ws {
            "GET"
        } else {
            "POST"
        })
        .to_owned();
    let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
    let route = match side["route"].as_str() {
        None => Map::new(),
        Some(template) => route_params(template, path)
            .ok_or_else(|| format!("the caller's path {path} is not of its route {template}"))?,
    };
    let query = query_object(query);
    let headers = headers_of(&side["headers"]);
    let mut out = Outgoing {
        method,
        target: target.clone(),
        headers,
        body: Vec::new(),
        session: Vec::new(),
        grpc: Vec::new(),
        envelope: Value::Null,
        messages: Vec::new(),
    };
    match transport {
        Transport::Ws => {
            out.session = steps(&side["session"])?;
            let sends: Vec<Value> = out
                .session
                .iter()
                .filter_map(|step| match step {
                    Step::Send(event) => Some(event.clone()),
                    Step::Await(_) => None,
                })
                .collect();
            out.messages.clone_from(&sends);
            out.envelope = envelope(route, query, None, Some(sends));
        }
        Transport::Grpc => {
            let messages = side["messages"]
                .as_array()
                .ok_or_else(|| "a gRPC caller spelling has `messages`".to_owned())?;
            if messages.len() != 1 {
                return Err("a gRPC caller sends one request message".to_owned());
            }
            let mut frames = Vec::new();
            for message in messages.iter() {
                let bytes = if let Some(text) = message.as_str() {
                    base64::engine::general_purpose::STANDARD
                        .decode(text)
                        .map_err(|_| "a gRPC wire message is base64".to_owned())?
                } else {
                    shapes.encode_proto(&cell.caller, &cell.op, MessageKind::Request, message)?
                };
                out.messages.push(shapes.decode_proto(
                    &cell.caller,
                    &cell.op,
                    MessageKind::Request,
                    &bytes,
                )?);
                frames.push(StreamEvent {
                    name: None,
                    data: bytes,
                });
            }
            out.grpc = Framing::Grpc.encode(&frames);
            out.envelope = envelope(route, query, out.messages.first().cloned(), None);
        }
        Transport::Http | Transport::SigV4 if !side["form"].is_null() => {
            // A `form` spelling is sent as `multipart/form-data` (RFC 7578), as its document
            // defines it; its envelope is the `form` as spelled.
            out.body = multipart(&side["form"])?;
            out.headers.push((
                "Content-Type".to_owned(),
                format!("multipart/form-data; boundary={FORM_BOUNDARY}"),
            ));
            out.envelope = form_envelope(route, query, side["form"].clone());
        }
        Transport::Http | Transport::SigV4 => {
            if !side["body"].is_null() {
                out.body = json::to_vec(&side["body"]).map_err(|e| e.to_string())?;
                out.messages.push(side["body"].clone());
            } else if let Some(raw) = side["raw"].as_str() {
                out.body = base64::engine::general_purpose::STANDARD
                    .decode(raw)
                    .map_err(|_| "a `raw` body is base64".to_owned())?;
            }
            out.envelope = envelope(route, query, body_member(&out.body), None);
        }
    }
    Ok(out)
}

fn stream_expect(side: &Value) -> Result<StreamExpect, String> {
    Ok(StreamExpect {
        framing: side["framing"]
            .as_str()
            .and_then(Framing::parse)
            .ok_or_else(|| "a stream spelling names its `framing`".to_owned())?,
        end: rule(&side["end"])?,
        failed: rule(&side["failed"])?,
        content: side["content"]
            .as_str()
            .ok_or_else(|| "a stream spelling names its `content` pointer".to_owned())?
            .to_owned(),
    })
}

/// A scripted upstream stream's events as frames, and the JSON of each `data` event.
fn scripted_events(answer: &Value) -> Result<(Vec<StreamEvent>, Vec<Value>), String> {
    let events = answer["events"]
        .as_array()
        .ok_or_else(|| "a scripted stream lists its `events`".to_owned())?;
    let mut frames = Vec::new();
    let mut messages = Vec::new();
    for event in events.iter() {
        let name = event["name"].as_str().map(str::to_owned);
        if let Some(raw) = event["raw"].as_str() {
            frames.push(StreamEvent {
                name,
                data: raw.as_bytes().to_vec(),
            });
        } else if !event["data"].is_null() {
            frames.push(StreamEvent {
                name,
                data: json::to_vec(&event["data"]).map_err(|e| e.to_string())?,
            });
            messages.push(event["data"].clone());
        } else {
            return Err(format!(
                "the scripted event {event} has neither `data` nor `raw`"
            ));
        }
    }
    Ok((frames, messages))
}

fn scripted_proto(
    shapes: &Shapes,
    cell: &Cell,
    kind: MessageKind,
    message: &Value,
) -> Result<(StreamEvent, Value), String> {
    let data = if let Some(raw) = message.as_str() {
        base64::engine::general_purpose::STANDARD
            .decode(raw)
            .map_err(|e| format!("scripted protobuf is not base64: {e}"))?
    } else {
        shapes.encode_proto(&cell.upstream, &cell.op, kind, message)?
    };
    let message = shapes.decode_proto(&cell.upstream, &cell.op, kind, &data)?;
    Ok((StreamEvent { name: None, data }, message))
}

// ---------------------------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------------------------

/// The origin the operator states Twilio requests under (`wss://` as Twilio dials it): what a
/// `{twilio_signature}` is computed over, before the request's path.
const TWILIO_ORIGIN: &str = "wss://edge.example.com";

/// The Twilio account auth token: the signing secret both Twilio and the deployment hold.
const TWILIO_TOKEN: &str = "xdialect-twilio-account-auth-token";
const TWILIO_TOKEN_ENV: &str = "XDIALECT_TWILIO_AUTH_TOKEN";

/// The group the verified Twilio sender's units are charged to (its role binding names it).
const TWILIO_GROUP: &str = "telephony";

/// The auth instance a signed OpenAI webhook route is bound to (deploy.yaml `openai_webhooks`).
const OPENAI_WEBHOOKS: &str = "openai-webhooks";

/// The Standard Webhooks signing secret the sender and the deployment share (32 bytes), stated to
/// the verifier as the sender's console shows it: `whsec_` and its base64.
const OPENAI_WEBHOOKS_SECRET: [u8; 32] = *b"xdialect-standard-webhooks-key32";
const OPENAI_WEBHOOKS_SECRET_ENV: &str = "XDIALECT_OPENAI_WEBHOOKS_SECRET";

/// Twilio's `X-Twilio-Signature` for a request to `target` at [`TWILIO_ORIGIN`]: the base64 of the
/// HMAC-SHA1, keyed by the account auth token, of the full URL followed by each POST parameter
/// sorted by name (a WebSocket upgrade is a GET and has none).
fn twilio_signature(token: &str, target: &str) -> String {
    let url = format!("{TWILIO_ORIGIN}{target}");
    let mac = busbar_contract::crypto::legacy::hmac_sha1(token.as_bytes(), url.as_bytes())
        .expect("an HMAC-SHA1 over the URL");
    base64::engine::general_purpose::STANDARD.encode(mac)
}

/// A Standard Webhooks `webhook-signature` (the scheme OpenAI signs its webhook deliveries with):
/// `v1,` and the base64 of the HMAC-SHA256, keyed by the shared secret, of `id.timestamp.body`.
pub fn standard_webhooks_signature(
    secret: &[u8],
    id: &str,
    timestamp: &str,
    body: &[u8],
) -> String {
    let key = busbar_contract::crypto::HmacSha256Key::new(secret).expect("an HMAC-SHA256 key");
    let dot = ".".as_bytes();
    let mac = key.sign_parts(&[id.as_bytes(), dot, timestamp.as_bytes(), dot, body]);
    format!(
        "v1,{}",
        base64::engine::general_purpose::STANDARD.encode(mac)
    )
}

/// The plane's test corpus. The A2A, llm and mcp product pins do not publish their XD test artifacts
/// (the plugin repositories archived them); the engine owns a complete copy of each, its source revision
/// recorded alongside it (`tests/fixtures/xdialect/<plane>/SOURCE.md`).
fn table_dir(plane: &str) -> PathBuf {
    if plane == "a2a" || plane == "llm" {
        return Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("tests/fixtures/xdialect/{plane}/xdialect"));
    }
    common::pinned_planes::resolve(
        Path::new(env!("CARGO_MANIFEST_DIR")),
        &format!("crates/busbar-plane-{plane}-plugin/tests/vendor_spec/xdialect"),
    )
}

/// The doors' entries by cell: door key -> (`default`, or a caller dialect) -> member template.
pub type Entries = BTreeMap<String, BTreeMap<String, String>>;

/// `deploy.yaml`'s `entry`: for each door the config writes as `{entry:<door>}`, the member it
/// admits by default and, per caller dialect, the member that dialect's cells need it to admit
/// (`{upstream}` and `{caller}` are the cell's dialects). A door whose entry is fixed for every
/// cell stays written in the config and is no rule here.
fn entries(value: &Value) -> Result<Entries, String> {
    let mut out = Entries::new();
    if value.is_null() {
        return Ok(out);
    }
    let doors = value
        .as_object()
        .ok_or_else(|| "deploy.yaml: `entry` maps door keys to their members".to_owned())?;
    for (door, rules) in doors.iter() {
        let rules = rules.as_object().ok_or_else(|| {
            format!("deploy.yaml: entry.{door} maps `default` and caller dialects to members")
        })?;
        let mut members = BTreeMap::new();
        for (who, member) in rules.iter() {
            let member = member
                .as_str()
                .ok_or_else(|| format!("deploy.yaml: entry.{door}.{who} names a member"))?;
            members.insert(who.to_owned(), member.to_owned());
        }
        if !members.contains_key("default") {
            return Err(format!(
                "deploy.yaml: entry.{door} names its `default` member"
            ));
        }
        out.insert(door.to_owned(), members);
    }
    Ok(out)
}

/// The config with each `{entry:<door>}` written as the member this cell's caller needs that door
/// to admit: the caller dialect's own rule, else the door's `default`. A cell whose caller has no
/// rule gets the default, so the table's existing cells keep the entry they always had.
///
/// # Errors
/// A placeholder naming a door with no `entry` rule.
pub fn door_entries(config: &str, entry: &Entries, cell: &Cell) -> Result<String, String> {
    let mut out = config.to_owned();
    for (door, members) in entry {
        let template = members
            .get(&cell.caller)
            .or_else(|| members.get("default"))
            .ok_or_else(|| format!("deploy.yaml: entry.{door} names its `default` member"))?;
        out = out.replace(&format!("{{entry:{door}}}"), &fill(template, cell));
    }
    if let Some(at) = out.find("{entry:") {
        let name: String = out[at..].chars().take_while(|c| *c != '}').collect();
        return Err(format!(
            "deploy.yaml: the config names `{name}}}`, which has no `entry` rule"
        ));
    }
    Ok(out)
}

/// `deploy.yaml`, read.
struct Deploy {
    far_ends: Vec<(String, Transport)>,
    /// `far_ends.<dialect>.carrier`: the outbound carrier (core's word in the build's boot line
    /// [`CARRIER_LINE`]) a far end is dialled on, where a row's outcome depends on it (`unheld`).
    far_end_carriers: BTreeMap<String, String>,
    stage: Vec<String>,
    providers: Vec<(String, String, String)>,
    config: String,
    cards: BTreeMap<String, Value>,
    approve: Vec<String>,
    mint: Value,
    /// `twilio.auth_token_from`: the staged auth image the Twilio door's sender is verified by.
    twilio: Option<String>,
    /// `openai_webhooks.auth_token_from`: the staged auth image a signed OpenAI webhook route's
    /// deliveries are verified by.
    openai_webhooks: Option<String>,
    /// `entry`: door key -> (`default` or a caller dialect -> member template). A door the config
    /// writes as `{entry:<door>}` admits, per cell, the member this names.
    entry: Entries,
}

fn deploy(text: &str) -> Result<Deploy, String> {
    let tree: Value =
        busbar_contract::yaml::from_str(text).map_err(|e| format!("deploy.yaml: {e}"))?;
    let mut far_ends = Vec::new();
    let mut far_end_carriers = BTreeMap::new();
    for (dialect, spec) in tree["far_ends"]
        .as_object()
        .ok_or_else(|| "deploy.yaml names its `far_ends`".to_owned())?
        .iter()
    {
        let transport = transport(spec, true)
            .map_err(|why| format!("deploy.yaml: far end {dialect}: {why}"))?;
        far_ends.push((dialect.to_owned(), transport));
        match spec["carrier"].as_str() {
            Some(carrier) => {
                far_end_carriers.insert(dialect.to_owned(), carrier.to_owned());
            }
            None if spec["carrier"].is_null() => {}
            None => {
                return Err(format!(
                    "deploy.yaml: far end {dialect}: `carrier` is a carrier word"
                ))
            }
        }
    }
    let stage = tree["stage"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|s| s.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let mut providers = Vec::new();
    if let Some(object) = tree["providers"].as_object() {
        for (name, spec) in object.iter() {
            let field = |member: &str| {
                spec[member]
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("deploy.yaml: provider {name} names its `{member}`"))
            };
            providers.push((name.to_owned(), field("protocol")?, field("far_end")?));
        }
    }
    let config = tree["config"]
        .as_str()
        .ok_or_else(|| "deploy.yaml holds the plane's `config` as text".to_owned())?
        .to_owned();
    let cards = match tree["cards"].as_object() {
        Some(cards) => cards
            .iter()
            .map(|(name, card)| (name.to_owned(), card.clone()))
            .collect(),
        None if tree["cards"].is_null() => BTreeMap::new(),
        None => return Err("deploy.yaml: `cards` is a map of agent names to cards".to_owned()),
    };
    let approve = match tree["trust"]["approve"].as_array() {
        Some(names) => names
            .iter()
            .map(|name| {
                name.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "deploy.yaml: trust.approve lists agent names".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?,
        None if tree["trust"].is_null() => Vec::new(),
        None => return Err("deploy.yaml: trust.approve lists agent names".to_owned()),
    };
    Ok(Deploy {
        far_end_carriers,
        far_ends,
        stage,
        providers,
        config,
        cards,
        approve,
        mint: tree["mint"].clone(),
        entry: entries(&tree["entry"])?,
        twilio: match tree["twilio"]["auth_token_from"].as_str() {
            Some(image) => Some(image.to_owned()),
            None if tree["twilio"].is_null() => None,
            None => return Err("deploy.yaml: `twilio` names its `auth_token_from`".to_owned()),
        },
        openai_webhooks: match tree["openai_webhooks"]["auth_token_from"].as_str() {
            Some(image) => Some(image.to_owned()),
            None if tree["openai_webhooks"].is_null() => None,
            None => {
                return Err("deploy.yaml: `openai_webhooks` names its `auth_token_from`".to_owned())
            }
        },
    })
}

/// One run of a cell (a stream row runs four times: three cuts and a failing far end).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Run {
    Whole,
    Stream(Cut),
    Failing,
    Refused,
}

/// The refusal (status, kind, words) a key that did not create a stored record reads for it: the
/// record answers only its creator, and another caller's lookup misses it by scope.
const NOT_ATTRIBUTABLE: (u16, &str, &str) = (
    404,
    "NOT_FOUND",
    "interaction is not attributable to this caller",
);

/// A record id no case creates: the id a not-attributable row's parity read names.
const NEVER_CREATED: &str = "xd-never-created";

/// Whether a row's refusal is [`NOT_ATTRIBUTABLE`].
fn not_attributable(refusal: &Refusal) -> bool {
    (
        refusal.status,
        refusal.kind.as_str(),
        refusal.words.as_str(),
    ) == NOT_ATTRIBUTABLE
}

/// The caller spelling with its `mode` path naming [`NEVER_CREATED`] in place of the row's record
/// id: the route up to its trailing `/{id}`, the path's query kept, every other member as spelled.
fn never_created(caller: &Value, mode: &str) -> Result<Value, String> {
    let side = &caller[mode];
    let (Some(route), Some(path), Some(spelling), Some(sides)) = (
        side["route"].as_str(),
        side["path"].as_str(),
        side.as_object(),
        caller.as_object(),
    ) else {
        return Err(format!(
            "a not-attributable row's {mode} spelling names its route and path"
        ));
    };
    let Some(collection) = route.strip_suffix("/{id}") else {
        return Err(format!(
            "the not-attributable route {route} names no record (a trailing `/{{id}}`)"
        ));
    };
    let (record, query) = path
        .split_once('?')
        .map_or((path, None), |(record, query)| (record, Some(query)));
    let named = record
        .strip_prefix(collection)
        .and_then(|rest| rest.strip_prefix('/'))
        .is_some_and(|id| !id.is_empty() && !id.contains('/'));
    if !named {
        return Err(format!("the path {path} is no record of the route {route}"));
    }
    let mut ghost = format!("{collection}/{NEVER_CREATED}");
    if let Some(query) = query {
        ghost.push('?');
        ghost.push_str(query);
    }
    let mut written = Map::new();
    for (key, member) in spelling.iter() {
        let member = if key.as_str() == "path" {
            Value::from(ghost.as_str())
        } else {
            member.clone()
        };
        written.insert(key.clone(), member);
    }
    let mut out = Map::new();
    for (key, member) in sides.iter() {
        let member = if key.as_str() == mode {
            Value::from(written.clone())
        } else {
            member.clone()
        };
        out.insert(key.clone(), member);
    }
    Ok(Value::from(out))
}

/// The case whose whole exchange creates the record an `owns_record: true` spelling reads: of this
/// cell's dialect pair, the one case (declaring no `before`) whose caller POSTs to the collection the
/// row's route names the record in, the route up to its `/{id}` (`/v1beta/interactions/{id}` reads
/// what `POST /v1beta/interactions` created). A stored record answers only the caller that created
/// it, so the row's own key must have created it first.
fn creator_of<'c>(table: &'c Table, cell: &Cell, spelling: &Value) -> Result<&'c str, String> {
    let case = &cell.case;
    let Some(route) = spelling["route"].as_str() else {
        return Err(format!("{case}: an `owns_record` spelling names its route"));
    };
    let Some((collection, _)) = route.split_once("/{") else {
        return Err(format!(
            "{case}: the `owns_record` route {route} names no record (`/{{id}}`)"
        ));
    };
    let mut creators = table
        .cases
        .iter()
        .filter(|(_, required)| {
            let creates = required.caller.get(&cell.caller).is_some_and(|caller| {
                let whole = &caller["whole"];
                caller["before"].is_null()
                    && whole["path"].as_str() == Some(collection)
                    && whole["method"].as_str().unwrap_or("POST") == "POST"
            });
            creates
                && required
                    .upstream
                    .get(&cell.upstream)
                    .is_some_and(|upstream| upstream["whole"].is_object())
        })
        .map(|(id, _)| id.as_str());
    match (creators.next(), creators.next()) {
        (Some(id), None) => Ok(id),
        (None, _) => Err(format!(
            "{case}: no case creates its record for {}->{} (a whole POST {collection})",
            cell.caller, cell.upstream
        )),
        (Some(one), Some(other)) => Err(format!(
            "{case}: both {one} and {other} create its record for {}->{}",
            cell.caller, cell.upstream
        )),
    }
}

/// A cell's runs: a refused row's one refusal, a whole row's one exchange, a stream row's three
/// cuts and then its failing far end.
pub fn runs_of(cell: &Cell) -> Vec<Run> {
    match (&cell.expect, cell.mode) {
        (Expect::Refused(_), _) => vec![Run::Refused],
        (Expect::Served, Mode::Whole) => vec![Run::Whole],
        (Expect::Served, Mode::Stream) => {
            let mut runs: Vec<Run> = Cut::ALL.iter().map(|cut| Run::Stream(*cut)).collect();
            runs.push(Run::Failing);
            runs
        }
    }
}

/// Some of one cell's runs, on the node of one round of the table (round 0: the table's own).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pass {
    /// The cell's index in the table.
    pub cell: usize,
    pub runs: Vec<Run>,
    pub round: usize,
}

/// The order the table's runs are made in, and on which round's node.
///
/// A stream row's failing run (the far end cuts mid-stream) is one failure of its member, and the
/// models plane benches a member on a failure below its trip threshold (docs/circuit-breaker.md;
/// it does not state trip-only benching): on a lane of one member, every later call to it on that
/// node is refused before egress until the bench ends. So every served and refused run is made
/// first, in table order, on the table's own node (round 0); then the failing runs, the n-th to a
/// far end on round n's node of its own, where it is the only failure of that member. No run is
/// dropped, and the product's bench is not touched.
pub fn schedule(cells: &[Cell]) -> Vec<Pass> {
    schedule_with(cells, |_| false)
}

/// [`schedule`], where `benches` names the whole rows whose one run is itself a failure of its
/// member: a far end scripted to answer a transient status ([`transient_status`]: core's breaker
/// records it and benches the member, retry-after about 30 s, DIAG-B10). Such a row's run is made
/// as a failing run is, on a round of its own for its far end (one count with the failing runs),
/// so no later run to that far end on any node follows it.
pub fn schedule_with(cells: &[Cell], benches: impl Fn(&Cell) -> bool) -> Vec<Pass> {
    let mut plan = Vec::with_capacity(cells.len());
    let mut failing = Vec::new();
    let mut rounds: BTreeMap<&str, usize> = BTreeMap::new();
    for (at, cell) in cells.iter().enumerate() {
        let mut runs = runs_of(cell);
        let isolated =
            if runs.last() == Some(&Run::Failing) || (runs == [Run::Whole] && benches(cell)) {
                runs.pop()
            } else {
                None
            };
        if let Some(run) = isolated {
            let round = rounds.entry(cell.upstream.as_str()).or_insert(0);
            *round += 1;
            failing.push(Pass {
                cell: at,
                runs: vec![run],
                round: *round,
            });
        }
        if !runs.is_empty() {
            plan.push(Pass {
                cell: at,
                runs,
                round: 0,
            });
        }
    }
    // Round by round (one node each), table order within a round.
    failing.sort_by_key(|pass| pass.round);
    plan.extend(failing);
    plan
}

/// Whether a far end's status is one core reads as a transient fault of its member (the
/// connector's reading, busbar-core-connector native_dial.rs: 3xx, 408, 429 and 5xx): core's
/// breaker records it, fails over, and benches the member.
pub fn transient_status(status: u16) -> bool {
    matches!(status, 300..=399 | 408 | 429 | 500..=599)
}

/// CHECK 3, a whole row whose far end answered a transient status and whose caller reads 503: core
/// exhausted the walk, and a 503 from exhaustion states how long to back off (docs/failover.md
/// "`reject`": `503` with `Retry-After`; core stamps it, plane_driver port_serve.rs
/// `stamp_retry_after`), as delta-seconds.
pub fn retry_after_holds(far_status: u16, read: &Answered) -> Vec<Fault> {
    if !transient_status(far_status) || read.status != 503 {
        return Vec::new();
    }
    match read.header("retry-after") {
        Some(wait) if !wait.is_empty() && wait.bytes().all(|b| b.is_ascii_digit()) => Vec::new(),
        other => vec![Fault::product(
            3,
            format!(
                "the far end answered {far_status} and the caller read 503, whose Retry-After is \
                 {other:?}, not delta-seconds (docs/failover.md: 503 with Retry-After)"
            ),
        )],
    }
}

/// The status a case scripts its far end's whole answer with for `cell` (200 when it states none),
/// or None when the cell's upstream spells no whole answer.
fn scripted_whole_status(table: &Table, cell: &Cell) -> Option<u16> {
    let side = &table.cases.get(&cell.case)?.upstream.get(&cell.upstream)?["whole"];
    if side.is_null() || side["local"].as_bool() == Some(true) {
        return None;
    }
    Some(
        side["answer"]["status"]
            .as_u64()
            .and_then(|s| u16::try_from(s).ok())
            .unwrap_or(200),
    )
}

/// A key's AWS credential: its access key id and secret access key.
type SigV4Key = (String, String);

/// One key shared by a cell's prerequisite operations and measured request.
struct RunKey<'k> {
    key: &'k Key,
    signer: Option<&'k SigV4Key>,
    run: Run,
    sealed: BTreeSet<String>,
    answer: Option<Value>,
    /// The units of the run an answer under this key showed finished (a mode spelling's `run`):
    /// the run's one bill, its payer this key ([`Matrix::run_bill`]).
    run_bill: Option<BTreeMap<String, u64>>,
    /// The classes the key's own sealed units billed (the cases' `units`, fee units and measured
    /// classes left out): on the payer's bill beside the run's.
    billed: BTreeMap<String, u64>,
    /// The units sealed under this key: each filed on the payer's bill as one request.
    units: u64,
}

/// Substitute captured identifiers without interpreting any protocol's fields.
fn bind(value: &Value, bindings: &BTreeMap<String, String>) -> Value {
    if let Some(text) = value.as_str() {
        let mut text = text.to_owned();
        for (name, replacement) in bindings {
            text = text.replace(&format!("{{{name}}}"), replacement);
        }
        return Value::from(text.as_str());
    }
    if let Some(items) = value.as_array() {
        return Value::from(
            items
                .iter()
                .map(|item| bind(item, bindings))
                .collect::<Vec<_>>(),
        );
    }
    if let Some(object) = value.as_object() {
        let mut result = Map::new();
        for (key, member) in object.iter() {
            result.insert(key.clone(), bind(member, bindings));
        }
        return Value::from(result);
    }
    value.clone()
}

/// Bind only the caller's declared fact values: the upstream keeps its own identifiers.
fn bind_case(case: &Case, caller: &str, bindings: &BTreeMap<String, String>) -> Case {
    let mut case = case.clone();
    for fact in &mut case.facts {
        if let Some(value) = fact.value.get_mut(caller) {
            *value = bind(value, bindings);
        }
    }
    case
}

/// A plane's booted node, its far ends and what the runs so far have taught the later ones.
struct Matrix<'t> {
    plane: String,
    table: &'t Table,
    /// Every row of the plane's table, before a part test keeps its own cases ([`run_part`]): an
    /// `unheld` row's prerequisite is refused with its pair's row of another case.
    whole_rows: &'t [Cell],
    runtime: tokio::runtime::Runtime,
    far_ends: BTreeMap<String, FarEnd>,
    node: Node,
    keys: AtomicU64,
    mint: Value,
    public_url: String,
    /// The Twilio account auth token a caller's `{twilio_signature}` is computed with, when the
    /// deployment verifies the Twilio door.
    twilio_token: Option<&'static str>,
    /// The Standard Webhooks deliveries signed so far: each signed delivery's message id is fresh,
    /// so core's replay claim never refuses a later cell's.
    deliveries: AtomicU64,
    /// (case, caller, upstream) -> the content the whole row's caller read.
    whole_content: BTreeMap<(String, String, String), String>,
    /// case -> every served run's bill.
    bills: BTreeMap<String, Vec<Bill>>,
    /// kind -> its plane's billing, read from the node the first time a record of it is judged.
    billing: BTreeMap<String, PlaneBilling>,
    plan: Deploy,
    /// `deploy.yaml`'s `entry` rules and config template.
    entry: Entries,
    config: String,
    /// The round of the table the current node is for, and the config it booted with (its doors'
    /// entries written).
    current: (usize, String),
    /// The nodes the earlier cells needed, by their round and config, with their `public_url`.
    parked: BTreeMap<(usize, String), (Node, String)>,
    /// Every unit a run has read the records of: a signed sender's run reads the node's records,
    /// and a unit an earlier run read is never its.
    seen: BTreeSet<String>,
    /// Each node's minting principals (by `current`: its round and the config it booted with), as their tokens, and the
    /// next one's turn: the cells' keys are minted round-robin over them.
    minters: BTreeMap<(usize, String), (Vec<String>, AtomicU64)>,
    /// The runs the table makes, one key minted for each.
    runs: usize,
    /// How often a mint waited out a spent budget (none, once the mints are spread).
    waits: AtomicU64,
    /// The outbound carriers the build assigns, read once from the first node's boot line
    /// ([`carriers_declared`]; None: the log states none): an `unheld` row is admitted only where
    /// its upstream's carrier is not among them.
    carriers: Option<BTreeMap<String, bool>>,
}

impl<'t> Matrix<'t> {
    fn boot(plane: &str, table: &'t Table, whole_rows: &'t [Cell]) -> Matrix<'t> {
        let plan = deploy(&table.deploy).unwrap_or_else(|why| panic!("XDIALECT {plane}: {why}"));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime");
        let far_ends: BTreeMap<String, FarEnd> = plan
            .far_ends
            .iter()
            .map(|(dialect, transport)| (dialect.clone(), FarEnd::start(*transport, &runtime)))
            .collect();
        // The first node is the first cell's: each cell runs on the node whose doors admit the
        // member that cell's caller needs (`deploy.yaml` `entry`); a table with no `entry` rule
        // boots exactly one node.
        let first = table
            .cells
            .first()
            .unwrap_or_else(|| panic!("XDIALECT {plane}: the table has no cells"));
        let current = door_entries(&plan.config, &plan.entry, first)
            .unwrap_or_else(|why| panic!("XDIALECT {plane}: {why}"));
        let (node, public_url) = Self::boot_node(plane, table, &plan, &far_ends, &current);
        let carriers = carriers_declared(&node.log());
        let runs = table
            .cells
            .iter()
            .map(|cell| match (&cell.expect, cell.mode) {
                (Expect::Served, Mode::Stream) => Cut::ALL.len() + 1,
                _ => 1,
            })
            .sum();
        let mut matrix = Matrix {
            plane: plane.to_owned(),
            table,
            whole_rows,
            runtime,
            far_ends,
            node,
            keys: AtomicU64::new(0),
            mint: plan.mint.clone(),
            twilio_token: plan.twilio.as_ref().map(|_| TWILIO_TOKEN),
            deliveries: AtomicU64::new(0),
            public_url,
            whole_content: BTreeMap::new(),
            bills: BTreeMap::new(),
            billing: BTreeMap::new(),
            entry: plan.entry.clone(),
            config: plan.config.clone(),
            plan,
            current: (0, current),
            parked: BTreeMap::new(),
            seen: BTreeSet::new(),
            minters: BTreeMap::new(),
            runs,
            waits: AtomicU64::new(0),
            carriers,
        };
        matrix.provision();
        matrix
    }

    /// Give the current node its minting principals, once ([`super::minting_principals`]).
    fn provision(&mut self) {
        if !self.minters.contains_key(&self.current) {
            let tag = format!("xdialect-{}", self.plane);
            let tokens = super::minting_principals(&self.node, &tag, self.runs);
            self.minters
                .insert(self.current.clone(), (tokens, AtomicU64::new(0)));
        }
    }

    /// The token of the principal whose turn it is to mint on the current node.
    fn minter(&self) -> String {
        let (tokens, turn) = self
            .minters
            .get(&self.current)
            .expect("every node is provisioned when it becomes the current one");
        let n = turn.fetch_add(1, Ordering::Relaxed) as usize;
        tokens[n % tokens.len()].clone()
    }

    /// Make the node of this round of the table whose doors admit what this cell's caller needs
    /// the current one, booting it the first time a cell needs it; the node it leaves stays up,
    /// parked, for its later cells.
    fn select(&mut self, cell: &Cell, round: usize) {
        let entries = door_entries(&self.config, &self.entry, cell)
            .unwrap_or_else(|why| panic!("XDIALECT {}: {why}", self.plane));
        let wanted = (round, entries);
        if wanted == self.current {
            return;
        }
        let (node, public_url) = match self.parked.remove(&wanted) {
            Some(parked) => parked,
            None => Self::boot_node(
                &self.plane,
                self.table,
                &self.plan,
                &self.far_ends,
                &wanted.1,
            ),
        };
        let left = std::mem::replace(&mut self.node, node);
        let left_url = std::mem::replace(&mut self.public_url, public_url);
        self.parked.insert(
            std::mem::replace(&mut self.current, wanted),
            (left, left_url),
        );
        self.provision();
    }

    /// One node of the deployment, its config (`config`: the plane's section with each door's
    /// entry written) as the cell needs it; the node and its `public_url`.
    fn boot_node(
        plane: &str,
        table: &Table,
        plan: &Deploy,
        far_ends: &BTreeMap<String, FarEnd>,
        config: &str,
    ) -> (Node, String) {
        let base = |dialect: &str| {
            far_ends
                .get(dialect)
                .map(FarEnd::base_url)
                .unwrap_or_else(|| {
                    panic!("XDIALECT {plane}: deploy.yaml names no far end {dialect}")
                })
        };
        // The admin chain admits keys: the cells' keys are minted by admin keys of their own
        // ([`super::minting_principals`]).
        let mut deployment =
            Deployment::new(&format!("xdialect-{plane}")).admin_auth("[admin-tokens, keys]");
        for image in &plan.stage {
            deployment = match image.as_str() {
                // Standard (busbar-default) links busbar-transport-ws and busbar-transport-grpc;
                // do not stage colliding drop-in copies when a plane fixture lists them.
                "ws-transport" | "grpc-transport" => deployment,
                "webhook-signature" => deployment.staged_image("auth", super::WEBHOOK_SIGNATURE_IMAGE),
                "webrequest-hook" => deployment.staged_image("hook", super::WEBREQUEST_HOOK_IMAGE),
                other => panic!("XDIALECT {plane}: deploy.yaml stages `{other}`, which this harness does not have"),
            };
        }
        for (name, protocol, far_end) in &plan.providers {
            // Only the llm plane's own providers carry its `error_map`; every other plane's
            // members are its own and the llm plane owns no such key for them.
            deployment = if plane == "llm" {
                deployment.keyless_provider(name, protocol, &base(far_end))
            } else {
                deployment.non_llm_keyless_provider(name, protocol, &base(far_end))
            };
        }
        if let Some(image) = &plan.twilio {
            assert!(
                image == "webhook-signature" && plan.stage.iter().any(|staged| staged == image),
                "XDIALECT {plane}: deploy.yaml verifies the Twilio door by `{image}`, which this \
                 harness does not stage"
            );
            // The Twilio door's sender is verified by the auth instance its route names
            // (`twilio`): the staged webhook-signature image's Twilio variant, keyed by the account
            // auth token. The verified sender is granted the plane's streams (deny by default).
            // The telephony route bills each signed delivery, so the role names the group its units
            // are charged to: a billed signed route whose verifier binds no grouped role is not
            // served (`min3_listener_plan::signed_billed_ungrouped`).
            deployment = deployment
                .identity(
                    "twilio",
                    &format!(
                        "{{ module: webhook-signature, settings: {{ variant: twilio, \
                         origin: \"{TWILIO_ORIGIN}\", signing_secret: {{ env: {TWILIO_TOKEN_ENV} }} }} }}"
                    ),
                )
                .env(TWILIO_TOKEN_ENV, TWILIO_TOKEN)
                .role_binding(
                    "twilio",
                    &format!("{{ group: {TWILIO_GROUP}, allowed_streams: [\"*\"] }}"),
                )
                .section(&format!("groups:\n  {TWILIO_GROUP}: {{}}\n"));
        }
        if let Some(image) = &plan.openai_webhooks {
            assert!(
                image == "webhook-signature" && plan.stage.iter().any(|staged| staged == image),
                "XDIALECT {plane}: deploy.yaml verifies OpenAI webhook deliveries by `{image}`, \
                 which this harness does not stage"
            );
            // A signed webhook route is served only once the config binds it to its verifier
            // (`min3_listener_plan::signed_unbound`): the auth instance it names
            // (`openai-webhooks`) is the staged webhook-signature image's Standard Webhooks
            // variant. The route is free (no unit, no group), so no role binding is needed.
            let b64 = base64::engine::general_purpose::STANDARD;
            deployment = deployment
                .identity(
                    OPENAI_WEBHOOKS,
                    &format!(
                        "{{ module: webhook-signature, settings: {{ variant: standard-webhooks, \
                         signing_secret: {{ env: {OPENAI_WEBHOOKS_SECRET_ENV} }} }} }}"
                    ),
                )
                .env(
                    OPENAI_WEBHOOKS_SECRET_ENV,
                    &format!("whsec_{}", b64.encode(OPENAI_WEBHOOKS_SECRET)),
                );
        }
        let mut config = config.to_owned();
        for dialect in far_ends.keys() {
            config = config.replace(&format!("{{far_end:{dialect}}}"), &base(dialect));
        }
        // An agent `trust.approve` names is pinned `jws_issuer_key` to the operator's root: an
        // `unpinned` agent is never sighted, so never approvable (docs/a2a.md "What Busbar
        // verifies", plane-a2a connect.rs). The corpus registers its agents `pin: unpinned` and
        // is kept byte for byte (fixtures/xdialect/a2a/SOURCE.md), so the runner pins each agent
        // it approves here: its registration's `pin:` names the rooted mechanism, its card is
        // served signed by that root, and the root is written as its `trust:` entry.
        let signer = signed_card::key(1);
        let pinned = plane == "a2a" && !plan.approve.is_empty();
        if pinned {
            let mut agent: Option<&str> = None;
            let mut lines = Vec::new();
            for line in config.lines() {
                // An agent entry (`    <name>:`) under `agents.agents`; its members sit deeper.
                if let Some(name) = line
                    .strip_prefix("    ")
                    .filter(|rest| !rest.starts_with(' '))
                    .and_then(|rest| rest.strip_suffix(':'))
                {
                    agent = Some(name);
                }
                let approved = agent.is_some_and(|name| plan.approve.iter().any(|a| a == name));
                if approved && line.trim() == "pin: unpinned" {
                    lines.push(line.replace("pin: unpinned", "pin: jws_issuer_key"));
                } else {
                    lines.push(line.to_owned());
                }
            }
            config = lines.join("\n");
            config.push('\n');
            let root = signed_card::root_of(&signer);
            config.push_str("trust:\n  agents:\n");
            for agent in &plan.approve {
                config.push_str(&format!(
                    "    {agent}:\n      root: {{ mechanism: jws_issuer_key, key: \"{root}\" }}\n"
                ));
            }
        }
        for (dialect, card) in &plan.cards {
            let far = far_ends
                .get(dialect)
                .unwrap_or_else(|| panic!("XDIALECT {plane}: card {dialect} names no far end"));
            assert!(
                !far.ws,
                "XDIALECT {plane}: card {dialect} needs an HTTP far end"
            );
            let mut card = card.to_string();
            for dialect in far_ends.keys() {
                card = card.replace(&format!("{{far_end:{dialect}}}"), &base(dialect));
            }
            // Validate the expanded JSON before installing the persistent discovery answer.
            let mut card: Value =
                json::parse_value(card.as_bytes()).expect("the expanded agent card is JSON");
            if pinned && plan.approve.contains(dialect) {
                card = signed_card::sign_card(card, &signer);
            }
            *far.card.lock().expect("the far end's card") =
                Some(json::to_vec(&card).expect("serialize the agent card"));
        }
        // A case whose caller signs with SigV4 (`transport: sigv4`) is verified by the linked
        // `sigv4` auth module reading the key's issued AWS credential: the data chain names it beside
        // `keys` (as `bedrock_bearer_keys_chain`), or a signed caller is never verified and every
        // such cell reads the dialect's opaque auth refusal.
        let signs = table.cases.values().any(|case| {
            case.caller
                .values()
                .any(|spelling| spelling["transport"].as_str() == Some("sigv4"))
        });
        if signs {
            // The verified AccessKeyId names a credential core issued to the minted key: the
            // caller is admitted as that key (its own grants, and its sealed records, CHECK 6),
            // exactly like the key's bearer token. No role binding grants a signed caller.
            deployment = deployment
                .identity("aws", "{ module: sigv4, issued_kinds: [sigv4] }")
                .chain("[keys, aws]");
        }
        let public_url = deployment.public_url();
        let node = deployment.section(&config).boot().kept_alive();
        for agent in &plan.approve {
            let path = format!("/api/v1/admin/agents/{agent}");
            let report = node.operator("POST", &format!("{path}/connect"), None);
            assert_eq!(
                report.status,
                200,
                "XDIALECT {plane}: connect {agent}: {}",
                report.text()
            );
            let report = report.json();
            let fingerprint = report["fingerprint"].as_str().unwrap_or_else(|| {
                panic!("XDIALECT {plane}: connect {agent} reports no fingerprint: {report}")
            });
            let approved = node.operator(
                "POST",
                &format!("{path}/approve"),
                Some(&json!({ "fingerprint": fingerprint })),
            );
            assert_eq!(
                approved.status,
                200,
                "XDIALECT {plane}: approve {agent}: {}",
                approved.text()
            );
        }
        (node, public_url)
    }

    /// The key field that grants this plane's resources (`allowed_<root term>`).
    fn grant_field(&self) -> &'static str {
        match self.plane.as_str() {
            "llm" => "allowed_pools",
            "decisions" => "allowed_decisions",
            "a2a" => "allowed_agents",
            "streams" => "allowed_streams",
            other => panic!("XDIALECT {other}: this harness knows no grant field for the plane"),
        }
    }

    fn mint(&self, cell: &Cell, sigv4: bool) -> Result<(Key, Option<SigV4Key>), String> {
        let n = self.keys.fetch_add(1, Ordering::Relaxed);
        let name = format!("xdialect-{}-{n}", self.plane);
        let minter = self.minter();
        if sigv4 {
            if !self.mint.is_null() {
                return Err(
                    "deploy.yaml: custom mint fields are not supported for SigV4 keys".to_owned(),
                );
            }
            let (key, akid, secret) = within_mint_budget(&self.waits, || {
                super::mint_aws_as(
                    &self.node,
                    &minter,
                    &name,
                    (self.grant_field(), json!(["*"])),
                )
            })?;
            Ok((key, Some((akid, secret))))
        } else {
            // Key access is deny by default: the key holds every item of the plane under test,
            // unless the plane's deployment mints its own audience and exact agent grants.
            let mut spec = json!({ "name": name });
            spec[self.grant_field()] = json!(["*"]);
            if !self.mint.is_null() && self.mint["audience"].is_null() {
                // The plane's own grant spelled directly (`allowed_streams: ["{upstream}"]`): the
                // key holds exactly the cell's member, and no other mint field is read.
                let mint = expand(&self.mint, cell);
                let field = self.grant_field();
                let fields = mint.as_object().map_or(0, |fields| fields.len());
                if fields != 1 || mint[field].as_array().is_none() {
                    return Err(format!(
                        "deploy.yaml: mint names an audience or exactly the plane's `{field}` list"
                    ));
                }
                spec[field] = mint[field].clone();
            } else if !self.mint.is_null() {
                let mint = expand(&self.mint, cell);
                let audience = mint["audience"]
                    .as_str()
                    .ok_or_else(|| "deploy.yaml: mint names its audience path".to_owned())?;
                if !audience.starts_with('/') {
                    return Err("deploy.yaml: mint.audience is a path under public_url".to_owned());
                }
                spec["audience"] = json!(format!("{}{audience}", self.public_url));
                let grants = mint["grants"].as_array().ok_or_else(|| {
                    "deploy.yaml: mint.grants lists its resource grants".to_owned()
                })?;
                let agents = grants
                    .iter()
                    .map(|grant| {
                        grant
                            .as_str()
                            .and_then(|grant| grant.strip_prefix("agent:"))
                            .filter(|agent| !agent.is_empty())
                            .map(str::to_owned)
                            .ok_or_else(|| format!("deploy.yaml: unsupported mint grant {grant}"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                spec["allowed_agents"] = json!(agents);
            }
            let key = within_mint_budget(&self.waits, || {
                let reply =
                    self.node
                        .operator_as(&minter, "POST", "/api/v1/admin/keys", Some(&spec));
                if reply.status >= 300 {
                    return Err(format!(
                        "the operator mints a key: {} {}",
                        reply.status,
                        reply.text()
                    ));
                }
                let minted = json::parse_value(&reply.body)
                    .map_err(|_| "the mint answered non-JSON".to_owned())?;
                let field = |name: &str| {
                    minted[name]
                        .as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| format!("the mint states no `{name}`: {minted}"))
                };
                Ok(Key {
                    id: field("id")?,
                    token: field("token")?,
                })
            })?;
            Ok((key, None))
        }
    }

    /// The key's sealed records once there is one (or [`WAIT`] has passed): never a panic, so a
    /// unit that never settles is a cell's fault and the run goes on. A signed sender's request
    /// (the Twilio door) is no key's: its unit is the verified sender's, charged to its role's
    /// group ([`TWILIO_GROUP`]), so its records are that group's records no earlier run has read:
    /// the node's other units (every keyed caller's, the operator's) are never its.
    /// `wait: false` reads them once, for a request that opens no unit.
    fn records(
        &self,
        key: &Key,
        sealed: &BTreeSet<String>,
        signed: bool,
        wait: bool,
    ) -> Vec<Value> {
        let deadline = Instant::now() + WAIT;
        loop {
            let read = if signed {
                self.group_records(TWILIO_GROUP)
            } else {
                self.node.records_of(key)
            };
            let records: Vec<Value> = read
                .into_iter()
                .filter(|record| {
                    record["unit"]
                        .as_str()
                        .is_none_or(|unit| !sealed.contains(unit) && !self.seen.contains(unit))
                })
                .collect();
            if !wait || !records.is_empty() || Instant::now() >= deadline {
                return records;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    /// The billing the plane of this record's kind declares (`GET /kinds/{kind}/instances/{id}`
    /// `runtime.plane.facts`), read once per kind.
    fn billing_of(&mut self, record: &Value) -> Result<PlaneBilling, String> {
        let kind = record["kind"].as_str().ok_or_else(|| {
            format!("the unit record names no kind, so its plane's billing is unknown: {record}")
        })?;
        if let Some(billing) = self.billing.get(kind) {
            return Ok(billing.clone());
        }
        let read = |path: &str| -> Result<Value, String> {
            let reply = self.node.operator("GET", path, None);
            if reply.status != 200 {
                return Err(format!(
                    "GET {path} answered {}: {}",
                    reply.status,
                    reply.text()
                ));
            }
            json::parse_value(&reply.body)
                .map_err(|_| format!("GET {path} is not JSON: {}", reply.text()))
        };
        let instances = read(&format!("/api/v1/admin/kinds/{kind}/instances"))?;
        let id = instances["items"][0]["id"]
            .as_str()
            .ok_or_else(|| format!("the `{kind}` kind lists no instance: {instances}"))?
            .to_owned();
        let described = read(&format!("/api/v1/admin/kinds/{kind}/instances/{id}"))?;
        let billing = PlaneBilling::of(&described["runtime"]["plane"]["facts"])
            .map_err(|why| format!("the `{kind}` plane's billing: {why}"))?;
        self.billing.insert(kind.to_owned(), billing.clone());
        Ok(billing)
    }

    /// The payer's bill: `key`'s `by_key` row of `GET /usage` (the day's metering bucket), as the
    /// node serves it now.
    fn key_usage(&self, key: &Key) -> Result<Value, String> {
        let reply = self.node.operator("GET", "/api/v1/admin/usage", None);
        if reply.status != 200 {
            return Err(format!(
                "GET /api/v1/admin/usage answered {}: {}",
                reply.status,
                reply.text()
            ));
        }
        let usage = json::parse_value(&reply.body)
            .map_err(|_| format!("GET /api/v1/admin/usage is not JSON: {}", reply.text()))?;
        usage["by_key"]
            .as_array()
            .and_then(|rows| {
                rows.iter()
                    .find(|row| row["id"].as_str() == Some(key.id.as_str()))
                    .cloned()
            })
            .ok_or_else(|| {
                format!(
                    "GET /usage has no `by_key` row for the key {} (by_key_truncated {})",
                    key.id, usage["by_key_truncated"]
                )
            })
    }

    /// CHECK 6, a run's one bill (RUN-ONCE rule 4). A served mode spelling stating `run` shows a
    /// finished run: its units are the run's, billed once to its payer (the key that created it),
    /// never on this unit's record (the case's `units` are the unit's own: its fee). From the
    /// first answer stating it, after EVERY operation under the key (a read of the run, a delete
    /// after its create, stating `run` or not), the payer's bill ([`Matrix::key_usage`]) is
    /// exactly the run's units once plus the classes the key's units billed ([`run_bill_holds`]):
    /// never 0, never twice. Waited for until it holds (or [`WAIT`] has passed), failed at once
    /// when a count passes it, then read again for [`RUN_BILL_QUIET`] so a second bill a later
    /// tick files is read. `sealed`: this operation sealed its one unit.
    fn run_bill(
        &self,
        cell: &Cell,
        case: &Case,
        side: &Value,
        billing: &PlaneBilling,
        sealed: bool,
        context: &mut RunKey<'_>,
    ) -> Vec<Fault> {
        let stated = match run_units(side) {
            Ok(stated) => stated,
            Err(why) => return vec![Fault::case(6, why)],
        };
        if let Some(units) = &stated {
            if let Some(class) = units.keys().find(|class| {
                billing.fee_units.contains(*class) || billing.measured.contains(*class)
            }) {
                return vec![Fault::case(
                    6,
                    format!(
                        "the case's `run` bills `{class}`: a fee unit is the request's and a measured class the host's, never a run's usage"
                    ),
                )];
            }
            if let Some(held) = context.run_bill.as_ref().filter(|held| *held != units) {
                return vec![Fault::case(
                    6,
                    format!(
                        "the case's `run` bills {units:?}; an earlier operation under this key showed the run billing {held:?}: one key observes one run"
                    ),
                )];
            }
            if context.run_bill.is_none() {
                context.run_bill = Some(units.clone());
            }
        }
        if sealed {
            context.units += 1;
            for (class, count) in case.units_for(&cell.upstream) {
                if !billing.fee_units.contains(&class) && !billing.measured.contains(&class) {
                    *context.billed.entry(class).or_default() += count;
                }
            }
        }
        let Some(run) = &context.run_bill else {
            return Vec::new();
        };
        let mut want = context.billed.clone();
        for (class, count) in run {
            *want.entry(class.clone()).or_default() += count;
        }
        let deadline = Instant::now() + WAIT;
        let mut held_since: Option<Instant> = None;
        loop {
            let judged = match self.key_usage(context.key) {
                Ok(row) => run_bill_holds(&row, &want, context.units, billing),
                Err(why) => RunBill::Short(why),
            };
            match judged {
                RunBill::Over(why) => return vec![Fault::product(6, why)],
                RunBill::Holds => {
                    let since = *held_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= RUN_BILL_QUIET {
                        return Vec::new();
                    }
                }
                RunBill::Short(why) => {
                    held_since = None;
                    if Instant::now() >= deadline {
                        return vec![Fault::product(
                            6,
                            format!(
                                "after {WAIT:?} the run's one bill is not on its payer's: {why}"
                            ),
                        )];
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The node's sealed records charged to `group`, as `/records` serves them now.
    fn group_records(&self, group: &str) -> Vec<Value> {
        let reply = self.node.operator(
            "GET",
            &format!("/api/v1/admin/records?group={group}&limit=1000"),
            None,
        );
        json::parse_value(&reply.body)
            .ok()
            .and_then(|page| page["items"].as_array().map(|items| items.to_vec()))
            .unwrap_or_default()
    }

    /// The audit rows of these actions (waited for until one names `unit`, or [`WAIT`]).
    fn audit(&self, actions: &BTreeSet<String>, unit: Option<&str>) -> Vec<Value> {
        let mut rows = Vec::new();
        for action in actions {
            let deadline = Instant::now() + WAIT;
            loop {
                let reply = self.node.operator(
                    "GET",
                    &format!("/api/v1/admin/audit?action={action}&limit=1000"),
                    None,
                );
                let got: Vec<Value> = json::parse_value(&reply.body)
                    .ok()
                    .and_then(|page| {
                        page["items"]
                            .as_array()
                            .map(|items| items.iter().cloned().collect())
                    })
                    .unwrap_or_default();
                if audited(&got, action, unit) || Instant::now() >= deadline {
                    rows.extend(got);
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
        rows
    }

    /// Every AUDIT_DEGRADED row of the unit `unit` (outcome `degraded`, newest first): its whole
    /// set once its sealed record is readable ([`degraded_rows`]).
    fn degraded(&self, unit: Option<&str>) -> Result<Vec<Value>, String> {
        degraded_rows(&self.node, unit)
    }

    fn counts(&self) -> BTreeMap<String, usize> {
        self.far_ends
            .iter()
            .map(|(dialect, far)| (dialect.clone(), far.count()))
            .collect()
    }

    /// Send the outgoing request as `key` over the caller's transport.
    fn call(
        &self,
        transport: Transport,
        out: &Outgoing,
        key: &Key,
        signer: Option<&SigV4Key>,
        sigv4: &Value,
    ) -> Result<Answered, String> {
        let mut headers = out.headers.clone();
        // A signed sender (the Twilio door) presents its request signature, never a key.
        let mut signed = false;
        for (_, value) in &mut headers {
            if value.contains("{twilio_signature}") {
                let token = self.twilio_token.ok_or_else(|| {
                    "the case signs as Twilio, but deploy.yaml configures no `twilio`".to_owned()
                })?;
                *value = value.replace("{twilio_signature}", &twilio_signature(token, &out.target));
                signed = true;
            }
        }
        // A Standard Webhooks sender (OpenAI's webhook deliveries) signs a fresh message id and
        // the time it sends at over the exact body, and presents no key.
        if headers
            .iter()
            .any(|(_, value)| value.contains("{webhook_signature}"))
        {
            if self.plan.openai_webhooks.is_none() {
                return Err(
                    "the case signs a webhook delivery, but deploy.yaml configures no \
                     `openai_webhooks`"
                        .to_owned(),
                );
            }
            let id = format!(
                "msg_xdialect_{}",
                self.deliveries.fetch_add(1, Ordering::Relaxed)
            );
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs())
                .to_string();
            let signature =
                standard_webhooks_signature(&OPENAI_WEBHOOKS_SECRET, &id, &timestamp, &out.body);
            for (_, value) in &mut headers {
                *value = value
                    .replace("{webhook_id}", &id)
                    .replace("{webhook_timestamp}", &timestamp)
                    .replace("{webhook_signature}", &signature);
            }
            signed = true;
        }
        match (transport, signer) {
            _ if signed => {}
            (Transport::SigV4, Some((akid, secret))) => {
                let (path, query) = out
                    .target
                    .split_once('?')
                    .unwrap_or((out.target.as_str(), ""));
                let signing = super::SigV4 {
                    akid: akid.clone(),
                    secret: secret.clone(),
                    region: sigv4["region"].as_str().unwrap_or_default().to_owned(),
                    service: sigv4["service"].as_str().unwrap_or_default().to_owned(),
                };
                // One clock reading for the one signature.
                let epoch = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |since| since.as_secs());
                headers.extend(super::sigv4_headers(
                    &signing,
                    &out.method,
                    &format!("127.0.0.1:{}", self.node.data),
                    path,
                    query,
                    &out.body,
                    epoch,
                ));
            }
            _ => headers.push(("Authorization".to_owned(), super::bearer(&key.token))),
        }
        match transport {
            Transport::Http | Transport::SigV4 => {
                if !out.body.is_empty()
                    && !headers
                        .iter()
                        .any(|(n, _)| n.eq_ignore_ascii_case("content-type"))
                {
                    headers.push(("Content-Type".to_owned(), "application/json".to_owned()));
                }
                http_call(
                    self.node.data,
                    &out.method,
                    &out.target,
                    &headers,
                    &out.body,
                )
            }
            Transport::Grpc => self
                .runtime
                .block_on(super::grpc_call(
                    self.node.data,
                    &out.target,
                    &headers,
                    &out.grpc,
                ))
                .map(|answer| Answered {
                    status: answer.http_status,
                    headers: answer
                        .content_type
                        .map(|ct| vec![("content-type".to_owned(), ct)])
                        .unwrap_or_default(),
                    body: answer.body,
                    // A gRPC call ran to its end only when it closed OK; a non-zero grpc-status in its
                    // trailers is the call failing (gRPC over HTTP/2), its document's failed end.
                    complete: answer.trailers && answer.grpc_status.as_deref() == Some("0"),
                    frames: Vec::new(),
                    grpc_status: answer.grpc_status,
                    grpc_message: answer.grpc_message,
                    grpc_details: answer.grpc_details,
                    call_id: None,
                }),
            Transport::Ws => self.runtime.block_on(ws_session(
                self.node.data,
                &out.target,
                &headers,
                &out.session,
            )),
        }
    }

    /// Run these runs of one cell; their faults, deduplicated.
    fn cell(&mut self, cell: &Cell, runs: &[Run]) -> Vec<Fault> {
        let table: &'t Table = self.table;
        let case = &table.cases[&cell.case];
        let caller = expand(&case.caller[&cell.caller], cell);
        // A refused row's case may spell no side for its upstream (the table loader admits it):
        // nothing is scripted there, as the plane refuses before any egress.
        let upstream = case
            .upstream
            .get(&cell.upstream)
            .map_or(Value::Null, |spelling| expand(spelling, cell));
        let mut faults: Vec<Fault> = Vec::new();
        for &run in runs {
            for fault in self.run(cell, case, &caller, &upstream, run) {
                if !faults.contains(&fault) {
                    faults.push(fault);
                }
            }
        }
        faults
    }

    fn run(
        &mut self,
        cell: &Cell,
        case: &Case,
        caller: &Value,
        upstream: &Value,
        run: Run,
    ) -> Vec<Fault> {
        let table: &'t Table = self.table;
        let whole_rows: &'t [Cell] = self.whole_rows;
        let caller_transport = match transport(caller, false) {
            Ok(transport) => transport,
            Err(why) => return vec![Fault::case(1, why)],
        };
        // An `unheld` row stands only where the build assigns no carrier to its upstream's far end
        // (decided once, at boot, from the build's own carrier line), and it names the prerequisite
        // send whose refusal leaves its task unheld.
        if cell.unheld {
            let carrier = self
                .plan
                .far_end_carriers
                .get(&cell.upstream)
                .map(String::as_str);
            if let Err(why) = unheld_admitted(&cell.upstream, carrier, self.carriers.as_ref()) {
                return vec![Fault::case(1, why)];
            }
            if caller["before"].is_null() {
                return vec![Fault::case(
                    1,
                    format!(
                        "an `unheld` row's case names no prerequisite send for {}",
                        cell.caller
                    ),
                )];
            }
        }
        let (key, signer) = match self.mint(cell, caller_transport == Transport::SigV4) {
            Ok(minted) => minted,
            Err(why) => return vec![Fault::product(4, why)],
        };
        let mut context = RunKey {
            key: &key,
            signer: signer.as_ref(),
            run: Run::Whole,
            sealed: BTreeSet::new(),
            answer: None,
            run_bill: None,
            billed: BTreeMap::new(),
            units: 0,
        };
        let mut bindings = BTreeMap::new();
        let mut prerequisites: Vec<Value> = Vec::new();
        if (run != Run::Refused || cell.unheld) && !caller["before"].is_null() {
            let Some(listed) = caller["before"].as_array() else {
                return vec![Fault::case(1, "before is a list of prerequisite cases")];
            };
            prerequisites.extend(listed.iter().cloned());
        }
        // A served row whose mode spelling states `owns_record: true` reads a record its own caller
        // created: the case that creates it runs first, under this run's key (`creator_of`).
        let spelling = &caller[cell.mode.word()];
        let owns_record =
            run != Run::Refused && !cell.unheld && spelling["owns_record"].as_bool() == Some(true);
        if owns_record {
            match creator_of(table, cell, spelling) {
                Ok(id) => prerequisites.insert(0, json!({ "case": id, "capture": {} })),
                Err(why) => return vec![Fault::case(1, why)],
            }
        }
        if !prerequisites.is_empty() {
            for prerequisite in prerequisites.iter() {
                let Some(id) = prerequisite["case"].as_str() else {
                    return vec![Fault::case(1, "a prerequisite names its case")];
                };
                let Some(required) = table.cases.get(id) else {
                    return vec![Fault::case(1, format!("unknown prerequisite case {id}"))];
                };
                let (Some(caller_spelling), Some(upstream_spelling)) = (
                    required.caller.get(&cell.caller),
                    required.upstream.get(&cell.upstream),
                ) else {
                    return vec![Fault::case(
                        1,
                        format!("prerequisite {id} misses this dialect pair"),
                    )];
                };
                if !caller_spelling["before"].is_null() {
                    return vec![Fault::case(1, "prerequisites cannot nest")];
                }
                if !caller_spelling["whole"].is_object() || !upstream_spelling["whole"].is_object()
                {
                    return vec![Fault::case(
                        1,
                        format!("prerequisite {id} must define a whole exchange"),
                    )];
                }
                let mut setup_cell = cell.clone();
                setup_cell.case = id.to_owned();
                setup_cell.op.clone_from(&required.op);
                setup_cell.mode = Mode::Whole;
                setup_cell.unheld = false;
                // An `unheld` row's prerequisite is refused with this pair's own (refused) row of
                // the prerequisite's operation, exactly as that row is judged, looked up in the whole
                // table (that row is another case's, so it may sit in another part); every other
                // prerequisite is served.
                if cell.unheld {
                    let pinned = whole_rows.iter().find(|row| {
                        row.caller == cell.caller
                            && row.upstream == cell.upstream
                            && row.op == required.op
                            && row.mode == Mode::Whole
                            && !row.unheld
                    });
                    let Some(Cell {
                        expect: Expect::Refused(refusal),
                        ..
                    }) = pinned
                    else {
                        return vec![Fault::case(
                            1,
                            format!(
                                "an `unheld` row's prerequisite {id}: the table holds no refused {} whole row for {}->{}",
                                required.op, cell.caller, cell.upstream
                            ),
                        )];
                    };
                    setup_cell.expect = Expect::Refused(refusal.clone());
                    context.run = Run::Refused;
                } else {
                    setup_cell.expect = Expect::Served;
                    context.run = Run::Whole;
                }
                let setup_caller = bind(&expand(caller_spelling, &setup_cell), &bindings);
                let setup_upstream = expand(upstream_spelling, &setup_cell);
                let faults = if bindings.is_empty() {
                    self.exchange(
                        &setup_cell,
                        required,
                        &setup_caller,
                        &setup_upstream,
                        &mut context,
                    )
                } else {
                    let setup_case = bind_case(required, &cell.caller, &bindings);
                    self.exchange(
                        &setup_cell,
                        &setup_case,
                        &setup_caller,
                        &setup_upstream,
                        &mut context,
                    )
                };
                if !faults.is_empty() {
                    return faults
                        .into_iter()
                        .map(|mut fault| {
                            fault.why = format!("prerequisite {id}: {}", fault.why);
                            fault
                        })
                        .collect();
                }
                let Some(captures) = prerequisite["capture"].as_object() else {
                    return vec![Fault::case(1, "a prerequisite lists its capture pointers")];
                };
                for (name, pointer) in captures.iter() {
                    if name.is_empty()
                        || name.contains(['{', '}'])
                        || matches!(name.as_str(), "caller" | "upstream")
                        || bindings.contains_key(name.as_str())
                    {
                        return vec![Fault::case(
                            1,
                            format!("invalid or repeated capture name {name}"),
                        )];
                    }
                    // A refused prerequisite names no task: an `unheld` row's verb names one no
                    // send created.
                    let captured = if cell.unheld {
                        Some(UNHELD_TASK)
                    } else {
                        pointer
                            .as_str()
                            .filter(|p| p.starts_with('/'))
                            .and_then(|p| {
                                context
                                    .answer
                                    .as_ref()
                                    .and_then(|answer| json::pointer(answer, p))
                            })
                            .and_then(|v| v.as_str())
                            .filter(|v| !v.is_empty())
                    };
                    let Some(captured) = captured else {
                        return vec![Fault::product(
                            4,
                            format!("prerequisite {id} has no string at capture {name}"),
                        )];
                    };
                    bindings.insert(name.to_owned(), captured.to_owned());
                }
            }
        }
        context.run = run;
        // An `unheld` row's verb is answered its refusal for the task it names (`{task}` in the
        // row's words is that id).
        let filled;
        let cell = if cell.unheld {
            let mut verb = cell.clone();
            if let Expect::Refused(refusal) = &mut verb.expect {
                for (name, value) in &bindings {
                    refusal.words = refusal.words.replace(&format!("{{{name}}}"), value);
                }
            }
            filled = verb;
            &filled
        } else {
            cell
        };
        let caller = bind(caller, &bindings);
        let case = bind_case(case, &cell.caller, &bindings);
        let mut faults = self.exchange(cell, &case, &caller, upstream, &mut context);
        // Owner isolation: once per cell (its first run), the same read under a second key, one
        // that created nothing, is refused 404 and never reaches the far end.
        if owns_record && runs_of(cell).first() == Some(&run) {
            faults.extend(self.stranger_read(cell, &case, &caller, upstream, caller_transport));
        }
        // No existence oracle: a not-attributable refusal is the answer, byte for byte, for an id
        // that never existed, read under this row's key.
        let parity = match &cell.expect {
            Expect::Refused(refusal) => {
                run == Run::Refused && !cell.unheld && not_attributable(refusal)
            }
            Expect::Served => false,
        };
        if parity {
            context.run = Run::Refused;
            faults.extend(self.never_created_read(cell, &case, &caller, upstream, &mut context));
        }
        faults
    }

    /// A not-attributable row's read of [`NEVER_CREATED`] under the row's own key, judged against
    /// the row's own refusal as a refused row is (checks 2, 3 and 6): the same status, code and
    /// message, so the row's 404 says nothing of whether its record exists.
    fn never_created_read(
        &mut self,
        cell: &Cell,
        case: &Case,
        caller: &Value,
        upstream: &Value,
        context: &mut RunKey<'_>,
    ) -> Vec<Fault> {
        let ghost = match never_created(caller, cell.mode.word()) {
            Ok(ghost) => ghost,
            Err(why) => return vec![Fault::case(1, why)],
        };
        self.exchange(cell, case, &ghost, upstream, context)
            .into_iter()
            .map(|mut fault| {
                fault.why = format!(
                    "an id that never existed ({NEVER_CREATED}), read under the row's key: {}",
                    fault.why
                );
                fault
            })
            .collect()
    }

    /// An `owns_record` row's read under a second key, not its creator's: refused
    /// [`NOT_ATTRIBUTABLE`], as a refused row is judged (checks 2, 3 and 6).
    fn stranger_read(
        &mut self,
        cell: &Cell,
        case: &Case,
        caller: &Value,
        upstream: &Value,
        caller_transport: Transport,
    ) -> Vec<Fault> {
        let (key, signer) = match self.mint(cell, caller_transport == Transport::SigV4) {
            Ok(minted) => minted,
            Err(why) => return vec![Fault::product(4, why)],
        };
        let mut stranger = cell.clone();
        stranger.expect = Expect::Refused(Refusal {
            status: NOT_ATTRIBUTABLE.0,
            kind: NOT_ATTRIBUTABLE.1.to_owned(),
            words: NOT_ATTRIBUTABLE.2.to_owned(),
            audit: None,
        });
        let mut context = RunKey {
            key: &key,
            signer: signer.as_ref(),
            run: Run::Refused,
            sealed: BTreeSet::new(),
            answer: None,
            run_bill: None,
            billed: BTreeMap::new(),
            units: 0,
        };
        self.exchange(&stranger, case, caller, upstream, &mut context)
            .into_iter()
            .map(|mut fault| {
                fault.why = format!("a second key reading the creator's record: {}", fault.why);
                fault
            })
            .collect()
    }

    fn exchange(
        &mut self,
        cell: &Cell,
        case: &Case,
        caller: &Value,
        upstream: &Value,
        context: &mut RunKey<'_>,
    ) -> Vec<Fault> {
        context.answer = None;
        let run = context.run;
        let key = context.key;
        let signer = context.signer;
        let table: &'t Table = self.table;
        let shapes = &table.shapes;
        let mode = cell.mode.word();
        let (caller_transport, upstream_transport) =
            match (transport(caller, false), transport(upstream, true)) {
                (Ok(c), Ok(u)) => (c, u),
                (Err(why), _) | (_, Err(why)) => return vec![Fault::case(1, why)],
            };
        if cell.mode == Mode::Stream
            && (caller_transport == Transport::Ws || upstream_transport == Transport::Ws)
        {
            return vec![Fault::case(
                5,
                "a WebSocket session is a whole row: its events are its frames",
            )];
        }
        let side = &caller[mode];
        let out = match outgoing(side, caller_transport, shapes, cell) {
            Ok(out) => out,
            Err(why) => return vec![Fault::case(1, why)],
        };
        let mut faults = caller_request_valid(shapes, cell, &out.messages);
        let up = &upstream[mode];
        let Some(far) = self.far_ends.get(&cell.upstream) else {
            faults.push(Fault::case(
                2,
                format!("deploy.yaml has no far end for {}", cell.upstream),
            ));
            return faults;
        };

        // Script the upstream's far end.
        let mut scripted_messages: Vec<Value> = Vec::new();
        let mut scripted_kind = MessageKind::Answer;
        let mut scripted_env = Value::Null;
        let mut upstream_content: Option<String> = None;
        // How long the far end holds the session after it accepts ([`SESSION_HOLD`]; check 6).
        let mut held = Duration::ZERO;
        // A served row the plane answers itself (`local: true`): its far end is never dialled.
        let local = run != Run::Refused && up["local"].as_bool() == Some(true);
        let route = if run == Run::Refused || local {
            far.set(Script::Unset);
            None
        } else {
            let route = match up["route"].as_str().map(Route::parse) {
                Some(Ok(route)) => route,
                Some(Err(why)) => return [faults, vec![Fault::case(2, why)]].concat(),
                None => {
                    return [
                        faults,
                        vec![Fault::case(
                            2,
                            format!("{}'s spelling has no `route`", cell.upstream),
                        )],
                    ]
                    .concat()
                }
            };
            let answer = &up["answer"];
            let status = answer["status"]
                .as_u64()
                .and_then(|s| u16::try_from(s).ok())
                .unwrap_or(200);
            let mut headers = headers_of(&answer["headers"]);
            if let Some(ct) = answer["content_type"].as_str() {
                headers.push(("content-type".to_owned(), ct.to_owned()));
            }
            if upstream_transport == Transport::Grpc
                && !headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            {
                headers.push(("content-type".to_owned(), "application/grpc".to_owned()));
            }
            match (upstream_transport, run) {
                (Transport::Ws, _) => match steps(&up["session"]) {
                    Ok(plan) => {
                        let sends: Vec<Value> = plan
                            .iter()
                            .filter_map(|s| match s {
                                Step::Send(e) => Some(e.clone()),
                                Step::Await(_) => None,
                            })
                            .collect();
                        scripted_messages.clone_from(&sends);
                        scripted_kind = MessageKind::Event;
                        scripted_env = json!({ "frames": sends });
                        far.set(Script::Session(plan));
                        held = SESSION_HOLD;
                    }
                    Err(why) => return [faults, vec![Fault::case(3, why)]].concat(),
                },
                (Transport::Grpc, Run::Whole) => {
                    let (frame, message) =
                        match scripted_proto(shapes, cell, MessageKind::Answer, &answer["body"]) {
                            Ok(encoded) => encoded,
                            Err(why) => return [faults, vec![Fault::case(3, why)]].concat(),
                        };
                    scripted_env = json!({ "body": message.clone() });
                    scripted_messages.push(message);
                    far.set(Script::Whole {
                        status,
                        headers,
                        body: Framing::Grpc.encode(&[frame]).concat(),
                    });
                }
                (_, Run::Whole) if answer["raw"].is_str() => {
                    // A whole answer of bytes no JSON document defines (an OpenAI speech answer's
                    // audio): sent as written, with the case's content type.
                    let raw = answer["raw"].as_str().unwrap_or_default();
                    let body = match base64::engine::general_purpose::STANDARD.decode(raw) {
                        Ok(body) => body,
                        Err(_) => {
                            return [
                                faults,
                                vec![Fault::case(
                                    3,
                                    format!(
                                        "{}'s scripted `raw` answer is not base64",
                                        cell.upstream
                                    ),
                                )],
                            ]
                            .concat()
                        }
                    };
                    scripted_env = json!({ "body": { "raw": raw } });
                    far.set(Script::Whole {
                        status,
                        headers,
                        body,
                    });
                }
                (_, Run::Whole) => {
                    let body = json::to_vec(&answer["body"]).unwrap_or_default();
                    scripted_messages.push(answer["body"].clone());
                    // A far end answering a failure status answers its dialect's documented error
                    // (as the plane's own table reads it: a status of 400 or more is an error).
                    if status >= 400 {
                        scripted_kind = MessageKind::Error;
                    }
                    scripted_env = json!({ "body": answer["body"].clone() });
                    if headers.iter().all(|(n, _)| n != "content-type") {
                        headers.push(("content-type".to_owned(), "application/json".to_owned()));
                    }
                    far.set(Script::Whole {
                        status,
                        headers,
                        body,
                    });
                }
                (_, Run::Stream(_) | Run::Failing) => {
                    let framing = match answer["framing"].as_str().and_then(Framing::parse) {
                        Some(framing) => framing,
                        None => {
                            return [
                                faults,
                                vec![Fault::case(
                                    5,
                                    format!(
                                        "{}'s scripted stream names no `framing`",
                                        cell.upstream
                                    ),
                                )],
                            ]
                            .concat()
                        }
                    };
                    if upstream_transport == Transport::Grpc && framing != Framing::Grpc {
                        return [
                            faults,
                            vec![Fault::case(5, "a gRPC upstream stream uses grpc framing")],
                        ]
                        .concat();
                    }
                    let (frames, messages) = match scripted_events(answer) {
                        Ok(read) => read,
                        Err(why) => return [faults, vec![Fault::case(5, why)]].concat(),
                    };
                    let (frames, messages) = if upstream_transport == Transport::Grpc {
                        let mut wire = Vec::new();
                        let mut decoded = Vec::new();
                        for event in answer["events"]
                            .as_array()
                            .expect("scripted_events checked the array")
                            .iter()
                        {
                            let message = if event["raw"].is_null() {
                                &event["data"]
                            } else {
                                &event["raw"]
                            };
                            match scripted_proto(shapes, cell, MessageKind::Event, message) {
                                Ok((frame, message)) => {
                                    wire.push(frame);
                                    decoded.push(message);
                                }
                                Err(why) => return [faults, vec![Fault::case(3, why)]].concat(),
                            }
                        }
                        (wire, decoded)
                    } else {
                        (frames, messages)
                    };
                    scripted_kind = MessageKind::Event;
                    scripted_messages = messages;
                    let content_frames: Option<Vec<StreamEvent>> =
                        if upstream_transport == Transport::Grpc {
                            Some(
                                scripted_messages
                                    .iter()
                                    .map(|message| StreamEvent {
                                        name: None,
                                        data: json::to_vec(message)
                                            .expect("serialize a decoded protobuf event"),
                                    })
                                    .collect(),
                            )
                        } else {
                            None
                        };
                    match up["content"].as_str() {
                        Some(pointer) => {
                            upstream_content = Some(assemble(
                                content_frames.as_deref().unwrap_or(&frames),
                                pointer,
                            ))
                        }
                        None => faults.push(Fault::case(
                            5,
                            format!(
                                "{}'s scripted stream names no `content` pointer",
                                cell.upstream
                            ),
                        )),
                    }
                    let pieces = framing.encode(&frames);
                    let (writes, complete) = match run {
                        Run::Stream(cut) => (cut.writes(&pieces), true),
                        _ => {
                            // The far end fails mid-stream: half the events, then the cut.
                            let half = frames.len() / 2;
                            (pieces[..half.min(pieces.len())].to_vec(), false)
                        }
                    };
                    far.set(Script::Stream {
                        status,
                        headers,
                        writes,
                        complete,
                    });
                }
                (_, Run::Refused) => {}
            }
            Some(route)
        };

        // Call, as a key of this run's own.
        let before = self.counts();
        // The wall time around the call the harness opens and closes: a measured class of its unit
        // (check 6) is bounded by it.
        let called = Instant::now();
        let answered = self.call(caller_transport, &out, key, signer, &caller["sigv4"]);
        let observed = called.elapsed();
        // The envelope the caller sent: its `{call_id}` is the member's own call id.
        let caller_env = match answered.as_ref().ok().and_then(|a| a.call_id.as_deref()) {
            Some(id) => bind_call_id(&out.envelope, id),
            None => out.envelope.clone(),
        };
        let mut credentials = vec![key.token.clone()];
        if let Some((akid, secret)) = &signer {
            credentials.push(akid.clone());
            credentials.push(secret.clone());
        }
        let mut received_here = Vec::new();
        let mut elsewhere = Vec::new();
        let mut dialled = 0;
        for (dialect, far_end) in &self.far_ends {
            let mut got = far_end.since(before.get(dialect).copied().unwrap_or(0));
            if *dialect == cell.upstream {
                // A registration with `reverify_ttl: 0s` has its card looked at before every call
                // (plane docs/a2a.md "Which card"; plane-agents/src/lib.rs `reverify_ns`): the card
                // fetches ahead of the operation are that documented look, not the operation. Only
                // those leading ones are set aside; a discovery after the operation began stays a
                // request the far end received, held to the route by check 2.
                let leading = got.iter().take_while(|r| r.is_discovery()).count();
                got.drain(..leading);
            }
            dialled += got.len();
            if *dialect == cell.upstream {
                received_here = got;
            } else if !got.is_empty() {
                elsewhere.push(format!("{dialect} ({} request(s))", got.len()));
            }
        }
        // A caller that signs as Twilio presents no key: its unit is the verified sender's.
        let signed = out
            .headers
            .iter()
            .any(|(_, value)| value.contains("{twilio_signature}"));
        // No unit is opened for a refusal core answers before admission, nor for a delivery the
        // plane answers itself on a free signed route: their records are read once, not waited for.
        let core_refused = matches!(cell.expect, Expect::Refused(_))
            && caller["error"]["document"].as_str() == Some(CORE_DOCUMENT);
        let records = self.records(key, &context.sealed, signed, !(core_refused || local));
        for record in &records {
            if let Some(unit) = record["unit"].as_str() {
                context.sealed.insert(unit.to_owned());
                self.seen.insert(unit.to_owned());
            } else {
                faults.push(Fault::product(6, "a sealed record has no unit identifier"));
            }
        }
        // The cell's unit is its ONE sealed record's: none, or more than one, names no unit (check 6
        // states the count), so no other unit's audit rows or bill are judged as this cell's.
        let one: Option<&Value> = match records.as_slice() {
            [record] => Some(record),
            _ => None,
        };
        let unit = one.and_then(|r| r["unit"].as_str()).map(str::to_owned);
        let read = match answered {
            Ok(read) => read,
            Err(why) => {
                faults.push(Fault::product(
                    3,
                    format!("the caller read no answer: {why}"),
                ));
                return faults;
            }
        };

        // A refused row.
        if let Expect::Refused(refusal) = &cell.expect {
            // A dialect whose error body carries no kind (the table's `-`, Cohere's: its status is
            // the kind) states only where its words are.
            let error_at = caller["error"]["words"].as_str().map(|words| ErrorAt {
                kind: caller["error"]["kind"].as_str().map(str::to_owned),
                words: words.to_owned(),
            });
            let actions: BTreeSet<String> = refusal.audit.iter().cloned().collect();
            let audit = self.audit(&actions, unit.as_deref());
            let after = Aftermath {
                dialled,
                records: &records,
                audit: &audit,
            };
            // The caller dialect's spelling decides how its refusals are stated: a gRPC caller's in
            // its gRPC status (`error.grpc_status` maps the table's refusal to it); a caller whose
            // `error.document` is AIP-193 in `{"error": Status}` (`error.google_rpc` maps it); one
            // whose version defines no error document (`none`) by status, words and Content-Type;
            // every other caller's in an HTTP status and its pinned error document.
            faults.extend(
                match (caller_transport, caller["error"]["document"].as_str()) {
                    (Transport::Grpc, _) => grpc_refusal_holds(
                        cell,
                        refusal,
                        &read,
                        error_at.as_ref(),
                        &caller["error"]["grpc_status"],
                        &after,
                    ),
                    (_, Some(AIP_193)) => aip193_refusal_holds(
                        cell,
                        refusal,
                        &read,
                        &caller["error"]["google_rpc"],
                        &after,
                    ),
                    (_, Some("none")) => {
                        bare_refusal_holds(cell, refusal, &read, &caller["error"], &after)
                    }
                    (_, Some(CORE_DOCUMENT)) => core_refusal_holds(refusal, &read, &after),
                    (_, Some(other)) => vec![Fault::case(
                        4,
                        format!(
                            "{}'s `error.document` is {other}, not {AIP_193} or none",
                            cell.caller
                        ),
                    )],
                    (_, None) => {
                        refusal_holds(shapes, cell, refusal, &read, error_at.as_ref(), &after)
                    }
                },
            );
            return faults;
        }
        // A served row the plane answers itself: the caller's `local_answer`, nothing dialled.
        if local {
            faults.extend(local_answer_holds(side, &read, dialled, &records));
            return faults;
        }
        let route = route.expect("a served run has its upstream route");

        if upstream_transport == Transport::Grpc {
            for request in &received_here {
                if !request.is_grpc() {
                    faults.push(Fault::product(
                        2,
                        "the gRPC upstream request has no application/grpc content type",
                    ));
                }
                if !request.done {
                    faults.push(Fault::product(2, "the gRPC upstream request did not end"));
                }
            }
        }

        // Checks 2 and 3.
        faults.extend(upstream_request_valid(
            shapes,
            cell,
            &route,
            &received_here,
            &elsewhere,
            &credentials,
        ));
        let expect = AnswerExpect {
            status: side["status"]
                .as_u64()
                .and_then(|s| u16::try_from(s).ok())
                .unwrap_or(match caller_transport {
                    Transport::Ws => 101,
                    _ => 200,
                }),
            content_type: side["content_type"].as_str().map(str::to_ascii_lowercase),
        };
        // A synthetic 503 from walk exhaustion (far status != 503, no upstream Retry-After) states
        // Retry-After as delta-seconds; a replayed transient upstream error preserves the scripted
        // upstream's exact Retry-After header (including exact absence when omitted).
        if run == Run::Whole && matches!(caller_transport, Transport::Http | Transport::SigV4) {
            let far_status = up["answer"]["status"]
                .as_u64()
                .and_then(|s| u16::try_from(s).ok())
                .unwrap_or(200);
            let scripted_ra = up["answer"]["headers"].as_object().and_then(|h| {
                h.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
                    .and_then(|(_, v)| v.as_str())
            });
            let got_ra: Vec<&str> = read
                .headers
                .iter()
                .filter(|(k, _)| k == "retry-after")
                .map(|(_, v)| v.as_str())
                .collect();
            let translated_529 = far_status == 529 && expect.status == 503;
            let replayed_transient =
                transient_status(far_status) && (expect.status == far_status || translated_529);
            if expect.status == 503 && !replayed_transient && scripted_ra.is_none() {
                faults.extend(retry_after_holds(far_status, &read));
            } else if replayed_transient {
                let want: Vec<&str> = scripted_ra.into_iter().collect();
                if got_ra != want {
                    faults.push(Fault::product(
                        3,
                        format!(
                            "the far end answered {far_status} with Retry-After {want:?}, \
                             but the caller read {got_ra:?}"
                        ),
                    ));
                }
            }
        }
        let stream = if run == Run::Whole {
            None
        } else {
            Some(stream_expect(side))
        };
        match (caller_transport, &stream) {
            (Transport::Grpc, Some(Ok(expect_stream)))
                if expect_stream.framing != Framing::Grpc =>
            {
                faults.push(Fault::case(5, "a gRPC caller stream uses grpc framing"));
            }
            _ => {}
        }
        // Keep framing failures while decoding each complete protobuf message into the same
        // semantic JSON that the other transports lend to the six checks.
        let grpc_decoded = if caller_transport == Transport::Grpc {
            let mut decoded = Framing::Grpc.decode(&read.body);
            let kind = if run == Run::Whole {
                MessageKind::Answer
            } else {
                MessageKind::Event
            };
            for (at, frame) in decoded.frames.iter_mut().enumerate() {
                match shapes.decode_proto(&cell.caller, &cell.op, kind, &frame.data) {
                    Ok(message) => match json::to_vec(&message) {
                        Ok(bytes) => frame.data = bytes,
                        Err(why) => faults.push(Fault::product(3, why.to_string())),
                    },
                    Err(why) => faults.push(Fault::product(
                        3,
                        format!("gRPC message {at} is not the caller's documented protobuf: {why}"),
                    )),
                }
            }
            Some(decoded)
        } else {
            None
        };
        let (read_messages, read_kind, answer_env) = match (caller_transport, &stream) {
            (Transport::Grpc, _) => {
                let decoded = grpc_decoded.as_ref().expect("gRPC was decoded above");
                let messages: Vec<Value> = decoded
                    .frames
                    .iter()
                    .filter_map(StreamEvent::json)
                    .collect();
                if run == Run::Whole {
                    if let Some(why) = &decoded.cut {
                        faults.push(Fault::product(
                            3,
                            format!("invalid unary gRPC framing: {why}"),
                        ));
                    }
                    if messages.len() != 1 {
                        faults.push(Fault::product(
                            3,
                            "a unary gRPC answer contains exactly one message",
                        ));
                    }
                    let env = messages
                        .first()
                        .map(|message| json!({ "body": message.clone() }));
                    (messages, MessageKind::Answer, env)
                } else {
                    (messages, MessageKind::Event, None)
                }
            }
            (Transport::Ws, _) => {
                if run != Run::Failing && !read.complete {
                    faults.push(Fault::product(3, "WebSocket session did not complete"));
                }
                let mut frames = Vec::with_capacity(read.frames.len());
                for (at, raw) in read.frames.iter().enumerate() {
                    match json::parse_value(raw) {
                        Ok(v) => frames.push(v),
                        Err(why) => faults.push(Fault::product(
                            3,
                            format!("WebSocket frame {at} is not valid JSON: {why}"),
                        )),
                    }
                }
                let env = json!({ "frames": frames.clone() });
                (frames, MessageKind::Event, Some(env))
            }
            // A far end scripted to answer empty (`raw: ""`: an Interactions DELETE's 200) answers
            // the caller empty under its status, as the plane's own table holds it
            // (`xdialect_table.rs`: "expected an empty response"); there is no JSON to read.
            (_, None)
                if run == Run::Whole
                    && read.status == expect.status
                    && up["answer"]["raw"].as_str() == Some("") =>
            {
                if !read.body.is_empty() {
                    faults.push(Fault::product(3, "expected an empty response"));
                }
                (Vec::new(), MessageKind::Answer, None)
            }
            // An answer of bytes no pinned document defines as JSON ([`UNPINNED`]): its status and
            // content type are still the caller's (check 3).
            (_, None) if unpinned(&cell.caller, &cell.op, MessageKind::Answer) => (
                Vec::new(),
                MessageKind::Answer,
                body_member(&read.body).map(|body| json!({ "body": body })),
            ),
            (_, None) => match json::parse_value(&read.body) {
                // A whole answer read under a failure status is the caller's documented error,
                // never its success answer (its status is judged against the case's on its own).
                Ok(body) => (
                    vec![body.clone()],
                    if read.status >= 400 {
                        MessageKind::Error
                    } else {
                        MessageKind::Answer
                    },
                    Some(json!({ "body": body })),
                ),
                Err(_) => {
                    if read.status == expect.status {
                        faults.push(Fault::product(3, "the caller's whole answer is not JSON"));
                    }
                    (Vec::new(), MessageKind::Answer, None)
                }
            },
            (_, Some(Ok(expect_stream))) => {
                let decoded = expect_stream.framing.decode(&read.body);
                let mut events = Vec::new();
                if run != Run::Failing {
                    for (at, frame) in decoded.frames.iter().enumerate() {
                        if is_sentinel(&expect_stream.end, frame) {
                            continue;
                        }
                        match frame.json() {
                            Some(event) => match streaming_guide_event(
                                shapes,
                                cell,
                                frame.name.as_deref(),
                                &event,
                            ) {
                                Some(Ok(())) => {}
                                Some(Err(why)) => faults.push(Fault::product(
                                    3,
                                    format!(
                                        "event {at} the caller read is not {}'s documented \
                                         streaming-guide event: {why}",
                                        cell.caller
                                    ),
                                )),
                                None => events.push(event),
                            },
                            None => faults.push(Fault::product(
                                3,
                                format!("event {at} the caller read is not JSON"),
                            )),
                        }
                    }
                }
                (events, MessageKind::Event, None)
            }
            (_, Some(Err(why))) => {
                faults.push(Fault::case(5, why.clone()));
                (Vec::new(), MessageKind::Event, None)
            }
        };
        if run != Run::Failing && caller_transport == Transport::Grpc {
            // A served gRPC call closes with status OK (gRPC over HTTP/2: `grpc-status: 0`).
            if read.grpc_status.as_deref() != Some("0") {
                faults.push(Fault::product(
                    3,
                    format!(
                        "the gRPC caller read grpc-status {:?}, a served call's is 0",
                        read.grpc_status
                    ),
                ));
            }
        }
        if run != Run::Failing {
            faults.extend(answer_valid(
                shapes,
                cell,
                Messages {
                    items: &scripted_messages,
                    kind: scripted_kind,
                },
                &read,
                &expect,
                Messages {
                    items: &read_messages,
                    kind: read_kind,
                },
            ));
        }

        // Check 4: the fact table.
        if run != Run::Failing {
            let upstream_env = received_here
                .first()
                .and_then(|r| r.semantic_envelope(&route.template, shapes, cell));
            // Read once the cell's sealed record was readable: the unit's whole set of rows.
            let audit = match self.degraded(unit.as_deref()) {
                Ok(rows) => rows,
                Err(why) => {
                    faults.push(Fault::product(
                        4,
                        format!("the unit's AUDIT_DEGRADED rows could not be read: {why}"),
                    ));
                    Vec::new()
                }
            };
            faults.extend(semantics(
                cell,
                case,
                &Exchange {
                    caller_env: &caller_env,
                    upstream_env: upstream_env.as_ref(),
                    scripted_env: &scripted_env,
                    answer_env: answer_env.as_ref(),
                    audit: &audit,
                    unit: unit.as_deref(),
                },
            ));
        }

        // Check 5: the stream.
        let pair = (
            cell.case.clone(),
            cell.caller.clone(),
            cell.upstream.clone(),
        );
        match (&stream, run) {
            (None, Run::Whole) => {
                if let (Some(pointer), Some(env)) = (side["content"].as_str(), &answer_env) {
                    if let Some(text) =
                        json::pointer(env, &format!("/body{pointer}")).and_then(|v| v.as_str())
                    {
                        self.whole_content.insert(pair, text.to_owned());
                    }
                }
            }
            (Some(Ok(expect_stream)), _) => {
                // Without the upstream's content pointer the case is already reported bad.
                if let Some(sent) = &upstream_content {
                    let whole = self.whole_content.get(&pair).map(String::as_str);
                    faults.extend(match &grpc_decoded {
                        Some(decoded) => stream_decoded_holds(
                            run == Run::Failing,
                            expect_stream,
                            read.complete,
                            decoded,
                            sent,
                            whole,
                        ),
                        None => {
                            let held = stream_holds(
                                run == Run::Failing,
                                expect_stream,
                                &read,
                                sent,
                                whole,
                            );
                            if run == Run::Failing && held.iter().any(|fault| fault.check == 5) {
                                stream_end_diagnostic(&cell.label(), expect_stream, &read);
                            }
                            held
                        }
                    });
                }
            }
            _ => {}
        }

        // Check 6: the bill.
        if run != Run::Failing {
            // The billing of the plane whose unit was sealed (with none sealed bill_holds refuses
            // the count and reads no billing).
            let billing = match one {
                Some(record) => self.billing_of(record),
                None => Ok(PlaneBilling::default()),
            };
            match billing {
                Ok(billing) => {
                    faults.extend(bill_holds(cell, case, &records, &billing, observed));
                    faults.extend(measured_held(&records, &billing, held));
                    if let Some(record) = one {
                        let label = match run {
                            Run::Stream(cut) => format!("{} ({})", cell.label(), cut.word()),
                            _ => cell.label(),
                        };
                        self.bills.entry(cell.case.clone()).or_default().push((
                            label,
                            cell.upstream.clone(),
                            billing.comparable(record),
                        ));
                    }
                    faults.extend(self.run_bill(
                        cell,
                        case,
                        side,
                        &billing,
                        one.is_some(),
                        context,
                    ));
                }
                Err(why) => faults.push(Fault::product(6, why)),
            }
        }
        context.answer = answer_env;
        faults
    }
}

/// The id of the tool call a member's frame makes: a Gemini Live `toolCall` (its first function
/// call's `id`) or an OpenAI Realtime function call (`call_id` of `response.function_call_arguments.done`
/// and of `response.output_item.added`). The caller answers the call with the id the member sent,
/// whichever member the door's entry reached.
pub fn tool_call_id(frame: &[u8]) -> Option<String> {
    let tree = json::parse_value(frame).ok()?;
    let id = |pointer: &str| {
        json::pointer(&tree, pointer)
            .and_then(|value| value.as_str())
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
    };
    id("/toolCall/functionCalls/0/id").or_else(|| id("/call_id"))
}

/// A caller's event with `{call_id}` written as the member's call id.
pub fn bind_call_id(event: &Value, id: &str) -> Value {
    bind(
        event,
        &BTreeMap::from([("call_id".to_owned(), id.to_owned())]),
    )
}

/// A caller's WebSocket session: open, then each step; the frames it read.
async fn ws_session(
    port: u16,
    target: &str,
    headers: &[(String, String)],
    plan: &[Step],
) -> Result<Answered, String> {
    let mut session = match super::ws_open(port, target, headers).await {
        Ok(session) => session,
        Err(0) => return Err("the upgrade was answered neither 101 nor an HTTP status".to_owned()),
        Err(status) => {
            return Ok(Answered {
                status,
                ..Answered::default()
            })
        }
    };
    let mut read = Answered {
        status: 101,
        complete: true,
        ..Answered::default()
    };
    for step in plan {
        match step {
            Step::Send(event) => {
                // A `{call_id}` in the caller's script is the id of the call the member made.
                let event = if event.to_string().contains("{call_id}") {
                    let Some(id) = &read.call_id else {
                        let _ = session.close(None).await;
                        return Err(
                            "the caller's script answers a tool call (`{call_id}`) before the \
                             member made one"
                                .to_owned(),
                        );
                    };
                    bind_call_id(event, id)
                } else {
                    event.clone()
                };
                if session
                    .send(Message::text(event.to_string()))
                    .await
                    .is_err()
                {
                    read.complete = false;
                    break;
                }
            }
            Step::Await(rule) => loop {
                match tokio::time::timeout(WAIT, session.next()).await {
                    Ok(Some(Ok(Message::Text(text)))) => {
                        let frame = StreamEvent {
                            name: None,
                            data: text.as_str().as_bytes().to_vec(),
                        };
                        let hit = frame_matches(rule, &frame);
                        if let Some(id) = tool_call_id(&frame.data) {
                            read.call_id = Some(id);
                        }
                        read.frames.push(frame.data);
                        if hit {
                            break;
                        }
                    }
                    Ok(Some(Ok(Message::Close(_)) | Err(_)) | None) | Err(_) => {
                        read.complete = false;
                        break;
                    }
                    Ok(Some(Ok(_))) => {}
                }
            },
        }
        if !read.complete {
            break;
        }
    }
    // The call ends with its closing handshake (RFC 6455 section 7): the caller's close is answered by
    // the node's and the connection ends. The caller's call is read to that end, so the wall time
    // around it (check 6) encloses the node's session end, which the node can reach only once the
    // caller's close arrived; nothing read after the caller's close is part of its answer.
    let _ = session.close(None).await;
    let _ = tokio::time::timeout(WAIT, async {
        while let Some(Ok(_)) = session.next().await {}
    })
    .await;
    Ok(read)
}

/// The words (lower case) of a node log line DIAG-XD-BENCH shows: the breaker, a bench or cooldown,
/// an exhausted walk, a no-route refusal.
const BENCH_WORDS: &[&str] = &[
    "breaker",
    "bench",
    "cooldown",
    "walk exhausted",
    "r_no_route",
    "no_route",
];

/// The table's cases cut into `of` parts, each a set of case ids: every case is in exactly one part.
/// A case is never cut, because the cells of one case share what the judgement reads across them
/// (a whole row's content that its stream row is held to, and the bill compared between the pairs
/// of a case). Heaviest case first (a run counts one, a stream row's four), each onto the lightest
/// part so far, ties to the lower part: the same table always gives the same parts.
pub fn partition(cells: &[Cell], of: usize) -> Vec<BTreeSet<String>> {
    assert!(of >= 1, "a table is cut into at least one part");
    let mut weight: BTreeMap<&str, usize> = BTreeMap::new();
    for cell in cells {
        *weight.entry(cell.case.as_str()).or_default() += runs_of(cell).len();
    }
    let mut cases: Vec<(&str, usize)> = weight.into_iter().collect();
    cases.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let mut parts: Vec<(usize, BTreeSet<String>)> = vec![(0, BTreeSet::new()); of];
    for (case, runs) in cases {
        let lightest = (0..of)
            .min_by_key(|at| (parts[*at].0, *at))
            .expect("at least one part");
        parts[lightest].0 += runs;
        parts[lightest].1.insert(case.to_owned());
    }
    parts.into_iter().map(|(_, cases)| cases).collect()
}

/// Load the table of `plane` as every run does.
fn load_table(plane: &str) -> Table {
    let dir = table_dir(plane);
    assert!(
        dir.join("cells.tsv").is_file(),
        "no translation table at the pinned revision: busbar-plane-{plane} holds no {}",
        dir.join("cells.tsv").display()
    );
    Table::load(&dir)
        .unwrap_or_else(|why| panic!("XDIALECT {plane}: the translation table is refused:\n{why}"))
}

/// THE GUARD of a plane's split table: the `of` part tests, numbered `parts` (exactly 0 to `of`
/// less one), between them run every row of the table exactly once and each runs at least one, so
/// a row added, moved or dropped cannot leave a test that runs nothing or a row that runs nowhere.
pub fn parts_cover(plane: &str, parts: &[usize]) {
    let of = parts.len();
    assert!(
        parts.iter().copied().eq(0..of),
        "XDIALECT {plane}: the part tests are numbered {parts:?}, not 0 to {of}"
    );
    let table = load_table(plane);
    let cut = partition(&table.cells, of);
    let mut rows = 0;
    for (at, cases) in cut.iter().enumerate() {
        let held = table
            .cells
            .iter()
            .filter(|cell| cases.contains(&cell.case))
            .count();
        assert!(
            held > 0,
            "XDIALECT {plane}: part {at} of {of} holds no row ({} rows in the table): fewer part \
             tests are needed",
            table.cells.len()
        );
        rows += held;
    }
    assert!(
        rows == table.cells.len(),
        "XDIALECT {plane}: the {of} parts hold {rows} rows of the table's {}",
        table.cells.len()
    );
    for cell in &table.cells {
        let at: Vec<usize> = cut
            .iter()
            .enumerate()
            .filter(|(_, cases)| cases.contains(&cell.case))
            .map(|(at, _)| at)
            .collect();
        assert!(
            at.len() == 1,
            "XDIALECT {plane}: row {} (case {}) is in parts {at:?}, not exactly one",
            cell.label(),
            cell.case
        );
    }
}

/// THE RUN of one part of a plane's table (the plane's part tests, `of` of them): the cells of the
/// part's cases, one line each, then the counts. The table's judgement is untouched: a part is the
/// same rows, in table order, on its own booted node. A plane whose pinned checkout has no table
/// fails here: the red-first record its plane card (XD-2 to XD-6) turns green.
pub fn run_part(plane: &str, part: usize, of: usize) {
    let mut table = load_table(plane);
    // The `unheld` count is pinned for the whole table, so it is counted before the cut.
    let unheld = table.cells.iter().filter(|cell| cell.unheld).count();
    let all_rows = table.cells.len();
    // Every row, kept before the cut: an `unheld` row's prerequisite row is another case's.
    let whole_rows: Vec<Cell> = table.cells.clone();
    let mine = partition(&table.cells, of)
        .into_iter()
        .nth(part)
        .unwrap_or_else(|| panic!("XDIALECT {plane}: no part {part} of {of}"));
    table.cells.retain(|cell| mine.contains(&cell.case));
    assert!(
        !table.cells.is_empty(),
        "XDIALECT {plane}: part {part} of {of} holds no row of the table's {all_rows}"
    );
    println!(
        "XDIALECT {plane} part {part} of {of}: {} of the table's {all_rows} rows",
        table.cells.len()
    );
    let table = table;
    let mut matrix = Matrix::boot(plane, &table, &whole_rows);
    let mut results: Vec<(&Cell, Vec<Fault>)> =
        table.cells.iter().map(|cell| (cell, Vec::new())).collect();
    let mut ran = 0;
    // DIAGNOSTIC: the node's own words for the first failing stream cell, printed once (the test
    // can end on its time limit, when no panic prints the node's log).
    let mut stream_log_shown = false;
    let mut bench_log_shown = false;
    // A whole row whose far end is scripted a transient status benches its member, as a failing
    // stream run does: its run is made on a round of its own ([`schedule_with`]).
    let benches = |cell: &Cell| scripted_whole_status(&table, cell).is_some_and(transient_status);
    // Each cell's line is printed at its first pass (round 0, or its own round when that is its
    // only pass); a later pass's faults each get a line of their own.
    let mut printed: BTreeSet<usize> = BTreeSet::new();
    for pass in schedule_with(&table.cells, benches) {
        let cell = &table.cells[pass.cell];
        matrix.select(cell, pass.round);
        let log_before = matrix.node.log().len();
        let faults = matrix.cell(cell, &pass.runs);
        if printed.insert(pass.cell) {
            ran += 1;
            println!("{}", cell_line(plane, cell, &faults));
        } else {
            // A later round's runs of a cell whose line is already printed: each of their faults
            // on a line of its own, as the bill's are.
            for fault in &faults {
                println!("XDIALECT {plane} {} FAIL {}", cell.label(), fault.line());
            }
        }
        if !stream_log_shown && cell.mode == Mode::Stream && !faults.is_empty() {
            stream_log_shown = true;
            let log = matrix.node.log();
            let during = log.get(log_before..).unwrap_or(&log);
            println!(
                "XDIALECT {plane} {} DIAGNOSTIC the node's log during this cell:",
                cell.label()
            );
            for line in during.lines().take(120) {
                println!("  node| {line}");
            }
        }
        // DIAG-XD-BENCH: for the first stream cell whose far end was never dialled, the node's lines
        // on the breaker, a bench or cooldown, and an exhausted walk, since boot (a bench is armed by
        // an earlier cell's failure, so the cell's own lines alone cannot show it). Diagnostic only.
        if !bench_log_shown
            && cell.mode == Mode::Stream
            && faults
                .iter()
                .any(|fault| fault.line().contains("never dialled"))
        {
            bench_log_shown = true;
            let log = matrix.node.log();
            let lines: Vec<&str> = log
                .lines()
                .filter(|line| {
                    let lower = line.to_ascii_lowercase();
                    BENCH_WORDS.iter().any(|word| lower.contains(word))
                })
                .collect();
            let shown = &lines[lines.len().saturating_sub(80)..];
            println!(
                "DIAG-XD-BENCH {plane} {}: the far end was never dialled; the node's last {} of {} \
                 breaker/bench/cooldown/walk lines since boot:",
                cell.label(),
                shown.len(),
                lines.len()
            );
            for line in shown {
                println!("DIAG-XD-BENCH   node| {line}");
            }
        }
        let held = &mut results[pass.cell].1;
        for fault in faults {
            if !held.contains(&fault) {
                held.push(fault);
            }
        }
    }
    // Billing across the pairs of each case.
    for (case_id, bills) in &matrix.bills {
        let case = &table.cases[case_id];
        for (label, why) in billing_identity(case, bills) {
            if let Some((cell, faults)) = results
                .iter_mut()
                .find(|(cell, _)| cell.case == *case_id && label.starts_with(&cell.label()))
            {
                let fault = Fault::product(6, why);
                println!("XDIALECT {plane} {} FAIL {}", cell.label(), fault.line());
                faults.push(fault);
            }
        }
    }
    let failed = results
        .iter()
        .filter(|(_, faults)| !faults.is_empty())
        .count();
    println!(
        "XDIALECT {plane} key mints: {} over {} minting principal(s); {} mint budget wait(s)",
        matrix.keys.load(Ordering::Relaxed),
        matrix
            .minters
            .values()
            .map(|(tokens, _)| tokens.len())
            .sum::<usize>(),
        matrix.waits.load(Ordering::Relaxed)
    );
    println!(
        "XDIALECT {plane} {} passed, {failed} failed, {ran} ran of {} rows; {} documents verified",
        ran - failed,
        table.cells.len(),
        table.shapes.documents()
    );
    assert!(
        ran == table.cells.len(),
        "XDIALECT {plane}: {ran} cells ran of {} rows",
        table.cells.len()
    );
    assert!(
        unheld == unheld_pinned(plane),
        "XDIALECT {plane}: the table holds {unheld} `unheld` row(s); their count is pinned at {} \
         (RULING XD-A2A-GRPC-REST (ii))",
        unheld_pinned(plane)
    );
    assert!(
        failed == 0,
        "XDIALECT {plane}: {failed} cell(s) failed (the XDIALECT lines above say why)"
    );
}

/// Read a case from its text (the self-test's planted cases).
pub fn case_of(id: &str, text: &str) -> Case {
    spec::case(&format!("{id}.json"), text.as_bytes()).unwrap_or_else(|why| panic!("{why}"))
}

/// One key minted the way an operator mints a run of them: the admin API spends at most 60 key
/// mutations per principal per minute (`ratelimit::MutationClass::Crud`, 1.5.5's budget). The mints
/// are spread over minting principals so none spends that much ([`super::minting_principals`]);
/// should one still be refused (429 `rate_limited`), it waits the window out and is asked again, a
/// few times, each wait counted in `waits`; any other answer is the mint's own.
fn within_mint_budget<T>(
    waits: &AtomicU64,
    mut mint: impl FnMut() -> Result<T, String>,
) -> Result<T, String> {
    let mut tries = 0;
    loop {
        match mint() {
            Err(why) if why.contains(": 429") && tries < 3 => {
                tries += 1;
                waits.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(std::time::Duration::from_secs(61));
            }
            answered => return answered,
        }
    }
}
