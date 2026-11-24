// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE JSON-RPC 2.0 ENVELOPE READER — one reader, for every protocol that speaks JSON-RPC.
//!
//! Pure and stateless: a parsed value in, a verdict out. No I/O, no clock, nothing remembered
//! between two calls. Every caller that reads a JSON-RPC envelope reads it here, so the envelope's
//! rules exist once and a protocol supplies its wire transport, never its own envelope semantics.
//! The HTTP answers built from these verdicts are the host's, not this module's.
//!
//! # What the specification requires, quoted, because the three cases differ
//!
//! **JSON-RPC 2.0 section 4 (Request object), `id`:** *"An identifier established by the Client that MUST
//! contain a String, Number, or NULL value if included. If it is not included it is assumed to be a
//! notification. The value SHOULD normally not be Null [1] …"* — and footnote **[1]**: *"The use of
//! Null as a value for the id member in a Request object is discouraged, because this specification
//! uses a value of Null for the id member in a Response object to indicate an unknown id (e.g.
//! Parse error/Invalid Request). Also, because JSON-RPC 1.0 uses an id value of Null for
//! Notifications this could cause confusion in handling."*
//!
//! **JSON-RPC 2.0 section 4.1 (Notification):** *"A Notification is a Request object without an `id`
//! member. … The Server MUST NOT reply to a Notification, including those that are within a batch
//! request."*
//!
//! **JSON-RPC 2.0 section 5 (Response object), `id`:** *"This member is REQUIRED. It MUST be the same as
//! the value of the id member in the Request Object. If there was an error in detecting the id in
//! the Request object (e.g. Parse error/Invalid Request), it MUST be Null."*
//!
//! # The one judgement call: a `null` request id is refused for every caller
//!
//! Base JSON-RPC says `null` is *discouraged*; some protocols riding the envelope forbid it outright.
//! This reader refuses it for every caller:
//!
//! 1. section 5 spends the value `null` on a *different meaning* — "I could not tell which request this
//!    was". A SUCCESS response carrying `"id": null` is therefore byte-identical to the envelope
//!    reserved for an unattributable failure. A caller cannot correlate it, which is the entire
//!    purpose of the member. Footnote [1] says precisely this is why `null` is discouraged.
//! 2. `SHOULD NOT` binds the SENDER. Nothing obliges a server to accept a discouraged id, and
//!    `-32600 Invalid Request` is exactly the code for an envelope a server will not honour.
//! 3. The alternative is two readers, differing on one member.
//!
//! # The other half: reading a RESPONSE
//!
//! [`read`] reads a request that ARRIVES. [`read_response`] reads a response that comes BACK from a
//! party that was called. Same envelope, same version member, same `id` member, opposite direction
//! of travel. The response is correlated to the request that was sent: a reader that never looks
//! at `id` accepts a mismatched one, a `null` one, or one with no `id` member at all as the answer
//! to whatever it happened to be waiting on, and under adversarial timing that is how caller A is
//! served upstream B's reply.
//!
//! **The correlation is WITHIN ONE CALL and introduces no state.** `sent_id` is passed in by the
//! code that built the outbound request, and is gone when that code returns: nothing is remembered
//! between two calls, so there is nothing to invalidate.

use crate::json::{JsonContainerTrait as _, JsonValueTrait as _, Value};

/// The JSON-RPC 2.0 standard error codes this module can produce.
pub const PARSE_ERROR: i64 = -32700;
/// `-32600`: the body is JSON and is not an envelope this reader will honour.
pub const INVALID_REQUEST: i64 = -32600;

/// What an inbound message IS, once the envelope has been read.
///
/// Two variants, and there is deliberately no third for "a request with a bad id": an envelope that
/// does not name a caller-correlatable request is not a request, so it never becomes one of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Envelope {
    /// A request parsed by [`read`] carries a string or number `id`, ready to echo in its
    /// response. Callers constructing this public variant must supply the same kind of identifier.
    Request {
        /// The request's `id`, a JSON string or number, echoed verbatim on its response.
        id: Value,
        /// The `method` member.
        method: String,
    },
    /// A NOTIFICATION: no `id` member. **The caller MUST acknowledge it with no body.**
    Notification {
        /// The `method` member.
        method: String,
    },
}

/// A refusal at the envelope level, carrying the `id` the response must echo.
///
/// `id` is carried rather than recomputed by the caller because section 5 makes it a two-case rule that is
/// easy to get subtly wrong: echo the request's id when one could be established, `Null` when it
/// could not. Deciding that once, next to the code that established it, is the point.
#[derive(Debug, Clone)]
pub struct Invalid {
    /// The JSON-RPC error code the refusal carries.
    pub code: i64,
    /// The refusal's message, fixed text naming the defect.
    pub message: &'static str,
    /// section 5: *"If there was an error in detecting the id in the Request object … it MUST be Null."*
    pub id: Value,
}

/// Read a parsed JSON body as a JSON-RPC 2.0 envelope.
pub fn read(value: &Value) -> Result<Envelope, Invalid> {
    let Some(obj) = value.as_object() else {
        return Err(Invalid {
            code: INVALID_REQUEST,
            message: "The request body must be a single JSON-RPC message object; batches are not \
                      supported.",
            id: Value::new(),
        });
    };

    let id = obj.get(&"id");
    let echo = || match id {
        Some(id) if is_legible_id(id) => id.clone(),
        _ => Value::new(),
    };

    if obj.get(&"jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(Invalid {
            code: INVALID_REQUEST,
            message: "`jsonrpc` is required and must be exactly \"2.0\".",
            id: echo(),
        });
    }
    let Some(method) = obj.get(&"method").and_then(Value::as_str) else {
        return Err(Invalid {
            code: INVALID_REQUEST,
            message: "`method` is required and must be a string.",
            id: echo(),
        });
    };

    match id {

        None => Ok(Envelope::Notification {
            method: method.to_owned(),
        }),

        Some(id) if id.is_null() => Err(Invalid {
            code: INVALID_REQUEST,
            message: "`id` must not be null. A response echoing a null id is indistinguishable \
                      from the envelope JSON-RPC 2.0 section 5 reserves for a request whose id could not \
                      be established, so no caller could correlate it. Omit `id` entirely to send \
                      a notification.",
            id: Value::new(),
        }),
        Some(id) if is_legible_id(id) => Ok(Envelope::Request {
            id: id.clone(),
            method: method.to_owned(),
        }),

        Some(_) => Err(Invalid {
            code: INVALID_REQUEST,
            message: "`id` must be a string or a number.",
            id: Value::new(),
        }),
    }
}

/// Whether a value is an id a response can be correlated by: a String or a Number, per section 4, minus
fn is_legible_id(id: &Value) -> bool {
    id.is_str() || id.is_number()
}

/// What a RESPONSE envelope carries, once it has been read AND correlated to the request that was
/// sent. Section 5: *"Either the `result` member or `error` member MUST be included, but both members
/// MUST NOT be included."*
///
/// [`read_response`] returns a reply only after correlating it to the sent request. A caller
/// constructing this public enum directly is responsible for that check.
#[derive(Debug, Clone, PartialEq)]
pub enum Reply {
    /// The `result` member, verbatim. Present-but-`null` is a legal result and stays one; it is the
    /// MEMBER's presence that decides, never its truthiness.
    Result(Value),
    /// The `error` member. `code` is carried as the raw `Value` because callers render it
    /// differently on their own wires (one as an `i64`, one as a string) and normalising it here
    /// would change what an operator reads in a log.
    Error {
        /// The error's `code` member, verbatim, when present.
        code: Option<Value>,
        /// The error's string `message`, or up to 512 characters of the rendered error value
        /// when that member is absent or has another type.
        message: String,
    },
}

/// WHICH KIND of non-answer a body is. Two, and they are two because an operator acts on them
/// differently: one says the peer is broken, the other says the peer answered a question nobody
/// asked it — which is either a broken multiplexer or an attempt to have one caller served
/// another caller's answer.
///
/// It is an enum rather than something a caller re-derives from the prose, because a caller that
/// had to grep the message for the word "id" would be parsing a sentence to recover a decision this
/// module already made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAnAnswerKind {
    /// The body is malformed, or does not carry exactly one of `result` and a non-null `error`.
    NotAResponse,
    /// The body IS a JSON-RPC response and it does not name the request that was sent: a mismatched
    /// `id`, `"id": null`, or no `id` member.
    Uncorrelated,
}

/// Why a body is not the answer to the request that was sent. Carries prose as well as the kind,
/// because every caller does the same thing with the prose — puts it in front of an operator — and
/// the specific reason is the whole value of the log line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotAnAnswer {
    /// Which kind of non-answer it is.
    pub kind: NotAnAnswerKind,
    /// The specific reason, for the operator.
    pub reason: String,
}

impl std::fmt::Display for NotAnAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

/// Read a response to a request whose id was `sent_id`. For compatibility with peers that
/// send `"error": null` beside a result, a null error counts as absent. A present null result
/// is a valid result.
pub fn read_response(value: &Value, sent_id: &Value) -> Result<Reply, NotAnAnswer> {
    let refuse = |reason: String| {
        Err(NotAnAnswer {
            kind: NotAnAnswerKind::NotAResponse,
            reason,
        })
    };
    let uncorrelated = |reason: String| {
        Err(NotAnAnswer {
            kind: NotAnAnswerKind::Uncorrelated,
            reason,
        })
    };

    let Some(obj) = value.as_object() else {
        return refuse("the response is not a single JSON-RPC message object".to_string());
    };
    if obj.get(&"jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return refuse(
            "the response has no `jsonrpc` member equal to \"2.0\", so it is not a JSON-RPC 2.0 \
             response"
                .to_string(),
        );
    }
    match obj.get(&"id") {
        None => return uncorrelated(
            "the response carries no `id` member; JSON-RPC 2.0 section 5 makes it REQUIRED, and \
                 a response that names no request cannot be attributed to one"
                .to_string(),
        ),
        Some(id) if id.is_null() => {
            return uncorrelated(
                "the response carries `\"id\": null`, which JSON-RPC 2.0 section 5 reserves for a \
                 request whose id the sender could not establish; it is not an answer to any \
                 request"
                    .to_string(),
            )
        }
        Some(got) if !same_id(got, sent_id) => {
            return uncorrelated(format!(
                "the response is correlated to `id` {got}, but this dispatch sent `id` {sent_id}; \
                 it is the answer to a different request and is refused rather than served"
            ))
        }
        Some(_) => {}
    }

    let error = obj.get(&"error").filter(|e| !e.is_null());
    let result = obj.get(&"result");
    match (result, error) {
        (Some(_), Some(_)) => refuse(
            "the response carries BOTH `result` and `error`; JSON-RPC 2.0 section 5 says both MUST \
             NOT be included, and guessing which one the sender meant is how a failure gets served \
             as a success"
                .to_string(),
        ),
        (None, None) => refuse(
            "the response carries neither `result` nor `error`; JSON-RPC 2.0 section 5 requires \
             exactly one"
                .to_string(),
        ),
        (_, Some(err)) => Ok(Reply::Error {
            code: err.get("code").cloned(),
            message: match err.get("message").and_then(Value::as_str) {
                Some(m) => m.to_string(),
                // Non-conforming upstream: keep its text (bounded) rather than dropping it.
                None => rendered_error_prefix(err),
            },
        }),
        (Some(result), None) => Ok(Reply::Result(result.clone())),
    }
}

const ERROR_PREFIX_CHARS: usize = 512;

/// The compact serializer can split UTF-8 across writes. Refuse the next scalar's leading
/// byte, allowing every continuation byte of the last retained scalar through.
struct ErrorPrefix {
    bytes: Vec<u8>,
    chars_left: usize,
}

impl std::io::Write for ErrorPrefix {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let mut end = 0;
        for &byte in bytes {
            if byte & 0xc0 != 0x80 {
                if self.chars_left == 0 {
                    break;
                }
                self.chars_left -= 1;
            }
            end += 1;
        }
        self.bytes.extend_from_slice(&bytes[..end]);
        Ok(end)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Keep at most 2,048 UTF-8 bytes. The serializer streams borrowed string segments and stops
/// on the first refused write. It may scan a whole segment or sort a visited object's keys.
fn rendered_error_prefix(error: &Value) -> String {
    let mut prefix = ErrorPrefix {
        bytes: Vec::new(),
        chars_left: ERROR_PREFIX_CHARS,
    };
    let result = crate::json::to_writer(&mut prefix, error);
    if prefix.chars_left != 0 {
        result.expect("valid JSON error value");
    }
    String::from_utf8(prefix.bytes).expect("JSON serializer emits UTF-8")
}

/// Whether a response's `id` names the request that was sent.
fn same_id(got: &Value, sent: &Value) -> bool {
    if let (Some(a), Some(b)) = (got.as_str(), sent.as_str()) {
        return a == b;
    }
    got.is_number() && sent.is_number() && (got == sent || numeric_id(got) == numeric_id(sent))
}

/// Compare decimal values exactly, without rounding or expanding an exponent into zeros.
fn numeric_id(number: &Value) -> (bool, String, String) {
    let text = crate::json::number_text(number).unwrap_or_default();
    let negative = text.starts_with('-');
    let unsigned = text.strip_prefix('-').unwrap_or(&text);
    let (mantissa, exponent) = unsigned.split_once(['e', 'E']).unwrap_or((unsigned, "0"));
    let fraction_len = mantissa.split_once('.').map_or(0, |(_, f)| f.len());
    let mut digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let leading = digits.len() - digits.trim_start_matches('0').len();
    if leading == digits.len() {
        return (false, String::new(), "0".to_owned());
    }
    let end = digits.trim_end_matches('0').len();
    let trailing = digits.len() - end;
    digits.truncate(end);
    digits.drain(..leading);
    let shift = shifted_exponent(
        exponent,
        fraction_len > trailing,
        fraction_len.abs_diff(trailing),
    );
    (negative, digits, shift)
}

/// Add the mantissa's bounded digit offset in linear time, even for enormous exponents.
fn shifted_exponent(exponent: &str, subtract: bool, offset: usize) -> String {
    let negative = exponent.starts_with('-');
    let magnitude = exponent
        .trim_start_matches(['-', '+'])
        .trim_start_matches('0');
    let magnitude = if magnitude.is_empty() { "0" } else { magnitude };
    let offset = offset.to_string();
    let (left, right, negative, add) = if negative == subtract {
        (magnitude, offset.as_str(), negative, true)
    } else if (magnitude.len(), magnitude) >= (offset.len(), offset.as_str()) {
        (magnitude, offset.as_str(), negative, false)
    } else {
        (offset.as_str(), magnitude, subtract, false)
    };
    let mut digits = Vec::with_capacity(left.len().max(right.len()) + 1);
    let mut a = left.bytes().rev();
    let mut b = right.bytes().rev();
    let mut carry = 0i16;
    loop {
        let x = a.next();
        let y = b.next();
        if x.is_none() && y.is_none() {
            break;
        }
        let x = i16::from(x.map_or(0, |v| v - b'0'));
        let y = i16::from(y.map_or(0, |v| v - b'0'));
        let value = if add { x + y + carry } else { x - y - carry };
        if add {
            carry = value / 10;
            digits.push(b'0' + (value % 10) as u8);
        } else {
            carry = i16::from(value < 0);
            digits.push(b'0' + value.rem_euclid(10) as u8);
        }
    }
    if add && carry != 0 {
        digits.push(b'0' + carry as u8);
    }
    while digits.len() > 1 && digits.last() == Some(&b'0') {
        digits.pop();
    }
    if negative && digits != b"0" {
        digits.push(b'-');
    }
    digits.reverse();
    String::from_utf8(digits).expect("decimal exponent digits")
}

/// The JSON-RPC error envelope, as a value.
pub fn error_body(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut error = crate::json::Map::new();
    error.insert("code", Value::from(code));
    error.insert("message", Value::from(message));
    if let Some(d) = data {
        error.insert("data", d);
    }
    let mut envelope = crate::json::Map::new();
    envelope.insert("jsonrpc", Value::from("2.0"));
    envelope.insert("id", id);
    envelope.insert("error", Value::from(error));
    Value::from(envelope)
}

/// WHETHER `origin` MAY DRIVE THIS DEPLOYMENT: only an exact `allowed` entry admits it. A loopback
/// origin is never admitted implicitly (I18): a tunnel reaches a public listener from a loopback peer,
/// so a page served from `http://localhost` proves nothing about who drives the request. An operator
/// who drives the deployment from a local page lists that origin (`http://localhost:PORT`).
#[must_use]
pub fn origin_admitted(origin: &str, allowed: &[String]) -> bool {
    allowed.iter().any(|a| a == origin)
}

/// A unit-less kernel refusal of `Unauthenticated`, as v1.5.5 wrote it on the wire.
const UNITLESS_UNAUTHENTICATED: &[u8] =
    br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"authentication failed"}}"#;
/// A unit-less kernel refusal of `BodyTooLarge`, as v1.5.5 wrote it on the wire.
const UNITLESS_BODY_TOO_LARGE: &[u8] = br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"request body exceeds the maximum allowed size"}}"#;

/// THE JSON-RPC RENDERING OF A KERNEL REFUSAL THAT NAMES NO UNIT: the exact bytes v1.5.5 answered
#[must_use]
pub fn unitless_kernel_body(reason: u32) -> Option<&'static [u8]> {
    use crate::plane::codes::RefusalCode;
    if reason == RefusalCode::Unauthenticated.code() {
        Some(UNITLESS_UNAUTHENTICATED)
    } else if reason == RefusalCode::BodyTooLarge.code() {
        Some(UNITLESS_BODY_TOO_LARGE)
    } else {
        None
    }
}

const ID_PREFIX: &[u8] = b"{\"id\":";
const RESULT_MEMBER: &[u8] = b",\"jsonrpc\":\"2.0\",\"result\":";
const ERROR_PREFIX: &[u8] = b"{\"error\":{\"code\":";
const ERROR_DATA_MEMBER: &[u8] = b",\"data\":";
const ERROR_MESSAGE_MEMBER: &[u8] = b",\"message\":";
const ERROR_ID_MEMBER: &[u8] = b"},\"id\":";
const RESPONSE_END: &[u8] = b",\"jsonrpc\":\"2.0\"}";
const CALL_PREFIX: &[u8] = b"\"jsonrpc\":\"2.0\",\"method\":";
const PARAMS_MEMBER: &[u8] = b",\"params\":";
const OBJECT_START: &[u8] = b"{";
const OBJECT_END: &[u8] = b"}";
const MEMBER_SEPARATOR: &[u8] = b",";

/// Count serializer output without retaining any of the serialized payload.
#[derive(Default)]
struct JsonLength(usize);

impl std::io::Write for JsonLength {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_add(bytes.len())
            .ok_or(std::io::ErrorKind::InvalidInput)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Count and emit the same borrowed envelope twice. The first pass retains no payload; the second
fn envelope_bytes(write: impl Fn(&mut dyn std::io::Write) -> std::io::Result<()>) -> Vec<u8> {
    let mut length = JsonLength::default();
    write(&mut length).expect("JSON-RPC envelope length overflow");
    let mut out = crate::secure::SecureVec::zeroed(length.0);
    let mut remaining = &mut out[..];
    write(&mut remaining).expect("counted JSON-RPC envelope fits its output");
    assert!(
        remaining.is_empty(),
        "counted JSON-RPC envelope fills its output"
    );
    out.into_vec()
}

/// `value` as a JSON string, escaped straight into `out` without a staging allocation. These
/// envelopes allocate only their final output; the borrowed string introduces no Value sorting.
fn push_str(out: &mut dyn std::io::Write, value: &str) -> std::io::Result<()> {
    crate::json::to_writer(out, value).map_err(std::io::Error::other)
}

/// Write a JSON-RPC success response.
///
/// Supply `id` and `result` as serialized JSON values. The writer copies those bytes verbatim.
#[must_use]
pub fn result_bytes(id: &[u8], result: &[u8]) -> Vec<u8> {
    envelope_bytes(|out| {
        out.write_all(ID_PREFIX)?;
        out.write_all(id)?;
        out.write_all(RESULT_MEMBER)?;
        out.write_all(result)?;
        out.write_all(OBJECT_END)
    })
}

/// Write a JSON-RPC error response.
///
/// Supply `id` and any `data` as serialized JSON values. The writer copies those bytes verbatim
/// and encodes `message` as a JSON string. Passing `None` omits the `error.data` member.
#[must_use]
pub fn error_bytes(id: &[u8], code: i64, message: &str, data: Option<&[u8]>) -> Vec<u8> {
    envelope_bytes(|out| {
        out.write_all(ERROR_PREFIX)?;
        write!(out, "{code}")?;
        if let Some(data) = data {
            out.write_all(ERROR_DATA_MEMBER)?;
            out.write_all(data)?;
        }
        out.write_all(ERROR_MESSAGE_MEMBER)?;
        push_str(out, message)?;
        out.write_all(ERROR_ID_MEMBER)?;
        out.write_all(id)?;
        out.write_all(RESPONSE_END)
    })
}

/// Write a JSON-RPC request with an ID.
///
/// Supply `id` and any `params` as serialized JSON values. The writer copies those bytes verbatim
/// and encodes `method` as a JSON string. Passing `None` omits the `params` member.
#[must_use]
pub fn request_bytes(id: &[u8], method: &str, params: Option<&[u8]>) -> Vec<u8> {
    envelope_bytes(|out| {
        out.write_all(ID_PREFIX)?;
        out.write_all(id)?;
        out.write_all(MEMBER_SEPARATOR)?;
        push_call(out, method, params)
    })
}

/// Write a JSON-RPC notification.
///
/// Supply any `params` as a serialized JSON value. The writer copies those bytes verbatim and
/// encodes `method` as a JSON string. Passing `None` omits the `params` member.
#[must_use]
pub fn notification_bytes(method: &str, params: Option<&[u8]>) -> Vec<u8> {
    envelope_bytes(|out| {
        out.write_all(OBJECT_START)?;
        push_call(out, method, params)
    })
}

/// The members a request and a notification share, and the closing brace.
fn push_call(
    out: &mut dyn std::io::Write,
    method: &str,
    params: Option<&[u8]>,
) -> std::io::Result<()> {
    out.write_all(CALL_PREFIX)?;
    push_str(out, method)?;
    if let Some(params) = params {
        out.write_all(PARAMS_MEMBER)?;
        out.write_all(params)?;
    }
    out.write_all(OBJECT_END)
}

#[cfg(test)]
#[path = "tests/jsonrpc_tests.rs"]
mod jsonrpc_tests;
