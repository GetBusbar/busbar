// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Stateless JSON-RPC 2.0 request and response envelope reader and serializer.
//!
//! Refuses `"id": null` on requests (JSON-RPC 2.0 section 4 footnote [1] discourages null ids
//! because section 5 reserves null for unattributable errors) and correlates responses against `sent_id`.

use crate::json::{JsonValueTrait as _, Value};

/// JSON-RPC 2.0 parse error code.
pub const PARSE_ERROR: i64 = -32700;
/// JSON-RPC 2.0 invalid request error code.
pub const INVALID_REQUEST: i64 = -32600;

/// Validated inbound JSON-RPC 2.0 message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Envelope {
    /// Request with a string or number `id` to echo on the response.
    Request {
        /// Non-null string or number request id.
        id: Value,
        method: String,
    },
    /// Notification without an `id`; callers must acknowledge with no body.
    Notification {
        /// JSON-RPC method name.
        method: String,
    },
}

/// Envelope-level refusal carrying the `id` to echo (request id if legible, else `Null` per JSON-RPC 2.0 section 5).
#[derive(Debug, Clone)]
pub struct Invalid {
    pub code: i64,
    pub message: &'static str,
    pub id: Value,
}

/// Read a parsed JSON body as a JSON-RPC 2.0 envelope.
pub fn read(value: &Value) -> Result<Envelope, Invalid> {
    let Some(obj) = value.as_object() else {
        return Err(Invalid {
            code: INVALID_REQUEST,
            message: "The request body must be a single JSON-RPC message object; batches are not \
                      supported.",
            id: Value::Null,
        });
    };

    let id = obj.get("id");
    let echo = || match id {
        Some(id) if is_legible_id(id) => id.clone(),
        _ => Value::Null,
    };

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(Invalid {
            code: INVALID_REQUEST,
            message: "`jsonrpc` is required and must be exactly \"2.0\".",
            id: echo(),
        });
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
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
            id: Value::Null,
        }),
        Some(id) if is_legible_id(id) => Ok(Envelope::Request {
            id: id.clone(),
            method: method.to_owned(),
        }),

        Some(_) => Err(Invalid {
            code: INVALID_REQUEST,
            message: "`id` must be a string or a number.",
            id: Value::Null,
        }),
    }
}

fn is_legible_id(id: &Value) -> bool {
    id.is_str() || id.is_number()
}

/// Correlated JSON-RPC 2.0 response payload (JSON-RPC 2.0 section 5: `result` XOR `error`).
#[derive(Debug, Clone, PartialEq)]
pub enum Reply {
    /// Present `result` member verbatim (`null` is a valid result).
    Result(Value),
    /// Present `error` member; `code` is kept as raw JSON because callers format it differently.
    Error {
        code: Option<Value>,
        /// Error `message` string, or up to 512 chars of the rendered error value if absent/non-string.
        message: String,
    },
}

/// Classification of a rejected JSON-RPC response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAnAnswerKind {
    /// Malformed body or violates `result` XOR non-null `error`.
    NotAResponse,
    /// Valid JSON-RPC response whose `id` is missing, `null`, or does not match the sent request.
    Uncorrelated,
}

/// Rejection of an upstream JSON-RPC response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotAnAnswer {
    pub kind: NotAnAnswerKind,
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
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return refuse(
            "the response has no `jsonrpc` member equal to \"2.0\", so it is not a JSON-RPC 2.0 \
             response"
                .to_string(),
        );
    }
    match obj.get("id") {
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
            );
        }
        Some(got) if !same_id(got, sent_id) => {
            let got = rendered_error_prefix(got);
            return uncorrelated(format!(
                "the response is correlated to `id` {got}, but this dispatch sent `id` {sent_id}; \
                 it is the answer to a different request and is refused rather than served"
            ));
        }
        Some(_) => {}
    }

    let error = obj.get("error").filter(|e| !e.is_null());
    let result = obj.get("result");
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
    error.insert("code".to_owned(), Value::from(code));
    error.insert("message".to_owned(), Value::from(message));
    if let Some(d) = data {
        error.insert("data".to_owned(), d);
    }
    let mut envelope = crate::json::Map::new();
    envelope.insert("jsonrpc".to_owned(), Value::from("2.0"));
    envelope.insert("id".to_owned(), id);
    envelope.insert("error".to_owned(), Value::from(error));
    Value::from(envelope)
}

/// Returns whether `origin` matches an explicit `allowed` entry.
/// Loopback origins are never admitted implicitly because tunnels can reach public listeners via loopback.
#[must_use]
pub fn origin_admitted(origin: &str, allowed: &[String]) -> bool {
    allowed.iter().any(|a| a == origin)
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

// Two-pass envelope writer: first pass computes exact byte length, second writes into a single zeroed buffer.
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
