// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! Shaped answers (whole, streamed, with a function call) and the client requests that ask for
//! them, all read from the shaped far end of `far-ends.yaml`.
//!
//! This module knows only mechanisms, never a shape: one-pass `{NAME}` template filling, SSE
//! framing (`data:` frames, `event:` frames) and AWS event-stream framing, splitting an answer
//! text into content deltas, and matching a request path to a shape. Every answer is built ONCE
//! at start (no per-request JSON work) for the configured pad and chunk count.

use bytes::Bytes;
use sonic_rs::{JsonContainerTrait as _, JsonValueMutTrait as _, Value};
use std::collections::BTreeMap;

/// The shaped far end, as `far-ends.yaml` states it.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    /// Every answer text starts with it.
    pub marker: String,
    /// What every function-call answer names.
    pub function_name: String,
    #[serde(default)]
    stream_when: When,
    #[serde(default)]
    function_when: When,
    pub shapes: Vec<ShapeSpec>,
}

/// A request condition: its query contains one of `query`, or its body one of `body`.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct When {
    query: Vec<String>,
    body: Vec<String>,
}

impl When {
    fn holds(&self, query: &str, body: &[u8]) -> bool {
        self.query.iter().any(|q| query.contains(q.as_str()))
            || self.body.iter().any(|b| memfind(body, b.as_bytes()))
    }
}

/// One shape: the upstream paths it answers, its client request and its answers.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShapeSpec {
    pub name: String,
    upstream: Vec<Matcher>,
    client: Client,
    whole: String,
    function_call: String,
    stream: StreamSpec,
}

/// An upstream path matcher: exactly one of `suffix` and `contains`.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Matcher {
    #[serde(default)]
    suffix: Option<String>,
    #[serde(default)]
    contains: Option<String>,
    /// The path itself asks for the streamed answer.
    #[serde(default)]
    stream: bool,
}

impl Matcher {
    fn matches(&self, path: &str) -> bool {
        match (&self.suffix, &self.contains) {
            (Some(s), None) => path.ends_with(s.as_str()),
            (None, Some(c)) => path.contains(c.as_str()),
            _ => false,
        }
    }
}

/// What a client of a shape sends.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Client {
    path: String,
    #[serde(default)]
    stream_path: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    body: String,
    /// The fields a streamed request adds to `body` (none when the path alone asks).
    #[serde(default)]
    stream: Option<String>,
    /// The fields a request that declares the function adds to `body`.
    functions: String,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamSpec {
    framing: Framing,
    #[serde(default)]
    head: Vec<FrameSpec>,
    #[serde(default)]
    first: Option<FrameSpec>,
    piece: FrameSpec,
    #[serde(default)]
    last: Option<FrameSpec>,
    #[serde(default)]
    tail: Vec<FrameSpec>,
    terminator: String,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FrameSpec {
    #[serde(default)]
    event: Option<String>,
    data: String,
}

/// How a stream's frames are put on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
enum Framing {
    /// `data: <data>\n\n`.
    #[serde(rename = "sse_data")]
    SseData,
    /// `event: <event>\ndata: <data>\n\n`.
    #[serde(rename = "sse_event")]
    SseEvent,
    /// One `application/vnd.amazon.eventstream` message per frame, `<event>` its `:event-type`.
    #[serde(rename = "aws-eventstream")]
    EventStream,
}

impl Framing {
    fn content_type(self) -> &'static str {
        match self {
            Framing::EventStream => "application/vnd.amazon.eventstream",
            Framing::SseData | Framing::SseEvent => "text/event-stream",
        }
    }

    fn frame(self, event: &str, data: &[u8]) -> Bytes {
        match self {
            Framing::SseData => {
                let mut out = Vec::with_capacity(data.len() + 8);
                out.extend_from_slice(b"data: ");
                out.extend_from_slice(data);
                out.extend_from_slice(b"\n\n");
                Bytes::from(out)
            }
            Framing::SseEvent => {
                let mut out = format!("event: {event}\ndata: ").into_bytes();
                out.extend_from_slice(data);
                out.extend_from_slice(b"\n\n");
                Bytes::from(out)
            }
            Framing::EventStream => es_event(event, data),
        }
    }
}

impl Spec {
    /// Refuse a spec the mechanisms cannot serve.
    pub fn check(&self) -> Result<(), String> {
        if self.shapes.is_empty() {
            return Err("a shaped far end with no shapes".into());
        }
        for (i, s) in self.shapes.iter().enumerate() {
            if self.shapes[..i].iter().any(|o| o.name == s.name) {
                return Err(format!("shape {} twice", s.name));
            }
            if s.upstream.is_empty() {
                return Err(format!("shape {}: no upstream matcher", s.name));
            }
            if s.upstream
                .iter()
                .any(|m| m.suffix.is_some() == m.contains.is_some())
            {
                return Err(format!(
                    "shape {}: a matcher names exactly one of suffix and contains",
                    s.name
                ));
            }
            let st = &s.stream;
            let named = st.framing != Framing::SseData;
            let frames = st
                .head
                .iter()
                .chain(&st.first)
                .chain(std::iter::once(&st.piece))
                .chain(&st.last)
                .chain(&st.tail);
            for f in frames {
                if f.event.is_some() != named {
                    return Err(format!(
                        "shape {}: every {:?} frame {} an event",
                        s.name,
                        st.framing,
                        if named { "names" } else { "names no" }
                    ));
                }
            }
        }
        Ok(())
    }

    /// The shape called `name`.
    pub fn shape(&self, name: &str) -> Option<&ShapeSpec> {
        self.shapes.iter().find(|s| s.name == name)
    }

    /// The shape (its index) that answers an upstream request path, and whether the path itself
    /// asks for the streamed answer.
    pub fn of_path(&self, path: &str) -> Option<(usize, bool)> {
        let p = path.split('?').next().unwrap_or(path);
        self.shapes.iter().enumerate().find_map(|(i, s)| {
            s.upstream
                .iter()
                .find(|m| m.matches(p))
                .map(|m| (i, m.stream))
        })
    }

    /// What every successful answer (as the CLIENT sees it) contains.
    pub fn answer_marker(&self, function_call: bool) -> &str {
        if function_call {
            &self.function_name
        } else {
            &self.marker
        }
    }
}

impl ShapeSpec {
    /// The ingress path a client of this shape calls for `target`.
    pub fn path(&self, target: &str, stream: bool) -> String {
        let t = match (&self.client.stream_path, stream) {
            (Some(p), true) => p,
            _ => &self.client.path,
        };
        fill(t, &[("TARGET", target)])
    }

    /// The client headers of this shape, `key` the client credential.
    pub fn headers(&self, key: &str) -> BTreeMap<String, String> {
        self.client
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), fill(v, &[("KEY", key)])))
            .collect()
    }

    /// A client request body: one message of `text`, optionally streamed, optionally declaring
    /// the function.
    pub fn request_body(
        &self,
        target: &str,
        text: &str,
        stream: bool,
        functions: bool,
    ) -> Result<String, String> {
        let (target, text) = (quoted(target), quoted(text));
        let body = fill(
            &self.client.body,
            &[("TARGET", target.as_str()), ("TEXT", text.as_str())],
        );
        let mut v = json_of(&body, &self.name)?;
        if stream {
            if let Some(fields) = &self.client.stream {
                add_fields(&mut v, fields, &self.name)?;
            }
        }
        if functions {
            add_fields(&mut v, &self.client.functions, &self.name)?;
        }
        Ok(v.to_string())
    }

    /// The bytes a complete streamed answer always carries.
    pub fn terminator(&self) -> &str {
        &self.stream.terminator
    }
}

/// `template` with every `{NAME}` of `vals` replaced, in one pass (a value is never filled
/// again); any other `{` is kept as is.
fn fill(template: &str, vals: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(at) = rest.find('{') {
        out.push_str(&rest[..at]);
        let tail = &rest[at + 1..];
        let hit = vals
            .iter()
            .find(|(k, _)| tail.starts_with(k) && tail.as_bytes().get(k.len()) == Some(&b'}'));
        match hit {
            Some((k, v)) => {
                out.push_str(v);
                rest = &tail[k.len() + 1..];
            }
            None => {
                out.push('{');
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

/// `s` as a JSON string, quotes included.
fn quoted(s: &str) -> String {
    sonic_rs::to_string(s).expect("a string serializes")
}

fn json_of(text: &str, shape: &str) -> Result<Value, String> {
    sonic_rs::from_str(text).map_err(|e| format!("shape {shape}: {e}: {text}"))
}

/// Add the top-level fields of the JSON object `fields` to the JSON object `v`.
fn add_fields(v: &mut Value, fields: &str, shape: &str) -> Result<(), String> {
    let extra = json_of(fields, shape)?;
    let (Some(add), Some(to)) = (extra.as_object(), v.as_object_mut()) else {
        return Err(format!(
            "shape {shape}: a body or its added fields are not a JSON object"
        ));
    };
    for (k, x) in add.iter() {
        to.insert(k, x.clone());
    }
    Ok(())
}

fn es_header(name: &str, value: &str) -> Vec<u8> {
    let v = value.as_bytes();
    let mut out = vec![name.len() as u8];
    out.extend_from_slice(name.as_bytes());
    out.push(0x07);
    out.extend_from_slice(&(v.len() as u16).to_be_bytes());
    out.extend_from_slice(v);
    out
}

/// One AWS event-stream (`application/vnd.amazon.eventstream`) event frame.
fn es_event(event_type: &str, payload: &[u8]) -> Bytes {
    let mut headers = es_header(":event-type", event_type);
    headers.extend_from_slice(&es_header(":content-type", "application/json"));
    headers.extend_from_slice(&es_header(":message-type", "event"));
    let total = 12 + headers.len() as u32 + payload.len() as u32 + 4;
    let mut frame = Vec::with_capacity(total as usize);
    frame.extend_from_slice(&total.to_be_bytes());
    frame.extend_from_slice(&(headers.len() as u32).to_be_bytes());
    let prelude_crc = crc32fast::hash(&frame);
    frame.extend_from_slice(&prelude_crc.to_be_bytes());
    frame.extend_from_slice(&headers);
    frame.extend_from_slice(payload);
    let crc = crc32fast::hash(&frame);
    frame.extend_from_slice(&crc.to_be_bytes());
    Bytes::from(frame)
}

/// The streamed answer of `s`: its head frames, one frame per content delta (`chunks` deltas whose
/// texts concatenate to `text`), its tail frames.
fn stream(s: &StreamSpec, text: &str, chunks: usize) -> Vec<Bytes> {
    let pieces = split(text, chunks.max(1));
    let n = pieces.len();
    let text = quoted(text);
    let deltas = pieces.iter().enumerate().map(|(i, p)| {
        let f = match (&s.first, &s.last) {
            (_, Some(l)) if i + 1 == n => l,
            (Some(f), _) if i == 0 => f,
            _ => &s.piece,
        };
        (f, Some(quoted(p)))
    });
    s.head
        .iter()
        .map(|f| (f, None))
        .chain(deltas)
        .chain(s.tail.iter().map(|f| (f, None)))
        .enumerate()
        .map(|(seq, (f, piece))| {
            let seq = seq.to_string();
            let mut vals = vec![("TEXT", text.as_str()), ("SEQ", seq.as_str())];
            if let Some(p) = &piece {
                vals.push(("PIECE", p.as_str()));
            }
            let data = fill(&f.data, &vals);
            s.framing
                .frame(f.event.as_deref().unwrap_or(""), data.as_bytes())
        })
        .collect()
}

/// Split `text` into exactly `n` non-empty pieces on char boundaries (as many as it has chars when
/// it is shorter; one empty piece for an empty text). Piece lengths differ by at most one.
fn split(text: &str, n: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return vec![String::new()];
    }
    let n = n.clamp(1, chars.len());
    let (per, longer) = (chars.len() / n, chars.len() % n);
    let mut out = Vec::with_capacity(n);
    let mut at = 0;
    for i in 0..n {
        let len = per + usize::from(i < longer);
        out.push(chars[at..at + len].iter().collect());
        at += len;
    }
    out
}

/// Every prepared answer of one shape.
pub struct ShapeBodies {
    pub whole: Bytes,
    pub function_call: Bytes,
    pub stream: Vec<Bytes>,
    pub stream_ctype: &'static str,
}

/// The shaped far end, prepared: every shape's answers, built once.
pub struct Shaped {
    spec: Spec,
    by: Vec<ShapeBodies>,
}

impl Shaped {
    /// `pad` extra answer bytes, `chunks` content deltas per stream.
    pub fn build(spec: Spec, pad: usize, chunks: usize) -> Result<Shaped, String> {
        let mut text = spec.marker.clone();
        text.extend(std::iter::repeat_n('x', pad));
        let quoted_text = quoted(&text);
        let mut by = Vec::with_capacity(spec.shapes.len());
        for s in &spec.shapes {
            let whole = fill(&s.whole, &[("TEXT", quoted_text.as_str())]);
            json_of(&whole, &s.name)?;
            json_of(&s.function_call, &s.name)?;
            by.push(ShapeBodies {
                whole: Bytes::from(whole),
                function_call: Bytes::from(s.function_call.clone()),
                stream: stream(&s.stream, &text, chunks),
                stream_ctype: s.stream.framing.content_type(),
            });
        }
        Ok(Shaped { spec, by })
    }

    /// The answers of the shape that answers an upstream request path, and whether the path
    /// itself asks for the streamed one.
    pub fn of_path(&self, path: &str) -> Option<(&ShapeBodies, bool)> {
        self.spec
            .of_path(path)
            .map(|(i, stream)| (&self.by[i], stream))
    }

    /// Whether a request asks for the streamed answer (`stream_when`).
    pub fn wants_stream(&self, query: &str, body: &[u8]) -> bool {
        self.spec.stream_when.holds(query, body)
    }

    /// Whether a request declares the function (`function_when`).
    pub fn wants_function_call(&self, query: &str, body: &[u8]) -> bool {
        self.spec.function_when.holds(query, body)
    }
}

pub fn memfind(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || hay.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sonic_rs::Value;

    fn spec() -> Spec {
        crate::mock::far_end::shaped_spec().expect("far-ends.yaml has a shaped far end")
    }

    #[test]
    fn memfind_matches_driver_semantics() {
        assert!(memfind(b"abc", b"")); // red today: windows(0) panics
        assert!(memfind(b"", b""));
        assert!(memfind(b"xx\"tools\"", b"\"tools\""));
        assert!(!memfind(b"ab", b"abc"));
    }

    #[test]
    fn every_dialect_is_parseable_json_and_carries_the_marker() {
        let spec = spec();
        let names: Vec<String> = spec.shapes.iter().map(|s| s.name.clone()).collect();
        assert_eq!(
            names,
            [
                "openai",
                "responses",
                "anthropic",
                "gemini",
                "cohere",
                "bedrock"
            ]
        );
        assert_eq!(spec.marker, "hammer-ok");
        assert_eq!(spec.function_name, "get_weather");
        let (marker, function) = (spec.marker.clone(), spec.function_name.clone());
        let b = Shaped::build(spec, 100, 4).unwrap();
        for (d, x) in names.iter().zip(&b.by) {
            let v: Value = sonic_rs::from_slice(&x.whole).unwrap();
            assert!(v.to_string().contains(&marker), "{d:?}");
            assert!(
                String::from_utf8_lossy(&x.function_call).contains(&function),
                "{d:?}"
            );
            assert!(x.stream.len() >= 4, "{d:?} has its deltas");
        }
    }

    #[test]
    fn a_stream_concatenates_to_the_text() {
        let pieces = split("hammer-okxxxx", 4);
        assert_eq!(pieces.concat(), "hammer-okxxxx");
        assert_eq!(pieces.len(), 4);
    }

    /// `stream_chunks: 8` means eight content deltas, also when the text does not divide evenly.
    #[test]
    fn a_split_yields_exactly_the_asked_number_of_pieces() {
        let pieces = split("hammer-ok", 8);
        assert_eq!(pieces.len(), 8, "{pieces:?}");
        assert_eq!(pieces.concat(), "hammer-ok");
        assert!(pieces.iter().all(|p| !p.is_empty()), "{pieces:?}");
        assert_eq!(split("ab", 8).len(), 2, "never more pieces than chars");
    }

    #[test]
    fn path_dialects_round_trip() {
        let spec = spec();
        for (i, d) in spec.shapes.iter().enumerate() {
            for s in [false, true] {
                let (got, _) = spec.of_path(&d.path("m", s)).unwrap();
                assert_eq!(got, i, "{}", d.name);
            }
        }
        let b = Shaped::build(spec, 0, 1).unwrap();
        assert!(b.wants_stream("", br#"{"stream": true}"#));
        assert!(!b.wants_stream("", br#"{"stream":false}"#));
    }

    #[test]
    fn eventstream_frames_carry_valid_lengths() {
        let f = es_event("messageStop", br#"{"stopReason":"end_turn"}"#);
        let total = u32::from_be_bytes(f[0..4].try_into().unwrap()) as usize;
        assert_eq!(total, f.len());
    }
}
