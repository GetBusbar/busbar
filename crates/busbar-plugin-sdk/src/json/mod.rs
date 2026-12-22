// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! JSON facade over `serde_json` (`forbid(unsafe_code)`).
//!
//! - [`parse`] / [`parse_str`]: depth-bounded ([`MAX_JSON_DEPTH`]) deserialization into `T`.
//! - [`parse_value`] / [`parse_typed`]: dynamic [`Value`] tree (last duplicate key wins, sorted
//!   keys via `BTreeMap`; `parse_typed` narrows numbers to `u64`/`i64`/finite `f64`).
//! - [`parse_foreign`]: binary64 deserialization for third-party `Deserialize` types that do not
//!   understand exact-number tokens.
//! - [`from_slice_borrowed`] / [`from_slice_borrowed_native`]: zero-copy RFC 8259 borrowed
//!   deserializer into a caller-owned wiping arena.
//! - [`Error`] emits input-free diagnostics except for escaped, length-bounded unknown-field paths.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::cell::Cell;
use std::fmt;

use serde::de::{self, Deserialize, DeserializeOwned, MapAccess, SeqAccess, Visitor};
use serde::ser::{
    self, Serialize, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant,
    SerializeTuple, SerializeTupleStruct, SerializeTupleVariant, Serializer,
};

pub use crate::count::json_span::MAX_JSON_DEPTH;

pub use serde_json::error::Category;
pub use serde_json::value::RawValue;
pub use serde_json::{Deserializer, Number, Value, json};

/// A JSON object map, backed by `BTreeMap` (sorted keys, last duplicate key wins).
pub type Map = serde_json::Map<String, Value>;

/// A JSON array.
pub type Array = Vec<Value>;

/// Zero-copy borrowed RFC 8259 reader for secret-custody JSON.
mod borrowed;
pub use borrowed::{
    BorrowedError, BorrowedRaw, NUMBER_TOKEN, from_slice_borrowed, from_slice_borrowed_native,
    is_number_token,
};

/// Binary64 adapter over `serde_json::Deserializer` for [`parse_foreign`] and [`parse_typed`].
mod binary64;

/// The strict document check plugins use (`is_document`).
mod document;
pub use document::is_document;

#[cfg(feature = "json-axum")]
mod body;
#[cfg(feature = "json-axum")]
pub use body::Body;

#[cfg(feature = "json-schema")]
mod schema;
#[cfg(feature = "json-schema")]
pub use schema::{EcmaPattern, SchemaCheck};

/// The six JSON value kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JsonType {
    Null,
    Boolean,
    Number,
    String,
    Array,
    Object,
}

/// The [`JsonType`] of `value`.
#[must_use]
pub fn value_type(value: &Value) -> JsonType {
    match value {
        Value::Null => JsonType::Null,
        Value::Bool(_) => JsonType::Boolean,
        Value::Number(_) => JsonType::Number,
        Value::String(_) => JsonType::String,
        Value::Array(_) => JsonType::Array,
        Value::Object(_) => JsonType::Object,
    }
}

/// Read-only compatibility accessors over [`Value`] (inherent methods on `serde_json::Value` take
/// precedence for standard names; `get_type` and `is_str` extend `Value`).
pub trait JsonValueTrait {
    fn get_type(&self) -> JsonType;
    fn is_str(&self) -> bool;
    fn is_null(&self) -> bool;
    fn is_boolean(&self) -> bool;
    fn is_number(&self) -> bool;
    fn is_array(&self) -> bool;
    fn is_object(&self) -> bool;
    fn as_bool(&self) -> Option<bool>;
    fn as_u64(&self) -> Option<u64>;
    fn as_i64(&self) -> Option<i64>;
    fn as_f64(&self) -> Option<f64>;
    fn as_str(&self) -> Option<&str>;
    fn as_array(&self) -> Option<&Array>;
    fn as_object(&self) -> Option<&Map>;
    fn as_number(&self) -> Option<&Number>;
}

impl JsonValueTrait for Value {
    fn get_type(&self) -> JsonType {
        value_type(self)
    }

    fn is_str(&self) -> bool {
        self.is_string()
    }

    fn is_null(&self) -> bool {
        Value::is_null(self)
    }

    fn is_boolean(&self) -> bool {
        Value::is_boolean(self)
    }

    fn is_number(&self) -> bool {
        Value::is_number(self)
    }

    fn is_array(&self) -> bool {
        Value::is_array(self)
    }

    fn is_object(&self) -> bool {
        Value::is_object(self)
    }

    fn as_bool(&self) -> Option<bool> {
        Value::as_bool(self)
    }

    fn as_u64(&self) -> Option<u64> {
        Value::as_u64(self)
    }

    fn as_i64(&self) -> Option<i64> {
        Value::as_i64(self)
    }

    fn as_f64(&self) -> Option<f64> {
        Value::as_f64(self)
    }

    fn as_str(&self) -> Option<&str> {
        Value::as_str(self)
    }

    fn as_array(&self) -> Option<&Array> {
        Value::as_array(self)
    }

    fn as_object(&self) -> Option<&Map> {
        Value::as_object(self)
    }

    fn as_number(&self) -> Option<&Number> {
        Value::as_number(self)
    }
}

/// Mutable compatibility accessors over [`Value`].
pub trait JsonValueMutTrait {
    fn as_array_mut(&mut self) -> Option<&mut Array>;
    fn as_object_mut(&mut self) -> Option<&mut Map>;
}

impl JsonValueMutTrait for Value {
    fn as_array_mut(&mut self) -> Option<&mut Array> {
        Value::as_array_mut(self)
    }

    fn as_object_mut(&mut self) -> Option<&mut Map> {
        Value::as_object_mut(self)
    }
}

/// Marker compatibility trait for container types (`Map`, `Array`, `Value`).
pub trait JsonContainerTrait {}
impl JsonContainerTrait for Map {}
impl JsonContainerTrait for Array {}
impl JsonContainerTrait for Value {}

/// Marker compatibility trait for [`Number`].
pub trait JsonNumberTrait {}
impl JsonNumberTrait for Number {}

/// An input-free JSON diagnostic with the original error category and position. The one reason
/// that quotes input is an unknown key's, escaped and bounded.
pub struct Error {
    native: serde_json::Error,
    facade_reason: bool,
    /// The refusal of an unknown key, naming it and its path (escaped, bounded).
    named_key: Option<String>,
}

const FORMAT_ERROR: &str = "error while formatting JSON value";

impl Error {
    /// Only facade-owned wording and numeric limits may enter here.
    fn refused(message: impl fmt::Display) -> Self {
        Self {
            native: <serde_json::Error as serde::de::Error>::custom(message),
            facade_reason: true,
            named_key: None,
        }
    }

    /// What kind of refusal this is (syntax, end of input, data, I/O).
    #[must_use]
    pub fn classify(&self) -> Category {
        self.native.classify()
    }

    /// The 1-based line of the refusal, or 0 when it has no position.
    #[must_use]
    pub fn line(&self) -> usize {
        self.native.line()
    }

    /// The 1-based column of the refusal, or 0 when it has no position.
    #[must_use]
    pub fn column(&self) -> usize {
        self.native.column()
    }

    /// Whether the input ended before the document did.
    #[must_use]
    pub fn is_eof(&self) -> bool {
        self.native.is_eof()
    }

    /// The input-free reason without the position suffix printed by [`Display`](fmt::Display).
    #[must_use]
    pub fn message(&self) -> String {
        if let Some(named) = &self.named_key {
            return named.clone();
        }
        if self.facade_reason {
            return self.native.to_string();
        }
        match self.classify() {
            Category::Io => "io error while serializing or deserializing".into(),
            Category::Eof => "EOF while parsing".into(),
            Category::Data => {
                if self.line() == 0 && self.native.to_string() == FORMAT_ERROR {
                    FORMAT_ERROR.into()
                } else {
                    "JSON value does not match the expected type".into()
                }
            }
            Category::Syntax => {
                // Only fixed parser reasons may pass. A serializer can put a value in the wording
                // of a Syntax error for an unsupported map key.
                let text = self.native.to_string();
                let reason = text
                    .split_once(" at line ")
                    .map_or(text.as_str(), |(reason, _)| reason);
                match reason {
                    "expected `:`"
                    | "expected `,` or `]`"
                    | "expected `,` or `}`"
                    | "expected ident"
                    | "expected value"
                    | "expected `\"`"
                    | "invalid escape"
                    | "invalid number"
                    | "number out of range"
                    | "invalid unicode code point"
                    | "control character (\\u0000-\\u001F) found while parsing a string"
                    | "key must be a string"
                    | "invalid value: expected key to be a number in quotes"
                    | "float key must be finite (got NaN or +/-inf)"
                    | "lone leading surrogate in hex escape"
                    | "trailing comma"
                    | "trailing characters"
                    | "unexpected end of hex escape"
                    | "recursion limit exceeded" => reason.into(),
                    _ => "invalid JSON syntax".into(),
                }
            }
        }
    }
}

impl From<serde_json::Error> for Error {
    fn from(native: serde_json::Error) -> Self {
        Self {
            native,
            facade_reason: false,
            named_key: None,
        }
    }
}

/// How serde begins the refusal of a key a `deny_unknown_fields` type does not have.
const UNKNOWN_FIELD: &str = "unknown field `";

/// The most bytes of one caller-typed key (escaped) a refusal prints; a longer key is cut there
/// and marked `...`.
const NAMED_KEY_MAX: usize = 64;

/// The most bytes of document path a refusal prints; a longer path keeps its tail (which ends in
/// the key), marked `...`.
const NAMED_PATH_MAX: usize = 256;

/// The most bytes of serde's `, expected ...` list kept after the key (the type's own field names).
const EXPECTED_MAX: usize = 512;

macro_rules! sdk_one { ($($i:item)*) => { $($i)* }; }

sdk_one! {
    enum JsonStep { Obj(Option<String>), Arr(usize) }
    /// Byte offset in `text` for a 1-based `line` and byte `column` as reported by `serde_json`.
    fn offset_of(text: &str, line: usize, column: usize) -> Option<usize> { if line == 0 { return None; } let bytes = text.as_bytes(); let mut start = 0usize; for _ in 1..line { start += memchr::memchr(b'\n', &bytes[start..])? + 1; } let end = start.checked_add(column)?; (end <= bytes.len()).then_some(end) }
    /// Reconstruct the enclosing JSON object/array path at byte offset `end` inside `text`.
    fn path_at(text: &str, end: usize) -> Vec<JsonStep> { let bytes = text.as_bytes(); let end = end.min(bytes.len()); let (mut stack, mut i) = (Vec::new(), 0usize); while i < end { match bytes[i] { b'{' => { stack.push(JsonStep::Obj(None)); i += 1; } b'}' | b']' => { stack.pop(); i += 1; } b'[' => { stack.push(JsonStep::Arr(0)); i += 1; } b',' => { match stack.last_mut() { Some(JsonStep::Arr(idx)) => *idx += 1, Some(JsonStep::Obj(key)) => *key = None, None => {} } i += 1; } b'"' => { let start = i; i += 1; while i < end { match bytes[i] { b'\\' => i = (i + 2).min(end), b'"' => { i += 1; break; } _ => i += 1 } } if let Some(JsonStep::Obj(slot @ None)) = stack.last_mut() && i > start + 1 && bytes[i - 1] == b'"' && text.is_char_boundary(start) && text.is_char_boundary(i) && let Ok(key) = serde_json::from_str::<String>(&text[start..i]) { *slot = Some(key); } } _ => i += 1 } } stack }
    /// Map a `serde_json` failure into [`Error`], reconstructing unknown-field path on this cold path.
    #[cold]
    fn map_parse_error(native: serde_json::Error, text: &str) -> Error { if native.classify() != Category::Data { return Error::from(native); } let err_text = native.to_string(); if !err_text.starts_with(UNKNOWN_FIELD) { return Error::from(native); } let path = offset_of(text, native.line(), native.column()).map(|end| path_at(text, end)).unwrap_or_default(); let named = named_key(&err_text, &path).or_else(|| named_key(&err_text, &[])); Error { native, facade_reason: false, named_key: named } }
    /// ``<path>: unknown field `<key>`<expected>`` from serde's refusal `text` and reconstructed `path`.
    fn named_key(text: &str, path: &[JsonStep]) -> Option<String> { let body = text.strip_prefix(UNKNOWN_FIELD)?; let tracked = match path.split_last() { Some((JsonStep::Obj(Some(key)), parents)) => body.strip_prefix(key.as_str()).and_then(|a| a.strip_prefix('`')).map(|a| (key.as_str(), parents, a)), _ => None }; let (key, parents, after) = match tracked { Some(found) => found, None => { let end = ["`, expected ", "`, there are no fields"].iter().filter_map(|m| body.rfind(m)).max()?; (&body[..end], path, &body[end + 1..]) } }; let rest = after.split_once(" at line ").map_or(after, |(r, _)| r); let expected = if (rest.starts_with(", expected ") || rest == ", there are no fields") && rest.len() <= EXPECTED_MAX && rest.bytes().all(|b| b.is_ascii_graphic() || b == b' ') { rest } else { "" }; let key = escaped_key(key); let mut shown = String::new(); for seg in parents { match seg { JsonStep::Arr(idx) => { shown.push('['); shown.push_str(&idx.to_string()); shown.push(']'); } JsonStep::Obj(Some(k)) => push_step(&mut shown, &escaped_key(k)), JsonStep::Obj(None) => push_step(&mut shown, "?") } } push_step(&mut shown, &key); if shown.len() > NAMED_PATH_MAX { let keep = NAMED_PATH_MAX - "...".len(); shown = format!("...{}", &shown[shown.len() - keep..]); } Some(format!("{shown}: {UNKNOWN_FIELD}{key}`{expected}")) }
    fn push_step(path: &mut String, step: &str) { if !path.is_empty() { path.push('.'); } path.push_str(step); }
    fn escaped_key(key: &str) -> String { let mut out = String::new(); for c in key.chars() { let piece: String = if c == '`' { "\\u{60}".to_owned() } else { c.escape_default().collect() }; if out.len() + piece.len() > NAMED_KEY_MAX { out.push_str("..."); break; } out.push_str(&piece); } out }
    impl fmt::Display for Error { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.message())?; if self.line() != 0 { write!(f, " at line {} column {}", self.line(), self.column())?; } Ok(()) } }
    impl fmt::Debug for Error { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, f) } }
    impl std::error::Error for Error {}
    impl serde::de::Error for Error { fn custom<T: fmt::Display>(message: T) -> Self { Self::from(<serde_json::Error as serde::de::Error>::custom(message)) } }
    impl serde::ser::Error for Error { fn custom<T: fmt::Display>(message: T) -> Self { Self::from(<serde_json::Error as serde::ser::Error>::custom(message)) } }
    fn too_deep(bytes: &[u8]) -> Result<(), Error> { if exceeds_max_depth(bytes, MAX_JSON_DEPTH) { return Err(Error::refused(format_args!("JSON nesting exceeds {MAX_JSON_DEPTH}"))); } Ok(()) }
    fn prepare_bytes(bytes: &[u8]) -> Result<&str, Error> { too_deep(bytes)?; std::str::from_utf8(bytes).map_err(|_| Error::refused("invalid UTF-8 in JSON")) }
    fn prepare_foreign_bytes(bytes: &[u8]) -> Result<&str, Error> { if u32::try_from(bytes.len()).is_err() { return Err(Error::refused("JSON documents above 4 GiB are not read")); } prepare_bytes(bytes) }
    fn finish_utf8(bytes: Vec<u8>) -> Result<String, Error> { String::from_utf8(bytes).map_err(|_| Error::refused("serialized JSON is not valid UTF-8")) }
}

/// Read one JSON document into `T`, numbers kept as their lexemes (a `T` that holds a [`Value`]
/// or a [`Number`] keeps them exactly).
///
/// # Errors
/// Invalid JSON, invalid UTF-8, trailing bytes, nesting beyond [`MAX_JSON_DEPTH`], or a document
/// `T` refuses.
pub fn parse<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> Result<T, Error> {
    parse_str_checked(prepare_bytes(bytes)?)
}

/// [`parse`] for text.
///
/// # Errors
/// As [`parse`].
pub fn parse_str<'de, T: Deserialize<'de>>(text: &'de str) -> Result<T, Error> {
    too_deep(text.as_bytes())?;
    parse_str_checked(text)
}

fn parse_str_checked<'de, T: Deserialize<'de>>(text: &'de str) -> Result<T, Error> {
    let mut de = serde_json::Deserializer::from_str(text);
    // Nesting was already bounded to MAX_JSON_DEPTH (128) above; serde_json's default limit is 127.
    de.disable_recursion_limit();
    let value = T::deserialize(&mut de).map_err(|native| map_parse_error(native, text))?;
    de.end()?;
    Ok(value)
}

/// Read one JSON document into the tree. Numbers keep their lexemes. Objects keep the last
/// value for each duplicate key and serialize their members in key order.
///
/// # Errors
/// As [`parse`].
pub fn parse_value(bytes: &[u8]) -> Result<Value, Error> {
    parse_value_bounded(bytes, MAX_JSON_DEPTH)
}

/// Read one JSON document into the tree as a typed field reads it: each number is a `u64`, else an
/// `i64`, else a finite `f64` (so `-0` is `-0.0` and `1.0` is a float), the last of duplicate keys
/// kept as in [`parse_value`]. Every number is validated before duplicate members are overwritten.
///
/// # Errors
/// As [`parse`], and a number no typed field can hold (beyond `f64`, such as `1e400`), which is
/// refused rather than rounded.
pub fn parse_typed(bytes: &[u8]) -> Result<Value, Error> {
    let text = prepare_bytes(bytes)?;
    let mut de = serde_json::Deserializer::from_str(text);
    de.disable_recursion_limit();
    let TypedValue(value) = TypedValue::deserialize(binary64::Binary64Deserializer::new(&mut de))?;
    de.end()?;
    Ok(value)
}

struct TypedValue(Value);

impl<'de> Deserialize<'de> for TypedValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TypedVisitor;

        impl<'de> Visitor<'de> for TypedVisitor {
            type Value = TypedValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(TypedValue(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(TypedValue(Value::from(v)))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(TypedValue(Value::from(v)))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Number::from_f64(v)
                    .map(|n| TypedValue(Value::Number(n)))
                    .ok_or_else(|| E::custom("JSON number out of range"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(TypedValue(Value::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(TypedValue(Value::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(TypedValue(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(TypedValue(Value::Null))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(TypedValue(item)) = seq.next_element()? {
                    items.push(item);
                }
                Ok(TypedValue(Value::Array(items)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut members = Map::new();
                while let Some((key, TypedValue(value))) = map.next_entry::<String, TypedValue>()? {
                    members.insert(key, value);
                }
                Ok(TypedValue(Value::Object(members)))
            }
        }

        deserializer.deserialize_any(TypedVisitor)
    }
}

/// Read a tree into `T`, through its text (numbers keep their lexemes).
///
/// # Errors
/// A tree `T` refuses.
pub fn from_value<T: DeserializeOwned>(value: &Value) -> Result<T, Error> {
    parse(&to_vec(value)?)
}

/// Fill a third-party type from one JSON document, numbers read in binary64.
///
/// Under workspace-wide `arbitrary_precision`, `serde_json`'s `deserialize_any` hands a number as
/// a synthetic token map, which third-party types do not understand. Through this door they see
/// `u64`, `i64` or finite `f64` directly without building a DOM.
///
/// # Errors
/// Invalid JSON or UTF-8, trailing bytes, nesting beyond [`MAX_JSON_DEPTH`], a document larger
/// than 4 GiB, or a document `T` refuses.
pub fn parse_foreign<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    let text = prepare_foreign_bytes(bytes)?;
    let mut de = serde_json::Deserializer::from_str(text);
    de.disable_recursion_limit();
    let value = T::deserialize(binary64::Binary64Deserializer::new(&mut de))
        .map_err(|native| map_parse_error(native, text))?;
    de.end()?;
    Ok(value)
}

/// Write `value` as JSON (raw numbers verbatim, non-finite floats as `null`).
///
/// # Errors
/// A value `serde_json` cannot write, such as a map with a compound key.
pub fn to_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::with_capacity(128);
    to_writer_dyn(&mut buf, value)?;
    Ok(buf)
}

/// [`to_vec`] as text.
///
/// # Errors
/// As [`to_vec`].
pub fn to_string<T: Serialize + ?Sized>(value: &T) -> Result<String, Error> {
    finish_utf8(to_vec(value)?)
}

/// [`to_vec`], indented two spaces per level (serde's pretty layout).
///
/// # Errors
/// As [`to_vec`].
pub fn to_vec_pretty<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::with_capacity(128);
    to_writer_pretty_dyn(&mut buf, value)?;
    Ok(buf)
}

/// [`to_vec_pretty`] as text.
///
/// # Errors
/// As [`to_vec_pretty`].
pub fn to_string_pretty<T: Serialize + ?Sized>(value: &T) -> Result<String, Error> {
    finish_utf8(to_vec_pretty(value)?)
}

/// [`to_vec`] into any writer without serializer-owned heap staging of strings.
///
/// The sink is not flushed. It may hold a prefix on failure; discard incomplete owned output or
/// defer external publication until this returns successfully.
///
/// # Errors
/// As [`to_vec`], and `writer`'s own I/O refusal.
pub fn to_writer<W: std::io::Write, T: Serialize + ?Sized>(
    mut writer: W,
    value: &T,
) -> Result<(), Error> {
    to_writer_dyn(&mut writer, value)
}

/// Type-erased writer sink so every `W` shares one `T::serialize` instantiation.
fn to_writer_dyn<T: Serialize + ?Sized>(
    writer: &mut dyn std::io::Write,
    value: &T,
) -> Result<(), Error> {
    let mut ser = serde_json::Serializer::new(writer);
    value.serialize(SafeSerializer(&mut ser))?;
    Ok(())
}

/// Type-erased pretty writer sink.
fn to_writer_pretty_dyn<T: Serialize + ?Sized>(
    writer: &mut dyn std::io::Write,
    value: &T,
) -> Result<(), Error> {
    let mut ser = serde_json::Serializer::pretty(writer);
    value.serialize(SafeSerializer(&mut ser))?;
    Ok(())
}

/// Wrapper around a `serde_json::Serializer` that makes `collect_str` panic-free and sticky on I/O
/// refusal: `serde_json`'s built-in `collect_str` panics if a `Display` impl fails without an I/O
/// error or ignores an earlier write refusal and writes again.
struct SafeSerializer<S>(S);

struct SafeValue<'a, T: ?Sized>(&'a T);

impl<T: Serialize + ?Sized> Serialize for SafeValue<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(SafeSerializer(serializer))
    }
}

struct SafeDisplay<'a, T: ?Sized + fmt::Display> {
    value: &'a T,
    io_failed: Cell<bool>,
    fmt_failed: Cell<bool>,
}

impl<T: ?Sized + fmt::Display> fmt::Display for SafeDisplay<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Guard<'a, 'b> {
            out: &'a mut fmt::Formatter<'b>,
            io_failed: &'a Cell<bool>,
        }
        impl fmt::Write for Guard<'_, '_> {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                if self.io_failed.get() {
                    return Err(fmt::Error);
                }
                match self.out.write_str(s) {
                    Ok(()) => Ok(()),
                    Err(fmt::Error) => {
                        self.io_failed.set(true);
                        Err(fmt::Error)
                    }
                }
            }
        }
        let mut guard = Guard {
            out: f,
            io_failed: &self.io_failed,
        };
        let res = fmt::Write::write_fmt(&mut guard, format_args!("{}", self.value));
        if self.io_failed.get() {
            return Err(fmt::Error);
        }
        if res.is_err() {
            self.fmt_failed.set(true);
        }
        Ok(())
    }
}

macro_rules! forward_ser {
    ($($method:ident($ty:ty)),* $(,)?) => {
        $(
            fn $method(self, v: $ty) -> Result<Self::Ok, Self::Error> {
                self.0.$method(v)
            }
        )*
    };
}

impl<S: Serializer> Serializer for SafeSerializer<S> {
    type Ok = S::Ok;
    type Error = S::Error;
    type SerializeSeq = SafeSerializer<S::SerializeSeq>;
    type SerializeTuple = SafeSerializer<S::SerializeTuple>;
    type SerializeTupleStruct = SafeSerializer<S::SerializeTupleStruct>;
    type SerializeTupleVariant = SafeSerializer<S::SerializeTupleVariant>;
    type SerializeMap = SafeSerializer<S::SerializeMap>;
    type SerializeStruct = SafeSerializer<S::SerializeStruct>;
    type SerializeStructVariant = SafeSerializer<S::SerializeStructVariant>;

    forward_ser!(
        serialize_bool(bool),
        serialize_i8(i8),
        serialize_i16(i16),
        serialize_i32(i32),
        serialize_i64(i64),
        serialize_i128(i128),
        serialize_u8(u8),
        serialize_u16(u16),
        serialize_u32(u32),
        serialize_u64(u64),
        serialize_u128(u128),
        serialize_f32(f32),
        serialize_f64(f64),
        serialize_char(char),
        serialize_str(&str),
        serialize_bytes(&[u8]),
    );

    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_none()
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_some(&SafeValue(value))
    }

    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_unit()
    }

    fn serialize_unit_struct(self, name: &'static str) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_unit_struct(name)
    }

    fn serialize_unit_variant(
        self,
        name: &'static str,
        variant_index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_unit_variant(name, variant_index, variant)
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        name: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_newtype_struct(name, &SafeValue(value))
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        name: &'static str,
        variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        self.0
            .serialize_newtype_variant(name, variant_index, variant, &SafeValue(value))
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        self.0.serialize_seq(len).map(SafeSerializer)
    }

    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        self.0.serialize_tuple(len).map(SafeSerializer)
    }

    fn serialize_tuple_struct(
        self,
        name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        self.0.serialize_tuple_struct(name, len).map(SafeSerializer)
    }

    fn serialize_tuple_variant(
        self,
        name: &'static str,
        variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        self.0
            .serialize_tuple_variant(name, variant_index, variant, len)
            .map(SafeSerializer)
    }

    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        self.0.serialize_map(len).map(SafeSerializer)
    }

    fn serialize_struct(
        self,
        name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        self.0.serialize_struct(name, len).map(SafeSerializer)
    }

    fn serialize_struct_variant(
        self,
        name: &'static str,
        variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        self.0
            .serialize_struct_variant(name, variant_index, variant, len)
            .map(SafeSerializer)
    }

    fn collect_str<T: fmt::Display + ?Sized>(self, value: &T) -> Result<Self::Ok, Self::Error> {
        let safe = SafeDisplay {
            value,
            io_failed: Cell::new(false),
            fmt_failed: Cell::new(false),
        };
        let ok = self.0.collect_str(&safe)?;
        if safe.fmt_failed.get() {
            return Err(ser::Error::custom(FORMAT_ERROR));
        }
        Ok(ok)
    }

    fn is_human_readable(&self) -> bool {
        self.0.is_human_readable()
    }
}

impl<S: SerializeSeq> SerializeSeq for SafeSerializer<S> {
    type Ok = S::Ok;
    type Error = S::Error;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.0.serialize_element(&SafeValue(value))
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.0.end()
    }
}

impl<S: SerializeTuple> SerializeTuple for SafeSerializer<S> {
    type Ok = S::Ok;
    type Error = S::Error;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.0.serialize_element(&SafeValue(value))
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.0.end()
    }
}

impl<S: SerializeTupleStruct> SerializeTupleStruct for SafeSerializer<S> {
    type Ok = S::Ok;
    type Error = S::Error;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.0.serialize_field(&SafeValue(value))
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.0.end()
    }
}

impl<S: SerializeTupleVariant> SerializeTupleVariant for SafeSerializer<S> {
    type Ok = S::Ok;
    type Error = S::Error;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.0.serialize_field(&SafeValue(value))
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.0.end()
    }
}

impl<S: SerializeMap> SerializeMap for SafeSerializer<S> {
    type Ok = S::Ok;
    type Error = S::Error;

    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), Self::Error> {
        self.0.serialize_key(&SafeValue(key))
    }

    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.0.serialize_value(&SafeValue(value))
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.0.end()
    }
}

impl<S: SerializeStruct> SerializeStruct for SafeSerializer<S> {
    type Ok = S::Ok;
    type Error = S::Error;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        self.0.serialize_field(key, &SafeValue(value))
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.0.end()
    }
}

impl<S: SerializeStructVariant> SerializeStructVariant for SafeSerializer<S> {
    type Ok = S::Ok;
    type Error = S::Error;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        self.0.serialize_field(key, &SafeValue(value))
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.0.end()
    }
}

/// Build the tree of a serializable value (a number keeps its lexeme when `value` holds one).
///
/// # Errors
/// A value `serde_json` cannot write, such as a map with a compound key or one whose `Display` fails.
pub fn to_value<T: Serialize + ?Sized>(value: &T) -> Result<Value, Error> {
    Ok(serde_json::to_value(SafeValue(value))?)
}

/// A number's text: a read number's lexeme exactly as the document spelled it, a built one as
/// `serde_json` writes it; `None` for a value that is not a number.
#[must_use]
pub fn number_text(value: &Value) -> Option<String> {
    value.as_number().map(|number| number.as_str().to_owned())
}

/// The member a JSON Pointer (RFC 6901) names: `""` is the whole tree, every other pointer starts
/// with `/`; `~1` reads `/` and `~0` reads `~`; an array step is a decimal index without a sign or a
/// leading zero. `None` for a malformed pointer or a step that names nothing.
#[must_use]
pub fn pointer<'v>(value: &'v Value, pointer: &str) -> Option<&'v Value> {
    if pointer.is_empty() {
        return Some(value);
    }
    pointer
        .strip_prefix('/')?
        .split('/')
        .try_fold(value, |target, step| {
            let token = pointer_token(step)?;
            if target.is_object() {
                target.get(token.as_ref())
            } else if target.is_array() {
                pointer_index(&token).and_then(|at| target.get(at))
            } else {
                None
            }
        })
}

/// [`pointer`] for editing the member in place.
pub fn pointer_mut<'v>(value: &'v mut Value, pointer: &str) -> Option<&'v mut Value> {
    if pointer.is_empty() {
        return Some(value);
    }
    pointer
        .strip_prefix('/')?
        .split('/')
        .try_fold(value, |target, step| {
            let token = pointer_token(step)?;
            if target.is_object() {
                target.get_mut(token.as_ref())
            } else if target.is_array() {
                pointer_index(&token).and_then(move |at| target.get_mut(at))
            } else {
                None
            }
        })
}

/// Decode each escape once, so `~01` reads `~1`.
fn pointer_token(step: &str) -> Option<Cow<'_, str>> {
    let Some(first_escape) = step.find('~') else {
        return Some(Cow::Borrowed(step));
    };

    let (prefix, escaped) = step.split_at(first_escape);
    let mut decoded = String::with_capacity(step.len());
    decoded.push_str(prefix);
    let mut chars = escaped.chars();
    while let Some(c) = chars.next() {
        decoded.push(if c == '~' {
            match chars.next()? {
                '0' => '~',
                '1' => '/',
                _ => return None,
            }
        } else {
            c
        });
    }
    Some(Cow::Owned(decoded))
}

/// An array step: decimal digits, no sign, no leading zero.
#[must_use]
pub fn pointer_index(token: &str) -> Option<usize> {
    if token.starts_with('+') || (token.starts_with('0') && token.len() != 1) {
        return None;
    }
    token.parse().ok()
}

/// The log line for a body that did not parse: its length, never its bytes.
#[cold]
#[must_use]
pub fn parse_err_log(bytes_len: usize) -> String {
    format!("invalid JSON ({bytes_len} bytes)")
}

/// THE JSON NESTING-DEPTH GUARD: does `bytes` nest `{`/`[` deeper than `max`?
#[must_use]
pub fn exceeds_max_depth(bytes: &[u8], max: usize) -> bool {
    // Outside strings every byte is looked at; a string body is skipped to its closing quote by
    // `past_string_body`. An unterminated string or a trailing escape ends the scan as "not too
    // deep", as a byte-at-a-time scan does.
    let mut depth: usize = 0;
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'"' => {
                let Some(end) = past_string_body(bytes, i + 1) else {
                    return false;
                };
                i = end;
                continue;
            }
            b'{' | b'[' => {
                depth += 1;
                if depth > max {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    false
}

/// Maximum prefix length scanned by 8-byte SWAR before switching to SIMD `memchr2`.
const SWAR_STRING_LIMIT: usize = 64;

/// One past the closing quote of the JSON string whose body starts at `body` (just after its
/// opening quote), or `None` when the input ends first. A backslash skips the byte after it.
/// Scans 8-byte SWAR words for short and medium strings (keys and short values) and switches
/// to `memchr2` past [`SWAR_STRING_LIMIT`] bytes so long strings use full SIMD width.
#[must_use]
pub fn past_string_body(bytes: &[u8], body: usize) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const QUOTE: u64 = 0x2222_2222_2222_2222;
    const SLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;

    let mut i = body;
    let swar_end = body.saturating_add(SWAR_STRING_LIMIT);
    while i < swar_end {
        let Some(chunk) = bytes.get(i..i.saturating_add(8)) else {
            break;
        };
        let Ok(arr) = <[u8; 8]>::try_from(chunk) else {
            break;
        };
        let w = u64::from_le_bytes(arr);
        let q = w ^ QUOTE;
        let s = w ^ SLASH;
        let hit = ((q.wrapping_sub(LO) & !q) | (s.wrapping_sub(LO) & !s)) & HI;
        if hit == 0 {
            i += 8;
            continue;
        }
        let off = (hit.trailing_zeros() >> 3) as usize;
        let at = i + off;
        if arr[off] == b'"' {
            return Some(at + 1);
        }
        i = at + 2;
    }
    if i >= swar_end {
        loop {
            i += memchr::memchr2(b'"', b'\\', bytes.get(i..)?)?;
            if bytes.get(i) == Some(&b'"') {
                return Some(i + 1);
            }
            i += 2;
        }
    }
    while let Some(&b) = bytes.get(i) {
        match b {
            b'"' => return Some(i + 1),
            b'\\' => i += 2,
            _ => i += 1,
        }
    }
    None
}

/// One-pass exact-value deserializer preserving arbitrary-precision numbers while treating
/// literal `"$serde_json::private::Number"` object keys as ordinary string keys.
mod exact_value {
    use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
    use serde_json::{Map, Number, Value};
    use std::fmt;
    sdk_one! {
        const NUMBER_TOKEN: &str = "$serde_json::private::Number";
        pub(super) fn parse(text: &str) -> Result<Value, serde_json::Error> { let mut de = serde_json::Deserializer::from_str(text); de.disable_recursion_limit(); let value = ExactSeed.deserialize(&mut de)?; de.end()?; Ok(value) }
        struct ExactSeed;
        impl<'de> DeserializeSeed<'de> for ExactSeed { type Value = Value; fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> { d.deserialize_any(ExactVisitor) } }
        struct ExactVisitor;
        impl<'de> Visitor<'de> for ExactVisitor {
            type Value = Value;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("any valid JSON value") }
            fn visit_bool<E>(self, v: bool) -> Result<Value, E> { Ok(Value::Bool(v)) }
            fn visit_i64<E>(self, v: i64) -> Result<Value, E> { Ok(Value::Number(v.into())) }
            fn visit_u64<E>(self, v: u64) -> Result<Value, E> { Ok(Value::Number(v.into())) }
            fn visit_f64<E>(self, v: f64) -> Result<Value, E> { Ok(Number::from_f64(v).map_or(Value::Null, Value::Number)) }
            fn visit_str<E>(self, v: &str) -> Result<Value, E> { Ok(Value::String(v.to_owned())) }
            fn visit_string<E>(self, v: String) -> Result<Value, E> { Ok(Value::String(v)) }
            fn visit_unit<E>(self) -> Result<Value, E> { Ok(Value::Null) }
            fn visit_none<E>(self) -> Result<Value, E> { Ok(Value::Null) }
            fn visit_some<D: de::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> { ExactSeed.deserialize(d) }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> { let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0)); while let Some(item) = seq.next_element_seed(ExactSeed)? { items.push(item); } Ok(Value::Array(items)) }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> { let mut object = Map::new(); match map.next_key_seed(KeySeed)? { None => return Ok(Value::Object(object)), Some(Key::NumberToken) => { let lexeme: String = map.next_value()?; return lexeme.parse::<Number>().map(Value::Number).map_err(de::Error::custom); } Some(Key::Literal(key)) => { let value = map.next_value_seed(ExactSeed)?; object.insert(key, value); } } while let Some(key) = map.next_key_seed(LiteralKeySeed)? { let value = map.next_value_seed(ExactSeed)?; object.insert(key, value); } Ok(Value::Object(object)) }
        }
        enum Key { Literal(String), NumberToken }
        struct KeySeed;
        impl<'de> DeserializeSeed<'de> for KeySeed { type Value = Key; fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Key, D::Error> { d.deserialize_newtype_struct("busbar::sdk::json::Key", KeyVisitor) } }
        struct KeyVisitor;
        impl<'de> Visitor<'de> for KeyVisitor { type Value = Key; fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("an object key") } fn visit_newtype_struct<D: de::Deserializer<'de>>(self, d: D) -> Result<Key, D::Error> { LiteralKeySeed.deserialize(d).map(Key::Literal) } fn visit_str<E: de::Error>(self, v: &str) -> Result<Key, E> { Ok(if v == NUMBER_TOKEN { Key::NumberToken } else { Key::Literal(v.to_owned()) }) } }
        struct LiteralKeySeed;
        impl<'de> DeserializeSeed<'de> for LiteralKeySeed { type Value = String; fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<String, D::Error> { <String as de::Deserialize>::deserialize(d) } }
    }
}

/// Read the same exact-number, last-key-wins tree with an additional caller depth bound.
/// The facade's global depth ceiling remains in force.
pub fn parse_value_bounded(bytes: &[u8], max_depth: usize) -> Result<Value, Error> {
    let limit = max_depth.min(MAX_JSON_DEPTH);
    if exceeds_max_depth(bytes, limit) {
        // When both limits are exceeded, report the caller's limit as before.
        let reported_limit = if max_depth > limit && exceeds_max_depth(bytes, max_depth) {
            max_depth
        } else {
            limit
        };
        return Err(Error::refused(format_args!(
            "JSON nesting exceeds {reported_limit}"
        )));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::refused("invalid UTF-8 in JSON"))?;
    Ok(exact_value::parse(text)?)
}
