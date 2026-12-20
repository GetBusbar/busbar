// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE JSON SEAM (DEP-3, ARC-6): sonic-rs behind one facade.
//!
//! The dynamic tree is [`Value`] (`sonic_rs::Value`, re-exported; there is no general tree of our own). The one
//! exception is a custody tree, not a general one: `busbar_contract::secure::SecureJson` holds an operator's or a
//! plugin's settings bag with all its text in one wiping buffer (a sonic tree keeps a padded copy of its input and
//! a bump arena no one can wipe). It reads through this facade's [`from_slice_borrowed_native`] and writes only
//! into custody; it is not a second codec (no `Serialize`/`Deserialize`, no conversion to a sonic tree).
//! The exact tree retains number lexemes. Typed fields and binary64 readers convert them to the
//! requested numeric representation.
//!
//! - [`parse`] / [`parse_str`]: one document into `T`, bounded by [`MAX_JSON_DEPTH`];
//! - [`parse_value`]: the tree, the last of duplicate object keys kept (as serde's maps keep it);
//! - [`parse_typed`]: the tree as a typed field reads it (`u64`, else `i64`, else finite `f64`);
//! - [`from_value`]: a tree into `T`, through its text;
//! - [`to_vec`] / [`to_string`]: sonic's writer, raw numbers verbatim ([`to_vec_pretty`],
//!   [`to_string_pretty`] indented, [`to_writer`] streamed into any `io::Write`);
//! - [`to_value`]: the tree of a serializable value; [`number_text`]: a number's lexeme.
//!
//! A built or edited object keeps its members in key order (the workspace turns on sonic's
//! `sort_keys`), so it is written in the same order whatever order it was built in. That covers
//! [`json!`], [`Map`], [`to_value`] and the trees of [`parse_value`] and [`parse_typed`] (their
//! duplicate-key pass edits every object); a `Value` read by [`parse`] keeps the document's order
//! until it is edited.
//!
//! [`parse_foreign`] is the one door through which a **third-party** type (one whose
//! `Deserialize` we do not own) is filled: it reads numbers in binary64, so such a type sees
//! `u64`/`i64`/`f64` and never sonic's exact-number token map. `Body` (feature `axum`) is built on it
//! and on [`to_vec`]: axum answers without our source naming another JSON library. `SchemaCheck`
//! (feature `json-schema`) is in-house over [`parse_typed`]: a closed subset of JSON Schema.
//!
//! [`Error`] reports an input-free reason and the parser position, with one exception: an unknown
//! key (a typed read's `deny_unknown_fields`) is named, with its document path, escaped and bounded
//! (``limits.hook_content_max_bytes: unknown field `hook_content_max_bytes`, expected ...``),
//! as the YAML reader names it (RULING NO-SERDE-JSON-LEFTOVERS (b)).
//!

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::fmt;

use serde::Serialize;
use serde::de::{Deserialize, DeserializeOwned};

pub use crate::count::json_span::MAX_JSON_DEPTH;

pub use sonic_rs::error::Category;
pub use sonic_rs::{
    Array, JsonContainerTrait, JsonNumberTrait, JsonType, JsonValueMutTrait, JsonValueTrait,
    LazyValue, Number, Object as Map, OwnedLazyValue, RawNumber, Value, ValueRef, json,
};

/// A reader over one document, for a caller that drives its own `Visitor` or `DeserializeSeed`
/// (`Deserializer::from_str` / `from_slice`, then `end()` to refuse trailing bytes). Built so, it
/// reads numbers in binary64; `.use_rawnumber()` hands `deserialize_any` the exact-number token
/// instead, as [`parse`] does. It applies no depth guard: check [`exceeds_max_depth`] first when
/// the input is untrusted.
///
/// [`exceeds_max_depth`]: exceeds_max_depth
pub use sonic_rs::Deserializer;

/// The borrowed reader, for text that must not be copied out of its owner's custody (secret
/// JSON, DES-SECURE-JSON-DECODE): [`from_slice_borrowed`] reads one document into `T`, every string
/// and key borrowed from the input or from a caller-owned decode arena at least as long as the
/// input, numbers handed as [`NUMBER_TOKEN`] maps (tell one with [`is_number_token`]) and raw tokens
/// as [`BorrowedRaw`]. A refusal is a [`BorrowedError`]: a fixed reason and a position, never input.
/// It applies no depth guard: check [`exceeds_max_depth`] first.
pub use sonic_rs::{
    BorrowedError, BorrowedRaw, NUMBER_TOKEN, from_slice_borrowed, from_slice_borrowed_native,
    is_number_token,
};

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

/// An input-free JSON diagnostic with the original error category and position. The one reason
/// that quotes input is an unknown key's, escaped and bounded.
pub struct Error {
    native: sonic_rs::Error,
    facade_reason: bool,
    /// The refusal of an unknown key, naming it and its path (escaped, bounded).
    named_key: Option<String>,
}

impl Error {
    /// Only facade-owned wording and numeric limits may enter here.
    fn refused(message: impl fmt::Display) -> Self {
        Self {
            native: <sonic_rs::Error as serde::de::Error>::custom(message),
            facade_reason: true,
            named_key: None,
        }
    }

    /// What kind of refusal this is (syntax, end of input, type, I/O).
    pub fn classify(&self) -> Category {
        self.native.classify()
    }

    /// The 1-based line of the refusal, or 0 when it has no position.
    pub fn line(&self) -> usize {
        self.native.line()
    }

    /// The 1-based column of the refusal, or 0 when it has no position.
    pub fn column(&self) -> usize {
        self.native.column()
    }

    /// The byte offset of the refusal in the input.
    pub fn offset(&self) -> usize {
        self.native.offset()
    }

    /// Whether the input ended before the document did.
    pub fn is_eof(&self) -> bool {
        self.native.is_eof()
    }

    /// The input-free reason without the position suffix printed by [`Display`](fmt::Display).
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
            Category::NotFound => "JSON member not found".into(),
            Category::TypeUnmatched => {
                const FORMAT: &str = "error while formatting JSON value";
                if self.line() == 0 && self.native.to_string() == FORMAT {
                    FORMAT.into()
                } else {
                    "JSON value does not match the expected type".into()
                }
            }
            Category::Syntax => {
                // Only fixed parser reasons may pass. A serializer can put a value
                // in the wording of a Syntax error for an unsupported map key.
                let text = self.native.to_string();
                let reason = text
                    .split_once(" at line ")
                    .map_or(text.as_str(), |(reason, _)| reason);
                match reason {
                    "Expected this character to be a ':' while parsing"
                    | "Expected this character to be either a ',' or a ']' while parsing"
                    | "Expected this character to be either a ',' or a '}' while parsing"
                    | "Invalid literal (`true`, `false`, or a `null`) while parsing"
                    | "Invalid JSON value"
                    | "Expected this character to be '{'"
                    | "Expected this character to be '['"
                    | "Invalid escape chars"
                    | "Invalid number"
                    | "Number is bigger than the maximum value of its type"
                    | "Invalid unicode code point"
                    | "Invalid UTF-8 characters in json"
                    | "Control character found while parsing a string"
                    | "Expected this character to be '\"' or '}'"
                    | "JSON has a comma after the last value in an array or object"
                    | "JSON has non-whitespace trailing characters after the value"
                    | "Encountered nesting of JSON maps and arrays more than 128 layers deep"
                    | "Invalid surrogate Unicode code point"
                    | "Float number must be finite, not be Infinity or NaN"
                    | "Expect a numeric key in Value"
                    | "Expect a quote" => reason.into(),
                    _ => "invalid JSON syntax".into(),
                }
            }
            _ => "JSON processing failed".into(),
        }
    }
}

impl From<sonic_rs::Error> for Error {
    fn from(native: sonic_rs::Error) -> Self {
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

/// What a path-tracked reread of the document refused.
type Tracked = serde_path_to_error::Error<sonic_rs::Error>;

/// `native` as the facade reports it. An unknown key's refusal is retold naming the key and its
/// document path: `reread` reads the same document again with the path tracked, only on this cold
/// path, so a read that succeeds pays nothing. Any other refusal keeps its input-free reason.
#[cold]
fn with_named_key<T>(
    native: sonic_rs::Error,
    reread: impl FnOnce() -> Result<T, Tracked>,
) -> Error {
    if native.classify() != Category::TypeUnmatched
        || !native.to_string().starts_with(UNKNOWN_FIELD)
    {
        return Error::from(native);
    }
    let tracked = reread().err();
    let named = tracked
        .as_ref()
        .and_then(|tracked| {
            let path: Vec<&serde_path_to_error::Segment> = tracked.path().iter().collect();
            named_key(&tracked.inner().to_string(), &path)
        })
        // The reread did not refuse the key (it should): name it without its path.
        .or_else(|| named_key(&native.to_string(), &[]));
    Error {
        native,
        facade_reason: false,
        named_key: named,
    }
}

/// ``<path>: unknown field `<key>`<expected>`` from serde's refusal `text` (its position suffix and
/// sonic's input excerpt after it are dropped) and the tracked `path`. `None` when `text` is not
/// that refusal.
fn named_key(text: &str, path: &[&serde_path_to_error::Segment]) -> Option<String> {
    use serde_path_to_error::Segment;
    let body = text.strip_prefix(UNKNOWN_FIELD)?;
    // The tracker read the key when the type refused it, so it is the path's last step; serde's
    // text quotes it verbatim (a key may hold a backtick, so the text alone cannot delimit it).
    let tracked_key = match path.split_last() {
        Some((Segment::Map { key }, parents)) => body
            .strip_prefix(key.as_str())
            .and_then(|after| after.strip_prefix('`'))
            .map(|after| (key.as_str(), parents, after)),
        _ => None,
    };
    let (key, parents, after) = match tracked_key {
        Some(found) => found,
        None => {
            // A key the tracker did not reach (read from a buffer): it ends where serde's
            // own wording resumes.
            let end = ["`, expected ", "`, there are no fields"]
                .iter()
                .filter_map(|marker| body.find(marker))
                .min()?;
            (&body[..end], path, &body[end + 1..])
        }
    };
    let rest = after
        .split_once(" at line ")
        .map_or(after, |(rest, _)| rest);
    let expected = if (rest.starts_with(", expected ") || rest == ", there are no fields")
        && rest.len() <= EXPECTED_MAX
        && rest.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
    {
        rest
    } else {
        ""
    };
    let key = escaped_key(key);
    let mut shown = String::new();
    for segment in parents {
        match segment {
            Segment::Seq { index } => {
                shown.push('[');
                shown.push_str(&index.to_string());
                shown.push(']');
            }
            Segment::Map { key } => push_step(&mut shown, &escaped_key(key)),
            Segment::Enum { variant } => push_step(&mut shown, &escaped_key(variant)),
            Segment::Unknown => push_step(&mut shown, "?"),
        }
    }
    push_step(&mut shown, &key);
    // Escaped text is ASCII, so any byte offset is a character boundary.
    if shown.len() > NAMED_PATH_MAX {
        let keep = NAMED_PATH_MAX - "...".len();
        shown = format!("...{}", &shown[shown.len() - keep..]);
    }
    Some(format!("{shown}: {UNKNOWN_FIELD}{key}`{expected}"))
}

/// Append one named step to a path, `.`-separated.
fn push_step(path: &mut String, step: &str) {
    if !path.is_empty() {
        path.push('.');
    }
    path.push_str(step);
}

/// A caller-typed key as a refusal prints it: printable ASCII as written, a backtick as `\u{60}`,
/// everything else (controls, quotes, backslash, any non-ASCII) as Rust's `escape_default` spells
/// it; at most [`NAMED_KEY_MAX`] bytes, a longer key cut there and marked `...`.
fn escaped_key(key: &str) -> String {
    let mut out = String::new();
    for c in key.chars() {
        let piece: String = if c == '`' {
            "\\u{60}".to_owned()
        } else {
            c.escape_default().collect()
        };
        if out.len() + piece.len() > NAMED_KEY_MAX {
            out.push_str("...");
            break;
        }
        out.push_str(&piece);
    }
    out
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())?;
        if self.line() != 0 {
            write!(f, " at line {} column {}", self.line(), self.column())?;
        }
        Ok(())
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for Error {}

impl serde::de::Error for Error {
    fn custom<T: fmt::Display>(message: T) -> Self {
        Self::from(<sonic_rs::Error as serde::de::Error>::custom(message))
    }
}

impl serde::ser::Error for Error {
    fn custom<T: fmt::Display>(message: T) -> Self {
        Self::from(<sonic_rs::Error as serde::ser::Error>::custom(message))
    }
}

/// The refusal of a document nested deeper than [`MAX_JSON_DEPTH`], checked before any parser
/// recurses into it.
fn too_deep(bytes: &[u8]) -> Result<(), Error> {
    if exceeds_max_depth(bytes, MAX_JSON_DEPTH) {
        return Err(Error::refused(format_args!(
            "JSON nesting exceeds {MAX_JSON_DEPTH}"
        )));
    }
    Ok(())
}

/// Read one JSON document into `T`, numbers kept as their lexemes (a `T` that holds a [`Value`]
/// or a [`RawNumber`] keeps them exactly).
///
/// # Errors
/// Invalid JSON, trailing bytes, nesting beyond [`MAX_JSON_DEPTH`], or a document `T` refuses.
pub fn parse<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> Result<T, Error> {
    too_deep(bytes)?;
    match std::str::from_utf8(bytes) {
        Ok(text) => sonic_rs::from_str(text).map_err(|native| exact_refusal::<T>(native, text)),
        Err(_) => {
            // Preserve native diagnostics for existing failures. A byte visitor can
            // accept invalid UTF-8, so obtain the document error independently then.
            let _: T = sonic_rs::from_slice(bytes)?;
            let _: serde::de::IgnoredAny = sonic_rs::from_slice(bytes)?;
            Err(Error::refused("invalid UTF-8 in JSON"))
        }
    }
}

/// [`parse`] for text.
///
/// # Errors
/// As [`parse`].
pub fn parse_str<'de, T: Deserialize<'de>>(text: &'de str) -> Result<T, Error> {
    too_deep(text.as_bytes())?;
    sonic_rs::from_str(text).map_err(|native| exact_refusal::<T>(native, text))
}

/// The refusal of [`parse`] / [`parse_str`] reading `text` into `T`; the reread that names an
/// unknown key's path reads as sonic's `from_str` does (numbers kept as lexemes).
#[cold]
fn exact_refusal<'de, T: Deserialize<'de>>(native: sonic_rs::Error, text: &'de str) -> Error {
    with_named_key(native, || {
        serde_path_to_error::deserialize::<_, T>(
            &mut sonic_rs::Deserializer::from_str(text).use_rawnumber(),
        )
    })
}

/// Read one JSON document into the tree. Numbers keep their lexemes. Objects keep the last
/// value for each duplicate key and serialize their members in key order.
///
/// # Errors
/// As [`parse`].
pub fn parse_value(bytes: &[u8]) -> Result<Value, Error> {
    parse_value_bounded(bytes, MAX_JSON_DEPTH)
}

/// Drop every object member that a later member of the same name overrides.
fn keep_last(value: &mut Value) {
    if let Some(items) = value.as_array_mut() {
        items.iter_mut().for_each(keep_last);
        return;
    }
    let Some(members) = value.as_object_mut() else {
        return;
    };
    // Making a sonic object mutable inserts its pairs into a map in source order.
    // The map already holds the last value for each key. Normalize its children too.
    members.iter_mut().for_each(|(_, member)| keep_last(member));
}

/// Read one JSON document into the tree as a typed field reads it: each number is a `u64`, else an
/// `i64`, else a finite `f64` (so `-0` is `-0.0` and `1.0` is a float), the last of duplicate keys
/// kept as in [`parse_value`].
///
/// # Errors
/// As [`parse`], and a number no typed field can hold (beyond `f64`, such as `1e400`), which is
/// refused rather than rounded.
pub fn parse_typed(bytes: &[u8]) -> Result<Value, Error> {
    let value = parse(bytes)?;
    binary64(&value)
}

/// Read the original members before mutation would collapse duplicate keys.
fn binary64(value: &Value) -> Result<Value, Error> {
    if let Some(number) = value.as_raw_number() {
        return typed_number(number.as_str());
    }
    if let Some(items) = value.as_array() {
        let mut typed = Array::with_capacity(items.len());
        for item in items.iter() {
            typed.push(binary64(item)?);
        }
        return Ok(typed.into());
    }
    if let Some(members) = value.as_object() {
        let mut typed = Map::new();
        for (key, member) in members.iter() {
            typed.insert(key, binary64(member)?);
        }
        return Ok(typed.into());
    }
    Ok(value.clone())
}

/// A JSON number lexeme as a typed field reads it.
fn typed_number(lexeme: &str) -> Result<Value, Error> {
    if let Ok(unsigned) = lexeme.parse::<u64>() {
        return Ok(Value::from(unsigned));
    }
    // `-0` is no integer to a typed reader: it reads as the float `-0.0`.
    if lexeme != "-0"
        && let Ok(signed) = lexeme.parse::<i64>()
    {
        return Ok(Value::from(signed));
    }
    // A finite float only: `Value::try_from` refuses infinity, so `1e400` is never rounded.
    lexeme
        .parse::<f64>()
        .ok()
        .and_then(|float| Value::try_from(float).ok())
        .ok_or_else(|| Error::refused("JSON number out of range"))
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
/// The facade's other readers hand `deserialize_any` a number as sonic's exact-number token map,
/// which only our types (and sonic's) understand; a type we do not own would see a map where it
/// wants a number. Through this door it sees `u64`, `i64` or `f64`. The caller names no JSON
/// library: `T` is inferred from the third-party API the document is handed to.
///
/// # Errors
/// Invalid JSON or UTF-8, trailing bytes, nesting beyond [`MAX_JSON_DEPTH`], a document larger than
/// sonic reads (4 GiB), or a document `T` refuses.
pub fn parse_foreign<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    if u32::try_from(bytes.len()).is_err() {
        return Err(Error::refused("JSON documents above 4 GiB are not read"));
    }
    too_deep(bytes)?;
    // Every byte is checked here: sonic checks UTF-8 only in the strings it decodes, and a
    // skipped member is not decoded.
    let text = std::str::from_utf8(bytes).map_err(|_| Error::refused("invalid UTF-8 in JSON"))?;
    // No `use_rawnumber`: numbers reach `T` in binary64.
    let mut reader = sonic_rs::Deserializer::from_str(text);
    let value = T::deserialize(&mut reader).map_err(|native| {
        with_named_key(native, || {
            serde_path_to_error::deserialize::<_, T>(&mut sonic_rs::Deserializer::from_str(text))
        })
    })?;
    reader.end()?;
    Ok(value)
}

/// Write `value` as JSON (raw numbers verbatim, non-finite floats as `null`).
///
/// # Errors
/// A value sonic cannot write, such as a map with a compound key.
pub fn to_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, Error> {
    Ok(sonic_rs::to_vec(value)?)
}

/// [`to_vec`] as text.
///
/// # Errors
/// As [`to_vec`].
pub fn to_string<T: Serialize + ?Sized>(value: &T) -> Result<String, Error> {
    Ok(sonic_rs::to_string(value)?)
}

/// [`to_vec`], indented two spaces per level (serde's pretty layout).
///
/// # Errors
/// As [`to_vec`].
pub fn to_vec_pretty<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, Error> {
    Ok(sonic_rs::to_vec_pretty(value)?)
}

/// [`to_vec_pretty`] as text.
///
/// # Errors
/// As [`to_vec`].
pub fn to_string_pretty<T: Serialize + ?Sized>(value: &T) -> Result<String, Error> {
    Ok(sonic_rs::to_string_pretty(value)?)
}

/// [`to_vec`] into any writer without serializer-owned heap staging of strings.
///
/// The sink is not flushed. It may hold a prefix on failure; discard incomplete owned output or
/// defer external publication until this returns successfully. A bounded sink controls its own
/// output growth, not allocations in the input's `Serialize` implementation: native [`Value`]
/// objects still allocate sorting references under `sort_keys`. Borrowed strings, as used by the
/// JSON-RPC envelope writer, are emitted directly without those tree allocations.
///
/// # Errors
/// As [`to_vec`], and `writer`'s own I/O refusal.
pub fn to_writer<W: std::io::Write, T: Serialize + ?Sized>(
    writer: W,
    value: &T,
) -> Result<(), Error> {
    Ok(sonic_rs::to_writer_io(writer, value)?)
}

/// Build the tree of a serializable value (a number keeps its lexeme when `value` holds one).
///
/// # Errors
/// A value sonic cannot write, such as a map with a compound key.
pub fn to_value<T: Serialize + ?Sized>(value: &T) -> Result<Value, Error> {
    match sonic_rs::to_value(value) {
        Ok(tree) => Ok(tree),
        // sonic's tree serializer holds only i64/u64/f64 numbers, so an i128/u128 outside them
        // (a full-range count) is refused there; the text writer spells it exactly and the parsed
        // tree keeps that lexeme. Any other refusal is refused again by the writer.
        Err(_) => parse_value(&to_vec(value)?),
    }
}

/// A number's text: a read number's lexeme exactly as the document spelled it, a built one as
/// sonic writes it; `None` for a value that is not a number.
pub fn number_text(value: &Value) -> Option<String> {
    if let Some(raw) = value.as_raw_number() {
        return Some(raw.as_str().to_owned());
    }
    value.as_number().map(|number| number.to_string())
}

/// The member a JSON Pointer (RFC 6901) names: `""` is the whole tree, every other pointer starts
/// with `/`; `~1` reads `/` and `~0` reads `~`; an array step is a decimal index without a sign or a
/// leading zero. `None` for a malformed pointer or a step that names nothing.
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

/// String-body bytes [`past_string_body`] looks at one by one before it searches.
const SHORT_STRING: usize = 16;

/// One past the closing quote of the JSON string whose body starts at `body` (just after its
/// opening quote), or `None` when the input ends first. A backslash skips the byte after it.
/// The first [`SHORT_STRING`] bytes are looked at one by one (most keys and short values end
/// there, where a `memchr2` call costs more than it saves); past them `memchr2` finds the next
/// quote or backslash, so a long string body is not walked a byte at a time.
#[must_use]
pub fn past_string_body(bytes: &[u8], body: usize) -> Option<usize> {
    let mut i = body;
    let short_end = body.saturating_add(SHORT_STRING);
    while i < short_end {
        match bytes.get(i)? {
            b'"' => return Some(i + 1),
            b'\\' => i += 2,
            _ => i += 1,
        }
    }
    loop {
        i += memchr::memchr2(b'"', b'\\', bytes.get(i..)?)?;
        if bytes.get(i) == Some(&b'"') {
            return Some(i + 1);
        }
        i += 2;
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
    let mut value = sonic_rs::from_slice(bytes)?;
    keep_last(&mut value);
    Ok(value)
}
