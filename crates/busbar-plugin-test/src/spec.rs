// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CROSS-DIALECT TABLE READERS (DESIGN-REFINE §24.3, card XD-1): the pinned-document readers and
//! the readers of a plane's translation table. OUR OWN TEST, never called conformance: a third-party
//! suite judges one side of one dialect; this table holds both sides of every translated pair.
//!
//! A plane keeps, beside the vendor documents it already pins (`<plane>-plugin/tests/vendor_spec/`),
//! the directory `vendor_spec/xdialect/` holding four things. The engine's runner
//! (`dist/default/tests/e2e_support/xdialect.rs`) reads them from the plane checkout the engine is
//! pinned to; nothing is copied.
//!
//! ## `cells.tsv`: one row per cell, no wildcards
//!
//! Tab-separated; blank lines and lines starting with `#` are skipped; the first other line is the
//! header, exactly `caller upstream op mode case expect refusal audit`:
//!
//! - `caller`, `upstream`: dialect names, as the plane declares them;
//! - `op`: the operation (`chat`, `embeddings`, ...); it is the case's `op`;
//! - `mode`: `whole` or `stream`;
//! - `case`: the case file's id (`cases/<case>.json`);
//! - `expect`: `served` or `refused`;
//! - `refusal`: for a refused row `<status> <the caller dialect's error kind> <the documented words>`
//!   (space-separated: the status, one word, then the words to the end of the column); `-` for a
//!   served row;
//! - `audit`: the audit action a refused row writes, where the plane documents one; else `-`.
//!
//! ## `shapes.tsv`: where each message is defined
//!
//! Header exactly `dialect op kind document sha256 reader pointer`. `kind` is `request` (what a
//! caller sends; for a session, a client event), `answer` (a whole answer), `event` (one stream or
//! session event the server sends) or `error` (an error answer). `document` is a path relative to
//! `vendor_spec/` (no `..`, never absolute), `sha256` its digest in lower-case hex: every document is
//! verified before any shape is read from it. `reader` is one of:
//!
//! - `schema`: a JSON Schema document (the pointer enters it: `#/definitions/X`, `#/$defs/X`, or
//!   empty for the whole document) or an OpenAPI document (the pointer names a schema in it:
//!   `#/components/schemas/X`, or under `#/paths/...`). OpenAPI 3.0 is read under JSON Schema draft 4
//!   with its `nullable` keyword spelled as a `null` type; 3.1 under 2020-12. Offline: a `$ref` that
//!   leaves the document is refused when the shape is compiled.
//! - `members`: a prose document's field tables and lists. The pointer is the heading of the
//!   section that documents the message (`Start message`), then any number of `; <path>=<heading>`
//!   (the members under `<path>` are those of another section) or `; <path>=*` (the document leaves
//!   the members under `<path>` to the sender). A member is a name in backticks opening a table row
//!   (`` | `start.streamSid` | ``) or a list item (`` * `model` ``); a dotted name is a path.
//!
//! Several rows for one `(dialect, op, kind)` mean any of them (an event is valid when it is an
//! instance of one of them).
//!
//! ## `cases/<id>.json`: one semantic request, spelled once per dialect
//!
//! ```json
//! { "id": "<id>", "op": "<op>",
//!   "caller":   { "<dialect>": { "transport": "http|sigv4|ws|grpc", "whole": {...}, "stream": {...} } },
//!   "upstream": { "<dialect>": { "transport": "http|ws",             "whole": {...}, "stream": {...} } },
//!   "facts":   [ { "id": "prompt", "on": "request|answer", "at": { "<dialect>": "<pointer>" },
//!                  "value": { "<dialect>": <value> } } ],
//!   "set":     { "<upstream dialect>": [ { "at": "<pointer>", "value": <value>, "why": "<words>" } ] },
//!   "dropped": [ { "fact": "<id>", "caller": "<dialect>", "upstream": "<dialect>",
//!                  "doc": "<path in the plane repository>", "says": "<words of one line of it>",
//!                  "audit": "<the audit action the unit's record carries>" } ],
//!   "units":   { "<class>": <count> },
//!   "units_by_upstream": { "<upstream dialect>": { "<class counted in upstream wire bytes>": <count> } } }
//! ```
//!
//! The caller and upstream spellings are read by the runner (their members are documented there).
//! A fact's pointer is into an ENVELOPE: a request is `{"route": {<path parameters>}, "query":
//! {<query parameters>}, "body": <JSON body>}` (a session's `"frames": [...]` in place of `body`),
//! an answer `{"body": <JSON body>}` (a session's `{"frames": [...]}`). The pointer `@route` says the
//! fact is carried by the route itself (`:streamGenerateContent` is the stream fact on Gemini). A
//! fact with no `value` for a dialect has the same value on both sides.
//!
//! ## `deploy.yaml`
//!
//! The plane's config fragment with one member per upstream dialect (read by the runner).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};

use busbar_contract::json::{
    self, json, JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _, Map,
    SchemaCheck, Value,
};

/// Why a document, a table or a case was refused. It names the file and what is wrong with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecError(String);

impl SpecError {
    fn new(why: impl Into<String>) -> Self {
        Self(why.into())
    }

    /// The reason, as text.
    #[must_use]
    pub fn why(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SpecError {}

// ---------------------------------------------------------------------------------------------
// Pinned documents
// ---------------------------------------------------------------------------------------------

/// `bytes` is the document `name` pins: its SHA-256 is `sha256` (64 lower-case hex digits).
///
/// # Errors
/// A digest that is not 64 lower-case hex digits, or bytes whose digest is another.
pub fn verify_digest(name: &str, bytes: &[u8], sha256: &str) -> Result<(), SpecError> {
    if sha256.len() != 64
        || !sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(SpecError::new(format!(
            "{name}: `{sha256}` is not a SHA-256 in lower-case hex"
        )));
    }
    let got = busbar_contract::sha256_hex(bytes);
    if got == sha256 {
        Ok(())
    } else {
        Err(SpecError::new(format!(
            "{name} is not the pinned document: its SHA-256 is {got}, the table pins {sha256}"
        )))
    }
}

/// The bytes of the document at `path`, once its digest is verified.
///
/// # Errors
/// An unreadable file, or one whose digest is not `sha256`.
pub fn pinned(path: &Path, sha256: &str) -> Result<Vec<u8>, SpecError> {
    let bytes = std::fs::read(path)
        .map_err(|error| SpecError::new(format!("{}: {error}", path.display())))?;
    verify_digest(&path.display().to_string(), &bytes, sha256)?;
    Ok(bytes)
}

/// A document's tree: YAML when its name ends in `.yaml` or `.yml`, else JSON.
///
/// # Errors
/// A document that does not parse.
pub fn tree(name: &str, bytes: &[u8]) -> Result<Value, SpecError> {
    if name.ends_with(".yaml") || name.ends_with(".yml") {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| SpecError::new(format!("{name} is not UTF-8")))?;
        busbar_contract::yaml::from_str::<Value>(text)
            .map_err(|error| SpecError::new(format!("{name} is not YAML: {error}")))
    } else {
        json::parse_value(bytes)
            .map_err(|error| SpecError::new(format!("{name} is not JSON: {error}")))
    }
}

/// A document as text.
///
/// # Errors
/// A document that is not UTF-8.
pub fn text<'b>(name: &str, bytes: &'b [u8]) -> Result<&'b str, SpecError> {
    std::str::from_utf8(bytes).map_err(|_| SpecError::new(format!("{name} is not UTF-8")))
}

/// The 1-based number of the first line of `document` that holds `words`.
///
/// # Errors
/// Empty words, or a document with no such line.
pub fn named_line(name: &str, document: &str, words: &str) -> Result<usize, SpecError> {
    let words = words.trim();
    if words.is_empty() {
        return Err(SpecError::new(format!(
            "{name}: a named line names no words"
        )));
    }
    document
        .lines()
        .position(|line| line.contains(words))
        .map(|at| at + 1)
        .ok_or_else(|| SpecError::new(format!("{name} has no line that says `{words}`")))
}

// ---------------------------------------------------------------------------------------------
// The `schema` reader
// ---------------------------------------------------------------------------------------------

const DRAFT_4: &str = "http://json-schema.org/draft-04/schema#";
const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

/// One schema of a pinned JSON Schema or OpenAPI document, compiled.
#[derive(Debug)]
pub struct SchemaShape {
    label: String,
    check: SchemaCheck,
}

impl SchemaShape {
    /// `document#pointer`.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// `Ok` when `instance` is an instance of the schema; else the first reason it is not.
    ///
    /// # Errors
    /// The validator's first refusal, after the instance path.
    pub fn check(&self, instance: &Value) -> Result<(), String> {
        let bytes = json::to_vec(instance).map_err(|error| error.to_string())?;
        self.check.validate(&bytes)
    }
}

/// The pointer as a fragment (`#/a/b`): `#/a/b` and `/a/b` name the same member; empty is the root.
fn fragment(pointer: &str) -> Result<String, SpecError> {
    let bare = pointer.strip_prefix('#').unwrap_or(pointer);
    if bare.is_empty() || bare.starts_with('/') {
        Ok(format!("#{bare}"))
    } else {
        Err(SpecError::new(format!(
            "`{pointer}` is not a JSON Pointer (`#/...` or `/...`)"
        )))
    }
}

/// A pointer fragment as a URI reference's fragment (RFC 6901 §6): every byte outside RFC 3986's
/// `pchar` and `/` percent-encoded (`{model}` in an OpenAPI path is `%7Bmodel%7D`).
fn uri_fragment(at: &str) -> String {
    let mut out = String::with_capacity(at.len());
    for byte in at.bytes() {
        if byte.is_ascii_alphanumeric() || b"#-._~/!$&'()*+,;=:@".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Read the schema `pointer` names in the document `name`.
///
/// # Errors
/// A document that does not parse, a pointer that names nothing (or nothing that is a schema), an
/// OpenAPI document read at its root, or a schema the validator does not compile (a `$ref` that
/// leaves the document among them).
pub fn schema(name: &str, bytes: &[u8], pointer: &str) -> Result<SchemaShape, SpecError> {
    let document = tree(name, bytes)?;
    let at = fragment(pointer)?;
    let target = json::pointer(&document, &at[1..])
        .ok_or_else(|| SpecError::new(format!("{name}: the pointer `{pointer}` names nothing")))?;
    if !(target.is_object() || target.as_bool().is_some()) {
        return Err(SpecError::new(format!(
            "{name}: `{pointer}` names a member that is not a schema"
        )));
    }
    let mut root = document.clone();
    let draft = match document["openapi"].as_str() {
        Some(version) if at == "#" => {
            return Err(SpecError::new(format!(
                "{name} is OpenAPI {version}: name the schema in it, not its root"
            )))
        }
        Some(version) if version.starts_with("3.0") => {
            nullable_as_type(&mut root);
            Some(DRAFT_4)
        }
        Some(_) => Some(DRAFT_2020_12),
        None => None,
    };
    if at != "#" || draft.is_some() {
        let object = root.as_object_mut().ok_or_else(|| {
            SpecError::new(format!(
                "{name}: a document entered at a pointer is an object"
            ))
        })?;
        if let Some(draft) = draft {
            object.insert("$schema", Value::from(draft));
        }
        if at != "#" {
            object.insert("$ref", Value::from(uri_fragment(&at).as_str()));
        }
    }
    let compiled = json::to_vec(&root).map_err(|error| SpecError::new(error.to_string()))?;
    let check = SchemaCheck::new(&compiled).map_err(|error| {
        SpecError::new(format!(
            "{name}#{}: not a schema the validator compiles: {error}",
            &at[1..]
        ))
    })?;
    Ok(SchemaShape {
        label: format!("{name}{at}"),
        check,
    })
}

/// OpenAPI 3.0's `nullable: true`, said in JSON Schema: a `null` type beside the stated one (and
/// `null` among an `enum`'s values), or, with no type stated, `anyOf` null or the schema.
fn nullable_as_type(value: &mut Value) {
    if let Some(items) = value.as_array_mut() {
        for item in items.as_mut_slice() {
            nullable_as_type(item);
        }
        return;
    }
    let wrapped = {
        let Some(object) = value.as_object_mut() else {
            return;
        };
        for (_, member) in object.iter_mut() {
            nullable_as_type(member);
        }
        if object.get(&"nullable").and_then(|n| n.as_bool()) != Some(true) {
            return;
        }
        object.remove(&"nullable");
        match object
            .get(&"type")
            .and_then(|t| t.as_str())
            .map(str::to_owned)
        {
            Some(kind) => {
                object.insert(
                    "type",
                    Value::from(vec![Value::from(kind.as_str()), Value::from("null")]),
                );
                if let Some(values) = object.get_mut(&"enum").and_then(|e| e.as_array_mut()) {
                    if !values.iter().any(|v| v.is_null()) {
                        values.push(Value::new_null());
                    }
                }
                None
            }
            None => Some(std::mem::replace(object, Map::new())),
        }
    };
    if let Some(rest) = wrapped {
        *value = json!({ "anyOf": [ { "type": "null" }, Value::from(rest) ] });
    }
}

// ---------------------------------------------------------------------------------------------
// The `members` reader
// ---------------------------------------------------------------------------------------------

/// A message a prose document defines: the members of its section, and the sections (or the
/// sender's own members) that some of its members' members are.
#[derive(Debug, Clone)]
pub struct MembersShape {
    label: String,
    root: String,
    sections: BTreeMap<String, BTreeSet<String>>,
    /// Instance path (dotted, arrays transparent) -> the heading defining its members, or `*`.
    links: BTreeMap<String, String>,
}

/// A heading line's level and text (`{% ... %}` attributes and closing `#`s dropped).
fn heading(line: &str) -> Option<(usize, &str)> {
    let level = line.bytes().take_while(|b| *b == b'#').count();
    if level == 0 || level > 6 {
        return None;
    }
    let rest = line[level..].strip_prefix(' ')?;
    let rest = rest.split_once("{%").map_or(rest, |(before, _)| before);
    Some((level, rest.trim().trim_end_matches('#').trim_end()))
}

/// The member a line documents: a name in backticks opening a table row or a list item.
fn member_of(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let rest = if let Some(row) = trimmed.strip_prefix('|') {
        row.trim_start()
    } else if let Some(item) = trimmed
        .strip_prefix("* ")
        .or_else(|| trimmed.strip_prefix("- "))
    {
        item.trim_start()
    } else {
        return None;
    };
    let (name, _) = rest.strip_prefix('`')?.split_once('`')?;
    let name = name.strip_suffix("[]").unwrap_or(name);
    (!name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'$' | b'@')))
    .then_some(name)
}

/// Every section of a prose document: heading -> the members its lines document, up to the next
/// heading.
fn sections_of(document: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut sections: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in document.lines() {
        if let Some((_, title)) = heading(line) {
            sections.entry(title.to_owned()).or_default();
            current = Some(title.to_owned());
        } else if let (Some(title), Some(name)) = (&current, member_of(line)) {
            if let Some(members) = sections.get_mut(title) {
                members.insert(name.to_owned());
            }
        }
    }
    sections
}

/// Read the message `pointer` names in the prose document `name` (see the module's `members`).
///
/// # Errors
/// A document that is not UTF-8, a pointer that names a heading the document does not have (or
/// one that documents no member), or a link that is not `<path>=<heading>` or `<path>=*`.
pub fn members(name: &str, bytes: &[u8], pointer: &str) -> Result<MembersShape, SpecError> {
    let document = text(name, bytes)?;
    let all = sections_of(document);
    let mut parts = pointer.split(';').map(str::trim);
    let root = parts.next().unwrap_or_default();
    let mut used = BTreeSet::new();
    let mut need = |title: &str| -> Result<(), SpecError> {
        match all.get(title) {
            Some(found) if !found.is_empty() => {
                used.insert(title.to_owned());
                Ok(())
            }
            Some(_) => Err(SpecError::new(format!(
                "{name}: the section `{title}` documents no member"
            ))),
            None => Err(SpecError::new(format!("{name} has no section `{title}`"))),
        }
    };
    need(root)?;
    let mut links = BTreeMap::new();
    for link in parts {
        let (path, target) = link
            .split_once('=')
            .map(|(p, t)| (p.trim(), t.trim()))
            .filter(|(p, t)| !p.is_empty() && !t.is_empty())
            .ok_or_else(|| {
                SpecError::new(format!(
                    "{name}: `{link}` is not `<path>=<heading>` or `<path>=*`"
                ))
            })?;
        if target != "*" {
            need(target)?;
        }
        links.insert(path.to_owned(), target.to_owned());
    }
    let sections = all
        .into_iter()
        .filter(|(title, _)| used.contains(title))
        .collect();
    Ok(MembersShape {
        label: format!("{name}#{root}"),
        root: root.to_owned(),
        sections,
        links,
    })
}

impl MembersShape {
    /// `document#heading`.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The members the section `heading` documents.
    #[must_use]
    pub fn documented(&self, heading: &str) -> Option<&BTreeSet<String>> {
        self.sections.get(heading)
    }

    /// `Ok` when `instance` is an object every member of which (down through every linked section)
    /// the document names; else every member it does not.
    ///
    /// # Errors
    /// The undocumented members, as paths.
    pub fn check(&self, instance: &Value) -> Result<(), String> {
        if !instance.is_object() {
            return Err(format!("{}: a message is a JSON object", self.label));
        }
        let mut out = Vec::new();
        self.walk(instance, "", &self.root, "", &mut out);
        if out.is_empty() {
            Ok(())
        } else {
            Err(format!("{}: {}", self.label, out.join("; ")))
        }
    }

    fn walk(&self, value: &Value, path: &str, section: &str, rel: &str, out: &mut Vec<String>) {
        if let Some(items) = value.as_array() {
            for item in items.iter() {
                self.walk(item, path, section, rel, out);
            }
            return;
        }
        let Some(object) = value.as_object() else {
            return;
        };
        for (key, member) in object.iter() {
            let path = if path.is_empty() {
                key.to_owned()
            } else {
                format!("{path}.{key}")
            };
            let rel = if rel.is_empty() {
                key.to_owned()
            } else {
                format!("{rel}.{key}")
            };
            let documented = self
                .sections
                .get(section)
                .is_some_and(|names| names.contains(&rel));
            if !documented {
                out.push(format!("`{path}` is not a member `{section}` documents"));
                continue;
            }
            match self.links.get(&path).map(String::as_str) {
                Some("*") => {}
                Some(target) => self.walk(member, &path, target, "", out),
                None => self.walk(member, &path, section, &rel, out),
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Shapes
// ---------------------------------------------------------------------------------------------

/// A message shape read from a pinned document by one reader.
#[derive(Debug)]
pub enum Shape {
    Schema(SchemaShape),
    Members(MembersShape),
}

impl Shape {
    /// Where the shape is defined.
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Shape::Schema(shape) => shape.label(),
            Shape::Members(shape) => shape.label(),
        }
    }

    /// `Ok` when `instance` has the shape; else why not.
    ///
    /// # Errors
    /// The reader's reason.
    pub fn check(&self, instance: &Value) -> Result<(), String> {
        match self {
            Shape::Schema(shape) => shape.check(instance),
            Shape::Members(shape) => shape.check(instance),
        }
    }
}

/// Read one shape with the reader `reader`.
///
/// # Errors
/// A reader this harness does not have, or the reader's own refusal.
fn read_shape(reader: &str, name: &str, bytes: &[u8], pointer: &str) -> Result<Shape, SpecError> {
    match reader {
        "schema" => schema(name, bytes, pointer).map(Shape::Schema),
        "members" => members(name, bytes, pointer).map(Shape::Members),
        other => Err(SpecError::new(format!(
            "{name}: no reader `{other}` in this harness (it reads `schema` and `members`)"
        ))),
    }
}

/// Which message of a dialect a shape row defines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MessageKind {
    /// What a caller sends (a session's client event).
    Request,
    /// A whole answer.
    Answer,
    /// One stream or session event the server sends.
    Event,
    /// An error answer.
    Error,
}

impl MessageKind {
    fn parse(word: &str) -> Option<Self> {
        Some(match word {
            "request" => Self::Request,
            "answer" => Self::Answer,
            "event" => Self::Event,
            "error" => Self::Error,
            _ => return None,
        })
    }

    /// The table's word for it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Answer => "answer",
            Self::Event => "event",
            Self::Error => "error",
        }
    }
}

/// One row of `shapes.tsv`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShapeRow {
    pub line: usize,
    pub dialect: String,
    pub op: String,
    pub kind: MessageKind,
    pub document: String,
    pub sha256: String,
    pub reader: String,
    pub pointer: String,
}

/// The data rows of a TSV file whose header is `header`: `(line number, columns)`.
fn tsv_rows<'t>(
    name: &str,
    text: &'t str,
    header: &[&str],
) -> Result<Vec<(usize, Vec<&'t str>)>, SpecError> {
    let mut rows = Vec::new();
    let mut seen_header = false;
    for (at, line) in text.lines().enumerate() {
        let line_no = at + 1;
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let columns: Vec<&str> = line.split('\t').map(str::trim).collect();
        if !seen_header {
            if columns != header {
                return Err(SpecError::new(format!(
                    "{name}:{line_no}: the header is `{}`, not `{}`",
                    columns.join(" "),
                    header.join(" ")
                )));
            }
            seen_header = true;
            continue;
        }
        if columns.len() != header.len() {
            return Err(SpecError::new(format!(
                "{name}:{line_no}: {} columns where the header has {}",
                columns.len(),
                header.len()
            )));
        }
        if let Some(empty) = columns.iter().position(|c| c.is_empty()) {
            return Err(SpecError::new(format!(
                "{name}:{line_no}: the `{}` column is empty",
                header[empty]
            )));
        }
        rows.push((line_no, columns));
    }
    if seen_header {
        Ok(rows)
    } else {
        Err(SpecError::new(format!("{name} has no header row")))
    }
}

/// A name a table may use: no wildcard, no space.
fn name_column(file: &str, line: usize, what: &str, value: &str) -> Result<String, SpecError> {
    if value.contains('*') || value.contains(char::is_whitespace) {
        Err(SpecError::new(format!(
            "{file}:{line}: `{value}` is not a {what} (no wildcards: every pair is written out)"
        )))
    } else {
        Ok(value.to_owned())
    }
}

/// A document path under `vendor_spec/`: relative, plain steps only.
fn document_path(file: &str, line: usize, value: &str) -> Result<String, SpecError> {
    let path = Path::new(value);
    if path
        .components()
        .all(|step| matches!(step, Component::Normal(_)))
    {
        Ok(value.to_owned())
    } else {
        Err(SpecError::new(format!(
            "{file}:{line}: `{value}` is not a path under vendor_spec/"
        )))
    }
}

/// Read `shapes.tsv`.
///
/// # Errors
/// A missing or wrong header, a row with the wrong number of columns or an empty one, an unknown
/// kind, a wildcard, a document path that leaves `vendor_spec/`, or a digest that is not one.
pub fn shape_rows(text: &str) -> Result<Vec<ShapeRow>, SpecError> {
    const FILE: &str = "shapes.tsv";
    let header = [
        "dialect", "op", "kind", "document", "sha256", "reader", "pointer",
    ];
    let mut rows = Vec::new();
    for (line, c) in tsv_rows(FILE, text, &header)? {
        let kind = MessageKind::parse(c[2]).ok_or_else(|| {
            SpecError::new(format!(
                "{FILE}:{line}: `{}` is not request, answer, event or error",
                c[2]
            ))
        })?;
        let sha256 = c[4].to_owned();
        verify_digest_shape(FILE, line, &sha256)?;
        rows.push(ShapeRow {
            line,
            dialect: name_column(FILE, line, "dialect", c[0])?,
            op: name_column(FILE, line, "operation", c[1])?,
            kind,
            document: document_path(FILE, line, c[3])?,
            sha256,
            reader: c[5].to_owned(),
            // `-` is the document's root.
            pointer: if c[6] == "-" {
                String::new()
            } else {
                c[6].to_owned()
            },
        });
    }
    Ok(rows)
}

fn verify_digest_shape(file: &str, line: usize, sha256: &str) -> Result<(), SpecError> {
    if sha256.len() == 64
        && sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(SpecError::new(format!(
            "{file}:{line}: `{sha256}` is not a SHA-256 in lower-case hex"
        )))
    }
}

/// Every shape of a table, read from its verified documents.
#[derive(Debug, Default)]
pub struct Shapes {
    by: BTreeMap<(String, String, MessageKind), Vec<Shape>>,
    documents: BTreeMap<String, String>,
}

impl Shapes {
    /// Verify every document the rows name (under `vendor_spec`) and read every shape.
    ///
    /// # Errors
    /// A document whose digest is not the pinned one, one named under two digests, or a shape its
    /// reader refuses.
    pub fn load(vendor_spec: &Path, rows: &[ShapeRow]) -> Result<Shapes, SpecError> {
        let mut bytes_of: BTreeMap<String, (String, Vec<u8>)> = BTreeMap::new();
        let mut shapes = Shapes::default();
        for row in rows {
            if let Some((digest, _)) = bytes_of.get(&row.document) {
                if *digest != row.sha256 {
                    return Err(SpecError::new(format!(
                        "shapes.tsv:{}: {} is pinned at {} and at {digest}",
                        row.line, row.document, row.sha256
                    )));
                }
            } else {
                let bytes = pinned(&vendor_spec.join(&row.document), &row.sha256)?;
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    shapes
                        .documents
                        .insert(row.document.clone(), text.to_owned());
                }
                bytes_of.insert(row.document.clone(), (row.sha256.clone(), bytes));
            }
            let bytes = &bytes_of[&row.document].1;
            let shape = read_shape(&row.reader, &row.document, bytes, &row.pointer)
                .map_err(|e| SpecError::new(format!("shapes.tsv:{}: {e}", row.line)))?;
            shapes
                .by
                .entry((row.dialect.clone(), row.op.clone(), row.kind))
                .or_default()
                .push(shape);
        }
        Ok(shapes)
    }

    /// Whether a shape is defined for this message.
    #[must_use]
    pub fn has(&self, dialect: &str, op: &str, kind: MessageKind) -> bool {
        self.by
            .contains_key(&(dialect.to_owned(), op.to_owned(), kind))
    }

    /// `Ok(where)` when `instance` is an instance of one of the shapes defined for this message;
    /// else why not (a message no shape defines is refused).
    ///
    /// # Errors
    /// No shape for the message, or every shape's refusal.
    pub fn check(
        &self,
        dialect: &str,
        op: &str,
        kind: MessageKind,
        instance: &Value,
    ) -> Result<String, String> {
        let Some(shapes) = self.by.get(&(dialect.to_owned(), op.to_owned(), kind)) else {
            return Err(format!(
                "shapes.tsv defines no {} shape for {dialect} {op}",
                kind.word()
            ));
        };
        let mut why = Vec::new();
        for shape in shapes {
            match shape.check(instance) {
                Ok(()) => return Ok(shape.label().to_owned()),
                Err(reason) => why.push(format!("{}: {reason}", shape.label())),
            }
        }
        Err(why.join(" | "))
    }

    /// How many documents were verified.
    #[must_use]
    pub fn documents(&self) -> usize {
        self.documents.len()
    }
}

// ---------------------------------------------------------------------------------------------
// cells.tsv
// ---------------------------------------------------------------------------------------------

/// Whole answer or stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mode {
    Whole,
    Stream,
}

impl Mode {
    /// The table's word for it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Mode::Whole => "whole",
            Mode::Stream => "stream",
        }
    }
}

/// What a refused row is answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    /// The caller dialect's error kind (`invalid_request_error`, `INVALID_ARGUMENT`, ...).
    pub kind: String,
    /// The documented words of the error.
    pub words: String,
    /// The audit action the refusal writes, where the plane documents one.
    pub audit: Option<String>,
}

/// What a row expects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expect {
    Served,
    Refused(Refusal),
}

/// One row of `cells.tsv`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    pub line: usize,
    pub caller: String,
    pub upstream: String,
    pub op: String,
    pub mode: Mode,
    pub case: String,
    pub expect: Expect,
}

impl Cell {
    /// `<caller>-><upstream> <op> <mode>`.
    #[must_use]
    pub fn label(&self) -> String {
        format!(
            "{}->{} {} {}",
            self.caller,
            self.upstream,
            self.op,
            self.mode.word()
        )
    }
}

/// Read `cells.tsv`.
///
/// # Errors
/// A missing or wrong header, a row with the wrong number of columns, a wildcard, an unknown mode
/// or expectation, a served row with a refusal, a refused row without one, or one cell twice.
pub fn cells(text: &str) -> Result<Vec<Cell>, SpecError> {
    const FILE: &str = "cells.tsv";
    let header = [
        "caller", "upstream", "op", "mode", "case", "expect", "refusal", "audit",
    ];
    let mut out: Vec<Cell> = Vec::new();
    for (line, c) in tsv_rows(FILE, text, &header)? {
        let mode = match c[3] {
            "whole" => Mode::Whole,
            "stream" => Mode::Stream,
            other => {
                return Err(SpecError::new(format!(
                    "{FILE}:{line}: `{other}` is not whole or stream"
                )))
            }
        };
        let expect = match (c[5], c[6]) {
            ("served", "-") if c[7] == "-" => Expect::Served,
            ("served", _) => {
                return Err(SpecError::new(format!(
                    "{FILE}:{line}: a served row states no refusal and no audit action"
                )))
            }
            ("refused", "-") => {
                return Err(SpecError::new(format!(
                    "{FILE}:{line}: a refused row states its refusal"
                )))
            }
            ("refused", refusal) => {
                let mut words = refusal.splitn(3, ' ');
                let status = words
                    .next()
                    .and_then(|s| s.parse::<u16>().ok())
                    .filter(|s| (400..600).contains(s));
                let kind = words.next().filter(|k| !k.is_empty());
                let said = words.next().map(str::trim).filter(|w| !w.is_empty());
                match (status, kind, said) {
                    (Some(status), Some(kind), Some(said)) => Expect::Refused(Refusal {
                        status,
                        kind: kind.to_owned(),
                        words: said.to_owned(),
                        audit: (c[7] != "-").then(|| c[7].to_owned()),
                    }),
                    _ => {
                        return Err(SpecError::new(format!(
                            "{FILE}:{line}: a refusal is `<4xx or 5xx status> <error kind> <the documented words>`"
                        )))
                    }
                }
            }
            (other, _) => {
                return Err(SpecError::new(format!(
                    "{FILE}:{line}: `{other}` is not served or refused"
                )))
            }
        };
        let cell = Cell {
            line,
            caller: name_column(FILE, line, "dialect", c[0])?,
            upstream: name_column(FILE, line, "dialect", c[1])?,
            op: name_column(FILE, line, "operation", c[2])?,
            mode,
            case: name_column(FILE, line, "case", c[4])?,
            expect,
        };
        if let Some(twin) = out.iter().find(|o| {
            o.caller == cell.caller
                && o.upstream == cell.upstream
                && o.op == cell.op
                && o.mode == cell.mode
                && o.case == cell.case
        }) {
            return Err(SpecError::new(format!(
                "{FILE}:{line}: the cell of line {} again",
                twin.line
            )));
        }
        out.push(cell);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------------------------

/// Which message a fact sits in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The request: carried from the caller's to the upstream's.
    Request,
    /// The answer: carried from the upstream's to the caller's.
    Answer,
}

/// The pointer that says a fact is carried by the route itself.
pub const AT_ROUTE: &str = "@route";

/// One fact of a case: where it sits in each dialect's envelope, and its value where spellings
/// differ.
#[derive(Debug, Clone)]
pub struct Fact {
    pub id: String,
    pub on: Side,
    pub at: BTreeMap<String, String>,
    pub value: BTreeMap<String, Value>,
}

/// An upstream member the operator's configuration explains (the mapped model, a documented
/// default, a locked session key).
#[derive(Debug, Clone)]
pub struct SetEntry {
    pub at: String,
    pub value: Option<Value>,
    pub why: String,
}

/// A fact with no place in one pair's destination, documented and audited.
#[derive(Debug, Clone)]
pub struct Dropped {
    pub fact: String,
    pub caller: String,
    pub upstream: String,
    pub doc: String,
    pub says: String,
    pub audit: String,
}

/// One case file.
#[derive(Debug, Clone)]
pub struct Case {
    pub id: String,
    pub op: String,
    /// Caller dialect -> its spelling (read by the runner).
    pub caller: BTreeMap<String, Value>,
    /// Upstream dialect -> its scripted side (read by the runner).
    pub upstream: BTreeMap<String, Value>,
    pub facts: Vec<Fact>,
    pub set: BTreeMap<String, Vec<SetEntry>>,
    pub dropped: Vec<Dropped>,
    pub units: BTreeMap<String, u64>,
    pub units_by_upstream: BTreeMap<String, BTreeMap<String, u64>>,
}

fn pointer_ok(value: &str) -> bool {
    value == AT_ROUTE || value.starts_with('/')
}

fn units_of(name: &str, what: &str, value: &Value) -> Result<BTreeMap<String, u64>, SpecError> {
    let mut units = BTreeMap::new();
    let Some(object) = value.as_object() else {
        return Err(SpecError::new(format!(
            "{name}: `{what}` is an object of counts"
        )));
    };
    for (class, count) in object.iter() {
        let count = count
            .as_u64()
            .ok_or_else(|| SpecError::new(format!("{name}: `{what}.{class}` is a whole count")))?;
        units.insert(class.to_owned(), count);
    }
    Ok(units)
}

fn string_member(name: &str, value: &Value, member: &str) -> Result<String, SpecError> {
    value[member]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| SpecError::new(format!("{name}: `{member}` is a non-empty string")))
}

fn dialect_map(
    name: &str,
    value: &Value,
    member: &str,
) -> Result<BTreeMap<String, Value>, SpecError> {
    let object = value[member]
        .as_object()
        .filter(|o| !o.is_empty())
        .ok_or_else(|| SpecError::new(format!("{name}: `{member}` names at least one dialect")))?;
    Ok(object
        .iter()
        .map(|(dialect, spelling)| (dialect.to_owned(), spelling.clone()))
        .collect())
}

/// Read one case file (`name` is its file name, `<id>.json`).
///
/// # Errors
/// A case that does not parse, whose id is not its file's, or that misses or misspells a member.
pub fn case(name: &str, bytes: &[u8]) -> Result<Case, SpecError> {
    let doc = json::parse_value(bytes)
        .map_err(|error| SpecError::new(format!("{name} is not JSON: {error}")))?;
    let id = string_member(name, &doc, "id")?;
    if name.strip_suffix(".json") != Some(id.as_str()) {
        return Err(SpecError::new(format!("{name}: its id is `{id}`")));
    }
    let op = string_member(name, &doc, "op")?;
    let caller = dialect_map(name, &doc, "caller")?;
    let upstream = dialect_map(name, &doc, "upstream")?;
    let mut facts: Vec<Fact> = Vec::new();
    for fact in doc["facts"]
        .as_array()
        .ok_or_else(|| SpecError::new(format!("{name}: `facts` is a list")))?
        .iter()
    {
        let fact_id = string_member(name, fact, "id")?;
        let on = match fact["on"].as_str() {
            Some("request") => Side::Request,
            Some("answer") => Side::Answer,
            _ => {
                return Err(SpecError::new(format!(
                    "{name}: fact `{fact_id}` is `on` request or answer"
                )))
            }
        };
        let mut at = BTreeMap::new();
        for (dialect, pointer) in fact["at"]
            .as_object()
            .filter(|o| !o.is_empty())
            .ok_or_else(|| {
                SpecError::new(format!("{name}: fact `{fact_id}` sits `at` some dialect"))
            })?
            .iter()
        {
            let pointer = pointer.as_str().filter(|p| pointer_ok(p)).ok_or_else(|| {
                SpecError::new(format!(
                    "{name}: fact `{fact_id}` at {dialect} is a JSON Pointer or `{AT_ROUTE}`"
                ))
            })?;
            at.insert(dialect.to_owned(), pointer.to_owned());
        }
        let mut value = BTreeMap::new();
        if let Some(values) = fact["value"].as_object() {
            for (dialect, v) in values.iter() {
                if !at.contains_key(dialect) {
                    return Err(SpecError::new(format!(
                        "{name}: fact `{fact_id}` has a value for {dialect}, where it sits nowhere"
                    )));
                }
                value.insert(dialect.to_owned(), v.clone());
            }
        } else if !fact["value"].is_null() {
            return Err(SpecError::new(format!(
                "{name}: fact `{fact_id}`'s `value` is an object of dialects"
            )));
        }
        for (dialect, pointer) in &at {
            if pointer == AT_ROUTE && !value.contains_key(dialect) {
                return Err(SpecError::new(format!(
                    "{name}: fact `{fact_id}` is carried by {dialect}'s route: state its value there"
                )));
            }
        }
        if facts.iter().any(|f| f.id == fact_id) {
            return Err(SpecError::new(format!("{name}: fact `{fact_id}` twice")));
        }
        facts.push(Fact {
            id: fact_id,
            on,
            at,
            value,
        });
    }
    let mut set = BTreeMap::new();
    if let Some(object) = doc["set"].as_object() {
        for (dialect, entries) in object.iter() {
            let mut list = Vec::new();
            for entry in entries
                .as_array()
                .ok_or_else(|| SpecError::new(format!("{name}: `set.{dialect}` is a list")))?
                .iter()
            {
                let at = string_member(name, entry, "at")?;
                if !at.starts_with('/') {
                    return Err(SpecError::new(format!(
                        "{name}: `set.{dialect}` entry `{at}` is not a JSON Pointer"
                    )));
                }
                list.push(SetEntry {
                    at,
                    value: (!entry["value"].is_null()).then(|| entry["value"].clone()),
                    why: string_member(name, entry, "why")?,
                });
            }
            set.insert(dialect.to_owned(), list);
        }
    }
    let mut dropped: Vec<Dropped> = Vec::new();
    if let Some(list) = doc["dropped"].as_array() {
        for entry in list.iter() {
            let d = Dropped {
                fact: string_member(name, entry, "fact")?,
                caller: string_member(name, entry, "caller")?,
                upstream: string_member(name, entry, "upstream")?,
                doc: string_member(name, entry, "doc")?,
                says: string_member(name, entry, "says")?,
                audit: string_member(name, entry, "audit")?,
            };
            if !facts.iter().any(|f| f.id == d.fact) {
                return Err(SpecError::new(format!(
                    "{name}: dropped names the fact `{}`, which the case does not state",
                    d.fact
                )));
            }
            if dropped
                .iter()
                .any(|o| o.fact == d.fact && o.caller == d.caller && o.upstream == d.upstream)
            {
                return Err(SpecError::new(format!(
                    "{name}: `{}` is dropped twice for {}->{}",
                    d.fact, d.caller, d.upstream
                )));
            }
            dropped.push(d);
        }
    }
    let units = units_of(name, "units", &doc["units"])?;
    let mut units_by_upstream = BTreeMap::new();
    if let Some(object) = doc["units_by_upstream"].as_object() {
        for (dialect, classes) in object.iter() {
            let classes = units_of(name, "units_by_upstream", classes)?;
            if let Some(both) = classes.keys().find(|c| units.contains_key(*c)) {
                return Err(SpecError::new(format!(
                    "{name}: `{both}` is counted for every pair and per upstream"
                )));
            }
            units_by_upstream.insert(dialect.to_owned(), classes);
        }
    }
    Ok(Case {
        id,
        op,
        caller,
        upstream,
        facts,
        set,
        dropped,
        units,
        units_by_upstream,
    })
}

impl Case {
    /// The units a pair with this upstream bills: the case's units and the upstream's byte classes.
    #[must_use]
    pub fn units_for(&self, upstream: &str) -> BTreeMap<String, u64> {
        let mut units = self.units.clone();
        if let Some(bytes) = self.units_by_upstream.get(upstream) {
            units.extend(bytes.iter().map(|(class, count)| (class.clone(), *count)));
        }
        units
    }

    /// The classes counted in upstream wire bytes (compared only among pairs with one upstream).
    #[must_use]
    pub fn byte_classes(&self) -> BTreeSet<String> {
        self.units_by_upstream
            .values()
            .flat_map(|classes| classes.keys().cloned())
            .collect()
    }

    /// The dropped entry for this fact on this pair.
    #[must_use]
    pub fn dropped_for(&self, fact: &str, caller: &str, upstream: &str) -> Option<&Dropped> {
        self.dropped
            .iter()
            .find(|d| d.fact == fact && d.caller == caller && d.upstream == upstream)
    }
}

// ---------------------------------------------------------------------------------------------
// The table
// ---------------------------------------------------------------------------------------------

/// A plane's translation table, read and checked against itself.
#[derive(Debug)]
pub struct Table {
    /// `vendor_spec/xdialect/`.
    pub dir: PathBuf,
    pub cells: Vec<Cell>,
    pub shapes: Shapes,
    pub cases: BTreeMap<String, Case>,
    /// `deploy.yaml`, as written.
    pub deploy: String,
}

/// The plane repository holding `dir`: the nearest directory above it whose `Cargo.toml` is a
/// workspace's.
#[must_use]
pub fn plane_root(dir: &Path) -> Option<PathBuf> {
    dir.ancestors()
        .find(|d| {
            std::fs::read_to_string(d.join("Cargo.toml"))
                .is_ok_and(|t| t.lines().any(|l| l.trim() == "[workspace]"))
        })
        .map(Path::to_path_buf)
}

fn read_text(path: &Path) -> Result<String, SpecError> {
    std::fs::read_to_string(path)
        .map_err(|error| SpecError::new(format!("{}: {error}", path.display())))
}

impl Table {
    /// Read the table in `dir` (`<plane>-plugin/tests/vendor_spec/xdialect/`): its cells, every
    /// shape (each document verified first), every case a cell names, and its deployment.
    ///
    /// # Errors
    /// A file that is missing or refused by its reader; a cell whose case is missing, of another
    /// operation, or without a spelling for the cell's dialects or mode; a dropped entry whose
    /// documentation line is not in the plane's documentation.
    pub fn load(dir: &Path) -> Result<Table, SpecError> {
        let cells = cells(&read_text(&dir.join("cells.tsv"))?)?;
        let vendor_spec = dir.parent().ok_or_else(|| {
            SpecError::new(format!("{} has no vendor_spec/ above it", dir.display()))
        })?;
        let shapes = Shapes::load(
            vendor_spec,
            &shape_rows(&read_text(&dir.join("shapes.tsv"))?)?,
        )?;
        let deploy = read_text(&dir.join("deploy.yaml"))?;
        let root = plane_root(dir);
        let mut cases: BTreeMap<String, Case> = BTreeMap::new();
        let mut problems = Vec::new();
        for cell in &cells {
            if !cases.contains_key(&cell.case) {
                let file = format!("{}.json", cell.case);
                let path = dir.join("cases").join(&file);
                let bytes = std::fs::read(&path)
                    .map_err(|error| SpecError::new(format!("{}: {error}", path.display())))?;
                let read = case(&file, &bytes)?;
                for dropped in &read.dropped {
                    let Some(root) = &root else {
                        problems.push(format!(
                            "{file}: no plane repository above {} to read {} in",
                            dir.display(),
                            dropped.doc
                        ));
                        continue;
                    };
                    match read_text(&root.join(&dropped.doc)) {
                        Ok(doc) => {
                            if let Err(e) = named_line(&dropped.doc, &doc, &dropped.says) {
                                problems.push(format!("{file}: {e}"));
                            }
                        }
                        Err(e) => problems.push(format!("{file}: {e}")),
                    }
                }
                cases.insert(cell.case.clone(), read);
            }
            let Some(case) = cases.get(&cell.case) else {
                continue;
            };
            let at = format!("cells.tsv:{} ({})", cell.line, cell.label());
            if case.op != cell.op {
                problems.push(format!("{at}: case `{}` is a {} case", case.id, case.op));
            }
            for (side, dialect, spellings) in [
                ("caller", &cell.caller, &case.caller),
                ("upstream", &cell.upstream, &case.upstream),
            ] {
                match spellings.get(dialect) {
                    None => problems.push(format!(
                        "{at}: case `{}` has no {side} spelling for {dialect}",
                        case.id
                    )),
                    Some(spelling) if spelling[cell.mode.word()].is_null() => {
                        if !(side == "upstream" && matches!(cell.expect, Expect::Refused(_))) {
                            problems.push(format!(
                                "{at}: case `{}` spells no {} {side} side for {dialect}",
                                case.id,
                                cell.mode.word()
                            ));
                        }
                    }
                    Some(_) => {}
                }
            }
        }
        if problems.is_empty() {
            Ok(Table {
                dir: dir.to_path_buf(),
                cells,
                shapes,
                cases,
                deploy,
            })
        } else {
            Err(SpecError::new(problems.join("\n")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEMA: &str = r##"{"$schema":"https://json-schema.org/draft/2020-12/schema",
        "$defs":{"Ask":{"type":"object","required":["q"],"properties":{"q":{"type":"string"}},
        "additionalProperties":false}}}"##;

    const OPENAPI_30: &str = r##"{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{},
        "components":{"schemas":{"A":{"type":"object","required":["n"],
        "properties":{"n":{"type":"string","nullable":true}}}}}}"##;

    const PROSE: &str =
        "# Messages\n\n### Start message\n\n| Property | Description |\n| --- | --- |\n\
        | `event` | The event |\n| `start` | Its start |\n| `start.streamSid` | The stream |\n\
        | `start.customParameters` | Free |\n\n### Media\n\n* `payload`\n  * Type: string\n";

    fn tree_of(text: &str) -> Value {
        json::parse_value(text.as_bytes()).expect("test JSON")
    }

    #[test]
    fn pinned_document_digest_mismatch_is_refused() {
        let digest = busbar_contract::sha256_hex(SCHEMA.as_bytes());
        assert!(verify_digest("s.json", SCHEMA.as_bytes(), &digest).is_ok());
        let mut other = SCHEMA.as_bytes().to_vec();
        other.push(b' ');
        let refused = verify_digest("s.json", &other, &digest).expect_err("another document");
        assert!(
            refused.why().contains("is not the pinned document"),
            "{refused}"
        );
        assert!(verify_digest("s.json", SCHEMA.as_bytes(), "ABC").is_err());
    }

    #[test]
    fn schema_reader_holds_an_instance_and_refuses_a_pointer_that_names_nothing() {
        let ask = schema("s.json", SCHEMA.as_bytes(), "#/$defs/Ask").expect("the schema");
        assert!(ask.check(&tree_of(r#"{"q":"hi"}"#)).is_ok());
        assert!(ask.check(&tree_of(r#"{"q":"hi","extra":1}"#)).is_err());
        assert!(ask.check(&tree_of(r#"{"q":1}"#)).is_err());
        let refused = schema("s.json", SCHEMA.as_bytes(), "#/$defs/Nope").expect_err("nothing");
        assert!(refused.why().contains("names nothing"), "{refused}");
    }

    #[test]
    fn schema_reader_reads_openapi_30_nullable_and_refuses_its_root() {
        let a = schema("o.json", OPENAPI_30.as_bytes(), "#/components/schemas/A").expect("A");
        assert!(a.check(&tree_of(r#"{"n":null}"#)).is_ok());
        assert!(a.check(&tree_of(r#"{"n":"x"}"#)).is_ok());
        assert!(a.check(&tree_of(r#"{"n":3}"#)).is_err());
        assert!(schema("o.json", OPENAPI_30.as_bytes(), "").is_err());
    }

    #[test]
    fn members_reader_holds_documented_members_and_refuses_the_rest() {
        let start = members(
            "t.md",
            PROSE.as_bytes(),
            "Start message; start.customParameters=*",
        )
        .expect("the section");
        let ok =
            tree_of(r#"{"event":"start","start":{"streamSid":"s","customParameters":{"a":1}}}"#);
        assert!(start.check(&ok).is_ok(), "{:?}", start.check(&ok));
        let extra = tree_of(r#"{"event":"start","start":{"callSid":"c"}}"#);
        let why = start.check(&extra).expect_err("undocumented");
        assert!(why.contains("start.callSid"), "{why}");
        let linked = members("t.md", PROSE.as_bytes(), "Start message; start=Media").expect("link");
        assert!(linked
            .check(&tree_of(r#"{"start":{"payload":"x"}}"#))
            .is_ok());
        let refused = members("t.md", PROSE.as_bytes(), "Stop message").expect_err("no section");
        assert!(refused.why().contains("no section"), "{refused}");
        assert!(members("t.md", PROSE.as_bytes(), "Start message; nolink").is_err());
    }

    #[test]
    fn named_line_is_found_or_refused() {
        assert_eq!(named_line("t.md", PROSE, "### Media").ok(), Some(12));
        assert!(named_line("t.md", PROSE, "never written").is_err());
        assert!(named_line("t.md", PROSE, "  ").is_err());
    }

    #[test]
    fn an_unknown_reader_is_refused() {
        let refused = read_shape("smithy", "x.json", b"{}", "").expect_err("no such reader");
        assert!(refused.why().contains("no reader `smithy`"), "{refused}");
    }

    #[test]
    fn proto_reader_holds_protojson_and_refuses_invalid_messages() {
        let document = br#"
            syntax = "proto3";
            package proof.v1;
            import "google/protobuf/struct.proto";
            enum Role { ROLE_UNSPECIFIED = 0; ROLE_USER = 1; }
            message Part {
                oneof content { string text = 1; bytes raw = 2; }
            }
            message Message {
                string message_id = 1 [(google.api.field_behavior) = REQUIRED];
                Role role = 2 [(google.api.field_behavior) = REQUIRED];
                repeated Part parts = 3 [(google.api.field_behavior) = REQUIRED];
                optional int32 history_length = 4;
                google.protobuf.Struct metadata = 5;
                map<string, Part> named_parts = 6;
            }
            message Ask { Message message = 1 [(google.api.field_behavior) = REQUIRED]; }
            service API { rpc Send(Ask) returns (Message) {
                option (google.api.http) = { post: "/send" body: "*" };
            } }
        "#;
        let ask = read_shape("proto", "proof.proto", document, "proof.v1.Ask")
            .expect("the pinned proto message");
        for valid in [
            r#"{"message":{"messageId":"m","role":"ROLE_USER","parts":[{"text":"hi"}],"historyLength":"1e2","metadata":{"anything":[1,null,true]}}}"#,
            r#"{"message":{"message_id":"m","role":1,"parts":[{"raw":"-_8"}],"namedParts":{"left":{"text":"hi"}}}}"#,
            r#"{"message":{"messageId":"m","role":"ROLE_USER","parts":[],"historyLength":null}}"#,
        ] {
            assert!(
                ask.check(&tree_of(valid)).is_ok(),
                "{valid}: {:?}",
                ask.check(&tree_of(valid))
            );
        }
        for invalid in [
            r#"{}"#,
            r#"{"message":null}"#,
            r#"{"message":{"messageId":"m","role":"USER","parts":[]}}"#,
            r#"{"message":{"messageId":"m","message_id":"m","role":1,"parts":[]}}"#,
            r#"{"message":{"messageId":"m","role":1,"parts":[{"text":"hi","raw":"aGk="}]}}"#,
            r#"{"message":{"messageId":"m","role":1,"parts":[null]}}"#,
            r#"{"message":{"messageId":"m","role":1,"parts":[{"raw":"!"}]}}"#,
            r#"{"message":{"messageId":"m","role":1,"parts":[],"historyLength":"2147483648"}}"#,
            r#"{"message":{"messageId":"m","role":1,"parts":[],"historyLength":1.5}}"#,
            r#"{"message":{"messageId":"m","role":1,"parts":[],"invented":true}}"#,
        ] {
            assert!(ask.check(&tree_of(invalid)).is_err(), "accepted {invalid}");
        }
        assert!(read_shape("proto", "proof.proto", document, "Missing").is_err());
        assert!(read_shape(
            "proto",
            "bad.proto",
            b"syntax = \"proto3\"; message A { Unknown x = 1; }",
            "A"
        )
        .is_err());
        assert!(read_shape(
            "proto",
            "bad.proto",
            b"syntax = \"proto3\"; message A { string x = 1;",
            "A"
        )
        .is_err());
    }

    #[test]
    fn proto_reader_resolves_nested_types_and_checks_scalar_boundaries() {
        let document = br#"
            syntax = "proto3";
            package proof;
            message Outer {
                message Inner { string value = 1 [json_name = "custom"]; }
                Inner item = 1;
                map<string, Inner> items = 2;
                int64 signed = 3;
                uint64 unsigned = 4;
                google.protobuf.Timestamp timestamp = 5;
            }
        "#;
        let shape =
            read_shape("proto", "nested.proto", document, "proof.Outer").expect("nested types");
        for valid in [
            r#"{"item":{"custom":"ok"},"items":{"x":{"value":"ok"}},"signed":"-9223372036854775808","unsigned":"18446744073709551615"}"#,
            r#"{"signed":"1e3","timestamp":"2024-02-29T12:00:00.123456789Z"}"#,
        ] {
            assert!(
                shape.check(&tree_of(valid)).is_ok(),
                "{valid}: {:?}",
                shape.check(&tree_of(valid))
            );
        }
        for invalid in [
            r#"{"signed":"9223372036854775808"}"#,
            r#"{"unsigned":"18446744073709551616"}"#,
            r#"{"unsigned":-1}"#,
            r#"{"item":{"custom":"ok","value":"ok"}}"#,
            r#"{"timestamp":"2023-02-29T12:00:00Z"}"#,
        ] {
            assert!(
                shape.check(&tree_of(invalid)).is_err(),
                "accepted {invalid}"
            );
        }
    }

    #[test]
    fn cells_reader_refuses_wildcards_twins_and_malformed_refusals() {
        let head = "caller\tupstream\top\tmode\tcase\texpect\trefusal\taudit\n";
        let good = format!(
            "{head}a\tb\tchat\twhole\tc1\tserved\t-\t-\n\
             a\tc\tchat\twhole\tc1\trefused\t404 not_found This model does not support that operation.\t-\n"
        );
        let read = cells(&good).expect("the table");
        assert_eq!(read.len(), 2);
        assert_eq!(
            read[1].expect,
            Expect::Refused(Refusal {
                status: 404,
                kind: "not_found".into(),
                words: "This model does not support that operation.".into(),
                audit: None,
            })
        );
        assert!(cells(&format!("{head}*\tb\tchat\twhole\tc1\tserved\t-\t-\n")).is_err());
        assert!(cells(&format!(
            "{head}a\tb\tchat\twhole\tc1\tserved\t-\t-\na\tb\tchat\twhole\tc1\tserved\t-\t-\n"
        ))
        .is_err());
        assert!(cells(&format!(
            "{head}a\tb\tchat\twhole\tc1\trefused\t200 x y\t-\n"
        ))
        .is_err());
        assert!(cells(&format!("{head}a\tb\tchat\tlive\tc1\tserved\t-\t-\n")).is_err());
        assert!(cells("a\tb\n").is_err());
    }

    #[test]
    fn shapes_reader_refuses_a_path_out_of_vendor_spec_and_an_unknown_kind() {
        let head = "dialect\top\tkind\tdocument\tsha256\treader\tpointer\n";
        let digest = "0".repeat(64);
        assert!(shape_rows(&format!(
            "{head}a\tchat\trequest\td.json\t{digest}\tschema\t-\n"
        ))
        .is_ok());
        assert!(shape_rows(&format!(
            "{head}a\tchat\trequest\t../d.json\t{digest}\tschema\t-\n"
        ))
        .is_err());
        assert!(shape_rows(&format!(
            "{head}a\tchat\tframe\td.json\t{digest}\tschema\t-\n"
        ))
        .is_err());
        assert!(shape_rows(&format!("{head}a\tchat\trequest\td.json\tbad\tschema\t-\n")).is_err());
    }

    #[test]
    fn case_reader_refuses_an_incomplete_case() {
        let good = r#"{"id":"c1","op":"chat","caller":{"a":{}},"upstream":{"b":{}},
            "facts":[{"id":"prompt","on":"request","at":{"a":"/body/q","b":"/body/p"}}],
            "dropped":[],"units":{"input":7},"units_by_upstream":{"b":{"request_bytes":10}}}"#;
        let read = case("c1.json", good.as_bytes()).expect("the case");
        assert_eq!(read.units_for("b").get("request_bytes"), Some(&10));
        assert!(read.byte_classes().contains("request_bytes"));
        assert!(
            case("c2.json", good.as_bytes()).is_err(),
            "the id is the file's"
        );
        let no_facts =
            r#"{"id":"c1","op":"chat","caller":{"a":{}},"upstream":{"b":{}},"units":{}}"#;
        assert!(case("c1.json", no_facts.as_bytes()).is_err());
        let route_without_value = r#"{"id":"c1","op":"chat","caller":{"a":{}},"upstream":{"b":{}},
            "facts":[{"id":"s","on":"request","at":{"b":"@route"}}],"units":{}}"#;
        assert!(case("c1.json", route_without_value.as_bytes()).is_err());
        let dropped_unknown = r#"{"id":"c1","op":"chat","caller":{"a":{}},"upstream":{"b":{}},
            "facts":[],"dropped":[{"fact":"x","caller":"a","upstream":"b","doc":"d","says":"s","audit":"a.b"}],
            "units":{}}"#;
        assert!(case("c1.json", dropped_unknown.as_bytes()).is_err());
    }
}
