// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CROSS-FORMAT TABLE READERS (DESIGN-REFINE §24.3, item XD-1): the pinned-document readers and
//! the readers of a plane's translation table. OUR OWN TEST, never called conformance: a third-party
//! suite judges one side of one protocol; this table holds both sides of every translated pair.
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
//! - `caller`, `upstream`: protocol names, as the plane declares them;
//! - `op`: the operation (a generation op, an encoding op, ...); it is the case's `op`;
//! - `mode`: `whole` or `stream`;
//! - `case`: the case file's id (`cases/<case>.json`);
//! - `expect`: `served`, `refused`, or `unheld` (a task verb whose prerequisite send the build refuses:
//!   its refusal is the one the verb is answered, read as a refused row's; [`Cell::unheld`]);
//! - `refusal`: for a refused or unheld row `<status> <the caller protocol's error kind> <the
//!   documented words>` (space-separated: the status, one word, then the words to the end of the
//!   column); `-` for a served row;
//! - `audit`: the audit action a refused row writes, where the plane documents one; else `-`.
//!
//! ## `shapes.tsv`: where each message is defined
//!
//! Header exactly `protocol op kind document sha256 reader pointer` (the first column
//! names the protocol). `kind` is `request` (what a caller sends;
//! for a session, a client event), `answer` (a whole answer), `event` (one stream or
//! session event the server sends) or `error` (an error answer). `document` is a path relative to
//! `vendor_spec/` (no `..`, never absolute), `sha256` its digest in lower-case hex: every document is
//! verified before any shape is read from it. `reader` is one of:
//!
//! - `schema`: a JSON Schema document (the pointer enters it: `#/definitions/X`, `#/$defs/X`, or
//!   empty for the whole document) or an OpenAPI document (the pointer names a schema in it:
//!   `#/components/schemas/X`, or under `#/paths/...`). OpenAPI 3.0 is read under JSON Schema draft 4
//!   with its `nullable` keyword spelled as a `null` type; 3.1 under 2020-12, where a `nullable: true`
//!   the vendor still writes (3.0 wording in a 3.1 file) is read the same way. In both, a `oneOf` with a
//!   `discriminator` is read as `anyOf` (the discriminator, not exclusion, picks the member). Offline: a
//!   `$ref` that leaves the document is refused when the shape is compiled.
//! - `members`: a prose document's field tables and lists. The pointer is the heading of the
//!   section that documents the message (`Start message`), then any number of `; <path>=<heading>`
//!   (the members under `<path>` are those of another section) or `; <path>=*` (the document leaves
//!   the members under `<path>` to the sender). A member is a name in backticks opening a table row
//!   (`` | `start.streamSid` | ``) or a list item (`` * `input` ``); a dotted name is a path.
//!   A link `; <member>=<root heading>` from a top-level member the root section does not document
//!   names the member that WRAPS the message (a union whose wrapper the document names nowhere: Live's
//!   client message is `{"setup": {...}}`, its members the `BidiGenerateContentSetup` section's): the
//!   message is then that one member and nothing else, and paths under it start with its name.
//! - `discovery`: Google's discovery schemas, entered at `#/schemas/<Name>`. A pointer
//!   `<member>=#/schemas/<Name>` wraps the message in an AIP-193 HTTP error envelope.
//! - `smithy`: botocore rest-json service descriptions, entered at `#/shapes/<Name>`. Only body members
//!   enter a structure; unions hold exactly one member and exceptions admit error discriminators.
//! - `proto`: a proto3 document; the pointer is a message's qualified name (or its name in the
//!   document's package). Checks ProtoJSON field names, scalar ranges, enums, repeated fields,
//!   maps, oneofs and `google.api.field_behavior = REQUIRED`. Imports are offline: unresolved
//!   types fail closed; the standard JSON forms of Struct, Value, Empty and Timestamp are known.
//!   Append `;jsonrpc=request:<method>` to check the message inside JSON-RPC 2.0 `params`, or
//!   `;jsonrpc=result` to check it inside a successful response/event's `result`. The envelope
//!   is checked too; an error response never satisfies a successful result shape.
//!
//! Several rows for one `(protocol, op, kind)` (the first three columns) mean any of them (an event
//! is valid when it is an instance of one of them).
//!
//! ## `cases/<id>.json`: one semantic request, spelled once per protocol
//!
//! ```json
//! { "id": "<id>", "op": "<op>",
//!   "caller":   { "<protocol>": { "transport": "http|signed|ws|rpc", "whole": {...}, "stream": {...} } },
//!   "upstream": { "<protocol>": { "transport": "http|ws",             "whole": {...}, "stream": {...} } },
//!   "facts":   [ { "id": "prompt", "on": "request|answer", "at": { "<protocol>": "<pointer>" },
//!                  "value": { "<protocol>": <value> } } ],
//!   "set":     { "<upstream protocol>": [ { "at": "<pointer>", "value": <value>, "why": "<words>" } ] },
//!   "dropped": [ { "fact": "<id>", "caller": "<protocol>", "upstream": "<protocol>",
//!                  "doc": "<path in the plane repository>", "says": "<words of one line of it>",
//!                  "audit": "<the audit action the unit's record carries>" } ],
//!   "units":   { "<class>": <count> },
//!   "units_by_upstream": { "<upstream protocol>": { "<class counted in upstream wire bytes>": <count> } } }
//! ```
//!
//! The caller and upstream spellings are read by the runner (their members are documented there).
//! A fact's pointer is into an ENVELOPE: a request is `{"route": {<path parameters>}, "query":
//! {<query parameters>}, "body": <JSON body>}` (a session's `"frames": [...]` in place of `body`),
//! an answer `{"body": <JSON body>}` (a session's `{"frames": [...]}`). The pointer `@route` says the
//! fact is carried by the route itself (`:streamGenerateContent` is the stream fact on one vendor). A
//! fact with no `value` for a protocol has the same value on both sides.
//!
//! ## `deploy.yaml`
//!
//! The plane's config fragment with one member per upstream protocol (read by the runner).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};

use busbar_contract::json::{
    self, json, JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _, Map, Value,
};

#[path = "spec_idl.rs"]
mod idl;
// Vendor documents need the whole JSON Schema language: a test-only jsonschema validator, not the
// shipped in-house subset.
use crate::full_schema::SchemaCheck;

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
/// `pchar` and `/` percent-encoded (`{name}` in an OpenAPI path is `%7Bname%7D`).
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
            const_as_enum(&mut root);
            nullable_as_type(&mut root);
            discriminated_one_of_as_any_of(&mut root);
            Some(DRAFT_4)
        }
        Some(_) => {
            // A 3.1 file that still writes 3.0's `nullable: true` (a vendor's pinned document does) means what 3.0
            // means by it; a 3.1 field without the keyword is untouched and still refuses `null`.
            nullable_as_type(&mut root);
            discriminated_one_of_as_any_of(&mut root);
            Some(DRAFT_2020_12)
        }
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

/// OpenAPI's `oneOf` with a `discriminator`, said in JSON Schema: the discriminator names the member a
/// payload is read as, so the members need not exclude one another, and a vendor document whose
/// members overlap (a vendor's `InputItem`: `EasyInputMessage` and `Item`'s `InputMessage` both admit a
/// message with no `type`) still admits its own documented payload. JSON Schema has no discriminator:
/// its `oneOf` refuses a payload two members admit. Read as `anyOf`: the payload is still one some
/// member admits; a `oneOf` with no discriminator keeps its exclusive meaning.
fn discriminated_one_of_as_any_of(value: &mut Value) {
    if let Some(items) = value.as_array_mut() {
        for item in items.as_mut_slice() {
            discriminated_one_of_as_any_of(item);
        }
        return;
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    for (_, member) in object.iter_mut() {
        discriminated_one_of_as_any_of(member);
    }
    if object.get(&"discriminator").is_some() && object.get(&"anyOf").is_none() {
        if let Some(members) = object.remove(&"oneOf") {
            object.insert("anyOf", members);
        }
    }
}

/// A `const` written in an OpenAPI 3.0 document, said in draft 4 (which has no `const` and would
/// ignore it, so every member of a `oneOf` told apart by a `const` would admit every payload): a
/// one-value `enum`, as a plane's own vendor-spec reader (`vendor_spec/readers.rs` `const_as_enum`) reads
/// the 3.0 document that writes it.
fn const_as_enum(value: &mut Value) {
    if let Some(items) = value.as_array_mut() {
        for item in items.as_mut_slice() {
            const_as_enum(item);
        }
        return;
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    if let Some(constant) = object.remove(&"const") {
        object.insert("enum", Value::from(vec![constant]));
    }
    for (_, member) in object.iter_mut() {
        const_as_enum(member);
    }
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
    /// The member that wraps the message (`; <member>=<root heading>`), if the row names one.
    wrapper: Option<String>,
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
    } else {
        trimmed
            .strip_prefix("* ")
            .or_else(|| trimmed.strip_prefix("- "))?
            .trim_start()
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
    // A top-level member the root section does not document, linked to the root itself, wraps the
    // message the root documents.
    let mut wrappers = links
        .iter()
        .filter(|(path, target)| {
            !path.contains('.')
                && target.as_str() == root
                && !all
                    .get(root)
                    .is_some_and(|names| names.contains(path.as_str()))
        })
        .map(|(path, _)| path.clone());
    let wrapper = wrappers.next();
    if let Some(second) = wrappers.next() {
        return Err(SpecError::new(format!(
            "{name}: `{pointer}` wraps the message in two members (`{}` and `{second}`)",
            wrapper.unwrap_or_default()
        )));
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
        wrapper,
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
        match &self.wrapper {
            None => self.walk(instance, "", &self.root, "", &mut out),
            Some(wrapper) => match instance.as_object() {
                Some(object) if object.get(&wrapper.as_str()).is_some() => {
                    for (key, member) in object.iter() {
                        if key == wrapper.as_str() {
                            self.walk(member, wrapper, &self.root, "", &mut out);
                        } else {
                            out.push(format!(
                                "`{key}` is not `{wrapper}`, the one member that wraps `{}`",
                                self.root
                            ));
                        }
                    }
                }
                _ => out.push(format!(
                    "the message is not wrapped in `{wrapper}`, the member that wraps `{}`",
                    self.root
                )),
            },
        }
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

// ---------------------------------------------------------------------------------------------
// The `proto` reader: independent of any plane's generated types or translation code.
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
struct ProtoField {
    name: String,
    json_name: String,
    number: u32,
    ty: String,
    repeated: bool,
    map_key: Option<String>,
    required: bool,
    oneof: Option<String>,
}

#[derive(Debug)]
enum ProtoType {
    Message {
        fields: Vec<ProtoField>,
        names: BTreeMap<String, usize>,
        numbers: BTreeMap<u32, usize>,
    },
    Enum(BTreeMap<String, i32>),
}

/// A pinned proto3 message checked in its ProtoJSON representation.
#[derive(Debug)]
pub struct ProtoShape {
    label: String,
    root: String,
    types: BTreeMap<String, ProtoType>,
    envelope: Option<ProtoEnvelope>,
}

#[derive(Debug)]
enum ProtoEnvelope {
    Request(String),
    Result,
}

impl ProtoEnvelope {
    fn payload<'v>(&self, instance: &'v Value) -> Result<&'v Value, String> {
        let object = instance
            .as_object()
            .ok_or_else(|| "JSON-RPC: expected an object".to_owned())?;
        if instance["jsonrpc"].as_str() != Some("2.0") {
            return Err("JSON-RPC: jsonrpc must be 2.0".to_owned());
        }
        let id = object
            .get(&"id")
            .ok_or_else(|| "JSON-RPC: missing id".to_owned())?;
        if !(id.as_str().is_some()
            || id.is_null()
            || (id.is_number() && proto_integer(id).is_some()))
        {
            return Err("JSON-RPC: id must be a string, integer or null".to_owned());
        }
        let (member, allowed): (&str, &[&str]) = match self {
            Self::Request(method) => {
                if instance["method"].as_str() != Some(method.as_str()) {
                    return Err(format!("JSON-RPC: expected method {method}"));
                }
                ("params", &["jsonrpc", "id", "method", "params"])
            }
            Self::Result => ("result", &["jsonrpc", "id", "result"]),
        };
        for (name, _) in object.iter() {
            if !allowed.contains(&name) {
                return Err(format!("JSON-RPC: unexpected envelope member {name}"));
            }
        }
        object
            .get(&member)
            .ok_or_else(|| format!("JSON-RPC: missing {member}"))
    }
}

struct ProtoReader<'a> {
    tokens: Vec<&'a str>,
    at: usize,
    types: BTreeMap<String, ProtoType>,
}

fn proto_tokens(document: &str) -> Result<Vec<&str>, SpecError> {
    let bytes = document.as_bytes();
    let mut at = 0;
    let mut tokens = Vec::new();
    while at < bytes.len() {
        let start = at;
        match bytes[at] {
            b if b.is_ascii_whitespace() => at += 1,
            b'/' if bytes.get(at + 1) == Some(&b'/') => {
                at += 2;
                while at < bytes.len() && bytes[at] != b'\n' {
                    at += 1;
                }
            }
            b'/' if bytes.get(at + 1) == Some(&b'*') => {
                let end = document[at + 2..]
                    .find("*/")
                    .ok_or_else(|| SpecError::new("proto: unclosed comment"))?;
                at += end + 4;
            }
            quote @ (b'"' | b'\'') => {
                at += 1;
                while at < bytes.len() && bytes[at] != quote {
                    at += if bytes[at] == b'\\' { 2 } else { 1 };
                }
                if at >= bytes.len() {
                    return Err(SpecError::new("proto: unclosed string"));
                }
                at += 1;
                tokens.push(&document[start..at]);
            }
            b if b.is_ascii_alphanumeric() || b"_.-".contains(&b) => {
                at += 1;
                while at < bytes.len()
                    && (bytes[at].is_ascii_alphanumeric() || b"_.-".contains(&bytes[at]))
                {
                    at += 1;
                }
                tokens.push(&document[start..at]);
            }
            b if b"{}[]=;(),<>:".contains(&b) => {
                at += 1;
                tokens.push(&document[start..at]);
            }
            _ => return Err(SpecError::new(format!("proto: invalid token at byte {at}"))),
        }
    }
    Ok(tokens)
}

impl<'a> ProtoReader<'a> {
    fn take(&mut self) -> Result<&'a str, SpecError> {
        let token = self
            .tokens
            .get(self.at)
            .copied()
            .ok_or_else(|| SpecError::new("proto: unexpected end of document"))?;
        self.at += 1;
        Ok(token)
    }

    fn want(&mut self, expected: &str) -> Result<(), SpecError> {
        let got = self.take()?;
        if got == expected {
            Ok(())
        } else {
            Err(SpecError::new(format!(
                "proto: expected {expected}, got {got}"
            )))
        }
    }

    fn peek(&self) -> Option<&'a str> {
        self.tokens.get(self.at).copied()
    }

    fn identifier(&mut self) -> Result<String, SpecError> {
        let token = self.take()?;
        if token
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            Ok(token.to_owned())
        } else {
            Err(SpecError::new(format!("proto: invalid identifier {token}")))
        }
    }

    fn group(&mut self, close: &str) -> Result<(), SpecError> {
        loop {
            match self.take()? {
                token if token == close => return Ok(()),
                "{" => self.group("}")?,
                "[" => self.group("]")?,
                "(" => self.group(")")?,
                "}" | "]" | ")" => return Err(SpecError::new("proto: mismatched delimiter")),
                _ => {}
            }
        }
    }

    // Options, reserved declarations and service bodies do not define JSON message members.
    fn declaration(&mut self, block: bool) -> Result<(), SpecError> {
        loop {
            match self.take()? {
                ";" => return Ok(()),
                "{" => {
                    self.group("}")?;
                    if block {
                        if self.peek() == Some(";") {
                            self.at += 1;
                        }
                        return Ok(());
                    }
                }
                "[" => self.group("]")?,
                "(" => self.group(")")?,
                "}" => return Err(SpecError::new("proto: missing semicolon")),
                _ => {}
            }
        }
    }

    fn field(&mut self, oneof: Option<&str>) -> Result<ProtoField, SpecError> {
        let first = self.take()?;
        let repeated = first == "repeated";
        let ty = if repeated || first == "optional" {
            self.take()?
        } else {
            first
        };
        let (map_key, ty) = if ty == "map" {
            self.want("<")?;
            let key = self.take()?.to_owned();
            self.want(",")?;
            let ty = self.take()?.to_owned();
            self.want(">")?;
            (Some(key), ty)
        } else {
            (None, ty.to_owned())
        };
        if oneof.is_some() && (repeated || first == "optional" || map_key.is_some()) {
            return Err(SpecError::new("proto: a oneof field is singular"));
        }
        let name = self.identifier()?;
        self.want("=")?;
        let number = self
            .take()?
            .parse::<u32>()
            .map_err(|_| SpecError::new("proto: invalid field number"))?;
        if number == 0 || number >= 1 << 29 || (19000..=19999).contains(&number) {
            return Err(SpecError::new("proto: invalid field number"));
        }
        let options = self.at;
        if self.peek() == Some("[") {
            self.at += 1;
            self.group("]")?;
        }
        let options = &self.tokens[options..self.at];
        let required = options
            .windows(5)
            .any(|w| w == ["(", "google.api.field_behavior", ")", "=", "REQUIRED"]);
        let mut json_name = String::new();
        let mut upper = false;
        for ch in name.chars() {
            if ch == '_' {
                upper = true;
            } else {
                json_name.push(if upper { ch.to_ascii_uppercase() } else { ch });
                upper = false;
            }
        }
        for option in options.windows(3) {
            if option[0] == "json_name" && option[1] == "=" {
                let parsed = json::parse_value(option[2].as_bytes())
                    .map_err(|_| SpecError::new("proto: invalid json_name string"))?;
                parsed
                    .as_str()
                    .ok_or_else(|| SpecError::new("proto: json_name is a string"))?
                    .clone_into(&mut json_name);
            }
        }
        self.want(";")?;
        Ok(ProtoField {
            name,
            json_name,
            number,
            ty,
            repeated,
            map_key,
            required,
            oneof: oneof.map(str::to_owned),
        })
    }

    fn definition(&mut self, scope: &str, enumeration: bool) -> Result<(), SpecError> {
        let name = self.identifier()?;
        let full = if scope.is_empty() {
            name
        } else {
            format!("{scope}.{name}")
        };
        self.want("{")?;
        let mut fields = Vec::new();
        let mut variants = BTreeMap::new();
        let mut groups = BTreeSet::new();
        while self.peek() != Some("}") {
            match self.peek() {
                Some("option" | "reserved") => {
                    self.at += 1;
                    self.declaration(false)?;
                }
                Some("message" | "enum") if !enumeration => {
                    let enumeration = self.take()? == "enum";
                    self.definition(&full, enumeration)?;
                }
                Some("oneof") if !enumeration => {
                    self.at += 1;
                    let group = self.identifier()?;
                    if !groups.insert(group.clone()) {
                        return Err(SpecError::new("proto: duplicate oneof"));
                    }
                    self.want("{")?;
                    while self.peek() != Some("}") {
                        if self.peek() == Some("option") {
                            self.at += 1;
                            self.declaration(false)?;
                        } else {
                            fields.push(self.field(Some(&group))?);
                        }
                    }
                    self.want("}")?;
                }
                Some(";") => self.at += 1,
                _ if enumeration => {
                    let variant = self.identifier()?;
                    if variants.contains_key(&variant) {
                        return Err(SpecError::new("proto: duplicate enum name"));
                    }
                    self.want("=")?;
                    let number = self
                        .take()?
                        .parse::<i32>()
                        .map_err(|_| SpecError::new("proto: invalid enum number"))?;
                    variants.insert(variant, number);
                    if self.peek() == Some("[") {
                        self.at += 1;
                        self.group("]")?;
                    }
                    self.want(";")?;
                }
                _ => fields.push(self.field(None)?),
            }
        }
        self.want("}")?;
        let definition = if enumeration {
            ProtoType::Enum(variants)
        } else {
            let mut names = BTreeMap::new();
            let mut numbers = BTreeMap::new();
            for (index, field) in fields.iter().enumerate() {
                if numbers.insert(field.number, index).is_some() {
                    return Err(SpecError::new("proto: duplicate field number"));
                }
                for alias in [&field.name, &field.json_name] {
                    if names
                        .insert(alias.clone(), index)
                        .is_some_and(|old| old != index)
                    {
                        return Err(SpecError::new("proto: ambiguous JSON field name"));
                    }
                }
            }
            ProtoType::Message {
                fields,
                names,
                numbers,
            }
        };
        if self.types.insert(full, definition).is_some() {
            return Err(SpecError::new("proto: duplicate type"));
        }
        Ok(())
    }
}

fn proto_builtin(ty: &str) -> bool {
    matches!(
        ty,
        "string"
            | "bytes"
            | "bool"
            | "double"
            | "float"
            | "int32"
            | "uint32"
            | "sint32"
            | "fixed32"
            | "sfixed32"
            | "int64"
            | "uint64"
            | "sint64"
            | "fixed64"
            | "sfixed64"
            | "google.protobuf.Struct"
            | "google.protobuf.Value"
            | "google.protobuf.Empty"
            | "google.protobuf.Timestamp"
    )
}

fn proto_resolve(types: &BTreeMap<String, ProtoType>, scope: &str, ty: &str) -> Option<String> {
    if ty.starts_with('.') || proto_builtin(ty) {
        let absolute = ty.trim_start_matches('.');
        return (proto_builtin(absolute) || types.contains_key(absolute))
            .then(|| absolute.to_owned());
    }
    let mut scope = scope;
    loop {
        let name = if scope.is_empty() {
            ty.to_owned()
        } else {
            format!("{scope}.{ty}")
        };
        if types.contains_key(&name) {
            return Some(name);
        }
        if scope.is_empty() {
            return None;
        }
        scope = scope.rsplit_once('.').map_or("", |(parent, _)| parent);
    }
}

/// Read a message named by `pointer` from a pinned proto3 document.
///
/// # Errors
/// Malformed declarations, unknown message names, or unresolved imported field types.
pub fn proto(name: &str, bytes: &[u8], pointer: &str) -> Result<ProtoShape, SpecError> {
    let (message, envelope) = match pointer.split_once(';') {
        None => (pointer, None),
        Some((message, "jsonrpc=result")) => (message, Some(ProtoEnvelope::Result)),
        Some((message, binding)) => {
            let method = binding
                .strip_prefix("jsonrpc=request:")
                .filter(|method| !method.is_empty() && !method.contains([';', ' ', '\t', '\n']))
                .ok_or_else(|| {
                    SpecError::new(format!("{name}: invalid proto envelope {binding}"))
                })?;
            (message, Some(ProtoEnvelope::Request(method.to_owned())))
        }
    };
    let mut reader = ProtoReader {
        tokens: proto_tokens(text(name, bytes)?)?,
        at: 0,
        types: BTreeMap::new(),
    };
    reader.want("syntax")?;
    reader.want("=")?;
    if !matches!(reader.take()?, "\"proto3\"" | "'proto3'") {
        return Err(SpecError::new(format!("{name}: expected proto3 syntax")));
    }
    reader.want(";")?;
    let mut package = String::new();
    while let Some(token) = reader.peek() {
        reader.at += 1;
        match token {
            "package" => {
                reader.take()?.clone_into(&mut package);
                reader.want(";")?;
            }
            "message" | "enum" => reader.definition(&package, token == "enum")?,
            "import" | "option" => reader.declaration(false)?,
            "service" => reader.declaration(true)?,
            ";" => {}
            other => {
                return Err(SpecError::new(format!(
                    "{name}: unsupported proto declaration {other}"
                )))
            }
        }
    }
    let root = proto_resolve(&reader.types, &package, message)
        .filter(|root| matches!(reader.types.get(root), Some(ProtoType::Message { .. })))
        .ok_or_else(|| SpecError::new(format!("{name}: message `{pointer}` names nothing")))?;
    let mut resolved = BTreeMap::new();
    for (scope, definition) in &reader.types {
        if let ProtoType::Message { fields, .. } = definition {
            for (index, field) in fields.iter().enumerate() {
                let ty = proto_resolve(&reader.types, scope, &field.ty).ok_or_else(|| {
                    SpecError::new(format!("{name}: unresolved type {} in {scope}", field.ty))
                })?;
                if let Some(key) = &field.map_key {
                    if !matches!(
                        key.as_str(),
                        "string"
                            | "bool"
                            | "int32"
                            | "uint32"
                            | "sint32"
                            | "fixed32"
                            | "sfixed32"
                            | "int64"
                            | "uint64"
                            | "sint64"
                            | "fixed64"
                            | "sfixed64"
                    ) {
                        return Err(SpecError::new(format!(
                            "{name}: invalid map key type {key}"
                        )));
                    }
                }
                resolved.insert((scope.clone(), index), ty);
            }
        }
    }
    for (scope, definition) in &mut reader.types {
        if let ProtoType::Message { fields, .. } = definition {
            for (index, field) in fields.iter_mut().enumerate() {
                field.ty = resolved
                    .remove(&(scope.clone(), index))
                    .expect("resolved every field");
            }
        }
    }
    Ok(ProtoShape {
        label: format!("{name}#{pointer}"),
        root,
        types: reader.types,
        envelope,
    })
}

// Decimal/exponent integer spellings are accepted by ProtoJSON, including quoted 64-bit values.
// Accumulate in i128 so the signed and unsigned 64-bit boundaries remain exact.
fn proto_integer(value: &Value) -> Option<i128> {
    let owned;
    let text = if let Some(text) = value.as_str() {
        text
    } else {
        if !value.is_number() {
            return None;
        }
        owned = value.to_string();
        &owned
    };
    let (mantissa, exponent) = text.split_once(['e', 'E']).unwrap_or((text, "0"));
    let exponent = exponent.parse::<i32>().ok()?;
    let negative = mantissa.starts_with('-');
    let mantissa = mantissa.strip_prefix(['-', '+']).unwrap_or(mantissa);
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if whole.is_empty()
        || (mantissa.contains('.') && fraction.is_empty())
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let mut digits = format!("{whole}{fraction}");
    let mut shift = exponent.checked_sub(i32::try_from(fraction.len()).ok()?)?;
    while digits.ends_with('0') {
        digits.pop();
        shift = shift.checked_add(1)?;
    }
    if digits.is_empty() {
        return Some(0);
    }
    let shift = u32::try_from(shift).ok()?;
    let integer = digits
        .parse::<i128>()
        .ok()?
        .checked_mul(10i128.checked_pow(shift)?)?;
    if negative {
        integer.checked_neg()
    } else {
        Some(integer)
    }
}

fn proto_timestamp(text: &str) -> bool {
    let Some((date, time)) = text.split_once(['T', 't']) else {
        return false;
    };
    let date: Vec<_> = date.split('-').collect();
    if date.len() != 3 || date[0].len() != 4 || date[1].len() != 2 || date[2].len() != 2 {
        return false;
    }
    let number = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| s.parse::<u32>().ok())
            .flatten()
    };
    let (Some(year), Some(month), Some(day)) = (number(date[0]), number(date[1]), number(date[2]))
    else {
        return false;
    };
    let days = match month {
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => return false,
    };
    if year == 0 || day == 0 || day > days {
        return false;
    }
    let clock = if let Some(clock) = time.strip_suffix(['Z', 'z']) {
        clock
    } else {
        let Some(at) = time.find(['+', '-']) else {
            return false;
        };
        let offset = &time[at + 1..];
        let Some((hours, minutes)) = offset.split_once(':') else {
            return false;
        };
        if hours.len() != 2
            || minutes.len() != 2
            || !number(hours).is_some_and(|n| n < 24)
            || !number(minutes).is_some_and(|n| n < 60)
        {
            return false;
        }
        &time[..at]
    };
    let (clock, fraction) = match clock.split_once('.') {
        Some((clock, fraction)) if !fraction.is_empty() => (clock, fraction),
        Some(_) => return false,
        None => (clock, ""),
    };
    if fraction.len() > 9 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let parts: Vec<_> = clock.split(':').collect();
    parts.len() == 3
        && parts.iter().all(|s| s.len() == 2)
        && number(parts[0]).is_some_and(|n| n < 24)
        && number(parts[1]).is_some_and(|n| n < 60)
        && number(parts[2]).is_some_and(|n| n < 60)
}

// Gregorian days before January 1; the protobuf Timestamp epoch is January 1, 1970.
fn proto_year_days(year: i64) -> i64 {
    let prior = year - 1;
    prior * 365 + prior / 4 - prior / 100 + prior / 400
}

fn proto_month_days(year: i64, month: i64) -> i64 {
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => 31,
    }
}

fn proto_timestamp_parts(text: &str) -> Result<(i64, u64), String> {
    if !proto_timestamp(text) {
        return Err("invalid Timestamp".into());
    }
    let number = |s: &str| {
        s.parse::<i64>()
            .map_err(|_| "invalid Timestamp number".to_owned())
    };
    let year = number(&text[..4])?;
    let month = number(&text[5..7])?;
    let day = number(&text[8..10])?;
    let mut days = proto_year_days(year) - proto_year_days(1970) + day - 1;
    for prior in 1..month {
        days += proto_month_days(year, prior);
    }
    let mut seconds = days * 86400
        + number(&text[11..13])? * 3600
        + number(&text[14..16])? * 60
        + number(&text[17..19])?;
    let tail = &text[19..];
    let (clock_tail, offset) = if let Some(at) = tail.find(['+', '-']) {
        (&tail[..at], Some(&tail[at..]))
    } else {
        (tail.trim_end_matches(['Z', 'z']), None)
    };
    let nanos = if let Some(fraction) = clock_tail.strip_prefix('.') {
        fraction
            .parse::<u64>()
            .map_err(|_| "invalid Timestamp fraction")?
            * 10u64.pow(9 - fraction.len() as u32)
    } else {
        0
    };
    if let Some(offset) = offset {
        let magnitude = number(&offset[1..3])? * 3600 + number(&offset[4..6])? * 60;
        seconds -= if offset.starts_with('+') {
            magnitude
        } else {
            -magnitude
        };
    }
    proto_timestamp_bounds(seconds, nanos)?;
    Ok((seconds, nanos))
}

fn proto_timestamp_bounds(seconds: i64, nanos: u64) -> Result<(), String> {
    let epoch = proto_year_days(1970);
    if seconds < (proto_year_days(1) - epoch) * 86400
        || seconds >= (proto_year_days(10000) - epoch) * 86400
        || nanos >= 1_000_000_000
    {
        return Err("Timestamp outside protobuf range".into());
    }
    Ok(())
}

fn proto_timestamp_text(seconds: i64, nanos: u64) -> Result<String, String> {
    proto_timestamp_bounds(seconds, nanos)?;
    let days = seconds.div_euclid(86400) + proto_year_days(1970);
    let mut low = 1;
    let mut high = 10000;
    while low + 1 < high {
        let middle = (low + high) / 2;
        if proto_year_days(middle) <= days {
            low = middle;
        } else {
            high = middle;
        }
    }
    let year = low;
    let mut day = days - proto_year_days(year);
    let mut month = 1;
    while day >= proto_month_days(year, month) {
        day -= proto_month_days(year, month);
        month += 1;
    }
    let clock = seconds.rem_euclid(86400);
    let fraction = if nanos == 0 {
        String::new()
    } else if nanos.is_multiple_of(1_000_000) {
        format!(".{:03}", nanos / 1_000_000)
    } else if nanos.is_multiple_of(1000) {
        format!(".{:06}", nanos / 1000)
    } else {
        format!(".{nanos:09}")
    };
    Ok(format!(
        "{year:04}-{month:02}-{:02}T{:02}:{:02}:{:02}{fraction}Z",
        day + 1,
        clock / 3600,
        clock % 3600 / 60,
        clock % 60
    ))
}

impl ProtoShape {
    /// The document and qualified message name.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Check a ProtoJSON value against the pinned message definition.
    ///
    /// # Errors
    /// The first invalid member, with its path and expected type.
    pub fn check(&self, instance: &Value) -> Result<(), String> {
        let payload = match &self.envelope {
            Some(envelope) => envelope.payload(instance)?,
            None => instance,
        };
        self.value(&self.root, payload, "")
    }

    fn value(&self, ty: &str, value: &Value, path: &str) -> Result<(), String> {
        let invalid = || format!("{}: {path} is not {ty}", self.label);
        if let Some(definition) = self.types.get(ty) {
            match definition {
                ProtoType::Enum(names) => {
                    return if value.as_str().is_some_and(|v| names.contains_key(v))
                        || (value.is_number()
                            && proto_integer(value).is_some_and(|n| i32::try_from(n).is_ok()))
                    {
                        Ok(())
                    } else {
                        Err(invalid())
                    };
                }
                ProtoType::Message { fields, names, .. } => {
                    let object = value.as_object().ok_or_else(invalid)?;
                    let mut present = BTreeSet::new();
                    let mut groups = BTreeSet::new();
                    let mut spelled = BTreeSet::new();
                    for (name, value) in object.iter() {
                        let index = names.get(name).ok_or_else(|| {
                            format!("{}: {path}/{name} is not a documented member", self.label)
                        })?;
                        let field = &fields[*index];
                        if !spelled.insert(index) {
                            return Err(format!("{path}: duplicate aliases of {}", field.name));
                        }
                        if value.is_null()
                            && (field.ty != "google.protobuf.Value"
                                || field.repeated
                                || field.map_key.is_some())
                        {
                            continue;
                        }
                        present.insert(index);
                        if let Some(group) = &field.oneof {
                            if !groups.insert(group) {
                                return Err(format!(
                                    "{path}: more than one member of oneof {group}"
                                ));
                            }
                        }
                        let at = format!("{path}/{name}");
                        if let Some(key) = &field.map_key {
                            let map = value
                                .as_object()
                                .ok_or_else(|| format!("{at}: expected a map"))?;
                            for (name, entry) in map.iter() {
                                let map_key = if key == "bool" {
                                    match name {
                                        "true" => Value::from(true),
                                        "false" => Value::from(false),
                                        _ => return Err(format!("{at}: invalid boolean map key")),
                                    }
                                } else {
                                    Value::from(name)
                                };
                                self.value(key, &map_key, &at)?;
                                self.value(&field.ty, entry, &format!("{at}/{name}"))?;
                            }
                        } else if field.repeated {
                            let array = value
                                .as_array()
                                .ok_or_else(|| format!("{at}: expected repeated values"))?;
                            for (index, entry) in array.iter().enumerate() {
                                self.value(&field.ty, entry, &format!("{at}/{index}"))?;
                            }
                        } else {
                            self.value(&field.ty, value, &at)?;
                        }
                    }
                    for (index, field) in fields.iter().enumerate() {
                        if field.required && !present.contains(&index) {
                            return Err(format!("{path}: missing required {}", field.json_name));
                        }
                    }
                    return Ok(());
                }
            }
        }
        let valid = match ty {
            "string" => value.as_str().is_some(),
            "bool" => value.as_bool().is_some(),
            "bytes" => value.as_str().is_some_and(|text| {
                let bare = text.trim_end_matches('=');
                let padding = text.len() - bare.len();
                if padding > 2
                    || bare.len() % 4 == 1
                    || (padding != 0
                        && (!text.len().is_multiple_of(4) || bare.len().is_multiple_of(4)))
                    || !bare
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"+/-_".contains(&b))
                {
                    return false;
                }
                let standard = bare.replace('-', "+").replace('_', "/");
                busbar_contract::media::base64_decode(&standard).is_some()
            }),
            "int32" | "sint32" | "sfixed32" => {
                proto_integer(value).is_some_and(|n| i32::try_from(n).is_ok())
            }
            "uint32" | "fixed32" => proto_integer(value).is_some_and(|n| u32::try_from(n).is_ok()),
            "int64" | "sint64" | "sfixed64" => {
                proto_integer(value).is_some_and(|n| i64::try_from(n).is_ok())
            }
            "uint64" | "fixed64" => proto_integer(value).is_some_and(|n| u64::try_from(n).is_ok()),
            "double" | "float" => {
                matches!(value.as_str(), Some("NaN" | "Infinity" | "-Infinity"))
                    || value
                        .as_f64()
                        .or_else(|| value.as_str()?.parse().ok())
                        .is_some_and(|n| {
                            n.is_finite() && (ty == "double" || (n as f32).is_finite())
                        })
            }
            "google.protobuf.Value" => true,
            "google.protobuf.Struct" => value.is_object(),
            "google.protobuf.Empty" => value.as_object().is_some_and(|o| o.is_empty()),
            "google.protobuf.Timestamp" => value.as_str().is_some_and(proto_timestamp),
            _ => false,
        };
        if valid {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}

// The wire reader is independent of plane-generated bindings. Unknown fields are refused:
// otherwise check 4 could silently discard an invented upstream member before comparing facts.
fn proto_varint(mut n: u64, out: &mut Vec<u8>) {
    while n >= 128 {
        out.push((n as u8 & 127) | 128);
        n >>= 7;
    }
    out.push(n as u8);
}

fn proto_take_varint(input: &mut &[u8]) -> Result<u64, String> {
    let mut n = 0_u64;
    for shift in (0..70).step_by(7) {
        let (&byte, rest) = input.split_first().ok_or("truncated protobuf varint")?;
        *input = rest;
        if shift == 63 && byte > 1 {
            return Err("protobuf varint overflow".into());
        }
        n |= u64::from(byte & 127) << shift;
        if byte < 128 {
            return Ok(n);
        }
    }
    Err("protobuf varint overflow".into())
}

fn proto_take<'a>(input: &mut &'a [u8], count: usize) -> Result<&'a [u8], String> {
    let (value, rest) = input
        .split_at_checked(count)
        .ok_or("truncated protobuf field")?;
    *input = rest;
    Ok(value)
}

impl ProtoShape {
    /// Encode a checked ProtoJSON message using this document's field and enum numbers.
    /// JSON-RPC envelope shapes must first be read as plain message shapes for a framed RPC transport.
    ///
    /// # Errors
    /// Invalid ProtoJSON, a JSON-RPC shape, or a number not representable as a Value double.
    pub fn encode(&self, value: &Value) -> Result<Vec<u8>, String> {
        if self.envelope.is_some() {
            return Err("protobuf wire encoding requires a plain message shape".into());
        }
        self.check(value)?;
        let mut out = Vec::new();
        self.encode_message(&self.root, value, &mut out)?;
        Ok(out)
    }

    /// Decode wire fields into ProtoJSON, refusing undocumented fields before checking the shape.
    ///
    /// # Errors
    /// Malformed wire data, undocumented fields, or invalid messages.
    pub fn decode(&self, bytes: &[u8]) -> Result<Value, String> {
        if self.envelope.is_some() {
            return Err("protobuf wire decoding requires a plain message shape".into());
        }
        let mut value = self.decode_message(&self.root, bytes)?;
        self.wire_defaults(&self.root, &mut value)?;
        self.check(&value)?;
        Ok(value)
    }

    fn wire_kind(&self, ty: &str) -> u64 {
        match ty {
            "double" | "fixed64" | "sfixed64" => 1,
            "float" | "fixed32" | "sfixed32" => 5,
            "string" | "bytes" => 2,
            _ if matches!(self.types.get(ty), Some(ProtoType::Enum(_))) => 0,
            _ if self.types.contains_key(ty) || ty.starts_with("google.protobuf.") => 2,
            _ => 0,
        }
    }

    fn encode_field(
        &self,
        number: u32,
        ty: &str,
        value: &Value,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        let kind = self.wire_kind(ty);
        proto_varint(u64::from(number) << 3 | kind, out);
        match kind {
            2 => {
                let mut nested = Vec::new();
                let bytes = match ty {
                    "string" => value.as_str().ok_or("expected string")?.as_bytes(),
                    "bytes" => {
                        let text = value
                            .as_str()
                            .ok_or("expected bytes")?
                            .trim_end_matches('=')
                            .replace('-', "+")
                            .replace('_', "/");
                        nested.extend_from_slice(
                            &busbar_contract::media::base64_decode(&text)
                                .ok_or("invalid base64")?,
                        );
                        &nested
                    }
                    _ => {
                        self.encode_message(ty, value, &mut nested)?;
                        &nested
                    }
                };
                proto_varint(bytes.len() as u64, out);
                out.extend_from_slice(bytes);
            }
            1 | 5 => {
                let bits = match ty {
                    "double" | "float" => {
                        let n = value
                            .as_f64()
                            .or_else(|| match value.as_str()? {
                                "NaN" => Some(f64::NAN),
                                "Infinity" => Some(f64::INFINITY),
                                "-Infinity" => Some(f64::NEG_INFINITY),
                                text => text.parse().ok(),
                            })
                            .ok_or("expected float")?;
                        if ty == "float" {
                            u64::from((n as f32).to_bits())
                        } else {
                            n.to_bits()
                        }
                    }
                    _ => proto_integer(value).ok_or("expected fixed integer")? as u64,
                };
                out.extend_from_slice(&bits.to_le_bytes()[..if kind == 1 { 8 } else { 4 }]);
            }
            _ => {
                let n = match self.types.get(ty) {
                    Some(ProtoType::Enum(names)) if value.is_str() => i128::from(
                        *names
                            .get(value.as_str().ok_or("expected enum")?)
                            .ok_or("unknown enum")?,
                    ),
                    _ if ty == "bool" => i128::from(value.as_bool().ok_or("expected bool")?),
                    _ => proto_integer(value).ok_or("expected integer")?,
                };
                let n = if matches!(ty, "sint32" | "sint64") {
                    let signed = n as i64;
                    ((signed as u64) << 1) ^ ((signed >> 63) as u64)
                } else {
                    n as u64
                };
                proto_varint(n, out);
            }
        }
        Ok(())
    }

    fn encode_message(&self, ty: &str, value: &Value, out: &mut Vec<u8>) -> Result<(), String> {
        if ty.starts_with("google.protobuf.") {
            return self.encode_well_known(ty, value, out);
        }
        let Some(ProtoType::Message { fields, .. }) = self.types.get(ty) else {
            return Err(format!("no document-defined wire message for {ty}"));
        };
        let object = value.as_object().ok_or("expected message")?;
        for field in fields {
            let Some(value) = object
                .get(&field.json_name)
                .or_else(|| object.get(&field.name))
            else {
                continue;
            };
            if value.is_null()
                && (field.ty != "google.protobuf.Value"
                    || field.repeated
                    || field.map_key.is_some())
            {
                continue;
            }
            if let Some(key_ty) = &field.map_key {
                for (key, entry) in value.as_object().ok_or("expected map")?.iter() {
                    let key = if key_ty == "bool" {
                        Value::from(key == "true")
                    } else {
                        Value::from(key)
                    };
                    let mut wire = Vec::new();
                    self.encode_field(1, key_ty, &key, &mut wire)?;
                    self.encode_field(2, &field.ty, entry, &mut wire)?;
                    proto_varint(u64::from(field.number) << 3 | 2, out);
                    proto_varint(wire.len() as u64, out);
                    out.extend_from_slice(&wire);
                }
            } else if field.repeated {
                for entry in value.as_array().ok_or("expected repeated values")?.iter() {
                    self.encode_field(field.number, &field.ty, entry, out)?;
                }
            } else {
                self.encode_field(field.number, &field.ty, value, out)?;
            }
        }
        Ok(())
    }

    fn decode_field(&self, ty: &str, kind: u64, input: &mut &[u8]) -> Result<Value, String> {
        if self.wire_kind(ty) != kind {
            return Err(format!("wrong wire type for {ty}"));
        }
        Ok(match kind {
            2 => {
                let count = usize::try_from(proto_take_varint(input)?)
                    .map_err(|_| "protobuf length overflow")?;
                let bytes = proto_take(input, count)?;
                match ty {
                    "string" => Value::from(
                        std::str::from_utf8(bytes).map_err(|_| "protobuf string is not UTF-8")?,
                    ),
                    "bytes" => Value::from(busbar_contract::media::base64_encode(bytes).as_str()),
                    _ => self.decode_message(ty, bytes)?,
                }
            }
            1 | 5 => {
                let mut bits = [0_u8; 8];
                let width = if kind == 1 { 8 } else { 4 };
                bits[..width].copy_from_slice(proto_take(input, width)?);
                let n = u64::from_le_bytes(bits);
                match ty {
                    "double" | "float" => {
                        let n = if ty == "float" {
                            f64::from(f32::from_bits(n as u32))
                        } else {
                            f64::from_bits(n)
                        };
                        if n.is_nan() {
                            Value::from("NaN")
                        } else if n == f64::INFINITY {
                            Value::from("Infinity")
                        } else if n == f64::NEG_INFINITY {
                            Value::from("-Infinity")
                        } else {
                            Value::new_f64(n).ok_or("double is not finite")?
                        }
                    }
                    "sfixed32" => Value::from(n as i32),
                    "sfixed64" => Value::from((n as i64).to_string().as_str()),
                    "fixed64" => Value::from(n.to_string().as_str()),
                    _ => Value::from(n as u32),
                }
            }
            _ => {
                let n = proto_take_varint(input)?;
                match self.types.get(ty) {
                    Some(ProtoType::Enum(names)) => {
                        let number = n as i32;
                        names
                            .iter()
                            .find(|(_, value)| **value == number)
                            .map_or_else(
                                || Value::from(number),
                                |(name, _)| Value::from(name.as_str()),
                            )
                    }
                    _ => match ty {
                        "bool" => Value::from(n != 0),
                        "int32" => Value::from(n as i32),
                        "uint32" => Value::from(n as u32),
                        "sint32" => Value::from(((n >> 1) as i32) ^ -((n & 1) as i32)),
                        "sint64" => Value::from(
                            (((n >> 1) as i64) ^ -((n & 1) as i64)).to_string().as_str(),
                        ),
                        "int64" => Value::from((n as i64).to_string().as_str()),
                        "uint64" => Value::from(n.to_string().as_str()),
                        _ => return Err(format!("no wire scalar for {ty}")),
                    },
                }
            }
        })
    }

    fn decode_message(&self, ty: &str, mut input: &[u8]) -> Result<Value, String> {
        if ty.starts_with("google.protobuf.") {
            return self.decode_well_known(ty, input);
        }
        let Some(ProtoType::Message {
            fields, numbers, ..
        }) = self.types.get(ty)
        else {
            return Err(format!("no document-defined wire message for {ty}"));
        };
        let mut object = Map::new();
        // Keep message field presence until repeated wire occurrences have merged.
        let mut messages: BTreeMap<u32, Vec<&[u8]>> = BTreeMap::new();
        while !input.is_empty() {
            let tag = proto_take_varint(&mut input)?;
            let number = u32::try_from(tag >> 3).map_err(|_| "protobuf field number overflow")?;
            let kind = tag & 7;
            let field = numbers
                .get(&number)
                .map(|index| &fields[*index])
                .ok_or_else(|| format!("{ty}: undocumented wire field {number}"))?;
            if let Some(key_ty) = &field.map_key {
                if kind != 2 {
                    return Err("map entry is not length-delimited".into());
                }
                let count = usize::try_from(proto_take_varint(&mut input)?)
                    .map_err(|_| "protobuf length overflow")?;
                let mut entry = proto_take(&mut input, count)?;
                let mut key = None;
                let mut value = None;
                while !entry.is_empty() {
                    let tag = proto_take_varint(&mut entry)?;
                    match tag >> 3 {
                        1 => key = Some(self.decode_field(key_ty, tag & 7, &mut entry)?),
                        2 => value = Some(self.decode_field(&field.ty, tag & 7, &mut entry)?),
                        _ => return Err("undocumented protobuf map entry field".into()),
                    }
                }
                let key = match key {
                    Some(key) => key,
                    None => self.wire_default(key_ty)?,
                };
                let key = if let Some(text) = key.as_str() {
                    text.to_owned()
                } else {
                    json::to_string(&key).map_err(|e| e.to_string())?
                };
                let mut map = object
                    .remove(&field.json_name)
                    .unwrap_or_else(|| Value::from(Map::new()));
                map.as_object_mut().ok_or("expected map")?.insert(
                    &key,
                    match value {
                        Some(value) => value,
                        None => self.wire_default(&field.ty)?,
                    },
                );
                object.insert(&field.json_name, map);
            } else {
                if field.repeated {
                    let mut entries = object
                        .remove(&field.json_name)
                        .unwrap_or_else(|| Value::from(Vec::<Value>::new()));
                    let array = entries.as_array_mut().ok_or("expected repeated values")?;
                    if kind == 2 && self.wire_kind(&field.ty) != 2 {
                        let count = usize::try_from(proto_take_varint(&mut input)?)
                            .map_err(|_| "protobuf length overflow")?;
                        let mut packed = proto_take(&mut input, count)?;
                        while !packed.is_empty() {
                            array.push(self.decode_field(
                                &field.ty,
                                self.wire_kind(&field.ty),
                                &mut packed,
                            )?);
                        }
                    } else {
                        array.push(self.decode_field(&field.ty, kind, &mut input)?);
                    }
                    object.insert(&field.json_name, entries);
                } else {
                    if let Some(group) = &field.oneof {
                        for other in fields.iter().filter(|other| {
                            other.oneof.as_ref() == Some(group) && other.number != field.number
                        }) {
                            object.remove(&other.json_name);
                            messages.remove(&other.number);
                        }
                    }
                    if kind == 2
                        && (matches!(self.types.get(&field.ty), Some(ProtoType::Message { .. }))
                            || field.ty.starts_with("google.protobuf."))
                    {
                        let count = usize::try_from(proto_take_varint(&mut input)?)
                            .map_err(|_| "protobuf length overflow")?;
                        messages
                            .entry(field.number)
                            .or_default()
                            .push(proto_take(&mut input, count)?);
                        continue;
                    }
                    let value = self.decode_field(&field.ty, kind, &mut input)?;
                    object.insert(&field.json_name, value);
                }
            }
        }
        for (number, parts) in messages {
            let field = &fields[*numbers.get(&number).ok_or("undocumented message")?];
            let value = if parts.len() == 1 {
                self.decode_message(&field.ty, parts[0])?
            } else {
                self.decode_message(&field.ty, &parts.concat())?
            };
            object.insert(&field.json_name, value);
        }
        Ok(Value::from(object))
    }

    fn wire_defaults(&self, ty: &str, value: &mut Value) -> Result<(), String> {
        let Some(ProtoType::Message { fields, .. }) = self.types.get(ty) else {
            return Ok(());
        };
        let object = value.as_object_mut().ok_or("expected message")?;
        for field in fields {
            if let Some(value) = object.get_mut(&field.json_name) {
                if field.repeated {
                    for entry in value
                        .as_array_mut()
                        .ok_or("expected repeated values")?
                        .iter_mut()
                    {
                        self.wire_defaults(&field.ty, entry)?;
                    }
                } else if field.map_key.is_some() {
                    for (_, entry) in value.as_object_mut().ok_or("expected map")?.iter_mut() {
                        self.wire_defaults(&field.ty, entry)?;
                    }
                } else {
                    self.wire_defaults(&field.ty, value)?;
                }
            } else if field.required {
                let default = if field.repeated {
                    Value::from(Vec::<Value>::new())
                } else if field.map_key.is_some() {
                    Value::from(Map::new())
                } else if matches!(self.types.get(&field.ty), Some(ProtoType::Message { .. })) {
                    continue;
                } else {
                    self.wire_default(&field.ty)?
                };
                object.insert(&field.json_name, default);
            }
        }
        Ok(())
    }

    fn encode_well_known(&self, ty: &str, value: &Value, out: &mut Vec<u8>) -> Result<(), String> {
        match ty {
            "google.protobuf.Empty" => {
                if !value.as_object().is_some_and(|object| object.is_empty()) {
                    return Err("expected Empty object".into());
                }
            }
            "google.protobuf.Struct" => {
                for (key, value) in value.as_object().ok_or("expected Struct object")?.iter() {
                    let mut entry = Vec::new();
                    self.encode_field(1, "string", &Value::from(key), &mut entry)?;
                    self.encode_field(2, "google.protobuf.Value", value, &mut entry)?;
                    proto_varint(10, out); // Struct.fields: map<string, Value>, field 1.
                    proto_varint(entry.len() as u64, out);
                    out.extend_from_slice(&entry);
                }
            }
            "google.protobuf.Value" => {
                if value.is_null() {
                    self.encode_field(1, "int32", &Value::from(0), out)?;
                } else if value.is_number() {
                    let number = value
                        .as_f64()
                        .filter(|n| n.is_finite())
                        .ok_or("Value number is not finite")?;
                    self.encode_field(
                        2,
                        "double",
                        &Value::new_f64(number).ok_or("Value number is not finite")?,
                        out,
                    )?;
                } else if value.is_str() {
                    self.encode_field(3, "string", value, out)?;
                } else if value.as_bool().is_some() {
                    self.encode_field(4, "bool", value, out)?;
                } else if value.is_object() {
                    self.encode_field(5, "google.protobuf.Struct", value, out)?;
                } else {
                    let mut list = Vec::new();
                    for entry in value.as_array().ok_or("expected Value array")?.iter() {
                        self.encode_field(1, "google.protobuf.Value", entry, &mut list)?;
                    }
                    proto_varint(50, out); // Value.list_value: ListValue, field 6.
                    proto_varint(list.len() as u64, out);
                    out.extend_from_slice(&list);
                }
            }
            "google.protobuf.Timestamp" => {
                let (seconds, nanos) =
                    proto_timestamp_parts(value.as_str().ok_or("expected Timestamp string")?)?;
                if seconds != 0 {
                    self.encode_field(1, "int64", &Value::from(seconds.to_string().as_str()), out)?;
                }
                if nanos != 0 {
                    self.encode_field(2, "int32", &Value::from(nanos), out)?;
                }
            }
            _ => return Err(format!("unsupported well-known type {ty}")),
        }
        Ok(())
    }

    fn decode_well_known(&self, ty: &str, mut input: &[u8]) -> Result<Value, String> {
        match ty {
            "google.protobuf.Empty" if input.is_empty() => Ok(Value::from(Map::new())),
            "google.protobuf.Struct" => {
                let mut object = Map::new();
                while !input.is_empty() {
                    if proto_take_varint(&mut input)? != 10 {
                        return Err("undocumented Struct field".into());
                    }
                    let count = usize::try_from(proto_take_varint(&mut input)?)
                        .map_err(|_| "protobuf length overflow")?;
                    let mut entry = proto_take(&mut input, count)?;
                    let mut key = Value::from("");
                    let mut value = Value::default();
                    while !entry.is_empty() {
                        match proto_take_varint(&mut entry)? {
                            10 => key = self.decode_field("string", 2, &mut entry)?,
                            18 => {
                                value = self.decode_field("google.protobuf.Value", 2, &mut entry)?
                            }
                            _ => return Err("undocumented Struct map entry field".into()),
                        }
                    }
                    object.insert(key.as_str().ok_or("expected Struct key")?, value);
                }
                Ok(Value::from(object))
            }
            "google.protobuf.Value" => {
                let mut value = None;
                while !input.is_empty() {
                    value = Some(match proto_take_varint(&mut input)? {
                        8 => {
                            if proto_take_varint(&mut input)? != 0 {
                                return Err("unknown NullValue enum".into());
                            }
                            Value::default()
                        }
                        17 => {
                            let number = self.decode_field("double", 1, &mut input)?;
                            if !number.is_number() {
                                return Err("Value number is not finite".into());
                            }
                            number
                        }
                        26 => self.decode_field("string", 2, &mut input)?,
                        32 => self.decode_field("bool", 0, &mut input)?,
                        42 => {
                            let mut next =
                                self.decode_field("google.protobuf.Struct", 2, &mut input)?;
                            if let Some(mut previous) = value.take().filter(Value::is_object) {
                                for (key, entry) in
                                    next.as_object_mut().ok_or("expected Struct")?.iter_mut()
                                {
                                    previous
                                        .as_object_mut()
                                        .ok_or("expected Struct")?
                                        .insert(key, entry.take());
                                }
                                previous
                            } else {
                                next
                            }
                        }
                        50 => {
                            let count = usize::try_from(proto_take_varint(&mut input)?)
                                .map_err(|_| "protobuf length overflow")?;
                            let mut list = proto_take(&mut input, count)?;
                            let mut entries = value
                                .take()
                                .filter(Value::is_array)
                                .and_then(Value::into_array)
                                .unwrap_or_default();
                            while !list.is_empty() {
                                if proto_take_varint(&mut list)? != 10 {
                                    return Err("undocumented ListValue field".into());
                                }
                                entries.push(self.decode_field(
                                    "google.protobuf.Value",
                                    2,
                                    &mut list,
                                )?);
                            }
                            Value::from(entries)
                        }
                        _ => return Err("undocumented Value field".into()),
                    });
                }
                value.ok_or_else(|| "Value has no kind".into())
            }
            "google.protobuf.Timestamp" => {
                let mut seconds = 0;
                let mut nanos = 0;
                while !input.is_empty() {
                    match proto_take_varint(&mut input)? {
                        8 => seconds = proto_take_varint(&mut input)? as i64,
                        16 => nanos = proto_take_varint(&mut input)?,
                        _ => return Err("undocumented Timestamp field".into()),
                    }
                }
                Ok(Value::from(proto_timestamp_text(seconds, nanos)?.as_str()))
            }
            _ => Err(format!("invalid well-known wire message {ty}")),
        }
    }

    fn wire_default(&self, ty: &str) -> Result<Value, String> {
        Ok(match self.types.get(ty) {
            Some(ProtoType::Message { .. }) => Value::from(Map::new()),
            Some(ProtoType::Enum(names)) => names
                .iter()
                .find(|(_, number)| **number == 0)
                .map_or_else(|| Value::from(0), |(name, _)| Value::from(name.as_str())),
            None => match ty {
                "google.protobuf.Struct" | "google.protobuf.Empty" => Value::from(Map::new()),
                "google.protobuf.Value" => Value::default(),
                "google.protobuf.Timestamp" => Value::from("1970-01-01T00:00:00Z"),
                "string" | "bytes" => Value::from(""),
                "bool" => Value::from(false),
                "int64" | "uint64" | "sint64" | "fixed64" | "sfixed64" => Value::from("0"),
                "double" | "float" => Value::new_f64(0.0).ok_or("no wire default for a float")?,
                "int32" | "uint32" | "sint32" | "fixed32" | "sfixed32" => Value::from(0),
                _ => return Err(format!("no wire default for {ty}")),
            },
        })
    }
}

/// A message shape read from a pinned document by one reader.
#[derive(Debug)]
pub enum Shape {
    Schema(SchemaShape),
    Members(MembersShape),
    Proto(ProtoShape),
}

impl Shape {
    /// Where the shape is defined.
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Shape::Schema(shape) => shape.label(),
            Shape::Members(shape) => shape.label(),
            Shape::Proto(shape) => shape.label(),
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
            Shape::Proto(shape) => shape.check(instance),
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
        "discovery" | "smithy" => idl::read(reader, name, bytes, pointer).map(Shape::Schema),
        "proto" => proto(name, bytes, pointer).map(Shape::Proto),
        other => Err(SpecError::new(format!(
            "{name}: no reader `{other}` in this harness (it reads `schema`, `members`, `discovery`, `smithy` and `proto`)"
        ))),
    }
}

/// Which message of a protocol a shape row defines.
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
    pub protocol: String,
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
        "protocol", "op", "kind", "document", "sha256", "reader", "pointer",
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
            protocol: name_column(FILE, line, "protocol", c[0])?,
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
                .entry((row.protocol.clone(), row.op.clone(), row.kind))
                .or_default()
                .push(shape);
        }
        Ok(shapes)
    }

    /// Whether a shape is defined for this message.
    #[must_use]
    pub fn has(&self, protocol: &str, op: &str, kind: MessageKind) -> bool {
        self.by
            .contains_key(&(protocol.to_owned(), op.to_owned(), kind))
    }

    /// `Ok(where)` when `instance` is an instance of one of the shapes defined for this message;
    /// else why not (a message no shape defines is refused).
    ///
    /// # Errors
    /// No shape for the message, or every shape's refusal.
    pub fn check(
        &self,
        protocol: &str,
        op: &str,
        kind: MessageKind,
        instance: &Value,
    ) -> Result<String, String> {
        let Some(shapes) = self.by.get(&(protocol.to_owned(), op.to_owned(), kind)) else {
            return Err(format!(
                "shapes.tsv defines no {} shape for {protocol} {op}",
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

    /// The pinned plain protobuf message for a wire operation.
    fn wire_shape(
        &self,
        protocol: &str,
        op: &str,
        kind: MessageKind,
    ) -> Result<&ProtoShape, String> {
        let key = (protocol.to_owned(), op.to_owned(), kind);
        let mut candidates =
            self.by
                .get(&key)
                .into_iter()
                .flatten()
                .filter_map(|shape| match shape {
                    Shape::Proto(proto) if proto.envelope.is_none() => Some(proto),
                    _ => None,
                });
        let shape = candidates.next().ok_or_else(|| {
            format!(
                "shapes.tsv defines no plain protobuf {} shape for {protocol} {op}",
                kind.word()
            )
        })?;
        if candidates.next().is_some() {
            return Err(format!(
                "ambiguous protobuf {} shape for {protocol} {op}",
                kind.word()
            ));
        }
        Ok(shape)
    }

    /// Encode ProtoJSON using the message's pinned protobuf document.
    ///
    /// # Errors
    /// Missing or ambiguous wire shape, or invalid ProtoJSON.
    pub fn encode_proto(
        &self,
        protocol: &str,
        op: &str,
        kind: MessageKind,
        message: &Value,
    ) -> Result<Vec<u8>, String> {
        self.wire_shape(protocol, op, kind)?.encode(message)
    }

    /// Decode protobuf bytes using the message's pinned document, checking its shape.
    ///
    /// # Errors
    /// Missing or ambiguous wire shape, malformed wire data, or an invalid message.
    pub fn decode_proto(
        &self,
        protocol: &str,
        op: &str,
        kind: MessageKind,
        bytes: &[u8],
    ) -> Result<Value, String> {
        self.wire_shape(protocol, op, kind)?.decode(bytes)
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
    /// The caller protocol's error kind (`invalid_request_error`, `INVALID_ARGUMENT`, ...).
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
    /// An `unheld` row (`expect` column; the cross-protocol unheld-verb ruling, point (ii)): a task verb whose
    /// prerequisite send the build refuses (it declares no carrier for the upstream's transport).
    /// `expect` is the refusal the verb itself is answered (the caller protocol's TaskNotFound): the
    /// engine's runner asserts the prerequisite refused with the pair's own row of the
    /// prerequisite's operation, then still sends the verb for a task no send created. Never
    /// served, and not a refused row of its own: a reader that judges only `expect` sees the verb's
    /// refusal, and its upstream is never reached.
    pub unheld: bool,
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
    let mut seen = std::collections::HashMap::new();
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
            ("refused" | "unheld", "-") => {
                return Err(SpecError::new(format!(
                    "{FILE}:{line}: a {} row states its refusal",
                    c[5]
                )))
            }
            ("refused" | "unheld", refusal) => {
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
                    "{FILE}:{line}: `{other}` is not served, refused or unheld"
                )))
            }
        };
        let cell = Cell {
            line,
            caller: name_column(FILE, line, "protocol", c[0])?,
            upstream: name_column(FILE, line, "protocol", c[1])?,
            op: name_column(FILE, line, "operation", c[2])?,
            mode,
            case: name_column(FILE, line, "case", c[4])?,
            expect,
            unheld: c[5] == "unheld",
        };
        let key = (
            cell.caller.clone(),
            cell.upstream.clone(),
            cell.op.clone(),
            cell.mode.word(),
            cell.case.clone(),
        );
        if let Some(line_of_twin) = seen.insert(key, cell.line) {
            return Err(SpecError::new(format!(
                "{FILE}:{line}: the cell of line {line_of_twin} again"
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

/// One fact of a case: where it sits in each protocol's envelope, and its value where spellings
/// differ.
#[derive(Debug, Clone)]
pub struct Fact {
    pub id: String,
    pub on: Side,
    pub at: BTreeMap<String, String>,
    pub value: BTreeMap<String, Value>,
}

/// An upstream member the operator's configuration explains (the mapped member, a documented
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
    /// Caller protocol -> its spelling (read by the runner).
    pub caller: BTreeMap<String, Value>,
    /// Upstream protocol -> its scripted side (read by the runner).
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

fn protocol_map(
    name: &str,
    value: &Value,
    member: &str,
) -> Result<BTreeMap<String, Value>, SpecError> {
    let object = value[member]
        .as_object()
        .filter(|o| !o.is_empty())
        .ok_or_else(|| SpecError::new(format!("{name}: `{member}` names at least one protocol")))?;
    Ok(object
        .iter()
        .map(|(protocol, spelling)| (protocol.to_owned(), spelling.clone()))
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
    let caller = protocol_map(name, &doc, "caller")?;
    let upstream = protocol_map(name, &doc, "upstream")?;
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
        for (protocol, pointer) in fact["at"]
            .as_object()
            .filter(|o| !o.is_empty())
            .ok_or_else(|| {
                SpecError::new(format!("{name}: fact `{fact_id}` sits `at` some protocol"))
            })?
            .iter()
        {
            let pointer = pointer.as_str().filter(|p| pointer_ok(p)).ok_or_else(|| {
                SpecError::new(format!(
                    "{name}: fact `{fact_id}` at {protocol} is a JSON Pointer or `{AT_ROUTE}`"
                ))
            })?;
            at.insert(protocol.to_owned(), pointer.to_owned());
        }
        let mut value = BTreeMap::new();
        if let Some(values) = fact["value"].as_object() {
            for (protocol, v) in values.iter() {
                if !at.contains_key(protocol) {
                    return Err(SpecError::new(format!(
                        "{name}: fact `{fact_id}` has a value for {protocol}, where it sits nowhere"
                    )));
                }
                value.insert(protocol.to_owned(), v.clone());
            }
        } else if !fact["value"].is_null() {
            return Err(SpecError::new(format!(
                "{name}: fact `{fact_id}`'s `value` is an object of protocols"
            )));
        }
        for (protocol, pointer) in &at {
            if pointer == AT_ROUTE && !value.contains_key(protocol) {
                return Err(SpecError::new(format!(
                    "{name}: fact `{fact_id}` is carried by {protocol}'s route: state its value there"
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
    for member in ["set", "units_by_upstream"] {
        if !doc[member].is_null() && !doc[member].is_object() {
            return Err(SpecError::new(format!("{name}: `{member}` is an object")));
        }
    }
    if !doc["dropped"].is_null() && !doc["dropped"].is_array() {
        return Err(SpecError::new(format!("{name}: `dropped` is a list")));
    }
    let mut set = BTreeMap::new();
    if let Some(object) = doc["set"].as_object() {
        for (protocol, entries) in object.iter() {
            let mut list = Vec::new();
            for entry in entries
                .as_array()
                .ok_or_else(|| SpecError::new(format!("{name}: `set.{protocol}` is a list")))?
                .iter()
            {
                let at = string_member(name, entry, "at")?;
                if !at.starts_with('/') {
                    return Err(SpecError::new(format!(
                        "{name}: `set.{protocol}` entry `{at}` is not a JSON Pointer"
                    )));
                }
                list.push(SetEntry {
                    at,
                    value: (!entry["value"].is_null()).then(|| entry["value"].clone()),
                    why: string_member(name, entry, "why")?,
                });
            }
            set.insert(protocol.to_owned(), list);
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
        for (protocol, classes) in object.iter() {
            let classes = units_of(name, "units_by_upstream", classes)?;
            if let Some(both) = classes.keys().find(|c| units.contains_key(*c)) {
                return Err(SpecError::new(format!(
                    "{name}: `{both}` is counted for every pair and per upstream"
                )));
            }
            units_by_upstream.insert(protocol.to_owned(), classes);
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
/// workspace's, or that is an engine-owned copy of a plane's corpus (it holds the `SOURCE.md` naming the
/// repository and revision it was taken from, as `dist/default/tests/fixtures/xdialect/<plane>/` does). A
/// copy keeps the documents its cases name at the paths the repository had them.
#[must_use]
pub fn plane_root(dir: &Path) -> Option<PathBuf> {
    dir.ancestors()
        .find(|d| {
            d.join("SOURCE.md").is_file()
                || std::fs::read_to_string(d.join("Cargo.toml"))
                    .is_ok_and(|t| t.lines().any(|l| l.trim() == "[workspace]"))
        })
        .map(Path::to_path_buf)
}

fn read_text(path: &Path) -> Result<String, SpecError> {
    std::fs::read_to_string(path)
        .map_err(|error| SpecError::new(format!("{}: {error}", path.display())))
}

/// Load only a table-named case; prerequisites receive the same document checks as cell cases.
fn load_case(dir: &Path, root: Option<&Path>, id: &str) -> Result<Case, SpecError> {
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(SpecError::new(format!("invalid case identifier {id}")));
    }
    let file = format!("{id}.json");
    let path = dir.join("cases").join(&file);
    let bytes = std::fs::read(&path)
        .map_err(|error| SpecError::new(format!("{}: {error}", path.display())))?;
    let read = case(&file, &bytes)?;
    if read.id != id {
        return Err(SpecError::new(format!("{file}: case id is {}", read.id)));
    }
    for dropped in &read.dropped {
        let root = root.ok_or_else(|| {
            SpecError::new(format!(
                "{file}: no plane repository above {} to read {} in",
                dir.display(),
                dropped.doc
            ))
        })?;
        let canonical_root = root
            .canonicalize()
            .map_err(|error| SpecError::new(error.to_string()))?;
        let path = root
            .join(&dropped.doc)
            .canonicalize()
            .map_err(|error| SpecError::new(format!("{}: {error}", dropped.doc)))?;
        if !path.starts_with(&canonical_root) {
            return Err(SpecError::new(format!(
                "{}: dropped documentation is outside the plane repository",
                dropped.doc
            )));
        }
        let doc = read_text(&path)?;
        named_line(&dropped.doc, &doc, &dropped.says)?;
    }
    Ok(read)
}

impl Table {
    /// Read the table in `dir` (`<plane>-plugin/tests/vendor_spec/xdialect/`): its cells, every
    /// shape (each document verified first), every case a cell names, and its deployment.
    ///
    /// # Errors
    /// A file that is missing or refused by its reader; a cell whose case is missing, of another
    /// operation, or without a spelling for the cell's protocols or mode; a dropped entry whose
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
                let read = load_case(dir, root.as_deref(), &cell.case)?;
                cases.insert(cell.case.clone(), read);
            }
            let Some(case) = cases.get(&cell.case) else {
                continue;
            };
            let at = format!("cells.tsv:{} ({})", cell.line, cell.label());
            if case.op != cell.op {
                problems.push(format!("{at}: case `{}` is a {} case", case.id, case.op));
            }
            for (side, protocol, spellings) in [
                ("caller", &cell.caller, &case.caller),
                ("upstream", &cell.upstream, &case.upstream),
            ] {
                // A refused row never reaches its upstream: the plane refuses it before any egress,
                // so its case need not spell that upstream at all (as it need not spell its mode).
                let refused_upstream =
                    side == "upstream" && matches!(cell.expect, Expect::Refused(_));
                match spellings.get(protocol) {
                    None if refused_upstream => {}
                    None => problems.push(format!(
                        "{at}: case `{}` has no {side} spelling for {protocol}",
                        case.id
                    )),
                    Some(spelling) if spelling[cell.mode.word()].is_null() => {
                        if !refused_upstream {
                            problems.push(format!(
                                "{at}: case `{}` spells no {} {side} side for {protocol}",
                                case.id,
                                cell.mode.word()
                            ));
                        }
                    }
                    Some(_) => {}
                }
            }
        }
        let mut pending: Vec<String> = cases.keys().cloned().collect();
        while let Some(id) = pending.pop() {
            let case = &cases[&id];
            let mut required = Vec::new();
            for spelling in case.caller.values() {
                if spelling["before"].is_null() {
                    continue;
                }
                let before = spelling["before"].as_array().ok_or_else(|| {
                    SpecError::new(format!("{id}: before is a list of prerequisite cases"))
                })?;
                for prerequisite in before.iter() {
                    required.push(string_member(&id, prerequisite, "case")?);
                }
            }
            for id in required {
                if !cases.contains_key(&id) {
                    let prerequisite = load_case(dir, root.as_deref(), &id)?;
                    cases.insert(id.clone(), prerequisite);
                    pending.push(id.clone());
                }
                if let Some(prerequisite) = cases.get(&id) {
                    if prerequisite
                        .caller
                        .values()
                        .any(|side| !side["before"].is_null())
                    {
                        return Err(SpecError::new(format!("{id}: prerequisites cannot nest")));
                    }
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

    /// A 3.1 file that still writes 3.0's `nullable` (a vendor's pinned document does).
    const OPENAPI_31_NULLABLE: &str = r##"{"openapi":"3.1.0","components":{"schemas":{
        "A":{"type":"object","required":["n","s"],"properties":{
        "n":{"type":"string","enum":["stop","length"],"nullable":true},
        "s":{"type":"string"}}}}}}"##;

    #[test]
    fn schema_reader_reads_nullable_in_an_openapi_31_file_and_only_where_it_is_written() {
        let a = schema(
            "o.json",
            OPENAPI_31_NULLABLE.as_bytes(),
            "#/components/schemas/A",
        )
        .expect("A");
        assert!(a.check(&tree_of(r#"{"n":null,"s":"x"}"#)).is_ok());
        assert!(a.check(&tree_of(r#"{"n":"stop","s":"x"}"#)).is_ok());
        assert!(a.check(&tree_of(r#"{"n":"other","s":"x"}"#)).is_err());
        assert!(a.check(&tree_of(r#"{"n":"stop","s":null}"#)).is_err());
    }

    /// Two members that both admit a payload with no `type`: A vendor's `InputItem` shape.
    const OPENAPI_31_OVERLAP: &str = r##"{"openapi":"3.1.0","components":{"schemas":{
        "M":{"type":"object","required":["role"],"properties":{"role":{"type":"string"},"type":{"type":"string","enum":["message"]}}},
        "Picked":{"oneOf":[{"$ref":"#/components/schemas/M"},{"$ref":"#/components/schemas/M"}],"discriminator":{"propertyName":"type"}},
        "Exclusive":{"oneOf":[{"$ref":"#/components/schemas/M"},{"$ref":"#/components/schemas/M"}]}}}}"##;

    #[test]
    fn schema_reader_reads_a_discriminated_one_of_as_any_of_and_keeps_a_plain_one_exclusive() {
        let picked = schema(
            "o.json",
            OPENAPI_31_OVERLAP.as_bytes(),
            "#/components/schemas/Picked",
        )
        .expect("Picked");
        assert!(picked.check(&tree_of(r#"{"role":"user"}"#)).is_ok());
        assert!(picked.check(&tree_of(r#"{"type":"message"}"#)).is_err());
        let exclusive = schema(
            "o.json",
            OPENAPI_31_OVERLAP.as_bytes(),
            "#/components/schemas/Exclusive",
        )
        .expect("Exclusive");
        assert!(exclusive.check(&tree_of(r#"{"role":"user"}"#)).is_err());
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

    /// A row may name the member that wraps the message (Live's client messages): the message is
    /// that one member, holding what the root section documents, and nothing else.
    #[test]
    fn members_reader_holds_a_named_wrapper_and_only_it() {
        let media = members("t.md", PROSE.as_bytes(), "Media; media=Media").expect("the wrapper");
        assert!(media
            .check(&tree_of(r#"{"media":{"payload":"x"}}"#))
            .is_ok());
        let unwrapped = media
            .check(&tree_of(r#"{"payload":"x"}"#))
            .expect_err("the root's own member, unwrapped");
        assert!(unwrapped.contains("not wrapped in `media`"), "{unwrapped}");
        let beside = media
            .check(&tree_of(r#"{"media":{"payload":"x"},"start":{}}"#))
            .expect_err("a member beside the wrapper");
        assert!(beside.contains("`start` is not `media`"), "{beside}");
        let inside = media
            .check(&tree_of(r#"{"media":{"track":"inbound"}}"#))
            .expect_err("a member the root does not document");
        assert!(inside.contains("media.track"), "{inside}");
        // A link to the root from a member the root documents is a link, not a wrapper.
        let start = members(
            "t.md",
            PROSE.as_bytes(),
            "Start message; event=Start message",
        )
        .expect("a documented member");
        assert!(start.check(&tree_of(r#"{"event":{}}"#)).is_ok());
        assert!(
            members("t.md", PROSE.as_bytes(), "Media; a=Media; b=Media").is_err(),
            "two wrappers"
        );
    }

    #[test]
    fn named_line_is_found_or_refused() {
        assert_eq!(named_line("t.md", PROSE, "### Media").ok(), Some(12));
        assert!(named_line("t.md", PROSE, "never written").is_err());
        assert!(named_line("t.md", PROSE, "  ").is_err());
    }

    #[test]
    fn an_unknown_reader_is_refused() {
        let refused = read_shape("unknown", "x.json", b"{}", "").expect_err("no such reader");
        assert!(refused.why().contains("no reader `unknown`"), "{refused}");
    }

    #[test]
    fn discovery_reader_checks_refs_closed_messages_and_error_envelopes() {
        let document = br##"{"schemas":{
            "Text":{"type":"object","properties":{"text":{"type":"string","required":true}}},
            "Request":{"type":"object","properties":{"inlineData":{"$ref":"Text"}}},
            "Status":{"type":"object","properties":{"code":{"type":"integer"}}}
        }}"##;
        let request = read_shape("discovery", "discovery.json", document, "#/schemas/Request")
            .expect("discovery reader");
        assert!(request
            .check(&json!({"inline_data":{"text":"hello"}}))
            .is_ok());
        assert!(request.check(&json!({"inlineData":{}})).is_err());
        assert!(request.check(&json!({"unknown":true})).is_err());
        let error = read_shape(
            "discovery",
            "discovery.json",
            document,
            "error=#/schemas/Status",
        )
        .expect("HTTP error envelope");
        assert!(error
            .check(&json!({"error":{"code":400,"status":"INVALID_ARGUMENT"}}))
            .is_ok());
        assert!(error.check(&json!({"code":400})).is_err());
        assert!(error.check(&json!({"error":{"code":"400"}})).is_err());
        assert!(read_shape("discovery", "bad.json", b"{}", "#/schemas/Request").is_err());
    }

    #[test]
    fn smithy_reader_checks_body_bindings_unions_and_scalar_bounds() {
        let document = br##"{"shapes":{
            "Text":{"type":"string","min":1,"enum":["hello","world"]},
            "Choice":{"type":"structure","union":true,"members":{"a":{"shape":"Text"},"b":{"shape":"Text"}}},
            "Request":{"type":"structure","required":["target","choice"],"members":{
                "target":{"shape":"Text","location":"uri"},"choice":{"shape":"Choice"}}},
            "Failure":{"type":"structure","exception":true,"members":{"message":{"shape":"Text"}}}
        }}"##;
        let request = read_shape("smithy", "service.json", document, "#/shapes/Request")
            .expect("smithy reader");
        assert!(request.check(&json!({"choice":{"a":"hello"}})).is_ok());
        assert!(request
            .check(&json!({"choice":{"a":"hello","b":"world"}}))
            .is_err());
        assert!(request.check(&json!({"choice":{}})).is_err());
        assert!(request.check(&json!({"choice":{"a":""}})).is_err());
        assert!(request
            .check(&json!({"choice":{"a":"hello"},"target":"hello"}))
            .is_err());
        let error = read_shape("smithy", "service.json", document, "#/shapes/Failure")
            .expect("exception shape");
        assert!(error
            .check(&json!({"message":"hello","__type":"Failure","code":"Failure"}))
            .is_ok());
        assert!(error.check(&json!({"message":9})).is_err());
        assert!(read_shape("smithy", "bad.json", b"{}", "#/shapes/Request").is_err());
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
    fn proto_reader_checks_jsonrpc_envelopes_and_their_payloads() {
        let document = br#"
            syntax = "proto3";
            package proof;
            message Ask { string id = 1 [(google.api.field_behavior) = REQUIRED]; }
            message Answer { string text = 1 [(google.api.field_behavior) = REQUIRED]; }
        "#;
        let request = read_shape(
            "proto",
            "rpc.proto",
            document,
            "proof.Ask;jsonrpc=request:GetTask",
        )
        .expect("ProtoJSON params in a JSON-RPC request");
        let response = read_shape(
            "proto",
            "rpc.proto",
            document,
            "proof.Answer;jsonrpc=result",
        )
        .expect("ProtoJSON result in a JSON-RPC response or event");
        for valid in [
            r#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"task-1"}}"#,
            r#"{"jsonrpc":"2.0","id":"call-1","method":"GetTask","params":{"id":"task-1"}}"#,
        ] {
            assert!(request.check(&tree_of(valid)).is_ok(), "{valid}");
        }
        for invalid in [
            r#"{"id":1,"method":"GetTask","params":{"id":"task-1"}}"#,
            r#"{"jsonrpc":"1.0","id":1,"method":"GetTask","params":{"id":"task-1"}}"#,
            r#"{"jsonrpc":"2.0","method":"GetTask","params":{"id":"task-1"}}"#,
            r#"{"jsonrpc":"2.0","id":{},"method":"GetTask","params":{"id":"task-1"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"CancelTask","params":{"id":"task-1"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":7}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"task-1","invented":true}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"task-1"},"result":{}}"#,
        ] {
            assert!(
                request.check(&tree_of(invalid)).is_err(),
                "accepted {invalid}"
            );
        }
        assert!(response
            .check(&tree_of(
                r#"{"jsonrpc":"2.0","id":1,"result":{"text":"answer"}}"#
            ))
            .is_ok());
        for invalid in [
            r#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":null}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{"text":false}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{"text":"answer"},"error":{"code":-32603,"message":"failed"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"failed"}}"#,
        ] {
            assert!(
                response.check(&tree_of(invalid)).is_err(),
                "accepted {invalid}"
            );
        }
        for pointer in [
            "proof.Ask;jsonrpc=request:",
            "proof.Ask;jsonrpc=other",
            "proof.Ask;unknown=result",
        ] {
            assert!(
                read_shape("proto", "rpc.proto", document, pointer).is_err(),
                "accepted {pointer}"
            );
        }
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
    fn proto_wire_primitives_use_document_numbers_and_reject_bad_wire() {
        let shape = proto(
            "wire.proto",
            br#"syntax = "proto3";
            message Wire { string text = 1; sint32 delta = 2; repeated int32 counts = 3;
                map<string, int32> labels = 4; oneof choice { bool yes = 5; int32 no = 6; } }
        "#,
            "Wire",
        )
        .expect("shape");
        let value =
            tree_of(r#"{"text":"x","delta":-2,"counts":[1,2],"labels":{"a":3},"yes":true}"#);
        let bytes = [
            10, 1, b'x', 16, 3, 24, 1, 24, 2, 34, 5, 10, 1, b'a', 16, 3, 40, 1,
        ];
        assert_eq!(shape.encode(&value).expect("encode"), bytes);
        assert_eq!(shape.decode(&bytes).expect("decode"), value);
        assert_eq!(
            shape.decode(&[26, 2, 1, 2]).expect("packed"),
            tree_of(r#"{"counts":[1,2]}"#)
        );
        assert_eq!(
            shape.decode(&[40, 1, 48, 2]).expect("last oneof"),
            tree_of(r#"{"no":2}"#)
        );
        for bytes in [&[10, 2, b'x'][..], &[56, 0], &[15], &[128]] {
            assert!(shape.decode(bytes).is_err(), "accepted {bytes:?}");
        }
    }

    #[test]
    fn proto_wire_well_known_values_match_the_standard_wire() {
        let document = br#"syntax = "proto3"; message Wire {
            google.protobuf.Struct metadata = 1; google.protobuf.Value value = 2;
            google.protobuf.Empty empty = 3; google.protobuf.Timestamp time = 4; }"#;
        let shape = proto("wkt.proto", document, "Wire").expect("shape");
        let value = tree_of(
            r#"{"metadata":{"a":null},"value":true,"empty":{},"time":"1970-01-01T00:00:00Z"}"#,
        );
        let bytes = [
            10, 9, 10, 7, 10, 1, b'a', 18, 2, 8, 0, 18, 2, 32, 1, 26, 0, 34, 0,
        ];
        assert_eq!(shape.encode(&value).expect("WKT encode"), bytes);
        assert_eq!(shape.decode(&bytes).expect("WKT decode"), value);
        assert_eq!(
            shape
                .decode(&[34, 2, 8, 1, 34, 2, 16, 1])
                .expect("merge Timestamp fields"),
            tree_of(r#"{"time":"1970-01-01T00:00:01.000000001Z"}"#)
        );
        assert!(shape.decode(&[18, 5, 50, 3, 10, 1, 0]).is_err());
        assert_eq!(
            shape
                .decode(&[18, 6, 50, 4, 10, 2, 8, 0, 18, 6, 50, 4, 10, 2, 32, 1])
                .expect("merge ListValue"),
            tree_of(r#"{"value":[null,true]}"#)
        );
        let nested =
            tree_of(r#"{"metadata":{"list":[null,false,1.5,"text",{"a":[]}]},"value":[{},[]]}"#);
        assert_eq!(
            shape
                .decode(&shape.encode(&nested).expect("nested encode"))
                .expect("nested decode"),
            nested
        );
        for bytes in [
            &[18, 0][..],
            &[18, 2, 8, 1],
            &[26, 2, 8, 0],
            &[18, 2, 56, 0],
        ] {
            assert!(shape.decode(bytes).is_err(), "accepted {bytes:?}");
        }
    }

    #[test]
    fn proto_null_value_collections_are_unset_but_entries_and_singular_null_are_values() {
        let shape = proto(
            "null-collections.proto",
            br#"syntax = "proto3"; message Wire {
                repeated google.protobuf.Value values = 1;
                map<string, google.protobuf.Value> labels = 2;
                google.protobuf.Value scalar = 3;
            }"#,
            "Wire",
        )
        .expect("shape");
        let unset = tree_of(r#"{"values":null,"labels":null}"#);
        shape.check(&unset).expect("null collections are omitted");
        assert!(shape
            .encode(&unset)
            .expect("null collections encode")
            .is_empty());
        let entries = tree_of(r#"{"values":[null],"labels":{"a":null},"scalar":null}"#);
        shape.check(&entries).expect("null Value entries are valid");
        let encoded = shape.encode(&entries).expect("Value null entries encode");
        assert!(!encoded.is_empty());
        assert_eq!(
            shape.decode(&encoded).expect("Value null roundtrip"),
            entries
        );
    }

    #[test]
    fn proto_wire_timestamp_normalizes_offsets_and_checks_bounds() {
        let shape = proto(
            "time.proto",
            br#"syntax = "proto3"; message Wire { google.protobuf.Timestamp time = 1; }"#,
            "Wire",
        )
        .expect("shape");
        for (input, canonical) in [
            ("1970-01-01T01:00:00+01:00", "1970-01-01T00:00:00Z"),
            (
                "1969-12-31T23:59:59.123456789Z",
                "1969-12-31T23:59:59.123456789Z",
            ),
            ("2000-02-29T23:59:59.1Z", "2000-02-29T23:59:59.100Z"),
            ("0001-01-01T00:00:00Z", "0001-01-01T00:00:00Z"),
            (
                "9999-12-31T23:59:59.999999999Z",
                "9999-12-31T23:59:59.999999999Z",
            ),
        ] {
            let value = json::json!({"time":input});
            assert_eq!(
                shape
                    .decode(&shape.encode(&value).expect("timestamp encode"))
                    .expect("timestamp decode"),
                json::json!({"time":canonical})
            );
        }
        // Nanos must be nonnegative and less than one billion.
        assert!(shape.decode(&[10, 6, 16, 128, 148, 235, 220, 3]).is_err());
        assert!(shape
            .encode(&json::json!({"time":"0001-01-01T00:00:00+01:00"}))
            .is_err());
    }

    #[test]
    fn cells_reader_refuses_wildcards_twins_and_malformed_refusals() {
        let head = "caller\tupstream\top\tmode\tcase\texpect\trefusal\taudit\n";
        let good = format!(
            "{head}a\tb\tgenerate\twhole\tc1\tserved\t-\t-\n\
             a\tc\tgenerate\twhole\tc1\trefused\t404 not_found This member does not support that operation.\t-\n"
        );
        let read = cells(&good).expect("the table");
        assert_eq!(read.len(), 2);
        assert_eq!(
            read[1].expect,
            Expect::Refused(Refusal {
                status: 404,
                kind: "not_found".into(),
                words: "This member does not support that operation.".into(),
                audit: None,
            })
        );
        assert!(cells(&format!("{head}*\tb\tgenerate\twhole\tc1\tserved\t-\t-\n")).is_err());
        assert!(cells(&format!(
            "{head}a\tb\tgenerate\twhole\tc1\tserved\t-\t-\na\tb\tgenerate\twhole\tc1\tserved\t-\t-\n"
        ))
        .is_err());
        assert!(cells(&format!(
            "{head}a\tb\tgenerate\twhole\tc1\trefused\t200 x y\t-\n"
        ))
        .is_err());
        assert!(cells(&format!("{head}a\tb\tgenerate\tlive\tc1\tserved\t-\t-\n")).is_err());
        assert!(cells("a\tb\n").is_err());
    }

    /// INTERFACE-MOVE row 7 (G16): the first column of `shapes.tsv` is `protocol`, the word core and
    /// the plane kind use for it; a table still headed by the old word is refused, never read.
    #[test]
    fn shapes_header_names_the_protocol_column_and_the_old_header_is_refused() {
        let digest = "0".repeat(64);
        let row = format!("a\tgenerate\trequest\td.json\t{digest}\tschema\t-\n");
        let rows = shape_rows(&format!(
            "protocol\top\tkind\tdocument\tsha256\treader\tpointer\n{row}"
        ))
        .expect("a table headed by `protocol`");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].protocol, "a");
        let old = shape_rows(&format!(
            "dialect\top\tkind\tdocument\tsha256\treader\tpointer\n{row}"
        ))
        .expect_err("the old header is refused");
        assert!(old.why().contains("the header is"), "{old}");
    }

    /// An `unheld` row (RULING XD-A2A-GRPC-REST (ii)) states the refusal its verb is answered, in the
    /// refused grammar: it is read as that refusal (its upstream is never reached), never as served,
    /// and an `unheld` row without a refusal is refused like a refused one.
    #[test]
    fn cells_reader_reads_an_unheld_row_as_its_verbs_refusal() {
        let head = "caller\tupstream\top\tmode\tcase\texpect\trefusal\taudit\n";
        let read = cells(&format!(
            "{head}a\tb\tget\twhole\tc1\tunheld\t404 TASK_NOT_FOUND task not found: {{task}}\t-\n"
        ))
        .expect("an unheld row");
        assert_eq!(
            read[0].expect,
            Expect::Refused(Refusal {
                status: 404,
                kind: "TASK_NOT_FOUND".into(),
                words: "task not found: {task}".into(),
                audit: None,
            })
        );
        assert!(read[0].unheld, "the row is unheld");
        let refused = cells(&format!(
            "{head}a\tb\tget\twhole\tc1\trefused\t404 TASK_NOT_FOUND task not found\t-\n"
        ))
        .expect("a refused row");
        assert!(!refused[0].unheld, "a refused row is not unheld");
        assert!(cells(&format!("{head}a\tb\tget\twhole\tc1\tunheld\t-\t-\n")).is_err());
    }

    #[test]
    fn shapes_reader_refuses_a_path_out_of_vendor_spec_and_an_unknown_kind() {
        let head = "protocol\top\tkind\tdocument\tsha256\treader\tpointer\n";
        let digest = "0".repeat(64);
        assert!(shape_rows(&format!(
            "{head}a\tgenerate\trequest\td.json\t{digest}\tschema\t-\n"
        ))
        .is_ok());
        assert!(shape_rows(&format!(
            "{head}a\tgenerate\trequest\t../d.json\t{digest}\tschema\t-\n"
        ))
        .is_err());
        assert!(shape_rows(&format!(
            "{head}a\tgenerate\tframe\td.json\t{digest}\tschema\t-\n"
        ))
        .is_err());
        assert!(shape_rows(&format!(
            "{head}a\tgenerate\trequest\td.json\tbad\tschema\t-\n"
        ))
        .is_err());
    }

    #[test]
    fn optional_case_collections_refuse_wrong_types_instead_of_disappearing() {
        let base = json!({"id":"c1","op":"generate","caller":{"a":{}},
            "upstream":{"b":{}},"facts":[],"units":{}});
        for (member, wrong) in [
            ("set", json!([])),
            ("set", json!(false)),
            ("dropped", json!({})),
            ("dropped", json!("omitted")),
            ("units_by_upstream", json!([])),
            ("units_by_upstream", json!(5)),
        ] {
            let mut document = base.clone();
            document[member] = wrong;
            let bytes = json::to_vec(&document).expect("fixture JSON");
            let error = case("c1.json", &bytes).expect_err("wrong collection type");
            assert!(error.why().contains(member), "{error}");
        }
        for (member, empty) in [
            ("set", json!({})),
            ("dropped", json!([])),
            ("units_by_upstream", json!({})),
        ] {
            for value in [empty, Value::new_null()] {
                let mut document = base.clone();
                document[member] = value;
                let bytes = json::to_vec(&document).expect("fixture JSON");
                case("c1.json", &bytes).expect("empty or absent collection");
            }
        }
    }

    #[test]
    fn case_reader_refuses_an_incomplete_case() {
        let good = r#"{"id":"c1","op":"generate","caller":{"a":{}},"upstream":{"b":{}},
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
            r#"{"id":"c1","op":"generate","caller":{"a":{}},"upstream":{"b":{}},"units":{}}"#;
        assert!(case("c1.json", no_facts.as_bytes()).is_err());
        let route_without_value = r#"{"id":"c1","op":"generate","caller":{"a":{}},"upstream":{"b":{}},
            "facts":[{"id":"s","on":"request","at":{"b":"@route"}}],"units":{}}"#;
        assert!(case("c1.json", route_without_value.as_bytes()).is_err());
        let dropped_unknown = r#"{"id":"c1","op":"generate","caller":{"a":{}},"upstream":{"b":{}},
            "facts":[],"dropped":[{"fact":"x","caller":"a","upstream":"b","doc":"d","says":"s","audit":"a.b"}],
            "units":{}}"#;
        assert!(case("c1.json", dropped_unknown.as_bytes()).is_err());
    }
}

#[cfg(test)]
mod table_regressions {
    use super::*;
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "busbar-spec-regression-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).expect("unique fixture directory");
            let fixture = Self(path);
            let table = fixture.table();
            std::fs::create_dir_all(table.join("cases")).expect("fixture cases");
            std::fs::write(fixture.0.join("plane/Cargo.toml"), "[workspace]\n").expect("workspace");
            std::fs::write(
                table.join("shapes.tsv"),
                "protocol\top\tkind\tdocument\tsha256\treader\tpointer\n",
            )
            .expect("empty shapes");
            std::fs::write(table.join("deploy.yaml"), "{}").expect("deploy");
            fixture
        }
        fn table(&self) -> PathBuf {
            self.0.join("plane/tests/vendor_spec/table")
        }
        fn cases(&self, rows: &str) {
            std::fs::write(
                self.table().join("cells.tsv"),
                format!("caller\tupstream\top\tmode\tcase\texpect\trefusal\taudit\n{rows}"),
            )
            .expect("cells");
        }
        fn case(&self, id: &str, before: &str) {
            let document = r#"{"id":"$ID","op":"generate","caller":{"a":{"whole":{}$BEFORE}},"upstream":{"b":{"whole":{}}},"facts":[],"units":{}}"#
                .replace("$ID", id).replace("$BEFORE", before);
            std::fs::write(
                self.table().join("cases").join(format!("{id}.json")),
                document,
            )
            .expect("case");
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn preloaded_prerequisite_still_cannot_have_its_own_prerequisite() {
        let fixture = Fixture::new();
        fixture.cases(
            "a\tb\tgenerate\twhole\tc1\tserved\t-\t-\na\tb\tgenerate\twhole\tc2\tserved\t-\t-\n",
        );
        fixture.case("c1", r#", "before":[{"case":"c2"}]"#);
        fixture.case("c2", r#", "before":[{"case":"c3"}]"#);
        fixture.case("c3", "");
        let error = Table::load(&fixture.table()).expect_err("nested preloaded case refused");
        assert!(error.why().contains("prerequisites cannot nest"), "{error}");
    }
    #[test]
    fn dropped_document_must_stay_inside_the_plane_repository() {
        let fixture = Fixture::new();
        fixture.cases("a\tb\tgenerate\twhole\tc1\tserved\t-\t-\n");
        std::fs::write(fixture.0.join("outside.md"), "the stated limitation\n")
            .expect("outside fixture doc");
        let case = r#"{"id":"c1","op":"generate","caller":{"a":{"whole":{}}},"upstream":{"b":{"whole":{}}},"facts":[{"id":"x","on":"request","at":{"a":"/body/x"}}],"dropped":[{"fact":"x","caller":"a","upstream":"b","doc":"../outside.md","says":"the stated limitation","audit":"fixture.dropped"}],"units":{}}"#;
        std::fs::write(fixture.table().join("cases/c1.json"), case).expect("case");
        let error = Table::load(&fixture.table()).expect_err("outside documentation refused");
        assert!(
            error.why().contains("outside the plane repository"),
            "{error}"
        );
    }
}
