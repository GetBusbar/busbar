// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CUSTODY JSON TREE (DES-SECURE-JSON, PT2a H-engine-loader-wipe): [`SecureJson`], the one tree core holds
//! an operator's or a plugin's settings bag in.
//!
//! Every byte of text the tree holds (each string, object key and number lexeme) lives in ONE [`SecureVec`]
//! arena; a node holds only offsets into it and bools, so no node is secret. The tree therefore wipes itself:
//! the arena volatile-wipes on drop and grows by copy-and-wipe, and a node replaced, removed or taken has its
//! text wiped at once. Secret memory stays in `SecureVec` (SECURE-TYPES): this is no fourth secret type.
//!
//! - Read ([`SecureJson::parse`]): the facade's borrowed native reader
//!   ([`json::from_slice_borrowed_native`]) validates the whole document without building a sonic DOM and
//!   hands every string, key and number lexeme borrowed from the input or from a `SecureVec` decode arena
//!   (escapes), which the tree copies into its own arena (pre-sized to the input: decoded text is never
//!   longer, so the arena does not grow while it reads). No sonic `Shared`, no padded copy, no deserializer
//!   scratch; a refusal carries a static reason and an offset, never input. Stack cells of the parser and of
//!   UTF-8 encoding are not covered (no allocation watch can see them); that is a stated gap.
//! - Objects: members in key order (byte order, as the facade's `sort_keys` trees), one per key. An operator's
//!   bag keeps the last of a repeated key ([`Duplicates::LastWins`], as `json::parse_value`); a plugin's
//!   settled answer with a repeated key is refused ([`Duplicates::Refuse`]): fail closed, nothing hidden
//!   behind a later member.
//! - Text out: [`SecretText`] only (no `Display`, no `ToString`, `Debug` prints the length); its
//!   [`SecretText::expose`] is the one door to a `&str`, so a copy is a visible `expose().to_owned()`.
//! - Write ([`SecureJson::write_into`]): compact JSON into a `SecureVec`, members in key order, numbers as their
//!   lexemes (or through a caller's number spelling, [`SecureJson::write_with_numbers`]), strings through
//!   [`super::push_json_string`]. There is no `Serialize`, no `Deserialize` and no conversion to a sonic tree.
//!
//! This is the facade's one custody tree (DEP-3 seam, sdk `json` docs): never a general JSON tree, not a second
//! codec; it reads through the facade's reader and writes only into custody.

#![forbid(unsafe_code)]

use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use subtle::ConstantTimeEq as _;

use super::{push_json_string, wipe, Overflow, SecureVec};
use crate::json::{self, JsonContainerTrait as _, JsonType, JsonValueTrait as _};

/// What a repeated object key means when a document is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Duplicates {
    /// The last member of a repeated key is kept (the facade's `parse_value`): an operator's bag.
    LastWins,
    /// A repeated key refuses the document: a plugin's settled answer.
    Refuse,
}

/// The kind of a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool,
    /// A number (its lexeme is kept).
    Number,
    /// A string.
    String,
    /// An array.
    Array,
    /// An object.
    Object,
}

/// A document the tree does not read: a fixed reason and the byte offset, never input text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JsonRefused {
    reason: &'static str,
    offset: usize,
}

impl JsonRefused {
    const fn at(reason: &'static str, offset: usize) -> Self {
        Self { reason, offset }
    }

    /// The fixed reason.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        self.reason
    }

    /// The byte offset in the input (0 when the refusal is not positional).
    #[must_use]
    pub fn offset(&self) -> usize {
        self.offset
    }
}

impl fmt::Display for JsonRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.reason, self.offset)
    }
}

impl std::error::Error for JsonRefused {}

impl From<Overflow> for JsonRefused {
    fn from(_: Overflow) -> Self {
        Self::at("the settings text does not fit", 0)
    }
}

/// A range of the arena.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Text {
    at: u32,
    len: u32,
}

impl Text {
    fn range(self) -> std::ops::Range<usize> {
        let at = self.at as usize;
        at..at + self.len as usize
    }
}

#[derive(Clone, Debug)]
enum Node {
    Null,
    Bool(bool),
    Number(Text),
    String(Text),
    Array(Vec<Node>),
    Object(Vec<(Text, Node)>),
}

/// The custody JSON tree (module docs).
#[derive(Clone)]
pub struct SecureJson {
    text: SecureVec,
    root: Node,
}

impl fmt::Debug for SecureJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecureJson({} bytes)", self.text.len())
    }
}

impl Default for SecureJson {
    fn default() -> Self {
        Self::null()
    }
}

/// Text held by the tree, borrowed. No `Display`, no `ToString`; `Debug` prints the length.
#[derive(Clone, Copy)]
pub struct SecretText<'t>(&'t str);

impl<'t> SecretText<'t> {
    /// The text itself: the one door out. Parse, compare or measure it; never keep an owned copy outside custody.
    #[must_use]
    pub fn expose(self) -> &'t str {
        self.0
    }

    /// The length in bytes.
    #[must_use]
    pub fn len(self) -> usize {
        self.0.len()
    }

    /// Whether the text is empty.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.0.is_empty()
    }

    /// Constant-time equality with `other`.
    #[must_use]
    pub fn eq_str(self, other: &str) -> bool {
        ct_eq(self.0.as_bytes(), other.as_bytes())
    }
}

impl fmt::Debug for SecretText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretText({} bytes)", self.0.len())
    }
}

impl PartialEq for SecretText<'_> {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for SecretText<'_> {}

impl PartialEq<str> for SecretText<'_> {
    fn eq(&self, other: &str) -> bool {
        self.eq_str(other)
    }
}

impl PartialEq<&str> for SecretText<'_> {
    fn eq(&self, other: &&str) -> bool {
        self.eq_str(other)
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// The arena's bytes at `t` as text (arena text is always UTF-8: it came from `&str`).
fn text_at(arena: &[u8], t: Text) -> &str {
    arena
        .get(t.range())
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .unwrap_or_default()
}

/// Append `bytes` to the arena, checked against the `u32` offsets.
fn put(arena: &mut SecureVec, bytes: &[u8]) -> Result<Text, Overflow> {
    let at = u32::try_from(arena.len()).map_err(|_| Overflow)?;
    let len = u32::try_from(bytes.len()).map_err(|_| Overflow)?;
    at.checked_add(len).ok_or(Overflow)?;
    arena.extend(bytes)?;
    Ok(Text { at, len })
}

/// Wipe every byte of text `node` holds in `arena` (its keys included).
fn wipe_node(arena: &mut SecureVec, node: &Node) {
    match node {
        Node::Null | Node::Bool(_) => {}
        Node::Number(t) | Node::String(t) => wipe_text(arena, *t),
        Node::Array(items) => items.iter().for_each(|item| wipe_node(arena, item)),
        Node::Object(members) => {
            for (key, value) in members {
                wipe_text(arena, *key);
                wipe_node(arena, value);
            }
        }
    }
}

fn wipe_text(arena: &mut SecureVec, t: Text) {
    if let Some(bytes) = arena.get_mut(t.range()) {
        wipe(bytes);
    }
}

/// Copy `node` (text in `from`) into `arena`.
fn copy_node(arena: &mut SecureVec, from: &[u8], node: &Node) -> Result<Node, Overflow> {
    Ok(match node {
        Node::Null => Node::Null,
        Node::Bool(b) => Node::Bool(*b),
        Node::Number(t) => Node::Number(put(arena, text_at(from, *t).as_bytes())?),
        Node::String(t) => Node::String(put(arena, text_at(from, *t).as_bytes())?),
        Node::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(copy_node(arena, from, item)?);
            }
            Node::Array(out)
        }
        Node::Object(members) => {
            let mut out = Vec::with_capacity(members.len());
            for (key, value) in members {
                let key = put(arena, text_at(from, *key).as_bytes())?;
                out.push((key, copy_node(arena, from, value)?));
            }
            Node::Object(out)
        }
    })
}

/// The member of `members` whose key is `key` (members are in key order, one per key).
fn find(arena: &[u8], members: &[(Text, Node)], key: &[u8]) -> Result<usize, usize> {
    members.binary_search_by(|(k, _)| arena.get(k.range()).unwrap_or_default().cmp(key))
}

/// One JSON Pointer token decoded into `out` (`~0` -> `~`, `~1` -> `/`, each escape once). None = malformed.
fn pointer_token(step: &str, out: &mut SecureVec) -> Option<()> {
    out.truncate(0);
    let mut rest = step;
    while let Some((plain, tail)) = rest.split_once('~') {
        out.extend(plain.as_bytes()).ok()?;
        let escaped = match tail.as_bytes().first() {
            Some(b'0') => b'~',
            Some(b'1') => b'/',
            _ => return None,
        };
        out.push(escaped).ok()?;
        rest = &tail[1..];
    }
    out.extend(rest.as_bytes()).ok()
}

/// An array index step: decimal, no sign, no leading zero.
fn pointer_index(token: &[u8]) -> Option<usize> {
    if token.is_empty() || (token.len() > 1 && token[0] == b'0') {
        return None;
    }
    if !token.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(token).ok()?.parse().ok()
}

/// The steps of `pointer` from `root`, as a path of child positions. None = malformed or names nothing.
fn locate(arena: &[u8], root: &Node, pointer: &str) -> Option<Vec<usize>> {
    let mut path = Vec::new();
    if pointer.is_empty() {
        return Some(path);
    }
    let mut node = root;
    let mut token = SecureVec::new();
    for step in pointer.strip_prefix('/')?.split('/') {
        pointer_token(step, &mut token)?;
        let (at, next) = match node {
            Node::Object(members) => {
                let at = find(arena, members, &token).ok()?;
                (at, &members[at].1)
            }
            Node::Array(items) => {
                let at = pointer_index(&token)?;
                (at, items.get(at)?)
            }
            _ => return None,
        };
        path.push(at);
        node = next;
    }
    Some(path)
}

fn child_mut(node: &mut Node, at: usize) -> Option<&mut Node> {
    match node {
        Node::Object(members) => members.get_mut(at).map(|(_, value)| value),
        Node::Array(items) => items.get_mut(at),
        _ => None,
    }
}

/// The document as the borrowed reader hands it: every `&str` borrows the input or the decode arena.
enum Raw<'de> {
    Null,
    Bool(bool),
    Number(&'de str),
    String(&'de str),
    Array(Vec<Raw<'de>>),
    Object(Vec<(&'de str, Raw<'de>)>),
}

struct RawVisitor;

impl<'de> Visitor<'de> for RawVisitor {
    type Value = Raw<'de>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Raw<'de>, E> {
        Ok(Raw::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Raw<'de>, E> {
        Ok(Raw::Null)
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Raw<'de>, E> {
        Ok(Raw::Bool(v))
    }

    fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Raw<'de>, E> {
        Ok(Raw::String(v))
    }

    // A string that is not borrowed would be a copy the tree does not own: refused, never kept.
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Raw<'de>, E> {
        Err(E::custom("a string was not borrowed"))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Raw<'de>, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element::<Raw<'de>>()? {
            items.push(item);
        }
        Ok(Raw::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Raw<'de>, A::Error> {
        let mut members = Vec::new();
        while let Some(Borrowed(key)) = map.next_key::<Borrowed<'de>>()? {
            // The reader's number token is told by its address, never by its spelling (an operator may write
            // a key that spells it).
            if members.is_empty() && json::is_number_token(key) {
                let Borrowed(lexeme) = map.next_value::<Borrowed<'de>>()?;
                return Ok(Raw::Number(lexeme));
            }
            let value = map.next_value::<Raw<'de>>()?;
            members.push((key, value));
        }
        Ok(Raw::Object(members))
    }
}

impl<'de> Deserialize<'de> for Raw<'de> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(RawVisitor)
    }
}

/// A key or a number lexeme, borrowed.
struct Borrowed<'de>(&'de str);

struct BorrowedVisitor;

impl<'de> Visitor<'de> for BorrowedVisitor {
    type Value = Borrowed<'de>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a borrowed string")
    }

    fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Borrowed<'de>, E> {
        Ok(Borrowed(v))
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<Borrowed<'de>, E> {
        Err(E::custom("a string was not borrowed"))
    }
}

impl<'de> Deserialize<'de> for Borrowed<'de> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_str(BorrowedVisitor)
    }
}

/// `raw` into the arena; objects sorted once and deduplicated per `duplicates`.
fn adopt(
    arena: &mut SecureVec,
    raw: &Raw<'_>,
    duplicates: Duplicates,
) -> Result<Node, JsonRefused> {
    Ok(match raw {
        Raw::Null => Node::Null,
        Raw::Bool(b) => Node::Bool(*b),
        Raw::Number(lexeme) => Node::Number(put(arena, lexeme.as_bytes())?),
        Raw::String(text) => Node::String(put(arena, text.as_bytes())?),
        Raw::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(adopt(arena, item, duplicates)?);
            }
            Node::Array(out)
        }
        Raw::Object(members) => {
            let mut out = Vec::with_capacity(members.len());
            for (key, value) in members {
                let key = put(arena, key.as_bytes())?;
                out.push((key, adopt(arena, value, duplicates)?));
            }
            settle_members(arena, out, duplicates)?
        }
    })
}

/// Members in key order, one per key: a stable sort (document order within a key), then the last of each run
/// kept (`LastWins`, the dropped ones wiped) or the document refused (`Refuse`).
fn settle_members(
    arena: &mut SecureVec,
    mut members: Vec<(Text, Node)>,
    duplicates: Duplicates,
) -> Result<Node, JsonRefused> {
    {
        let bytes: &[u8] = arena;
        members.sort_by(|(a, _), (b, _)| {
            bytes
                .get(a.range())
                .unwrap_or_default()
                .cmp(bytes.get(b.range()).unwrap_or_default())
        });
    }
    let mut out: Vec<(Text, Node)> = Vec::with_capacity(members.len());
    for (key, value) in members {
        let repeated = out.last().is_some_and(|(last, _)| {
            arena.get(last.range()).unwrap_or_default()
                == arena.get(key.range()).unwrap_or_default()
        });
        if repeated {
            if duplicates == Duplicates::Refuse {
                return Err(JsonRefused::at("an object repeats a member name", 0));
            }
            if let Some((old_key, old_value)) = out.pop() {
                wipe_text(arena, old_key);
                wipe_node(arena, &old_value);
            }
        }
        out.push((key, value));
    }
    Ok(Node::Object(out))
}

impl SecureJson {
    /// The tree `null`.
    #[must_use]
    pub fn null() -> Self {
        Self {
            text: SecureVec::new(),
            root: Node::Null,
        }
    }

    /// An empty object.
    #[must_use]
    pub fn object() -> Self {
        Self {
            text: SecureVec::new(),
            root: Node::Object(Vec::new()),
        }
    }

    /// An operator's bag ([`Duplicates::LastWins`]).
    ///
    /// # Errors
    /// [`JsonRefused`] when `bytes` is not one JSON document within the facade's depth.
    pub fn parse(bytes: &[u8]) -> Result<Self, JsonRefused> {
        Self::parse_with(bytes, Duplicates::LastWins)
    }

    /// A plugin's settled answer ([`Duplicates::Refuse`]).
    ///
    /// # Errors
    /// As [`SecureJson::parse`], and when an object repeats a member name.
    pub fn parse_settled(bytes: &[u8]) -> Result<Self, JsonRefused> {
        Self::parse_with(bytes, Duplicates::Refuse)
    }

    /// One document read under `duplicates` (module docs: the read path and what it never copies).
    ///
    /// # Errors
    /// As [`SecureJson::parse`].
    pub fn parse_with(bytes: &[u8], duplicates: Duplicates) -> Result<Self, JsonRefused> {
        if json::exceeds_max_depth(bytes, json::MAX_JSON_DEPTH) {
            return Err(JsonRefused::at("the JSON nesting is too deep", 0));
        }
        let mut decoded = SecureVec::zeroed(bytes.len());
        let mut text = SecureVec::with_capacity(bytes.len())?;
        let raw: Raw<'_> = json::from_slice_borrowed_native(bytes, &mut decoded)
            .map_err(|e| JsonRefused::at(e.reason(), e.offset()))?;
        let root = adopt(&mut text, &raw, duplicates)?;
        drop(raw);
        drop(decoded);
        Ok(Self { text, root })
    }

    /// A core-built value (a public URL, upstream facts, route auth facts) as a tree: core text, no
    /// operator's.
    ///
    /// # Errors
    /// [`Overflow`] when the arena cannot hold it.
    pub fn from_value(value: &json::Value) -> Result<Self, Overflow> {
        let mut text = SecureVec::new();
        let root = from_sonic(&mut text, value)?;
        Ok(Self { text, root })
    }

    /// The whole tree.
    #[must_use]
    pub fn view(&self) -> View<'_> {
        View {
            arena: &self.text,
            node: &self.root,
        }
    }

    /// The node `pointer` (RFC 6901) names.
    #[must_use]
    pub fn pointer(&self, pointer: &str) -> Option<View<'_>> {
        self.view().pointer(pointer)
    }

    /// The whole tree, for editing.
    pub fn root_mut(&mut self) -> Slot<'_> {
        Slot {
            arena: &mut self.text,
            node: &mut self.root,
        }
    }

    /// The node `pointer` names, for editing.
    pub fn pointer_mut(&mut self, pointer: &str) -> Option<Slot<'_>> {
        let path = locate(&self.text, &self.root, pointer)?;
        let mut node = &mut self.root;
        for at in path {
            node = child_mut(node, at)?;
        }
        Some(Slot {
            arena: &mut self.text,
            node,
        })
    }

    /// The node `pointer` names, moved out into its own tree (`null` left in its place); the old text in this
    /// arena is wiped.
    pub fn take_at(&mut self, pointer: &str) -> Option<Result<SecureJson, Overflow>> {
        self.pointer_mut(pointer).map(|mut slot| slot.take())
    }

    /// RFC 7386: `patch` merged into this tree (absent members keep their values, a `null` removes one, objects
    /// merge recursively, anything else replaces).
    ///
    /// # Errors
    /// [`Overflow`] when the arena cannot hold the result.
    pub fn merge_patch(&mut self, patch: View<'_>) -> Result<(), Overflow> {
        self.root_mut().merge(patch)
    }

    /// Compact JSON into `out`, members in key order, numbers as their lexemes.
    ///
    /// # Errors
    /// [`Overflow`] when `out` cannot grow.
    pub fn write_into(&self, out: &mut SecureVec) -> Result<(), Overflow> {
        self.view().write_into(out)
    }

    /// [`SecureJson::write_into`] with each number lexeme spelled by `number` (a reader that hands the plugin a
    /// value in another spelling, such as binary64, keeps it byte for byte).
    ///
    /// # Errors
    /// [`Overflow`] when `out` cannot grow, or what `number` returns.
    pub fn write_with_numbers(
        &self,
        out: &mut SecureVec,
        number: &mut dyn FnMut(&str, &mut SecureVec) -> Result<(), Overflow>,
    ) -> Result<(), Overflow> {
        write_node(&self.text, &self.root, out, Some(number))
    }

    /// The compact JSON, in custody.
    ///
    /// # Errors
    /// [`Overflow`] when the buffer cannot be allocated.
    pub fn to_secure_vec(&self) -> Result<SecureVec, Overflow> {
        let mut out = SecureVec::with_capacity(self.text.len().saturating_add(16))?;
        self.write_into(&mut out)?;
        Ok(out)
    }
}

/// A sonic tree (core text) copied into the arena.
fn from_sonic(arena: &mut SecureVec, value: &json::Value) -> Result<Node, Overflow> {
    Ok(match value.get_type() {
        JsonType::Null => Node::Null,
        JsonType::Boolean => Node::Bool(value.as_bool().unwrap_or_default()),
        JsonType::Number => {
            let lexeme = json::number_text(value).unwrap_or_default();
            Node::Number(put(arena, lexeme.as_bytes())?)
        }
        JsonType::String => {
            Node::String(put(arena, value.as_str().unwrap_or_default().as_bytes())?)
        }
        JsonType::Array => {
            let mut out = Vec::new();
            if let Some(items) = value.as_array() {
                for item in items.iter() {
                    out.push(from_sonic(arena, item)?);
                }
            }
            Node::Array(out)
        }
        JsonType::Object => {
            let mut out = Vec::new();
            if let Some(members) = value.as_object() {
                for (key, member) in members.iter() {
                    let key = put(arena, key.as_bytes())?;
                    out.push((key, from_sonic(arena, member)?));
                }
            }
            // Core-built: a repeated key cannot occur (a sonic object holds one per key); last wins regardless.
            match settle_members(arena, out, Duplicates::LastWins) {
                Ok(node) => node,
                Err(_) => return Err(Overflow),
            }
        }
    })
}

/// A number speller for [`write_node`]: writes one number lexeme into `out` in the reader's spelling.
type SpellNumber<'n> = dyn FnMut(&str, &mut SecureVec) -> Result<(), Overflow> + 'n;

fn write_node<'n>(
    arena: &[u8],
    node: &Node,
    out: &mut SecureVec,
    mut number: Option<&mut SpellNumber<'n>>,
) -> Result<(), Overflow> {
    match node {
        Node::Null => out.extend(b"null"),
        Node::Bool(true) => out.extend(b"true"),
        Node::Bool(false) => out.extend(b"false"),
        Node::Number(t) => match number.as_deref_mut() {
            Some(spell) => spell(text_at(arena, *t), out),
            None => out.extend(text_at(arena, *t).as_bytes()),
        },
        Node::String(t) => push_json_string(out, text_at(arena, *t)),
        Node::Array(items) => {
            out.push(b'[')?;
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',')?;
                }
                write_node(arena, item, out, number.as_deref_mut())?;
            }
            out.push(b']')
        }
        Node::Object(members) => {
            out.push(b'{')?;
            for (i, (key, value)) in members.iter().enumerate() {
                if i > 0 {
                    out.push(b',')?;
                }
                push_json_string(out, text_at(arena, *key))?;
                out.push(b':')?;
                write_node(arena, value, out, number.as_deref_mut())?;
            }
            out.push(b'}')
        }
    }
}

/// A borrowed node of a [`SecureJson`].
#[derive(Clone, Copy)]
pub struct View<'t> {
    arena: &'t [u8],
    node: &'t Node,
}

impl fmt::Debug for View<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "View({:?})", self.kind())
    }
}

impl<'t> View<'t> {
    /// The node's kind.
    #[must_use]
    pub fn kind(self) -> Kind {
        match self.node {
            Node::Null => Kind::Null,
            Node::Bool(_) => Kind::Bool,
            Node::Number(_) => Kind::Number,
            Node::String(_) => Kind::String,
            Node::Array(_) => Kind::Array,
            Node::Object(_) => Kind::Object,
        }
    }

    /// Whether the node is `null`.
    #[must_use]
    pub fn is_null(self) -> bool {
        matches!(self.node, Node::Null)
    }

    /// Whether the node is an object.
    #[must_use]
    pub fn is_object(self) -> bool {
        matches!(self.node, Node::Object(_))
    }

    /// Whether the node is an array.
    #[must_use]
    pub fn is_array(self) -> bool {
        matches!(self.node, Node::Array(_))
    }

    /// Whether the node is a string.
    #[must_use]
    pub fn is_string(self) -> bool {
        matches!(self.node, Node::String(_))
    }

    /// The string's text.
    #[must_use]
    pub fn as_text(self) -> Option<SecretText<'t>> {
        match self.node {
            Node::String(t) => Some(SecretText(text_at(self.arena, *t))),
            _ => None,
        }
    }

    /// The number's lexeme, as written.
    #[must_use]
    pub fn number_text(self) -> Option<SecretText<'t>> {
        match self.node {
            Node::Number(t) => Some(SecretText(text_at(self.arena, *t))),
            _ => None,
        }
    }

    /// The boolean, when the node is one.
    #[must_use]
    pub fn as_bool(self) -> Option<bool> {
        match self.node {
            Node::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// The number as `u64` when its lexeme is a non-negative integer that fits.
    #[must_use]
    pub fn as_u64(self) -> Option<u64> {
        self.number_text()?.expose().parse().ok()
    }

    /// The number as `i64` when its lexeme is an integer that fits.
    #[must_use]
    pub fn as_i64(self) -> Option<i64> {
        self.number_text()?.expose().parse().ok()
    }

    /// The member `key` of an object.
    #[must_use]
    pub fn get(self, key: &str) -> Option<View<'t>> {
        match self.node {
            Node::Object(members) => {
                let at = find(self.arena, members, key.as_bytes()).ok()?;
                Some(View {
                    arena: self.arena,
                    node: &members[at].1,
                })
            }
            _ => None,
        }
    }

    /// The element `index` of an array.
    #[must_use]
    pub fn at(self, index: usize) -> Option<View<'t>> {
        match self.node {
            Node::Array(items) => items.get(index).map(|node| View {
                arena: self.arena,
                node,
            }),
            _ => None,
        }
    }

    /// The number of members or elements (0 for a scalar).
    #[must_use]
    pub fn len(self) -> usize {
        match self.node {
            Node::Array(items) => items.len(),
            Node::Object(members) => members.len(),
            _ => 0,
        }
    }

    /// Whether the node has no members or elements.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    /// An object's members, in key order (empty for anything else).
    pub fn members(self) -> impl Iterator<Item = (SecretText<'t>, View<'t>)> + 't {
        let arena = self.arena;
        let members: &'t [(Text, Node)] = match self.node {
            Node::Object(members) => members,
            _ => &[],
        };
        members
            .iter()
            .map(move |(key, node)| (SecretText(text_at(arena, *key)), View { arena, node }))
    }

    /// An array's elements (empty for anything else).
    pub fn items(self) -> impl Iterator<Item = View<'t>> + 't {
        let arena = self.arena;
        let items: &'t [Node] = match self.node {
            Node::Array(items) => items,
            _ => &[],
        };
        items.iter().map(move |node| View { arena, node })
    }

    /// The node `pointer` (RFC 6901) names under this one.
    #[must_use]
    pub fn pointer(self, pointer: &str) -> Option<View<'t>> {
        let path = locate(self.arena, self.node, pointer)?;
        let mut node = self.node;
        for at in path {
            node = match node {
                Node::Object(members) => &members.get(at)?.1,
                Node::Array(items) => items.get(at)?,
                _ => return None,
            };
        }
        Some(View {
            arena: self.arena,
            node,
        })
    }

    /// Structural equality with `other` (strings and keys compared in constant time; numbers by lexeme).
    #[must_use]
    pub fn same(self, other: View<'_>) -> bool {
        same_node(self.arena, self.node, other.arena, other.node)
    }

    /// Structural equality with a core-built sonic value.
    #[must_use]
    pub fn same_value(self, other: &json::Value) -> bool {
        match (self.node, other.get_type()) {
            (Node::Null, JsonType::Null) => true,
            (Node::Bool(b), JsonType::Boolean) => other.as_bool() == Some(*b),
            (Node::Number(t), JsonType::Number) => json::number_text(other)
                .is_some_and(|lexeme| ct_eq(text_at(self.arena, *t).as_bytes(), lexeme.as_bytes())),
            (Node::String(t), JsonType::String) => other
                .as_str()
                .is_some_and(|s| ct_eq(text_at(self.arena, *t).as_bytes(), s.as_bytes())),
            (Node::Array(items), JsonType::Array) => other.as_array().is_some_and(|theirs| {
                items.len() == theirs.len()
                    && items.iter().zip(theirs.iter()).all(|(mine, theirs)| {
                        View {
                            arena: self.arena,
                            node: mine,
                        }
                        .same_value(theirs)
                    })
            }),
            (Node::Object(members), JsonType::Object) => other.as_object().is_some_and(|theirs| {
                members.len() == theirs.len()
                    && members.iter().all(|(key, mine)| {
                        theirs
                            .get(&text_at(self.arena, *key))
                            .is_some_and(|theirs| {
                                View {
                                    arena: self.arena,
                                    node: mine,
                                }
                                .same_value(theirs)
                            })
                    })
            }),
            _ => false,
        }
    }

    /// This node as a tree of its own (its text copied into a fresh arena).
    ///
    /// # Errors
    /// [`Overflow`] when the arena cannot be allocated.
    pub fn subtree(self) -> Result<SecureJson, Overflow> {
        let mut text = SecureVec::new();
        let root = copy_node(&mut text, self.arena, self.node)?;
        Ok(SecureJson { text, root })
    }

    /// This node as compact JSON into `out`.
    ///
    /// # Errors
    /// [`Overflow`] when `out` cannot grow.
    pub fn write_into(self, out: &mut SecureVec) -> Result<(), Overflow> {
        write_node(self.arena, self.node, out, None)
    }

    /// This node as compact JSON, in custody.
    ///
    /// # Errors
    /// [`Overflow`] when the buffer cannot be allocated.
    pub fn to_secure_vec(self) -> Result<SecureVec, Overflow> {
        let mut out = SecureVec::new();
        self.write_into(&mut out)?;
        Ok(out)
    }
}

fn same_node(a_arena: &[u8], a: &Node, b_arena: &[u8], b: &Node) -> bool {
    let text_eq = |x: Text, y: Text| {
        ct_eq(
            text_at(a_arena, x).as_bytes(),
            text_at(b_arena, y).as_bytes(),
        )
    };
    match (a, b) {
        (Node::Null, Node::Null) => true,
        (Node::Bool(x), Node::Bool(y)) => x == y,
        (Node::Number(x), Node::Number(y)) | (Node::String(x), Node::String(y)) => text_eq(*x, *y),
        (Node::Array(x), Node::Array(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y)
                    .all(|(x, y)| same_node(a_arena, x, b_arena, y))
        }
        (Node::Object(x), Node::Object(y)) => {
            x.len() == y.len()
                && x.iter().zip(y).all(|((xk, xv), (yk, yv))| {
                    text_eq(*xk, *yk) && same_node(a_arena, xv, b_arena, yv)
                })
        }
        _ => false,
    }
}

/// A node of a [`SecureJson`], for editing: the tree's one `&mut` (a move inside one tree goes through
/// [`SecureJson::take_at`] then an insert).
pub struct Slot<'t> {
    arena: &'t mut SecureVec,
    node: &'t mut Node,
}

impl fmt::Debug for Slot<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Slot({:?})", self.view().kind())
    }
}

impl Slot<'_> {
    /// This node, read-only.
    #[must_use]
    pub fn view(&self) -> View<'_> {
        View {
            arena: self.arena,
            node: &*self.node,
        }
    }

    /// Replace this node; the old text is wiped.
    fn replace(&mut self, node: Node) {
        let old = std::mem::replace(self.node, node);
        wipe_node(self.arena, &old);
    }

    /// Set this node to a copy of `value` (from another tree).
    ///
    /// # Errors
    /// [`Overflow`] when the arena cannot hold it.
    pub fn set(&mut self, value: View<'_>) -> Result<(), Overflow> {
        let node = copy_node(self.arena, value.arena, value.node)?;
        self.replace(node);
        Ok(())
    }

    /// Set this node to a copy of a core-built sonic value.
    ///
    /// # Errors
    /// [`Overflow`] when the arena cannot hold it.
    pub fn set_value(&mut self, value: &json::Value) -> Result<(), Overflow> {
        let node = from_sonic(self.arena, value)?;
        self.replace(node);
        Ok(())
    }

    /// Set this node to the string `text`.
    ///
    /// # Errors
    /// [`Overflow`] when the arena cannot hold it.
    pub fn set_str(&mut self, text: &str) -> Result<(), Overflow> {
        let t = put(self.arena, text.as_bytes())?;
        self.replace(Node::String(t));
        Ok(())
    }

    /// Set this node to `null`.
    pub fn set_null(&mut self) {
        self.replace(Node::Null);
    }

    /// Make this node an empty object unless it is one.
    pub fn make_object(&mut self) {
        if !matches!(self.node, Node::Object(_)) {
            self.replace(Node::Object(Vec::new()));
        }
    }

    /// The member `key` of this object, for editing.
    pub fn get_mut(&mut self, key: &str) -> Option<Slot<'_>> {
        let Node::Object(members) = &mut *self.node else {
            return None;
        };
        let at = find(self.arena, members, key.as_bytes()).ok()?;
        Some(Slot {
            arena: &mut *self.arena,
            node: &mut members[at].1,
        })
    }

    /// The element `index` of this array, for editing.
    pub fn at_mut(&mut self, index: usize) -> Option<Slot<'_>> {
        let Node::Array(items) = &mut *self.node else {
            return None;
        };
        Some(Slot {
            arena: &mut *self.arena,
            node: items.get_mut(index)?,
        })
    }

    /// The member `key` of this object, created as `null` when absent. None: this node is not an object.
    ///
    /// # Errors
    /// [`Overflow`] when the arena cannot hold the key.
    pub fn entry(&mut self, key: &str) -> Result<Option<Slot<'_>>, Overflow> {
        let Node::Object(members) = &mut *self.node else {
            return Ok(None);
        };
        let at = match find(self.arena, members, key.as_bytes()) {
            Ok(at) => at,
            Err(at) => {
                let k = put(self.arena, key.as_bytes())?;
                members.insert(at, (k, Node::Null));
                at
            }
        };
        Ok(Some(Slot {
            arena: &mut *self.arena,
            node: &mut members[at].1,
        }))
    }

    /// Insert (or replace) the member `key` of this object with a copy of `value`. False: this node is not an
    /// object.
    ///
    /// # Errors
    /// [`Overflow`] when the arena cannot hold it.
    pub fn insert(&mut self, key: &str, value: View<'_>) -> Result<bool, Overflow> {
        match self.entry(key)? {
            Some(mut slot) => {
                slot.set(value)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// [`Slot::insert`] of a core-built sonic value.
    ///
    /// # Errors
    /// [`Overflow`] when the arena cannot hold it.
    pub fn insert_value(&mut self, key: &str, value: &json::Value) -> Result<bool, Overflow> {
        match self.entry(key)? {
            Some(mut slot) => {
                slot.set_value(value)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Remove the member `key` of this object; its text is wiped. True when it was there.
    pub fn remove(&mut self, key: &str) -> bool {
        let Node::Object(members) = &mut *self.node else {
            return false;
        };
        let Ok(at) = find(self.arena, members, key.as_bytes()) else {
            return false;
        };
        let (k, value) = members.remove(at);
        wipe_text(self.arena, k);
        wipe_node(self.arena, &value);
        true
    }

    /// This node moved out into its own tree, `null` left in its place; the old text here is wiped.
    ///
    /// # Errors
    /// [`Overflow`] when the new arena cannot be allocated.
    pub fn take(&mut self) -> Result<SecureJson, Overflow> {
        let taken = self.view().subtree()?;
        self.replace(Node::Null);
        Ok(taken)
    }

    /// RFC 7386 merge of `patch` into this node.
    ///
    /// # Errors
    /// [`Overflow`] when the arena cannot hold the result.
    pub fn merge(&mut self, patch: View<'_>) -> Result<(), Overflow> {
        let Node::Object(fields) = patch.node else {
            return self.set(patch);
        };
        self.make_object();
        for (key, value) in fields {
            let key = text_at(patch.arena, *key);
            let value = View {
                arena: patch.arena,
                node: value,
            };
            if value.is_null() {
                self.remove(key);
            } else if let Some(mut slot) = self.entry(key)? {
                slot.merge(value)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/secure_json_tests.rs"]
mod tests;
