// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The schema side of `json::SchemaCheck`: a closed subset of JSON Schema 2020-12, compiled once.
//!
//! Every member of a schema object is a keyword this module implements, an annotation it accepts and
//! ignores, or a refusal: an unknown or unsupported keyword refuses the whole schema at compile, so a
//! schema is never silently checked by less than it says (fail closed). The subset is what the
//! engine's run-time schemas use (secret D_REF_SCHEMA and D_SCHEMA, plane D_PROVIDER_SCHEMA, the
//! provider ownership schema) and the settings profile's integer-token keyword:
//!
//! - assertions: `type`, `enum`, `const`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`,
//!   `minLength`, `maxLength`, `pattern`, `minItems`, `maxItems`, `uniqueItems`, `minProperties`,
//!   `maxProperties`, `required`;
//! - applicators: `properties`, `patternProperties`, `additionalProperties`, `propertyNames`, `items`
//!   (one schema), `allOf`, `anyOf`, `oneOf`, `not`, `if`/`then`/`else`, `$ref` (a JSON Pointer
//!   fragment into the same document), `$defs` (and `definitions`, a `$ref` target table);
//! - annotations (accepted, never asserted): `$schema` (2020-12 only), `$comment`, `title`,
//!   `description`, `default`, `examples`, `readOnly`, `writeOnly`, `deprecated`, `contentEncoding`,
//!   `contentMediaType`, and every `x-` extension (`x-busbar-integer-token` asserts under the
//!   settings profile).
//!
//! Refused: `format`, `multipleOf`, `prefixItems`, `contains`, `unevaluated*`, `dependent*`, `$id`,
//! `$anchor`, `$dynamic*`, any other draft's `$schema`, and every other word.

use std::collections::{BTreeMap, HashMap};

use regex::Regex;

use super::ecma;
use crate::json::{JsonContainerTrait as _, JsonNumberTrait as _, JsonValueTrait as _, Value};

/// The one draft a schema may name.
const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";
/// The settings-profile keyword.
const INTEGER_TOKEN: &str = "x-busbar-integer-token";

/// The longest `pattern` (or `patternProperties` key) compiled, in bytes.
const MAX_PATTERN_BYTES: usize = 4096;
/// The compiled size cap of one pattern (the regex crate's program and lazy DFA caps).
const REGEX_SIZE_LIMIT: usize = 1 << 18;
/// The deepest group nesting a pattern may have.
const REGEX_NEST_LIMIT: u32 = 64;
/// The most patterns one schema compiles.
const MAX_PATTERNS: usize = 1024;
/// The most translated pattern text one schema compiles, in bytes.
const MAX_PATTERN_TEXT: usize = 1 << 16;

/// How the settings profile's keyword is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    /// Standard JSON Schema: `x-busbar-integer-token` is an annotation like any `x-` word.
    Standard,
    /// The schema declares `integer-token-v1`: the keyword asserts.
    Profile,
    /// Compiled under the profile without declaring it: the keyword is refused.
    Undeclared,
}

/// The instance types `type` names.
pub(super) mod types {
    pub(in super::super) const NULL: u8 = 1;
    pub(in super::super) const BOOLEAN: u8 = 1 << 1;
    pub(in super::super) const OBJECT: u8 = 1 << 2;
    pub(in super::super) const ARRAY: u8 = 1 << 3;
    pub(in super::super) const NUMBER: u8 = 1 << 4;
    pub(in super::super) const STRING: u8 = 1 << 5;
    pub(in super::super) const INTEGER: u8 = 1 << 6;
}

/// A number exactly as the binary64 reader gave it.
#[derive(Debug, Clone, Copy)]
pub(super) enum Num {
    U(u64),
    I(i64),
    F(f64),
}

impl Num {
    pub(super) fn of(value: &Value) -> Option<Self> {
        let number = value.as_number()?;
        if let Some(unsigned) = number.as_u64() {
            Some(Self::U(unsigned))
        } else if let Some(signed) = number.as_i64() {
            Some(Self::I(signed))
        } else {
            number.as_f64().map(Self::F)
        }
    }
}

/// A compiled ECMA-262 pattern and its source (named in a schema path).
#[derive(Debug)]
pub(super) struct Pattern {
    pub(super) source: String,
    pub(super) regex: Regex,
}

/// `x-busbar-integer-token` under the profile.
#[derive(Debug, Clone, Copy)]
pub(super) struct IntegerToken {
    pub(super) signed: bool,
    pub(super) nullable: bool,
}

/// One schema object's keywords. Node indices name other compiled schemas.
#[derive(Debug, Default)]
pub(super) struct Keywords {
    pub(super) reference: Option<usize>,
    pub(super) types: Option<u8>,
    pub(super) constant: Option<Value>,
    pub(super) one_of_values: Option<Vec<Value>>,
    pub(super) minimum: Option<Num>,
    pub(super) maximum: Option<Num>,
    pub(super) exclusive_minimum: Option<Num>,
    pub(super) exclusive_maximum: Option<Num>,
    pub(super) min_length: Option<u64>,
    pub(super) max_length: Option<u64>,
    pub(super) pattern: Option<Pattern>,
    pub(super) items: Option<usize>,
    pub(super) min_items: Option<u64>,
    pub(super) max_items: Option<u64>,
    pub(super) unique_items: bool,
    pub(super) required: Vec<String>,
    pub(super) properties: BTreeMap<String, usize>,
    pub(super) pattern_properties: Vec<(Pattern, usize)>,
    pub(super) additional_properties: Option<usize>,
    pub(super) property_names: Option<usize>,
    pub(super) min_properties: Option<u64>,
    pub(super) max_properties: Option<u64>,
    pub(super) all_of: Vec<usize>,
    pub(super) any_of: Vec<usize>,
    pub(super) one_of: Vec<usize>,
    pub(super) not: Option<usize>,
    pub(super) condition: Option<usize>,
    pub(super) then: Option<usize>,
    pub(super) otherwise: Option<usize>,
    pub(super) integer_token: Option<IntegerToken>,
}

/// One compiled schema.
#[derive(Debug)]
pub(super) enum Node {
    /// `true` or `false`.
    Bool(bool),
    /// A schema object.
    Object(Box<Keywords>),
    /// A `$ref` target, compiled at the node it names.
    Alias(usize),
}

/// A compiled schema document: the nodes and the root's index.
#[derive(Debug)]
pub(super) struct Compiled {
    pub(super) nodes: Vec<Node>,
    pub(super) root: usize,
}

/// Compile one standalone ECMA-262 pattern under the same length, translated-size, DFA-size and
/// nesting limits [`SchemaCheck`] enforces.
pub(super) fn compile_pattern(source: &str) -> Result<Regex, &'static str> {
    if source.len() > MAX_PATTERN_BYTES {
        return Err("a pattern is too long");
    }
    let translated = ecma::translate(source)?;
    if translated.len() > MAX_PATTERN_TEXT {
        return Err("the patterns are too long together");
    }
    build_regex(&translated)
}

fn build_regex(translated: &str) -> Result<Regex, &'static str> {
    regex::RegexBuilder::new(translated)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .nest_limit(REGEX_NEST_LIMIT)
        .build()
        .map_err(|_| "a pattern does not compile")
}

/// Compile `document` under `mode`. The refusal is a fixed reason (never schema text).
pub(super) fn compile(document: &Value, mode: Mode) -> Result<Compiled, &'static str> {
    let mut compiler = Compiler {
        document,
        mode,
        nodes: Vec::new(),
        compiled: HashMap::new(),
        reserved: HashMap::new(),
        pending: Vec::new(),
        patterns: 0,
        pattern_text: 0,
    };
    let root = compiler.schema(document)?;
    // `$ref` targets compile here, one after another, never from inside the schema that names
    // them: a chain of references cannot deepen the compiler's stack.
    while let Some((slot, target)) = compiler.pending.pop() {
        let at = compiler.compiled_schema(target)?;
        compiler.nodes[slot] = Node::Alias(at);
    }
    Ok(Compiled {
        nodes: compiler.nodes,
        root,
    })
}

struct Compiler<'d> {
    document: &'d Value,
    mode: Mode,
    nodes: Vec<Node>,
    /// Each schema location already compiled, by address.
    compiled: HashMap<usize, usize>,
    /// Each location a `$ref` names that has not compiled yet: the slot that will alias it.
    reserved: HashMap<usize, usize>,
    /// Reserved `$ref` slots and the location each names.
    pending: Vec<(usize, &'d Value)>,
    patterns: usize,
    pattern_text: usize,
}

/// A location's identity in the parsed document: its address (never dereferenced).
fn location(value: &Value) -> usize {
    std::ptr::from_ref(value) as usize
}

impl<'d> Compiler<'d> {
    fn push(&mut self, node: Node) -> usize {
        self.nodes.push(node);
        self.nodes.len() - 1
    }

    /// One schema (an object or a boolean): a location a `$ref` reserved answers with that slot.
    fn schema(&mut self, value: &'d Value) -> Result<usize, &'static str> {
        if let Some(&slot) = self.reserved.get(&location(value)) {
            return Ok(slot);
        }
        self.compiled_schema(value)
    }

    /// Compile one schema; a location compiles once.
    fn compiled_schema(&mut self, value: &'d Value) -> Result<usize, &'static str> {
        if let Some(&at) = self.compiled.get(&location(value)) {
            return Ok(at);
        }
        let node = if let Some(flag) = value.as_bool() {
            Node::Bool(flag)
        } else if let Some(object) = value.as_object() {
            let mut keywords = Keywords::default();
            for (key, member) in object.iter() {
                self.keyword(&mut keywords, object, key, member)?;
            }
            Node::Object(Box::new(keywords))
        } else {
            return Err("a schema is an object or a boolean");
        };
        let at = self.push(node);
        self.compiled.insert(location(value), at);
        Ok(at)
    }

    fn schemas(&mut self, value: &'d Value) -> Result<Vec<usize>, &'static str> {
        let items = value
            .as_array()
            .filter(|items| !items.is_empty())
            .ok_or("an applicator list is a non-empty array of schemas")?;
        items.iter().map(|item| self.schema(item)).collect()
    }

    fn pattern(&mut self, source: &str) -> Result<Pattern, &'static str> {
        self.patterns += 1;
        if self.patterns > MAX_PATTERNS {
            return Err("too many patterns");
        }
        if source.len() > MAX_PATTERN_BYTES {
            return Err("a pattern is too long");
        }
        let translated = ecma::translate(source)?;
        self.pattern_text += translated.len();
        if self.pattern_text > MAX_PATTERN_TEXT {
            return Err("the patterns are too long together");
        }
        Ok(Pattern {
            source: source.to_owned(),
            regex: build_regex(&translated)?,
        })
    }

    /// The node a `$ref` names: compiled already, or a reserved slot whose target compiles after
    /// the current schema (never from inside it).
    fn reference(&mut self, value: &Value) -> Result<usize, &'static str> {
        let text = value.as_str().ok_or("$ref is a string")?;
        let target = resolve(self.document, text)?;
        if !target.is_object() && target.as_bool().is_none() {
            return Err("$ref names no schema");
        }
        let at = location(target);
        if let Some(&node) = self.compiled.get(&at).or_else(|| self.reserved.get(&at)) {
            return Ok(node);
        }
        // A placeholder until the target compiles; `compile` replaces it before returning.
        let slot = self.push(Node::Bool(false));
        self.reserved.insert(at, slot);
        self.pending.push((slot, target));
        Ok(slot)
    }

    fn keyword(
        &mut self,
        keywords: &mut Keywords,
        object: &'d crate::json::Map,
        key: &str,
        value: &'d Value,
    ) -> Result<(), &'static str> {
        match key {
            "$schema" => match value.as_str() {
                Some(DRAFT_2020_12) => {}
                Some(uri) if uri.strip_suffix('#') == Some(DRAFT_2020_12) => {}
                _ => return Err("only JSON Schema 2020-12 is supported"),
            },
            "$ref" => keywords.reference = Some(self.reference(value)?),
            "$defs" | "definitions" => {
                let table = value.as_object().ok_or("$defs is an object of schemas")?;
                for (_, member) in table.iter() {
                    self.schema(member)?;
                }
            }
            "$comment" | "title" | "description" | "contentEncoding" | "contentMediaType" => {
                if !value.is_str() {
                    return Err("an annotation is a string");
                }
            }
            "readOnly" | "writeOnly" | "deprecated" => {
                if value.as_bool().is_none() {
                    return Err("an annotation is a boolean");
                }
            }
            "default" => {}
            "examples" => {
                if !value.is_array() {
                    return Err("examples is an array");
                }
            }
            "type" => keywords.types = Some(type_set(value)?),
            "enum" => {
                let values = value.as_array().ok_or("enum is an array")?;
                keywords.one_of_values = Some(values.to_vec());
            }
            "const" => keywords.constant = Some(value.clone()),
            "minimum" => keywords.minimum = Some(number(value)?),
            "maximum" => keywords.maximum = Some(number(value)?),
            "exclusiveMinimum" => keywords.exclusive_minimum = Some(number(value)?),
            "exclusiveMaximum" => keywords.exclusive_maximum = Some(number(value)?),
            "minLength" => keywords.min_length = Some(count(value)?),
            "maxLength" => keywords.max_length = Some(count(value)?),
            "pattern" => {
                let source = value.as_str().ok_or("pattern is a string")?;
                keywords.pattern = Some(self.pattern(source)?);
            }
            "items" => keywords.items = Some(self.schema(value)?),
            "minItems" => keywords.min_items = Some(count(value)?),
            "maxItems" => keywords.max_items = Some(count(value)?),
            "uniqueItems" => {
                keywords.unique_items = value.as_bool().ok_or("uniqueItems is a boolean")?;
            }
            "required" => {
                let names = value.as_array().ok_or("required is an array of strings")?;
                for name in names.iter() {
                    let name = name.as_str().ok_or("required is an array of strings")?;
                    if keywords.required.iter().any(|seen| seen == name) {
                        return Err("required names a property twice");
                    }
                    keywords.required.push(name.to_owned());
                }
            }
            "properties" => {
                let table = value
                    .as_object()
                    .ok_or("properties is an object of schemas")?;
                for (name, member) in table.iter() {
                    let at = self.schema(member)?;
                    keywords.properties.insert(name.to_owned(), at);
                }
            }
            "patternProperties" => {
                let table = value
                    .as_object()
                    .ok_or("patternProperties is an object of schemas")?;
                for (source, member) in table.iter() {
                    let pattern = self.pattern(source)?;
                    let at = self.schema(member)?;
                    keywords.pattern_properties.push((pattern, at));
                }
            }
            "additionalProperties" => keywords.additional_properties = Some(self.schema(value)?),
            "propertyNames" => keywords.property_names = Some(self.schema(value)?),
            "minProperties" => keywords.min_properties = Some(count(value)?),
            "maxProperties" => keywords.max_properties = Some(count(value)?),
            "allOf" => keywords.all_of = self.schemas(value)?,
            "anyOf" => keywords.any_of = self.schemas(value)?,
            "oneOf" => keywords.one_of = self.schemas(value)?,
            "not" => keywords.not = Some(self.schema(value)?),
            "if" => keywords.condition = Some(self.schema(value)?),
            "then" => keywords.then = Some(self.schema(value)?),
            "else" => keywords.otherwise = Some(self.schema(value)?),
            INTEGER_TOKEN => match self.mode {
                Mode::Standard => {}
                Mode::Undeclared => {
                    return Err(
                        "x-busbar-integer-token requires integer-token-v1 settings profile",
                    );
                }
                Mode::Profile => keywords.integer_token = Some(integer_token(object, value)?),
            },
            extension if extension.starts_with("x-") => {}
            _ => return Err("unsupported keyword"),
        }
        Ok(())
    }
}

/// The type names of `type`: one name, or a non-empty array of distinct names.
fn type_set(value: &Value) -> Result<u8, &'static str> {
    fn one(name: Option<&str>) -> Result<u8, &'static str> {
        Ok(match name {
            Some("null") => types::NULL,
            Some("boolean") => types::BOOLEAN,
            Some("object") => types::OBJECT,
            Some("array") => types::ARRAY,
            Some("number") => types::NUMBER,
            Some("string") => types::STRING,
            Some("integer") => types::INTEGER,
            _ => return Err("type names a JSON Schema type"),
        })
    }
    if let Some(names) = value.as_array() {
        if names.is_empty() {
            return Err("type names a JSON Schema type");
        }
        let mut set = 0;
        for name in names.iter() {
            let bit = one(name.as_str())?;
            if set & bit != 0 {
                return Err("type names a type twice");
            }
            set |= bit;
        }
        Ok(set)
    } else {
        one(value.as_str())
    }
}

fn number(value: &Value) -> Result<Num, &'static str> {
    Num::of(value).ok_or("a numeric bound is a number")
}

/// A non-negative integer bound (`1.0` is one, as JSON Schema's meta-schema reads it).
fn count(value: &Value) -> Result<u64, &'static str> {
    const REFUSED: &str = "a count is a non-negative integer";
    match Num::of(value).ok_or(REFUSED)? {
        Num::U(count) => Ok(count),
        Num::I(_) => Err(REFUSED),
        Num::F(float) if float >= 0.0 && float.fract() == 0.0 => {
            // A float that integral is at least 2^53; beyond u64 it bounds nothing smaller.
            Ok(if float >= u64::MAX as f64 {
                u64::MAX
            } else {
                float as u64
            })
        }
        Num::F(_) => Err(REFUSED),
    }
}

/// The keyword on an `integer` (or `integer`/`null`) schema, `signed` or `unsigned`.
fn integer_token(object: &crate::json::Map, value: &Value) -> Result<IntegerToken, &'static str> {
    let kind = object.get(&"type");
    let nullable = if kind.and_then(|kind| kind.as_str()) == Some("integer") {
        false
    } else if let Some(kinds) = kind.and_then(|kind| kind.as_array()).filter(|kinds| {
        kinds.iter().any(|kind| kind.as_str() == Some("integer"))
            && kinds
                .iter()
                .all(|kind| matches!(kind.as_str(), Some("integer" | "null")))
    }) {
        kinds.iter().any(|kind| kind.as_str() == Some("null"))
    } else {
        return Err("x-busbar-integer-token requires integer or integer/null type");
    };
    let signed = match value.as_str() {
        Some("signed") => true,
        Some("unsigned") => false,
        _ => return Err("x-busbar-integer-token must be signed or unsigned"),
    };
    Ok(IntegerToken { signed, nullable })
}

/// The location a `$ref` names: `#` and a JSON Pointer (RFC 6901) into this document. A percent
/// escape, a relative or absolute URI, or a pointer that names nothing is refused.
fn resolve<'d>(document: &'d Value, reference: &str) -> Result<&'d Value, &'static str> {
    const REFUSED: &str = "$ref is a JSON Pointer fragment into this document";
    let pointer = reference.strip_prefix('#').ok_or(REFUSED)?;
    if pointer.contains('%') {
        return Err(REFUSED);
    }
    if pointer.is_empty() {
        return Ok(document);
    }
    let pointer = pointer.strip_prefix('/').ok_or(REFUSED)?;
    let mut at = document;
    for raw in pointer.split('/') {
        let token = unescape(raw).ok_or(REFUSED)?;
        at = if let Some(object) = at.as_object() {
            object.get(&token).ok_or(REFUSED)?
        } else if let Some(items) = at.as_array() {
            if token.len() > 1 && token.starts_with('0') {
                return Err(REFUSED);
            }
            let index: usize = token.parse().map_err(|_| REFUSED)?;
            items.get(index).ok_or(REFUSED)?
        } else {
            return Err(REFUSED);
        };
    }
    Ok(at)
}

/// One pointer token: `~1` is `/`, `~0` is `~`; any other `~` is malformed.
fn unescape(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '~' {
            match chars.next() {
                Some('0') => out.push('~'),
                Some('1') => out.push('/'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}
