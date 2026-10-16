// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The instance side of `json::SchemaCheck`: one compiled schema judged against one document.
//!
//! Evaluation is bounded: a `$ref` cycle, or a schema whose applicators fan out (an `anyOf` of
//! `$ref`s whose targets fan out again), cannot exhaust the stack or the CPU. Past
//! [`MAX_DEPTH`] nested schemas or [`BUDGET`] evaluation steps the instance is refused, and that
//! refusal is never inverted by `not`, a failed `if` or a failed branch: it is a refusal of the
//! whole check (fail closed).

use std::cmp::Ordering;

use super::compile::{Compiled, IntegerToken, Keywords, Node, Num, types};
use crate::json::{JsonType, JsonValueTrait as _, Value};

/// The most schemas nested in one evaluation (`$ref` hops included).
const MAX_DEPTH: usize = 128;
/// The most evaluation steps (schemas entered, pairs compared) in one check.
const BUDGET: u64 = 1 << 22;
/// The longest rendering of an instance in a refusal, in characters.
const SHOWN: usize = 120;

/// The first refusal: where in the instance, which keyword, and why.
#[derive(Debug)]
pub(super) struct Failure {
    pub(super) instance_path: String,
    pub(super) schema_path: String,
    pub(super) message: String,
}

/// Why a schema did not hold.
enum Fail {
    /// The instance is not valid here; the detail is built only when the caller reports it.
    Invalid(Option<Box<Failure>>),
    /// A limit was reached: the whole check refuses, whatever encloses this schema.
    Abort(&'static str),
}

type Outcome = Result<(), Fail>;

/// One numeric bound check: the bound, its keyword, whether the comparison passes, and the refusal text.
type Passes = fn(Ordering) -> bool;
type NumericCheck = (Option<Num>, &'static str, Passes, &'static str);

/// One segment of a JSON Pointer, linked to its parent on the stack.
#[derive(Clone, Copy)]
enum Segment<'a> {
    Root,
    Key(&'a str),
    Index(usize),
}

#[derive(Clone, Copy)]
struct Path<'a> {
    parent: Option<&'a Path<'a>>,
    segment: Segment<'a>,
}

impl<'a> Path<'a> {
    const ROOT: Path<'static> = Path {
        parent: None,
        segment: Segment::Root,
    };

    fn key<'b>(&'b self, key: &'b str) -> Path<'b> {
        Path {
            parent: Some(self),
            segment: Segment::Key(key),
        }
    }

    fn index(&self, index: usize) -> Path<'_> {
        Path {
            parent: Some(self),
            segment: Segment::Index(index),
        }
    }

    /// The pointer (RFC 6901): `~` as `~0`, `/` as `~1`.
    fn render(&self) -> String {
        let mut segments = Vec::new();
        let mut at = Some(self);
        while let Some(path) = at {
            segments.push(path.segment);
            at = path.parent;
        }
        let mut out = String::new();
        for segment in segments.iter().rev() {
            match segment {
                Segment::Root => {}
                Segment::Key(key) => {
                    out.push('/');
                    for c in key.chars() {
                        match c {
                            '~' => out.push_str("~0"),
                            '/' => out.push_str("~1"),
                            c => out.push(c),
                        }
                    }
                }
                Segment::Index(index) => {
                    out.push('/');
                    out.push_str(&index.to_string());
                }
            }
        }
        out
    }
}

struct Cx {
    budget: u64,
    /// Whether a refusal's detail is wanted (off inside a branch whose failure is not reported).
    detail: bool,
}

impl Cx {
    fn spend(&mut self) -> Outcome {
        self.spend_n(1)
    }

    /// Charge work in proportion to its size (a scan of `bytes` costs one step per 64 bytes, at least one).
    fn spend_bytes(&mut self, bytes: usize) -> Outcome {
        self.spend_n(1 + (bytes as u64) / 64)
    }

    fn spend_n(&mut self, steps: u64) -> Outcome {
        if self.budget < steps {
            self.budget = 0;
            return Err(Fail::Abort("schema evaluation exceeded its step limit"));
        }
        self.budget -= steps;
        Ok(())
    }

    fn invalid(
        &self,
        instance: &Path<'_>,
        schema: &Path<'_>,
        keyword: &'static str,
        message: impl FnOnce() -> String,
    ) -> Fail {
        Fail::Invalid(self.detail.then(|| {
            Box::new(Failure {
                instance_path: instance.render(),
                schema_path: schema.key(keyword).render(),
                message: message(),
            })
        }))
    }
}

impl Compiled {
    pub(super) fn is_valid(&self, instance: &Value) -> bool {
        let mut cx = Cx {
            budget: BUDGET,
            detail: false,
        };
        self.node(self.root, instance, &Path::ROOT, &Path::ROOT, &mut cx, 0)
            .is_ok()
    }

    pub(super) fn validate(&self, instance: &Value) -> Result<(), Failure> {
        let mut cx = Cx {
            budget: BUDGET,
            detail: true,
        };
        match self.node(self.root, instance, &Path::ROOT, &Path::ROOT, &mut cx, 0) {
            Ok(()) => Ok(()),
            Err(Fail::Invalid(Some(failure))) => Err(*failure),
            Err(Fail::Invalid(None)) => Err(Failure {
                instance_path: String::new(),
                schema_path: String::new(),
                message: "the instance does not match the schema".into(),
            }),
            Err(Fail::Abort(reason)) => Err(Failure {
                instance_path: String::new(),
                schema_path: String::from("/limit"),
                message: reason.into(),
            }),
        }
    }

    /// Whether `at` holds, without detail; a limit still aborts the whole check.
    fn holds(
        &self,
        at: usize,
        v: &Value,
        ip: &Path<'_>,
        sp: &Path<'_>,
        cx: &mut Cx,
        depth: usize,
    ) -> Result<bool, Fail> {
        let detail = std::mem::replace(&mut cx.detail, false);
        let outcome = self.node(at, v, ip, sp, cx, depth);
        cx.detail = detail;
        match outcome {
            Ok(()) => Ok(true),
            Err(Fail::Invalid(_)) => Ok(false),
            Err(abort) => Err(abort),
        }
    }

    fn node(
        &self,
        at: usize,
        v: &Value,
        ip: &Path<'_>,
        sp: &Path<'_>,
        cx: &mut Cx,
        depth: usize,
    ) -> Outcome {
        if depth >= MAX_DEPTH {
            return Err(Fail::Abort("schema evaluation exceeded its depth limit"));
        }
        cx.spend()?;
        match &self.nodes[at] {
            Node::Bool(true) => Ok(()),
            Node::Bool(false) => Err(Fail::Invalid(cx.detail.then(|| {
                Box::new(Failure {
                    instance_path: ip.render(),
                    schema_path: sp.render(),
                    message: format!("False schema does not allow {}", shown(v)),
                })
            }))),
            Node::Alias(target) => self.node(*target, v, ip, sp, cx, depth + 1),
            Node::Object(keywords) => self.keywords(keywords, v, ip, sp, cx, depth + 1),
        }
    }

    fn keywords(
        &self,
        k: &Keywords,
        v: &Value,
        ip: &Path<'_>,
        sp: &Path<'_>,
        cx: &mut Cx,
        depth: usize,
    ) -> Outcome {
        if let Some(target) = k.reference {
            self.node(target, v, ip, &sp.key("$ref"), cx, depth)?;
        }
        if let Some(set) = k.types
            && !has_type(v, set)
        {
            return Err(cx.invalid(ip, sp, "type", || {
                format!("{} is not of type {}", shown(v), type_names(set))
            }));
        }
        if let Some(constant) = &k.constant
            && !equal(v, constant, cx)?
        {
            return Err(cx.invalid(ip, sp, "const", || {
                format!("{} was expected", shown(constant))
            }));
        }
        if let Some(values) = &k.one_of_values {
            let mut found = false;
            for value in values {
                if equal(v, value, cx)? {
                    found = true;
                    break;
                }
            }
            if !found {
                return Err(cx.invalid(ip, sp, "enum", || {
                    format!("{} is not one of the enumerated values", shown(v))
                }));
            }
        }
        if let Some(n) = Num::of(v) {
            self.numeric(k, n, v, ip, sp, cx)?;
        }
        if let Some(text) = v.as_str() {
            self.string(k, text, v, ip, sp, cx)?;
        }
        if let Some(items) = v.as_array() {
            self.array(k, items, v, ip, sp, cx, depth)?;
        }
        if let Some(object) = v.as_object() {
            self.object(k, object, v, ip, sp, cx, depth)?;
        }
        for (i, &branch) in k.all_of.iter().enumerate() {
            let at = sp.key("allOf");
            self.node(branch, v, ip, &at.index(i), cx, depth)?;
        }
        if !k.any_of.is_empty() {
            let at = sp.key("anyOf");
            let mut held = false;
            for (i, &branch) in k.any_of.iter().enumerate() {
                if self.holds(branch, v, ip, &at.index(i), cx, depth)? {
                    held = true;
                    break;
                }
            }
            if !held {
                return Err(cx.invalid(ip, sp, "anyOf", || {
                    format!(
                        "{} is not valid under any of the schemas listed in the 'anyOf' keyword",
                        shown(v)
                    )
                }));
            }
        }
        if !k.one_of.is_empty() {
            let at = sp.key("oneOf");
            let mut held = 0;
            for (i, &branch) in k.one_of.iter().enumerate() {
                if self.holds(branch, v, ip, &at.index(i), cx, depth)? {
                    held += 1;
                    if held > 1 {
                        break;
                    }
                }
            }
            if held != 1 {
                return Err(cx.invalid(ip, sp, "oneOf", || {
                    if held == 0 {
                        format!(
                            "{} is not valid under any of the schemas listed in the 'oneOf' keyword",
                            shown(v)
                        )
                    } else {
                        format!(
                            "{} is valid under more than one of the schemas listed in the 'oneOf' keyword",
                            shown(v)
                        )
                    }
                }));
            }
        }
        if let Some(negated) = k.not
            && self.holds(negated, v, ip, &sp.key("not"), cx, depth)?
        {
            return Err(cx.invalid(ip, sp, "not", || {
                format!("{} is not allowed by the 'not' keyword", shown(v))
            }));
        }
        if let Some(condition) = k.condition {
            if self.holds(condition, v, ip, &sp.key("if"), cx, depth)? {
                if let Some(then) = k.then {
                    self.node(then, v, ip, &sp.key("then"), cx, depth)?;
                }
            } else if let Some(otherwise) = k.otherwise {
                self.node(otherwise, v, ip, &sp.key("else"), cx, depth)?;
            }
        }
        if let Some(token) = k.integer_token
            && !integer_token(token, v)
        {
            return Err(cx.invalid(ip, sp, "x-busbar-integer-token", || {
                "expected a Busbar integer token".into()
            }));
        }
        Ok(())
    }

    fn numeric(
        &self,
        k: &Keywords,
        n: Num,
        v: &Value,
        ip: &Path<'_>,
        sp: &Path<'_>,
        cx: &mut Cx,
    ) -> Outcome {
        let checks: [NumericCheck; 4] = [
            (
                k.minimum,
                "minimum",
                |o| o != Ordering::Less,
                "is less than the minimum of",
            ),
            (
                k.maximum,
                "maximum",
                |o| o != Ordering::Greater,
                "is greater than the maximum of",
            ),
            (
                k.exclusive_minimum,
                "exclusiveMinimum",
                |o| o == Ordering::Greater,
                "is less than or equal to the minimum of",
            ),
            (
                k.exclusive_maximum,
                "exclusiveMaximum",
                |o| o == Ordering::Less,
                "is greater than or equal to the maximum of",
            ),
        ];
        for (bound, keyword, holds, says) in checks {
            let Some(bound) = bound else { continue };
            if !compare(n, bound).is_some_and(holds) {
                return Err(cx.invalid(ip, sp, keyword, || {
                    format!("{} {says} {}", shown(v), number_text(bound))
                }));
            }
        }
        Ok(())
    }

    fn string(
        &self,
        k: &Keywords,
        text: &str,
        v: &Value,
        ip: &Path<'_>,
        sp: &Path<'_>,
        cx: &mut Cx,
    ) -> Outcome {
        if k.min_length.is_some() || k.max_length.is_some() {
            cx.spend_bytes(text.len())?;
            let length = text.chars().count() as u64;
            if let Some(min) = k.min_length.filter(|&min| length < min) {
                return Err(cx.invalid(ip, sp, "minLength", || {
                    format!(
                        "{} is shorter than {min} character{}",
                        shown(v),
                        plural(min)
                    )
                }));
            }
            if let Some(max) = k.max_length.filter(|&max| length > max) {
                return Err(cx.invalid(ip, sp, "maxLength", || {
                    format!("{} is longer than {max} character{}", shown(v), plural(max))
                }));
            }
        }
        if k.pattern.is_some() {
            cx.spend_bytes(text.len())?;
        }
        if let Some(pattern) = &k.pattern
            && !pattern.regex.is_match(text)
        {
            return Err(cx.invalid(ip, sp, "pattern", || {
                format!("{} does not match \"{}\"", shown(v), pattern.source)
            }));
        }
        Ok(())
    }

    fn array(
        &self,
        k: &Keywords,
        items: &[Value],
        v: &Value,
        ip: &Path<'_>,
        sp: &Path<'_>,
        cx: &mut Cx,
        depth: usize,
    ) -> Outcome {
        let length = items.len() as u64;
        if let Some(min) = k.min_items.filter(|&min| length < min) {
            return Err(cx.invalid(ip, sp, "minItems", || {
                format!("{} has less than {min} item{}", shown(v), plural(min))
            }));
        }
        if let Some(max) = k.max_items.filter(|&max| length > max) {
            return Err(cx.invalid(ip, sp, "maxItems", || {
                format!("{} has more than {max} item{}", shown(v), plural(max))
            }));
        }
        if k.unique_items {
            // One canonical text per item (numbers by value, members in key order): linear, not pairwise.
            let mut seen = std::collections::HashSet::with_capacity(items.len());
            for item in items {
                let mut text = String::new();
                canonical(item, &mut text, cx)?;
                if !seen.insert(text) {
                    return Err(cx.invalid(ip, sp, "uniqueItems", || {
                        format!("{} has non-unique elements", shown(v))
                    }));
                }
            }
        }
        if let Some(each) = k.items {
            let at = sp.key("items");
            for (i, item) in items.iter().enumerate() {
                self.node(each, item, &ip.index(i), &at, cx, depth)?;
            }
        }
        Ok(())
    }

    fn object(
        &self,
        k: &Keywords,
        object: &crate::json::Map,
        v: &Value,
        ip: &Path<'_>,
        sp: &Path<'_>,
        cx: &mut Cx,
        depth: usize,
    ) -> Outcome {
        let length = object.len() as u64;
        if let Some(min) = k.min_properties.filter(|&min| length < min) {
            return Err(cx.invalid(ip, sp, "minProperties", || {
                format!("{} has less than {min} propert{}", shown(v), plural_y(min))
            }));
        }
        if let Some(max) = k.max_properties.filter(|&max| length > max) {
            return Err(cx.invalid(ip, sp, "maxProperties", || {
                format!("{} has more than {max} propert{}", shown(v), plural_y(max))
            }));
        }
        for name in &k.required {
            cx.spend()?;
            if object.get(name).is_none() {
                return Err(cx.invalid(ip, sp, "required", || {
                    format!("\"{name}\" is a required property")
                }));
            }
        }
        let closed = matches!(
            k.additional_properties.map(|at| &self.nodes[at]),
            Some(Node::Bool(false))
        );
        let mut unexpected: Vec<&str> = Vec::new();
        for (name, member) in object.iter() {
            cx.spend_bytes(name.len())?;
            let mut matched = false;
            if let Some(&at) = k.properties.get(name) {
                matched = true;
                let path = sp.key("properties");
                self.node(at, member, &ip.key(name), &path.key(name), cx, depth)?;
            }
            for (pattern, at) in &k.pattern_properties {
                cx.spend_bytes(name.len())?;
                if pattern.regex.is_match(name) {
                    matched = true;
                    let path = sp.key("patternProperties");
                    let path = path.key(&pattern.source);
                    self.node(*at, member, &ip.key(name), &path, cx, depth)?;
                }
            }
            if matched {
                continue;
            }
            if closed {
                unexpected.push(name.as_str());
            } else if let Some(at) = k.additional_properties {
                let path = sp.key("additionalProperties");
                self.node(at, member, &ip.key(name), &path, cx, depth)?;
            }
        }
        if !unexpected.is_empty() {
            return Err(cx.invalid(ip, sp, "additionalProperties", || {
                let names = cut(unexpected[..unexpected.len().min(SHOWN)].join("', '"));
                let verb = if unexpected.len() == 1 { "was" } else { "were" };
                format!("Additional properties are not allowed ('{names}' {verb} unexpected)")
            }));
        }
        if let Some(names) = k.property_names {
            let path = sp.key("propertyNames");
            for (name, _) in object.iter() {
                cx.spend_bytes(name.len())?;
                let key = Value::from(name.as_str());
                self.node(names, &key, ip, &path, cx, depth)?;
            }
        }
        Ok(())
    }
}

fn has_type(v: &Value, set: u8) -> bool {
    match v.get_type() {
        JsonType::Null => set & types::NULL != 0,
        JsonType::Boolean => set & types::BOOLEAN != 0,
        JsonType::Object => set & types::OBJECT != 0,
        JsonType::Array => set & types::ARRAY != 0,
        JsonType::String => set & types::STRING != 0,
        JsonType::Number => {
            set & types::NUMBER != 0
                || (set & types::INTEGER != 0 && Num::of(v).is_some_and(is_integer))
        }
    }
}

/// A mathematical integer: `1.0` and `1e0` are integers to JSON Schema.
fn is_integer(n: Num) -> bool {
    match n {
        Num::U(_) | Num::I(_) => true,
        Num::F(float) => float.is_finite() && float.fract() == 0.0,
    }
}

fn type_names(set: u8) -> String {
    let names: Vec<String> = [
        (types::NULL, "null"),
        (types::BOOLEAN, "boolean"),
        (types::OBJECT, "object"),
        (types::ARRAY, "array"),
        (types::NUMBER, "number"),
        (types::STRING, "string"),
        (types::INTEGER, "integer"),
    ]
    .iter()
    .filter(|(bit, _)| set & bit != 0)
    .map(|(_, name)| format!("\"{name}\""))
    .collect();
    names.join(", ")
}

fn integer_token(token: IntegerToken, v: &Value) -> bool {
    if token.nullable && v.is_null() {
        return true;
    }
    if token.signed {
        v.as_i64().is_some()
    } else {
        v.as_u64().is_some()
    }
}

/// Two numbers compared exactly, whatever mix of `u64`, `i64` and binary64 they are.
fn compare(a: Num, b: Num) -> Option<Ordering> {
    fn wide(n: Num) -> Option<i128> {
        match n {
            Num::U(u) => Some(i128::from(u)),
            Num::I(i) => Some(i128::from(i)),
            Num::F(_) => None,
        }
    }
    /// An integer against a float: exact, never by rounding the integer to binary64.
    fn int_float(int: i128, float: f64) -> Option<Ordering> {
        // Beyond ±2^126 no u64 or i64 reaches; below it the truncated float is exact in i128.
        const FAR: f64 = (1_u128 << 126) as f64;
        if float.is_nan() {
            return None;
        }
        if float >= FAR {
            return Some(Ordering::Less);
        }
        if float <= -FAR {
            return Some(Ordering::Greater);
        }
        let whole = float.trunc();
        Some(match int.cmp(&(whole as i128)) {
            Ordering::Equal if float > whole => Ordering::Less,
            Ordering::Equal if float < whole => Ordering::Greater,
            order => order,
        })
    }
    match (wide(a), wide(b), a, b) {
        (Some(x), Some(y), _, _) => Some(x.cmp(&y)),
        (Some(x), None, _, Num::F(y)) => int_float(x, y),
        (None, Some(y), Num::F(x), _) => int_float(y, x).map(Ordering::reverse),
        (_, _, Num::F(x), Num::F(y)) => x.partial_cmp(&y),
        _ => None,
    }
}

/// JSON equality as JSON Schema reads it: numbers by value (`1` equals `1.0`), objects by members.
fn equal(a: &Value, b: &Value, cx: &mut Cx) -> Result<bool, Fail> {
    cx.spend()?;
    if let (Some(x), Some(y)) = (Num::of(a), Num::of(b)) {
        return Ok(compare(x, y) == Some(Ordering::Equal));
    }
    if let (Some(x), Some(y)) = (a.as_array(), b.as_array()) {
        if x.len() != y.len() {
            return Ok(false);
        }
        for (x, y) in x.iter().zip(y.iter()) {
            if !equal(x, y, cx)? {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    if let (Some(x), Some(y)) = (a.as_object(), b.as_object()) {
        if x.len() != y.len() {
            return Ok(false);
        }
        for (name, member) in x.iter() {
            match y.get(name) {
                Some(other) if equal(member, other, cx)? => {}
                _ => return Ok(false),
            }
        }
        return Ok(true);
    }
    Ok(match (a.get_type(), b.get_type()) {
        (JsonType::Null, JsonType::Null) => true,
        (JsonType::Boolean, JsonType::Boolean) => a.as_bool() == b.as_bool(),
        (JsonType::String, JsonType::String) => {
            cx.spend_bytes(a.as_str().map_or(0, str::len))?;
            a.as_str() == b.as_str()
        }
        _ => false,
    })
}

/// Text that takes its first bytes, more than [`SHOWN`] characters of them, and refuses the write after.
#[derive(Default)]
struct Head(Vec<u8>);

impl Head {
    const ROOM: usize = 4 * (SHOWN + 2);
}

impl std::io::Write for Head {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let n = bytes.len().min(Self::ROOM - self.0.len());
        self.0.extend_from_slice(&bytes[..n]);
        // Zero for a non-empty write is `WriteZero` to every caller of `write_all`.
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// An instance for a refusal, bounded: only the part shown is ever serialized.
fn shown(v: &Value) -> String {
    let mut head = Head::default();
    let written = crate::json::to_writer(&mut head, v);
    if written.is_err() && head.0.len() < Head::ROOM {
        return String::from("<value>");
    }
    // The room may end inside a character; `cut` ends the text before it.
    cut(String::from_utf8_lossy(&head.0).into_owned())
}

/// `text`, its characters past [`SHOWN`] replaced by `...`.
fn cut(mut text: String) -> String {
    if let Some((at, _)) = text.char_indices().nth(SHOWN) {
        text.truncate(at);
        text.push_str("...");
    }
    text
}

fn number_text(n: Num) -> String {
    match n {
        Num::U(u) => u.to_string(),
        Num::I(i) => i.to_string(),
        Num::F(f) => f.to_string(),
    }
}

fn plural(n: u64) -> &'static str {
    if n == 1 { "" } else { "s" }
}

fn plural_y(n: u64) -> &'static str {
    if n == 1 { "y" } else { "ies" }
}

/// A canonical text of `v` under JSON Schema equality: two values are equal exactly when their texts
/// are (numbers by mathematical value, `1` and `1.0` alike; object members in key order).
fn canonical(v: &Value, out: &mut String, cx: &mut Cx) -> Outcome {
    cx.spend()?;
    if let Some(n) = Num::of(v) {
        // Integral values (within ±2^126, so exact in i128) print as integers; others as binary64.
        const FAR: f64 = (1_u128 << 126) as f64;
        match n {
            Num::U(u) => out.push_str(&format!("i{u}")),
            Num::I(i) => out.push_str(&format!("i{i}")),
            Num::F(f) if f.is_finite() && f.fract() == 0.0 && f.abs() < FAR => {
                out.push_str(&format!("i{}", f as i128));
            }
            Num::F(f) => out.push_str(&format!("d{f:?}")),
        }
        return Ok(());
    }
    if let Some(items) = v.as_array() {
        out.push('[');
        for item in items.iter() {
            canonical(item, out, cx)?;
            out.push(',');
        }
        out.push(']');
        return Ok(());
    }
    if let Some(object) = v.as_object() {
        let mut members: Vec<(&str, String)> = Vec::with_capacity(object.len());
        for (name, member) in object.iter() {
            cx.spend_bytes(name.len())?;
            let mut text = String::new();
            canonical(member, &mut text, cx)?;
            // The text is copied once more at every level above it.
            cx.spend_bytes(text.len())?;
            members.push((name.as_str(), text));
        }
        members.sort_unstable_by(|a, b| a.0.cmp(b.0));
        out.push('{');
        for (name, text) in members {
            out.push_str(&format!("s{}:{name}={text};", name.len()));
        }
        out.push('}');
        return Ok(());
    }
    match v.get_type() {
        JsonType::Null => out.push('n'),
        JsonType::Boolean => out.push(if v.as_bool() == Some(true) { 't' } else { 'f' }),
        _ => {
            let text = v.as_str().unwrap_or_default();
            cx.spend_bytes(text.len())?;
            out.push_str(&format!("s{}:{text}", text.len()));
        }
    }
    Ok(())
}

/// PD-LIM2TA: the evaluation depth limit at and over its boundary. The root schema is evaluated at
/// depth 0, so the `MAX_DEPTH`-th nested schema is the one at depth `MAX_DEPTH - 1`.
#[cfg(test)]
mod lim_tests {
    use super::*;

    /// Evaluate the empty schema against `{}` as if nested at `depth`.
    fn lim_evaluate_at(depth: usize) -> Outcome {
        let check = super::super::SchemaCheck::new(b"{}").expect("the empty schema compiles");
        let instance = crate::json::parse_typed(b"{}").expect("the instance parses");
        let mut cx = Cx {
            budget: BUDGET,
            detail: true,
        };
        check.0.node(
            check.0.root,
            &instance,
            &Path::ROOT,
            &Path::ROOT,
            &mut cx,
            depth,
        )
    }

    #[test]
    fn lim_max_depth_schema_at_limit_accepted() {
        assert!(
            lim_evaluate_at(MAX_DEPTH - 1).is_ok(),
            "the MAX_DEPTH-th nested schema is still evaluated"
        );
    }

    #[test]
    fn lim_max_depth_schema_over_limit_refused() {
        assert!(
            matches!(
                lim_evaluate_at(MAX_DEPTH),
                Err(Fail::Abort(reason)) if reason.contains("depth limit")
            ),
            "a schema nested past MAX_DEPTH aborts the whole check"
        );
    }

    /// `instance` judged by `schema` with `budget` steps.
    fn fix1_evaluate(schema: &str, instance: &str, budget: u64) -> Outcome {
        let check = super::super::SchemaCheck::new(schema.as_bytes()).expect("the schema compiles");
        let instance = crate::json::parse_typed(instance.as_bytes()).expect("the instance parses");
        let mut cx = Cx {
            budget,
            detail: true,
        };
        let root = check.0.root;
        check
            .0
            .node(root, &instance, &Path::ROOT, &Path::ROOT, &mut cx, 0)
    }

    /// Matching a property name against a pattern, or copying it, costs steps by its length.
    #[test]
    fn fix1_a_long_property_name_costs_its_length() {
        let instance = format!(r#"{{"{}":1}}"#, "k".repeat(64 * 1024));
        for schema in [
            r#"{"patternProperties":{"^z":true}}"#,
            r#"{"propertyNames":true}"#,
        ] {
            assert!(
                matches!(
                    fix1_evaluate(schema, &instance, 100),
                    Err(Fail::Abort(reason)) if reason.contains("step limit")
                ),
                "{schema}"
            );
        }
    }

    /// A schema that fans out over one wide object pays for every walk of its members.
    #[test]
    fn fix1_walking_an_objects_members_costs_steps() {
        let mut defs: Vec<String> = (0..12)
            .map(|at| {
                let next = format!("{{\"$ref\":\"#/$defs/d{}\"}}", at + 1);
                format!(r#""d{at}":{{"allOf":[{next},{next}]}}"#)
            })
            .collect();
        defs.push(r#""d12":{}"#.to_owned());
        let schema = format!(
            "{{\"$ref\":\"#/$defs/d0\",\"$defs\":{{{}}}}}",
            defs.join(",")
        );
        let members: Vec<String> = (0..1000).map(|at| format!(r#""m{at}":1"#)).collect();
        let instance = format!("{{{}}}", members.join(","));
        assert!(matches!(
            fix1_evaluate(&schema, &instance, BUDGET),
            Err(Fail::Abort(reason)) if reason.contains("step limit")
        ));
    }

    /// Each level above a long text copies it again, and pays for the copy.
    #[test]
    fn fix1_a_deep_unique_item_pays_for_every_copy() {
        let depth = 50;
        let instance = format!(
            r#"[{}"{}"{}]"#,
            r#"{"a":"#.repeat(depth),
            "x".repeat(64 * 1024),
            "}".repeat(depth)
        );
        assert!(matches!(
            fix1_evaluate(r#"{"uniqueItems":true}"#, &instance, 3 * 1024 + 200),
            Err(Fail::Abort(reason)) if reason.contains("step limit")
        ));
    }

    /// The names a refusal lists are the caller's text: only the first characters of them are shown.
    #[test]
    fn fix1_the_unexpected_names_of_a_refusal_are_bounded() {
        let check = super::super::SchemaCheck::new(br#"{"additionalProperties":false}"#)
            .expect("the schema compiles");
        let many: Vec<String> = (0..1000).map(|at| format!(r#""k{at}":1"#)).collect();
        for instance in [
            format!("{{{}}}", many.join(",")),
            format!(r#"{{"{}":1}}"#, "k".repeat(100 * 1024)),
        ] {
            let refusal = check.validate(instance.as_bytes()).expect_err("unexpected");
            assert!(refusal.len() < 1024, "{} bytes", refusal.len());
            assert!(refusal.contains("..."), "{refusal}");
        }
        assert_eq!(
            check.validate(br#"{"x":1}"#).expect_err("unexpected"),
            "Additional properties are not allowed ('x' was unexpected)"
        );
        assert_eq!(
            check.validate(br#"{"x":1,"y":2}"#).expect_err("unexpected"),
            "Additional properties are not allowed ('x', 'y' were unexpected)"
        );
    }

    /// An array step of a `$ref` pointer is a decimal index without a sign (RFC 6901).
    #[test]
    fn fix1_a_signed_ref_index_is_refused() {
        let schema = |step: &str| {
            format!(
                "{{\"allOf\":[{{}},{{\"type\":\"object\"}}],\"properties\":{{\"a\":{{\"$ref\":\"#/allOf/{step}\"}}}}}}"
            )
        };
        assert!(super::super::SchemaCheck::new(schema("1").as_bytes()).is_ok());
        for step in ["+1", "01"] {
            assert!(
                super::super::SchemaCheck::new(schema(step).as_bytes()).is_err(),
                "{step}"
            );
        }
    }
}
