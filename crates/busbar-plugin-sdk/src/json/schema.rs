// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `json::SchemaCheck`: a closed subset of JSON Schema 2020-12 over bytes (SERDE-JSON-EXIT §2).
//!
//! In-house, on the regex crate (linear-time matching): the shipped engine judges plugin-declared
//! schemas (secret reference schemas, plane provider schemas) with no third-party JSON Schema
//! engine in its graph (jsonschema's fancy-regex pins an unmaintained bit-set; owner ruling
//! DEPENDENCY HEALTH). `compile` lists the subset; a schema using anything outside it is refused
//! when it compiles, never accepted and checked by less than it says. Schema and instance are both
//! read as a typed field reads them (`json::parse_typed`: `u64`, else `i64`, else finite binary64;
//! the last of duplicate keys), so `1.0` is a number that is an integer, and `1e400` is no document.

mod compile;
mod ecma;
mod eval;

use compile::{Compiled, Mode};

use super::{Error, JsonContainerTrait as _, JsonValueTrait as _, parse_typed};

/// The settings-profile keyword's name and the one profile busbar defines.
const PROFILE: &str = "x-busbar-settings-profile";
const INTEGER_TOKEN_V1: &str = "integer-token-v1";

/// A compiled JSON Schema that checks JSON documents given as bytes.
#[derive(Debug)]
pub struct SchemaCheck(Compiled);

impl SchemaCheck {
    /// Compile a standard JSON Schema (2020-12; `$schema`, when present, names it).
    ///
    /// # Errors
    /// A schema that is not JSON, not a valid JSON Schema, or uses a keyword, a `$ref` form or a
    /// pattern construct outside the supported subset.
    pub fn new(schema: &[u8]) -> Result<Self, Error> {
        let document = parse_typed(schema)?;
        compiled(&document, Mode::Standard)
    }

    /// Compile a schema under busbar's settings profile: when the schema declares
    /// `"x-busbar-settings-profile": "integer-token-v1"`, the keyword
    /// `"x-busbar-integer-token": "signed" | "unsigned"` admits only a JSON integer token that an
    /// `i64` (or `u64`) holds (`1.0` and `1e0` are integers to JSON Schema, not tokens), or `null`
    /// where the keyword's `type` allows it. Without the profile it is standard JSON Schema.
    ///
    /// # Errors
    /// A schema that is not JSON, an unknown profile, the keyword without the profile or on a type
    /// other than `integer` (or `integer`/`null`), a keyword value other than `signed` or
    /// `unsigned`, or a schema [`SchemaCheck::new`] refuses.
    pub fn with_settings_profile(schema: &[u8]) -> Result<Self, Error> {
        let document = parse_typed(schema)?;
        let mode = match document.as_object().and_then(|root| root.get(&PROFILE)) {
            None => Mode::Undeclared,
            Some(value) if value.as_str() == Some(INTEGER_TOKEN_V1) => Mode::Profile,
            Some(_) => return Err(Error::refused("unknown Busbar settings profile")),
        };
        compiled(&document, mode)
    }

    /// Whether `instance` is a JSON document the schema accepts (one that does not parse is not).
    pub fn is_valid(&self, instance: &[u8]) -> bool {
        parse_typed(instance).is_ok_and(|document| self.0.is_valid(&document))
    }

    /// Check `instance`; a refusal is the first reason, after the instance path when there is one.
    ///
    /// # Errors
    /// An instance that does not parse, or one the schema refuses.
    pub fn validate(&self, instance: &[u8]) -> Result<(), String> {
        let document = parse_typed(instance).map_err(|error| error.to_string())?;
        self.0.validate(&document).map_err(|failure| {
            if failure.instance_path.is_empty() {
                failure.message
            } else {
                format!("{}: {}", failure.instance_path, failure.message)
            }
        })
    }

    /// Validate without returning instance values or the validator's diagnostic text.
    /// The two pointers identify the instance position and failing schema keyword.
    pub fn validation_paths(&self, instance: &[u8]) -> Result<(), (String, String)> {
        let document =
            parse_typed(instance).map_err(|_| (String::new(), String::from("/parse")))?;
        self.0
            .validate(&document)
            .map_err(|failure| (failure.instance_path, failure.schema_path))
    }
}

/// A compiled linear-time ECMA-262 pattern (the same subset and size limits [`SchemaCheck`]
/// enforces for JSON Schema `pattern`), matching `&str` directly with zero JSON-string quoting.
#[derive(Debug, Clone)]
pub struct EcmaPattern(regex::Regex);

impl EcmaPattern {
    /// Compile an ECMA-262 regular expression into a linear-time matcher.
    ///
    /// # Errors
    /// A pattern that exceeds the length, size, or nesting bounds, uses an unsupported construct
    /// (such as lookaround or backreferences), or fails to compile.
    pub fn new(pattern: &str) -> Result<Self, Error> {
        compile::compile_pattern(pattern)
            .map(Self)
            .map_err(|reason| Error::refused(format_args!("invalid ECMA pattern: {reason}")))
    }

    /// Whether `text` matches this pattern (ECMA-262 unanchored search semantics).
    #[must_use]
    pub fn is_match(&self, text: &str) -> bool {
        self.0.is_match(text)
    }
}

fn compiled(document: &super::Value, mode: Mode) -> Result<SchemaCheck, Error> {
    compile::compile(document, mode)
        .map(SchemaCheck)
        .map_err(|reason| Error::refused(format_args!("invalid JSON Schema: {reason}")))
}

#[cfg(test)]
mod ecma_pattern_tests {
    use super::EcmaPattern;

    #[test]
    fn matches_str_directly_without_json_quoting_and_refuses_backtracking_constructs() {
        let pat = EcmaPattern::new(r#"^"[\w\\]+"$"#).expect("valid ECMA pattern");
        assert!(pat.is_match(r#""abc\123""#));
        assert!(!pat.is_match("abc"));

        let dot = EcmaPattern::new("^.$").expect("dot");
        assert!(dot.is_match("a"));
        assert!(!dot.is_match("\u{2028}"));

        assert!(EcmaPattern::new("(?=a)a").is_err(), "lookaround refused");
        assert!(EcmaPattern::new(r"(a)\1").is_err(), "backref refused");
        assert!(
            EcmaPattern::new(&"a".repeat(5000)).is_err(),
            "oversized pattern refused"
        );
    }
}
