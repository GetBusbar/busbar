// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The full JSON Schema validator test code checks vendor and admin documents with (`spec`, the
//! distribution's served-admin-answers test).
//!
//! Test code only: vendor OpenAPI and JSON Schema documents use the whole language (`format`,
//! drafts 4 and 2020-12, `$ref` into components), which the shipped in-house subset
//! (`busbar_plugin_sdk::json::SchemaCheck`) refuses by design. jsonschema is a test-only crate here
//! (owner ruling PROD vs TEST DEPS); this crate is a dev-dependency of every plugin, never shipped.
//! Documents enter through `json::parse_foreign` (binary64): no source here names serde_json.

use busbar_plugin_sdk::json::{self, Error};

/// A compiled JSON Schema that checks JSON documents given as bytes.
pub struct SchemaCheck(jsonschema::Validator);

impl std::fmt::Debug for SchemaCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SchemaCheck")
    }
}

impl SchemaCheck {
    /// Whether `instance` is a JSON document the schema accepts (one that does not parse is not).
    #[must_use]
    pub fn is_valid(&self, instance: &[u8]) -> bool {
        match json::parse_foreign(instance) {
            Ok(document) => self.0.is_valid(&document),
            Err(_) => false,
        }
    }

    /// Compile a JSON Schema (the draft its `$schema` names, else 2020-12).
    ///
    /// # Errors
    /// A schema that is not JSON or not a JSON Schema jsonschema compiles.
    pub fn new(schema: &[u8]) -> Result<Self, String> {
        let document = json::parse_foreign(schema).map_err(|error: Error| error.to_string())?;
        jsonschema::validator_for(&document)
            .map(Self)
            .map_err(|error| error.to_string())
    }

    /// Check `instance`; a refusal is jsonschema's text, after the instance path when there is one.
    ///
    /// # Errors
    /// An instance that does not parse, or one the schema refuses.
    pub fn validate(&self, instance: &[u8]) -> Result<(), String> {
        let document = json::parse_foreign(instance).map_err(|error: Error| error.to_string())?;
        self.0.validate(&document).map_err(|error| {
            let path = error.instance_path().as_str();
            if path.is_empty() {
                error.to_string()
            } else {
                format!("{path}: {error}")
            }
        })
    }
}
