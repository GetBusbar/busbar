// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Busbar settings profile, in addition to JSON Schema 2020-12.
//! Validate the original parsed bytes before any numeric conversion or serialization.
//!
//! The check is the plugin sdk's `json::SchemaCheck`, the one JSON Schema seam the engine uses:
//! the pack CLI and the engine judge a settings document alike, and no JSON Schema engine is named
//! here. A `serde_json` value is written back to bytes and read through the engine's door.

use busbar_plugin_sdk::json::SchemaCheck;
use serde_json::Value;

/// A schema compiled under the settings profile.
#[derive(Debug)]
pub struct Validator(SchemaCheck);

impl Validator {
    /// Whether `instance` is valid, as the engine reads its bytes.
    #[must_use]
    pub fn is_valid(&self, instance: &Value) -> bool {
        serde_json::to_vec(instance).is_ok_and(|bytes| self.0.is_valid(&bytes))
    }

    /// The first refusal of `instance`, after its instance path.
    ///
    /// # Errors
    /// An instance the schema refuses.
    pub fn validate(&self, instance: &Value) -> Result<(), String> {
        let bytes = serde_json::to_vec(instance).map_err(|error| error.to_string())?;
        self.0.validate(&bytes)
    }
}

/// Compile standard JSON Schema and, when declared, Busbar's integer-token profile.
///
/// # Errors
/// Refuses an unknown profile, a malformed keyword, or an invalid JSON Schema.
pub fn validator(schema: &Value) -> Result<Validator, String> {
    let bytes = serde_json::to_vec(schema).map_err(|error| error.to_string())?;
    SchemaCheck::with_settings_profile(&bytes)
        .map(Validator)
        .map_err(|error| error.to_string())
}

#[cfg(test)]
#[path = "tests/integer_token_tests.rs"]
mod tests;
