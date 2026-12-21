// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Busbar settings JSON Schema 2020-12 profile validator backed by `busbar_plugin_sdk::json::SchemaCheck`.

use busbar_plugin_sdk::json::SchemaCheck;
use serde_json::Value;

/// Compiled JSON Schema validator using Busbar's settings profile.
#[derive(Debug)]
pub struct Validator(SchemaCheck);

impl Validator {
    #[must_use]
    pub fn is_valid(&self, instance: &Value) -> bool {
        serde_json::to_vec(instance).is_ok_and(|bytes| self.0.is_valid(&bytes))
    }

    /// Validates `instance` and returns the first refusal error on failure.
    pub fn validate(&self, instance: &Value) -> Result<(), String> {
        let bytes = serde_json::to_vec(instance).map_err(|error| error.to_string())?;
        self.0.validate(&bytes)
    }
}

/// Compiles `schema` under JSON Schema 2020-12 and Busbar's integer-token settings profile.
pub fn validator(schema: &Value) -> Result<Validator, String> {
    let bytes = serde_json::to_vec(schema).map_err(|error| error.to_string())?;
    SchemaCheck::with_settings_profile(&bytes)
        .map(Validator)
        .map_err(|error| error.to_string())
}

#[cfg(test)]
#[path = "tests/integer_token_tests.rs"]
mod tests;
