// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Admitted native-image metadata readers (no plugin entry points invoked).

use std::collections::BTreeSet;

use busbar_plugin_sdk::records::tag;

use super::{Described, Images};

/// Settings declared `x-busbar-public` by an admitted plugin image and the names that can reference it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicSettings {
    pub name: String,
    pub words: Vec<String>,
    pub public: BTreeSet<String>,
}

impl Images {
    /// Returns the public settings for `identity` from its admitted `D_SCHEMA` and `D_SECRET_PATH` items.
    ///
    /// # Errors
    /// Returns an error if the schema is invalid or marks a declared secret path as public.
    pub fn public_settings(
        &self,
        identity: &str,
        words: &[&str],
    ) -> Result<Option<PublicSettings>, String> {
        let Some(described) = self.described(identity) else {
            return Ok(None);
        };
        public_settings_of_described(identity, &self.names(identity), &described, words)
    }
}

pub(crate) fn public_settings_of_described(
    identity: &str,
    names: &[&str],
    described: &Described,
    words: &[&str],
) -> Result<Option<PublicSettings>, String> {
    let schema = described.schema.as_deref().unwrap_or("");
    let public = crate::settings_schema::public_settings_of_schema(schema.as_bytes())
        .map_err(|e| format!("plugin '{identity}': {e}"))?;
    let roots: Vec<String> = described
        .paths(tag::D_SECRET_PATH)
        .map(pointer_root)
        .collect();
    for name in &public {
        if roots.iter().any(|root| root == name || root == "*") {
            return Err(format!(
                "plugin '{identity}': its settings schema: field '{name}' contains a declared secret \
                 path and cannot be public"
            ));
        }
    }
    if public.is_empty() {
        return Ok(None);
    }
    let mut answers: Vec<String> = names
        .iter()
        .chain(words.iter())
        .map(|w| (*w).to_string())
        .collect();
    if !answers.iter().any(|w| w == identity) {
        answers.push(identity.to_string());
    }
    answers.sort();
    answers.dedup();
    Ok(Some(PublicSettings {
        name: identity.to_string(),
        words: answers,
        public,
    }))
}

// Extracts the root member of an RFC 6901 JSON Pointer; root ("") and wildcard segments map to "*".
fn pointer_root(pointer: &str) -> String {
    let Some(rest) = pointer.strip_prefix('/') else {
        return "*".to_string();
    };
    let first = rest.split('/').next().unwrap_or("");
    first.replace("~1", "/").replace("~0", "~")
}

#[cfg(test)]
#[path = "facts_tests.rs"]
mod tests;
