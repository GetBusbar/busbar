// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane instance-name and top-level config section-key resolution from admitted metadata (no plugin code run).

use std::collections::BTreeMap;

/// Admitted plane instance names and their top-level config section keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlaneSections {
    by_name: BTreeMap<String, String>,
    // Section key -> instance name.
    by_key: BTreeMap<String, String>,
}

impl PlaneSections {
    #[must_use]
    pub fn identity_of_section(&self, name: &str) -> Option<&str> {
        self.by_name.get(name).map(String::as_str)
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.by_name.keys().map(String::as_str)
    }

    pub fn section_keys(&self) -> impl Iterator<Item = (&str, &str)> {
        self.by_key
            .iter()
            .map(|(key, name)| (key.as_str(), name.as_str()))
    }
}

/// Refusal returned when admitted plane instance names or section keys conflict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstanceNameRefusal {
    /// Two plane images resolve to the same instance name.
    Shared {
        name: String,
        first: String,
        second: String,
    },
    /// Two plane images claim the same top-level config section key.
    SharedKey {
        key: String,
        first: String,
        second: String,
    },
    /// A plane's alias, identity or section key collides with a core config section key.
    CoreKey {
        field: &'static str,
        word: String,
        identity: String,
    },
}

impl core::fmt::Display for InstanceNameRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Shared {
                name,
                first,
                second,
            } => write!(
                f,
                "the plane images `{first}` and `{second}` both answer to the instance name \
                 `{name}`; remove one"
            ),
            Self::SharedKey { key, first, second } => write!(
                f,
                "the plane images `{first}` and `{second}` both answer to the configuration \
                 section `{key}:`; remove one"
            ),
            Self::CoreKey {
                field,
                word,
                identity,
            } => write!(
                f,
                "plane `{identity}`: its {field} `{word}` names a core configuration section; a \
                 plane instance may not take a core section's name"
            ),
        }
    }
}

/// Builds plane instance-name and section-key maps, rejecting duplicate names, duplicate keys, or core key collisions.
///
/// # Errors
/// Returns the first conflict encountered in input order.
pub fn plane_sections<'a>(
    planes: impl IntoIterator<Item = (&'a str, &'a str, Option<&'a str>)>,
    is_core_key: impl Fn(&str) -> bool,
    section_key: impl Fn(Option<&'a str>, &'a str) -> &'a str,
) -> Result<PlaneSections, InstanceNameRefusal> {
    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    let mut by_key: BTreeMap<String, String> = BTreeMap::new();
    for (identity, alias, root_term) in planes {
        let (field, word) = if alias.is_empty() {
            ("identity", identity)
        } else {
            ("alias", alias)
        };
        if is_core_key(word) {
            return Err(InstanceNameRefusal::CoreKey {
                field,
                word: word.to_owned(),
                identity: identity.to_owned(),
            });
        }
        if let Some(first) = by_name.get(word) {
            return Err(InstanceNameRefusal::Shared {
                name: word.to_owned(),
                first: first.clone(),
                second: identity.to_owned(),
            });
        }
        let key = section_key(root_term, word);
        // A declared root term makes the section key another word than the instance name.
        if is_core_key(key) {
            return Err(InstanceNameRefusal::CoreKey {
                field: "section key",
                word: key.to_owned(),
                identity: identity.to_owned(),
            });
        }
        if let Some(first) = by_key.get(key).and_then(|name| by_name.get(name)) {
            return Err(InstanceNameRefusal::SharedKey {
                key: key.to_owned(),
                first: first.clone(),
                second: identity.to_owned(),
            });
        }
        by_name.insert(word.to_owned(), identity.to_owned());
        by_key.insert(key.to_owned(), word.to_owned());
    }
    Ok(PlaneSections { by_name, by_key })
}
