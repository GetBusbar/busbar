// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Decoded 1.5.5 R0 virtual key and credential metadata types used during R0 import.

use std::collections::BTreeMap;

/// Kind-tagged scope grant carried by a migrated virtual key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ScopeRef {
    pub kind: String,
    pub value: String,
}

impl ScopeRef {
    /// Build a scope grant of `kind` for `value`.
    pub fn of(kind: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            value: value.into(),
        }
    }
}

/// Scope-kind wire column naming convention (`allowed_{kind}s`).
pub mod scope_kinds {
    /// Extract the scope kind from an `allowed_{kind}s` column name, or `None`.
    pub fn kind_for_wire_field(field: &str) -> Option<String> {
        field
            .strip_prefix("allowed_")
            .and_then(|rest| rest.strip_suffix('s'))
            .filter(|kind| !kind.is_empty())
            .map(str::to_owned)
    }
}

/// Decoded 1.5.5 virtual key record for migration into the 1.6.0 key table.
#[derive(Clone, PartialEq, Default)]
pub struct VirtualKey {
    pub id: String,
    pub generation_hash: String,
    pub name: String,
    pub allowed_scopes: Option<Vec<ScopeRef>>,
    pub enabled: bool,
    pub created_at: u64,
    pub group: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub expires_at: Option<u64>,
    pub deleted_at: Option<u64>,
    pub revision: u64,
    pub idp_subject: Option<String>,
    pub binding_mode: Option<String>,
    pub idp_provider: Option<String>,
    pub migrated_from: Option<String>,
}

impl std::fmt::Debug for VirtualKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualKey")
            .field("id", &self.id)
            .field(
                "generation_hash",
                &if self.generation_hash.is_empty() {
                    "<absent>"
                } else {
                    "<redacted; present>"
                },
            )
            .field("name", &self.name)
            .field("allowed_scopes", &self.allowed_scopes)
            .field("enabled", &self.enabled)
            .field("created_at", &self.created_at)
            .field("group", &self.group)
            .field("labels", &self.labels)
            .finish()
    }
}

/// Secret storage form of a migrated credential row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretForm {
    None,
    Recoverable,
    Digest,
}

/// Decoded 1.5.5 issued-credential metadata row (never carries secret material).
#[derive(Debug, Clone, PartialEq)]
pub struct CredentialMeta {
    pub id: String,
    pub key_id: String,
    pub kind: String,
    pub slot: u8,
    pub public_id: String,
    pub secret_form: SecretForm,
    pub created_at: u64,
    pub updated_at: u64,
    pub expires_at: Option<u64>,
    pub revoked_at: Option<u64>,
    pub revoke_reason: Option<String>,
    pub revision: u64,
}
