// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! STEPS[0]: a 1.5.5 jwt-bearer provider's credential slot is marked in core's side table
//! (LEGACY-KEYFILE-MARKER r2, adopted, §3 and §7).
//!
//! A provider whose effective 1.5.5 style is `jwt-bearer` (the deployment `auth`, else the catalog's)
//! and which a 1.5.5 routed entry reaches keeps the documented 1.6 shape `providers.<p>: {auth: jwt-bearer,
//! api_key: <reference>}` (docs/migration-1.6.md, docs/providers.md) as written. Core opens its
//! implicit binding `auth.<p>-outbound` (`{style, credential, settings}`, the credential being the
//! provider's `api_key`) from it, and the slot `/credential` of that binding is recorded in the plan's
//! side table as a [`Mark`]; the converting open files the settled credential back as the provider's
//! `api_key` (`BagPlacement::ProviderCredential`). The written text never carries `$migrated`: core
//! inserts it only at the migrating bind. An unreached jwt-bearer provider is not bound (1.5.5 never
//! resolved its key). Core never reads a credential's value here.

use busbar_contract::yaml::{MappingExt, Pairs, Value, ValueExt};

use crate::moves::Moves;
use crate::Refusal;

/// The core-reserved bag word for a slot carrying its 1.5.5 value (IF r35 M-1).
pub const MIGRATED: &str = "$migrated";

/// The 1.5.5 style word this pass binds.
const JWT_BEARER: &str = "jwt-bearer";

/// One slot in the plan's side table: the auth instance and the pointer, relative to its config bag,
/// whose value is 1.5.5's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    /// The auth instance core opens, for example `["auth", "p-outbound"]` (a provider's implicit
    /// binding).
    pub instance: Vec<String>,
    /// The RFC 6901 pointer into the instance's `config`.
    pub pointer: String,
}

/// Refuse CONFIG when `$migrated` appears anywhere in `resolved` (the document as written).
///
/// # Errors
/// CONFIG naming the word only.
pub(crate) fn refuse_marker(resolved: &Value) -> Result<(), Refusal> {
    fn holds(value: &Value) -> bool {
        match value {
            Value::Map(pairs) => pairs
                .iter()
                .any(|(key, value)| key.as_str() == Some(MIGRATED) || holds(value)),
            Value::Array(items) => items.iter().any(holds),
            _ => false,
        }
    }
    if holds(resolved) {
        return Err(Refusal::Config(format!(
            "`{MIGRATED}` is core migration vocabulary and cannot appear in a configuration; \
             remove it, then boot again"
        )));
    }
    Ok(())
}

/// Bind every reached 1.5.5 jwt-bearer provider of `root` explicitly, recording its slot in
/// `marks`. `resolved` is the 1.5.5 document as interpolated; `catalog` is the resolved providers
/// catalog 1.5.5 read (`Value::Null` when there is none); `moves` names the 1.5.5 routed-entry
/// sections ([`routed_entries`]).
///
/// # Errors
/// CONFIG when the binding's instance name is already taken.
pub(crate) fn bind_jwt_bearer(
    root: &mut Pairs,
    resolved: &Value,
    catalog: &Value,
    moves: &Moves,
    report: &mut Vec<String>,
    marks: &mut Vec<Mark>,
) -> Result<(), Refusal> {
    let Some(Value::Map(providers)) = resolved.get("providers") else {
        return Ok(());
    };
    let names: Vec<String> = providers
        .iter()
        .filter_map(|(name, _)| name.as_str().map(str::to_owned))
        .collect();
    for name in names {
        let deployed = resolved.get("providers").and_then(|p| p.get(name.as_str()));
        let listed = catalog.get(name.as_str());
        let style = deployed
            .and_then(|d| d.get("auth"))
            .and_then(Value::as_str)
            .or_else(|| listed.and_then(|c| c.get("auth")).and_then(Value::as_str));
        if style != Some(JWT_BEARER) {
            continue;
        }
        let Some(Value::Map(entry)) = root
            .get_key_mut("providers")
            .and_then(|p| p.get_mut(name.as_str()))
        else {
            continue;
        };
        if !reached(resolved, moves, &name) {
            entry.remove_key("auth");
            entry.remove_key("api_key");
            report.push(format!(
                "providers.{name}: no routed entry reaches it, so its jwt-bearer credential was not \
                 migrated; its original api_key reference is in config.yaml.1.5.5. Add an auth \
                 binding before routing to it"
            ));
            continue;
        }
        // The provider keeps the documented 1.6 shape, `providers.<p>: {auth: jwt-bearer, api_key:
        // <reference>}` (docs/migration-1.6.md, docs/providers.md): core opens its implicit binding
        // `<p>-outbound` from it, and the converting open files the settled credential back as the
        // provider's `api_key`. Only the binding's credential slot is marked.
        let instance = format!("{name}-outbound");
        let taken = root
            .get_key("identity-providers")
            .and_then(|providers| providers.get(instance.as_str()))
            .is_some();
        if taken {
            return Err(Refusal::Config(format!(
                "identity-providers.{instance}: the name core gives the 1.5.5 jwt-bearer provider \
                 `{name}`'s binding is already taken; rename that instance, then boot again"
            )));
        }
        marks.push(Mark {
            instance: vec!["auth".to_owned(), instance.clone()],
            pointer: "/credential".to_owned(),
        });
        report.push(format!(
            "providers.{name}: its 1.5.5 jwt-bearer credential stays its api_key, presented through \
             core's binding auth.{instance}; the auth plugin converts a 1.5.5 key-file reference to \
             `api_key: {{file: <path>}}` on this boot"
        ));
    }
    Ok(())
}

/// Whether some 1.5.5 routed entry names `provider` (1.5.5 resolved provider keys only for those entries).
fn reached(resolved: &Value, moves: &Moves, provider: &str) -> bool {
    routed_entries(resolved, moves).into_iter().any(|section| {
        let Value::Map(entries) = section else {
            return false;
        };
        entries
            .iter()
            .any(|(_, entry)| entry.get("provider").and_then(Value::as_str) == Some(provider))
    })
}

/// The 1.5.5 sections of routed entries in `resolved`, each entry naming the `provider` it reaches:
/// the legacy root paths adopted (`D_ADOPTS_ROOT`) by the plane an unqualified 1.5.5 lane belongs to
/// (`D_LEGACY_CLASS`), as that plane declares them; core names no section. Empty when no installed
/// plane declares legacy names.
pub(crate) fn routed_entries<'a>(resolved: &'a Value, moves: &Moves) -> Vec<&'a Value> {
    let Some(legacy) = &moves.legacy else {
        return Vec::new();
    };
    moves
        .adopted
        .iter()
        .filter(|row| row.term == legacy.term && !row.from.is_empty())
        .filter_map(|row| {
            row.from
                .iter()
                .try_fold(resolved, |value, key| value.get(key.as_str()))
        })
        .collect()
}

#[cfg(test)]
#[path = "tests/legacy_credentials_tests.rs"]
mod tests;
