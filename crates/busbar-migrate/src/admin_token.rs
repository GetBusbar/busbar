// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! STEPS[0]: the 1.5.5 admin token becomes its digest (ADMIN-TOKEN-MIGRATE; docs/migration-1.6.md
//! "The admin token becomes a digest on the first boot").
//!
//! A 1.5.5 operator credential is a secret reference on its `identity-providers` definition,
//! `<name>: {module: <operator>, token: <reference>}`. 1.6.0 reads the operator credential only as
//! that definition's `settings: {sha256: "<64 lower-case hex>"}` and refuses any `token:` on it, so
//! the upgrade resolves the reference once, through core's admitted secret sources, and writes the
//! SHA-256 of the token in its place. The token never enters the written document, a report line
//! or a refusal, and the digest is never reported; `config.yaml.1.5.5` keeps the original
//! reference. Which definitions are the operator's is core's operator binding ([`Operator::names`]),
//! never a plugin name.

use busbar_contract::yaml::{MappingExt, Pairs, Value, ValueExt};

use crate::{Refusal, BACKUP_SUFFIX};

/// The section the operator credential's definition sits in.
const SECTION: &str = "identity-providers";
/// The 1.5.5 key of the reference.
const TOKEN_KEY: &str = "token";
/// The 1.6.0 key of the operator row's settings.
const SETTINGS_KEY: &str = "settings";
/// The operator row's settings key the digest is written under.
const DIGEST_KEY: &str = "sha256";

/// The refusal of a `token:` the admitted secret sources do not read as a reference; fixed, so it
/// never echoes what was written.
const NOT_A_REFERENCE: &str =
    "it is not a secret reference this busbar's admitted secret sources read";

/// What core knows about the operator credential, from the boot's installed state.
#[derive(Clone, Copy)]
pub struct Operator {
    /// Whether an `identity-providers` definition's `module` names the admitted operator credential
    /// row.
    pub names: fn(&str) -> bool,
    /// Core's resolution of a 1.5.5 `token:` reference (the value as the document resolves it) to
    /// the SHA-256 of the token as 64 lower-case hex characters. `Err` names the reference's source,
    /// never its value.
    pub digest: fn(&Value) -> Result<String, String>,
}

impl Operator {
    /// Core's own: the operator binding the root installed, and the linked secret sources.
    #[must_use]
    pub fn of_process() -> Self {
        Self {
            names: busbar_kernel::config::names_operator,
            digest: linked_digest,
        }
    }
}

impl std::fmt::Debug for Operator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Operator").finish_non_exhaustive()
    }
}

/// Replace each operator definition's 1.5.5 `token:` in `root` (the template tree) by
/// `settings: {sha256: "<digest>"}`, at the position the reference held. `resolved` is the document
/// as interpolated: the reference is resolved from it. A definition whose module core does not bind
/// as the operator is left as written (the strict read refuses its `token:` in its own words).
///
/// # Errors
/// CONFIG naming the definition, never a value: its `settings` is already written beside the
/// `token:`, or core cannot resolve the reference. Nothing is written.
pub(crate) fn digest_operator_tokens(
    root: &mut Pairs,
    resolved: &Value,
    operator: &Operator,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    let Some(Value::Map(defs)) = resolved.get(SECTION) else {
        return Ok(());
    };
    for (name, def) in defs {
        let (Some(name), Some(token)) = (name.as_str(), def.get(TOKEN_KEY)) else {
            continue;
        };
        let module = def
            .get("module")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !(operator.names)(module.trim()) {
            continue;
        }
        let at = format!("{SECTION}.{name}");
        let unwritten = match def.get(SETTINGS_KEY) {
            None | Some(Value::Null) => true,
            Some(Value::Map(pairs)) => pairs.is_empty(),
            Some(_) => false,
        };
        if !unwritten {
            return Err(Refusal::Config(format!(
                "{at}: carries both the 1.5.5 admin token reference (`{TOKEN_KEY}:`) and \
                 `{SETTINGS_KEY}:`, so the upgrade cannot tell which is the operator credential; \
                 remove `{SETTINGS_KEY}:` to have the upgrade write the digest of the token, or \
                 remove `{TOKEN_KEY}:` when `{SETTINGS_KEY}` already holds `{DIGEST_KEY}`, then \
                 boot again; nothing was written"
            )));
        }
        let digest = (operator.digest)(token).map_err(|why| {
            Refusal::Config(format!(
                "{at}.{TOKEN_KEY}: the upgrade could not resolve the 1.5.5 admin token reference \
                 to write its SHA-256 digest ({why}); nothing was written. Make the reference \
                 resolvable for this boot, or replace `{TOKEN_KEY}:` with `{SETTINGS_KEY}: \
                 {{{DIGEST_KEY}: \"<digest>\"}}`, where <digest> is the SHA-256 of the admin token \
                 as 64 lower-case hex characters: `printf %s \"$token\" | openssl dgst -sha256 -r \
                 | cut -d' ' -f1`"
            ))
        })?;
        let Some(Value::Map(entry)) = root.get_key_mut(SECTION).and_then(|d| d.get_mut(name))
        else {
            continue;
        };
        let settings = Value::Map(vec![(Value::from(DIGEST_KEY), Value::from(digest))]);
        entry.retain_pairs(|key, _| key.as_str() != Some(SETTINGS_KEY));
        match entry
            .iter()
            .position(|(key, _)| key.as_str() == Some(TOKEN_KEY))
        {
            Some(i) => entry[i] = (Value::from(SETTINGS_KEY), settings),
            None => entry.push((Value::from(SETTINGS_KEY), settings)),
        }
        report.push(format!(
            "{at}: the 1.5.5 admin token reference (`{TOKEN_KEY}:`) became the token's SHA-256 \
             digest in `{SETTINGS_KEY}: {{{DIGEST_KEY}}}`, resolved once by core for this upgrade; \
             the digest is not logged and the original reference is kept in \
             config.yaml{BACKUP_SUFFIX}. Busbar no longer holds the token: keep it wherever your \
             clients read it from, and rotate it through the admin API"
        ));
    }
    Ok(())
}

/// [`Operator::digest`] through the linked secret axis, read under the shorthand its sources
/// declare, at config time. The token is held in wiping custody and only its digest leaves.
fn linked_digest(token: &Value) -> Result<String, String> {
    let sugars = busbar_kernel::config::secret::live_axis()
        .map(|axis| axis.sugars())
        .unwrap_or_default();
    let reference: busbar_contract::secret_ref::SecretRef =
        busbar_contract::secret_ref::context::deserialize(
            busbar_contract::yaml::deserializer(token.clone()),
            &sugars,
        )
        .map_err(|_| NOT_A_REFERENCE.to_owned())?;
    let scope = busbar_contract::config_time::ConfigScope::config_time();
    let held = busbar_kernel::config::secret::resolve_linked_string_at_config(&reference, &scope)?;
    let seal = busbar_kernel::seal::lend();
    Ok(lower_hex(&busbar_contract::crypto::sha256(
        held.expose(&seal).as_bytes(),
    )))
}

/// `digest` as 64 lower-case hex characters, the form the operator row's settings read.
fn lower_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    digest
        .iter()
        .flat_map(|byte| [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 0x0f)]])
        .map(char::from)
        .collect()
}

#[cfg(test)]
#[path = "tests/admin_token_tests.rs"]
mod tests;
