// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The 1.5.5 operator token becomes its digest (docs/migration-1.6.md, the section on the operator
//! credential's digest written on the first boot).
//!
//! A 1.5.5 operator credential is a secret reference on its `identity-providers` definition,
//! `<name>: {module: <operator>, token: <reference>}`. 1.6.0 reads the operator credential only as
//! that definition's `settings: {sha256: "<64 lower-case hex>"}` and refuses any `token:` on it, so
//! the upgrade resolves the reference once, through core's admitted secret sources, and writes the
//! SHA-256 of the token in its place. A reference resolves only once the boot has opened its secret
//! instances, so STEPS[0] reports each such definition and refuses an ambiguous one
//! ([`report_operator_tokens`]), and step 5's re-run, after every instance opened and before
//! anything is written, resolves and writes the digest ([`digest_operator_tokens`]). The token
//! never enters the written document, a report line or a refusal, and the digest is never reported;
//! `config.yaml.1.5.5` keeps the original reference. Which definitions are the operator's is core's
//! operator binding ([`Operator::names`]), never a plugin name.

use busbar_contract::yaml::{MappingExt, Value, ValueExt};

use crate::templates::Template;
use crate::{patch, Facts, Refusal, BACKUP_SUFFIX};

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

/// The operator definitions of `resolved` (the document as interpolated) that carry a 1.5.5
/// `token:`: each name and its reference. A definition whose module core does not bind as the
/// operator is not one (the strict read refuses its `token:` in its own words).
///
/// # Errors
/// CONFIG naming the definition, never a value, when `settings` is written beside the `token:`.
fn operator_tokens<'a>(
    resolved: &'a Value,
    operator: &Operator,
) -> Result<Vec<(&'a str, &'a Value)>, Refusal> {
    let Some(Value::Map(defs)) = resolved.get(SECTION) else {
        return Ok(Vec::new());
    };
    let mut found = Vec::new();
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
        let unwritten = match def.get(SETTINGS_KEY) {
            None | Some(Value::Null) => true,
            Some(Value::Map(pairs)) => pairs.is_empty(),
            Some(_) => false,
        };
        if !unwritten {
            return Err(Refusal::Config(format!(
                "{SECTION}.{name}: carries both the 1.5.5 operator token reference (`{TOKEN_KEY}:`) \
                 and `{SETTINGS_KEY}:`, so the upgrade cannot tell which is the operator \
                 credential; remove `{SETTINGS_KEY}:` to have the upgrade write the digest of the \
                 token, or remove `{TOKEN_KEY}:` when `{SETTINGS_KEY}` already holds \
                 `{DIGEST_KEY}`, then boot again; nothing was written"
            )));
        }
        found.push((name, token));
    }
    Ok(found)
}

/// STEPS[0]'s part: one report line per operator definition whose 1.5.5 `token:` the write turns
/// into its digest. Nothing is resolved here.
///
/// # Errors
/// As [`operator_tokens`].
pub(crate) fn report_operator_tokens(
    resolved: &Value,
    operator: &Operator,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    for (name, _) in operator_tokens(resolved, operator)? {
        report.push(format!(
            "{SECTION}.{name}: the 1.5.5 operator token reference (`{TOKEN_KEY}:`) becomes the \
             token's SHA-256 digest in `{SETTINGS_KEY}: {{{DIGEST_KEY}}}` when config.yaml is \
             written, resolved once by core for this upgrade; the digest is not logged and the \
             original reference is kept in config.yaml{BACKUP_SUFFIX}. Busbar no longer holds \
             the token: keep it wherever your clients read it from, and rotate it through the \
             admin API"
        ));
    }
    Ok(())
}

/// Step 5's part, on the re-run document `text` once every instance opened: each operator
/// definition's 1.5.5 `token:` is resolved through [`Operator::digest`] and replaced, at the
/// position the reference held, by `settings: {sha256: "<digest>"}`, through the patch writer.
/// `text` without such a definition is returned as it is.
///
/// # Errors
/// CONFIG naming the definition, never a value, when the reference cannot be resolved or
/// [`operator_tokens`] refuses; VERIFY when the writer cannot keep the operator's text. Nothing is
/// written.
pub(crate) fn digest_operator_tokens(text: &str, facts: &Facts) -> Result<String, Refusal> {
    rewrite_operator_tokens(text, facts, &facts.operator.digest)
}

/// The digest `--validate` judges an operator definition with: 64 zeros, a well-formed digest of no
/// token. `--validate` binds no secret instance and resolves no reference, so it cannot read the
/// token; the document it judges has the shape boot's write gives it (`settings: {sha256}`), and
/// boot, which opens the secret instances first, refuses a reference that does not resolve.
const VALIDATE_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// [`digest_operator_tokens`] for a plan `--validate` judges in memory (nothing is written, no
/// secret instance is open): each operator `token:` becomes `settings: {sha256: <VALIDATE_DIGEST>}`
/// without resolving the reference.
///
/// # Errors
/// As [`digest_operator_tokens`] for what is not about resolving the reference.
pub(crate) fn judge_operator_tokens(text: &str, facts: &Facts) -> Result<String, Refusal> {
    rewrite_operator_tokens(text, facts, &|_| Ok(VALIDATE_DIGEST.to_owned()))
}

/// The names of the operator definitions of `text` that carry a 1.5.5 `token:`.
///
/// # Errors
/// As [`operator_tokens`].
pub(crate) fn operator_definitions(text: &str, facts: &Facts) -> Result<Vec<String>, Refusal> {
    let template = Template::read(text, facts.env, "config.yaml")?;
    Ok(operator_tokens(template.resolved(), &facts.operator)?
        .into_iter()
        .map(|(name, _)| name.to_owned())
        .collect())
}

/// The one rewrite: each operator `token:` is replaced, at its position, by the digest `digest_of`
/// gives for its reference.
fn rewrite_operator_tokens(
    text: &str,
    facts: &Facts,
    digest_of: &dyn Fn(&Value) -> Result<String, String>,
) -> Result<String, Refusal> {
    let template = Template::read(text, facts.env, "config.yaml")?;
    let found = operator_tokens(template.resolved(), &facts.operator)?;
    if found.is_empty() {
        return Ok(text.to_owned());
    }
    let mut after = template.tree().clone();
    for (name, token) in found {
        let digest = digest_of(token).map_err(|why| {
            Refusal::Config(format!(
                "{SECTION}.{name}.{TOKEN_KEY}: the upgrade could not resolve the 1.5.5 operator \
                 token reference to write its SHA-256 digest ({why}); nothing was written. Make \
                 the reference resolvable for this boot, or replace `{TOKEN_KEY}:` with \
                 `{SETTINGS_KEY}: {{{DIGEST_KEY}: \"<digest>\"}}`, where <digest> is the SHA-256 \
                 of the operator token as 64 lower-case hex characters: `printf %s \"$token\" | \
                 openssl dgst -sha256 -r | cut -d' ' -f1`"
            ))
        })?;
        let Some(Value::Map(entry)) = after.get_mut(SECTION).and_then(|defs| defs.get_mut(name))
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
    }
    let patched = patch::rewrite(text, template.tree(), &after, "config.yaml")?;
    template.parity(&patched, &after, facts.env, "config.yaml")?;
    Ok(patched)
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
#[path = "tests/operator_token_tests.rs"]
mod tests;
