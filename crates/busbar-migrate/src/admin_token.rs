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

use busbar_contract::yaml::Value;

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
    let held =
        busbar_kernel::config::secret::resolve_linked_string_at_config(&reference, &scope)?;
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
