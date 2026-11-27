// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Native auth owners use the selected generation's real custody and explicit operator grants.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use busbar_contract::services::CredentialRead;
use busbar_kernel::auth::verdicts::Verdicts;
use busbar_kernel::config::min3::Min3Config;
use busbar_kernel::ingress::replay::StoreReplay;
use busbar_kernel::issued::CredentialIssued;
use busbar_kernel::plugin_records::StoreRecords;
use busbar_kernel::state::App;

use super::credentials::AppCredentials;
use super::min3_auth::AuthSet;
use super::min3_auth::{AuthOwners, OpenedAuth};

/// The boot refuses an empty `auth.chain` in every shape, with the one text a slot that mounts a plane
/// route gives ([`EMPTY_CHAIN_REFUSED`](busbar_kernel::auth::native_chain::EMPTY_CHAIN_REFUSED)): a
/// candidate with no data route builds no data chain, so the refusal is made here, once, for the
/// configuration the process boots. Admin apply does not come through here and keeps answering a
/// `chain: []` document as before.
pub(crate) fn refuse_empty_boot_chain(app: &App) -> Result<(), String> {
    let empty = app
        .config_projection
        .as_ref()
        .and_then(|value| value.downcast_ref::<super::door_steps::DoorConfig>())
        .is_some_and(|config| config.data_chain.is_empty());
    if empty {
        return Err(busbar_kernel::auth::native_chain::EMPTY_CHAIN_REFUSED.to_owned());
    }
    Ok(())
}

/// Assemble every configured native admin position before this candidate is published.
///
/// A position is left unset (it answers "not mine") only when it is the operator credential with
/// nothing to judge: no opened instance and no definition, or one carrying neither settings nor a
/// token. That is the default configuration (`[<operator>, keys]`, no definition): it boots, and as
/// in 1.5.5 with no operator token, a chain that identifies no one denies every admin request. Whether
/// the position is the operator's is read from the configured chain alone, never from whether a
/// door-era row answered it. A position whose definition carries a credential and has no opened
/// instance refuses the candidate, so no admin request is ever judged while its configured
/// instance is unopened.
pub(crate) fn install(app: &mut App, auth: Arc<AuthSet>, epoch: u64) -> Result<(), String> {
    refuse_responder_authority(app, &auth)?;
    let mut chains = BTreeMap::new();
    let mut unset = BTreeSet::new();
    for name in &app.admin_chain {
        if name == busbar_kernel::config::KEYS_MODULE {
            continue;
        }
        if auth.get(name).is_none()
            && app.admin_modules.operator.is(name)
            && app
                .identity_providers
                .get(name)
                .is_none_or(|cfg| cfg.token.is_none() && cfg.settings.is_empty())
        {
            tracing::warn!(
                "auth.admin_auth: '{name}' has no admin credential configured: every admin API \
                 request is refused (401) until identity-providers.{name} is defined with \
                 `settings: {{sha256: \"<SHA-256 of the operator token, 64 lower-case hex>\"}}`"
            );
            unset.insert(name.clone());
            continue;
        }
        chains.insert(
            name.clone(),
            Arc::new(auth.operator_chain(app, epoch, &[name.as_str()])?),
        );
    }
    // Every other opened verifier this generation holds is a position `PUT /admin-auth` may name:
    // its lock-out guard judges the caller under the new chain on this generation, so each gets
    // its chain here, under its own provider's bindings and ceiling. A request is judged only by
    // the positions `admin_chain` names; one it does not name is never asked.
    for (name, instance) in auth.in_opened_order() {
        // A responder never identifies: it is no admin position (`refuse_responder_authority`).
        if chains.contains_key(name)
            || unset.contains(name)
            || instance.opened.methods
                & (busbar_plugin_sdk::auth::M_VERIFY | busbar_plugin_sdk::auth::M_VERIFY_IO)
                == 0
            || instance.opened.port.responder().is_some()
        {
            continue;
        }
        chains.insert(
            name.to_owned(),
            Arc::new(auth.operator_chain(app, epoch, &[name])?),
        );
    }
    // The built-in `keys` position is judged by core alone; an admin key it admits is prepared on
    // a chain with no instance. Always installed: whether `keys` judges a request is the live
    // `admin_chain`'s to say (`PUT /admin-auth` may add it without a rebuild).
    let keys = Arc::new(auth.operator_chain(app, epoch, &[])?);
    // BA-F-9: the configured data chain, exactly as a listener slot binds it, judges every head
    // no route carries (a line session, the token exchange). None configured: nobody is
    // admitted there. A configured chain that cannot be built refuses the candidate.
    let data_names: Vec<Box<str>> = app
        .config_projection
        .as_ref()
        .and_then(|value| value.downcast_ref::<super::door_steps::DoorConfig>())
        .map(|config| {
            config
                .data_chain
                .iter()
                .map(|name| name.as_str().into())
                .collect()
        })
        .unwrap_or_default();
    app.native_data = if data_names.is_empty() {
        None
    } else {
        Some(Arc::new(auth.data_chain(epoch, &data_names)?))
    };
    app.native_admin = Some(Arc::new(
        busbar_kernel::auth::native_admin::NativeAdmin::new(chains, unset).with_keys(keys),
    ));
    // `POST /auth/cache/flush` revokes what this candidate's chains cached: every opened instance's
    // partition of the one verdict cache they share, by its identity-provider name. Held live, so an
    // integrity stop of one of them flushes its partition (S6, `plugin_health_row`).
    app.native_verdicts = Some(
        busbar_kernel::auth::verdicts::NativeVerdicts::new(
            Arc::clone(&auth.owners.cache),
            auth.in_opened_order()
                .map(|(name, instance)| (Box::from(name), instance.opened.who.instance)),
        )
        .live(),
    );
    Ok(())
}

/// A4 design 3: a responder (D_RESPONDER) answers response fields and never identifies, so no admin authority
/// may rest on one. A binding under `auth.role_bindings.<responder>` would grant to principals it never
/// identifies, and a `max_admin_scope` on its definition caps an authority it can never hold: either refuses
/// the candidate, at boot and on every reload. Naming one in `auth.admin_auth` is refused where the admin chain
/// is assembled ([`AuthSet::operator_chain`]).
fn refuse_responder_authority(app: &App, auth: &AuthSet) -> Result<(), String> {
    use busbar_kernel::diagnostics::coded;
    for (name, instance) in auth.in_opened_order() {
        if instance.opened.port.responder().is_none() {
            continue;
        }
        if app.role_bindings().contains_key(name) {
            return Err(coded::config_role_binding_invalid(format_args!(
                "auth.role_bindings.{name}: '{name}' is a responder (D_RESPONDER): it never \
                 identifies anyone, so a binding under it grants nothing. Remove \
                 auth.role_bindings.{name}"
            ))
            .to_string());
        }
        if app
            .identity_providers
            .get(name)
            .is_some_and(|definition| definition.max_admin_scope.is_some())
        {
            return Err(coded::config_auth_policy_invalid(format_args!(
                "identity-providers.{name}.max_admin_scope: '{name}' is a responder \
                 (D_RESPONDER): it never identifies anyone, so it can hold no admin scope. Remove \
                 max_admin_scope from identity-providers.{name}"
            ))
            .to_string());
        }
    }
    Ok(())
}

pub(crate) fn owners(
    app: &App,
    config: &Min3Config,
    opened: &[OpenedAuth],
    records: Arc<StoreRecords>,
) -> Result<AuthOwners, String> {
    let credentials: Arc<dyn CredentialRead> =
        Arc::new(AppCredentials::new(app.governance.clone()));
    let instances = opened.iter().map(|opened| GrantInstance {
        name: &opened.who.name,
        id: opened.who.instance,
        kind: opened.port.issued_kind(),
        verifies: opened.methods
            & (busbar_plugin_sdk::auth::M_VERIFY | busbar_plugin_sdk::auth::M_VERIFY_IO)
            != 0,
    });
    let grants = resolve_grants(&config.issued_kinds, instances, credentials.installed())?;
    let policy = config.verdict_cache.checked().map_err(str::to_owned)?;
    Ok(AuthOwners {
        issued: Arc::new(CredentialIssued::new(credentials, grants)),
        replay: Arc::new(StoreReplay::new(records)),
        cache: Arc::new(Verdicts::new(policy)),
    })
}

struct GrantInstance<'a> {
    name: &'a str,
    id: u64,
    kind: Option<&'a str>,
    verifies: bool,
}

fn resolve_grants<'a>(
    configured: &BTreeMap<Box<str>, BTreeSet<Box<str>>>,
    opened: impl IntoIterator<Item = GrantInstance<'a>>,
    custody_installed: bool,
) -> Result<BTreeMap<u64, BTreeSet<Box<str>>>, String> {
    let mut instances = BTreeMap::new();
    let mut ids = BTreeSet::new();
    for instance in opened {
        if instance.id == 0 || !ids.insert(instance.id) || instances.contains_key(instance.name) {
            return Err(format!(
                "identity-providers.{}.issued_kinds: ambiguous native auth reservation",
                instance.name
            ));
        }
        instances.insert(instance.name, instance);
    }
    let mut grants = BTreeMap::new();
    for (name, kinds) in configured {
        let instance = instances.get(name.as_ref()).ok_or_else(|| {
            format!("identity-providers.{name}.issued_kinds: no opened native auth instance")
        })?;
        if name.as_ref() == busbar_kernel::config::KEYS_MODULE
            || !instance.verifies
            || kinds
                .iter()
                .any(|kind| instance.kind != Some(kind.as_ref()))
        {
            return Err(format!(
                "identity-providers.{name}.issued_kinds: grant does not match the admitted verifier"
            ));
        }
        if !kinds.is_empty() && !custody_installed {
            return Err(format!(
                "identity-providers.{name}.issued_kinds: credential custody is unavailable"
            ));
        }
        grants.insert(instance.id, kinds.clone());
    }
    Ok(grants)
}

#[cfg(test)]
#[path = "tests/min3_admin_auth.rs"]
mod tests;
