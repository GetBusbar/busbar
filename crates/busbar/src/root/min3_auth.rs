// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Candidate assembly of the concrete kernel native auth chain.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

pub(crate) use busbar_kernel::auth::native_chain::{
    AuthInstance, AuthOwners, NativeChain, OpenedAuth,
};
use busbar_kernel::auth::native_policy::{BindingsPolicy, ChainPolicy};
use busbar_kernel::config::IdentityProviderCfg;
use busbar_kernel::directory::Holds;
use busbar_kernel::plane_grants::KeyRefresh;
use busbar_kernel::state::App;

#[cfg(test)]
use busbar_kernel::{
    auth::chain_run::ChainEnd, auth::native_admin::PreparedAnswer, issued::IssuedCredentials,
    plane_driver::port_intents::Namespace, plane_grants::ReplayGuard,
};
#[cfg(test)]
use busbar_plugin_abi::host_side::caller::{Caller, InstanceLimits};
#[cfg(test)]
use busbar_ports::{
    auth::{AuthIn, AuthPort},
    CallCx,
};

/// Whether one `identity-providers:` definition is opened as a native auth instance before the
/// admin chain installs (`min3_admin_auth::install`). Every module but the built-in `keys` is.
/// The operator credential's row is an ordinary auth instance opened with its own settings, so it
/// is opened whenever its definition carries settings (older settings shapes are the plugin's to
/// convert at open); with none it has nothing to judge, opens nothing and stays unset.
pub(crate) fn opens_instance(provider: &IdentityProviderCfg) -> bool {
    let module = provider.module.trim();
    if busbar_kernel::config::names_operator(module) {
        return !provider.settings.is_empty();
    }
    !busbar_kernel::config::is_builtin_identity_module(module)
}

/// State the client credential fields this build's packaging names (G04; designer 2A-sec-A 16:22 B1): the
/// `[package.metadata.busbar.client-credentials]` fields (`STATED_CLIENT_CREDENTIALS`) and the header the
/// operator credential was retired from (`OPERATOR_RETIRED_HEADER`), decided once at assembly, before any
/// configuration is read and any listener serves, whatever planes this build links. From here on no plane is
/// lent one, no keep list keeps one and no `records.labels` names one, at `--validate`, boot and apply alike
/// (`busbar_contract::conn::codes::state_credential_fields`). Stating the same list again is a no-op.
///
/// # Errors
/// The process does not start: the packaging states no field or no retired header (never an empty set), or
/// names a field that is not a lowercase header field name.
pub(crate) fn state_client_credentials() -> Result<(), String> {
    state_client_credentials_from(
        crate::STATED_CLIENT_CREDENTIALS,
        super::units_admin::retired_header(),
    )
}

/// [`state_client_credentials`] over the packaging's `fields` and `retired` header: refused, before anything
/// is stated, when either is missing.
///
/// # Errors
/// As [`state_client_credentials`].
pub(crate) fn state_client_credentials_from(
    fields: &[&str],
    retired: Option<&str>,
) -> Result<(), String> {
    let Some(retired) = retired else {
        return Err(
            "this build's packaging states no `[package.metadata.busbar.operator-auth] \
             retired_header`: the header the operator credential was retired from is withheld in \
             every build"
                .to_owned(),
        );
    };
    if fields.is_empty() {
        return Err("this build's packaging states no `[package.metadata.busbar.client-credentials] \
             fields`: a build withholds the client credential fields its distribution states, never \
             an empty set"
            .to_owned());
    }
    busbar_contract::conn::codes::state_credential_fields(fields.iter().copied().chain([retired]))
}

/// One complete candidate's auth handles and per-instance refresh/hold owners.
pub(crate) struct AuthSet {
    instances: BTreeMap<Arc<str>, Arc<AuthInstance>>,
    /// The instances' names in the order they were opened (the configuration's order).
    opened: Vec<Arc<str>>,
    pub(crate) owners: Arc<AuthOwners>,
    /// The fields the data chains' `keys` member reads a key from (the `keys` chain entry's
    /// `carriers` setting; `authorization` alone by default). KR-B9.
    key_carriers: busbar_kernel::issued::KeyCarriers,
}

impl AuthSet {
    pub(crate) fn new(
        opened: Vec<OpenedAuth>,
        holds: &Holds,
        owners: AuthOwners,
        refresh_interval: Duration,
    ) -> Result<Self, String> {
        let mut instances = BTreeMap::new();
        let mut order = Vec::with_capacity(opened.len());
        let mut ids = BTreeSet::new();
        for opened in opened {
            let id = opened.who.instance;
            let name = Arc::clone(&opened.who.name);
            if id == 0 || !ids.insert(id) || instances.contains_key(&name) {
                return Err(format!(
                    "identity-providers.{name}: ambiguous auth reservation"
                ));
            }
            let held = holds.for_inbound(id).unwrap_or_default().into();
            // Every carrier an admitted instance reads is a client credential on every route,
            // whichever chain judges it: no plane is lent it (`declare_carriers`), before any
            // route of this generation serves.
            busbar_kernel::plane_driver::port::declare_auth_carriers(&*opened.port);
            order.push(Arc::clone(&name));
            instances.insert(
                name,
                Arc::new(AuthInstance {
                    opened,
                    keys: Arc::new(KeyRefresh::new(refresh_interval)),
                    holds: held,
                }),
            );
        }
        Ok(Self {
            instances,
            opened: order,
            owners: Arc::new(owners),
            key_carriers: busbar_kernel::issued::KeyCarriers::default(),
        })
    }

    /// The data chains of this set read core-issued keys from `carriers` (the operator's `keys`
    /// chain entry). Every configured carrier is a client credential on every route: no plane is
    /// lent it (`declare_carriers`), before any route of this generation serves.
    #[must_use]
    pub(crate) fn reading_keys_from(
        mut self,
        carriers: busbar_kernel::issued::KeyCarriers,
    ) -> Self {
        busbar_kernel::plane_driver::port::declare_carriers(carriers.names());
        self.key_carriers = carriers;
        self
    }

    pub(crate) fn get(&self, name: &str) -> Option<&Arc<AuthInstance>> {
        self.instances.get(name)
    }

    /// Every opened instance with its name, in the order they were opened.
    pub(crate) fn in_opened_order(&self) -> impl Iterator<Item = (&str, &Arc<AuthInstance>)> {
        self.opened
            .iter()
            .filter_map(|name| Some((&**name, self.instances.get(name)?)))
    }

    /// Every opened instance's open (its port and declared methods) with its name, in the order
    /// they were opened: what this generation's hosted-login buttons bind to
    /// (`busbar_kernel::auth::login::bind_native_logins`). A login-only provider (no verify, in no
    /// chain) is opened like every other and is here.
    pub(crate) fn opened(&self) -> impl Iterator<Item = (&str, &OpenedAuth)> {
        self.in_opened_order()
            .map(|(name, instance)| (name, &instance.opened))
    }

    /// Names have already been resolved by the selected route's effective_chain rule.
    /// The kernel retains actual opened reservations; no operator policy is reused.
    pub(crate) fn data_chain(&self, epoch: u64, names: &[Box<str>]) -> Result<NativeChain, String> {
        use busbar_kernel::auth::native_chain::{BuiltIn, EMPTY_CHAIN_REFUSED};
        if names.is_empty() {
            return Err(EMPTY_CHAIN_REFUSED.to_owned());
        }
        // `anonymous` and `keys` are the chain's built-in members: neither names an opened instance.
        let members = BuiltIn::named(names.iter().map(|name| &**name));
        let instances = names
            .iter()
            .filter(|name| !BuiltIn::is(name))
            .map(|name| {
                self.get(name).cloned().ok_or_else(|| {
                    format!("data auth: '{name}' has no opened native auth instance")
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        NativeChain::data_with(epoch, instances, Arc::clone(&self.owners), members)
            .map(|chain| chain.reading_keys_from(self.key_carriers.clone()))
            .map_err(str::to_owned)
    }

    /// The configured operator chain under the candidate's frozen bindings and current generation.
    pub(crate) fn operator_chain(
        &self,
        app: &App,
        epoch: u64,
        names: &[&str],
    ) -> Result<NativeChain, String> {
        let mut instances = Vec::with_capacity(names.len());
        let mut policies = Vec::with_capacity(names.len());
        for name in names {
            let instance = self.get(name).ok_or_else(|| {
                format!("auth.admin_auth: '{name}' has no opened native auth instance")
            })?;
            if instance.opened.methods
                & (busbar_plugin_abi::auth::M_VERIFY | busbar_plugin_abi::auth::M_VERIFY_IO)
                == 0
            {
                return Err(format!("auth.admin_auth: '{name}' cannot verify"));
            }
            // A4 design 3: an operator chain never keeps responders apart (`NativeChain::operator`), so one is
            // refused here, where every admin chain is assembled: it never identifies, and an admin request is
            // judged by identity alone.
            if instance.opened.port.responder().is_some() {
                return Err(
                    busbar_kernel::diagnostics::coded::config_auth_chain_invalid(format_args!(
                        "auth.admin_auth: '{name}' is a responder (D_RESPONDER): it answers response \
                         fields and never identifies, so it cannot judge an admin request. Remove it \
                         from auth.admin_auth and name it in auth.chain only"
                    ))
                    .to_string(),
                );
            }
            policies.push(BindingsPolicy::operator(
                app,
                instance.opened.who.instance,
                name,
                epoch,
            ));
            instances.push(Arc::clone(instance));
        }
        Ok(NativeChain::operator(
            instances,
            ChainPolicy::new(epoch, policies),
            Arc::clone(&self.owners),
        ))
    }
}

#[cfg(test)]
#[path = "tests/min3_auth.rs"]
pub(crate) mod tests;
