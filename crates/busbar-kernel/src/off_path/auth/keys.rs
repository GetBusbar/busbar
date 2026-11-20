// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Off-path code for the auth key and instance slices (`auth::instances`, `auth::effect`,
//! `auth::self_keys`): work a config build, a reload, an admin verb or a key mint runs once, never
//! per request.

pub(crate) mod instances {
    //! THE AUTH PROVIDERS OF ONE CONFIG BUILD, keyed by provider name (the `identity-providers` key):
    //! the settings a role resolves for a provider, and the admin flush over the instances the
    //! admin and data chains hold.

    use std::sync::Arc;

    use busbar_contract::auth_calls::AuthCalls;

    /// The settings one provider's instance opens with: its definition's settings resolved (the
    /// login client's credentials are among them, never a core key). `settings_err` words a
    /// resolution refusal in the calling role's terms.
    pub(crate) fn provider_settings(
        module: &str,
        settings: &busbar_contract::plugin_settings::Settings,
        registry: &dyn busbar_contract::plugin_rows::PluginRows,
        secret_resolver: &crate::config::secret::SecretResolver,
        settings_err: impl FnOnce(String) -> String,
    ) -> Result<busbar_contract::plugin_settings::ResolvedSettings, String> {
        crate::config::secret::resolve_settings(
            settings,
            &registry.secret_slots(module),
            &registry.reference_slots(module),
            module,
            secret_resolver,
            &busbar_contract::config_time::ConfigScope::config_time(),
        )
        .map_err(settings_err)
    }

    /// The admin flush: every instance `admin` and `chain` hold for `provider` (all, for `None`) is
    /// refreshed ONCE, however many roles hold it, and its flushed count is summed once. The first
    /// refusal is answered after every instance was asked.
    pub fn flush_distinct(
        admin: &crate::auth::AdminAuthChain,
        chain: &crate::auth::AuthMiddleware,
        provider: Option<&str>,
    ) -> Result<u64, String> {
        let mut distinct: Vec<&Arc<dyn AuthCalls>> = Vec::new();
        let admin = admin
            .modules
            .iter()
            .filter(|(name, _)| provider.is_none_or(|p| p == name.as_str()))
            .map(|(_, module)| &module.calls);
        for calls in admin.chain(chain.chain_instances(provider)) {
            if !distinct.iter().any(|seen| Arc::ptr_eq(seen, calls)) {
                distinct.push(calls);
            }
        }
        crate::state::credential_flush_results(distinct.into_iter().map(|calls| calls.refresh()))
    }
}

/// An admin change's effect context (`auth::effect`): built once per admitted admin verb, and
/// rechecked only by that verb's effect admission.
pub(crate) mod effect {
    use crate::auth::effect::Context;
    use crate::auth::AdminDoor;
    use axum::http::HeaderMap;

    /// The roles an admin door was authorized under.
    pub(crate) fn roles(door: &AdminDoor) -> std::collections::BTreeSet<String> {
        match door {
            AdminDoor::Identified(p, _) | AdminDoor::Listed(p, _, _) => {
                p.roles.iter().cloned().collect()
            }
            _ => Default::default(),
        }
    }

    /// The context an admin change's effect keeps: what it was authorized for, and under whom.
    pub(crate) fn context(
        method: &str,
        target: &str,
        headers: HeaderMap,
        admitted: &AdminDoor,
    ) -> Context {
        Context::legacy(method, target, headers, admitted)
    }

    impl crate::inbound::RequestAdmission {
        pub fn effect_context(&self) -> Context {
            let head = &self.inner.original;
            let target = match &head.query {
                Some(query) => format!("{}?{query}", head.target),
                None => head.target.clone(),
            };
            Context::new(
                &head.method,
                &target,
                self.original_headers().clone(),
                &self.admin_verdict().door,
            )
        }
    }
}

/// A self-serve key's mint (`auth::self_keys`): run by a token exchange's issue or refresh, once
/// per mint, never per data request. It provisions the personal budget group, then mints.
pub(crate) mod self_keys {
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;

    use crate::auth::self_keys::{
        DeterministicEd25519Keys, ExchangeError, IssuedKey, SelfGroupProvisioner,
    };
    use crate::auth::Principal;
    use crate::governance::GovState;

    impl DeterministicEd25519Keys<'_> {
        /// Provision `principal`'s personal budget group under the team, then mint (or rotate,
        /// per `op`) its key for `ttl`.
        pub(crate) async fn mint(
            &self,
            principal: &Principal,
            ttl: Duration,
            op: crate::governance::SelfMintOp,
        ) -> Result<IssuedKey, ExchangeError> {
            let now = busbar_kernel::store::now();
            let exp = now.saturating_add(ttl.as_secs());
            self.provisioner
                .ensure_leaf(
                    crate::cold::auth::keys::self_group(&principal.id),
                    &self.team,
                )
                .await
                .map_err(|detail| ExchangeError::MintFailed(detail.into()))?;

            mint_provisioned_self_key(
                Arc::clone(&self.gov),
                op,
                principal,
                &self.provider,
                self.allowed_scopes.as_deref(),
                exp,
                now,
            )
            .await
        }
    }

    pub(crate) async fn mint_provisioned_self_key(
        gov: Arc<GovState>,
        op: crate::governance::SelfMintOp,
        principal: &Principal,
        provider: &str,
        allowed_scopes: Option<&[busbar_contract::records::ScopeRef]>,
        exp: u64,
        now: u64,
    ) -> Result<IssuedKey, ExchangeError> {
        // The subject and the provider are lent to the mint; only the minted key's own scope list
        // is made here, because the key record keeps it.
        let allowed_scopes = allowed_scopes.map(<[busbar_contract::records::ScopeRef]>::to_vec);
        let (binding, token) = crate::governance::mint_self_offloaded(
            gov,
            op,
            &principal.id,
            provider,
            allowed_scopes,
            exp,
            now,
        )
        .await
        .map_err(|e| match e {
            crate::governance::SelfMintError::Refused(reason) => ExchangeError::Held(reason),
            crate::governance::SelfMintError::Store(e) => {
                ExchangeError::MintFailed(e.to_string().into())
            }
        })?;
        Ok(IssuedKey {
            secret: busbar_contract::redacted::Secret::new(token),
            key_id: binding.id,
            group: binding.group.unwrap_or_default(),
            exp,
        })
    }

    /// The one concrete [`SelfGroupProvisioner`]: the self-serve mint's group provision, through
    /// the config transaction.
    pub(crate) struct HandleProvisioner {
        handle: Arc<crate::state::AppHandle>,
        actor: String,
    }

    impl HandleProvisioner {
        pub(crate) fn new(handle: Arc<crate::state::AppHandle>, actor: String) -> Self {
            Self { handle, actor }
        }
    }

    #[async_trait]
    impl SelfGroupProvisioner for HandleProvisioner {
        async fn ensure_leaf(&self, leaf: String, parent: &str) -> Result<(), String> {
            // The transaction's body runs here, in this call: it reads the parent and the actor in
            // place. Only a provision that installs the group keeps names (the leaf, handed in, and
            // the actor, copied once for the persist that outlives this call).
            let actor = self.actor.as_str();
            crate::config::transaction::config_transaction(&self.handle, move |txn| {
                let current = txn.app();

                let Some(installed) = crate::governance::group_provision::plan_mint_group(
                    current,
                    &leaf,
                    Some(parent),
                    actor,
                )?
                else {
                    return Ok(txn.done(()));
                };

                // A deployment started from its files publishes the provision as a fresh
                // generation built over them and the Store overlay, as the admin mint's provision
                // does: a copy of the serving App (its native workers already running, its auth
                // chains bound to the serving epoch) is refused by a native publication. The judged
                // copy only names the group tree.
                if let (Some(build), true) = (
                    crate::admin::seam::group_generation(),
                    current.config_path.is_some() && current.providers_path.is_some(),
                ) {
                    let groups = installed.groups_registry.clone();
                    let snapshot = Arc::clone(current);
                    let actor = actor.to_owned();
                    let origin = format!("group.provision by {actor}");
                    return Ok(txn.store_write_async(async move {
                        let (next, rotate, limits) = build(snapshot, groups)
                            .await
                            .map_err(crate::config::transaction::TxnError::Validation)?;
                        let next = Arc::new(next);
                        let persist =
                            crate::governance::group_provision::persist_provisioned_group_async(
                                Arc::clone(&next),
                                leaf,
                                actor,
                            );
                        Ok(
                            crate::config::transaction::Outcome::commit_rates_async_then(
                                next,
                                persist,
                                limits,
                                origin,
                                async move {
                                    if let Some(rotate) = rotate {
                                        rotate.await;
                                    }
                                    Ok(crate::config::transaction::Outcome::Value(()))
                                },
                            ),
                        )
                    }));
                }

                let persist = crate::governance::group_provision::persist_provisioned_group_async(
                    installed.clone(),
                    leaf,
                    actor.to_owned(),
                );
                Ok(txn.commit_async(installed, persist, ()))
            })
            .await
            .map_err(|e: crate::config::transaction::TxnError| e.message())
        }
    }
}
