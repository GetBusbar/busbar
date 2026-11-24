// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The auth chain's off-path code: the data and admin chains, the operator provider and the
//! credential readers built once per configuration load, the admin service's views of them, and
//! the admin plane's verify-request construction and its keys position and scope caps (the node's
//! configuration plane, not the data path). The request path reads only what this builds.

use axum::http::header::AUTHORIZATION;
use axum::http::HeaderMap;

use crate::auth::{
    carried_named, instances, AdminAuthChain, AdminDoor, AuthMiddleware, ChainVerdict, KeysAdmin,
    Operator, Principal, VerbAllowList,
};
use crate::config::AuthCfg;
use crate::diagnostics::{diag_warn, AUTH_CHAIN_OPEN_RELAY};
use busbar_contract::auth_calls::AuthCalls;

impl AdminAuthChain {
    pub fn build(
        cfg: &AuthCfg,
        registry: &std::sync::Arc<dyn busbar_contract::plugin_rows::PluginRows>,
        secret_resolver: &crate::config::secret::SecretResolver,
    ) -> Result<Self, String> {
        Self::build_on(
            cfg,
            &crate::config::IdentityProviders::default(),
            registry.as_ref(),
            secret_resolver,
        )
    }

    /// The admin chain: `keys`, an unset operator row and a module a native auth image answers
    /// open nothing here; any other module is refused once its settings resolve (no `kind: auth`
    /// plugin answers it). `defined` is the configuration's `identity-providers:` map: every
    /// definition backed by the operator module is the operator credential, named in the chain or
    /// not (v1.5.5 docs/configuration.md: the SAME module may back SEVERAL named providers, the
    /// NAME is the instance), so `PUT /admin-auth` can name one and the lock-out guard judges it
    /// as the operator it is.
    pub(crate) fn build_on(
        cfg: &AuthCfg,
        defined: &crate::config::IdentityProviders,
        registry: &dyn busbar_contract::plugin_rows::PluginRows,
        secret_resolver: &crate::config::secret::SecretResolver,
    ) -> Result<Self, String> {
        let op = crate::config::operator_provider();
        let is_op = |m: &str| crate::config::names_operator(m);
        for entry in &cfg.admin_auth {
            let backed = Operator::backed(op, &entry.name, Some(entry.module.as_str()), &is_op);
            match entry.module.as_str() {
                // An operator-backed entry with no settings is unset: nothing opens.
                _ if backed && entry.settings.is_empty() => {}
                // An operator-backed entry with settings, its `module:` naming the operator by
                // its key or its canonical plugin name: the root's native admin chain opens and
                // judges it over the admitted operator image; the door axis opens nothing.
                _ if backed && crate::preflight::native_auth_answers(op) => {}
                // The built-in `keys` position opens no plugin: the admin chain judges it itself.
                crate::config::KEYS_MODULE => {}
                // A native (MIN-3) auth image's admin chain is the root's native one (min3_admin_auth), built over its
                // opened instance; the door axis does not answer it, so it opens nothing here.
                other if crate::preflight::native_auth_answers(other) => {}
                other => {
                    let name = entry.name.as_str();
                    instances::provider_settings(
                        other,
                        &entry.settings,
                        registry,
                        secret_resolver,
                        |e| format!("identity-providers.{name} settings: {e}"),
                    )?;
                    return Err(format!(
                        "auth.admin_auth provider '{name}' (module '{other}') could not be loaded \
                         as a `kind: auth` plugin: {}",
                        unanswered_auth(registry, other)
                    ));
                }
            }
        }
        // Every definition the admin chain can name: the admin chain's own entries (an
        // operator-backed provider under another name is resolved there and is not a hosted-login
        // method, so `methods` never lists it), the hosted-login methods, then every defined
        // provider (a `PUT /admin-auth` may name any of them). An empty `module:` names nothing.
        let defs = cfg
            .admin_auth
            .iter()
            .map(|e| (e.name.as_str(), e.module.trim()))
            .chain(
                cfg.methods
                    .iter()
                    .map(|(n, m)| (n.as_str(), m.module.trim())),
            )
            .chain(
                defined
                    .iter()
                    .map(|(n, d)| (n.as_str(), d.module.trim()))
                    .filter(|(_, module)| !module.is_empty()),
            );
        Ok(Self {
            modules: foldhash::HashMap::default(),
            operator: Operator::open(op, defs, &is_op, false, foldhash::HashMap::default()),
        })
    }
}

/// Why no `kind: auth` plugin answers `module`: a plugin in the plugins directory that answers it
/// and that the trust policy did not admit names its reason (the chain still fails closed), else
/// none answers.
fn unanswered_auth(
    registry: &dyn busbar_contract::plugin_rows::PluginRows,
    module: &str,
) -> String {
    match registry.unresolved_reason(module) {
        Some(skipped) => format!(
            "plugin '{}' ({}) answers to '{module}' but was not loaded: {}",
            skipped.name, skipped.file, skipped.reason
        ),
        None => format!("no `kind: auth` plugin answers to '{module}'"),
    }
}

impl AuthMiddleware {
    pub fn new(
        cfg: &AuthCfg,
        registry: &std::sync::Arc<dyn busbar_contract::plugin_rows::PluginRows>,
        secret_resolver: &crate::config::secret::SecretResolver,
    ) -> Result<Self, String> {
        Self::build_on(cfg, registry.as_ref(), secret_resolver)
    }

    /// The data chain: `keys` is judged by the chain itself; `anonymous` and a module a native auth
    /// image answers open nothing here; any other module is refused once its settings resolve (no
    /// `kind: auth` plugin answers it). A native image's position keeps this chain closed: only
    /// the root's native data chain judges it, so on its own this chain admits nothing.
    pub fn build_on(
        cfg: &AuthCfg,
        registry: &dyn busbar_contract::plugin_rows::PluginRows,
        secret_resolver: &crate::config::secret::SecretResolver,
    ) -> Result<Self, String> {
        let mut keys_in_chain = false;
        let mut native = false;
        for entry in &cfg.chain {
            match entry.module.as_str() {
                crate::config::KEYS_MODULE => {
                    keys_in_chain = true;
                    // The carriers the keys reader takes a key from are operator config on the
                    // `keys` entry: a malformed list refuses the build.
                    cfg.key_carriers()?;
                }
                // The built-in member `anonymous` opens no plugin and reads no credential: the
                // native data chain admits it (`NativeChain::data_with`) under its binding.
                crate::auth::native_chain::ANONYMOUS => {}
                // A native (MIN-3) auth image's data chain is the root's native one (min3_auth), built over its
                // opened instance; the door axis does not answer it, so it opens nothing here.
                other if crate::preflight::native_auth_answers(other) => native = true,
                other => {
                    instances::provider_settings(
                        other,
                        &entry.settings,
                        registry,
                        secret_resolver,
                        |e| format!("auth.chain module '{other}' settings: {e}"),
                    )?;
                    return Err(format!(
                        "auth.chain module '{other}' could not be loaded as a `kind: auth` \
                         plugin: {}",
                        unanswered_auth(registry, other)
                    ));
                }
            }
        }

        if !keys_in_chain && !native {
            diag_warn!(
                AUTH_CHAIN_OPEN_RELAY,
                "auth.chain is empty (open relay) - only acceptable for dev; reject in production"
            );
        }

        Ok(Self {
            keys_in_chain,
            native,
            chain: Vec::new(),
            readers: Vec::new(),
            reader_by_carrier: foldhash::HashMap::default(),
            carriers: Vec::new(),
            // What a mint naming an issued kind mints with: the shapes the admitted auth images declare, whatever
            // the chain names (1.5.5 minted the AWS credential whatever the chain).
            issued: crate::preflight::native_issued_shapes(),
        })
    }

    pub fn chain_names(&self) -> Vec<String> {
        self.chain.iter().map(|e| e.name.clone()).collect()
    }

    /// Effective authentication arms in execution order, including built-in keys.
    pub fn effective_chain_names(&self) -> Vec<String> {
        let mut names = self.chain_names();
        if self.keys_in_chain {
            names.push(crate::config::KEYS_MODULE.to_string());
        }
        names
    }

    #[must_use]
    pub fn position_calls(&self, provider: &str) -> Option<std::sync::Arc<dyn AuthCalls>> {
        self.chain
            .iter()
            .find(|e| e.provider == provider)
            .map(|e| std::sync::Arc::clone(&e.calls))
    }

    /// The instances the chain holds for `provider` (all, for `None`), in chain order: the admin
    /// flush refreshes each distinct one once ([`instances::flush_distinct`]).
    pub(crate) fn chain_instances<'a>(
        &'a self,
        provider: Option<&'a str>,
    ) -> impl Iterator<Item = &'a std::sync::Arc<dyn AuthCalls>> + 'a {
        self.chain
            .iter()
            .filter(move |e| provider.is_none_or(|m| e.provider == m))
            .map(|e| &e.calls)
    }
}

/// The admin plane's verify request for one admin call: the head as presented, no credential.
pub(crate) fn admin_head(
    method: &str,
    target: &str,
    headers: &HeaderMap,
    now: u64,
) -> busbar_contract::auth_calls::VerifyRequest {
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query.to_string())),
        None => (target, None),
    };
    let authority = headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    busbar_contract::auth_calls::VerifyRequest {
        point: busbar_contract::route::AuthPoint::Head,
        lines: (headers.iter())
            .map(|(n, v)| {
                let value = busbar_contract::redacted::Secret::new(v.as_bytes().to_vec());
                (n.as_str().to_string(), value)
            })
            .collect(),
        method: method.to_string(),
        authority: authority.to_string(),
        path: path.to_string(),
        query,
        timestamp: now,
        conn: 0,
        unit: 0,
        credential: None,
        peer: None,
        body: None,
    }
}

/// [`admin_head`] carrying the presented admin `candidate` credential.
pub(crate) fn admin_head_with(
    method: &str,
    target: &str,
    headers: &HeaderMap,
    now: u64,
    candidate: Option<&str>,
) -> busbar_contract::auth_calls::VerifyRequest {
    let mut head = admin_head(method, target, headers, now);
    head.credential =
        candidate.map(|c| busbar_contract::redacted::Secret::new(c.as_bytes().to_vec()));
    head
}

/// The admin verbs `principal` holds by name under `module`'s role bindings, capped by `cap`.
pub(crate) fn admin_verbs_named(
    bindings: &crate::config::RoleBindings,
    module: &str,
    principal: &Principal,
    cap: Option<busbar_contract::authz::Scope>,
    rung_of: &impl Fn(&str) -> Option<busbar_contract::authz::Scope>,
) -> std::collections::BTreeSet<String> {
    let Some(table) = bindings.get(module) else {
        return std::collections::BTreeSet::new();
    };
    (principal.roles.iter())
        .filter_map(|role| table.get(role))
        .filter_map(|b| match b.verb_grant() {
            Some(Ok(crate::config::VerbGrant::Named(names))) => Some(names),
            _ => None,
        })
        .flatten()
        .filter(|verb| {
            rung_of(verb.as_str()).is_some_and(|rung| cap.is_none_or(|c| c.allows(rung)))
        })
        .collect()
}

// --- The admin chain's built-in `keys` position and the scope a key or module earns: the admin
// plane's verdict (the node's configuration plane, not the data path). ---

/// The principal an admin key is: `key:<id>` (ADMIN-API r5 section 2.1).
pub(crate) fn admin_key_principal(key: &crate::governance::VirtualKey) -> Principal {
    Principal {
        id: format!("key:{}", key.id),
        name: Some(key.name.clone()),
        roles: Vec::new(),
        ttl_secs: None,
    }
}

/// The admin chain's `keys` position: a busbar-signed key credential carried as the bearer,
/// verified as the data plane's `keys` verifier does, and admitted only when the
/// key holds an `admin` grant. A key without one is a data-plane key and is refused here
/// (`credential_invalid`), exactly as an admin key is refused by the data plane's Approve step.
pub(crate) fn admin_keys_arm(app: &crate::state::App, headers: &HeaderMap, now: u64) -> KeysAdmin {
    let Some(token) = carried_named([AUTHORIZATION.as_str()], headers)
        .filter(|t| t.starts_with(crate::governance::signing::TOKEN_PREFIX))
    else {
        return KeysAdmin::Absent;
    };
    let Some(gov) = app.governance.as_deref() else {
        return KeysAdmin::Refused("credential_invalid");
    };
    match gov.verify_token_authority(token, now, None) {
        Some(authority) if authority.original_key().admin.is_some() => {
            let key = std::sync::Arc::clone(authority.original_key());
            KeysAdmin::Identified(Box::new((
                ChainVerdict::Identified {
                    module: busbar_contract::kept::Text::fixed(crate::config::KEYS_MODULE),
                    principal: admin_key_principal(&key),
                    resolved: Some(key),
                    signed_authority: None,
                },
                crate::auth::native_keys::CoreKey::admin(authority),
            )))
        }
        Some(_) => KeysAdmin::Refused("credential_invalid"),
        None => KeysAdmin::Refused(gov.token_refusal(token, now, None)),
    }
}

pub(crate) fn module_scope_cap(
    caps: &std::collections::HashMap<String, String>,
    operator: &Operator,
    module: &str,
) -> Option<busbar_contract::authz::Scope> {
    use busbar_contract::authz::Scope;
    if operator.is(module) {
        return None;
    }
    Some(
        caps.get(module)
            .map(String::as_str)
            .and_then(Scope::parse)
            .unwrap_or(Scope::ReadOnly),
    )
}

/// The door a key holding an `admin` grant opens (ADMIN-API r5 section 2.1). The scope is the
/// ceiling: with no verbs named the key holds every verb within it (the rung alone); with verbs
/// named it holds exactly those, each only when the closed table declares it and its rung is
/// within the ceiling. A scope the grant spells otherwise is read as `read-only`.
pub(crate) fn admin_door_of_key(
    principal: Principal,
    key: &crate::governance::VirtualKey,
    rung_of: &impl Fn(&str) -> Option<busbar_contract::authz::Scope>,
) -> AdminDoor {
    use busbar_contract::authz::{Grants, Scope};
    let Some(grant) = key.admin.as_ref() else {
        return AdminDoor::Denied;
    };
    let ceiling = Scope::parse(&grant.scope).unwrap_or(Scope::ReadOnly);
    if grant.verbs.is_empty() {
        return AdminDoor::Identified(principal, Grants::of(ceiling));
    }
    let named: std::collections::BTreeSet<String> = (grant.verbs.iter())
        .filter(|verb| rung_of(verb.as_str()).is_some_and(|rung| ceiling.allows(rung)))
        .cloned()
        .collect();
    let reach = (named.iter())
        .filter_map(|verb| rung_of(verb.as_str()))
        .fold(Grants::default(), Grants::with);
    AdminDoor::Listed(
        principal,
        reach,
        VerbAllowList {
            rungs: Grants::default(),
            named,
        },
    )
}

impl crate::auth::native_policy::BindingsPolicy {
    /// Build from the unpublished, complete candidate's data policy. `provider` is its configured
    /// identity-provider name, never the plugin's canonical image name or an asserted claim.
    /// `epoch` is the publication owner's admitted generation, not a parallel policy counter.
    /// Off the request path: a chain build calls it once per provider (`operator`, below, from
    /// the candidate's operator chain).
    #[must_use]
    pub fn data(app: &crate::state::App, instance: u64, provider: &str, epoch: u64) -> Self {
        Self {
            instance,
            provider: busbar_contract::kept::Text::from(std::sync::Arc::<str>::from(provider)),
            epoch,
            current_epoch: std::sync::Arc::clone(&app.config_generation),
            bindings: app.role_bindings.clone(),
            surface: crate::auth::native_policy::Surface::Data,
        }
    }

    /// Operator authority and the provider ceiling are the generation's existing admitted values.
    /// The request's actual method/path determines the required rung and named verb on every call.
    /// Off the request path: built once per configured operator position when the candidate's
    /// operator chain is built.
    #[must_use]
    pub fn operator(app: &crate::state::App, instance: u64, provider: &str, epoch: u64) -> Self {
        let mut policy = Self::data(app, instance, provider, epoch);
        policy.surface = crate::auth::native_policy::Surface::Operator {
            chain: std::sync::Arc::clone(&app.admin_modules),
            principal: crate::config::operator_principal_id().into(),
            cap: module_scope_cap(&app.auth_scope_caps, &app.admin_modules.operator, provider),
        };
        policy
    }
}

/// The admin door a chain verdict opens: an admin key's own grant, or the identified principal's
/// role bindings under its provider, capped by `cap`, with the verbs it holds by name. Off the
/// data path: the admin plane (the node's configuration plane) resolves it once per admin
/// admission.
pub(crate) fn admin_door_from_bindings(
    bindings: &crate::config::RoleBindings,
    operator: &Operator,
    operator_principal: &str,
    verdict: ChainVerdict,
    cap: Option<busbar_contract::authz::Scope>,
    rung_of: impl Fn(&str) -> Option<busbar_contract::authz::Scope>,
) -> AdminDoor {
    match verdict {
        // No anonymous admin posture (the admin-API 1.6 single-surface design §8.1): a verdict that identifies no
        // one opens no admin door.
        ChainVerdict::Open | ChainVerdict::Denied => AdminDoor::Denied,
        ChainVerdict::Identified {
            module,
            principal,
            resolved: Some(key),
            ..
        } if module == crate::config::KEYS_MODULE && key.admin.is_some() => {
            admin_door_of_key(principal, &key, &rung_of)
        }
        ChainVerdict::Identified {
            module, principal, ..
        } => {
            let grants = crate::auth::admin_scope_from_bindings(
                bindings,
                operator,
                operator_principal,
                Some(&module),
                Some(&principal),
            );
            let rungs = crate::auth::cap_admin_scope(grants, cap);
            let named = admin_verbs_named(bindings, &module, &principal, cap, &rung_of);
            if named.is_empty() {
                return AdminDoor::Identified(principal, rungs);
            }

            let reach = (named.iter())
                .filter_map(|verb| rung_of(verb.as_str()))
                .fold(rungs, busbar_contract::authz::Grants::with);
            AdminDoor::Listed(principal, reach, VerbAllowList { rungs, named })
        }
    }
}

/// The verdict an admitted native admin identity stands for, and the scope cap of its position:
/// an admin key is its key (its `admin` grant is its door, uncapped by any module); any other
/// identity is its provider's principal under that provider's cap. Off the data path: the admin
/// plane reads it once per admitted admin request (`auth::native_admin`, its door and `/whoami`).
pub(crate) fn admitted_verdict(
    app: &crate::state::App,
    prepared: &crate::auth::native_admin::PreparedIdentity,
) -> (ChainVerdict, Option<busbar_contract::authz::Scope>) {
    if let Some(core) = prepared.core_key() {
        let key = std::sync::Arc::clone(core.key());
        return (
            ChainVerdict::Identified {
                module: busbar_contract::kept::Text::fixed(crate::config::KEYS_MODULE),
                principal: admin_key_principal(&key),
                resolved: Some(key),
                signed_authority: None,
            },
            None,
        );
    }
    let identity = prepared.identity();
    let principal = Principal {
        id: identity.subject().to_owned(),
        name: None,
        roles: identity.groups().map(str::to_owned).collect(),
        ttl_secs: identity.cache_s().map(u64::from),
    };
    let cap = module_scope_cap(
        &app.auth_scope_caps,
        &app.admin_modules.operator,
        prepared.provider(),
    );
    (
        ChainVerdict::Identified {
            module: prepared.provider_text(),
            principal,
            resolved: None,
            signed_authority: None,
        },
        cap,
    )
}
