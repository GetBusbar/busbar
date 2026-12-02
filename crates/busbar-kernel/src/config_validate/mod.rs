// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::config::operator_provider;
use busbar_kernel_identity::operator;

use crate::config::RootCfg;
use crate::diagnostics::{
    coded, diag_warn, CONFIG_AUTH_CHAIN_FULL_SCOPE, CONFIG_HOOK_FAILS_OPEN_DEFAULT_DEADLINE,
    CONFIG_OPEN_ADMIN_MINT, CONFIG_OPERATOR_INERT, CONFIG_PASSTHROUGH_UNUSED_APIKEY,
    CONFIG_RATE_CARD_ALL_ZERO, CONFIG_RATE_CARD_MISSING,
};
use crate::plane_driver::registry::plane_decl_for;
use busbar_contract::export_calls::codes::CheckPhase;
use busbar_kernel_ledger::cost::{
    flat_rate_card_present, split_plane_lane, PER_REQUEST, PER_SESSION,
};

const MAX_AFFINITY_HEADER_NAME_LEN: usize = 64;

const MAX_SEMAPHORE_PERMITS: usize = tokio::sync::Semaphore::MAX_PERMITS;

const MAX_DURATION_SECS: u64 = 30 * 365 * 86_400;

pub(crate) const MAX_DURATION_MS: u64 = MAX_DURATION_SECS * 1_000;

pub use busbar_contract::net::{extract_normalized_host, host_is_private_or_loopback, scheme_is};
pub use busbar_kernel_egress::trust::net::ssrf_blocked_host;

#[cfg(test)]
use busbar_contract::net::expand_alternate_ipv4;

pub fn validate(cfg: &RootCfg) -> Result<(), Vec<String>> {
    validate_with_unset(cfg, &[])
}

tokio::task_local! {
    static BOOT_ADVISED: ();
}

/// Admission inside `f` keeps its verdict but stays silent: the boot narration covered it.
pub async fn after_boot_advice<F: std::future::Future>(f: F) -> F::Output {
    BOOT_ADVISED.scope((), f).await
}

pub(crate) fn boot_advised() -> bool {
    BOOT_ADVISED.try_with(|()| ()).is_ok()
}

#[cold]
#[inline(never)]
pub fn validate_with_unset(cfg: &RootCfg, unset_env_vars: &[String]) -> Result<(), Vec<String>> {
    validate_with_plugins(cfg, unset_env_vars, false)
}

/// #358: the one-line remedy for a configuration with no `auth:` block, given by the boot refusal
/// and by the 1.5.5 upgrade's action item alike. `auth: { chain: [anonymous] }` with a scoped
/// `role_bindings.anonymous` is the one explicit way to serve callers that present no credential
/// (an empty chain is refused at boot on every plane); nothing writes it for the operator (owner
/// ruling L1: refuse, give remedy, no auto-write).
pub const OPEN_RELAY_REMEDY: &str = "add `auth: { chain: [anonymous] }` explicitly to serve \
     callers that present no credential, naming under `auth.role_bindings.anonymous` what such a \
     caller may reach (each role an `allowed_<root term>` grant; `[]` for none), or configure a chain \
     (`auth: { chain: [keys] }` with virtual keys minted through the admin API)";

/// #358 (PRD-5: refuse rather than default open): a configuration with no `auth:` block would serve
/// every caller unauthenticated and spend the configured provider credentials. It is refused with
/// [`OPEN_RELAY_REMEDY`]; the open posture boots only when the operator writes it.
#[must_use]
fn open_relay_by_omission(listen: &str) -> String {
    let code = crate::diagnostics::OPEN_RELAY_NO_AUTH.banner();
    format!(
        "no `auth:` block ({code}): busbar refuses to boot as an open relay that anyone who can \
         reach {listen} may use to spend the configured provider credentials; {OPEN_RELAY_REMEDY}"
    )
}

/// BUSBAR-3136: a retired 1.5.5 cloud-metadata carve-out key (`security.allow_metadata_hosts`,
/// `security.allow_all_metadata: true`, a provider's `allow_metadata_hosts`) is refused: cloud
/// metadata is refused for every outbound connection and no configuration admits it.
#[must_use]
fn metadata_carve_out_retired(key: &str) -> String {
    let code = crate::diagnostics::CONFIG_METADATA_CARVE_OUT_RETIRED.banner();
    format!(
        "{key} is retired ({code}): cloud metadata is refused for every outbound connection and no \
         configuration admits it; remove the key. security.blocked_metadata_hosts still \
         extends the denylist"
    )
}

/// Validate the metadata policy used before Store recovery or plugin fetching. Listener,
/// authentication and application definitions are validated after overlay recovery.
pub fn validate_bootstrap_security(cfg: &RootCfg) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    reject_cidr_metadata_entries(
        "security.blocked_metadata_hosts",
        &cfg.blocked_metadata_hosts,
        &mut errors,
    );
    if !cfg.allow_metadata_hosts.is_empty() {
        errors.push(metadata_carve_out_retired("security.allow_metadata_hosts"));
    }
    if cfg.allow_all_metadata {
        errors.push(metadata_carve_out_retired("security.allow_all_metadata"));
    }

    reject_unmappable_metadata_entries(
        "security.blocked_metadata_hosts",
        &cfg.blocked_metadata_hosts,
        &mut errors,
    );

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// The advisories one semantic pass raised, in the order it raised them. The pass never logs them
/// itself; whoever consumes the pass's result logs them, once, so a configuration judged once warns
/// once, even when it was judged before logging was up.
#[derive(Default)]
pub(crate) struct Advisories(Vec<Box<dyn FnOnce() + Send + Sync>>, Vec<String>);

impl Advisories {
    pub(crate) fn raise(&mut self, advisory: impl FnOnce() + Send + Sync + 'static) {
        self.0.push(Box::new(advisory));
    }

    /// A warning line `--validate` also prints: raised as a WARN log line like any advisory, and
    /// kept as text, because validation runs before any log subscriber exists ([`Self::said`]).
    pub(crate) fn warn_line(&mut self, line: String) {
        self.1.push(line.clone());
        self.raise(move || tracing::warn!("{line}"));
    }

    /// An informational line `--validate` also prints (raised as an INFO log line), e.g. the carrier assembly
    /// fixed for a Caller-source member (CALLER-KEY).
    pub(crate) fn info_line(&mut self, line: String) {
        self.1.push(line.clone());
        self.raise(move || tracing::info!("{line}"));
    }

    /// The [`Self::warn_line`] lines, in the order they were raised.
    pub(crate) fn said(&self) -> &[String] {
        &self.1
    }

    pub(crate) fn log(self) {
        for advisory in self.0 {
            advisory();
        }
    }
}

/// Shared by semantic validation and a catalog refusal, which cannot produce a serving config.
/// `set` is the declaring plane's word for one member set, `name` the set's. The set's name is
/// keyed by that same word (`<word>=<name>`, spaces as `_`), so the line names the set as the
/// operator's plane does; a field name would have to be one fixed word of core's.
pub(crate) fn advise_heterogeneous<'a>(
    set: &'static str,
    name: &str,
    protocols: impl Iterator<Item = &'a str>,
    advisories: &mut Advisories,
) {
    let protocols: std::collections::BTreeSet<&str> = protocols.collect();
    if protocols.len() > 1 {
        let name = name.to_owned();
        let label = set.replace(' ', "_");
        let protocols = protocols.into_iter().collect::<Vec<_>>().join("+");
        advisories.raise(move || {
            diag_warn!(
                crate::diagnostics::CONFIG_MEMBER_SET_HETEROGENEOUS,
                protocols = %protocols,
                "heterogeneous {set}: cross-protocol failover translates via the IR and may not preserve all provider features {label}={name}"
            )
        });
    }
}

/// The passing result of the one semantic pass over an effective configuration. Only the pass
/// makes it; construction consumes it (`check_with`) instead of judging that configuration again.
#[must_use = "construction consumes the one judgement and logs its advisories"]
pub struct Judged(Advisories);

impl Judged {
    fn log(self) {
        self.0.log();
    }
}

/// Judge the effective configuration a boot will serve, once, exactly as construction judges it
/// (no unset environment variables, the deployment's plugin switch). A refusal logs its advisories
/// with it; a pass keeps them in the result until construction consumes it.
#[cold]
#[inline(never)]
pub fn judge_effective(
    cfg: &RootCfg,
    plugins: &crate::config::PluginsCfg,
) -> Result<Judged, Vec<String>> {
    let mut advisories = Advisories::default();
    match judge_with_plugins(cfg, &[], plugins.enabled, &mut advisories) {
        Ok(()) => Ok(Judged(advisories)),
        Err(errors) => {
            advisories.log();
            Err(errors)
        }
    }
}

/// Test support only: with `BUSBAR_TEST_SEMANTIC_PASS_PROBE` set, each semantic pass over a
/// configuration writes one line to stderr. Stderr is open before logging is, so a test can count
/// every pass a boot makes, including one made before the log subscriber is installed.
#[cfg(feature = "test-support")]
pub const SEMANTIC_PASS_PROBE: &str = "[test-support] semantic configuration pass";

#[cfg(feature = "test-support")]
fn probe_semantic_pass() {
    if std::env::var_os("BUSBAR_TEST_SEMANTIC_PASS_PROBE").is_some() {
        eprintln!("{SEMANTIC_PASS_PROBE}");
    }
}

pub(super) fn validate_with_plugins(
    cfg: &RootCfg,
    unset_env_vars: &[String],
    plugins_enabled: bool,
) -> Result<(), Vec<String>> {
    let mut advisories = Advisories::default();
    let judged = judge_with_plugins(cfg, unset_env_vars, plugins_enabled, &mut advisories);
    advisories.log();
    judged
}

fn judge_with_plugins(
    cfg: &RootCfg,
    unset_env_vars: &[String],
    plugins_enabled: bool,
    advisories: &mut Advisories,
) -> Result<(), Vec<String>> {
    #[cfg(feature = "test-support")]
    probe_semantic_pass();
    let mut errors = Vec::new();

    if let Err(security_errors) = validate_bootstrap_security(cfg) {
        errors.extend(security_errors);
    }
    // #359 SEC-L1 (owner ruling L1 "Refuse, give remedy"; owner UD-22): a root listener with neither TLS nor
    // its explicit acceptance refuses with the one-line remedy unless it is bound only to loopback.
    errors.extend(crate::config::listener_acceptance::refusals(cfg));
    if cfg.auth.is_none() {
        errors.push(open_relay_by_omission(&cfg.listen));
    }

    errors.extend(instance_ids::instance_id_collisions(cfg));
    errors.extend(media_hooks::media_routes_with_hooks(cfg));

    for provider_name in cfg.providers.keys() {
        if reserved_legacy_admin_name(provider_name) {
            errors.push(coded::config_name_reserved_route(format!(
                "provider name '{}' is reserved: 'admin' is a built-in management prefix (the auth middleware routes /admin and /admin/* to the operator admin surface), so a provider reachable via the adhoc /admin/<{}> route is unreachable to clients; rename it",
                provider_name, fallback_words().member
            )).into());
        }
        if reserved_admin_name(provider_name) {
            errors.push(coded::config_name_reserved_route(format!(
                "provider name '{}' is reserved: '{}' is the native-API root (the auth middleware routes /{} and /{}/* to the operator admin surface), so a provider reachable via the adhoc /{}/<{}> route is unreachable to clients; rename it",
                provider_name, admin_root_segment(), admin_root_segment(), admin_root_segment(), admin_root_segment(), fallback_words().member
            )).into());
        }
    }

    validate_providers_with(&[], cfg, unset_env_vars, &mut errors);

    for (hook_name, hook) in &cfg.hooks {
        if let Err(refusal) = validate_hook_timeout(hook_name, hook.timeout_ms) {
            errors.push(coded::config_hook_invalid(refusal).into());
        }
        if let Err(refusal) = validate_output_gate(hook_name, hook) {
            errors.push(coded::config_hook_invalid(refusal).into());
        }
        if hook.fails_open_by_default() {
            let hook_name = hook_name.clone();
            advisories.raise(move || {
                diag_warn!(
                    CONFIG_HOOK_FAILS_OPEN_DEFAULT_DEADLINE,
                    "gate hook '{hook_name}' names no on_error and keeps the default {}ms deadline: \
                     a failure or a missed deadline lets the request through unchecked. Set \
                     `on_error: reject` and a `timeout_ms` the hook can meet on a gate that must \
                     not be skipped, or write `on_error: nothing` where passing is intended.",
                    crate::config::DEFAULT_POLICY_TIMEOUT_MS
                )
            });
        }
        if hook.plugin.trim().is_empty() {
            errors.push(
                coded::config_hook_invalid(format!(
                    "hook '{hook_name}' names no plugin: set `module:` to a `kind: hook` plugin's \
                 signed-manifest name or alias"
                ))
                .into(),
            );
        }

        if hook.prompt == crate::config::PromptAccess::Rw
            && hook.kind == crate::config::HookKind::Tap
        {
            errors.push(
                coded::config_hook_invalid(format!(
                "hook '{hook_name}' is a tap with `prompt: rw`, but only a gate can rewrite (a tap \
                 never replies). Use `kind: gate`, or lower to `prompt: ro`."
            ))
                .into(),
            );
        }

        if hook.default && hook.kind == crate::config::HookKind::Tap {
            errors.push(
                coded::config_hook_invalid(format!(
                "hook '{hook_name}' is a tap with `default: true`, but a tap cannot be a {}'s base \
                 ordering (it never replies). Only a gate can be the default.",
                fallback_words().set
            ))
                .into(),
            );
        }
    }

    for hook_name in cfg.hooks.keys() {
        if crate::config::is_reserved_hook_name(hook_name) {
            errors.push(coded::config_hook_invalid(format!(
                "hook '{hook_name}' uses a reserved name (a built-in ordering strategy, auth module, \
                 or on_error terminal); rename the hook — a hook can never shadow a reserved word"
            )).into());
        }
    }

    {
        let mut defaults: Vec<&str> = cfg
            .hooks
            .iter()
            .filter(|(_, h)| h.default)
            .map(|(name, _)| name.as_str())
            .collect();
        if defaults.len() > 1 {
            defaults.sort();
            errors.push(
                coded::config_hook_invalid(format!(
                "more than one hook sets `default: true` ({}); at most one hook may be the default \
                 base ordering",
                defaults.join(", ")
            ))
                .into(),
            );
        }
    }

    for (hook_name, hook) in &cfg.hooks {
        let mut visited: Vec<&str> = vec![hook_name.as_str()];
        let mut current: &str = hook.on_error();
        loop {
            if crate::config::on_error_terminal(current).is_some() {
                break;
            }

            if crate::config::is_strategy_name(current) {
                if !crate::preflight::builtin_ordering_known(current) {
                    errors.push(coded::config_hook_invalid(format!(
                        "hook '{hook_name}' on_error names the built-in ordering strategy \
                         '{current}' but this binary was built WITHOUT the built-in ordering hooks. \
                         Rebuild with the default composition or use nothing|weighted|reject|first."
                    )).into());
                }
                break;
            }
            if visited.contains(&current) {
                errors.push(
                    coded::config_hook_invalid(format!(
                    "hook on_error chain does not terminate: {} -> {current} is a cycle; every \
                     chain must bottom out on nothing|weighted|reject|first or a {noun}",
                    visited.join(" -> "),
                    noun = crate::hooks::strategy::FROZEN_STRATEGY_NOUN,
                ))
                    .into(),
                );
                break;
            }
            let Some(next) = cfg.hooks.get(current) else {
                errors.push(
                    coded::config_hook_invalid(format!(
                        "hook '{hook_name}' on_error names unknown fallback '{current}'; use a \
                     reserved terminal (nothing|weighted|reject|first), a {noun}, or another \
                     gate in the `hooks:` registry",
                        noun = crate::hooks::strategy::FROZEN_STRATEGY_NOUN
                    ))
                    .into(),
                );
                break;
            };
            if next.kind != crate::config::HookKind::Gate {
                errors.push(
                    coded::config_hook_invalid(format!(
                    "hook '{hook_name}' on_error fallback '{current}' is a tap; a fallback must \
                     be a gate (fire-and-wait) — a tap cannot decide"
                ))
                    .into(),
                );
                break;
            }
            visited.push(current);
            current = next.on_error();
        }
    }

    if let Some(auth) = cfg.auth.as_ref() {
        let chain_modules: std::collections::HashSet<&str> = auth
            .chain
            .iter()
            .chain(auth.admin_auth.iter())
            .flat_map(|e| [e.module.as_str(), e.name.as_str()])
            .chain(auth.methods.keys().map(String::as_str))
            .collect();

        if cfg.public_url.is_none() && auth.methods.values().any(|m| m.browser_login.is_some()) {
            errors.push(coded::config_auth_policy_invalid("auth.methods has a `browser_login` method but top-level `public_url:` is unset; a \
                 hosted login button needs busbar's public base to build the authorize/redirect \
                 URLs — set `public_url: https://<busbar-host>`"
                    ).into());
        }

        if let Some(ttl) = auth.key_ttl.as_deref() {
            if let Err(e) = crate::config::parse::parse_duration_secs(ttl) {
                errors.push(
                    coded::config_auth_policy_invalid(format!(
                        "auth.key_ttl '{ttl}' is not a valid duration: {e}"
                    ))
                    .into(),
                );
            }
        }

        let policy = &auth.policy;
        let parse_policy_ttl = |label: &str, ttl: &str, errors: &mut Vec<String>| -> Option<u64> {
            match crate::config::parse::parse_duration_secs(ttl) {
                Ok(secs) => Some(secs),
                Err(e) => {
                    errors.push(
                        coded::config_auth_policy_invalid(format!(
                            "{label} '{ttl}' is not a valid duration: {e}"
                        ))
                        .into(),
                    );
                    None
                }
            }
        };
        let max_secs = policy
            .max_ttl
            .as_deref()
            .and_then(|t| parse_policy_ttl("auth.policy.max_ttl", t, &mut errors));
        for (role, ceiling) in &policy.mint_ceilings {
            for field in ceiling.plane_grants.keys() {
                // BYOK K3: the ceiling's caller-credential grant is core's word, no plane's.
                if field != crate::config::auth::ALLOW_CALLER_CREDENTIAL
                    && !plane_grant_declared(field)
                {
                    errors.push(
                        coded::config_auth_policy_invalid(format!(
                            "auth.policy.mint_ceilings.{role}.{field} names no loaded plane's \
                             grant: a plane grant is `allowed_<root term>`, the root term exactly \
                             as the plane declares it; remove it, or install the plane it names"
                        ))
                        .into(),
                    );
                }
            }
            for (field, list) in &ceiling.plane_grants {
                if let Some(refusal) =
                    grant_list_refusal(&format!("auth.policy.mint_ceilings.{role}.{field}"), list)
                {
                    errors.push(coded::config_auth_policy_invalid(refusal).into());
                }
            }
            if let (Some(block), Some(modes)) = (&policy.binding_modes, &ceiling.binding_modes) {
                for mode in modes.iter().filter(|m| !block.contains(m)) {
                    errors.push(
                        coded::config_auth_policy_invalid(format!(
                            "auth.policy.mint_ceilings.{role}.binding_modes names '{}', which \
                         auth.policy.binding_modes does not allow; a per-role ceiling cannot \
                         widen the deployment-wide binding modes",
                            mode.as_str()
                        ))
                        .into(),
                    );
                }
            }
            if let Some(ttl) = ceiling.max_ttl.as_deref() {
                if let Some(c) = parse_policy_ttl(
                    &format!("auth.policy.mint_ceilings.{role}.max_ttl"),
                    ttl,
                    &mut errors,
                ) {
                    if let Some(m) = max_secs {
                        if c > m {
                            errors.push(
                                coded::config_auth_policy_invalid(format!(
                                "auth.policy.mint_ceilings.{role}.max_ttl ('{ttl}', {c}s) exceeds \
                                 auth.policy.max_ttl ({m}s); a per-role ceiling cannot exceed the \
                                 deployment-wide mint ceiling"
                            ))
                                .into(),
                            );
                        }
                    }
                }
            }
        }
        validate_delegated_mint(cfg, policy, &mut errors);
        let issued = crate::auth::native_chain::ISSUED;
        for (module, roles) in &auth.role_bindings {
            // The scopes of a credential core's issuer issued, bound under its reserved name. Only
            // the data chain's built-in member `keys` admits such a credential, and never on the
            // admin API.
            if module == issued {
                if !auth
                    .chain
                    .iter()
                    .any(|e| e.module == crate::config::KEYS_MODULE)
                {
                    errors.push(
                        coded::config_role_binding_invalid(format!(
                            "role_bindings.{issued} binds the scopes of credentials core's issuer \
                             issues, which only the built-in member `keys` admits, and auth.chain \
                             does not name `keys`: the binding would grant nothing. Add `keys` \
                             to auth.chain, or remove role_bindings.{issued}"
                        ))
                        .into(),
                    );
                }
                for (role, binding) in roles {
                    if binding.admin_scope.is_some() || binding.verbs.is_some() {
                        errors.push(
                            coded::config_role_binding_invalid(format!(
                                "role_bindings.{issued}.{role} grants admin access; a credential \
                                 core's issuer issues never reaches the admin API: remove \
                                 `admin_scope` and `verbs`"
                            ))
                            .into(),
                        );
                    }
                }
            } else if !chain_modules.contains(module.as_str()) {
                errors.push(
                    coded::config_role_binding_invalid(format!(
                    "role_bindings names module '{module}', which appears in neither auth.chain \
                     nor auth.admin_auth; a binding under an inactive module grants nothing. \
                     Add the module to the chain, e.g.:\n\n    auth:\n      chain:\n        - \
                     {module}: {{ settings: {{}} }}\n"
                ))
                    .into(),
                );
            }
            for (role, binding) in roles {
                // INB-009: a caller with no credential reaches only what its binding names. A
                // binding that names no scope grants every member set and plane, and an admin grant
                // would open the admin surface: both are refused for `anonymous`.
                if module == crate::auth::native_chain::ANONYMOUS {
                    if binding.scope_grant().is_none() {
                        errors.push(
                            coded::config_role_binding_invalid(format!(
                                "role_bindings.{module}.{role} names no scope, which would grant \
                                 a caller with no credential everything every plane serves; name \
                                 what it may reach (`allowed_<root term>: [...]` for a plane an \
                                 installed plane declares; `[]` for none)"
                            ))
                            .into(),
                        );
                    }
                    if binding.admin_scope.is_some() || binding.verbs.is_some() {
                        errors.push(
                            coded::config_role_binding_invalid(format!(
                                "role_bindings.{module}.{role} grants admin access; a caller \
                                 with no credential never reaches the admin API: remove \
                                 `admin_scope` and `verbs`"
                            ))
                            .into(),
                        );
                    }
                }
                if reserved_operator_principal_id(role) {
                    errors.push(
                        coded::config_role_binding_invalid(format!(
                        "role_bindings.{module} binds role '{role}', which shadows the reserved \
                         operator principal id; choose another role name"
                    ))
                        .into(),
                    );
                }
                if let Some(scope) = binding.admin_scope.as_deref() {
                    if busbar_contract::authz::Scope::parse(scope).is_none() {
                        errors.push(
                            coded::config_role_binding_invalid(format!(
                                "role_bindings.{module}.{role} has unknown admin_scope '{scope}': \
                             expected read-only or full"
                            ))
                            .into(),
                        );
                    }
                }

                match binding.verb_grant() {
                    None | Some(Ok(crate::config::VerbGrant::All)) => {}
                    Some(Err(shape)) => errors.push(
                        coded::config_role_binding_invalid(format!(
                        "role_bindings.{module}.{role}.verbs must be \"{all}\" or a list of admin \
                         verb names, not {shape}",
                        all = crate::config::ALL_ADMIN_VERBS
                    ))
                        .into(),
                    ),
                    Some(Ok(crate::config::VerbGrant::Named(names))) => {
                        for name in names {
                            if crate::admin::seam::admin_verb_rung(&name).is_none() {
                                errors.push(
                                    coded::config_role_binding_invalid(format!(
                                    "role_bindings.{module}.{role}.verbs names unknown admin verb \
                                     '{name}': expected \"{all}\" or operation names from the \
                                     admin verb table (e.g. get_keys, post_keys)",
                                    all = crate::config::ALL_ADMIN_VERBS
                                ))
                                    .into(),
                                );
                            }
                        }
                    }
                }

                for field in binding.plane_grants.keys() {
                    if !plane_grant_declared(field) {
                        errors.push(
                            coded::config_role_binding_invalid(format!(
                                "role_bindings.{module}.{role}.{field} names no loaded plane's grant: \
                             a plane grant is `allowed_<root term>`, the root term exactly as \
                             the plane declares it; remove it, or install the plane it names"
                            ))
                            .into(),
                        );
                    }
                }
                for (field, list) in &binding.plane_grants {
                    if let Some(refusal) =
                        grant_list_refusal(&format!("role_bindings.{module}.{role}.{field}"), list)
                    {
                        errors.push(coded::config_role_binding_invalid(refusal).into());
                    }
                }
                // CALLER-KEY P10: the caller-credential grant is a grant list like any other: `["*"]` alone, or names.
                if let Some(refusal) = grant_list_refusal(
                    &format!("role_bindings.{module}.{role}.allow_caller_credential"),
                    &binding.caller_credential_sets,
                ) {
                    errors.push(coded::config_role_binding_invalid(refusal).into());
                }
                if let Some(group) = binding.group.as_deref() {
                    if !cfg.groups.contains_key(group) {
                        errors.push(
                            coded::config_role_binding_invalid(format!(
                            "role_bindings.{module}.{role} names group '{group}', which does not \
                             exist.\nPaste this under groups and set its limits:\n\n    \
                             {group}:\n      limits:\n        - {{ requests: 0, per: minute }}\n"
                        ))
                            .into(),
                        );
                    }
                }
            }
        }

        for entry in auth.chain.iter().chain(auth.admin_auth.iter()) {
            if let Some(scope) = entry.max_admin_scope.as_deref() {
                match crate::config::parse::parse_ceiling(
                    &format!("auth chain entry '{}'", entry.module),
                    scope,
                ) {
                    Err(e) => errors.push(coded::config_auth_policy_invalid(e).into()),
                    Ok(busbar_contract::authz::Scope::Full) => {
                        let module = entry.module.to_string();
                        advisories.raise(move || {
                            diag_warn!(
                                CONFIG_AUTH_CHAIN_FULL_SCOPE,
                                module = %module,
                                "auth chain entry grants max_admin_scope: full - principals \
                                 identified by this module can hold FULL admin authority (the \
                                 default ceiling is read-only); make sure this chain is trusted \
                                 end to end"
                            )
                        });
                    }
                    Ok(_) => {}
                }
            }

            if entry.token.is_some()
                && !operator_provider().is_empty()
                && !crate::config::names_operator(&entry.module)
            {
                errors.push(
                    coded::config_auth_chain_invalid(operator::misplaced_token(
                        operator_provider(),
                        &entry.module,
                    ))
                    .into(),
                );
            }
        }
    }

    for name in &cfg.global_hooks {
        if !cfg.hooks.contains_key(name) {
            errors.push(
                coded::config_hook_invalid(format!(
                "global_hooks references unknown hook '{name}'; define it under top-level `hooks:`"
            ))
                .into(),
            );
        }
    }

    if let Some(auth) = &cfg.auth {
        let verifies_signed_keys = auth
            .chain
            .iter()
            .any(|e| e.module == crate::config::KEYS_MODULE);
        if verifies_signed_keys && auth.signing_key.is_none() {
            errors.push(coded::config_auth_chain_invalid("auth.signing_key is required for signed-token auth (auth.chain names the \
                 built-in `keys` verifier), but none is set - and busbar no longer auto-generates \
                 one. Generate a key with `busbar --generate-signing-key`, then set auth.signing_key \
                 to a secret reference for it (a shorthand an admitted secret module declares, or \
                 `{ module: \u{2026}, settings: \u{2026} }`; a SHARED secret across nodes for a fleet)."
                    ).into());
        }

        validate_verify_only_keys(auth, &mut errors);

        if verifies_signed_keys && !auth.usable_mint_path() && !operator_token_configured(cfg) {
            errors.push(
                coded::config_auth_chain_invalid(operator::no_mint_path(operator_provider()))
                    .into(),
            );
        }
        if verifies_signed_keys && auth.admin_auth.is_empty() {
            advisories.raise(|| {
                diag_warn!(
                    CONFIG_OPEN_ADMIN_MINT,
                    "auth.chain names `keys` and auth.admin_auth is explicitly empty: refused, since \
                     1.6.0 has no open admin posture and a key is minted only with an admin \
                     credential. Delete the auth.admin_auth line to use the default chain, or \
                     list the admin providers you use."
                )
            });
        }

        let any_passthrough = member_sets::any_passthrough(cfg);
        if any_passthrough {
            for (provider_name, provider_cfg) in &cfg.providers {
                let resolved_key = crate::config::secret::resolve_linked_string_at_config(
                    &provider_cfg.api_key,
                    &busbar_contract::config_time::ConfigScope::config_time(),
                )
                .unwrap_or_default();
                if !resolved_key.expose(&crate::seal::lend()).trim().is_empty() {
                    let (provider, api_key) =
                        (provider_name.to_string(), provider_cfg.api_key.describe());
                    advisories.raise(move || {
                        diag_warn!(
                            CONFIG_PASSTHROUGH_UNUSED_APIKEY,
                            provider = %provider,
                            api_key = %api_key,
                            "upstream_credentials: passthrough with a NON-EMPTY configured api_key for \
                             this provider: under passthrough the upstream key is \
                             caller_token.unwrap_or(\"\"), so the configured api_key is NEVER forwarded \
                             (a caller presents their own token, or an unauthenticated caller forwards an \
                             empty credential the provider rejects). The configured key is inert dead \
                             config. If you intended static-key gating, use upstream_credentials: own \
                             (plus an auth chain); otherwise clear the referenced secret (a passthrough \
                             provider that signs each request per-call needs no static key)."
                        )
                    });
                }
            }
        }
    }

    use crate::export::plugin::check;
    let sinks = &mut |e: &mut Vec<String>| check(&cfg.export, CheckPhase::Limits, e);
    validate_limits_with(&cfg.limits, &mut errors, sinks);
    check(&cfg.export, CheckPhase::Instances, &mut errors);

    // Core's group grammar over every plane's groups (ROOT-TERM-CUT): the provider catalogs this
    // configuration resolved hold each plane's own.
    member_sets::judge(cfg, plugins_enabled, &mut errors, advisories);

    judge_pricing(cfg, &mut errors, advisories);

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// An output gate (`phase: [output]`, docs/hooks.md "Output gates") fails closed and only screens:
/// it is a gate, `output` is its only stage, its failure posture is `reject`, it holds no rewrite
/// grant, it states its own deadline, because a missed deadline refuses the response and the
/// 1 ms default would refuse every one, and it holds `prompt: ro`, without which it would screen
/// shapes only and never the output. Judged on the deploy path and on an admin hook write alike;
/// a hook that names no `output` stage is not judged here.
pub fn validate_output_gate(name: &str, hook: &crate::config::HookCfg) -> Result<(), String> {
    if !hook.is_output_gate() {
        // The window holds back a screened stream: on any other hook it would be silently inert.
        return match hook.output_window_bytes {
            Some(_) => Err(format!(
                "hook '{name}' states output_window_bytes, which only an output gate \
                 (`phase: [output]`) holds"
            )),
            None => Ok(()),
        };
    }
    let window = hook.output_window();
    let most = crate::config::DEFAULT_OUTPUT_WINDOW_BYTES;
    if !(1..=most).contains(&window) {
        return Err(format!(
            "hook '{name}' is an output gate (`phase: [output]`): its output_window_bytes \
             ({window}) must be 1 to {most} (the most one output document carries)"
        ));
    }
    let fault = if hook.kind != crate::config::HookKind::Gate {
        "it must be `kind: gate` (a `response` tap already observes how a request ended)"
    } else if hook
        .phase
        .iter()
        .any(|stage| *stage != crate::config::HookStage::Output)
    {
        "`output` must be its only phase (a gate decides at one stage)"
    } else if hook.on_error() != crate::config::ON_ERROR_REJECT {
        "its on_error must be `reject`: a failed or late output gate refuses the response"
    } else if hook.prompt.can_rewrite() {
        "it cannot hold `prompt: rw` (output is screened, never rewritten)"
    } else if hook.timeout_ms == crate::config::DEFAULT_POLICY_TIMEOUT_MS {
        "it must state its own timeout_ms: a missed deadline refuses the response, and the 1 ms \
         default would refuse every one"
    } else if !hook.prompt.sends_prompt() {
        "it must hold `prompt: ro`: without it the gate is shown shapes only, never the output \
         it screens"
    } else {
        return Ok(());
    };
    Err(format!(
        "hook '{name}' is an output gate (`phase: [output]`): {fault}"
    ))
}

pub fn validate_hook_timeout(name: &str, timeout_ms: u64) -> Result<(), String> {
    if timeout_ms > MAX_DURATION_MS {
        return Err(format!(
            "hook '{name}' timeout_ms ({timeout_ms}) exceeds the maximum of {MAX_DURATION_MS} ms \
             (30 years, the async runtime's own 'never' horizon); a larger duration overflows \
             the clock arithmetic it feeds"
        ));
    }
    Ok(())
}

/// A member set's breaker rule (cooldowns and trip thresholds), each refusal under BUSBAR-3110
/// naming the set `set_name` in its plane's word `set`.
pub fn check_member_set_breaker(
    set: &str,
    set_name: &str,
    breaker: &crate::config::BreakerCfg,
    errors: &mut Vec<String>,
) {
    if breaker.base_cooldown_secs == 0 {
        errors.push(coded::member_set_breaker_invalid(format!(
            "{set} '{set_name}' breaker base_cooldown_secs must be >= 1 (got 0); a zero cooldown re-admits a tripped backend immediately, defeating the breaker's back-off"
        )).into());
    }
    if breaker.max_cooldown_secs == 0 {
        errors.push(coded::member_set_breaker_invalid(format!(
            "{set} '{set_name}' breaker max_cooldown_secs must be >= 1 (got 0); a zero cooldown re-admits a tripped backend immediately, defeating the breaker's back-off"
        )).into());
    }

    if breaker.max_cooldown_secs < breaker.base_cooldown_secs {
        errors.push(
            coded::member_set_breaker_invalid(format!(
                "{set} '{}' breaker max_cooldown_secs ({}) must be >= base_cooldown_secs ({})",
                set_name, breaker.max_cooldown_secs, breaker.base_cooldown_secs
            ))
            .into(),
        );
    }
    if let Some(trip) = &breaker.trip {
        if trip.min_requests == 0 {
            errors.push(
                coded::member_set_breaker_invalid(format!(
                    "{set} '{set_name}' breaker trip.min_requests must be >= 1 (got 0)"
                ))
                .into(),
            );
        }

        if trip.window_secs == 0 {
            errors.push(
                coded::member_set_breaker_invalid(format!(
                    "{set} '{set_name}' breaker trip.window_secs must be >= 1 (got 0)"
                ))
                .into(),
            );
        }
        match trip.mode {
            crate::config::BreakerTripMode::ErrorRate => {
                if !(trip.threshold > 0.0 && trip.threshold <= 1.0) {
                    errors.push(coded::member_set_breaker_invalid(format!(
                        "{set} '{}' breaker trip.threshold must be in (0.0, 1.0] for error_rate mode (got {})",
                        set_name, trip.threshold
                    )).into());
                }
            }
            crate::config::BreakerTripMode::Consecutive => {
                if trip.consecutive_n == 0 {
                    errors.push(coded::member_set_breaker_invalid(format!(
                        "{set} '{set_name}' breaker trip.consecutive_n must be >= 1 for consecutive mode (got 0)"
                    )).into());
                }
            }
        }
    }
}

/// Every `plugins.breakers.<instance>` block (PLUGIN-FAULT-POLICY N3): it must name a configured
/// plugin instance (`instances`, by name, with its kind), and its value MERGED over that kind's
/// default ([`crate::config::sets::plugin_breaker_cfg`]) is judged by [`check_member_set_breaker`]
/// in the member-set words (naming `<kind> plugin '<instance>'`), under the same code. A key the
/// block does not take was already refused by its parse.
pub fn check_plugin_breakers(
    breakers: &std::collections::BTreeMap<String, crate::config::PluginBreakerCfg>,
    instances: &std::collections::BTreeMap<&str, busbar_contract::plugin::Kind>,
    errors: &mut Vec<String>,
) {
    for (instance, block) in breakers {
        let Some(&kind) = instances.get(instance.as_str()) else {
            let configured = if instances.is_empty() {
                "none is configured".to_owned()
            } else {
                let names: Vec<String> = instances.keys().map(|name| format!("`{name}`")).collect();
                format!("the configured instances are {}", names.join(", "))
            };
            errors.push(
                coded::member_set_breaker_invalid(format!(
                    "plugins.breakers.{instance}: no plugin instance is configured under that \
                     name; {configured}"
                ))
                .into(),
            );
            continue;
        };
        let merged = crate::config::sets::plugin_breaker_cfg(kind, Some(block));
        if merged.max_cooldown_secs > busbar_kernel_breaker::cfg::PLUGIN_COOLDOWN_CEILING_SECS {
            errors.push(
                coded::member_set_breaker_invalid(format!(
                    "{kind} plugin '{instance}' breaker max_cooldown_secs must be <= {} (got {}); a plugin \
                     breaker closes by itself, and a longer ceiling is a quarantine by configuration",
                    busbar_kernel_breaker::cfg::PLUGIN_COOLDOWN_CEILING_SECS,
                    merged.max_cooldown_secs
                ))
                .into(),
            );
        }
        if merged.trip.consecutive_n > busbar_kernel_breaker::cfg::PLUGIN_CONSECUTIVE_CEILING {
            errors.push(
                coded::member_set_breaker_invalid(format!(
                    "{kind} plugin '{instance}' breaker trip.consecutive_n must be <= {} (got {}); a count no \
                     plugin reaches is a breaker that never opens",
                    busbar_kernel_breaker::cfg::PLUGIN_CONSECUTIVE_CEILING,
                    merged.trip.consecutive_n
                ))
                .into(),
            );
        }
        let judged = crate::config::BreakerCfg {
            base_cooldown_secs: merged.base_cooldown_secs,
            max_cooldown_secs: merged.max_cooldown_secs,
            trip: Some(crate::config::BreakerTripConfig {
                mode: crate::config::BreakerTripMode::Consecutive,
                window_secs: merged.trip.window_s,
                threshold: merged.trip.threshold,
                min_requests: merged.trip.min_requests,
                consecutive_n: merged.trip.consecutive_n,
            }),
        };
        check_member_set_breaker(&format!("{kind} plugin"), instance, &judged, errors);
    }
}

#[cfg(test)]
fn validate_limits(limits: &crate::config::LimitsResolved, errors: &mut Vec<String>) {
    validate_limits_with(limits, errors, &mut |_| {});
}

fn validate_limits_with(
    limits: &crate::config::LimitsResolved,
    errors: &mut Vec<String>,
    sinks: &mut dyn FnMut(&mut Vec<String>),
) {
    use crate::config::{REQUEST_BODY_MAX_BYTES_CEIL, REQUEST_BODY_MAX_BYTES_FLOOR};

    validate_limit_ceilings(limits, errors);

    if limits.upstream_request_timeout_secs < 1 {
        errors.push(coded::config_setting_out_of_range("limits.upstream_request_timeout_secs must be >= 1 (0 would time out every upstream call \
             instantly)"
                ).into());
    }
    if limits.tls_handshake_timeout_secs < 1 {
        errors.push(coded::config_setting_out_of_range("limits.tls_handshake_timeout_secs must be >= 1 (0 would abort every TLS handshake)"
                ).into());
    }
    if limits.request_body_read_timeout_secs < 1 {
        errors.push(coded::config_setting_out_of_range("limits.request_body_read_timeout_secs must be >= 1 (0 would abort every request whose \
             body is not instantly buffered)"
                ).into());
    }
    sinks(errors);

    if limits.max_honored_retry_after_secs < 1 {
        errors.push(coded::config_setting_out_of_range("limits.max_honored_retry_after_secs must be >= 1 (a 0 ceiling would clamp every honored \
             Retry-After to 0)"
                ).into());
    }
    if limits.hard_down_cooldown_secs < 1 {
        errors.push(coded::config_setting_out_of_range("limits.hard_down_cooldown_secs must be >= 1 (a 0 sticky cooldown would re-ready a \
             hard-down lane immediately)"
                ).into());
    }

    if limits.caller_watch_reauth_s == 0
        || std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(limits.caller_watch_reauth_s))
            .is_none()
    {
        errors.push(
            coded::config_setting_out_of_range(
                "limits.caller_watch_reauth_s must be a positive representable duration",
            )
            .into(),
        );
    }
    if limits.plane_watch_lines > 4096 {
        errors.push(
            coded::config_setting_out_of_range("limits.plane_watch_lines must be at most 4096")
                .into(),
        );
    }
    if limits.watch_memory_bytes > isize::MAX as usize {
        errors.push(
            coded::config_setting_out_of_range(
                "limits.watch_memory_bytes exceeds addressable storage",
            )
            .into(),
        );
    }
    if limits.request_body_max_bytes < REQUEST_BODY_MAX_BYTES_FLOOR {
        errors.push(coded::config_setting_out_of_range(format!(
            "limits.request_body_max_bytes ({}) is below the {REQUEST_BODY_MAX_BYTES_FLOOR}-byte floor \
             — too small to admit a minimal request",
            limits.request_body_max_bytes
        )).into());
    }
    if limits.request_body_max_bytes > REQUEST_BODY_MAX_BYTES_CEIL {
        errors.push(coded::config_setting_out_of_range(format!(
            "limits.request_body_max_bytes ({}) exceeds the {REQUEST_BODY_MAX_BYTES_CEIL}-byte ceiling \
             — the body is buffered per request, so this risks memory exhaustion",
            limits.request_body_max_bytes
        )).into());
    }
    if limits.upstream_error_body_max_bytes < 1 {
        errors.push(coded::config_setting_out_of_range("limits.upstream_error_body_max_bytes must be >= 1 (0 would buffer no upstream error body)"
                ).into());
    }

    if limits.default_probe_interval_secs < 1 {
        errors.push(
            coded::config_setting_out_of_range("health.default_probe_interval_secs must be >= 1")
                .into(),
        );
    }
    if limits.default_probe_timeout_secs < 1 {
        errors.push(
            coded::config_setting_out_of_range("health.default_probe_timeout_secs must be >= 1")
                .into(),
        );
    }
    if limits.default_policy_timeout_ms < 1 {
        errors.push(coded::config_setting_out_of_range("routing.default_policy_timeout_ms must be >= 1 (0 would make every policy decision time \
             out instantly)"
                ).into());
    }

    if limits.max_inbound_concurrent > MAX_SEMAPHORE_PERMITS {
        errors.push(
            coded::config_setting_out_of_range(format!(
                "limits.max_inbound_concurrent must be <= {MAX_SEMAPHORE_PERMITS} (tokio::sync::\
             Semaphore's hard permit ceiling — a value above it panics at build time instead of \
             failing validation), or 0 to disable the inbound-concurrency layer entirely"
            ))
            .into(),
        );
    }
}

fn validate_limit_ceilings(limits: &crate::config::LimitsResolved, errors: &mut Vec<String>) {
    let crate::config::LimitsResolved {
        caller_watch_reauth_s: _,
        plane_watch_lines: _,
        watch_memory_bytes: _,
        upstream_request_timeout_secs,
        idle_conn_timeout_secs,
        hard_down_cooldown_secs,
        tls_handshake_timeout_secs,
        request_body_read_timeout_secs,
        max_honored_retry_after_secs,
        default_probe_interval_secs,
        default_probe_timeout_secs,

        usage_flush_interval_ms,
        default_policy_timeout_ms,

        request_body_max_bytes: _,
        max_inbound_concurrent: _,

        idle_conns_per_host: _,
        max_keys_per_principal: _,
        max_auto_provisioned_groups: _,
        upstream_error_body_max_bytes: _,
        key_gauge_limit: _,

        upstream_http1_only: _,
        upstream_h2_prior_knowledge: _,
        wait_for_commit: _,
    } = limits;
    let secs = [
        (
            "limits.upstream_request_timeout_secs",
            *upstream_request_timeout_secs,
        ),
        ("limits.idle_conn_timeout_secs", *idle_conn_timeout_secs),
        ("limits.hard_down_cooldown_secs", *hard_down_cooldown_secs),
        (
            "limits.tls_handshake_timeout_secs",
            *tls_handshake_timeout_secs,
        ),
        (
            "limits.request_body_read_timeout_secs",
            *request_body_read_timeout_secs,
        ),
        (
            "limits.max_honored_retry_after_secs",
            *max_honored_retry_after_secs,
        ),
        (
            "health.default_probe_interval_secs",
            *default_probe_interval_secs,
        ),
        (
            "health.default_probe_timeout_secs",
            *default_probe_timeout_secs,
        ),
    ];
    for (name, v) in secs {
        if v > MAX_DURATION_SECS {
            errors.push(
                coded::config_setting_out_of_range(format!(
                "{name} ({v}) exceeds the maximum of {MAX_DURATION_SECS} s (30 years, the async \
                 runtime's own 'never' horizon); a larger duration overflows the clock arithmetic \
                 it feeds. Lower it to <= {MAX_DURATION_SECS}"
            ))
                .into(),
            );
        }
    }
    let millis = [
        ("advanced.usage_flush_interval_ms", *usage_flush_interval_ms),
        (
            "routing.default_policy_timeout_ms",
            *default_policy_timeout_ms,
        ),
    ];
    for (name, v) in millis {
        if v > MAX_DURATION_MS {
            errors.push(
                coded::config_setting_out_of_range(format!(
                "{name} ({v}) exceeds the maximum of {MAX_DURATION_MS} ms (30 years, the async \
                 runtime's own 'never' horizon); a larger duration overflows the clock arithmetic \
                 it feeds. Lower it to <= {MAX_DURATION_MS}"
            ))
                .into(),
            );
        }
    }
}

fn priced_classes(
    d: &crate::plane_driver::registry::PlaneDeclaration,
) -> impl Iterator<Item = &'static str> + Clone + '_ {
    (d.billable_classes.iter())
        .map(|c| c.class)
        .filter(|c| !d.fee_units.contains(c))
}

/// The BUSBAR-3118 refusal for lanes a PRESENT rate sheet does not name, with a paste-ready zero
/// stub: the one line of that fact (designer 1A review 22:12, r5: the declared-units judge says
/// nothing of a lane this judge sees). `missing` is sorted (it comes from a BTreeSet), so the stub
/// order is the 1.5.5 order.
fn unnamed_lanes_refusal(
    d: &crate::plane_driver::registry::PlaneDeclaration,
    missing: &[&str],
) -> String {
    coded::config_rate_card_invalid(unnamed_lanes_detail(d, missing)).into()
}

/// The words of [`unnamed_lanes_refusal`]: 1.5.5's sentence and its stub.
fn unnamed_lanes_detail(
    d: &crate::plane_driver::registry::PlaneDeclaration,
    missing: &[&str],
) -> String {
    let words = d.words;
    let (noun, has) = if missing.len() == 1 {
        (words.member, "has")
    } else {
        (words.members, "have")
    };
    // Every class the plane declares is in the paste-ready stub, under `units` (the 1.6.0 rate sheet:
    // the token classes too, ROOT-TERM-CUT).
    let zero = priced_classes(d)
        .map(|c| format!("{c}: 0"))
        .collect::<Vec<_>>()
        .join(", ");
    let section = d.config_section;
    if d.fallback {
        // The plane that carries 1.5.5's rate sheet keeps 1.5.5's sentence, at its rate sheet's path.
        let width = missing.iter().map(|m| m.len()).max().unwrap_or(0) + 1;
        let stub: String = missing
            .iter()
            .map(|m| format!("    {:width$} {{ units: {{ {zero} }} }}\n", format!("{m}:")))
            .collect();
        return format!(
            "{section}.rate_card is present but {} configured {noun} {has} no rate entry (rate_card is \
             AUTHORITATIVE and COMPLETE: you either price nothing or price everything).\n\
             Paste these under {section}.rate_card and fill in your rates (micro-units per token):\n\n{stub}",
            missing.len()
        );
    }
    let stub: String = missing
        .iter()
        .map(|l| format!("    {l}: {{ units: {{ {zero} }} }}\n"))
        .collect();
    format!(
        "{section}.rate_card is present but {n} {subject}{plural} no rate entry (a present rate card is \
         AUTHORITATIVE and COMPLETE: you either price nothing or price everything).\n\
         Paste these under {section}.rate_card and fill in your rates:\n\n{stub}",
        n = missing.len(),
        subject = d.subject_noun,
        plural = if missing.len() == 1 { " has" } else { "s have" }
    )
}

/// The BUSBAR-3118 refusal of a present rate card whose lane `lane` (of plane `d`) leaves the
/// price-required classes `required` unpriced (INTERFACE-MOVE row 10): by lane, class and code, with
/// the fix.
fn unpriced_required_refusal(
    d: &crate::plane_driver::registry::PlaneDeclaration,
    lane: &str,
    required: &[&str],
) -> String {
    coded::config_rate_card_invalid(format!(
        "{}.rate_card['{lane}'] leaves price-required class(es) {} unpriced: a present rate card \
         is AUTHORITATIVE and COMPLETE, and plane `{}` requires a price for each of them, so \
         their usage is never served at no charge unless you say so. Configure a rate for each \
         class (0 explicitly makes it free), or remove the rate card to turn usage pricing off",
        d.config_section,
        required.join(", "),
        d.key
    ))
    .into()
}

/// One lane of a plane with no rate card, so with usage pricing off: the BUSBAR-3026 advisory, not
/// a refusal. A present rate card never raises it (a price-required class it leaves unpriced is refused,
/// a price-optional one is free).
struct UnpricedLane {
    lane: String,
    classes: String,
    message: String,
}

#[cfg(test)]
fn validate_plane_rate_card(
    d: &crate::plane_driver::registry::PlaneDeclaration,
    rate_card: &std::collections::BTreeMap<String, crate::config::RateEntryCfg>,
    flat_rate_card: bool,
    lanes: &[String],
    errors: &mut Vec<String>,
) {
    let mut advisories = Advisories::default();
    let gaps = judge_plane_rate_card(d, rate_card, flat_rate_card, lanes, errors);
    raise_unpriced(d, gaps, &mut advisories);
    advisories.log();
}

/// Raise each unpriced lane as its BUSBAR-3026 advisory.
fn raise_unpriced(
    d: &crate::plane_driver::registry::PlaneDeclaration,
    gaps: Vec<UnpricedLane>,
    advisories: &mut Advisories,
) {
    for gap in gaps {
        let (plane, section) = (d.key, d.config_section);
        advisories.raise(move || {
            diag_warn!(
                CONFIG_RATE_CARD_MISSING,
                plane = plane,
                section = section,
                lane = gap.lane.as_str(),
                classes = %gap.classes,
                "{}",
                gap.message
            )
        });
    }
}

/// The BUSBAR-3026 advisories a present rate card raises, as boot logs them. `--validate` runs
/// before any log subscriber exists, so it prints these through its own report instead.
pub fn rate_card_advisories(cfg: &RootCfg) -> Vec<String> {
    let Some(rate_card) = plane_rate_card(cfg) else {
        return Vec::new();
    };
    let flat_rate_card = flat_rate_card_present(
        rate_card
            .keys()
            .filter(|key| busbar_kernel_ledger::cost::split_measurement_lane(key).is_none())
            .map(|key| split_plane_lane(key).0),
    );
    let lanes = priced_lanes(cfg);
    // Refusals are reported by validation itself; only the advisories are wanted here.
    let mut refusals = Vec::new();
    let mut advisories = Vec::new();
    for d in crate::plane_driver::registry::plane_decls() {
        for gap in judge_plane_rate_card(
            &d.declaration,
            rate_card,
            flat_rate_card,
            &lanes,
            &mut refusals,
        ) {
            advisories.push(gap.message);
        }
    }
    advisories
}

/// Installed planes declare the classes, while their configured definitions enumerate the lanes
/// whose counts can be priced.
/// The configured rate card when it prices any PLANE lane: a pricing table that prices only non-plane subjects
/// (measurement lanes) turns on no plane rate sheet, so no plane's lanes are judged complete against it.
fn plane_rate_card(
    cfg: &RootCfg,
) -> Option<&std::collections::BTreeMap<String, crate::config::RateEntryCfg>> {
    cfg.rate_card.as_ref().filter(|rates| {
        rates
            .keys()
            .any(|key| busbar_kernel_ledger::cost::split_measurement_lane(key).is_none())
    })
}

fn priced_lanes(cfg: &RootCfg) -> Vec<String> {
    catalog_lanes(cfg)
        .into_iter()
        .chain(cfg.plane_defs.values().flat_map(|defs| defs.ledger_lanes()))
        .collect()
}

/// Every member lane the provider catalogs serve, plane-qualified (`<instance><SEP><member>`, the
/// lane its usage is ledgered and its rate sheet keyed by), each once.
fn catalog_lanes(cfg: &RootCfg) -> std::collections::BTreeSet<String> {
    cfg.grammar
        .provider_catalogs()
        .into_iter()
        .flat_map(|catalogs| catalogs.values())
        .flat_map(|plan| plan.targets().keys().map(|(_, lane)| lane.clone()))
        .collect()
}

fn judge_plane_rate_card(
    d: &crate::plane_driver::registry::PlaneDeclaration,
    rate_card: &std::collections::BTreeMap<String, crate::config::RateEntryCfg>,
    flat_rate_card: bool,
    lanes: &[String],
    errors: &mut Vec<String>,
) -> Vec<UnpricedLane> {
    let mut gaps = Vec::new();
    // A plane's lanes are qualified by its key; the plane carrying 1.5.5's rate sheet also owns an
    // unqualified lane (a stored 1.5.5 rate sheet read back from rate history).
    let owns = |plane: &str| plane == d.key || (d.fallback && plane.is_empty());
    let on: Vec<_> = rate_card
        .iter()
        .filter(|(k, _)| owns(split_plane_lane(k).0))
        .collect();
    let declared = priced_classes(d);
    let present = !on.is_empty() || (d.fallback && flat_rate_card);
    // Check every configured lane independently. A rate on a different lane cannot
    // price this lane's raw counts. Class parents are reporting/cap projections,
    // not inherited prices.
    let lanes: std::collections::BTreeSet<&str> = lanes
        .iter()
        .map(String::as_str)
        .chain(on.iter().map(|(key, _)| key.as_str()))
        .filter(|key| owns(split_plane_lane(key).0) && !split_plane_lane(key).1.is_empty())
        .collect();
    let mut unnamed: Vec<&str> = Vec::new();
    for key in lanes {
        let (plane, lane) = split_plane_lane(key);
        // OWNER pricing scheme: the exact entry, else the plane's `plane/<term>/*`, else `plane/*`.
        let sep = busbar_kernel_ledger::cost::PLANE_LANE_SEP;
        let any = busbar_kernel_ledger::cost::WILDCARD;
        let rate = rate_card
            .get(key)
            .or_else(|| rate_card.get(&format!("{plane}{sep}{any}")))
            .or_else(|| rate_card.get(&format!("{any}{sep}{any}")));
        // A present rate sheet is the whole rate sheet: a lane it does not name is a refusal in the money
        // layer (LaneUnpriced -> 409 unpriced_class) for spend already served, so refuse it here.
        if present && rate.is_none() {
            unnamed.push(lane);
            continue;
        }
        // A sum the lane's plane declared prices each of its members (`priced_on`).
        let priced = rate.map(|rate| rate.priced_on(key)).unwrap_or_default();
        let missing: Vec<_> = declared
            .clone()
            .filter(|class| !priced.iter().any(|(priced, _)| priced == class))
            .collect();
        if missing.is_empty() {
            continue;
        }
        if present {
            // INTERFACE-MOVE row 10, judged here once at config apply: a class the plane declared
            // price-optional may stay unpriced on a named lane and costs nothing (the applied rate card
            // states it at 0, `config::rate_card::with_optional_zeros`); a price-required class
            // left unpriced is never served at no charge: the rate card is refused.
            let required: Vec<&str> = missing
                .into_iter()
                .filter(|class| !d.price_optional.contains(class))
                .collect();
            if !required.is_empty() {
                errors.push(unpriced_required_refusal(d, lane, &required));
            }
            continue;
        }
        let classes = missing.join(", ");
        gaps.push(UnpricedLane {
            message: format!(
                "{}.rate_card has no configured rate for lane '{}' billable class(es) {}; \
                 no rate card is configured for this plane; usage-based pricing is disabled. \
                 Raw counts remain available. Configure a rate for each class \
                 (0 explicitly makes it free).",
                d.config_section, lane, classes
            ),
            lane: lane.to_owned(),
            classes,
        });
    }
    if !unnamed.is_empty() {
        errors.push(unnamed_lanes_refusal(d, &unnamed));
    }

    // A unit is a class this plane declared or a sum it declared over its own classes, on one of
    // its own lanes (a sum of another plane prices nothing here).
    let own_sum = |key: &str, unit: &str| {
        crate::governance::units::declared_sums()
            .iter()
            .any(|sum| *sum.name == *unit && *sum.plane == *d.key && sum.owns(key))
    };
    let unknown: std::collections::BTreeSet<&str> = (on.iter())
        .flat_map(|(key, r)| {
            r.units
                .keys()
                .map(move |unit| (key.as_str(), unit.as_str()))
        })
        .filter(|(key, unit)| !declared.clone().any(|c| c == *unit) && !own_sum(key, unit))
        .map(|(_, unit)| unit)
        .collect();
    if !unknown.is_empty() {
        errors.push(
            coded::config_rate_card_invalid(format!(
                "{}.rate_card configures unit(s) {} not declared by this plane (declared: {}{}); \
             remove them or fix the name",
                d.config_section,
                unknown.into_iter().collect::<Vec<_>>().join(", "),
                Some(declared.clone().collect::<Vec<_>>().join(", "))
                    .filter(|l| !l.is_empty())
                    .unwrap_or_else(|| "none".into()),
                plane_sums_said(d)
            ))
            .into(),
        );
    }
    // A sum is priced through its members unless the lane prices the sum and none of them: a lane
    // pricing a class twice (a sum and its member, or two sums adding it) is refused, naming both.
    for (key, r) in &on {
        for (class, units) in r.priced_twice(key) {
            errors.push(
                coded::config_rate_card_invalid(format!(
                    "{}.rate_card['{}'] prices class {class} more than once, through {}: price \
                     a sum or its member classes, never both",
                    d.config_section,
                    split_plane_lane(key).1,
                    units.join(" and ")
                ))
                .into(),
            );
        }
    }
    gaps
}

/// `; sums: <names>` for the sums plane `d` declared (`governance::units::declared_sums`, each
/// name once, in declared order), empty when it declared none: the rest of the unit list an
/// unknown-unit refusal prints, read from the declarations.
fn plane_sums_said(d: &crate::plane_driver::registry::PlaneDeclaration) -> String {
    let mut names: Vec<&str> = Vec::new();
    for sum in crate::governance::units::declared_sums() {
        if *sum.plane == *d.key && !names.contains(&&*sum.name) {
            names.push(&sum.name);
        }
    }
    if names.is_empty() {
        String::new()
    } else {
        format!("; sums: {}", names.join(", "))
    }
}

/// UD-09 (owner; RULES D12, G): config is literal, so a config that names no `store:` has no store
/// and core boots without one. What it may not do is keep a durable record nowhere: every feature
/// that keeps records past this process is refused here, one refusal per feature, each naming the
/// feature's own key and `store:` as the remedy. `--validate` and the boot judge with this one
/// function, so they say the same refusals (the UD-66 lesson). Empty when nothing needs a store.
///
/// The features, read off what takes the application store: keys minted by the admin API (the
/// data-plane chain's `keys` member), a group's limits and its auto-provisioned children's limits
/// (usage and spend ledgers), priced usage (a plane's `rate_card` and `fees`: a ledger that is not
/// kept is not a ledger), and the core issuer (its clients, grants and tokens).
/// The admin config overlay and admin key minting are refused at their verbs, naming `store:`.
pub fn storeless_refusals(cfg: &RootCfg) -> Vec<String> {
    const REMEDY: &str =
        "this config names no `store:`; add a `store:` block naming a store module";
    let mut refusals = Vec::new();
    if let Some(auth) = cfg.auth.as_ref() {
        for entry in auth
            .chain
            .iter()
            .filter(|entry| entry.module == crate::config::KEYS_MODULE)
        {
            refusals.push(format!(
                "auth.chain names `{}`: keys minted by the admin API are kept in the store, and \
                 {REMEDY}, or take `{}` out of auth.chain",
                entry.name, entry.name
            ));
        }
        let signs_in = auth
            .chain
            .iter()
            .any(|entry| auth.methods.contains_key(&entry.name));
        if signs_in && auth.policy.self_mint != Some(false) {
            refusals.push(format!(
                "auth.policy.self_mint: users who sign in through identity-providers mint keys \
                 that are kept in the store, and {REMEDY}, or set auth.policy.self_mint: false"
            ));
        }
    }
    for (name, group) in &cfg.groups {
        if !group.limits.is_empty() {
            refusals.push(format!(
                "groups.{name} sets limits: a group's usage and spend are kept in the store, and \
                 {REMEDY}, or remove groups.{name}.limits"
            ));
        }
        if group.child_default.is_some() {
            refusals.push(format!(
                "groups.{name}.child_default provisions groups that are kept in the store, and \
                 {REMEDY}, or remove groups.{name}.child_default"
            ));
        }
    }
    if cfg
        .rate_card
        .as_ref()
        .is_some_and(|rate_card| !rate_card.is_empty())
    {
        let mut planes: Vec<&str> = cfg
            .rate_card
            .iter()
            .flat_map(|rate_card| rate_card.keys())
            .map(|key| split_plane_lane(key).0)
            .collect();
        planes.sort();
        planes.dedup();
        refusals.push(format!(
            "rate_card ({}) prices usage, and priced usage is a spend ledger kept in the store; \
             {REMEDY}, or remove the rate_card",
            planes.join(", ")
        ));
    }
    for (plane, fees) in &cfg.plane_fees {
        if fees.per_request != 0 || fees.per_session != 0 {
            refusals.push(format!(
                "{plane}.fees prices usage, and priced usage is a spend ledger kept in the store; \
                 {REMEDY}, or remove {plane}.fees"
            ));
        }
    }
    if cfg.issuer.is_some() {
        refusals.push(format!(
            "issuer: the core issuer keeps its clients, grants and tokens in the store; \
             {REMEDY}, or remove issuer"
        ));
    }
    refusals
}

fn validate_plane_fees(
    d: &crate::plane_driver::registry::PlaneDeclaration,
    f: &busbar_kernel_ledger::cost::PlaneFees,
    errors: &mut Vec<String>,
) {
    let counted = Some(d.fee_units.join(", ")).filter(|l| !l.is_empty());
    for (unit, fee) in [(PER_REQUEST, f.per_request), (PER_SESSION, f.per_session)] {
        if fee != 0 && !d.fee_units.contains(&unit) {
            errors.push(
                coded::config_rate_card_invalid(format!(
                    "{}.fees.{unit} is not counted by this plane (counted: {}); remove it",
                    d.config_section,
                    counted.as_deref().unwrap_or("none")
                ))
                .into(),
            );
        }
    }
}

#[cfg(test)]
fn validate_cost_model(cfg: &RootCfg, errors: &mut Vec<String>) {
    let mut advisories = Advisories::default();
    judge_pricing(cfg, errors, &mut advisories);
    advisories.log();
}

/// Completeness of the PRESENT rate card `rate_card` over the configured lanes `lanes`: each
/// installed plane's row (`decls`, [`judge_plane_rate_card`]), then what the admitted native plane
/// images DECLARED at describe (`admitted`, [`declared_units::admitted_units`]), judged fail closed.
fn judge_completeness(
    decls: &[&crate::plane_driver::registry::PlaneDeclaration],
    admitted: impl FnOnce() -> Option<Result<Vec<PlaneUnits>, String>>,
    rate_card: &std::collections::BTreeMap<String, crate::config::RateEntryCfg>,
    lanes: &[String],
    errors: &mut Vec<String>,
    advisories: &mut Advisories,
) {
    let flat_rate_card = flat_rate_card_present(
        rate_card
            .keys()
            .filter(|key| busbar_kernel_ledger::cost::split_measurement_lane(key).is_none())
            .map(|key| split_plane_lane(key).0),
    );
    for d in decls {
        let gaps = judge_plane_rate_card(d, rate_card, flat_rate_card, lanes, errors);
        raise_unpriced(d, gaps, advisories);
    }
    // The rate card keys whose lanes `judge_plane_rate_card` judged above (a plane's key; the
    // fallback plane's also the unqualified lanes): one judge per fact (designer 1A review 22:12,
    // r1 and r5), so the declared-units judge leaves exactly these to it and judges every other.
    let judged: std::collections::BTreeSet<&str> = (decls.iter())
        .flat_map(|d| std::iter::once(d.key).chain(d.fallback.then_some("")))
        .collect();
    declared_units::judge_declared_units(admitted(), &judged, rate_card, lanes, errors);
}

fn judge_pricing(cfg: &RootCfg, errors: &mut Vec<String>, advisories: &mut Advisories) {
    if let Some(rate_card) = &cfg.rate_card {
        for (key, r) in rate_card {
            let (plane, lane) = split_plane_lane(key);
            // Every rate is exact by construction (`UnitRate` refuses at parse a rate the rate card
            // cannot hold), so the one judgement left is an entry that prices everything at zero.
            if !lane.is_empty() && r.units.values().all(|rate| rate.nanos_per_unit() == 0) {
                let key = lane.to_string();
                // The member word of the plane the entry prices, in that plane's own words.
                let member = plane_decl_for(plane)
                    .map_or_else(fallback_words, |d| d.words)
                    .member;
                advisories.raise(move || {
                    diag_warn!(
                        CONFIG_RATE_CARD_ALL_ZERO,
                        lane = %key,
                        "rate_card entry for {member} '{key}' prices every tier at zero: its token \
                         usage meters as FREE and is uncapped by any budget: limit. If \
                         intentional, ignore; otherwise fill in the {member}'s rate_card rates."
                    )
                });
            }
        }
    }

    // Completeness per installed plane (rule in the plane rate-sheet check): with a rate sheet present, a
    // lane it does not name is refused, and so is a named lane leaving a price-required class unpriced
    // (INTERFACE-MOVE row 10); a price-optional class may stay unpriced and is free.
    let lanes = priced_lanes(cfg);
    for lane in &lanes {
        if lane.contains(busbar_kernel_ledger::cost::MEASUREMENT_LANE_PREFIX) {
            errors.push(
                coded::config_rate_card_invalid(
                    "legacy lane names must not contain the reserved common measurement prefix",
                )
                .into(),
            );
        }
    }
    // A deployment that configures no rate card anywhere has usage pricing off, as in 1.5.5:
    // there is no rate sheet to complete, so completeness is not judged and boot says nothing about it.
    // Once any rate sheet is present, every plane's lanes are judged against it.
    if let Some(rate_card) = plane_rate_card(cfg) {
        let decls: Vec<&crate::plane_driver::registry::PlaneDeclaration> =
            (crate::plane_driver::registry::plane_decls().iter())
                .map(|d| &d.declaration)
                .collect();
        judge_completeness(
            &decls,
            || declared_units::admitted_units(cfg),
            rate_card,
            &lanes,
            errors,
            advisories,
        );
    }
    // After completeness, as 1.5.5 ordered it: the stub for unnamed members prints first.
    if let Some(rate_card) = plane_rate_card(cfg) {
        member_sets::rate_card_lanes_name_members(cfg, rate_card, errors);
    }

    let fee_decls = (cfg.plane_fees.iter()).filter_map(|(p, f)| Some((plane_decl_for(p)?, f)));
    for (d, f) in fee_decls {
        validate_plane_fees(&d.declaration, f, errors);
    }

    crate::config::groups::validate_groups_in(
        &cfg.groups,
        &|kind, set| member_sets::named_group_exists(cfg, kind, set),
        errors,
    );
    // A scoped unit limit or budget counts only its scope's plane: refused when that plane ledgers no
    // such unit, so a cap never silently counts nothing (fail closed, GENERIC-UNITS).
    scoped_units::judge_scoped_units(cfg, errors);
    for (name, g) in &cfg.groups {
        for limit in &g.limits {
            if limit.amount == 0 {
                errors.push(
                    coded::config_group_invalid(format!(
                    "groups.{name} has a `{}` limit of 0, which rejects every request through the \
                     group from the first admission; set a positive amount, or set `enabled: \
                     false` to freeze the group explicitly",
                    limit.metric.as_str()
                ))
                    .into(),
                );
            }
        }
    }

    match &cfg.store {
        None => errors.extend(
            storeless_refusals(cfg)
                .into_iter()
                .map(|refusal| coded::config_store_invalid(refusal).into()),
        ),
        Some(store) if store.module.trim().is_empty() => {
            errors.push(
                coded::config_store_invalid(
                    "store.module must be non-empty; name the configured Store plugin",
                )
                .into(),
            );
        }
        Some(_) => {}
    }

    let read_sugars = match cfg.grammar() {
        Ok(grammar) => grammar.sugars.clone(),
        Err(refusal) => {
            errors.push(refusal.0);
            busbar_contract::secret_ref::Sugars::default()
        }
    };
    let sugars = &read_sugars;
    let mut check_secret = |what: String, r: &crate::config::SecretRef| {
        if r.is_none() {
            if !keyless_credential_allowed(&what) {
                errors.push(
                    coded::config_secret_reference_invalid(format!(
                    "{what}: `none` declares that there is NO credential, which is only meaningful \
                     for a provider `api_key` (a keyless local upstream); \
                     {what} requires a real secret reference, e.g. \
                     {what}: {}",
                    example_reference(sugars, "MY_SECRET_VAR")
                ))
                    .into(),
                );
            }

            return;
        }
        if let Some(refusal) = declared_setting_refusal(sugars, &what, r) {
            errors.push(coded::config_secret_reference_invalid(refusal).into());
        }
    };

    for (what, r) in secret_refs(cfg) {
        check_secret(what, r);
    }

    let per_reference = sugars
        .iter()
        .map(|s| format!("`{}`", s.setting))
        .collect::<Vec<_>>()
        .join(" / ");
    module_level_secret_refusals(
        crate::config::secret::live_axis(),
        cfg.secrets.keys().map(String::as_str),
        &per_reference,
        errors,
    );

    judge_operator(cfg, errors, advisories);
}

/// A `secrets.<module>` block for a secret image that declares no module-level settings is refused.
/// Decided by the image's declaration alone, never by its arrival (linked and dropped-in judge the
/// same). A module no admitted image answers is refused by the registry check.
fn module_level_secret_refusals<'a>(
    axis: Option<&dyn busbar_contract::secret::SecretAxis>,
    modules: impl IntoIterator<Item = &'a str>,
    per_reference: &str,
    errors: &mut Vec<String>,
) {
    let Some(axis) = axis else {
        return;
    };
    for module in modules {
        if axis.answers(module) && !axis.declares_module_settings(module) {
            errors.push(
                coded::config_secret_reference_invalid(format!(
                    "secrets.{module}: the '{module}' secret module takes no module-level \
                     config; its settings ({per_reference}) belong on each individual secret \
                     reference, not in the top-level `secrets:` block"
                ))
                .into(),
            );
        }
    }
}

/// Whether a definition carries the 1.5 `token:` that is the operator credential's: on an
/// operator-backed definition, or on any definition when no admitted row is the operator. Refused
/// by [`judge_operator`], in place of the no-mint-path refusal it would otherwise cause.
fn operator_token_configured(cfg: &RootCfg) -> bool {
    let no_operator = operator_provider().is_empty();
    cfg.identity_providers.values().any(|def| {
        def.token.is_some() && (no_operator || crate::config::names_operator(def.module.trim()))
    })
}

/// THE OPERATOR CREDENTIAL'S RULES (OPERATOR-FROM-ADMITTED-AUTH §3.5), on every config read: the
/// start refusal; a referenced claimant that is not first-party; a 1.5 `token:`; and an admin chain
/// that names no credential because no admitted row is the operator.
fn judge_operator(cfg: &RootCfg, errors: &mut Vec<String>, advisories: &mut Advisories) {
    let refuse = |errors: &mut Vec<String>, text: String| {
        errors.push(coded::config_auth_chain_invalid(text).into());
    };
    let judged = match operator::judged() {
        Ok(judged) => judged,
        Err(refusal) => {
            refuse(errors, refusal);
            return;
        }
    };
    if let Err(refusal) = &judged.words {
        refuse(errors, refusal.clone());
    }

    for claim in &judged.inert {
        let names = |m: &str| !m.is_empty() && (m == claim.provider || m == claim.canonical);
        let mut referrers: Vec<String> = cfg
            .identity_providers
            .iter()
            .filter(|(_, def)| names(def.module.trim()))
            .map(|(name, _)| format!("identity-providers.{name}"))
            .collect();
        if let Some(auth) = &cfg.auth {
            for (plane, entries) in [("chain", &auth.chain), ("admin_auth", &auth.admin_auth)] {
                referrers.extend(
                    entries
                        .iter()
                        .filter(|e| names(&e.module) || names(&e.name))
                        .map(|e| format!("auth.{plane}[{}]", e.name)),
                );
            }
        }
        if referrers.is_empty() {
            let row = claim.provider.clone();
            let text = operator::inert_operator(&row);
            advisories.raise(move || diag_warn!(CONFIG_OPERATOR_INERT, row = %row, "{text}"));
        }
        for referrer in referrers {
            crate::audit::auditlog::record_operator(
                crate::audit::auditlog::OperatorAudit::RefusedThirdParty,
                &claim.provider,
                &referrer,
            );
            refuse(
                errors,
                operator::third_party_operator(&claim.provider, &referrer),
            );
        }
    }

    let no_operator = operator_provider().is_empty();
    // The upgrade boot of an unstamped config.yaml reads the planned document, whose operator
    // definition still carries the 1.5.5 `token:` reference: step 5 resolves it once the secret
    // instances open and writes its digest in its place (the operator-secret migration design), refusing one that
    // does not resolve, so here it is that migration's source, not a 1.5 credential to refuse.
    let upgrading = busbar_contract::upgrade::unstamped();
    for (name, def) in &cfg.identity_providers {
        if def.token.is_none() {
            continue;
        }
        // A `token:` is the operator credential's word: on any other definition it is refused,
        // naming the definition, whether or not the auth chain references it.
        if !no_operator && !crate::config::names_operator(def.module.trim()) {
            refuse(
                errors,
                operator::misplaced_definition_token(operator_provider(), name, def.module.trim()),
            );
            continue;
        }
        if upgrading && !no_operator {
            continue;
        }
        crate::audit::auditlog::record_operator(
            crate::audit::auditlog::OperatorAudit::RefusedToken,
            name,
            "token",
        );
        let mut text = operator::operator_token(name);
        if no_operator {
            text.push(' ');
            text.push_str(&operator::operator_install_remedy());
        }
        refuse(errors, text);
    }

    // J38 (OPERATOR-FROM-ADMITTED-AUTH r3.1): no operator row plus no admin_auth is refused. The
    // `[keys]` default (ADMIN-API MR2) stands only when something configures keys: the data-plane
    // chain names `keys`. A bare `[keys]` with no operator row and no keys chain is that default.
    let keys_chain = cfg.auth.as_ref().is_some_and(|auth| {
        auth.chain
            .iter()
            .any(|e| e.module == crate::config::KEYS_MODULE)
    });
    let keys_default_only = no_operator
        && !keys_chain
        && cfg.admin_auth.len() == 1
        && cfg.admin_auth[0] == crate::config::KEYS_MODULE;
    if keys_default_only || cfg.admin_auth.iter().any(|name| name.trim().is_empty()) {
        refuse(errors, operator::no_default_admin_chain());
    }

    // The 1.6 admin API design §8.1.1: an explicit `auth.admin_auth: []` (an absent key takes the
    // closed default chain) is the 1.5.5 open admin posture, which 1.6.0 removes. Refused on every
    // read, boot and `--validate` alike, with the remedy; never migrated.
    if cfg
        .auth
        .as_ref()
        .is_some_and(|auth| auth.admin_auth.is_empty())
    {
        refuse(errors, operator::open_admin_posture_removed());
    }

    // THE FILE POLICY (ruling 2, §3.5/§3.6.1): an operator-backed definition the overlay holds is
    // refused; a candidate held to the base file's reference is refused on any difference.
    let file_policy = crate::config::operator_file::overlay_operator_definition(cfg)
        .map(|name| (name, operator::operator_file_policy(name)))
        .or_else(|| {
            let reference = cfg.operator_file_defs.as_deref()?;
            let name = crate::config::operator_file::operator_file_difference(
                &cfg.identity_providers,
                reference,
            )?;
            Some((name, operator::operator_file_policy(name)))
        });
    if let Some((name, text)) = file_policy {
        crate::audit::auditlog::record_operator(
            crate::audit::auditlog::OperatorAudit::RefusedFilePolicy,
            name,
            "config",
        );
        refuse(errors, text);
    }
}

fn example_reference(sugars: &busbar_contract::secret_ref::Sugars, var: &str) -> String {
    match sugars.with_role(busbar_contract::plugin_settings::sugar_words::SUGAR_ROLE_FILL) {
        Some(s) => format!("{{ {}: {var} }}", s.word),
        None => "{ module: <secret-module>, settings: {…} }".to_string(),
    }
}

fn declared_setting_refusal(
    sugars: &busbar_contract::secret_ref::Sugars,
    what: &str,
    r: &crate::config::SecretRef,
) -> Option<String> {
    let source = r.source()?;
    sugars
        .iter()
        .filter(|sugar| sugar.answers(&source.module))
        .find_map(|sugar| sugar.reference_refusal(source))
        .map(|reason| format!("{what}: {reason}"))
}

/// The words an operator reads for the fallback plane's member sets and members (the plane that
/// carries 1.5.5's grammar), or core's own when no fallback plane is admitted.
fn fallback_words() -> busbar_contract::member_set::MemberSetWords {
    crate::plane_driver::dispatch::fallback_decl()
        .map_or(busbar_contract::member_set::MemberSetWords::CORE, |decl| {
            decl.declaration.words
        })
}

fn admin_root_segment() -> &'static str {
    crate::auth::ADMIN_PATH.trim_start_matches('/')
}

fn reserved_operator_principal_id(role: &str) -> bool {
    role == crate::config::operator_principal_id() && operator::answered(operator_provider())
}

fn reserved_admin_name(name: &str) -> bool {
    name.split('/').next() == Some(admin_root_segment())
}

fn reserved_legacy_admin_name(name: &str) -> bool {
    name.split('/').next() == Some("admin")
}

fn reject_cidr_metadata_entries(key: &str, entries: &[String], errors: &mut Vec<String>) {
    for entry in entries {
        if entry.contains('/') {
            errors.push(coded::config_metadata_host_entry_invalid(format!(
                "{key} entry '{entry}' contains '/' (CIDR is not supported here): these lists are matched by EXACT IP or hostname, so a CIDR/slash entry silently never matches and is a no-op. List exact IPs/hostnames instead (e.g. '169.254.169.254', not '169.254.0.0/16')"
            )).into());
        }
    }
}

fn reject_unmappable_metadata_entries(key: &str, entries: &[String], errors: &mut Vec<String>) {
    for entry in entries {
        if let Some(line) = unmappable_metadata_refusal(key, entry) {
            errors.push(coded::config_metadata_host_entry_invalid(line).into());
        }
    }
}

fn unmappable_metadata_refusal(key: &str, entry: &str) -> Option<String> {
    if entry.contains('/') {
        return None;
    }
    let (why, fix) = unmappable_metadata_entry(entry)?;
    Some(format!(
        "{key} entry '{entry}' names no usable host: {why}, so it could never match a \
         destination. {fix}"
    ))
}

fn unmappable_metadata_entry(entry: &str) -> Option<(&'static str, &'static str)> {
    let trimmed = entry.trim();
    if busbar_kernel_egress::trust::net::list_entry_host(trimmed).is_err() {
        return Some((
            "UTS #46 refuses it, so it is no name a URL client would dial",
            "Write the host in ASCII (an internationalized name as its punycode 'xn--' form), or \
             remove it",
        ));
    }
    busbar_contract::net::judged_host(trimmed).err()?;
    let bare = trimmed.trim_start_matches('[');
    let zone = bare
        .find('%')
        .is_some_and(|at| bare[..at].parse::<std::net::Ipv6Addr>().is_ok());
    Some(if trimmed.contains('%') && !zone {
        (
            "it holds a '%' escape outside an IPv6 zone id, which a URL client decodes before it \
             dials",
            "Write the host decoded (the name or address it spells), or remove it",
        )
    } else {
        (
            "its last label reads as a number but it is no IPv4 address a URL client reads",
            "Write an address as a dotted quad, or a name whose last label is not a number, or \
             remove it",
        )
    })
}

pub fn metadata_entry_names_no_host(entry: &str) -> Option<&'static str> {
    if entry.contains('/') {
        return None;
    }
    unmappable_metadata_entry(entry).map(|(why, _)| why)
}

pub fn metadata_denylist_entries() -> Vec<String> {
    [
        "169.254.0.0/16",
        "\x3100.100.100.200",
        "168.63.129.16",
        "192.0.0.192",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.internal",
        "metadata.tencentyun.com",
        "metadata.platformequinix.com",
        "instance-data",
        "instance-data.ec2.internal",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

pub fn metadata_enforced_entries() -> Vec<String> {
    let mut entries = metadata_denylist_entries();
    entries.extend(["fd00:ec2::23".to_string(), "fe80::/10".to_string()]);
    entries
}

pub mod authorization_origin;
pub mod deal;
mod declared_units;
mod destinations;
pub mod instance_ids;
mod media_hooks;
mod member_sets;
pub mod private_reach;
pub(crate) mod scoped_units;
pub use member_sets::judge_member_set;
pub mod schemes;
pub use declared_units::{install_declared_units, DeclaredUnits, PlaneUnits};
pub use destinations::{validate_provider_destinations, ProviderDestination};
pub use instance_ids::{instance_id_collisions, CORE_INSTANCES};

pub(crate) mod secret_refs;
mod undeclared_secret_refs;
pub use secret_refs::{builtins_resolve, unresolved_refs};
pub(crate) use secret_refs::{keyless_credential_allowed, secret_refs};
pub(crate) use undeclared_secret_refs::undeclared_secret_refs;

mod check;
pub use check::{
    check, check_deferring_advice, check_undeclared_references, check_with, no_root_rules, Check,
    Refusal,
};

fn validate_providers_with(
    _known: &[&str],
    cfg: &RootCfg,
    unset_env_vars: &[String],
    errors: &mut Vec<String>,
) {
    let is_env_placeholder = |v: &str| {
        !v.contains("://")
            && unset_env_vars
                .iter()
                .any(|u| !u.is_empty() && v.contains(u.as_str()))
    };

    for (provider_name, provider_cfg) in &cfg.providers {
        // Protocol family availability and plane-owned options were validated against the exact
        // admitted image in config::resolve_with_provider_planes, before RootCfg existed.

        if let Some(health) = &provider_cfg.health {
            if health.interval_secs == Some(0) {
                errors.push(
                    coded::config_provider_invalid(format!(
                        "provider '{provider_name}' health.interval_secs must be >= 1 (got 0)"
                    ))
                    .into(),
                );
            }
            if health.timeout_secs == Some(0) {
                errors.push(
                    coded::config_provider_invalid(format!(
                        "provider '{provider_name}' health.timeout_secs must be >= 1 (got 0)"
                    ))
                    .into(),
                );
            }

            for (field, v) in [
                ("interval_secs", health.interval_secs),
                ("timeout_secs", health.timeout_secs),
            ] {
                if let Some(v) = v.filter(|v| *v > MAX_DURATION_SECS) {
                    errors.push(coded::config_provider_invalid(format!(
                        "provider '{provider_name}' health.{field} ({v}) exceeds the maximum of \
                         {MAX_DURATION_SECS} s (30 years, the async runtime's own 'never' horizon); \
                         a larger duration overflows the clock arithmetic it feeds"
                    )).into());
                }
            }
        }

        let style = provider_cfg
            .auth
            .as_ref()
            .map(crate::config::ProviderAuth::as_str);
        let style_flags = style.map_or(0, crate::preflight::style_flags);
        let style = style.unwrap_or_default();

        if !provider_cfg.allow_metadata_hosts.is_empty() {
            errors.push(metadata_carve_out_retired(&format!(
                "provider '{provider_name}' allow_metadata_hosts"
            )));
        }

        let base_url = &provider_cfg.base_url;
        let concrete_target = !is_env_placeholder(base_url);
        if let Some(host) = concrete_target
            .then(|| metadata_blocked(base_url, &cfg.blocked_metadata_hosts))
            .flatten()
        {
            let base_url = busbar_kernel_egress::trust::net::redact_userinfo(base_url);
            errors.push(coded::config_provider_destination_blocked(format!(
                "provider '{provider_name}' base_url '{base_url}' targets a blocked cloud-metadata host '{host}' (cloud-metadata/IMDS endpoints are denied and no configuration admits them; security.blocked_metadata_hosts extends the denylist)"
            )).into());
        }

        if let Some(path) = &provider_cfg.path {
            if !path.starts_with('/') {
                errors.push(coded::config_provider_invalid(format!(
                    "provider '{provider_name}' path '{path}' must begin with '/': a path override is appended to base_url verbatim, so a path that does not start with '/' fuses into the host (e.g. base_url + '{path}') and can redirect signed traffic to an attacker-controlled host"
                )).into());
            } else if concrete_target {
                let composed = format!("{}{}", provider_cfg.base_url, path);
                if let Some(host) = metadata_blocked(&composed, &cfg.blocked_metadata_hosts) {
                    let composed = busbar_kernel_egress::trust::net::redact_userinfo(&composed);
                    errors.push(coded::config_provider_destination_blocked(format!(
                        "provider '{provider_name}' base_url+path '{composed}' targets a blocked cloud-metadata host '{host}' (cloud-metadata/IMDS endpoints are denied and no configuration admits them; security.blocked_metadata_hosts extends the denylist)"
                    )).into());
                }
            }
        }

        if let Some(path_base) = &provider_cfg.path_base {
            if !path_base.starts_with('/') {
                errors.push(coded::config_provider_invalid(format!(
                    "provider '{provider_name}' path_base '{path_base}' must begin with '/': it is appended to base_url verbatim, so a value that does not start with '/' fuses into the host and can redirect signed traffic to an attacker-controlled host"
                )).into());
            } else if concrete_target {
                let composed = format!("{}{}", provider_cfg.base_url, path_base);
                if let Some(host) = metadata_blocked(&composed, &cfg.blocked_metadata_hosts) {
                    let composed = busbar_kernel_egress::trust::net::redact_userinfo(&composed);
                    errors.push(coded::config_provider_destination_blocked(format!(
                        "provider '{provider_name}' base_url+path_base '{composed}' targets a blocked cloud-metadata host '{host}' (cloud-metadata/IMDS endpoints are denied and no configuration admits them; security.blocked_metadata_hosts extends the denylist)"
                    )).into());
                }
            }
        }

        // KA-F34: core reads neither the credential's contents nor the style's settings (a token
        // endpoint included). The declaring auth image states every endpoint it dials in `check`;
        // the loader refuses a plaintext one (BUSBAR-3160) and a cloud-metadata one (BUSBAR-3132)
        // when the instance opens, and the FETCH guard judges each dial again.
        if style_flags & busbar_contract::auth_calls::codes::STYLE_ENDPOINT_FROM_CREDENTIAL != 0
            && provider_cfg.api_key.is_none()
        {
            errors.push(
                coded::config_provider_credential_invalid(format!(
                    "provider '{provider_name}' uses auth: {style} but declares `api_key: none`; that \
                     style signs its request WITH the credential, so there is nothing to declare keyless"
                ))
                .into(),
            );
        }
    }
}

/// ONE PROVIDER'S METADATA POSTURE, owned: the operator's extra `security.blocked_metadata_hosts`
/// beside the built-in denylist. Nothing lifts a refusal: the 1.5.5 carve-outs
/// (`allow_metadata_hosts`, `allow_all_metadata`) are retired (BUSBAR-3136).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetadataPosture {
    /// `security.blocked_metadata_hosts`.
    pub blocked_hosts: Vec<String>,
}

impl MetadataPosture {
    #[must_use]
    pub fn global(cfg: &RootCfg) -> Self {
        Self {
            blocked_hosts: cfg.blocked_metadata_hosts.clone(),
        }
    }

    #[must_use]
    pub fn for_provider(&self, _provider: &crate::config::ResolvedProvider) -> Self {
        self.clone()
    }
}

/// The metadata denylist judged with no carve-out: `url`'s blocked host, if it names one.
fn metadata_blocked(url: &str, blocked: &[String]) -> Option<String> {
    ssrf_blocked_host(url, &[], false, blocked)
}

/// `auth.policy.delegated_mint` (A2). Judged whether or not `enabled`, so a disabled block still
/// carries sane values; the rules that need a working block apply only when it is enabled.
/// An enabled block with no principals is REFUSED (not warned): it would be a switch that grants
/// nothing, which is a config mistake and not a posture. The block's `max_ttl` is clamped at use by
/// `auth.policy.max_ttl`, so it is not refused for exceeding it.
fn validate_delegated_mint(
    cfg: &RootCfg,
    policy: &crate::config::AuthPolicyCfg,
    errors: &mut Vec<String>,
) {
    use crate::config::auth::{DELEGATED_DEPTH_CAP, DELEGATED_TTL_CAP_SECS};
    let block = &policy.delegated_mint;
    let mut refusals: Vec<String> = Vec::new();
    let duration_secs = |label: &str, text: &str, refusals: &mut Vec<String>| {
        crate::config::parse::parse_duration_secs(text)
            .map_err(|e| refusals.push(format!("{label} '{text}' is not a valid duration: {e}")))
            .ok()
    };
    if block.max_depth == 0 || block.max_depth > DELEGATED_DEPTH_CAP {
        refusals.push(format!(
            "auth.policy.delegated_mint.max_depth {} is outside 1..={DELEGATED_DEPTH_CAP}; 1 means \
             a delegate cannot delegate",
            block.max_depth
        ));
    }
    if block.rate.max == 0 {
        refusals.push("auth.policy.delegated_mint.rate.max must be at least 1".into());
    }
    let window = duration_secs(
        "auth.policy.delegated_mint.rate.window",
        &block.rate.window,
        &mut refusals,
    );
    if window == Some(0) {
        refusals.push("auth.policy.delegated_mint.rate.window must be above zero".into());
    }
    if let Some(ttl) = block.max_ttl.as_deref() {
        let secs = duration_secs("auth.policy.delegated_mint.max_ttl", ttl, &mut refusals);
        if secs == Some(0) {
            refusals.push("auth.policy.delegated_mint.max_ttl must be above zero".into());
        } else if secs.is_some_and(|secs| secs > DELEGATED_TTL_CAP_SECS) {
            refusals.push(format!(
                "auth.policy.delegated_mint.max_ttl {ttl} is above the 24h hard cap; a delegate \
                 is short-lived by design"
            ));
        }
    }
    if block.max_ceiling_micros == Some(0) {
        refusals.push("auth.policy.delegated_mint.max_ceiling_micros must be above zero".into());
    }
    if block.enabled {
        if block.max_ttl.is_none() {
            refusals.push(
                "auth.policy.delegated_mint is enabled with no max_ttl; a delegate must be \
                 bounded: set auth.policy.delegated_mint.max_ttl"
                    .into(),
            );
        }
        if block.principals.is_empty() {
            refusals.push(
                "auth.policy.delegated_mint is enabled with empty principals, so nobody may \
                 delegate; list `groups`, `labels` or `ids`, or set `enabled: false`"
                    .into(),
            );
        }
    }
    // resolve keys each written plane bag by the instance name used to open the seat.
    for instance in block.instances.keys() {
        if !cfg.endpoint_resources.contains_key(instance.as_str()) {
            refusals.push(format!(
                "auth.policy.delegated_mint.instances.{instance} names no loaded plane instance; \
                 remove it, or define the instance"
            ));
        }
    }
    errors.extend(
        refusals
            .into_iter()
            .map(|detail| coded::config_auth_policy_invalid(detail).into()),
    );
}

/// `auth.signing_keys_verify_only` (A2 rotation): at most [`VERIFY_ONLY_KEYS_MAX`] references, none equal
/// to `auth.signing_key`, and none at all when `auth.signing_key` is absent (a verify-only key
/// is the older half of a rotation, so there must be a current key to rotate to).
fn validate_verify_only_keys(auth: &crate::config::AuthCfg, errors: &mut Vec<String>) {
    use crate::config::auth::VERIFY_ONLY_KEYS_MAX;
    let keys = &auth.signing_keys_verify_only;
    if keys.is_empty() {
        return;
    }
    let mut refuse = |detail: String| errors.push(coded::config_auth_chain_invalid(detail).into());
    if keys.len() > VERIFY_ONLY_KEYS_MAX {
        refuse(format!(
            "auth.signing_keys_verify_only lists {} keys; at most {VERIFY_ONLY_KEYS_MAX} are \
             allowed. Remove the keys no live delegate was signed with",
            keys.len()
        ));
    }
    match &auth.signing_key {
        None => refuse(
            "auth.signing_keys_verify_only is set but auth.signing_key is absent; a verify-only \
             key is the older half of a rotation, so set auth.signing_key to the current key"
                .into(),
        ),
        Some(current) => {
            for (index, key) in keys.iter().enumerate() {
                if key == current {
                    refuse(format!(
                        "auth.signing_keys_verify_only[{index}] equals auth.signing_key; a \
                         verify-only key must be a different, older key"
                    ));
                }
            }
        }
    }
}

/// Whether a plane grant field (`allowed_<root term>`, on a role binding or a mint ceiling) names a
/// loaded plane's grant: the root term is declared and every kind it grants is a declared kind.
fn plane_grant_declared(field: &str) -> bool {
    crate::governance::plane_grant_kinds(field).is_some_and(|kinds| {
        kinds
            .iter()
            .all(|kind| crate::governance::plane_declares_kind(kind))
    })
}

/// GRANT-SCOPE (architecture rulings 7, deny by default): an `allowed_<kind>s` list is absent or `[]` (none of the
/// kind), `["*"]` (all of it: `governance::mint_policy::GRANT_ALL` as the SOLE member) or names. A `*`
/// beside names, or inside a name, is neither: refused, so no list widens by a stray wildcard.
fn grant_list_refusal(at: &str, list: &[String]) -> Option<String> {
    use crate::governance::mint_policy::GRANT_ALL;
    let all = matches!(list, [only] if only == GRANT_ALL);
    (!all && list.iter().any(|name| name.contains(GRANT_ALL))).then(|| {
        format!(
            "{at}: \"{GRANT_ALL}\" grants every member of the kind and must be the list's only entry \
             (`[\"{GRANT_ALL}\"]`); it is not part of a name and does not combine with names"
        )
    })
}

#[cfg(test)]
fn validate_provider_protocol_with(
    known: &[&str],
    provider_name: &str,
    protocol: &str,
    errors: &mut Vec<String>,
) {
    if known.is_empty() {
        errors.push(coded::config_provider_protocol_unknown(format!(
            "provider '{provider_name}' names protocol '{protocol}', but this build has NO protocol \
             with a wire codec compiled in, so no provider lane can be served"
        )).into());
    } else if !known.contains(&protocol) {
        errors.push(
            coded::config_provider_protocol_unknown(format!(
                "provider '{}' has unknown protocol '{}': must be one of: {}",
                provider_name,
                protocol,
                known.join(", ")
            ))
            .into(),
        );
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/store_required_tests.rs"]
mod store_required_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/literal_store.rs"]
mod literal_store;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/core_reads_no_plane_block.rs"]
mod core_reads_no_plane_block;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/secret_module_config_by_schema.rs"]
mod secret_module_config_by_schema;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/secret_shorthand_declared_tests.rs"]
mod secret_shorthand_declared_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/boot_advice_tests.rs"]
mod boot_advice_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/own_process.rs"]
mod own_process;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/operator_third_party_tests.rs"]
mod operator_third_party_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/instance_id_tests.rs"]
mod instance_id_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/member_tls_anchor_shadow_tests.rs"]
mod member_tls_anchor_shadow_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/plaintext_listener_scope.rs"]
mod plaintext_listener_scope;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/output_gate_tests.rs"]
mod output_gate_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/media_route_hooks_tests.rs"]
mod media_route_hooks_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/rate_card_sums.rs"]
mod rate_card_sums;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/price_optional.rs"]
mod price_optional_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/scoped_units.rs"]
mod scoped_units_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/plugin_breaker.rs"]
mod plugin_breaker_tests;
