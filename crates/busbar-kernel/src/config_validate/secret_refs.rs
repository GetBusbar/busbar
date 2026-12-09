// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::RootCfg;
use busbar_contract::plugin_rows::PluginRows;

/// Enumerate EVERY secret reference in the resolved config as `(what, &SecretRef)`, where `what` is
/// the human-readable config path used in error messages. The SINGLE source of truth for which
/// references are secrets: the structural check in `config_validate`'s cost judgement and the registry-backed
/// module-existence check in `registry_refusal_with` (deferred until the plugin registry exists)
/// both walk this list, so a new secret-bearing field is covered by both the moment it is added here.
///
/// Every secret-bearing config field must be visited by credential validation. A missing reference must fail validation before runtime. Exhaustive typed traversal prevents a field from being silently skipped by a hand-maintained path list.
///
///
///
///
///
///
///
/// TWO LAYERS NOW MAKE OMISSION IMPOSSIBLE RATHER THAN REMEMBERED, because each layer catches a
/// different way of introducing one:
///
/// 1. A NEW FIELD ON A TYPE ALREADY WALKED HERE is a COMPILE ERROR. Every struct below is taken
///    apart with an EXHAUSTIVE destructure and no `..`, the idiom already used by
///    `RootSettings::is_empty` and `config::patch`. Adding a field to `RootCfg`, `TlsCfg`,
///    `AuthCfg`, `AuthChainEntry`, `IdentityProviderCfg` or
///    `ResolvedProvider` fails to build with `E0027 pattern does not mention field` until somebody has
///    decided, here, whether it carries a secret.
/// 2. A NEW SECRET-BEARING TYPE is a TEST failure. The compiler cannot help with a `SecretRef`
///    added to a struct this function never destructures, so
///    `config_validate::tests::secret_ref_coverage` reads the crate's own sources, finds every
///    field anywhere in the tree whose type mentions `SecretRef`, and requires the declaring type to
///    appear in [`SECRET_BEARING_TYPES`] below. A new one fails the test with the type named.
pub(crate) fn secret_refs(cfg: &RootCfg) -> Vec<(String, &crate::config::SecretRef)> {
    walk_secret_refs(cfg, TokenRefs::Every)
}

pub(crate) fn keyless_credential_allowed(what: &str) -> bool {
    what.starts_with("providers.") && what.ends_with(".api_key")
}

pub(crate) fn boot_resolved_secret_refs(cfg: &RootCfg) -> Vec<(String, &crate::config::SecretRef)> {
    walk_secret_refs(cfg, TokenRefs::BootResolved)
}

pub(crate) fn secret_module(registry: &dyn PluginRows, module: &str) -> Result<String, String> {
    secret_module_row(module, registry.resolve(module))
}

fn secret_module_row(
    module: &str,
    row: Option<busbar_contract::plugin_rows::Row>,
) -> Result<String, String> {
    match row {
        Some(p) if p.kind == "secret" => Ok(p.key),
        Some(p) => Err(format!(
            "secrets.{module}: plugin '{}' has kind '{}', not 'secret'; only a kind: secret plugin \
             can back a `secrets:` block entry",
            p.key, p.kind
        )),
        None => Err(format!(
            "secrets.{module}: no loadable `kind: secret` plugin is named or aliased '{module}' \
             (check the spelling against the plugin's manifest name/alias, and that the plugin \
             loaded — see --list-plugins)"
        )),
    }
}

fn checked_reference_result(what: &str, checked: Result<(), Vec<String>>) -> Result<(), String> {
    checked.map_err(|reasons| {
        reasons
            .iter()
            .map(|line| format!("{what}: {line}"))
            .collect::<Vec<_>>()
            .join("\n")
    })
}

fn reference_module_row(
    what: &str,
    module: &str,
    admitted: bool,
    row: Option<busbar_contract::plugin_rows::Row>,
) -> Result<(), String> {
    if admitted {
        return Ok(());
    }
    match row {
        Some(p) if p.kind == "secret" => Ok(()),
        Some(p) => Err(format!(
            "{what} references secret module '{}', but plugin '{}' has kind '{}', not \
                 'secret'; only a `kind: secret` plugin can back a secret reference",
            module, p.key, p.kind
        )),
        None => Err(format!(
            "{what} references secret module '{module}', but no admitted `kind: secret` module \
             is named or aliased '{module}'. Fix the spelling, or install a signed secret module \
             that declares it and admit it (`busbar --list-plugins`)."
        )),
    }
}

pub(crate) fn registry_refusal_with(
    registry: &dyn PluginRows,
    cfg: &RootCfg,
    axis: Option<&dyn busbar_contract::secret::SecretAxis>,
) -> Result<(), String> {
    let grammar = cfg.grammar().map_err(|error| error.0)?;
    for (name, config) in &cfg.secrets {
        if !axis.is_some_and(|a| a.answers(name) || a.answers(&config.module)) {
            secret_module(registry, &config.module)?;
        }
    }
    for (what, r) in secret_refs(cfg) {
        if r.is_none() {
            continue;
        }
        let module = r
            .source_module()
            .expect("non-keyless reference has a source");
        // References name configured instances, including implicit shorthand instances. The
        // read bound each one to its admitted image before parsing references. The live native
        // axis answers instance names; a read-only image axis and the registry answer images.
        let identity = grammar
            .secret_instances
            .get(module)
            .map_or(module, |source| source.identity.as_str());
        if let Some(axis) = axis {
            if axis.answers(module) {
                checked_reference_result(&what, r.check_sources(axis))?;
            } else if let Some(source) = r.source().filter(|_| axis.answers(identity)) {
                checked_reference_result(&what, axis.check(identity, &source.settings))?;
            }
        }
        let admitted = axis.is_some_and(|a| a.answers(module) || a.answers(identity));
        let row = if admitted {
            None
        } else {
            registry.resolve(identity)
        };
        reference_module_row(&what, module, admitted, row)?;
    }
    Ok(())
}

/// Every reference in `refs` that boot would fail to resolve, one line each by config position: the admitted
/// source axis checks the reference (an undeclared secret instance, a malformed source), and a reference an
/// image the loader admitted as resolving offline serves (`env`, `file`) is resolved as boot's step 2a
/// does. Used for the references a plane's registrations state (`upstreams::Declared::secret_refs`),
/// which the root walk never sees.
///
/// `resolver` is the one the caller resolves with: boot passes its own, so a refusal reads as the boot's; `--validate`
/// passes the builtins.
pub fn unresolved_refs<'a>(
    refs: impl IntoIterator<Item = (String, &'a crate::config::SecretRef)>,
    axis: &dyn busbar_contract::secret::SecretAxis,
    resolver: &crate::config::secret::SecretResolver,
) -> Vec<String> {
    let mut out = Vec::new();
    for (what, r) in refs {
        let Some(module) = r.source_module() else {
            continue;
        };
        if axis.answers(module) {
            if let Err(reasons) = r.check_sources(axis) {
                out.extend(reasons.iter().map(|line| format!("{what}: {line}")));
                continue;
            }
        }
        // Config time resolves only what the loader admitted as resolving offline (D_RESOLVES_OFFLINE, accepted
        // only from a signer allowed to state it): the admitted fact, never the arrival (charter rule 8).
        if !axis.resolves_offline(module) {
            continue;
        }
        if let Err(e) =
            resolver.resolve_at_config(r, &busbar_contract::config_time::ConfigScope::config_time())
        {
            out.push(format!("{what}: {e}"));
        }
    }
    out
}

/// `--validate`'s last step: every reference boot resolves whose module the loader admitted as
/// resolving offline (D_RESOLVES_OFFLINE) resolves through the native secret axis (the instances the
/// caller opened for it), naming the first that does not. Any other reference is not resolved here,
/// whatever its image's arrival.
///
/// # Errors
/// The first reference that does not resolve, by its config position.
pub fn builtins_resolve(cfg: &RootCfg) -> Result<(), String> {
    let builtins = crate::config::secret::SecretResolver::builtins_only();
    for (what, r) in boot_resolved_secret_refs(cfg) {
        if !r
            .source_module()
            .is_some_and(crate::config::secret::resolves_offline)
        {
            continue;
        }
        if let Err(e) =
            builtins.resolve_at_config(r, &busbar_contract::config_time::ConfigScope::config_time())
        {
            return Err(format!("{what}: {e}"));
        }
    }
    Ok(())
}

/// Which identity-provider `token:` references a walk reports. See [`boot_resolved_secret_refs`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum TokenRefs {
    /// Every `token:` in the config: on each `identity-providers:` definition and on each resolved
    /// chain entry. The coverage contract — nothing that can hold a secret is skipped.
    Every,
    /// Only the one `token:` boot resolves (the operator credential from the resolved chains).
    BootResolved,
}

fn walk_secret_refs(cfg: &RootCfg, tokens: TokenRefs) -> Vec<(String, &crate::config::SecretRef)> {
    let boot_token = cfg.auth.as_ref().and_then(|auth| auth.operator_token_ref());
    walk_secret_refs_with_boot_token(cfg, tokens, boot_token)
}

fn walk_secret_refs_with_boot_token<'a>(
    cfg: &'a RootCfg,
    tokens: TokenRefs,
    boot_token: Option<&crate::config::SecretRef>,
) -> Vec<(String, &'a crate::config::SecretRef)> {
    let RootCfg {
        login_limits: _,
        grammar: _,
        tls,
        admin_tls,
        listener_acceptances: _,
        auth,
        providers,
        identity_providers,
        operator_overlay_names: _,
        operator_file_defs: _,

        listen: _,
        listen_explicit: _,
        public_url: _,
        log: _,
        admin_listen: _,
        admin_auth: _,
        global_hooks: _,

        groups: _,
        rate_card: _,
        plane_fees: _,
        plane_expected_units: _,
        limits: _,
        blocked_metadata_hosts: _,
        allow_metadata_hosts: _,
        allow_all_metadata: _,
        guard: _,
        outbound_tls: _,
        proxy_resolution: _,

        plane_sections: _,

        store: _,
        secrets: _,
        hooks: _,
        export: _,
        export_defs: _,

        endpoint_resources: _,

        issuer,

        plane_defs,

        min3: _,
        plugin_breakers: _,
    } = cfg;

    let mut refs: Vec<(String, &crate::config::SecretRef)> = Vec::new();

    if let Some(crate::config::CheckedIssuance {
        block: _,
        secret_refs,
    }) = issuer
    {
        refs.extend(secret_refs.iter().map(|(path, key)| (path.clone(), key)));
    }

    for (name, p) in providers {
        let crate::config::ResolvedProvider {
            api_key,

            base_url: _,
            health: _,
            path: _,
            path_base: _,
            token_url: _,
            scope: _,
            subject: _,
            auth: _,
            allow_metadata_hosts: _,
            tls: _,
            table: _,
            base_url_by_operator: _,
        } = p;
        refs.push((format!("providers.{name}.api_key"), api_key));
    }
    push_tls_refs(&mut refs, "tls", tls.as_ref());
    push_tls_refs(&mut refs, "admin_tls", admin_tls.as_ref());

    for (name, def) in identity_providers {
        let crate::config::IdentityProviderCfg {
            token,
            browser_login: _,
            module: _,
            max_admin_scope: _,
            settings: _,
            insecure_transport: _,
            private_reach: _,
            provisioning: _,
            issued_kinds: _,
        } = def;

        if let (Some(tok), TokenRefs::Every) = (token, tokens) {
            refs.push((format!("identity-providers.{name}.token"), tok));
        }
    }

    if let Some(auth) = auth {
        let crate::config::AuthCfg {
            verdict_cache: _,
            one_time_tokens: _,
            outbound: _,
            unknown_key_refresh_s: _,
            require_if_match: _,
            signing_key,
            signing_keys_verify_only,
            chain,
            admin_auth,
            methods: _,

            role_bindings: _,

            key_ttl: _,

            policy: _,
        } = auth;
        if let Some(sk) = signing_key {
            refs.push(("auth.signing_key".to_string(), sk));
        }
        for (i, key) in signing_keys_verify_only.iter().enumerate() {
            refs.push((format!("auth.signing_keys_verify_only[{i}]"), key));
        }

        for (plane, entries) in [("chain", chain), ("admin_auth", admin_auth)] {
            for entry in entries {
                let crate::config::AuthChainEntry {
                    token,
                    name,
                    module: _,
                    max_admin_scope: _,
                    settings: _,
                } = entry;
                if let Some(tok) = token {
                    let reported = match tokens {
                        TokenRefs::Every => true,
                        TokenRefs::BootResolved => boot_token.is_some_and(|b| std::ptr::eq(b, tok)),
                    };
                    if reported {
                        refs.push((format!("auth.{plane}.{name}.token"), tok));
                    }
                }
            }
        }
    }

    for plane_cfg in plane_defs.values() {
        refs.extend(plane_cfg.secret_refs());
    }

    refs
}

fn push_tls_refs<'a>(
    refs: &mut Vec<(String, &'a crate::config::SecretRef)>,
    at: &str,
    tls: Option<&'a crate::config::TlsCfg>,
) {
    let Some(tls) = tls else {
        return;
    };
    let crate::config::TlsCfg {
        cert,
        key,
        client_ca,
        client_auth: _,
    } = tls;
    refs.push((format!("{at}.cert"), cert));
    refs.push((format!("{at}.key"), key));
    if let Some(ca) = client_ca {
        refs.push((format!("{at}.client_ca"), ca));
    }
}

#[cfg(test)]
pub(crate) const SECRET_BEARING_TYPES: &[(&str, SecretBearing)] = &[
    ("TlsCfg", SecretBearing::Walked),
    ("ResolvedProvider", SecretBearing::Walked),
    (
        "ProviderCfg",
        SecretBearing::NotInResolvedConfig(
            "the frozen whole-entry PARSE shape of a provider; it is never part of `RootCfg`. \
             `resolve` lowers a catalog entry and its deployment into `ResolvedProvider`, which IS \
             walked.",
        ),
    ),
    (
        "ProviderCfgCore",
        SecretBearing::NotInResolvedConfig(
            "serde's remote deserialize shape for ProviderCfg; it produces ProviderCfg, which \
             resolve lowers into the walked ResolvedProvider before validation.",
        ),
    ),
    (
        "ProviderDeployCore",
        SecretBearing::NotInResolvedConfig(
            "serde's remote deserialize shape for ProviderDeploy; it produces ProviderDeploy, \
             which resolve lowers into the walked ResolvedProvider before validation.",
        ),
    ),
    ("AuthCfg", SecretBearing::Walked),
    ("AuthChainEntry", SecretBearing::Walked),
    ("IdentityProviderCfg", SecretBearing::Walked),
    ("CheckedIssuance", SecretBearing::Walked),
    (
        "DoorSection",
        SecretBearing::DoorDeclared(
            "the folded door row's section: it holds the references read at its door's declared \
             `settings.` paths and answers them through `PlaneCfg::secret_refs`",
        ),
    ),
    (
        "Bindings",
        SecretBearing::NotInResolvedConfig(
            "MIN-3 (IF §12.7, W0-ABI stub): one plugin instance's bound references, built by the config \
             binder from the instance bag at load. Nothing builds it until W1-K7, which walks it.",
        ),
    ),
    (
        "BootstrapSteps",
        SecretBearing::NotInResolvedConfig(
            "the bootstrap (S5/S6) step owner in busbar::root::min3_boot: `at_rest` is a clone of \
             `auth.signing_key`, copied from `AuthCfg`, which IS walked, so the reference is already \
             enumerated and validated; `BootstrapSteps` is built from a loaded `RootCfg` and is \
             never part of it.",
        ),
    ),
    (
        "DeclaredAuth",
        SecretBearing::NotInResolvedConfig(
            "a runtime CARRIER (upstreams::declared): `Declared::resolve_bindings` builds it at \
             bind time from an `upstreams.<name>.auth` form already parsed into `UpstreamCfg`, \
             copying that form's reference; it is never part of `RootCfg`.",
        ),
    ),
    (
        "StdioCommand",
        SecretBearing::NotInResolvedConfig(
            "MIN-3 (IF §12.1, W0-ABI stub): an `upstreams.<name>` stdio command. It is not part of \
             `RootCfg` until W1-K1/W1-K7 parse upstreams, which walk it then.",
        ),
    ),
    (
        "UpstreamTls",
        SecretBearing::NotInResolvedConfig(
            "MIN-3 (IF §12.1, W0-ABI stub): an `upstreams.<name>.tls` block. It is not part of \
             `RootCfg` until W1-K1/W1-K7 parse upstreams, which walk it then.",
        ),
    ),
    (
        "AsIdentity",
        SecretBearing::NotInResolvedConfig(
            "the `issuer:` block is OPAQUE in `RootCfg`: the kernel hands it to its owner through \
             the seam's `check`, and `busbar-core-oauth2` walks this type with an exhaustive \
             destructure (`config::secret_refs`), so a new secret field there is a compile error.",
        ),
    ),
    (
        "OauthAsCfg",
        SecretBearing::NotInResolvedConfig(
            "the DESERIALIZE-side `issuer:` block. `busbar-core-oauth2` lowers it into \
             `AsIdentity` and walks that, and `resolve` runs that owner check on every \
             `--validate`/boot, so the block is covered without the kernel naming this type.",
        ),
    ),
    (
        "AuthDeployCfg",
        SecretBearing::NotInResolvedConfig(
            "the DESERIALIZE-side `auth:` block. `resolve_auth` lowers it into `AuthCfg`, which IS \
             walked, and every `--validate`/boot check runs against the RESOLVED config.",
        ),
    ),
    (
        "Program",
        SecretBearing::NotInResolvedConfig(
            "a member PROGRAM the host reads off a plane's settings at open and refresh \
             (`busbar_contract::conn::Program`), never a `RootCfg` type. The connector refuses \
             every need that names a program (UNSERVED), so nothing is spawned from it and its \
             `env_refs` are never resolved. A local program's secret environment lives in the \
             stdio upstream's `StdioCommand.env` and is resolved by core at every spawn \
             (`channels::stdio`); one that does not resolve refuses the spawn.",
        ),
    ),
    (
        "ProviderDeploy",
        SecretBearing::NotInResolvedConfig(
            "the DESERIALIZE-side provider entry (providers.yaml). `resolve` lowers it into \
             `ResolvedProvider`, which IS walked.",
        ),
    ),
    (
        "Authoring",
        SecretBearing::NotInResolvedConfig(
            "`busbar_contract::secret_ref::Authoring`, a BORROWED view (`&SecretRef`) of a \
             reference already held by a config type, handed out only for a privileged document \
             operation (52237f7b88); it owns no reference of its own and is never part of `RootCfg`.",
        ),
    ),
    (
        "Document",
        SecretBearing::NotInResolvedConfig(
            "the `#[cfg(test)]` witness document inside `busbar_contract::secret_ref::context`'s \
             own unit tests (3e5b860ca5), exercising owner-declared shorthand at typed fields; a \
             test fixture, never a config type and never part of `RootCfg`.",
        ),
    ),
    (
        "Keyed",
        SecretBearing::NotInResolvedConfig(
            "the `#[cfg(test)]` one-field witness inside `busbar_contract::secret_ref::context`'s \
             `no_inline_scalar_literal_is_ever_echoed` (731504ef39), proving a keyed inline literal \
             is refused without echo; a test fixture, never part of `RootCfg`.",
        ),
    ),
    (
        "Doc",
        SecretBearing::NotInResolvedConfig(
            "the `#[cfg(test)]` witness document inside `busbar_contract::secret_ref::context`'s \
             `a_recording_read_records_reference_and_bag_words` (SECRET-SHORTHAND-BOOT MR-B2), \
             proving a recording read records the words it uses; a test fixture, never part of \
             `RootCfg`.",
        ),
    ),
    (
        "Entry",
        SecretBearing::NotInResolvedConfig(
            "one instance's bindings in the plugin-config binder (`plugin_config::binder`): a \
             runtime carrier built FROM the references the walk already reported (its `secrets` \
             and `RefEntry` rows); never part of `RootCfg`.",
        ),
    ),
    (
        "RefEntry",
        SecretBearing::NotInResolvedConfig(
            "one `Bindings.refs` entry of the plugin-config binder: a runtime carrier built FROM \
             the references the walk already reported, holding the resolved value's digest only; \
             never part of `RootCfg`.",
        ),
    ),
    (
        "World",
        SecretBearing::NotInResolvedConfig(
            "the `#[cfg(test)]` registry fixture in `busbar-kernel::custody`'s own unit tests \
             (bindings, scrub sets, secret sources, audit rows and a clock); a test fixture, \
             never a config type and never part of `RootCfg`.",
        ),
    ),
];

/// How [`secret_refs`] accounts for one secret-bearing type. See [`SECRET_BEARING_TYPES`].
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecretBearing {
    /// Exhaustively destructured by [`secret_refs`], so every one of its `SecretRef` fields reaches
    /// the returned list and a new field is a compile error.
    Walked,
    /// Not reachable from `RootCfg` at all, with the reason it is not.
    ///
    /// Two shapes land here, on either side of the walk. A DESERIALIZE-side config shape that is
    /// LOWERED into a walked type before any validation runs (`OauthAsCfg` -> `AsIdentity`), and a
    /// runtime CARRIER built FROM walked references after the walk has already reported them. Both
    /// are unreachable from `RootCfg`, which is the claim the variant makes and the one the test
    /// checks; each entry's reason says which shape it is and why the references it touches are
    /// covered elsewhere.
    NotInResolvedConfig(&'static str),
    /// A DOOR PLANE'S configuration type: the kernel holds no typed copy of a door's section, so it
    /// never destructures the type; it reads every reference the section holds at the door's
    /// declared secret-reference paths (`PlaneRegistration::secret_refs`), walking the section as
    /// written. The reason names those paths.
    DoorDeclared(&'static str),
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")] // shard c: it installs root metadata through the config tests helper
#[path = "tests/secret_ref_coverage.rs"]
mod secret_ref_coverage;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/central2_secret_module_tests.rs"]
mod central2_secret_module_tests;
