// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::diagnostics::coded;
use std::collections::HashMap;

use serde::{Deserialize, Serialize};

pub mod measurement_rates;
pub mod pricing;
pub mod rate_card;
pub use measurement_rates::PluginRateCards;
pub mod overlay;
pub(crate) mod overlay_native;
mod overlay_store;

pub mod filled;

pub mod groups;

pub mod bootstrap;
pub mod grammar;
mod grammar_fields;

pub mod document_patch;
pub mod named_map;
pub mod open_refusal;
pub mod operator_file;
pub use operator_file::{operator_file_policy, OperatorFileDefs};
pub mod library_view;
pub mod readback;
mod resource_ownership;
pub use resource_ownership::ResourceOwnership;
pub(crate) mod restart;

pub mod parse;

pub mod patch;

pub mod prepass;
pub mod recognizer;
pub mod secret;

pub mod settings_public;

pub(crate) mod generation;
pub mod security_policy;
pub mod transaction;

pub use grammar::{Grammar, GrammarField, GrammarRefusal};
pub use prepass::{deploy_from_deserializer, deploy_from_yaml_str, deploy_from_yaml_value};

pub use groups::GroupCfg;
pub use groups::LimitCfg;
pub use secret::SecretRef;

use crate::config::plane_sections::DeclaredSections;
use crate::diagnostics::{
    diag_warn, CONFIG_ANTIDOWNGRADE_FLOOR_INVALID, CONFIG_FIRSTPARTY_FLOOR_INVALID,
};
use busbar_kernel_ledger::cost::compose_plane_rate_cards;

fn reject_yaml_unsafe_value(var_name: &str, value: &str) -> Result<(), String> {
    if let Some(bad) = value
        .chars()
        .find(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err(format!(
            "environment variable '{var_name}' contains a control character (U+{:04X}) that could \
             inject YAML structure during config interpolation; remove it",
            bad as u32
        ));
    }
    Ok(())
}

/// How [`interpolate_env_with`] treats a `${VAR}` whose environment variable is unset.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EnvSubst {
    /// Boot / reload: an unset variable is a hard error (fail loud — a real deployment must have its
    /// secrets present before it serves traffic).
    Strict,
    /// `busbar --validate`: an unset variable is substituted with a placeholder (its own name) and
    /// recorded, so config STRUCTURE can be validated without secrets present (CI, pre-reload dry runs).
    Lenient,
}

pub fn interpolate_env(s: &str) -> Result<String, String> {
    interpolate_env_with(s, EnvSubst::Strict, &mut Vec::new())
}

struct Occurrence {
    var_name: String,
    real_value: String,
    placeholder: String,
}

/// See [`interpolate_env`]. In [`EnvSubst::Lenient`] mode each unset variable name is pushed into
/// `unset` (first-seen, deduped) and a placeholder substituted; in `Strict` mode `unset` is untouched.
///
/// Two independent layers guard every substituted value against breaking out of the raw YAML text
/// it is spliced into, verbatim, BEFORE parsing:
///
/// 1. [`reject_yaml_unsafe_value`] rejects a NEWLINE (or other YAML-structural control character)
///    in the value outright — cheap, and gives a precise error for that shape.
/// 2. A structural-equivalence check (this function, below): after interpolation, the SAME raw
///    template is interpolated a second time with every `${VAR}` replaced by a unique, YAML-inert
///    placeholder token instead of its real value. Both results are parsed to `busbar_contract::yaml::Value`
///    and their trees are compared for structural equivalence (same map keys, same sequence
///    lengths, same node kind, at every position — NOT scalar leaf values, which are expected and
///    allowed to differ in content and even inferred type). Any difference means a substituted
///    value injected or removed YAML structure — the config would parse into a different SHAPE
///    than the template declares — and interpolation is rejected. This closes injection shapes
///    that need no newline at all (flow-collection `,`/`"`/`'` breakout, anchor/tag games), which
///    (1) alone cannot see.
pub fn interpolate_env_with(
    s: &str,
    mode: EnvSubst,
    unset: &mut Vec<String>,
) -> Result<String, String> {
    interpolate_env_lookup(s, mode, unset, |name| std::env::var(name).ok())
}

/// Interpolate through a caller-owned captured environment, retaining the same
/// scalar and document-shape injection checks as ordinary configuration reads.
pub fn interpolate_env_lookup(
    s: &str,
    mode: EnvSubst,
    unset: &mut Vec<String>,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<String, String> {
    let mut result = String::with_capacity(s.len());
    let mut occurrences: Vec<Occurrence> = Vec::new();
    let mut chars = s.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '$' && chars.peek() == Some(&'{') {
            chars.next();
            let mut var_name = String::new();
            let mut closed = false;
            for ch in chars.by_ref() {
                if ch == '}' {
                    closed = true;
                    break;
                }
                var_name.push(ch);
            }

            if !closed {
                return Err(format!(
                    "unclosed variable reference starting at '${{{var_name}'"
                ));
            }
            if var_name.is_empty() {
                return Err("empty variable name in ${}".into());
            }
            let value = match lookup(&var_name) {
                Some(v) => v,
                None => match mode {
                    EnvSubst::Strict => {
                        return Err(format!("unset environment variable: {}", var_name));
                    }
                    EnvSubst::Lenient => {
                        if !unset.contains(&var_name) {
                            unset.push(var_name.clone());
                        }
                        var_name.clone()
                    }
                },
            };

            reject_yaml_unsafe_value(&var_name, &value)?;
            result.push_str(&value);

            let placeholder = structural_placeholder(occurrences.len());
            occurrences.push(Occurrence {
                var_name,
                real_value: value,
                placeholder,
            });
        } else {
            result.push(ch);
        }
    }

    if !occurrences.is_empty() {
        assert_interpolation_preserves_structure(s, &result, &occurrences)?;
    }

    Ok(result)
}

fn structural_placeholder(occurrence_index: usize) -> String {
    format!("__BUSBAR_INTERP_PLACEHOLDER_{occurrence_index}__")
}

fn splice_occurrences(
    template: &str,
    occurrences: &[Occurrence],
    keep_real: Option<usize>,
) -> String {
    let mut out = String::with_capacity(template.len());
    let mut chars = template.chars().peekable();
    let mut idx = 0usize;
    while let Some(ch) = chars.next() {
        if ch == '$' && chars.peek() == Some(&'{') {
            chars.next();
            for ch in chars.by_ref() {
                if ch == '}' {
                    break;
                }
            }
            let occ = &occurrences[idx];
            if keep_real == Some(idx) {
                out.push_str(&occ.real_value);
            } else {
                out.push_str(&occ.placeholder);
            }
            idx += 1;
        } else {
            out.push(ch);
        }
    }
    out
}

fn assert_interpolation_preserves_structure(
    template: &str,
    real: &str,
    occurrences: &[Occurrence],
) -> Result<(), String> {
    let real_value: busbar_contract::yaml::Value = match busbar_contract::yaml::from_str(real) {
        Ok(v) => v,
        Err(error) => {
            let mut vars: Vec<&str> = occurrences.iter().map(|o| o.var_name.as_str()).collect();
            vars.sort();
            vars.dedup();
            let position = error.location().map_or_else(String::new, |at| {
                format!(" at line {} column {}", at.line(), at.column())
            });
            return Err(format!(
                "could not verify that environment-variable interpolation preserves config \
                 structure: interpolated YAML could not be parsed{position}; inspect variable(s) \
                 {}; refusing to proceed",
                vars.join(", ")
            ));
        }
    };

    let placeholder_text = splice_occurrences(template, occurrences, None);
    let placeholder_value: busbar_contract::yaml::Value =
        match busbar_contract::yaml::from_str(&placeholder_text) {
            Ok(v) => v,
            Err(e) => {
                return Err(format!(
                    "could not verify that environment-variable interpolation preserves config \
                 structure (internal placeholder document failed to parse: {e}); refusing to \
                 proceed"
                ));
            }
        };

    if structural_shapes_match(&real_value, &placeholder_value, 0) {
        let vars: Vec<&str> = occurrences.iter().map(|o| o.var_name.as_str()).collect();
        filled::record(
            &real_value,
            &placeholder_value,
            &vars,
            &structural_placeholder,
        );
        return Ok(());
    }

    let mut culprits: Vec<String> = Vec::new();
    for (i, occ) in occurrences.iter().enumerate() {
        let hybrid_text = splice_occurrences(template, occurrences, Some(i));
        let matches =
            match busbar_contract::yaml::from_str::<busbar_contract::yaml::Value>(&hybrid_text) {
                Ok(hybrid_value) => structural_shapes_match(&hybrid_value, &placeholder_value, 0),
                Err(_) => false,
            };
        if !matches && !culprits.contains(&occ.var_name) {
            culprits.push(occ.var_name.clone());
        }
    }

    if culprits.is_empty() {
        let mut all: Vec<String> = occurrences.iter().map(|o| o.var_name.clone()).collect();
        all.sort();
        all.dedup();
        Err(format!(
            "environment-variable interpolation would change the config's YAML structure (extra \
             or missing key, different sequence length, or different node kind at some position), \
             but no single variable reproduces it in isolation — inspect: {}",
            all.join(", ")
        ))
    } else {
        Err(format!(
            "environment variable(s) {} would change the config's YAML structure when \
             interpolated (extra or missing key, different sequence length, or different node \
             kind) — a substituted value must only ever change a scalar leaf's content, never the \
             document's shape",
            culprits.join(", ")
        ))
    }
}

const MAX_STRUCTURAL_COMPARE_DEPTH: usize = 128;

fn structural_shapes_match(
    a: &busbar_contract::yaml::Value,
    b: &busbar_contract::yaml::Value,
    depth: usize,
) -> bool {
    use busbar_contract::yaml::{MappingExt, Value};
    if depth > MAX_STRUCTURAL_COMPARE_DEPTH {
        return false;
    }
    match (a, b) {
        (Value::Map(ma), Value::Map(mb)) => {
            let mut ka: Vec<String> = ma.iter().map(|(k, _)| mapping_key_repr(k)).collect();
            let mut kb: Vec<String> = mb.iter().map(|(k, _)| mapping_key_repr(k)).collect();
            ka.sort();
            kb.sort();

            if ka != kb {
                return false;
            }
            ma.iter().all(|(k, va)| match mb.get_key(k) {
                Some(vb) => structural_shapes_match(va, vb, depth + 1),
                None => false,
            })
        }
        (Value::Array(sa), Value::Array(sb)) => {
            sa.len() == sb.len()
                && sa
                    .iter()
                    .zip(sb.iter())
                    .all(|(va, vb)| structural_shapes_match(va, vb, depth + 1))
        }
        (Value::Tag(ta, va), Value::Tag(tb, vb)) => {
            ta == tb && structural_shapes_match(va, vb, depth + 1)
        }
        (Value::Map(_), _) | (_, Value::Map(_)) => false,
        (Value::Array(_), _) | (_, Value::Array(_)) => false,
        (Value::Tag(..), _) | (_, Value::Tag(..)) => false,

        _ => true,
    }
}

fn mapping_key_repr(key: &busbar_contract::yaml::Value) -> String {
    match key {
        busbar_contract::yaml::Value::Text(s) => s.clone(),
        other => format!("{other:?}"),
    }
}

/// The resolved providers by name (`RootCfg::providers`).
pub type ResolvedProviders = foldhash::HashMap<String, ResolvedProvider>;

/// The issuer settings block its owner ACCEPTED ([`crate::issuer::seam::IssuerSeam::check`]), carried
/// by `RootCfg`: the opaque block itself and the secret references the owner listed in it.
/// `resolve` makes one only from a block that passed.
#[derive(Debug)]
pub struct CheckedIssuance {
    pub block: busbar_contract::yaml::Value,
    pub secret_refs: Vec<(String, SecretRef)>,
}

/// The fully-resolved runtime config. NOT deserialized from YAML: the on-disk shape is `DeployCfg`
/// (+ provider definitions), and `RootCfg` is constructed exclusively by [`resolve`]. It therefore
/// carries no `Deserialize` derive and no field-level serde defaults — those would be inert, and
/// implying a YAML parse path here would mislead a reader into reasoning about defaults that never
/// fire.
#[derive()]
pub struct RootCfg {
    pub listen: String,
    /// Whether the operator supplied the legacy data bind, including its default address.
    pub listen_explicit: bool,
    /// busbar's PUBLIC base URL (top-level `public_url:`). The externally-reachable origin used to
    /// build `/auth/token` links AND shown to devs as the `base_url` they point BYOK clients at (no
    /// `/v1` suffix — clients append their own). Absent ⇒ no hosted-login/token links can be built.
    /// Validated (absolute https; loopback http allowed; no path/query, no cloud-metadata host).
    pub public_url: Option<String>,
    /// The console log filter as written (top-level `log:`), unparsed: the generation carries it
    /// and `observability` judges and installs it when the generation is published.
    pub log: Option<String>,
    /// The VALIDATED per-plane endpoint resources, keyed by the owning plane's CONFIG SECTION and
    /// each type-erased as `Arc<dyn Any>`. Empty when no endpoint plane is configured. Each is lowered
    /// and refused at boot by that plane's `lower_endpoint` seam hook, so core names no plane resource
    /// type and nothing downstream re-parses the canonical URI or re-derives the mount path. The
    /// plane's own module downcasts its entry back to its concrete resource; read it via
    /// [`RootCfg::endpoint_resource`] keyed by the plane's config section — never a per-plane field.
    ///
    /// A plane section the kernel carries RAW ([`DeployCfg::instance_sections`] — a plane with no typed
    /// grammar of its own, such as one that states itself over the C ABI) is its plane's resource too,
    /// as `(section, value)`: its plane's `build` reads it through the same `BuildCtx::endpoint_slot`.
    pub endpoint_resources:
        std::collections::HashMap<&'static str, std::sync::Arc<dyn std::any::Any + Send + Sync>>,
    /// The `issuer:` block, OPAQUE to the kernel, or `None` when this deployment is not an
    /// authorization server. It was handed to its owner (`issuer::seam::IssuerSeam::check`) and
    /// accepted by `resolve`, so a value here is a block the owner has already validated, with the
    /// secret references the owner listed in it.
    pub issuer: Option<CheckedIssuance>,
    /// EVERY REGISTERED PLANE'S DECLARED SECTION this document writes, by config section, carried
    /// through `resolve` VERBATIM.
    ///
    /// Verbatim on purpose: this is operator intent, and the only derivation that
    /// happens to it is building the plane's own snapshot, which is a separate value with its own
    /// generation. Lowering it here would give a registry two representations that could disagree
    /// about what the operator approved — precisely the disagreement the trust lifecycle removes by
    /// DERIVING state from intent-versus-observation instead of storing it.
    pub plane_defs: std::collections::BTreeMap<
        &'static str,
        Box<dyn busbar_kernel::config::plane_sections::PlaneCfg>,
    >,
    /// Optional native inbound TLS. `None` ⇒ plain HTTP (today's path, byte-for-byte).
    pub tls: Option<TlsCfg>,
    /// Separate admin listen address — the admin API is served ONLY here, never on the data
    /// listener. Defaults to loopback (`127.0.0.1:8081`).
    pub admin_listen: String,
    /// TLS/mTLS for the admin listener (only meaningful with `admin_listen`).
    pub admin_tls: Option<TlsCfg>,
    /// The root listeners' plaintext acceptances (`listen_insecure_transport`,
    /// `admin_listen_insecure_transport`), judged at resolve; validation refuses a listener with neither
    /// TLS nor its acceptance (#359 SEC-L1).
    pub listener_acceptances: listener_acceptance::ListenerAcceptances,
    pub auth: Option<AuthCfg>,
    /// The resolved providers: each catalog definition merged with its deployment, the kernel-owned
    /// keys typed and the plane's an opaque table ([`ResolvedProvider`]).
    pub providers: ResolvedProviders,
    /// The RUNTIME hook registry, LOWERED by `resolve` from the top-level `hooks:` NAMED-DEFINITION
    /// map (1.5.3: [`DeployCfg::hooks`] — a hook is DEFINED once and REFERENCED by bare name from
    /// `<plane>.hooks:` / `<plane>.<set>.hooks:`). Admin-registered hooks land here too.
    pub hooks: HashMap<String, HookCfg>,
    /// The ADMIN auth chain module names (from `auth.admin_auth:`, in order) gating
    /// `/api/v1/admin/*`. Default: the operator credential (`default_admin_auth_names`). `[]` = OPEN
    /// admin (dev only; loud boot warning).
    pub admin_auth: Vec<String>,
    /// The top-level `groups:` limit tree.
    pub groups: std::collections::BTreeMap<String, GroupCfg>,
    /// THE CORE PRICE TABLE: every plane's own rate card (its block's `rate_card`, lifted into
    /// [`DeployCfg::plane_rate_cards`]) composed under plane-qualified lanes
    /// (`busbar_kernel_ledger::cost::compose_plane_rate_cards`), the lanes the provider catalog qualifies its
    /// members by. `None`: no plane writes a rate card (usage pricing off). There is no flat root rate card.
    pub rate_card: Option<std::collections::BTreeMap<String, RateEntryCfg>>,
    /// Every other plane's own fees, by plane registry key. See `DeployCfg::plane_fees`.
    pub plane_fees: PlaneFeesMap,
    /// Every plane's `expected_units` ([`PlaneExpectedUnits`]), by instance name. See
    /// `DeployCfg::plane_expected_units`.
    pub plane_expected_units: PlaneExpectedUnits,
    /// The `store:` block as configured; `None` = the block was ABSENT: no store (UD-09, config is
    /// literal), and every feature that keeps records is refused by name at `--validate` and boot.
    pub store: Option<StoreCfg>,
    /// Module-level `open()` config for `kind: secret` plugins, keyed by module name (the top-level
    /// `secrets:` block). Empty = every secret plugin opens with `{}` (the prior behavior). The
    /// built-in `env` / `file` modules take no config and must not appear here.
    pub secrets: std::collections::BTreeMap<String, SecretModuleCfg>,
    /// Names of hooks that fire on EVERY walk of every plane, in order: core's every-walk attach, fed
    /// only by the admin overlay's `global_hooks` ([`overlay`]). There is no config-facing key: a
    /// plane block's own section `hooks` fire on that plane's walks.
    pub global_hooks: Vec<String>,
    /// Operator-supplied additions to the hardcoded cloud-metadata denylist (see
    /// [`SecurityCfg::blocked_metadata_hosts`]). Resolved from `DeployCfg.security`; empty when no
    /// `security:` block is present. Threaded into `config_validate::validate` so a provider
    /// `base_url` (and any path-override composition) targeting one of these hosts is rejected at
    /// boot unless that host is carved out by an allow-override.
    pub blocked_metadata_hosts: Vec<String>,
    /// Global SURGICAL allow-override: cloud-metadata hosts/IPs to UNBLOCK for ALL providers
    /// (`security.allow_metadata_hosts`). Unioned with each provider's own `allow_metadata_hosts`
    /// when the guard runs; a host on the denylist is permitted iff it appears in this union (or
    /// `allow_all_metadata` is set). Matched with the same canonicalization as the block check (an IP
    /// entry unblocks all its spellings). Default empty.
    pub allow_metadata_hosts: Vec<String>,
    /// Nuclear override (`security.allow_all_metadata`): when true the metadata SSRF guard is fully
    /// DISABLED — every cloud-metadata endpoint is reachable by every provider. Logs a startup WARN.
    /// Default false.
    pub allow_all_metadata: bool,
    /// The `outbound` destination-guard keys, as written ([`RootCfg::destinations`] adds the rest).
    pub guard: Destinations,
    /// `outbound.tls`, the outbound TLS trust store, as written (the connector validates and
    /// builds it at boot).
    pub outbound_tls: tls::OutboundTlsCfg,
    /// `outbound.proxy_resolution`.
    pub proxy_resolution: tls::ProxyResolution,
    /// The credential sign-in attempt limiter's resolved policy (`auth.login_limits`, the
    /// providers' `browser_login` overrides, `client_address`).
    pub login_limits: crate::auth::login_limits::LoginLimitsPolicy,
    /// Fully-resolved operational limits ("NEVER CODED CAPS"), projected from the `limits:` /
    /// `observability:` / `governance:` / `metrics:` / `health:` / `routing:` config sections. Every
    /// value defaults to its historical hardcoded const, so an all-default config is unchanged. Read
    /// by `config_validate::validate`, threaded into the store/client/TLS/App at startup, and
    /// installed into the process-wide `crate::limits` statics for the deep call-stack use sites.
    pub limits: LimitsResolved,
    /// The resolved `export:` block — the built-in observability exporters. Default
    /// (all-`None`) ⇒ collection inert. Read at App construction to install the recorder + build the
    /// `/metrics` plugin route of the metrics exporter and to configure the request-log sinks.
    pub export: ExportCfg,
    /// The `identity-providers:` NAMED-DEFINITION map, carried through resolve VERBATIM (the
    /// EFFECTIVE map: base `config.yaml` + the overlay's API-applied entries, merged pre-resolve).
    /// `auth`/`admin_auth` above are the RESOLVED projection of it; this is the definition surface
    /// the admin API reads and rewrites (`GET/PUT/PATCH/DELETE /identity-providers/{name}`).
    pub identity_providers: IdentityProviders,
    /// The `identity-providers` names whose operator-backed definition the admin overlay holds
    /// rather than the base file: provenance for the operator file policy (OPERATOR-FROM-ADMITTED-AUTH
    /// §3.5). Filled where the overlay's named maps are applied; refused by `config_validate`.
    pub operator_overlay_names: Vec<String>,
    /// The base file's operator-backed definitions this candidate is held to (§3.6.1): set by a
    /// disk read (boot, reload) and, to the running generation's, for every body-read candidate.
    /// When set, `config_validate` refuses any difference; the built `App` keeps it.
    pub operator_file_defs: Option<std::sync::Arc<OperatorFileDefs>>,
    /// The `export:` NAMED-DEFINITION map, carried through resolve VERBATIM — the definition twin of
    /// the typed `export` projection above, for the same reason `identity_providers` is carried:
    /// the admin API serves DEFINITIONS, not the lowered per-module runtime shape.
    pub export_defs: ExportDefs,
    /// LAW 7 — the plane config sections this config writes content into (the deletion gate's
    /// `is_present()`). A linked plane whose section is absent hydrates, starts, builds and serves
    /// nothing; see `state::App::plane_configured`.
    pub plane_sections: std::collections::BTreeSet<&'static str>,
    /// The grammar the deployment document was read under, copied by [`resolve`]: what every
    /// check of this configuration reads its secret shorthand by. Never persisted.
    pub grammar: grammar::GrammarField,
    /// The MIN-3 keys (`upstreams`, `routes`, per-instance `limits` and `insecure_transport`, `provisioning`;
    /// ABI-MIN3-INTERFACE §12), parsed in [`resolve`] through [`min3::parse_min3`].
    pub min3: min3::Min3Config,
    /// Every plugin instance's breaker cell configuration, resolved in [`resolve`] from
    /// `plugins.breakers` over each kind's default for the instances a config section names, with
    /// every block as written: the composition root judges each name over the instances it opens
    /// and builds each instance's cell from that judgement ([`judge_plugin_breakers`]).
    pub plugin_breakers: PluginBreakers,
}

impl RootCfg {
    /// The grammar this configuration was read under; refused if it was decoded without one.
    pub fn grammar(&self) -> Result<&grammar::Grammar, grammar::GrammarRefusal> {
        self.grammar.get()
    }

    pub fn endpoint_resource(
        &self,
        section: &str,
    ) -> Option<std::sync::Arc<dyn std::any::Any + Send + Sync>> {
        self.endpoint_resources.get(section).cloned()
    }

    /// Each recognized plane section by instance name, as the recognizer carried it (raw, with the
    /// core-owned pricing words lifted off).
    pub fn instance_sections(
        &self,
    ) -> std::collections::BTreeMap<&'static str, busbar_contract::yaml::Value> {
        self.endpoint_resources
            .values()
            .filter_map(|r| r.downcast_ref::<(&'static str, busbar_contract::yaml::Value)>())
            .filter(|(_, v)| !v.is_null())
            .map(|(k, v)| (*k, v.clone()))
            .collect()
    }
}

pub use busbar_kernel::config::sections::TlsCfg;

pub use busbar_kernel::config::auth::{
    builtin_identity_providers, is_builtin_identity_module, names_operator, operator_module,
    operator_principal_id, operator_provider,
};

pub use busbar_kernel::config::auth::{
    AuthCfg, AuthChainEntry, AuthDeployCfg, AuthMethodCfg, AuthMethods, AuthPolicyCfg, BindingMode,
    BrowserLoginCfg, DelegatedInstanceCfg, DelegatedMintCfg, DelegatedPrincipalsCfg,
    DelegatedRateCfg, GlobalLimitCfg, IdentityProviderCfg, IdentityProviders, LoginLimitCfg,
    LoginLimitsCfg, MintCeilingCfg, RoleBindingCfg, RoleBindings, SourceLimitCfg, VerbGrant,
    ALL_ADMIN_VERBS, DEFAULT_MAX_ADMIN_SCOPE, KEYS_MODULE,
};

pub fn validate_token_placement(name: &str, module: &str, has_token: bool) -> Result<(), String> {
    let op = operator_provider();
    if has_token && !op.is_empty() && !names_operator(module) {
        return Err(busbar_kernel_identity::operator::misplaced_definition_token(op, name, module));
    }
    Ok(())
}

pub fn resolve_auth(
    auth: &AuthDeployCfg,
    providers: &IdentityProviders,
    errors: &mut Vec<String>,
) -> AuthCfg {
    use crate::auth::native_chain::ANONYMOUS as ANONYMOUS_MEMBER;
    // The word is the built-in member's: no definition may answer to it (by name or by module),
    // or its principals would earn the open relay's binding.
    for (name, def) in providers {
        if name == ANONYMOUS_MEMBER || def.module.trim() == ANONYMOUS_MEMBER {
            errors.push(
                coded::config_auth_chain_invalid(format!(
                    "identity-providers.{name}: `{ANONYMOUS_MEMBER}` is the built-in auth.chain \
                     member for callers that present no credential; no identity provider may be \
                     named or be a module called `{ANONYMOUS_MEMBER}`. Write `{ANONYMOUS_MEMBER}` \
                     in auth.chain and grant it under role_bindings.{ANONYMOUS_MEMBER}."
                ))
                .into(),
            );
        }
        // The issued credentials' reserved provider name: a provider answering to it would earn
        // the scopes bound under `role_bindings.<issuer>`.
        let issued = crate::auth::native_chain::ISSUED;
        if name == issued || def.module.trim() == issued {
            errors.push(
                coded::config_auth_chain_invalid(format!(
                    "identity-providers.{name}: `{issued}` is the reserved provider name of the \
                     credentials core's issuer issues (their scopes are bound under \
                     role_bindings.{issued}); no identity provider may be named or be a module \
                     called `{issued}`. Name `keys` in auth.chain to admit those credentials."
                ))
                .into(),
            );
        }
    }
    let mut resolve_one = |plane: &str, name: &String| -> AuthChainEntry {
        match providers.get(name) {
            Some(def) => {
                let module = def.module.trim().to_string();
                if module.is_empty() {
                    errors.push(
                        coded::config_auth_chain_invalid(format!(
                            "identity-providers.{name}.module must be a non-empty module name"
                        ))
                        .into(),
                    );
                }
                if let Err(e) = validate_token_placement(name, &module, def.token.is_some()) {
                    errors.push(coded::config_auth_policy_invalid(e).into());
                }
                let max_admin_scope = def.max_admin_scope.clone().or_else(|| {
                    (!names_operator(&module)).then(|| DEFAULT_MAX_ADMIN_SCOPE.to_string())
                });
                AuthChainEntry {
                    name: name.clone(),
                    module,
                    max_admin_scope,
                    token: def.token.clone(),
                    settings: def.settings.clone(),
                }
            }

            // The admin default with no operator row bound: config_validate refuses it with its own
            // remedy (`no_default_admin_chain`), never as an undefined reference and never by
            // dropping it into the empty (open) chain.
            None if plane == "admin_auth" && name.trim().is_empty() => {
                AuthChainEntry::bare(name.clone())
            }
            None if builtin_identity_providers().contains(&name.as_str()) => {
                AuthChainEntry::bare(name.clone())
            }
            // INB-009: the built-in member `anonymous` (a caller presenting no credential) is
            // accepted only where the operator writes it in the data chain; what it reaches is
            // what `role_bindings.anonymous` grants. The admin API never admits it.
            None if name == ANONYMOUS_MEMBER && plane == "chain" => {
                AuthChainEntry::bare(name.clone())
            }
            None if name == ANONYMOUS_MEMBER => {
                errors.push(
                    coded::config_auth_chain_invalid(format!(
                        "auth.{plane} names `{ANONYMOUS_MEMBER}`: the admin API never admits a \
                         caller that presents no credential. `{ANONYMOUS_MEMBER}` is a member of \
                         `auth.chain` only."
                    ))
                    .into(),
                );
                AuthChainEntry::bare(name.clone())
            }
            None => {
                errors.push(
                    coded::config_auth_chain_invalid(format!(
                        "auth.{plane} references '{name}', which is not defined in \
                     `identity-providers:` (and is not a built-in: {}). Define it, or reference a \
                     built-in by its bare name.",
                        builtin_identity_providers().join(" / ")
                    ))
                    .into(),
                );
                AuthChainEntry::bare(name.clone())
            }
        }
    };

    let chain = auth
        .chain
        .iter()
        .map(|n| resolve_one("chain", n))
        .collect::<Vec<_>>();
    let admin_auth = auth
        .admin_auth
        .iter()
        .map(|n| resolve_one("admin_auth", n))
        .collect::<Vec<_>>();

    let methods: AuthMethods = providers
        .iter()
        .filter(|(_, def)| !is_builtin_identity_module(def.module.trim()))
        .map(|(name, def)| {
            (
                name.clone(),
                AuthMethodCfg {
                    module: def.module.trim().to_string(),
                    browser_login: def.browser_login.clone(),
                    settings: def.settings.clone(),
                },
            )
        })
        .collect();

    AuthCfg {
        verdict_cache: auth.verdict_cache,
        one_time_tokens: auth.one_time_tokens,
        outbound: auth.outbound,
        unknown_key_refresh_s: auth.unknown_key_refresh_s,
        require_if_match: auth.require_if_match,
        signing_key: auth.signing_key.clone(),
        signing_keys_verify_only: auth.signing_keys_verify_only.clone(),
        chain,
        admin_auth,
        role_bindings: auth.role_bindings.clone(),
        methods,
        key_ttl: auth.key_ttl.clone(),
        policy: auth.policy.clone(),
    }
}

/// Preserve the current reader's error; historical guidance belongs to normalization.
pub fn augment_config_error(err: impl std::fmt::Display) -> String {
    err.to_string()
}

pub use busbar_kernel::config::providers::{
    HealthCfg, HealthMode, ProviderCfg, ProviderDef, ProviderDeploy, ProviderTable,
    ResolvedProvider,
};

pub use busbar_kernel::config::hooks::{
    caller_in_hook_groups, default_on_error, default_policy_timeout_ms, is_reserved_hook_name,
    on_error_terminal, HookCfg, HookDefCfg, HookDefs, HookKind, HookStage, OnErrorCfg,
    PromptAccess, UserAccess, ALL_HOOK_STAGES, CORE_HOOK_PHASES, DEFAULT_OUTPUT_WINDOW_BYTES,
    DEFAULT_POLICY_TIMEOUT_MS, FROZEN_HOOK_NAME_WORD_SPACE, ON_ERROR_FIRST, ON_ERROR_NOTHING,
    ON_ERROR_REJECT, ON_ERROR_WEIGHTED, RESERVED_HOOK_NAMES,
};
pub use busbar_kernel::config::sets::{
    default_consecutive_n, default_cooldown, default_failover_timeout, default_max_cooldown,
    default_max_hops, default_min_requests, default_threshold, default_trip_mode, default_weight,
    default_window_secs, is_strategy_name, parse_strategy, AffinityCfg, AffinityMode, BreakerCfg,
    BreakerTripConfig, BreakerTripMode, FailoverCfg, MemberSetPolicy, OnExhausted, OnExhaustedCfg,
    PluginBreakerCfg, PluginBreakerTripCfg, PluginBreakers, DEFAULT_BREAKER_BASE_COOLDOWN_SECS,
    DEFAULT_BREAKER_CONSECUTIVE_N, DEFAULT_BREAKER_MAX_COOLDOWN_SECS, DEFAULT_BREAKER_MIN_REQUESTS,
    DEFAULT_BREAKER_THRESHOLD, DEFAULT_BREAKER_WINDOW_SECS, STRATEGY_CHEAPEST, STRATEGY_FASTEST,
    STRATEGY_LEAST_BUSY, STRATEGY_USAGE,
};

pub use busbar_kernel::config::sets::{
    DEFAULT_FAILOVER_CAP, DEFAULT_FAILOVER_DEADLINE_SECS, MAX_FAILOVER_DEADLINE_SECS,
};

pub use busbar_kernel::config::auth::{default_admin_auth, default_admin_auth_names};

pub fn combine_hook_refs(section: &[String], entity: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(section.len() + entity.len());
    for name in section.iter().chain(entity.iter()) {
        if !out.iter().any(|existing| existing == name) {
            out.push(name.clone());
        }
    }
    out
}

pub fn entity_only_hook_refs(section: &[String], entity: &[String]) -> Vec<String> {
    combine_hook_refs(section, entity)
        .into_iter()
        .skip(combine_hook_refs(section, &[]).len())
        .collect()
}

pub use busbar_kernel::config::sections::{DEFAULT_ADMIN_LISTEN_ADDR, DEFAULT_LISTEN_ADDR};

fn default_listen() -> String {
    DEFAULT_LISTEN_ADDR.into()
}

fn default_admin_listen() -> String {
    DEFAULT_ADMIN_LISTEN_ADDR.into()
}

fn default_admin_require_mtls() -> bool {
    true
}

/// Whether the admin listener at `addr` binds only to loopback, for the admin mTLS rule (BUSBAR-3130):
/// judged on the literal socket address it binds, `ip:port` with the ip in 127.0.0.0/8 or `::1`. Never a
/// host name: the binder (`tokio::net::TcpListener::bind`) resolves a name through the system resolver
/// when it binds, so a name's spelling (`localhost` included) proves nothing about where it binds.
#[must_use]
pub fn bind_is_loopback(addr: &str) -> bool {
    addr.parse::<std::net::SocketAddr>()
        .is_ok_and(|at| at.ip().is_loopback())
}

pub type PlaneRateCards =
    std::collections::BTreeMap<String, std::collections::BTreeMap<String, RateEntryCfg>>;

pub type PlaneFeesMap = std::collections::BTreeMap<String, busbar_kernel_ledger::cost::PlaneFees>;

/// SDK rc.2 (money ruling): each plane section's `expected_units` (the operator's expectation per request of each
/// ledger thing the plane declares), by instance name: lifted off the section like its fees and handed to the
/// plane's port at open (`InstanceSpec::expected_units`). The plane states no expectation.
pub type PlaneExpectedUnits =
    std::collections::BTreeMap<String, std::collections::BTreeMap<String, f64>>;

/// Each plane section's `insecure_transport` as written, by instance name: lifted off the section by
/// the pre-pass and judged by [`min3::parse_min3`] with every other kind's.
pub type PlaneInsecureTransport = std::collections::BTreeMap<String, busbar_contract::yaml::Value>;

/// Each plane section's `routes` as written, by instance name: core's per-route operator keys
/// (IF §12.11 `routes.<id>.auth_instances`), lifted off the section by the pre-pass so the plane never
/// sees them, and judged by [`min3::parse_min3`].
pub type PlaneRoutes = std::collections::BTreeMap<String, busbar_contract::yaml::Value>;

/// Each plane section's top-level core words as written, by instance name: its `hooks`,
/// `upstream_credentials`, `usage_observations` and `work`
/// ([`prepass::PLANE_SECTION_CORE_WORDS`]), each a mapping of the words the section wrote. Lifted off
/// the section by the pre-pass so the plane never sees them (ARCH-PLAN D1); core reads them through
/// `DeployCfg::core_sections`.
pub type PlaneReserved = std::collections::BTreeMap<String, busbar_contract::yaml::Value>;

/// Each registration's own `hooks:` attach list, by instance name and then `<term>/<member>`
/// ([`min3::RegistrationHooks`]): lifted off every registration at the pointers the plane declares
/// (`D_UPSTREAM_PATH`) by the pre-pass, so the plane never sees the word, and judged by [`resolve`]
/// against the top-level `hooks:` map like the block's section-level `hooks`.
pub type PlaneRegistrationHooks = std::collections::BTreeMap<&'static str, min3::RegistrationHooks>;

/// A plane section's reserved `fees:` (#44: `{ per_request | per_session }`), in minor units; an
/// absent key is a fee of 0. Never rounded, never divided — each is one flat fee per unit.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PlaneFeesCfg {
    /// Charged once per billable request of the plane.
    pub per_request: u32,
    /// Charged once per session the plane opens.
    pub per_session: u32,
}

/// config.yaml's top-level keys in the order the schema declares them (`DeployCfg`'s fields, as the
/// derived reader names them). The one-time upgrade places a top-level key it adds after the
/// schema's preceding key (MIGRATE-ON-BOOT §A7 "Authored text").
#[must_use]
pub fn document_keys() -> &'static [&'static str] {
    grammar_fields::struct_keys(DeployCfg::deserialize)
}

/// Deployment configuration - operator-owned config.yaml structure.
///
/// The derived reader is the inherent `DeployCfg::deserialize` (the document body). A configuration
/// reader reads it under its read's grammar ([`deploy_from_deserializer`]); the `Deserialize` trait
/// reads canonical references only and leaves [`DeployCfg::grammar`] unbound (`prepass`).
#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct DeployCfg {
    /// Set by the document reader when the operator supplies a listen address.
    #[serde(skip)]
    pub listen_explicit: bool,
    /// Exact consumed operator-source binding for indexed admin writes; never wire config.
    #[serde(skip)]
    pub document_source_fingerprints: Option<document_patch::SourceFingerprints>,
    /// The `identity-providers` names the admin overlay applied with an operator-backed definition
    /// (`overlay::apply_named_maps_to_deploy`): carried to [`RootCfg::operator_overlay_names`].
    #[serde(skip)]
    pub operator_overlay_names: Vec<String>,
    /// The root listener acceptances an overlay `tls` superseded ([`listener_acceptance::supersede`]),
    /// carried to [`RootCfg::listener_acceptances`] so the boot warns they can be removed.
    #[serde(skip)]
    pub inert_listener_acceptances: Vec<&'static str>,
    /// The grammar this document was read under ([`deploy_from_deserializer`]); `Unbound` when it was decoded
    /// some other way, which refuses wherever the grammar is needed. Never on the wire.
    #[serde(skip)]
    pub grammar: grammar::GrammarField,
    /// The config stamp, config.yaml's first key (`config_version: 1`, MIGRATE-ON-BOOT r42 §3):
    /// the format this file is in, written once by the boot's upgrade of a 1.5.x file. The gateway
    /// reads it before this parse (`root/migrate.rs`) and refuses any value other than the current
    /// one there; here it is admitted and carried, never interpreted.
    #[serde(default)]
    pub config_version: Option<u64>,
    #[serde(default = "default_listen")]
    pub listen: String,
    /// busbar's PUBLIC base URL (top-level `public_url:`) — see [`RootCfg::public_url`]. Absent by
    /// default; required once a `browser_login` method or `/auth/token` link generation is in play.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Optional native inbound TLS / mTLS. Absent ⇒ the unencrypted transport (unchanged default).
    #[serde(default)]
    pub tls: Option<TlsCfg>,
    /// The data listener's explicit, audited plaintext acceptance (#359 SEC-L1): required when `tls` is
    /// absent, refused beside it. File-only; see [`listener_acceptance`].
    #[serde(default, deserialize_with = "busbar_contract::yaml::untyped_option")]
    pub listen_insecure_transport: Option<busbar_contract::yaml::Value>,
    /// SEPARATE listen address for the management surface (`/api/v1/admin/*`). That surface ALWAYS
    /// runs here and is NEVER mounted on the data `listen` — it stays isolated so it can carry its
    /// own TLS/mTLS, bind, and firewall posture independent of the data plane's own traffic. Defaults
    /// to loopback (`127.0.0.1:8081`); set an exposed address (+ `admin_tls`) to manage off-host.
    #[serde(default = "default_admin_listen")]
    pub admin_listen: String,
    /// Config-MANAGEMENT policy (`config:` block, 1.5.3): whether the admin API may mutate config and
    /// WHERE those changes persist. Absent ⇒ durable-by-default (mutable + a file overlay next to
    /// config.yaml). See [`ConfigMgmtCfg`].
    #[serde(default)]
    pub config: ConfigMgmtCfg,
    /// Optional pointer to the providers CATALOG file (`providers_file:`, 1.5.3). Relative paths
    /// resolve against the config.yaml directory. Absent ⇒ `providers.yaml` next to the resolved
    /// config.yaml. The `--providers <path>` CLI flag overrides this (1.6.0). The two-file arrangement is
    /// preserved: this names the vetted, shippable catalog that config.yaml's `providers:` map
    /// references.
    #[serde(default)]
    pub providers_file: Option<String>,
    /// The console log filter (top-level `log:`): one level, or comma-separated `target=level`
    /// directives with at most one bare level ([`crate::observability::console_filter`]). Absent
    /// ⇒ `info`. Reloadable: an apply or reload that changes it takes effect without a restart;
    /// the `--log <filter>` flag overrides it for one run. A value that is not a filter warns and
    /// keeps the filter in force (`info` at boot); it never refuses the configuration.
    #[serde(default)]
    pub log: Option<String>,
    /// `issuer:` — busbar AS an authorization server, for the deployment that has no
    /// identity provider (or has one that will not do dynamic registration). ABSENT BY DEFAULT, and
    /// absent means nothing is built: see `crate::issuer`.
    #[serde(default, deserialize_with = "busbar_contract::yaml::untyped_option")]
    pub issuer: Option<busbar_contract::yaml::Value>,
    /// TLS/mTLS for the management-surface listener (only meaningful with `admin_listen`). Its own
    /// cert + optional `client_ca_file`, so the management surface can require client certificates
    /// without forcing them on data-plane clients. A network-exposed `admin_listen` REQUIRES
    /// `client_ca_file` here unless `admin_require_mtls: false`.
    #[serde(default)]
    pub admin_tls: Option<TlsCfg>,
    /// The admin listener's explicit, audited plaintext acceptance (#359 SEC-L1): required when
    /// `admin_tls` is absent, refused beside it. File-only; see [`listener_acceptance`].
    #[serde(default, deserialize_with = "busbar_contract::yaml::untyped_option")]
    pub admin_listen_insecure_transport: Option<busbar_contract::yaml::Value>,
    /// TOP-LEVEL boot-policy flag: does a network-exposed management surface REQUIRE mTLS?
    /// `true` (the DEFAULT) ⇒ a non-loopback `admin_listen` without `admin_tls.client_ca` REFUSES to
    /// boot. `false` ⇒ the operator deliberately accepts a token-only management surface on an
    /// exposed address (mTLS terminated upstream by a mesh). Loopback binds are exempt either way.
    ///
    /// 1.5.3 BREAKING: this INVERTS and replaces the retired `admin_insecure:` boolean, so the safe
    /// posture is what an omitted key gives you. It lives at the TOP LEVEL, not under `admin_tls:`,
    /// precisely because the mesh case has NO `admin_tls` block at all — nesting it would make the
    /// waiver unreachable for the deployment that needs it. It is NOT redundant with
    /// `admin_tls.client_ca`: that says "here is the CA", this says "an exposed plane must have one".
    #[serde(default = "default_admin_require_mtls")]
    pub admin_require_mtls: bool,
    /// Authentication providers and token minting policy.
    #[serde(default)]
    pub auth: Option<AuthDeployCfg>,
    /// The top-level `identity-providers:` NAMED-DEFINITION map (1.5.3): provider NAME →
    /// [`IdentityProviderCfg`]. An IdP is DEFINED here once and REFERENCED by bare name from
    /// `auth.chain:`, `auth.admin_auth:` and `auth.role_bindings:`. Absent ⇒ only the bare built-ins
    /// ([`builtin_identity_providers`]) are referenceable.
    #[serde(default, rename = "identity-providers")]
    pub identity_providers: IdentityProviders,
    /// `providers:` is REQUIRED only when a registered plane declares it requires it
    /// (`PlaneDeclaration::required_config_sections`); the pre-pass refuses such a document with
    /// serde's own missing-field message. No such plane: an omitted section reads empty.
    /// Each entry's keys beyond busbar's own are its options, read aside
    /// ([`providers::deployments`]) for the plane that speaks its wire format to judge.
    #[serde(default, deserialize_with = "providers::deployments")]
    pub providers: HashMap<String, ProviderDeploy>,
    /// The top-level `hooks:` NAMED-DEFINITION map (1.5.3): instance name → [`HookDefCfg`]. This
    /// REPLACES the removed `global_hooks:` list — hooks are DEFINED here once (which plugin backs
    /// each, its `groups:`/`phase:` scope, its role/projection) and REFERENCED by bare name from a
    /// plane block's section `hooks:` list or one of its groups' `hooks:` lists. Absent ⇒ no hooks.
    #[serde(default)]
    pub hooks: HookDefs,
    /// The top-level `groups:` block - THE one limit tree. Optional; absent = no groups.
    #[serde(default)]
    pub groups: std::collections::BTreeMap<String, GroupCfg>,
    /// THE ONE PRICING TABLE (owner pricing scheme): `<kind>/<instance>[/<lane>]: {<thing>: <rate>}`, trailing
    /// wildcards, the most specific entry wins whole ([`pricing`]). Absent = no entry: a plane's own
    /// `rate_card:` (its permanent alias) prices it alone.
    #[serde(default)]
    pub pricing: pricing::PricingCfg,
    /// Every plane's own rate card (#47), keyed by instance name: the reserved `rate_card:` sub-key of
    /// that plane's section, stripped off it before the plane parses the rest (#43). A lifted
    /// CARRIER, like the plane sections below; [`resolve`] composes them into [`RootCfg::rate_card`].
    #[serde(skip)]
    pub plane_rate_cards: PlaneRateCards,
    /// Every plane's own fees (#47): the reserved `fees:` sub-key of that plane's section, lifted
    /// like its rate card.
    #[serde(skip)]
    pub plane_fees: PlaneFeesMap,
    /// Every plane's `expected_units` (SDK rc.2): the reserved `expected_units:` sub-key of that plane's
    /// section, lifted like its fees.
    #[serde(skip)]
    pub plane_expected_units: PlaneExpectedUnits,
    /// Every plane section's `insecure_transport` (TRANSPORT-SECURITY-POLICY §4): core's key, lifted off
    /// that section like its rate card, so the plane never sees it. [`min3::parse_min3`] judges it into
    /// [`RootCfg::min3`] keyed (instance name, instance name).
    #[serde(skip)]
    pub plane_insecure_transport: PlaneInsecureTransport,
    /// Every plane section's `routes` (IF §12.11): core's key, lifted off that section like its
    /// `insecure_transport`. [`min3::parse_min3`] judges it into [`RootCfg::min3`].
    #[serde(skip)]
    pub plane_routes: PlaneRoutes,
    /// Every plane section's top-level core words ([`PlaneReserved`]): core's, lifted off that
    /// section like its `routes`, so the plane never sees them.
    #[serde(skip)]
    pub plane_reserved: PlaneReserved,
    /// Every registration's own `hooks` (DESIGN-REVIEW M4): core's word, lifted off each
    /// registration of a plane section like the section's `routes`. [`resolve`] judges each name.
    #[serde(skip)]
    pub plane_registration_hooks: PlaneRegistrationHooks,
    /// THE RECOGNIZER MAP: each admitted plane instance's section by instance name
    /// ([`recognizer`], WP1-GAP-plane-sections r3), with its core-owned `rate_card`, `fees`,
    /// `insecure_transport`, `routes` and section words lifted off into
    /// [`DeployCfg::plane_rate_cards`], [`DeployCfg::plane_fees`],
    /// [`DeployCfg::plane_insecure_transport`], [`DeployCfg::plane_routes`] and
    /// [`DeployCfg::plane_reserved`]. The remainder is the plane's bag, carried RAW for the plane to
    /// read over the ABI; core's view of a section is `DeployCfg::core_sections`.
    #[serde(skip)]
    pub instance_sections: std::collections::BTreeMap<&'static str, busbar_contract::yaml::Value>,
    /// The linked crypto backend's own root section ([`busbar_contract::crypto::CONFIG_SECTION`])
    /// as written, raw; `None` when absent. Core never reads it: [`resolve`] hands it, as JSON
    /// text, to [`busbar_contract::crypto::accept_section`]. A backend that owns no section never
    /// gets one here, so the key is refused as any unknown key.
    #[serde(skip)]
    pub backend_section: Option<busbar_contract::yaml::Value>,
    /// The durable store as `{ module, settings }`. Absent = no store (UD-09, config is literal).
    #[serde(default)]
    pub store: Option<StoreCfg>,
    /// Module-level `open()` config for `kind: secret` plugins, keyed by module name — the delivery
    /// path a remote secret-store plugin needs (address / namespace / auth token / CA). Absent = every
    /// secret plugin opens with `{}`. Mirrors `store.settings` for the store plugin.
    #[serde(default)]
    pub secrets: std::collections::BTreeMap<String, SecretModuleCfg>,
    /// Internal tuning knobs (the `advanced:` block).
    #[serde(default)]
    pub advanced: AdvancedCfg,
    /// The `shutdown:` block: the operator deregistration allowance. Restart to apply.
    #[serde(default)]
    pub shutdown: ShutdownCfg,
    /// The `node:` block: the operator's name for this node (`node.id`). Restart to apply.
    #[serde(default)]
    pub node: NodeCfg,
    /// The `client_address:` block: who may state a client's address. Restart to apply.
    #[serde(default)]
    pub client_address: ClientAddressCfg,
    /// The `outbound:` block: how the engine dials out. Restart to apply.
    #[serde(default)]
    pub outbound: OutboundCfg,
    /// One line per `advanced` key this document still carries that moved to its own section,
    /// written when the document is read ([`DeployCfg::carry_moved`]); `config::resolve` says them.
    #[serde(skip)]
    pub carried: Vec<String>,
    /// The top-level `export:` NAMED-DEFINITION map (1.5.3): instance name → [`ExportDefCfg`]. THE
    /// single telemetry-egress surface. Absent/empty ⇒ collection inert (no recorder, no request-log
    /// sink, no tracer).
    ///
    /// 1.5.3 also DELETED the `observability:` block outright: its last remaining field
    /// (the collector URL) is now an `export:` instance of the trace exporter (`settings.url`). A config still carrying
    /// `observability:` LOUD-FAILS by name.
    #[serde(default)]
    pub export: ExportDefs,
    /// THE DECLARED SECTIONS (1.6.0): every top-level section a registered plane declares AND owns
    /// the grammar of, keyed by that section and parsed by that plane (#47/#49) — see
    /// [`DeclaredSections`]. Its mere EXISTENCE in the document declares that plane (LAW 7). A build
    /// that compiled the plane out declares nothing for it, so its section is refused at parse as an
    /// unknown field (Option A, S11b (c) / Q67).
    ///
    /// A lifted CARRIER, exactly as [`DeployCfg::instance_sections`] is: one field for every such
    /// section.
    #[serde(skip)]
    pub declared: DeclaredSections,

    /// The dynamic plugin subsystem (`plugins:` block, top-level). Absent = disabled (the default
    /// `enabled: false` master switch): no plugin is ever discovered or loaded.
    #[serde(default)]
    pub plugins: PluginsCfg,
    /// Optional security controls. Today this carries only `blocked_metadata_hosts`, the operator
    /// extension to the hardcoded cloud-metadata SSRF denylist. Absent ⇒ only the hardcoded denylist
    /// applies.
    #[serde(default)]
    pub security: Option<SecurityCfg>,
    /// Operator-tunable global operational limits ("NEVER CODED CAPS"). Whole block optional; each
    /// field defaults to its historical hardcoded value (absent = today's behavior).
    #[serde(default)]
    pub limits: LimitsCfg,
    /// Process-wide active-probe fallbacks (per-lane overrides still win).
    #[serde(default)]
    pub health: HealthDefaultsCfg,
    /// Routing global default policy timeout (per-policy override still wins).
    #[serde(default)]
    pub routing: RoutingCfg,
    /// The `telemetry:` block (the metric registry; default on).
    #[serde(default)]
    pub telemetry: TelemetryCfg,
    /// The `records:` block (ADMIN-API-1.6 §3.5): what each unit's record keeps of the end user and
    /// of allow-listed request headers. Absent: off, at no cost. Applied at boot.
    #[serde(default)]
    pub records: RecordsCfg,
    /// The `audit:` block (SEALING-FIX §3.4): `seal_every`, the notary's stamp cadence in ms.
    #[serde(default)]
    pub audit: AuditCfg,
    /// The top-level `trust:` map (IF §12.10 TRUST_APPROVAL, §12.14): each plane instance's approvals by
    /// configured upstream. See [`TrustApprovals`].
    #[serde(default, deserialize_with = "trust_approvals")]
    pub trust: TrustApprovals,
}

/// Core's `trust.<plane instance>.<upstream>` approvals (IF §12.10 TRUST_APPROVAL, §12.14), each
/// `{root: {mechanism, key}, fingerprint, items}`: the operator's out-of-band authenticity root and approved
/// digests of one counterparty. Public material only. Carried verbatim; the boot reads each again where it
/// admits the instance's counterparties, and refuses an upstream the instance does not configure there.
pub type TrustApprovals = std::collections::BTreeMap<
    String,
    std::collections::BTreeMap<String, busbar_contract::yaml::Value>,
>;

/// Reads `trust:`: a mapping of admitted plane instance to a mapping of upstream to one approval, each judged
/// by the one reader of an approval ([`crate::trust::plane_book::approval_entry`]), its refusal verbatim. A name
/// that is not an admitted plane's section key in this read is refused.
fn trust_approvals<'de, D: serde::Deserializer<'de>>(de: D) -> Result<TrustApprovals, D::Error> {
    use busbar_contract::yaml::Value;
    use serde::de::Error as _;
    let mapping = |value: Value, at: &str| match value {
        Value::Null => Ok(Vec::new()),
        Value::Map(pairs) => Ok(pairs),
        _ => Err(D::Error::custom(format!("`{at}` must be a mapping"))),
    };
    let key = |key: Value, at: &str| match key {
        Value::Text(text) => Ok(text),
        _ => Err(D::Error::custom(format!("`{at}` keys must be text"))),
    };
    let names = recognizer::current();
    let mut out = TrustApprovals::new();
    for (instance, approvals) in mapping(busbar_contract::yaml::untyped(de)?, "trust")? {
        let instance = key(instance, "trust")?;
        if names.recognize(&instance).is_none() {
            // Keyed like the plane's own section: by its section key (root term), never its
            // instance name.
            let hint = names
                .key_of_instance(&instance)
                .map(|key| format!("; write it as `trust.{key}`"))
                .unwrap_or_default();
            return Err(D::Error::custom(format!(
                "`trust.{instance}`: `{instance}` is not an admitted plane's section key{hint}; a \
                 trust approval belongs to a plane section's configured upstream"
            )));
        }
        let at = format!("trust.{instance}");
        let mut entries = std::collections::BTreeMap::new();
        for (upstream, value) in mapping(approvals, &at)? {
            let upstream = key(upstream, &at)?;
            let here = format!("{at}.{upstream}");
            let judged = busbar_contract::json::to_value(&value)
                .map_err(|_| D::Error::custom(format!("`{here}` is not a trust approval")))?;
            crate::trust::plane_book::approval_entry(&here, &judged).map_err(D::Error::custom)?;
            entries.insert(upstream, value);
        }
        out.insert(instance, entries);
    }
    Ok(out)
}

impl DeployCfg {
    /// Carry every moved `advanced` key this document still holds to its own section, and note
    /// one line for each in [`DeployCfg::carried`]. A new home the document also writes wins
    /// (for a list or a block: when it is not empty or the default; for a switch: an old value
    /// is carried only when it differs from the new home's default). Run when a document is
    /// read and after a settings patch is spliced in; the old keys are never written back.
    pub fn carry_moved(&mut self) {
        let mut note = |old: &str, carried: bool| {
            self.carried
                .push(sections::moved_advanced_line(old, carried));
        };
        let advanced = &mut self.advanced;
        if let Some(old) = advanced.shutdown.take() {
            if let Some(delay) = old.deregister_delay {
                let free = self.shutdown.deregister_delay.is_none();
                if free {
                    self.shutdown.deregister_delay = Some(delay);
                }
                note("shutdown.deregister_delay", free);
            }
        }
        if let Some(old) = advanced.trusted_proxies.take() {
            let free = self.client_address.trusted_proxies.is_empty();
            if free {
                self.client_address.trusted_proxies = old;
            }
            note("trusted_proxies", free);
        }
        if let Some(old) = advanced.forwarded_header.take() {
            let free = self.client_address.header.is_none();
            if free {
                self.client_address.header = Some(old);
            }
            note("forwarded_header", free);
        }
        if let Some(old) = advanced.tls.take() {
            let free = self.outbound.tls.is_default();
            if free {
                self.outbound.tls = old;
            }
            note("tls", free);
        }
        if let Some(old) = advanced.proxy_resolution.take() {
            let free = self.outbound.proxy_resolution == tls::ProxyResolution::Local;
            if free {
                self.outbound.proxy_resolution = old;
            }
            note("proxy_resolution", free);
        }
        if let Some(old) = advanced.block_private_addresses.take() {
            let free =
                self.outbound.block_private_addresses == sections::DEFAULT_BLOCK_PRIVATE_ADDRESSES;
            if free {
                self.outbound.block_private_addresses = old;
            }
            note("block_private_addresses", free);
        }
        if let Some(old) = advanced.upstream_http1_only.take() {
            let free = !self.outbound.http1_only;
            if free {
                self.outbound.http1_only = old;
            }
            note("upstream_http1_only", free);
        }
        if let Some(old) = advanced.upstream_h2_prior_knowledge.take() {
            let free = !self.outbound.h2_prior_knowledge;
            if free {
                self.outbound.h2_prior_knowledge = old;
            }
            note("upstream_h2_prior_knowledge", free);
        }
        if let Some(old) = advanced.response_headers.take() {
            let free = self.telemetry.response_headers == ResponseHeadersCfg::default();
            if free {
                self.telemetry.response_headers = old;
            }
            note("response_headers.server_timing", free);
        }
    }

    #[must_use]
    pub fn door_sections(
        &self,
    ) -> std::collections::BTreeMap<&'static str, busbar_contract::yaml::Value> {
        self.instance_sections
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .filter(|(_, v)| !v.is_null())
            .collect()
    }

    /// Core's view of each plane section by instance name: the plane's bag with the section's
    /// core words ([`DeployCfg::plane_reserved`]) set back beside the plane's keys. What core reads
    /// its own words from (the section `hooks`, member sets, work bounds, the provider catalog's credential
    /// default); never what a plane is handed ([`DeployCfg::door_sections`]).
    #[must_use]
    fn core_sections(
        &self,
    ) -> std::collections::BTreeMap<&'static str, busbar_contract::yaml::Value> {
        self.instance_sections
            .iter()
            .map(|(instance, bag)| (*instance, self.core_section_of(instance, bag)))
            .collect()
    }

    /// Core's view of the one section `instance` (`DeployCfg::core_sections`), if it is written.
    #[must_use]
    pub fn core_section(&self, instance: &str) -> Option<busbar_contract::yaml::Value> {
        self.instance_sections
            .get(instance)
            .map(|bag| self.core_section_of(instance, bag))
    }

    /// Core's view of the one section `instance`, whose bag is `bag` (`DeployCfg::core_sections`).
    fn core_section_of(
        &self,
        instance: &str,
        bag: &busbar_contract::yaml::Value,
    ) -> busbar_contract::yaml::Value {
        use busbar_contract::yaml::{MappingExt as _, ValueExt as _};
        let Some(reserved) = self
            .plane_reserved
            .get(instance)
            .and_then(|words| words.as_mapping())
        else {
            return bag.clone();
        };
        let mut whole = if bag.is_null() {
            busbar_contract::yaml::Value::Map(Vec::new())
        } else {
            bag.clone()
        };
        if let Some(pairs) = whole.as_mapping_mut() {
            for (word, value) in reserved {
                if let Some(word) = word.as_str() {
                    pairs.insert_key(word, value.clone());
                }
            }
        }
        whole
    }

    pub fn providers_file(&self) -> Option<&str> {
        self.providers_file.as_deref()
    }

    pub fn plane_section(
        &self,
        section: &str,
    ) -> Option<&dyn busbar_kernel::config::plane_sections::PlaneCfg> {
        self.declared.get(section)
    }

    pub fn plane_section_mut(
        &mut self,
        section: &str,
    ) -> Option<&mut dyn busbar_kernel::config::plane_sections::PlaneCfg> {
        self.declared.get_or_default(section)
    }
}

pub use busbar_kernel::config::sections::{Destinations, SecurityCfg};
pub use busbar_kernel::config::sections::{RecordsCfg, RecordsUser, RECORDS_LABELS_MAX};

/// The top-level `plugins:` block — the ONLY configuration surface of the dynamic plugin subsystem.
/// A plugin is a plugin: store, auth, and hook plugins share this one block (one directory, one
/// trust policy, one master switch); the manifest `kind` inside each signed tarball selects which
/// engine subsystem consumes it.
#[cfg_attr(
    feature = "openapi-schema",
    derive(schemars::JsonSchema, serde::Serialize)
)]
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PluginsCfg {
    /// MASTER SWITCH, default FALSE. When false (or the whole `plugins:` block is absent), NO
    /// plugin is ever loaded — a tarball dropped into the directory is INERT. Referencing a plugin
    /// while disabled (`store.module:` other than `memory`) is a BOOT ERROR naming this flag.
    #[serde(default)]
    pub enabled: bool,
    /// Directory the signed plugin tarballs live in. Default `plugins` (relative to the working
    /// directory).
    #[serde(default = "default_plugins_dir")]
    pub dir: String,
    /// Trust policy for plugin signatures. busbar's OWN release key is EMBEDDED in the binary —
    /// first-party plugins verify with zero configuration; this block is for THIRD-PARTY keys and
    /// the explicit untrusted opt-ins.
    #[serde(default)]
    pub trust: PluginsTrustCfg,
    /// ANTI-DOWNGRADE floors: plugin canonical `name` -> minimum acceptable `version`. Applies to
    /// first- and third-party alike, and is SEPARATE from the automatic first-party floor (the
    /// per-name high-water mark the registry build maintains, which needs no
    /// configuration). A floored plugin must prove (trusted signature, version at/above the floor)
    /// that it meets the floor; nothing else loads it. Sibling of `trust` (a version axis, not a
    /// trust axis).
    #[serde(default)]
    pub min_versions: std::collections::BTreeMap<String, String>,
    /// RUNTIME-ONLY (never in config, `#[serde(skip)]`): PER-PLUGIN FIRST-PARTY anti-downgrade floor
    /// OVERRIDES for EXPLICIT operator rollbacks (1.5.0). Empty (the default, and the ONLY value the
    /// automatic boot/reload path ever sees) = every first-party plugin faces its own automatic
    /// floor, the per-name HIGH-WATER MARK (the highest version of that name this deployment has
    /// seen and loaded, kept by the registry build). An explicit, audited `POST /plugins/rollback` of a
    /// FIRST-PARTY plugin adds a `name -> pinned target version` entry so the trust evaluation
    /// admits the prior artifact for THAT NAME ONLY (an unpinned first-party plugin still faces the full
    /// floor — replacing the earlier single global floor). Derived from the persisted
    /// `plugin_versions` pins during a rebuild (`overlay::apply_plugin_versions_to_deploy`); it is
    /// never deserialized, so config parsing + `deny_unknown_fields` are unchanged.
    #[serde(skip)]
    pub first_party_floors: std::collections::BTreeMap<String, String>,
    /// Declarative plugin FETCH list (`plugins.fetch:`): tarballs busbar downloads into `dir` at
    /// boot (fatal-on-miss) and on `POST /plugins/reload` (warn-on-miss) BEFORE preflight. Each entry
    /// is a release ref, a direct url, or an env var holding one — optionally sha256-pinned
    /// (integrity + download-skip cache key). NOT consulted by `--validate` (zero-network contract).
    /// Signature verification remains the trust gate; sha256 is integrity/cache only. Default empty.
    #[serde(default)]
    pub fetch: Vec<PluginFetch>,
    /// Each plugin instance's breaker (`plugins.breakers.<instance>`): the ONE place an operator
    /// tunes the breaker cell of a configured plugin instance of any kind, keyed by its instance
    /// name. Each block is a partial overlay on the kind's default (an omitted key keeps it); an
    /// instance no section configures, or a key the block does not take, is refused. Default empty:
    /// every instance takes its kind's default.
    #[serde(default)]
    pub breakers: std::collections::BTreeMap<String, PluginBreakerCfg>,
}

/// One `plugins.fetch:` entry — an UNTAGGED enum discriminated by which key is present. `release` is a
/// `org/repo@tag` release ref (asset resolved by the loader); `url` is a direct tarball URL; `env`
/// names an environment variable holding a URL (or `url@sha256`). `sha256` (release/url) is the
/// lowercase-hex integrity pin: it is BOTH the download-skip cache key (a file in `dir` already
/// hashing to it ⇒ no network) and the verify-before-write gate. Per-variant `deny_unknown_fields`
/// so a typo'd key can't be silently reinterpreted as a different variant.
#[cfg_attr(
    feature = "openapi-schema",
    derive(schemars::JsonSchema, serde::Serialize)
)]
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(untagged)]
pub enum PluginFetch {
    /// `- { release: "org/repo@v1.2.3", sha256?: "…" }` (downloads `https://getbusbar.com/download/repo/v1.2.3/repo.tar.gz`)
    Release(ReleaseFetch),
    /// `- { url: "https://host/plugin.tar.gz", sha256?: "…" }`
    Url(UrlFetch),
    /// `- { env: "BUSBAR_PLUGIN_URL" }` (the VAR holds a url, or `url@sha256`)
    Env(EnvFetch),
}

/// The `{ release, sha256? }` fetch shape: a release ref `org/repo@tag` of a plugin pack. `release` is
/// optional to the parse so an entry naming no source reads, and `ReleaseFetch::spec` refuses it in its
/// own words. `deny_unknown_fields` on each variant struct is what gives the untagged enum real typo
/// rejection: an entry with a stray key matches NO variant and errors, rather than being silently
/// reinterpreted.
#[cfg_attr(
    feature = "openapi-schema",
    derive(schemars::JsonSchema, serde::Serialize)
)]
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReleaseFetch {
    #[serde(default)]
    pub release: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
}

impl ReleaseFetch {
    /// The release ref as written.
    ///
    /// # Errors
    /// No `release` written.
    pub fn spec(&self) -> Result<&str, String> {
        self.release.as_deref().ok_or_else(|| {
            "plugins.fetch entry has no source: write `release: org/repo@tag`, `url:` or `env:`"
                .to_string()
        })
    }
}

/// The `{ url, sha256? }` fetch shape.
#[cfg_attr(
    feature = "openapi-schema",
    derive(schemars::JsonSchema, serde::Serialize)
)]
#[derive(Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UrlFetch {
    pub url: String,
    #[serde(default)]
    pub sha256: Option<String>,
}

/// The `{ env }` fetch shape (the VAR's value is a url, optionally `url@sha256`).
#[cfg_attr(
    feature = "openapi-schema",
    derive(schemars::JsonSchema, serde::Serialize)
)]
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EnvFetch {
    pub env: String,
}

fn fetch_filename_from_url(url: &str) -> Result<String, String> {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let path = match path.split_once("://") {
        Some((_, authority_and_path)) => authority_and_path
            .split_once('/')
            .map_or("", |(_, path)| path),
        None => path,
    };
    let base = path.rsplit('/').next().unwrap_or("");
    if base.is_empty() {
        let shown = busbar_kernel_egress::trust::net::strip_userinfo(url);
        return Err(format!(
            "plugins.fetch url '{shown}' has no filename (a signed tarball basename is required)"
        ));
    }
    Ok(base.to_string())
}

/// One `plugins.fetch` entry, resolved: the URL, its optional sha256 pin and the tarball filename
/// inside `plugins.dir` it writes to. The composition root's fetch downloads it
/// ([`crate::preflight::PluginsFetch`]).
#[derive(Clone, PartialEq, Eq)]
pub struct FetchTarget {
    /// The URL.
    pub url: String,
    /// The sha256 pin (hex), if any.
    pub sha256: Option<String>,
    /// The filename inside `plugins.dir`.
    pub filename: String,
}

/// Where GetBusbar serves a plugin pack: `https://getbusbar.com/download/<project>/<tag>/<file>`.
/// The project is the repo name of a `release: "org/repo@tag"` pin. `org` stays in the shorthand so
/// 1.5.5 configs keep parsing; it is not part of the URL (signature verification is the trust gate).
#[must_use]
pub fn plugin_pack_url(project: &str, tag: &str, filename: &str) -> String {
    format!("https://getbusbar.com/download/{project}/{tag}/{filename}")
}

fn fetch_target_from(f: &PluginFetch) -> Result<FetchTarget, String> {
    match f {
        PluginFetch::Release(g) => {
            let spec = g.spec()?;
            let (repo_path, tag) = spec.split_once('@').ok_or_else(|| {
                format!("plugins.fetch release '{spec}' must be 'org/repo@tag' (missing '@tag')")
            })?;
            let (org, repo) = repo_path.split_once('/').ok_or_else(|| {
                format!(
                    "plugins.fetch release '{spec}' must be 'org/repo@tag' (missing 'org/repo')"
                )
            })?;
            if org.is_empty() || repo.is_empty() || tag.is_empty() {
                return Err(format!(
                    "plugins.fetch release '{spec}' must be a non-empty 'org/repo@tag'"
                ));
            }
            let filename = format!("{repo}.tar.gz");
            let url = plugin_pack_url(repo, tag, &filename);
            Ok(FetchTarget {
                url,
                sha256: g.sha256.clone(),
                filename,
            })
        }
        PluginFetch::Url(u) => Ok(FetchTarget {
            url: u.url.clone(),
            sha256: u.sha256.clone(),
            filename: fetch_filename_from_url(&u.url)?,
        }),
        PluginFetch::Env(e) => {
            let raw = std::env::var(&e.env).map_err(|_| {
                format!(
                    "plugins.fetch env '{}' is not set (it must hold a url or 'url@sha256')",
                    e.env
                )
            })?;

            let (url, sha256) = match raw.rsplit_once('@') {
                Some((u, s)) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    (u.to_string(), Some(s.to_string()))
                }
                _ => (raw.clone(), None),
            };
            Ok(FetchTarget {
                filename: fetch_filename_from_url(&url)?,
                url,
                sha256,
            })
        }
    }
}

impl Default for PluginsCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            dir: default_plugins_dir(),
            trust: PluginsTrustCfg::default(),
            min_versions: std::collections::BTreeMap::new(),
            first_party_floors: std::collections::BTreeMap::new(),
            fetch: Vec::new(),
            breakers: std::collections::BTreeMap::new(),
        }
    }
}

/// Signature admission policy, independent of dynamic loading and runtime grants.
#[cfg_attr(
    feature = "openapi-schema",
    derive(schemars::JsonSchema, serde::Serialize)
)]
#[derive(Deserialize, Clone, Default, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PluginsTrustCfg {
    /// Explicit scoped publisher authorities. Busbar authority is embedded, never configured.
    #[serde(default)]
    pub publishers: Vec<PluginPublisher>,
    /// Permit unsigned or unknown-publisher artifacts. Known invalid or revoked authority
    /// and failed integrity checks always refuse admission. Defaults to false.
    #[serde(default)]
    pub allow_untrusted: bool,
    /// Fail closed on non-FIPS or unverified plugins when running on a FIPS backend.
    /// Defaults to false (non-FIPS and unverified plugins load with compliance warnings).
    #[serde(default)]
    pub fips_strict: bool,
}

/// One operator-authorized publisher and its exact plugin names and overlapping keys.
#[cfg_attr(
    feature = "openapi-schema",
    derive(schemars::JsonSchema, serde::Serialize)
)]
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PluginPublisher {
    pub name: String,
    pub plugins: Vec<String>,
    pub keys: Vec<PluginPublisherKey>,
}

/// A configured Ed25519 publisher key. Revoked keys remain visible but never admit code.
#[cfg_attr(
    feature = "openapi-schema",
    derive(schemars::JsonSchema, serde::Serialize)
)]
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PluginPublisherKey {
    pub public_key: String,
    #[serde(default)]
    pub revoked: bool,
}

/// Borrowed operator publisher authority passed to the admission policy.
pub type PluginPublisherInput<'a> = (&'a str, &'a [String], Vec<(&'a str, bool)>);

impl PluginsCfg {
    pub fn fetch_targets(&self) -> Result<Vec<FetchTarget>, String> {
        self.fetch.iter().map(fetch_target_from).collect()
    }

    pub fn publisher_keys(&self) -> Vec<PluginPublisherInput<'_>> {
        self.trust
            .publishers
            .iter()
            .map(|p| {
                (
                    p.name.as_str(),
                    p.plugins.as_slice(),
                    p.keys
                        .iter()
                        .map(|key| (key.public_key.as_str(), key.revoked))
                        .collect(),
                )
            })
            .collect()
    }

    pub fn warn_invalid_floors(&self) {
        for (name, floor) in &self.min_versions {
            if !floor.is_empty() && !busbar_contract::semver::valid_authored(floor) {
                diag_warn!(
                    CONFIG_ANTIDOWNGRADE_FLOOR_INVALID,
                    key = %format!("plugins.min_versions['{name}']"),
                    value = %floor,
                    "anti-downgrade floor is not a valid MAJOR.MINOR.PATCH version (no leading \
                     'v'); it cannot be satisfied, so this plugin will be refused. Fix or remove \
                     the entry."
                );
            }
        }
        for (name, floor) in &self.first_party_floors {
            if !floor.is_empty() && !busbar_contract::semver::valid_authored(floor) {
                diag_warn!(
                    CONFIG_FIRSTPARTY_FLOOR_INVALID,
                    key = %format!("plugins.first_party_floors['{name}']"),
                    value = %floor,
                    "anti-downgrade floor is not a valid MAJOR.MINOR.PATCH version (no leading \
                     'v'); it cannot be satisfied, so this plugin will be refused — and this pin \
                     REPLACES the binary-version floor, so the plugin is refused unconditionally \
                     until this is fixed. Fix or remove the entry."
                );
            }
        }
    }
}

pub use busbar_kernel::config::sections::{store_required, SecretModuleCfg, StoreCfg};

pub use busbar_kernel::config::sections::{
    default_response_headers_server_timing, AdvancedCfg, AuditCfg, ClientAddressCfg, OutboundCfg,
    ResponseHeadersCfg, StrictTransportSecurityCfg, DEFAULT_AUDIT_SEAL_EVERY_MS,
    DEFAULT_RESPONSE_HEADERS_SERVER_TIMING,
};

pub use busbar_kernel::config::sections::{ConfigMgmtCfg, ExportDefCfg, ExportDefs, RateEntryCfg};

/// The RESOLVED `export:` block: the typed, per-module projection [`resolve_export`] lowers the named
/// definition map into, and the shape every runtime consumer reads. NOT deserialized from YAML (the
/// on-disk shape is [`ExportDefs`]).
///
/// Every module is served by a sink on the export AXIS (a plugin, compiled in or dropped in), so
/// every instance is one of [`ExportCfg::plugins`]. The scrape sink is at most ONE — it owns the
/// single well-known `/metrics` route, so a second instance could not do anything except silently
/// lose — and a second instance of its module is a loud boot error, never a silent no-op; a sink
/// that refuses a second instance of its own module does so through its checks.
///
/// Each sink's settings carry that instance's resolved [`crate::export::projection::Projection`] —
/// the flows + fields THAT sink is granted. Core builds every payload TO that projection, so an
/// ungranted field is never serialized and never crosses the ABI.
#[derive(Debug, Clone, Default)]
pub struct ExportCfg {
    /// The RECORDER's settings, read off the SCRAPE SINK's instance (see
    /// [`PluginExportSettings::scrape`]), if one is configured. `None` ⇒ no recorder installed,
    /// `/metrics` not mounted, every emit site a true no-op (the zero-config default).
    pub recorder: Option<busbar_contract::export_calls::RecorderRequirements>,
    /// Every instance whose `module:` names an export module registered on the EXPORT AXIS
    /// ([`crate::export::plugin::register_module`]) — a plugin sink, compiled in or dropped in — in
    /// config order. Opened once at boot ([`crate::export::plugin::open_prepared`]).
    pub plugins: Vec<PluginExportSettings>,
    /// One line per instance no installed plugin answers to that its `uninstalled` acceptance lets
    /// the configuration skip (it is not opened and exports nothing). Said where the configuration
    /// is resolved ([`resolve_with_provider_planes`]), once per boot and per apply.
    pub skipped: Vec<String>,
    /// The prepared read this configuration was admitted under: every recorder-honour question at open is
    /// judged under it (DES-NATIVE-FIRST-PARTY r3 §3.1).
    pub read: ExportRead,
}

/// The generation context an export configuration was admitted under (the root's prepared-read context).
#[derive(Clone, Default)]
pub struct ExportRead(pub Option<std::sync::Arc<dyn std::any::Any + Send + Sync>>);

impl ExportRead {
    /// The context, for an axis question.
    #[must_use]
    pub fn get(&self) -> Option<&(dyn std::any::Any + Send + Sync)> {
        self.0.as_deref()
    }
}

impl std::fmt::Debug for ExportRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "ExportRead(..)"
        } else {
            "ExportRead(None)"
        })
    }
}

/// One `export:` instance served by a module on the export axis: its name, its definition as the
/// operator wrote it (the `settings:` bag is the plugin's to read), and its projection resolved at
/// CONFIG time. That projection is provisional — the sink's declared flows are known only once it
/// is opened, where the projection is resolved again against them — and it is what the union's
/// compute gate reads.
#[derive(Debug, Clone)]
pub struct PluginExportSettings {
    /// The instance name (`export.<name>`).
    pub name: String,
    /// The instance's definition.
    pub def: ExportDefCfg,
    pub(crate) projection: crate::export::projection::Projection,
    /// The admitted recorder consumer: explicitly declares recorder requirements and
    /// subscribes to metrics. Core grants snapshot access only to this instance.
    /// At most one instance may consume the host recorder.
    pub(crate) scrape: bool,
}

impl ExportCfg {
    pub(crate) fn projection_union(&self) -> crate::export::projection::ProjectionUnion {
        crate::export::projection::ProjectionUnion::of(self.plugins.iter().map(|s| &s.projection))
    }
}

impl From<&ExportCfg> for busbar_kernel::config::limits::ExportLimits {
    fn from(export: &ExportCfg) -> Self {
        let recorder = export.recorder;
        let key_gauge_limit = recorder
            .as_ref()
            .map_or_else(default_key_gauge_limit, |p| p.key_gauge_limit);
        Self { key_gauge_limit }
    }
}

pub fn resolve_export(defs: &ExportDefs, errors: &mut Vec<String>) -> ExportCfg {
    resolve_export_in(defs, errors, ExportRead::default())
}

/// [`resolve_export`] judged under `read`, the prepared read of the generation being built
/// (DES-NATIVE-FIRST-PARTY r3 §3.1): a recorder declaration is honoured from that generation's images.
pub fn resolve_export_in(
    defs: &ExportDefs,
    errors: &mut Vec<String>,
    read: ExportRead,
) -> ExportCfg {
    let mut out = ExportCfg {
        read,
        ..ExportCfg::default()
    };

    let mut seen_once: Vec<&str> = Vec::new();
    let mut refused: Vec<&str> = Vec::new();

    for (name, def) in defs {
        let module = def.module.trim();

        let axis = crate::export::plugin::probe(name, module, &def.settings, out.read.get());
        if let Some(accepted) = &def.uninstalled {
            let at = format!("export.{name}.uninstalled");
            match accepted.reason_at(&at) {
                Err(error) => {
                    errors.push(coded::config_export_invalid(error).into());
                    continue;
                }
                // No installed plugin answers to the word (the same judgement as the
                // unknown-exporter refusal): the acceptance skips the instance.
                Ok(reason) if axis.is_none() => {
                    out.skipped.push(format!(
                        "export.{name}: no installed export plugin answers to `{module}`, so the \
                         instance is skipped and exports nothing ({at} accepts it: {reason}). \
                         Install the export plugin that answers to `{module}` (its identity or a \
                         former name), then remove the acceptance"
                    ));
                    continue;
                }
                Ok(_) => {}
            }
        }
        let declared = axis.as_ref().and_then(|(streams, _, _)| streams.as_deref());
        let projection = crate::export::projection::resolve_projection(
            name,
            module,
            declared,
            def.streams.as_deref(),
            def.fields.as_deref(),
            def.durable,
            errors,
        );

        if let Some(stated) = crate::export::plugin::one_instance(module, out.read.get()) {
            if seen_once.contains(&module) {
                if !refused.contains(&module) {
                    refused.push(module);
                    let instances: Vec<(String, busbar_contract::plugin_settings::Settings)> = defs
                        .iter()
                        .filter(|(_, d)| d.module.trim() == module)
                        .map(|(n, d)| (n.clone(), d.settings.clone()))
                        .collect();
                    errors.extend(crate::export::plugin::check_one_instance(
                        module, &instances, stated,
                    ));
                }
                continue;
            }
            seen_once.push(module);
        }
        let declared_recorder = axis.as_ref().and_then(|(_, _, recorder)| *recorder);
        let (scrape, recorder) = match crate::export::plugin::scrape_instance(
            projection,
            declared,
            declared_recorder,
            out.plugins.iter().any(|p| p.scrape),
        ) {
            Ok(admitted) => admitted,
            Err(error) => {
                errors.push(coded::config_export_invalid(format!("export.{name}: {error}")).into());
                (false, None)
            }
        };
        let installed_modules = || crate::export::plugin::installed_modules(out.read.get());
        if let Some(instance) = crate::export::plugin::configured_instance(
            name,
            def,
            projection,
            axis.map(|(_, problems, _)| problems),
            scrape,
            installed_modules,
            errors,
        ) {
            if scrape {
                out.recorder = recorder;
            }
            out.plugins.push(instance);
        }
    }
    out
}

pub use busbar_kernel::config::limits::{
    default_hard_down_cooldown_secs, default_idle_conn_timeout_secs, default_idle_conns_per_host,
    default_key_gauge_limit, default_max_auto_provisioned_groups,
    default_max_honored_retry_after_secs, default_max_inbound_concurrent,
    default_max_keys_per_principal, default_probe_interval_secs, default_probe_timeout_secs,
    default_request_body_max_bytes, default_request_body_read_timeout_secs,
    default_tls_handshake_timeout_secs, default_upstream_error_body_max_bytes,
    default_upstream_request_timeout_secs, default_usage_flush_interval_ms, ExportLimits,
    HealthDefaultsCfg, LimitsCfg, LimitsResolved, RoutingCfg, TelemetryCfg,
    DEFAULT_HARD_DOWN_COOLDOWN_SECS, DEFAULT_IDLE_CONNS_PER_HOST, DEFAULT_IDLE_CONN_TIMEOUT_SECS,
    DEFAULT_KEY_GAUGE_LIMIT, DEFAULT_MAX_HONORED_RETRY_AFTER_SECS, DEFAULT_MAX_INBOUND_CONCURRENT,
    DEFAULT_PLUGIN_FETCH_MAX_BYTES, DEFAULT_PROBE_INTERVAL_SECS, DEFAULT_PROBE_TIMEOUT_SECS,
    DEFAULT_REQUEST_BODY_MAX_BYTES, DEFAULT_REQUEST_BODY_READ_TIMEOUT_SECS,
    DEFAULT_TLS_HANDSHAKE_TIMEOUT_SECS, DEFAULT_UPSTREAM_ERROR_BODY_MAX_BYTES,
    DEFAULT_UPSTREAM_REQUEST_TIMEOUT_SECS, DEFAULT_USAGE_FLUSH_INTERVAL_MS,
    REQUEST_BODY_MAX_BYTES_CEIL, REQUEST_BODY_MAX_BYTES_FLOOR,
};

fn default_plugins_dir() -> String {
    "plugins".to_string()
}

fn hook_cfg_from_def(def: &HookDefCfg) -> Result<HookCfg, String> {
    let plugin = def.module.trim().to_string();
    if plugin.is_empty() {
        return Err(
            "a hook definition must name a non-empty `module:` (a `kind: hook` plugin)".to_string(),
        );
    }
    Ok(HookCfg {
        kind: def.kind.unwrap_or(HookKind::Gate),
        plugin,
        timeout_ms: def.timeout_ms.unwrap_or(DEFAULT_POLICY_TIMEOUT_MS),
        output_window_bytes: def.output_window_bytes,
        // Absent stays absent: `HookCfg::on_error` gives the default for the hook's prompt grant.
        on_error: def.on_error.as_ref().map(|o| o.as_name().to_string()),
        prompt: def.prompt.unwrap_or_default(),
        user: def.user.unwrap_or_default(),
        priority: def.priority.unwrap_or(0),
        on_empty: def.on_empty.clone(),
        settings: def.settings.clone(),

        signals: def.signals.clone(),
        global: false,
        default: false,
        groups: def.groups.clone(),
        phase: def.phase.clone(),
        child_dispatch: def.child_dispatch.clone(),
        expose_message: def.expose_message,
    })
}

pub fn merge_provider_fallback(def: &ProviderDef, deploy_cfg: &ProviderDeploy) -> ResolvedProvider {
    ResolvedProvider::merge(def, deploy_cfg)
}

#[cold]
#[inline(never)]
pub fn resolve(
    deploy: &DeployCfg,
    defs: &HashMap<String, ProviderDef>,
) -> Result<RootCfg, Vec<String>> {
    let planes = deploy
        .grammar
        .prepared()
        .map_or(&[][..], |read| read.provider_planes());
    resolve_with_provider_planes(deploy, defs, planes).map(|resolved| resolved.config)
}

/// [`resolve`] for `--validate`, which runs before any log subscriber exists: the resolution and
/// the warning lines it raised that validation prints itself (an inert library entry's among
/// them). The advisories are still raised as log lines.
#[cold]
#[inline(never)]
pub fn resolve_saying(
    deploy: &DeployCfg,
    defs: &HashMap<String, ProviderDef>,
) -> (Result<RootCfg, Vec<String>>, Vec<String>) {
    let planes = deploy
        .grammar
        .prepared()
        .map_or(&[][..], |read| read.provider_planes());
    let mut advisories = crate::config_validate::Advisories::default();
    let resolved = resolve_advised(deploy, defs, planes, &mut advisories);
    let said = advisories.said().to_vec();
    advisories.log();
    (resolved.map(|resolved| resolved.config), said)
}

/// Configuration and immutable provider projections validated against this read's admitted images.
/// Keeping these together prevents boot/reload from substituting another generation's descriptors.
pub struct ResolvedConfig {
    pub config: RootCfg,
    pub catalogs: crate::plane_driver::provider_catalog::ProviderCatalogs,
}

pub fn resolve_with_provider_planes(
    deploy: &DeployCfg,
    defs: &HashMap<String, ProviderDef>,
    planes: &[crate::plane_driver::provider_catalog::ProviderPlane],
) -> Result<ResolvedConfig, Vec<String>> {
    let mut advisories = crate::config_validate::Advisories::default();
    let resolved = resolve_advised(deploy, defs, planes, &mut advisories);
    advisories.log();
    resolved
}

/// Conversion defers successful resolution's narration to the restarted serving boot. A refusal
/// has no restart, so it emits its advisories before the caller reports the errors.
pub fn resolve_quietly_with_provider_planes(
    deploy: &DeployCfg,
    defs: &HashMap<String, ProviderDef>,
    planes: &[crate::plane_driver::provider_catalog::ProviderPlane],
) -> Result<ResolvedConfig, Vec<String>> {
    let mut advisories = crate::config_validate::Advisories::default();
    let resolved = resolve_advised(deploy, defs, planes, &mut advisories);
    if resolved.is_err() {
        advisories.log();
    }
    resolved
}

fn resolve_advised(
    deploy: &DeployCfg,
    defs: &HashMap<String, ProviderDef>,
    planes: &[crate::plane_driver::provider_catalog::ProviderPlane],
    advisories: &mut crate::config_validate::Advisories,
) -> Result<ResolvedConfig, Vec<String>> {
    let mut errors = Vec::new();
    accept_backend_section(deploy.backend_section.as_ref(), &mut errors);
    // Boot and every configuration apply resolve here, so this is where a converted value is said.
    if let (_, Some(note)) =
        limits::effective_usage_flush_interval_ms(deploy.advanced.usage_flush_interval_ms)
    {
        advisories.raise(move || {
            diag_warn!(crate::diagnostics::CONFIG_SETTING_OUT_OF_RANGE, "{note}");
        });
    }
    // A settings patch and a document edit are spliced into `deploy` first, so this is one line
    // per removed key an old configuration still carries, at boot and on every apply.
    for line in deploy
        .advanced
        .removed()
        .filter_map(sections::removed_advanced_line)
    {
        advisories.raise(move || tracing::warn!("{line}"));
    }
    for line in &deploy.carried {
        let line = line.clone();
        advisories.raise(move || tracing::warn!("{line}"));
    }
    // The documented global opt-out from the destination guard's private-address refusal: said every time.
    if !deploy.outbound.block_private_addresses {
        let plugins = if deploy.plugins.enabled {
            "; plugins are enabled, so a dropped-in plugin can choose runtime hosts and reach them too"
        } else {
            ""
        };
        advisories.warn_line(format!("outbound.block_private_addresses is false: private and loopback addresses are reachable in every egress class without allow_private or private_reach (cloud metadata stays refused){plugins}"));
    }
    for name in deploy.plane_rate_cards.keys().chain(
        deploy
            .plane_rate_cards
            .values()
            .flat_map(|rate_card| rate_card.keys()),
    ) {
        if name.chars().any(char::is_control) {
            errors
                .push("rate_card lane and plane names must not contain control characters".into());
        }
    }

    let export = resolve_export_in(
        &deploy.export,
        &mut errors,
        ExportRead(deploy.grammar.read_context()),
    );
    for line in &export.skipped {
        let line = line.clone();
        advisories.raise(move || tracing::warn!("{line}"));
    }

    let mut resolved_providers = ResolvedProviders::default();

    for (deploy_name, deploy_cfg) in &deploy.providers {
        let Some(def) = defs.get(deploy_name) else {
            errors.push(
                coded::config_provider_reference_unknown(format!(
                    "provider '{}' referenced in config.yaml not found in providers.yaml",
                    deploy_name
                ))
                .into(),
            );
            continue;
        };

        let merged = merge_provider_fallback(def, deploy_cfg);
        // The provider's own plaintext acceptance is for a loopback token endpoint alone.
        if deploy_cfg.insecure_transport.is_some() {
            if let Some(refusal) =
                min3::provider_acceptance_refusal(deploy_name, merged.token_url.as_deref())
            {
                errors.push(refusal);
            }
        }
        resolved_providers.insert(deploy_name.clone(), merged);
    }

    let mut hooks_registry: HashMap<String, HookCfg> = HashMap::new();

    for (name, def) in &deploy.hooks {
        if is_reserved_hook_name(name) {
            errors.push(
                coded::config_hook_invalid(format!(
                "hooks.{name}: '{name}' is a reserved name (an on_error terminal, built-in ordering \
                 strategy, or built-in auth module) and cannot name a hook definition"
            ))
                .into(),
            );
            continue;
        }
        match hook_cfg_from_def(def) {
            Ok(cfg) => {
                hooks_registry.insert(name.clone(), cfg);
            }
            Err(e) => errors.push(coded::config_hook_invalid(format!("hooks.{name}: {e}")).into()),
        }
    }

    // A-C2: the section-level `hooks` of every recognized plane section is core vocabulary, so
    // core judges its references against the top-level `hooks:` map. So is each registration's
    // own `hooks` (DESIGN-REVIEW M4): the read took it off at the plane's declared registration
    // pointers, already held to bare names on no other section; here each name must be defined.
    for attached in deploy.plane_registration_hooks.values() {
        for (registration, listed) in attached {
            for hook in listed
                .iter()
                .filter(|hook| !deploy.hooks.contains_key(*hook))
            {
                errors.push(
                    coded::config_hook_invalid(format!(
                        "{registration}: `hooks:` names `{hook}`, which is not defined in the \
                         top-level `hooks:` map. Define it there, or remove the reference."
                    ))
                    .into(),
                );
            }
        }
    }
    let instance_names: Vec<&'static str> = deploy.instance_sections.keys().copied().collect();
    // The section `hooks` is core's word, lifted off the plane's bag: judged from core's view.
    let core_sections = deploy.core_sections();
    for (instance, written) in &core_sections {
        // Each member map the plane declared (the key of each of its `/<key>/*` member paths, its
        // admitted image's and its registry row's) is the uniform member map (name -> entry) its
        // catalog and its door read as a mapping: any other shape would be silently read as "no
        // members", never refused.
        let mut paths: Vec<&str> = planes
            .iter()
            .filter(|plane| plane.instance == *instance)
            .flat_map(|plane| plane.member_paths.iter().map(String::as_str))
            .collect();
        if let Some(decl) = crate::plane_driver::registry::plane_decl_for(instance) {
            for &path in decl.member_paths {
                paths.push(path);
            }
        }
        let mut judged: Vec<&str> = Vec::new();
        for member_key in paths
            .into_iter()
            .filter_map(busbar_contract::section::declared_path_key)
        {
            if judged.contains(&member_key) {
                continue;
            }
            judged.push(member_key);
            if busbar_contract::yaml::ValueExt::get(written, member_key).is_some_and(|members| {
                !members.is_null() && !busbar_contract::yaml::ValueExt::is_mapping(members)
            }) {
                let section = deploy
                    .grammar
                    .get()
                    .map_or(*instance, |grammar| grammar.section_key_of(instance));
                errors.push(
                    coded::config_section_invalid(format!(
                        "`{section}.{member_key}:` must be a map of member name to entry"
                    ))
                    .into(),
                );
            }
        }
        let Some(listed) = busbar_contract::yaml::ValueExt::get(written, "hooks") else {
            continue;
        };
        // A refusal names the block's key as written (its root term, G2), never the instance.
        let section = deploy
            .grammar
            .get()
            .map_or(*instance, |grammar| grammar.section_key_of(instance));
        match busbar_contract::yaml::from_value::<Vec<String>>(listed.clone()) {
            Ok(listed) => {
                if let Err(e) = crate::config::plane_sections::validate_section_hooks(
                    &format!("`{section}.hooks`"),
                    &listed,
                    &instance_names,
                ) {
                    errors.push(coded::config_section_invalid(e).into());
                }
                for hook in &listed {
                    if !deploy.hooks.contains_key(hook) {
                        errors.push(
                            coded::config_hook_invalid(format!(
                                "{section}.hooks: names `{hook}`, which is not defined in the \
                                 top-level `hooks:` map. Define it there, or remove the reference."
                            ))
                            .into(),
                        );
                    }
                }
            }
            Err(e) => errors.push(
                coded::config_section_invalid(format!(
                    "`{section}.hooks:` must be a list of hook names: {e}"
                ))
                .into(),
            ),
        }
    }
    // `upstream_credentials` is core's word, lifted off the plane's bag at every registration and at
    // the section's top, so the plane never judges it. `passthrough` sends the caller's credential to
    // the member's upstream: it is admitted only on a plane whose provider catalog serves its members
    // (its `member_paths`, the catalog-plane rule), whose callers may bring that upstream's own key.
    // Every other plane's caller credential is a Busbar credential, so `passthrough` there is refused
    // on each registration and on the section default, at `--validate`, at boot and on every apply
    // (all resolve here), never dropped or converted.
    let admits_passthrough = |instance: &str| {
        planes
            .iter()
            .any(|plane| plane.instance == instance && !plane.member_paths.is_empty())
    };
    for (&instance, written) in &core_sections {
        if admits_passthrough(instance) {
            continue;
        }
        let Ok(grammar) = deploy.grammar.get() else {
            continue;
        };
        let section = grammar.section_key_of(instance);
        // Its registrations, and its member sets (a set's `upstream_credentials` is its members'
        // default), each refused once.
        let mut pointers: Vec<&str> = grammar
            .registration_paths_of(instance)
            .iter()
            .map(String::as_str)
            .collect();
        for &set in crate::config::prepass::declared_set_paths(section) {
            if !pointers.contains(&set) {
                pointers.push(set);
            }
        }
        for member in min3::passthrough_registrations(section, written, &pointers) {
            errors.push(
                coded::config_section_invalid(format!(
                    "`{member}.upstream_credentials: passthrough` would send the caller's credential to \
                     this plane's upstream; this plane does not take a caller's own upstream key. Use \
                     `own` (Busbar's credential) or `connection`."
                ))
                .into(),
            );
        }
    }
    // A section's `upstream_credentials` default is core's word, lifted off the plane's bag: core
    // applies it to the members its provider catalog serves of that plane (the catalog judges it
    // there), and to nothing else. On a plane whose catalog serves none, any mode but the default
    // `own` would be honoured by nothing, so it is refused, never dropped; `passthrough` there is
    // refused for what it would send.
    for (instance, words) in &deploy.plane_reserved {
        let Some(mode) = busbar_contract::yaml::ValueExt::get(
            words,
            busbar_contract::section::UPSTREAM_CREDENTIALS_KEY,
        )
        .filter(|mode| !mode.is_null()) else {
            continue;
        };
        if admits_passthrough(instance.as_str()) {
            continue;
        }
        let section = deploy.grammar.get().map_or(instance.as_str(), |grammar| {
            grammar.section_key_of(instance)
        });
        let key = busbar_contract::section::UPSTREAM_CREDENTIALS_KEY;
        match busbar_contract::yaml::from_value::<busbar_contract::config::UpstreamCreds>(
            mode.clone(),
        ) {
            Ok(busbar_contract::config::UpstreamCreds::Own) => {}
            Ok(busbar_contract::config::UpstreamCreds::Passthrough) => errors.push(
                coded::config_section_invalid(format!(
                    "`{section}.{key}: passthrough` would send the caller's credential to this plane's \
                     upstream; this plane does not take a caller's own upstream key. Use `own` \
                     (Busbar's credential), or state `connection` on each registration."
                ))
                .into(),
            ),
            Ok(busbar_contract::config::UpstreamCreds::Connection) => errors.push(
                coded::config_section_invalid(format!(
                    "`{section}.{key}`: a section credential default applies only to the members \
                     busbar's provider catalog serves, and `{section}` has none, so it would be \
                     honoured by nothing. Remove it, or state the mode on each registration."
                ))
                .into(),
            ),
            Err(_) => errors.push(
                coded::config_section_invalid(format!(
                    "`{section}.{key}` must be `own`, `passthrough` or `connection`"
                ))
                .into(),
            ),
        }
    }
    let judged = deploy.declared.0.iter().map(|(s, c)| (*s, c));
    for (section, cfg) in judged {
        let g = cfg.container_gates();

        if let Err(e) = crate::config::plane_sections::validate_section_hooks(
            &format!("`{section}.hooks`"),
            &g.section_hooks,
            &crate::config::plane_sections::config_sections(),
        ) {
            errors.push(coded::config_section_invalid(e).into());
        }
        for hook in &g.section_hooks {
            if !deploy.hooks.contains_key(hook) {
                errors.push(coded::config_hook_invalid(format!(
                    "{section}.hooks: names `{hook}`, which is not defined in the top-level `hooks:` \
                     map. Define it there, or remove the reference."
                )).into());
            }
        }

        for (entry, hooks) in &g.containers {
            // HOOKS-ATTACH: a registration's own `hooks:` that is not a list of hook names is
            // refused here, never read as the names it happens to hold (or as none).
            let written = cfg.entry_document(entry);
            if written
                .as_ref()
                .and_then(|entry| entry.get(busbar_contract::section::REGISTRATION_HOOKS_KEY))
                .is_some_and(|listed| {
                    !listed
                        .as_array()
                        .is_some_and(|names| names.iter().all(|name| name.is_string()))
                })
            {
                errors.push(
                    coded::config_hook_invalid(format!(
                        "{section}.{entry}: `hooks:` must be a list of hook names from the \
                         top-level `hooks:` map"
                    ))
                    .into(),
                );
            }
            for hook in hooks {
                if !deploy.hooks.contains_key(hook) {
                    errors.push(
                        coded::config_hook_invalid(format!(
                        "{section}.{entry}: `hooks:` names `{hook}`, which is not defined in the \
                         top-level `hooks:` map. Define it there, or remove the reference."
                    ))
                        .into(),
                    );
                }
            }
        }
    }

    let declared = deploy.declared.0.values().map(AsRef::as_ref);
    for section in declared {
        for (path, provider_name) in section.member_provider_refs() {
            match resolved_providers.get(&provider_name) {
                None => {
                    let mut names: Vec<&str> =
                        resolved_providers.keys().map(String::as_str).collect();
                    names.sort();
                    errors.push(
                        coded::config_provider_reference_unknown(format!(
                        "{path} names '{provider_name}', which is not defined in the top-level \
                         `providers:` map. Valid providers: {}. Define it there, or fix the \
                         reference.",
                        if names.is_empty() {
                            "(none configured)".to_string()
                        } else {
                            names.join(", ")
                        }
                    ))
                        .into(),
                    );
                }
                Some(p) => {
                    if let Some(known) = section.known_protocols() {
                        if !known.contains(&p.protocol()) {
                            errors.push(coded::config_provider_reference_unknown(format!(
                                "{path} '{provider_name}' resolves to protocol '{}', but this plane \
                                 speaks only: {}. Point it at a provider whose protocol resolves to \
                                 one of those, or remove the reference.",
                                p.protocol(),
                                known.join(", ")
                            )).into());
                        }
                    }
                }
            }
        }
    }

    for cfg in deploy.declared.0.values() {
        if let Err(e) = cfg.validate_registry() {
            errors.push(coded::config_section_invalid(e).into());
        }
    }

    let mut plane_sections = std::collections::BTreeSet::new();
    for (section, present) in deploy.declared.0.iter().map(|(s, c)| (*s, c.is_present())) {
        if present {
            plane_sections.insert(section);
        }
    }

    // #359 SEC-L1: each root listener's plaintext acceptance, judged here so boot, reload, --validate and
    // admin publication refuse a malformed or contradictory one alike. A listener with neither TLS nor an
    // acceptance is refused by the validation pass (`listener_acceptance::refusals`).
    let listener_acceptances = listener_acceptance::resolve(deploy, &mut errors);

    for (section, tls) in [("tls", &deploy.tls), ("admin_tls", &deploy.admin_tls)] {
        if let Some(Err(e)) = tls.as_ref().map(TlsCfg::check) {
            errors.push(coded::config_section_invalid(format!("{section}: {e}")).into());
        }
    }

    {
        let admin_listen = &deploy.admin_listen;
        let exposed = !bind_is_loopback(admin_listen);
        let has_client_mtls = deploy
            .admin_tls
            .as_ref()
            .is_some_and(|t| t.requires_client_cert());
        if exposed && !has_client_mtls && deploy.admin_require_mtls {
            errors.push(
                coded::config_admin_listener_exposed(format!(
                "admin_listen '{admin_listen}' is network-exposed but the admin plane has no mTLS \
                 (admin_tls.client_ca is unset, or admin_tls.client_auth is optional). Require client certificates by supplying \
                 admin_tls.client_ca, bind admin_listen to loopback, or set admin_require_mtls: \
                 false to deliberately run a token-only admin plane (e.g. behind a mesh)."
            ))
                .into(),
            );
        }
    }

    let resolved_auth = deploy
        .auth
        .as_ref()
        .map(|a| resolve_auth(a, &deploy.identity_providers, &mut errors));
    let admin_auth_names: Vec<String> = resolved_auth.as_ref().map_or_else(
        || {
            default_admin_auth()
                .iter()
                .map(|e| e.name.clone())
                .collect()
        },
        |a| a.admin_auth.iter().map(|e| e.name.clone()).collect(),
    );

    let login_limits = crate::auth::login_limits::policy::resolve(
        deploy.auth.as_ref().map(|a| &a.login_limits),
        &deploy.identity_providers,
        &deploy.client_address,
    )
    .unwrap_or_else(|refusals| {
        errors.extend(refusals);
        Default::default()
    });

    let mut endpoint_resources: std::collections::HashMap<
        &'static str,
        std::sync::Arc<dyn std::any::Any + Send + Sync>,
    > = std::collections::HashMap::new();

    // The generation carries core's view of each section; a plane is handed its bag of it
    // (`prepass::plane_bag`).
    for (&section, value) in core_sections.iter().filter(|(_, v)| !v.is_null()) {
        // The configured-sections set holds section keys (root terms): every reader compares it
        // with `PlaneDecl::config_section`. The instance name keys the bag below.
        plane_sections.insert(deploy.grammar.get().map_or(section, |grammar| {
            recognizer::section_key_static(grammar, section)
        }));
        let raw: std::sync::Arc<dyn std::any::Any + Send + Sync> =
            std::sync::Arc::new((section, value.clone()));
        endpoint_resources.insert(section, raw);
    }

    let issuer = deploy
        .issuer
        .clone()
        .filter(|block| !block.is_null())
        .and_then(|block| {
            let Some(seam) = crate::issuer::seam::seam() else {
                errors.push(
                    coded::config_section_invalid(
                        "issuer: configured, but this binary links no issuer of core \
                         credentials (busbar-core-oauth2)",
                    )
                    .into(),
                );
                return None;
            };
            match (seam.check)(&block) {
                Ok(secret_refs) => Some(CheckedIssuance { block, secret_refs }),
                Err(refused) => {
                    errors.push(coded::config_section_invalid(refused).into());
                    None
                }
            }
        });

    let min3 = resolve_min3(deploy, &mut errors);
    // With no provider plane admitted, nothing can own a catalog option, so once a provider is
    // deployed every catalog entry is judged whole as before: a stray key takes no option (PM ruling,
    // 2026-11-17). With a plane admitted, a reached entry is judged by that plane's own schema in
    // `provider_catalog::resolve` and an unreached entry's options are untouched (41ba31d8d2,
    // native_provider_catalog 5c5bf279f7).
    if planes.is_empty() && !deploy.providers.is_empty() {
        let mut names: Vec<&String> = defs.keys().collect();
        names.sort();
        for name in names {
            if let Err(refusal) = crate::config::providers::judge_catalog_entry(name, &defs[name]) {
                errors.push(
                    coded::config_provider_invalid(format_args!("providers.yaml: {refusal}"))
                        .into(),
                );
            }
        }
    }
    // A provider a member reaches names a protocol some admitted plane declares (step E7). Judged
    // here, against the planes this read admitted, because this is the one place every serving
    // configuration is resolved with them; core keeps no list of its own.
    let supported = supported_provider_protocols(planes);
    for name in crate::plane_driver::provider_catalog::reached_providers(deploy, planes) {
        let Some(provider) = resolved_providers.get(name) else {
            continue;
        };
        // Every error_map class word is a StatusClass the engine can act on; any other word is
        // refused here, naming the valid set (the refusal validate carried before KA-F34).
        for (code, class) in provider.error_map() {
            if busbar_contract::upstream::StatusClass::parse(class).is_none() {
                let valid = busbar_contract::upstream::StatusClass::ALL
                    .iter()
                    .map(|c| c.token())
                    .collect::<Vec<_>>()
                    .join(", ");
                errors.push(
                    coded::config_provider_invalid(format!(
                        "provider '{name}' error_map code '{code}': invalid StatusClass \
                         '{class}', must be one of: {valid}"
                    ))
                    .into(),
                );
            }
        }
        // An absent protocol is refused by the catalog as a missing core field.
        if provider.protocol().is_empty() {
            continue;
        }
        if let Some(refusal) = provider_protocol_refusal(&supported, name, provider.protocol()) {
            errors.push(coded::config_provider_protocol_unknown(refusal).into());
        }
    }
    let mut catalogs = match crate::off_path::plane_provider_catalog::resolve_advised(
        deploy,
        &resolved_providers,
        planes,
        advisories,
    ) {
        Ok(catalogs) => catalogs,
        Err(refused) => {
            errors.extend(refused);
            Default::default()
        }
    };

    // PLUGIN-FAULT-POLICY N3: each `plugins.breakers.<instance>` block whose instance a config
    // section names is judged, then resolved, here, merged over its kind's default. Whether a block
    // names a configured plugin instance at all is judged by the composition root's one enumerator
    // of the instances it opens (N3 point 3: a dropped-in transport has no section), at boot, on
    // every apply and at `--validate` alike (`judge_plugin_breakers`).
    let plugin_breakers = plugin_breakers_of(
        deploy,
        core_sections
            .iter()
            .filter(|(_, value)| !value.is_null())
            .map(|(&instance, _)| instance),
        &mut errors,
    );

    // CALLER-KEY rules 1-4, at assembly (boot, `--validate` and every admin apply resolve here): each
    // Caller-source member (`upstream_credentials: passthrough`) is given the ONE carrier its protocol
    // declares that the data chain does not consume, or the configuration is refused with a published
    // code; a Caller-source member set is one provider, all Caller members; every caller-credential
    // grant names such a set. A configuration with no Caller-source member is untouched (rule 9).
    {
        let chain = caller_chain_carriers(
            resolved_auth.as_ref(),
            &min3.route_auth_instances,
            &deploy.identity_providers,
            deploy.grammar.prepared().map(|read| &**read),
        );
        let grants: Vec<&str> = resolved_auth
            .iter()
            .flat_map(|auth| auth.role_bindings.values())
            .flat_map(|table| table.values())
            .flat_map(|binding| binding.caller_credential_sets.iter())
            .map(String::as_str)
            .collect();
        // P12 (designer 2A-sec 15:48): a resolve with no admitted plane read (an apply holding no prepared read)
        // has no catalogs, so no member set is judged a Caller-source set: a grant of one is unjudged, and
        // unjudged is refused, never skipped.
        if !grants.is_empty() && planes.is_empty() && deploy.grammar.prepared().is_none() {
            errors.push(String::from(
                crate::diagnostics::CONFIG_CALLER_GRANT_UNKNOWN.coded(
                    "`allow_caller_credential` is stated, but this configuration was resolved with no admitted \
                     plane image, so no member set could be judged a passthrough set: an unjudged grant is \
                     refused",
                ),
            ));
        }
        errors.extend(crate::auth_bindings::caller_source::assemble(
            &mut catalogs,
            planes,
            &chain,
            &grants,
        ));
        for line in crate::auth_bindings::caller_source::chosen_lines(&catalogs) {
            advisories.info_line(line);
        }
    }

    // THE ONE PRICING TABLE, lowered onto the rate card's lanes beside the planes' own cards (their alias).
    let (priced_planes, priced_measured) =
        match pricing::lower(&deploy.pricing, &deploy.plane_rate_cards) {
            Ok(lowered) => lowered,
            Err(refused) => {
                errors.extend(refused);
                Default::default()
            }
        };
    if let Err(why) = measurement_rates::validate(&priced_measured) {
        errors.push(format!("pricing: {why}"));
    }

    if errors.is_empty() {
        let security = deploy.security.clone().unwrap_or_default();
        let retained_catalogs = std::sync::Arc::new(catalogs.clone());
        Ok(ResolvedConfig {
            catalogs,
            config: RootCfg {
                listen: deploy.listen.clone(),
                listen_explicit: deploy.listen_explicit,
                public_url: deploy.public_url.clone(),
                log: deploy.log.clone(),
                endpoint_resources,
                issuer,

                plane_defs: deploy
                    .declared
                    .0
                    .iter()
                    .map(|(s, c)| (*s, c.clone_box()))
                    .collect(),
                tls: deploy.tls.clone(),
                admin_listen: deploy.admin_listen.clone(),
                admin_tls: deploy.admin_tls.clone(),
                listener_acceptances,
                auth: resolved_auth,
                providers: resolved_providers,
                hooks: hooks_registry,
                admin_auth: admin_auth_names,
                groups: deploy.groups.clone(),
                // INTERFACE-MOVE row 10, once at config apply: each price-optional class a named lane
                // leaves unpriced is stated at 0 (free); a price-required one is validation's refusal.
                rate_card: measurement_rates::compose(
                    rate_card::with_optional_zeros(
                        compose_plane_rate_cards(None, &priced_planes),
                        &(crate::plane_driver::registry::plane_decls().iter())
                            .map(|d| &d.declaration)
                            .collect::<Vec<_>>(),
                    )
                    .as_ref(),
                    &priced_measured,
                ),
                plane_fees: deploy.plane_fees.clone(),
                plane_expected_units: deploy.plane_expected_units.clone(),
                store: deploy.store.clone(),
                secrets: deploy.secrets.clone(),
                // Core's every-walk attach comes only from the admin overlay (`overlay`), applied
                // after resolve; a plane block's section `hooks` are that plane's.
                global_hooks: Vec::new(),
                blocked_metadata_hosts: security.blocked_metadata_hosts,
                allow_metadata_hosts: security.allow_metadata_hosts,
                allow_all_metadata: security.allow_all_metadata,
                guard: Destinations {
                    block_private_addresses: deploy.outbound.block_private_addresses,
                    ..Destinations::default()
                },
                outbound_tls: deploy.outbound.tls.clone(),
                proxy_resolution: deploy.outbound.proxy_resolution,
                login_limits,

                limits: LimitsResolved::from_sections(
                    &deploy.limits,
                    &deploy.advanced,
                    &deploy.outbound,
                    &export,
                    &deploy.health,
                    &deploy.routing,
                ),
                export,
                identity_providers: deploy.identity_providers.clone(),
                operator_overlay_names: deploy.operator_overlay_names.clone(),
                operator_file_defs: None,
                export_defs: deploy.export.clone(),
                plane_sections,
                grammar: deploy
                    .grammar
                    .clone()
                    .with_provider_catalogs(retained_catalogs),
                min3,
                plugin_breakers,
            },
        })
    } else {
        Err(errors)
    }
}

/// PLUGIN-FAULT-POLICY N3: judge every `plugins.breakers.<instance>` block of `deploy` whose instance
/// a config section names (`planes`: the instance names of the written plane sections), refusals
/// into `errors`, and resolve those blocks, merged over their kind's default. A block naming an
/// instance no section names is not judged here: whether it names a configured plugin instance at
/// all is the composition root's one enumerator's to judge ([`judge_plugin_breakers`], N3 point 3),
/// so it is carried as written.
pub(crate) fn plugin_breakers_of<'a>(
    deploy: &'a DeployCfg,
    planes: impl Iterator<Item = &'a str>,
    errors: &mut Vec<String>,
) -> PluginBreakers {
    let (placed, twice) = configured_plugin_instances(deploy, planes);
    let sectioned: std::collections::BTreeMap<String, PluginBreakerCfg> = deploy
        .plugins
        .breakers
        .iter()
        .filter(|(instance, _)| {
            placed.contains_key(instance.as_str()) || twice.contains_key(instance.as_str())
        })
        .map(|(instance, block)| (instance.clone(), block.clone()))
        .collect();
    judged_plugin_breakers(&sectioned, &placed, &twice, errors)
        .with_as_written(deploy.plugins.breakers.clone())
}

/// PLUGIN-FAULT-POLICY N3 point 3 (charter rule 8: dropped-in and compiled-in are the same to core):
/// THE judge of every `plugins.breakers.<instance>` block, against `instances`, every plugin instance
/// the composition root opens, by name with its kind (its one enumerator: boot, every apply and
/// `--validate` alike). A block must name one of them (else refused under BUSBAR-3110, naming the
/// configured instances), a name configured under two kinds is refused, and each block merged over
/// its kind's default is judged in the member-set words; refusals into `errors`. The blocks that
/// pass are resolved: the cell configuration each instance is built from.
pub fn judge_plugin_breakers<'a>(
    breakers: &std::collections::BTreeMap<String, PluginBreakerCfg>,
    instances: impl IntoIterator<Item = (&'a str, busbar_contract::plugin::Kind)>,
    errors: &mut Vec<String>,
) -> PluginBreakers {
    let (placed, twice) = placed_plugin_instances(instances);
    judged_plugin_breakers(breakers, &placed, &twice, errors).with_as_written(breakers.clone())
}

/// Plugin instances by name, each with the kind it is configured under.
type PlacedInstances<'a> = std::collections::BTreeMap<&'a str, busbar_contract::plugin::Kind>;

/// The instance names configured under more than one kind, each with those kinds.
type TwiceNamed<'a> =
    std::collections::BTreeMap<&'a str, std::collections::BTreeSet<busbar_contract::plugin::Kind>>;

/// The one judgement of [`plugin_breakers_of`] and [`judge_plugin_breakers`]: `breakers` against the
/// instances `placed` (by name, with its kind) and the names configured under two kinds (`twice`).
fn judged_plugin_breakers(
    breakers: &std::collections::BTreeMap<String, PluginBreakerCfg>,
    placed: &PlacedInstances<'_>,
    twice: &TwiceNamed<'_>,
    errors: &mut Vec<String>,
) -> PluginBreakers {
    // Designer 2 on N3, point 2: a block names an instance by name alone, so a name configured
    // under two kinds is ambiguous: refused, and resolved for neither (never silently the first).
    for (instance, kinds) in twice {
        if !breakers.contains_key(*instance) {
            continue;
        }
        let kinds: Vec<String> = kinds.iter().map(ToString::to_string).collect();
        errors.push(
            coded::member_set_breaker_invalid(format!(
                "plugins.breakers.{instance}: the name `{instance}` is configured under two kinds \
                 ({}); a block names one plugin instance, so rename one of them",
                kinds.join(", ")
            ))
            .into(),
        );
    }
    let named: std::collections::BTreeMap<String, PluginBreakerCfg> = breakers
        .iter()
        .filter(|(instance, _)| !twice.contains_key(instance.as_str()))
        .map(|(instance, block)| (instance.clone(), block.clone()))
        .collect();
    crate::config_validate::check_plugin_breakers(&named, placed, errors);
    PluginBreakers::resolve(&named, placed)
}

/// Every plugin instance a config SECTION of `deploy` names, by instance name, with its kind: an
/// entry's key for `identity-providers`, `export`, `hooks` and `secrets` (and each secret shorthand
/// the read binds), the kind's root key for the one store and the instance name of each written
/// plane section (`planes`). Beside it, every name configured under more than one kind. A transport
/// has no section: its instance is its admitted image, placed by the root's one enumerator alone
/// ([`judge_plugin_breakers`]), so a dropped-in one and a compiled-in one are judged alike.
fn configured_plugin_instances<'a>(
    deploy: &'a DeployCfg,
    planes: impl Iterator<Item = &'a str>,
) -> (PlacedInstances<'a>, TwiceNamed<'a>) {
    use busbar_contract::plugin::Kind;
    let mut named: Vec<(&'a str, Kind)> = Vec::new();
    named.extend(
        deploy
            .identity_providers
            .keys()
            .map(|instance| (instance.as_str(), Kind::Auth)),
    );
    named.extend(
        deploy
            .export
            .keys()
            .map(|instance| (instance.as_str(), Kind::Export)),
    );
    named.extend(
        deploy
            .hooks
            .keys()
            .map(|instance| (instance.as_str(), Kind::Hook)),
    );
    named.extend(
        deploy
            .secrets
            .keys()
            .map(|instance| (instance.as_str(), Kind::Secret)),
    );
    if let Ok(grammar) = deploy.grammar.get() {
        named.extend(
            grammar
                .secret_instances
                .keys()
                .map(|instance| (instance.as_str(), Kind::Secret)),
        );
    }
    if deploy.store.is_some() {
        named.push((Kind::Store.root(), Kind::Store));
    }
    named.extend(planes.map(|instance| (instance, Kind::Plane)));
    placed_plugin_instances(named)
}

/// `instances` by name, with its kind (a name given twice under one kind is one instance), and
/// beside it every name given under more than one kind, with its kinds: a block naming one is
/// ambiguous.
fn placed_plugin_instances<'a>(
    instances: impl IntoIterator<Item = (&'a str, busbar_contract::plugin::Kind)>,
) -> (PlacedInstances<'a>, TwiceNamed<'a>) {
    let mut placed = std::collections::BTreeMap::new();
    let mut twice: TwiceNamed<'a> = std::collections::BTreeMap::new();
    for (instance, kind) in instances {
        let first = *placed.entry(instance).or_insert(kind);
        if first != kind {
            twice.entry(instance).or_default().extend([first, kind]);
        }
    }
    (placed, twice)
}

/// CALLER-KEY rule 2 with B4 and B5 as ruled (designer 2A-sec-B and 2A-sec-A 16:12): what the gate of a data seat
/// of this configuration consumes, by the ONE derivation the gate itself uses
/// ([`crate::auth::native_data::gate_consumed`]) over that seat's readers as this configuration states them: every
/// position of `auth.chain` and of a route's explicit chain alike (an auth image's D_CARRIER items read off the
/// admission, a cookie carrier as the field `cookie`, [`crate::auth_bindings::caller_source::consumed_fields`]), the
/// `keys` member's configured carriers, core's ticket verifier where `auth.signing_key` opens a ticket desk on the
/// seats (it reads `authorization`), nothing for `anonymous`. `authorization` is consumed only where one of them
/// reads it, so the 1.5.5 recipe (the caller's key on `Authorization` through an open relay) stays expressible.
/// FAIL CLOSED: a data-chain position whose image declares no carrier, or whose carriers core cannot read, may read
/// any field: it is unjudged (every Caller source is refused, BUSBAR-3414) and counts as reading `authorization` and
/// `cookie`. The admin chain (`auth.admin_auth`) is no reader of a data seat: it is mounted on the admin listener's
/// own seat (`admin_listen`), which serves no member set (AB3a: that slot is built only by the root's
/// `min3_physical::assemble_admin_slot`, from the admin mount's own core lines and export instances' admin routes,
/// never a plane seat's routes; the root hands the admin router to that slot alone, `main.rs` `admin_listen`). Every explicit route chain is counted for every seat (a
/// superset of any one seat's readers: closed, never open).
fn caller_chain_carriers(
    auth: Option<&AuthCfg>,
    explicit: &min3::RouteAuthInstances,
    providers: &IdentityProviders,
    read: Option<&grammar::PreparedConfigRead>,
) -> crate::auth_bindings::caller_source::ChainCarriers {
    use crate::auth::native_chain::BuiltIn;
    use crate::auth::native_data::GateReader;
    use crate::auth_bindings::caller_source::consumed_fields;
    let mut out = crate::auth_bindings::caller_source::ChainCarriers::default();
    let mut fields: Vec<Box<str>> = Vec::new();
    let mut undeclared = false;
    let mut ticket = false;
    if let Some(auth) = auth {
        ticket = auth.signing_key.is_some();
        let mut positions: Vec<(&str, &str)> = auth
            .chain
            .iter()
            .map(|entry| (entry.name.as_str(), entry.module.as_str()))
            .collect();
        for name in explicit.values().flatten() {
            let module = providers
                .get(&**name)
                .map_or(&**name, |provider| provider.module.as_str());
            if !positions.iter().any(|(known, _)| *known == &**name) {
                positions.push((&**name, module));
            }
        }
        for (name, module) in positions {
            if module == KEYS_MODULE {
                match auth.key_carriers() {
                    Ok(carriers) => fields.extend(carriers.names().map(Box::<str>::from)),
                    Err(_) => {
                        out.unjudged.push(name.into());
                        undeclared = true;
                    }
                }
            } else if !BuiltIn::is(module) {
                match read.and_then(|read| read.auth_carriers_of(module)) {
                    Some(carriers) if !carriers.is_empty() => {
                        fields.extend(consumed_fields(&carriers).into_iter().map(Box::<str>::from))
                    }
                    _ => {
                        out.unjudged.push(name.into());
                        undeclared = true;
                    }
                }
            }
        }
    }
    out.consumed = crate::auth::native_data::gate_consumed(
        fields
            .iter()
            .map(|field| GateReader::Reads(field))
            .chain(undeclared.then_some(GateReader::Undeclared))
            .chain(ticket.then_some(GateReader::Authorization)),
    )
    .to_vec();
    out
}

/// The linked crypto backend judges its own root section, or its absence, wherever a configuration
/// is resolved: boot (before any listener binds), `--validate` and every reload candidate. Core
/// never reads the block; the backend's refusal (a `SelfTest` code verbatim) joins `errors` under
/// the section's name, so that boot, validation or reload fails. A backend that owns no section is
/// handed `None`.
fn accept_backend_section(block: Option<&busbar_contract::yaml::Value>, errors: &mut Vec<String>) {
    let section =
        busbar_contract::crypto::CONFIG_SECTION.unwrap_or(busbar_contract::crypto::BACKEND);
    let text = match block.map(busbar_contract::json::to_string).transpose() {
        Ok(text) => text,
        Err(error) => {
            errors.push(coded::config_section_invalid(format!("{section}: {error}")).into());
            return;
        }
    };
    if let Err(refused) = busbar_contract::crypto::accept_section(text.as_deref()) {
        errors.push(coded::config_section_invalid(format!("{section}: {refused}")).into());
    }
}

/// The MIN-3 keys of `deploy` ([`min3::parse_min3`]), with the
/// `upstreams:` entries typed once ([`crate::upstreams::ConfiguredUpstreams::from_config`]), so a bad entry refuses
/// the load (and `--validate`) rather than first at boot. Every refusal joins `errors`: a BUSBAR-3163 text as it
/// is, any other as CONFIG_SECTION_INVALID. Refused = the empty config (the load fails on `errors` anyway).
fn resolve_min3(deploy: &DeployCfg, errors: &mut Vec<String>) -> min3::Min3Config {
    let code = |text: String| -> String {
        if text.starts_with("BUSBAR-") {
            text
        } else {
            coded::config_section_invalid(text).into()
        }
    };
    match min3::parse_min3(deploy) {
        Ok(parsed) => parsed,
        Err(refused) => {
            errors.extend(refused.into_iter().map(code));
            min3::Min3Config::default()
        }
    }
}

/// The wire formats a provider's `protocol` may name under one read, from what the admitted planes
/// declare and never from a list of core's own: each new-interface plane image the read admitted
/// with a provider schema states its wire formats in its description (D_PROVIDER_PROTOCOL), and a registered
/// old-interface plane lists its provider wire formats on its row. Old-interface rows first, in
/// registration order; then each admitted plane's, in the order given; each wire format once. Built
/// once per resolve and dropped with it.
fn supported_provider_protocols(
    planes: &[crate::plane_driver::provider_catalog::ProviderPlane],
) -> Vec<&str> {
    let mut supported: Vec<&str> = crate::plane_driver::dispatch::provider_protocols();
    for word in planes
        .iter()
        .flat_map(|plane| plane.protocols.iter().map(String::as_str))
    {
        if !supported.contains(&word) {
            supported.push(word);
        }
    }
    supported
}

/// A provider naming a protocol outside `supported` is refused, naming the supported ones.
fn provider_protocol_refusal(supported: &[&str], provider: &str, protocol: &str) -> Option<String> {
    if supported.contains(&protocol) {
        return None;
    }
    if supported.is_empty() {
        return Some(format!(
            "provider '{provider}' uses unknown protocol '{protocol}' (supported: none; no \
             admitted plane declares a provider protocol)"
        ));
    }
    // docs/errors/1.6/BUSBAR-3126.md: "has unknown protocol '<p>': must be one of: <words>", the
    // words in sorted order (one stable list whatever order the planes were admitted in).
    let mut words = supported.to_vec();
    words.sort();
    Some(format!(
        "provider '{provider}' has unknown protocol '{protocol}': must be one of: {}",
        words.join(", ")
    ))
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/provider_protocol_tests.rs"]
mod provider_protocol_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/advanced_destinations_tests.rs"]
mod advanced_destinations_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/retired_advanced_tests.rs"]
mod retired_advanced_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/moved_advanced_tests.rs"]
mod moved_advanced_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/worker_threads_tests.rs"]
mod worker_threads_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/documented_defaults_tests.rs"]
mod documented_defaults_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/usage_flush_tests.rs"]
mod usage_flush_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/schema_snapshot_tests.rs"]
mod schema_snapshot_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/upstream_protocol_tests.rs"]
mod upstream_protocol_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/config_backcompat_corpus.rs"]
mod config_backcompat_corpus;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/yaml_goldens.rs"]
mod yaml_goldens;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/provider_refusal_pins.rs"]
mod provider_refusal_pins;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/resolved_provider_tests.rs"]
mod resolved_provider_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/shipped_structured_outputs_tests.rs"]
mod shipped_structured_outputs_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/provider_debug_redaction_tests.rs"]
mod provider_debug_redaction_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/one_root_term.rs"]
mod one_root_term;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/pricing_tests.rs"]
mod pricing_tests;

pub mod auth;
pub mod hooks;
pub mod limits;
pub mod listener_acceptance;
pub mod member_sets;
pub mod min3;
pub mod plane_sections;
pub mod providers;
pub mod sections;
pub mod sets;
pub mod tls;

/// A resolved on_error/on_empty TERMINAL. `Weighted` (default) is the non-negotiable safety
/// stance: a broken/slow policy is indistinguishable from no policy and NEVER blocks or fails a
/// request. `Reject` is fail-closed (503). `First` uses the configured member order (a
/// deterministic degraded pick). The `on_error` CONFIG field is a free string (a fallback chain of
/// hook names bottoming out on one of these three reserved terminals); `on_empty` parses this enum
/// directly.
#[derive(Debug, Deserialize, Serialize, Clone, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PolicyOnError {
    #[default]
    Weighted,
    Reject,
    First,
}

pub use providers::ProviderAuth;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/config_boundary_tests.rs"]
mod config_boundary_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
mod provider_grammar;

impl std::fmt::Debug for RootCfg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RootCfg")
            .field("listen", &self.listen)
            .field("listen_explicit", &self.listen_explicit)
            .field("public_url", &"<redacted>")
            .field("log", &self.log)
            .field("endpoint_resources", &self.endpoint_resources)
            .field("issuer", &self.issuer)
            .field("plane_defs", &self.plane_defs)
            .field("tls", &self.tls)
            .field("admin_listen", &self.admin_listen)
            .field("admin_tls", &self.admin_tls)
            .field("listener_acceptances", &self.listener_acceptances)
            .field("auth", &self.auth)
            .field("providers", &self.providers)
            .field("hooks", &self.hooks)
            .field("admin_auth", &self.admin_auth)
            .field("groups", &self.groups)
            .field("rate_card", &self.rate_card)
            .field("plane_fees", &self.plane_fees)
            .field("store", &self.store)
            .field("secrets", &self.secrets)
            .field("global_hooks", &self.global_hooks)
            .field("blocked_metadata_hosts", &self.blocked_metadata_hosts)
            .field("allow_metadata_hosts", &self.allow_metadata_hosts)
            .field("allow_all_metadata", &self.allow_all_metadata)
            .field("guard", &self.guard)
            .field("limits", &self.limits)
            .field("export", &self.export)
            .field("identity_providers", &self.identity_providers)
            .field("export_defs", &self.export_defs)
            .field("plane_sections", &self.plane_sections)
            .finish()
    }
}

impl std::fmt::Debug for DeployCfg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeployCfg")
            .field("config_version", &self.config_version)
            .field("listen_explicit", &self.listen_explicit)
            .field(
                "document_source_fingerprints",
                &self.document_source_fingerprints,
            )
            .field("listen", &self.listen)
            .field("public_url", &"<redacted>")
            .field("tls", &self.tls)
            .field("listen_insecure_transport", &self.listen_insecure_transport)
            .field("admin_listen", &self.admin_listen)
            .field("config", &self.config)
            .field("providers_file", &self.providers_file)
            .field("log", &self.log)
            .field("issuer", &self.issuer)
            .field("admin_tls", &self.admin_tls)
            .field(
                "admin_listen_insecure_transport",
                &self.admin_listen_insecure_transport,
            )
            .field(
                "inert_listener_acceptances",
                &self.inert_listener_acceptances,
            )
            .field("admin_require_mtls", &self.admin_require_mtls)
            .field("auth", &self.auth)
            .field("identity_providers", &self.identity_providers)
            .field("providers", &self.providers)
            .field("hooks", &self.hooks)
            .field("groups", &self.groups)
            .field("plane_rate_cards", &self.plane_rate_cards)
            .field("plane_fees", &self.plane_fees)
            .field("plane_insecure_transport", &self.plane_insecure_transport)
            .field("plane_routes", &self.plane_routes)
            .field("plane_reserved", &self.plane_reserved)
            .field("plane_registration_hooks", &self.plane_registration_hooks)
            .field("instance_sections", &self.instance_sections)
            .field("store", &self.store)
            .field("secrets", &self.secrets)
            .field("advanced", &self.advanced)
            .field("shutdown", &self.shutdown)
            .field("node", &self.node)
            .field("client_address", &self.client_address)
            .field("outbound", &self.outbound)
            .field("carried", &self.carried)
            .field("export", &self.export)
            .field("declared", &self.declared)
            .field("plugins", &self.plugins)
            .field("security", &self.security)
            .field("limits", &self.limits)
            .field("health", &self.health)
            .field("routing", &self.routing)
            .field("records", &self.records)
            .finish()
    }
}

impl std::fmt::Debug for UrlFetch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UrlFetch")
            .field("url", &"<redacted>")
            .field("sha256", &self.sha256)
            .finish()
    }
}

impl std::fmt::Debug for FetchTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FetchTarget")
            .field("url", &"<redacted>")
            .field("sha256", &self.sha256)
            .field("filename", &self.filename)
            .finish()
    }
}

mod shutdown;
pub use shutdown::ShutdownCfg;
mod node;
pub use node::NodeCfg;
