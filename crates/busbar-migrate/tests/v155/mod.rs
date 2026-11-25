// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What v1.5.5 accepted of a deployment document, vendored from the v1.5.5 tag so a test states
//! what 1.5.5 read instead of what a comment claims. [`refusals`] is the whole surface: the
//! document parsed as 1.5.5 parsed it, then the boot rules a hosted-login deployment meets.
//!
//! Vendored field for field (`git show v1.5.5:<path>`); every struct is `deny_unknown_fields`
//! there and here:
//! - crates/busbar/src/config/mod.rs: `DeployCfg` (every top-level key), `IdentityProviderCfg`,
//!   `BrowserLoginCfg` (633-645: `client_secret` and `client_id`, nothing else), `AuthDeployCfg`,
//!   `RoleBindingCfg`, `ProviderDeploy`, `ModelCfg`, `PoolCfg`'s raw shape and `PoolMember`,
//!   `StoreCfg`, `PluginsCfg`, `PluginsTrustCfg`, `PluginPublisher`; crates/busbar/src/config/
//!   groups.rs: `GroupCfg`, `ChildDefault`; crates/secret-ref/src/lib.rs: `SecretRef`'s accepted
//!   shapes. A block no hosted-login document writes (`tls`, `hooks`, `export`, `advanced`, a
//!   limit row, ...) is read as any value: its key is accepted where 1.5.5 accepted it, and its
//!   contents are not judged here.
//! - The boot rules: provider resolution and `token:` placement (config/mod.rs `resolve_auth`,
//!   `validate_token_placement`); `browser_login` needs `public_url` (config_validate/mod.rs:1098);
//!   role bindings name an active provider and an existing group, `key_ttl` parses
//!   (config_validate/mod.rs:1108-1147, admin/mod.rs:123); `keys` needs `signing_key` and a mint
//!   path (config_validate/mod.rs:1251-1282); pools have members (config_validate/mod.rs:564); a
//!   plugin module or a plugin store needs `plugins.enabled` (main.rs:1842-1893,
//!   `plugins_preflight`).
//! - The OIDC plugin's settings: `OidcConfig` of busbar-auth-oidc v1.0.6 (auth-oidc/src/lib.rs),
//!   the release that recorded busbar 1.5.5 (`.busbar-ref`): `deny_unknown_fields`, `issuer` and
//!   `audience` required.
//!
//! Not judged: what the deployment's machine holds (the plugin archives in `plugins.dir`, their
//! signatures, the secrets a reference names).

use std::collections::BTreeMap;

use busbar_contract::yaml::{self, Value, ValueExt as _};
use serde::de::IgnoredAny;
use serde::Deserialize;

const KEYS: &str = "keys";
const ADMIN_TOKENS: &str = "admin-tokens";
/// `BUILTIN_IDENTITY_PROVIDERS`: the modules 1.5.5 handled inline, never a plugin.
const BUILTIN_IDENTITY_PROVIDERS: [&str; 2] = [KEYS, ADMIN_TOKENS];
/// `GOVERNANCE_STORE_MEMORY`: the compiled-in store, the default.
const MEMORY_STORE: &str = "memory";
/// `RESERVED_POOLS_SECTION_KEYS`: section knobs under `pools:`, never pool names.
const RESERVED_POOLS_SECTION_KEYS: [&str; 2] = ["hooks", "upstream_credentials"];
/// The admin scopes 1.5.5 knew (`Scope::parse`).
const ADMIN_SCOPES: [&str; 2] = ["read-only", "full"];

/// A module's own opaque settings (`serde_json::Map` in 1.5.5): a mapping of any values.
type Settings = BTreeMap<String, IgnoredAny>;

/// `DeployCfg`: config.yaml.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeployCfg {
    #[serde(default, rename = "listen")]
    _listen: Option<String>,
    #[serde(default)]
    public_url: Option<String>,
    #[serde(default, rename = "tls")]
    _tls: Option<IgnoredAny>,
    #[serde(default, rename = "admin_listen")]
    _admin_listen: Option<String>,
    #[serde(default, rename = "config")]
    _config: Option<IgnoredAny>,
    #[serde(default, rename = "providers_file")]
    _providers_file: Option<String>,
    #[serde(default, rename = "admin_tls")]
    _admin_tls: Option<IgnoredAny>,
    #[serde(default, rename = "admin_require_mtls")]
    _admin_require_mtls: Option<bool>,
    #[serde(default)]
    auth: Option<AuthDeployCfg>,
    #[serde(default, rename = "identity-providers")]
    identity_providers: BTreeMap<String, IdentityProviderCfg>,
    /// Required: 1.5.5 has no default for it.
    #[serde(rename = "providers")]
    _providers: BTreeMap<String, ProviderDeploy>,
    /// Required: 1.5.5 has no default for it.
    #[serde(rename = "models")]
    _models: BTreeMap<String, ModelCfg>,
    /// `PoolsCfg` has its own `Deserialize` in 1.5.5; [`pools`] reads it from the tree.
    #[serde(default, rename = "pools")]
    _pools: Option<IgnoredAny>,
    #[serde(default, rename = "hooks")]
    _hooks: Option<IgnoredAny>,
    #[serde(default)]
    groups: BTreeMap<String, GroupCfg>,
    #[serde(default, rename = "rate_card")]
    _rate_card: Option<IgnoredAny>,
    #[serde(default, rename = "per_request_fee")]
    _per_request_fee: Option<i64>,
    #[serde(default)]
    store: Option<StoreCfg>,
    #[serde(default, rename = "secrets")]
    _secrets: Option<IgnoredAny>,
    #[serde(default, rename = "advanced")]
    _advanced: Option<IgnoredAny>,
    #[serde(default, rename = "export")]
    _export: Option<IgnoredAny>,
    #[serde(default)]
    plugins: Option<PluginsCfg>,
    #[serde(default, rename = "security")]
    _security: Option<IgnoredAny>,
    #[serde(default, rename = "limits")]
    _limits: Option<IgnoredAny>,
    #[serde(default, rename = "health")]
    _health: Option<IgnoredAny>,
    #[serde(default, rename = "routing")]
    _routing: Option<IgnoredAny>,
}

/// `IdentityProviderCfg`: one `identity-providers.<name>` definition.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityProviderCfg {
    module: String,
    #[serde(default)]
    max_admin_scope: Option<String>,
    #[serde(default)]
    token: Option<SecretRef>,
    #[serde(default)]
    browser_login: Option<BrowserLoginCfg>,
    #[serde(default, rename = "settings")]
    _settings: Settings,
}

/// `BrowserLoginCfg`: the hosted-login button's client, and nothing else.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowserLoginCfg {
    #[serde(default, rename = "client_secret")]
    _client_secret: Option<SecretRef>,
    #[serde(default, rename = "client_id")]
    _client_id: Option<String>,
}

/// `AuthDeployCfg`: the `auth:` block.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthDeployCfg {
    #[serde(default)]
    signing_key: Option<SecretRef>,
    #[serde(default)]
    chain: Vec<String>,
    #[serde(default = "default_admin_auth")]
    admin_auth: Vec<String>,
    #[serde(default)]
    role_bindings: BTreeMap<String, BTreeMap<String, RoleBindingCfg>>,
    #[serde(default)]
    key_ttl: Option<String>,
}

fn default_admin_auth() -> Vec<String> {
    vec![ADMIN_TOKENS.to_owned()]
}

/// `RoleBindingCfg`: one `auth.role_bindings.<provider>.<role>` grant.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleBindingCfg {
    #[serde(default, rename = "allowed_pools")]
    _allowed_pools: Option<Vec<String>>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    admin_scope: Option<String>,
}

/// `ProviderDeploy`: one `providers.<name>` entry.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderDeploy {
    #[serde(rename = "api_key")]
    _api_key: SecretRef,
    #[serde(default, rename = "protocol")]
    _protocol: Option<String>,
    #[serde(default, rename = "base_url")]
    _base_url: Option<String>,
    #[serde(default, rename = "error_map")]
    _error_map: Option<BTreeMap<String, String>>,
    #[serde(default, rename = "path")]
    _path: Option<String>,
    #[serde(default, rename = "path_base")]
    _path_base: Option<String>,
    #[serde(default, rename = "token_url")]
    _token_url: Option<String>,
    #[serde(default, rename = "scope")]
    _scope: Option<String>,
    #[serde(default, rename = "subject")]
    _subject: Option<String>,
    #[serde(default, rename = "auth")]
    _auth: Option<IgnoredAny>,
    #[serde(default, rename = "allow_metadata_hosts")]
    _allow_metadata_hosts: Option<Vec<String>>,
    #[serde(default, rename = "health")]
    _health: Option<IgnoredAny>,
}

/// `ModelCfg`: one `models.<name>` entry.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelCfg {
    #[serde(default, rename = "max_requests")]
    _max_requests: Option<i64>,
    #[serde(rename = "provider")]
    _provider: String,
    #[serde(default, rename = "max_concurrent")]
    _max_concurrent: Option<usize>,
    #[serde(default, rename = "default_max_tokens")]
    _default_max_tokens: Option<u32>,
    #[serde(default, rename = "upstream_model")]
    _upstream_model: Option<String>,
    #[serde(default, rename = "attempt_timeout_ms")]
    _attempt_timeout_ms: Option<u64>,
    #[serde(default, rename = "reasoning")]
    _reasoning: Option<bool>,
    #[serde(default, rename = "prompt_caching")]
    _prompt_caching: Option<bool>,
}

/// `PoolCfg`'s `RawPoolCfg`: one pool under `pools:`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPoolCfg {
    #[serde(default)]
    members: Vec<PoolMember>,
    #[serde(default, rename = "breaker")]
    _breaker: Option<IgnoredAny>,
    #[serde(default, rename = "failover")]
    _failover: Option<IgnoredAny>,
    #[serde(default, rename = "on_exhausted")]
    _on_exhausted: Option<IgnoredAny>,
    #[serde(default, rename = "affinity")]
    _affinity: Option<IgnoredAny>,
    #[serde(default, rename = "hooks")]
    _hooks: Option<Vec<String>>,
    #[serde(default, rename = "upstream_credentials")]
    _upstream_credentials: Option<IgnoredAny>,
}

/// `PoolMember`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PoolMember {
    #[serde(rename = "model")]
    _model: String,
    #[serde(default, rename = "weight")]
    _weight: Option<u32>,
    #[serde(default, rename = "context_max")]
    _context_max: Option<usize>,
    #[serde(default, rename = "tier")]
    _tier: Option<String>,
    #[serde(default, rename = "attempt_timeout_ms")]
    _attempt_timeout_ms: Option<u64>,
    #[serde(default, rename = "reasoning")]
    _reasoning: Option<bool>,
    #[serde(default, rename = "tags")]
    _tags: Option<Vec<String>>,
}

/// `GroupCfg`: one `groups.<name>` entry.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupCfg {
    #[serde(default, rename = "parent")]
    _parent: Option<String>,
    #[serde(default, rename = "enabled")]
    _enabled: Option<bool>,
    #[serde(default, rename = "limits")]
    _limits: Option<Vec<IgnoredAny>>,
    #[serde(default, rename = "child_default")]
    _child_default: Option<ChildDefault>,
}

/// `ChildDefault`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChildDefault {
    #[serde(default, rename = "limits")]
    _limits: Option<Vec<IgnoredAny>>,
}

/// `StoreCfg`: the `store:` block.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreCfg {
    #[serde(default = "default_store")]
    module: String,
    #[serde(default, rename = "settings")]
    _settings: Settings,
}

fn default_store() -> String {
    MEMORY_STORE.to_owned()
}

/// `PluginsCfg`: the `plugins:` block.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginsCfg {
    #[serde(default)]
    enabled: bool,
    #[serde(default, rename = "dir")]
    _dir: Option<String>,
    #[serde(default, rename = "trust")]
    _trust: Option<PluginsTrustCfg>,
    #[serde(default, rename = "min_versions")]
    _min_versions: Option<BTreeMap<String, String>>,
    #[serde(default, rename = "fetch")]
    _fetch: Option<Vec<IgnoredAny>>,
}

/// `PluginsTrustCfg`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginsTrustCfg {
    #[serde(default, rename = "publishers")]
    _publishers: Option<Vec<PluginPublisher>>,
    #[serde(default, rename = "allow_unsigned")]
    _allow_unsigned: Option<bool>,
    #[serde(default, rename = "allow_third_party")]
    _allow_third_party: Option<bool>,
}

/// `PluginPublisher`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginPublisher {
    #[serde(rename = "name")]
    _name: String,
    #[serde(rename = "public_key")]
    _public_key: String,
}

/// busbar-auth-oidc v1.0.6 `OidcConfig`: the settings of a `module: oidc` provider.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OidcConfig {
    #[serde(rename = "issuer")]
    _issuer: String,
    #[serde(rename = "audience")]
    _audience: String,
    #[serde(default, rename = "jwks_url")]
    _jwks_url: Option<String>,
    #[serde(default, rename = "role_claim")]
    _role_claim: Option<String>,
    #[serde(default, rename = "jwks_min_refetch_secs")]
    _jwks_min_refetch_secs: Option<u64>,
    #[serde(default, rename = "jwks_ttl_secs")]
    _jwks_ttl_secs: Option<u64>,
    #[serde(default, rename = "ca_cert_pem")]
    _ca_cert_pem: Option<String>,
    #[serde(default, rename = "client_id")]
    _client_id: Option<String>,
    #[serde(default, rename = "scopes")]
    _scopes: Option<Vec<String>>,
    #[serde(default, rename = "authorization_endpoint")]
    _authorization_endpoint: Option<String>,
    #[serde(default, rename = "token_endpoint")]
    _token_endpoint: Option<String>,
}

/// `SecretRef`: `{ module, settings? }`, `{ env }` or `{ file }`, never an inline literal.
struct SecretRef;

/// The keys a [`SecretRef`] map may hold; which combinations 1.5.5 took is its `Deserialize`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretRefMap {
    #[serde(default)]
    module: Option<String>,
    #[serde(default)]
    settings: Option<Settings>,
    #[serde(default)]
    env: Option<String>,
    #[serde(default)]
    file: Option<String>,
}

impl<'de> Deserialize<'de> for SecretRef {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let custom = |message: &str| <D::Error as serde::de::Error>::custom(message);
        let SecretRefMap {
            module,
            settings,
            env,
            file,
        } = SecretRefMap::deserialize(deserializer)?;
        let sugar = match (env, file) {
            (Some(_), Some(_)) => {
                return Err(custom(
                    "a secret reference takes exactly one of `env:` / `file:`",
                ))
            }
            (Some(value), None) | (None, Some(value)) => Some(value),
            (None, None) => None,
        };
        match (module, sugar) {
            (Some(_), Some(_)) => Err(custom(
                "a secret reference is either `{ module: …, settings: … }` or the `{ env: … }` / \
                 `{ file: … }` sugar, not both",
            )),
            (Some(module), None) if module.trim().is_empty() => {
                Err(custom("a secret reference `module:` must be non-empty"))
            }
            (Some(_), None) => Ok(Self),
            (None, Some(_)) if settings.is_some() => Err(custom(
                "the `{ env: … }` / `{ file: … }` sugar takes no `settings:`",
            )),
            (None, Some(value)) if value.trim().is_empty() => Err(custom(
                "a `{ env: … }` / `{ file: … }` secret reference must name a non-empty value",
            )),
            (None, Some(_)) => Ok(Self),
            (None, None) => Err(custom(
                "a secret reference needs `module:` (with optional `settings:`) or the \
                 `{ env: <VAR> }` / `{ file: <path> }` sugar",
            )),
        }
    }
}

/// admin/mod.rs `parse_duration_secs`: `<n><s|m|h|d>`, at most ten years.
fn parse_duration_secs(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let split = s
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| "duration needs a unit (s|m|h|d), e.g. 7d".to_owned())?;
    let (num, unit) = s.split_at(split);
    let n: u64 = num
        .parse()
        .map_err(|_| format!("invalid duration '{s}': expected <number><s|m|h|d>"))?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        other => return Err(format!("invalid duration unit '{other}': use s|m|h|d")),
    };
    n.checked_mul(mult)
        .filter(|v| *v <= 10 * 365 * 86_400)
        .ok_or_else(|| "duration is too large (max 10 years)".to_owned())
}

/// How a refusal of the document's parse begins: 1.5.5 could not read the document at all.
pub const UNPARSED: &str = "1.5.5 does not parse the document: ";

/// Every refusal 1.5.5 gave `text`, a config.yaml (empty: 1.5.5 accepted it). A provider whose
/// `module:` is one of `oidc_modules` is the OIDC plugin, and its `settings:` are read as that
/// plugin read them.
pub fn refusals(text: &str, oidc_modules: &[&str]) -> Vec<String> {
    let cfg: DeployCfg = match yaml::from_str(text) {
        Ok(cfg) => cfg,
        Err(error) => return vec![format!("{UNPARSED}{error}")],
    };
    let tree: Value = match yaml::from_str(text) {
        Ok(tree) => tree,
        Err(error) => return vec![format!("the document is not YAML: {error}")],
    };
    let mut errors = Vec::new();
    pools(&tree, &mut errors);
    oidc_settings(&tree, &cfg, oidc_modules, &mut errors);
    auth(&cfg, &mut errors);
    plugins(&cfg, &mut errors);
    errors
}

/// `PoolsCfg`'s `Deserialize`, and the empty-pool rule.
fn pools(tree: &Value, errors: &mut Vec<String>) {
    let Some(section) = tree.get("pools") else {
        return;
    };
    if section.is_null() {
        return;
    }
    let Some(pairs) = section.as_mapping() else {
        errors.push("pools: is not a mapping".to_owned());
        return;
    };
    for (name, pool) in pairs {
        let name = name.as_str().unwrap_or_default();
        if RESERVED_POOLS_SECTION_KEYS.contains(&name) {
            if pool.is_mapping() {
                errors.push(format!(
                    "pools.{name} is a reserved section key, not a pool name"
                ));
            }
            continue;
        }
        match yaml::from_value::<RawPoolCfg>(pool.clone()) {
            Ok(raw) if raw.members.is_empty() => {
                errors.push(format!("pool '{name}' has no members"));
            }
            Ok(_) => {}
            Err(error) => errors.push(format!("pools.{name}: {error}")),
        }
    }
}

/// The OIDC plugin's own read of its provider's `settings:`.
fn oidc_settings(tree: &Value, cfg: &DeployCfg, oidc_modules: &[&str], errors: &mut Vec<String>) {
    for (name, def) in &cfg.identity_providers {
        if !oidc_modules.contains(&def.module.trim()) {
            continue;
        }
        let settings = tree
            .at("identity-providers")
            .at(name.as_str())
            .get("settings")
            .filter(|settings| !settings.is_null());
        let Some(settings) = settings else {
            errors.push(format!(
                "identity-providers.{name}: the oidc plugin requires config (issuer, audience); \
                 none provided"
            ));
            continue;
        };
        if let Err(error) = yaml::from_value::<OidcConfig>(settings.clone()) {
            errors.push(format!("identity-providers.{name}.settings: {error}"));
        }
    }
}

/// `resolve_auth` and the `auth:` rules of config_validate.
fn auth(cfg: &DeployCfg, errors: &mut Vec<String>) {
    let Some(auth) = cfg.auth.as_ref() else {
        return;
    };
    let providers = &cfg.identity_providers;
    // Every non-built-in definition is a hosted-login method, keyed by its name.
    let methods: Vec<(&str, &IdentityProviderCfg)> = providers
        .iter()
        .filter(|(_, def)| !BUILTIN_IDENTITY_PROVIDERS.contains(&def.module.trim()))
        .map(|(name, def)| (name.as_str(), def))
        .collect();
    let mut active: Vec<&str> = methods.iter().map(|(name, _)| *name).collect();
    let mut verifies_signed_keys = false;
    let mut mint_path = auth.admin_auth.is_empty();
    for (plane, names) in [("chain", &auth.chain), ("admin_auth", &auth.admin_auth)] {
        for name in names {
            let module = match providers.get(name) {
                Some(def) => {
                    let module = def.module.trim();
                    if module.is_empty() {
                        errors.push(format!(
                            "identity-providers.{name}.module must be a non-empty module name"
                        ));
                    }
                    if def.token.is_some() && module != ADMIN_TOKENS {
                        errors.push(format!(
                            "identity-providers.{name}: `token:` is the built-in `admin-tokens` \
                             operator credential and is meaningless on `module: {module}`"
                        ));
                    }
                    if let Some(scope) = def.max_admin_scope.as_deref() {
                        if !ADMIN_SCOPES.contains(&scope) {
                            errors.push(format!(
                                "unknown max_admin_scope '{scope}': expected read-only or full"
                            ));
                        }
                    }
                    if plane == "admin_auth"
                        && ((module == ADMIN_TOKENS && def.token.is_some())
                            || (module != ADMIN_TOKENS
                                && def.max_admin_scope.as_deref() == Some("full")))
                    {
                        mint_path = true;
                    }
                    module
                }
                None if BUILTIN_IDENTITY_PROVIDERS.contains(&name.as_str()) => name.as_str(),
                None => {
                    errors.push(format!(
                        "auth.{plane} references '{name}', which is not defined in \
                         `identity-providers:` (and is not a built-in: keys / admin-tokens)"
                    ));
                    name.as_str()
                }
            };
            if plane == "chain" && module == KEYS {
                verifies_signed_keys = true;
            }
            active.push(module);
        }
    }
    if cfg.public_url.is_none() && methods.iter().any(|(_, def)| def.browser_login.is_some()) {
        errors.push(
            "auth.methods has a `browser_login` method but top-level `public_url:` is unset"
                .to_owned(),
        );
    }
    if let Some(ttl) = auth.key_ttl.as_deref() {
        if let Err(error) = parse_duration_secs(ttl) {
            errors.push(format!(
                "auth.key_ttl '{ttl}' is not a valid duration: {error}"
            ));
        }
    }
    for (module, roles) in &auth.role_bindings {
        if !active.contains(&module.as_str()) {
            errors.push(format!(
                "role_bindings names module '{module}', which appears in neither auth.chain nor \
                 auth.admin_auth"
            ));
        }
        for (role, binding) in roles {
            if let Some(scope) = binding.admin_scope.as_deref() {
                if !ADMIN_SCOPES.contains(&scope) {
                    errors.push(format!(
                        "role_bindings.{module}.{role} has unknown admin_scope '{scope}'"
                    ));
                }
            }
            if let Some(group) = binding.group.as_deref() {
                if !cfg.groups.contains_key(group) {
                    errors.push(format!(
                        "role_bindings.{module}.{role} names group '{group}', which does not exist"
                    ));
                }
            }
        }
    }
    if verifies_signed_keys && auth.signing_key.is_none() {
        errors.push(
            "auth.signing_key is required for signed-token auth (auth.chain names the built-in \
             `keys` verifier)"
                .to_owned(),
        );
    }
    if verifies_signed_keys && !mint_path {
        errors.push(
            "auth.chain names the built-in `keys` verifier but no admin credential can mint one"
                .to_owned(),
        );
    }
}

/// `plugins_preflight`'s consistency gates: a plugin store or a plugin provider module needs the
/// plugin subsystem.
fn plugins(cfg: &DeployCfg, errors: &mut Vec<String>) {
    if cfg.plugins.as_ref().is_some_and(|plugins| plugins.enabled) {
        return;
    }
    let store = cfg
        .store
        .as_ref()
        .map_or(MEMORY_STORE, |store| store.module.as_str());
    if store != MEMORY_STORE {
        errors.push(format!(
            "store.module: '{store}' requires the plugin subsystem, but plugins.enabled is false"
        ));
    }
    let plugin_modules: Vec<String> = cfg
        .identity_providers
        .iter()
        .map(|(name, def)| (name, def.module.trim()))
        .filter(|(_, module)| !module.is_empty() && !BUILTIN_IDENTITY_PROVIDERS.contains(module))
        .map(|(name, module)| format!("identity-providers.{name} (module '{module}')"))
        .collect();
    if !plugin_modules.is_empty() {
        errors.push(format!(
            "{} require(s) the plugin subsystem, but plugins.enabled is false",
            plugin_modules.join(", ")
        ));
    }
}
